#!/bin/sh
# Compile every C code block of SSF markdown files, so the documentation can't drift from the API.
#
# Each block that opens with a line of exactly ```c is written to its own .c file under
# unittest/build-cov/doccheck/ and compiled (no link) with the warning flags and include paths of
# unittest/build-linux.ninja plus -Werror. Each file starts with:
#
#   #include "ssfport.h"
#   #include "ssf.h"
#   #include "<header>"  for each header a  <!-- doccheck: include a.h b.h -->  line names
#
# Markers, on the line just before a block's ```c line:
#
#   <!-- doccheck: skip <reason> -->   not compiled (a fragment, a placeholder); give the reason
#   <!-- doccheck: body -->            statements: wrapped in  void _doccheck_N(void) { ... }
#
# Direction lint: in every table whose header has a Direction column (function parameter tables),
# each row's Direction is one of  in, in-untrusted, out, in-out, in-out-untrusted, scratch
# (claude.ssf). A row with Direction and Type both empty (a cross-reference such as "others ... As
# SSFX()") is allowed.
#
# Format lint (spec P10, T13): in a function of an example that mounts an ssffs or ssffsr volume and
# then formats it, a line  if (... != ..._OUTCOME_NOT_FORMATTED) return  stands between the two,
# and every Mount of the function has the key or every one has none.
#
# Usage:  ./tools/doccheck/run.sh <file.md> [file.md ...]
#
# Exit:   0 if every block compiles warning-free and both lints pass; 1 if any block, Direction
#         or Format fails (all blocks are still compiled, and each failure's compiler
#         output is shown); 2 on a usage or setup error.
#         Run from anywhere; paths are relative to the repo root.

set -u

repo_root=$(cd -- "$(dirname -- "$0")/../.." && pwd)
cd "$repo_root" || exit 2

if [ $# -lt 1 ]; then
    echo "usage: $0 <file.md> [file.md ...]" >&2
    exit 2
fi

# Flags from unittest/build-linux.ninja (joined across its "$" line continuations).
ninja_var() {
    awk -v name="$1" '
        $0 ~ "^" name " *=" { on = 1; sub("^" name " *= *", "") }
        on { line = $0; cont = sub(/ *\$$/, "", line); out = out " " line; if (!cont) { on = 0 } }
        END { print out }' unittest/build-linux.ninja
}
cflags="$(ninja_var cflags_common) -Werror -std=gnu11 -DSSF_CONFIG_HAVE_OPENSSL=0"
# Its include paths are relative to unittest/: -I.. and -I../_x are the library, -I_x the test fixtures
includes=$(ninja_var includes | sed -E -e 's#-I_#-Iunittest/_#g' -e 's#-I\.\./#-I#g' -e 's#-I\.\.( |$)#-I.\1#g')
cc=${CC:-gcc}

out_dir=unittest/build-cov/doccheck
mkdir -p "$out_dir" || exit 2

status=0
total=0
skipped=0
failed=0
for md in "$@"; do
    if [ ! -f "$md" ]; then
        echo "$0: $md: no such file" >&2
        exit 2
    fi
    base=$(basename "$md" .md)
    rm -f "$out_dir/$base"_*.c

    # Direction lint (one line per bad row)
    bad=$(awk -F'|' '
        function trim(x) { gsub(/^[ \t]+|[ \t]+$/, "", x); return x }
        { line = $0; gsub(/\\\|/, "", line); n = split(line, c, "|") }
        line !~ /^\|/ { col = 0; tcol = 0; hdr = 0; next }
        !col {
            for (i = 1; i <= n; i++) {
                h = trim(c[i])
                if (h == "Direction") col = i
                if (h == "Type") tcol = i
            }
            if (col) hdr = 1
            next
        }
        hdr { hdr = 0; next }
        {
            v = trim(c[col]); t = tcol ? trim(c[tcol]) : "x"
            if (v ~ /^(in|in-untrusted|out|in-out|in-out-untrusted|scratch)$/) next
            if (v == "" && t == "") next
            print FILENAME ":" NR ": \"" v "\""
        }' "$md")
    if [ -n "$bad" ]; then
        echo "$bad" | sed 's/^/[doccheck] FAIL    direction /'
        status=1
        failed=$((failed + $(echo "$bad" | wc -l)))
    fi

    # Format lint (one line per function that breaks P10)
    bad=$(awk '
        /^```/ { inblk = ($0 ~ /^```c[ \t]*$/); m = ""; next }
        !inblk || /^ *\/\*/ { next }
        /^}/ { m = ""; keyed = 0; bare = 0; next }
        /SSFFSR?Mount\(/ {
            at = NR
            # The whole call, which may go on over the next lines
            while (($0 !~ /[;{]/) && ((getline more) > 0)) $0 = $0 " " more
            match($0, /SSFFSR?Mount\(/)
            m = substr($0, RSTART, RLENGTH - 6); ok = 0
            if ($0 ~ /NULL, +0,/) bare = 1; else keyed = 1
            if (keyed && bare) print FILENAME ":" at ": mounts with the key and without it"
        }
        /!= SSF_FSR?_OUTCOME_NOT_FORMATTED\) return/ { ok = 1 }
        match($0, /SSFFSR?Format\(/) {
            if (m != "" && m == substr($0, RSTART, RLENGTH - 7) && !ok)
                print FILENAME ":" NR ": formats after a Mount, but not only on NOT_FORMATTED"
        }' "$md")
    if [ -n "$bad" ]; then
        echo "$bad" | sed 's/^/[doccheck] FAIL    format /'
        status=1
        failed=$((failed + $(echo "$bad" | wc -l)))
    fi

    # Split the blocks into files; print "<file> <line>" for each compiled block, "skip" lines.
    list=$(awk -v dir="$out_dir" -v base="$base" '
        BEGIN { n = 0; inblk = 0; prev = "" }
        /^<!-- doccheck: include / {
            s = $0; sub(/^<!-- doccheck: include /, "", s); sub(/ *-->.*$/, "", s)
            incs = incs " " s
        }
        inblk && /^```/ {
            if (wrap) print "}" > f
            close(f); inblk = 0; prev = ""; next
        }
        inblk { print > f; next }
        /^```c[ \t]*$/ {
            n++
            if (prev ~ /^<!-- doccheck: skip /) { print "skip " FILENAME ":" NR; inblk = 2; f = "/dev/null"; wrap = 0; next }
            f = dir "/" base "_" n ".c"
            print "#include \"ssfport.h\"" > f
            print "#include \"ssf.h\"" > f
            k = split(incs, h, " ")
            for (i = 1; i <= k; i++) print "#include \"" h[i] "\"" > f
            print "#line " (NR + 1) " \"" FILENAME "\"" > f
            wrap = (prev ~ /^<!-- doccheck: body *-->/)
            if (wrap) print "void _doccheck_" n "(void) {" > f
            print f " " FILENAME ":" NR
            inblk = 1; next
        }
        { if ($0 !~ /^[ \t]*$/) prev = $0 }
        END { if (inblk == 1) { print "unterminated " FILENAME ":" NR } }' "$md")

    # Compile every block; the subshell's exit code is the file's failure count (capped at 255)
    echo "$list" | {
        nfail=0
        while read -r a b; do
            [ -z "$a" ] && continue
            case $a in
                skip) echo "[doccheck] skipped $b" ;;
                unterminated) echo "[doccheck] FAIL: unterminated block at $b"; nfail=$((nfail + 1)) ;;
                *)
                    if "$cc" $cflags $includes -c "$a" -o /dev/null 2> "$a.log"; then
                        echo "[doccheck] ok      $b"
                    else
                        echo "[doccheck] FAIL    $b"
                        cat "$a.log"
                        nfail=$((nfail + 1))
                    fi ;;
            esac
        done
        [ $nfail -gt 255 ] && nfail=255
        exit $nfail
    }
    rc=$?
    if [ $rc -ne 0 ]; then
        status=1
        failed=$((failed + rc))
    fi
    total=$((total + $(echo "$list" | grep -c '^[^ ]*\.c ')))
    skipped=$((skipped + $(echo "$list" | grep -c '^skip')))
done

echo "[doccheck] $total compiled, $failed failed, $skipped skipped: $( [ $status -eq 0 ] && echo pass || echo FAIL )"
exit $status
