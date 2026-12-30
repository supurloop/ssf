#!/bin/sh
# Find configuration options that do nothing: a #define in _opt/*.h that no library source reads.
#
# An option counts as read when its name appears, as a whole word, in a tracked .c or .h file
# outside _opt/ and unittest/, or in another line of an _opt/ header (an option used to build
# another, e.g. SSF_VTED_LINE_ENDING in SSF_VTED_PROMPT_STR), but not in its own #ifndef guard, nor in
# a condition that only leads to an #error: every option has those. Unit-test uses don't count: an
# option only a test reads changes nothing in the library. The exception is an option named *_TEST*,
# which exists to configure the tests, so a read under unittest/ counts for it.
#
# Allowlist (ALLOW below): macros an application calls rather than the library, such as the
# ssflptask and ssfsm wake APIs. Include guards (*_OPT_H_INCLUDE) are skipped.
#
# User mode (--user FILE ...): check an application option file (SSF_CONFIG_USER_FILE). Every
# #define of an SSF* name in FILE must name something the library reads: a whole word in a
# .c or .h file of the SSF tree outside unittest/ (_opt/, ssfport.h and the modules). Any other name
# (a typo, or an option a newer SSF renamed or dropped) would be ignored by the build, so it is
# listed with its line and the closest known name. #include lines in FILE are not followed; its
# own include guard (#ifndef X, then #define X with no value) is skipped.
#
# Usage:  ./tools/optcheck/run.sh
#         ./tools/optcheck/run.sh --user app_ssf_opt.h [more.h ...]
#
# Exit:   0 if every option is read (user mode: every name is known); 1 if any is dead (user
#         mode: unknown), each listed; 2 on a usage error, or if no option is found (not a git
#         work tree). Paths in user mode are as given; the rest is relative to the repo root.

set -u

repo_root=$(cd -- "$(dirname -- "$0")/../.." && pwd)

if [ "${1:-}" = --user ]; then
    shift
    [ $# -ge 1 ] || { echo "usage: $0 --user FILE [FILE ...]" >&2; exit 2; }
    for f in "$@"; do
        [ -r "$f" ] || { echo "[optcheck] cannot read $f" >&2; exit 2; }
    done
    # find, not git: an application's copy of SSF is often not a git checkout of its own
    known=$(cd "$repo_root" && find . \( -path ./unittest -o -path ./.git \) -prune -o \
            \( -name '*.c' -o -name '*.h' \) -type f -print | \
            xargs grep -ohw 'SSF[A-Za-z0-9_]*' | sort -u)
    [ -n "$known" ] || { echo "[optcheck] no SSF sources found under $repo_root" >&2; exit 2; }
    # One line per #define of an SSF* name: file, line, name; then an unknown/total count
    printf '%s\n' "$known" | awk '
        NR == FNR { k[$0] = 1; next }
        FNR == 1 { guard = "" }
        /^[ \t]*#[ \t]*ifndef[ \t]/ { guard = $2; next }
        {
            g = guard; guard = ""
            if (match($0, /^[ \t]*#[ \t]*define[ \t]+SSF[A-Za-z0-9_]*/) == 0) next
            name = substr($0, RSTART, RLENGTH); sub(/^[ \t]*#[ \t]*define[ \t]+/, "", name)
            # The file'"'"'s own include guard: #ifndef X then #define X with no value
            if ((name == g) && ($0 ~ ("define[ \t]+" name "[ \t]*$"))) next
            n++
            if (name in k) next
            bad++
            best = ""; bd = 1e9
            for (c in k) { d = dist(name, c); if (d < bd) { bd = d; best = c } }
            hint = (bd <= 3) ? " (did you mean " best "?)" : ""
            printf "[optcheck] unknown: %s:%d: %s%s\n", FILENAME, FNR, name, hint
        }
        function dist(a, b,    i, j, la, lb, p, q, x, cst) {
            la = length(a); lb = length(b)
            if (la - lb > 3 || lb - la > 3) return 99
            for (j = 0; j <= lb; j++) p[j] = j
            for (i = 1; i <= la; i++) {
                q[0] = i
                for (j = 1; j <= lb; j++) {
                    cst = (substr(a, i, 1) == substr(b, j, 1)) ? 0 : 1
                    x = p[j - 1] + cst
                    if (p[j] + 1 < x) x = p[j] + 1
                    if (q[j - 1] + 1 < x) x = q[j - 1] + 1
                    q[j] = x
                }
                for (j = 0; j <= lb; j++) p[j] = q[j]
            }
            return p[lb]
        }
        END {
            printf "[optcheck] %d user options, %d unknown: %s\n", n, bad, bad ? "fail" : "pass"
            exit bad ? 1 : 0
        }' - "$@"
    exit $?
fi

cd "$repo_root" || exit 2

ALLOW="SSF_MAIN_THREAD_WAKE_INIT SSF_MAIN_THREAD_WAKE_DEINIT SSF_MAIN_THREAD_WAKE_FD
SSF_MAIN_THREAD_WAKE_DRAIN SSF_SM_THREAD_WAKE_WAIT"

srcs=$(git ls-files '*.c' '*.h' | grep -v '^_opt/' | grep -v '^unittest/')
tsrcs=$(git ls-files 'unittest/*.c' 'unittest/*.h')
opts=$(git ls-files '_opt/*.h')

# The option headers' lines that read an option: without comments, #ifndef and #define names of the
# option itself (the guard), and conditions whose body is only an #error (a range check)
reads=$(awk '
    function flush() { if (cond != "") print cond; cond = "" }
    FNR == 1 { flush(); line = "" }
    { sub(/\r$/, ""); line = line $0 }
    /\\$/ { sub(/\\$/, " ", line); next }
    { l = line; line = ""; gsub(/\/\*([^*]|\*[^\/])*\*\//, " ", l); sub(/\/\*.*/, "", l) }
    l ~ /^[ \t]*$/ || l ~ /^[ \t]*#[ \t]*ifndef/ { next }
    l ~ /^[ \t]*#[ \t]*error/ { cond = ""; next }
    l ~ /^[ \t]*#[ \t]*(if|ifdef|elif)/ { flush(); cond = l; next }
    { flush(); sub(/^[ \t]*#[ \t]*define[ \t]+[A-Za-z0-9_]+/, "", l); print l }
    END { flush() }' $opts)

n=0
dead=0
for mac in $(grep -ho '^#define [A-Za-z_0-9]*' $opts | awk '{print $2}' | sort -u); do
    case "$mac" in *_OPT_H_INCLUDE) continue ;; esac
    n=$((n + 1))
    case " $(echo $ALLOW) " in *" $mac "*) continue ;; esac
    if echo "$srcs" | xargs grep -qw -- "$mac" 2>/dev/null; then continue; fi
    case "$mac" in
        *_TEST*) if echo "$tsrcs" | xargs grep -qw -- "$mac" 2>/dev/null; then continue; fi ;;
    esac
    if echo "$reads" | grep -qw -- "$mac"; then continue; fi
    # Not an option but a name for a value or sum of options: a range check may be its only use
    if ! grep -q "^#ifndef $mac\\b" $opts && [ "$(grep -hw -- "$mac" $opts | wc -l)" -gt 1 ]; then
        continue
    fi
    hdr=$(grep -l "^#define $mac\\b" $opts | head -1)
    echo "[optcheck] dead: $mac ($hdr)"
    dead=$((dead + 1))
done

# No option found: not a git work tree, or no option header. Nothing was checked
if [ "$n" -eq 0 ]; then
    echo "[optcheck] no option found (run it in a git work tree of the repository): fail" >&2
    exit 2
fi
if [ "$dead" -eq 0 ]; then
    echo "[optcheck] $n options, 0 dead: pass"
    exit 0
fi
echo "[optcheck] $n options, $dead dead: fail"
exit 1
