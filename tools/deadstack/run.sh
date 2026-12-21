#!/bin/sh
# Dead-stack scan of ssffs and ssffsr (spec AS06, LS08; T09): builds deadstack.c with gcc and
# clang at -O0, -O1, -O2, -O3 and -Os, each with program units of 1 and 16, and runs each. Every
# hit (a secret left on the stack after a public call returns) must be in known.txt, and every
# line of known.txt must still occur, so a fix shows up as a failure until its line is removed.
# A missing compiler is skipped.
#
# Usage:  tools/deadstack/run.sh [<patch>]   with a patch (as in unittest/tools/mutants), the
#                                            modules are patched first; the mutant is caught if
#                                            the run fails
# Exit:   0 if every build's hits are exactly its known ones and each found the planted key.
set -eu

here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../.." && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

mkdir "$work/src"
cp "$root/_storage/ssffs.c" "$root/_storage/ssffsr.c" "$work/src/"
if [ $# -gt 0 ]; then
    patch="$(cd "$(dirname "$1")" && pwd)/$(basename "$1")"
    (cd "$work/src" && git apply -p2 "$patch")
fi

inc="-I$root -I$root/_time -I$root/_codec -I$root/_crypto -I$root/_ecc -I$root/_edc"
inc="$inc -I$root/_fsm -I$root/_debug -I$root/_storage -I$root/_struct -I$root/_ui"
inc="$inc -I$root/_osal -I$root/_opt -I$root/_net"
srcs="$here/deadstack.c $work/src/ssffs.c $work/src/ssffsr.c $root/_storage/ssffssim.c"
srcs="$srcs $root/ssfport.c $root/_edc/ssfcrc32.c $root/_crypto/ssfprng.c"
for f in aes crypt aessiv aescmac aesctr hkdf hmac sha2 sha1 sha3; do
    srcs="$srcs $root/_crypto/ssf$f.c"
done

# Symbols are bound at load (-z now): a lazy first call through the PLT saves the vector
# registers on the stack, which a statically linked target never does
# The PU 16 build has the unit tests' 4 KB ssffsr sectors
pu16="-DSSF_FS_PROGRAM_UNIT=16 -DSSF_FSR_PROGRAM_UNIT=16 -DSSF_FSR_SECTOR_SIZE=4096"
pu16="$pu16 -DSSF_FSR_MAX_RECORD=1024"

# Build and run every compiler, level and program unit at once; each writes its own files
for c in gcc clang; do
    command -v $c > /dev/null 2>&1 || { echo "SKIP $c: not found"; continue; }
    for o in -O0 -O1 -O2 -O3 -Os; do for u in 1 16; do
        (
            b="$work/$c$o-pu$u"
            f=""; [ $u = 16 ] && f=$pu16
            if $c $o -g -w $inc $f -DSSF_CONFIG_HAVE_OPENSSL=0 $srcs -o "$b" -Wl,-z,now \
                 -lm -lpthread \
                 > "$b.log" 2>&1 && "$b" > "$b.out" 2>&1; then
                echo ok > "$b.status"
            else
                echo failed > "$b.status"
            fi
        ) &
    done; done
done
wait

bad=0
for s in "$work"/*.status; do
    b=${s%.status}
    build=$(basename "$b" | sed 's/-O/ -O/; s/-pu/ PU /')
    if [ "$(cat "$s")" != ok ]; then
        echo "FAIL $build: build or run failed"; cat "$b.log" "$b.out" 2> /dev/null; bad=1
        continue
    fi
    if ! grep -q "^HIT	planted	" "$b.out"; then
        echo "FAIL $build: the planted key was not found"; bad=1
    fi
    if grep -q "^FAIL" "$b.out"; then grep "^FAIL" "$b.out"; bad=1; fi
    grep "^HIT	" "$b.out" | grep -v "^HIT	planted	" | cut -f2,3 | sort > "$b.hits" || true
    grep -v "^#" "$here/known.txt" | awk -F'\t' -v b="$build" '$1 == b { print $2 "\t" $3 }' |
        sort > "$b.known"
    comm -23 "$b.hits" "$b.known" | sed "s/^/FAIL $build: new hit	/"
    comm -13 "$b.hits" "$b.known" | sed "s/^/FAIL $build: known hit gone	/"
    comm -12 "$b.hits" "$b.known" | sed "s/^/KNOWN $build	/"
    [ -z "$(comm -3 "$b.hits" "$b.known")" ] || bad=1
    n=$(grep -c . "$b.hits" || true)
    echo "ok $build: $n hits, $(grep '^NEEDLES' "$b.out" | cut -f2) needles"
done
[ $bad -eq 0 ] && echo PASS || echo FAIL
exit $bad
