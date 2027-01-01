#!/bin/sh
# Race check of ssffs, ssffsr and ssfnand (spec C12, C15; T10; ssfnand NA13): builds fsrace.c
# with ThreadSanitizer at program units 1 and 16 and runs each. Threads share one volume of each
# module (every public call, Size, Stat and readers included), then each formats, mounts and uses
# a volume of its own, ssffs and ssffsr, keyed and not, at once. Then builds and runs nandrace.c:
# two partitions of one ssfnand on two threads. Any TSan report or assert fails the run.
#
# Usage:  tools/fsrace/run.sh [<patch>]   with a patch (as in unittest/tools/mutants), the
#                                         modules are patched first; the mutant is caught if the
#                                         run fails
# Env:    TMPDIR  where the programs go, tens of MB: set it to a disk if /tmp is RAM and small
# Exit:   0 if every build runs clean; 1 otherwise. Needs clang (or CC) with -fsanitize=thread.
set -eu

here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../.." && pwd)
cc=${CC:-clang}
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

mkdir "$work/src"
cp "$root/_storage/ssffs.c" "$root/_storage/ssffsr.c" "$root/_storage/ssfnand.c" "$work/src/"
if [ $# -gt 0 ]; then
    patch="$(cd "$(dirname "$1")" && pwd)/$(basename "$1")"
    (cd "$work/src" && git apply -p2 "$patch")
fi

inc="-I$root -I$root/_time -I$root/_codec -I$root/_crypto -I$root/_ecc -I$root/_edc"
inc="$inc -I$root/_fsm -I$root/_debug -I$root/_storage -I$root/_struct -I$root/_ui"
inc="$inc -I$root/_osal -I$root/_opt -I$root/_net"
srcs="$here/fsrace.c $work/src/ssffs.c $work/src/ssffsr.c $root/_storage/ssffssim.c"
srcs="$srcs $root/ssfport.c $root/_edc/ssfcrc32.c $root/_crypto/ssfprng.c"
srcs="$srcs $root/_codec/ssfstr.c"
for f in aes crypt aessiv aescmac aesctr hkdf hmac sha2 sha1 sha3; do
    srcs="$srcs $root/_crypto/ssf$f.c"
done
nandsrcs="$here/nandrace.c $work/src/ssfnand.c $root/_storage/ssfnandsim.c $root/ssfport.c"
nandsrcs="$nandsrcs $root/_edc/ssfcrc32.c $root/_edc/ssfcrc16.c $root/_crypto/ssfprng.c"
nandsrcs="$nandsrcs $root/_crypto/ssfaes.c $root/_crypto/ssfcrypt.c"
pu16="-DSSF_FS_PROGRAM_UNIT=16 -DSSF_FS_SECTOR_SIZE=4096 -DSSF_FSR_PROGRAM_UNIT=16"
pu16="$pu16 -DSSF_FSR_SECTOR_SIZE=4096 -DSSF_FSR_MAX_RECORD=1024"

failed=0
for build in pu1 pu16 nand; do
    flags=""
    files=$srcs
    [ "$build" = pu16 ] && flags=$pu16
    [ "$build" = nand ] && files=$nandsrcs
    # shellcheck disable=SC2086
    if ! $cc -O1 -g -fsanitize=thread -DSSF_CONFIG_HAVE_OPENSSL=0 $flags $inc $files \
        -o "$work/fsrace_$build" -lm -lpthread > "$work/build_$build.txt" 2>&1; then
        echo "BUILD FAILED: $build"
        cat "$work/build_$build.txt"
        exit 1
    fi
    if TSAN_OPTIONS="halt_on_error=1 exitcode=66" "$work/fsrace_$build" \
        > "$work/run_$build.txt" 2>&1; then
        echo "$build: clean"
    else
        echo "$build: FAILED"
        grep -m 1 -A 12 "WARNING: ThreadSanitizer\|SSF Assertion" "$work/run_$build.txt" || \
            tail -n 20 "$work/run_$build.txt"
        failed=1
    fi
done
exit $failed
