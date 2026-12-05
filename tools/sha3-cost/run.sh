#!/bin/sh
# Speed of ssfsha3 and ssfmlkem: the figures of the Cost sections of _crypto/ssfsha3.md and
# _crypto/ssfmlkem.md.
#
# Builds the working tree's _crypto sources with every SSF_CONFIG_*_UNIT_TEST set to 0, once
# with the compact Keccak permutation and once with the fast one
# (SSF_SHA3_CONFIG_FAST_PERMUTATION 0 / 1), all three ML-KEM sets enabled, under
# unittest/build/sha3-cost/. Nothing in the tree is changed.
#
#   arm-sha3    executed instructions on Cortex-M4 and Cortex-M0+ (gcc -Os): one permutation,
#               SHA3 / SHAKE / SHA-2 per byte over 32 blocks, two short calls
#   arm-mlkem   executed instructions of each ML-KEM function, each set, both cores
#   x86         host time (gcc -O2, best of N): the same rows, ns for SHA-3, us for ML-KEM
#
# Instructions are counted by running a bare-metal image under qemu-arm with one trace line
# per instruction and taking the difference between two runs that differ only in the work
# measured, so start-up and set-up cancel. A count is exact and repeatable; the x86 times are
# not, so run x86 on a quiet machine and more than once.
#
# Usage:  ./tools/sha3-cost/run.sh arm-sha3 | arm-mlkem | x86
# Env:    ARM_CC  compiler (default arm-none-eabi-gcc)    QEMU  (default qemu-arm)
#         CC      host compiler (default gcc)             JOBS  parallel qemu runs (default 4)
# Output: one line per figure: <core> <compact|fast> <row> <value> [<unit>]

set -eu
R=$(cd -- "$(dirname -- "$0")/../.." && pwd)
T=$R/tools/sha3-cost
B=$R/unittest/build/sha3-cost
mode=${1:-}
case "$mode" in arm-sha3|arm-mlkem|x86) ;; *) sed -n '2,25p' "$0"; exit 2 ;; esac
acc=${ARM_CC:-arm-none-eabi-gcc}; qemu=${QEMU:-qemu-arm}; hcc=${CC:-gcc}; jobs=${JOBS:-4}

# Config headers that shadow the tree's: unit tests off, the form taken from -DFASTSEL, every
# ML-KEM set on.
mkdir -p "$B/inc"
sed 's/^\(#define SSF_CONFIG_[A-Z0-9_]*_UNIT_TEST  *\)(1u)/\1(0u)/' "$R/ssfport.h" > "$B/inc/ssfport.h"
sed 's/^\(#define SSF_SHA3_CONFIG_FAST_PERMUTATION  *\)([01]u)/\1(FASTSEL)/' \
    "$R/_opt/ssfsha3_opt.h" > "$B/inc/ssfsha3_opt.h"
sed 's/^\(#define SSF_MLKEM_CONFIG_ENABLE_[0-9]*  *\)([01]u)/\1(1u)/' \
    "$R/_opt/ssfmlkem_opt.h" > "$B/inc/ssfmlkem_opt.h"
grep -q 'FASTSEL' "$B/inc/ssfsha3_opt.h" || { echo "$0: ssfsha3_opt.h not rewritten" >&2; exit 2; }
INC="-I$B/inc -I$R -I$R/_crypto -I$R/_opt -I$R/_struct -I$R/_debug -I$R/_osal -I$R/_ecc -I$R/_codec"
DEF="-DSSF_CONFIG_ENABLE_THREAD_SUPPORT=0 -DSSF_CONFIG_HAVE_OPENSSL=0"
form() { if [ "$1" = 1u ]; then echo fast; else echo compact; fi; }

# insns <cpu> <fastsel> <driver.c> <driver -D options>: instructions executed by one image
insns() {
    d=$B/$1_$2; mkdir -p "$d"
    cf="-mcpu=$1 -mthumb -Os -ffreestanding -ffunction-sections -fdata-sections $DEF -DFASTSEL=$2"
    tag=$(echo "$3 $4" | tr -c 'A-Za-z0-9\n' '_')
    "$acc" $cf $INC $4 -c "$T/$3" -o "$d/$tag.o"
    "$acc" $cf -nostartfiles -static -Wl,--gc-sections -o "$d/$tag.elf" "$d/$tag.o" \
        "$d/ssfsha3.o" "$d/ssfsha2.o" "$d/ssfmlkem.o" "$d/ssfcrypt.o" -lgcc
    timeout 600 "$qemu" -cpu cortex-a15 -one-insn-per-tb -d exec,nochain -D /dev/stdout \
        "$d/$tag.elf" | grep -c '^Trace' || true
}

# libs <cpu> <fastsel>: the modules under test
libs() {
    d=$B/$1_$2; mkdir -p "$d"
    for m in ssfsha3 ssfsha2 ssfmlkem ssfcrypt; do
        "$acc" -mcpu="$1" -mthumb -Os -ffreestanding -ffunction-sections -fdata-sections $DEF \
            -DFASTSEL="$2" $INC -c "$R/_crypto/$m.c" -o "$d/$m.o"
    done
}

# row <cpu> <fastsel> <name> <driver.c> <test options> <v1> <v2> <divisor> <unit>
row() {
    a=$(insns "$1" "$2" "$4" "$5 -DV=$6")
    b=$(insns "$1" "$2" "$4" "$5 -DV=$7")
    [ "$a" -gt 0 ] && [ "$b" -gt "$a" ] || { echo "$0: $1 $2 $3: run failed ($a, $b)" >&2; exit 1; }
    if [ "$8" = 1 ]; then v=$((b - a)); else v=$(((b - a + $8 / 2) / $8)); fi
    echo "$1 $(form "$2") $3 $v $9"
}

case "$mode" in
arm-sha3)
    for cpu in cortex-m4 cortex-m0plus; do for f in 0u 1u; do
        libs $cpu $f
        {
        row $cpu $f permutation sha3.c "-DTEST=0" 1 2 1 insns &
        for bits in 224 256 384 512; do
            row $cpu $f sha3-$bits sha3.c "-DTEST=1 -DBITS=$bits" 1 33 $((32 * (200 - bits / 4))) insns/byte &
        done
        wait
        for bits in 128 256; do
            row $cpu $f shake$bits-absorb sha3.c "-DTEST=2 -DBITS=$bits" 1 33 $((32 * (200 - bits / 4))) insns/byte &
            row $cpu $f shake$bits-squeeze sha3.c "-DTEST=3 -DBITS=$bits" 1 33 $((32 * (200 - bits / 4))) insns/byte &
        done
        wait
        row $cpu $f sha3-256-32B-call sha3.c "-DTEST=4" 1 2 1 insns &
        row $cpu $f shake256-32B-32B-call sha3.c "-DTEST=5" 1 2 1 insns &
        row $cpu $f sha256 sha3.c "-DTEST=6" 1 33 $((32 * 64)) insns/byte &
        row $cpu $f sha512 sha3.c "-DTEST=7" 1 33 $((32 * 128)) insns/byte &
        wait
        }
    done; done
    ;;
arm-mlkem)
    n=0
    for cpu in cortex-m4 cortex-m0plus; do for f in 0u 1u; do
        libs $cpu $f
        for set in 512 768 1024; do
            for t in "0 keygen" "1 expandkey" "2 encaps" "3 decaps" "4 decapsfromseed" \
                     "5 checkencapskey" "6 checkdecapskey"; do
                row $cpu $f "mlkem$set-${t#* }" mlkem.c "-DSET=$set -DTEST=${t%% *}" 0 1 1 insns &
                n=$((n + 1)); [ $((n % jobs)) -ne 0 ] || wait
            done
        done
    done; done
    wait
    ;;
x86)
    for f in 0u 1u; do
        "$hcc" -O2 $DEF -DFASTSEL=$f $INC "$T/x86.c" "$R/_crypto/ssfsha3.c" "$R/_crypto/ssfsha2.c" \
            "$R/_crypto/ssfmlkem.c" "$R/_crypto/ssfcrypt.c" "$R/ssfport.c" -o "$B/x86_$f"
        "$B/x86_$f" | sed "s/^/x86-64 $(form $f) /"
    done
    ;;
esac
