#!/bin/sh
# Speed of ssfsha3, ssfmlkem, ssfmldsa and ssfslhdsa, and the stack and size of ssfmldsa and
# ssfslhdsa: the figures of the Cost sections of docs/_crypto/ssfsha3.md,
# docs/_crypto/ssfmlkem.md, docs/_crypto/ssfmldsa.md and docs/_crypto/ssfslhdsa.md.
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
#   arm-mldsa   executed instructions of each ML-DSA function, each set, both cores. A signature
#               is counted three times: one that takes one attempt, and one whose first attempt
#               is rejected for ||z|| and one for ||r0|| (the difference is what such an attempt
#               costs); the mean over 100 keys is then worked out from how those keys' attempts
#               came out, which the host program finds (the unit-test seams count them).
#   stack-mldsa peak stack of each ML-DSA function, each set built alone, both cores (-Os): the
#               stack below the caller is painted, the call made, the pattern's end found
#   size-mldsa  text + rodata of ssfmldsa.o per set, all sets, and verify-only, both cores
#   x86-mldsa   host time of each ML-DSA function, us, and the attempts of the 100 keys
#   arm-slhdsa  executed instructions of one SLH-DSA verification (an ACVP sigGen signature),
#               each set, both cores; the SHAKE sets with both Keccak forms, the SHA2 sets
#               once (the form does not touch them)
#   stack-slhdsa peak stack of each SLH-DSA verify call (one-shot, Begin, Update, End) and of
#               CheckPublicKey, each set, both cores (-Os, compact form)
#   size-slhdsa text + rodata of ssfslhdsa.o: SHA2 family, SHAKE family, both, both cores
#   x86-slhdsa  host time of one SLH-DSA verification per set, us
#
# Instructions are counted by running a bare-metal image under qemu-arm with one trace line
# per instruction and taking the difference between two runs that differ only in the work
# measured, so start-up and set-up cancel. A count is exact and repeatable; the x86 times are
# not, so run x86 on a quiet machine and more than once.
#
# Usage:  ./tools/sha3-cost/run.sh arm-sha3 | arm-mlkem | x86 | arm-mldsa | stack-mldsa |
#                                  size-mldsa | x86-mldsa | arm-slhdsa | stack-slhdsa |
#                                  size-slhdsa | x86-slhdsa
# Env:    ARM_CC  compiler (default arm-none-eabi-gcc)    QEMU  (default qemu-arm)
#         CC      host compiler (default gcc)             JOBS  parallel qemu runs (default 4)
# Output: one line per figure: <core> <compact|fast> <row> <value> [<unit>]

set -eu
R=$(cd -- "$(dirname -- "$0")/../.." && pwd)
T=$R/tools/sha3-cost
B=$R/unittest/build/sha3-cost
mode=${1:-}
case "$mode" in arm-sha3|arm-mlkem|x86|arm-mldsa|stack-mldsa|size-mldsa|x86-mldsa) ;;
    arm-slhdsa|stack-slhdsa|size-slhdsa|x86-slhdsa) ;;
    *) sed -n '2,44p' "$0"; exit 2 ;; esac
acc=${ARM_CC:-arm-none-eabi-gcc}; qemu=${QEMU:-qemu-arm}; hcc=${CC:-gcc}; jobs=${JOBS:-4}

# Config headers that shadow the tree's: unit tests off, the form taken from -DFASTSEL, every
# ML-KEM set on.
mkdir -p "$B/inc"
sed 's/^\(#define SSF_CONFIG_ENABLE_UNIT_TESTS  *\)(1u)/\1(0u)/' "$R/ssfport.h" > "$B/inc/ssfport.h"
sed 's/^\(#define SSF_SHA3_CONFIG_FAST_PERMUTATION  *\)([01]u)/\1(FASTSEL)/' \
    "$R/_opt/ssfsha3_opt.h" > "$B/inc/ssfsha3_opt.h"
sed 's/^\(#define SSF_MLKEM_CONFIG_ENABLE_[0-9]*  *\)([01]u)/\1(1u)/' \
    "$R/_opt/ssfmlkem_opt.h" > "$B/inc/ssfmlkem_opt.h"
# ML-DSA: each set and signing taken from -DDSA44 / -DDSA65 / -DDSA87 / -DDSASIGN
sed -e 's/^\(#define SSF_MLDSA_CONFIG_ENABLE_\([0-9]*\)  *\)([01]u)/\1(DSA\2)/' \
    -e 's/^\(#define SSF_MLDSA_CONFIG_ENABLE_SIGN  *\)([01]u)/\1(DSASIGN)/' \
    "$R/_opt/ssfmldsa_opt.h" > "$B/inc/ssfmldsa_opt.h"
[ "$(grep -c 'DSA[0-9S]' "$B/inc/ssfmldsa_opt.h")" = 4 ] || \
    { echo "$0: ssfmldsa_opt.h not rewritten" >&2; exit 2; }
# SLH-DSA: each family taken from -DSLHSHA2 / -DSLHSHAKE (both on when not given)
{
    printf '#ifndef SLHSHA2\n#define SLHSHA2 1u\n#endif\n'
    printf '#ifndef SLHSHAKE\n#define SLHSHAKE 1u\n#endif\n'
    sed -e 's/^\(#define SSF_SLHDSA_CONFIG_ENABLE_SHA2  *\)([01]u)/\1(SLHSHA2)/' \
        -e 's/^\(#define SSF_SLHDSA_CONFIG_ENABLE_SHAKE  *\)([01]u)/\1(SLHSHAKE)/' \
        "$R/_opt/ssfslhdsa_opt.h"
} > "$B/inc/ssfslhdsa_opt.h"
[ "$(grep -c '(SLHSHA' "$B/inc/ssfslhdsa_opt.h")" = 2 ] || \
    { echo "$0: ssfslhdsa_opt.h not rewritten" >&2; exit 2; }
grep -q 'FASTSEL' "$B/inc/ssfsha3_opt.h" || { echo "$0: ssfsha3_opt.h not rewritten" >&2; exit 2; }
INC="-I$B/inc -I$R -I$R/_crypto -I$R/_opt -I$R/_struct -I$R/_debug -I$R/_osal -I$R/_ecc -I$R/_codec"
DEF="-DSSF_CONFIG_ENABLE_THREAD_SUPPORT=0 -DSSF_CONFIG_HAVE_OPENSSL=0"
DSAALL="-DDSA44=1u -DDSA65=1u -DDSA87=1u -DDSASIGN=1u"
# dsaset <44|65|87>: that set alone, with signing
dsaset() {
    case $1 in 44) echo "-DDSA44=1u -DDSA65=0u -DDSA87=0u -DDSASIGN=1u" ;;
               65) echo "-DDSA44=0u -DDSA65=1u -DDSA87=0u -DDSASIGN=1u" ;;
               *)  echo "-DDSA44=0u -DDSA65=0u -DDSA87=1u -DDSASIGN=1u" ;; esac
}
form() { if [ "$1" = 1u ]; then echo fast; else echo compact; fi; }

# insns <cpu> <fastsel> <driver.c> <driver -D options>: instructions executed by one image
insns() {
    d=$B/$1_$2; mkdir -p "$d"
    cf="-mcpu=$1 -mthumb -Os -ffreestanding -ffunction-sections -fdata-sections $DEF -DFASTSEL=$2"
    tag=$(echo "$3 $4" | tr -c 'A-Za-z0-9\n' '_')
    "$acc" $cf $INC $4 -c "$T/$3" -o "$d/$tag.o"
    "$acc" $cf -nostartfiles -static -Wl,--gc-sections -o "$d/$tag.elf" "$d/$tag.o" \
        "$d/ssfsha3.o" "$d/ssfsha2.o" "$d/${DSAOBJ:-ssfmlkem}.o" "$d/ssfcrypt.o" -lgcc
    timeout 3000 "$qemu" -cpu cortex-a15 -one-insn-per-tb -d exec,nochain -D /dev/stdout \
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

# dsalibs <cpu> <fastsel>: ssfmldsa built once per set, that set alone (ssfmldsa_<set>.o)
dsalibs() {
    d=$B/$1_$2; mkdir -p "$d"
    for m in ssfsha3 ssfsha2 ssfcrypt; do
        "$acc" -mcpu="$1" -mthumb -Os -ffreestanding -ffunction-sections -fdata-sections $DEF \
            -DFASTSEL="$2" $DSAALL $INC -c "$R/_crypto/$m.c" -o "$d/$m.o"
    done
    for set in 44 65 87; do
        "$acc" -mcpu="$1" -mthumb -Os -ffreestanding -ffunction-sections -fdata-sections $DEF \
            -DFASTSEL="$2" $(dsaset $set) $INC -c "$R/_crypto/ssfmldsa.c" -o "$d/ssfmldsa_$set.o"
    done
}

# slhlibs <cpu> <fastsel>: the modules ssfslhdsa needs, both families
slhlibs() {
    d=$B/$1_$2; mkdir -p "$d"
    for m in ssfsha3 ssfsha2 ssfslhdsa ssfcrypt; do
        "$acc" -mcpu="$1" -mthumb -Os -ffreestanding -ffunction-sections -fdata-sections $DEF \
            -DFASTSEL="$2" $INC -c "$R/_crypto/$m.c" -o "$d/$m.o"
    done
}

# slhvec: the vectors of the ARM driver, from the ACVP header ($B/slhdsa_vec.h)
slhvec() {
    "$hcc" -O1 $DEF -DFASTSEL=0u -DEXTRACT $INC -I"$R/unittest/_crypto" "$T/x86_slhdsa.c" \
        "$R/_crypto/ssfslhdsa.c" "$R/_crypto/ssfsha2.c" "$R/_crypto/ssfsha3.c" \
        "$R/_crypto/ssfcrypt.c" "$R/ssfport.c" -o "$B/slhdsa_extract"
    "$B/slhdsa_extract" > "$B/slhdsa_vec.h"
}
SLHSETS="0:sha2-128s 1:sha2-128f 2:sha2-192s 3:sha2-192f 4:sha2-256s 5:sha2-256f
         6:shake-128s 7:shake-128f 8:shake-192s 9:shake-192f 10:shake-256s 11:shake-256f"

# find: the host program with the unit-test seams of ssfmldsa on; its lines in $B/mldsa.txt
find_msgs() {
    mkdir -p "$B/inc_ut"
    sed 's/^\(#define SSF_CONFIG_MLDSA_UNIT_TEST  *\)(SSF_CONFIG_ENABLE_UNIT_TESTS)/\1(1u)/' \
        "$B/inc/ssfport.h" \
        > "$B/inc_ut/ssfport.h"
    "$hcc" -O2 $DEF -DFASTSEL=1u $DSAALL -DFIND -I"$B/inc_ut" $INC "$T/x86_mldsa.c" \
        "$R/_crypto/ssfmldsa.c" "$R/_crypto/ssfsha3.c" "$R/_crypto/ssfcrypt.c" "$R/ssfport.c" \
        -o "$B/mldsa_find"
    "$B/mldsa_find" > "$B/mldsa.txt"
}
# val <set> <name>: one value of $B/mldsa.txt
val() { awk -v k="mldsa$1" -v n="$2" '$1 == k && $2 == n {print $3}' "$B/mldsa.txt"; }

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
arm-mldsa)
    find_msgs
    for cpu in cortex-m4 cortex-m0plus; do for f in 0u 1u; do
        dsalibs $cpu $f
        for set in 44 65 87; do
            o="$(dsaset $set) -DSET=$set"
            m1=$(val $set msg-one-attempt); mz=$(val $set msg-z-rejected)
            mr=$(val $set msg-r0-rejected)
            out=$B/${cpu}_$f/rows_$set.txt
            {
            for t in "0 keygen" "1 expandkey" "3 verify" "4 checksecretkey"; do
                DSAOBJ=ssfmldsa_$set row $cpu $f "mldsa$set-${t#* }" mldsa.c \
                    "$o -DTEST=${t%% *}" 0 1 1 insns &
            done
            wait
            for t in "$m1 one-attempt" "$mz z-rejected" "$mr r0-rejected"; do
                DSAOBJ=ssfmldsa_$set row $cpu $f "mldsa$set-sign-${t#* }" mldsa.c \
                    "$o -DTEST=2 -DMSG=${t%% *}" 0 1 1 insns &
            done
            wait
            } | sort > "$out"
            cat "$out"
            # Mean over the 100 keys: one full attempt each, plus what their rejected attempts
            # cost (one rejected for c t0 or the hints is counted as a full attempt)
            one=$(awk '$3 ~ /sign-one-attempt$/ {print $4}' "$out")
            z=$(awk '$3 ~ /sign-z-rejected$/ {print $4}' "$out")
            r=$(awk '$3 ~ /sign-r0-rejected$/ {print $4}' "$out")
            echo "$cpu $(form $f) mldsa$set-attempt-rejected-for-z $((z - one)) insns"
            echo "$cpu $(form $f) mldsa$set-attempt-rejected-for-r0 $((r - one)) insns"
            k=$(val $set keys)
            nz=$(val $set rejected-z); nr=$(val $set rejected-r0)
            late=$(( $(val $set rejected-ct0) + $(val $set rejected-hints) ))
            mean=$(( one + (nz * (z - one) + nr * (r - one) + late * one) / k ))
            echo "$cpu $(form $f) mldsa$set-sign-mean-of-$k-keys $mean insns"
        done
    done; done
    sed 's/^/host /' "$B/mldsa.txt" | grep -v ' msg-'
    ;;
stack-mldsa)
    for cpu in cortex-m4 cortex-m0plus; do
        dsalibs $cpu 0u
        d=$B/${cpu}_0u
        cf="-mcpu=$cpu -mthumb -Os -ffreestanding -ffunction-sections -fdata-sections $DEF"
        cf="$cf -DFASTSEL=0u"
        for set in 44 65 87; do
            for t in "0 keygen" "1 expandkey" "2 sign" "3 verify" "4 checksecretkey" \
                     "5 signfromseed"; do
                e=$d/paint_${set}_${t%% *}
                "$acc" $cf $INC $(dsaset $set) -DSET=$set -DTEST=${t%% *} -DPAINT \
                    -c "$T/mldsa.c" -o "$e.o"
                "$acc" $cf -nostartfiles -static -Wl,--gc-sections -o "$e.elf" "$e.o" \
                    "$d/ssfsha3.o" "$d/ssfsha2.o" "$d/ssfmldsa_$set.o" "$d/ssfcrypt.o" -lgcc
                v=$(timeout 600 "$qemu" -cpu cortex-a15 "$e.elf")
                [ -n "$v" ] || { echo "$0: $cpu mldsa$set ${t#* }: run failed" >&2; exit 1; }
                echo "$cpu mldsa$set-${t#* } $v bytes"
            done
        done
    done
    ;;
size-mldsa)
    for cpu in cortex-m4 cortex-m0plus; do
        d=$B/${cpu}_0u; mkdir -p "$d"
        for c in "44 1u 0u 0u 1u" "65 0u 1u 0u 1u" "87 0u 0u 1u 1u" "all 1u 1u 1u 1u" \
                 "44-verify-only 1u 0u 0u 0u" "65-verify-only 0u 1u 0u 0u" \
                 "87-verify-only 0u 0u 1u 0u" "all-verify-only 1u 1u 1u 0u"; do
            set -- $c
            "$acc" -mcpu="$cpu" -mthumb -Os -ffreestanding -ffunction-sections -fdata-sections \
                $DEF -DFASTSEL=0u -DDSA44=$2 -DDSA65=$3 -DDSA87=$4 -DDSASIGN=$5 $INC \
                -c "$R/_crypto/ssfmldsa.c" -o "$d/size.o"
            echo "$cpu mldsa-$1 $("${acc%gcc}size" -A "$d/size.o" | \
                awk '$1 ~ /^\.(text|rodata)/ {t += $2} END {print t}') bytes"
        done
    done
    ;;
x86-mldsa)
    find_msgs
    for f in 0u 1u; do
        "$hcc" -O2 $DEF -DFASTSEL=$f $DSAALL $INC "$T/x86_mldsa.c" "$R/_crypto/ssfmldsa.c" \
            "$R/_crypto/ssfsha3.c" "$R/_crypto/ssfcrypt.c" "$R/ssfport.c" -o "$B/x86_mldsa_$f"
        "$B/x86_mldsa_$f" | sed "s/^/x86-64 $(form $f) /"
    done
    sed 's/^/host /' "$B/mldsa.txt" | grep -v ' msg-'
    ;;
arm-slhdsa)
    slhvec
    n=0
    for cpu in cortex-m4 cortex-m0plus; do for f in 0u 1u; do
        slhlibs $cpu $f
        for e in $SLHSETS; do
            # The SHA2 sets once, under the compact form
            case "${e#*:}" in sha2-*) [ $f = 0u ] || continue ;; esac
            DSAOBJ=ssfslhdsa INC="$INC -I$B" row $cpu $f "slhdsa-${e#*:}-verify" slhdsa.c \
                "-DSET=${e%%:*} -DTEST=0" 0 1 1 insns &
            n=$((n + 1)); [ $((n % jobs)) -ne 0 ] || wait
        done
    done; done
    wait
    ;;
stack-slhdsa)
    slhvec
    for cpu in cortex-m4 cortex-m0plus; do
        slhlibs $cpu 0u
        d=$B/${cpu}_0u
        cf="-mcpu=$cpu -mthumb -Os -ffreestanding -ffunction-sections -fdata-sections $DEF"
        cf="$cf -DFASTSEL=0u"
        for e in $SLHSETS; do
            for t in "0 verify" "1 verifybegin" "2 verifyupdate" "3 verifyend" \
                     "4 checkpublickey"; do
                x=$d/slhpaint_${e%%:*}_${t%% *}
                "$acc" $cf $INC -I"$B" -DSET=${e%%:*} -DTEST=${t%% *} -DPAINT \
                    -c "$T/slhdsa.c" -o "$x.o"
                "$acc" $cf -nostartfiles -static -Wl,--gc-sections -o "$x.elf" "$x.o" \
                    "$d/ssfsha3.o" "$d/ssfsha2.o" "$d/ssfslhdsa.o" "$d/ssfcrypt.o" -lgcc
                v=$(timeout 600 "$qemu" -cpu cortex-a15 "$x.elf")
                [ -n "$v" ] || { echo "$0: $cpu slhdsa ${e#*:} ${t#* }: run failed" >&2; exit 1; }
                echo "$cpu slhdsa-${e#*:}-${t#* } $v bytes"
            done
        done
    done
    ;;
size-slhdsa)
    for cpu in cortex-m4 cortex-m0plus; do
        d=$B/${cpu}_0u; mkdir -p "$d"
        for c in "sha2 1u 0u" "shake 0u 1u" "both 1u 1u"; do
            set -- $c
            "$acc" -mcpu="$cpu" -mthumb -Os -ffreestanding -ffunction-sections -fdata-sections \
                $DEF -DFASTSEL=0u -DSLHSHA2=$2 -DSLHSHAKE=$3 $INC \
                -c "$R/_crypto/ssfslhdsa.c" -o "$d/size.o"
            echo "$cpu slhdsa-$1 $("${acc%gcc}size" -A "$d/size.o" | \
                awk '$1 ~ /^\.(text|rodata)/ {t += $2} END {print t}') bytes"
        done
    done
    ;;
x86-slhdsa)
    for f in 0u 1u; do
        "$hcc" -O2 $DEF -DFASTSEL=$f $INC -I"$R/unittest/_crypto" "$T/x86_slhdsa.c" \
            "$R/_crypto/ssfslhdsa.c" "$R/_crypto/ssfsha2.c" "$R/_crypto/ssfsha3.c" \
            "$R/_crypto/ssfcrypt.c" "$R/ssfport.c" -o "$B/x86_slhdsa_$f"
        "$B/x86_slhdsa_$f" | sed "s/^/x86-64 $(form $f) /"
    done
    ;;
esac
