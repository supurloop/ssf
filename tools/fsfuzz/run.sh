#!/bin/sh
# Random-history testers for ssffs (fsfuzz.c, on a flash model of its own), ssffsr (fsrfuzz.c, on the
# ssffssim simulator) and ssfnand (nandfuzz.c, on a NAND model of its own).
#
# Each history is a seeded run of random calls with injected faults. Every result is checked
# against a model: no acknowledged data lost, no content never written, no assert, and (built with
# AddressSanitizer and UBSan) no bad access. Every call's result and outcome must also be in its
# doc Returns row (unittest/_storage/fs_contract.h; fails as CONTRACT; ssffs and ssffsr). The
# modules are compiled unmodified, ssffs and ssffsr in several configurations (program unit 1 to
# 16; sectors of 512 to 4096 bytes; encryption on and off; ssffs with a limit of programs a
# sector too), ssfnand for 32 pages of 512 bytes and
# 64 of 2048.
#
# Fault modes:
#   ssffs    (wip/ssffs_standard.txt; 4 to 8 sectors, one history in three keyed). Each mode brings
#            one kind of fault, and the next one only once a Mount has shown which of the states
#            that the last one allows the volume is in:
#            none; cut (a power cut in any program or erase); cuts (cuts as they come); fail (a
#            program or erase that fails, in part, in whole or not at all, a quarter of them
#            silently); bad (a sector or unit bad for good from some step on: DEVICE, and nothing
#            acknowledged lost); decay (a flipped bit or an unreadable unit: one file at most is
#            lost or is an earlier version, LN01, LN02); read (one wrong read, or reads that fail
#            for a while, in Mount too: Mount gives the right state or DEVICE).
#            In these, every file must read as the calls so far allow, after each Mount, with exact
#            space, counts and outcomes: FULL by the promise of LR12 and by nothing else. Two more
#            modes check safety only (no assert, no access out of range, no content never written,
#            the flash rules of LA12): any (all of them at any time, and bits of a cut op that read
#            either way at each read from then on, LN05) and craft (sector headers, directories and
#            record headers forged, with good CRCs).
#            The flash model traps a program unit programmed twice, a program that is longer than
#            the work buffer or crosses a sector, a write in a call that reads, and, in the
#            configurations built with SSF_FS_SECTOR_PROGRAMS, a program more than that in a
#            sector.
#   ssffsr   (wip/ssffsr_standard.txt; 2 to 6 sectors, two histories in three keyed):
#            1 cuts of every shape, without bits that read either way; 2 cuts, and programs and
#            erases that fail and say so, and in one history in four a sector or unit that is bad
#            for good from some step on; 3 cuts and decay (a flipped bit, a unit that no longer
#            reads): the records of a sector that was hit may be lost, no others; 4 all of them at
#            any time, bits of a cut op that read either way, and reads that fail in Mount (safety
#            only: nothing read that was not appended, no cursor that Service never got).
#            In modes 1 and 2 every acknowledged record the ring has not given up is read, in
#            order, with exact cursors, and Mount succeeds; in modes 1 to 3 no program unit is
#            programmed twice between erases. Not run: an erase that does nothing and reports
#            success (the simulator traps the program that follows; RN16 declares the case)
#   ssfnand: (wip/ssfnand_standard.txt; 48 blocks, two of them with a factory mark, and in half of
#            the histories one that stops working; two partitions of 6 and 5 sectors; programs of
#            any length, across sectors too, and bursts that use a sector's pages up) 0 no fault; 1
#            power cuts (the cut page reads good, blank or bad, or differently at each read, or
#            passes the ECC with a wrong bit); 2 a program or erase that reports failure; 4 port
#            outages; 8 a read that does not correct, once; 16 a page that decays. One class in a
#            history. As an upper volume does, the history erases a sector that a fault touched
#            before it programs it again. The model also traps a page programmed twice or out of
#            order, a program in a block whose erase was cut or failed, any use of a marked block,
#            a Mount or a read that writes, an erase that returns false with a good free block, and
#            a program refused with pages left or taken with none. Smaller devices with every
#            order of calls and faults: tools/fsnandcheck
#   ssffsr fails a history (DROPPED) in which a cut that leaves unreadable units could not mark all
#   the units it drew, as the simulator's table was full: that cut was weaker than its shape.
#
# Usage:  ./tools/fsfuzz/run.sh [-s SEED] [-n COUNT] [-j JOBS] [fs | fsr | nand]
#
#   -s SEED    first seed, 1 or more (default 1); use a new one to search, the same to repeat
#   -n COUNT   histories in each ssfnand job; ssffsr jobs run three times as many, those of ssffs
#              ten times (default 100)
#   -j JOBS    jobs at once, builds too (default: the processors)
#   fs | fsr | nand   only that module (default all)
#
# Exit:   0 if every history passes; 1 if any fails or a build does, each failing command and its
#         output listed; 2 on a usage error. Binaries and logs go to unittest/build-cov/fsfuzz/;
#         the compiler's own files go to TMPDIR (set it to a disk if /tmp is RAM and small).
#
# To repeat one failure, run the listed command with its seed, one history and -v (every step). A
# seed repeats a history only with the same tester, simulator and configuration.
#   fsfuzz:   -m MODE -S SEED -n 1 -v (-o STEPS, default 60)
#   fsrfuzz:  --seed SEED --count 1 --mode MODE -v (--ops OPS, default 400)
#   nandfuzz: -m MODE -S SEED -n 1 -v (-o STEPS, default 3000)

set -u

repo_root=$(cd -- "$(dirname -- "$0")/../.." && pwd)
cd "$repo_root" || exit 2

usage() { echo "usage: $0 [-s SEED] [-n COUNT] [-j JOBS] [fs | fsr | nand]" >&2; exit 2; }
is_num() { case $1 in '' | 0* | *[!0-9]*) return 1 ;; esac; }

seed=1
count=100
jobs=$(getconf _NPROCESSORS_ONLN 2>/dev/null || echo 4)
while getopts s:n:j: opt; do
    case $opt in
    s) seed=$OPTARG ;;
    n) count=$OPTARG ;;
    j) jobs=$OPTARG ;;
    *) usage ;;
    esac
done
shift $((OPTIND - 1))
is_num "$seed" && is_num "$count" && is_num "$jobs" || usage
[ $# -le 1 ] || usage
what=${1:-all}
case $what in fs | fsr | nand | all) ;; *) usage ;; esac

cc=${CC:-gcc}
out=unittest/build-cov/fsfuzz
rm -rf "$out/log"
mkdir -p "$out/log" || exit 2
# The simulator's table of unreadable units at its largest: a cut that finds it full marks fewer
# units than its shape has, and fsrfuzz fails a history in which that happened (DROPPED)
cflags="-O1 -g -fsanitize=address,undefined -fno-sanitize-recover=undefined
    -fno-omit-frame-pointer -Wall -Wextra -Wno-unused -Wno-parentheses
    -DSSF_CONFIG_HAVE_OPENSSL=0 -DSSF_FS_SIM_MAX_UNREADABLE=255"
includes="-I. -I_time -I_codec -I_crypto -I_ecc -I_edc -I_fsm -I_debug -I_storage -I_struct -I_ui
    -I_osal -I_opt -I_net"
common="_storage/ssffssim.c ssfport.c _edc/ssfcrc32.c _crypto/ssfprng.c _crypto/ssfaes.c
    _crypto/ssfcrypt.c _crypto/ssfaessiv.c _crypto/ssfaescmac.c _crypto/ssfaesctr.c
    _crypto/ssfhkdf.c _crypto/ssfhmac.c _crypto/ssfsha2.c _crypto/ssfsha1.c _crypto/ssfsha3.c
    _codec/ssfstr.c"

# fsfuzz has a port and a flash of its own, and no -Wall
audit_flags="-O1 -g -fsanitize=address,undefined -fno-sanitize-recover=undefined
    -fno-omit-frame-pointer -w -DSSF_CONFIG_HAVE_OPENSSL=0 -DSSF_CONFIG_ENABLE_UNIT_TESTS=0
    -DSSF_CONFIG_ENABLE_THREAD_SUPPORT=0"
audit_common=$(echo "$common" | sed 's|_storage/ssffssim.c ssfport.c||')

# Starts no build past the job limit: each waits for the batch of $jobs before it
built=0
slot() {
    [ $built -gt 0 ] && [ $((built % jobs)) -eq 0 ] && wait
    built=$((built + 1))
}
# build MODULE NAME WRAP FLAGS...: $out/MODULE_NAME from MODULE.c and its tester
build() {
    mod=$1 name=$2 wrap=$3
    shift 3
    # shellcheck disable=SC2086
    $cc $cflags "$@" -DCFG_NAME="\"$name\"" $includes "tools/fsfuzz/${mod#ssf}fuzz.c" \
        "_storage/$mod.c" $common $wrap -o "$out/${mod}_$name" -lm -lpthread \
        > "$out/log/build_${mod}_$name.txt" 2>&1 || : > "$out/log/build_failed"
}
# fsr NAME UNIT SECTOR MAX_RECORD CONSUMERS ENCRYPTION WORK_BUF
fsr() {
    slot
    build ssffsr "$1" "-Wl,--wrap=SSFFSSimProgram -Wl,--wrap=SSFFSSimEraseStart" \
        -DSSF_FS_PROGRAM_UNIT="$2" \
        -DSSF_FSR_PROGRAM_UNIT="$2" -DSSF_FSR_SECTOR_SIZE="$3" -DSSF_FSR_MAX_RECORD="$4" \
        -DSSF_FSR_MAX_CONSUMERS="$5" -DSSF_FSR_ENABLE_ENCRYPTION="$6" \
        -DSSF_FSR_WORK_BUF_SIZE="$7" &
}
# audit NAME TESTER MODULE FLAGS...: a tester that includes its module, or MODULE - if it does not
audit() {
    name=$1 tester=$2 module=$3
    shift 3
    slot
    # shellcheck disable=SC2086
    $cc $audit_flags $includes -include tools/fsfuzz/auditport.h "$@" "tools/fsfuzz/$tester.c" \
        ${module#-} $audit_common -o "$out/${tester}_$name" -lm \
        > "$out/log/build_${tester}_$name.txt" 2>&1 || : > "$out/log/build_failed" &
}
# nand NAME PAGES_PER_BLOCK PAGE_SIZE
nand() {
    slot
    # shellcheck disable=SC2086
    $cc $cflags $includes -include tools/fsfuzz/nandport.h -DSSF_NAND_ENABLE_STORAGE_SIM=0 \
        -DSSF_CONFIG_ENABLE_THREAD_SUPPORT=0 -DPAGES="$2" -DPAGE="$3" \
        -DSSF_NAND_MAX_BLOCKS=48 -DSSF_NAND_MAX_SECTORS=11 -DSSF_NAND_MAX_PAGES_PER_BLOCK="$2" \
        -DSSF_NAND_MAX_PAGE_SIZE="$3" -DSSF_NAND_MAX_SPARE_SIZE=64 tools/fsfuzz/nandfuzz.c \
        _storage/ssfnand.c _edc/ssfcrc32.c -o "$out/ssfnand_$1" \
        -lm -lpthread > "$out/log/build_ssfnand_$1.txt" 2>&1 || : > "$out/log/build_failed" &
}

fs_names="p1s512 p16s512 p1s4k p16s4k p4s1k p8s1536 p1s512ne p2f1 p16s4knp p1s1knp"
fsr_names="c1 c2 c3 c4 c5"
nand_names="p512 p2k"
# fs NAME UNIT SECTOR MAX_FILES WORK_BUF ENCRYPTION SECTOR_PROGRAMS
fs() {
    audit "$1" fsfuzz _storage/ssffs.c -DSSF_FS_PROGRAM_UNIT="${2}u" -DSSF_FS_SECTOR_SIZE="${3}u" \
        -DSSF_FS_MAX_FILES="${4}u" -DSSF_FS_WORK_BUF_SIZE="${5}u" -DSSF_FS_ENABLE_ENCRYPTION="$6" \
        -DSSF_FS_SECTOR_PROGRAMS="${7}u"
}
if [ "$what" = all ] || [ "$what" = fs ]; then
    fs p1s512 1 512 4 8 1 0
    fs p16s512 16 512 5 16 1 0
    fs p1s4k 1 4096 8 256 1 0
    fs p16s4k 16 4096 6 256 1 0
    fs p4s1k 4 1024 3 64 1 0
    fs p8s1536 8 1536 5 40 1 0
    fs p1s512ne 1 512 6 1 0 0
    fs p2f1 2 1024 1 128 1 0
    fs p16s4knp 16 4096 6 240 1 24
    fs p1s1knp 1 1024 4 64 0 10
fi
if [ "$what" = all ] || [ "$what" = nand ]; then
    nand p512 32 512
    nand p2k 64 2048
fi
if [ "$what" = all ] || [ "$what" = fsr ]; then
    fsr c1 1 512 360 4 1 64
    fsr c2 16 512 352 2 1 16
    fsr c3 1 512 380 1 0 8
    fsr c4 16 4096 1024 1 1 64
    fsr c5 16 512 368 4 0 32
fi
wait
if [ -e "$out/log/build_failed" ]; then
    cat "$out"/log/build_*.txt >&2
    echo "[fsfuzz] build failed" >&2
    exit 1
fi

# One line per job: a log name, then the command
list() {
    if [ "$what" = all ] || [ "$what" = nand ]; then
        for b in $nand_names; do for m in 0 1 2 4 8 16; do
            # In parts, as one is long
            for i in 0 1 2; do
                echo "ssfnand_${b}_m${m}_$i $out/ssfnand_$b -m $m -S $((seed + (i * count)))" \
                    "-n $count"
            done
        done; done
    fi
    if [ "$what" = all ] || [ "$what" = fsr ]; then
        for b in $fsr_names; do for m in 1 2 3 4; do
            echo "ssffsr_${b}_m$m $out/ssffsr_$b --seed $seed --count $((3 * count))" \
                "--mode $m"
        done; done
    fi
    if [ "$what" = all ] || [ "$what" = fs ]; then
        for b in $fs_names; do for m in none cut cuts fail bad decay read any craft; do
            echo "fsfuzz_${b}_$m $out/fsfuzz_$b -m $m -S $seed -n $((10 * count))"
        done; done
    fi
}
list > "$out/log/jobs"
# shellcheck disable=SC2016
FSFUZZ_LOG=$out/log xargs -P "$jobs" -L 1 sh -c 'log=$FSFUZZ_LOG/$0.txt
    echo "$*" > "$log"
    "$@" >> "$log" 2>&1 || echo "$log" >> "$FSFUZZ_LOG/failed"' < "$out/log/jobs"

total=$(wc -l < "$out/log/jobs")
[ "$total" -gt 0 ] || { echo "[fsfuzz] no jobs" >&2; exit 2; }
failed=0
if [ -e "$out/log/failed" ]; then
    failed=$(wc -l < "$out/log/failed")
    while read -r f; do
        echo "[fsfuzz] FAILED: $(head -1 "$f")"
        grep -E '^FAIL|^VIOL|^seed |Assertion|ERROR|runtime error' "$f" | head -5 | cut -c1-240
    done < "$out/log/failed"
fi
echo "[fsfuzz] seed $seed: $total jobs, $failed failed"
[ "$failed" -eq 0 ]
