#!/bin/sh
# Random-history testers for ssffs (fsfuzz.c, on a flash model of its own), ssffsr (fsrfuzz.c, on the
# ssffssim simulator) and ssfnand (nandfuzz.c, on a NAND model of its own).
#
# Each history is a seeded run of random calls with injected faults. Every result is checked
# against a model: no acknowledged data lost, no content never written, no assert, and (built with
# AddressSanitizer and UBSan) no bad access. Every call's result and outcome must also be in its
# doc Returns row (unittest/_storage/fs_contract.h; fails as CONTRACT; ssffs and ssffsr). The
# modules are compiled unmodified, ssffs and ssffsr in several configurations (program unit 1 to
# 16; sectors of 512 to 4096 bytes; encryption on and off), ssfnand for pages of 512 and 2048 bytes.
#
# Fault modes:
#   ssffs    (wip/ssffs_standard.txt; 2 to 8 sectors, one history in three keyed). Each mode brings
#            one kind of fault, and the next one only once a change or Repair has answered that
#            both halves are good (HN05, HN06), but for cuts:
#            none; cut (a power cut in any program or erase, with bits that read either way at
#            each read from then on); cuts (cuts at any time, without such bits); fail (a program or
#            erase that fails, in part, in whole or not at all, a quarter of them silently); bad (a
#            sector or unit bad for good from some step on); decay (a flipped bit or an unreadable
#            unit); read (one wrong read, or reads that fail for a while, in Mount too).
#            In these, every file must read as the calls so far allow, after each Mount, with exact
#            space, counts and outcomes. Two more modes check safety only (no assert, no access out
#            of range, no content never written, the flash rules of HA12): any (all of them at any
#            time) and craft (directories forged, with good CRCs).
#   ssffsr:  1 cuts; 2 cuts and failures; 3 cuts and single decay events; 4 everything at once,
#            and bits of a cut op that read either way on each read (safety checks only)
#            In every mode one history in four has a sector that from some step on never erases
#            Every history checks that no program unit is programmed twice between erases (C08);
#            in every other one a marginal bit holds its value for a power cycle
#   ssfnand: a sum of 1 cuts (a cut page reads torn, good or in part, and changes from one power
#            cycle to the next); 2 failed programs and erases of five kinds; 4 port outages; 8 bits
#            corrected, and single reads that do not correct; 16 a cut page reads erased at some
#            power cycles; 32 it stops reading within a mount; 64 pages decay; 128 the page
#            sequence near its end; 256 the map's epoch near its end; 512 a cut page may
#            change at any read; 1024 a factory bad and a worn block; 2048 as few blocks as Format
#            takes. Run here: 7 17 31 33 79 129 257 545 1055 2063.
#            Each device geometry is drawn: 4 to 64 pages a block, 1 to 16 codewords, 1 or 2
#            partitions. In an outage reads, programs and erases all fail. The model also traps a
#            page programmed twice or out of order, a program in a block whose erase was cut, any
#            use of a factory bad block, a Mount that writes, and writes refused with blocks enough
#            left: 4 good ones beyond the sectors, and 2 more for each outage since the last
#            acknowledged write, each block a cut left unsure and each with a decayed page. After a
#            decay only the bytes it may hide may read false (NA11), and a write after a request
#            for a new mount must fail (NA08)
#   ssffsr fails a history (DROPPED) in which a cut that leaves unreadable units could not mark all
#   the units it drew, as the simulator's table was full: that cut was weaker than its shape.
#
#   Two testers of audit 12 (wip/fs_audit_12.txt) run for ssffsr too, on flash and file models of
#   their own, so that a fault of the simulator or of the model above hides nothing from them:
#   fsraudit  ssffsr histories with weak bits, outages and bad sectors. PROFILE is a sum, listed in
#             fsraudit.c. Not run here: 0x65 and 0x2065 (outages, bad reads and weak bits at once)
#             and 0x885 (a bad sector whose header, taken as good, has bits that read either way),
#             which reach the limits of LR15 and LR10 about once in 15,000 histories
#   fsrimage  crafted volumes, with the right key or forged without it; removed records stay
#             removed, and no counter block is used twice
#
#   fsmodel.py (with fs) checks the rules by which ssffs picks and writes its halves on an abstract
#   model, every history of a few faults.
#
# Usage:  ./tools/fsfuzz/run.sh [-s SEED] [-n COUNT] [-j JOBS] [fs | fsr | nand]
#
#   -s SEED    first seed, 1 or more (default 1); use a new one to search, the same to repeat
#   -n COUNT   histories in each ssfnand job; ssffsr jobs run three times as many, those of ssffs
#              and of the testers of audit 12 ten times (default 100)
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
#   fsrfuzz:  --seed SEED --count 1 --ops OPS --mode MODE -v
#   nandfuzz: -m MODE -S SEED -n 1 -v (-o STEPS, default 3000)
#   fsraudit: PROFILE SEED 1 0 v
#   fsrimage: SEED 1 MODE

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
    _crypto/ssfhkdf.c _crypto/ssfhmac.c _crypto/ssfsha2.c _crypto/ssfsha1.c _crypto/ssfsha3.c"

# fsfuzz and the testers of audit 12 have a port and a flash of their own, and no -Wall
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
    build ssffsr "$1" "-Wl,--wrap=SSFAESCTRBegin -Wl,--wrap=SSFFSSimProgram
        -Wl,--wrap=SSFFSSimEraseStart" -DSSF_FS_PROGRAM_UNIT="$2" \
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
# fsra NAME UNIT ENCRYPTION SECTOR MAX_RECORD CONSUMERS WORK_BUF
fsra() {
    audit "$1" fsraudit - -DMODC='"ssffsr.c"' -DSSF_FSR_PROGRAM_UNIT="${2}u" \
        -DSSF_FSR_ENABLE_ENCRYPTION="$3" -DSSF_FSR_SECTOR_SIZE="${4}ul" \
        -DSSF_FSR_MAX_RECORD="${5}u" -DSSF_FSR_MAX_CONSUMERS="${6}u" \
        -DSSF_FSR_WORK_BUF_SIZE="${7}u"
}
# nand NAME PAGES_PER_BLOCK PAGE_SIZE SPARE_SIZE SPARE_BLOCKS
nand() {
    slot
    # shellcheck disable=SC2086
    $cc $cflags $includes -include tools/fsfuzz/nandport.h -DSSF_NAND_ENABLE_STORAGE_SIM=0 \
        -DSSF_NAND_MAX_BLOCKS=48 -DSSF_NAND_MAX_SECTORS=6 -DSSF_NAND_MAX_PAGES_PER_BLOCK="$2" \
        -DSSF_NAND_SPARE_BLOCKS="$5" \
        -DSSF_NAND_MAX_PAGE_SIZE="$3" -DSSF_NAND_MAX_SPARE_SIZE="$4" tools/fsfuzz/nandfuzz.c \
        _storage/ssfnand.c ssfport.c _edc/ssfcrc16.c _edc/ssfcrc32.c -o "$out/ssfnand_$1" \
        -lm -lpthread > "$out/log/build_ssfnand_$1.txt" 2>&1 || : > "$out/log/build_failed" &
}

fs_names="p1s512 p16s512 p1s4k p16s4k p4s1k p8s1536 p1s512ne p2f1"
fsr_names="c1 c2 c3 c4 c5"
nand_names="p512s4 p512s24 p2ks4"
# fs NAME UNIT SECTOR MAX_FILES WORK_BUF ENCRYPTION
fs() {
    audit "$1" fsfuzz _storage/ssffs.c -DSSF_FS_PROGRAM_UNIT="${2}u" -DSSF_FS_SECTOR_SIZE="${3}u" \
        -DSSF_FS_MAX_FILES="${4}u" -DSSF_FS_WORK_BUF_SIZE="${5}u" -DSSF_FS_ENABLE_ENCRYPTION="$6"
}
if [ "$what" = all ] || [ "$what" = fs ]; then
    fs p1s512 1 512 4 8 1
    fs p16s512 16 512 5 16 1
    fs p1s4k 1 4096 8 256 1
    fs p16s4k 16 4096 6 256 1
    fs p4s1k 4 1024 3 64 1
    fs p8s1536 8 1536 5 40 1
    fs p1s512ne 1 512 6 1 0
    fs p2f1 2 1024 1 128 1
fi
if [ "$what" = all ] || [ "$what" = nand ]; then
    nand p512s4 16 512 16 4
    nand p512s24 16 512 16 24
    nand p2ks4 64 2048 64 4
fi
if [ "$what" = all ] || [ "$what" = fsr ]; then
    fsr c1 1 512 360 4 1 64
    fsr c2 16 512 352 2 1 16
    fsr c3 1 512 380 1 0 8
    fsr c4 16 4096 1024 1 1 64
    fsr c5 16 512 368 4 0 32
    fsra p1 1 0 512 100 2 64
    fsra p1e 1 1 512 100 2 1
    fsra p4 4 0 512 100 2 4
    fsra p8 8 0 1024 300 4 128
    fsra p16 16 0 512 100 2 16
    fsra p16e 16 1 512 100 2 64
    audit p1 fsrimage - -DMODULE='"ssffsr.c"' -DSSF_FSR_ENABLE_ENCRYPTION=1 \
        -DSSF_FSR_SECTOR_SIZE=512 -DSSF_FSR_MAX_RECORD=300 -DSSF_FSR_WORK_BUF_SIZE=8
    audit p16 fsrimage - -DMODULE='"ssffsr.c"' -DSSF_FSR_ENABLE_ENCRYPTION=1 \
        -DSSF_FSR_SECTOR_SIZE=4096 -DSSF_FSR_PROGRAM_UNIT=16 -DSSF_FSR_MAX_RECORD=1024 \
        -DSSF_FSR_MAX_CONSUMERS=4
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
        for b in $nand_names; do for m in 7 17 31 33 79 129 257 545 1055 2063; do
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
        for b in p1 p1e p4 p8 p16 p16e; do
            for m in 0x1 0x3 0x5 0x9 0x11 0x21 0x41 0x81 0x83 0x101 0x203 0x891 0x893 \
                0x911 0x2001 0x2005 0x2009 0x2011 0x2021 0x2083 0x2101 0x2203 0x2893 0x2911; do
                echo "fsraudit_${b}_$m $out/fsraudit_$b $m $seed $((10 * count))"
            done
        done
        for b in p1 p16; do for m in 0 1 2 3 4; do
            echo "fsrimage_${b}_m$m $out/fsrimage_$b $seed $((10 * count)) $m"
        done; done
    fi
    if [ "$what" = all ] || [ "$what" = fs ]; then
        echo "fsmodel python3 -I tools/fsfuzz/fsmodel.py"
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
