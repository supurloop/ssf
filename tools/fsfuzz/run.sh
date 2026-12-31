#!/bin/sh
# Random-history testers for ssffs (fsfuzz.c) and ssffsr (fsrfuzz.c) on the ssffssim simulator, and
# for ssfnand (nandfuzz.c) on a NAND model of its own.
#
# Each history is a seeded run of random calls with injected faults. Every result is checked
# against a model: no acknowledged data lost, no content never written, no assert, and (built with
# AddressSanitizer and UBSan) no bad access. Every call's result and outcome must also be in its
# doc Returns row (unittest/_storage/fs_contract.h; fails as CONTRACT; ssffs and ssffsr). The
# modules are compiled unmodified, ssffs and ssffsr in several configurations (program unit 1, 4 or
# 16; sectors of 512 to 4096 bytes; encryption on and off), ssfnand for pages of 512 and 2048 bytes.
#
# Fault modes:
#   ssffs:   none; cut (power cuts); fail (cuts, program and erase failures); weak (a cut leaves
#            bits that later read back as they were, or either way on each read; only a file
#            whose newest record is on those bits may lose it, the limits of AR01 and AR05);
#            decay1 (one decayed bit or unreadable unit); decayN (many, with cuts); rdfault
#            (one-time read faults); forge (cuts, and records forged or copied elsewhere
#            without the key while unmounted; encrypted only); tail (one cut leaves the last
#            bytes of a slot, its CRC at least, reading erased; once the slot is void they read
#            whole, then erased again, and so on: nothing acknowledged may change); turn (as
#            tail, but the slot turns between any two reads, in the middle of a call too, from
#            the cut on: only its own file may show either content, or go missing, until it is
#            changed again); outage (cuts, and calls in which reads fail for a while: a change
#            may show or not after DEVICE, every other content holds). weak turns its bits
#            in the middle of a call half the time. decayN and
#            rdfault accept any content ever written to the name, so a clean run is no evidence
#            for AR11 or AR19 (deletion lasts; a transient bad read does not become a loss):
#            the unit tests carry those, and the mutants for them are not caught here at small
#            counts (A8-10). One fail history in four has a sector that from some step on never
#            erases and one in four a program unit that never programs, torn or with
#            nothing landing, half of them in a header or a slot (contents hold from then on; room
#            and outcomes are not judged, but on 4 sectors or more small writes must succeed again
#            at the end, half the time once files are removed: STUCK; FULL counts there on 8
#            sectors of 4 KB, with files that need at most half of the sectors but two; on fewer
#            or smaller ones it is a rare limit, STUCKFULL, accepted). Every history
#            checks that no program unit is programmed twice between erases (C08); in every other
#            one a marginal bit holds its value for a power cycle
#            In other configurations than those built here (program unit 8 and 1 KB sectors were
#            tried) two documented results can fail a history: FULL at maxWriteBytes with a
#            deletion record waiting for release (AR14), and OLDER after a cut Format that left
#            the old volume in part (AR12).
#   ssffsr:  1 cuts; 2 cuts and failures; 3 cuts and single decay events; 4 everything at once,
#            and bits of a cut op that read either way on each read (safety checks only)
#            In every mode one history in four has a sector that from some step on never erases
#            The same C08 check and held marginal bits as ssffs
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
#   ssffs and ssffsr fail a history (DROPPED) in which a cut that leaves unreadable units could not
#   mark all the units it drew, as the simulator's table was full: that cut was weaker than its
#   shape.
#
# Usage:  ./tools/fsfuzz/run.sh [-s SEED] [-n COUNT] [-j JOBS] [fs | fsr | nand]
#
#   -s SEED    first seed, 1 or more (default 1); use a new one to search, the same to repeat
#   -n COUNT   histories in each ssffs job; ssffsr and ssfnand jobs run three times as many (default
#              100, about two minutes on 24 processors)
#   -j JOBS    jobs at once, builds too (default: the processors)
#   fs | fsr | nand   only that module (default all)
#
# Exit:   0 if every history passes; 1 if any fails or a build does, each failing command and its
#         output listed; 2 on a usage error. Binaries and logs go to unittest/build-cov/fsfuzz/;
#         the compiler's own files go to TMPDIR (set it to a disk if /tmp is RAM and small).
#
# To repeat one failure, run the listed command with its seed, one history and -v (every step). A
# seed repeats a history only with the same tester, simulator and configuration.
#   fsfuzz:   -S SEED -n 1 -o OPS -m MODE -s SECTORS -e KEYED -k KIND (an SSFFSSimCut_t; 7, the
#             default, draws one for each cut) -v
#   fsrfuzz:  --seed SEED --count 1 --ops OPS --mode MODE -v
#   nandfuzz: -m MODE -S SEED -n 1 -v (-o STEPS, default 3000)
#
# fsfuzz stops accepted below (-i), counted as warnings: ssffs.md documents each behaviour.
#   TMFBUSY        TOO_MANY_FILES while an erase is in flight
#   FULLEXCL       FULL on 2 to 4 sectors, when the write itself found a sector's erase failed
#                  (AR17); on any number, when it left out a sector in which programs failed both
#                  before and after its last erase
#   FULLNAME       FULL within maxWriteBytes for a new name with every index entry in use: the
#                  reclaim that frees an entry comes first and can leave less room (AR14)
#   TMFEXCL, TMFPUMPX   with a sector excluded, also after reclaim, until the next Mount
#   TMFHELD        a name hidden at Mount keeps its entry while a status unit of its record is
#                  not erased (FS-44), until reclaim erases that sector
#   TMFNOROOM      every sector holds data and a deletion record holds an entry (a reclaim whose
#                  last program failed), until a file is removed
#   TMFBADSEC      in a history with a sector that never erases or a unit that never programs:
#                  removed names keep their entries through Mount and Reclaim
#   TMFVOID        in the call whose program to void a hidden name failed (only if there was such a
#                  name before the call, or a removed one that a failed write or read left to be
#                  hidden once its deletion record goes)
#   TMFOUT         in a call in which reads failed for a while (outage), with every entry in use
#                  before it, those of removed names included
#                  Any other TOO_MANY_FILES with an entry free fails: TMF, TMFPUMP (still after
#                  reclaim), TMFMOUNT (still after Mount) (A5-06)
#   RMFULL         a remove's FULL after a device failure, or with a record of the file half marked
#                  void; any other fails: RMFULLSOUND, and RMFULLPUMP and RMFULLMOUNT (still FULL
#                  after reclaim and Mount) since FS-36
#   RMHALFVOID     still FULL after reclaim or Mount because a cut half programmed a status unit
#                  of the file's record or left it unreadable (FS-44), until reclaim can move
#                  it (FS-36 limit)
#   MAXW           maxWriteBytes is an estimate
#   STUCKFULL      with one sector or unit bad for good, small writes stay FULL (AR17, ssffs.md);
#                  on 8 sectors of 4 KB it fails, as STUCK
#   FMTMIX         a cut Format that had to erase a sector with files (SSFFSFormat())
#   RESIDUE        zeros left past the length after an OLDER_VERSION read
# A decayN history on 2 sectors also ends, as a pass, at a Mount NOT_FORMATTED or DEVICE when decay
# has hit both header copies of the only sector with a header: two copies carry one decay, not two.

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
# units than its shape has, and both testers fail a history in which that happened (DROPPED)
cflags="-O1 -g -fsanitize=address,undefined -fno-sanitize-recover=undefined
    -fno-omit-frame-pointer -Wall -Wextra -Wno-unused -Wno-parentheses
    -DSSF_CONFIG_HAVE_OPENSSL=0 -DSSF_FS_SIM_MAX_UNREADABLE=255"
includes="-I. -I_time -I_codec -I_crypto -I_ecc -I_edc -I_fsm -I_debug -I_storage -I_struct -I_ui
    -I_osal -I_opt -I_net"
common="_storage/ssffssim.c ssfport.c _edc/ssfcrc32.c _crypto/ssfprng.c _crypto/ssfaes.c
    _crypto/ssfcrypt.c _crypto/ssfaessiv.c _crypto/ssfaescmac.c _crypto/ssfaesctr.c
    _crypto/ssfhkdf.c _crypto/ssfhmac.c _crypto/ssfsha2.c _crypto/ssfsha1.c _crypto/ssfsha3.c"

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
fs() {
    n=$1
    shift
    slot
    build ssffs "$n" "-Wl,--wrap=SSFFSSimProgram -Wl,--wrap=SSFFSSimEraseStart
        -Wl,--wrap=SSFFSSimRead" "$@" &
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

small="-DSSF_FS_SECTOR_SIZE=512 -DSSF_FS_MAX_FILES=6 -DSSF_FS_MAX_FILE_SIZE=1024
    -DSSF_FS_MIN_EXTENT=64"
fs_names="p1s512 p16s512 p1s4k p16s4k p4s1k p1s512ne"
fsr_names="c1 c2 c3 c4 c5"
nand_names="p512s4 p512s24 p2ks4"
if [ "$what" = all ] || [ "$what" = fs ]; then
    # shellcheck disable=SC2086
    {
        fs p1s512 -DSSF_FS_PROGRAM_UNIT=1 $small -DSSF_FS_WORK_BUF_SIZE=8
        fs p16s512 -DSSF_FS_PROGRAM_UNIT=16 $small -DSSF_FS_WORK_BUF_SIZE=16
        fs p1s512ne -DSSF_FS_PROGRAM_UNIT=1 $small -DSSF_FS_ENABLE_ENCRYPTION=0
    }
    fs p1s4k -DSSF_FS_PROGRAM_UNIT=1
    fs p16s4k -DSSF_FS_PROGRAM_UNIT=16 -DSSF_FS_MAX_FILES=8
    fs p4s1k -DSSF_FS_PROGRAM_UNIT=4 -DSSF_FS_SECTOR_SIZE=1024 -DSSF_FS_MAX_FILES=3 \
        -DSSF_FS_MAX_FILE_SIZE=3000 -DSSF_FS_MIN_EXTENT=32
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
fi
wait
if [ -e "$out/log/build_failed" ]; then
    cat "$out"/log/build_*.txt >&2
    echo "[fsfuzz] build failed" >&2
    exit 1
fi

# One line per job: a log name, then the command
accept=TMFBUSY,TMFEXCL,FULLEXCL,FULLNAME,TMFVOID,TMFOUT,TMFPUMPX,TMFHELD,TMFNOROOM,TMFBADSEC,RMFULL,RMHALFVOID,MAXW,FMTMIX,RESIDUE,STUCKFULL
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
    fi
    if [ "$what" = all ] || [ "$what" = fs ]; then
        for b in $fs_names; do for m in none cut fail weak decay1 decayN rdfault \
            forge tail turn outage; do
            sizes="2 3 4 5"
            [ "$m" = fail ] && sizes="$sizes 8"     # Lasting FULL is judged there (STUCK)
            for s in $sizes; do for e in 0 1; do
                [ "$b$e" = p1s512ne1 ] && continue
                [ "$m$e" = forge0 ] && continue
                n=$count
                [ "$s" = 8 ] && n=$((8 * count))    # A volume that stops is rare
                echo "ssffs_${b}_${m}_s${s}_e$e $out/ssffs_$b -m $m -s $s -e $e -S $seed" \
                    "-n $n -o 300 -i $accept -d $out/log"
            done; done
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
        grep -E '^FAIL|Assertion|ERROR|runtime error' "$f" | head -5 | cut -c1-240
    done < "$out/log/failed"
fi
echo "[fsfuzz] seed $seed: $total jobs, $failed failed"
[ "$failed" -eq 0 ]
