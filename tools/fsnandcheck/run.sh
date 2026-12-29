#!/bin/sh
# Checks an unmodified ssfnand.c against wip/fs_nand_assurance_spec.txt on tiny devices (NT01,
# NT02): nandcheck.c runs every history of up to a few upper writes, with a cut or another fault at
# every flash operation and every reading of the pages a cut leaves; then random long histories.
#
#   all     every history: ends by itself, COMPLETE; NOT COMPLETE if the time limit came first
#           or a history was left out as a table was full
#           The jobs named m*: slots of 500 bytes, so a write is a log record of 2 pages and a
#           sector's image has 3
#   walks   random histories, at 4, 6, 12 and 24 pages per block: WALKED. Six kinds: plain, -X
#           (burst: runs of cut maps), -Y (left: what cuts leave over many sessions), -a
#           (again: one fault after another in long sessions, at 48 pages too) and -T (task:
#           SSFNANDTask() runs before some writes, with SSF_NAND_PRE_ERASED 2); and m* as above
#   faults  that the checker finds what it is for: each mutant below, a patch of
#           unittest/tools/mutants, must be found
#
# Usage:  tools/fsnandcheck/run.sh [all|walks|faults] [<patch>]   default: all three
#         with a patch the layer is patched first
# Env:    JOBS    processes at once (default: the number of CPUs)
#         SECS    seconds for each walk and fault (default 30; more seconds, more histories)
#         LIMIT   seconds for each complete search (default 600)
#         TMPDIR  where the builds and the searches' files go, up to 2 GB: a disk, not RAM
# Exit:   0 if nothing was found, every search was complete and every fault was found; 1 otherwise;
#         2 on a usage error. Memory: about 100 MB a process.
#
# A history that breaks a rule is kept as found_* in its job's directory, which is printed. To
# see it step by step, with the job's own options and the history in hex:
#         <directory>/../<program> <options> -r "$(cat <directory>/found_<name>)"
#
# What a clean run does not show: more writes than the depth, other sizes than these (2 sectors of
# 3 bytes, or of 2 slots of 500), and histories the hash of two states confuses (64 bits). Nor
# what no history here does: a program below bytes the sector already holds (each goes to the
# first blank slot, so offsets only rise), Format, Unmount, a second partition, a factory bad
# block, a programmed page that reads CORRECTED, and a program without a read of both sectors
# before it. The unit tests and nandfuzz make those calls. A search
# finds only what its options let it, and some mutants only by luck: in minutes of CPU time a burst
# walk found NA01_commitheld and a bdecay walk NA01_lonecopy (a cut and a decay together) once each,
# and no complete search here is deep enough for them. NA07_eraseout shows only until the next
# mount: none finds it. The unit tests catch all three.
set -eu

here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../.." && pwd)
JOBS=${JOBS:-$(getconf _NPROCESSORS_ONLN 2> /dev/null || echo 4)}
SECS=${SECS:-30}
LIMIT=${LIMIT:-600}
what=${1:-every}
case $what in all | walks | faults | every) ;; *) sed -n '2,20p' "$0" >&2; exit 2 ;; esac
[ $# -le 2 ] || { sed -n '2,20p' "$0" >&2; exit 2; }
work=$(mktemp -d)
bad=0

# build <program> <source> <pages> [<flag> ...]: a walk's history needs the room. PRE: blocks the
# task keeps erased ahead (default 0)
build() {
    prog=$1 from=$2 perBlock=$3
    shift 3
    gcc -std=gnu99 -O2 -Wall -Wextra -Wno-clobbered \
        -I"$root/_storage" -I"$root" -I"$root/_opt" -I"$root/_edc" \
        -include "$here/nandcheckport.h" -DSSF_NAND_ENABLE_STORAGE_SIM=0 \
        -DSSF_CONFIG_ENABLE_THREAD_SUPPORT=0 -DSSF_NAND_MAX_BLOCKS=24 \
        -DSSF_NAND_MAX_PAGES_PER_BLOCK="$perBlock" -DSSF_NAND_MAX_PAGE_SIZE=512 \
        -DSSF_NAND_MAX_SPARE_SIZE=1 -DSSF_NAND_MAX_SECTORS=2 -DSSF_NAND_MAX_PARTS=1 \
        -DSSF_NAND_SPARE_BLOCKS=0 -DSSF_NAND_PRE_ERASED="${PRE:-0}" "$@" \
        "$here/nandcheck.c" "$from" -o "$work/$prog" -lpthread
}
MULTI="-DBYTES=2 -DRUN=500"            # Of the m* jobs

# The jobs on stdin, a line each: <name> <program> <processes> <seconds> <options>; as many at once
# as JOBS holds. Each leaves its last lines in <name>.txt and its exit code in <name>.rc
jobs_run() {
    run=0
    while read -r name prog procs secs opts; do
        if [ "$run" -gt 0 ] && [ $((run + procs)) -gt "$JOBS" ]; then wait; run=0; fi
        run=$((run + procs))
        mkdir "$work/$name.d"
        # shellcheck disable=SC2086
        (rc=0
         "$work/$prog" -w "$procs" -t "$secs" -q "$work/$name.d" $opts > "$work/$name.txt" 2>&1 ||
             rc=$?
         echo $rc > "$work/$name.rc") &
    done
    wait
}

# report <names>: a line for each job; those not clean count as bad
report() {
    for name in "$@"; do
        rc=$(cat "$work/$name.rc")
        printf '%-10s %s\n' "$name" "$(tail -1 "$work/$name.txt")"
        [ "$rc" = 0 ] && continue
        bad=1
        echo "           exit $rc: $work/$name.d"
    done
}

src=$root/_storage/ssfnand.c
patched() {                            # <patch> <copy>
    mkdir -p "$work/$2/_storage"
    cp "$root/_storage/ssfnand.c" "$work/$2/_storage/"
    p=$(cd "$(dirname "$1")" && pwd)/$(basename "$1")
    (cd "$work/$2" && git apply "$p")
}
if [ $# -eq 2 ]; then patched "$2" given; src=$work/given/_storage/ssfnand.c; fi

if [ "$what" = all ] || [ "$what" = every ]; then
    build p4 "$src" 4
    build p6 "$src" 6
    # shellcheck disable=SC2086
    build m6 "$src" 6 $MULTI
    PRE=2
    build t6 "$src" 6
    PRE=0
    # cuts: any number of cuts. hidden: one cut, then writes elsewhere (D3). decay, fail, out, outp,
    # outfail, silent: one other fault too (D4, D5). any: a page may change within a call (D2).
    # task*: the task runs too, so scrubs, the patrol and blocks erased ahead, with cuts in them.
    # once: a page does not correct at one read (NF05).
    # few4: no block to spare (D6). sp*: writes come back with the blocks of NP13 (NA07)
    cat > "$work/all.jobs" << END
cuts p6 8 $LIMIT -b 10 -S -P -d 3 -i pP
outp3 p6 8 $LIMIT -b 9 -S -P -d 3 -i pP -e 1 -m 8 -c 1
hidden p6 8 $LIMIT -b 8 -S -P -d 6 -i pP -c 1 -o 10
fail p6 6 $LIMIT -b 8 -S -P -d 2 -i pP -e 1 -m 1
fail3 p6 6 $LIMIT -b 9 -S -d 3 -i pP -e 1 -m 1 -c 1
outfail p6 6 $LIMIT -b 8 -S -P -d 2 -i pP -e 1 -m 3
decay p6 4 $LIMIT -b 8 -S -P -d 2 -i pP -e 1 -m 4
outp p6 4 $LIMIT -b 8 -S -P -d 2 -i pP -e 1 -m 8
out p6 4 $LIMIT -b 8 -S -P -d 2 -i pP -e 1 -m 2
any p6 4 $LIMIT -b 8 -d 2
few4 p4 4 $LIMIT -b 4 -S -P -d 3 -i pPp
sp1 p6 4 $LIMIT -b 8 -S -d 4 -i pP -c 1
sp2 p6 4 $LIMIT -b 10 -S -d 3 -i pP -c 2
sp1out p6 4 $LIMIT -b 9 -S -d 2 -i pP -e 1 -m 2
spout p6 4 $LIMIT -b 8 -S -d 3 -i pP -e 1 -m 8 -c 0
sp1outp p6 4 $LIMIT -b 10 -S -d 2 -i pP -e 1 -m 8 -c 1
spdecay p6 4 $LIMIT -b 8 -S -d 4 -i pP -e 1 -m 4 -c 0
silent p6 4 $LIMIT -b 8 -S -P -d 3 -i pP -e 1 -m 16 -c 1
spsilent p6 4 $LIMIT -b 8 -S -d 3 -i pppe -e 1 -m 16 -c 0
task t6 8 $LIMIT -b 8 -k -S -P -d 2 -i pP -T 2 -e 1 -m 4
task3 t6 4 $LIMIT -b 8 -k -S -P -d 3 -i pP -T 1 -c 1
tasksp t6 4 $LIMIT -b 10 -k -S -d 2 -i pP -T 2 -c 1
once p6 4 $LIMIT -b 8 -S -P -d 2 -i pP -e 1 -m 32
sponce p6 4 $LIMIT -b 8 -S -d 3 -i pP -e 1 -m 32 -c 1
mcuts m6 8 $LIMIT -b 10 -S -P -d 3 -i pP
mfail m6 8 $LIMIT -b 8 -S -P -d 2 -i pP -e 1 -m 1
mdecay m6 4 $LIMIT -b 8 -S -P -d 2 -i pP -e 1 -m 4
moutp m6 4 $LIMIT -b 8 -S -P -d 2 -i pP -e 1 -m 8
msp1 m6 4 $LIMIT -b 8 -S -d 3 -i pP -c 1
END
    jobs_run < "$work/all.jobs"
    # shellcheck disable=SC2046
    report $(cut -d' ' -f1 "$work/all.jobs")
fi

if [ "$what" = walks ] || [ "$what" = every ]; then
    : > "$work/walks.jobs"
    for pages in 4 6 12 24; do
        build "w$pages" "$src" $pages -DTRAIL=30000
        echo "any$pages w$pages 4 $SECS -b 24 -R -d 1000 -i pP -e 1 -m 31"
        echo "out$pages w$pages 2 $SECS -b 9 -R -d 400 -i pP -e 1 -m 8"
        echo "decay$pages w$pages 2 $SECS -b 24 -k -R -d 400 -i pP -e 1 -m 4"
        echo "burst$pages w$pages 4 $SECS -b 7 -R -X 256 -d 400 -i pP"
        echo "bdecay$pages w$pages 4 $SECS -b 7 -P -R -X 256 -d 400 -i pP -e 1 -m 4"
        echo "left$pages w$pages 4 $SECS -b 12 -R -Y -d 400 -i pP"
        echo "silent$pages w$pages 2 $SECS -b 9 -R -d 400 -i pP -e 1 -m 16"
        PRE=2
        build "t$pages" "$src" $pages -DTRAIL=30000
        PRE=0
        echo "task$pages t$pages 4 $SECS -b 24 -k -R -d 1000 -i pP -T 3 -e 1 -m 31"
    done >> "$work/walks.jobs"
    build w48 "$src" 48 -DTRAIL=30000
    for pages in 12 24 48; do
        echo "again$pages w$pages 4 $SECS -b 24 -R -a -d 1000 -i pP -e 1 -m 4 -c 0"
        echo "againany$pages w$pages 4 $SECS -b 24 -R -a -d 1000 -i pP -e 1 -m 63"
    done >> "$work/walks.jobs"
    for pages in 6 12; do
        # shellcheck disable=SC2086
        build "m$pages" "$src" $pages -DTRAIL=30000 $MULTI
        echo "many$pages m$pages 4 $SECS -b 24 -R -d 1000 -i pP -e 1 -m 63"
        echo "magain$pages m$pages 4 $SECS -b 24 -R -a -d 1000 -i pP -e 1 -m 63"
    done >> "$work/walks.jobs"
    jobs_run < "$work/walks.jobs"
    # shellcheck disable=SC2046
    report $(cut -d' ' -f1 "$work/walks.jobs")
fi

if [ "$what" = faults ] || [ "$what" = every ]; then
    # <mutant> <pages, m: as the m* jobs> <options>: each is the quickest of the jobs above to find
    # it. None finds those of NA05: two of the checks they take out cover each other, and here a
    # page that corrects is never wrong (NP02). tools/fsfuzz does (nand)
    cat > "$work/list" << END
NA01_start3 6 -b 8 -S -P -d 2 -i pP -e 1 -m 4
NA01_nofloor 6 -b 12 -R -Y -d 400 -i pP
NA01_firstgone 48 -b 24 -R -a -d 1000 -i pP -e 1 -m 4 -c 0
NA01_midgone 24 -b 24 -R -a -d 1000 -i pP -e 1 -m 4 -c 0
NA01_prevnamed 6 -b 7 -P -R -X 256 -d 400 -i pP -e 1 -m 4
NA03_mapunseen 6 -b 8 -S -P -d 2 -i pP
NA03_nosettle 6 -b 8 -S -P -d 2 -i pP
NA03_noweak 6 -b 8 -S -P -d 2 -i pP
NA03_reread 6 -b 8 -P -d 2 -i pP -c 1
NA03_weakread 6 -b 8 -S -P -d 2 -i pP
NA04_logopen 6 -b 9 -S -d 2 -i pP -e 1 -m 2 -c 1
NA06_holes 6 -b 8 -S -P -d 2 -i pP -e 1 -m 4
NA06_torn 6 -b 8 -S -P -d 2 -i pP
NA07_markone 6 -b 24 -R -d 1000 -i pP -e 1 -m 31
NA07_takeout 6 -b 10 -S -d 2 -i pP -e 1 -m 8 -c 1
NA07_weakhdr 6 -b 8 -S -d 2 -i pP -c 1
NA12_eraseread 6 -b 8 -S -P -d 3 -i pP -e 1 -m 16 -c 1
NA14_retire 6 -b 9 -S -d 3 -i pP -e 1 -m 1 -c 1
NA01_scruberase 6 -b 8 -k -S -P -d 2 -i pP -T 2
NA12_aheadused 6 -b 8 -k -S -P -d 2 -i pP -T 2
NA02_last 6m -b 10 -S -P -d 2 -i pP
NA08_remount 6 -b 8 -S -P -d 3 -i pP -c 1
NA11_hdrcopy 6 -b 8 -S -P -d 2 -i pP -e 1 -m 4
NA14_tries 6 -b 8 -S -P -d 2 -i pP -e 1 -m 32
NA01_begunany 12 -b 9 -R -d 400 -i pP -e 1 -m 16
END
    while read -r name pages opts; do
        patched "$root/unittest/tools/mutants/ssfnand_$name.patch" "$name"
        case $opts in *-T*) PRE=2 ;; *) PRE=0 ;; esac
        case $pages in *m) flags=$MULTI ;; *) flags= ;; esac
        # shellcheck disable=SC2086
        build "f$name" "$work/$name/_storage/ssfnand.c" "${pages%m}" \
            -DTRAIL=30000 $flags 2> /dev/null
        echo "$name f$name 2 $((SECS * 2)) $opts"
    done < "$work/list" > "$work/faults.jobs"
    jobs_run < "$work/faults.jobs"
    while read -r name _; do
        rc=$(cat "$work/$name.rc")
        if [ "$rc" = 1 ]; then echo "$name: found, as it must be"; continue; fi
        bad=1
        echo "$name: NOT FOUND (exit $rc): $(tail -1 "$work/$name.txt")"
    done < "$work/list"
fi

if [ $bad = 0 ]; then rm -rf "$work"; echo "fsnandcheck: pass"; else echo "fsnandcheck: FAILED"; fi
exit $bad
