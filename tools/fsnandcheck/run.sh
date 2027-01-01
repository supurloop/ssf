#!/bin/sh
# Checks an unmodified ssfnand.c against wip/ssfnand_standard.txt on tiny devices (NT01, NT02):
# nandcheck.c runs every history of up to a few upper writes, with every fault of one class at
# every flash operation and every reading of the pages a cut leaves.
#
#   all     every search below: each ends by itself, COMPLETE
#   walks   random histories of 300 steps, each from a blank device, with one fault class, on
#           larger devices (8 blocks of 16 pages and 10 slots; 12 blocks of 64 pages and 40 slots
#           of 2 pages each), some with a marked block and one that stops working: WALKED
#   faults  that the checker finds what it is for: each patch of unittest/tools/mutants that has
#           a Check line is applied to the layer and run with that line's options; it must be found
#
# Usage:  tools/fsnandcheck/run.sh [all|walks|faults] [<patch>]   default: all three
#         with a patch the layer is patched first (all and walks)
# Env:    JOBS    processes of a search (default: the number of CPUs); searches run one by one,
#                 walks JOBS at once
#         LIMIT   seconds for each search (default 900)
#         COUNT   histories of each walk (default 40000); SEED the first one (default 1)
#         TMPDIR  where the builds go
# Exit:   0 if nothing was found, every search was complete and every fault was found; 1 otherwise;
#         2 on a usage error. Memory: up to 7 GB, shared by the processes of a search. About 8
#         minutes on 24 CPUs.
#
# A history that breaks a rule is printed by the process that found it, step by step. Options of
# the program: -w seed -n histories -o steps for a walk; -d writes, -m faults (a sum of 1 cut, 2 weak pages after a cut, 4 one failed
# program or erase, 8 one read the port fails, 16 an outage, 32 one decayed page, 64 one read that
# does not correct), -f a block with a factory mark, -x a block that stops working and -k how
# (1 reports it, 2 takes its erase and fails its programs), -t table bits, -j processes, -v trace.
#
# What a clean run does not show: more writes than the depth, other sizes than these (2 sectors of
# 3 bytes, or of 2 slots of 3 bytes on 2-byte payloads), two fault classes together, and histories
# the hash of two states confuses (96 bits). Nor what no history here does: Format, Unmount, a
# second partition, a programmed page that reads CORRECTED. The unit test and nandfuzz make those.
# The limits NL03 and NL12 of the standard are left out of what a read may return: see Oracle in
# nandcheck.c.
set -eu

here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../.." && pwd)
JOBS=${JOBS:-$(getconf _NPROCESSORS_ONLN 2> /dev/null || echo 4)}
LIMIT=${LIMIT:-900}
what=${1:-every}
case $what in all | walks | faults | every) ;; *) sed -n '2,23p' "$0" >&2; exit 2 ;; esac
[ $# -le 2 ] || { sed -n '2,23p' "$0" >&2; exit 2; }
COUNT=${COUNT:-40000}
SEED=${SEED:-1}
work=$(mktemp -d "${TMPDIR:-/tmp}/fsnandcheck.XXXXXX")
trap 'rm -r "$work"' EXIT
bad=0

# build <program> <layer source> <variant>: std 5 blocks of 6 pages; b6, b4 blocks; p4 pages;
# run3 programs of 2 pages; l1 one sector's pages kept in RAM
build() {
    blocks=5 pages=6 loaded=2 more=""
    case $3 in
    b6) blocks=6 ;; b4) blocks=4 ;; p4) pages=4 ;; l1) loaded=1 ;;
    run3) more="-DSLOTS=2 -DRUN=3" ;;
    w16) blocks=8 pages=16 more="-DSLOTS=10" ;;
    w64) blocks=12 pages=64 more="-DSLOTS=40 -DRUN=3" ;;
    esac
    # shellcheck disable=SC2086
    gcc -std=gnu99 -O2 -Wall -Wextra -Wno-clobbered \
        -I"$root/_storage" -I"$root" -I"$root/_opt" -I"$root/_edc" -I"$root/_debug" \
        -include "$here/nandcheckport.h" -DSSF_NAND_ENABLE_STORAGE_SIM=0 \
        -DSSF_CONFIG_ENABLE_THREAD_SUPPORT=0 -DBLOCKS=$blocks -DPAGES=$pages \
        -DSSF_NAND_MAX_BLOCKS=$blocks -DSSF_NAND_MAX_PAGES_PER_BLOCK=$pages \
        -DSSF_NAND_MAX_PAGE_SIZE=64 -DSSF_NAND_MAX_SPARE_SIZE=4 -DSSF_NAND_MAX_SECTORS=2 \
        -DSSF_NAND_MAX_PARTS=1 -DSSF_NAND_LOADED_SECTORS=$loaded $more \
        "$here/nandcheck.c" "$2" "$root/_edc/ssfcrc32.c" -o "$work/$1" -lpthread
}

layer=$root/_storage/ssfnand.c
if [ $# -eq 2 ]; then
    mkdir -p "$work/src/_storage"
    cp "$layer" "$work/src/_storage/"
    (cd "$work/src" && git apply "$2")
    layer=$work/src/_storage/ssfnand.c
fi

if [ "$what" = all ] || [ "$what" = every ]; then
    for v in std b6 b4 p4 run3 l1; do build "c_$v" "$layer" $v & done
    wait
    while read -r name v opts; do
        start=$(date +%s)
        # shellcheck disable=SC2086
        out=$(timeout "$LIMIT" "$work/c_$v" $opts -j "$JOBS" 2>&1 | tail -40) || true
        last=$(echo "$out" | grep -E '^(COMPLETE|NOT CLEAN)' | tail -1)
        case $last in
        COMPLETE*) echo "$name [$(($(date +%s) - start)) s]: $last" ;;
        *) echo "$name: NOT COMPLETE"; echo "$out"; bad=1 ;;
        esac
    done << EOF
cut5 std -d 5 -m 1 -t 29
weak4 std -d 4 -m 3 -t 27
fail7 std -d 7 -m 4 -t 29
read8 std -d 8 -m 8 -t 28
outage7 std -d 7 -m 16 -t 29
decay8 std -d 8 -m 32 -t 28
once8 std -d 8 -m 64 -t 28
plain10 std -d 10 -m 0 -t 28
b6_marked_dead_cut5 b6 -d 5 -m 1 -f 1 -x 3 -t 29
b6_dead2_cut5 b6 -d 5 -m 1 -x 0 -k 2 -t 29
b6_marked_dead_fail6 b6 -d 6 -m 4 -f 0 -x 2 -t 28
b6_dead2_fail6 b6 -d 6 -m 4 -f 5 -x 1 -k 2 -t 28
b6_marked_dead_weak4 b6 -d 4 -m 3 -f 2 -x 0 -t 28
b4_cut5 b4 -d 5 -m 1 -t 29
b4_weak4 b4 -d 4 -m 3 -t 27
p4_cut5 p4 -d 5 -m 1 -t 28
p4_weak4 p4 -d 4 -m 3 -t 27
p4_fail6 p4 -d 6 -m 4 -t 27
run3_cut5 run3 -d 5 -m 1 -t 29
run3_weak4 run3 -d 4 -m 3 -t 28
run3_fail7 run3 -d 7 -m 4 -t 27
run3_decay7 run3 -d 7 -m 32 -t 27
run3_outage7 run3 -d 7 -m 16 -t 27
l1_cut5 l1 -d 5 -m 1 -t 29
l1_weak4 l1 -d 4 -m 3 -t 28
l1_decay8 l1 -d 8 -m 32 -t 27
l1_once8 l1 -d 8 -m 64 -t 27
l1_read8 l1 -d 8 -m 8 -t 27
EOF
fi

if [ "$what" = walks ] || [ "$what" = every ]; then
    build c_w16 "$layer" w16 &
    build c_w64 "$layer" w64 &
    wait
    for v in w16 w64; do for m in 0 1 3 4 8 16 32 64; do for i in 0 1 2; do
        case $i in
        0) more="" ;;
        1) more="-f 2 -x 5" ;;
        *) more="-x 1 -k 2" ;;
        esac
        echo "${v}_m${m}_$i $work/c_$v -m $m $more -w $((SEED + (i * COUNT))) -n $COUNT"
    done; done; done > "$work/walks"
    # shellcheck disable=SC2016
    xargs -P "$JOBS" -L 1 sh -c 'name=$0; out=$(timeout 900 "$@" 2>&1 | tail -3) || true
        case $out in WALKED*) ;; *) echo "$name: $* FAILED"; echo "$out" ;; esac' \
        < "$work/walks" > "$work/walks.out"
    if [ -s "$work/walks.out" ]; then cat "$work/walks.out"; bad=1
    else echo "walks: $(wc -l < "$work/walks") of $COUNT histories each, WALKED"; fi
fi

if [ "$what" = faults ] || [ "$what" = every ]; then
    # Each mutant with a Check line, built at once, then searched one by one: found is FOUND, or a
    # process that a wild access stopped
    for p in "$root"/unittest/tools/mutants/ssfnand_*.patch; do
        n=$(basename "$p" .patch)
        check=$(sed -n 's/^Check: //p' "$p")
        [ -n "$check" ] || continue
        mkdir -p "$work/$n/_storage"
        cp "$root/_storage/ssfnand.c" "$work/$n/_storage/"
        (cd "$work/$n" && git apply "$p" && build "$n/c" "$work/$n/_storage/ssfnand.c" \
            "${check%% *}") > "$work/$n/build.txt" 2>&1 &
    done
    wait
    for p in "$root"/unittest/tools/mutants/ssfnand_*.patch; do
        n=$(basename "$p" .patch)
        check=$(sed -n 's/^Check: //p' "$p")
        [ -n "$check" ] || continue
        want=$(sed -n 's/^Caught-by: //p' "$p")
        if [ ! -x "$work/$n/c" ]; then echo "$n: DOES NOT BUILD"; bad=1; continue; fi
        # shellcheck disable=SC2086
        out=$(timeout "$LIMIT" "$work/$n/c" ${check#* } -j "$JOBS" 2>&1 |
              grep -E '^(FOUND|NOT CLEAN|COMPLETE)' | head -1) || true
        case "$out" in
        FOUND* | "NOT CLEAN"*)
            if [ "$want" = argued ]; then echo "$n: NOW FOUND: $out"; bad=1
            else echo "$n: found: $(echo "$out" | cut -c1-70)"; fi ;;
        *)  if [ "$want" = argued ]; then echo "$n: not found, as argued"
            else echo "$n: NOT FOUND"; bad=1; fi ;;
        esac
    done
fi
[ "$bad" -eq 0 ] && echo "fsnandcheck: PASS" || { echo "fsnandcheck: FAIL"; exit 1; }
