#!/bin/sh
# Mutants of ssffs, ssffsr (spec T05) and ssfnand: each patch here breaks one promise in a copy of
# _storage/ssffs.c, ssffsr.c or ssfnand.c. The module's unit test runs against it in three builds
# (ssffsr in four); the mutant is caught if any run fails or runs past the limit. A patch's
# Caught-by line says what should happen: "unit" must be caught; "argued", "deadstack", "ctcheck",
# "fsrace" and "fsresources" are expected to survive the unit tests (README.md says why; the tools
# catch theirs). The unmutated module must pass in every build first.
#
# Usage:  unittest/tools/mutants/run.sh [<regex>]   only the patches whose name matches
# Env:    JOBS   parallel builds and runs (default: the number of CPUs)
#         TMPDIR where the builds and copies go, hundreds of MB: set it to a disk if /tmp is RAM
#                and small
#         LIMIT  seconds per run before it counts as caught (default 120)
#         TRACE  file to append "<mutant> <build> <test>" to for each caught run: the case that
#                SSFFSUnitTest(), SSFFSRUnitTest() or SSFNANDUnitTest() was in when the run failed,
#                in any thread ("?" if none). Builds with -g and runs each caught mutant again
#                under gdb (spec T01)
# Exit:   0 if every result is as its Caught-by line says, else 1; 2 if no mutant matches. Needs gcc
#         and git (git apply applies the patches; no repository is needed for that). About 10
#         minutes on 24 CPUs.
set -eu

here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../../.." && pwd)
JOBS=${JOBS:-$(getconf _NPROCESSORS_ONLN 2> /dev/null || echo 4)}
LIMIT=${LIMIT:-120}
inc="-I$root -I$root/_time -I$root/_codec -I$root/_crypto -I$root/_ecc -I$root/_edc"
inc="$inc -I$root/_fsm -I$root/_debug -I$root/_storage -I$root/_struct -I$root/_ui"
inc="$inc -I$root/_osal -I$root/_opt -I$root/_net"
cc="gcc -O2 -w $inc -DSSF_CONFIG_HAVE_OPENSSL=0"
if [ -n "${TRACE:-}" ]; then cc="$cc -g"; fi

# The ten builds: the default and PU 16 ones of ssffs and ssffsr, the 512-byte-sector ones,
# ssffsr's shortest record maximum, shorter than its own Service records (FS-40), and ssfnand at
# its defaults, with no spare and no pre-erased block, and with the largest blocks and pages.
# fs1 and fs16 have 4 KB sectors, as ssffs-p1 has: with the default 64 KB ones a run takes longer
flags() {
    case $1 in
    fs1)    echo "-DSSF_FS_PROGRAM_UNIT=1 -DSSF_FS_SECTOR_SIZE=4096" ;;
    fs16)   echo "-DSSF_FS_PROGRAM_UNIT=16 -DSSF_FS_SECTOR_SIZE=4096" ;;
    fs512)  echo "-DSSF_FS_PROGRAM_UNIT=4 -DSSF_FS_SECTOR_SIZE=512 -DSSF_FS_MAX_FILES=5" \
                 "-DSSF_FS_WORK_BUF_SIZE=8" ;;
    fsr1)   echo "-DSSF_FSR_PROGRAM_UNIT=1" ;;
    fsr16)  echo "-DSSF_FSR_PROGRAM_UNIT=16 -DSSF_FSR_SECTOR_SIZE=4096" \
                 "-DSSF_FSR_MAX_RECORD=1024" ;;
    fsr512) echo "-DSSF_FSR_PROGRAM_UNIT=1 -DSSF_FSR_SECTOR_SIZE=512 -DSSF_FSR_MAX_RECORD=100" ;;
    fsrrec1) echo "-DSSF_FSR_PROGRAM_UNIT=16 -DSSF_FSR_SECTOR_SIZE=4096 -DSSF_FSR_MAX_RECORD=1" ;;
    nand)   echo "" ;;
    nand0)  echo "-DSSF_NAND_SPARE_BLOCKS=0 -DSSF_NAND_PRE_ERASED=0" ;;
    nandmax) echo "-DSSF_NAND_MAX_BLOCKS=15808 -DSSF_NAND_MAX_PAGES_PER_BLOCK=512" \
                 "-DSSF_NAND_MAX_PAGE_SIZE=16384 -DSSF_NAND_MAX_SPARE_SIZE=2048" ;;
    esac
}
builds() {
    case $1 in
    ssffs)  echo fs1 fs16 fs512 ;;
    ssffsr) echo fsr1 fsr16 fsr512 fsrrec1 ;;
    *)      echo nand nand0 nandmax ;;
    esac
}

# One run: run.sh one <work> <patch|-> <module> <build>; prints "<build>:<result>"
if [ "${1:-}" = one ]; then
    w=$2; p=$3; m=$4; b=$5
    d=$(mktemp -d "$w/run.XXXXXX")
    if [ "$p" = - ]; then cp "$w/$b/$m.o" "$d/m.o"; else
        mkdir "$d/_storage"; cp "$root/_storage/$m.c" "$d/_storage/"
        if ! (cd "$d" && git apply "$p" 2> /dev/null); then echo "$b:NOAPPLY"; exit 0; fi
        if ! $cc $(flags $b) -c "$d/_storage/$m.c" -o "$d/m.o" 2> /dev/null
        then echo "$b:NOBUILD"; exit 0; fi
    fi
    gcc "$d/m.o" "$w/$b"/lib/*.o -o "$d/x" -lm -lpthread
    s=$(date +%s); r=0; timeout "$LIMIT" "$d/x" > "$d/out" 2>&1 || r=$?
    t=$(( $(date +%s) - s ))
    if [ "$r" -ne 0 ] && [ -n "${TRACE:-}" ] && [ "$p" != - ]; then
        # Stop at exit (a failed assert), a signal or the time limit; name the case under the
        # module's UnitTest() in the backtrace
        timeout -s INT "$LIMIT" gdb -nx -batch -ex 'set pagination off' -ex 'break exit' \
            -ex run -ex 'thread apply all bt' "$d/x" > "$d/bt" 2>&1 < /dev/null || true
        c=$(awk '/(^#[0-9]+ | in) *SSF(FS|FSR|NAND)UnitTest \(/ { print prev; exit }
                 /^#[0-9]/ { prev = ($2 ~ /^0x/) ? $4 : $2 }' "$d/bt")
        echo "$(basename "$p" .patch) $b ${c:-?}" >> "$TRACE"
    fi
    case $r in
    0)   echo "$b:survived(${t}s)" ;;
    124) echo "$b:caught(timeout)" ;;
    137) echo "$b:KILLED" ;;   # by the kernel for memory, or by hand: says nothing
    *)   echo "$b:caught(${t}s,$(grep -a -o '[a-z_0-9]*\.c:[0-9]*' "$d/out" | tail -n 1))" ;;
    esac
    rm -r "$d"
    exit 0
fi

filter=${1:-.}
# A name with a typing error must not read as a pass
if ! ls "$here" | sed -n 's/\.patch$//p' | grep -q -E "$filter"; then
    echo "No mutant matches $filter" >&2; exit 2; fi
if [ -n "${TRACE:-}" ]; then TRACE=$(cd "$(dirname "$TRACE")" && pwd)/$(basename "$TRACE")
    export TRACE; fi
work=$(mktemp -d "${TMPDIR:-/tmp}/ssfmutants.XXXXXX")
[ -n "${KEEP:-}" ] || trap 'rm -r "$work"' EXIT

# Each build's unit test, support objects and unmutated module, compiled once
lib="_storage/ssffssim.c _storage/ssfnandsim.c ssfport.c _edc/ssfcrc32.c _edc/ssfcrc16.c"
lib="$lib _crypto/ssfprng.c _crypto/ssfaes.c"
lib="$lib _crypto/ssfcrypt.c _crypto/ssfaessiv.c _crypto/ssfaescmac.c _crypto/ssfaesctr.c"
lib="$lib _crypto/ssfhkdf.c _crypto/ssfhmac.c _crypto/ssfsha2.c _crypto/ssfsha1.c"
lib="$lib _crypto/ssfsha3.c"
echo 'void SSFNANDUnitTest(void);' > "$work/ssfnand_main.c"
echo 'int main(void) { SSFNANDUnitTest(); }' >> "$work/ssfnand_main.c"
# Starts no compile past JOBS: each waits for the batch before it
started=0
slot() {
    [ $started -gt 0 ] && [ $((started % JOBS)) -eq 0 ] && wait
    started=$((started + 1))
}
for m in ssffs ssffsr ssfnand; do
    for b in $(builds $m); do
        mkdir -p "$work/$b/lib"
        for f in $lib unittest/_storage/${m}_ut.c; do
            slot
            $cc $(flags $b) -c "$root/$f" -o "$work/$b/lib/$(basename "$f" .c).o" &
        done
        case $m in
        ssfnand) main=$work/ssfnand_main.c ;;
        *)       main=$root/unittest/_storage/${m}_p1_main.c ;;
        esac
        slot
        $cc $(flags $b) -c "$main" -o "$work/$b/lib/main.o" &
        slot
        $cc $(flags $b) -c "$root/_storage/$m.c" -o "$work/$b/$m.o" &
    done
done
wait

# The unmutated module must pass in every build
bad=0
for m in ssffs ssffsr ssfnand; do
    for b in $(builds $m); do echo "$work - $m $b"; done
done | xargs -P "$JOBS" -n 4 "$0" one > "$work/base"
if grep -v ':survived' "$work/base"; then echo "The unmutated modules fail: none run"; exit 1; fi

# Every matching patch in every build of its module
for p in "$here"/*.patch; do
    n=$(basename "$p" .patch)
    echo "$n" | grep -q -E "$filter" || continue
    case $n in ssffsr_*) m=ssffsr ;; ssfnand_*) m=ssfnand ;; *) m=ssffs ;; esac
    for b in $(builds $m); do echo "$work $p $m $b"; done
done | xargs -P "$JOBS" -n 4 sh -c 'printf "%s %s\n" "$(basename "$2" .patch)" \
    "$("$0" one "$@")"' "$0" > "$work/res"

# One line per mutant: what it should be, what it was
total=0
for p in "$here"/*.patch; do
    n=$(basename "$p" .patch)
    echo "$n" | grep -q -E "$filter" || continue
    total=$((total + 1))
    want=$(sed -n 's/^Caught-by: //p' "$p")
    got=$(grep "^$n " "$work/res" | cut -d' ' -f2 | sort | tr '\n' ' ')
    case "$got" in
    *KILLED*) verdict="KILLED: no result (out of memory?)" ;;
    *NOAPPLY*|*NOBUILD*) verdict="BROKEN: does not apply or build" ;;
    *caught*) if [ "$want" = unit ]; then verdict=caught; else
                  verdict="NOW CAUGHT: update its Caught-by line and README.md"; fi ;;
    *)        if [ "$want" = unit ]; then verdict=MISSED; else verdict="survives ($want)"; fi ;;
    esac
    case $verdict in caught|survives*) ;; *) bad=$((bad + 1)) ;; esac
    printf '%-40s %s  %s\n' "$n" "$verdict" "$got"
done
echo "$total mutants, $bad not as expected"
[ "$bad" -eq 0 ]
