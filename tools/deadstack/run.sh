#!/bin/sh
# Dead-stack scan of ssffs and ssffsr (spec AS06, LS08; T09): builds deadstack.c and runs it for
# every combination of
#   compiler      gcc and clang for this host; arm-none-eabi-gcc and clang for Cortex-M0+, M3,
#                 M4F and M33 under qemu-arm
#   level         -O0, -O1, -O2, -O3 and -Os
#   program unit  1 and 16
#   stack wipe    on: SSF_FS_STACK_WIPE_SIZE and SSF_FSR_STACK_WIPE_SIZE at their defaults. Finds
#                 even single words of a key, and of AES states that give one (FS-38).
#                 off ("no wipe"): the options at 0. Finds 8-byte pieces of a secret, so a wipe
#                 missing in the source is not hidden by the one at the end of the call.
#                 big: on, at program unit 1, with 128 files and 31 extents a file, which put
#                 Mount's and WriteFile's key use deeper: the default size must grow with the
#                 options (A7-01).
#                 many: on, at program unit 1, with 2048 sectors, whose arrays in Format and Stat
#                 put their key use deeper (K4-01).
# Every hit (a secret left on the stack after a public call returns) must be in known.txt, and
# every line of known.txt must still occur, so a fix shows up as a failure until its line is
# removed. A missing compiler or qemu-arm is skipped, and said.
#
# Usage:  tools/deadstack/run.sh [<patch>]   with a patch (as in unittest/tools/mutants), the
#                                            modules are patched first; the mutant is caught if
#                                            the run fails
# Env:    CORES  what to run on (default "host m0plus m3 m4f m33")
#         JOBS   builds at once (default: the number of processors)
#         WIPE   a stack wipe size for the "on" builds, to see what a shorter one leaves and how
#                deep (8 for nearly none)
#         KEEP   a directory to leave the outputs in
#         TMPDIR where the builds go, hundreds of MB: set it to a disk if /tmp is RAM and small
#         DEFS   more -D options for the modules, to scan another configuration
# Exit:   0 if every build's hits are exactly its known ones and each found what was planted.
set -eu

here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../.." && pwd)
cores=${CORES:-host m0plus m3 m4f m33}
jobs=${JOBS:-$(nproc 2> /dev/null || echo 4)}
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

mkdir "$work/src"
cp "$root/_storage/ssffs.c" "$root/_storage/ssffsr.c" "$work/src/"
if [ $# -gt 0 ]; then
    patch="$(cd "$(dirname "$1")" && pwd)/$(basename "$1")"
    (cd "$work/src" && git apply -p2 "$patch")
fi

cat > "$work/env.sh" << 'EOF'
# setup CC CORE LEVEL: sets cc (compile the library), dc (compile the driver, and link), run
setup() {
    inc="-I$root -I$root/_time -I$root/_codec -I$root/_crypto -I$root/_ecc -I$root/_edc"
    inc="$inc -I$root/_fsm -I$root/_debug -I$root/_storage -I$root/_struct -I$root/_ui"
    inc="$inc -I$root/_osal -I$root/_opt -I$root/_net -w -std=gnu11"
    inc="$inc -DSSF_CONFIG_HAVE_OPENSSL=0"
    wrap="-Wl,--wrap=_SSFAESKSBlockEncryptNoCheck -Wl,--wrap=SSFAESBlockEncrypt"
    if [ "$2" = host ]; then
        cc="$1 $3 $inc"
        dc="$1 -O0 $inc"
        # Symbols are bound at load (-z now): a lazy first call through the PLT saves the vector
        # registers on the stack, which a statically linked target never does
        libs="$wrap -Wl,-z,now -lm -lpthread"
        run=""
        return
    fi
    inc="$inc -DSSF_CONFIG_ENABLE_UNIT_TESTS=0 -DSSF_CONFIG_ENABLE_THREAD_SUPPORT=0"
    inc="$inc -DSSF_FS_ENABLE_ENCRYPTION=1 -DSSF_FSR_ENABLE_ENCRYPTION=1"
    case $2 in
    m0plus) arch="-mcpu=cortex-m0plus -mfloat-abi=soft"; triple=thumbv6m; qemu=cortex-m0 ;;
    m3) arch="-mcpu=cortex-m3 -mfloat-abi=soft"; triple=thumbv7m; qemu=cortex-m3 ;;
    m4f) arch="-mcpu=cortex-m4 -mfloat-abi=hard -mfpu=fpv4-sp-d16"; triple=thumbv7em
         qemu=cortex-m4 ;;
    m33) arch="-mcpu=cortex-m33 -mfloat-abi=soft"; triple=thumbv8m.main; qemu=cortex-m33 ;;
    esac
    arch="$arch -mthumb"
    # The driver and newlib are arm-none-eabi-gcc's; clang gets its enum size
    dc="arm-none-eabi-gcc $arch -O0 $inc"
    cc="arm-none-eabi-gcc $arch $3 $inc"
    [ "$1" = gcc ] || cc="clang --target=$triple-none-eabi --sysroot=/usr/arm-none-eabi \
        -fshort-enums -Wno-unused-command-line-argument $arch $3 $inc"
    libs="$wrap --specs=rdimon.specs"
    run="timeout 100 qemu-arm -cpu $qemu"
}
EOF

# deps CC CORE LEVEL: what does not depend on the modules' options, once
cat > "$work/deps.sh" << 'EOF'
. "$work/env.sh"
setup "$1" "$2" "$3"
d="$work/deps/$1-$2$3"
mkdir -p "$d"
srcs="$root/_edc/ssfcrc32.c"
[ "$2" != host ] || srcs="$srcs $root/ssfport.c"
for f in prng aes crypt aessiv aescmac aesctr hkdf hmac sha2 sha1 sha3; do
    srcs="$srcs $root/_crypto/ssf$f.c"
done
for s in $srcs; do
    $cc -c "$s" -o "$d/$(basename "$s" .c).o" >> "$d/log" 2>&1 || touch "$d/failed"
done
EOF

# one CC CORE LEVEL PU WIPE: builds and runs one scan; its results are $b.*
cat > "$work/one.sh" << 'EOF'
. "$work/env.sh"
setup "$1" "$2" "$3"
d="$work/deps/$1-$2$3"
b="$work/$1-$2$3-pu$4-$5"
mkdir -p "$b.o"
name=$1; [ "$2" = host ] || name="$1 $2"
name="$name $3 PU $4"
def=""
# The PU 16 build has the unit tests' 4 KB ssffsr sectors
[ "$4" = 1 ] || def="-DSSF_FS_PROGRAM_UNIT=16 -DSSF_FSR_PROGRAM_UNIT=16 \
    -DSSF_FSR_SECTOR_SIZE=4096 -DSSF_FSR_MAX_RECORD=1024"
size=""
if [ "$5" = nowipe ]; then
    name="$name no wipe"
    size=0
elif [ "$5" = big ]; then
    name="$name big"
    def="$def -DSSF_FS_MAX_FILES=128 -DSSF_FS_MAX_FILE_SIZE=118000 -DSSF_FS_MIN_EXTENT=512"
    size=${WIPE:-}
elif [ "$5" = many ]; then
    name="$name many"
    def="$def -DSSF_FS_MAX_SECTORS=2048"
    size=${WIPE:-}
else
    size=${WIPE:-}
fi
[ -z "$size" ] || def="$def -DSSF_FS_STACK_WIPE_SIZE=${size}u -DSSF_FSR_STACK_WIPE_SIZE=${size}u"
def="$def ${DEFS:-}"
echo "$name" > "$b.name"
if [ ! -e "$d/failed" ] &&
   $cc $def -c "$work/src/ssffs.c" -o "$b.o/ssffs.o" > "$b.log" 2>&1 &&
   $cc $def -c "$work/src/ssffsr.c" -o "$b.o/ssffsr.o" >> "$b.log" 2>&1 &&
   $cc $def -c "$root/_storage/ssffssim.c" -o "$b.o/ssffssim.o" >> "$b.log" 2>&1 &&
   $dc $def "$here/deadstack.c" "$b.o"/*.o "$d"/*.o $libs -o "$b.exe" >> "$b.log" 2>&1 &&
   $run "$b.exe" > "$b.out" 2>&1; then
    echo ok > "$b.status"
else
    cat "$d/log" >> "$b.log"
    echo failed > "$b.status"
fi
EOF

export root here work DEFS WIPE

for core in $cores; do for c in gcc clang; do
    need=$c
    if [ "$core" != host ]; then need="$c arm-none-eabi-gcc qemu-arm"; fi
    [ "$core $c" = "host gcc" ] || [ "$c" = clang ] || need="arm-none-eabi-gcc qemu-arm"
    for t in $need; do
        command -v "$t" > /dev/null 2>&1 || { echo "SKIP $c $core: $t not found"; continue 2; }
    done
    for o in -O0 -O1 -O2 -O3 -Os; do echo "$c $core $o"; done >> "$work/list"
done; done
[ -s "$work/list" ] || { echo "FAIL nothing to run"; exit 1; }
xargs -P "$jobs" -n 3 sh "$work/deps.sh" < "$work/list"
while read -r l; do
    for u in 1 16; do echo "$l $u wipe"; echo "$l $u nowipe"; done
    echo "$l 1 big"
    echo "$l 1 many"
done < "$work/list" | xargs -P "$jobs" -n 5 sh "$work/one.sh"

bad=0
for s in "$work"/*.status; do
    b=${s%.status}
    build=$(cat "$b.name")
    if [ "$(cat "$s")" != ok ]; then
        echo "FAIL $build: build or run failed"; bad=1
        tail -n 20 "$b.log" "$b.out" 2> /dev/null || true
        continue
    fi
    planted="planted"
    case $build in *"no wipe") ;; *) planted="planted:planted word:planted state" ;; esac
    if [ "$(grep "^HIT	planted" "$b.out" | cut -f2 | uniq | paste -sd: -)" != "$planted" ]; then
        echo "FAIL $build: a planted secret was not found"; bad=1
    fi
    if grep "^FAIL" "$b.out"; then bad=1; fi
    sed -n "s/^NOTE	/note $build: /p" "$b.out" | uniq
    grep "^HIT	" "$b.out" | grep -v "^HIT	planted" | cut -f2,3 | sort > "$b.hits" || true
    grep -v "^#" "$here/known.txt" | awk -F'\t' -v b="$build" '$1 == b { print $2 "\t" $3 }' |
        sort > "$b.known"
    comm -23 "$b.hits" "$b.known" | sed "s/^/FAIL $build: new hit	/"
    comm -13 "$b.hits" "$b.known" | sed "s/^/FAIL $build: known hit gone	/"
    comm -12 "$b.hits" "$b.known" | sed "s/^/KNOWN $build	/"
    [ -z "$(comm -3 "$b.hits" "$b.known")" ] || bad=1
    n=$(grep -c . "$b.hits" || true)
    echo "ok $build: $n hits, $(grep '^NEEDLES' "$b.out" | cut -f2) needles"
done
if [ -n "${KEEP:-}" ]; then
    for b in "$work"/*.out; do cp "$b" "$KEEP/"; done
fi
[ $bad -eq 0 ] && echo PASS || echo FAIL
exit $bad
