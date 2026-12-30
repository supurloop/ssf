#!/bin/sh
# Resource check of ssffs, ssffsr and ssfnand (spec C13): no heap, no static RAM, no recursion or
# VLA, and a peak stack within the doc's Resources table. Each module is compiled with
# ssffssim (the port the documented peaks name) and its dependencies for Cortex-M4 with
# arm-none-eabi-gcc -Os, as tools/stack-usage does, at the two configurations
# its doc gives the range for:
#   ssffs   low: no encryption, 4 sectors, 8 files; high: encryption, 32 sectors, 32 files
#   ssffsr  low: no encryption, one consumer;       high: encryption, 4 consumers
#   ssfnand its defaults, without its port's stack, as its doc has it: no simulator
# and fails on
#   - a VLA or alloca anywhere (-Werror=vla -Werror=alloca)
#   - a reference from the module's object to malloc, calloc, realloc, free or another allocator,
#     ssfheap's and ssfmpool's included
#   - a .data or .bss section in the module's object (static RAM)
#   - a reference from the module's object to a variable of another object (shared RAM: two
#     volumes would write it with no lock; ssfport.c's ssfUnusedPtr and ssfUnusedInt were so)
#   - any recursion on a path from a public function (tools/stack-usage/stack.py cuts it)
#   - a public function's worst-case stack (stack.py) above the upper end of the doc's Peak
#     Stack range, the measured peak rounded to 0.1 KB as the doc rounds it if that is in KB
#   - a module's flash more than 0.3 KB from the end of the doc's Flash range for the configuration
#
# Usage:  tools/fsresources/run.sh [<patch>]   with a patch (as in unittest/tools/mutants), the
#                                              modules are patched first; the mutant is caught if
#                                              the check fails
# Env:    ARM_CC   compiler (default arm-none-eabi-gcc)
#         HOST_CC  host compiler, for the names of ssfport.c's variables (default cc)
#         TMPDIR   where the objects go, a few MB: set it to a disk if /tmp is RAM and small
# Exit:   0 if every configuration passes; 1 otherwise, each failure listed; 2 on a usage error.
set -eu

here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../.." && pwd)
cc=${ARM_CC:-arm-none-eabi-gcc}
[ $# -le 1 ] || { echo "usage: $0 [<patch>]" >&2; exit 2; }
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

mkdir "$work/src"
cp "$root/_storage/ssffs.c" "$root/_storage/ssffsr.c" "$root/_storage/ssfnand.c" "$work/src/"
if [ $# -gt 0 ]; then
    patch="$(cd "$(dirname "$1")" && pwd)/$(basename "$1")"
    (cd "$work/src" && git apply -p2 "$patch")
fi

fl="-mcpu=cortex-m4 -mthumb -mfpu=fpv4-sp-d16 -mfloat-abi=hard -std=gnu11 -Os"
fl="$fl -ffunction-sections -fdata-sections -fstack-usage -fcallgraph-info=su"
fl="$fl -Werror=vla -Werror=alloca -DSSF_CONFIG_HAVE_OPENSSL=0"
fl="$fl -DSSF_CONFIG_ENABLE_THREAD_SUPPORT=0 -DSSF_CONFIG_ENABLE_UNIT_TESTS=0"
inc="-I$root -I$root/_time -I$root/_codec -I$root/_crypto -I$root/_ecc -I$root/_edc"
inc="$inc -I$root/_fsm -I$root/_debug -I$root/_storage -I$root/_struct -I$root/_ui"
inc="$inc -I$root/_osal -I$root/_opt -I$root/_net"
deps="$root/_storage/ssffssim.c $root/_edc/ssfcrc16.c $root/_edc/ssfcrc32.c"
for f in prng aes crypt aessiv aescmac aesctr hkdf hmac sha2 sha1 sha3; do
    deps="$deps $root/_crypto/ssf$f.c"
done
nanddeps="$root/_edc/ssfcrc16.c $root/_edc/ssfcrc32.c"
allocs='malloc|calloc|realloc|free|alloca|aligned_alloc|posix_memalign|memalign|valloc|_sbrk|sbrk'
allocs="$allocs|SSFHeap[A-Za-z0-9_]*|SSFMPool[A-Za-z0-9_]*|strdup|strndup|_malloc_r|_calloc_r|_realloc_r|_free_r"

# build NAME MODULE DEFINES...: compiles the module and its dependencies into $work/NAME
build() {
    name=$1 mod=$2
    shift 2
    mkdir "$work/$name"
    if [ "$mod" = ssfnand ]; then moddeps=$nanddeps; else moddeps=$deps; fi
    for s in "$work/src/$mod.c" $moddeps; do
        b=$(basename "$s" .c)
        # shellcheck disable=SC2086
        $cc $fl "$@" $inc -c "$s" -o "$work/$name/$b.o" -dumpbase "$b.c" \
            -dumpdir "$work/$name/" >> "$work/$name/build.txt" 2>&1 || return 1
    done
}

# check NAME MODULE DOC HEADER PREFIX: the checks on $work/NAME
check() {
    name=$1 mod=$2 doc=$3 header=$4 prefix=$5
    ok=1
    o="$work/$name/$mod.o"
    bad=$("${cc%gcc}nm" -u "$o" | awk '{print $2}' | grep -xE "$allocs" | tr '\n' ' ' || true)
    if [ -n "$bad" ]; then echo "$name: allocator referenced: $bad"; ok=0; fi
    ram=$("${cc%gcc}size" -A "$o" | awk '$1 ~ /^\.(data|bss)/ && $2 > 0 {print $1 "=" $2}' | \
        tr '\n' ' ')
    if [ -n "$ram" ]; then echo "$name: static RAM: $ram"; ok=0; fi
    # ssfport.c builds for the host only: its variables have the same names there
    # shellcheck disable=SC2086
    ${HOST_CC:-cc} -w $inc -c "$root/ssfport.c" -o "$work/$name.port.o"
    { nm "$work/$name.port.o"; "${cc%gcc}nm" "$work/$name"/*.o; } | \
        awk '$2 ~ /^[BbDdC]$/ {print $3}' | sort -u > "$work/$name.vars"
    shared=$("${cc%gcc}nm" -u "$o" | awk '{print $2}' | grep -xFf "$work/$name.vars" | \
        tr '\n' ' ' || true)
    if [ -n "$shared" ]; then echo "$name: shared RAM referenced: $shared"; ok=0; fi
    entries=$(grep -oE "^[A-Za-z0-9_]+ \**$prefix[A-Za-z0-9]*\(" "$root/_storage/$header" | \
        grep -oE "$prefix[A-Za-z0-9]*\(" | tr -d '(' | grep -v 'UnitTest$' | sort -u)
    # shellcheck disable=SC2086
    python3 "$root/tools/stack-usage/stack.py" "$work/$name" $entries > "$work/$name/stack.txt"
    if grep -q '^recursion cut' "$work/$name/stack.txt"; then
        grep '^recursion cut' "$work/$name/stack.txt" | sed "s/^/$name: /"
        ok=0
    fi
    if grep -q ': not found$' "$work/$name/stack.txt"; then
        grep ': not found$' "$work/$name/stack.txt" | sed "s/^/$name: entry /"
        ok=0
    fi
    peak=$(awk '/: peak [0-9]+ B$/ {if ($3 > p) {p = $3; f = $1}}
        END {sub(/:$/, "", f); print p, f}' "$work/$name/stack.txt")
    upper=$(grep -A2 '| Peak Stack |' "$root/docs/_storage/$doc" | tail -1 | \
        awk -F'|' '{print $4}' | sed -E 's/^(.*[–-])? *([0-9.]+ *K?B).*/\2/')
    verdict=$(echo "${peak% *} $upper" | awk '{kb = int($1 / 102.4 + 0.5) / 10;
        print ((((($3 == "B") ? $1 : kb)) <= $2) ? "ok" : "over"), kb}')
    echo "$name: peak ${peak% *} B (${verdict#* } KB) in ${peak#* }; doc limit $upper;" \
        "$(echo "$entries" | wc -w) public functions"
    # Flash of the module's object against the doc: the low configuration has the low end, the high
    # one the upper end, each within 0.3 KB for another compiler version
    flash=$("${cc%gcc}size" -A "$o" | awk '$1 ~ /^\.(text|rodata|data)/ {s += $2} END {print s + 0}')
    range=$(grep -A2 '| Flash |' "$root/docs/_storage/$doc" | tail -1 | awk -F'|' '{print $2}' | \
        grep -oE '[0-9]+\.[0-9]+' | tr '\n' ' ')
    case $name in *_hi) want=$(echo "$range" | awk '{print $2}') ;; \
        *) want=${range%% *} ;; esac
    echo "$name: flash $flash B; doc $want KB"
    if ! awk -v b="$flash" -v w="${want:-0}" \
        'BEGIN {d = b / 1024 - w; exit !(d <= 0.3 && d >= -0.3)}'; then
        echo "$name: flash is not the doc's $want KB"; ok=0
    fi
    if [ "${verdict% *}" != ok ]; then echo "$name: peak stack over the doc's $upper"; ok=0; fi
    [ $ok = 1 ]
}

fs_lo="-DSSF_FS_ENABLE_ENCRYPTION=0 -DSSF_FS_MAX_SECTORS=4 -DSSF_FS_MAX_FILES=8"
fs_hi="-DSSF_FS_ENABLE_ENCRYPTION=1 -DSSF_FS_MAX_SECTORS=32 -DSSF_FS_MAX_FILES=32"
fsr_lo="-DSSF_FSR_ENABLE_ENCRYPTION=0 -DSSF_FSR_MAX_CONSUMERS=1"
fsr_hi="-DSSF_FSR_ENABLE_ENCRYPTION=1 -DSSF_FSR_MAX_CONSUMERS=4"
nand=""
failed=0
for cfg in fs_lo fs_hi fsr_lo fsr_hi nand; do
    case $cfg in
    nand) mod=ssfnand doc=ssfnand.md header=ssfnand.h prefix=SSFNAND ;;
    fs_*) mod=ssffs doc=ssffs.md header=ssffs.h prefix=SSFFS ;;
    *) mod=ssffsr doc=ssffsr.md header=ssffsr.h prefix=SSFFSR ;;
    esac
    eval "defs=\$$cfg"
    # shellcheck disable=SC2086
    if ! build "$cfg" "$mod" $defs; then
        echo "$cfg: BUILD FAILED"
        cat "$work/$cfg/build.txt"
        failed=1
        continue
    fi
    check "$cfg" "$mod" "$doc" "$header" "$prefix" || failed=1
done
[ $failed = 0 ] && echo "fsresources: pass" || echo "fsresources: FAILED"
exit $failed
