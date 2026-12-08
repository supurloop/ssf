#!/bin/sh
# Static stack and linked code size of SSF on bare-metal ARM (Cortex-M, gcc -Os).
#
# Copies the working tree (git stash create, as config-matrix does) to unittest/build/stack-usage/<cpu>/
# with every SSF_CONFIG_*_UNIT_TEST set to 0, compiles every library source of
# unittest/build-linux.ninja except main.c, ssfport.c and ssfnetsock.c (POSIX) with -fstack-usage and
# -fcallgraph-info=su, then:
#
#   stack <entry> ...    worst-case stack of each entry point (stack.py: deepest static call
#                        path; ssfsm dispatch resolved to the HANDLERS regex; the stack in use
#                        at each app-callback / transport call listed). PRUNE defaults to the
#                        ECC field multiply into Karatsuba, which needs 16+ limbs (P-384: 12).
#   size <prefix> ...    links an image that takes the address of every public function whose
#                        name starts with a prefix (declared in a header, defined in the build);
#                        prints text + data (flash) and bss (RAM), and flash per module.
#
# Usage:  ./tools/stack-usage/run.sh stack SSFHTTPCTask SSFSMTask
#         ./tools/stack-usage/run.sh size SSFMQTTC SSFTLSC SSFHTTPC
# Env:    CPU      cortex-m4 (default) or cortex-m0plus
#         DEFS     extra -D options, e.g. DEFS=-DSSF_HTTPC_CONFIG_ENABLE_TLS=0
#         HANDLERS, PRUNE   passed to stack.py
#         ARM_CC   compiler (default arm-none-eabi-gcc)
# Method and figures: ssfhttpc.md "Stack and size"; wip/httpc_plan.txt section 31.

set -eu
R=$(cd -- "$(dirname -- "$0")/../.." && pwd)
mode=${1:-}; [ $# -gt 0 ] && shift
case "$mode" in stack|size) ;; *) sed -n '2,25p' "$0"; exit 2 ;; esac
[ $# -gt 0 ] || { echo "$0: give at least one entry point or prefix" >&2; exit 2; }
cc=${ARM_CC:-arm-none-eabi-gcc}
cpu=${CPU:-cortex-m4}
case $cpu in
    cortex-m4) fp="-mfpu=fpv4-sp-d16 -mfloat-abi=hard" ;;
    *)         fp="-mfloat-abi=soft" ;;
esac
defs=${DEFS:-}
fl="-mcpu=$cpu -mthumb $fp -std=gnu11 -Os -ffunction-sections -fdata-sections \
-DSSF_CONFIG_HAVE_OPENSSL=0 -DSSF_CONFIG_ENABLE_THREAD_SUPPORT=0 $defs"
inc="-I. -I_time -I_codec -I_crypto -I_ecc -I_edc -I_fsm -I_debug -I_storage -I_struct -I_ui \
-I_osal -I_opt -I_net"
d=$R/unittest/build/stack-usage/$cpu
stamp="$fl"

# Tree and objects, rebuilt when the tree or the flags change
tree=$(cd "$R" && git stash create); [ -n "$tree" ] || tree=$(cd "$R" && git rev-parse HEAD)
if [ ! -f "$d/stamp" ] || [ "$(cat "$d/stamp")" != "$tree $stamp" ]; then
    rm -rf -- "$d"; mkdir -p "$d/tree" "$d/o"
    (cd "$R" && git archive "$tree") | tar -x -C "$d/tree"
    (cd "$R" && git ls-files --others --exclude-standard -z | \
        xargs -0 -r cp --parents -t "$d/tree")
    cd "$d/tree"
    grep -rlE '^#define SSF_CONFIG_[A-Z0-9_]*_UNIT_TEST' --include=*.h . | xargs sed -i -E \
        's/^(#define SSF_CONFIG_[A-Z0-9_]*_UNIT_TEST[A-Z_]*[[:space:]]+)\(1u\)/\1(0u)/'
    if grep -rqE '^#define SSF_CONFIG_[A-Z0-9_]*_UNIT_TEST[A-Z_]*[[:space:]]+\(1u\)' \
        --include=*.h .; then
        echo "$0: a unit test is still enabled" >&2; exit 1
    fi
    # Library sources are the ../ entries of unittest/build-linux.ninja; the rest are test files
    srcs=$(sed -n 's/.*cc_obj[[:space:]]\{1,\}\.\.\/\([^[:space:]]*\.c\).*/\1/p' unittest/build-linux.ninja | \
           grep -v -e '^ssfport\.c$' -e 'ssfnetsock\.c$')
    jobs=$(nproc 2>/dev/null || echo 4)
    # shellcheck disable=SC2086
    if ! echo "$srcs" | xargs -P "$jobs" -I{} sh -c 'b=$(basename {} .c); '"$cc $fl $inc"' \
        -fstack-usage -fcallgraph-info=su -c {} -o ../o/$b.o -dumpbase $b.c -dumpdir ../o/ \
        2>../o/$b.err || { cat ../o/$b.err; exit 255; }'; then
        echo "$0: compile failed" >&2; exit 1
    fi
    echo "$tree $stamp" > "$d/stamp"
fi
cd "$d"

if [ "$mode" = stack ]; then
    PRUNE=${PRUNE-_SSFBNModMulNISTFast:_SSFBNKaratsubaMul} python3 "$R/tools/stack-usage/stack.py" o "$@"
    exit 0
fi

# size: every public function with a given prefix that the build defines
for o in o/*.o; do "${cc%gcc}nm" --defined-only "$o" | \
    awk -v m="$(basename "$o" .o)" '$2 ~ /[TtDdRrBb]/ {print $3, m}'; done | sort -u -k1,1 > sym2mod
fns=""
for p in "$@"; do
    fns="$fns $(grep -rhoE "^[A-Za-z_][A-Za-z0-9_ *]*[ *]$p[A-Za-z0-9_]*\(" --include=*.h tree | \
        grep -oE "$p[A-Za-z0-9_]*\($" | tr -d '(' | grep -v 'UnitTest$' | sort -u | \
        while read -r f; do grep -q "^$f [a-z]" sym2mod && grep "^$f " sym2mod | \
        grep -qv '_ut$' && echo "$f"; done)"
done
{
    echo '#include <stdint.h>'
    echo '#include <stdbool.h>'
    echo '#include <stddef.h>'
    echo 'void SSFPortAssert(const char *f, unsigned int l) { (void)f; (void)l; for (;;) {} }'
    echo 'uint64_t SSFPortGetTick64(void) { return 0; }'
    echo 'bool SSFPortGetEntropy(uint8_t *b, uint16_t n) { (void)b; (void)n; return true; }'
    for f in $fns; do echo "extern void $f(void);"; done
    echo 'const void *volatile const keep[] = {'
    for f in $fns; do echo "    (const void *)$f,"; done
    echo '};'
    echo 'int main(void) { uintptr_t s = 0; size_t i;'
    echo '    for (i = 0; i < sizeof(keep) / sizeof(keep[0]); i++) s += (uintptr_t)keep[i];'
    echo '    return (int)s; }'
} > app.c
# shellcheck disable=SC2086
$cc $fl -c app.c -o app.o
# shellcheck disable=SC2086
$cc $fl -specs=nano.specs -specs=nosys.specs -Wl,--gc-sections -o app.elf app.o o/*.o -lm \
    >link.log 2>&1 || { cat link.log; exit 1; }
echo "functions kept: $(echo $fns | wc -w)"
"${cc%gcc}size" app.elf | awk 'NR==2 {print "flash (text + data):", $1 + $2, " RAM (bss):", $3}'
"${cc%gcc}nm" -S --defined-only app.elf | awk 'NF==4 && $3 !~ /[bB]/ {print $4, strtonum("0x"$2)}' | \
    sort -k1,1 | join - sym2mod | awk '{t[$3] += $2} END {for (m in t) print t[m], m}' | \
    sort -rn | awk '{printf "  %7d  %s\n", $1, $2}'
