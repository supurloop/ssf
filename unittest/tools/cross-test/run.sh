#!/bin/sh
# Cross-build SSF for <arch> and run the unit suite under qemu-user.
#
# Usage:  unittest/tools/cross-test/run.sh <arch>           # native (Linux host w/ tools)
#         unittest/tools/cross-test/run.sh --docker <arch>  # via the cross-test image
#         unittest/tools/cross-test/run.sh [--docker] all   # iterate every targets/*.env (parallel)
#         --ssffs (after --docker, before the arch) builds and runs only the ssffs unit test, at
#         SSF_FS_PROGRAM_UNIT 16 and 1 (fs_plan D103; minutes instead of the whole suite)
#         --ssffsr (in the same place) does the same for the ssffsr unit test, at program unit
#         16 with 4 KB sectors and at its defaults (wip/stream_plan.txt 23)
#         --nand (in the same place) does the same for ssffs and ssffsr over the NAND layer
#         (wip/ssfnand_standard.txt NT07), at the same two pairs of program units
#         --tests "NAME ..." (in the same place) builds as usual, then links a program that runs
#         only the named unit test functions, in order (e.g. "SSFHTTPHdrUnitTest
#         SSFHTTPDUnitTest"; wip/httpd_plan.txt V04)
#
# Exit:   matches the unit suite's exit code (0 on success, non-zero on any failure).
#         In `all` mode, exits 0 only if every target passes.
#
# Env:    SSF_NINJA_JOBS   per-arch ninja parallelism. Defaults to 2 in `all`
#                          mode (so 7 arches × 2 jobs ~= 14 simultaneous compile
#                          processes, fine on a typical 8-core dev VM). Unset
#                          for single-arch invocations (ninja default).

set -eu

use_docker=0
if [ $# -ge 1 ] && [ "$1" = "--docker" ]; then
    use_docker=1
    shift
fi
ssffs_only=""
if [ $# -ge 1 ] && { [ "$1" = "--ssffs" ] || [ "$1" = "--ssffsr" ] || [ "$1" = "--nand" ]; }; then
    ssffs_only="$1"
    shift
fi
tests_only=""
if [ $# -ge 2 ] && [ -z "$ssffs_only" ] && [ "$1" = "--tests" ]; then
    tests_only=$(echo "$2" | tr -s ' ')
    case "$tests_only" in *[!A-Za-z0-9_\ ]*|"") echo "$0: bad --tests list" >&2; exit 64 ;; esac
    shift 2
fi

if [ $# -ne 1 ]; then
    echo "usage: $0 [--docker] [--ssffs|--ssffsr|--nand|--tests \"NAME ...\"] <arch|all>" >&2
    exit 64
fi

arch=$1
script_dir=$(cd -- "$(dirname -- "$0")" && pwd)
ut_dir=$(cd -- "$script_dir/../.." && pwd)
repo_root=$(cd -- "$ut_dir/.." && pwd)

if [ "$use_docker" = "1" ]; then
    image="ssf-cross:latest"
    if ! docker image inspect "$image" >/dev/null 2>&1; then
        echo "[run.sh] building image $image (one-time)..."
        docker build -t "$image" "$script_dir/docker"
    fi
    # Re-enter ourselves inside the container with the same arch arg.
    exec docker run --rm \
        -v "$repo_root":/work -w /work \
        "$image" \
        sh unittest/tools/cross-test/run.sh $ssffs_only ${tests_only:+--tests "$tests_only"} \
        "$arch"
fi

# --- inside the build environment from here on ---

# `all` mode: spawn every targets/*.env in parallel, capture per-arch logs,
# wait on every PID, print a pass/fail matrix. Wall time is dominated by the
# slowest arch (~5–10 min) instead of the sum of all arches.
if [ "$arch" = "all" ]; then
    cd "$ut_dir"
    mkdir -p build/cross/logs
    : "${SSF_NINJA_JOBS:=2}"
    export SSF_NINJA_JOBS
    pids=""
    for env in "$script_dir"/targets/*.env; do
        a=$(basename "$env" .env)
        log="build/cross/logs/$a.log"
        ( "$script_dir/run.sh" $ssffs_only ${tests_only:+--tests "$tests_only"} "$a" \
            >"$log" 2>&1 ) &
        pid=$!
        printf '[run.sh] === %s spawned (pid %d) -> %s ===\n' "$a" "$pid" "$log"
        pids="$pids $a:$pid"
    done
    overall=0
    summary=""
    for entry in $pids; do
        a=${entry%:*}
        pid=${entry#*:}
        if wait "$pid"; then
            printf '[run.sh] === %s PASS ===\n' "$a"
            summary="$summary
  $a  PASS"
        else
            printf '[run.sh] === %s FAIL (see build/cross/logs/%s.log) ===\n' "$a" "$a"
            summary="$summary
  $a  FAIL  (see build/cross/logs/$a.log)"
            overall=1
        fi
    done
    printf '\n=== cross-test matrix summary ===%s\n' "$summary"
    exit $overall
fi

target_env="$script_dir/targets/$arch.env"
if [ ! -f "$target_env" ]; then
    echo "[run.sh] no descriptor at $target_env" >&2
    exit 66
fi
# shellcheck disable=SC1090
. "$target_env"

ninja_file=$("$script_dir/gen-ninja.sh" "$arch")
echo "[run.sh] generated $ninja_file"

cd "$ut_dir"
if [ -n "$ssffs_only" ]; then
    m=${ssffs_only#--}
    ninja ${SSF_NINJA_JOBS:+-j "$SSF_NINJA_JOBS"} -f "$ninja_file" "ssf-$ARCH-${m}16" \
        "ssf-$ARCH-${m}1"
    for p in 16 1; do
        echo "[run.sh] running: $QEMU $ut_dir/ssf-$ARCH-$m$p"
        "$QEMU" "$ut_dir/ssf-$ARCH-$m$p"
    done
    exit 0
fi
ninja ${SSF_NINJA_JOBS:+-j "$SSF_NINJA_JOBS"} -f "$ninja_file"

if [ -n "$tests_only" ]; then
    # The main binary's objects (its link edge in the ninja file), less main.o, with a main that
    # calls just the named tests
    b="build/cross/$ARCH"
    objs=$(awk -v t="build ssf-$ARCH: link" 'index($0, t) == 1 {on = 1}
        on {print; if ($0 !~ /\$$/) exit}' "$ninja_file" | sed -e 's/^.*: link //' \
        -e 's/\$$//' -e "s|\\\$builddir|$b|g" | tr -s ' \n' '\n\n' | grep '\.o$' | \
        grep -v "^$b/main\.o$")
    [ -n "$objs" ] || { echo "[run.sh] no objects found for --tests" >&2; exit 70; }
    {
        echo '#include <stdio.h>'
        for t in $tests_only; do echo "void $t(void);"; done
        echo 'int main(void) {'
        for t in $tests_only; do
            printf '    printf("[run.sh] %s\\n"); fflush(stdout); %s();\n' "$t" "$t"
        done
        printf '    printf("[run.sh] all passed\\n"); return 0; }\n'
    } > "$b/tests_main.c"
    # shellcheck disable=SC2086
    "${TRIPLE}-gcc" $CFLAGS -c "$b/tests_main.c" -o "$b/tests_main.o"
    # shellcheck disable=SC2086
    "${TRIPLE}-gcc" "$b/tests_main.o" $objs -o "ssf-$ARCH-tests" $LDFLAGS
    echo "[run.sh] running: $QEMU $ut_dir/ssf-$ARCH-tests ($tests_only)"
    exec "$QEMU" "$ut_dir/ssf-$ARCH-tests"
fi

binary="$ut_dir/ssf-$ARCH"
if [ ! -x "$binary" ]; then
    echo "[run.sh] expected binary at $binary, not found" >&2
    exit 70
fi

echo "[run.sh] running: $QEMU $binary"
exec "$QEMU" "$binary"
