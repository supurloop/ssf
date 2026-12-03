#!/bin/bash
# SNTP client (ssfsntpc) interop regression set. Linux; needs chronyd (chrony), python3, gcc,
# ninja. Not part of the unit tests: it talks to real servers on loopback.
#
#   tools/sntpc-interop/run.sh               every row: a private chronyd and a scripted
#                                            responder, both on 127.0.0.1
#   tools/sntpc-interop/run.sh --public      also the rows against public NTP services (internet;
#                                            a few queries per run: not to be run in a loop)
#   tools/sntpc-interop/run.sh --self-test   builds a client without the origin check and checks
#                                            that exactly the wrong-origin rows fail
#   tools/sntpc-interop/run.sh --asan        build the driver against the ASan / UBSan objects
#   tools/sntpc-interop/run.sh --only TEXT   only the rows whose name contains TEXT
#   tools/sntpc-interop/run.sh --verbose     show what every row saw
#
# The chronyd started here runs unprivileged (-U), never touches the clock (-x), serves the host
# clock as stratum 8 on a loopback port, and is stopped at the end; the system's chronyd is not
# used or changed.
set -e
HERE=$(cd "$(dirname "$0")" && pwd); ROOT=$(cd "$HERE/../.." && pwd); cd "$ROOT"
SELF=""; ASAN=""; ONLY=(); VERB=(); PUB=()
while [ $# -gt 0 ]; do
  case $1 in
    --self-test) SELF=1 ;; --asan) ASAN=1 ;; --public) PUB=(--public) ;;
    --only) ONLY=(--only "$2"); shift ;; --verbose) VERB=(--verbose) ;;
    *) echo "usage: $0 [--self-test] [--asan] [--public] [--only TEXT] [--verbose]"; exit 2 ;;
  esac; shift
done
for c in chronyd python3 gcc ninja; do command -v $c > /dev/null || { echo "missing: $c"; exit 2; }; done
WORK=$(mktemp -d); trap 'rm -rf "$WORK"' EXIT
if [ -n "$ASAN" ]; then NJ=build-asan.ninja; OBJ=build-asan; F="-fsanitize=address,undefined"; else NJ=build.ninja; OBJ=build; F=""; fi
ninja -f $NJ > /dev/null
INC="-I. -I_net -I_opt -I_codec -I_fsm -I_struct -I_osal -I_debug -I_time -I_crypto -I_ecc -I_edc -I_storage -I_ui"
# Module objects only (build/ also holds cross and fuzz objects); ssfsntpc is built here so the
# self-test can break it
OBJS=$(find $OBJ -maxdepth 1 -name '*.o' ! -name main.o; find $OBJ/_* -name '*.o' ! -name ssfsntpc.o ! -name '*_ut.o')
sntpc(){ gcc -O1 $F $INC -c "$1" -o "$WORK/ssfsntpc.o"; }
link(){ gcc -O1 $F $INC "$2" "$WORK/ssfsntpc.o" $OBJS $F -o "$WORK/$1" -lm -lpthread; }
if [ -n "$SELF" ]; then
  # A client without the origin check (C4): every wrong-origin row must fail, nothing else
  sed 's|^    if (SSF_GETU64BE(&buf\[SSF_SNTPC_OFS_ORIGIN\]) != nonce) return SSF_SNTPC_REPLY_BAD_ORIGIN;$||' \
      _net/ssfsntpc.c > "$WORK/ssfsntpc_broken.c"
  ! cmp -s _net/ssfsntpc.c "$WORK/ssfsntpc_broken.c" || { echo "self-test: could not break the origin check"; exit 1; }
  sntpc "$WORK/ssfsntpc_broken.c"
  link sntpc_interop "$HERE/sntpc_interop.c"
  exec python3 "$HERE/interop.py" "$WORK" --expect-fail origin
fi
sntpc _net/ssfsntpc.c
link sntpc_interop "$HERE/sntpc_interop.c"
# The Example of ssfsntpc.md, extracted and pointed at the local chronyd (interop.py fills the port)
python3 "$HERE/docex.py" _net/ssfsntpc.md "$WORK"
link doc_example "$WORK/doc_example.c"
python3 "$HERE/interop.py" "$WORK" "${PUB[@]}" "${ONLY[@]}" "${VERB[@]}"
