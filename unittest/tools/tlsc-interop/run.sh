#!/bin/bash
# TLS client (ssftlsc) interop regression set. Linux; needs openssl, gnutls-serv (gnutls-utils),
# python3, gcc, ninja. Not part of the unit tests: it talks to real TLS servers.
#
#   unittest/tools/tlsc-interop/run.sh               local rows (s_server, gnutls-serv over loopback)
#   unittest/tools/tlsc-interop/run.sh --public      also test.mosquitto.org and two public X25519MLKEM768
#                                           sites (needs the internet; requests and caches the
#                                           broker's client certificates, see README.md)
#   unittest/tools/tlsc-interop/run.sh --aws         also AWS IoT Core (AWSPROV-V01); run aws-setup.sh first
#                                           and aws-teardown.sh after (see README.md)
#   unittest/tools/tlsc-interop/run.sh --self-test   builds a client with AES-128-CCM broken and checks that
#                                           exactly the CCM rows fail, then one with the X25519MLKEM768
#                                           secret in the wrong order and checks that exactly the rows
#                                           negotiating it fail (the harness can see failures)
#   unittest/tools/tlsc-interop/run.sh --asan        build the drivers against the ASan / UBSan objects
#   unittest/tools/tlsc-interop/run.sh --only TEXT   only the rows whose name contains TEXT
set -e
HERE=$(cd "$(dirname "$0")" && pwd); ROOT=$(cd "$HERE/../.." && pwd); cd "$ROOT"
PUBLIC=""; AWS=""; SELF=""; ASAN=""; ONLY=()
while [ $# -gt 0 ]; do
  case $1 in
    --public) PUBLIC=--public ;; --aws) AWS=--aws ;; --self-test) SELF=1 ;; --asan) ASAN=1 ;;
    --only) ONLY=(--only "$2"); shift ;;
    *) echo "usage: $0 [--public] [--aws] [--self-test] [--asan] [--only TEXT]"; exit 2 ;;
  esac; shift
done
for c in openssl gnutls-serv python3 gcc ninja; do command -v $c > /dev/null || { echo "missing: $c"; exit 2; }; done
WORK=$(mktemp -d); trap 'rm -rf "$WORK"' EXIT
if [ -n "$ASAN" ]; then NJ=build-asan.ninja; OBJ=build-asan; F="-fsanitize=address,undefined"; else NJ=build.ninja; OBJ=build; F=""; fi
ninja -f $NJ > /dev/null
INC="-I.. -I../_net -I../_opt -I../_codec -I../_fsm -I../_struct -I../_osal -I../_debug -I../_time -I../_crypto -I../_ecc -I../_edc -I../_storage -I../_ui"
# Module objects only: build/ also holds cross (arm, cross) and fuzz objects
OBJS=$(find $OBJ -maxdepth 1 -name '*.o' ! -name main.o; find $OBJ/_* -name '*.o' ! -name ssftlsc.o ! -name '*_ut.o')
build(){ # name ssftlsc.c-source extra-defines (the driver gets them too: they may size the session)
  gcc -O1 $F $INC $3 -c "$2" -o "$WORK/$1_tlsc.o"
  gcc -O1 $F $INC $3 "$HERE/tlsc_interop.c" "$WORK/$1_tlsc.o" $OBJS $F -o "$WORK/$1" -lm -lpthread; }
builds(){ # ssftlsc.c-source: the default client (X25519MLKEM768 policy 1), KeyUpdate every 3, policy 0, 2
  build tlsc_interop "$1" ""
  build tlsc_interop_ku3 "$1" "-DSSF_TLSC_CONFIG_KEY_UPDATE_RECORDS=3"
  build tlsc_interop_pq0 "$1" "-DSSF_TLSC_CONFIG_X25519MLKEM768=0"
  build tlsc_interop_pq2 "$1" "-DSSF_TLSC_CONFIG_X25519MLKEM768=2"; }
builds ../_net/ssftlsc.c
"$HERE/gen-certs.sh" "$WORK/certs"
if [ -n "$PUBLIC" ]; then "$HERE/public-certs.sh"; fi
if [ -n "$AWS" ] && [ ! -f "${SSF_AWS_DIR:-$HERE/.cache/aws}/endpoint.txt" ]; then
  echo "--aws: run unittest/tools/tlsc-interop/aws-setup.sh first"; exit 2
fi
if [ -n "$SELF" ]; then
  # A client whose AES-128-CCM key is the wrong length: every CCM row must fail, nothing else
  sed 's|^    case SSF_TLS_CS_AES_128_CCM_SHA256:$|&\n        s->hash = SSF_HMAC_HASH_SHA256; s->hashLen = 32; s->keyLen = 32; break;|' \
      ../_net/ssftlsc.c > "$WORK/ssftlsc_ccm_broken.c"
  ! cmp -s ../_net/ssftlsc.c "$WORK/ssftlsc_ccm_broken.c" || { echo "self-test: could not break CCM"; exit 1; }
  build tlsc_interop "$WORK/ssftlsc_ccm_broken.c" "-I../_net"
  python3 "$HERE/interop.py" "$WORK" "$WORK/certs" --only matrix --expect-fail 0x1304 || exit 1
  # Clients whose X25519MLKEM768 secret is X25519 || K, not K || X25519 (RFC 10024 4.3): every row
  # that negotiates the hybrid must fail, every other row pass
  python3 -I "$HERE/break_order.py" ../_net/ssftlsc.c "$WORK/ssftlsc_order_broken.c" || exit 1
  builds "$WORK/ssftlsc_order_broken.c"
  exec python3 "$HERE/interop.py" "$WORK" "$WORK/certs" --expect-fail-group 0x11ec
fi
python3 "$HERE/interop.py" "$WORK" "$WORK/certs" $PUBLIC $AWS "${ONLY[@]}"
