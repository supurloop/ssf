#!/bin/bash
# TLS 1.3 server (ssftlsd) interop regression set. Linux; needs openssl (3.5 or later, for
# ML-KEM and ML-DSA), curl, python3, gcc and ninja. Not part of the unit tests: real clients
# talk to ssfhttpd over ssftlsd on loopback.
#
#   unittest/tools/tlsd-interop/run.sh               every row
#   unittest/tools/tlsd-interop/run.sh --asan        build the driver against the ASan / UBSan objects
#   unittest/tools/tlsd-interop/run.sh --only TEXT   only the rows whose name contains TEXT
#   unittest/tools/tlsd-interop/run.sh --verbose     show what every row saw
#   unittest/tools/tlsd-interop/run.sh --self-test   against a server that signs with the wrong
#                                                    context: every row that completes a handshake
#                                                    must fail, only the refusals pass
set -e
HERE=$(cd "$(dirname "$0")" && pwd); ROOT=$(cd "$HERE/../.." && pwd); cd "$ROOT"
ASAN=""; ONLY=(); VERB=(); SELF=""
while [ $# -gt 0 ]; do
  case $1 in
    --asan) ASAN=1 ;; --only) ONLY=(--only "$2"); shift ;; --verbose) VERB=(--verbose) ;;
    --self-test) SELF=1 ;;
    *) echo "usage: $0 [--asan] [--only TEXT] [--verbose] [--self-test]"; exit 2 ;;
  esac; shift
done
for c in openssl curl python3 gcc ninja; do command -v $c > /dev/null || { echo "missing: $c"; exit 2; }; done
WORK=$(mktemp -d); trap 'rm -rf "$WORK"' EXIT
if [ -n "$ASAN" ]; then NJ=build-asan.ninja; OBJ=build-asan; F="-fsanitize=address,undefined"; else NJ=build.ninja; OBJ=build; F=""; fi
ninja -f $NJ > /dev/null
INC="-I.. -I../_net -I../_opt -I../_codec -I../_fsm -I../_struct -I../_osal -I../_debug -I../_time -I../_crypto -I../_ecc -I../_edc -I../_storage -I../_ui"
# Module objects only (build/ also holds cross and fuzz objects)
OBJS=$(find $OBJ -maxdepth 1 -name '*.o' ! -name main.o; find $OBJ/_* -name '*.o' ! -name '*_ut.o')
# The client set's certificates: fresh CAs, leaves and keys for every key type
"$HERE/../tlsc-interop/gen-certs.sh" "$WORK/certs" > /dev/null 2>&1
if [ -n "$SELF" ]; then
  # ssftlsd compiled as the build compiles it, but with the server's CertificateVerify context
  # string changed, in place of the build's object
  sed 's/"TLS 1.3, server CertificateVerify"/"TLS 1.3, server CertificateVerifx"/' \
      ../_net/ssftlsd.c > "$WORK/ssftlsd.c"
  [ "$(grep -c 'CertificateVerifx' "$WORK/ssftlsd.c")" = 1 ] ||
    { echo "self-test: could not break the context string"; exit 1; }
  CMD=$(ninja -f $NJ -t commands $OBJ/_net/ssftlsd.o | tail -1)
  CMD=$(echo "$CMD" | sed "s#[^ ]*_net/ssftlsd\.c#$WORK/ssftlsd.c#; s#-o [^ ]*#-o $WORK/ssftlsd.o#; s#-MF [^ ]*##; s#-MM\?D##")
  eval "$CMD"
  OBJS="$(echo "$OBJS" | grep -v '/_net/ssftlsd\.o$') $WORK/ssftlsd.o"
  gcc -O1 $F $INC "$HERE/tlsd_interop.c" $OBJS $F -o "$WORK/tlsd_interop" -lm -lpthread
  exec python3 "$HERE/interop.py" "$WORK" "$WORK/certs" "${ONLY[@]}" "${VERB[@]}" --broken-server
fi
gcc -O1 $F $INC "$HERE/tlsd_interop.c" $OBJS $F -o "$WORK/tlsd_interop" -lm -lpthread
python3 "$HERE/interop.py" "$WORK" "$WORK/certs" "${ONLY[@]}" "${VERB[@]}"
