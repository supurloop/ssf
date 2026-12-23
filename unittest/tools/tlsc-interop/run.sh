#!/bin/bash
# TLS client (ssftlsc) interop regression set. Linux; needs openssl and its
# headers, gnutls-serv (gnutls-utils), python3, gcc, ninja. Not part of the unit tests: it talks to
# real TLS servers.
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
#                                           negotiating it fail, then one whose ML-DSA context string is
#                                           not empty and checks that exactly the rows signed with
#                                           ML-DSA fail (the harness can see failures)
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
OBJS=$(find $OBJ -maxdepth 1 -name '*.o' ! -name main.o; find $OBJ/_* -name '*.o' ! -name ssftlsc.o ! -name ssftlsrec.o \
       ! -name '*_ut.o')
REC=../_net/ssftlsrec.c   # The record layer under every client: it holds the ML-DSA verify
build(){ # name ssftlsc.c-source extra-defines (the driver gets them too: they may size the session)
  gcc -O1 $F $INC $3 -c "$2" -o "$WORK/$1_tlsc.o"
  gcc -O1 $F $INC $3 -c "$REC" -o "$WORK/$1_rec.o"
  gcc -O1 $F $INC $3 "$HERE/tlsc_interop.c" "$WORK/$1_tlsc.o" "$WORK/$1_rec.o" $OBJS $F -o "$WORK/$1" -lm -lpthread; }
# Every module whose code or types follow the ML-DSA sets is compiled again with them
MLSRC="../_crypto/ssfmldsa.c ../_codec/ssfx509.c ../_codec/ssfx509sig.c ../_codec/ssfpkey.c ../_crypto/ssfcms.c"
MLOBJS=$(for o in $OBJS; do case $o in */ssfmldsa.o|*/ssfx509.o|*/ssfx509sig.o|*/ssfpkey.o|*/ssfcms.o) ;; *) echo $o ;; esac; done)
mkdir "$WORK/optml"   # ssfmldsa_opt.h with every set on, found before ../_opt
sed 's/^#define \(SSF_MLDSA_CONFIG_ENABLE_[468][457]\) .*/#define \1 (1u)/' ../_opt/ssfmldsa_opt.h \
    > "$WORK/optml/ssfmldsa_opt.h"
[ "$(grep -c '^#define SSF_MLDSA_CONFIG_ENABLE_[468][457] (1u)$' "$WORK/optml/ssfmldsa_opt.h")" = 3 ] ||
  { echo "could not enable the ML-DSA sets"; exit 1; }
mlbuild(){ # name ssftlsc.c-source extra-defines: a client with all three ML-DSA sets
  local d="-I$WORK/optml $3" o="" c
  for c in $MLSRC "$REC" "$2"; do
    gcc -O1 $F $d $INC -c "$c" -o "$WORK/$1_$(basename "$c" .c).o"; o="$o $WORK/$1_$(basename "$c" .c).o"
  done
  gcc -O1 $F $d $INC "$HERE/tlsc_interop.c" $o $MLOBJS $F -o "$WORK/$1" -lm -lpthread; }
builds(){ # ssftlsc.c-source: the default client (policy 1), KeyUpdate every 3, policy 0 (no hybrid), 2
  # (PQ-only), the SecP256r1MLKEM768 and SecP384r1MLKEM1024 shares, SSF_TLSC_CONFIG_MLDSA 0 and 1, all
  # ML-DSA sets, and those with a 24000-byte handshake message limit
  build tlsc_interop "$1" ""
  build tlsc_interop_ku3 "$1" "-DSSF_TLSC_CONFIG_KEY_UPDATE_RECORDS=3"
  build tlsc_interop_pq0 "$1" "-DSSF_TLSC_CONFIG_GROUP_X25519MLKEM768=0 -DSSF_TLSC_CONFIG_GROUP_SECP256R1MLKEM768=0 -DSSF_TLSC_CONFIG_GROUP_SECP384R1MLKEM1024=0"
  build tlsc_interop_pq2 "$1" "-DSSF_TLSC_CONFIG_PQ_ONLY=1"
  build tlsc_interop_h256 "$1" "-DSSF_TLSC_CONFIG_GROUP_X25519MLKEM768=1 -DSSF_TLSC_CONFIG_GROUP_SECP256R1MLKEM768=2"
  build tlsc_interop_h384 "$1" "-DSSF_TLSC_CONFIG_GROUP_X25519MLKEM768=1 -DSSF_TLSC_CONFIG_GROUP_SECP384R1MLKEM1024=2"
  build tlsc_interop_ml0 "$1" "-DSSF_TLSC_CONFIG_MLDSA=0"
  build tlsc_interop_ml1 "$1" "-DSSF_TLSC_CONFIG_MLDSA=1"
  mlbuild tlsc_interop_ml "$1" ""
  mlbuild tlsc_interop_mlbig "$1" "-DSSF_TLSC_CONFIG_MAX_HANDSHAKE_MSG=24000"; }
builds ../_net/ssftlsc.c
gcc -Wall -Wextra -O1 "$HERE/stateless_server.c" -o "$WORK/stateless_server" -lssl -lcrypto
"$HERE/gen-certs.sh" "$WORK/certs"
if [ -n "$PUBLIC" ]; then "$HERE/public-certs.sh"; fi
if [ -n "$AWS" ] && [ ! -f "${SSF_AWS_DIR:-$HERE/.cache/aws}/endpoint.txt" ]; then
  echo "--aws: run unittest/tools/tlsc-interop/aws-setup.sh first"; exit 2
fi
if [ -n "$SELF" ]; then
  # A client whose AES-128-CCM key is the wrong length: every CCM row must fail, nothing else
  sed 's|^    case SSF_TLS_CS_AES_128_CCM_SHA256:$|&\n        s->rec.hash = SSF_HMAC_HASH_SHA256; s->rec.hashLen = 32; s->rec.keyLen = 32; break;|' \
      ../_net/ssftlsc.c > "$WORK/ssftlsc_ccm_broken.c"
  ! cmp -s ../_net/ssftlsc.c "$WORK/ssftlsc_ccm_broken.c" || { echo "self-test: could not break CCM"; exit 1; }
  build tlsc_interop "$WORK/ssftlsc_ccm_broken.c" "-I../_net"
  python3 "$HERE/interop.py" "$WORK" "$WORK/certs" --only matrix --expect-fail 0x1304 || exit 1
  # Clients with each hybrid's secret in the wrong order (RFC 10024 4.3: K || X25519 for
  # X25519MLKEM768, ECDHE || K for the others): every row that negotiates a hybrid must fail,
  # every other row pass
  python3 -I "$HERE/break_order.py" ../_net/ssftlsc.c "$WORK/ssftlsc_order_broken.c" || exit 1
  builds "$WORK/ssftlsc_order_broken.c"
  python3 "$HERE/interop.py" "$WORK" "$WORK/certs" --expect-fail-group 0x11ec,0x11eb,0x11ed || exit 1
  # Clients that sign and verify ML-DSA with a context string of one byte, not the empty one
  # (draft-ietf-tls-mldsa 3): every row where either side signs with ML-DSA must fail, every other pass
  for c in ssftlsc:2 ssftlsrec:1; do   # file:places: two signers in the client, one verify below it
    sed 's|contentLen, NULL, 0, sig|contentLen, (const uint8_t *)"x", 1, sig|' \
        "../_net/${c%:*}.c" > "$WORK/${c%:*}_ctx_broken.c"
    [ "$(grep -c '(const uint8_t \*)"x", 1, ' "$WORK/${c%:*}_ctx_broken.c")" = "${c#*:}" ] ||
      { echo "self-test: could not break the ML-DSA context in ${c%:*}.c"; exit 1; }
  done
  REC="$WORK/ssftlsrec_ctx_broken.c"
  builds "$WORK/ssftlsc_ctx_broken.c"
  exec python3 "$HERE/interop.py" "$WORK" "$WORK/certs" --expect-fail-scheme mldsa
fi
python3 "$HERE/interop.py" "$WORK" "$WORK/certs" $PUBLIC $AWS "${ONLY[@]}"
