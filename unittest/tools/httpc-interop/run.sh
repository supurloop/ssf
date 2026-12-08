#!/bin/bash
# HTTP/1.1 client (ssfhttpc) interop regression set. Linux; needs openssl, gnutls-serv
# (gnutls-utils), python3, gcc, ninja. Not part of the unit tests: it talks to real servers.
#
#   unittest/tools/httpc-interop/run.sh               every local row, servers on loopback
#   unittest/tools/httpc-interop/run.sh --public      also public services (needs the internet and curl;
#                                            unreachable ones are SKIPPED, exit status 2)
#   unittest/tools/httpc-interop/run.sh --self-test   builds a client whose chunked decoder refuses trailer
#                                            fields and checks that exactly the trailer rows fail
#   unittest/tools/httpc-interop/run.sh --asan        build the drivers against the ASan / UBSan objects
#   unittest/tools/httpc-interop/run.sh --only TEXT   only the rows whose name contains TEXT
#   unittest/tools/httpc-interop/run.sh --verbose     show what every row saw
set -e
HERE=$(cd "$(dirname "$0")" && pwd); ROOT=$(cd "$HERE/../.." && pwd); cd "$ROOT"
SELF=""; ASAN=""; ONLY=(); VERB=(); PUBLIC=()
while [ $# -gt 0 ]; do
  case $1 in
    --public) PUBLIC=(--public) ;; --self-test) SELF=1 ;; --asan) ASAN=1 ;;
    --only) ONLY=(--only "$2"); shift ;; --verbose) VERB=(--verbose) ;;
    *) echo "usage: $0 [--public] [--self-test] [--asan] [--only TEXT] [--verbose]"; exit 2 ;;
  esac; shift
done
for c in openssl gnutls-serv python3 gcc ninja; do command -v $c > /dev/null || { echo "missing: $c"; exit 2; }; done
[ ${#PUBLIC[@]} -eq 0 ] || command -v curl > /dev/null || { echo "missing: curl"; exit 2; }
WORK=$(mktemp -d); trap 'rm -rf "$WORK"' EXIT
if [ -n "$ASAN" ]; then NJ=build-asan.ninja; OBJ=build-asan; F="-fsanitize=address,undefined"; else NJ=build.ninja; OBJ=build; F=""; fi
ninja -f $NJ > /dev/null
INC="-I.. -I../_net -I../_opt -I../_codec -I../_fsm -I../_struct -I../_osal -I../_debug -I../_time -I../_crypto -I../_ecc -I../_edc -I../_storage -I../_ui"
# Module objects only (build/ also holds cross and fuzz objects); ssfhttphdr is built here so
# the self-test can break it
OBJS=$(find $OBJ -maxdepth 1 -name '*.o' ! -name main.o; find $OBJ/_* -name '*.o' ! -name ssfhttphdr.o ! -name '*_ut.o')
hdr(){ gcc -O1 $F $INC -I../_net -c "$1" -o "$WORK/ssfhttphdr.o"; }
link(){ gcc -O1 $F $INC "$2" "$WORK/ssfhttphdr.o" $OBJS $F -o "$WORK/$1" -lm -lpthread; }
"$HERE/../tlsc-interop/gen-certs.sh" "$WORK/certs"
if [ -n "$SELF" ]; then
  # A chunked decoder that refuses any trailer field: every trailer row must fail, nothing else
  sed 's|^            else if (_SSFHTTPHdrIsTChar(c)) dec->state = SSF_HTTP_HDR_CK_TRAILER_NAME;$|            else if (_SSFHTTPHdrIsTChar(c)) dec->state = SSF_HTTP_HDR_CK_MALFORMED;|' \
      ../_net/ssfhttphdr.c > "$WORK/ssfhttphdr_broken.c"
  ! cmp -s ../_net/ssfhttphdr.c "$WORK/ssfhttphdr_broken.c" || { echo "self-test: could not break trailers"; exit 1; }
  hdr "$WORK/ssfhttphdr_broken.c"
  link httpc_interop "$HERE/httpc_interop.c"
  exec python3 "$HERE/interop.py" "$WORK" "$WORK/certs" --expect-fail trailer
fi
hdr ../_net/ssfhttphdr.c
link httpc_interop "$HERE/httpc_interop.c"
# The TLS examples of ssfhttpc.md, extracted and wrapped to run against the local servers
python3 "$HERE/docex.py" ../docs/_net/ssfhttpc.md "$WORK/certs" "$WORK"
link doc_open "$WORK/doc_open.c"
link doc_mtls "$WORK/doc_mtls.c"
python3 "$HERE/interop.py" "$WORK" "$WORK/certs" "${PUBLIC[@]}" "${ONLY[@]}" "${VERB[@]}"
