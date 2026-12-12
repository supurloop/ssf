#!/bin/bash
# HTTP/1.1 server (ssfhttpd) interop regression set. Linux; needs curl, python3, gcc, ninja, and
# firefox for the browser rows (skipped, exit status 2, without it). Not part of the unit tests:
# real clients talk to the server over loopback.
#
#   unittest/tools/httpd-interop/run.sh               every row
#   unittest/tools/httpd-interop/run.sh --asan        build the drivers against the ASan / UBSan objects
#   unittest/tools/httpd-interop/run.sh --only TEXT   only the rows whose name contains TEXT
#   unittest/tools/httpd-interop/run.sh --verbose     show what every row saw
set -e
HERE=$(cd "$(dirname "$0")" && pwd); ROOT=$(cd "$HERE/../.." && pwd); cd "$ROOT"
ASAN=""; ONLY=(); VERB=()
while [ $# -gt 0 ]; do
  case $1 in
    --asan) ASAN=1 ;; --only) ONLY=(--only "$2"); shift ;; --verbose) VERB=(--verbose) ;;
    *) echo "usage: $0 [--asan] [--only TEXT] [--verbose]"; exit 2 ;;
  esac; shift
done
for c in curl python3 gcc ninja; do command -v $c > /dev/null || { echo "missing: $c"; exit 2; }; done
WORK=$(mktemp -d); trap 'rm -rf "$WORK"' EXIT
if [ -n "$ASAN" ]; then NJ=build-asan.ninja; OBJ=build-asan; F="-fsanitize=address,undefined"; else NJ=build.ninja; OBJ=build; F=""; fi
ninja -f $NJ > /dev/null
INC="-I.. -I../_net -I../_opt -I../_codec -I../_fsm -I../_struct -I../_osal -I../_debug -I../_time -I../_crypto -I../_ecc -I../_edc -I../_storage -I../_ui"
# Module objects only (build/ also holds cross and fuzz objects)
OBJS=$(find $OBJ -maxdepth 1 -name '*.o' ! -name main.o; find $OBJ/_* -name '*.o' ! -name '*_ut.o')
link(){ gcc -O1 $F $INC -I"$WORK" "$2" "${@:3}" $OBJS $F -o "$WORK/$1" -lm -lpthread; }
# The browser page, as an application would serve it: www/ through tools/statictable
python3 ../tools/statictable/statictable.py --both --name www -o "$WORK/www.c" "$HERE/www" > /dev/null
link httpd_interop "$HERE/httpd_interop.c" "$WORK/www.c"
# ssfhttpc against ssfhttpd: the client set's driver
link httpc_interop "$HERE/../httpc-interop/httpc_interop.c"
python3 "$HERE/interop.py" "$WORK" "${ONLY[@]}" "${VERB[@]}"
