#!/bin/sh
# Cost of an ML-DSA handshake in the TLS client (ssftlsc): executed instructions of each crypto
# step of one mutual-TLS handshake per parameter set, Thumb-2 (armv7-a, gcc -Os), under qemu-arm.
# The figures of the ML-DSA cost table in unittest/tools/tlsc-interop/README.md
# (wip/mldsa_plan.txt 16).
#
#   unittest/tools/tlsc-interop/mldsa-cost.sh [RUNS]
#
# Builds the working tree for arm-linux-gnueabihf with all three ML-DSA sets, once with the
# compact Keccak permutation and once with the fast one (SSF_SHA3_CONFIG_FAST_PERMUTATION 0 / 1),
# under unittest/build/mldsa-cost/; nothing in the tree is changed. mldsa_cost.c replays the unit
# test's handshake trace of each set (the server's leaf and intermediate under a root, all of the
# set; a CertificateRequest) and marks each pollOpen() with the handshake state it starts in.
# qemu-arm writes one trace line per instruction; the lines after each marker are counted. With
# the whole server flight already received, a crypto step runs in the call that completes the
# message that triggers it, so the calls counted are:
#
#   sh      the ServerHello: the X25519 key exchange and the handshake keys (for comparison)
#   cert    EncryptedExtensions, CertificateRequest and Certificate decrypted and parsed, and the
#           chain verified: three ML-DSA verifications (leaf, intermediate, and the trust
#           anchor's own signature) and the X.509 parsing
#   cv      the server's CertificateVerify: one ML-DSA verification
#   fin     the server's Finished and the client's Certificate, CertificateVerify and Finished,
#           the client key given as its seed. Its signature (SSFMLDSASignFromSeed()) is hedged,
#           so the number of attempts and with it the count differs from run to run: RUNS runs
#           (default 5) are made and the median, smallest and largest printed.
#   sign    fin less the same call with no client key (an empty Certificate): the client
#           signature with what sending the client's flight adds (median, smallest, largest).
#
set -eu
R=$(cd -- "$(dirname -- "$0")/../../.." && pwd)
T=$R/unittest/tools/tlsc-interop
B=$R/unittest/build/mldsa-cost
runs=${1:-5}
acc=${ARM_CC:-arm-linux-gnueabihf-gcc}; qemu=${QEMU:-qemu-arm-static}
command -v "$acc" > /dev/null || { echo "$0: missing $acc" >&2; exit 2; }
command -v "$qemu" > /dev/null || { echo "$0: missing $qemu" >&2; exit 2; }

# Option headers that shadow the tree's: every ML-DSA set on, the Keccak form from -DFASTSEL
mkdir -p "$B/inc"
sed 's/^\(#define SSF_MLDSA_CONFIG_ENABLE_[0-9]*  *\)([01]u)/\1(1u)/' "$R/_opt/ssfmldsa_opt.h" \
    > "$B/inc/ssfmldsa_opt.h"
sed 's/^\(#define SSF_SHA3_CONFIG_FAST_PERMUTATION  *\)([01]u)/\1(FASTSEL)/' \
    "$R/_opt/ssfsha3_opt.h" > "$B/inc/ssfsha3_opt.h"
[ "$(grep -c '^#define SSF_MLDSA_CONFIG_ENABLE_[0-9]* *(1u)' "$B/inc/ssfmldsa_opt.h")" = 3 ] ||
    { echo "$0: ssfmldsa_opt.h not rewritten" >&2; exit 2; }
grep -q 'FASTSEL' "$B/inc/ssfsha3_opt.h" || { echo "$0: ssfsha3_opt.h not rewritten" >&2; exit 2; }
INC="-I$B/inc -I$R"
for d in _time _codec _crypto _ecc _edc _fsm _debug _storage _struct _ui _osal _opt _net; do
    INC="$INC -I$R/$d"
done
INC="$INC -I$R/unittest/_net"
CF="-march=armv7-a+fp -mthumb -Os -DSSF_CONFIG_HAVE_OPENSSL=0 -w"

for fast in 0u 1u; do
    if [ "$fast" = 1u ]; then form=fast; else form=compact; fi
    d=$B/$form; mkdir -p "$d"
    # The library: every module source the Linux unit-test build lists
    objs=""
    for src in $(sed -n 's/^build .*: *cc_obj  *\(\.\.\/[^ ]*\.c\)$/\1/p' "$R/unittest/build-linux.ninja" |
                 sort -u); do
        o=$d/$(echo "$src" | tr '/.' '__').o
        "$acc" $CF -DFASTSEL=$fast $INC -c "$R/unittest/$src" -o "$o" &
        objs="$objs $o"
    done
    wait
    "$acc" $CF -DFASTSEL=$fast $INC "$T/mldsa_cost.c" $objs -o "$d/mldsa_cost" -lm -lpthread \
        -static
    # Marker addresses as the trace prints them: hex without leading zeros, with bit 0 (Thumb)
    # clear and set, since the tools differ on it
    "${acc%gcc}nm" "$d/mldsa_cost" | awk '$3 ~ /^MldsaCost(Mark[0-9]+|End)$/ {print $1, $3}' |
        while read -r a n; do
            printf '%x %s\n%x %s\n' $((0x$a & ~1)) "$n" $((0x$a | 1)) "$n"
        done > "$d/marks.txt"
    for set in 44 65 87; do
        : > "$d/fin_$set.txt"
        i=-1
        while [ "$i" -lt "$runs" ]; do
            if [ "$i" -lt 0 ]; then arg=nokey; else arg=""; fi
            states=$("$qemu" "$d/mldsa_cost" $set $arg | sed -n 's/^states //p')
            [ -n "$states" ] || { echo "$0: $form mldsa$set did not run" >&2; exit 1; }
            "$qemu" -one-insn-per-tb -d exec,nochain -D /dev/stdout "$d/mldsa_cost" $set $arg |
                awk -v marks="$d/marks.txt" -v states="$states" '
                    BEGIN {
                        while ((getline line < marks) > 0) {
                            split(line, f, " ")
                            st = f[2]; sub(/^MldsaCostMark/, "", st)
                            if (f[2] == "MldsaCostEnd") st = -2
                            mark[f[1]] = st + 0
                        }
                        n = split(states, kv, " ")
                        for (j = 1; j <= n; j++) { split(kv[j], p, "="); name[p[2]] = p[1] }
                        cur = -1
                    }
                    /^Trace/ {
                        split($0, f, "/"); a = f[2]; sub(/^0+/, "", a)
                        if (a in mark) { cur = mark[a]; next }
                        if (cur >= 0) count[cur]++
                    }
                    END { for (s in name) printf "%s %d\n", name[s], count[s] }' > "$d/run_$set.txt"
            [ "$(awk '$2 > 0' "$d/run_$set.txt" | wc -l)" = 4 ] ||
                { echo "$0: $form mldsa$set: a call was not counted" >&2; exit 1; }
            if [ "$i" -lt 0 ]; then
                nokey=$(awk '$1 == "fin" {print $2}' "$d/run_$set.txt")
            else
                awk '$1 == "fin" {print $2}' "$d/run_$set.txt" >> "$d/fin_$set.txt"
            fi
            i=$((i + 1))
        done
        for call in sh cert cv; do
            echo "$form mldsa$set $call $(awk -v c=$call '$1 == c {print $2}' "$d/run_$set.txt")"
        done
        sort -n "$d/fin_$set.txt" | awk -v f="$form" -v s="$set" -v k="$nokey" '{v[NR] = $1}
            END {m = v[int((NR + 1) / 2)]
                 print f, "mldsa" s, "fin", m, v[1], v[NR]
                 print f, "mldsa" s, "sign", m - k, v[1] - k, v[NR] - k}'
    done
done
