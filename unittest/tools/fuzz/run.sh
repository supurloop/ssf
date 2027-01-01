#!/bin/sh
# Build + run libFuzzer harnesses: AES-CTR and ECDSA verify (differential against OpenSSL), the
# UTF-8 codec (self-consistency: decode, validate, count and re-encode must agree), and the AWS
# provisioning parsers, credentials decoder and RegisterThing builder (awsprov: no OpenSSL side;
# each result is checked against the rules the module documents), the RFC 3986 URI module
# (uri: parse, HTTP split, resolution, dot removal and percent codec checked for consistency), and
# the HTTP head codec (httphdr: response head parser, Content-Length and Transfer-Encoding against
# independent oracles, chunked decoder against a reference at seeded splits), and the HTTP client
# (httpc: a GET driven by a hostile server over a mock transport, checked against the client's
# documented behaviour), and the HTTP server (httpd: hostile clients on several connections over
# mock transports, every response stream checked for RFC 9112 framing, every request id for one
# doneFn call, and progress), and the SNTP client (sntpc: the reply parser against an exact
# reference, and the client driven by hostile datagram sequences over a mock transport), the MQTT
# codec (mqttpkt: framer and decoders against references from the spec, string rules, and the
# PUBLISH, CONNECT and SUBSCRIBE encoders against reference encodings), and the MQTT client
# (mqttc: a session driven by a hostile broker over a mock transport, checked against the
# client's documented behaviour), and ML-DSA (mldsa: valid keys and signatures damaged by the
# fuzzer, verified by SSF and OpenSSL; signatures from fuzzed seeds compared byte for byte; the
# secret-key check against the fields that changed; needs OpenSSL 3.5 or later in the image),
# and SLH-DSA (slhdsa: OpenSSL-made keys and signatures damaged by the fuzzer, verified by SSF's
# one-shot and stream calls and by OpenSSL; the stream with fuzzed chunking and a key or R
# changed at End; needs OpenSSL 3.5 or later), and ML-KEM (mlkem: damaged ciphertexts and keys
# decapsulated and checked by SSF and OpenSSL and against the FIPS 203 key checks; needs OpenSSL
# 3.5 or later), LMS / HSS (lms: the RFC 8554 / 9858 vectors damaged; one-shot and stream must
# pass exactly the undamaged ones), the ASN.1 DER decoder (asn1: every element decoded by every
# decoder and re-encoded to the same bytes), X.509 (x509: parsed certificates against OpenSSL;
# a damaged chain verifies only with a genuine leaf and intermediate), and CMS (cms: damaged
# SignedData verifies only with the genuine signer, signed attributes and content; the stream
# agrees with VerifyDigest), and the TLS server (tlsd: a hostile client's first flight into an
# accepted child; the server answers with nothing or one known fatal alert and ends in a valid
# state), and the flash file system and record log (ssffs, ssffsr: raw, CRC-forged and
# accidentally damaged images through every call; an access outside the volume or memory, or on
# a damaged image any SSF assertion or a call past 2 s, aborts; on a crafted one assertions and
# time-outs are allowed and counted), and the TLV codec and INI parser (tlv, in both of its field
# modes, and ini: each against a reader written from the module's page).
# Each harness compares SSF against OpenSSL on the same input; any divergence
# (one accepts, the other rejects, or outputs differ) aborts. ASan + UBSan also
# instrument both sides, so memory bugs and UB on adversarial inputs surface.
#
# Usage:  unittest/tools/fuzz/run.sh [<harness>] [<seconds>]
#         <harness> ∈ aes_ctr | ecdsa_verify | utf8 | awsprov | uri | httphdr | httpc | httpd |
#                     sntpc | mqttpkt | mqttc | mldsa | slhdsa | mlkem | lms | asn1 | x509 |
#                     cms | tlsd | ssffs | ssffsr | tlv | ini | all
#                     (default: all)
#         <seconds> — wall-clock budget per harness  (default: 60)
#         run.sh controls [<seconds>]: each patch in tools/fuzz/controls/ breaks one check in a
#         copy of ssffs.c or ssffsr.c; the harness must abort as the patch's Expect line says
#         within <seconds> (default 120). A patch that does not apply with no fuzz is missed
#         too. Exits 1 if any control is missed.
#         FUZZ_FS_DEFS adds defines to the ssffs and ssffsr builds, for example
#         FUZZ_FS_DEFS="-DSSF_FS_PROGRAM_UNIT=16u -DSSF_FSR_PROGRAM_UNIT=16u" for program unit 16.
#
#         FUZZ_NATIVE=1 builds and runs on this host, with its own clang (libFuzzer, ASan and UBSan
#         runtimes included) and OpenSSL headers, and uses no container and no network. The
#         compiler's own files go to TMPDIR: set it to a disk if /tmp is RAM and small.
#
# Otherwise runs inside a gcc:latest Docker container with clang + libssl-dev installed
# on the fly. macOS-arm64 host can't run libFuzzer natively (same dyld init
# race that affects ASan there), so Docker is the supported path. podman's docker CLI works
# too; on a host with SELinux enforcing the repository is mounted with the :z label.
#
# Output: seed-corpus dirs under unittest/tools/fuzz/seed_*; per-run output under
# unittest/build/fuzz/<harness>/. A divergence aborts immediately and writes the
# triggering input to build/fuzz/<harness>/crash-* per libFuzzer convention.

set -eu

harness=${1:-all}
seconds=${2:-60}
if [ "$harness" = "controls" ]; then seconds=${2:-120}; fi

if [ "$harness" != "all" ] && [ "$harness" != "aes_ctr" ] && [ "$harness" != "ecdsa_verify" ] &&
   [ "$harness" != "utf8" ] && [ "$harness" != "awsprov" ] && [ "$harness" != "uri" ] &&
   [ "$harness" != "httphdr" ] && [ "$harness" != "httpc" ] && [ "$harness" != "httpd" ] &&
   [ "$harness" != "sntpc" ] &&
   [ "$harness" != "mqttpkt" ] && [ "$harness" != "mqttc" ] && [ "$harness" != "mldsa" ] &&
   [ "$harness" != "slhdsa" ] && [ "$harness" != "mlkem" ] && [ "$harness" != "lms" ] &&
   [ "$harness" != "asn1" ] && [ "$harness" != "x509" ] && [ "$harness" != "cms" ] &&
   [ "$harness" != "tlsd" ] && [ "$harness" != "ssffs" ] && [ "$harness" != "ssffsr" ] &&
   [ "$harness" != "tlv" ] && [ "$harness" != "ini" ] && [ "$harness" != "controls" ]; then
    echo "usage: $0 [aes_ctr | ecdsa_verify | utf8 | awsprov | uri | httphdr | httpc | httpd |" \
         "sntpc | mqttpkt | mqttc | mldsa | slhdsa | mlkem | lms | asn1 | x509 | cms | tlsd |" \
         "ssffs | ssffsr | tlv | ini | controls | all]" \
         "[seconds]" >&2
    exit 64
fi

script_dir=$(cd -- "$(dirname -- "$0")" && pwd)
ut_dir=$(cd -- "$script_dir/../.." && pwd)
repo_root=$(cd -- "$ut_dir/.." && pwd)
cd "$ut_dir"

mkdir -p build/fuzz/aes_ctr build/fuzz/ecdsa_verify build/fuzz/utf8 build/fuzz/awsprov build/fuzz/uri build/fuzz/httphdr \
         build/fuzz/httpc build/fuzz/httpd build/fuzz/sntpc build/fuzz/mqttpkt build/fuzz/mqttc \
         build/fuzz/mldsa \
         build/fuzz/slhdsa build/fuzz/mlkem build/fuzz/lms build/fuzz/asn1 build/fuzz/x509 \
         build/fuzz/cms build/fuzz/tlsd build/fuzz/ssffs build/fuzz/ssffsr build/fuzz/tlv \
         build/fuzz/ini
mkdir -p tools/fuzz/seed_aes_ctr tools/fuzz/seed_ecdsa_verify tools/fuzz/seed_utf8

# Fully qualified, so podman needn't ask which registry "gcc" means; FUZZ_IMAGE overrides
image=${FUZZ_IMAGE:-docker.io/library/gcc:latest}

# SELinux (e.g. Fedora with podman) refuses an unlabeled bind mount: relabel it as shared
mount_opt=""
if command -v getenforce > /dev/null 2>&1 && [ "$(getenforce 2> /dev/null)" = "Enforcing" ]; then
    mount_opt=":z"
fi

# Seed corpus: a single representative input per harness is enough to start —
# libFuzzer's mutator finds new coverage from there. (More seeds would speed
# the campaign but aren't required.)
if [ ! -f tools/fuzz/seed_aes_ctr/seed1 ]; then
    # AES-CTR: selector(0=128) + key(16 zeros) + IV(16 zeros) + 32 bytes plaintext.
    printf '\x00' > tools/fuzz/seed_aes_ctr/seed1
    head -c 64 /dev/zero >> tools/fuzz/seed_aes_ctr/seed1
fi
if [ ! -f tools/fuzz/seed_ecdsa_verify/seed1 ]; then
    # ECDSA: pubkey(65) + hash(32) + sig(70) all zeros — gives the harness
    # something to mutate. Almost certainly rejects on both sides initially.
    head -c 167 /dev/zero > tools/fuzz/seed_ecdsa_verify/seed1
fi

if [ ! -f tools/fuzz/seed_utf8/seed1 ]; then
    # UTF-8: one sequence of each length, then the edges of the ill-formed ranges.
    printf 'a\303\251\342\202\254\360\237\230\200\355\237\277\364\217\277\277' \
        > tools/fuzz/seed_utf8/seed1
    printf '\300\200\340\237\277\355\240\200\360\217\277\277\364\220\200\200\365' \
        > tools/fuzz/seed_utf8/seed2
fi

# Every tracked SSF library .c (test files live in unittest/), listed on the host: files a checkout does not
# have (untracked, locally excluded) are never built, and the image needs no git
srcs=$(git ls-files ../_crypto ../_codec ../_struct ../_debug ../_osal ../_edc ../_ecc ../_fsm \
       ../_storage ../_time ../_ui ../_net ../ssfport.c | grep '\.c$' | tr '\n' ' ')
if [ -z "$srcs" ]; then
    echo "$0: no tracked sources found; run from a git checkout" >&2
    exit 2
fi

# box <script>: bash runs it in unittest/, in the container, or here if FUZZ_NATIVE is set. The
# variables it reads are set on the call
box() {
    if [ -n "${FUZZ_NATIVE:-}" ]; then
        SRCS="$SRCS" XDEFS="${XDEFS:-}" XLD="${XLD:-}" FS_DEFS="${FS_DEFS:-}" \
            FSR_DEFS="${FSR_DEFS:-}" SECS="${SECS:-}" FUZZ_NATIVE=1 bash -c "$1"
        return
    fi
    docker run --rm -e SRCS="$SRCS" -e XDEFS="${XDEFS:-}" -e XLD="${XLD:-}" \
        -e FS_DEFS="${FS_DEFS:-}" -e FSR_DEFS="${FSR_DEFS:-}" -e SECS="${SECS:-}" \
        -v "$repo_root":/work"$mount_opt" -w /work/unittest "$image" bash -c "$1"
}

# run_one <harness> [<extra defines>] [<extra link flags>]
run_one() {
    name=$1
    SRCS="$srcs" XDEFS="${2:-}" XLD="${3:-}" box '
set -e
if [ -z "${FUZZ_NATIVE:-}" ]; then
    apt-get update -qq > /dev/null 2>&1
    apt-get install -y -qq clang libssl-dev > /dev/null 2>&1
fi

INCS="-I.. -I../_time -I../_codec -I../_crypto -I../_ecc -I../_edc -I../_fsm -I../_debug -I../_storage -I../_struct -I../_ui -I../_osal -I../_opt -I../_net -I_codec -I_crypto -I_net"
DEFS="-DSSF_CONFIG_HAVE_OPENSSL=1 $XDEFS"
SAN="-fsanitize=fuzzer,address,undefined -fno-omit-frame-pointer"

# Compile the tracked SSF sources the host listed (SRCS) into the harness binary. A failed build
# stops here: no binary from an earlier run is left to fuzz in its place.
rm -f build/fuzz/'"$name"'/fuzz_'"$name"'

clang -O1 -g $INCS $DEFS $SAN $SRCS tools/fuzz/fuzz_'"$name"'.c \
      $XLD -lssl -lcrypto -o build/fuzz/'"$name"'/fuzz_'"$name"' 2>&1 | tail -5
if [ ! -x build/fuzz/'"$name"'/fuzz_'"$name"' ]; then
    echo "=== build of fuzz_'"$name"' failed ==="
    exit 1
fi

cd build/fuzz/'"$name"'
mkdir -p corpus
set -o pipefail   # an abort fails the run
echo === fuzzing '"$name"' for '"$seconds"'s ===
# First positional arg = writable corpus (libFuzzer accumulates discoveries here).
# Subsequent args = read-only seed dirs (libFuzzer mutates from these but does not modify).
ASAN_OPTIONS="halt_on_error=1:abort_on_error=1" \
UBSAN_OPTIONS="halt_on_error=1:print_stacktrace=1" \
    ./fuzz_'"$name"' -max_total_time='"$seconds"' \
                     -timeout=10 \
                     -print_final_stats=1 \
                     corpus \
                     ../../../tools/fuzz/seed_'"$name"' 2>&1 | tail -20
'
}

if [ "$harness" = "all" ] || [ "$harness" = "aes_ctr" ]; then
    run_one aes_ctr
fi
if [ "$harness" = "all" ] || [ "$harness" = "ecdsa_verify" ]; then
    run_one ecdsa_verify
fi
if [ "$harness" = "all" ] || [ "$harness" = "utf8" ]; then
    run_one utf8
fi
if [ "$harness" = "all" ] || [ "$harness" = "awsprov" ]; then
    # Seeds are committed in tools/fuzz/seed_awsprov/ (built from the unit-test fixtures)
    run_one awsprov
fi
if [ "$harness" = "all" ] || [ "$harness" = "uri" ]; then
    # Seeds are committed in tools/fuzz/seed_uri/ (from the RFC vectors in ssfuri_ut.c)
    run_one uri
fi
if [ "$harness" = "all" ] || [ "$harness" = "httphdr" ]; then
    # Seeds are committed in tools/fuzz/seed_httphdr/ (byte 0 seeds the split pattern)
    run_one httphdr
fi
if [ "$harness" = "all" ] || [ "$harness" = "httpc" ]; then
    # Seeds are committed in tools/fuzz/seed_httpc/ (a 6-byte control header, then the stream)
    run_one httpc
fi
if [ "$harness" = "all" ] || [ "$harness" = "httpd" ]; then
    # Seeds are committed in tools/fuzz/seed_httpd/ (a 5-byte control header, then the streams)
    run_one httpd
fi
if [ "$harness" = "all" ] || [ "$harness" = "sntpc" ]; then
    # Seeds are committed in tools/fuzz/seed_sntpc/ (p_*: parser, c_*: client; byte 0 = mode)
    run_one sntpc
fi
if [ "$harness" = "all" ] || [ "$harness" = "mqttpkt" ]; then
    # Seeds are committed in tools/fuzz/seed_mqttpkt/ (byte 0 bits 0..1 = mode; f_, s_, c_, u_)
    run_one mqttpkt
fi
if [ "$harness" = "all" ] || [ "$harness" = "mqttc" ]; then
    # Seeds are committed in tools/fuzz/seed_mqttc/ (a 4-byte control header, then the stream)
    run_one mqttc
fi
if [ "$harness" = "all" ] || [ "$harness" = "mldsa" ]; then
    # Seeds are committed in tools/fuzz/seed_mldsa/ (byte 0 bits 0..1 = mode: p_, r_, s_, k_)
    run_one mldsa
fi
if [ "$harness" = "all" ] || [ "$harness" = "slhdsa" ]; then
    # Seeds are committed in tools/fuzz/seed_slhdsa/ (byte 0 modulo 3 = mode: p_, r_, s_)
    run_one slhdsa
fi
if [ "$harness" = "all" ] || [ "$harness" = "mlkem" ]; then
    # Seeds are committed in tools/fuzz/seed_mlkem/ (byte 0 bits 0..1 = mode, bits 2.. the set)
    run_one mlkem
fi
if [ "$harness" = "all" ] || [ "$harness" = "lms" ]; then
    # Seeds are committed in tools/fuzz/seed_lms/ (byte 0 bit 0 = mode, bits 1.. the vector)
    run_one lms
fi
if [ "$harness" = "all" ] || [ "$harness" = "asn1" ]; then
    # Seeds are committed in tools/fuzz/seed_asn1/ (the CMS fixtures' certificates and messages)
    run_one asn1
fi
if [ "$harness" = "all" ] || [ "$harness" = "x509" ]; then
    # Seeds are committed in tools/fuzz/seed_x509/ (byte 0 modulo 3 = mode: p_, c_, l_)
    run_one x509
fi
if [ "$harness" = "all" ] || [ "$harness" = "cms" ]; then
    # Seeds are committed in tools/fuzz/seed_cms/ (byte 0 bit 0 = mode p_ / r_, bits 1.. fix)
    run_one cms
fi
if [ "$harness" = "all" ] || [ "$harness" = "tlsd" ]; then
    # Seeds are committed in tools/fuzz/seed_tlsd/ (a 1-byte control header, then the records)
    run_one tlsd
fi
if [ "$harness" = "all" ] || [ "$harness" = "tlv" ]; then
    # Seeds are committed in tools/fuzz/seed_tlv/ (instance, buffer size, then the encoded items)
    run_one tlv
    run_one tlv "-DSSF_TLV_ENABLE_FIXED_MODE=1u"
fi
if [ "$harness" = "all" ] || [ "$harness" = "ini" ]; then
    # Seeds are committed in tools/fuzz/seed_ini/ (a flag byte, section, name, then the INI text)
    run_one ini
fi
# ssffs and ssffsr: SSF assertions and the simulator's port calls are wrapped by the harness
fs_wrap="-Wl,--wrap=SSFPortAssert,--wrap=SSFFSSimRead,--wrap=SSFFSSimProgram"
fs_wrap="$fs_wrap,--wrap=SSFFSSimEraseStart"
if [ "$harness" = "all" ] || [ "$harness" = "ssffs" ]; then
    # Seeds are committed in tools/fuzz/seed_ssffs/ (byte 0 modulo 3 = mode, byte 1 the image)
    run_one ssffs "-DSSF_FS_ENABLE_ENCRYPTION=1u -DSSF_FS_SECTOR_SIZE=4096u ${FUZZ_FS_DEFS:-}" \
        "$fs_wrap"
fi
if [ "$harness" = "all" ] || [ "$harness" = "ssffsr" ]; then
    # Seeds are committed in tools/fuzz/seed_ssffsr/ (byte 0 modulo 3 = mode, byte 1 the image)
    run_one ssffsr "-DSSF_FSR_ENABLE_ENCRYPTION=1u -DSSF_FSR_SECTOR_SIZE=4096u \
-DSSF_FSR_MAX_RECORD=256u -DSSF_FSR_MAX_CONSUMERS=2u ${FUZZ_FS_DEFS:-}" "$fs_wrap"
fi

# Controls: one container builds each harness's library once, then each patched module and its
# harness, fuzzes it from the seeds and checks the abort against the patch's Expect line
fs_defs="-DSSF_FS_ENABLE_ENCRYPTION=1u -DSSF_FS_SECTOR_SIZE=4096u ${FUZZ_FS_DEFS:-}"
fsr_defs="-DSSF_FSR_ENABLE_ENCRYPTION=1u -DSSF_FSR_SECTOR_SIZE=4096u -DSSF_FSR_MAX_RECORD=256u"
fsr_defs="$fsr_defs -DSSF_FSR_MAX_CONSUMERS=2u ${FUZZ_FS_DEFS:-}"
if [ "$harness" = "controls" ]; then
    SRCS="$srcs" FS_DEFS="$fs_defs" FSR_DEFS="$fsr_defs" XLD="$fs_wrap" SECS="$seconds" box '
set -e
if [ -z "${FUZZ_NATIVE:-}" ]; then
    apt-get update -qq > /dev/null 2>&1
    apt-get install -y -qq clang libssl-dev > /dev/null 2>&1
fi
INCS="-I../_storage -I.. -I../_time -I../_codec -I../_crypto -I../_ecc -I../_edc -I../_fsm -I../_debug -I../_struct -I../_ui -I../_osal -I../_opt -I../_net -I_codec -I_crypto -I_net"
SAN="-fsanitize=address,undefined -fno-omit-frame-pointer"
out=build/fuzz/controls
rm -rf $out
mkdir -p $out
for h in ssffs ssffsr; do
    if [ $h = ssffs ]; then defs="-DSSF_CONFIG_HAVE_OPENSSL=1 $FS_DEFS"
    else defs="-DSSF_CONFIG_HAVE_OPENSSL=1 $FSR_DEFS"; fi
    mkdir -p $out/obj_$h
    n=0
    for f in $SRCS; do
        clang -c -O1 -g -w $INCS $defs -fsanitize=fuzzer-no-link $SAN "$f" \
              -o $out/obj_$h/$(basename "$f").o &
        n=$((n + 1)); if [ $((n % 8)) -eq 0 ]; then wait; fi
    done
    wait
    ar rcs $out/lib_$h.a $out/obj_$h/*.o
done
missed=0
for p in tools/fuzz/controls/*.patch; do
    name=$(basename "$p" .patch)
    h=$(sed -n "s/^Harness: //p" "$p")
    expect=$(sed -n "s/^Expect: //p" "$p")
    if [ $h = ssffs ]; then defs="-DSSF_CONFIG_HAVE_OPENSSL=1 $FS_DEFS"
    else defs="-DSSF_CONFIG_HAVE_OPENSSL=1 $FSR_DEFS"; fi
    d=$out/$name
    mkdir -p $d/corpus
    cp ../_storage/$h.c $d/$h.c
    # git apply takes no fuzz; the ceiling keeps it from the repository around the build directory
    if ! (p=$PWD/$p; cd $d; GIT_CEILING_DIRECTORIES=$(dirname $PWD) git apply -p2 "$p") \
        > $d/log 2>&1; then
        echo "MISSED  $name (the patch does not apply to $h.c; log: unittest/$d/log)"
        missed=$((missed + 1))
        continue
    fi
    clang -O1 -g $INCS $defs -fsanitize=fuzzer $SAN $d/$h.c tools/fuzz/fuzz_$h.c \
          $out/lib_$h.a -Wl,--allow-multiple-definition $XLD -lssl -lcrypto -o $d/fuzz
    (ASAN_OPTIONS="halt_on_error=1:abort_on_error=1" UBSAN_OPTIONS="halt_on_error=1" \
        $d/fuzz -max_total_time=$SECS -timeout=30 -artifact_prefix=$d/ $d/corpus \
                tools/fuzz/seed_$h > $d/log 2>&1 || true) 2> /dev/null
    if grep -Eq "$expect" $d/log; then
        n=$(grep -Eo "^#[0-9]+" $d/log | tail -n 1 | tr -d "#")
        if [ -n "$n" ]; then echo "caught  $name ($n inputs)"
        else echo "caught  $name (on the seeds)"; fi
    else
        echo "MISSED  $name (log: unittest/$d/log)"
        missed=$((missed + 1))
    fi
done
echo "controls: $missed missed"
[ $missed -eq 0 ]
'
fi
