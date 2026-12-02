# Differential Fuzzing — SSF vs OpenSSL

Two libFuzzer harnesses compare SSF cryptographic primitives against
OpenSSL's reference implementations on randomly-mutated inputs, a third
checks the UTF-8 codec against itself (see `fuzz_utf8` below), a fourth
checks the AWS provisioning module's untrusted-input functions against the
rules it documents (see `fuzz_awsprov` below), a fifth checks the RFC 3986
URI module against itself and an independent reference (see `fuzz_uri` below),
and a sixth checks the HTTP head codec against independent oracles (see
`fuzz_httphdr` below). Any divergence
(SSF accepts and OpenSSL rejects, or outputs differ on the same input) aborts
immediately and writes the triggering input to disk for triage.

All harnesses run under ASan + UBSan, so any memory bug or undefined
behavior either side hits on adversarial input also surfaces as an abort.

## Targets

- `fuzz_aes_ctr` — compares `SSFAESCTR(key, ...)` against
  `EVP_aes_{128,192,256}_ctr` for random key/IV/plaintext combinations.
  Round-trip property checked (decrypt(encrypt(pt)) == pt).
- `fuzz_ecdsa_verify` — compares `SSFECDSAVerify(P-256, pubkey, hash, sig)`
  against `ECDSA_verify` for random `(pubkey, hash, sig)` triples. Catches
  disagreements on the boundary of valid/invalid.
- `fuzz_utf8` — self-consistency of the [`ssfutf8`](../../_codec/ssfutf8.md)
  codec on arbitrary bytes (no OpenSSL side): `SSFUTF8IsValid` is true exactly
  when `SSFUTF8DecodeNext` walks the whole input, `SSFUTF8Count` agrees with the
  walk, `allowNul` false refuses exactly the inputs holding U+0000, and every
  decoded code point is a scalar value that `SSFUTF8EncodeCP` re-encodes to the
  very bytes it came from (so only shortest forms decode).
- `fuzz_awsprov` — the [`ssfawsprov`](../../_net/ssfawsprov.md) functions that
  take outside input. The first input byte picks the function (`% 5`), the rest
  is its input, in a heap block of exactly its length so ASan sees an over-read:
  0 `SSFAWSProvParseCsrAccepted` (against the unit-test P-256 device key),
  1 `SSFAWSProvParseRegisterAccepted`, 2 `SSFAWSProvParseRejected`,
  3 `SSFAWSProvCredDecode`, 4 `SSFAWSProvBuildRegisterRequest` (the input as the
  ownership token). Each call is checked: a failure leaves every output zero;
  the rx copy is zero after every parse; an accepted certificate response has a
  64-hex id, a terminated token, a certificate that parses again and carries
  the device key; a thing name is 1.. of `[a-zA-Z0-9:_-]` and the device
  configuration valid JSON in braces of the reported length; a rejected
  response has statusCode 100..599 and printable strings; a decoded blob
  encodes back to exactly the same bytes and its key matches its certificate;
  a built request is exactly `{"certificateOwnershipToken":"<input>",
  "parameters":{"k":"v"}}` and valid JSON. Only contract-legal arguments are
  passed, so a failed SSF_REQUIRE is a finding too. Build with
  `-DFUZZ_AWSPROV_TRACE` to print each call's outcome when checking seeds.
- `fuzz_uri` — self-consistency of the [`ssfuri`](../../_codec/ssfuri.md)
  RFC 3986 module on arbitrary bytes, each in a heap block of exactly its
  length. An accepted `SSFURIParse` recomposes (RFC 3986 5.3) to exactly the
  input and is a URI exactly when it has a scheme; a refused one leaves the
  record cleared. An accepted `SSFURIParseHTTP` gives a lower-case host of
  unreserved characters, a port of 1..65535, a target starting with `/` with
  no dot segments, and outputs `SSFHTTPHdrReqBegin` accepts; a refused one
  clears every output. `SSFURIResolve` (the input as reference against a fixed
  base, and as base for a fixed reference) yields absolute URIs that resolve to
  themselves and hold no dot segments. `SSFURIRemoveDotSegments` matches a
  reference written from RFC 3986 5.2.4 with separate buffers, never lengthens
  and is idempotent. `SSFURIPctEncode` output is upper-case hex, decodes back
  to the input and is a valid path; `SSFURIPctDecode` accepts exactly the
  inputs whose every `%` starts a triplet and copies every other byte as it is.
  The harness checks consistency, not the grammar itself: grammar rules (for
  example one `::` in an IPv6 literal) are pinned by the unit tests' vectors.
  Seeds in `seed_uri/` come from the unit-test RFC vectors.
- `fuzz_httphdr` — the [`ssfhttphdr`](../../_net/ssfhttphdr.md) head codec. Byte 0
  seeds a split pattern; the rest is a response, in heap blocks of exactly their
  length. A `COMPLETE` head must end in CRLF CRLF, hold a status of 100..599 and
  only well-formed fields inside it, and be `INCOMPLETE` less its last byte.
  `SSFHTTPHdrContentLength` and `SSFHTTPHdrTransferEncoding` must match oracles
  written in the harness from RFC 9110 8.6 and RFC 9112 6.1 / 7. The body (the
  bytes after a complete head, else the whole input) goes through the chunked
  decoder one-shot and in seeded pieces of 1..16 bytes, and both must match a
  whole-buffer reference decoder written from RFC 9112 7.1 (verdict, data,
  consumed count), with every data span at the tail of the bytes a call
  consumed. The raw input is also cut into seeded chunks of 1..300 bytes,
  encoded with `SSFHTTPHdrChunkBegin` / `End` / `Last` identically into a large
  buffer and into one of exactly the encoded length, and decoded back by all
  three decoders to the input with every byte consumed. Seeds in
  `seed_httphdr/` are the MDN and Wikipedia chunked examples, repeated and
  conflicting framing fields, quoted lists, extensions, trailers
  and malformed bodies.

## Running

Driver: `tools/fuzz/run.sh [<target>] [<seconds>]`

```sh
./tools/fuzz/run.sh                       # all targets, 60s each (default)
./tools/fuzz/run.sh aes_ctr 300           # AES-CTR for 5 min
./tools/fuzz/run.sh ecdsa_verify 86400    # ECDSA-verify for 24 hr
./tools/fuzz/run.sh utf8 300              # UTF-8 codec for 5 min
./tools/fuzz/run.sh awsprov 1800          # AWS provisioning inputs for 30 min
./tools/fuzz/run.sh uri 300               # URI module for 5 min
./tools/fuzz/run.sh httphdr 300           # HTTP head codec for 5 min
```

Builds inside a `gcc:latest` Docker container (apt-installs clang +
libssl-dev). podman's `docker` CLI works as well; when SELinux is enforcing
the repository is mounted with the `:z` label. Output goes to `build/fuzz/<target>/`. Crash inputs land at
`build/fuzz/<target>/crash-*` per libFuzzer convention.

The macOS-arm64 host can't run libFuzzer natively (same dyld init race
that affects ASan). Docker is the supported path on Apple Silicon. Linux
hosts can also build directly with clang + libssl-dev installed.

## Smoke results

Initial 30-second runs on first build (clang 19, gcc:latest container,
arm64 Linux under Docker on Apple Silicon):

| Target           | Inputs    | exec/s  | Divergences | Sanitizer aborts |
|------------------|-----------|---------|-------------|------------------|
| `fuzz_aes_ctr`   | 542,956   | 17,514  | 0           | 0                |
| `fuzz_ecdsa_verify` | 1,092,320 | 35,236  | 0           | 0                |

ECDSA-verify is faster per input because most random byte strings fail
pubkey decode early, exiting the verify path before the curve arithmetic.

Runs after `_net` joined the build (2026-11-27; x86-64 Linux, podman's docker
CLI, the same `gcc:latest` image, clang from its apt):

| Target           | Time   | Inputs     | exec/s  | New units | Aborts |
|------------------|--------|------------|---------|-----------|--------|
| `fuzz_aes_ctr`   | 60 s   | 1,757,517  | 28,811  | 123       | 0      |
| `fuzz_ecdsa_verify` | 60 s | 1,960,700 | 32,142  | 26        | 0      |
| `fuzz_utf8`      | 60 s   | 7,992,056  | 131,017 | 816       | 0      |
| `fuzz_awsprov`   | 60 s   | 1,314,314  | 21,546  | 4,384     | 0      |
| `fuzz_awsprov`   | 30 min | 27,515,888 | 15,278  | 4,505     | 0      |

The awsprov campaign continued from the 60 s run's corpus and ended with 3,959
corpus inputs (peak RSS 505 MB). Before it, each of its oracles was shown to
fire: nine deliberate breaks of ssfawsprov.c in a scratch copy (Decode skipping
its CRC or keeping its output on failure, the certificate parser accepting
another key or leaving its rx copy, the RegisterThing parser accepting any name
or keeping it on failure, the rejected parser not sanitizing, the builder
skipping its token check or keeping its output on failure) each abort on a seed
that exercises it, and the unmodified code replays every seed clean.

`fuzz_uri` (2026-12-01; x86-64 Linux, built directly with the host's clang 23,
no container): 300 s, 7,676,746 inputs, 25,504 exec/s, 5,956 new units, 0
aborts (peak RSS 586 MB). Its oracles were shown to fire first: seven
deliberate breaks of ssfuri.c in a scratch copy (host not lowered, Resolve
keeping dot segments, a fragment one byte short, lower-case encoder hex, '+'
decoded as a space, remove_dot_segments not removing the last segment on
"/..", port 0 accepted) each abort within 30 s, five of them on a seed; an
IPv6 literal with two "::" is not a consistency violation and is left to the
unit tests' vectors.

`fuzz_httphdr` (2026-12-01; same host): its first 60 s run aborted on a
chunk-size line of exactly `SSF_HTTP_CONFIG_MAX_CHUNK_LINE` bytes. The decoder
was right (the limit counts the bytes before the CRLF); the harness's reference
decoder, and the one in `_net/ssfhttphdr_ut.c` it was copied from, also counted
the LF. Both references were fixed and the unit test's limit check now runs the
reference too. Then eleven deliberate breaks of ssfhttphdr.c (a DEL accepted in
field values; Content-Length comparing only the first value or skipping its
digit check; Transfer-Encoding matching "chunked" case-sensitively, ignoring
quotes, or not checking the last coding; the chunked decoder taking a bare LF
after data, whitespace before CR, obs-fold in trailers, bytes after DONE, or a
size line one byte over its limit) each abort within 60 s. A clean 300 s run:
39,341,682 inputs, 130,703 exec/s, 11,780 new units, 0 aborts (peak RSS 769 MB).
The encoder round trip (HTTPC-G04) was added later: two deliberate breaks of
the encoder (a significant size byte dropped, no CRLF after the digits) each
abort within 60 s, and a clean 120 s run gave 6,580,124 inputs, 0 aborts.

## Seed corpus

`tools/fuzz/seed_aes_ctr/`, `tools/fuzz/seed_ecdsa_verify/`,
`tools/fuzz/seed_utf8/`, `tools/fuzz/seed_awsprov/`, `tools/fuzz/seed_uri/` and
`tools/fuzz/seed_httphdr/` hold seed inputs the fuzzer mutates from. The httphdr
seeds (committed) start with the split-seed byte, then a response. The uri seeds (committed) are RFC 3986,
RFC 2732 and RFC 9110 examples from `_codec/ssfuri_ut.c`, plus a mixed
percent-encoding input and one with an embedded NUL. The awsprov seeds (committed) were built from the
`_net/ssfawsprov_ut_fix.h` fixtures: for each function its valid inputs and a
few near misses (another key's certificate, a curve mismatch, an escaped or
too-deep response, a token with a bare quote or a bad escape), each prefixed
with its selector byte. Real AWS responses (plan task V02) belong there too. The driver
creates a single zero-filled seed (for `utf8`, one sequence of each length and
the edges of the ill-formed ranges) if a directory has none. To accelerate a campaign:

- Copy NIST CAVS / RFC 3686 vectors into `seed_aes_ctr/` (one file per
  test case, raw byte layout matching the harness's input parser).
- Copy Wycheproof ECDSA vectors into `seed_ecdsa_verify/` (raw
  pubkey || hash || sig bytes, no separators).

The fuzzer will mutate around these to find adjacent-but-different
inputs that exercise new code paths.

## Triaging a crash

When libFuzzer aborts, it writes the crashing input to
`build/fuzz/<target>/crash-<sha1>`. Reproduce with:

```sh
./build/fuzz/<target>/fuzz_<target> build/fuzz/<target>/crash-<sha1>
```

The harness prints a `DIVERGENCE: ssf=… ossl=…` line before the abort.
For ASan/UBSan aborts you'll get a stack trace pointing at the offending
line in either SSF or OpenSSL.
