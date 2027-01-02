# Differential Fuzzing — SSF vs OpenSSL

Two libFuzzer harnesses compare SSF cryptographic primitives against
OpenSSL's reference implementations on randomly-mutated inputs, a third
checks the UTF-8 codec against itself (see `fuzz_utf8` below), a fourth
checks the AWS provisioning module's untrusted-input functions against the
rules it documents (see `fuzz_awsprov` below), a fifth checks the RFC 3986
URI module against itself and an independent reference (see `fuzz_uri` below),
a sixth checks the HTTP head codec against independent oracles (see
`fuzz_httphdr` below), a seventh drives the HTTP client with a hostile
server (see `fuzz_httpc` below), and an eighth checks the SNTP client's reply
parser against an exact reference and drives the client with hostile replies
(see `fuzz_sntpc` below), a ninth checks the MQTT codec against references written
from the specification (see `fuzz_mqttpkt` below), and a tenth drives the MQTT
client with a hostile broker (see `fuzz_mqttc` below), and an eleventh drives the HTTP server
with hostile clients (see `fuzz_httpd` below). The post-quantum and PKI harnesses
(`fuzz_mldsa`, `fuzz_slhdsa`, `fuzz_mlkem`, `fuzz_lms`, `fuzz_asn1`, `fuzz_x509`, `fuzz_cms`)
start from valid keys, signatures and messages and let the fuzzer damage them. Any divergence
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
- `fuzz_utf8` — self-consistency of the [`ssfutf8`](../../../docs/_codec/ssfutf8.md)
  codec on arbitrary bytes (no OpenSSL side): `SSFUTF8IsValid` is true exactly
  when `SSFUTF8DecodeNext` walks the whole input, `SSFUTF8Count` agrees with the
  walk, `allowNul` false refuses exactly the inputs holding U+0000, and every
  decoded code point is a scalar value that `SSFUTF8EncodeCP` re-encodes to the
  very bytes it came from (so only shortest forms decode).
- `fuzz_awsprov` — the [`ssfawsprov`](../../../docs/_net/ssfawsprov.md) functions that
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
- `fuzz_uri` — self-consistency of the [`ssfuri`](../../../docs/_codec/ssfuri.md)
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
- `fuzz_httphdr` — the [`ssfhttphdr`](../../../docs/_net/ssfhttphdr.md) head codec. Byte 0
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
- `fuzz_httpc` — the [`ssfhttpc`](../../../docs/_net/ssfhttpc.md) client's receive
  path. An input is a 6-byte control header, then the server's byte stream,
  served over a mock transport to a real GET or HEAD (and, on a kept
  connection, a second one). The header chooses how `recv()` splits the
  stream, how much `bodyInFn` takes each time (back-pressure; never 0 twice in
  a row), `rxBufSize`, `maxBodyLen`, keep-alive, a second request, idling in
  READY first, a 1-byte-per-call `send()` (so a response can come early),
  where the first connection closes (a retry continues the stream on a new
  one), and whether the stream ends in CLOSED or ERROR. A connection gets no
  bytes until its request is sent, as with a real server, and the first
  `FF FE FD` in the stream (removed) holds what follows back until the second
  request. Checked per request: `doneFn` exactly once, the result in range,
  the status 0 or 200..599; failures closing an open connection report CLOSED
  first, a kept connection is READY; the head `headFn` gets is the stream's
  bytes at the front of the rx buffer; every re-offer starts with the bytes
  left untaken; a Content-Length or close-delimited body equals the stream's
  bytes after the head, a chunked one is no longer; an OK Content-Length body
  has exactly that length; HEAD gets no body; `maxBodyLen` holds; the client
  progresses (a bounded number of pump rounds); every allocation is freed after
  `DeInit()`. Server bytes may not reach an SSF assertion. TLS and timeouts are
  out of scope (ssfsm's timers run on real ticks; the unit tests cover them).
  Build with `-DFUZZ_HTTPC_TRACE` to print each request's outcome.
- `fuzz_httpd` — the [`ssfhttpd`](../../../docs/_net/ssfhttpd.md) server. An input is a
  5-byte control header, then client byte streams split at `FF FE FD` (removed) into up to
  8 connections, all accepted at once (more than `SSF_HTTPD_CONFIG_MAX_CONNS` evict idle
  ones). The header chooses how `recv()` and `send()` split the bytes, WANT_READ and
  WANT_WRITE stalls, a stalled `shutdown()`, CLOSED or ERROR at the end, how long a used-up
  stream stays open (so SSE streams and idle connections run on) and whether `send()` then
  fails; options (no keep-alive idle, 3 requests per connection, CORS, allowed hosts, auth,
  a fallback, a server name and clock); and the app's pattern (how much `bodyInFn` takes,
  never 0 twice in a row, refusals, streamed pieces and lengths, aborts, SSE event count and
  size, waiting for `readyFn`). The app has buffered, streamed, chunked-out, SSE,
  parameterised, authenticated and silent routes and five static files (a gzip pair, a
  gzip-only file, a 3000-byte one, an authenticated one). Checked on each connection's
  output: it is a sequence of whole responses (a `100 Continue` only as the exact bytes), never
  both Content-Length and Transfer-Encoding, chunked bodies parse strictly, 204 and 304 have
  no framing, a Content-Length body has that length, HEAD gets no body (each app response
  carries `X-Seq`, which says whether it answers a HEAD), close-delimited only with
  `Connection: close`, nothing after `Connection: close`, and a response cut short only when
  the client went away or the app aborted. Checked per request: `doneFn` exactly once per id
  taken. Also: all connections are freed within a bounded number of `Task` rounds, and Stop
  leaves none open. Client bytes may not reach an SSF assertion. Timeouts are out of scope
  (3600 s; the unit tests cover them). Build with `-DFUZZ_HTTPD_TRACE` to print each
  connection's statuses.
- `fuzz_sntpc` — the [`ssfsntpc`](../../../docs/_net/ssfsntpc.md) SNTP client. Bit 0 of
  byte 0 picks the mode. Mode P: a reply datagram (in a heap block of exactly
  its length), its send and receive ticks, and a nonce (or the packet's own
  Origin Timestamp, so the origin check can pass) go to the reply parser, whose
  verdict must equal a reference written in the harness from RFC 5905 in exact
  128-bit arithmetic: exactly for the length, header, origin, Kiss-o'-Death,
  synchronized and timestamp checks, and for the delay and root-distance
  checks except within 2 ticks of a limit, where rounding to ticks may go
  either way. A refused reply leaves the output untouched; an accepted one has
  the packet's stratum, leap and reference ID, a delay within 1 tick, a root
  distance within -1..+3 ticks and a time within 2 ticks of the exact values,
  inside the era window. Mode C: the client, started on three servers over a
  mock datagram transport, takes one record per query from the input (answer,
  open refused, pollOpen or send ERROR; 0..7 datagrams; the request's nonce
  written into them or not); each query ends in a transport ERROR and each wait
  is ended by posting its timer event, so nothing sleeps. Checked: no SSF
  assertion; each time delivered is what the parser alone returns for that
  datagram; at most one time per query; each event in range and consistent
  with the reply parsed; pollSec only doubles (RATE), capped; a server disabled
  by DENY or RSTR is never opened again, nothing is opened after
  ALL_SERVERS_DISABLED or after Stop; one open at a time, every one closed;
  STOPPED exactly once. Build with `-DFUZZ_SNTPC_TRACE` to print what an input
  reached.
- `fuzz_mqttpkt` — the [`ssfmqttpkt`](../../../_net/ssfmqttpkt.h) MQTT 3.1.1 codec,
  against references written in the harness from the specification. Bits 0..1 of
  byte 0 pick the mode. Mode 0: the input is a broker's stream; `SSFMQTTPktFrame`
  on what is left (in a heap block of exactly that length) must give a reference
  framer's verdict and length (2.2, lengths in their shortest form), and each
  complete packet goes to every decoder, whose verdict must equal the reference's
  for CONNACK, PUBACK, SUBACK, PINGRESP and PUBLISH (topic rules 1.5.3, 3.3.2.1),
  with accepted packets decoding to their own fields. Mode 1: the input as a topic
  name and a filter, against the reference text and wildcard rules (1.5.3, 4.7.1);
  a valid topic is encoded as a PUBLISH into a block of exactly `PublishLen()`
  bytes, must equal the reference encoding and frame and decode back. Mode 2:
  CONNECT (will, user name and password chosen by flags, fields length-prefixed)
  must equal the reference encoding (3.1) in a block of exactly `ConnectLen()`
  bytes. Mode 3: SUBSCRIBE (1..4 filters) against the reference (3.8), and the
  fixed PUBACK, PINGREQ and DISCONNECT. Only contract-legal arguments are passed,
  so a failed SSF_REQUIRE is a finding too.
- `fuzz_mqttc` — the [`ssfmqttc`](../../../docs/_net/ssfmqttc.md) client, driven by a
  hostile broker over a mock transport. An input is a 5-byte control header (recv
  split pattern; subscription set, app QoS 0 / QoS 1 publishes once READY, Stop()
  once READY, connections ending in CLOSED or ERROR, 1-byte sends; rxBlockSize;
  txBlocks, a will and its QoS and retain, a user name, a password; Stop() also
  when first CONNECTING, SUBSCRIBING or in RECONNECT_WAIT, the first open() refused
  or its pollOpen() waiting or failing, shutdown() waiting, failing or reporting
  CLOSED), then the broker's stream, cut into one segment per connection at each
  `FF FE FD` (up to 8). A connection gets no bytes until its CONNECT is sent; a
  wait in RECONNECT_WAIT is ended by posting its timer event, so nothing sleeps.
  Checked: no SSF assertion; events in range with the reasons the docs give, in a
  valid order per connection, STOPPED exactly once; each delivery is, in order, a
  later valid PUBLISH of its connection's segment (by a reference framer and
  decoder) the client has read, with the same topic, payload, QoS, retain and
  DUP; what the client sends frames cleanly (CONNECT first, DISCONNECT only after
  Stop() and last), and each PUBACK names a QoS 1 PUBLISH it has read, at most
  once (in any order: see the PUBACK-order trade-off in `ssfmqttc.md`); the CONNECT
  carries exactly the client id, keep-alive, will, user name and password given; a
  refused open() or failed pollOpen() ends the attempt in CONNECT_FAILED with
  TRANSPORT_ERROR, a waiting one does not; DISCONNECT only once CONNECTED was
  reported on that connection, shutdown() only after DISCONNECT is sent whole, and
  no close() while shutdown() last asked to wait unless the link ended;
  `GetSubResult()` false outside CONNECTED, and at READY and while CONNECTED each
  filter's result is what the first SUBACK granted (READY's reason agreeing);
  `TxPublish()` refused when not ready, for an invalid topic, and for a packet
  larger than a tx block; each app publish completes exactly once, true at QoS 1
  only with a PUBACK for its id; bounded pump rounds; `DeInit()` finds every block returned. Inbound deferral,
  keep-alive and the timeouts are left to the unit tests (ssfsm's timers run on
  real ticks). Build with `-DFUZZ_MQTTC_TRACE` to print events and deliveries.
- `fuzz_mldsa` — [`ssfmldsa`](../../../docs/_crypto/ssfmldsa.md) (ML-DSA, FIPS 204)
  against OpenSSL (3.5 or later) and against its own contract. Random bytes are
  never a valid signature, so the harness makes a key pair and a signature per
  enabled parameter set once and lets the fuzzer damage them; every buffer is a
  heap block of exactly its length. Byte 0 bits 0..1 pick the mode, the other bits
  the set. 0: 4-byte patch records change the public key, signature, message or
  context string; `SSFMLDSAVerify`, Begin / Update / End, MuEnd + `SSFMLDSAVerifyMu`
  and OpenSSL must agree, and no patch must verify. 1: the data, at any length, as
  the signature or the public key; SSF and OpenSSL must agree. 2: a seed, context
  string and message; the keys and the deterministic signature must equal
  OpenSSL's byte for byte, and a hedged `SSFMLDSASignFromSeed` signature must
  verify on both sides. 3: 3-byte patch records change the expanded secret key;
  `SSFMLDSACheckSecretKey` must accept exactly when nothing outside K changed, a
  refused signature must be zero and an accepted key's signature must verify.
- `fuzz_mlkem` — [`ssfmlkem`](../../../docs/_crypto/ssfmlkem.md) (ML-KEM, FIPS 203)
  decapsulation and key checks against OpenSSL (3.5 or later) and against the
  standard's checks written out in the harness. Per enabled set, SSF and OpenSSL
  expand one fixed seed to the same key and OpenSSL encapsulates to it with a fixed
  m. Byte 0 bits 0..1 pick the mode, the other bits the set. 0: 3-byte patch
  records change the ciphertext; `SSFMLKEMDecaps`, `SSFMLKEMDecapsFromSeed` and
  OpenSSL must return the same key, the encapsulated one exactly when nothing
  changed. 1: the data, at any length, as the ciphertext; the set's length must
  decapsulate as OpenSSL does, any other must be refused with a zero key. 2: patches
  to the encapsulation key; `SSFMLKEMCheckEncapsKey`, `SSFMLKEMEncaps` and
  OpenSSL's import must follow the 7.2 modulus check, and a refused Encaps leaves
  zero outputs. 3: patches to the decapsulation key; `SSFMLKEMCheckDecapsKey` and
  Decaps must accept exactly when ek and H(ek) are unchanged, an accepted key
  decapsulates as OpenSSL does when OpenSSL imports it (OpenSSL also refuses an s
  that no longer matches ek, which 7.3 does not ask for), and a change to z alone
  keeps the genuine key.
- `fuzz_lms` — [`ssflms`](../../../docs/_crypto/ssflms.md) (LMS / HSS verification,
  RFC 8554 and RFC 9858) against its own contract. The RFC 8554 test cases (HSS, and
  their levels as bare LMS trees) and the RFC 9858 vectors of the enabled families
  are damaged; every byte of a key, signature and message is hashed, so a
  verification must pass exactly when nothing changed, one-shot and through Begin /
  Update / End (the message cut where byte 1 says) alike. Byte 0 bit 0: 4-byte
  patch records, or the data at any length as the signature or the public key.
- `fuzz_asn1` — the [`ssfasn1`](../../../docs/_codec/ssfasn1.md) DER decoder against
  its own encoder. DER has one encoding per value, so the input is walked as TLVs
  (into constructed ones) and every element's header must re-encode with
  `SSFASN1EncTagLen` to the same bytes, every typed decoder must refuse it or give a
  value its encoder turns back into exactly the element, and the cursors must stay
  inside the input and agree across GetTLV, PeekTag, Skip and OpenConstructed.
- `fuzz_x509` — the [`ssfx509`](../../../docs/_codec/ssfx509.md) parser and chain
  verifier, starting from the CMS fixtures' ECDSA chain. Byte 0 modulo 3: 0 parses
  the data; an accepted certificate must have every pointer inside it, and OpenSSL
  must parse all of it to the same version, validity, public key and signature.
  1: 4-byte patch records change the leaf, intermediate or anchor; the chain must
  verify undamaged and never with a changed leaf or intermediate. 2: the data as
  the leaf; it verifies only if it is the genuine one.
- `fuzz_cms` — [`ssfcms`](../../../docs/_crypto/ssfcms.md) SignedData parsing and
  verification, starting from four OpenSSL fixtures (ECDSA chain and RSA-PSS
  detached, ECDSA attached with and without signed attributes). Some parts of a
  SignedData are unsigned, so the oracle is what a verifier guarantees: a message
  that verifies has the genuine signer, signed attributes and (attached) content,
  and an undamaged one verifies; the stream agrees with `SSFCMSVerifyDigest` on a
  single-signer detached message; every view lies inside the message. Byte 0 bit 0:
  3-byte patch records, or the data at any length as the message.
- `fuzz_slhdsa` — [`ssfslhdsa`](../../../docs/_crypto/ssfslhdsa.md) (SLH-DSA
  verification, FIPS 205) against OpenSSL (3.5 or later) and against its own
  contract. ssfslhdsa does not sign, so OpenSSL makes a key pair from a fixed seed
  and a deterministic signature per enabled parameter set once, and the fuzzer
  damages them; every buffer is a heap block of exactly its length. Byte 0 modulo
  3 picks the mode, byte 0 divided by 3 the set. 0: 4-byte patch records change the
  public key, signature, message or context string; `SSFSLHDSAVerify`, Begin /
  Update / End (the message cut where byte 1 says) and OpenSSL must agree, and no
  patch must verify. 1: the data, at any length, as the signature or the public
  key; SSF and OpenSSL must agree and `SSFSLHDSACheckPublicKey` must accept exactly
  the right length. 2: the stream with the data as Update chunk lengths, and byte 1
  giving End a changed key or R; End must accept exactly when neither changed.
- `fuzz_tlsd` — the [`ssftlsd`](../../../_net/ssftlsd.h) TLS 1.3 server against a hostile
  client's first flight. An input is a 1-byte control header, then the client's bytes as
  records, delivered to one accepted child. The header chooses an ALPN list on the
  listener, a server_name check (names starting with `x` are refused), an Ed25519 or P-256
  certificate, and how `recv()` splits the bytes. An accepted ClientHello gets a real key
  exchange and signature, or a HelloRetryRequest and then the checks of the second
  ClientHello. Checked: no SSF assertion; the server sends nothing, or exactly one plaintext
  fatal alert with a description ssftlsd may send before its ServerHello, or a whole
  ServerHello (key_share, then supported_versions) in plaintext records, a change_cipher_spec
  exactly when the client sent a legacy_session_id, then only protected records; or first a
  HelloRetryRequest (selected_group and supported_versions only) with that change_cipher_spec,
  then nothing, one plaintext alert, or the ServerHello with no second change_cipher_spec; `recv()`
  returns WANT_WRITE after each crypto step and WANT_READ while waiting; the child ends
  waiting or failed (never connected: no client Finished can be forged) with its inner
  transport closed and its permit returned on failure, and `close()` leaves it idle and the
  listener with no attached child.
- `fuzz_tlv` — the [`ssftlv`](../../../docs/_codec/ssftlv.md) codec against a reader written
  from its page. Byte 0 modulo 4 is the instance, byte 1 the value buffer size, the rest an
  encoded buffer. `SSFTLVFind` and `SSFTLVGet` must give what the reference gives; `SSFTLVPut`
  must succeed exactly when the item fits, and every item written is read back. `run.sh` runs it
  in both field modes, for the time given each.
- `fuzz_ini` — the [`ssfini`](../../../docs/_codec/ssfini.md) parser against a reader written
  from its page. Byte 0 holds the index, the scope and the value buffer size; then a section, a
  name and the INI text, each ended by a NUL. The presence, string and boolean lookups must
  agree with the reference, and an integer made of digits with `strtoll`. What
  `SSFINIGObjPrint` writes must be read back and print the same.
- `fuzz_ssffs` and `fuzz_ssffsr` — the [`ssffs`](../../../docs/_storage/ssffs.md) file system
  and the [`ssffsr`](../../../docs/_storage/ssffsr.md) record log on hostile and damaged flash
  images (LA14 in `wip/ssffs_standard.txt`, RA15 in `wip/ssffsr_standard.txt`). Byte 0 modulo 3 picks the
  mode, byte 1 one of four genuine images (encrypted or not, lightly or heavily used). 0: the
  data repeated over the volume. 1: a genuine image with 3-byte xor records, and, if byte 2
  bit 0 is set, every sector header, directory and record header CRC recomputed, so forged
  fields pass (for ssffs bit 1 also makes each sector's two header copies the same). 2: a
  short history on a genuine image with one power cut or device failure, then decay, a bad
  read or a read outage; after a cut, 1 to 8 bits of the cut op may also read either way at
  random on every read. For ssffsr the failure is one that the device reports: the module does
  not read back what it wrote. Every public call then runs, with the key and without, and Mount
  again. Any ASan or UBSan report, or a flash read, program or erase outside the volume,
  aborts, as does a call whose result and outcome are not in its doc Returns row
  (`unittest/_storage/fs_contract.h`). On a mode 2 image any SSF assertion, or an
  input using more than 2 s of CPU, aborts too. On a crafted image (0, 1) these are allowed:
  each is counted by place and the counts are printed at exit. `FUZZ_FS_DEFS` adds build
  defines, for example a program unit of 16.

## Running

Driver: `unittest/tools/fuzz/run.sh [<target>] [<seconds>]`

```sh
unittest/tools/fuzz/run.sh                       # all targets, 60s each (default)
unittest/tools/fuzz/run.sh aes_ctr 300           # AES-CTR for 5 min
unittest/tools/fuzz/run.sh ecdsa_verify 86400    # ECDSA-verify for 24 hr
unittest/tools/fuzz/run.sh utf8 300              # UTF-8 codec for 5 min
unittest/tools/fuzz/run.sh awsprov 1800          # AWS provisioning inputs for 30 min
unittest/tools/fuzz/run.sh uri 300               # URI module for 5 min
unittest/tools/fuzz/run.sh httphdr 300           # HTTP head codec for 5 min
unittest/tools/fuzz/run.sh httpc 600             # HTTP client for 10 min
unittest/tools/fuzz/run.sh httpd 600             # HTTP server for 10 min
unittest/tools/fuzz/run.sh sntpc 600             # SNTP client for 10 min
unittest/tools/fuzz/run.sh mqttpkt 300           # MQTT codec for 5 min
unittest/tools/fuzz/run.sh mqttc 600             # MQTT client for 10 min
unittest/tools/fuzz/run.sh mlkem 600             # ML-KEM for 10 min (OpenSSL 3.5+)
unittest/tools/fuzz/run.sh x509 600              # X.509 parser and chains for 10 min
unittest/tools/fuzz/run.sh tlsd 600              # TLS server ClientHello for 10 min
unittest/tools/fuzz/run.sh ssffs 600             # flash file system images for 10 min
unittest/tools/fuzz/run.sh ssffsr 600            # flash record log images for 10 min
unittest/tools/fuzz/run.sh controls              # ssffs / ssffsr controls, 120 s each
```

`run.sh controls` checks that the ssffs and ssffsr harnesses still find what they are for. Each
patch in `controls/` breaks one check in a copy of `ssffs.c` or `ssffsr.c` (the sources are not
touched) and names its harness and the abort it must cause (`Expect:`, an extended regex on the
log). One container builds each library once, then each patched copy, and fuzzes it from the
seeds; a control not caught within the time, or whose patch no longer applies with no fuzz, is
reported as `MISSED` and the run goes on, then exits 1. Logs are in
`build/fuzz/controls/<name>/log`. The nine controls: the bound on a record's length
removed (`ssffs_length`: an access outside the region), the ssffsr service-record check removed (ASan), an assertion on a bad sector-header
CRC of ssffs or on a bad ssffsr record-header CRC (must abort as accidental damage), a loop on a bad
sector-header CRC (must be stopped by the 2 s limit, not by libFuzzer's 30 s timeout), a ReadFile
or ReadRecord outcome outside its doc row (`ssffs_contract`, `ssffsr_contract`), and an
assertion on repeated reads that disagree (`ssffs_marginal`, `ssffsr_marginal`). On 2026-12-20
the first four were caught within 55,000 inputs in each of three runs; with the torn-slot seed
all five were caught in 50 s, the three CRC controls on the seeds. On 2026-12-22 all seven
were caught, the two contract controls within 11,763 inputs and on the seeds; then, built
natively with clang, all nine, the two marginal ones within 39 inputs. The ssffs ones were written
again for its new layout: on 2026-12-31 all nine were caught in 100 s each, built natively; and
once more for the ssffs of one ring: on 2027-01-01 all nine in 120 s each (`ssffs_length` after
9,091 inputs, the others within 107).

`FUZZ_NATIVE=1 unittest/tools/fuzz/run.sh ssffs 60` builds and runs on the host with its own
clang and OpenSSL headers: no container and no network. An abort makes the run exit 1. Set
`TMPDIR` to a disk if `/tmp` is RAM and small.

Without it, builds inside a `gcc:latest` Docker container (apt-installs clang +
libssl-dev). podman's `docker` CLI works as well; when SELinux is enforcing
the repository is mounted with the `:z` label. Only the sources git tracks are
built (listed with `git ls-files` on the host), so untracked or locally excluded files
in a working tree are left out; a harness that fails to build stops the run rather
than fuzzing a binary left from an earlier one. Output goes to `build/fuzz/<target>/`. Crash inputs land at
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
decoder, and the one in `unittest/_net/ssfhttphdr_ut.c` it was copied from, also counted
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

`fuzz_httpc` (2026-12-02; same host, clang 23 native): its first seed run
aborted in `_SSFHTTPCRetry`, a real bug. A request made on a kept (READY)
connection is queued for ssfsm; with thread support 1 an app loop runs
`SSFHTTPCTask()` before `SSFSMTask()`, so the READY pump read bytes already
waiting and posted a failure, which the request then got in SENDING: an
assertion with a retry allowed, else a false `MALFORMED`. The READY pump now
leaves a busy connection alone, and a unit test (KeepAlive T5) covers it. Six
deliberate breaks of ssfhttpc.c were then tried for 60 s each: a Content-Length
body delivered past its length, a re-offer missing a byte, the block leaked and
HEAD given a body each abort; interim heads taken as final and a connection
kept with bytes after the response do not (they change which valid outcome the
client picks, which no generic oracle judges) and are caught by the unit tests.
A clean 600 s run: 15,135,202 inputs, 25,183 exec/s, 8,504 new units, 0 aborts
(peak RSS 510 MB). Through `run.sh` (podman, `gcc:latest`): 60 s, 1,532,524
inputs, 0 aborts. Replaying the corpus reaches 70% of ssfhttpc.c's lines; the
rest is outside the harness (TLS, timeouts, streamed uploads, cancel, the app
closing mid-request, connect failures, blocked sends, the helpers), all unit
tested.

`fuzz_httpd` (2026-12-12; same host, clang 23 native): no server finding. The first
runs showed only gaps in the harness. SSE streams sent nothing, because a used-up client
stream ended at once, so the hold byte was added. `readyFn` was never reached, because the
app retried every round, so the wait mode was added. A HEAD oracle that guessed from the
bytes missed a body sent after HEAD, so `X-Seq` was added. Three deliberate breaks of
ssfhttpd.c then each abort within 60 s: a Content-Length one too large, a body sent for
HEAD, and no `doneFn` on CLIENT_CLOSED. A clean 600 s run: 1,552,339 inputs, 2,582 exec/s,
10,108 new units, 0 aborts (peak RSS 473 MB). Through `run.sh` (podman, `gcc:latest`):
60 s, 154,830 inputs, 0 aborts. Replaying the corpus reaches 96% of ssfhttpd.c's lines
(assertions included). What it does not reach is outside the harness: timeouts (408, idle,
send and shutdown deadlines, SSE keep-alive), a listener that fails to open, the Date field
not fitting, `SSFHTTPDIsRunning`/`SSFHTTPDGetLocal` and the poll-interval clamp. The unit
tests cover all of these.

`fuzz_tlsd` (2026-12-13; same host, clang 23 native; the ClientHello stage of ssftlsd, before
the server flight exists): no finding. A deliberate wrong alert for a bad server_name aborts
within 60 s. A clean 600 s run: 12,736,272 inputs, 21,191 exec/s, 0 aborts (peak RSS 440 MB);
then 120 s more from the seven seeds, 0 aborts. Replaying the corpus reaches 84% of
ssftlsd.c's lines and every line of the ClientHello parser and selection except the share
sizes of SecP256r1MLKEM768 and SecP384r1MLKEM1024 when chosen with a share. What it does not
reach is outside the harness (the setters' refusals, other certificate key types, handshake
timeouts, application data, `open()`/`pollOpen()`/`shutdown()`), covered by the unit tests.
With the server flight (Step 4 of `wip/tlsd_plan.txt`): a change_cipher_spec sent without a
legacy_session_id aborts within 60 s once seed s8 is there (unseen in 60 s without it). A clean
600 s run: 1,034,452 inputs, 1,721 exec/s (each accepted ClientHello now costs a key exchange
and a signature), 0 aborts (peak RSS 451 MB).
With the HelloRetryRequest (Step 5): a second change_cipher_spec after the retry's ServerHello
aborts at once on seed s9. A clean 600 s run: 1,579,569 inputs, 2,628 exec/s, 0 aborts (peak
RSS 454 MB).

`fuzz_ssffs` on the ssffs of one ring (2027-01-01; native clang): 166,281 inputs in 60 s, and
170,168 at program unit 16 with `SSF_FS_SECTOR_PROGRAMS` 24 (`FUZZ_FS_DEFS`); 0 aborts, 0
time-outs.

`fuzz_ssffsr` on the ssffsr of a strict ring (2027-01-01; native clang): 53,430 inputs in 60 s, 0
aborts, no allowed stop. Its four controls are caught in 60 s each: `ssffsr_contract` on the
seeds, `ssffsr_crc_trap` in 16 inputs, `ssffsr_marginal` in 69, `ssffsr_svc` in 26,529, and on
the seeds once the input that found it was added to them.

`fuzz_ssffsr` and `fuzz_ssffs` on the modules before those (2026-12-20; same host, clang 23
native): no finding. The
only allowed stop is the simulator refusing a program over bytes that are not erased, on
crafted ssffs images. Three runs of 50 s each at program unit 1, and two at 16: 34,000 to
40,000 inputs per ssffs run, 55,000 to 64,000 per ssffsr run, 0 aborts. Through `run.sh`
(podman, `gcc:latest`), 60 s each: 40,171 and 71,605 inputs, 0 aborts. Controls, each a
copy with one change: the slot extent-count bound removed (audit mutant C04_cnt) aborts
under UBSan in all three runs; the service-record check removed (fsr C04_svc) aborts under
ASan in both; an assertion on a bad slot CRC, or a loop on one, aborts in mode 2 at once;
a loop on a CRC-valid slot with unknown flags is stopped and counted. The second record fit
check removed (fsr C04_fit) is not caught in 2 x 120 s, as in the audit: an earlier check
covers it. Then 600 s each, encrypted, at program units 1 and 16: ssffs 334,912 and 386,344
inputs, ssffsr 601,535 and 587,063, 0 aborts (peak RSS 451 MB). Replaying those corpora
reaches 83% of ssffs.c's lines and 94% of ssffsr.c's. Most of the rest are the unit-test hooks,
Format's failure paths (the harness formats only at start-up) and rare decay recovery.

`fuzz_tlv` and `fuzz_ini` (2026-12-24; x86-64 Linux, the host's clang, no container): 50 s each,
4,309,541 inputs in the variable field mode, 8,136,784 in the fixed one and 751,284 for ssfini,
0 aborts. Nine deliberate breaks in scratch copies (ssftlv: a value one byte past the data or
the caller's buffer, a missing length field, a Put that wants or allows a byte too many; ssfini:
no length limit, the wrong line end when both kinds are present, whitespace kept in a section or
a name) each abort within 2,800 inputs.

## Seed corpus

`unittest/tools/fuzz/seed_ssffs/` and `unittest/tools/fuzz/seed_ssffsr/` hold `m<mode>_i<image>`:
per image a raw input, three CRC-fixed patches, and a history with a torn cut and one kind of
damage. `seed_ssffs/m2_i0_torn` leaves a directory torn by the cut, so the CRC controls are caught on
the seeds at once rather than when the fuzzer finds one. `seed_ssffsr/m1_i3_svc` forges a service
record in the newest sector, for the `ssffsr_svc` control.

`unittest/tools/fuzz/seed_tlv/` holds items with fields of one, two and four bytes, a repeated
tag and a value cut short; `unittest/tools/fuzz/seed_ini/` each line kind, both line ends, a
section without its `]`, and texts of exactly the longest length and one more.

`unittest/tools/fuzz/seed_aes_ctr/`, `unittest/tools/fuzz/seed_ecdsa_verify/`,
`unittest/tools/fuzz/seed_utf8/`, `unittest/tools/fuzz/seed_awsprov/`, `unittest/tools/fuzz/seed_uri/`,
`unittest/tools/fuzz/seed_httphdr/`, `unittest/tools/fuzz/seed_httpc/`, `unittest/tools/fuzz/seed_httpd/`,
`unittest/tools/fuzz/seed_mqttpkt/`,
`unittest/tools/fuzz/seed_mqttc/`, `unittest/tools/fuzz/seed_mldsa/` (committed; `p_` patches, `r_` raw,
`s_` signing, `k_` secret key) and `unittest/tools/fuzz/seed_slhdsa/` (committed; per set
`p_` patches, `r_` raw, `s_` stream: chunked, `s_r_` R changed and `s_pk_` key
changed at End), `unittest/tools/fuzz/seed_mlkem/` (`m0`..`m3` per mode, `s0` / `s1` per set),
`unittest/tools/fuzz/seed_lms/` (no patches, per vector), `unittest/tools/fuzz/seed_asn1/` (the
CMS fixtures' certificates and messages, and a row of primitives), `unittest/tools/fuzz/seed_x509/`
(`p_` the fixture certificates to parse, `c_` no chain patch, `l_` an empty leaf) and
`unittest/tools/fuzz/seed_cms/` (`p_` no patch and `r_` the raw message, per fixture) and
`unittest/tools/fuzz/seed_tlsd/` (a usual ClientHello; a hybrid share with server_name, ALPN
and record_size_limit; an Ed25519 certificate with early_data and a final pre_shared_key; a
ClientHello split across two records; no key share at all; no group in common; a TLS 1.2
ClientHello without extensions; RFC 8448's ClientHello, with no legacy_session_id; a retry
then a second ClientHello) hold seed
inputs the fuzzer mutates from. The mqttpkt
seeds (committed) are named by mode: `f_` streams (a session's packets, UTF-8
topics, a 2-byte length, a non-minimal length, malformed and partial headers),
`s_` topics and filters, `c_` CONNECT and `u_` SUBSCRIBE argument sets. The mqttc
seeds (committed) cover each subscription set, refused filters, a refused CONNACK
then retries, reconnects, stopping with a publish in flight, protocol errors, an
oversized PUBLISH, a topic one byte too long, a control-packet burst larger than
the event pool, a will with credentials, each open() and shutdown() fault, Stop() in
each state, mixed SUBACK results, and the inputs of the findings below. The httphdr seeds (committed) start with the split-seed
byte, then a response. The httpc seeds (committed) are the unit tests' response
vectors (each framing, interim heads, an early 413, trailers, bad framing, a
stale kept connection, bytes after a response, idling in READY) and the httphdr
seeds, each behind a control header. The httpd seeds (committed) cover a pipelined mix, a
chunked upload, Expect, SSE (ending, large events, waiting for `readyFn`, the client going
away), static files with gzip choice and If-None-Match, CORS preflights, Host checks,
CONNECT and `OPTIONS *`, an oversized target and head, too many fields, parameters and
auth, HEAD on each kind of response, HTTP/1.0, more connections than slots, refused uploads
and malformed requests. The uri seeds (committed) are RFC 3986,
RFC 2732 and RFC 9110 examples from `unittest/_codec/ssfuri_ut.c`, plus a mixed
percent-encoding input and one with an embedded NUL. The awsprov seeds (committed) were built from the
`unittest/_net/ssfawsprov_ut_fix.h` fixtures: for each function its valid inputs and a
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

`fuzz_sntpc` (2026-12-03; same host, clang 23 native, plus one run through
`run.sh`). Two harness faults came up first and were fixed in the harness: a
wait ended by its timer event can complete a whole failed query inside one
`SSFSMTask()` (so the state need not change), and a reply within 2 ticks of
both the delay and the distance limits has three acceptable verdicts, not two.
Sixteen deliberate breaks of ssfsntpc.c then each abort: thirteen in the parser
(the length check one byte short, version 2 accepted, the origin check removed
or moved after the Kiss-o'-Death check, RATE taken as DENY, stratum 16
accepted, a zero T2 accepted, T3 before T2 accepted, the delay tolerance
doubled, the distance limit 10 ticks higher, no era mapping, the time not
halving the delay, root delay not halved), and three in the client (DENY not
disabling, the RATE cap removed, a disabled server not skipped), all within a
second on the seeds. The unmodified code replays every seed clean. A clean
600 s native run: 3,961,221 inputs, 6,591 exec/s, 1,751 new units, 0 aborts
(peak RSS 452 MB); `unittest/tools/fuzz/run.sh sntpc 60` from a clean checkout:
397,388 inputs, 0 aborts.

`fuzz_mqttpkt` and `fuzz_mqttc` (2026-12-03; x86-64 Linux, clang 23 native, plus
one run of each through `run.sh`). The codec harness grew from the scratch harness
of the ssfmqttc / ssfmqttpkt audit (`wip/mqttc_audit.txt` C12). Ten deliberate breaks of
ssfmqttpkt.c each abort within seconds: the shortest-length rule removed (P03), a
PUBACK with id 0 accepted, SUBACK code 3 accepted, DUP at QoS 0 accepted, '+' in an
inbound topic accepted, the will retain flag dropped, ConnectLen() one byte short,
SUBSCRIBE QoS bytes fixed at 1, '#' accepted inside a filter, and a PUBLISH payload
one byte short. A clean 300 s native run: 11,577,069 inputs, 3,357 new units, 0
aborts (peak RSS 840 MB); `unittest/tools/fuzz/run.sh mqttpkt 60` from a clean checkout:
2,778,367 inputs, 0 aborts.

The client harness found a real bug within a second of its first run (C14 in
`wip/mqttc_audit.txt`): a PUBLISH larger than `rxBlockSize` is skipped as it streams, and
the skip checked its topic for UTF-8 and U+0000 but not for '+' or '#', so an
oversized PUBLISH with a wildcard topic was dropped and acknowledged instead of
ending the connection with PROTOCOL as a smaller one does. The skip now checks for
wildcards, with unit test cases and the input as a seed (`oversize_wildcard`). Two
harness faults came up next and were fixed in the harness: PUBACKs were required in
PUBLISH order, which the client documents it does not keep after a drop (MQTT-IOP-07,
won't do; seed `puback_order`), and the reference's per-connection packet table was
fixed at 256 entries, so a later PUBLISH behind 252 PUBACKs went unrecorded (seed
`many_pubacks`). Seven deliberate breaks of ssfmqttc.c each abort: a PUBACK sent for
the wrong id, a delivered payload one byte short, a SUBSCRIBING failure reported as
DISCONNECTED, an rx block never freed (DeInit's pool check), any PUBACK completing a
publish, '+' accepted in an inbound topic, and C03's one-control-event gate removed
(on the `ctl_burst` seed). A clean 600 s native run: 4,928,304 inputs, 11,252 new
units, 0 aborts (peak RSS 512 MB); `unittest/tools/fuzz/run.sh mqttc 60` from a clean
checkout: 754,279 inputs, 0 aborts.

Later the same day the client harness gained the 5th header byte, for what its
first coverage measurement (gcov, corpus replayed through the harness) showed
unreached: 87.4% of ssfmqttc.c's lines. Nine more deliberate breaks of ssfmqttc.c
each abort on the first input: CONNECT without the password, a downgraded filter
reported as granted, a refused open() reported as PEER_CLOSED, pollOpen()'s
WANT_READ taken as a failure, shutdown()'s WANT_WRITE taken as done, a best-effort
DISCONNECT on Stop() while CONNECTING, GetSubResult() answering outside CONNECTED,
TxPublish() accepting when not ready, and TxPublish() accepting a packet larger than
a tx block; the seven earlier breaks still abort. A clean 600 s native run:
4,919,826 inputs, 11,290 new units, 0 aborts (peak RSS 509 MB);
`unittest/tools/fuzz/run.sh mqttc 60`: 655,653 inputs, 0 aborts. Line coverage of
ssfmqttc.c is now 90.2% (85.9% from the seeds alone) and of ssfmqttpkt.c 95.5%.
What is left is mostly what ssfsm's real-tick timers drive (keep-alive, the
timeouts, the subscribe retry, inbound deferral), which the unit tests cover.

`fuzz_mldsa` (2026-12-06; x86-64 Linux, clang 23 native, OpenSSL 4.0.3; default
sets ML-DSA-65 and -87; `wip/mldsa_audit.txt`). Four deliberate breaks of ssfmldsa.c
each abort on the committed seeds: unused hint bytes not checked, the secret-key
check ignoring tr, the context string left out of mu, and a non-zero rnd in
deterministic signing. The unmodified code replays every seed clean. A clean
900 s native run: 20,667 inputs, 22 exec/s (each input is a signature, a key
generation or several verifications on both sides, under ASan), 330 new units,
0 aborts (peak RSS 382 MB). Not yet run through `run.sh` (the container image
must carry OpenSSL 3.5 or later).

`fuzz_slhdsa` (2026-12-08; x86-64 Linux, clang 23 native, OpenSSL 4.0.3; both families, all
twelve sets; `wip/slhdsa_audit.txt`). Three deliberate breaks of ssfslhdsa.c each abort on the
committed seeds: the context string left out of M', and End skipping its R compare or its key
compare (the `s_r_` and `s_pk_` seeds were added for these two). A fourth, a root compare one
byte short, is not caught and cannot be: no damaged signature reaches it (the unit test covers
it through a seam). The unmodified code replays every seed clean. A clean 600 s native run: 10,776
inputs, 17 exec/s (each input is two or three verifications on each side, under ASan), 201 new
units, 0 aborts (peak RSS 367 MB). Not yet run through `run.sh` (the container image must carry
OpenSSL 3.5 or later).

`fuzz_mlkem`, `fuzz_lms`, `fuzz_asn1`, `fuzz_x509` and `fuzz_cms` (2026-12-11; x86-64 Linux,
clang 23 native, OpenSSL 4.0.3; `wip/crypto_audit.txt` KEM-01, CMS-08). One deliberate break
per harness aborts on its intended check: an ML-KEM decapsulation that never selects the
rejection key, an LMS root compare that always passes, a DER long-form length that need not be
minimal, a chain that skips the certificate signature check, and a CMS verify that skips the
message-digest compare. The unmodified code then ran clean natively: mlkem 180 s (128,739
inputs), lms 120 s (7,661; each input is two HSS verifications under ASan), asn1 120 s
(2,278,576), x509 600 s (269,375) and cms 240 s (123,534), 0 aborts. Building the harnesses
found two oracle errors, both fixed in the harnesses: OpenSSL refuses an ML-KEM decapsulation
key whose s no longer matches ek, which FIPS 203 7.3 does not ask for; and OpenSSL decodes
every ANY field of a certificate where ssfx509 keeps some raw (Name values, signature and
public key algorithm parameters). Not yet run through `run.sh`.
