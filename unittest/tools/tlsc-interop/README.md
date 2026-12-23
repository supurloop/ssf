# TLS client interop set

Regression tests for the TLS 1.3 client (`_net/ssftlsc`) against independent implementations:
OpenSSL `s_server` and GnuTLS `gnutls-serv` over loopback, and optionally the public broker
test.mosquitto.org and two public X25519MLKEM768 sites. Each row states its expected outcome and is checked automatically.

These are not part of the unit tests (`unittest/ssf`): they need real TLS servers, and `--public` needs
the internet. The deterministic tests, including RFC 8448 replays and negative tests on the server
flight, are in `unittest/_net/ssftlsc_ut.c`.

## Requirements

Linux, `gcc`, `ninja`, `python3`, `openssl` with its headers (for `stateless_server.c`) and
`gnutls-serv` (`gnutls-utils`). The hybrid
rows need both servers built with the RFC 10024 groups: OpenSSL 3.5 or later, and a GnuTLS that
lists `GROUP-X25519-MLKEM768`, `GROUP-SECP256R1-MLKEM768` and `GROUP-SECP384R1-MLKEM1024` in
`gnutls-cli --list` (checked with OpenSSL 4.0.4 and GnuTLS 3.8.14).
The ML-DSA rows need both servers to sign TLS 1.3 handshakes with ML-DSA keys (the same two
versions do) and an `openssl` that makes ML-DSA keys and certificates (3.5 or later).

## Running

```
unittest/tools/tlsc-interop/run.sh               # local rows (328), about a minute
unittest/tools/tlsc-interop/run.sh --public      # also test.mosquitto.org
unittest/tools/tlsc-interop/run.sh --aws         # also AWS IoT Core (see below; aws-setup.sh first)
unittest/tools/tlsc-interop/run.sh --self-test   # broken clients must fail exactly their rows (below)
unittest/tools/tlsc-interop/run.sh --asan        # drivers built against the ASan / UBSan objects
unittest/tools/tlsc-interop/run.sh --only TEXT   # rows whose name contains TEXT
```

`run.sh` builds the unit-test objects (`ninja`), compiles `tlsc_interop.c`, `ssftlsc.c` and `ssftlsrec.c` against
them ten times (the default client, called policy 1: the X25519MLKEM768 share, SecP256r1MLKEM768
and SecP384r1MLKEM1024 listed; one with `SSF_TLSC_CONFIG_KEY_UPDATE_RECORDS=3` for the rekeying
rows; policy 0, every `SSF_TLSC_CONFIG_GROUP_*` 0; policy 2, `SSF_TLSC_CONFIG_PQ_ONLY` 1; h256 and
h384, the SecP256r1MLKEM768 or SecP384r1MLKEM1024 share in ClientHello1 with X25519MLKEM768 listed;
`SSF_TLSC_CONFIG_MLDSA` 0 and 1; all three ML-DSA sets, and those with
`SSF_TLSC_CONFIG_MAX_HANDSHAKE_MSG=24000`), each set with the same options since they can change
the session's size. The two all-set clients also compile `ssfmldsa.c`, `ssfx509.c`, `ssfx509sig.c`, `ssfpkey.c` and
`ssfcms.c` again, against a copy of `ssfmldsa_opt.h` with every set on (the unit-test objects have
the default sets, ML-DSA-65 and -87). It then generates fresh certificates
(`gen-certs.sh`, valid 30 days, in a temporary directory) and runs `interop.py`.

`--self-test` checks that the rows can see a broken client: a client with the AES-128-CCM key the
wrong length must fail exactly the CCM matrix rows (40), and clients with each hybrid's secret in
the wrong order (RFC 10024 4.3: X25519 || K instead of K || X25519, K || ECDHE instead of ECDHE ||
K; made by `break_order.py`) must fail exactly the rows where the client reports a hybrid group
(145 of 328: OpenSSL 3.5+ and Python's `ssl` pick X25519MLKEM768 by default, so most rows on
default server groups use it), and clients that sign and verify ML-DSA with a one-byte context
string instead of the empty one must fail exactly the rows where the client reports an ML-DSA
scheme for either CertificateVerify (48 of 328).

## Rows

| Set | Rows | What |
|-----|------|------|
| matrix | 160 | {s_server, gnutls-serv} x 4 suites x 4 groups (x25519, P-384, P-256 through a HelloRetryRequest, X25519MLKEM768) x 5 server keys (P-256, P-384, RSA-2048, RSA-4096, Ed25519): the forced suite and group negotiated, data echoed |
| pq | 50 | X25519MLKEM768 at client policies 0, 1 and 2 against 10 server group configurations (hybrid only, hybrid and X25519 in either order, no hybrid, P-384 or P-256 only; s_server and gnutls-serv): the group and HelloRetryRequest each policy must give, and no common group at policy 0 against a hybrid-only server (`handshake_failure`); SecP256r1MLKEM768 and SecP384r1MLKEM1024 at policy 1, h256 and h384 against servers with one of them, both, or the default groups (each directly or through a HelloRetryRequest); an Ed25519 client certificate over the hybrid; ALPN after a policy-2 HelloRetryRequest. Handshake sizes are measured (below) |
| cookie | 10 | `stateless_server.c`, which keeps no state between the two ClientHellos (OpenSSL's `SSL_stateless()`): a HelloRetryRequest with only a cookie for each group a client sends a share for, a 250-byte cookie plus OpenSSL's own part, and a cookie with a group (P-256). `s_server -stateless` is not used: with OpenSSL 4.0.4 it fails on OpenSSL's own client too |
| alpn | 10 | server choices, no overlap (`no_application_protocol`), none offered, after an HRR |
| mtls | 14 | client certificates of every key type, a chain with an intermediate, schemes the server refuses (empty Certificate, `certificate_required`), another CA (`unknown_ca`) |
| trust | 5 | trust anchors loaded from the system CA bundle and the test CAs with `SSFTLSRecTrustFromPEM()` |
| cert | 2 | server certificates refused by policy, with the trace's explanation: X.509 v1, v3 without subjectAltName |
| keyupdate | 5 | server KeyUpdates (requested or not), the client rekeying every 3 records |
| record size | 2 | server records of at most 512 bytes; a 512-byte `record_size_limit` splitting an RSA-4096 client flight |
| mldsa | 61 | ML-DSA authentication (draft-ietf-tls-mldsa-06), [below](#ml-dsa-rows-and-handshake-sizes): ML-DSA-44 / 65 / 87 server certificates on s_server and gnutls-serv, alone and with an intermediate; over X25519MLKEM768; a server holding a P-256 and an ML-DSA-65 certificate; mixed chains; ML-DSA client keys in the three private key forms, with an intermediate, and a client flight split by a 512-byte `record_size_limit`; the clients built with `SSF_TLSC_CONFIG_MLDSA` 0 and 1; a 22 KB Certificate message with and without `SSF_TLSC_CONFIG_MAX_HANDSHAKE_MSG` |
| mqtt | 9 | the driver's CONNECT (`--client-id`, `--keepalive`) checked byte by byte by a strict local TLS 1.3 stand-in in `interop.py`: the default, a 128-byte and a 129-byte client id (CONNACK 2), a 20000-byte one (3-byte remaining length), keepAlive 0 and 1300, a CONNECT the stand-in closes on, a CONNACK with session present (refused: clean session), a non-numeric keepAlive |
| public | 8 | test.mosquitto.org: 8886 (Let's Encrypt, system roots) with MQTT CONNACK; 8883 (refused: its certificate is X.509 v1); 8884 mutual TLS; a verified handshake with pq.cloudflareresearch.com and www.google.com (port 443, system roots). Each prints the group negotiated, which is not checked: a public server may change it |
| aws | 9 | AWS IoT Core (AWSPROV-V01, `--aws`): 8883 and 443 with ALPN `x-amzn-mqtt-ca` to CONNACK 0, a 128-byte client id, exactly one of Amazon Root CA 1 and 3 verifying the chain; recorded only (`SEEN`): 443 without ALPN, a 129-byte client id, keepAlive 10 and 1300, no client certificate |

## Hybrid rows and handshake sizes

The pq rows connect through a relay in `interop.py` that records each TLS record, and the run ends
with a table of the handshake up to the client's Finished: `rtt` (ClientHello flights, so 2 after
a HelloRetryRequest), `ch1` / `ch2` (each ClientHello record), `shs` (HelloRetryRequest and
ServerHello records), `c2s` / `s2c` (all bytes each way), record headers included. Seen with host
`localhost` and a P-256 server certificate:

| Client policy, group negotiated | rtt | ClientHello | HRR + ServerHello | c2s | s2c |
|---------------------------------|-----|-------------|-------------------|-----|-----|
| 0, X25519 | 1 | 306 | 127 | 370-378 | 800-885 |
| 1, X25519MLKEM768 | 1 | 1,532 | 1,215 | 1,596-1,604 | 1,889-1,972 |
| 1, X25519 (server without the hybrid) | 1 | 1,532 | 127 | 1,596-1,604 | 800-885 |
| 2, X25519MLKEM768 | 1 | 1,395 | 1,215 | 1,459-1,467 | 1,889-1,971 |
| 2, X25519 after a HelloRetryRequest | 2 | 1,395 + 211 | 93 + 127 | 1,670-1,678 | 894-978 |
| 2, P-384 after a HelloRetryRequest | 2 | 1,395 + 276 | 93 + 192 | 1,735 | 959 |
| 0 / 1 / 2, P-256 after a HelloRetryRequest | 2 | 306 / 1,532 / 1,395 + 238-244 | 93 + 160 | 608-1,840 | 926-928 |
| 1 / h384, SecP256r1MLKEM768 after a HelloRetryRequest | 2 | 1,532 / 1,981 + 1,428 | 93 + 1,248 | 3,024-3,481 | 2,015-2,098 |
| h256, SecP256r1MLKEM768 | 1 | 1,565 | 1,248 | 1,629-1,637 | 1,923-2,005 |
| 1 / h256, SecP384r1MLKEM1024 after a HelloRetryRequest | 2 | 1,532 / 1,565 + 1,844 | 93 + 1,760 | 3,440-3,481 | 2,527-2,610 |
| h384, SecP384r1MLKEM1024 | 1 | 1,981 | 1,760 | 2,045-2,053 | 2,433-2,517 |

The ranges span the two servers (GnuTLS's flight is larger) and the ECDSA signature's length.
The ClientHellos are those of the default client, which lists two ML-DSA schemes (4 bytes) and,
except at policy 0, the hybrids without a share (4 bytes).
`gnutls-serv` requests a client certificate unless given `-a`, so against it the client also sends
an empty Certificate message (RFC 8446 4.4.2) in its Finished flight: the 8 B by which `c2s`
differs between the two servers.
GnuTLS 3.8.14 with X25519 and X25519MLKEM768 enabled takes the one the client lists first, whatever
their order in `--priority`, so the hybrid with this client; 3.8.13 always took X25519, at the cost
of a HelloRetryRequest at policy 2. The rows expect what 3.8.14 does. Expectations are
fixed in the rows: a server whose choice changes in a later release fails its row. OpenSSL 4.0.3
takes a NIST-curve hybrid the client sent a share for at once, its default groups included; with
no share among its groups it asks, by HelloRetryRequest, for the first in the client's
supported_groups order rather than its own.

## ML-DSA rows and handshake sizes

The mldsa rows use certificates and keys `gen-certs.sh` makes with `openssl` for each parameter
set: a CA, a server leaf, a client CA and a client leaf whose key file holds the seed only, an
intermediate, and for ML-DSA-65 the client key again as the expanded key and as both forms
(RFC 9881 section 6). Each row checks the scheme of the server's CertificateVerify (`sscheme`) and,
with a client certificate, of the client's (`scheme`): 0x0904, 0x0905, 0x0906.

What the rows fix, as seen with OpenSSL 4.0.3 and GnuTLS 3.8.13:

- Both servers sign with each set, send a chain with an intermediate, and accept an ML-DSA client
  key in each of the three key forms, with an intermediate, and with the client's flight cut into
  512-byte records.
- A server holding a P-256 and an ML-DSA-65 certificate (`s_server -dcert`) presents the ML-DSA
  one to the default client, which lists the ML-DSA schemes first, and the P-256 one to a client
  built with `SSF_TLSC_CONFIG_MLDSA` 0.
- The scheme follows the leaf's key, whatever signed the certificates: an ML-DSA-65 leaf under a
  P-256 or an RSA CA, a P-256 leaf under an ML-DSA-65 CA.
- The default client (ML-DSA-65 and -87) and an ML-DSA-44 server have no common scheme: the server
  answers `handshake_failure`. So does an ML-DSA-only server to a client built with the option 0.
- The option 0 takes the ML-DSA schemes out of the handshake only. A P-256 leaf under an ML-DSA-65
  CA is still accepted by that client: `s_server` sends the chain though the client did not list
  the scheme, and ssfx509 verifies an ML-DSA certificate signature whenever the set is built.
- A client built with the option 1 verifies an ML-DSA server and refuses an ML-DSA client key at
  `SSFTLSCSetClientCert()`.
- An ML-DSA-87 leaf with two intermediates (a 22.6 KB Certificate message) ends the handshake with
  `internal_error` and the trace's message size line at the default buffer, and is accepted by the
  client built with `SSF_TLSC_CONFIG_MAX_HANDSHAKE_MSG=24000`.

The rows named "sizes" only connect and close, through the recording relay, and the run ends with
their figures: `s2c` is every byte the server sent before the client's first protected record,
`c2s` the ClientHello and the client's whole flight, record headers included. Seen against
s_server with host `localhost`, X25519MLKEM768 and one certificate each way:

| Certificates | Server authentication, s2c | Mutual TLS, s2c | Mutual TLS, c2s |
|--------------|----------------------------|-----------------|-----------------|
| P-256 | 1,888 | 2,006 | 2,150 |
| ML-DSA-44 | 7,841 | 7,967 | 8,106 |
| ML-DSA-65 | 10,259 | 10,385 | 10,524 |
| ML-DSA-87 | 13,535 | 13,661 | 13,800 |

Without a client certificate the client sends 1,594 bytes (the ClientHello of the all-set client,
1,530, a ChangeCipherSpec and its Finished). For ML-DSA-65 the server's Certificate record is
5,613 bytes and its CertificateVerify record 3,339, and the client's flight is two records of
5,613 and 3,375 bytes (Certificate; CertificateVerify and Finished). Each side's flight grows by
about 6.0, 8.4 and 11.7 KB over P-256 for the three sets, and each intermediate adds a
certificate (4.0, 5.5, 7.5 KB). gnutls-serv's `s2c` differs only in what is not ML-DSA: it picks
X25519 over the hybrid (a ServerHello 1,088 bytes smaller) and, when it asks for no client
certificate, sends two session tickets with its flight (514 bytes).

## ML-DSA handshake cost

Executed instructions of one ML-DSA mutual-TLS handshake per parameter set, Thumb-2 (armv7-a,
gcc `-Os`) under qemu-arm, millions, compact / fast Keccak permutation
(`SSF_SHA3_CONFIG_FAST_PERMUTATION`). `mldsa-cost.sh` reproduces them (run it in the cross-test
image, which has `arm-linux-gnueabihf-gcc` and `qemu-arm-static`; about an hour). It replays the
unit test's handshake trace of each set (the server's leaf and intermediate under a root, all of
the set; X25519; a CertificateRequest; the client key as its seed) and counts each `pollOpen()`
call by the state it starts in. With the whole server flight received, a crypto step runs in the
call that completes the message that triggers it, so each column is a whole call:

| Set | ServerHello (X25519, keys) | Certificate (chain: 3 verifications) | CertificateVerify (1 verification) | Client signature: median (min-max of 5) |
|-----|------|------|------|------|
| ML-DSA-44 | 4.4 / 4.4 | 11.2 / 7.2 | 4.3 / 2.5 | 21.1 (10.8-30.7) / 8.6 (6.1-19.5) |
| ML-DSA-65 | 4.8 / 4.8 | 19.2 / 12.4 | 7.6 / 4.5 | 42.2 (17.8-73.3) / 43.7 (14.3-60.5) |
| ML-DSA-87 | 4.4 / 4.4 | 30.2 / 18.4 | 13.5 / 8.0 | 58.0 (30.9-150.2) / 24.0 (16.8-57.0) |

The Certificate column includes decrypting and parsing EncryptedExtensions, CertificateRequest
and the Certificate message, and the CertificateVerify column the transcript hash; the ML-DSA
verifications are most of both. The client signature is the Finished call with the client key
less the same call without one (an empty Certificate), so it includes sending the client's
flight. It is hedged: each signature takes a random number of attempts (on average 4.25, 5.1 and
3.85 for the three sets, FIPS 204), so five samples give only the spread; the mean is in
[ssfmldsa.md](../../../docs/_crypto/ssfmldsa.md#cost). The ServerHello call does not depend on the
set (ML-DSA-65's trace runs TLS_AES_256_GCM_SHA384, the others TLS_AES_128_GCM_SHA256).
Most of these instructions take one cycle on Cortex-M4: at 168 MHz the ML-DSA-65 chain is of the
order of 0.11 s (compact) and the server CertificateVerify 45 ms.

## test.mosquitto.org

`--public` runs `public-certs.sh`, which fetches the Mosquitto CA and, for port 8884, generates a
P-256 and an RSA-2048 key and requests client certificates from test.mosquitto.org/ssl with
placeholder subjects only (`C=XX, O=SSF Test, CN=ssf-tlsc-interop-*`). They are cached in
`.cache/` (git-ignored) and requested again within 7 days of expiry (they last 90 days).
Port 8884 serves the same X.509 v1 certificate as 8883, which the client refuses by design, so
its rows run with the server unauthenticated (the unit-test build's opt-in).

## AWS IoT Core

`--aws` connects to your account's AWS IoT Core `iot:Data-ATS` endpoint (AWSPROV-V01 in
`wip/awsprov_plan.txt`). It needs AWS CLI v2, configured (`aws configure`, or `AWS_PROFILE` and
`AWS_REGION`) for a test or sandbox account, with rights for
`iot:DescribeEndpoint`, `DescribeDomainConfiguration`, `CreateCertificateFromCsr`, `CreatePolicy`,
`AttachPolicy`, `DetachPolicy`, `UpdateCertificate`, `DeleteCertificate`, `DeletePolicy`.

```
unittest/tools/tlsc-interop/aws-setup.sh --dry-run    # prints the AWS calls, makes none
unittest/tools/tlsc-interop/aws-setup.sh              # creates the certificate and policy
unittest/tools/tlsc-interop/run.sh --aws --only aws   # the AWS rows
unittest/tools/tlsc-interop/aws-teardown.sh           # removes them, and the local key
unittest/tools/tlsc-interop/aws-selftest.sh           # checks both scripts against stub aws and curl
```

`aws-setup.sh` copies Amazon Root CA 1 and 3 from the system trust bundle (downloading them over
HTTPS, with a warning, only if the bundle has no copy), generates a P-256 key here (it never
leaves this host), has AWS issue an ACTIVE certificate from its CSR, creates a policy allowing
only `iot:Connect` for client ids `ssf-v01-*` (in the certificate's own partition, region and
account) and attaches it. Everything goes to `.cache/aws/` (git-ignored, files mode 600);
`SSF_AWS_DIR` may move it outside the repository, never elsewhere inside it. Each AWS resource is
recorded in `state.env` before or as it is created, and setup refuses to run twice or into a
directory holding other files.

`aws-teardown.sh` removes, in AWS's required order, what `state.env` records, dropping each step
from it once done (a resource already gone counts as done; one still in use is retried), so after
a failure running it again finishes the rest. It then deletes only the files setup wrote.

If the endpoint's TLS security policy has no TLS 1.3 (`IoTSecurityPolicy_TLS12_*`), setup stops
(exit 3) before creating anything and prints the `update-domain-configuration` command. Run it
yourself only if that suits the account: it changes the endpoint for every device on it. If the
policy cannot be read, setup stops (exit 4) unless run with `--force`.

The rows cost effectively nothing (a few connections of seconds each). The endpoint name and the
certificate id identify your account: keep them out of anything committed.
