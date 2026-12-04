# TLS client interop set

Regression tests for the TLS 1.3 client (`_net/ssftlsc`) against independent implementations:
OpenSSL `s_server` and GnuTLS `gnutls-serv` over loopback, and optionally the public broker
test.mosquitto.org and two public X25519MLKEM768 sites. Each row states its expected outcome and is checked automatically.

These are not part of the unit tests (`unittest/ssf`): they need real TLS servers, and `--public` needs
the internet. The deterministic tests, including RFC 8448 replays and negative tests on the server
flight, are in `unittest/_net/ssftlsc_ut.c`.

## Requirements

Linux, `gcc`, `ninja`, `python3`, `openssl` and `gnutls-serv` (`gnutls-utils`). The X25519MLKEM768
rows need both servers built with it: OpenSSL 3.5 or later, and a GnuTLS that lists
`GROUP-X25519-MLKEM768` in `gnutls-cli --list` (checked with OpenSSL 4.0.3 and GnuTLS 3.8.13).

## Running

```
unittest/tools/tlsc-interop/run.sh               # local rows (240), about 40 s
unittest/tools/tlsc-interop/run.sh --public      # also test.mosquitto.org
unittest/tools/tlsc-interop/run.sh --aws         # also AWS IoT Core (see below; aws-setup.sh first)
unittest/tools/tlsc-interop/run.sh --self-test   # broken clients must fail exactly their rows (below)
unittest/tools/tlsc-interop/run.sh --asan        # drivers built against the ASan / UBSan objects
unittest/tools/tlsc-interop/run.sh --only TEXT   # rows whose name contains TEXT
```

`run.sh` builds the unit-test objects (`ninja`), compiles `tlsc_interop.c` and `ssftlsc.c` against
them four times (the default client, which is `SSF_TLSC_CONFIG_X25519MLKEM768` policy 1; one with
`SSF_TLSC_CONFIG_KEY_UPDATE_RECORDS=3` for the rekeying rows; policies 0 and 2), each pair with the
same options since they can change the session's size, generates fresh certificates
(`gen-certs.sh`, valid 30 days, in a temporary directory) and runs `interop.py`.

`--self-test` checks that the rows can see a broken client: a client with the AES-128-CCM key the
wrong length must fail exactly the CCM matrix rows (40), and clients whose X25519MLKEM768 secret is
X25519 || ML-KEM instead of ML-KEM || X25519 (RFC 10024 4.3; made by `break_order.py`) must fail
exactly the rows where the client reports that group (85 of 240: OpenSSL 3.5+ and Python's `ssl`
pick the hybrid by default, so most rows on default server groups use it).

## Rows

| Set | Rows | What |
|-----|------|------|
| matrix | 160 | {s_server, gnutls-serv} x 4 suites x 4 groups (x25519, P-384, P-256 through a HelloRetryRequest, X25519MLKEM768) x 5 server keys (P-256, P-384, RSA-2048, RSA-4096, Ed25519): the forced suite and group negotiated, data echoed |
| pq | 33 | X25519MLKEM768 at client policies 0, 1 and 2 against 10 server group configurations (hybrid only, hybrid and X25519 in either order, no hybrid, P-384 or P-256 only; s_server and gnutls-serv): the group and HelloRetryRequest each policy must give, and no common group at policy 0 against a hybrid-only server (`handshake_failure`); an Ed25519 client certificate over the hybrid; ALPN after a policy-2 HelloRetryRequest. Handshake sizes are measured (below) |
| alpn | 10 | server choices, no overlap (`no_application_protocol`), none offered, after an HRR |
| mtls | 14 | client certificates of every key type, a chain with an intermediate, schemes the server refuses (empty Certificate, `certificate_required`), another CA (`unknown_ca`) |
| trust | 5 | trust anchors loaded from the system CA bundle and the test CAs with `SSFTLSCTrustFromPEM()` |
| cert | 2 | server certificates refused by policy, with the trace's explanation: X.509 v1, v3 without subjectAltName |
| keyupdate | 5 | server KeyUpdates (requested or not), the client rekeying every 3 records |
| record size | 2 | server records of at most 512 bytes; a 512-byte `record_size_limit` splitting an RSA-4096 client flight |
| mqtt | 9 | the driver's CONNECT (`--client-id`, `--keepalive`) checked byte by byte by a strict local TLS 1.3 stand-in in `interop.py`: the default, a 128-byte and a 129-byte client id (CONNACK 2), a 20000-byte one (3-byte remaining length), keepAlive 0 and 1300, a CONNECT the stand-in closes on, a CONNACK with session present (refused: clean session), a non-numeric keepAlive |
| public | 8 | test.mosquitto.org: 8886 (Let's Encrypt, system roots) with MQTT CONNACK; 8883 (refused: its certificate is X.509 v1); 8884 mutual TLS; a verified handshake with pq.cloudflareresearch.com and www.google.com (port 443, system roots). Each prints the group negotiated, which is not checked: a public server may change it |
| aws | 9 | AWS IoT Core (AWSPROV-V01, `--aws`): 8883 and 443 with ALPN `x-amzn-mqtt-ca` to CONNACK 0, a 128-byte client id, exactly one of Amazon Root CA 1 and 3 verifying the chain; recorded only (`SEEN`): 443 without ALPN, a 129-byte client id, keepAlive 10 and 1300, no client certificate |

## X25519MLKEM768 rows and handshake sizes

The pq rows connect through a relay in `interop.py` that records each TLS record, and the run ends
with a table of the handshake up to the client's Finished: `rtt` (ClientHello flights, so 2 after
a HelloRetryRequest), `ch1` / `ch2` (each ClientHello record), `shs` (HelloRetryRequest and
ServerHello records), `c2s` / `s2c` (all bytes each way), record headers included. Seen with host
`localhost` and a P-256 server certificate:

| Client policy, group negotiated | rtt | ClientHello | HRR + ServerHello | c2s | s2c |
|---------------------------------|-----|-------------|-------------------|-----|-----|
| 0, X25519 | 1 | 302 | 127 | 366-374 | 800-885 |
| 1, X25519MLKEM768 | 1 | 1,524 | 1,215 | 1,588-1,596 | 1,887-1,972 |
| 1, X25519 (server without the hybrid) | 1 | 1,524 | 127 | 1,588-1,596 | 801-885 |
| 2, X25519MLKEM768 | 1 | 1,387 | 1,215 | 1,451-1,459 | 1,887-1,972 |
| 2, X25519 after a HelloRetryRequest | 2 | 1,387 + 203 | 93 + 127 | 1,654-1,662 | 892-978 |
| 2, P-384 after a HelloRetryRequest | 2 | 1,387 + 268 | 93 + 192 | 1,719 | 959-960 |
| 0 / 1 / 2, P-256 after a HelloRetryRequest | 2 | 302 / 1,524 / 1,387 + 234-236 | 93 + 160 | 600-1,824 | 926-928 |

The ranges span the two servers (GnuTLS's flight is larger) and the ECDSA signature's length.
`gnutls-serv` requests a client certificate unless given `-a`, so against it the client also sends
an empty Certificate message (RFC 8446 4.4.2) in its Finished flight: the 8 B by which `c2s`
differs between the two servers.
GnuTLS 3.8.13 picks X25519 over X25519MLKEM768 whenever both are enabled, whatever their order in
`--priority` (OpenSSL's own client gets X25519 too), so a policy-2 client pays a
HelloRetryRequest there and still ends with X25519; the rows expect what was seen. Expectations are
fixed in the rows: a server whose choice changes in a later release fails its row.

## test.mosquitto.org

`--public` runs `public-certs.sh`, which fetches the Mosquitto CA and, for port 8884, generates a
P-256 and an RSA-2048 key and requests client certificates from test.mosquitto.org/ssl with
placeholder subjects only (`C=XX, O=SSF Test, CN=ssf-tlsc-interop-*`). They are cached in
`.cache/` (git-ignored) and requested again within 7 days of expiry (they last 90 days).
Port 8884 serves the same X.509 v1 certificate as 8883, which the client refuses by design, so
its rows run with the server unauthenticated (the unit-test build's opt-in).

## AWS IoT Core

`--aws` connects to your account's AWS IoT Core `iot:Data-ATS` endpoint (AWSPROV-V01 in
`awsprov_plan.txt`). It needs AWS CLI v2, configured (`aws configure`, or `AWS_PROFILE` and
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
