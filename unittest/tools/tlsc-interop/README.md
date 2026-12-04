# TLS client interop set

Regression tests for the TLS 1.3 client (`_net/ssftlsc`) against independent implementations:
OpenSSL `s_server` and GnuTLS `gnutls-serv` over loopback, and optionally the public broker
test.mosquitto.org. Each row states its expected outcome and is checked automatically.

These are not part of the unit tests (`unittest/ssf`): they need real TLS servers, and `--public` needs
the internet. The deterministic tests, including RFC 8448 replays and negative tests on the server
flight, are in `unittest/_net/ssftlsc_ut.c`.

## Requirements

Linux, `gcc`, `ninja`, `python3`, `openssl` (1.1.1 or later) and `gnutls-serv` (`gnutls-utils`).

## Running

```
unittest/tools/tlsc-interop/run.sh               # local rows (167), about 30 s
unittest/tools/tlsc-interop/run.sh --public      # also test.mosquitto.org
unittest/tools/tlsc-interop/run.sh --aws         # also AWS IoT Core (see below; aws-setup.sh first)
unittest/tools/tlsc-interop/run.sh --self-test   # a client with AES-128-CCM broken must fail exactly the CCM rows
unittest/tools/tlsc-interop/run.sh --asan        # drivers built against the ASan / UBSan objects
unittest/tools/tlsc-interop/run.sh --only TEXT   # rows whose name contains TEXT
```

`run.sh` builds the unit-test objects (`ninja`), compiles `tlsc_interop.c` against them (twice:
once with `SSF_TLSC_CONFIG_KEY_UPDATE_RECORDS=3` for the rekeying rows), generates fresh
certificates (`gen-certs.sh`, valid 30 days, in a temporary directory) and runs `interop.py`.

## Rows

| Set | Rows | What |
|-----|------|------|
| matrix | 120 | {s_server, gnutls-serv} x 4 suites x 3 groups (x25519, P-384, P-256 through a HelloRetryRequest) x 5 server keys (P-256, P-384, RSA-2048, RSA-4096, Ed25519): the forced suite and group negotiated, data echoed |
| alpn | 10 | server choices, no overlap (`no_application_protocol`), none offered, after an HRR |
| mtls | 14 | client certificates of every key type, a chain with an intermediate, schemes the server refuses (empty Certificate, `certificate_required`), another CA (`unknown_ca`) |
| trust | 5 | trust anchors loaded from the system CA bundle and the test CAs with `SSFTLSCTrustFromPEM()` |
| cert | 2 | server certificates refused by policy, with the trace's explanation: X.509 v1, v3 without subjectAltName |
| keyupdate | 5 | server KeyUpdates (requested or not), the client rekeying every 3 records |
| record size | 2 | server records of at most 512 bytes; a 512-byte `record_size_limit` splitting an RSA-4096 client flight |
| mqtt | 9 | the driver's CONNECT (`--client-id`, `--keepalive`) checked byte by byte by a strict local TLS 1.3 stand-in in `interop.py`: the default, a 128-byte and a 129-byte client id (CONNACK 2), a 20000-byte one (3-byte remaining length), keepAlive 0 and 1300, a CONNECT the stand-in closes on, a CONNACK with session present (refused: clean session), a non-numeric keepAlive |
| public | 6 | test.mosquitto.org: 8886 (Let's Encrypt, system roots) with MQTT CONNACK; 8883 (refused: its certificate is X.509 v1); 8884 mutual TLS |
| aws | 9 | AWS IoT Core (AWSPROV-V01, `--aws`): 8883 and 443 with ALPN `x-amzn-mqtt-ca` to CONNACK 0, a 128-byte client id, exactly one of Amazon Root CA 1 and 3 verifying the chain; recorded only (`SEEN`): 443 without ALPN, a 129-byte client id, keepAlive 10 and 1300, no client certificate |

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
