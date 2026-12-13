# TLS server interop set

Regression tests for the TLS 1.3 server (`_net/ssftlsd`) with real clients over loopback sockets
(ssfnetsock): openssl `s_client`, curl and Python's `ssl` module, talking HTTPS to `ssfhttpd`
over an `ssftlsd` listener. Each row states its expected outcome and checks it on both sides:
what the client reports, and the server's own trace (suite, group, signature scheme,
HelloRetryRequest, KeyUpdate, alerts).

These are not part of the unit tests (`unittest/ssf`): they need real clients. The
deterministic tests are in `unittest/_net/ssftlsd_ut.c` (the RFC 8448 trace replayed, and an
in-process loopback with `ssftlsc`), and the fuzz target is `unittest/tools/fuzz/fuzz_tlsd.c`.

## Requirements

Linux, `gcc`, `ninja`, `python3`, `curl`, and `openssl` 3.5 or later (for ML-KEM and ML-DSA).

## Running

```
unittest/tools/tlsd-interop/run.sh               # every row (43), about 15 s
unittest/tools/tlsd-interop/run.sh --asan        # the driver built against the ASan / UBSan objects
unittest/tools/tlsd-interop/run.sh --only TEXT   # rows whose name contains TEXT
unittest/tools/tlsd-interop/run.sh --verbose     # also show what every passing row saw
unittest/tools/tlsd-interop/run.sh --self-test   # against a deliberately broken server (below)
```

`run.sh` builds the unit-test objects (`ninja`) and compiles `tlsd_interop.c` against them. It
makes fresh certificates and keys with the client set's
[`gen-certs.sh`](../tlsc-interop/gen-certs.sh) (nothing is kept in the repository), then runs
`interop.py`.

`tlsd_interop` serves `/hello`, `/bytes/{n}`, `POST /echo` and `/who` (the client
certificate's SHA-256, read with `SSFTLSDConnGetPeerCertHash(SSFHTTPDGetTransport(req), ...)`)
and `/alpn` (the protocol chosen, from `SSFTLSDConnGetALPN()`)
on one loopback listener until SIGTERM. Its options set the certificate and key, client
authentication and ALPN; they are listed at the top of `tlsd_interop.c`. It prints one line per
request, one per finished request, and the server's TLS trace at INFO and above.

Each row starts its own server. A row fails if:

- a check fails;
- the server exits non-zero or prints a sanitizer report or an assertion;
- a handled request ends other than SENT or CLIENT_CLOSED.

## Rows

| Set | Rows | What |
|-----|------|------|
| Suites | 5 | AES-128-GCM, AES-256-GCM, ChaCha20-Poly1305 and AES-128-CCM each alone; a client offering only AES-128-CCM-8 gets handshake_failure (the server does not accept it, as ssftlsc never offers it). |
| Groups | 9 | X25519, secp256r1, secp384r1, X25519MLKEM768, SecP256r1MLKEM768 and SecP384r1MLKEM1024 each alone, with no HelloRetryRequest. HelloRetryRequest: a share for ffdhe2048 only with secp384r1 listed; an X25519 share with X25519MLKEM768 listed, upgraded by a retry (D05a). No common group: handshake_failure. |
| Server keys | 8 | P-256, P-384, Ed25519, RSA-2048 and RSA-4096 (rsa_pss_rsae_sha256), ML-DSA-65 and ML-DSA-87, and ML-DSA-65 sent with its intermediate. ML-DSA-44 is off in the default build. |
| Protocol | 5 | ALPN, the choice read back with `SSFTLSDConnGetALPN()` (`/alpn`): `h2,http/1.1` offered, `http/1.1` chosen; none offered, none chosen; only `h2` offered: no_application_protocol. A TLS 1.2-only client: protocol_version. KeyUpdate from `s_client` (`K` then `k`): the requested one answered with the server's own. |
| Client certificates | 9 | Required: P-256, P-384, Ed25519, RSA-2048, ML-DSA-65, and P-256 with its intermediate, each verified and its hash served by `/who`. Required with none: certificate_required, nothing served. Requested with none: served, `/who` says none. From a CA not trusted: unknown_ca. |
| curl | 6 | GET; 10 MB; a 1,500-byte POST echoed; ALPN (curl offers h2 and http/1.1; the server reports http/1.1 and HTTP/1.1 is used); a client certificate; 8 clients at once (handshake permits queue the rest). |
| python | 1 | `http.client` over `ssl`, TLS 1.3 only: a GET and a POST on one connection. |

`--self-test` replaces `ssftlsd`'s object with one whose server CertificateVerify context
string is wrong (RFC 8446 4.4.3). Every row that completes a handshake must then fail, and only
the four refusal rows (which end before the server signs) may pass. The run passes if that is
what happens. It shows that the rows check the server's signature, not only that a connection
was made.

## Not covered

- **0-RTT:** the server sends no NewSessionTicket (D09), so no client can try early data
  against it. The skip of 0-RTT records is tested in `ssftlsd_ut.c`.
- **record_size_limit:** none of these clients sends one. The loopback tests cover it.

## Results

2026-12-13, Fedora, OpenSSL 4.0.3, curl 8.21 (OpenSSL 4.0.3), Python 3: 43 of 43 pass, also
with `--asan`; `--self-test` passes (39 handshake rows fail with a bad signature, the 4 refusals
pass).
