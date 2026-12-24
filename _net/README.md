# Network

[SSF](../README.md)

Network protocol clients and servers, and the byte stream transport and listener interfaces they run on.

| Module | Description | Source Files | Documentation |
|--------|-------------|--------------|---------------|
| ssfawsprov | AWS IoT Core Fleet Provisioning over MQTT (CreateCertificateFromCsr, RegisterThing); not yet validated against a live AWS account | ssfawsprov.c, ssfawsprov.h | [ssfawsprov.md](../docs/_net/ssfawsprov.md) |
| ssfhttphdr | HTTP/1.1 request and response head builders, strict request and response head parsers, HTTP-date formatting (RFC 9112) and body framing checks (Transfer-Encoding, Content-Length) and a streaming chunked decoder and encoder; shared by HTTP users | ssfhttphdr.c, ssfhttphdr.h | [ssfhttphdr.md](../docs/_net/ssfhttphdr.md) |
| ssfhttpc | HTTP/1.1 client: several connections, plaintext, TLS or mutual TLS; keep-alive and retry, streamed uploads and downloads with back-pressure, cancel, Basic auth and body-to-buffer helpers | ssfhttpc.c, ssfhttpc.h | [ssfhttpc.md](../docs/_net/ssfhttpc.md) |
| ssfhttpd | HTTP/1.1 server for web services used by browser (AJAX) apps: several listeners and connections over ssfnet listeners, Server-Sent Events, CORS, static files | ssfhttpd.c, ssfhttpd.h | [ssfhttpd.md](../docs/_net/ssfhttpd.md) |
| ssfmqttc | MQTT 3.1.1 client, QoS 0 and 1, single connection | ssfmqttc.c, ssfmqttc.h | [ssfmqttc.md](../docs/_net/ssfmqttc.md) |
| ssfsntpc | SNTPv4 client (RFC 5905 section 14) over a UDP transport: up to 3 servers by IPv4 address or DNS name; sticky failover, retry backoff, Kiss-o'-Death; tested against chronyd and public servers | ssfsntpc.c, ssfsntpc.h | [ssfsntpc.md](../docs/_net/ssfsntpc.md) |
| ssfmqttpkt | MQTT 3.1.1 control packet framing, encoding and decoding | ssfmqttpkt.c, ssfmqttpkt.h | — |
| ssfnet | Non-blocking byte stream transport and listener interfaces | ssfnet.h | [below](#ssfnet-transport-interface) |
| ssfnetsock | Plaintext TCP or UDP transport and TCP listener over BSD sockets or Winsock, with non-blocking name resolution | ssfnetsock.c, ssfnetsock.h | [below](#ssfnetsock-tcp-and-udp-transport) |
| ssftlsc | TLS 1.3 client transport (RFC 8446) over another transport; carries MQTT over TLS | ssftlsc.c, ssftlsc.h | [below](#ssftlsc-tls-13-client) |
| ssftlsd | TLS 1.3 server (RFC 8446) as a listener over another listener: HTTPS with ssfhttpd; ALPN, server_name check, optional client certificates | ssftlsd.c, ssftlsd.h | [ssftlsd.md](../docs/_net/ssftlsd.md) |
| ssftlsrec | TLS 1.3 record connection shared by the TLS roles: records, alerts, close_notify, KeyUpdate, application keys, exporter, certificate checks; applications use only its trust store | ssftlsrec.c, ssftlsrec.h | [ssftlsrec.md](../docs/_net/ssftlsrec.md) |
| ssfnetws | WebSocket client transport (RFC 6455) over another transport: ws:// on ssfnetsock, wss:// on ssftlsc; carries MQTT over WebSockets | ssfnetws.c, ssfnetws.h | [ssfnetws.md](../docs/_net/ssfnetws.md) |

## ssfnet Transport Interface

- A transport is a table of six non-blocking operations plus an implementation context. A client
  holds a pointer to it and never looks inside; an implementation embeds the table as the first
  member of its own struct and recovers itself from the pointer.
- Every call returns immediately, name resolution included: an implementation must resolve a host
  name asynchronously and report progress through `pollOpen()`. A result of `WANT_READ` or
  `WANT_WRITE` means nothing was done and the caller should try again after the transport becomes
  readable or writable, or after a short delay while opening.
- Lifecycle: `open()` starts a connection; `pollOpen()` is called until it stops returning `WANT_*`
  and reports `SUCCESS` or failure; `send()` and `recv()` are valid only after `SUCCESS`; `close()`
  is valid any time after `open()` and ends the connection unconditionally. After `close()` the
  transport may be opened again.
- `SSFTLSCIsClientHelloSent(session)` returns true if the last `open()`'s ClientHello was fully
  sent, so the server saw the handshake begin. After a failed open, false means the failure came
  first (the inner transport refused or did not connect, or the ClientHello was only partly
  written): a network or address problem. True means the server, or something on the path, did
  not complete TLS: a port that does not speak TLS, a reset after the ClientHello, a handshake
  failure. It is kept after the failure and after `close()`, and cleared by the next `open()`,
  so an application under ssfmqttc, ssfawsprov or ssfnetws, which see only a transport error and
  have closed the transport before they report it, reads it on its own session in its event
  handler.
- Graceful end: bytes `send()` accepted may still be buffered inside the transport (TLS holds a
  partly written record). `close()` never waits, so it may drop them. A caller that needs them
  delivered calls `shutdown()` until it stops returning `WANT_WRITE`, then `close()`. `shutdown()`
  is valid only after `pollOpen()` `SUCCESS`; `send()` is not valid after it, `recv()` still is.
- IPv4 only. SSF is not designed for an IPv6 stack: a host is a DNS name or a dotted IPv4 address,
  a name is resolved to IPv4 addresses only, and `open()` returns false for an IPv6 literal (any
  host containing `':'`). A host with no IPv4 address fails to open.
- `CLOSED` is an orderly end by the peer or a reset; `ERROR` is anything else. Callers treat both
  as fatal for the connection. Over ssftlsc, `SSFTLSCIsPeerCloseNotify()` tells an orderly TLS
  closure (the server's close_notify) from an incomplete close (the connection ended without it).
- All calls come from one thread.
- Datagram transports. A transport is a byte stream unless its implementation says otherwise;
  ssfnetsock opened with `SSF_NETSOCK_TYPE_UDP` is a datagram transport. On one, `open()` fixes a
  single peer and datagrams from any other source are never received; `send()` sends all of
  `bufLen` as one datagram (`SUCCESS` with `*sentOut == bufLen`) or sends nothing; `recv()`
  returns at most one datagram per call, truncated to `bufSize` with the rest lost (a caller that
  must reject oversize datagrams passes one byte more than the largest it accepts and treats
  `*gotOut == bufSize` as oversize); an empty datagram is discarded, so `SUCCESS` still means
  `*gotOut >= 1`; `CLOSED` is never returned, and an ICMP error such as port unreachable is
  `ERROR`; `shutdown()` returns `SUCCESS` at once. The table below describes byte streams.

| Operation | Results |
|-----------|---------|
| `open(t, hostStr, hostSize, port)` | `hostStr` is NUL terminated within `hostSize`. Returns false if the attempt could not be started (bad or IPv6 host, no resources); true once it is in progress or done. |
| `pollOpen(t)` | `SUCCESS` when connected; `WANT_READ`/`WANT_WRITE` while in progress; `CLOSED` or `ERROR` when the attempt failed. |
| `send(t, buf, bufLen, sentOut)` | `SUCCESS` with `*sentOut >= 1` bytes accepted (may be fewer than `bufLen`); `WANT_WRITE` with `*sentOut == 0` when the transport cannot take any right now. |
| `recv(t, buf, bufSize, gotOut)` | `SUCCESS` with `*gotOut >= 1` bytes received; `WANT_READ` with `*gotOut == 0` when none are available; `WANT_WRITE` with `*gotOut == 0` when none are available and the transport's own bytes wait to be written (TLS: a record `send()` took, part-written), so wait for writability rather than readability; `CLOSED` when the peer has finished sending. |
| `shutdown(t)` | Delivers every byte `send()` accepted and ends this side of the stream (for TLS, close_notify). `SUCCESS` when done; `WANT_WRITE` while bytes remain (retry when writable); `CLOSED` or `ERROR` if they cannot be delivered. A transport whose accepted bytes are already committed (a socket) returns `SUCCESS` at once. Repeating it after `SUCCESS` returns `SUCCESS`. |
| `close(t)` | Ends the connection or attempt and releases its resources. Never waits; see `shutdown()`. |

### ssfnet Listener Interface

- A listener is a table of three non-blocking operations, embedded first in its implementation's
  struct like a transport. It accepts byte stream connections for a server.
- `accept()` adopts a connection into a child transport the caller supplies. The child must be an
  idle (initialized, not open) instance of the listener's own implementation, such as a TCP
  `SSFNetSock_t` for an ssfnetsock listener. After `SUCCESS` the child is connected: `send()`,
  `recv()`, `shutdown()` and `close()` work as for an opened transport, and `pollOpen()` is not
  called. After the child's `close()` it may be used for another `accept()` or an `open()`.
- A layered listener, such as [ssftlsd](../docs/_net/ssftlsd.md)'s, wraps another listener and
  yields its own children, so a server above it is unchanged.
- `isSecure` is true if the listener's connections are TLS to the client; ssfhttpd refuses
  `https://` targets where it is false. ssftlsd sets it, ssfnetsock and ssfnettreck clear it, and
  a listener of your own must do one or the other. Set it yourself, after the listener's init,
  where something in front of the device ends TLS and is the only way in.
- IPv4 only, as for transports. All calls come from one thread.

| Operation | Results |
|-----------|---------|
| `listen(l, localInOut, backlog)` | Binds `localInOut->ip` (0.0.0.0 for every local address) and `localInOut->port` (0 lets the stack choose; the chosen port is written back) and starts listening with up to `backlog` pending connections (0 means the stack's default). Returns false if the address cannot be bound or the listener is already listening. |
| `accept(l, child, peerOutOpt)` | `SUCCESS` when one pending connection was adopted into `child`, with the peer's address in `*peerOutOpt` if given; `WANT_READ` when none is pending (`child` unchanged); `ERROR` when the listener failed or a connection could not be adopted (out of descriptors); `child` is unchanged and the caller retries later. |
| `close(l)` | Stops listening and releases the listener. Accepted children stay connected. The listener may listen again. |

## ssfnetsock TCP and UDP Transport

- Plaintext TCP or UDP: no TLS, no authentication. For hosted builds (Windows, Linux, macOS) and
  as the reference for porting the transport to an embedded IP stack.
- `SSFNetSockInit(s, type)` fixes the type for the life of the instance: `SSF_NETSOCK_TYPE_TCP`
  (byte stream) or `SSF_NETSOCK_TYPE_UDP` (datagrams; see the rules above). A UDP instance
  connects its socket to the first resolved address, which needs no round trip, so `pollOpen()`
  reports `SUCCESS` as soon as the name is resolved; a connect refused at once (no route) moves
  to the next address. Each `open()` gets a new OS-chosen source port.
- TCP and UDP instances share the lookup slots.
- A literal IPv4 address is parsed in `open()`. Because names resolve to IPv4 addresses only, a
  dual-stack host never connects over IPv6.
- A host name is resolved with the OS asynchronous resolver and polled by `pollOpen()`:
  `GetAddrInfoExW` with an event on Windows, `DNSServiceGetAddrInfo` on macOS, `getaddrinfo_a` on
  glibc. Elsewhere only literal addresses are accepted and `open()` of a name returns false.
- `close()` during a lookup returns at once. A lookup the OS cannot cancel keeps its slot until it
  finishes and is reclaimed by a later call.
- A TCP `open()` waits with `select()`, so on POSIX it fails if its descriptor would be `FD_SETSIZE`
  or above.
- One socket per instance. The instance must outlive the client that holds its transport.
- `close()` of a UDP instance discards any queued datagrams; the drain below is TCP only.
- On Windows, Winsock is started by the first `SSFNetSockInit()` or `SSFNetSockListenerInit()` and
  stopped once the last instance and listener are deinitialized and no abandoned lookup remains.
- TCP listener: `SSFNetSockListenerInit(ls)` prepares an `SSFNetSockListener_t`; pass
  `&ls->listener` to a server. Its children are TCP `SSFNetSock_t` instances in the closed state
  (initialized, not open). `listen()` sets `SO_REUSEADDR` on POSIX, so a restarted server can bind
  while old connections are in TIME_WAIT, and `SO_EXCLUSIVEADDRUSE` on Windows, so no other socket
  can take the port. `accept()` treats a connection the client abandoned before it was taken as
  nothing pending (`WANT_READ`); running out of descriptors is `ERROR`. An accepted child is
  non-blocking and closes like any connected instance (including the close drain below).
  `SSFNetSockListenerDeInit()` closes the listening socket; accepted children stay connected.

ssfnetsock is configured in `_opt/ssfnetsock_opt.h`:

- `SSF_NETSOCK_CONFIG_MAX_HOST_SIZE` bounds the host string, NUL included (2..256). A DNS name is
  at most 253 characters; a longer host makes `open()` return false.
- `SSF_NETSOCK_CONFIG_MAX_ADDRS` is the number of resolved addresses kept per `open()` (1..255).
  Connect attempts walk them in order, moving to the next when one fails; addresses beyond this
  are ignored.
- `SSF_NETSOCK_CONFIG_MAX_LOOKUPS` is the number of name lookups that may be in progress at once
  across all instances (1..255), including lookups still finishing after `close()` abandoned them
  because the OS could not cancel them. When all are in use, `open()` of a host name returns false.
- `SSF_NETSOCK_CONFIG_CLOSE_DRAIN_MAX` is the number of bytes `close()` reads and discards, without
  blocking, before closing a connected TCP socket. A socket closed with received data unread is reset
  (RST) rather than closed (FIN), and the peer may then drop the last bytes sent, such as a TLS
  alert. 0 disables the drain.

ssfnetsock needs a hosted OS's sockets, so it is not measured on Cortex-M4.

## ssftlsc TLS 1.3 Client

### Design

- TLS 1.3 client (RFC 8446, obsoleted by RFC 9846 with the same protocol; section numbers here are
  RFC 8446's unless stated) over any byte-stream `SSFNetTransport_t`, normally ssfnetsock. The
  session is itself an `SSFNetTransport_t`: pass `&session->transport` to a client such as
  ssfmqttc. `open()` opens the inner transport; `pollOpen()` drives the inner open and then the
  handshake; `send()`/`recv()` carry application data; `shutdown()` writes out a partly written
  record and close_notify; `close()` ends both and never waits, so bytes `send()` accepted can be
  lost without a `shutdown()` first. A record `send()` took may be part-written after `send()`
  returns; `recv()` and `send()` each push it on, and a `recv()` with nothing to read returns
  `WANT_WRITE` until it is out. A server close_notify that arrives while a record `send()`
  took is still part-written is answered once that record is out: until then `recv()`, `send()`
  and `shutdown()` return `WANT_WRITE` (retry when writable; `send()` takes no new bytes), then
  `CLOSED`, or `ERROR` if the record cannot be delivered.
- No I/O blocks and no threads are used. Public-key work runs inline in `pollOpen()`, in three
  steps: key exchange (a hybrid, X25519, P-256 or P-384), certificate chain verification,
  and the CertificateVerify signature. A call runs at most one step, then returns `WANT_WRITE`
  (call again soon: the next message may already be buffered, so do not wait for readability);
  the call that completes the triggering message (ServerHello, Certificate, CertificateVerify)
  also runs its step. One exception: the first call after the inner transport connects
  generates every ClientHello key share at once (with the defaults an X25519, a P-384 and an
  ML-KEM-768 key pair; a NIST hybrid sent as a share adds its curve's key pair and an ML-KEM
  key pair instead of ML-KEM-768 alone), and after a HelloRetryRequest the call that generates
  the new share may also run the key exchange if the ServerHello is already there. Each step occupies the caller for the whole computation: there is no finer
  split. Chain verification is the longest: it checks every signature in the chain plus the trust
  anchor's in one call, so its time grows with the chain length and is set by the slowest
  algorithms involved (P-384 and RSA-3072/4096 well above P-256, Ed25519 and RSA-2048). Size a
  single-threaded application's latency budget for that call.
- RSA keys are 2048 to 4096 bits ([ssfrsa.md](../docs/_crypto/ssfrsa.md)): a server or CA key larger
  than 4096 bits fails the handshake. The largest size enabled in `ssfrsa_opt.h` sets the RSA
  verify stack (about 4.2 KB at 4096, 2.5 KB at 2048 on Cortex-M4 -Os), whatever key size the
  server uses.
- Stack: `pollOpen()` needs about 10.3 KB below its caller's frame (Cortex-M4, gcc -Os, static call
  graph, `SSF_X509_CONFIG_MAX_CHAIN_DEPTH` 6; measured 2026-12-03 with
  [`tools/stack-usage`](../tools/stack-usage/run.sh)). The peak is chain verification: the 1.9 KB
  `SSFX509VerifyChainPurpose` frame, two parsed certificates, over an ECDSA signature check,
  which is deeper than an RSA one. The client's own CertificateVerify signature needs 10.1 KB
  with an RSA-4096 key (`SSFRSASignPSS`) and about 4.1 KB with P-256 / P-384 / Ed25519. With
  `SSF_TLSC_CONFIG_MLDSA` 2 the static peak is the ML-DSA client signature instead, 17.3 KB
  when ML-DSA-87 is built (measured 2026-12-06): `SSFMLDSASignFromSeed()` needs 10.4 / 13.9 /
  16.8 KB for the largest set built, whether or not an ML-DSA key is ever set, and
  `SSFMLDSASign()` (a key given as its expanded key) 7.8 / 9.9 / 11.9 KB. A build that only
  verifies ML-DSA servers (`SSF_TLSC_CONFIG_MLDSA` 1) stays at the chain verification peak. Not
  included: the inner transport's functions, the trace callback, libc and the port layer. Key
  exchange and the other steps need less. Each chain entry adds 2 bytes.
- Key exchange groups: the hybrids of RFC 10024 (X25519MLKEM768, SecP256r1MLKEM768,
  SecP384r1MLKEM1024), then X25519, P-256 and P-384, each only when built. One option per
  hybrid, `SSF_TLSC_CONFIG_GROUP_X25519MLKEM768`, `_SECP256R1MLKEM768` and
  `_SECP384R1MLKEM1024`: 0 not offered; 1 listed in supported_groups, reached through a
  HelloRetryRequest; 2 listed first, with its key share in ClientHello1 (at most one group).
  The defaults: X25519MLKEM768 2 when ML-KEM-768 is built, SecP256r1MLKEM768 1 when ML-KEM-768
  and P-256 are, SecP384r1MLKEM1024 1 when ML-KEM-1024 and P-384 are. ClientHello1 also carries
  X25519 (the X25519MLKEM768 share's key, RFC 9954 3.2) and P-384 shares, unless
  `SSF_TLSC_CONFIG_PQ_ONLY` is 1: then only the hybrid share, so a server without that hybrid
  costs a HelloRetryRequest round trip, while every other group is still listed. A
  NIST-curve hybrid's share has its own ECDH key, not the P-384 share's. X25519MLKEM768 puts
  ML-KEM first (ek || X25519 public key; secret K || X25519 secret); SecP256r1MLKEM768 and
  SecP384r1MLKEM1024 put ECDHE first (uncompressed point || ek; secret x || K). The share in
  ClientHello1 adds 1,220 / 1,253 / 1,669 bytes (X25519MLKEM768 / SecP256r1MLKEM768 /
  SecP384r1MLKEM1024), each group listed 2 more; the ServerHello grows by 1,088 / 1,121 /
  1,633 bytes against X25519. On a Cortex-A class core in Thumb-2 (qemu instruction counts),
  ClientHello1 takes 12.1 M instructions against 9.5 M without the X25519MLKEM768 share, and
  the key exchange 11.7 M against 4.4 M; with `SSF_SHA3_CONFIG_FAST_PERMUTATION` 10.8 M and
  8.1 M ([ssfsha3.md](../docs/_crypto/ssfsha3.md)). A ServerHello hybrid share of the wrong
  length is illegal_parameter, a decapsulation failure internal_error and an invalid ECDHE
  share (an all-zero X25519 secret, a point not on the curve) illegal_parameter (RFC 10024 4.2,
  4.3); the ECDH keys, the ML-KEM seed and the 64- or 80-byte secret are wiped as soon as the
  key exchange is done. Checked against OpenSSL 4.0.4 and GnuTLS 3.8.14 servers, each hybrid
  directly and through a HelloRetryRequest, and against public sites, in the
  [interop set](../unittest/tools/tlsc-interop/README.md). On the wire (host `localhost`, to
  the client Finished) the client sends 1,596 bytes with the defaults against 370 with no
  hybrid, and an X25519MLKEM768 server sends about 1,090 bytes more than an X25519 one. A
  server that only does classical groups costs `SSF_TLSC_CONFIG_PQ_ONLY` 1 a HelloRetryRequest
  (two round trips; so does GnuTLS 3.8.13, which prefers X25519 when it has both); one that only does a
  listed NIST-curve hybrid costs the defaults one (3,024 bytes sent for SecP256r1MLKEM768,
  3,440 for SecP384r1MLKEM1024), and 1,629 / 2,045 with that hybrid's share in ClientHello1.
- ML-DSA authentication (FIPS 204; draft-ietf-tls-mldsa-06, in the RFC Editor queue): the
  schemes mldsa44, mldsa65 and mldsa87 (0x0904 to 0x0906) are offered first in
  signature_algorithms, in that order, each when its set is built
  ([ssfmldsa](../docs/_crypto/ssfmldsa.md)), so a server that follows the client's order and holds
  both an ML-DSA and a classical certificate presents the ML-DSA one. The signature is pure
  ML-DSA over the RFC 8446 4.4.3 CertificateVerify content with an empty context string, and
  the scheme must be the one of
  the leaf certificate's key (an ML-DSA-65 key signs only as mldsa65). A CertificateVerify
  that fails is decrypt_error, as for every scheme. `SSF_TLSC_CONFIG_MLDSA` chooses: 0 no
  ML-DSA scheme offered or accepted; 1 ML-DSA servers verified; 2 also an ML-DSA client key
  (needs `SSF_MLDSA_CONFIG_ENABLE_SIGN`). The default is the highest the build allows. ML-DSA
  certificates and signatures are large, see `SSF_TLSC_CONFIG_MAX_HANDSHAKE_MSG` below: a
  server's CertificateVerify is 2.4 / 3.3 / 4.6 KB and each certificate 3.9 / 5.5 / 7.4 KB
  (ML-DSA-44 / 65 / 87). Costs: `SSFMLDSAVerify()` for the CertificateVerify and for each
  certificate, `SSFMLDSASign()` for the client's ([ssfmldsa Cost](../docs/_crypto/ssfmldsa.md#cost):
  on a 168 MHz Cortex-M4 of the order of 40 ms a verification and 0.13 to 0.25 s a signature
  for ML-DSA-65). Signing runs whole inside one `pollOpen()` call and its time varies: it
  repeats until a candidate passes (about 5 attempts on average for ML-DSA-65), and about one
  signature in 100 takes four times the mean. Checked against OpenSSL and GnuTLS servers for each
  set, both ways, in the [interop set](../unittest/tools/tlsc-interop/README.md#ml-dsa-rows-and-handshake-sizes),
  which also gives the handshake sizes and the instruction counts of each ML-DSA step.
- Client mode, full handshake only (no PSK resumption or 0-RTT). One connection per session.
  A HelloRetryRequest may select a group, send a cookie (a server that keeps no state until the
  client returns), or both. With only a cookie, ClientHello2 is ClientHello1 with the cookie
  added, on the same keys. The ServerHello's legacy_version must be 0x0303, else
  protocol_version (RFC 9846 4.2.3).
- Not implemented: certificate revocation (no OCSP stapling or status_request, no CRLs),
  certificate_authorities and oid_filters (in a CertificateRequest they are ignored, so the client
  sends its one certificate whatever they ask for), post-handshake client authentication, the
  rsa_pss_pss signature schemes, Ed448, X448, P-521, FFDHE groups, and record padding on send. Of the RFC 8446 9.1 mandatory-to-implement items,
  secp256r1 needs `SSF_EC_CONFIG_ENABLE_P256` and is reached only through a HelloRetryRequest
  (ClientHello1 does not carry its share), and rsa_pss_rsae_sha256 and rsa_pkcs1_sha256 need the
  RSA options. `TLS_AES_128_CCM_8_SHA256` is in ssftls but never offered.
- Randomness: the ClientHello random and legacy_session_id come from an ssfprng instance seeded
  by one `SSFPortGetEntropy()` draw, so no raw platform entropy is sent; the ephemeral private
  keys are drawn from `SSFPortGetEntropy()` directly, which must be fit for keys. A failure
  before the ClientHello is sent ends the attempt without sending anything.
- After the handshake, `recv()` parses handshake records: NewSessionTicket is checked only for its
  minimum length and skipped, its contents unparsed (no resumption, so no ticket is used);
  KeyUpdate (RFC 8446 4.6.3) moves receiving to the server's next key, and when the server asks,
  the client's own KeyUpdate goes out at the start of the next `send()`, before any data. The
  client also updates its key every `SSF_TLSC_CONFIG_KEY_UPDATE_RECORDS` records (default 2^24,
  under the AES-GCM limit of 5.5; at most 2^23 with AES-CCM). Anything else is
  unexpected_message. One `recv()` call reads at most 4 such records, then returns `WANT_READ`
  even if more are buffered; call it again.
- Client certificate (mutual TLS) is optional: `SSFTLSCSetClientCert()` with a chain and its
  ssfpkey key. When a server sends a CertificateRequest, the client signs with the first scheme in
  the server's signature_algorithms its key can make (P-256 / P-384 ECDSA, Ed25519, RSA-PSS rsae
  SHA-256 / SHA-384, ML-DSA-44 / 65 / 87 with `SSF_TLSC_CONFIG_MLDSA` 2) and sends Certificate,
  CertificateVerify and Finished; the Certificate is streamed from the caller's memory record by
  record, so any chain fits any record size. The signature is a fourth inline crypto step
  (`SIGN_CV`). An ML-DSA key is an [ssfpkey](../docs/_codec/ssfpkey.md) key of its seed (32 bytes,
  held in the key) or its expanded key (2.5 to 4.9 KB in caller memory, which signs with less
  stack, see Stack); `SSFTLSCSetClientCert()` checks it against the leaf certificate by the
  hash of the certificate's public key. Its CertificateVerify and Finished are built in the
  session's receive buffer, idle by then, and cut into records of the send size. With no certificate set, or no scheme the
  server accepts, the client answers with an empty Certificate (RFC 8446 4.4.2): a server that only
  asks carries on. One that requires a certificate sends certificate_required (or rejects the
  chain) after the client Finished, so `pollOpen()` has already reported success; the first
  `recv()` fails, and for certificate_required the trace says the server requires a client
  certificate.
- Trust anchors are DER certificates in caller memory (`SSFTLSRecTrustStore_t`, from ssftlsrec).
  From PEM, a single certificate or a CA bundle, `SSFTLSRecTrustFromPEM()` builds the store; it
  fails closed on anything that is not a certificate.
- The server's certificate must be X.509 v3 with a subjectAltName for the host name (or IP
  address) connected to; the Common Name is never used (RFC 9525). Public CAs always issue such
  certificates. A self-made broker certificate often lacks them (older `openssl x509 -req` without
  an extension file gives v1): issue it with e.g. `-addext "subjectAltName=DNS:broker.example"`
  (req) or an `-extfile` line (x509). The trace says which rule a refused certificate broke.
- ALPN (RFC 7301) is optional: `SSFTLSCSetALPN()` with the protocols to offer, `SSFTLSCGetALPN()`
  for the server's choice after the handshake.
- Cipher suites are offered in this order: ChaCha20-Poly1305 first (ssfchacha20 is constant-time
  while ssfaes, under AES-GCM and AES-CCM, is not, and it is fast without AES hardware), then
  AES-128-GCM (mandatory to implement; SHA-256 is cheaper than SHA-384 on 32-bit cores),
  AES-256-GCM and AES-128-CCM.
- `open()` takes an internationalized host name as A-labels (`xn--...`, RFC 6066 3); a name with a
  byte of 0x80 or more matches no certificate.
- IPv4 only (ssfnet.h): `open()` refuses an IPv6 literal host whatever the inner transport.
- A host ending in one dot, an absolute DNS name such as `example.com.`, is passed to the inner
  transport as given (the resolver adds no search domain), but sent as SNI and matched against
  the certificate without the dot (RFC 6066 3); `1.2.3.4.` is the IP literal 1.2.3.4. `open()`
  refuses `.` and a host ending in two dots.
- Chain limit: `SSF_X509_CONFIG_MAX_CHAIN_DEPTH`, the verifier's own. Certificates a server sends
  past it are dropped; if verification then fails, the trace says the chain was cut.
- The handshake has no timer of its own; the caller bounds it (ssfmqttc's connectTimeout).
- Certificate validity needs the time. `SSFRTCInit()` must have been called before a handshake
  with trust anchors; using ssfrtc uninitialized is a programming error and asserts (ssfrtc.md). A
  time that is not valid, or before `SSF_TLSC_CONFIG_MIN_TRUSTED_UNIX_SEC` (the simulated RTC reads
  1970 until `SSFRTCSet()`), fails the handshake with internal_error rather than checking
  certificates against it, unless `SSFTLSCSetValidityPolicy()` relaxes that.
- `SSF_TLSC_CONFIG_MAX_RECV_RECORD` (default 16384, 121..16384) is the largest record plaintext
  received and is advertised to the server as record_size_limit (RFC 8449); it sizes the
  session's receive buffer (this + 17 bytes). RFC 8446 5.1 lets a peer send up to 2^14 unless a
  smaller limit is negotiated, so keep 16384 unless the server and its certificate chain are
  known. It must hold: the server's largest handshake message whole, however it splits it into
  records, usually its Certificate (a few hundred bytes for one EC certificate, 2-5 KB with a
  public CA; test.mosquitto.org's Let's Encrypt chain is 4,106 bytes); its plaintext ServerHello
  / HelloRetryRequest (90-200 bytes; with a hybrid 1,210 for X25519MLKEM768, 1,243 for
  SecP256r1MLKEM768 and 1,755 for SecP384r1MLKEM1024; record_size_limit does not apply
  to them); and every record it sends, unless it honors record_size_limit (GnuTLS does; OpenSSL
  s_server was seen sending larger records). Too small, the handshake fails with internal_error
  and a trace ("fragment too large", "do not fit"). The build stops below the largest
  ServerHello it can receive: 121 bytes (X25519), 154 with P-256, 186 with P-384, and the hybrid
  minimums below.
- `SSF_TLSC_CONFIG_MAX_HANDSHAKE_MSG` (default 0; else `SSF_TLSC_CONFIG_MAX_RECV_RECORD` to
  65536) is the largest handshake message taken, when that is to be more than a record: the
  receive buffer becomes this + `SSF_TLSC_CONFIG_MAX_RECV_RECORD` + 17 bytes, and a message of
  up to this size is taken however the server cuts it into records (a record is decrypted
  behind the part of the message already held, so the buffer needs a record's room beyond the
  message). A longer message is internal_error at its header. At 0 the buffer is one record
  and the limit is as described above: a message that fits a record is always taken, a longer
  one never. It is needed for ML-DSA chains, the server's Certificate message being:

  | Certificates sent | ML-DSA-44 | ML-DSA-65 | ML-DSA-87 |
  |---|---|---|---|
  | leaf | 3.9 KB | 5.5 KB | 7.4 KB |
  | leaf + 1 intermediate | 7.9 KB | 10.9 KB | 14.8 KB |
  | leaf + 2 intermediates | 11.8 KB | 16.4 KB | 22.2 KB |

  (certificates with short names and few extensions; real ones are larger). With 16384-byte
  records the default takes all but the last, and the 16.4 KB one only by 31 bytes; for
  ML-DSA-87 with two intermediates set 24000 or more (a 40.4 KB receive buffer). With smaller
  records, set it to the largest Certificate message expected.
- `SSF_TLSC_CONFIG_MAX_SEND_RECORD` (default 8192) sizes the session's send buffer; a sender may
  always use smaller records.
- `SSF_TLSC_CONFIG_MAX_HRR_COOKIE` (default 0): HelloRetryRequest cookie bytes ClientHello2
  always has room for; each adds one byte (plus 6 once) to `SSF_TLSC_CH_SIZE`, so it may be at
  most `SSF_TLSC_CONFIG_MAX_SEND_RECORD` - 774 with no hybrid or ML-DSA (7,418 with the default
  8192-byte records), less with them (5,739 with the default groups and ML-DSA schemes); a
  larger value stops the build with an error naming it. At 0
  a cookie fits only in room left over (with a short host name and no ALPN, about 900 bytes with
  the default groups or 460 with no hybrid, when only a cookie is sent), and a cookie that does
  not fit ends the handshake with internal_error and the trace "HRR: ClientHello2 does not fit
  (cookie N bytes)". Servers seldom send one (RFC 8446 4.2.2: stateless or DoS-defending
  servers); set it for those that do.
- `SSF_TLSC_CONFIG_KEY_UPDATE_RECORDS` (default 2^24, 1..2^24): AES-GCM must not exceed 2^24.5
  full-size records per key (RFC 8446 5.5), so the default stays below that; with AES-CCM the
  key is updated after 2^23 records at the latest (RFC 9147 4.5.3), whatever this is.
  ChaCha20-Poly1305's limit is far higher, so updating early there costs one small record.
- `SSF_TLSC_CONFIG_ALLOW_UNAUTHENTICATED` defaults to 1 only when the ssftlsc unit test is built;
  override with -D. At 0 a session with no trust anchors can never connect.
- `SSF_TLSC_CONFIG_ALLOW_NO_SERVER_NAME` defaults to 1 only when the ssftlsc unit test is built;
  override with -D. At 1 it compiles in `SSFTLSCSetNoServerName()`; at 0 an empty host is always
  refused.
- `SSF_TLSC_CONFIG_ALLOW_VALIDITY_OPT_OUT` defaults to 1 only when the ssftlsc unit test is
  built; override with -D. At 1 it compiles in `SSFTLSCSetValidityPolicy()`; at 0 certificate
  dates are always checked and no trusted time always fails the handshake.
- **Production builds:** the ssftlsc unit test is built, and so the three `ALLOW_*` opt-ins above
  default to 1, while `SSF_CONFIG_ENABLE_UNIT_TESTS` (ssfport.h) is 1, its default. Set it to 0
  in a product: the opt-ins and the test hooks compile out, and a bring-up call such as
  `SSFTLSCSetUnauthenticated()` left in the code becomes a compile error instead of a client
  that accepts any server.
- `SSF_TLSC_CONFIG_MIN_TRUSTED_UNIX_SEC` (default 2025-01-01T00:00:00Z): an RTC reading before it,
  such as a device that booted at 0 (1970) or a failed read, means no trusted time.
- `SSF_TLSC_CONFIG_MAX_SEND_RECORD` must be at least `SSF_TLSC_CH_SIZE` (768 with no hybrid;
  2,443 with the defaults, whose largest ClientHello is a ClientHello2 carrying a
  SecP384r1MLKEM1024 share; 1,990 with X25519MLKEM768 alone; 2 more for each ML-DSA scheme
  offered; with `SSF_TLSC_CONFIG_MAX_HRR_COOKIE` set, up to that + 6 more): the ClientHello goes
  out as one plaintext record. With a cookie promised, ALPN may be at most 217 whatever the
  groups. `SSF_TLS_CONFIG_MAX_ALPN_LEN`
  may be at most `SSF_TLSC_CH_SIZE - 6 - SSF_TLSC_CH1_MAX_NO_ALPN` (217 with no hybrid): the
  largest ClientHello1 without ALPN (a 255-byte host name in server_name) is 545 bytes (1,771
  with the defaults; 2 more for each ML-DSA scheme), and ALPN adds 6 bytes plus the list.
- `SSF_TLSC_CONFIG_GROUP_*` (0, 1 or 2; see above): each needs its ML-KEM set and curve when not
  0, at most one may be 2, and `SSF_TLSC_CONFIG_PQ_ONLY` 1 needs one at 2.
  `SSF_TLSC_CONFIG_MAX_RECV_RECORD` must hold the largest listed hybrid's ServerHello whole: at
  least 1209 with X25519MLKEM768, 1242 with SecP256r1MLKEM768, 1754 with SecP384r1MLKEM1024.
  The former `SSF_TLSC_CONFIG_X25519MLKEM768` stops the build: its 0 is
  `SSF_TLSC_CONFIG_GROUP_X25519MLKEM768` 0, its 1 is 2, its 2 is 2 with
  `SSF_TLSC_CONFIG_PQ_ONLY` 1.
- `SSF_TLSC_CONFIG_MLDSA` (0, 1 or 2; see above) needs an ML-DSA parameter set when not 0. At
  2 it also needs `SSF_MLDSA_CONFIG_ENABLE_SIGN` 1 and a receive buffer that holds the client
  CertificateVerify and Finished of the largest set built (2,480 / 3,369 / 4,687 bytes):
  `SSF_TLSC_CONFIG_MAX_RECV_RECORD` of at least one less, unless
  `SSF_TLSC_CONFIG_MAX_HANDSHAKE_MSG` is set. Left undefined it is 2 when that holds, 1 when
  only a set is built, else 0.
- **No DBC in per-field encoding helpers:** `_SSFTLSCPut16`, `_SSFTLSCPut24`, `_SSFTLSCGet16`,
  `_SSFTLSCWBytes`, `_SSFTLSCW8` and `_SSFTLSCW16` run once per field for callers that validate the
  buffers.
- Known gaps are tracked in [wip/ssftlsc_punchlist.txt](../wip/ssftlsc_punchlist.txt); this
  module is not yet production ready.

<a id="tlsc-resources"></a>

### Resources

Cortex-M4, arm-none-eabi-gcc `-Os`; how the ranges are measured: [README](../README.md#interfaces).
Flash counts ssftlsc only; ssftlsrec (6.3–6.6 KB, shared with the server ssftlsd), ssftls,
ssfx509 and the crypto modules it uses add their own.

| Flash | Static RAM | Peak Stack | Heap |
|-------|------------|------------|------|
| 10.0–11.4 KB | — | 5.9–17.6 KB | — |

- **Peak Stack:** `pollOpen()` running chain verification: two parsed certificates (sized by the
  ssfx509 limits) over a signature check, 10.1 KB at the defaults and 14 KB with RSA-4096
  chains built; a P-256, RSA-2048 and ML-DSA-44 verify-only build peaks at 5.9 KB. With an
  ML-DSA client key possible (`SSF_TLSC_CONFIG_MLDSA` 2, the default when ML-DSA signing is
  built) the peak is that signature: 17.5 KB with ML-DSA-87 built. Not included: the inner transport, the trace
  callback, libc and the port layer.
- **Session:** `SSFTLSCSession_t` is caller owned, about 27 KB at the default record sizes; it is
  mostly the receive and send record buffers (`SSF_TLSC_CONFIG_MAX_RECV_RECORD`,
  `SSF_TLSC_CONFIG_MAX_SEND_RECORD`). The default hybrids add 1.7 KB (28,584 B against
  26,848 B with none; X25519MLKEM768 alone 28,136 B); ML-DSA adds the room for the server's
  public key, 0.2 KB more with ML-DSA-87 built (28,736 B), and
  `SSF_TLSC_CONFIG_MAX_HANDSHAKE_MSG` its own value.
- **ML-DSA:** authentication links [ssfmldsa](../docs/_crypto/ssfmldsa.md) (3.8 KB verify-only,
  8 KB with signing; ssfx509 links it already when a set is built); ssftlsc's own code grows by
  0.2 KB for verification and 0.2 KB more for the client key.
- **Hybrid groups:** they link [ssfmlkem](../docs/_crypto/ssfmlkem.md) and
  [ssfsha3](../docs/_crypto/ssfsha3.md), about 5.4 KB more flash in all; ssftlsc's own code grows by
  0.9 KB with the defaults (0.7 KB of it for SecP256r1MLKEM768 and SecP384r1MLKEM1024). The key
  exchange step's stack does not grow (the P-384 ECDH path stays deeper).
- **Debug:** `SSF_TLS_CONFIG_ENABLE_TRACE` and `SSF_TLSC_CONFIG_ALLOW_UNAUTHENTICATED` are off in
  every measured configuration.

### Functions

- `SSFTLSCInit(session, inner, trustStoreOpt)` initializes a session over `inner`, which must
  outlive it. `trustStoreOpt` is copied by value; the arrays it points to must stay valid. Pass
  `&session->transport` to the client. A session with no trust anchors fails closed: `open()`
  returns false, unless `SSFTLSCSetUnauthenticated()` has opted in (only possible when
  `SSF_TLSC_CONFIG_ALLOW_UNAUTHENTICATED` is 1).
- `SSFTLSRecTrustFromPEM()` (ssftlsrec, shared with the server) builds the trust store from a PEM
  certificate or bundle; see [ssftlsrec.md](../docs/_net/ssftlsrec.md#ssftlsrectrustfrompem).
- `SSFTLSCDeInit(session)` closes any connection, wipes the session and releases it.
- The setters below are called while the session is not open: before `open()`, after `close()`,
  or once its handshake or connection has failed (`SSFTLSCGetHandshakeState()` is
  `SSF_TLSC_HS_ERROR`). A call during a handshake or connection asserts. `open()` itself needs
  `close()` after a failure.
- `SSFTLSCSetUnauthenticated(session, allow)` opts in (`allow` true) to connecting with no trust
  anchors. The server certificate chain and host name are then NOT verified, so any party able to
  intercept the connection can impersonate the server. For tests and development only. Has no
  effect when trust anchors are configured: they are always used. Call while the session is not
  open. With `SSF_TLSC_CONFIG_ALLOW_UNAUTHENTICATED` 0 it is compiled out and any call is a
  compile error.
- `SSFTLSCSetNoServerName(session, allow)` opts in (`allow` true) to opening with an empty host,
  for a server that has no name to check, such as an EAP-TLS authentication server whose
  configuration names no server domain. With an empty host no server_name (SNI) is sent and the
  server chain is fully verified against the trust anchors (signatures, validity, CA constraints,
  serverAuth Extended Key Usage when present) but its names are not matched
  (`SSF_X509_PURPOSE_SERVER_AUTH_ANY_NAME`, see [ssfx509](../docs/_codec/ssfx509.md)). Any server
  holding a certificate that chains to a trust anchor is then accepted, so use it only with
  anchors dedicated to that server, such as a private RADIUS CA. A non-empty host is still sent
  as SNI and matched as usual. Without the opt-in `open()` returns false for an empty host. Call
  while the session is not open; it is kept across connections. With
  `SSF_TLSC_CONFIG_ALLOW_NO_SERVER_NAME` 0 it is compiled out and any call is a compile error.
- `SSFTLSCSetValidityPolicy(session, policy)` sets when the server chain's validity periods
  (certificate dates) are checked:
  - `SSF_TLSC_VALIDITY_ALWAYS`, the default: always; with no trusted time the handshake fails
    with internal_error.
  - `SSF_TLSC_VALIDITY_IF_TIME_KNOWN`: with a trusted time as ALWAYS; without one the dates are
    skipped and a warning is traced. For a device that must connect before it can learn the time.
  - `SSF_TLSC_VALIDITY_NEVER`: never; a warning is traced on every handshake. An expired or
    not-yet-valid server, intermediate or anchor certificate is accepted, so a certificate, and
    its key, stays usable forever after it expires.

  Every other chain check, and the server name, still runs under every policy
  (`SSFX509VerifyChainEx()`, see [ssfx509](../docs/_codec/ssfx509.md)). Call while the session is not
  open; it is kept across connections. With `SSF_TLSC_CONFIG_ALLOW_VALIDITY_OPT_OUT` 0 it is
  compiled out and any call is a compile error.
- `SSFTLSCSetClientCert(session, chainDerOpt, chainLensOpt, chainCount, keyOpt)` sets the client
  certificate presented when a server asks for one (mutual TLS): `chainDerOpt[0]` is the
  end-entity certificate, then any intermediates, each `chainLensOpt[i]` bytes of DER; `keyOpt` is
  its private key (ssfpkey). Nothing is copied: the arrays, certificates and key must stay valid
  while the session can connect. Returns false, leaving no certificate set, if the chain is
  malformed, the leaf does not parse, its public key is not the key's, or the build cannot sign
  with the key's type: a P-256 / P-384 key needs `SSF_ECDSA_CONFIG_ENABLE_SIGN` 1 (the
  `SSF_CRYPT_PROFILE_MIN_MEMORY` profile sets it to 0), an RSA key RSA-PSS, an ML-DSA key
  `SSF_TLSC_CONFIG_MLDSA` 2 and its parameter set. Pass NULL, NULL, 0,
  NULL to clear. Call while the session is not open.
  - The key must come from `SSFPKeyDecodeDER()` / `SSFPKeyDecodePEM()` / `SSFPKeyFromECPriv()`,
    which validate it and fill every field consistently. Only the type and public key are
    compared here; a hand-built `SSFPKey_t` whose other fields disagree (e.g. a scalar length
    that is not the curve's) is a programming error and asserts when the CertificateVerify is
    signed.
  - When a server asks for a certificate, the chain is sent only if every certificate in it is
    signed with a scheme the server lists (signature_algorithms_cert, else signature_algorithms;
    RFC 8446 4.4.2.3), a self-signed last certificate excepted; otherwise an empty Certificate. A
    leaf the server is likely to refuse (expired, Key Usage without digitalSignature, EKU without
    clientAuth) is traced as a warning and still sent: the server decides.
- `SSFTLSCSetALPN(session, protosOpt, count)` sets the protocols offered with ALPN (RFC 7301), in
  preference order: e.g. `"x-amzn-mqtt-ca"` for AWS IoT MQTT on port 443. Nothing is copied: the
  array and strings must stay valid and unchanged while the session can connect. Each name is a
  NUL-terminated string of 1..255 bytes; the names, each plus one length byte, must total at most
  `SSF_TLS_CONFIG_MAX_ALPN_LEN` (default 32; its limit is above). Returns false, leaving none set,
  otherwise. Pass NULL, 0 to clear. Call while the session is not open.
  - The server's answer must be exactly one of the offered names (else illegal_parameter). A
    server may also answer with none: the handshake still succeeds, and `SSFTLSCGetALPN()` says
    so; whether to carry on is the caller's decision. A server that requires ALPN and supports
    none of the names ends the handshake with no_application_protocol.
- `SSFTLSCGetALPN(session)` returns the protocol the server chose (the caller's own string from
  `SSFTLSCSetALPN()`), or NULL if it chose none or the handshake is not complete: the choice
  arrives before the server is authenticated, so it is reported only once `pollOpen()` has
  succeeded. Cleared when the connection closes and when `SSFTLSCSetALPN()` is called.
- `SSFTLSCExportKeyingMaterial(session, labelStr, contextOpt, contextLen, okmOut, okmLen)` writes
  `okmLen` bytes of TLS-Exporter keying material (RFC 8446 7.5):
  `HKDF-Expand-Label(Derive-Secret(exporter_master_secret, labelStr, ""), "exporter",
  Hash(context), okmLen)`. Returns false, writing nothing, unless the handshake is complete
  (`SSFTLSCGetHandshakeState()` is `_COMPLETE`); the exporter secret is wiped when the connection
  ends (a peer close_notify or alert, a failure, or `close()`), so export before then. An absent
  context (`contextOpt` NULL, `contextLen` 0) and an empty one give the same output, as RFC 8446
  7.5 asks. The output depends on `okmLen`: ask for the whole length a protocol defines, then
  split it. `labelStr` is 1 to `SSF_TLSC_EXPORT_MAX_LABEL_LEN` (249) characters and `okmLen` 1
  to `SSF_TLSC_EXPORT_MAX_OUT_LEN` (255) bytes; anything else asserts. EAP-TLS (RFC 9190 2.3)
  exports 128 bytes with label `EXPORTER_EAP_TLS_Key_Material` and the one-byte context 0x0D (the
  EAP-TLS Type-Code): the MSK is the first 64 bytes and the EMSK the last 64. The session keeps
  the hash-length exporter secret (48 bytes of RAM at most).
- `SSFTLSCSetTrace(session, traceFnOpt, traceCtxOpt)` sets an optional per-connection trace
  callback; a NULL `traceFnOpt` disables tracing.
- `SSFTLSCGetHandshakeState(session)` returns the current handshake state. `_SEND_CH` lasts until
  the inner transport is connected and the ClientHello is sent, `_RECV_SH` from then until the
  ServerHello (a HelloRetryRequest and the second ClientHello included). A failure sets
  `_ERROR`, and the call that sends the ClientHello may go on to read the ServerHello and fail
  there, so the state seen before a failing call does not tell whether the server saw the
  ClientHello: use `SSFTLSCIsClientHelloSent()`. The `_DERIVE_HS_KEYS` (ECDH and the handshake
  key schedule), `_VERIFY_CHAIN`, `_VERIFY_SIG` and `_SIGN_CV` (the client CertificateVerify
  signature) states are the inline crypto steps. `_RECV_FIN_SEND_FIN` also sends
  the client Finished when there is no client authentication; with it, `_SEND_CLIENT_CERT` and
  `_SEND_CV_FIN` send the client flight.
- `SSFTLSCIsPeerCloseNotify(session)` returns true if the server's close_notify ended this
  connection (RFC 8446 6.1); a plaintext close_notify, before the handshake keys, is a failed
  handshake and leaves it false. After `recv()` returns `CLOSED`, true is an orderly closure
  and false an incomplete close: the connection ended without close_notify, which RFC 8446 6.1
  warns can be a truncation attack, and after which RFC 9112 9.8 counts a response as complete
  only if its Content-Length or final chunk arrived. Only close_notify counts: a fatal alert
  makes `recv()` return `ERROR` and leaves it false, and user_canceled is ignored (RFC 9846 6.1).
  Read it before `close()`: like all connection state it is reset by `close()` and by `open()`.

## See Also

- [Finite State Machine](../_fsm/README.md) — ssfsm runs the MQTT client protocol logic and timers
- [Data Structures](../_struct/README.md) — ssfmpool and ssfll back the client's packet pools and queues
