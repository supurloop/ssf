# ssftlsd — TLS 1.3 Server

[SSF](../../README.md) | [Network](../../_net/README.md)

A non-blocking TLS 1.3 server (RFC 8446) as an [ssfnet listener](../../_net/README.md#ssfnet-listener-interface):
it wraps another listener (TCP, from [ssfnetsock](../../_net/README.md#ssfnetsock-tcp-and-udp-transport))
and hands out TLS children, so a server written against ssfnet, such as
[ssfhttpd](ssfhttpd.md), serves HTTPS unchanged. It offers the same suites, groups (the hybrid
post-quantum ones included) and key types as the client
[ssftlsc](../../_net/README.md#ssftlsc-tls-13-client), ALPN, a server_name check, and optional
client certificates (mutual TLS), from caller-owned buffers with no heap. RFC 9846 obsoletes
RFC 8446 with the same protocol; section numbers here are RFC 8446's.

[Dependencies](#dependencies) | [Design](#design) | [Client Certificates](#client-auth) |
[After the Handshake](#after) | [Example](#example) | [Configuration](#configuration) |
[Resources](#resources) | [API Summary](#api-summary) | [Function Reference](#function-reference)

<!-- doccheck: include ssftlsd.h ssfhttpd.h ssfnetsock.h ssfpkey.h ssfrtc.h -->

<a id="dependencies"></a>

## [↑](#ssftlsd--tls-13-server) Dependencies

- [`ssfport.h`](../../ssfport.h), [`ssfassert.h`](../../ssfassert.h),
  [`ssfnet.h`](../../_net/ssfnet.h)
- [`ssftlsrec`](ssftlsrec.md) — records, alerts, KeyUpdate, close_notify, the trust store and
  the certificate code shared with ssftlsc
- [`ssftls`](../_crypto/ssftls.md), [`ssfhkdf`](../_crypto/ssfhkdf.md),
  [`ssfsha2`](../_crypto/ssfsha2.md), [`ssfcrypt`](../../_crypto/ssfcrypt.h) — key schedule,
  transcript, record protection
- [`ssfx25519`](../_crypto/ssfx25519.md), [`ssfecdsa`](../_crypto/ssfecdsa.md) (ECDH),
  [`ssfmlkem`](../_crypto/ssfmlkem.md), [`ssfsha3`](../_crypto/ssfsha3.md) — key exchange, as
  built
- [`ssfecdsa`](../_crypto/ssfecdsa.md), [`ssfed25519`](../_crypto/ssfed25519.md),
  [`ssfrsa`](../_crypto/ssfrsa.md), [`ssfmldsa`](../_crypto/ssfmldsa.md),
  [`ssfpkey`](../_codec/ssfpkey.md), [`ssfprng`](../_crypto/ssfprng.md) — signing and the
  server's randoms
- [`ssfx509`](../_codec/ssfx509.md), [`ssfrtc`](../_time/ssfrtc.md) — client certificates and
  their dates

<a id="design"></a>

## [↑](#ssftlsd--tls-13-server) Design

**A listener of listeners.** [`ListenerInit`](#ssftlsdlistenerinit) wraps an inner listener;
`&ls->listener` is what a server is given; its `isSecure` is true, so ssfhttpd takes `https://`
targets from it. Each TLS child, an `SSFTLSDConn_t`, is paired with an
idle child of the inner listener by [`ConnInit`](#ssftlsdconninit); the server is given
`&conn->transport`. `accept()` returns as soon as the inner listener accepts a connection. The
handshake then runs inside the child's `recv()` and `send()`, which return `WANT_READ` or
`WANT_WRITE` until it completes, so the server's own timeouts (ssfhttpd's `headTimeout`) cover a
client that stalls. A child is never opened: `open()` returns `false` and `pollOpen()` `ERROR`.

**Handshake permits.** At most `SSF_TLSD_CONFIG_MAX_HANDSHAKES` children of one listener run a
handshake at once. Each child first reads and parses its ClientHello on its own, which is cheap;
it takes a permit only for the rest, so a client that connects and sends nothing, or sends its
ClientHello slowly, holds none (the server's own timeouts, such as ssfhttpd's `headTimeout`,
bound it). The others wait with their ClientHello parsed until a permit is free. Such a child
returns `WANT_READ`, but no byte will come: its client waits for the server, and what moves it
on is a permit freed by another child, which no socket event signals. Poll children in
`SSF_TLSD_CONN_WAIT_PERMIT` on a timer, as ssfhttpd does, not only when their socket is
readable, or they stall until the client gives up. A freed permit
goes to the first waiting child polled, not the one that has waited longest; a waiting child
has no deadline of its own, only the server's timeouts. An app polling its children in a fixed
order can leave a late one losing every race while new clients arrive: for fairness it starts
each pass at a different child. A permit is held for at most the listener's `hsTimeout`: a
handshake still running then ends with user_canceled, at the child's next call, or when
`accept()` or a setter finds it expired. One inside its own `sniFn` or `certFn` is left until
that returns, so the callback's `leafDer` and child stay valid throughout. The costly
steps (the key exchange, the signature, a client certificate's chain and signature) each end
their call with `WANT_WRITE` and run on the next one, so one call never does two of them.

**Choices.** The server's preference decides, not the client's order:

| | Server order |
|---|---|
| Suites | ChaCha20-Poly1305, AES-128-GCM, AES-256-GCM, AES-128-CCM. AES-128-CCM-8 is not accepted (ssftlsc never offers it). |
| Groups | The hybrids first (X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024), then X25519, secp256r1, secp384r1, each as built |
| Server keys | P-256, P-384, Ed25519, RSA (rsa_pss_rsae_*, SHA-256 first), ML-DSA-44/65/87 as built; one key per listener, its scheme the first the client accepts |

A client that sent no share for the chosen group gets a HelloRetryRequest for it. With
`SSF_TLSD_CONFIG_HRR_FOR_PQ` 1 a client that sent only a classical share but lists a hybrid
group is also asked for the hybrid one (one extra round trip for post-quantum security). The
compatibility change_cipher_spec follows the first server message when the client sent a
session id.

**One certificate per listener.** [`SetCert`](#ssftlsdlistenersetcert) gives the chain, leaf
first, and the leaf's key. Several names are served with one certificate listing them all, or
one listener per name. A client's server_name is parsed and must be an RFC 1123 host name
(labels of 1 to 63 letters, digits and inner hyphens; no underscore, no trailing dot, not an IP
literal), else illegal_parameter; the optional
[`SetSNICheck`](#ssftlsdlistenersetsnicheck) callback may refuse a name (unrecognized_name).
Without one any name is answered; RFC 9325 3.7 advises a server to refuse names it does not know,
so set one unless every name is served alike.

**Extensions.** A second copy of an extension the server reads (supported_versions,
supported_groups, key_share, signature_algorithms, signature_algorithms_cert, server_name, ALPN,
record_size_limit, early_data, pre_shared_key, psk_key_exchange_modes) is illegal_parameter. Any
other extension (cookie, padding, GREASE, unknown types) is skipped unread, duplicates included:
it cannot change what is negotiated, and checking every pair would cost time quadratic in the
ClientHello (RFC 8446 4.2 does not require a receiver to detect duplicates). The server does not
send supported_groups in EncryptedExtensions, though RFC 9846 4.3.7 suggests it when the server
prefers a group the client sent no share for; it is only a hint for the client's next connection.

**ALPN.** [`SetALPN`](#ssftlsdlistenersetalpn) gives the protocols in preference order. The
server picks its first one the client also lists; both list some, none shared: the handshake
fails with no_application_protocol (RFC 7301 3.2). A client that lists none proceeds without
ALPN. [`ConnGetALPN`](#ssftlsdconngetalpn) reads the choice.

**Not supported.** TLS 1.2 and earlier (protocol_version), resumption and PSK (every handshake
is full; no NewSessionTicket is sent), and 0-RTT. A client that sends early_data anyway has its
0-RTT records skipped (RFC 8446 4.2.10), at most 64 KiB of them; past that the connection ends
with bad_record_mac, or unexpected_message after a HelloRetryRequest. They are read and dropped without being buffered, so their size does not
depend on `SSF_TLSD_CONFIG_MAX_RECV_RECORD`; one over 2^14 + 256 bytes ends it with
record_overflow.

**legacy_version.** A ClientHello whose legacy_version is not 0x0303 is refused with
protocol_version, as RFC 9846 4.2.2 requires, whatever its supported_versions says; a ClientHello
after a HelloRetryRequest too. Every TLS 1.3 client sends 0x0303. OpenSSL and GnuTLS servers still
accept some other values.

**Failures.** Each refusal sends RFC 8446's alert. A trace callback
([`SetTrace`](#ssftlsdlistenersettrace)) tells why, with the choices of each handshake at INFO.

**States** ([`ConnGetState`](#ssftlsdconngetstate)):

| State | |
|---|---|
| `SSF_TLSD_CONN_IDLE` | Initialized, or closed; may be accepted into |
| `SSF_TLSD_CONN_WAIT_PERMIT` | Accepted; reads and parses its ClientHello, then waits for a handshake permit |
| `SSF_TLSD_CONN_HANDSHAKE` | Holds a permit; the handshake is running |
| `SSF_TLSD_CONN_CONNECTED` | Application data flows |
| `SSF_TLSD_CONN_CLOSED` | Ended in order: the client's close_notify, or the server's then the client's close; keys wiped; `recv()`, `send()` and `shutdown()` return `CLOSED` |
| `SSF_TLSD_CONN_ERROR` | Failed, or the TCP connection ended without close_notify (truncation); keys wiped; every call but `close()` returns `ERROR` |

- **No DBC in the byte helpers** `_SSFTLSDGet16`, `_SSFTLSDPut16` and `_SSFTLSDPut24`: they run
  per field on buffers the callers have bounded.

<a id="client-auth"></a>

## [↑](#ssftlsd--tls-13-server) Client Certificates

[`SetClientAuth`](#ssftlsdlistenersetclientauth) asks clients for a certificate: `REQUEST`
(a client may send none) or `REQUIRE` (without one: certificate_required), with the trust
anchors it must chain to, built with
[`SSFTLSRecTrustFromPEM`](ssftlsrec.md#ssftlsrectrustfrompem). The chain is checked for the
clientAuth purpose ([`ssfx509`](../_codec/ssfx509.md): extended key usage clientAuth, or none),
then its CertificateVerify. The refusals: unknown_ca, bad_certificate, unsupported_certificate,
certificate_expired, certificate_unknown (wrong purpose, or no trusted time), decrypt_error (the
signature), and illegal_parameter (a scheme the server did not offer).

The certificates may be signed with ECDSA P-256 / SHA-256 or P-384 / SHA-384, Ed25519, RSA-PSS
with SHA-256 or SHA-384, RSA PKCS#1 v1.5 with SHA-256, SHA-384 or SHA-512, or ML-DSA, as far as
the build has them. The client's own CertificateVerify may use any of these but PKCS#1, which
TLS 1.3 allows in certificates only.

After a chain verifies, the optional check set with
[`SetClientCertCheck`](#ssftlsdlistenersetclientcertcheck) sees the leaf and may refuse it
(access_denied), for example to allow only known devices. Once connected the child keeps only
the leaf's SHA-256: [`ConnGetPeerCertHash`](#ssftlsdconngetpeercerthash) reads it. A handler of
[ssfhttpd](ssfhttpd.md) reaches the child with
[`SSFHTTPDGetTransport`](ssfhttpd.md#ssfhttpdgettransport).

Certificate dates are checked against [ssfrtc](../_time/ssfrtc.md): a time before
`SSF_TLSD_CONFIG_MIN_TRUSTED_UNIX_SEC` is no trusted time, and the handshake fails with
certificate_unknown. [`SetValidityPolicy`](#ssftlsdlistenersetvaliditypolicy), compiled in only
with `SSF_TLSD_CONFIG_ALLOW_VALIDITY_OPT_OUT` 1, can relax that.

The client is done once its Finished is out (RFC 8446 4.4.4), so a client certificate refused
by the server reaches the client at its next `recv()`, not its `pollOpen()`. The client's
public key waits in the child's send buffer until its signature is checked, so an ML-DSA set
whose key does not fit `SSF_TLSD_CONFIG_MAX_SEND_RECORD` is not offered to clients (ML-DSA-87:
2,592 bytes).

<a id="after"></a>

## [↑](#ssftlsd--tls-13-server) After the Handshake

- **KeyUpdate:** a client's KeyUpdate is followed; one asking for an update back is answered
  before the server's next data. The server updates its own key after
  `SSF_TLSD_CONFIG_KEY_UPDATE_RECORDS` records (RFC 8446 5.5), or 2^23 with AES-CCM if
  that is fewer (RFC 9147 4.5.3).
- **record_size_limit** (RFC 8449): the server advertises
  `SSF_TLSD_CONFIG_MAX_RECV_RECORD` when the client sends the extension, and keeps its records
  within the client's limit.
- **Part-written records:** a record `send()` took may be part-written after `send()` returns;
  `recv()` and `send()` each push it on, and a `recv()` with nothing to read returns
  `WANT_WRITE` until it is out, so a child waiting for a reply also waits for writability.
- **Closing:** `shutdown()` sends close_notify. Either side's close_notify ends the connection
  (the other answers with its own; there is no half-close) and the child moves to `CLOSED`.
  A client close_notify that arrives while a record `send()` took is still part-written is
  answered once that record is out: until then `recv()`, `send()` and `shutdown()` return
  `WANT_WRITE` (retry when writable; `send()` takes no new bytes), then `CLOSED`, or `ERROR` if
  the record cannot be delivered.
  A TCP close without close_notify, or any failure after the server's close_notify, is not an
  orderly end: the child moves to `ERROR` and the call returns `ERROR` (RFC 8446 6.1). `send()`
  after `shutdown()` is a caller error, not a failure: it returns `ERROR` and the child stays
  `CONNECTED`, still reading the client's data until its close_notify. `shutdown()` on a
  `CLOSED` child returns `CLOSED`.

<a id="example"></a>

## [↑](#ssftlsd--tls-13-server) Example

An HTTPS server: ssfhttpd over ssftlsd over a TCP listener, its certificate and key from PEM.
The full version, with client certificates and ALPN, is
[`unittest/tools/tlsd-interop/tlsd_interop.c`](../../unittest/tools/tlsd-interop/tlsd_interop.c).

```c
#define HTTPS_CHILDREN (SSF_HTTPD_CONFIG_MAX_CONNS + 1u)

static SSFNetSockListener_t _tcp;
static SSFNetSock_t _socks[HTTPS_CHILDREN];
static SSFTLSDConn_t _tls[HTTPS_CHILDREN];
static SSFTLSDListener_t _ls;
static uint8_t _chainPool[4096];
static const uint8_t *_chainDer[2];
static uint32_t _chainLen[2];
static uint8_t _keyDer[2048];
static SSFPKey_t _key;

static void _Hello(void *ctx, SSFHTTPDReq_t *req)
{
    (void)ctx;
    (void)SSFHTTPDRespond(req, 200u, "text/plain", NULL, 0, (const uint8_t *)"hello\n", 6u);
}

static const SSFHTTPDRoute_t _routes[] = {
    { "GET", "/hello", _Hello, SSF_HTTPD_BODY_NONE, 0, NULL, NULL, NULL },
};

/* Starts HTTPS on port 443 with chainPem (leaf first) and keyPem; then call SSFHTTPDTask() */
bool HttpsStart(const char *chainPem, size_t chainPemLen, const char *keyPem, size_t keyPemLen)
{
    static SSFHTTPDOpts_t opts;
    SSFTLSRecTrustStore_t chain;
    size_t used;
    uint8_t count;
    uint32_t i;

    if (SSFTLSRecTrustFromPEM(chainPem, chainPemLen, _chainPool, sizeof(_chainPool), _chainDer,
                              _chainLen, 2u, &chain, &used, &count) != SSF_TLSREC_TRUST_OK)
    {
        return false;
    }
    if (!SSFPKeyDecodePEM(keyPem, keyPemLen, _keyDer, sizeof(_keyDer), &_key)) return false;

    SSFNetSockListenerInit(&_tcp);
    SSFTLSDListenerInit(&_ls, &_tcp.listener, 10u * SSF_TICKS_PER_SEC);
    if (!SSFTLSDListenerSetCert(&_ls, _chainDer, _chainLen, count, &_key)) return false;

    memset(&opts, 0, sizeof(opts));
    for (i = 0; i < HTTPS_CHILDREN; i++)
    {
        SSFNetSockInit(&_socks[i], SSF_NETSOCK_TYPE_TCP);
        SSFTLSDConnInit(&_tls[i], &_socks[i].transport);
        opts.children[i] = &_tls[i].transport;
    }
    opts.listeners[0] = &_ls.listener;
    opts.locals[0].port = 443u;
    opts.listenerCount = 1u;
    opts.routesOpt = _routes;
    opts.routeCount = 1u;
    opts.headTimeout = 10u * SSF_TICKS_PER_SEC;
    opts.bodyIdleTimeout = 10u * SSF_TICKS_PER_SEC;
    opts.sendIdleTimeout = 10u * SSF_TICKS_PER_SEC;
    opts.keepAliveIdle = 5u * SSF_TICKS_PER_SEC;
    SSFHTTPDInit();
    return SSFHTTPDStart(&opts);
}
```

<a id="configuration"></a>

## [↑](#ssftlsd--tls-13-server) Configuration

Options are in [`ssftlsd_opt.h`](../../_opt/ssftlsd_opt.h). The suites, groups and key types
built follow the crypto modules' own options, as for ssftlsc.

| Option | Default | Description |
|--------|---------|-------------|
| `SSF_TLSD_CONFIG_MAX_RECV_RECORD` | `16384` | Largest record plaintext received, 2048..16384; advertised as record_size_limit. A ClientHello comes before the limit is sent, so it must fit one record of this size; a client certificate chain must fit too. |
| `SSF_TLSD_CONFIG_MAX_SEND_RECORD` | `8192` | Largest record plaintext sent, 768..16384. Also holds an ML-DSA client's public key until its signature is checked. |
| `SSF_TLSD_CONFIG_MAX_HANDSHAKES` | `1` | Handshakes one listener runs at once, 1..255; a child without a permit waits |
| `SSF_TLSD_CONFIG_HRR_FOR_PQ` | `1` | 1: a client that lists a hybrid group but sent only a classical share is asked for the hybrid one. 0: the classical share is used. |
| `SSF_TLSD_CONFIG_ALLOW_VALIDITY_OPT_OUT` | `0` (`1` while the unit test is built, as it is with `SSF_CONFIG_ENABLE_UNIT_TESTS` 1, the default: set that to 0 in production) | 1 compiles in [`SetValidityPolicy`](#ssftlsdlistenersetvaliditypolicy); 0 leaves it out, so client certificate dates are always checked |
| `SSF_TLSD_CONFIG_MIN_TRUSTED_UNIX_SEC` | `1735689600` (2025-01-01) | An RTC reading before it, as after a reset, is no trusted time |
| `SSF_TLSD_CONFIG_KEY_UPDATE_RECORDS` | `16777216` (2^24) | Records sent under one key before the server updates it, 1..2^24; AES-CCM never goes past 2^23 |

<a id="resources"></a>

## [↑](#ssftlsd--tls-13-server) Resources

Cortex-M4, arm-none-eabi-gcc `-Os`; how the ranges are measured:
[README](../../README.md#interfaces). Flash counts this module only; ssftlsrec (6.3–6.6 KB) and
the crypto modules under [Dependencies](#dependencies) add their own.

| Flash | Static RAM | Peak Stack | Heap |
|-------|------------|------------|------|
| 9.3–10.3 KB | — | 7.6–17.3 KB | — |

- **Peak Stack:** a child's `send()` or `recv()` building the server flight, whose
  CertificateVerify signature is the deepest step; 17.2 KB at the defaults, with ML-DSA-87
  signing built. Not included: the inner
  transport, the trace and certificate callbacks, libc and the port layer.
- **Children:** `SSFTLSDConn_t` is caller owned, one per connection: 27.3 KB at the defaults,
  5.5 KB with records of 2048 received and 768 sent, 35.5 KB with 16384 sent. It is mostly the
  receive and send record buffers. `SSFTLSDListener_t` is 104 B, plus 4 B a handshake permit.

<a id="api-summary"></a>

## [↑](#ssftlsd--tls-13-server) API Summary

<a id="functions"></a>

### Functions

| Function | Description |
|---|---|
| [`void SSFTLSDListenerInit(ls, inner, hsTimeout)`](#ssftlsdlistenerinit) | Prepare a TLS listener over another listener |
| [`void SSFTLSDListenerDeInit(ls)`](#ssftlsdlistenerdeinit) | Stop listening and release it |
| [`void SSFTLSDListenerSetTrace(ls, traceFnOpt, traceCtxOpt)`](#ssftlsdlistenersettrace) | Trace the children accepted from now |
| [`bool SSFTLSDListenerSetCert(ls, chainDerOpt, chainLensOpt, chainCount, keyOpt)`](#ssftlsdlistenersetcert) | Set the certificate chain and key |
| [`bool SSFTLSDListenerSetALPN(ls, protosOpt, count)`](#ssftlsdlistenersetalpn) | Set the ALPN protocols |
| [`bool SSFTLSDListenerSetSNICheck(ls, fnOpt, ctxOpt)`](#ssftlsdlistenersetsnicheck) | Check each client's server_name |
| [`bool SSFTLSDListenerSetClientAuth(ls, mode, trustOpt)`](#ssftlsdlistenersetclientauth) | Ask for client certificates |
| [`bool SSFTLSDListenerSetClientCertCheck(ls, fnOpt, ctxOpt)`](#ssftlsdlistenersetclientcertcheck) | Check each verified client certificate |
| [`bool SSFTLSDListenerSetValidityPolicy(ls, policy)`](#ssftlsdlistenersetvaliditypolicy) | When client certificate dates are checked |
| [`void SSFTLSDConnInit(c, inner)`](#ssftlsdconninit) | Prepare a TLS child over an idle inner child |
| [`void SSFTLSDConnDeInit(c)`](#ssftlsdconndeinit) | Close and wipe a child |
| [`SSFTLSDConnState_t SSFTLSDConnGetState(c)`](#ssftlsdconngetstate) | Where a child is |
| [`bool SSFTLSDConnGetPeerCertHash(child, hashOut, hashSize)`](#ssftlsdconngetpeercerthash) | The client certificate's SHA-256 |
| [`const char *SSFTLSDConnGetALPN(child)`](#ssftlsdconngetalpn) | The ALPN protocol chosen |

<a id="definitions"></a>

### Definitions

| Symbol | Kind | Description |
|--------|------|-------------|
| `SSFTLSDListener_t` | Struct | A TLS listener; `&ls->listener` is what a server is given. Caller owned, its fields private. |
| `SSFTLSDConn_t` | Struct | A TLS child; `&c->transport` is what a server is given. Caller owned, its fields private. |
| `SSFTLSDConnState_t` | Enum | Where a child is; see [Design](#design) |
| `SSFTLSDClientAuth_t` | Enum | `SSF_TLSD_CLIENT_AUTH_NONE`, `_REQUEST`, `_REQUIRE` |
| `SSFTLSDValidityPolicy_t` | Enum | `SSF_TLSD_VALIDITY_ALWAYS`, `_IF_TIME_KNOWN`, `_NEVER` |
| `SSFTLSDSNIFn_t` | Callback | `bool (*)(const char *nameStr, void *ctxOpt)`: `true` to answer to the client's server_name |
| `SSFTLSDClientCertFn_t` | Callback | `bool (*)(SSFNetTransport_t *child, const uint8_t *leafDer, uint32_t leafLen, void *ctxOpt)`: `true` to accept the client whose verified leaf certificate is `leafDer` |
| `SSF_TLSD_PEER_CERT_HASH_SIZE` | Constant | `32` — bytes of [`ConnGetPeerCertHash`](#ssftlsdconngetpeercerthash)'s hash |

<a id="function-reference"></a>

## [↑](#ssftlsd--tls-13-server) Function Reference

A listener setter (all but `SetTrace`) changes nothing and returns `false` while a handshake of
the listener holds a permit. It first fails each holder past its `hsTimeout` that is not inside
`sniFn` or `certFn`, so a call goes through once the handshakes in progress end or expire: call
them before `listen()` or between connections, and retry a refused call later. From `certFn` a
setter is always refused, as that child holds a permit; from `sniFn`, which runs before the
permit, it goes through only when no other handshake holds one, so do not call setters from
either. Setters keep what they are given: the arrays, strings, key and trust store they point
to must outlive the listener. A child whose ClientHello was parsed before a setter call is
refused (internal_error) when it gets its permit; its client can reconnect.

<a id="ssftlsdlistenerinit"></a>

### [↑](#functions) [`void SSFTLSDListenerInit()`](#functions)

```c
void SSFTLSDListenerInit(SSFTLSDListener_t *ls, SSFNetListener_t *inner, SSFPortTick_t hsTimeout);
```

Prepares a TLS listener over `inner`, with no certificate (`listen()` fails until
[`SetCert`](#ssftlsdlistenersetcert)), no ALPN and no client authentication.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `ls` | out | `SSFTLSDListener_t *` | The listener. Non-`NULL`, not initialized. |
| `inner` | in | `SSFNetListener_t *` | The listener connections arrive on, such as a TCP `SSFNetSockListener_t`'s. Non-`NULL`; kept. |
| `hsTimeout` | in | `SSFPortTick_t` | `> 0`. Most ticks a handshake may hold its permit |

<a id="ssftlsdlistenerdeinit"></a>

### [↑](#functions) [`void SSFTLSDListenerDeInit()`](#functions)

```c
void SSFTLSDListenerDeInit(SSFTLSDListener_t *ls);
```

Closes the inner listener and releases `ls`. Every child it accepted must be closed first.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `ls` | in-out | `SSFTLSDListener_t *` | An initialized listener. Non-`NULL`. |

<a id="ssftlsdlistenersettrace"></a>

### [↑](#functions) [`void SSFTLSDListenerSetTrace()`](#functions)

```c
void SSFTLSDListenerSetTrace(SSFTLSDListener_t *ls, SSFTLSTraceFn_t traceFnOpt,
                             void *traceCtxOpt);
```

Sets the trace callback copied into each child accepted from now. Traces exist only with
`SSF_TLS_CONFIG_ENABLE_TRACE` 1.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `ls` | in-out | `SSFTLSDListener_t *` | An initialized listener. Non-`NULL`. |
| `traceFnOpt` | in | `SSFTLSTraceFn_t` | Gets each trace message; `NULL` for none |
| `traceCtxOpt` | in | `void *` | Passed to `traceFnOpt` |

<a id="ssftlsdlistenersetcert"></a>

### [↑](#functions) [`bool SSFTLSDListenerSetCert()`](#functions)

```c
bool SSFTLSDListenerSetCert(SSFTLSDListener_t *ls, const uint8_t *const *chainDerOpt,
                            const uint32_t *chainLensOpt, uint8_t chainCount,
                            const SSFPKey_t *keyOpt);
```

Sets the certificate chain the server sends and the leaf's private key; all `NULL` and 0 clear
them. A listening listener with none refuses each handshake (internal_error) until one is set
again.

The certificate is not judged: use one that is in date, has `digitalSignature` if it has Key
Usage and is not signed with MD5 or SHA-1 (RFC 9846 §4.5.1.2), since clients refuse others.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `ls` | in-out | `SSFTLSDListener_t *` | An initialized listener. Non-`NULL`. |
| `chainDerOpt` | in | `const uint8_t *const *` | DER certificates, leaf first, each sent as given; kept |
| `chainLensOpt` | in | `const uint32_t *` | Their lengths; kept |
| `chainCount` | in | `uint8_t` | Certificates in the chain |
| `keyOpt` | in | `const SSFPKey_t *` | The leaf's private key ([ssfpkey](../_codec/ssfpkey.md)); kept |

**Returns:** `true` if set or cleared; `false` (the certificate already set kept) if a handshake holds a permit, a
part is missing or empty, the chain does not fit a Certificate message
([`SSFTLSRecCertChainFits`](ssftlsrec.md#ssftlsreccertchainfits)), the key's type cannot sign in
this build, its signature would not fit `SSF_TLSD_CONFIG_MAX_RECV_RECORD`, or the leaf's public
key is not the key's.

<a id="ssftlsdlistenersetalpn"></a>

### [↑](#functions) [`bool SSFTLSDListenerSetALPN()`](#functions)

```c
bool SSFTLSDListenerSetALPN(SSFTLSDListener_t *ls, const char *const *protosOpt, uint8_t count);
```

Sets the ALPN protocols in the server's preference order; `NULL` and 0 clear them.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `ls` | in-out | `SSFTLSDListener_t *` | An initialized listener. Non-`NULL`. |
| `protosOpt` | in | `const char *const *` | Protocol names such as `"http/1.1"`, each 1..255 bytes; kept |
| `count` | in | `uint8_t` | 1..254 names |

**Returns:** `true` if set or cleared; `false` (the protocols already set kept) if a handshake holds a permit, or a
name is `NULL`, empty or too long.

<a id="ssftlsdlistenersetsnicheck"></a>

### [↑](#functions) [`bool SSFTLSDListenerSetSNICheck()`](#functions)

```c
bool SSFTLSDListenerSetSNICheck(SSFTLSDListener_t *ls, SSFTLSDSNIFn_t fnOpt, void *ctxOpt);
```

Sets the check of each client's server_name; `fnOpt` returning `false` fails the handshake with
unrecognized_name. Called only for a well-formed name, during the handshake, and at most once per
connection: after a HelloRetryRequest, ClientHello2 must repeat ClientHello1's name exactly (else
illegal_parameter, RFC 8446 4.1.2), and it is not checked again. It runs inside the child's
handshake: calling that child's `send()`, `recv()`, `shutdown()` or `close()` from it is a
programming error and asserts; refuse by returning `false`.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `ls` | in-out | `SSFTLSDListener_t *` | An initialized listener. Non-`NULL`. |
| `fnOpt` | in | `SSFTLSDSNIFn_t` | The check; `NULL` to answer any name |
| `ctxOpt` | in | `void *` | Passed to `fnOpt` |

**Returns:** `true` if set or cleared; `false` (the check already set kept) if a handshake holds a permit.

<a id="ssftlsdlistenersetclientauth"></a>

### [↑](#functions) [`bool SSFTLSDListenerSetClientAuth()`](#functions)

```c
bool SSFTLSDListenerSetClientAuth(SSFTLSDListener_t *ls, SSFTLSDClientAuth_t mode,
                                  const SSFTLSRecTrustStore_t *trustOpt);
```

Sets whether clients are asked for a certificate, and the anchors it must chain to; see
[Client Certificates](#client-auth).

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `ls` | in-out | `SSFTLSDListener_t *` | An initialized listener. Non-`NULL`. |
| `mode` | in | `SSFTLSDClientAuth_t` | `NONE` (no CertificateRequest), `REQUEST` or `REQUIRE` |
| `trustOpt` | in | `const SSFTLSRecTrustStore_t *` | The anchors, unless `NONE`; copied, its arrays kept |

**Returns:** `true` if set; `false` (the setting already made kept) if a handshake holds a permit, or `REQUEST` or
`REQUIRE` comes without anchors.

<a id="ssftlsdlistenersetclientcertcheck"></a>

### [↑](#functions) [`bool SSFTLSDListenerSetClientCertCheck()`](#functions)

```c
bool SSFTLSDListenerSetClientCertCheck(SSFTLSDListener_t *ls, SSFTLSDClientCertFn_t fnOpt,
                                       void *ctxOpt);
```

Sets the check of each client certificate whose chain verified; `fnOpt` returning `false`
fails the handshake with access_denied. It runs during the handshake, before the client's
signature is checked; `leafDer` is valid only during the call. `child` may be passed to the
`SSFTLSDConnGet*` getters, but calling its `send()`, `recv()`, `shutdown()` or `close()` would
reenter the handshake and asserts; refuse by returning `false`.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `ls` | in-out | `SSFTLSDListener_t *` | An initialized listener. Non-`NULL`. |
| `fnOpt` | in | `SSFTLSDClientCertFn_t` | The check; `NULL` to accept any verified certificate |
| `ctxOpt` | in | `void *` | Passed to `fnOpt` |

**Returns:** `true` if set or cleared; `false` (the check already set kept) if a handshake holds a permit.

<a id="ssftlsdlistenersetvaliditypolicy"></a>

### [↑](#functions) [`bool SSFTLSDListenerSetValidityPolicy()`](#functions)

```c
bool SSFTLSDListenerSetValidityPolicy(SSFTLSDListener_t *ls, SSFTLSDValidityPolicy_t policy);
```

Sets when client certificate dates are checked. Compiled in only with
`SSF_TLSD_CONFIG_ALLOW_VALIDITY_OPT_OUT` 1; at 0 any call is a compile error.

- `SSF_TLSD_VALIDITY_ALWAYS`, the default: always; with no trusted time the handshake fails
  with certificate_unknown.
- `SSF_TLSD_VALIDITY_IF_TIME_KNOWN`: as ALWAYS with a trusted time; without one the dates are
  skipped and a warning is traced.
- `SSF_TLSD_VALIDITY_NEVER`: never, with a warning traced; expired certificates are accepted.

Every other chain check runs under every policy.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `ls` | in-out | `SSFTLSDListener_t *` | An initialized listener. Non-`NULL`. |
| `policy` | in | `SSFTLSDValidityPolicy_t` | The policy |

**Returns:** `true` if set; `false` (the policy already set kept) if a handshake holds a permit.

<a id="ssftlsdconninit"></a>

### [↑](#functions) [`void SSFTLSDConnInit()`](#functions)

```c
void SSFTLSDConnInit(SSFTLSDConn_t *c, SSFNetTransport_t *inner);
```

Prepares a TLS child over `inner`, an idle child of the inner listener's kind (a TCP
`SSFNetSock_t`'s transport for an `SSFNetSockListener_t`). Give `&c->transport` to the server.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `c` | out | `SSFTLSDConn_t *` | The child. Non-`NULL`, not initialized. |
| `inner` | in | `SSFNetTransport_t *` | Its inner transport. Non-`NULL`; kept. |

<a id="ssftlsdconndeinit"></a>

### [↑](#functions) [`void SSFTLSDConnDeInit()`](#functions)

```c
void SSFTLSDConnDeInit(SSFTLSDConn_t *c);
```

Closes any connection the child holds and wipes it, keys included.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `c` | in-out | `SSFTLSDConn_t *` | An initialized child. Non-`NULL`. |

<a id="ssftlsdconngetstate"></a>

### [↑](#functions) [`SSFTLSDConnState_t SSFTLSDConnGetState()`](#functions)

```c
SSFTLSDConnState_t SSFTLSDConnGetState(const SSFTLSDConn_t *c);
```

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `c` | in | `const SSFTLSDConn_t *` | An initialized child. Non-`NULL`. |

**Returns:** where the child is; see [Design](#design).

<a id="ssftlsdconngetpeercerthash"></a>

### [↑](#functions) [`bool SSFTLSDConnGetPeerCertHash()`](#functions)

```c
bool SSFTLSDConnGetPeerCertHash(SSFNetTransport_t *child, uint8_t *hashOut, size_t hashSize);
```

Copies the SHA-256 of the client's verified leaf certificate (its DER).

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `child` | in | `SSFNetTransport_t *` | A TLS child's transport, such as [`SSFHTTPDGetTransport(req)`](ssfhttpd.md#ssfhttpdgettransport). Non-`NULL`. |
| `hashOut` | out | `uint8_t *` | The hash; zeroed when `false` is returned. Non-`NULL`. |
| `hashSize` | in | `size_t` | At least `SSF_TLSD_PEER_CERT_HASH_SIZE` (32) |

**Returns:** `true` if the child is `CONNECTED` with a verified client certificate.

<a id="ssftlsdconngetalpn"></a>

### [↑](#functions) [`const char *SSFTLSDConnGetALPN()`](#functions)

```c
const char *SSFTLSDConnGetALPN(SSFNetTransport_t *child);
```

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `child` | in | `SSFNetTransport_t *` | A TLS child's transport. Non-`NULL`. |

**Returns:** the protocol chosen, one of the strings the listener had at the handshake (a later
[`SetALPN`](#ssftlsdlistenersetalpn) does not change it); `NULL` before `CONNECTED`, or if no
protocol was chosen.
