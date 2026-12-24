# ssfnetws — WebSocket Client Transport

[SSF](../../README.md) | [Network](../../_net/README.md)

An [`ssfnet`](../../_net/ssfnet.h) transport that carries a byte stream in RFC 6455 WebSocket
binary messages over another transport ([`ssfnetsock`](../../_net/ssfnetsock.h) for `ws://`,
[`ssftlsc`](../../_net/ssftlsc.h) for `wss://`). It gives [`ssfmqttc`](ssfmqttc.md) MQTT over
WebSockets (MQTT 3.1.1 §6) unchanged.

```
ssfmqttc ──► ssfnetws ──► ssftlsc ──► ssfnetsock      wss://host:443/mqtt
ssfmqttc ──► ssfnetws ──► ssfnetsock                  ws://host:8080/mqtt
```

[Dependencies](#dependencies) | [Design](#design) | [Configuration](#configuration) | [Resources](#resources) | [API Summary](#api-summary) | [Function Reference](#function-reference) | [Known Trade-offs](#known-trade-offs)

<!-- doccheck: include ssfnetws.h ssfmqttc.h ssfnetsock.h ssftlsc.h -->

<a id="dependencies"></a>

## [↑](#ssfnetws--websocket-client-transport) Dependencies

- [`ssfport.h`](../../ssfport.h) (`SSFPortGetEntropy()`), [`ssf.h`](../../ssf.h), [`ssfassert.h`](../../ssfassert.h)
- [`ssfnet.h`](../../_net/ssfnet.h), [`ssfhttphdr`](ssfhttphdr.md)
- [`ssfsha1`](../_crypto/ssfsha1.md), [`ssfbase64`](../_codec/ssfbase64.md), [`ssfprng.h`](../../_crypto/ssfprng.h), [`ssfcrypt.h`](../../_crypto/ssfcrypt.h)
- [`ssfstr.h`](../../_codec/ssfstr.h), [`ssfutf8`](../_codec/ssfutf8.md)

<a id="design"></a>

## [↑](#ssfnetws--websocket-client-transport) Design

- **Handshake.** `open()` checks host, port, path and fields and returns `false` if the request
  will not fit; `pollOpen()` sends it and checks the response. The request offers version 13,
  subprotocol `mqtt` and no extensions:
  ```
  GET <path> HTTP/1.1
  Host: <host>[:<port>]
  Upgrade: websocket
  Connection: Upgrade
  Sec-WebSocket-Key: <base64 of 16 random bytes>
  Sec-WebSocket-Version: 13
  Sec-WebSocket-Protocol: mqtt
  <extra fields>
  ```
- **The response must be exactly a 101 accepting that:** one `Upgrade: websocket`, `Connection`
  listing `upgrade`, one correct `Sec-WebSocket-Accept`, no extensions, and no subprotocol or
  exactly `mqtt`. Up to 8 other 1xx responses before it are skipped. Anything else, redirects and
  auth challenges included, fails with `ERROR`.
- **send()** sends at most `SSF_NETWS_CONFIG_TX_FRAME_SIZE` bytes per call as one masked binary
  frame (fresh mask key per frame). Accepted bytes may wait until a later `send()`, `recv()` or
  `shutdown()`, as with `ssftlsc`.
- **recv()** returns payload as a stream; message and frame boundaries are not preserved.
- **Control frames.** A Ping is answered with a Pong (only the latest, if several are pending);
  a Pong is ignored; a Close is echoed with its code, then `recv()` returns `CLOSED`.
- **Protocol errors** fail the connection with `ERROR`: text frames, reserved opcodes or RSV
  bits, masked server frames, bad control frames or fragmentation, a 64-bit length with the top
  bit set, a Close code an endpoint may not send (RFC 6455 7.4), or a Close reason that is not
  UTF-8. Payload already received is returned first. A best-effort Close 1002 (1003 for a text
  message, 1007 for a bad reason) is sent; inner-transport and handshake failures send nothing.
- **Ending.** `shutdown()` flushes, sends Close 1000 and shuts down the inner transport; `recv()`
  still works until the server's Close. `close()` tries the same Close once, closes the inner
  transport and wipes the buffers. For a clean end (RFC 6455 5.5.1) call `shutdown()`, then
  `recv()` until it returns `CLOSED` or a time limit passes, then `close()`. `ssfmqttc` calls
  `close()` right after its DISCONNECT, as MQTT asks and RFC 6455 allows.
- **Secrets** in extra fields (`Authorization`) are wiped once the request is sent, and the whole
  state on `close()`.
- IPv4 only, like every ssfnet transport.

<a id="configuration"></a>

## [↑](#ssfnetws--websocket-client-transport) Configuration

Options are in [`ssfnetws_opt.h`](../../_opt/ssfnetws_opt.h).

| Option | Default | Description |
|--------|---------|-------------|
| `SSF_NETWS_CONFIG_MAX_HOST_SIZE` | `256` | Host size for `open()`, NUL included, 2..256. A longer host makes `open()` return `false`. |
| `SSF_NETWS_CONFIG_HS_BUF_SIZE` | `1024` | Request, response head and receive staging buffer, 256..65535. A request that does not fit makes `open()` return `false`; a response head that does not fit fails the handshake. Long presigned paths (AWS SigV4) may need more. |
| `SSF_NETWS_CONFIG_TX_FRAME_SIZE` | `256` | Largest outbound frame payload, 1..65535. Frame overhead is 6 bytes up to 125, else 8. |
| `SSF_HTTP_CONFIG_MAX_FIELDS` | `48` | From [`ssfhttphdr`](ssfhttphdr.md): most fields in the response head |

`SSFNetWSSession_t` is about `HS_BUF_SIZE + TX_FRAME_SIZE + MAX_HOST_SIZE + 400` bytes (~2 KB).

<a id="resources"></a>

## [↑](#ssfnetws--websocket-client-transport) Resources

Cortex-M4, arm-none-eabi-gcc `-Os`; how the ranges are measured: [README](../../README.md#interfaces). Flash counts this module only; the modules under [Dependencies](#dependencies) add their own.

| Flash | Static RAM | Peak Stack | Heap |
|-------|------------|------------|------|
| 3.7 KB | — | 770 B–2.2 KB | — |

- **Peak Stack:** the handshake's response parse, 8 B per `SSF_HTTP_CONFIG_MAX_FIELDS` (2.2 KB at 255), plus the inner transport's stack.
- Buffers are in the caller's session object.

<a id="api-summary"></a>

## [↑](#ssfnetws--websocket-client-transport) API Summary

<a id="functions"></a>

| Function | Description |
|---|---|
| [`void SSFNetWSInit(ws, inner, pathStr, fieldsOpt, fieldsLen)`](#ssfnetwsinit) | Initialize a session over an inner transport |
| [`void SSFNetWSDeInit(ws)`](#ssfnetwsdeinit) | Close and wipe the session |
| [`SSFNetWSState_t SSFNetWSGetState(ws)`](#ssfnetwsgetstate) | Connection state |

The transport operations are `ws->transport`, per [`ssfnet.h`](../../_net/ssfnet.h).

<a id="function-reference"></a>

## [↑](#ssfnetws--websocket-client-transport) Function Reference

<a id="ssfnetwsinit"></a>

### [↑](#functions) [`void SSFNetWSInit()`](#functions)

```c
void SSFNetWSInit(SSFNetWSSession_t *ws, SSFNetTransport_t *inner, SSFCStrIn_t pathStr,
                  const SSFHTTPHdrField_t *fieldsOpt, uint32_t fieldsLen);
```

Initializes a session over `inner`. Pass `&ws->transport` to the client.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `ws` | out | `SSFNetWSSession_t *` | Session, not initialized. Non-`NULL`. |
| `inner` | in | `SSFNetTransport_t *` | Inner transport, all six operations set. Must outlive `ws`. |
| `pathStr` | in | `SSFCStrIn_t` | Request target, such as `"/mqtt"`, optionally with a query. `open()` returns `false` unless it starts with `/`. Non-`NULL`. |
| `fieldsOpt` | in | `const SSFHTTPHdrField_t *` | Extra request fields, such as `Authorization`; may be `NULL` if `fieldsLen` is `0`. Not `Host`, `Upgrade`, `Connection`, `Content-Length`, `Transfer-Encoding` or `Sec-WebSocket-*` (any case). |
| `fieldsLen` | in | `uint32_t` | Number of extra fields |

Strings are app owned, must stay valid, and are checked by each `open()`.

**Returns:** nothing; invalid arguments trap via `SSF_REQUIRE`.

**Example:**

<!-- doccheck: body -->
```c
extern const SSFTLSRecTrustStore_t trustStore;
bool OnRxPublish(void *ctx, const SSFMQTTCRxPublish_t *rxPublish);
void OnEvent(void *ctx, SSFMQTTCEvent_t event, SSFMQTTCReason_t reason);
static SSFNetSock_t sock;
static SSFTLSCSession_t tls;
static SSFNetWSSession_t ws;
static const SSFHTTPHdrField_t wsFields[] = { { "Authorization", "Bearer abc123" } };

/* wss://broker.example:443/mqtt */
SSFNetSockInit(&sock, SSF_NETSOCK_TYPE_TCP);
SSFTLSCInit(&tls, &sock.transport, &trustStore);
SSFNetWSInit(&ws, &tls.transport, "/mqtt", wsFields, 1);
SSFMQTTCInit(&ws.transport, 4, 512, 1024, OnRxPublish, NULL, OnEvent, NULL);
/* ... opts.host = "broker.example"; opts.port = 443; SSFMQTTCStart(&opts); */
```

---

<a id="ssfnetwsdeinit"></a>

### [↑](#functions) [`void SSFNetWSDeInit()`](#functions)

```c
void SSFNetWSDeInit(SSFNetWSSession_t *ws);
```

Closes any connection, as `close()` does, and wipes the session. Deinitialize the client first.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `ws` | in-out | `SSFNetWSSession_t *` | Initialized session. Non-`NULL`. |

**Returns:** nothing.

<a id="ssfnetwsgetstate"></a>

### [↑](#functions) [`SSFNetWSState_t SSFNetWSGetState()`](#functions)

```c
SSFNetWSState_t SSFNetWSGetState(const SSFNetWSSession_t *ws);
```

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `ws` | in | `const SSFNetWSSession_t *` | Initialized session. Non-`NULL`. |

**Returns:** `CLOSED`, `OPENING` (inner transport opening), `HS_SEND`, `HS_RECV`, `OPEN`, or
`FAILED` (only `close()` is valid).

<a id="known-trade-offs"></a>

## [↑](#ssfnetws--websocket-client-transport) Known Trade-offs

- **No HTTP proxy, redirects or auth challenges.** A 3xx or 401 fails the open; send
  credentials up front in `fieldsOpt`.
- **Left to the caller:** one connection being opened at a time per server address (RFC 6455 4.1),
  back-off between attempts (7.2.3; `ssfmqttc` does this), and TLS below when `fieldsOpt` carries a
  Bearer token or password. A field given twice in `fieldsOpt` is sent twice.
- **The server's Close code is not reported,** and a bare TCP end also returns `CLOSED`; only
  `SSFNetWSGetState()` tells them apart.
- **The subprotocol is fixed at `mqtt`.**
- **A Close echo carries only the code,** not the reason (RFC 6455 5.5.1 allows this).
- **Keep calling `recv()`** rather than waiting for socket readability: frame bytes can stay
  staged in the transport, as with `ssftlsc`. `WANT_READ` after control frames means "call
  again", not "nothing happened"; a Ping flood can add latency, never lose data.
- **A pending Pong or Close echo** goes out on the next `send()`, `recv()`, `shutdown()` or
  `close()`; `recv()` does not report `WANT_WRITE` for it.
- **`Host` omits the port for 80 and 443 whatever the scheme,** so `ws://h:443` or `wss://h:80`
  loses the port. The transport does not know the scheme, and `Host: h:443` would not match what
  a presigned AWS SigV4 request signs.
- **A length in more bytes than needed is accepted** from the server (RFC 6455 5.2 binds the
  sender); it is unambiguous.
- **A Ping that arrives after our own Close gets no Pong:** the sending side is shut down.
