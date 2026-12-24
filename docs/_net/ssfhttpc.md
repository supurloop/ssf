# ssfhttpc — HTTP/1.1 Client

[SSF](../../README.md) | [Network](../../_net/README.md)

A non-blocking HTTP/1.1 client (RFC 9110, RFC 9112) for up to `SSF_HTTPC_CONFIG_MAX_CONNS`
connections at once, each to one origin, over the app's TCP transport or TLS 1.3
([`ssftlsc`](../../_net/README.md#ssftlsc-tls-13-client)). No heap use after a connection opens,
no blocking calls; every callback runs from a state machine handler.

<!-- doccheck: include ssfhttpc.h ssfsm.h ssfnetsock.h ssfjson.h ssfmqttc.h -->

[Dependencies](#dependencies) | [Design](#design) | [Lifecycle](#lifecycle) | [Buffers and Memory](#buffers-and-memory) | [Callbacks](#callbacks) | [Configuration](#configuration) | [Resources](#resources) | [API Summary](#api-summary) | [Function Reference](#function-reference) | [Known Trade-offs](#known-trade-offs)

<a id="dependencies"></a>

## [↑](#ssfhttpc--http11-client) Dependencies

- [`ssfport.h`](../../ssfport.h), [`ssf.h`](../../ssf.h), [`ssfassert.h`](../../ssfassert.h)
- [`_fsm/ssfsm.h`](../../_fsm/README.md) — one state machine per slot. Call `SSFSMInit()` before
  `SSFHTTPCInit()`; `SSF_SM_HTTPC` / `SSF_SM_HTTPC_LAST` must be in `SSFSMList_t` and the
  `SSF_SM_EVENT_HTTPC_*` ids in `SSFSMEventList_t` ([`_opt/ssfsm_opt.h`](../../_opt/ssfsm_opt.h))
- [`ssfhttphdr.h`](ssfhttphdr.md) — heads, body framing, chunked coding
- [`ssftlsc.h`](../../_net/README.md#ssftlsc-tls-13-client) — https; not linked when
  `SSF_HTTPC_CONFIG_ENABLE_TLS` is 0
- [`ssfstr`](../_codec/ssfstr.md), [`ssfmatch`](../_codec/ssfmatch.md),
  [`ssfdec`](../_codec/ssfdec.md), [`ssfbase64`](../_codec/ssfbase64.md),
  [`ssfcrypt`](../_crypto/ssfcrypt.md) (a released connection's buffers are wiped)
- [`_opt/ssfhttpc_opt.h`](../../_opt/ssfhttpc_opt.h), included through `ssfoptions.h` before
  `ssfsm_opt.h`

<a id="design"></a>

## [↑](#ssfhttpc--http11-client) Design

[Connections](#design-connections) | [Requests](#design-requests) | [Connecting](#design-connecting) | [Sending](#design-sending) | [Receiving](#design-receiving) | [Keeping Connections](#design-keeping) | [Cancel and Close](#design-closing) | [Results](#results)

<a id="design-connections"></a>

### [↑](#design) Connections

- **Connections are slots** in a static table. [`SSFHTTPCOpen()`](#ssfhttpcopen) binds a free
  slot to one origin and returns a pointer to it; no network I/O until a request.
  [`SSFHTTPCClose()`](#ssfhttpcclose) or `DeInit()` makes the pointer dead; if the slot is
  reopened, an old pointer silently refers to the new connection.
- **One state machine per slot**, `SSF_SM_HTTPC + i`, all registered by
  [`SSFHTTPCInit()`](#ssfhttpcinit).
- **Close is asynchronous.** `Close()` posts a CLOSE event; the slot is free once ssfsm has
  handled it and any open transport has closed [gracefully](#design-closing). Until then
  `Open()` does not reuse it.
- **Before `DeInit()`, run `SSFSMTask()`** after the last `Close()`, `Cancel()`, `Request()` or
  `SSFHTTPCTask()`: `DeInit()` asserts if any event they posted is still queued.
- **Threads:** call everything from the thread that runs `SSFSMTask()` and `SSFHTTPCTask()`.
- Programming errors (bad arguments, a pointer that is not an open slot) trap via `SSF_REQUIRE`;
  run-time conditions return `false`.

<a id="design-requests"></a>

### [↑](#design) Requests

- **One request at a time per connection.** [`SSFHTTPCRequest()`](#ssfhttpcrequest) copies the
  head and any in-memory body into the tx buffer, so the app's strings and body may be reused on
  return; only the callbacks and `ctxOpt` must outlive the request. Every accepted request ends
  with exactly one `doneFn`.
- **The head ssfhttpc writes:** request line, `Host` (port only if not the default, RFC 9110
  7.2), `User-Agent` if configured, the app's fields in order, `Accept-Encoding: identity`
  unless the app sent one (no content coding is decoded), then the framing (`Content-Length`,
  also `0` for POST, PUT and PATCH without a body; `Transfer-Encoding: chunked` for a streamed
  body of unknown length), and `Connection: close` when `keepAliveIdle` is 0.
- **Reserved fields** (any case) are refused: `Host`, `Content-Length`, `Transfer-Encoding`,
  `Connection`, `TE`, `Upgrade`, `Keep-Alive`, `Proxy-Connection`, `Expect`, and `User-Agent`
  when `userAgentOpt` is set. ssfhttphdr checks every method, target, name and value, so no app
  string can inject a line.
- **Refused methods:** `CONNECT` (its target is not a path, and it opens a tunnel) and `TRACE`
  (it echoes the request, and must carry no content or credentials; RFC 9110 9.3.6, 9.3.8).
- **Left to the app:** send a field that takes one value, such as `Content-Type` or
  `Authorization`, only once (RFC 9110 5.3), and give an `OPTIONS` body a `Content-Type`
  (9.3.7).
- **Send credentials only over https.** Over http anyone on the path can read a Bearer token or
  a Basic password; RFC 6750 5.3 requires TLS for the first, RFC 7617 4 advises it for the
  second. ssfhttpc does not check this.
- **Retries:** `isRetryAllowed` is cleared unless the method is idempotent (GET, HEAD, PUT,
  DELETE, OPTIONS; case-sensitive) and the body is not streamed. See
  [Keeping Connections](#design-keeping).

<a id="design-connecting"></a>

### [↑](#design) Connecting

- A request on an `IDLE` connection opens the transport and moves to `CONNECTING`;
  [`SSFHTTPCTask()`](#ssfhttpctask) polls `pollOpen()` (and the TLS handshake) until it is up,
  then `eventFn` gets `SSF_HTTPC_EVENT_CONNECTED` and sending starts. `connectTimeout` covers TCP
  connect and TLS handshake together.
- **TLS:** ALPN offers `http/1.1`; the server certificate is checked against `opts.host`; an
  optional client certificate gives mutual TLS. The session is wiped when the slot is released.
- **Connect failures:** transport closed, `eventFn` gets `SSF_HTTPC_EVENT_CONNECT_FAILED`, then
  `doneFn`, and the connection is `IDLE` again (a new request may be made from `doneFn`):

  | Result | Reason | When |
  |---|---|---|
  | `SSF_HTTPC_RESULT_CONNECT_FAILED` | `SSF_HTTPC_REASON_CONNECT_FAILED` | `open()` refused (for https also with no trust anchors), or the TCP connect failed |
  | `SSF_HTTPC_RESULT_TLS_FAILED` | `SSF_HTTPC_REASON_TLS_FAILED` | The handshake failed after the ClientHello was sent |
  | `SSF_HTTPC_RESULT_CONNECT_TIMEOUT` | `SSF_HTTPC_REASON_CONNECT_TIMEOUT` | `connectTimeout` passed first |

<a id="design-sending"></a>

### [↑](#design) Sending

- `SSFHTTPCTask()` sends the tx buffer, one `send()` per connection per call, resuming after a
  partial send; it also reads, since a server may answer or close early. After the last byte the
  connection moves to `RECV_HEAD`.
- **Streamed bodies** (`bodyOutFnOpt`): after the head, [`bodyOutFn`](#cb-bodyout) fills the
  rest of the tx buffer piece by piece. With a known `bodyStreamLen` (sent as `Content-Length`) it
  must give exactly that many bytes, else `SSF_HTTPC_RESULT_ABORTED`. With
  `SSF_HTTPC_LEN_UNKNOWN` each piece is a chunk (RFC 9112 7.1); use a known length for an
  HTTP/1.0 server. See the [upload example](#ex-upload).
- **Early response:** a final response before the request is all sent (a 413 during an upload)
  stops sending, whatever its status. It is received as usual, but the result is
  `SSF_HTTPC_RESULT_EARLY`, not `OK`: even with a 200 the server did not get the whole body. The
  connection is then closed (`SSF_HTTPC_REASON_NOT_PERSISTENT`). RFC 9110 7.5 says a client should
  go on sending unless told otherwise; this one does not, so a server that answers first and still
  wants the rest never gets it. A `100 Continue` is skipped like any 1xx.
- **A response before any request byte** answers nothing (RFC 9112 9.2): on a new connection it is
  `SSF_HTTPC_RESULT_MALFORMED`, so a `503` sent at accept may be reported that way; for a kept one
  see [stray bytes](#design-keeping).
- **Send failures** close the transport; `eventFn` gets `SSF_HTTPC_EVENT_CLOSED`, then `doneFn`:

  | Result | Reason | When |
  |---|---|---|
  | `SSF_HTTPC_RESULT_PEER_CLOSED` | `SSF_HTTPC_REASON_PEER_CLOSED` | `send()` returned `CLOSED` |
  | `SSF_HTTPC_RESULT_TRANSPORT_ERROR` | `SSF_HTTPC_REASON_TRANSPORT_ERROR` | `send()` returned `ERROR` |

<a id="design-receiving"></a>

### [↑](#design) Receiving

- **The head:** read into the rx buffer and parsed. Interim (1xx) heads are skipped, up to
  `SSF_HTTPC_CONFIG_MAX_INTERIM`; the final head must be HTTP/1.x and goes to
  [`headFn`](#cb-head).
- **Response timeout** runs from the last request byte sent until the final head; the
  request's `responseTimeoutOpt`, if non-zero, overrides the connection's `responseTimeout`.
- **Head failures** close the transport; `eventFn` gets `SSF_HTTPC_EVENT_CLOSED`, then `doneFn`
  (status 0 unless noted):

  | Result | Reason | When |
  |---|---|---|
  | `SSF_HTTPC_RESULT_MALFORMED` | `SSF_HTTPC_REASON_PROTOCOL` | Invalid head, not HTTP/1.x, a 101, too many interims, or bytes before any request byte |
  | `SSF_HTTPC_RESULT_HEAD_TOO_LARGE` | `SSF_HTTPC_REASON_PROTOCOL` | No complete head within `rxBufSize` bytes (or 65535) |
  | `SSF_HTTPC_RESULT_PEER_CLOSED` | `SSF_HTTPC_REASON_PEER_CLOSED` | `recv()` returned `CLOSED` first |
  | `SSF_HTTPC_RESULT_TRANSPORT_ERROR` | `SSF_HTTPC_REASON_TRANSPORT_ERROR` | `recv()` returned `ERROR` |
  | `SSF_HTTPC_RESULT_RESPONSE_TIMEOUT` | `SSF_HTTPC_REASON_TIMEOUT` | The response timeout passed first |
  | `SSF_HTTPC_RESULT_ABORTED` | `SSF_HTTPC_REASON_CANCELLED` | `headFn` returned false; `doneFn` gets the status |
- **Body framing** follows RFC 9112 6.3:

  | Response | Outcome |
  |---|---|
  | To a `HEAD` request (exactly), or a 204 or 304 | No body |
  | HTTP/1.0 with any `Transfer-Encoding` | `SSF_HTTPC_RESULT_BAD_FRAMING` |
  | `Transfer-Encoding` with final `chunked` and a `Content-Length` | `SSF_HTTPC_RESULT_BAD_FRAMING` |
  | `Transfer-Encoding` of `chunked` alone | Chunked body (extensions ignored, trailers discarded) |
  | `Transfer-Encoding` with any other coding (e.g. `gzip` or `gzip, chunked`) | `SSF_HTTPC_RESULT_UNSUPPORTED_CODING` |
  | Invalid `Transfer-Encoding`, or invalid or differing `Content-Length` values | `SSF_HTTPC_RESULT_BAD_FRAMING` |
  | `Content-Length` (`0`: no body) | That many bytes |
  | None of the above | Until the server closes |

  A framing failure closes with reason `SSF_HTTPC_REASON_PROTOCOL`; a `Content-Length` above
  `maxBodyLen` fails at once with `SSF_HTTPC_RESULT_BODY_TOO_LARGE`.
- **A close-delimited body over plain http may be cut short undetected** and still end
  `SSF_HTTPC_RESULT_OK`; use https (close_notify is required, else
  `SSF_HTTPC_RESULT_TRUNCATED`) or check the body yourself.
- **Back-pressure:** [`bodyInFn`](#cb-bodyin) gets spans of the rx buffer (no copy) and may take
  some or none; the rest is offered again later and the transport is not read meanwhile, so TCP
  flow control holds the server. Waiting this way does not count as idle. Without `bodyInFn` the
  body is discarded.
- **`maxBodyLen`** (non-zero) caps the body bytes delivered.
- **`idleTimeout`** fails a request with no progress for that long while sending or receiving
  the body. It bounds silence, not duration: **set `totalTimeoutOpt` for an untrusted server**,
  which could otherwise trickle bytes forever.
- **`totalTimeoutOpt`** (non-zero) bounds the whole request, `Request()` to `doneFn`, across all
  phases.
- **Body failures** close the transport; `eventFn` gets `SSF_HTTPC_EVENT_CLOSED`, then `doneFn`
  with the head's status:

  | Result | Reason | When |
  |---|---|---|
  | `SSF_HTTPC_RESULT_PEER_CLOSED` | `SSF_HTTPC_REASON_PEER_CLOSED` | The server closed before a Content-Length or chunked body ended |
  | `SSF_HTTPC_RESULT_TRUNCATED` | `SSF_HTTPC_REASON_PEER_CLOSED` | A close-delimited body over TLS ended without close_notify |
  | `SSF_HTTPC_RESULT_TRANSPORT_ERROR` | `SSF_HTTPC_REASON_TRANSPORT_ERROR` | `recv()` returned `ERROR` |
  | `SSF_HTTPC_RESULT_MALFORMED` | `SSF_HTTPC_REASON_PROTOCOL` | Invalid chunked coding |
  | `SSF_HTTPC_RESULT_BODY_TOO_LARGE` | `SSF_HTTPC_REASON_CANCELLED` | The body would pass `maxBodyLen` |
  | `SSF_HTTPC_RESULT_ABORTED` | `SSF_HTTPC_REASON_CANCELLED` | `bodyInFn` returned false |
  | `SSF_HTTPC_RESULT_IDLE_TIMEOUT` | `SSF_HTTPC_REASON_TIMEOUT` | No progress for `idleTimeout` (also while sending; status 0 then) |
  | `SSF_HTTPC_RESULT_TOTAL_TIMEOUT` | `SSF_HTTPC_REASON_TIMEOUT` | `totalTimeoutOpt` passed (any phase) |
- **Completion:** `doneFn` gets `SSF_HTTPC_RESULT_OK` (`EARLY` for an early response) and the
  status. A connection that may be kept moves to `READY` first, with no event; otherwise
  `eventFn` first gets `SSF_HTTPC_EVENT_CLOSED` with `SSF_HTTPC_REASON_NOT_PERSISTENT` (or `SSF_HTTPC_REASON_PROTOCOL`
  if stray bytes followed the response). The next request may be made from `doneFn`.

<a id="design-keeping"></a>

### [↑](#design) Keeping Connections

- **A connection is kept** (RFC 9112 9.3) when the response is HTTP/1.1 or later, neither side
  sent `Connection: close`, the body was not close-delimited, and no bytes followed. No HTTP/1.0
  keep-alive, no pipelining.
- **READY:** the next request skips `open()` and `SSF_HTTPC_EVENT_CONNECTED`. With no request in
  progress a kept connection ends with `SSF_HTTPC_EVENT_CLOSED` (no `doneFn`) and returns to
  `IDLE` when:

  | Reason | When |
  |---|---|
  | `SSF_HTTPC_REASON_KEEPALIVE_IDLE` | Unused for `keepAliveIdle`; closed gracefully |
  | `SSF_HTTPC_REASON_PEER_CLOSED` | The server closed it |
  | `SSF_HTTPC_REASON_PROTOCOL` | Bytes arrived with no request |
  | `SSF_HTTPC_REASON_TRANSPORT_ERROR` | `recv()` returned `ERROR` |
  | `SSF_HTTPC_REASON_APP_CLOSE` | `SSFHTTPCClose()` or `SSFHTTPCDeInit()` |

  Set `keepAliveIdle` below the server's idle timeout, so the client closes first.
- **Stale kept connection** (RFC 9112 9.3.1): if a request with `isRetryAllowed` was sent on a
  kept connection and the transport closes or fails before any response byte, it is sent once
  more on a new connection. `eventFn` sees `CLOSED` then `CONNECTED` (or `CONNECT_FAILED`);
  `doneFn` runs once. Never retried after a timeout or any response byte. `totalTimeoutOpt`
  spans both attempts.
- **Stray bytes on a kept connection** before any request byte was sent (a `408`) close it
  (`SSF_HTTPC_REASON_PROTOCOL`) and the request goes on a new connection, whatever
  `isRetryAllowed` says: the server got none of it.

<a id="design-closing"></a>

### [↑](#design) Cancel and Close

- **Cancel:** [`SSFHTTPCCancel()`](#ssfhttpccancel) calls `doneFn` with
  `SSF_HTTPC_RESULT_CANCELLED` before it returns, then closes the transport at once
  (`SSF_HTTPC_EVENT_CLOSED`, `SSF_HTTPC_REASON_CANCELLED`); the slot stays open. A new request
  may be made at once, even from `doneFn`.
- **Close:** `Close()` and `DeInit()` call `doneFn` with `SSF_HTTPC_RESULT_CANCELLED` (status 0)
  before they return. The last event is `SSF_HTTPC_EVENT_CLOSED` with
  `SSF_HTTPC_REASON_APP_CLOSE`; `conn` must not be used after it.
- **Graceful close:** `Close()` of an open connection and `keepAliveIdle` go through
  `SSF_HTTPC_STATE_CLOSING`: `shutdown()` (over TLS, close_notify) for up to
  `SSF_HTTPC_CONFIG_SHUTDOWN_TICKS`, then `close()`. Failures, timeouts, `Cancel()` and
  `DeInit()` close at once.
- `Cancel()` and `Close()` may be called from any callback.

<a id="results"></a>

### [↑](#design) Results and Events

Every accepted request ends with one `doneFn`. If the request's end closes an open (or opening)
connection, `eventFn` hears of it first.

| Result | Status | Event and reason before `doneFn` | When |
|---|---|---|---|
| `SSF_HTTPC_RESULT_OK` | Final | None (kept), or `CLOSED` with `NOT_PERSISTENT` or `PROTOCOL` | The whole request was sent and the response completed |
| `SSF_HTTPC_RESULT_EARLY` | Final | `CLOSED` with `NOT_PERSISTENT` or `PROTOCOL` | The response completed, but came before the request was all sent |
| `SSF_HTTPC_RESULT_CONNECT_FAILED` | 0 | `CONNECT_FAILED`, `CONNECT_FAILED` | `open()` refused, or the TCP connect failed |
| `SSF_HTTPC_RESULT_CONNECT_TIMEOUT` | 0 | `CONNECT_FAILED`, `CONNECT_TIMEOUT` | `connectTimeout` passed |
| `SSF_HTTPC_RESULT_TLS_FAILED` | 0 | `CONNECT_FAILED`, `TLS_FAILED` | The handshake failed |
| `SSF_HTTPC_RESULT_TRANSPORT_ERROR` | Head's | `CLOSED`, `TRANSPORT_ERROR` | `send()` or `recv()` returned `ERROR` |
| `SSF_HTTPC_RESULT_PEER_CLOSED` | Head's | `CLOSED`, `PEER_CLOSED` | The server closed before the response ended |
| `SSF_HTTPC_RESULT_TRUNCATED` | Final | `CLOSED`, `PEER_CLOSED` | Close-delimited body over TLS without close_notify |
| `SSF_HTTPC_RESULT_RESPONSE_TIMEOUT` | 0 | `CLOSED`, `TIMEOUT` | No final head in time |
| `SSF_HTTPC_RESULT_IDLE_TIMEOUT` | Head's | `CLOSED`, `TIMEOUT` | No progress for `idleTimeout` |
| `SSF_HTTPC_RESULT_TOTAL_TIMEOUT` | Head's | `CONNECT_FAILED` or `CLOSED`, `TIMEOUT` | `totalTimeoutOpt` passed |
| `SSF_HTTPC_RESULT_MALFORMED` | Head's | `CLOSED`, `PROTOCOL` | Bad head (or more fields than `SSF_HTTP_CONFIG_MAX_FIELDS`), a 101, too many interims, or bad chunked coding |
| `SSF_HTTPC_RESULT_HEAD_TOO_LARGE` | 0 | `CLOSED`, `PROTOCOL` | The head did not fit `rxBufSize` |
| `SSF_HTTPC_RESULT_BAD_FRAMING` | Final | `CLOSED`, `PROTOCOL` | Conflicting or invalid `Content-Length` / `Transfer-Encoding` |
| `SSF_HTTPC_RESULT_UNSUPPORTED_CODING` | Final | `CLOSED`, `PROTOCOL` | A transfer coding other than `chunked` |
| `SSF_HTTPC_RESULT_BODY_TOO_LARGE` | Final | `CLOSED`, `CANCELLED` | The body would pass `maxBodyLen` |
| `SSF_HTTPC_RESULT_ABORTED` | Head's | `CLOSED`, `CANCELLED` | A callback returned false, or a streamed body broke its length |
| `SSF_HTTPC_RESULT_CANCELLED` | Head's (`Cancel()`), 0 (`Close()`, `DeInit()`) | After `doneFn`: `CLOSED` with `CANCELLED` (`Cancel()`) or `APP_CLOSE` (`Close()`, `DeInit()`) | The app ended it |

"Final" is the final response's status; "Head's" is that status if a final head was accepted,
else 0. A connection that was not open gets no event.

<a id="lifecycle"></a>

## [↑](#ssfhttpc--http11-client) Lifecycle

```text
  Open()
    |
    v                     Request()
 +------+ ------------------------------------> +------------+
 | IDLE |                                       | CONNECTING |  pollOpen(), TLS handshake
 +------+ <---- CONNECT_FAILED, doneFn -------- +------------+
   ^  ^                                               | CONNECTED
   |  |   .- request (parent state) ------------------|----------------------------------.
   |  |   |                                           v                                   |
   |  |   |   Request() on a kept connection    +---------+                               |
   |  |   |   ------------------------------->  | SENDING |  head, then the body          |
   |  |   |                                     +---------+                               |
   |  |   |                                           | last byte sent, or an early head  |
   |  |   |                                           v                                   |
   |  |   |                                     +-----------+                             |
   |  |   |                                     | RECV_HEAD |  1xx skipped, headFn        |
   |  |   |                                     +-----------+                             |
   |  |   |                                           | final head framed with a body     |
   |  |   |                                           v                                   |
   |  |   |                                     +-----------+                             |
   |  |   |                                     | RECV_BODY |  bodyInFn                   |
   |  |   |                                     +-----------+                             |
   |  |   '-------------------------------------------|-----------------------------------'
   |  |                                                | complete, doneFn OK
   |  |   failure, timeout, cancel, not persistent:    v
   |  '------ CLOSED, doneFn ------------------- persistent? --- yes ---> +-------+
   |                                                                       | READY |
   |              +---------+   keepAliveIdle                              +-------+
   '------------- | CLOSING | <----------------------------------------------'  |
     shutdown()   +---------+                                                    |
     done, or         ^         server closed, stray bytes, error: CLOSED        |
     SHUTDOWN_TICKS   |         straight back to IDLE  <-------------------------'
                      |
            Close() of any open transport: the slot is freed when CLOSING ends
```

Phase timers: `connectTimeout` in `CONNECTING`, the response timeout in `RECV_HEAD`,
`idleTimeout` in `SENDING` and `RECV_BODY`, `keepAliveIdle` in `READY`,
`SSF_HTTPC_CONFIG_SHUTDOWN_TICKS` in `CLOSING`; `totalTimeoutOpt` spans the request state. A
response with no body completes from `RECV_HEAD`. A stale kept connection sends the request
back to `CONNECTING` once. A request made during a `keepAliveIdle` close ends the close at once
and connects again.

<a id="buffers-and-memory"></a>

## [↑](#ssfhttpc--http11-client) Buffers and Memory

- **One heap block per connection**, allocated by `Open()` and freed with the slot: the TLS
  session (https only), the tx buffer, the rx buffer and the host name. An open connection never
  fails for memory.
- **`txBufSize`** must hold the whole request head (request line, `Host`, `User-Agent`, the
  app's fields, up to about 90 bytes of framing) plus any in-memory body; else `Request()`
  returns `false`. A streamed body goes out through what the head leaves free (26 bytes of it
  chunk framing when chunked), so a larger buffer means fewer sends.
- **`rxBufSize`** must hold the largest response head (API heads are typically 200 to 800 bytes;
  cookies and security policies can push them past 2 KB). It also bounds the largest span
  `bodyInFn` is offered.
- **Example:** `txBufSize` 512, `rxBufSize` 1024 and `api.example.com` allocate 1552 bytes; https
  adds about 26 KB for the TLS session.
- **ssfsm pools** (shared by every state machine): `SSFSMInit()` needs at least
  `SSF_HTTPC_SM_TIMERS_PER_CONN` (2) timers and `SSF_HTTPC_SM_EVENTS_PER_CONN` (4) events per
  slot on top of the application's other machines. The build fails if
  `SSF_SM_MAX_ACTIVE_TIMERS` or `SSF_SM_MAX_ACTIVE_EVENTS` is below that.
- **Name lookups** (ssfnetsock) count toward `connectTimeout`; when all
  `SSF_NETSOCK_CONFIG_MAX_LOOKUPS` are in use, the request ends
  `SSF_HTTPC_RESULT_CONNECT_FAILED`. Size it for connections that open at once (ssfmqttc's too),
  or use IPv4 literals.

<a id="callbacks"></a>

## [↑](#ssfhttpc--http11-client) Callbacks

Callbacks run from a slot's ssfsm handler, inside `SSFSMTask()` (or, with
`SSF_CONFIG_ENABLE_THREAD_SUPPORT` 0, inside the ssfhttpc call that posted the event). From any
callback the app may call `SSFHTTPCRequest()`, `SSFHTTPCCancel()`, `SSFHTTPCClose()`,
`SSFHTTPCGetState()`, `SSFHTTPCIsBusy()` and the helpers on any open connection, but **not
`SSFHTTPCTask()` or `SSFHTTPCDeInit()`** (they trap). Request callbacks get the request's
`ctxOpt`; `eventFn` gets `eventCtxOpt`.

<a id="cb-done"></a>

### `SSFHTTPCDoneFn_t` — request ended

```c
typedef void (*SSFHTTPCDoneFn_t)(void *ctx, SSFHTTPCConn_t *conn, SSFHTTPCResult_t result,
                                 uint16_t status);
```

Called once per accepted request with its [result](#results) and status (0 if no final head was
accepted). The connection is no longer busy: the next request may be made here. After `Close()`
or `DeInit()`, `conn` is dead.

<a id="cb-event"></a>

### `SSFHTTPCEventFn_t` — connection events

```c
typedef void (*SSFHTTPCEventFn_t)(void *ctx, SSFHTTPCConn_t *conn, SSFHTTPCEvent_t event,
                                  SSFHTTPCReason_t reason);
```

`SSF_HTTPC_EVENT_CONNECTED`, `SSF_HTTPC_EVENT_CONNECT_FAILED` or `SSF_HTTPC_EVENT_CLOSED`, with
a reason ([table](#results)). Informational; for a failed request it comes before `doneFn`.
After `CLOSED` with `SSF_HTTPC_REASON_APP_CLOSE`, `conn` is dead.

<a id="cb-head"></a>

### `SSFHTTPCHeadFn_t` — the final response head

```c
typedef bool (*SSFHTTPCHeadFn_t)(void *ctx, SSFHTTPCConn_t *conn, const uint8_t *buf,
                                 const SSFHTTPHdrResponse_t *resp);
```

Called once with the final head: `resp` holds the status, version and fields as offsets into
`buf`; read fields with `SSFHTTPHdrFindField()`. Both are valid only during the call. Returning
false aborts the request before any body byte.

<a id="cb-bodyin"></a>

### `SSFHTTPCBodyInFn_t` — the response body

```c
typedef bool (*SSFHTTPCBodyInFn_t)(void *ctx, SSFHTTPCConn_t *conn, const uint8_t *data,
                                   size_t dataLen, size_t *takenOut);
```

Offered the decoded body in spans, `dataLen` > 0, `data` valid only during the call. Set
`*takenOut` to 0..`dataLen`; the rest is offered again later ([back-pressure](#design-receiving)).
Returning false aborts. [`SSFHTTPCBodyToBuf()`](#ssfhttpcbodytobuf) is a ready-made one.

<a id="cb-bodyout"></a>

### `SSFHTTPCBodyOutFn_t` — a streamed request body

```c
typedef bool (*SSFHTTPCBodyOutFn_t)(void *ctx, SSFHTTPCConn_t *conn, uint8_t *bufOut,
                                    size_t bufSize, size_t *lenOut, bool *isEndOut);
```

Writes the next 0..`bufSize` bytes to `bufOut`, sets `*lenOut`, and sets `*isEndOut` with (or
after) the last piece. `*lenOut` 0 without the end means "not ready": asked again later (the
wait counts toward `idleTimeout`). Returning false aborts.

<a id="configuration"></a>

## [↑](#ssfhttpc--http11-client) Configuration

Options are in [`_opt/ssfhttpc_opt.h`](../../_opt/ssfhttpc_opt.h).

| Option | Default | Description |
|--------|---------|-------------|
| `SSF_HTTPC_CONFIG_MAX_CONNS` | `4` | Simultaneous connections, 1..64; one ssfsm machine each. |
| `SSF_HTTPC_CONFIG_MAX_HOST_SIZE` | `256` | Largest host, NUL included, 2..256. |
| `SSF_HTTPC_CONFIG_MIN_TX_BUF_SIZE` | `128` | Smallest `txBufSize` accepted (at least 64). |
| `SSF_HTTPC_CONFIG_MIN_RX_BUF_SIZE` | `256` | Smallest `rxBufSize` accepted (at least 64). |
| `SSF_HTTPC_CONFIG_MAX_INTERIM` | `8` | 1xx heads skipped per request, 0..255; one more is `SSF_HTTPC_RESULT_MALFORMED`. |
| `SSF_HTTPC_CONFIG_SHUTDOWN_TICKS` | `SSF_TICKS_PER_SEC * 2` | Longest a graceful close waits for `shutdown()`. |
| `SSF_HTTPC_CONFIG_ENABLE_TLS` | `1` | `0` compiles https out (`tlsOpt` must be NULL), keeping ssftlsc and its crypto (about 87 KB on Cortex-M4) out of the image. |
| `SSF_HTTPC_CONFIG_OPEN_POLL_TICKS` | `SSF_TICKS_PER_SEC / 100` | Poll interval while connecting, while a send is blocked, and after a callback says "not ready"; `SSFHTTPCTask()` lowers `*nextTimeoutInOutOpt` to it. |

The response head may have at most `SSF_HTTP_CONFIG_MAX_FIELDS` fields
([ssfhttphdr](ssfhttphdr.md), [`_opt/ssfhttp_opt.h`](../../_opt/ssfhttp_opt.h)).

<a id="resources"></a>

## [↑](#ssfhttpc--http11-client) Resources

Cortex-M4, arm-none-eabi-gcc `-Os`; how the ranges are measured: [README](../../README.md#interfaces). Flash counts this module only; the modules under [Dependencies](#dependencies) add their own.

| Flash | Static RAM | Peak Stack | Heap |
|-------|------------|------------|------|
| 8.5–8.8 KB | 340 B–21 KB | 1.1–4.6 KB | Yes |

- **Static RAM:** about 330 B per slot (1 to 64 slots).
- **Peak Stack:** `SSFHTTPCTask()`; 4.6 KB with TLS enabled and `SSF_HTTP_CONFIG_MAX_FIELDS` 255. Callbacks and the transport run on top of up to about 1.2 KB; over https add ssftlsc's peak ([4.7 to 14 KB](../../_net/README.md#tlsc-resources)).
- **Heap:** per open connection, `txBufSize` + `rxBufSize` + host length + 1, plus 26,920 B over https: typically 1.5 KB (http) to 30 KB (https).

<a id="api-summary"></a>

## [↑](#ssfhttpc--http11-client) API Summary

<a id="functions"></a>

| Function | Description |
|---|---|
| [`void SSFHTTPCInit()`](#ssfhttpcinit) | Register the slots with ssfsm |
| [`void SSFHTTPCDeInit()`](#ssfhttpcdeinit) | Free every connection |
| [`bool SSFHTTPCOpen(opts, connOut)`](#ssfhttpcopen) | Open a connection to one origin |
| [`void SSFHTTPCClose(conn)`](#ssfhttpcclose) | Close a connection |
| [`bool SSFHTTPCRequest(conn, req)`](#ssfhttpcrequest) | Start a request |
| [`bool SSFHTTPCCancel(conn)`](#ssfhttpccancel) | End the request in progress |
| [`bool SSFHTTPCBasicAuth(userStr, passStr, authStrOut, authStrSize)`](#ssfhttpcbasicauth) | Build a Basic `Authorization` value |
| [`bool SSFHTTPCBodyToBuf(ctx, conn, data, dataLen, takenOut)`](#ssfhttpcbodytobuf) | A `bodyInFn` that fills a buffer |
| [`SSFHTTPCState_t SSFHTTPCGetState(conn)`](#ssfhttpcgetstate) | Connection state |
| [`bool SSFHTTPCIsBusy(conn)`](#ssfhttpcisbusy) | Whether a request is in progress |
| [`bool SSFHTTPCTask(nextTimeoutInOutOpt)`](#ssfhttpctask) | Pump every connection |

<a id="function-reference"></a>

## [↑](#ssfhttpc--http11-client) Function Reference

<a id="ssfhttpcinit"></a>

### [↑](#functions) [`void SSFHTTPCInit()`](#functions)

```c
void SSFHTTPCInit(void);
```

Registers every slot's state machine. Call once, after `SSFSMInit()`.

**Returns:** nothing; traps if already initialized or ssfsm is not.

<a id="ssfhttpcdeinit"></a>

### [↑](#functions) [`void SSFHTTPCDeInit()`](#functions)

```c
void SSFHTTPCDeInit(void);
```

Ends every open connection at once (requests get `SSF_HTTPC_RESULT_CANCELLED`, transports close
without a graceful shutdown), frees it and unregisters the slots. Run `SSFSMTask()` first
([why](#design-connections)).

**Returns:** nothing; traps if not initialized, if a posted event is unhandled, or from a
callback.

<a id="ssfhttpcopen"></a>

### [↑](#functions) [`bool SSFHTTPCOpen()`](#functions)

```c
bool SSFHTTPCOpen(const SSFHTTPCConnOpts_t *opts, SSFHTTPCConn_t **connOut);
```

Binds a free slot to the origin in `opts` and allocates its memory. No network I/O.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `opts` | in | `const SSFHTTPCConnOpts_t *` | Options, below. Non-`NULL`. |
| `connOut` | out | `SSFHTTPCConn_t **` | The connection, or `NULL` on failure. Non-`NULL`. |

| `SSFHTTPCConnOpts_t` field | Contract |
|---|---|
| `host` | Non-empty DNS name or IPv4 address; copied. |
| `portOpt` | 0 for the scheme's default (80 / 443). |
| `tcp` | App's TCP transport with all six operations; must outlive the connection. |
| `tlsOpt` | NULL for http (required when `SSF_HTTPC_CONFIG_ENABLE_TLS` is 0). For https: `trust` required; `clientChainDerOpt`, `clientChainLensOpt`, `clientChainCount`, `clientKeyOpt` for a client certificate; `traceCtxOpt` needs `traceFnOpt`. Everything must outlive the connection. |
| `userAgentOpt` | NULL, or the `User-Agent` sent with each request, which then may not add its own. |
| `txBufSize`, `rxBufSize` | At least the configured minimums ([sizing](#buffers-and-memory)). |
| `connectTimeout` | `> 0`. TCP connect plus TLS handshake. |
| `responseTimeout` | `> 0`. Request sent to final head. |
| `idleTimeout` | `> 0`. No progress while sending or receiving the body. |
| `keepAliveIdle` | 0: close after each response; else how long a kept connection may wait in `READY`. |
| `eventFnOpt`, `eventCtxOpt` | Optional [events](#cb-event); a context needs a function. |

**Returns:** `true` with `*connOut` set; `false` if no slot is free, allocation fails, the host
is too long or refused by the head builder, the tx buffer cannot hold the shortest head, the
block size overflows `size_t`, or the client chain does not match its key.

<a id="ssfhttpcclose"></a>

### [↑](#functions) [`void SSFHTTPCClose()`](#functions)

```c
void SSFHTTPCClose(SSFHTTPCConn_t *conn);
```

Ends a request in progress (`SSF_HTTPC_RESULT_CANCELLED`, before it returns) and closes the
connection [gracefully](#design-closing). `conn` is dead on return.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `conn` | in-out | `SSFHTTPCConn_t *` | Open connection |

**Returns:** nothing.

<a id="ssfhttpcrequest"></a>

### [↑](#functions) [`bool SSFHTTPCRequest()`](#functions)

```c
bool SSFHTTPCRequest(SSFHTTPCConn_t *conn, const SSFHTTPCReq_t *req);
```

Accepts a request on an idle connection and builds its head ([Requests](#design-requests)).
Examples: [in-memory body](#ex-request), [streamed upload](#ex-upload),
[JSON](#ex-json), [POST with a Bearer token](#ex-post), [resumed download](#ex-download),
[Basic auth](#ex-rest).

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `conn` | in-out | `SSFHTTPCConn_t *` | Open connection |
| `req` | in | `const SSFHTTPCReq_t *` | Request, below. Non-`NULL`; copied. |

| `SSFHTTPCReq_t` field | Contract |
|---|---|
| `method`, `target` | Required. A token other than `CONNECT` and `TRACE`, and an origin-form target starting with `/` (RFC 9112 3.2.1). |
| `fieldsOpt`, `fieldCount` | Extra fields, both or neither; names and values non-NULL; no [reserved](#design-requests) names. |
| `bodyOpt`, `bodyLen` | In-memory body; head and body must fit `txBufSize`. A non-NULL `bodyOpt` with `bodyLen` 0 sends `Content-Length: 0`. |
| `bodyOutFnOpt`, `bodyStreamLen` | [Streamed body](#cb-bodyout), both or neither; not with `bodyOpt`. `bodyStreamLen` is the length, or `SSF_HTTPC_LEN_UNKNOWN` for chunked. The head must leave 1 byte (26 chunked). |
| `isRetryAllowed` | Retry once on a stale kept connection; cleared for non-idempotent methods and streamed bodies. |
| `responseTimeoutOpt` | 0: the connection's `responseTimeout`. |
| `maxBodyLen` | 0: no cap. |
| `totalTimeoutOpt` | 0: none. Set it for an untrusted server. |
| `headFnOpt` | [Final head](#cb-head). |
| `bodyInFnOpt` | [Response body](#cb-bodyin); NULL discards it. |
| `doneFn`, `ctxOpt` | [Done](#cb-done), required; `ctxOpt` goes to every request callback. |

**Returns:** `true` if accepted (busy until `doneFn`); `false`, with nothing changed, if busy or
the request is refused (`CONNECT` or `TRACE`, bad target, reserved or invalid field, does not fit).

<a id="ex-request"></a>

**Example:**

```c
static SSFNetSock_t sock;
static const SSFHTTPHdrField_t fields[] = { { "Accept", "application/json" } };
static const char json[] = "{\"on\":true}";
static SSFHTTPCResult_t lastResult;

static void OnDone(void *ctx, SSFHTTPCConn_t *conn, SSFHTTPCResult_t result, uint16_t status)
{
    (void)ctx; (void)conn; (void)status;
    lastResult = result;
}

void ExampleRequest(void)
{
    SSFHTTPCConnOpts_t opts = { 0 };
    SSFHTTPCReq_t req = { 0 };
    SSFHTTPCConn_t *conn;

    SSFSMInit(SSF_SM_MAX_ACTIVE_EVENTS, SSF_SM_MAX_ACTIVE_TIMERS);
    SSFNetSockInit(&sock, SSF_NETSOCK_TYPE_TCP);
    SSFHTTPCInit();
    opts.host = "api.example.com";
    opts.tcp = &sock.transport;
    opts.userAgentOpt = "ssf/0.6";
    opts.txBufSize = 512u;
    opts.rxBufSize = 1024u;
    opts.connectTimeout = 10u * SSF_TICKS_PER_SEC;
    opts.responseTimeout = 10u * SSF_TICKS_PER_SEC;
    opts.idleTimeout = 5u * SSF_TICKS_PER_SEC;
    opts.keepAliveIdle = 30u * SSF_TICKS_PER_SEC;
    if (SSFHTTPCOpen(&opts, &conn))
    {
        req.method = "PUT";
        req.target = "/lights/3";
        req.fieldsOpt = fields;
        req.fieldCount = 1u;
        req.bodyOpt = (const uint8_t *)json;
        req.bodyLen = sizeof(json) - 1u;
        req.doneFn = OnDone;
        if (SSFHTTPCRequest(conn, &req))
        {
            /* The tx buffer now holds:
               PUT /lights/3 HTTP/1.1
               Host: api.example.com
               User-Agent: ssf/0.6
               Accept: application/json
               Accept-Encoding: identity
               Content-Length: 11

               {"on":true} */
        }
        SSFHTTPCClose(conn);     /* lastResult == SSF_HTTPC_RESULT_CANCELLED */
    }
}
```

<a id="ex-upload"></a>

**Example (streamed upload):**

```c
static SSFNetSock_t upSock;
static const uint8_t *upData;   /* E.g. a log in flash */
static size_t upLen;
static size_t upPos;
static bool isUploaded;

static bool OnUpBody(void *ctx, SSFHTTPCConn_t *conn, uint8_t *buf, size_t bufSize,
                     size_t *lenOut, bool *isEndOut)
{
    size_t n = upLen - upPos;

    (void)ctx; (void)conn;
    if (n > bufSize) n = bufSize;
    memcpy(buf, &upData[upPos], n);   /* Or read the next page from storage */
    upPos += n;
    *lenOut = n;
    *isEndOut = (upPos == upLen);     /* Unknown length: the last chunk follows */
    return true;
}

static void OnUpDone(void *ctx, SSFHTTPCConn_t *conn, SSFHTTPCResult_t result, uint16_t status)
{
    (void)ctx; (void)conn;
    /* EARLY: the server answered (e.g. 413) before it had all of the body */
    isUploaded = ((result == SSF_HTTPC_RESULT_OK) && (status >= 200u) && (status < 300u));
}

void ExampleUpload(const uint8_t *data, size_t len)
{
    SSFHTTPCConnOpts_t opts = { 0 };
    SSFHTTPCReq_t req = { 0 };
    SSFHTTPCConn_t *conn;

    SSFSMInit(SSF_SM_MAX_ACTIVE_EVENTS, SSF_SM_MAX_ACTIVE_TIMERS);
    SSFNetSockInit(&upSock, SSF_NETSOCK_TYPE_TCP);
    SSFHTTPCInit();
    opts.host = "logs.example.com";
    opts.tcp = &upSock.transport;
    opts.txBufSize = 1024u;
    opts.rxBufSize = 512u;
    opts.connectTimeout = 10u * SSF_TICKS_PER_SEC;
    opts.responseTimeout = 10u * SSF_TICKS_PER_SEC;
    opts.idleTimeout = 10u * SSF_TICKS_PER_SEC;
    opts.keepAliveIdle = 0;
    upData = data;
    upLen = len;
    upPos = 0;
    isUploaded = false;
    if (SSFHTTPCOpen(&opts, &conn))
    {
        req.method = "POST";
        req.target = "/upload";
        req.bodyOutFnOpt = OnUpBody;
        req.bodyStreamLen = SSF_HTTPC_LEN_UNKNOWN;   /* Or len, sent as Content-Length */
        req.doneFn = OnUpDone;
        if (SSFHTTPCRequest(conn, &req))
        {
            while (SSFHTTPCIsBusy(conn))
            {
                SSFPortTick_t to = SSF_MAX_NEXT_TIMEOUT;

                (void)SSFSMTask(&to);
                if (SSFHTTPCTask(&to)) to = 0;
                /* Wait up to to ticks */
            }
        }
        SSFHTTPCClose(conn);
        (void)SSFSMTask(NULL);
    }
    SSFHTTPCDeInit();
}
```

<a id="ex-json"></a>

**Example (REST GET, the JSON parsed with [ssfjson](../_codec/ssfjson.md)):**

```c
static SSFNetSock_t jsonSock;
static uint8_t jsonBody[256];
static SSFHTTPCBodyBuf_t jsonBuf;
static SSFHTTPCResult_t jsonResult = SSF_HTTPC_RESULT_MAX;
static uint16_t jsonStatus;

static void OnJsonDone(void *ctx, SSFHTTPCConn_t *conn, SSFHTTPCResult_t result,
                       uint16_t status)
{
    (void)ctx; (void)conn;
    jsonResult = result;
    jsonStatus = status;
}

bool ExampleJson(int64_t *tempOut)
{
    static const SSFHTTPHdrField_t accept = { "Accept", "application/json" };
    SSFGPath_t path[SSF_JSON_CONFIG_MAX_IN_DEPTH + 1];
    SSFHTTPCConnOpts_t opts = { 0 };
    SSFHTTPCReq_t req = { 0 };
    SSFHTTPCConn_t *conn;
    bool isGot = false;

    SSFSMInit(SSF_SM_MAX_ACTIVE_EVENTS, SSF_SM_MAX_ACTIVE_TIMERS);
    SSFNetSockInit(&jsonSock, SSF_NETSOCK_TYPE_TCP);
    SSFHTTPCInit();
    opts.host = "api.example.com";
    opts.tcp = &jsonSock.transport;
    opts.txBufSize = 256u;
    opts.rxBufSize = 1024u;
    opts.connectTimeout = 10u * SSF_TICKS_PER_SEC;
    opts.responseTimeout = 10u * SSF_TICKS_PER_SEC;
    opts.idleTimeout = 5u * SSF_TICKS_PER_SEC;
    opts.keepAliveIdle = 30u * SSF_TICKS_PER_SEC;
    if (SSFHTTPCOpen(&opts, &conn))
    {
        jsonBuf.buf = jsonBody;
        jsonBuf.bufSize = sizeof(jsonBody) - 1u;   /* A byte left for the NUL ssfjson needs */
        req.method = "GET";
        req.target = "/v1/weather?station=7";
        req.fieldsOpt = &accept;
        req.fieldCount = 1u;
        req.bodyInFnOpt = SSFHTTPCBodyToBuf;
        req.ctxOpt = &jsonBuf;
        req.maxBodyLen = jsonBuf.bufSize;
        req.totalTimeoutOpt = 15u * SSF_TICKS_PER_SEC;
        req.isRetryAllowed = true;
        req.doneFn = OnJsonDone;
        if (SSFHTTPCRequest(conn, &req))
        {
            while (SSFHTTPCIsBusy(conn))
            {
                SSFPortTick_t to = SSF_MAX_NEXT_TIMEOUT;

                (void)SSFSMTask(&to);
                if (SSFHTTPCTask(&to)) to = 0;
                /* Wait up to to ticks */
            }
            if ((jsonResult == SSF_HTTPC_RESULT_OK) && (jsonStatus == 200u))
            {
                jsonBody[jsonBuf.len] = 0;         /* {"station":7,"temp":21} */
                memset(path, 0, sizeof(path));
                SSF_GPATH_SET_KEY(path[0], "temp");
                isGot = SSFJsonGetInt((const char *)jsonBody, path, tempOut);
            }
        }
        SSFHTTPCClose(conn);
        (void)SSFSMTask(NULL);
    }
    SSFHTTPCDeInit();
    return isGot;
}
```

<a id="ex-post"></a>

**Example (POST JSON with a Bearer token; the new resource's `Location` read in `headFn`):**

```c
static SSFNetSock_t postSock;
static char postLocation[64];
static uint16_t postStatus;
static SSFHTTPCResult_t postResult = SSF_HTTPC_RESULT_MAX;

static bool OnPostHead(void *ctx, SSFHTTPCConn_t *conn, const uint8_t *buf,
                       const SSFHTTPHdrResponse_t *resp)
{
    const uint8_t *value;
    size_t valueLen;
    uint16_t index = 0;

    (void)ctx; (void)conn;
    postLocation[0] = 0;
    if ((resp->status == 201u) &&
        SSFHTTPHdrFindField(buf, resp, "Location", &index, &value, &valueLen) &&
        (valueLen < sizeof(postLocation)))
    {
        memcpy(postLocation, value, valueLen);    /* buf is valid only during the call */
        postLocation[valueLen] = 0;
    }
    return true;
}

static void OnPostDone(void *ctx, SSFHTTPCConn_t *conn, SSFHTTPCResult_t result,
                       uint16_t status)
{
    (void)ctx; (void)conn;
    postResult = result;
    postStatus = status;
}

/* bearerStr: "Bearer <token>", e.g. from an OAuth flow; trust: see SSFTLSRecTrustFromPEM() */
void ExamplePost(const char *bearerStr, const SSFTLSRecTrustStore_t *trust)
{
    SSFHTTPCTLSOpts_t tls = { 0 };
    static const char reading[] = "{\"station\":7,\"temp\":21.5}";
    SSFHTTPHdrField_t fields[2];
    SSFHTTPCConnOpts_t opts = { 0 };
    SSFHTTPCReq_t req = { 0 };
    SSFHTTPCConn_t *conn;

    SSFSMInit(SSF_SM_MAX_ACTIVE_EVENTS, SSF_SM_MAX_ACTIVE_TIMERS);
    SSFNetSockInit(&postSock, SSF_NETSOCK_TYPE_TCP);
    SSFHTTPCInit();
    opts.host = "api.example.com";
    opts.tcp = &postSock.transport;
    tls.trust = trust;
    opts.tlsOpt = &tls;                       /* https: the token is a secret (RFC 6750 5.3) */
    opts.txBufSize = 512u;
    opts.rxBufSize = 1024u;
    opts.connectTimeout = 10u * SSF_TICKS_PER_SEC;
    opts.responseTimeout = 10u * SSF_TICKS_PER_SEC;
    opts.idleTimeout = 5u * SSF_TICKS_PER_SEC;
    opts.keepAliveIdle = 0;                   /* One request: Connection: close */
    if (SSFHTTPCOpen(&opts, &conn))
    {
        fields[0].name = "Authorization";
        fields[0].value = bearerStr;
        fields[1].name = "Content-Type";
        fields[1].value = "application/json";
        req.method = "POST";                  /* Not idempotent: never retried */
        req.target = "/v1/readings";
        req.fieldsOpt = fields;
        req.fieldCount = 2u;
        req.bodyOpt = (const uint8_t *)reading;
        req.bodyLen = sizeof(reading) - 1u;
        req.headFnOpt = OnPostHead;
        req.doneFn = OnPostDone;
        if (SSFHTTPCRequest(conn, &req))
        {
            while (SSFHTTPCIsBusy(conn))
            {
                SSFPortTick_t to = SSF_MAX_NEXT_TIMEOUT;

                (void)SSFSMTask(&to);
                if (SSFHTTPCTask(&to)) to = 0;
                /* Wait up to to ticks */
            }
            /* postStatus 201 with postLocation, or 401 when the token has expired */
        }
        SSFHTTPCClose(conn);
        (void)SSFSMTask(NULL);
    }
    SSFHTTPCDeInit();
}
```

<a id="ex-download"></a>

**Example (a download to storage, resumed with `Range` after a failure):** each attempt asks
for the bytes not yet stored. A 206 must start where the storage ends (`Content-Range`); a
server that ignores `Range` answers 200 with the whole file, which then starts over. So does one
whose file changed: `If-Range` sends back the `ETag` of the stored part. Without a strong `ETag`
nothing ties the parts together (RFC 9110 15.3.7.3), so the download starts over.

```c
static SSFNetSock_t dlSock;
static uint8_t dlStore[4096];               /* Stands in for flash */
static size_t dlLen;                        /* Bytes stored so far */
static char dlETag[68];                     /* Strong ETag of what is stored, else "" */
static SSFHTTPCResult_t dlResult;
static uint16_t dlStatus;

static bool OnDlHead(void *ctx, SSFHTTPCConn_t *conn, const uint8_t *buf,
                     const SSFHTTPHdrResponse_t *resp)
{
    char expect[32];
    const uint8_t *value;
    size_t valueLen;
    uint16_t index = 0;
    int n;

    (void)ctx; (void)conn;
    if (resp->status == 200u)                                  /* The whole file */
    {
        dlLen = 0;
        dlETag[0] = 0;
        if (SSFHTTPHdrFindField(buf, resp, "ETag", &index, &value, &valueLen) &&
            (valueLen > 0u) && (valueLen < sizeof(dlETag)) && (value[0] == '"'))
        {
            memcpy(dlETag, value, valueLen);                   /* Not W/"...", which is weak */
            dlETag[valueLen] = 0;
        }
        return true;
    }
    if (resp->status != 206u) return false;                    /* E.g. 404, or 416 */
    n = snprintf(expect, sizeof(expect), "bytes %lu-", (unsigned long)dlLen);
    return SSFHTTPHdrFindField(buf, resp, "Content-Range", &index, &value, &valueLen) &&
           (valueLen > (size_t)n) && (memcmp(value, expect, (size_t)n) == 0);
}

static bool OnDlBody(void *ctx, SSFHTTPCConn_t *conn, const uint8_t *data, size_t dataLen,
                     size_t *takenOut)
{
    (void)ctx; (void)conn;
    if (dataLen > (sizeof(dlStore) - dlLen)) return false;    /* Larger than the storage */
    memcpy(&dlStore[dlLen], data, dataLen);   /* Or write a page; take less if storage is busy */
    dlLen += dataLen;
    *takenOut = dataLen;
    return true;
}

static void OnDlDone(void *ctx, SSFHTTPCConn_t *conn, SSFHTTPCResult_t result, uint16_t status)
{
    (void)ctx; (void)conn;
    dlResult = result;
    dlStatus = status;
}

bool ExampleDownload(void)
{
    static char range[32];
    SSFHTTPHdrField_t fields[2] = { { "Range", range }, { "If-Range", dlETag } };
    SSFHTTPCConnOpts_t opts = { 0 };
    SSFHTTPCReq_t req = { 0 };
    SSFHTTPCConn_t *conn;
    uint32_t attempt;

    SSFSMInit(SSF_SM_MAX_ACTIVE_EVENTS, SSF_SM_MAX_ACTIVE_TIMERS);
    SSFNetSockInit(&dlSock, SSF_NETSOCK_TYPE_TCP);
    SSFHTTPCInit();
    opts.host = "files.example.com";
    opts.tcp = &dlSock.transport;
    opts.txBufSize = 256u;
    opts.rxBufSize = 1024u;
    opts.connectTimeout = 10u * SSF_TICKS_PER_SEC;
    opts.responseTimeout = 10u * SSF_TICKS_PER_SEC;
    opts.idleTimeout = 10u * SSF_TICKS_PER_SEC;
    opts.keepAliveIdle = 30u * SSF_TICKS_PER_SEC;
    dlLen = 0;
    dlETag[0] = 0;
    dlResult = SSF_HTTPC_RESULT_MAX;
    if (SSFHTTPCOpen(&opts, &conn))
    {
        for (attempt = 0; (attempt < 3u) && (dlResult != SSF_HTTPC_RESULT_OK); attempt++)
        {
            memset(&req, 0, sizeof(req));
            req.method = "GET";
            req.target = "/fw/app.bin";
            if ((dlLen > 0u) && (dlETag[0] != 0)) /* Resume: only the bytes not yet stored */
            {
                (void)snprintf(range, sizeof(range), "bytes=%lu-", (unsigned long)dlLen);
                req.fieldsOpt = fields;
                req.fieldCount = 2u;
            }
            req.headFnOpt = OnDlHead;
            req.bodyInFnOpt = OnDlBody;
            req.isRetryAllowed = true;
            req.doneFn = OnDlDone;
            if (SSFHTTPCRequest(conn, &req) == false) break;
            while (SSFHTTPCIsBusy(conn))
            {
                SSFPortTick_t to = SSF_MAX_NEXT_TIMEOUT;

                (void)SSFSMTask(&to);
                if (SSFHTTPCTask(&to)) to = 0;
                /* Wait up to to ticks */
            }
            /* A failed attempt (e.g. SSF_HTTPC_RESULT_PEER_CLOSED) leaves dlLen bytes stored */
        }
        SSFHTTPCClose(conn);
        (void)SSFSMTask(NULL);
    }
    SSFHTTPCDeInit();
    return (dlResult == SSF_HTTPC_RESULT_OK) && ((dlStatus == 200u) || (dlStatus == 206u));
}
```

<a id="ssfhttpccancel"></a>

### [↑](#functions) [`bool SSFHTTPCCancel()`](#functions)

```c
bool SSFHTTPCCancel(SSFHTTPCConn_t *conn);
```

Ends the request in progress: `doneFn` gets `SSF_HTTPC_RESULT_CANCELLED` before this returns,
and the transport is closed at once ([Cancel and Close](#design-closing)). The connection stays
open.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `conn` | in-out | `SSFHTTPCConn_t *` | Open connection |

**Returns:** `true` if a request was ended; `false` if none was in progress.

**Example:**

```c
static bool isEnough;

static bool OnChunk(void *ctx, SSFHTTPCConn_t *conn, const uint8_t *data, size_t dataLen,
                    size_t *takenOut)
{
    (void)ctx; (void)data;
    *takenOut = dataLen;                 /* E.g. written to storage */
    if (isEnough) (void)SSFHTTPCCancel(conn);   /* Stop the download from the callback */
    return true;
}

static void OnCancelled(void *ctx, SSFHTTPCConn_t *conn, SSFHTTPCResult_t result,
                        uint16_t status)
{
    (void)ctx; (void)conn; (void)status;
    /* result == SSF_HTTPC_RESULT_CANCELLED once isEnough was set */
    (void)result;
}

void ExampleCancel(SSFHTTPCConn_t *conn)
{
    SSFHTTPCReq_t req = { 0 };

    req.method = "GET";
    req.target = "/firmware.bin";
    req.bodyInFnOpt = OnChunk;
    req.doneFn = OnCancelled;
    (void)SSFHTTPCRequest(conn, &req);
    /* ...pump; later, from anywhere (a button, a timer), instead of setting isEnough: */
    (void)SSFHTTPCCancel(conn);          /* false if the download already ended */
}
```

<a id="ssfhttpcbasicauth"></a>

### [↑](#functions) [`bool SSFHTTPCBasicAuth()`](#functions)

```c
bool SSFHTTPCBasicAuth(SSFCStrIn_t userStr, SSFCStrIn_t passStr, SSFCStrOut_t authStrOut,
                       size_t authStrSize);
```

Writes `"Basic "` + base64(`user:pass`) (RFC 7617), the value for an `Authorization` field the
app adds via `fieldsOpt`. Bytes are sent as given (use UTF-8).

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `userStr` | in | `SSFCStrIn_t` | User-id; no `:` or control characters. Non-`NULL`. |
| `passStr` | in | `SSFCStrIn_t` | Password; no control characters. Non-`NULL`. |
| `authStrOut` | out | `SSFCStrOut_t` | Value, NUL-terminated; empty on failure. Non-`NULL`. |
| `authStrSize` | in | `size_t` | At least 7 + 4 × ceil((user + 1 + pass) / 3) |

**Returns:** `true` on success; `false` if a string has a forbidden character or the value does
not fit.

<a id="ssfhttpcbodytobuf"></a>

### [↑](#functions) [`bool SSFHTTPCBodyToBuf()`](#functions)

<!-- doccheck: skip the typedef from ssfhttpc.h, shown for reference -->
```c
typedef struct
{
    uint8_t *buf;
    size_t bufSize;
    size_t len;          /* Body bytes in buf */
    bool isOverflow;     /* The body did not fit; the request was aborted */
} SSFHTTPCBodyBuf_t;
```

```c
bool SSFHTTPCBodyToBuf(void *ctx, SSFHTTPCConn_t *conn, const uint8_t *data, size_t dataLen,
                       size_t *takenOut);
```

A ready-made `bodyInFnOpt`: appends the body to the `SSFHTTPCBodyBuf_t` passed as the
request's `ctxOpt` (to add context, make it the first member of your own struct). On overflow
it keeps what fit, sets `isOverflow` and aborts the request; also set `maxBodyLen` to `bufSize`
so an oversized `Content-Length` fails at once. The body is not NUL-terminated.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `ctx` | in-out | `void *` | `SSFHTTPCBodyBuf_t *` with `buf`, `bufSize` set, `len` 0, `isOverflow` false. Non-`NULL`. |
| `conn` | in | `SSFHTTPCConn_t *` | The connection. Non-`NULL`. |
| `data` | in | `const uint8_t *` | Body span. Non-`NULL`. |
| `dataLen` | in | `size_t` | Span length |
| `takenOut` | out | `size_t *` | Bytes taken. Non-`NULL`. |

**Returns:** `true` if the span fit; `false` on overflow.

<a id="ex-rest"></a>

**Example (REST GET with Basic auth, the body collected):**

```c
static SSFNetSock_t restSock;
static uint8_t restBody[512];
static SSFHTTPCBodyBuf_t restBuf;
static uint16_t restStatus;
static SSFHTTPCResult_t restResult = SSF_HTTPC_RESULT_MAX;

static void OnRestDone(void *ctx, SSFHTTPCConn_t *conn, SSFHTTPCResult_t result,
                       uint16_t status)
{
    (void)ctx; (void)conn;
    restResult = result;
    restStatus = status;
}

void ExampleRest(const SSFTLSRecTrustStore_t *trust)
{
    SSFHTTPCTLSOpts_t tls = { 0 };
    static char auth[64];
    SSFHTTPHdrField_t fields[2];
    SSFHTTPCConnOpts_t opts = { 0 };
    SSFHTTPCReq_t req = { 0 };
    SSFHTTPCConn_t *conn;

    SSFSMInit(SSF_SM_MAX_ACTIVE_EVENTS, SSF_SM_MAX_ACTIVE_TIMERS);
    SSFNetSockInit(&restSock, SSF_NETSOCK_TYPE_TCP);
    SSFHTTPCInit();
    opts.host = "api.example.com";
    opts.tcp = &restSock.transport;
    tls.trust = trust;
    opts.tlsOpt = &tls;                /* https: Basic only encodes the password */
    opts.txBufSize = 512u;
    opts.rxBufSize = 1024u;
    opts.connectTimeout = 10u * SSF_TICKS_PER_SEC;
    opts.responseTimeout = 10u * SSF_TICKS_PER_SEC;
    opts.idleTimeout = 5u * SSF_TICKS_PER_SEC;
    opts.keepAliveIdle = 30u * SSF_TICKS_PER_SEC;
    if (SSFHTTPCOpen(&opts, &conn) && SSFHTTPCBasicAuth("Aladdin", "open sesame", auth,
                                                        sizeof(auth)))
    {
        fields[0].name = "Authorization";
        fields[0].value = auth;            /* "Basic QWxhZGRpbjpvcGVuIHNlc2FtZQ==" */
        fields[1].name = "Accept";
        fields[1].value = "application/json";
        restBuf.buf = restBody;
        restBuf.bufSize = sizeof(restBody);
        req.method = "GET";
        req.target = "/v1/status";
        req.fieldsOpt = fields;
        req.fieldCount = 2u;
        req.bodyInFnOpt = SSFHTTPCBodyToBuf;
        req.ctxOpt = &restBuf;
        req.maxBodyLen = sizeof(restBody);
        req.doneFn = OnRestDone;
        if (SSFHTTPCRequest(conn, &req))
        {
            while (SSFHTTPCIsBusy(conn))
            {
                SSFPortTick_t to = SSF_MAX_NEXT_TIMEOUT;

                (void)SSFSMTask(&to);
                if (SSFHTTPCTask(&to)) to = 0;
                /* Wait up to to ticks */
            }
            /* restResult OK: restStatus, and restBuf.len bytes of JSON in restBody */
        }
        SSFHTTPCClose(conn);
        (void)SSFSMTask(NULL);
    }
    SSFHTTPCDeInit();
}
```

<a id="ssfhttpcgetstate"></a>

### [↑](#functions) [`SSFHTTPCState_t SSFHTTPCGetState()`](#functions)

```c
SSFHTTPCState_t SSFHTTPCGetState(const SSFHTTPCConn_t *conn);
```

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `conn` | in | `const SSFHTTPCConn_t *` | Open connection |

**Returns:** the connection's state ([Lifecycle](#lifecycle)): `SSF_HTTPC_STATE_IDLE` (no
transport), `CONNECTING`, `SENDING`, `RECV_HEAD`, `RECV_BODY`, `READY` (kept, no request) or
`CLOSING` (a `keepAliveIdle` close).

<a id="ssfhttpcisbusy"></a>

### [↑](#functions) [`bool SSFHTTPCIsBusy()`](#functions)

```c
bool SSFHTTPCIsBusy(const SSFHTTPCConn_t *conn);
```

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `conn` | in | `const SSFHTTPCConn_t *` | Open connection |

**Returns:** `true` from an accepted `SSFHTTPCRequest()` until its `doneFn` is called.

<a id="ssfhttpctask"></a>

### [↑](#functions) [`bool SSFHTTPCTask()`](#functions)

```c
bool SSFHTTPCTask(SSFPortTick_t *nextTimeoutInOutOpt);
```

Does every connection's transport I/O and posts what it finds to the slot's machine; callbacks
then run in `SSFSMTask()`. Loop: `SSFSMTask()`, then `SSFHTTPCTask()`, then wait up to
`*nextTimeoutInOutOpt`. Not from a callback.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `nextTimeoutInOutOpt` | in-out | `SSFPortTick_t *` | May be `NULL`. Only ever lowered, to `SSF_HTTPC_CONFIG_OPEN_POLL_TICKS` while polling. |

**Returns:** `true` if there is more work now (bytes moved or an outcome was posted): loop again
without waiting.

**Example:**

```c
static SSFNetSock_t sock;
static bool isConnected;
static uint16_t headStatus;
static uint8_t bodyBuf[256];
static size_t bodyLen;

static void OnEvent(void *ctx, SSFHTTPCConn_t *conn, SSFHTTPCEvent_t event,
                    SSFHTTPCReason_t reason)
{
    (void)ctx; (void)conn; (void)reason;
    if (event == SSF_HTTPC_EVENT_CONNECTED) isConnected = true;
}

static bool OnHead(void *ctx, SSFHTTPCConn_t *conn, const uint8_t *buf,
                   const SSFHTTPHdrResponse_t *resp)
{
    (void)ctx; (void)conn; (void)buf;
    headStatus = resp->status;
    return true;
}

static bool OnBody(void *ctx, SSFHTTPCConn_t *conn, const uint8_t *data, size_t dataLen,
                   size_t *takenOut)
{
    size_t room = sizeof(bodyBuf) - bodyLen;

    (void)ctx; (void)conn;
    if (dataLen > room) dataLen = room;   /* Take what fits; the rest is offered again */
    memcpy(&bodyBuf[bodyLen], data, dataLen);
    bodyLen += dataLen;
    *takenOut = dataLen;
    return (room > 0u);                   /* A full buffer aborts (or use maxBodyLen) */
}

static SSFHTTPCResult_t doneResult = SSF_HTTPC_RESULT_MAX;

static void OnDone(void *ctx, SSFHTTPCConn_t *conn, SSFHTTPCResult_t result, uint16_t status)
{
    (void)ctx; (void)conn; (void)status;
    doneResult = result;
}

void ExampleConnect(void)
{
    SSFHTTPCConnOpts_t opts = { 0 };
    SSFHTTPCReq_t req = { 0 };
    SSFHTTPCConn_t *conn;
    SSFPortTick_t end;
    uint32_t n;

    SSFSMInit(SSF_SM_MAX_ACTIVE_EVENTS, SSF_SM_MAX_ACTIVE_TIMERS);
    SSFNetSockInit(&sock, SSF_NETSOCK_TYPE_TCP);
    SSFHTTPCInit();
    opts.host = "api.example.com";
    opts.tcp = &sock.transport;
    opts.txBufSize = 512u;
    opts.rxBufSize = 1024u;
    opts.connectTimeout = 10u * SSF_TICKS_PER_SEC;
    opts.responseTimeout = 10u * SSF_TICKS_PER_SEC;
    opts.idleTimeout = 5u * SSF_TICKS_PER_SEC;
    opts.keepAliveIdle = 30u * SSF_TICKS_PER_SEC;
    opts.eventFnOpt = OnEvent;
    if (SSFHTTPCOpen(&opts, &conn))
    {
        /* Two requests over one kept connection */
        for (n = 0; n < 2u; n++)
        {
            req.method = "GET";
            req.target = "/status";
            req.headFnOpt = OnHead;
            req.bodyInFnOpt = OnBody;
            req.maxBodyLen = sizeof(bodyBuf);
            req.totalTimeoutOpt = 10u * SSF_TICKS_PER_SEC;
            req.isRetryAllowed = true;    /* Sent again if the kept connection went stale */
            req.doneFn = OnDone;
            bodyLen = 0;
            if (SSFHTTPCRequest(conn, &req) == false) break;

            end = SSFPortGetTick64() + (11u * SSF_TICKS_PER_SEC);
            while (SSFHTTPCIsBusy(conn) && (SSFPortGetTick64() < end))
            {
                SSFPortTick_t to = SSF_MAX_NEXT_TIMEOUT;

                (void)SSFSMTask(&to);
                if (SSFHTTPCTask(&to)) to = 0;
                /* Wait up to to ticks, e.g. in select() on the sockets */
            }
            /* Kept: the connection is READY for the next request */
        }
        SSFHTTPCClose(conn);
        (void)SSFSMTask(NULL);
    }
    SSFHTTPCDeInit();
}
```

**Example (two HTTP connections and [ssfmqttc](ssfmqttc.md) in one loop):** every client is
pumped, then ssfsm runs every state machine, and the loop sleeps until the earliest timeout.

```c
static SSFNetSock_t mqttSock;
static SSFNetSock_t apiSock;
static SSFNetSock_t fwSock;
static bool isMqttStopped;

static bool OnMqttRx(void *ctx, const SSFMQTTCRxPublish_t *rx)
{
    (void)ctx; (void)rx;
    return true;
}

static void OnMqttEvent(void *ctx, SSFMQTTCEvent_t event, SSFMQTTCReason_t reason)
{
    (void)ctx; (void)reason;
    if (event == SSF_MQTTC_EVENT_STOPPED) isMqttStopped = true;
}

static void OnLoopDone(void *ctx, SSFHTTPCConn_t *conn, SSFHTTPCResult_t result,
                       uint16_t status)
{
    (void)ctx; (void)conn; (void)result; (void)status;
}

static void RunLoop(SSFHTTPCConn_t *api, SSFHTTPCConn_t *fw)
{
    bool isStopAsked = false;

    while (SSFHTTPCIsBusy(api) || SSFHTTPCIsBusy(fw) || (isMqttStopped == false))
    {
        SSFPortTick_t to = SSF_MAX_NEXT_TIMEOUT;
        bool isMore;

        (void)SSFSMTask(&to);               /* Runs every client's callbacks */
        isMore = SSFHTTPCTask(&to);         /* Both HTTP connections */
        isMore |= SSFMQTTCTask(&to);
        if (isMore) to = 0;
        /* Wait up to to ticks, e.g. in select() on all three sockets */
        if ((SSFHTTPCIsBusy(api) == false) && (SSFHTTPCIsBusy(fw) == false) &&
            (SSFMQTTCGetState() == SSF_MQTTC_STATE_CONNECTED) && (isStopAsked == false))
        {
            SSFMQTTCStop();                 /* Both requests done: stop for this example */
            isStopAsked = true;
        }
    }
}

void ExampleLoop(void)
{
    static const SSFMQTTCOpts_t mopts =
    {
        .host = "broker.example.net", .port = 1883, .clientId = "device-0001",
        .keepAliveSec = 120,
        .connectTimeout = SSF_TICKS_PER_SEC * 10, .subscribeTimeout = SSF_TICKS_PER_SEC * 10,
        .txPublishTimeout = SSF_TICKS_PER_SEC * 10,
        .reconnectMinWait = SSF_TICKS_PER_SEC * 2, .reconnectMaxWait = SSF_TICKS_PER_SEC * 60,
    };
    SSFHTTPCConnOpts_t opts = { 0 };
    SSFHTTPCReq_t req = { 0 };
    SSFHTTPCConn_t *api;
    SSFHTTPCConn_t *fw;

    SSFSMInit(SSF_SM_MAX_ACTIVE_EVENTS, SSF_SM_MAX_ACTIVE_TIMERS);   /* Sized for both */
    SSFNetSockInit(&mqttSock, SSF_NETSOCK_TYPE_TCP);
    SSFNetSockInit(&apiSock, SSF_NETSOCK_TYPE_TCP);
    SSFNetSockInit(&fwSock, SSF_NETSOCK_TYPE_TCP);
    SSFMQTTCInit(&mqttSock.transport, 4u, 256u, 512u, OnMqttRx, NULL, OnMqttEvent, NULL);
    SSFHTTPCInit();
    SSFMQTTCStart(&mopts);

    opts.txBufSize = 256u;
    opts.rxBufSize = 1024u;
    opts.connectTimeout = 10u * SSF_TICKS_PER_SEC;
    opts.responseTimeout = 10u * SSF_TICKS_PER_SEC;
    opts.idleTimeout = 5u * SSF_TICKS_PER_SEC;
    opts.keepAliveIdle = 30u * SSF_TICKS_PER_SEC;
    opts.host = "api.example.com";
    opts.tcp = &apiSock.transport;
    if (SSFHTTPCOpen(&opts, &api) == false) return;
    opts.host = "files.example.com";
    opts.tcp = &fwSock.transport;
    if (SSFHTTPCOpen(&opts, &fw) == false) return;

    req.method = "GET";
    req.doneFn = OnLoopDone;
    req.target = "/v1/config";
    (void)SSFHTTPCRequest(api, &req);       /* Both run at once, beside MQTT */
    req.target = "/fw/manifest.json";
    (void)SSFHTTPCRequest(fw, &req);
    RunLoop(api, fw);

    SSFHTTPCClose(api);
    SSFHTTPCClose(fw);
    (void)SSFSMTask(NULL);
    SSFHTTPCDeInit();
    SSFMQTTCDeInit();
}
```

**Example:**

<!-- doccheck: body -->
```c
static SSFNetSock_t sockPlain;
static SSFNetSock_t sockTls;
static SSFTLSRecTrustStore_t trust;  /* Filled from a CA bundle, e.g. by SSFTLSRecTrustFromPEM() */
SSFHTTPCTLSOpts_t tls = { 0 };
SSFHTTPCConnOpts_t opts = { 0 };
SSFHTTPCConn_t *api;
SSFHTTPCConn_t *files;

SSFSMInit(SSF_SM_MAX_ACTIVE_EVENTS, SSF_SM_MAX_ACTIVE_TIMERS);
SSFNetSockInit(&sockPlain, SSF_NETSOCK_TYPE_TCP);
SSFNetSockInit(&sockTls, SSF_NETSOCK_TYPE_TCP);
SSFHTTPCInit();

opts.host = "api.example.com";        /* http://api.example.com/ */
opts.tcp = &sockPlain.transport;
opts.txBufSize = 1024u;
opts.rxBufSize = 2048u;
opts.connectTimeout = 10u * SSF_TICKS_PER_SEC;
opts.responseTimeout = 10u * SSF_TICKS_PER_SEC;
opts.idleTimeout = 5u * SSF_TICKS_PER_SEC;
opts.keepAliveIdle = 30u * SSF_TICKS_PER_SEC;
if (SSFHTTPCOpen(&opts, &api))
{
    /* Port 80; IDLE until a request */
}

tls.trust = &trust;
opts.host = "files.example.com";      /* https://files.example.com:8443/ */
opts.portOpt = 8443u;
opts.tcp = &sockTls.transport;
opts.tlsOpt = &tls;
if (SSFHTTPCOpen(&opts, &files))
{
    SSFHTTPCClose(files);
}
(void)SSFSMTask(NULL);                /* Lets ssfsm handle the close (thread support 1) */
SSFHTTPCDeInit();                     /* Frees api too */
```

**Example (https with a client certificate, mutual TLS):** the CA bundle, the device's
certificate and its key come from provisioning; all must outlive the connection.

```c
extern const char caPem[];                  /* The server's CA certificates */
extern const char keyPem[];                 /* The device's private key */
extern const uint8_t deviceCertDer[];       /* The device's certificate (DER) */
extern const uint32_t deviceCertDerLen;

static SSFNetSock_t mtlsSock;
static uint8_t caPool[2048];
static const uint8_t *caDers[4];
static uint32_t caLens[4];
static SSFTLSRecTrustStore_t mtlsTrust;
static uint8_t keyDer[160];
static SSFPKey_t deviceKey;
static const uint8_t *deviceChain[1];
static uint32_t deviceChainLens[1];
static SSFHTTPCTLSOpts_t mtls;

bool ExampleOpenMTLS(SSFHTTPCConn_t **connOut)
{
    SSFHTTPCConnOpts_t opts = { 0 };
    size_t used;
    uint8_t count;

    if ((SSFTLSRecTrustFromPEM(caPem, strlen(caPem), caPool, sizeof(caPool), caDers, caLens, 4u,
                             &mtlsTrust, &used, &count) != SSF_TLSREC_TRUST_OK) ||
        (SSFPKeyDecodePEM(keyPem, strlen(keyPem), keyDer, sizeof(keyDer), &deviceKey) == false))
    {
        return false;
    }
    deviceChain[0] = deviceCertDer;
    deviceChainLens[0] = deviceCertDerLen;
    mtls.trust = &mtlsTrust;
    mtls.clientChainDerOpt = deviceChain;
    mtls.clientChainLensOpt = deviceChainLens;
    mtls.clientChainCount = 1u;
    mtls.clientKeyOpt = &deviceKey;

    SSFNetSockInit(&mtlsSock, SSF_NETSOCK_TYPE_TCP);
    opts.host = "devices.example.com";      /* Checked against the server's certificate */
    opts.tcp = &mtlsSock.transport;
    opts.tlsOpt = &mtls;                    /* Port 443 */
    opts.txBufSize = 512u;
    opts.rxBufSize = 1024u;
    opts.connectTimeout = 20u * SSF_TICKS_PER_SEC;   /* The handshake's signatures take time */
    opts.responseTimeout = 10u * SSF_TICKS_PER_SEC;
    opts.idleTimeout = 5u * SSF_TICKS_PER_SEC;
    opts.keepAliveIdle = 60u * SSF_TICKS_PER_SEC;    /* Keep it: a handshake is expensive */
    return SSFHTTPCOpen(&opts, connOut);    /* false: e.g. the key does not match the chain */
}
```

<a id="known-trade-offs"></a>

## [↑](#ssfhttpc--http11-client) Known Trade-offs

- **Stale pointers are not detected.** After `Close()` and a reopen, an old pointer refers to the
  new connection; the checks only catch pointers outside the table, off a slot boundary, or to a
  free or closing slot.
- **`DeInit()` does not wait:** a graceful close still running is cut short, so a TLS server may
  not get close_notify.
- **Opening is polled**, at most every `SSF_HTTPC_CONFIG_OPEN_POLL_TICKS`, and each TLS crypto
  step returns to the app: a handshake takes a few poll intervals longer than its round trips.
  Set `connectTimeout` for a slow handshake (an RSA chain on a small MCU).
- **HTTP/1.1 only, one request at a time:** no pipelining, HTTP/2, HTTP/1.0 keep-alive or
  `Expect: 100-continue` (a refused upload is sent until the early response arrives).
- **The app handles HTTP above framing:** redirects, cookies, auth challenges, content codings,
  caching and proxies; `headFn` sees every field.
- **IPv4 only**, as SSF is.
- **The head is parsed twice** (once more for `headFn`) to save about 400 B of RAM per slot.
