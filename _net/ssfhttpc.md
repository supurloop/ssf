# ssfhttpc — HTTP/1.1 Client

[SSF](../README.md) | [Network](README.md)

**Status: in development.** This page describes what is implemented so far (tasks HTTPC-M01 to
M11 of `httpc_plan.txt`): connection slots, their memory and state machines, accepting a request
(its head is built), connecting for it over TCP or TLS, sending it (an in-memory or a streamed
body), receiving the whole response, head and body (an early one too), keeping the connection
for the next request, retrying a request whose kept connection turned out stale, cancelling a
request, closing connections gracefully, and two helpers (Basic auth, collecting a body into a
buffer). The rest of the client arrives in later tasks; the page grows with it.

A non-blocking HTTP/1.1 client for up to `SSF_HTTPC_CONFIG_MAX_CONNS` simultaneous connections,
each to its own origin, over plaintext TCP or TLS 1.3 (with or without a client certificate).
The application supplies a TCP transport per connection ([`ssfnet.h`](ssfnet.h), for example
[`ssfnetsock`](README.md#ssfnetsock-tcp-transport)); ssfhttpc adds TLS itself
([`ssftlsc`](README.md#ssftlsc-tls-13-client)) for an https connection.

<!-- doccheck: include ssfhttpc.h ssfsm.h ssfnetsock.h -->

[Dependencies](#dependencies) | [Design](#design) | [Configuration](#configuration) | [API Summary](#api-summary) | [Function Reference](#function-reference) | [Known Trade-offs](#known-trade-offs)

<a id="dependencies"></a>

## [↑](#ssfhttpc--http11-client) Dependencies

- [`ssfport.h`](../ssfport.h), [`ssf.h`](../ssf.h), [`ssfassert.h`](../ssfassert.h)
- [`_fsm/ssfsm.h`](../_fsm/README.md) — one state machine per connection slot. `SSFSMInit()`
  must be called before `SSFHTTPCInit()`. `SSF_SM_HTTPC` and `SSF_SM_HTTPC_LAST` must be in
  `SSFSMList_t` and the `SSF_SM_EVENT_HTTPC_*` ids in `SSFSMEventList_t`, both in
  [`_opt/ssfsm_opt.h`](../_opt/ssfsm_opt.h)
- [`ssfhttphdr.h`](ssfhttphdr.md) — request heads (and, later, response heads and body framing)
- [`ssftlsc.h`](README.md#ssftlsc-tls-13-client) — the TLS session of an https connection,
  layered over the app's TCP transport
- [`_codec/ssfstr.h`](../_codec/ssfstr.md) — bounded string lengths and comparison
- [`_codec/ssfmatch.h`](../_codec/ssfmatch.md) — case-insensitive field names
- [`_codec/ssfdec.h`](../_codec/ssfdec.md) — Content-Length values
- [`_opt/ssfhttpc_opt.h`](../_opt/ssfhttpc_opt.h) (aggregated through `ssfoptions.h`, before
  `ssfsm_opt.h`)

<a id="design"></a>

## [↑](#ssfhttpc--http11-client) Design

- **Connections are slots.** A static table holds `SSF_HTTPC_CONFIG_MAX_CONNS` connections.
  [`SSFHTTPCOpen()`](#ssfhttpcopen) binds a free slot to one origin (host, port, plaintext or
  TLS) and returns a pointer to it; nothing touches the network until a request needs it.
  [`SSFHTTPCClose()`](#ssfhttpcclose) gives the slot back. A connection pointer is valid from
  `Open()` until `Close()` (or `DeInit()`): after that it is dead, and if its slot is opened
  again the old pointer refers to the new connection, which no check can detect.
- **One state machine per slot.** Slot *i* runs on ssfsm as `SSF_SM_HTTPC + i`, from a block of
  ids reserved in `ssfsm_opt.h`. [`SSFHTTPCInit()`](#ssfhttpcinit) registers every slot's
  machine once (ssfsm does not allow registering from inside a handler, and `Close()` may be
  called from a callback); every slot's machine shares one set of handlers, which find their
  slot with `SSFSMGetActive()`. Whether a slot is in use is plain data that `Open()` and
  `Close()` set at once; the machines model only the connection's life.
- **Close is asynchronous.** `Close()` makes the pointer dead at once and posts a CLOSE event to
  the slot's machine. A slot with no open transport is free again when that event has been
  handled (with `SSF_CONFIG_ENABLE_THREAD_SUPPORT` 0 inside `Close()`, with 1 at the next
  `SSFSMTask()`); one with an open transport is closed gracefully first (below), and is free
  once that ends. Until then `Open()` does not take that slot. Each slot counts the events
  `Close()`, `Cancel()`, `Request()` and `SSFHTTPCTask()` have posted to its machine and ssfsm
  has not handled yet; `SSFHTTPCDeInit()` requires every count to be 0 (ssfsm cannot drop a queued
  event): run `SSFSMTask()` after the last of those calls.
- **Requests.** [`SSFHTTPCRequest()`](#ssfhttpcrequest) accepts one request at a time per
  connection (D05; a second is refused while the first is in progress). It builds the whole
  request head in the tx buffer and copies an in-memory body right behind it, so the method,
  target, fields and body may be reused by the app as soon as it returns; only the callbacks
  and their context must outlive the request. A request ends with exactly one `doneFn` call.
  `Close()` and `DeInit()` end a request in progress with `SSF_HTTPC_RESULT_CANCELLED` before
  they return; inside that `doneFn` the connection is already closing.
- **The request head.** The request line and `Host` (the port only when it is not the scheme's
  default, RFC 9110 7.2), `User-Agent` when configured, the app's fields in order,
  `Accept-Encoding: identity` unless the app sent its own (a request without it accepts any
  coding, RFC 9110 12.5.3, and ssfhttpc decodes none), then the framing: `Content-Length` for an
  in-memory body (also `0` for POST, PUT and PATCH without one, RFC 9110 8.6), `Content-Length`
  for a streamed body of known length, `Transfer-Encoding: chunked` for one of unknown length,
  `Connection: close` when `keepAliveIdle` is 0, and the empty line. The app may not send the
  fields ssfhttpc owns or that change framing or the connection: `Host`, `Content-Length`,
  `Transfer-Encoding`, `Connection`, `TE`, `Upgrade`, `Keep-Alive`, `Proxy-Connection`,
  `Expect` (in any case). Method, target, names and values are checked by ssfhttphdr, so no app
  string can inject a line.
- **Retries.** `isRetryAllowed` is kept only for idempotent methods (GET, HEAD, PUT, DELETE,
  OPTIONS, TRACE; RFC 9110 9.2.2, methods are case-sensitive) and without a streamed body
  (`bodyOutFnOpt`, which cannot be sent twice); it is cleared otherwise.
- **Connecting.** A request on an `IDLE` connection opens its transport (the TLS session's for
  https, else the app's TCP) and moves to `CONNECTING`. [`SSFHTTPCTask()`](#ssfhttpctask) then
  calls `pollOpen()` for every connecting slot, and while it is still opening lowers
  `*nextTimeoutOpt` to `SSF_HTTPC_CONFIG_OPEN_POLL_TICKS`, so the app's loop comes back soon
  enough. When the transport (and the TLS handshake) is up, the connection moves to `SENDING`
  and `eventFn` gets `SSF_HTTPC_EVENT_CONNECTED`. The request's `connectTimeout` deadline, an
  ssfsm timer, covers the TCP connect and the TLS handshake together.
- **Connect failures.** The transport is closed, `eventFn` gets
  `SSF_HTTPC_EVENT_CONNECT_FAILED` with the reason, then `doneFn` gets the result (the event
  always comes first), and the connection is `IDLE` again, ready for another request (one may be
  made from `doneFn`):

  | Result | Reason | When |
  |---|---|---|
  | `SSF_HTTPC_RESULT_CONNECT_FAILED` | `SSF_HTTPC_REASON_CONNECT_FAILED` | `open()` refused (for https also with no trust anchors), or the TCP connect failed |
  | `SSF_HTTPC_RESULT_TLS_FAILED` | `SSF_HTTPC_REASON_TLS_FAILED` | The handshake failed after the ClientHello was sent |
  | `SSF_HTTPC_RESULT_CONNECT_TIMEOUT` | `SSF_HTTPC_REASON_CONNECT_TIMEOUT` | `connectTimeout` passed first |

  TLS failures are told apart from TCP ones by `SSFTLSCGetHandshakeState()` before the failing
  poll: `SSF_TLSC_HS_SEND_CH` means the ClientHello never got out.
- **Sending.** Once connected, [`SSFHTTPCTask()`](#ssfhttpctask) sends the request head and any
  in-memory body from the tx buffer, one `send()` per connection per call, resuming where a
  partial send stopped; it returns true while bytes remain. A blocked `send()` (`WANT_WRITE`,
  `WANT_READ`, or nothing taken) lowers `*nextTimeoutOpt` to `SSF_HTTPC_CONFIG_OPEN_POLL_TICKS`.
  Sending never changes the tx buffer. When the last byte is accepted the connection moves to
  `RECV_HEAD`. While sending, the pump also reads: a server may answer (or close) before the
  request is all sent.
- **Streamed request bodies.** With `bodyOutFnOpt`, the body is pulled piece by piece after the
  head: `bodyOutFn(ctx, conn, buf, bufSize, &len, &isEnd)` fills `buf`, the tx buffer after the
  head, with up to `bufSize` bytes; `len` 0 without `isEnd` means not ready yet (it is asked
  again on a later `SSFHTTPCTask()`, which lowers `*nextTimeoutOpt` to the poll ticks, and the
  wait counts toward `idleTimeout`); returning false ends the request
  `SSF_HTTPC_RESULT_ABORTED`. With a known `bodyOutLen` (sent as `Content-Length`) the body ends
  when that many bytes were given, and a piece past it or an end before it is
  `SSF_HTTPC_RESULT_ABORTED` too (reason `SSF_HTTPC_REASON_CANCELLED`). With
  `SSF_HTTPC_LEN_UNKNOWN` each piece is sent as a chunk (RFC 9112 7.1) and `isEnd` sends the last
  chunk, on any connection, a new one included (ssfhttpc does not first check the server speaks
  HTTP/1.1; use a known length for an HTTP/1.0 server). `bufSize` leaves room for the chunk's
  framing. `Request()` refuses a streamed request whose head leaves less than 1 byte (known
  length) or 26 bytes (chunked) of the tx buffer. A streamed body is never retried. See the
  [upload example](#ex-upload).
- **Early responses.** A final response that arrives before the request was all sent (a 413 or
  401 during an upload) stops the request: nothing more is sent, and the response is received
  as any other, ending in `doneFn` with `SSF_HTTPC_RESULT_OK` and its status. The connection is
  then closed (`SSF_HTTPC_REASON_NOT_PERSISTENT`): the server did not get the whole request. An
  interim `100 Continue` during the upload is skipped like any 1xx.
- **Send failures.** The transport is closed, `eventFn` gets `SSF_HTTPC_EVENT_CLOSED`, then
  `doneFn` gets the result, and the connection is `IDLE` again:

  | Result | Reason | When |
  |---|---|---|
  | `SSF_HTTPC_RESULT_PEER_CLOSED` | `SSF_HTTPC_REASON_PEER_CLOSED` | `send()` returned `CLOSED` |
  | `SSF_HTTPC_RESULT_TRANSPORT_ERROR` | `SSF_HTTPC_REASON_TRANSPORT_ERROR` | `send()` returned `ERROR` |

- **Receiving the response head.** In `RECV_HEAD` the pump reads into the rx buffer, one `recv()`
  per connection per call, and parses with `SSFHTTPHdrParseResponse()` only when the new bytes
  hold an LF, since a head cannot end without one. Interim (1xx) heads are dropped and whatever
  follows them parsed at once, up to `SSF_HTTPC_CONFIG_MAX_INTERIM` per request (RFC 9110 15.2);
  they are not passed to `headFn`. The final head must be HTTP/1.x. `headFn` gets it (`buf` is
  the rx buffer, `resp` its parse; both valid only during the call); returning false ends the
  request with `SSF_HTTPC_RESULT_ABORTED` and the status. The head is parsed once more for
  `headFn` rather than kept per connection, which saves about 210 bytes of RAM per slot.
- **responseTimeout.** It starts when the last request byte is accepted (RFC 9110's sense of
  waiting for a response) and runs until a final head arrives. The request's
  `responseTimeoutOpt` overrides the connection's `responseTimeout` when non-zero.
- **Response failures.** As for send failures, the transport is closed, `eventFn` gets
  `SSF_HTTPC_EVENT_CLOSED`, then `doneFn` (status 0 unless noted), and the connection is `IDLE`:

  | Result | Reason | When |
  |---|---|---|
  | `SSF_HTTPC_RESULT_MALFORMED` | `SSF_HTTPC_REASON_PROTOCOL` | The head is invalid, not HTTP/1.x, a 101 (no upgrade was asked for), or more than `SSF_HTTPC_CONFIG_MAX_INTERIM` interims |
  | `SSF_HTTPC_RESULT_HEAD_TOO_LARGE` | `SSF_HTTPC_REASON_PROTOCOL` | No complete head within `rxBufSize` bytes (or 65535, the parser's limit) |
  | `SSF_HTTPC_RESULT_PEER_CLOSED` | `SSF_HTTPC_REASON_PEER_CLOSED` | `recv()` returned `CLOSED` before the head was complete |
  | `SSF_HTTPC_RESULT_TRANSPORT_ERROR` | `SSF_HTTPC_REASON_TRANSPORT_ERROR` | `recv()` returned `ERROR` |
  | `SSF_HTTPC_RESULT_RESPONSE_TIMEOUT` | `SSF_HTTPC_REASON_TIMEOUT` | `responseTimeout` passed first |
  | `SSF_HTTPC_RESULT_ABORTED` | `SSF_HTTPC_REASON_CANCELLED` | `headFn` returned false; `doneFn` gets the status |

- **Body framing.** Once `headFn` accepts the final head, the body's framing is chosen in the
  order of RFC 9112 6.3:

  | Rule | Response | Outcome |
  |---|---|---|
  | 1 | To a `HEAD` request (exactly; methods are case-sensitive), or a 204 or 304 | No body, whatever the fields say: the request completes |
  | U49 | HTTP/1.0 with any `Transfer-Encoding` (RFC 9112 6.1: faulty framing) | `SSF_HTTPC_RESULT_BAD_FRAMING` |
  | 3 | `Transfer-Encoding` with `chunked` final, and a `Content-Length` too | `SSF_HTTPC_RESULT_BAD_FRAMING` |
  | 3 | `Transfer-Encoding` with `chunked` final | Chunked body |
  | 4 | `Transfer-Encoding` without `chunked` final (e.g. `gzip`): ssfhttpc sends no `TE`, so it cannot be decoded | `SSF_HTTPC_RESULT_UNSUPPORTED_CODING` |
  | 3, 4 | An invalid `Transfer-Encoding` (`chunked` twice, no coding) | `SSF_HTTPC_RESULT_BAD_FRAMING` |
  | 5 | An invalid `Content-Length`, or differing values (`42, 42` is valid, RFC 9110 8.6) | `SSF_HTTPC_RESULT_BAD_FRAMING` |
  | 6 | A valid `Content-Length` of 0 | No body: the request completes |
  | 6 | A valid `Content-Length` | That many body bytes |
  | 7 | None of the above | A body until the server closes the connection |

  A framing failure closes the connection with `SSF_HTTPC_EVENT_CLOSED` and reason
  `SSF_HTTPC_REASON_PROTOCOL`, then `doneFn` gets the result and the head's status. A
  `Content-Length` above the request's `maxBodyLen` fails at once with
  `SSF_HTTPC_RESULT_BODY_TOO_LARGE` (reason `SSF_HTTPC_REASON_CANCELLED`), before any byte of it.
- **Receiving the body.** In `RECV_BODY` the pump reads into the rx buffer (the head is dropped
  first; bytes that came with it are the body's start) and the state machine offers the body to
  `bodyInFn`, so the callback runs where `Close()` only queues its event and is safe to call.
  Content-Length bodies are counted down, chunked bodies decoded with
  `SSFHTTPHdrChunkedDecode()` (extensions ignored, trailers discarded, RFC 9112 7.1), and a body
  without either ends when the server closes the connection; over TLS that close must come with
  close_notify, or the request ends `SSF_HTTPC_RESULT_TRUNCATED` (RFC 9112 9.8). Without a
  `bodyInFn` the body is read and discarded. Nothing is copied: `bodyInFn` gets a span of the rx
  buffer.
- **Back-pressure.** `bodyInFn` sets `*takenOut` to the bytes it took, 0 to all of them. The
  rest stays at the front of the rx buffer and is offered again, unchanged and contiguous, on a
  later `SSFHTTPCTask()`; meanwhile the transport is not read, so TCP flow control holds the
  server, and that time does not count as idle. A download can go to slow storage a page at a
  time. Returning false ends the request `SSF_HTTPC_RESULT_ABORTED`.
- **maxBodyLen** (non-zero) caps the body bytes delivered: a chunked or close-delimited body that
  would pass it ends with `SSF_HTTPC_RESULT_BODY_TOO_LARGE` before the span that passes it is
  offered.
- **idleTimeout** ends a request whose connection makes no progress for that long while it sends
  (`SENDING`) or receives the body (`RECV_BODY`): `SSF_HTTPC_RESULT_IDLE_TIMEOUT`, reason
  `SSF_HTTPC_REASON_TIMEOUT`. Bytes moving either way, or the app taking body bytes, restart it;
  bytes held by the app stop it.
- **totalTimeoutOpt** (non-zero) is one deadline for the whole request, from `SSFHTTPCRequest()`
  to `doneFn`, whatever it is doing, the app holding body bytes included; the phase timeouts run
  alongside it. When it passes, the request ends with `SSF_HTTPC_RESULT_TOTAL_TIMEOUT` and the
  head's status if one was accepted: before the connection is open, `eventFn` gets
  `SSF_HTTPC_EVENT_CONNECT_FAILED`, after it `SSF_HTTPC_EVENT_CLOSED`, both with
  `SSF_HTTPC_REASON_TIMEOUT`. It is an ssfsm timer owned by a parent state of the request's
  phases, so it does not restart as the request moves on and stops when the request ends.
- **Body failures.** As for the head, the transport is closed and `eventFn` gets
  `SSF_HTTPC_EVENT_CLOSED` before `doneFn`, which gets the head's status:

  | Result | Reason | When |
  |---|---|---|
  | `SSF_HTTPC_RESULT_PEER_CLOSED` | `SSF_HTTPC_REASON_PEER_CLOSED` | The server closed before a Content-Length or chunked body ended |
  | `SSF_HTTPC_RESULT_TRUNCATED` | `SSF_HTTPC_REASON_PEER_CLOSED` | A close-delimited body over TLS ended without close_notify |
  | `SSF_HTTPC_RESULT_TRANSPORT_ERROR` | `SSF_HTTPC_REASON_TRANSPORT_ERROR` | `recv()` returned `ERROR` |
  | `SSF_HTTPC_RESULT_MALFORMED` | `SSF_HTTPC_REASON_PROTOCOL` | The chunked coding is invalid |
  | `SSF_HTTPC_RESULT_BODY_TOO_LARGE` | `SSF_HTTPC_REASON_CANCELLED` | The body would pass `maxBodyLen` |
  | `SSF_HTTPC_RESULT_ABORTED` | `SSF_HTTPC_REASON_CANCELLED` | `bodyInFn` returned false |
  | `SSF_HTTPC_RESULT_IDLE_TIMEOUT` | `SSF_HTTPC_REASON_TIMEOUT` | No progress for `idleTimeout` (also while sending; status 0 then) |
  | `SSF_HTTPC_RESULT_TOTAL_TIMEOUT` | `SSF_HTTPC_REASON_TIMEOUT` | `totalTimeoutOpt` passed (in any phase) |

- **Completion.** A request that completes (its body, if any, all taken) gets `doneFn` with
  `SSF_HTTPC_RESULT_OK` and the status. The connection is kept when it may carry another request
  (below): it moves to `READY` before `doneFn`, with no event. Otherwise it is closed first:
  `eventFn` gets `SSF_HTTPC_EVENT_CLOSED` with `SSF_HTTPC_REASON_NOT_PERSISTENT`, or
  `SSF_HTTPC_REASON_PROTOCOL` if bytes followed the response (they belong to no request and are
  discarded; the request is still OK), and the next request connects again. Either way the next
  request may be made from `doneFn`.
- **Persistent connections** (RFC 9112 9.3). A connection is kept after a response when the
  response is HTTP/1.1 or later, neither message says `Connection: close` (the request says it
  when `keepAliveIdle` is 0), the body was not delimited by the server's close, and no bytes
  follow the response. An HTTP/1.0 response is never kept: ssfhttpc does not offer HTTP/1.0
  keep-alive. One request at a time per connection; no pipelining.
- **READY.** A kept connection waits in `READY`, still read by the pump. The next request goes
  straight to sending: no `open()`, no `SSF_HTTPC_EVENT_CONNECTED`, and its own
  `totalTimeoutOpt`. With no request active, the connection ends with `SSF_HTTPC_EVENT_CLOSED`
  (and no `doneFn`), back to `IDLE`, when:

  | Reason | When |
  |---|---|
  | `SSF_HTTPC_REASON_KEEPALIVE_IDLE` | It stayed unused for `keepAliveIdle`; it is closed gracefully (below) and the slot stays open |
  | `SSF_HTTPC_REASON_PEER_CLOSED` | The server closed it (TLS: with or without close_notify) |
  | `SSF_HTTPC_REASON_PROTOCOL` | Bytes arrived with no request |
  | `SSF_HTTPC_REASON_TRANSPORT_ERROR` | `recv()` returned `ERROR` |
  | `SSF_HTTPC_REASON_APP_CLOSE` | `SSFHTTPCClose()` or `SSFHTTPCDeInit()` |

  Set `keepAliveIdle` below the server's own idle timeout, so the client closes first.
- **Retry on a stale kept connection** (RFC 9112 9.3.1). A server may close a kept connection
  just as the next request goes out on it. When a request sent on a kept (`READY`) connection
  allows a retry and its transport closes or fails (`CLOSED` or `ERROR` from `send()` or
  `recv()`) before any byte of a response arrived, the request is sent once more, unchanged, on
  a new connection. `eventFn` sees what happened: `SSF_HTTPC_EVENT_CLOSED` (`PEER_CLOSED` or
  `TRANSPORT_ERROR`) for the stale connection, then `SSF_HTTPC_EVENT_CONNECTED` (or
  `CONNECT_FAILED`) for the new one; `doneFn` runs once, with the final result. The retry is on a
  new connection, so it is never retried again. `totalTimeoutOpt` spans both attempts; the other
  timeouts start afresh with each phase. Never retried: a request on a new connection, after a
  byte of the response (an interim head included), after a timeout (the server may still be
  working on it), or with `isRetryAllowed` false.
- **Closing a connected or connecting connection.** `Close()` (and `DeInit()`) end the request
  with `SSF_HTTPC_RESULT_CANCELLED` first; when the close is done the transport is closed and
  `eventFn` gets `SSF_HTTPC_EVENT_CLOSED` with `SSF_HTTPC_REASON_APP_CLOSE`. No other event or
  result is reported for a connection the app has closed. The `conn` passed with that last event
  must not be used.
- **Graceful closing.** `Close()` of an open connection (a request on it is ended first) and
  `keepAliveIdle` close it gracefully: the connection moves to `SSF_HTTPC_STATE_CLOSING`, the pump
  calls the transport's `shutdown()` (over TLS, any data still pending and then close_notify go
  out) until it is done or fails, but for no longer than `SSF_HTTPC_CONFIG_SHUTDOWN_TICKS`, and
  then `close()`. A request made while `keepAliveIdle` closes a connection ends that at once and
  connects again. Failures, timeouts, `Cancel()` and a connection still opening close at once:
  the stream is broken or abandoned. `DeInit()` cannot wait: it closes at once.
- **Cancel.** [`SSFHTTPCCancel()`](#ssfhttpccancel) ends the request in progress at once:
  `doneFn` gets `SSF_HTTPC_RESULT_CANCELLED` (with the status, if a head was accepted) before
  `Cancel()` returns; the connection, mid-request and so not reusable, is then closed at once
  with `SSF_HTTPC_EVENT_CLOSED` and `SSF_HTTPC_REASON_CANCELLED` (none if it was not open), and
  stays open for the next request. Events the pump had already found for the cancelled request
  are ignored. A request may be made at once, even from `doneFn`: it starts once the cancel is
  handled. `Cancel()` and `Close()` may be called from any callback; the client stops at once.
- **TLS.** For https, `Open()` sets up the connection's TLS session over `tcp`: the trust store,
  ALPN offering `http/1.1` (RFC 7301), the trace callback, and the client certificate chain and
  key for mutual TLS, which must match (else `Open()` returns false). The server's certificate
  is checked against `opts.host`. When the slot is released the session is closed and wiped
  (`SSFTLSCDeInit()`) before its memory is freed.
- **Memory.** `Open()` makes one heap allocation (`SSF_MALLOC`) per connection and the slot frees
  it when it is released: the `SSFTLSCSession_t` (https only), then the tx buffer
  (`txBufSize`), the rx buffer (`rxBufSize`) and a copy of the host name. Nothing else is
  allocated, so a connection, once open, never fails for memory. If the allocation fails,
  `Open()` returns false.
- **Validation.** `Open()` checks its options by contract (a programming error asserts) and
  returns false for run-time conditions: no free slot, no memory, a host longer than
  `SSF_HTTPC_CONFIG_MAX_HOST_SIZE` allows, a host the HTTP head builder refuses (it must be a DNS
  name or an IPv4 address; SSF is IPv4 only), or a tx buffer too small for the shortest request
  head. The last two are checked by writing a trial request head with `SSFHTTPHdrReqBegin()`.
- **Ports.** `portOpt` 0 selects the scheme's default: 80 for http, 443 for https (RFC 9110
  4.2.1, 4.2.2).
- **Threads.** All calls come from the thread that runs `SSFSMTask()` and `SSFHTTPCTask()`.
- **Contract checks (DBC).** Every function checks its arguments and the module state; a
  connection pointer must be a slot of the table, on a slot boundary, open and not closing. One
  branch is not reachable on a host with a 64-bit `size_t`: the overflow check of the heap block
  size, which matters on targets whose `size_t` is 16 bits.

<a id="configuration"></a>

## [↑](#ssfhttpc--http11-client) Configuration

ssfhttpc is configured in [`_opt/ssfhttpc_opt.h`](../_opt/ssfhttpc_opt.h):

| Option | Default | Description |
|--------|---------|-------------|
| `SSF_HTTPC_CONFIG_MAX_CONNS` | `4` | Simultaneous connections, 1..64. Each is one ssfsm state machine in the `SSF_SM_HTTPC` block. |
| `SSF_HTTPC_CONFIG_MAX_HOST_SIZE` | `256` | Largest host name or address, NUL included, 2..256. |
| `SSF_HTTPC_CONFIG_MIN_TX_BUF_SIZE` | `128` | Smallest `txBufSize` accepted. |
| `SSF_HTTPC_CONFIG_MIN_RX_BUF_SIZE` | `256` | Smallest `rxBufSize` accepted. |
| `SSF_HTTPC_CONFIG_MAX_INTERIM` | `8` | Interim (1xx) response heads skipped per request, 0..255; one more fails the request as malformed. |
| `SSF_HTTPC_CONFIG_SHUTDOWN_TICKS` | `SSF_TICKS_PER_SEC * 2` | Longest a graceful close may wait for `shutdown()` before it is cut off with `close()`. |
| `SSF_HTTPC_CONFIG_OPEN_POLL_TICKS` | `SSF_TICKS_PER_SEC / 100` | Longest wait between `pollOpen()` calls while connecting, and between `send()` calls while sending is blocked; `SSFHTTPCTask()` lowers `*nextTimeoutOpt` to it. |

Each connection costs one `SSFHTTPCConn_t` in the static table plus, while open, one heap block
of `txBufSize + rxBufSize + strlen(host) + 1` bytes, and `sizeof(SSFTLSCSession_t)` more for
https (about 26 KB with ssftlsc's default record sizes).

ssfsm's pools are shared by every state machine in the application. A busy connection runs two
ssfsm timers (its phase timer and the total deadline), each holding one timer and one event from
those pools, and may have one more event queued: so `SSFSMInit()` needs room for at least
`2 * SSF_HTTPC_CONFIG_MAX_CONNS` timers and `3 * SSF_HTTPC_CONFIG_MAX_CONNS` events on top of what
the application's other state machines use. ssfhttpc.c refuses to compile if
`SSF_SM_MAX_ACTIVE_TIMERS` or `SSF_SM_MAX_ACTIVE_EVENTS` is below that floor; ssfsm asserts if a
pool runs out.

<a id="api-summary"></a>

## [↑](#ssfhttpc--http11-client) API Summary

<a id="functions"></a>

| | Function | Description |
|---|---|---|
| [e.g.](#ex-open) | [`void SSFHTTPCInit()`](#ssfhttpcinit) | Register the connection slots with ssfsm |
| [e.g.](#ex-open) | [`void SSFHTTPCDeInit()`](#ssfhttpcdeinit) | Free every connection and unregister the slots |
| [e.g.](#ex-open) | [`bool SSFHTTPCOpen(opts, connOut)`](#ssfhttpcopen) | Open a connection slot for one origin |
| [e.g.](#ex-open) | [`void SSFHTTPCClose(conn)`](#ssfhttpcclose) | Close a connection |
| [e.g.](#ex-request) | [`bool SSFHTTPCRequest(conn, req)`](#ssfhttpcrequest) | Accept a request on a connection |
| [e.g.](#ex-cancel) | [`bool SSFHTTPCCancel(conn)`](#ssfhttpccancel) | End the request in progress |
| [e.g.](#ex-rest) | [`bool SSFHTTPCBasicAuth(userStr, passStr, outStr, outSize)`](#ssfhttpcbasicauth) | Build a Basic `Authorization` value (RFC 7617) |
| [e.g.](#ex-rest) | [`bool SSFHTTPCBodyToBuf(ctx, conn, data, dataLen, takenOut)`](#ssfhttpcbodytobuf) | A `bodyInFn` collecting the body into a buffer |
| | [`SSFHTTPCState_t SSFHTTPCGetState(conn)`](#ssfhttpcgetstate) | The connection's state |
| | [`bool SSFHTTPCIsBusy(conn)`](#ssfhttpcisbusy) | Whether a request is in progress |
| [e.g.](#ex-connect) | [`bool SSFHTTPCTask(nextTimeoutOpt)`](#ssfhttpctask) | Pump every connection |

<a id="function-reference"></a>

## [↑](#ssfhttpc--http11-client) Function Reference

<a id="ssfhttpcinit"></a>

### [↑](#functions) [`void SSFHTTPCInit()`](#functions)

```c
void SSFHTTPCInit(void);
```

Registers every slot's state machine with ssfsm. Call it once, after `SSFSMInit()`.

**Returns:** Nothing. Asserts if already initialized or if ssfsm is not.

<a id="ssfhttpcdeinit"></a>

### [↑](#functions) [`void SSFHTTPCDeInit()`](#functions)

```c
void SSFHTTPCDeInit(void);
```

Ends every open connection (a request in progress gets `doneFn` with
`SSF_HTTPC_RESULT_CANCELLED`, an open transport is closed at once with `SSF_HTTPC_EVENT_CLOSED`,
a graceful close still running is cut short), frees it and unregisters the slots. Not from a
callback; every event `Close()`, `Cancel()`, `Request()` and `SSFHTTPCTask()` posted must have
been handled by ssfsm first.

**Returns:** Nothing. Asserts if not initialized or if a posted event is still unhandled.

<a id="ssfhttpcopen"></a>

### [↑](#functions) [`bool SSFHTTPCOpen()`](#functions)

```c
bool SSFHTTPCOpen(const SSFHTTPCConnOpts_t *opts, SSFHTTPCConn_t **connOut);
```

Binds a free slot to the origin in `opts` and allocates its memory. No network I/O happens.

| `SSFHTTPCConnOpts_t` field | Contract |
|---|---|
| `host` | Non-empty DNS name or IPv4 address; copied. Longer than the configured maximum, or refused by the head builder: `false`. |
| `portOpt` | 0 for the scheme's default (80 / 443). |
| `tcp` | App-owned TCP transport with all six operations; must outlive the connection. |
| `tlsOpt` | NULL for http. For https: `trust` is required; `clientChainDerOpt`, `clientChainLensOpt`, `clientChainCount` and `clientKeyOpt` give a client certificate (all or none; a chain that does not match its key makes the call `false`); a `traceCtxOpt` needs a `traceFnOpt`. App owned, with everything it points to. |
| `userAgentOpt` | Sent with each request (later tasks). |
| `txBufSize`, `rxBufSize` | At least the configured minimums; the tx buffer must hold the shortest request head. |
| `connectTimeout` | Above 0: the most a connection may take to open, TLS handshake included. |
| `responseTimeout` | Above 0: the most a request waits, once sent, for its final response head. |
| `idleTimeout` | Above 0: the most a request may go without progress while it sends or receives its body. |
| `keepAliveIdle` | 0 to close after each response (the request says `Connection: close`); else how long a kept connection may wait unused in `READY`. |
| `eventFnOpt`, `eventCtxOpt` | Optional connection events; a context needs a function. |

**Returns:** `true` with `*connOut` set; `false`, with `*connOut` NULL, if no slot is free, the
memory cannot be allocated, the host is too long or refused, the tx buffer is too small, or the
client certificate chain does not match its key.

<a id="ssfhttpcclose"></a>

### [↑](#functions) [`void SSFHTTPCClose()`](#functions)

```c
void SSFHTTPCClose(SSFHTTPCConn_t *conn);
```

Closes the connection: a request in progress ends with `SSF_HTTPC_RESULT_CANCELLED` before
`Close()` returns, and an open transport is closed gracefully (see [Design](#design)). `conn` is
dead on return; the slot is reusable once the close is done.

**Returns:** Nothing. Asserts if `conn` is not an open connection.

<a id="ssfhttpcrequest"></a>

### [↑](#functions) [`bool SSFHTTPCRequest()`](#functions)

```c
bool SSFHTTPCRequest(SSFHTTPCConn_t *conn, const SSFHTTPCReq_t *req);
```

Accepts a request on an open, idle connection and builds its head (see [Design](#design)).

| `SSFHTTPCReq_t` field | Contract |
|---|---|
| `method`, `target` | Required. A token, and an origin-form target such as `/p?q`; refused ones make the call `false`. Copied. |
| `fieldsOpt`, `fieldCount` | Extra fields, both or neither; every name and value non-NULL. A reserved name, or a name or value ssfhttphdr refuses: `false`. Copied. |
| `bodyOpt`, `bodyLen` | An in-memory body (a non-NULL `bodyOpt` with `bodyLen` 0 sends `Content-Length: 0`). Copied behind the head; head and body must fit `txBufSize`, else `false`. |
| `bodyOutFnOpt`, `bodyOutLen` | A streamed body, both or neither; exclusive with `bodyOpt`. `bodyOutLen` is the length, or `SSF_HTTPC_LEN_UNKNOWN` to send it chunked. The head must leave room for a piece (1 byte; 26 chunked), else `false`. |
| `isRetryAllowed` | Allow one retry if a kept connection turns out stale (see [Design](#design)); cleared for a method that is not idempotent and for a streamed body. |
| `responseTimeoutOpt` | 0 for the connection's `responseTimeout`, else this request's. |
| `maxBodyLen` | 0 for no cap, else the most body bytes delivered. |
| `totalTimeoutOpt` | 0 for none, else the most the whole request may take, `Request()` to `doneFn`. |
| `headFnOpt` | Called with the final response head; false aborts the request. |
| `bodyInFnOpt` | Gets the response body in spans; takes some or all of each; false aborts. NULL discards the body. |
| `doneFn`, `ctxOpt` | Required; called exactly once when the request ends. `ctxOpt` goes to every callback. |

**Returns:** `true` if accepted (the connection is busy until `doneFn`); `false` if the
connection is busy or the request is refused (nothing changes).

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
    SSFNetSockInit(&sock);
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
static uint16_t upStatus;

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
    (void)ctx; (void)conn; (void)result;
    upStatus = status;                /* 413 if the server refused it early */
}

void ExampleUpload(const uint8_t *data, size_t len)
{
    SSFHTTPCConnOpts_t opts = { 0 };
    SSFHTTPCReq_t req = { 0 };
    SSFHTTPCConn_t *conn;

    SSFSMInit(SSF_SM_MAX_ACTIVE_EVENTS, SSF_SM_MAX_ACTIVE_TIMERS);
    SSFNetSockInit(&upSock);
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
    if (SSFHTTPCOpen(&opts, &conn))
    {
        req.method = "POST";
        req.target = "/upload";
        req.bodyOutFnOpt = OnUpBody;
        req.bodyOutLen = SSF_HTTPC_LEN_UNKNOWN;   /* Or len, sent as Content-Length */
        req.doneFn = OnUpDone;
        if (SSFHTTPCRequest(conn, &req))
        {
            while (SSFHTTPCIsBusy(conn))
            {
                SSFPortTick_t to = SSF_MAX_NEXT_TIMEOUT;

                if (SSFHTTPCTask(&to)) to = 0;
                (void)SSFSMTask(&to);
                /* Wait up to to ticks */
            }
        }
        SSFHTTPCClose(conn);
        (void)SSFSMTask(NULL);
    }
    SSFHTTPCDeInit();
}
```

<a id="ssfhttpccancel"></a>

### [↑](#functions) [`bool SSFHTTPCCancel()`](#functions)

```c
bool SSFHTTPCCancel(SSFHTTPCConn_t *conn);
```

Ends the request in progress on an open connection: its `doneFn` runs with
`SSF_HTTPC_RESULT_CANCELLED` before `Cancel()` returns, and its connection is closed at once
(see [Design](#design)); the connection stays open for another request.

**Returns:** `true` if a request was in progress and is now ended; `false` if there was none
(nothing changes). Asserts if `conn` is not an open connection.

<a id="ex-cancel"></a>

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
bool SSFHTTPCBasicAuth(SSFCStrIn_t userStr, SSFCStrIn_t passStr, SSFCStrOut_t outStr,
                       size_t outSize);
```

Writes `"Basic "` followed by the base64 of `user ":" pass` (RFC 7617), the value of an
`Authorization` (or `Proxy-Authorization`) request field; the app adds the field with
`fieldsOpt`. The bytes are sent as given (UTF-8 is what servers expect, RFC 7617 2.1). Needs
`outSize` of at least 7 + 4 x ceil((strlen(user) + 1 + strlen(pass)) / 3).

**Returns:** `true` with `outStr` set; `false`, with `outStr` empty (if `outSize` > 0), when the
user-id contains `:`, either string contains a control character (0x00..0x1F, 0x7F; RFC 7617 2),
or the value does not fit. Asserts on a NULL argument.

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

A ready-made `bodyInFnOpt` for REST calls: it appends each span of the body to the
`SSFHTTPCBodyBuf_t` given as the request's `ctxOpt` (so `headFn` and `doneFn` get it too; an app
needing more context makes `SSFHTTPCBodyBuf_t` the first member of its own struct). Set `buf`
and `bufSize`, and `len` 0 and `isOverflow` false, before the request. A body that does not fit
keeps the bytes that did, sets `isOverflow`, and ends the request with
`SSF_HTTPC_RESULT_ABORTED`; set `maxBodyLen` to `bufSize` too, and a `Content-Length` too large
fails at once with `SSF_HTTPC_RESULT_BODY_TOO_LARGE`. The body is not NUL-terminated.

**Returns:** `true` if the whole span fit; `false` (overflow) otherwise. Asserts on a NULL
argument or `len` above `bufSize`.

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

void ExampleRest(void)
{
    static char auth[64];
    SSFHTTPHdrField_t fields[2];
    SSFHTTPCConnOpts_t opts = { 0 };
    SSFHTTPCReq_t req = { 0 };
    SSFHTTPCConn_t *conn;

    SSFSMInit(SSF_SM_MAX_ACTIVE_EVENTS, SSF_SM_MAX_ACTIVE_TIMERS);
    SSFNetSockInit(&restSock);
    SSFHTTPCInit();
    opts.host = "api.example.com";
    opts.tcp = &restSock.transport;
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

                if (SSFHTTPCTask(&to)) to = 0;
                (void)SSFSMTask(&to);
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

**Returns:** The connection's state: `SSF_HTTPC_STATE_IDLE` with no transport,
`SSF_HTTPC_STATE_CONNECTING` while it opens, `SSF_HTTPC_STATE_SENDING` while the request goes
out, `SSF_HTTPC_STATE_RECV_HEAD` once it is sent, `SSF_HTTPC_STATE_RECV_BODY` while its body
arrives; `SSF_HTTPC_STATE_READY` once it ends on a kept connection, `SSF_HTTPC_STATE_IDLE` once
it ends otherwise; `SSF_HTTPC_STATE_CLOSING` while `keepAliveIdle` closes it gracefully.

<a id="ssfhttpcisbusy"></a>

### [↑](#functions) [`bool SSFHTTPCIsBusy()`](#functions)

```c
bool SSFHTTPCIsBusy(const SSFHTTPCConn_t *conn);
```

**Returns:** `true` from an accepted `SSFHTTPCRequest()` until its `doneFn` is called.

<a id="ssfhttpctask"></a>

### [↑](#functions) [`bool SSFHTTPCTask()`](#functions)

```c
bool SSFHTTPCTask(SSFPortTick_t *nextTimeoutOpt);
```

Pumps every connection's transport I/O: `pollOpen()` while it opens, `recv()` and `send()` while
its request goes out (asking `bodyOutFn` for the next piece when one is needed), `recv()` while
it receives the response or waits in `READY`; body bytes the app has not taken are offered
again instead of reading. What the pump finds is posted to the
slot's state machine, which runs the app's callbacks, so call `SSFSMTask()` after it.

**Returns:** `true` if more work is immediately available (a send or receive made progress and
the phase goes on); `*nextTimeoutOpt`, when given, is only ever lowered: to
`SSF_HTTPC_CONFIG_OPEN_POLL_TICKS` while a connection is opening, its send is blocked, or its
`bodyOutFn` has nothing ready.

<a id="ex-connect"></a>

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
    return true;            /* false would abort the request */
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
    SSFNetSockInit(&sock);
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
        /* Two requests; a kept connection carries the second (one connect, one CONNECTED) */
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

            /* The app's main loop: pump, let ssfsm run, then sleep until the next timeout */
            end = SSFPortGetTick64() + (11u * SSF_TICKS_PER_SEC);
            while (SSFHTTPCIsBusy(conn) && (SSFPortGetTick64() < end))
            {
                SSFPortTick_t to = SSF_MAX_NEXT_TIMEOUT;

                /* Is there more to do right now? */
                if (SSFHTTPCTask(&to)) to = 0;
                (void)SSFSMTask(&to);
                /* Wait up to to ticks, e.g. in select() on the sockets */
            }
            /* doneResult is SSF_HTTPC_RESULT_OK, headStatus the status, bodyBuf the body; */
            /* the connection is READY for the next request unless the server ended it */
        }
        SSFHTTPCClose(conn);
        (void)SSFSMTask(NULL);
    }
    SSFHTTPCDeInit();
}
```

<a id="ex-open"></a>

**Example:**

<!-- doccheck: body -->
```c
static SSFNetSock_t sockPlain;
static SSFNetSock_t sockTls;
static SSFTLSCTrustStore_t trust;     /* Filled from a CA bundle, e.g. with SSFTLSCTrustFromPEM() */
SSFHTTPCTLSOpts_t tls = { 0 };
SSFHTTPCConnOpts_t opts = { 0 };
SSFHTTPCConn_t *api;
SSFHTTPCConn_t *files;

SSFSMInit(SSF_SM_MAX_ACTIVE_EVENTS, SSF_SM_MAX_ACTIVE_TIMERS);
SSFNetSockInit(&sockPlain);
SSFNetSockInit(&sockTls);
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
    /* SSFHTTPCGetState(api) == SSF_HTTPC_STATE_IDLE; port 80 */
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

<a id="known-trade-offs"></a>

## [↑](#ssfhttpc--http11-client) Known Trade-offs

- **Stale pointers are not detected.** A connection is identified by a pointer to its slot.
  After `Close()`, if the slot is opened again, a pointer kept from before refers to the new
  connection; the contract checks cannot tell (they catch pointers outside the table, off a slot
  boundary, or to a free or closing slot).
- **DeInit waits for no one.** It frees every connection at once, ending requests in progress as
  cancelled and closing transports without waiting (a graceful close still running is cut
  short, so a TLS server may not get close_notify), and requires that ssfsm has handled every
  event `Close()`, `Cancel()`, `Request()` and `SSFHTTPCTask()` posted (ssfsm cannot drop an
  event already queued for a slot's machine).
- **Opening is polled.** While a connection opens, `pollOpen()` runs at most every
  `SSF_HTTPC_CONFIG_OPEN_POLL_TICKS` (if the app sleeps until `*nextTimeoutOpt`), and the TLS
  handshake's crypto steps (key exchange, chain and signature checks) each return to the app
  before the next step: a handshake takes a few poll intervals longer than its round trips.
- **One deadline for opening.** `connectTimeout` covers the TCP connect and the TLS handshake
  together; a slow handshake (an RSA chain on a small MCU) needs it set accordingly.
