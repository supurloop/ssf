# ssfhttpd — HTTP/1.1 Server

[SSF](../../README.md) | [Network](../../_net/README.md)

A non-blocking HTTP/1.1 origin server (RFC 9110, RFC 9112) for web services that a browser app
(fetch, XMLHttpRequest, EventSource) talks to. It listens on up to
`SSF_HTTPD_CONFIG_MAX_LISTENERS` [ssfnet listeners](../../_net/README.md#ssfnet-listener-interface)
and serves up to `SSF_HTTPD_CONFIG_MAX_CONNS` connections from fixed buffers. It uses no
heap unless [`SSF_HTTPD_CONFIG_ENABLE_HEAP`](#configuration) is 1.

This module is being built in steps. This page describes what exists now: accepting
connections, checking request heads, routing them to handlers that read the request and
answer whole with [`SSFHTTPDRespond`](#ssfhttpdrespond) or in pieces with
[`SSFHTTPDRespondStream`](#ssfhttpdrespondstream), keeping connections alive, and reading
request bodies whole ([`BUFFERED`](#bodies)) or as they arrive ([`STREAMED`](#streamed)), with
`Expect: 100-continue`, [checking credentials](#auth) per route, a [CORS](#cors) policy,
[allowed host names](#hosts), [Server-Sent Events](#sse), and [static files](#static) from a
table. An [example](#example) puts them together.

<!-- doccheck: include ssfhttpd.h ssfnetsock.h ssfcrypt.h ssfjson.h -->

[Dependencies](#dependencies) | [Design](#design) | [Routing](#routing) | [Request Bodies](#bodies) | [Streamed Bodies](#streamed) | [Streamed Responses](#streamresp) | [Server-Sent Events](#sse) | [Authentication](#auth) | [CORS](#cors) | [Allowed Hosts](#hosts) | [Static Content](#static) | [Errors and Timeouts](#errors) | [Example](#example) | [Configuration](#configuration) | [Resources](#resources) | [API Summary](#api-summary) | [Function Reference](#function-reference)

<a id="dependencies"></a>

## [↑](#ssfhttpd--http11-server) Dependencies

- [`ssfport.h`](../../ssfport.h), [`ssf.h`](../../ssf.h), [`ssfassert.h`](../../ssfassert.h)
- [`ssfnet.h`](../../_net/ssfnet.h): listeners and transports
- [`ssfhttphdr`](ssfhttphdr.md): request and response heads
- [`ssfdec`](../_codec/ssfdec.md): decimal numbers in fields
- [`ssfstr`](../_codec/ssfstr.md): string lengths and comparisons
- [`ssfmatch`](../_codec/ssfmatch.md): route patterns
- [`ssfuri`](../_codec/ssfuri.md), [`ssfhex`](../_codec/ssfhex.md): decoding parameters
- [`ssfbase64`](../_codec/ssfbase64.md), [`ssfcrypt`](../_crypto/ssfcrypt.md): Basic
  credentials, and wiping them

<a id="design"></a>

## [↑](#ssfhttpd--http11-server) Design

- **No socket code:** the app supplies the listeners (for example
  [`SSFNetSockListener_t`](../../_net/README.md#ssfnetsock-tcp-and-udp-transport)) and one idle
  child transport per connection slot, of the listeners' own kind. The server never creates a
  socket, so it runs on any stack with an ssfnet port.
- **Fixed memory:** every connection slot has an `SSF_HTTPD_CONFIG_RX_BUF_SIZE` receive buffer
  and an `SSF_HTTPD_CONFIG_TX_BUF_SIZE` send buffer in static memory. Both are zeroed when the
  connection closes, so a request's credentials do not outlive it.
- **Or one heap block:** with `SSF_HTTPD_CONFIG_ENABLE_HEAP` 1, all the slots are in one
  `SSF_MALLOC` block, for a device that runs the server only some of the time. The first
  [`Start`](#ssfhttpdstart) allocates it; it stays across [`Stop`](#ssfhttpdstop), so old
  request ids stay retired, and [`DeInit`](#ssfhttpddeinit) zeroes and frees it. Nothing is
  allocated while serving.
- **One server per build:** the module holds one server; it may listen on several ports, which
  share the routes and the connection slots.
- **Polled:** a transport cannot signal that it is ready, so while the server runs
  [`SSFHTTPDTask`](#ssfhttpdtask) asks to be called again within `SSF_HTTPD_CONFIG_POLL_TICKS`.
- **Admission:** each [`Task`](#ssfhttpdtask) accepts at most one connection per listener, so
  one busy port cannot starve another. While every slot is busy the server does not call
  `accept()`, and new connections wait in the listener's backlog (sized by `backlog`).
- **Request heads:** each connection receives its head into its receive buffer, which bounds
  the head's size. Empty lines before a request are dropped however many arrive (RFC 9112
  2.2). The head is parsed with [`SSFHTTPHdrParseRequest`](ssfhttphdr.md#ssfhttphdrparserequest)
  when a line may have ended. A head that breaks a rule is answered with an error, below, and
  the connection is closed.
- **Keep-alive** (RFC 9112 9.3): a connection serves requests one at a time, each answered
  in order. Bytes of later requests that arrive early (pipelining) are kept and parsed next.
  After a response the connection closes if any of these hold, and the response says
  `Connection: close`:
  - `keepAliveIdle` is 0, or `maxRequestsPerConn` requests have been served;
  - the request said `Connection: close`, or is HTTP/1.0 without `Connection: keep-alive`
    (one with it is answered `Connection: keep-alive`);
  - the server answered a request without reading its body (an answer from
    [Routing](#routing), or 413), so the stream is unknown;
  - the server answered an error that leaves the stream unknown (400 for the head, 408, 414,
    431, 505) or a handler did not respond (500).

  A kept connection with no request begun for `keepAliveIdle` is closed.
- **Closing:** a closing connection sends everything, ends its stream with `shutdown()`, then
  lingers: it reads and discards until the client closes or `SSF_HTTPD_CONFIG_LINGER_TICKS`
  pass, so request bytes it never read cannot reset the response (RFC 9112 9.6). A client that
  closes or fails is closed at once.
- **Eviction**: when every slot is busy and at least one connection is only kept alive,
  the server accepts into the spare child. If a connection was waiting, the connection idle
  longest is closed at once and its slot takes the newcomer; its child becomes the spare. A
  kept connection is never closed unless a new one is really waiting.
- **Date:** responses carry `Date` only when `unixNowFnOpt` gives the time (RFC 9110 6.6.1);
  `SSFRTCGetUnixNow` fits it.
- **Routes** pair a method and an [`SSFMatchPath`](../_codec/ssfmatch.md) pattern with a
  handler and say how a request body reaches it (`SSFHTTPDBodyMode_t`); see
  [Routing](#routing).
- **Bodies** are read whole into the receive buffer before the handler runs; see
  [Request Bodies](#bodies).
- **Requests and ids:** a handler's `SSFHTTPDReq_t *` is valid only while the handler runs;
  the same slot's next request reuses it. A request the app has been given is named for longer
  by its id ([`SSFHTTPDGetReqId`](#ssfhttpdgetreqid)), live from the handler call until the
  request ends; then `doneFnOpt` reports how (`SSFHTTPDDone_t`), and the id is never live again
  while the module stays initialized, until its 24-bit generation wraps per slot. Requests the
  server answers itself (routing, errors) are not given to the app, so they have no id and no
  `doneFnOpt` call. A handler or `doneFnOpt` may not call `Start`, `Stop`, `DeInit` or `Task`.

  | Result | When |
  |--------|------|
  | `SSF_HTTPD_DONE_SENT` | The response's last byte went to the transport |
  | `SSF_HTTPD_DONE_CLIENT_CLOSED` | The client closed or failed before that |
  | `SSF_HTTPD_DONE_TIMEOUT` | The client took nothing for `sendIdleTimeout` |
  | `SSF_HTTPD_DONE_ABORTED` | It ended without the app's response: the client gets 500, or a [streamed body](#streamed) broke off (400, 408, 413), or a [streamed response](#streamresp) broke off (closed) |
  | `SSF_HTTPD_DONE_STOPPED` | [`Stop`](#ssfhttpdstop) or [`DeInit`](#ssfhttpddeinit) ended it |
- **Views:** the request [accessors](#functions) point into the connection's receive buffer;
  they are valid only while the handler runs and before it responds.

<a id="routing"></a>

## [↑](#ssfhttpd--http11-server) Routing

A checked request is answered by the first rule that applies:

| # | Request | Answer |
|---|---------|--------|
| 1 | `CONNECT` | 501, and the connection closes |
| 2 | Target `*` | `OPTIONS`: 204. Others: 400. |
| 3 | Target with a fragment (`#`), or not origin-form (`/...`) nor absolute-form (`http://` or `https://`, case ignored, with a host) | 400 |
| 4 | A route whose pattern matches the path and whose method is the request's, or `NULL` (any) | That route's handler, after its [`authFnOpt`](#auth) accepts |
| 5 | `HEAD`, and a `GET` route whose pattern matches | That route's handler, after its [`authFnOpt`](#auth) accepts |
| 6 | `GET` or `HEAD`, and a [static file](#static) at the path | The file |
| 7 | A method that is neither standard (`GET`, `HEAD`, `POST`, `PUT`, `DELETE`, `PATCH`, `OPTIONS`) nor any route's | 501 |
| 8 | `fallbackFnOpt` is set | The fallback handler |
| 9 | No pattern matches the path, and no static file is there | 404 |
| 10 | `OPTIONS` | 204 with `Allow` |
| 11 | Any other method | 405 with `Allow` |

- Routes are tried in table order; the first that matches wins.
- Patterns match the path only, never the query. Method names are case-sensitive.
- An absolute-form target is routed by its path (`/` if empty). Its host is not checked
  against `Host`, but the target must be a valid URI with a host and no userinfo or fragment,
  else 400. An `https://` target gets 421 unless the connection's listener has `isSecure` set
  (RFC 9110 7.4), as an [ssftlsd](ssftlsd.md) listener does; `http://` is taken on any.
- `If-Match` and `If-None-Match` are evaluated for [static files](#static) only. A handler whose
  resource has an entity tag checks them itself, with [`FindField`](#ssfhttpdfindfield).
- `Allow` lists, in table order, the method of every route whose pattern matches, then `GET` if
  a static file is at the path, then `HEAD` if either gave `GET`, then `OPTIONS`, each once.
  [`Start`](#ssfhttpdstart) checks that the list of every route's method fits in
  `SSF_HTTPD_ALLOW_MAX_LEN` (128) characters.
- An origin-form target may otherwise hold any visible ASCII: browsers send characters such as
  `|` and invalid escapes such as `%zz` as typed. They reach the handler in the raw path and
  query; [`PathParam`](#ssfhttpdpathparam) and [`QueryParam`](#ssfhttpdqueryparam) return
  `false` for a value with an invalid escape.
- `TRACE` is not standard here, so it gets 501 unless a route names it.
- A handler must start a response before it returns; one that does not is answered
  500 Internal Server Error, the connection closes, and `doneFnOpt` reports
  `SSF_HTTPD_DONE_ABORTED`.

<a id="bodies"></a>

## [↑](#ssfhttpd--http11-server) Request Bodies

A request has a body if it has `Transfer-Encoding` or a `Content-Length` other than 0 (RFC
9112 6.3). Its framing is checked before routing, and a request that breaks a rule is answered
and its connection closed:

| Framing | Answer |
|---------|--------|
| `Transfer-Encoding` with `Content-Length` (RFC 9112 6.3, request smuggling) | 400 |
| `Transfer-Encoding` in an HTTP/1.0 request, or not ending in `chunked` | 400 |
| `Transfer-Encoding` with a coding before `chunked`, such as `gzip, chunked` | 501 |
| `Content-Length` not a number, or two different values (repeats of one value are one) | 400 |
| A chunked body that breaks RFC 9112 7.1 | 400 |

The route then says how much it takes. A `STREAMED` route takes up to `maxBodyLen`, or any
length if it is 0; see [Streamed Bodies](#streamed). A `BUFFERED` route, and the fallback, take
up to the receive buffer's room after the head, less one byte, or `maxBodyLen` if that is smaller; a
`NONE` route takes none. A larger body is answered 413 Content Too Large and its connection
closed; a `Content-Length` is refused before any of the body is read. The body is collected
in the receive buffer, chunked framing removed (extensions and trailers are discarded), and
the handler gets it from [`SSFHTTPDGetBody`](#ssfhttpdgetbody) with a NUL after it. Bytes after
the body are kept for the next request.

A client that sends `Expect: 100-continue` waits before sending the body (RFC 9110 10.1.1). Once
the route takes the body, the server sends `HTTP/1.1 100 Continue` and then reads it; a request
refused without reading its body (by [Routing](#routing) or 413) gets only the final answer,
and its connection closes. The expectation is ignored without a body or in HTTP/1.0. Any other
expectation, in any `Expect` field, is answered 417 Expectation Failed before routing; that
closes the connection only if the request has a body.

<a id="streamed"></a>

## [↑](#ssfhttpd--http11-server) Streamed Bodies

A `STREAMED` route gets its body in pieces, as it arrives, so it may be larger than the receive
buffer, such as a firmware image written to flash. Chunked and `Content-Length` bodies
look the same. For each request:

1. The route's `handler` runs once the head is checked, before any body is read. It may read
   the head and refuse the request by responding; then nothing of the body is read, no
   `100 Continue` is sent, and the connection closes after the response unless there is no
   body. If it does not respond, `100 Continue` is sent if expected, and the body is read.
2. `bodyInFnOpt(ctx, req, data, dataLen, &taken, false)` is offered the body received so far,
   `dataLen > 0`. It sets `taken` to the bytes it took, 0..`dataLen`, and returns `true`. Bytes
   not taken are offered again, first, on a later [`Task`](#ssfhttpdtask), and nothing more is
   read meanwhile, so TCP holds the client back. Time the app takes does not count toward
   `bodyIdleTimeout`.
3. Once all of the body is taken, `bodyInFnOpt(ctx, req, "", 0, &taken, true)` is called once,
   and must respond; otherwise the client gets 500.

In a call with `isEnd` false the app may respond, for instance to refuse the body; the rest of
the body is then not read, and the connection closes after the response. Returning `false`
without a response answers 500 and closes. The request accessors work in every call until the
app responds; [`GetBody`](#ssfhttpdgetbody) is refused. A request that ends without the app's
response is reported `SSF_HTTPD_DONE_ABORTED`: 500 as above, or a body that breaks off (400
for a bad chunk, 408, 413 when a chunked body grows past `maxBodyLen`). A `Content-Length` over
`maxBodyLen` is answered 413 before the handler runs.

```c
/* PUT /fw: a firmware image of up to 512 KB, written a page at a time */
static bool _FwBodyIn(void *ctx, SSFHTTPDReq_t *req, const uint8_t *data, size_t dataLen,
                      size_t *takenOut, bool isEnd)
{
    (void)ctx;
    if (isEnd)
    {
        /* Whole image taken: check it, then answer */
        (void)SSFHTTPDRespond(req, 204u, NULL, NULL, 0, NULL, 0);
        *takenOut = 0;
        return true;
    }
    /* Take what the flash can take now: 0 while it is busy, up to a page otherwise */
    *takenOut = (dataLen < 256u) ? dataLen : 256u;
    (void)data;
    return true;
}

static void _FwHandler(void *ctx, SSFHTTPDReq_t *req)
{
    (void)ctx;
    /* Refuse here, before the body, if the device cannot update now */
    (void)req;
}

static const SSFHTTPDRoute_t fwRoutes[] =
{
    { "PUT", "/fw", _FwHandler, SSF_HTTPD_BODY_STREAMED, 512u * 1024u, NULL, _FwBodyIn, NULL }
};
```

<a id="streamresp"></a>

## [↑](#ssfhttpd--http11-server) Streamed Responses

[`SSFHTTPDRespondStream`](#ssfhttpdrespondstream) answers with a body larger than the send
buffer, or one not ready when the handler returns, such as a log read from flash.
The handler queues the head; then, on later [`Task`](#ssfhttpdtask) calls,
`bodyOutFn(ctx, id, buf, bufSize, &len, &isEnd)` fills the room left in the send buffer. It
sets `len`, 0..`bufSize`, sets `isEnd` once the body is done (it may give data in the same
call), and returns `true`. `len` 0 without `isEnd` means nothing is ready: it is asked again
next `Task`, which reports no pending work meanwhile, and that wait does not count toward
`sendIdleTimeout`. The first call may come before the head is sent, so a small body goes in the
same send.

| `bodyLen` | Client | Framing |
|-----------|--------|---------|
| Known | Any | `Content-Length: bodyLen`. `bufSize` never exceeds the bytes still due, and the body ends when they are given, whatever `isEnd` says. |
| `SSF_HTTPD_LEN_UNKNOWN` | HTTP/1.1 | `Transfer-Encoding: chunked`: each piece is a chunk; `isEnd` adds the last chunk. The connection is kept. |
| `SSF_HTTPD_LEN_UNKNOWN` | HTTP/1.0 | None: `Connection: close`, and the close ends the body (RFC 9112 6.3) |

A HEAD request gets the same head and no body; `bodyOutFn` is not called. Neither is it for a
known length of 0. Returning `false`, or `isEnd` before a known length is given, ends the
request `SSF_HTTPD_DONE_ABORTED` and closes the connection at once, without the shutdown an
ended response gets, since no error response can follow a sent head. A client that goes or
stalls ends it `SSF_HTTPD_DONE_CLIENT_CLOSED` or `SSF_HTTPD_DONE_TIMEOUT`; an HTTP/1.0 client
cannot tell a close-delimited body cut short from a whole one. Once the body ends and is sent,
`doneFnOpt` reports `SSF_HTTPD_DONE_SENT`. `bodyOutFn` gets the request id, not the request:
the request accessors end when the handler responds.

```c
/* GET /log: a log kept in flash, read 256 bytes at a time */
static uint32_t _logPos;
static const uint32_t _logLen = 4000u;

static bool _LogOut(void *ctx, SSFHTTPDReqId_t id, uint8_t *bufOut, size_t bufSize,
                    size_t *lenOut, bool *isEndOut)
{
    size_t n = _logLen - _logPos;

    (void)ctx;
    (void)id;
    if (n > bufSize) n = bufSize;
    if (n > 256u) n = 256u;
    memset(bufOut, 'x', n);              /* Read n log bytes here, or give 0 while flash is busy */
    _logPos += (uint32_t)n;
    *lenOut = n;
    *isEndOut = (_logPos == _logLen);
    return true;
}

static void _LogHandler(void *ctx, SSFHTTPDReq_t *req)
{
    (void)ctx;
    _logPos = 0;
    (void)SSFHTTPDRespondStream(req, 200u, "text/plain", NULL, 0, SSF_HTTPD_LEN_UNKNOWN,
                                _LogOut, NULL);
}
```

<a id="sse"></a>

## [↑](#ssfhttpd--http11-server) Server-Sent Events

A Server-Sent Events stream pushes events to a page's `EventSource` for as long as both ends
keep it open. The handler starts it with [`SSFHTTPDSSEBegin`](#ssfhttpdssebegin) and
keeps the request id from [`GetReqId`](#ssfhttpdgetreqid); from then on, from the app or a
server callback, [`SSFHTTPDSSESend`](#ssfhttpdssesend) queues one event and
[`SSFHTTPDSSEEnd`](#ssfhttpdsseend) ends the stream.

- The head is `200`, `Content-Type: text/event-stream`, `Cache-Control: no-cache` and
  `Connection: close`: chunked to HTTP/1.1, close-delimited to HTTP/1.0. The connection is not
  reused, and what the client sends meanwhile is read and dropped.
- `SSESend` writes an event whole into the send buffer or not at all. Each line of the data
  (ended by CRLF, LF or CR) becomes a `data:` field, so the page gets the lines joined by LF.
  An event, with its framing, must fit in `SSF_HTTPD_CONFIG_TX_BUF_SIZE` less about 16 bytes;
  a larger one is always refused.
- When the buffer has no room, `SSESend` returns `false`. Once the buffer is sent,
  `readyFnOpt(ctx, id)` is called, once, from [`Task`](#ssfhttpdtask); it may send or end.
  Without it, try again later.
- With `opts.sseKeepAlive`, a `:` comment, which pages ignore, goes out whenever nothing has
  been sent for that long, so proxies and NAT do not drop a quiet stream. It also shows a
  vanished client: its connection fails.
- The stream ends `SSF_HTTPD_DONE_SENT` after `SSEEnd`'s bytes are sent, `_CLIENT_CLOSED`
  when the page closes or goes, `_TIMEOUT` if queued bytes go untaken for `sendIdleTimeout`
  (an empty buffer waits on no one), or `_STOPPED`. A HEAD request gets the head only and
  ends `SENT`; `SSESend` refuses it.
- Each open stream holds a connection. A browser shares about 6 per origin between a page's
  streams and its requests, so keep to one stream per page and size `MAX_CONNS` for it.

```c
/* GET /events: pushes each new reading to one page; the latest wins if the client is slow */
static SSFHTTPDReqId_t _evId = SSF_HTTPD_REQ_ID_NONE;
static char _evLatest[32] = "{\"t\":0}";
static bool _evIsDue;

static void _EvTrySend(void)
{
    if (_evIsDue && SSFHTTPDSSESend(_evId, "reading", NULL, (const uint8_t *)_evLatest,
                                    strlen(_evLatest))) _evIsDue = false;
}

static void _EvReady(void *ctx, SSFHTTPDReqId_t id)
{
    (void)ctx;
    (void)id;
    _EvTrySend();                        /* Room again: send the latest reading */
}

static void _EvHandler(void *ctx, SSFHTTPDReq_t *req)
{
    (void)ctx;
    /* Is another page's stream open? */
    if (SSFHTTPDIsReqLive(_evId)) (void)SSFHTTPDRespond(req, 503u, NULL, NULL, 0, NULL, 0);
    else if (SSFHTTPDSSEBegin(req, NULL, 0, _EvReady, NULL)) _evId = SSFHTTPDGetReqId(req);
    else (void)SSFHTTPDRespond(req, 500u, NULL, NULL, 0, NULL, 0);
}

/* Called by the app with each new reading, as JSON */
static void _EvReading(const char *json)
{
    strncpy(_evLatest, json, sizeof(_evLatest) - 1u);
    _evIsDue = true;
    _EvTrySend();                        /* false while no stream is open, or no room */
}
```

<a id="auth"></a>

## [↑](#ssfhttpd--http11-server) Authentication

A route with `authFnOpt` has it called once its request is routed, before any body is read,
so a refused upload is never read. It may read the request with the
[accessors](#functions), [`SSFHTTPDBasicCredentials`](#ssfhttpdbasiccredentials) and
[`SSFHTTPDBearerToken`](#ssfhttpdbearertoken), and returns `true` to accept. It may not
respond, take the request id or body, or call `Start`, `Stop`, `DeInit` or `Task`; the request
is not yet the app's, so it has no id and a refusal gets no `doneFnOpt` call.

`false` answers 401 Unauthorized with `WWW-Authenticate: authChallengeOpt` (RFC 9110 15.5.2),
which [`Start`](#ssfhttpdstart) requires when any route has `authFnOpt`. That value is fixed; to say
why a token failed (`error="invalid_token"`, RFC 6750 3), check it in the handler instead and
[`Respond`](#ssfhttpdrespond) 401 with your own `WWW-Authenticate`. The connection is kept
unless the request has a body, which is not read: then it closes, without `100 Continue`. The
check comes before 413, so an unauthenticated client learns nothing of the route's limits.

Compare secrets with [`SSFCryptCTMemEq`](../_crypto/ssfcrypt.md), whose time does not depend
on where they differ. Basic sends the password in clear: without TLS ([ssftlsd](ssftlsd.md)) any
host on the path can read it. Cookies are ordinary fields: read `Cookie` with
[`FindField`](#ssfhttpdfindfield) and set `Set-Cookie` in the response's fields.

```c
/* Basic user "admin", password "secret"; challenge Basic realm="device" */
static bool _AdminAuth(void *ctx, SSFHTTPDReq_t *req)
{
    char user[16];
    char pass[32];
    bool isOk;

    (void)ctx;
    if (SSFHTTPDBasicCredentials(req, user, sizeof(user), pass, sizeof(pass)) == false)
    { return false; }
    /* Both compared, so the time does not tell which was wrong */
    isOk = (strlen(user) == 5u) && (strlen(pass) == 6u);
    isOk = (SSFCryptCTMemEq(user, "admin", 5u) & SSFCryptCTMemEq(pass, "secret", 6u) & isOk);
    SSFCryptSecureZero(pass, sizeof(pass));
    return isOk;
}
```

<a id="cors"></a>

## [↑](#ssfhttpd--http11-server) CORS

A page served from another origin, such as a development server on a laptop, may call the
device's API only if the device says so ([FETCH] CORS protocol). With
`opts.corsOpt` set (and `SSF_HTTPD_CONFIG_ENABLE_CORS` 1), the server does this itself:

- **Allowed origin:** a request with exactly one `Origin` field equal, byte for byte, to one of
  `allowedOrigins` (scheme, host and any port, no trailing `/`, such as
  `http://192.168.1.9:5173`). Any other origin gets no CORS fields, so the browser keeps the
  response from the page.
- **Preflight:** `OPTIONS` with `Access-Control-Request-Method` from an allowed origin, for a
  path some route takes, is answered by the server, before any `authFnOpt` (browsers send no
  credentials with it): 204 with `Access-Control-Allow-Methods` (the path's methods as in
  `Allow`; a route for any method adds the one asked for), `Access-Control-Allow-Headers` if
  `allowHeadersOpt`, and `Access-Control-Max-Age` if `maxAgeSec` is not 0. No handler runs. A
  preflight for a path no route takes is routed as usual (404, or the fallback).
- **Every response** to an allowed origin, the server's own answers (401, 404, 500, ...)
  included, carries `Access-Control-Allow-Origin` with that origin (never `*`),
  `Access-Control-Allow-Credentials: true` if `allowCredentials`, and
  `Access-Control-Expose-Headers` if `exposeHeadersOpt`. A page can so read a 401.
- **Vary: Origin** is on every response while a policy is set, so a cache does not give one
  origin's answer to another.
- With a policy, the app may not write `Access-Control-` fields itself; without one it may,
  and the server writes none.

`allowHeadersOpt` must list every request field a page sends beyond the CORS-safelisted ones,
such as `Content-Type` for JSON and `Authorization`; browsers do not let `*` stand for
`Authorization`, nor anything once credentials are sent. Allowing the origin `null` lets in
sandboxed and `file:` pages of any author, so avoid it. CORS fields add up to about 500 bytes
to a head, so the option needs `SSF_HTTPD_CONFIG_TX_BUF_SIZE` of at least 1024.

```c
static const SSFCStrIn_t devOrigins[] = { "http://192.168.1.9:5173" };
static const SSFHTTPDCORS_t devCors =
{ devOrigins, 1u, false, "Content-Type", NULL, 600u };
/* opts.corsOpt = &devCors; */
```

<a id="hosts"></a>

## [↑](#ssfhttpd--http11-server) Allowed Hosts

A page from an attacker's site can reach a device on the user's LAN through DNS rebinding: the
attacker's name resolves to the device's address, so the browser sends the device requests
that it treats as the attacker's own origin, CORS or not. The browser still names the
attacker's host in `Host`. Set `opts.allowedHostsOpt` to the names the device answers to, and
any other request gets **421 Misdirected Request** before it is routed, so no handler,
`authFnOpt` or CORS preflight sees it. Recommended for any device on a LAN.

- The host is the absolute-form target's authority if there is one ([RFC 9112] 3.2.2), else
  `Host`. Any port is ignored; letter case too.
- An IPv4 address (`192.168.1.9`) or IP literal in brackets (`[fe80::1]`) is always taken:
  the browser was given the address, which DNS cannot rebind. Only names need listing.
- An HTTP/1.0 request without `Host`, or a host that is not `name[:digits]`, gets 421.
- Names are 1..`SSF_HTTPD_HOST_MAX_LEN` (253) letters, digits, `-`, `.` and `_`, with no port
  and no trailing `.`; `dev.local.` does not match `dev.local`.
- Over TLS, list the names in the server's certificate: nothing compares `Host` with the
  certificate or the client's `server_name`. An address is still taken, in the certificate or
  not.

```c
static const SSFCStrIn_t hosts[] = { "thermostat.local", "thermostat" };
/* opts.allowedHostsOpt = hosts; opts.allowedHostCount = 2u; */
```

<a id="static"></a>

## [↑](#ssfhttpd--http11-server) Static Content

A browser app's files (HTML, scripts, styles, icons) can be served from a table of
`SSFHTTPDStatic_t` in flash, `opts.staticOpt`. A request that no route takes, with `GET` or
`HEAD`, whose path after removing dot segments ([RFC 3986] 5.2.4) equals an entry's `path` byte
for byte, is answered by the server with that entry; the query is ignored. A path of more than
`SSF_HTTPD_STATIC_PATH_MAX_LEN` (128) characters as sent, dot segments included, finds no file
(browsers remove the segments themselves). Paths are not percent-decoded, case-folded or mapped
to `index.html`: `/` is its own entry. Nothing outside the table can be reached.

- **gzip:** a path may have a plain file and a gzip-coded one (`isGzip`). The gzip file is sent
  with `Content-Encoding: gzip` if `Accept-Encoding` takes gzip ([RFC 9110] 12.5.3: no field,
  `gzip` or `x-gzip`, or `*`, with a weight not 0), else the plain one. A path with only a gzip
  file gets 406 Not Acceptable from a client that refuses gzip. A client that sends no
  `Accept-Encoding`, such as curl without `--compressed`, gets the gzip file. A path with a gzip
  file sends `Vary: Accept-Encoding`, so a cache keeps the two apart.
- **Validation:** a file with `etagOpt` sends `ETag`; a request whose `If-None-Match` names it
  (weak comparison) or is `*` gets 304 Not Modified with `ETag`, `Cache-Control` and `Vary` only
  ([RFC 9110] 13.1.2, 15.4.5). Give each coding of a path its own tag.
- **`If-Match`** is evaluated first: unless it names the file's tag or is `*`, the answer is 412
  Precondition Failed ([RFC 9110] 13.1.1, 13.2.2). The comparison is strong, so a `W/` tag, the
  file's or the request's, never matches, nor does any tag for a file without `etagOpt`.
- **Caching:** `cacheControlOpt` is sent as `Cache-Control`, such as `no-cache` for pages
  (revalidate with the tag) and `max-age=31536000, immutable` for files whose names change
  with their content.
- **Credentials:** a file with `isAuth` is served only if `opts.staticAuthFnOpt` accepts the
  request, as a route's [`authFnOpt`](#auth); else 401. A path's files share the flag.
- **Other answers:** a request with a body gets 413 and the connection closes. Other methods
  get 405 or `OPTIONS` 204 with `Allow: GET, HEAD, OPTIONS` (plus any route's methods), unless
  the fallback takes them. A [CORS](#cors) preflight is answered for routes' paths only.
- Responses carry `Content-Type`, `Content-Length` and, as every server answer, `Date` and
  `Server` if set. The body is sent from the table as the send buffer empties, so a file may be
  any size. No handler runs, no request id is made and `doneFnOpt` is not called.

A route at a file's path takes precedence for its method. Table entries need a `path` of
1..`SSF_HTTPD_STATIC_PATH_MAX_LEN` (128) visible characters starting with `/`, without `?`,
`#` or dot segments; `contentType`, `etagOpt` and `cacheControlOpt` are field values of
1..`SSF_HTTPD_STATIC_VALUE_MAX_LEN` (64) characters, and `etagOpt` an entity tag such as
`"v3"` or `W/"v3"`.

[`tools/statictable/statictable.py`](../../tools/statictable/statictable.py) writes the table
from a directory, such as a web app's build output: each file at its relative path, an
`index.html` also at its directory's path (`/`), gzip (reproducible) when that is at least 10%
smaller else plain (`--both` keeps both), an ETag from the bytes' SHA-256, `Cache-Control:
no-cache` unless a `--cache` glob says otherwise, and `isAuth` for `--auth` globs. Its comment
gives every option.

```sh
python3 tools/statictable/statictable.py web/dist -o src/webfiles.c --name webFiles \
    --cache 'assets/*=max-age=31536000, immutable'
# opts.staticOpt = webFiles; opts.staticCount = webFilesCount;  (from webfiles.h)
```

Or write it by hand:

```c
static const uint8_t indexHtml[] = "<!doctype html><script src=app.js></script>";
static const uint8_t appJsGz[] = { 0x1fu, 0x8bu /* ... */ };
static const SSFHTTPDStatic_t files[] =
{
    { "/", "text/html; charset=utf-8", indexHtml, sizeof(indexHtml) - 1u, false, "\"i7\"",
      "no-cache", false },
    { "/app.js", "text/javascript", appJsGz, sizeof(appJsGz), true, "\"a7gz\"",
      "no-cache", false }
};
/* opts.staticOpt = files; opts.staticCount = 2u; */
```

<a id="errors"></a>

## [↑](#ssfhttpd--http11-server) Errors and Timeouts

Answers the server makes itself carry `Date` and `Server` if set and a `text/plain;
charset=utf-8` body of the reason phrase and LF (none for 204, nor to HEAD, which gets its
length). Those that leave the stream
unknown (400 for the head or body framing, 408, 413, 414, 431, 505, 500, 501 for a coding) say
`Connection: close` and close; the routing answers (400 for the target, 404, 405, 501, 204),
412, 421 and 417 keep the connection like any response unless the request has a body, which they do not
read.

| Status | When |
|--------|------|
| 400 Bad Request | A request line or field line that breaks RFC 9112: extra or missing spaces, bare LF or CR, whitespace before a colon, a folded line, a control character. An HTTP/1.1 request without exactly one `Host`, an HTTP/1.0 request with more than one, or a `Host` that is not `host[:port]` ([RFC 3986] 3.2.2: a name of letters, digits, `-._~!$&'()*+,;=` and `%XX`, or a bracketed IP literal of up to 64 characters; any IPv4 address is a name here; a port needs a host, but an empty value is accepted). An absolute-form target that is not a valid `http`/`https` URI with a host, or that has userinfo (`user@`) or a fragment. |
| 408 Request Timeout | Part of a head has arrived but not all of it within `headTimeout`, or the body stalled for `bodyIdleTimeout` |
| 400, 413, 501 | A request body's framing or size; see [Request Bodies](#bodies) |
| 417 Expectation Failed | An `Expect` member other than `100-continue`; see [Request Bodies](#bodies) |
| 414 URI Too Long | The request line does not fit the receive buffer (2048 bytes by default; RFC 9112 3 recommends taking 8000), even if it is the method that is too long |
| 431 Request Header Fields Too Large | The head does not fit the receive buffer, fills it when a body follows, or has more than `SSF_HTTP_CONFIG_MAX_FIELDS` fields |
| 505 HTTP Version Not Supported | The major version is not 1. HTTP/1.x with x of 1 or more is answered as HTTP/1.1. |
| 404, 405, 501, 204 | Routing; see [Routing](#routing). 204 has no body, `Content-Type` or `Content-Length`. |
| 412 Precondition Failed | `If-Match` names no current tag of a [static file](#static) |
| 421 Misdirected Request | The request names a host not in [`allowedHostsOpt`](#hosts), or has an `https://` target on a listener without TLS |
| 401 Unauthorized | A route's [`authFnOpt`](#auth) refused the request; with `WWW-Authenticate` |
| 500 Internal Server Error | A handler returned without starting a response |

| Timeout | Starts | Ends the connection when |
|---------|--------|--------------------------|
| `headTimeout` | When the connection is accepted, or a kept connection gets the next request's first byte. Bytes arriving do not restart it. | It passes before the head is complete: closed at once if nothing arrived, else 408 |
| `sendIdleTimeout` | When a response or `100 Continue` starts, again whenever the client takes a byte, and when a [streamed](#streamresp) piece goes into an empty send buffer | It passes while the client takes nothing, or while `shutdown()` has not finished |
| `bodyIdleTimeout` | When a routed request's body is to be read (after `100 Continue` is sent, if expected), and again whenever body bytes arrive | It passes with no bytes: 408 |
| `keepAliveIdle` | When a kept connection's response is sent | It passes before the next request's first byte: closed gracefully, nothing sent |
| `SSF_HTTPD_CONFIG_LINGER_TICKS` | When a closing connection's stream has ended | It passes before the client closes |

<a id="example"></a>

## [↑](#ssfhttpd--http11-server) Example

A thermostat with a page at `/`, its state as JSON at `GET /api/state`, a new setpoint by
`PUT /api/setpoint`, and each change pushed to every open page by `GET /api/events`. The page
is a [static file](#static); the API is three [routes](#routing). The host name is
[checked](#hosts), and the page's write is a `PUT` with a JSON body, which no other site's page
can send without a [CORS](#cors) preflight that the device does not answer.

```c
#define TS_STREAMS (2u)                      /* Pages pushed to at once */

static double _tsTempC = 20.0;               /* Latest reading */
static int64_t _tsSetpointC = 21;
static SSFHTTPDReqId_t _tsStreams[TS_STREAMS];   /* SSF_HTTPD_REQ_ID_NONE (0) when free */
static bool _tsIsDue[TS_STREAMS];            /* A change not yet sent to the page */

static const uint8_t _tsIndex[] =
    "<!doctype html><meta charset=utf-8><title>Thermostat</title>\n"
    "<p>Temperature <b id=t>?</b> &deg;C <span id=h></span>\n"
    "<p>Setpoint <input id=s type=number min=5 max=35> <button onclick=put()>Set</button>\n"
    "<script>\n"
    "function show(j){t.textContent=j.temp;s.value=j.setpoint;"
    "h.textContent=j.heat?'heating':'';}\n"
    "new EventSource('/api/events').addEventListener('state',e=>show(JSON.parse(e.data)));\n"
    "function put(){fetch('/api/setpoint',{method:'PUT',"
    "headers:{'Content-Type':'application/json'},body:JSON.stringify({setpoint:+s.value})})"
    ".then(r=>r.ok?r.json().then(show):alert('Setpoint 5..35'));}\n"
    "</script>\n";
static const SSFHTTPDStatic_t _tsFiles[] =
{
    { "/", "text/html; charset=utf-8", _tsIndex, sizeof(_tsIndex) - 1u, false, "\"ts1\"",
      "no-cache", false }
};

/* Writes the state's members: {"temp":20.5,"setpoint":21,"heat":true} */
static bool _TsStateFn(char *js, size_t size, size_t start, size_t *end, void *ctx)
{
    bool comma = false;

    (void)ctx;
    if (!SSFJsonPrintLabel(js, size, start, &start, "temp", &comma)) return false;
    if (!SSFJsonPrintDouble(js, size, start, &start, _tsTempC, SSF_JSON_FLT_FMT_PREC_1, NULL))
    { return false; }
    if (!SSFJsonPrintLabel(js, size, start, &start, "setpoint", &comma)) return false;
    if (!SSFJsonPrintInt(js, size, start, &start, _tsSetpointC, NULL)) return false;
    if (!SSFJsonPrintLabel(js, size, start, &start, "heat", &comma)) return false;
    if (!SSFJsonPrintCString(js, size, start, &start,
                             (_tsTempC < (double)_tsSetpointC) ? "true" : "false", NULL))
    { return false; }
    *end = start;
    return true;
}

/* Writes the state as JSON to js; returns its length */
static size_t _TsState(char *js, size_t jsSize)
{
    size_t len = 0;

    SSF_ASSERT(SSFJsonPrintObject(js, jsSize, 0, &len, _TsStateFn, NULL, NULL));
    return len;
}

/* Sends the state to page i if it is due and there is room; else readyFn retries */
static void _TsPush(uint8_t i)
{
    char js[64];
    size_t len = _TsState(js, sizeof(js));

    if (_tsIsDue[i] && SSFHTTPDSSESend(_tsStreams[i], "state", NULL, (const uint8_t *)js, len))
    { _tsIsDue[i] = false; }
}

static void _TsPushAll(void)
{
    uint8_t i;

    for (i = 0; i < TS_STREAMS; i++) { _tsIsDue[i] = true; _TsPush(i); }
}

static void _TsReady(void *ctx, SSFHTTPDReqId_t id)
{
    uint8_t i;

    (void)ctx;
    for (i = 0; i < TS_STREAMS; i++) { if (_tsStreams[i] == id) _TsPush(i); }
}

static void _TsGetState(void *ctx, SSFHTTPDReq_t *req)
{
    char js[64];
    size_t len = _TsState(js, sizeof(js));

    (void)ctx;
    (void)SSFHTTPDRespond(req, 200u, "application/json", NULL, 0, (const uint8_t *)js, len);
}

static void _TsPutSetpoint(void *ctx, SSFHTTPDReq_t *req)
{
    SSFGPath_t path[SSF_JSON_CONFIG_MAX_IN_DEPTH + 1u];
    const uint8_t *body;
    size_t bodyLen;
    int64_t setpoint;

    SSFHTTPDGetBody(req, &body, &bodyLen);   /* NUL-terminated */
    memset(path, 0, sizeof(path));
    SSF_GPATH_SET_KEY(path[0], "setpoint");
    if ((SSFJsonIsValid((SSFCStrIn_t)body) == false) ||
        (SSFJsonGetInt((SSFCStrIn_t)body, path, &setpoint) == false) || (setpoint < 5) ||
        (setpoint > 35))
    {
        (void)SSFHTTPDRespond(req, 400u, NULL, NULL, 0, NULL, 0);
        return;
    }
    _tsSetpointC = setpoint;
    _TsGetState(ctx, req);                   /* Answer with the new state */
    _TsPushAll();                            /* and tell every page */
}

static void _TsEvents(void *ctx, SSFHTTPDReq_t *req)
{
    uint8_t i;

    (void)ctx;
    for (i = 0; (i < TS_STREAMS) && SSFHTTPDIsReqLive(_tsStreams[i]); i++) { }
    if (i == TS_STREAMS) (void)SSFHTTPDRespond(req, 503u, NULL, NULL, 0, NULL, 0);
    else if (SSFHTTPDSSEBegin(req, NULL, 0, _TsReady, NULL))
    {
        _tsStreams[i] = SSFHTTPDGetReqId(req);
        _tsIsDue[i] = true;
        _TsPush(i);                          /* The state now; changes follow */
    }
    else (void)SSFHTTPDRespond(req, 500u, NULL, NULL, 0, NULL, 0);
}

static const SSFHTTPDRoute_t _tsRoutes[] =
{
    { "GET", "/api/state", _TsGetState, SSF_HTTPD_BODY_NONE, 0, NULL, NULL, NULL },
    { "PUT", "/api/setpoint", _TsPutSetpoint, SSF_HTTPD_BODY_BUFFERED, 64u, NULL, NULL, NULL },
    { "GET", "/api/events", _TsEvents, SSF_HTTPD_BODY_NONE, 0, NULL, NULL, NULL }
};

/* Starts the server on port, as http://thermostat.local or by address */
bool ThermostatStart(uint16_t port)
{
    static const SSFCStrIn_t hosts[] = { "thermostat.local" };
    static SSFNetSockListener_t listener;
    static SSFNetSock_t socks[SSF_HTTPD_CONFIG_MAX_CONNS + 1u];
    static SSFHTTPDOpts_t opts;
    uint32_t i;

    SSFNetSockListenerInit(&listener);
    for (i = 0; i < (SSF_HTTPD_CONFIG_MAX_CONNS + 1u); i++)
    {
        SSFNetSockInit(&socks[i], SSF_NETSOCK_TYPE_TCP);
        opts.children[i] = &socks[i].transport;
    }
    opts.listeners[0] = &listener.listener;
    opts.locals[0].port = port;
    opts.listenerCount = 1u;
    opts.routesOpt = _tsRoutes;
    opts.routeCount = (uint16_t)(sizeof(_tsRoutes) / sizeof(_tsRoutes[0]));
    opts.staticOpt = _tsFiles;
    opts.staticCount = 1u;
    opts.allowedHostsOpt = hosts;
    opts.allowedHostCount = 1u;
    opts.headTimeout = SSF_TICKS_PER_SEC * 10u;
    opts.bodyIdleTimeout = SSF_TICKS_PER_SEC * 10u;
    opts.sendIdleTimeout = SSF_TICKS_PER_SEC * 10u;
    opts.keepAliveIdle = SSF_TICKS_PER_SEC * 5u;
    opts.sseKeepAlive = SSF_TICKS_PER_SEC * 15u;
    SSFHTTPDInit();
    return SSFHTTPDStart(&opts);
}

/* Called by the app with each new sensor reading */
void ThermostatReading(double tempC)
{
    _tsTempC = tempC;
    _TsPushAll();
}
```

The app's loop runs the server and the sensor:

<!-- doccheck: body -->
```c
extern bool ThermostatStart(uint16_t port);
extern void ThermostatReading(double tempC);
SSFPortTick_t wait;

if (ThermostatStart(80u))
{
    for (;;)
    {
        wait = SSF_TICKS_PER_SEC;
        while (SSFHTTPDTask(&wait)) { }
        /* Read the sensor when due and call ThermostatReading(); sleep at most wait ticks */
        break;                               /* (so this example ends) */
    }
    SSFHTTPDStop();
}
SSFHTTPDDeInit();
```

<a id="configuration"></a>

## [↑](#ssfhttpd--http11-server) Configuration

Options are in [`ssfhttpd_opt.h`](../../_opt/ssfhttpd_opt.h).

| Option | Default | Description |
|--------|---------|-------------|
| `SSF_HTTPD_CONFIG_MAX_CONNS` | `6` | Connections at once, 1..64. A browser opens up to 6 to one origin, so fewer can make page loads wait. |
| `SSF_HTTPD_CONFIG_MAX_LISTENERS` | `2` | Listening ports, 1..8 |
| `SSF_HTTPD_CONFIG_RX_BUF_SIZE` | `2048` | Receive buffer per connection, 256..65535: holds the largest request head plus a buffered body |
| `SSF_HTTPD_CONFIG_TX_BUF_SIZE` | `1024` | Send buffer per connection, 512..65535: holds a response head plus a copied body. 512 fits the largest response the server makes itself without CORS; 1024 with it. |
| `SSF_HTTPD_CONFIG_MAX_ROUTE_PARAMS` | `4` | Most `{name}` parameters in one route pattern, 1..16 |
| `SSF_HTTPD_CONFIG_LINGER_TICKS` | `SSF_TICKS_PER_SEC * 2` | Most ticks a closing connection reads after its stream ended, for the client to close first; at least 1 |
| `SSF_HTTPD_CONFIG_POLL_TICKS` | `SSF_TICKS_PER_SEC / 100` | Most ticks between [`Task`](#ssfhttpdtask) calls while running, at least 1 |
| `SSF_HTTPD_CONFIG_ENABLE_CORS` | `1` | 1 to support `corsOpt` ([CORS](#cors)); needs `TX_BUF_SIZE` of at least 1024. 0 leaves the code out and requires `corsOpt` `NULL`. |
| `SSF_HTTPD_CONFIG_ENABLE_SSE` | `1` | 1 for [Server-Sent Events](#sse). 0 leaves the code and the `SSE` functions out and requires `sseKeepAlive` 0. |
| `SSF_HTTPD_CONFIG_ENABLE_STATIC` | `1` | 1 for [static content](#static). 0 leaves the code out and requires `staticOpt`, `staticCount` and `staticAuthFnOpt` `NULL` or 0. |
| `SSF_HTTPD_CONFIG_ENABLE_HEAP` | `0` | 1 to hold the connection slots in one `SSF_MALLOC` block from the first [`Start`](#ssfhttpdstart) to [`DeInit`](#ssfhttpddeinit), instead of in static memory |

<a id="resources"></a>

## [↑](#ssfhttpd--http11-server) Resources

Cortex-M4, arm-none-eabi-gcc `-Os`; how the ranges are measured: [README](../../README.md#interfaces). Flash counts this module only; the modules under [Dependencies](#dependencies) add their own.

| Flash | Static RAM | Peak Stack | Heap |
|-------|------------|------------|------|
| 11.5–16.4 KB | 2.1 KB–8.1 MB | 760 B–1.1 KB | — |

- **Flash:** 16.2 KB with the defaults; 11.5 KB with CORS, SSE and static content compiled out.
- **Static RAM:** about 670 B plus, per slot, `RX_BUF_SIZE` + `TX_BUF_SIZE` + 700 B (the
  parsed head, `SSF_HTTP_CONFIG_MAX_FIELDS` × 8 B, and the chunked decoder): 23 KB with the
  defaults, 2.1 KB with 1 slot and the smallest buffers, 8.1 MB with 64 slots of 64 KB buffers.
- **Heap:** none by default. With `SSF_HTTPD_CONFIG_ENABLE_HEAP` 1 the per-slot memory above is
  one heap block instead of static RAM.
- **Peak Stack:** [`SSFHTTPDTask()`](#ssfhttpdtask); 808 B with CORS, SSE and static content
  compiled out, 760 B with one slot and the smallest buffers too. Callbacks and the transport
  run on top of up to 1,008 B (`unixNowFnOpt`; handlers up to 856 B, `doneFnOpt` 912 B). A
  server call made inside a callback, such as [`Respond`](#ssfhttpdrespond), adds up to 328 B.

<a id="api-summary"></a>

## [↑](#ssfhttpd--http11-server) API Summary

<a id="functions"></a>

### Functions

| Function | Description |
|---|---|
| [`void SSFHTTPDInit()`](#ssfhttpdinit) | Initialize the module |
| [`void SSFHTTPDDeInit()`](#ssfhttpddeinit) | Stop the server and deinitialize |
| [`bool SSFHTTPDStart(opts)`](#ssfhttpdstart) | Start listening |
| [`void SSFHTTPDStop()`](#ssfhttpdstop) | Close every connection and listener |
| [`bool SSFHTTPDTask(nextTimeoutInOutOpt)`](#ssfhttpdtask) | Run the server |
| [`bool SSFHTTPDRespond(req, status, contentTypeOpt, fieldsOpt, fieldCount, bodyOpt, bodyLen)`](#ssfhttpdrespond) | Send a whole response |
| [`bool SSFHTTPDRespondStream(req, status, contentTypeOpt, fieldsOpt, fieldCount, bodyLen, bodyOutFn, ctxOpt)`](#ssfhttpdrespondstream) | Send a response whose body the app gives in pieces |
| [`bool SSFHTTPDSSEBegin(req, fieldsOpt, fieldCount, readyFnOpt, ctxOpt)`](#ssfhttpdssebegin) | Start a Server-Sent Events stream |
| [`bool SSFHTTPDSSESend(id, eventOpt, idOpt, dataOpt, dataLen)`](#ssfhttpdssesend) | Queue one event |
| [`bool SSFHTTPDSSEEnd(id)`](#ssfhttpdsseend) | End a stream |
| [`uint8_t SSFHTTPDConnCount()`](#ssfhttpdconncount) | Open connections |
| [`SSFHTTPDReqId_t SSFHTTPDGetReqId(req)`](#ssfhttpdgetreqid) | Request id |
| [`bool SSFHTTPDIsReqLive(id)`](#ssfhttpdisreqlive) | Has the request not ended? |
| [`SSFCStrIn_t SSFHTTPDGetMethod(req)`](#ssfhttpdgetmethod) | Request method |
| [`void SSFHTTPDGetPath(req, pathOut, pathLenOut)`](#ssfhttpdgetpath) | Raw path |
| [`bool SSFHTTPDGetQuery(req, queryOut, queryLenOut)`](#ssfhttpdgetquery) | Raw query |
| [`bool SSFHTTPDPathParam(req, nameStr, valueStrOut, valueStrSize, valueLenOutOpt)`](#ssfhttpdpathparam) | Decoded path parameter |
| [`bool SSFHTTPDQueryParam(req, nameStr, valueStrOut, valueStrSize, valueLenOutOpt)`](#ssfhttpdqueryparam) | Decoded query parameter |
| [`bool SSFHTTPDFindField(req, nameStr, indexInOut, valueOut, valueLenOut)`](#ssfhttpdfindfield) | Request field |
| [`void SSFHTTPDGetBody(req, bodyOut, bodyLenOut)`](#ssfhttpdgetbody) | Request body |
| [`bool SSFHTTPDBasicCredentials(req, userStrOut, userStrSize, passStrOut, passStrSize)`](#ssfhttpdbasiccredentials) | Basic user and password |
| [`bool SSFHTTPDBearerToken(req, tokenStrOut, tokenStrSize)`](#ssfhttpdbearertoken) | Bearer token |
| [`void SSFHTTPDGetPeer(req, peerOut)`](#ssfhttpdgetpeer) | Client address |
| [`uint8_t SSFHTTPDGetListener(req)`](#ssfhttpdgetlistener) | Listener that accepted it |
| [`SSFNetTransport_t *SSFHTTPDGetTransport(req)`](#ssfhttpdgettransport) | Child transport it arrived on |
| [`bool SSFHTTPDIsRunning()`](#ssfhttpdisrunning) | Is the server started |
| [`void SSFHTTPDGetLocal(index, localOut)`](#ssfhttpdgetlocal) | Where a listener listens |

<a id="definitions"></a>

### Definitions

| Symbol | Kind | Description |
|--------|------|-------------|
| `SSF_HTTPD_SERVER_NAME_MAX_LEN` | Constant | `64` — longest `serverNameOpt` |
| `SSF_HTTPD_ALLOW_MAX_LEN` | Constant | `128` — longest `Allow` list of every route method |
| `SSF_HTTPD_CHALLENGE_MAX_LEN` | Constant | `128` — longest `authChallengeOpt` |
| `SSF_HTTPD_ORIGIN_MAX_LEN` | Constant | `64` — longest allowed origin |
| `SSF_HTTPD_CORS_LIST_MAX_LEN` | Constant | `128` — longest `allowHeadersOpt`, `exposeHeadersOpt` |
| `SSF_HTTPD_HOST_MAX_LEN` | Constant | `253` — longest `allowedHostsOpt` name |
| `SSF_HTTPD_STATIC_PATH_MAX_LEN` | Constant | `128` — longest static file `path` |
| `SSF_HTTPD_STATIC_VALUE_MAX_LEN` | Constant | `64` — longest static `contentType`, `etagOpt`, `cacheControlOpt` |
| `SSFHTTPDStatic_t` | Struct | One [static file](#static); see [`Start`](#ssfhttpdstart) |
| `SSFHTTPDCORS_t` | Struct | [CORS](#cors) policy; see [`Start`](#ssfhttpdstart) |
| `SSF_HTTPD_LEN_UNKNOWN` | Constant | `UINT64_MAX` — [`RespondStream`](#ssfhttpdrespondstream) `bodyLen` not known |
| `SSFHTTPDOpts_t` | Struct | Server options; see [`Start`](#ssfhttpdstart) |
| `SSFHTTPDRoute_t` | Struct | One route; see [`Start`](#ssfhttpdstart) |
| `SSFHTTPDUnixNowFn_t` | Callback | `bool (*)(SSFPortTick_t *unixSysOutOpt)`: the Unix time in ticks; `false` if the clock is not set |
| `SSFHTTPDReqId_t` | `uint32_t` | Names a request after its handler returns; `SSF_HTTPD_REQ_ID_NONE` (0) is never one |
| `SSFHTTPDDone_t` | Enum | How a request ended; see [Design](#design) |
| `SSFHTTPDDoneFn_t` | Callback | `void (*)(void *ctx, SSFHTTPDReqId_t id, SSFHTTPDDone_t result)`: request `id` ended with `result`; the id is no longer live |
| `SSFHTTPDBodyMode_t` | Enum | `SSF_HTTPD_BODY_NONE`, `_BUFFERED`, `_STREAMED` |
| `SSFHTTPDReq_t` | Opaque struct | A request, as handlers receive it |
| `SSFHTTPDHandlerFn_t` | Callback | `void (*)(void *ctx, SSFHTTPDReq_t *req)`: handles a request; must start a response before it returns |
| `SSFHTTPDAuthFn_t` | Callback | `bool (*)(void *ctx, SSFHTTPDReq_t *req)`: checks credentials before any body is read; `false` answers 401; see [Authentication](#auth) |
| `SSFHTTPDBodyInFn_t` | Callback | `bool (*)(void *ctx, SSFHTTPDReq_t *req, const uint8_t *data, size_t dataLen, size_t *takenOut, bool isEnd)`: body bytes of a `STREAMED` route; see [Streamed Bodies](#streamed) |
| `SSFHTTPDBodyOutFn_t` | Callback | `bool (*)(void *ctx, SSFHTTPDReqId_t id, uint8_t *bufOut, size_t bufSize, size_t *lenOut, bool *isEndOut)`: the next response body bytes; see [Streamed Responses](#streamresp) |
| `SSFHTTPDSSEReadyFn_t` | Callback | `void (*)(void *ctx, SSFHTTPDReqId_t id)`: stream `id`'s send buffer is sent after `SSESend` returned `false`; see [Server-Sent Events](#sse) |

<a id="function-reference"></a>

## [↑](#ssfhttpd--http11-server) Function Reference

<a id="ssfhttpdinit"></a>

### [↑](#functions) [`void SSFHTTPDInit()`](#functions)

```c
void SSFHTTPDInit(void);
```

Initializes the module. It must not already be initialized.

---

<a id="ssfhttpddeinit"></a>

### [↑](#functions) [`void SSFHTTPDDeInit()`](#functions)

```c
void SSFHTTPDDeInit(void);
```

Stops the server if it is running (see [`Stop`](#ssfhttpdstop)) and deinitializes the module.
With `SSF_HTTPD_CONFIG_ENABLE_HEAP` 1 it also zeroes and frees the connection slots. Not from a
handler or `doneFnOpt`.

---

<a id="ssfhttpdstart"></a>

### [↑](#functions) [`bool SSFHTTPDStart()`](#functions)

```c
bool SSFHTTPDStart(const SSFHTTPDOpts_t *opts);
```

Copies `opts` and calls `listen()` on each listener, in order, with its `locals` entry and
`backlog`. If a listener fails, the ones already listening are closed. With
`SSF_HTTPD_CONFIG_ENABLE_HEAP` 1 the first call allocates the connection slots.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `opts` | in | `const SSFHTTPDOpts_t *` | Options, below. Copied; the listeners, children, routes and strings they point to must outlive [`Stop`](#ssfhttpdstop). Non-`NULL`. |

| `SSFHTTPDOpts_t` field | Description |
|-------|-------------|
| `listeners[]` | The first `listenerCount` are used, each non-`NULL` and distinct |
| `locals[]` | Address of each listener; IP 0.0.0.0 for every local address, port 0 to let the stack choose (see [`GetLocal`](#ssfhttpdgetlocal)) |
| `listenerCount` | 1..`SSF_HTTPD_CONFIG_MAX_LISTENERS` |
| `backlog` | Pending connections each listener holds; 0 for the stack's default |
| `children[]` | `SSF_HTTPD_CONFIG_MAX_CONNS + 1` idle transports, non-`NULL`, distinct, of the listeners' kind (a TCP `SSFNetSock_t` for an `SSFNetSockListener_t`). The extra one is the spare used for [eviction](#design). |
| `routesOpt`, `routeCount` | The routes; `routesOpt` may be `NULL` only if `routeCount` is 0 |
| `staticOpt`, `staticCount` | The [static files](#static), tried after the routes; `staticOpt` may be `NULL` only if `staticCount` is 0. A path has at most one plain and one gzip file. Must be `NULL` and 0 if `SSF_HTTPD_CONFIG_ENABLE_STATIC` is 0. |
| `staticAuthFnOpt`, `staticAuthCtxOpt` | [Credential check](#auth) for `isAuth` files; required if any file has `isAuth`, else may be `NULL` |
| `fallbackFnOpt`, `fallbackCtxOpt` | Handler for requests no route matches; `NULL` to answer 404 or 405 |
| `unixNowFnOpt` | Gives the Unix time in ticks, `false` if the clock is not set; `NULL` for no `Date` field. [`SSFRTCGetUnixNow`](../_time/ssfrtc.md) fits. |
| `authChallengeOpt` | `WWW-Authenticate` value of a [401](#auth), such as `Basic realm="device", charset="UTF-8"`: 1..`SSF_HTTPD_CHALLENGE_MAX_LEN` (128) characters `' '`..`'~'` and tabs, no space or tab at either end. Required if any route has `authFnOpt` or any static file `isAuth`; else may be `NULL`. |
| `corsOpt` | [CORS](#cors) policy; `NULL` for none (same-origin pages only). Must be `NULL` if `SSF_HTTPD_CONFIG_ENABLE_CORS` is 0. |
| `allowedHostsOpt`, `allowedHostCount` | [Allowed host](#hosts) names, 1..255; any other names get 421. `NULL` and 0 take any host. |
| `serverNameOpt` | `Server` field value: 1..`SSF_HTTPD_SERVER_NAME_MAX_LEN` (64) characters `' '`..`'~'`, not starting or ending with a space; `NULL` for none |
| `headTimeout` | `> 0`. Ticks from a connection's acceptance to a complete request head (see [Errors and Timeouts](#errors)) |
| `bodyIdleTimeout` | `> 0`. Most ticks between request body bytes |
| `sendIdleTimeout` | `> 0`. Most ticks the client may take no response bytes, or the stream may take to end |
| `keepAliveIdle` | Ticks a connection is kept waiting for its next request; 0 to close after each response |
| `sseKeepAlive` | Ticks an [SSE stream](#sse) may send nothing before a `:` comment goes out, such as 15 s; 0 for none. Must be 0 if `SSF_HTTPD_CONFIG_ENABLE_SSE` is 0. |
| `maxRequestsPerConn` | Requests a connection serves; the last says `Connection: close`. 0 for no limit. |
| `doneFnOpt`, `doneCtxOpt` | Told how each request given to a handler ended; `NULL` for not told |

| `SSFHTTPDCORS_t` field | Description |
|-------|-------------|
| `allowedOrigins`, `allowedOriginCount` | 1..254 origins, each 1..`SSF_HTTPD_ORIGIN_MAX_LEN` (64) characters `'!'`..`'~'`, not ending in `/`, and not `*` |
| `allowCredentials` | Send `Access-Control-Allow-Credentials: true`, so pages may send cookies or `Authorization` |
| `allowHeadersOpt` | Preflight `Access-Control-Allow-Headers`, such as `"Content-Type, Authorization"`: 1..`SSF_HTTPD_CORS_LIST_MAX_LEN` (128) characters of a field value; `NULL` for none |
| `exposeHeadersOpt` | `Access-Control-Expose-Headers`: response fields a page may read beyond the safelisted ones; limits as above; `NULL` for none |
| `maxAgeSec` | Preflight `Access-Control-Max-Age`, seconds a browser may reuse it; 0 for none (browsers then use 5 s) |

| `SSFHTTPDStatic_t` field | Description |
|-------|-------------|
| `path` | Exact path, such as `/` or `/app.js`: 1..128 characters `'!'`..`'~'` starting with `/`, without `?`, `#` or dot segments |
| `contentType` | `Content-Type`, such as `text/html; charset=utf-8`: 1..64 characters of a field value |
| `data`, `dataLen` | The bytes sent, gzip-coded if `isGzip`; `data` may be `NULL` only if `dataLen` is 0 |
| `isGzip` | Sent with `Content-Encoding: gzip`, only to clients that take gzip |
| `etagOpt` | `ETag`, an entity tag such as `"v3"` or `W/"v3"` of 2..64 characters, for 304 and 412 answers; `NULL` for none |
| `cacheControlOpt` | `Cache-Control`, 1..64 characters of a field value; `NULL` for none |
| `isAuth` | Served only if `staticAuthFnOpt` accepts the request; the same for a path's files |

| `SSFHTTPDRoute_t` field | Description |
|-------|-------------|
| `methodOpt` | Method token, compared exactly (`"GET"`), not `"CONNECT"`; `NULL` for any method, even one not standard |
| `pattern` | [`SSFMatchPath`](../_codec/ssfmatch.md) pattern starting with `/`, such as `/api/led/{id}`, with at most `SSF_HTTPD_CONFIG_MAX_ROUTE_PARAMS` parameters |
| `handler` | Non-`NULL` |
| `bodyMode` | `SSF_HTTPD_BODY_NONE`, `_BUFFERED` or [`_STREAMED`](#streamed) |
| `maxBodyLen` | Largest body; 0 for the receive buffer's room (`BUFFERED`) or no limit (`STREAMED`); see [Request Bodies](#bodies) |
| `authFnOpt` | [Credential check](#auth) before any body is read, or `NULL` |
| `bodyInFnOpt` | Required for `STREAMED`, `NULL` otherwise |
| `ctxOpt` | Passed to `handler`, `authFnOpt` and `bodyInFnOpt` |

**Returns:** `true` if every listener is listening; `false` if one failed, or if there was no
memory for the connection slots (`SSF_HTTPD_CONFIG_ENABLE_HEAP` 1), with none left listening. Starting a server that is running is a contract violation.

**Example:**

<!-- doccheck: body -->
```c
static SSFNetSockListener_t listener;
static SSFNetSock_t socks[SSF_HTTPD_CONFIG_MAX_CONNS + 1u];
static SSFHTTPDOpts_t opts;
uint32_t i;

SSFNetSockListenerInit(&listener);
for (i = 0; i < (SSF_HTTPD_CONFIG_MAX_CONNS + 1u); i++)
{
    SSFNetSockInit(&socks[i], SSF_NETSOCK_TYPE_TCP);
    opts.children[i] = &socks[i].transport;
}
opts.listeners[0] = &listener.listener;
opts.locals[0].port = 8080;                    /* ip 0.0.0.0: every local address */
opts.listenerCount = 1;
opts.headTimeout = SSF_TICKS_PER_SEC * 10u;
opts.bodyIdleTimeout = SSF_TICKS_PER_SEC * 10u;
opts.sendIdleTimeout = SSF_TICKS_PER_SEC * 10u;
opts.keepAliveIdle = SSF_TICKS_PER_SEC * 5u;

SSFHTTPDInit();
if (SSFHTTPDStart(&opts))
{
    /* listening on port 8080 */
    SSFHTTPDStop();
}
SSFHTTPDDeInit();
```

---

<a id="ssfhttpdstop"></a>

### [↑](#functions) [`void SSFHTTPDStop()`](#functions)

```c
void SSFHTTPDStop(void);
```

Closes every connection at once, then every listener; requests still being answered end with
`SSF_HTTPD_DONE_STOPPED`. Does nothing if the server is not running. Not from a handler or
`doneFnOpt`.

---

<a id="ssfhttpdtask"></a>

### [↑](#functions) [`bool SSFHTTPDTask()`](#functions)

```c
bool SSFHTTPDTask(SSFPortTick_t *nextTimeoutInOutOpt);
```

Runs the server: gives each connection at most one receive, send or shutdown step, checks its
timeout, then accepts at most one pending connection per listener into a free slot. Call it
from the app's loop, not from a handler or `doneFnOpt`. Does nothing if the server is not
running.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `nextTimeoutInOutOpt` | in-out | `SSFPortTick_t *` | If not `NULL`: set it to the longest the app could wait first, and `Task` lowers it to `SSF_HTTPD_CONFIG_POLL_TICKS` while the server runs. It is never raised. |

**Returns:** `true` if more work is ready now (call again without waiting), else `false`.

**Example:**

<!-- doccheck: body -->
```c
SSFPortTick_t wait = SSF_TICKS_PER_SEC;

SSFHTTPDInit();
/* ... SSFHTTPDStart() as above ... */
while (SSFHTTPDTask(&wait)) { }
/* sleep or wait on other events for at most wait ticks, then call SSFHTTPDTask() again */
SSFHTTPDDeInit();
```

---

<a id="ssfhttpdconncount"></a>

### [↑](#functions) [`uint8_t SSFHTTPDConnCount()`](#functions)

```c
uint8_t SSFHTTPDConnCount(void);
```

**Returns:** the number of open connections, 0..`SSF_HTTPD_CONFIG_MAX_CONNS`; 0 when the
server is not running.

---

<a id="ssfhttpdisrunning"></a>

### [↑](#functions) [`bool SSFHTTPDIsRunning()`](#functions)

```c
bool SSFHTTPDIsRunning(void);
```

**Returns:** `true` between a successful [`Start`](#ssfhttpdstart) and [`Stop`](#ssfhttpdstop).

---

<a id="ssfhttpdgetlocal"></a>

### [↑](#functions) [`void SSFHTTPDGetLocal()`](#functions)

```c
void SSFHTTPDGetLocal(uint8_t index, SSFNetAddr_t *localOut);
```

Gives the address a listener is listening at, including the port the stack chose for port 0.
The server must be running.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `index` | in | `uint8_t` | Listener index, `< listenerCount` |
| `localOut` | out | `SSFNetAddr_t *` | The address. Non-`NULL`. |

---

<a id="ssfhttpdrespond"></a>

### [↑](#functions) [`bool SSFHTTPDRespond()`](#functions)

```c
bool SSFHTTPDRespond(SSFHTTPDReq_t *req, uint16_t status, SSFCStrIn_t contentTypeOpt,
                     const SSFHTTPHdrField_t *fieldsOpt, uint16_t fieldCount,
                     const uint8_t *bodyOpt, size_t bodyLen);
```

Builds a whole response in the connection's send buffer, copying the body, and starts sending
it after the handler returns. The head is the status line with the standard reason phrase,
`Date`, `Server`, `Connection` as [keep-alive](#design) needs, `Content-Type`, the app's
fields in order, then `Content-Length` (none for 204 and 304). A HEAD request gets the same
head, with the body's length, and no body. Call it from the handler; the request accessors,
except [`GetReqId`](#ssfhttpdgetreqid), are refused after it. Some statuses need a field from
you (RFC 9110 15): 401 `WWW-Authenticate`, 405 `Allow`, 206 `Content-Range`.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `req` | in | `SSFHTTPDReq_t *` | The running handler's request. Non-`NULL`. |
| `status` | in | `uint16_t` | 200..599, not 426 (the server has no protocol to upgrade to) |
| `contentTypeOpt` | in | `SSFCStrIn_t` | `Content-Type` value, such as `"application/json"`; `NULL` for none |
| `fieldsOpt` | in | `const SSFHTTPHdrField_t *` | More fields: each name a token and not one the server writes (`Content-Length`, `Transfer-Encoding`, `Connection`, `Keep-Alive`, `Date`, `Server`, `Content-Type`, `Upgrade`, case ignored); each value `' '`..`'~'` and tabs, no space or tab at either end, may be `""`. May be `NULL` if `fieldCount` is 0. |
| `fieldCount` | in | `uint16_t` | Fields in `fieldsOpt` |
| `bodyOpt` | in | `const uint8_t *` | Body, copied. May be `NULL` if `bodyLen` is 0. |
| `bodyLen` | in | `size_t` | Body length; 0 for 204, 205 and 304 |

**Returns:** `true` if the response is queued; `false`, with nothing queued, if the request
already has a response, or if the head and body do not fit `SSF_HTTPD_CONFIG_TX_BUF_SIZE`. In
the second case the handler may respond again; if it returns without a response the request
is answered 500.

**Example:**

<!-- doccheck: body -->
```c
/* A handler for { "GET", "/api/led/{id}", ... } */
SSFHTTPDReq_t *req = NULL;     /* the handler's req */
static const SSFHTTPHdrField_t noStore[] = { { "Cache-Control", "no-store" } };
static const char json[] = "{\"on\":true}";

if ((req != NULL) &&
    (SSFHTTPDRespond(req, 200u, "application/json", noStore, 1u, (const uint8_t *)json,
                     sizeof(json) - 1u) == false))
{
    /* did not fit: stream it with SSFHTTPDRespondStream(), or return and it gets 500 */
}
```

---

<a id="ssfhttpdrespondstream"></a>

### [↑](#functions) [`bool SSFHTTPDRespondStream()`](#functions)

```c
bool SSFHTTPDRespondStream(SSFHTTPDReq_t *req, uint16_t status, SSFCStrIn_t contentTypeOpt,
                           const SSFHTTPHdrField_t *fieldsOpt, uint16_t fieldCount,
                           uint64_t bodyLen, SSFHTTPDBodyOutFn_t bodyOutFn, void *ctxOpt);
```

Queues a response head like [`Respond`](#ssfhttpdrespond), framed for `bodyLen`, whose body
`bodyOutFn` gives on later [`Task`](#ssfhttpdtask) calls; see
[Streamed Responses](#streamresp). Call it from the handler, or from a `STREAMED` route's
`bodyInFnOpt`; the request accessors, except [`GetReqId`](#ssfhttpdgetreqid), are refused
after it.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `req` | in | `SSFHTTPDReq_t *` | The running handler's request. Non-`NULL`. |
| `status` | in | `uint16_t` | As for `Respond`, but not 204, 205 or 304 (they have no body; use `Respond`) |
| `contentTypeOpt` | in | `SSFCStrIn_t` | `Content-Type` value; `NULL` for none |
| `fieldsOpt` | in | `const SSFHTTPHdrField_t *` | More fields, as for `Respond`. May be `NULL` if `fieldCount` is 0. |
| `fieldCount` | in | `uint16_t` | Fields in `fieldsOpt` |
| `bodyLen` | in | `uint64_t` | Body length, or `SSF_HTTPD_LEN_UNKNOWN` |
| `bodyOutFn` | in | `SSFHTTPDBodyOutFn_t` | Gives the body. Non-`NULL`. |
| `ctxOpt` | in | `void *` | Passed to `bodyOutFn` |

**Returns:** `true` if the response is started; `false`, with nothing queued, if the request
already has a response, or if the head does not fit `SSF_HTTPD_CONFIG_TX_BUF_SIZE`; then the
handler may respond again.

**Example:**

<!-- doccheck: body -->
```c
/* In a handler: 4000 bytes, given by a bodyOutFn such as _LogOut in Streamed Responses */
SSFHTTPDReq_t *req = NULL;     /* the handler's req */
SSFHTTPDBodyOutFn_t logOut = NULL;

if ((req != NULL) && (logOut != NULL) &&
    (SSFHTTPDRespondStream(req, 200u, "text/plain", NULL, 0, 4000u, logOut, NULL) == false))
{
    /* the head did not fit */
}
```

---

<a id="ssfhttpdssebegin"></a>

### [↑](#functions) [`bool SSFHTTPDSSEBegin()`](#functions)

```c
bool SSFHTTPDSSEBegin(SSFHTTPDReq_t *req, const SSFHTTPHdrField_t *fieldsOpt,
                      uint16_t fieldCount, SSFHTTPDSSEReadyFn_t readyFnOpt, void *ctxOpt);
```

Queues the head of a [Server-Sent Events](#sse) stream: `200`, `Content-Type:
text/event-stream`, `Cache-Control: no-cache`, `Connection: close`, and chunked framing to
HTTP/1.1. The request stays live, and accepts [`SSESend`](#ssfhttpdssesend), until the stream
ends. Call it from the handler, or from a `STREAMED` route's `bodyInFnOpt`; the request
accessors, except [`GetReqId`](#ssfhttpdgetreqid), are refused after it. Only with
`SSF_HTTPD_CONFIG_ENABLE_SSE` 1.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `req` | in | `SSFHTTPDReq_t *` | The running handler's request. Non-`NULL`. |
| `fieldsOpt` | in | `const SSFHTTPHdrField_t *` | More fields, as for [`Respond`](#ssfhttpdrespond), and not `Cache-Control`. May be `NULL` if `fieldCount` is 0. |
| `fieldCount` | in | `uint16_t` | Fields in `fieldsOpt` |
| `readyFnOpt` | in | `SSFHTTPDSSEReadyFn_t` | Called once the send buffer is sent after `SSESend` returned `false`; `NULL` for not called |
| `ctxOpt` | in | `void *` | Passed to `readyFnOpt` |

**Returns:** `true` if the stream is started; `false`, with nothing queued, if the request
already has a response, or if the head does not fit `SSF_HTTPD_CONFIG_TX_BUF_SIZE` with 5
bytes to spare for the stream's end; then the handler may respond again.

**Example:**

<!-- doccheck: body -->
```c
/* In a handler */
SSFHTTPDReq_t *req = NULL;     /* the handler's req */
SSFHTTPDReqId_t streamId = SSF_HTTPD_REQ_ID_NONE;

if ((req != NULL) && SSFHTTPDSSEBegin(req, NULL, 0, NULL, NULL))
{
    streamId = SSFHTTPDGetReqId(req);  /* keep it for SSFHTTPDSSESend() */
}
```

---

<a id="ssfhttpdssesend"></a>

### [↑](#functions) [`bool SSFHTTPDSSESend()`](#functions)

```c
bool SSFHTTPDSSESend(SSFHTTPDReqId_t id, SSFCStrIn_t eventOpt, SSFCStrIn_t idOpt,
                     const uint8_t *dataOpt, size_t dataLen);
```

Queues one event on stream `id`, whole, as `event:`, `id:` and one `data:` field per line of
the data, then a blank line ([SSE](#sse)). It is sent on later [`Task`](#ssfhttpdtask) calls.
Call it from the app, or from a server callback: the stream's handler after `SSEBegin`,
`readyFnOpt`, another handler or `doneFnOpt`. Only with `SSF_HTTPD_CONFIG_ENABLE_SSE` 1.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `id` | in | `SSFHTTPDReqId_t` | The stream's request id, from [`GetReqId`](#ssfhttpdgetreqid). Any value is allowed. |
| `eventOpt` | in | `SSFCStrIn_t` | Event type, dispatched to `addEventListener(type)`: no CR or LF. `NULL` or `""` for `message`. |
| `idOpt` | in | `SSFCStrIn_t` | Event id, which the page sends back as `Last-Event-ID` when it reconnects: no CR or LF. `""` clears it; `NULL` leaves it. |
| `dataOpt` | in | `const uint8_t *` | Event data, UTF-8. May be `NULL` if `dataLen` is 0. |
| `dataLen` | in | `size_t` | Bytes of `dataOpt`; 0 sends an event with empty data |

**Returns:** `true` if the event is queued; `false`, with nothing queued, if `id` is not an
open stream (ended, ended by `SSEEnd`, a HEAD request, or not a stream), or if the send
buffer lacks room. Then `readyFnOpt` is called once the buffer is sent, unless the event is
too large to fit even an empty buffer.

**Example:**

<!-- doccheck: body -->
```c
SSFHTTPDReqId_t streamId = SSF_HTTPD_REQ_ID_NONE;   /* from SSFHTTPDGetReqId() */
static const char json[] = "{\"t\":21.5}";

if (SSFHTTPDSSESend(streamId, "reading", NULL, (const uint8_t *)json, sizeof(json) - 1u) ==
    false)
{
    /* no stream, or no room yet */
}
```

---

<a id="ssfhttpdsseend"></a>

### [↑](#functions) [`bool SSFHTTPDSSEEnd()`](#functions)

```c
bool SSFHTTPDSSEEnd(SSFHTTPDReqId_t id);
```

Ends stream `id` once the events queued are sent: the request then ends
`SSF_HTTPD_DONE_SENT` and the connection closes. `SSESend` refuses the stream from the call
on. A page's `EventSource` reconnects after its retry delay unless the page closes it. Only
with `SSF_HTTPD_CONFIG_ENABLE_SSE` 1.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `id` | in | `SSFHTTPDReqId_t` | The stream's request id. Any value is allowed. |

**Returns:** `true` if the stream is ending; `false` if `id` is not an open stream, or
`SSEEnd` was called for it already.

**Example:**

<!-- doccheck: body -->
```c
SSFHTTPDReqId_t streamId = SSF_HTTPD_REQ_ID_NONE;   /* from SSFHTTPDGetReqId() */

(void)SSFHTTPDSSEEnd(streamId);
```

---

<a id="ssfhttpdgetreqid"></a>

### [↑](#functions) [`SSFHTTPDReqId_t SSFHTTPDGetReqId()`](#functions)

```c
SSFHTTPDReqId_t SSFHTTPDGetReqId(const SSFHTTPDReq_t *req);
```

Returns the request's id, which names it after the handler returns (see [Design](#design)).
Valid from the handler also after it responds.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `req` | in | `const SSFHTTPDReq_t *` | The running handler's request. Non-`NULL`. |

**Returns:** the id, never `SSF_HTTPD_REQ_ID_NONE`.

**Example:**

<!-- doccheck: body -->
```c
/* In a handler */
SSFHTTPDReq_t *req = NULL;     /* the handler's req */
static SSFHTTPDReqId_t lastId = SSF_HTTPD_REQ_ID_NONE;

if (req != NULL) lastId = SSFHTTPDGetReqId(req);
/* doneFnOpt is later called with lastId */
```

---

<a id="ssfhttpdisreqlive"></a>

### [↑](#functions) [`bool SSFHTTPDIsReqLive()`](#functions)

```c
bool SSFHTTPDIsReqLive(SSFHTTPDReqId_t id);
```

Checks whether a request has not ended: true from its handler call until `doneFnOpt` would
report its result, also when `doneFnOpt` is `NULL`. Safe with any id while the module is
initialized.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `id` | in | `SSFHTTPDReqId_t` | A request id, or any value |

**Returns:** `true` if the request is live; `false` for an ended, unknown or
`SSF_HTTPD_REQ_ID_NONE` id.

**Example:**

<!-- doccheck: body -->
```c
SSFHTTPDReqId_t id = SSF_HTTPD_REQ_ID_NONE;     /* from SSFHTTPDGetReqId() */

SSFHTTPDInit();
if (SSFHTTPDIsReqLive(id) == false)
{
    /* nothing more can be sent for it */
}
SSFHTTPDDeInit();
```

---

<a id="ssfhttpdgetmethod"></a>

### [↑](#functions) [`SSFCStrIn_t SSFHTTPDGetMethod()`](#functions)

```c
SSFCStrIn_t SSFHTTPDGetMethod(const SSFHTTPDReq_t *req);
```

The request accessors below take the handle a handler received, and only while that handler
runs; any other pointer is a contract violation.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `req` | in | `const SSFHTTPDReq_t *` | The handler's request. Non-`NULL`. |

**Returns:** the method, NUL-terminated, such as `"GET"`.

---

<a id="ssfhttpdgetpath"></a>

### [↑](#functions) [`void SSFHTTPDGetPath()`](#functions)

```c
void SSFHTTPDGetPath(const SSFHTTPDReq_t *req, const char **pathOut, size_t *pathLenOut);
```

Gives the path as received: from `/` up to `?`, `#` or the end, still percent-encoded and not
NUL-terminated. For an absolute-form target it is the part after the host, or `"/"`.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `req` | in | `const SSFHTTPDReq_t *` | The handler's request. Non-`NULL`. |
| `pathOut` | out | `const char **` | The path. Non-`NULL`. |
| `pathLenOut` | out | `size_t *` | Its length, at least 1. Non-`NULL`. |

---

<a id="ssfhttpdgetquery"></a>

### [↑](#functions) [`bool SSFHTTPDGetQuery()`](#functions)

```c
bool SSFHTTPDGetQuery(const SSFHTTPDReq_t *req, const char **queryOut, size_t *queryLenOut);
```

Gives the query as received: everything after the first `?` (a `#` and what follows it are
kept), still encoded. It is NUL-terminated.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `req` | in | `const SSFHTTPDReq_t *` | The handler's request. Non-`NULL`. |
| `queryOut` | out | `const char **` | The query; `""` if none. Non-`NULL`. |
| `queryLenOut` | out | `size_t *` | Its length; 0 if none or empty. Non-`NULL`. |

**Returns:** `true` if the target has a `?`, even with nothing after it.

---

<a id="ssfhttpdpathparam"></a>

### [↑](#functions) [`bool SSFHTTPDPathParam()`](#functions)

```c
bool SSFHTTPDPathParam(const SSFHTTPDReq_t *req, SSFCStrIn_t nameStr, SSFCStrOut_t valueStrOut,
                       size_t valueStrSize, size_t *valueLenOutOpt);
```

Copies the value of the route pattern's `{nameStr}` parameter, percent-decoded (`+` is kept).
The value is untrusted: `%2F` decodes to `/` and `..` is passed as is.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `req` | in | `const SSFHTTPDReq_t *` | The handler's request. Non-`NULL`. |
| `nameStr` | in | `SSFCStrIn_t` | Parameter name, as in the pattern without braces. Non-`NULL`. |
| `valueStrOut` | out | `SSFCStrOut_t` | The value, NUL-terminated; `""` on `false`. Non-`NULL`. |
| `valueStrSize` | in | `size_t` | Size of `valueStrOut`, at least 1 |
| `valueLenOutOpt` | out | `size_t *` | If not `NULL`, the value's length; 0 on `false` |

**Returns:** `true` if copied; `false` if the route has no such parameter (the fallback has
none), it has a bad `%` escape or decodes to a NUL, or it does not fit with its NUL.

**Example:**

<!-- doccheck: body -->
```c
/* Route { "GET", "/api/led/{id}", ... }, request GET /api/led/2 */
SSFHTTPDReq_t *req = NULL;     /* the handler's req */
char id[8];

if ((req != NULL) && SSFHTTPDPathParam(req, "id", id, sizeof(id), NULL))
{
    /* id is "2" */
}
```

---

<a id="ssfhttpdqueryparam"></a>

### [↑](#functions) [`bool SSFHTTPDQueryParam()`](#functions)

```c
bool SSFHTTPDQueryParam(const SSFHTTPDReq_t *req, SSFCStrIn_t nameStr, SSFCStrOut_t valueStrOut,
                        size_t valueStrSize, size_t *valueLenOutOpt);
```

Copies the value of the first query parameter named `nameStr`. The query is read as
`application/x-www-form-urlencoded`: `name=value` pairs split by `&`, ending at `#`, with `+`
for space and `%XX` escapes in names and values. A pair with no `=` has the value `""`. A pair
whose name has a bad escape never matches.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `req` | in | `const SSFHTTPDReq_t *` | The handler's request. Non-`NULL`. |
| `nameStr` | in | `SSFCStrIn_t` | Decoded name to find, compared exactly. Non-`NULL`. |
| `valueStrOut` | out | `SSFCStrOut_t` | The decoded value, NUL-terminated; `""` on `false`. Non-`NULL`. |
| `valueStrSize` | in | `size_t` | Size of `valueStrOut`, at least 1 |
| `valueLenOutOpt` | out | `size_t *` | If not `NULL`, the value's length; 0 on `false` |

**Returns:** `true` if copied; `false` if there is no query or no such name, or the first
value with that name has a bad escape, decodes to a NUL or does not fit with its NUL.

**Example:**

<!-- doccheck: body -->
```c
/* Request GET /api/led?id=2&name=hall+light */
SSFHTTPDReq_t *req = NULL;     /* the handler's req */
char name[16];

if ((req != NULL) && SSFHTTPDQueryParam(req, "name", name, sizeof(name), NULL))
{
    /* name is "hall light" */
}
```

---

<a id="ssfhttpdfindfield"></a>

### [↑](#functions) [`bool SSFHTTPDFindField()`](#functions)

```c
bool SSFHTTPDFindField(const SSFHTTPDReq_t *req, SSFCStrIn_t nameStr, uint16_t *indexInOut,
                       const uint8_t **valueOut, size_t *valueLenOut);
```

[`SSFHTTPHdrReqFindField()`](ssfhttphdr.md#ssfhttphdrreqfindfield) on the request head: finds
the next field named `nameStr` (case ignored), with its value trimmed of spaces and tabs.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `req` | in | `const SSFHTTPDReq_t *` | The handler's request. Non-`NULL`. |
| `nameStr` | in | `SSFCStrIn_t` | Field name. Non-`NULL`. |
| `indexInOut` | in-out | `uint16_t *` | Field index to start at (0 first); set past the match. Non-`NULL`. |
| `valueOut` | out | `const uint8_t **` | The value, not NUL-terminated. Non-`NULL`. |
| `valueLenOut` | out | `size_t *` | Its length. Non-`NULL`. |

**Returns:** `true` if found.

---

<a id="ssfhttpdgetbody"></a>

### [↑](#functions) [`void SSFHTTPDGetBody()`](#functions)

```c
void SSFHTTPDGetBody(const SSFHTTPDReq_t *req, const uint8_t **bodyOut, size_t *bodyLenOut);
```

Gives the request body of a route that is not `STREAMED`, read whole and with chunked framing
removed (see [Request Bodies](#bodies)). A NUL follows it, so a text body can be read as a C string if it
has no NUL of its own.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `req` | in | `const SSFHTTPDReq_t *` | The handler's request. Non-`NULL`. |
| `bodyOut` | out | `const uint8_t **` | The body, NUL-terminated; `""` if there is none. Non-`NULL`. |
| `bodyLenOut` | out | `size_t *` | Its length, 0 if there is none. Non-`NULL`. |

**Example:**

<!-- doccheck: body -->
```c
/* A handler for { "POST", "/api/led", ..., SSF_HTTPD_BODY_BUFFERED, 256u, ... } */
SSFHTTPDReq_t *req = NULL;     /* the handler's req */
const uint8_t *body;
size_t bodyLen;

if (req != NULL)
{
    SSFHTTPDGetBody(req, &body, &bodyLen);
    /* parse bodyLen bytes of JSON at body, then respond */
}
```

---

<a id="ssfhttpdbasiccredentials"></a>

### [↑](#functions) [`bool SSFHTTPDBasicCredentials()`](#functions)

```c
bool SSFHTTPDBasicCredentials(const SSFHTTPDReq_t *req, SSFCStrOut_t userStrOut,
                              size_t userStrSize, SSFCStrOut_t passStrOut, size_t passStrSize);
```

Decodes the Basic credentials (RFC 7617) of the request's `Authorization` field: the scheme
`Basic`, case ignored, one or more spaces, then base64 of `user-id:password`. The user-id ends
at the first `:`, so the password may hold more. Neither may hold a control character; other
bytes, such as UTF-8, are copied as they are. From [`authFnOpt`](#auth) or a handler, before it
responds.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `req` | in | `const SSFHTTPDReq_t *` | The request. Non-`NULL`. |
| `userStrOut` | out | `SSFCStrOut_t` | User-id, NUL-terminated. Non-`NULL`. |
| `userStrSize` | in | `size_t` | Size of `userStrOut`, `> 0` |
| `passStrOut` | out | `SSFCStrOut_t` | Password, NUL-terminated. Non-`NULL`. |
| `passStrSize` | in | `size_t` | Size of `passStrOut`, `> 0` |

**Returns:** `true` with both copied; `false` if there is not exactly one `Authorization`
field, its scheme is not Basic, the base64 or text is malformed, or either part does not fit.
Then both outputs are wiped to zeros, so no part of a secret is left in them.

**Example:**

<!-- doccheck: body -->
```c
/* In authFnOpt or a handler */
SSFHTTPDReq_t *req = NULL;     /* the request */
char user[16];
char pass[32];

if ((req != NULL) && SSFHTTPDBasicCredentials(req, user, sizeof(user), pass, sizeof(pass)))
{
    /* compare with SSFCryptCTMemEq(), then wipe pass */
}
```

---

<a id="ssfhttpdbearertoken"></a>

### [↑](#functions) [`bool SSFHTTPDBearerToken()`](#functions)

```c
bool SSFHTTPDBearerToken(const SSFHTTPDReq_t *req, SSFCStrOut_t tokenStrOut,
                         size_t tokenStrSize);
```

Copies the Bearer token (RFC 6750 2.1) of the request's `Authorization` field: the scheme
`Bearer`, case ignored, one or more spaces, then the token: letters, digits and `-._~+/`,
then any `=`. From [`authFnOpt`](#auth) or a handler, before it responds. RFC 6750 5.3 requires TLS
for Bearer tokens; this does not check for it.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `req` | in | `const SSFHTTPDReq_t *` | The request. Non-`NULL`. |
| `tokenStrOut` | out | `SSFCStrOut_t` | Token, NUL-terminated. Non-`NULL`. |
| `tokenStrSize` | in | `size_t` | Size of `tokenStrOut`, `> 0` |

**Returns:** `true` with the token copied; `false`, with `""`, if there is not exactly one
`Authorization` field, its scheme is not Bearer, the token is malformed, or it does not fit.

**Example:**

<!-- doccheck: body -->
```c
/* In authFnOpt or a handler */
SSFHTTPDReq_t *req = NULL;     /* the request */
char token[64];

if ((req != NULL) && SSFHTTPDBearerToken(req, token, sizeof(token)))
{
    /* look the token up; compare with SSFCryptCTMemEq() */
}
```

---

<a id="ssfhttpdgetpeer"></a>

### [↑](#functions) [`void SSFHTTPDGetPeer()`](#functions)

```c
void SSFHTTPDGetPeer(const SSFHTTPDReq_t *req, SSFNetAddr_t *peerOut);
```

Gives the client's address, as the listener reported it.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `req` | in | `const SSFHTTPDReq_t *` | The handler's request. Non-`NULL`. |
| `peerOut` | out | `SSFNetAddr_t *` | Client IPv4 address and port. Non-`NULL`. |

---

<a id="ssfhttpdgetlistener"></a>

### [↑](#functions) [`uint8_t SSFHTTPDGetListener()`](#functions)

```c
uint8_t SSFHTTPDGetListener(const SSFHTTPDReq_t *req);
```

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `req` | in | `const SSFHTTPDReq_t *` | The handler's request. Non-`NULL`. |

**Returns:** the index in `listeners[]` of the listener that accepted the connection, such as
0 for a plain port and 1 for an admin port.

---

<a id="ssfhttpdgettransport"></a>

### [↑](#functions) [`SSFNetTransport_t *SSFHTTPDGetTransport()`](#functions)

```c
SSFNetTransport_t *SSFHTTPDGetTransport(const SSFHTTPDReq_t *req);
```

Gives the child transport the connection was accepted into, one of `children[]`. Over a TLS
listener ([ssftlsd](ssftlsd.md), for HTTPS) it is the TLS child, which can tell who the client is; for example, a handler on an
mTLS listener reads the client certificate's SHA-256 with
`SSFTLSDConnGetPeerCertHash(SSFHTTPDGetTransport(req), hash, sizeof(hash))`.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `req` | in | `const SSFHTTPDReq_t *` | The handler's request. Non-`NULL`. |

**Returns:** the child transport; valid while the handler runs.
