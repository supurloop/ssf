# ssfhttpd — HTTP/1.1 Server

[SSF](../../README.md) | [Network](../../_net/README.md)

A non-blocking HTTP/1.1 origin server (RFC 9110, RFC 9112) for web services that a browser app
(fetch, XMLHttpRequest, EventSource) talks to. It listens on up to
`SSF_HTTPD_CONFIG_MAX_LISTENERS` [ssfnet listeners](../../_net/README.md#ssfnet-listener-interface)
and serves up to `SSF_HTTPD_CONFIG_MAX_CONNS` connections from fixed buffers, with no heap use.

This module is being built in steps. This page describes what exists now: starting and stopping
the server, accepting connections, and receiving and checking request heads. No route is called
yet: a valid request is answered 404 and the connection is closed. Routing, keep-alive and
request bodies come next.

<!-- doccheck: include ssfhttpd.h ssfnetsock.h -->

[Dependencies](#dependencies) | [Design](#design) | [Errors and Timeouts](#errors) | [Configuration](#configuration) | [Resources](#resources) | [API Summary](#api-summary) | [Function Reference](#function-reference)

<a id="dependencies"></a>

## [↑](#ssfhttpd--http11-server) Dependencies

- [`ssfport.h`](../../ssfport.h), [`ssf.h`](../../ssf.h), [`ssfassert.h`](../../ssfassert.h)
- [`ssfnet.h`](../../_net/ssfnet.h): listeners and transports
- [`ssfhttphdr`](ssfhttphdr.md): request and response heads
- [`ssfdec`](../_codec/ssfdec.md): decimal numbers in fields

<a id="design"></a>

## [↑](#ssfhttpd--http11-server) Design

- **No socket code:** the app supplies the listeners (for example
  [`SSFNetSockListener_t`](../../_net/README.md#ssfnetsock-tcp-and-udp-transport)) and one idle
  child transport per connection slot, of the listeners' own kind. The server never creates a
  socket, so it runs on any stack with an ssfnet port.
- **Fixed memory:** every connection slot has an `SSF_HTTPD_CONFIG_RX_BUF_SIZE` receive buffer
  and an `SSF_HTTPD_CONFIG_TX_BUF_SIZE` send buffer in static memory.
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
- **Closing:** after its last response a connection sends everything, ends its stream with
  `shutdown()`, then is closed. A client that closes or fails is closed at once.
- **Routes** pair a method and an [`SSFMatchPath`](../_codec/ssfmatch.md) pattern with a
  handler and say how a request body reaches it (`SSFHTTPDBodyMode_t`). The first route that
  matches wins.

<a id="errors"></a>

## [↑](#ssfhttpd--http11-server) Errors and Timeouts

Errors the server answers itself carry `Connection: close`, `Server` if set, a
`text/plain; charset=utf-8` body of the reason phrase and LF, and close the connection.

| Status | When |
|--------|------|
| 400 Bad Request | A request line or field line that breaks RFC 9112: extra or missing spaces, bare LF or CR, whitespace before a colon, a folded line, a control character. An HTTP/1.1 request without exactly one `Host`, or an HTTP/1.0 request with more than one. |
| 408 Request Timeout | Part of a head has arrived but not all of it within `headTimeout` |
| 414 URI Too Long | The request line does not fit the receive buffer |
| 431 Request Header Fields Too Large | The head does not fit the receive buffer, or has more than `SSF_HTTP_CONFIG_MAX_FIELDS` fields |
| 505 HTTP Version Not Supported | The major version is not 1. HTTP/1.x with x of 1 or more is answered as HTTP/1.1. |

| Timeout | Starts | Ends the connection when |
|---------|--------|--------------------------|
| `headTimeout` | When the connection is accepted. Bytes arriving do not restart it. | It passes before the head is complete: closed at once if nothing arrived, else 408 |
| `sendIdleTimeout` | When a response starts, and again whenever the client takes a byte | It passes while the client takes nothing, or while `shutdown()` has not finished |

<a id="configuration"></a>

## [↑](#ssfhttpd--http11-server) Configuration

Options are in [`ssfhttpd_opt.h`](../../_opt/ssfhttpd_opt.h).

| Option | Default | Description |
|--------|---------|-------------|
| `SSF_HTTPD_CONFIG_MAX_CONNS` | `6` | Connections at once, 1..64. A browser opens up to 6 to one origin, so fewer can make page loads wait. |
| `SSF_HTTPD_CONFIG_MAX_LISTENERS` | `2` | Listening ports, 1..8 |
| `SSF_HTTPD_CONFIG_RX_BUF_SIZE` | `2048` | Receive buffer per connection, 256..65535: holds the largest request head plus a buffered body |
| `SSF_HTTPD_CONFIG_TX_BUF_SIZE` | `1024` | Send buffer per connection, 256..65535: holds a response head plus a copied body. 256 fits the largest error response. |
| `SSF_HTTPD_CONFIG_POLL_TICKS` | `SSF_TICKS_PER_SEC / 100` | Most ticks between [`Task`](#ssfhttpdtask) calls while running, at least 1 |

<a id="resources"></a>

## [↑](#ssfhttpd--http11-server) Resources

Static RAM is about `SSF_HTTPD_CONFIG_MAX_CONNS × (RX_BUF_SIZE + TX_BUF_SIZE)` plus the copied
options: about 18.5 KB with the defaults.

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
| [`uint8_t SSFHTTPDConnCount()`](#ssfhttpdconncount) | Open connections |
| [`bool SSFHTTPDIsRunning()`](#ssfhttpdisrunning) | Is the server started |
| [`void SSFHTTPDGetLocal(index, localOut)`](#ssfhttpdgetlocal) | Where a listener listens |

<a id="definitions"></a>

### Definitions

| Symbol | Kind | Description |
|--------|------|-------------|
| `SSF_HTTPD_SERVER_NAME_MAX_LEN` | Constant | `64` — longest `serverNameOpt` |
| `SSFHTTPDOpts_t` | Struct | Server options; see [`Start`](#ssfhttpdstart) |
| `SSFHTTPDRoute_t` | Struct | One route; see [`Start`](#ssfhttpdstart) |
| `SSFHTTPDBodyMode_t` | Enum | `SSF_HTTPD_BODY_NONE`, `_BUFFERED`, `_STREAMED` |
| `SSFHTTPDReq_t` | Opaque struct | A request, as handlers receive it |
| `SSFHTTPDHandlerFn_t` | Callback | `void (*)(void *ctx, SSFHTTPDReq_t *req)`: handles a request; must start a response before it returns |
| `SSFHTTPDAuthFn_t` | Callback | `bool (*)(void *ctx, SSFHTTPDReq_t *req)`: checks credentials before any body is read; `false` answers 401 |
| `SSFHTTPDBodyInFn_t` | Callback | `bool (*)(void *ctx, SSFHTTPDReq_t *req, const uint8_t *data, size_t dataLen, size_t *takenOut, bool isEnd)`: body bytes of a `STREAMED` route |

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

---

<a id="ssfhttpdstart"></a>

### [↑](#functions) [`bool SSFHTTPDStart()`](#functions)

```c
bool SSFHTTPDStart(const SSFHTTPDOpts_t *opts);
```

Copies `opts` and calls `listen()` on each listener, in order, with its `locals` entry and
`backlog`. If a listener fails, the ones already listening are closed.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `opts` | in | `const SSFHTTPDOpts_t *` | Options, below. Copied; the listeners, children, routes and strings they point to must outlive [`Stop`](#ssfhttpdstop). Non-`NULL`. |

| `SSFHTTPDOpts_t` field | Description |
|-------|-------------|
| `listeners[]` | The first `listenerCount` are used, each non-`NULL` and distinct |
| `locals[]` | Address of each listener; IP 0.0.0.0 for every local address, port 0 to let the stack choose (see [`GetLocal`](#ssfhttpdgetlocal)) |
| `listenerCount` | 1..`SSF_HTTPD_CONFIG_MAX_LISTENERS` |
| `backlog` | Pending connections each listener holds; 0 for the stack's default |
| `children[]` | `SSF_HTTPD_CONFIG_MAX_CONNS` idle transports, non-`NULL`, distinct, of the listeners' kind (a TCP `SSFNetSock_t` for an `SSFNetSockListener_t`) |
| `routesOpt`, `routeCount` | The routes; `routesOpt` may be `NULL` only if `routeCount` is 0 |
| `fallbackFnOpt`, `fallbackCtxOpt` | Handler for requests no route matches; `NULL` to answer 404 or 405 |
| `serverNameOpt` | `Server` field value: 1..`SSF_HTTPD_SERVER_NAME_MAX_LEN` (64) characters `' '`..`'~'`, not starting or ending with a space; `NULL` for none |
| `headTimeout` | `> 0`. Ticks from a connection's acceptance to a complete request head (see [Errors and Timeouts](#errors)) |
| `bodyIdleTimeout` | `> 0`. Most ticks between request body bytes |
| `sendIdleTimeout` | `> 0`. Most ticks the client may take no response bytes, or the stream may take to end |
| `keepAliveIdle` | Ticks an idle connection is kept; 0 to close after each response |
| `maxRequestsPerConn` | Requests a connection serves before it closes; 0 for no limit |

| `SSFHTTPDRoute_t` field | Description |
|-------|-------------|
| `methodOpt` | Method token, compared exactly (`"GET"`); `NULL` for any method; not `""` |
| `pattern` | [`SSFMatchPath`](../_codec/ssfmatch.md) pattern starting with `/`, such as `/api/led/:id` |
| `handler` | Non-`NULL` |
| `bodyMode` | `SSF_HTTPD_BODY_NONE`, `_BUFFERED` or `_STREAMED` |
| `maxBodyLen` | Largest body; 0 for the receive buffer's room (`BUFFERED`) or no limit (`STREAMED`) |
| `authFnOpt` | Credential check, or `NULL` |
| `bodyInFnOpt` | Required for `STREAMED`, `NULL` otherwise |
| `ctxOpt` | Passed to `handler`, `authFnOpt` and `bodyInFnOpt` |

**Returns:** `true` if every listener is listening; `false` if one failed, with none left
listening. Starting a server that is running is a contract violation.

**Example:**

<!-- doccheck: body -->
```c
static SSFNetSockListener_t listener;
static SSFNetSock_t socks[SSF_HTTPD_CONFIG_MAX_CONNS];
static SSFHTTPDOpts_t opts;
uint32_t i;

SSFNetSockListenerInit(&listener);
for (i = 0; i < SSF_HTTPD_CONFIG_MAX_CONNS; i++)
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

Closes every connection at once, then every listener. Does nothing if the server is not
running.

---

<a id="ssfhttpdtask"></a>

### [↑](#functions) [`bool SSFHTTPDTask()`](#functions)

```c
bool SSFHTTPDTask(SSFPortTick_t *nextTimeoutInOutOpt);
```

Runs the server: gives each connection at most one receive, send or shutdown step, checks its
timeout, then accepts at most one pending connection per listener into a free slot. Call it
from the app's loop. Does nothing if the server is not running.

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
