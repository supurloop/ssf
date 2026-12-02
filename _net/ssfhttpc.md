# ssfhttpc — HTTP/1.1 Client

[SSF](../README.md) | [Network](README.md)

**Status: in development.** This page describes what is implemented so far (task HTTPC-M01 of
`httpc_plan.txt`): connection slots, their memory and their state machines. Requests, connecting
and the rest of the client arrive in later tasks; the page grows with them.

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
- [`ssftlsc.h`](README.md#ssftlsc-tls-13-client) — the TLS session of an https connection
- [`_codec/ssfstr.h`](../_codec/ssfstr.md) — bounded string lengths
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
  the slot's machine; the slot is free again when that event has been handled. With
  `SSF_CONFIG_ENABLE_THREAD_SUPPORT` 0 that happens inside `Close()`; with 1 it happens at the next
  `SSFSMTask()`, and until then `Open()` does not take that slot. `SSFHTTPCDeInit()` requires
  every `Close()` to have been handled: run `SSFSMTask()` after the last one.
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

Each connection costs one `SSFHTTPCConn_t` in the static table plus, while open, one heap block
of `txBufSize + rxBufSize + strlen(host) + 1` bytes, and `sizeof(SSFTLSCSession_t)` more for
https (about 26 KB with ssftlsc's default record sizes).

<a id="api-summary"></a>

## [↑](#ssfhttpc--http11-client) API Summary

<a id="functions"></a>

| | Function | Description |
|---|---|---|
| [e.g.](#ex-open) | [`void SSFHTTPCInit()`](#ssfhttpcinit) | Register the connection slots with ssfsm |
| [e.g.](#ex-open) | [`void SSFHTTPCDeInit()`](#ssfhttpcdeinit) | Free every connection and unregister the slots |
| [e.g.](#ex-open) | [`bool SSFHTTPCOpen(opts, connOut)`](#ssfhttpcopen) | Open a connection slot for one origin |
| [e.g.](#ex-open) | [`void SSFHTTPCClose(conn)`](#ssfhttpcclose) | Close a connection |
| | [`SSFHTTPCState_t SSFHTTPCGetState(conn)`](#ssfhttpcgetstate) | The connection's state |
| | [`bool SSFHTTPCIsBusy(conn)`](#ssfhttpcisbusy) | Whether a request is in progress |
| | [`bool SSFHTTPCTask(nextTimeoutOpt)`](#ssfhttpctask) | Pump every connection |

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

Frees every open connection and unregisters the slots. Not from a callback; every `Close()` must
have been handled by ssfsm first.

**Returns:** Nothing. Asserts if not initialized or if a slot is still closing.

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
| `tlsOpt` | NULL for http; for https its `trust` is required, and a `traceCtxOpt` needs a `traceFnOpt`. App owned. |
| `userAgentOpt` | Sent with each request (later tasks). |
| `txBufSize`, `rxBufSize` | At least the configured minimums; the tx buffer must hold the shortest request head. |
| `connectTimeout`, `responseTimeout`, `idleTimeout` | Above 0 (used by later tasks). |
| `keepAliveIdle` | 0 for no connection reuse (later tasks). |
| `eventFnOpt`, `eventCtxOpt` | Optional connection events; a context needs a function. |

**Returns:** `true` with `*connOut` set; `false`, with `*connOut` NULL, if no slot is free, the
memory cannot be allocated, the host is too long or refused, or the tx buffer is too small.

<a id="ssfhttpcclose"></a>

### [↑](#functions) [`void SSFHTTPCClose()`](#functions)

```c
void SSFHTTPCClose(SSFHTTPCConn_t *conn);
```

Closes the connection. `conn` is dead on return; the slot is reusable once ssfsm has handled the
close (see [Design](#design)).

**Returns:** Nothing. Asserts if `conn` is not an open connection.

<a id="ssfhttpcgetstate"></a>

### [↑](#functions) [`SSFHTTPCState_t SSFHTTPCGetState()`](#functions)

```c
SSFHTTPCState_t SSFHTTPCGetState(const SSFHTTPCConn_t *conn);
```

**Returns:** The connection's state; `SSF_HTTPC_STATE_IDLE` for a connection with no transport.

<a id="ssfhttpcisbusy"></a>

### [↑](#functions) [`bool SSFHTTPCIsBusy()`](#functions)

```c
bool SSFHTTPCIsBusy(const SSFHTTPCConn_t *conn);
```

**Returns:** `true` while a request is in progress; always `false` until requests are
implemented.

<a id="ssfhttpctask"></a>

### [↑](#functions) [`bool SSFHTTPCTask()`](#functions)

```c
bool SSFHTTPCTask(SSFPortTick_t *nextTimeoutOpt);
```

Pumps every connection's transport I/O. Until connecting is implemented there is nothing to pump.

**Returns:** `true` if more work is immediately available (always `false` for now);
`*nextTimeoutOpt`, when given, is only ever lowered.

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
- **DeInit waits for no one.** It frees every connection at once and requires that ssfsm has
  handled every `Close()` (ssfsm cannot drop an event already queued for a slot's machine).
