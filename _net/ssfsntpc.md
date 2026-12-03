# ssfsntpc — SNTPv4 Client

[SSF](../README.md) | [Network](README.md)

> **Status: in development.** The client is functionally complete: queries, failover, retry
> backoff and Kiss-o'-Death handling. Still to come: a documentation pass, a parser fuzz target
> and runs against real servers (see `sntpc_plan.txt`).

A non-blocking SNTPv4 client (RFC 5905 section 14, with RFC 8633 and RFC 9109). Once started it
runs on its own: it asks one of up to three configured NTP servers for the time, fails over to
the next when one does not answer, polls again at a fixed interval, and calls the application
with each new time. The application decides whether and how to set its clock.

The application supplies a datagram transport ([`ssfnet.h`](ssfnet.h)), normally
[ssfnetsock](README.md#ssfnetsock-tcp-and-udp-transport) in UDP mode, a time callback, an
optional event callback, and the options. The protocol logic and timers run on the
[ssfsm](../_fsm/README.md) state machine; transport I/O runs in `SSFSNTPCTask()`. Both are driven
from one application loop on one thread.

[Dependencies](#dependencies) | [Design](#design) | [Replies and Time](#replies-and-time) | [Configuration](#configuration) | [API Summary](#api-summary) | [Example](#example)

<a id="dependencies"></a>

## [↑](#ssfsntpc--sntpv4-client) Dependencies

- [`ssfport.h`](../ssfport.h), [`ssf.h`](../ssf.h), [`ssfassert.h`](../ssfassert.h)
- [`_fsm/ssfsm.h`](../_fsm/ssfsm.h) — state machine and timers. `SSFSMInit()` must be called
  before `SSFSNTPCInit()`. `SSF_SM_SNTPC` must be in `SSFSMList_t` and the `SSF_SM_EVENT_SNTPC_*`
  ids in `SSFSMEventList_t`, both in [`_opt/ssfsm_opt.h`](../_opt/ssfsm_opt.h)
- [`_crypto/ssfprng.h`](../_crypto/ssfprng.h) — request nonces and timing jitter, seeded once
  from `SSFPortGetEntropy()` by `SSFSNTPCInit()`
- [`_codec/ssfstr.h`](../_codec/ssfstr.h) — bounded host name checks and copies
- [`ssfnet.h`](ssfnet.h) — transport interface; the transport must be a datagram one
  ([`ssfnetsock.h`](ssfnetsock.h) initialized with `SSF_NETSOCK_TYPE_UDP`)
- [`_opt/ssfsntpc_opt.h`](../_opt/ssfsntpc_opt.h) (aggregated through `ssfoptions.h`)

<a id="design"></a>

## [↑](#ssfsntpc--sntpv4-client) Design

- **One client.** The client is a singleton. All calls come from the thread that runs
  `SSFSMTask()` and `SSFSNTPCTask()`.
- **Seeded once.** `SSFSNTPCInit()` seeds its generator from `SSFPortGetEntropy()`, which blocks
  until it has entropy; a `false` return is a platform fault and asserts. Start / Stop cycles
  continue the same sequence.
- **Start and stop.** `SSFSNTPCStart()` checks the options and copies them, so the application's
  options, server table and strings may change or go away after it returns. It returns `false`,
  with nothing changed, for a value no client could use (below). `NULL` options, a `NULL`
  server table or host, and a Start while started are programming errors and assert.
  `SSFSNTPCStop()` is valid once per successful Start. STOPPED is reached, and reported with
  `SSF_SNTPC_EVENT_STOPPED`, when ssfsm handles the stop: at once without thread support, at the
  next `SSFSMTask()` with it. Start and DeInit must wait until then.
- **States.** STOPPED, WAIT_START (a random delay of up to `startJitterMax` before the first
  query), OPENING (resolving the name; the request is sent when the transport is ready),
  AWAIT_REPLY, WAIT_POLL, WAIT_RETRY and DISABLED (every server refused service with a DENY or
  RSTR Kiss-o'-Death).
- **One query.** Each query opens the transport (so a fresh source port and a fresh name
  lookup), sends one request with a new random nonce, waits for the reply and closes the
  transport, whatever the outcome. `resolveTimeout` bounds the lookup and send, `replyTimeout`
  the wait for the reply. A datagram that is too short, not a server reply or not carrying the
  request's nonce is discarded and the wait goes on, so a stray or forged packet cannot fail a
  query. A reply from the server that fails a later check, or a Kiss-o'-Death, fails it.
- **Servers.** Servers are listed in order of preference. The client stays on a server while it
  answers. A query that gives no time (no reply in time, a transport error, a refused reply)
  reports `SSF_SNTPC_EVENT_SERVER_NO_REPLY` or `_SERVER_BAD_REPLY` and moves at once to the next
  enabled server that has not failed in this pass. When every enabled server has failed, the pass
  has failed: `SSF_SNTPC_EVENT_ALL_SERVERS_FAILED` is reported (every failed pass) and the client
  waits, then starts a new pass at the first enabled server.
- **Waits.** After a time: the server's `pollSec` ±10%, never under an hour. After a failed pass:
  64 s, then 128 s, 256 s and so on up to `pollSec`, each ±10%; a time resets it to 64 s. No
  server is asked twice within a pass, so none is retried sooner than about 64 s.
- **Kiss-o'-Death.** Acted on only after the reply passed the length, header and nonce checks.
  - DENY or RSTR: the server is not asked again until the next `SSFSNTPCStart()`
    (`SSF_SNTPC_EVENT_SERVER_KOD_DENY` / `_RSTR`); the query fails over. When every server is
    disabled the client reports `SSF_SNTPC_EVENT_ALL_SERVERS_DISABLED` and stays in DISABLED, doing
    nothing, until `SSFSNTPCStop()`; a new Start enables every server again.
  - RATE: the server's poll interval doubles, up to 7 days, until the next Start
    (`SSF_SNTPC_EVENT_SERVER_KOD_RATE`). The client stays on it and waits that interval; no time
    is delivered for this query and there is no failover.
  - Any other code: a bad reply (`SSF_SNTPC_EVENT_SERVER_BAD_REPLY`); the server stays enabled.
- **The loop.** State changes, timers and callbacks run in `SSFSMTask()`; `SSFSNTPCTask()` only
  does transport I/O and tells the machine what it found. Run `SSFSMTask()`, then
  `SSFSNTPCTask()`, then wait up to the lower of their next timeouts. While a query is resolving
  or awaiting its reply, `SSFSNTPCTask()` lowers `*nextTimeoutOpt` to
  `SSF_SNTPC_CONFIG_IO_POLL_TICKS`, as there is nothing to wait on before the socket exists.
- **Callbacks.** `timeFn` and `eventFn` run inside `SSFSMTask()`. In either, `SSFSNTPCGetState()`
  and `SSFSNTPCStop()` may be called; `SSFSNTPCStart()`, `SSFSNTPCDeInit()` and
  `SSFSNTPCTask()` assert. The `SSFSNTPCTime_t` pointer is valid only during the call.
- **IPv4 only.** A host is an IPv4 literal or a DNS name resolved to IPv4. A host holding `:`
  (an IPv6 literal) makes Start return `false`.
- **No authentication.** Replies are matched to the request by a random 64-bit nonce in the
  transmit timestamp (RFC 9109); NTS (RFC 8915) is not supported.

<a id="replies-and-time"></a>

## [↑](#ssfsntpc--sntpv4-client) Replies and Time

**The request** is 48 bytes: LI 0, version 4, mode 3 (client), every other field zero, and a
random nonzero 64-bit nonce in the Transmit Timestamp. Nothing in it reveals the device's clock.

**A reply is refused** when the first of these checks fails, in this order:

| Check | Refused when |
|-------|--------------|
| Length | Shorter than 48 bytes. Anything past 48 bytes (extension fields, a MAC) is ignored |
| Header | Mode is not 4 (server), or the version is not 4 or 3 |
| Origin | The Origin Timestamp is not the request's nonce: a late, duplicate or spoofed reply |
| Kiss-o'-Death | Stratum 0. No time is taken; the kiss code is acted on (see Design) |
| Synchronized | Stratum 16 or more, or leap indicator 3 |
| Timestamps | The server's Receive (T2) or Transmit (T3) timestamp is zero, or T3 is earlier than T2 |
| Delay | The round-trip delay is below zero by more than 1 tick plus the server's precision (at most 1 s); a smaller negative delay counts as 0 |
| Distance | delay / 2 + root delay / 2 + root dispersion exceeds `SSF_SNTPC_CONFIG_MAX_ROOT_DIST_MS` |

A Kiss-o'-Death is believed only after the length, header and origin checks pass, so an
off-path sender cannot turn the client off. Root delay and root dispersion are unsigned (RFC
5905); a negative value from an old NTPv3 server reads as about 18 hours and fails the distance
check.

**The time.** With T1 and T4 the local ticks (`SSFPortGetTick64()`) when the request was sent
and the reply arrived:

- delay = (T4 − T1) − (T3 − T2), then at least 0
- `unixSys` = T3 + delay / 2, the server's clock at local tick `localTick` = T4
- `uncertainty` = delay / 2 + root delay / 2 + root dispersion, the reply's root distance

All in integer SSF ticks; the time is exact to one tick, not better.

**Eras.** An NTP timestamp holds seconds modulo 2^32 and wraps on 2036-02-07. The client maps
every timestamp into the window from `SSF_SNTPC_CONFIG_ERA_PIVOT_UNIX` (default 2026-01-01) to
about 136 years later. The pivot is not a sanity floor: a server sending a time before the pivot
yields a time in the next era (after 2162 by default). Such servers usually also fail the
synchronized or Kiss-o'-Death checks.

<a id="configuration"></a>

## [↑](#ssfsntpc--sntpv4-client) Configuration

`SSFSNTPCOpts_t` fields, where 0 selects the default:

| Field | Default | Accepted | Meaning |
|-------|---------|----------|---------|
| `servers`, `serverCount` | — | 1 to `SSF_SNTPC_CONFIG_MAX_SERVERS` | Servers in order of preference |
| `servers[i].host` | — | 1 to `SSF_SNTPC_CONFIG_MAX_HOST_SIZE` − 1 chars, no `:` | IPv4 literal or DNS name |
| `servers[i].port` | 123 | any | UDP port |
| `pollSec` | 86400 (24 h) | 3600 (1 h) to 604800 (7 days) | Interval between successful queries |
| `resolveTimeout` | 10 s | up to 60 s, in ticks | Name lookup limit |
| `replyTimeout` | 10 s | up to 60 s, in ticks | Request sent to reply limit |
| `startJitterMax` | 10 s | any, in ticks | First query at a random 0 to this |

[`_opt/ssfsntpc_opt.h`](../_opt/ssfsntpc_opt.h):

| Option | Default | Range | Meaning |
|--------|---------|-------|---------|
| `SSF_SNTPC_CONFIG_MAX_SERVERS` | `3` | 1 to 3 | Servers a Start may name |
| `SSF_SNTPC_CONFIG_MAX_HOST_SIZE` | `64` | 2 to 256 | Host size including the NUL |
| `SSF_SNTPC_CONFIG_MAX_ROOT_DIST_MS` | `1000` | 1 to 16000 | Largest root distance accepted in a reply |
| `SSF_SNTPC_CONFIG_ERA_PIVOT_UNIX` | `1767225600` | 0 to 2085978496 | Unix time where the 2^32 s NTP era window starts (2026-01-01) |
| `SSF_SNTPC_CONFIG_IO_POLL_TICKS` | `SSF_TICKS_PER_SEC / 100` | at least 1 | Longest wait between `SSFSNTPCTask()` calls a query in progress asks for |

**ssfsm pools.** The client holds at most 1 ssfsm timer and 3 events at once (an API event, a
timer event and a pump event): `SSF_SNTPC_SM_TIMERS` and `SSF_SNTPC_SM_EVENTS`. ssfsntpc.c refuses
to compile if `SSF_SM_MAX_ACTIVE_TIMERS` or `SSF_SM_MAX_ACTIVE_EVENTS` is below them. An
application combining modules sizes the pools for the sum of their needs; the defaults in
[`_opt/ssfsm_opt.h`](../_opt/ssfsm_opt.h) (13 timers, 27 events) fit ssfmqttc, ssfhttpc at 4
connections and ssfsntpc together.

<a id="api-summary"></a>

## [↑](#ssfsntpc--sntpv4-client) API Summary

| Function | Description |
|----------|-------------|
| `void SSFSNTPCInit(dgramTransport, timeFn, timeCtxOpt, eventFnOpt, eventCtxOpt)` | Seeds the generator and registers with ssfsm; STOPPED on return, with no STOPPED event |
| `void SSFSNTPCDeInit(void)` | Releases the client; only in STOPPED |
| `bool SSFSNTPCStart(const SSFSNTPCOpts_t *opts)` | Starts with a copy of `opts`; `false`, nothing changed, if a value is refused |
| `void SSFSNTPCStop(void)` | Stops the client; STOPPED is reported when ssfsm handles it |
| `bool SSFSNTPCTask(SSFPortTick_t *nextTimeoutOpt)` | Pumps transport I/O; `true` if it found something (run the loop again at once). Lowers `*nextTimeoutOpt` while a query is in progress |
| `SSFSNTPCState_t SSFSNTPCGetState(void)` | Returns the state |

<a id="example"></a>

## [↑](#ssfsntpc--sntpv4-client) Example

<!-- doccheck: include ssfsm.h ssfnetsock.h ssfsntpc.h -->
```c
static SSFNetSock_t _sock;

static bool _isTimeKnown;

static void _TimeFn(void *ctx, const SSFSNTPCTime_t *t)
{
    /* UTC now, in ticks: t->unixSys was true at local tick t->localTick */
    SSFPortTick_t unixSysNow = t->unixSys + (SSFPortGetTick64() - t->localTick);

    (void)ctx;
    (void)unixSysNow;   /* Set the clock here if wanted, e.g. with SSFRTCSet() */
    _isTimeKnown = true;
}

static void _EventFn(void *ctx, SSFSNTPCEvent_t event, uint8_t serverIndex)
{
    (void)ctx;
    (void)event;
    (void)serverIndex;
}

void SNTPExample(void)
{
    static const SSFSNTPCServer_t servers[] =
    {
        { "pool.ntp.org", 0 },
        { "192.0.2.1", 0 },
    };
    SSFSNTPCOpts_t opts;

    SSFSMInit(SSF_SM_MAX_ACTIVE_EVENTS, SSF_SM_MAX_ACTIVE_TIMERS);
    SSFNetSockInit(&_sock, SSF_NETSOCK_TYPE_UDP);
    SSFSNTPCInit(&_sock.transport, _TimeFn, NULL, _EventFn, NULL);

    memset(&opts, 0, sizeof(opts));   /* 0 fields take the defaults */
    opts.servers = servers;
    opts.serverCount = 2;
    SSF_ASSERT(SSFSNTPCStart(&opts));

    /* The application loop; here it ends at the first time */
    while (_isTimeKnown == false)
    {
        SSFPortTick_t next = SSF_SM_MAX_TIMEOUT;

        (void)SSFSMTask(&next);
        if (SSFSNTPCTask(&next)) continue;
        /* Sleep or do other work for up to next ticks */
    }
    SSF_ASSERT(SSFSNTPCGetState() == SSF_SNTPC_STATE_WAIT_POLL);

    SSFSNTPCStop();
    (void)SSFSMTask(NULL);
    SSF_ASSERT(SSFSNTPCGetState() == SSF_SNTPC_STATE_STOPPED);
    SSFSNTPCDeInit();
    SSFNetSockDeInit(&_sock);
    SSFSMDeInit();
}
```
