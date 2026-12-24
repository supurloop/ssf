# ssfsntpc — SNTPv4 Client

[SSF](../../README.md) | [Network](../../_net/README.md)

Non-blocking SNTPv4 client (RFC 5905 §14, RFC 8633, RFC 9109). It polls up to three NTP servers
with failover and hands each new time to a callback; the application decides how to set its
clock. Runs on [ssfsm](../../_fsm/README.md) over a UDP [`ssfnet.h`](../../_net/ssfnet.h)
transport; no heap, no floating point, no blocking calls.

> **Validation.** Full line coverage with and without thread support, ASan/UBSan, fuzzing
> ([`fuzz_sntpc`](../../unittest/tools/fuzz/README.md)), live interop with chronyd and public
> servers ([sntpc-interop](../../unittest/tools/sntpc-interop/README.md)), option edges
> ([`features.sh`](../../unittest/tools/config-matrix/features.sh)), and 12 targets under QEMU
> ([cross-test](../../unittest/tools/cross-test/README.md)). Not run on Windows.

<!-- doccheck: include ssfsm.h ssfnetsock.h ssfsntpc.h ssfrtc.h -->

[Dependencies](#dependencies) | [Design](#design) | [Lifecycle](#lifecycle) | [Replies and Time](#replies-and-time) | [Accuracy](#accuracy) | [Security](#security) | [Callbacks](#callbacks) | [Configuration](#configuration) | [Resources](#resources) | [API Summary](#api-summary) | [Function Reference](#function-reference) | [Known Trade-offs](#known-trade-offs) | [Example](#example)

<a id="dependencies"></a>

## [↑](#ssfsntpc--sntpv4-client) Dependencies

- [`ssfport.h`](../../ssfport.h), [`ssf.h`](../../ssf.h), [`ssfassert.h`](../../ssfassert.h)
- [`_fsm/ssfsm.h`](../../_fsm/ssfsm.h) — call `SSFSMInit()` first; `SSF_SM_SNTPC` and the
  `SSF_SM_EVENT_SNTPC_*` ids must be listed in [`_opt/ssfsm_opt.h`](../../_opt/ssfsm_opt.h)
- [`_crypto/ssfprng.h`](../../_crypto/ssfprng.h) — nonces and jitter
- [`_codec/ssfstr.h`](../../_codec/ssfstr.h) — host name checks
- [`ssfnet.h`](../../_net/ssfnet.h) — a datagram transport ([`ssfnetsock.h`](../../_net/ssfnetsock.h)
  with `SSF_NETSOCK_TYPE_UDP`)
- [`_opt/ssfsntpc_opt.h`](../../_opt/ssfsntpc_opt.h)

It does not use [ssfrtc](../_time/ssfrtc.md); the time callback may set it ([Accuracy](#accuracy)).

<a id="design"></a>

## [↑](#ssfsntpc--sntpv4-client) Design

- **One client**, called only from the thread that runs `SSFSMTask()` and `SSFSNTPCTask()`.
- `SSFSNTPCInit()` seeds the generator once from `SSFPortGetEntropy()`; a failure asserts.
- **`SSFSNTPCStart()` copies the options**, so the caller's options and strings may go away
  after it returns.
- **One query at a time.** Each query opens the transport (new source port, new name lookup),
  sends one request with a random nonce, waits for the reply and closes. `resolveTimeout`
  bounds the lookup and send, `replyTimeout` the reply. A datagram that is too short, not a
  server reply or without the nonce is dropped and the wait goes on; any later refusal or a
  Kiss-o'-Death fails the query.
- **Failover.** The client stays on a server while it answers. A failed query reports
  `SSF_SNTPC_EVENT_SERVER_NO_REPLY` or `_BAD_REPLY` and moves to the next enabled server not yet
  failed in this pass. When all have failed, `SSF_SNTPC_EVENT_ALL_SERVERS_FAILED` is reported and
  the client backs off, then restarts at the first server. Both skip a server held off after a
  RATE.
- **Waits** (each less a random 0 to 10%): after a time, the server's `pollSec`; after a failed
  pass, 70 s doubling up to `pollSec`, reset by a time, or longer if every enabled server is held
  off after a RATE. The first query waits a random 0 to `startJitterMax`.
- **Kiss-o'-Death**, believed only after the length, header and nonce checks:
  - DENY or RSTR disables the server until the next Start and fails over. When all are disabled,
    `SSF_SNTPC_EVENT_ALL_SERVERS_DISABLED` is reported and the client idles in DISABLED until
    `SSFSNTPCStop()`.
  - RATE doubles that server's interval (up to 7 days) until the next Start; the client waits it
    on the same server, with no time and no failover. If a later query fails, that server is not
    asked again until `rateFloorSec` after the failure; other servers still are. This too lasts
    until the next Start.
  - Other codes are a bad reply; the server stays enabled.
- **The loop.** State changes, timers and callbacks run in ssfsm handlers; `SSFSNTPCTask()`
  only does transport I/O. Run `SSFSMTask()`, then `SSFSNTPCTask()`, then wait up to the lower
  of their next timeouts. During a query `SSFSNTPCTask()` lowers it to
  `SSF_SNTPC_CONFIG_IO_POLL_TICKS`.
- **IPv4 only.** A host is an IPv4 literal or a DNS name; the first address is used. A host with
  `:` is refused.

<a id="lifecycle"></a>

## [↑](#ssfsntpc--sntpv4-client) Lifecycle

```
STOPPED ──Start()──► WAIT_START ──► OPENING ──sent──► AWAIT_REPLY ──time / RATE──► WAIT_POLL
   ▲                                  ▲                    │                           │
   │                                  ├── next server ◄────┤ failed (or from OPENING)  │
   │                                  ├── backoff ◄── WAIT_RETRY ◄── pass failed       │
   │                                  └───────────────── poll due ◄────────────────────┘
   │                                       DISABLED ◄── every server disabled
   └── STOPPED event ◄── Stop() ◄── any started state
```

| State | Meaning |
|-------|---------|
| `SSF_SNTPC_STATE_STOPPED` | Not running; only `Start()` and `DeInit()` are valid |
| `SSF_SNTPC_STATE_WAIT_START` | Random delay before the first query |
| `SSF_SNTPC_STATE_OPENING` | Resolving, opening and sending |
| `SSF_SNTPC_STATE_AWAIT_REPLY` | Waiting for the reply |
| `SSF_SNTPC_STATE_WAIT_POLL` | Time delivered (or RATE); waiting `pollSec` |
| `SSF_SNTPC_STATE_WAIT_RETRY` | Pass failed; backing off |
| `SSF_SNTPC_STATE_DISABLED` | Every server sent DENY or RSTR; only `Stop()` leaves it |

**Stopping.** `SSFSNTPCStop()` is valid once per successful Start, in any started state. A query
in progress is abandoned and closed, and from that call on no callback but
`SSF_SNTPC_EVENT_STOPPED` runs. STOPPED is reached when ssfsm handles the stop: at the next
`SSFSMTask()` with thread support, else inside `SSFSNTPCStop()` (or at the next `SSFSMTask()`
when called from a callback). Start and DeInit must wait for STOPPED. A new Start resets every
server, interval and backoff, a DENY or RSTR included, so the pace is then yours: leave at least
an hour between Stop and Start (never under 15 s, RFC 4330 §10), and do not list a server again
that sent DENY or RSTR (RFC 5905 §7.4).

**Running.** Once started the client needs only the loop:

<!-- doccheck: body -->
```c
for (;;)
{
    SSFPortTick_t next = SSF_SM_MAX_TIMEOUT;

    (void)SSFSMTask(&next);
    if (SSFSNTPCTask(&next)) continue;   /* More I/O may be waiting: run again at once */
    /* Other modules' tasks here; then sleep or wait for I/O for up to next ticks */
}
```

`next` is long between queries and `SSF_SNTPC_CONFIG_IO_POLL_TICKS` (10 ms) during one.

<a id="replies-and-time"></a>

## [↑](#ssfsntpc--sntpv4-client) Replies and Time

**The request** is 48 bytes: version 4, mode 3, all else zero but a random nonzero 64-bit nonce in
the Transmit Timestamp. It does not reveal the device's clock.

**A reply is refused** at the first failing check:

| Check | Refused when |
|-------|--------------|
| Length | Under 48 bytes (anything after 48 is ignored) |
| Header | Mode not 4, or version not 4 or 3 |
| Origin | Origin Timestamp is not the nonce: late, duplicate or spoofed |
| Kiss-o'-Death | Stratum 0; the code is acted on ([Design](#design)) |
| Synchronized | Stratum 16 or more, or leap indicator 3 |
| Timestamps | T2 or T3 zero, or T3 before T2 |
| Delay | Below zero by more than 1 tick plus the server's precision (at most 1 s); smaller negatives count as 0 |
| Distance | delay / 2 + root delay / 2 + root dispersion over `SSF_SNTPC_CONFIG_MAX_ROOT_DIST_MS` |

The first three drop the datagram and keep waiting; the rest give
`SSF_SNTPC_EVENT_SERVER_BAD_REPLY`. A negative root delay or dispersion from an old NTPv3 server
reads as about 18 hours and fails the distance check.

**The time**, with T1 and T4 the local ticks at send and receive:

- delay = (T4 − T1) − (T3 − T2), at least 0
- `unixSys` = T3 + delay / 2, true at `localTick` = T4
- `uncertainty` = delay / 2 + root delay / 2 + root dispersion

All in integer SSF ticks.

<a id="accuracy"></a>

## [↑](#ssfsntpc--sntpv4-client) Accuracy

`unixSys` is UTC Unix time in ticks at `localTick`; the time now is
`unixSys + (SSFPortGetTick64() − localTick)`. `uncertainty` bounds its error against the server's
reference, except for the server clock's own precision (up to 1 s for a very coarse one), which it
leaves out (RFC 5905 9.2 adds it).

**Setting a clock.** ssfsntpc never sets one. To set ssfrtc (after `SSFRTCInit()`), round to the
nearest second; the clock is then within ±0.5 s plus `uncertainty`:

```c
static void _SetRTC(void *ctx, const SSFSNTPCTime_t *t)
{
    SSFPortTick_t now = t->unixSys + (SSFPortGetTick64() - t->localTick);

    (void)ctx;
    (void)SSFRTCSet((now + (SSF_TICKS_PER_SEC / 2u)) / SSF_TICKS_PER_SEC);
}
```

For better than half a second, keep an offset from the local tick (unsigned arithmetic wraps
correctly):

```c
static SSFPortTick_t _unixOffset;
static bool _isUnixOffset;

static void _KeepOffset(void *ctx, const SSFSNTPCTime_t *t)
{
    (void)ctx;
    _unixOffset = t->unixSys - t->localTick;
    _isUnixOffset = true;
}

static bool _UnixNow(SSFPortTick_t *unixSys)
{
    if (_isUnixOffset == false) return false;
    *unixSys = _unixOffset + SSFPortGetTick64();
    return true;
}
```

Each time is a step, forward or back; there is no slewing.

- **Drift.** Between polls the clock runs on the local tick: a 50 ppm oscillator drifts 0.18 s
  an hour, 4.3 s a day. Choose `pollSec` for the accuracy needed (the 24 h default suits a few
  seconds), and keep queries rare: public servers serve many devices.
- **Leap seconds.** `t->leap` passes the indicator on (1: last minute has 61 s, 2: 59 s); nothing
  else is done. Some servers (e.g. `time.google.com`) smear leaps instead; per RFC 8633 list
  only smearing or only non-smearing servers in one Start.
- **Eras.** Timestamps map into the 136-year window from `SSF_SNTPC_CONFIG_ERA_PIVOT_UNIX`
  (2026-01-01), so the 2036 wrap needs no change. Only the first 68 years are taken: a server
  clock before the pivot reads as the far end of the window and is refused as a bad reply (RFC
  8633 §5.2). A product built much later may raise the pivot to its build date.

<a id="security"></a>

## [↑](#ssfsntpc--sntpv4-client) Security

**The time is not authenticated** (no RFC 5905 MACs, no NTS).

- **Off-path attackers are stopped:** a reply must carry the random nonce, come from the
  connected server address and port, and reach that query's random source port (RFC 9109). The
  same applies to Kiss-o'-Death.
- **On-path attackers are not:** whoever sees the request or answers the DNS lookup can send any
  time, a DENY, or a RATE.
- **What the application can add:** bound the step it accepts (e.g. not before its build date),
  cross-check another source (cellular, GNSS), or use servers on its own network. **Confirm the
  time from more than one source before using it for certificate checks**, as a wrong clock can
  make an expired certificate look valid.

<a id="callbacks"></a>

## [↑](#ssfsntpc--sntpv4-client) Callbacks

Both run in ssfsntpc's ssfsm handlers: inside `SSFSMTask()`, or without thread support inside
the call whose event ran at once (`SSFSNTPCTask()`, or `SSFSNTPCStop()` for STOPPED). They may
call `SSFSNTPCGetState()` and `SSFSNTPCStop()`; `Start`, `DeInit` and `Task` assert. Each gets the
context given to `SSFSNTPCInit()`.

<a id="cb-time"></a>

### `SSFSNTPCTimeFn_t` — a new time

<!-- doccheck: skip the typedef from ssfsntpc.h, shown for reference -->
```c
typedef void (*SSFSNTPCTimeFn_t)(void *ctx, const SSFSNTPCTime_t *t);
```

Called once per reply that passes every check. `t` is valid only during the call. The state is
still AWAIT_REPLY; WAIT_POLL follows.

| Field | Meaning |
|-------|---------|
| `unixSys` | UTC Unix time in ticks, true at `localTick` |
| `localTick` | `SSFPortGetTick64()` when the reply arrived |
| `delay` | Round trip less server processing, ticks |
| `uncertainty` | delay / 2 + root delay / 2 + root dispersion, ticks |
| `serverIndex` | Index into `SSFSNTPCOpts_t.servers` |
| `stratum` | 1 to 15 |
| `leap` | Leap indicator 0 to 2 ([Accuracy](#accuracy)) |
| `refId` | Reference ID: at stratum 1 up to four ASCII characters (e.g. `GPS`), else the upstream IPv4 address or a hash |

<a id="cb-event"></a>

### `SSFSNTPCEventFn_t` — events

<!-- doccheck: skip the typedef from ssfsntpc.h, shown for reference -->
```c
typedef void (*SSFSNTPCEventFn_t)(void *ctx, SSFSNTPCEvent_t event, uint8_t serverIndex);
```

Optional. `serverIndex` indexes `SSFSNTPCOpts_t.servers`.

| Event | `serverIndex` | When |
|-------|---------------|------|
| `SSF_SNTPC_EVENT_SERVER_NO_REPLY` | the server | No reply in time, lookup or open failed, or a transport error |
| `SSF_SNTPC_EVENT_SERVER_BAD_REPLY` | the server | Refused after the origin check, or an unknown Kiss-o'-Death code |
| `SSF_SNTPC_EVENT_SERVER_KOD_DENY` | the server | Disabled until the next Start |
| `SSF_SNTPC_EVENT_SERVER_KOD_RSTR` | the server | Disabled until the next Start |
| `SSF_SNTPC_EVENT_SERVER_KOD_RATE` | the server | Interval doubled (at most 7 days); retries at least `rateFloorSec` apart |
| `SSF_SNTPC_EVENT_ALL_SERVERS_FAILED` | last tried | Pass failed; backoff starts |
| `SSF_SNTPC_EVENT_ALL_SERVERS_DISABLED` | last disabled | Idle in DISABLED until Stop |
| `SSF_SNTPC_EVENT_STOPPED` | 0 | Stop finished |

A failed query reports its server's event, then in the same handler `ALL_SERVERS_FAILED` or
`ALL_SERVERS_DISABLED` if it ended the pass. The state is still OPENING or AWAIT_REPLY. If the
callback calls `SSFSNTPCStop()`, nothing more is reported.

<a id="configuration"></a>

## [↑](#ssfsntpc--sntpv4-client) Configuration

`SSFSNTPCOpts_t` fields; 0 selects the default:

| Field | Default | Accepted | Meaning |
|-------|---------|----------|---------|
| `servers`, `serverCount` | — | 1 to `SSF_SNTPC_CONFIG_MAX_SERVERS` | Servers in order of preference |
| `servers[i].host` | — | 1 to `SSF_SNTPC_CONFIG_MAX_HOST_SIZE` − 1 chars, no `:` | IPv4 literal or DNS name |
| `servers[i].port` | 123 | any | UDP port |
| `pollSec` | 86400 (24 h) | 3600 to 604800 (7 days) | Longest interval after a time. RFC 8633 §3.7 advises at most 24 h; use more only if the drift is acceptable |
| `resolveTimeout` | 10 s | up to 60 s, in ticks | Name lookup limit |
| `replyTimeout` | 10 s | up to 60 s, in ticks | Reply limit |
| `startJitterMax` | 10 s | any, in ticks | First query at a random 0 to this. The default favors an early time; if a fleet can power up together, use 5 minutes (RFC 4330 §10) |
| `rateFloorSec` | 7200 (2 h) | 60 to 7200 | Shortest time from a failed query to its retry, for a server that has sent RATE |

**Choosing servers.** With the [NTP Pool](https://www.ntppool.org), get a vendor zone and list its
numbered names (`0.<vendor>.pool.ntp.org`, `1.<vendor>...`), not bare `pool.ntp.org`.

**Choosing `rateFloorSec`.** Keep the default for public servers: RFC 5905 §7.4 requires a client
to slow down after a RATE, and RFC 8633 §5.4 gives 2 h as the longest interval to back off to. Set
it lower only when the device's operator also runs the NTP servers. At 60 s a RATE hardly slows the
first retry, as the backoff already starts at 63 to 70 s.

[`_opt/ssfsntpc_opt.h`](../../_opt/ssfsntpc_opt.h):

| Option | Default | Range | Meaning |
|--------|---------|-------|---------|
| `SSF_SNTPC_CONFIG_MAX_SERVERS` | `3` | 1 to 3 | Servers per Start |
| `SSF_SNTPC_CONFIG_MAX_HOST_SIZE` | `64` | 2 to 256 | Host size including the NUL |
| `SSF_SNTPC_CONFIG_MAX_ROOT_DIST_MS` | `1000` | 1 to 16000 | Largest root distance accepted; includes half the round trip |
| `SSF_SNTPC_CONFIG_ERA_PIVOT_UNIX` | `1767225600` | 0 to 2085978496 | Start of the 2^32 s era window (2026-01-01); times are taken up to 2^31 s after it |
| `SSF_SNTPC_CONFIG_IO_POLL_TICKS` | `SSF_TICKS_PER_SEC / 100` | at least 1 | Task interval requested during a query |

**ssfsm pools.** The client holds at most `SSF_SNTPC_SM_TIMERS` (1) timer and
`SSF_SNTPC_SM_EVENTS` (3) events; it will not compile with smaller pools. Size the pools for the
sum of all modules; the [`_opt/ssfsm_opt.h`](../../_opt/ssfsm_opt.h) defaults fit ssfmqttc,
ssfhttpc at 4 connections and ssfsntpc together.

<a id="resources"></a>

## [↑](#ssfsntpc--sntpv4-client) Resources

Cortex-M4, arm-none-eabi-gcc `-Os`; how the ranges are measured: [README](../../README.md#interfaces). Flash counts this module only; the modules under [Dependencies](#dependencies) add their own.

| Flash | Static RAM | Peak Stack | Heap |
|-------|------------|------------|------|
| 4.0–4.1 KB | 350 B–1.1 KB | 740–750 B | — |

- **Static RAM:** `SSF_SNTPC_CONFIG_MAX_SERVERS` × `SSF_SNTPC_CONFIG_MAX_HOST_SIZE` plus fixed state.
- **Peak Stack:** `SSFSNTPCTask()`; the transport's `open()` and `eventFn` add their own on top of up to about 240 B.
- The ssfsm pools come from `SSFSMInit()` ([ssfsm](../../_fsm/README.md#resources)).

<a id="api-summary"></a>

## [↑](#ssfsntpc--sntpv4-client) API Summary

<a id="functions"></a>

### Functions

| Function | Description |
|----------|-------------|
| [`void SSFSNTPCInit(dgramTransport, timeFn, timeCtxOpt, eventFnOpt, eventCtxOpt)`](#ssfsntpcinit) | Initialize; STOPPED on return |
| [`void SSFSNTPCDeInit(void)`](#ssfsntpcdeinit) | Release; only in STOPPED |
| [`bool SSFSNTPCStart(opts)`](#ssfsntpcstart) | Start with a copy of `opts` |
| [`void SSFSNTPCStop(void)`](#ssfsntpcstop) | Stop; STOPPED is reported later |
| [`bool SSFSNTPCTask(nextTimeoutInOutOpt)`](#ssfsntpctask) | Pump transport I/O |
| [`SSFSNTPCState_t SSFSNTPCGetState(void)`](#ssfsntpcgetstate) | Current state |

### Types

| Symbol | Kind | Description |
|--------|------|-------------|
| `SSFSNTPCOpts_t`, `SSFSNTPCServer_t` | Struct | Start options ([Configuration](#configuration)) |
| `SSFSNTPCTime_t` | Struct | A delivered time ([fields](#cb-time)) |
| `SSFSNTPCTimeFn_t`, `SSFSNTPCEventFn_t` | Callback | [Callbacks](#callbacks) |
| `SSFSNTPCState_t` | Enum | [States](#lifecycle) |
| `SSFSNTPCEvent_t` | Enum | [Events](#cb-event) |

<a id="function-reference"></a>

## [↑](#ssfsntpc--sntpv4-client) Function Reference

<a id="ssfsntpcinit"></a>

### [↑](#functions) [`void SSFSNTPCInit()`](#functions)

<!-- doccheck: skip the prototype from ssfsntpc.h, shown for reference -->
```c
void SSFSNTPCInit(SSFNetTransport_t *dgramTransport, SSFSNTPCTimeFn_t timeFn,
                  void *timeCtxOpt, SSFSNTPCEventFn_t eventFnOpt, void *eventCtxOpt);
```

Seeds the generator, installs the callbacks and registers with ssfsm (initialize ssfsm first).
The client is STOPPED on return, with no event. Asserts if already initialized or if entropy
fails.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `dgramTransport` | in | `SSFNetTransport_t *` | Datagram transport with all six operations; must outlive the client. Non-`NULL`. |
| `timeFn` | in | `SSFSNTPCTimeFn_t` | [Time callback](#cb-time). Non-`NULL`. |
| `timeCtxOpt` | in | `void *` | Its context. May be `NULL`. |
| `eventFnOpt` | in | `SSFSNTPCEventFn_t` | [Event callback](#cb-event). May be `NULL`. |
| `eventCtxOpt` | in | `void *` | Its context; must be `NULL` without `eventFnOpt` |

**Returns:** nothing.

**Example:**

```c
static SSFNetSock_t _sock;

static void _OnTime(void *ctx, const SSFSNTPCTime_t *t)
{
    (*(uint32_t *)ctx)++;
    (void)t;
}

static void _OnEvent(void *ctx, SSFSNTPCEvent_t event, uint8_t serverIndex)
{
    (void)ctx; (void)event; (void)serverIndex;
}

void ExampleInit(void)
{
    static uint32_t timeCount;

    SSFSMInit(SSF_SM_MAX_ACTIVE_EVENTS, SSF_SM_MAX_ACTIVE_TIMERS);
    SSFNetSockInit(&_sock, SSF_NETSOCK_TYPE_UDP);
    SSFSNTPCInit(&_sock.transport, _OnTime, &timeCount, _OnEvent, NULL);
}
```

---

<a id="ssfsntpcdeinit"></a>

### [↑](#functions) [`void SSFSNTPCDeInit()`](#functions)

<!-- doccheck: skip the prototype from ssfsntpc.h, shown for reference -->
```c
void SSFSNTPCDeInit(void);
```

Unregisters from ssfsm and clears the client; the transport is untouched. Valid only in
STOPPED, after the STOPPED event; asserts otherwise, if not initialized, or from a callback.

**Returns:** nothing.

<a id="ex-deinit"></a>

**Example:**

<!-- doccheck: body -->
```c
SSFSNTPCStop();
(void)SSFSMTask(NULL);                      /* reaches STOPPED */
SSF_ASSERT(SSFSNTPCGetState() == SSF_SNTPC_STATE_STOPPED);
SSFSNTPCDeInit();
```

---

<a id="ssfsntpcstart"></a>

### [↑](#functions) [`bool SSFSNTPCStart()`](#functions)

<!-- doccheck: skip the prototype from ssfsntpc.h, shown for reference -->
```c
bool SSFSNTPCStart(const SSFSNTPCOpts_t *opts);
```

Checks and copies `opts` and starts; the first query follows a random 0 to `startJitterMax`.
Asserts if not initialized, from a callback, or unless STOPPED.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `opts` | in | `const SSFSNTPCOpts_t *` | [Options](#configuration); may be discarded after the call. Non-`NULL`, as are `servers` and its first `serverCount` hosts. |

**Returns:** `true` if started; `false`, with nothing changed, if a field is outside the
[accepted range](#configuration) (count, host length, `:` in a host, `pollSec`, timeouts,
`rateFloorSec`).

**Example:**

<!-- doccheck: body -->
```c
static const SSFSNTPCServer_t servers[] =
{
    { "0.vendor.pool.ntp.org", 0 },          /* Your NTP Pool vendor zone */
    { "1.vendor.pool.ntp.org", 0 },
    { "2.vendor.pool.ntp.org", 0 },
};
SSFSNTPCOpts_t opts;

memset(&opts, 0, sizeof(opts));             /* 0 fields take the defaults */
opts.servers = servers;
opts.serverCount = 3;
opts.pollSec = 6u * 3600u;                  /* every 6 hours */
if (SSFSNTPCStart(&opts) == false) { /* refused */ }
```

---

<a id="ssfsntpcstop"></a>

### [↑](#functions) [`void SSFSNTPCStop()`](#functions)

<!-- doccheck: skip the prototype from ssfsntpc.h, shown for reference -->
```c
void SSFSNTPCStop(void);
```

Stops from any started state; may be called from a callback. Valid once per successful Start
([Stopping](#lifecycle)). Asserts if not initialized or not started.

**Returns:** nothing.

<a id="ex-stop"></a>

**Example:**

```c
static void _OnEventStop(void *ctx, SSFSNTPCEvent_t event, uint8_t serverIndex)
{
    (void)ctx; (void)serverIndex;
    /* every server refused: stop, and Start later with other servers */
    if (event == SSF_SNTPC_EVENT_ALL_SERVERS_DISABLED) SSFSNTPCStop();
}
```

---

<a id="ssfsntpctask"></a>

### [↑](#functions) [`bool SSFSNTPCTask()`](#functions)

<!-- doccheck: skip the prototype from ssfsntpc.h, shown for reference -->
```c
bool SSFSNTPCTask(SSFPortTick_t *nextTimeoutInOutOpt);
```

Pumps the query in progress: finishes the open and sends while OPENING, reads up to 4
datagrams while AWAIT_REPLY. The state machine acts on the result at the next `SSFSMTask()`
(at once without thread support). Asserts if not initialized or from a callback.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `nextTimeoutInOutOpt` | in-out | `SSFPortTick_t *` | Lowered to `SSF_SNTPC_CONFIG_IO_POLL_TICKS` during a query. May be `NULL`. |

**Returns:** `true` if it found something or more may be waiting: run the loop again before
sleeping.

**Example:** see [Running](#lifecycle).

---

<a id="ssfsntpcgetstate"></a>

### [↑](#functions) [`SSFSNTPCState_t SSFSNTPCGetState()`](#functions)

<!-- doccheck: skip the prototype from ssfsntpc.h, shown for reference -->
```c
SSFSNTPCState_t SSFSNTPCGetState(void);
```

Returns the [state](#lifecycle). After Stop it keeps the started state until ssfsm handles the
stop. Asserts if not initialized. WAIT_POLL does not show that the time is known, as a RATE leads
there too: note that in the [time callback](#cb-time), as the [Example](#example) does.

**Returns:** the state.

**Example:**

<!-- doccheck: body -->
```c
/* After SSFSNTPCStop(): may the client be started again, or deinitialized? */
bool isStopped = (SSFSNTPCGetState() == SSF_SNTPC_STATE_STOPPED);
(void)isStopped;
```

<a id="known-trade-offs"></a>

## [↑](#ssfsntpc--sntpv4-client) Known Trade-offs

- **One server per poll is believed** (SNTP). A synchronized but wrong server is not detected;
  RFC 8633 wants four or more servers for voting.
- **No authentication** ([Security](#security)) and **no clock discipline** ([Accuracy](#accuracy)).
- **First address only:** a name whose first address is down fails that query.
- **RATE holds the client on that server** for the doubled interval, with no time meanwhile.
  If the query after it is lost, a lone server is not asked again for `rateFloorSec`.
- **DISABLED needs Stop and Start** from the application.
- Failure events repeat on every failed pass, at most once per `pollSec` once backed off.
- **IPv4 only.**

<a id="example"></a>

## [↑](#ssfsntpc--sntpv4-client) Example

Start, set ssfrtc from the first time, then stop:

```c
static SSFNetSock_t _exSock;
static bool _isTimeKnown;

static void _TimeFn(void *ctx, const SSFSNTPCTime_t *t)
{
    SSFPortTick_t unixSysNow = t->unixSys + (SSFPortGetTick64() - t->localTick);

    (void)ctx;
    (void)SSFRTCSet((unixSysNow + (SSF_TICKS_PER_SEC / 2u)) / SSF_TICKS_PER_SEC);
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
        { "0.vendor.pool.ntp.org", 0 },     /* Your NTP Pool vendor zone */
        { "1.vendor.pool.ntp.org", 0 },
        { "192.0.2.1", 0 },                 /* A local server by address */
    };
    SSFSNTPCOpts_t opts;

    (void)SSFRTCInit();
    SSFSMInit(SSF_SM_MAX_ACTIVE_EVENTS, SSF_SM_MAX_ACTIVE_TIMERS);
    SSFNetSockInit(&_exSock, SSF_NETSOCK_TYPE_UDP);
    SSFSNTPCInit(&_exSock.transport, _TimeFn, NULL, _EventFn, NULL);

    memset(&opts, 0, sizeof(opts));   /* 0 fields take the defaults */
    opts.servers = servers;
    opts.serverCount = 3;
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
    SSFNetSockDeInit(&_exSock);
    SSFSMDeInit();
}
```
