# ssfsntpc — SNTPv4 Client

[SSF](../README.md) | [Network](README.md)

A non-blocking SNTPv4 client (RFC 5905 section 14, with RFC 8633 and RFC 9109). Once started it
runs on its own: it asks one of up to three configured NTP servers for the time, fails over to
the next when one does not answer, polls again at a fixed interval, and calls the application
with each new time. The application decides whether and how to set its clock.

The application supplies a datagram transport ([`ssfnet.h`](ssfnet.h)), normally
[ssfnetsock](README.md#ssfnetsock-tcp-and-udp-transport) in UDP mode, a time callback, an
optional event callback, and the options. The protocol logic and timers run on the
[ssfsm](../_fsm/README.md) state machine; transport I/O runs in `SSFSNTPCTask()`. Both are driven
from one application loop on one thread. No heap use, no floating point, no blocking calls.

> **Validation.** Unit tested: every line, with and without thread support, under ASan and
> UBSan. Fuzzed: the reply parser against an exact reference, and the client against hostile
> reply sequences ([`fuzz_sntpc`](../unittest/tools/fuzz/README.md)). Run against chronyd and a scripted
> server over real UDP sockets, and against pool.ntp.org, Cloudflare, NIST and Google
> ([sntpc-interop](../unittest/tools/sntpc-interop/README.md)). Built and tested with each option at its
> edges (1 and 2 servers, a 2-byte host, a 1 ms and a 16 s root-distance limit, a 1-tick I/O
> poll, the era pivot at 0 and at its maximum, thread support 0) by
> [`features.sh`](../unittest/tools/config-matrix/features.sh), and with ssfsm's pools at their floor (1
> timer, 3 events); unit tested on 12 32-bit, 64-bit and big-endian targets under QEMU
> ([cross-test](../unittest/tools/cross-test/README.md)); compiled without warnings for 16-bit PIC24
> (XC16) and Cortex-M4. Not compiled or run on Windows: ssfnetsock's Windows datagram paths are
> untested.

<!-- doccheck: include ssfsm.h ssfnetsock.h ssfsntpc.h ssfrtc.h -->

[Dependencies](#dependencies) | [Design](#design) | [Lifecycle](#lifecycle) | [Replies and Time](#replies-and-time) | [Accuracy](#accuracy) | [Security](#security) | [Stack and Size](#stack-and-size) | [Callbacks](#callbacks) | [Configuration](#configuration) | [API Summary](#api-summary) | [Function Reference](#function-reference) | [Known Trade-offs](#known-trade-offs) | [Example](#example)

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

ssfsntpc does not use [ssfrtc](../_time/ssfrtc.md); the application may set it from the time
callback ([Accuracy](#accuracy)).

<a id="design"></a>

## [↑](#ssfsntpc--sntpv4-client) Design

- **One client.** The client is a singleton. All calls come from the thread that runs
  `SSFSMTask()` and `SSFSNTPCTask()`.
- **Seeded once.** `SSFSNTPCInit()` seeds its generator from `SSFPortGetEntropy()`, which blocks
  until it has entropy; a `false` return is a platform fault and asserts. Start / Stop cycles
  continue the same sequence.
- **Options are copied.** `SSFSNTPCStart()` checks the options and copies them, so the
  application's options, server table and strings may change or go away after it returns. It
  returns `false`, with nothing changed, for a value no client could use
  ([Configuration](#configuration)).
- **One query at a time.** Each query opens the transport (so a fresh source port and a fresh
  name lookup), sends one request with a new random nonce, waits for the reply and closes the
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
  server is asked twice within a pass, so none is retried sooner than about 64 s. The first query
  after Start waits a random 0 to `startJitterMax`, so devices powered on together do not ask in
  step.
- **Kiss-o'-Death.** Acted on only after the reply passed the length, header and nonce checks.
  - DENY or RSTR: the server is not asked again until the next `SSFSNTPCStart()`
    (`SSF_SNTPC_EVENT_SERVER_KOD_DENY` / `_RSTR`); the query fails over. When every server is
    disabled the client reports `SSF_SNTPC_EVENT_ALL_SERVERS_DISABLED` and stays in DISABLED,
    doing nothing, until `SSFSNTPCStop()`; a new Start enables every server again.
  - RATE: the server's poll interval doubles, up to 7 days, until the next Start
    (`SSF_SNTPC_EVENT_SERVER_KOD_RATE`). The client stays on it and waits that interval; no time
    is delivered for this query and there is no failover.
  - Any other code: a bad reply (`SSF_SNTPC_EVENT_SERVER_BAD_REPLY`); the server stays enabled.
- **The loop.** State changes, timers and callbacks run in ssfsm handlers; `SSFSNTPCTask()` only
  does transport I/O and tells the machine what it found. Run `SSFSMTask()`, then
  `SSFSNTPCTask()`, then wait up to the lower of their next timeouts. While a query is resolving
  or awaiting its reply, `SSFSNTPCTask()` lowers `*nextTimeoutOpt` to
  `SSF_SNTPC_CONFIG_IO_POLL_TICKS`, as there is nothing to wait on before the socket exists.
- **IPv4 only.** A host is an IPv4 literal or a DNS name resolved to IPv4; only the first
  address of a lookup is used. A host holding `:` (an IPv6 literal) makes Start return `false`.
- **Contract checks (DBC).** Every function checks its arguments and the module state.
  Internal helpers with nothing to check have no contract checks: `_SSFSNTPCFracToTicks()`,
  `_SSFSNTPCNTPToUnixSys()`, `_SSFSNTPCDelayTolerance()`, `_SSFSNTPCRandomUpTo()`,
  `_SSFSNTPCJitter()` and `_SSFSNTPCStartWait()` (every value is valid), `_SSFSNTPCRandom64()`
  (no arguments) and `_SSFSNTPCPollSoon()` (its only argument is optional).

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
| `SSF_SNTPC_STATE_STOPPED` | Initialized, not running. `Start()` and `DeInit()` are valid here only |
| `SSF_SNTPC_STATE_WAIT_START` | Started; a random 0 to `startJitterMax` before the first query |
| `SSF_SNTPC_STATE_OPENING` | Resolving the server's name and opening the socket; the request is sent from here |
| `SSF_SNTPC_STATE_AWAIT_REPLY` | Request sent; waiting for the reply |
| `SSF_SNTPC_STATE_WAIT_POLL` | A time was delivered (or the server sent RATE); waiting the server's `pollSec` |
| `SSF_SNTPC_STATE_WAIT_RETRY` | A pass failed; waiting out the backoff |
| `SSF_SNTPC_STATE_DISABLED` | Every server sent DENY or RSTR. No timer, no I/O; only `Stop()` leaves it |

**Start and stop.** `SSFSNTPCStop()` is valid once per successful Start, in any started state.
STOPPED is reached, and reported with `SSF_SNTPC_EVENT_STOPPED`, when ssfsm handles the stop:
with thread support, at the next `SSFSMTask()`; without it, inside `SSFSNTPCStop()` itself (or,
called from a callback, at the next `SSFSMTask()`). A query in progress is abandoned and its
transport closed. From the moment `SSFSNTPCStop()` is called, no callback but
`SSF_SNTPC_EVENT_STOPPED` runs and no new query starts, even for a reply or timeout ssfsm had
already queued. Start and DeInit must wait for STOPPED. A new Start begins from scratch: every
server enabled, each at the configured `pollSec`, the backoff at 64 s, and a new start delay.

**Running.** Once started the client needs nothing from the application but the loop. A typical
application runs it for ever:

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

`next` is long (up to the poll interval) while the client waits, and
`SSF_SNTPC_CONFIG_IO_POLL_TICKS` (10 ms by default) while a query is in flight, normally for well
under a second per poll.

<a id="replies-and-time"></a>

## [↑](#ssfsntpc--sntpv4-client) Replies and Time

**The request** is 48 bytes: LI 0, version 4, mode 3 (client), every other field zero, and a
random nonzero 64-bit nonce in the Transmit Timestamp (zero would match a reply whose Origin
Timestamp is zero). Nothing in it reveals the device's clock.

**A reply is refused** when the first of these checks fails, in this order:

| Check | Refused when |
|-------|--------------|
| Length | Shorter than 48 bytes. Anything past 48 bytes (extension fields, a MAC) is ignored |
| Header | Mode is not 4 (server), or the version is not 4 or 3 |
| Origin | The Origin Timestamp is not the request's nonce: a late, duplicate or spoofed reply |
| Kiss-o'-Death | Stratum 0. No time is taken; the kiss code is acted on (see [Design](#design)) |
| Synchronized | Stratum 16 or more, or leap indicator 3 |
| Timestamps | The server's Receive (T2) or Transmit (T3) timestamp is zero, or T3 is earlier than T2 |
| Delay | The round-trip delay is below zero by more than 1 tick plus the server's precision (at most 1 s); a smaller negative delay counts as 0 |
| Distance | delay / 2 + root delay / 2 + root dispersion exceeds `SSF_SNTPC_CONFIG_MAX_ROOT_DIST_MS` |

A refusal by the length, header or origin check discards the datagram and the client keeps
waiting; a refusal by a later check is `SSF_SNTPC_EVENT_SERVER_BAD_REPLY`. Root delay and root
dispersion are unsigned (RFC 5905); a negative value from an old NTPv3 server reads as about 18
hours and fails the distance check.

**The time.** With T1 and T4 the local ticks (`SSFPortGetTick64()`) when the request was sent
and the reply arrived:

- delay = (T4 − T1) − (T3 − T2), then at least 0
- `unixSys` = T3 + delay / 2, the server's clock at local tick `localTick` = T4
- `uncertainty` = delay / 2 + root delay / 2 + root dispersion, the reply's root distance

All in integer SSF ticks; the time is exact to one tick, not better.

<a id="accuracy"></a>

## [↑](#ssfsntpc--sntpv4-client) Accuracy

**What a time means.** `unixSys` is UTC Unix time in SSF ticks, true at local tick `localTick`,
the moment the reply arrived. The callback runs a little later (when ssfsm gets to the event),
so the time now is `unixSys + (SSFPortGetTick64() − localTick)`. `uncertainty` bounds how far
`unixSys` may be from the server's reference clock: half the round trip plus the server's own
root distance.

**Setting a clock.** ssfsntpc never sets a clock. `SSFRTCSet()` takes whole Unix seconds, so
round to the nearest one; the clock is then within ±0.5 s plus `uncertainty`:

```c
static void _SetRTC(void *ctx, const SSFSNTPCTime_t *t)
{
    SSFPortTick_t now = t->unixSys + (SSFPortGetTick64() - t->localTick);

    (void)ctx;
    (void)SSFRTCSet((now + (SSF_TICKS_PER_SEC / 2u)) / SSF_TICKS_PER_SEC);
}
```

`SSFRTCInit()` must have run first. For better than half a second, keep the offset from the local
tick instead, and read the time from it (unsigned arithmetic wraps correctly):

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

Each new time steps the clock, forward or back, by the drift since the last one; ssfsntpc does
no slewing.

**Drift between polls.** Between times the clock runs on the local tick. A 50 ppm oscillator
gains or loses up to 0.18 s an hour, 4.3 s a day and 30 s a week. Choose `pollSec` from the
accuracy needed: the default 24 h suits a device that needs its clock to a few seconds; for
better, poll more often (down to 1 h) or use a better oscillator. Keep queries rare: public
servers serve many devices.

**Leap seconds.** The leap indicator is passed on in `t->leap` (0 none, 1 the last minute of the
UTC day has 61 seconds, 2 it has 59); ssfsntpc does nothing else with it. Unix time has no leap
seconds, so after a leap the local clock is a second off until the next time arrives. Some
servers (for example `time.google.com`) smear a leap second over many hours instead, so around
a leap they differ from other servers by up to a second. RFC 8633 advises against mixing the
two: list only smearing or only non-smearing servers in one Start.

**Eras.** An NTP timestamp holds seconds modulo 2^32 and wraps on 2036-02-07. The client maps
every timestamp into the window from `SSF_SNTPC_CONFIG_ERA_PIVOT_UNIX` (default 2026-01-01) to
about 136 years later, so 2036 needs no change. The pivot is not a sanity floor: a server sending
a time before the pivot yields a time in the next era (after 2162 by default). Such servers
usually also fail the synchronized or Kiss-o'-Death checks. A product built long after 2026 may
raise the pivot to its build date.

<a id="security"></a>

## [↑](#ssfsntpc--sntpv4-client) Security

The time is **not authenticated**: neither symmetric-key MACs (RFC 5905) nor Network Time
Security (RFC 8915) are supported.

- **Off-path attackers are stopped.** A forged reply must carry the request's random 64-bit
  nonce, come from the server's address and port (the socket is connected) and reach the random
  source port of that one query (RFC 9109). A Kiss-o'-Death is believed only from such a reply,
  so an off-path sender cannot disable a server or slow polling either.
- **On-path attackers are not.** Anyone who sees the request, or answers the DNS lookup, can
  send any time, a DENY that disables a server until the next Start, or a RATE that slows
  polling.
- **What an application can add.** Bound the step it accepts (for example, refuse a time far
  from its clock once it has one, or before its build date); cross-check against another source
  it trusts (a cellular network time, a GNSS receiver); use servers on a network it controls.
  When the time feeds certificate checks, a wrong clock can make an expired certificate look
  valid: confirm the time from more than one source before relying on it for that.

<a id="stack-and-size"></a>

## [↑](#ssfsntpc--sntpv4-client) Stack and Size

Measured 2026-12-03 at commit 1ab8b84 on Cortex-M4 with arm-none-eabi-gcc 15.2 `-Os`, thread
support 0 and the default options, by [`tools/stack-usage/run.sh`](../tools/stack-usage/run.sh).
Stack is the sum of frames along the deepest static call path, including the handlers ssfsm
dispatches. Size is a linked image (`--gc-sections`) that keeps every public function of the
modules named. Other compilers and options give other numbers.

**Stack, bytes.** Each figure covers the call and everything it calls directly, but not the
transport and the app callbacks, which are called through pointers (next table). A posted event
runs inside the call that posts it when ssfsm is idle, so `Start()`, `Stop()` and
`SSFSNTPCTask()` include a state handler. Every peak ends in the same place: a handler entering
a wait draws its jitter from [ssfprng](../_crypto/ssfprng.md) (AES), about 540 bytes of the
total. `Init()` and `DeInit()` run a state's entry or exit, which the analysis counts as any
handler.

| Call | Peak |
|---|---|
| `SSFSNTPCTask()` | 744 |
| `SSFSMTask()` running the client's handler | 736 |
| `SSFSNTPCStart()` | 712 |
| `SSFSNTPCInit()` | 696 |
| `SSFSNTPCStop()` | 672 |
| `SSFSNTPCDeInit()` | 648 |
| `SSFSNTPCGetState()` | 8 |

**Stack in use where a pointer is called.** Add the callee's own need to these:

| Called | Under `SSFSNTPCTask()` | Under `SSFSMTask()` |
|---|---|---|
| transport `open()` | 240 | 232 |
| `eventFn` | 216 | 208 |
| transport `close()` | 208 | 200 |
| `timeFn` | 176 | 168 |
| transport `pollOpen()`, `send()`, `recv()` | 72 | — |

`Start()` and `Stop()` reach the same pointers with less in use (32 and 72 bytes less than
`SSFSNTPCTask()`). So the application's main loop needs the largest of 744, 240 plus the
transport's `open()` (name resolution, on most stacks the heaviest), and 216 plus its own
`eventFn`.

**Size, bytes** (flash = text + data, RAM = bss; ssfsntpc allocates no heap, and ssfsm's event
and timer pools are allocated by `SSFSMInit()`):

| Image | Flash | RAM |
|---|---|---|
| ssfsntpc alone | 11,390 | 1,240 |
| ssfmqttc and ssftlsc | 106,767 | 1,116 |
| the same with ssfsntpc | 110,679 | 1,648 |

On its own ssfsntpc links ssfsm (2,013), ssfaes (1,536, for ssfprng), ssfll, ssfprng,
ssfmpool, ssfstr and ssfcrypt; the module itself is 3,778 bytes. The rest is the C library:
libgcc's 64-bit divide and the allocator and startup code ssfmpool brings. Added to an
MQTT-over-TLS image, which already has those, it costs 3,912 bytes of flash and 532 of RAM
(its context, 528 bytes, which holds a copy of each server's host name, 64 bytes
each by default).

<a id="callbacks"></a>

## [↑](#ssfsntpc--sntpv4-client) Callbacks

Both callbacks run from ssfsntpc's ssfsm handlers: inside `SSFSMTask()`, or, with
`SSF_CONFIG_ENABLE_THREAD_SUPPORT` 0, inside the call whose event ssfsm ran at once
(`SSFSNTPCTask()` for a reply or transport failure, `SSFSNTPCStop()` for STOPPED). From either
callback the application may call `SSFSNTPCGetState()` and `SSFSNTPCStop()`; `SSFSNTPCStart()`,
`SSFSNTPCDeInit()` and `SSFSNTPCTask()` assert. Each gets the context given to `SSFSNTPCInit()`.

<a id="cb-time"></a>

### `SSFSNTPCTimeFn_t` — a new time

<!-- doccheck: skip the typedef from ssfsntpc.h, shown for reference -->
```c
typedef void (*SSFSNTPCTimeFn_t)(void *ctx, const SSFSNTPCTime_t *t);
```

Called with every reply that passes all the checks, once per successful poll, whether or not
the time changed. `t` is valid only during the call: copy what is needed.

| Field | Meaning |
|-------|---------|
| `unixSys` | UTC Unix time in SSF ticks, true at `localTick` |
| `localTick` | `SSFPortGetTick64()` when the reply arrived |
| `delay` | Round-trip delay less the server's processing time, ticks |
| `uncertainty` | delay / 2 + root delay / 2 + root dispersion, ticks |
| `serverIndex` | The server that answered, an index into `SSFSNTPCOpts_t.servers` |
| `stratum` | 1 (attached to a reference clock) to 15 |
| `leap` | Leap indicator 0 to 2 ([Accuracy](#accuracy)) |
| `refId` | The server's reference ID: at stratum 1 up to four ASCII characters naming the reference (e.g. `GPS`), else its upstream server's IPv4 address or a hash |

Inside it `SSFSNTPCGetState()` returns AWAIT_REPLY; WAIT_POLL follows.

<a id="cb-event"></a>

### `SSFSNTPCEventFn_t` — events

<!-- doccheck: skip the typedef from ssfsntpc.h, shown for reference -->
```c
typedef void (*SSFSNTPCEventFn_t)(void *ctx, SSFSNTPCEvent_t event, uint8_t serverIndex);
```

Optional. `serverIndex` is the server the event is about, an index into `SSFSNTPCOpts_t.servers`.

| Event | `serverIndex` | When |
|-------|---------------|------|
| `SSF_SNTPC_EVENT_SERVER_NO_REPLY` | the server | A query got no reply in time, the lookup or open failed, or the transport reported an error |
| `SSF_SNTPC_EVENT_SERVER_BAD_REPLY` | the server | The reply failed a check after the origin check, or was a Kiss-o'-Death with a code other than DENY, RSTR or RATE |
| `SSF_SNTPC_EVENT_SERVER_KOD_DENY` | the server | DENY: the server is disabled until the next Start |
| `SSF_SNTPC_EVENT_SERVER_KOD_RSTR` | the server | RSTR: the server is disabled until the next Start |
| `SSF_SNTPC_EVENT_SERVER_KOD_RATE` | the server | RATE: the server's interval doubled (at most 7 days); the client waits it on that server |
| `SSF_SNTPC_EVENT_ALL_SERVERS_FAILED` | the last server tried | Every enabled server failed in this pass; the backoff wait starts |
| `SSF_SNTPC_EVENT_ALL_SERVERS_DISABLED` | the last server disabled | Every server is disabled; the client idles in DISABLED until Stop |
| `SSF_SNTPC_EVENT_STOPPED` | 0 | Stop has finished; the client is in STOPPED |

A failed query reports its server's event and then, in the same handler, `ALL_SERVERS_FAILED` if
it ends the pass or `ALL_SERVERS_DISABLED` if it disabled the last server. A failed pass over
three servers thus reports four events. Inside these the state is still the one the query failed
in (OPENING or AWAIT_REPLY). If the callback calls `SSFSNTPCStop()`, nothing more is reported
and no other server is tried: STOPPED follows.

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

**Choosing servers.** Up to three, in order of preference, all smearing or all not
([Accuracy](#accuracy)). A product using the [NTP Pool](https://www.ntppool.org) should get its
own vendor zone from the Pool and use its names (`0.<vendor>.pool.ntp.org`,
`1.<vendor>.pool.ntp.org`, ...), not the bare `pool.ntp.org`; the numbered names give different
servers, so one per entry spreads the queries. Each query looks the name up again, so a pool
name moves between servers over time.

[`_opt/ssfsntpc_opt.h`](../_opt/ssfsntpc_opt.h):

| Option | Default | Range | Meaning |
|--------|---------|-------|---------|
| `SSF_SNTPC_CONFIG_MAX_SERVERS` | `3` | 1 to 3 | Servers a Start may name |
| `SSF_SNTPC_CONFIG_MAX_HOST_SIZE` | `64` | 2 to 256 | Host size including the NUL |
| `SSF_SNTPC_CONFIG_MAX_ROOT_DIST_MS` | `1000` | 1 to 16000 | Largest root distance accepted in a reply; it includes half the round trip, so a limit under half the round trip to a server accepts nothing from it |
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

<a id="functions"></a>

### Functions

| | Function | Description |
|-|----------|-------------|
| [e.g.](#ex-init) | [`void SSFSNTPCInit(dgramTransport, timeFn, timeCtxOpt, eventFnOpt, eventCtxOpt)`](#ssfsntpcinit) | Seeds the generator and registers with ssfsm; STOPPED on return, with no STOPPED event |
| [e.g.](#ex-deinit) | [`void SSFSNTPCDeInit(void)`](#ssfsntpcdeinit) | Releases the client; only in STOPPED |
| [e.g.](#ex-start) | [`bool SSFSNTPCStart(opts)`](#ssfsntpcstart) | Starts with a copy of `opts`; `false`, nothing changed, if a value is refused |
| [e.g.](#ex-stop) | [`void SSFSNTPCStop(void)`](#ssfsntpcstop) | Stops the client; STOPPED is reported when ssfsm handles it |
| [e.g.](#ex-task) | [`bool SSFSNTPCTask(nextTimeoutOpt)`](#ssfsntpctask) | Pumps transport I/O; `true` if it found something (run the loop again at once) |
| [e.g.](#ex-getstate) | [`SSFSNTPCState_t SSFSNTPCGetState(void)`](#ssfsntpcgetstate) | Returns the state |

<a id="function-reference"></a>

## [↑](#ssfsntpc--sntpv4-client) Function Reference

<a id="ssfsntpcinit"></a>

### [↑](#functions) [`void SSFSNTPCInit()`](#functions)

<!-- doccheck: skip the prototype from ssfsntpc.h, shown for reference -->
```c
void SSFSNTPCInit(SSFNetTransport_t *dgramTransport, SSFSNTPCTimeFn_t timeFn,
                  void *timeCtxOpt, SSFSNTPCEventFn_t eventFnOpt, void *eventCtxOpt);
```

Seeds the client's generator from `SSFPortGetEntropy()`, installs the callbacks and registers
the client with ssfsm, which must already be initialized. The transport must be a datagram one
and must outlive the client. The client is STOPPED on return; no event is reported for that
initial state.

Asserts if already initialized, if the transport or any of its six operations is `NULL`, if
`timeFn` is `NULL`, if an event context is given without an event callback, or if
`SSFPortGetEntropy()` fails.

**Returns:** Nothing.

<a id="ex-init"></a>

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

Unregisters the client from ssfsm and clears it. Valid only in STOPPED: after a Stop, once the
STOPPED event has been reported. The transport is not touched; deinitialize it afterwards.

Asserts if not initialized, if called from a callback, or if the client is started or not yet
STOPPED.

**Returns:** Nothing.

<a id="ex-deinit"></a>

**Example:**

<!-- doccheck: body -->
```c
SSFSNTPCStop();
(void)SSFSMTask(NULL);                      /* Let ssfsm reach STOPPED */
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

Checks `opts`, copies it (server names included) and starts the client: the first query follows
after a random 0 to `startJitterMax`. Every server starts enabled, at `pollSec`, with the backoff
at 64 s.

Returns `false`, with nothing changed, if `serverCount` is 0 or above
`SSF_SNTPC_CONFIG_MAX_SERVERS`, if a host is empty, does not fit in
`SSF_SNTPC_CONFIG_MAX_HOST_SIZE` with its NUL or holds a `:`, if `pollSec` is neither 0 nor 3600
to 604800, or if `resolveTimeout` or `replyTimeout` is above 60 s.

Asserts if not initialized, if called from a callback, if the client is started or not yet
STOPPED, or if `opts`, `opts->servers` or the host of any of the first `serverCount` servers is
`NULL`.

**Returns:** `true` if started, `false` if an option was refused.

<a id="ex-start"></a>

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
opts.pollSec = 6u * 3600u;                  /* Every 6 hours */
if (SSFSNTPCStart(&opts) == false) { /* An option was refused */ }
```

---

<a id="ssfsntpcstop"></a>

### [↑](#functions) [`void SSFSNTPCStop()`](#functions)

<!-- doccheck: skip the prototype from ssfsntpc.h, shown for reference -->
```c
void SSFSNTPCStop(void);
```

Stops the client from any started state, DISABLED included; may be called from a callback. A
query in progress is abandoned and its transport closed. From this call on no callback runs but
`SSF_SNTPC_EVENT_STOPPED`, and no new query starts. The client is STOPPED, and that event
reported, when ssfsm handles the stop ([Lifecycle](#lifecycle)). Valid once per successful
Start.

Asserts if not initialized or not started.

**Returns:** Nothing.

<a id="ex-stop"></a>

**Example:**

```c
static void _OnEventStop(void *ctx, SSFSNTPCEvent_t event, uint8_t serverIndex)
{
    (void)ctx; (void)serverIndex;
    /* Every server refused service: stop, and try again later with a new Start */
    if (event == SSF_SNTPC_EVENT_ALL_SERVERS_DISABLED) SSFSNTPCStop();
}
```

---

<a id="ssfsntpctask"></a>

### [↑](#functions) [`bool SSFSNTPCTask()`](#functions)

<!-- doccheck: skip the prototype from ssfsntpc.h, shown for reference -->
```c
bool SSFSNTPCTask(SSFPortTick_t *nextTimeoutOpt);
```

Pumps the query in progress: while OPENING, finishes the open and sends the request; while
AWAIT_REPLY, reads up to 4 datagrams. What it finds (sent, a reply, a failure) goes to the state
machine, which acts on it at the next `SSFSMTask()` (or at once without thread support). Does
nothing when stopped, between queries, or until the machine has taken the last finding. While a
query is in progress it lowers `*nextTimeoutOpt`, if given, to `SSF_SNTPC_CONFIG_IO_POLL_TICKS`.

Asserts if not initialized or if called from a callback.

**Returns:** `true` if it found something or more datagrams may be waiting: run `SSFSMTask()`
and `SSFSNTPCTask()` again before sleeping. `false` otherwise.

<a id="ex-task"></a>

**Example:** see [Running](#lifecycle).

---

<a id="ssfsntpcgetstate"></a>

### [↑](#functions) [`SSFSNTPCState_t SSFSNTPCGetState()`](#functions)

<!-- doccheck: skip the prototype from ssfsntpc.h, shown for reference -->
```c
SSFSNTPCState_t SSFSNTPCGetState(void);
```

Returns the state ([Lifecycle](#lifecycle)). After Stop it stays the started state it was in
until ssfsm handles the stop.

Asserts if not initialized.

**Returns:** The state.

<a id="ex-getstate"></a>

**Example:**

<!-- doccheck: body -->
```c
/* Has the client had a time, and is it polling normally? */
bool isSynced = (SSFSNTPCGetState() == SSF_SNTPC_STATE_WAIT_POLL);
(void)isSynced;
```

<a id="known-trade-offs"></a>

## [↑](#ssfsntpc--sntpv4-client) Known Trade-offs

- **One server at a time.** Each poll asks one server and believes it (SNTP, RFC 5905 section
  14). A server that is synchronized but wrong is not detected; with three servers a vote would
  be weak anyway (RFC 8633 recommends four or more for that). Asking every server and taking the
  median is a possible later addition.
- **No authentication.** See [Security](#security).
- **No clock discipline.** Each time is a step; between polls the clock drifts at the local
  oscillator's rate ([Accuracy](#accuracy)).
- **First address only.** Each lookup uses only the first IPv4 address returned. A name whose
  first address is down fails that query, though the next lookup may return another.
- **RATE holds the client on that server.** After a RATE the client waits the server's doubled
  interval and does not try the other servers meanwhile, so no time arrives until then.
- **DISABLED needs the application.** When every server has sent DENY or RSTR the client stops
  asking until the application calls Stop and Start, which enables every server again.
- **Repeated events.** `SSF_SNTPC_EVENT_ALL_SERVERS_FAILED` and the per-server events are
  reported on every failed pass, which once the backoff has grown is at most once per
  `pollSec`.
- **IPv4 only.** ssfnet has no IPv6 yet.

<a id="example"></a>

## [↑](#ssfsntpc--sntpv4-client) Example

Start the client, wait for the first time and set ssfrtc from it, then stop:

```c
static SSFNetSock_t _exSock;
static bool _isTimeKnown;

static void _TimeFn(void *ctx, const SSFSNTPCTime_t *t)
{
    /* UTC now, in ticks: t->unixSys was true at local tick t->localTick */
    SSFPortTick_t unixSysNow = t->unixSys + (SSFPortGetTick64() - t->localTick);

    (void)ctx;
    /* To the nearest second: within +/-0.5 s plus t->uncertainty */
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
