# ssfsntpc — SNTPv4 Client

[SSF](../README.md) | [Network](README.md)

> **Status: in development.** This is the M01 skeleton: options are checked and copied, and the
> client starts and stops, but it does not query a server yet. The queries, reply checks, Kiss-o'-
> Death handling and the time callback arrive in later steps (see `sntpc_plan.txt`).

A non-blocking SNTPv4 client (RFC 5905 section 14, with RFC 8633 and RFC 9109). Once started it
runs on its own: it asks one of up to three configured NTP servers for the time, fails over to
the next when one does not answer, polls again at a fixed interval, and calls the application
with each new time. The application decides whether and how to set its clock.

The application supplies a datagram transport ([`ssfnet.h`](ssfnet.h)), normally
[ssfnetsock](README.md#ssfnetsock-tcp-and-udp-transport) in UDP mode, a time callback, an
optional event callback, and the options. The protocol logic and timers run on the
[ssfsm](../_fsm/README.md) state machine; transport I/O runs in `SSFSNTPCTask()`. Both are driven
from one application loop on one thread.

[Dependencies](#dependencies) | [Design](#design) | [Configuration](#configuration) | [API Summary](#api-summary) | [Example](#example)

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
  query), OPENING, AWAIT_REPLY, WAIT_POLL, WAIT_RETRY and DISABLED (every server refused service
  with a DENY or RSTR Kiss-o'-Death). In M01 the client only moves between STOPPED and WAIT_START.
- **IPv4 only.** A host is an IPv4 literal or a DNS name resolved to IPv4. A host holding `:`
  (an IPv6 literal) makes Start return `false`.
- **No authentication.** Replies are matched to the request by a random 64-bit nonce in the
  transmit timestamp (RFC 9109); NTS (RFC 8915) is not supported.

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
| `SSF_SNTPC_CONFIG_ERA_PIVOT_UNIX` | `1767225600` | — | Unix time where the 2^32 s NTP era window starts (2026-01-01) |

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
| `bool SSFSNTPCTask(SSFPortTick_t *nextTimeoutOpt)` | Pumps transport I/O; `true` if more work is ready at once. Nothing to pump in M01 |
| `SSFSNTPCState_t SSFSNTPCGetState(void)` | Returns the state |

<a id="example"></a>

## [↑](#ssfsntpc--sntpv4-client) Example

<!-- doccheck: include ssfsm.h ssfnetsock.h ssfsntpc.h -->
```c
static SSFNetSock_t _sock;

static void _TimeFn(void *ctx, const SSFSNTPCTime_t *t)
{
    (void)ctx;
    (void)t;   /* Set the clock from t->unixSys, which was true at t->localTick */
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

    /* The application loop; here it runs once */
    (void)SSFSMTask(NULL);
    (void)SSFSNTPCTask(NULL);
    SSF_ASSERT(SSFSNTPCGetState() == SSF_SNTPC_STATE_WAIT_START);

    SSFSNTPCStop();
    (void)SSFSMTask(NULL);
    SSF_ASSERT(SSFSNTPCGetState() == SSF_SNTPC_STATE_STOPPED);
    SSFSNTPCDeInit();
    SSFNetSockDeInit(&_sock);
    SSFSMDeInit();
}
```
