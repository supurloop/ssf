# ssfmqttc — MQTT 3.1.1 Client

[SSF](../../README.md) | [Network](../../_net/README.md)

Single-connection, non-blocking MQTT 3.1.1 client for QoS 0 and 1. Once started it connects,
subscribes, keeps the connection alive and reconnects after any failure; inbound publishes go
to a callback one at a time. Runs on [ssfsm](../../_fsm/README.md) over an
[`ssfnet.h`](../../_net/ssfnet.h) transport, from one application loop.

<!-- doccheck: include ssfmqttc.h ssfsm.h ssfnetsock.h -->

[Dependencies](#dependencies) | [Design](#design) | [Lifecycle](#lifecycle) | [Buffers](#buffers) | [Callbacks](#callbacks) | [Configuration](#configuration) | [Resources](#resources) | [API Summary](#api-summary) | [Function Reference](#function-reference) | [Known Trade-offs](#known-trade-offs)

<a id="dependencies"></a>

## [↑](#ssfmqttc--mqtt-311-client) Dependencies

- [`ssfport.h`](../../ssfport.h), [`ssf.h`](../../ssf.h), [`ssfassert.h`](../../ssfassert.h)
- [`_fsm/ssfsm.h`](../../_fsm/ssfsm.h) — call `SSFSMInit()` first; `SSF_SM_MQTTC` and the
  `SSF_SM_EVENT_MQTTC_*` ids must be listed in [`_opt/ssfsm_opt.h`](../../_opt/ssfsm_opt.h)
- [`_struct/ssfmpool.h`](../../_struct/ssfmpool.h), [`_struct/ssfll.h`](../../_struct/ssfll.h) — packet pools and queues
- [`_codec/ssfstr.h`](../../_codec/ssfstr.h), [`_codec/ssfutf8.h`](../_codec/ssfutf8.md) — string checks
- [`_crypto/ssfcrypt.h`](../_crypto/ssfcrypt.md) — wiping freed buffers
- [`ssfmqttpkt.h`](../../_net/ssfmqttpkt.h) — packet codec; defines `SSFMQTTCQoS_t` and `SSFMQTTPktSub_t`
- [`ssfnet.h`](../../_net/ssfnet.h) — transport: [`ssfnetsock.h`](../../_net/ssfnetsock.h) (TCP),
  [`ssftlsc.h`](../../_net/ssftlsc.h) (TLS), [`ssfnetws.h`](ssfnetws.md) (WebSockets, MQTT §6)
- [`_opt/ssfmqttc_opt.h`](../../_opt/ssfmqttc_opt.h)

<a id="design"></a>

## [↑](#ssfmqttc--mqtt-311-client) Design

- **One client**, called only from the thread that runs `SSFSMTask()` and `SSFMQTTCTask()`.
  Every CONNECT requests a clean session.
- **Self-healing.** After `SSFMQTTCStart()` every failure or lost connection is followed by a
  doubling backoff and a new attempt, until `SSFMQTTCStop()`. The backoff has no jitter, so a
  fleet that loses its broker would return in step: give each device its own
  `reconnectMinWait`, such as 1 s plus a random 0 to 5 s drawn at boot.
- **UTF-8 strings** (1.5.3). Topics, filters, client id and user name must be well-formed UTF-8
  without U+0000, the controls U+0001–U+001F and U+007F–U+009F, or noncharacters, so no broker
  closes on them. Topic names may not hold `+` or `#`; filters must place them per 4.7.1. A bad
  topic makes `TxPublish()` return `false`; a bad Start string asserts. The password is binary.
  A received topic with ill-formed UTF-8, U+0000 or a wildcard ends the connection (`PROTOCOL`);
  controls and noncharacters are delivered.
- **Strings** the application supplies are NUL terminated and strictly shorter than their
  `SSF_MQTTC_CONFIG_MAX_*_SIZE` constant; no size argument is passed.
- **Last Will** (`willOpt`) rides on every CONNECT. Any error closes without DISCONNECT, so the
  will fires; only `SSFMQTTCStop()` sends DISCONNECT, which cancels it. See the
  [online/offline example](#ex-will).
- **QoS 0 and 1 only.** An inbound QoS 2 PUBLISH ends the connection (`RX_PUBLISH_QOS2`).
- **Subscriptions are configuration**, sent as one SUBSCRIBE after each CONNACK. READY follows
  the SUBACK whatever it granted; a grant above the requested QoS fails the attempt. READY's
  reason is `SUBSCRIBE_REFUSED` if any filter was refused, else `SUBSCRIBE_DOWNGRADED` if any
  got a lower QoS, else NONE; [`SSFMQTTCGetSubResult()`](#ssfmqttcgetsubresult) gives each
  result. Refused filters are subscribed again every
  [`SSF_MQTTC_CONFIG_SUB_RETRY_TICKS`](#opt-subretry); each new grant reports
  `SUBSCRIPTION_CHANGED`. To change the set: Stop, edit, Start.
- **Keep-alive.** PINGREQ goes four times per `keepAliveSec`; a PINGRESP missing for
  [`SSF_MQTTC_CONFIG_PINGRESP_TIMEOUT`](#opt-pingresp) ends the connection. So `keepAliveSec`
  must be at least four times that timeout (120 with the default). The first PINGREQ is timed from
  the CONNACK but the broker counts from the CONNECT, so keep `connectTimeout` under 3/4 of
  `keepAliveSec`.
- **Callbacks** fire from `SSFSMTask()` or `SSFMQTTCTask()`. `Stop()` and `TxPublish()` may be
  called from any callback; `SSFMQTTCTask()` from rxPublish asserts.
- **Thread support 0.** ssfsm then handles events at once, so a `Stop()` from a callback made by
  the pump takes effect inside `SSFMQTTCTask()` and nothing more is offered. With thread support
  1 it waits for `SSFSMTask()`, so queued PUBLISHes are still offered first. A `Stop()` from
  rxPublish always queues that packet's PUBACK before the DISCONNECT.
- **QoS 1 back-pressure.** A QoS 1 PUBLISH that finds the rx queue full is held and the transport
  is not read, so TCP holds the broker back, for at most
  [`SSF_MQTTC_CONFIG_RX_HOLD_MAX_TICKS`](#opt-hold); it is then dropped
  (`RX_PUBLISH_HOLD_TIMEOUT`). A QoS 0 PUBLISH is dropped at once (`RX_PUBLISH_QUEUE_FULL`).
- **Every dropped QoS 1 PUBLISH is acknowledged.** If no PUBACK block is free, reads stop until
  it is queued. After `Stop()` queues DISCONNECT nothing more is sent.
- **Oversized inbound PUBLISH** (over `rxBlockSize`) is consumed unstored and dropped
  (`RX_PUBLISH_TOO_LARGE`); its fields, topic included, are still checked. It delays everything
  behind it on a slow link. With a 16-bit `size_t`, any packet over 65,535 bytes ends the
  connection.
- **Packet ids** start at 1 and continue across reconnects; one still unacknowledged is skipped.
- **Packet codec** ([`ssfmqttpkt.h`](../../_net/ssfmqttpkt.h)): pure functions over caller
  buffers. Encoders assert if a packet does not fit, so check `SSFMQTTPktPublishLen()` first
  (it and `SSFMQTTPktConnectLen()` return 0 for an unencodable length). Decoders take one packet
  framed by `SSFMQTTPktFrame()` and return `false` if malformed.

<a id="lifecycle"></a>

## [↑](#ssfmqttc--mqtt-311-client) Lifecycle

```
Init ──► STOPPED ──Start()──► CONNECTING ──CONNACK──► SUBSCRIBING ──SUBACK──► CONNECTED
            ▲                     │                        │                      │
            │                     └────────── failure ─────┴──────── loss ────────┘
            │                                            │
            │                                     RECONNECT_WAIT ──backoff──► CONNECTING
            │
            └──── STOPPED event ◄── STOPPING ◄──Stop()── (any state)
```

| State | Meaning |
|-------|---------|
| `SSF_MQTTC_STATE_STOPPED` | Not running; only `Start()` and `DeInit()` are valid |
| `SSF_MQTTC_STATE_CONNECTING` | Opening, CONNECT sent, awaiting CONNACK |
| `SSF_MQTTC_STATE_SUBSCRIBING` | Awaiting SUBACK; skipped without subscriptions |
| `SSF_MQTTC_STATE_CONNECTED` | Ready; the only state where `TxPublish()` succeeds |
| `SSF_MQTTC_STATE_RECONNECT_WAIT` | Waiting out the backoff |
| `SSF_MQTTC_STATE_STOPPING` | Flushing, then DISCONNECT, `shutdown()` and close |

**Events** (`SSFMQTTCEventFn_t`): per connection CONNECTED, READY (then any
SUBSCRIPTION_CHANGED), then DISCONNECTED or STOPPED; a failed attempt gives CONNECT_FAILED.

| Event | When | Reason |
|-------|------|--------|
| `CONNECTED` | CONNACK accepted | NONE |
| `READY` | SUBACK received (or no subscriptions); publishing works | NONE, `SUBSCRIBE_DOWNGRADED` or `SUBSCRIBE_REFUSED` |
| `SUBSCRIPTION_CHANGED` | A retry granted a refused filter | NONE once all are granted, else `SUBSCRIBE_REFUSED` |
| `CONNECT_FAILED` | An attempt ended before READY; RECONNECT_WAIT follows | a failure reason |
| `DISCONNECTED` | A READY connection was lost; RECONNECT_WAIT follows | a failure reason |
| `STOPPED` | `Stop()` complete. `Start()` may be called here; [`DeInit()`](#ssfmqttcdeinit) may not. | NONE |
| `RX_PUBLISH_DROPPED` | An inbound PUBLISH was discarded (QoS 1 still acknowledged); not reported while STOPPING | `RX_PUBLISH_TIMEOUT`, `RX_PUBLISH_HOLD_TIMEOUT`, `RX_PUBLISH_QUEUE_FULL`, `RX_PUBLISH_TOO_LARGE` or `RX_PUBLISH_TOPIC_TOO_LONG` |

Inside `CONNECT_FAILED` or `DISCONNECTED`, `SSFMQTTCGetState()` still returns the failing state.

**Reasons** (`SSFMQTTCReason_t`):

| Reason | Meaning |
|--------|---------|
| `TRANSPORT_ERROR` | Transport failure |
| `PEER_CLOSED` | Broker closed the connection |
| `CONNECT_TIMEOUT` | Open plus CONNACK exceeded `connectTimeout` |
| `CONNACK_PROTOCOL_VERSION`, `CONNACK_CLIENT_ID`, `CONNACK_SERVER_UNAVAILABLE`, `CONNACK_BAD_CREDENTIALS`, `CONNACK_NOT_AUTHORIZED` | CONNACK return codes 1 to 5 |
| `CONNACK_UNKNOWN` | Reserved CONNACK code |
| `SUBSCRIBE_TIMEOUT` | No SUBACK within `subscribeTimeout` |
| `SUBSCRIBE_REFUSED` | Not a failure: a filter is refused and will be retried |
| `SUBSCRIBE_QOS_EXCEEDED` | SUBACK granted a higher QoS than requested; ends the connection |
| `SUBSCRIBE_DOWNGRADED` | Not a failure: a lower QoS was granted, none refused |
| `KEEPALIVE` | No PINGRESP in time |
| `TX_PUBLISH_TIMEOUT` | A publish did not complete within `txPublishTimeout` |
| `PROTOCOL` | Malformed or unexpected packet, e.g. PUBLISH before CONNACK, non-minimal length, bad inbound topic |
| `RX_PUBLISH_QOS2` | Inbound QoS 2 PUBLISH (a broker bug; recurs on reconnect) |
| `RX_OVERFLOW` | Non-PUBLISH packet over `rxBlockSize` |
| `RX_PUBLISH_TIMEOUT` | Deferred past [`SSF_MQTTC_CONFIG_RX_PUBLISH_MAX_TICKS`](#opt-maxticks) |
| `RX_PUBLISH_QUEUE_FULL` | QoS 0 PUBLISH with no free rx block |
| `RX_PUBLISH_HOLD_TIMEOUT` | QoS 1 PUBLISH held past [`SSF_MQTTC_CONFIG_RX_HOLD_MAX_TICKS`](#opt-hold) |
| `RX_PUBLISH_TOO_LARGE` | PUBLISH over `rxBlockSize` |
| `RX_PUBLISH_TOPIC_TOO_LONG` | Topic not shorter than `SSF_MQTTC_CONFIG_MAX_TOPIC_SIZE` |

<a id="buffers"></a>

## [↑](#ssfmqttc--mqtt-311-client) Buffers

`SSFMQTTCInit()` builds three fixed-block pools from the heap; nothing is allocated later. Each
packet takes one block, and the pools are independent, so neither direction blocks the other.
Freed blocks and the framing buffer are wiped, so credentials and payloads do not linger.

| Pool | Holds | Count | Block size |
|------|-------|-------|------------|
| tx | CONNECT, SUBSCRIBE, application PUBLISH | `txBlocks` (app) | `txBlockSize` (app) |
| rx | Inbound framing buffer plus queued inbound PUBLISH | [`SSF_MQTTC_CONFIG_RX_PUBLISH_QUEUE_DEPTH`](#opt-depth) + 1 | `rxBlockSize` (app) |
| ctl | PINGREQ, DISCONNECT, PUBACK | internal | internal |

- **`txBlockSize`** must hold the largest CONNECT (will included), SUBSCRIBE and PUBLISH,
  fixed header included. A CONNECT that does not fit asserts in `Start()`, a SUBSCRIBE at connect
  time; a PUBLISH makes `TxPublish()` return `false`.
- **`txBlocks`** (at least 1) bounds outstanding publishes: blocks are held until sent, and QoS 1
  PUBLISH and SUBSCRIBE until acknowledged.
- **`rxBlockSize`** must hold the largest inbound packet wanted. One rx block is the framing
  buffer; the rest queue PUBLISHes for the application.
- At most 2 × queue depth + 2 inbound QoS 1 packets are unacknowledged at once.
- Both block sizes must be at least 4.

<a id="callbacks"></a>

## [↑](#ssfmqttc--mqtt-311-client) Callbacks

All run inside `SSFSMTask()` or `SSFMQTTCTask()`, with the context given alongside the callback
(a context needs its callback).

### `SSFMQTTCEventFn_t` — lifecycle events

```c
typedef void (*SSFMQTTCEventFn_t)(void *ctx, SSFMQTTCEvent_t event, SSFMQTTCReason_t reason);
```

Optional. Events and reasons: [Lifecycle](#lifecycle).

### `SSFMQTTCTxPublishFn_t` — publish completion

```c
typedef void (*SSFMQTTCTxPublishFn_t)(void *ctx, bool isPublished);
```

Optional per publish. **Fires exactly once for every `SSFMQTTCTxPublish()` that returned
`true`**, within `txPublishTimeout` of the call, or of a later `Stop()` (a stop finishes
delivering what is queued rather than skip DISCONNECT).

- `isPublished == true`: QoS 0 handed to the transport, or QoS 1 PUBACK received.
- `isPublished == false`: connection ended, client stopped, or timeout. It is not re-sent.

### `SSFMQTTCRxPublishFn_t` — inbound publish

```c
typedef bool (*SSFMQTTCRxPublishFn_t)(void *ctx, const SSFMQTTCRxPublish_t *rxPublish);
```

Required. Offers the inbound queue's head, in arrival order. Topics are not matched against the
filters; route them yourself. It may fire while SUBSCRIBING, before READY.

| Field | Meaning |
|-------|---------|
| `topic`, `topicLen` | NUL terminated; valid only during the call. Well-formed UTF-8 without U+0000, `+` or `#`, but may hold controls or noncharacters: check before printing. |
| `payload`, `payloadLen` | Valid only during the call. Never `NULL`; do not read when `payloadLen` is 0. |
| `qos` | 0 or 1 |
| `retain` | A retained message |
| `dup` | Wire DUP flag |
| `offerCount` | 1, plus one per deferral |

- **Return `true`:** consumed; a QoS 1 packet is acknowledged after return.
- **Return `false`:** deferred. It stays at the head (nothing behind it is offered) and is offered
  again every [`SSF_MQTTC_CONFIG_RX_PUBLISH_RETRY_TICKS`](#opt-retry). After
  [`SSF_MQTTC_CONFIG_RX_PUBLISH_MAX_TICKS`](#opt-maxticks) it is dropped (acknowledged if QoS 1)
  with `RX_PUBLISH_TIMEOUT`.

<a id="configuration"></a>

## [↑](#ssfmqttc--mqtt-311-client) Configuration

Options are in [`_opt/ssfmqttc_opt.h`](../../_opt/ssfmqttc_opt.h); out-of-range values stop the
build. Sizes include the NUL. Values in brackets apply to
the ssfmqttc unit test build.

| Option | Default | Description |
|--------|---------|-------------|
| <a id="opt-strings"></a>`SSF_MQTTC_CONFIG_MAX_TOPIC_SIZE` | `257` | Topics and filters, 2..65536; longer inbound topics are dropped. Fits AWS IoT Core. |
| `SSF_MQTTC_CONFIG_MAX_HOST_SIZE` | `256` | Broker host, 2..256 |
| `SSF_MQTTC_CONFIG_MAX_CLIENT_ID_SIZE` | `129` | Client id, 2..65536. Fits AWS IoT Core and Azure IoT Hub. |
| `SSF_MQTTC_CONFIG_MAX_USERNAME_SIZE` | `257` | User name, 2..65536. Fits Azure IoT Hub. |
| `SSF_MQTTC_CONFIG_MAX_PASSWORD_LEN` | `512` | Password bytes, 1..65535 (binary). Fits SAS tokens and typical JWTs. |
| <a id="opt-maxsubs"></a>`SSF_MQTTC_CONFIG_MAX_SUBSCRIPTIONS` | `8` | Subscriptions, 1..16; all go in one SUBSCRIBE |
| <a id="opt-subretry"></a>`SSF_MQTTC_CONFIG_SUB_RETRY_TICKS` | 5 min [500 ms] | Retry interval for refused filters, at least 60 s |
| <a id="opt-depth"></a>`SSF_MQTTC_CONFIG_RX_PUBLISH_QUEUE_DEPTH` | `4` | Inbound PUBLISH queue, at least 1; sizes the rx and ctl pools |
| <a id="opt-retry"></a>`SSF_MQTTC_CONFIG_RX_PUBLISH_RETRY_TICKS` | 1 s | Re-offer interval for a deferred PUBLISH, at least 1 tick |
| <a id="opt-maxticks"></a>`SSF_MQTTC_CONFIG_RX_PUBLISH_MAX_TICKS` | 30 s [5 s] | Deferred PUBLISH dropped this long after its first offer; at least the retry ticks |
| <a id="opt-hold"></a>`SSF_MQTTC_CONFIG_RX_HOLD_MAX_TICKS` | 10 s [400 ms] | Longest QoS 1 hold with reads suspended. Everything inbound waits behind it, so `txPublishTimeout` and `subscribeTimeout` should exceed it. |
| <a id="opt-openpoll"></a>`SSF_MQTTC_CONFIG_OPEN_POLL_TICKS` | 10 ms | Longest loop sleep while the transport opens, at least 1 tick |
| <a id="opt-pingresp"></a>`SSF_MQTTC_CONFIG_PINGRESP_TIMEOUT` | 30 s [250 ms] | PINGRESP deadline; `keepAliveSec / 4` must be at least this |

The string limits size no storage (the client keeps pointers to the application's strings);
they only bound the checks, so raising them costs no RAM. The tx and rx blocks must still hold
the packets.

**ssfsm pools.** The client holds at most 10 ssfsm events at once (one per running timer, the
internal signals, and one control packet; further control packets wait in the framing buffer).
The [`_opt/ssfsm_opt.h`](../../_opt/ssfsm_opt.h) defaults allow for this.

### Start options (`SSFMQTTCOpts_t`)

**Everything `opts` points to must stay valid and unchanged from `Start()` until `Stop()`**; it
is re-read on every reconnect, but never after `Stop()`, so it may be wiped or freed once `Stop()`
returns, even within an event callback.

Strings follow the [UTF-8 and length rules](#design).

| Field | Constraint |
|-------|------------|
| `host` | Required |
| `port` | Non-zero. |
| `clientId` | Required, at least 1 character. Only 1–23 of `0-9a-zA-Z` is accepted by every broker (3.1.3.1); others may give `CONNACK_CLIENT_ID`. |
| `usernameOpt` | `NULL` for none |
| `passwordOpt`, `passwordLen` | `NULL` and 0 for none. Needs `usernameOpt`. |
| `subsOpt`, `subCount` | `SSFMQTTCSub_t` array (filter, QoS 0 or 1); `NULL` and 0 for none |
| `keepAliveSec` | At least 4 × `PINGRESP_TIMEOUT` in seconds |
| `connectTimeout` | Ticks, > 0. Open through CONNACK. |
| `subscribeTimeout` | Ticks, > 0. SUBSCRIBE queued through SUBACK. |
| `txPublishTimeout` | Ticks, > 0. Publish through completion; expiry drops the connection (`TX_PUBLISH_TIMEOUT`). |
| `reconnectMinWait` | Ticks, > 0. First backoff; doubles per failure. |
| `reconnectMaxWait` | Ticks, ≥ `reconnectMinWait`. Backoff cap. |
| `willOpt` | `SSFMQTTCWill_t` (`topic`, `payloadOpt`, `payloadLen`, `qos`, `retain`) or `NULL`. A will topic the broker's ACL forbids may fail every CONNECT (`CONNACK_NOT_AUTHORIZED`). |

<a id="resources"></a>

## [↑](#ssfmqttc--mqtt-311-client) Resources

Cortex-M4, arm-none-eabi-gcc `-Os`; how the ranges are measured: [README](../../README.md#interfaces). Flash counts this module only; the modules under [Dependencies](#dependencies) add their own.

| Flash | Static RAM | Peak Stack | Heap |
|-------|------------|------------|------|
| 8.3 KB | 380 B | 480–510 B | Yes |

- **Static RAM:** 2 B per `SSF_MQTTC_CONFIG_MAX_SUBSCRIPTIONS`.
- **Heap:** `SSFMQTTCInit()` builds three [ssfmpool](../_struct/ssfmpool.md#resources) pools: txBlocks × (txBlockSize + 68 B) + (`SSF_MQTTC_CONFIG_RX_PUBLISH_QUEUE_DEPTH` + 1) × (rxBlockSize + 68 B) + (depth + 2) × 72 B. Typical: 4 KB (2 × 256 B tx, 512 B rx, depth 4) to 15 KB (4 × 1 KB tx, 2 KB rx).
- **ssfmqttpkt** (packet codec): 2.8 KB flash, no static RAM, 170 B peak stack.

<a id="api-summary"></a>

## [↑](#ssfmqttc--mqtt-311-client) API Summary

<a id="functions"></a>

### Functions

| Function | Description |
|----------|-------------|
| [`void SSFMQTTCInit(...)`](#ssfmqttcinit) | Initialize; STOPPED after |
| [`void SSFMQTTCDeInit()`](#ssfmqttcdeinit) | Release; only in STOPPED |
| [`void SSFMQTTCStart(opts)`](#ssfmqttcstart) | Connect and stay connected |
| [`void SSFMQTTCStop()`](#ssfmqttcstop) | Disconnect; STOPPED is reported later |
| [`bool SSFMQTTCTask(nextTimeoutInOutOpt)`](#ssfmqttctask) | Pump I/O and deliveries |
| [`bool SSFMQTTCTxPublish(...)`](#ssfmqttctxpublish) | Queue a publish |
| [`SSFMQTTCState_t SSFMQTTCGetState()`](#ssfmqttcgetstate) | Current state |
| [`bool SSFMQTTCIsReady()`](#ssfmqttcisready) | `TxPublish()` may be called |
| [`bool SSFMQTTCGetSubResult(index, resultOut)`](#ssfmqttcgetsubresult) | One filter's result |

### Macros

| Macro | Meaning |
|-------|---------|
| `SSFMQTTCIsStarted()` | Not STOPPED |
| `SSFMQTTCIsConnected()` | SUBSCRIBING or CONNECTED |

<a id="function-reference"></a>

## [↑](#ssfmqttc--mqtt-311-client) Function Reference

<a id="ssfmqttcinit"></a>

### [↑](#functions) [`void SSFMQTTCInit()`](#functions)

```c
void SSFMQTTCInit(SSFNetTransport_t *transport, uint32_t txBlocks, uint32_t txBlockSize,
                  uint32_t rxBlockSize, SSFMQTTCRxPublishFn_t rxPublishFn,
                  void *rxPublishFnCtxOpt, SSFMQTTCEventFn_t eventFnOpt, void *eventFnCtxOpt);
```

Builds the [pools](#buffers), installs the callbacks and registers with ssfsm (initialize ssfsm
first). STOPPED on return, with no event. Asserts if already initialized.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `transport` | in | `SSFNetTransport_t *` | Transport with all six operations; must outlive the client. Non-`NULL`. |
| `txBlocks` | in | `uint32_t` | tx blocks, 1..65534 |
| `txBlockSize` | in | `uint32_t` | tx block size, 4 to 268,435,460 and `≤ SIZE_MAX` |
| `rxBlockSize` | in | `uint32_t` | rx block size, same range |
| `rxPublishFn` | in | `SSFMQTTCRxPublishFn_t` | [Inbound publish callback](#callbacks). Non-`NULL`. |
| `rxPublishFnCtxOpt` | in | `void *` | Its context. May be `NULL`. |
| `eventFnOpt` | in | `SSFMQTTCEventFn_t` | [Event callback](#callbacks). May be `NULL`. |
| `eventFnCtxOpt` | in | `void *` | Its context; `NULL` without `eventFnOpt` |

**Returns:** nothing.

**Example:**

```c
static SSFNetSock_t sock;
static uint8_t rxPublishCount;

static bool OnRxPublish(void *ctx, const SSFMQTTCRxPublish_t *rx)
{
    (*(uint8_t *)ctx)++;
    printf("%s: %.*s\n", rx->topic, (int)rx->payloadLen, (const char *)rx->payload);
    return true;                                  /* consumed */
}

static void OnEvent(void *ctx, SSFMQTTCEvent_t event, SSFMQTTCReason_t reason)
{
    (void)ctx; (void)reason;
    if (event == SSF_MQTTC_EVENT_READY) printf("ready\n");
}

void AppInit(void)
{
    SSFSMInit(SSF_SM_MAX_ACTIVE_EVENTS, SSF_SM_MAX_ACTIVE_TIMERS);
    SSFNetSockInit(&sock, SSF_NETSOCK_TYPE_TCP);
    SSFMQTTCInit(&sock.transport, 4, 512, 1024, OnRxPublish, &rxPublishCount, OnEvent, NULL);
}
```

---

<a id="ssfmqttcdeinit"></a>

### [↑](#functions) [`void SSFMQTTCDeInit()`](#functions)

```c
void SSFMQTTCDeInit(void);
```

Unregisters from ssfsm and frees the pools. Asserts unless STOPPED (after the STOPPED event).
**Not from the STOPPED callback** (ssfsm asserts): set a flag and call it after `SSFSMTask()`
returns ([example](#ex-stop)).

**Returns:** Nothing.

---

<a id="ssfmqttcstart"></a>

### [↑](#functions) [`void SSFMQTTCStart()`](#functions)

```c
void SSFMQTTCStart(const SSFMQTTCOpts_t *opts);
```

Starts the client, which then connects and stays connected. An attempt fails on
`connectTimeout`, a refused CONNACK, `subscribeTimeout`, or a SUBACK above the requested QoS. On
any failure it closes without DISCONNECT (the will fires), reports `CONNECT_FAILED` or
`DISCONNECTED`, backs off and tries again.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `opts` | in | `const SSFMQTTCOpts_t *` | [Start options](#start-options-ssfmqttcopts_t); must stay valid until `Stop()`. Non-`NULL`. |

**Returns:** nothing. Asserts unless STOPPED, if an option breaks its constraint, or if the
CONNECT does not fit `txBlockSize`.

**Example:**

```c
static const SSFMQTTCSub_t subs[] =
{
    { "sensors/+/temperature", SSF_MQTTC_QOS_1 },
    { "control/#",             SSF_MQTTC_QOS_0 },
};

static const SSFMQTTCOpts_t opts =
{
    .host = "broker.example.net",
    .port = 1883,
    .clientId = "device-0001",
    .usernameOpt = NULL,
    .passwordOpt = NULL,
    .passwordLen = 0,
    .subsOpt = subs,
    .subCount = 2,
    .keepAliveSec = 120,
    .connectTimeout = SSF_TICKS_PER_SEC * 10,
    .subscribeTimeout = SSF_TICKS_PER_SEC * 10,
    .txPublishTimeout = SSF_TICKS_PER_SEC * 10,
    .reconnectMinWait = SSF_TICKS_PER_SEC * 2,
    .reconnectMaxWait = SSF_TICKS_PER_SEC * 60,
};

void AppStart(void)
{
    SSFMQTTCStart(&opts);
}
```

<a id="ex-will"></a>

**Example (online/offline):** a retained will says `offline`; each READY publishes `online` and
the last disconnect reason (a 3.1.1 will cannot carry it); an orderly stop publishes `offline`
itself, since DISCONNECT cancels the will.

```c
static const SSFMQTTCWill_t will =
{ "devices/0001/status", (const uint8_t *)"offline", 7, SSF_MQTTC_QOS_1, true };
static SSFMQTTCReason_t lastReason = SSF_MQTTC_REASON_NONE;

static void OnEvent(void *ctx, SSFMQTTCEvent_t event, SSFMQTTCReason_t reason)
{
    char msg[16];

    if ((event == SSF_MQTTC_EVENT_DISCONNECTED) || (event == SSF_MQTTC_EVENT_CONNECT_FAILED))
    { lastReason = reason; }
    else if (event == SSF_MQTTC_EVENT_READY)
    {
        (void)SSFMQTTCTxPublish("devices/0001/status", (const uint8_t *)"online", 6,
                                SSF_MQTTC_QOS_1, true, NULL, NULL);
        if (lastReason != SSF_MQTTC_REASON_NONE)
        {
            int n = snprintf(msg, sizeof(msg), "%d", (int)lastReason);
            (void)SSFMQTTCTxPublish("devices/0001/last_disconnect", (const uint8_t *)msg,
                                    (size_t)n, SSF_MQTTC_QOS_1, true, NULL, NULL);
            lastReason = SSF_MQTTC_REASON_NONE;
        }
    }
}

/* opts.willOpt = &will; ... SSFMQTTCStart(&opts); */

void AppShutdown(void)
{
    (void)SSFMQTTCTxPublish("devices/0001/status", (const uint8_t *)"offline", 7,
                            SSF_MQTTC_QOS_1, true, NULL, NULL);
    SSFMQTTCStop();     /* flushes the queue before DISCONNECT */
}
```

---

<a id="ssfmqttcstop"></a>

### [↑](#functions) [`void SSFMQTTCStop()`](#functions)

```c
void SSFMQTTCStop(void);
```

Stops the client; valid once per `Start()`, before STOPPED. With a session up it flushes the tx
queue, sends DISCONNECT, calls `shutdown()` until delivered, then closes, all within
`txPublishTimeout`; otherwise it aborts at once, with no DISCONNECT, so if the broker had taken the
CONNECT the will may fire. STOPPED is reported later from `SSFSMTask()`.
Pending publishes complete `false` (a QoS 1 PUBACK that arrives in time still gives `true`);
queued and newly arriving inbound publishes are discarded unacknowledged. From rxPublish, the
stop starts after the callback returns, so its PUBACK goes first. Nothing `opts` points to is
read after it returns. Asserts if not started.

**Returns:** nothing.

<a id="ex-stop"></a>

**Example:**

```c
static bool isStopped;

static void OnEvent(void *ctx, SSFMQTTCEvent_t event, SSFMQTTCReason_t reason)
{
    if ((event == SSF_MQTTC_EVENT_CONNECT_FAILED) &&
        (reason == SSF_MQTTC_REASON_CONNACK_BAD_CREDENTIALS))
    {
        SSFMQTTCStop();     /* else it retries at the backoff rate */
    }
    if (event == SSF_MQTTC_EVENT_STOPPED) { isStopped = true; }
}

static void AppLoopPass(void)
{
    SSFPortTick_t to = SSF_MAX_NEXT_TIMEOUT;

    SSFSMTask(&to);
    if (isStopped) { isStopped = false; SSFMQTTCDeInit(); return; }
    SSFMQTTCTask(&to);
}
```

---

<a id="ssfmqttctask"></a>

### [↑](#functions) [`bool SSFMQTTCTask()`](#functions)

```c
bool SSFMQTTCTask(SSFPortTick_t *nextTimeoutInOutOpt);
```

Drains the tx queue, reads and frames inbound bytes, posts control packets to the state machine,
completes QoS 0 publishes and offers inbound ones. Call it every loop pass after `SSFSMTask()`.
Asserts if not initialized or from rxPublish.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `nextTimeoutInOutOpt` | in-out | `SSFPortTick_t *` | Only lowered: to 0 when more work is ready, to the next re-offer, or to [`SSF_MQTTC_CONFIG_OPEN_POLL_TICKS`](#opt-openpoll) while opening. A transport refusing writes does not count. May be `NULL`. |

**Returns:** `true` when more work is immediately available.

**Example:**

```c
void WaitForTransportOrTimeout(SSFPortTick_t to);  /* Platform specific */

void AppLoop(void)
{
    for (;;)
    {
        SSFPortTick_t to = SSF_MAX_NEXT_TIMEOUT;

        SSFSMTask(&to);
        SSFMQTTCTask(&to);
        WaitForTransportOrTimeout(to);
    }
}
```

---

<a id="ssfmqttctxpublish"></a>

### [↑](#functions) [`bool SSFMQTTCTxPublish()`](#functions)

```c
bool SSFMQTTCTxPublish(SSFCStrIn_t topicStr, const uint8_t *payloadOpt, size_t payloadLen,
                       SSFMQTTCQoS_t qos, bool retain, SSFMQTTCTxPublishFn_t txPublishFnOpt,
                       void *txPublishFnCtxOpt);
```

Queues a PUBLISH when [`SSFMQTTCIsReady()`](#ssfmqttcisready). With `retain` the broker keeps
it as the topic's value for later subscribers; an empty retained payload clears it (use QoS 1
for both). Retained messages are readable by anyone allowed to subscribe.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `topicStr` | in | `SSFCStrIn_t` | Topic name ([rules](#design)). Non-`NULL`. |
| `payloadOpt` | in | `const uint8_t *` | Payload. May be `NULL` if `payloadLen` is 0. |
| `payloadLen` | in | `size_t` | Payload length |
| `qos` | in | `SSFMQTTCQoS_t` | `SSF_MQTTC_QOS_0` or `_1` |
| `retain` | in | `bool` | Set RETAIN |
| `txPublishFnOpt` | in | `SSFMQTTCTxPublishFn_t` | [Completion callback](#ssfmqttctxpublishfn_t--publish-completion), fired exactly once. May be `NULL`. |
| `txPublishFnCtxOpt` | in | `void *` | Its context; `NULL` without the callback |

**Returns:** `true` if queued. `false` if not ready, the topic is invalid (never succeeds), the
packet does not fit a tx block, or no block is free (retry later).

**Example:**

```c
static void OnPublished(void *ctx, bool isPublished)
{
    printf("publish %u %s\n", (unsigned)(uintptr_t)ctx, isPublished ? "ok" : "lost");
}

void AppPublish(void)
{
    if (SSFMQTTCIsReady())
    {
        const char *msg = "21.5";
        if (SSFMQTTCTxPublish("sensors/0001/temperature", (const uint8_t *)msg, strlen(msg),
                              SSF_MQTTC_QOS_1, false, OnPublished, (void *)(uintptr_t)42) ==
            false)
        { /* no tx block free or packet too large; try again later */ }

        /* retained: later subscribers see it */
        (void)SSFMQTTCTxPublish("devices/0001/state", (const uint8_t *)"on", 2,
                                SSF_MQTTC_QOS_1, true, NULL, NULL);
    }
}
```

---

<a id="ssfmqttcgetstate"></a>

### [↑](#functions) [`SSFMQTTCState_t SSFMQTTCGetState()`](#functions)

```c
SSFMQTTCState_t SSFMQTTCGetState(void);
```

**Returns:** the [state](#lifecycle).

---

<a id="ssfmqttcisready"></a>

### [↑](#functions) [`bool SSFMQTTCIsReady()`](#functions)

```c
bool SSFMQTTCIsReady(void);
```

**Returns:** `true` if CONNECTED with the link open. Inside the callbacks of a failing
connection it is already `false`, though the state may still read CONNECTED.

---

<a id="ssfmqttcgetsubresult"></a>

### [↑](#functions) [`bool SSFMQTTCGetSubResult()`](#functions)

```c
#define SSF_MQTTC_SUB_REFUSED (0x80u)
bool SSFMQTTCGetSubResult(uint32_t index, uint8_t *resultOut);
```

Gives the result for `subsOpt[index]`. Results change only when a retry grants a filter
(`SUBSCRIPTION_CHANGED`).

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `index` | in | `uint32_t` | Filter index, `< subCount` (and `< SSF_MQTTC_CONFIG_MAX_SUBSCRIPTIONS`) |
| `resultOut` | out | `uint8_t *` | Granted QoS (0 or 1) or `SSF_MQTTC_SUB_REFUSED`. Non-`NULL`. |

**Returns:** `true` while CONNECTED; `false` otherwise.

**Example:** report refused filters, on a topic the broker surely allows:

```c
extern const SSFMQTTCSub_t subs[2];                           /* The table passed to Start() */

static void ReportSubs(void)
{
    char msg[160];
    size_t len = 0;
    uint32_t i;
    uint8_t r;

    for (i = 0; i < (sizeof(subs) / sizeof(subs[0])); i++)
    {
        if (SSFMQTTCGetSubResult(i, &r) && (r == SSF_MQTTC_SUB_REFUSED))
        {
            int n = snprintf(&msg[len], sizeof(msg) - len, "%s%s", (len > 0) ? "," : "",
                             subs[i].filter);
            if ((n < 0) || ((size_t)n >= (sizeof(msg) - len))) break;
            len += (size_t)n;
        }
    }
    (void)SSFMQTTCTxPublish("devices/0001/diag/refused", (const uint8_t *)msg, len,
                            SSF_MQTTC_QOS_1, true, NULL, NULL);   /* Empty clears it */
}

static void OnEvent(void *ctx, SSFMQTTCEvent_t event, SSFMQTTCReason_t reason)
{
    if ((event == SSF_MQTTC_EVENT_READY) || (event == SSF_MQTTC_EVENT_SUBSCRIPTION_CHANGED))
    { ReportSubs(); }
}
```

<a id="known-trade-offs"></a>

## [↑](#ssfmqttc--mqtt-311-client) Known Trade-offs

- **Permanent failures are retried** at the backoff rate (bad credentials included) until the
  application calls `SSFMQTTCStop()`.
- **A refused filter is picked up only at the next retry** or connection. A broker that closes
  the connection over a filter, instead of refusing it, fails every attempt (`PEER_CLOSED`).
- **A hold blocks everything behind it**, PINGRESP, PUBACKs and SUBACK included, for up to
  `SSF_MQTTC_CONFIG_RX_HOLD_MAX_TICKS` each. Keep-alive tolerates it; under a sustained flood
  chained holds can push publishes and SUBACK past their timeouts, and a broker close is noticed
  only once reading resumes.
- **The will is slow and fires on every failure:** the broker waits 1.5 × `keepAliveSec` (at
  least 180 s) unless it sees the TCP close, and a quick reconnect shows `offline` then
  `online`.
- **PUBACK order may differ from arrival order, so \[MQTT-4.6.0-2\] is not met.** MQTT 3.1.1 §4.6
  says PUBACKs MUST go in the order the PUBLISHes arrived; a dropped QoS 1 PUBLISH is acknowledged
  at once, ahead of earlier ones the application has not taken. Waiting for them would stop
  reads, and with them PINGRESP, while the application is behind. The order matters when a broker
  resends after a reconnect, which a clean session rules out. Every QoS 1 packet gets exactly one
  PUBACK; Mosquitto, EMQX and HiveMQ match by packet id.
- **A bad received topic ends the connection** (`PROTOCOL`), as MQTT requires.
- **A PUBACK for an unknown packet id, or a PINGRESP not asked for, is ignored** once connected.
- **IPv4 only:** an IPv6 literal fails with `TRANSPORT_ERROR`.
- **Name resolution** in [`ssfnetsock`](../../_net/ssfnetsock.h) uses the OS asynchronous
  resolver (Windows 8+, macOS, glibc Linux), else IPv4 literals only. Uncancelled lookups are
  bounded by `SSF_NETSOCK_CONFIG_MAX_LOOKUPS`; past it the attempt fails with `TRANSPORT_ERROR`.
