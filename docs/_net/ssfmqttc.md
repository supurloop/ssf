# ssfmqttc — MQTT 3.1.1 Client

[SSF](../../README.md) | [Network](../../_net/README.md)

A single-connection, non-blocking MQTT 3.1.1 client for QoS 0 and QoS 1. The client owns one
connection to one broker, keeps it alive, re-establishes it after any failure, delivers inbound
publishes to the application one at a time, and reports completion of outbound publishes.

The application supplies a transport ([`ssfnet.h`](../../_net/ssfnet.h)), a set of fixed-size packet
buffers, two callbacks, and a table of options including the subscription set. Protocol logic
and timers run on the [ssfsm](../../_fsm/README.md) state machine; transport I/O and delivery to
the application run in `SSFMQTTCTask()`. Both are driven from one application loop on one thread.

<!-- doccheck: include ssfmqttc.h ssfsm.h ssfnetsock.h -->

[Dependencies](#dependencies) | [Design](#design) | [Lifecycle](#lifecycle) | [Buffers](#buffers) | [Callbacks](#callbacks) | [Configuration](#configuration) | [Resources](#resources) | [API Summary](#api-summary) | [Function Reference](#function-reference) | [Known Trade-offs](#known-trade-offs)

<a id="dependencies"></a>

## [↑](#ssfmqttc--mqtt-311-client) Dependencies

- [`ssfport.h`](../../ssfport.h), [`ssf.h`](../../ssf.h), [`ssfassert.h`](../../ssfassert.h)
- [`_fsm/ssfsm.h`](../../_fsm/ssfsm.h) — state machine and timers. `SSFSMInit()` must be called
  before `SSFMQTTCInit()`. `SSF_SM_MQTTC` must be in `SSFSMList_t` and the `SSF_SM_EVENT_MQTTC_*`
  ids in `SSFSMEventList_t`, both in [`_opt/ssfsm_opt.h`](../../_opt/ssfsm_opt.h)
- [`_struct/ssfmpool.h`](../../_struct/ssfmpool.h), [`_struct/ssfll.h`](../../_struct/ssfll.h) — packet pools and queues
- [`_codec/ssfstr.h`](../../_codec/ssfstr.h) — bounded string length checks
- [`_codec/ssfutf8.h`](../_codec/ssfutf8.md) — UTF-8 validation of strings sent and topics received
- [`_crypto/ssfcrypt.h`](../_crypto/ssfcrypt.md) — `SSFCryptSecureZero()`: freed packet blocks and
  the framing buffer are wiped (see [Buffers](#buffers))
- [`ssfmqttpkt.h`](../../_net/ssfmqttpkt.h) — packet codec; also defines `SSFMQTTCQoS_t` and `SSFMQTTPktSub_t`
- [`ssfnet.h`](../../_net/ssfnet.h) — transport interface; [`ssfnetsock.h`](../../_net/ssfnetsock.h) is the hosted TCP implementation,
  [`ssftlsc.h`](../../_net/ssftlsc.h) adds TLS, and [`ssfnetws.h`](ssfnetws.md) carries MQTT over WebSockets
  (MQTT 3.1.1 section 6) on either
- [`_opt/ssfmqttc_opt.h`](../../_opt/ssfmqttc_opt.h) (aggregated through `ssfoptions.h`)

<a id="design"></a>

## [↑](#ssfmqttc--mqtt-311-client) Design

- **One connection.** The client is a singleton. All calls come from the thread that runs
  `SSFSMTask()` and `SSFMQTTCTask()`.
- **Clean session only.** Every CONNECT requests a clean session.
- **UTF-8 strings.** Topic names, filters, the client id and the user name are UTF-8 (1.5.3).
  What the client sends must be well-formed UTF-8 (RFC 3629, checked with
  [`ssfutf8`](../_codec/ssfutf8.md)) without U+0000, the controls U+0001 to U+001F and U+007F to
  U+009F, or a noncharacter (U+FDD0 to U+FDEF, U+xFFFE, U+xFFFF): a broker must close the
  connection on the first two and may close on the others, so the client never sends any of
  them. Any other text, `café`, `中文` or an emoji, is accepted; U+FEFF is data, never stripped
  (1.5.3-3). Topic names may not hold the wildcards `+` or `#` (3.3.2.1), and filters must place
  them correctly (4.7.1). A bad topic makes `TxPublish()` return `false`; a bad Start string
  asserts. The password is binary and unrestricted. Every received topic is checked: ill-formed
  UTF-8, U+0000 or a wildcard ends the connection with `PROTOCOL` (1.5.3-1, -2; wildcards are not
  checked in an oversized PUBLISH, which is dropped), and the
  controls and noncharacters, which a receiver may only choose to close on, are delivered as
  sent (see the `topic` field of `SSFMQTTCRxPublish_t`).
- **Last Will.** An optional will (`willOpt`) rides on every CONNECT. The broker publishes it
  when the connection ends without DISCONNECT. A connection the client ends because of an error
  is closed without DISCONNECT, so the will fires whatever the cause; only `SSFMQTTCStop()`
  sends DISCONNECT, so an orderly stop never fires it. MQTT 3.1.1 DISCONNECT carries no reason,
  so the broker learns nothing more from one. See [the online/offline example](#ex-will).
- **Retained publish.** `TxPublish()` can set RETAIN; the broker then keeps the message as the
  topic's last known value and gives it to each new subscriber. An empty retained payload
  clears it. A broker without retained-message support does not store it.
- **QoS 0 and 1.** A QoS 2 PUBLISH from the broker is a protocol error (no subscription allows
  it) and ends the connection with `RX_PUBLISH_QOS2`, without acknowledgement or delivery.
- **Self-healing.** Once started the client works continuously to reach and hold READY. Every
  failed attempt or lost connection is followed by a doubling backoff and a new attempt, until
  `SSFMQTTCStop()` is called. No jitter is added to the backoff; devices in a fleet desynchronize
  through clock drift and differing failure times.
- **Subscriptions are configuration.** The subscription set is part of the Start options and is
  sent as one SUBSCRIBE after every CONNACK. READY follows the SUBACK whatever it granted, so a
  device whose broker refuses a filter still publishes and receives on the rest, and can report
  the refusal itself. READY's reason is `SUBSCRIBE_REFUSED` if any filter was refused, else
  `SUBSCRIBE_DOWNGRADED` if any was granted a lower QoS (which MQTT 3.1.1 allows), else NONE;
  [`SSFMQTTCGetSubResult()`](#ssfmqttcgetsubresult) gives each filter's result. Only a higher QoS
  than requested, a broker error, fails the attempt. No UNSUBSCRIBE is ever sent, since a clean
  session discards server-side state. To change the set: Stop, edit the table, Start.
- **Refused filters are retried.** A refusal is usually broker policy, fixed on the broker side.
  While any filter is refused the client subscribes just those again every
  [`SSF_MQTTC_CONFIG_SUB_RETRY_TICKS`](#opt-subretry) (5 minutes by default, at least 60 s), so a
  device recovers by itself once the broker is fixed. Each retry that grants a filter reports
  `SUBSCRIPTION_CHANGED`. A retry whose SUBACK does not arrive within `subscribeTimeout` ends the
  connection with `SUBSCRIBE_TIMEOUT`, as for the first SUBSCRIBE.
- **Keep-alive.** CONNECT advertises `keepAliveSec`, but PINGREQ is sent four times per interval
  so the broker's 1.5× deadline is never approached. A missed PINGRESP ends the connection
  within [`SSF_MQTTC_CONFIG_PINGRESP_TIMEOUT`](#opt-pingresp) of its PINGREQ being queued; no
  further PINGREQ is sent while one is unanswered. The ping interval must be at least that
  timeout. With the default 30 s timeout the smallest `keepAliveSec` is 120. `SSFMQTTCStart()`
  asserts this.
- **Two tasks, one thread.** The state machine owns state transitions and timers. The task pump
  owns transport I/O, rxPublish delivery (offer, retry, timeout drop, PUBACK), QoS 0 publish
  completion, and drop reports. Application callbacks may therefore fire from either
  `SSFSMTask()` or `SSFMQTTCTask()`. `SSFMQTTCStop()` and `SSFMQTTCTxPublish()` may be called
  from inside any callback; `SSFMQTTCTask()` may not be called from rxPublish, and asserts.
- **Thread support 0 (bare metal).** With `SSF_CONFIG_ENABLE_THREAD_SUPPORT` 0, ssfsm handles an
  event at once when no handler is running, so events the pump raises are handled inside
  `SSFMQTTCTask()`, and so is a `SSFMQTTCStop()` from a callback the pump makes (rxPublish, a
  QoS 0 completion, a drop report): no further PUBLISH is offered after it. A `Stop()` from
  rxPublish is held until the callback returns, so the PUBLISH just taken has its PUBACK queued
  before the DISCONNECT, as with thread support 1. With thread support 1 the stop
  waits for `SSFSMTask()`, so PUBLISHes already queued are still offered and their PUBACKs go
  before the DISCONNECT. The order of a SUBACK and a PUBLISH read together also
  differs: with 0 the application sees READY first (wire order), with 1 the PUBLISH is offered
  first. Both settings are tested (`unittest/tools/config-matrix/features.sh`, row `thread0`).
- **Back-pressure for QoS 1.** A QoS 1 PUBLISH that finds the rx queue full is held at the front
  of the framing buffer and the transport is not read until the application frees a slot, so TCP
  flow control holds the broker back and no QoS 1 message is lost to a brief burst. A hold lasts
  at most [`SSF_MQTTC_CONFIG_RX_HOLD_MAX_TICKS`](#opt-hold); the packet is then dropped
  (`RX_PUBLISH_HOLD_TIMEOUT`) and reading resumes. A QoS 0 PUBLISH that finds the queue full is
  dropped at once (`RX_PUBLISH_QUEUE_FULL`), and reading goes on.
- **A PUBACK is never skipped.** Every dropped QoS 1 PUBLISH is acknowledged so the broker's
  in-flight window keeps moving. If no PUBACK block is free (the transport is not taking bytes),
  the packet id is owed and reads stop until its PUBACK is queued; at most one is ever owed. A
  delivery's PUBACK waits behind an owed one. A PUBLISH before CONNACK fails the attempt, and once
  `Stop()` has queued DISCONNECT nothing more is sent: inbound PUBLISH is dropped unacknowledged,
  and a hold or owed PUBACK is abandoned (the clean session forgets it).
- **Strings.** Every string the application supplies is NUL terminated and strictly shorter than
  its `SSF_MQTTC_CONFIG_MAX_*_SIZE` constant. Strings are validated with a bounded length scan
  against the constant, so no size argument accompanies them. An inbound PUBLISH whose topic is
  not shorter than the topic constant is dropped and reported with `RX_PUBLISH_TOPIC_TOO_LONG`.
- **Oversized inbound PUBLISH.** MQTT 3.1.1 gives the client no way to tell the broker its size
  limits. An inbound PUBLISH larger than `rxBlockSize` is consumed as it arrives, without being
  stored, and dropped with `RX_PUBLISH_TOO_LARGE`; the connection and subscriptions are unaffected.
  Its fixed header gives its length, so the stream stays in sync. It is still checked for malformed
  fields, as a stored one is, its topic included (ill-formed UTF-8, U+0000, `+` or `#`): one that
  fails ends the connection with `PROTOCOL` and is not acknowledged. Over a slow link a very large
  one delays every packet behind it, PINGRESP included. On a target with a 16-bit `size_t` (XC16),
  an inbound packet of any type longer than 65,535 bytes cannot be framed and ends the connection
  (`PROTOCOL`) instead.
- **Packet ids** start at 1 and continue across reconnects. Clean session makes a reset unnecessary.
- **Packet codec.** [`ssfmqttpkt.h`](../../_net/ssfmqttpkt.h) is pure functions over caller-supplied buffers,
  with no state or allocation. Each encoder writes one complete packet, fixed header included, and
  sets `*lenOut` to its length; a packet that does not fit `size`, or an argument that is not
  encodable, asserts, so a caller that must refuse an oversized PUBLISH at run time checks
  `SSFMQTTPktPublishLen()` first; it and `SSFMQTTPktConnectLen()` return 0 for a packet longer
  than the protocol allows or than a `size_t` holds, never a length that wrapped. Each decoder
  takes exactly one complete packet as delimited by `SSFMQTTPktFrame()` and returns `false` if it
  is malformed for its type; it does not judge whether the packet is expected. `SSFMQTTPktFrame()`
  reports the total packet length as soon as the fixed header is complete, so an oversized packet
  can be rejected before all of it arrives. Strings are NUL terminated and validated with a
  bounded scan against their size argument, which includes the NUL, so a string must be strictly
  shorter than its size.
- **Contract checks (DBC).** Functions check their arguments, and the client state they rely
  on where one applies. Two inner helpers run once per framed PUBLISH or per UTF-8 sequence of a
  skipped topic and accept every argument value, so they carry no checks: `_SSFMQTTCRxIsQoS2()`
  and `_SSFMQTTCUtf8SeqLen()`. Nor do helpers whose every argument value is valid:
  `_SSFMQTTCIsCtlType()`, `_SSFMQTTCTransportClose()`, `_SSFMQTTCConnectionTeardown()` and
  `_SSFMQTTCNextTimeoutLower()`, or those that take no arguments and rely on no particular
  state, such as `_SSFMQTTCNextPacketId()`. `SSFMQTTCTask()` returns `bool` and also lowers
  `nextTimeoutOpt`, following `SSFSMTask()`, so a loop can drive both the same way.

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
| `SSF_MQTTC_STATE_STOPPED` | Initialized, not running. `Start()` and `DeInit()` are valid here only. |
| `SSF_MQTTC_STATE_CONNECTING` | Transport opening, CONNECT sent, awaiting CONNACK. |
| `SSF_MQTTC_STATE_SUBSCRIBING` | CONNACK accepted, SUBSCRIBE queued, awaiting SUBACK. Skipped when no subscriptions are configured. |
| `SSF_MQTTC_STATE_CONNECTED` | Session up and the SUBACK received: each filter granted, possibly at a lower QoS, or refused and retried (see `SSFMQTTCGetSubResult()`). The only state in which `TxPublish()` succeeds. |
| `SSF_MQTTC_STATE_RECONNECT_WAIT` | Attempt failed or connection lost; waiting out the backoff. |
| `SSF_MQTTC_STATE_STOPPING` | `Stop()` called with a session up; flushing the tx queue, then DISCONNECT, the transport's `shutdown()`, and close. |

**Events** are reported through `SSFMQTTCEventFn_t`. Per connection the sequence is CONNECTED,
READY (then any SUBSCRIPTION_CHANGED), then eventually DISCONNECTED or STOPPED. A failed attempt yields CONNECT_FAILED. The
`reason` argument is NONE except where the table says otherwise.

| Event | When | Reason |
|-------|------|--------|
| `CONNECTED` | CONNACK accepted; SUBSCRIBE is queued next if subscriptions are configured | NONE |
| `READY` | SUBACK received, or no subscriptions configured. Publishing and receiving active. | NONE, `SUBSCRIBE_DOWNGRADED` or `SUBSCRIBE_REFUSED` |
| `SUBSCRIPTION_CHANGED` | READY: a retry granted one or more refused filters. Read the results with `SSFMQTTCGetSubResult()`. | NONE once every filter is granted, else `SUBSCRIBE_REFUSED` |
| `CONNECT_FAILED` | An attempt ended before READY. Reported at the point of failure; the client then enters RECONNECT_WAIT. | valid |
| `DISCONNECTED` | A READY connection was lost. Reported at the point of failure; the client then enters RECONNECT_WAIT. | valid |
| `STOPPED` | `Stop()` complete. The client is in STOPPED. `Start()` may be called from this callback; `DeInit()` may not (see [`DeInit()`](#ssfmqttcdeinit)). | NONE |
| `RX_PUBLISH_DROPPED` | An inbound PUBLISH was discarded; a QoS 1 one is still acknowledged. The connection is unaffected. Not reported while STOPPING, where arrivals are discarded silently (see [`Stop()`](#ssfmqttcstop)). | `RX_PUBLISH_TIMEOUT`, `RX_PUBLISH_HOLD_TIMEOUT`, `RX_PUBLISH_QUEUE_FULL`, `RX_PUBLISH_TOO_LARGE` or `RX_PUBLISH_TOPIC_TOO_LONG` |

Inside a `CONNECT_FAILED` or `DISCONNECTED` callback, `SSFMQTTCGetState()` returns the state the
connection failed in, not RECONNECT_WAIT.

**Reasons** (`SSFMQTTCReason_t`):

| Reason | Meaning |
|--------|---------|
| `TRANSPORT_ERROR` | The transport reported a local or network failure. |
| `PEER_CLOSED` | The broker closed or reset the connection. |
| `CONNECT_TIMEOUT` | Transport open plus CONNACK exceeded `connectTimeout`. |
| `CONNACK_PROTOCOL_VERSION`, `CONNACK_CLIENT_ID`, `CONNACK_SERVER_UNAVAILABLE`, `CONNACK_BAD_CREDENTIALS`, `CONNACK_NOT_AUTHORIZED` | Broker refused CONNECT; one reason per MQTT 3.1.1 return code 1 to 5. |
| `CONNACK_UNKNOWN` | CONNACK carried a reserved return code. |
| `SUBSCRIBE_TIMEOUT` | SUBACK not received within `subscribeTimeout`. |
| `SUBSCRIBE_REFUSED` | Reported with READY or SUBSCRIPTION_CHANGED, not a failure: one or more filters are refused and will be retried. |
| `SUBSCRIBE_QOS_EXCEEDED` | SUBACK granted a higher QoS than requested for one or more filters, initially or on a retry. Ends the attempt or connection. |
| `SUBSCRIBE_DOWNGRADED` | Reported with READY, not a failure: SUBACK granted a lower QoS than requested for one or more filters, and refused none. |
| `KEEPALIVE` | No PINGRESP within [`SSF_MQTTC_CONFIG_PINGRESP_TIMEOUT`](#opt-pingresp). |
| `TX_PUBLISH_TIMEOUT` | A publish did not complete within `txPublishTimeout`. |
| `PROTOCOL` | Malformed packet, or a packet type not valid at that point: for example a PUBLISH before CONNACK (3.2.0), a PINGRESP other than exactly `D0 00`, a remaining length not in its shortest encoding, an inbound topic holding `+` or `#` (3.3.2.1), or an inbound topic that is ill-formed UTF-8 or holds U+0000 (1.5.3). |
| `RX_PUBLISH_QOS2` | The broker sent a QoS 2 PUBLISH, which no subscription allows; decided by the fixed header alone. A broker bug: it recurs on every reconnect. |
| `RX_OVERFLOW` | Inbound packet other than PUBLISH larger than `rxBlockSize`. |
| `RX_PUBLISH_TIMEOUT` | The application deferred an inbound PUBLISH past [`SSF_MQTTC_CONFIG_RX_PUBLISH_MAX_TICKS`](#opt-maxticks). |
| `RX_PUBLISH_QUEUE_FULL` | An inbound QoS 0 PUBLISH arrived with no free rx block. |
| `RX_PUBLISH_HOLD_TIMEOUT` | An inbound QoS 1 PUBLISH waited for a free rx block longer than [`SSF_MQTTC_CONFIG_RX_HOLD_MAX_TICKS`](#opt-hold) while reads were held. |
| `RX_PUBLISH_TOO_LARGE` | An inbound PUBLISH was larger than `rxBlockSize`. |
| `RX_PUBLISH_TOPIC_TOO_LONG` | An inbound PUBLISH topic was not shorter than the topic constant. |

<a id="buffers"></a>

## [↑](#ssfmqttc--mqtt-311-client) Buffers

`SSFMQTTCInit()` builds three fixed-block pools from the heap. Nothing is allocated after init.
Every packet occupies one block of its pool, and the pools are independent: a backlog in one
direction cannot block the other, and application traffic cannot block the protocol's own packets.
A block's packet bytes (a CONNECT's credentials, a PUBLISH's topic and payload, in either
direction) are wiped with `SSFCryptSecureZero()` when the block is freed, and the inbound framing
buffer is wiped when a connection ends and at `SSFMQTTCDeInit()`, so freed pool memory and the
heap it returns to keep no copies.

| Pool | Holds | Count | Block size |
|------|-------|-------|------------|
| tx | CONNECT, SUBSCRIBE, application PUBLISH | `txBlocks` (app) | `txBlockSize` (app) |
| rx | Inbound framing buffer plus queued inbound PUBLISH | [`SSF_MQTTC_CONFIG_RX_PUBLISH_QUEUE_DEPTH`](#opt-depth) + 1 | `rxBlockSize` (app) |
| ctl | PINGREQ, DISCONNECT, PUBACK | internal | internal |

- `txBlockSize` must hold the largest of CONNECT (will included), SUBSCRIBE and any PUBLISH the
  application sends, including the fixed header. A CONNECT that does not fit asserts in
  `SSFMQTTCStart()`; a SUBSCRIBE that does not fit asserts at connect time; a PUBLISH that does
  not fit makes `TxPublish()` return `false`.
- tx blocks in use at any moment are those queued for the transport plus QoS 1 PUBLISH and
  SUBSCRIBE awaiting acknowledgement, so `txBlocks` bounds the application's outstanding publishes.
  `txBlocks` must be at least 1.
- `rxBlockSize` must hold the largest inbound packet the application wants, including the fixed
  header. A PUBLISH that does not fit is dropped (`RX_PUBLISH_TOO_LARGE`); any other packet that
  does not fit ends the connection (`RX_OVERFLOW`). One rx block is permanently the framing buffer;
  the rest hold inbound PUBLISH packets awaiting the application. A QoS 1 PUBLISH arriving with no
  free rx block waits in the framing buffer while reads are held; a QoS 0 one is dropped.
- At most 2 × queue depth + 2 inbound QoS 1 packets are ever unacknowledged as the broker sees
  them: the queue, one held, one owed, and up to queue depth PUBACKs queued but not yet written.
  The ctl pool reserves its other blocks for PINGREQ and DISCONNECT.
- Both block sizes must be at least 4.

<a id="callbacks"></a>

## [↑](#ssfmqttc--mqtt-311-client) Callbacks

All callbacks run on the application thread, from inside `SSFSMTask()` or `SSFMQTTCTask()`.
Each receives the context pointer given alongside it as its first argument. A context may only be
supplied together with its callback.

### `SSFMQTTCEventFn_t` — lifecycle events

```c
typedef void (*SSFMQTTCEventFn_t)(void *ctx, SSFMQTTCEvent_t event, SSFMQTTCReason_t reason);
```

Optional. See [Lifecycle](#lifecycle) for the events and reasons.

### `SSFMQTTCTxPublishFn_t` — publish completion

```c
typedef void (*SSFMQTTCTxPublishFn_t)(void *ctx, bool isPublished);
```

Optional per publish. **Contract:** for every `SSFMQTTCTxPublish()` that returns `true` this fires
exactly once, no later than `txPublishTimeout` after the call plus task latency. If `Stop()` is
called first, the bound is instead `txPublishTimeout` after `Stop()` if that is later: a stop
finishes delivering what is queued, so the callback may come up to about twice
`txPublishTimeout` after the publish. The stop does not cut a delivery short to meet the
publish's own deadline, since closing without DISCONNECT would make the broker publish the will.

- `isPublished == true`: QoS 0 fully handed to the transport, or QoS 1 PUBACK received.
- `isPublished == false`: the connection ended, the client stopped, or `txPublishTimeout` expired
  before completion. Clean session means the message will not be re-sent.

### `SSFMQTTCRxPublishFn_t` — inbound publish

```c
typedef bool (*SSFMQTTCRxPublishFn_t)(void *ctx, const SSFMQTTCRxPublish_t *rxPublish);
```

Required. Offers the head of the inbound queue to the application. Packets are delivered as
received and in order. The client does not match topics against the subscription filters; routing
on topic is the application's job. It may fire while SUBSCRIBING, before the READY event, because
brokers may deliver matching and retained packets ahead of SUBACK.

| Field | Meaning |
|-------|---------|
| `topic`, `topicLen` | NUL terminated, shorter than the topic constant. Valid only during the callback. The bytes are as the broker sent them, always well-formed UTF-8 without U+0000, `+` or `#` (a topic that is not ends the connection with `PROTOCOL`). They may hold controls (U+0001 to U+001F, U+007F to U+009F) or noncharacters, which MQTT only advises against; check for them before printing a topic or using it as a name. |
| `payload`, `payloadLen` | Valid only during the callback. `payload` is never NULL; when `payloadLen` is 0 it must not be read. |
| `qos` | 0 or 1. |
| `retain` | Set by the broker when delivering a retained message. |
| `dup` | The wire DUP flag as sent by the broker. |
| `offerCount` | 1 on the first offer, plus one for each time the application deferred it. |

- **Return `true`:** consumed. A QoS 1 packet is acknowledged after return. The next packet may be
  offered immediately.
- **Return `false`:** deferred, the same for QoS 0 and QoS 1. The packet stays at the head of the
  queue and is offered again after [`SSF_MQTTC_CONFIG_RX_PUBLISH_RETRY_TICKS`](#opt-retry) with
  `offerCount` incremented. Nothing behind it is offered meanwhile. Once
  [`SSF_MQTTC_CONFIG_RX_PUBLISH_MAX_TICKS`](#opt-maxticks) has elapsed since the first offer it is
  dropped, a QoS 1 packet is acknowledged, and `RX_PUBLISH_DROPPED` is reported with
  `RX_PUBLISH_TIMEOUT`.

<a id="configuration"></a>

## [↑](#ssfmqttc--mqtt-311-client) Configuration

Options live in [`_opt/ssfmqttc_opt.h`](../../_opt/ssfmqttc_opt.h) (aggregated into the build via
`ssfoptions.h`). Sizes include the NUL terminator, so application strings must be strictly shorter;
MQTT 3.1.1 caps every string field at 65535 bytes. Tick-based options use `SSF_TICKS_PER_SEC`
from `ssfport.h`, which must be included first (`ssfoptions.h` does this).

| Option | Default | Description |
|--------|---------|-------------|
| <a id="opt-strings"></a>`SSF_MQTTC_CONFIG_MAX_TOPIC_SIZE` | `257` | Topic names and filters, 2..65536. Also bounds inbound topics; a longer inbound PUBLISH topic is dropped with `SSF_MQTTC_REASON_RX_PUBLISH_TOPIC_TOO_LONG`. The default fits AWS IoT Core's 256-byte topics. Override with `-D`. |
| `SSF_MQTTC_CONFIG_MAX_HOST_SIZE` | `256` | Broker host name or address, 2..256 (DNS name limit plus NUL), as in the transports. Override with `-D`. |
| `SSF_MQTTC_CONFIG_MAX_CLIENT_ID_SIZE` | `129` | Client identifier, 2..65536. Brokers must accept 1 to 23 characters and may accept longer; AWS IoT Core and Azure IoT Hub accept 128. Override with `-D`. |
| `SSF_MQTTC_CONFIG_MAX_USERNAME_SIZE` | `257` | User name, 2..65536. The default fits the Azure IoT Hub user name form. Override with `-D`. |
| `SSF_MQTTC_CONFIG_MAX_PASSWORD_LEN` | `512` | Password bytes, 1..65535. Binary, not NUL terminated. The default fits SAS tokens and typical JWTs. Override with `-D`. |
| <a id="opt-maxsubs"></a>`SSF_MQTTC_CONFIG_MAX_SUBSCRIPTIONS` | `8` | Maximum entries in the subscription set, 1..16. All filters are sent in one SUBSCRIBE, so the tx block size must hold them. |
| <a id="opt-subretry"></a>`SSF_MQTTC_CONFIG_SUB_RETRY_TICKS` | 5 minutes (500 ms in the ssfmqttc unit test build) | Interval at which refused filters are subscribed again, measured from READY and from each refused retry. At least 60 s outside the unit test build (`#error`). Override with `-D`. |
| <a id="opt-depth"></a>`SSF_MQTTC_CONFIG_RX_PUBLISH_QUEUE_DEPTH` | `4` | Inbound PUBLISH packets held for the application, at least 1. Sizes the rx pool (depth plus one framing block) and the PUBACK capacity of the control pool. |
| <a id="opt-retry"></a>`SSF_MQTTC_CONFIG_RX_PUBLISH_RETRY_TICKS` | 1 s | Re-offer interval for a deferred inbound PUBLISH, at least 1 tick. |
| <a id="opt-maxticks"></a>`SSF_MQTTC_CONFIG_RX_PUBLISH_MAX_TICKS` | 30 s (5 s in the ssfmqttc unit test build) | A deferred inbound PUBLISH is dropped this long after its first offer. Must be at least `SSF_MQTTC_CONFIG_RX_PUBLISH_RETRY_TICKS`. Override with `-D`. |
| <a id="opt-hold"></a>`SSF_MQTTC_CONFIG_RX_HOLD_MAX_TICKS` | 10 s (400 ms in the ssfmqttc unit test build, longer than its PINGRESP timeout) | Longest a QoS 1 PUBLISH is held, with reads suspended, waiting for queue space; it is then dropped and acknowledged (`SSF_MQTTC_REASON_RX_PUBLISH_HOLD_TIMEOUT`) and reading resumes. Everything behind it waits too, PINGRESP and PUBACKs for the application's own publishes included, so `txPublishTimeout` and `subscribeTimeout` should exceed it. Override with `-D`. |
| <a id="opt-openpoll"></a>`SSF_MQTTC_CONFIG_OPEN_POLL_TICKS` | 10 ms | Longest `SSFMQTTCTask()` lets the app loop sleep while the transport resolves the host and connects, at least 1 tick. |
| <a id="opt-pingresp"></a>`SSF_MQTTC_CONFIG_PINGRESP_TIMEOUT` | 30 s (250 ms in the ssfmqttc unit test build) | Connection is dropped if PINGRESP does not follow PINGREQ within this time. PINGREQ is sent every `keepAliveSec / 4`, which must be at least this value, so the default allows a minimum `keepAliveSec` of 120. The unit test value keeps the same ratio with `keepAliveSec` 1. Override with `-D`. |

The five string limits above size no storage: the client keeps pointers to the application's
strings, and the limits only bound the length scans and the checks in `SSFMQTTCStart()` and
`SSFMQTTCTxPublish()`. Raising them costs the client no RAM; the memory a long string needs is in
the tx block (`txBlockSize`), which must hold the whole CONNECT and each PUBLISH, and an inbound
topic is delivered only if its PUBLISH fits `rxBlockSize`. An application that sizes its own
buffers from these constants (for example a copy of each received topic) grows with them.
Lower them to refuse longer strings early. With `SSF_MQTTC_CONFIG_MAX_TOPIC_SIZE` at 65536 no
inbound topic is too long (MQTT topics are at most 65535 bytes), so `RX_PUBLISH_TOPIC_TOO_LONG`
is never reported. Override any of them with `-D` or a `#define` before `ssfoptions.h` is included; values
outside the ranges above stop the build (`#error`). The defaults were raised from 64 (128 for
topics) so that AWS IoT client ids (thing names) and topics fit without overrides; with them,
inbound topics of 128 to 256 bytes are delivered where they were dropped before.

The ssfsm event and timer pools must be sized for the client: see `SSF_SM_MAX_ACTIVE_EVENTS` and
`SSF_SM_MAX_ACTIVE_TIMERS` in [`_opt/ssfsm_opt.h`](../../_opt/ssfsm_opt.h). The client alone can
have outstanding at once: one each of TRANSPORT_OPEN, LINK_FAIL, TX_DRAINED, START and STOP, one
event per running timer (up to four during a session), and one decoded control packet (CONNACK,
SUBACK, PUBACK or PINGRESP), at most 10 in all. Only one control packet is posted at a time: the
pump still frames and delivers inbound PUBLISHes behind it, but leaves the next control packet in
the framing buffer, and reads nothing more, until `SSFSMTask()` handles the posted one. A burst of
acknowledgements therefore costs one loop pass each, never pool space, and cannot exhaust the pool.
The defaults in that header allow for this with margin for other state machines.

### Start options (`SSFMQTTCOpts_t`)

All pointed-to memory is application owned and must remain valid and unchanged from
`SSFMQTTCStart()` until the STOPPED event; it is re-read on every reconnect. Each CONNECT holds a
copy of the user name and password, which the client wipes once the CONNECT is sent or discarded
(see [Buffers](#buffers)); the application may zeroize its own copy after STOPPED.

| Field | Constraint |
|-------|------------|
| `host` | Required. Shorter than `MAX_HOST_SIZE`. |
| `port` | Non-zero. |
| `clientId` | Required. At least one character, shorter than `MAX_CLIENT_ID_SIZE` bytes, UTF-8 as in [UTF-8 strings](#design). Chosen by the application; the client never generates one. Brokers must accept 1 to 23 characters of `0-9`, `a-z` and `A-Z` (3.1.3.1) and may refuse anything else (longer, or other characters) with `CONNACK_CLIENT_ID`, which is retried at the backoff rate. Stay within that set for a client id every broker accepts. |
| `usernameOpt` | NULL for none. Shorter than `MAX_USERNAME_SIZE` bytes, UTF-8 as in [UTF-8 strings](#design). |
| `passwordOpt`, `passwordLen` | NULL and 0 for none. Requires `usernameOpt`. `passwordLen` at most `MAX_PASSWORD_LEN`. |
| `subsOpt`, `subCount` | Array of `SSFMQTTCSub_t` (filter and QoS 0 or 1). NULL and 0 for none. `subCount` at most `MAX_SUBSCRIPTIONS`; each filter shorter than `MAX_TOPIC_SIZE` bytes, UTF-8 as in [UTF-8 strings](#design), with `#` only as the whole last level and `+` only as a whole level (4.7.1). |
| `keepAliveSec` | Advertised to the broker. Must be at least four times `PINGRESP_TIMEOUT` in seconds. |
| `connectTimeout` | Ticks, greater than 0. Transport open through CONNACK accepted. |
| `subscribeTimeout` | Ticks, greater than 0. SUBSCRIBE queued through SUBACK received; time the transport takes to accept the SUBSCRIBE counts against it. |
| `txPublishTimeout` | Ticks, greater than 0. Publish call through completion. On expiry the connection is dropped with `TX_PUBLISH_TIMEOUT` and every pending publish callback fires `false`. |
| `reconnectMinWait` | Ticks, greater than 0. First backoff; doubles per consecutive failure. |
| `reconnectMaxWait` | Ticks, at least `reconnectMinWait`. Backoff cap. |
| `willOpt` | `SSFMQTTCWill_t` (`topic`, `payloadOpt`, `payloadLen`, `qos`, `retain`), or NULL for none. `topic` is a topic name shorter than `MAX_TOPIC_SIZE` bytes, UTF-8 as in [UTF-8 strings](#design), with no `+` or `#`; `qos` is 0 or 1; `payloadOpt` may be NULL only with `payloadLen` 0. The whole CONNECT must fit `txBlockSize`. A broker whose ACL does not allow the will topic may refuse every CONNECT (`CONNACK_NOT_AUTHORIZED`) or drop the will silently. The will is sent in every CONNECT, so it is as exposed on the wire as the credentials; use TLS if it matters. |

<a id="resources"></a>

## [↑](#ssfmqttc--mqtt-311-client) Resources

Cortex-M4, arm-none-eabi-gcc `-Os`; how the ranges are measured: [README](../../README.md#interfaces). Flash counts this module only; the modules under [Dependencies](#dependencies) add their own.

| Flash | Static RAM | Peak Stack | Heap |
|-------|------------|------------|------|
| 8.2 KB | 380 B | 480–510 B | Yes |

- **Static RAM:** the client state; `SSF_MQTTC_CONFIG_MAX_SUBSCRIPTIONS` adds 2 B per subscription.
- **Heap:** `SSFMQTTCInit()` builds three [ssfmpool](../_struct/ssfmpool.md#resources) pools: txBlocks × (txBlockSize + 68 B) + (`SSF_MQTTC_CONFIG_RX_PUBLISH_QUEUE_DEPTH` + 1) × (rxBlockSize + 68 B) + (depth + 2) × 72 B. Typical: 4 KB (2 × 256 B tx, 512 B rx, depth 4) to 15 KB (4 × 1 KB tx, 2 KB rx).
- **ssfmqttpkt** (packet codec): 2.8 KB flash, no static RAM, 170 B peak stack.

<a id="api-summary"></a>

## [↑](#ssfmqttc--mqtt-311-client) API Summary

<a id="functions"></a>

### Functions

| | Function | Description |
|---|----------|-------------|
| [e.g.](#ex-init) | [`void SSFMQTTCInit(...)`](#ssfmqttcinit) | Build the pools, install callbacks, register with ssfsm. Client is STOPPED after. |
| | [`void SSFMQTTCDeInit()`](#ssfmqttcdeinit) | Free the pools. Only valid in STOPPED. |
| [e.g.](#ex-start) | [`void SSFMQTTCStart(opts)`](#ssfmqttcstart) | Begin connecting and hold the connection until stopped. |
| [e.g.](#ex-stop) | [`void SSFMQTTCStop()`](#ssfmqttcstop) | Flush, disconnect, close; STOPPED is reported asynchronously. |
| [e.g.](#ex-task) | [`bool SSFMQTTCTask(nextTimeoutOpt)`](#ssfmqttctask) | Pump transport I/O and deliver inbound publishes. Call every loop iteration. |
| [e.g.](#ex-publish) | [`bool SSFMQTTCTxPublish(...)`](#ssfmqttctxpublish) | Queue a QoS 0 or 1 publish, optionally retained; completion reported by callback. |
| | [`SSFMQTTCState_t SSFMQTTCGetState()`](#ssfmqttcgetstate) | Current client state. |
| [e.g.](#ex-publish) | [`bool SSFMQTTCIsReady()`](#ssfmqttcisready) | CONNECTED with the link open: `TxPublish()` may be called. |
| [e.g.](#ex-subresult) | [`bool SSFMQTTCGetSubResult(index, resultOut)`](#ssfmqttcgetsubresult) | While CONNECTED: one filter's granted QoS, or refused. |

### Macros

| Macro | Meaning |
|-------|---------|
| `SSFMQTTCIsStarted()` | Not STOPPED: the client is working to stay connected. |
| `SSFMQTTCIsConnected()` | SUBSCRIBING or CONNECTED: a session is up. |

<a id="function-reference"></a>

## [↑](#ssfmqttc--mqtt-311-client) Function Reference

<a id="ssfmqttcinit"></a>

### [↑](#functions) [`void SSFMQTTCInit()`](#functions)

```c
void SSFMQTTCInit(SSFNetTransport_t *transport, uint32_t txBlocks, uint32_t txBlockSize,
                  uint32_t rxBlockSize, SSFMQTTCRxPublishFn_t rxPublishFn,
                  void *rxPublishFnCtxOpt, SSFMQTTCEventFn_t eventFnOpt, void *eventFnCtxOpt);
```

Builds the three packet pools (see [Buffers](#buffers)), installs the callbacks, and registers the
client with ssfsm, which must already be initialized. The transport must outlive the client. The
client is STOPPED on return and no event is reported for that initial state.

Asserts if already initialized, if the transport or any of its six operations is NULL, if
`txBlocks` is 0 or so large that the tx queue count would overflow `uint32_t`, if either block
size is below 4, above the largest MQTT packet (268,435,460 bytes) or above `SIZE_MAX`, if
`rxPublishFn` is NULL, or
if an event context is given without an event callback.

**Returns:** Nothing.

<a id="ex-init"></a>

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

Unregisters from ssfsm and frees the pools. Asserts unless initialized, STOPPED, and not between
`Start()` and the STOPPED event. It must not be called from the STOPPED callback, which runs
inside `SSFSMTask()` while the client's state handler is active: ssfsm asserts. Set a flag there
and call `DeInit()` from the application loop after `SSFSMTask()` returns (see the
[example](#ex-stop)).

**Returns:** Nothing.

---

<a id="ssfmqttcstart"></a>

### [↑](#functions) [`void SSFMQTTCStart()`](#functions)

```c
void SSFMQTTCStart(const SSFMQTTCOpts_t *opts);
```

Starts the client. From here it works continuously to reach and hold READY. An attempt fails if
the transport open or CONNACK exceeds `connectTimeout`, CONNACK is refused, SUBACK exceeds
`subscribeTimeout`, or SUBACK grants a higher QoS than requested. A lower grant or a refused
filter is accepted and reported with READY; refused filters are then retried. On any failure or
lost connection
the client closes the transport without DISCONNECT (so the broker publishes the will, if one is
set), reports `CONNECT_FAILED` or `DISCONNECTED`, waits out the backoff in RECONNECT_WAIT, and
tries again.

Asserts unless STOPPED and not already started, if any option violates its
[constraint](#start-options-ssfmqttcopts_t), or if the CONNECT would not fit `txBlockSize`.

**Returns:** Nothing.

<a id="ex-start"></a>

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

**Example (online/offline and the last disconnect reason):** a retained will says `offline` if
the device drops; a retained `online` on every READY replaces it; an orderly stop publishes
`offline` itself, since DISCONNECT cancels the will. The reason for the last lost connection is
published after the next READY, because a 3.1.1 will cannot carry it.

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

/* Orderly shutdown: say offline first, since Stop()'s DISCONNECT cancels the will */
void AppShutdown(void)
{
    (void)SSFMQTTCTxPublish("devices/0001/status", (const uint8_t *)"offline", 7,
                            SSF_MQTTC_QOS_1, true, NULL, NULL);
    SSFMQTTCStop();     /* Stop() flushes the queue before DISCONNECT */
}
```

---

<a id="ssfmqttcstop"></a>

### [↑](#functions) [`void SSFMQTTCStop()`](#functions)

```c
void SSFMQTTCStop(void);
```

Stops the client. Valid exactly once per `Start()`, in any state before STOPPED is reported. No
further connection attempts are made. If a session is up the client flushes the tx queue, sends
DISCONNECT, calls the transport's `shutdown()` until the DISCONNECT is delivered (over TLS, until
the last record and `close_notify` are written), then closes the transport. `txPublishTimeout`
bounds the whole stop; past it the transport is closed anyway. Publish deadlines are not checked
while stopping, so a pending publish completes within this bound, which may be later than its own
(see [`SSFMQTTCTxPublishFn_t`](#ssfmqttctxpublishfn_t--publish-completion)). Otherwise it aborts
the attempt or backoff immediately.

Completion is asynchronous: STOPPED is reported from `SSFSMTask()`, never from inside `Stop()`.
Pending publish callbacks fire `false`, except that a QoS 1 publish whose PUBACK arrives while the
stop is still delivering its DISCONNECT fires `true`. Queued inbound publishes are discarded
without further offers or events. PUBLISHes that arrive while the stop is delivering its DISCONNECT
are discarded the same way, and are not acknowledged, since they will not reach the application.
Called from the rxPublish callback, the stop starts once the callback returns: a QoS 1 PUBLISH the
callback took is acknowledged first, then DISCONNECT is sent.

Asserts if not started, including a second call for the same run.

**Returns:** Nothing.

<a id="ex-stop"></a>

**Example:**

```c
static bool isStopped;

static void OnEvent(void *ctx, SSFMQTTCEvent_t event, SSFMQTTCReason_t reason)
{
    if ((event == SSF_MQTTC_EVENT_CONNECT_FAILED) &&
        (reason == SSF_MQTTC_REASON_CONNACK_BAD_CREDENTIALS))
    {
        SSFMQTTCStop();     /* The client would otherwise retry at the backoff rate */
    }
    /* Start() may be called here; DeInit() may not, so defer it to the loop */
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
bool SSFMQTTCTask(SSFPortTick_t *nextTimeoutOpt);
```

Pumps transport I/O: drains the tx queue, reads and frames inbound bytes, posts decoded control
packets to the state machine, completes QoS 0 publishes, and offers queued inbound publishes to
the application. Call it on every iteration of the application loop, after `SSFSMTask()`.

`nextTimeoutOpt` follows the `SSFSMTask()` convention: the caller initializes it, typically to
`SSF_MAX_NEXT_TIMEOUT`, and the call only ever lowers it. It is lowered to the time of the next
inbound publish retry when one is pending, to [`SSF_MQTTC_CONFIG_OPEN_POLL_TICKS`](#opt-openpoll)
while the transport is still opening (there is no socket to wait on during name resolution), and
to 0 when more work is immediately available: unsent bytes the transport will take, inbound bytes
still to frame, or work this call created for the next loop pass (an event it posted, an event a
callback it made may have posted, such as ssfawsprov's, or a packet it queued). So the loop below
may sleep for `to` without leaving work waiting, with either `SSF_CONFIG_ENABLE_THREAD_SUPPORT`
setting. A transport that refuses writes (`WANT_WRITE`) does not count, so it can't make the loop
spin; wait for the socket to become writable instead.

Asserts if not initialized, or if called from inside the rxPublish callback.

**Returns:** `true` when more work is immediately available, `false` otherwise.

<a id="ex-task"></a>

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

Queues a PUBLISH. Valid only when `SSFMQTTCIsReady()` is true, and refused (`false`) otherwise,
including from the callbacks a failed connection makes. On `true` the completion callback,
if given, is guaranteed to fire exactly once within `txPublishTimeout`, or within
`txPublishTimeout` of a later `Stop()`, with the context as its first argument; the tx block is
held until then.

Asserts if not initialized, `topicStr` is NULL, `payloadOpt` is NULL with a non-zero length, `qos` is
not 0 or 1, or a context is given without a callback.

**Returns:** `false` if not READY; if `topicStr` is empty, not shorter than the topic constant,
holds `+` or `#`, or is not UTF-8 as in [UTF-8 strings](#design) (sending it could make the
broker disconnect); if the encoded packet would not fit a tx block; or if no tx block is free.
Retry later, except for a bad topic, which never succeeds. `true` if queued.

**Retain:** with `retain` true the broker stores the message and gives it to every later
subscriber of the topic, replacing any message it stored before. An empty payload with `retain`
true clears the stored message instead. It works the same at QoS 0 and 1, and completion means
the same as without it. Use QoS 1 when the stored value matters, a clear included: a lost QoS 0
PUBLISH leaves the old message stored. A retained message stays on the broker, readable by any
client allowed to subscribe to the topic, until it is replaced or cleared.

<a id="ex-publish"></a>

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

        /* Retained: a dashboard that subscribes later still sees the device's state */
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

**Returns:** The current client state. See [Lifecycle](#lifecycle). The `SSFMQTTCIsStarted()`
and `SSFMQTTCIsConnected()` macros are shorthand over this.

---

<a id="ssfmqttcisready"></a>

### [↑](#functions) [`bool SSFMQTTCIsReady()`](#functions)

```c
bool SSFMQTTCIsReady(void);
```

**Returns:** `true` if the client is CONNECTED and its link is open, so `SSFMQTTCTxPublish()`
may be called; else `false`. A failed connection's link is closed before the client reports it,
so inside a `CONNECT_FAILED` or `DISCONNECTED` callback, and in a completion callback the
teardown makes with `false`, it returns `false` though `SSFMQTTCGetState()` may still return
CONNECTED. Asserts if not initialized.

---

<a id="ssfmqttcgetsubresult"></a>

### [↑](#functions) [`bool SSFMQTTCGetSubResult()`](#functions)

```c
#define SSF_MQTTC_SUB_REFUSED (0x80u)
bool SSFMQTTCGetSubResult(uint32_t index, uint8_t *resultOut);
```

While CONNECTED, sets `*resultOut` to the result for `subsOpt[index]`: the QoS the broker
granted (0 or 1), or `SSF_MQTTC_SUB_REFUSED`. The results change only when a retry grants a
filter, which `SUBSCRIPTION_CHANGED` reports.

Asserts if `resultOut` is NULL, if `index` is not less than
[`SSF_MQTTC_CONFIG_MAX_SUBSCRIPTIONS`](#opt-maxsubs), or, while CONNECTED, if `index` is not less
than `subCount`.

**Returns:** `true` with the result while CONNECTED; `false` in any other state.

<a id="ex-subresult"></a>

**Example:** report refused filters to the operator, on a topic the broker's policy is sure to
allow (a report on a refused topic is dropped silently):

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

- **Non-transient failures are retried.** CONNACK refusals other than `SERVER_UNAVAILABLE`, and
  `SUBSCRIBE_QOS_EXCEEDED`, are retried at the backoff rate like any other failure. Bad
  credentials keep hitting the broker until the application calls `SSFMQTTCStop()`. A refused
  filter does not fail the connection; it is retried every `SSF_MQTTC_CONFIG_SUB_RETRY_TICKS`
  for as long as the connection lasts.
- **A refused filter is picked up only by a retry.** After the broker is fixed, a refused filter
  is granted at the next retry (up to `SSF_MQTTC_CONFIG_SUB_RETRY_TICKS` later) or the next
  connection. A broker that closes the connection on a filter it does not support, instead of
  refusing it in SUBACK, still fails every attempt (`PEER_CLOSED`), and no results are reported.
- **A hold blocks everything behind it.** The stream is ordered, so while a QoS 1 PUBLISH is held
  the PINGRESP, PUBACKs for the application's own publishes and SUBACK behind it wait too, each
  hold for up to `SSF_MQTTC_CONFIG_RX_HOLD_MAX_TICKS`. Keep-alive allows for this: a PINGRESP
  timeout that falls while reads are held for the application waits again, since a whole packet
  arrived. It does not while reads are stopped for an owed PUBACK, which means writes are blocked,
  so a dead uplink is still detected. Under a sustained flood an application slower than one
  message per hold can chain holds; outbound QoS 1 completion and SUBACK can then be delayed past
  their timeouts. While reads are held, a broker that closes the connection is noticed only once
  reading resumes or a write fails. A broker whose socket to the client stays full applies its
  own slow-consumer policy (queue limits, dropping, or disconnecting).
- **The will is slow and fires on every failure.** The broker publishes it only after 1.5 ×
  `keepAliveSec` of silence (at least 180 s with the smallest keep-alive allowed today) unless the
  TCP connection is seen to close. It fires on any failure the client detects too, so a failure
  followed by a quick reconnect shows `offline` then `online`. A reconnect with the same client
  id before the broker noticed the old connection was lost also makes the broker publish it.
- **PUBACK order is not arrival order in every case.** PUBACKs for dropped packets
  (`RX_PUBLISH_HOLD_TIMEOUT`, `RX_PUBLISH_TOO_LARGE`, `RX_PUBLISH_TOPIC_TOO_LONG`) can go out
  ahead of those for earlier packets still waiting in the queue, which MQTT 3.1.1 4.6 does not
  allow; an owed PUBACK always precedes those of later deliveries. Every QoS 1
  packet still gets exactly one PUBACK. Mosquitto, EMQX and HiveMQ match a PUBACK to its message
  by packet id anywhere in the in-flight window (checked in their source), so this is harmless
  with them; AWS IoT Core and Azure IoT Hub do not document either way.
- **No controls or noncharacters out.** The client refuses to send U+0001 to U+001F, U+007F to
  U+009F and noncharacters, although MQTT only advises against them (1.5.3), so that no broker
  can close the connection over them. Received topics may hold them.
- **A bad topic ends the connection.** A received topic with ill-formed UTF-8, U+0000 or a
  wildcard ends the connection with `PROTOCOL`, as MQTT requires (1.5.3, 3.3.2.1). A retained
  message with such a topic would be sent again after every reconnect; brokers check topics
  when they accept a PUBLISH, so it would take a broker bug. An oversized PUBLISH, dropped as it
  arrives, has its topic checked for UTF-8 and U+0000 as it streams in (a character split across
  reads included), but not for wildcards.
- **IPv4 only.** SSF is not designed for an IPv6 stack ([`ssfnet.h`](../../_net/ssfnet.h)): `host` is a
  DNS name or a dotted IPv4 address, names resolve to IPv4 addresses only, and an IPv6 literal
  fails every attempt with `TRANSPORT_ERROR`. A broker with no IPv4 address cannot be reached.
- **Name resolution is polled.** [`ssfnetsock`](../../_net/ssfnetsock.h) resolves host names with the OS
  asynchronous resolver (Windows 8 or later, macOS, glibc Linux) and never blocks. On other
  platforms it accepts only literal IPv4 addresses. A lookup the OS cannot cancel keeps
  running after `close()`; `SSF_NETSOCK_CONFIG_MAX_LOOKUPS` bounds how many may pile up, and once
  all are in use the attempt fails with `TRANSPORT_ERROR` and is retried after the backoff.
