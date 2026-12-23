# ssfsm — Finite State Machine Framework

[SSF](../README.md)

Event-driven state machines: each state is a handler function that receives events, plus
timers and one level of state hierarchy.

[Dependencies](#dependencies) | [Notes](#notes) | [Configuration](#configuration) | [Resources](#resources) | [API Summary](#api-summary) | [Function Reference](#function-reference) | [Detailed Example](#detailed-example)

<!-- doccheck: include ssfsm.h -->

<a id="dependencies"></a>

## [↑](#ssfsm--finite-state-machine-framework) Dependencies

- [`ssfport.h`](../ssfport.h)
- [`_opt/ssfsm_opt.h`](../_opt/ssfsm_opt.h) (aggregated through `ssfoptions.h`)
- [`ssf.h`](../ssf.h)

<a id="notes"></a>

## [↑](#ssfsm--finite-state-machine-framework) Notes

- **Threading:** without `SSF_CONFIG_ENABLE_THREAD_SUPPORT`, call everything from one
  context. With it, `SSFSMPutEvent()` / `SSFSMPutEventData()` may be called from any context,
  including ISRs if the OS primitives allow; the rest stay on the `SSFSMTask()` thread. All
  handlers, `ENTRY` and `EXIT` too, run with the lock held, so a post from another thread waits
  for them: a handler must not wait for a thread that posts.
- **Without thread support, posting from outside a handler with an empty queue runs the
  handler at once**, inside the `Put` call; otherwise the event is queued for `SSFSMTask()`.
- `SSFSMTran()`, the timer functions, `SSFSMGetActive()`, `SSF_SM_SUPER()` and
  `SSF_SM_EVENT_DATA_ALIGN()` are valid only inside a state handler.
- **Hierarchy:** a child names its parent with `SSF_SM_SUPER()` in its `default` case and
  unhandled events go to the parent. A parent must not name a parent.
- **Timers belong to the handler whose code started them** (a parent's code reached through
  `SSF_SM_SUPER()` owns what it starts). When a state exits, after its `EXIT`, its timers stop;
  a parent's timers survive transitions between its children. Stop and restart act only on
  the caller's own timers.
- Several machines can share one handler set: give them consecutive ids and find the instance
  with [`SSFSMGetActive()`](#ssfsmgetactive). Queues and timers are per id; the pools are
  shared.
- The application adds its machines and events to `SSFSMList_t` and `SSFSMEventList_t` with
  `SSF_SM_USER_MACHINES` and `SSF_SM_USER_EVENTS` ([below](#configuration)).

<a id="configuration"></a>

## [↑](#ssfsm--finite-state-machine-framework) Configuration

Options are in [`_opt/ssfsm_opt.h`](../_opt/ssfsm_opt.h).

| Option | Default | Description |
|--------|---------|-------------|
| `SSF_SM_MAX_ACTIVE_EVENTS` | `27` | Most queued events across all machines. The default fits ssfmqttc (~8), ssfhttpc with 4 connections (16) and ssfsntpc (3) together; lower it without them. |
| `SSF_SM_MAX_ACTIVE_TIMERS` | `13` | Most running timers across all machines. The default fits ssfmqttc (4), ssfhttpc with 4 connections (8) and ssfsntpc (1) together. |
| `SSF_SM_THREAD_PTHREAD_CLOCK_MONOTONIC` | `1` (`0` on macOS) | pthread only. `1` times `SSF_SM_THREAD_WAKE_WAIT()` on `CLOCK_MONOTONIC`; `0` uses `CLOCK_REALTIME` (no `pthread_condattr_setclock()`), where a backward clock step stalls timers by the step. |
| `SSF_SM_USER_MACHINES` | `SSF_SM_USER_1,` | The application's machine ids, each followed by a comma; added to `SSFSMList_t` |
| `SSF_SM_USER_EVENTS` | none | The application's event ids, each followed by a comma; added to `SSFSMEventList_t` |

Set them in the application's option file ([Configuring SSF](../README.md#configuring-ssf)).
`ssfsm_opt.h` builds the two enumerations from these lists, its own sentinels and required
events, and the ids of the SSF modules that use ssfsm (ssfmqttc, ssfawsprov, ssfhttpc, ssfsntpc):

<!-- doccheck: body -->
```c
/* app_ssf_opt.h */
#define SSF_SM_USER_MACHINES SSF_SM_MY_APP_1, SSF_SM_MY_APP_2,
#define SSF_SM_USER_EVENTS SSF_SM_EVENT_MY_DATA_RX, SSF_SM_EVENT_MY_TIMER,
```

With `SSF_CONFIG_ENABLE_THREAD_SUPPORT == 1`, `ssfsm_opt.h` defines a mutex (over the port's
`SSF_MUTEX_*`):

| Macro | Description |
|-------|-------------|
| `SSF_SM_THREAD_SYNC_DECLARATION` | Declare the mutex object |
| `SSF_SM_THREAD_SYNC_INIT()` | Initialize the mutex |
| `SSF_SM_THREAD_SYNC_DEINIT()` | De-initialize the mutex |
| `SSF_SM_THREAD_SYNC_ACQUIRE()` | Acquire the mutex |
| `SSF_SM_THREAD_SYNC_RELEASE()` | Release the mutex |

and a wake signal (a counting semaphore capped at 1). A port replaces it by defining all five
macros, `SSF_SM_THREAD_WAKE_DECLARATION` first, in its option file, with `extern` declarations of
its objects:

| Macro | Description |
|-------|-------------|
| `SSF_SM_THREAD_WAKE_DECLARATION` | Declare the wake semaphore |
| `SSF_SM_THREAD_WAKE_INIT()` | Initialize the wake semaphore |
| `SSF_SM_THREAD_WAKE_DEINIT()` | De-initialize the wake semaphore |
| `SSF_SM_THREAD_WAKE_POST()` | Wake the FSM thread |
| `SSF_SM_THREAD_WAKE_WAIT(timeout)` | Block until woken or `timeout` ticks pass; `SSF_SM_MAX_TIMEOUT` blocks until woken. Other waits may end early after 1 year (pthread) or 49 days (Windows) |

<a id="resources"></a>

## [↑](#ssfsm--finite-state-machine-framework) Resources

Cortex-M4, arm-none-eabi-gcc `-Os`; how the ranges are measured: [README](../README.md#interfaces). Flash counts this module only; the modules under [Dependencies](#dependencies) add their own.

| Flash | Static RAM | Peak Stack | Heap |
|-------|------------|------------|------|
| 2.8 KB | 170–670 B | 250 B | Yes |

- **Static RAM:** 8 B per state machine (`SSF_SM_MAX`, the number of entries in the state machine enum), plus the pool bookkeeping. 64 ssfhttpc connections bring it to 670 B.
- **Heap:** `SSFSMInit(maxEvents, maxTimers)` builds the event and timer pools through [ssfmpool](../docs/_struct/ssfmpool.md#resources): (maxEvents + maxTimers) × 44 B + maxTimers × 52 B. The defaults (`SSF_SM_MAX_ACTIVE_EVENTS` 27, `SSF_SM_MAX_ACTIVE_TIMERS` 13) take 2.4 KB. An event whose data is larger than a pointer also holds a heap copy of it while queued. Typical: 0.7 to 2.5 KB.
- **Peak Stack:** add the deepest state handler, which `SSFSMTask()` calls.

<a id="api-summary"></a>

## [↑](#ssfsm--finite-state-machine-framework) API Summary

<a id="functions"></a>

### Functions

| Function | Description |
|----------|-------------|
| [`void SSFSMInit(maxEvents, maxTimers)`](#ssfsminit) | Initialize the framework |
| [`void SSFSMDeInit()`](#ssfsmdeinit) | De-initialize the framework |
| [`void SSFSMInitHandler(smid, initial)`](#ssfsminithandler) | Start a state machine |
| [`void SSFSMDeInitHandler(smid)`](#ssfsmdeinithandler) | Stop a state machine |
| [`bool SSFSMTask(nextTimeoutInOutOpt)`](#ssfsmtask) | Process queued events and expired timers |
| [`void SSFSMPutEventData(smid, eid, data, dataLen)`](#ssfsmputeventdata) | Post an event with data |
| [`void SSFSMPutEvent(smid, eid)`](#ssfsmputevent) | Post an event |
| [`void SSFSMTran(next)`](#ssfsmtran) | Change state |
| [`void SSFSMStartTimerData(eid, interval, data, dataLen)`](#ssfsmstarttimerddata) | Start a timer with data |
| [`void SSFSMStartTimer(eid, to)`](#ssfsmstarttimer) | Start a timer |
| [`void SSFSMStopTimer(eid)`](#ssfsmstoptimer) | Stop a timer |
| [`SSFSMId_t SSFSMGetActive()`](#ssfsmgetactive) | Id of the running machine |
| [`void SSF_SM_SUPER(super)`](#ssf-sm-super) | Name the parent state |
| [`void SSF_SM_EVENT_DATA_ALIGN(v)`](#ssf-sm-event-data-align) | Copy event data into a variable |

### Definitions

| Symbol | Kind | Description |
|--------|------|-------------|
| <a id="ssfsmid-t"></a>`SSFSMId_t` | Type (`int8_t`) | State machine id (`SSFSMList_t`) |
| <a id="ssfsmeventid-t"></a>`SSFSMEventId_t` | Type (`int16_t`) | Event id (`SSFSMEventList_t`) |
| <a id="ssfsmdata-t"></a>`SSFSMData_t` | Type (`uint8_t`) | Event data byte |
| <a id="ssfsmdatalen-t"></a>`SSFSMDataLen_t` | Type (`uint16_t`) | Event data length |
| <a id="ssfsmtimeout-t"></a>`SSFSMTimeout_t` | Type (`SSFPortTick_t`) | Interval in system ticks |
| <a id="ssfsmhandler-t"></a>`SSFSMHandler_t` | Function pointer | `void fn(SSFSMEventId_t eid, const SSFSMData_t *data, SSFSMDataLen_t dataLen, SSFVoidFn_t *superHandler)` |
| <a id="ssf-sm-max-timeout"></a>`SSF_SM_MAX_TIMEOUT` | Constant | Largest interval, `(SSFSMTimeout_t)(-1)`; a timer of it never fires in practice |

<a id="function-reference"></a>

## [↑](#ssfsm--finite-state-machine-framework) Function Reference

<a id="ssfsminit"></a>

### [↑](#functions) [`void SSFSMInit()`](#functions)

```c
void SSFSMInit(uint32_t maxEvents, uint32_t maxTimers);
```

Allocates the event and timer pools. Call once, before anything else. Each running timer has
its own event, so timers never use up the `maxEvents` slots.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `maxEvents` | in | `uint32_t` | Most queued events; normally `SSF_SM_MAX_ACTIVE_EVENTS` |
| `maxTimers` | in | `uint32_t` | Most running timers; normally `SSF_SM_MAX_ACTIVE_TIMERS` |

**Returns:** nothing.

**Example:**

<!-- doccheck: body -->
```c
SSFSMInit(SSF_SM_MAX_ACTIVE_EVENTS, SSF_SM_MAX_ACTIVE_TIMERS);
```

---

<a id="ssfsmdeinit"></a>

### [↑](#functions) [`void SSFSMDeInit()`](#functions)

```c
void SSFSMDeInit(void);
```

Frees the pools. Only `SSFSMInit()` is valid afterwards.

**Returns:** nothing.

**Example:**

<!-- doccheck: body -->
```c
SSFSMInit(SSF_SM_MAX_ACTIVE_EVENTS, SSF_SM_MAX_ACTIVE_TIMERS);
/* ... initialize handlers and run ... */
SSFSMDeInit();
```

---

<a id="ssfsminithandler"></a>

### [↑](#functions) [`void SSFSMInitHandler()`](#functions)

```c
void SSFSMInitHandler(SSFSMId_t smid, SSFSMHandler_t initial);
```

Starts machine `smid` in state `initial`, delivering `ENTRY` before returning (to the parent
first, if `initial` has one). Call outside handlers.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `smid` | in | `SSFSMId_t` | Machine id, not already started |
| `initial` | in | `SSFSMHandler_t` | Initial state. Non-`NULL`. |

**Returns:** nothing.

**Example:**

<!-- doccheck: skip uses application-supplied state machine and event IDs -->
```c
static void IdleHandler(SSFSMEventId_t eid, const SSFSMData_t *data,
                        SSFSMDataLen_t dataLen, SSFVoidFn_t *superHandler);

SSFSMInit(SSF_SM_MAX_ACTIVE_EVENTS, SSF_SM_MAX_ACTIVE_TIMERS);

SSFSMInitHandler(SSF_SM_STATUS_LED, IdleHandler);

while (true)
{
    SSFSMTask(NULL);
}
```

---

<a id="ssfsmdeinithandler"></a>

### [↑](#functions) [`void SSFSMDeInitHandler()`](#functions)

```c
void SSFSMDeInitHandler(SSFSMId_t smid);
```

Delivers `EXIT` to the current state (and its parent), stops their timers and discards the
events still queued for `smid`, including any posted by `EXIT`; `smid` can then be started again.
Call outside handlers. Other threads must stop posting to `smid` first: posting to a machine
that is not started traps.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `smid` | in | `SSFSMId_t` | Running machine id |

**Returns:** nothing.

**Example:**

<!-- doccheck: skip uses application-supplied state machine and event IDs -->
```c
static void IdleHandler(SSFSMEventId_t eid, const SSFSMData_t *data,
                        SSFSMDataLen_t dataLen, SSFVoidFn_t *superHandler);

SSFSMInitHandler(SSF_SM_STATUS_LED, IdleHandler);
/* ... */
SSFSMDeInitHandler(SSF_SM_STATUS_LED);
```

---

<a id="ssfsmtask"></a>

### [↑](#functions) [`bool SSFSMTask()`](#functions)

```c
bool SSFSMTask(SSFSMTimeout_t *nextTimeoutInOutOpt);
```

Delivers every queued event and expired timer, then returns. Call it repeatedly from the
framework's context.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `nextTimeoutInOutOpt` | in-out | `SSFSMTimeout_t *` | Optional (`NULL` in a superloop). Set to `SSF_SM_MAX_TIMEOUT`; lowered to the ticks until the next timer. |

**Returns:** `true` if timers are still running, else `false`.

**Example:**

<!-- doccheck: body -->
```c
/* Single-threaded superloop */
while (true)
{
    SSFSMTask(NULL);
}

/* Multi-threaded */
SSFSMTimeout_t to;
while (true)
{
    to = SSF_SM_MAX_TIMEOUT;
    SSFSMTask(&to);
    SSF_SM_THREAD_WAKE_WAIT(to);
}
```

---

<a id="ssfsmputeventdata"></a>

### [↑](#functions) [`void SSFSMPutEventData()`](#functions)

```c
void SSFSMPutEventData(SSFSMId_t smid, SSFSMEventId_t eid, const SSFSMData_t *data,
                       SSFSMDataLen_t dataLen);
```

Posts event `eid` to machine `smid`, copying `data`. See [Notes](#notes) for threading and
when the handler runs.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `smid` | in | `SSFSMId_t` | Running machine id |
| `eid` | in | `SSFSMEventId_t` | User event (not `ENTRY`, `EXIT` or `SUPER`) |
| `data` | in | `const SSFSMData_t *` | Data, or `NULL` |
| `dataLen` | in | `SSFSMDataLen_t` | Data length: `0` if `data` is `NULL`, else `> 0` |

**Returns:** nothing.

**Example:**

<!-- doccheck: skip uses application-supplied state machine and event IDs -->
```c
uint16_t rxLen = 42u;
SSFSMPutEventData(SSF_SM_STATUS_LED, SSF_SM_EVENT_RX_DATA,
                  (SSFSMData_t *)&rxLen, (SSFSMDataLen_t)sizeof(rxLen));
```

---

<a id="ssfsmputevent"></a>

### [↑](#functions) [`void SSFSMPutEvent()`](#functions)

```c
#define SSFSMPutEvent(smid, eid) SSFSMPutEventData(smid, eid, NULL, 0)
```

[`SSFSMPutEventData()`](#ssfsmputeventdata) without data.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `smid` | in | `SSFSMId_t` | Running machine id |
| `eid` | in | `SSFSMEventId_t` | User event |

**Returns:** nothing.

**Example:**

<!-- doccheck: skip uses application-supplied state machine and event IDs -->
```c
SSFSMPutEvent(SSF_SM_STATUS_LED, SSF_SM_EVENT_RX_DATA);
```

---

<a id="ssfsmtran"></a>

### [↑](#functions) [`void SSFSMTran()`](#functions)

```c
void SSFSMTran(SSFSMHandler_t next);
```

After the handler returns, delivers `EXIT` to the current state and stops its timers, does the
same for its parent if `next` has a different one, then delivers `ENTRY` to the new parent (if
any) and `next`. At most once per event; not in `ENTRY` or `EXIT`.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `next` | in | `SSFSMHandler_t` | New state; not the current one. Non-`NULL`. |

**Returns:** nothing.

**Example:**

<!-- doccheck: skip uses application-supplied state machine and event IDs -->
```c
static void BlinkHandler(SSFSMEventId_t eid, const SSFSMData_t *data,
                         SSFSMDataLen_t dataLen, SSFVoidFn_t *superHandler);

static void IdleHandler(SSFSMEventId_t eid, const SSFSMData_t *data,
                        SSFSMDataLen_t dataLen, SSFVoidFn_t *superHandler)
{
    switch (eid)
    {
    case SSF_SM_EVENT_ENTRY:
        break;
    case SSF_SM_EVENT_EXIT:
        break;
    case SSF_SM_EVENT_RX_DATA:
        SSFSMTran(BlinkHandler);
        break;
    default:
        break;
    }
}
```

---

<a id="ssfsmstarttimerddata"></a>

### [↑](#functions) [`void SSFSMStartTimerData()`](#functions)

```c
void SSFSMStartTimerData(SSFSMEventId_t eid, SSFSMTimeout_t interval,
                         const SSFSMData_t *data, SSFSMDataLen_t dataLen);
```

Starts a timer that posts `eid` to this machine after `interval` ticks, restarting this
handler's timer for `eid` if one is running.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `eid` | in | `SSFSMEventId_t` | User event |
| `interval` | in | `SSFSMTimeout_t` | Ticks; `0` fires at the next `SSFSMTask()` (a deferred self-post). Up to `SSF_SM_MAX_TIMEOUT`; the expiry stops at tick `SSF_SM_MAX_TIMEOUT - 1` |
| `data` | in | `const SSFSMData_t *` | Data, or `NULL` |
| `dataLen` | in | `SSFSMDataLen_t` | Data length: `0` if `data` is `NULL`, else `> 0` |

**Returns:** nothing.

**Example:**

<!-- doccheck: skip uses application-supplied state machine and event IDs -->
```c
static void BlinkHandler(SSFSMEventId_t eid, const SSFSMData_t *data,
                         SSFSMDataLen_t dataLen, SSFVoidFn_t *superHandler)
{
    switch (eid)
    {
    case SSF_SM_EVENT_ENTRY:
    {
        uint8_t count = 5u;
        SSFSMStartTimerData(SSF_SM_EVENT_BLINK_TIMER, SSF_TICKS_PER_SEC,
                            (SSFSMData_t *)&count, (SSFSMDataLen_t)sizeof(count));
        break;
    }
    default:
        break;
    }
}
```

---

<a id="ssfsmstarttimer"></a>

### [↑](#functions) [`void SSFSMStartTimer()`](#functions)

```c
#define SSFSMStartTimer(eid, to) SSFSMStartTimerData(eid, to, NULL, 0)
```

[`SSFSMStartTimerData()`](#ssfsmstarttimerddata) without data.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `eid` | in | `SSFSMEventId_t` | User event |
| `to` | in | `SSFSMTimeout_t` | Ticks; `0` fires at the next `SSFSMTask()` |

**Returns:** nothing.

**Example:**

<!-- doccheck: skip uses application-supplied state machine and event IDs -->
```c
static void IdleHandler(SSFSMEventId_t eid, const SSFSMData_t *data,
                        SSFSMDataLen_t dataLen, SSFVoidFn_t *superHandler);

static void BlinkHandler(SSFSMEventId_t eid, const SSFSMData_t *data,
                         SSFSMDataLen_t dataLen, SSFVoidFn_t *superHandler)
{
    switch (eid)
    {
    case SSF_SM_EVENT_ENTRY:
        SSFSMStartTimer(SSF_SM_EVENT_BLINK_TIMER, 0);
        SSFSMStartTimer(SSF_SM_EVENT_IDLE_TIMER,  SSF_TICKS_PER_SEC * 10u);
        break;
    case SSF_SM_EVENT_BLINK_TIMER:
        SSFSMStartTimer(SSF_SM_EVENT_BLINK_TIMER, SSF_TICKS_PER_SEC);
        break;
    case SSF_SM_EVENT_IDLE_TIMER:
        SSFSMTran(IdleHandler);
        break;
    default:
        break;
    }
}
```

---

<a id="ssfsmstoptimer"></a>

### [↑](#functions) [`void SSFSMStopTimer()`](#functions)

```c
void SSFSMStopTimer(SSFSMEventId_t eid);
```

Stops this handler's timer for `eid`, if running. Not needed before a transition: the exiting
state's timers stop on their own.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `eid` | in | `SSFSMEventId_t` | User event |

**Returns:** nothing.

**Example:**

<!-- doccheck: skip uses application-supplied state machine and event IDs -->
```c
static void BlinkHandler(SSFSMEventId_t eid, const SSFSMData_t *data,
                         SSFSMDataLen_t dataLen, SSFVoidFn_t *superHandler)
{
    switch (eid)
    {
    case SSF_SM_EVENT_RX_DATA:
        SSFSMStopTimer(SSF_SM_EVENT_IDLE_TIMER);   /* keep blinking */
        break;
    default:
        break;
    }
}
```

---

<a id="ssfsmgetactive"></a>

### [↑](#functions) [`SSFSMId_t SSFSMGetActive()`](#functions)

```c
SSFSMId_t SSFSMGetActive(void);
```

Lets machines that share handlers find their instance. Valid in a handler for any event,
however it was reached; asserts elsewhere.

**Returns:** the running machine's id.

**Example:**

<!-- doccheck: skip uses application-supplied state machine and event IDs -->
```c
/* app_ssf_opt.h: a block of consecutive ids, one per port */
#define APP_PORT_COUNT (3u)
#define SSF_SM_USER_MACHINES \
    SSF_SM_PORT,                                   /* Port 0 */ \
    SSF_SM_PORT_LAST = SSF_SM_PORT + APP_PORT_COUNT - 1,

/* The application: one handler set, three instances */
typedef struct { uint32_t rxCount; } AppPort_t;
static AppPort_t _ports[APP_PORT_COUNT];

static void PortIdleHandler(SSFSMEventId_t eid, const SSFSMData_t *data,
                            SSFSMDataLen_t dataLen, SSFVoidFn_t *superHandler)
{
    AppPort_t *port = &_ports[SSFSMGetActive() - SSF_SM_PORT];

    switch (eid)
    {
    case SSF_SM_EVENT_RX_DATA:
        port->rxCount++;
        break;
    default:
        break;
    }
}

void AppPortsInit(void)
{
    uint32_t i;

    for (i = 0; i < APP_PORT_COUNT; i++)
    {
        SSFSMInitHandler((SSFSMId_t)(SSF_SM_PORT + i), PortIdleHandler);
    }
}
```

---

<a id="ssf-sm-super"></a>

### [↑](#functions) [`void SSF_SM_SUPER()`](#functions)

```c
#define SSF_SM_SUPER(super) *superHandler = (SSFVoidFn_t)super;
```

Names the child's parent, which gets the events the child does not handle. Use only in a
child's `default` case.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `super` | in | `SSFSMHandler_t` | Parent state; has no parent itself |

**Returns:** nothing.

**Example:**

<!-- doccheck: skip uses application-supplied state machine and event IDs -->
```c
static void IdleHandler(SSFSMEventId_t eid, const SSFSMData_t *data,
                        SSFSMDataLen_t dataLen, SSFVoidFn_t *superHandler);

static void ChildHandler(SSFSMEventId_t eid, const SSFSMData_t *data,
                         SSFSMDataLen_t dataLen, SSFVoidFn_t *superHandler)
{
    switch (eid)
    {
    case SSF_SM_EVENT_ENTRY:
        break;
    case SSF_SM_EVENT_EXIT:
        break;
    case SSF_SM_EVENT_RX_DATA:
        break;
    default:
        SSF_SM_SUPER(ParentHandler);
        break;
    }
}

static void ParentHandler(SSFSMEventId_t eid, const SSFSMData_t *data,
                          SSFSMDataLen_t dataLen, SSFVoidFn_t *superHandler)
{
    switch (eid)
    {
    case SSF_SM_EVENT_ENTRY:
        break;
    case SSF_SM_EVENT_EXIT:
        break;
    case SSF_SM_EVENT_BLINK_TIMER:
        SSFSMTran(IdleHandler);
        break;
    default:
        /* no SSF_SM_SUPER() in a parent */
        break;
    }
}
```

---

<a id="ssf-sm-event-data-align"></a>

### [↑](#functions) [`void SSF_SM_EVENT_DATA_ALIGN()`](#functions)

```c
#define SSF_SM_EVENT_DATA_ALIGN(v) { \
    SSF_ASSERT((sizeof(v) >= dataLen) && (data != NULL)); \
    memcpy(&(v), data, dataLen); }
```

Copies the handler's `data` into `v`, avoiding unaligned access; asserts `data` is non-`NULL`
and fits.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `v` | out | any | Variable, `sizeof(v) >= dataLen` |

**Returns:** nothing.

**Example:**

<!-- doccheck: skip uses application-supplied state machine and event IDs -->
```c
static void BlinkHandler(SSFSMEventId_t eid, const SSFSMData_t *data,
                         SSFSMDataLen_t dataLen, SSFVoidFn_t *superHandler);

static void IdleHandler(SSFSMEventId_t eid, const SSFSMData_t *data,
                        SSFSMDataLen_t dataLen, SSFVoidFn_t *superHandler)
{
    switch (eid)
    {
    case SSF_SM_EVENT_RX_DATA:
    {
        uint16_t rxLen;
        SSF_SM_EVENT_DATA_ALIGN(rxLen);
        SSFSMTran(BlinkHandler);
        break;
    }
    default:
        break;
    }
}
```

<a id="detailed-example"></a>

## [↑](#ssfsm--finite-state-machine-framework) Detailed Example

A two-state LED blinker: RED blinks at 1 Hz, GREEN at 2 Hz. `GOOD` moves RED to GREEN, `BAD`
moves it back. It starts in RED.

### Configuration (application option file)

<!-- doccheck: body -->
```c
/* app_ssf_opt.h */
#define SSF_SM_USER_MACHINES \
    SSF_SM_LED,                  /* single LED blinker instance */
#define SSF_SM_USER_EVENTS \
    SSF_SM_EVENT_BLINK_TIMER,    /* half-period tick; drives LED toggle */ \
    SSF_SM_EVENT_GOOD,           /* external trigger: RED -> GREEN */ \
    SSF_SM_EVENT_BAD,            /* external trigger: GREEN -> RED */
```

### State Handlers

Both states can reuse `SSF_SM_EVENT_BLINK_TIMER`: the exiting state's timers stop after its
`EXIT`, before the next state's `ENTRY`.

<!-- doccheck: skip uses application-supplied HAL LED calls and event IDs -->
```c
/* ledblink.c */
#include "ssf.h"

/* Half-periods: 500 ms (1 Hz), 250 ms (2 Hz) */
#define RED_HALF_PERIOD_TICKS   (SSF_TICKS_PER_SEC / 2u)
#define GREEN_HALF_PERIOD_TICKS (SSF_TICKS_PER_SEC / 4u)

static void BlinkRedHandler(SSFSMEventId_t eid, const SSFSMData_t *data,
                            SSFSMDataLen_t dataLen, SSFVoidFn_t *superHandler);
static void BlinkGreenHandler(SSFSMEventId_t eid, const SSFSMData_t *data,
                              SSFSMDataLen_t dataLen, SSFVoidFn_t *superHandler);

/* ── RED state: blinks RED LED at 1 Hz ─────────────────────────────── */
static void BlinkRedHandler(SSFSMEventId_t eid, const SSFSMData_t *data,
                            SSFSMDataLen_t dataLen, SSFVoidFn_t *superHandler)
{
    switch (eid)
    {
    case SSF_SM_EVENT_ENTRY:
        HalRedLedOn();
        SSFSMStartTimer(SSF_SM_EVENT_BLINK_TIMER, RED_HALF_PERIOD_TICKS);
        break;
    case SSF_SM_EVENT_EXIT:
        HalRedLedOff();
        break;
    case SSF_SM_EVENT_BLINK_TIMER:
        HalRedLedToggle();
        SSFSMStartTimer(SSF_SM_EVENT_BLINK_TIMER, RED_HALF_PERIOD_TICKS);
        break;
    case SSF_SM_EVENT_GOOD:
        SSFSMTran(BlinkGreenHandler);
        break;
    default:
        break;
    }
}

/* ── GREEN state: blinks GREEN LED at 2 Hz ──────────────────────────── */
static void BlinkGreenHandler(SSFSMEventId_t eid, const SSFSMData_t *data,
                              SSFSMDataLen_t dataLen, SSFVoidFn_t *superHandler)
{
    switch (eid)
    {
    case SSF_SM_EVENT_ENTRY:
        HalGreenLedOn();
        SSFSMStartTimer(SSF_SM_EVENT_BLINK_TIMER, GREEN_HALF_PERIOD_TICKS);
        break;
    case SSF_SM_EVENT_EXIT:
        HalGreenLedOff();
        break;
    case SSF_SM_EVENT_BLINK_TIMER:
        HalGreenLedToggle();
        SSFSMStartTimer(SSF_SM_EVENT_BLINK_TIMER, GREEN_HALF_PERIOD_TICKS);
        break;
    case SSF_SM_EVENT_BAD:
        SSFSMTran(BlinkRedHandler);
        break;
    default:
        break;
    }
}
```

### Initialization and Run Loop

<!-- doccheck: skip uses application-supplied state machine and event IDs -->
```c
void LedBlinkInit(void)
{
    SSFSMInit(SSF_SM_MAX_ACTIVE_EVENTS, SSF_SM_MAX_ACTIVE_TIMERS);

    SSFSMInitHandler(SSF_SM_LED, BlinkRedHandler);   /* RED's ENTRY runs here */
}

/* Single-threaded superloop */
void LedBlinkRun(void)
{
    while (true)
    {
        SSFSMTask(NULL);
    }
}
```

### Triggering Transitions

Post the external events from anywhere in the application:

<!-- doccheck: skip uses application-supplied state machine and event IDs -->
```c
SSFSMPutEvent(SSF_SM_LED, SSF_SM_EVENT_GOOD);   /* RED -> GREEN */
SSFSMPutEvent(SSF_SM_LED, SSF_SM_EVENT_BAD);    /* GREEN -> RED */
```

With thread support the event is queued and handled by the next `SSFSMTask()`; without it,
see [Notes](#notes).

### Event Sequence Walkthrough

One RED → GREEN → RED cycle; steps 2–3 and 7–8 repeat until an external event arrives.

| Step | Event delivered | Handler | Action |
|------|----------------|---------|--------|
| 1 | `SSF_SM_EVENT_ENTRY` | `BlinkRedHandler` | RED LED on; 500 ms timer started |
| 2 | `SSF_SM_EVENT_BLINK_TIMER` | `BlinkRedHandler` | RED LED off; 500 ms timer restarted |
| 3 | `SSF_SM_EVENT_BLINK_TIMER` | `BlinkRedHandler` | RED LED on; 500 ms timer restarted |
| 4 | `SSF_SM_EVENT_GOOD` (external) | `BlinkRedHandler` | `SSFSMTran(BlinkGreenHandler)` called |
| 5 | `SSF_SM_EVENT_EXIT` | `BlinkRedHandler` | RED LED off; its timer stopped |
| 6 | `SSF_SM_EVENT_ENTRY` | `BlinkGreenHandler` | GREEN LED on; 250 ms timer started |
| 7 | `SSF_SM_EVENT_BLINK_TIMER` | `BlinkGreenHandler` | GREEN LED off; 250 ms timer restarted |
| 8 | `SSF_SM_EVENT_BLINK_TIMER` | `BlinkGreenHandler` | GREEN LED on; 250 ms timer restarted |
| 9 | `SSF_SM_EVENT_BAD` (external) | `BlinkGreenHandler` | `SSFSMTran(BlinkRedHandler)` called |
| 10 | `SSF_SM_EVENT_EXIT` | `BlinkGreenHandler` | GREEN LED off; its timer stopped |
| 11 | `SSF_SM_EVENT_ENTRY` | `BlinkRedHandler` | RED LED on; 500 ms timer started |
