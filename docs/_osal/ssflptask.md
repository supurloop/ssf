# ssflptask — Low-Priority Task Queue

[SSF](../../README.md) | [OS Abstraction](../../_osal/README.md)

A single process-wide FIFO queue that runs blocking or slow work on one background worker
thread, then calls an optional completion callback on that thread.

[Dependencies](#dependencies) | [Notes](#notes) | [Configuration](#configuration) | [Resources](#resources) | [API Summary](#api-summary) | [Function Reference](#function-reference)

<!-- doccheck: include ssflptask.h -->

<a id="dependencies"></a>

## [↑](#ssflptask--low-priority-task-queue) Dependencies

- [`ssfport.h`](../../ssfport.h) — `SSF_CONFIG_ENABLE_THREAD_SUPPORT` and the mutex macros
- [`ssfll`](../_struct/ssfll.md) — the queue and its free pool
- POSIX `pthread` or Win32 threads and events, wired up in
  [`_opt/ssflptask_opt.h`](../../_opt/ssflptask_opt.h)

<a id="notes"></a>

## [↑](#ssflptask--low-priority-task-queue) Notes

- **Threading is required** (`SSF_CONFIG_ENABLE_THREAD_SUPPORT` `1`). Without it, `Init`,
  `DeInit` and `Queue` trap via `SSF_ERROR()` and the others return `false`; leave
  `ssflptask.c` out of single-threaded builds.
- **Singleton:** `Init` traps if already initialized, `DeInit` if not.
- **Do not touch `*ctxOpt` after `Queue` until its completion callback runs** (or `Cancel` returns
  `true`); the worker reads and writes it. Without a callback you have no signal that the work
  is done.
- **Callbacks run on the worker thread**, not the main loop. The worker posts
  `SSF_MAIN_THREAD_WAKE_*` (a self-pipe on POSIX, an event on Windows) after each item; a
  `select()` main loop can wait on `SSF_MAIN_THREAD_WAKE_FD()` and clear it with
  `SSF_MAIN_THREAD_WAKE_DRAIN()`.
- Items run one at a time in FIFO order; there are no priorities.
- **A full queue is not an error:** `Queue` returns
  [`SSF_LPTASK_HANDLE_INVALID`](#ssf-lptask-handle-invalid); retry later.
- **`Cancel` only removes items that have not started**; a running item cannot be stopped.
- Handles start at `1` and wrap past `0xFFFFFFFE` back to `1`, so a very long-lived queue can
  reuse one.
- **`DeInit` stops the worker after the running item.** Items still queued may run or may be
  dropped without their callbacks; to run every item, wait for each completion first.

<a id="configuration"></a>

## [↑](#ssflptask--low-priority-task-queue) Configuration

Options live in [`_opt/ssflptask_opt.h`](../../_opt/ssflptask_opt.h). The thread macros there
(`SSF_LPTASK_THREAD_*`, `SSF_MAIN_THREAD_WAKE_*`) are documented inline.

| Macro | Default | Description |
|-------|---------|-------------|
| <a id="cfg-max-queue"></a>`SSF_LPTASK_CONFIG_MAX_QUEUE_DEPTH` | `8` | Most items waiting at once. The running item does not count: its slot is freed when the worker takes it. |
| <a id="cfg-enable-trace"></a>`SSF_LPTASK_CONFIG_ENABLE_TRACE` | `1` | `1` prints `[LPTask] QUEUED` / `START` / `DONE` lines to `stdout` for items with a `descriptionStrOpt`; `0` removes the trace code. |

The unit-test entry point is gated by `SSF_CONFIG_LPTASK_UNIT_TEST` in `ssfport.h`.

<a id="resources"></a>

## [↑](#ssflptask--low-priority-task-queue) Resources

Cortex-M4, arm-none-eabi-gcc `-Os`; how the ranges are measured: [README](../../README.md#interfaces).

| Flash | Static RAM | Peak Stack | Heap |
|-------|------------|------------|------|
| n/a | n/a | n/a | — |

- Not measured: the module needs an operating system (pthreads or Win32) and does not build for a bare-metal Cortex-M4.
- **Static RAM** grows with `SSF_LPTASK_CONFIG_MAX_QUEUE_DEPTH` (one queue entry each) plus the OS mutex and wake primitive. The work and completion functions add their own stack in the worker thread.

<a id="api-summary"></a>

## [↑](#ssflptask--low-priority-task-queue) API Summary

<a id="functions"></a>

### Functions

| Function | Description |
|----------|-------------|
| [`void SSFLPTaskInit(void)`](#ssflptaskinit) | Start the worker |
| [`void SSFLPTaskDeInit(void)`](#ssflptaskdeinit) | Stop the worker |
| [`bool SSFLPTaskIsInited(void)`](#ssflptaskisinited) | Initialized and running? |
| [`SSFLPTaskHandle_t SSFLPTaskQueue(workFn, completeFnOpt, ctxOpt, descriptionStrOpt)`](#ssflptaskqueue) | Queue a work item |
| [`bool SSFLPTaskCancel(handle)`](#ssflptaskcancel) | Remove a queued item |
| [`bool SSFLPTaskGetStatus(statusOut)`](#ssflptaskgetstatus) | Queue depth and counters |

### Definitions

| Symbol | Kind | Description |
|--------|------|-------------|
| <a id="type-workfn"></a>`SSFLPTaskWorkFn_t` | Typedef | `void (*)(void *ctx)` — work function |
| <a id="type-completefn"></a>`SSFLPTaskCompleteFn_t` | Typedef | `void (*)(void *ctx)` — completion callback, run after the work function |
| <a id="type-handle"></a>`SSFLPTaskHandle_t` | Typedef | `uint32_t` work-item handle, for [`SSFLPTaskCancel()`](#ssflptaskcancel) |
| <a id="ssf-lptask-handle-invalid"></a>`SSF_LPTASK_HANDLE_INVALID` | Constant | `0xFFFFFFFF` — returned by [`SSFLPTaskQueue()`](#ssflptaskqueue) when the queue is full |
| <a id="type-status"></a>`SSFLPTaskStatus_t` | Struct | From [`SSFLPTaskGetStatus()`](#ssflptaskgetstatus): `queueDepth`, `maxQueueDepth`, `totalQueued`, `totalCompleted`, `threadRunning` |

<a id="function-reference"></a>

## [↑](#ssflptask--low-priority-task-queue) Function Reference

<a id="ssflptaskinit"></a>

### [↑](#functions) [`void SSFLPTaskInit()`](#functions)

```c
void SSFLPTaskInit(void);
```

Initializes the queue and starts the worker thread. Traps if already initialized.

**Returns:** nothing.

**Example:**

<!-- doccheck: body -->
```c
SSFLPTaskInit();
/* SSFLPTaskQueue() may now be called */
```

---

<a id="ssflptaskdeinit"></a>

### [↑](#functions) [`void SSFLPTaskDeInit()`](#functions)

```c
void SSFLPTaskDeInit(void);
```

Lets the running item finish, stops and joins the worker, and clears the module so `Init` may be
called again. Queued items may be dropped ([Notes](#notes)). Traps if not initialized.

**Returns:** nothing.

**Example:**

<!-- doccheck: body -->
```c
SSFLPTaskInit();
/* ... queue and run work ... */
SSFLPTaskDeInit();
/* may Init again */
```

---

<a id="ssflptaskisinited"></a>

### [↑](#functions) [`bool SSFLPTaskIsInited()`](#functions)

```c
bool SSFLPTaskIsInited(void);
```

Reports whether the module is initialized and the worker is running. Safe before `Init`.

**Returns:** `true` if initialized and running; else `false`.

**Example:**

<!-- doccheck: body -->
```c
SSFLPTaskIsInited();   /* false */
SSFLPTaskInit();
SSFLPTaskIsInited();   /* true */
SSFLPTaskDeInit();
SSFLPTaskIsInited();   /* false */
```

---

<a id="ssflptaskqueue"></a>

### [↑](#functions) [`SSFLPTaskHandle_t SSFLPTaskQueue()`](#functions)

```c
SSFLPTaskHandle_t SSFLPTaskQueue(SSFLPTaskWorkFn_t workFn, SSFLPTaskCompleteFn_t completeFnOpt,
                                 void *ctxOpt, const char *descriptionStrOpt);
```

Queues `workFn(ctxOpt)`, then `completeFnOpt(ctxOpt)` if non-`NULL`, to run on the worker thread.
Do not touch `*ctxOpt` until the completion callback runs ([Notes](#notes)).

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `workFn` | in | [`SSFLPTaskWorkFn_t`](#type-workfn) | Work function. Non-`NULL`. |
| `completeFnOpt` | in | [`SSFLPTaskCompleteFn_t`](#type-completefn) | Completion callback. May be `NULL`. |
| `ctxOpt` | in-out | `void *` | Passed to both functions; must stay valid until the item is done. May be `NULL`. |
| `descriptionStrOpt` | in | `const char *` | [Trace](#cfg-enable-trace) label, stored by pointer; must stay valid until the item is done. `NULL` for no trace. |

**Returns:** the item's [handle](#type-handle); [`SSF_LPTASK_HANDLE_INVALID`](#ssf-lptask-handle-invalid) if the queue is full.

**Example:**

```c
typedef struct
{
    int input;
    int output;
} MyJob_t;

int expensive_computation(int input);
void post_to_main_loop(MyJob_t *job);

static void doMyWork(void *ctx)
{
    MyJob_t *job = (MyJob_t *)ctx;

    /* worker thread */
    job->output = expensive_computation(job->input);
}

static void doMyComplete(void *ctx)
{
    MyJob_t *job = (MyJob_t *)ctx;

    /* still the worker thread: hand off to the main loop */
    post_to_main_loop(job);
}
```

<!-- doccheck: body -->
```c
typedef struct { int input; int output; } MyJob_t;
void doMyWork(void *ctx);
void doMyComplete(void *ctx);

MyJob_t job = { .input = 42 };
SSFLPTaskHandle_t h = SSFLPTaskQueue(doMyWork, doMyComplete, &job, "compute-42");

if (h == SSF_LPTASK_HANDLE_INVALID)
{
    /* queue full: retry later */
}
```

---

<a id="ssflptaskcancel"></a>

### [↑](#functions) [`bool SSFLPTaskCancel()`](#functions)

```c
bool SSFLPTaskCancel(SSFLPTaskHandle_t handle);
```

Removes a queued item that has not started; its functions will not run. Traps if not
initialized.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `handle` | in | [`SSFLPTaskHandle_t`](#type-handle) | From `SSFLPTaskQueue()`. Not `SSF_LPTASK_HANDLE_INVALID`. |

**Returns:** `true` if removed; `false` if it already started, finished or never existed.

**Example:**

<!-- doccheck: skip continues the example above -->
```c
SSFLPTaskHandle_t h = SSFLPTaskQueue(doMyWork, doMyComplete, &job, "compute-42");

if (SSFLPTaskCancel(h))
{
    /* removed before it ran: caller owns job again */
}
else
{
    /* running or done: wait for the completion callback */
}
```

---

<a id="ssflptaskgetstatus"></a>

### [↑](#functions) [`bool SSFLPTaskGetStatus()`](#functions)

```c
bool SSFLPTaskGetStatus(SSFLPTaskStatus_t *statusOut);
```

Copies the queue depth, capacity, totals and worker state. Traps if not initialized.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `statusOut` | out | [`SSFLPTaskStatus_t *`](#type-status) | Snapshot. Non-`NULL`. |

**Returns:** always `true`.

**Example:**

<!-- doccheck: body -->
```c
SSFLPTaskStatus_t s;

if (SSFLPTaskGetStatus(&s))
{
    /* backpressure: hold off while s.queueDepth is near s.maxQueueDepth */
}
```
