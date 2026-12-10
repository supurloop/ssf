# ssftrace — High Performance Debug Trace

[SSF](../../README.md) | [Debug](../../_debug/README.md)

Debug trace ring buffer over [`ssfbfifo`](../_struct/ssfbfifo.md): when full, the oldest byte is
dropped for the newest. Writes are macros, to keep interrupts-off or mutex-held time short.

[Dependencies](#dependencies) | [Notes](#notes) | [Configuration](#configuration) | [Resources](#resources) | [API Summary](#api-summary) | [Function Reference](#function-reference)

<!-- doccheck: include ssftrace.h -->

<a id="dependencies"></a>

## [↑](#ssftrace--high-performance-debug-trace) Dependencies

- [`ssfport.h`](../../ssfport.h)
- [`ssfoptions.h`](../../ssfoptions.h)
- [`ssfbfifo`](../_struct/ssfbfifo.md)

<a id="notes"></a>

## [↑](#ssftrace--high-performance-debug-trace) Notes

- Writes never fail: a full trace drops its oldest byte.
- With [`SSF_CONFIG_ENABLE_THREAD_SUPPORT`](#opt-thread-support) `1`, every call and macro holds
  the trace mutex for one access.

<a id="configuration"></a>

## [↑](#ssftrace--high-performance-debug-trace) Configuration

The option is in [`ssfport.h`](../ssfport.md#configuration); FIFO sizing follows the
[`ssfbfifo` options](../_struct/ssfbfifo.md#configuration).

| Option | Default | Description |
|--------|---------|-------------|
| <a id="opt-thread-support"></a>`SSF_CONFIG_ENABLE_THREAD_SUPPORT` | `1` | `1` guards each access with a mutex; `0` for single-threaded bare metal |

<a id="resources"></a>

## [↑](#ssftrace--high-performance-debug-trace) Resources

Cortex-M4, arm-none-eabi-gcc `-Os`; how the ranges are measured: [README](../../README.md#interfaces).

| Flash | Static RAM | Peak Stack | Heap |
|-------|------------|------------|------|
| 150 B | — | 24 B | — |

- No levers. Each trace buffer belongs to the caller.

<a id="api-summary"></a>

## [↑](#ssftrace--high-performance-debug-trace) API Summary

<a id="functions"></a>

### Functions

| Function / Macro | Description |
|-----------------|-------------|
| [`void SSFTraceInit(trace, traceSize, buffer, bufferSize)`](#ssftraceinit) | Initialize a trace |
| [`void SSFTraceDeInit(trace)`](#ssftracedeinit) | De-initialize a trace |
| [`bool SSFTraceGetByte(trace, dataOut)`](#ssftracegetbyte) | Read the oldest byte |
| [`SSF_TRACE_PUT_BYTE(trace, u8)`](#ssf-trace-put-byte) | Macro: write one byte |
| [`SSF_TRACE_PUT_BYTES(trace, u8Ptr, len)`](#ssf-trace-put-bytes) | Macro: write several bytes |

### Definitions

| Symbol | Kind | Description |
|--------|------|-------------|
| <a id="type-ssftrace-t"></a>`SSFTrace_t` | Struct | Trace instance: an [`SSFBFifo_t`](../_struct/ssfbfifo.md) and, with thread support, a mutex; opaque |

<a id="function-reference"></a>

## [↑](#ssftrace--high-performance-debug-trace) Function Reference

<a id="ssftraceinit"></a>

### [↑](#functions) [`void SSFTraceInit()`](#functions)

```c
void SSFTraceInit(SSFTrace_t *trace,
                  uint32_t traceSize,
                  uint8_t *buffer,
                  uint32_t bufferSize);
```

Initializes a trace over a caller buffer and, with thread support, creates its mutex.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `trace` | out | [`SSFTrace_t *`](#type-ssftrace-t) | Trace, not already initialized. Non-`NULL`. |
| `traceSize` | in | `uint32_t` | Capacity in bytes. A valid [`ssfbfifo`](../_struct/ssfbfifo.md#configuration) size. |
| `buffer` | in | `uint8_t *` | Backing buffer. Non-`NULL`. |
| `bufferSize` | in | `uint32_t` | Size of `buffer`. `> traceSize`; only `traceSize + 1` bytes are used. |

**Returns:** nothing.

**Example:**

<!-- doccheck: body -->
```c
SSFTrace_t trace;
uint8_t traceBuf[SSF_BFIFO_255 + 1ul];

SSFTraceInit(&trace, SSF_BFIFO_255, traceBuf, sizeof(traceBuf));   /* 255-byte trace */
```

---

<a id="ssftracedeinit"></a>

### [↑](#functions) [`void SSFTraceDeInit()`](#functions)

```c
void SSFTraceDeInit(SSFTrace_t *trace);
```

De-initializes a trace, destroys its mutex and zeroes the struct.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `trace` | in-out | [`SSFTrace_t *`](#type-ssftrace-t) | Initialized trace. Non-`NULL`. |

**Returns:** nothing.

<a id="ex-deinit"></a>

**Example:**

<!-- doccheck: body -->
```c
SSFTrace_t trace;
uint8_t traceBuf[SSF_BFIFO_255 + 1ul];

SSFTraceInit(&trace, SSF_BFIFO_255, traceBuf, sizeof(traceBuf));
SSFTraceDeInit(&trace);
```

---

<a id="ssf-trace-put-byte"></a>

### [↑](#functions) [`SSF_TRACE_PUT_BYTE()`](#functions)

<!-- doccheck: skip the macro from ssftrace.h, shown for reference -->
```c
#define SSF_TRACE_PUT_BYTE(trace, u8)
```

Writes one byte, dropping the oldest byte first if the trace is full.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `trace` | in-out | [`SSFTrace_t *`](#type-ssftrace-t) | Initialized trace. Non-`NULL`. |
| `u8` | in | `uint8_t` | Byte to write |

**Returns:** nothing.

**Example:**

<!-- doccheck: body -->
```c
SSFTrace_t trace;
uint8_t traceBuf[SSF_BFIFO_255 + 1ul];

SSFTraceInit(&trace, SSF_BFIFO_255, traceBuf, sizeof(traceBuf));
SSF_TRACE_PUT_BYTE(&trace, 0xA5u);
SSF_TRACE_PUT_BYTE(&trace, 0x01u);
```

---

<a id="ssftracegetbyte"></a>

### [↑](#functions) [`bool SSFTraceGetByte()`](#functions)

```c
bool SSFTraceGetByte(SSFTrace_t *trace,
                     uint8_t *dataOut);
```

Reads and removes the oldest byte.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `trace` | in-out | [`SSFTrace_t *`](#type-ssftrace-t) | Initialized trace. Non-`NULL`. |
| `dataOut` | out | `uint8_t *` | Byte read; unchanged if the trace is empty. Non-`NULL`. |

**Returns:** `true` if a byte was read; `false` if the trace was empty.

**Example:**

<!-- doccheck: body -->
```c
SSFTrace_t trace;
uint8_t traceBuf[SSF_BFIFO_255 + 1ul];
uint8_t b;

SSFTraceInit(&trace, SSF_BFIFO_255, traceBuf, sizeof(traceBuf));
SSF_TRACE_PUT_BYTE(&trace, 0xA5u);

if (SSFTraceGetByte(&trace, &b))
{
    /* b == 0xA5 */
}

if (SSFTraceGetByte(&trace, &b) == false)
{
    /* trace was empty; b is unchanged */
}
```

---

<a id="ssf-trace-put-bytes"></a>

### [↑](#functions) [`SSF_TRACE_PUT_BYTES()`](#functions)

<!-- doccheck: skip the macro from ssftrace.h, shown for reference -->
```c
#define SSF_TRACE_PUT_BYTES(trace, u8Ptr, len)
```

Writes `len` bytes with [`SSF_TRACE_PUT_BYTE()`](#ssf-trace-put-byte). **`u8Ptr` and `len` must
be variables; the macro modifies them.**

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `trace` | in-out | [`SSFTrace_t *`](#type-ssftrace-t) | Initialized trace. Non-`NULL`. |
| `u8Ptr` | in-out | `uint8_t *` | Source bytes; advanced past them |
| `len` | in-out | `uint32_t` | Byte count; `0` after the call |

**Returns:** nothing.

**Example:**

<!-- doccheck: body -->
```c
SSFTrace_t trace;
uint8_t traceBuf[SSF_BFIFO_255 + 1ul];
uint8_t *p;
uint32_t n;
const uint8_t msg[] = {0x01u, 0x02u, 0x03u};

SSFTraceInit(&trace, SSF_BFIFO_255, traceBuf, sizeof(traceBuf));

p = (uint8_t *)msg;
n = sizeof(msg);
SSF_TRACE_PUT_BYTES(&trace, p, n);   /* p and n are modified */
```
