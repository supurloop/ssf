# ssfbfifo — Byte FIFO Interface

[SSF](../../README.md) | [Data Structures](../../_struct/README.md)

Byte FIFO over a caller buffer, typically between an interrupt handler and the main loop. Macros
give a fast path for keeping interrupts disabled briefly.

[Dependencies](#dependencies) | [Notes](#notes) | [Configuration](#configuration) | [Resources](#resources) | [API Summary](#api-summary) | [Function Reference](#function-reference)

<!-- doccheck: include ssfbfifo.h -->

<a id="dependencies"></a>

## [↑](#ssfbfifo--byte-fifo-interface) Dependencies

- [`ssfport.h`](../../ssfport.h)
- [`_opt/ssfbfifo_opt.h`](../../_opt/ssfbfifo_opt.h) (aggregated through `ssfoptions.h`)

<a id="notes"></a>

## [↑](#ssfbfifo--byte-fifo-interface) Notes

- **Check [`SSF_BFIFO_IS_FULL()`](#ssf-bfifo-is-full) before a put and
  [`SSF_BFIFO_IS_EMPTY()`](#ssf-bfifo-is-empty) before a get**: a put to a full FIFO, or a macro
  get from an empty one, traps.
- Neither the functions nor the macros lock; guard access shared with an interrupt.
- The buffer needs one byte more than the capacity.

<a id="configuration"></a>

## [↑](#ssfbfifo--byte-fifo-interface) Configuration

Options are in [`ssfbfifo_opt.h`](../../_opt/ssfbfifo_opt.h).

| Option | Default | Description |
|--------|---------|-------------|
| <a id="opt-max-bfifo-size"></a>`SSF_BFIFO_CONFIG_MAX_BFIFO_SIZE` | `255` | Largest capacity; above `255`, indexes are `uint32_t` |
| <a id="opt-runtime-bfifo-size"></a>`SSF_BFIFO_CONFIG_RUNTIME_BFIFO_SIZE` | `SSF_BFIFO_CONFIG_RUNTIME_BFIFO_SIZE_255` | Capacities `SSFBFifoInit()` accepts: `..._255` only `255`; `..._POW2_MINUS1` `2ⁿ − 1`; `..._ANY` any up to the maximum |
| <a id="opt-multi-byte-enable"></a>`SSF_BFIFO_MULTI_BYTE_ENABLE` | `1` | `1` adds the multi-byte put, peek and get (about 280 B) |

<a id="resources"></a>

## [↑](#ssfbfifo--byte-fifo-interface) Resources

Cortex-M4, arm-none-eabi-gcc `-Os`; how the ranges are measured: [README](../../README.md#interfaces).

| Flash | Static RAM | Peak Stack | Heap |
|-------|------------|------------|------|
| 510–780 B | — | 16 B | — |

- **Flash:** [`SSF_BFIFO_MULTI_BYTE_ENABLE`](#opt-multi-byte-enable) `1` adds the multi-byte put, peek and get (about 280 B).
- **Static RAM:** none; each FIFO and its buffer belong to the caller.

<a id="api-summary"></a>

## [↑](#ssfbfifo--byte-fifo-interface) API Summary

<a id="functions"></a>

### Functions

| Function / Macro | Description |
|------------------|-------------|
| [`void SSFBFifoInit(fifo, fifoSize, buffer, bufferSize)`](#ssfbfifoinit) | Initialize |
| [`void SSFBFifoDeInit(fifo)`](#ssfbfifodeinit) | De-initialize |
| [`void SSFBFifoPutByte(fifo, inByte)`](#ssfbfifoputbyte) | Put one byte |
| [`bool SSFBFifoPeekByte(fifo, outByte)`](#ssfbfifopeekbyte) | Peek at the next byte |
| [`bool SSFBFifoGetByte(fifo, outByte)`](#ssfbfifogetbyte) | Get one byte |
| [`bool SSFBFifoIsEmpty(fifo)`](#ssfbfifoisempty) | Is it empty? |
| [`bool SSFBFifoIsFull(fifo)`](#ssfbfifoisfull) | Is it full? |
| [`ssfbf_uint_t SSFBFifoSize(fifo)`](#ssfbfifosize) | Capacity |
| [`ssfbf_uint_t SSFBFifoLen(fifo)`](#ssfbfifolen) | Bytes stored |
| [`ssfbf_uint_t SSFBFifoUnused(fifo)`](#ssfbfifounused) | Bytes free |
| [`void SSFBFifoPutBytes(fifo, inBytes, inBytesLen)`](#ssfbfifoputbytes) | Put several bytes¹ |
| [`bool SSFBFifoPeekBytes(fifo, outBytes, outBytesSize, outBytesLen)`](#ssfbfifopeekbytes) | Peek at several bytes¹ |
| [`bool SSFBFifoGetBytes(fifo, outBytes, outBytesSize, outBytesLen)`](#ssfbfifogetbytes) | Get several bytes¹ |
| [`SSF_BFIFO_IS_EMPTY(fifo)`](#ssf-bfifo-is-empty) | Macro: is it empty? |
| [`SSF_BFIFO_IS_FULL(fifo)`](#ssf-bfifo-is-full) | Macro: is it full? |
| [`SSF_BFIFO_PUT_BYTE(fifo, b)`](#ssf-bfifo-put-byte) | Macro: put one byte |
| [`SSF_BFIFO_GET_BYTE(fifo, b)`](#ssf-bfifo-get-byte) | Macro: get one byte |

¹ Only when [`SSF_BFIFO_MULTI_BYTE_ENABLE`](#opt-multi-byte-enable) is `1`.

### Definitions

| Symbol | Kind | Description |
|--------|------|-------------|
| `ssfbf_uint_t` | Typedef | Index and length type: `uint8_t` if [`SSF_BFIFO_CONFIG_MAX_BFIFO_SIZE`](#opt-max-bfifo-size) `≤ 255` or the runtime size is `255`, else `uint32_t` |
| <a id="type-ssfbfifo-t"></a>`SSFBFifo_t` | Struct | FIFO; opaque |
| `SSF_BFIFO_255` | Constant | `255` — a `fifoSize` |
| `SSF_BFIFO_65535` | Constant | `65535` — a `fifoSize`; needs [`SSF_BFIFO_CONFIG_MAX_BFIFO_SIZE`](#opt-max-bfifo-size) `≥ 65535` |

<a id="function-reference"></a>

## [↑](#ssfbfifo--byte-fifo-interface) Function Reference

<a id="ssfbfifoinit"></a>

### [↑](#functions) [`void SSFBFifoInit()`](#functions)

```c
void SSFBFifoInit(SSFBFifo_t *fifo,
                  uint32_t fifoSize,
                  uint8_t *buffer,
                  uint32_t bufferSize);
```

Initializes `fifo` over `buffer` with capacity `fifoSize`.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `fifo` | out | [`SSFBFifo_t *`](#type-ssfbfifo-t) | FIFO, not initialized. Non-`NULL`. |
| `fifoSize` | in | `uint32_t` | Capacity, `> 0`, `≤` [`SSF_BFIFO_CONFIG_MAX_BFIFO_SIZE`](#opt-max-bfifo-size), and of the [runtime size](#opt-runtime-bfifo-size) form |
| `buffer` | in | `uint8_t *` | Storage. Non-`NULL`. |
| `bufferSize` | in | `uint32_t` | Size of `buffer`, `≥ fifoSize + 1` |

**Returns:** nothing; invalid arguments trap via `SSF_REQUIRE`.

**Example:**

<!-- doccheck: body -->
```c
SSFBFifo_t bf;
uint8_t bfBuffer[SSF_BFIFO_255 + 1ul];

SSFBFifoInit(&bf, SSF_BFIFO_255, bfBuffer, sizeof(bfBuffer));
/* 255 bytes of capacity */
```

---

<a id="ssfbfifodeinit"></a>

### [↑](#functions) [`void SSFBFifoDeInit()`](#functions)

```c
void SSFBFifoDeInit(SSFBFifo_t *fifo);
```

De-initializes `fifo`.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `fifo` | in-out | [`SSFBFifo_t *`](#type-ssfbfifo-t) | Initialized FIFO. Non-`NULL`. |

**Returns:** nothing.

**Example:**

<!-- doccheck: body -->
```c
SSFBFifo_t bf;
uint8_t bfBuffer[SSF_BFIFO_255 + 1ul];

SSFBFifoInit(&bf, SSF_BFIFO_255, bfBuffer, sizeof(bfBuffer));
SSFBFifoDeInit(&bf);
```

---

<a id="ssfbfifoputbyte"></a>

### [↑](#functions) [`void SSFBFifoPutByte()`](#functions)

```c
void SSFBFifoPutByte(SSFBFifo_t *fifo,
                     uint8_t inByte);
```

Appends `inByte`. Traps if the FIFO is full.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `fifo` | in-out | [`SSFBFifo_t *`](#type-ssfbfifo-t) | Initialized FIFO. Not full. Non-`NULL`. |
| `inByte` | in | `uint8_t` | Byte |

**Returns:** nothing.

**Example:**

<!-- doccheck: body -->
```c
SSFBFifo_t bf;
uint8_t bfBuffer[SSF_BFIFO_255 + 1ul];

SSFBFifoInit(&bf, SSF_BFIFO_255, bfBuffer, sizeof(bfBuffer));

if (SSFBFifoIsFull(&bf) == false)
{
    SSFBFifoPutByte(&bf, 0xA5u);
}
```

---

<a id="ssfbfifopeekbyte"></a>

### [↑](#functions) [`bool SSFBFifoPeekByte()`](#functions)

```c
bool SSFBFifoPeekByte(const SSFBFifo_t *fifo,
                      uint8_t *outByte);
```

Reads the next byte without removing it.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `fifo` | in | [`const SSFBFifo_t *`](#type-ssfbfifo-t) | Initialized FIFO. Non-`NULL`. |
| `outByte` | out | `uint8_t *` | Next byte. Non-`NULL`. |

**Returns:** `true` if a byte was read; `false` if empty.

**Example:**

<!-- doccheck: body -->
```c
SSFBFifo_t bf;
uint8_t bfBuffer[SSF_BFIFO_255 + 1ul];
uint8_t b;

SSFBFifoInit(&bf, SSF_BFIFO_255, bfBuffer, sizeof(bfBuffer));
SSFBFifoPutByte(&bf, 0xA5u);

if (SSFBFifoPeekByte(&bf, &b))
{
    /* b == 0xA5, still in the FIFO */
}
```

---

<a id="ssfbfifogetbyte"></a>

### [↑](#functions) [`bool SSFBFifoGetByte()`](#functions)

```c
bool SSFBFifoGetByte(SSFBFifo_t *fifo,
                     uint8_t *outByte);
```

Removes and returns the next byte.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `fifo` | in-out | [`SSFBFifo_t *`](#type-ssfbfifo-t) | Initialized FIFO. Non-`NULL`. |
| `outByte` | out | `uint8_t *` | Next byte. Non-`NULL`. |

**Returns:** `true` if a byte was read; `false` if empty.

**Example:**

<!-- doccheck: body -->
```c
SSFBFifo_t bf;
uint8_t bfBuffer[SSF_BFIFO_255 + 1ul];
uint8_t b;

SSFBFifoInit(&bf, SSF_BFIFO_255, bfBuffer, sizeof(bfBuffer));
SSFBFifoPutByte(&bf, 0xA5u);

if (SSFBFifoGetByte(&bf, &b))
{
    /* b == 0xA5 */
}
/* SSFBFifoIsEmpty(&bf) == true */
```

---

<a id="ssfbfifoisempty"></a>

### [↑](#functions) [`bool SSFBFifoIsEmpty()`](#functions)

```c
bool SSFBFifoIsEmpty(const SSFBFifo_t *fifo);
```

Checked form of [`SSF_BFIFO_IS_EMPTY()`](#ssf-bfifo-is-empty).

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `fifo` | in | [`const SSFBFifo_t *`](#type-ssfbfifo-t) | Initialized FIFO. Non-`NULL`. |

**Returns:** `true` if empty.

**Example:**

<!-- doccheck: body -->
```c
SSFBFifo_t bf;
uint8_t bfBuffer[SSF_BFIFO_255 + 1ul];

SSFBFifoInit(&bf, SSF_BFIFO_255, bfBuffer, sizeof(bfBuffer));
SSFBFifoIsEmpty(&bf);   /* returns true */

SSFBFifoPutByte(&bf, 0x01u);
SSFBFifoIsEmpty(&bf);   /* returns false */
```

---

<a id="ssfbfifoisfull"></a>

### [↑](#functions) [`bool SSFBFifoIsFull()`](#functions)

```c
bool SSFBFifoIsFull(const SSFBFifo_t *fifo);
```

Checked form of [`SSF_BFIFO_IS_FULL()`](#ssf-bfifo-is-full).

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `fifo` | in | [`const SSFBFifo_t *`](#type-ssfbfifo-t) | Initialized FIFO. Non-`NULL`. |

**Returns:** `true` if full.

**Example:**

<!-- doccheck: body -->
```c
SSFBFifo_t bf;
uint8_t bfBuffer[4 + 1ul];
uint8_t i;

SSFBFifoInit(&bf, 4, bfBuffer, sizeof(bfBuffer));
SSFBFifoIsFull(&bf);   /* returns false */

for (i = 0; i < 4; i++) { SSFBFifoPutByte(&bf, i); }
SSFBFifoIsFull(&bf);   /* returns true */
```

---

<a id="ssfbfifosize"></a>

### [↑](#functions) [`ssfbf_uint_t SSFBFifoSize()`](#functions)

```c
ssfbf_uint_t SSFBFifoSize(const SSFBFifo_t *fifo);
```

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `fifo` | in | [`const SSFBFifo_t *`](#type-ssfbfifo-t) | Initialized FIFO. Non-`NULL`. |

**Returns:** the capacity (`fifoSize` from Init).

**Example:**

<!-- doccheck: body -->
```c
SSFBFifo_t bf;
uint8_t bfBuffer[SSF_BFIFO_255 + 1ul];

SSFBFifoInit(&bf, SSF_BFIFO_255, bfBuffer, sizeof(bfBuffer));
SSFBFifoSize(&bf);   /* returns 255 */
```

---

<a id="ssfbfifolen"></a>

### [↑](#functions) [`ssfbf_uint_t SSFBFifoLen()`](#functions)

```c
ssfbf_uint_t SSFBFifoLen(const SSFBFifo_t *fifo);
```

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `fifo` | in | [`const SSFBFifo_t *`](#type-ssfbfifo-t) | Initialized FIFO. Non-`NULL`. |

**Returns:** bytes stored.

**Example:**

<!-- doccheck: body -->
```c
SSFBFifo_t bf;
uint8_t bfBuffer[SSF_BFIFO_255 + 1ul];

SSFBFifoInit(&bf, SSF_BFIFO_255, bfBuffer, sizeof(bfBuffer));
SSFBFifoPutByte(&bf, 0x01u);
SSFBFifoPutByte(&bf, 0x02u);
SSFBFifoLen(&bf);   /* returns 2 */
```

---

<a id="ssfbfifounused"></a>

### [↑](#functions) [`ssfbf_uint_t SSFBFifoUnused()`](#functions)

```c
ssfbf_uint_t SSFBFifoUnused(const SSFBFifo_t *fifo);
```

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `fifo` | in | [`const SSFBFifo_t *`](#type-ssfbfifo-t) | Initialized FIFO. Non-`NULL`. |

**Returns:** bytes free (`Size − Len`).

**Example:**

<!-- doccheck: body -->
```c
SSFBFifo_t bf;
uint8_t bfBuffer[SSF_BFIFO_255 + 1ul];

SSFBFifoInit(&bf, SSF_BFIFO_255, bfBuffer, sizeof(bfBuffer));
SSFBFifoPutByte(&bf, 0x01u);
SSFBFifoPutByte(&bf, 0x02u);
SSFBFifoUnused(&bf);   /* returns 253 */
```

---

<a id="ssfbfifoputbytes"></a>

### [↑](#functions) [`void SSFBFifoPutBytes()`](#functions)

```c
/* Requires SSF_BFIFO_MULTI_BYTE_ENABLE == 1 */
void SSFBFifoPutBytes(SSFBFifo_t *fifo,
                      const uint8_t *inBytes,
                      uint32_t inBytesLen);
```

Appends `inBytesLen` bytes. Traps if they do not fit.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `fifo` | in-out | [`SSFBFifo_t *`](#type-ssfbfifo-t) | Initialized FIFO. Non-`NULL`. |
| `inBytes` | in | `const uint8_t *` | Bytes. Non-`NULL`. |
| `inBytesLen` | in | `uint32_t` | Count, `≤` [`SSFBFifoUnused()`](#ssfbfifounused) |

**Returns:** nothing.

**Example:**

<!-- doccheck: body -->
```c
SSFBFifo_t bf;
uint8_t bfBuffer[SSF_BFIFO_255 + 1ul];
const uint8_t data[] = {0x01u, 0x02u, 0x03u};

SSFBFifoInit(&bf, SSF_BFIFO_255, bfBuffer, sizeof(bfBuffer));

if (SSFBFifoUnused(&bf) >= sizeof(data))
{
    SSFBFifoPutBytes(&bf, data, sizeof(data));
}
```

---

<a id="ssfbfifopeekbytes"></a>

### [↑](#functions) [`bool SSFBFifoPeekBytes()`](#functions)

```c
/* Requires SSF_BFIFO_MULTI_BYTE_ENABLE == 1 */
bool SSFBFifoPeekBytes(const SSFBFifo_t *fifo,
                       uint8_t *outBytes,
                       uint32_t outBytesSize,
                       uint32_t *outBytesLen);
```

Copies up to `outBytesSize` bytes without removing them.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `fifo` | in | [`const SSFBFifo_t *`](#type-ssfbfifo-t) | Initialized FIFO. Non-`NULL`. |
| `outBytes` | out | `uint8_t *` | Bytes. Non-`NULL`. |
| `outBytesSize` | in | `uint32_t` | Size of `outBytes` |
| `outBytesLen` | out | `uint32_t *` | Bytes copied. Non-`NULL`. |

**Returns:** `true` if any byte was copied; `false` if empty.

**Example:**

<!-- doccheck: body -->
```c
SSFBFifo_t bf;
uint8_t bfBuffer[SSF_BFIFO_255 + 1ul];
uint8_t out[8];
uint32_t outLen;
const uint8_t data[] = {0x01u, 0x02u, 0x03u};

SSFBFifoInit(&bf, SSF_BFIFO_255, bfBuffer, sizeof(bfBuffer));
SSFBFifoPutBytes(&bf, data, sizeof(data));

if (SSFBFifoPeekBytes(&bf, out, sizeof(out), &outLen))
{
    /* outLen == 3, out[0..2] == {0x01, 0x02, 0x03}, still in the FIFO */
}
```

---

<a id="ssfbfifogetbytes"></a>

### [↑](#functions) [`bool SSFBFifoGetBytes()`](#functions)

```c
/* Requires SSF_BFIFO_MULTI_BYTE_ENABLE == 1 */
bool SSFBFifoGetBytes(SSFBFifo_t *fifo,
                      uint8_t *outBytes,
                      uint32_t outBytesSize,
                      uint32_t *outBytesLen);
```

Removes up to `outBytesSize` bytes.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `fifo` | in-out | [`SSFBFifo_t *`](#type-ssfbfifo-t) | Initialized FIFO. Non-`NULL`. |
| `outBytes` | out | `uint8_t *` | Bytes. Non-`NULL`. |
| `outBytesSize` | in | `uint32_t` | Size of `outBytes` |
| `outBytesLen` | out | `uint32_t *` | Bytes removed. Non-`NULL`. |

**Returns:** `true` if any byte was removed; `false` if empty.

**Example:**

<!-- doccheck: body -->
```c
SSFBFifo_t bf;
uint8_t bfBuffer[SSF_BFIFO_255 + 1ul];
uint8_t out[8];
uint32_t outLen;
const uint8_t data[] = {0x01u, 0x02u, 0x03u};

SSFBFifoInit(&bf, SSF_BFIFO_255, bfBuffer, sizeof(bfBuffer));
SSFBFifoPutBytes(&bf, data, sizeof(data));

if (SSFBFifoGetBytes(&bf, out, sizeof(out), &outLen))
{
    /* outLen == 3, out[0..2] == {0x01, 0x02, 0x03} */
}
/* SSFBFifoIsEmpty(&bf) == true */
```

---

<a id="high-performance-macros"></a>

### [↑](#functions) [High-Performance Macros](#functions)

Unchecked macros for interrupt handlers: they read the fields directly and skip the argument
checks.

---

<a id="ssf-bfifo-is-empty"></a>

#### [↑](#functions) [`SSF_BFIFO_IS_EMPTY()`](#functions)

<!-- doccheck: skip the macro from ssfbfifo.h, shown for reference -->
```c
#define SSF_BFIFO_IS_EMPTY(fifo)
```

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `fifo` | in | [`SSFBFifo_t *`](#type-ssfbfifo-t) | Initialized FIFO |

**Returns:** non-zero if empty.

**Example:**

<!-- doccheck: body -->
```c
SSFBFifo_t bf;
uint8_t bfBuffer[SSF_BFIFO_255 + 1ul];

SSFBFifoInit(&bf, SSF_BFIFO_255, bfBuffer, sizeof(bfBuffer));

if (SSF_BFIFO_IS_EMPTY(&bf) == false)
{
    /* has data */
}
```

---

<a id="ssf-bfifo-is-full"></a>

#### [↑](#functions) [`SSF_BFIFO_IS_FULL()`](#functions)

<!-- doccheck: skip the macro from ssfbfifo.h, shown for reference -->
```c
#define SSF_BFIFO_IS_FULL(fifo)
```

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `fifo` | in | [`SSFBFifo_t *`](#type-ssfbfifo-t) | Initialized FIFO |

**Returns:** non-zero if full.

**Example:**

<!-- doccheck: body -->
```c
SSFBFifo_t bf;
uint8_t bfBuffer[SSF_BFIFO_255 + 1ul];

SSFBFifoInit(&bf, SSF_BFIFO_255, bfBuffer, sizeof(bfBuffer));

if (SSF_BFIFO_IS_FULL(&bf) == false)
{
    /* has room */
}
```

---

<a id="ssf-bfifo-put-byte"></a>

#### [↑](#functions) [`SSF_BFIFO_PUT_BYTE()`](#functions)

<!-- doccheck: skip the macro from ssfbfifo.h, shown for reference -->
```c
#define SSF_BFIFO_PUT_BYTE(fifo,
                           inByte)
```

Appends `inByte`; traps (`SSF_ENSURE`) if the FIFO was full.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `fifo` | in-out | [`SSFBFifo_t *`](#type-ssfbfifo-t) | Initialized FIFO. Not full. |
| `inByte` | in | `uint8_t` | Byte |

**Returns:** nothing.

**Example:**

<!-- doccheck: body -->
```c
SSFBFifo_t bf;
uint8_t bfBuffer[SSF_BFIFO_255 + 1ul];
uint8_t rxByte = 0x42u;

SSFBFifoInit(&bf, SSF_BFIFO_255, bfBuffer, sizeof(bfBuffer));

if (SSF_BFIFO_IS_FULL(&bf) == false)
{
    SSF_BFIFO_PUT_BYTE(&bf, rxByte);
}
```

---

<a id="ssf-bfifo-get-byte"></a>

#### [↑](#functions) [`SSF_BFIFO_GET_BYTE()`](#functions)

<!-- doccheck: skip the macro from ssfbfifo.h, shown for reference -->
```c
#define SSF_BFIFO_GET_BYTE(fifo,
                           outByte)
```

Removes the next byte into the variable `outByte`; traps (`SSF_REQUIRE`) if empty.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `fifo` | in-out | [`SSFBFifo_t *`](#type-ssfbfifo-t) | Initialized FIFO. Not empty. |
| `outByte` | out | `uint8_t` | Variable (an lvalue, not a pointer) |

**Returns:** nothing.

**Example:**

<!-- doccheck: body -->
```c
SSFBFifo_t bf;
uint8_t bfBuffer[SSF_BFIFO_255 + 1ul];
uint8_t rxByte = 0x42u;
uint8_t b;

SSFBFifoInit(&bf, SSF_BFIFO_255, bfBuffer, sizeof(bfBuffer));
SSF_BFIFO_PUT_BYTE(&bf, rxByte);

if (SSF_BFIFO_IS_EMPTY(&bf) == false)
{
    SSF_BFIFO_GET_BYTE(&bf, b);
    /* b == 0x42 */
}
```
