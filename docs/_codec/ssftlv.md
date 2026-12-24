# ssftlv — TLV Encoder/Decoder

[SSF](../../README.md) | [Codecs](../../_codec/README.md)

Tag-Length-Value encoder and decoder for compact binary serialization.

[Dependencies](#dependencies) | [Notes](#notes) | [Configuration](#configuration) | [Resources](#resources) | [API Summary](#api-summary) | [Function Reference](#function-reference)

<!-- doccheck: include ssftlv.h -->

<a id="dependencies"></a>

## [↑](#ssftlv--tlv-encoderdecoder) Dependencies

- [`ssfport.h`](../../ssfport.h)

<a id="notes"></a>

## [↑](#ssftlv--tlv-encoderdecoder) Notes

- **Context lifecycle:** zero it before the first `Init` (`SSFTLV_t tlv = {0};`). `Init` on a
  live context traps; call `DeInit` before re-initializing (to switch from encode to decode,
  save `tlv.bufLen` first).
- One context type for both roles: `bufLen == 0` to encode; `bufLen` = bytes received to decode.
  After encoding, `tlv.bufLen` is the length to transmit.
- A tag may appear more than once; `instance` (0-based) selects among duplicates.
- Wire format, fixed mode: 1-byte TAG, 1-byte LEN, LEN value bytes; no padding.
- Wire format, variable mode: TAG and LEN are each 1-4 bytes, big-endian, minimal; the top
  2 bits of the first byte hold the byte count minus 1, so values are below 2^30. When TAG and
  LEN are both below 64 the field matches fixed mode. The encoder always writes the shortest form;
  the decoder also accepts longer ones.

<a id="configuration"></a>

## [↑](#ssftlv--tlv-encoderdecoder) Configuration

Options are in [`ssftlv_opt.h`](../../_opt/ssftlv_opt.h).

| Option | Default | Description |
|--------|---------|-------------|
| <a id="opt-fixed-mode"></a>`SSF_TLV_ENABLE_FIXED_MODE` | `0` | `1`: 1-byte TAG and LEN (tags and lengths 0..255), smaller code (420 B vs 900 B). `0`: 1-4 byte fields (tags and lengths below 2^30). |

<a id="resources"></a>

## [↑](#ssftlv--tlv-encoderdecoder) Resources

Cortex-M4, arm-none-eabi-gcc `-Os`; how the ranges are measured: [README](../../README.md#interfaces).

| Flash | Static RAM | Peak Stack | Heap |
|-------|------------|------------|------|
| 420–900 B | — | 32–40 B | — |

<a id="api-summary"></a>

## [↑](#ssftlv--tlv-encoderdecoder) API Summary

<a id="functions"></a>

### Functions

| Function / Macro | Description |
|-----------------|-------------|
| [`void SSFTLVInit(tlv, buf, bufSize, bufLen)`](#ssftlvinit) | Start encoding or decoding |
| [`void SSFTLVDeInit(tlv)`](#ssftlvdeinit) | Release a context |
| [`bool SSFTLVPut(tlv, tag, val, valLen)`](#ssftlvput) | Append a tag/value |
| [`bool SSFTLVRead(tlv, tag, instance, valOutOpt, valSize, valPtrOutOpt, valLenOut)`](#ssftlvread) | Find a tag; copy or point to its value |
| [`bool SSFTLVGet(tlv, tag, instance, val, valSize, valLen)`](#ssftlvget) | Macro: find a tag, copy its value |
| [`bool SSFTLVFind(tlv, tag, instance, valPtr, valLen)`](#ssftlvfind) | Macro: find a tag, point to its value |

### Definitions

| Symbol | Kind | Description |
|--------|------|-------------|
| <a id="type-ssftlvvar-t"></a>`SSFTLVVar_t` | Typedef | Tag and length type: `uint8_t` in [fixed mode](#opt-fixed-mode), else `uint32_t` |
| <a id="type-ssftlv-t"></a>`SSFTLV_t` | Struct | Context; read only `bufLen` (encoded length) |

<a id="function-reference"></a>

## [↑](#ssftlv--tlv-encoderdecoder) Function Reference

<a id="ssftlvinit"></a>

### [↑](#ssftlv--tlv-encoderdecoder) [`void SSFTLVInit()`](#functions)

```c
void SSFTLVInit(SSFTLV_t *tlv, uint8_t *buf, uint32_t bufSize, uint32_t bufLen);
```

Starts a context over `buf`, to encode (`bufLen == 0`) or decode (`bufLen` = bytes received).

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `tlv` | out | [`SSFTLV_t *`](#type-ssftlv-t) | Zeroed or de-initialized context. Non-`NULL`. |
| `buf` | in | `uint8_t *` | TLV buffer. Non-`NULL`. |
| `bufSize` | in | `uint32_t` | Size of `buf` |
| `bufLen` | in | `uint32_t` | Valid bytes in `buf`; `0` to encode. `<= bufSize`. |

**Returns:** nothing.

<!-- doccheck: body -->
```c
#define TAG_ID   1u
#define TAG_NAME 2u

SSFTLV_t tlv = {0};
uint8_t buf[64];

SSFTLVInit(&tlv, buf, sizeof(buf), 0);            /* encode */
SSFTLVDeInit(&tlv);

uint32_t rxLen = 7u;                              /* bytes received into buf */
SSFTLVInit(&tlv, buf, sizeof(buf), rxLen);        /* decode */
```

---

<a id="ssftlvdeinit"></a>

### [↑](#ssftlv--tlv-encoderdecoder) [`void SSFTLVDeInit()`](#functions)

```c
void SSFTLVDeInit(SSFTLV_t *tlv);
```

Zeroes the context so it can be initialized again.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `tlv` | in-out | [`SSFTLV_t *`](#type-ssftlv-t) | Initialized context. Non-`NULL`. |

**Returns:** nothing.

---

<a id="ssftlvput"></a>

### [↑](#ssftlv--tlv-encoderdecoder) [`bool SSFTLVPut()`](#functions)

```c
bool SSFTLVPut(SSFTLV_t *tlv, SSFTLVVar_t tag, const uint8_t *val, SSFTLVVar_t valLen);
```

Appends one tag/value pair and updates `tlv.bufLen`.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `tlv` | in-out | [`SSFTLV_t *`](#type-ssftlv-t) | Initialized context. Non-`NULL`. |
| `tag` | in | [`SSFTLVVar_t`](#type-ssftlvvar-t) | Tag; below 2^30 (variable mode) |
| `val` | in | `const uint8_t *` | Value. May be `NULL` if `valLen` is `0`. |
| `valLen` | in | [`SSFTLVVar_t`](#type-ssftlvvar-t) | Value length; below 2^30 (variable mode) |

**Returns:** `true` on success; `false` if the buffer is full.

<!-- doccheck: body -->
```c
#define TAG_ID   1u
#define TAG_NAME 2u

SSFTLV_t tlv = {0};
uint8_t buf[64];
uint8_t id = 42u;

SSFTLVInit(&tlv, buf, sizeof(buf), 0);

if (SSFTLVPut(&tlv, TAG_ID,   &id,              1) &&
    SSFTLVPut(&tlv, TAG_NAME, (uint8_t *)"Alice", 5))
{
    /* tlv.bufLen bytes of buf are ready to transmit */
}
```

---

<a id="ssftlvread"></a>

### [↑](#ssftlv--tlv-encoderdecoder) [`bool SSFTLVRead()`](#functions)

```c
bool SSFTLVRead(const SSFTLV_t *tlv, SSFTLVVar_t tag, uint16_t instance, uint8_t *valOutOpt,
                uint32_t valSize, uint8_t **valPtrOutOpt, SSFTLVVar_t *valLenOut);
```

Finds the `instance`-th occurrence of `tag` and either copies its value to `valOutOpt` or points
`*valPtrOutOpt` at it in the buffer; pass exactly one.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `tlv` | in | [`const SSFTLV_t *`](#type-ssftlv-t) | Initialized context. Non-`NULL`. |
| `tag` | in | [`SSFTLVVar_t`](#type-ssftlvvar-t) | Tag to find |
| `instance` | in | `uint16_t` | 0-based occurrence |
| `valOutOpt` | out | `uint8_t *` | Copy of the value, or `NULL` to use `valPtrOutOpt` |
| `valSize` | in | `uint32_t` | Size of `valOutOpt`; `0` if `valOutOpt` is `NULL` |
| `valPtrOutOpt` | out | `uint8_t **` | Pointer to the value in the buffer (read-only use), or `NULL` to use `valOutOpt` |
| `valLenOut` | out | [`SSFTLVVar_t *`](#type-ssftlvvar-t) | Value length. Non-`NULL`. |

**Returns:** `true` if found and output; `false` if not found or `valSize` is too small.

<!-- doccheck: body -->
```c
#define TAG_ID   1u
#define TAG_NAME 2u

SSFTLV_t tlv = {0};
uint8_t buf[64];
uint8_t id = 42u;
uint8_t val[32];
SSFTLVVar_t valLen;
uint8_t *valPtr;

uint32_t len;

SSFTLVInit(&tlv, buf, sizeof(buf), 0);
SSFTLVPut(&tlv, TAG_ID,   &id,               1);
SSFTLVPut(&tlv, TAG_NAME, (uint8_t *)"Alice", 5);
len = tlv.bufLen;
SSFTLVDeInit(&tlv);
SSFTLVInit(&tlv, buf, sizeof(buf), len);          /* decode */

if (SSFTLVRead(&tlv, TAG_NAME, 0, val, sizeof(val), NULL, &valLen))
{
    /* val[0..4] == "Alice", valLen == 5 */
}

if (SSFTLVRead(&tlv, TAG_NAME, 0, NULL, 0, &valPtr, &valLen))
{
    /* valPtr points into buf at "Alice", valLen == 5 */
}
```

---

<a id="convenience-macros"></a>

### [↑](#ssftlv--tlv-encoderdecoder) [Convenience Macros](#functions)

Wrappers over [`SSFTLVRead()`](#ssftlvread): `Get` copies, `Find` points.

---

<a id="ssftlvget"></a>

#### [↑](#ssftlv--tlv-encoderdecoder) [`bool SSFTLVGet()`](#functions)

```c
#define SSFTLVGet(tlv, tag, instance, val, valSize, valLen) \
    SSFTLVRead(tlv, tag, instance, val, valSize, NULL, valLen)
```

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `tlv` | in | [`const SSFTLV_t *`](#type-ssftlv-t) | Initialized context. Non-`NULL`. |
| `tag` | in | [`SSFTLVVar_t`](#type-ssftlvvar-t) | Tag to find |
| `instance` | in | `uint16_t` | 0-based occurrence |
| `val` | out | `uint8_t *` | Copy of the value. Non-`NULL`. |
| `valSize` | in | `uint32_t` | Size of `val` |
| `valLen` | out | [`SSFTLVVar_t *`](#type-ssftlvvar-t) | Value length. Non-`NULL`. |

**Returns:** `true` if found and copied; `false` if not found or `val` is too small.

<!-- doccheck: body -->
```c
#define TAG_ID   1u
#define TAG_NAME 2u

SSFTLV_t tlv = {0};
uint8_t buf[64];
uint8_t id = 42u;
uint8_t val[32];
SSFTLVVar_t valLen;
uint32_t len;

SSFTLVInit(&tlv, buf, sizeof(buf), 0);
SSFTLVPut(&tlv, TAG_ID,   &id,               1);
SSFTLVPut(&tlv, TAG_NAME, (uint8_t *)"Alice", 5);
len = tlv.bufLen;
SSFTLVDeInit(&tlv);
SSFTLVInit(&tlv, buf, sizeof(buf), len);

if (SSFTLVGet(&tlv, TAG_NAME, 0, val, sizeof(val), &valLen))
{
    /* val[0..4] == "Alice", valLen == 5 */
}
```

---

<a id="ssftlvfind"></a>

#### [↑](#ssftlv--tlv-encoderdecoder) [`bool SSFTLVFind()`](#functions)

```c
#define SSFTLVFind(tlv, tag, instance, valPtr, valLen) \
    SSFTLVRead(tlv, tag, instance, NULL, 0, valPtr, valLen)
```

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `tlv` | in | [`const SSFTLV_t *`](#type-ssftlv-t) | Initialized context. Non-`NULL`. |
| `tag` | in | [`SSFTLVVar_t`](#type-ssftlvvar-t) | Tag to find |
| `instance` | in | `uint16_t` | 0-based occurrence |
| `valPtr` | out | `uint8_t **` | Pointer to the value in the buffer; do not write through it. Non-`NULL`. |
| `valLen` | out | [`SSFTLVVar_t *`](#type-ssftlvvar-t) | Value length. Non-`NULL`. |

**Returns:** `true` if found; `false` otherwise.

<!-- doccheck: body -->
```c
#define TAG_ID   1u
#define TAG_NAME 2u

SSFTLV_t tlv = {0};
uint8_t buf[64];
uint8_t id = 42u;
uint8_t *valPtr;
SSFTLVVar_t valLen;
uint32_t len;

SSFTLVInit(&tlv, buf, sizeof(buf), 0);
SSFTLVPut(&tlv, TAG_ID,   &id,               1);
SSFTLVPut(&tlv, TAG_NAME, (uint8_t *)"Alice", 5);
len = tlv.bufLen;
SSFTLVDeInit(&tlv);
SSFTLVInit(&tlv, buf, sizeof(buf), len);

if (SSFTLVFind(&tlv, TAG_NAME, 0, &valPtr, &valLen))
{
    /* valPtr points into buf at "Alice", valLen == 5 */
}
```

