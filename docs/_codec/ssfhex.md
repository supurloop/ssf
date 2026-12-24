# ssfhex — Binary-to-Hex ASCII Encoder/Decoder

[SSF](../../README.md) | [Codecs](../../_codec/README.md)

Binary to hex ASCII and back, with optional byte-order reversal for little-endian values.

[Dependencies](#dependencies) | [Notes](#notes) | [Configuration](#configuration) | [Resources](#resources) | [API Summary](#api-summary) | [Function Reference](#function-reference)

<!-- doccheck: include ssfhex.h -->

<a id="dependencies"></a>

## [↑](#ssfhex--binary-to-hex-ascii-encoderdecoder) Dependencies

- [`ssfport.h`](../../ssfport.h)

<a id="notes"></a>

## [↑](#ssfhex--binary-to-hex-ascii-encoderdecoder) Notes

- Decoding is case-insensitive; encoding case is set by [`SSFHexCase_t`](#type-ssfhexcase-t).
- On a `false` return the output buffer may hold partial results.
- **Not constant time:** encode and decode branch on each nibble and character, so their timing
  shows the data. For secrets (keys, MACs) use [`ssfbase64`](ssfbase64.md), which is
  branch-free, or a constant-time hex routine of your own.

<a id="configuration"></a>

## [↑](#ssfhex--binary-to-hex-ascii-encoderdecoder) Configuration

None.

<a id="resources"></a>

## [↑](#ssfhex--binary-to-hex-ascii-encoderdecoder) Resources

Cortex-M4, arm-none-eabi-gcc `-Os`; how the ranges are measured: [README](../../README.md#interfaces).

| Flash | Static RAM | Peak Stack | Heap |
|-------|------------|------------|------|
| 480 B | — | 48 B | — |

- No levers.

<a id="api-summary"></a>

## [↑](#ssfhex--binary-to-hex-ascii-encoderdecoder) API Summary

<a id="functions"></a>

### Functions

| Function / Macro | Description |
|-----------------|-------------|
| [`bool SSFHexBinToByte(bin, hexOut, hexSize, hcase)`](#ssfhexbintobyte) | Encode one byte to a 2-character hex string |
| [`bool SSFHexByteToBin(hex, binOut)`](#ssfhexbytetobin) | Decode 2 hex characters to one byte |
| [`bool SSFHexBytesToBin(hexStr, hexStrLenLim, binOut, binSize, binLenOut, rev)`](#ssfhexbytestobin) | Decode hex ASCII string to binary |
| [`bool SSFHexBinToBytes(bin, binLen, hexStrOut, hexStrSize, hexStrLenOutOpt, rev, hcase)`](#ssfhexbintobytes) | Encode binary to hex ASCII string |
| [`bool SSFIsHex(h)`](#ssf-is-hex) | Macro: true if `h` is a valid hex digit |

### Definitions

| Symbol | Kind | Description |
|--------|------|-------------|
| <a id="type-ssfhexcase-t"></a>`SSFHexCase_t` | Enum | Output digit case: `SSF_HEX_CASE_LOWER` emits `a–f`; `SSF_HEX_CASE_UPPER` emits `A–F` |

<a id="function-reference"></a>

## [↑](#ssfhex--binary-to-hex-ascii-encoderdecoder) Function Reference

<a id="ssfhexbintobyte"></a>

### [↑](#ssfhex--binary-to-hex-ascii-encoderdecoder) [`bool SSFHexBinToByte()`](#functions)

```c
bool SSFHexBinToByte(uint8_t bin, char *hexOut, size_t hexSize, SSFHexCase_t hcase);
```

Encodes one byte as 2 hex characters, plus a terminator only if `hexSize >= 3`.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `bin` | in | `uint8_t` | Byte to encode |
| `hexOut` | out | `char *` | Hex characters. Non-`NULL`. |
| `hexSize` | in | `size_t` | Size of `hexOut`. `2`: no terminator; `>= 3`: terminated. |
| `hcase` | in | [`SSFHexCase_t`](#type-ssfhexcase-t) | Digit case |

**Returns:** `false` if `hexSize < 2`, else `true`.

<!-- doccheck: body -->
```c
char out[3];

if (SSFHexBinToByte(0xA5u, out, sizeof(out), SSF_HEX_CASE_UPPER))
{
    /* out == "A5" */
}
```

---

<a id="ssfhexbytetobin"></a>

### [↑](#ssfhex--binary-to-hex-ascii-encoderdecoder) [`bool SSFHexByteToBin()`](#functions)

```c
bool SSFHexByteToBin(const char *hex, uint8_t *binOut);
```

Decodes 2 hex characters to one byte.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `hex` | in | `const char *` | 2 hex characters. Non-`NULL`. |
| `binOut` | out | `uint8_t *` | Decoded byte. Non-`NULL`. |

**Returns:** `true` if both characters are hex digits.

<!-- doccheck: body -->
```c
uint8_t out;

if (SSFHexByteToBin("A5", &out))
{
    /* out == 0xA5 */
}
```

---

<a id="ssfhexbytestobin"></a>

### [↑](#ssfhex--binary-to-hex-ascii-encoderdecoder) [`bool SSFHexBytesToBin()`](#functions)

```c
bool SSFHexBytesToBin(SSFCStrIn_t hexStr, size_t hexStrLenLim,
                      uint8_t *binOut, size_t binSize, size_t *binLenOut, bool rev);
```

Decodes a hex string to bytes, optionally in reverse byte order.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `hexStr` | in | `SSFCStrIn_t` | Hex string. Non-`NULL`. |
| `hexStrLenLim` | in | `size_t` | Characters to decode. Even; `<= strlen(hexStr)`. |
| `binOut` | out | `uint8_t *` | Decoded bytes. Non-`NULL`. |
| `binSize` | in | `size_t` | Size of `binOut`. `>= hexStrLenLim / 2`. |
| `binLenOut` | out | `size_t *` | Bytes written. Non-`NULL`. |
| `rev` | in | `bool` | `true` reverses the byte order |

**Returns:** `false` if `hexStrLenLim` is odd, a character is not hex, or `binOut` is too small.
`*binLenOut` is then `0`, and `binOut` may hold the bytes decoded so far.

<!-- doccheck: body -->
```c
uint8_t out[2];
size_t outLen;

if (SSFHexBytesToBin("A5F0", 4u, out, sizeof(out), &outLen, false))
{
    /* outLen == 2, out[0] == 0xA5, out[1] == 0xF0 */
}
```

---

<a id="ssfhexbintobytes"></a>

### [↑](#ssfhex--binary-to-hex-ascii-encoderdecoder) [`bool SSFHexBinToBytes()`](#functions)

```c
bool SSFHexBinToBytes(const uint8_t *bin, size_t binLen,
                      SSFCStrOut_t hexStrOut, size_t hexStrSize, size_t *hexStrLenOutOpt,
                      bool rev, SSFHexCase_t hcase);
```

Encodes bytes as a terminated hex string, optionally in reverse byte order.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `bin` | in | `const uint8_t *` | Bytes. Non-`NULL`. |
| `binLen` | in | `size_t` | Byte count |
| `hexStrOut` | out | `SSFCStrOut_t` | Hex string. Non-`NULL`. |
| `hexStrSize` | in | `size_t` | Size of `hexStrOut`. `>= 1`; needs `binLen * 2 + 1` to succeed. |
| `hexStrLenOutOpt` | out | `size_t *` | Characters written, excluding the terminator. May be `NULL`. |
| `rev` | in | `bool` | `true` reverses the byte order |
| `hcase` | in | [`SSFHexCase_t`](#type-ssfhexcase-t) | Digit case |

**Returns:** `false` if `hexStrOut` is too small.

<!-- doccheck: body -->
```c
uint8_t bin[] = {0xA5u, 0xF0u};
char out[5];
size_t outLen;

if (SSFHexBinToBytes(bin, sizeof(bin), out, sizeof(out), &outLen, false, SSF_HEX_CASE_LOWER))
{
    /* outLen == 4, out == "a5f0" */
}
```

---

<a id="convenience-macros"></a>

### [↑](#ssfhex--binary-to-hex-ascii-encoderdecoder) [Convenience Macros](#ex-macro-ishex)

---

<a id="ssf-is-hex"></a>

#### [↑](#ssfhex--binary-to-hex-ascii-encoderdecoder) [`bool SSFIsHex()`](#functions)

<!-- doccheck: skip the macro from ssfhex.h, shown for reference -->
```c
#define SSFIsHex(h)
```

True if `h` is `0–9`, `a–f` or `A–F`. `h` is evaluated up to six times; no side effects
(`SSFIsHex(*p++)`).

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `h` | in | `char` | Character |

**Returns:** non-zero if `h` is a hex digit.

<a id="ex-macro-ishex"></a>

<!-- doccheck: body -->
```c
SSFIsHex('A');    /* returns true  */
SSFIsHex('f');    /* returns true  */
SSFIsHex('3');    /* returns true  */
SSFIsHex('g');    /* returns false */
SSFIsHex(' ');    /* returns false */
```

