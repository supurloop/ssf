# ssfbase64 — Base64 Encoder/Decoder

[SSF](../../README.md) | [Codecs](../../_codec/README.md)

Base64 encoder and decoder (RFC 4648 standard alphabet, `=` padding).

[Dependencies](#dependencies) | [Notes](#notes) | [Configuration](#configuration) | [Resources](#resources) | [API Summary](#api-summary) | [Function Reference](#function-reference)

<!-- doccheck: include ssfbase64.h -->

<a id="dependencies"></a>

## [↑](#ssfbase64--base64-encoderdecoder) Dependencies

- [`ssfport.h`](../../ssfport.h)
- [`ssfcrypt`](../_crypto/ssfcrypt.md) — `SSFCryptSecureZero()` to wipe the encoder's block copy

<a id="notes"></a>

## [↑](#ssfbase64--base64-encoderdecoder) Notes

- Decode rejects non-canonical encodings (RFC 4648 §3.5): the unused low bits of the last
  character must be zero, so decode(encode(x)) == x.
- Encode and decode are constant-time per character: no branch or table index depends on the
  data, so private keys can pass through. Lengths, validity and padding position do affect
  timing.
- Encode wipes its stack copy of each input block; decode keeps values only in scalars.

<a id="configuration"></a>

## [↑](#ssfbase64--base64-encoderdecoder) Configuration

None.

<a id="resources"></a>

## [↑](#ssfbase64--base64-encoderdecoder) Resources

Cortex-M4, arm-none-eabi-gcc `-Os`; how the ranges are measured: [README](../../README.md#interfaces).

| Flash | Static RAM | Peak Stack | Heap |
|-------|------------|------------|------|
| 760 B | — | 76 B | — |

- No levers.

<a id="api-summary"></a>

## [↑](#ssfbase64--base64-encoderdecoder) API Summary

<a id="functions"></a>

### Functions

| Function | Description |
|----------|-------------|
| [`bool SSFBase64Encode(in, inLen, outStr, outSize, outLenOpt)`](#ssfbase64encode) | Encode bytes to a Base64 string |
| [`bool SSFBase64Decode(inStr, inLenLim, out, outSize, outLen)`](#ssfbase64decode) | Decode a Base64 string to bytes |

<a id="function-reference"></a>

## [↑](#ssfbase64--base64-encoderdecoder) Function Reference

<a id="ssfbase64encode"></a>

### [↑](#ssfbase64--base64-encoderdecoder) [`bool SSFBase64Encode()`](#functions)

```c
bool SSFBase64Encode(const uint8_t *in, size_t inLen,
                     SSFCStrOut_t outStr, size_t outSize, size_t *outLenOpt);
```

Encodes `in` as a NUL-terminated Base64 string, padded with `=` to a multiple of 4 characters.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `in` | in | `const uint8_t *` | Data. Non-`NULL`, even when `inLen` is `0`. |
| `inLen` | in | `size_t` | Data length |
| `outStr` | out | `SSFCStrOut_t` | Base64 string. Non-`NULL`. |
| `outSize` | in | `size_t` | Size of `outStr`, `> 0`. Needs `((inLen + 2) / 3) * 4 + 1`. |
| `outLenOpt` | out (opt) | `size_t *` | Characters written, excluding the NUL. May be `NULL`. |

**Returns:** `true` on success; `false` if `outSize` is too small.

<!-- doccheck: body -->
```c
uint8_t bin[] = {0x01u, 0x02u, 0x03u};
char out[9];
size_t outLen;

if (SSFBase64Encode(bin, sizeof(bin), out, sizeof(out), &outLen))
{
    /* out == "AQID", outLen == 4 */
}
```

---

<a id="ssfbase64decode"></a>

### [↑](#ssfbase64--base64-encoderdecoder) [`bool SSFBase64Decode()`](#functions)

```c
bool SSFBase64Decode(SSFCStrIn_t inStr, size_t inLenLim,
                     uint8_t *out, size_t outSize, size_t *outLen);
```

Decodes `inLenLim` Base64 characters to bytes.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `inStr` | in | `SSFCStrIn_t` | Base64 text. Non-`NULL`. |
| `inLenLim` | in | `size_t` | Characters to decode. A multiple of `4`, else `false`. |
| `out` | out | `uint8_t *` | Decoded bytes. Non-`NULL`. |
| `outSize` | in | `size_t` | Size of `out` |
| `outLen` | out | `size_t *` | Bytes written. Non-`NULL`. |

**Returns:** `true` on success; `false` if `inLenLim` is not a multiple of `4`, the input is
invalid or non-canonical, or `outSize` is too small.

<!-- doccheck: body -->
```c
uint8_t out[3];
size_t outLen;

if (SSFBase64Decode("AQID", 4u, out, sizeof(out), &outLen))
{
    /* outLen == 3, out[0..2] == {0x01, 0x02, 0x03} */
}
```
