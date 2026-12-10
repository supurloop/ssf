# ssfutf8 — UTF-8 Codec

[SSF](../../README.md) | [Codecs](../../_codec/README.md)

Strict UTF-8 (RFC 3629) validation, decoding and encoding over caller buffers, with no tables
and no state.

[Dependencies](#dependencies) | [Notes](#notes) | [Configuration](#configuration) | [Resources](#resources) | [API Summary](#api-summary) | [Function Reference](#function-reference)

<!-- doccheck: include ssfutf8.h ssfstr.h -->

<a id="dependencies"></a>

## [↑](#ssfutf8--utf-8-codec) Dependencies

- [`ssfport.h`](../../ssfport.h)

<a id="notes"></a>

## [↑](#ssfutf8--utf-8-codec) Notes

- **Strict:** only the well-formed sequences of RFC 3629 §4 are accepted. Overlongs (including
  C0 80 for NUL), surrogates (CESU-8), values above U+10FFFF, stray or bad continuation bytes
  and truncated sequences are refused.
- **Lengths, not terminators:** nothing past the byte count is read; a NUL byte is data.
- **Outputs are written only on success.**
- The encoder writes only the shortest form, so its output always passes
  [`SSFUTF8IsValid()`](#ssfutf8isvalid).
- Not constant-time; the data (names, topics, text) is not secret.

<a id="configuration"></a>

## [↑](#ssfutf8--utf-8-codec) Configuration

No options file. The unit-test entry point is gated by `SSF_CONFIG_UTF8_UNIT_TEST` in
`ssfport.h`.

<a id="resources"></a>

## [↑](#ssfutf8--utf-8-codec) Resources

Cortex-M4, arm-none-eabi-gcc `-Os`; how the ranges are measured: [README](../../README.md#interfaces).

| Flash | Static RAM | Peak Stack | Heap |
|-------|------------|------------|------|
| 550 B | — | 56 B | — |

- A validator-only build (`SSFUTF8DecodeNext()`, `SSFUTF8IsValid()`) links about 290 B with `--gc-sections`.

<a id="api-summary"></a>

## [↑](#ssfutf8--utf-8-codec) API Summary

<a id="functions"></a>

### Functions

| Function | Description |
|----------|-------------|
| [`bool SSFUTF8DecodeNext(str, strLen, cpOut, seqLenOut)`](#ssfutf8decodenext) | Decode one code point |
| [`bool SSFUTF8IsValid(str, strLen, allowNul)`](#ssfutf8isvalid) | Check a whole string |
| [`bool SSFUTF8EncodeCP(cp, utf8Out, utf8Size, utf8LenOut)`](#ssfutf8encodecp) | Encode one code point |
| [`bool SSFUTF8FromUTF16Pair(hi, lo, cpOut)`](#ssfutf8fromutf16pair) | Join a UTF-16 surrogate pair |
| [`bool SSFUTF8Count(str, strLen, countOut)`](#ssfutf8count) | Count the code points in a string |

### Definitions

| Symbol | Kind | Description |
|--------|------|-------------|
| <a id="ssf-utf8-max-cp"></a>`SSF_UTF8_MAX_CP` | Constant | `0x10FFFF` — largest code point |
| <a id="ssf-utf8-max-seq-len"></a>`SSF_UTF8_MAX_SEQ_LEN` | Constant | `4` — longest sequence; always enough for [`SSFUTF8EncodeCP()`](#ssfutf8encodecp) |

<a id="function-reference"></a>

## [↑](#ssfutf8--utf-8-codec) Function Reference

<a id="ssfutf8decodenext"></a>

### [↑](#ssfutf8--utf-8-codec) [`bool SSFUTF8DecodeNext()`](#functions)

```c
bool SSFUTF8DecodeNext(const uint8_t *str, size_t strLen, uint32_t *cpOut, size_t *seqLenOut);
```

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
Decodes the code point at the start of `str`.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `str` | in | `const uint8_t *` | Input. Non-`NULL`. |
| `strLen` | in | `size_t` | Input length |
| `cpOut` | out | `uint32_t *` | Code point. Non-`NULL`. |
| `seqLenOut` | out | `size_t *` | Sequence length, 1..4. Non-`NULL`. |

**Returns:** `true` if a well-formed sequence starts at `str`; `false` if `strLen` is `0` or the
sequence is ill-formed or cut off.

<!-- doccheck: body -->
```c
const uint8_t text[] = "caf\xC3\xA9";
size_t textLen = sizeof(text) - 1u;
const uint8_t *p = text;
size_t left = textLen;
uint32_t cp;
size_t n;

while ((left > 0u) && SSFUTF8DecodeNext(p, left, &cp, &n))
{
    /* cp is the next character */
    p += n;
    left -= n;
}
if (left != 0u) { /* ill-formed UTF-8 at p */ }
```

---

<a id="ssfutf8isvalid"></a>

### [↑](#ssfutf8--utf-8-codec) [`bool SSFUTF8IsValid()`](#functions)

```c
bool SSFUTF8IsValid(const uint8_t *str, size_t strLen, bool allowNul);
```

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
Checks a whole string.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `str` | in | `const uint8_t *` | Input. Non-`NULL`, even if `strLen` is `0`. |
| `strLen` | in | `size_t` | Input length |
| `allowNul` | in | `bool` | `false` refuses U+0000, for protocols that forbid an embedded NUL (MQTT, X.509 Names) |

**Returns:** `true` if all bytes are well-formed UTF-8 (and NUL-free unless `allowNul`), or
`strLen` is `0`.

<!-- doccheck: body -->
```c
const char *thingName = "device-01";
size_t idLen;

if (SSFStrLen(thingName, 129u, &idLen) &&
    SSFUTF8IsValid((const uint8_t *)thingName, idLen, false))
{
    /* thingName is valid text for an MQTT client id or an X.509 CN */
}
```

---

<a id="ssfutf8encodecp"></a>

### [↑](#ssfutf8--utf-8-codec) [`bool SSFUTF8EncodeCP()`](#functions)

```c
bool SSFUTF8EncodeCP(uint32_t cp, uint8_t *utf8Out, size_t utf8Size, size_t *utf8LenOut);
```

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
Encodes one code point, shortest form, no NUL terminator.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `cp` | in | `uint32_t` | Code point, 0..0x10FFFF, not U+D800..U+DFFF |
| `utf8Out` | out | `uint8_t *` | Encoded bytes. Non-`NULL`. |
| `utf8Size` | in | `size_t` | Size of `utf8Out`; `SSF_UTF8_MAX_SEQ_LEN` is always enough |
| `utf8LenOut` | out | `size_t *` | Bytes written, 1..4. Non-`NULL`. |

**Returns:** `true` on success; `false` if `cp` is a surrogate or above U+10FFFF, or `utf8Out` is
too small.

---

<a id="ssfutf8fromutf16pair"></a>

### [↑](#ssfutf8--utf-8-codec) [`bool SSFUTF8FromUTF16Pair()`](#functions)

```c
bool SSFUTF8FromUTF16Pair(uint16_t hi, uint16_t lo, uint32_t *cpOut);
```

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
Joins a UTF-16 surrogate pair (as in a JSON `\uD83D\uDE00` escape) into one code point.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `hi` | in | `uint16_t` | High surrogate, 0xD800..0xDBFF |
| `lo` | in | `uint16_t` | Low surrogate, 0xDC00..0xDFFF |
| `cpOut` | out | `uint32_t *` | Code point, 0x10000..0x10FFFF. Non-`NULL`. |

**Returns:** `true` if `hi` and `lo` are a high then a low surrogate; `false` for a lone or
reversed surrogate.

<!-- doccheck: body -->
```c
/* JSON "😀" after the two hex escapes are parsed */
uint32_t cp;
uint8_t utf8[SSF_UTF8_MAX_SEQ_LEN];
size_t n;

if (SSFUTF8FromUTF16Pair(0xD83Du, 0xDE00u, &cp) &&
    SSFUTF8EncodeCP(cp, utf8, sizeof(utf8), &n))
{
    /* utf8[0..n) is F0 9F 98 80, n == 4 */
}
```

---

<a id="ssfutf8count"></a>

### [↑](#ssfutf8--utf-8-codec) [`bool SSFUTF8Count()`](#functions)

```c
bool SSFUTF8Count(const uint8_t *str, size_t strLen, size_t *countOut);
```

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
Counts the code points in a string.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `str` | in | `const uint8_t *` | Input. Non-`NULL`. |
| `strLen` | in | `size_t` | Input length |
| `countOut` | out | `size_t *` | Code point count; a NUL counts as one. Non-`NULL`. |

**Returns:** `true` if `str` is well-formed UTF-8; else `false`.
