# ssfdec — Integer-to-Decimal String Converter

[SSF](../../README.md) | [Codecs](../../_codec/README.md)

Converts 64-bit integers and octet lists to decimal strings, and parses them back.

[Dependencies](#dependencies) | [Notes](#notes) | [Configuration](#configuration) | [Resources](#resources) | [API Summary](#api-summary) | [Function Reference](#function-reference)

<!-- doccheck: include ssfdec.h -->

<a id="dependencies"></a>

## [↑](#ssfdec--integer-to-decimal-string-converter) Dependencies

- [`ssfport.h`](../../ssfport.h)

<a id="notes"></a>

## [↑](#ssfdec--integer-to-decimal-string-converter) Notes

- Formatters return `0` when `strOut` is too small; an `strSize` of
  [`SSF_DEC_MAX_STR_SIZE`](#def-max-str-size) fits any 64-bit value.
- **Parsing stops at the first character that cannot continue the number**, and the rest is
  ignored: `"12abc"` parses as `12`. Check the input yourself if trailing text must be rejected.
- Parsers skip leading spaces and tabs and accept a fraction and an exponent (`"3.7e2"` → `370`);
  any fraction left over is truncated (`"3.7"` → `3`). Only the value must fit: the number of
  digits, leading zeros and the size of the exponent are not limited (`"0001200e-2"` → `12`).
- **On a false return the integer parsers leave the output unchanged.**
- A point or an `e` right after the digits must have digits of its own: `"12."`, `"12e"` and
  `"12eggs"` fail.

<a id="configuration"></a>

## [↑](#ssfdec--integer-to-decimal-string-converter) Configuration

This module has no compile-time configuration options in `ssfoptions.h`.

<a id="resources"></a>

## [↑](#ssfdec--integer-to-decimal-string-converter) Resources

Cortex-M4, arm-none-eabi-gcc `-Os`; how the ranges are measured: [README](../../README.md#interfaces).

| Flash | Static RAM | Peak Stack | Heap |
|-------|------------|------------|------|
| 1.8 KB | — | 170 B | — |

- No levers.

<a id="api-summary"></a>

## [↑](#ssfdec--integer-to-decimal-string-converter) API Summary

<a id="functions"></a>

### Functions

| Function / Macro | Description |
|-----------------|-------------|
| [`size_t SSFDecIntToStr(i, strOut, strSize)`](#ssfdecinttostr) | Signed integer to string |
| [`size_t SSFDecUIntToStr(i, strOut, strSize)`](#ssfdecuinttostr) | Unsigned integer to string |
| [`size_t SSFDecIntToStrPadded(i, strOut, strSize, minFieldWidth, padChar)`](#ssfdecinttostrpadded) | Signed integer to padded string |
| [`size_t SSFDecUIntToStrPadded(i, strOut, strSize, minFieldWidth, padChar)`](#ssfdecuinttostrpadded) | Unsigned integer to padded string |
| [`bool SSFDecStrToInt(str, val)`](#ssf-dec-str-to-int) | Macro: string to signed integer |
| [`bool SSFDecStrToUInt(str, val)`](#ssf-dec-str-to-uint) | Macro: string to unsigned integer |
| [`bool SSFDecStrToXInt(str, svalOutOpt, uvalOutOpt)`](#ssfdecstrtoxint) | String to signed or unsigned integer |
| [`size_t SSFDecOctetsToStr(octets, octetsLen, sep, strOut, strSize)`](#ssfdecoctetstostr) | Octets to separated string, e.g. `"192.168.0.1"` |
| [`bool SSFDecStrToOctets(str, sep, octetsOut, octetsSize, numOctetsOut)`](#ssfdecstrtooctets) | Separated string to octets |

### Definitions

| Symbol | Kind | Description |
|--------|------|-------------|
| <a id="def-max-str-len"></a>`SSF_DEC_MAX_STR_LEN` | Constant | `20` — longest 64-bit decimal string |
| <a id="def-max-str-size"></a>`SSF_DEC_MAX_STR_SIZE` | Constant | `21` — buffer size that fits any 64-bit value and its terminator |

<a id="function-reference"></a>

## [↑](#ssfdec--integer-to-decimal-string-converter) Function Reference

<a id="ssfdecinttostr"></a>

### [↑](#ssfdec--integer-to-decimal-string-converter) [`size_t SSFDecIntToStr()`](#functions)

```c
size_t SSFDecIntToStr(int64_t i, SSFCStrOut_t strOut, size_t strSize);
```

Writes `i` as a null-terminated decimal string; the full `int64_t` range is supported.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `i` | in | `int64_t` | Value |
| `strOut` | out | `SSFCStrOut_t` | String. Non-`NULL`. |
| `strSize` | in | `size_t` | Size of `strOut` |

**Returns:** string length, or `0` if `strOut` is too small.

<!-- doccheck: body -->
```c
char str[SSF_DEC_MAX_STR_SIZE];
size_t len;

len = SSFDecIntToStr(-42, str, sizeof(str));
/* len == 3, str == "-42" */
```

---

<a id="ssfdecuinttostr"></a>

### [↑](#ssfdec--integer-to-decimal-string-converter) [`size_t SSFDecUIntToStr()`](#functions)

```c
size_t SSFDecUIntToStr(uint64_t i, SSFCStrOut_t strOut, size_t strSize);
```

Writes `i` as a null-terminated decimal string.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `i` | in | `uint64_t` | Value |
| `strOut` | out | `SSFCStrOut_t` | String. Non-`NULL`. |
| `strSize` | in | `size_t` | Size of `strOut` |

**Returns:** string length, or `0` if `strOut` is too small.

<!-- doccheck: body -->
```c
char str[SSF_DEC_MAX_STR_SIZE];
size_t len;

len = SSFDecUIntToStr(12345u, str, sizeof(str));
/* len == 5, str == "12345" */
```

---

<a id="ssfdecinttostrpadded"></a>

### [↑](#ssfdec--integer-to-decimal-string-converter) [`size_t SSFDecIntToStrPadded()`](#functions)

```c
size_t SSFDecIntToStrPadded(int64_t i, SSFCStrOut_t strOut, size_t strSize,
                             uint8_t minFieldWidth, char padChar);
```

Like [`SSFDecIntToStr()`](#ssfdecinttostr), left-padded to at least `minFieldWidth` characters.
The minus sign counts toward the width. Zeros go after it (`-0005`), any other pad before it
(`   -5`).

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `i` | in | `int64_t` | Value |
| `strOut` | out | `SSFCStrOut_t` | String. Non-`NULL`. |
| `strSize` | in | `size_t` | Size of `strOut`. Must exceed `minFieldWidth`, else returns `0`. |
| `minFieldWidth` | in | `uint8_t` | Minimum width, excluding the terminator. `>= 2`. |
| `padChar` | in | `char` | Pad character, e.g. `'0'` or `' '` |

**Returns:** string length, or `0` if `strOut` is too small.

<!-- doccheck: body -->
```c
char str[SSF_DEC_MAX_STR_SIZE];
size_t len;

len = SSFDecIntToStrPadded(-5, str, sizeof(str), 4u, '0');
/* len == 4, str == "-005" */
```

---

<a id="ssfdecuinttostrpadded"></a>

### [↑](#ssfdec--integer-to-decimal-string-converter) [`size_t SSFDecUIntToStrPadded()`](#functions)

```c
size_t SSFDecUIntToStrPadded(uint64_t i, SSFCStrOut_t strOut, size_t strSize,
                              uint8_t minFieldWidth, char padChar);
```

Like [`SSFDecUIntToStr()`](#ssfdecuinttostr), left-padded to at least `minFieldWidth` characters.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `i` | in | `uint64_t` | Value |
| `strOut` | out | `SSFCStrOut_t` | String. Non-`NULL`. |
| `strSize` | in | `size_t` | Size of `strOut`. Must exceed `minFieldWidth`, else returns `0`. |
| `minFieldWidth` | in | `uint8_t` | Minimum width, excluding the terminator. `>= 2`. |
| `padChar` | in | `char` | Pad character, e.g. `'0'` or `' '` |

**Returns:** string length, or `0` if `strOut` is too small.

<!-- doccheck: body -->
```c
char str[SSF_DEC_MAX_STR_SIZE];
size_t len;

len = SSFDecUIntToStrPadded(42u, str, sizeof(str), 5u, ' ');
/* len == 5, str == "   42" */
```

---

<a id="convenience-macros"></a>

### [↑](#ssfdec--integer-to-decimal-string-converter) [Convenience Macros](#ex-macro-strtoint)

Wrappers over [`SSFDecStrToXInt()`](#ssfdecstrtoxint); parsing follows the [notes](#notes).

---

<a id="ssf-dec-str-to-int"></a>

#### [↑](#ssfdec--integer-to-decimal-string-converter) [`bool SSFDecStrToInt()`](#functions)

<!-- doccheck: skip the macro from ssfdec.h, shown for reference -->
```c
#define SSFDecStrToInt(str, val)  SSFDecStrToXInt(str, val, NULL)
```

Parses `str` as a signed 64-bit integer.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `str` | in | `SSFCStrIn_t` | String. Non-`NULL`. |
| `val` | out | `int64_t *` | Value. Non-`NULL`. |

**Returns:** `true` on success; `false` if no number starts the string or it is out of range.

<a id="ex-macro-strtoint"></a>

<!-- doccheck: body -->
```c
int64_t val;

if (SSFDecStrToInt("-42", &val))
{
    /* val == -42 */
}
```

---

<a id="ssf-dec-str-to-uint"></a>

#### [↑](#ssfdec--integer-to-decimal-string-converter) [`bool SSFDecStrToUInt()`](#functions)

<!-- doccheck: skip the macro from ssfdec.h, shown for reference -->
```c
#define SSFDecStrToUInt(str, val) SSFDecStrToXInt(str, NULL, val)
```

Parses `str` as an unsigned 64-bit integer; a minus sign fails.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `str` | in | `SSFCStrIn_t` | String. Non-`NULL`. |
| `val` | out | `uint64_t *` | Value. Non-`NULL`. |

**Returns:** `true` on success; `false` if no number starts the string or it is out of range.

<!-- doccheck: body -->
```c
uint64_t val;

if (SSFDecStrToUInt("12345", &val))
{
    /* val == 12345 */
}
```

---

<a id="ssfdecstrtoxint"></a>

### [↑](#ssfdec--integer-to-decimal-string-converter) [`bool SSFDecStrToXInt()`](#functions)

```c
bool SSFDecStrToXInt(SSFCStrIn_t str, int64_t *svalOutOpt, uint64_t *uvalOutOpt);
```

The parser behind the two macros: signed if `svalOutOpt` is given, unsigned if `uvalOutOpt` is.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `str` | in | `SSFCStrIn_t` | String. Non-`NULL`. |
| `svalOutOpt` | out | `int64_t *` | Signed value, or `NULL` |
| `uvalOutOpt` | out | `uint64_t *` | Unsigned value, or `NULL`. Exactly one of the two is non-`NULL`. |

**Returns:** `true` on success; `false` if no number starts the string or it is out of range.

---

<a id="ssfdecoctetstostr"></a>

### [↑](#ssfdec--integer-to-decimal-string-converter) [`size_t SSFDecOctetsToStr()`](#functions)

```c
size_t SSFDecOctetsToStr(const uint8_t *octets, uint8_t octetsLen, char sep, SSFCStrOut_t strOut,
                         size_t strSize);
```

Writes the octets in decimal, separated by `sep`.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `octets` | in | `const uint8_t *` | Octets. Non-`NULL`. |
| `octetsLen` | in | `uint8_t` | Number of octets. `> 0`. |
| `sep` | in | `char` | Separator, e.g. `'.'` |
| `strOut` | out | `SSFCStrOut_t` | String. Non-`NULL`. |
| `strSize` | in | `size_t` | Size of `strOut`. `> 0`. |

**Returns:** string length, or `0` and an empty string if `strOut` is too small.

<!-- doccheck: body -->
```c
const uint8_t ip[] = {192u, 168u, 0u, 1u};
char str[16];
size_t len;

len = SSFDecOctetsToStr(ip, sizeof(ip), '.', str, sizeof(str));
/* len == 11, str == "192.168.0.1" */
```

---

<a id="ssfdecstrtooctets"></a>

### [↑](#ssfdec--integer-to-decimal-string-converter) [`bool SSFDecStrToOctets()`](#functions)

```c
bool SSFDecStrToOctets(SSFCStrIn_t str, char sep, uint8_t *octetsOut, uint8_t octetsSize,
                       uint8_t *numOctetsOut);
```

Parses a `sep`-separated list of decimal octets. Each field is `0`–`255` without leading zeros;
the whole string must parse.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `str` | in | `SSFCStrIn_t` | String. Non-`NULL`. |
| `sep` | in | `char` | Separator. Not NUL or a digit. |
| `octetsOut` | out | `uint8_t *` | Octets. Non-`NULL`. |
| `octetsSize` | in | `uint8_t` | Capacity of `octetsOut`. `> 0`. |
| `numOctetsOut` | out | `uint8_t *` | Number of octets parsed. Non-`NULL`. |

**Returns:** `true` on success; `false` on an empty string or field, a trailing separator, a bad
field, any other character, or more than `octetsSize` fields.

<!-- doccheck: body -->
```c
uint8_t ip[4];
uint8_t n;

if (SSFDecStrToOctets("10.0.0.254", '.', ip, sizeof(ip), &n))
{
    /* n == 4, ip == {10, 0, 0, 254} */
}
```
