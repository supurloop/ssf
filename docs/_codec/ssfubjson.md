# ssfubjson — UBJSON Parser/Generator

[SSF](../../README.md) | [Codecs](../../_codec/README.md)

Universal Binary JSON (UBJSON, specification draft 12) parser, which finds values in place
by a typed path, and generator, which writes a message through one printer callback per object or
array level.

[Dependencies](#dependencies) | [Notes](#notes) | [Configuration](#configuration) | [Resources](#resources) | [API Summary](#api-summary) | [Function Reference](#function-reference)

<!-- doccheck: include ssfubjson.h -->

<a id="dependencies"></a>

## [↑](#ssfubjson--ubjson-parsergenerator) Dependencies

- [`ssfport.h`](../../ssfport.h)
- [`ssfgpath`](ssfgpath.md) — the lookup path
- [`ssfhex`](ssfhex.md), [`ssfbase64`](ssfbase64.md) — hex and Base64 values

<a id="notes"></a>

## [↑](#ssfubjson--ubjson-parsergenerator) Notes

- **Paths:** declare `SSFGPath_t path[SSF_UBJSON_CONFIG_MAX_IN_DEPTH + 1]`, zero it, then set
  entries with `SSF_GPATH_SET_KEY()` (member name) or `SSF_GPATH_SET_INDEX()` (pointer to a
  `size_t` index); a zero entry ends the path. The last entry must stay END (traps otherwise).
  A path of the wrong shape for the message gives not found.
- With duplicate object keys a path matches the first; other parsers may pick the last.
- UBJSON is binary: track message length (`end` after generating, `jsLen` when parsing).
- **Generating:** functions take the write offset `start` and return the new one in `*end`.
  Inside a callback advance with `&start`, and set `*end = start` before returning `true`.
- **Limits:** the generator writes strings, member names and counted arrays (`#`) of at most 255
  bytes or elements; the parser takes a length or count of any integer type, up to
  [`SSF_UBJSON_CONFIG_MAX_IN_LEN`](#opt-max-in-len) even for elements without data (`Z`, `T`,
  `F`); other arrays have no element limit; the generator's optimized arrays are only of integer
  types; no optimized objects; no arrays or objects as elements of a typed array (`[$[#`,
  `[${#`), valid UBJSON that the parser refuses; no NUL in member names.
- **Not checked on input:** strings are not checked for UTF-8 (use
  [`ssfutf8`](ssfutf8.md)), a character (`C`) may be above 127, the text of a high-precision
  number may be any string, and a float may be infinity or NaN: test it before use.
- **No-ops** (`N`) are skipped among the elements of an array and before the members of an
  object, and a typed array of them (`[$N#`) is empty. One before or after the message, or
  before a length, makes the message invalid.

<a id="configuration"></a>

## [↑](#ssfubjson--ubjson-parsergenerator) Configuration

Options are in [`ssfubjson_opt.h`](../../_opt/ssfubjson_opt.h).

| Option | Default | Description |
|--------|---------|-------------|
| <a id="opt-max-in-depth"></a>`SSF_UBJSON_CONFIG_MAX_IN_DEPTH` | `4` | Maximum nesting depth, `1`–`254` (each `{` or `[` is a level); ~264 B of stack per level |
| <a id="opt-max-in-len"></a>`SSF_UBJSON_CONFIG_MAX_IN_LEN` | `2047` | Longest message the parser accepts |
| <a id="opt-handle-hpn"></a>`SSF_UBJSON_CONFIG_HANDLE_HPN_AS_STRING` | `1` | `1` returns a high-precision number (`H`) as a string instead of failing |

<a id="resources"></a>

## [↑](#ssfubjson--ubjson-parsergenerator) Resources

Cortex-M4, arm-none-eabi-gcc `-Os`; how the ranges are measured: [README](../../README.md#interfaces). Flash counts this module only; the modules under [Dependencies](#dependencies) add their own.

| Flash | Static RAM | Peak Stack | Heap |
|-------|------------|------------|------|
| 4.4 KB | — | 1.4 KB | — |

- **Peak Stack:** parsing recurses once per container level, ~264 B per level (default depth 4).

<a id="api-summary"></a>

## [↑](#ssfubjson--ubjson-parsergenerator) API Summary

<a id="functions"></a>

### Functions

| Function / Macro | Description |
|-----------------|-------------|
| [`bool SSFUBJsonIsValid(js, jsLen)`](#ssfubjsonisvalid) | Validate a message |
| [`SSFUBJsonType_t SSFUBJsonGetType(js, jsLen, path)`](#ssfubjsongettype) | Type of the value at a path |
| [`bool SSFUBJsonGetString(js, jsLen, path, strOut, strSize, strLenOutOpt)`](#ssfubjsongetstring) | Copy a string |
| [`bool SSFUBJsonGetInt8(js, jsLen, path, out)`](#integer-get-macros) | Macro: get an int8 |
| [`bool SSFUBJsonGetUInt8(js, jsLen, path, out)`](#integer-get-macros) | Macro: get a uint8 |
| [`bool SSFUBJsonGetInt16(js, jsLen, path, out)`](#integer-get-macros) | Macro: get an int16 |
| [`bool SSFUBJsonGetUInt16(js, jsLen, path, out)`](#integer-get-macros) | Macro: get a uint16 |
| [`bool SSFUBJsonGetInt32(js, jsLen, path, out)`](#integer-get-macros) | Macro: get an int32 |
| [`bool SSFUBJsonGetUInt32(js, jsLen, path, out)`](#integer-get-macros) | Macro: get a uint32 |
| [`bool SSFUBJsonGetInt64(js, jsLen, path, out)`](#integer-get-macros) | Macro: get an int64 |
| [`bool SSFUBJsonGetUInt64(js, jsLen, path, out)`](#integer-get-macros) | Macro: get a uint64 |
| [`bool SSFUBJsonGetFloat(js, jsLen, path, valueOut)`](#ssfubjsongetfloat-ssfubjsongetdouble) | Get a float32 |
| [`bool SSFUBJsonGetDouble(js, jsLen, path, valueOut)`](#ssfubjsongetfloat-ssfubjsongetdouble) | Get a float64 |
| [`bool SSFUBJsonGetHex(js, jsLen, path, binOut, binSize, binLenOut, rev)`](#ssfubjsongethex) | Decode a hex string |
| [`bool SSFUBJsonGetBase64(js, jsLen, path, binOut, binSize, binLenOut)`](#ssfubjsongetbase64) | Decode a Base64 string |
| [`bool SSFUBJsonGetByteArrayPtr(js, jsLen, path, binOut, binLenOut)`](#ssfubjsongetbytearrayptr) | Point to a typed byte array |
| [`bool SSFUBJsonPrintObject(js, jsSize, start, end, fnOpt, in)`](#object-array-print-macros) | Macro: write an object |
| [`bool SSFUBJsonPrintArray(js, jsSize, start, end, fnOpt, in)`](#object-array-print-macros) | Macro: write an array |
| [`bool SSFUBJsonPrintArrayOpt(jsOut, jsSize, start, endOut, fnOpt, ctxOpt, atype, alen)`](#ssfubjsonprintarrayopt) | Write an optimized typed array |
| [`bool SSFUBJsonPrintLabel(jsOut, jsSize, start, endOut, labelStr)`](#ssfubjsonprintlabel) | Write a member name |
| [`bool SSFUBJsonPrintString(jsOut, jsSize, start, endOut, str)`](#ssfubjsonprintstring) | Write a string |
| [`bool SSFUBJsonPrintInt(jsOut, jsSize, start, endOut, value, opt, optType)`](#ssfubjsonprintint) | Write an integer |
| [`bool SSFUBJsonPrintFloat(jsOut, jsSize, start, endOut, value)`](#ssfubjsonprintfloat-ssfubjsonprintdouble) | Write a float32 |
| [`bool SSFUBJsonPrintDouble(jsOut, jsSize, start, endOut, value)`](#ssfubjsonprintfloat-ssfubjsonprintdouble) | Write a float64 |
| [`bool SSFUBJsonPrintTrue(js, jsSize, start, end)`](#booleannull-print-macros) | Macro: write `true` |
| [`bool SSFUBJsonPrintFalse(js, jsSize, start, end)`](#booleannull-print-macros) | Macro: write `false` |
| [`bool SSFUBJsonPrintNull(js, jsSize, start, end)`](#booleannull-print-macros) | Macro: write `null` |
| [`bool SSFUBJsonPrintHex(jsOut, jsSize, start, endOut, bin, binLen, rev)`](#ssfubjsonprinthex) | Write bytes as a hex string |
| [`bool SSFUBJsonPrintBase64(jsOut, jsSize, start, endOut, bin, binLen)`](#ssfubjsonprintbase64) | Write bytes as a Base64 string |

### Definitions

| Symbol | Kind | Description |
|--------|------|-------------|
| <a id="type-ssfubjsontype-t"></a>`SSFUBJsonType_t` | Enum | `SSF_UBJSON_TYPE_ERROR` (not found or malformed), `_STRING` (`S`), `_NUMBER_INT8` (`i`), `_NUMBER_UINT8` (`U`), `_NUMBER_INT16` (`I`), `_NUMBER_INT32` (`l`), `_NUMBER_INT64` (`L`), `_NUMBER_FLOAT32` (`d`), `_NUMBER_FLOAT64` (`D`), `_NUMBER_HPN` (not returned: `H` gives `_STRING`), `_OBJECT` (`{`), `_ARRAY` (`[`), `_TRUE` (`T`), `_FALSE` (`F`), `_NULL` (`Z`) |
| <a id="type-ssfubjsonprintfn-t"></a>`SSFUBJsonPrintFn_t` | Typedef | Printer callback `bool (*)(uint8_t *jsOut, size_t jsSize, size_t start, size_t *endOut, void *ctx)` that writes a container's contents |

<a id="function-reference"></a>

## [↑](#ssfubjson--ubjson-parsergenerator) Function Reference

<a id="ssfubjsonisvalid"></a>

### [↑](#ssfubjson--ubjson-parsergenerator) [`bool SSFUBJsonIsValid()`](#functions)

```c
bool SSFUBJsonIsValid(uint8_t *js, size_t jsLen);
```

Checks that `js` is one well-formed UBJSON object or array, with nothing after it, within the
depth and length limits.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `js` | in | `uint8_t *` | Message. Non-`NULL`. |
| `jsLen` | in | `size_t` | Message length; over [`SSF_UBJSON_CONFIG_MAX_IN_LEN`](#opt-max-in-len) is invalid |

**Returns:** `true` if valid.

The parser examples use this message:

```c
/* {"name":"Alice","count":42} */
uint8_t ub[] = {
    '{',
    'i', 4, 'n','a','m','e',            /* key "name" (4 bytes) */
    'S', 'i', 5, 'A','l','i','c','e',   /* string "Alice" (5 bytes) */
    'i', 5, 'c','o','u','n','t',        /* key "count" (5 bytes) */
    'i', 42,                             /* int8 value 42 */
    '}'
};
```

<!-- doccheck: body -->
```c
SSFGPath_t path[SSF_UBJSON_CONFIG_MAX_IN_DEPTH + 1];
memset(path, 0, sizeof(path));
```

<!-- doccheck: body -->
```c
extern uint8_t ub[25];   /* the UBJSON object {"name":"Alice","count":42} above */
SSFUBJsonIsValid(ub, sizeof(ub));   /* returns true */

uint8_t bad[] = {'{', 'i', 4, 'n','a','m','e'};  /* truncated — no closing } */
SSFUBJsonIsValid(bad, sizeof(bad)); /* returns false */
```

---

<a id="ssfubjsongettype"></a>

### [↑](#ssfubjson--ubjson-parsergenerator) [`SSFUBJsonType_t SSFUBJsonGetType()`](#functions)

```c
SSFUBJsonType_t SSFUBJsonGetType(uint8_t *js, size_t jsLen, const SSFGPath_t *path);
```

Returns the type of the value at `path`.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `js` | in | `uint8_t *` | Message. Non-`NULL`. |
| `jsLen` | in | `size_t` | Message length |
| `path` | in | [`const SSFGPath_t *`](ssfgpath.md#ssfgpath-t) | Lookup [path](#notes). Non-`NULL`. |

**Returns:** the [type](#type-ssfubjsontype-t), or `SSF_UBJSON_TYPE_ERROR` if not found or malformed.

<!-- doccheck: body -->
```c
extern uint8_t ub[25];   /* the UBJSON object {"name":"Alice","count":42} above */
SSFGPath_t path[SSF_UBJSON_CONFIG_MAX_IN_DEPTH + 1];
memset(path, 0, sizeof(path));
SSF_GPATH_SET_KEY(path[0], "name");
SSFUBJsonGetType(ub, sizeof(ub), path);    /* returns SSF_UBJSON_TYPE_STRING */

memset(path, 0, sizeof(path));
SSF_GPATH_SET_KEY(path[0], "count");
SSFUBJsonGetType(ub, sizeof(ub), path);    /* returns SSF_UBJSON_TYPE_NUMBER_INT8 */

memset(path, 0, sizeof(path));
SSF_GPATH_SET_KEY(path[0], "missing");
SSFUBJsonGetType(ub, sizeof(ub), path);    /* returns SSF_UBJSON_TYPE_ERROR */
```

---

<a id="ssfubjsongetstring"></a>

### [↑](#ssfubjson--ubjson-parsergenerator) [`bool SSFUBJsonGetString()`](#functions)

```c
bool SSFUBJsonGetString(uint8_t *js, size_t jsLen, const SSFGPath_t *path, SSFCStrOut_t strOut,
                        size_t strSize, size_t *strLenOutOpt);
```

Copies the string at `path` to `strOut`, NUL-terminated.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `js` | in | `uint8_t *` | Message. Non-`NULL`. |
| `jsLen` | in | `size_t` | Message length |
| `path` | in | [`const SSFGPath_t *`](ssfgpath.md#ssfgpath-t) | Lookup [path](#notes). Non-`NULL`. |
| `strOut` | out | `char *` | String. Non-`NULL`. |
| `strSize` | in | `size_t` | Size of `strOut`, `> 0` |
| `strLenOutOpt` | out | `size_t *` | String length without the NUL, or `NULL` |

**Returns:** `true` if a string was found and fit; `false` otherwise.

<!-- doccheck: body -->
```c
extern uint8_t ub[25];   /* the UBJSON object {"name":"Alice","count":42} above */
SSFGPath_t path[SSF_UBJSON_CONFIG_MAX_IN_DEPTH + 1];
char out[32];
size_t outLen;

memset(path, 0, sizeof(path));
SSF_GPATH_SET_KEY(path[0], "name");
if (SSFUBJsonGetString(ub, sizeof(ub), path, out, sizeof(out), &outLen))
{
    /* out == "Alice", outLen == 5 */
}
```

---

<a id="integer-get-macros"></a>

### [↑](#ssfubjson--ubjson-parsergenerator) [Integer Get Macros](#functions)

```c
#define SSFUBJsonGetInt8(js, jsLen, path, out)   SSFUBJsonGetInt(js, jsLen, path, out, 1, true)
#define SSFUBJsonGetUInt8(js, jsLen, path, out)  SSFUBJsonGetInt(js, jsLen, path, out, 1, false)
#define SSFUBJsonGetInt16(js, jsLen, path, out)  SSFUBJsonGetInt(js, jsLen, path, out, 2, true)
#define SSFUBJsonGetUInt16(js, jsLen, path, out) SSFUBJsonGetInt(js, jsLen, path, out, 2, false)
#define SSFUBJsonGetInt32(js, jsLen, path, out)  SSFUBJsonGetInt(js, jsLen, path, out, 4, true)
#define SSFUBJsonGetUInt32(js, jsLen, path, out) SSFUBJsonGetInt(js, jsLen, path, out, 4, false)
#define SSFUBJsonGetInt64(js, jsLen, path, out)  SSFUBJsonGetInt(js, jsLen, path, out, 8, true)
#define SSFUBJsonGetUInt64(js, jsLen, path, out) SSFUBJsonGetInt(js, jsLen, path, out, 8, false)

bool SSFUBJsonGetInt(uint8_t *js, size_t jsLen, const SSFGPath_t *path, void *out, uint8_t outSize,
                     bool isSigned);
```

Get the integer at `path` as the macro's C type; use these rather than `SSFUBJsonGetInt()`.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `js` | in | `uint8_t *` | Message. Non-`NULL`. |
| `jsLen` | in | `size_t` | Message length |
| `path` | in | [`const SSFGPath_t *`](ssfgpath.md#ssfgpath-t) | Lookup [path](#notes). Non-`NULL`. |
| `out` | out | typed pointer | Value, of the macro's type (e.g. `int32_t *` for `SSFUBJsonGetInt32`). Non-`NULL`. |

**Returns:** `true` if an integer was found and fits the type; `false` otherwise. A negative value
fits no unsigned type. UBJSON has no unsigned 64-bit type, so the largest value is `INT64_MAX`.

<!-- doccheck: body -->
```c
extern uint8_t ub[25];   /* the UBJSON object {"name":"Alice","count":42} above */
SSFGPath_t path[SSF_UBJSON_CONFIG_MAX_IN_DEPTH + 1];
int8_t  n8;
int32_t n32;
uint8_t u8;

memset(path, 0, sizeof(path));
SSF_GPATH_SET_KEY(path[0], "count");

SSFUBJsonGetInt8 (ub, sizeof(ub), path, &n8);    /* n8  == 42 */
SSFUBJsonGetInt32(ub, sizeof(ub), path, &n32);   /* n32 == 42 */
SSFUBJsonGetUInt8(ub, sizeof(ub), path, &u8);    /* u8  == 42 */
```

---

<a id="ssfubjsongetfloat-ssfubjsongetdouble"></a>

### [↑](#ssfubjson--ubjson-parsergenerator) [`bool SSFUBJsonGetFloat()` / `bool SSFUBJsonGetDouble()`](#functions)

```c
bool SSFUBJsonGetFloat(uint8_t *js, size_t jsLen, const SSFGPath_t *path, float *valueOut);
bool SSFUBJsonGetDouble(uint8_t *js, size_t jsLen, const SSFGPath_t *path, double *valueOut);
```

Gets the float32 (`d`) or float64 (`D`) value at `path`.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `js` | in | `uint8_t *` | Message. Non-`NULL`. |
| `jsLen` | in | `size_t` | Message length |
| `path` | in | [`const SSFGPath_t *`](ssfgpath.md#ssfgpath-t) | Lookup [path](#notes). Non-`NULL`. |
| `valueOut` | out | `float *` or `double *` | Value. Non-`NULL`. |

**Returns:** `true` if found; `false` otherwise.

```c
bool buildFloat(uint8_t *js, size_t size, size_t start, size_t *end, void *in)
{
    if (!SSFUBJsonPrintLabel(js, size, start, &start, "temp")) return false;
    if (!SSFUBJsonPrintFloat(js, size, start, &start, 3.14f)) return false;
    *end = start;
    return true;
}
```

<!-- doccheck: body -->
```c
bool buildFloat(uint8_t *js, size_t size, size_t start, size_t *end, void *in);
SSFGPath_t path[SSF_UBJSON_CONFIG_MAX_IN_DEPTH + 1];
uint8_t buf[64];
size_t  end;
float   f;

if (SSFUBJsonPrintObject(buf, sizeof(buf), 0, &end, buildFloat, NULL))
{
    memset(path, 0, sizeof(path));
    SSF_GPATH_SET_KEY(path[0], "temp");
    if (SSFUBJsonGetFloat(buf, end, path, &f))
    {
        /* f ~= 3.14 */
    }
}
```

```c
bool buildDouble(uint8_t *js, size_t size, size_t start, size_t *end, void *in)
{
    if (!SSFUBJsonPrintLabel (js, size, start, &start, "val")) return false;
    if (!SSFUBJsonPrintDouble(js, size, start, &start, 2.718281828)) return false;
    *end = start;
    return true;
}
```

<!-- doccheck: body -->
```c
bool buildDouble(uint8_t *js, size_t size, size_t start, size_t *end, void *in);
SSFGPath_t path[SSF_UBJSON_CONFIG_MAX_IN_DEPTH + 1];
uint8_t buf[64];
size_t  end;
double  d;

if (SSFUBJsonPrintObject(buf, sizeof(buf), 0, &end, buildDouble, NULL))
{
    memset(path, 0, sizeof(path));
    SSF_GPATH_SET_KEY(path[0], "val");
    if (SSFUBJsonGetDouble(buf, end, path, &d))
    {
        /* d ~= 2.718281828 */
    }
}
```

---

<a id="ssfubjsongethex"></a>

### [↑](#ssfubjson--ubjson-parsergenerator) [`bool SSFUBJsonGetHex()`](#functions)

```c
bool SSFUBJsonGetHex(uint8_t *js, size_t jsLen, const SSFGPath_t *path, uint8_t *binOut,
                     size_t binSize, size_t *binLenOut, bool rev);
```

Decodes the hex string (either case) at `path` into `binOut`.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `js` | in | `uint8_t *` | Message. Non-`NULL`. |
| `jsLen` | in | `size_t` | Message length |
| `path` | in | [`const SSFGPath_t *`](ssfgpath.md#ssfgpath-t) | Lookup [path](#notes). Non-`NULL`. |
| `binOut` | out | `uint8_t *` | Decoded bytes. Non-`NULL`. |
| `binSize` | in | `size_t` | Size of `binOut`; at least half the string length |
| `binLenOut` | out | `size_t *` | Bytes decoded. Non-`NULL`. |
| `rev` | in | `bool` | `true` to reverse the byte order |

**Returns:** `true` if a valid hex string was found and fit; `false` otherwise.
`*binLenOut` is `0` for a string that does not decode, and unchanged if no string was found.

```c
bool buildHex(uint8_t *js, size_t size, size_t start, size_t *end, void *in)
{
    uint8_t data[] = {0xDE, 0xAD, 0xBE, 0xEF};
    if (!SSFUBJsonPrintLabel(js, size, start, &start, "raw")) return false;
    if (!SSFUBJsonPrintHex  (js, size, start, &start, data, sizeof(data), false)) return false;
    *end = start;
    return true;
}
```

<!-- doccheck: body -->
```c
bool buildHex(uint8_t *js, size_t size, size_t start, size_t *end, void *in);
SSFGPath_t path[SSF_UBJSON_CONFIG_MAX_IN_DEPTH + 1];
uint8_t buf[64];
size_t  end;
uint8_t decoded[8];
size_t  decodedLen;

if (SSFUBJsonPrintObject(buf, sizeof(buf), 0, &end, buildHex, NULL))
{
    memset(path, 0, sizeof(path));
    SSF_GPATH_SET_KEY(path[0], "raw");
    if (SSFUBJsonGetHex(buf, end, path, decoded, sizeof(decoded), &decodedLen, false))
    {
        /* decoded[0..3] == {0xDE, 0xAD, 0xBE, 0xEF}, decodedLen == 4 */
    }
}
```

---

<a id="ssfubjsongetbase64"></a>

### [↑](#ssfubjson--ubjson-parsergenerator) [`bool SSFUBJsonGetBase64()`](#functions)

```c
bool SSFUBJsonGetBase64(uint8_t *js, size_t jsLen, const SSFGPath_t *path, uint8_t *binOut,
                        size_t binSize, size_t *binLenOut);
```

Decodes the Base64 string at `path` into `binOut`.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `js` | in | `uint8_t *` | Message. Non-`NULL`. |
| `jsLen` | in | `size_t` | Message length |
| `path` | in | [`const SSFGPath_t *`](ssfgpath.md#ssfgpath-t) | Lookup [path](#notes). Non-`NULL`. |
| `binOut` | out | `uint8_t *` | Decoded bytes. Non-`NULL`. |
| `binSize` | in | `size_t` | Size of `binOut` |
| `binLenOut` | out | `size_t *` | Bytes decoded. Non-`NULL`. |

**Returns:** `true` if a valid Base64 string was found and fit; `false` otherwise.

```c
bool buildB64(uint8_t *js, size_t size, size_t start, size_t *end, void *in)
{
    uint8_t data[] = {'h','e','l','l','o'};
    if (!SSFUBJsonPrintLabel  (js, size, start, &start, "b64")) return false;
    if (!SSFUBJsonPrintBase64 (js, size, start, &start, data, sizeof(data))) return false;
    *end = start;
    return true;
}
```

<!-- doccheck: body -->
```c
bool buildB64(uint8_t *js, size_t size, size_t start, size_t *end, void *in);
SSFGPath_t path[SSF_UBJSON_CONFIG_MAX_IN_DEPTH + 1];
uint8_t buf[64];
size_t  end;
uint8_t decoded[16];
size_t  decodedLen;

if (SSFUBJsonPrintObject(buf, sizeof(buf), 0, &end, buildB64, NULL))
{
    memset(path, 0, sizeof(path));
    SSF_GPATH_SET_KEY(path[0], "b64");
    if (SSFUBJsonGetBase64(buf, end, path, decoded, sizeof(decoded), &decodedLen))
    {
        /* decoded[0..4] == "hello", decodedLen == 5 */
    }
}
```

---

<a id="ssfubjsongetbytearrayptr"></a>

### [↑](#ssfubjson--ubjson-parsergenerator) [`bool SSFUBJsonGetByteArrayPtr()`](#functions)

```c
bool SSFUBJsonGetByteArrayPtr(uint8_t *js, size_t jsLen, const SSFGPath_t *path, uint8_t **binOut,
                              size_t *binLenOut);
```

Points `*binOut` at the data of the typed byte array (`[$U#` or `[$i#`) at `path`, without copying.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `js` | in | `uint8_t *` | Message. Non-`NULL`. |
| `jsLen` | in | `size_t` | Message length |
| `path` | in | [`const SSFGPath_t *`](ssfgpath.md#ssfgpath-t) | Lookup [path](#notes). Non-`NULL`. |
| `binOut` | out | `uint8_t **` | Array data, in `js`; do not write through it. Non-`NULL`. |
| `binLenOut` | out | `size_t *` | Array length. Non-`NULL`. |

**Returns:** `true` if found; `false` otherwise.

<!-- doccheck: body -->
```c
SSFGPath_t path[SSF_UBJSON_CONFIG_MAX_IN_DEPTH + 1];
/* {"data":[$U#i3, 0x01, 0x02, 0x03]}: typed uint8 array of 3 */
uint8_t ubArr[] = {
    '{',
    'i', 4, 'd','a','t','a',   /* key "data" */
    '[','$','U','#','i', 3,    /* typed array: uint8, count 3 */
    0x01, 0x02, 0x03,          /* raw element bytes */
    '}'
};

uint8_t *ptr;
size_t   len;

memset(path, 0, sizeof(path));
SSF_GPATH_SET_KEY(path[0], "data");
if (SSFUBJsonGetByteArrayPtr(ubArr, sizeof(ubArr), path, &ptr, &len))
{
    /* ptr points into ubArr at 0x01, len == 3 */
}
```

---

<a id="object-array-print-macros"></a>

### [↑](#ssfubjson--ubjson-parsergenerator) [Object / Array Print Macros](#functions)

```c
#define SSFUBJsonPrintObject(js, jsSize, start, end, fnOpt, in) \
        SSFUBJsonPrint(js, jsSize, start, end, fnOpt, in, "{}")
#define SSFUBJsonPrintArray(js, jsSize, start, end, fnOpt, in) \
        SSFUBJsonPrint(js, jsSize, start, end, fnOpt, in, "[]")
```

Write an object or array, calling `fnOpt` to write its contents between the markers.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `js` | in-out | `uint8_t *` | Output buffer. Non-`NULL`. |
| `jsSize` | in | `size_t` | Size of `js` |
| `start` | in | `size_t` | Write offset |
| `end` | out | `size_t *` | New write offset. Non-`NULL`. |
| `fnOpt` | in | [`SSFUBJsonPrintFn_t`](#type-ssfubjsonprintfn-t) | Writes the contents; `NULL` for an empty container |
| `in` | in | `void *` | Passed to `fnOpt`; may be `NULL` |

**Returns:** `true` on success; `false` if `js` is too small or `fnOpt` fails.

```c
bool objFn(uint8_t *js, size_t size, size_t start, size_t *end, void *in)
{
    if (!SSFUBJsonPrintLabel (js, size, start, &start, "msg")) return false;
    if (!SSFUBJsonPrintString(js, size, start, &start, "hello")) return false;
    *end = start;
    return true;
}
```

<!-- doccheck: body -->
```c
bool objFn(uint8_t *js, size_t size, size_t start, size_t *end, void *in);
uint8_t buf[64];
size_t  end;

if (SSFUBJsonPrintObject(buf, sizeof(buf), 0, &end, objFn, NULL))
{
    /* buf[0..end-1] contains {"msg":"hello"} in UBJSON encoding */
}
```

```c
bool arrFn(uint8_t *js, size_t size, size_t start, size_t *end, void *in)
{
    if (!SSFUBJsonPrintInt(js, size, start, &start, 1, false, SSF_UBJSON_TYPE_ERROR)) return false;
    if (!SSFUBJsonPrintInt(js, size, start, &start, 2, false, SSF_UBJSON_TYPE_ERROR)) return false;
    if (!SSFUBJsonPrintInt(js, size, start, &start, 3, false, SSF_UBJSON_TYPE_ERROR)) return false;
    *end = start;
    return true;
}
```

<!-- doccheck: body -->
```c
bool arrFn(uint8_t *js, size_t size, size_t start, size_t *end, void *in);
uint8_t buf[64];
size_t  end;

if (SSFUBJsonPrintArray(buf, sizeof(buf), 0, &end, arrFn, NULL))
{
    /* buf[0..end-1] contains [1,2,3] in UBJSON encoding */
}
```

---

<a id="ssfubjsonprintarrayopt"></a>

### [↑](#ssfubjson--ubjson-parsergenerator) [`bool SSFUBJsonPrintArrayOpt()`](#functions)

```c
bool SSFUBJsonPrintArrayOpt(uint8_t *jsOut, size_t jsSize, size_t start, size_t *endOut,
                            SSFUBJsonPrintFn_t fnOpt, void *ctxOpt, SSFUBJsonType_t atype,
                            size_t alen);
```

Writes an optimized `[$type#count` array; `fnOpt` writes each element without a type marker,
with [`SSFUBJsonPrintInt()`](#ssfubjsonprintint) and `opt` `true`.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `jsOut` | out | `uint8_t *` | Output buffer; written from `start`. Non-`NULL`. |
| `jsSize` | in | `size_t` | Size of `jsOut` |
| `start` | in | `size_t` | Write offset |
| `endOut` | out | `size_t *` | New write offset. Non-`NULL`. |
| `fnOpt` | in | [`SSFUBJsonPrintFn_t`](#type-ssfubjsonprintfn-t) | Writes the elements; `NULL` writes only the header |
| `ctxOpt` | in | `void *` | Passed to `fnOpt`; may be `NULL` |
| `atype` | in | [`SSFUBJsonType_t`](#type-ssfubjsontype-t) | Element type: `SSF_UBJSON_TYPE_NUMBER_INT8`, `_UINT8`, `_INT16`, `_INT32` or `_INT64`; others trap |
| `alen` | in | `size_t` | Elements `fnOpt` writes, `<= 255` |

**Returns:** `true` on success; `false` if `jsOut` is too small or `fnOpt` fails.

```c
bool optFn(uint8_t *js, size_t size, size_t start, size_t *end, void *in)
{
    if (!SSFUBJsonPrintInt(js, size, start, &start, 100, true, SSF_UBJSON_TYPE_NUMBER_INT32)) return false;
    if (!SSFUBJsonPrintInt(js, size, start, &start, 200, true, SSF_UBJSON_TYPE_NUMBER_INT32)) return false;
    if (!SSFUBJsonPrintInt(js, size, start, &start, 300, true, SSF_UBJSON_TYPE_NUMBER_INT32)) return false;
    *end = start;
    return true;
}
```

<!-- doccheck: body -->
```c
bool optFn(uint8_t *js, size_t size, size_t start, size_t *end, void *in);
uint8_t buf[64];
size_t  end;

if (SSFUBJsonPrintArrayOpt(buf, sizeof(buf), 0, &end, optFn, NULL,
                           SSF_UBJSON_TYPE_NUMBER_INT32, 3))
{
    /* buf[0..end) is an optimized int32 array of 3 */
}
```

---

<a id="ssfubjsonprintlabel"></a>

### [↑](#ssfubjson--ubjson-parsergenerator) [`bool SSFUBJsonPrintLabel()`](#functions)

```c
bool SSFUBJsonPrintLabel(uint8_t *jsOut, size_t jsSize, size_t start, size_t *endOut,
                         SSFCStrIn_t labelStr);
```

Writes a member name; call in an object callback just before its value.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `jsOut` | out | `uint8_t *` | Output buffer; written from `start`. Non-`NULL`. |
| `jsSize` | in | `size_t` | Size of `jsOut` |
| `start` | in | `size_t` | Write offset |
| `endOut` | out | `size_t *` | New write offset. Non-`NULL`. |
| `labelStr` | in | `const char *` | Name, 1..255 bytes. Non-`NULL`. |

**Returns:** `true` on success; `false` if the name is empty or too long, or `jsOut` is too small.

```c
bool labelFn(uint8_t *js, size_t size, size_t start, size_t *end, void *in)
{
    if (!SSFUBJsonPrintLabel (js, size, start, &start, "city")) return false;
    if (!SSFUBJsonPrintString(js, size, start, &start, "Denver")) return false;
    *end = start;
    return true;
}
```

<!-- doccheck: body -->
```c
bool labelFn(uint8_t *js, size_t size, size_t start, size_t *end, void *in);
uint8_t buf[64];
size_t  end;
SSFUBJsonPrintObject(buf, sizeof(buf), 0, &end, labelFn, NULL);
/* buf contains {"city":"Denver"} */
```

---

<a id="ssfubjsonprintstring"></a>

### [↑](#ssfubjson--ubjson-parsergenerator) [`bool SSFUBJsonPrintString()`](#functions)

```c
bool SSFUBJsonPrintString(uint8_t *jsOut, size_t jsSize, size_t start, size_t *endOut,
                          SSFCStrIn_t str);
```

Writes a string value.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `jsOut` | out | `uint8_t *` | Output buffer; written from `start`. Non-`NULL`. |
| `jsSize` | in | `size_t` | Size of `jsOut` |
| `start` | in | `size_t` | Write offset |
| `endOut` | out | `size_t *` | New write offset. Non-`NULL`. |
| `str` | in | `const char *` | String, at most 255 bytes. Non-`NULL`. |

**Returns:** `true` on success; `false` if the string is too long or `jsOut` is too small.

```c
bool strFn(uint8_t *js, size_t size, size_t start, size_t *end, void *in)
{
    if (!SSFUBJsonPrintLabel (js, size, start, &start, "status")) return false;
    if (!SSFUBJsonPrintString(js, size, start, &start, "ok")) return false;
    *end = start;
    return true;
}
```

<!-- doccheck: body -->
```c
bool strFn(uint8_t *js, size_t size, size_t start, size_t *end, void *in);
uint8_t buf[64];
size_t  end;
SSFUBJsonPrintObject(buf, sizeof(buf), 0, &end, strFn, NULL);
/* buf contains {"status":"ok"} */
```

---

<a id="ssfubjsonprintint"></a>

### [↑](#ssfubjson--ubjson-parsergenerator) [`bool SSFUBJsonPrintInt()`](#functions)

```c
bool SSFUBJsonPrintInt(uint8_t *jsOut, size_t jsSize, size_t start, size_t *endOut, int64_t value,
                       bool opt, SSFUBJsonType_t optType);
```

Writes an integer in the smallest type that fits, or, for elements of an
[optimized array](#ssfubjsonprintarrayopt), as `optType`.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `jsOut` | out | `uint8_t *` | Output buffer; written from `start`. Non-`NULL`. |
| `jsSize` | in | `size_t` | Size of `jsOut` |
| `start` | in | `size_t` | Write offset |
| `endOut` | out | `size_t *` | New write offset. Non-`NULL`. |
| `value` | in | `int64_t` | Value |
| `opt` | in | `bool` | `true` to use `optType` |
| `optType` | in | [`SSFUBJsonType_t`](#type-ssfubjsontype-t) | With `opt`: an integer type as for `PrintArrayOpt`; else must be `SSF_UBJSON_TYPE_ERROR` (traps otherwise) |

**Returns:** `true` on success; `false` if `value` does not fit `optType` or `jsOut` is too small.

```c
bool intFn(uint8_t *js, size_t size, size_t start, size_t *end, void *in)
{
    if (!SSFUBJsonPrintLabel(js, size, start, &start, "count")) return false;
    if (!SSFUBJsonPrintInt  (js, size, start, &start, 42, false, SSF_UBJSON_TYPE_ERROR)) return false;
    *end = start;
    return true;
}
```

<!-- doccheck: body -->
```c
bool intFn(uint8_t *js, size_t size, size_t start, size_t *end, void *in);
uint8_t buf[64];
size_t  end;
SSFUBJsonPrintObject(buf, sizeof(buf), 0, &end, intFn, NULL);
/* buf contains {"count":42} */
```

---

<a id="ssfubjsonprintfloat-ssfubjsonprintdouble"></a>

### [↑](#ssfubjson--ubjson-parsergenerator) [`bool SSFUBJsonPrintFloat()` / `bool SSFUBJsonPrintDouble()`](#functions)

```c
bool SSFUBJsonPrintFloat(uint8_t *jsOut, size_t jsSize, size_t start, size_t *endOut, float value);
bool SSFUBJsonPrintDouble(uint8_t *jsOut, size_t jsSize, size_t start, size_t *endOut,
                          double value);
```

Write a float32 (`d`) or float64 (`D`) value.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `jsOut` | out | `uint8_t *` | Output buffer; written from `start`. Non-`NULL`. |
| `jsSize` | in | `size_t` | Size of `jsOut` |
| `start` | in | `size_t` | Write offset |
| `endOut` | out | `size_t *` | New write offset. Non-`NULL`. |
| `value` | in | `float` or `double` | Value; not infinity or NaN, which UBJSON writes as null: use [`SSFUBJsonPrintNull`](#booleannull-print-macros) |

**Returns:** `true` on success; `false` if `jsOut` is too small.

```c
bool floatFn(uint8_t *js, size_t size, size_t start, size_t *end, void *in)
{
    if (!SSFUBJsonPrintLabel(js, size, start, &start, "ratio")) return false;
    if (!SSFUBJsonPrintFloat(js, size, start, &start, 0.5f)) return false;
    *end = start;
    return true;
}
```

<!-- doccheck: body -->
```c
bool floatFn(uint8_t *js, size_t size, size_t start, size_t *end, void *in);
uint8_t buf[64];
size_t  end;
SSFUBJsonPrintObject(buf, sizeof(buf), 0, &end, floatFn, NULL);
/* buf contains {"ratio":0.5} as float32 */
```

```c
bool dblFn(uint8_t *js, size_t size, size_t start, size_t *end, void *in)
{
    if (!SSFUBJsonPrintLabel (js, size, start, &start, "pi")) return false;
    if (!SSFUBJsonPrintDouble(js, size, start, &start, 3.14159265358979)) return false;
    *end = start;
    return true;
}
```

<!-- doccheck: body -->
```c
bool dblFn(uint8_t *js, size_t size, size_t start, size_t *end, void *in);
uint8_t buf[64];
size_t  end;
SSFUBJsonPrintObject(buf, sizeof(buf), 0, &end, dblFn, NULL);
/* buf contains {"pi":3.14159265358979} as float64 */
```

---

<a id="booleannull-print-macros"></a>

### [↑](#ssfubjson--ubjson-parsergenerator) [Boolean / Null Print Macros](#functions)

```c
#define SSFUBJsonPrintTrue(js, jsSize, start, end)  SSFUBJsonPrintChar(js, jsSize, start, end, 'T')
#define SSFUBJsonPrintFalse(js, jsSize, start, end) SSFUBJsonPrintChar(js, jsSize, start, end, 'F')
#define SSFUBJsonPrintNull(js, jsSize, start, end)  SSFUBJsonPrintChar(js, jsSize, start, end, 'Z')
```

Write `true` (`T`), `false` (`F`) or `null` (`Z`).

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `js` | in-out | `uint8_t *` | Output buffer. Non-`NULL`. |
| `jsSize` | in | `size_t` | Size of `js` |
| `start` | in | `size_t` | Write offset |
| `end` | out | `size_t *` | New write offset. Non-`NULL`. |

**Returns:** `true` on success; `false` if `js` is too small.

```c
bool trueFn(uint8_t *js, size_t size, size_t start, size_t *end, void *in)
{
    if (!SSFUBJsonPrintLabel(js, size, start, &start, "active")) return false;
    if (!SSFUBJsonPrintTrue (js, size, start, &start)) return false;
    *end = start;
    return true;
}
```

<!-- doccheck: body -->
```c
bool trueFn(uint8_t *js, size_t size, size_t start, size_t *end, void *in);
uint8_t buf[32];
size_t  end;
SSFUBJsonPrintObject(buf, sizeof(buf), 0, &end, trueFn, NULL);
/* buf contains {"active":true} */
```

```c
bool falseFn(uint8_t *js, size_t size, size_t start, size_t *end, void *in)
{
    if (!SSFUBJsonPrintLabel(js, size, start, &start, "enabled")) return false;
    if (!SSFUBJsonPrintFalse(js, size, start, &start)) return false;
    *end = start;
    return true;
}
```

<!-- doccheck: body -->
```c
bool falseFn(uint8_t *js, size_t size, size_t start, size_t *end, void *in);
uint8_t buf[32];
size_t  end;
SSFUBJsonPrintObject(buf, sizeof(buf), 0, &end, falseFn, NULL);
/* buf contains {"enabled":false} */
```

```c
bool nullFn(uint8_t *js, size_t size, size_t start, size_t *end, void *in)
{
    if (!SSFUBJsonPrintLabel(js, size, start, &start, "result")) return false;
    if (!SSFUBJsonPrintNull (js, size, start, &start)) return false;
    *end = start;
    return true;
}
```

<!-- doccheck: body -->
```c
bool nullFn(uint8_t *js, size_t size, size_t start, size_t *end, void *in);
uint8_t buf[32];
size_t  end;
SSFUBJsonPrintObject(buf, sizeof(buf), 0, &end, nullFn, NULL);
/* buf contains {"result":null} */
```

---

<a id="ssfubjsonprinthex"></a>

### [↑](#ssfubjson--ubjson-parsergenerator) [`bool SSFUBJsonPrintHex()`](#functions)

```c
bool SSFUBJsonPrintHex(uint8_t *jsOut, size_t jsSize, size_t start, size_t *endOut,
                       uint8_t *bin, size_t binLen, bool rev);
```

Writes `bin` as an upper-case hex string value.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `jsOut` | out | `uint8_t *` | Output buffer; written from `start`. Non-`NULL`. |
| `jsSize` | in | `size_t` | Size of `jsOut` |
| `start` | in | `size_t` | Write offset |
| `endOut` | out | `size_t *` | New write offset. Non-`NULL`. |
| `bin` | in | `uint8_t *` | Data. Non-`NULL`. |
| `binLen` | in | `size_t` | Data length, `<= 127` |
| `rev` | in | `bool` | `true` to reverse the byte order |

**Returns:** `true` on success; `false` if `jsOut` is too small.

```c
bool hexFn(uint8_t *js, size_t size, size_t start, size_t *end, void *in)
{
    uint8_t key[] = {0xA1, 0xB2, 0xC3};
    if (!SSFUBJsonPrintLabel(js, size, start, &start, "key")) return false;
    if (!SSFUBJsonPrintHex  (js, size, start, &start, key, sizeof(key), false)) return false;
    *end = start;
    return true;
}
```

<!-- doccheck: body -->
```c
bool hexFn(uint8_t *js, size_t size, size_t start, size_t *end, void *in);
uint8_t buf[64];
size_t  end;
SSFUBJsonPrintObject(buf, sizeof(buf), 0, &end, hexFn, NULL);
/* buf contains {"key":"A1B2C3"} */
```

---

<a id="ssfubjsonprintbase64"></a>

### [↑](#ssfubjson--ubjson-parsergenerator) [`bool SSFUBJsonPrintBase64()`](#functions)

```c
bool SSFUBJsonPrintBase64(uint8_t *jsOut, size_t jsSize, size_t start, size_t *endOut,
                          uint8_t *bin, size_t binLen);
```

Writes `bin` as a Base64 string value.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `jsOut` | out | `uint8_t *` | Output buffer; written from `start`. Non-`NULL`. |
| `jsSize` | in | `size_t` | Size of `jsOut` |
| `start` | in | `size_t` | Write offset |
| `endOut` | out | `size_t *` | New write offset. Non-`NULL`. |
| `bin` | in | `uint8_t *` | Data. Non-`NULL`. |
| `binLen` | in | `size_t` | Data length, `<= 189` |

**Returns:** `true` on success; `false` if `jsOut` is too small.

```c
bool b64Fn(uint8_t *js, size_t size, size_t start, size_t *end, void *in)
{
    uint8_t data[] = {'h','e','l','l','o'};
    if (!SSFUBJsonPrintLabel  (js, size, start, &start, "b64")) return false;
    if (!SSFUBJsonPrintBase64 (js, size, start, &start, data, sizeof(data))) return false;
    *end = start;
    return true;
}
```

<!-- doccheck: body -->
```c
bool b64Fn(uint8_t *js, size_t size, size_t start, size_t *end, void *in);
uint8_t buf[64];
size_t  end;
SSFUBJsonPrintObject(buf, sizeof(buf), 0, &end, b64Fn, NULL);
/* buf contains {"b64":"aGVsbG8="} */
```
