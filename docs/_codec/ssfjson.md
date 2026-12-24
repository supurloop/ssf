# ssfjson — JSON Parser/Generator

[SSF](../../README.md) | [Codecs](../../_codec/README.md)

JSON (RFC 8259) parser and generator. The parser re-scans the text on each lookup without
building a DOM; the generator appends into a caller buffer through chained print calls.

[Dependencies](#dependencies) | [Notes](#notes) | [Configuration](#configuration) | [Resources](#resources) | [API Summary](#api-summary) | [Function Reference](#function-reference)

<!-- doccheck: include ssfjson.h -->

<a id="dependencies"></a>

## [↑](#ssfjson--json-parsergenerator) Dependencies

- [`ssfport.h`](../../ssfport.h)
- [`ssfgpath.h`](ssfgpath.md) — lookup paths
- [`ssfutf8.h`](ssfutf8.md) — `\uXXXX` decoding and UTF-8 checks
- [`ssfcrypt.h`](../_crypto/ssfcrypt.md) — wipes the output of a failed Base64 decode
- [`ssfgobj.h`](ssfgobj.md) — only when `SSF_JSON_GOBJ_ENABLE` is `1`

<a id="notes"></a>

## [↑](#ssfjson--json-parsergenerator) Notes

- **Paths:** an array of `SSF_JSON_CONFIG_MAX_IN_DEPTH + 1` [`SSFGPath_t`](ssfgpath.md#ssfgpath-t)
  entries, **zeroed before use**, set with `SSF_GPATH_SET_KEY()` / `SSF_GPATH_SET_INDEX()`; a
  zeroed entry ends it. Start with an index entry for a top-level array.
- **The top level must be an object or array.** A lone scalar such as `123` or `"a"`, valid since
  RFC 8259, is refused.
- **Locale:** reading and writing a `double` uses the C library, so keep `LC_NUMERIC` at its
  default `"C"`. A locale with a decimal comma would write invalid JSON and refuse `1.5`.
- A path that does not match the document's shape finds nothing. Keys are compared with member
  names as written; escapes in names are not decoded.
- Every lookup re-parses from the start: O(n) per call. Input nested deeper than
  `SSF_JSON_CONFIG_MAX_IN_DEPTH` anywhere is invalid, which bounds parser stack.
- **Duplicate keys:** the first occurrence wins (`JSON.parse` and Python take the last). If
  another parser also reads the document, reject duplicates there.
- **Reading strings:** escapes are decoded to UTF-8 (surrogate pairs to one 4-byte character).
  A lone or reversed surrogate or `\u0000` fails the call. A raw control character (below 0x20) makes
  the document invalid; other raw bytes are copied unchecked. An embedded NUL ends the input.
- **Writing strings** (`PrintString`, `PrintLabel`, `PrintCString`): input must be well-formed
  UTF-8 or the call fails. `"` `\` and controls are escaped; non-ASCII is copied, or written as
  `\uXXXX` with [`SSF_JSON_CONFIG_ASCII_OUTPUT`](#configuration) `1`.
- Print functions return `false` if the buffer is too small; the buffer contents are then
  undefined. On `true` a NUL follows the output, except after `PrintString`, `PrintLabel`, `PrintHex`
  and `PrintBase64`: more output must follow, or the caller adds it. `commaOpt` `NULL` writes no comma; otherwise a `,` is written when `*commaOpt` is
  `true`, then `*commaOpt` is set `true`.

<a id="configuration"></a>

## [↑](#ssfjson--json-parsergenerator) Configuration

Options are in [`_opt/ssfjson_opt.h`](../../_opt/ssfjson_opt.h). Out-of-range values of the
three marked ¹ are a `#error`.

| Option | Default | Description |
|--------|---------|-------------|
| `SSF_JSON_CONFIG_MAX_IN_DEPTH`¹ | `10` | Max nesting, `1`–`254`; each `{` or `[` is one level. Each level costs about 220 B of stack. |
| `SSF_JSON_CONFIG_MAX_IN_LEN`¹ | `4095` | Max input length; `1` to `SIZE_MAX / 2` and at most `2^31 - 1`. Costs no RAM. [`ssfawsprov`](../_net/ssfawsprov.md) needs at least `SSF_AWSPROV_CONFIG_RX_SIZE - 1`. |
| `SSF_JSON_CONFIG_ASCII_OUTPUT`¹ | `0` | `1` writes non-ASCII as `\uXXXX` (pairs above U+FFFF), so output is 7-bit ASCII |
| `SSF_JSON_CONFIG_ENABLE_FLOAT_PARSE` | `0` | `1` compiles `SSFJsonGetDouble()` |
| `SSF_JSON_CONFIG_ENABLE_FLOAT_GEN` | `1` | `1` compiles `SSFJsonPrintDouble()` |
| `SSF_JSON_GOBJ_ENABLE` | `1` | `1` compiles the gobj conversions and needs `ssfgobj` |
| `SSF_JSON_GOBJ_CONFIG_MAX_STR_SIZE` | `256` | Max key or string length during gobj conversion |

<a id="resources"></a>

## [↑](#ssfjson--json-parsergenerator) Resources

Cortex-M4, arm-none-eabi-gcc `-Os`; how the ranges are measured: [README](../../README.md#interfaces). Flash counts this module only; the modules under [Dependencies](#dependencies) add their own.

| Flash | Static RAM | Peak Stack | Heap |
|-------|------------|------------|------|
| 4.2–6.2 KB | — | 1.1–3.6 KB | Yes |

- **Peak Stack:** about 220 B per level of `SSF_JSON_CONFIG_MAX_IN_DEPTH` (range measured at 4 to 10). `SSFJsonGObjCreate()` peaks highest: it also holds a `SSF_JSON_GOBJ_CONFIG_MAX_STR_SIZE` buffer.
- **Flash:** the float, ASCII-output and gobj options add about 2 KB together.
- **Heap:** only `SSFJsonGObjCreate()`, one [ssfgobj](ssfgobj.md#resources) node per value: 52 B + label length + 1 + value size, plus allocator overhead per allocation. Typical: 1 to 4 KB for 20 to 60 nodes.

<a id="api-summary"></a>

## [↑](#ssfjson--json-parsergenerator) API Summary

<a id="functions"></a>

### Functions

| Function | Description |
|----------|-------------|
| [`bool SSFJsonIsValid(jsStr)`](#ssfjsonisvalid) | Validate JSON |
| [`SSFJsonType_t SSFJsonGetType(jsStr, path)`](#ssfjsongettype) | Type of the value at a path |
| [`bool SSFJsonGetString(jsStr, path, strOut, strSize, strLenOut)`](#ssfjsongetstring) | Read a string |
| [`bool SSFJsonGetInt(jsStr, path, valueOut)` / `bool SSFJsonGetUInt(jsStr, path, valueOut)`](#ssfjsongetint) | Read an integer |
| [`bool SSFJsonGetDouble(jsStr, path, valueOut)`](#ssfjsongetdouble) | Read a number as `double` |
| [`bool SSFJsonGetHex(jsStr, path, binOut, binSize, binLenOut, rev)`](#ssfjsongethex) | Read a hex string as bytes |
| [`bool SSFJsonGetBase64(jsStr, path, binOut, binSize, binLenOut)`](#ssfjsongetbase64) | Read a Base64 string as bytes |
| [`bool SSFJsonMessage(jsStr, indexInOut, startOut, endOut, pathOpt, depth, jtOut)`](#ssfjsonmessage) | Low-level parse: locate a value |
| [`bool SSFJsonPrintObject(js, jsSize, start, end, fnOpt, in, commaOpt)` / `bool SSFJsonPrintArray(...)`](#ssfjsonprintobject) | Write an object or array |
| [`bool SSFJsonPrintLabel(jsStrOut, jsStrSize, start, endOut, str, commaInOutOpt)`](#ssfjsonprintlabel) | Write a member name |
| [`bool SSFJsonPrintString(jsStrOut, jsStrSize, start, endOut, str, commaInOutOpt)`](#ssfjsonprintstring) | Write a string |
| [`bool SSFJsonPrintInt(jsStrOut, jsStrSize, start, endOut, value, commaInOutOpt)` / `bool SSFJsonPrintUInt(...)`](#ssfjsonprintint) | Write an integer |
| [`bool SSFJsonPrintDouble(jsStrOut, jsStrSize, start, endOut, value, fmt, commaInOutOpt)`](#ssfjsonprintdouble) | Write a `double` |
| [`bool SSFJsonPrintTrue(js, jsSize, start, end, commaOpt)` / `bool SSFJsonPrintFalse(...)` / `bool SSFJsonPrintNull(...)`](#ssfjsonprinttrue) | Write a literal |
| [`bool SSFJsonPrintHex(jsStrOut, jsStrSize, start, endOut, bin, binLen, rev, commaInOutOpt)`](#ssfjsonprinthex) | Write bytes as a hex string |
| [`bool SSFJsonPrintBase64(jsStrOut, jsStrSize, start, endOut, bin, binLen, commaInOutOpt)`](#ssfjsonprintbase64) | Write bytes as a Base64 string |
| [`bool SSFJsonGObjCreate(jsStr, gobjOut, maxChildren)`](#ssfjsongobjcreate) | JSON to gobj tree |
| [`bool SSFJsonGObjPrint(gobj, jsStrOut, jsStrSize, jsStrLenOut)`](#ssfjsongobjprint) | gobj tree to JSON |

### Definitions

| Symbol | Kind | Description |
|--------|------|-------------|
| <a id="ssfjsontype-t"></a>`SSFJsonType_t` | Enum | Value type: `SSF_JSON_TYPE_STRING`, `NUMBER`, `OBJECT`, `ARRAY`, `TRUE`, `FALSE`, `NULL`; `ERROR` if not found |
| <a id="ssfjsonfltfmt-t"></a>`SSFJsonFltFmt_t` | Enum | `double` format: `SSF_JSON_FLT_FMT_PREC_0`–`PREC_9` (`%.0f`–`%.9f`), `STD` (`%f`), `SHORT` (`%g`) |
| <a id="ssfgpath-t"></a>[`SSFGPath_t`](ssfgpath.md#ssfgpath-t) | Struct | Path entry; a path has `SSF_JSON_CONFIG_MAX_IN_DEPTH + 1` of them ([Notes](#notes)) |
| <a id="ssfjsonprintfn-t"></a>`SSFJsonPrintFn_t` | Typedef | `bool (*)(char *jsStrOut, size_t jsStrSize, size_t start, size_t *endOut, void *ctx)`: writes a container body, sets `*endOut`, returns `false` on failure |

<a id="function-reference"></a>

## [↑](#ssfjson--json-parsergenerator) Function Reference

<a id="ssfjsonisvalid"></a>

### [↑](#ssfjson--json-parsergenerator) [`bool SSFJsonIsValid()`](#functions)

```c
bool SSFJsonIsValid(SSFCStrIn_t jsStr);
```

Checks that `jsStr` is well-formed JSON (RFC 8259). Duplicate keys are allowed.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `jsStr` | in | `const char *` | Null-terminated JSON string to validate. Must not be `NULL`. |

**Returns:** `true` if valid.

```c
/* JSON string used in parser examples */
const char *js = "{\"name\":\"alice\",\"age\":30,\"active\":true,"
                 "\"scores\":[10,20,30],"
                 "\"data\":\"deadbeef\",\"b64\":\"AQID\"}";

/* Path array; zero before every use */
SSFGPath_t path[SSF_JSON_CONFIG_MAX_IN_DEPTH + 1];
```

<!-- doccheck: body -->
```c
extern const char *js;   /* the parser examples' JSON string above */
if (SSFJsonIsValid(js))
{
    /* js is well-formed JSON */
}
```

---

<a id="ssfjsongettype"></a>

### [↑](#ssfjson--json-parsergenerator) [`SSFJsonType_t SSFJsonGetType()`](#functions)

```c
SSFJsonType_t SSFJsonGetType(SSFCStrIn_t jsStr, const SSFGPath_t *path);
```

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `jsStr` | in | `const char *` | JSON text, NUL-terminated. Non-`NULL`. |
| `path` | in | [`const SSFGPath_t *`](ssfgpath.md#ssfgpath-t) | [Path](#notes). Non-`NULL`. |

**Returns:** the value's [type](#ssfjsontype-t), or `SSF_JSON_TYPE_ERROR` if not found.

<!-- doccheck: body -->
```c
extern const char *js;   /* the parser examples' JSON string above */
SSFGPath_t path[SSF_JSON_CONFIG_MAX_IN_DEPTH + 1];
SSFJsonType_t jt;

memset(path, 0, sizeof(path));
SSF_GPATH_SET_KEY(path[0], "name");
jt = SSFJsonGetType(js, path);
/* jt == SSF_JSON_TYPE_STRING */

memset(path, 0, sizeof(path));
SSF_GPATH_SET_KEY(path[0], "age");
jt = SSFJsonGetType(js, path);
/* jt == SSF_JSON_TYPE_NUMBER */
```

---

<a id="ssfjsongetstring"></a>

### [↑](#ssfjson--json-parsergenerator) [`bool SSFJsonGetString()`](#functions)

```c
bool SSFJsonGetString(SSFCStrIn_t jsStr, const SSFGPath_t *path, SSFCStrOut_t strOut,
                      size_t strSize, size_t *strLenOut);
```

Copies the string at `path`, unescaped and without quotes, to `strOut` with a NUL.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `jsStr` | in | `const char *` | JSON text, NUL-terminated. Non-`NULL`. |
| `path` | in | [`const SSFGPath_t *`](ssfgpath.md#ssfgpath-t) | [Path](#notes). Non-`NULL`. |
| `strOut` | out | `char *` | String. Non-`NULL`. |
| `strSize` | in | `size_t` | Size of `strOut`. `> 0`. |
| `strLenOut` | out | `size_t *` | Length without the NUL. May be `NULL`. |

**Returns:** `true` on success; `false` if not found, not a string, a [bad escape](#notes), or
it does not fit. On `false`, `strOut` may hold a partial, unterminated result.

<!-- doccheck: body -->
```c
extern const char *js;   /* the parser examples' JSON string above */
SSFGPath_t path[SSF_JSON_CONFIG_MAX_IN_DEPTH + 1];
char   out[32];
size_t outLen;

memset(path, 0, sizeof(path));
SSF_GPATH_SET_KEY(path[0], "name");
if (SSFJsonGetString(js, path, out, sizeof(out), &outLen))
{
    /* out == "alice", outLen == 5 */
}
```

---

<a id="ssfjsongetint"></a>

### [↑](#ssfjson--json-parsergenerator) [`bool SSFJsonGetInt()` / `bool SSFJsonGetUInt()`](#functions)

```c
bool SSFJsonGetInt(SSFCStrIn_t jsStr, const SSFGPath_t *path, int64_t *valueOut);
bool SSFJsonGetUInt(SSFCStrIn_t jsStr, const SSFGPath_t *path, uint64_t *valueOut);
```

Reads the number at `path` as a 64-bit integer. A fraction is cut off (`2.7` gives 2), or rounded
(3) with `SSF_JSON_CONFIG_ENABLE_FLOAT_PARSE` `1`. `-0` is refused as unsigned.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `jsStr` | in | `const char *` | JSON text, NUL-terminated. Non-`NULL`. |
| `path` | in | [`const SSFGPath_t *`](ssfgpath.md#ssfgpath-t) | [Path](#notes). Non-`NULL`. |
| `valueOut` | out | `int64_t *` or `uint64_t *` | Value. Non-`NULL`. |

**Returns:** `true` on success; `false` if not found, not a number, or out of range.

<!-- doccheck: body -->
```c
extern const char *js;   /* the parser examples' JSON string above */
SSFGPath_t path[SSF_JSON_CONFIG_MAX_IN_DEPTH + 1];
int64_t  si;
uint64_t ui;
size_t   idx;

memset(path, 0, sizeof(path));
SSF_GPATH_SET_KEY(path[0], "age");
if (SSFJsonGetInt(js, path, &si))
{
    /* si == 30 */
}

/* Iterate array elements by index */
memset(path, 0, sizeof(path));
SSF_GPATH_SET_KEY(path[0], "scores");
SSF_GPATH_SET_INDEX(path[1], &idx);
for (idx = 0;; idx++)
{
    if (!SSFJsonGetUInt(js, path, &ui)) break;
    /* idx==0: ui==10, idx==1: ui==20, idx==2: ui==30 */
}
```

---

<a id="ssfjsongetdouble"></a>

### [↑](#ssfjson--json-parsergenerator) [`bool SSFJsonGetDouble()`](#functions)

```c
/* Requires SSF_JSON_CONFIG_ENABLE_FLOAT_PARSE == 1 */
bool SSFJsonGetDouble(SSFCStrIn_t jsStr, const SSFGPath_t *path, double *valueOut);
```

Reads the number at `path` as a `double`. Needs `SSF_JSON_CONFIG_ENABLE_FLOAT_PARSE` `1`. A number
too large for a `double`, such as `1e400`, returns `true` with infinity.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `jsStr` | in | `const char *` | JSON text, NUL-terminated. Non-`NULL`. |
| `path` | in | [`const SSFGPath_t *`](ssfgpath.md#ssfgpath-t) | [Path](#notes). Non-`NULL`. |
| `valueOut` | out | `double *` | Value. Non-`NULL`. |

**Returns:** `true` on success; `false` if not found or not a number.

<!-- doccheck: skip requires SSF_JSON_CONFIG_ENABLE_FLOAT_PARSE == 1, off in the default build -->
```c
/* Requires SSF_JSON_CONFIG_ENABLE_FLOAT_PARSE == 1 */
const char *jsf = "{\"pi\":3.14159}";
double d;

memset(path, 0, sizeof(path));
SSF_GPATH_SET_KEY(path[0], "pi");
if (SSFJsonGetDouble(jsf, path, &d))
{
    /* d == 3.14159 */
}
```

---

<a id="ssfjsongethex"></a>

### [↑](#ssfjson--json-parsergenerator) [`bool SSFJsonGetHex()`](#functions)

```c
bool SSFJsonGetHex(SSFCStrIn_t jsStr, const SSFGPath_t *path, uint8_t *binOut, size_t binSize,
                   size_t *binLenOut, bool rev);
```

Decodes the hex string at `path` to bytes.

Escapes are not decoded: a hex digit never needs one, and a string with one is refused.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `jsStr` | in | `const char *` | JSON text, NUL-terminated. Non-`NULL`. |
| `path` | in | [`const SSFGPath_t *`](ssfgpath.md#ssfgpath-t) | [Path](#notes). Non-`NULL`. |
| `binOut` | out | `uint8_t *` | Decoded bytes. Non-`NULL`. |
| `binSize` | in | `size_t` | Size of `binOut` |
| `binLenOut` | out | `size_t *` | Bytes decoded. Non-`NULL`. |
| `rev` | in | `bool` | `true` reverses the byte order |

**Returns:** `true` on success; `false` if not found, not valid hex, or it does not fit.
`*binLenOut` is `0` for a string that does not decode, and unchanged if no string was found.

<!-- doccheck: body -->
```c
extern const char *js;   /* the parser examples' JSON string above */
SSFGPath_t path[SSF_JSON_CONFIG_MAX_IN_DEPTH + 1];
uint8_t bin[8];
size_t  binLen;

memset(path, 0, sizeof(path));
SSF_GPATH_SET_KEY(path[0], "data");
if (SSFJsonGetHex(js, path, bin, sizeof(bin), &binLen, false))
{
    /* binLen == 4, bin[0..3] == {0xde, 0xad, 0xbe, 0xef} */
}
```

---

<a id="ssfjsongetbase64"></a>

### [↑](#ssfjson--json-parsergenerator) [`bool SSFJsonGetBase64()`](#functions)

```c
bool SSFJsonGetBase64(SSFCStrIn_t jsStr, const SSFGPath_t *path, uint8_t *binOut, size_t binSize,
                      size_t *binLenOut);
```

Decodes the Base64 string at `path` to bytes.

Escapes are decoded first (some encoders write `/` as `\/`, `+` as `\u002B` or `=` as `\u003d`).

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `jsStr` | in | `const char *` | JSON text, NUL-terminated. Non-`NULL`. |
| `path` | in | [`const SSFGPath_t *`](ssfgpath.md#ssfgpath-t) | [Path](#notes). Non-`NULL`. |
| `binOut` | out | `uint8_t *` | Decoded bytes. Non-`NULL`. |
| `binSize` | in | `size_t` | Size of `binOut` |
| `binLenOut` | out | `size_t *` | Bytes decoded. Non-`NULL`. |

**Returns:** `true` on success; `false` if not found, not valid Base64, or it does not fit.
On failure `*binLenOut` is `0` and any bytes already decoded are wiped.

<!-- doccheck: body -->
```c
extern const char *js;   /* the parser examples' JSON string above */
SSFGPath_t path[SSF_JSON_CONFIG_MAX_IN_DEPTH + 1];
uint8_t bin[8];
size_t  binLen;

memset(path, 0, sizeof(path));
SSF_GPATH_SET_KEY(path[0], "b64");
if (SSFJsonGetBase64(js, path, bin, sizeof(bin), &binLen))
{
    /* binLen == 3, bin[0..2] == {0x01, 0x02, 0x03} */
}
```

---

<a id="ssfjsonmessage"></a>

### [↑](#ssfjson--json-parsergenerator) [`bool SSFJsonMessage()`](#functions)

```c
bool SSFJsonMessage(SSFCStrIn_t jsStr, size_t *indexInOut, size_t *startOut, size_t *endOut,
                    const SSFGPath_t *pathOpt, uint8_t depth, SSFJsonType_t *jtOut);
```

The parser behind the `SSFJsonGet*` functions: parses all of `jsStr` and reports the offsets
and type of the value `pathOpt` selects.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `jsStr` | in | `const char *` | JSON text, NUL-terminated. Non-`NULL`. |
| `indexInOut` | in-out | `size_t *` | Parse offset; set to `0`. Non-`NULL`. |
| `startOut` | out | `size_t *` | Offset of the value's first character. Non-`NULL`. |
| `endOut` | out | `size_t *` | Offset of its last character (inclusive). Non-`NULL`. |
| `pathOpt` | in | [`const SSFGPath_t *`](ssfgpath.md#ssfgpath-t) | [Path](#notes), or `NULL` to only validate (outputs then unspecified) |
| `depth` | in | `uint8_t` | `0` |
| `jtOut` | out | [`SSFJsonType_t *`](#ssfjsontype-t) | Value type. Non-`NULL`. |

**Returns:** `true` if `jsStr` is valid JSON. That does not mean the path matched: `*jtOut` is
`SSF_JSON_TYPE_ERROR` (and `*startOut`, `*endOut` unspecified) if it did not.

<!-- doccheck: body -->
```c
extern const char *js;   /* the parser examples' JSON string above */
SSFGPath_t path[SSF_JSON_CONFIG_MAX_IN_DEPTH + 1];
size_t        index = 0;
size_t        start, end;
SSFJsonType_t jt;

memset(path, 0, sizeof(path));
SSF_GPATH_SET_KEY(path[0], "name");
if (SSFJsonMessage(js, &index, &start, &end, path, 0, &jt) && (jt != SSF_JSON_TYPE_ERROR))
{
    /* jt == SSF_JSON_TYPE_STRING */
    /* js[start..end] == "\"alice\"" (with surrounding quotes; end is inclusive) */
}
```

---

<a id="ssfjsonprintobject"></a>

### [↑](#ssfjson--json-parsergenerator) [`bool SSFJsonPrintObject()` / `bool SSFJsonPrintArray()`](#functions)

```c
#define SSFJsonPrintObject(js, jsSize, start, end, fnOpt, in, commaOpt) \
        SSFJsonPrint(js, jsSize, start, end, fnOpt, in, "{}", commaOpt)
#define SSFJsonPrintArray(js, jsSize, start, end, fnOpt, in, commaOpt) \
        SSFJsonPrint(js, jsSize, start, end, fnOpt, in, "[]", commaOpt)
```

Writes `{` or `[`, calls `fnOpt` for the body, then writes the closing bracket and a NUL.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `js` | in-out | `char *` | Output buffer. Non-`NULL`. |
| `jsSize` | in | `size_t` | Size of `js` |
| `start` | in | `size_t` | Write offset |
| `end` | out | `size_t *` | New write offset: the NUL written after the bracket. Non-`NULL`. |
| `fnOpt` | in | [`SSFJsonPrintFn_t`](#ssfjsonprintfn-t) | Body writer; `NULL` for an empty body |
| `in` | in | `void *` | Passed to `fnOpt`. May be `NULL`. |
| `commaOpt` | in-out | `bool *` | [Comma control](#notes); may be `NULL` |

**Returns:** `true` on success; `false` if `fnOpt` fails or the buffer is too small.

<!-- doccheck: body -->
```c
bool ObjFn(char *js, size_t size, size_t start, size_t *end, void *in)
{
    bool comma = false;
    if (!SSFJsonPrintLabel(js, size, start, &start, "x", &comma)) return false;
    if (!SSFJsonPrintInt(  js, size, start, &start, 1,   NULL))   return false;
    if (!SSFJsonPrintLabel(js, size, start, &start, "y", &comma)) return false;
    if (!SSFJsonPrintInt(  js, size, start, &start, 2,   NULL))   return false;
    *end = start;
    return true;
}

bool ArrFn(char *js, size_t size, size_t start, size_t *end, void *in)
{
    bool comma = false;
    if (!SSFJsonPrintInt(js, size, start, &start, 10, &comma)) return false;
    if (!SSFJsonPrintInt(js, size, start, &start, 20, &comma)) return false;
    if (!SSFJsonPrintInt(js, size, start, &start, 30, &comma)) return false;
    *end = start;
    return true;
}

char   out[64];
size_t end;

if (SSFJsonPrintObject(out, sizeof(out), 0, &end, ObjFn, NULL, NULL))
{
    /* out == "{\"x\":1,\"y\":2}" */
}

if (SSFJsonPrintArray(out, sizeof(out), 0, &end, ArrFn, NULL, NULL))
{
    /* out == "[10,20,30]" */
}
```

---

<a id="ssfjsonprintlabel"></a>

### [↑](#ssfjson--json-parsergenerator) [`bool SSFJsonPrintLabel()`](#functions)

```c
bool SSFJsonPrintLabel(SSFCStrOut_t jsStrOut, size_t jsStrSize, size_t start, size_t *endOut,
                       SSFCStrIn_t str, bool *commaInOutOpt);
```

Writes a member name and `:`, escaped as a [string](#notes).

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `jsStrOut` | out | `char *` | Output buffer; written from `start`. Non-`NULL`. |
| `jsStrSize` | in | `size_t` | Size of `jsStrOut` |
| `start` | in | `size_t` | Write offset |
| `endOut` | out | `size_t *` | New write offset. Non-`NULL`. |
| `str` | in | `const char *` | UTF-8 name. Non-`NULL`. |
| `commaInOutOpt` | in-out | `bool *` | [Comma control](#notes); may be `NULL` |

**Returns:** `true` on success; `false` if the buffer is too small or `str` is not UTF-8.

<!-- doccheck: body -->
```c
bool PrintFn(char *js, size_t size, size_t start, size_t *end, void *in)
{
    bool comma = false;
    if (!SSFJsonPrintLabel(js, size, start, &start, "count", &comma)) return false;
    if (!SSFJsonPrintUInt( js, size, start, &start, 42u,     NULL))   return false;
    *end = start;
    return true;
}

char   out[64];
size_t end;

if (SSFJsonPrintObject(out, sizeof(out), 0, &end, PrintFn, NULL, NULL))
{
    /* out == "{\"count\":42}" */
}
```

---

<a id="ssfjsonprintstring"></a>

### [↑](#ssfjson--json-parsergenerator) [`bool SSFJsonPrintString()`](#functions)

```c
bool SSFJsonPrintString(SSFCStrOut_t jsStrOut, size_t jsStrSize, size_t start, size_t *endOut,
                        SSFCStrIn_t str, bool *commaInOutOpt);
```

Writes a quoted string, escaped as in [Notes](#notes).

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `jsStrOut` | out | `char *` | Output buffer; written from `start`. Non-`NULL`. |
| `jsStrSize` | in | `size_t` | Size of `jsStrOut` |
| `start` | in | `size_t` | Write offset |
| `endOut` | out | `size_t *` | New write offset. Non-`NULL`. |
| `str` | in | `const char *` | UTF-8 text. Non-`NULL`. |
| `commaInOutOpt` | in-out | `bool *` | [Comma control](#notes); may be `NULL` |

**Returns:** `true` on success; `false` if the buffer is too small or `str` is not UTF-8.

<!-- doccheck: body -->
```c
bool PrintFn(char *js, size_t size, size_t start, size_t *end, void *in)
{
    bool comma = false;
    if (!SSFJsonPrintLabel( js, size, start, &start, "greeting", &comma)) return false;
    if (!SSFJsonPrintString(js, size, start, &start, "hello",    NULL))   return false;
    *end = start;
    return true;
}

char   out[64];
size_t end;

if (SSFJsonPrintObject(out, sizeof(out), 0, &end, PrintFn, NULL, NULL))
{
    /* out == "{\"greeting\":\"hello\"}" */
}
```

---

<a id="ssfjsonprintint"></a>

### [↑](#ssfjson--json-parsergenerator) [`bool SSFJsonPrintInt()` / `bool SSFJsonPrintUInt()`](#functions)

```c
bool SSFJsonPrintInt(SSFCStrOut_t jsStrOut, size_t jsStrSize, size_t start, size_t *endOut,
                     int64_t value, bool *commaInOutOpt);
bool SSFJsonPrintUInt(SSFCStrOut_t jsStrOut, size_t jsStrSize, size_t start, size_t *endOut,
                      uint64_t value, bool *commaInOutOpt);
```

Writes an integer.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `jsStrOut` | out | `char *` | Output buffer; written from `start`. Non-`NULL`. |
| `jsStrSize` | in | `size_t` | Size of `jsStrOut` |
| `start` | in | `size_t` | Write offset |
| `endOut` | out | `size_t *` | New write offset. Non-`NULL`. |
| `value` | in | `int64_t` or `uint64_t` | Value |
| `commaInOutOpt` | in-out | `bool *` | [Comma control](#notes); may be `NULL` |

**Returns:** `true` if the value was appended; `false` if the buffer is too small.

<!-- doccheck: body -->
```c
bool PrintFn(char *js, size_t size, size_t start, size_t *end, void *in)
{
    bool comma = false;
    if (!SSFJsonPrintLabel(js, size, start, &start, "signed",   &comma)) return false;
    if (!SSFJsonPrintInt(  js, size, start, &start, -42,        NULL))   return false;
    if (!SSFJsonPrintLabel(js, size, start, &start, "unsigned", &comma)) return false;
    if (!SSFJsonPrintUInt( js, size, start, &start, 255u,       NULL))   return false;
    *end = start;
    return true;
}

char   out[64];
size_t end;

if (SSFJsonPrintObject(out, sizeof(out), 0, &end, PrintFn, NULL, NULL))
{
    /* out == "{\"signed\":-42,\"unsigned\":255}" */
}
```

---

<a id="ssfjsonprintdouble"></a>

### [↑](#ssfjson--json-parsergenerator) [`bool SSFJsonPrintDouble()`](#functions)

```c
/* Requires SSF_JSON_CONFIG_ENABLE_FLOAT_GEN == 1 */
bool SSFJsonPrintDouble(SSFCStrOut_t jsStrOut, size_t jsStrSize, size_t start, size_t *endOut,
                        double value, SSFJsonFltFmt_t fmt, bool *commaInOutOpt);
```

Writes a `double`. Needs `SSF_JSON_CONFIG_ENABLE_FLOAT_GEN` `1`.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `jsStrOut` | out | `char *` | Output buffer; written from `start`. Non-`NULL`. |
| `jsStrSize` | in | `size_t` | Size of `jsStrOut` |
| `start` | in | `size_t` | Write offset |
| `endOut` | out | `size_t *` | New write offset. Non-`NULL`. |
| `value` | in | `double` | Value |
| `fmt` | in | [`SSFJsonFltFmt_t`](#ssfjsonfltfmt-t) | [Format](#ssfjsonfltfmt-t) |
| `commaInOutOpt` | in-out | `bool *` | [Comma control](#notes); may be `NULL` |

**Returns:** `true` if the value was appended; `false` if the buffer is too small, or `value` is NaN
or infinite.

<!-- doccheck: body -->
```c
/* Requires SSF_JSON_CONFIG_ENABLE_FLOAT_GEN == 1 */
bool PrintFn(char *js, size_t size, size_t start, size_t *end, void *in)
{
    bool comma = false;
    if (!SSFJsonPrintLabel( js, size, start, &start, "pi", &comma)) return false;
    if (!SSFJsonPrintDouble(js, size, start, &start, 3.14159,
                            SSF_JSON_FLT_FMT_PREC_2, NULL)) return false;
    *end = start;
    return true;
}

char   out[64];
size_t end;

if (SSFJsonPrintObject(out, sizeof(out), 0, &end, PrintFn, NULL, NULL))
{
    /* out == "{\"pi\":3.14}" */
}
```

---

<a id="ssfjsonprinttrue"></a>

### [↑](#ssfjson--json-parsergenerator) [`bool SSFJsonPrintTrue()` / `bool SSFJsonPrintFalse()` / `bool SSFJsonPrintNull()`](#functions)

```c
#define SSFJsonPrintTrue(js, jsSize, start, end, commaOpt)  \
        SSFJsonPrintCString(js, jsSize, start, end, "true", commaOpt)
#define SSFJsonPrintFalse(js, jsSize, start, end, commaOpt) \
        SSFJsonPrintCString(js, jsSize, start, end, "false", commaOpt)
#define SSFJsonPrintNull(js, jsSize, start, end, commaOpt)  \
        SSFJsonPrintCString(js, jsSize, start, end, "null", commaOpt)
```

Write `true`, `false` or `null`.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `js` | in-out | `char *` | Output buffer. Non-`NULL`. |
| `jsSize` | in | `size_t` | Size of `js` |
| `start` | in | `size_t` | Write offset |
| `end` | out | `size_t *` | New write offset. Non-`NULL`. |
| `commaOpt` | in-out | `bool *` | [Comma control](#notes); may be `NULL` |

**Returns:** `true` on success; `false` if the buffer is too small.

<!-- doccheck: body -->
```c
bool PrintFn(char *js, size_t size, size_t start, size_t *end, void *in)
{
    bool comma = false;
    if (!SSFJsonPrintLabel(js, size, start, &start, "t", &comma)) return false;
    if (!SSFJsonPrintTrue( js, size, start, &start,      NULL))   return false;
    if (!SSFJsonPrintLabel(js, size, start, &start, "f", &comma)) return false;
    if (!SSFJsonPrintFalse(js, size, start, &start,      NULL))   return false;
    if (!SSFJsonPrintLabel(js, size, start, &start, "n", &comma)) return false;
    if (!SSFJsonPrintNull( js, size, start, &start,      NULL))   return false;
    *end = start;
    return true;
}

char   out[64];
size_t end;

if (SSFJsonPrintObject(out, sizeof(out), 0, &end, PrintFn, NULL, NULL))
{
    /* out == "{\"t\":true,\"f\":false,\"n\":null}" */
}
```

---

<a id="ssfjsonprinthex"></a>

### [↑](#ssfjson--json-parsergenerator) [`bool SSFJsonPrintHex()`](#functions)

```c
bool SSFJsonPrintHex(SSFCStrOut_t jsStrOut, size_t jsStrSize, size_t start, size_t *endOut,
                     const uint8_t *bin, size_t binLen, bool rev, bool *commaInOutOpt);
```

Writes `bin` as a quoted upper-case hex string.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `jsStrOut` | out | `char *` | Output buffer; written from `start`. Non-`NULL`. |
| `jsStrSize` | in | `size_t` | Size of `jsStrOut` |
| `start` | in | `size_t` | Write offset |
| `endOut` | out | `size_t *` | New write offset. Non-`NULL`. |
| `bin` | in | `const uint8_t *` | Bytes. Non-`NULL`. |
| `binLen` | in | `size_t` | Byte count |
| `rev` | in | `bool` | `true` writes the bytes in reverse order |
| `commaInOutOpt` | in-out | `bool *` | [Comma control](#notes); may be `NULL` |

**Returns:** `true` on success; `false` if the buffer is too small.

<!-- doccheck: body -->
```c
bool PrintFn(char *js, size_t size, size_t start, size_t *end, void *in)
{
    bool          comma = false;
    const uint8_t bin[] = {0xdeu, 0xadu, 0xbeu, 0xefu};
    if (!SSFJsonPrintLabel(js, size, start, &start, "data", &comma)) return false;
    if (!SSFJsonPrintHex(  js, size, start, &start, bin, sizeof(bin), false, NULL)) return false;
    *end = start;
    return true;
}

char   out[64];
size_t end;

if (SSFJsonPrintObject(out, sizeof(out), 0, &end, PrintFn, NULL, NULL))
{
    /* out == "{\"data\":\"DEADBEEF\"}" */
}
```

---

<a id="ssfjsonprintbase64"></a>

### [↑](#ssfjson--json-parsergenerator) [`bool SSFJsonPrintBase64()`](#functions)

```c
bool SSFJsonPrintBase64(SSFCStrOut_t jsStrOut, size_t jsStrSize, size_t start, size_t *endOut,
                        const uint8_t *bin, size_t binLen, bool *commaInOutOpt);
```

Writes `bin` as a quoted Base64 string.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `jsStrOut` | out | `char *` | Output buffer; written from `start`. Non-`NULL`. |
| `jsStrSize` | in | `size_t` | Size of `jsStrOut` |
| `start` | in | `size_t` | Write offset |
| `endOut` | out | `size_t *` | New write offset. Non-`NULL`. |
| `bin` | in | `const uint8_t *` | Bytes. Non-`NULL`. |
| `binLen` | in | `size_t` | Byte count |
| `commaInOutOpt` | in-out | `bool *` | [Comma control](#notes); may be `NULL` |

**Returns:** `true` on success; `false` if the buffer is too small.

<!-- doccheck: body -->
```c
bool PrintFn(char *js, size_t size, size_t start, size_t *end, void *in)
{
    bool          comma = false;
    const uint8_t bin[] = {0x01u, 0x02u, 0x03u};
    if (!SSFJsonPrintLabel(  js, size, start, &start, "b64", &comma)) return false;
    if (!SSFJsonPrintBase64( js, size, start, &start, bin, sizeof(bin), NULL)) return false;
    *end = start;
    return true;
}

char   out[64];
size_t end;

if (SSFJsonPrintObject(out, sizeof(out), 0, &end, PrintFn, NULL, NULL))
{
    /* out == "{\"b64\":\"AQID\"}" */
}
```

---

<a id="ssfjsongobjcreate"></a>

### [↑](#ssfjson--json-parsergenerator) [`bool SSFJsonGObjCreate()`](#functions)

```c
bool SSFJsonGObjCreate(SSFCStrIn_t jsStr, SSFGObj_t **gobjOut, uint16_t maxChildren);
```

Validates `jsStr` and builds a heap [gobj](ssfgobj.md) tree from it; free it with
`SSFGObjDeInit()`. Needs `SSF_JSON_GOBJ_ENABLE` `1`.

| JSON type | gobj type |
|-----------|-----------|
| `"string"` | `SSF_OBJ_TYPE_STR` |
| integer number | `SSF_OBJ_TYPE_INT` (signed) or `SSF_OBJ_TYPE_UINT` (unsigned overflow) |
| floating-point number | `SSF_OBJ_TYPE_FLOAT` (requires `SSF_JSON_CONFIG_ENABLE_FLOAT_PARSE == 1`) |
| `true` / `false` | `SSF_OBJ_TYPE_BOOL` |
| `null` | `SSF_OBJ_TYPE_NULL` |
| `{ ... }` | `SSF_OBJ_TYPE_OBJECT` with labeled children |
| `[ ... ]` | `SSF_OBJ_TYPE_ARRAY` with ordered children |

Strings and keys are unescaped as for [`SSFJsonGetString()`](#ssfjsongetstring). A number may have
any length; one too large for a `double` becomes infinity, which
[`SSFJsonGObjPrint()`](#ssfjsongobjprint) refuses.

**Depth:** a value may sit inside as many containers as the parser accepts
(`SSF_JSON_CONFIG_MAX_IN_DEPTH`), and inside at most `SSF_GOBJ_CONFIG_MAX_IN_DEPTH - 1`
([gobj option](ssfgobj.md#opt-gobj-max-depth)). With the defaults (`10`, `4`)
`{"a":{"b":{"c":1}}}` converts but one level more does not, though it is valid JSON. Every
valid document converts when `SSF_GOBJ_CONFIG_MAX_IN_DEPTH` is above
`SSF_JSON_CONFIG_MAX_IN_DEPTH`.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `jsStr` | in | `const char *` | Null-terminated JSON string to parse. Must not be `NULL`. |
| `gobjOut` | out | `SSFGObj_t **` | New tree root. Non-`NULL`. |
| `maxChildren` | in | `uint16_t` | Max children per object or array |

**Returns:** `true` on success; `false` if the JSON is invalid, allocation fails, a key or
string exceeds `SSF_JSON_GOBJ_CONFIG_MAX_STR_SIZE`, a container has more than `maxChildren`,
nesting is too deep, or, with `SSF_JSON_CONFIG_ENABLE_FLOAT_PARSE` `0`, a number is not a 64-bit
integer.

<!-- doccheck: body -->
```c
const char *js = "{\"name\":\"alice\",\"age\":30,\"active\":true}";
SSFGObj_t *gobj = NULL;

if (SSFJsonGObjCreate(js, &gobj, 8))
{
    SSFGObj_t *parent = NULL;
    SSFGObj_t *child = NULL;
    SSFGPath_t path[SSF_GOBJ_CONFIG_MAX_IN_DEPTH + 1];
    char name[32];
    int64_t age;
    bool active;

    memset(path, 0, sizeof(path));
    SSF_GPATH_SET_KEY(path[0], "name");
    SSFGObjFindPath(gobj, path, &parent, &child);
    SSFGObjGetString(child, name, sizeof(name));
    /* name == "alice" */

    memset(path, 0, sizeof(path));
    SSF_GPATH_SET_KEY(path[0], "age");
    parent = NULL; child = NULL;
    SSFGObjFindPath(gobj, path, &parent, &child);
    SSFGObjGetInt(child, &age);
    /* age == 30 */

    memset(path, 0, sizeof(path));
    SSF_GPATH_SET_KEY(path[0], "active");
    parent = NULL; child = NULL;
    SSFGObjFindPath(gobj, path, &parent, &child);
    SSFGObjGetBool(child, &active);
    /* active == true */

    SSFGObjDeInit(&gobj);
}
```

---

<a id="ssfjsongobjprint"></a>

### [↑](#ssfjson--json-parsergenerator) [`bool SSFJsonGObjPrint()`](#functions)

```c
bool SSFJsonGObjPrint(SSFGObj_t *gobj, SSFCStrOut_t jsStrOut, size_t jsStrSize, size_t *jsStrLenOut);
```

Writes a gobj tree as NUL-terminated JSON. Needs `SSF_JSON_GOBJ_ENABLE` `1`.

| gobj type | JSON output |
|-----------|-------------|
| `SSF_OBJ_TYPE_STR` | `"string"` (escaped) |
| `SSF_OBJ_TYPE_INT` | signed integer |
| `SSF_OBJ_TYPE_UINT` | unsigned integer |
| `SSF_OBJ_TYPE_BOOL` | `true` or `false` |
| `SSF_OBJ_TYPE_NULL` | `null` |
| `SSF_OBJ_TYPE_FLOAT` | number in `%f` format (needs `SSF_JSON_CONFIG_ENABLE_FLOAT_GEN` `1`) |
| `SSF_OBJ_TYPE_OBJECT` | `{ ... }` with labeled children as `"key":value` pairs |
| `SSF_OBJ_TYPE_ARRAY` | `[ ... ]` with ordered children |

`SSF_OBJ_TYPE_BIN` and `SSF_OBJ_TYPE_NONE` fail the call.

**Floats lose precision:** `%f` writes six digits after the point, so `0.123456789` prints as
`0.123457` and `0.0000001` as `0.000000`, and never an exponent, so `1e300` takes 308 characters. To
choose the format, print with [`SSFJsonPrintDouble()`](#ssfjsonprintdouble).

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `gobj` | in | `SSFGObj_t *` | Tree root. Non-`NULL`. |
| `jsStrOut` | out | `char *` | JSON. Non-`NULL`. |
| `jsStrSize` | in | `size_t` | Size of `jsStrOut`, the NUL included. `> 0`. |
| `jsStrLenOut` | out | `size_t *` | Length without the NUL. Non-`NULL`. |

**Returns:** `true` on success; `false` if the buffer is too small for the JSON and its NUL, a
node has an unsupported type, a string or label exceeds `SSF_JSON_GOBJ_CONFIG_MAX_STR_SIZE` or is not
UTF-8, a member of an object has no label, or a float is infinite or NaN. Depth is not checked: a tree
of more than `SSF_JSON_CONFIG_MAX_IN_DEPTH` containers prints JSON this parser refuses.

<!-- doccheck: body -->
```c
SSFGObj_t *root = NULL;
SSFGObj_t *child = NULL;

SSFGObjInit(&root, 8);
SSFGObjSetObject(root);

SSFGObjInit(&child, 0);
SSFGObjSetLabel(child, "name");
SSFGObjSetString(child, "alice");
SSFGObjInsertChild(root, child);

child = NULL;
SSFGObjInit(&child, 0);
SSFGObjSetLabel(child, "age");
SSFGObjSetInt(child, 30);
SSFGObjInsertChild(root, child);

char buf[128];
size_t len;

if (SSFJsonGObjPrint(root, buf, sizeof(buf), &len))
{
    /* buf == "{\"name\":\"alice\",\"age\":30}" */
    /* len == 23 */
}

SSFGObjDeInit(&root);
```


