# ssfmatch — Pattern Matching

[SSF](../../README.md) | [Codecs](../../_codec/README.md)

Case-insensitive ASCII compare, a `*`/`?` glob subset, and URI path templates with `{param}`
extraction, over null-terminated strings, without allocation.

[Dependencies](#dependencies) | [Notes](#notes) | [Configuration](#configuration) | [Resources](#resources) | [API Summary](#api-summary) | [Function Reference](#function-reference)

<!-- doccheck: include ssfmatch.h -->

<a id="dependencies"></a>

## [↑](#ssfmatch--pattern-matching) Dependencies

- [`ssfport.h`](../../ssfport.h)
- [`ssfstr`](ssfstr.md) — `SSFStrCharToLower()` for ASCII case folding

<a id="notes"></a>

## [↑](#ssfmatch--pattern-matching) Notes

- All string arguments must be non-`NULL`; `NULL` traps.
- Case folding is ASCII `A`–`Z` only: right for HTTP field names and DNS labels, wrong for
  user-visible text.

**Glob** ([`SSFMatchGlob()`](#ssfmatchglob), [`SSFMatchGlobI()`](#ssfmatchglobi)):

- Only `*` (any bytes, including none) and `?` (one byte) from POSIX.1-2017 §2.13; no `[...]`,
  no `\` escapes. Every other character is literal.
- Works on bytes: `?` does not match `é` (`C3 A9`), `??` does.
- **Not for certificate wildcards.** `*` crosses `.` and matches empty, so `*.example.com`
  accepts `a.b.example.com` and `.example.com`. Use [`ssfx509`](ssfx509.md)'s hostname matching.
- **Not an access check on raw paths.** `*` crosses `/` and `..`: `/public/*` accepts
  `/public/../admin`, and `/admin/*` misses `//admin/x`. Percent-decode and normalize first.
- Time is at most about `strLen × patternLen` comparisons with constant stack, for any number
  of `*`.

**Path** ([`SSFMatchPath()`](#ssfmatchpath)):

- Byte-literal and case-sensitive; no percent-decoding or normalization. A `?` or `#` in the
  path ends the match (query or fragment, ignored).
- A `{name}` binds exactly one non-empty segment: everything up to the next `/`, `?`, `#` or
  end. So `/a/{id}` fails on `/a/`, `/a//b` and `/a/?x=1`.
- A placeholder takes the rest of its segment, so literal text after it in the same segment
  never matches: `/{name}.json` vs `/foo.json`, `/{a}-{b}` and `/{a}{b}` always fail. Text
  before it works (`/file{ext}` matches `/filetxt`).
- `{` always starts a placeholder (no escape). An unterminated `{name`, an empty `{}`, or a name
  holding `/`, `{`, `?` or `#` makes the match fail.
- [`SSFMatchParam_t`](#type-param) fields point into `patternStr` and `pathStr` and are not
  null-terminated; use the lengths, and keep both strings alive.
- **Values are untrusted raw segments,** including `.`, `..`, `%2e%2e` and `%2F`. Validate each
  before using it as a file path or key, to prevent path traversal.

<a id="configuration"></a>

## [↑](#ssfmatch--pattern-matching) Configuration

None. [`_opt/ssfmatch_opt.h`](../../_opt/ssfmatch_opt.h) is empty and kept for existing builds.

<a id="resources"></a>

## [↑](#ssfmatch--pattern-matching) Resources

Cortex-M4, arm-none-eabi-gcc `-Os`; how the ranges are measured: [README](../../README.md#interfaces).

| Flash | Static RAM | Peak Stack | Heap |
|-------|------------|------------|------|
| 600 B | — | 32 B | — |

- No levers. Stack does not grow with the input.

<a id="api-summary"></a>

## [↑](#ssfmatch--pattern-matching) API Summary

<a id="functions"></a>

### Functions

| Function | Description |
|----------|-------------|
| [`bool SSFMatchStrI(aStr, bStr)`](#ssfmatchstri) | Case-insensitive equality |
| [`bool SSFMatchStrNI(aStr, bStr, len)`](#ssfmatchstrni) | Case-insensitive, at most `len` chars |
| [`bool SSFMatchGlob(patternStr, str)`](#ssfmatchglob) | Glob match with `*` and `?` |
| [`bool SSFMatchGlobI(patternStr, str)`](#ssfmatchglobi) | Case-insensitive glob match |
| [`bool SSFMatchPath(patternStr, pathStr, paramsOutOpt, paramsOutOptSize, numParamsOut)`](#ssfmatchpath) | Path template match with `{param}` extraction |

### Types

| Symbol | Kind | Description |
|--------|------|-------------|
| <a id="type-param"></a>`SSFMatchParam_t` | Struct | One path parameter: `{ const char *name; uint32_t nameLen; const char *value; uint32_t valueLen; }`. `name` points into the pattern, `value` into the path; neither is null-terminated. |

<a id="function-reference"></a>

## [↑](#ssfmatch--pattern-matching) Function Reference

<a id="ssfmatchstri"></a>

### [↑](#ssfmatch--pattern-matching) [`bool SSFMatchStrI()`](#functions)

```c
bool SSFMatchStrI(SSFCStrIn_t aStr, SSFCStrIn_t bStr);
```

Compares two strings, ignoring ASCII case.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `aStr` | in | `SSFCStrIn_t` | First string. Non-`NULL`. |
| `bStr` | in | `SSFCStrIn_t` | Second string. Non-`NULL`. |

**Returns:** `true` if equal ignoring ASCII case.

<!-- doccheck: body -->
```c
if (SSFMatchStrI("Content-Type", "content-type"))
{
    /* equal */
}
```

---

<a id="ssfmatchstrni"></a>

### [↑](#ssfmatch--pattern-matching) [`bool SSFMatchStrNI()`](#functions)

```c
bool SSFMatchStrNI(SSFCStrIn_t aStr, SSFCStrIn_t bStr, uint32_t len);
```

Compares at most `len` characters ignoring ASCII case, like `strncasecmp()`: a shared `'\0'`
ends the compare with `true`, so `len` may exceed the strings. Not for binary or DER data.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `aStr` | in | `SSFCStrIn_t` | First string. Non-`NULL`. |
| `bStr` | in | `SSFCStrIn_t` | Second string. Non-`NULL`. |
| `len` | in | `uint32_t` | Most characters to compare |

**Returns:** `true` if the first `len` characters match, or both strings end together sooner.

<!-- doccheck: body -->
```c
const char *line = "Host: example.com";

if (SSFMatchStrNI(line, "host:", 5u))
{
    /* header is Host */
}
```

---

<a id="ssfmatchglob"></a>

### [↑](#ssfmatch--pattern-matching) [`bool SSFMatchGlob()`](#functions)

```c
bool SSFMatchGlob(SSFCStrIn_t patternStr, SSFCStrIn_t str);
```

Matches all of `str` against a [glob](#notes) pattern, case-sensitively.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `patternStr` | in | `SSFCStrIn_t` | Glob pattern. Non-`NULL`. |
| `str` | in | `SSFCStrIn_t` | String to test. Non-`NULL`. |

**Returns:** `true` if `str` matches.

<!-- doccheck: body -->
```c
SSFMatchGlob("*.cfg", "device.cfg");      /* true  */
SSFMatchGlob("log?.txt", "log1.txt");     /* true  */
SSFMatchGlob("log?.txt", "log10.txt");    /* false */
SSFMatchGlobI("*.CFG", "device.cfg");     /* true  */
```

---

<a id="ssfmatchglobi"></a>

### [↑](#ssfmatch--pattern-matching) [`bool SSFMatchGlobI()`](#functions)

```c
bool SSFMatchGlobI(SSFCStrIn_t patternStr, SSFCStrIn_t str);
```

[`SSFMatchGlob()`](#ssfmatchglob), ignoring ASCII case.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `patternStr` | in | `SSFCStrIn_t` | Glob pattern. Non-`NULL`. |
| `str` | in | `SSFCStrIn_t` | String to test. Non-`NULL`. |

**Returns:** `true` if `str` matches.

---

<a id="ssfmatchpath"></a>

### [↑](#ssfmatch--pattern-matching) [`bool SSFMatchPath()`](#functions)

```c
bool SSFMatchPath(SSFCStrIn_t patternStr, SSFCStrIn_t pathStr, SSFMatchParam_t *paramsOutOpt,
                  uint32_t paramsOutOptSize, uint32_t *numParamsOut);
```

Matches a request path against a template of literals and `{name}` placeholders, extracting
each placeholder's value ([rules](#notes)). Loosely follows RFC 6570 §3.2.2 simple expansion.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `patternStr` | in | `SSFCStrIn_t` | Template, e.g. `"/api/v1/devices/{id}/state"`. Non-`NULL`. |
| `pathStr` | in | `SSFCStrIn_t` | Request path. Non-`NULL`. |
| `paramsOutOpt` | out (opt) | `SSFMatchParam_t *` | Parameters. May be `NULL` if `paramsOutOptSize` is `0`. Do not read after `false`. |
| `paramsOutOptSize` | in | `uint32_t` | Elements in `paramsOutOpt`; extra placeholders are counted, not stored |
| `numParamsOut` | out | `uint32_t *` | Placeholder count on `true` (may exceed `paramsOutOptSize`, which signals overflow); `0` on `false`. Non-`NULL`. |

**Returns:** `true` on a match; `false` on a mismatch, an empty segment for a placeholder, or a
malformed placeholder.

<!-- doccheck: body -->
```c
SSFMatchParam_t params[2];
uint32_t numParams;

if (SSFMatchPath("/devices/{id}/sensors/{sensor}", "/devices/42/sensors/temp?units=c",
                 params, 2u, &numParams))
{
    /* numParams == 2                                              */
    /* params[0].name  -> "id",     nameLen  == 2                  */
    /* params[0].value -> "42",     valueLen == 2                  */
    /* params[1].name  -> "sensor", nameLen  == 6                  */
    /* params[1].value -> "temp",   valueLen == 4 (query ignored; a #fragment would be too) */
}
```
