# ssfstr — Safe C String Interface

[SSF](../../README.md) | [Codecs](../../_codec/README.md)

Bounded replacements for the C string functions: each takes every buffer's allocated size and
fails rather than truncating or leaving a string unterminated.

[Dependencies](#dependencies) | [Notes](#notes) | [Configuration](#configuration) | [Resources](#resources) | [API Summary](#api-summary) | [Function Reference](#function-reference)

<!-- doccheck: include ssfstr.h -->

<a id="dependencies"></a>

## [↑](#ssfstr--safe-c-string-interface) Dependencies

- [`ssfport.h`](../../ssfport.h)

<a id="notes"></a>

## [↑](#ssfstr--safe-c-string-interface) Notes

- Every size argument is the buffer's allocated size, not the string length.
- On `false` the destination is unchanged, except that [`SSFStrTok()`](#ssfstrtok) empties its
  token buffer. Successful copies and appends are always NUL-terminated.
- [`SSFStrTok()`](#ssfstrtok) is re-entrant.

<a id="configuration"></a>

## [↑](#ssfstr--safe-c-string-interface) Configuration

This module has no compile-time configuration options in `ssfoptions.h`.

<a id="resources"></a>

## [↑](#ssfstr--safe-c-string-interface) Resources

Cortex-M4, arm-none-eabi-gcc `-Os`; how the ranges are measured: [README](../../README.md#interfaces).

| Flash | Static RAM | Peak Stack | Heap |
|-------|------------|------------|------|
| 830 B | — | 48 B | — |

- No levers.

<a id="api-summary"></a>

## [↑](#ssfstr--safe-c-string-interface) API Summary

<a id="functions"></a>

### Functions

| Function | Description |
|----------|-------------|
| [`bool SSFStrIsValid(cstr, cstrSize)`](#ssfstrisvalid) | Is there a NUL within the buffer? |
| [`bool SSFStrLen(cstr, cstrSize, cstrLenOut)`](#ssfstrlen) | Bounded `strlen()` |
| [`bool SSFStrCpy(dst, dstSize, dstLenOut, src, srcSize)`](#ssfstrcpy) | Bounded `strcpy()` |
| [`bool SSFStrCat(dst, dstSize, dstLenOut, src, srcSize)`](#ssfstrcat) | Bounded `strcat()` |
| [`bool SSFStrCmp(cstr1, cstr1Size, cstr2, cstr2Size)`](#ssfstrcmp) | String equality |
| [`bool SSFStrToCase(cstrOut, cstrOutSize, toCase)`](#ssfstrtocase) | Change case in place |
| [`bool SSFStrStr(cstr, cstrSize, matchStrOptOut, substr, substrSize)`](#ssfstrstr) | Bounded `strstr()` |
| [`bool SSFStrTok(cstr, cstrSizeInOut, tokenOut, tokenSize, tokenLenOutOpt, delims, delimsSize)`](#ssfstrtok) | Bounded `strtok_r()` |

### Definitions

| Symbol | Kind | Description |
|--------|------|-------------|
| <a id="type-ssfcstrin-t"></a>`SSFCStrIn_t` | Typedef | `const char *`, a string input |
| <a id="type-ssfcstrout-t"></a>`SSFCStrOut_t` | Typedef | `char *`, a string output buffer |
| `SSF_STR_CASE_LOWER` | Enum value | To lower case |
| `SSF_STR_CASE_UPPER` | Enum value | To upper case |
| <a id="type-ssfstrcase-t"></a>`SSFSTRCase_t` | Enum | Case for [`SSFStrToCase()`](#ssfstrtocase) |

<a id="function-reference"></a>

## [↑](#ssfstr--safe-c-string-interface) Function Reference

<a id="ssfstrisvalid"></a>

### [↑](#ssfstr--safe-c-string-interface) [`bool SSFStrIsValid()`](#functions)

```c
bool SSFStrIsValid(SSFCStrIn_t cstr, size_t cstrSize);
```

Checks that `cstr[0..cstrSize-1]` contains a NUL; use it on external buffers.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `cstr` | in | [`SSFCStrIn_t`](#type-ssfcstrin-t) | Buffer. `NULL` returns `false`. |
| `cstrSize` | in | `size_t` | Buffer size |

**Returns:** `true` if a NUL is found.

**Example:**

<!-- doccheck: body -->
```c
char buf[8] = {'h', 'i', '\0', 0, 0, 0, 0, 0};

if (SSFStrIsValid(buf, sizeof(buf)))
{
    /* valid */
}

char bad[4] = {'a', 'b', 'c', 'd'};
if (SSFStrIsValid(bad, sizeof(bad)) == false)
{
    /* no NUL */
}
```

---

<a id="ssfstrlen"></a>

### [↑](#ssfstr--safe-c-string-interface) [`bool SSFStrLen()`](#functions)

```c
bool SSFStrLen(SSFCStrIn_t cstr, size_t cstrSize, size_t *cstrLenOut);
```

Gets the length of `cstr` without reading past `cstrSize`.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `cstr` | in | [`SSFCStrIn_t`](#type-ssfcstrin-t) | String. Non-`NULL`. |
| `cstrSize` | in | `size_t` | Buffer size |
| `cstrLenOut` | out | `size_t *` | Length, NUL excluded. Non-`NULL`. |

**Returns:** `true` if a NUL was found; `false` if not, with `*cstrLenOut` set to `cstrSize`.

**Example:**

<!-- doccheck: body -->
```c
const char str[] = "hello";
size_t len;

if (SSFStrLen(str, sizeof(str), &len))
{
    /* len == 5 */
}
```

---

<a id="ssfstrcpy"></a>

### [↑](#ssfstr--safe-c-string-interface) [`bool SSFStrCpy()`](#functions)

```c
bool SSFStrCpy(SSFCStrOut_t cstrDstOut, size_t cstrDstOutSize, size_t *cstrDstOutLenOutOpt,
               SSFCStrIn_t cstrSrc, size_t cstrSrcSize);
```

Copies `cstrSrc` to `cstrDstOut`. The buffers may overlap.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `cstrDstOut` | out | [`SSFCStrOut_t`](#type-ssfcstrout-t) | Destination. Non-`NULL`. |
| `cstrDstOutSize` | in | `size_t` | Destination size |
| `cstrDstOutLenOutOpt` | out (opt) | `size_t *` | If not `NULL`, the result length |
| `cstrSrc` | in | [`SSFCStrIn_t`](#type-ssfcstrin-t) | Source. Non-`NULL`. |
| `cstrSrcSize` | in | `size_t` | Source buffer size |

**Returns:** `true` on success; `false` if the source has no NUL or does not fit.

**Example:**

<!-- doccheck: body -->
```c
char dst[16];
size_t len;

if (SSFStrCpy(dst, sizeof(dst), &len, "hello", sizeof("hello")))
{
    /* dst == "hello", len == 5 */
}

char small[3];
if (SSFStrCpy(small, sizeof(small), NULL, "hello", sizeof("hello")) == false)
{
    /* small unchanged */
}
```

---

<a id="ssfstrcat"></a>

### [↑](#ssfstr--safe-c-string-interface) [`bool SSFStrCat()`](#functions)

```c
bool SSFStrCat(SSFCStrOut_t cstrDstOut, size_t cstrDstOutSize, size_t *cstrDstOutLenOutOpt,
               SSFCStrIn_t cstrSrc, size_t cstrSrcSize);
```

Appends `cstrSrc` to the string in `cstrDstOut`. The buffers may overlap.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `cstrDstOut` | in-out | [`SSFCStrOut_t`](#type-ssfcstrout-t) | String to append to. Non-`NULL`. |
| `cstrDstOutSize` | in | `size_t` | Destination size |
| `cstrDstOutLenOutOpt` | out (opt) | `size_t *` | If not `NULL`, the result length |
| `cstrSrc` | in | [`SSFCStrIn_t`](#type-ssfcstrin-t) | Source. Non-`NULL`. |
| `cstrSrcSize` | in | `size_t` | Source buffer size |

**Returns:** `true` on success; `false` if either string has no NUL or the result does not fit.

**Example:**

<!-- doccheck: body -->
```c
char dst[16];
size_t len;

SSFStrCpy(dst, sizeof(dst), NULL, "hello", sizeof("hello"));

if (SSFStrCat(dst, sizeof(dst), &len, " world", sizeof(" world")))
{
    /* dst == "hello world", len == 11 */
}
```

---

<a id="ssfstrcmp"></a>

### [↑](#ssfstr--safe-c-string-interface) [`bool SSFStrCmp()`](#functions)

```c
bool SSFStrCmp(SSFCStrIn_t cstr1, size_t cstr1Size, SSFCStrIn_t cstr2, size_t cstr2Size);
```

Compares two strings for equality.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `cstr1` | in | [`SSFCStrIn_t`](#type-ssfcstrin-t) | First string. Non-`NULL`. |
| `cstr1Size` | in | `size_t` | Its buffer size |
| `cstr2` | in | [`SSFCStrIn_t`](#type-ssfcstrin-t) | Second string. Non-`NULL`. |
| `cstr2Size` | in | `size_t` | Its buffer size |

**Returns:** `true` if both have a NUL and are identical.

**Example:**

<!-- doccheck: body -->
```c
const char a[] = "hello";
const char b[] = "hello";
const char c[] = "world";

SSFStrCmp(a, sizeof(a), b, sizeof(b));   /* returns true */
SSFStrCmp(a, sizeof(a), c, sizeof(c));   /* returns false */
```

---

<a id="ssfstrtocase"></a>

### [↑](#ssfstr--safe-c-string-interface) [`bool SSFStrToCase()`](#functions)

```c
bool SSFStrToCase(SSFCStrOut_t cstrOut, size_t cstrOutSize, SSFSTRCase_t toCase);
```

Converts the letters of `cstrOut` to upper or lower case in place.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `cstrOut` | in-out | [`SSFCStrOut_t`](#type-ssfcstrout-t) | String. Non-`NULL`. |
| `cstrOutSize` | in | `size_t` | Buffer size |
| `toCase` | in | [`SSFSTRCase_t`](#type-ssfstrcase-t) | `SSF_STR_CASE_LOWER` or `SSF_STR_CASE_UPPER` |

**Returns:** `true` on success; `false` if there is no NUL.

**Example:**

<!-- doccheck: body -->
```c
char str[16];

SSFStrCpy(str, sizeof(str), NULL, "Hello World", sizeof("Hello World"));

SSFStrToCase(str, sizeof(str), SSF_STR_CASE_UPPER);
/* str == "HELLO WORLD" */

SSFStrToCase(str, sizeof(str), SSF_STR_CASE_LOWER);
/* str == "hello world" */
```

---

<a id="ssfstrstr"></a>

### [↑](#ssfstr--safe-c-string-interface) [`bool SSFStrStr()`](#functions)

```c
bool SSFStrStr(SSFCStrIn_t cstr, size_t cstrSize, SSFCStrIn_t *matchStrOptOut,
               SSFCStrIn_t substr, size_t substrSize);
```

Finds the first `substr` in `cstr`.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `cstr` | in | [`SSFCStrIn_t`](#type-ssfcstrin-t) | String to search. Non-`NULL`. |
| `cstrSize` | in | `size_t` | Its buffer size |
| `matchStrOptOut` | out (opt) | `const char **` | If not `NULL`, the match start in `cstr`, or `NULL` on `false` |
| `substr` | in | [`SSFCStrIn_t`](#type-ssfcstrin-t) | Substring. Non-`NULL`. |
| `substrSize` | in | `size_t` | Its buffer size |

**Returns:** `true` if found; `false` otherwise. Unlike `strstr()`, an empty `substr` is never found.

**Example:**

<!-- doccheck: body -->
```c
const char haystack[] = "the quick brown fox";
const char needle[]   = "brown";
const char *match;

if (SSFStrStr(haystack, sizeof(haystack), &match, needle, sizeof(needle)))
{
    /* match -> "brown fox" */
}

if (SSFStrStr(haystack, sizeof(haystack), NULL, "cat", sizeof("cat")) == false)
{
    /* not found */
}
```

---

<a id="ssfstrtok"></a>

### [↑](#ssfstr--safe-c-string-interface) [`bool SSFStrTok()`](#functions)

```c
bool SSFStrTok(SSFCStrIn_t *cstr, size_t *cstrSizeInOut, SSFCStrOut_t tokenStrOut,
               size_t tokenStrSize, size_t *tokenStrLenOutOpt, SSFCStrIn_t delims,
               size_t delimsSize);
```

Copies the next token, which ends at a delimiter, the NUL or the end of the size, and advances
past it and its delimiter. Call until `false`. Adjacent or leading delimiters give `""` tokens; a
trailing delimiter does not.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `cstr` | in-out | `const char **` | Position in the source; advanced only on `true`. Neither it nor `*cstr` may be `NULL`. |
| `cstrSizeInOut` | in-out | `size_t *` | Bytes left from `*cstr`; start at the source buffer size. The source need not be NUL-terminated. Non-`NULL`. |
| `tokenStrOut` | out | [`SSFCStrOut_t`](#type-ssfcstrout-t) | Token; `""` on `false`. Non-`NULL`. |
| `tokenStrSize` | in | `size_t` | Token buffer size. `> 0`. |
| `tokenStrLenOutOpt` | out (opt) | `size_t *` | If not `NULL`, the token length; `0` on `false` |
| `delims` | in | [`SSFCStrIn_t`](#type-ssfcstrin-t) | Delimiter characters. Non-`NULL`. |
| `delimsSize` | in | `size_t` | Its buffer size |

**Returns:** `true` if a token was extracted; `false`, consuming nothing, at the end of input or if
the token does not fit. Input left after `false` (`*cstrSizeInOut > 0` and `**cstr != '\0'`)
means the token was too long.

**Example:**

<!-- doccheck: body -->
```c
const char src[] = "one,two,three";
const char *pos  = src;
size_t posSize   = sizeof(src);
char token[16];
size_t tokLen;

while (SSFStrTok(&pos, &posSize, token, sizeof(token), &tokLen, ",", sizeof(",")))
{
    /* "one", "two", "three" */
}
```

