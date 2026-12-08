# ssfini — INI File Parser/Generator

[SSF](../../README.md) | [Codecs](../../_codec/README.md)

INI file parser and generator supporting string, boolean, and integer value types.

The parser searches a null-terminated INI string in memory for sections, names, and values.
The generator appends INI text (comments, section headers, and name=value lines) to a
caller-supplied buffer. Both sides use bounded buffers and return `false` rather than
truncating or overflowing.

[Dependencies](#dependencies) | [Notes](#notes) | [Configuration](#configuration) | [Resources](#resources) | [API Summary](#api-summary) | [Function Reference](#function-reference)

<!-- doccheck: include ssfini.h -->

<a id="dependencies"></a>

## [↑](#ssfini--ini-file-parsergenerator) Dependencies

- [`ssfport.h`](../../ssfport.h)
- [`ssfgobj.h`](../../_codec/ssfgobj.h) — only when `SSF_INI_GOBJ_ENABLE == 1`

<a id="notes"></a>

## [↑](#ssfini--ini-file-parsergenerator) Notes

- Section and name comparisons are case-sensitive.
- Multiple entries with the same name within a section are allowed; use the `index` parameter
  (0-based) to select among them.
- Values cannot contain whitespace; quoted strings are not supported.
- Pass `NULL` for the `section` parameter to operate in the global (no-section) scope.
- Generator functions require `*iniLen` to be initialized to `0` before the first call and
  updated by each successive call; the buffer is always null-terminated on success.
- **Parsing rules.** The parser is deliberately forgiving and may successfully parse INIs that
  are "poorly" written. The main limitation is the lack of support for quoted fields, which
  would allow sections, names, and/or values to contain whitespace.
  - A line is delimited by a newline (`'\n'`), carriage return (`'\r'`) or a null terminator.
  - Line continuation using a backslash (`'\'`) as the last character of a line is not supported.
  - Escape sequences are not supported; e.g. `\x20\t` is treated as 6 plaintext characters.
  - Quotes (`'"'`) are not supported; they are treated as simple characters in a section, name,
    or value.
  - Whitespace (WS) is space (`'\x20'`) or tab (`'\t'`). WS at the beginning of a line is
    ignored.
  - Comments begin with a semicolon (`';'`) or hash (`'#'`). Comments on their own line are
    ignored.
  - Section declarations begin with `'['` and end with `']'`. WS after the `'['` is ignored. The
    section name starts after that WS and ends at the `']'` or the first WS encountered. Section
    names must be at least 1 character long and are case-sensitive. The remainder of the
    declaration after the `']'` is ignored.
  - Name/value declarations have a name, an equal sign (`'='`), and a value. Names must be at
    least 1 character long and are case-sensitive. WS following the name ends the name field and
    all characters up to the `'='` are ignored.
  - The value field starts after the `'='`; WS following the `'='` is ignored. Values may be 0
    characters long. The value ends at the first WS or end of line.
  - Duplicate section names are permitted. Duplicate section/name pairs are permitted and are
    referenced with a 0-based index.
  - Name/value pairs before the first section declaration are referenced by passing `NULL` for
    the section string.
  - A boolean value is `true` if the case-ignored value is `"1"`, `"yes"`, `"true"`, or `"on"`,
    and `false` if it is `"0"`, `"no"`, `"false"`, or `"off"`.

<a id="configuration"></a>

## [↑](#ssfini--ini-file-parsergenerator) Configuration

Options live in [`_opt/ssfini_opt.h`](../../_opt/ssfini_opt.h) (aggregated through `ssfoptions.h`):

| Option | Default | Description |
|--------|---------|-------------|
| `SSF_INI_GOBJ_ENABLE` | `1` | Set to `1` to enable `SSFINIGObjCreate()` and `SSFINIGObjPrint()` INI/gobj conversion functions. Set to `0` to exclude them and remove the `ssfgobj` dependency. |
| `SSF_INI_GOBJ_CONFIG_MAX_STR_SIZE` | `256` | Maximum length in bytes of any section name, key name, or value string during INI/gobj conversion. |

<a id="resources"></a>

## [↑](#ssfini--ini-file-parsergenerator) Resources

Cortex-M4, arm-none-eabi-gcc `-Os`; how the ranges are measured: [README](../../README.md#interfaces). Flash counts this module only; the modules under [Dependencies](#dependencies) add their own.

| Flash | Static RAM | Peak Stack | Heap |
|-------|------------|------------|------|
| 2.0–2.8 KB | — | 220 B–1.1 KB | Yes |

- **Flash and Peak Stack:** `SSF_INI_GOBJ_ENABLE` `1` adds about 0.8 KB of code and puts `SSF_INI_GOBJ_CONFIG_MAX_STR_SIZE` string buffers on the stack (1.1 KB at the default 256).
- **Heap:** only the gobj functions, which build an [ssfgobj](ssfgobj.md#resources) tree: one node per section and per name/value. Each node takes 52 B plus its label length + 1 plus its value size (string length + 1, 4 to 8 B for numbers), plus the allocator's per-block overhead on each of those allocations. Typical: 1 to 4 KB for a 20 to 60 node tree.

<a id="api-summary"></a>

## [↑](#ssfini--ini-file-parsergenerator) API Summary

### Definitions

| Symbol | Kind | Description |
|--------|------|-------------|
| <a id="type-ssfiniliend-t"></a>`SSFINILineEnd_t` | Enum | Line-ending style for generator functions |
| `SSF_INI_LF` | Enum value | [`SSFINILineEnd_t`](#type-ssfiniliend-t) — Unix `\n` line ending |
| `SSF_INI_CRLF` | Enum value | [`SSFINILineEnd_t`](#type-ssfiniliend-t) — Windows `\r\n` line ending |
| <a id="type-ssfinibool-t"></a>`SSFINIBool_t` | Enum | Boolean text format for [`SSFINIPrintNameBoolValue()`](#ssfiniprintnameboolvalue) |
| `SSF_INI_BOOL_1_0` | Enum value | [`SSFINIBool_t`](#type-ssfinibool-t) — writes `1` / `0` |
| `SSF_INI_BOOL_YES_NO` | Enum value | [`SSFINIBool_t`](#type-ssfinibool-t) — writes `yes` / `no` |
| `SSF_INI_BOOL_ON_OFF` | Enum value | [`SSFINIBool_t`](#type-ssfinibool-t) — writes `on` / `off` |
| `SSF_INI_BOOL_TRUE_FALSE` | Enum value | [`SSFINIBool_t`](#type-ssfinibool-t) — writes `true` / `false` |
| <a id="type-ssfinicomment-t"></a>`SSFINIComment_t` | Enum | Comment prefix character for [`SSFINIPrintComment()`](#ssfiniprintcomment) |
| `SSF_INI_COMMENT_SEMI` | Enum value | [`SSFINIComment_t`](#type-ssfinicomment-t) — `;` prefix |
| `SSF_INI_COMMENT_HASH` | Enum value | [`SSFINIComment_t`](#type-ssfinicomment-t) — `#` prefix |
| `SSF_INI_COMMENT_NONE` | Enum value | [`SSFINIComment_t`](#type-ssfinicomment-t) — no prefix |

<a id="functions"></a>

### Functions

| | Function | Description |
|---|----------|-------------|
| [e.g.](#ex-issectionpresent) | [`bool SSFINIIsSectionPresent(ini, section)`](#ssfiniissectionpresent) | Check whether a named section exists |
| [e.g.](#ex-isnamepresent) | [`bool SSFINIIsNameValuePresent(ini, section, name, index)`](#ssfiniisnamevaluepresent) | Check whether a name/value pair exists |
| [e.g.](#ex-getstr) | [`bool SSFINIGetStrValue(ini, section, name, index, out, outSize, outLen)`](#ssfinigetstrvalue) | Get a value as a string |
| [e.g.](#ex-getbool) | [`bool SSFINIGetBoolValue(ini, section, name, index, out)`](#ssfinigetboolvalue) | Get a value as a boolean |
| [e.g.](#ex-getint) | [`bool SSFINIGetIntValue(ini, section, name, index, out)`](#ssfinigetintvalue) | Get a value as a signed 64-bit integer |
| [e.g.](#ex-printcomment) | [`bool SSFINIPrintComment(ini, iniSize, iniLen, text, commentType, lineEnding)`](#ssfiniprintcomment) | Append a comment line to an INI output buffer |
| [e.g.](#ex-printsection) | [`bool SSFINIPrintSection(ini, iniSize, iniLen, section, lineEnding)`](#ssfiniprintsection) | Append a section header line to an INI output buffer |
| [e.g.](#ex-printstrvalue) | [`bool SSFINIPrintNameStrValue(ini, iniSize, iniLen, name, value, lineEnding)`](#ssfiniprintnamestrvalue) | Append a string name=value line |
| [e.g.](#ex-printboolvalue) | [`bool SSFINIPrintNameBoolValue(ini, iniSize, iniLen, name, value, boolType, lineEnding)`](#ssfiniprintnameboolvalue) | Append a boolean name=value line |
| [e.g.](#ex-printintvalue) | [`bool SSFINIPrintNameIntValue(ini, iniSize, iniLen, name, value, lineEnding)`](#ssfiniprintnameintvalue) | Append an integer name=value line |
| [e.g.](#ex-gobjcreate) | [`bool SSFINIGObjCreate(ini, gobj, maxChildren)`](#ssfinigobjcreate) | Convert an INI string to a gobj tree (`SSF_INI_GOBJ_ENABLE`) |
| [e.g.](#ex-gobjprint) | [`bool SSFINIGObjPrint(gobj, ini, iniSize, iniLen, boolType, lineEnding)`](#ssfinigobjprint) | Convert a gobj tree to an INI string (`SSF_INI_GOBJ_ENABLE`) |

<a id="function-reference"></a>

## [↑](#ssfini--ini-file-parsergenerator) Function Reference

<a id="ssfiniissectionpresent"></a>

### [↑](#ssfini--ini-file-parsergenerator) [`bool SSFINIIsSectionPresent()`](#functions)

```c
bool SSFINIIsSectionPresent(SSFCStrIn_t ini, SSFCStrIn_t section);
```

Searches a null-terminated INI string for a section header whose name exactly matches
`section`. The comparison is case-sensitive.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `ini` | in | `const char *` | Pointer to the null-terminated INI string to search. Must not be `NULL`. |
| `section` | in | `const char *` | Null-terminated section name to find (without brackets). Must not be `NULL`. |

**Returns:** `true` if a matching `[section]` header is found; `false` otherwise.

The parser examples below all use this INI source string:

```c
const char ini[] = "global=42\r\n"
                   "[section]\r\n"
                   "name=yes\r\n"
                   "name=0\r\n"
                   "host=localhost\r\n";
```

<a id="ex-issectionpresent"></a>

<!-- doccheck: body -->
```c
extern const char ini[];   /* the INI source string above */
SSFINIIsSectionPresent(ini, "section");   /* returns true  */
SSFINIIsSectionPresent(ini, "Section");   /* returns false — case-sensitive */
SSFINIIsSectionPresent(ini, "other");     /* returns false */
```

---

<a id="ssfiniisnamevaluepresent"></a>

### [↑](#ssfini--ini-file-parsergenerator) [`bool SSFINIIsNameValuePresent()`](#functions)

```c
bool SSFINIIsNameValuePresent(SSFCStrIn_t ini, SSFCStrIn_t section, SSFCStrIn_t name,
                               uint8_t index);
```

Checks whether a name/value entry with the given `name` exists within the specified `section`.
The `index` parameter selects among multiple entries with the same name (0-based).

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `ini` | in | `const char *` | Pointer to the null-terminated INI string. Must not be `NULL`. |
| `section` | in | `const char *` | Null-terminated section name to search within. Pass `NULL` to search the global (no-section) scope. |
| `name` | in | `const char *` | Null-terminated name to find. Must not be `NULL`. |
| `index` | in | `uint8_t` | 0-based occurrence index among entries with the same name within the section. |

**Returns:** `true` if the `index`-th occurrence of `name` exists in the specified section; `false` otherwise.

<a id="ex-isnamepresent"></a>

<!-- doccheck: body -->
```c
extern const char ini[];   /* the INI source string above */
/* Global scope (NULL section) */
SSFINIIsNameValuePresent(ini, NULL,      "global", 0);   /* returns true  */
SSFINIIsNameValuePresent(ini, NULL,      "global", 1);   /* returns false — only one occurrence */

/* Named section — "name" appears twice, index 0 and 1 */
SSFINIIsNameValuePresent(ini, "section", "name", 0);     /* returns true  */
SSFINIIsNameValuePresent(ini, "section", "name", 1);     /* returns true  */
SSFINIIsNameValuePresent(ini, "section", "name", 2);     /* returns false */
```

---

<a id="ssfinigetstrvalue"></a>

### [↑](#ssfini--ini-file-parsergenerator) [`bool SSFINIGetStrValue()`](#functions)

```c
bool SSFINIGetStrValue(SSFCStrIn_t ini, SSFCStrIn_t section, SSFCStrIn_t name, uint8_t index,
                       SSFCStrOut_t out, size_t outSize, size_t *outLen);
```

Retrieves the string value of the `index`-th occurrence of `name` within `section`, copying
it as a null-terminated string into `out`.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `ini` | in | `const char *` | Pointer to the null-terminated INI string. Must not be `NULL`. |
| `section` | in | `const char *` | Null-terminated section name. Pass `NULL` for the global scope. |
| `name` | in | `const char *` | Null-terminated name to look up. Must not be `NULL`. |
| `index` | in | `uint8_t` | 0-based occurrence index. |
| `out` | out | `char *` | Buffer receiving the null-terminated value string. Must not be `NULL`. |
| `outSize` | in | `size_t` | Allocated size of `out` in bytes. Must be large enough for the value plus null terminator. |
| `outLen` | out (opt) | `size_t *` | If not `NULL`, receives the length of the value string (excluding null terminator). |

**Returns:** `true` if the entry was found and the value copied into `out`; `false` if not found or `outSize` is too small.

<a id="ex-getstr"></a>

<!-- doccheck: body -->
```c
extern const char ini[];   /* the INI source string above */
char val[32];
size_t valLen;

/* First occurrence of "name" in [section] → "yes" */
if (SSFINIGetStrValue(ini, "section", "name", 0, val, sizeof(val), &valLen))
{
    /* val == "yes", valLen == 3 */
}

/* Second occurrence of "name" in [section] → "0" */
if (SSFINIGetStrValue(ini, "section", "name", 1, val, sizeof(val), NULL))
{
    /* val == "0" */
}
```

---

<a id="ssfinigetboolvalue"></a>

### [↑](#ssfini--ini-file-parsergenerator) [`bool SSFINIGetBoolValue()`](#functions)

```c
bool SSFINIGetBoolValue(SSFCStrIn_t ini, SSFCStrIn_t section, SSFCStrIn_t name, uint8_t index,
                        bool *out);
```

Retrieves the boolean value of the `index`-th occurrence of `name` within `section`. Recognized
true values: `1`, `yes`, `on`, `true` (case-insensitive). Recognized false values: `0`, `no`,
`off`, `false` (case-insensitive).

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `ini` | in | `const char *` | Pointer to the null-terminated INI string. Must not be `NULL`. |
| `section` | in | `const char *` | Null-terminated section name. Pass `NULL` for the global scope. |
| `name` | in | `const char *` | Null-terminated name to look up. Must not be `NULL`. |
| `index` | in | `uint8_t` | 0-based occurrence index. |
| `out` | out | `bool *` | Receives the parsed boolean value. Must not be `NULL`. |

**Returns:** `true` if the entry was found and the value is a recognized boolean string; `false` otherwise.

<a id="ex-getbool"></a>

<!-- doccheck: body -->
```c
extern const char ini[];   /* the INI source string above */
bool b;

/* "name=yes" at index 0 */
if (SSFINIGetBoolValue(ini, "section", "name", 0, &b))
{
    /* b == true */
}

/* "name=0" at index 1 */
if (SSFINIGetBoolValue(ini, "section", "name", 1, &b))
{
    /* b == false */
}
```

---

<a id="ssfinigetintvalue"></a>

### [↑](#ssfini--ini-file-parsergenerator) [`bool SSFINIGetIntValue()`](#functions)

```c
bool SSFINIGetIntValue(SSFCStrIn_t ini, SSFCStrIn_t section, SSFCStrIn_t name, uint8_t index,
                       int64_t *out);
```

Retrieves the integer value of the `index`-th occurrence of `name` within `section`, parsing
it as a signed 64-bit decimal integer.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `ini` | in | `const char *` | Pointer to the null-terminated INI string. Must not be `NULL`. |
| `section` | in | `const char *` | Null-terminated section name. Pass `NULL` for the global scope. |
| `name` | in | `const char *` | Null-terminated name to look up. Must not be `NULL`. |
| `index` | in | `uint8_t` | 0-based occurrence index. |
| `out` | out | `int64_t *` | Receives the parsed integer value. Must not be `NULL`. |

**Returns:** `true` if the entry was found and parsed as a valid integer; `false` otherwise.

<a id="ex-getint"></a>

<!-- doccheck: body -->
```c
extern const char ini[];   /* the INI source string above */
int64_t n;

/* "global=42" in global scope */
if (SSFINIGetIntValue(ini, NULL, "global", 0, &n))
{
    /* n == 42 */
}

/* "name=0" at index 1 in [section] */
if (SSFINIGetIntValue(ini, "section", "name", 1, &n))
{
    /* n == 0 */
}
```

---

<a id="ssfiniprintcomment"></a>

### [↑](#ssfini--ini-file-parsergenerator) [`bool SSFINIPrintComment()`](#functions)

```c
bool SSFINIPrintComment(SSFCStrOut_t ini, size_t iniSize, size_t *iniLen, SSFCStrIn_t text,
                        SSFINIComment_t commentType, SSFINILineEnd_t lineEnding);
```

Appends a comment line to the INI output buffer. The comment character is selected by
`commentType`. `*iniLen` must be initialized to `0` before the first generator call and is
updated by each successive call.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `ini` | in-out | `char *` | INI output buffer. Must not be `NULL`. Must be null-terminated. |
| `iniSize` | in | `size_t` | Total allocated size of `ini` in bytes. |
| `iniLen` | in-out | `size_t *` | Current length of text in `ini` (excluding null terminator). Updated on success. Must not be `NULL`. |
| `text` | in | `const char *` | Null-terminated comment text (without the comment character). Must not be `NULL`. |
| `commentType` | in | [`SSFINIComment_t`](#type-ssfinicomment-t) | Comment prefix: `SSF_INI_COMMENT_SEMI` for `;`, `SSF_INI_COMMENT_HASH` for `#`, `SSF_INI_COMMENT_NONE` for no prefix. |
| `lineEnding` | in | [`SSFINILineEnd_t`](#type-ssfiniliend-t) | Line ending style: `SSF_INI_LF` for `\n`, `SSF_INI_CRLF` for `\r\n`. |

**Returns:** `true` if the comment line was appended; `false` if the buffer is too small.

<a id="ex-printcomment"></a>

<!-- doccheck: body -->
```c
char buf[128];
size_t len = 0;

SSFINIPrintComment(buf, sizeof(buf), &len, " generated config", SSF_INI_COMMENT_SEMI, SSF_INI_CRLF);
/* buf == "; generated config\r\n" */

SSFINIPrintComment(buf, sizeof(buf), &len, " also a comment",   SSF_INI_COMMENT_HASH, SSF_INI_CRLF);
/* buf == "; generated config\r\n# also a comment\r\n" */
```

---

<a id="ssfiniprintsection"></a>

### [↑](#ssfini--ini-file-parsergenerator) [`bool SSFINIPrintSection()`](#functions)

```c
bool SSFINIPrintSection(SSFCStrOut_t ini, size_t iniSize, size_t *iniLen, SSFCStrIn_t section,
                        SSFINILineEnd_t lineEnding);
```

Appends a section header line (`[section]`) to the INI output buffer.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `ini` | in-out | `char *` | INI output buffer. Must not be `NULL`. Must be null-terminated. |
| `iniSize` | in | `size_t` | Total allocated size of `ini` in bytes. |
| `iniLen` | in-out | `size_t *` | Current length of text in `ini`. Updated on success. Must not be `NULL`. |
| `section` | in | `const char *` | Null-terminated section name (without brackets). Must not be `NULL`. |
| `lineEnding` | in | [`SSFINILineEnd_t`](#type-ssfiniliend-t) | Line ending style: `SSF_INI_LF` or `SSF_INI_CRLF`. |

**Returns:** `true` if the section header was appended; `false` if the buffer is too small.

<a id="ex-printsection"></a>

<!-- doccheck: body -->
```c
char buf[128];
size_t len = 0;

SSFINIPrintSection(buf, sizeof(buf), &len, "network", SSF_INI_CRLF);
/* buf == "[network]\r\n" */
```

---

<a id="ssfiniprintnamestrvalue"></a>

### [↑](#ssfini--ini-file-parsergenerator) [`bool SSFINIPrintNameStrValue()`](#functions)

```c
bool SSFINIPrintNameStrValue(SSFCStrOut_t ini, size_t iniSize, size_t *iniLen, SSFCStrIn_t name,
                             SSFCStrIn_t value, SSFINILineEnd_t lineEnding);
```

Appends a `name=value` line with a string value to the INI output buffer.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `ini` | in-out | `char *` | INI output buffer. Must not be `NULL`. Must be null-terminated. |
| `iniSize` | in | `size_t` | Total allocated size of `ini` in bytes. |
| `iniLen` | in-out | `size_t *` | Current length of text in `ini`. Updated on success. Must not be `NULL`. |
| `name` | in | `const char *` | Null-terminated name string. Must not be `NULL`. |
| `value` | in | `const char *` | Null-terminated value string. Must not be `NULL`. |
| `lineEnding` | in | [`SSFINILineEnd_t`](#type-ssfiniliend-t) | Line ending style: `SSF_INI_LF` or `SSF_INI_CRLF`. |

**Returns:** `true` if the line was appended; `false` if the buffer is too small.

<a id="ex-printstrvalue"></a>

<!-- doccheck: body -->
```c
char buf[128];
size_t len = 0;

SSFINIPrintSection     (buf, sizeof(buf), &len, "network",   SSF_INI_CRLF);
SSFINIPrintNameStrValue(buf, sizeof(buf), &len, "host", "localhost", SSF_INI_CRLF);
/* buf == "[network]\r\nhost=localhost\r\n" */
```

---

<a id="ssfiniprintnameboolvalue"></a>

### [↑](#ssfini--ini-file-parsergenerator) [`bool SSFINIPrintNameBoolValue()`](#functions)

```c
bool SSFINIPrintNameBoolValue(SSFCStrOut_t ini, size_t iniSize, size_t *iniLen, SSFCStrIn_t name,
                              bool value, SSFINIBool_t boolType, SSFINILineEnd_t lineEnding);
```

Appends a `name=value` line with a boolean value to the INI output buffer. The text
representation is selected by `boolType`.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `ini` | in-out | `char *` | INI output buffer. Must not be `NULL`. Must be null-terminated. |
| `iniSize` | in | `size_t` | Total allocated size of `ini` in bytes. |
| `iniLen` | in-out | `size_t *` | Current length of text in `ini`. Updated on success. Must not be `NULL`. |
| `name` | in | `const char *` | Null-terminated name string. Must not be `NULL`. |
| `value` | in | `bool` | Boolean value to write. |
| `boolType` | in | [`SSFINIBool_t`](#type-ssfinibool-t) | Text format: `SSF_INI_BOOL_1_0`, `SSF_INI_BOOL_YES_NO`, `SSF_INI_BOOL_ON_OFF`, or `SSF_INI_BOOL_TRUE_FALSE`. |
| `lineEnding` | in | [`SSFINILineEnd_t`](#type-ssfiniliend-t) | Line ending style: `SSF_INI_LF` or `SSF_INI_CRLF`. |

**Returns:** `true` if the line was appended; `false` if the buffer is too small.

<a id="ex-printboolvalue"></a>

<!-- doccheck: body -->
```c
char buf[128];
size_t len = 0;

SSFINIPrintSection      (buf, sizeof(buf), &len, "network",             SSF_INI_CRLF);
SSFINIPrintNameBoolValue(buf, sizeof(buf), &len, "enabled", true,  SSF_INI_BOOL_YES_NO,    SSF_INI_CRLF);
SSFINIPrintNameBoolValue(buf, sizeof(buf), &len, "debug",   false, SSF_INI_BOOL_TRUE_FALSE, SSF_INI_CRLF);
/* buf == "[network]\r\nenabled=yes\r\ndebug=false\r\n" */
```

---

<a id="ssfiniprintnameintvalue"></a>

### [↑](#ssfini--ini-file-parsergenerator) [`bool SSFINIPrintNameIntValue()`](#functions)

```c
bool SSFINIPrintNameIntValue(SSFCStrOut_t ini, size_t iniSize, size_t *iniLen, SSFCStrIn_t name,
                             int64_t value, SSFINILineEnd_t lineEnding);
```

Appends a `name=value` line with a signed 64-bit integer value to the INI output buffer.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `ini` | in-out | `char *` | INI output buffer. Must not be `NULL`. Must be null-terminated. |
| `iniSize` | in | `size_t` | Total allocated size of `ini` in bytes. |
| `iniLen` | in-out | `size_t *` | Current length of text in `ini`. Updated on success. Must not be `NULL`. |
| `name` | in | `const char *` | Null-terminated name string. Must not be `NULL`. |
| `value` | in | `int64_t` | Signed integer value to write. |
| `lineEnding` | in | [`SSFINILineEnd_t`](#type-ssfiniliend-t) | Line ending style: `SSF_INI_LF` or `SSF_INI_CRLF`. |

**Returns:** `true` if the line was appended; `false` if the buffer is too small.

<a id="ex-printintvalue"></a>

<!-- doccheck: body -->
```c
char buf[128];
size_t len = 0;

SSFINIPrintSection     (buf, sizeof(buf), &len, "network",          SSF_INI_CRLF);
SSFINIPrintNameIntValue(buf, sizeof(buf), &len, "port",    8080,    SSF_INI_CRLF);
SSFINIPrintNameIntValue(buf, sizeof(buf), &len, "timeout", -1,      SSF_INI_CRLF);
/* buf == "[network]\r\nport=8080\r\ntimeout=-1\r\n" */
```

---

<a id="ssfinigobjcreate"></a>

### [↑](#ssfini--ini-file-parsergenerator) [`bool SSFINIGObjCreate()`](#functions)

Requires `SSF_INI_GOBJ_ENABLE == 1`.

```c
bool SSFINIGObjCreate(SSFCStrIn_t ini, SSFGObj_t **gobj, uint16_t maxChildren);
```

Parses a null-terminated INI string and builds a generic object tree (`SSFGObj_t`) representing
its contents. On success, `*gobj` points to a newly allocated root object that must be freed
with `SSFGObjDeInit()`.

The resulting tree has the following structure:

- The **root** node is an `SSF_OBJ_TYPE_OBJECT`.
- **Global** name=value pairs (before the first section header) become `SSF_OBJ_TYPE_STR`
  children of the root, labeled with the name.
- Each **section** becomes an `SSF_OBJ_TYPE_OBJECT` child of the root, labeled with the
  section name. Its name=value pairs become `SSF_OBJ_TYPE_STR` children labeled with the name.
- **Duplicate section** headers are merged into a single object node; entries from all
  occurrences of that section appear as children.
- All values are stored as strings. Comments are ignored.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `ini` | in | `const char *` | Null-terminated INI string to parse. Must not be `NULL`. |
| `gobj` | out | `SSFGObj_t **` | Receives the root of the newly allocated gobj tree. Must not be `NULL`. |
| `maxChildren` | in | `uint16_t` | Maximum number of children for each container node (root and sections). |

**Returns:** `true` if the INI was successfully converted; `false` on allocation failure or if
any section name, key name, or value exceeds `SSF_INI_GOBJ_CONFIG_MAX_STR_SIZE`.

<a id="ex-gobjcreate"></a>

<!-- doccheck: body -->
```c
const char ini[] = "global=42\n"
                   "[section]\n"
                   "host=localhost\n"
                   "port=8080\n";
SSFGObj_t *gobj = NULL;

if (SSFINIGObjCreate(ini, &gobj, 8))
{
    SSFGObj_t *parent = NULL;
    SSFGObj_t *child = NULL;
    SSFGPath_t path[SSF_GOBJ_CONFIG_MAX_IN_DEPTH + 1] = { { SSF_GPATH_END } };
    char val[64];

    /* Read a global value */
    SSF_GPATH_SET_KEY(path[0], "global");
    SSFGObjFindPath(gobj, path, &parent, &child);
    SSFGObjGetString(child, val, sizeof(val));
    /* val == "42" */

    /* Read a value inside a section */
    memset(path, 0, sizeof(path));
    SSF_GPATH_SET_KEY(path[0], "section"); SSF_GPATH_SET_KEY(path[1], "host");
    parent = NULL; child = NULL;
    SSFGObjFindPath(gobj, path, &parent, &child);
    SSFGObjGetString(child, val, sizeof(val));
    /* val == "localhost" */

    SSFGObjDeInit(&gobj);
}
```

---

<a id="ssfinigobjprint"></a>

### [↑](#ssfini--ini-file-parsergenerator) [`bool SSFINIGObjPrint()`](#functions)

Requires `SSF_INI_GOBJ_ENABLE == 1`.

```c
bool SSFINIGObjPrint(SSFGObj_t *gobj, SSFCStrOut_t ini, size_t iniSize, size_t *iniLen,
                     SSFINIBool_t boolType, SSFINILineEnd_t lineEnding);
```

Serializes a generic object tree into a null-terminated INI string. The gobj tree must follow
the structure produced by [`SSFINIGObjCreate()`](#ssfinigobjcreate):

- The **root** must be `SSF_OBJ_TYPE_OBJECT`.
- Direct children of the root that are leaf types (`SSF_OBJ_TYPE_STR`, `SSF_OBJ_TYPE_INT`,
  `SSF_OBJ_TYPE_BOOL`) are printed as global name=value lines.
- Direct children that are `SSF_OBJ_TYPE_OBJECT` are printed as `[section]` headers, with
  their leaf children printed as name=value lines under the section.

Global entries are printed first, followed by sections in child-list order.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `gobj` | in | `SSFGObj_t *` | Root of the gobj tree. Must not be `NULL`. Must be `SSF_OBJ_TYPE_OBJECT`. |
| `ini` | in-out | `char *` | INI output buffer. Must not be `NULL`. |
| `iniSize` | in | `size_t` | Total allocated size of `ini` in bytes. Must be > 0. |
| `iniLen` | in-out | `size_t *` | Current length of text in `ini`. Must be initialized to `0` before the first call. Updated on success. Must not be `NULL`. |
| `boolType` | in | [`SSFINIBool_t`](#type-ssfinibool-t) | Text format for `SSF_OBJ_TYPE_BOOL` values. |
| `lineEnding` | in | [`SSFINILineEnd_t`](#type-ssfiniliend-t) | Line ending style: `SSF_INI_LF` or `SSF_INI_CRLF`. |

**Returns:** `true` if the entire tree was serialized into the buffer; `false` if the buffer is
too small, the root is not an object, or a child has an unsupported type.

<a id="ex-gobjprint"></a>

<!-- doccheck: body -->
```c
/* Build a gobj tree */
SSFGObj_t *root = NULL;
SSFGObj_t *sec = NULL;
SSFGObj_t *child = NULL;

SSFGObjInit(&root, 8);
SSFGObjSetObject(root);

SSFGObjInit(&sec, 8);
SSFGObjSetLabel(sec, "network");
SSFGObjSetObject(sec);

child = NULL;
SSFGObjInit(&child, 0);
SSFGObjSetLabel(child, "host");
SSFGObjSetString(child, "localhost");
SSFGObjInsertChild(sec, child);

child = NULL;
SSFGObjInit(&child, 0);
SSFGObjSetLabel(child, "port");
SSFGObjSetInt(child, 8080);
SSFGObjInsertChild(sec, child);

SSFGObjInsertChild(root, sec);

/* Serialize to INI */
char buf[128];
size_t len = 0;

SSFINIGObjPrint(root, buf, sizeof(buf), &len, SSF_INI_BOOL_TRUE_FALSE, SSF_INI_LF);
/* buf == "[network]\nhost=localhost\nport=8080\n" */

SSFGObjDeInit(&root);
```

