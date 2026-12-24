# ssfini — INI File Parser/Generator

[SSF](../../README.md) | [Codecs](../../_codec/README.md)

Reads string, boolean and integer values from INI text in memory, and appends INI lines to a
bounded buffer. Optional conversion to and from an [`ssfgobj`](ssfgobj.md) tree.

[Dependencies](#dependencies) | [Notes](#notes) | [Configuration](#configuration) | [Resources](#resources) | [API Summary](#api-summary) | [Function Reference](#function-reference)

<!-- doccheck: include ssfini.h -->

<a id="dependencies"></a>

## [↑](#ssfini--ini-file-parsergenerator) Dependencies

- [`ssfport.h`](../../ssfport.h)
- [`ssfstr`](ssfstr.md), [`ssfdec`](ssfdec.md)
- [`ssfgobj.h`](../../_codec/ssfgobj.h) — only when `SSF_INI_GOBJ_ENABLE == 1`

<a id="notes"></a>

## [↑](#ssfini--ini-file-parsergenerator) Notes

- `section` `NULL` means the global scope (lines before the first section). `index` picks among
  repeated names (0-based); repeated sections are searched as one.
- Generators append at `*iniLen` (start at `0`) and keep the buffer NUL terminated. On `false`
  nothing is appended. A section, name or value with a line break is refused, as it would add
  lines of its own. Nothing else is checked: one with whitespace, or a name that starts with `[`,
  `;` or `#`, reads back differently, and comment text is written as is.
- **Parsing rules** (forgiving; no quoting, escapes or line continuation):
  - Lines end at `\n`, `\r` or NUL. Whitespace is space or tab; leading whitespace is skipped.
  - `;` or `#` starts a comment line.
  - `[name]`: whitespace after `[` is skipped; the name ends at `]` or whitespace; the rest of the
    line is ignored. Without a `]` the line is not a section: `[abc=5` is the name `[abc`.
  - `name=value`: the name ends at whitespace or `=`; the rest up to `=` is ignored, so
    `foo bar=5` sets `foo`; whitespace after `=` is skipped; the value ends at whitespace or end
    of line and may be empty. So values cannot contain whitespace.
  - Names and sections are case-sensitive. Booleans, case-insensitive: `1`/`yes`/`true`/`on`,
    `0`/`no`/`false`/`off`.

<a id="configuration"></a>

## [↑](#ssfini--ini-file-parsergenerator) Configuration

Options are in [`ssfini_opt.h`](../../_opt/ssfini_opt.h).

| Option | Default | Description |
|--------|---------|-------------|
| `SSF_INI_CONFIG_MAX_IN_LEN` | `2047` | Longest INI text the parser accepts, without the NUL; lookups and `SSFINIGObjCreate()` return `false` for a longer one |
| `SSF_INI_GOBJ_ENABLE` | `1` | `1` adds [`SSFINIGObjCreate()`](#ssfinigobjcreate) and [`SSFINIGObjPrint()`](#ssfinigobjprint) and the `ssfgobj` dependency; about 0.8 KB of code |
| `SSF_INI_GOBJ_CONFIG_MAX_STR_SIZE` | `256` | Longest section, name or value in the gobj functions; each of those functions has a buffer this size on the stack |

<a id="resources"></a>

## [↑](#ssfini--ini-file-parsergenerator) Resources

Cortex-M4, arm-none-eabi-gcc `-Os`; how the ranges are measured: [README](../../README.md#interfaces). Flash counts this module only; the modules under [Dependencies](#dependencies) add their own.

| Flash | Static RAM | Peak Stack | Heap |
|-------|------------|------------|------|
| 2.0–2.8 KB | — | 220 B–1.1 KB | Yes |

- **Flash and Peak Stack:** `SSF_INI_GOBJ_ENABLE` `1` adds about 0.8 KB of code and puts `SSF_INI_GOBJ_CONFIG_MAX_STR_SIZE` string buffers on the stack (1.1 KB at the default 256).
- **Heap:** only `SSFINIGObjCreate()`, one [ssfgobj](ssfgobj.md#resources) node per section and per name/value: 52 B plus label and value lengths, plus allocator overhead. Typical: 1 to 4 KB for 20 to 60 nodes.

<a id="api-summary"></a>

## [↑](#ssfini--ini-file-parsergenerator) API Summary

<a id="functions"></a>

### Functions

| Function | Description |
|----------|-------------|
| [`bool SSFINIIsSectionPresent(ini, section)`](#ssfiniissectionpresent) | Section exists? |
| [`bool SSFINIIsNameValuePresent(ini, section, name, index)`](#ssfiniisnamevaluepresent) | Name/value exists? |
| [`bool SSFINIGetStrValue(ini, section, name, index, strOut, strSize, strLenOutOpt)`](#ssfinigetstrvalue) | Value as a string |
| [`bool SSFINIGetBoolValue(ini, section, name, index, valueOut)`](#ssfinigetboolvalue) | Value as a boolean |
| [`bool SSFINIGetIntValue(ini, section, name, index, valueOut)`](#ssfinigetintvalue) | Value as an `int64_t` |
| [`bool SSFINIPrintComment(iniOut, iniSize, iniLenInOut, text, commentType, lineEnding)`](#ssfiniprintcomment) | Append a comment line |
| [`bool SSFINIPrintSection(iniOut, iniSize, iniLenInOut, section, lineEnding)`](#ssfiniprintsection) | Append `[section]` |
| [`bool SSFINIPrintNameStrValue(iniOut, iniSize, iniLenInOut, name, value, lineEnding)`](#ssfiniprintnamestrvalue) | Append `name=string` |
| [`bool SSFINIPrintNameBoolValue(iniOut, iniSize, iniLenInOut, name, value, boolType, lineEnding)`](#ssfiniprintnameboolvalue) | Append `name=bool` |
| [`bool SSFINIPrintNameIntValue(iniOut, iniSize, iniLenInOut, name, value, lineEnding)`](#ssfiniprintnameintvalue) | Append `name=integer` |
| [`bool SSFINIGObjCreate(ini, gobjOut, maxChildren)`](#ssfinigobjcreate) | INI to gobj tree (`SSF_INI_GOBJ_ENABLE`) |
| [`bool SSFINIGObjPrint(gobj, iniOut, iniSize, iniLenInOut, boolType, lineEnding)`](#ssfinigobjprint) | gobj tree to INI (`SSF_INI_GOBJ_ENABLE`) |

### Definitions

| Symbol | Kind | Description |
|--------|------|-------------|
| <a id="type-ssfiniliend-t"></a>`SSFINILineEnd_t` | Enum | Line ending: `SSF_INI_LF` (`\n`), `SSF_INI_CRLF` (`\r\n`) |
| <a id="type-ssfinibool-t"></a>`SSFINIBool_t` | Enum | Boolean text: `SSF_INI_BOOL_1_0`, `_YES_NO`, `_ON_OFF`, `_TRUE_FALSE` |
| <a id="type-ssfinicomment-t"></a>`SSFINIComment_t` | Enum | Comment prefix: `SSF_INI_COMMENT_SEMI` (`;`), `_HASH` (`#`), `_NONE` |

<a id="function-reference"></a>

## [↑](#ssfini--ini-file-parsergenerator) Function Reference

<a id="ssfiniissectionpresent"></a>

### [↑](#ssfini--ini-file-parsergenerator) [`bool SSFINIIsSectionPresent()`](#functions)

```c
bool SSFINIIsSectionPresent(SSFCStrIn_t ini, SSFCStrIn_t section);
```

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `ini` | in | `const char *` | INI text. Non-`NULL`. |
| `section` | in | `const char *` | Section name, non-empty; `NULL` for the global scope |

**Returns:** `true` if `[section]` is present; always `true` for `NULL`.

The parser examples below all use this INI source string:

```c
const char ini[] = "global=42\r\n"
                   "[section]\r\n"
                   "name=yes\r\n"
                   "name=0\r\n"
                   "host=localhost\r\n";
```

<!-- doccheck: body -->
```c
extern const char ini[];   /* the INI source string above */
SSFINIIsSectionPresent(ini, "section");   /* returns true  */
SSFINIIsSectionPresent(ini, "Section");   /* returns false */
SSFINIIsSectionPresent(ini, "other");     /* returns false */
```

---

<a id="ssfiniisnamevaluepresent"></a>

### [↑](#ssfini--ini-file-parsergenerator) [`bool SSFINIIsNameValuePresent()`](#functions)

```c
bool SSFINIIsNameValuePresent(SSFCStrIn_t ini, SSFCStrIn_t section, SSFCStrIn_t name,
                               uint8_t index);
```

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `ini` | in | `const char *` | INI text. Non-`NULL`. |
| `section` | in | `const char *` | Section, or `NULL` for global |
| `name` | in | `const char *` | Name, non-empty. Non-`NULL`. |
| `index` | in | `uint8_t` | Occurrence, 0-based |

**Returns:** `true` if that occurrence exists.

<!-- doccheck: body -->
```c
extern const char ini[];   /* the INI source string above */
SSFINIIsNameValuePresent(ini, NULL,      "global", 0);   /* returns true  */
SSFINIIsNameValuePresent(ini, NULL,      "global", 1);   /* returns false */

SSFINIIsNameValuePresent(ini, "section", "name", 0);     /* returns true  */
SSFINIIsNameValuePresent(ini, "section", "name", 1);     /* returns true  */
SSFINIIsNameValuePresent(ini, "section", "name", 2);     /* returns false */
```

---

<a id="ssfinigetstrvalue"></a>

### [↑](#ssfini--ini-file-parsergenerator) [`bool SSFINIGetStrValue()`](#functions)

```c
bool SSFINIGetStrValue(SSFCStrIn_t ini, SSFCStrIn_t section, SSFCStrIn_t name, uint8_t index,
                       SSFCStrOut_t strOut, size_t strSize, size_t *strLenOutOpt);
```

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `ini` | in | `const char *` | INI text. Non-`NULL`. |
| `section` | in | `const char *` | Section, or `NULL` for global |
| `name` | in | `const char *` | Name, non-empty. Non-`NULL`. |
| `index` | in | `uint8_t` | Occurrence, 0-based |
| `strOut` | out | `char *` | Value, NUL terminated. Non-`NULL`. |
| `strSize` | in | `size_t` | Size of `strOut`. `>= 1`. |
| `strLenOutOpt` | out | `size_t *` | Value length, set even when `strOut` is too small. May be `NULL`. |

**Returns:** `true` if found and copied; `false` if not found (`strOut` is unchanged) or `strOut` is too
small (`strOut` is `""`).

<!-- doccheck: body -->
```c
extern const char ini[];   /* the INI source string above */
char val[32];
size_t valLen;

if (SSFINIGetStrValue(ini, "section", "name", 0, val, sizeof(val), &valLen))
{
    /* val == "yes", valLen == 3 */
}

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
                        bool *valueOut);
```

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `ini` | in | `const char *` | INI text. Non-`NULL`. |
| `section` | in | `const char *` | Section, or `NULL` for global |
| `name` | in | `const char *` | Name, non-empty. Non-`NULL`. |
| `index` | in | `uint8_t` | Occurrence, 0-based |
| `valueOut` | out | `bool *` | Value. Non-`NULL`. |

**Returns:** `false` if not found or not a [boolean word](#notes). `*valueOut` is then unchanged, so it
can hold a default.

<!-- doccheck: body -->
```c
extern const char ini[];   /* the INI source string above */
bool b;

if (SSFINIGetBoolValue(ini, "section", "name", 0, &b))
{
    /* b == true */
}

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
                       int64_t *valueOut);
```

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `ini` | in | `const char *` | INI text. Non-`NULL`. |
| `section` | in | `const char *` | Section, or `NULL` for global |
| `name` | in | `const char *` | Name, non-empty. Non-`NULL`. |
| `index` | in | `uint8_t` | Occurrence, 0-based |
| `valueOut` | out | `int64_t *` | Value. Non-`NULL`. |

**Returns:** `false` if not found or not a decimal integer, such as `0x10` or `12abc`. A fraction or
exponent is accepted and the value truncated (`3.7` is 3, `1e2` is 100). Also `false` if the value does not fit
`int64_t` or is over 31 characters.

<!-- doccheck: body -->
```c
extern const char ini[];   /* the INI source string above */
int64_t n;

if (SSFINIGetIntValue(ini, NULL, "global", 0, &n))
{
    /* n == 42 */
}

if (SSFINIGetIntValue(ini, "section", "name", 1, &n))
{
    /* n == 0 */
}
```

---

<a id="ssfiniprintcomment"></a>

### [↑](#ssfini--ini-file-parsergenerator) [`bool SSFINIPrintComment()`](#functions)

```c
bool SSFINIPrintComment(SSFCStrOut_t iniOut, size_t iniSize, size_t *iniLenInOut, SSFCStrIn_t text,
                        SSFINIComment_t commentType, SSFINILineEnd_t lineEnding);
```

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `iniOut` | out | `char *` | Output; written from `*iniLenInOut`. Non-`NULL`. |
| `iniSize` | in | `size_t` | Size of `iniOut`. `> 0`. |
| `iniLenInOut` | in-out | `size_t *` | Length so far; advanced on success. Non-`NULL`. |
| `text` | in | `const char *` | Comment text, without the prefix. Non-`NULL`. |
| `commentType` | in | [`SSFINIComment_t`](#type-ssfinicomment-t) | Prefix |
| `lineEnding` | in | [`SSFINILineEnd_t`](#type-ssfiniliend-t) | Line ending |

**Returns:** `false` if the line does not fit.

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
bool SSFINIPrintSection(SSFCStrOut_t iniOut, size_t iniSize, size_t *iniLenInOut,
                        SSFCStrIn_t section, SSFINILineEnd_t lineEnding);
```

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `iniOut` | out | `char *` | Output; written from `*iniLenInOut`. Non-`NULL`. |
| `iniSize` | in | `size_t` | Size of `iniOut`. `> 0`. |
| `iniLenInOut` | in-out | `size_t *` | Length so far; advanced on success. Non-`NULL`. |
| `section` | in | `const char *` | Section name, non-empty, without brackets. Non-`NULL`. |
| `lineEnding` | in | [`SSFINILineEnd_t`](#type-ssfiniliend-t) | Line ending |

**Returns:** `false` if the line does not fit, or `section` holds a `\r` or `\n`.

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
bool SSFINIPrintNameStrValue(SSFCStrOut_t iniOut, size_t iniSize, size_t *iniLenInOut,
                             SSFCStrIn_t name, SSFCStrIn_t value, SSFINILineEnd_t lineEnding);
```

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `iniOut` | out | `char *` | Output; written from `*iniLenInOut`. Non-`NULL`. |
| `iniSize` | in | `size_t` | Size of `iniOut`. `> 0`. |
| `iniLenInOut` | in-out | `size_t *` | Length so far; advanced on success. Non-`NULL`. |
| `name` | in | `const char *` | Name, non-empty. Non-`NULL`. |
| `value` | in | `const char *` | Value. Non-`NULL`. |
| `lineEnding` | in | [`SSFINILineEnd_t`](#type-ssfiniliend-t) | Line ending |

**Returns:** `false` if the line does not fit, or `name` or `value` holds a `\r` or `\n`.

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
bool SSFINIPrintNameBoolValue(SSFCStrOut_t iniOut, size_t iniSize, size_t *iniLenInOut,
                              SSFCStrIn_t name, bool value, SSFINIBool_t boolType,
                              SSFINILineEnd_t lineEnding);
```

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `iniOut` | out | `char *` | Output; written from `*iniLenInOut`. Non-`NULL`. |
| `iniSize` | in | `size_t` | Size of `iniOut`. `> 0`. |
| `iniLenInOut` | in-out | `size_t *` | Length so far; advanced on success. Non-`NULL`. |
| `name` | in | `const char *` | Name, non-empty. Non-`NULL`. |
| `value` | in | `bool` | Value |
| `boolType` | in | [`SSFINIBool_t`](#type-ssfinibool-t) | Text form |
| `lineEnding` | in | [`SSFINILineEnd_t`](#type-ssfiniliend-t) | Line ending |

**Returns:** `false` if the line does not fit, or `name` holds a `\r` or `\n`.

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
bool SSFINIPrintNameIntValue(SSFCStrOut_t iniOut, size_t iniSize, size_t *iniLenInOut,
                             SSFCStrIn_t name, int64_t value, SSFINILineEnd_t lineEnding);
```

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `iniOut` | out | `char *` | Output; written from `*iniLenInOut`. Non-`NULL`. |
| `iniSize` | in | `size_t` | Size of `iniOut`. `> 0`. |
| `iniLenInOut` | in-out | `size_t *` | Length so far; advanced on success. Non-`NULL`. |
| `name` | in | `const char *` | Name, non-empty. Non-`NULL`. |
| `value` | in | `int64_t` | Value |
| `lineEnding` | in | [`SSFINILineEnd_t`](#type-ssfiniliend-t) | Line ending |

**Returns:** `false` if the line does not fit, or `name` holds a `\r` or `\n`.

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
bool SSFINIGObjCreate(SSFCStrIn_t ini, SSFGObj_t **gobjOut, uint16_t maxChildren);
```

Builds a gobj tree from INI text; free it with `SSFGObjDeInit()`. The root is an object;
global names become string children of the root; each section becomes an object child holding
its names as string children. Repeated sections merge. All values are strings. A section named
like a global name is refused, since the name would hide it from a path lookup.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `ini` | in | `const char *` | INI text. Non-`NULL`. |
| `gobjOut` | out | `SSFGObj_t **` | Root of the new tree. Non-`NULL`. |
| `maxChildren` | in | `uint16_t` | Child limit of the root and of each section |

**Returns:** `false` on allocation failure, INI text longer than `SSF_INI_CONFIG_MAX_IN_LEN`, more
than `maxChildren` children, a section, name or value longer than
`SSF_INI_GOBJ_CONFIG_MAX_STR_SIZE`, or a section with a global name's name; nothing is left
allocated.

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

    SSF_GPATH_SET_KEY(path[0], "global");
    SSFGObjFindPath(gobj, path, &parent, &child);
    SSFGObjGetString(child, val, sizeof(val));
    /* val == "42" */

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
bool SSFINIGObjPrint(SSFGObj_t *gobj, SSFCStrOut_t iniOut, size_t iniSize, size_t *iniLenInOut,
                     SSFINIBool_t boolType, SSFINILineEnd_t lineEnding);
```

Appends a gobj tree shaped like [`SSFINIGObjCreate()`](#ssfinigobjcreate) output as INI: first
the root's leaf children (string, int or bool) as global lines, then each object child as a
`[section]` with its leaf children.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `gobj` | in | `SSFGObj_t *` | Root object. Non-`NULL`. |
| `iniOut` | out | `char *` | Output; written from `*iniLenInOut`. Non-`NULL`. |
| `iniSize` | in | `size_t` | Size of `iniOut`. `> 0`. |
| `iniLenInOut` | in-out | `size_t *` | Length so far (`0` to start); advanced. Non-`NULL`. |
| `boolType` | in | [`SSFINIBool_t`](#type-ssfinibool-t) | Text form of bool values |
| `lineEnding` | in | [`SSFINILineEnd_t`](#type-ssfiniliend-t) | Line ending |

**Returns:** `false` if the root is not an object, a child has another type or an empty label, or
the output does not fit; lines already appended stay. An empty tree appends nothing and returns
`true`. `iniOut` is NUL terminated either way, unless `*iniLenInOut` is not below `iniSize`, which
returns `false` and writes nothing.

<!-- doccheck: body -->
```c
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

char buf[128];
size_t len = 0;

SSFINIGObjPrint(root, buf, sizeof(buf), &len, SSF_INI_BOOL_TRUE_FALSE, SSF_INI_LF);
/* buf == "[network]\nhost=localhost\nport=8080\n" */

SSFGObjDeInit(&root);
```

