# ssfargv — Command Line Argv Parser

[SSF](../../README.md) | [User Interface](../../_ui/README.md)

Parses a command line string (`cmd /opt value //flag arg ...`) into an
[`ssfgobj`](../_codec/ssfgobj.md) tree of command, options and positional arguments.

[Dependencies](#dependencies) | [Grammar](#grammar) | [Result Tree](#result-tree) | [Notes](#notes) | [Configuration](#configuration) | [Resources](#resources) | [API Summary](#api-summary) | [Function Reference](#function-reference)

<!-- doccheck: include ssfargv.h -->

<a id="dependencies"></a>

## [↑](#ssfargv--command-line-argv-parser) Dependencies

- [`ssfport.h`](../../ssfport.h)
- [`ssf.h`](../../ssf.h)
- [`ssfgobj.h`](../../_codec/ssfgobj.h)
- [`ssfstr.h`](../../_codec/ssfstr.h)

<a id="grammar"></a>

## [↑](#ssfargv--command-line-argv-parser) Grammar

```
<cmdline> ::= <cmd> ( <opt-noarg> | <opt-witharg> | <arg> )*
<cmd>         ::= [A-Za-z0-9]+
<opt-noarg>   ::= "//" [A-Za-z0-9]+
<opt-witharg> ::= "/"  [A-Za-z0-9]+ <sep> <arg>
<arg>         ::= <printable-char>+
<sep>         ::= " "+
```

`<printable-char>` is any printable ASCII character except space and `\`. In an argument,
`\ `, `\\` and `\/` stand for a space, a backslash and a slash; any other `\` sequence is an
error. Spaces before the command and between tokens are ignored.

An argument cannot start with a bare `/` (that starts an option); write `\/` instead
(`cmd \/path` gives the argument `/path`). Elsewhere `/` is an ordinary character.

<a id="result-tree"></a>

## [↑](#ssfargv--command-line-argv-parser) Result Tree

A successful `SSFArgvInit()` produces:

```
root (OBJECT)
├── "cmd"  (STR)    — the parsed command name
├── "opts" (OBJECT) — one child per option
│   ├── "<optname>" (STR) — option value, or "" for //opts
│   └── ...
└── "args" (ARRAY)  — positional arguments in order
    ├── (STR)
    └── ...
```

Find nodes with `SSFGObjFindPath()` and the [label constants](#definitions).

<a id="notes"></a>

## [↑](#ssfargv--command-line-argv-parser) Notes

- A command is required. Command and option names are case-sensitive ASCII alphanumerics.
- `/opt` must be followed by a value argument; `//opt` takes none and stores `""`.
- **Release the tree** with [`SSFArgvDeInit()`](#ssfargvdeinit). The input string is not
  modified.

<a id="configuration"></a>

## [↑](#ssfargv--command-line-argv-parser) Configuration

Options are in [`ssfport.h`](../../ssfport.h).

| Option | Default | Description |
|--------|---------|-------------|
| `SSF_CONFIG_ARGV_UNIT_TEST` | `1` | `1` compiles `SSFArgvUnitTest()` |

<a id="resources"></a>

## [↑](#ssfargv--command-line-argv-parser) Resources

Cortex-M4, arm-none-eabi-gcc `-Os`; how the ranges are measured: [README](../../README.md#interfaces). Flash counts this module only; the modules under [Dependencies](#dependencies) add their own.

| Flash | Static RAM | Peak Stack | Heap |
|-------|------------|------------|------|
| 950 B | — | 170–190 B | Yes |

- **Heap:** `SSFArgvInit()` builds a gobj tree: 4 fixed nodes (about 230 B with their labels) plus a node per option and per argument with its text, and a temporary copy of the command line (its length + 1) freed before return. Each [ssfgobj](../_codec/ssfgobj.md#resources) node takes 52 B plus its label and value, plus the allocator's per-block overhead. Typical: 0.3 to 1 KB (5 options, 5 arguments, 80 characters).
- **Peak Stack:** tree teardown follows `SSF_GOBJ_CONFIG_MAX_IN_DEPTH` (about 56 B per level).

<a id="api-summary"></a>

## [↑](#ssfargv--command-line-argv-parser) API Summary

<a id="functions"></a>

### Functions

| Function | Description |
|----------|-------------|
| [`bool SSFArgvInit(cmdLineStr, cmdLineStrSize, gobjOut, maxOpts, maxArgs)`](#ssfargvinit) | Parse a command line into a new tree |
| [`void SSFArgvDeInit(gobjInOut)`](#ssfargvdeinit) | Free the tree |

<a id="definitions"></a>

### Definitions

| Symbol | Kind | Description |
|--------|------|-------------|
| <a id="ssf-argv-cmd-str"></a>`SSF_ARGV_CMD_STR` | Constant | `"cmd"` — command label |
| <a id="ssf-argv-opts-str"></a>`SSF_ARGV_OPTS_STR` | Constant | `"opts"` — options object label |
| <a id="ssf-argv-args-str"></a>`SSF_ARGV_ARGS_STR` | Constant | `"args"` — arguments array label |

<a id="function-reference"></a>

## [↑](#ssfargv--command-line-argv-parser) Function Reference

<a id="ssfargvinit"></a>

### [↑](#ssfargv--command-line-argv-parser) [`bool SSFArgvInit()`](#functions)

```c
bool SSFArgvInit(SSFCStrIn_t cmdLineStr, size_t cmdLineStrSize, SSFGObj_t **gobjOut,
                 uint8_t maxOpts, uint8_t maxArgs);
```

Parses `cmdLineStr` per the [grammar](#grammar) into a new [tree](#result-tree).

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `cmdLineStr` | in | `const char *` | Command line. Non-`NULL`. |
| `cmdLineStrSize` | in | `size_t` | Size of `cmdLineStr`, including the terminator |
| `gobjOut` | out | `SSFGObj_t **` | Receives the tree. Non-`NULL`; `*gobjOut` must be `NULL`. |
| `maxOpts` | in | `uint8_t` | Most options allowed; may be `0` |
| `maxArgs` | in | `uint8_t` | Most positional arguments allowed; may be `0` |

**Returns:** `true` on success; `false` on a grammar error, too many options or arguments, or
an allocation failure, with `*gobjOut` left `NULL`.

<!-- doccheck: body -->
```c
SSFGObj_t *gobj = NULL;
SSFGObj_t *parent = NULL;
SSFGObj_t *child  = NULL;
SSFGPath_t path[SSF_GOBJ_CONFIG_MAX_IN_DEPTH + 1] = { { SSF_GPATH_END } };
char val[64];
size_t i;

if (SSFArgvInit("copy //verbose /dest tmp/out src.txt other.txt",
                sizeof("copy //verbose /dest tmp/out src.txt other.txt"),
                &gobj, 4, 4))
{
    SSF_GPATH_SET_KEY(path[0], SSF_ARGV_CMD_STR);
    parent = NULL; child = NULL;
    SSFGObjFindPath(gobj, path, &parent, &child);
    SSFGObjGetString(child, val, sizeof(val));
    /* val == "copy" */

    memset(path, 0, sizeof(path));
    SSF_GPATH_SET_KEY(path[0], SSF_ARGV_OPTS_STR);
    SSF_GPATH_SET_KEY(path[1], "verbose");
    parent = NULL; child = NULL;
    SSFGObjFindPath(gobj, path, &parent, &child);
    SSFGObjGetString(child, val, sizeof(val));
    /* val == "" */

    memset(path, 0, sizeof(path));
    SSF_GPATH_SET_KEY(path[0], SSF_ARGV_OPTS_STR);
    SSF_GPATH_SET_KEY(path[1], "dest");
    parent = NULL; child = NULL;
    SSFGObjFindPath(gobj, path, &parent, &child);
    SSFGObjGetString(child, val, sizeof(val));
    /* val == "tmp/out" */

    for (i = 0; i < 2; i++)
    {
        memset(path, 0, sizeof(path));
        SSF_GPATH_SET_KEY(path[0], SSF_ARGV_ARGS_STR);
        SSF_GPATH_SET_INDEX(path[1], &i);
        parent = NULL; child = NULL;
        SSFGObjFindPath(gobj, path, &parent, &child);
        SSFGObjGetString(child, val, sizeof(val));
        /* "src.txt", then "other.txt" */
    }

    SSFArgvDeInit(&gobj);
}
```

Inputs that the parser accepts:

<!-- doccheck: skip lists inputs only, the other arguments are elided -->
```c
SSFArgvInit("ls", ...);                          /* cmd only */
SSFArgvInit("ls /l file.txt", ...);              /* cmd, opt with value, arg */
SSFArgvInit("ls //all", ...);                    /* cmd, value-less opt */
SSFArgvInit("echo hello\\ world", ...);          /* arg "hello world" */
SSFArgvInit("echo C:\\\\tmp", ...);              /* arg "C:\tmp" */
SSFArgvInit("echo \\/root", ...);               /* arg "/root" */
SSFArgvInit("echo path/to/file", ...);           /* '/' is ordinary inside an arg */
SSFArgvInit("echo -dash-arg", ...);              /* '-' is ordinary */
SSFArgvInit("  cmd  arg1   arg2  ", ...);        /* extra whitespace tolerated */
```

Inputs that the parser rejects:

<!-- doccheck: skip lists inputs only, the other arguments are elided -->
```c
SSFArgvInit("",          ...);   /* no command */
SSFArgvInit("  ",        ...);   /* whitespace only - no command */
SSFArgvInit("/opt val",  ...);   /* missing command */
SSFArgvInit("cmd /opt",  ...);   /* /opt requires a following value */
SSFArgvInit("cmd a\\b",  ...);   /* \X is not a valid escape */
SSFArgvInit("cmd \t",    ...);   /* non-printable character */
SSFArgvInit("cmd!",      ...);   /* '!' is not allowed in a command name */
SSFArgvInit("cmd /path/to/file", ...); /* write \/path */
```

---

<a id="ssfargvdeinit"></a>

### [↑](#ssfargv--command-line-argv-parser) [`void SSFArgvDeInit()`](#functions)

```c
void SSFArgvDeInit(SSFGObj_t **gobjInOut);
```

Frees a tree from [`SSFArgvInit()`](#ssfargvinit) and sets `*gobjInOut` to `NULL`.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `gobjInOut` | in-out | `SSFGObj_t **` | Tree from `SSFArgvInit()`. Non-`NULL`, `*gobjInOut` non-`NULL`. |

**Returns:** nothing.

<!-- doccheck: body -->
```c
SSFGObj_t *gobj = NULL;

if (SSFArgvInit("cmd arg1", sizeof("cmd arg1"), &gobj, 4, 4))
{
    SSFArgvDeInit(&gobj);
    /* gobj == NULL */
}
```
