# ssfcli — CLI Framework

[SSF](../../README.md) | [User Interface](../../_ui/README.md)

Interactive command shell for embedded systems, built on the [VT100 line editor](ssfvted.md)
and the [argv parser](ssfargv.md): register commands with handlers, then feed input bytes to
[`SSFCLIProcessChar()`](#ssfcliprocesschar).

[Dependencies](#dependencies) | [Notes](#notes) | [Configuration](#configuration) | [Resources](#resources) | [API Summary](#api-summary) | [Function Reference](#function-reference) | [Complete Example](#complete-example)

<!-- doccheck: include ssfcli.h -->

<a id="dependencies"></a>

## [↑](#ssfcli--cli-framework) Dependencies

- [`ssfport.h`](../../ssfport.h), [`ssf.h`](../../ssf.h), [`ssfassert.h`](../../ssfassert.h)
- [`ssfvted`](ssfvted.md), [`ssfargv`](ssfargv.md), [`ssfll`](../_struct/ssfll.md), [`ssfgobj`](../_codec/ssfgobj.md)

<a id="notes"></a>

## [↑](#ssfcli--cli-framework) Notes

- **Zero before the first `Init`:** the `SSFVTEdContext_t`, the `SSFCLIContext_t` and each
  `SSFCLICmd_t` (`SSFCLICmd_t c = {0};` or static storage).
- Initialize the editor with [`SSFVTEdInit()`](ssfvted.md#ssfvtedinit) before
  [`SSFCLIInit()`](#ssfcliinit); the CLI only keeps a pointer to it.
- **Handlers** return `true` on success; on `false` the CLI prints the command's
  `cmdSyntaxStr`.
- An unknown command or an empty line prints the command list; a line that does not parse
  prints the command-line grammar.
- Each line is parsed onto the heap by [`ssfargv`](ssfargv.md) and freed after the handler
  returns, so strings from the getters are valid only inside the handler.
- A context must be used from one thread at a time; separate contexts are independent.

<a id="configuration"></a>

## [↑](#ssfcli--cli-framework) Configuration

Options are in [`ssfcli_opt.h`](../../_opt/ssfcli_opt.h).

| Option | Default | Description |
|--------|---------|-------------|
| <a id="cfg-max-opts"></a>`SSF_CLI_MAX_OPTS` | `5` | Most options (`/opt`, `//opt`) per line |
| <a id="cfg-max-args"></a>`SSF_CLI_MAX_ARGS` | `5` | Most positional arguments per line |
| <a id="cfg-max-line-size"></a>`SSF_CLI_MAX_CMD_LINE_SIZE` | `80` | Line buffer size, NUL included |
| <a id="cfg-max-cmds"></a>`SSF_CLI_MAX_CMDS` | `10` | Most commands per context |
| <a id="cfg-max-hist"></a>`SSF_CLI_MAX_CMD_HIST` | `6` | Most history entries |

<a id="resources"></a>

## [↑](#ssfcli--cli-framework) Resources

Cortex-M4, arm-none-eabi-gcc `-Os`; how the ranges are measured: [README](../../README.md#interfaces). Flash counts this module only; the modules under [Dependencies](#dependencies) add their own.

| Flash | Static RAM | Peak Stack | Heap |
|-------|------------|------------|------|
| 2.2 KB | — | 290–320 B | Yes |

- **Heap:** each processed line is parsed by [ssfargv](ssfargv.md#resources) (0.3 to 1 KB at the `SSF_CLI_MAX_OPTS` / `MAX_ARGS` / `MAX_CMD_LINE_SIZE` defaults), freed after the command handler returns.
- **Peak Stack:** add the command handler's own stack.

<a id="api-summary"></a>

## [↑](#ssfcli--cli-framework) API Summary

<a id="functions"></a>

### Functions

| Function | Description |
|----------|-------------|
| [`void SSFCLIInit(context, maxCmds, maxCmdHist, cmdHistBufOpt, cmdHistBufSize, vtEdCtx)`](#ssfcliinit) | Initialize a CLI context |
| [`void SSFCLIDeInit(context)`](#ssfclideinit) | Deinitialize a CLI context |
| [`void SSFCLIInitCmd(context, cmd)`](#ssfcliinitcmd) | Register a command |
| [`void SSFCLIDeInitCmd(context, cmd)`](#ssfclideinitcmd) | Unregister a command |
| [`void SSFCLIProcessChar(context, inChar)`](#ssfcliprocesschar) | Process one input byte |
| [`bool SSFCLIGObjGetOptArgStrRef(optStr, gobjOpts, strOut, strLenOut)`](#ssfcligobjgetoptargstrref) | Get an option's argument string |
| [`bool SSFCLIGObjGetIsOpt(optStr, gobjOpts)`](#ssfcligobjgetisopt) | Is a value-less option present? |
| [`bool SSFCLIGObjGetArgStrRef(argIndex, gobjArgs, strOut, strLenOut)`](#ssfcligobjgetargstrref) | Get a positional argument string |

### Definitions

| Symbol | Kind | Description |
|--------|------|-------------|
| <a id="type-handler"></a>`SSFCLIHandler_t` | Typedef | `bool (*)(SSFGObj_t *gobjCmd, uint32_t numOpts, SSFGObj_t *gobjOpts, uint32_t numArgs, SSFGObj_t *gobjArgs, SSFVTEdWriteStdoutFn_t writeStdoutFn)` — command handler |
| <a id="type-cmd"></a>`SSFCLICmd_t` | Struct | Command: `item` (list link), `cmdStr` (name), `cmdSyntaxStr` (usage), `cmdFn` ([`SSFCLIHandler_t`](#type-handler)) |
| <a id="type-context"></a>`SSFCLIContext_t` | Struct | CLI context; opaque |

<a id="function-reference"></a>

## [↑](#ssfcli--cli-framework) Function Reference

<a id="ssfcliinit"></a>

### [↑](#ssfcli--cli-framework) [`void SSFCLIInit()`](#functions)

```c
void SSFCLIInit(SSFCLIContext_t *context, uint16_t maxCmds, uint8_t maxCmdHist,
                uint8_t *cmdHistBufOpt, size_t cmdHistBufSize, SSFVTEdContext_t *vtEdCtx);
```

Initializes a CLI context over an initialized editor. Zeroes the history buffer.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `context` | in-out | [`SSFCLIContext_t *`](#type-context) | Zeroed context. Non-`NULL`. |
| `maxCmds` | in | `uint16_t` | Most commands, 1..`SSF_CLI_MAX_CMDS` |
| `maxCmdHist` | in | `uint8_t` | History entries, 0..`SSF_CLI_MAX_CMD_HIST`; `0` disables history. |
| `cmdHistBufOpt` | in | `uint8_t *` | History buffer; `NULL` if `maxCmdHist` is `0`. |
| `cmdHistBufSize` | in | `size_t` | `0` if `maxCmdHist` is `0`, else at least `vtEdCtx->lineSize * maxCmdHist` |
| `vtEdCtx` | in | `SSFVTEdContext_t *` | Editor after [`SSFVTEdInit()`](ssfvted.md#ssfvtedinit). Non-`NULL`. |

**Returns:** nothing; invalid arguments trap via `SSF_REQUIRE`.

**Example:**

<!-- doccheck: body -->
```c
void myWriteFn(const uint8_t *data, size_t dataLen);
SSFVTEdContext_t vtctx;
SSFCLIContext_t clictx;
char lineBuf[SSF_CLI_MAX_CMD_LINE_SIZE];
uint8_t histBuf[SSF_CLI_MAX_CMD_HIST * SSF_CLI_MAX_CMD_LINE_SIZE];

memset(&vtctx, 0, sizeof(vtctx));
SSFVTEdInit(&vtctx, (SSFCStrOut_t)lineBuf, sizeof(lineBuf), myWriteFn);

memset(&clictx, 0, sizeof(clictx));
SSFCLIInit(&clictx, SSF_CLI_MAX_CMDS, SSF_CLI_MAX_CMD_HIST,
           histBuf, sizeof(histBuf), &vtctx);
```

---

<a id="ssfclideinit"></a>

### [↑](#ssfcli--cli-framework) [`void SSFCLIDeInit()`](#functions)

```c
void SSFCLIDeInit(SSFCLIContext_t *context);
```

Deinitializes a context, which may then be initialized again. Remove every command first.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `context` | in-out | [`SSFCLIContext_t *`](#type-context) | Initialized context with no commands. Non-`NULL`. |

**Returns:** nothing.

**Example:**

<!-- doccheck: body -->
```c
SSFCLIContext_t clictx;
SSFCLICmd_t myCmd;

SSFCLIDeInitCmd(&clictx, &myCmd);    /* remove all commands first */
SSFCLIDeInit(&clictx);
```

---

<a id="ssfcliinitcmd"></a>

### [↑](#ssfcli--cli-framework) [`void SSFCLIInitCmd()`](#functions)

```c
void SSFCLIInitCmd(SSFCLIContext_t *context, SSFCLICmd_t *cmd);
```

Registers a command. Asserts if `maxCmds` commands are already registered.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `context` | in-out | [`SSFCLIContext_t *`](#type-context) | Initialized context. Non-`NULL`. |
| `cmd` | in-out | [`SSFCLICmd_t *`](#type-cmd) | Zeroed `item`, with `cmdStr`, `cmdSyntaxStr` and `cmdFn` set. Non-`NULL`. |

**Returns:** nothing.

**Example:**

<!-- doccheck: body -->
```c
SSFCLIContext_t clictx;
bool helpHandler(SSFGObj_t *gobjCmd, uint32_t numOpts, SSFGObj_t *gobjOpts, uint32_t numArgs,
                 SSFGObj_t *gobjArgs, SSFVTEdWriteStdoutFn_t writeStdoutFn);
SSFCLICmd_t helpCmd = { {0}, "help", "help", helpHandler };
SSFCLIInitCmd(&clictx, &helpCmd);
```

---

<a id="ssfclideinitcmd"></a>

### [↑](#ssfcli--cli-framework) [`void SSFCLIDeInitCmd()`](#functions)

```c
void SSFCLIDeInitCmd(SSFCLIContext_t *context, SSFCLICmd_t *cmd);
```

Unregisters a command. Asserts if it is not registered.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `context` | in-out | [`SSFCLIContext_t *`](#type-context) | Initialized context. Non-`NULL`. |
| `cmd` | in-out | [`SSFCLICmd_t *`](#type-cmd) | Registered command. Non-`NULL`. |

**Returns:** nothing.

**Example:**

<!-- doccheck: body -->
```c
SSFCLIContext_t clictx;
SSFCLICmd_t helpCmd;

SSFCLIDeInitCmd(&clictx, &helpCmd);
```

---

<a id="ssfcliprocesschar"></a>

### [↑](#ssfcli--cli-framework) [`void SSFCLIProcessChar()`](#functions)

```c
void SSFCLIProcessChar(SSFCLIContext_t *context, uint8_t inChar);
```

Feeds one input byte through the [editor](ssfvted.md#ssfvtedprocesschar), which handles
editing. The CLI handles:

- **Enter:** saves a non-empty line to history, runs the matching command (or prints help, see
  [Notes](#notes)), then clears the line and redraws the prompt.
- **Ctrl-C:** clears the line and redraws the prompt.
- **Up / Down:** recall the previous / next history entry.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `context` | in-out | [`SSFCLIContext_t *`](#type-context) | Initialized context. Non-`NULL`. |
| `inChar` | in | `uint8_t` | Input byte |

**Returns:** nothing.

**Example:**

<!-- doccheck: body -->
```c
SSFCLIContext_t clictx;
uint8_t myReadByte(void);

while (true)
{
    uint8_t ch = myReadByte();
    SSFCLIProcessChar(&clictx, ch);
}
```

---

<a id="ssfcligobjgetoptargstrref"></a>

### [↑](#ssfcli--cli-framework) [`bool SSFCLIGObjGetOptArgStrRef()`](#functions)

```c
bool SSFCLIGObjGetOptArgStrRef(SSFCStrOut_t optStr, SSFGObj_t *gobjOpts,
                               SSFCStrOut_t *strOut, size_t *strLenOut);
```

Gets the argument of option `optStr`. A value-less option (`//opt`) gives `*strLenOut` `0`.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `optStr` | in | `char *` | Option name. Non-`NULL`. |
| `gobjOpts` | in | `SSFGObj_t *` | Handler's `gobjOpts`. Non-`NULL`. |
| `strOut` | out | `char **` | Argument string, valid inside the handler. Non-`NULL`. |
| `strLenOut` | out | `size_t *` | Its length. Non-`NULL`. |

**Returns:** `true` if the option is present.

**Example:**

```c
bool myHandler(SSFGObj_t *gobjCmd, uint32_t numOpts, SSFGObj_t *gobjOpts,
               uint32_t numArgs, SSFGObj_t *gobjArgs,
               SSFVTEdWriteStdoutFn_t writeStdoutFn)
{
    SSFCStrOut_t str;
    size_t strLen;

    /* Look up /dest <path> */
    if (SSFCLIGObjGetOptArgStrRef("dest", gobjOpts, &str, &strLen))
    {
        writeStdoutFn((const uint8_t *)str, strLen);
    }
    return true;
}
```

---

<a id="ssfcligobjgetisopt"></a>

### [↑](#ssfcli--cli-framework) [`bool SSFCLIGObjGetIsOpt()`](#functions)

```c
bool SSFCLIGObjGetIsOpt(SSFCStrOut_t optStr, SSFGObj_t *gobjOpts);
```

Checks for value-less option `//optStr`.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `optStr` | in | `char *` | Option name. Non-`NULL`. |
| `gobjOpts` | in | `SSFGObj_t *` | Handler's `gobjOpts`. Non-`NULL`. |

**Returns:** `true` if present without a value; `false` if absent or given as `/opt value`.

**Example:**

<!-- doccheck: skip continues the example above -->
```c
if (SSFCLIGObjGetIsOpt("verbose", gobjOpts))
{
    /* verbose mode is on */
}
```

---

<a id="ssfcligobjgetargstrref"></a>

### [↑](#ssfcli--cli-framework) [`bool SSFCLIGObjGetArgStrRef()`](#functions)

```c
bool SSFCLIGObjGetArgStrRef(size_t argIndex, SSFGObj_t *gobjArgs,
                            SSFCStrOut_t *strOut, size_t *strLenOut);
```

Gets positional argument `argIndex` (zero-based).

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `argIndex` | in | `size_t` | Index. `< SSF_CLI_MAX_ARGS`. |
| `gobjArgs` | in | `SSFGObj_t *` | Handler's `gobjArgs`. Non-`NULL`. |
| `strOut` | out | `char **` | Argument string, valid inside the handler. Non-`NULL`. |
| `strLenOut` | out | `size_t *` | Its length. Non-`NULL`. |

**Returns:** `true` if the argument exists.

**Example:**

<!-- doccheck: skip continues the example above -->
```c
size_t i;
SSFCStrOut_t str;
size_t strLen;

for (i = 0; i < numArgs; i++)
{
    if (SSFCLIGObjGetArgStrRef(i, gobjArgs, &str, &strLen) == false) return false;
    writeStdoutFn((const uint8_t *)str, strLen);
}
```

---

<a id="complete-example"></a>

## [↑](#ssfcli--cli-framework) Complete Example

A console program with three commands: `help`, `echo` and `math`.

<!-- doccheck: skip a Windows console program, uses conio.h -->
```c
#include <string.h>
#include <stdio.h>
#include <conio.h>
#include "ssfport.h"
#include "ssfassert.h"
#include "ssfvted.h"
#include "ssfcli.h"
#include "ssfdec.h"

void writeFn(const uint8_t *data, size_t dataLen)
{
    size_t i;

    SSF_REQUIRE(data != NULL);
    for (i = 0; i < dataLen; i++) { putchar(data[i]); }
}

bool help(SSFGObj_t *gobjCmd, uint32_t numOpts, SSFGObj_t *gobjOpts,
          uint32_t numArgs, SSFGObj_t *gobjArgs,
          SSFVTEdWriteStdoutFn_t writeStdoutFn)
{
    SSF_UNUSED_PTR(gobjCmd);
    SSF_UNUSED_PTR(gobjOpts);
    SSF_UNUSED_PTR(gobjArgs);

    if ((numOpts > 0) || (numArgs > 0)) return false;

    writeStdoutFn((const uint8_t *)"This is help output.\r\n",
                  strlen("This is help output.\r\n"));
    return true;
}

bool echo(SSFGObj_t *gobjCmd, uint32_t numOpts, SSFGObj_t *gobjOpts,
          uint32_t numArgs, SSFGObj_t *gobjArgs,
          SSFVTEdWriteStdoutFn_t writeStdoutFn)
{
    SSFCStrOut_t str;
    size_t strLen;
    size_t i;

    SSF_UNUSED_PTR(gobjCmd);
    SSF_UNUSED_PTR(gobjOpts);

    if ((numOpts != 0) || (numArgs == 0)) return false;

    for (i = 0; i < numArgs; i++)
    {
        if (SSFCLIGObjGetArgStrRef(i, gobjArgs, &str, &strLen) == false) return false;
        writeStdoutFn((const uint8_t *)str, strLen);
    }
    return true;
}

bool math(SSFGObj_t *gobjCmd, uint32_t numOpts, SSFGObj_t *gobjOpts,
          uint32_t numArgs, SSFGObj_t *gobjArgs,
          SSFVTEdWriteStdoutFn_t writeStdoutFn)
{
    bool hasAddOpt;
    bool hasSubOpt;
    SSFCStrOut_t str;
    char strBuf[SSF_DEC_MAX_STR_SIZE];
    size_t strLen;
    int64_t mult = 1;
    int64_t arg1;
    int64_t arg2;

    SSF_UNUSED_PTR(gobjCmd);

    if ((numOpts < 1) || (numArgs != 2)) return false;

    /* Must have exactly one of //add or //sub */
    hasAddOpt = SSFCLIGObjGetIsOpt("add", gobjOpts);
    hasSubOpt = SSFCLIGObjGetIsOpt("sub", gobjOpts);
    if ((hasAddOpt && hasSubOpt) ||
        ((hasAddOpt == false) && (hasSubOpt == false))) return false;

    /* Optional /mult <int> multiplier */
    if (SSFCLIGObjGetOptArgStrRef("mult", gobjOpts, &str, &strLen))
    {
        if (SSFDecStrToInt(str, &mult) == false) return false;
    }

    if (SSFCLIGObjGetArgStrRef(0, gobjArgs, &str, &strLen) == false) return false;
    if (SSFDecStrToInt(str, &arg1) == false) return false;
    if (SSFCLIGObjGetArgStrRef(1, gobjArgs, &str, &strLen) == false) return false;
    if (SSFDecStrToInt(str, &arg2) == false) return false;

    arg1 = hasAddOpt ? (arg1 + arg2) : (arg1 - arg2);
    arg1 *= mult;
    strLen = SSFDecIntToStr(arg1, strBuf, sizeof(strBuf));
    if (strLen == 0) return false;
    writeStdoutFn((const uint8_t *)strBuf, strLen);
    return true;
}

SSFCLICmd_t cmds[] =
{
    { {0}, "help", "help", help },
    { {0}, "echo", "echo <str> [<str>]...", echo },
    { {0}, "math", "math (//add | //sub) [/mult <int>] <int> <int>", math },
};

int main(void)
{
    SSFVTEdContext_t vtctx;
    SSFCLIContext_t clictx;
    char lineBuf[SSF_CLI_MAX_CMD_LINE_SIZE];
    uint8_t histBuf[SSF_CLI_MAX_CMD_HIST * SSF_CLI_MAX_CMD_LINE_SIZE];
    uint8_t inChar;
    size_t i;

    memset(&vtctx, 0, sizeof(vtctx));
    SSFVTEdInit(&vtctx, (SSFCStrOut_t)lineBuf, sizeof(lineBuf), writeFn);

    memset(&clictx, 0, sizeof(clictx));
    SSFCLIInit(&clictx, SSF_CLI_MAX_CMDS, SSF_CLI_MAX_CMD_HIST,
               histBuf, sizeof(histBuf), &vtctx);

    for (i = 0; i < sizeof(cmds) / sizeof(cmds[0]); i++)
    {
        SSFCLIInitCmd(&clictx, &cmds[i]);
    }

    while (true)
    {
        inChar = (uint8_t)_getch();
        SSFCLIProcessChar(&clictx, inChar);
    }

    return 0;
}
```

**Example session** (user input shown after the `#` prompt):

```
# help
This is help output.

# echo hello world
helloworld

# math //add 3 4
7

# math //sub /mult 10 100 30
700

# math
math (//add | //sub) [/mult <int>] <int> <int>

# math /add
# <cmd> [(//<opt> | /<opt> <arg> | <arg>)]...

  <cmd> - One or more A-Z, a-z, and 0-9 chars
  <opt> - One or more A-Z, a-z, and 0-9 chars
  <arg> - One or more printable chars, ' ', '\', leading '/' escaped by '\'

  <ENTER>       - Run command
  <BACKSPACE>   - Delete char behind cursor
  <CTRL-C>      - New prompt

  <LEFT  ARROW> - Move cursor left
  <RIGHT ARROW> - Move cursor right
  <UP    ARROW> - Show previous command
  <DOWN  ARROW> - Show next command

# unknown
help - help
echo - echo <str> [<str>]...
math - math (//add | //sub) [/mult <int>] <int> <int>

#
help - help
echo - echo <str> [<str>]...
math - math (//add | //sub) [/mult <int>] <int> <int>
```
