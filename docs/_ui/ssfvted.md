# ssfvted — VT100 Terminal Line Editor

[SSF](../../README.md) | [User Interface](../../_ui/README.md)

Single-line editor for a VT100/ANSI terminal: fed one input byte at a time, it edits a
caller-owned line buffer, echoes the edits through a caller-supplied write callback, and reports
Up, Down, Enter and Ctrl-C to the caller. For shells and command prompts without `readline`.

[Dependencies](#dependencies) | [Input Sequences](#input-sequences) | [Output Sequences](#output-sequences) | [State Machine](#state-machine) | [Notes](#notes) | [Configuration](#configuration) | [Resources](#resources) | [API Summary](#api-summary) | [Function Reference](#function-reference)

<!-- doccheck: include ssfvted.h -->

<a id="dependencies"></a>

## [↑](#ssfvted--vt100-terminal-line-editor) Dependencies

- [`ssfport.h`](../../ssfport.h)
- [`ssf.h`](../../ssf.h)
- [`ssfassert.h`](../../ssfassert.h)

No heap and no I/O of its own: the caller supplies the buffer and the write callback.

<a id="input-sequences"></a>

## [↑](#ssfvted--vt100-terminal-line-editor) Input Sequences

| Key | Input bytes | Effect |
|-----|-------------|--------|
| Up / Down | `ESC [ A` / `ESC [ B`, or `ESC O A` / `ESC O B` | Returns `SSF_VTED_ESC_CODE_UP` / `DOWN` |
| Right | `ESC [ C` or `ESC O C` | Cursor right; at the end of the line, appends a space |
| Left | `ESC [ D` or `ESC O D` | Cursor left; at the end of the line, removes a trailing space |
| Backspace | `\b` (`0x08`) or `\x7F` | Deletes the character before the cursor |
| Enter | `\r` | Returns `SSF_VTED_ESC_CODE_ENTER`; the line is left as is |
| Ctrl-C | `\x03` | Returns `SSF_VTED_ESC_CODE_CTRLC`; the line is left as is |
| Printable | `0x20`–`0x7E` | Inserted at the cursor, if the line has room |

Other bytes are ignored, and so are other key sequences, such as Delete (`ESC [ 3 ~`) or Ctrl-Up
(`ESC [ 1 ; 5 A`), up to their final byte. A byte that does not fit a partial escape sequence
abandons it and is consumed; `ESC` always restarts the sequence.

<a id="output-sequences"></a>

## [↑](#ssfvted--vt100-terminal-line-editor) Output Sequences

| Operation | Output bytes | Meaning |
|-----------|--------------|---------|
| Cursor left / right | `\x1b[D` / `\x1b[C` | CUB / CUF |
| Insert | `\x1b[@` + the byte | ICH, then the character |
| Backspace | `\b` + `\x1b[P` | Back one column, then DCH |
| Prompt | [`SSF_VTED_PROMPT_STR`](#cfg-prompt) | From `SSFVTEdInit()` and `SSFVTEdReset()` |
| Redraw line | `\x1b[2K\r` + `SSF_VTED_PROMPT_BASE_STR` + line | From [`SSFVTEdSet()`](#ssfvtedset) |

<a id="state-machine"></a>

## [↑](#ssfvted--vt100-terminal-line-editor) State Machine

`context->escState` tracks the decoder; every state returns to `IDLE`, so it cannot get stuck.

```
IDLE           ── printable, \b, \x7F ─▶ edit                  (stay IDLE)
IDLE           ── \r, \x03 ────────────▶ return ENTER, CTRLC   (stay IDLE)
IDLE           ── other ───────────────▶ ignore                (stay IDLE)
any state      ── \x1b ────────────────▶ ESC
ESC            ── '[', 'O' ────────────▶ CSI, SS3
CSI, SS3       ── 'A', 'B' ────────────▶ return UP, DOWN       (→ IDLE)
CSI, SS3       ── 'C', 'D' ────────────▶ cursor right, left    (→ IDLE)
CSI            ── 0x20–0x3F, '[' ──────▶ CSI_IGNORE
CSI_IGNORE     ── 0x20–0x3F ───────────▶ ignore                (stay CSI_IGNORE)
any but IDLE   ── other ───────────────▶ abandon               (→ IDLE)
```

<a id="notes"></a>

## [↑](#ssfvted--vt100-terminal-line-editor) Notes

- **Raw input required:** on POSIX clear `ICANON` and `ECHO` with `termios`; on Windows enable
  `ENABLE_VIRTUAL_TERMINAL_INPUT`.
- The line holds at most `lineSize - 1` characters and is always null-terminated;
  `0 ≤ cursor ≤ lineLen ≤ lineSize - 1`.
- **Enter does not echo a newline or clear the line.** Read `context->line`, act on it, then
  call [`SSFVTEdReset()`](#ssfvtedreset) for the next prompt.
- The prompt is not in the buffer, so the user cannot move or delete into it.
- **Zero a context before its first `Init`** (`Init` requires `magic == 0`); `DeInit` leaves it
  zeroed for reuse.
- All state is in the context; separate contexts are independent, each used from one thread.

<a id="configuration"></a>

## [↑](#ssfvted--vt100-terminal-line-editor) Configuration

Options live in [`_opt/ssfvted_opt.h`](../../_opt/ssfvted_opt.h).

| Option | Default | Description |
|--------|---------|-------------|
| `SSF_VTED_LINE_ENDING` | `"\r\n"` | Line ending that starts the prompt |
| `SSF_VTED_PROMPT_BASE_STR` | `"# "` | Prompt text |
| <a id="cfg-prompt"></a>`SSF_VTED_PROMPT_STR` | `"\r\n# "` | Derived: `SSF_VTED_LINE_ENDING SSF_VTED_PROMPT_BASE_STR`, sent by `Init` and `Reset` |

The unit-test entry point is gated by `SSF_CONFIG_VTED_UNIT_TEST` in `ssfport.h`.

<a id="resources"></a>

## [↑](#ssfvted--vt100-terminal-line-editor) Resources

Cortex-M4, arm-none-eabi-gcc `-Os`; how the ranges are measured: [README](../../README.md#interfaces).

| Flash | Static RAM | Peak Stack | Heap |
|-------|------------|------------|------|
| 946 B | — | 32 B | — |

- No levers. Each editor context and its line buffer belong to the caller.

<a id="api-summary"></a>

## [↑](#ssfvted--vt100-terminal-line-editor) API Summary

<a id="functions"></a>

### Functions

| Function | Description |
|----------|-------------|
| [`void SSFVTEdInit(context, lineStr, lineStrSize, writeStdoutFn)`](#ssfvtedinit) | Start an editor; prints the prompt |
| [`bool SSFVTEdProcessChar(context, inChar, escOut)`](#ssfvtedprocesschar) | Feed one input byte |
| [`void SSFVTEdReset(context)`](#ssfvtedreset) | Clear the line; prints the prompt |
| [`void SSFVTEdDeInit(context)`](#ssfvteddeinit) | Zero a context |
| [`bool SSFVTEdIsInited(context)`](#ssfvtedisinited) | Is a context initialized? |
| [`void SSFVTEdSet(context, cmdStr, cmdStrSize)`](#ssfvtedset) | Replace the line and redraw it |

### Definitions

| Symbol | Kind | Description |
|--------|------|-------------|
| <a id="type-esccode"></a>`SSFVTEdEscCode_t` | Enum | Event from [`SSFVTEdProcessChar()`](#ssfvtedprocesschar) |
| `SSF_VTED_ESC_CODE_UP` | Enum value | Arrow Up |
| `SSF_VTED_ESC_CODE_DOWN` | Enum value | Arrow Down |
| `SSF_VTED_ESC_CODE_ENTER` | Enum value | Enter: `context->line` is complete |
| `SSF_VTED_ESC_CODE_CTRLC` | Enum value | Ctrl-C: usually followed by [`SSFVTEdReset()`](#ssfvtedreset) |
| <a id="type-escstate"></a>`SSFVTEdEscState_t` | Enum | Decoder state in `context->escState` ([state machine](#state-machine)) |
| `SSF_VTED_ESC_STATE_IDLE` | Enum value | No sequence in progress |
| `SSF_VTED_ESC_STATE_ESC` | Enum value | Saw `ESC` |
| `SSF_VTED_ESC_STATE_CSI` | Enum value | Saw `ESC [` |
| `SSF_VTED_ESC_STATE_SS3` | Enum value | Saw `ESC O` |
| `SSF_VTED_ESC_STATE_CSI_IGNORE` | Enum value | Inside an unrecognized `ESC [` sequence |
| <a id="type-writefn"></a>`SSFVTEdWriteStdoutFn_t` | Typedef | `void (*)(const uint8_t *data, size_t dataLen)` — writes output bytes to the terminal |
| <a id="type-context"></a>`SSFVTEdContext_t` | Struct | Editor state: `line`, `lineLen`, `lineSize`, `cursor`, `escState`, `writeStdoutFn`, `magic`. Read `line`; do not write the fields. |

<a id="function-reference"></a>

## [↑](#ssfvted--vt100-terminal-line-editor) Function Reference

<a id="ssfvtedinit"></a>

### [↑](#ssfvted--vt100-terminal-line-editor) [`void SSFVTEdInit()`](#functions)

```c
void SSFVTEdInit(SSFVTEdContext_t *context, SSFCStrOut_t lineStr, size_t lineStrSize,
                 SSFVTEdWriteStdoutFn_t writeStdoutFn);
```

Binds `context` to `lineStr` and `writeStdoutFn`, clears the line and prints the prompt.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `context` | in-out | `SSFVTEdContext_t *` | Zeroed context. Non-`NULL`. |
| `lineStr` | in-out | `char *` | Line buffer, zeroed by `Init`. Non-`NULL`. |
| `lineStrSize` | in | `size_t` | Size of `lineStr`. `> 0`. |
| `writeStdoutFn` | in | [`SSFVTEdWriteStdoutFn_t`](#type-writefn) | Terminal output. Non-`NULL`. |

**Returns:** nothing.

<!-- doccheck: body -->
```c
void myWriteFn(const uint8_t *data, size_t dataLen);
SSFVTEdContext_t ctx;
char lineBuf[128];

memset(&ctx, 0, sizeof(ctx));
SSFVTEdInit(&ctx, lineBuf, sizeof(lineBuf), myWriteFn);
/* terminal shows the prompt */
```

---

<a id="ssfvtedprocesschar"></a>

### [↑](#ssfvted--vt100-terminal-line-editor) [`bool SSFVTEdProcessChar()`](#functions)

```c
bool SSFVTEdProcessChar(SSFVTEdContext_t *context, uint8_t inChar, SSFVTEdEscCode_t *escOut);
```

Processes one input byte ([input](#input-sequences)), editing the line and echoing to the
terminal.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `context` | in-out | `SSFVTEdContext_t *` | Context after `Init`. Non-`NULL`. |
| `inChar` | in | `uint8_t` | Input byte |
| `escOut` | out | [`SSFVTEdEscCode_t *`](#type-esccode) | Event, written only when `true` is returned. Non-`NULL`. |

**Returns:** `true` if the byte completed Up, Down, Enter or Ctrl-C; else `false`. Ctrl-C
inside an escape sequence only abandons the sequence.

<!-- doccheck: body -->
```c
void myWriteFn(const uint8_t *data, size_t dataLen);
uint8_t myReadByte(void);
void myExecuteCommand(const char *line);
SSFVTEdContext_t ctx;
char lineBuf[128];
SSFVTEdEscCode_t escCode;
uint8_t in;

memset(&ctx, 0, sizeof(ctx));
SSFVTEdInit(&ctx, lineBuf, sizeof(lineBuf), myWriteFn);

for (;;)
{
    in = myReadByte();                 /* raw mode */

    if (SSFVTEdProcessChar(&ctx, in, &escCode))
    {
        switch (escCode)
        {
        case SSF_VTED_ESC_CODE_ENTER:
            myExecuteCommand(ctx.line);
            SSFVTEdReset(&ctx);
            break;
        case SSF_VTED_ESC_CODE_CTRLC:
            SSFVTEdReset(&ctx);
            break;
        case SSF_VTED_ESC_CODE_UP:
        case SSF_VTED_ESC_CODE_DOWN:
            /* history: load an entry with SSFVTEdSet() */
            break;
        default:
            break;
        }
    }
}
```

---

<a id="ssfvtedreset"></a>

### [↑](#ssfvted--vt100-terminal-line-editor) [`void SSFVTEdReset()`](#functions)

```c
void SSFVTEdReset(SSFVTEdContext_t *context);
```

Clears the line and decoder state and prints the prompt; the context stays initialized. Call it
after handling Enter or Ctrl-C.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `context` | in-out | `SSFVTEdContext_t *` | Context after `Init`. Non-`NULL`. |

**Returns:** nothing.

<!-- doccheck: skip continues the example above -->
```c
if (SSFVTEdProcessChar(&ctx, in, &escCode) && escCode == SSF_VTED_ESC_CODE_ENTER)
{
    myExecuteCommand(ctx.line);
    SSFVTEdReset(&ctx);
}
```

---

<a id="ssfvteddeinit"></a>

### [↑](#ssfvted--vt100-terminal-line-editor) [`void SSFVTEdDeInit()`](#functions)

```c
void SSFVTEdDeInit(SSFVTEdContext_t *context);
```

Zeroes the context so it may be passed to `Init` again. `lineStr` is not touched.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `context` | in-out | `SSFVTEdContext_t *` | Context after `Init`. Non-`NULL`. |

**Returns:** nothing.

<!-- doccheck: body -->
```c
void myWriteFn(const uint8_t *data, size_t dataLen);
SSFVTEdContext_t ctx = {0};
char lineBuf[128];

SSFVTEdInit(&ctx, lineBuf, sizeof(lineBuf), myWriteFn);
SSFVTEdDeInit(&ctx);   /* ctx may be passed to SSFVTEdInit() again */
```

---

<a id="ssfvtedisinited"></a>

### [↑](#ssfvted--vt100-terminal-line-editor) [`bool SSFVTEdIsInited()`](#functions)

```c
bool SSFVTEdIsInited(SSFVTEdContext_t *context);
```

Reports whether `context` is between `Init` and `DeInit`, by its `magic` field; a context that
was never zeroed can give a false positive.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `context` | in | `SSFVTEdContext_t *` | Context. Non-`NULL`. |

**Returns:** `true` if initialized; else `false`.

<!-- doccheck: body -->
```c
void myWriteFn(const uint8_t *data, size_t dataLen);
SSFVTEdContext_t ctx;
char lineBuf[128];

memset(&ctx, 0, sizeof(ctx));
if (SSFVTEdIsInited(&ctx) == false)
{
    SSFVTEdInit(&ctx, lineBuf, sizeof(lineBuf), myWriteFn);
}

/* ... use ctx ... */

if (SSFVTEdIsInited(&ctx))
{
    SSFVTEdDeInit(&ctx);
}
```

---

<a id="ssfvtedset"></a>

### [↑](#ssfvted--vt100-terminal-line-editor) [`void SSFVTEdSet()`](#functions)

```c
void SSFVTEdSet(SSFVTEdContext_t *context, SSFCStrIn_t cmdStr, size_t cmdStrSize);
```

Replaces the line with the first `cmdStrSize` bytes of `cmdStr`, stopping early at a NUL,
zeroes the rest of the buffer, redraws the terminal line with `SSF_VTED_PROMPT_BASE_STR`, and puts
the cursor at the end. For history recall.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `context` | in-out | `SSFVTEdContext_t *` | Context after `Init`. Non-`NULL`. |
| `cmdStr` | in | `const char *` | New line text. Non-`NULL`. |
| `cmdStrSize` | in | `size_t` | Bytes to copy, usually `strlen(cmdStr)`; `0` blanks the line. Must be `< context->lineSize`. |

**Returns:** nothing.

<!-- doccheck: body -->
```c
extern SSFVTEdContext_t ctx;   /* after SSFVTEdInit() */
const char *hist = "beta";
SSFVTEdSet(&ctx, hist, strlen(hist));
/* ctx.line == "beta", ctx.lineLen == 4, ctx.cursor == 4 */
```
