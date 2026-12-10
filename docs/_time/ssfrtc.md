# ssfrtc — Unix Time RTC Interface

[SSF](../../README.md) | [Time](../../_time/README.md)

Unix time from one hardware RTC read at init plus the system tick counter, so reading the
time never touches the RTC. Setting the time writes through to the RTC.

[Dependencies](#dependencies) | [Notes](#notes) | [Configuration](#configuration) | [Resources](#resources) | [API Summary](#api-summary) | [Function Reference](#function-reference)

<!-- doccheck: include ssfrtc.h ssfiso8601.h -->

<a id="dependencies"></a>

## [↑](#ssfrtc--unix-time-rtc-interface) Dependencies

- [`ssfport.h`](../../ssfport.h)
- [`_opt/ssfrtc_opt.h`](../../_opt/ssfrtc_opt.h) (aggregated through `ssfoptions.h`)

<a id="notes"></a>

## [↑](#ssfrtc--unix-time-rtc-interface) Notes

- **Call `SSFRTCInit()` once before any other function.** Calling `Set`/`GetUnixNow` before
  `Init` or after `DeInit`, `Init` twice, or `DeInit` when not initialized asserts.
- **Initialized is not time valid.** `Init` initializes even when the RTC read fails or is out
  of range; the time is then not valid until a successful `SSFRTCSet()`. A failed `Set` also
  makes it not valid.
- **Valid is not plausible.** Any value up to `SSFDTIME_UNIX_EPOCH_SEC_MAX` is accepted, so an
  unset RTC (and the simulator) reports 1970-01-01 as valid. Apply your own floor if you need
  a trusted time, as the TLS client does with `SSF_TLSC_CONFIG_MIN_TRUSTED_UNIX_SEC`.
- Range: `1970-01-01T00:00:00Z` through `2199-12-31T23:59:59Z`.
- Hardware RTC ([`SSF_RTC_ENABLE_SIM`](#opt-sim) `0`): implement `SSF_RTC_WRITE(unixSec)` and
  `SSF_RTC_READ(unixSecPtr)` in [`_opt/ssfrtc_opt.h`](../../_opt/ssfrtc_opt.h).
- Thread-safe when `SSF_CONFIG_ENABLE_THREAD_SUPPORT` is `1` and the `SSF_RTC_THREAD_SYNC_*`
  macros are implemented in the same file.

<a id="configuration"></a>

## [↑](#ssfrtc--unix-time-rtc-interface) Configuration

Options are in [`_opt/ssfrtc_opt.h`](../../_opt/ssfrtc_opt.h).

| Option | Default | Description |
|--------|---------|-------------|
| <a id="opt-sim"></a>`SSF_RTC_ENABLE_SIM` | `1` | `1`: RAM-simulated RTC (tests, no hardware RTC). `0`: hardware via `SSF_RTC_WRITE` / `SSF_RTC_READ`. |

<a id="resources"></a>

## [↑](#ssfrtc--unix-time-rtc-interface) Resources

Cortex-M4, arm-none-eabi-gcc `-Os`; how the ranges are measured: [README](../../README.md#interfaces).

| Flash | Static RAM | Peak Stack | Heap |
|-------|------------|------------|------|
| 380 B | 26 B | 24 B | — |

- No levers.

<a id="api-summary"></a>

## [↑](#ssfrtc--unix-time-rtc-interface) API Summary

<a id="functions"></a>

### Functions

| Function | Description |
|----------|-------------|
| [`bool SSFRTCInit()`](#ssfrtcinit) | Read the RTC and start tracking |
| [`void SSFRTCDeInit()`](#ssfrtcdeinit) | De-initialize |
| [`bool SSFRTCSet(unixSec)`](#ssfrtcset) | Set the time and write the RTC |
| [`bool SSFRTCGetUnixNow(unixSysOutOpt)`](#ssfrtcgetunixnow) | Current Unix time in ticks |

<a id="function-reference"></a>

## [↑](#ssfrtc--unix-time-rtc-interface) Function Reference

<a id="ssfrtcinit"></a>

### [↑](#functions) [`bool SSFRTCInit()`](#functions)

```c
bool SSFRTCInit(void);
```

Reads the RTC (or the simulator) once and records the matching tick count.

**Returns:** `true` if the time is valid; `false` if the read failed or was out of range. The
interface is initialized either way.

**Example:**

<!-- doccheck: body -->
```c
if (SSFRTCInit())
{
    /* time is valid */
}
```

---

<a id="ssfrtcdeinit"></a>

### [↑](#functions) [`void SSFRTCDeInit()`](#functions)

```c
void SSFRTCDeInit(void);
```

De-initializes the interface. Asserts if not initialized.

**Returns:** nothing.

**Example:**

<!-- doccheck: body -->
```c
SSFRTCInit();
/* ... use RTC ... */
SSFRTCDeInit();
/* Set and GetUnixNow assert until the next Init */
```

---

<a id="ssfrtcset"></a>

### [↑](#functions) [`bool SSFRTCSet()`](#functions)

```c
bool SSFRTCSet(uint64_t unixSec);
```

Writes `unixSec` to the RTC and resets the tick baseline.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `unixSec` | in | `uint64_t` | Unix seconds, `0`–`7258118399` (through 2199-12-31T23:59:59Z) |

**Returns:** `true` on success; `false` if the write failed or `unixSec` is out of range, and the
time is then not valid. Asserts if not initialized.

**Example:**

<!-- doccheck: body -->
```c
SSFRTCInit();

uint64_t unixSec = 1710498645ull;                 /* 2024-03-15T10:30:45Z */

if (SSFRTCSet(unixSec))
{
    /* RTC written; time is valid */
}
```

---

<a id="ssfrtcgetunixnow"></a>

### [↑](#functions) [`bool SSFRTCGetUnixNow()`](#functions)

```c
bool SSFRTCGetUnixNow(SSFPortTick_t *unixSysOutOpt);
```

Current Unix time in system ticks; does not access the RTC. The value feeds
[`ssfdtime`](ssfdtime.md) and [`ssfiso8601`](ssfiso8601.md) directly.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `unixSysOutOpt` | out | `SSFPortTick_t *` | Unix time in ticks; divide by `SSF_TICKS_PER_SEC` for seconds. Written even when not valid. May be `NULL` to query validity only. |

**Returns:** `true` if the time is valid ([Notes](#notes)). Asserts if not initialized.

**Example:**

<!-- doccheck: body -->
```c
SSFRTCInit();

SSFPortTick_t unixSys;

if (SSFRTCGetUnixNow(&unixSys))
{
    uint64_t unixSec = unixSys / SSF_TICKS_PER_SEC;
}

char iso[SSFISO8601_MAX_SIZE];
SSFRTCGetUnixNow(&unixSys);
SSFISO8601UnixToISO(unixSys, false, false, 0, SSF_ISO8601_ZONE_UTC, 0,
                    iso, sizeof(iso));
/* e.g. "2024-03-15T10:30:45Z" */
```
