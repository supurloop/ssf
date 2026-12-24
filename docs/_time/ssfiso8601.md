# ssfiso8601 — ISO 8601 Date/Time String Interface

[SSF](../../README.md) | [Time](../../_time/README.md)

Converts between Unix time in system ticks and ISO 8601 extended date/time strings, with time
zone offsets; the only SSF time module that handles local time zones.

```
YYYY-MM-DDTHH:MM:SS[.F…][Z|±HH|±HH:MM]
```

[Dependencies](#dependencies) | [Notes](#notes) | [Configuration](#configuration) | [Resources](#resources) | [API Summary](#api-summary) | [Function Reference](#function-reference)

<!-- doccheck: include ssfiso8601.h -->

<a id="dependencies"></a>

## [↑](#ssfiso8601--iso-8601-datetime-string-interface) Dependencies

- [`ssfport.h`](../../ssfport.h)
- [`_opt/ssfiso8601_opt.h`](../../_opt/ssfiso8601_opt.h) (aggregated through `ssfoptions.h`)
- [`ssfdtime`](ssfdtime.md) — date/time struct used internally

<a id="notes"></a>

## [↑](#ssfiso8601--iso-8601-datetime-string-interface) Notes

- `SSF_TICKS_PER_SEC` must be `1000`, `1000000` or `1000000000`; it sets the fractional-second
  width (3, 6 or 9 digits).
- Out-of-range dates and fields return `false`; on failure `SSFISO8601UnixToISO()` leaves
  [`SSF_ISO8601_ERR_STR`](#opt-err-str) in the buffer. Invalid arguments trap via `SSF_REQUIRE`.
- Not an RFC 3339 parser: lower case `t` and `z`, second 60 and years before 1970 are refused, and
  `-00:00` is read as `+00:00`.
- Daylight saving time is not handled; the application adjusts the offset.

<a id="configuration"></a>

## [↑](#ssfiso8601--iso-8601-datetime-string-interface) Configuration

Options are in [`ssfiso8601_opt.h`](../../_opt/ssfiso8601_opt.h).

| Option | Default | Description |
|--------|---------|-------------|
| <a id="opt-err-str"></a>`SSF_ISO8601_ERR_STR` | `"0000-00-00T00:00:00"` | Output string on a failed conversion |
| <a id="opt-fsec-trunc"></a>`SSF_ISO8601_ALLOW_FSEC_TRUNC` | `1` | `1` truncates parsed fractional seconds finer than a tick; `0` returns `false` |
| <a id="opt-no-zone"></a>`SSF_ISO8601_ALLOW_NO_ZONE_ISO_TO_UNIX` | `1` | `1` parses strings with no zone field ([`SSFISO8601ISOToUnix()`](#ssfiso8601isotounix)); `0` returns `false` |
| `SSF_ISO8601_EXHAUSTIVE_UNIT_TEST` | `0` | `1` runs the unit test over every second (slow) |

<a id="resources"></a>

## [↑](#ssfiso8601--iso-8601-datetime-string-interface) Resources

Cortex-M4, arm-none-eabi-gcc `-Os`; how the ranges are measured: [README](../../README.md#interfaces). Flash counts this module only; the modules under [Dependencies](#dependencies) add their own.

| Flash | Static RAM | Peak Stack | Heap |
|-------|------------|------------|------|
| 1.7 KB | — | 250–260 B | — |

- No levers.

<a id="api-summary"></a>

## [↑](#ssfiso8601--iso-8601-datetime-string-interface) API Summary

<a id="functions"></a>

### Functions

| Function | Description |
|----------|-------------|
| [`bool SSFISO8601UnixToISO(unixSys, secPrecision, secPseudoPrecision, pseudoSecs, zone, zoneOffsetMin, isoStrOut, isoStrSize)`](#ssfiso8601unixtoiso) | Unix ticks to ISO 8601 string |
| [`bool SSFISO8601ISOToUnix(inStr, unixSysOut, zoneOffsetMinOut)`](#ssfiso8601isotounix) | ISO 8601 string to Unix ticks |

### Definitions

| Symbol | Kind | Description |
|--------|------|-------------|
| <a id="const-min-size"></a>`SSFISO8601_MIN_SIZE` | Constant | `20` — `YYYY-MM-DDTHH:MM:SS` plus NUL, the shortest form |
| <a id="const-max-size"></a>`SSFISO8601_MAX_SIZE` | Constant | `36` — longest form plus NUL; the required `isoStrSize` |
| <a id="const-invalid-zone"></a>`SSFISO8601_INVALID_ZONE_OFFSET` | Constant | `1441` — `*zoneOffsetMinOut` when the parsed string has no zone |
| <a id="type-ssfiso8601zone-t"></a>`SSFISO8601Zone_t` | Enum | Output zone form; `zone` of [`SSFISO8601UnixToISO()`](#ssfiso8601unixtoiso) |
| `SSF_ISO8601_ZONE_UTC` | Enum value | UTC; appends `Z` |
| `SSF_ISO8601_ZONE_OFFSET_HH` | Enum value | Local time; appends `±HH` (`±HH:MM` if the offset is not whole hours) |
| `SSF_ISO8601_ZONE_OFFSET_HHMM` | Enum value | Local time; appends `±HH:MM` |
| `SSF_ISO8601_ZONE_LOCAL` | Enum value | Local time; no zone field |

<a id="function-reference"></a>

## [↑](#ssfiso8601--iso-8601-datetime-string-interface) Function Reference

<a id="ssfiso8601unixtoiso"></a>

### [↑](#functions) [`bool SSFISO8601UnixToISO()`](#functions)

```c
bool SSFISO8601UnixToISO(SSFPortTick_t unixSys, bool secPrecision, bool secPseudoPrecision,
                         uint16_t pseudoSecs, SSFISO8601Zone_t zone, int16_t zoneOffsetMin,
                         SSFCStrOut_t isoStrOut, size_t isoStrSize);
```

Formats `unixSys` as a NUL-terminated ISO 8601 string. Every zone except UTC adds
`zoneOffsetMin` to the time first.

| `secPrecision` | `secPseudoPrecision` | Fraction |
|:-:|:-:|---|
| `false` | `false` | none |
| `true` | `false` | tick fraction (3, 6 or 9 digits) |
| `false` | `true` | `pseudoSecs`, 3 digits |
| `true` | `true` | tick fraction then `pseudoSecs` (not when ticks are ns) |

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `unixSys` | in | `SSFPortTick_t` | Unix time in ticks, `0`–`SSFDTIME_UNIX_EPOCH_SYS_MAX` |
| `secPrecision` | in | `bool` | `true` adds the tick fraction |
| `secPseudoPrecision` | in | `bool` | `true` adds `pseudoSecs` as 3 more digits |
| `pseudoSecs` | in | `uint16_t` | `0`–`999` if `secPseudoPrecision`, else `0` |
| `zone` | in | [`SSFISO8601Zone_t`](#type-ssfiso8601zone-t) | Zone form |
| `zoneOffsetMin` | in | `int16_t` | Minutes east of UTC, `-1439`–`+1439` (`330` = +05:30). `0` for `SSF_ISO8601_ZONE_UTC`. |
| `isoStrOut` | out | `char *` | ISO string. Non-`NULL`. |
| `isoStrSize` | in | `size_t` | At least [`SSFISO8601_MAX_SIZE`](#const-max-size) |

**Returns:** `true` on success; `false` if the time, before or after the offset, is out
of range.

**Example:**

<!-- doccheck: body -->
```c
/* 2024-03-15T10:30:45Z in ms (SSF_TICKS_PER_SEC == 1000) */
SSFPortTick_t unixSys = 1710498645000ull;
char          iso[SSFISO8601_MAX_SIZE];

if (SSFISO8601UnixToISO(unixSys, false, false, 0,
                        SSF_ISO8601_ZONE_UTC, 0,
                        iso, sizeof(iso)))
{
    /* iso == "2024-03-15T10:30:45Z" */
}

SSFPortTick_t unixSysFrac = 1710498645750ull;
if (SSFISO8601UnixToISO(unixSysFrac, true, false, 0,
                        SSF_ISO8601_ZONE_UTC, 0,
                        iso, sizeof(iso)))
{
    /* iso == "2024-03-15T10:30:45.750Z" */
}

/* Pseudo fraction, e.g. from an RTC with whole seconds */
if (SSFISO8601UnixToISO(unixSys, false, true, 500,
                        SSF_ISO8601_ZONE_UTC, 0,
                        iso, sizeof(iso)))
{
    /* iso == "2024-03-15T10:30:45.500Z" */
}

if (SSFISO8601UnixToISO(unixSys, false, false, 0,
                        SSF_ISO8601_ZONE_OFFSET_HHMM, 330,
                        iso, sizeof(iso)))
{
    /* iso == "2024-03-15T16:00:45+05:30" */
}

if (SSFISO8601UnixToISO(unixSys, false, false, 0,
                        SSF_ISO8601_ZONE_OFFSET_HH, -300,
                        iso, sizeof(iso)))
{
    /* iso == "2024-03-15T05:30:45-05" */
}

if (SSFISO8601UnixToISO(unixSys, false, false, 0,
                        SSF_ISO8601_ZONE_LOCAL, 0,
                        iso, sizeof(iso)))
{
    /* iso == "2024-03-15T10:30:45" */
}
```

---

<a id="ssfiso8601isotounix"></a>

### [↑](#functions) [`bool SSFISO8601ISOToUnix()`](#functions)

```c
bool SSFISO8601ISOToUnix(SSFCStrIn_t inStr, SSFPortTick_t *unixSysOut, int16_t *zoneOffsetMinOut);
```

Parses an ISO 8601 string (1–9 fraction digits) to Unix ticks. With a zone, the result is UTC;
without one, the time is returned as written (needs
[`SSF_ISO8601_ALLOW_NO_ZONE_ISO_TO_UNIX`](#opt-no-zone) `1`).

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `inStr` | in-untrusted | `const char *` | NUL-terminated ISO string. Non-`NULL`. |
| `unixSysOut` | out | `SSFPortTick_t *` | Unix time in ticks. Non-`NULL`. |
| `zoneOffsetMinOut` | out | `int16_t *` | Parsed offset in minutes (`0` for `Z`), or [`SSFISO8601_INVALID_ZONE_OFFSET`](#const-invalid-zone) if none. Non-`NULL`. |

**Returns:** `true` on success; `false` if the string is malformed or out of range, or has no
zone and [`SSF_ISO8601_ALLOW_NO_ZONE_ISO_TO_UNIX`](#opt-no-zone) is `0`.

**Example:**

<!-- doccheck: body -->
```c
SSFPortTick_t parsedUnix;
int16_t       zone;

if (SSFISO8601ISOToUnix("2024-03-15T10:30:45Z", &parsedUnix, &zone))
{
    /* parsedUnix == 1710498645000, zone == 0 */
}

if (SSFISO8601ISOToUnix("2024-03-15T10:30:45.750Z", &parsedUnix, &zone))
{
    /* parsedUnix == 1710498645750, zone == 0 */
}

if (SSFISO8601ISOToUnix("2024-03-15T16:00:45+05:30", &parsedUnix, &zone))
{
    /* parsedUnix == 1710498645000 (UTC), zone == 330 */
}

if (SSFISO8601ISOToUnix("2024-03-15T05:30:45-05:00", &parsedUnix, &zone))
{
    /* parsedUnix == 1710498645000 (UTC), zone == -300 */
}

/* No zone: needs SSF_ISO8601_ALLOW_NO_ZONE_ISO_TO_UNIX == 1 */
if (SSFISO8601ISOToUnix("2024-03-15T10:30:45", &parsedUnix, &zone))
{
    /* parsedUnix == 1710498645000, zone == SSFISO8601_INVALID_ZONE_OFFSET */
}

/* Round trip */
SSFPortTick_t unixSys = 1710498645000ull;
char          iso[SSFISO8601_MAX_SIZE];
SSFISO8601UnixToISO(unixSys, false, false, 0, SSF_ISO8601_ZONE_UTC, 0, iso, sizeof(iso));
SSFISO8601ISOToUnix(iso, &parsedUnix, &zone);
/* parsedUnix == unixSys, zone == 0 */
```
