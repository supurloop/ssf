# ssfdtime — Date/Time Struct Conversion

[SSF](../../README.md) | [Time](../../_time/README.md)

Converts between UTC Unix time in system ticks and a calendar struct, for
`1970-01-01T00:00:00Z` through `2199-12-31T23:59:59Z`.

[Dependencies](#dependencies) | [Notes](#notes) | [Configuration](#configuration) | [Resources](#resources) | [API Summary](#api-summary) | [Function Reference](#function-reference)

<!-- doccheck: include ssfdtime.h -->

<a id="dependencies"></a>

## [↑](#ssfdtime--datetime-struct-conversion) Dependencies

- [`ssfport.h`](../../ssfport.h)
- [`_opt/ssfdtime_opt.h`](../../_opt/ssfdtime_opt.h) (aggregated through `ssfoptions.h`)
- [`ssffcsum`](../_edc/ssffcsum.md) — struct check, only when [`SSF_DTIME_STRUCT_STRICT_CHECK`](#opt-strict-check) is `1`

<a id="notes"></a>

## [↑](#ssfdtime--datetime-struct-conversion) Notes

- **Fields are 0-based:** `year` counts from 1970 (`54` = 2024), `month` from January, `day`
  from the 1st. `SSFDTimeIsLeapYear()` and `SSFDTimeDaysInMonth()` take the same encoding.
- **Write the struct only through the API.** `wday` and `yday` are derived; with
  [`SSF_DTIME_STRUCT_STRICT_CHECK`](#opt-strict-check) `1`, a struct written directly traps in
  `SSFDTimeStructToUnix()`.
- `SSF_TICKS_PER_SEC` must be `1000`, `1000000` or `1000000000`.
- No leap seconds. Unix-to-struct uses no divides, for cores without a hardware divider.

<a id="configuration"></a>

## [↑](#ssfdtime--datetime-struct-conversion) Configuration

Options are in [`ssfdtime_opt.h`](../../_opt/ssfdtime_opt.h).

| Option | Default | Description |
|--------|---------|-------------|
| <a id="opt-strict-check"></a>`SSF_DTIME_STRUCT_STRICT_CHECK` | `1` | `1` adds a checksum to `SSFDTimeStruct_t` so direct field writes trap |
| `SSF_DTIME_EXHAUSTIVE_UNIT_TEST` | `0` | `1` makes the unit test check every second of the range (slow) |

<a id="resources"></a>

## [↑](#ssfdtime--datetime-struct-conversion) Resources

Cortex-M4, arm-none-eabi-gcc `-Os`; how the ranges are measured: [README](../../README.md#interfaces).

| Flash | Static RAM | Peak Stack | Heap |
|-------|------------|------------|------|
| 940 B–1.0 KB | — | 32–64 B | — |

- **Flash and Peak Stack:** `SSF_DTIME_STRUCT_STRICT_CHECK` `1` adds about 100 B of code and 32 B of stack.

<a id="api-summary"></a>

## [↑](#ssfdtime--datetime-struct-conversion) API Summary

<a id="functions"></a>

### Functions

| Function | Description |
|----------|-------------|
| [`bool SSFDTimeStructInit(ts, year, month, day, hour, min, sec, fsec)`](#ssfdtimestructinit) | Struct from calendar fields |
| [`bool SSFDTimeUnixToStruct(unixSys, tsOut, tsSize)`](#ssfdtimeunixtostruct) | Unix ticks to struct |
| [`bool SSFDTimeStructToUnix(ts, unixSysOut)`](#ssfdtimestructtounix) | Struct to Unix ticks |
| [`bool SSFDTimeIsLeapYear(year)`](#ssfdtimeisleapyear) | Leap year test |
| [`uint8_t SSFDTimeDaysInMonth(year, month)`](#ssfdtimedaysinmonth) | 0-based last day of a month |

### Definitions

| Symbol | Kind | Description |
|--------|------|-------------|
| <a id="type-ssfdtimestruct-t"></a>`SSFDTimeStruct_t` | Struct | Calendar date/time; fields below. Read freely; write only through the API. |
| `.fsec` | Field | Sub-second ticks, `0`–[`SSF_TS_FSEC_MAX`](#const-fsec-max) |
| `.sec` / `.min` / `.hour` | Field | `0`–`59` / `0`–`59` / `0`–`23` |
| `.day` | Field | Day of month, `0` = 1st, up to `30` |
| `.month` | Field | `0`–`11`; [`SSFDTimeStructMonth_t`](#type-ssfdtimestructmonth-t) |
| `.year` | Field | Years since 1970, `0`–[`SSF_TS_YEAR_MAX`](#const-year-max) |
| `.wday` | Field | Derived; [`SSFDTimeStructWday_t`](#type-ssfdtimestructwday-t) |
| `.yday` | Field | Derived; `0` = 1 January, up to `364` or `365` |
| <a id="type-ssfdtimestructwday-t"></a>`SSFDTimeStructWday_t` | Enum | `SSF_DTIME_WDAY_SUN` (`0`) … `SSF_DTIME_WDAY_SAT` (`6`) |
| <a id="type-ssfdtimestructmonth-t"></a>`SSFDTimeStructMonth_t` | Enum | `SSF_DTIME_MONTH_JAN` (`0`) … `SSF_DTIME_MONTH_DEC` (`11`) |
| <a id="const-fsec-max"></a>`SSF_TS_FSEC_MAX` | Constant | `SSF_TICKS_PER_SEC - 1`: `999`, `999999` or `999999999` |
| `SSFDTIME_UNIX_EPOCH_SYS_MAX` | Constant | Largest `unixSys`: `2199-12-31T23:59:59Z` plus `SSF_TS_FSEC_MAX` |
| <a id="const-year-max"></a>`SSF_TS_YEAR_MAX` | Constant | `229` (2199) |

<a id="function-reference"></a>

## [↑](#ssfdtime--datetime-struct-conversion) Function Reference

<a id="ssfdtimestructinit"></a>

### [↑](#functions) [`bool SSFDTimeStructInit()`](#functions)

```c
bool SSFDTimeStructInit(SSFDTimeStruct_t *ts, uint16_t year, uint8_t month, uint8_t day,
                        uint8_t hour, uint8_t min, uint8_t sec, uint32_t fsec);
```

Validates the fields and fills `ts`, deriving `wday` and `yday`.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `ts` | out | [`SSFDTimeStruct_t *`](#type-ssfdtimestruct-t) | Struct. Non-`NULL`. |
| `year` | in | `uint16_t` | Years since 1970, `0`–`229` |
| `month` | in | `uint8_t` | [Month](#type-ssfdtimestructmonth-t), `0`–`11` |
| `day` | in | `uint8_t` | Day of month, `0` to [`SSFDTimeDaysInMonth()`](#ssfdtimedaysinmonth) |
| `hour` | in | `uint8_t` | `0`–`23` |
| `min` | in | `uint8_t` | `0`–`59` |
| `sec` | in | `uint8_t` | `0`–`59` |
| `fsec` | in | `uint32_t` | Sub-second ticks, `0`–[`SSF_TS_FSEC_MAX`](#const-fsec-max) |

**Returns:** `false` if any field is out of range.

**Example:**

<!-- doccheck: body -->
```c
SSFDTimeStruct_t ts;

/* 2024-03-15T10:30:45Z */
if (SSFDTimeStructInit(&ts, 54, SSF_DTIME_MONTH_MAR, 14, 10, 30, 45, 0))
{
    /* ts.wday == SSF_DTIME_WDAY_FRI, ts.yday == 74 */
}

/* month 12 is out of range */
if (SSFDTimeStructInit(&ts, 54, 12, 0, 0, 0, 0, 0) == false)
{
}
```

---

<a id="ssfdtimeunixtostruct"></a>

### [↑](#functions) [`bool SSFDTimeUnixToStruct()`](#functions)

```c
bool SSFDTimeUnixToStruct(SSFPortTick_t unixSys, SSFDTimeStruct_t *tsOut, size_t tsSize);
```

Fills `tsOut` from Unix time, including `wday`, `yday` and `fsec`.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `unixSys` | in | `SSFPortTick_t` | Unix time in ticks, `0`–`SSFDTIME_UNIX_EPOCH_SYS_MAX` |
| `tsOut` | out | [`SSFDTimeStruct_t *`](#type-ssfdtimestruct-t) | Struct. Non-`NULL`. |
| `tsSize` | in | `size_t` | `sizeof(SSFDTimeStruct_t)`, to catch mismatched builds |

**Returns:** `false` if `unixSys` is out of range.

**Example:**

<!-- doccheck: body -->
```c
SSFDTimeStruct_t ts;

/* 2024-03-15T10:30:45Z with SSF_TICKS_PER_SEC == 1000 */
SSFPortTick_t unixSys = 1710498645000ull;

if (SSFDTimeUnixToStruct(unixSys, &ts, sizeof(ts)))
{
    /* ts.year == 54, ts.month == 2, ts.day == 14, ts.hour == 10, ts.min == 30, ts.sec == 45 */
}

/* 1970-01-01T00:00:00Z */
if (SSFDTimeUnixToStruct(0, &ts, sizeof(ts)))
{
    /* ts.wday == SSF_DTIME_WDAY_THU */
}
```

---

<a id="ssfdtimestructtounix"></a>

### [↑](#functions) [`bool SSFDTimeStructToUnix()`](#functions)

```c
bool SSFDTimeStructToUnix(const SSFDTimeStruct_t *ts, SSFPortTick_t *unixSysOut);
```

Converts a struct filled by [`SSFDTimeStructInit()`](#ssfdtimestructinit) or
[`SSFDTimeUnixToStruct()`](#ssfdtimeunixtostruct) to Unix time.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `ts` | in | [`const SSFDTimeStruct_t *`](#type-ssfdtimestruct-t) | Struct filled by the API. Non-`NULL`. |
| `unixSysOut` | out | `SSFPortTick_t *` | Unix time in ticks. Non-`NULL`. |

**Returns:** `false` if a field is out of range. With
[`SSF_DTIME_STRUCT_STRICT_CHECK`](#opt-strict-check) `1`, a struct written directly traps instead.

**Example:**

<!-- doccheck: body -->
```c
SSFDTimeStruct_t ts;
SSFPortTick_t    unixSys;

SSFDTimeStructInit(&ts, 54, SSF_DTIME_MONTH_MAR, 14, 10, 30, 45, 0);

if (SSFDTimeStructToUnix(&ts, &unixSys))
{
    /* unixSys == 1710498645000 with SSF_TICKS_PER_SEC == 1000 */
}

SSFDTimeStruct_t ts2;
SSFDTimeUnixToStruct(unixSys, &ts2, sizeof(ts2));
/* ts2 matches ts */
```

---

<a id="ssfdtimeisleapyear"></a>

### [↑](#functions) [`bool SSFDTimeIsLeapYear()`](#functions)

```c
bool SSFDTimeIsLeapYear(uint16_t year);
```

Gregorian leap year test; 2100 is not a leap year.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `year` | in | `uint16_t` | Years since 1970, `<=` [`SSF_TS_YEAR_MAX`](#const-year-max), else traps |

**Returns:** `true` if `year` is a leap year.

**Example:**

<!-- doccheck: body -->
```c
/* years since 1970, not the calendar year */
SSFDTimeIsLeapYear(2024u - 1970u);   /* returns true  */
SSFDTimeIsLeapYear(2023u - 1970u);   /* returns false */
SSFDTimeIsLeapYear(2100u - 1970u);   /* returns false */
SSFDTimeIsLeapYear(2000u - 1970u);   /* returns true  */

SSFDTimeStruct_t ts;
SSFDTimeStructInit(&ts, 54, SSF_DTIME_MONTH_JAN, 0, 0, 0, 0, 0);
SSFDTimeIsLeapYear(ts.year);   /* returns true (2024) */
```

---

<a id="ssfdtimedaysinmonth"></a>

### [↑](#functions) [`uint8_t SSFDTimeDaysInMonth()`](#functions)

```c
uint8_t SSFDTimeDaysInMonth(uint16_t year, uint8_t month);
```

Returns the number of days in the month less one, the largest valid `day`.

| Parameter | Direction | Type | Description |
|-----------|-----------|------|-------------|
| `year` | in | `uint16_t` | Years since 1970, `<=` [`SSF_TS_YEAR_MAX`](#const-year-max), else traps |
| `month` | in | `uint8_t` | [Month](#type-ssfdtimestructmonth-t), `0`–`11`, else traps |

**Returns:** `27`–`30`.

**Example:**

<!-- doccheck: body -->
```c
SSFDTimeDaysInMonth(54, SSF_DTIME_MONTH_FEB);   /* returns 28: Feb 2024 has 29 days */
SSFDTimeDaysInMonth(53, SSF_DTIME_MONTH_FEB);   /* returns 27 */
SSFDTimeDaysInMonth(54, SSF_DTIME_MONTH_JAN);   /* returns 30 */
SSFDTimeDaysInMonth(54, SSF_DTIME_MONTH_APR);   /* returns 29 */

SSFDTimeStruct_t ts;
SSFDTimeStructInit(&ts, 54, SSF_DTIME_MONTH_MAR, 14, 0, 0, 0, 0);
uint8_t daysLeft = SSFDTimeDaysInMonth(ts.year, ts.month) - ts.day;
/* daysLeft == 16 */
```
