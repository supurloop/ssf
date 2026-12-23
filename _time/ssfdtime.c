/* --------------------------------------------------------------------------------------------- */
/* Small System Framework                                                                        */
/*                                                                                               */
/* ssfdtime.c                                                                                    */
/* Provides Unix system tick time to date time struct conversion interface.                      */
/*                                                                                               */
/* BSD-3-Clause License                                                                          */
/* Copyright 2022 Supurloop Software LLC                                                         */
/*                                                                                               */
/* Redistribution and use in source and binary forms, with or without modification, are          */
/* permitted provided that the following conditions are met:                                     */
/*                                                                                               */
/* 1. Redistributions of source code must retain the above copyright notice, this list of        */
/* conditions and the following disclaimer.                                                      */
/* 2. Redistributions in binary form must reproduce the above copyright notice, this list of     */
/* conditions and the following disclaimer in the documentation and/or other materials provided  */
/* with the distribution.                                                                        */
/* 3. Neither the name of the copyright holder nor the names of its contributors may be used to  */
/* endorse or promote products derived from this software without specific prior written         */
/* permission.                                                                                   */
/*                                                                                               */
/* THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS" AND ANY EXPRESS   */
/* OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF               */
/* MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE    */
/* COPYRIGHT HOLDER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL      */
/* EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE */
/* GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED    */
/* AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING     */
/* NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED  */
/* OF THE POSSIBILITY OF SUCH DAMAGE.                                                            */
/* --------------------------------------------------------------------------------------------- */

/* --------------------------------------------------------------------------------------------- */
/* Design and Limitations of ssfdate Interface                                                   */
/*                                                                                               */
/* Supported date range: 1970-01-01T00:00:00.000000000Z - 2199-12-31T23:59:59.999999999Z         */
/* Unix time is measured in system ticks (unixSys is seconds scaled by SSF_TICKS_PER_SEC)        */
/* Unix time is always UTC (Z) time zone, other zones are handled by the ssfiso8601 interface.   */
/* Unix time does not account for leap seconds, it only accounts for leap years.                 */
/* It is assumed that the RTC is periodically updated from an external time source, such as NTP. */
/* Inputs are strictly checked to ensure they represent valid calendar dates.                    */
/* System ticks (SSF_TICKS_PER_SEC) must be 1000, 1000000, or 1000000000.                        */
/*                                                                                               */
/* --------------------------------------------------------------------------------------------- */
#include <stdint.h>
#include <stdbool.h>
#include "ssfport.h"
#include "ssfdtime.h"
#if SSF_DTIME_STRUCT_STRICT_CHECK == 1
#include "ssffcsum.h"
#endif

/* --------------------------------------------------------------------------------------------- */
/* Module defines.                                                                               */
/* --------------------------------------------------------------------------------------------- */
#if (SSF_TICKS_PER_SEC != 1000ull) && \
    (SSF_TICKS_PER_SEC != 1000000ull) && \
    (SSF_TICKS_PER_SEC != 1000000000ull)
#error SSF - Time module requires SSF_TICKS_PER_SEC in ms, us, or ns.
#endif

#define SSFDTIME_NON_LEAP_YEAR (2100u)
#define SSFDTIME_IS_LEAP_YEAR(y) (((((y) + 2) & 0x03) == 0) && \
                                 ((y) != (SSFDTIME_NON_LEAP_YEAR - SSFDTIME_EPOCH_YEAR)))
#define SSFDTIME_SEC_IN_HOUR (3600ul)
#define SSFDTIME_HRS_IN_DAY (24u)
#define SSFDTIME_DAYS_IN_WEEK (7u)
#define SSFDTIME_SEC_IN_DAY (86400ul)
#define SSFDTIME_DAYS_IN_YEAR (365ul)
#define SSFDTIME_DAYS_IN_LEAP_YEAR (366ul)
#define SSFDTIME_SEC_IN_YEAR (31536000ull)
#define SSFDTIME_SEC_IN_LEAP_YEAR (31622400ull)

#define SSF_DTIME_STRUCT_CHECK_YEAR(y) \
    if ((y) > SSF_TS_YEAR_MAX) return false;
#define SSF_DTIME_STRUCT_CHECK_MONTH(m) \
    if ((m) > SSF_TS_MONTH_MAX) return false;
#define SSF_DTIME_STRUCT_CHECK_DAY(y, m, d) \
    if (((m) == 1) && (SSFDTIME_IS_LEAP_YEAR(y))) { \
        if ((d) > _SSFDTimeDaysInMonth[m]) return false; } \
    else if ((d) >= _SSFDTimeDaysInMonth[m]) return false;
#define SSF_DTIME_STRUCT_CHECK_HOUR(h) \
    if ((h) > SSF_TS_HOUR_MAX) return false;
#define SSF_DTIME_STRUCT_CHECK_MIN(m) \
    if ((m) > SSF_TS_MIN_MAX) return false;
#define SSF_DTIME_STRUCT_CHECK_SEC(s) \
    if ((s) > SSF_TS_SEC_MAX) return false;
#define SSF_DTIME_STRUCT_CHECK_FSEC(f) \
    if ((f) > SSF_TS_FSEC_MAX) return false;
#define SSF_DTIME_STRUCT_CHECK_WDAY(d) \
    if ((d) > SSF_TS_DAYOFWEEK_MAX) return false;
#define SSF_DTIME_STRUCT_CHECK_YDAY(y, d) \
    if (SSFDTIME_IS_LEAP_YEAR(y)) { if ((d) > SSF_TS_DAYOFYEAR_LEAP_MAX) return false; } \
    else { if ((d) > SSF_TS_DAYOFYEAR_MAX) return false; }

/* --------------------------------------------------------------------------------------------- */
/* Module variables.                                                                             */
/* --------------------------------------------------------------------------------------------- */
static const uint8_t _SSFDTimeDaysInMonth[SSFDTIME_MONTHS_IN_YEAR] =
    { 31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31 };
static const uint16_t _SSFDTimeDaysInMonthAcc[SSFDTIME_MONTHS_IN_YEAR - 1] =
    { 31, 59, 90, 120, 151, 181, 212, 243, 273, 304, 334 };

/* --------------------------------------------------------------------------------------------- */
/* Returns the days from the epoch to the start of year (years since 1970).                      */
/* --------------------------------------------------------------------------------------------- */
static uint32_t _SSFDTimeDaysBeforeYear(uint32_t year)
{
    uint32_t days;

    SSF_REQUIRE(year <= (SSFDTIME_NUM_YEARS + 1u));

    /* 365 days a year plus a leap day every fourth year from 1972 */
    days = (year * (uint32_t)SSFDTIME_DAYS_IN_YEAR) + ((year + 1u) >> 2);

    /* Year after 2100, which skips its leap day? */
    if (year > (SSFDTIME_NON_LEAP_YEAR - SSFDTIME_EPOCH_YEAR)) days--;
    return days;
}

#if SSF_DTIME_STRUCT_STRICT_CHECK == 1
/* --------------------------------------------------------------------------------------------- */
/* Sets magic number to protect time struct from external modification.                          */
/* --------------------------------------------------------------------------------------------- */
static void _SSFDTimeStructSetMagic(SSFDTimeStruct_t *ts)
{
    SSF_REQUIRE(ts != NULL);

    ts->magic = 0;
    ts->magic = SSFFCSum16((uint8_t *)ts, sizeof(SSFDTimeStruct_t), SSF_FCSUM_INITIAL);
}
/* --------------------------------------------------------------------------------------------- */
/* Returns true if struct magic number valid, else false.                                        */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFDTimeStructIsMagicValid(const SSFDTimeStruct_t *ts)
{
    SSFDTimeStruct_t tsc;

    SSF_REQUIRE(ts != NULL);

    /* Make a copy of ts and return if the magic is valid */
    memcpy(&tsc, ts, sizeof(tsc));
    tsc.magic = 0;
    tsc.magic = SSFFCSum16((uint8_t *)&tsc, sizeof(tsc), SSF_FCSUM_INITIAL);
    return (tsc.magic == ts->magic);
}
#endif /* SSF_DTIME_STRUCT_STRICT_CHECK */

/* --------------------------------------------------------------------------------------------- */
/* Performs the harder conversions from unix to struct time.                                     */
/* --------------------------------------------------------------------------------------------- */
static void _SSFDTimeUnixToStruct(uint32_t unixDays, SSFDTimeStruct_t *tsOut)
{
    uint32_t year;
    uint32_t month;
    uint32_t marchDay;

    SSF_REQUIRE(tsOut != NULL);

    SSF_REQUIRE(unixDays < _SSFDTimeDaysBeforeYear(SSFDTIME_NUM_YEARS + 1u));

    /* Estimate year as unixDays / 366 without a divide, then correct upward */
    year = (unixDays * 45839u) >> 24;
    while (unixDays >= _SSFDTimeDaysBeforeYear(year + 1u)) year++;
    unixDays -= _SSFDTimeDaysBeforeYear(year);
    tsOut->year = (uint16_t)year;
    tsOut->yday = (uint16_t)unixDays;

    /* Day of year before 1 March? */
    marchDay = 59u + (uint32_t)SSFDTIME_IS_LEAP_YEAR(tsOut->year);
    if (unixDays < marchDay)
    {
        /* Yes, month is January or February */
        month = (unixDays >= 31u) ? 1u : 0u;
        tsOut->month = (uint8_t)month;
        tsOut->day = (uint8_t)(unixDays - (31u * month));
        return;
    }
    /* No, month and day from the 153-day March-based cycle by multiply-shift */
    unixDays -= marchDay;
    month = (((5u * unixDays) + 2u) * 857u) >> 17;
    tsOut->month = (uint8_t)(month + SSF_DTIME_MONTH_MAR);
    tsOut->day = (uint8_t)(unixDays - ((((153u * month) + 2u) * 13108u) >> 16));
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if struct time is inited successfully from basic time inputs, else false.        */
/* --------------------------------------------------------------------------------------------- */
bool SSFDTimeStructInit(SSFDTimeStruct_t *ts, uint16_t year, uint8_t month, uint8_t day,
                        uint8_t hour, uint8_t min, uint8_t sec, uint32_t fsec)
{
    uint32_t unixDays;

    SSF_REQUIRE(ts != NULL);

    SSF_DTIME_STRUCT_CHECK_YEAR(year);
    SSF_DTIME_STRUCT_CHECK_MONTH(month);
    SSF_DTIME_STRUCT_CHECK_DAY(year, month, day);
    SSF_DTIME_STRUCT_CHECK_HOUR(hour);
    SSF_DTIME_STRUCT_CHECK_MIN(min);
    SSF_DTIME_STRUCT_CHECK_SEC(sec);
    SSF_DTIME_STRUCT_CHECK_FSEC(fsec);

    ts->year = year;
    ts->month = month;
    ts->day = day;
    ts->hour = hour;
    ts->min = min;
    ts->sec = sec;
    ts->fsec = fsec;
    ts->yday = day;

    /* Month after January? */
    if (month > 0)
    {
        /* Yes, add the days of the preceding months */
        month--;
        /* Is it after February in a leap year? */
        if ((month >= 1) && (SSFDTIME_IS_LEAP_YEAR(year))) { ts->yday += 1; }
        ts->yday += _SSFDTimeDaysInMonthAcc[month];
    }

    /* Compute total days since epoch */
    unixDays = ts->yday + _SSFDTimeDaysBeforeYear(ts->year);

    ts->wday = (uint8_t)((unixDays + SSFDTIME_EPOCH_DAY) % SSFDTIME_DAYS_IN_WEEK);
#if SSF_DTIME_STRUCT_STRICT_CHECK == 1
    _SSFDTimeStructSetMagic(ts);
#endif
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if conversion from unixSys time to struct time successful, else false.           */
/* --------------------------------------------------------------------------------------------- */
bool SSFDTimeUnixToStruct(SSFPortTick_t unixSys, SSFDTimeStruct_t *tsOut, size_t tsSize)
{
    uint32_t unixDays;

    SSF_REQUIRE(tsOut != NULL);
    SSF_REQUIRE(tsSize == sizeof(SSFDTimeStruct_t));

#if SSF_DTIME_STRUCT_STRICT_CHECK == 1
    _SSFDTimeStructSetMagic(tsOut);
#endif
    /* Time in supported range? */
    if (unixSys > SSFDTIME_UNIX_EPOCH_SYS_MAX) return false;

    /* Record fractional seconds then normalize unix to seconds */
    tsOut->fsec = (uint32_t)(unixSys % SSF_TICKS_PER_SEC);
    unixSys = unixSys / SSF_TICKS_PER_SEC;

    /* Seconds in supported range? */
    if (unixSys > SSFDTIME_UNIX_EPOCH_SYS_MAX) return false;

    /* Perform the easy conversions */
    tsOut->sec = (uint8_t)(unixSys % SSFDTIME_SEC_IN_MIN);
    tsOut->min = (uint8_t)((unixSys / SSFDTIME_SEC_IN_MIN) % SSFDTIME_MIN_IN_HOUR);
    tsOut->hour = (uint8_t)((unixSys / SSFDTIME_SEC_IN_HOUR) % SSFDTIME_HRS_IN_DAY);
    unixDays = (uint32_t)(unixSys / SSFDTIME_SEC_IN_DAY);
    tsOut->wday = (uint8_t)((unixDays + SSFDTIME_EPOCH_DAY) % SSFDTIME_DAYS_IN_WEEK);

    /* Perform the harder conversions */
    _SSFDTimeUnixToStruct(unixDays, tsOut);

#if SSF_DTIME_STRUCT_STRICT_CHECK == 1
    _SSFDTimeStructSetMagic(tsOut);
#endif

    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Return true if conversion from struct time to unixSys time is successful, else false.         */
/* --------------------------------------------------------------------------------------------- */
bool SSFDTimeStructToUnix(const SSFDTimeStruct_t *ts, SSFPortTick_t *unixSysOut)
{
    SSF_REQUIRE(ts != NULL);
#if SSF_DTIME_STRUCT_STRICT_CHECK == 1
    SSF_REQUIRE(_SSFDTimeStructIsMagicValid(ts));
#endif
    SSF_REQUIRE(unixSysOut != NULL);

    SSF_DTIME_STRUCT_CHECK_YEAR(ts->year);
    SSF_DTIME_STRUCT_CHECK_MONTH(ts->month);
    SSF_DTIME_STRUCT_CHECK_DAY(ts->year, ts->month, ts->day);
    SSF_DTIME_STRUCT_CHECK_HOUR(ts->hour);
    SSF_DTIME_STRUCT_CHECK_MIN(ts->min);
    SSF_DTIME_STRUCT_CHECK_SEC(ts->sec);
    SSF_DTIME_STRUCT_CHECK_FSEC(ts->fsec);
    SSF_DTIME_STRUCT_CHECK_WDAY(ts->wday);
    SSF_DTIME_STRUCT_CHECK_YDAY(ts->year, ts->yday);

    (*unixSysOut) = ts->year * SSFDTIME_SEC_IN_YEAR;

    /* Adjust for leap days */
    (*unixSysOut) += (((((SSFPortTick_t)ts->year) + 1) >> 2) * SSFDTIME_SEC_IN_DAY);

    /* Year after 2100, which skips its leap day? */
    if (ts->year > (SSFDTIME_NON_LEAP_YEAR - SSFDTIME_EPOCH_YEAR))
    { (*unixSysOut) -= SSFDTIME_SEC_IN_DAY; }

    (*unixSysOut) += ((SSFPortTick_t)ts->yday) * SSFDTIME_SEC_IN_DAY;
    (*unixSysOut) += ((SSFPortTick_t)ts->hour) * SSFDTIME_SEC_IN_HOUR;
    (*unixSysOut) += ((SSFPortTick_t)ts->min) * SSFDTIME_SEC_IN_MIN;
    (*unixSysOut) += ts->sec;
    (*unixSysOut) *= SSF_TICKS_PER_SEC;
    (*unixSysOut) += ts->fsec;

    /* Return if unixSys is in range */
    return ((*unixSysOut) <= SSFDTIME_UNIX_EPOCH_SYS_MAX);
}

/* --------------------------------------------------------------------------------------------- */
/* Return true if year is leap year, else false.                                                 */
/* --------------------------------------------------------------------------------------------- */
bool SSFDTimeIsLeapYear(uint16_t year)
{
    SSF_ASSERT(year <= SSF_TS_YEAR_MAX);

    return(SSFDTIME_IS_LEAP_YEAR(year));
}

/* --------------------------------------------------------------------------------------------- */
/* Returns days in month.                                                                        */
/* --------------------------------------------------------------------------------------------- */
uint8_t SSFDTimeDaysInMonth(uint16_t year, uint8_t month)
{
    SSF_ASSERT(year <= SSF_TS_YEAR_MAX);
    SSF_ASSERT(month <= SSF_TS_MONTH_MAX);

    /* February of a leap year? */
    if ((month == SSF_DTIME_MONTH_FEB) && (SSFDTIME_IS_LEAP_YEAR(year)))
    {
        /* Yes, 0-based last day of a leap February */
        return _SSFDTimeDaysInMonth[SSF_DTIME_MONTH_FEB];
    }
    /* No, 0-based last day from the table */
    return _SSFDTimeDaysInMonth[month] - 1;
}
