/* --------------------------------------------------------------------------------------------- */
/* Small System Framework                                                                        */
/*                                                                                               */
/* ssfiso8601.c                                                                                  */
/* Provides ISO8601 extended time string parser/generator interface.                             */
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
/* Design and Limitations of ssfiso8601 Interface                                                */
/*                                                                                               */
/* Supported date range: 1970-01-01T00:00:00.000000000Z - 2199-12-31T23:59:59.999999999Z         */
/* Unix time is measured in system ticks (unixSys is seconds is scaled by SSF_TICKS_PER_SEC)     */
/* Unix time is always UTC (Z) time zone.                                                        */
/* Inputs are strictly checked to ensure they represent valid calendar dates.                    */
/*                                                                                               */
/* Only ISO8601 extended format is supported, and only with the following ordered fields:        */
/*   Required Date & Time Field:      YYYY-MM-DDTHH:MM:SS                                        */
/*   Optional Second Precision Field:                    .FFF                                    */
/*                                                       .FFFFFF                                 */
/*                                                       .FFFFFFFFF                              */
/*   Optional Time Zone Field :                                    Z                             */
/*                                                                 +HH                           */
/*                                                                 -HH                           */
/*                                                                 +HH:MM                        */
/*                                                                 -HH:MM                        */
/*                                                                 (no TZ field == local time)   */
/*                                                                                               */
/* The Date and Time field is always in local time, subtracting offset yields UTC time.          */
/* The default fractional second precision is determined by SSF_TICKS_PER_SEC.                   */
/* Fractional seconds may be optionally added when generating an ISO string.                     */
/* 3 digits of pseudo-fractional seconds precision may be added when generating an ISO string.   */
/* Daylight savings is handled by application code adjusting the zoneOffsetMin input as needed.  */
/*                                                                                               */
/* --------------------------------------------------------------------------------------------- */
#include <stdint.h>
#include <stdbool.h>
#include <stdlib.h>
#include <stdio.h>
#include "ssfport.h"
#include "ssfdtime.h"
#include "ssfiso8601.h"
#include "ssfdec.h"

/* --------------------------------------------------------------------------------------------- */
/* Returns true if *unixSysInOut moved by zoneOffsetMin minutes stays within the system date     */
/* limits, with *unixSysInOut moved, else false.                                                */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFISO8601UnixToLocal(SSFPortTick_t *unixSysInOut, int16_t zoneOffsetMin)
{
    int64_t sunix;
    int64_t zoneOffsetSys;

    SSF_REQUIRE(unixSysInOut != NULL);

    sunix = (int64_t)(*unixSysInOut);
    zoneOffsetSys = ((SSFPortTick_t)zoneOffsetMin) * SSFDTIME_SEC_IN_MIN * SSF_TICKS_PER_SEC;

    /* Adjust local time within allowed system date limits */
    if (((zoneOffsetSys < 0) &&
         ((sunix + zoneOffsetSys) < ((int64_t)SSFDTIME_UNIX_EPOCH_SYS_MIN))) ||
        ((zoneOffsetSys >= 0) &&
         ((sunix + zoneOffsetSys) > ((int64_t)SSFDTIME_UNIX_EPOCH_SYS_MAX))))
    { return false; }
    *unixSysInOut = (uint64_t)(sunix + zoneOffsetSys);
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Writes the zone suffix for zone and zoneOffsetMin to isoStrOut: Z, +hh, +hh:mm or nothing for */
/* local time. +hh is written as +hh:mm when the offset is not whole hours.                     */
/* --------------------------------------------------------------------------------------------- */
static void _SSFISO8601PutZone(SSFISO8601Zone_t zone, int16_t zoneOffsetMin,
                               SSFCStrOut_t isoStrOut, size_t isoStrSize)
{
    size_t offset = 0;
    uint16_t zoneOffsetMinAbs = (uint16_t)abs(zoneOffsetMin);

    SSF_REQUIRE(isoStrOut != NULL);

    /* UTC or local time? */
    if (zone == SSF_ISO8601_ZONE_UTC)
    {
        isoStrOut[0] = 'Z';
        isoStrOut[1] = 0;
        return;
    }
    if ((zone != SSF_ISO8601_ZONE_OFFSET_HH) && (zone != SSF_ISO8601_ZONE_OFFSET_HHMM)) return;

    /* No, an offset: the sign and hours, and the minutes if asked for or not whole hours */
    if (zoneOffsetMin < 0) { isoStrOut[offset] = '-'; }
    else { isoStrOut[offset] = '+'; }
    offset++;
    offset += SSFDecUIntToStrPadded(zoneOffsetMinAbs / SSFDTIME_MIN_IN_HOUR, &isoStrOut[offset],
                                    isoStrSize - offset, 2, '0');
    if ((zone == SSF_ISO8601_ZONE_OFFSET_HHMM) || ((zoneOffsetMinAbs % SSFDTIME_MIN_IN_HOUR) != 0))
    {
        isoStrOut[offset] = ':'; offset++;
        (void)SSFDecUIntToStrPadded(zoneOffsetMinAbs % SSFDTIME_MIN_IN_HOUR, &isoStrOut[offset],
                                    isoStrSize - offset, 2, '0');
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Converts from unixSys to ISO time.                                                            */
/* --------------------------------------------------------------------------------------------- */
bool SSFISO8601UnixToISO(SSFPortTick_t unixSys, bool secPrecision, bool secPseudoPrecision,
                         uint16_t pseudoSecs, SSFISO8601Zone_t zone, int16_t zoneOffsetMin,
                         SSFCStrOut_t isoStrOut, size_t isoStrSize)
{
    SSFDTimeStruct_t ts;
    size_t offset = 0;

    SSF_REQUIRE(isoStrOut != NULL);
#if SSF_DTIME_SYS_PREC == 9
    if (secPrecision) { SSF_REQUIRE((secPseudoPrecision == false) && (pseudoSecs == 0)); }
#else
    SSF_REQUIRE(((secPseudoPrecision == false) && (pseudoSecs == 0)) ||
                ((secPseudoPrecision) && (pseudoSecs < 1000ul)));
#endif
    SSF_REQUIRE((zone > SSF_ISO8601_ZONE_MIN) && (zone < SSF_ISO8601_ZONE_MAX));
    if (zone == SSF_ISO8601_ZONE_UTC) { SSF_REQUIRE(zoneOffsetMin == 0); }
    SSF_REQUIRE((zoneOffsetMin > (-((int32_t)SSFDTIME_MIN_IN_DAY))) &&
                (zoneOffsetMin < ((int16_t) SSFDTIME_MIN_IN_DAY)));
    SSF_REQUIRE(isoStrOut != NULL);
    SSF_REQUIRE(isoStrSize >= SSFISO8601_MAX_SIZE);

    /* Copy default ISO string to user buffer */
    SSF_ASSERT(isoStrSize >= sizeof(SSF_ISO8601_ERR_STR));
    memcpy(isoStrOut, SSF_ISO8601_ERR_STR, sizeof(SSF_ISO8601_ERR_STR));

    /* Is the system time, such as one wrapped below 1970, out of range before any adjustment? */
    if (unixSys > SSFDTIME_UNIX_EPOCH_SYS_MAX)
    {
        /* Yes, the offset must not bring it back into range */
        return false;
    }

    /* Need to adjust Unix to local time? */
    if ((zone == SSF_ISO8601_ZONE_LOCAL) || (zone == SSF_ISO8601_ZONE_OFFSET_HH) ||
        (zone == SSF_ISO8601_ZONE_OFFSET_HHMM))
    {
        /* Yes, adjust unix to local time before struct conversion */
        if (_SSFISO8601UnixToLocal(&unixSys, zoneOffsetMin) == false) return false;
    }

    if (SSFDTimeUnixToStruct(unixSys, &ts, sizeof(ts)) == false) { return false; }

    offset += SSFDecUIntToStr(((uint64_t)ts.year) + SSFDTIME_EPOCH_YEAR, &isoStrOut[offset],
                              isoStrSize - offset);
    isoStrOut[offset] = '-'; offset++;
    offset += SSFDecUIntToStrPadded(((uint64_t)ts.month) + 1, &isoStrOut[offset],
                                    isoStrSize - offset, 2, '0');
    isoStrOut[offset] = '-'; offset++;
    offset += SSFDecUIntToStrPadded(((uint64_t)ts.day) + 1, &isoStrOut[offset],
                                    isoStrSize - offset, 2, '0');
    isoStrOut[offset] = 'T'; offset++;
    offset += SSFDecUIntToStrPadded(ts.hour, &isoStrOut[offset], isoStrSize - offset, 2, '0');
    isoStrOut[offset] = ':'; offset++;
    offset += SSFDecUIntToStrPadded(ts.min, &isoStrOut[offset], isoStrSize - offset, 2, '0');
    isoStrOut[offset] = ':'; offset++;
    offset += SSFDecUIntToStrPadded(ts.sec, &isoStrOut[offset], isoStrSize - offset, 2, '0');

    /* Request to add system sec precision? */
    if (secPrecision)
    {
        isoStrOut[offset] = '.'; offset++;
        offset += SSFDecUIntToStrPadded(ts.fsec, &isoStrOut[offset], isoStrSize - offset,
                                        SSF_DTIME_SYS_PREC, '0');
    }

    /* Request to add pseudo sec precision? */
    if (secPseudoPrecision)
    {
        if (secPrecision == false) { isoStrOut[offset] = '.'; offset++; }
        offset += SSFDecUIntToStrPadded(pseudoSecs, &isoStrOut[offset], isoStrSize - offset,
                                        3, '0');
    }

    /* Zone suffix */
    _SSFISO8601PutZone(zone, zoneOffsetMin, &isoStrOut[offset], isoStrSize - offset);
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if inStr at index holds digits digits, then one of the sepsLen characters of     */
/* seps (which may include the terminating NUL), and the value is from min to max, else false.  */
/* The value is read from the digits alone: after the seconds, SSFDecStrToInt() would also read */
/* a fraction, which it drops, or an exponent, which the fraction check rejects anyway.         */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFISO8601ISOField(SSFCStrIn_t inStr, size_t index, size_t digits,
                                const char *seps, size_t sepsLen, int64_t min, int64_t max,
                                int64_t *valOut)
{
    size_t i;

    SSF_REQUIRE(inStr != NULL);
    SSF_REQUIRE((digits == 2u) || (digits == 4u));
    SSF_REQUIRE(seps != NULL);
    SSF_REQUIRE(sepsLen > 0);
    SSF_REQUIRE(min <= max);
    SSF_REQUIRE(valOut != NULL);

    *valOut = 0;
    for (i = 0; i < digits; i++)
    {
        if (SSFIsDigit(inStr[index + i]) == false) return false;
        *valOut = (*valOut * 10) + (inStr[index + i] - '0');
    }
    if (memchr(seps, inStr[index + digits], sepsLen) == NULL) return false;
    return ((*valOut >= min) && (*valOut <= max));
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if inStr at *indexInOut holds '.', 1 to 9 digits and then Z, + or - or the end,  */
/* with *fsecOut the fraction in system precision and *indexInOut past the digits, else false.  */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFISO8601ISOFrac(SSFCStrIn_t inStr, size_t *indexInOut, uint32_t *fsecOut)
{
    static const uint32_t fsecScale[8] = { 10ul, 100ul, 1000ul, 10000ul, 100000ul, 1000000ul,
                                           10000000ul, 100000000ul };
    size_t index;
    size_t numDigs = 0;
    uint32_t fsec = 0;

    SSF_REQUIRE(inStr != NULL);
    SSF_REQUIRE(indexInOut != NULL);
    SSF_REQUIRE(inStr[*indexInOut] == '.');
    SSF_REQUIRE(fsecOut != NULL);

    index = *indexInOut;
    while (numDigs <= 9)
    {
        index++;
        if (SSFIsDigit(inStr[index]) == false) break;
        fsec = (fsec * 10u) + (uint32_t)(inStr[index] - '0');
        numDigs++;
    }
    if ((numDigs == 0) || (numDigs > 9)) return false;
    if ((inStr[index] != 'Z') && (inStr[index] != 0) && (inStr[index] != '-') &&
        (inStr[index] != '+'))
    { return false; }
#if SSF_ISO8601_ALLOW_FSEC_TRUNC == 0
    if (numDigs > SSF_DTIME_SYS_PREC) return false;
#endif
    /* Scale the fraction to the system precision, truncating digits it does not keep */
    if (numDigs < SSF_DTIME_SYS_PREC)
    {
        SSF_ASSERT((SSF_DTIME_SYS_PREC - numDigs - 1) <
                   (sizeof(fsecScale)/(sizeof(uint32_t))));
        fsec *= fsecScale[SSF_DTIME_SYS_PREC - numDigs - 1];
    }
    else if (numDigs > SSF_DTIME_SYS_PREC)
    {
        SSF_ASSERT((numDigs - SSF_DTIME_SYS_PREC - 1) <
                   (sizeof(fsecScale)/(sizeof(uint32_t))));
        fsec /= fsecScale[numDigs - SSF_DTIME_SYS_PREC - 1];
    }
    *fsecOut = fsec;
    *indexInOut = index;
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if inStr at *indexInOut holds Z, +hh, -hh, +hh:mm or -hh:mm, with the offset in  */
/* minutes at *zoneOffsetMinOut, or no zone where SSF_ISO8601_ALLOW_NO_ZONE_ISO_TO_UNIX allows  */
/* it (SSFISO8601_INVALID_ZONE_OFFSET), with *indexInOut moved past the zone; else false. An    */
/* offset with minutes must end the string, and +hh must be followed by : or the end.           */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFISO8601ISOZone(SSFCStrIn_t inStr, size_t *indexInOut, int16_t *zoneOffsetMinOut)
{
    size_t index;
    int64_t hour;
    int64_t min = 0;

    SSF_REQUIRE(inStr != NULL);
    SSF_REQUIRE(indexInOut != NULL);
    SSF_REQUIRE(zoneOffsetMinOut != NULL);

    index = *indexInOut;
    if (inStr[index] == 'Z')
    {
        (*zoneOffsetMinOut) = 0;
        (*indexInOut)++;
        return true;
    }
    if ((inStr[index] != '-') && (inStr[index] != '+'))
    {
        /* ISO string is in local time, not possible to compute unixSys time */
#if SSF_ISO8601_ALLOW_NO_ZONE_ISO_TO_UNIX == 1
        (*zoneOffsetMinOut) = SSFISO8601_INVALID_ZONE_OFFSET;
        return true;
#else
        return false;
#endif
    }

    /* Hour offset, then an optional minute offset that ends the string */
    if (_SSFISO8601ISOField(inStr, index + 1u, 2u, ":\0", 2u, 0, (int64_t)SSF_TS_HOUR_MAX,
                            &hour) == false) return false;
    if (inStr[index + 3u] == ':')
    {
        if (_SSFISO8601ISOField(inStr, index + 4u, 2u, "\0", 1u, 0, (int64_t)SSF_TS_MIN_MAX,
                                &min) == false) return false;
        *indexInOut = index + 6u;
    }
    else { *indexInOut = index + 3u; }

    (*zoneOffsetMinOut) = (int16_t)((hour * SSFDTIME_MIN_IN_HOUR) + min);
    if (inStr[index] == '-') { (*zoneOffsetMinOut) = -(*zoneOffsetMinOut); }
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Performs conversion from ISO to unixSys time.                                                 */
/* --------------------------------------------------------------------------------------------- */
bool SSFISO8601ISOToUnix(SSFCStrIn_t inStr, SSFPortTick_t *unixSysOut, int16_t *zoneOffsetMinOut)
{
    #define YEAR_INDEX (0u)
    #define MONTH_INDEX (5u)
    #define DAY_INDEX (8u)
    #define HOUR_INDEX (11u)
    #define MIN_INDEX (14u)
    #define SEC_INDEX (17u)

    SSFDTimeStruct_t ts;
    size_t index;
    int64_t tmp;

    SSF_REQUIRE(inStr != NULL);
    SSF_REQUIRE(unixSysOut != NULL);
    SSF_REQUIRE(zoneOffsetMinOut != NULL);

    /* Check that string has min length */
    if (strlen(inStr) < (SSFISO8601_MIN_SIZE - 1)) return false;

    /* The fixed fields; the day's upper limit, which depends on the month, is checked by */
    /* SSFDTimeStructInit() below                                                         */
    if (_SSFISO8601ISOField(inStr, YEAR_INDEX, 4u, "-", 1u, (int64_t)SSFDTIME_EPOCH_YEAR_MIN,
                            (int64_t)SSFDTIME_EPOCH_YEAR_MAX, &tmp) == false) return false;
    ts.year = (uint16_t)(tmp - SSFDTIME_EPOCH_YEAR);
    if (_SSFISO8601ISOField(inStr, MONTH_INDEX, 2u, "-", 1u, 1,
                            (int64_t)SSFDTIME_MONTHS_IN_YEAR, &tmp) == false) return false;
    ts.month = (uint8_t)(tmp - 1u);
    if (_SSFISO8601ISOField(inStr, DAY_INDEX, 2u, "T", 1u, 1, 99, &tmp) == false) return false;
    ts.day = (uint8_t)(tmp - 1u);
    if (_SSFISO8601ISOField(inStr, HOUR_INDEX, 2u, ":", 1u, 0, (int64_t)SSF_TS_HOUR_MAX,
                            &tmp) == false) return false;
    ts.hour = (uint8_t)tmp;
    if (_SSFISO8601ISOField(inStr, MIN_INDEX, 2u, ":", 1u, 0, (int64_t)SSF_TS_MIN_MAX,
                            &tmp) == false) return false;
    ts.min = (uint8_t)tmp;
    /* The second ends the string or is followed by a fraction or a zone */
    if (_SSFISO8601ISOField(inStr, SEC_INDEX, 2u, "\0.-+Z", 5u, 0, (int64_t)SSF_TS_SEC_MAX,
                            &tmp) == false) return false;
    ts.sec = (uint8_t)tmp;

    /* Remaining fields are optional, try to parse them */
    index = SEC_INDEX + 2;

    /* Fractional seconds? */
    if (inStr[index] == '.')
    {
        /* Yes, in system precision, the index moved past them */
        if (_SSFISO8601ISOFrac(inStr, &index, &ts.fsec) == false) return false;
    }
    else { ts.fsec = 0; }

    /* Zone field, the index moved past it */
    if (_SSFISO8601ISOZone(inStr, &index, zoneOffsetMinOut) == false) return false;

    /* Must be at end of ISO string */
    if (inStr[index] != 0) return false;

    /* Init a time struct and convert to unixSys time */
    if (SSFDTimeStructInit(&ts, ts.year, ts.month, ts.day, ts.hour, ts.min, ts.sec,
                           ts.fsec) == false)
    { return false; }
    if (SSFDTimeStructToUnix(&ts, unixSysOut) == false) { return false; }

    /* Switch from local to UTC zone */
    if ((*zoneOffsetMinOut) != SSFISO8601_INVALID_ZONE_OFFSET)
    {
        *(unixSysOut) -= (((SSFPortTick_t)(*zoneOffsetMinOut)) * SSFDTIME_SEC_IN_MIN *
                          SSF_TICKS_PER_SEC);
    }

    return ((*unixSysOut) <= SSFDTIME_UNIX_EPOCH_SYS_MAX);
}
