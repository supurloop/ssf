/* --------------------------------------------------------------------------------------------- */
/* Small System Framework                                                                        */
/*                                                                                               */
/* ssfdec.c                                                                                      */
/* Provides integer to decimal string conversion interface.                                      */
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
#include <stdint.h>
#include "ssfport.h"
#include "ssfdec.h"

/* --------------------------------------------------------------------------------------------- */
/* Module constants                                                                              */
/* --------------------------------------------------------------------------------------------- */
static const char *_ssfDecConv =
    "00010203040506070809"
    "10111213141516171819"
    "20212223242526272829"
    "30313233343536373839"
    "40414243444546474849"
    "50515253545556575859"
    "60616263646566676869"
    "70717273747576777879"
    "80818283848586878889"
    "90919293949596979899";

/* An exponent above this exceeds any string's length, and ten times it fits an int64_t */
#define SSF_DEC_EXPONENT_LIMIT (100000000000000000ll)

#define SSF_DEC_NUM_LIM (SSF_DEC_MAX_STR_LEN - 1)
static const uint64_t _SSFDecStrSizeLim[SSF_DEC_NUM_LIM] =
{
    9ull, 99ull, 999ull, 9999ull, 99999ull, 999999ull, 9999999ull, 99999999ull, 999999999ull,
    9999999999ull, 99999999999ull, 999999999999ull, 9999999999999ull, 99999999999999ull,
    999999999999999ull, 9999999999999999ull, 99999999999999999ull, 999999999999999999ull,
    9999999999999999999ull
};

/* --------------------------------------------------------------------------------------------- */
/* Returns number of digits written to strOut.                                                   */
/* --------------------------------------------------------------------------------------------- */
static size_t _SSFDecUIntToStr(uint64_t i, char *strOut)
{
    uint16_t o;

    SSF_REQUIRE(strOut != NULL);

    if (i >= 10000)
    {
        size_t len;

        len = _SSFDecUIntToStr(i / 10000, strOut);
        strOut += len;
        i %= 10000;
        o = (uint16_t)((i / 100) << 1);
        *strOut++ = _ssfDecConv[o++];
        *strOut++ = _ssfDecConv[o];
        o = (uint16_t)((i % 100) << 1);
        *strOut++ = _ssfDecConv[o++];
        *strOut = _ssfDecConv[o];
        return len + 4;
    }

    if (i >= 1000)
    {
        o = (uint16_t)((i / 100) << 1);
        *strOut++ = _ssfDecConv[o++];
        *strOut++ = _ssfDecConv[o];
        o = (uint16_t)((i % 100) << 1);
        *strOut++ = _ssfDecConv[o++];
        *strOut = _ssfDecConv[o];
        return 4;
    }
    else if (i >= 100)
    {
        *strOut++ = ((char)(i / 100)) + '0';
        o = (uint16_t)((i % 100) << 1);
        *strOut++ = _ssfDecConv[o++];
        *strOut = _ssfDecConv[o];
        return 3;
    }
    else if (i >= 10)
    {
        o = (uint16_t)(i << 1);
        *strOut++ = _ssfDecConv[o++];
        *strOut = _ssfDecConv[o];
        return 2;
    }
    *strOut = ((char)i) + '0';
    return 1;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns 0 if unable to convert i to decimal string, else number of bytes written to string.   */
/* --------------------------------------------------------------------------------------------- */
size_t SSFDecUIntToStr(uint64_t i, SSFCStrOut_t strOut, size_t strSize)
{
    char *tmp;

    SSF_REQUIRE(strOut != NULL);

    /* Is strSize too small to fit i plus a NULL? */
    if ((strSize <= 1) || ((strSize < (SSF_DEC_NUM_LIM + 2)) &&
                           (i > _SSFDecStrSizeLim[strSize - 2])))
    {
        /* Yes, unable to convert */
        return 0;
    }

    /* Save strOut ptr, convert and advance strOut by dec strOut len, NULL terminate */
    tmp = strOut;
    strOut += _SSFDecUIntToStr(i, strOut);
    *strOut = 0;

    /* Return len (does not include NULL) */
    return (size_t)(strOut - tmp);
}

/* --------------------------------------------------------------------------------------------- */
/* Returns 0 if unable to convert i to decimal string, else number of bytes written to string.   */
/* --------------------------------------------------------------------------------------------- */
size_t SSFDecIntToStr(int64_t i, SSFCStrOut_t strOut, size_t strSize)
{
    char *tmp;
    uint64_t u;

    SSF_REQUIRE(strOut != NULL);

    if (i < 0)
    {
        u = 0u - (uint64_t)i;
        /* Is strSize too small to fit '-', -i and a NULL? */
        if ((strSize <= 2) || ((strSize < (SSF_DEC_NUM_LIM + 3)) &&
                               (u > _SSFDecStrSizeLim[strSize - 3])))
        {
            /* Yes, unable to convert */
            return 0;
        }
        tmp = strOut;
        *strOut++ = '-';
        strSize--;
    }
    else
    {
        u = (uint64_t)i;
        /* Is strSize too small to fit i plus a NULL? */
        if ((strSize <= 1) || ((strSize < (SSF_DEC_NUM_LIM + 2)) &&
                               (u > _SSFDecStrSizeLim[strSize - 2])))
        {
            /* Yes, unable to convert */
            return 0;
        }
        tmp = strOut;
    }

    /* Convert and advance strOut by dec strOut len, NULL terminate */
    strOut += _SSFDecUIntToStr(u, strOut);
    *strOut = 0;

    /* Return len (does not include NULL) */
    return (size_t)(strOut - tmp);
}

/* --------------------------------------------------------------------------------------------- */
/* Returns 0 if unable to convert i to decimal string, else number of bytes written to string.   */
/* --------------------------------------------------------------------------------------------- */
size_t SSFDecUIntToStrPadded(uint64_t i, SSFCStrOut_t strOut, size_t strSize, uint8_t minFieldWidth,
                             char padChar)
{
    size_t len;

    SSF_REQUIRE(strOut != NULL);
    SSF_REQUIRE(minFieldWidth >= 2);

    /* Have to fit minimum field width */
    if (minFieldWidth >= strSize) return 0;

    /* Do int to decimal string conversion */
    len = SSFDecUIntToStr(i, strOut, strSize);
    if (len == 0) return 0;

    /* Add pad if necessary */
    if (len < minFieldWidth)
    {
        char *dst;
        char *src;
        size_t padLen = minFieldWidth - len;

        /* Move decimal string by padLen */
        src = strOut + len;
        dst = src + padLen;
        do
        {
            *dst-- = *src--;
        } while (src != strOut);
        *dst = *src;

        /* Pad decimal string with padChar */
        memset(strOut, padChar, padLen);
        len += padLen;
    }
    return len;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns 0 if unable to convert i to decimal string, else number of bytes written to string.   */
/* --------------------------------------------------------------------------------------------- */
size_t SSFDecIntToStrPadded(int64_t i, SSFCStrOut_t strOut, size_t strSize, uint8_t minFieldWidth,
                            char padChar)
{
    size_t len;
    char *tmp = NULL;
    uint64_t u;

    SSF_REQUIRE(strOut != NULL);
    SSF_REQUIRE(minFieldWidth >= 2);

    /* Have to fit minimum field width */
    if (minFieldWidth >= strSize) return 0;
    if (i < 0)
    {
        tmp = strOut;
        strOut++;
        strSize--;
        u = 0u - (uint64_t)i;
        minFieldWidth--;
    }
    else
    {
        u = (uint64_t)i;
    }

    /* Do int to decimal string conversion */
    len = SSFDecUIntToStr(u, strOut, strSize);
    if (len == 0) return 0;

    /* Add pad if necessary */
    if (len < minFieldWidth)
    {
        char *dst;
        char *src;
        size_t padLen = minFieldWidth - len;

        /* Move decimal string by padLen */
        src = strOut + len;
        dst = src + padLen;
        do
        {
            *dst-- = *src--;
        } while (src != strOut);
        *dst = *src;

        /* Pad decimal string with padChar */
        memset(strOut, padChar, padLen);
        len += padLen;
    }

    /* Place - if i was negative */
    if (tmp != NULL)
    {
        *tmp = '-';
        len++;
    }

    return len;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if digit is appended to *magInOut, else false if that overflows it.              */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFDecAppend(uint64_t *magInOut, uint8_t digit)
{
    SSF_REQUIRE(magInOut != NULL);
    SSF_REQUIRE(digit <= 9u);

    /* Would it overflow? */
    if ((*magInOut > (UINT64_MAX / 10u)) ||
        ((*magInOut == (UINT64_MAX / 10u)) && (digit > (uint8_t)(UINT64_MAX % 10u))))
    {
        /* Yes */
        return false;
    }
    /* No */
    *magInOut = (*magInOut * 10u) + digit;
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if the exponent at *nextInOut has digits and is read into *expOut, else false.   */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFDecStrExponent(SSFCStrIn_t *nextInOut, int64_t *expOut)
{
    SSFCStrIn_t next;
    int64_t magnitude = 0;
    bool isNeg;

    SSF_REQUIRE(nextInOut != NULL);
    SSF_REQUIRE((**nextInOut == 'e') || (**nextInOut == 'E'));
    SSF_REQUIRE(expOut != NULL);

    next = *nextInOut + 1;
    isNeg = (*next == '-');
    if ((*next == '-') || (*next == '+')) next++;
    if (SSFIsDigit(*next) == false) return false;
    while (SSFIsDigit(*next))
    {
        /* Past the limit it exceeds any count of digits, so its exact size does not matter */
        if (magnitude < SSF_DEC_EXPONENT_LIMIT) magnitude = (magnitude * 10) + (*next - '0');
        next++;
    }
    *expOut = (isNeg) ? -magnitude : magnitude;
    *nextInOut = next;
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true and the count of str's digits before the point, moved by the exponent, or false. */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFDecStrPoint(SSFCStrIn_t str, int64_t *pointOut)
{
    SSFCStrIn_t next = str;
    int64_t exponent = 0;

    SSF_REQUIRE(str != NULL);
    SSF_REQUIRE(pointOut != NULL);

    if (SSFIsDigit(*next) == false) return false;
    while (SSFIsDigit(*next)) next++;
    *pointOut = (int64_t)(next - str);
    /* Is there a fraction? */
    if (*next == '.')
    {
        /* Yes, it must have a digit */
        next++;
        if (SSFIsDigit(*next) == false) return false;
        while (SSFIsDigit(*next)) next++;
    }
    /* Is there an exponent that cannot be read? */
    if (((*next == 'e') || (*next == 'E')) &&
        (_SSFDecStrExponent(&next, &exponent) == false)) return false;
    *pointOut += exponent;
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true and *magOut set to str's first point digits, 0 past the last, or false if over.  */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFDecStrMagnitude(SSFCStrIn_t str, int64_t point, uint64_t *magOut)
{
    uint64_t mag = 0;

    SSF_REQUIRE(str != NULL);
    SSF_REQUIRE(magOut != NULL);

    while ((point > 0) && ((SSFIsDigit(*str)) || (*str == '.')))
    {
        /* Is this a digit? */
        if (*str != '.')
        {
            /* Yes */
            if (_SSFDecAppend(&mag, (uint8_t)(*str - '0')) == false) return false;
            point--;
        }
        str++;
    }
    /* Append the zeros, which end soon: at 0 none is needed, and any other value overflows */
    while ((point > 0) && (mag != 0u))
    {
        if (_SSFDecAppend(&mag, 0) == false) return false;
        point--;
    }
    *magOut = mag;
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true and val set to str's signed integer value, else false.                           */
/* --------------------------------------------------------------------------------------------- */
bool SSFDecStrToXInt(SSFCStrIn_t str, int64_t *svalOutOpt, uint64_t *uvalOutOpt)
{
    uint64_t mag;
    int64_t point;
    bool isNeg = false;

    SSF_REQUIRE(str != NULL);
    SSF_REQUIRE(((svalOutOpt != NULL) && (uvalOutOpt == NULL)) ||
                ((svalOutOpt == NULL) && (uvalOutOpt != NULL)));

    while ((*str == ' ') || (*str == '\t')) str++;
    /* Is a signed value negative? */
    if ((svalOutOpt != NULL) && (*str == '-'))
    {
        /* Yes */
        isNeg = true;
        str++;
    }
    if (_SSFDecStrPoint(str, &point) == false) return false;
    if (_SSFDecStrMagnitude(str, point, &mag) == false) return false;

    /* Unsigned? */
    if (svalOutOpt == NULL)
    {
        /* Yes */
        SSF_REQUIRE(uvalOutOpt != NULL);
        *uvalOutOpt = mag;
        return true;
    }
    /* No, does the magnitude fit an int64_t? */
    if (mag <= (uint64_t)INT64_MAX) *svalOutOpt = (isNeg) ? -((int64_t)mag) : (int64_t)mag;
    /* No, is it INT64_MIN, whose magnitude no int64_t can hold? */
    else if ((isNeg) && (mag == ((uint64_t)INT64_MAX + 1u))) *svalOutOpt = INT64_MIN;
    /* No, out of range */
    else return false;
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns 0 if unable to format octets as sep-delimited decimal, else strlen (excl. NULL).      */
/* --------------------------------------------------------------------------------------------- */
size_t SSFDecOctetsToStr(const uint8_t *octets, uint8_t octetsLen, char sep, SSFCStrOut_t strOut,
                         size_t strSize)
{
    size_t totalLen = 0;
    size_t len;
    uint8_t i;

    SSF_REQUIRE(octets != NULL);
    SSF_REQUIRE(octetsLen > 0);
    SSF_REQUIRE(strOut != NULL);
    SSF_REQUIRE(strSize > 0);

    for (i = 0; i < octetsLen; i++)
    {
        /* Add separator before all octets except the first */
        if (i > 0)
        {
            /* Is there no room for the separator? */
            if ((totalLen + 1u) >= strSize)
            {
                /* Yes, leave an empty string */
                strOut[0] = 0;
                return 0;
            }
            /* No */
            strOut[totalLen] = sep;
            totalLen++;
        }

        /* Convert octet to decimal string */
        len = SSFDecUIntToStr((uint64_t)octets[i], &strOut[totalLen], strSize - totalLen);
        /* Did it not fit? */
        if (len == 0)
        {
            /* Yes, leave an empty string; the separator replaced the last NUL */
            strOut[0] = 0;
            return 0;
        }
        /* No */
        totalLen += len;
    }
    return totalLen;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if str parsed as sep-delimited decimal octets, else false.                       */
/* --------------------------------------------------------------------------------------------- */
bool SSFDecStrToOctets(SSFCStrIn_t str, char sep, uint8_t *octetsOut, uint8_t octetsSize,
                       uint8_t *numOctetsOut)
{
    uint8_t count = 0;
    uint32_t val;
    uint8_t digits;

    SSF_REQUIRE(str != NULL);
    SSF_REQUIRE((sep != '\0') && (SSFIsDigit(sep) == false));
    SSF_REQUIRE(octetsOut != NULL);
    SSF_REQUIRE(octetsSize > 0);
    SSF_REQUIRE(numOctetsOut != NULL);

    while (*str != '\0')
    {
        const char *octetStart = str;

        if (count >= octetsSize) return false;

        /* Must start with a digit */
        if (!SSFIsDigit(*str)) return false;

        val = 0;
        digits = 0;
        while (SSFIsDigit(*str))
        {
            val = (val * 10u) + (uint32_t)(*str - '0');
            digits++;
            if (val > 255u) return false;
            if (digits > 3u) return false;
            str++;
        }

        /* Does a multi-digit field have a leading zero (e.g., "01", "007")? */
        if ((digits > 1u) && (*octetStart == '0'))
        {
            /* Yes, reject it; "0" itself is allowed */
            return false;
        }

        octetsOut[count] = (uint8_t)val;
        count++;

        /* Expect separator or end of string */
        if (*str == sep)
        {
            str++;
            /* Reject trailing separator */
            if (*str == '\0') return false;
        }
        else if (*str != '\0') return false;
    }

    /* Must have at least one octet */
    if (count == 0) return false;

    *numOctetsOut = count;
    return true;
}

