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
/* Returns true and valOut set to str's signed integer value, else false. isNegOut tells -0 from */
/* 0, whose values are the same.                                                                 */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFDecStrToInt(SSFCStrIn_t str, int64_t *valOut, SSFCStrIn_t *nextOutOpt,
                            bool *isNegOut)
{
    #define SSF_DEC_MAX_SIGNED_DIGITS (19u)

    bool isNeg = false;
    uint64_t u64 = 0;
    uint8_t power = 0;
    char final = '7';

    SSF_REQUIRE(str != NULL);
    SSF_REQUIRE(valOut != NULL);
    SSF_REQUIRE(isNegOut != NULL);

    /* Is this a leading space or tab? */
    while ((*str != 0) && ((*str == ' ') || (*str == '\t')))
    {
        /* Yes, ignore it */
        str++;
    }
    if (*str == 0) return false;

    /* Look for - sign */
    if (*str == '-')
    {
        isNeg = true;
        final = '8';
        str++;
    }

    /* Is the first char not a digit? */
    if ((*str < '0') || (*str > '9'))
    {
        /* Yes, must be at least 1 digit */
        return false;
    }

    /* Process decimal digits */
    while (*str != 0)
    {
        /* Valid digit? */
        if ((*str >= '0') && (*str <= '9'))
        {
            /* Yes, would accumulating it overflow? */
            if ((power == (SSF_DEC_MAX_SIGNED_DIGITS - 1)) &&
                ((u64 > 922337203685477580) ||
                 ((u64 == 922337203685477580) && (*str > final))))
            {
                /* Yes, out of range */
                return false;
            }
            if (power == SSF_DEC_MAX_SIGNED_DIGITS) return false;

            /* Accumulate digit and advance to next */
            u64 *= 10;
            u64 += (((uint64_t)*str) - '0');
            str++;
            power++;
        }
        /* No, considered the end of the number */
        else break;
    }

    /* Adjust sign: is the value negative? */
    if (isNeg)
    {
        /* Yes, is it INT64_MIN, whose magnitude no int64_t can hold? */
        if (u64 == ((uint64_t)INT64_MAX + 1u)) *valOut = INT64_MIN;
        /* No, negate it */
        else *valOut = -((int64_t)u64);
    }
    /* No */
    else *valOut = (int64_t)u64;
    *isNegOut = isNeg;
    if (nextOutOpt != NULL) *nextOutOpt = str;
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true and valOut set to str's unsigned integer value, else false.                      */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFDecStrToUInt(SSFCStrIn_t str, uint64_t *valOut, SSFCStrIn_t *nextOutOpt,
                             uint8_t *numDigitsOutOpt)
{
    #define SSF_DEC_MAX_UNSIGNED_DIGITS (20u)

    uint64_t u64 = 0;
    uint8_t power = 0;

    SSF_REQUIRE(str != NULL);
    SSF_REQUIRE(valOut != NULL);

    /* Is this a leading space or tab? */
    while ((*str != 0) && ((*str == ' ') || (*str == '\t')))
    {
        /* Yes, ignore it */
        str++;
    }
    if (*str == 0)
        return false;

    /* Is the first char not a digit? */
    if ((*str < '0') || (*str > '9'))
    {
        /* Yes, must be at least 1 digit */
        return false;
    }

    /* Process decimal digits */
    if (numDigitsOutOpt != NULL) *numDigitsOutOpt = 0;
    while (*str != 0)
    {
        /* Valid digit? */
        if ((*str >= '0') && (*str <= '9'))
        {
            /* Yes, would accumulating it overflow? */
            if ((power == (SSF_DEC_MAX_UNSIGNED_DIGITS - 1)) &&
                ((u64 > 1844674407370955161) ||
                 ((u64 == 1844674407370955161) && (*str > '5'))))
            {
                /* Yes, out of range */
                return false;
            }
            if (power == SSF_DEC_MAX_UNSIGNED_DIGITS) return false;

            /* Accumulate digit and advance to next */
            u64 *= 10;
            u64 += (((uint64_t)*str) - '0');
            str++;
            power++;
            if (numDigitsOutOpt != NULL) (*numDigitsOutOpt)++;
        }
        /* No, considered the end of the number */
        else break;
    }
    *valOut = u64;
    if (nextOutOpt != NULL) *nextOutOpt = str;
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Reads the fraction digits after the '.' at *nextInOut: the ones that fit in a uint64_t and    */
/* their count (*isFullOut true if any later digit was skipped). Returns false if no digit       */
/* follows the '.'.                                                                              */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFDecStrFraction(SSFCStrIn_t *nextInOut, uint64_t *fractionOut,
                               uint32_t *digitsOut, bool *isFullOut)
{
    SSFCStrIn_t next;
    uint8_t digit;

    SSF_REQUIRE(nextInOut != NULL);
    SSF_REQUIRE(**nextInOut == '.');
    SSF_REQUIRE(fractionOut != NULL);
    SSF_REQUIRE(digitsOut != NULL);
    SSF_REQUIRE(isFullOut != NULL);

    next = *nextInOut + 1;
    if (SSFIsDigit(*next) == false) return false;   /* A space here is not skipped */
    /* Keep the digits that fit; a later one reaches the integer part only past UINT64_MAX */
    while (SSFIsDigit(*next))
    {
        digit = (uint8_t)(*next - '0');
        /* Does the digit still fit, in the value and the count? */
        if ((*isFullOut == false) && (*digitsOut < 0xffffffffu) &&
            ((*fractionOut < 1844674407370955161ull) ||
             ((*fractionOut == 1844674407370955161ull) && (digit <= 5u))))
        {
            /* Yes, keep it */
            *fractionOut = (*fractionOut * 10u) + digit;
            (*digitsOut)++;
        }
        /* No, it and every later digit are skipped */
        else *isFullOut = true;
        next++;
    }
    *nextInOut = next;
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Reads the exponent after the e or E at *nextInOut: an optional sign, then digits. Returns     */
/* false if there are no digits or the exponent does not fit in a uint64_t.                      */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFDecStrExponent(SSFCStrIn_t *nextInOut, uint64_t *exponentOut, bool *isNegOut)
{
    SSFCStrIn_t next;

    SSF_REQUIRE(nextInOut != NULL);
    SSF_REQUIRE((**nextInOut == 'e') || (**nextInOut == 'E'));
    SSF_REQUIRE(exponentOut != NULL);
    SSF_REQUIRE(isNegOut != NULL);

    next = *nextInOut + 1;
    if (*next == '-') { next++; *isNegOut = true; }
    else if (*next == '+') { next++; }
    if (SSFIsDigit(*next) == false) return false;   /* Nor here */
    return _SSFDecStrToUInt(next, exponentOut, nextInOut, NULL);
}

/* --------------------------------------------------------------------------------------------- */
/* Divides *valInOut by 10 n times, stopping once it is 0.                                       */
/* --------------------------------------------------------------------------------------------- */
static void _SSFDecDiv10(uint64_t *valInOut, uint64_t n)
{
    SSF_REQUIRE(valInOut != NULL);

    while ((n > 0u) && (*valInOut != 0u))
    {
        *valInOut /= 10u;
        n--;
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Multiplies *valInOut by 10 n times, stopping once it is 0. Returns false on an overflow.      */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFDecMul10(uint64_t *valInOut, uint64_t n)
{
    SSF_REQUIRE(valInOut != NULL);

    while ((n > 0u) && (*valInOut != 0u))
    {
        /* Would it overflow? */
        if (*valInOut > (UINT64_MAX / 10u)) return false;
        *valInOut *= 10u;
        n--;
    }
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Scales base and fraction (fractionDigits digits, isFull if digits were skipped) by exponent,  */
/* negative if isNegExp, leaving the integer parts. Returns false if either overflows.           */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFDecScale(uint64_t *baseInOut, uint64_t *fractionInOut, uint32_t fractionDigits,
                         bool isFull, uint64_t exponent, bool isNegExp)
{
    SSF_REQUIRE(baseInOut != NULL);
    SSF_REQUIRE(fractionInOut != NULL);

    /* Is the exponent negative? */
    if (isNegExp)
    {
        /* Yes, the fraction is not relevant and the base shrinks */
        *fractionInOut = 0;
        _SSFDecDiv10(baseInOut, exponent);
        return true;
    }
    /* No, drop the fraction digits that stay behind the decimal point */
    if (fractionDigits > exponent) _SSFDecDiv10(fractionInOut, fractionDigits - exponent);
    /* Must the fraction grow? */
    else if (exponent > fractionDigits)
    {
        /* Yes; a skipped digit before the point means the kept ones x 10 + it > UINT64_MAX */
        if (isFull) return false;
        if (_SSFDecMul10(fractionInOut, exponent - fractionDigits) == false) return false;
    }
    return _SSFDecMul10(baseInOut, exponent);
}

/* --------------------------------------------------------------------------------------------- */
/* Sets *svalOutOpt (negated if isNeg) or *uvalOutOpt to base + fraction; returns false if it is */
/* out of range. *uvalOutOpt is written even then (the wrapped sum).                             */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFDecStrSetOut(uint64_t base, uint64_t fraction, bool isNeg, int64_t *svalOutOpt,
                             uint64_t *uvalOutOpt)
{
    uint64_t sum = base + fraction;

    /* Unsigned? */
    if (svalOutOpt == NULL)
    {
        /* Yes */
        SSF_REQUIRE(uvalOutOpt != NULL);
        *uvalOutOpt = sum;
        return (sum >= base);
    }
    /* No, did the sum overflow? */
    if (sum < base) return false;
    /* No, make negative as necessary, checking for signed overflow */
    if (isNeg)
    {
        if (sum > 9223372036854775808ull) return false;
        if (sum == 9223372036854775808ull) *svalOutOpt = INT64_MIN;
        else *svalOutOpt = -((int64_t)sum);
    }
    else
    {
        if (sum > 9223372036854775807ull) return false;
        *svalOutOpt = (int64_t)sum;
    }
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true and val set to str's signed integer value, else false.                           */
/* --------------------------------------------------------------------------------------------- */
bool SSFDecStrToXInt(SSFCStrIn_t str, int64_t *svalOutOpt, uint64_t *uvalOutOpt)
{
    int64_t sbase;
    uint64_t base;
    SSFCStrIn_t next;
    bool negBase = false;
    bool negExp = false;
    uint64_t exponent = 0;
    uint64_t fraction = 0;
    uint32_t fractionDigits = 0;
    bool isFull = false;

    SSF_REQUIRE(str != NULL);
    SSF_REQUIRE(((svalOutOpt != NULL) && (uvalOutOpt == NULL)) ||
                ((svalOutOpt == NULL) && (uvalOutOpt != NULL)));

    /* Determine base */
    if (svalOutOpt != NULL)
    {
        if (_SSFDecStrToInt(str, &sbase, &next, &negBase) == false) return false;
        /* Magnitude by unsigned negation, which is defined for INT64_MIN too */
        if (negBase) base = (uint64_t)0u - (uint64_t)sbase;
        else base = (uint64_t)sbase;
    }
    else
    {
        if (_SSFDecStrToUInt(str, &base, &next, NULL) == false) return false;
    }

    /* Fraction, exponent, then the value they make */
    if ((*next == '.') &&
        (_SSFDecStrFraction(&next, &fraction, &fractionDigits, &isFull) == false)) return false;
    if (((*next == 'e') || (*next == 'E')) &&
        (_SSFDecStrExponent(&next, &exponent, &negExp) == false)) return false;
    if (_SSFDecScale(&base, &fraction, fractionDigits, isFull, exponent, negExp) == false)
    {
        return false;
    }
    return _SSFDecStrSetOut(base, fraction, negBase, svalOutOpt, uvalOutOpt);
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
            if ((totalLen + 1u) >= strSize) return 0;
            strOut[totalLen] = sep;
            totalLen++;
        }

        /* Convert octet to decimal string */
        len = SSFDecUIntToStr((uint64_t)octets[i], &strOut[totalLen], strSize - totalLen);
        if (len == 0) return 0;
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

