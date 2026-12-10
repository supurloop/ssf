/* --------------------------------------------------------------------------------------------- */
/* Small System Framework                                                                        */
/*                                                                                               */
/* ssfstr.c                                                                                      */
/* Provides safe C string interfaces.                                                            */
/*                                                                                               */
/* BSD-3-Clause License                                                                          */
/* Copyright 2023 Supurloop Software LLC                                                         */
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
#include "ssfstr.h"

/* --------------------------------------------------------------------------------------------- */
/* Converts a character to lowercase. Non-alpha characters are returned unchanged.               */
/* --------------------------------------------------------------------------------------------- */
char SSFStrCharToLower(char c)
{
    /* Is c an uppercase letter? */
    if ((c >= 'A') && (c <= 'Z'))
    {
        /* Yes, convert it */
        return (char)(c + ('a' - 'A'));
    }
    return c;
}

/* --------------------------------------------------------------------------------------------- */
/* Converts a character to uppercase. Non-alpha characters are returned unchanged.               */
/* --------------------------------------------------------------------------------------------- */
char SSFStrCharToUpper(char c)
{
    /* Is c a lowercase letter? */
    if ((c >= 'a') && (c <= 'z'))
    {
        /* Yes, convert it */
        return (char)(c - ('a' - 'A'));
    }
    return c;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if str is valid, else false.                                                     */
/* --------------------------------------------------------------------------------------------- */
bool SSFStrIsValid(SSFCStrIn_t str, size_t strSize)
{
    /* Valid pointer? */
    if (str == NULL) return false;

    /* Valid size? */
    if (strSize == 0) return false;

    /* NULL within size bytes? */
    while (strSize)
    {
        if (*str == 0) return true;
        str++;
        strSize--;
    }
    return false;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if length determined and strLenOut set, else false if NULL terminator not found. */
/* --------------------------------------------------------------------------------------------- */
bool SSFStrLen(SSFCStrIn_t str, size_t strSize, size_t *strLenOut)
{
    SSF_REQUIRE(str != NULL);
    SSF_REQUIRE(strLenOut != NULL);

    *strLenOut = 0;
    while (strSize > 0)
    {
        if (*str == 0) { return true; }
        str++;
        (*strLenOut)++;
        strSize--;
    }

    return false;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if src fully catted to dst with NULL terminator dstStrLenOutOpt set, else false. */
/* --------------------------------------------------------------------------------------------- */
bool SSFStrCat(SSFCStrOut_t dstStrInOut, size_t dstStrSize, size_t *dstStrLenOutOpt,
               SSFCStrIn_t srcStr, size_t srcStrSize)
{
    size_t dstLen;
    size_t srcLen;

    SSF_REQUIRE(dstStrInOut != NULL);
    SSF_REQUIRE(srcStr != NULL);

    /* Determine length of dst */
    if (SSFStrLen(dstStrInOut, dstStrSize, &dstLen) == false) return false;

    /* Determine length of src */
    if (SSFStrLen(srcStr, srcStrSize, &srcLen) == false) return false;

    /* Will src fully cat to dst? */
    if ((dstLen + srcLen) >= dstStrSize) return false;

    /* Perform cat (src may overlap dst), NULL terminate dst, and report the length if asked */
    memmove(&dstStrInOut[dstLen], srcStr, srcLen);
    dstStrInOut[dstLen + srcLen] = 0;
    if (dstStrLenOutOpt != NULL) *dstStrLenOutOpt = dstLen + srcLen;

    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if src fully copied to dst with NULL terminator dstStrLenOutOpt set, else false. */
/* --------------------------------------------------------------------------------------------- */
bool SSFStrCpy(SSFCStrOut_t dstStrOut, size_t dstStrSize, size_t *dstStrLenOutOpt,
               SSFCStrIn_t srcStr, size_t srcStrSize)
{
    size_t srcLen;

    SSF_REQUIRE(dstStrOut != NULL);
    SSF_REQUIRE(srcStr != NULL);

    /* Determine length of src */
    if (SSFStrLen(srcStr, srcStrSize, &srcLen) == false) return false;

    /* Will src fully cpy to dst? */
    if (srcLen >= dstStrSize) return false;

    /* Perform cpy (src may overlap dst), NULL terminate dst, and report the length if asked */
    memmove(dstStrOut, srcStr, srcLen);
    dstStrOut[srcLen] = 0;
    if (dstStrLenOutOpt != NULL) *dstStrLenOutOpt = srcLen;

    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if both strings exactly match, else false.                                       */
/* --------------------------------------------------------------------------------------------- */
bool SSFStrCmp(SSFCStrIn_t str1, size_t str1Size, SSFCStrIn_t str2, size_t str2Size)
{
    size_t str1Len;
    size_t str2Len;

    SSF_REQUIRE(str1 != NULL);
    SSF_REQUIRE(str2 != NULL);

    /* Determine length of str1 */
    if (SSFStrLen(str1, str1Size, &str1Len) == false) return false;

    /* Determine length of str2 */
    if (SSFStrLen(str2, str2Size, &str2Len) == false) return false;

    /* Same length? */
    if (str1Len != str2Len) return false;

    /* Match exactly? */
    return memcmp(str1, str2, str1Len) == 0;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if string converted to case, else false if NULL terminator not found.            */
/* --------------------------------------------------------------------------------------------- */
bool SSFStrToCase(SSFCStrOut_t strInOut, size_t strSize, SSFSTRCase_t toCase)
{
    size_t strLen;

    SSF_REQUIRE(strInOut != NULL);
    SSF_REQUIRE((toCase > SSF_STR_CASE_MIN) && (toCase < SSF_STR_CASE_MAX));

    /* Determine length of strInOut */
    if (SSFStrLen(strInOut, strSize, &strLen) == false) return false;

    /* Convert each char to the requested case */
    while (strLen > 0)
    {
        *strInOut = (toCase == SSF_STR_CASE_LOWER) ? SSFStrCharToLower(*strInOut) :
                                                    SSFStrCharToUpper(*strInOut);
        strInOut++;
        strLen--;
    }

    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if substr found in str and matchStrOutOpt set to match start, else false.        */
/* --------------------------------------------------------------------------------------------- */
bool SSFStrStr(SSFCStrIn_t str, size_t strSize, SSFCStrIn_t *matchStrOutOpt, SSFCStrIn_t substr,
               size_t substrSize)
{
    SSFCStrIn_t ss;
    SSFCStrIn_t strStart;
    size_t sss;

    SSF_REQUIRE(str != NULL);
    SSF_REQUIRE(substr != NULL);

    ss = substr;
    sss = substrSize;
    strStart = NULL;
    /* Are str and substr both unfinished (each size checked before its byte is read)? */
    while ((strSize > 0u) && (*str != 0) && (sss > 1u) && (*ss != 0))
    {
        /* Yes, character match? */
        if (*str == *ss)
        {
            /* Start of new potential match? */
            if (strStart == NULL)
            {
                /* Yes, save start */
                strStart = str;
            }

            /* Yes, end of substr? */
            if (*(ss + 1) == 0)
            {
                /* Yes, report the match start */
                if (matchStrOutOpt != NULL) *matchStrOutOpt = str - (ss - substr);
                return true;
            }
            ss++;
            sss--;
        }
        else
        {
            /* No, reset substr and str */
            ss = substr;
            sss = substrSize;
            if (strStart != NULL)
            {
                strSize += (size_t)(str - strStart);
                str = strStart;
                strStart = NULL;
            }
            /* Is this the last byte of str? */
            if (strSize <= 1u)
            {
                /* Yes, no match; clear the output as every false return does */
                if (matchStrOutOpt != NULL) *matchStrOutOpt = NULL;
                return false;
            }
            /* No */
        }

        /* Advance */
        str++;
        strSize--;
    }
    if (matchStrOutOpt != NULL) *matchStrOutOpt = NULL;
    return false;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true and the next token (final one included) if it fits, else false, nothing used.    */
/* --------------------------------------------------------------------------------------------- */
bool SSFStrTok(SSFCStrIn_t *strInOut, size_t *strSizeInOut, SSFCStrOut_t tokenStrOut,
               size_t tokenStrSize, size_t *tokenStrLenOutOpt, SSFCStrIn_t delims,
               size_t delimsSize)
{
    SSFCStrIn_t cs;
    SSFCStrIn_t dlms;
    size_t remaining;
    size_t dlmss;
    size_t tokLen;
    bool delimFound = false;

    SSF_REQUIRE(strInOut != NULL);
    SSF_REQUIRE(*strInOut != NULL);
    SSF_REQUIRE(strSizeInOut != NULL);
    SSF_REQUIRE(tokenStrOut != NULL);
    SSF_REQUIRE(tokenStrSize > 0u);
    SSF_REQUIRE(delims != NULL);

    /* On false the token is empty and nothing is consumed */
    tokenStrOut[0] = 0;
    if (tokenStrLenOutOpt != NULL) *tokenStrLenOutOpt = 0;

    /* Is there input left within the remaining size? */
    if ((*strSizeInOut == 0u) || (**strInOut == 0))
    {
        /* No, end of input */
        return false;
    }
    /* Yes, scan to a delimiter, the NUL, or the end of the remaining size */
    cs = *strInOut;
    remaining = *strSizeInOut;
    /* Is there input left and no delimiter found yet? */
    while ((remaining > 0u) && (*cs != 0) && (!delimFound))
    {
        /* Yes, check this char against each delimiter */
        dlms = delims;
        dlmss = delimsSize;
        /* Are there delimiters left to check and none matched yet? */
        while ((dlmss > 0u) && (*dlms != 0) && (!delimFound))
        {
            /* Yes, check the next one */
            delimFound = (*cs == *dlms);
            dlms++;
            dlmss--;
        }
        /* Is this character part of the token? */
        if (!delimFound)
        {
            /* Yes */
            cs++;
            remaining--;
        }
        /* No, it is the delimiter that ends the token */
    }
    tokLen = (size_t)(cs - *strInOut);

    /* Does the token and its terminator fit? */
    if (tokLen >= tokenStrSize)
    {
        /* No, return false without consuming it so the caller can retry with more room */
        return false;
    }
    /* Yes */
    memcpy(tokenStrOut, *strInOut, tokLen);
    tokenStrOut[tokLen] = 0;
    if (tokenStrLenOutOpt != NULL) *tokenStrLenOutOpt = tokLen;

    /* Did a delimiter end the token? */
    if (delimFound)
    {
        /* Yes, consume it too */
        cs++;
        remaining--;
    }
    /* No, the final token ended at the NUL or the end of the size */
    *strInOut = cs;
    *strSizeInOut = remaining;
    return true;
}
