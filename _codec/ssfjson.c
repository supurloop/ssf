/* --------------------------------------------------------------------------------------------- */
/* Small System Framework                                                                        */
/*                                                                                               */
/* ssfjson.c                                                                                     */
/* Provides JSON parser/generator interface.                                                     */
/*                                                                                               */
/* BSD-3-Clause License                                                                          */
/* Copyright 2020 Supurloop Software LLC                                                         */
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
#include <stdio.h>
#include <stdlib.h>
#include "ssfjson.h"
#include "ssfbase64.h"
#include "ssfhex.h"
#include "ssfutf8.h"
#include "ssfcrypt.h"
#include "ssfdec.h"
#if SSF_JSON_GOBJ_ENABLE == 1
#include "ssfgobj.h"
#endif /* SSF_JSON_GOBJ_ENABLE */

#if SSF_JSON_CONFIG_ENABLE_FLOAT_GEN == 1
    #include <float.h> /* DBL_MAX */
#endif /* SSF_JSON_CONFIG_ENABLE_FLOAT_GEN */

#if SSF_JSON_CONFIG_ENABLE_FLOAT_PARSE == 1
    #include <math.h> /* round() */
#endif /* SSF_JSON_CONFIG_ENABLE_FLOAT_PARSE */

/* --------------------------------------------------------------------------------------------- */
/* Defines                                                                                       */
/* --------------------------------------------------------------------------------------------- */
#define SSFJsonIsEsc(e) (((e) == '"') || ((e) == '\\') || ((e) == '/') || ((e) == 'b') || \
                         ((e) == 'f') || ((e) == 'n') || ((e) == 'r') || ((e) == 't') || \
                         ((e) == 'u'))
#define SSFJsonEsc(j, b) do { (j)[start] = '\\'; start++; if (start >= jsStrSize) return false; \
                              (j)[start] = (b);} while (0)
#if SSF_JSON_CONFIG_ENABLE_FLOAT_PARSE == 1
#define SSF_JSON_DBL_EXACT (9007199254740992.0)    /* 2^53: a double holds every integer below */
#define SSF_JSON_DBL_2_63 (9223372036854775808.0)
#endif /* SSF_JSON_CONFIG_ENABLE_FLOAT_PARSE */
#define SSF_JSON_COMMA(c) do { \
    if (((c) && (*(c))) && (!_SSFJsonPrintUnescChar(jsStrOut, jsStrSize, start, &start, ','))) \
    { return false; } \
    if (c) *(c) = true; } while (0)

/* --------------------------------------------------------------------------------------------- */
/* Local prototypes                                                                              */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFJsonValue(SSFCStrIn_t jsStr, size_t *indexInOut, size_t *startOut, size_t *endOut,
                          const SSFGPath_t *pathOpt, uint8_t depth, SSFJsonType_t *jtOut);
static bool _SSFJsonObject(SSFCStrIn_t jsStr, size_t *indexInOut, size_t *startOut, size_t *endOut,
                           const SSFGPath_t *pathOpt, uint8_t depth, SSFJsonType_t *jtOut);

/* --------------------------------------------------------------------------------------------- */
/* Increments index past whitespace in JSON string                                               */
/* --------------------------------------------------------------------------------------------- */
static void _SSFJsonWhitespace(SSFCStrIn_t jsStr, size_t *indexInOut)
{
    SSF_REQUIRE(jsStr != NULL);
    SSF_REQUIRE(indexInOut != NULL);

    /* Is the next character JSON whitespace? */
    while ((jsStr[*indexInOut] == ' ') || (jsStr[*indexInOut] == '\n') ||
           (jsStr[*indexInOut] == '\r') || (jsStr[*indexInOut] == '\t'))
    {
        /* Yes, skip it */
        (*indexInOut)++;
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true and start/end index if 1 or more digits 0-9 found in JSON string, else false.    */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFJsonNumberIsDigits(SSFCStrIn_t jsStr, size_t *indexInOut, size_t *endOut)
{
    bool foundDig = false;

    SSF_REQUIRE(jsStr != NULL);
    SSF_REQUIRE(indexInOut != NULL);
    SSF_REQUIRE(endOut != NULL);

    /* Is the next character a decimal digit? */
    while ((jsStr[*indexInOut] >= '0') && (jsStr[*indexInOut] <= '9'))
    {
        /* Yes, consume it */
        (*indexInOut)++;
        foundDig = true;
    }
    if (foundDig == true) *endOut = *indexInOut - 1;
    return foundDig;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true and start/end index if number found in JSON string, else false.                  */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFJsonNumber(SSFCStrIn_t jsStr, size_t *indexInOut, size_t *startOut, size_t *endOut)
{
    SSF_REQUIRE(jsStr != NULL);
    SSF_REQUIRE(indexInOut != NULL);
    SSF_REQUIRE(startOut != NULL);
    SSF_REQUIRE(endOut != NULL);

    /* Is the first character neither a minus sign nor a digit? */
    if ((jsStr[*indexInOut] != '-') &&
        !((jsStr[*indexInOut] >= '0') && (jsStr[*indexInOut] <= '9')))
    {
        /* Yes, not a number */
        return false;
    }
    *startOut = *indexInOut;
    if (jsStr[*indexInOut] == '-') (*indexInOut)++;
    if (jsStr[*indexInOut] != '0')
    {if (!_SSFJsonNumberIsDigits(jsStr, indexInOut, endOut)) return false; } else
    {(*indexInOut)++; }
    if (jsStr[*indexInOut] == '.')
    {(*indexInOut)++; if (!_SSFJsonNumberIsDigits(jsStr, indexInOut, endOut)) return false; }
    /* Is there an exponent? */
    if ((jsStr[*indexInOut] == 'e') || (jsStr[*indexInOut] == 'E'))
    {
        /* Yes, consume it and its optional sign */
        (*indexInOut)++;
        /* Does the exponent have a sign? */
        if ((jsStr[*indexInOut] == '-') || (jsStr[*indexInOut] == '+'))
        {
            /* Yes, skip it */
            (*indexInOut)++;
        }
        return _SSFJsonNumberIsDigits(jsStr, indexInOut, endOut);
    }
    *endOut = *indexInOut - 1;
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true and start/end index if string found, else false.                                 */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFJsonString(SSFCStrIn_t jsStr, size_t *indexInOut, size_t *startOut, size_t *endOut)
{
    SSF_REQUIRE(jsStr != NULL);
    SSF_REQUIRE(indexInOut != NULL);
    SSF_REQUIRE(startOut != NULL);
    SSF_REQUIRE(endOut != NULL);

    _SSFJsonWhitespace(jsStr, indexInOut);
    if (jsStr[*indexInOut] != '"') return false;
    *startOut = *indexInOut;
    (*indexInOut)++;
    /* Is there string content left before the closing quote? */
    while ((jsStr[*indexInOut] != 0) && (jsStr[*indexInOut] != '"'))
    {
        /* Yes, consume one character or escape sequence */
        if (jsStr[*indexInOut] == '\\')
        {
            (*indexInOut)++;
            if (!SSFJsonIsEsc(jsStr[*indexInOut])) return false;
            if (jsStr[*indexInOut] != 'u')
            {(*indexInOut)++; continue; }
            (*indexInOut)++;
            if (!SSFIsHex(jsStr[*indexInOut])) return false;
            if (!SSFIsHex(jsStr[(*indexInOut) + 1])) return false;
            if (!SSFIsHex(jsStr[(*indexInOut) + 2])) return false;
            if (!SSFIsHex(jsStr[(*indexInOut) + 3])) return false;
            (*indexInOut) += 4;
        }
        /* Is it a control character, which must be escaped (RFC 8259 section 7)? */
        else if ((uint8_t)jsStr[*indexInOut] < 0x20u)
        {
            /* Yes, invalid */
            return false;
        }
        else (*indexInOut)++;
    }
    if (jsStr[*indexInOut] != '"') return false;
    *endOut = (*indexInOut);
    (*indexInOut)++;
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if a parse may go on; the top level checks the input length and starts over.     */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFJsonStart(SSFCStrIn_t jsStr, uint8_t depth, size_t *indexInOut,
                          SSFJsonType_t *jtOut)
{
    uint32_t i;

    SSF_REQUIRE(jsStr != NULL);
    SSF_REQUIRE(indexInOut != NULL);
    SSF_REQUIRE(jtOut != NULL);

    /* Is it nested? */
    if (depth != 0) return true;
    /* No, is the input over the length bound? */
    for (i = 0; (i <= SSF_JSON_CONFIG_MAX_IN_LEN) && (jsStr[i] != 0); i++);
    if (i > SSF_JSON_CONFIG_MAX_IN_LEN) return false;
    *jtOut = SSF_JSON_TYPE_ERROR;
    *indexInOut = 0;
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true unless this is the top level and more than whitespace follows the container.     */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFJsonEnd(SSFCStrIn_t jsStr, size_t *indexInOut, uint8_t depth)
{
    SSF_REQUIRE(jsStr != NULL);
    SSF_REQUIRE(indexInOut != NULL);

    if (depth != 0) return true;
    _SSFJsonWhitespace(jsStr, indexInOut);
    return (jsStr[*indexInOut] == 0);
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if array found, else false; If true returns type/start/end on path index match.  */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFJsonArray(SSFCStrIn_t jsStr, size_t *indexInOut, size_t *startOut, size_t *endOut,
                          const SSFGPath_t *pathOpt, uint8_t depth, SSFJsonType_t *jtOut)
{
    size_t valStart;
    size_t valEnd;
    size_t curIndex = 0;
    size_t pindex = (size_t)-1;
    SSFJsonType_t djt;
    bool found;

    SSF_REQUIRE(jsStr != NULL);
    SSF_REQUIRE(indexInOut != NULL);
    SSF_REQUIRE(startOut != NULL);
    SSF_REQUIRE(endOut != NULL);
    SSF_REQUIRE(jtOut != NULL);

    if (!_SSFJsonStart(jsStr, depth, indexInOut, jtOut)) return false;
    if (depth >= SSF_JSON_CONFIG_MAX_IN_DEPTH) return false;
    _SSFJsonWhitespace(jsStr, indexInOut);
    if (jsStr[*indexInOut] != '[') return false;
    /* Does the path end at this array? */
    if ((pathOpt != NULL) && (pathOpt[depth].kind == SSF_GPATH_END))
    {
        /* Yes, it starts here */
        *startOut = *indexInOut;
    }
    (*indexInOut)++;

    /* Is the next path entry an array element index? */
    if ((pathOpt != NULL) && (pathOpt[depth].kind == SSF_GPATH_INDEX))
    {
        /* Yes, select that element; any other kind of entry selects none */
        pindex = *(pathOpt[depth].u.index);
    }
    while (true)
    {
        /* Is this the element at the path index? */
        if (pindex == curIndex)
        {
            /* Yes, it follows the path and reports straight into the caller's results */
            found = _SSFJsonValue(jsStr, indexInOut, startOut, endOut, pathOpt, depth, jtOut);
        }
        else
        {
            /* No, parse it only to skip it */
            found = _SSFJsonValue(jsStr, indexInOut, &valStart, &valEnd, NULL, depth, &djt);
        }
        /* Is there no element here? */
        if (!found)
        {
            /* Yes, valid only for an empty array; a comma must be followed by an element */
            if (curIndex != 0) return false;
            break;
        }
        _SSFJsonWhitespace(jsStr, indexInOut);
        if (jsStr[*indexInOut] == ']') break;
        if (jsStr[*indexInOut] != ',') return false;
        (*indexInOut)++;
        curIndex++;
    }
    /* Is the path index past the last element? */
    if ((pindex != (size_t)-1) && (pindex > curIndex))
    {
        /* Yes, the path matches nothing */
        *jtOut = SSF_JSON_TYPE_ERROR;
    }
    if (jsStr[*indexInOut] != ']') return false;

    /* Does the path end at this array? */
    if ((pathOpt != NULL) && (pathOpt[depth].kind == SSF_GPATH_END))
    {
        /* Yes, report its span and type */
        *endOut = *indexInOut;
        *jtOut = SSF_JSON_TYPE_ARRAY;
    }
    (*indexInOut)++;
    return _SSFJsonEnd(jsStr, indexInOut, depth);
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if value found, else false; If true returns type/start/end on path match.        */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFJsonValue(SSFCStrIn_t jsStr, size_t *indexInOut, size_t *startOut, size_t *endOut,
                          const SSFGPath_t *pathOpt, uint8_t depth, SSFJsonType_t *jtOut)
{
    size_t i;
    size_t valStart;
    size_t valEnd;
    SSFJsonType_t valType;

    SSF_REQUIRE(jsStr != NULL);
    SSF_REQUIRE(indexInOut != NULL);
    SSF_REQUIRE(startOut != NULL);
    SSF_REQUIRE(endOut != NULL);
    SSF_REQUIRE(jtOut != NULL);

    _SSFJsonWhitespace(jsStr, indexInOut); i = *indexInOut;
    if (_SSFJsonString(jsStr, &i, &valStart, &valEnd)) valType = SSF_JSON_TYPE_STRING;
    else
    {
        i = *indexInOut;
        if (_SSFJsonObject(jsStr, &i, startOut, endOut, pathOpt, depth + 1, jtOut))
        { *indexInOut = i; return true; }
        i = *indexInOut;
        if (_SSFJsonArray(jsStr, &i, startOut, endOut, pathOpt, depth + 1, jtOut))
        { *indexInOut = i; return true; }
        i = *indexInOut;
        if (_SSFJsonNumber(jsStr, &i, &valStart, &valEnd)) valType = SSF_JSON_TYPE_NUMBER;
        else
        {
            /* A number cut short moved i past what it read, so the literals start over */
            i = *indexInOut;
            if (strncmp(&jsStr[i], "true", 4) == 0)
            {valType = SSF_JSON_TYPE_TRUE; valStart = i; i += 4; valEnd = i - 1; }
            else if (strncmp(&jsStr[i], "false", 5) == 0)
            {valType = SSF_JSON_TYPE_FALSE; valStart = i; i += 5; valEnd = i - 1; }
            else if (strncmp(&jsStr[i], "null", 4) == 0)
            {valType = SSF_JSON_TYPE_NULL; valStart = i; i += 4; valEnd = i - 1; }
            else return false;
        }
    }

    /* Is this scalar where the path ends (or is it only being skipped)? */
    if ((pathOpt == NULL) || (pathOpt[depth + 1].kind == SSF_GPATH_END))
    {
        /* Yes, report it */
        *startOut = valStart;
        *endOut = valEnd;
        *jtOut = valType;
    }
    /* No, a path continuing past a scalar matches nothing */
    *indexInOut = i;
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if name/value found, else false; *keyMatchedOut set if name is next path key.    */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFJsonNameValue(SSFCStrIn_t jsStr, size_t *indexInOut, size_t *startOut,
                              size_t *endOut, const SSFGPath_t *pathOpt, uint8_t depth,
                              SSFJsonType_t *jtOut, bool *keyMatchedOut)
{
    size_t valStart;
    size_t valEnd;
    SSFJsonType_t djt;

    SSF_REQUIRE(jsStr != NULL);
    SSF_REQUIRE(indexInOut != NULL);
    SSF_REQUIRE(startOut != NULL);
    SSF_REQUIRE(endOut != NULL);
    SSF_REQUIRE(jtOut != NULL);
    SSF_REQUIRE(keyMatchedOut != NULL);

    *keyMatchedOut = false;
    if (_SSFJsonString(jsStr, indexInOut, &valStart, &valEnd) == false) return false;
    _SSFJsonWhitespace(jsStr, indexInOut);
    if (jsStr[*indexInOut] != ':') return false;
    (*indexInOut)++;
    /* Is the next path entry an object member name equal to this name? */
    if ((pathOpt != NULL) && (pathOpt[depth].kind == SSF_GPATH_KEY) &&
        (((valEnd - valStart) - 1) == (size_t)strlen(pathOpt[depth].u.key)) &&
        (strncmp(pathOpt[depth].u.key, &jsStr[valStart + 1], ((valEnd - valStart) - 1)) == 0))
    {
        /* Yes, the value follows the path and reports into the caller's results */
        *keyMatchedOut = true;
        return _SSFJsonValue(jsStr, indexInOut, startOut, endOut, pathOpt, depth, jtOut);
    }
    /* No, parse the value only to skip it; its nesting counts toward the depth limit */
    return _SSFJsonValue(jsStr, indexInOut, &valStart, &valEnd, NULL, depth, &djt);
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if object found, else false; If true returns type/start/end on path match.       */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFJsonObject(SSFCStrIn_t jsStr, size_t *indexInOut, size_t *startOut, size_t *endOut,
                           const SSFGPath_t *pathOpt, uint8_t depth, SSFJsonType_t *jtOut)
{
    const SSFGPath_t *memberPath = pathOpt;
    bool keyMatched;

    SSF_REQUIRE(jsStr != NULL);
    SSF_REQUIRE(indexInOut != NULL);
    SSF_REQUIRE(startOut != NULL);
    SSF_REQUIRE(endOut != NULL);
    SSF_REQUIRE(jtOut != NULL);
    SSF_REQUIRE((pathOpt == NULL) || (pathOpt[SSF_JSON_CONFIG_MAX_IN_DEPTH].kind == SSF_GPATH_END));

    if (!_SSFJsonStart(jsStr, depth, indexInOut, jtOut)) return false;
    if (depth >= SSF_JSON_CONFIG_MAX_IN_DEPTH) return false;
    _SSFJsonWhitespace(jsStr, indexInOut);
    if (jsStr[*indexInOut] != '{') return false;
    /* Is this a nested object or the top-level object the path ends at? */
    if ((depth != 0) || ((pathOpt != NULL) && (pathOpt[0].kind == SSF_GPATH_END)))
    {
        /* Yes, it starts here */
        *startOut = *indexInOut;
    }
    (*indexInOut)++;
    _SSFJsonWhitespace(jsStr, indexInOut);
    /* Are there members? */
    if (jsStr[*indexInOut] != '}')
    {
        /* Yes, until the close; only the first whose name matches follows the path */
        while (true)
        {
            if (!_SSFJsonNameValue(jsStr, indexInOut, startOut, endOut, memberPath, depth, jtOut,
                                   &keyMatched))
            { return false; }
            if (keyMatched) memberPath = NULL;
            _SSFJsonWhitespace(jsStr, indexInOut);
            if (jsStr[*indexInOut] == '}') break;
            if (jsStr[*indexInOut] != ',') return false;
            (*indexInOut)++;
        }
    }
    /* Does the path end at this object? */
    if ((pathOpt != NULL) && (pathOpt[depth].kind == SSF_GPATH_END))
    {
        /* Yes, report its span and type */
        *endOut = *indexInOut;
        *jtOut = SSF_JSON_TYPE_OBJECT;
    }
    (*indexInOut)++;
    return _SSFJsonEnd(jsStr, indexInOut, depth);
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if object|array found, else false; If true returns type/start/end on path match. */
/* --------------------------------------------------------------------------------------------- */
bool SSFJsonMessage(SSFCStrIn_t jsStr, size_t *indexInOut, size_t *startOut, size_t *endOut,
                    const SSFGPath_t *pathOpt, uint8_t depth, SSFJsonType_t *jtOut)
{
    SSF_REQUIRE(jsStr != NULL);
    SSF_REQUIRE(indexInOut != NULL);
    SSF_REQUIRE(startOut != NULL);
    SSF_REQUIRE(endOut != NULL);
    SSF_REQUIRE(jtOut != NULL);
    SSF_REQUIRE((pathOpt == NULL) || (pathOpt[SSF_JSON_CONFIG_MAX_IN_DEPTH].kind == SSF_GPATH_END));
    SSF_REQUIRE((pathOpt == NULL) || SSFGPathIsValid(pathOpt, SSF_JSON_CONFIG_MAX_IN_DEPTH));

    if (!_SSFJsonObject(jsStr, indexInOut, startOut, endOut, pathOpt, depth, jtOut))
    {
        if (!_SSFJsonArray(jsStr, indexInOut, startOut, endOut, pathOpt, depth, jtOut))
        {
            return false;
        }
    }

    /* Is this a top-level parse (which sets *jt) whose found value's span is inverted? */
    if ((depth == 0u) && (*jtOut != SSF_JSON_TYPE_ERROR) && (*endOut < *startOut))
    {
        /* Yes, report it as not found rather than hand back an unusable span */
        *jtOut = SSF_JSON_TYPE_ERROR;
    }
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if JSON string is valid, else false.                                             */
/* --------------------------------------------------------------------------------------------- */
bool SSFJsonIsValid(SSFCStrIn_t jsStr)
{
    size_t start;
    size_t end;
    size_t index;
    SSFJsonType_t jt;
    SSFGPath_t path[SSF_JSON_CONFIG_MAX_IN_DEPTH + 1];

    SSF_REQUIRE(jsStr != NULL);

    memset(path, 0, sizeof(path));
    if (!SSFJsonMessage(jsStr, &index, &start, &end, path, 0, &jt)) return false;
    return jt != SSF_JSON_TYPE_ERROR;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns SSF_JSON_TYPE_ERROR if JSON string is invalid or path not found, else valid type.     */
/* --------------------------------------------------------------------------------------------- */
SSFJsonType_t SSFJsonGetType(SSFCStrIn_t jsStr, const SSFGPath_t *path)
{
    size_t start;
    size_t end;
    size_t index;
    SSFJsonType_t jt;

    SSF_REQUIRE(jsStr != NULL);
    SSF_REQUIRE(path != NULL);
    SSF_REQUIRE(path[SSF_JSON_CONFIG_MAX_IN_DEPTH].kind == SSF_GPATH_END);

    if (!SSFJsonMessage(jsStr, &index, &start, &end, path, 0, &jt)) jt = SSF_JSON_TYPE_ERROR;
    return jt;
}

/* --------------------------------------------------------------------------------------------- */
/* Reads the 4 hex digits at p as a UTF-16 code unit; returns false if one is not hex.           */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFJsonHex4(const char *p, uint16_t *cuOut)
{
    uint8_t hi;
    uint8_t lo;

    SSF_REQUIRE(p != NULL);
    SSF_REQUIRE(cuOut != NULL);

    /* Is one of the digits not hex? */
    if ((SSFHexByteToBin(p, &hi) == false) || (SSFHexByteToBin(&p[2], &lo) == false))
    {
        return false;
    }
    *cuOut = (uint16_t)(((uint16_t)hi << 8) | lo);
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if letter is a one-letter escape (RFC 8259 7), the byte it stands for set.       */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFJsonShortEsc(char letter, uint8_t *byteOut)
{
    SSF_REQUIRE(byteOut != NULL);

    switch (letter)
    {
    case '"':
    case '\\':
    case '/':
        *byteOut = (uint8_t)letter;
        break;
    case 'n':
        *byteOut = 0x0Au;
        break;
    case 'r':
        *byteOut = 0x0Du;
        break;
    case 't':
        *byteOut = 0x09u;
        break;
    case 'f':
        *byteOut = 0x0Cu;
        break;
    case 'b':
        *byteOut = 0x08u;
        break;
    default:
        return false;
    }
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true with the escape at p, its letter, decoded to UTF-8 (RFC 8259 7), else false.     */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFJsonUnescape(const char *p, size_t left, uint8_t utf8Out[4], size_t *utf8LenOut,
                             size_t *usedOut)
{
    uint16_t hiCu;
    uint16_t loCu;
    uint32_t cp;

    SSF_REQUIRE(p != NULL);
    SSF_REQUIRE(utf8Out != NULL);
    SSF_REQUIRE(utf8LenOut != NULL);
    SSF_REQUIRE(usedOut != NULL);

    if (left == 0) return false;
    *usedOut = 1;
    *utf8LenOut = 1;
    /* Is it a one-letter escape? */
    if (p[0] != 'u') return _SSFJsonShortEsc(p[0], &utf8Out[0]);
    /* No, is \uXXXX cut short or not hex? */
    if ((left < 5u) || (_SSFJsonHex4(&p[1], &hiCu) == false)) return false;
    *usedOut = 5;
    cp = hiCu;
    /* Is it a high surrogate? */
    if ((hiCu >= 0xD800u) && (hiCu <= 0xDBFFu))
    {
        /* Yes, is it not followed by \u and a low surrogate? */
        if ((left < 11u) || (p[5] != '\\') || (p[6] != 'u') ||
            (_SSFJsonHex4(&p[7], &loCu) == false) ||
            (SSFUTF8FromUTF16Pair(hiCu, loCu, &cp) == false)) return false;
        *usedOut = 11;
    }
    /* U+0000 is refused; SSFUTF8EncodeCP refuses a lone low surrogate */
    else if (hiCu == 0u) return false;
    return SSFUTF8EncodeCP(cp, utf8Out, 4, utf8LenOut);
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if found and is unescaped completely into buffer w/NULL term., else false.       */
/* --------------------------------------------------------------------------------------------- */
bool SSFJsonGetString(SSFCStrIn_t jsStr, const SSFGPath_t *path, char *strOut, size_t strSize,
                      size_t *strLenOut)
{
    size_t start;
    size_t end;
    size_t index;
    size_t len;
    SSFJsonType_t jt;

    SSF_REQUIRE(jsStr != NULL);
    SSF_REQUIRE(path != NULL);
    SSF_REQUIRE(path[SSF_JSON_CONFIG_MAX_IN_DEPTH].kind == SSF_GPATH_END);
    SSF_REQUIRE(strOut != NULL);
    SSF_REQUIRE(strSize > 0);

    if (!SSFJsonMessage(jsStr, &index, &start, &end, path, 0, &jt)) return false;
    if (jt != SSF_JSON_TYPE_STRING) return false;
    start++; end--;

    index = 0;
    len = (end - start) + 1;
    if (strLenOut != NULL) *strLenOut = 0;

    /* Is there input left and room for another character and the terminator? */
    while ((len != 0) && (index < (strSize - 1)))
    {
        /* Yes, is it an escape? */
        if (jsStr[start] == '\\')
        {
            /* Yes, decode it to UTF-8, which must fit with the terminator */
            uint8_t utf8[4];
            size_t utf8Len;
            size_t used;

            if (_SSFJsonUnescape(&jsStr[start + 1u], len - 1u, utf8, &utf8Len, &used) == false)
            {
                return false;
            }
            if ((index + utf8Len) >= strSize) return false;
            memcpy(&strOut[index], utf8, utf8Len);
            index += utf8Len;
            start += 1u + used;
            len -= 1u + used;
            if (strLenOut != NULL) *strLenOut += utf8Len;
        }
        else
        {
            /* No, copy it as is */
            strOut[index] = jsStr[start];
            index++;
            start++;
            len--;
            if (strLenOut != NULL) (*strLenOut)++;
        }
    }
    if (index < strSize) strOut[index] = 0;
    return len == 0;
}

#if SSF_JSON_CONFIG_ENABLE_FLOAT_PARSE == 1
/* --------------------------------------------------------------------------------------------- */
/* Returns true if a number is found, its double and its index in jsStr are set, else false.     */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFJsonGetDoubleAt(SSFCStrIn_t jsStr, const SSFGPath_t *path, double *valueOut,
                                size_t *startOut)
{
    size_t index;
    size_t end;
    SSFJsonType_t jt;
    char *endptr;

    SSF_REQUIRE(jsStr != NULL);
    SSF_REQUIRE(path != NULL);
    SSF_REQUIRE(path[SSF_JSON_CONFIG_MAX_IN_DEPTH].kind == SSF_GPATH_END);
    SSF_REQUIRE(valueOut != NULL);
    SSF_REQUIRE(startOut != NULL);

    if (!SSFJsonMessage(jsStr, &index, startOut, &end, path, 0, &jt)) return false;
    if (jt != SSF_JSON_TYPE_NUMBER) return false;
    *valueOut = strtod(&jsStr[*startOut], &endptr);
    if ((endptr - 1) != &jsStr[end]) return false;
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if found and is converted to double, else false.                                 */
/* --------------------------------------------------------------------------------------------- */
bool SSFJsonGetDouble(SSFCStrIn_t jsStr, const SSFGPath_t *path, double *valueOut)
{
    size_t start;

    SSF_REQUIRE(jsStr != NULL);
    SSF_REQUIRE(path != NULL);
    SSF_REQUIRE(path[SSF_JSON_CONFIG_MAX_IN_DEPTH].kind == SSF_GPATH_END);
    SSF_REQUIRE(valueOut != NULL);

    return _SSFJsonGetDoubleAt(jsStr, path, valueOut, &start);
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if found and is converted to signed int, else false.                             */
/* --------------------------------------------------------------------------------------------- */
bool SSFJsonGetInt(SSFCStrIn_t jsStr, const SSFGPath_t *path, int64_t *valueOut)
{
    double dout;
    size_t start;

    SSF_REQUIRE(jsStr != NULL);
    SSF_REQUIRE(path != NULL);
    SSF_REQUIRE(path[SSF_JSON_CONFIG_MAX_IN_DEPTH].kind == SSF_GPATH_END);
    SSF_REQUIRE(valueOut != NULL);

    if (_SSFJsonGetDoubleAt(jsStr, path, &dout, &start) == false) return false;

    /* Is it so large that the double may not be exact, and can the integer parser read it? */
    if (((dout >= SSF_JSON_DBL_EXACT) || (dout <= -SSF_JSON_DBL_EXACT)) &&
        SSFDecStrToInt(&jsStr[start], valueOut))
    {
        /* Yes */
        return true;
    }

    /* No, is it out of range? -2^63 itself was read above */
    if ((dout >= SSF_JSON_DBL_2_63) || (dout <= -SSF_JSON_DBL_2_63)) return false;
    *valueOut = (int64_t)round(dout);
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if found and is converted to unsigned int, else false.                           */
/* --------------------------------------------------------------------------------------------- */
bool SSFJsonGetUInt(SSFCStrIn_t jsStr, const SSFGPath_t *path, uint64_t *valueOut)
{
    double dout;
    size_t start;

    SSF_REQUIRE(jsStr != NULL);
    SSF_REQUIRE(path != NULL);
    SSF_REQUIRE(path[SSF_JSON_CONFIG_MAX_IN_DEPTH].kind == SSF_GPATH_END);
    SSF_REQUIRE(valueOut != NULL);

    if (_SSFJsonGetDoubleAt(jsStr, path, &dout, &start) == false) return false;
    if (dout < 0) return false;

    /* Is it so large that the double may not be exact, and can the integer parser read it? */
    if ((dout >= SSF_JSON_DBL_EXACT) && SSFDecStrToUInt(&jsStr[start], valueOut))
    {
        /* Yes */
        return true;
    }

    /* No, is it out of range? */
    if (dout >= (2.0 * SSF_JSON_DBL_2_63)) return false;
    *valueOut = (uint64_t)round(dout);
    return true;
}
#else
/* --------------------------------------------------------------------------------------------- */
/* Returns true if found and is converted to signed int, else false.                             */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFJsonGetXLong(SSFCStrIn_t jsStr, const SSFGPath_t *path, int64_t *svalOutOpt,
                      uint64_t *uvalOutOpt)
{
    size_t index;
    size_t start;
    size_t end;
    SSFJsonType_t jt;

    SSF_REQUIRE(jsStr != NULL);
    SSF_REQUIRE(path != NULL);
    SSF_REQUIRE(path[SSF_JSON_CONFIG_MAX_IN_DEPTH].kind == SSF_GPATH_END);
    SSF_REQUIRE(((svalOutOpt != NULL) && (uvalOutOpt == NULL)) ||
                ((svalOutOpt == NULL) && (uvalOutOpt != NULL)));

    if (!SSFJsonMessage(jsStr, &index, &start, &end, path, 0, &jt)) return false;
    if (jt != SSF_JSON_TYPE_NUMBER) return false;
    if (uvalOutOpt != NULL) return SSFDecStrToUInt(&jsStr[start], uvalOutOpt);
    else return SSFDecStrToInt(&jsStr[start], svalOutOpt);
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if found and is converted to signed int, else false.                             */
/* --------------------------------------------------------------------------------------------- */
bool SSFJsonGetInt(SSFCStrIn_t jsStr, const SSFGPath_t *path, int64_t *valueOut)
{
    SSF_REQUIRE(jsStr != NULL);
    SSF_REQUIRE(path != NULL);
    SSF_REQUIRE(path[SSF_JSON_CONFIG_MAX_IN_DEPTH].kind == SSF_GPATH_END);
    SSF_REQUIRE(valueOut != NULL);

    return _SSFJsonGetXLong(jsStr, path, valueOut, NULL);
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if found and is converted to unsigned int, else false.                           */
/* --------------------------------------------------------------------------------------------- */
bool SSFJsonGetUInt(SSFCStrIn_t jsStr, const SSFGPath_t *path, uint64_t *valueOut)
{
    SSF_REQUIRE(jsStr != NULL);
    SSF_REQUIRE(path != NULL);
    SSF_REQUIRE(path[SSF_JSON_CONFIG_MAX_IN_DEPTH].kind == SSF_GPATH_END);
    SSF_REQUIRE(valueOut != NULL);

    return _SSFJsonGetXLong(jsStr, path, NULL, valueOut);
}
#endif /* SSF_JSON_CONFIG_ENABLE_FLOAT_PARSE */

/* --------------------------------------------------------------------------------------------- */
/* Reads up to num characters of the string at *strInOut, unescaped, to chOut; returns how many. */
/* A bad escape, or one that decodes to more than one byte, ends it short.                       */
/* --------------------------------------------------------------------------------------------- */
static size_t _SSFJsonTakeChars(SSFCStrIn_t *strInOut, size_t *lenInOut, char *chOut, size_t num)
{
    size_t n;

    SSF_REQUIRE(strInOut != NULL);
    SSF_REQUIRE(*strInOut != NULL);
    SSF_REQUIRE(lenInOut != NULL);
    SSF_REQUIRE(chOut != NULL);

    for (n = 0; (n < num) && (*lenInOut != 0u); n++)
    {
        size_t used = 0;

        chOut[n] = **strInOut;
        /* Is it an escape? */
        if (chOut[n] == '\\')
        {
            /* Yes, decode it; the characters wanted here are single bytes */
            uint8_t utf8[4];
            size_t utf8Len;

            if ((!_SSFJsonUnescape(*strInOut + 1, *lenInOut - 1u, utf8, &utf8Len, &used)) ||
                (utf8Len != 1u))
            {
                break;
            }
            chOut[n] = (char)utf8[0];
        }
        *strInOut += 1u + used;
        *lenInOut -= 1u + used;
    }
    return n;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if found and completely converted to binary data, else false.                    */
/* --------------------------------------------------------------------------------------------- */
bool SSFJsonGetHex(SSFCStrIn_t jsStr, const SSFGPath_t *path, uint8_t *binOut, size_t binSize,
                   size_t *binLenOut, bool rev)
{
    size_t start;
    size_t end;
    size_t index;
    SSFJsonType_t jt;

    SSF_REQUIRE(jsStr != NULL);
    SSF_REQUIRE(path != NULL);
    SSF_REQUIRE(path[SSF_JSON_CONFIG_MAX_IN_DEPTH].kind == SSF_GPATH_END);
    SSF_REQUIRE(binOut != NULL);
    SSF_REQUIRE(binLenOut != NULL);

    if (!SSFJsonMessage(jsStr, &index, &start, &end, path, 0, &jt)) return false;
    if (jt != SSF_JSON_TYPE_STRING) return false;
    start++; end--;
    return SSFHexBytesToBin(&jsStr[start], ((end - start) + 1), binOut, binSize, binLenOut, rev);
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if found, entire decode successful, binLenOut updated, else false.               */
/* --------------------------------------------------------------------------------------------- */
bool SSFJsonGetBase64(SSFCStrIn_t jsStr, const SSFGPath_t *path, uint8_t *binOut, size_t binSize,
                      size_t *binLenOut)
{
    size_t start;
    size_t end;
    size_t index;
    size_t len;
    size_t got = 3u;
    SSFJsonType_t jt;
    char quad[4];

    SSF_REQUIRE(jsStr != NULL);
    SSF_REQUIRE(path != NULL);
    SSF_REQUIRE(path[SSF_JSON_CONFIG_MAX_IN_DEPTH].kind == SSF_GPATH_END);
    SSF_REQUIRE(binOut != NULL);
    SSF_REQUIRE(binLenOut != NULL);

    *binLenOut = 0;
    if (!SSFJsonMessage(jsStr, &index, &start, &end, path, 0, &jt)) return false;
    if (jt != SSF_JSON_TYPE_STRING) return false;
    jsStr += start + 1u;
    len = (end - start) - 1u;

    /* Decode each block; one shorter than 3 bytes was padded, so it must be the last */
    for (index = 0; len != 0u; index += got)
    {
        if ((got != 3u) ||
            (_SSFJsonTakeChars(&jsStr, &len, quad, sizeof(quad)) != sizeof(quad)) ||
            (!SSFBase64Decode(quad, sizeof(quad), &binOut[index], binSize - index, &got)))
        {
            /* Wipe what was decoded, which may be key material, as SSFBase64Decode() does */
            SSFCryptSecureZero(binOut, index);
            SSFCryptSecureZero(quad, sizeof(quad));
            return false;
        }
    }
    SSFCryptSecureZero(quad, sizeof(quad));
    *binLenOut = index;
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if char added to js, else false.                                                 */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFJsonPrintUnescChar(SSFCStrOut_t jsStrOut, size_t jsStrSize, size_t start,
                                   size_t *endOut, const char ch)
{
    SSF_REQUIRE(jsStrOut != NULL);
    SSF_REQUIRE(endOut != NULL);

    if (start >= jsStrSize) return false;
    jsStrOut[start] = ch;
    *endOut = start + 1;
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Writes \uXXXX for the code unit cu into the 6 bytes at js (upper case hex).                   */
/* --------------------------------------------------------------------------------------------- */
static void _SSFJsonPrintU(char *jsOut, uint16_t cu)
{
    SSF_REQUIRE(jsOut != NULL);

    jsOut[0] = '\\';
    jsOut[1] = 'u';
    SSF_ASSERT(SSFHexBinToByte((uint8_t)(cu >> 8), &jsOut[2], 2, SSF_HEX_CASE_UPPER));
    SSF_ASSERT(SSFHexBinToByte((uint8_t)(cu & 0xFFu), &jsOut[4], 2, SSF_HEX_CASE_UPPER));
}

/* --------------------------------------------------------------------------------------------- */
/* Returns the letter of the one-letter escape JSON output uses for c, else 0.                   */
/* --------------------------------------------------------------------------------------------- */
static char _SSFJsonEscLetter(char c)
{
    switch (c)
    {
    case '\\':
        return '\\';
    case '"':
        return '"';
    case '\r':
        return 'r';
    case '\n':
        return 'n';
    case '\t':
        return 't';
    case '\b':
        return 'b';
    case '\f':
        return 'f';
    default:
        return 0;
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true with the UTF-8 sequence at *strInOut written and both left on its last byte.     */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFJsonPrintUTF8(SSFCStrOut_t jsStrOut, size_t jsStrSize, size_t *startInOut,
                              SSFCStrIn_t *strInOut)
{
    SSFCStrIn_t str;
    size_t start;
    uint32_t cp;
    size_t n;
    size_t avail = 1;

    SSF_REQUIRE(jsStrOut != NULL);
    SSF_REQUIRE(startInOut != NULL);
    SSF_REQUIRE(strInOut != NULL);

    str = *strInOut;
    start = *startInOut;
    while ((avail < 4u) && (str[avail] != 0)) avail++;
    if (SSFUTF8DecodeNext((const uint8_t *)str, avail, &cp, &n) == false) return false;
#if SSF_JSON_CONFIG_ASCII_OUTPUT == 0
    /* Copy it as is, leaving room after it */
    (void)cp;
    if ((start + n) >= jsStrSize) return false;
    memcpy(&jsStrOut[start], str, n);
    start += n - 1u;
#else
    /* Write it as \uXXXX, or a surrogate pair above U+FFFF */
    if (cp <= 0xFFFFu)
    {
        if ((start + 6) >= jsStrSize) return false;
        _SSFJsonPrintU(&jsStrOut[start], (uint16_t)cp);
        start += 5;
    }
    else
    {
        if ((start + 12) >= jsStrSize) return false;
        _SSFJsonPrintU(&jsStrOut[start], (uint16_t)(0xD800u + ((cp - 0x10000u) >> 10)));
        _SSFJsonPrintU(&jsStrOut[start + 6u], (uint16_t)(0xDC00u + ((cp - 0x10000u) & 0x3FFu)));
        start += 11;
    }
#endif /* SSF_JSON_CONFIG_ASCII_OUTPUT */
    *startInOut = start;
    *strInOut = str + (n - 1u);
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if str added successfully as escaped string, else false.                         */
/* --------------------------------------------------------------------------------------------- */
bool SSFJsonPrintCString(SSFCStrOut_t jsStrOut, size_t jsStrSize, size_t start, size_t *endOut,
                         SSFCStrIn_t str, bool *commaInOutOpt)
{
    char esc;

    SSF_REQUIRE(jsStrOut != NULL);
    SSF_REQUIRE(endOut != NULL);
    SSF_REQUIRE(str != NULL);

    SSF_JSON_COMMA(commaInOutOpt);
    while (start < jsStrSize)
    {
        esc = _SSFJsonEscLetter(*str);
        /* Does it have a one-letter escape? */
        if (esc != 0) SSFJsonEsc(jsStrOut, esc);
        /* No, is it a printable ASCII character or the terminator? */
        else if (((*str > 0x1f) && (*str < 0x7f)) || (*str == 0))
        {
            /* Yes, copy it as is */
            jsStrOut[start] = *str;
        }
        /* No, is it a control character or DEL? */
        else if ((uint8_t)*str < 0x80u)
        {
            /* Yes, escape it as \u00XX */
            if ((start + 6) >= jsStrSize) return false;
            _SSFJsonPrintU(&jsStrOut[start], (uint16_t)(uint8_t)*str);
            start += 5;
        }
        /* No, it starts a UTF-8 sequence */
        else if (!_SSFJsonPrintUTF8(jsStrOut, jsStrSize, &start, &str)) return false;
        if (*str == 0)
        {*endOut = start; return true; }
        start++;
        str++;
    }
    return false;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if str added successfully as quoted escaped string, else false.                  */
/* --------------------------------------------------------------------------------------------- */
bool SSFJsonPrintString(SSFCStrOut_t jsStrOut, size_t jsStrSize, size_t start, size_t *endOut,
                        SSFCStrIn_t str, bool *commaInOutOpt)
{
    SSF_REQUIRE(jsStrOut != NULL);
    SSF_REQUIRE(endOut != NULL);
    SSF_REQUIRE(str != NULL);

    SSF_JSON_COMMA(commaInOutOpt);
    if (!_SSFJsonPrintUnescChar(jsStrOut, jsStrSize, start, &start, '\"')) return false;
    if (!SSFJsonPrintCString(jsStrOut, jsStrSize, start, &start, str, NULL)) return false;
    if (!_SSFJsonPrintUnescChar(jsStrOut, jsStrSize, start, &start, '\"')) return false;
    *endOut = start;
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if str label element added successfully, else false.                             */
/* --------------------------------------------------------------------------------------------- */
bool SSFJsonPrintLabel(SSFCStrOut_t jsStrOut, size_t jsStrSize, size_t start, size_t *endOut,
                       SSFCStrIn_t str, bool *commaInOutOpt)
{
    SSF_REQUIRE(jsStrOut != NULL);
    SSF_REQUIRE(endOut != NULL);
    SSF_REQUIRE(str != NULL);

    SSF_JSON_COMMA(commaInOutOpt);
    if (!SSFJsonPrintString(jsStrOut, jsStrSize, start, &start, str, NULL)) return false;
    if (!_SSFJsonPrintUnescChar(jsStrOut, jsStrSize, start, &start, ':')) return false;
    *endOut = start;
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if in data added successfully as quoted ASCII hex string, else false.            */
/* --------------------------------------------------------------------------------------------- */
bool SSFJsonPrintHex(SSFCStrOut_t jsStrOut, size_t jsStrSize, size_t start, size_t *endOut,
                     const uint8_t *bin, size_t binLen, bool rev, bool *commaInOutOpt)
{
    size_t outLen;

    SSF_REQUIRE(jsStrOut != NULL);
    SSF_REQUIRE(endOut != NULL);
    SSF_REQUIRE(bin != NULL);

    SSF_JSON_COMMA(commaInOutOpt);
    if (!_SSFJsonPrintUnescChar(jsStrOut, jsStrSize, start, &start, '"')) return false;
    /* Is there no room left, not even for the NUL the encoder writes? */
    if (start >= jsStrSize) return false;
    if (!SSFHexBinToBytes(bin, binLen, &jsStrOut[start], jsStrSize - start, &outLen, rev,
                          SSF_HEX_CASE_UPPER))
    {return false; }
    start += outLen;
    if (!_SSFJsonPrintUnescChar(jsStrOut, jsStrSize, start, &start, '"')) return false;
    *endOut = start;
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if in data added successfully as quoted Base64 string, else false.               */
/* --------------------------------------------------------------------------------------------- */
bool SSFJsonPrintBase64(SSFCStrOut_t jsStrOut, size_t jsStrSize, size_t start, size_t *endOut,
                        const uint8_t *bin, size_t binLen, bool *commaInOutOpt)
{
    size_t outLen;

    SSF_REQUIRE(jsStrOut != NULL);
    SSF_REQUIRE(endOut != NULL);
    SSF_REQUIRE(bin != NULL);

    SSF_JSON_COMMA(commaInOutOpt);
    if (!_SSFJsonPrintUnescChar(jsStrOut, jsStrSize, start, &start, '"')) return false;
    /* Is there no room left, not even for the NUL the encoder writes? */
    if (start >= jsStrSize) return false;
    if (!SSFBase64Encode(bin, binLen, &jsStrOut[start], jsStrSize - start, &outLen)) return false;
    start += outLen;
    if (!_SSFJsonPrintUnescChar(jsStrOut, jsStrSize, start, &start, '"')) return false;
    *endOut = start;
    return true;
}

#if SSF_JSON_CONFIG_ENABLE_FLOAT_GEN == 1
/* --------------------------------------------------------------------------------------------- */
/* Returns true if in double added successfully to JSON string, else false.                      */
/* --------------------------------------------------------------------------------------------- */
bool SSFJsonPrintDouble(SSFCStrOut_t jsStrOut, size_t jsStrSize, size_t start, size_t *endOut,
                        double value, SSFJsonFltFmt_t fmt, bool *commaInOutOpt)
{
    int len = 0;

    SSF_REQUIRE(jsStrOut != NULL);
    SSF_REQUIRE(start <= jsStrSize);
    SSF_REQUIRE(endOut != NULL);
    SSF_REQUIRE((fmt > SSF_JSON_FLT_FMT_MIN) && (fmt < SSF_JSON_FLT_FMT_MAX));

    /* Is the value a NaN, which fails every comparison, or an infinity? */
    if (((value >= -DBL_MAX) && (value <= DBL_MAX)) == false)
    {
        /* Yes, JSON has no such number */
        return false;
    }

    SSF_JSON_COMMA(commaInOutOpt);
    if (fmt == SSF_JSON_FLT_FMT_SHORT)
    {
        len = snprintf(&jsStrOut[start], jsStrSize - start, "%g", value);
    }
    else if (fmt == SSF_JSON_FLT_FMT_STD)
    {
        len = snprintf(&jsStrOut[start], jsStrSize - start, "%f", value);
    }
    else
    {
        /* SSF_JSON_FLT_FMT_PREC_0 to _9: that many digits after the point */
        len = snprintf(&jsStrOut[start], jsStrSize - start, "%.*f", (int)fmt, value);
    }
    /* Did formatting fail or not fit with room for the terminator? */
    if ((len < 0) || (((size_t)len) >= (jsStrSize - start)))
    {
        /* Yes */
        return false;
    }
    *endOut = start + (size_t)len;
    return true;
}
#endif /* SSF_JSON_CONFIG_ENABLE_FLOAT_GEN */

/* --------------------------------------------------------------------------------------------- */
/* Returns true if in signed int added successfully to JSON string, else false.                  */
/* --------------------------------------------------------------------------------------------- */
bool SSFJsonPrintInt(SSFCStrOut_t jsStrOut, size_t jsStrSize, size_t start, size_t *endOut,
                     int64_t value, bool *commaInOutOpt)
{
    size_t len;

    SSF_REQUIRE(jsStrOut != NULL);
    SSF_REQUIRE(start <= jsStrSize);
    SSF_REQUIRE(endOut != NULL);

    SSF_JSON_COMMA(commaInOutOpt);
    len = SSFDecIntToStr(value, &jsStrOut[start], jsStrSize - start);
    /* Did conversion fail or not fit with room for the terminator? */
    if ((len == 0) || (len >= (jsStrSize - start)))
    {
        /* Yes */
        return false;
    }
    *endOut = start + len;
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if in unsigned int added successfully to JSON string, else false.                */
/* --------------------------------------------------------------------------------------------- */
bool SSFJsonPrintUInt(SSFCStrOut_t jsStrOut, size_t jsStrSize, size_t start, size_t *endOut,
                      uint64_t value, bool *commaInOutOpt)
{
    size_t len;

    SSF_REQUIRE(jsStrOut != NULL);
    SSF_REQUIRE(start <= jsStrSize);
    SSF_REQUIRE(endOut != NULL);

    SSF_JSON_COMMA(commaInOutOpt);
    len = SSFDecUIntToStr(value, &jsStrOut[start], jsStrSize - start);
    /* Did conversion fail or not fit with room for the terminator? */
    if ((len == 0) || (len >= (jsStrSize - start)))
    {
        /* Yes */
        return false;
    }
    *endOut = start + len;
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if all printing added successfully to JSON string, else false.                   */
/* --------------------------------------------------------------------------------------------- */
bool SSFJsonPrint(SSFCStrOut_t jsStrOut, size_t jsStrSize, size_t start, size_t *endOut,
                  SSFJsonPrintFn_t fnOpt, void *ctxOpt, const char *ocOpt, bool *commaInOutOpt)
{
    SSF_REQUIRE(jsStrOut != NULL);
    SSF_REQUIRE(start <= jsStrSize);
    SSF_REQUIRE(endOut != NULL);

    SSF_JSON_COMMA(commaInOutOpt);
    /* Is there an opening character that does not fit? */
    if ((ocOpt != NULL) && (!_SSFJsonPrintUnescChar(jsStrOut, jsStrSize, start, &start, ocOpt[0])))
    {
        /* Yes */
        return false;
    }
    /* Is there a callback that fails? */
    if ((fnOpt != NULL) && (!fnOpt(jsStrOut, jsStrSize, start, &start, ctxOpt)))
    {
        /* Yes */
        return false;
    }
    /* Is there a closing character that does not fit? */
    if ((ocOpt != NULL) && (!_SSFJsonPrintUnescChar(jsStrOut, jsStrSize, start, &start, ocOpt[1])))
    {
        /* Yes */
        return false;
    }
    if (!_SSFJsonPrintUnescChar(jsStrOut, jsStrSize, start, &start, 0)) return false;
    *endOut = start - 1;
    return true;
}

#if SSF_JSON_GOBJ_ENABLE == 1
/* --------------------------------------------------------------------------------------------- */
/* Unescapes a JSON string value (between quotes) into out buffer. Returns true on success.      */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFJsonGObjUnescStr(SSFCStrIn_t jsStr, size_t strStart, size_t strEnd,
                                 SSFCStrOut_t strOut, size_t strSize)
{
    size_t s;
    size_t o = 0;

    SSF_ASSERT(jsStr != NULL);
    SSF_ASSERT(strOut != NULL);
    SSF_ASSERT(strSize > 0);

    /* Skip opening and closing quotes */
    s = strStart + 1;
    strEnd--;

    while (s <= strEnd)
    {
        /* Is it an escape? */
        if (jsStr[s] == '\\')
        {
            /* Yes, decode it to UTF-8, which must fit with the terminator */
            uint8_t utf8[4];
            size_t utf8Len;
            size_t used;

            s++;
            if (s > strEnd) return false;
            if (_SSFJsonUnescape(&jsStr[s], (strEnd - s) + 1u, utf8, &utf8Len, &used) == false)
            {
                return false;
            }
            if ((o + utf8Len) >= strSize) return false;
            memcpy(&strOut[o], utf8, utf8Len);
            o += utf8Len;
            s += used;
        }
        else
        {
            if (o >= (strSize - 1)) return false;
            strOut[o++] = jsStr[s++];
        }
    }
    strOut[o] = 0;
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true with a new empty child of gobj, labelled if labelOpt is given, else false.       */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFJsonGObjNewChild(SSFGObj_t *gobj, uint16_t maxChildren, SSFCStrIn_t labelOpt,
                                 SSFGObj_t **childOut)
{
    SSFGObj_t *child = NULL;

    SSF_REQUIRE(gobj != NULL);
    SSF_REQUIRE(childOut != NULL);

    if (SSFGObjInit(&child, maxChildren) == false) return false;
    /* Does labelling or inserting the child fail? */
    if (((labelOpt != NULL) && (SSFGObjSetLabel(child, labelOpt) == false)) ||
        (SSFGObjInsertChild(gobj, child) == false))
    {
        /* Yes */
        SSFGObjDeInit(&child);
        return false;
    }
    *childOut = child;
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true with a new child of gobj for the member read; not inlined, to save stack.        */
/* --------------------------------------------------------------------------------------------- */
SSF_NOINLINE
static bool _SSFJsonGObjMember(SSFCStrIn_t jsStr, size_t *indexInOut, SSFGObj_t *gobj,
                               uint16_t maxChildren, SSFGObj_t **childOut)
{
    char strBuf[SSF_JSON_GOBJ_CONFIG_MAX_STR_SIZE + 1];
    size_t start;
    size_t end;
    size_t i;

    SSF_REQUIRE(jsStr != NULL);
    SSF_REQUIRE(indexInOut != NULL);
    SSF_REQUIRE(gobj != NULL);
    SSF_REQUIRE(childOut != NULL);

    i = *indexInOut;
    if (_SSFJsonString(jsStr, &i, &start, &end) == false) return false;
    *indexInOut = i;
    if (_SSFJsonGObjUnescStr(jsStr, start, end, strBuf, sizeof(strBuf)) == false) return false;
    _SSFJsonWhitespace(jsStr, indexInOut);
    if (jsStr[*indexInOut] != ':') return false;
    (*indexInOut)++;
    return _SSFJsonGObjNewChild(gobj, maxChildren, strBuf, childOut);
}

/* --------------------------------------------------------------------------------------------- */
/* Sets gobj to the number at jsStr[start..end], copied into buf; returns true on success.       */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFJsonGObjNumber(SSFCStrIn_t jsStr, size_t start, size_t end, SSFGObj_t *gobj,
                               char *buf, size_t bufSize)
{
    size_t numLen = (end - start) + 1;
    int64_t intVal;
    uint64_t uintVal;

    SSF_REQUIRE(jsStr != NULL);
    SSF_REQUIRE(gobj != NULL);
    SSF_REQUIRE(buf != NULL);
    SSF_REQUIRE(bufSize > 0);

    if (numLen > (bufSize - 1)) return false;
    /* Copy number to null-terminated buffer */
    memcpy(buf, &jsStr[start], numLen);
    buf[numLen] = 0;

    /* Is it an integer (no decimal point or exponent)? */
    if (strpbrk(buf, ".eE") == NULL)
    {
        /* Yes, try signed first, then unsigned */
        if (SSFDecStrToInt(buf, &intVal)) return SSFGObjSetInt(gobj, intVal);
        if (SSFDecStrToUInt(buf, &uintVal)) return SSFGObjSetUInt(gobj, uintVal);
    }

#if SSF_JSON_CONFIG_ENABLE_FLOAT_PARSE == 1
    {
        char *endptr;
        double dval;

        dval = strtod(buf, &endptr);
        if (endptr == &buf[numLen]) return SSFGObjSetFloat(gobj, dval);
    }
#endif /* SSF_JSON_CONFIG_ENABLE_FLOAT_PARSE */
    return false;
}

/* --------------------------------------------------------------------------------------------- */
/* Sets gobj to the string, number or literal at *indexInOut; not inlined, to save stack.        */
/* --------------------------------------------------------------------------------------------- */
SSF_NOINLINE
static bool _SSFJsonGObjScalar(SSFCStrIn_t jsStr, size_t *indexInOut, SSFGObj_t *gobj)
{
    char strBuf[SSF_JSON_GOBJ_CONFIG_MAX_STR_SIZE + 1];
    size_t start;
    size_t end;
    size_t i;

    SSF_REQUIRE(jsStr != NULL);
    SSF_REQUIRE(indexInOut != NULL);
    SSF_REQUIRE(gobj != NULL);

    /* String */
    i = *indexInOut;
    if (_SSFJsonString(jsStr, &i, &start, &end))
    {
        *indexInOut = i;
        if (_SSFJsonGObjUnescStr(jsStr, start, end, strBuf, sizeof(strBuf)) == false) return false;
        return SSFGObjSetString(gobj, strBuf);
    }

    /* Number */
    i = *indexInOut;
    if (_SSFJsonNumber(jsStr, &i, &start, &end))
    {
        *indexInOut = i;
        return _SSFJsonGObjNumber(jsStr, start, end, gobj, strBuf, sizeof(strBuf));
    }

    /* true */
    if (strncmp(&jsStr[*indexInOut], "true", 4) == 0)
    { *indexInOut += 4; return SSFGObjSetBool(gobj, true); }

    /* false */
    if (strncmp(&jsStr[*indexInOut], "false", 5) == 0)
    { *indexInOut += 5; return SSFGObjSetBool(gobj, false); }

    /* null */
    if (strncmp(&jsStr[*indexInOut], "null", 4) == 0)
    { *indexInOut += 4; return SSFGObjSetNull(gobj); }

    return false;
}

/* Forward declaration for the recursion through objects and arrays */
static bool _SSFJsonGObjValue(SSFCStrIn_t jsStr, size_t *indexInOut, SSFGObj_t *gobj,
                              uint16_t maxChildren, uint8_t depth);

/* --------------------------------------------------------------------------------------------- */
/* Converts the object at jsStr[*indexInOut] (its open brace) into gobj; true on success.        */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFJsonGObjObject(SSFCStrIn_t jsStr, size_t *indexInOut, SSFGObj_t *gobj,
                               uint16_t maxChildren, uint8_t depth)
{
    SSFGObj_t *child;

    SSF_REQUIRE(jsStr != NULL);
    SSF_REQUIRE(indexInOut != NULL);
    SSF_REQUIRE(gobj != NULL);

    if (SSFGObjSetObject(gobj) == false) return false;
    (*indexInOut)++;
    _SSFJsonWhitespace(jsStr, indexInOut);
    /* Are there members? */
    if (jsStr[*indexInOut] != '}')
    {
        /* Yes, each a labelled child, until the close */
        while (true)
        {
            if (_SSFJsonGObjMember(jsStr, indexInOut, gobj, maxChildren, &child) == false)
            { return false; }
            if (_SSFJsonGObjValue(jsStr, indexInOut, child, maxChildren, depth + 1) == false)
            { return false; }
            _SSFJsonWhitespace(jsStr, indexInOut);
            if (jsStr[*indexInOut] == '}') break;
            if (jsStr[*indexInOut] != ',') return false;
            (*indexInOut)++;
        }
    }
    (*indexInOut)++;
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Converts the array at jsStr[*indexInOut] (its open bracket) into gobj; true on success.       */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFJsonGObjArray(SSFCStrIn_t jsStr, size_t *indexInOut, SSFGObj_t *gobj,
                              uint16_t maxChildren, uint8_t depth)
{
    SSFGObj_t *child;

    SSF_REQUIRE(jsStr != NULL);
    SSF_REQUIRE(indexInOut != NULL);
    SSF_REQUIRE(gobj != NULL);

    if (SSFGObjSetArray(gobj) == false) return false;
    (*indexInOut)++;
    _SSFJsonWhitespace(jsStr, indexInOut);
    /* Are there elements? */
    if (jsStr[*indexInOut] != ']')
    {
        /* Yes, each an unlabelled child, until the close */
        while (true)
        {
            if (_SSFJsonGObjNewChild(gobj, maxChildren, NULL, &child) == false) return false;
            if (_SSFJsonGObjValue(jsStr, indexInOut, child, maxChildren, depth + 1) == false)
            { return false; }
            _SSFJsonWhitespace(jsStr, indexInOut);
            if (jsStr[*indexInOut] == ']') break;
            if (jsStr[*indexInOut] != ',') return false;
            (*indexInOut)++;
        }
    }
    (*indexInOut)++;
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Recursively converts a JSON value at jsStr[*index] into a gobj node; returns true on success. */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFJsonGObjValue(SSFCStrIn_t jsStr, size_t *indexInOut, SSFGObj_t *gobj,
                              uint16_t maxChildren, uint8_t depth)
{
    SSF_REQUIRE(jsStr != NULL);
    SSF_REQUIRE(indexInOut != NULL);
    SSF_REQUIRE(gobj != NULL);

    /* Containers nest to the depth limit, so a scalar in the deepest one sits one level past it */
    if (depth > SSF_JSON_CONFIG_MAX_IN_DEPTH) return false;
    _SSFJsonWhitespace(jsStr, indexInOut);
    if (jsStr[*indexInOut] == '{')
    {
        return _SSFJsonGObjObject(jsStr, indexInOut, gobj, maxChildren, depth);
    }
    if (jsStr[*indexInOut] == '[')
    {
        return _SSFJsonGObjArray(jsStr, indexInOut, gobj, maxChildren, depth);
    }
    return _SSFJsonGObjScalar(jsStr, indexInOut, gobj);
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if JSON string successfully converted to gobjOut representation, else false.     */
/* --------------------------------------------------------------------------------------------- */
bool SSFJsonGObjCreate(SSFCStrIn_t jsStr, SSFGObj_t **gobjOut, uint16_t maxChildren)
{
    SSFGObj_t *root = NULL;
    size_t index;

    SSF_REQUIRE(jsStr != NULL);
    SSF_REQUIRE(gobjOut != NULL);

    /* Validate JSON first */
    if (SSFJsonIsValid(jsStr) == false) return false;

    /* Create root node */
    if (SSFGObjInit(&root, maxChildren) == false) return false;

    /* Parse recursively */
    index = 0;
    if (_SSFJsonGObjValue(jsStr, &index, root, maxChildren, 0) == false)
    { SSFGObjDeInit(&root); return false; }

    /* Verify entire input was consumed (skip trailing whitespace) */
    _SSFJsonWhitespace(jsStr, &index);
    if (jsStr[index] != '\0')
    { SSFGObjDeInit(&root); return false; }

    *gobjOut = root;
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Forward declaration for recursive printing.                                                   */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFJsonGObjPrintValue(SSFGObj_t *gobj, SSFCStrOut_t jsStrOut, size_t jsStrSize,
                                   size_t start, size_t *endOut, bool *commaInOutOpt);

/* --------------------------------------------------------------------------------------------- */
/* Callback that prints the children of a gobj container (object or array).                      */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFJsonGObjPrintChildrenFn(char *jsStrOut, size_t jsStrSize, size_t start,
                                        size_t *endOut, void *ctx)
{
    SSFGObj_t *gobj = (SSFGObj_t *)ctx;
    SSFLLItem_t *item;
    SSFGObj_t *child;
    bool comma = false;
    bool isObject;
    char label[SSF_JSON_GOBJ_CONFIG_MAX_STR_SIZE + 1];

    SSF_ASSERT(gobj != NULL);
    SSF_REQUIRE(jsStrOut != NULL);
    SSF_REQUIRE(endOut != NULL);

    isObject = (SSFGObjGetType(gobj) == SSF_OBJ_TYPE_OBJECT);

    item = SSF_LL_HEAD(&(gobj->children));
    while (item != NULL)
    {
        child = (SSFGObj_t *)item;

        if (isObject)
        {
            /* Print "label": then value */
            if (SSFGObjGetLabel(child, label, sizeof(label)) == false) return false;
            if (SSFJsonPrintLabel(jsStrOut, jsStrSize, start, &start, label, &comma) == false)
            {
                return false;
            }
            if (_SSFJsonGObjPrintValue(child, jsStrOut, jsStrSize, start, &start, NULL) == false)
            { return false; }
        }
        else
        {
            /* Array: print value with comma tracking */
            if (_SSFJsonGObjPrintValue(child, jsStrOut, jsStrSize, start, &start, &comma) == false)
            { return false; }
        }
        item = SSF_LL_NEXT_ITEM(item);
    }
    *endOut = start;
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Prints a single gobj value into the JSON output buffer. Returns true on success.              */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFJsonGObjPrintValue(SSFGObj_t *gobj, SSFCStrOut_t jsStrOut, size_t jsStrSize,
                                   size_t start, size_t *endOut, bool *commaInOutOpt)
{
    char strVal[SSF_JSON_GOBJ_CONFIG_MAX_STR_SIZE + 1];
    int64_t intVal;
    uint64_t uintVal;
    bool boolVal;
#if SSF_JSON_CONFIG_ENABLE_FLOAT_GEN == 1
    double dblVal;
#endif /* SSF_JSON_CONFIG_ENABLE_FLOAT_GEN */

    SSF_ASSERT(gobj != NULL);
    SSF_REQUIRE(jsStrOut != NULL);
    SSF_REQUIRE(endOut != NULL);

    if (SSFGObjGetDepth(gobj) >= SSF_GOBJ_CONFIG_MAX_IN_DEPTH) return false;

    switch (SSFGObjGetType(gobj))
    {
    case SSF_OBJ_TYPE_STR:
        if (SSFGObjGetString(gobj, strVal, sizeof(strVal)) == false) return false;
        return SSFJsonPrintString(jsStrOut, jsStrSize, start, endOut, strVal, commaInOutOpt);
    case SSF_OBJ_TYPE_INT:
        if (SSFGObjGetInt(gobj, &intVal) == false) return false;
        return SSFJsonPrintInt(jsStrOut, jsStrSize, start, endOut, intVal, commaInOutOpt);
    case SSF_OBJ_TYPE_UINT:
        if (SSFGObjGetUInt(gobj, &uintVal) == false) return false;
        return SSFJsonPrintUInt(jsStrOut, jsStrSize, start, endOut, uintVal, commaInOutOpt);
    case SSF_OBJ_TYPE_BOOL:
        if (SSFGObjGetBool(gobj, &boolVal) == false) return false;
        if (boolVal) return SSFJsonPrintTrue(jsStrOut, jsStrSize, start, endOut, commaInOutOpt);
        else return SSFJsonPrintFalse(jsStrOut, jsStrSize, start, endOut, commaInOutOpt);
    case SSF_OBJ_TYPE_NULL:
        return SSFJsonPrintNull(jsStrOut, jsStrSize, start, endOut, commaInOutOpt);
#if SSF_JSON_CONFIG_ENABLE_FLOAT_GEN == 1
    case SSF_OBJ_TYPE_FLOAT:
        if (SSFGObjGetFloat(gobj, &dblVal) == false) return false;
        return SSFJsonPrintDouble(jsStrOut, jsStrSize, start, endOut, dblVal, SSF_JSON_FLT_FMT_STD,
                                  commaInOutOpt);
#endif /* SSF_JSON_CONFIG_ENABLE_FLOAT_GEN */
    case SSF_OBJ_TYPE_OBJECT:
        return SSFJsonPrintObject(jsStrOut, jsStrSize, start, endOut,
                                  _SSFJsonGObjPrintChildrenFn, gobj, commaInOutOpt);
    case SSF_OBJ_TYPE_ARRAY:
        return SSFJsonPrintArray(jsStrOut, jsStrSize, start, endOut,
                                 _SSFJsonGObjPrintChildrenFn, gobj, commaInOutOpt);
    default:
        return false;
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if gobj representation successfully converted to JSON string, else false.        */
/* --------------------------------------------------------------------------------------------- */
bool SSFJsonGObjPrint(SSFGObj_t *gobj, SSFCStrOut_t jsStrOut, size_t jsStrSize,
                      size_t *jsStrLenOut)
{
    size_t end;

    SSF_REQUIRE(gobj != NULL);
    SSF_REQUIRE(jsStrOut != NULL);
    SSF_REQUIRE(jsStrSize > 0);
    SSF_REQUIRE(jsStrLenOut != NULL);

    if (_SSFJsonGObjPrintValue(gobj, jsStrOut, jsStrSize, 0, &end, NULL) == false) return false;
    /* Is there no room for the NUL? A string root ends with its quote, not with a NUL */
    if (end >= jsStrSize) return false;
    jsStrOut[end] = 0;
    *jsStrLenOut = end;
    return true;
}
#endif /* SSF_JSON_GOBJ_ENABLE */

