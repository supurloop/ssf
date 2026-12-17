/* --------------------------------------------------------------------------------------------- */
/* Small System Framework                                                                        */
/*                                                                                               */
/* ssfubjson.c                                                                                   */
/* Provides Universal Binary JSON parser/generator interface.                                    */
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
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include "ssfport.h"
#include "ssfubjson.h"
#include "ssfhex.h"
#include "ssfbase64.h"

/* --------------------------------------------------------------------------------------------- */
/* Local Defines                                                                                 */
/* --------------------------------------------------------------------------------------------- */
#define UBJ_TYPE_NULL 'Z'
#define UBJ_TYPE_NOOP 'N'
#define UBJ_TYPE_TRUE 'T'
#define UBJ_TYPE_FALSE 'F'
#define UBJ_TYPE_INT8 'i'
#define UBJ_TYPE_UINT8 'U'
#define UBJ_TYPE_INT16 'I'
#define UBJ_TYPE_INT32 'l'
#define UBJ_TYPE_INT64 'L'
#define UBJ_TYPE_FLOAT32 'd'
#define UBJ_TYPE_FLOAT64 'D'
#define UBJ_TYPE_CHAR 'C'
#define UBJ_TYPE_HPN 'H'
#define UBJ_TYPE_STRING 'S'
#define UBJ_TYPE_OBJ_OPEN '{'
#define UBJ_TYPE_ARRAY_OPEN '['
#define UBJ_TYPE_OBJ_CLOSE '}'
#define UBJ_TYPE_ARRAY_CLOSE ']'
#define UBJ_TYPE_ARRAY_OPT '$'
#define UBJ_TYPE_ARRAY_NUM '#'
#define SSF_UBJSON_MAGIC (0x55424A53ul)

/* --------------------------------------------------------------------------------------------- */
/* Local Prototypes.                                                                             */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFUBJsonValue(const uint8_t *js, size_t jsLen, size_t *indexInOut, size_t *startOut,
                            size_t *endOut, const SSFGPath_t *pathOpt, uint8_t depth,
                            SSFUBJsonType_t *jtOut, uint8_t override);

static bool _SSFUBJsonTypeField(const uint8_t *js, size_t jsLen, size_t *indexInOut,
                                size_t *fstartOut, size_t *fendOut, SSFUBJsonType_t *fjtOut,
                                uint8_t override);

bool _SSFUBJsonObject(const uint8_t *js, size_t jsLen, size_t *indexInOut, size_t *startOut,
                      size_t *endOut, const SSFGPath_t *pathOpt, uint8_t depth,
                      SSFUBJsonType_t *jtOut);

/* --------------------------------------------------------------------------------------------- */
/* Skips no-ops; returns true if an array's closing marker is next, else false.                  */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFUBJsonIsArrayClose(const uint8_t *js, size_t jsLen, size_t *indexInOut)
{
    SSF_REQUIRE(js != NULL);
    SSF_REQUIRE(indexInOut != NULL);

    while ((*indexInOut < jsLen) && (js[*indexInOut] == UBJ_TYPE_NOOP)) (*indexInOut)++;
    return (*indexInOut < jsLen) && (js[*indexInOut] == UBJ_TYPE_ARRAY_CLOSE);
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if array found, else false; If true returns type/start/end on path index match.  */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFUBJsonArray(const uint8_t *js, size_t jsLen, size_t *indexInOut, size_t *startOut,
                            size_t *endOut, size_t *astartOut, size_t *aendOut,
                            const SSFGPath_t *pathOpt, uint8_t depth, SSFUBJsonType_t *jtOut)
{
    size_t valStart;
    size_t valEnd;
    size_t curIndex = 0;
    size_t pindex = (size_t)-1;
    SSFUBJsonType_t djt;
    size_t fstart;
    size_t fend;
    size_t len = (size_t)-1;
    SSFUBJsonType_t fjt;
    uint8_t t = 0;

    SSF_REQUIRE(js != NULL);
    SSF_REQUIRE(indexInOut != NULL);
    SSF_REQUIRE(startOut != NULL);
    SSF_REQUIRE(endOut != NULL);
    SSF_REQUIRE(astartOut != NULL);
    SSF_REQUIRE(aendOut != NULL);
    SSF_REQUIRE(jtOut != NULL);

    if (depth == 0)
    {
        if (jsLen > SSF_UBJSON_CONFIG_MAX_IN_LEN) return false;
        *jtOut = SSF_UBJSON_TYPE_ERROR;
        *indexInOut = 0;
    }
    if (depth >= SSF_UBJSON_CONFIG_MAX_IN_DEPTH) return false;
    if (*indexInOut >= jsLen) return false;
    if (js[*indexInOut] != UBJ_TYPE_ARRAY_OPEN) return false;

    *astartOut = *indexInOut;
    /* Does the path end at this array? */
    if ((pathOpt != NULL) && (pathOpt[depth].kind == SSF_GPATH_END))
    {
        /* Yes, it starts here */
        *startOut = *indexInOut;
    }
    (*indexInOut)++; if (*indexInOut >= jsLen) return false;

    /* Opt type field? */
    if (js[*indexInOut] == UBJ_TYPE_ARRAY_OPT)
    {
        (*indexInOut)++; if (*indexInOut >= jsLen) return false;
        t = js[*indexInOut];
        /* Is the optimized type marker invalid (0 is reserved to mean "no type")? */
        if (t == 0)
        {
            /* Yes, invalid */
            return false;
        }
        (*indexInOut)++; if (*indexInOut >= jsLen) return false;
    }

    /* Is an array type missing the array count that must follow it? */
    if ((t != 0) && (js[*indexInOut] != UBJ_TYPE_ARRAY_NUM))
    {
        /* Yes, invalid */
        return false;
    }

    /* Opt len field? */
    if (js[*indexInOut] == UBJ_TYPE_ARRAY_NUM)
    {
        (*indexInOut)++; if (*indexInOut >= jsLen) return false;
        if (_SSFUBJsonTypeField(js, jsLen, indexInOut, &fstart, &fend, &fjt, 0) == false)
        {
            return false;
        }
        switch (fjt)
        {
        case SSF_UBJSON_TYPE_NUMBER_INT8:
        case SSF_UBJSON_TYPE_NUMBER_UINT8:
        case SSF_UBJSON_TYPE_NUMBER_CHAR:
            len = js[fstart];
            break;
        default:
            /* Not allowing 16, 32, 64-bit types for length */
            return false;
        }
    }

    /* Is the next path entry an array element index? */
    if ((pathOpt != NULL) && (pathOpt[depth].kind == SSF_GPATH_INDEX))
    {
        /* Yes, select that element; any other kind of entry selects none */
        pindex = *(pathOpt[depth].u.index);
    }

    /* Is the array counted and empty? */
    if ((len != (size_t)-1) && (len == 0))
    {
        /* Yes, no elements to parse */
        goto valDone;
    }
    /* Is the array uncounted and closed right away? */
    if ((len == (size_t)-1) && _SSFUBJsonIsArrayClose(js, jsLen, indexInOut))
    {
        /* Yes, no elements to parse */
        goto valDone;
    }
    while (true)
    {
        bool found;

        /* Is this the element at the path index? */
        if (pindex == curIndex)
        {
            /* Yes, it follows the path and reports straight into the caller's results */
            found = _SSFUBJsonValue(js, jsLen, indexInOut, startOut, endOut, pathOpt, depth, jtOut,
                                    t);
        }
        else
        {
            /* No, parse it only to skip it */
            found = _SSFUBJsonValue(js, jsLen, indexInOut, &valStart, &valEnd, NULL, depth, &djt,
                                    t);
        }
        /* Is an element missing, unknown or incomplete? */
        if (found == false)
        {
            /* Yes, invalid */
            return false;
        }
        if (len != (size_t)-1) len--;
        /* Is the array counted and is this its last element? */
        if ((len != (size_t)-1) && (len == 0))
        {
            /* Yes, done */
            break;
        }
        /* Is the array uncounted and closed after this element? */
        if ((len == (size_t)-1) && _SSFUBJsonIsArrayClose(js, jsLen, indexInOut))
        {
            /* Yes, done */
            break;
        }
        curIndex++;
    }
valDone:
    /* Is the path index past the last element? */
    if ((pindex != (size_t)-1) && (pindex > curIndex))
    {
        /* Yes, the path matches nothing */
        *jtOut = SSF_UBJSON_TYPE_ERROR;
    }
    *aendOut = *indexInOut;

    /* Does the path end at this array? */
    if ((pathOpt != NULL) && (pathOpt[depth].kind == SSF_GPATH_END))
    {
        /* Yes, report its span and type */
        *endOut = *indexInOut;
        *jtOut = SSF_UBJSON_TYPE_ARRAY;
    }
    /* Step past the close; only an uncounted array has one */
    if (len == (size_t)-1) (*indexInOut)++;
    /* Is this the top-level array with trailing data after it? */
    if ((depth == 0) && (*indexInOut != jsLen))
    {
        /* Yes, invalid */
        return false;
    }
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if type field found, else false; If true returns type/start/end on path match.   */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFUBJsonTypeField(const uint8_t *js, size_t jsLen, size_t *indexInOut,
                                size_t *fstartOut, size_t *fendOut, SSFUBJsonType_t *fjtOut,
                                uint8_t override)
{
    size_t len;
    uint8_t t;

    SSF_REQUIRE(js != NULL);
    SSF_REQUIRE(indexInOut != NULL);
    SSF_REQUIRE(fstartOut != NULL);
    SSF_REQUIRE(fendOut != NULL);
    SSF_REQUIRE(fjtOut != NULL);

    if (override == 0)
    {
        if (*indexInOut >= jsLen) return false;
        while (js[*indexInOut] == UBJ_TYPE_NOOP)
        { (*indexInOut)++; if (*indexInOut >= jsLen) return false; }
        t = js[*indexInOut];
        /* Is the type marker followed by a payload (not a container open or close)? */
        if ((t != UBJ_TYPE_OBJ_OPEN) && (t != UBJ_TYPE_ARRAY_OPEN) &&
            (t != UBJ_TYPE_OBJ_CLOSE) && (t != UBJ_TYPE_ARRAY_CLOSE))
        {
            /* Yes, step past the marker; a payload's length is checked below */
            (*indexInOut)++;
        }
    }
    else { t = override; }

    switch (t)
    {
        case UBJ_TYPE_FLOAT32:
        *fjtOut = SSF_UBJSON_TYPE_NUMBER_FLOAT32; len = sizeof(float);
        goto _ssfubParseInt;
        case UBJ_TYPE_FLOAT64:
        *fjtOut = SSF_UBJSON_TYPE_NUMBER_FLOAT64; len = sizeof(double);
        goto _ssfubParseInt;
        case UBJ_TYPE_INT16:
        *fjtOut = SSF_UBJSON_TYPE_NUMBER_INT16; len = sizeof(int16_t);
        goto _ssfubParseInt;
        case UBJ_TYPE_INT32:
        *fjtOut = SSF_UBJSON_TYPE_NUMBER_INT32; len = sizeof(int32_t);
        goto _ssfubParseInt;
        case UBJ_TYPE_INT64:
        *fjtOut = SSF_UBJSON_TYPE_NUMBER_INT64; len = sizeof(int64_t);
        goto _ssfubParseInt;
        case UBJ_TYPE_CHAR:
        *fjtOut = SSF_UBJSON_TYPE_STRING;
        len = sizeof(uint8_t);
        goto _ssfubParseInt;
        case UBJ_TYPE_UINT8:
        *fjtOut = SSF_UBJSON_TYPE_NUMBER_UINT8; len = sizeof(uint8_t);
        goto _ssfubParseInt;
        case UBJ_TYPE_INT8:
        *fjtOut = SSF_UBJSON_TYPE_NUMBER_INT8; len = sizeof(int8_t);
        /* Fall through on purpose */
        _ssfubParseInt:
        *fstartOut = *indexInOut;
        (*indexInOut) += len; if (*indexInOut > jsLen) return false;
        *fendOut = *indexInOut;
        return true;
        case UBJ_TYPE_HPN:
#if SSF_UBJSON_CONFIG_HANDLE_HPN_AS_STRING == 0
        return false;
#endif
        /* Fallthough, treat HPN as a string */
        case UBJ_TYPE_STRING:
        {
            size_t tstart;
            size_t tend;
            SSFUBJsonType_t tjt;

            if (_SSFUBJsonTypeField(js, jsLen, indexInOut, &tstart, &tend, &tjt, 0) == false)
            { return false; }
            switch (tjt)
            {
                case SSF_UBJSON_TYPE_NUMBER_INT8:
                case SSF_UBJSON_TYPE_NUMBER_UINT8:
                case SSF_UBJSON_TYPE_NUMBER_CHAR:
                len = js[tstart];
                break;
                default:
                /* Not allowing 16, 32, 64-bit types for name length */
                return false;
            }
            *fstartOut = *indexInOut;
            (*indexInOut) += len; if (*indexInOut > jsLen) return false;
            *fendOut = *indexInOut;
            *fjtOut = SSF_UBJSON_TYPE_STRING;
            return true;
        }
        case UBJ_TYPE_OBJ_OPEN:
        *fjtOut = SSF_UBJSON_TYPE_OBJECT;
        return true;
        case UBJ_TYPE_ARRAY_OPEN:
        *fjtOut = SSF_UBJSON_TYPE_ARRAY;
        return true;
        case UBJ_TYPE_TRUE:
        *fjtOut = SSF_UBJSON_TYPE_TRUE;
        goto _ssfubParseSingle;
        case UBJ_TYPE_FALSE:
        *fjtOut = SSF_UBJSON_TYPE_FALSE;
        goto _ssfubParseSingle;
        case UBJ_TYPE_NULL:
        *fjtOut = SSF_UBJSON_TYPE_NULL;
        _ssfubParseSingle:
        *fstartOut = *indexInOut;
        *fendOut = *fstartOut;
        return true;
        case UBJ_TYPE_OBJ_CLOSE:
        return false;
        case UBJ_TYPE_ARRAY_CLOSE:
        return false;
        default:
        break;
    }
    return false;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if value found, else false; If true returns type/start/end on path match.        */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFUBJsonValue(const uint8_t *js, size_t jsLen, size_t *indexInOut, size_t *startOut,
                            size_t *endOut, const SSFGPath_t *pathOpt, uint8_t depth,
                            SSFUBJsonType_t *jtOut, uint8_t override)
{
    size_t i;
    size_t astart;
    size_t aend;
    size_t valStart = 0;
    size_t valEnd = 0;
    SSFUBJsonType_t valType;

    SSF_REQUIRE(js != NULL);
    SSF_REQUIRE(indexInOut != NULL);
    SSF_REQUIRE(startOut != NULL);
    SSF_REQUIRE(endOut != NULL);
    SSF_REQUIRE(jtOut != NULL);

    if (_SSFUBJsonTypeField(js, jsLen, indexInOut, &valStart, &valEnd, &valType, override) ==
        false)
    { return false; }

    i = *indexInOut;
    switch (valType)
    {
        case SSF_UBJSON_TYPE_OBJECT:
        if (_SSFUBJsonObject(js, jsLen, &i, startOut, endOut, pathOpt, depth + 1, jtOut))
        {
            *indexInOut = i;
            return true;
        }
        break;
        case SSF_UBJSON_TYPE_ARRAY:
        if (_SSFUBJsonArray(js, jsLen, &i, startOut, endOut, &astart, &aend, pathOpt, depth + 1,
                            jtOut))
        {
            /* Does the path end at this array? */
            if ((pathOpt != NULL) && (pathOpt[depth].kind == SSF_GPATH_END))
            {
                /* Yes, report the whole array as the span */
                *startOut = astart;
                *endOut = i;
            }
            *indexInOut = i;
            return true;
        }
        break;
        case SSF_UBJSON_TYPE_STRING:
        case SSF_UBJSON_TYPE_NUMBER_FLOAT32:
        case SSF_UBJSON_TYPE_NUMBER_FLOAT64:
        case SSF_UBJSON_TYPE_NUMBER_INT8:
        case SSF_UBJSON_TYPE_NUMBER_UINT8:
        case SSF_UBJSON_TYPE_NUMBER_CHAR:
        case SSF_UBJSON_TYPE_NUMBER_INT16:
        case SSF_UBJSON_TYPE_NUMBER_INT32:
        case SSF_UBJSON_TYPE_NUMBER_INT64:
        case SSF_UBJSON_TYPE_TRUE:
        case SSF_UBJSON_TYPE_FALSE:
        case SSF_UBJSON_TYPE_NULL:
        /* Is this scalar where the path ends (or is it only being skipped)? */
        if ((pathOpt == NULL) || (pathOpt[depth + 1].kind == SSF_GPATH_END))
        {
            /* Yes, report it */
            *startOut = valStart;
            *endOut = valEnd;
            *jtOut = valType;
        }
        /* No, a path continuing past a scalar matches nothing */
        *indexInOut = i; return true;
        default:
        break;
    }
    return false;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if name/value found, else false; If true returns type/start/end on path match.   */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFUBJsonNameValue(const uint8_t *js, size_t jsLen, size_t *indexInOut,
                                size_t *startOut, size_t *endOut, const SSFGPath_t *pathOpt,
                                uint8_t depth, SSFUBJsonType_t *jtOut, bool *keyMatchedOut)
{
    size_t valStart;
    size_t valEnd;
    size_t fstart;
    size_t fend;
    size_t len;
    SSFUBJsonType_t fjt;
    SSFUBJsonType_t djt;
    bool retVal;

    SSF_REQUIRE(js != NULL);
    SSF_REQUIRE(indexInOut != NULL);
    SSF_REQUIRE(startOut != NULL);
    SSF_REQUIRE(endOut != NULL);
    SSF_REQUIRE(jtOut != NULL);
    SSF_REQUIRE(keyMatchedOut != NULL);

    *keyMatchedOut = false;
    /* Attempt to parse name field */
    if (_SSFUBJsonTypeField(js, jsLen, indexInOut, &fstart, &fend, &fjt, 0) == false) return false;
    switch (fjt)
    {
    case SSF_UBJSON_TYPE_NUMBER_INT8:
    case SSF_UBJSON_TYPE_NUMBER_UINT8:
    case SSF_UBJSON_TYPE_NUMBER_CHAR:
        len = js[fstart];
        break;
    default:
        /* Not allowing 16, 32, 64-bit types for name length */
        return false;
    }
    fstart = *indexInOut;
    (*indexInOut) += len; if (*indexInOut >= jsLen) return false;
    fend = *indexInOut;

    /* Is the next path entry an object member name equal to this name? */
    if ((pathOpt != NULL) && (pathOpt[depth].kind == SSF_GPATH_KEY) &&
        ((fend - fstart) == strlen(pathOpt[depth].u.key)) &&
        (strncmp(pathOpt[depth].u.key, (char *)&js[fstart], fend - fstart) == 0))
    {
        /* Yes, the value follows the path and reports into the caller's results */
        *keyMatchedOut = true;
        retVal = _SSFUBJsonValue(js, jsLen, indexInOut, startOut, endOut, pathOpt, depth, jtOut,
                                 0);
    }
    else
    {
        /* No, parse the value only to skip it; its nesting counts toward the depth limit */
        retVal = _SSFUBJsonValue(js, jsLen, indexInOut, &valStart, &valEnd, NULL, depth, &djt, 0);
    }

    return retVal;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if object found, else false; If true returns type/start/end on path match.       */
/* --------------------------------------------------------------------------------------------- */
bool _SSFUBJsonObject(const uint8_t *js, size_t jsLen, size_t *indexInOut, size_t *startOut,
                      size_t *endOut, const SSFGPath_t *pathOpt, uint8_t depth,
                      SSFUBJsonType_t *jtOut)
{
    const SSFGPath_t *memberPath = pathOpt;
    bool keyMatched;

    SSF_REQUIRE(js != NULL);
    SSF_REQUIRE(indexInOut != NULL);
    SSF_REQUIRE(startOut != NULL);
    SSF_REQUIRE(endOut != NULL);
    SSF_REQUIRE(jtOut != NULL);

    if (depth == 0)
    {
        if (jsLen > SSF_UBJSON_CONFIG_MAX_IN_LEN) return false;
        *jtOut = SSF_UBJSON_TYPE_ERROR;
        *indexInOut = 0;
    }
    if (depth >= SSF_UBJSON_CONFIG_MAX_IN_DEPTH) return false;

    if (*indexInOut >= jsLen) return false;
    if (js[*indexInOut] != UBJ_TYPE_OBJ_OPEN) return false;
    /* Is this a nested object or the top-level object the path ends at? */
    if ((depth != 0) || ((depth == 0) && (pathOpt != NULL) && (pathOpt[0].kind == SSF_GPATH_END)))
    {
        /* Yes, it starts here */
        *startOut = *indexInOut;
    }
    (*indexInOut)++; if (*indexInOut >= jsLen) return false;

    while (js[*indexInOut] == UBJ_TYPE_NOOP)
    { (*indexInOut)++; if (*indexInOut >= jsLen) return false; }

    if (js[*indexInOut] != UBJ_TYPE_OBJ_CLOSE)
    {
        /* Only the first member whose name matches follows the path; later duplicates skip */
        if (!_SSFUBJsonNameValue(js, jsLen, indexInOut, startOut, endOut, memberPath, depth, jtOut,
                                 &keyMatched))
        { return false; }
        if (keyMatched) memberPath = NULL;
        do
        {
            if (*indexInOut >= jsLen) return false;
            while (js[*indexInOut] == UBJ_TYPE_NOOP)
            { (*indexInOut)++; if (*indexInOut >= jsLen) return false; }
            if (js[*indexInOut] == UBJ_TYPE_OBJ_CLOSE) break;
            if (!_SSFUBJsonNameValue(js, jsLen, indexInOut, startOut, endOut, memberPath, depth,
                                     jtOut, &keyMatched))
            { return false; }
            if (keyMatched) memberPath = NULL;
        } while (true);
        if (js[*indexInOut] != UBJ_TYPE_OBJ_CLOSE) return false;
        (*indexInOut)++;
    }
    else { (*indexInOut)++; }
    /* Does the path end at this object? */
    if (((pathOpt != NULL) && (pathOpt[depth].kind == SSF_GPATH_END)) ||
        ((depth == 0) && (pathOpt != NULL) && (pathOpt[0].kind == SSF_GPATH_END)))
    {
        /* Yes, report its span and type */
        *endOut = *indexInOut;
        *jtOut = SSF_UBJSON_TYPE_OBJECT;
    }
    /* Is this the top-level object with trailing data after it? */
    if ((depth == 0) && (*indexInOut != jsLen))
    {
        /* Yes, invalid */
        return false;
    }
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if object|array found, else false; If true returns type/start/end on path match. */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFUBJsonMessage(const uint8_t *js, size_t jsLen, size_t *indexInOut,
                              size_t *startOut, size_t *endOut, const SSFGPath_t *pathOpt,
                              uint8_t depth, SSFUBJsonType_t *jtOut)
{
    size_t astart;
    size_t aend;

    SSF_REQUIRE(js != NULL);
    SSF_REQUIRE(indexInOut != NULL);
    SSF_REQUIRE(startOut != NULL);
    SSF_REQUIRE(endOut != NULL);
    SSF_REQUIRE(jtOut != NULL);
    SSF_REQUIRE((pathOpt == NULL) ||
                (pathOpt[SSF_UBJSON_CONFIG_MAX_IN_DEPTH].kind == SSF_GPATH_END));
    SSF_REQUIRE((pathOpt == NULL) || SSFGPathIsValid(pathOpt, SSF_UBJSON_CONFIG_MAX_IN_DEPTH));

    if (!_SSFUBJsonObject(js, jsLen, indexInOut, startOut, endOut, pathOpt, depth, jtOut))
    {
        if (!_SSFUBJsonArray(js, jsLen, indexInOut, startOut, endOut, &astart, &aend, pathOpt,
                             depth, jtOut))
        { return false; }
    }

    /* Is this a top-level parse (which sets *jt) whose found value's span is inverted? */
    if ((depth == 0u) && (*jtOut != SSF_UBJSON_TYPE_ERROR) && (*endOut < *startOut))
    {
        /* Yes, report it as not found rather than hand back an unusable span */
        *jtOut = SSF_UBJSON_TYPE_ERROR;
    }
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if UBJSON string is valid, else false.                                           */
/* --------------------------------------------------------------------------------------------- */
bool SSFUBJsonIsValid(uint8_t *js, size_t jsLen)
{
    size_t start;
    size_t end;
    size_t index;
    SSFUBJsonType_t jt;
    SSFGPath_t path[SSF_UBJSON_CONFIG_MAX_IN_DEPTH + 1];

    SSF_REQUIRE(js != NULL);

    memset(path, 0, sizeof(path));
    if (!_SSFUBJsonMessage(js, jsLen, &index, &start, &end, path, 0, &jt))
    { return false; }

    return jt != SSF_UBJSON_TYPE_ERROR;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns SSF_JSON_TYPE_ERROR if JSON string is invalid or path not found, else valid type.     */
/* --------------------------------------------------------------------------------------------- */
SSFUBJsonType_t SSFUBJsonGetType(uint8_t *js, size_t jsLen, const SSFGPath_t *path)
{
    size_t start;
    size_t end;
    size_t index;
    SSFUBJsonType_t jt;

    SSF_REQUIRE(js != NULL);
    SSF_REQUIRE(path != NULL);
    SSF_REQUIRE(path[SSF_UBJSON_CONFIG_MAX_IN_DEPTH].kind == SSF_GPATH_END);

    if (!_SSFUBJsonMessage(js, jsLen, &index, &start, &end, path, 0, &jt))
    { jt = SSF_UBJSON_TYPE_ERROR; }

    SSF_ENSURE((jt > SSF_UBJSON_TYPE_MIN) && (jt < SSF_UBJSON_TYPE_MAX));
    return jt;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if found and copied into buffer w/NULL term., else false.                        */
/* --------------------------------------------------------------------------------------------- */
bool SSFUBJsonGetString(uint8_t *js, size_t jsLen, const SSFGPath_t *path, SSFCStrOut_t strOut,
                        size_t strSize, size_t *strLenOutOpt)
{
    size_t start;
    size_t end;
    size_t index;
    size_t len;
    SSFUBJsonType_t jt;

    SSF_REQUIRE(js != NULL);
    SSF_REQUIRE(path != NULL);
    SSF_REQUIRE(path[SSF_UBJSON_CONFIG_MAX_IN_DEPTH].kind == SSF_GPATH_END);
    SSF_REQUIRE(strSize > 0);
    SSF_REQUIRE(strOut != NULL);

    if (!_SSFUBJsonMessage(js, jsLen, &index, &start, &end, path, 0, &jt))
    {return false; }
    if (jt != SSF_UBJSON_TYPE_STRING) return false;
    end--;

    index = 0;
    len = (end - start) + 1;
    if (strLenOutOpt != NULL) *strLenOutOpt = 0;

    /* Is there input left and room for another character and the terminator? */
    while ((len != 0) && (index < (strSize - 1)))
    {
        /* Yes, copy it */
        strOut[index] = js[start];
        if (strLenOutOpt != NULL) (*strLenOutOpt)++;
        start++; index++; len--;
    }
    if (index < strSize) strOut[index] = 0;
    return len == 0;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if found and converted ASCII Hex string to binary string, else false.            */
/* --------------------------------------------------------------------------------------------- */
bool SSFUBJsonGetHex(uint8_t *js, size_t jsLen, const SSFGPath_t *path, uint8_t *binOut,
                     size_t binSize, size_t *binLenOut, bool rev)
{
    size_t start;
    size_t end;
    size_t index;
    SSFUBJsonType_t jt;

    SSF_REQUIRE(js != NULL);
    SSF_REQUIRE(path != NULL);
    SSF_REQUIRE(path[SSF_UBJSON_CONFIG_MAX_IN_DEPTH].kind == SSF_GPATH_END);
    SSF_REQUIRE(binOut != NULL);
    SSF_REQUIRE(binLenOut != NULL);

    if (!_SSFUBJsonMessage(js, jsLen, &index, &start, &end, path, 0, &jt)) return false;
    if (jt != SSF_UBJSON_TYPE_STRING) return false;
    end--;
    index = 0;
    if (binLenOut != NULL) *binLenOut = 0;

    return SSFHexBytesToBin((SSFCStrIn_t)&js[start], ((end - start) + 1), binOut, binSize,
                            binLenOut, rev);
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if found and converted Base64 string to binary string, else false.               */
/* --------------------------------------------------------------------------------------------- */
bool SSFUBJsonGetBase64(uint8_t *js, size_t jsLen, const SSFGPath_t *path, uint8_t *binOut,
                        size_t binSize, size_t *binLenOut)
{
    size_t start;
    size_t end;
    size_t index;
    SSFUBJsonType_t jt;

    SSF_REQUIRE(js != NULL);
    SSF_REQUIRE(path != NULL);
    SSF_REQUIRE(path[SSF_UBJSON_CONFIG_MAX_IN_DEPTH].kind == SSF_GPATH_END);
    SSF_REQUIRE(binOut != NULL);

    if (!_SSFUBJsonMessage(js, jsLen, &index, &start, &end, path, 0, &jt)) return false;
    if (jt != SSF_UBJSON_TYPE_STRING) return false;
    end--;
    index = 0;
    if (binLenOut != NULL) *binLenOut = 0;

    return SSFBase64Decode((SSFCStrIn_t)&js[start], ((end - start) + 1), binOut, binSize,
                           binLenOut);
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if found and is converted to float, else false.                                  */
/* --------------------------------------------------------------------------------------------- */
bool SSFUBJsonGetFloat(uint8_t *js, size_t jsLen, const SSFGPath_t *path, float *valueOut)
{
    size_t index;
    size_t start;
    size_t end;
    SSFUBJsonType_t jt;
    uint32_t u32;

    SSF_REQUIRE(js != NULL);
    SSF_REQUIRE(path != NULL);
    SSF_REQUIRE(path[SSF_UBJSON_CONFIG_MAX_IN_DEPTH].kind == SSF_GPATH_END);
    SSF_REQUIRE(valueOut != NULL);

    if (!_SSFUBJsonMessage(js, jsLen, &index, &start, &end, path, 0, &jt)) return false;
    if (jt != SSF_UBJSON_TYPE_NUMBER_FLOAT32) return false;
    if ((end - start) != sizeof(u32)) return false;
    memcpy(&u32, &js[start], sizeof(u32));
    u32 = ntohl(u32);
    memcpy(valueOut, &u32, sizeof(float));
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if found and is converted to double, else false.                                 */
/* --------------------------------------------------------------------------------------------- */
bool SSFUBJsonGetDouble(uint8_t *js, size_t jsLen, const SSFGPath_t *path, double *valueOut)
{
    size_t index;
    size_t start;
    size_t end;
    SSFUBJsonType_t jt;
    uint32_t u32;
    float f;
    uint64_t u64;

    SSF_REQUIRE(js != NULL);
    SSF_REQUIRE(path != NULL);
    SSF_REQUIRE(path[SSF_UBJSON_CONFIG_MAX_IN_DEPTH].kind == SSF_GPATH_END);
    SSF_REQUIRE(valueOut != NULL);

    if (!_SSFUBJsonMessage(js, jsLen, &index, &start, &end, path, 0, &jt)) return false;
    switch (jt)
    {
        case SSF_UBJSON_TYPE_NUMBER_FLOAT32:
            if ((end - start) != sizeof(u32)) return false;
            memcpy(&u32, &js[start], sizeof(u32));
            u32 = ntohl(u32);
            memcpy(&f, &u32, sizeof(float));
            *valueOut = (double)f;
        break;
        case SSF_UBJSON_TYPE_NUMBER_FLOAT64:
            if ((end - start) != sizeof(u64)) return false;
            memcpy(&u64, &js[start], sizeof(u64));
            u64 = ntohll(u64);
            memcpy(valueOut, &u64, sizeof(double));
        break;
        default:
            return false;
    }
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if found and ptr and len of byte array data is set, else false.                  */
/* --------------------------------------------------------------------------------------------- */
bool SSFUBJsonGetByteArrayPtr(uint8_t *js, size_t jsLen, const SSFGPath_t *path, uint8_t **binOut,
                              size_t *binLenOut)
{
    size_t start;
    size_t end;
    size_t index;
    SSFUBJsonType_t jt;

    SSF_REQUIRE(js != NULL);
    SSF_REQUIRE(path != NULL);
    SSF_REQUIRE(path[SSF_UBJSON_CONFIG_MAX_IN_DEPTH].kind == SSF_GPATH_END);
    SSF_REQUIRE(binOut != NULL);
    SSF_REQUIRE(binLenOut != NULL);

    if (!_SSFUBJsonMessage(js, jsLen, &index, &start, &end, path, 0, &jt))
    {return false; }
    if (jt != SSF_UBJSON_TYPE_ARRAY) return false;
    /* Is the array too short for the [$T#TL header? */
    if ((end - start) < 6) return false;
    if (js[start] != UBJ_TYPE_ARRAY_OPEN) return false;
    start++;
    if (js[start] != UBJ_TYPE_ARRAY_OPT) return false;
    start++;
    /* Is the element type neither int8 nor uint8? */
    if ((js[start] != UBJ_TYPE_INT8) && (js[start] != UBJ_TYPE_UINT8))
    {
        /* Yes, not a byte array */
        return false;
    }
    start++;
    if (js[start] != UBJ_TYPE_ARRAY_NUM) return false;
    start++;
    /* Is the count type neither int8 nor uint8? */
    if ((js[start] != UBJ_TYPE_INT8) && (js[start] != UBJ_TYPE_UINT8))
    {
        /* Yes, not supported */
        return false;
    }
    start++;
    *binLenOut = js[start];
    start++;
    *binOut = &js[start];
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if found and is converted to int type, else false.                               */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFUBJsonGetUInt64(uint8_t *js, size_t jsLen, const SSFGPath_t *path,
                                int64_t *svalOut, uint64_t *uvalOut)
{
    size_t index;
    size_t start;
    size_t end;
    SSFUBJsonType_t jt;
    uint16_t u16;
    uint32_t u32;
    uint64_t u64;

    SSF_REQUIRE(js != NULL);
    SSF_REQUIRE(path != NULL);
    SSF_REQUIRE(path[SSF_UBJSON_CONFIG_MAX_IN_DEPTH].kind == SSF_GPATH_END);
    SSF_REQUIRE(svalOut != NULL);
    SSF_REQUIRE(uvalOut != NULL);

    if (!_SSFUBJsonMessage(js, jsLen, &index, &start, &end, path, 0, &jt)) return false;
    switch (jt)
    {
        case SSF_UBJSON_TYPE_NUMBER_INT8:
            if ((end - start) != sizeof(int8_t)) return false;
            *svalOut = (int64_t)(int8_t)js[start];
            *uvalOut = (uint64_t)js[start];
        break;
        case SSF_UBJSON_TYPE_NUMBER_UINT8:
            if ((end - start) != sizeof(uint8_t)) return false;
            *svalOut = (uint64_t)js[start];
            *uvalOut = (uint64_t)js[start];
        break;
        case SSF_UBJSON_TYPE_NUMBER_INT16:
            if ((end - start) != sizeof(u16)) return false;
            memcpy(&u16, &js[start], sizeof(u16));
            u16 = ntohs(u16);
            *svalOut = (int64_t)(int16_t)u16;
            *uvalOut = (uint64_t)u16;
        break;
        case SSF_UBJSON_TYPE_NUMBER_INT32:
            if ((end - start) != sizeof(u32)) return false;
            memcpy(&u32, &js[start], sizeof(u32));
            u32 = ntohl(u32);
            *svalOut = (int64_t)(int32_t)u32;
            *uvalOut = (uint64_t)u32;
        break;
        case SSF_UBJSON_TYPE_NUMBER_INT64:
            if ((end - start) != sizeof(u64)) return false;
            memcpy(&u64, &js[start], sizeof(u64));
            u64 = ntohll(u64);
            *svalOut = (int64_t)u64;
            *uvalOut = u64;
        break;
        default:
            return false;
    }
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if found and value fits in requested int type, else false.                       */
/* --------------------------------------------------------------------------------------------- */
bool SSFUBJsonGetInt(uint8_t *js, size_t jsLen, const SSFGPath_t *path, void *valueOut,
                     uint8_t valueSize, bool isSigned)
{
    int64_t i64;
    uint64_t u64;

    SSF_REQUIRE(js != NULL);
    SSF_REQUIRE(path != NULL);
    SSF_REQUIRE(path[SSF_UBJSON_CONFIG_MAX_IN_DEPTH].kind == SSF_GPATH_END);
    SSF_REQUIRE(valueOut != NULL);
    SSF_REQUIRE((valueSize == 1) || (valueSize == 2) || (valueSize == 4) || (valueSize == 8));

    if (_SSFUBJsonGetUInt64(js, jsLen, path, &i64, &u64) == false) return false;
    switch (valueSize)
    {
    case 1:
    {
        if (isSigned)
        {
            int8_t *pi8 = (int8_t *)valueOut;

            /* Is the value out of int8 range? */
            if ((i64 < -128l) || (i64 > 127l))
            {
                /* Yes, it does not fit */
                return false;
            }
            *pi8 = (int8_t)i64;
        }
        else
        {
            uint8_t *pu8 = (uint8_t *)valueOut;

            if (u64 > 255ul) return false;
            *pu8 = (uint8_t)u64;
        }
    }
        break;
    case 2:
        if (isSigned)
        {
            int16_t *pi16 = (int16_t *)valueOut;

            /* Is the value out of int16 range? */
            if ((i64 < -32768l) || (i64 > 32767l))
            {
                /* Yes, it does not fit */
                return false;
            }
            *pi16 = (int16_t)i64;
        }
        else
        {
            uint16_t *pu16 = (uint16_t *)valueOut;

            if (u64 > 65535ul) return false;
            *pu16 = (uint16_t)u64;
        }
        break;
    case 4:
        if (isSigned)
        {
            int32_t *pi32 = (int32_t *)valueOut;

            /* Is the value out of int32 range? */
            if ((i64 < -2147483648ll) || (i64 > 2147483647ll))
            {
                /* Yes, it does not fit */
                return false;
            }
            *pi32 = (int32_t)i64;
        }
        else
        {
            uint32_t *pu32 = (uint32_t *)valueOut;

            if (u64 > 4294967295ull) return false;
            *pu32 = (uint32_t)u64;
        }
        break;
    case 8:
        if (isSigned)
        {
            int64_t *pi64 = (int64_t *)valueOut;

            *pi64 = i64;
        }
        else
        {
            uint64_t *pu64 = (uint64_t *)valueOut;

            *pu64 = u64;
        }
        break;
    default:
        SSF_ERROR();
    }
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if char added to js, else false.                                                 */
/* --------------------------------------------------------------------------------------------- */
bool SSFUBJsonPrintChar(uint8_t *jsOut, size_t jsSize, size_t start, size_t *endOut, const char ch)
{
    SSF_REQUIRE(jsOut != NULL);
    SSF_REQUIRE(endOut != NULL);

    if (start >= jsSize) return false;
    jsOut[start] = ch;
    *endOut = start + 1;
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if all printing added successfully to JSON string, else false.                   */
/* --------------------------------------------------------------------------------------------- */
bool SSFUBJsonPrint(uint8_t *jsOut, size_t jsSize, size_t start, size_t *endOut,
                    SSFUBJsonPrintFn_t fnOpt, void *ctxOpt, const char *ocOpt)
{
    SSF_REQUIRE(jsOut != NULL);
    SSF_REQUIRE(endOut != NULL);

    if (start >= jsSize) return false;
    /* Is there an opening character that does not fit? */
    if ((ocOpt != NULL) && (!SSFUBJsonPrintChar(jsOut, jsSize, start, &start, ocOpt[0])))
    {
        /* Yes */
        return false;
    }
    /* Is there a callback that fails? */
    if ((fnOpt != NULL) && (!fnOpt(jsOut, jsSize, start, &start, ctxOpt)))
    {
        /* Yes */
        return false;
    }
    /* Is there a closing character that does not fit? */
    if ((ocOpt != NULL) && (!SSFUBJsonPrintChar(jsOut, jsSize, start, &start, ocOpt[1])))
    {
        /* Yes */
        return false;
    }
    *endOut = start;
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if all printing of optimized array successfully to JSON string, else false.      */
/* --------------------------------------------------------------------------------------------- */
bool SSFUBJsonPrintArrayOpt(uint8_t *jsOut, size_t jsSize, size_t start, size_t *endOut,
                            SSFUBJsonPrintFn_t fnOpt, void *ctxOpt, SSFUBJsonType_t atype,
                            size_t alen)
{
    char t = 0;

    SSF_REQUIRE(jsOut != NULL);
    SSF_REQUIRE(endOut != NULL);
    SSF_REQUIRE((atype == SSF_UBJSON_TYPE_NUMBER_INT8) ||
                (atype == SSF_UBJSON_TYPE_NUMBER_UINT8) ||
                (atype == SSF_UBJSON_TYPE_NUMBER_INT16) ||
                (atype == SSF_UBJSON_TYPE_NUMBER_INT32) ||
                (atype == SSF_UBJSON_TYPE_NUMBER_INT64));
    SSF_REQUIRE(alen <= 255);

    if (start >= jsSize) return false;
    switch (atype)
    {
    case SSF_UBJSON_TYPE_NUMBER_INT8:
        t = UBJ_TYPE_INT8;
        break;
    case SSF_UBJSON_TYPE_NUMBER_UINT8:
        t = UBJ_TYPE_UINT8;
        break;
    case SSF_UBJSON_TYPE_NUMBER_INT16:
        t = UBJ_TYPE_INT16;
        break;
    case SSF_UBJSON_TYPE_NUMBER_INT32:
        t = UBJ_TYPE_INT32;
        break;
    case SSF_UBJSON_TYPE_NUMBER_INT64:
        t = UBJ_TYPE_INT64;
        break;
    default:
        SSF_ERROR();
    }

    if (!SSFUBJsonPrintChar(jsOut, jsSize, start, &start, UBJ_TYPE_ARRAY_OPEN)) return false;
    if (!SSFUBJsonPrintChar(jsOut, jsSize, start, &start, UBJ_TYPE_ARRAY_OPT)) return false;
    if (!SSFUBJsonPrintChar(jsOut, jsSize, start, &start, t)) return false;
    if (!SSFUBJsonPrintChar(jsOut, jsSize, start, &start, UBJ_TYPE_ARRAY_NUM)) return false;
    if (!SSFUBJsonPrintChar(jsOut, jsSize, start, &start, UBJ_TYPE_UINT8)) return false;
    if (!SSFUBJsonPrintChar(jsOut, jsSize, start, &start, (char)alen)) return false;
    /* Is there a callback that fails? */
    if ((fnOpt != NULL) && (!fnOpt(jsOut, jsSize, start, &start, ctxOpt)))
    {
        /* Yes */
        return false;
    }
    *endOut = start;
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if str added successfully as string, else false.                                 */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFUBJsonPrintStringValue(uint8_t *jsOut, size_t jsSize, size_t start, size_t *endOut,
                                       SSFCStrIn_t str)
{
    size_t len;

    SSF_REQUIRE(jsOut != NULL);
    SSF_REQUIRE(endOut != NULL);
    SSF_REQUIRE(str != NULL);

    len = strlen(str);

    /* Only support strings up to 255 bytes */
    if (len > 255) return false;

    /* Always use uint8_t as type for string length */
    if (start >= jsSize) return false;
    jsOut[start] = UBJ_TYPE_UINT8; start++; if (start >= jsSize) return false;
    jsOut[start] = (uint8_t)len; start++; if (start >= jsSize) return false;

    while (start < jsSize)
    {
        jsOut[start] = *str;
        if (*str == 0) { *endOut = start; return true; }
        start++;
        str++;
    }
    return false;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if str added successfully as string, else false.                                 */
/* --------------------------------------------------------------------------------------------- */
bool SSFUBJsonPrintString(uint8_t *jsOut, size_t jsSize, size_t start, size_t *endOut,
                          SSFCStrIn_t str)
{
    SSF_REQUIRE(jsOut != NULL);
    SSF_REQUIRE(endOut != NULL);
    SSF_REQUIRE(str != NULL);

    if (!SSFUBJsonPrintChar(jsOut, jsSize, start, &start, UBJ_TYPE_STRING)) return false;
    if (!_SSFUBJsonPrintStringValue(jsOut, jsSize, start, &start, str)) return false;
    *endOut = start;
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if in binary string added successfully as ASCII Hex string, else false.          */
/* --------------------------------------------------------------------------------------------- */
bool SSFUBJsonPrintHex(uint8_t *jsOut, size_t jsSize, size_t start, size_t *endOut, uint8_t *bin,
                       size_t binLen, bool rev)
{
    size_t outLen;

    SSF_REQUIRE(jsOut != NULL);
    SSF_REQUIRE(endOut != NULL);
    SSF_REQUIRE(bin != NULL);
    SSF_REQUIRE(binLen <= 127);

    if (!SSFUBJsonPrintChar(jsOut, jsSize, start, &start, UBJ_TYPE_STRING)) return false;
    if (!SSFUBJsonPrintChar(jsOut, jsSize, start, &start, UBJ_TYPE_UINT8)) return false;
    if (!SSFUBJsonPrintChar(jsOut, jsSize, start, &start, (char)(binLen << 1))) return false;
    /* Is there no room left, not even for the NUL the encoder writes? */
    if (start >= jsSize) return false;
    if (!SSFHexBinToBytes(bin, binLen, (SSFCStrOut_t)&jsOut[start], jsSize - start, &outLen, rev,
                          SSF_HEX_CASE_UPPER))
    { return false; }
    *endOut = start + (binLen << 1);
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if in binary string added successfully as Base64 string, else false.             */
/* --------------------------------------------------------------------------------------------- */
bool SSFUBJsonPrintBase64(uint8_t *jsOut, size_t jsSize, size_t start, size_t *endOut,
                          uint8_t *bin, size_t binLen)
{
    size_t outLen;
    size_t lenIndex;

    SSF_REQUIRE(jsOut != NULL);
    SSF_REQUIRE(endOut != NULL);
    SSF_REQUIRE(bin != NULL);
    SSF_REQUIRE(binLen <= 189);

    if (!SSFUBJsonPrintChar(jsOut, jsSize, start, &start, UBJ_TYPE_STRING)) return false;
    if (!SSFUBJsonPrintChar(jsOut, jsSize, start, &start, UBJ_TYPE_UINT8)) return false;
    if (!SSFUBJsonPrintChar(jsOut, jsSize, start, &start, (char)(binLen << 1))) return false;
    lenIndex = start - 1;
    /* Is there no room left, not even for the NUL the encoder writes? */
    if (start >= jsSize) return false;
    if (!SSFBase64Encode(bin, binLen, (SSFCStrOut_t)&jsOut[start], jsSize - start, &outLen))
    { return false; }
    jsOut[lenIndex] = (uint8_t)outLen;
    *endOut = start + outLen;
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if labelStr added successfully as string, else false.                            */
/* --------------------------------------------------------------------------------------------- */
bool SSFUBJsonPrintLabel(uint8_t *jsOut, size_t jsSize, size_t start, size_t *endOut,
                         SSFCStrIn_t labelStr)
{
    SSF_REQUIRE(jsOut != NULL);
    SSF_REQUIRE(endOut != NULL);
    SSF_REQUIRE(labelStr != NULL);

    if (labelStr[0] == 0) return false;
    return _SSFUBJsonPrintStringValue(jsOut, jsSize, start, endOut, labelStr);
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if in signed int added successfully to JSON string, else false.                  */
/* --------------------------------------------------------------------------------------------- */
bool SSFUBJsonPrintInt(uint8_t *jsOut, size_t jsSize, size_t start, size_t *endOut, int64_t value,
                       bool opt, SSFUBJsonType_t optType)
{
    uint8_t type = 0;
    size_t len = 0;
    uint8_t *pi = NULL;
    int8_t i8;
    uint8_t ui8;
    int16_t i16;
    int32_t i32;
    uint64_t u64;

    SSF_REQUIRE(jsOut != NULL);
    SSF_REQUIRE(endOut != NULL);
    if (opt)
    {
        SSF_REQUIRE((optType == SSF_UBJSON_TYPE_NUMBER_INT8) ||
                    (optType == SSF_UBJSON_TYPE_NUMBER_UINT8) ||
                    (optType == SSF_UBJSON_TYPE_NUMBER_INT16) ||
                    (optType == SSF_UBJSON_TYPE_NUMBER_INT32) ||
                    (optType == SSF_UBJSON_TYPE_NUMBER_INT64));
    }
    else { SSF_REQUIRE(optType == SSF_UBJSON_TYPE_ERROR); }

    if (opt)
    {
        switch(optType)
        {
            case SSF_UBJSON_TYPE_NUMBER_INT8:
                /* Is the value outside the int8 range? */
                if ((value < INT8_MIN) || (value > INT8_MAX))
                {
                    /* Yes, it cannot be written as this type */
                    return false;
                }
                type = UBJ_TYPE_INT8;
                break;
            case SSF_UBJSON_TYPE_NUMBER_UINT8:
                /* Is the value outside the uint8 range? */
                if ((value < 0) || (value > UINT8_MAX))
                {
                    /* Yes, it cannot be written as this type */
                    return false;
                }
                type = UBJ_TYPE_UINT8;
                break;
            case SSF_UBJSON_TYPE_NUMBER_INT16:
                /* Is the value outside the int16 range? */
                if ((value < INT16_MIN) || (value > INT16_MAX))
                {
                    /* Yes, it cannot be written as this type */
                    return false;
                }
                type = UBJ_TYPE_INT16;
                break;
            case SSF_UBJSON_TYPE_NUMBER_INT32:
                /* Is the value outside the int32 range? */
                if ((value < INT32_MIN) || (value > INT32_MAX))
                {
                    /* Yes, it cannot be written as this type */
                    return false;
                }
                type = UBJ_TYPE_INT32;
                break;
            case SSF_UBJSON_TYPE_NUMBER_INT64:
                type = UBJ_TYPE_INT64;
                break;
            default:
                SSF_ERROR();
                break;
        }
    }
    /* Does the value fit in int8? */
    else if ((value > -129l) && (value < 128l)) type = UBJ_TYPE_INT8;
    /* No, does it fit in uint8? */
    else if ((value > -1l) && (value < 256l)) type = UBJ_TYPE_UINT8;
    /* No, does it fit in int16? */
    else if ((value > -32769l) && (value < 32768l)) type = UBJ_TYPE_INT16;
    /* No, does it fit in int32? */
    else if ((value > -2147483649ll) && (value < 2147483648ll)) type = UBJ_TYPE_INT32;
    /* No, use int64 */
    else type = UBJ_TYPE_INT64;

    if (opt == false)
    {
        if (!SSFUBJsonPrintChar(jsOut, jsSize, start, &start, type)) return false;
    }
    switch (type)
    {
    case UBJ_TYPE_INT8:
        i8 = (int8_t)value; pi = (uint8_t *)&i8; len = sizeof(i8);
        break;
    case UBJ_TYPE_UINT8:
        ui8 = (uint8_t)value; pi = &ui8; len = sizeof(ui8);
        break;
    case UBJ_TYPE_INT16:
        i16 = (int16_t)value; i16 = htons(i16); pi = (uint8_t *)&i16; len = sizeof(i16);
        break;
    case UBJ_TYPE_INT32:
        i32 = (int32_t)value; i32 = htonl(i32); pi = (uint8_t *)&i32; len = sizeof(i32);
        break;
    case UBJ_TYPE_INT64:
        /* Byte-swap the value's two's complement bits as unsigned, so no shift overflows */
        u64 = (uint64_t)value; u64 = htonll(u64); pi = (uint8_t *)&u64; len = sizeof(u64);
        break;
    default:
        SSF_ERROR();
    };
    if ((start + len) >= jsSize) return false;
    memcpy(&jsOut[start], pi, len);
    *endOut = start + len;
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if in float added successfully to JSON string, else false.                       */
/* --------------------------------------------------------------------------------------------- */
bool SSFUBJsonPrintFloat(uint8_t *jsOut, size_t jsSize, size_t start, size_t *endOut, float value)
{
    uint32_t u32;

    SSF_REQUIRE(jsOut != NULL);
    SSF_REQUIRE(endOut != NULL);

    if (!SSFUBJsonPrintChar(jsOut, jsSize, start, &start, UBJ_TYPE_FLOAT32)) return false;
    if ((start + sizeof(value)) >= jsSize) return false;
    memcpy(&u32, &value, sizeof(value));
    u32 = htonl(u32);
    memcpy(&jsOut[start], &u32, sizeof(value));
    *endOut = start + sizeof(value);
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if in double added successfully to JSON string, else false.                      */
/* --------------------------------------------------------------------------------------------- */
bool SSFUBJsonPrintDouble(uint8_t *jsOut, size_t jsSize, size_t start, size_t *endOut,
                          double value)
{
    uint64_t u64;

    SSF_REQUIRE(jsOut != NULL);
    SSF_REQUIRE(endOut != NULL);

    if (!SSFUBJsonPrintChar(jsOut, jsSize, start, &start, UBJ_TYPE_FLOAT64)) return false;
    if ((start + sizeof(value)) >= jsSize) return false;
    memcpy(&u64, &value, sizeof(value));
    u64 = htonll(u64);
    memcpy(&jsOut[start], &u64, sizeof(value));
    *endOut = start + sizeof(value);
    return true;
}

