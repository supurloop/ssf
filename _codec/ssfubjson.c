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

bool _SSFUBJsonObject(const uint8_t *js, size_t jsLen, size_t *indexInOut, size_t *startOut,
                      size_t *endOut, const SSFGPath_t *pathOpt, uint8_t depth,
                      SSFUBJsonType_t *jtOut);

/* Is HPN read as a string? */
#define _SSF_UBJSON_HPN (SSF_UBJSON_CONFIG_HANDLE_HPN_AS_STRING != 0)

/* --------------------------------------------------------------------------------------------- */
/* Skips no-ops; returns true if a byte other than a no-op is left at *indexInOut, else false.   */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFUBJsonSkipNoops(const uint8_t *js, size_t jsLen, size_t *indexInOut)
{
    SSF_REQUIRE(js != NULL);
    SSF_REQUIRE(indexInOut != NULL);

    while ((*indexInOut < jsLen) && (js[*indexInOut] == UBJ_TYPE_NOOP)) (*indexInOut)++;
    return (*indexInOut < jsLen);
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if t is a fixed-size type, its type and payload size set, else false.            */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFUBJsonFixedType(uint8_t t, SSFUBJsonType_t *fjtOut, size_t *lenOut)
{
    SSF_REQUIRE(fjtOut != NULL);
    SSF_REQUIRE(lenOut != NULL);

    switch (t)
    {
    case UBJ_TYPE_FLOAT32:
        *fjtOut = SSF_UBJSON_TYPE_NUMBER_FLOAT32;
        *lenOut = sizeof(float);
        break;
    case UBJ_TYPE_FLOAT64:
        *fjtOut = SSF_UBJSON_TYPE_NUMBER_FLOAT64;
        *lenOut = sizeof(double);
        break;
    case UBJ_TYPE_INT16:
        *fjtOut = SSF_UBJSON_TYPE_NUMBER_INT16;
        *lenOut = sizeof(int16_t);
        break;
    case UBJ_TYPE_INT32:
        *fjtOut = SSF_UBJSON_TYPE_NUMBER_INT32;
        *lenOut = sizeof(int32_t);
        break;
    case UBJ_TYPE_INT64:
        *fjtOut = SSF_UBJSON_TYPE_NUMBER_INT64;
        *lenOut = sizeof(int64_t);
        break;
    case UBJ_TYPE_CHAR:
        *fjtOut = SSF_UBJSON_TYPE_STRING;
        *lenOut = sizeof(uint8_t);
        break;
    case UBJ_TYPE_UINT8:
        *fjtOut = SSF_UBJSON_TYPE_NUMBER_UINT8;
        *lenOut = sizeof(uint8_t);
        break;
    case UBJ_TYPE_INT8:
        *fjtOut = SSF_UBJSON_TYPE_NUMBER_INT8;
        *lenOut = sizeof(int8_t);
        break;
    /* True, false and null carry no payload */
    case UBJ_TYPE_TRUE:
        *fjtOut = SSF_UBJSON_TYPE_TRUE;
        *lenOut = 0;
        break;
    case UBJ_TYPE_FALSE:
        *fjtOut = SSF_UBJSON_TYPE_FALSE;
        *lenOut = 0;
        break;
    case UBJ_TYPE_NULL:
        *fjtOut = SSF_UBJSON_TYPE_NULL;
        *lenOut = 0;
        break;
    default:
        return false;
    }
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if a type marker is read into *tOut (override if nonzero), else false.           */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFUBJsonMarker(const uint8_t *js, size_t jsLen, size_t *indexInOut,
                             uint8_t override, uint8_t *tOut)
{
    SSF_REQUIRE(js != NULL);
    SSF_REQUIRE(indexInOut != NULL);
    SSF_REQUIRE(tOut != NULL);

    /* Is the type given (an optimized array's), so no marker precedes the payload? */
    if (override != 0)
    {
        /* Yes */
        *tOut = override;
        return true;
    }
    if (!_SSFUBJsonSkipNoops(js, jsLen, indexInOut)) return false;
    *tOut = js[*indexInOut];
    /* Is the type marker followed by a payload (not a container open or close)? */
    if ((*tOut != UBJ_TYPE_OBJ_OPEN) && (*tOut != UBJ_TYPE_ARRAY_OPEN) &&
        (*tOut != UBJ_TYPE_OBJ_CLOSE) && (*tOut != UBJ_TYPE_ARRAY_CLOSE))
    {
        /* Yes, step past the marker; a payload's length is checked by the caller */
        (*indexInOut)++;
    }
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if a length field (any integer type, 0 to the limit) is read, else false.        */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFUBJsonLenField(const uint8_t *js, size_t jsLen, size_t *indexInOut,
                               size_t *lenOut)
{
    SSFUBJsonType_t type;
    size_t size;
    size_t len = 0;
    uint8_t t;

    SSF_REQUIRE(js != NULL);
    SSF_REQUIRE(indexInOut != NULL);
    SSF_REQUIRE(lenOut != NULL);

    /* Is the type marker missing? */
    if (*indexInOut >= jsLen) return false;
    t = js[*indexInOut];
    (*indexInOut)++;
    /* Is it anything but an integer's? A no-op may not come before a length either */
    if ((t != UBJ_TYPE_INT8) && (t != UBJ_TYPE_UINT8) && (t != UBJ_TYPE_INT16) &&
        (t != UBJ_TYPE_INT32) && (t != UBJ_TYPE_INT64))
    {
        /* Yes, invalid */
        return false;
    }
    /* No, are its bytes missing? */
    SSF_ASSERT(_SSFUBJsonFixedType(t, &type, &size));
    if (size > (jsLen - *indexInOut)) return false;
    /* No, is it negative? */
    if ((t != UBJ_TYPE_UINT8) && (js[*indexInOut] > 0x7Fu)) return false;

    /* No, read it, most significant byte first */
    while (size > 0u)
    {
        len = (len << 8) | js[*indexInOut];
        /* Is it over the limit? Checked at each byte, so len cannot overflow */
        if (len > SSF_UBJSON_CONFIG_MAX_IN_LEN) return false;
        (*indexInOut)++;
        size--;
    }
    *lenOut = len;
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if a container opening with open may be parsed at *indexInOut, else false.       */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFUBJsonOpen(const uint8_t *js, size_t jsLen, size_t *indexInOut, uint8_t depth,
                           SSFUBJsonType_t *jtOut, uint8_t open)
{
    SSF_REQUIRE(js != NULL);
    SSF_REQUIRE(indexInOut != NULL);
    SSF_REQUIRE(jtOut != NULL);

    /* Is it the top level? */
    if (depth == 0)
    {
        /* Yes, start the parse */
        if (jsLen > SSF_UBJSON_CONFIG_MAX_IN_LEN) return false;
        *jtOut = SSF_UBJSON_TYPE_ERROR;
        *indexInOut = 0;
    }
    if (depth >= SSF_UBJSON_CONFIG_MAX_IN_DEPTH) return false;
    if (*indexInOut >= jsLen) return false;
    return (js[*indexInOut] == open);
}

/* --------------------------------------------------------------------------------------------- */
/* Reads an array's optional type and count fields; returns true if valid, else false.           */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFUBJsonArrayHeader(const uint8_t *js, size_t jsLen, size_t *indexInOut,
                                  uint8_t *tOut, size_t *lenOut)
{
    SSFUBJsonType_t type;
    size_t size;

    SSF_REQUIRE(js != NULL);
    SSF_REQUIRE(indexInOut != NULL);
    SSF_REQUIRE(*indexInOut < jsLen);
    SSF_REQUIRE(tOut != NULL);
    SSF_REQUIRE(lenOut != NULL);

    *tOut = 0;
    *lenOut = (size_t)-1;

    /* Opt type field? */
    if (js[*indexInOut] == UBJ_TYPE_ARRAY_OPT)
    {
        (*indexInOut)++; if (*indexInOut >= jsLen) return false;
        *tOut = js[*indexInOut];
        /* Is it no type an element can have here? Containers as elements are not supported */
        if ((*tOut != UBJ_TYPE_STRING) && ((*tOut != UBJ_TYPE_HPN) || (!_SSF_UBJSON_HPN)) &&
            (*tOut != UBJ_TYPE_NOOP) && (!_SSFUBJsonFixedType(*tOut, &type, &size)))
        {
            /* Yes, invalid */
            return false;
        }
        (*indexInOut)++; if (*indexInOut >= jsLen) return false;
    }

    /* Is an array type missing the array count that must follow it? */
    if ((*tOut != 0) && (js[*indexInOut] != UBJ_TYPE_ARRAY_NUM))
    {
        /* Yes, invalid */
        return false;
    }

    /* Opt len field? */
    if (js[*indexInOut] == UBJ_TYPE_ARRAY_NUM)
    {
        (*indexInOut)++; if (*indexInOut >= jsLen) return false;
        return _SSFUBJsonLenField(js, jsLen, indexInOut, lenOut);
    }
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if an array has no more elements (count reached, or close next), else false.     */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFUBJsonArrayDone(const uint8_t *js, size_t jsLen, size_t *indexInOut, size_t len)
{
    SSF_REQUIRE(js != NULL);
    SSF_REQUIRE(indexInOut != NULL);

    /* Is the array counted? */
    if (len != (size_t)-1) return (len == 0);
    /* No, skip no-ops: is its close next? */
    return _SSFUBJsonSkipNoops(js, jsLen, indexInOut) &&
           (js[*indexInOut] == UBJ_TYPE_ARRAY_CLOSE);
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
    size_t len;
    uint8_t t;
    bool found;
    bool done;

    SSF_REQUIRE(js != NULL);
    SSF_REQUIRE(indexInOut != NULL);
    SSF_REQUIRE(startOut != NULL);
    SSF_REQUIRE(endOut != NULL);
    SSF_REQUIRE(astartOut != NULL);
    SSF_REQUIRE(aendOut != NULL);
    SSF_REQUIRE(jtOut != NULL);

    if (!_SSFUBJsonOpen(js, jsLen, indexInOut, depth, jtOut, UBJ_TYPE_ARRAY_OPEN)) return false;
    *astartOut = *indexInOut;
    /* Does the path end at this array? */
    if ((pathOpt != NULL) && (pathOpt[depth].kind == SSF_GPATH_END))
    {
        /* Yes, it starts here */
        *startOut = *indexInOut;
    }
    (*indexInOut)++; if (*indexInOut >= jsLen) return false;
    if (!_SSFUBJsonArrayHeader(js, jsLen, indexInOut, &t, &len)) return false;

    /* Is it a typed array of no-ops? */
    if (t == UBJ_TYPE_NOOP)
    {
        /* Yes, they have no payload and are no values: it is empty */
        len = 0;
    }

    /* Is the next path entry an array element index? */
    if ((pathOpt != NULL) && (pathOpt[depth].kind == SSF_GPATH_INDEX))
    {
        /* Yes, select that element; any other kind of entry selects none */
        pindex = *(pathOpt[depth].u.index);
    }

    /* Are there elements of a type with no payload? */
    if ((len != 0) && ((t == UBJ_TYPE_NULL) || (t == UBJ_TYPE_TRUE) || (t == UBJ_TYPE_FALSE)))
    {
        /* Yes, all are alike: parse just the one at the path index, else the last */
        curIndex = (pindex < len) ? pindex : (len - 1u);
        len = 1u;
    }

    done = _SSFUBJsonArrayDone(js, jsLen, indexInOut, len);
    while (!done)
    {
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
        done = _SSFUBJsonArrayDone(js, jsLen, indexInOut, len);
        /* curIndex stays at the last element parsed, for the path index check below */
        if (!done) curIndex++;
    }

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
    /* Valid unless this is the top-level array with trailing data after it */
    return (depth != 0) || (*indexInOut == jsLen);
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

    if (!_SSFUBJsonMarker(js, jsLen, indexInOut, override, &t)) return false;

    /* Is it a fixed-size value? */
    if (_SSFUBJsonFixedType(t, fjtOut, &len))
    {
        /* Yes, its payload follows */
        *fstartOut = *indexInOut;
        (*indexInOut) += len; if (*indexInOut > jsLen) return false;
        *fendOut = *indexInOut;
        return true;
    }
    /* No, is it a string, or an HPN read as one? */
    if ((t == UBJ_TYPE_STRING) || ((t == UBJ_TYPE_HPN) && _SSF_UBJSON_HPN))
    {
        /* Yes, its length, then its bytes */
        if (!_SSFUBJsonLenField(js, jsLen, indexInOut, &len)) return false;
        *fstartOut = *indexInOut;
        (*indexInOut) += len; if (*indexInOut > jsLen) return false;
        *fendOut = *indexInOut;
        *fjtOut = SSF_UBJSON_TYPE_STRING;
        return true;
    }
    /* No, is it an object or array, which the caller parses? */
    if (t == UBJ_TYPE_OBJ_OPEN)
    {
        *fjtOut = SSF_UBJSON_TYPE_OBJECT;
        return true;
    }
    if (t == UBJ_TYPE_ARRAY_OPEN)
    {
        *fjtOut = SSF_UBJSON_TYPE_ARRAY;
        return true;
    }
    /* No, a close or an unknown marker */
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
    /* Is it an object? */
    if (valType == SSF_UBJSON_TYPE_OBJECT)
    {
        /* Yes */
        if (!_SSFUBJsonObject(js, jsLen, &i, startOut, endOut, pathOpt, depth + 1, jtOut))
        {
            return false;
        }
        *indexInOut = i;
        return true;
    }
    /* No, is it an array? */
    if (valType == SSF_UBJSON_TYPE_ARRAY)
    {
        /* Yes */
        if (!_SSFUBJsonArray(js, jsLen, &i, startOut, endOut, &astart, &aend, pathOpt, depth + 1,
                             jtOut))
        {
            return false;
        }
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
    /* No, a scalar: is it where the path ends (or is it only being skipped)? */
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
    if (!_SSFUBJsonLenField(js, jsLen, indexInOut, &len)) return false;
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

    if (!_SSFUBJsonOpen(js, jsLen, indexInOut, depth, jtOut, UBJ_TYPE_OBJ_OPEN)) return false;
    /* Is this a nested object or the top-level object the path ends at? */
    if ((depth != 0) || ((pathOpt != NULL) && (pathOpt[0].kind == SSF_GPATH_END)))
    {
        /* Yes, it starts here */
        *startOut = *indexInOut;
    }
    (*indexInOut)++;

    /* Members until the close; only the first whose name matches follows the path */
    while (true)
    {
        if (!_SSFUBJsonSkipNoops(js, jsLen, indexInOut)) return false;
        if (js[*indexInOut] == UBJ_TYPE_OBJ_CLOSE) break;
        if (!_SSFUBJsonNameValue(js, jsLen, indexInOut, startOut, endOut, memberPath, depth, jtOut,
                                 &keyMatched))
        { return false; }
        if (keyMatched) memberPath = NULL;
    }
    (*indexInOut)++;

    /* Does the path end at this object? */
    if ((pathOpt != NULL) && (pathOpt[depth].kind == SSF_GPATH_END))
    {
        /* Yes, report its span and type */
        *endOut = *indexInOut;
        *jtOut = SSF_UBJSON_TYPE_OBJECT;
    }
    /* Valid unless this is the top-level object with trailing data after it */
    return (depth != 0) || (*indexInOut == jsLen);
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
    SSF_REQUIRE(binLenOut != NULL);

    if (!_SSFUBJsonMessage(js, jsLen, &index, &start, &end, path, 0, &jt)) return false;
    if (jt != SSF_UBJSON_TYPE_STRING) return false;
    end--;
    index = 0;
    *binLenOut = 0;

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
    /* Is it not a typed array? If it is, the parse found a type, a '#' and a count after '$' */
    if (js[start + 1u] != UBJ_TYPE_ARRAY_OPT) return false;
    /* Is the element type neither int8 nor uint8? */
    if ((js[start + 2u] != UBJ_TYPE_INT8) && (js[start + 2u] != UBJ_TYPE_UINT8))
    {
        /* Yes, not a byte array */
        return false;
    }
    /* The bytes follow the count, which follows "[$T#" */
    index = start + 4u;
    if (!_SSFUBJsonLenField(js, jsLen, &index, binLenOut)) return false;
    *binOut = &js[index];
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if found and is converted to int type, else false.                               */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFUBJsonGetInt64(uint8_t *js, size_t jsLen, const SSFGPath_t *path, int64_t *valOut)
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
    SSF_REQUIRE(valOut != NULL);

    if (!_SSFUBJsonMessage(js, jsLen, &index, &start, &end, path, 0, &jt)) return false;
    switch (jt)
    {
        case SSF_UBJSON_TYPE_NUMBER_INT8:
            if ((end - start) != sizeof(int8_t)) return false;
            *valOut = (int64_t)(int8_t)js[start];
        break;
        case SSF_UBJSON_TYPE_NUMBER_UINT8:
            if ((end - start) != sizeof(uint8_t)) return false;
            *valOut = (int64_t)js[start];
        break;
        case SSF_UBJSON_TYPE_NUMBER_INT16:
            if ((end - start) != sizeof(u16)) return false;
            memcpy(&u16, &js[start], sizeof(u16));
            u16 = ntohs(u16);
            *valOut = (int64_t)(int16_t)u16;
        break;
        case SSF_UBJSON_TYPE_NUMBER_INT32:
            if ((end - start) != sizeof(u32)) return false;
            memcpy(&u32, &js[start], sizeof(u32));
            u32 = ntohl(u32);
            *valOut = (int64_t)(int32_t)u32;
        break;
        case SSF_UBJSON_TYPE_NUMBER_INT64:
            if ((end - start) != sizeof(u64)) return false;
            memcpy(&u64, &js[start], sizeof(u64));
            u64 = ntohll(u64);
            *valOut = (int64_t)u64;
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
    int64_t half;

    SSF_REQUIRE(js != NULL);
    SSF_REQUIRE(path != NULL);
    SSF_REQUIRE(path[SSF_UBJSON_CONFIG_MAX_IN_DEPTH].kind == SSF_GPATH_END);
    SSF_REQUIRE(valueOut != NULL);
    SSF_REQUIRE((valueSize == 1) || (valueSize == 2) || (valueSize == 4) || (valueSize == 8));

    if (_SSFUBJsonGetInt64(js, jsLen, path, &i64) == false) return false;
    /* Is an unsigned type asked for a negative value? */
    if ((isSigned == false) && (i64 < 0))
    {
        /* Yes, it does not fit */
        return false;
    }
    u64 = (uint64_t)i64;

    /* Is the type narrower than 64 bits, where the value may not fit? */
    if (valueSize < sizeof(int64_t))
    {
        /* Yes, signed: -half to half - 1; unsigned: 0 to 2 * half - 1 */
        half = (int64_t)1 << ((valueSize * 8u) - 1u);
        /* Is it outside the signed range? */
        if (isSigned && ((i64 < -half) || (i64 >= half))) return false;
        /* Is it over the unsigned range? */
        if ((!isSigned) && (u64 >= (2u * (uint64_t)half))) return false;
    }

    /* Store the low valueSize bytes: a signed type's two's complement bits are the same */
    switch (valueSize)
    {
    case 1:
        *(uint8_t *)valueOut = (uint8_t)u64;
        break;
    case 2:
        *(uint16_t *)valueOut = (uint16_t)u64;
        break;
    case 4:
        *(uint32_t *)valueOut = (uint32_t)u64;
        break;
    case 8:
        *(uint64_t *)valueOut = u64;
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
/* Returns true if value fits optType, its marker set in *typeOut, else false.                   */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFUBJsonOptIntMarker(int64_t value, SSFUBJsonType_t optType, uint8_t *typeOut)
{
    SSF_REQUIRE(typeOut != NULL);

    switch (optType)
    {
    case SSF_UBJSON_TYPE_NUMBER_INT8:
        *typeOut = UBJ_TYPE_INT8;
        return (value >= INT8_MIN) && (value <= INT8_MAX);
    case SSF_UBJSON_TYPE_NUMBER_UINT8:
        *typeOut = UBJ_TYPE_UINT8;
        return (value >= 0) && (value <= UINT8_MAX);
    case SSF_UBJSON_TYPE_NUMBER_INT16:
        *typeOut = UBJ_TYPE_INT16;
        return (value >= INT16_MIN) && (value <= INT16_MAX);
    case SSF_UBJSON_TYPE_NUMBER_INT32:
        *typeOut = UBJ_TYPE_INT32;
        return (value >= INT32_MIN) && (value <= INT32_MAX);
    case SSF_UBJSON_TYPE_NUMBER_INT64:
        *typeOut = UBJ_TYPE_INT64;
        return true;
    default:
        SSF_ERROR();
        return false;
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Returns the marker of the smallest integer type that holds value.                             */
/* --------------------------------------------------------------------------------------------- */
static uint8_t _SSFUBJsonIntMarker(int64_t value)
{
    /* Does the value fit in int8? */
    if ((value > -129l) && (value < 128l)) return UBJ_TYPE_INT8;
    /* No, does it fit in uint8? */
    if ((value > -1l) && (value < 256l)) return UBJ_TYPE_UINT8;
    /* No, does it fit in int16? */
    if ((value > -32769l) && (value < 32768l)) return UBJ_TYPE_INT16;
    /* No, does it fit in int32? */
    if ((value > -2147483649ll) && (value < 2147483648ll)) return UBJ_TYPE_INT32;
    /* No, use int64 */
    return UBJ_TYPE_INT64;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns the payload size of integer marker type.                                              */
/* --------------------------------------------------------------------------------------------- */
static size_t _SSFUBJsonIntSize(uint8_t type)
{
    switch (type)
    {
    case UBJ_TYPE_INT8:
    case UBJ_TYPE_UINT8:
        return sizeof(uint8_t);
    case UBJ_TYPE_INT16:
        return sizeof(int16_t);
    case UBJ_TYPE_INT32:
        return sizeof(int32_t);
    case UBJ_TYPE_INT64:
        return sizeof(int64_t);
    default:
        SSF_ERROR();
        return 0;
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if in signed int added successfully to JSON string, else false.                  */
/* --------------------------------------------------------------------------------------------- */
bool SSFUBJsonPrintInt(uint8_t *jsOut, size_t jsSize, size_t start, size_t *endOut, int64_t value,
                       bool opt, SSFUBJsonType_t optType)
{
    uint8_t type;
    size_t len;
    size_t i;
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

    /* Is the type the optimized array's (no marker written)? */
    if (opt)
    {
        /* Yes, can the value not be written as that type? */
        if (!_SSFUBJsonOptIntMarker(value, optType, &type)) return false;
    }
    else
    {
        /* No, write the marker of the smallest type that holds the value */
        type = _SSFUBJsonIntMarker(value);
        if (!SSFUBJsonPrintChar(jsOut, jsSize, start, &start, (char)type)) return false;
    }
    len = _SSFUBJsonIntSize(type);
    if ((start + len) >= jsSize) return false;

    /* The value's low len bytes of two's complement, most significant first */
    u64 = (uint64_t)value;
    for (i = len; i > 0u; i--)
    {
        jsOut[start + i - 1u] = (uint8_t)u64;
        u64 >>= 8;
    }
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

    memcpy(&u32, &value, sizeof(value));
    /* Is it infinity or NaN, for which UBJSON has no number? */
    if ((u32 & 0x7F800000ul) == 0x7F800000ul)
    {
        /* Yes */
        return false;
    }
    if (!SSFUBJsonPrintChar(jsOut, jsSize, start, &start, UBJ_TYPE_FLOAT32)) return false;
    if ((start + sizeof(value)) >= jsSize) return false;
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

    memcpy(&u64, &value, sizeof(value));
    /* Is it infinity or NaN, for which UBJSON has no number? */
    if ((u64 & 0x7FF0000000000000ull) == 0x7FF0000000000000ull)
    {
        /* Yes */
        return false;
    }
    if (!SSFUBJsonPrintChar(jsOut, jsSize, start, &start, UBJ_TYPE_FLOAT64)) return false;
    if ((start + sizeof(value)) >= jsSize) return false;
    u64 = htonll(u64);
    memcpy(&jsOut[start], &u64, sizeof(value));
    *endOut = start + sizeof(value);
    return true;
}

