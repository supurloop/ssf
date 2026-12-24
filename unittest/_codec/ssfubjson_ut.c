/* --------------------------------------------------------------------------------------------- */
/* Small System Framework                                                                        */
/*                                                                                               */
/* ssfubjson_ut.c                                                                                */
/* Provides Universal Binary JSON parser/generator unit test.                                    */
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
#include "ssfubjson.h"
#include "ssfassert.h"

#define UBJTS_NUM_ITEMS(x, s) (sizeof((x)) / (s))

typedef struct SSFUBJSONUT {
    uint8_t *js;
    size_t jsLen;
    bool isValid;
} SSFUBJSONUT_t;

SSFUBJSONUT_t _ubjs[] = {
    { (uint8_t *)"", 0, false }, /* { */
    { (uint8_t *)"{", 1, false }, /* { */
    { (uint8_t *)"{i\x01" "a[$i#i\x00}", 11, true },  /* */
    { (uint8_t *)"{i\x01" "a[$i#i\x0a\x01]\x03\x04\x05\x06\x07\x08\x09\x0a}", 21, true },  /* */
    { (uint8_t *)"{i\x01" "a[$i#i\x0a\x01\x02\x03\x04\x05\x06\x07\x08\x09]}", 21, true },  /* */
    { (uint8_t *)"{i\x01" "a[#i\x0ai\x01i\x02i\x03i\x04i\x05i\x06i\x07i\x08i\x09i\x0a}", 29, true },
    { (uint8_t *)"{}", 2, true },  /* {} */
    { (uint8_t *)"{N}", 3, true },  /* {} */
    { (uint8_t *)"{i\x05helloSi\x05worldN}", 18, true },  /* {} */
    { (uint8_t *)"{NN}", 4, true },  /* {} */
    { (uint8_t *)"{NNN}", 5, true },  /* {} */
    { (uint8_t*)"{i\x01y[]}", 7, true },  /* {} */
    { (uint8_t*)"{i\x01y[N]}", 8, true },  /* {} */
    { (uint8_t *)"{i\x01y[i5N]}", 10, true },  /* {} */
    { (uint8_t *)"{i\x01y[Ni6]}", 10, true },  /* {} */
    { (uint8_t *)"{i\x01y[i5Ni6]}", 12, true },  /* {} */
    { (uint8_t *)"{i\x01y[i5NNi6]}", 13, true },  /* {} */
    { (uint8_t *)"{Ni\x01y[Ni5NNi6N]N}", 17, true },  /* {} */
    { (uint8_t *)"{}1", 3, false }, /* {}1 */
#if SSF_UBJSON_CONFIG_HANDLE_HPN_AS_STRING == 0
    { (uint8_t*)"{i\x01sHi\x05" "12345}", 13, false }, /* {"s":"12345"} */
#endif
    { (uint8_t *)"{i\x05helloSi\x05world}", 17, true }, /* {"hello":"world"} */
    { (uint8_t *)"{i\x05helloSi\x05world}1", 18, false }, /* {"hello":"world"}1 */
    { (uint8_t *)"{i\x05helloSi\x05world}", 16, false }, /* {"hello":"world"} */
    { (uint8_t *)"{i\x05helloSi\x05worl}", 16, false }, /* {"hello":"worl"} */
    { (uint8_t *)"{i\x05helloZ}", 10, true }, /* {"hello":null} */
    { (uint8_t *)"{i\x05helloi\x01}", 11, true }, /* {"hello":1}*/
    { (uint8_t *)"{i\x05helloU\x81}", 11, true }, /* {"hello":129}*/
    { (uint8_t *)"{i\x05helloC4}", 11, true }, /* {"hello":"4"} */
    { (uint8_t *)"{i\x05helloI\x01\x00}", 12, true }, /* {"hello":256} */
    { (uint8_t *)"{i\x05helloI\x12" "4}", 12, true }, /* {"hello":4660} */
    { (uint8_t *)"{i\x05helloI\x7F\xFF}", 12, true }, /* {"hello":32767} */
    { (uint8_t *)"{i\x05hellol\x00\x00\x80\x00}", 14, true }, /* {"hello":32768} */
    { (uint8_t *)"{i\x05hellol\x7F\xFF\xFF\xFF}", 14, true }, /* {"hello":2147483647} */
    /* {"hello":2147483648} */
    { (uint8_t *)"{i\x05helloL\x00\x00\x00\x00\x80\x00\x00\x00}", 18, true },
    { (uint8_t *)"{i\x05helloT}", 10, true }, /* {"hello":true} */
    { (uint8_t *)"{i\x05helloF}", 10, true }, /* {"hello":false}, */
    { (uint8_t *)"{i\x05hello{}}", 11, true }, /* {"hello":{}} */
    { (uint8_t *)"{i\x05hello{i\03abcSi\x05world}}", 24, true }, /* {"hello":{"abc":"world"}}, */
    { (uint8_t *)"{i\x05hello{i\03numi\x01}}", 18, true }, /* {"hello":{"num":1}}, */
    { (uint8_t *)"{i\x05hello{i\03numU\x81}}", 18, true }, /* {"hello":{"num":129}}, */
    /* {"hello":{"abc":"4","def":{}}} */
    { (uint8_t *)"{i\x05hello{i\03abcC4i\03def{}}}", 25, true },
    /* {"hello":{"abc":"4","def":{"Z":null}}} */
    { (uint8_t *)"{i\x05hello{i\03abcC4i\03def{i\x01ZZ}}}", 29, true },
    { (uint8_t *)"{i\x05hello{i\03abcC4}}", 18, true }, /* {"hello":{"abc":"4"}}, */
    { (uint8_t *)"{i\x05hello{i\03abcI\x01\x00}}", 19, true }, /* {"hello":{"abc":256}}, */
    { (uint8_t *)"{i\x05hello{i\03abcI\x12" "4}}", 19, true }, /* {"hello":{"abc":4660}}, */
    { (uint8_t *)"{i\x05hello{i\03abcI\x7F\xFF}}", 19, true }, /* {"hello":{"abc":32767}}, */
    /* {"hello":{"abc":32768}} */
    { (uint8_t *)"{i\x05hello{i\03abcl\x00\x00\x80\x00}}", 21, true },
    /* {"hello":{"abc":2147483647}} */
    { (uint8_t *)"{i\x05hello{i\03abcl\x7F\xFF\xFF\xFF}}", 21, true },
    /* {"hello":{"abc":2147483648}} */
    { (uint8_t *)"{i\x05hello{i\03abcL\x00\x00\x00\x00\x80\x00\x00\x00}}", 25, true },
    { (uint8_t *)"{i\x05hello{i\03abcT}}", 17, true }, /* {"hello":{"abc":true}}, */
    { (uint8_t *)"{i\x05hello{i\03abcF}}", 17, true }, /* {"hello":{"abc":false}}, */
    { (uint8_t *)"{i\x05hello{i\03abcZ}}", 17, true }, /* {"hello":{"abc":null}}, */
    { (uint8_t *)"{i\x05hellodO\x00\x00\x00}", 14, true }, /* {"hello":2147483648} */
    /* {"hello":2147483900.876} */
    { (uint8_t *)"{i\x05helloDA\xE0\x00\x00\x1F\x9C\x08" "1}", 18, true },
    { (uint8_t *)"{i\x05hello[]}", 11, true }, /* {"hello":[]} */
    { (uint8_t *)"{i\x05hello[i\x03]}", 13, true }, /* {"hello":[3]} */
    { (uint8_t *)"{i\x05hello[i\x03i\x04Si\x05world]}", 23, true }, /* {"hello":[3,4,"world"]} */
    /* {"hello":[3,4,"world",[]]} */
    { (uint8_t *)"{i\x05hello[i\x03i\x04Si\x05world[]]}", 25, true },
    /* {"hello":[3,4,"world",{}]} */
    { (uint8_t *)"{i\x05hello[i\x03i\x04Si\x05world{}]}", 25, true },
    /* {"hello":[3,4,"world",{"abc":true}]} */
    { (uint8_t *)"{i\x05hello[i\x03i\x04Si\x05world{i\x03" "abcT}]}", 31, true },
    { (uint8_t*)"{i\x01xiXi\x01" "a{i\x01" "b{i\x01" "ciCi\x01" "diDi\x01w{}}i\x01" "eiE}i\x01"
                "fiFi\x01I[iP{i\x01qiQ}iSiT]}", 60, true }
};

typedef struct SSFUBJSONNUM {
    uint8_t *js;
    size_t jsLen;
    SSFUBJsonType_t type;
} SSFUBJSONNUM_t;

SSFUBJSONNUM_t _ubjtsTypeNumber[] =
{
    { (uint8_t *)"{i\x01ni\x7f}", 7, SSF_UBJSON_TYPE_NUMBER_INT8 }, /* {"n":127} */
    { (uint8_t *)"{i\x01nU\x81}", 7, SSF_UBJSON_TYPE_NUMBER_UINT8 }, /* {"n":129} */
    { (uint8_t *)"{i\x01nC4}", 7, SSF_UBJSON_TYPE_STRING }, /* {"n":"4"} */
    { (uint8_t *)"{i\x01nI\x01\x00}", 8, SSF_UBJSON_TYPE_NUMBER_INT16 }, /* {"n":256} */
    { (uint8_t *)"{i\x01nl\x00\x00\x80\x00}", 10, SSF_UBJSON_TYPE_NUMBER_INT32 }, /* {"n":32768} */
    /* {"n":2147483648} */
    { (uint8_t *)"{i\x01nL\x00\x00\x00\x00\x80\x00\x00\x00}", 14, SSF_UBJSON_TYPE_NUMBER_INT64 },
    /* {"n":2147483648} */
    { (uint8_t *)"{i\x01ndO\x00\x00\x00}", 10, SSF_UBJSON_TYPE_NUMBER_FLOAT32 },
    /* {"n":2147483900.876} */
    { (uint8_t *)"{i\x01nDA\xE0\x00\x00\x1F\x9C\x08" "1}", 14, SSF_UBJSON_TYPE_NUMBER_FLOAT64 }
};

typedef struct SSFUBJSONGEN {
    uint8_t *js;
    size_t jsLen;
} SSFUBJSONGEN_t;

typedef SSFUBJSONGEN_t SSFUBJSONSTR_t;
SSFUBJSONSTR_t _ubjtsTypeString[] =
{
#if SSF_UBJSON_CONFIG_HANDLE_HPN_AS_STRING == 1
    { (uint8_t*)"{i\x01sHi\x05" "12345}", 13 }, /* {"s":"12345"} */
#endif
    { (uint8_t*)"{i\x01sC4}", 7 }, /* {"s":"4"} */
    { (uint8_t *)"{i\x01sSi\x00}", 8 }, /* {"s":""} */
    { (uint8_t *)"{i\x01sSi\x01z}", 9 }, /* {"s":"z"} */
    { (uint8_t *)"{i\x01sSi\x05world}", 13 } /* {"s":"world"} */
};

typedef SSFUBJSONGEN_t SSFUBJSONOBJ_t;
SSFUBJSONOBJ_t _ubjtsTypeObject[] =
{
    { (uint8_t *)"{i\x01o{}}", 7 }, /* {"o":{}} */
    { (uint8_t *)"{i\x01o{i\x02o2{}}}", 13 } /* {"o":{"o2":{}}} */
};

typedef SSFUBJSONGEN_t SSFUBJSONARR_t;
SSFUBJSONARR_t _ubjtsTypeArray[] =
{
    { (uint8_t *)"{i\x01" "a[]}", 7 }, /* {"a":[]} */
    { (uint8_t *)"{i\x01" "a[Si\x02" "a2]}", 12 } /* {"a":["a2"]}} */
};

uint8_t _ubjOptArray1[] = "{i\x01" "a[#i\x0ai\x01i\x02i\x03i\x04i\x05i\x06i\x07i\x08i\x09i\x0a}";
size_t _ubjOptArray1Len = 29;
uint8_t _ubjOptArray2[] = "{i\x01" "a[$i#i\x0a\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0a}";
size_t _ubjOptArray2Len = 21;
uint8_t _ubjOptArray3[] = "{i\x01" "a[$I#i\x0a\x01\x01\x01\x02\x01\x03\x01\x04\x01\x05\x01\x06\x01"
                                   "\x07\x01\x08\x01\x09\x01\x0a}";
size_t _ubjOptArray3Len = 31;

bool _SSFUBJsonPrintFn1(uint8_t *js, size_t size, size_t start, size_t *end, void *in)
{
    char *s = (char *)in;

    if (s == NULL) return false;
    if (!SSFUBJsonPrintLabel(js, size, start, &start, "hello")) return false;
    if (!SSFUBJsonPrintString(js, size, start, &start, s)) return false;
    *end = start;
    return true;
}

bool _SSFUBJsonPrintOptArray(uint8_t *js, size_t size, size_t start, size_t *end, void *in)
{
    size_t *alen = (size_t *)in;
    size_t i;

    for (i = 0; i < *alen; i++)
    {
        if (!SSFUBJsonPrintInt(js, size, start, &start, ((int64_t) i) + 1, true,
                               SSF_UBJSON_TYPE_NUMBER_UINT8)) return false;
        *end = start;
    }
    return true;
}

bool _SSFUBJsonPrintFn2(uint8_t *js, size_t size, size_t start, size_t *end, void *in)
{
    size_t *alen = (size_t*)in;

    if (!SSFUBJsonPrintLabel(js, size, start, &start, "a")) return false;
    if (!SSFUBJsonPrintArrayOpt(js, size, start, &start,
        _SSFUBJsonPrintOptArray, alen, SSF_UBJSON_TYPE_NUMBER_UINT8, *alen)) return false;
    *end = start;
    return true;
}

bool _SSFUBJsonPrintFn3(uint8_t *js, size_t size, size_t start, size_t *end, void *in)
{
    size_t *alen = (size_t*)in;

    SSF_ASSERT(alen != NULL);
    if (!SSFUBJsonPrintLabel(js, size, start, &start, "h")) return false;
    if (!SSFUBJsonPrintHex(js, size, start, &start,
                           (uint8_t *)"\x00\x11\x22\x33\x44\x55\x66\x77"
                                      "\x88\x99\xaa\xbb\xcc\xdd\xee\xff",
        16, false)) return false;
        *end = start;
    return true;
}

bool _SSFUBJsonPrintFn4(uint8_t *js, size_t size, size_t start, size_t *end, void *in)
{
    size_t *alen = (size_t*)in;

    SSF_ASSERT(alen != NULL);
    if (!SSFUBJsonPrintLabel(js, size, start, &start, "b")) return false;
    if (!SSFUBJsonPrintBase64(js, size, start, &start,
                              (uint8_t *)"\x00\x11\x22\x33\x44\x55\x66\x77"
                                         "\x88\x99\xaa\xbb\xcc\xdd\xee\xff",
        16)) return false;
        *end = start;
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests that PrintHex and PrintBase64 return false for every buffer too small, also one    */
/* that is full when the encoder would start, and write nothing past it (repo audit JSN-1).      */
/* --------------------------------------------------------------------------------------------- */
static void _SSFUBJsonUTFullBuffer(void)
{
    static uint8_t bin[4] = { 0xdeu, 0xadu, 0xbeu, 0xefu };
    uint8_t buf[32];
    size_t start;
    size_t size;
    size_t need;
    size_t end;
    size_t i;
    uint8_t binLen;
    uint8_t isB64;
    bool isOk;

    for (isB64 = 0; isB64 < 2u; isB64++)
    {
        for (binLen = 0; binLen <= sizeof(bin); binLen++)
        {
            for (start = 0; start < 8u; start++)
            {
                /* Type, length type, length, the text, and room for the encoder's NUL */
                need = start + 4u;
                need += (isB64 != 0) ? (4u * ((binLen + 2u) / 3u)) : (2u * binLen);
                for (size = 0; size <= (need + 1u); size++)
                {
                    memset(buf, 0x7e, sizeof(buf));
                    end = 0;
                    if (isB64 != 0)
                    {
                        isOk = SSFUBJsonPrintBase64(buf, size, start, &end, bin, binLen);
                    }
                    else isOk = SSFUBJsonPrintHex(buf, size, start, &end, bin, binLen, false);
                    SSF_ASSERT(isOk == (size >= need));
                    if (isOk) SSF_ASSERT(end == (need - 1u));
                    for (i = size; i < sizeof(buf); i++) SSF_ASSERT(buf[i] == 0x7e);
                }
            }
        }
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests that only well-formed arrays are accepted (repo audit UBJ-2). Each text is tried   */
/* as the whole message and, except for trailing data, as a member of an object.                 */
/* --------------------------------------------------------------------------------------------- */
static void _SSFUBJsonUTArrays(void)
{
    static const struct { const char *str; size_t len; bool isValid; bool isRootOnly; } cases[] =
    {
        /* Uncounted */
        { "[]", 2, true, false },
        { "[N]", 3, true, false },
        { "[i\x01]", 4, true, false },
        { "[NNi\x01NT" "NN]", 10, true, false },
        { "[[][N]{}]", 9, true, false },
        { "[Q]", 3, false, false },                         /* Not a type */
        { "[S]", 3, false, false },                         /* No length */
        { "[i\x01Q]", 5, false, false },
        { "[i\x01S]", 5, false, false },
        { "[NQ]", 4, false, false },
        { "[[Q]]", 5, false, false },
        { "[}", 2, false, true },
        { "[", 1, false, true },
        { "[N", 2, false, true },
        { "[T", 2, false, true },

        /* Counted: no close */
        { "[#U\x00", 4, true, false },
        { "[#U\x01i\x05", 6, true, false },
        { "[#U\x02TF", 6, true, false },
        { "[#U\x01[]", 6, true, false },
        { "[#U\x02T", 5, false, true },                     /* One too few */
        { "[#U\x01Q", 5, false, false },

        /* Counted, with a type */
        { "[$U#U\x00", 6, true, false },
        { "[$U#U\x02\x01\x02", 8, true, false },
        { "[$T#U\x03", 6, true, false },
        { "[$U#U\x02\x01", 7, false, true },                /* One too few */

        /* No-ops as the type: empty, whatever the count, and with no body */
        { "[$N#U\x00", 6, true, false },
        { "[$N#U\x01", 6, true, false },
        { "[$N#I\x02\x00", 7, true, false },
        { "[$N#U\x01N", 7, false, true },
        { "[$N", 3, false, true },
        /* No other type without elements: unknown markers, containers and closes (R17-05) */
        { "[$x#U\x00", 6, false, false },
        { "[$##U\x00", 6, false, false },
        { "[$$#U\x00", 6, false, false },
        { "[$[#U\x00", 6, false, false },
        { "[${#U\x00", 6, false, false },
        { "[$]#U\x00", 6, false, false },
        { "[$}#U\x00", 6, false, false },
        { "[$S#U\x00", 6, true, false },
        { "[$C#U\x00", 6, true, false },
        { "[$H#U\x00", 6, (SSF_UBJSON_CONFIG_HANDLE_HPN_AS_STRING != 0), false },
        /* Containers as elements, with a marker on each or, as they should be, without (R17-04) */
        { "[$[#U\x01[i\x01]", 10, false, false },
        { "[$[#U\x01i\x01]", 9, false, false },
        { "[${#U\x01{}", 8, false, false },
        { "[${#U\x01}", 7, false, false },

        /* Trailing data */
        { "[]zz", 4, false, true },
        { "[]N", 3, false, true },
        { "[][]", 4, false, true },
        { "[i\x01]]", 5, false, true },
        { "[#U\x01i\x05]", 7, false, true },
        { "[#U\x01i\x05i\x06", 8, false, true },
        { "[$U#U\x01\x01\x02", 8, false, true },
        { "[$T#U\x03T", 7, false, true }
    };
    static const uint8_t pre[] = { '{', 'i', 1, 'a' };
    SSFGPath_t path[SSF_UBJSON_CONFIG_MAX_IN_DEPTH + 1];
    uint8_t *js;
    size_t len;
    size_t i;

    for (i = 0; i < (sizeof(cases) / sizeof(cases[0])); i++)
    {
        /* Exact-size buffers, so that a sanitizer sees a read past the end */
        len = cases[i].len;
        js = (uint8_t *)malloc(len);
        SSF_ASSERT(js != NULL);
        memcpy(js, cases[i].str, len);
        SSF_ASSERT(SSFUBJsonIsValid(js, len) == cases[i].isValid);
        memset(path, 0, sizeof(path));
        SSF_ASSERT(SSFUBJsonGetType(js, len, path) ==
                   (cases[i].isValid ? SSF_UBJSON_TYPE_ARRAY : SSF_UBJSON_TYPE_ERROR));
        free(js);
        if (cases[i].isRootOnly) continue;

        len += sizeof(pre) + 1u;
        js = (uint8_t *)malloc(len);
        SSF_ASSERT(js != NULL);
        memcpy(js, pre, sizeof(pre));
        memcpy(&js[sizeof(pre)], cases[i].str, cases[i].len);
        js[len - 1u] = '}';
        SSF_ASSERT(SSFUBJsonIsValid(js, len) == cases[i].isValid);
        SSF_GPATH_SET_KEY(path[0], "a");
        SSF_ASSERT(SSFUBJsonGetType(js, len, path) ==
                   (cases[i].isValid ? SSF_UBJSON_TYPE_ARRAY : SSF_UBJSON_TYPE_ERROR));
        free(js);
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Tests the input length and depth limits, the length-field and optimized-array header rules,   */
/* and the spare byte SSFUBJsonPrintInt keeps after a value.                                     */
/* --------------------------------------------------------------------------------------------- */
#define _UBJ_UT_VALID(lit) SSFUBJsonIsValid((uint8_t *)(lit), sizeof(lit) - 1u)
static void _SSFUBJsonUTLimits(void)
{
    static uint8_t js[SSF_UBJSON_CONFIG_MAX_IN_LEN + 1u];
    uint8_t buf[8];
    size_t end;
    size_t i;
    size_t n;

    /* An array of no-ops is valid at the input length limit, not one byte past it */
    js[0] = '[';
    memset(&js[1], 'N', sizeof(js) - 2u);
    js[sizeof(js) - 1u] = ']';
    SSF_ASSERT(SSFUBJsonIsValid(js, sizeof(js)) == false);
    js[sizeof(js) - 2u] = ']';
    SSF_ASSERT(SSFUBJsonIsValid(js, sizeof(js) - 1u) == true);

    /* Arrays nest to the depth limit, not one level past it */
    for (n = SSF_UBJSON_CONFIG_MAX_IN_DEPTH; n <= (SSF_UBJSON_CONFIG_MAX_IN_DEPTH + 1u); n++)
    {
        SSF_ASSERT((2u * n) <= sizeof(js));
        for (i = 0; i < n; i++)
        {
            js[i] = '[';
            js[(2u * n) - 1u - i] = ']';
        }
        SSF_ASSERT(SSFUBJsonIsValid(js, 2u * n) == (n == SSF_UBJSON_CONFIG_MAX_IN_DEPTH));
    }

    /* A length is an int8 or uint8 value; a char is not */
    SSF_ASSERT(_UBJ_UT_VALID("{U\x01" "aZ}") == true);
    SSF_ASSERT(_UBJ_UT_VALID("{i\x01" "aZ}") == true);
    SSF_ASSERT(_UBJ_UT_VALID("{C\x01" "aZ}") == false);
    SSF_ASSERT(_UBJ_UT_VALID("[SC\x01" "a]") == false);

    /* An optimized type is never 0, and is always followed by a count */
    SSF_ASSERT(_UBJ_UT_VALID("[#U\x01Z") == true);
    SSF_ASSERT(_UBJ_UT_VALID("[$\x00#U\x01Z") == false);
    SSF_ASSERT(_UBJ_UT_VALID("[$i#U\x01\x05") == true);
    SSF_ASSERT(_UBJ_UT_VALID("[$i\x05]") == false);

    /* Input that ends where a byte is needed is refused without reading past it (exact-size  */
    /* arrays, so the ASan build sees any read past the end)                                  */
    {
        static uint8_t nameLenMissing[] = { '{', 'U' };
        static uint8_t optTypeMissing[] = { '[', '$' };
        static uint8_t one[] = { '[' };

        SSF_ASSERT(SSFUBJsonIsValid(nameLenMissing, sizeof(nameLenMissing)) == false);
        SSF_ASSERT(SSFUBJsonIsValid(optTypeMissing, sizeof(optTypeMissing)) == false);
        SSF_ASSERT(SSFUBJsonIsValid(&one[sizeof(one)], 0) == false);
    }

    /* PrintInt needs a byte to spare after the value: marker and payload alone do not fit */
    SSF_ASSERT(SSFUBJsonPrintInt(buf, 2u, 0, &end, 1, false, SSF_UBJSON_TYPE_ERROR) == false);
    SSF_ASSERT(SSFUBJsonPrintInt(buf, 3u, 0, &end, 1, false, SSF_UBJSON_TYPE_ERROR) == true);
    SSF_ASSERT((end == 2u) && (buf[0] == 'i') && (buf[1] == 1u));
    SSF_ASSERT(SSFUBJsonPrintInt(buf, 1u, 0, &end, 5, true, SSF_UBJSON_TYPE_NUMBER_INT8) ==
               false);
    SSF_ASSERT(SSFUBJsonPrintInt(buf, 2u, 0, &end, 5, true, SSF_UBJSON_TYPE_NUMBER_INT8) ==
               true);
    SSF_ASSERT((end == 1u) && (buf[0] == 5u));
}

/* --------------------------------------------------------------------------------------------- */
/* Tests counted arrays of a type with no payload: every index is found, and none past the end.  */
/* --------------------------------------------------------------------------------------------- */
static void _SSFUBJsonUTNoPayloadArrays(void)
{
    static const struct { uint8_t marker; SSFUBJsonType_t type; } types[] = {
        { 'Z', SSF_UBJSON_TYPE_NULL }, { 'T', SSF_UBJSON_TYPE_TRUE }, { 'F', SSF_UBJSON_TYPE_FALSE }
    };
    static const uint8_t counts[] = { 0u, 1u, 2u, 255u };
    /* The second array is the middle of three elements, so what follows it must be found too */
    uint8_t one[] = { '[', '$', 0u, '#', 'U', 0u };
    uint8_t nested[] = { '[', 'i', 7u, '[', '$', 0u, '#', 'U', 0u, 'i', 9u, ']' };
    SSFGPath_t path[SSF_UBJSON_CONFIG_MAX_IN_DEPTH + 1];
    size_t outer;
    size_t index;
    size_t i;
    size_t j;
    int8_t i8 = 0;

    for (i = 0; i < (sizeof(types) / sizeof(types[0])); i++)
    {
        for (j = 0; j < sizeof(counts); j++)
        {
            one[2] = types[i].marker;
            one[5] = counts[j];
            nested[5] = types[i].marker;
            nested[8] = counts[j];
            SSF_ASSERT(SSFUBJsonIsValid(one, sizeof(one)));
            SSF_ASSERT(SSFUBJsonIsValid(one, sizeof(one) - 1u) == false);
            SSF_ASSERT(SSFUBJsonIsValid(nested, sizeof(nested)));
            SSF_ASSERT(SSFUBJsonIsValid(nested, sizeof(nested) - 1u) == false);
            for (index = 0; index < 258u; index++)
            {
                const SSFUBJsonType_t want = (index < counts[j]) ? types[i].type :
                                                                   SSF_UBJSON_TYPE_ERROR;

                memset(path, 0, sizeof(path));
                SSF_GPATH_SET_INDEX(path[0], &index);
                SSF_ASSERT(SSFUBJsonGetType(one, sizeof(one), path) == want);
                outer = 1u;
                SSF_GPATH_SET_INDEX(path[0], &outer);
                SSF_GPATH_SET_INDEX(path[1], &index);
                SSF_ASSERT(SSFUBJsonGetType(nested, sizeof(nested), path) == want);
            }
            /* A path that goes on past an element finds nothing */
            index = 0;
            memset(path, 0, sizeof(path));
            SSF_GPATH_SET_INDEX(path[0], &index);
            SSF_GPATH_SET_INDEX(path[1], &index);
            SSF_ASSERT(SSFUBJsonGetType(one, sizeof(one), path) == SSF_UBJSON_TYPE_ERROR);

            memset(path, 0, sizeof(path));
            SSF_GPATH_SET_INDEX(path[0], &outer);
            SSF_ASSERT(SSFUBJsonGetType(nested, sizeof(nested), path) == SSF_UBJSON_TYPE_ARRAY);
            outer = 2u;
            SSF_ASSERT(SSFUBJsonGetInt8(nested, sizeof(nested), path, &i8));
            SSF_ASSERT(i8 == 9);
        }
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Writes a length of the type at marker to js; returns the bytes written.                       */
/* --------------------------------------------------------------------------------------------- */
static size_t _SSFUBJsonUTPutLen(uint8_t *js, uint8_t marker, uint32_t len)
{
    size_t size = 1u;
    size_t i;

    if (marker == 'I') size = 2u;
    if (marker == 'l') size = 4u;
    if (marker == 'L') size = 8u;
    memset(js, 0, size + 1u);
    js[0] = marker;
    for (i = 0; (i < size) && (i < sizeof(len)); i++) js[size - i] = (uint8_t)(len >> (8u * i));
    return size + 1u;
}

/* --------------------------------------------------------------------------------------------- */
/* Tests string, name and count lengths: every integer type, no negative, no no-op before them.  */
/* --------------------------------------------------------------------------------------------- */
static void _SSFUBJsonUTLengths(void)
{
    static const struct { uint8_t marker; uint32_t max; } types[] = {
        { 'i', 127u }, { 'U', 255u }, { 'I', 1000u }, { 'l', 1000u }, { 'L', 1000u }
    };
    static const uint32_t lens[] = { 0u, 1u, 127u, 128u, 255u, 256u, 1000u };
    static uint8_t js[SSF_UBJSON_CONFIG_MAX_IN_LEN];
    static uint8_t bad[SSF_UBJSON_CONFIG_MAX_IN_LEN];
    static char str[1001];
    SSFGPath_t path[SSF_UBJSON_CONFIG_MAX_IN_DEPTH + 1];
    uint8_t *bin;
    size_t binLen;
    size_t strLen;
    size_t lenAt;
    size_t dataAt;
    size_t n;
    size_t i;
    size_t j;

    for (i = 0; i < (sizeof(types) / sizeof(types[0])); i++)
    {
        for (j = 0; (j < (sizeof(lens) / sizeof(lens[0]))) && (lens[j] <= types[i].max); j++)
        {
            /* {"a":"zz..."}, both lengths of this type */
            n = 0;
            js[n++] = '{';
            n += _SSFUBJsonUTPutLen(&js[n], types[i].marker, 1u);
            js[n++] = 'a';
            js[n++] = 'S';
            n += _SSFUBJsonUTPutLen(&js[n], types[i].marker, lens[j]);
            memset(&js[n], 'z', lens[j]);
            n += lens[j];
            js[n++] = '}';
            memset(path, 0, sizeof(path));
            SSF_GPATH_SET_KEY(path[0], "a");
            SSF_ASSERT(SSFUBJsonIsValid(js, n));
            SSF_ASSERT(SSFUBJsonIsValid(js, n - 1u) == false);
            SSF_ASSERT(SSFUBJsonGetString(js, n, path, str, (size_t)lens[j] + 1u, &strLen));
            SSF_ASSERT((strLen == lens[j]) && (strlen(str) == strLen));

            /* [$U#<count>, at the top level and as an element */
            n = 0;
            js[n++] = '[';
            js[n++] = '[';
            js[n++] = '$';
            js[n++] = 'U';
            js[n++] = '#';
            lenAt = n;
            n += _SSFUBJsonUTPutLen(&js[n], types[i].marker, lens[j]);
            dataAt = n;
            memset(&js[n], 7, lens[j]);
            n += lens[j];
            memset(path, 0, sizeof(path));
            SSF_ASSERT(SSFUBJsonGetByteArrayPtr(&js[1], n - 1u, path, &bin, &binLen));
            SSF_ASSERT((binLen == lens[j]) && (bin == &js[dataAt]));
            js[n++] = ']';
            strLen = 0;
            SSF_GPATH_SET_INDEX(path[0], &strLen);
            SSF_ASSERT(SSFUBJsonGetByteArrayPtr(js, n, path, &bin, &binLen));
            SSF_ASSERT((binLen == lens[j]) && (bin == &js[dataAt]));

            /* A no-op before the count is malformed */
            memcpy(bad, js, lenAt);
            bad[lenAt] = 'N';
            memcpy(&bad[lenAt + 1u], &js[lenAt], n - lenAt);
            SSF_ASSERT(SSFUBJsonIsValid(bad, n + 1u) == false);

            /* So is a negative one, though the data an unsigned count asks for is there */
            if (types[i].marker != 'U')
            {
                js[lenAt + 1u] |= 0x80u;
                memset(&js[n - 1u], 7, 200u);
                js[lenAt + 1u + 128u + lens[j] + 1u] = ']';
                SSF_ASSERT(SSFUBJsonIsValid(js, n) == false);
                SSF_ASSERT(SSFUBJsonIsValid(js, lenAt + 1u + 128u + lens[j] + 2u) == false);
            }
        }
    }

    /* An array of no-ops has no element at any index, and what follows it is found */
    {
        static const uint8_t noops[] = { '[', '[', '$', 'N', '#', 'I', 2u, 0u, 'i', 7u, ']' };
        size_t inner = 0;
        int8_t i8 = 0;

        memset(path, 0, sizeof(path));
        SSF_GPATH_SET_INDEX(path[0], &i);
        i = 0;
        SSF_ASSERT(SSFUBJsonGetType((uint8_t *)noops, sizeof(noops), path) ==
                   SSF_UBJSON_TYPE_ARRAY);
        SSF_GPATH_SET_INDEX(path[1], &inner);
        for (inner = 0; inner < 513u; inner++)
        {
            SSF_ASSERT(SSFUBJsonGetType((uint8_t *)noops, sizeof(noops), path) ==
                       SSF_UBJSON_TYPE_ERROR);
        }
        i = 1u;
        memset(&path[1], 0, sizeof(path[1]));
        SSF_ASSERT(SSFUBJsonGetInt8((uint8_t *)noops, sizeof(noops), path, &i8));
        SSF_ASSERT(i8 == 7);
    }

    /* Nor may no-ops come before a string's or a name's length */
    {
        static const uint8_t noopStr[] = { '[', 'S', 'N', 'i', 1u, 'a', ']' };
        static const uint8_t noopName[] = { '{', 'N', 'i', 1u, 'a', 'Z', '}' };
        static const uint8_t noopCut[] = { '[', 'S', 'N' };
        static const uint8_t floatLen[] = { '[', 'S', 'd', 0u, 0u, 0u, 0u, ']' };
        static const uint8_t cutLen[] = { '[', 'S', 'l', 0u, 0u, 0u };

        SSF_ASSERT(SSFUBJsonIsValid((uint8_t *)noopStr, sizeof(noopStr)) == false);
        SSF_ASSERT(SSFUBJsonIsValid((uint8_t *)noopCut, sizeof(noopCut)) == false);
        SSF_ASSERT(SSFUBJsonIsValid((uint8_t *)floatLen, sizeof(floatLen)) == false);
        SSF_ASSERT(SSFUBJsonIsValid((uint8_t *)cutLen, sizeof(cutLen)) == false);
        /* Before a member they are allowed */
        SSF_ASSERT(SSFUBJsonIsValid((uint8_t *)noopName, sizeof(noopName)));
    }

    /* A count needs no data when the type has none, so only the limit bounds it */
    for (i = 2u; i < (sizeof(types) / sizeof(types[0])); i++)
    {
        memcpy(js, "[$Z#", 4u);
        n = 4u + _SSFUBJsonUTPutLen(&js[4], types[i].marker, SSF_UBJSON_CONFIG_MAX_IN_LEN);
        SSF_ASSERT(SSFUBJsonIsValid(js, n));
        n = 4u + _SSFUBJsonUTPutLen(&js[4], types[i].marker, SSF_UBJSON_CONFIG_MAX_IN_LEN + 1u);
        SSF_ASSERT(SSFUBJsonIsValid(js, n) == false);
        memset(&js[5], 0xFF, n - 5u);
        js[5] = 0x7Fu;
        SSF_ASSERT(SSFUBJsonIsValid(js, n) == false);
    }
}

/* --------------------------------------------------------------------------------------------- */
/* ssfubjson unit test.                                                                          */
/* --------------------------------------------------------------------------------------------- */
void SSFUBJsonUnitTest(void)
{
    uint16_t i;
    uint16_t j;
    SSFGPath_t path[SSF_UBJSON_CONFIG_MAX_IN_DEPTH + 1];
    size_t aidx1;
    char outStr[128];
    size_t outStrLen;
    float outFloat;
    double outDouble;
    int8_t outI8;
    uint8_t outU8;
    int16_t outI16;
    uint16_t outU16;
    int32_t outI32;
    uint32_t outU32;
    int64_t outI64;
    uint64_t outU64;
    uint8_t jsOut[128];
    size_t jsOutStart;
    size_t jsOutEnd;
    size_t alen;
    uint8_t *outPtr;
    size_t outPtrLen;

    /* ---- AUDIT UBJSON-1: 64-bit integers are encoded without signed shift overflow ---- */
    /* Int64 values with a low byte >= 0x80 must byte-swap without signed overflow (UBSan) */
    {
        static const int64_t vals[] = { -2147483649ll, INT64_MIN + 255, INT64_MAX, INT64_MIN };
        static const uint8_t enc0[] = { 'L', 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0x7Fu, 0xFFu, 0xFFu,
                                        0xFFu };
        uint8_t buf[16];
        size_t bufEnd;
        uint32_t k;
        int64_t back;
        size_t i0 = 0u;

        for (k = 0u; k < (uint32_t)(sizeof(vals) / sizeof(vals[0])); k++)
        {
            /* [ L <8 bytes> ] then read element 0 back */
            buf[0] = '[';
            SSF_ASSERT(SSFUBJsonPrintInt(buf, sizeof(buf), 1u, &bufEnd, vals[k], false,
                                         SSF_UBJSON_TYPE_ERROR) == true);
            SSF_ASSERT((bufEnd == 10u) && (buf[1] == 'L'));
            if (k == 0u) { SSF_ASSERT(memcmp(&buf[1], enc0, sizeof(enc0)) == 0); }
            buf[bufEnd] = ']';
            memset(path, 0, sizeof(path));
            SSF_GPATH_SET_INDEX(path[0], &i0);
            back = 0;
            SSF_ASSERT(SSFUBJsonGetInt64(buf, bufEnd + 1u, path, &back) == true);
            SSF_ASSERT(back == vals[k]);
        }
        memset(path, 0, sizeof(path));
    }

    /* ---- AUDIT UBJSON-2: a path only matches a document of its shape; first key wins ---- */
    /* Typed path entries: no key-as-index reads, misses report nothing, first duplicate wins */
    {
        static uint8_t jsSib[] = { '[', '[', 'i', 7, ']', '{', 'i', 3, 'h', 'e', 'x', 'i', 5, '}',
                                   ']' };
        static uint8_t jsSkip[] = { '{', 'i', 1, 'x', '[', 'i', 1, ']', 'i', 1, 'a', '{', 'i', 3,
                                    'h', 'e', 'x', 'i', 5, '}', '}' };
        static uint8_t jsKeyArr[] = { '{', 'i', 1, 'a', '[', 'i', 1, 'i', 2, ']', '}' };
        static uint8_t jsIdxObj[] = { '{', 'i', 1, 'a', '{', 'i', 0, 'i', 1, '}', '}' };
        static uint8_t jsStr[] = { '{', 'i', 1, 'a', 'S', 'i', 1, 's', '}' };
        static uint8_t jsObjMiss[] = { '{', 'i', 1, 'a', '{', 'i', 1, 'c', 'i', 1, '}', '}' };
        static uint8_t jsEmpty[] = { '{', 'i', 1, 'a', '{', '}', '}' };
        static uint8_t jsElemMiss[] = { '[', '{', 'i', 1, 'b', 'i', 1, '}', ']' };
        static uint8_t jsDup[] = { '{', 'i', 1, 'a', 'S', 'i', 1, '1', 'i', 1, 'a', 'S', 'i', 1,
                                   '2', '}' };
        static uint8_t jsDupLater[] = { '{', 'i', 1, 'x', 'i', 0, 'i', 1, 'a', 'S', 'i', 1, '1',
                                        'i', 1, 'y', 'i', 0, 'i', 1, 'a', 'S', 'i', 1, '2', '}' };
        static uint8_t jsCfg[256];
        static const char keyA[8] = "a";
        char key[4];
        char sOut[4];
        size_t sLen;
        size_t i0 = 0u;
        size_t i1 = 1u;
        size_t q = 0u;
        uint32_t k;
        int8_t i8 = 0;

        /* The key lives in a 4-byte buffer, as a caller's would */
        memcpy(key, "hex", sizeof(key));

        /* Array sibling and skipped member: the lookup works and never reads the key as index */
        memset(path, 0, sizeof(path));
        SSF_GPATH_SET_INDEX(path[0], &i1);
        SSF_GPATH_SET_KEY(path[1], key);
        SSF_ASSERT(SSFUBJsonGetInt8(jsSib, sizeof(jsSib), path, &i8) == true);
        SSF_ASSERT(i8 == 5);
        SSF_GPATH_SET_KEY(path[0], "a");
        SSF_ASSERT(SSFUBJsonGetInt8(jsSkip, sizeof(jsSkip), path, &i8) == true);
        SSF_ASSERT(i8 == 5);

        /* A key where the document has an array, and an index where it has an object */
        SSF_ASSERT(SSFUBJsonGetType(jsKeyArr, sizeof(jsKeyArr), path) ==
                   SSF_UBJSON_TYPE_ERROR);
        SSF_GPATH_SET_INDEX(path[1], &i0);
        SSF_ASSERT(SSFUBJsonGetType(jsIdxObj, sizeof(jsIdxObj), path) ==
                   SSF_UBJSON_TYPE_ERROR);

        /* A key whose bytes happen to read as index 97 does not select element 97 */
        jsCfg[q++] = '{'; jsCfg[q++] = 'i'; jsCfg[q++] = 3;
        memcpy(&jsCfg[q], "cfg", 3u);
        q += 3u;
        jsCfg[q++] = '[';
        for (k = 0u; k < 100u; k++) { jsCfg[q++] = 'i'; jsCfg[q++] = (uint8_t)k; }
        jsCfg[q++] = ']'; jsCfg[q++] = '}';
        memset(path, 0, sizeof(path));
        SSF_GPATH_SET_KEY(path[0], "cfg");
        SSF_GPATH_SET_KEY(path[1], keyA);
        SSF_ASSERT(SSFUBJsonGetType(jsCfg, q, path) == SSF_UBJSON_TYPE_ERROR);

        /* A path past a scalar, past an object without the key, or into an empty object */
        memset(path, 0, sizeof(path));
        SSF_GPATH_SET_KEY(path[0], "a");
        SSF_ASSERT(SSFUBJsonGetType(jsStr, sizeof(jsStr), path) ==
                   SSF_UBJSON_TYPE_STRING);
        SSF_ASSERT(SSFUBJsonGetType(jsEmpty, sizeof(jsEmpty), path) ==
                   SSF_UBJSON_TYPE_OBJECT);
        SSF_GPATH_SET_KEY(path[1], "b");
        SSF_ASSERT(SSFUBJsonGetType(jsStr, sizeof(jsStr), path) ==
                   SSF_UBJSON_TYPE_ERROR);
        SSF_ASSERT(SSFUBJsonGetString(jsStr, sizeof(jsStr), path, sOut, sizeof(sOut),
                                      &sLen) == false);
        SSF_ASSERT(SSFUBJsonGetType(jsObjMiss, sizeof(jsObjMiss), path) ==
                   SSF_UBJSON_TYPE_ERROR);
        SSF_ASSERT(SSFUBJsonGetType(jsEmpty, sizeof(jsEmpty), path) ==
                   SSF_UBJSON_TYPE_ERROR);

        /* A miss inside an array element is not found */
        memset(path, 0, sizeof(path));
        SSF_GPATH_SET_INDEX(path[0], &i0);
        SSF_GPATH_SET_KEY(path[1], "zz");
        SSF_ASSERT(SSFUBJsonGetType(jsElemMiss, sizeof(jsElemMiss), path) ==
                   SSF_UBJSON_TYPE_ERROR);
        SSF_GPATH_SET_KEY(path[1], "b");
        SSF_ASSERT(SSFUBJsonGetInt8(jsElemMiss, sizeof(jsElemMiss), path, &i8) ==
                   true);
        SSF_ASSERT(i8 == 1);

        /* Only the first occurrence of a duplicate key matches, wherever it is */
        memset(path, 0, sizeof(path));
        SSF_GPATH_SET_KEY(path[0], "a");
        SSF_ASSERT(SSFUBJsonGetString(jsDup, sizeof(jsDup), path, sOut, sizeof(sOut),
                                      &sLen) == true);
        SSF_ASSERT((sLen == 1u) && (sOut[0] == '1'));
        SSF_ASSERT(SSFUBJsonGetString(jsDupLater, sizeof(jsDupLater), path, sOut,
                                      sizeof(sOut), &sLen) == true);
        SSF_ASSERT((sLen == 1u) && (sOut[0] == '1'));
        SSF_ASSERT(SSFUBJsonIsValid(jsDup, sizeof(jsDup)) == true);

        /* Typed entries: a key needs a name, an index a variable, and the kind must be known */
        memset(path, 0, sizeof(path));
        SSF_GPATH_SET_KEY(path[0], NULL);
        SSF_ASSERT_TEST(SSFUBJsonGetType(jsStr, sizeof(jsStr), path));
        SSF_GPATH_SET_INDEX(path[0], NULL);
        SSF_ASSERT_TEST(SSFUBJsonGetType(jsSib, sizeof(jsSib), path));
        path[0].kind = SSF_GPATH_MAX;
        SSF_ASSERT_TEST(SSFUBJsonGetType(jsSib, sizeof(jsSib), path));
        memset(path, 0, sizeof(path));
    }

    /* (Hardening) Containers ending at the buffer end, and empty buffers, never over-read */
    {
        /* [ # U 0 : count, no data; a valid empty array, as a counted one has no close */
        uint8_t poc1[] = { 0x5Bu, 0x23u, 0x55u, 0x00u };
        /* { i1 'k' U 0 : no close */
        uint8_t poc2[] = { 0x7Bu, 0x69u, 0x01u, 0x6Bu, 0x55u, 0x00u };
        uint8_t oneByte[1] = { 0x00u };
        /* [ $ 0x00 i 5 : optimized type 0 is invalid; last element ends at the buffer end */
        uint8_t poc3[] = { 0x5Bu, 0x24u, 0x00u, 0x69u, 0x05u };

        SSF_ASSERT(SSFUBJsonIsValid(poc1, sizeof(poc1)));
        SSF_ASSERT(SSFUBJsonIsValid(poc2, sizeof(poc2)) == false);
        SSF_ASSERT(SSFUBJsonIsValid(poc3, sizeof(poc3)) == false);
        SSF_ASSERT(SSFUBJsonIsValid(oneByte, 0) == false);
    }

    /* Test interface assertions */
    SSF_ASSERT_TEST(SSFUBJsonIsValid(NULL, 1));
    memset(path, 0, sizeof(path));
    SSF_ASSERT_TEST(SSFUBJsonGetType(NULL, 1, NULL));
    SSF_GPATH_SET_KEY(path[SSF_UBJSON_CONFIG_MAX_IN_DEPTH], "bad");
    SSF_ASSERT_TEST(SSFUBJsonGetType(NULL, 1, path));
    SSF_GPATH_SET_END(path[SSF_UBJSON_CONFIG_MAX_IN_DEPTH]);
    SSF_ASSERT_TEST(SSFUBJsonGetString(NULL, 1, path, outStr, sizeof(outStr), &outStrLen));
    SSF_ASSERT_TEST(SSFUBJsonGetString((uint8_t *)"{}", 1, NULL, outStr, sizeof(outStr),
                                       &outStrLen));
    SSF_GPATH_SET_KEY(path[SSF_UBJSON_CONFIG_MAX_IN_DEPTH], "bad");
    SSF_ASSERT_TEST(SSFUBJsonGetString((uint8_t *)"{}", 1, path, outStr, sizeof(outStr),
                                       &outStrLen));
    SSF_GPATH_SET_END(path[SSF_UBJSON_CONFIG_MAX_IN_DEPTH]);
    SSF_ASSERT_TEST(SSFUBJsonGetString((uint8_t *)"{}", 1, path, NULL, sizeof(outStr), &outStrLen));
    SSF_ASSERT_TEST(SSFUBJsonGetHex(NULL, 1, path, jsOut, sizeof(jsOut), &outStrLen, false));
    SSF_ASSERT_TEST(SSFUBJsonGetHex((uint8_t *)"{}", 1, NULL, jsOut, sizeof(jsOut), &outStrLen,
                                    false));
    SSF_GPATH_SET_KEY(path[SSF_UBJSON_CONFIG_MAX_IN_DEPTH], "bad");
    SSF_ASSERT_TEST(SSFUBJsonGetHex((uint8_t *)"{}", 1, path, jsOut, sizeof(jsOut), &outStrLen,
                                    false));
    SSF_GPATH_SET_END(path[SSF_UBJSON_CONFIG_MAX_IN_DEPTH]);
    SSF_ASSERT_TEST(SSFUBJsonGetHex((uint8_t *)"{}", 1, path, NULL, sizeof(jsOut), &outStrLen,
                                    false));
    SSF_ASSERT_TEST(SSFUBJsonGetHex((uint8_t *)"{}", 1, path, jsOut, sizeof(jsOut), NULL, false));
    SSF_ASSERT_TEST(SSFUBJsonGetBase64(NULL, 1, path, jsOut, sizeof(jsOut), &outStrLen));
    SSF_ASSERT_TEST(SSFUBJsonGetBase64((uint8_t *)"{}", 1, NULL, jsOut, sizeof(jsOut), &outStrLen));
    SSF_GPATH_SET_KEY(path[SSF_UBJSON_CONFIG_MAX_IN_DEPTH], "bad");
    SSF_ASSERT_TEST(SSFUBJsonGetBase64((uint8_t *)"{}", 1, path, jsOut, sizeof(jsOut), &outStrLen));
    SSF_GPATH_SET_END(path[SSF_UBJSON_CONFIG_MAX_IN_DEPTH]);
    SSF_ASSERT_TEST(SSFUBJsonGetBase64((uint8_t *)"{}", 1, path, NULL, sizeof(jsOut), &outStrLen));
    SSF_ASSERT_TEST(SSFUBJsonGetFloat(NULL, 1, path, &outFloat));
    SSF_ASSERT_TEST(SSFUBJsonGetFloat((uint8_t *)"{}", 1, NULL, &outFloat));
    SSF_GPATH_SET_KEY(path[SSF_UBJSON_CONFIG_MAX_IN_DEPTH], "bad");
    SSF_ASSERT_TEST(SSFUBJsonGetFloat((uint8_t *)"{}", 1, path, &outFloat));
    SSF_GPATH_SET_END(path[SSF_UBJSON_CONFIG_MAX_IN_DEPTH]);
    SSF_ASSERT_TEST(SSFUBJsonGetFloat((uint8_t *)"{}", 1, path, NULL));
    SSF_ASSERT_TEST(SSFUBJsonGetDouble(NULL, 1, path, &outDouble));
    SSF_ASSERT_TEST(SSFUBJsonGetDouble((uint8_t *)"{}", 1, NULL, &outDouble));
    SSF_GPATH_SET_KEY(path[SSF_UBJSON_CONFIG_MAX_IN_DEPTH], "bad");
    SSF_ASSERT_TEST(SSFUBJsonGetDouble((uint8_t *)"{}", 1, path, &outDouble));
    SSF_GPATH_SET_END(path[SSF_UBJSON_CONFIG_MAX_IN_DEPTH]);
    SSF_ASSERT_TEST(SSFUBJsonGetDouble((uint8_t *)"{}", 1, path, NULL));
    SSF_ASSERT_TEST(SSFUBJsonGetInt(NULL, 1, path, &outU8, 1, false));
    SSF_ASSERT_TEST(SSFUBJsonGetInt((uint8_t *)"{}", 1, NULL, &outU8, 1, false));
    SSF_GPATH_SET_KEY(path[SSF_UBJSON_CONFIG_MAX_IN_DEPTH], "bad");
    SSF_ASSERT_TEST(SSFUBJsonGetInt((uint8_t *)"{}", 1, path, &outU8, 1, false));
    SSF_GPATH_SET_END(path[SSF_UBJSON_CONFIG_MAX_IN_DEPTH]);
    SSF_ASSERT_TEST(SSFUBJsonGetInt((uint8_t *)"{}", 1, path, NULL, 1, false));
    SSF_ASSERT_TEST(SSFUBJsonGetInt((uint8_t *)"{}", 1, path, &outU8, 0, false));
    SSF_ASSERT_TEST(SSFUBJsonGetInt((uint8_t *)"{}", 1, path, &outU8, 3, false));
    SSF_ASSERT_TEST(SSFUBJsonGetInt((uint8_t *)"{}", 1, path, &outU8, 5, false));
    SSF_ASSERT_TEST(SSFUBJsonGetInt((uint8_t *)"{}", 1, path, &outU8, 6, false));
    SSF_ASSERT_TEST(SSFUBJsonGetInt((uint8_t *)"{}", 1, path, &outU8, 7, false));
    SSF_ASSERT_TEST(SSFUBJsonGetInt((uint8_t *)"{}", 1, path, &outU8, 9, false));
    SSF_ASSERT_TEST(SSFUBJsonPrintChar(NULL, 1, jsOutStart, &jsOutEnd, 'c'));
    SSF_ASSERT_TEST(SSFUBJsonPrintChar(jsOut, 1, jsOutStart, NULL, 'c'));
    SSF_ASSERT_TEST(SSFUBJsonPrintLabel(NULL, sizeof(jsOut), jsOutStart, &jsOutEnd, "label"));
    SSF_ASSERT_TEST(SSFUBJsonPrintLabel(jsOut, sizeof(jsOut), jsOutStart, NULL, "label"));
    SSF_ASSERT_TEST(SSFUBJsonPrintLabel(jsOut, sizeof(jsOut), jsOutStart, &jsOutEnd, NULL));
    SSF_ASSERT_TEST(SSFUBJsonPrint(NULL, 1, jsOutStart, &jsOutEnd, _SSFUBJsonPrintFn1, NULL, NULL));
    SSF_ASSERT_TEST(SSFUBJsonPrint(jsOut, 1, jsOutStart, NULL, _SSFUBJsonPrintFn1, NULL, NULL));
    SSF_ASSERT_TEST(SSFUBJsonPrintArrayOpt(NULL, sizeof(jsOut), jsOutStart, &jsOutEnd,
                                           _SSFUBJsonPrintFn1, NULL,
                                           SSF_UBJSON_TYPE_NUMBER_INT8, 1));
    SSF_ASSERT_TEST(SSFUBJsonPrintArrayOpt(jsOut, sizeof(jsOut), jsOutStart, NULL,
                                           _SSFUBJsonPrintFn1, NULL,
                                           SSF_UBJSON_TYPE_NUMBER_INT8, 1));
    SSF_ASSERT_TEST(SSFUBJsonPrintArrayOpt(jsOut, sizeof(jsOut), jsOutStart, &jsOutEnd,
                                           _SSFUBJsonPrintFn1, NULL,
                                           SSF_UBJSON_TYPE_NUMBER_FLOAT32, 1));
    SSF_ASSERT_TEST(SSFUBJsonPrintArrayOpt(jsOut, sizeof(jsOut), jsOutStart, &jsOutEnd,
                                           _SSFUBJsonPrintFn1, NULL,
                                           SSF_UBJSON_TYPE_NUMBER_INT8, 256));
    SSF_ASSERT_TEST(SSFUBJsonPrintString(NULL, sizeof(jsOut), jsOutStart, &jsOutEnd, "str"));
    SSF_ASSERT_TEST(SSFUBJsonPrintString(jsOut, sizeof(jsOut), jsOutStart, NULL, "str"));
    SSF_ASSERT_TEST(SSFUBJsonPrintString(jsOut, sizeof(jsOut), jsOutStart, &jsOutEnd, NULL));
    SSF_ASSERT_TEST(SSFUBJsonPrintHex(NULL, sizeof(jsOut), jsOutStart, &jsOutEnd, (uint8_t *)"x", 1,
                                      false));
    SSF_ASSERT_TEST(SSFUBJsonPrintHex(jsOut, sizeof(jsOut), jsOutStart, NULL, (uint8_t *)"x", 1,
                                      false));
    SSF_ASSERT_TEST(SSFUBJsonPrintHex(jsOut, sizeof(jsOut), jsOutStart, &jsOutEnd, NULL, 1, false));
    SSF_ASSERT_TEST(SSFUBJsonPrintHex(jsOut, sizeof(jsOut), jsOutStart, &jsOutEnd, (uint8_t *)"x",
                                      128, false));
    SSF_ASSERT_TEST(SSFUBJsonPrintBase64(NULL, sizeof(jsOut), jsOutStart, &jsOutEnd, (uint8_t *)"x",
                                         1));
    SSF_ASSERT_TEST(SSFUBJsonPrintBase64(jsOut, sizeof(jsOut), jsOutStart, NULL, (uint8_t *)"x",
                                         1));
    SSF_ASSERT_TEST(SSFUBJsonPrintBase64(jsOut, sizeof(jsOut), jsOutStart, &jsOutEnd, NULL, 1));
    SSF_ASSERT_TEST(SSFUBJsonPrintBase64(jsOut, sizeof(jsOut), jsOutStart, &jsOutEnd,
                                         (uint8_t *)"x", 190));
    SSF_ASSERT_TEST(SSFUBJsonPrintInt(NULL, sizeof(jsOut), jsOutStart, &jsOutEnd, 1, false, 0));
    SSF_ASSERT_TEST(SSFUBJsonPrintInt(jsOut, sizeof(jsOut), jsOutStart, NULL, 1, false, 0));
    SSF_ASSERT_TEST(SSFUBJsonPrintInt(jsOut, sizeof(jsOut), jsOutStart, &jsOutEnd, 1, false,
                                      SSF_UBJSON_TYPE_STRING));
    SSF_ASSERT_TEST(SSFUBJsonPrintInt(jsOut, sizeof(jsOut), jsOutStart, &jsOutEnd, 1, true,
                                      SSF_UBJSON_TYPE_STRING));
    SSF_ASSERT_TEST(SSFUBJsonPrintInt(jsOut, sizeof(jsOut), jsOutStart, &jsOutEnd, 1, true,
                                      SSF_UBJSON_TYPE_NUMBER_FLOAT32));
    SSF_ASSERT_TEST(SSFUBJsonPrintFloat(NULL, sizeof(jsOut), jsOutStart, &jsOutEnd, 1.0));
    SSF_ASSERT_TEST(SSFUBJsonPrintFloat(jsOut, sizeof(jsOut), jsOutStart, NULL, 1.0));
    SSF_ASSERT_TEST(SSFUBJsonPrintDouble(NULL, sizeof(jsOut), jsOutStart, &jsOutEnd, 1.0));
    SSF_ASSERT_TEST(SSFUBJsonPrintDouble(jsOut, sizeof(jsOut), jsOutStart, NULL, 1.0));

    /* Parse opt integer arrays */
    memset(path, 0, sizeof(path));
    SSF_GPATH_SET_KEY(path[0], "a");
    SSF_GPATH_SET_INDEX(path[1], &aidx1);
    for (aidx1 = 0;; aidx1++)
    {
        if (SSFUBJsonGetInt8(_ubjOptArray1, _ubjOptArray1Len, path, &outI8) == false) break;
        SSF_ASSERT(outI8 == (int8_t) (aidx1 + 1));
    }
    SSF_ASSERT(aidx1 == 10);

    memset(path, 0, sizeof(path));
    SSF_GPATH_SET_KEY(path[0], "a");
    SSF_GPATH_SET_INDEX(path[1], &aidx1);
    for (aidx1 = 0;; aidx1++)
    {
        if (SSFUBJsonGetInt8(_ubjOptArray2, _ubjOptArray2Len, path, &outI8) == false) break;
        SSF_ASSERT(outI8 == (int8_t) (aidx1 + 1));
    }
    SSF_ASSERT(aidx1 == 10);

    SSF_GPATH_SET_END(path[1]);
    SSF_ASSERT(SSFUBJsonGetByteArrayPtr(_ubjOptArray2, _ubjOptArray2Len, path, &outPtr,
                                        &outPtrLen));
    SSF_ASSERT(outPtrLen == 10);
    SSF_ASSERT(memcmp(outPtr, "\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0a", outPtrLen) == 0);
    SSF_ASSERT(SSFUBJsonGetByteArrayPtr((uint8_t *)"{i\x01" "a[$i#i\x00}", 11, path, &outPtr,
                                        &outPtrLen));
    SSF_ASSERT(outPtrLen == 0);
    SSF_ASSERT(SSFUBJsonGetByteArrayPtr((uint8_t *)"{i\x01" "a[$i#i\x01]}", 12, path, &outPtr,
                                        &outPtrLen));
    SSF_ASSERT(outPtrLen == 1);
    SSF_ASSERT(*outPtr == ']');

    memset(path, 0, sizeof(path));
    SSF_GPATH_SET_KEY(path[0], "a");
    SSF_GPATH_SET_INDEX(path[1], &aidx1);
    for (aidx1 = 0;; aidx1++)
    {
        if (SSFUBJsonGetInt16(_ubjOptArray3, _ubjOptArray3Len, path, &outI16) == false) break;
        SSF_ASSERT(outI16 == (int16_t)((aidx1 + 1) + 256));
    }
    SSF_ASSERT(aidx1 == 10);

    memset(path, 0, sizeof(path));
    SSF_GPATH_SET_KEY(path[0], "n");

    /* SSFUBJsonGetInt8() */
    SSF_ASSERT(SSFUBJsonGetInt8((uint8_t *)"{i\x01ni\x01}", 7, path, &outI8));
    SSF_ASSERT(outI8 == 1l);
    SSF_ASSERT(SSFUBJsonGetInt8((uint8_t *)"{i\x01ni\x7f}", 7, path, &outI8));
    SSF_ASSERT(outI8 == 127l);
    SSF_ASSERT(SSFUBJsonGetInt8((uint8_t *)"{i\x01ni\x80}", 7, path, &outI8));
    SSF_ASSERT(outI8 == -128l);
    SSF_ASSERT(SSFUBJsonGetInt8((uint8_t *)"{i\x01ni\xff}", 7, path, &outI8));
    SSF_ASSERT(outI8 == -1l);
    SSF_ASSERT(SSFUBJsonGetInt8((uint8_t *)"{i\x01nU\x01}", 7, path, &outI8));
    SSF_ASSERT(outI8 == 1l);
    SSF_ASSERT(SSFUBJsonGetInt8((uint8_t *)"{i\x01nU\x7f}", 7, path, &outI8));
    SSF_ASSERT(outI8 == 127l);
    SSF_ASSERT(false == SSFUBJsonGetInt8((uint8_t *)"{i\x01nU\x80}", 7, path, &outI8));
    /* SSF_ASSERT(outI8 == -128l); */
    SSF_ASSERT(false == SSFUBJsonGetInt8((uint8_t *)"{i\x01nU\xff}", 7, path, &outI8));
    /* SSF_ASSERT(outI8 == -1l); */
    SSF_ASSERT(SSFUBJsonGetInt8((uint8_t *)"{i\x01nI\x00\x01}", 8, path, &outI8));
    SSF_ASSERT(outI8 == 1l);
    SSF_ASSERT(SSFUBJsonGetInt8((uint8_t *)"{i\x01nI\x00\x7f}", 8, path, &outI8));
    SSF_ASSERT(outI8 == 127l);
    SSF_ASSERT(SSFUBJsonGetInt8((uint8_t *)"{i\x01nI\x00\x80}", 8, path, &outI8) == false);
    SSF_ASSERT(SSFUBJsonGetInt8((uint8_t *)"{i\x01nI\xff\x7f}", 8, path, &outI8) == false);
    SSF_ASSERT(SSFUBJsonGetInt8((uint8_t *)"{i\x01nI\xff\x80}", 8, path, &outI8));
    SSF_ASSERT(outI8 == -128l);
    SSF_ASSERT(SSFUBJsonGetInt8((uint8_t *)"{i\x01nI\xff\xff}", 8, path, &outI8));
    SSF_ASSERT(outI8 == -1l);
    SSF_ASSERT(SSFUBJsonGetInt8((uint8_t *)"{i\x01nl\x00\x00\x00\x01}", 10, path, &outI8));
    SSF_ASSERT(outI8 == 1l);
    SSF_ASSERT(SSFUBJsonGetInt8((uint8_t *)"{i\x01nl\x00\x00\x00\x7f}", 10, path, &outI8));
    SSF_ASSERT(outI8 == 127l);
    SSF_ASSERT(SSFUBJsonGetInt8((uint8_t *)"{i\x01nl\x00\x00\x00\x80}", 10, path, &outI8) == false);
    SSF_ASSERT(SSFUBJsonGetInt8((uint8_t *)"{i\x01nl\xff\xff\xff\x7f}", 10, path, &outI8) == false);
    SSF_ASSERT(SSFUBJsonGetInt8((uint8_t *)"{i\x01nl\xff\xff\xff\xff}", 10, path, &outI8));
    SSF_ASSERT(outI8 == -1l);
    SSF_ASSERT(SSFUBJsonGetInt8((uint8_t *)"{i\x01nI\xff\x80}", 8, path, &outI8));
    SSF_ASSERT(outI8 == -128l);
    SSF_ASSERT(SSFUBJsonGetInt8((uint8_t *)"{i\x01nL\x00\x00\x00\x00\x00\x00\x00\x01}", 14, path,
                                &outI8));
    SSF_ASSERT(outI8 == 1l);
    SSF_ASSERT(SSFUBJsonGetInt8((uint8_t *)"{i\x01nL\x00\x00\x00\x00\x00\x00\x00\x7f}", 14, path,
                                &outI8));
    SSF_ASSERT(outI8 == 127l);
    SSF_ASSERT(SSFUBJsonGetInt8((uint8_t *)"{i\x01nL\x00\x00\x00\x00\x00\x00\x00\x80}", 14, path,
                                &outI8)== false);
    SSF_ASSERT(SSFUBJsonGetInt8((uint8_t *)"{i\x01nL\xff\xff\xff\xff\xff\xff\xff\x7f}", 14, path,
                                &outI8) == false);
    SSF_ASSERT(SSFUBJsonGetInt8((uint8_t *)"{i\x01nL\xff\xff\xff\xff\xff\xff\xff\xff}", 14, path,
                                &outI8));
    SSF_ASSERT(outI8 == -1l);
    SSF_ASSERT(SSFUBJsonGetInt8((uint8_t *)"{i\x01nL\xff\xff\xff\xff\xff\xff\xff\x80}", 14, path,
                                &outI8));
    SSF_ASSERT(outI8 == -128l);

    /* SSFUBJsonGetUInt8() */
    SSF_ASSERT(SSFUBJsonGetUInt8((uint8_t *)"{i\x01ni\x01}", 7, path, &outU8));
    SSF_ASSERT(outU8 == 1ul);
    SSF_ASSERT(SSFUBJsonGetUInt8((uint8_t *)"{i\x01ni\x7f}", 7, path, &outU8));
    SSF_ASSERT(outU8 == 127ul);
    SSF_ASSERT(SSFUBJsonGetUInt8((uint8_t *)"{i\x01ni\x80}", 7, path, &outU8) == false);
    SSF_ASSERT(SSFUBJsonGetUInt8((uint8_t *)"{i\x01ni\xff}", 7, path, &outU8) == false);
    SSF_ASSERT(SSFUBJsonGetUInt8((uint8_t *)"{i\x01nU\x01}", 7, path, &outU8));
    SSF_ASSERT(outU8 == 1ul);
    SSF_ASSERT(SSFUBJsonGetUInt8((uint8_t *)"{i\x01nU\x7f}", 7, path, &outU8));
    SSF_ASSERT(outU8 == 127ul);
    SSF_ASSERT(SSFUBJsonGetUInt8((uint8_t *)"{i\x01nU\x80}", 7, path, &outU8));
    SSF_ASSERT(outU8 == 128ul);
    SSF_ASSERT(SSFUBJsonGetUInt8((uint8_t *)"{i\x01nU\xff}", 7, path, &outU8));
    SSF_ASSERT(outU8 == 255ul);
    SSF_ASSERT(SSFUBJsonGetUInt8((uint8_t *)"{i\x01nI\x00\x01}", 8, path, &outU8));
    SSF_ASSERT(outU8 == 1ul);
    SSF_ASSERT(SSFUBJsonGetUInt8((uint8_t *)"{i\x01nI\x00\x7f}", 8, path, &outU8));
    SSF_ASSERT(outU8 == 127ul);
    SSF_ASSERT(SSFUBJsonGetUInt8((uint8_t *)"{i\x01nI\x00\x80}", 8, path, &outU8));
    SSF_ASSERT(outU8 == 128ul);
    SSF_ASSERT(SSFUBJsonGetUInt8((uint8_t *)"{i\x01nI\x00\xff}", 8, path, &outU8));
    SSF_ASSERT(outU8 == 255ul);
    SSF_ASSERT(SSFUBJsonGetUInt8((uint8_t *)"{i\x01nI\xff\x7f}", 8, path, &outU8) == false);
    SSF_ASSERT(SSFUBJsonGetUInt8((uint8_t *)"{i\x01nI\xff\x80}", 8, path, &outU8) == false);
    SSF_ASSERT(SSFUBJsonGetUInt8((uint8_t *)"{i\x01nI\xff\xff}", 8, path, &outU8) == false);
    SSF_ASSERT(SSFUBJsonGetUInt8((uint8_t *)"{i\x01nl\x00\x00\x00\x01}", 10, path, &outU8));
    SSF_ASSERT(outU8 == 1ul);
    SSF_ASSERT(SSFUBJsonGetUInt8((uint8_t *)"{i\x01nl\x00\x00\x00\x7f}", 10, path, &outU8));
    SSF_ASSERT(outU8 == 127ul);
    SSF_ASSERT(SSFUBJsonGetUInt8((uint8_t *)"{i\x01nl\x00\x00\x00\x80}", 10, path, &outU8));
    SSF_ASSERT(outU8 == 128ul);
    SSF_ASSERT(SSFUBJsonGetUInt8((uint8_t *)"{i\x01nl\x00\x00\x00\xff}", 10, path, &outU8));
    SSF_ASSERT(outU8 == 255ul);
    SSF_ASSERT(SSFUBJsonGetUInt8((uint8_t *)"{i\x01nl\xff\xff\xff\x7f}", 10, path,
                                 &outU8) == false);
    SSF_ASSERT(SSFUBJsonGetUInt8((uint8_t *)"{i\x01nl\xff\xff\xff\xff}", 10, path,
                                 &outU8) == false);
    SSF_ASSERT(SSFUBJsonGetUInt8((uint8_t *)"{i\x01nI\xff\x80}", 8, path, &outU8) == false);
    SSF_ASSERT(SSFUBJsonGetUInt8((uint8_t *)"{i\x01nL\x00\x00\x00\x00\x00\x00\x00\x01}", 14, path,
                                 &outU8));
    SSF_ASSERT(outU8 == 1ul);
    SSF_ASSERT(SSFUBJsonGetUInt8((uint8_t *)"{i\x01nL\x00\x00\x00\x00\x00\x00\x00\x7f}", 14, path,
                                 &outU8));
    SSF_ASSERT(outU8 == 127ul);
    SSF_ASSERT(SSFUBJsonGetUInt8((uint8_t *)"{i\x01nL\x00\x00\x00\x00\x00\x00\x00\x80}", 14, path,
                                 &outU8));
    SSF_ASSERT(outU8 == 128ul);
    SSF_ASSERT(SSFUBJsonGetUInt8((uint8_t *)"{i\x01nL\x00\x00\x00\x00\x00\x00\x00\xff}", 14, path,
                                 &outU8));
    SSF_ASSERT(outU8 == 255ul);
    SSF_ASSERT(SSFUBJsonGetUInt8((uint8_t *)"{i\x01nL\xff\xff\xff\xff\xff\xff\xff\x7f}", 14, path,
                                 &outU8) == false);
    SSF_ASSERT(SSFUBJsonGetUInt8((uint8_t *)"{i\x01nL\xff\xff\xff\xff\xff\xff\xff\xff}", 14, path,
                                 &outU8) == false);
    SSF_ASSERT(SSFUBJsonGetUInt8((uint8_t *)"{i\x01nL\xff\xff\xff\xff\xff\xff\xff\x80}", 14, path,
                                 &outU8) == false);

    /* SSFUBJsonGetInt16() */
    SSF_ASSERT(SSFUBJsonGetInt16((uint8_t *)"{i\x01ni\x01}", 7, path, &outI16));
    SSF_ASSERT(outI16 == 1l);
    SSF_ASSERT(SSFUBJsonGetInt16((uint8_t *)"{i\x01ni\x7f}", 7, path, &outI16));
    SSF_ASSERT(outI16 == 127l);
    SSF_ASSERT(SSFUBJsonGetInt16((uint8_t *)"{i\x01ni\x80}", 7, path, &outI16));
    SSF_ASSERT(outI16 == -128l);
    SSF_ASSERT(SSFUBJsonGetInt16((uint8_t *)"{i\x01ni\xff}", 7, path, &outI16));
    SSF_ASSERT(outI16 == -1l);
    SSF_ASSERT(SSFUBJsonGetInt16((uint8_t *)"{i\x01nU\x01}", 7, path, &outI16));
    SSF_ASSERT(outI16 == 1l);
    SSF_ASSERT(SSFUBJsonGetInt16((uint8_t *)"{i\x01nU\x7f}", 7, path, &outI16));
    SSF_ASSERT(outI16 == 127l);
    SSF_ASSERT(SSFUBJsonGetInt16((uint8_t *)"{i\x01nU\x80}", 7, path, &outI16));
    SSF_ASSERT(outI16 == 128l);
    SSF_ASSERT(SSFUBJsonGetInt16((uint8_t *)"{i\x01nU\xff}", 7, path, &outI16));
    SSF_ASSERT(outI16 == 255l);
    SSF_ASSERT(SSFUBJsonGetInt16((uint8_t *)"{i\x01nI\x00\x01}", 8, path, &outI16));
    SSF_ASSERT(outI16 == 1l);
    SSF_ASSERT(SSFUBJsonGetInt16((uint8_t *)"{i\x01nI\x00\x7f}", 8, path, &outI16));
    SSF_ASSERT(outI16 == 127l);
    SSF_ASSERT(SSFUBJsonGetInt16((uint8_t *)"{i\x01nI\x00\x80}", 8, path, &outI16));
    SSF_ASSERT(outI16 == 128l);
    SSF_ASSERT(SSFUBJsonGetInt16((uint8_t *)"{i\x01nI\x7f\xff}", 8, path, &outI16));
    SSF_ASSERT(outI16 == 32767l);
    SSF_ASSERT(SSFUBJsonGetInt16((uint8_t *)"{i\x01nI\xff\x7f}", 8, path, &outI16));
    SSF_ASSERT(outI16 == -129l);
    SSF_ASSERT(SSFUBJsonGetInt16((uint8_t *)"{i\x01nI\x80\x00}", 8, path, &outI16));
    SSF_ASSERT(outI16 == -32768l);
    SSF_ASSERT(SSFUBJsonGetInt16((uint8_t *)"{i\x01nI\xff\x80}", 8, path, &outI16));
    SSF_ASSERT(outI16 == -128l);
    SSF_ASSERT(SSFUBJsonGetInt16((uint8_t *)"{i\x01nI\xff\xff}", 8, path, &outI16));
    SSF_ASSERT(outI16 == -1l);
    SSF_ASSERT(SSFUBJsonGetInt16((uint8_t *)"{i\x01nl\x00\x00\x00\x01}", 10, path, &outI16));
    SSF_ASSERT(outI16 == 1l);
    SSF_ASSERT(SSFUBJsonGetInt16((uint8_t *)"{i\x01nl\x00\x00\x00\x7f}", 10, path, &outI16));
    SSF_ASSERT(outI16 == 127l);
    SSF_ASSERT(SSFUBJsonGetInt16((uint8_t *)"{i\x01nl\x00\x00\x00\x80}", 10, path, &outI16));
    SSF_ASSERT(outI16 == 128l);
    SSF_ASSERT(SSFUBJsonGetInt16((uint8_t *)"{i\x01nl\x00\x00\x7f\xff}", 10, path, &outI16));
    SSF_ASSERT(outI16 == 32767l);
    SSF_ASSERT(SSFUBJsonGetInt16((uint8_t *)"{i\x01nl\xff\xff\x80\x00}", 10, path, &outI16));
    SSF_ASSERT(outI16 == -32768l);
    SSF_ASSERT(SSFUBJsonGetInt16((uint8_t *)"{i\x01nl\xff\xff\x7f\xff}", 10, path,
                                 &outI16) == false);
    SSF_ASSERT(SSFUBJsonGetInt16((uint8_t *)"{i\x01nl\x00\x00\x80\x00}", 10, path,
                                 &outI16) == false);
    SSF_ASSERT(SSFUBJsonGetInt16((uint8_t *)"{i\x01nl\xff\xff\xff\x7f}", 10, path, &outI16));
    SSF_ASSERT(outI16 == -129l);
    SSF_ASSERT(SSFUBJsonGetInt16((uint8_t *)"{i\x01nl\xff\xff\xff\xff}", 10, path, &outI16));
    SSF_ASSERT(outI16 == -1l);
    SSF_ASSERT(SSFUBJsonGetInt16((uint8_t *)"{i\x01nI\xff\x80}", 8, path, &outI16));
    SSF_ASSERT(outI16 == -128l);
    SSF_ASSERT(SSFUBJsonGetInt16((uint8_t *)"{i\x01nL\x00\x00\x00\x00\x00\x00\x00\x01}", 14, path,
                                 &outI16));
    SSF_ASSERT(outI16 == 1l);
    SSF_ASSERT(SSFUBJsonGetInt16((uint8_t *)"{i\x01nL\x00\x00\x00\x00\x00\x00\x00\x7f}", 14, path,
                                 &outI16));
    SSF_ASSERT(outI16 == 127l);
    SSF_ASSERT(SSFUBJsonGetInt16((uint8_t *)"{i\x01nL\x00\x00\x00\x00\x00\x00\x00\x80}", 14, path,
                                 &outI16));
    SSF_ASSERT(outI16 == 128l);
    SSF_ASSERT(SSFUBJsonGetInt16((uint8_t *)"{i\x01nL\x00\x00\x00\x00\x00\x00\x7f\xff}", 14, path,
                                 &outI16));
    SSF_ASSERT(outI16 == 32767l);
    SSF_ASSERT(SSFUBJsonGetInt16((uint8_t *)"{i\x01nL\x00\x00\x00\x00\x00\x00\x80\x00}", 14, path,
                                 &outI16) == false);
    SSF_ASSERT(SSFUBJsonGetInt16((uint8_t *)"{i\x01nL\xff\xff\xff\xff\xff\xff\x80\x00}", 14, path,
                                 &outI16));
    SSF_ASSERT(outI16 == -32768l);
    SSF_ASSERT(SSFUBJsonGetInt16((uint8_t *)"{i\x01nL\xff\xff\xff\xff\xff\xff\x7f\xff}", 14, path,
                                 &outI16) == false);
    SSF_ASSERT(SSFUBJsonGetInt16((uint8_t *)"{i\x01nL\xff\xff\xff\xff\xff\xff\xff\x7f}", 14, path,
                                 &outI16));
    SSF_ASSERT(outI16 == -129l);
    SSF_ASSERT(SSFUBJsonGetInt16((uint8_t *)"{i\x01nL\xff\xff\xff\xff\xff\xff\xff\xff}", 14, path,
                                 &outI16));
    SSF_ASSERT(outI16 == -1l);
    SSF_ASSERT(SSFUBJsonGetInt16((uint8_t *)"{i\x01nL\xff\xff\xff\xff\xff\xff\xff\x80}", 14, path,
                                 &outI16));
    SSF_ASSERT(outI16 == -128l);

    /* SSFUBJsonGetUInt16() */
    SSF_ASSERT(SSFUBJsonGetUInt16((uint8_t *)"{i\x01ni\x01}", 7, path, &outU16));
    SSF_ASSERT(outU16 == 1ul);
    SSF_ASSERT(SSFUBJsonGetUInt16((uint8_t *)"{i\x01ni\x7f}", 7, path, &outU16));
    SSF_ASSERT(outU16 == 127ul);
    SSF_ASSERT(SSFUBJsonGetUInt16((uint8_t *)"{i\x01ni\x80}", 7, path, &outU16) == false);
    SSF_ASSERT(SSFUBJsonGetUInt16((uint8_t *)"{i\x01ni\xff}", 7, path, &outU16) == false);
    SSF_ASSERT(SSFUBJsonGetUInt16((uint8_t *)"{i\x01nU\x01}", 7, path, &outU16));
    SSF_ASSERT(outU16 == 1ul);
    SSF_ASSERT(SSFUBJsonGetUInt16((uint8_t *)"{i\x01nU\x7f}", 7, path, &outU16));
    SSF_ASSERT(outU16 == 127ul);
    SSF_ASSERT(SSFUBJsonGetUInt16((uint8_t *)"{i\x01nU\x80}", 7, path, &outU16));
    SSF_ASSERT(outU16 == 128ul);
    SSF_ASSERT(SSFUBJsonGetUInt16((uint8_t *)"{i\x01nU\xff}", 7, path, &outU16));
    SSF_ASSERT(outU16 == 255ul);
    SSF_ASSERT(SSFUBJsonGetUInt16((uint8_t *)"{i\x01nI\x00\x01}", 8, path, &outU16));
    SSF_ASSERT(outU16 == 1ul);
    SSF_ASSERT(SSFUBJsonGetUInt16((uint8_t *)"{i\x01nI\x00\x7f}", 8, path, &outU16));
    SSF_ASSERT(outU16 == 127ul);
    SSF_ASSERT(SSFUBJsonGetUInt16((uint8_t *)"{i\x01nI\x00\x80}", 8, path, &outU16));
    SSF_ASSERT(outU16 == 128ul);
    SSF_ASSERT(SSFUBJsonGetUInt16((uint8_t *)"{i\x01nI\x7f\xff}", 8, path, &outU16));
    SSF_ASSERT(outU16 == 32767ul);
    SSF_ASSERT(SSFUBJsonGetUInt16((uint8_t *)"{i\x01nI\xff\x7f}", 8, path, &outU16) == false);
    SSF_ASSERT(SSFUBJsonGetUInt16((uint8_t *)"{i\x01nI\x80\x00}", 8, path, &outU16) == false);
    SSF_ASSERT(SSFUBJsonGetUInt16((uint8_t *)"{i\x01nI\xff\x80}", 8, path, &outU16) == false);
    SSF_ASSERT(SSFUBJsonGetUInt16((uint8_t *)"{i\x01nI\xff\xff}", 8, path, &outU16) == false);
    SSF_ASSERT(SSFUBJsonGetUInt16((uint8_t *)"{i\x01nl\x00\x00\x00\x01}", 10, path, &outU16));
    SSF_ASSERT(outU16 == 1ul);
    SSF_ASSERT(SSFUBJsonGetUInt16((uint8_t *)"{i\x01nl\x00\x00\x00\x7f}", 10, path, &outU16));
    SSF_ASSERT(outU16 == 127ul);
    SSF_ASSERT(SSFUBJsonGetUInt16((uint8_t *)"{i\x01nl\x00\x00\x00\x80}", 10, path, &outU16));
    SSF_ASSERT(outU16 == 128ul);
    SSF_ASSERT(SSFUBJsonGetUInt16((uint8_t *)"{i\x01nl\x00\x00\x7f\xff}", 10, path, &outU16));
    SSF_ASSERT(outU16 == 32767ul);
    SSF_ASSERT(SSFUBJsonGetUInt16((uint8_t *)"{i\x01nl\x00\x00\xff\xff}", 10, path, &outU16));
    SSF_ASSERT(outU16 == 65535ul);
    SSF_ASSERT(SSFUBJsonGetUInt16((uint8_t *)"{i\x01nl\xff\xff\x80\x00}", 10, path,
                                  &outU16) == false);
    SSF_ASSERT(SSFUBJsonGetUInt16((uint8_t *)"{i\x01nl\xff\xff\x7f\xff}", 10, path,
                                  &outU16) == false);
    SSF_ASSERT(SSFUBJsonGetUInt16((uint8_t *)"{i\x01nl\x00\x00\x80\x00}", 10, path, &outU16));
    SSF_ASSERT(outU16 == 32768ul);
    SSF_ASSERT(SSFUBJsonGetUInt16((uint8_t *)"{i\x01nl\xff\xff\xff\x7f}", 10, path,
                                  &outU16) == false);
    SSF_ASSERT(SSFUBJsonGetUInt16((uint8_t *)"{i\x01nl\xff\xff\xff\xff}", 10, path,
                                  &outU16) == false);
    SSF_ASSERT(SSFUBJsonGetUInt16((uint8_t *)"{i\x01nI\xff\x80}", 8, path, &outU16) == false);
    SSF_ASSERT(SSFUBJsonGetUInt16((uint8_t *)"{i\x01nL\x00\x00\x00\x00\x00\x00\x00\x01}", 14, path,
                                  &outU16));
    SSF_ASSERT(outU16 == 1ul);
    SSF_ASSERT(SSFUBJsonGetUInt16((uint8_t *)"{i\x01nL\x00\x00\x00\x00\x00\x00\x00\x7f}", 14, path,
                                  &outU16));
    SSF_ASSERT(outU16 == 127ul);
    SSF_ASSERT(SSFUBJsonGetUInt16((uint8_t *)"{i\x01nL\x00\x00\x00\x00\x00\x00\x00\x80}", 14, path,
                                  &outU16));
    SSF_ASSERT(outU16 == 128ul);
    SSF_ASSERT(SSFUBJsonGetUInt16((uint8_t *)"{i\x01nL\x00\x00\x00\x00\x00\x00\x7f\xff}", 14, path,
                                  &outU16));
    SSF_ASSERT(outU16 == 32767ul);
    SSF_ASSERT(SSFUBJsonGetUInt16((uint8_t *)"{i\x01nL\x00\x00\x00\x00\x00\x00\x80\x00}", 14, path,
                                  &outU16));
    SSF_ASSERT(outU16 == 32768ul);
    SSF_ASSERT(SSFUBJsonGetUInt16((uint8_t *)"{i\x01nL\x00\x00\x00\x00\x00\x00\xff\xff}", 14, path,
                                  &outU16));
    SSF_ASSERT(outU16 == 65535ul);
    SSF_ASSERT(SSFUBJsonGetUInt16((uint8_t *)"{i\x01nL\xff\xff\xff\xff\xff\xff\x80\x00}", 14, path,
                                  &outU16) == false);
    SSF_ASSERT(SSFUBJsonGetUInt16((uint8_t *)"{i\x01nL\xff\xff\xff\xff\xff\xff\x7f\xff}", 14, path,
                                  &outU16) == false);
    SSF_ASSERT(SSFUBJsonGetUInt16((uint8_t *)"{i\x01nL\xff\xff\xff\xff\xff\xff\xff\x7f}", 14, path,
                                  &outU16) == false);
    SSF_ASSERT(SSFUBJsonGetUInt16((uint8_t *)"{i\x01nL\xff\xff\xff\xff\xff\xff\xff\xff}", 14, path,
                                  &outU16) == false);
    SSF_ASSERT(SSFUBJsonGetUInt16((uint8_t *)"{i\x01nL\xff\xff\xff\xff\xff\xff\xff\x80}", 14, path,
                                  &outU16) == false);

    /* SSFUBJsonGetInt32() */
    SSF_ASSERT(SSFUBJsonGetInt32((uint8_t *)"{i\x01ni\x01}", 7, path, &outI32));
    SSF_ASSERT(outI32 == 1ll);
    SSF_ASSERT(SSFUBJsonGetInt32((uint8_t *)"{i\x01ni\x7f}", 7, path, &outI32));
    SSF_ASSERT(outI32 == 127ll);
    SSF_ASSERT(SSFUBJsonGetInt32((uint8_t *)"{i\x01ni\x80}", 7, path, &outI32));
    SSF_ASSERT(outI32 == -128ll);
    SSF_ASSERT(SSFUBJsonGetInt32((uint8_t *)"{i\x01ni\xff}", 7, path, &outI32));
    SSF_ASSERT(outI32 == -1ll);
    SSF_ASSERT(SSFUBJsonGetInt32((uint8_t *)"{i\x01nU\x01}", 7, path, &outI32));
    SSF_ASSERT(outI32 == 1ll);
    SSF_ASSERT(SSFUBJsonGetInt32((uint8_t *)"{i\x01nU\x7f}", 7, path, &outI32));
    SSF_ASSERT(outI32 == 127ll);
    SSF_ASSERT(SSFUBJsonGetInt32((uint8_t *)"{i\x01nU\x80}", 7, path, &outI32));
    SSF_ASSERT(outI32 == 128ll);
    SSF_ASSERT(SSFUBJsonGetInt32((uint8_t *)"{i\x01nU\xff}", 7, path, &outI32));
    SSF_ASSERT(outI32 == 255ll);
    SSF_ASSERT(SSFUBJsonGetInt32((uint8_t *)"{i\x01nI\x00\x01}", 8, path, &outI32));
    SSF_ASSERT(outI32 == 1ll);
    SSF_ASSERT(SSFUBJsonGetInt32((uint8_t *)"{i\x01nI\x00\x7f}", 8, path, &outI32));
    SSF_ASSERT(outI32 == 127ll);
    SSF_ASSERT(SSFUBJsonGetInt32((uint8_t *)"{i\x01nI\x00\x80}", 8, path, &outI32));
    SSF_ASSERT(outI32 == 128ll);
    SSF_ASSERT(SSFUBJsonGetInt32((uint8_t *)"{i\x01nI\x7f\xff}", 8, path, &outI32));
    SSF_ASSERT(outI32 == 32767ll);
    SSF_ASSERT(SSFUBJsonGetInt32((uint8_t *)"{i\x01nI\xff\x7f}", 8, path, &outI32));
    SSF_ASSERT(outI32 == -129ll);
    SSF_ASSERT(SSFUBJsonGetInt32((uint8_t *)"{i\x01nI\x80\x00}", 8, path, &outI32));
    SSF_ASSERT(outI32 == -32768ll);
    SSF_ASSERT(SSFUBJsonGetInt32((uint8_t *)"{i\x01nI\xff\x80}", 8, path, &outI32));
    SSF_ASSERT(outI32 == -128ll);
    SSF_ASSERT(SSFUBJsonGetInt32((uint8_t *)"{i\x01nI\xff\xff}", 8, path, &outI32));
    SSF_ASSERT(outI32 == -1ll);
    SSF_ASSERT(SSFUBJsonGetInt32((uint8_t *)"{i\x01nl\x00\x00\x00\x01}", 10, path, &outI32));
    SSF_ASSERT(outI32 == 1ll);
    SSF_ASSERT(SSFUBJsonGetInt32((uint8_t *)"{i\x01nl\x00\x00\x00\x7f}", 10, path, &outI32));
    SSF_ASSERT(outI32 == 127ll);
    SSF_ASSERT(SSFUBJsonGetInt32((uint8_t *)"{i\x01nl\x00\x00\x00\x80}", 10, path, &outI32));
    SSF_ASSERT(outI32 == 128ll);
    SSF_ASSERT(SSFUBJsonGetInt32((uint8_t *)"{i\x01nl\x00\x00\x7f\xff}", 10, path, &outI32));
    SSF_ASSERT(outI32 == 32767ll);
    SSF_ASSERT(SSFUBJsonGetInt32((uint8_t *)"{i\x01nl\xff\xff\x80\x00}", 10, path, &outI32));
    SSF_ASSERT(outI32 == -32768ll);
    SSF_ASSERT(SSFUBJsonGetInt32((uint8_t *)"{i\x01nl\x80\x00\x00\x00}", 10, path, &outI32));
    SSF_ASSERT(outI32 == -2147483648ll);
    SSF_ASSERT(SSFUBJsonGetInt32((uint8_t *)"{i\x01nl\x7f\xff\xff\xff}", 10, path, &outI32));
    SSF_ASSERT(outI32 == 2147483647ll);
    SSF_ASSERT(SSFUBJsonGetInt32((uint8_t *)"{i\x01nl\xff\xff\x7f\xff}", 10, path, &outI32));
    SSF_ASSERT(outI32 == -32769ll);
    SSF_ASSERT(SSFUBJsonGetInt32((uint8_t *)"{i\x01nl\x00\x00\x80\x00}", 10, path, &outI32));
    SSF_ASSERT(outI32 == 32768ll);
    SSF_ASSERT(SSFUBJsonGetInt32((uint8_t *)"{i\x01nl\xff\xff\xff\x7f}", 10, path, &outI32));
    SSF_ASSERT(outI32 == -129ll);
    SSF_ASSERT(SSFUBJsonGetInt32((uint8_t *)"{i\x01nl\xff\xff\xff\xff}", 10, path, &outI32));
    SSF_ASSERT(outI32 == -1ll);
    SSF_ASSERT(SSFUBJsonGetInt32((uint8_t *)"{i\x01nI\xff\x80}", 8, path, &outI32));
    SSF_ASSERT(outI32 == -128ll);
    SSF_ASSERT(SSFUBJsonGetInt32((uint8_t *)"{i\x01nL\x00\x00\x00\x00\x00\x00\x00\x01}", 14, path,
                                 &outI32));
    SSF_ASSERT(outI32 == 1ll);
    SSF_ASSERT(SSFUBJsonGetInt32((uint8_t *)"{i\x01nL\x00\x00\x00\x00\x00\x00\x00\x7f}", 14, path,
                                 &outI32));
    SSF_ASSERT(outI32 == 127ll);
    SSF_ASSERT(SSFUBJsonGetInt32((uint8_t *)"{i\x01nL\x00\x00\x00\x00\x00\x00\x00\x80}", 14, path,
                                 &outI32));
    SSF_ASSERT(outI32 == 128ll);
    SSF_ASSERT(SSFUBJsonGetInt32((uint8_t *)"{i\x01nL\x00\x00\x00\x00\x00\x00\x7f\xff}", 14, path,
                                 &outI32));
    SSF_ASSERT(outI32 == 32767ll);
    SSF_ASSERT(SSFUBJsonGetInt32((uint8_t *)"{i\x01nL\x00\x00\x00\x00\x00\x00\x80\x00}", 14, path,
                                 &outI32));
    SSF_ASSERT(outI32 == 32768ll);
    SSF_ASSERT(SSFUBJsonGetInt32((uint8_t *)"{i\x01nL\xff\xff\xff\xff\xff\xff\x80\x00}", 14, path,
                                 &outI32));
    SSF_ASSERT(outI32 == -32768ll);
    SSF_ASSERT(SSFUBJsonGetInt32((uint8_t *)"{i\x01nL\xff\xff\xff\xff\xff\xff\x7f\xff}", 14, path,
                                 &outI32));
    SSF_ASSERT(outI32 == -32769ll);
    SSF_ASSERT(SSFUBJsonGetInt32((uint8_t *)"{i\x01nL\xff\xff\xff\xff\x80\x00\x00\x00}", 14, path,
                                 &outI32));
    SSF_ASSERT(outI32 == -2147483648ll);
    SSF_ASSERT(SSFUBJsonGetInt32((uint8_t *)"{i\x01nL\xff\xff\xff\xff\x7f\xff\xff\xff}", 14, path,
                                 &outI32) == false);
    SSF_ASSERT(SSFUBJsonGetInt32((uint8_t *)"{i\x01nL\x00\x00\x00\x00\x7f\xff\xff\xff}", 14, path,
                                 &outI32));
    SSF_ASSERT(outI32 == 2147483647ll);
    SSF_ASSERT(SSFUBJsonGetInt32((uint8_t *)"{i\x01nL\x00\x00\x00\x00\x80\x00\x00\x00}", 14, path,
                                 &outI32) == false);
    SSF_ASSERT(SSFUBJsonGetInt32((uint8_t *)"{i\x01nL\xff\xff\xff\xff\xff\xff\xff\x7f}", 14, path,
                                 &outI32));
    SSF_ASSERT(outI32 == -129ll);
    SSF_ASSERT(SSFUBJsonGetInt32((uint8_t *)"{i\x01nL\xff\xff\xff\xff\xff\xff\xff\xff}", 14, path,
                                 &outI32));
    SSF_ASSERT(outI32 == -1ll);
    SSF_ASSERT(SSFUBJsonGetInt32((uint8_t *)"{i\x01nL\xff\xff\xff\xff\xff\xff\xff\x80}", 14, path,
                                 &outI32));
    SSF_ASSERT(outI32 == -128ll);

    /* SSFUBJsonGetUInt32() */
    SSF_ASSERT(SSFUBJsonGetUInt32((uint8_t *)"{i\x01ni\x01}", 7, path, &outU32));
    SSF_ASSERT(outU32 == 1ull);
    SSF_ASSERT(SSFUBJsonGetUInt32((uint8_t *)"{i\x01ni\x7f}", 7, path, &outU32));
    SSF_ASSERT(outU32 == 127ull);
    SSF_ASSERT(SSFUBJsonGetUInt32((uint8_t *)"{i\x01ni\x80}", 7, path, &outU32) == false);
    SSF_ASSERT(SSFUBJsonGetUInt32((uint8_t *)"{i\x01ni\xff}", 7, path, &outU32) == false);
    SSF_ASSERT(SSFUBJsonGetUInt32((uint8_t *)"{i\x01nU\x01}", 7, path, &outU32));
    SSF_ASSERT(outU32 == 1ull);
    SSF_ASSERT(SSFUBJsonGetUInt32((uint8_t *)"{i\x01nU\x7f}", 7, path, &outU32));
    SSF_ASSERT(outU32 == 127ull);
    SSF_ASSERT(SSFUBJsonGetUInt32((uint8_t *)"{i\x01nU\x80}", 7, path, &outU32));
    SSF_ASSERT(outU32 == 128ull);
    SSF_ASSERT(SSFUBJsonGetUInt32((uint8_t *)"{i\x01nU\xff}", 7, path, &outU32));
    SSF_ASSERT(outU32 == 255ull);
    SSF_ASSERT(SSFUBJsonGetUInt32((uint8_t *)"{i\x01nI\x00\x01}", 8, path, &outU32));
    SSF_ASSERT(outU32 == 1ull);
    SSF_ASSERT(SSFUBJsonGetUInt32((uint8_t *)"{i\x01nI\x00\x7f}", 8, path, &outU32));
    SSF_ASSERT(outU32 == 127ull);
    SSF_ASSERT(SSFUBJsonGetUInt32((uint8_t *)"{i\x01nI\x00\x80}", 8, path, &outU32));
    SSF_ASSERT(outU32 == 128ull);
    SSF_ASSERT(SSFUBJsonGetUInt32((uint8_t *)"{i\x01nI\x7f\xff}", 8, path, &outU32));
    SSF_ASSERT(outU32 == 32767ull);
    SSF_ASSERT(SSFUBJsonGetUInt32((uint8_t *)"{i\x01nI\xff\x7f}", 8, path, &outU32) == false);
    SSF_ASSERT(SSFUBJsonGetUInt32((uint8_t *)"{i\x01nI\x80\x00}", 8, path, &outU32) == false);
    SSF_ASSERT(SSFUBJsonGetUInt32((uint8_t *)"{i\x01nI\xff\x80}", 8, path, &outU32) == false);
    SSF_ASSERT(SSFUBJsonGetUInt32((uint8_t *)"{i\x01nI\xff\xff}", 8, path, &outU32) == false);
    SSF_ASSERT(SSFUBJsonGetUInt32((uint8_t *)"{i\x01nl\x00\x00\x00\x01}", 10, path, &outU32));
    SSF_ASSERT(outU32 == 1ull);
    SSF_ASSERT(SSFUBJsonGetUInt32((uint8_t *)"{i\x01nl\x00\x00\x00\x7f}", 10, path, &outU32));
    SSF_ASSERT(outU32 == 127ull);
    SSF_ASSERT(SSFUBJsonGetUInt32((uint8_t *)"{i\x01nl\x00\x00\x00\x80}", 10, path, &outU32));
    SSF_ASSERT(outU32 == 128ull);
    SSF_ASSERT(SSFUBJsonGetUInt32((uint8_t *)"{i\x01nl\x00\x00\x7f\xff}", 10, path, &outU32));
    SSF_ASSERT(outU32 == 32767ull);
    SSF_ASSERT(SSFUBJsonGetUInt32((uint8_t *)"{i\x01nl\xff\xff\x80\x00}", 10, path,
                                  &outU32) == false);
    SSF_ASSERT(SSFUBJsonGetUInt32((uint8_t *)"{i\x01nl\x80\x00\x00\x00}", 10, path,
                                  &outU32) == false);
    SSF_ASSERT(SSFUBJsonGetUInt32((uint8_t *)"{i\x01nl\x7f\xff\xff\xff}", 10, path, &outU32));
    SSF_ASSERT(outU32 == 2147483647ull);
    SSF_ASSERT(SSFUBJsonGetUInt32((uint8_t *)"{i\x01nl\xff\xff\x7f\xff}", 10, path,
                                  &outU32) == false);
    SSF_ASSERT(SSFUBJsonGetUInt32((uint8_t *)"{i\x01nl\x00\x00\x80\x00}", 10, path, &outU32));
    SSF_ASSERT(outU32 == 32768ull);
    SSF_ASSERT(SSFUBJsonGetUInt32((uint8_t *)"{i\x01nl\xff\xff\xff\x7f}", 10, path,
                                  &outU32) == false);
    SSF_ASSERT(SSFUBJsonGetUInt32((uint8_t *)"{i\x01nl\xff\xff\xff\xff}", 10, path,
                                  &outU32) == false);
    SSF_ASSERT(SSFUBJsonGetUInt32((uint8_t *)"{i\x01nL\x00\x00\x00\x00\x00\x00\x00\x01}", 14, path,
                                  &outU32));
    SSF_ASSERT(outU32 == 1ull);
    SSF_ASSERT(SSFUBJsonGetUInt32((uint8_t *)"{i\x01nL\x00\x00\x00\x00\x00\x00\x00\x7f}", 14, path,
                                  &outU32));
    SSF_ASSERT(outU32 == 127ull);
    SSF_ASSERT(SSFUBJsonGetUInt32((uint8_t *)"{i\x01nL\x00\x00\x00\x00\x00\x00\x00\x80}", 14, path,
                                  &outU32));
    SSF_ASSERT(outU32 == 128ull);
    SSF_ASSERT(SSFUBJsonGetUInt32((uint8_t *)"{i\x01nL\x00\x00\x00\x00\x00\x00\x7f\xff}", 14, path,
                                  &outU32));
    SSF_ASSERT(outU32 == 32767ull);
    SSF_ASSERT(SSFUBJsonGetUInt32((uint8_t *)"{i\x01nL\x00\x00\x00\x00\x00\x00\x80\x00}", 14, path,
                                  &outU32));
    SSF_ASSERT(outU32 == 32768ull);
    SSF_ASSERT(SSFUBJsonGetUInt32((uint8_t *)"{i\x01nL\xff\xff\xff\xff\xff\xff\x80\x00}", 14, path,
                                  &outU32) == false);
    SSF_ASSERT(SSFUBJsonGetUInt32((uint8_t *)"{i\x01nL\xff\xff\xff\xff\xff\xff\x7f\xff}", 14, path,
                                  &outU32) == false);
    SSF_ASSERT(SSFUBJsonGetUInt32((uint8_t *)"{i\x01nL\xff\xff\xff\xff\x80\x00\x00\x00}", 14, path,
                                  &outU32) == false);
    SSF_ASSERT(SSFUBJsonGetUInt32((uint8_t *)"{i\x01nL\xff\xff\xff\xff\x7f\xff\xff\xff}", 14, path,
                                  &outU32) == false);
    SSF_ASSERT(SSFUBJsonGetUInt32((uint8_t *)"{i\x01nL\x00\x00\x00\x00\x7f\xff\xff\xff}", 14, path,
                                  &outU32));
    SSF_ASSERT(outU32 == 2147483647ull);
    SSF_ASSERT(SSFUBJsonGetUInt32((uint8_t *)"{i\x01nL\x00\x00\x00\x00\x80\x00\x00\x00}", 14, path,
                                  &outU32));
    SSF_ASSERT(outU32 == 2147483648ull);
    SSF_ASSERT(SSFUBJsonGetUInt32((uint8_t *)"{i\x01nL\x00\x00\x00\x00\xff\xff\xff\xff}", 14, path,
                                  &outU32));
    SSF_ASSERT(outU32 == 4294967295ull);
    SSF_ASSERT(SSFUBJsonGetUInt32((uint8_t *)"{i\x01nL\xff\xff\xff\xff\xff\xff\xff\xff}", 14, path,
                                  &outU32) == false);
    SSF_ASSERT(SSFUBJsonGetUInt32((uint8_t *)"{i\x01nL\xff\xff\xff\xff\xff\xff\xff\x80}", 14, path,
                                  &outU32) == false);

    /* SSFUBJsonGetInt64() */
    SSF_ASSERT(SSFUBJsonGetInt64((uint8_t *)"{i\x01ni\x01}", 7, path, &outI64));
    SSF_ASSERT(outI64 == 1ll);
    SSF_ASSERT(SSFUBJsonGetInt64((uint8_t *)"{i\x01ni\x7f}", 7, path, &outI64));
    SSF_ASSERT(outI64 == 127ll);
    SSF_ASSERT(SSFUBJsonGetInt64((uint8_t *)"{i\x01ni\x80}", 7, path, &outI64));
    SSF_ASSERT(outI64 == -128ll);
    SSF_ASSERT(SSFUBJsonGetInt64((uint8_t *)"{i\x01ni\xff}", 7, path, &outI64));
    SSF_ASSERT(outI64 == -1ll);
    SSF_ASSERT(SSFUBJsonGetInt64((uint8_t *)"{i\x01nU\x01}", 7, path, &outI64));
    SSF_ASSERT(outI64 == 1ll);
    SSF_ASSERT(SSFUBJsonGetInt64((uint8_t *)"{i\x01nU\x7f}", 7, path, &outI64));
    SSF_ASSERT(outI64 == 127ll);
    SSF_ASSERT(SSFUBJsonGetInt64((uint8_t *)"{i\x01nU\x80}", 7, path, &outI64));
    SSF_ASSERT(outI64 == 128ll);
    SSF_ASSERT(SSFUBJsonGetInt64((uint8_t *)"{i\x01nU\xff}", 7, path, &outI64));
    SSF_ASSERT(outI64 == 255ll);
    SSF_ASSERT(SSFUBJsonGetInt64((uint8_t *)"{i\x01nI\x00\x01}", 8, path, &outI64));
    SSF_ASSERT(outI64 == 1ll);
    SSF_ASSERT(SSFUBJsonGetInt64((uint8_t *)"{i\x01nI\x00\x7f}", 8, path, &outI64));
    SSF_ASSERT(outI64 == 127ll);
    SSF_ASSERT(SSFUBJsonGetInt64((uint8_t *)"{i\x01nI\x00\x80}", 8, path, &outI64));
    SSF_ASSERT(outI64 == 128ll);
    SSF_ASSERT(SSFUBJsonGetInt64((uint8_t *)"{i\x01nI\x7f\xff}", 8, path, &outI64));
    SSF_ASSERT(outI64 == 32767ll);
    SSF_ASSERT(SSFUBJsonGetInt64((uint8_t *)"{i\x01nI\xff\x7f}", 8, path, &outI64));
    SSF_ASSERT(outI64 == -129ll);
    SSF_ASSERT(SSFUBJsonGetInt64((uint8_t *)"{i\x01nI\x80\x00}", 8, path, &outI64));
    SSF_ASSERT(outI64 == -32768ll);
    SSF_ASSERT(SSFUBJsonGetInt64((uint8_t *)"{i\x01nI\xff\x80}", 8, path, &outI64));
    SSF_ASSERT(outI64 == -128ll);
    SSF_ASSERT(SSFUBJsonGetInt64((uint8_t *)"{i\x01nI\xff\xff}", 8, path, &outI64));
    SSF_ASSERT(outI64 == -1ll);
    SSF_ASSERT(SSFUBJsonGetInt64((uint8_t *)"{i\x01nl\x00\x00\x00\x01}", 10, path, &outI64));
    SSF_ASSERT(outI64 == 1ll);
    SSF_ASSERT(SSFUBJsonGetInt64((uint8_t *)"{i\x01nl\x00\x00\x00\x7f}", 10, path, &outI64));
    SSF_ASSERT(outI64 == 127ll);
    SSF_ASSERT(SSFUBJsonGetInt64((uint8_t *)"{i\x01nl\x00\x00\x00\x80}", 10, path, &outI64));
    SSF_ASSERT(outI64 == 128ll);
    SSF_ASSERT(SSFUBJsonGetInt64((uint8_t *)"{i\x01nl\x00\x00\x7f\xff}", 10, path, &outI64));
    SSF_ASSERT(outI64 == 32767ll);
    SSF_ASSERT(SSFUBJsonGetInt64((uint8_t *)"{i\x01nl\xff\xff\x80\x00}", 10, path, &outI64));
    SSF_ASSERT(outI64 == -32768ll);
    SSF_ASSERT(SSFUBJsonGetInt64((uint8_t *)"{i\x01nl\x80\x00\x00\x00}", 10, path, &outI64));
    SSF_ASSERT(outI64 == -2147483648ll);
    SSF_ASSERT(SSFUBJsonGetInt64((uint8_t *)"{i\x01nl\x7f\xff\xff\xff}", 10, path, &outI64));
    SSF_ASSERT(outI64 == 2147483647ll);
    SSF_ASSERT(SSFUBJsonGetInt64((uint8_t *)"{i\x01nl\xff\xff\x7f\xff}", 10, path, &outI64));
    SSF_ASSERT(outI64 == -32769ll);
    SSF_ASSERT(SSFUBJsonGetInt64((uint8_t *)"{i\x01nl\x00\x00\x80\x00}", 10, path, &outI64));
    SSF_ASSERT(outI64 == 32768ll);
    SSF_ASSERT(SSFUBJsonGetInt64((uint8_t *)"{i\x01nl\xff\xff\xff\x7f}", 10, path, &outI64));
    SSF_ASSERT(outI64 == -129ll);
    SSF_ASSERT(SSFUBJsonGetInt64((uint8_t *)"{i\x01nl\xff\xff\xff\xff}", 10, path, &outI64));
    SSF_ASSERT(outI64 == -1ll);
    SSF_ASSERT(SSFUBJsonGetInt64((uint8_t *)"{i\x01nI\xff\x80}", 8, path, &outI64));
    SSF_ASSERT(outI64 == -128ll);
    SSF_ASSERT(SSFUBJsonGetInt64((uint8_t *)"{i\x01nL\x00\x00\x00\x00\x00\x00\x00\x01}", 14, path,
                                 &outI64));
    SSF_ASSERT(outI64 == 1ll);
    SSF_ASSERT(SSFUBJsonGetInt64((uint8_t *)"{i\x01nL\x00\x00\x00\x00\x00\x00\x00\x7f}", 14, path,
                                 &outI64));
    SSF_ASSERT(outI64 == 127ll);
    SSF_ASSERT(SSFUBJsonGetInt64((uint8_t *)"{i\x01nL\x00\x00\x00\x00\x00\x00\x00\x80}", 14, path,
                                 &outI64));
    SSF_ASSERT(outI64 == 128ll);
    SSF_ASSERT(SSFUBJsonGetInt64((uint8_t *)"{i\x01nL\x00\x00\x00\x00\x00\x00\x7f\xff}", 14, path,
                                 &outI64));
    SSF_ASSERT(outI64 == 32767ll);
    SSF_ASSERT(SSFUBJsonGetInt64((uint8_t *)"{i\x01nL\x00\x00\x00\x00\x00\x00\x80\x00}", 14, path,
                                 &outI64));
    SSF_ASSERT(outI64 == 32768ll);
    SSF_ASSERT(SSFUBJsonGetInt64((uint8_t *)"{i\x01nL\xff\xff\xff\xff\xff\xff\x80\x00}", 14, path,
                                 &outI64));
    SSF_ASSERT(outI64 == -32768ll);
    SSF_ASSERT(SSFUBJsonGetInt64((uint8_t *)"{i\x01nL\xff\xff\xff\xff\xff\xff\x7f\xff}", 14, path,
                                 &outI64));
    SSF_ASSERT(outI64 == -32769ll);
    SSF_ASSERT(SSFUBJsonGetInt64((uint8_t *)"{i\x01nL\xff\xff\xff\xff\x80\x00\x00\x00}", 14, path,
                                 &outI64));
    SSF_ASSERT(outI64 == -2147483648ll);
    SSF_ASSERT(SSFUBJsonGetInt64((uint8_t *)"{i\x01nL\xff\xff\xff\xff\x7f\xff\xff\xff}", 14, path,
                                 &outI64));
    SSF_ASSERT(SSFUBJsonGetInt64((uint8_t *)"{i\x01nL\x00\x00\x00\x00\x7f\xff\xff\xff}", 14, path,
                                 &outI64));
    SSF_ASSERT(outI64 == 2147483647ll);
    SSF_ASSERT(SSFUBJsonGetInt64((uint8_t *)"{i\x01nL\x00\x00\x00\x00\x80\x00\x00\x00}", 14, path,
                                 &outI64));
    SSF_ASSERT(SSFUBJsonGetInt64((uint8_t *)"{i\x01nL\xff\xff\xff\xff\xff\xff\xff\x7f}", 14, path,
                                 &outI64));
    SSF_ASSERT(outI64 == -129ll);
    SSF_ASSERT(SSFUBJsonGetInt64((uint8_t *)"{i\x01nL\xff\xff\xff\xff\xff\xff\xff\xff}", 14, path,
                                 &outI64));
    SSF_ASSERT(outI64 == -1ll);
    SSF_ASSERT(SSFUBJsonGetInt64((uint8_t *)"{i\x01nL\xff\xff\xff\xff\xff\xff\xff\x80}", 14, path,
                                 &outI64));
    SSF_ASSERT(outI64 == -128ll);

    /* SSFUBJsonGetUInt64() */
    SSF_ASSERT(SSFUBJsonGetUInt64((uint8_t *)"{i\x01ni\x01}", 7, path, &outU64));
    SSF_ASSERT(outU64 == 1ull);
    SSF_ASSERT(SSFUBJsonGetUInt64((uint8_t *)"{i\x01ni\x7f}", 7, path, &outU64));
    SSF_ASSERT(outU64 == 127ull);
    SSF_ASSERT(SSFUBJsonGetUInt64((uint8_t *)"{i\x01ni\x80}", 7, path, &outU64) == false);
    SSF_ASSERT(SSFUBJsonGetUInt64((uint8_t *)"{i\x01ni\xff}", 7, path, &outU64) == false);
    SSF_ASSERT(SSFUBJsonGetUInt64((uint8_t *)"{i\x01nU\x01}", 7, path, &outU64));
    SSF_ASSERT(outU64 == 1ull);
    SSF_ASSERT(SSFUBJsonGetUInt64((uint8_t *)"{i\x01nU\x7f}", 7, path, &outU64));
    SSF_ASSERT(outU64 == 127ull);
    SSF_ASSERT(SSFUBJsonGetUInt64((uint8_t *)"{i\x01nU\x80}", 7, path, &outU64));
    SSF_ASSERT(outU64 == 128ull);
    SSF_ASSERT(SSFUBJsonGetUInt64((uint8_t *)"{i\x01nU\xff}", 7, path, &outU64));
    SSF_ASSERT(outU64 == 255ull);
    SSF_ASSERT(SSFUBJsonGetUInt64((uint8_t *)"{i\x01nI\x00\x01}", 8, path, &outU64));
    SSF_ASSERT(outU64 == 1ull);
    SSF_ASSERT(SSFUBJsonGetUInt64((uint8_t *)"{i\x01nI\x00\x7f}", 8, path, &outU64));
    SSF_ASSERT(outU64 == 127ull);
    SSF_ASSERT(SSFUBJsonGetUInt64((uint8_t *)"{i\x01nI\x00\x80}", 8, path, &outU64));
    SSF_ASSERT(outU64 == 128ull);
    SSF_ASSERT(SSFUBJsonGetUInt64((uint8_t *)"{i\x01nI\x7f\xff}", 8, path, &outU64));
    SSF_ASSERT(outU64 == 32767ull);
    SSF_ASSERT(SSFUBJsonGetUInt64((uint8_t *)"{i\x01nI\xff\x7f}", 8, path, &outU64) == false);
    SSF_ASSERT(SSFUBJsonGetUInt64((uint8_t *)"{i\x01nI\x80\x00}", 8, path, &outU64) == false);
    SSF_ASSERT(SSFUBJsonGetUInt64((uint8_t *)"{i\x01nI\xff\x80}", 8, path, &outU64) == false);
    SSF_ASSERT(SSFUBJsonGetUInt64((uint8_t *)"{i\x01nI\xff\xff}", 8, path, &outU64) == false);
    SSF_ASSERT(SSFUBJsonGetUInt64((uint8_t *)"{i\x01nl\x00\x00\x00\x01}", 10, path, &outU64));
    SSF_ASSERT(outU64 == 1ull);
    SSF_ASSERT(SSFUBJsonGetUInt64((uint8_t *)"{i\x01nl\x00\x00\x00\x7f}", 10, path, &outU64));
    SSF_ASSERT(outU64 == 127ull);
    SSF_ASSERT(SSFUBJsonGetUInt64((uint8_t *)"{i\x01nl\x00\x00\x00\x80}", 10, path, &outU64));
    SSF_ASSERT(outU64 == 128ull);
    SSF_ASSERT(SSFUBJsonGetUInt64((uint8_t *)"{i\x01nl\x00\x00\x7f\xff}", 10, path, &outU64));
    SSF_ASSERT(outU64 == 32767ull);
    SSF_ASSERT(SSFUBJsonGetUInt64((uint8_t *)"{i\x01nl\xff\xff\x80\x00}", 10, path,
                                  &outU64) == false);
    SSF_ASSERT(SSFUBJsonGetUInt64((uint8_t *)"{i\x01nl\x80\x00\x00\x00}", 10, path,
                                  &outU64) == false);
    SSF_ASSERT(SSFUBJsonGetUInt64((uint8_t *)"{i\x01nl\x7f\xff\xff\xff}", 10, path, &outU64));
    SSF_ASSERT(outU64 == 2147483647ull);
    SSF_ASSERT(SSFUBJsonGetUInt64((uint8_t *)"{i\x01nl\xff\xff\x7f\xff}", 10, path,
                                  &outU64) == false);
    SSF_ASSERT(SSFUBJsonGetUInt64((uint8_t *)"{i\x01nl\x00\x00\x80\x00}", 10, path, &outU64));
    SSF_ASSERT(outU64 == 32768ull);
    SSF_ASSERT(SSFUBJsonGetUInt64((uint8_t *)"{i\x01nl\xff\xff\xff\x7f}", 10, path,
                                  &outU64) == false);
    SSF_ASSERT(SSFUBJsonGetUInt64((uint8_t *)"{i\x01nl\xff\xff\xff\xff}", 10, path,
                                  &outU64) == false);
    SSF_ASSERT(SSFUBJsonGetUInt64((uint8_t *)"{i\x01nL\x00\x00\x00\x00\x00\x00\x00\x01}", 14, path,
                                  &outU64));
    SSF_ASSERT(outU64 == 1ull);
    SSF_ASSERT(SSFUBJsonGetUInt64((uint8_t *)"{i\x01nL\x00\x00\x00\x00\x00\x00\x00\x7f}", 14, path,
                                  &outU64));
    SSF_ASSERT(outU64 == 127ull);
    SSF_ASSERT(SSFUBJsonGetUInt64((uint8_t *)"{i\x01nL\x00\x00\x00\x00\x00\x00\x00\x80}", 14, path,
                                  &outU64));
    SSF_ASSERT(outU64 == 128ull);
    SSF_ASSERT(SSFUBJsonGetUInt64((uint8_t *)"{i\x01nL\x00\x00\x00\x00\x00\x00\x7f\xff}", 14, path,
                                  &outU64));
    SSF_ASSERT(outU64 == 32767ull);
    SSF_ASSERT(SSFUBJsonGetUInt64((uint8_t *)"{i\x01nL\x00\x00\x00\x00\x00\x00\x80\x00}", 14, path,
                                  &outU64));
    SSF_ASSERT(outU64 == 32768ull);
    SSF_ASSERT(SSFUBJsonGetUInt64((uint8_t *)"{i\x01nL\xff\xff\xff\xff\xff\xff\x80\x00}", 14, path,
                                  &outU64) == false);
    SSF_ASSERT(SSFUBJsonGetUInt64((uint8_t *)"{i\x01nL\xff\xff\xff\xff\xff\xff\x7f\xff}", 14, path,
                                  &outU64) == false);
    SSF_ASSERT(SSFUBJsonGetUInt64((uint8_t *)"{i\x01nL\xff\xff\xff\xff\x80\x00\x00\x00}", 14, path,
                                  &outU64) == false);
    SSF_ASSERT(SSFUBJsonGetUInt64((uint8_t *)"{i\x01nL\xff\xff\xff\xff\x7f\xff\xff\xff}", 14, path,
                                  &outU64) == false);
    SSF_ASSERT(SSFUBJsonGetUInt64((uint8_t *)"{i\x01nL\x00\x00\x00\x00\x7f\xff\xff\xff}", 14, path,
                                  &outU64));
    SSF_ASSERT(outU64 == 2147483647ull);
    SSF_ASSERT(SSFUBJsonGetUInt64((uint8_t *)"{i\x01nL\x00\x00\x00\x00\x80\x00\x00\x00}", 14, path,
                                  &outU64));
    SSF_ASSERT(outU64 == 2147483648ull);
    SSF_ASSERT(SSFUBJsonGetUInt64((uint8_t *)"{i\x01nL\x00\x00\x00\x00\xff\xff\xff\xff}", 14, path,
                                  &outU64));
    SSF_ASSERT(outU64 == 4294967295ull);
    SSF_ASSERT(SSFUBJsonGetUInt64((uint8_t *)"{i\x01nL\xff\xff\xff\xff\xff\xff\xff\xff}", 14, path,
                                  &outU64) == false);
    SSF_ASSERT(SSFUBJsonGetUInt64((uint8_t *)"{i\x01nL\xff\xff\xff\xff\xff\xff\xff\x80}", 14, path,
                                  &outU64) == false);

    /* Validate parser can determine if valid */
    for (i = 0; i < (sizeof(_ubjs) / sizeof(SSFUBJSONUT_t)); i++)
    {
        SSF_ASSERT(SSFUBJsonIsValid(_ubjs[i].js, _ubjs[i].jsLen) == _ubjs[i].isValid);
        if (_ubjs[i].isValid)
        {
            SSF_ASSERT(SSFUBJsonIsValid(_ubjs[i].js, _ubjs[i].jsLen + 1) == false);
            if (_ubjs[i].jsLen >= 1)
            {
                for (j = 0; j < _ubjs[i].jsLen; j++)
                {
                    SSF_ASSERT(SSFUBJsonIsValid(_ubjs[i].js, j) == false);
                }
            }
        }
    }

    /* Validate parser on number types */
    memset(path, 0, sizeof(path));
    SSF_GPATH_SET_KEY(path[0], "n");
    for (i = 0; i < UBJTS_NUM_ITEMS(_ubjtsTypeNumber, sizeof(SSFUBJSONNUM_t)); i++)
    {
        SSF_ASSERT(SSFUBJsonGetType(_ubjtsTypeNumber[i].js, _ubjtsTypeNumber[i].jsLen,
                                    path) == _ubjtsTypeNumber[i].type);
    }

    /* Validate parser on string types */
    memset(path, 0, sizeof(path));
    SSF_GPATH_SET_KEY(path[0], "s");
    for (i = 0; i < UBJTS_NUM_ITEMS(_ubjtsTypeString, sizeof(SSFUBJSONSTR_t)); i++)
    {
        SSF_ASSERT(SSFUBJsonGetType(_ubjtsTypeString[i].js, _ubjtsTypeString[i].jsLen,
                                    path) == SSF_UBJSON_TYPE_STRING);
    }

    /* Validate parser on object types */
    memset(path, 0, sizeof(path));
    SSF_GPATH_SET_KEY(path[0], "o");
    for (i = 0; i < UBJTS_NUM_ITEMS(_ubjtsTypeObject, sizeof(SSFUBJSONOBJ_t)); i++)
    {
        SSF_ASSERT(SSFUBJsonGetType(_ubjtsTypeObject[i].js, _ubjtsTypeObject[i].jsLen,
                                    path) == SSF_UBJSON_TYPE_OBJECT);
    }
    SSF_GPATH_SET_KEY(path[1], "o2");
    SSF_ASSERT(SSFUBJsonGetType((uint8_t *)"{i\x01o{i\x02o2{}}}", 13,
                                path) == SSF_UBJSON_TYPE_OBJECT);

    SSF_GPATH_SET_INDEX(path[2], &aidx1);
    aidx1 = 0;
    SSF_ASSERT(SSFUBJsonGetType((uint8_t *)"{i\x01o{i\x02o2[{}i\x08]}}", 17,
                                path) == SSF_UBJSON_TYPE_OBJECT);
    aidx1 = 1;
    SSF_ASSERT(SSFUBJsonGetType((uint8_t *)"{i\x01o{i\x02o2[{}i\x08]}}", 17,
                                path) == SSF_UBJSON_TYPE_NUMBER_INT8);

    /* Validate parser on array types */
    memset(path, 0, sizeof(path));
    SSF_GPATH_SET_KEY(path[0], "a");
    for (i = 0; i < UBJTS_NUM_ITEMS(_ubjtsTypeArray, sizeof(SSFUBJSONARR_t)); i++)
    {
        SSF_ASSERT(SSFUBJsonGetType(_ubjtsTypeArray[i].js, _ubjtsTypeArray[i].jsLen,
                                    path) == SSF_UBJSON_TYPE_ARRAY);
    }
    SSF_ASSERT(SSFUBJsonGetType((uint8_t *)"{i\x01" "a[[]i\x03]}", 11,
                                path) == SSF_UBJSON_TYPE_ARRAY);
    SSF_GPATH_SET_INDEX(path[1], &aidx1);
    aidx1 = 0;
    SSF_ASSERT(SSFUBJsonGetType((uint8_t *)"{i\x01" "a[[]i\x03]}", 11,
                                path) == SSF_UBJSON_TYPE_ARRAY);
    aidx1 = 1;
    SSF_ASSERT(SSFUBJsonGetType((uint8_t *)"{i\x01" "a[[]i\x03]}", 11,
                                path) == SSF_UBJSON_TYPE_NUMBER_INT8);

    /* Validate parser on true, false, null types */
    memset(path, 0, sizeof(path));
    SSF_GPATH_SET_KEY(path[0], "t");
    SSF_ASSERT(SSFUBJsonGetType((uint8_t *)"{i\x01tT}", 6, path) == SSF_UBJSON_TYPE_TRUE);
    SSF_GPATH_SET_KEY(path[0], "f");
    SSF_ASSERT(SSFUBJsonGetType((uint8_t *)"{i\x01" "fF}", 6, path) == SSF_UBJSON_TYPE_FALSE);
    SSF_GPATH_SET_KEY(path[0], "n");
    SSF_ASSERT(SSFUBJsonGetType((uint8_t *)"{i\x01nZ}", 6, path) == SSF_UBJSON_TYPE_NULL);
    SSF_ASSERT(SSFUBJsonGetType((uint8_t *)"{i\x01n}", 5, path) == SSF_UBJSON_TYPE_ERROR);

    /* Read string types */
    memset(path, 0, sizeof(path));
    SSF_GPATH_SET_KEY(path[0], "s");
    memset(outStr, 0xff, sizeof(outStr));
    outStrLen = sizeof(outStr) + 1;
    SSF_ASSERT(SSFUBJsonGetString((uint8_t *)"{i\x01sSi\x05world}", 13, path, outStr,
                                  sizeof(outStr), &outStrLen));
    SSF_ASSERT_TEST(SSFUBJsonGetString((uint8_t*)"{i\x01sSi\x05world}", 13, path, outStr, 0,
                                       &outStrLen));

    SSF_ASSERT(outStrLen == 5);
    SSF_ASSERT(memcmp(outStr, "world", outStrLen) == 0);
    SSF_ASSERT(outStr[outStrLen] == 0);

    memset(outStr, 0xff, sizeof(outStr));
    outStrLen = sizeof(outStr) + 1;
    SSF_ASSERT(SSFUBJsonGetString((uint8_t *)"{i\x01sSi\x00}", 8, path, outStr, sizeof(outStr),
                                  &outStrLen));
    SSF_ASSERT(outStrLen == 0);
    SSF_ASSERT(outStr[outStrLen] == 0);

    memset(outStr, 0xff, sizeof(outStr));
    outStrLen = sizeof(outStr) + 1;
    SSF_ASSERT(SSFUBJsonGetString((uint8_t *)"{i\x01sSi\x05w\trld}", 13, path, outStr,
                                  sizeof(outStr), &outStrLen));
    SSF_ASSERT(outStrLen == 5);
    SSF_ASSERT(memcmp(outStr, "w\trld", outStrLen) == 0);
    SSF_ASSERT(outStr[outStrLen] == 0);

    /* Read float type */
    memset(path, 0, sizeof(path));
    SSF_GPATH_SET_KEY(path[0], "f");
    outFloat = -1;
    SSF_ASSERT(SSFUBJsonGetFloat((uint8_t *)"{i\x01" "fdO\x00\x00\x00}", 10, path, &outFloat));
    SSF_ASSERT((outFloat >= 2147483647.0) && (outFloat <= 2147483649.0));

    /* Read double type */
    memset(path, 0, sizeof(path));
    SSF_GPATH_SET_KEY(path[0], "d");
    outDouble = -1;
    SSF_ASSERT(SSFUBJsonGetDouble((uint8_t *)"{i\x01" "dDA\xE0\x00\x00\x1F\x9C\x08" "1}", 14, path,
                                  &outDouble));
    SSF_ASSERT((outDouble >= 2147483899.0) && (outDouble <= 2147483901.0));
    SSF_ASSERT(SSFUBJsonGetDouble((uint8_t *)"{i\x01" "ddO\x00\x00\x00}", 10, path, &outDouble));
    SSF_ASSERT((outDouble >= 2147483647.0) && (outDouble <= 2147483649.0));

    /* Read int types */
    memset(path, 0, sizeof(path));
    SSF_GPATH_SET_KEY(path[0], "n");
    outI8 = -1;
    outU8 = 255;
    outI16 = -1;
    outI32 = -1;
    outI64 = -1;
    SSF_ASSERT(SSFUBJsonGetInt8((uint8_t *)"{i\x01ni\x01}", 7, path, &outI8));
    SSF_ASSERT(outI8 == 1);
    SSF_ASSERT(SSFUBJsonGetUInt8((uint8_t *)"{i\x01nU\x81}", 7, path, &outU8));
    SSF_ASSERT(outU8 == 129);
    SSF_ASSERT(SSFUBJsonGetInt16((uint8_t *)"{i\x01nI\x12" "4}", 8, path, &outI16));
    SSF_ASSERT(outI16 == 0x1234);
    SSF_ASSERT(SSFUBJsonGetInt32((uint8_t *)"{i\x01nl\x7F\xFF\xFF\xFF}", 10, path, &outI32));
    SSF_ASSERT(outI32 == 0x7fffffffl);
    SSF_ASSERT(SSFUBJsonGetInt64((uint8_t *)"{i\x01nL\x00\x00\x00\x00\x80\x00\x00\x00}", 14, path,
                                 &outI64));
    SSF_ASSERT(outI64 == 0x0000000080000000ll);

    memset(path, 0, sizeof(path));
    aidx1 = 0;
    SSF_GPATH_SET_INDEX(path[0], &aidx1);
    SSF_ASSERT(SSFUBJsonGetInt64((uint8_t*)"[U\x12]", 4, path, &outI64));
    SSF_ASSERT(outI64 == 0x12ll);

    memset(jsOut, 0xff, sizeof(jsOut));
    jsOutStart = 0;
    jsOutEnd = (size_t)-1;
    SSF_ASSERT(SSFUBJsonPrintObject(jsOut, sizeof(jsOut), jsOutStart, &jsOutEnd, NULL, NULL));
    SSF_ASSERT(SSFUBJsonIsValid(jsOut, jsOutEnd));
    SSF_ASSERT(jsOutEnd == 2);
    SSF_ASSERT(memcmp(jsOut, "{}", jsOutEnd) == 0);
    memset(jsOut, 0xff, sizeof(jsOut));
    jsOutStart = 0;
    jsOutEnd = (size_t)-1;
    SSF_ASSERT(SSFUBJsonPrintArray(jsOut, sizeof(jsOut), jsOutStart, &jsOutEnd, NULL, NULL));
    SSF_ASSERT(SSFUBJsonIsValid(jsOut, jsOutEnd));
    SSF_ASSERT(jsOutEnd == 2);
    SSF_ASSERT(memcmp(jsOut, "[]", jsOutEnd) == 0);
    memset(jsOut, 0xff, sizeof(jsOut));
    jsOutStart = 0;
    jsOutEnd = (size_t)-1;
    SSF_ASSERT(SSFUBJsonPrintString(jsOut, sizeof(jsOut), jsOutStart, &jsOutEnd, "hello"));
    SSF_ASSERT(SSFUBJsonIsValid(jsOut, jsOutEnd) == false);
    SSF_ASSERT(jsOutEnd == 8);
    SSF_ASSERT(memcmp(jsOut, "SU\x5hello", jsOutEnd) == 0);
    memset(jsOut, 0xff, sizeof(jsOut));
    jsOutStart = 0;
    jsOutEnd = (size_t)-1;
    SSF_ASSERT(SSFUBJsonPrintString(jsOut, sizeof(jsOut), jsOutStart, &jsOutEnd, ""));
    SSF_ASSERT(SSFUBJsonIsValid(jsOut, jsOutEnd) == false);
    SSF_ASSERT(jsOutEnd == 3);
    SSF_ASSERT(memcmp(jsOut, "SU\x0", jsOutEnd) == 0);

    memset(jsOut, 0xff, sizeof(jsOut));
    jsOutStart = 0;
    jsOutEnd = (size_t)-1;
    SSF_ASSERT(SSFUBJsonPrintTrue(jsOut, sizeof(jsOut), jsOutStart, &jsOutEnd));
    SSF_ASSERT(SSFUBJsonIsValid(jsOut, jsOutEnd) == false);
    SSF_ASSERT(jsOutEnd == 1);
    SSF_ASSERT(memcmp(jsOut, "T", jsOutEnd) == 0);

    memset(jsOut, 0xff, sizeof(jsOut));
    jsOutStart = 0;
    jsOutEnd = (size_t)-1;
    SSF_ASSERT(SSFUBJsonPrintFalse(jsOut, sizeof(jsOut), jsOutStart, &jsOutEnd));
    SSF_ASSERT(SSFUBJsonIsValid(jsOut, jsOutEnd) == false);
    SSF_ASSERT(jsOutEnd == 1);
    SSF_ASSERT(memcmp(jsOut, "F", jsOutEnd) == 0);

    memset(jsOut, 0xff, sizeof(jsOut));
    jsOutStart = 0;
    jsOutEnd = (size_t)-1;
    SSF_ASSERT(SSFUBJsonPrintNull(jsOut, sizeof(jsOut), jsOutStart, &jsOutEnd));
    SSF_ASSERT(SSFUBJsonIsValid(jsOut, jsOutEnd) == false);
    SSF_ASSERT(jsOutEnd == 1);
    SSF_ASSERT(memcmp(jsOut, "Z", jsOutEnd) == 0);

    memset(jsOut, 0xff, sizeof(jsOut));
    jsOutStart = 0;
    jsOutEnd = (size_t)-1;
    SSF_ASSERT(SSFUBJsonPrintLabel(jsOut, sizeof(jsOut), jsOutStart, &jsOutEnd, "hello"));
    SSF_ASSERT(SSFUBJsonIsValid(jsOut, jsOutEnd) == false);
    SSF_ASSERT(jsOutEnd == 7);
    SSF_ASSERT(memcmp(jsOut, "U\x05hello", jsOutEnd) == 0);

    memset(jsOut, 0xff, sizeof(jsOut));
    jsOutStart = 0;
    jsOutEnd = (size_t)-1;
    SSF_ASSERT(SSFUBJsonPrintObject(jsOut, sizeof(jsOut), jsOutStart, &jsOutEnd, _SSFUBJsonPrintFn1,
                                    "world"));
    SSF_ASSERT(SSFUBJsonIsValid(jsOut, jsOutEnd));
    SSF_ASSERT(jsOutEnd == 17);
    SSF_ASSERT(memcmp(jsOut, "{U\x05helloSU\x05world}", jsOutEnd) == 0);

    memset(jsOut, 0xff, sizeof(jsOut));
    jsOutStart = 0;
    jsOutEnd = (size_t)-1;
    SSF_ASSERT(SSFUBJsonPrintInt(jsOut, sizeof(jsOut), jsOutStart, &jsOutEnd, (int64_t)0, false,
                                 0));
    SSF_ASSERT(jsOutEnd == 2);
    SSF_ASSERT(memcmp(jsOut, "i\x00", jsOutEnd) == 0);
    jsOutStart = 0;
    jsOutEnd = (size_t)-1;
    SSF_ASSERT(SSFUBJsonPrintInt(jsOut, sizeof(jsOut), jsOutStart, &jsOutEnd, (int64_t)1, false,
                                 0));
    SSF_ASSERT(jsOutEnd == 2);
    SSF_ASSERT(memcmp(jsOut, "i\x01", jsOutEnd) == 0);
    jsOutStart = 0;
    jsOutEnd = (size_t)-1;
    SSF_ASSERT(SSFUBJsonPrintInt(jsOut, sizeof(jsOut), jsOutStart, &jsOutEnd, (int64_t)127l, false,
                                 0));
    SSF_ASSERT(jsOutEnd == 2);
    SSF_ASSERT(memcmp(jsOut, "i\x7f", jsOutEnd) == 0);
    jsOutStart = 0;
    jsOutEnd = (size_t)-1;
    SSF_ASSERT(SSFUBJsonPrintInt(jsOut, sizeof(jsOut), jsOutStart, &jsOutEnd, (int64_t)128l, false,
                                 0));
    SSF_ASSERT(jsOutEnd == 2);
    SSF_ASSERT(memcmp(jsOut, "U\x80", jsOutEnd) == 0);
    jsOutStart = 0;
    jsOutEnd = (size_t)-1;
    SSF_ASSERT(SSFUBJsonPrintInt(jsOut, sizeof(jsOut), jsOutStart, &jsOutEnd, (int64_t)255l, false,
                                 0));
    SSF_ASSERT(jsOutEnd == 2);
    SSF_ASSERT(memcmp(jsOut, "U\xff", jsOutEnd) == 0);
    jsOutStart = 0;
    jsOutEnd = (size_t)-1;
    SSF_ASSERT(SSFUBJsonPrintInt(jsOut, sizeof(jsOut), jsOutStart, &jsOutEnd, (int64_t)256l, false,
                                 0));
    SSF_ASSERT(jsOutEnd == 3);
    SSF_ASSERT(memcmp(jsOut, "I\x01\x00", jsOutEnd) == 0);
    jsOutStart = 0;
    jsOutEnd = (size_t)-1;
    SSF_ASSERT(SSFUBJsonPrintInt(jsOut, sizeof(jsOut), jsOutStart, &jsOutEnd, (int64_t)32767l,
                                 false, 0));
    SSF_ASSERT(jsOutEnd == 3);
    SSF_ASSERT(memcmp(jsOut, "I\x7f\xff", jsOutEnd) == 0);
    jsOutStart = 0;
    jsOutEnd = (size_t)-1;
    SSF_ASSERT(SSFUBJsonPrintInt(jsOut, sizeof(jsOut), jsOutStart, &jsOutEnd, (int64_t)32768l,
                                 false, 0));
    SSF_ASSERT(jsOutEnd == 5);
    SSF_ASSERT(memcmp(jsOut, "l\x00\x00\x80\x00", jsOutEnd) == 0);
    jsOutStart = 0;
    jsOutEnd = (size_t)-1;
    SSF_ASSERT(SSFUBJsonPrintInt(jsOut, sizeof(jsOut), jsOutStart, &jsOutEnd, (int64_t)2147483647l,
                                 false, 0));
    SSF_ASSERT(jsOutEnd == 5);
    SSF_ASSERT(memcmp(jsOut, "l\x7f\xff\xff\xff", jsOutEnd) == 0);
    jsOutStart = 0;
    jsOutEnd = (size_t)-1;
    SSF_ASSERT(SSFUBJsonPrintInt(jsOut, sizeof(jsOut), jsOutStart, &jsOutEnd, (int64_t)2147483648l,
                                 false, 0));
    SSF_ASSERT(jsOutEnd == 9);
    SSF_ASSERT(memcmp(jsOut, "L\x00\x00\x00\x00\x80\x00\x00\x00", jsOutEnd) == 0);
    jsOutStart = 0;
    jsOutEnd = (size_t)-1;
    SSF_ASSERT(SSFUBJsonPrintInt(jsOut, sizeof(jsOut), jsOutStart, &jsOutEnd, (int64_t)4294967296l,
                                 false, 0));
    SSF_ASSERT(jsOutEnd == 9);
    SSF_ASSERT(memcmp(jsOut, "L\x00\x00\x00\x01\x00\x00\x00\x00", jsOutEnd) == 0);
    jsOutStart = 0;
    jsOutEnd = (size_t)-1;
    SSF_ASSERT(SSFUBJsonPrintInt(jsOut, sizeof(jsOut), jsOutStart, &jsOutEnd, (int64_t)-1l, false,
                                 0));
    SSF_ASSERT(jsOutEnd == 2);
    SSF_ASSERT(memcmp(jsOut, "i\xff", jsOutEnd) == 0);
    jsOutStart = 0;
    jsOutEnd = (size_t)-1;
    SSF_ASSERT(SSFUBJsonPrintInt(jsOut, sizeof(jsOut), jsOutStart, &jsOutEnd, (int64_t)-128l, false,
                                 0));
    SSF_ASSERT(jsOutEnd == 2);
    SSF_ASSERT(memcmp(jsOut, "i\x80", jsOutEnd) == 0);
    jsOutStart = 0;
    jsOutEnd = (size_t)-1;
    SSF_ASSERT(SSFUBJsonPrintInt(jsOut, sizeof(jsOut), jsOutStart, &jsOutEnd, (int64_t)-129l, false,
                                 0));
    SSF_ASSERT(jsOutEnd == 3);
    SSF_ASSERT(memcmp(jsOut, "I\xff\x7f", jsOutEnd) == 0);
    jsOutStart = 0;
    jsOutEnd = (size_t)-1;
    SSF_ASSERT(SSFUBJsonPrintInt(jsOut, sizeof(jsOut), jsOutStart, &jsOutEnd, (int64_t)-32768l,
                                 false, 0));
    SSF_ASSERT(jsOutEnd == 3);
    SSF_ASSERT(memcmp(jsOut, "I\x80\x00", jsOutEnd) == 0);
    jsOutStart = 0;
    jsOutEnd = (size_t)-1;
    SSF_ASSERT(SSFUBJsonPrintInt(jsOut, sizeof(jsOut), jsOutStart, &jsOutEnd, (int64_t)-32769l,
                                 false, 0));
    SSF_ASSERT(jsOutEnd == 5);
    SSF_ASSERT(memcmp(jsOut, "l\xff\xff\x7f\xff", jsOutEnd) == 0);
    jsOutStart = 0;
    jsOutEnd = (size_t)-1;
    SSF_ASSERT(SSFUBJsonPrintInt(jsOut, sizeof(jsOut), jsOutStart, &jsOutEnd,
                                 (int64_t)-2147483648ll, false, 0));
    SSF_ASSERT(jsOutEnd == 5);
    SSF_ASSERT(memcmp(jsOut, "l\x80\x00\x00\x00", jsOutEnd) == 0);
    jsOutStart = 0;
    jsOutEnd = (size_t)-1;
    SSF_ASSERT(SSFUBJsonPrintInt(jsOut, sizeof(jsOut), jsOutStart, &jsOutEnd,
                                 (int64_t)-2147483649ll, false, 0));
    SSF_ASSERT(jsOutEnd == 9);
    SSF_ASSERT(memcmp(jsOut, "L\xff\xff\xff\xff\x7f\xff\xff\xff", jsOutEnd) == 0);
    jsOutStart = 0;
    jsOutEnd = (size_t)-1;
    SSF_ASSERT(SSFUBJsonPrintInt(jsOut, sizeof(jsOut), jsOutStart, &jsOutEnd, (int64_t)-600l, false,
                                 0));
    SSF_ASSERT(jsOutEnd == 3);
    SSF_ASSERT(memcmp(jsOut, "I\xfd\xa8", jsOutEnd) == 0);

    jsOutStart = 0;
    jsOutEnd = (size_t)-1;
    SSF_ASSERT(SSFUBJsonPrintInt(jsOut, sizeof(jsOut), jsOutStart, &jsOutEnd, (int64_t)128l, true,
                                 SSF_UBJSON_TYPE_NUMBER_INT8) == false);
    jsOutStart = 0;
    jsOutEnd = (size_t)-1;
    SSF_ASSERT(SSFUBJsonPrintInt(jsOut, sizeof(jsOut), jsOutStart, &jsOutEnd, (int64_t)0l, true,
                                 SSF_UBJSON_TYPE_NUMBER_INT8));
    SSF_ASSERT(jsOutEnd == 1);
    SSF_ASSERT(memcmp(jsOut, "\x00", jsOutEnd) == 0);
    jsOutStart = 0;
    jsOutEnd = (size_t)-1;
    SSF_ASSERT(SSFUBJsonPrintInt(jsOut, sizeof(jsOut), jsOutStart, &jsOutEnd, (int64_t)1l, true,
                                 SSF_UBJSON_TYPE_NUMBER_INT8));
    SSF_ASSERT(jsOutEnd == 1);
    SSF_ASSERT(memcmp(jsOut, "\x01", jsOutEnd) == 0);
    jsOutStart = 0;
    jsOutEnd = (size_t)-1;
    SSF_ASSERT(SSFUBJsonPrintInt(jsOut, sizeof(jsOut), jsOutStart, &jsOutEnd, (int64_t)127l, true,
                                 SSF_UBJSON_TYPE_NUMBER_INT8));
    SSF_ASSERT(jsOutEnd == 1);
    SSF_ASSERT(memcmp(jsOut, "\x7f", jsOutEnd) == 0);
    jsOutStart = 0;
    jsOutEnd = (size_t)-1;
    SSF_ASSERT(SSFUBJsonPrintInt(jsOut, sizeof(jsOut), jsOutStart, &jsOutEnd, (int64_t)256l, true,
                                 SSF_UBJSON_TYPE_NUMBER_UINT8) == false);
    jsOutStart = 0;
    jsOutEnd = (size_t)-1;
    SSF_ASSERT(SSFUBJsonPrintInt(jsOut, sizeof(jsOut), jsOutStart, &jsOutEnd, (int64_t)0l, true,
                                 SSF_UBJSON_TYPE_NUMBER_UINT8));
    SSF_ASSERT(jsOutEnd == 1);
    SSF_ASSERT(memcmp(jsOut, "\x00", jsOutEnd) == 0);
    jsOutStart = 0;
    jsOutEnd = (size_t)-1;
    SSF_ASSERT(SSFUBJsonPrintInt(jsOut, sizeof(jsOut), jsOutStart, &jsOutEnd, (int64_t)1l, true,
                                 SSF_UBJSON_TYPE_NUMBER_UINT8));
    SSF_ASSERT(jsOutEnd == 1);
    SSF_ASSERT(memcmp(jsOut, "\x01", jsOutEnd) == 0);
    jsOutStart = 0;
    jsOutEnd = (size_t)-1;
    SSF_ASSERT(SSFUBJsonPrintInt(jsOut, sizeof(jsOut), jsOutStart, &jsOutEnd, (int64_t)127l, true,
                                 SSF_UBJSON_TYPE_NUMBER_UINT8));
    SSF_ASSERT(jsOutEnd == 1);
    SSF_ASSERT(memcmp(jsOut, "\x7f", jsOutEnd) == 0);
    jsOutStart = 0;
    jsOutEnd = (size_t)-1;
    SSF_ASSERT(SSFUBJsonPrintInt(jsOut, sizeof(jsOut), jsOutStart, &jsOutEnd, (int64_t)128l, true,
                                 SSF_UBJSON_TYPE_NUMBER_UINT8));
    SSF_ASSERT(jsOutEnd == 1);
    SSF_ASSERT(memcmp(jsOut, "\x80", jsOutEnd) == 0);
    jsOutStart = 0;
    jsOutEnd = (size_t)-1;
    SSF_ASSERT(SSFUBJsonPrintInt(jsOut, sizeof(jsOut), jsOutStart, &jsOutEnd, (int64_t)255l, true,
                                 SSF_UBJSON_TYPE_NUMBER_UINT8));
    SSF_ASSERT(jsOutEnd == 1);
    SSF_ASSERT(memcmp(jsOut, "\xff", jsOutEnd) == 0);
    jsOutStart = 0;
    jsOutEnd = (size_t)-1;
    SSF_ASSERT(SSFUBJsonPrintInt(jsOut, sizeof(jsOut), jsOutStart, &jsOutEnd, (int64_t)32768l, true,
                                 SSF_UBJSON_TYPE_NUMBER_INT16) == false);
    jsOutStart = 0;
    jsOutEnd = (size_t)-1;
    SSF_ASSERT(SSFUBJsonPrintInt(jsOut, sizeof(jsOut), jsOutStart, &jsOutEnd, (int64_t)1l, true,
                                 SSF_UBJSON_TYPE_NUMBER_INT16));
    SSF_ASSERT(jsOutEnd == 2);
    SSF_ASSERT(memcmp(jsOut, "\x00\x01", jsOutEnd) == 0);
    jsOutStart = 0;
    jsOutEnd = (size_t)-1;
    SSF_ASSERT(SSFUBJsonPrintInt(jsOut, sizeof(jsOut), jsOutStart, &jsOutEnd, (int64_t)256l, true,
                                 SSF_UBJSON_TYPE_NUMBER_INT16));
    SSF_ASSERT(jsOutEnd == 2);
    SSF_ASSERT(memcmp(jsOut, "\x01\x00", jsOutEnd) == 0);
    jsOutStart = 0;
    jsOutEnd = (size_t)-1;
    SSF_ASSERT(SSFUBJsonPrintInt(jsOut, sizeof(jsOut), jsOutStart, &jsOutEnd, (int64_t)32767l, true,
                                 SSF_UBJSON_TYPE_NUMBER_INT16));
    SSF_ASSERT(jsOutEnd == 2);
    SSF_ASSERT(memcmp(jsOut, "\x7f\xff", jsOutEnd) == 0);
    jsOutStart = 0;
    jsOutEnd = (size_t)-1;
    SSF_ASSERT(SSFUBJsonPrintInt(jsOut, sizeof(jsOut), jsOutStart, &jsOutEnd, (int64_t)2147483648ll,
                                 true, SSF_UBJSON_TYPE_NUMBER_INT32) == false);
    jsOutStart = 0;
    jsOutEnd = (size_t)-1;
    SSF_ASSERT(SSFUBJsonPrintInt(jsOut, sizeof(jsOut), jsOutStart, &jsOutEnd, (int64_t)1l, true,
                                 SSF_UBJSON_TYPE_NUMBER_INT32));
    SSF_ASSERT(jsOutEnd == 4);
    SSF_ASSERT(memcmp(jsOut, "\x00\x00\x00\x01", jsOutEnd) == 0);
    jsOutStart = 0;
    jsOutEnd = (size_t)-1;
    SSF_ASSERT(SSFUBJsonPrintInt(jsOut, sizeof(jsOut), jsOutStart, &jsOutEnd, (int64_t)32768l, true,
                                 SSF_UBJSON_TYPE_NUMBER_INT32));
    SSF_ASSERT(jsOutEnd == 4);
    SSF_ASSERT(memcmp(jsOut, "\x00\x00\x80\x00", jsOutEnd) == 0);
    jsOutStart = 0;
    jsOutEnd = (size_t)-1;
    SSF_ASSERT(SSFUBJsonPrintInt(jsOut, sizeof(jsOut), jsOutStart, &jsOutEnd, (int64_t)2147483647l,
                                 true, SSF_UBJSON_TYPE_NUMBER_INT32));
    SSF_ASSERT(jsOutEnd == 4);
    SSF_ASSERT(memcmp(jsOut, "\x7f\xff\xff\xff", jsOutEnd) == 0);

    /* Optimized types reject values below their minimum and accept the minimum itself */
    {
        static const struct
        {
            int64_t in;
            SSFUBJsonType_t optType;
            bool ok;
            size_t len;
            const char *out;
        } lo[] =
        {
            { -129ll, SSF_UBJSON_TYPE_NUMBER_INT8, false, 0, "" },
            { -128ll, SSF_UBJSON_TYPE_NUMBER_INT8, true, 1, "\x80" },
            { -1ll, SSF_UBJSON_TYPE_NUMBER_UINT8, false, 0, "" },
            { -32769ll, SSF_UBJSON_TYPE_NUMBER_INT16, false, 0, "" },
            { -32768ll, SSF_UBJSON_TYPE_NUMBER_INT16, true, 2, "\x80\x00" },
            { -2147483649ll, SSF_UBJSON_TYPE_NUMBER_INT32, false, 0, "" },
            { -2147483647ll - 1ll, SSF_UBJSON_TYPE_NUMBER_INT32, true, 4, "\x80\x00\x00\x00" },
        };
        size_t li;

        for (li = 0; li < (sizeof(lo) / sizeof(lo[0])); li++)
        {
            jsOutStart = 0;
            jsOutEnd = (size_t)-1;
            SSF_ASSERT(SSFUBJsonPrintInt(jsOut, sizeof(jsOut), jsOutStart, &jsOutEnd, lo[li].in,
                                         true, lo[li].optType) == lo[li].ok);
            /* Was the value written? */
            if (lo[li].ok)
            {
                /* Yes, check its encoding */
                SSF_ASSERT(jsOutEnd == lo[li].len);
                SSF_ASSERT(memcmp(jsOut, lo[li].out, jsOutEnd) == 0);
            }
        }
    }

    jsOutStart = 0;
    jsOutEnd = (size_t)-1;
    SSF_ASSERT(SSFUBJsonPrintInt(jsOut, sizeof(jsOut), jsOutStart, &jsOutEnd, (int64_t)1l, true,
                                 SSF_UBJSON_TYPE_NUMBER_INT64));
    SSF_ASSERT(jsOutEnd == 8);
    SSF_ASSERT(memcmp(jsOut, "\x00\x00\x00\x00\x00\x00\x00\x01", jsOutEnd) == 0);
    jsOutStart = 0;
    jsOutEnd = (size_t)-1;
    SSF_ASSERT(SSFUBJsonPrintInt(jsOut, sizeof(jsOut), jsOutStart, &jsOutEnd, (int64_t)2147483648l,
                                 true, SSF_UBJSON_TYPE_NUMBER_INT64));
    SSF_ASSERT(jsOutEnd == 8);
    SSF_ASSERT(memcmp(jsOut, "\x00\x00\x00\x00\x80\x00\x00\x00", jsOutEnd) == 0);
    jsOutStart = 0;
    jsOutEnd = (size_t)-1;
    SSF_ASSERT(SSFUBJsonPrintInt(jsOut, sizeof(jsOut), jsOutStart, &jsOutEnd, (int64_t)4294967296l,
                                 true, SSF_UBJSON_TYPE_NUMBER_INT64));
    SSF_ASSERT(jsOutEnd == 8);
    SSF_ASSERT(memcmp(jsOut, "\x00\x00\x00\x01\x00\x00\x00\x00", jsOutEnd) == 0);
    jsOutStart = 0;
    jsOutEnd = (size_t)-1;
    SSF_ASSERT(SSFUBJsonPrintInt(jsOut, sizeof(jsOut), jsOutStart, &jsOutEnd, (int64_t)-1, true,
                                 SSF_UBJSON_TYPE_NUMBER_INT64));
    SSF_ASSERT(jsOutEnd == 8);
    SSF_ASSERT(memcmp(jsOut, "\xff\xff\xff\xff\xff\xff\xff\xff", jsOutEnd) == 0);

    jsOutStart = 0;
    jsOutEnd = (size_t)-1;
    SSF_ASSERT(SSFUBJsonPrintFloat(jsOut, sizeof(jsOut), jsOutStart, &jsOutEnd, (float)1.23));
    SSF_ASSERT(jsOutEnd == 5);
    SSF_ASSERT(memcmp(jsOut, "d\x3f\x9d\x70\xa4", jsOutEnd) == 0);
    jsOutStart = 0;
    jsOutEnd = (size_t)-1;
    SSF_ASSERT(SSFUBJsonPrintDouble(jsOut, sizeof(jsOut), jsOutStart, &jsOutEnd,
                                    (double) 12341.23));
    SSF_ASSERT(jsOutEnd == 9);
    SSF_ASSERT(memcmp(jsOut, "D\x40\xc8\x1a\x9d\x70\xa3\xd7\x0a", jsOutEnd) == 0);

    jsOutStart = 0;
    jsOutEnd = (size_t)-1;
    alen = 9;
    SSF_ASSERT(SSFUBJsonPrintObject(jsOut, sizeof(jsOut), jsOutStart, &jsOutEnd, _SSFUBJsonPrintFn2,
                                    &alen));
    SSF_ASSERT(SSFUBJsonIsValid(jsOut, jsOutEnd));

    /* ASCII Hex */
    memset(path, 0, sizeof(path));
    SSF_GPATH_SET_KEY(path[0], "h");
    SSF_ASSERT(SSFUBJsonGetHex((uint8_t *)"{U\x01hSU\x0c" "11AA22BB99FE}", 20, path, jsOut,
        sizeof(jsOut), &outStrLen, false));
    SSF_ASSERT(outStrLen == 6);
    SSF_ASSERT(memcmp(jsOut, "\x11\xAA\x22\xBB\x99\xFE", outStrLen) == 0);

    SSF_ASSERT(SSFUBJsonGetHex((uint8_t*)"{U\x01hSU\x0c" "11AA22BB99FE}", 20, path, jsOut,
        sizeof(jsOut), &outStrLen, true));
    SSF_ASSERT(outStrLen == 6);
    SSF_ASSERT(memcmp(jsOut, "\xFE\x99\xBB\x22\xAA\x11", outStrLen) == 0);

    SSF_ASSERT(SSFUBJsonGetHex((uint8_t*)"{U\x01hSU\x0c" "11AA22BB99F}", 19, path, jsOut,
        sizeof(jsOut), &outStrLen, true) == false);

    jsOutStart = 0;
    jsOutEnd = (size_t)-1;
    alen = 10;
    SSF_ASSERT(SSFUBJsonPrintObject(jsOut, sizeof(jsOut), jsOutStart, &jsOutEnd, _SSFUBJsonPrintFn3,
                                    &alen));
    SSF_ASSERT(SSFUBJsonIsValid(jsOut, jsOutEnd));

    /* Base64 */
    memset(path, 0, sizeof(path));
    SSF_GPATH_SET_KEY(path[0], "b");
    SSF_ASSERT(SSFUBJsonGetBase64((uint8_t *)"{U\x01" "bSU\x08" "aGVsbG8=}", 16, path, jsOut,
        sizeof(jsOut), &outStrLen));
    SSF_ASSERT(outStrLen == 5);
    SSF_ASSERT(memcmp(jsOut, "hello", outStrLen) == 0);

    jsOutStart = 0;
    jsOutEnd = (size_t)-1;
    alen = 10;
    SSF_ASSERT(SSFUBJsonPrintObject(jsOut, sizeof(jsOut), jsOutStart, &jsOutEnd, _SSFUBJsonPrintFn4,
                                    &alen));
    SSF_ASSERT(SSFUBJsonIsValid(jsOut, jsOutEnd));

    /* Top-level [$i#U\x02\x0a\x0b (int8 array 10, 11) parses with its data ending at jsLen */
    {
        int8_t outVal;

        SSF_ASSERT(SSFUBJsonIsValid((uint8_t *)"[$i#U\x02\x0a\x0b", 8));

        memset(path, 0, sizeof(path));
        aidx1 = 0;
        SSF_GPATH_SET_INDEX(path[0], &aidx1);
        SSF_ASSERT(SSFUBJsonGetInt8((uint8_t *)"[$i#U\x02\x0a\x0b", 8,
                                     path, &outVal) == true);
        SSF_ASSERT(outVal == 10);

        aidx1 = 1;
        SSF_ASSERT(SSFUBJsonGetInt8((uint8_t *)"[$i#U\x02\x0a\x0b", 8,
                                     path, &outVal) == true);
        SSF_ASSERT(outVal == 11);
    }

    /* {i\x02abi\x05} ("ab":5): key "abi" must not match although the next byte is 'i' */
    {
        int8_t outVal;

        memset(path, 0, sizeof(path));
        SSF_GPATH_SET_KEY(path[0], "abi");
        SSF_ASSERT(SSFUBJsonGetType((uint8_t *)"{i\x02" "ab" "i\x05}", 8,
                                     path) == SSF_UBJSON_TYPE_ERROR);
        SSF_ASSERT(SSFUBJsonGetInt8((uint8_t *)"{i\x02" "ab" "i\x05}", 8,
                                     path, &outVal) == false);

        /* Verify the correct key "ab" still matches */
        SSF_GPATH_SET_KEY(path[0], "ab");
        SSF_ASSERT(SSFUBJsonGetInt8((uint8_t *)"{i\x02" "ab" "i\x05}", 8,
                                     path, &outVal) == true);
        SSF_ASSERT(outVal == 5);
    }

    /* SSFUBJsonGetString with output buffer too small */
    {
        char outStr2[8];
        size_t outStrLen2;

        memset(path, 0, sizeof(path));
        SSF_GPATH_SET_KEY(path[0], "s");
        /* "world" is 5 chars, outSize=6 succeeds (5 + null) */
        SSF_ASSERT(SSFUBJsonGetString((uint8_t *)"{i\x01sSi\x05world}", 13,
                                       path, outStr2, 6, &outStrLen2));
        SSF_ASSERT(outStrLen2 == 5);
        /* outSize=5 fails (no room for null after 5 chars) */
        SSF_ASSERT(SSFUBJsonGetString((uint8_t *)"{i\x01sSi\x05world}", 13,
                                       path, outStr2, 5, &outStrLen2) == false);
        SSF_ASSERT(SSFUBJsonGetString((uint8_t *)"{i\x01sSi\x05world}", 13,
                                       path, outStr2, 1, &outStrLen2) == false);
    }

    /* SSFUBJsonGetString with outLen == NULL */
    {
        char outStr2[16];

        memset(path, 0, sizeof(path));
        SSF_GPATH_SET_KEY(path[0], "s");
        memset(outStr2, 0xff, sizeof(outStr2));
        SSF_ASSERT(SSFUBJsonGetString((uint8_t *)"{i\x01sSi\x05world}", 13,
                                       path, outStr2, sizeof(outStr2), NULL));
        SSF_ASSERT(memcmp(outStr2, "world", 6) == 0);
    }

    /* SSFUBJsonGetInt overflow/narrowing failures */
    {
        int8_t outI8t;
        uint8_t outU8t;

        memset(path, 0, sizeof(path));
        SSF_GPATH_SET_KEY(path[0], "n");
        /* Int8 max is 127, uint8 value 128 should fail for signed int8 */
        SSF_ASSERT(SSFUBJsonGetInt8((uint8_t *)"{i\x01nU\x80}", 7,
                                     path, &outI8t) == false);
        /* Int8 max is 127, uint8 value 255 should fail for signed int8 */
        SSF_ASSERT(SSFUBJsonGetInt8((uint8_t *)"{i\x01nU\xFF}", 7,
                                     path, &outI8t) == false);
        /* UInt8 max is 255, int16 value 256 (big-endian 0x0100) should fail for uint8 */
        SSF_ASSERT(SSFUBJsonGetUInt8((uint8_t *)"{i\x01nI\x01\x00}", 8,
                                      path, &outU8t) == false);
        /* Int8 boundary: value 127 (as uint8) should succeed */
        SSF_ASSERT(SSFUBJsonGetInt8((uint8_t *)"{i\x01nU\x7F}", 7,
                                     path, &outI8t));
        SSF_ASSERT(outI8t == 127);
        /* UInt8 boundary: value 255 should succeed */
        SSF_ASSERT(SSFUBJsonGetUInt8((uint8_t *)"{i\x01nU\xFF}", 7,
                                      path, &outU8t));
        SSF_ASSERT(outU8t == 255);
    }

    /* SSFUBJsonGetFloat/GetDouble on wrong value type */
    {
        float outF;
        double outD;

        memset(path, 0, sizeof(path));
        SSF_GPATH_SET_KEY(path[0], "n");
        /* Value is int8, not float32 */
        SSF_ASSERT(SSFUBJsonGetFloat((uint8_t *)"{i\x01ni\x05}", 7,
                                      path, &outF) == false);
        /* Value is int8, not float64 */
        SSF_ASSERT(SSFUBJsonGetDouble((uint8_t *)"{i\x01ni\x05}", 7,
                                       path, &outD) == false);
        /* Value is string, not float */
        SSF_GPATH_SET_KEY(path[0], "s");
        SSF_ASSERT(SSFUBJsonGetFloat((uint8_t *)"{i\x01sSi\x02hi}", 10,
                                      path, &outF) == false);
        SSF_ASSERT(SSFUBJsonGetDouble((uint8_t *)"{i\x01sSi\x02hi}", 10,
                                       path, &outD) == false);
    }

    /* SSFUBJsonPrintInt/SSFUBJsonPrintString with insufficient buffer */
    {
        uint8_t tinyBuf[4];
        size_t tinyEnd;

        /* PrintInt needs type byte + value bytes. size=1 fails for any value */
        SSF_ASSERT(SSFUBJsonPrintInt(tinyBuf, 1, 0, &tinyEnd, 0, false,
                                      SSF_UBJSON_TYPE_ERROR) == false);
        /* PrintString needs 'S' + 'U' + len + data + null_not_needed. size=3 fails for "ab" */
        SSF_ASSERT(SSFUBJsonPrintString(tinyBuf, 3, 0, &tinyEnd, "ab") == false);
        /* size=0 at start fails */
        SSF_ASSERT(SSFUBJsonPrintChar(tinyBuf, 0, 0, &tinyEnd, 'T') == false);
    }

    /* Round-trip: generate object then parse individual values back */
    {
        int8_t rtI8;
        char rtStr[16];
        size_t rtStrLen;

        /* Hand-crafted UBJSON {s:"hello", n:42}: {  i\x01s  S i\x05 hello  i\x01n  i\x2A  } */
        uint8_t rtUbj[] = "{i\x01sSi\x05helloi\x01ni\x2A}";
        size_t rtUbjLen = 18;

        SSF_ASSERT(SSFUBJsonIsValid(rtUbj, rtUbjLen));

        memset(path, 0, sizeof(path));
        SSF_GPATH_SET_KEY(path[0], "s");
        SSF_ASSERT(SSFUBJsonGetString(rtUbj, rtUbjLen, path, rtStr,
                                       sizeof(rtStr), &rtStrLen));
        SSF_ASSERT(rtStrLen == 5);
        SSF_ASSERT(memcmp(rtStr, "hello", 5) == 0);

        SSF_GPATH_SET_KEY(path[0], "n");
        SSF_ASSERT(SSFUBJsonGetInt8(rtUbj, rtUbjLen, path, &rtI8));
        SSF_ASSERT(rtI8 == 42);

        /* Non-existent key returns false */
        SSF_GPATH_SET_KEY(path[0], "x");
        SSF_ASSERT(SSFUBJsonGetInt8(rtUbj, rtUbjLen, path, &rtI8) == false);
    }

    /* Top-level [$S#U\x01U\x02hi (one string "hi", 10 bytes) parses with data ending at jsLen */
    {
        char outStr2[8];
        size_t outStrLen2;

        SSF_ASSERT(SSFUBJsonIsValid((uint8_t *)"[$S#U\x01U\x02hi", 10));

        memset(path, 0, sizeof(path));
        aidx1 = 0;
        SSF_GPATH_SET_INDEX(path[0], &aidx1);
        SSF_ASSERT(SSFUBJsonGetString((uint8_t *)"[$S#U\x01U\x02hi", 10,
                                       path, outStr2, sizeof(outStr2),
                                       &outStrLen2) == true);
        SSF_ASSERT(outStrLen2 == 2);
        SSF_ASSERT(memcmp(outStr2, "hi", 2) == 0);
    }

    /* ---- Type-mismatch rejects across the Get<Type> family ----------------------------- */
    /* Each {iN<key>VAL} value has the wrong primitive type: reject without writing output */
    {
        SSFGPath_t cPath[SSF_UBJSON_CONFIG_MAX_IN_DEPTH + 1] = { { SSF_GPATH_END, { NULL } } };
        char shortStr[16];
        uint8_t outBuf[16];
        size_t outBufLen;
        double outDbl;

        SSF_GPATH_SET_KEY(cPath[0], "k");

        /* Object {key="k", value=uint8 0x05}: GetString rejects (type != STRING).  */
        SSF_ASSERT(SSFUBJsonGetString((uint8_t *)"{i\x01kU\x05}", 7,
                                       cPath, shortStr, sizeof(shortStr), &outStrLen) == false);
        /* Same shape, GetHex rejects. */
        SSF_ASSERT(SSFUBJsonGetHex((uint8_t *)"{i\x01kU\x05}", 7,
                                    cPath, outBuf, sizeof(outBuf), &outBufLen, false) == false);
        /* Same shape, GetBase64 rejects. */
        SSF_ASSERT(SSFUBJsonGetBase64((uint8_t *)"{i\x01kU\x05}", 7,
                                       cPath, outBuf, sizeof(outBuf), &outBufLen) == false);

        /* GetFloat called against an int (uint8) value -- type / size mismatch. */
        SSF_ASSERT(SSFUBJsonGetFloat((uint8_t *)"{i\x01kU\x05}", 7,
                                      cPath, &outFloat) == false);
        /* GetDouble against a uint8 value: rejected by the per-type width guard */
        SSF_ASSERT(SSFUBJsonGetDouble((uint8_t *)"{i\x01kU\x05}", 7,
                                       cPath, &outDbl) == false);
    }

    /* ---- SSFUBJsonGetByteArrayPtr: reject every malformed strongly-typed-array header --- */
    /* A counted array with fewer elements than its count is invalid, and no getter finds it */
    {
        static const struct { uint8_t marker; uint8_t size; } types[] =
        {
            { 'i', 1u }, { 'U', 1u }, { 'C', 1u }, { 'I', 2u }, { 'l', 4u }, { 'L', 8u },
            { 'd', 4u }, { 'D', 8u }
        };
        static const uint8_t counts[] = { 0, 1u, 2u, 127u, 128u, 255u };
        static uint8_t msg[8u + (255u * 8u)];
        SSFGPath_t arrPath[SSF_UBJSON_CONFIG_MAX_IN_DEPTH + 1];
        uint8_t *binPtr;
        size_t binLen;
        size_t headLen;
        size_t fullLen;
        size_t msgLen;
        size_t ti;
        size_t ci;

        memset(arrPath, 0, sizeof(arrPath));
        for (ti = 0; ti < (sizeof(types) / sizeof(types[0])); ti++)
        {
            bool isByte = (types[ti].marker == 'i') || (types[ti].marker == 'U');

            for (ci = 0; ci < (sizeof(counts) / sizeof(counts[0])); ci++)
            {
                /* [$T#UL then the elements: valid only once the last one is complete */
                memset(msg, 1, sizeof(msg));
                memcpy(msg, "[$T#U", 5u);
                msg[2] = types[ti].marker;
                msg[5] = counts[ci];
                headLen = 6u;
                fullLen = headLen + ((size_t)counts[ci] * types[ti].size);
                if (fullLen > SSF_UBJSON_CONFIG_MAX_IN_LEN) continue;
                for (msgLen = headLen; msgLen <= fullLen; msgLen++)
                {
                    bool isFull = (msgLen == fullLen);

                    SSF_ASSERT(SSFUBJsonIsValid(msg, msgLen) == isFull);
                    binPtr = NULL;
                    binLen = 0;
                    SSF_ASSERT(SSFUBJsonGetByteArrayPtr(msg, msgLen, arrPath, &binPtr, &binLen) ==
                               (isFull && isByte));
                    if (isFull && isByte)
                    { SSF_ASSERT((binPtr == &msg[headLen]) && (binLen == counts[ci])); }
                }

                /* [#UL then marked elements */
                memcpy(msg, "[#U", 3u);
                msg[3] = counts[ci];
                fullLen = 4u + ((size_t)counts[ci] * (types[ti].size + 1u));
                if ((counts[ci] == 0) || (fullLen > SSF_UBJSON_CONFIG_MAX_IN_LEN) ||
                    (fullLen >= sizeof(msg))) continue;
                for (msgLen = 4u; msgLen < fullLen; msgLen += (types[ti].size + 1u))
                { msg[msgLen] = types[ti].marker; }
                for (msgLen = 4u; msgLen < fullLen; msgLen++)
                { SSF_ASSERT(SSFUBJsonIsValid(msg, msgLen) == false); }
            }
        }

        /* The same inside an uncounted array and an object */
        SSF_ASSERT(SSFUBJsonIsValid((uint8_t *)"[[$U#U\x02\x01\x02]", 10));
        SSF_ASSERT(SSFUBJsonIsValid((uint8_t *)"[[$U#U\x04\x01\x02]", 10) == false);
        SSF_ASSERT(SSFUBJsonIsValid((uint8_t *)"{U\x01" "a[$U#U\x04\x01\x02}", 13) == false);
        /* An element that does not parse does not end a counted array early */
        SSF_ASSERT(SSFUBJsonIsValid((uint8_t *)"[#U\x05i\x01XX", 8) == false);
        /* No-ops may precede an uncounted array's close */
        SSF_ASSERT(SSFUBJsonIsValid((uint8_t *)"[i\x01NN]", 6));
        /* An element present before the missing ones is not returned either */
        {
            static size_t zero = 0;
            uint8_t u8;

            SSF_GPATH_SET_INDEX(arrPath[0], &zero);
            SSF_ASSERT(SSFUBJsonGetUInt8((uint8_t *)"[$U#U\x02\x01\x02", 8, arrPath, &u8));
            SSF_ASSERT(u8 == 1u);
            SSF_ASSERT(SSFUBJsonGetUInt8((uint8_t *)"[$U#U\xff\x01\x02", 8, arrPath, &u8) == false);
        }
    }

    /* Each line mutates one byte of [$T#NL data (T, N int8/uint8) to trip one guard */
    {
        SSFGPath_t cPath[SSF_UBJSON_CONFIG_MAX_IN_DEPTH + 1] = { { SSF_GPATH_END, { NULL } } };

        /* Reject: top-level value is not an array (jt != ARRAY at line 697). */
        SSF_ASSERT(SSFUBJsonGetByteArrayPtr((uint8_t *)"U\x05", 2,
                                             cPath, &outPtr, &outPtrLen) == false);
        /* Reject: array body shorter than 6 bytes (line 698 guard). Empty array `[]` is 2.   */
        SSF_ASSERT(SSFUBJsonGetByteArrayPtr((uint8_t *)"[]", 2,
                                             cPath, &outPtr, &outPtrLen) == false);
        /* Reject: missing $ marker after [ (line 701). Plain typed array syntax: [U\x05]. */
        SSF_ASSERT(SSFUBJsonGetByteArrayPtr((uint8_t *)"[U\x05]", 4,
                                             cPath, &outPtr, &outPtrLen) == false);
        /* Reject: inner element type is S (string) not int8/uint8 (line 703). */
        SSF_ASSERT(SSFUBJsonGetByteArrayPtr((uint8_t *)"[$S#U\x01U\x02hi", 10,
                                             cPath, &outPtr, &outPtrLen) == false);
    }

    /* ---- Print-side: SSFUBJsonPrintLabel rejects empty label (line 1038). -------------- */
    {
        uint8_t buf[16];
        size_t end;
        end = 0;
        SSF_ASSERT(SSFUBJsonPrintLabel(buf, sizeof(buf), 0, &end, "") == false);
    }

    /* ---- Print-side: too-small output buffer rejects --------------------------------- */
    {
        uint8_t buf[2];
        size_t end;
        uint8_t bin[4] = { 0xDEu, 0xADu, 0xBEu, 0xEFu };

        end = 0;
        SSF_ASSERT(SSFUBJsonPrintString(buf, sizeof(buf), 0, &end, "hello") == false);
        end = 0;
        SSF_ASSERT(SSFUBJsonPrintHex(buf, sizeof(buf), 0, &end, bin, 4u, false) == false);
        end = 0;
        SSF_ASSERT(SSFUBJsonPrintBase64(buf, sizeof(buf), 0, &end, bin, 4u) == false);
        end = 0;
        SSF_ASSERT(SSFUBJsonPrintFloat(buf, sizeof(buf), 0, &end, 1.0f) == false);
        end = 0;
        SSF_ASSERT(SSFUBJsonPrintDouble(buf, sizeof(buf), 0, &end, 1.0) == false);
    }

    /* ---- Print-side: infinity and NaN have no number in UBJSON (R17-06) -------------- */
    {
        static const uint32_t f32[] = { 0x7F800000u, 0xFF800000u, 0x7FC00000u, 0xFF800001u };
        static const uint32_t f32Good[] = { 0x7F7FFFFFu, 0xFF7FFFFFu, 0u, 1u };
        uint8_t buf[16];
        size_t end = 99u;
        size_t k;

        for (k = 0; k < (sizeof(f32) / sizeof(f32[0])); k++)
        {
            float f;
            double d;
            uint64_t u64 = ((uint64_t)(f32[k] & 0x80000000u) << 32) | 0x7FF0000000000000ull |
                           (f32[k] & 0x007FFFFFu);

            memcpy(&f, &f32[k], sizeof(f));
            memcpy(&d, &u64, sizeof(d));
            SSF_ASSERT(SSFUBJsonPrintFloat(buf, sizeof(buf), 0, &end, f) == false);
            SSF_ASSERT(SSFUBJsonPrintDouble(buf, sizeof(buf), 0, &end, d) == false);
            SSF_ASSERT(end == 99u);
            memcpy(&f, &f32Good[k], sizeof(f));
            u64 = (k < 2u) ? (((uint64_t)k << 63) | 0x7FEFFFFFFFFFFFFFull) : f32Good[k];
            memcpy(&d, &u64, sizeof(d));
            SSF_ASSERT(SSFUBJsonPrintFloat(buf, sizeof(buf), 0, &end, f) && (end == 5u));
            SSF_ASSERT(SSFUBJsonPrintDouble(buf, sizeof(buf), 0, &end, d) && (end == 9u));
            end = 99u;
        }
    }

    _SSFUBJsonUTFullBuffer();
    _SSFUBJsonUTArrays();
    _SSFUBJsonUTLimits();
    _SSFUBJsonUTNoPayloadArrays();
    _SSFUBJsonUTLengths();
}

