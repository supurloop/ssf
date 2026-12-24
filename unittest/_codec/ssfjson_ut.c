/* --------------------------------------------------------------------------------------------- */
/* Small System Framework                                                                        */
/*                                                                                               */
/* ssfjson_ut.c                                                                                  */
/* Provides JSON parser/generator interface unit test.                                           */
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
#include <stdint.h>
#include <stdbool.h>
#include <stdio.h>
#include <string.h>
#include <float.h>
#include <math.h>
#include "ssfjson.h"
#if SSF_JSON_GOBJ_ENABLE == 1
#include "ssfgobj.h"
#endif /* SSF_JSON_GOBJ_ENABLE */
#include "ssfassert.h"
#include "ssfport.h"

#if SSF_CONFIG_JSON_UNIT_TEST == 1
/* AUDIT JSON-3: the gobj leak check exists only when ssfgobj's own unit test is compiled in */
#if SSF_CONFIG_GOBJ_UNIT_TEST == 1
#define _SSF_JSON_UT_GOBJ_BALANCED() SSF_ASSERT(SSFGObjIsMemoryBalanced())
#else
#define _SSF_JSON_UT_GOBJ_BALANCED() do { } while (0)
#endif /* SSF_CONFIG_GOBJ_UNIT_TEST */
    #define JTS_NUM_ITEMS(x, s) (sizeof((x)) / (s))
const char *_jtsIsValid[] =
{
    "{}",
    " {}",
    "{} ",
    "{ }",
    " { } ",
    "[]",
    " []",
    "[] ",
    "[ ]",
    " [ ] ",
    " [1 ] ",
    " [1, \"str\", true, false, null, {}, [] ] ",
    "\n\r\t {\t\n\r }\r \t\n",
    "{\"\":1}",
    "\t{\r\"\"\n: 1\t}\r",
    "\n\r\t {\n\r\t \"\"\n\r\t : 1\n\r\t }\n\r\t ",
    "{\"a\":1.0}",
    "{\"abcdefghijklmnopqrstuvwxyz\":-1.0}",
    "{\"ABCDEFGHIJKLMNOPQRSTUVWXYZ\":-1.0E3}",
    "{\"1234567890\":-1.0E+3}",
    "{\"!@#$%^&*()\":-1.0E-3}",
    "{\"{} []\":-1.05e03}",
    "{\";:<>\":1.05e+036}",
    "{\"data1\":1.05e+00036}",
    "{\",.?`~-_=+|\":1234567890}",
    "{\"\\\\\\/\\n\\r\\t\\b\\f\\\"\":-1234567890}",
    "{\"\x7f\x20\":12345.67890}",
    "{\"\xf0\xf1\xf2\xf3\xf4\xf5\xf6\xf7\xf8\xf9\xfa\xfb\xfc\xfd\xfe\xff\":-12345.67890}",
    "\n\r\t {\n\r\t \"\xf0\xf1\xf2\xf3\xf4\xf5\xf6\xf7\xf8\xf9\xfa\xfb\xfc\xfd\xfe\xff\"\n\r\t :\n"
    "\r\t -12345.67890\n\r\t }\n\r\t ",
    "{\"A\\u1234\\u5678\\u90ab\\ucdefM\\uABCD\\uEF12\\ua2F0Z\":-12345.67890}",
    "{\"name\":\"\"}",
    "{\"name\":\"value\"}",
    "{\"name\":\"A\\u1234\\u5678\\u90ab\\ucdefM\\uABCD\\uEF12\\ua2F0Z\"}",
    "{\"name\":\"\x7f\xfd\xfe\xff\\u12Ab\\\\l\\\"\\n\\r\\t\\b\\fz\\/\"}",
    " { \"name\" : \"\x7f\xfd\xfe\xff\\u12Ab\\\\l\\\"\\n\\r\\t\\b\\fz\\/\" } ",
    "{\"name\":true}",
    "{\"name\":\n\r\t true}",
    "{\"name\":true\n\r\t }",
    "{\"name\":\n\r\t true\n\r\t }",
    "{\"name\":false}",
    "{\"name\":\n\r\t false}",
    "{\"name\":false\n\r\t }",
    "{\"name\":\n\r\t false\n\r\t }",
    "{\"name\":null}",
    "{\"name\":\n\r\t null}",
    "{\"name\":null\n\r\t }",
    "{\"name\":\n\r\t null\n\r\t }",
    "{\"name\":[]}",
    "\n\r\t {\n\r\t \"name\"\n\r\t :\n\r\t [\n\r\t ]\n\r\t }",
    "\n\r\t {\n\r\t \"name\"\n\r\t :\n\r\t [1\n\r\t ]\n\r\t }",
    "\n\r\t {\n\r\t \"name\"\n\r\t :\n\r\t [1]\n\r\t }",
    "\n\r\t {\n\r\t \"name\"\n\r\t :\n\r\t [\n\r\t 1]\n\r\t }",
    "\n\r\t {\n\r\t \"name\"\n\r\t :\n\r\t [\n\r\t -12345678.09e+02\n\r\t ]\n\r\t }",
    "\n\r\t {\n\r\t \"name\"\n\r\t :\n\r\t [\n\r\t -12345678.09e+02,2]\n\r\t }",
    "\n\r\t {\n\r\t \"name\"\n\r\t :\n\r\t [\n\r\t -12345678.09e+02,2,\"\"\r]\n\r\t }",
    "\n\r\t {\n\r\t \"name\"\n\r\t :\n\r\t [\n\r\t -12345678.09e+02,2,\"\",{},[]\r]\n\r\t }",
    "\n\r\t {\n\r\t \"name\"\n\r\t :[-12345678.09e+02,2]\n\r\t }",
    "\n\r\t {\n\r\t \"name\"\n\r\t :[-12345678.09e+02,2,\"\"]\n\r\t }",
    "\n\r\t {\n\r\t \"name\"\n\r\t :[-12345678.09e+02,2,\"\",{}]\n\r\t }",
    "\n\r\t {\n\r\t \"name\"\n\r\t :[-12345678.09e+02,2,\"\",{},[]]\n\r\t }",
    "\n\r\t {\n\r\t \"name\"\n\r\t :[{},-12345678.09e+02,2]\n\r\t }",
    "\n\r\t {\n\r\t \"name\"\n\r\t :[[],{},-12345678.09e+02,2]\n\r\t }",
    "\n\r\t {\n\r\t \"name\"\n\r\t :[\"\",[],{},-12345678.09e+02,2]\n\r\t }",
    "\n\r\t {\n\r\t \"name\"\n\r\t :[\n\r\t {},-12345678.09e+02,2]\n\r\t }",
    "\n\r\t {\n\r\t \"name\"\n\r\t :[\n\r\t [],{},-12345678.09e+02,2]\n\r\t }",
    "\n\r\t {\n\r\t \"name\"\n\r\t :[\n\r\t \"\",[],{},-12345678.09e+02,2]\n\r\t }",
    "{\"name\":[\"value\",[\"\"],{\"name2\":1},-12345678.09e+02,2]\n\r\t }",
    "{\"name\":[\"value\",\n\r\t [\n\r\t \"astr\"\n\r\t ]\n\r\t ,\n\r\t {\"name2\":1,\"name3\":\""
    "\"\n\r\t }\n\r\t ,\n\r\t -12345678.09e+02,2]\n\r\t }",
};

const char *_jtsIsInvalid[] =
{
    "{\"name\":{\"name2\":1,}}",
    "{\"name\":{\"name2\"}}",
    "",
    "{",
    "}",
    "1{}",
    "{2}",
    "{}3",
    "a\n\r\t {\t\n\r }\r \t\n",
    "\n\rb\t {\t\n\r }\r \t\n",
    "\n\r\t c{\t\n\r }\r \t\n",
    "\n\r\t {d\t\n\r }\r \t\n",
    "\n\r\t {\t\ne\r }\r \t\n",
    "\n\r\t {\t\n\r f}\r \t\n",
    "\n\r\t {\t\n\r }g\r \t\n",
    "\n\r\t {\t\n\r }\r \th\n",
    "\n\r\t {\t\n\r }\r \t\ni",
    "{\"name\"}"
    "{\"name\":}"
    "{\"a\":01.05e-0360}",
    "{\"a\":1.05Ee-0360}",
    "{\"a\":1.0.5E-0360}",
    "{\"a\":105E-03.60}",
    "{\"a\":+1.05e-0360}",
    "{\"a\":1.05f-0360}",
    "{\"a\":1.05e- 0360}",
    "{\"a\":1. 05e-0360}",
    "{\"a\":1.05 e-0360}",
    "{\"a\":1.05e -0360}",
    "{\"\\\":1}",
    "{\"name\":\"\\\"}",
    "{\"name\":\"\\q\"}",
    "{\"name\":\"\\u\"}",
    "{\"name\":\"\\u0\"}",
    "{\"name\":\"\\u01\"}",
    "{\"name\":\"\\u012\"}",
    "{\"name\":\"\\u012z\"}",
    "{\"name\":\"\\ug123\"}",
    "{\"name\":\"\\u0g23\"}",
    "{\"name\":\"\\u01G3\"}",
    "{\"name\":True}",
    "{\"name\":TRUE}",
    "{\"name\":False}",
    "{\"name\":FALSE}",
    "{\"name\":Null}",
    "{\"name\":NULL}",
    "{\"\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0a\x0b\x0c\x0d\x0e\x0f\x10\":12345.67890}",
    "{\"name\":\"\x013\x02\x03\xfd\xfe\xff\\u12Ab\\\\l\\\"\\n\\r\\t\\b\\fz\\/\"}",
    " { \"name\" : \"\x013\x02\x03\xfd\xfe\xff\\u12Ab\\\\l\\\"\\n\\r\\t\\b\\fz\\/\" } ",
    "{\"s\":\"\x01\xff\"}",
    "{[]}",
    "{[}",
    "{]}",
    "\n\r\t {\n\r\t [\n\r\t ]\n\r\t }\n\r\t ",
    "{[1 2]}",
    "{[\"1\" \"2\"]}",
    "{[{} {}]}",
    "{[[] []]}",
    "{[1 []]}",
    "{[1,]}",
    "{[1,[],]}",
    "{[,1,[]]}",
    "{[1,[1,3,]]}",
    "{\"name\":{\"name2\"}}",
    "{\"name\":{\"name2\":}}",
    "{\"name\":{\"name2\":1,}}",
    "{\"name\":{,\"name2\":1}}",
    "{\"name\":{\"name2\":1,\"name3\"}}",
    "{\"name\":{\"name2\":1,\"name3\":}}",
    "{\"name\":{\"name2\":1,\"name3\":[],}}",
    "[1,]",
    "[1, ]",
    "[\"a\",]",
    "[[],]",
    "[1,[],]",
    "[1,[1,3,]]",
    "{\"a\":[1,]}",
};

const char *_jtsTypeNumber[] =
{
    "{\"n\":1}",
    "{\"n\":1.0}",
    "{\"n\":-1.0}",
    "{\"n\":1.0e+1}",
    "{\"n\":1.0E-1}",
    "{\"n\":1.0e0020}",
    "{\"n\":1234567890}",
    "{\"n\":-987654321}",
};

const char *_jtsTypeString[] =
{
    "{\"s\":\"\"}",
    "{\"s\":\" \"}",
    "{\"s\":\"value\"}",
    "{\"s\":\"\\\\r\\n\\/\"}",
    "{\"s\":\"\\u01Ae\"}",
    "{\"s\":\"\x7f\xff\"}",
    "{\"s\":\"1234567890abcxyzABCXYZ-_+={}[]:;\'\\\"<>,.\\/\"}",
    "{\"s\":\"`~|!@#$%^&*()-987654321\"}",
};

const char *_jtsTypeTrue[] =
{
    "{\"t\":true}",
    "{\"t\": true}",
    "{\"t\":true }",
    "{\"t\": true }",
    "{\"t\":\n\r\ttrue\n\r\t}",
};

const char *_jtsTypeFalse[] =
{
    "{\"f\":false}",
    "{\"f\": false}",
    "{\"f\":false }",
    "{\"f\": false }",
    "{\"f\":\n\r\tfalse\n\r\t}",
};

const char *_jtsTypeNull[] =
{
    "{\"N\":null}",
    "{\"N\": null}",
    "{\"N\":null }",
    "{\"N\": null }",
    "{\"N\":\n\r\tnull\n\r\t}",
};

const char *_jtsTypeEmptyObject[] =
{
    "{}",
    " {}",
    "{} ",
    "{ }",
    " { } ",
    "\n\r\t{\n\r\t}\n\r\t",
    "\n \r\t{\n\r \t}\n\r\t ",
};

const char *_jtsTypeObject[] =
{
    "{\"a\":{}}",
    "{\"a\": {}}",
    "{\"a\":{} }",
    "{\"a\": {} }",
    "{\"a\":{ }}",
    "{\"a\":\n\r\t{\n\r\t}\n\r\t}",
    "{\"a\":{\"\":1}}",
    "{\"a\":{\"\":\"\"}}",
    "{\"a\":{\"\":true}}",
    "{\"a\":{\"\":false}}",
    "{\"a\":{\"\":null}}",
    "{\"a\":{\"\":[]}}",
    "{\"a\":{\"\":{}}}",
    "{\"a\":{\"b\":1}}",
    "{\"a\":{\"b\":\"\"}}",
    "{\"a\":{\"b\":true}}",
    "{\"a\":{\"b\":false}}",
    "{\"a\":{\"b\":null}}",
    "{\"a\":{\"b\":[]}}",
    "{\"a\":{\"b\":{}}}",
    "{\"a\":{\"b\":1.0,\"c\":\"str\",\"d\":true,\"e\":false,\"f\":null,\"\":[],\"g\":{}}}",
    "{\"a\":{\"b\":1.0, \"c\":\"str\", \"d\":true, \"e\":false, \"f\":null, \"\":[], \"g\":{}}}",
    "{\"a\":{\n\r\t\"b\"\n\r\t:\n\r\t1.0,\n\r\t\"c\"\n\r\t:\n\r\t\"str\"\n\r\t,\n\r\t\"d\"\n\r\t:"
    "\n\r\ttrue\n\r\t,\n\r\t\"e\"\n\r\t:\n\r\tfalse\n\r\t, \"f\"\n\r\t:\n\r\tnull\n\r\t,\n\r\t"
    " \"\"\n\r\t:\n\r\t[\n \r\t], \n\r\t\"g\"\n\r\t:\n\r\t{\n\r\t}\n\r\t}\n\r\t}\n\r\t",
    "{\"a\":{\"b\":1.0,\"c\":\"str\",\"d\":true,\"e\":false,\"f\":null,\"\":[1\n\r\t ],\"g\":{}}}",
    "{\"a\":{\"b\":1.0,\"c\":\"str\",\"d\":true,\"e\":false,\"f\":null,\"\":[1],\"g\":{}}}",
    ("{\"a\":{\"b\":1.0,\"c\":\"str\",\"d\":true,\"e\":false,\"f\":null,\"\":[1,\"\",true\n\r\t],"
    "\"g\":{}}}"),
};

const char *_jtsTypeArray[] =
{
    "{\"a\":[]}",
    "{\"a\": []}",
    "{\"a\":[] }",
    "{\"a\":[ ]}",
    "{\"a\": [ ] }",
    "{\"a\":\n\r\t[\n\r\t]\n\r\t}",
    "{\"a\":\n\r\t [\n\r\t ] \n\r\t}",
    "{\"a\":[1]}",
    "{\"a\":[1,2]}",
    "{\"a\":[1,2,true,false,null,\"\",[],{}]}",
    "{\"a\":[-1.0,2e+4,true,false,null,\"abc\\u1234\\n\",[1],{\"b\":[]}]}",
    "{\"a\": \n\r\t[ \n\r\t-1.0,2e+4 \n\r\t, \n\r\ttrue \n\r\t, \n\r\tfalse \n\r\t, \n\r\tnull "
    "\n\r\t, \n\r\t\"abc\\u1234\\n\" \n\r\t, \n\r\t[ \n\r\t1 \n\r\t] \n\r\t, \n\r\t{ \n\r\t"
    "\"b\" \n\r\t: \n\r\t[ \n\r\t] \n\r\t} \n\r\t] \n\r\t} \n\r\t",
};

const char *_jtsComplex[] =
{
    "{\"b1\":true,\"b2\":false,\"nil1\":null,\"n1\":-1.2e+03,\"s1-\":\"level0\",\"a1\":[],\"a2\":"
    "[true,false,null,1234567890,-98765432,\"\",\"YQ==\",[],{},[1,2,3],{\"hex1\":\"12\","
    "\"hex2\":\"1234567890ABCDEFabcdef\"}],\"obj1\":{},\"obj2\":{\"b64_1\":\"YWI=\","
    "\"b64_2\":\"YWJj\",\"b64_3\":\"MTIzNDU2Nzg5MGFiY2RlZmdoaWprbG1ub3BxcnN0dXZ3eHl6QUJDREVGR0"
    "hJSktMTU5PUFFSU1RVVldYWVohQCMkJV4mKigpYH4tXys9e31bXTo7JyI8PiwuLz98XA==\",\"b3\":true,"
    "\"b4\":false,\"nil2\":null,\"array\":[\"A\",\"Z\"],\"objdeep\":{\"hex3\":\"1029384756a1b2"
    "c3d4e5f6\",\"NUMFAR\":-42}}}",
    "\n\r\t {\n\r\t \"b1\"\n\r\t :true,\"b2\":false\n\r\t ,\"nil1\":null,\"n1\":-1.2e+03,\"s1-\":"
    "\"level0\",\"a1\":\n\r\t [\n\r\t ]\n\r\t ,\n\r\t \"a2\":[true,false,\n\r\t null\n\r\t ,123456"
    "7890,-98765432,\"\",\"YQ==\",[],{},[1,2,3],{\"hex1\":\"12\",\"hex2\":\"1234567890ABCDEFabcdef"
    "\"\n\r\t }\n\r\t ]\n\r\t ,\"obj1\":{},\"obj2\":{\"b64_1\":\"YWI=\",\"b64_2\":\"YWJj\",\"b64_3"
    "\":\"MTIzNDU2Nzg5MGFiY2RlZmdoaWprbG1ub3BxcnN0dXZ3eHl6QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVohQCMk"
    "JV4mKigpYH4tXys9e31bXTo7JyI8PiwuLz98XA==\"\n\r\t ,\n\r\t \"b3\":true,\n\r\t \"b4\":false,\"ni"
    "l2\":\n\r\t null,\"array\":[\"A\",\"Z\"],\"objdeep\":{\"hex3\":\n\r\t \"1029384756a1b2c3d4e5f"
    "6\",\"NUMFAR\":\n\r\t -42\n\r\t }\n\r\t }\n\r\t }\n\r\t ",
};

char _jsOut[1024];

/* --------------------------------------------------------------------------------------------- */
/* Printer function.                                                                             */
/* --------------------------------------------------------------------------------------------- */
bool p1fn(char *js, size_t size, size_t start, size_t *end, void *in)
{
    SSF_UNUSED_PTR(js);
    SSF_UNUSED_INT(size);
    SSF_UNUSED_INT(start);
    SSF_UNUSED_PTR(end);
    SSF_UNUSED_PTR(in);
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Printer function.                                                                             */
/* --------------------------------------------------------------------------------------------- */
bool p2fn(char *js, size_t size, size_t start, size_t *end, void *in)
{
    bool comma = false;

    SSF_UNUSED_PTR(in);
    if (!SSFJsonPrintLabel(js, size, start, &start, "label", &comma)) return false;
    if (!SSFJsonPrintString(js, size, start, &start, "value", NULL)) return false;
    *end = start;
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Printer function.                                                                             */
/* --------------------------------------------------------------------------------------------- */
bool p2fna(char *js, size_t size, size_t start, size_t *end, void *in)
{
    bool comma = false;

    if (!SSFJsonPrintString(js, size, start, &start, "av1", &comma)) return false;
    if (!SSFJsonPrintString(js, size, start, &start, "av2", &comma)) return false;
    if (!SSFJsonPrintTrue(js, size, start, &start, &comma)) return false;
    if (!SSFJsonPrintObject(js, size, start, &start, p2fn, in, &comma)) return false;
    if (!SSFJsonPrintFalse(js, size, start, &start, &comma)) return false;
    if (!SSFJsonPrintNull(js, size, start, &start, &comma)) return false;
#if SSF_JSON_CONFIG_ENABLE_FLOAT_GEN == 1
    if (!SSFJsonPrintDouble(js, size, start, &start, -92.8123456789123e3, SSF_JSON_FLT_FMT_STD,
                            &comma)) return false;
    if (!SSFJsonPrintDouble(js, size, start, &start, -92.8123456789123e3, SSF_JSON_FLT_FMT_SHORT,
                            &comma)) return false;
    if (!SSFJsonPrintDouble(js, size, start, &start, -92.8123456789123e3, SSF_JSON_FLT_FMT_PREC_0,
                            &comma)) return false;
    if (!SSFJsonPrintDouble(js, size, start, &start, -92.8123456789123e3, SSF_JSON_FLT_FMT_PREC_1,
                            &comma)) return false;
    if (!SSFJsonPrintDouble(js, size, start, &start, -92.8123456789123e3, SSF_JSON_FLT_FMT_PREC_2,
                            &comma)) return false;
    if (!SSFJsonPrintDouble(js, size, start, &start, -92.8123456789123e3, SSF_JSON_FLT_FMT_PREC_3,
                            &comma)) return false;
    if (!SSFJsonPrintDouble(js, size, start, &start, -92.8123456789123e3, SSF_JSON_FLT_FMT_PREC_4,
                            &comma)) return false;
    if (!SSFJsonPrintDouble(js, size, start, &start, -92.8123456789123e3, SSF_JSON_FLT_FMT_PREC_5,
                            &comma)) return false;
    if (!SSFJsonPrintDouble(js, size, start, &start, -92.8123456789123e3, SSF_JSON_FLT_FMT_PREC_6,
                            &comma)) return false;
    if (!SSFJsonPrintDouble(js, size, start, &start, -92.8123456789123e3, SSF_JSON_FLT_FMT_PREC_7,
                            &comma)) return false;
    if (!SSFJsonPrintDouble(js, size, start, &start, -92.8123456789123e3, SSF_JSON_FLT_FMT_PREC_8,
                            &comma)) return false;
    if (!SSFJsonPrintDouble(js, size, start, &start, -92.8123456789123e3, SSF_JSON_FLT_FMT_PREC_9,
                            &comma)) return false;
#endif /* SSF_JSON_CONFIG_ENABLE_FLOAT_GEN */
    *end = start;
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Printer function.                                                                             */
/* --------------------------------------------------------------------------------------------- */
bool p3fn(char *js, size_t size, size_t start, size_t *end, void *in)
{
    bool comma = false;
    uint32_t *i = (uint32_t *)in;

    SSF_REQUIRE(i != NULL);

    if (!SSFJsonPrintLabel(js, size, start, &start, "object1", &comma)) return false;
    if (!SSFJsonPrintObject(js, size, start, &start, p2fn, in, NULL)) return false;
    if (!SSFJsonPrintLabel(js, size, start, &start, "hexrev", &comma)) return false;
    if (!SSFJsonPrintHex(js, size, start, &start, (uint8_t *)i, sizeof(uint32_t), true,
                         NULL)) return false;
    if (!SSFJsonPrintLabel(js, size, start, &start, "hex", &comma)) return false;
    if (!SSFJsonPrintHex(js, size, start, &start, (uint8_t *)i, sizeof(uint32_t), false,
                         NULL)) return false;
    if (!SSFJsonPrintLabel(js, size, start, &start, "b64", &comma)) return false;
    if (!SSFJsonPrintBase64(js, size, start, &start, (uint8_t *)i, sizeof(uint32_t),
                            NULL)) return false;
#if SSF_JSON_CONFIG_ENABLE_FLOAT_GEN == 1
    if (!SSFJsonPrintLabel(js, size, start, &start, "double", &comma)) return false;
    if (!SSFJsonPrintDouble(js, size, start, &start, *i, SSF_JSON_FLT_FMT_STD, NULL)) return false;
#endif /* SSF_JSON_CONFIG_ENABLE_FLOAT_GEN */
    if (!SSFJsonPrintLabel(js, size, start, &start, "int", &comma)) return false;
    if (!SSFJsonPrintInt(js, size, start, &start, *i, NULL)) return false;
    if (!SSFJsonPrintLabel(js, size, start, &start, "uint", &comma)) return false;
    if (!SSFJsonPrintUInt(js, size, start, &start, *i, NULL)) return false;
    if (!SSFJsonPrintLabel(js, size, start, &start, "array", &comma)) return false;
    if (!SSFJsonPrintArray(js, size, start, &start, p1fn, in, NULL)) return false;
    if (!SSFJsonPrintLabel(js, size, start, &start, "object2", &comma)) return false;
    if (!SSFJsonPrintObject(js, size, start, &start, p1fn, in, NULL)) return false;
    if (!SSFJsonPrintLabel(js, size, start, &start, "object2", &comma)) return false;
    if (!SSFJsonPrintArray(js, size, start, &start, p2fna, in, NULL)) return false;
    *i = 0xabcdef90;
    *end = start;
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Performs unit test on ssfjson's external interface.                                           */
/* --------------------------------------------------------------------------------------------- */
/* --------------------------------------------------------------------------------------------- */
/* AWSPROV-G10: \uXXXX decodes to UTF-8 (RFC 8259 7); UTF-8 is written as is, or as \uXXXX.      */
/* --------------------------------------------------------------------------------------------- */
typedef struct
{
    const char *esc;            /* JSON string content as written */
    const char *utf8;           /* What it decodes to */
} SSFJsonUTUtf8_t;

static const SSFJsonUTUtf8_t _jtsUtf8[] =
{
    { "\\u0041", "A" },
    { "\\u007f", "\x7f" },
    { "\\u0080", "\xc2\x80" },
    { "\\u00e9", "\xc3\xa9" },
    { "\\u00E9", "\xc3\xa9" },
    { "\\u07FF", "\xdf\xbf" },
    { "\\u0800", "\xe0\xa0\x80" },
    { "\\u4e2D", "\xe4\xb8\xad" },
    { "\\uD7FF", "\xed\x9f\xbf" },
    { "\\uE000", "\xee\x80\x80" },
    { "\\uFFFF", "\xef\xbf\xbf" },
    { "\\uD800\\uDC00", "\xf0\x90\x80\x80" },
    { "\\ud83d\\ude00", "\xf0\x9f\x98\x80" },
    { "\\uDBFF\\uDFFF", "\xf4\x8f\xbf\xbf" },
    { "caf\\u00e9!", "caf\xc3\xa9!" },
    { "a\\nb\\u00e9\\t\\uD83D\\uDE00\\\\z", "a\nb\xc3\xa9\t\xf0\x9f\x98\x80\\z" },
    { "\\u003d\\u003c\\u003E\\u0026\\u0027", "=<>&'" },      /* Gson's default escapes */
    { "raw \xc3\xa9 and \\u00e9", "raw \xc3\xa9 and \xc3\xa9" },
};

static const char *_jtsUtf8Bad[] =
{
    "\\uD800", "\\uDBFF", "a\\uD83D", "\\uD83Dz", "\\uD83D\\n", "\\uD83D\\u0041",
    "\\uD83Dxude00", "\\uD83D\\nde00",          /* a low surrogate's digits, not after \\u */
    "\\uD83D\\uD83D", "\\uDC00", "\\uDFFF", "\\uDE00\\uD83D", "\\u0000", "a\\u0000b",
};

/* Builds {"k":"<content>"} in js. */
static void _SSFJsonUTWrapK(char *js, size_t jsSize, const char *content)
{
    SSF_REQUIRE(js != NULL);
    SSF_REQUIRE(content != NULL);

    SSF_ASSERT((size_t)snprintf(js, jsSize, "{\"k\":\"%s\"}", content) < jsSize);
}

/* Writes inStr with SSFJsonPrintString into js, checks it against expOpt (NULL: must fail). */
static void _SSFJsonUTPrintExpect(const char *inStr, const char *expOpt)
{
    char js[128];
    size_t end = 99;
    size_t n;

    SSF_REQUIRE(inStr != NULL);

    memset(js, 0x55, sizeof(js));
    if (expOpt == NULL)
    {
        SSF_ASSERT(SSFJsonPrintString(js, sizeof(js), 0, &end, inStr, NULL) == false);
        return;
    }
    SSF_ASSERT(SSFJsonPrintString(js, sizeof(js), 0, &end, inStr, NULL));
    n = strlen(expOpt);
    SSF_ASSERT((end == n) && (memcmp(js, expOpt, n) == 0));
    /* Every smaller size fails and the output length fits (no NUL is written); nothing is */
    /* written past the size given: the bytes after it are a canary                        */
    {
        size_t z;
        size_t c;

        for (z = 1; z <= n; z++)
        {
            memset(js, 0xA5, sizeof(js));
            SSF_ASSERT(SSFJsonPrintString(js, z, 0, &end, inStr, NULL) == (z == n));
            for (c = z; c < sizeof(js); c++) SSF_ASSERT((uint8_t)js[c] == 0xA5u);
        }
        SSF_ASSERT((end == n) && (memcmp(js, expOpt, n) == 0));
    }
}

static void _SSFJsonUTUtf8(void)
{
    SSFGPath_t path[SSF_JSON_CONFIG_MAX_IN_DEPTH + 1];
    static char js[512];
    char out[64];
    size_t outLen;
    size_t i;
    size_t n;

    memset((void *)path, 0, sizeof(path));
    SSF_GPATH_SET_KEY(path[0], "k");

    /* ---- Decode: every UTF-8 length, pairs, mixed escapes; exact size and one short ---- */
    for (i = 0; i < (sizeof(_jtsUtf8) / sizeof(_jtsUtf8[0])); i++)
    {
        n = strlen(_jtsUtf8[i].utf8);
        _SSFJsonUTWrapK(js, sizeof(js), _jtsUtf8[i].esc);
        SSF_ASSERT(SSFJsonIsValid(js));
        memset(out, 0x55, sizeof(out));
        outLen = 99;
        SSF_ASSERT(SSFJsonGetString(js, path, out, sizeof(out), &outLen));
        SSF_ASSERT((outLen == n) && (memcmp(out, _jtsUtf8[i].utf8, n + 1u) == 0));
        SSF_ASSERT(SSFJsonGetString(js, path, out, n + 1u, &outLen));
        SSF_ASSERT(memcmp(out, _jtsUtf8[i].utf8, n + 1u) == 0);
        SSF_ASSERT(SSFJsonGetString(js, path, out, n, &outLen) == false);
        SSF_ASSERT(SSFJsonGetString(js, path, out, sizeof(out), NULL));
    }

    /* ---- Decode: lone, reversed or unpaired surrogates and U+0000 are refused ---- */
    for (i = 0; i < (sizeof(_jtsUtf8Bad) / sizeof(_jtsUtf8Bad[0])); i++)
    {
        _SSFJsonUTWrapK(js, sizeof(js), _jtsUtf8Bad[i]);
        SSF_ASSERT(SSFJsonIsValid(js));                  /* Syntax is fine; the value is not */
        SSF_ASSERT(SSFJsonGetString(js, path, out, sizeof(out), &outLen) == false);
    }

    /* ---- Encode: UTF-8 as is (or \uXXXX with SSF_JSON_CONFIG_ASCII_OUTPUT 1) ---- */
#if SSF_JSON_CONFIG_ASCII_OUTPUT == 0
    _SSFJsonUTPrintExpect("caf\xc3\xa9", "\"caf\xc3\xa9\"");
    _SSFJsonUTPrintExpect("\xe4\xb8\xad", "\"\xe4\xb8\xad\"");
    _SSFJsonUTPrintExpect("\xf0\x9f\x98\x80", "\"\xf0\x9f\x98\x80\"");
    _SSFJsonUTPrintExpect("\xc2\x80\xef\xbf\xbf", "\"\xc2\x80\xef\xbf\xbf\"");
#else
    _SSFJsonUTPrintExpect("caf\xc3\xa9", "\"caf\\u00E9\"");
    _SSFJsonUTPrintExpect("\xe4\xb8\xad", "\"\\u4E2D\"");
    _SSFJsonUTPrintExpect("\xf0\x9f\x98\x80", "\"\\uD83D\\uDE00\"");
    _SSFJsonUTPrintExpect("\xc2\x80\xef\xbf\xbf", "\"\\u0080\\uFFFF\"");
    _SSFJsonUTPrintExpect("\xf4\x8f\xbf\xbf", "\"\\uDBFF\\uDFFF\"");
#endif
    _SSFJsonUTPrintExpect("a\x01\x1f\x7f\n", "\"a\\u0001\\u001F\\u007F\\n\"");
    _SSFJsonUTPrintExpect("q\"\\/", "\"q\\\"\\\\/\"");

    /* ---- Encode: input that is not well-formed UTF-8 is refused ---- */
    {
        static const char *bad[] =
        {
            "\x80", "a\xbf", "\xc3", "ab\xe4\xb8", "\xf0\x9f\x98", "\xc0\xaf", "\xc1\xbf",
            "\xe0\x80\xaf", "\xed\xa0\x80", "\xed\xbf\xbf", "\xf4\x90\x80\x80", "\xf5\x80\x80\x80",
            "\xff", "\xc3\x28", "\xe4\x28\xad",
        };

        for (i = 0; i < (sizeof(bad) / sizeof(bad[0])); i++) _SSFJsonUTPrintExpect(bad[i], NULL);
    }

    /* ---- Round trip: PrintString then GetString gives the input back ---- */
    for (i = 0; i <= (sizeof(_jtsUtf8) / sizeof(_jtsUtf8[0])); i++)
    {
        char in[130];
        size_t end;
        bool comma = false;

        if (i < (sizeof(_jtsUtf8) / sizeof(_jtsUtf8[0]))) strcpy(in, _jtsUtf8[i].utf8);
        else
        {
            /* Every ASCII byte but NUL */
            for (n = 1; n < 128u; n++) in[n - 1u] = (char)n;
            in[127] = 0;
        }
        n = 0;
        js[n++] = '{';
        SSF_ASSERT(SSFJsonPrintLabel(js, sizeof(js), n, &end, "k", &comma));
        SSF_ASSERT(SSFJsonPrintString(js, sizeof(js), end, &end, in, NULL));
        js[end++] = '}';
        js[end] = 0;
        SSF_ASSERT(SSFJsonIsValid(js));
        SSF_ASSERT(SSFJsonGetString(js, path, out, sizeof(out), &outLen) ||
                   (strlen(in) >= sizeof(out)));
        if (strlen(in) < sizeof(out))
        {
            SSF_ASSERT((outLen == strlen(in)) && (strcmp(out, in) == 0));
        }
        else
        {
            static char big[256];
            SSF_ASSERT(SSFJsonGetString(js, path, big, sizeof(big), &outLen));
            SSF_ASSERT((outLen == strlen(in)) && (strcmp(big, in) == 0));
        }
    }

#if SSF_JSON_GOBJ_ENABLE == 1
    /* ---- gobj: keys and values decode the same way; a bad escape fails the conversion ---- */
    {
        SSFGPath_t gpath[SSF_GOBJ_CONFIG_MAX_IN_DEPTH + 1];
        SSFGObj_t *g = NULL;
        SSFGObj_t *parent = NULL;
        SSFGObj_t *child = NULL;
        char val[64];

        SSF_ASSERT(SSFJsonGObjCreate("{\"k\\u00e9\":\"\\uD83D\\uDE00 \\u4e2d\"}", &g, 8));
        memset((void *)gpath, 0, sizeof(gpath));
        SSF_GPATH_SET_KEY(gpath[0], "k\xc3\xa9");
        SSF_ASSERT(SSFGObjFindPath(g, gpath, &parent, &child));
        SSF_ASSERT(SSFGObjGetString(child, val, sizeof(val)));
        SSF_ASSERT(strcmp(val, "\xf0\x9f\x98\x80 \xe4\xb8\xad") == 0);
        /* And back out: the printed JSON reads back the same */
        SSF_ASSERT(SSFJsonGObjPrint(g, js, sizeof(js), &n));
        SSFGObjDeInit(&g);
        _SSF_JSON_UT_GOBJ_BALANCED();
        SSF_ASSERT(SSFJsonGObjCreate(js, &g, 8));
        parent = NULL;
        child = NULL;
        SSF_ASSERT(SSFGObjFindPath(g, gpath, &parent, &child));
        SSF_ASSERT(SSFGObjGetString(child, val, sizeof(val)));
        SSF_ASSERT(strcmp(val, "\xf0\x9f\x98\x80 \xe4\xb8\xad") == 0);
        SSFGObjDeInit(&g);
        _SSF_JSON_UT_GOBJ_BALANCED();

        /* A decoded value that fills the conversion buffer: 254 + 2 bytes fit, 255 + 2 do not */
        for (n = 254u; n <= 255u; n++)
        {
            size_t k;

            js[0] = 0;
            strcat(js, "{\"k\":\"");
            for (k = 0; k < n; k++) strcat(js, "a");
            strcat(js, "\\u00e9\"}");
            SSF_ASSERT(SSF_JSON_GOBJ_CONFIG_MAX_STR_SIZE == 256u);
            SSF_ASSERT(SSFJsonGObjCreate(js, &g, 8) == (n == 254u));
            if (g != NULL) SSFGObjDeInit(&g);
            _SSF_JSON_UT_GOBJ_BALANCED();
        }

        for (i = 0; i < (sizeof(_jtsUtf8Bad) / sizeof(_jtsUtf8Bad[0])); i++)
        {
            _SSFJsonUTWrapK(js, sizeof(js), _jtsUtf8Bad[i]);
            SSF_ASSERT(SSFJsonGObjCreate(js, &g, 8) == false);
            _SSF_JSON_UT_GOBJ_BALANCED();
            SSF_ASSERT(snprintf(js, sizeof(js), "{\"%s\":1}", _jtsUtf8Bad[i]) > 0);
            SSF_ASSERT(SSFJsonGObjCreate(js, &g, 8) == false);
            _SSF_JSON_UT_GOBJ_BALANCED();
        }
    }
#endif /* SSF_JSON_GOBJ_ENABLE */
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests that PrintHex and PrintBase64 return false for every buffer too small, also one    */
/* that is full when the encoder would start, and write nothing past it (repo audit JSN-1).      */
/* --------------------------------------------------------------------------------------------- */
static void _SSFJsonUTFullBuffer(void)
{
    static const uint8_t bin[4] = { 0xdeu, 0xadu, 0xbeu, 0xefu };
    char buf[32];
    size_t start;
    size_t size;
    size_t need;
    size_t end;
    size_t i;
    uint8_t binLen;
    uint8_t isB64;
    bool comma;
    bool isOk;

    for (isB64 = 0; isB64 < 2u; isB64++)
    {
        for (binLen = 0; binLen <= sizeof(bin); binLen++)
        {
            for (start = 0; start < 8u; start++)
            {
                /* The comma, two quotes and the text */
                need = start + 1u + 2u;
                need += (isB64 != 0) ? (4u * ((binLen + 2u) / 3u)) : (2u * binLen);
                for (size = 0; size <= (need + 1u); size++)
                {
                    memset(buf, 0x7e, sizeof(buf));
                    comma = true;
                    end = 0;
                    if (isB64 != 0)
                    {
                        isOk = SSFJsonPrintBase64(buf, size, start, &end, bin, binLen, &comma);
                    }
                    else isOk = SSFJsonPrintHex(buf, size, start, &end, bin, binLen, false, &comma);
                    SSF_ASSERT(isOk == (size >= need));
                    if (isOk) SSF_ASSERT((end == need) && (buf[end - 1u] == '"'));
                    for (i = size; i < sizeof(buf); i++) SSF_ASSERT(buf[i] == 0x7e);
                }
            }
        }
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Writes depth nested objects {"a":...{"a":1}...} into out; returns false if it does not fit.   */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFJsonUTNest(char *out, size_t outSize, uint32_t depth)
{
    size_t need;
    size_t pos = 0;
    uint32_t i;

    SSF_REQUIRE(out != NULL);
    SSF_REQUIRE(outSize > 0u);
    SSF_REQUIRE(depth > 0u);

    /* Is there room for depth openers, the value, depth closers and the terminator? */
    need = ((size_t)depth * 6u) + 2u;
    if (need > outSize)
    {
        /* No */
        return false;
    }
    /* Yes */
    for (i = 0; i < depth; i++)
    {
        memcpy(&out[pos], "{\"a\":", 5u);
        pos += 5u;
    }
    out[pos++] = '1';
    for (i = 0; i < depth; i++) out[pos++] = '}';
    out[pos] = '\0';
    return true;
}

#if SSF_JSON_CONFIG_MAX_IN_LEN >= 8u
/* Writes {"k":"aa..a"} (or ["aa..a"] when isArray) of exactly len bytes plus a NUL into out. */
static void _SSFJsonUTFill(char *out, size_t outSize, size_t len, bool isArray)
{
    const char *pre = (isArray ? "[\"" : "{\"k\":\"");
    size_t preLen = strlen(pre);

    SSF_REQUIRE(out != NULL);
    SSF_REQUIRE(len >= (preLen + 2u));
    SSF_REQUIRE(outSize > len);

    memcpy(out, pre, preLen);
    memset(&out[preLen], 'a', (len - preLen) - 2u);
    out[len - 2u] = '"';
    out[len - 1u] = (isArray ? ']' : '}');
    out[len] = 0;
}
#endif /* SSF_JSON_CONFIG_MAX_IN_LEN >= 8 */

/* Checks the RFC 8259 13 examples: both documents are read, the lone values are refused. */
static void _SSFJsonUTRFCExamples(void)
{
    static const char obj[] =
        "{\n  \"Image\": {\n      \"Width\":  800,\n      \"Height\": 600,\n"
        "      \"Title\":  \"View from 15th Floor\",\n      \"Thumbnail\": {\n"
        "          \"Url\":    \"http://www.example.com/image/481989943\",\n"
        "          \"Height\": 125,\n          \"Width\":  100\n      },\n"
        "      \"Animated\" : false,\n      \"IDs\": [116, 943, 234, 38793]\n    }\n}\n";
    static const char arr[] =
        "[\n  {\n     \"precision\": \"zip\",\n     \"Latitude\":  37.7668,\n"
        "     \"Longitude\": -122.3959,\n     \"Address\":   \"\",\n"
        "     \"City\":      \"SAN FRANCISCO\",\n     \"State\":     \"CA\",\n"
        "     \"Zip\":       \"94107\",\n     \"Country\":   \"US\"\n  },\n"
        "  {\n     \"precision\": \"zip\",\n     \"Latitude\":  37.371991,\n"
        "     \"Longitude\": -122.026020,\n     \"Address\":   \"\",\n"
        "     \"City\":      \"SUNNYVALE\",\n     \"State\":     \"CA\",\n"
        "     \"Zip\":       \"94085\",\n     \"Country\":   \"US\"\n  }\n]\n";
    static const char *const scalars[] = { "\"Hello world!\"", "42", "true" };
    SSFGPath_t path[SSF_JSON_CONFIG_MAX_IN_DEPTH + 1];
    char s[24];
    uint64_t u;
    size_t idx;
    uint32_t i;

    SSF_ASSERT(SSFJsonIsValid(obj) && SSFJsonIsValid(arr));
    memset((void *)path, 0, sizeof(path));
    SSF_GPATH_SET_KEY(path[0], "Image");
    SSF_GPATH_SET_KEY(path[1], "Animated");
    SSF_ASSERT(SSFJsonGetType(obj, path) == SSF_JSON_TYPE_FALSE);
    SSF_GPATH_SET_KEY(path[1], "Thumbnail");
    SSF_GPATH_SET_KEY(path[2], "Height");
    SSF_ASSERT(SSFJsonGetUInt(obj, path, &u) && (u == 125u));
    SSF_GPATH_SET_KEY(path[1], "IDs");
    idx = 3;
    SSF_GPATH_SET_INDEX(path[2], &idx);
    SSF_ASSERT(SSFJsonGetUInt(obj, path, &u) && (u == 38793u));

    memset((void *)path, 0, sizeof(path));
    idx = 1;
    SSF_GPATH_SET_INDEX(path[0], &idx);
    SSF_GPATH_SET_KEY(path[1], "City");
    SSF_ASSERT(SSFJsonGetString(arr, path, s, sizeof(s), NULL) && (strcmp(s, "SUNNYVALE") == 0));
    SSF_GPATH_SET_KEY(path[1], "Longitude");
    SSF_ASSERT(SSFJsonGetType(arr, path) == SSF_JSON_TYPE_NUMBER);

    /* The top level must be an object or array (documented) */
    for (i = 0; i < (sizeof(scalars) / sizeof(scalars[0])); i++)
    { SSF_ASSERT(SSFJsonIsValid(scalars[i]) == false); }
}

/* Checks input of exactly SSF_JSON_CONFIG_MAX_IN_LEN bytes is accepted and one more refused. */
static void _SSFJsonUTMaxLen(void)
{
#if SSF_JSON_CONFIG_MAX_IN_LEN >= 8u
    static char js[SSF_JSON_CONFIG_MAX_IN_LEN + 2u];
    static char out[SSF_JSON_CONFIG_MAX_IN_LEN];
    SSFGPath_t path[SSF_JSON_CONFIG_MAX_IN_DEPTH + 1];
    SSFJsonType_t jt;
    size_t index;
    size_t start;
    size_t end;
    size_t outLen;
    size_t valLen;
    size_t k;
    size_t elem0 = 0;
    uint8_t form;

    for (form = 0; form < 2u; form++)
    {
        bool isArray = (form == 1u);

        memset((void *)path, 0, sizeof(path));
        /* Top-level array? */
        if (isArray)
        {
            /* Yes, the string is element 0 */
            SSF_GPATH_SET_INDEX(path[0], &elem0);
            valLen = SSF_JSON_CONFIG_MAX_IN_LEN - 4u;
        }
        else
        {
            /* No, the string is member "k" */
            SSF_GPATH_SET_KEY(path[0], "k");
            valLen = SSF_JSON_CONFIG_MAX_IN_LEN - 8u;
        }

        /* Exactly the limit: accepted, and the whole value comes back */
        _SSFJsonUTFill(js, sizeof(js), SSF_JSON_CONFIG_MAX_IN_LEN, isArray);
        SSF_ASSERT(strlen(js) == SSF_JSON_CONFIG_MAX_IN_LEN);
        SSF_ASSERT(SSFJsonIsValid(js));
        SSF_ASSERT(SSFJsonMessage(js, &index, &start, &end, NULL, 0, &jt));
        memset(out, 0x55, sizeof(out));
        SSF_ASSERT(SSFJsonGetString(js, path, out, sizeof(out), &outLen));
        SSF_ASSERT((outLen == valLen) && (out[valLen] == 0));
        for (k = 0; k < valLen; k++) SSF_ASSERT(out[k] == 'a');

        /* One byte over: refused by every entry point */
        _SSFJsonUTFill(js, sizeof(js), (SSF_JSON_CONFIG_MAX_IN_LEN + 1u), isArray);
        SSF_ASSERT(SSFJsonIsValid(js) == false);
        SSF_ASSERT(SSFJsonMessage(js, &index, &start, &end, NULL, 0, &jt) == false);
        SSF_ASSERT(SSFJsonGetString(js, path, out, sizeof(out), &outLen) == false);
    }
#endif /* SSF_JSON_CONFIG_MAX_IN_LEN >= 8 */
}

/* Parses an AWS CreateCertificateFromCsr-shaped response of about 3.5 KB, if the limit allows. */
static void _SSFJsonUTAwsResponse(void)
{
    static char js[4096];
    static char pem[2400];
    static char out[2400];
    static char token[1301];
    SSFGPath_t path[SSF_JSON_CONFIG_MAX_IN_DEPTH + 1];
    size_t pemLen = 0;
    size_t len = 0;
    size_t outLen;
    size_t k;
    int n;

    /* PEM with real newlines, and the same PEM JSON-escaped into the response */
    n = snprintf(pem, sizeof(pem), "-----BEGIN CERTIFICATE-----\n");
    pemLen += (size_t)n;
    for (k = 0; k < 30u; k++)
    {
        n = snprintf(&pem[pemLen], sizeof(pem) - pemLen,
                     "MIIDWTCCAkGgAwIBAgIUQ%02uv5yNHZtRQ3kDnPKWEEQf8r0mmQwDQYJKoZIhvcNAQEL\n",
                     (unsigned int)k);
        pemLen += (size_t)n;
    }
    n = snprintf(&pem[pemLen], sizeof(pem) - pemLen, "-----END CERTIFICATE-----\n");
    pemLen += (size_t)n;
    SSF_ASSERT(pemLen < sizeof(pem));
    for (k = 0; k < (sizeof(token) - 1u); k++)
    {
        token[k] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"[k % 64u];
    }
    token[sizeof(token) - 1u] = 0;

    n = snprintf(js, sizeof(js), "{\"certificateOwnershipToken\":\"%s\",\"certificateId\":\"%s\","
                 "\"certificatePem\":\"", token,
                 "4e2f5f0e4d4b8c1f6e0c9d7a3b2c1d0e4e2f5f0e4d4b8c1f6e0c9d7a3b2c1d0e");
    len = (size_t)n;
    for (k = 0; k < pemLen; k++)
    {
        /* Newline in the PEM? */
        if (pem[k] == '\n')
        {
            /* Yes, JSON-escape it */
            js[len++] = '\\';
            js[len++] = 'n';
        }
        else
        {
            /* No, copy it */
            js[len++] = pem[k];
        }
    }
    js[len++] = '"';
    js[len++] = '}';
    js[len] = 0;
    SSF_ASSERT((len > 3400u) && (len < 3700u));

    memset((void *)path, 0, sizeof(path));
    SSF_GPATH_SET_KEY(path[0], "certificatePem");
    /* Does the response fit the configured limit? */
    if (len <= SSF_JSON_CONFIG_MAX_IN_LEN)
    {
        /* Yes, every field extracts and the PEM's escaped newlines are real again */
        SSF_ASSERT(SSFJsonIsValid(js));
        SSF_ASSERT(SSFJsonGetString(js, path, out, sizeof(out), &outLen));
        SSF_ASSERT((outLen == pemLen) && (memcmp(out, pem, pemLen) == 0));
        SSF_GPATH_SET_KEY(path[0], "certificateOwnershipToken");
        SSF_ASSERT(SSFJsonGetString(js, path, out, sizeof(out), &outLen));
        SSF_ASSERT((outLen == strlen(token)) && (memcmp(out, token, outLen) == 0));
        SSF_GPATH_SET_KEY(path[0], "certificateId");
        SSF_ASSERT(SSFJsonGetString(js, path, out, sizeof(out), &outLen));
        SSF_ASSERT(outLen == 64u);
    }
    else
    {
        /* No, it is refused as a whole */
        SSF_ASSERT(SSFJsonIsValid(js) == false);
        SSF_ASSERT(SSFJsonGetString(js, path, out, sizeof(out), &outLen) == false);
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests that nothing but whitespace may follow the root value (repo audit JSN-2).          */
/* --------------------------------------------------------------------------------------------- */
static void _SSFJsonUTTrailing(void)
{
    static const char *roots[] = { "[]", "[1]", "[[1],{}]", "{}", "{\"a\":[1]}" };
    static const char *good[] = { "", " ", "\n", " \t\r\n " };
    static const char *bad[] = { "x", " garbage", "]", "}", ",", "[]", " {}", "1", "\"\"", "\n," };
    SSFGPath_t path[SSF_JSON_CONFIG_MAX_IN_DEPTH + 1];
    char js[32];
    size_t i;
    size_t j;

    memset(path, 0, sizeof(path));
    for (i = 0; i < (sizeof(roots) / sizeof(roots[0])); i++)
    {
        for (j = 0; j < (sizeof(good) / sizeof(good[0])); j++)
        {
            (void)snprintf(js, sizeof(js), "%s%s", roots[i], good[j]);
            SSF_ASSERT(SSFJsonIsValid(js));
            SSF_ASSERT(SSFJsonGetType(js, path) != SSF_JSON_TYPE_ERROR);
        }
        for (j = 0; j < (sizeof(bad) / sizeof(bad[0])); j++)
        {
            (void)snprintf(js, sizeof(js), "%s%s", roots[i], bad[j]);
            SSF_ASSERT(SSFJsonIsValid(js) == false);
            SSF_ASSERT(SSFJsonGetType(js, path) == SSF_JSON_TYPE_ERROR);
        }
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests that a raw control character is refused in a string and a name (repo audit JSN-3).   */
/* --------------------------------------------------------------------------------------------- */
static void _SSFJsonUTControls(void)
{
    static const char *pre[] = { "{\"a\":\"x", "{\"x", "[\"" };
    static const char *post[] = { "y\"}", "y\":1}", "\"]" };
    char js[32];
    size_t i;
    uint16_t c;

    for (i = 0; i < (sizeof(pre) / sizeof(pre[0])); i++)
    {
        for (c = 1u; c <= 255u; c++)
        {
            /* These two end the string */
            if ((c == '"') || (c == '\\')) continue;
            (void)snprintf(js, sizeof(js), "%s%c%s", pre[i], (int)c, post[i]);
            SSF_ASSERT(SSFJsonIsValid(js) == (c >= 0x20u));
        }
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests that a number cut short is not taken for the literal after it (repo audit JSN-6).  */
/* --------------------------------------------------------------------------------------------- */
static void _SSFJsonUTNumberPrefix(void)
{
    static const char *bad[] = { "[-true]", "{\"a\":-null}", "[1.false]", "[1e+true]", "[1e-null]",
                                 "[-false]", "[1Etrue]", "[0.true]" };
    static const char *good[] = { "[-1]", "[1.5]", "[1e+2]", "[true]", "[false]", "[null]",
                                  "{\"a\":-0}", "[0,true]" };
    SSFGPath_t path[SSF_JSON_CONFIG_MAX_IN_DEPTH + 1];
    size_t i;

    memset(path, 0, sizeof(path));
    for (i = 0; i < (sizeof(bad) / sizeof(bad[0])); i++)
    {
        SSF_ASSERT(SSFJsonIsValid(bad[i]) == false);
        SSF_ASSERT(SSFJsonGetType(bad[i], path) == SSF_JSON_TYPE_ERROR);
    }
    for (i = 0; i < (sizeof(good) / sizeof(good[0])); i++)
    {
        SSF_ASSERT(SSFJsonIsValid(good[i]));
        SSF_ASSERT(SSFJsonGetType(good[i], path) != SSF_JSON_TYPE_ERROR);
    }
}

#if SSF_JSON_GOBJ_ENABLE == 1
/* --------------------------------------------------------------------------------------------- */
/* Unit tests that GObjPrint of a leaf root is NUL-terminated, and false without room for the    */
/* NUL (repo audit JSN-7).                                                                       */
/* --------------------------------------------------------------------------------------------- */
static void _SSFJsonUTGObjLeaf(void)
{
    static const char *want[] = { "\"ab\"", "-12", "true", "null" };
    char js[16];
    SSFGObj_t *g;
    size_t len;
    size_t n;
    uint8_t k;

    for (k = 0; k < (sizeof(want) / sizeof(want[0])); k++)
    {
        g = NULL;
        SSF_ASSERT(SSFGObjInit(&g, 0u));
        if (k == 0u) { SSF_ASSERT(SSFGObjSetString(g, "ab")); }
        else if (k == 1u) { SSF_ASSERT(SSFGObjSetInt(g, -12)); }
        else if (k == 2u) { SSF_ASSERT(SSFGObjSetBool(g, true)); }
        else { SSF_ASSERT(SSFGObjSetNull(g)); }
        n = strlen(want[k]);
        /* Room for the NUL exactly: printed and terminated */
        memset(js, 'x', sizeof(js));
        len = 0;
        SSF_ASSERT(SSFJsonGObjPrint(g, js, n + 1u, &len));
        SSF_ASSERT((len == n) && (memcmp(js, want[k], n) == 0) && (js[n] == 0));
        /* No room for the NUL */
        memset(js, 'x', sizeof(js));
        SSF_ASSERT(SSFJsonGObjPrint(g, js, n, &len) == false);
        SSFGObjDeInit(&g);
        _SSF_JSON_UT_GOBJ_BALANCED();
    }
}
#endif /* SSF_JSON_GOBJ_ENABLE */

#if SSF_JSON_CONFIG_ENABLE_FLOAT_GEN == 1
/* --------------------------------------------------------------------------------------------- */
/* Unit tests that a value JSON cannot hold is refused and writes nothing (repo audit JSN-4).     */
/* --------------------------------------------------------------------------------------------- */
static void _SSFJsonUTNonFinite(void)
{
    static const double vals[] = { (double)NAN, (double)INFINITY, -(double)INFINITY };
    char js[400];
    size_t end;
    size_t i;
    int fmt;
    bool comma;

    for (fmt = (int)SSF_JSON_FLT_FMT_MIN + 1; fmt < (int)SSF_JSON_FLT_FMT_MAX; fmt++)
    {
        for (i = 0; i < (sizeof(vals) / sizeof(vals[0])); i++)
        {
            memset(js, 'z', sizeof(js));
            comma = true;
            end = 77u;
            SSF_ASSERT(SSFJsonPrintDouble(js, sizeof(js), 0, &end, vals[i], (SSFJsonFltFmt_t)fmt,
                                          &comma) == false);
            SSF_ASSERT((js[0] == 'z') && (end == 77u) && comma);
        }

        /* The largest and smallest finite values are written */
        SSF_ASSERT(SSFJsonPrintDouble(js, sizeof(js), 0, &end, DBL_MAX, (SSFJsonFltFmt_t)fmt,
                                      NULL));
        SSF_ASSERT((js[0] == '1') && (end == strlen(js)));
        SSF_ASSERT(SSFJsonPrintDouble(js, sizeof(js), 0, &end, -DBL_MAX, (SSFJsonFltFmt_t)fmt,
                                      NULL));
        SSF_ASSERT((js[0] == '-') && (js[1] == '1') && (end == strlen(js)));
    }
}
#endif /* SSF_JSON_CONFIG_ENABLE_FLOAT_GEN */

/* --------------------------------------------------------------------------------------------- */
/* Unit tests that integers read exactly up to the 64-bit limits and fail beyond them, with      */
/* SSF_JSON_CONFIG_ENABLE_FLOAT_PARSE 0 or 1 (repo audit JSN-5).                                 */
/* --------------------------------------------------------------------------------------------- */
static void _SSFJsonUTIntLimits(void)
{
    static const struct { const char *js; bool isInt; int64_t i64; bool isUInt; uint64_t u64; }
    cases[] =
    {
        { "[0]", true, 0, true, 0 },
        { "[-1]", true, -1, false, 0 },
        { "[9007199254740991]", true, 9007199254740991ll, true, 9007199254740991ull },
        { "[9007199254740993]", true, 9007199254740993ll, true, 9007199254740993ull },
        { "[-9007199254740993]", true, -9007199254740993ll, false, 0 },
        { "[9.007199254740993e15]", true, 9007199254740993ll, true, 9007199254740993ull },
        { "[9223372036854775807]", true, INT64_MAX, true, (uint64_t)INT64_MAX },
        { "[9223372036854775808]", false, 0, true, (uint64_t)INT64_MAX + 1u },
        { "[-9223372036854775808]", true, INT64_MIN, false, 0 },
        { "[-9223372036854775809]", false, 0, false, 0 },
        { "[18446744073709551615]", false, 0, true, UINT64_MAX },
        { "[18446744073709551616]", false, 0, false, 0 },
        { "[1e19]", false, 0, true, 10000000000000000000ull },
        { "[1e300]", false, 0, false, 0 },
        { "[-1e300]", false, 0, false, 0 },
        { "[1e999]", false, 0, false, 0 },
        { "[-1e999]", false, 0, false, 0 },
        /* More digits than fit 64 bits, moved behind the point by the exponent */
        { "[123456789012345678901e-2]", true, 1234567890123456789ll, true,
          1234567890123456789ull },
        { "[-123456789012345678901e-2]", true, -1234567890123456789ll, false, 0 },
        { "[90071992547409930000000e-7]", true, 9007199254740993ll, true, 9007199254740993ull },
        { "[1000000000000000000000e-20]", true, 10, true, 10u },
        { "[1e000000000000000000001]", true, 10, true, 10u },
        { "[0e99999999999999999999]", true, 0, true, 0 },
#if SSF_JSON_CONFIG_ENABLE_FLOAT_PARSE == 1
        /* Rounded to the nearest integer */
        { "[1.4]", true, 1, true, 1 },
        { "[1.5]", true, 2, true, 2 },
        { "[-1.5]", true, -2, false, 0 },
        { "[46116860184273879040e-1]", true, 4611686018427387904ll, true, 4611686018427387904ull },
        /* Beyond 2^53 a long fraction does not send it to the double (DEC-4) */
        { "[-2156967169268014417.78173769853026204392]", true, -2156967169268014417ll, false, 0 }
#else
        /* Truncated, also with a fraction too long for 64 bits (DEC-4) */
        { "[1.5]", true, 1, true, 1 },
        { "[20.5000000000000000000000]", true, 20, true, 20 }
#endif /* SSF_JSON_CONFIG_ENABLE_FLOAT_PARSE */
    };
    SSFGPath_t path[SSF_JSON_CONFIG_MAX_IN_DEPTH + 1];
    size_t i0 = 0;
    size_t i;
    int64_t i64;
    uint64_t u64;

    memset(path, 0, sizeof(path));
    SSF_GPATH_SET_INDEX(path[0], &i0);
    for (i = 0; i < (sizeof(cases) / sizeof(cases[0])); i++)
    {
        SSF_ASSERT(SSFJsonGetInt(cases[i].js, path, &i64) == cases[i].isInt);
        SSF_ASSERT((cases[i].isInt == false) || (i64 == cases[i].i64));
        SSF_ASSERT(SSFJsonGetUInt(cases[i].js, path, &u64) == cases[i].isUInt);
        SSF_ASSERT((cases[i].isUInt == false) || (u64 == cases[i].u64));
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Pins from the complexity refactor (wip/ssfjson_refactor_plan.txt): limits and edges that    */
/* the parser, GObj builder and printers must keep.                                              */
/* --------------------------------------------------------------------------------------------- */
static void _SSFJsonUTRefactorPins(void)
{
    static char js[(SSF_JSON_CONFIG_MAX_IN_DEPTH * 2u) + 300u];
    char out[32];
    size_t end;
    size_t i;
    size_t n;

    /* Arrays nested to the depth limit parse; one more level does not, even around a scalar */
    for (n = SSF_JSON_CONFIG_MAX_IN_DEPTH; n <= (SSF_JSON_CONFIG_MAX_IN_DEPTH + 1u); n++)
    {
        memset(js, '[', n);
        js[n] = '1';
        memset(&js[n + 1u], ']', n);
        js[(n * 2u) + 1u] = 0;
        SSF_ASSERT(SSFJsonIsValid(js) == (n == SSF_JSON_CONFIG_MAX_IN_DEPTH));
    }

    /* An array must close with a bracket; object members must be comma separated */
    SSF_ASSERT(SSFJsonIsValid("[}") == false);
    SSF_ASSERT(SSFJsonIsValid("{\"a\":[}}") == false);
    SSF_ASSERT(SSFJsonIsValid("{\"a\":1 \"b\":2}") == false);
    SSF_ASSERT(SSFJsonIsValid("{\"a\":1 x\"b\":2}") == false);
    SSF_ASSERT(SSFJsonIsValid("{\"a\":1,\"b\":2}"));

#if SSF_JSON_CONFIG_ENABLE_FLOAT_GEN == 1
    /* Each fixed precision prints exactly that many digits after the point */
    {
        static const char *prec[] = { "-92812", "-92812.3", "-92812.35", "-92812.346",
                                      "-92812.3457", "-92812.34568", "-92812.345679",
                                      "-92812.3456789", "-92812.34567891", "-92812.345678912" };

        for (i = 0; i < (sizeof(prec) / sizeof(prec[0])); i++)
        {
            SSF_ASSERT(SSFJsonPrintDouble(out, sizeof(out), 0, &end, -92.8123456789123e3,
                                          (SSFJsonFltFmt_t)(SSF_JSON_FLT_FMT_PREC_0 + i), NULL));
            SSF_ASSERT(strcmp(out, prec[i]) == 0);
            SSF_ASSERT(end == strlen(prec[i]));
        }
    }
#endif /* SSF_JSON_CONFIG_ENABLE_FLOAT_GEN */
    (void)out;
    (void)end;

#if SSF_JSON_GOBJ_ENABLE == 1
    {
        SSFGObj_t *g = NULL;
        SSFGObj_t *gp;
        SSFGObj_t *gc;
        SSFGPath_t path[SSF_GOBJ_CONFIG_MAX_IN_DEPTH + 1];
        size_t i0 = 0;
        uint64_t u64 = 0;

        /* A child that does not fit is freed with the rest of the tree */
        SSF_ASSERT(SSFJsonGObjCreate("{\"a\":1,\"b\":2}", &g, 1u) == false);
        _SSF_JSON_UT_GOBJ_BALANCED();
        SSF_ASSERT(SSFJsonGObjCreate("[1,2]", &g, 1u) == false);
        _SSF_JSON_UT_GOBJ_BALANCED();

        /* The largest unsigned integer is kept as unsigned */
        SSF_ASSERT(SSFJsonGObjCreate("[18446744073709551615]", &g, 4u));
        memset(path, 0, sizeof(path));
        SSF_GPATH_SET_INDEX(path[0], &i0);
        gp = NULL;
        gc = NULL;
        SSF_ASSERT(SSFGObjFindPath(g, path, &gp, &gc));
        SSF_ASSERT(SSFGObjGetUInt(gc, &u64));
        SSF_ASSERT(u64 == UINT64_MAX);
        SSFGObjDeInit(&g);
        _SSF_JSON_UT_GOBJ_BALANCED();

        /* A fraction or an exponent, either case, is never read as an integer */
        {
            static const char *flt[] = { "[1E2]", "[1e2]", "[1.5]", "[2.0]" };
            double d = 0;

            for (i = 0; i < (sizeof(flt) / sizeof(flt[0])); i++)
            {
#if SSF_JSON_CONFIG_ENABLE_FLOAT_PARSE == 1
                SSF_ASSERT(SSFJsonGObjCreate(flt[i], &g, 4u));
                gp = NULL;
                gc = NULL;
                SSF_ASSERT(SSFGObjFindPath(g, path, &gp, &gc));
                SSF_ASSERT(SSFGObjGetFloat(gc, &d));
                SSF_ASSERT(d == strtod(&flt[i][1], NULL));
                SSFGObjDeInit(&g);
#else
                SSF_ASSERT(SSFJsonGObjCreate(flt[i], &g, 4u) == false);
                (void)d;
#endif /* SSF_JSON_CONFIG_ENABLE_FLOAT_PARSE */
                _SSF_JSON_UT_GOBJ_BALANCED();
            }
        }

        /* Arrays nested to the depth limit around a scalar are valid JSON and become a tree     */
        /* when the tree's own depth limit leaves room for the scalar's level                    */
        n = SSF_JSON_CONFIG_MAX_IN_DEPTH;
        memset(js, '[', n);
        js[n] = '1';
        memset(&js[n + 1u], ']', n);
        js[(n * 2u) + 1u] = 0;
        SSF_ASSERT(SSFJsonIsValid(js));
#if SSF_GOBJ_CONFIG_MAX_IN_DEPTH > SSF_JSON_CONFIG_MAX_IN_DEPTH
        SSF_ASSERT(SSFJsonGObjCreate(js, &g, 4u));
        SSFGObjDeInit(&g);
#else
        SSF_ASSERT(SSFJsonGObjCreate(js, &g, 4u) == false);
#endif /* SSF_GOBJ_CONFIG_MAX_IN_DEPTH */
        _SSF_JSON_UT_GOBJ_BALANCED();
    }
#endif /* SSF_JSON_GOBJ_ENABLE */
}

#if SSF_JSON_GOBJ_ENABLE == 1
/* --------------------------------------------------------------------------------------------- */
/* A number of any length becomes a tree node: only strings and keys have a length limit.        */
/* --------------------------------------------------------------------------------------------- */
static void _SSFJsonUTGObjLongNumber(void)
{
    static const char *starts[] = { "", "-", "0.", "-0.", "1e-0" };
    static const char *ends[] = { "]", " ]", ",2.5]", "\t,\"e\"]" };
    static char js[(SSF_JSON_GOBJ_CONFIG_MAX_STR_SIZE * 2u) + 32u];
    SSFGObj_t *g = NULL;
    SSFGObj_t *item;
    size_t len;
    size_t n;
    size_t i;
    int64_t i64 = 0;

    /* What follows an integer does not make it a float */
    SSF_ASSERT(SSFJsonGObjCreate("[7,\"e.E\"]", &g, 4u));
    item = (SSFGObj_t *)SSF_LL_HEAD(&(g->children));
    SSF_ASSERT(SSFGObjGetInt(item, &i64));
    SSF_ASSERT(i64 == 7);
    SSFGObjDeInit(&g);

    /* Lengths around the string limit and at twice it, with each start and each end */
    for (i = 0; i < ((sizeof(starts) / sizeof(starts[0])) * 4u * 4u); i++)
    {
        static const size_t lens[] = { SSF_JSON_GOBJ_CONFIG_MAX_STR_SIZE - 1u,
                                       SSF_JSON_GOBJ_CONFIG_MAX_STR_SIZE,
                                       SSF_JSON_GOBJ_CONFIG_MAX_STR_SIZE + 1u,
                                       SSF_JSON_GOBJ_CONFIG_MAX_STR_SIZE * 2u };

        len = lens[i % 4u];
        js[0] = '[';
        strcpy(&js[1], starts[i / 16u]);
        n = strlen(js);
        /* An exponent is padded with zeros, so that it stays in range */
        memset(&js[n], (i >= 64u) ? '0' : '1', (len + 1u) - n);
        js[len] = '1';
        strcpy(&js[len + 1u], ends[(i / 4u) % 4u]);
        SSF_ASSERT(SSFJsonIsValid(js));
#if SSF_JSON_CONFIG_ENABLE_FLOAT_PARSE == 1
        {
            double d = 0;

            SSF_ASSERT(SSFJsonGObjCreate(js, &g, 4u));
            item = (SSFGObj_t *)SSF_LL_HEAD(&(g->children));
            SSF_ASSERT(SSFGObjGetFloat(item, &d));
            SSF_ASSERT(d == strtod(&js[1], NULL));
            SSFGObjDeInit(&g);
        }
#else
        /* None is a 64-bit integer */
        SSF_ASSERT(SSFJsonGObjCreate(js, &g, 4u) == false);
#endif /* SSF_JSON_CONFIG_ENABLE_FLOAT_PARSE */
        _SSF_JSON_UT_GOBJ_BALANCED();
    }

#if (SSF_JSON_CONFIG_ENABLE_FLOAT_PARSE == 1) && (SSF_JSON_CONFIG_ENABLE_FLOAT_GEN == 1)
    /* A tree's own output is read back: 1e300 prints as 308 characters */
    {
        double d = 0;

        SSF_ASSERT(SSFJsonGObjCreate("[1e300]", &g, 1u));
        SSF_ASSERT(SSFJsonGObjPrint(g, js, sizeof(js), &len));
        SSF_ASSERT(len == 310u);
        SSFGObjDeInit(&g);
        SSF_ASSERT(SSFJsonGObjCreate(js, &g, 1u));
        item = (SSFGObj_t *)SSF_LL_HEAD(&(g->children));
        SSF_ASSERT(SSFGObjGetFloat(item, &d));
        SSF_ASSERT(d == 1e300);
        SSFGObjDeInit(&g);
        _SSF_JSON_UT_GOBJ_BALANCED();
    }
#endif /* SSF_JSON_CONFIG_ENABLE_FLOAT_PARSE */
}
#endif /* SSF_JSON_GOBJ_ENABLE */

/* --------------------------------------------------------------------------------------------- */
/* Base64 strings: any character may be escaped (RFC 8259 s7); a failed call leaves no output.   */
/* --------------------------------------------------------------------------------------------- */
static void _SSFJsonUTBase64Escapes(void)
{
    /* The text between the quotes, and what it decodes to; len 0 with a NULL bin is refused */
    static const struct { const char *b64; const char *binOpt; size_t len; } cases[] = {
        {"", "", 0u},
        {"+/8=", "\xfb\xff", 2u},
        {"+\\/8=", "\xfb\xff", 2u},                                /* PHP writes "/" as "\/"      */
        {"\\u002B/8\\u003d", "\xfb\xff", 2u},                      /* either case of hex digit    */
        {"\\u002b\\u002f\\u0038\\u003D", "\xfb\xff", 2u},          /* every character escaped     */
        {"\\/\\/\\/\\/\\/\\/\\/\\/", "\xff\xff\xff\xff\xff\xff", 6u},
        {"AQIDBA\\u003d\\u003d", "\x01\x02\x03\x04", 4u},          /* two pads, second block      */
        {"AQIDBAU=", "\x01\x02\x03\x04\x05", 5u},
        {"\\u0041\\u0051IDBAUG", "\x01\x02\x03\x04\x05\x06", 6u},

        {"AQIDBA\\u003d", NULL, 0u},                               /* one character short         */
        {"AQID\\/", NULL, 0u},                                     /* one character over          */
        {"AQIDBAUG\\u002", NULL, 0u},                              /* cut escape                  */
        {"AQI\\q", NULL, 0u},                                      /* not an escape               */
        {"AQIDBAU\\n", NULL, 0u},                                  /* not in the alphabet         */
        {"AQIDBAU\\\\", NULL, 0u},
        {"AQIDBAU\\\"", NULL, 0u},
        {"AQIDBAU\\u0000", NULL, 0u},
        {"AQIDBAU\\u00e9", NULL, 0u},                              /* two bytes of UTF-8          */
        {"AQIDBAU\\ud83d\\ude00", NULL, 0u},                       /* four bytes of UTF-8         */
        {"AQIDBAU\\ud83d", NULL, 0u},                              /* lone surrogate              */
        {"AQIDBAU\\u0141", NULL, 0u},                              /* low byte alone is "A"       */
        {"AQ==\\u0041QID", NULL, 0u},                              /* padding before the end      */
        {"AQI\\u003dAQID", NULL, 0u},
    };
    SSFGPath_t path[SSF_JSON_CONFIG_MAX_IN_DEPTH + 1];
    char js[96];
    uint8_t bin[8];
    size_t binLen;
    size_t size;
    size_t i;
    size_t j;

    memset(path, 0, sizeof(path));
    SSF_GPATH_SET_KEY(path[0], "k");
    for (i = 0; i < sizeof(cases) / sizeof(cases[0]); i++)
    {
        _SSFJsonUTWrapK(js, sizeof(js), cases[i].b64);

        /* Every output size: exact and larger ones decode, smaller ones are refused */
        for (size = 0; size <= sizeof(bin); size++)
        {
            bool fits = (cases[i].binOpt != NULL) && (size >= cases[i].len);

            memset(bin, 0xEE, sizeof(bin));
            binLen = 99u;
            SSF_ASSERT(SSFJsonGetBase64(js, path, bin, size, &binLen) == fits);
            if (fits)
            {
                SSF_ASSERT(binLen == cases[i].len);
                SSF_ASSERT(memcmp(bin, cases[i].binOpt, binLen) == 0);
            }
            else
            {
                /* The first two bytes of data are 1 and 2, or 0xFB and 0xFF: none may stay */
                SSF_ASSERT(binLen == 0u);
                for (j = 0; j < size; j++) SSF_ASSERT((bin[j] == 0u) || (bin[j] == 0xEEu));
            }
            for (j = fits ? cases[i].len : size; j < sizeof(bin); j++) SSF_ASSERT(bin[j] == 0xEEu);
        }
    }

    /* Not a string, or not there: also length 0 */
    binLen = 99u;
    SSF_ASSERT(SSFJsonGetBase64("{\"k\":1}", path, bin, sizeof(bin), &binLen) == false);
    SSF_ASSERT(binLen == 0u);
    binLen = 99u;
    SSF_ASSERT(SSFJsonGetBase64("{\"j\":\"AQID\"}", path, bin, sizeof(bin), &binLen) == false);
    SSF_ASSERT(binLen == 0u);

    /* Hex digits need no escape, and an escaped one is refused (documented) */
    SSF_ASSERT(SSFJsonGetHex("{\"k\":\"\\u0030a\"}", path, bin, sizeof(bin), &binLen, false) ==
               false);
    SSF_ASSERT(binLen == 0u);
}

void SSFJsonUnitTest(void)
{
    uint32_t i;
    size_t start;
    size_t end;
    size_t aidx3;
    int64_t outI64;
    SSFGPath_t path[SSF_JSON_CONFIG_MAX_IN_DEPTH + 1];
    SSFGPath_t gpath[SSF_GOBJ_CONFIG_MAX_IN_DEPTH + 1];

    /* ---- SSF_JSON_CONFIG_MAX_IN_LEN: exactly the limit, one over, an AWS-sized response ---- */
    _SSFJsonUTRFCExamples();
    _SSFJsonUTMaxLen();
    _SSFJsonUTAwsResponse();
    _SSFJsonUTUtf8();
#if SSF_JSON_CONFIG_ENABLE_FLOAT_GEN == 1
    _SSFJsonUTNonFinite();
#endif /* SSF_JSON_CONFIG_ENABLE_FLOAT_GEN */
    _SSFJsonUTControls();
    _SSFJsonUTIntLimits();
    _SSFJsonUTRefactorPins();
#if SSF_JSON_GOBJ_ENABLE == 1
    _SSFJsonUTGObjLongNumber();
#endif /* SSF_JSON_GOBJ_ENABLE */
    _SSFJsonUTBase64Escapes();
    _SSFJsonUTTrailing();
    _SSFJsonUTNumberPrefix();
#if SSF_JSON_GOBJ_ENABLE == 1
    _SSFJsonUTGObjLeaf();
#endif

    /* ---- AUDIT JSON-2: object nesting counts toward SSF_JSON_CONFIG_MAX_IN_DEPTH ---- */
    /* Objects nested under a skipped member must still count toward the depth limit */
    {
        static char nest[SSF_JSON_CONFIG_MAX_IN_LEN + 1u];
        uint32_t d;

        for (d = 1u; d <= SSF_JSON_CONFIG_MAX_IN_DEPTH; d++)
        {
            SSF_ASSERT(_SSFJsonUTNest(nest, sizeof(nest), d) == true);
            SSF_ASSERT(SSFJsonIsValid(nest) == true);
        }
        SSF_ASSERT(_SSFJsonUTNest(nest, sizeof(nest), SSF_JSON_CONFIG_MAX_IN_DEPTH + 1u) == true);
        SSF_ASSERT(SSFJsonIsValid(nest) == false);
        /* A lookup that matches the first level used to succeed on the too-deep input */
        memset((void *)path, 0, sizeof(path));
        SSF_GPATH_SET_KEY(path[0], "a");
        SSF_ASSERT(SSFJsonGetType(nest, path) == SSF_JSON_TYPE_ERROR);
        SSF_ASSERT(_SSFJsonUTNest(nest, sizeof(nest), ((SSF_JSON_CONFIG_MAX_IN_LEN - 2u) / 6u)) ==
                   true);
        SSF_ASSERT(SSFJsonIsValid(nest) == false);

        /* A path down the deepest allowed nesting still reaches the value */
        SSF_ASSERT(_SSFJsonUTNest(nest, sizeof(nest), SSF_JSON_CONFIG_MAX_IN_DEPTH) == true);
        memset((void *)path, 0, sizeof(path));
        for (d = 0u; d < SSF_JSON_CONFIG_MAX_IN_DEPTH; d++) SSF_GPATH_SET_KEY(path[d], "a");
        SSF_ASSERT(SSFJsonGetType(nest, path) == SSF_JSON_TYPE_NUMBER);

#if SSF_JSON_CONFIG_MAX_IN_DEPTH >= 2u
        /* Sibling nesting past the limit fails a shallow member lookup; at the limit it works */
        memset((void *)path, 0, sizeof(path));
        SSF_GPATH_SET_KEY(path[0], "x");
        for (d = 0u; d < 2u; d++)
        {
            size_t len;

            memcpy(nest, "{\"x\":1,\"y\":", 11u);
            SSF_ASSERT(_SSFJsonUTNest(&nest[11], sizeof(nest) - 12u,
                                      SSF_JSON_CONFIG_MAX_IN_DEPTH - d) == true);
            len = strlen(nest);
            nest[len] = '}';
            nest[len + 1u] = '\0';
            SSF_ASSERT(SSFJsonGetType(nest, path) ==
                       ((d == 0u) ? SSF_JSON_TYPE_ERROR : SSF_JSON_TYPE_NUMBER));
        }
#endif /* SSF_JSON_CONFIG_MAX_IN_DEPTH >= 2 */
    }

    /* ---- AUDIT JSON-1: array elements not at the path index never see the path ---- */
    /* Elements not at the path index must not use the caller's path (ASan over-read) */
    {
        static const char *js1 = "[[7],{\"hex\":5}]";
        static const char *js2 = "[[1,2],{\"k\":[[3],{\"m\":\"x\"}]}]";
        char key[4];
        char strOut[4];
        size_t strOutLen;
        size_t i0 = 0u;
        size_t i1 = 1u;
        size_t msgIndex;
        int64_t si = 0;
        SSFJsonType_t jt;

        /* The key lives in a 4-byte buffer, as a caller's would */
        memcpy(key, "hex", sizeof(key));
        memset((void *)path, 0, sizeof(path));
        SSF_GPATH_SET_INDEX(path[0], &i1);
        SSF_GPATH_SET_KEY(path[1], key);
        SSF_ASSERT(SSFJsonGetInt(js1, path, &si) == true);
        SSF_ASSERT(si == 5);

        /* Through arrays with array siblings at two levels */
        memset((void *)path, 0, sizeof(path));
        SSF_GPATH_SET_INDEX(path[0], &i1);
        SSF_GPATH_SET_KEY(path[1], "k");
        SSF_GPATH_SET_INDEX(path[2], &i1);
        SSF_GPATH_SET_KEY(path[3], "m");
        SSF_ASSERT(SSFJsonGetString(js2, path, strOut, sizeof(strOut), &strOutLen) == true);
        SSF_ASSERT((strOutLen == 1u) && (strOut[0] == 'x'));
        SSF_GPATH_SET_END(path[3]);
        SSF_ASSERT(SSFJsonGetType(js2, path) == SSF_JSON_TYPE_OBJECT);
        SSF_GPATH_SET_INDEX(path[2], &i0);
        SSF_ASSERT(SSFJsonGetType(js2, path) == SSF_JSON_TYPE_ARRAY);
        SSF_GPATH_SET_END(path[1]);
        SSF_GPATH_SET_END(path[2]);
        SSF_ASSERT(SSFJsonGetType(js2, path) == SSF_JSON_TYPE_OBJECT);
        SSF_GPATH_SET_INDEX(path[0], &i0);
        SSF_ASSERT(SSFJsonGetType(js2, path) == SSF_JSON_TYPE_ARRAY);

        /* An array that is itself the target still reports its own type and span */
        SSF_GPATH_SET_INDEX(path[0], &i1);
        SSF_GPATH_SET_KEY(path[1], "k");
        SSF_ASSERT(SSFJsonMessage(js2, &msgIndex, &start, &end, path, 0, &jt) == true);
        SSF_ASSERT(jt == SSF_JSON_TYPE_ARRAY);
        SSF_ASSERT((js2[start] == '[') && (js2[end] == ']') && (end == (strlen(js2) - 3u)));
        SSF_ASSERT(SSFJsonGetString(js2, path, strOut, sizeof(strOut), &strOutLen) == false);

#if SSF_JSON_CONFIG_MAX_IN_DEPTH >= 3u
        /* {"x":[<nest>,1]} with nest one level too deep fails [x][1]: skipped elements count */
        {
            static char deep[SSF_JSON_CONFIG_MAX_IN_LEN + 1u];
            uint32_t k;

            memset((void *)path, 0, sizeof(path));
            SSF_GPATH_SET_KEY(path[0], "x");
            SSF_GPATH_SET_INDEX(path[1], &i1);
            for (k = 0u; k < 2u; k++)
            {
                size_t len;

                memcpy(deep, "{\"x\":[", 6u);
                SSF_ASSERT(_SSFJsonUTNest(&deep[6], sizeof(deep) - 10u,
                                          (SSF_JSON_CONFIG_MAX_IN_DEPTH - 1u) - k) == true);
                len = strlen(deep);
                memcpy(&deep[len], ",1]}", 5u);
                SSF_ASSERT(SSFJsonGetType(deep, path) ==
                           ((k == 0u) ? SSF_JSON_TYPE_ERROR : SSF_JSON_TYPE_NUMBER));
            }
        }
#endif /* SSF_JSON_CONFIG_MAX_IN_DEPTH >= 3 */
    }

    /* ---- AUDIT JSON-6: a lookup that misses inside an array element is not found ---- */
    /* An element with no match inside must report not found, not an uninitialised type */
    {
        static const char *jsMiss1 = "[{\"b\":1}]";
        static const char *jsMiss2 = "[[{\"b\":1}]]";
        static const char *jsSib = "[{\"b\":1},{\"zz\":\"s\"}]";
        char strOut[4];
        size_t strOutLen;
        size_t i0 = 0u;
        size_t i1 = 1u;
        size_t msgIndex;
        int64_t si = 0;
        SSFJsonType_t jt;

        memset((void *)path, 0, sizeof(path));
        SSF_GPATH_SET_INDEX(path[0], &i0);
        SSF_GPATH_SET_KEY(path[1], "zz");
        SSF_ASSERT(SSFJsonGetType(jsMiss1, path) == SSF_JSON_TYPE_ERROR);
        SSF_ASSERT(SSFJsonGetInt(jsMiss1, path, &si) == false);
        SSF_ASSERT(SSFJsonGetString(jsMiss1, path, strOut, sizeof(strOut), &strOutLen) == false);
        jt = SSF_JSON_TYPE_MAX;
        SSF_ASSERT(SSFJsonMessage(jsMiss1, &msgIndex, &start, &end, path, 0, &jt) == true);
        SSF_ASSERT(jt == SSF_JSON_TYPE_ERROR);

        /* Two levels of arrays */
        SSF_GPATH_SET_INDEX(path[1], &i0);
        SSF_GPATH_SET_KEY(path[2], "zz");
        SSF_ASSERT(SSFJsonGetType(jsMiss2, path) == SSF_JSON_TYPE_ERROR);

        /* The key exists only in a sibling element: still not found at [0] */
        SSF_GPATH_SET_KEY(path[1], "zz");
        SSF_GPATH_SET_END(path[2]);
        SSF_ASSERT(SSFJsonGetType(jsSib, path) == SSF_JSON_TYPE_ERROR);

        /* ...and found at [1] */
        SSF_GPATH_SET_INDEX(path[0], &i1);
        SSF_ASSERT(SSFJsonGetType(jsSib, path) == SSF_JSON_TYPE_STRING);
        SSF_ASSERT(SSFJsonGetString(jsSib, path, strOut, sizeof(strOut), &strOutLen) == true);
        SSF_ASSERT((strOutLen == 1u) && (strOut[0] == 's'));
    }

    /* ---- AUDIT JSON-8: only the first occurrence of a duplicate key matches ---- */
    /* The first duplicate key wins; a later incomplete duplicate must not leave a bad span */
    {
        static const char *jsDupTop = "{\"a\":\"1\",\"a\":\"2\"}";
        static const char *jsDupElem = "[{\"a\":\"1\",\"a\":\"2\"}]";
        static const char *jsDupSpan = "{\"a\":{\"b\":\"x\"},\"a\":{\"c\":2}}";
        static const char *jsDupScalar = "{\"a\":{\"b\":\"x\"},\"a\":\"y\"}";
        static const char *jsDupFirstMiss = "{\"a\":{\"c\":1},\"a\":{\"b\":\"z\"}}";
        static const char *jsDupNested = "{\"o\":{\"k\":1,\"k\":2}}";
        static const char *jsDupLater = "{\"x\":0,\"a\":\"1\",\"y\":0,\"a\":\"2\"}";
        char strOut[8];
        char wideOut[64];
        size_t strOutLen;
        size_t i0 = 0u;
        size_t msgIndex;
        int64_t si = 0;
        SSFJsonType_t jt;

        memset((void *)path, 0, sizeof(path));
        SSF_GPATH_SET_KEY(path[0], "a");
        SSF_ASSERT(SSFJsonGetString(jsDupTop, path, strOut, sizeof(strOut), &strOutLen) == true);
        SSF_ASSERT((strOutLen == 1u) && (strOut[0] == '1'));
        SSF_ASSERT(SSFJsonMessage(jsDupTop, &msgIndex, &start, &end, path, 0, &jt) == true);
        SSF_ASSERT((jt == SSF_JSON_TYPE_STRING) && (start == 5u) && (end == 7u));

        SSF_GPATH_SET_INDEX(path[0], &i0);
        SSF_GPATH_SET_KEY(path[1], "a");
        SSF_ASSERT(SSFJsonGetString(jsDupElem, path, strOut, sizeof(strOut), &strOutLen) == true);
        SSF_ASSERT((strOutLen == 1u) && (strOut[0] == '1'));

        /* A later duplicate that does not complete the path cannot disturb the first match */
        SSF_GPATH_SET_KEY(path[0], "a");
        SSF_GPATH_SET_KEY(path[1], "b");
        SSF_ASSERT(SSFJsonGetString(jsDupSpan, path, wideOut, sizeof(wideOut), &strOutLen) ==
                   true);
        SSF_ASSERT((strOutLen == 1u) && (wideOut[0] == 'x'));
        SSF_ASSERT(SSFJsonGetString(jsDupScalar, path, strOut, sizeof(strOut), &strOutLen) ==
                   true);
        SSF_ASSERT((strOutLen == 1u) && (strOut[0] == 'x'));

        /* The first occurrence is the member: a later duplicate cannot supply what it lacks */
        SSF_ASSERT(SSFJsonGetType(jsDupFirstMiss, path) == SSF_JSON_TYPE_ERROR);

        /* The first occurrence need not be the first member */
        memset((void *)path, 0, sizeof(path));
        SSF_GPATH_SET_KEY(path[0], "a");
        SSF_ASSERT(SSFJsonGetString(jsDupLater, path, strOut, sizeof(strOut), &strOutLen) ==
                   true);
        SSF_ASSERT((strOutLen == 1u) && (strOut[0] == '1'));

        /* Duplicates inside a nested object */
        SSF_GPATH_SET_KEY(path[0], "o");
        SSF_GPATH_SET_KEY(path[1], "k");
        SSF_ASSERT(SSFJsonGetInt(jsDupNested, path, &si) == true);
        SSF_ASSERT(si == 1);

        /* Documents with duplicate keys are still valid */
        SSF_ASSERT(SSFJsonIsValid(jsDupTop) == true);
        SSF_ASSERT(SSFJsonIsValid(jsDupSpan) == true);
    }

    /* ---- AUDIT JSON-5 / JSON-7: a path only matches a document of the same shape ---- */
    /* JSON-5: a path past a scalar matches nothing; JSON-7: keys and indexes never mix */
    {
        static const char *jsScalars[] = {
            "{\"a\":\"s\"}", "{\"a\":1}", "{\"a\":true}", "{\"a\":false}", "{\"a\":null}"
        };
        static char jsCfg[512];
        char key[4];
        static const char keyA[8] = "a";
        size_t i0 = 0u;
        size_t pos;
        uint32_t k;
        int64_t si = 0;

        /* JSON-5: every scalar type, with the path one entry longer than the document */
        for (k = 0u; k < (uint32_t)(sizeof(jsScalars) / sizeof(jsScalars[0])); k++)
        {
            memset((void *)path, 0, sizeof(path));
            SSF_GPATH_SET_KEY(path[0], "a");
            SSF_ASSERT(SSFJsonGetType(jsScalars[k], path) != SSF_JSON_TYPE_ERROR);
            SSF_GPATH_SET_KEY(path[1], "b");
            SSF_ASSERT(SSFJsonGetType(jsScalars[k], path) == SSF_JSON_TYPE_ERROR);
        }
        memset((void *)path, 0, sizeof(path));
        SSF_GPATH_SET_INDEX(path[0], &i0);
        SSF_GPATH_SET_KEY(path[1], "x");
        SSF_ASSERT(SSFJsonGetType("[\"s\"]", path) == SSF_JSON_TYPE_ERROR);

        /* JSON-7: a key where the document has an array is not found (4-byte key buffer) */
        memcpy(key, "hex", sizeof(key));
        memset((void *)path, 0, sizeof(path));
        SSF_GPATH_SET_KEY(path[0], "a");
        SSF_GPATH_SET_KEY(path[1], key);
        SSF_ASSERT(SSFJsonGetInt("{\"a\":[1,2]}", path, &si) == false);

        /* JSON-7: a key whose bytes happen to read as index 97 does not select element 97 */
        pos = (size_t)snprintf(jsCfg, sizeof(jsCfg), "{\"cfg\":[");
        for (k = 0u; k < 100u; k++)
        {
            pos += (size_t)snprintf(&jsCfg[pos], sizeof(jsCfg) - pos, "%s%u", (k == 0u) ? "" : ",",
                                    (unsigned int)(1000u + k));
        }
        (void)snprintf(&jsCfg[pos], sizeof(jsCfg) - pos, "]}");
        SSF_GPATH_SET_KEY(path[0], "cfg");
        SSF_GPATH_SET_KEY(path[1], keyA);
        SSF_ASSERT(SSFJsonGetInt(jsCfg, path, &si) == false);

        /* JSON-7: an index where the document has an object is not compared as a key */
        SSF_GPATH_SET_KEY(path[0], "a");
        SSF_GPATH_SET_INDEX(path[1], &i0);
        SSF_ASSERT(SSFJsonGetInt("{\"a\":{\"\":1}}", path, &si) == false);

        /* The setters evaluate each argument once */
        {
            uint32_t n = 0u;

            memset((void *)path, 0xFF, sizeof(path));
            SSF_GPATH_SET_KEY(path[n++], "a");
            SSF_GPATH_SET_INDEX(path[n++], &i0);
            SSF_GPATH_SET_END(path[n++]);
            SSF_ASSERT(n == 3u);
            SSF_ASSERT((path[0].kind == SSF_GPATH_KEY) && (strcmp(path[0].u.key, "a") == 0));
            SSF_ASSERT((path[1].kind == SSF_GPATH_INDEX) && (path[1].u.index == &i0));
            SSF_ASSERT((path[2].kind == SSF_GPATH_END) && (path[2].u.key == NULL));
        }

        /* Typed entries: a key needs a name, an index a variable, and the kind must be known */
        memset((void *)path, 0, sizeof(path));
        SSF_GPATH_SET_KEY(path[0], NULL);
        SSF_ASSERT_TEST(SSFJsonGetType("{\"a\":1}", path));
        SSF_GPATH_SET_INDEX(path[0], NULL);
        SSF_ASSERT_TEST(SSFJsonGetType("[1]", path));
        path[0].kind = SSF_GPATH_MAX;
        SSF_ASSERT_TEST(SSFJsonGetType("[1]", path));
        path[0].kind = SSF_GPATH_MIN;
        SSF_ASSERT_TEST(SSFJsonGetType("[1]", path));
        memset((void *)path, 0, sizeof(path));
    }

    /* Parsing tests */

    /* Validate parser on valid JSON strings */
    for (i = 0; i < JTS_NUM_ITEMS(_jtsIsValid, sizeof(char *)); i++)
    {
        SSF_ASSERT(SSFJsonIsValid(_jtsIsValid[i]));
    }

    /* Validate parser on invalid JSON strings */
    for (i = 0; i < JTS_NUM_ITEMS(_jtsIsInvalid, sizeof(char *)); i++)
    {
        SSF_ASSERT(!SSFJsonIsValid(_jtsIsInvalid[i]));
    }

    /* Validate parser on number types */
    memset((void *)path, 0, sizeof(path));
    SSF_GPATH_SET_KEY(path[0], "n");
    for (i = 0; i < JTS_NUM_ITEMS(_jtsTypeNumber, sizeof(char *)); i++)
    {
        SSF_ASSERT(SSFJsonGetType(_jtsTypeNumber[i], path) == SSF_JSON_TYPE_NUMBER);
    }

    /* Validate parser on string types */
    memset((void *)path, 0, sizeof(path));
    SSF_GPATH_SET_KEY(path[0], "s");
    for (i = 0; i < JTS_NUM_ITEMS(_jtsTypeString, sizeof(char *)); i++)
    {
        SSF_ASSERT(SSFJsonGetType(_jtsTypeString[i], path) == SSF_JSON_TYPE_STRING);
    }

    /* Validate parser on true types */
    memset((void *)path, 0, sizeof(path));
    SSF_GPATH_SET_KEY(path[0], "t");
    for (i = 0; i < JTS_NUM_ITEMS(_jtsTypeTrue, sizeof(char *)); i++)
    {
        SSF_ASSERT(SSFJsonGetType(_jtsTypeTrue[i], path) == SSF_JSON_TYPE_TRUE);
    }

    /* Validate parser on false types */
    memset((void *)path, 0, sizeof(path));
    SSF_GPATH_SET_KEY(path[0], "f");
    for (i = 0; i < JTS_NUM_ITEMS(_jtsTypeFalse, sizeof(char *)); i++)
    {
        SSF_ASSERT(SSFJsonGetType(_jtsTypeFalse[i], path) == SSF_JSON_TYPE_FALSE);
    }

    /* Validate parser on null types */
    memset((void *)path, 0, sizeof(path));
    SSF_GPATH_SET_KEY(path[0], "N");
    for (i = 0; i < JTS_NUM_ITEMS(_jtsTypeNull, sizeof(char *)); i++)
    {
        SSF_ASSERT(SSFJsonGetType(_jtsTypeNull[i], path) == SSF_JSON_TYPE_NULL);
    }

    /* Validate parser on empty objects types */
    memset((void *)path, 0, sizeof(path));
    for (i = 0; i < JTS_NUM_ITEMS(_jtsTypeEmptyObject, sizeof(char *)); i++)
    {
        SSF_ASSERT(SSFJsonGetType(_jtsTypeEmptyObject[i], path) == SSF_JSON_TYPE_OBJECT);
    }

    /* Validate parser on object types */
    memset((void *)path, 0, sizeof(path));
    SSF_GPATH_SET_KEY(path[0], "a");
    for (i = 0; i < JTS_NUM_ITEMS(_jtsTypeObject, sizeof(char *)); i++)
    {
        SSF_ASSERT(SSFJsonGetType(_jtsTypeObject[i], path) == SSF_JSON_TYPE_OBJECT);
    }

    /* Validate parser on array types */
    memset((void *)path, 0, sizeof(path));
    SSF_GPATH_SET_KEY(path[0], "a");
    for (i = 0; i < JTS_NUM_ITEMS(_jtsTypeArray, sizeof(char *)); i++)
    {
        SSF_ASSERT(SSFJsonGetType(_jtsTypeArray[i], path) == SSF_JSON_TYPE_ARRAY);
    }

    /* Validate parser on complex nested JSON */
    memset((void *)path, 0, sizeof(path));
    for (i = 0; i < JTS_NUM_ITEMS(_jtsComplex, sizeof(char *)); i++)
    {
        char strOut[256];
        size_t strOutLen;
        uint8_t binOut[256];
        size_t binOutLen;
#if SSF_JSON_CONFIG_ENABLE_FLOAT_PARSE == 1
        double d;
#endif /* SSF_JSON_CONFIG_ENABLE_FLOAT_PARSE */
        int64_t si;
        uint64_t ui;
        size_t index;
        SSFJsonType_t jtype;
        size_t aidx1;
        size_t aidx2;

        SSF_ASSERT(SSFJsonIsValid(_jtsComplex[i]));

        memset((void *)path, 0, sizeof(path));
        SSF_GPATH_SET_KEY(path[0], "b1");
        SSF_ASSERT(SSFJsonGetType(_jtsComplex[i], path) == SSF_JSON_TYPE_TRUE);
        SSF_ASSERT(SSFJsonGetString(_jtsComplex[i], path, strOut, sizeof(strOut),
                                    &strOutLen) == false);
#if SSF_JSON_CONFIG_ENABLE_FLOAT_PARSE == 1
        SSF_ASSERT(SSFJsonGetDouble(_jtsComplex[i], path, &d) == false);
#endif /* SSF_JSON_CONFIG_ENABLE_FLOAT_PARSE */
        SSF_ASSERT(SSFJsonGetInt(_jtsComplex[i], path, &si) == false);
        SSF_ASSERT(SSFJsonGetUInt(_jtsComplex[i], path, &ui) == false);
        SSF_ASSERT(SSFJsonGetHex(_jtsComplex[i], path, binOut, sizeof(binOut), &binOutLen,
                                 true) == false);
        SSF_ASSERT(SSFJsonGetHex(_jtsComplex[i], path, binOut, sizeof(binOut), &binOutLen,
                                 false) == false);
        SSF_ASSERT(SSFJsonGetBase64(_jtsComplex[i], path, binOut, sizeof(binOut),
                                    &binOutLen) == false);
        jtype = SSF_JSON_TYPE_MAX;
        SSF_ASSERT(SSFJsonMessage(_jtsComplex[i], &index, &start, &end, path, 0, &jtype) == true);
        SSF_ASSERT(jtype == SSF_JSON_TYPE_TRUE);
        SSF_ASSERT(memcmp(&_jtsComplex[i][start], "true", ((end - start) + 1)) == 0);

        SSF_GPATH_SET_KEY(path[0], "b2");
        SSF_ASSERT(SSFJsonGetType(_jtsComplex[i], path) == SSF_JSON_TYPE_FALSE);
        SSF_ASSERT(SSFJsonGetString(_jtsComplex[i], path, strOut, sizeof(strOut),
                                    &strOutLen) == false);
#if SSF_JSON_CONFIG_ENABLE_FLOAT_PARSE == 1
        SSF_ASSERT(SSFJsonGetDouble(_jtsComplex[i], path, &d) == false);
#endif /* SSF_JSON_CONFIG_ENABLE_FLOAT_PARSE */
        SSF_ASSERT(SSFJsonGetInt(_jtsComplex[i], path, &si) == false);
        SSF_ASSERT(SSFJsonGetUInt(_jtsComplex[i], path, &ui) == false);
        SSF_ASSERT(SSFJsonGetHex(_jtsComplex[i], path, binOut, sizeof(binOut), &binOutLen,
                                 true) == false);
        SSF_ASSERT(SSFJsonGetHex(_jtsComplex[i], path, binOut, sizeof(binOut), &binOutLen,
                                 false) == false);
        SSF_ASSERT(SSFJsonGetBase64(_jtsComplex[i], path, binOut, sizeof(binOut),
                                    &binOutLen) == false);
        jtype = SSF_JSON_TYPE_MAX;
        SSF_ASSERT(SSFJsonMessage(_jtsComplex[i], &index, &start, &end, path, 0, &jtype) == true);
        SSF_ASSERT(jtype == SSF_JSON_TYPE_FALSE);
        SSF_ASSERT(memcmp(&_jtsComplex[i][start], "false", ((end - start) + 1)) == 0);

        SSF_GPATH_SET_KEY(path[0], "nil1");
        SSF_ASSERT(SSFJsonGetType(_jtsComplex[i], path) == SSF_JSON_TYPE_NULL);
        SSF_ASSERT(SSFJsonGetString(_jtsComplex[i], path, strOut, sizeof(strOut),
                                    &strOutLen) == false);
#if SSF_JSON_CONFIG_ENABLE_FLOAT_PARSE == 1
        SSF_ASSERT(SSFJsonGetDouble(_jtsComplex[i], path, &d) == false);
#endif /* SSF_JSON_CONFIG_ENABLE_FLOAT_PARSE */
        SSF_ASSERT(SSFJsonGetInt(_jtsComplex[i], path, &si) == false);
        SSF_ASSERT(SSFJsonGetUInt(_jtsComplex[i], path, &ui) == false);
        SSF_ASSERT(SSFJsonGetHex(_jtsComplex[i], path, binOut, sizeof(binOut), &binOutLen,
                                 true) == false);
        SSF_ASSERT(SSFJsonGetHex(_jtsComplex[i], path, binOut, sizeof(binOut), &binOutLen,
                                 false) == false);
        SSF_ASSERT(SSFJsonGetBase64(_jtsComplex[i], path, binOut, sizeof(binOut),
                                    &binOutLen) == false);
        jtype = SSF_JSON_TYPE_MAX;
        SSF_ASSERT(SSFJsonMessage(_jtsComplex[i], &index, &start, &end, path, 0, &jtype) == true);
        SSF_ASSERT(jtype == SSF_JSON_TYPE_NULL);
        SSF_ASSERT(memcmp(&_jtsComplex[i][start], "null", ((end - start) + 1)) == 0);

        SSF_GPATH_SET_KEY(path[0], "n1");
        SSF_ASSERT(SSFJsonGetType(_jtsComplex[i], path) == SSF_JSON_TYPE_NUMBER);
        SSF_ASSERT(SSFJsonGetString(_jtsComplex[i], path, strOut, sizeof(strOut),
                                    &strOutLen) == false);
#if SSF_JSON_CONFIG_ENABLE_FLOAT_PARSE == 1
        SSF_ASSERT(SSFJsonGetDouble(_jtsComplex[i], path, &d) == true);
        SSF_ASSERT(d == -1.2e3);
        SSF_ASSERT(SSFJsonGetInt(_jtsComplex[i], path, &si) == true);
        SSF_ASSERT(si == -1200);
#else
        SSF_ASSERT(SSFJsonGetInt(_jtsComplex[i], path, &si));
#endif /* SSF_JSON_CONFIG_ENABLE_FLOAT_PARSE */
        SSF_ASSERT(SSFJsonGetUInt(_jtsComplex[i], path, &ui) == false);
        SSF_ASSERT(SSFJsonGetHex(_jtsComplex[i], path, binOut, sizeof(binOut), &binOutLen,
                                 true) == false);
        SSF_ASSERT(SSFJsonGetHex(_jtsComplex[i], path, binOut, sizeof(binOut), &binOutLen,
                                 false) == false);
        SSF_ASSERT(SSFJsonGetBase64(_jtsComplex[i], path, binOut, sizeof(binOut),
                                    &binOutLen) == false);
        jtype = SSF_JSON_TYPE_MAX;
        SSF_ASSERT(SSFJsonMessage(_jtsComplex[i], &index, &start, &end, path, 0, &jtype) == true);
        SSF_ASSERT(jtype == SSF_JSON_TYPE_NUMBER);
        SSF_ASSERT(memcmp(&_jtsComplex[i][start], "-1.2e+03", ((end - start) + 1)) == 0);

        SSF_GPATH_SET_KEY(path[0], "s1-");
        SSF_ASSERT(SSFJsonGetType(_jtsComplex[i], path) == SSF_JSON_TYPE_STRING);
        SSF_ASSERT(SSFJsonGetString(_jtsComplex[i], path, strOut, sizeof(strOut),
                                    &strOutLen) == true);
        SSF_ASSERT(memcmp(strOut, "level0", 6) == 0);
        SSF_ASSERT(strOutLen == 6);
        SSF_ASSERT(strOutLen == strlen(strOut));
#if SSF_JSON_CONFIG_ENABLE_FLOAT_PARSE == 1
        SSF_ASSERT(SSFJsonGetDouble(_jtsComplex[i], path, &d) == false);
#endif /* SSF_JSON_CONFIG_ENABLE_FLOAT_PARSE */
        SSF_ASSERT(SSFJsonGetInt(_jtsComplex[i], path, &si) == false);
        SSF_ASSERT(SSFJsonGetUInt(_jtsComplex[i], path, &ui) == false);
        SSF_ASSERT(SSFJsonGetHex(_jtsComplex[i], path, binOut, sizeof(binOut), &binOutLen,
                                 true) == false);
        SSF_ASSERT(SSFJsonGetHex(_jtsComplex[i], path, binOut, sizeof(binOut), &binOutLen,
                                 false) == false);
        SSF_ASSERT(SSFJsonGetBase64(_jtsComplex[i], path, binOut, sizeof(binOut),
                                    &binOutLen) == false);
        jtype = SSF_JSON_TYPE_MAX;
        SSF_ASSERT(SSFJsonMessage(_jtsComplex[i], &index, &start, &end, path, 0, &jtype) == true);
        SSF_ASSERT(jtype == SSF_JSON_TYPE_STRING);
        SSF_ASSERT(memcmp(&_jtsComplex[i][start], "\"level0\"", ((end - start) + 1)) == 0);

        SSF_GPATH_SET_KEY(path[0], "a1");
        SSF_ASSERT(SSFJsonGetType(_jtsComplex[i], path) == SSF_JSON_TYPE_ARRAY);
        SSF_ASSERT(SSFJsonGetString(_jtsComplex[i], path, strOut, sizeof(strOut),
                                    &strOutLen) == false);
#if SSF_JSON_CONFIG_ENABLE_FLOAT_PARSE == 1
        SSF_ASSERT(SSFJsonGetDouble(_jtsComplex[i], path, &d) == false);
#endif /* SSF_JSON_CONFIG_ENABLE_FLOAT_PARSE */
        SSF_ASSERT(SSFJsonGetInt(_jtsComplex[i], path, &si) == false);
        SSF_ASSERT(SSFJsonGetUInt(_jtsComplex[i], path, &ui) == false);
        SSF_ASSERT(SSFJsonGetHex(_jtsComplex[i], path, binOut, sizeof(binOut), &binOutLen,
                                 true) == false);
        SSF_ASSERT(SSFJsonGetHex(_jtsComplex[i], path, binOut, sizeof(binOut), &binOutLen,
                                 false) == false);
        SSF_ASSERT(SSFJsonGetBase64(_jtsComplex[i], path, binOut, sizeof(binOut),
                                    &binOutLen) == false);
        jtype = SSF_JSON_TYPE_MAX;
        SSF_ASSERT(SSFJsonMessage(_jtsComplex[i], &index, &start, &end, path, 0, &jtype) == true);
        SSF_ASSERT(jtype == SSF_JSON_TYPE_ARRAY);
        if (i == 0) SSF_ASSERT(memcmp(&_jtsComplex[i][start], "[]", ((end - start) + 1)) == 0);

        SSF_GPATH_SET_KEY(path[0], "a2");
        SSF_ASSERT(SSFJsonGetType(_jtsComplex[i], path) == SSF_JSON_TYPE_ARRAY);
        SSF_ASSERT(SSFJsonGetString(_jtsComplex[i], path, strOut, sizeof(strOut),
                                    &strOutLen) == false);
#if SSF_JSON_CONFIG_ENABLE_FLOAT_PARSE == 1
        SSF_ASSERT(SSFJsonGetDouble(_jtsComplex[i], path, &d) == false);
#endif /* SSF_JSON_CONFIG_ENABLE_FLOAT_PARSE */
        SSF_ASSERT(SSFJsonGetInt(_jtsComplex[i], path, &si) == false);
        SSF_ASSERT(SSFJsonGetUInt(_jtsComplex[i], path, &ui) == false);
        SSF_ASSERT(SSFJsonGetHex(_jtsComplex[i], path, binOut, sizeof(binOut), &binOutLen,
                                 true) == false);
        SSF_ASSERT(SSFJsonGetHex(_jtsComplex[i], path, binOut, sizeof(binOut), &binOutLen,
                                 false) == false);
        SSF_ASSERT(SSFJsonGetBase64(_jtsComplex[i], path, binOut, sizeof(binOut),
                                    &binOutLen) == false);
        jtype = SSF_JSON_TYPE_MAX;
        SSF_ASSERT(SSFJsonMessage(_jtsComplex[i], &index, &start, &end, path, 0, &jtype) == true);
        SSF_ASSERT(jtype == SSF_JSON_TYPE_ARRAY);
        if (i == 0) SSF_ASSERT(memcmp(&_jtsComplex[i][start],
                                      "[true,false,null,1234567890,-98765432,\"\",\"YQ==\",[],{},["
                                      "1,2,3],{\"hex1\":\"12\",\"hex2\":\"1234567890ABCDEFabcdef\""
                                      "}]",
                                      ((end - start) + 1)) == 0);

        memset((void *)path, 0, sizeof(path));
        SSF_GPATH_SET_KEY(path[0], "a2");
        SSF_GPATH_SET_INDEX(path[1], &aidx1);
        aidx1 = 0;
        SSF_ASSERT(SSFJsonGetType(_jtsComplex[i], path) == SSF_JSON_TYPE_TRUE);
        SSF_ASSERT(SSFJsonGetString(_jtsComplex[i], path, strOut, sizeof(strOut),
                                    &strOutLen) == false);
#if SSF_JSON_CONFIG_ENABLE_FLOAT_PARSE == 1
        SSF_ASSERT(SSFJsonGetDouble(_jtsComplex[i], path, &d) == false);
#endif /* SSF_JSON_CONFIG_ENABLE_FLOAT_PARSE */
        SSF_ASSERT(SSFJsonGetInt(_jtsComplex[i], path, &si) == false);
        SSF_ASSERT(SSFJsonGetUInt(_jtsComplex[i], path, &ui) == false);
        SSF_ASSERT(SSFJsonGetHex(_jtsComplex[i], path, binOut, sizeof(binOut), &binOutLen,
                                 true) == false);
        SSF_ASSERT(SSFJsonGetHex(_jtsComplex[i], path, binOut, sizeof(binOut), &binOutLen,
                                 false) == false);
        SSF_ASSERT(SSFJsonGetBase64(_jtsComplex[i], path, binOut, sizeof(binOut),
                                    &binOutLen) == false);
        jtype = SSF_JSON_TYPE_MAX;
        SSF_ASSERT(SSFJsonMessage(_jtsComplex[i], &index, &start, &end, path, 0, &jtype) == true);
        SSF_ASSERT(jtype == SSF_JSON_TYPE_TRUE);
        SSF_ASSERT(memcmp(&_jtsComplex[i][start], "true", ((end - start) + 1)) == 0);

        aidx1 = 1;
        SSF_ASSERT(SSFJsonGetType(_jtsComplex[i], path) == SSF_JSON_TYPE_FALSE);
        SSF_ASSERT(SSFJsonGetString(_jtsComplex[i], path, strOut, sizeof(strOut),
                                    &strOutLen) == false);
#if SSF_JSON_CONFIG_ENABLE_FLOAT_PARSE == 1
        SSF_ASSERT(SSFJsonGetDouble(_jtsComplex[i], path, &d) == false);
#endif /* SSF_JSON_CONFIG_ENABLE_FLOAT_PARSE */
        SSF_ASSERT(SSFJsonGetInt(_jtsComplex[i], path, &si) == false);
        SSF_ASSERT(SSFJsonGetUInt(_jtsComplex[i], path, &ui) == false);
        SSF_ASSERT(SSFJsonGetHex(_jtsComplex[i], path, binOut, sizeof(binOut), &binOutLen,
                                 true) == false);
        SSF_ASSERT(SSFJsonGetHex(_jtsComplex[i], path, binOut, sizeof(binOut), &binOutLen,
                                 false) == false);
        SSF_ASSERT(SSFJsonGetBase64(_jtsComplex[i], path, binOut, sizeof(binOut),
                                    &binOutLen) == false);
        jtype = SSF_JSON_TYPE_MAX;
        SSF_ASSERT(SSFJsonMessage(_jtsComplex[i], &index, &start, &end, path, 0, &jtype) == true);
        SSF_ASSERT(jtype == SSF_JSON_TYPE_FALSE);
        SSF_ASSERT(memcmp(&_jtsComplex[i][start], "false", ((end - start) + 1)) == 0);

        aidx1 = 2;
        SSF_ASSERT(SSFJsonGetType(_jtsComplex[i], path) == SSF_JSON_TYPE_NULL);
        SSF_ASSERT(SSFJsonGetString(_jtsComplex[i], path, strOut, sizeof(strOut),
                                    &strOutLen) == false);
#if SSF_JSON_CONFIG_ENABLE_FLOAT_PARSE == 1
        SSF_ASSERT(SSFJsonGetDouble(_jtsComplex[i], path, &d) == false);
#endif /* SSF_JSON_CONFIG_ENABLE_FLOAT_PARSE */
        SSF_ASSERT(SSFJsonGetInt(_jtsComplex[i], path, &si) == false);
        SSF_ASSERT(SSFJsonGetUInt(_jtsComplex[i], path, &ui) == false);
        SSF_ASSERT(SSFJsonGetHex(_jtsComplex[i], path, binOut, sizeof(binOut), &binOutLen,
                                 true) == false);
        SSF_ASSERT(SSFJsonGetHex(_jtsComplex[i], path, binOut, sizeof(binOut), &binOutLen,
                                 false) == false);
        SSF_ASSERT(SSFJsonGetBase64(_jtsComplex[i], path, binOut, sizeof(binOut),
                                    &binOutLen) == false);
        jtype = SSF_JSON_TYPE_MAX;
        SSF_ASSERT(SSFJsonMessage(_jtsComplex[i], &index, &start, &end, path, 0, &jtype) == true);
        SSF_ASSERT(jtype == SSF_JSON_TYPE_NULL);
        SSF_ASSERT(memcmp(&_jtsComplex[i][start], "null", ((end - start) + 1)) == 0);

        aidx1 = 3;
        SSF_ASSERT(SSFJsonGetType(_jtsComplex[i], path) == SSF_JSON_TYPE_NUMBER);
        SSF_ASSERT(SSFJsonGetString(_jtsComplex[i], path, strOut, sizeof(strOut),
                                    &strOutLen) == false);
#if SSF_JSON_CONFIG_ENABLE_FLOAT_PARSE == 1
        SSF_ASSERT(SSFJsonGetDouble(_jtsComplex[i], path, &d) == true);
        SSF_ASSERT(d == 1234567890);
#endif /* SSF_JSON_CONFIG_ENABLE_FLOAT_PARSE */
        SSF_ASSERT(SSFJsonGetInt(_jtsComplex[i], path, &si) == true);
        SSF_ASSERT(SSFJsonGetUInt(_jtsComplex[i], path, &ui) == true);
        SSF_ASSERT(si == 1234567890);
        SSF_ASSERT(ui == 1234567890);
        SSF_ASSERT(SSFJsonGetHex(_jtsComplex[i], path, binOut, sizeof(binOut), &binOutLen,
                                 true) == false);
        SSF_ASSERT(SSFJsonGetHex(_jtsComplex[i], path, binOut, sizeof(binOut), &binOutLen,
                                 false) == false);
        SSF_ASSERT(SSFJsonGetBase64(_jtsComplex[i], path, binOut, sizeof(binOut),
                                    &binOutLen) == false);
        jtype = SSF_JSON_TYPE_MAX;
        SSF_ASSERT(SSFJsonMessage(_jtsComplex[i], &index, &start, &end, path, 0, &jtype) == true);
        SSF_ASSERT(jtype == SSF_JSON_TYPE_NUMBER);
        SSF_ASSERT(memcmp(&_jtsComplex[i][start], "1234567890", ((end - start) + 1)) == 0);

        aidx1 = 4;
        SSF_ASSERT(SSFJsonGetType(_jtsComplex[i], path) == SSF_JSON_TYPE_NUMBER);
        SSF_ASSERT(SSFJsonGetString(_jtsComplex[i], path, strOut, sizeof(strOut),
                                    &strOutLen) == false);
#if SSF_JSON_CONFIG_ENABLE_FLOAT_PARSE == 1
        SSF_ASSERT(SSFJsonGetDouble(_jtsComplex[i], path, &d) == true);
        SSF_ASSERT(d == -98765432);
#endif /* SSF_JSON_CONFIG_ENABLE_FLOAT_PARSE */
        SSF_ASSERT(SSFJsonGetInt(_jtsComplex[i], path, &si) == true);
        SSF_ASSERT(SSFJsonGetUInt(_jtsComplex[i], path, &ui) == false);
        SSF_ASSERT(si == -98765432);
        SSF_ASSERT(SSFJsonGetHex(_jtsComplex[i], path, binOut, sizeof(binOut), &binOutLen,
                                 true) == false);
        SSF_ASSERT(SSFJsonGetHex(_jtsComplex[i], path, binOut, sizeof(binOut), &binOutLen,
                                 false) == false);
        SSF_ASSERT(SSFJsonGetBase64(_jtsComplex[i], path, binOut, sizeof(binOut),
                                    &binOutLen) == false);
        jtype = SSF_JSON_TYPE_MAX;
        SSF_ASSERT(SSFJsonMessage(_jtsComplex[i], &index, &start, &end, path, 0, &jtype) == true);
        SSF_ASSERT(jtype == SSF_JSON_TYPE_NUMBER);
        SSF_ASSERT(memcmp(&_jtsComplex[i][start], "-98765432", ((end - start) + 1)) == 0);

        aidx1 = 5;
        SSF_ASSERT(SSFJsonGetType(_jtsComplex[i], path) == SSF_JSON_TYPE_STRING);
        SSF_ASSERT(SSFJsonGetString(_jtsComplex[i], path, strOut, sizeof(strOut),
                                    &strOutLen) == true);
        SSF_ASSERT(strOutLen == 0);
        SSF_ASSERT(strOut[0] == 0);
#if SSF_JSON_CONFIG_ENABLE_FLOAT_PARSE == 1
        SSF_ASSERT(SSFJsonGetDouble(_jtsComplex[i], path, &d) == false);
#endif /* SSF_JSON_CONFIG_ENABLE_FLOAT_PARSE */
        SSF_ASSERT(SSFJsonGetInt(_jtsComplex[i], path, &si) == false);
        SSF_ASSERT(SSFJsonGetUInt(_jtsComplex[i], path, &ui) == false);
        binOutLen = (size_t)-1;
        SSF_ASSERT(SSFJsonGetHex(_jtsComplex[i], path, binOut, sizeof(binOut), &binOutLen,
                                 true) == true);
        SSF_ASSERT(binOutLen == 0);
        binOutLen = (size_t)-1;
        SSF_ASSERT(SSFJsonGetHex(_jtsComplex[i], path, binOut, sizeof(binOut), &binOutLen,
                                 false) == true);
        SSF_ASSERT(binOutLen == 0);
        binOutLen = (size_t)-1;
        SSF_ASSERT(SSFJsonGetBase64(_jtsComplex[i], path, binOut, sizeof(binOut),
                                    &binOutLen) == true);
        SSF_ASSERT(binOutLen == 0);
        jtype = SSF_JSON_TYPE_MAX;
        SSF_ASSERT(SSFJsonMessage(_jtsComplex[i], &index, &start, &end, path, 0, &jtype) == true);
        SSF_ASSERT(jtype == SSF_JSON_TYPE_STRING);
        SSF_ASSERT(memcmp(&_jtsComplex[i][start], "\"\"", ((end - start) + 1)) == 0);

        aidx1 = 6;
        SSF_ASSERT(SSFJsonGetType(_jtsComplex[i], path) == SSF_JSON_TYPE_STRING);
        SSF_ASSERT(SSFJsonGetString(_jtsComplex[i], path, strOut, sizeof(strOut),
                                    &strOutLen) == true);
        SSF_ASSERT(strOutLen == 4);
        SSF_ASSERT(strOutLen == strlen(strOut));
        SSF_ASSERT(memcmp(strOut, "YQ==", 4) == 0);
#if SSF_JSON_CONFIG_ENABLE_FLOAT_PARSE == 1
        SSF_ASSERT(SSFJsonGetDouble(_jtsComplex[i], path, &d) == false);
#endif /* SSF_JSON_CONFIG_ENABLE_FLOAT_PARSE */
        SSF_ASSERT(SSFJsonGetInt(_jtsComplex[i], path, &si) == false);
        SSF_ASSERT(SSFJsonGetUInt(_jtsComplex[i], path, &ui) == false);
        SSF_ASSERT(SSFJsonGetHex(_jtsComplex[i], path, binOut, sizeof(binOut), &binOutLen,
                                 true) == false);
        SSF_ASSERT(SSFJsonGetHex(_jtsComplex[i], path, binOut, sizeof(binOut), &binOutLen,
                                 false) == false);
        SSF_ASSERT(SSFJsonGetBase64(_jtsComplex[i], path, binOut, sizeof(binOut),
                                    &binOutLen) == true);
        SSF_ASSERT(binOutLen == 1);
        SSF_ASSERT(binOut[0] == 'a');
        jtype = SSF_JSON_TYPE_MAX;
        SSF_ASSERT(SSFJsonMessage(_jtsComplex[i], &index, &start, &end, path, 0, &jtype) == true);
        SSF_ASSERT(jtype == SSF_JSON_TYPE_STRING);
        SSF_ASSERT(memcmp(&_jtsComplex[i][start], "\"YQ==\"", ((end - start) + 1)) == 0);

        aidx1 = 7;
        SSF_ASSERT(SSFJsonGetType(_jtsComplex[i], path) == SSF_JSON_TYPE_ARRAY);
        SSF_ASSERT(SSFJsonGetString(_jtsComplex[i], path, strOut, sizeof(strOut),
                                    &strOutLen) == false);
#if SSF_JSON_CONFIG_ENABLE_FLOAT_PARSE == 1
        SSF_ASSERT(SSFJsonGetDouble(_jtsComplex[i], path, &d) == false);
#endif /* SSF_JSON_CONFIG_ENABLE_FLOAT_PARSE */
        SSF_ASSERT(SSFJsonGetInt(_jtsComplex[i], path, &si) == false);
        SSF_ASSERT(SSFJsonGetUInt(_jtsComplex[i], path, &ui) == false);
        SSF_ASSERT(SSFJsonGetHex(_jtsComplex[i], path, binOut, sizeof(binOut), &binOutLen,
                                 true) == false);
        SSF_ASSERT(SSFJsonGetHex(_jtsComplex[i], path, binOut, sizeof(binOut), &binOutLen,
                                 false) == false);
        SSF_ASSERT(SSFJsonGetBase64(_jtsComplex[i], path, binOut, sizeof(binOut),
                                    &binOutLen) == false);
        jtype = SSF_JSON_TYPE_MAX;
        SSF_ASSERT(SSFJsonMessage(_jtsComplex[i], &index, &start, &end, path, 0, &jtype) == true);
        SSF_ASSERT(jtype == SSF_JSON_TYPE_ARRAY);
        if (i == 0) SSF_ASSERT(memcmp(&_jtsComplex[i][start], "[]", ((end - start) + 1)) == 0);

        aidx1 = 8;
        SSF_ASSERT(SSFJsonGetType(_jtsComplex[i], path) == SSF_JSON_TYPE_OBJECT);
        SSF_ASSERT(SSFJsonGetString(_jtsComplex[i], path, strOut, sizeof(strOut),
                                    &strOutLen) == false);
#if SSF_JSON_CONFIG_ENABLE_FLOAT_PARSE == 1
        SSF_ASSERT(SSFJsonGetDouble(_jtsComplex[i], path, &d) == false);
#endif /* SSF_JSON_CONFIG_ENABLE_FLOAT_PARSE */
        SSF_ASSERT(SSFJsonGetInt(_jtsComplex[i], path, &si) == false);
        SSF_ASSERT(SSFJsonGetUInt(_jtsComplex[i], path, &ui) == false);
        SSF_ASSERT(SSFJsonGetHex(_jtsComplex[i], path, binOut, sizeof(binOut), &binOutLen,
                                 true) == false);
        SSF_ASSERT(SSFJsonGetHex(_jtsComplex[i], path, binOut, sizeof(binOut), &binOutLen,
                                 false) == false);
        SSF_ASSERT(SSFJsonGetBase64(_jtsComplex[i], path, binOut, sizeof(binOut),
                                    &binOutLen) == false);
        jtype = SSF_JSON_TYPE_MAX;
        SSF_ASSERT(SSFJsonMessage(_jtsComplex[i], &index, &start, &end, path, 0, &jtype) == true);
        SSF_ASSERT(jtype == SSF_JSON_TYPE_OBJECT);
        if (i == 0) SSF_ASSERT(memcmp(&_jtsComplex[i][start], "{}", ((end - start) + 1)) == 0);

        aidx1 = 9;
        SSF_ASSERT(SSFJsonGetType(_jtsComplex[i], path) == SSF_JSON_TYPE_ARRAY);
        SSF_ASSERT(SSFJsonGetString(_jtsComplex[i], path, strOut, sizeof(strOut),
                                    &strOutLen) == false);
#if SSF_JSON_CONFIG_ENABLE_FLOAT_PARSE == 1
        SSF_ASSERT(SSFJsonGetDouble(_jtsComplex[i], path, &d) == false);
#endif /* SSF_JSON_CONFIG_ENABLE_FLOAT_PARSE */
        SSF_ASSERT(SSFJsonGetInt(_jtsComplex[i], path, &si) == false);
        SSF_ASSERT(SSFJsonGetUInt(_jtsComplex[i], path, &ui) == false);
        SSF_ASSERT(SSFJsonGetHex(_jtsComplex[i], path, binOut, sizeof(binOut), &binOutLen,
                                 true) == false);
        SSF_ASSERT(SSFJsonGetHex(_jtsComplex[i], path, binOut, sizeof(binOut), &binOutLen,
                                 false) == false);
        SSF_ASSERT(SSFJsonGetBase64(_jtsComplex[i], path, binOut, sizeof(binOut),
                                    &binOutLen) == false);
        jtype = SSF_JSON_TYPE_MAX;
        SSF_ASSERT(SSFJsonMessage(_jtsComplex[i], &index, &start, &end, path, 0, &jtype) == true);
        SSF_ASSERT(jtype == SSF_JSON_TYPE_ARRAY);
        if (i == 0) SSF_ASSERT(memcmp(&_jtsComplex[i][start], "[1,2,3]", ((end - start) + 1)) == 0);

        SSF_GPATH_SET_INDEX(path[2], &aidx2);
        aidx2 = 0;
        while (true)
        {
            char *anum1[] = { "1", "2", "3" };

            if (SSFJsonGetType(_jtsComplex[i], path) == SSF_JSON_TYPE_ERROR) break;
            SSF_ASSERT(SSFJsonGetType(_jtsComplex[i], path) == SSF_JSON_TYPE_NUMBER);
            SSF_ASSERT(SSFJsonGetString(_jtsComplex[i], path, strOut, sizeof(strOut),
                                        &strOutLen) == false);
#if SSF_JSON_CONFIG_ENABLE_FLOAT_PARSE == 1
            SSF_ASSERT(SSFJsonGetDouble(_jtsComplex[i], path, &d) == true);
#endif /* SSF_JSON_CONFIG_ENABLE_FLOAT_PARSE */
            SSF_ASSERT(SSFJsonGetInt(_jtsComplex[i], path, &si) == true);
            SSF_ASSERT(SSFJsonGetUInt(_jtsComplex[i], path, &ui) == true);
            SSF_ASSERT(SSFJsonGetHex(_jtsComplex[i], path, binOut, sizeof(binOut), &binOutLen,
                                     true) == false);
            SSF_ASSERT(SSFJsonGetHex(_jtsComplex[i], path, binOut, sizeof(binOut), &binOutLen,
                                     false) == false);
            SSF_ASSERT(SSFJsonGetBase64(_jtsComplex[i], path, binOut, sizeof(binOut),
                                        &binOutLen) == false);
            jtype = SSF_JSON_TYPE_MAX;
            SSF_ASSERT(SSFJsonMessage(_jtsComplex[i], &index, &start, &end, path, 0,
                                      &jtype) == true);
            SSF_ASSERT(jtype == SSF_JSON_TYPE_NUMBER);
            SSF_ASSERT(memcmp(&_jtsComplex[i][start], anum1[aidx2], ((end - start) + 1)) == 0);
            aidx2++;
        }
        SSF_ASSERT(aidx2 == 3);

        aidx1 = 10;
        SSF_GPATH_SET_KEY(path[2], "hex1");
        SSF_ASSERT(SSFJsonGetType(_jtsComplex[i], path) == SSF_JSON_TYPE_STRING);
        SSF_ASSERT(SSFJsonGetString(_jtsComplex[i], path, strOut, sizeof(strOut),
                                    &strOutLen) == true);
        SSF_ASSERT(strOutLen == 2);
        SSF_ASSERT(strOutLen == strlen(strOut));
        SSF_ASSERT(memcmp(strOut, "12", 2) == 0);
#if SSF_JSON_CONFIG_ENABLE_FLOAT_PARSE == 1
        SSF_ASSERT(SSFJsonGetDouble(_jtsComplex[i], path, &d) == false);
#endif /* SSF_JSON_CONFIG_ENABLE_FLOAT_PARSE */
        SSF_ASSERT(SSFJsonGetInt(_jtsComplex[i], path, &si) == false);
        SSF_ASSERT(SSFJsonGetUInt(_jtsComplex[i], path, &ui) == false);
        binOutLen = 0;
        SSF_ASSERT(SSFJsonGetHex(_jtsComplex[i], path, binOut, sizeof(binOut), &binOutLen,
                                 true) == true);
        SSF_ASSERT(binOutLen == 1);
        SSF_ASSERT(memcmp(binOut, "\x12", 1) == 0);
        binOutLen = 0;
        SSF_ASSERT(SSFJsonGetHex(_jtsComplex[i], path, binOut, sizeof(binOut), &binOutLen,
                                 false) == true);
        SSF_ASSERT(binOutLen == 1);
        SSF_ASSERT(memcmp(binOut, "\x12", 1) == 0);
        SSF_ASSERT(SSFJsonGetBase64(_jtsComplex[i], path, binOut, sizeof(binOut),
                                    &binOutLen) == false);
        jtype = SSF_JSON_TYPE_MAX;
        SSF_ASSERT(SSFJsonMessage(_jtsComplex[i], &index, &start, &end, path, 0, &jtype) == true);
        SSF_ASSERT(jtype == SSF_JSON_TYPE_STRING);
        SSF_ASSERT(memcmp(&_jtsComplex[i][start], "\"12\"", ((end - start) + 1)) == 0);

        aidx1 = 10;
        SSF_GPATH_SET_KEY(path[2], "hex2");
        SSF_ASSERT(SSFJsonGetType(_jtsComplex[i], path) == SSF_JSON_TYPE_STRING);
        SSF_ASSERT(SSFJsonGetString(_jtsComplex[i], path, strOut, sizeof(strOut),
                                    &strOutLen) == true);
        SSF_ASSERT(strOutLen == 22);
        SSF_ASSERT(strOutLen == strlen(strOut));
        SSF_ASSERT(memcmp(strOut, "1234567890ABCDEFabcdef", 22) == 0);
#if SSF_JSON_CONFIG_ENABLE_FLOAT_PARSE == 1
        SSF_ASSERT(SSFJsonGetDouble(_jtsComplex[i], path, &d) == false);
#endif /* SSF_JSON_CONFIG_ENABLE_FLOAT_PARSE */
        SSF_ASSERT(SSFJsonGetInt(_jtsComplex[i], path, &si) == false);
        SSF_ASSERT(SSFJsonGetUInt(_jtsComplex[i], path, &ui) == false);
        binOutLen = 0;
        SSF_ASSERT(SSFJsonGetHex(_jtsComplex[i], path, binOut, sizeof(binOut), &binOutLen,
                                 true) == true);
        SSF_ASSERT(binOutLen == 11);
        SSF_ASSERT(memcmp(binOut, "\xef\xcd\xab\xef\xcd\xab\x90\x78\x56\x34\x12", 11) == 0);
        binOutLen = 0;
        SSF_ASSERT(SSFJsonGetHex(_jtsComplex[i], path, binOut, sizeof(binOut), &binOutLen,
                                 false) == true);
        SSF_ASSERT(binOutLen == 11);
        SSF_ASSERT(memcmp(binOut, "\x12\x34\x56\x78\x90\xAB\xCD\xEF\xab\xcd\xef", 11) == 0);
        SSF_ASSERT(SSFJsonGetBase64(_jtsComplex[i], path, binOut, sizeof(binOut),
                                    &binOutLen) == false);
        jtype = SSF_JSON_TYPE_MAX;
        SSF_ASSERT(SSFJsonMessage(_jtsComplex[i], &index, &start, &end, path, 0, &jtype) == true);
        SSF_ASSERT(jtype == SSF_JSON_TYPE_STRING);
        SSF_ASSERT(memcmp(&_jtsComplex[i][start], "\"1234567890ABCDEFabcdef\"",
                          ((end - start) + 1)) == 0);

        memset((void *)path, 0, sizeof(path));
        SSF_GPATH_SET_KEY(path[0], "obj1");
        SSF_ASSERT(SSFJsonGetType(_jtsComplex[i], path) == SSF_JSON_TYPE_OBJECT);
        SSF_ASSERT(SSFJsonGetString(_jtsComplex[i], path, strOut, sizeof(strOut),
                                    &strOutLen) == false);
#if SSF_JSON_CONFIG_ENABLE_FLOAT_PARSE == 1
        SSF_ASSERT(SSFJsonGetDouble(_jtsComplex[i], path, &d) == false);
#endif /* SSF_JSON_CONFIG_ENABLE_FLOAT_PARSE */
        SSF_ASSERT(SSFJsonGetInt(_jtsComplex[i], path, &si) == false);
        SSF_ASSERT(SSFJsonGetUInt(_jtsComplex[i], path, &ui) == false);
        SSF_ASSERT(SSFJsonGetHex(_jtsComplex[i], path, binOut, sizeof(binOut), &binOutLen,
                                 true) == false);
        SSF_ASSERT(SSFJsonGetHex(_jtsComplex[i], path, binOut, sizeof(binOut), &binOutLen,
                                 false) == false);
        SSF_ASSERT(SSFJsonGetBase64(_jtsComplex[i], path, binOut, sizeof(binOut),
                                    &binOutLen) == false);
        jtype = SSF_JSON_TYPE_MAX;
        SSF_ASSERT(SSFJsonMessage(_jtsComplex[i], &index, &start, &end, path, 0, &jtype) == true);
        SSF_ASSERT(jtype == SSF_JSON_TYPE_OBJECT);
        if (i == 0) SSF_ASSERT(memcmp(&_jtsComplex[i][start], "{}", ((end - start) + 1)) == 0);

        SSF_GPATH_SET_KEY(path[0], "obj2");
        SSF_ASSERT(SSFJsonGetType(_jtsComplex[i], path) == SSF_JSON_TYPE_OBJECT);
        SSF_ASSERT(SSFJsonGetString(_jtsComplex[i], path, strOut, sizeof(strOut),
                                    &strOutLen) == false);
#if SSF_JSON_CONFIG_ENABLE_FLOAT_PARSE == 1
        SSF_ASSERT(SSFJsonGetDouble(_jtsComplex[i], path, &d) == false);
#endif /* SSF_JSON_CONFIG_ENABLE_FLOAT_PARSE */
        SSF_ASSERT(SSFJsonGetInt(_jtsComplex[i], path, &si) == false);
        SSF_ASSERT(SSFJsonGetUInt(_jtsComplex[i], path, &ui) == false);
        SSF_ASSERT(SSFJsonGetHex(_jtsComplex[i], path, binOut, sizeof(binOut), &binOutLen,
                                 true) == false);
        SSF_ASSERT(SSFJsonGetHex(_jtsComplex[i], path, binOut, sizeof(binOut), &binOutLen,
                                 false) == false);
        SSF_ASSERT(SSFJsonGetBase64(_jtsComplex[i], path, binOut, sizeof(binOut),
                                    &binOutLen) == false);
        jtype = SSF_JSON_TYPE_MAX;
        SSF_ASSERT(SSFJsonMessage(_jtsComplex[i], &index, &start, &end, path, 0, &jtype) == true);
        SSF_ASSERT(jtype == SSF_JSON_TYPE_OBJECT);
        if (i == 0) SSF_ASSERT(memcmp(&_jtsComplex[i][start],
                                      "{\"b64_1\":\"YWI=\",\"b64_2\":\"YWJj\",\"b64_3\":\"MTIzNDU2"
                                      "Nzg5MGFiY2RlZmdoaWprbG1ub3BxcnN0dXZ3eHl6QUJDREVGR0hJSktMTU5"
                                      "PUFFSU1RVVldYWVohQCMkJV4mKigpYH4tXys9e31bXTo7JyI8PiwuLz98XA"
                                      "==\",\"b3\":true,\"b4\":false,\"nil2\":null,\"array\":[\"A"
                                      "\",\"Z\"],\"objdeep\":{\"hex3\":\"1029384756a1b2c3d4e5f6\","
                                      "\"NUMFAR\":-42}}", ((end - start) + 1)) == 0);

        SSF_GPATH_SET_KEY(path[1], "b64_1");
        SSF_ASSERT(SSFJsonGetType(_jtsComplex[i], path) == SSF_JSON_TYPE_STRING);
        SSF_ASSERT(SSFJsonGetString(_jtsComplex[i], path, strOut, sizeof(strOut),
                                    &strOutLen) == true);
        SSF_ASSERT(strOutLen == 4);
        SSF_ASSERT(strOutLen == strlen(strOut));
        SSF_ASSERT(memcmp(strOut, "YWI=", 4) == 0);
#if SSF_JSON_CONFIG_ENABLE_FLOAT_PARSE == 1
        SSF_ASSERT(SSFJsonGetDouble(_jtsComplex[i], path, &d) == false);
#endif /* SSF_JSON_CONFIG_ENABLE_FLOAT_PARSE */
        SSF_ASSERT(SSFJsonGetInt(_jtsComplex[i], path, &si) == false);
        SSF_ASSERT(SSFJsonGetUInt(_jtsComplex[i], path, &ui) == false);
        SSF_ASSERT(SSFJsonGetHex(_jtsComplex[i], path, binOut, sizeof(binOut), &binOutLen,
                                 true) == false);
        SSF_ASSERT(SSFJsonGetHex(_jtsComplex[i], path, binOut, sizeof(binOut), &binOutLen,
                                 false) == false);
        SSF_ASSERT(SSFJsonGetBase64(_jtsComplex[i], path, binOut, sizeof(binOut),
                                    &binOutLen) == true);
        SSF_ASSERT(binOutLen == 2);
        SSF_ASSERT(memcmp(binOut, "ab", binOutLen) == 0);
        jtype = SSF_JSON_TYPE_MAX;
        SSF_ASSERT(SSFJsonMessage(_jtsComplex[i], &index, &start, &end, path, 0, &jtype) == true);
        SSF_ASSERT(jtype == SSF_JSON_TYPE_STRING);
        SSF_ASSERT(memcmp(&_jtsComplex[i][start], "\"YWI=\"", ((end - start) + 1)) == 0);

        SSF_GPATH_SET_KEY(path[1], "b64_2");
        SSF_ASSERT(SSFJsonGetType(_jtsComplex[i], path) == SSF_JSON_TYPE_STRING);
        SSF_ASSERT(SSFJsonGetString(_jtsComplex[i], path, strOut, sizeof(strOut),
                                    &strOutLen) == true);
        SSF_ASSERT(strOutLen == 4);
        SSF_ASSERT(strOutLen == strlen(strOut));
        SSF_ASSERT(memcmp(strOut, "YWJj", 4) == 0);
#if SSF_JSON_CONFIG_ENABLE_FLOAT_PARSE == 1
        SSF_ASSERT(SSFJsonGetDouble(_jtsComplex[i], path, &d) == false);
#endif /* SSF_JSON_CONFIG_ENABLE_FLOAT_PARSE */
        SSF_ASSERT(SSFJsonGetInt(_jtsComplex[i], path, &si) == false);
        SSF_ASSERT(SSFJsonGetUInt(_jtsComplex[i], path, &ui) == false);
        SSF_ASSERT(SSFJsonGetHex(_jtsComplex[i], path, binOut, sizeof(binOut), &binOutLen,
                                 true) == false);
        SSF_ASSERT(SSFJsonGetHex(_jtsComplex[i], path, binOut, sizeof(binOut), &binOutLen,
                                 false) == false);
        SSF_ASSERT(SSFJsonGetBase64(_jtsComplex[i], path, binOut, sizeof(binOut),
                                    &binOutLen) == true);
        SSF_ASSERT(binOutLen == 3);
        SSF_ASSERT(memcmp(binOut, "abc", binOutLen) == 0);
        jtype = SSF_JSON_TYPE_MAX;
        SSF_ASSERT(SSFJsonMessage(_jtsComplex[i], &index, &start, &end, path, 0, &jtype) == true);
        SSF_ASSERT(jtype == SSF_JSON_TYPE_STRING);
        SSF_ASSERT(memcmp(&_jtsComplex[i][start], "\"YWJj\"", ((end - start) + 1)) == 0);

        SSF_GPATH_SET_KEY(path[1], "b64_3");
        SSF_ASSERT(SSFJsonGetType(_jtsComplex[i], path) == SSF_JSON_TYPE_STRING);
        SSF_ASSERT(SSFJsonGetString(_jtsComplex[i], path, strOut, sizeof(strOut),
                                    &strOutLen) == true);
        SSF_ASSERT(strOutLen == 128);
        SSF_ASSERT(strOutLen == strlen(strOut));
        SSF_ASSERT(memcmp(strOut, "MTIzNDU2Nzg5MGFiY2RlZmdoaWprbG1ub3BxcnN0dXZ3eHl6QUJDREVGR0hJSktM"
                                  "TU5PUFFSU1RVVldYWVohQCMkJV4mKigpYH4tXys9e31bXTo7JyI8PiwuLz98XA="
                                  "=", strOutLen) == 0);
#if SSF_JSON_CONFIG_ENABLE_FLOAT_PARSE == 1
        SSF_ASSERT(SSFJsonGetDouble(_jtsComplex[i], path, &d) == false);
#endif /* SSF_JSON_CONFIG_ENABLE_FLOAT_PARSE */
        SSF_ASSERT(SSFJsonGetInt(_jtsComplex[i], path, &si) == false);
        SSF_ASSERT(SSFJsonGetUInt(_jtsComplex[i], path, &ui) == false);
        SSF_ASSERT(SSFJsonGetHex(_jtsComplex[i], path, binOut, sizeof(binOut), &binOutLen,
                                 true) == false);
        SSF_ASSERT(SSFJsonGetHex(_jtsComplex[i], path, binOut, sizeof(binOut), &binOutLen,
                                 false) == false);
        SSF_ASSERT(SSFJsonGetBase64(_jtsComplex[i], path, binOut, sizeof(binOut),
                                    &binOutLen) == true);
        SSF_ASSERT(binOutLen == 94);
        SSF_ASSERT(memcmp(binOut, "1234567890abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ!@"
                                  "#$%^&*()`~-_+={}[]:;'\"<>,./?|\\", binOutLen) == 0);
        jtype = SSF_JSON_TYPE_MAX;
        SSF_ASSERT(SSFJsonMessage(_jtsComplex[i], &index, &start, &end, path, 0, &jtype) == true);
        SSF_ASSERT(jtype == SSF_JSON_TYPE_STRING);
        SSF_ASSERT(memcmp(&_jtsComplex[i][start], "\"MTIzNDU2Nzg5MGFiY2RlZmdoaWprbG1ub3BxcnN0dXZ3eH"
                                                  "l6QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVohQCMkJV4mKi"
                                                  "gpYH4tXys9e31bXTo7JyI8PiwuLz98XA=="
                                                  "\"", ((end - start) + 1)) == 0);

        SSF_GPATH_SET_KEY(path[1], "b3");
        SSF_ASSERT(SSFJsonGetType(_jtsComplex[i], path) == SSF_JSON_TYPE_TRUE);
        SSF_ASSERT(SSFJsonGetString(_jtsComplex[i], path, strOut, sizeof(strOut),
                                    &strOutLen) == false);
#if SSF_JSON_CONFIG_ENABLE_FLOAT_PARSE == 1
        SSF_ASSERT(SSFJsonGetDouble(_jtsComplex[i], path, &d) == false);
#endif /* SSF_JSON_CONFIG_ENABLE_FLOAT_PARSE */
        SSF_ASSERT(SSFJsonGetInt(_jtsComplex[i], path, &si) == false);
        SSF_ASSERT(SSFJsonGetUInt(_jtsComplex[i], path, &ui) == false);
        SSF_ASSERT(SSFJsonGetHex(_jtsComplex[i], path, binOut, sizeof(binOut), &binOutLen,
                                 true) == false);
        SSF_ASSERT(SSFJsonGetHex(_jtsComplex[i], path, binOut, sizeof(binOut), &binOutLen,
                                 false) == false);
        SSF_ASSERT(SSFJsonGetBase64(_jtsComplex[i], path, binOut, sizeof(binOut),
                                    &binOutLen) == false);
        jtype = SSF_JSON_TYPE_MAX;
        SSF_ASSERT(SSFJsonMessage(_jtsComplex[i], &index, &start, &end, path, 0, &jtype) == true);
        SSF_ASSERT(jtype == SSF_JSON_TYPE_TRUE);
        SSF_ASSERT(memcmp(&_jtsComplex[i][start], "true", ((end - start) + 1)) == 0);

        SSF_GPATH_SET_KEY(path[1], "b4");
        SSF_ASSERT(SSFJsonGetType(_jtsComplex[i], path) == SSF_JSON_TYPE_FALSE);
        SSF_ASSERT(SSFJsonGetString(_jtsComplex[i], path, strOut, sizeof(strOut),
                                    &strOutLen) == false);
#if SSF_JSON_CONFIG_ENABLE_FLOAT_PARSE == 1
        SSF_ASSERT(SSFJsonGetDouble(_jtsComplex[i], path, &d) == false);
#endif /* SSF_JSON_CONFIG_ENABLE_FLOAT_PARSE */
        SSF_ASSERT(SSFJsonGetInt(_jtsComplex[i], path, &si) == false);
        SSF_ASSERT(SSFJsonGetUInt(_jtsComplex[i], path, &ui) == false);
        SSF_ASSERT(SSFJsonGetHex(_jtsComplex[i], path, binOut, sizeof(binOut), &binOutLen,
                                 true) == false);
        SSF_ASSERT(SSFJsonGetHex(_jtsComplex[i], path, binOut, sizeof(binOut), &binOutLen,
                                 false) == false);
        SSF_ASSERT(SSFJsonGetBase64(_jtsComplex[i], path, binOut, sizeof(binOut),
                                    &binOutLen) == false);
        jtype = SSF_JSON_TYPE_MAX;
        SSF_ASSERT(SSFJsonMessage(_jtsComplex[i], &index, &start, &end, path, 0, &jtype) == true);
        SSF_ASSERT(jtype == SSF_JSON_TYPE_FALSE);
        SSF_ASSERT(memcmp(&_jtsComplex[i][start], "false", ((end - start) + 1)) == 0);

        SSF_GPATH_SET_KEY(path[1], "nil2");
        SSF_ASSERT(SSFJsonGetType(_jtsComplex[i], path) == SSF_JSON_TYPE_NULL);
        SSF_ASSERT(SSFJsonGetString(_jtsComplex[i], path, strOut, sizeof(strOut),
                                    &strOutLen) == false);
#if SSF_JSON_CONFIG_ENABLE_FLOAT_PARSE == 1
        SSF_ASSERT(SSFJsonGetDouble(_jtsComplex[i], path, &d) == false);
#endif /* SSF_JSON_CONFIG_ENABLE_FLOAT_PARSE */
        SSF_ASSERT(SSFJsonGetInt(_jtsComplex[i], path, &si) == false);
        SSF_ASSERT(SSFJsonGetUInt(_jtsComplex[i], path, &ui) == false);
        SSF_ASSERT(SSFJsonGetHex(_jtsComplex[i], path, binOut, sizeof(binOut), &binOutLen,
                                 true) == false);
        SSF_ASSERT(SSFJsonGetHex(_jtsComplex[i], path, binOut, sizeof(binOut), &binOutLen,
                                 false) == false);
        SSF_ASSERT(SSFJsonGetBase64(_jtsComplex[i], path, binOut, sizeof(binOut),
                                    &binOutLen) == false);
        jtype = SSF_JSON_TYPE_MAX;
        SSF_ASSERT(SSFJsonMessage(_jtsComplex[i], &index, &start, &end, path, 0, &jtype) == true);
        SSF_ASSERT(jtype == SSF_JSON_TYPE_NULL);
        SSF_ASSERT(memcmp(&_jtsComplex[i][start], "null", ((end - start) + 1)) == 0);

        SSF_GPATH_SET_KEY(path[1], "array");
        SSF_ASSERT(SSFJsonGetType(_jtsComplex[i], path) == SSF_JSON_TYPE_ARRAY);
        SSF_ASSERT(SSFJsonGetString(_jtsComplex[i], path, strOut, sizeof(strOut),
                                    &strOutLen) == false);
#if SSF_JSON_CONFIG_ENABLE_FLOAT_PARSE == 1
        SSF_ASSERT(SSFJsonGetDouble(_jtsComplex[i], path, &d) == false);
#endif /* SSF_JSON_CONFIG_ENABLE_FLOAT_PARSE */
        SSF_ASSERT(SSFJsonGetInt(_jtsComplex[i], path, &si) == false);
        SSF_ASSERT(SSFJsonGetUInt(_jtsComplex[i], path, &ui) == false);
        SSF_ASSERT(SSFJsonGetHex(_jtsComplex[i], path, binOut, sizeof(binOut), &binOutLen,
                                 true) == false);
        SSF_ASSERT(SSFJsonGetHex(_jtsComplex[i], path, binOut, sizeof(binOut), &binOutLen,
                                 false) == false);
        SSF_ASSERT(SSFJsonGetBase64(_jtsComplex[i], path, binOut, sizeof(binOut),
                                    &binOutLen) == false);
        jtype = SSF_JSON_TYPE_MAX;
        SSF_ASSERT(SSFJsonMessage(_jtsComplex[i], &index, &start, &end, path, 0, &jtype) == true);
        SSF_ASSERT(jtype == SSF_JSON_TYPE_ARRAY);
        if (i == 0) SSF_ASSERT(memcmp(&_jtsComplex[i][start], "[\"A\",\"Z\"]",
                                      ((end - start) + 1)) == 0);

        SSF_GPATH_SET_INDEX(path[2], &aidx1);
        aidx1 = 0;
        while (true)
        {
            char *strs[] = { "A", "Z" };
            char *strsq[] = { "\"A\"", "\"Z\"" };

            if (SSFJsonGetType(_jtsComplex[i], path) == SSF_JSON_TYPE_ERROR) break;
            SSF_ASSERT(SSFJsonGetType(_jtsComplex[i], path) == SSF_JSON_TYPE_STRING);
            SSF_ASSERT(SSFJsonGetString(_jtsComplex[i], path, strOut, sizeof(strOut),
                                        &strOutLen) == true);
            SSF_ASSERT(strOutLen == 1);
            SSF_ASSERT(strOutLen == strlen(strOut));
            SSF_ASSERT(memcmp(strOut, strs[aidx1], strOutLen) == 0);
#if SSF_JSON_CONFIG_ENABLE_FLOAT_PARSE == 1
            SSF_ASSERT(SSFJsonGetDouble(_jtsComplex[i], path, &d) == false);
#endif /* SSF_JSON_CONFIG_ENABLE_FLOAT_PARSE */
            SSF_ASSERT(SSFJsonGetInt(_jtsComplex[i], path, &si) == false);
            SSF_ASSERT(SSFJsonGetUInt(_jtsComplex[i], path, &ui) == false);
            SSF_ASSERT(SSFJsonGetHex(_jtsComplex[i], path, binOut, sizeof(binOut), &binOutLen,
                                     true) == false);
            SSF_ASSERT(SSFJsonGetHex(_jtsComplex[i], path, binOut, sizeof(binOut), &binOutLen,
                                     false) == false);
            SSF_ASSERT(SSFJsonGetBase64(_jtsComplex[i], path, binOut, sizeof(binOut),
                                        &binOutLen) == false);
            jtype = SSF_JSON_TYPE_MAX;
            SSF_ASSERT(SSFJsonMessage(_jtsComplex[i], &index, &start, &end, path, 0,
                                      &jtype) == true);
            SSF_ASSERT(jtype == SSF_JSON_TYPE_STRING);
            SSF_ASSERT(memcmp(&_jtsComplex[i][start], strsq[aidx1], ((end - start) + 1)) == 0);
            aidx1++;
        }
        SSF_ASSERT(aidx1 == 2);

        SSF_GPATH_SET_KEY(path[1], "objdeep");
        SSF_GPATH_SET_END(path[2]);
        SSF_ASSERT(SSFJsonGetType(_jtsComplex[i], path) == SSF_JSON_TYPE_OBJECT);
        SSF_ASSERT(SSFJsonGetString(_jtsComplex[i], path, strOut, sizeof(strOut),
                                    &strOutLen) == false);
#if SSF_JSON_CONFIG_ENABLE_FLOAT_PARSE == 1
        SSF_ASSERT(SSFJsonGetDouble(_jtsComplex[i], path, &d) == false);
#endif /* SSF_JSON_CONFIG_ENABLE_FLOAT_PARSE */
        SSF_ASSERT(SSFJsonGetInt(_jtsComplex[i], path, &si) == false);
        SSF_ASSERT(SSFJsonGetUInt(_jtsComplex[i], path, &ui) == false);
        SSF_ASSERT(SSFJsonGetHex(_jtsComplex[i], path, binOut, sizeof(binOut), &binOutLen,
                                 true) == false);
        SSF_ASSERT(SSFJsonGetHex(_jtsComplex[i], path, binOut, sizeof(binOut), &binOutLen,
                                 false) == false);
        SSF_ASSERT(SSFJsonGetBase64(_jtsComplex[i], path, binOut, sizeof(binOut),
                                    &binOutLen) == false);
        jtype = SSF_JSON_TYPE_MAX;
        SSF_ASSERT(SSFJsonMessage(_jtsComplex[i], &index, &start, &end, path, 0, &jtype) == true);
        SSF_ASSERT(jtype == SSF_JSON_TYPE_OBJECT);
        if (i == 0) SSF_ASSERT(memcmp(&_jtsComplex[i][start],
                                      "{\"hex3\":\"1029384756a1b2c3d4e5f6\",\"NUMFAR\":-42"
                                      "}", ((end - start) + 1)) == 0);

        SSF_GPATH_SET_KEY(path[2], "hex3");
        SSF_ASSERT(SSFJsonGetType(_jtsComplex[i], path) == SSF_JSON_TYPE_STRING);
        SSF_ASSERT(SSFJsonGetString(_jtsComplex[i], path, strOut, sizeof(strOut),
                                    &strOutLen) == true);
        SSF_ASSERT(strOutLen == 22);
        SSF_ASSERT(strOutLen == strlen(strOut));
        SSF_ASSERT(memcmp(strOut, "1029384756a1b2c3d4e5f6", 22) == 0);
#if SSF_JSON_CONFIG_ENABLE_FLOAT_PARSE == 1
        SSF_ASSERT(SSFJsonGetDouble(_jtsComplex[i], path, &d) == false);
#endif /* SSF_JSON_CONFIG_ENABLE_FLOAT_PARSE */
        SSF_ASSERT(SSFJsonGetInt(_jtsComplex[i], path, &si) == false);
        SSF_ASSERT(SSFJsonGetUInt(_jtsComplex[i], path, &ui) == false);
        binOutLen = 0;
        SSF_ASSERT(SSFJsonGetHex(_jtsComplex[i], path, binOut, sizeof(binOut), &binOutLen,
                                 true) == true);
        SSF_ASSERT(binOutLen == 11);
        SSF_ASSERT(memcmp(binOut, "\xf6\xe5\xd4\xc3\xb2\xa1\x56\x47\x38\x29\x10", 11) == 0);
        binOutLen = 0;
        SSF_ASSERT(SSFJsonGetHex(_jtsComplex[i], path, binOut, sizeof(binOut), &binOutLen,
                                 false) == true);
        SSF_ASSERT(binOutLen == 11);
        SSF_ASSERT(memcmp(binOut, "\x10\x29\x38\x47\x56\xa1\xb2\xc3\xd4\xe5\xf6", 11) == 0);
        SSF_ASSERT(SSFJsonGetBase64(_jtsComplex[i], path, binOut, sizeof(binOut),
                                    &binOutLen) == false);
        jtype = SSF_JSON_TYPE_MAX;
        SSF_ASSERT(SSFJsonMessage(_jtsComplex[i], &index, &start, &end, path, 0, &jtype) == true);
        SSF_ASSERT(jtype == SSF_JSON_TYPE_STRING);
        SSF_ASSERT(memcmp(&_jtsComplex[i][start], "\"1029384756a1b2c3d4e5f6\"",
                          ((end - start) + 1)) == 0);

        SSF_GPATH_SET_KEY(path[2], "NUMFAR");
        SSF_ASSERT(SSFJsonGetType(_jtsComplex[i], path) == SSF_JSON_TYPE_NUMBER);
        SSF_ASSERT(SSFJsonGetString(_jtsComplex[i], path, strOut, sizeof(strOut),
                                    &strOutLen) == false);
#if SSF_JSON_CONFIG_ENABLE_FLOAT_PARSE == 1
        SSF_ASSERT(SSFJsonGetDouble(_jtsComplex[i], path, &d) == true);
        SSF_ASSERT(d == -42);
#endif /* SSF_JSON_CONFIG_ENABLE_FLOAT_PARSE */
        SSF_ASSERT(SSFJsonGetInt(_jtsComplex[i], path, &si) == true);
        SSF_ASSERT(SSFJsonGetUInt(_jtsComplex[i], path, &ui) == false);
        SSF_ASSERT(si == -42);
        SSF_ASSERT(SSFJsonGetHex(_jtsComplex[i], path, binOut, sizeof(binOut), &binOutLen,
                                 true) == false);
        SSF_ASSERT(SSFJsonGetHex(_jtsComplex[i], path, binOut, sizeof(binOut), &binOutLen,
                                 false) == false);
        SSF_ASSERT(SSFJsonGetBase64(_jtsComplex[i], path, binOut, sizeof(binOut),
                                    &binOutLen) == false);
        jtype = SSF_JSON_TYPE_MAX;
        SSF_ASSERT(SSFJsonMessage(_jtsComplex[i], &index, &start, &end, path, 0, &jtype) == true);
        SSF_ASSERT(jtype == SSF_JSON_TYPE_NUMBER);
        SSF_ASSERT(memcmp(&_jtsComplex[i][start], "-42", ((end - start) + 1)) == 0);
    }

    memset((void *)path, 0, sizeof(path));
    outI64 = 0;
    aidx3 = 0;
    SSF_GPATH_SET_INDEX(path[0], &aidx3);
    SSF_ASSERT(SSFJsonGetInt("[18]", path, &outI64));
    SSF_ASSERT(outI64 == 0x12ll);

    /* Generator tests */
    i = 0x12345678;
    /* NOTE: fails on STM32 newlib-nano unless linked -u _printf_float (PrintDouble: %f/%g) */
    SSF_ASSERT(SSFJsonPrintObject(_jsOut, sizeof(_jsOut), 0, &end, p3fn, &i, NULL) == true);
    SSF_ASSERT(SSFJsonIsValid(_jsOut));
    SSF_ASSERT(i == 0xabcdef90);
    SSF_ASSERT(SSFJsonPrintObject(_jsOut, sizeof(_jsOut), 0, &end, p1fn, NULL, NULL) == true);
    SSF_ASSERT(SSFJsonIsValid(_jsOut));
    SSF_ASSERT(SSFJsonPrintObject(_jsOut, sizeof(_jsOut), 0, &end, p2fn, NULL, NULL) == true);
    SSF_ASSERT(SSFJsonIsValid(_jsOut));
    SSF_ASSERT(SSFJsonPrintObject(_jsOut, sizeof(_jsOut), 0, &end, p1fn, NULL, NULL) == true);
    SSF_ASSERT(SSFJsonIsValid(_jsOut));
    i = 0x12345678;
    SSF_ASSERT(SSFJsonPrintObject(_jsOut, sizeof(_jsOut), 0, &end, p3fn, &i, NULL) == true);
    SSF_ASSERT(SSFJsonIsValid(_jsOut));
    SSF_ASSERT(i == 0xabcdef90);

    memset(_jsOut, 1, sizeof(_jsOut));
    SSF_ASSERT(SSFJsonPrintCString(_jsOut, sizeof(_jsOut), 0, &end, "/", NULL));
    SSF_ASSERT(memcmp(_jsOut, "/", 2) == 0);

    memset((void *)path, 0, sizeof(path));
    SSF_GPATH_SET_KEY(path[0], "a\"");
    SSF_ASSERT(SSFJsonGetType("{\"a\":1}", path) == SSF_JSON_TYPE_ERROR);

    memset((void *)path, 0, sizeof(path));
    SSF_GPATH_SET_KEY(path[0], "a\":");
    SSF_ASSERT(SSFJsonGetType("{\"a\":1}", path) == SSF_JSON_TYPE_ERROR);

    memset((void *)path, 0, sizeof(path));
    SSF_GPATH_SET_KEY(path[0], "ab\"");
    SSF_ASSERT(SSFJsonGetType("{\"ab\":1}", path) == SSF_JSON_TYPE_ERROR);

    memset((void *)path, 0, sizeof(path));
    SSF_GPATH_SET_KEY(path[0], "a");
    SSF_GPATH_SET_KEY(path[1], "b\"");
    SSF_ASSERT(SSFJsonGetType("{\"a\":{\"b\":2}}", path) == SSF_JSON_TYPE_ERROR);

    {
        char strOut[10];
        size_t strOutLen;

        memset((void *)path, 0, sizeof(path));
        SSF_GPATH_SET_KEY(path[0], "k");
        memset(strOut, 0x55, sizeof(strOut));
        SSF_ASSERT_TEST(SSFJsonGetString("{\"k\":\"\\nABCD\"}", path, strOut,
                                         SSF_MIN(sizeof(strOut), 0), &strOutLen));
        memset(strOut, 0x55, sizeof(strOut));
        SSF_ASSERT(SSFJsonGetString("{\"k\":\"\\nABCD\"}", path, strOut, SSF_MIN(sizeof(strOut), 1),
                                    &strOutLen) == false);
        memset(strOut, 0x55, sizeof(strOut));
        SSF_ASSERT(SSFJsonGetString("{\"k\":\"\\nABCD\"}", path, strOut, SSF_MIN(sizeof(strOut), 5),
                                    &strOutLen) == false);
        memset(strOut, 0x55, sizeof(strOut));
        SSF_ASSERT(SSFJsonGetString("{\"k\":\"\\nABCD\"}", path, strOut, SSF_MIN(sizeof(strOut), 6),
                                    &strOutLen));
        SSF_ASSERT(strOutLen == 5);
        SSF_ASSERT(memcmp("\nABCD", strOut, strOutLen + 1) == 0);
    }

    /* Verify SSFJsonGetString \uXXXX decoding succeeds with exactly-sized output buffer */
    {
        char strOut[10];
        size_t strOutLen;

        memset((void *)path, 0, sizeof(path));
        SSF_GPATH_SET_KEY(path[0], "k");

        /* AWSPROV-G10: \u1141 is U+1141, 3 UTF-8 bytes; it needs outSize 4 for data + null */
        memset(strOut, 0x55, sizeof(strOut));
        SSF_ASSERT(SSFJsonGetString("{\"k\":\"\\u1141\"}", path, strOut, 4, &strOutLen) == true);
        SSF_ASSERT(strOutLen == 3);
        SSF_ASSERT(memcmp(strOut, "\xe1\x85\x81", 4) == 0);
        SSF_ASSERT(SSFJsonGetString("{\"k\":\"\\u1141\"}", path, strOut, 3, &strOutLen) == false);

        /* \u0041 is one byte, "A": outSize 2 fits it and the null, 1 does not */
        memset(strOut, 0x55, sizeof(strOut));
        SSF_ASSERT(SSFJsonGetString("{\"k\":\"\\u0041\"}", path, strOut, 2, &strOutLen) == true);
        SSF_ASSERT((strOutLen == 1) && (strcmp(strOut, "A") == 0));
        SSF_ASSERT(SSFJsonGetString("{\"k\":\"\\u0041\"}", path, strOut, 1, &strOutLen) == false);
    }

    /* SSFJsonGetString with outLen == NULL */
    {
        char strOut[10];

        memset((void *)path, 0, sizeof(path));
        SSF_GPATH_SET_KEY(path[0], "k");
        memset(strOut, 0x55, sizeof(strOut));
        SSF_ASSERT(SSFJsonGetString("{\"k\":\"hello\"}", path, strOut, sizeof(strOut), NULL));
        SSF_ASSERT(memcmp(strOut, "hello", 6) == 0);
    }

    /* SSFJsonGetString decoding each escape type individually */
    {
        char strOut[10];
        size_t strOutLen;

        memset((void *)path, 0, sizeof(path));
        SSF_GPATH_SET_KEY(path[0], "k");

        SSF_ASSERT(SSFJsonGetString("{\"k\":\"\\r\"}", path, strOut, sizeof(strOut), &strOutLen));
        SSF_ASSERT(strOutLen == 1); SSF_ASSERT(strOut[0] == '\r');
        SSF_ASSERT(SSFJsonGetString("{\"k\":\"\\t\"}", path, strOut, sizeof(strOut), &strOutLen));
        SSF_ASSERT(strOutLen == 1); SSF_ASSERT(strOut[0] == '\t');
        SSF_ASSERT(SSFJsonGetString("{\"k\":\"\\f\"}", path, strOut, sizeof(strOut), &strOutLen));
        SSF_ASSERT(strOutLen == 1); SSF_ASSERT(strOut[0] == '\f');
        SSF_ASSERT(SSFJsonGetString("{\"k\":\"\\b\"}", path, strOut, sizeof(strOut), &strOutLen));
        SSF_ASSERT(strOutLen == 1); SSF_ASSERT(strOut[0] == '\b');
        SSF_ASSERT(SSFJsonGetString("{\"k\":\"\\/\"}", path, strOut, sizeof(strOut), &strOutLen));
        SSF_ASSERT(strOutLen == 1); SSF_ASSERT(strOut[0] == '/');
        SSF_ASSERT(SSFJsonGetString("{\"k\":\"\\\\\"}", path, strOut, sizeof(strOut), &strOutLen));
        SSF_ASSERT(strOutLen == 1); SSF_ASSERT(strOut[0] == '\\');
        SSF_ASSERT(SSFJsonGetString("{\"k\":\"\\\"\"}", path, strOut, sizeof(strOut), &strOutLen));
        SSF_ASSERT(strOutLen == 1); SSF_ASSERT(strOut[0] == '"');
    }

    /* SSFJsonGetString with empty string value */
    {
        char strOut[10];
        size_t strOutLen;

        memset((void *)path, 0, sizeof(path));
        SSF_GPATH_SET_KEY(path[0], "k");
        strOutLen = 99;
        memset(strOut, 0x55, sizeof(strOut));
        SSF_ASSERT(SSFJsonGetString("{\"k\":\"\"}", path, strOut, sizeof(strOut), &strOutLen));
        SSF_ASSERT(strOutLen == 0);
        SSF_ASSERT(strOut[0] == 0);
    }

    /* SSFJsonPrintCString with control characters (non-printable -> \u00XX) */
    {
        char js[64];
        bool comma = false;

        SSF_ASSERT(SSFJsonPrintCString(js, sizeof(js), 0, &end, "\x01", &comma));
        SSF_ASSERT(memcmp(js, "\\u0001", 6) == 0);
        comma = false;
        SSF_ASSERT(SSFJsonPrintCString(js, sizeof(js), 0, &end, "\x1F", &comma));
        SSF_ASSERT(memcmp(js, "\\u001F", 6) == 0);
        /* AWSPROV-G10: a byte that is not part of well-formed UTF-8 is refused */
        comma = false;
        SSF_ASSERT(SSFJsonPrintCString(js, sizeof(js), 0, &end, "\x80", &comma) == false);
        comma = false;
        SSF_ASSERT(SSFJsonPrintCString(js, sizeof(js), 0, &end, "\xFF", &comma) == false);
    }

    /* SSFJsonIsValid with various malformed JSON inputs */
    SSF_ASSERT(SSFJsonIsValid("") == false);
    SSF_ASSERT(SSFJsonIsValid("{") == false);
    SSF_ASSERT(SSFJsonIsValid("}") == false);
    SSF_ASSERT(SSFJsonIsValid("[") == false);
    SSF_ASSERT(SSFJsonIsValid("]") == false);
    SSF_ASSERT(SSFJsonIsValid("{\"k\"") == false);
    SSF_ASSERT(SSFJsonIsValid("{\"k\":}") == false);
    SSF_ASSERT(SSFJsonIsValid("{\"k\":1,}") == false);
    SSF_ASSERT(SSFJsonIsValid("{,}") == false);
    SSF_ASSERT(SSFJsonIsValid("123") == false);
    SSF_ASSERT(SSFJsonIsValid("\"hello\"") == false);
    SSF_ASSERT(SSFJsonIsValid("null") == false);
    SSF_ASSERT(SSFJsonIsValid("{}"));
    SSF_ASSERT(SSFJsonIsValid("[]"));
    SSF_ASSERT(SSFJsonIsValid("{\"k\":1}"));

    /* Top-level array parsing */
    {
        size_t aidx;

        memset((void *)path, 0, sizeof(path));
        SSF_GPATH_SET_INDEX(path[0], &aidx);

        SSF_ASSERT(SSFJsonIsValid("[1,2,3]"));

        aidx = 0;
        SSF_ASSERT(SSFJsonGetType("[1,2,3]", path) == SSF_JSON_TYPE_NUMBER);
        aidx = 2;
        SSF_ASSERT(SSFJsonGetType("[1,2,3]", path) == SSF_JSON_TYPE_NUMBER);
        aidx = 3;
        SSF_ASSERT(SSFJsonGetType("[1,2,3]", path) == SSF_JSON_TYPE_ERROR);

        aidx = 0;
        SSF_ASSERT(SSFJsonGetType("[true,false,null]", path) == SSF_JSON_TYPE_TRUE);
        aidx = 1;
        SSF_ASSERT(SSFJsonGetType("[true,false,null]", path) == SSF_JSON_TYPE_FALSE);
        aidx = 2;
        SSF_ASSERT(SSFJsonGetType("[true,false,null]", path) == SSF_JSON_TYPE_NULL);
    }

    /* SSFJsonPrintInt/SSFJsonPrintUInt returning false for insufficient buffer */
    {
        char js[4];

        /* size=1 fails (SSFDecIntToStr can't fit digit + null), size=2 succeeds */
        SSF_ASSERT(SSFJsonPrintInt(js, 1, 0, &end, 0, NULL) == false);
        SSF_ASSERT(SSFJsonPrintInt(js, 2, 0, &end, 0, NULL));
        SSF_ASSERT(SSFJsonPrintUInt(js, 1, 0, &end, 0, NULL) == false);
        SSF_ASSERT(SSFJsonPrintUInt(js, 2, 0, &end, 0, NULL));
        /* start == size fails */
        SSF_ASSERT(SSFJsonPrintInt(js, 3, 3, &end, 0, NULL) == false);
        SSF_ASSERT(SSFJsonPrintUInt(js, 3, 3, &end, 0, NULL) == false);
    }

    /* Round-trip: generate JSON then parse values back */
    {
        char js[128];

        SSF_ASSERT(SSFJsonPrintObject(js, sizeof(js), 0, &end, NULL, NULL, NULL));
        SSF_ASSERT(SSFJsonIsValid(js));
        SSF_ASSERT(memcmp(js, "{}", 3) == 0);

        SSF_ASSERT(SSFJsonPrintArray(js, sizeof(js), 0, &end, NULL, NULL, NULL));
        SSF_ASSERT(SSFJsonIsValid(js));
        SSF_ASSERT(memcmp(js, "[]", 3) == 0);
    }

#if SSF_JSON_GOBJ_ENABLE == 1
    /* Test SSFJsonGObjCreate */
    SSF_ASSERT_TEST(SSFJsonGObjCreate(NULL, NULL, 8));
    {
        SSFGObj_t *gNull = NULL;
        SSF_ASSERT_TEST(SSFJsonGObjCreate(NULL, &gNull, 8));
    }

    /* Invalid JSON */
    {
        SSFGObj_t *g = NULL;
        SSF_ASSERT(SSFJsonGObjCreate("{bad}", &g, 8) == false);
        SSF_ASSERT(SSFJsonGObjCreate("", &g, 8) == false);
    }

    /* Empty object */
    {
        SSFGObj_t *g = NULL;
        SSF_ASSERT(SSFJsonGObjCreate("{}", &g, 8));
        SSF_ASSERT(SSFGObjGetType(g) == SSF_OBJ_TYPE_OBJECT);
        SSFGObjDeInit(&g);
        _SSF_JSON_UT_GOBJ_BALANCED();
    }

    /* Empty array */
    {
        SSFGObj_t *g = NULL;
        SSF_ASSERT(SSFJsonGObjCreate("[]", &g, 8));
        SSF_ASSERT(SSFGObjGetType(g) == SSF_OBJ_TYPE_ARRAY);
        SSFGObjDeInit(&g);
        _SSF_JSON_UT_GOBJ_BALANCED();
    }

    /* Object with string value */
    {
        SSFGObj_t *g = NULL;
        SSFGObj_t *parent = NULL;
        SSFGObj_t *child = NULL;
        char val[64];

        SSF_ASSERT(SSFJsonGObjCreate("{\"key\":\"value\"}", &g, 8));
        SSF_ASSERT(SSFGObjGetType(g) == SSF_OBJ_TYPE_OBJECT);
        memset((void *)gpath, 0, sizeof(gpath));
        SSF_GPATH_SET_KEY(gpath[0], "key");
        SSF_ASSERT(SSFGObjFindPath(g, gpath, &parent, &child));
        SSF_ASSERT(SSFGObjGetType(child) == SSF_OBJ_TYPE_STR);
        SSF_ASSERT(SSFGObjGetString(child, val, sizeof(val)));
        SSF_ASSERT(strcmp(val, "value") == 0);
        SSFGObjDeInit(&g);
        _SSF_JSON_UT_GOBJ_BALANCED();
    }

    /* Object with integer value */
    {
        SSFGObj_t *g = NULL;
        SSFGObj_t *parent = NULL;
        SSFGObj_t *child = NULL;
        int64_t intVal;

        SSF_ASSERT(SSFJsonGObjCreate("{\"num\":-42}", &g, 8));
        memset((void *)gpath, 0, sizeof(gpath));
        SSF_GPATH_SET_KEY(gpath[0], "num");
        SSF_ASSERT(SSFGObjFindPath(g, gpath, &parent, &child));
        SSF_ASSERT(SSFGObjGetType(child) == SSF_OBJ_TYPE_INT);
        SSF_ASSERT(SSFGObjGetInt(child, &intVal));
        SSF_ASSERT(intVal == -42);
        SSFGObjDeInit(&g);
        _SSF_JSON_UT_GOBJ_BALANCED();
    }

    /* Object with bool and null values */
    {
        SSFGObj_t *g = NULL;
        SSFGObj_t *parent = NULL;
        SSFGObj_t *child = NULL;
        bool bVal;

        SSF_ASSERT(SSFJsonGObjCreate("{\"a\":true,\"b\":false,\"c\":null}", &g, 8));

        memset((void *)gpath, 0, sizeof(gpath));
        SSF_GPATH_SET_KEY(gpath[0], "a");
        parent = NULL; child = NULL;
        SSF_ASSERT(SSFGObjFindPath(g, gpath, &parent, &child));
        SSF_ASSERT(SSFGObjGetType(child) == SSF_OBJ_TYPE_BOOL);
        SSF_ASSERT(SSFGObjGetBool(child, &bVal));
        SSF_ASSERT(bVal == true);

        memset((void *)gpath, 0, sizeof(gpath));
        SSF_GPATH_SET_KEY(gpath[0], "b");
        parent = NULL; child = NULL;
        SSF_ASSERT(SSFGObjFindPath(g, gpath, &parent, &child));
        SSF_ASSERT(SSFGObjGetBool(child, &bVal));
        SSF_ASSERT(bVal == false);

        memset((void *)gpath, 0, sizeof(gpath));
        SSF_GPATH_SET_KEY(gpath[0], "c");
        parent = NULL; child = NULL;
        SSF_ASSERT(SSFGObjFindPath(g, gpath, &parent, &child));
        SSF_ASSERT(SSFGObjGetType(child) == SSF_OBJ_TYPE_NULL);

        SSFGObjDeInit(&g);
        _SSF_JSON_UT_GOBJ_BALANCED();
    }

    /* Array with mixed types */
    {
        SSFGObj_t *g = NULL;
        SSFGObj_t *parent = NULL;
        SSFGObj_t *child = NULL;
        char val[64];
        int64_t intVal;
        size_t idx;

        SSF_ASSERT(SSFJsonGObjCreate("[\"hello\",123,true]", &g, 8));
        SSF_ASSERT(SSFGObjGetType(g) == SSF_OBJ_TYPE_ARRAY);

        memset((void *)gpath, 0, sizeof(gpath));
        idx = 0; SSF_GPATH_SET_INDEX(gpath[0], &idx);
        parent = NULL; child = NULL;
        SSF_ASSERT(SSFGObjFindPath(g, gpath, &parent, &child));
        SSF_ASSERT(SSFGObjGetString(child, val, sizeof(val)));
        SSF_ASSERT(strcmp(val, "hello") == 0);

        memset((void *)gpath, 0, sizeof(gpath));
        idx = 1; SSF_GPATH_SET_INDEX(gpath[0], &idx);
        parent = NULL; child = NULL;
        SSF_ASSERT(SSFGObjFindPath(g, gpath, &parent, &child));
        SSF_ASSERT(SSFGObjGetInt(child, &intVal));
        SSF_ASSERT(intVal == 123);

        memset((void *)gpath, 0, sizeof(gpath));
        idx = 2; SSF_GPATH_SET_INDEX(gpath[0], &idx);
        parent = NULL; child = NULL;
        SSF_ASSERT(SSFGObjFindPath(g, gpath, &parent, &child));
        SSF_ASSERT(SSFGObjGetType(child) == SSF_OBJ_TYPE_BOOL);

        SSFGObjDeInit(&g);
        _SSF_JSON_UT_GOBJ_BALANCED();
    }

    /* Nested object */
    {
        SSFGObj_t *g = NULL;
        SSFGObj_t *parent = NULL;
        SSFGObj_t *child = NULL;
        char val[64];

        SSF_ASSERT(SSFJsonGObjCreate("{\"outer\":{\"inner\":\"deep\"}}", &g, 8));

        memset((void *)gpath, 0, sizeof(gpath));
        SSF_GPATH_SET_KEY(gpath[0], "outer"); SSF_GPATH_SET_KEY(gpath[1], "inner");
        parent = NULL; child = NULL;
        SSF_ASSERT(SSFGObjFindPath(g, gpath, &parent, &child));
        SSF_ASSERT(SSFGObjGetString(child, val, sizeof(val)));
        SSF_ASSERT(strcmp(val, "deep") == 0);

        SSFGObjDeInit(&g);
        _SSF_JSON_UT_GOBJ_BALANCED();
    }

    /* String with escape sequences */
    {
        SSFGObj_t *g = NULL;
        SSFGObj_t *parent = NULL;
        SSFGObj_t *child = NULL;
        char val[64];

        SSF_ASSERT(SSFJsonGObjCreate("{\"k\":\"a\\tb\\nc\"}", &g, 8));
        memset((void *)gpath, 0, sizeof(gpath));
        SSF_GPATH_SET_KEY(gpath[0], "k");
        parent = NULL; child = NULL;
        SSF_ASSERT(SSFGObjFindPath(g, gpath, &parent, &child));
        SSF_ASSERT(SSFGObjGetString(child, val, sizeof(val)));
        SSF_ASSERT(strcmp(val, "a\tb\nc") == 0);

        SSFGObjDeInit(&g);
        _SSF_JSON_UT_GOBJ_BALANCED();
    }

    /* Whitespace in JSON */
    {
        SSFGObj_t *g = NULL;
        SSFGObj_t *parent = NULL;
        SSFGObj_t *child = NULL;
        int64_t intVal;

        SSF_ASSERT(SSFJsonGObjCreate("  { \"x\" : 1 , \"y\" : 2 }  ", &g, 8));

        memset((void *)gpath, 0, sizeof(gpath));
        SSF_GPATH_SET_KEY(gpath[0], "x");
        parent = NULL; child = NULL;
        SSF_ASSERT(SSFGObjFindPath(g, gpath, &parent, &child));
        SSF_ASSERT(SSFGObjGetInt(child, &intVal));
        SSF_ASSERT(intVal == 1);

        memset((void *)gpath, 0, sizeof(gpath));
        SSF_GPATH_SET_KEY(gpath[0], "y");
        parent = NULL; child = NULL;
        SSF_ASSERT(SSFGObjFindPath(g, gpath, &parent, &child));
        SSF_ASSERT(SSFGObjGetInt(child, &intVal));
        SSF_ASSERT(intVal == 2);

        SSFGObjDeInit(&g);
        _SSF_JSON_UT_GOBJ_BALANCED();
    }

    /* Test SSFJsonGObjPrint */
    SSF_ASSERT_TEST(SSFJsonGObjPrint(NULL, _jsOut, sizeof(_jsOut), &end));

    /* Empty object */
    {
        SSFGObj_t *g = NULL;
        size_t len;

        SSF_ASSERT(SSFGObjInit(&g, 8u));
        SSF_ASSERT(SSFGObjSetObject(g));
        SSF_ASSERT(SSFJsonGObjPrint(g, _jsOut, sizeof(_jsOut), &len));
        SSF_ASSERT(strcmp(_jsOut, "{}") == 0);
        SSF_ASSERT(len == 2);
        SSFGObjDeInit(&g);
        _SSF_JSON_UT_GOBJ_BALANCED();
    }

    /* Empty array */
    {
        SSFGObj_t *g = NULL;
        size_t len;

        SSF_ASSERT(SSFGObjInit(&g, 8u));
        SSF_ASSERT(SSFGObjSetArray(g));
        SSF_ASSERT(SSFJsonGObjPrint(g, _jsOut, sizeof(_jsOut), &len));
        SSF_ASSERT(strcmp(_jsOut, "[]") == 0);
        SSF_ASSERT(len == 2);
        SSFGObjDeInit(&g);
        _SSF_JSON_UT_GOBJ_BALANCED();
    }

    /* Object with string value */
    {
        SSFGObj_t *g = NULL;
        SSFGObj_t *c = NULL;
        size_t len;

        SSF_ASSERT(SSFGObjInit(&g, 8u));
        SSF_ASSERT(SSFGObjSetObject(g));
        SSF_ASSERT(SSFGObjInit(&c, 0u));
        SSF_ASSERT(SSFGObjSetLabel(c, "key"));
        SSF_ASSERT(SSFGObjSetString(c, "value"));
        SSF_ASSERT(SSFGObjInsertChild(g, c));

        SSF_ASSERT(SSFJsonGObjPrint(g, _jsOut, sizeof(_jsOut), &len));
        SSF_ASSERT(strcmp(_jsOut, "{\"key\":\"value\"}") == 0);
        SSFGObjDeInit(&g);
        _SSF_JSON_UT_GOBJ_BALANCED();
    }

    /* Object with int, bool, null */
    {
        SSFGObj_t *g = NULL;
        SSFGObj_t *c = NULL;
        size_t len;

        SSF_ASSERT(SSFGObjInit(&g, 8u));
        SSF_ASSERT(SSFGObjSetObject(g));

        SSF_ASSERT(SSFGObjInit(&c, 0u));
        SSF_ASSERT(SSFGObjSetLabel(c, "n"));
        SSF_ASSERT(SSFGObjSetInt(c, -42));
        SSF_ASSERT(SSFGObjInsertChild(g, c));

        c = NULL;
        SSF_ASSERT(SSFGObjInit(&c, 0u));
        SSF_ASSERT(SSFGObjSetLabel(c, "b"));
        SSF_ASSERT(SSFGObjSetBool(c, true));
        SSF_ASSERT(SSFGObjInsertChild(g, c));

        c = NULL;
        SSF_ASSERT(SSFGObjInit(&c, 0u));
        SSF_ASSERT(SSFGObjSetLabel(c, "z"));
        SSF_ASSERT(SSFGObjSetNull(c));
        SSF_ASSERT(SSFGObjInsertChild(g, c));

        SSF_ASSERT(SSFJsonGObjPrint(g, _jsOut, sizeof(_jsOut), &len));
        SSF_ASSERT(strcmp(_jsOut, "{\"n\":-42,\"b\":true,\"z\":null}") == 0);
        SSFGObjDeInit(&g);
        _SSF_JSON_UT_GOBJ_BALANCED();
    }

    /* Array with mixed types */
    {
        SSFGObj_t *g = NULL;
        SSFGObj_t *c = NULL;
        size_t len;

        SSF_ASSERT(SSFGObjInit(&g, 8u));
        SSF_ASSERT(SSFGObjSetArray(g));

        SSF_ASSERT(SSFGObjInit(&c, 0u));
        SSF_ASSERT(SSFGObjSetString(c, "hello"));
        SSF_ASSERT(SSFGObjInsertChild(g, c));

        c = NULL;
        SSF_ASSERT(SSFGObjInit(&c, 0u));
        SSF_ASSERT(SSFGObjSetInt(c, 123));
        SSF_ASSERT(SSFGObjInsertChild(g, c));

        c = NULL;
        SSF_ASSERT(SSFGObjInit(&c, 0u));
        SSF_ASSERT(SSFGObjSetBool(c, false));
        SSF_ASSERT(SSFGObjInsertChild(g, c));

        SSF_ASSERT(SSFJsonGObjPrint(g, _jsOut, sizeof(_jsOut), &len));
        SSF_ASSERT(strcmp(_jsOut, "[\"hello\",123,false]") == 0);
        SSFGObjDeInit(&g);
        _SSF_JSON_UT_GOBJ_BALANCED();
    }

    /* Nested object */
    {
        SSFGObj_t *g = NULL;
        SSFGObj_t *inner = NULL;
        SSFGObj_t *c = NULL;
        size_t len;

        SSF_ASSERT(SSFGObjInit(&g, 8u));
        SSF_ASSERT(SSFGObjSetObject(g));

        SSF_ASSERT(SSFGObjInit(&inner, 8u));
        SSF_ASSERT(SSFGObjSetLabel(inner, "outer"));
        SSF_ASSERT(SSFGObjSetObject(inner));

        SSF_ASSERT(SSFGObjInit(&c, 0u));
        SSF_ASSERT(SSFGObjSetLabel(c, "inner"));
        SSF_ASSERT(SSFGObjSetString(c, "deep"));
        SSF_ASSERT(SSFGObjInsertChild(inner, c));

        SSF_ASSERT(SSFGObjInsertChild(g, inner));

        SSF_ASSERT(SSFJsonGObjPrint(g, _jsOut, sizeof(_jsOut), &len));
        SSF_ASSERT(strcmp(_jsOut, "{\"outer\":{\"inner\":\"deep\"}}") == 0);
        SSFGObjDeInit(&g);
        _SSF_JSON_UT_GOBJ_BALANCED();
    }

    /* Buffer too small */
    {
        SSFGObj_t *g = NULL;
        size_t len;

        SSF_ASSERT(SSFGObjInit(&g, 8u));
        SSF_ASSERT(SSFGObjSetObject(g));

        /* "{}" needs 3 bytes (including null) */
        SSF_ASSERT(SSFJsonGObjPrint(g, _jsOut, 2, &len) == false);
        SSF_ASSERT(SSFJsonGObjPrint(g, _jsOut, 3, &len));

        SSFGObjDeInit(&g);
        _SSF_JSON_UT_GOBJ_BALANCED();
    }

    /* Round-trip: JSON -> gobj -> JSON */
    {
        SSFGObj_t *g = NULL;
        size_t len;
        const char *src = "{\"a\":1,\"b\":\"hello\",\"c\":true,\"d\":null}";

        SSF_ASSERT(SSFJsonGObjCreate(src, &g, 8));
        SSF_ASSERT(SSFJsonGObjPrint(g, _jsOut, sizeof(_jsOut), &len));
        SSF_ASSERT(strcmp(_jsOut, src) == 0);
        SSFGObjDeInit(&g);
        _SSF_JSON_UT_GOBJ_BALANCED();
    }
#endif /* SSF_JSON_GOBJ_ENABLE */

    /* ---- Parser-side rejects ----------------------------------------------------------- */
    /* Each malformed token sits in a one-element array so the inner reject branch is reached */
    {
        char sOut[64];
        size_t lenOut;
        SSFGPath_t cPath[SSF_JSON_CONFIG_MAX_IN_DEPTH + 1] = { { SSF_GPATH_KEY, { "k" } } };

        /* ssfjson.c:106 - non-zero "0" must be followed by '.', 'e', ',', ']', '}', or WS. */
        SSF_ASSERT(SSFJsonIsValid("[01]") == false);
        /* Sanity: "0" alone is fine, "0.5" is fine. */
        SSF_ASSERT(SSFJsonIsValid("[0]") == true);
        SSF_ASSERT(SSFJsonIsValid("[0.5]") == true);

        /* ssfjson.c:140 - bad escape (\z) inside a string. */
        SSF_ASSERT(SSFJsonIsValid("[\"\\z\"]") == false);

        /* ssfjson.c:144-147 - \u escape with non-hex in each of the 4 hex positions. */
        SSF_ASSERT(SSFJsonIsValid("[\"\\uX234\"]") == false);
        SSF_ASSERT(SSFJsonIsValid("[\"\\u1X34\"]") == false);
        SSF_ASSERT(SSFJsonIsValid("[\"\\u12X4\"]") == false);
        SSF_ASSERT(SSFJsonIsValid("[\"\\u123X\"]") == false);

        /* Sanity: 4-hex \u accepts. */
        SSF_ASSERT(SSFJsonIsValid("[\"\\u00FF\"]") == true);

        /* ssfjson.c:197 - object missing comma between members. */
        SSF_ASSERT(SSFJsonIsValid("{\"a\":1 \"b\":2}") == false);

        /* Array missing comma between elements. */
        SSF_ASSERT(SSFJsonIsValid("[1 2]") == false);

        /* Object/array unterminated. */
        SSF_ASSERT(SSFJsonIsValid("{\"a\":1") == false);
        SSF_ASSERT(SSFJsonIsValid("[1,2") == false);

        /* GetString on a key whose value is not a string returns false. */
        SSF_ASSERT(SSFJsonGetString("{\"k\":123}", cPath,
                                    sOut, sizeof(sOut), &lenOut) == false);

        /* GetString unescape: each escape sequence maps through ssfjson.c lines 410-414.   */
        SSF_ASSERT(SSFJsonGetString("{\"k\":\"a\\nb\\rc\\td\\fe\\bf\\\\g\\\"h\\/i\"}",
                                    cPath, sOut, sizeof(sOut), &lenOut) == true);
        SSF_ASSERT(strcmp(sOut, "a\nb\rc\td\fe\bf\\g\"h/i") == 0);

        /* \uXXXX with 4 valid hex digits unescapes to UTF-8 (U+00FF is C3 BF) */
        SSF_ASSERT(SSFJsonGetString("{\"k\":\"\\u00FF\"}", cPath,
                                    sOut, sizeof(sOut), &lenOut) == true);
        SSF_ASSERT((lenOut == 2u) && (memcmp(sOut, "\xc3\xbf", 3) == 0));
    }

    /* ---- Printer-side escape and buffer-overflow paths --------------------------------- */
    {
        char buf[16];

        /* ssfjson.c:595-601 - PrintCString writes each escape pattern. */
        end = 0;
        SSF_ASSERT(SSFJsonPrintCString(_jsOut, sizeof(_jsOut), 0, &end,
                                       "a\\b\"c\rd\ne\tf\bg\fh", NULL) == true);
        /* Spot-check: each escape was emitted as a 2-char sequence. */
        SSF_ASSERT(strstr(_jsOut, "\\\\") != NULL);
        SSF_ASSERT(strstr(_jsOut, "\\\"") != NULL);
        SSF_ASSERT(strstr(_jsOut, "\\r") != NULL);
        SSF_ASSERT(strstr(_jsOut, "\\n") != NULL);
        SSF_ASSERT(strstr(_jsOut, "\\t") != NULL);
        SSF_ASSERT(strstr(_jsOut, "\\b") != NULL);
        SSF_ASSERT(strstr(_jsOut, "\\f") != NULL);

        /* A non-ASCII character needs the 6-byte \u00XX form, which a 4-byte buffer cannot fit */
        end = 0;
        SSF_ASSERT(SSFJsonPrintCString(buf, 4u, 0, &end, "\xFF", NULL) == false);

        /* ssfjson.c:761 - PrintInt rejects when output buffer too small. */
        end = 0;
        SSF_ASSERT(SSFJsonPrintInt(buf, 2u, 0, &end, 12345, NULL) == false);

        /* ssfjson.c:780 - PrintUInt same. */
        end = 0;
        SSF_ASSERT(SSFJsonPrintUInt(buf, 2u, 0, &end, 12345u, NULL) == false);

        /* ssfjson.c:671 - PrintHex rejects when buffer too small. */
        {
            uint8_t inHex[8] = { 0xDEu, 0xADu, 0xBEu, 0xEFu, 0u, 0u, 0u, 0u };
            end = 0;
            SSF_ASSERT(SSFJsonPrintHex(buf, 4u, 0, &end, inHex, 4u, false, NULL) == false);
        }

        /* ssfjson.c:693 - PrintBase64 rejects when buffer too small. */
        {
            uint8_t inB64[3] = { 0u, 1u, 2u };
            end = 0;
            SSF_ASSERT(SSFJsonPrintBase64(buf, 4u, 0, &end, inB64, 3u, NULL) == false);
        }
    }

    _SSFJsonUTFullBuffer();

#if SSF_JSON_GOBJ_ENABLE == 1
    /* ---- GObj parser: each value type round-trips through an array wrapper. ------------ */
    /* Scalars sit inside [...] (top level must be a container) and round-trip via GObjPrint */
    {
        SSFGObj_t *g = NULL;
        size_t outLen;

        /* Round-trip STR, INT, BOOL true/false and NULL through an object wrapper */
        {
            const char *cases[] = {
                "{\"k\":\"abc\"}",           /* STR                                  */
                "{\"k\":\"a\\nb\"}",        /* STR with embedded escape (line 957)  */
                "{\"k\":42}",                /* INT (line 988)                       */
                "{\"k\":true}",              /* BOOL true (line 1006)                */
                "{\"k\":false}",             /* BOOL false (line 1010)               */
                "{\"k\":null}"               /* NULL literal (line 1013)             */
            };
            size_t ci;
            for (ci = 0; ci < sizeof(cases) / sizeof(cases[0]); ci++) {
                g = NULL;
                SSF_ASSERT(SSFJsonGObjCreate(cases[ci], &g, 8u) == true);
                outLen = 0;
                SSF_ASSERT(SSFJsonGObjPrint(g, _jsOut, sizeof(_jsOut), &outLen) == true);
                SSFGObjDeInit(&g);
                _SSF_JSON_UT_GOBJ_BALANCED();
            }
        }
#if SSF_JSON_CONFIG_ENABLE_FLOAT_PARSE == 1
        /* Number with '.' or 'e' triggers the float-parse path (lines 979/983). */
        SSF_ASSERT(SSFJsonGObjCreate("{\"k\":1.5}", &g, 8u) == true);
        SSFGObjDeInit(&g);
        _SSF_JSON_UT_GOBJ_BALANCED();
        SSF_ASSERT(SSFJsonGObjCreate("{\"k\":1e10}", &g, 8u) == true);
        SSFGObjDeInit(&g);
        _SSF_JSON_UT_GOBJ_BALANCED();
#endif /* SSF_JSON_CONFIG_ENABLE_FLOAT_PARSE */

        /* Empty object / array. */
        SSF_ASSERT(SSFJsonGObjCreate("{}", &g, 8u) == true);
        SSFGObjDeInit(&g);
        _SSF_JSON_UT_GOBJ_BALANCED();
        SSF_ASSERT(SSFJsonGObjCreate("[]", &g, 8u) == true);
        SSFGObjDeInit(&g);
        _SSF_JSON_UT_GOBJ_BALANCED();

        /* Object with bad key (key not a string -> _SSFJsonString fails at line 890). */
        SSF_ASSERT(SSFJsonGObjCreate("{1:2}", &g, 8u) == false);
        _SSF_JSON_UT_GOBJ_BALANCED();

        /* Object key without colon (line 896). */
        SSF_ASSERT(SSFJsonGObjCreate("{\"a\" 1}", &g, 8u) == false);
        _SSF_JSON_UT_GOBJ_BALANCED();

        /* Array with bad element (line 936 -> _SSFJsonGObjValue fails on garbage). */
        SSF_ASSERT(SSFJsonGObjCreate("[zzz]", &g, 8u) == false);
        _SSF_JSON_UT_GOBJ_BALANCED();
    }
#endif /* SSF_JSON_GOBJ_ENABLE */
}
#endif /* SSF_CONFIG_JSON_UNIT_TEST */

