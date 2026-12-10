/* --------------------------------------------------------------------------------------------- */
/* Small System Framework                                                                        */
/*                                                                                               */
/* ssfjson.h                                                                                     */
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
#ifndef SSF_JSON_H_INCLUDE
#define SSF_JSON_H_INCLUDE

#ifdef __cplusplus
extern "C" {
#endif

#include <stdint.h>
#include <stdbool.h>
#include "ssfport.h"
#include "ssfgpath.h"

/* --------------------------------------------------------------------------------------------- */
/* Defines                                                                                       */
/* --------------------------------------------------------------------------------------------- */
typedef enum
{
    SSF_JSON_TYPE_MIN = -1,
    SSF_JSON_TYPE_ERROR,
    SSF_JSON_TYPE_STRING,
    SSF_JSON_TYPE_NUMBER,
    SSF_JSON_TYPE_OBJECT,
    SSF_JSON_TYPE_ARRAY,
    SSF_JSON_TYPE_TRUE,
    SSF_JSON_TYPE_FALSE,
    SSF_JSON_TYPE_NULL,
    SSF_JSON_TYPE_MAX,
} SSFJsonType_t;


#if SSF_JSON_CONFIG_ENABLE_FLOAT_GEN == 1
typedef enum
{
    SSF_JSON_FLT_FMT_MIN = -1,
    SSF_JSON_FLT_FMT_PREC_0,
    SSF_JSON_FLT_FMT_PREC_1,
    SSF_JSON_FLT_FMT_PREC_2,
    SSF_JSON_FLT_FMT_PREC_3,
    SSF_JSON_FLT_FMT_PREC_4,
    SSF_JSON_FLT_FMT_PREC_5,
    SSF_JSON_FLT_FMT_PREC_6,
    SSF_JSON_FLT_FMT_PREC_7,
    SSF_JSON_FLT_FMT_PREC_8,
    SSF_JSON_FLT_FMT_PREC_9,
    SSF_JSON_FLT_FMT_STD,
    SSF_JSON_FLT_FMT_SHORT,
    SSF_JSON_FLT_FMT_MAX,
} SSFJsonFltFmt_t;
#endif /* SSF_JSON_CONFIG_ENABLE_FLOAT_GEN */

typedef bool (*SSFJsonPrintFn_t)(char *jsStrOut, size_t jsStrSize, size_t start, size_t *endOut,
                                 void *ctx);

/* --------------------------------------------------------------------------------------------- */
/* External interface                                                                            */
/* --------------------------------------------------------------------------------------------- */
/* Parser */
bool SSFJsonIsValid(SSFCStrIn_t jsStr);
SSFJsonType_t SSFJsonGetType(SSFCStrIn_t jsStr, const SSFGPath_t *path);
bool SSFJsonGetString(SSFCStrIn_t jsStr, const SSFGPath_t *path, SSFCStrOut_t strOut,
                      size_t strSize, size_t *strLenOut);
#if SSF_JSON_CONFIG_ENABLE_FLOAT_PARSE == 1
bool SSFJsonGetDouble(SSFCStrIn_t jsStr, const SSFGPath_t *path, double *valueOut);
#endif /* SSF_JSON_CONFIG_ENABLE_FLOAT_PARSE */
bool SSFJsonGetInt(SSFCStrIn_t jsStr, const SSFGPath_t *path, int64_t *valueOut);
bool SSFJsonGetUInt(SSFCStrIn_t jsStr, const SSFGPath_t *path, uint64_t *valueOut);
bool SSFJsonGetHex(SSFCStrIn_t jsStr, const SSFGPath_t *path, uint8_t *binOut, size_t binSize,
                   size_t *binLenOut, bool rev);
bool SSFJsonGetBase64(SSFCStrIn_t jsStr, const SSFGPath_t *path, uint8_t *binOut, size_t binSize,
                      size_t *binLenOut);
bool SSFJsonMessage(SSFCStrIn_t jsStr, size_t *indexInOut, size_t *startOut, size_t *endOut,
                    const SSFGPath_t *pathOpt, uint8_t depth, SSFJsonType_t *jtOut);

/* Generator */
bool SSFJsonPrintString(SSFCStrOut_t jsStrOut, size_t jsStrSize, size_t start, size_t *endOut,
                        SSFCStrIn_t str, bool *commaInOutOpt);
#define SSFJsonPrintTrue(js, jsSize, start, end, commaOpt) \
        SSFJsonPrintCString(js, jsSize, start, end, "true", commaOpt)
#define SSFJsonPrintFalse(js, jsSize, start, end, commaOpt) \
        SSFJsonPrintCString(js, jsSize, start, end, "false", commaOpt)
#define SSFJsonPrintNull(js, jsSize, start, end, commaOpt) \
        SSFJsonPrintCString(js, jsSize, start, end, "null", commaOpt)
bool SSFJsonPrintLabel(SSFCStrOut_t jsStrOut, size_t jsStrSize, size_t start, size_t *endOut,
                       SSFCStrIn_t str, bool *commaInOutOpt);
bool SSFJsonPrintHex(SSFCStrOut_t jsStrOut, size_t jsStrSize, size_t start, size_t *endOut,
                     const uint8_t *bin, size_t binLen, bool rev, bool *commaInOutOpt);
bool SSFJsonPrintBase64(SSFCStrOut_t jsStrOut, size_t jsStrSize, size_t start, size_t *endOut,
                        const uint8_t *bin, size_t binLen, bool *commaInOutOpt);
#if SSF_JSON_CONFIG_ENABLE_FLOAT_GEN == 1
bool SSFJsonPrintDouble(SSFCStrOut_t jsStrOut, size_t jsStrSize, size_t start, size_t *endOut,
                        double value, SSFJsonFltFmt_t fmt, bool *commaInOutOpt);
#endif /* SSF_JSON_CONFIG_ENABLE_FLOAT_GEN */
bool SSFJsonPrintInt(SSFCStrOut_t jsStrOut, size_t jsStrSize, size_t start, size_t *endOut,
                     int64_t value, bool *commaInOutOpt);
bool SSFJsonPrintUInt(SSFCStrOut_t jsStrOut, size_t jsStrSize, size_t start, size_t *endOut,
                      uint64_t value, bool *commaInOutOpt);
#define SSFJsonPrintObject(js, jsSize, start, end, fnOpt, in, commaOpt) \
        SSFJsonPrint(js, jsSize, start, end, fnOpt, in, "{}", commaOpt)
#define SSFJsonPrintArray(js, jsSize, start, end, fnOpt, in, commaOpt) \
        SSFJsonPrint(js, jsSize, start, end, fnOpt, in, "[]", commaOpt)
bool SSFJsonPrintCString(SSFCStrOut_t jsStrOut, size_t jsStrSize, size_t start, size_t *endOut,
                         SSFCStrIn_t str, bool *commaInOutOpt);
bool SSFJsonPrint(SSFCStrOut_t jsStrOut, size_t jsStrSize, size_t start, size_t *endOut,
                  SSFJsonPrintFn_t fnOpt, void *ctxOpt, const char *ocOpt, bool *commaInOutOpt);

#if SSF_JSON_GOBJ_ENABLE == 1
#include "ssfgobj.h"
/* GObj converters */
bool SSFJsonGObjCreate(SSFCStrIn_t jsStr, SSFGObj_t **gobjOut, uint16_t maxChildren);
bool SSFJsonGObjPrint(SSFGObj_t *gobj, SSFCStrOut_t jsStrOut, size_t jsStrSize,
                      size_t *jsStrLenOut);
#endif /* SSF_JSON_GOBJ_ENABLE */

/* --------------------------------------------------------------------------------------------- */
/* Unit test                                                                                     */
/* --------------------------------------------------------------------------------------------- */
#if SSF_CONFIG_JSON_UNIT_TEST == 1
void SSFJsonUnitTest(void);
#endif /* SSF_CONFIG_JSON_UNIT_TEST */

#ifdef __cplusplus
}
#endif

#endif /* SSF_JSON_H_INCLUDE */

