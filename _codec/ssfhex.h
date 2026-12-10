/* --------------------------------------------------------------------------------------------- */
/* Small System Framework                                                                        */
/*                                                                                               */
/* ssfhex.h                                                                                      */
/* Provides ASCII hex encoder/decoder interface.                                                 */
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
#ifndef SSF_HEX_H_INCLUDE
#define SSF_HEX_H_INCLUDE

#ifdef __cplusplus
extern "C" {
#endif

#include <stdint.h>
#include <stdbool.h>
#include "ssfport.h"

/* --------------------------------------------------------------------------------------------- */
/* Defines                                                                                       */
/* --------------------------------------------------------------------------------------------- */
typedef enum
{
    SSF_HEX_CASE_MIN = -1,
    SSF_HEX_CASE_LOWER,
    SSF_HEX_CASE_UPPER,
    SSF_HEX_CASE_MAX,
} SSFHexCase_t;

#define SSFIsHex(h) ((((h) >= 'a') && ((h) <= 'f')) || (((h) >= 'A') && ((h) <= 'F')) || \
                     (((h) >= '0') && ((h) <= '9')))

/* --------------------------------------------------------------------------------------------- */
/* External Interface                                                                            */
/* --------------------------------------------------------------------------------------------- */
bool SSFHexBinToByte(uint8_t bin, char *hexOut, size_t hexSize, SSFHexCase_t hcase);
bool SSFHexByteToBin(const char *hex, uint8_t *binOut);

bool SSFHexBytesToBin(SSFCStrIn_t hexStr, size_t hexStrLenLim, uint8_t *binOut, size_t binSize,
                      size_t *binLenOut, bool rev);
bool SSFHexBinToBytes(const uint8_t *bin, size_t binLen, SSFCStrOut_t hexStrOut, size_t hexStrSize,
                      size_t *hexStrLenOutOpt, bool rev, SSFHexCase_t hcase);

/* --------------------------------------------------------------------------------------------- */
/* Unit test                                                                                     */
/* --------------------------------------------------------------------------------------------- */
#if SSF_CONFIG_HEX_UNIT_TEST == 1
void SSFHexUnitTest(void);
#endif /* SSF_CONFIG_HEX_UNIT_TEST */

#ifdef __cplusplus
}
#endif

#endif /* SSF_HEX_H_INCLUDE */

