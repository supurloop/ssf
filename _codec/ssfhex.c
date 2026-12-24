/* --------------------------------------------------------------------------------------------- */
/* Small System Framework                                                                        */
/*                                                                                               */
/* ssfhex.c                                                                                      */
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
#include <stdint.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include "ssfhex.h"
#include "ssfport.h"
#include "ssfassert.h"

/* --------------------------------------------------------------------------------------------- */
/* Returns true if binary byte converted successfully to ASCII hex bytes, else false.            */
/* --------------------------------------------------------------------------------------------- */
bool SSFHexBinToByte(uint8_t bin, char *hexOut, size_t hexSize, SSFHexCase_t hcase)
{
    #define SSF_HEX_BIN_TO_HEX(n, o, u) if ((n) <= 9) (o) = (n) + 0x30; else (o) = (n) + (u);
    uint8_t un;
    uint8_t ln;
    uint8_t up;

    SSF_REQUIRE(hexOut != NULL);
    SSF_REQUIRE((hcase > SSF_HEX_CASE_MIN) && (hcase < SSF_HEX_CASE_MAX));
    if (hexSize < 2) return false;

    un = bin >> 4;
    ln = bin & 0x0f;
    up = (hcase == SSF_HEX_CASE_UPPER) ? 0x37 : 0x57;
    SSF_HEX_BIN_TO_HEX(un, hexOut[0], up);
    SSF_HEX_BIN_TO_HEX(ln, hexOut[1], up);
    if (hexSize >= 3) hexOut[2] = 0;

    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if ASCII hex bytes converted successfully to binary byte, else false.            */
/* --------------------------------------------------------------------------------------------- */
bool SSFHexByteToBin(const char *hex, uint8_t *binOut)
{
    /* Sets n to the value of hex digit i (0-9, A-F, a-f), else returns false */
    #define SSF_HEX_TO_BIN(n, i) \
        if (((i) >= '0') && ((i) <= '9')) (n) = (i) - 0x30; \
        else if (((i) >= 'A') && ((i) <= 'F')) (n) = (i) - 0x37; \
        else if (((i) >= 'a') && ((i) <= 'f')) (n) = (i) - 0x57; \
        else return false;
    uint8_t un;
    uint8_t ln;

    SSF_REQUIRE(hex != NULL);
    SSF_REQUIRE(binOut != NULL);

    SSF_HEX_TO_BIN(un, hex[0]);
    SSF_HEX_TO_BIN(ln, hex[1]);
    *binOut = (uint8_t)((un << 4) + ln);
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if ASCII hex byte string converted successfully to binary bytes, else false.     */
/* --------------------------------------------------------------------------------------------- */
bool SSFHexBytesToBin(SSFCStrIn_t hexStr, size_t hexStrLenLim, uint8_t *binOut, size_t binSize,
                      size_t *binLenOut, bool rev)
{
    size_t binLen = 0;

    SSF_REQUIRE(hexStr != NULL);
    SSF_REQUIRE(binOut != NULL);
    SSF_REQUIRE(binLenOut != NULL);

    *binLenOut = 0;
    if ((hexStrLenLim & 0x01) != 0) return false;
    /* Is there another hex char pair to decode and room for its byte? */
    while ((hexStrLenLim >= 2) && (binSize != 0))
    {
        /* Yes, decode it */
        if (rev)
        {
            if (!SSFHexByteToBin(&hexStr[hexStrLenLim - 2], binOut)) return false;
        }
        else
        {
            if (!SSFHexByteToBin(hexStr, binOut)) return false;
            hexStr += 2;
        }
        hexStrLenLim -= 2;
        binSize--;
        binOut++;
        binLen++;
    }
    /* Is there input left that had no room? */
    if (hexStrLenLim != 0) return false;
    /* No */
    *binLenOut = binLen;
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if binary bytes converted successfully to ASCII hex byte string, else false.     */
/* --------------------------------------------------------------------------------------------- */
bool SSFHexBinToBytes(const uint8_t *bin, size_t binLen, SSFCStrOut_t hexStrOut, size_t hexStrSize,
                      size_t *hexStrLenOutOpt, bool rev, SSFHexCase_t hcase)
{
    SSF_REQUIRE(bin != NULL);
    SSF_REQUIRE(hexStrOut != NULL);
    SSF_REQUIRE(hexStrSize >= 1);
    SSF_REQUIRE((hcase > SSF_HEX_CASE_MIN) && (hcase < SSF_HEX_CASE_MAX));

    *hexStrOut = 0;
    if (hexStrLenOutOpt != NULL) *hexStrLenOutOpt = 0;
    /* Is the input to be encoded in reverse and non-empty? */
    if ((rev) && (binLen > 0))
    {
        /* Yes, start at the last input byte */
        bin += (binLen - 1);
    }
    /* Is there input left and room for 2 hex chars plus the terminator? */
    while ((binLen > 0) && (hexStrSize >= 3))
    {
        /* Yes, encode the next byte */
        if (!SSFHexBinToByte(*bin, hexStrOut, hexStrSize, hcase)) return false;
        if (rev) bin--;
        else bin++;
        binLen--;
        hexStrOut += 2;
        hexStrSize -= 2;
        if (hexStrLenOutOpt != NULL) *hexStrLenOutOpt += 2;
    }
    return binLen == 0;
}

