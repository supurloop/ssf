/* --------------------------------------------------------------------------------------------- */
/* Small System Framework                                                                        */
/*                                                                                               */
/* ssfbase64.c                                                                                   */
/* Provides Base64 encoder/decoder interface.                                                    */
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
#include "ssfport.h"
#include "ssfassert.h"
#include "ssfbase64.h"
#include "ssfcrypt.h"

/* --------------------------------------------------------------------------------------------- */
/* Local vars                                                                                    */
/* --------------------------------------------------------------------------------------------- */
#if SSF_CONFIG_BASE64_UNIT_TEST == 1
void (*_ssfBase64UTScrubHook)(const uint8_t *b24, size_t b24Size) = NULL;
#endif

/* --------------------------------------------------------------------------------------------- */
/* Branch-free masks for a byte value x (0-255): all ones if lo <= x <= hi (or x == c), else 0.  */
/* --------------------------------------------------------------------------------------------- */
#define _SSF_B64_IN(x, lo, hi) \
    ((uint32_t)0u - (((((uint32_t)(lo) - 1u) - (x)) & ((x) - ((uint32_t)(hi) + 1u))) >> 31))
#define _SSF_B64_EQ(x, c) ((uint32_t)0u - ((((x) ^ (uint32_t)(c)) - 1u) >> 31))

/* --------------------------------------------------------------------------------------------- */
/* Returns the character for a 6-bit value v (0-63) with no table index or branch on v.          */
/* --------------------------------------------------------------------------------------------- */
static char _SSFBase64EncChar(uint32_t v)
{
    uint32_t c;

    /* Hide v's range from the optimizer so it cannot turn a term below into a select */
    SSF_CT_VALUE_BARRIER(v);
    /* 'A' + v, then +6 past 25 ('a'), -75 past 51 ('0'), -15 past 61 ('+'), +3 past 62 ('/') */
    c = ((((v + 'A') + (((25u - v) >> 8) & 6u)) - (((51u - v) >> 8) & 75u)) -
         (((61u - v) >> 8) & 15u)) + (((62u - v) >> 8) & 3u);
    return (char)c;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns constant-time encoding 0-63 for valid char, 64 for '=' pad, else 65 for invalid.      */
/* --------------------------------------------------------------------------------------------- */
static uint8_t _SSFBase64GetEncoding(uint8_t e)
{
    uint32_t x = e;
    uint32_t mU = _SSF_B64_IN(x, 'A', 'Z');
    uint32_t mL = _SSF_B64_IN(x, 'a', 'z');
    uint32_t mD = _SSF_B64_IN(x, '0', '9');
    uint32_t mP = _SSF_B64_EQ(x, '+');
    uint32_t mS = _SSF_B64_EQ(x, '/');
    uint32_t mE = _SSF_B64_EQ(x, '=');
    uint32_t v;

    v = (mU & (x - 'A')) | (mL & (x - ('a' - 26u))) | (mD & (x + (52u - '0'))) |
        (mP & 62u) | (mS & 63u) | (mE & 64u);
    return (uint8_t)(v | ((~(mU | mL | mD | mP | mS | mE)) & 65u));
}

/* --------------------------------------------------------------------------------------------- */
/* Returns 1-3 on successful 32-bit block decode into 24-bit output, else 0 on decode error.     */
/* --------------------------------------------------------------------------------------------- */
uint8_t SSFBase64Dec32To24(const char *b32, uint8_t *b24Out, size_t b24Size)
{
    uint8_t a;
    uint8_t b;
    uint8_t c;
    uint8_t d;

    SSF_REQUIRE(b32 != NULL);
    SSF_REQUIRE(b24Out != NULL);
    SSF_REQUIRE(b24Size >= 1);

    a = _SSFBase64GetEncoding(*b32);
    b = _SSFBase64GetEncoding(*(b32 + 1));
    c = _SSFBase64GetEncoding(*(b32 + 2));
    d = _SSFBase64GetEncoding(*(b32 + 3));

    /* Is any char invalid or is the first or second char a pad? */
    if ((a >= 64) || (b >= 64) || (c >= 65) || (d >= 65))
    {
        /* Yes, block is not valid */
        return 0;
    }
    /* Is the third char a pad without the fourth char being a pad? */
    if ((c == 64) && (d != 64))
    {
        /* Yes, block is not valid */
        return 0;
    }
    /* Is this a 1-byte block with any low 4 bits of b set (RFC 4648 Sec. 3.5 non-canonical)? */
    if ((c == 64) && ((b & 0x0Fu) != 0u))
    {
        /* Yes, block is not valid */
        return 0;
    }
    /* Is this a 2-byte block with any low 2 bits of c set (RFC 4648 Sec. 3.5 non-canonical)? */
    if ((d == 64) && (c != 64) && ((c & 0x03u) != 0u))
    {
        /* Yes, block is not valid */
        return 0;
    }
    *b24Out = (uint8_t)((a << 2) | (b >> 4));
    if (c == 64) return 1;
    if (b24Size <= 1) return 0;
    *(b24Out + 1) = (uint8_t)((b << 4) | (c >> 2));
    if (d == 64) return 2;
    if (b24Size <= 2) return 0;
    *(b24Out + 2) = (uint8_t)((c << 6) | d);
    return 3;
}

/* --------------------------------------------------------------------------------------------- */
/* Encodes 24-bit input block as 32-bit output; constant time in the data, b24 copy wiped.       */
/* --------------------------------------------------------------------------------------------- */
void SSFBase64Enc24To32(const uint8_t *bin, size_t binLen, char *b32Out, size_t b32Size)
{
    uint8_t b24[3];

    SSF_REQUIRE(bin != NULL);
    SSF_REQUIRE(binLen > 0);
    SSF_REQUIRE(b32Out != NULL);
    SSF_REQUIRE(b32Size >= 4);

    b24[0] = bin[0];
    if (binLen >= 2) b24[1] = bin[1];
    else b24[1] = 0;
    if (binLen >= 3) b24[2] = bin[2];
    else b24[2] = 0;
    b32Out[0] = _SSFBase64EncChar((uint32_t)b24[0] >> 2);
    b32Out[1] = _SSFBase64EncChar((((uint32_t)b24[0] << 4) & 0x3fu) | ((uint32_t)b24[1] >> 4));
    /* Is there a second input byte (padding depends only on the length)? */
    if (binLen >= 2)
    {
        b32Out[2] = _SSFBase64EncChar((((uint32_t)b24[1] << 2) & 0x3fu) |
                                      ((uint32_t)b24[2] >> 6));
    }
    else b32Out[2] = '=';
    if (binLen >= 3) b32Out[3] = _SSFBase64EncChar((uint32_t)b24[2] & 0x3fu);
    else b32Out[3] = '=';
    /* The copy may hold secret bytes: wipe it */
    SSFCryptSecureZero(b24, sizeof(b24));
#if SSF_CONFIG_BASE64_UNIT_TEST == 1
    if (_ssfBase64UTScrubHook != NULL) _ssfBase64UTScrubHook(b24, sizeof(b24));
#endif
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if input successfully encoded as C string output, else false.                    */
/* --------------------------------------------------------------------------------------------- */
bool SSFBase64Encode(const uint8_t *bin, size_t binLen, SSFCStrOut_t b64StrOut, size_t b64StrSize,
                     size_t *b64StrLenOutOpt)
{
    SSF_REQUIRE(bin != NULL);
    SSF_REQUIRE(b64StrSize > 0);
    SSF_REQUIRE(b64StrOut != NULL);

    if (b64StrLenOutOpt != NULL) *b64StrLenOutOpt = 0;
    /* Is there input left and room for another block plus the terminator? */
    while ((binLen > 0) && (b64StrSize >= 5))
    {
        /* Yes, encode the next block */
        SSFBase64Enc24To32(bin, binLen, b64StrOut, b64StrSize);
        /* Is it a full block? */
        if (binLen >= 3)
        {
            /* Yes, move to the next block */
            bin += 3;
            binLen -= 3;
        }
        /* No, a short block is the last: stop without moving bin past its end */
        else binLen = 0;
        b64StrOut += 4;
        b64StrSize -= 4;
        if (b64StrLenOutOpt != NULL) *b64StrLenOutOpt += 4;
    }
    SSF_ASSERT(b64StrSize > 0);
    *b64StrOut = 0;
    return (binLen == 0);
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if C string input successfully decoded as output, else false.                    */
/* --------------------------------------------------------------------------------------------- */
bool SSFBase64Decode(SSFCStrIn_t b64Str, size_t b64StrLenLim, uint8_t *binOut, size_t binSize,
                     size_t *binLenOut)
{
    uint8_t *binStart = binOut;
    size_t binSizeStart = binSize;
    uint8_t len;

    SSF_REQUIRE(b64Str != NULL);
    SSF_REQUIRE(binOut != NULL);
    SSF_REQUIRE(binLenOut != NULL);

    *binLenOut = 0;

    /* Is the input length not a multiple of 4? */
    if ((b64StrLenLim & 0x03) != 0) goto fail;

    /* Is there another input block and room for output? */
    while ((b64StrLenLim >= 4) && (binSize >= 1))
    {
        /* Yes, decode the next block */
        if ((len = SSFBase64Dec32To24(b64Str, binOut, binSize)) == 0) goto fail;
        b64StrLenLim -= 4;
        /* Is a padded (short) block followed by more input (RFC 4648: padding ends the data)? */
        if ((len < 3u) && (b64StrLenLim != 0u))
        {
            /* Yes, not canonical */
            goto fail;
        }
        b64Str += 4;
        binOut += len;
        *binLenOut += len;
        if (binSize >= len) binSize -= len;
        else binSize = 0;
    }

    /* Was all of the input decoded? */
    if (b64StrLenLim == 0) return true;

fail:
    /* No, wipe the decoded blocks and up to 2 bytes of a rejected block (may be key material) */
    SSFCryptSecureZero(binStart, SSF_MIN(*binLenOut + 2u, binSizeStart));
    *binLenOut = 0;
    return false;
}

