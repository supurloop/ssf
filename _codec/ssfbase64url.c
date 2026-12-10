/* --------------------------------------------------------------------------------------------- */
/* Small System Framework                                                                        */
/*                                                                                               */
/* ssfbase64url.c                                                                                */
/* Provides Base64URL encoder/decoder implementation per RFC 4648 Section 5.                     */
/*                                                                                               */
/* BSD-3-Clause License                                                                          */
/* Copyright 2026 Supurloop Software LLC                                                         */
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
#include "ssfassert.h"
#include "ssfbase64url.h"
#include "ssfbase64.h"
#include "ssfcrypt.h"

#if SSF_BASE64URL_CONFIG_MAX_ENCODED_LEN < 8
#error "SSF_BASE64URL_CONFIG_MAX_ENCODED_LEN must be >= 8 (4 input chars + 3 padding + NUL)"
#endif

/* --------------------------------------------------------------------------------------------- */
/* Returns true if binary data encoded to Base64URL string, else false.                          */
/* --------------------------------------------------------------------------------------------- */
bool SSFBase64URLEncode(const uint8_t *bin, size_t binLen, SSFCStrOut_t b64UrlStrOut,
                        size_t b64UrlStrSize, size_t *b64UrlStrLenOut)
{
    size_t b64Len;
    size_t i;
    size_t urlLen;

    SSF_REQUIRE(bin != NULL);
    SSF_REQUIRE(b64UrlStrOut != NULL);
    SSF_REQUIRE(b64UrlStrSize > 0);
    SSF_REQUIRE(b64UrlStrLenOut != NULL);

    /* Every failure path reports an empty string */
    *b64UrlStrLenOut = 0;

    /* Standard Base64 encode fits in b64UrlStrOut? */
    if (!SSFBase64Encode(bin, binLen, b64UrlStrOut, b64UrlStrSize, &b64Len))
    {
        /* No, scrub the partial standard-alphabet encoding so nothing non-URL-safe remains */
        SSFCryptSecureZero(b64UrlStrOut, b64UrlStrSize);
        return false;
    }

    /* Yes, unpadded length from binLen alone: 4 per full group, then 2 or 3 for a partial one */
    urlLen = (binLen / 3u) * 4u;
    if ((binLen % 3u) != 0u) urlLen += (binLen % 3u) + 1u;
    SSF_ASSERT(urlLen <= b64Len);

    /* Convert in place to the URL-safe alphabet with masks, no branch on the character */
    for (i = 0; i < urlLen; i++)
    {
        uint32_t c = (uint8_t)b64UrlStrOut[i];

        c ^= (0u - SSFCryptCTEq(c, '+')) & (uint32_t)('+' ^ '-');
        c ^= (0u - SSFCryptCTEq(c, '/')) & (uint32_t)('/' ^ '_');
        b64UrlStrOut[i] = (char)c;
    }
    /* Strip the padding */
    SSF_ENSURE(urlLen < b64UrlStrSize);
    b64UrlStrOut[urlLen] = '\0';
    *b64UrlStrLenOut = urlLen;
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if Base64URL string decoded to binary data, else false.                          */
/* --------------------------------------------------------------------------------------------- */
bool SSFBase64URLDecode(SSFCStrIn_t b64UrlStr, size_t b64UrlStrLen, uint8_t *binOut,
                        size_t binSize, size_t *binLenOut)
{
    char padded[SSF_BASE64URL_CONFIG_MAX_ENCODED_LEN];
    size_t i;
    size_t paddedLen;
    size_t padCount;
    uint32_t isBad;
    uint32_t isPadSeen;
    bool ok;

    SSF_REQUIRE(b64UrlStr != NULL);
    SSF_REQUIRE(binOut != NULL);
    SSF_REQUIRE(binLenOut != NULL);

    *binLenOut = 0;

    /* Input, up to 3 pad chars, and terminator fit in padded? */
    if (b64UrlStrLen >= (sizeof(padded) - 4u))
    {
        /* No, input too long */
        return false;
    }

    /* Yes, validate before copying, with masks: no branch on a character, only on the verdict */
    isBad = 0;
    isPadSeen = 0;
    padCount = 0;
    for (i = 0; i < b64UrlStrLen; i++)
    {
        uint32_t c = (uint8_t)b64UrlStr[i];
        uint32_t isPad = SSFCryptCTEq(c, '=');

        /* '+' or '/' (RFC 4648 Sec. 3.3: not in the URL-safe alphabet), or data after a pad */
        isBad |= SSFCryptCTEq(c, '+') | SSFCryptCTEq(c, '/') | (isPadSeen & (isPad ^ 1u));
        isPadSeen |= isPad;
        padCount += isPad;
    }
    if (isBad != 0u) return false;

    /* Padding present? */
    if (padCount != 0u)
    {
        /* Yes, at most 2 pad chars and length already a multiple of 4 per RFC 4648 Sec. 3.2 */
        if (padCount > 2u) return false;
        if ((b64UrlStrLen % 4u) != 0u) return false;
    }

    /* Copy and map URL-safe chars to the standard alphabet with masks */
    for (i = 0; i < b64UrlStrLen; i++)
    {
        uint32_t c = (uint8_t)b64UrlStr[i];

        c ^= (0u - SSFCryptCTEq(c, '-')) & (uint32_t)('-' ^ '+');
        c ^= (0u - SSFCryptCTEq(c, '_')) & (uint32_t)('_' ^ '/');
        padded[i] = (char)c;
    }

    /* Add padding to make length multiple of 4 */
    paddedLen = b64UrlStrLen;
    while ((paddedLen % 4u) != 0u)
    {
        padded[paddedLen++] = '=';
    }
    padded[paddedLen] = '\0';

    /* Standard Base64 decode succeeded? */
    ok = SSFBase64Decode(padded, paddedLen, binOut, binSize, binLenOut);
    if (!ok)
    {
        /* No, zero partial output: completed blocks plus up to 2 bytes of the rejected block */
        SSFCryptSecureZero(binOut, SSF_MIN(*binLenOut + 2u, binSize));
        *binLenOut = 0;
    }
    SSF_ENSURE(*binLenOut <= binSize);

    /* Scrub the stack copy since Base64URL commonly carries key material */
    SSFCryptSecureZero(padded, paddedLen + 1u);
    return ok;
}

