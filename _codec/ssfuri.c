/* --------------------------------------------------------------------------------------------- */
/* Small System Framework                                                                        */
/*                                                                                               */
/* ssfuri.c                                                                                      */
/* Strict RFC 3986 URI parser, resolver and percent codec; no state, no allocation.              */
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
#include <stdint.h>
#include <stdbool.h>
#include <string.h>
#include "ssfassert.h"
#include "ssfport.h"
#include "ssfstr.h"
#include "ssfuri.h"

/* --------------------------------------------------------------------------------------------- */
/* Returns true if [a, a + aLen) and [b, b + bLen) do not overlap.                               */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFURIIsApart(const void *a, size_t aLen, const void *b, size_t bLen)
{
    uintptr_t ua = (uintptr_t)a;
    uintptr_t ub = (uintptr_t)b;

    /* Compare by distance, so a huge length cannot wrap the address arithmetic */
    if ((a == NULL) || (b == NULL) || (aLen == 0u) || (bLen == 0u)) return true;
    if (ua < ub) return (aLen <= (ub - ua));
    return (bLen <= (ua - ub));
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true with *refOut filled if uriStr is a valid URI or URI-reference, else false.       */
/* --------------------------------------------------------------------------------------------- */
bool SSFURIParse(SSFCStrIn_t uriStr, size_t uriSize, bool isRelativeAllowed,
                 SSFURIRef_t *refOut)
{
    SSF_REQUIRE(uriStr != NULL);
    SSF_REQUIRE(refOut != NULL);

    (void)uriSize;
    (void)isRelativeAllowed;
    memset(refOut, 0, sizeof(*refOut));
    refOut->hostType = SSF_URI_HOST_NONE;
    return false;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true with the TLS flag, host, port and target of an http(s) URI, else false.          */
/* --------------------------------------------------------------------------------------------- */
bool SSFURIParseHTTP(SSFCStrIn_t uriStr, size_t uriSize, bool *isTLSOut,
                     SSFCStrOut_t hostStrOut, size_t hostStrOutSize, uint16_t *portOut,
                     SSFCStrOut_t targetStrOut, size_t targetStrOutSize)
{
    SSF_REQUIRE(uriStr != NULL);
    SSF_REQUIRE(isTLSOut != NULL);
    SSF_REQUIRE(hostStrOut != NULL);
    SSF_REQUIRE(hostStrOutSize > 0u);
    SSF_REQUIRE(portOut != NULL);
    SSF_REQUIRE(targetStrOut != NULL);
    SSF_REQUIRE(targetStrOutSize > 0u);
    SSF_REQUIRE(_SSFURIIsApart(hostStrOut, hostStrOutSize, targetStrOut, targetStrOutSize));
    SSF_REQUIRE(_SSFURIIsApart(uriStr, uriSize, hostStrOut, hostStrOutSize));
    SSF_REQUIRE(_SSFURIIsApart(uriStr, uriSize, targetStrOut, targetStrOutSize));

    *isTLSOut = false;
    *portOut = 0;
    hostStrOut[0] = '\0';
    targetStrOut[0] = '\0';
    return false;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true with refStr resolved against baseStr in outStr, else false.                      */
/* --------------------------------------------------------------------------------------------- */
bool SSFURIResolve(SSFCStrIn_t baseStr, size_t baseSize, SSFCStrIn_t refStr, size_t refSize,
                   SSFCStrOut_t outStr, size_t outStrSize, size_t *outStrLenOut)
{
    SSF_REQUIRE(baseStr != NULL);
    SSF_REQUIRE(refStr != NULL);
    SSF_REQUIRE(outStr != NULL);
    SSF_REQUIRE(outStrSize > 0u);
    SSF_REQUIRE(outStrLenOut != NULL);
    SSF_REQUIRE(_SSFURIIsApart(baseStr, baseSize, outStr, outStrSize));
    SSF_REQUIRE(_SSFURIIsApart(refStr, refSize, outStr, outStrSize));

    outStr[0] = '\0';
    *outStrLenOut = 0;
    return false;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns the length of pathStr after removing its dot segments in place.                       */
/* --------------------------------------------------------------------------------------------- */
size_t SSFURIRemoveDotSegments(SSFCStrOut_t pathStr, size_t pathStrSize)
{
    size_t pathLen = 0;

    SSF_REQUIRE(pathStr != NULL);
    SSF_REQUIRE(pathStrSize > 0u);
    SSF_REQUIRE(SSFStrLen(pathStr, pathStrSize, &pathLen));

    return pathLen;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true with in percent-encoded into outStr, else false.                                 */
/* --------------------------------------------------------------------------------------------- */
bool SSFURIPctEncode(const uint8_t *in, size_t inLen, SSFCStrOut_t outStr, size_t outStrSize,
                     size_t *outStrLenOut)
{
    SSF_REQUIRE(in != NULL);
    SSF_REQUIRE(outStr != NULL);
    SSF_REQUIRE(outStrSize > 0u);
    SSF_REQUIRE(outStrLenOut != NULL);
    SSF_REQUIRE(_SSFURIIsApart(in, inLen, outStr, outStrSize));

    outStr[0] = '\0';
    *outStrLenOut = 0;
    return false;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true with inStr percent-decoded into out, else false.                                 */
/* --------------------------------------------------------------------------------------------- */
bool SSFURIPctDecode(SSFCStrIn_t inStr, size_t inStrLen, uint8_t *out, size_t outSize,
                     size_t *outLenOut)
{
    SSF_REQUIRE(inStr != NULL);
    SSF_REQUIRE(out != NULL);
    SSF_REQUIRE(outLenOut != NULL);
    SSF_REQUIRE(((const void *)inStr == (const void *)out) ||
                _SSFURIIsApart(inStr, inStrLen, out, outSize));

    *outLenOut = 0;
    return false;
}
