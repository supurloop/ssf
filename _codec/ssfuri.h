/* --------------------------------------------------------------------------------------------- */
/* Small System Framework                                                                        */
/*                                                                                               */
/* ssfuri.h                                                                                      */
/* Provides a strict RFC 3986 URI parser, resolver and percent codec.                            */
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
#ifndef SSF_URI_H_INCLUDE
#define SSF_URI_H_INCLUDE

#ifdef __cplusplus
extern "C" {
#endif

#include <stdint.h>
#include <stdbool.h>
#include "ssfport.h"

/* --------------------------------------------------------------------------------------------- */
/* Documentation                                                                                 */
/* --------------------------------------------------------------------------------------------- */
/* See ssfuri.md for the grammar, the HTTP rules, and the output and failure conventions. */

/* --------------------------------------------------------------------------------------------- */
/* Defines and typedefs                                                                          */
/* --------------------------------------------------------------------------------------------- */
#define SSF_URI_MAX_LEN (65535u)     /* Longest reference parsed; offsets fit 16 bits */

typedef enum
{
    SSF_URI_HOST_MIN = -1,
    SSF_URI_HOST_NONE,               /* No authority */
    SSF_URI_HOST_REG_NAME,           /* reg-name, possibly empty */
    SSF_URI_HOST_IPV4,               /* IPv4address with strict dec-octets */
    SSF_URI_HOST_IPV6,               /* IP-literal holding an IPv6address; brackets excluded */
    SSF_URI_HOST_IPVFUTURE,          /* IP-literal holding an IPvFuture; brackets excluded */
    SSF_URI_HOST_MAX
} SSFURIHost_t;

/* Components of a parsed URI reference: offsets into the parsed string, delimiters excluded */
typedef struct
{
    uint16_t schemeOff;
    uint16_t schemeLen;              /* 0 => relative reference */
    uint16_t userinfoOff;
    uint16_t userinfoLen;
    uint16_t hostOff;
    uint16_t hostLen;
    uint16_t portOff;
    uint16_t portLen;                /* May be 0 with hasPort ("host:") */
    uint16_t pathOff;
    uint16_t pathLen;                /* May be 0 */
    uint16_t queryOff;
    uint16_t queryLen;
    uint16_t fragmentOff;
    uint16_t fragmentLen;
    SSFURIHost_t hostType;
    bool hasAuthority;               /* "//" present; tells an empty authority from none */
    bool hasUserinfo;
    bool hasPort;
    bool hasQuery;
    bool hasFragment;
} SSFURIRef_t;

/* --------------------------------------------------------------------------------------------- */
/* External interface                                                                            */
/* --------------------------------------------------------------------------------------------- */
/* Parses a URI, or a URI-reference if isRelativeAllowed; false if not valid RFC 3986. */
bool SSFURIParse(SSFCStrIn_t uriStr, size_t uriStrSize, bool isRelativeAllowed,
                 SSFURIRef_t *refOut);

/* Parses an absolute http or https URI into the TLS flag, host, port and request target. */
bool SSFURIParseHTTP(SSFCStrIn_t uriStr, size_t uriStrSize, bool *isTLSOut,
                     SSFCStrOut_t hostStrOut, size_t hostStrSize, uint16_t *portOut,
                     SSFCStrOut_t targetStrOut, size_t targetStrSize);

/* Resolves refStr against the absolute baseStr (RFC 3986 5.2, strict) into uriStrOut. */
bool SSFURIResolve(SSFCStrIn_t baseStr, size_t baseStrSize, SSFCStrIn_t refStr, size_t refStrSize,
                   SSFCStrOut_t uriStrOut, size_t uriStrSize, size_t *uriStrLenOut);

/* Removes "." and ".." segments in place (RFC 3986 5.2.4); returns the new length. */
size_t SSFURIRemoveDotSegments(SSFCStrOut_t pathStrInOut, size_t pathStrSize);

/* Percent-encodes every byte except unreserved ones (RFC 3986 2.3) into pctStrOut. */
bool SSFURIPctEncode(const uint8_t *bin, size_t binLen, SSFCStrOut_t pctStrOut, size_t pctStrSize,
                     size_t *pctStrLenOut);

/* Decodes the %XX escapes of pctStr[0..pctStrLen) into binOut, which may be exactly pctStr. */
bool SSFURIPctDecode(SSFCStrIn_t pctStr, size_t pctStrLen, uint8_t *binOut, size_t binSize,
                     size_t *binLenOut);

/* --------------------------------------------------------------------------------------------- */
/* Unit test                                                                                     */
/* --------------------------------------------------------------------------------------------- */
#if SSF_CONFIG_URI_UNIT_TEST == 1
void SSFURIUnitTest(void);
#endif /* SSF_CONFIG_URI_UNIT_TEST */

#ifdef __cplusplus
}
#endif

#endif /* SSF_URI_H_INCLUDE */
