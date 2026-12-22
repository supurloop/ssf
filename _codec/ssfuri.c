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
#include "ssfhex.h"
#include "ssfuri.h"

/* --------------------------------------------------------------------------------------------- */
/* Defines                                                                                       */
/* --------------------------------------------------------------------------------------------- */
/* Character classes (RFC 3986 2.2, 2.3) */
#define _SSF_URI_CC_UNRESERVED (0x01u)
#define _SSF_URI_CC_SUB_DELIM (0x02u)
#define _SSF_URI_CC_COLON (0x04u)
#define _SSF_URI_CC_AT (0x08u)
#define _SSF_URI_CC_SLASH (0x10u)
#define _SSF_URI_CC_QUESTION (0x20u)

/* Characters each component allows besides pct-encoded (RFC 3986 3.2.1, 3.2.2, 3.3, 3.4, 3.5) */
#define _SSF_URI_SET_REG_NAME (_SSF_URI_CC_UNRESERVED | _SSF_URI_CC_SUB_DELIM)
#define _SSF_URI_SET_USERINFO (_SSF_URI_SET_REG_NAME | _SSF_URI_CC_COLON)
#define _SSF_URI_SET_PCHAR (_SSF_URI_SET_USERINFO | _SSF_URI_CC_AT)
#define _SSF_URI_SET_PATH (_SSF_URI_SET_PCHAR | _SSF_URI_CC_SLASH)
#define _SSF_URI_SET_QUERY (_SSF_URI_SET_PATH | _SSF_URI_CC_QUESTION)

#define _SSF_URI_IS_ALPHA(c) ((((c) >= 'a') && ((c) <= 'z')) || (((c) >= 'A') && ((c) <= 'Z')))
#define _SSF_URI_IS_DIGIT(c) (((c) >= '0') && ((c) <= '9'))
#define _SSF_URI_IPV6_PIECES (8u)

/* _SSFURIDotRule's result: the bytes dropped (0 to 3) and what else the rule does */
#define _SSF_URI_DOT_DROP_MASK (0x03u)
#define _SSF_URI_DOT_SLASH (0x04u) /* A '/' replaces the next byte: the input becomes "/" */
#define _SSF_URI_DOT_POP (0x08u)   /* The last output segment and its '/' are removed */

/* --------------------------------------------------------------------------------------------- */
/* Local typedefs                                                                                */
/* --------------------------------------------------------------------------------------------- */
/* Outcome of one step of a scan: refused, the end reached, or more to scan */
typedef enum
{
    SSF_URI_STEP_FAIL,
    SSF_URI_STEP_END,
    SSF_URI_STEP_MORE
} SSFURIStep_t;

/* --------------------------------------------------------------------------------------------- */
/* Returns the character classes of c, 0 if it belongs to none.                                  */
/* --------------------------------------------------------------------------------------------- */
static uint8_t _SSFURICharClass(uint8_t c)
{
    if (_SSF_URI_IS_ALPHA(c) || _SSF_URI_IS_DIGIT(c)) return _SSF_URI_CC_UNRESERVED;
    if (memchr("-._~", c, 4) != NULL) return _SSF_URI_CC_UNRESERVED;
    if (memchr("!$&'()*+,;=", c, 11) != NULL) return _SSF_URI_CC_SUB_DELIM;
    if (c == ':') return _SSF_URI_CC_COLON;
    if (c == '@') return _SSF_URI_CC_AT;
    if (c == '/') return _SSF_URI_CC_SLASH;
    if (c == '?') return _SSF_URI_CC_QUESTION;
    return 0;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if s[start..end) holds only set characters and well-formed pct-encoded triplets. */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFURIIsRun(SSFCStrIn_t s, size_t start, size_t end, uint8_t set)
{
    size_t i;

    SSF_REQUIRE(s != NULL);
    SSF_REQUIRE(start <= end);
    SSF_REQUIRE(set != 0u);

    for (i = start; i < end; i++)
    {
        uint8_t c = (uint8_t)s[i];

        /* Is it the start of a pct-encoded triplet (RFC 3986 2.1)? */
        if (c == '%')
        {
            /* Yes, two hex digits must follow inside the run */
            if (((i + 2u) >= end) || (SSFIsHex(s[i + 1u]) == false) ||
                (SSFIsHex(s[i + 2u]) == false))
            { return false; }
            i += 2u;
        }
        else if ((_SSFURICharClass(c) & set) == 0u)
        {
            /* No, and the character is not in the set */
            return false;
        }
        else { /* No, an allowed character */ }
    }
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if s[0..len) is a scheme (RFC 3986 3.1).                                         */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFURIIsScheme(SSFCStrIn_t s, size_t len)
{
    size_t i;

    SSF_REQUIRE(s != NULL);

    if ((len == 0u) || (_SSF_URI_IS_ALPHA(s[0]) == false)) return false;
    for (i = 1; i < len; i++)
    {
        char c = s[i];

        if ((_SSF_URI_IS_ALPHA(c) || _SSF_URI_IS_DIGIT(c) || (c == '+') || (c == '-') ||
             (c == '.')) == false)
        { return false; }
    }
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if s[start..end) is an IPv4address with strict dec-octets (RFC 3986 3.2.2).      */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFURIIsIPv4(SSFCStrIn_t s, size_t start, size_t end)
{
    size_t i = start;
    uint8_t octet;

    SSF_REQUIRE(s != NULL);
    SSF_REQUIRE(start <= end);

    for (octet = 0; octet < 4u; octet++)
    {
        size_t digits = 0;
        uint16_t value = 0;

        /* Is a '.' owed before this octet? */
        if (octet > 0u)
        {
            /* Yes */
            if ((i >= end) || (s[i] != '.')) return false;
            i++;
        }
        while ((i < end) && (digits < 3u) && _SSF_URI_IS_DIGIT(s[i]))
        {
            value = (uint16_t)((value * 10u) + (uint16_t)(s[i] - '0'));
            digits++;
            i++;
        }
        /* No digits, a leading zero, or over 255? */
        if ((digits == 0u) || ((digits > 1u) && (s[i - digits] == '0')) || (value > 255u))
        {
            /* Yes, not a dec-octet */
            return false;
        }
    }
    return (i == end);
}

/* --------------------------------------------------------------------------------------------- */
/* Scans one IPv6 piece at s[*iInOut]: an h16 of 1 to 4 hex digits, or an IPv4address that must  */
/* be the last piece and fills two; *piecesInOut counts them.                                    */
/* --------------------------------------------------------------------------------------------- */
static SSFURIStep_t _SSFURIIPv6Piece(SSFCStrIn_t s, size_t *iInOut, size_t end,
                                     uint8_t *piecesInOut)
{
    size_t i;
    size_t pieceEnd;
    size_t hexDigits = 0;

    SSF_REQUIRE(s != NULL);
    SSF_REQUIRE(iInOut != NULL);
    SSF_REQUIRE(*iInOut <= end);
    SSF_REQUIRE(piecesInOut != NULL);

    i = *iInOut;
    pieceEnd = i;
    while ((pieceEnd < end) && (s[pieceEnd] != ':')) pieceEnd++;

    /* Is this piece an IPv4address? */
    if (memchr(&s[i], '.', pieceEnd - i) != NULL)
    {
        /* Yes, it is only allowed as the last piece and fills two 16-bit pieces */
        if ((pieceEnd != end) || (_SSFURIIsIPv4(s, i, pieceEnd) == false)) return SSF_URI_STEP_FAIL;
        *piecesInOut += 2u;
        return SSF_URI_STEP_END;
    }

    /* No, an h16 of 1 to 4 hex digits */
    while ((i < pieceEnd) && SSFIsHex(s[i]))
    {
        hexDigits++;
        i++;
    }
    if ((hexDigits == 0u) || (hexDigits > 4u) || (i != pieceEnd)) return SSF_URI_STEP_FAIL;
    (*piecesInOut)++;
    *iInOut = i;
    return (i == end) ? SSF_URI_STEP_END : SSF_URI_STEP_MORE;
}

/* --------------------------------------------------------------------------------------------- */
/* Scans the ':' at s[*iInOut] after a piece, or the "::" it starts; *isElidedInOut records the */
/* one elision allowed.                                                                          */
/* --------------------------------------------------------------------------------------------- */
static SSFURIStep_t _SSFURIIPv6Sep(SSFCStrIn_t s, size_t *iInOut, size_t end, bool *isElidedInOut)
{
    size_t i;

    SSF_REQUIRE(s != NULL);
    SSF_REQUIRE(iInOut != NULL);
    SSF_REQUIRE(*iInOut < end);
    SSF_REQUIRE(isElidedInOut != NULL);

    i = *iInOut + 1u;
    *iInOut = i;
    /* Is it the start of "::"? */
    if ((i < end) && (s[i] == ':'))
    {
        /* Yes, only one elision is allowed, and it may end the address */
        if (*isElidedInOut) return SSF_URI_STEP_FAIL;
        *isElidedInOut = true;
        *iInOut = i + 1u;
        return ((i + 1u) == end) ? SSF_URI_STEP_END : SSF_URI_STEP_MORE;
    }
    /* No, a single ':' may not end the address */
    return (i == end) ? SSF_URI_STEP_FAIL : SSF_URI_STEP_MORE;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if s[start..end) is an IPv6address (RFC 3986 3.2.2).                             */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFURIIsIPv6(SSFCStrIn_t s, size_t start, size_t end)
{
    size_t i = start;
    uint8_t pieces = 0;
    bool isElided = false;
    SSFURIStep_t step;

    SSF_REQUIRE(s != NULL);
    SSF_REQUIRE(start <= end);

    /* Does it start with "::"? */
    if (((end - start) >= 2u) && (s[start] == ':') && (s[start + 1u] == ':'))
    {
        /* Yes, the elision; "::" alone is the unspecified address */
        isElided = true;
        i += 2u;
        if (i == end) return true;
    }

    /* Pieces, each followed by ':' or "::" until the end */
    do
    {
        /* A piece needs a slot; one more than 8 with an elision is also too many */
        if (pieces >= _SSF_URI_IPV6_PIECES) return false;
        step = _SSFURIIPv6Piece(s, &i, end, &pieces);
        if (step == SSF_URI_STEP_MORE) step = _SSFURIIPv6Sep(s, &i, end, &isElided);
        if (step == SSF_URI_STEP_FAIL) return false;
    } while (step == SSF_URI_STEP_MORE);

    /* "::" stands for at least one zero piece; without it there must be exactly 8 */
    if (isElided) return (pieces < _SSF_URI_IPV6_PIECES);
    return (pieces == _SSF_URI_IPV6_PIECES);
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if s[start..end) is an IPvFuture (RFC 3986 3.2.2).                               */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFURIIsIPvFuture(SSFCStrIn_t s, size_t start, size_t end)
{
    size_t i = start;
    size_t hexDigits = 0;

    SSF_REQUIRE(s != NULL);
    SSF_REQUIRE(start <= end);

    /* "v" is case-insensitive (RFC 5234 2.3) */
    if ((i >= end) || ((s[i] != 'v') && (s[i] != 'V'))) return false;
    i++;
    while ((i < end) && SSFIsHex(s[i]))
    {
        hexDigits++;
        i++;
    }
    if ((hexDigits == 0u) || (i >= end) || (s[i] != '.')) return false;
    i++;
    if (i >= end) return false;
    for (; i < end; i++)
    {
        if ((_SSFURICharClass((uint8_t)s[i]) & _SSF_URI_SET_USERINFO) == 0u) return false;
    }
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true with the host and port of the authority s[start..end) recorded in ref.           */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFURIParseHostPort(SSFCStrIn_t s, size_t start, size_t end, SSFURIRef_t *refOut)
{
    size_t hostStart = start;
    size_t hostEnd;
    size_t portStart;

    SSF_REQUIRE(s != NULL);
    SSF_REQUIRE(start <= end);
    SSF_REQUIRE(refOut != NULL);

    /* Is the host an IP-literal? */
    if ((start < end) && (s[start] == '['))
    {
        const char *close = (const char *)memchr(&s[start], ']', end - start);

        /* Yes, it ends at ']', and only a port may follow */
        if (close == NULL) return false;
        hostStart = start + 1u;
        hostEnd = (size_t)(close - s);
        portStart = hostEnd + 1u;
        if ((portStart < end) && (s[portStart] != ':')) return false;
        if (_SSFURIIsIPv6(s, hostStart, hostEnd)) refOut->hostType = SSF_URI_HOST_IPV6;
        else if (_SSFURIIsIPvFuture(s, hostStart, hostEnd))
        { refOut->hostType = SSF_URI_HOST_IPVFUTURE; }
        else return false;
    }
    else
    {
        const char *colon = (const char *)memchr(&s[start], ':', end - start);

        /* No, a reg-name or IPv4address ends at the first ':', which a reg-name cannot hold */
        hostEnd = (colon == NULL) ? end : (size_t)(colon - s);
        portStart = hostEnd;
        if (_SSFURIIsIPv4(s, hostStart, hostEnd)) refOut->hostType = SSF_URI_HOST_IPV4;
        else if (_SSFURIIsRun(s, hostStart, hostEnd, _SSF_URI_SET_REG_NAME))
        { refOut->hostType = SSF_URI_HOST_REG_NAME; }
        else return false;
    }
    refOut->hostOff = (uint16_t)hostStart;
    refOut->hostLen = (uint16_t)(hostEnd - hostStart);

    /* Is there a port? */
    if (portStart < end)
    {
        size_t i;

        /* Yes, *DIGIT after the ':', possibly empty (RFC 3986 3.2.3) */
        for (i = portStart + 1u; i < end; i++)
        {
            if (_SSF_URI_IS_DIGIT(s[i]) == false) return false;
        }
        refOut->hasPort = true;
        refOut->portOff = (uint16_t)(portStart + 1u);
        refOut->portLen = (uint16_t)(end - (portStart + 1u));
    }
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns the index of the first of the bytes in stopStr at or after start, else end.           */
/* --------------------------------------------------------------------------------------------- */
static size_t _SSFURIFind(SSFCStrIn_t s, size_t start, size_t end, SSFCStrIn_t stopStr)
{
    size_t i;

    SSF_REQUIRE(s != NULL);
    SSF_REQUIRE(start <= end);
    SSF_REQUIRE(stopStr != NULL);

    for (i = start; i < end; i++)
    {
        if (memchr(stopStr, s[i], strlen(stopStr)) != NULL) break;
    }
    return i;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true with *ref filled if uriStr[0..len) is a URI-reference, else false.               */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFURIParseRef(SSFCStrIn_t uriStr, size_t len, bool isRelativeAllowed,
                            SSFURIRef_t *refOut)
{
    size_t pos = 0;
    size_t end;

    SSF_REQUIRE(uriStr != NULL);
    SSF_REQUIRE(len <= SSF_URI_MAX_LEN);
    SSF_REQUIRE(refOut != NULL);

    /* Does a ':' come before any of "/?#"? */
    end = _SSFURIFind(uriStr, 0, len, ":/?#");
    if ((end < len) && (uriStr[end] == ':'))
    {
        /* Yes, it must end a scheme: a relative path may not hold ':' in its first segment */
        if (_SSFURIIsScheme(uriStr, end) == false) return false;
        refOut->schemeLen = (uint16_t)end;
        pos = end + 1u;
    }
    else if (isRelativeAllowed == false)
    {
        /* No, and a relative reference is not allowed */
        return false;
    }
    else { /* No, a relative reference */ }

    /* Does an authority follow ("//", RFC 3986 3.2)? */
    if (((len - pos) >= 2u) && (uriStr[pos] == '/') && (uriStr[pos + 1u] == '/'))
    {
        const char *at;

        /* Yes, it runs to the next "/?#" */
        pos += 2u;
        end = _SSFURIFind(uriStr, pos, len, "/?#");
        refOut->hasAuthority = true;
        at = (const char *)memchr(&uriStr[pos], '@', end - pos);

        /* Is there a userinfo? */
        if (at != NULL)
        {
            /* Yes, up to the first '@', which neither userinfo nor host may hold */
            size_t atPos = (size_t)(at - uriStr);

            if (_SSFURIIsRun(uriStr, pos, atPos, _SSF_URI_SET_USERINFO) == false) return false;
            refOut->hasUserinfo = true;
            refOut->userinfoOff = (uint16_t)pos;
            refOut->userinfoLen = (uint16_t)(atPos - pos);
            pos = atPos + 1u;
        }
        if (_SSFURIParseHostPort(uriStr, pos, end, refOut) == false) return false;
        pos = end;
    }

    /* The path runs to '?' or '#'; after an authority it is empty or starts with '/' */
    end = _SSFURIFind(uriStr, pos, len, "?#");
    if (_SSFURIIsRun(uriStr, pos, end, _SSF_URI_SET_PATH) == false) return false;
    refOut->pathOff = (uint16_t)pos;
    refOut->pathLen = (uint16_t)(end - pos);
    pos = end;

    /* Is there a query? */
    if ((pos < len) && (uriStr[pos] == '?'))
    {
        /* Yes, it runs to '#' */
        pos++;
        end = _SSFURIFind(uriStr, pos, len, "#");
        if (_SSFURIIsRun(uriStr, pos, end, _SSF_URI_SET_QUERY) == false) return false;
        refOut->hasQuery = true;
        refOut->queryOff = (uint16_t)pos;
        refOut->queryLen = (uint16_t)(end - pos);
        pos = end;
    }

    /* Is there a fragment? */
    if (pos < len)
    {
        /* Yes, it runs to the end and may not hold another '#' */
        pos++;
        if (_SSFURIIsRun(uriStr, pos, len, _SSF_URI_SET_QUERY) == false) return false;
        refOut->hasFragment = true;
        refOut->fragmentOff = (uint16_t)pos;
        refOut->fragmentLen = (uint16_t)(len - pos);
    }
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if s[off..off + len) equals the lower case lowerStr, ignoring ASCII case.        */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFURIIsEqualCI(SSFCStrIn_t s, size_t off, size_t len, SSFCStrIn_t lowerStr)
{
    size_t i;

    SSF_REQUIRE(s != NULL);
    SSF_REQUIRE(lowerStr != NULL);

    if (len != strlen(lowerStr)) return false;
    for (i = 0; i < len; i++)
    {
        if (SSFStrCharToLower(s[off + i]) != lowerStr[i]) return false;
    }
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true with *portOut set from the decimal s[off..off + len) if it is 1..65535.          */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFURIPortValue(SSFCStrIn_t s, size_t off, size_t len, uint16_t *portOut)
{
    uint32_t value = 0;
    size_t i;

    SSF_REQUIRE(s != NULL);
    SSF_REQUIRE(portOut != NULL);

    for (i = 0; i < len; i++)
    {
        /* The parser has checked the digits; stop as soon as the value is out of range */
        value = (value * 10u) + (uint32_t)(s[off + i] - '0');
        if (value > 65535u) return false;
    }
    if (value == 0u) return false;
    *portOut = (uint16_t)value;
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Sets *offOut and *lenOut to the authority of a parsed reference, without the "//".            */
/* --------------------------------------------------------------------------------------------- */
static void _SSFURIAuthority(const SSFURIRef_t *ref, size_t *offOut, size_t *lenOut)
{
    size_t start;
    size_t end;
    size_t bracket;

    SSF_REQUIRE(ref != NULL);
    SSF_REQUIRE(ref->hasAuthority);
    SSF_REQUIRE(offOut != NULL);
    SSF_REQUIRE(lenOut != NULL);

    /* An IP-literal's offsets exclude its brackets */
    bracket = ((ref->hostType == SSF_URI_HOST_IPV6) ||
               (ref->hostType == SSF_URI_HOST_IPVFUTURE)) ? 1u : 0u;
    start = ref->hasUserinfo ? ref->userinfoOff : (ref->hostOff - bracket);
    end = ref->hasPort ? (size_t)(ref->portOff + ref->portLen) :
                         (size_t)(ref->hostOff + ref->hostLen + bracket);
    *offOut = start;
    *lenOut = end - start;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true with srcLen bytes of src appended at dstStrOut[*dstStrLenInOut] if they fit.     */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFURIPut(SSFCStrOut_t dstStrOut, size_t dstStrSize, size_t *dstStrLenInOut,
                       const char *src, size_t srcLen)
{
    SSF_REQUIRE(dstStrOut != NULL);
    SSF_REQUIRE(dstStrLenInOut != NULL);
    SSF_REQUIRE(*dstStrLenInOut < dstStrSize);
    SSF_REQUIRE(src != NULL);

    if (srcLen >= (dstStrSize - *dstStrLenInOut)) return false;
    memcpy(&dstStrOut[*dstStrLenInOut], src, srcLen);
    *dstStrLenInOut += srcLen;
    dstStrOut[*dstStrLenInOut] = '\0';
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true with a[0..aLen) then b[0..bLen) appended at dstStrOut[*dstStrLenInOut] if they  */
/* fit.                                                                                          */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFURIPut2(SSFCStrOut_t dstStrOut, size_t dstStrSize, size_t *dstStrLenInOut,
                        const char *a, size_t aLen, const char *b, size_t bLen)
{
    return _SSFURIPut(dstStrOut, dstStrSize, dstStrLenInOut, a, aLen) &&
           _SSFURIPut(dstStrOut, dstStrSize, dstStrLenInOut, b, bLen);
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true with the merged path of RFC 3986 5.2.3 appended to uriStrOut if it fits: the    */
/* base path through its last '/', or "/" for an empty path with authority, then the reference's */
/* path.                                                                                         */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFURIPutMerged(SSFCStrIn_t baseStr, const SSFURIRef_t *base, SSFCStrIn_t refStr,
                             const SSFURIRef_t *ref, SSFCStrOut_t uriStrOut, size_t uriStrSize,
                             size_t *uriStrLenInOut)
{
    const char *dir = &baseStr[base->pathOff];
    size_t n = base->pathLen;

    SSF_REQUIRE(baseStr != NULL);
    SSF_REQUIRE(base != NULL);
    SSF_REQUIRE(refStr != NULL);
    SSF_REQUIRE(ref != NULL);

    while ((n > 0u) && (dir[n - 1u] != '/')) n--;
    if (base->hasAuthority && (base->pathLen == 0u))
    {
        dir = "/";
        n = 1u;
    }
    return _SSFURIPut2(uriStrOut, uriStrSize, uriStrLenInOut, dir, n, &refStr[ref->pathOff],
                       ref->pathLen);
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true with the target's path of RFC 3986 5.2.2 appended to uriStrOut if it fits;      */
/* *isBasePathOut is set when it is the base's path taken unchanged.                             */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFURIPutPath(SSFCStrIn_t baseStr, const SSFURIRef_t *base, SSFCStrIn_t refStr,
                           const SSFURIRef_t *ref, SSFCStrOut_t uriStrOut, size_t uriStrSize,
                           size_t *uriStrLenInOut, bool *isBasePathOut)
{
    SSF_REQUIRE(baseStr != NULL);
    SSF_REQUIRE(base != NULL);
    SSF_REQUIRE(refStr != NULL);
    SSF_REQUIRE(ref != NULL);
    SSF_REQUIRE(isBasePathOut != NULL);

    *isBasePathOut = false;
    /* Does the reference have a scheme, an authority or an absolute path? */
    if ((ref->schemeLen > 0u) || ref->hasAuthority ||
        ((ref->pathLen > 0u) && (refStr[ref->pathOff] == '/')))
    {
        /* Yes, its own path */
        return _SSFURIPut(uriStrOut, uriStrSize, uriStrLenInOut, &refStr[ref->pathOff],
                          ref->pathLen);
    }
    /* No, is its path empty? */
    if (ref->pathLen == 0u)
    {
        /* Yes, the base's path, unchanged */
        *isBasePathOut = true;
        return _SSFURIPut(uriStrOut, uriStrSize, uriStrLenInOut, &baseStr[base->pathOff],
                          base->pathLen);
    }
    /* No, it is merged with the base's */
    return _SSFURIPutMerged(baseStr, base, refStr, ref, uriStrOut, uriStrSize, uriStrLenInOut);
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true with the target's scheme, ':' and any "//" and authority (RFC 3986 5.2.2)      */
/* written to uriStrOut if they fit; *hasAuthorityOut is set when there is an authority. Not     */
/* inlined, so its locals stay out of the resolver's frame.                                      */
/* --------------------------------------------------------------------------------------------- */
SSF_NOINLINE
static bool _SSFURIPutHead(SSFCStrIn_t baseStr, const SSFURIRef_t *base, SSFCStrIn_t refStr,
                           const SSFURIRef_t *ref, SSFCStrOut_t uriStrOut, size_t uriStrSize,
                           size_t *uriStrLenInOut, bool *hasAuthorityOut)
{
    bool isRefScheme;
    bool isRefAuth;
    const SSFURIRef_t *scheme;
    SSFCStrIn_t schemeStr;
    const SSFURIRef_t *auth;
    SSFCStrIn_t authStr;
    size_t off;
    size_t n;

    SSF_REQUIRE(baseStr != NULL);
    SSF_REQUIRE(base != NULL);
    SSF_REQUIRE(refStr != NULL);
    SSF_REQUIRE(ref != NULL);
    SSF_REQUIRE(hasAuthorityOut != NULL);

    /* The scheme is the reference's if it has one, else the base's; so is the authority, */
    /* which the reference may also give without a scheme                                */
    isRefScheme = (ref->schemeLen > 0u);
    isRefAuth = isRefScheme || ref->hasAuthority;
    scheme = isRefScheme ? ref : base;
    schemeStr = isRefScheme ? refStr : baseStr;
    auth = isRefAuth ? ref : base;
    authStr = isRefAuth ? refStr : baseStr;
    *hasAuthorityOut = auth->hasAuthority;
    if (_SSFURIPut2(uriStrOut, uriStrSize, uriStrLenInOut, &schemeStr[scheme->schemeOff],
                    scheme->schemeLen, ":", 1u) == false)
    { return false; }

    /* Is there an authority? */
    if (auth->hasAuthority == false) return true;
    /* Yes, "//" and the authority as written */
    _SSFURIAuthority(auth, &off, &n);
    return _SSFURIPut2(uriStrOut, uriStrSize, uriStrLenInOut, "//", 2u, &authStr[off], n);
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true with the target URI of RFC 3986 5.2.2 to 5.3 built in uriStrOut, else false.     */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFURIResolve(SSFCStrIn_t baseStr, const SSFURIRef_t *base, SSFCStrIn_t refStr,
                           const SSFURIRef_t *ref, SSFCStrOut_t uriStrOut, size_t uriStrSize,
                           size_t *uriStrLenOut)
{
    const SSFURIRef_t *query;
    SSFCStrIn_t queryStr;
    size_t len = 0;
    size_t pathStart;
    bool hasAuthority;
    bool isBasePath;

    SSF_REQUIRE(baseStr != NULL);
    SSF_REQUIRE(base != NULL);
    SSF_REQUIRE(refStr != NULL);
    SSF_REQUIRE(ref != NULL);
    SSF_REQUIRE(uriStrOut != NULL);
    SSF_REQUIRE(uriStrSize > 0u);
    SSF_REQUIRE(uriStrLenOut != NULL);

    uriStrOut[0] = '\0';
    if (_SSFURIPutHead(baseStr, base, refStr, ref, uriStrOut, uriStrSize, &len, &hasAuthority) ==
        false)
    { return false; }

    /* The path (5.2.2), without dot segments unless it is the base's unchanged */
    pathStart = len;
    if (_SSFURIPutPath(baseStr, base, refStr, ref, uriStrOut, uriStrSize, &len, &isBasePath) ==
        false)
    { return false; }
    if (isBasePath == false)
    {
        len = pathStart + SSFURIRemoveDotSegments(&uriStrOut[pathStart], uriStrSize - pathStart);
    }

    /* Without an authority the path may not start with "//" (RFC 3986 3.3) */
    if ((hasAuthority == false) && ((len - pathStart) >= 2u) && (uriStrOut[pathStart] == '/') &&
        (uriStrOut[pathStart + 1u] == '/'))
    {
        return false;
    }

    /* Then the query, the base's with its path unless the reference has one, and the */
    /* reference's fragment (5.3)                                                      */
    query = (isBasePath && (ref->hasQuery == false)) ? base : ref;
    queryStr = (query == base) ? baseStr : refStr;
    if (query->hasQuery &&
        (_SSFURIPut2(uriStrOut, uriStrSize, &len, "?", 1u, &queryStr[query->queryOff],
                     query->queryLen) == false))
    { return false; }
    if (ref->hasFragment &&
        (_SSFURIPut2(uriStrOut, uriStrSize, &len, "#", 1u, &refStr[ref->fragmentOff],
                     ref->fragmentLen) == false))
    { return false; }
    *uriStrLenOut = len;
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if [a, a + aLen) and [b, b + bLen) do not overlap.                               */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFURIIsApart(const void *a, size_t aLen, const void *b, size_t bLen)
{
    uintptr_t ua = (uintptr_t)a;
    uintptr_t ub = (uintptr_t)b;

    SSF_REQUIRE(a != NULL);
    SSF_REQUIRE(b != NULL);

    /* Compare by distance, so a huge length cannot wrap the address arithmetic */
    if ((aLen == 0u) || (bLen == 0u)) return true;
    if (ua < ub) return (aLen <= (ub - ua));
    return (bLen <= (ua - ub));
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true with *refOut filled if uriStr is a valid URI or URI-reference, else false.       */
/* --------------------------------------------------------------------------------------------- */
bool SSFURIParse(SSFCStrIn_t uriStr, size_t uriStrSize, bool isRelativeAllowed,
                 SSFURIRef_t *refOut)
{
    size_t len = 0;

    SSF_REQUIRE(uriStr != NULL);
    SSF_REQUIRE(refOut != NULL);

    memset(refOut, 0, sizeof(*refOut));
    refOut->hostType = SSF_URI_HOST_NONE;

    /* Is the input a string no longer than SSF_URI_MAX_LEN that parses? */
    if (SSFStrLen(uriStr, uriStrSize, &len) && (len <= SSF_URI_MAX_LEN) &&
        _SSFURIParseRef(uriStr, len, isRelativeAllowed, refOut))
    {
        /* Yes */
        SSF_ENSURE(((size_t)refOut->pathOff + refOut->pathLen) <= len);
        return true;
    }

    /* No, report nothing */
    memset(refOut, 0, sizeof(*refOut));
    refOut->hostType = SSF_URI_HOST_NONE;
    return false;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true with the TLS flag, host, port and target of an http(s) URI, else false.          */
/* --------------------------------------------------------------------------------------------- */
bool SSFURIParseHTTP(SSFCStrIn_t uriStr, size_t uriStrSize, bool *isTLSOut,
                     SSFCStrOut_t hostStrOut, size_t hostStrSize, uint16_t *portOut,
                     SSFCStrOut_t targetStrOut, size_t targetStrSize)
{
    SSFURIRef_t ref;
    size_t i;
    size_t targetLen;
    size_t need;
    uint16_t port = 0;
    bool isTLS;

    SSF_REQUIRE(uriStr != NULL);
    SSF_REQUIRE(isTLSOut != NULL);
    SSF_REQUIRE(hostStrOut != NULL);
    SSF_REQUIRE(hostStrSize > 0u);
    SSF_REQUIRE(portOut != NULL);
    SSF_REQUIRE(targetStrOut != NULL);
    SSF_REQUIRE(targetStrSize > 0u);
    SSF_REQUIRE(_SSFURIIsApart(hostStrOut, hostStrSize, targetStrOut, targetStrSize));
    SSF_REQUIRE(_SSFURIIsApart(uriStr, uriStrSize, hostStrOut, hostStrSize));
    SSF_REQUIRE(_SSFURIIsApart(uriStr, uriStrSize, targetStrOut, targetStrSize));

    *isTLSOut = false;
    *portOut = 0;
    hostStrOut[0] = '\0';
    targetStrOut[0] = '\0';

    /* Is it an absolute URI with a scheme of http or https (RFC 9110 4.2.1, 4.2.2)? */
    if ((SSFURIParse(uriStr, uriStrSize, false, &ref) == false) ||
        ((_SSFURIIsEqualCI(uriStr, ref.schemeOff, ref.schemeLen, "http") == false) &&
         (_SSFURIIsEqualCI(uriStr, ref.schemeOff, ref.schemeLen, "https") == false)))
    {
        /* No */
        return false;
    }
    /* Yes, is there a non-empty IPv4 or DNS host and no userinfo (RFC 9110 4.2.1, 4.2.4)? */
    if ((ref.hostLen == 0u) || ref.hasUserinfo ||
        ((ref.hostType != SSF_URI_HOST_REG_NAME) && (ref.hostType != SSF_URI_HOST_IPV4)))
    {
        /* No */
        return false;
    }
    /* Yes, a DNS name holds only unreserved characters, without pct-encoding */
    for (i = 0; i < ref.hostLen; i++)
    {
        if (_SSFURICharClass((uint8_t)uriStr[ref.hostOff + i]) != _SSF_URI_CC_UNRESERVED)
        { return false; }
    }
    isTLS = (ref.schemeLen == 5u);

    /* Is the port absent or empty (RFC 3986 3.2.3)? */
    if (ref.portLen == 0u)
    {
        /* Yes, use the scheme's default */
        port = isTLS ? 443u : 80u;
    }
    else if (_SSFURIPortValue(uriStr, ref.portOff, ref.portLen, &port) == false)
    {
        /* No, and it is not 1..65535 */
        return false;
    }
    else { /* No, a valid port */ }

    /* Is the host, or the path as written, too long for its output? */
    if ((ref.hostLen >= hostStrSize) || (ref.pathLen >= targetStrSize)) return false;

    /* No, the target is the path without dot segments, "/" if empty (RFC 9112 3.2.1) */
    memcpy(targetStrOut, &uriStr[ref.pathOff], ref.pathLen);
    targetStrOut[ref.pathLen] = '\0';
    targetLen = SSFURIRemoveDotSegments(targetStrOut, targetStrSize);
    if (targetLen == 0u)
    {
        targetStrOut[0] = '/';
        targetLen = 1u;
    }

    /* Then the query, kept even when empty (RFC 3986 6.2.3); the fragment is never sent */
    need = targetLen + 1u;
    if (ref.hasQuery) need += 1u + ref.queryLen;
    if (need > targetStrSize)
    {
        /* Too long with the query: clear the partial target */
        targetStrOut[0] = '\0';
        return false;
    }
    if (ref.hasQuery)
    {
        targetStrOut[targetLen] = '?';
        memcpy(&targetStrOut[targetLen + 1u], &uriStr[ref.queryOff], ref.queryLen);
        targetLen += 1u + ref.queryLen;
    }
    targetStrOut[targetLen] = '\0';

    /* Host names are case-insensitive; lower case is the normal form (RFC 3986 6.2.2.1) */
    memcpy(hostStrOut, &uriStr[ref.hostOff], ref.hostLen);
    hostStrOut[ref.hostLen] = '\0';
    SSF_ENSURE(SSFStrToCase(hostStrOut, hostStrSize, SSF_STR_CASE_LOWER));
    *isTLSOut = isTLS;
    *portOut = port;
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true with refStr resolved against baseStr in uriStrOut, else false.                   */
/* --------------------------------------------------------------------------------------------- */
bool SSFURIResolve(SSFCStrIn_t baseStr, size_t baseStrSize, SSFCStrIn_t refStr, size_t refStrSize,
                   SSFCStrOut_t uriStrOut, size_t uriStrSize, size_t *uriStrLenOut)
{
    SSFURIRef_t base;
    SSFURIRef_t ref;

    SSF_REQUIRE(baseStr != NULL);
    SSF_REQUIRE(refStr != NULL);
    SSF_REQUIRE(uriStrOut != NULL);
    SSF_REQUIRE(uriStrSize > 0u);
    SSF_REQUIRE(uriStrLenOut != NULL);
    SSF_REQUIRE(_SSFURIIsApart(baseStr, baseStrSize, uriStrOut, uriStrSize));
    SSF_REQUIRE(_SSFURIIsApart(refStr, refStrSize, uriStrOut, uriStrSize));

    *uriStrLenOut = 0;

    /* Is the base an absolute URI, the reference a URI-reference, and the result built and */
    /* short enough to parse?                                                               */
    if (SSFURIParse(baseStr, baseStrSize, false, &base) &&
        SSFURIParse(refStr, refStrSize, true, &ref) &&
        _SSFURIResolve(baseStr, &base, refStr, &ref, uriStrOut, uriStrSize, uriStrLenOut) &&
        (*uriStrLenOut <= SSF_URI_MAX_LEN))
    {
        /* Yes, and it is itself an absolute URI */
        SSF_ENSURE(SSFURIParse(uriStrOut, uriStrSize, false, &ref));
        return true;
    }

    /* No, report nothing */
    uriStrOut[0] = '\0';
    *uriStrLenOut = 0;
    return false;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns the dot rule of RFC 3986 5.2.4 (A to D) the input in[0..rest) starts with: the bytes */
/* it drops in _SSF_URI_DOT_DROP_MASK with _SSF_URI_DOT_SLASH and _SSF_URI_DOT_POP; 0 if none     */
/* applies (rule E).                                                                             */
/* --------------------------------------------------------------------------------------------- */
static uint8_t _SSFURIDotRule(const char *in, size_t rest)
{
    SSF_REQUIRE(in != NULL);

    /* A: does the input start with "../" or "./"? */
    if ((rest >= 3u) && (memcmp(in, "../", 3) == 0)) return 3u;
    if ((rest >= 2u) && (memcmp(in, "./", 2) == 0)) return 2u;
    /* B: does it start with "/./", or is it "/."? */
    if ((rest >= 3u) && (memcmp(in, "/./", 3) == 0)) return 2u;
    if ((rest == 2u) && (memcmp(in, "/.", 2) == 0)) return 1u | _SSF_URI_DOT_SLASH;
    /* C: does it start with "/../", or is it "/.."? */
    if ((rest >= 4u) && (memcmp(in, "/../", 4) == 0)) return 3u | _SSF_URI_DOT_POP;
    if ((rest == 3u) && (memcmp(in, "/..", 3) == 0))
    {
        return 2u | _SSF_URI_DOT_SLASH | _SSF_URI_DOT_POP;
    }
    /* D: is it "." or ".."? Then it is all dropped */
    if (((rest == 1u) && (in[0] == '.')) || ((rest == 2u) && (memcmp(in, "..", 2) == 0)))
    {
        return (uint8_t)rest;
    }
    return 0;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns the length of pathStrInOut after removing its dot segments in place.                  */
/* --------------------------------------------------------------------------------------------- */
size_t SSFURIRemoveDotSegments(SSFCStrOut_t pathStrInOut, size_t pathStrSize)
{
    size_t pathLen = 0;
    size_t r = 0;
    size_t w = 0;
    uint8_t rule;

    SSF_REQUIRE(pathStrInOut != NULL);
    SSF_REQUIRE(pathStrSize > 0u);
    SSF_REQUIRE(SSFStrLen(pathStrInOut, pathStrSize, &pathLen));

    /* RFC 3986 5.2.4, in place: the output end w never passes the input start r */
    while (r < pathLen)
    {
        rule = _SSFURIDotRule(&pathStrInOut[r], pathLen - r);
        /* Does a dot rule apply? */
        if (rule != 0u)
        {
            /* Yes; a '/' rewritten is input not yet read */
            r += (size_t)(rule & _SSF_URI_DOT_DROP_MASK);
            if ((rule & _SSF_URI_DOT_SLASH) != 0u) pathStrInOut[r] = '/';
            if ((rule & _SSF_URI_DOT_POP) != 0u)
            {
                while ((w > 0u) && (pathStrInOut[w - 1u] != '/')) w--;
                if (w > 0u) w--;
            }
        }
        else
        {
            /* E: no, move the first segment, with its leading '/', to the output */
            do
            {
                pathStrInOut[w] = pathStrInOut[r];
                w++;
                r++;
            } while ((r < pathLen) && (pathStrInOut[r] != '/'));
        }
    }
    pathStrInOut[w] = '\0';
    SSF_ENSURE(w <= pathLen);
    return w;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true with bin percent-encoded into pctStrOut, else false.                             */
/* --------------------------------------------------------------------------------------------- */
bool SSFURIPctEncode(const uint8_t *bin, size_t binLen, SSFCStrOut_t pctStrOut, size_t pctStrSize,
                     size_t *pctStrLenOut)
{
    size_t i;
    size_t len = 0;
    size_t need = 1;

    SSF_REQUIRE(bin != NULL);
    SSF_REQUIRE(pctStrOut != NULL);
    SSF_REQUIRE(pctStrSize > 0u);
    SSF_REQUIRE(pctStrLenOut != NULL);
    SSF_REQUIRE(_SSFURIIsApart(bin, binLen, pctStrOut, pctStrSize));

    pctStrOut[0] = '\0';
    *pctStrLenOut = 0;

    /* Measure first, NUL included, stopping at pctStrSize so the sum cannot wrap */
    for (i = 0; i < binLen; i++)
    {
        need += (_SSFURICharClass(bin[i]) == _SSF_URI_CC_UNRESERVED) ? 1u : 3u;
        if (need > pctStrSize) return false;
    }

    /* Unreserved bytes as they are, all others as "%XX" in upper case (RFC 3986 2.1, 2.3) */
    for (i = 0; i < binLen; i++)
    {
        /* Is the byte unreserved? */
        if (_SSFURICharClass(bin[i]) == _SSF_URI_CC_UNRESERVED)
        {
            /* Yes */
            pctStrOut[len] = (char)bin[i];
            len++;
        }
        else
        {
            /* No, escape it */
            pctStrOut[len] = '%';
            SSF_ENSURE(SSFHexBinToByte(bin[i], &pctStrOut[len + 1u], 2u, SSF_HEX_CASE_UPPER));
            len += 3u;
        }
    }
    pctStrOut[len] = '\0';
    SSF_ENSURE((len + 1u) == need);
    *pctStrLenOut = len;
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true with pctStr percent-decoded into binOut, else false.                             */
/* --------------------------------------------------------------------------------------------- */
bool SSFURIPctDecode(SSFCStrIn_t pctStr, size_t pctStrLen, uint8_t *binOut, size_t binSize,
                     size_t *binLenOut)
{
    size_t r;
    size_t w = 0;
    size_t len = 0;
    uint8_t b;

    SSF_REQUIRE(pctStr != NULL);
    SSF_REQUIRE(binOut != NULL);
    SSF_REQUIRE(binLenOut != NULL);
    SSF_REQUIRE(((const void *)pctStr == (const void *)binOut) ||
                _SSFURIIsApart(pctStr, pctStrLen, binOut, binSize));

    *binLenOut = 0;

    /* Validate and measure first, so a failure writes nothing (RFC 3986 2.1) */
    for (r = 0; r < pctStrLen; r++)
    {
        /* Is it a '%' not followed by two hex digits? */
        if ((pctStr[r] == '%') &&
            (((r + 2u) >= pctStrLen) || (SSFHexByteToBin(&pctStr[r + 1u], &b) == false)))
        {
            /* Yes */
            return false;
        }
        if (pctStr[r] == '%') r += 2u;
        len++;
    }
    if (len > binSize) return false;

    /* Decode; the write index never passes the read index, so out may be pctStr */
    for (r = 0; r < pctStrLen; r++)
    {
        /* Is it an escape? */
        if (pctStr[r] == '%')
        {
            /* Yes */
            SSF_ENSURE(SSFHexByteToBin(&pctStr[r + 1u], &binOut[w]));
            r += 2u;
        }
        else { binOut[w] = (uint8_t)pctStr[r]; }
        w++;
    }
    SSF_ENSURE(w == len);
    *binLenOut = len;
    return true;
}
