/* --------------------------------------------------------------------------------------------- */
/* Small System Framework                                                                        */
/*                                                                                               */
/* ssfhttphdr.c                                                                                  */
/* Builds HTTP/1.1 request heads and parses response heads (RFC 9112); no I/O.                   */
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
#include "ssfport.h"
#include "ssf.h"
#include "ssfassert.h"
#include "ssfstr.h"
#include "ssfhttphdr.h"
#include "ssfdec.h"
#include "ssfhex.h"
#include "ssfdtime.h"

/* --------------------------------------------------------------------------------------------- */
/* Defines                                                                                       */
/* --------------------------------------------------------------------------------------------- */
#define SSF_HTTP_HDR_VERSION_TEXT        " HTTP/1.1\r\n"
#define SSF_HTTP_HDR_HOST_TEXT           "Host: "
#define SSF_HTTP_HDR_STATUS_PREFIX_TEXT  "HTTP/1.1 "
#define SSF_HTTP_HDR_STATUS_LINE_MIN     (12u)          /* "HTTP/x.y nnn" */
#define SSF_HTTP_HDR_VERSION_LEN         (8u)           /* "HTTP/x.y" */
#define SSF_HTTP_HDR_PORT_TEXT_MAX       (6u)           /* ":65535" */
#define SSF_HTTP_HDR_CHUNKED_MAGIC       (0x43484e4bul)  /* "CHNK" */

/* Response parser states */
typedef enum
{
    SSF_HTTP_HDR_ST_STATUS,          /* Fixed-position "HTTP/x.y nnn" */
    SSF_HTTP_HDR_ST_STATUS_END,      /* After the code: SP then reason, or CR */
    SSF_HTTP_HDR_ST_REASON,
    SSF_HTTP_HDR_ST_LINE_START,      /* Start of a field line, or the empty line */
    SSF_HTTP_HDR_ST_NAME,
    SSF_HTTP_HDR_ST_VALUE,
    SSF_HTTP_HDR_ST_LF,              /* CR seen; LF must follow */
    SSF_HTTP_HDR_ST_END_LF,          /* CR of the empty line seen */
    SSF_HTTP_HDR_ST_REQ_LEAD,        /* Request: an empty line, or the first method byte */
    SSF_HTTP_HDR_ST_REQ_LEAD_LF,     /* Request: CR of a leading empty line seen */
    SSF_HTTP_HDR_ST_REQ_METHOD,
    SSF_HTTP_HDR_ST_REQ_TARGET_FIRST,
    SSF_HTTP_HDR_ST_REQ_TARGET,
    SSF_HTTP_HDR_ST_REQ_VERSION,     /* Fixed-position "HTTP/x.y" */
    SSF_HTTP_HDR_ST_REQ_LINE_CR,
    SSF_HTTP_HDR_ST_REQ_LINE_LF
} SSFHTTPHdrState_t;

/* Field section scanner shared by the response and request parsers */
typedef struct
{
    SSFHTTPHdrState_t st;
    size_t nameOff;
    size_t nameLen;
    size_t valueOff;
    size_t valueEnd;
    bool isValueStarted;
    bool isFull;                     /* MALFORMED because the field cap was reached */
} SSFHTTPHdrScan_t;

/* Chunked decoder states */
typedef enum
{
    SSF_HTTP_HDR_CK_SIZE_FIRST,      /* First chunk-size byte: a hex digit */
    SSF_HTTP_HDR_CK_SIZE,            /* More digits, an extension, or CR */
    SSF_HTTP_HDR_CK_EXT_BWS,         /* BWS that must lead to ";" */
    SSF_HTTP_HDR_CK_EXT_NAME_FIRST,  /* After ";": BWS, then the first chunk-ext-name byte */
    SSF_HTTP_HDR_CK_EXT_NAME,        /* chunk-ext-name */
    SSF_HTTP_HDR_CK_EXT_NAME_BWS,    /* BWS after a name: "=" or ";" must follow */
    SSF_HTTP_HDR_CK_EXT_VAL_FIRST,   /* After "=": BWS, then a token or a quoted-string */
    SSF_HTTP_HDR_CK_EXT_VAL_TOKEN,   /* Token chunk-ext-val */
    SSF_HTTP_HDR_CK_EXT_VAL_QUOTED,  /* Inside a quoted-string chunk-ext-val */
    SSF_HTTP_HDR_CK_EXT_VAL_QPAIR,   /* After "\\" in a quoted-string */
    SSF_HTTP_HDR_CK_EXT_VAL_END,     /* After the closing quote */
    SSF_HTTP_HDR_CK_SIZE_LF,         /* CR of the chunk-size line seen */
    SSF_HTTP_HDR_CK_DATA,            /* chunk-data */
    SSF_HTTP_HDR_CK_DATA_CR,         /* CR after chunk-data */
    SSF_HTTP_HDR_CK_DATA_LF,         /* LF after chunk-data */
    SSF_HTTP_HDR_CK_TRAILER_START,   /* After the last chunk: a trailer line or the final CR */
    SSF_HTTP_HDR_CK_TRAILER_NAME,    /* Trailer field name */
    SSF_HTTP_HDR_CK_TRAILER_VALUE,   /* Trailer field value */
    SSF_HTTP_HDR_CK_TRAILER_LF,      /* CR of a trailer field line seen */
    SSF_HTTP_HDR_CK_END_LF,          /* CR of the final CRLF seen */
    SSF_HTTP_HDR_CK_DONE,
    SSF_HTTP_HDR_CK_MALFORMED
} SSFHTTPHdrChunkState_t;

/* --------------------------------------------------------------------------------------------- */
/* Returns true if c is a tchar (RFC 9110 5.6.2).                                                */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFHTTPHdrIsTChar(uint8_t c)
{
    /* Is c a letter or a digit? */
    if (((c >= 'a') && (c <= 'z')) || ((c >= 'A') && (c <= 'Z')) || SSFIsDigit(c))
    {
        /* Yes */
        return true;
    }
    /* No, is it one of the other tchars? */
    return ((c != 0) && (memchr("!#$%&'*+-.^_`|~", c, 15) != NULL));
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if c may appear in a field value or reason phrase: HTAB, SP, VCHAR, obs-text.    */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFHTTPHdrIsValueChar(uint8_t c)
{
    return ((c == '\t') || ((c >= 0x20u) && (c != 0x7Fu)));
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if c is VCHAR, visible ASCII (RFC 5234 B.1): a request-target byte.              */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFHTTPHdrIsVChar(uint8_t c)
{
    return ((c >= 0x21u) && (c <= 0x7Eu));
}

/* --------------------------------------------------------------------------------------------- */
/* Takes byte v (0..7) of HTTP-version, "HTTP/" DIGIT "." DIGIT (RFC 9112 2.3), setting the      */
/* digits; false if c is not valid there.                                                        */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFHTTPHdrVersionByte(uint8_t c, size_t v, uint8_t *majorOut, uint8_t *minorOut)
{
    static const char versionPrefix[] = "HTTP/";

    SSF_REQUIRE(v < SSF_HTTP_HDR_VERSION_LEN);
    SSF_REQUIRE(majorOut != NULL);
    SSF_REQUIRE(minorOut != NULL);

    /* Is it a byte of "HTTP/"? */
    if (v < 5u) return (c == (uint8_t)versionPrefix[v]);
    /* No, is it the "."? */
    if (v == 6u) return (c == '.');
    /* No, a version digit */
    if (SSFIsDigit(c) == false) return false;
    if (v == 5u) *majorOut = (uint8_t)(c - '0');
    else *minorOut = (uint8_t)(c - '0');
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if a[0..aLen) equals bStr, ASCII case-insensitively if isCI.                     */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFHTTPHdrEquals(const uint8_t *a, size_t aLen, SSFCStrIn_t bStr, bool isCI)
{
    size_t i;

    SSF_REQUIRE((a != NULL) || (aLen == 0));
    SSF_REQUIRE(bStr != NULL);

    for (i = 0; i < aLen; i++)
    {
        uint8_t cb = (uint8_t)bStr[i];

        if (cb == 0) return false;
        /* Case-insensitive compare? */
        if (isCI)
        {
            /* Yes, compare lower-cased bytes */
            if (SSFStrCharToLower((char)a[i]) != SSFStrCharToLower((char)cb)) return false;
        }
        else
        {
            /* No, compare exact bytes */
            if (a[i] != cb) return false;
        }
    }
    return (bStr[aLen] == 0);
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true with *lenOut set to the length of textStr if NUL is within textSize, else false. */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFHTTPHdrLen(SSFCStrIn_t textStr, size_t textSize, size_t *lenOut)
{
    SSF_REQUIRE(textStr != NULL);
    SSF_REQUIRE(lenOut != NULL);

    return SSFStrLen(textStr, textSize, lenOut);
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if textStr[0..textLen) is a non-empty token.                                     */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFHTTPHdrIsToken(SSFCStrIn_t textStr, size_t textLen)
{
    size_t i;

    SSF_REQUIRE(textStr != NULL);

    if (textLen == 0) return false;
    for (i = 0; i < textLen; i++)
    { if (_SSFHTTPHdrIsTChar((uint8_t)textStr[i]) == false) return false; }
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if textStr[0..textLen) is a non-empty request target with valid %XX escapes.     */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFHTTPHdrIsTarget(SSFCStrIn_t textStr, size_t textLen)
{
    size_t i;

    SSF_REQUIRE(textStr != NULL);

    if (textLen == 0) return false;
    for (i = 0; i < textLen; i++)
    {
        uint8_t c = (uint8_t)textStr[i];

        /* Start of a percent escape? */
        if (c == '%')
        {
            /* Yes, two hex digits must follow */
            if ((i + 2u) >= textLen) return false;
            if ((SSFIsHex(textStr[i + 1u]) == false) || (SSFIsHex(textStr[i + 2u]) == false))
            { return false; }
            i += 2u;
            continue;
        }
        /* No, is it a letter or a digit? */
        if (((c >= 'a') && (c <= 'z')) || ((c >= 'A') && (c <= 'Z')) || SSFIsDigit(c))
        {
            /* Yes */
            continue;
        }
        /* No, it must be one of the other characters a target allows */
        if ((c == 0) || (memchr("-._~:/?[]@!$&'()*+,;=", c, 21) == NULL)) return false;
    }
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if textStr[0..textLen) is a non-empty host: letters, digits, '-', '.', '_', '~'. */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFHTTPHdrIsHost(SSFCStrIn_t textStr, size_t textLen)
{
    size_t i;

    SSF_REQUIRE(textStr != NULL);

    if (textLen == 0) return false;
    for (i = 0; i < textLen; i++)
    {
        uint8_t c = (uint8_t)textStr[i];

        /* Is c a letter or a digit? */
        if (((c >= 'a') && (c <= 'z')) || ((c >= 'A') && (c <= 'Z')) || SSFIsDigit(c))
        {
            /* Yes */
            continue;
        }
        /* No, it must be one of the other characters a host allows */
        if ((c != '-') && (c != '.') && (c != '_') && (c != '~')) return false;
    }
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if textStr[0..textLen) is a field value, maybe empty, with no edge whitespace.   */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFHTTPHdrIsValue(SSFCStrIn_t textStr, size_t textLen)
{
    size_t i;

    SSF_REQUIRE(textStr != NULL);

    if (textLen == 0) return true;
    /* Is there whitespace at either edge? */
    if ((textStr[0] == ' ') || (textStr[0] == '\t') || (textStr[textLen - 1u] == ' ') ||
        (textStr[textLen - 1u] == '\t'))
    {
        /* Yes */
        return false;
    }
    /* No, every byte must be a field value byte */
    for (i = 0; i < textLen; i++)
    { if (_SSFHTTPHdrIsValueChar((uint8_t)textStr[i]) == false) return false; }
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Appends srcLen bytes of src at bufOut[*posInOut]; caller has checked they fit.                */
/* --------------------------------------------------------------------------------------------- */
static void _SSFHTTPHdrPut(uint8_t *bufOut, size_t *posInOut, const void *src, size_t srcLen)
{
    SSF_REQUIRE(bufOut != NULL);
    SSF_REQUIRE(posInOut != NULL);
    SSF_REQUIRE((src != NULL) || (srcLen == 0));

    memcpy(&bufOut[*posInOut], src, srcLen);
    *posInOut += srcLen;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns the NUL-scan bound for a string that must fit in room bytes: room + 1, or SIZE_MAX.   */
/* --------------------------------------------------------------------------------------------- */
static size_t _SSFHTTPHdrScanMax(size_t room)
{
    return (room < SIZE_MAX) ? (room + 1u) : SIZE_MAX;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true with the request line and Host field written at bufOut[0], else false.           */
/* --------------------------------------------------------------------------------------------- */
bool SSFHTTPHdrReqBegin(uint8_t *bufOut, size_t bufSize, size_t *lenOut, SSFCStrIn_t methodStr,
                        SSFCStrIn_t targetStr, SSFCStrIn_t hostStr, uint16_t portOpt)
{
    size_t methodLen;
    size_t targetLen;
    size_t hostLen;
    size_t portLen = 0;
    size_t scan;
    uint64_t need;
    size_t pos = 0;
    char portText[SSF_HTTP_HDR_PORT_TEXT_MAX];                  /* Not NUL terminated */

    SSF_REQUIRE(bufOut != NULL);
    SSF_REQUIRE(lenOut != NULL);
    SSF_REQUIRE(methodStr != NULL);
    SSF_REQUIRE(targetStr != NULL);
    SSF_REQUIRE(hostStr != NULL);

    *lenOut = 0;
    scan = _SSFHTTPHdrScanMax(bufSize);

    /* Is a string longer than the buffer, or not a valid method, target or host? */
    if ((_SSFHTTPHdrLen(methodStr, scan, &methodLen) == false) ||
        (_SSFHTTPHdrLen(targetStr, scan, &targetLen) == false) ||
        (_SSFHTTPHdrLen(hostStr, scan, &hostLen) == false) ||
        (_SSFHTTPHdrIsToken(methodStr, methodLen) == false) ||
        (_SSFHTTPHdrIsTarget(targetStr, targetLen) == false) ||
        (_SSFHTTPHdrIsHost(hostStr, hostLen) == false))
    {
        /* Yes */
        return false;
    }

    /* Port specified? */
    if (portOpt != 0)
    {
        uint16_t p = portOpt;
        size_t i;

        /* Yes, format ":port" right to left */
        portText[0] = ':';
        for (portLen = 1; p > 0; p = (uint16_t)(p / 10u)) portLen++;
        for (i = portLen - 1u, p = portOpt; i > 0; i--, p = (uint16_t)(p / 10u))
        { portText[i] = (char)('0' + (p % 10u)); }
    }

    /* No, summed in 64 bits so the sum of lengths that each fit cannot wrap */
    need = ((uint64_t)methodLen + 1u + (uint64_t)targetLen +
            (sizeof(SSF_HTTP_HDR_VERSION_TEXT) - 1u) + (sizeof(SSF_HTTP_HDR_HOST_TEXT) - 1u) +
            (uint64_t)hostLen + (uint64_t)portLen + 2u);
    if (need > (uint64_t)bufSize) return false;

    _SSFHTTPHdrPut(bufOut, &pos, methodStr, methodLen);
    _SSFHTTPHdrPut(bufOut, &pos, " ", 1);
    _SSFHTTPHdrPut(bufOut, &pos, targetStr, targetLen);
    _SSFHTTPHdrPut(bufOut, &pos, SSF_HTTP_HDR_VERSION_TEXT, sizeof(SSF_HTTP_HDR_VERSION_TEXT) - 1u);
    _SSFHTTPHdrPut(bufOut, &pos, SSF_HTTP_HDR_HOST_TEXT, sizeof(SSF_HTTP_HDR_HOST_TEXT) - 1u);
    _SSFHTTPHdrPut(bufOut, &pos, hostStr, hostLen);
    _SSFHTTPHdrPut(bufOut, &pos, portText, portLen);
    _SSFHTTPHdrPut(bufOut, &pos, "\r\n", 2);
    SSF_ASSERT((uint64_t)pos == need);
    *lenOut = pos;
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true with "name: value CRLF" appended, else false with *lenInOut unchanged.           */
/* --------------------------------------------------------------------------------------------- */
bool SSFHTTPHdrReqAddField(uint8_t *bufOut, size_t bufSize, size_t *lenInOut, SSFCStrIn_t nameStr,
                           SSFCStrIn_t valueStr)
{
    size_t nameLen;
    size_t valueLen;
    size_t left;
    size_t pos;

    SSF_REQUIRE(bufOut != NULL);
    SSF_REQUIRE(lenInOut != NULL);
    SSF_REQUIRE(*lenInOut <= bufSize);
    SSF_REQUIRE(nameStr != NULL);
    SSF_REQUIRE(valueStr != NULL);

    left = bufSize - *lenInOut;

    /* Is a string longer than the room left, not a valid name or value, or the name Host? */
    if ((_SSFHTTPHdrLen(nameStr, _SSFHTTPHdrScanMax(left), &nameLen) == false) ||
        (_SSFHTTPHdrLen(valueStr, _SSFHTTPHdrScanMax(left), &valueLen) == false) ||
        (_SSFHTTPHdrIsToken(nameStr, nameLen) == false) ||
        (_SSFHTTPHdrIsValue(valueStr, valueLen) == false) ||
        _SSFHTTPHdrEquals((const uint8_t *)nameStr, nameLen, "host", true))
    {
        /* Yes */
        return false;
    }
    /* No, summed in 64 bits so the sum of lengths that each fit cannot wrap */
    if (((uint64_t)nameLen + 2u + (uint64_t)valueLen + 2u) > (uint64_t)left) return false;

    pos = *lenInOut;
    _SSFHTTPHdrPut(bufOut, &pos, nameStr, nameLen);
    _SSFHTTPHdrPut(bufOut, &pos, ": ", 2);
    _SSFHTTPHdrPut(bufOut, &pos, valueStr, valueLen);
    _SSFHTTPHdrPut(bufOut, &pos, "\r\n", 2);
    *lenInOut = pos;
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true with the empty line appended, else false with *lenInOut unchanged.               */
/* --------------------------------------------------------------------------------------------- */
bool SSFHTTPHdrReqEnd(uint8_t *bufOut, size_t bufSize, size_t *lenInOut)
{
    size_t pos;

    SSF_REQUIRE(bufOut != NULL);
    SSF_REQUIRE(lenInOut != NULL);
    SSF_REQUIRE(*lenInOut <= bufSize);

    if ((bufSize - *lenInOut) < 2u) return false;
    pos = *lenInOut;
    _SSFHTTPHdrPut(bufOut, &pos, "\r\n", 2);
    *lenInOut = pos;
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Standard reason phrases (RFC 9110 15, RFC 6585), in status order                              */
/* --------------------------------------------------------------------------------------------- */
typedef struct
{
    uint16_t status;
    const char *reason;
} SSFHTTPHdrReason_t;

static const SSFHTTPHdrReason_t _SSFHTTPHdrReasons[] =
{
    { 100u, "Continue" }, { 101u, "Switching Protocols" },
    { 200u, "OK" }, { 201u, "Created" }, { 202u, "Accepted" },
    { 203u, "Non-Authoritative Information" }, { 204u, "No Content" },
    { 205u, "Reset Content" }, { 206u, "Partial Content" },
    { 300u, "Multiple Choices" }, { 301u, "Moved Permanently" }, { 302u, "Found" },
    { 303u, "See Other" }, { 304u, "Not Modified" }, { 305u, "Use Proxy" },
    { 307u, "Temporary Redirect" }, { 308u, "Permanent Redirect" },
    { 400u, "Bad Request" }, { 401u, "Unauthorized" }, { 402u, "Payment Required" },
    { 403u, "Forbidden" }, { 404u, "Not Found" }, { 405u, "Method Not Allowed" },
    { 406u, "Not Acceptable" }, { 407u, "Proxy Authentication Required" },
    { 408u, "Request Timeout" }, { 409u, "Conflict" }, { 410u, "Gone" },
    { 411u, "Length Required" }, { 412u, "Precondition Failed" },
    { 413u, "Content Too Large" }, { 414u, "URI Too Long" },
    { 415u, "Unsupported Media Type" }, { 416u, "Range Not Satisfiable" },
    { 417u, "Expectation Failed" }, { 421u, "Misdirected Request" },
    { 422u, "Unprocessable Content" }, { 426u, "Upgrade Required" },
    { 428u, "Precondition Required" }, { 429u, "Too Many Requests" },
    { 431u, "Request Header Fields Too Large" },
    { 500u, "Internal Server Error" }, { 501u, "Not Implemented" }, { 502u, "Bad Gateway" },
    { 503u, "Service Unavailable" }, { 504u, "Gateway Timeout" },
    { 505u, "HTTP Version Not Supported" }
};

static const char _SSFHTTPHdrWdays[] = "SunMonTueWedThuFriSat";
static const char _SSFHTTPHdrMonths[] = "JanFebMarAprMayJunJulAugSepOctNovDec";

/* --------------------------------------------------------------------------------------------- */
/* Returns the standard reason phrase of status, or "" if it has none.                           */
/* --------------------------------------------------------------------------------------------- */
SSFCStrIn_t SSFHTTPHdrReasonPhrase(uint16_t status)
{
    size_t i;

    for (i = 0; i < (sizeof(_SSFHTTPHdrReasons) / sizeof(_SSFHTTPHdrReasons[0])); i++)
    {
        if (_SSFHTTPHdrReasons[i].status == status) return _SSFHTTPHdrReasons[i].reason;
    }
    return "";
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true with the status line written at bufOut[0], else false with *lenOut 0.            */
/* --------------------------------------------------------------------------------------------- */
bool SSFHTTPHdrRespBegin(uint8_t *bufOut, size_t bufSize, size_t *lenOut, uint16_t status,
                         SSFCStrIn_t reasonStrOpt)
{
    SSFCStrIn_t reasonStr;
    size_t reasonLen;
    size_t pos = 0;
    size_t i;
    char code[3];

    SSF_REQUIRE(bufOut != NULL);
    SSF_REQUIRE(lenOut != NULL);
    SSF_REQUIRE((status >= 100u) && (status <= 599u));

    *lenOut = 0;
    reasonStr = (reasonStrOpt == NULL) ? SSFHTTPHdrReasonPhrase(status) : reasonStrOpt;
    if (_SSFHTTPHdrLen(reasonStr, _SSFHTTPHdrScanMax(bufSize), &reasonLen) == false) return false;
    /* reason-phrase = 1*( HTAB / SP / VCHAR / obs-text ) (RFC 9112 4) */
    for (i = 0; i < reasonLen; i++)
    { if (_SSFHTTPHdrIsValueChar((uint8_t)reasonStr[i]) == false) return false; }
    /* "HTTP/1.1 " 3DIGIT SP reason CRLF; summed in 64 bits so it cannot wrap */
    if (((sizeof(SSF_HTTP_HDR_STATUS_PREFIX_TEXT) - 1u) + 4u + (uint64_t)reasonLen + 2u) >
        (uint64_t)bufSize) return false;

    code[0] = (char)('0' + (status / 100u));
    code[1] = (char)('0' + ((status / 10u) % 10u));
    code[2] = (char)('0' + (status % 10u));
    _SSFHTTPHdrPut(bufOut, &pos, SSF_HTTP_HDR_STATUS_PREFIX_TEXT,
                   sizeof(SSF_HTTP_HDR_STATUS_PREFIX_TEXT) - 1u);
    _SSFHTTPHdrPut(bufOut, &pos, code, sizeof(code));
    _SSFHTTPHdrPut(bufOut, &pos, " ", 1);
    _SSFHTTPHdrPut(bufOut, &pos, reasonStr, reasonLen);
    _SSFHTTPHdrPut(bufOut, &pos, "\r\n", 2);
    *lenOut = pos;
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Writes two decimal digits of v at out.                                                        */
/* --------------------------------------------------------------------------------------------- */
static void _SSFHTTPHdrPut2(char *out, uint32_t v)
{
    SSF_REQUIRE(out != NULL);
    SSF_REQUIRE(v < 100u);

    out[0] = (char)('0' + (v / 10u));
    out[1] = (char)('0' + (v % 10u));
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true with unixSys written as an IMF-fixdate, else false with dateStrOut "".           */
/* --------------------------------------------------------------------------------------------- */
bool SSFHTTPHdrDate(SSFPortTick_t unixSys, SSFCStrOut_t dateStrOut, size_t dateStrSize)
{
    SSFDTimeStruct_t ts;
    uint32_t year;

    SSF_REQUIRE(dateStrOut != NULL);
    SSF_REQUIRE(dateStrSize > 0);

    dateStrOut[0] = 0;
    if (dateStrSize < SSF_HTTP_HDR_DATE_SIZE) return false;
    /* Whole seconds only: IMF-fixdate has no fraction */
    unixSys -= (unixSys % SSF_TICKS_PER_SEC);
    if (SSFDTimeUnixToStruct(unixSys, &ts, sizeof(ts)) == false) return false;

    /* day-name "," SP 2DIGIT SP month SP 4DIGIT SP hh ":" mm ":" ss SP "GMT" */
    year = (uint32_t)ts.year + SSFDTIME_EPOCH_YEAR;
    memcpy(&dateStrOut[0], &_SSFHTTPHdrWdays[ts.wday * 3u], 3u);
    memcpy(&dateStrOut[3], ", ", 2u);
    _SSFHTTPHdrPut2(&dateStrOut[5], (uint32_t)ts.day + 1u);
    dateStrOut[7] = ' ';
    memcpy(&dateStrOut[8], &_SSFHTTPHdrMonths[ts.month * 3u], 3u);
    dateStrOut[11] = ' ';
    _SSFHTTPHdrPut2(&dateStrOut[12], year / 100u);
    _SSFHTTPHdrPut2(&dateStrOut[14], year % 100u);
    dateStrOut[16] = ' ';
    _SSFHTTPHdrPut2(&dateStrOut[17], ts.hour);
    dateStrOut[19] = ':';
    _SSFHTTPHdrPut2(&dateStrOut[20], ts.min);
    dateStrOut[22] = ':';
    _SSFHTTPHdrPut2(&dateStrOut[23], ts.sec);
    memcpy(&dateStrOut[25], " GMT", 5u);
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Takes byte c at index i of a field section; INCOMPLETE to go on, COMPLETE or MALFORMED.       */
/* --------------------------------------------------------------------------------------------- */
static SSFHTTPHdrParse_t _SSFHTTPHdrScanField(SSFHTTPHdrScan_t *sc, uint8_t c, size_t i,
                                              SSFHTTPHdrFieldRef_t *fields,
                                              uint16_t *fieldCountInOut, uint16_t *headLenOut)
{
    switch (sc->st)
    {
    case SSF_HTTP_HDR_ST_LF:
        if (c != '\n') return SSF_HTTP_HDR_MALFORMED;
        sc->st = SSF_HTTP_HDR_ST_LINE_START;
        break;

    case SSF_HTTP_HDR_ST_LINE_START:
        /* Is it the empty line that ends the head? */
        if (c == '\r')
        {
            /* Yes */
            sc->st = SSF_HTTP_HDR_ST_END_LF;
        }
        /* No, does a field name start here? */
        else if (_SSFHTTPHdrIsTChar(c))
        {
            /* Yes */
            sc->nameOff = i;
            sc->st = SSF_HTTP_HDR_ST_NAME;
        }
        else { /* No, a leading SP or HTAB would be obs-fold */ return SSF_HTTP_HDR_MALFORMED; }
        break;

    case SSF_HTTP_HDR_ST_NAME:
        /* End of the field name? */
        if (c == ':')
        {
            /* Yes, the value sets its offsets */
            sc->nameLen = i - sc->nameOff;
            sc->isValueStarted = false;
            sc->st = SSF_HTTP_HDR_ST_VALUE;
        }
        /* No, it must be a name byte */
        else if (_SSFHTTPHdrIsTChar(c) == false) return SSF_HTTP_HDR_MALFORMED;
        else { /* No, more name */ }
        break;

    case SSF_HTTP_HDR_ST_VALUE:
        /* End of the field line? */
        if (c == '\r')
        {
            SSFHTTPHdrFieldRef_t *f;

            /* Yes, record the field */
            if (*fieldCountInOut >= SSF_HTTP_CONFIG_MAX_FIELDS)
            {
                sc->isFull = true;
                return SSF_HTTP_HDR_MALFORMED;
            }
            f = &fields[*fieldCountInOut];
            f->nameOff = (uint16_t)sc->nameOff;
            f->nameLen = (uint16_t)sc->nameLen;
            /* Is the value empty? */
            if (sc->isValueStarted == false)
            {
                /* Yes */
                sc->valueOff = i;
                sc->valueEnd = i;
            }
            f->valueOff = (uint16_t)sc->valueOff;
            f->valueLen = (uint16_t)(sc->valueEnd - sc->valueOff);
            (*fieldCountInOut)++;
            sc->st = SSF_HTTP_HDR_ST_LF;
        }
        /* No, it must be a field value byte */
        else if (_SSFHTTPHdrIsValueChar(c) == false) return SSF_HTTP_HDR_MALFORMED;
        /* Is it a byte of the value, not OWS around it? */
        else if ((c != ' ') && (c != '\t'))
        {
            /* Yes, is it the first? */
            if (sc->isValueStarted == false)
            {
                /* Yes */
                sc->isValueStarted = true;
                sc->valueOff = i;
            }
            sc->valueEnd = i + 1u;
        }
        else { /* No, OWS */ }
        break;

    case SSF_HTTP_HDR_ST_END_LF:
        if (c != '\n') return SSF_HTTP_HDR_MALFORMED;
        *headLenOut = (uint16_t)(i + 1u);
        return SSF_HTTP_HDR_COMPLETE;

    default:
        SSF_ERROR();
    }
    return SSF_HTTP_HDR_INCOMPLETE;
}

/* --------------------------------------------------------------------------------------------- */
/* Takes byte i (0..11) of the status line's "HTTP/x.y nnn" (RFC 9112 4), setting the version    */
/* digits and adding a status digit to *statusInOut; false if c is not valid there.              */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFHTTPHdrStatusByte(uint8_t c, size_t i, SSFHTTPHdrResponse_t *respOut,
                                  uint16_t *statusInOut)
{
    SSF_REQUIRE(i < SSF_HTTP_HDR_STATUS_LINE_MIN);
    SSF_REQUIRE(respOut != NULL);
    SSF_REQUIRE(statusInOut != NULL);

    /* Is it a byte of HTTP-version? */
    if (i < SSF_HTTP_HDR_VERSION_LEN)
    {
        /* Yes */
        return _SSFHTTPHdrVersionByte(c, i, &respOut->versionMajor, &respOut->versionMinor);
    }
    /* No, is it the SP after it? */
    if (i == SSF_HTTP_HDR_VERSION_LEN) return (c == ' ');
    /* No, a status-code digit */
    if (SSFIsDigit(c) == false) return false;
    *statusInOut = (uint16_t)((*statusInOut * 10u) + (uint16_t)(c - '0'));
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns COMPLETE with *respOut filled, INCOMPLETE if valid so far, else MALFORMED.            */
/* --------------------------------------------------------------------------------------------- */
SSFHTTPHdrParse_t SSFHTTPHdrParseResponse(const uint8_t *buf, size_t bufLen,
                                          SSFHTTPHdrResponse_t *respOut)
{
    SSFHTTPHdrScan_t sc;
    size_t lim = (bufLen > SSF_HTTP_HDR_MAX_HEAD_SIZE) ? SSF_HTTP_HDR_MAX_HEAD_SIZE : bufLen;
    size_t i;
    uint16_t status = 0;
    SSFHTTPHdrParse_t r;

    SSF_REQUIRE((buf != NULL) || (bufLen == 0));
    SSF_REQUIRE(respOut != NULL);

    memset(respOut, 0, sizeof(*respOut));
    memset(&sc, 0, sizeof(sc));
    sc.st = SSF_HTTP_HDR_ST_STATUS;
    for (i = 0; i < lim; i++)
    {
        uint8_t c = buf[i];

        switch (sc.st)
        {
        case SSF_HTTP_HDR_ST_STATUS:
            /* "HTTP/" DIGIT "." DIGIT SP 3DIGIT, each at a fixed position */
            if (!_SSFHTTPHdrStatusByte(c, i, respOut, &status)) return SSF_HTTP_HDR_MALFORMED;

            /* Is it the last digit of the status code? */
            if (i == (SSF_HTTP_HDR_STATUS_LINE_MIN - 1u))
            {
                /* Yes */
                if ((status < 100u) || (status > 599u)) return SSF_HTTP_HDR_MALFORMED;
                respOut->status = status;
                sc.st = SSF_HTTP_HDR_ST_STATUS_END;
            }
            break;

        case SSF_HTTP_HDR_ST_STATUS_END:
            respOut->reasonOff = (uint16_t)(i + 1u);
            /* Does a reason phrase follow? */
            if (c == ' ')
            {
                /* Yes */
                sc.st = SSF_HTTP_HDR_ST_REASON;
            }
            /* No, is it the end of the status line? */
            else if (c == '\r')
            {
                /* Yes, with no reason phrase */
                respOut->reasonOff = (uint16_t)i;
                sc.st = SSF_HTTP_HDR_ST_LF;
            }
            else { /* No */ return SSF_HTTP_HDR_MALFORMED; }
            break;

        case SSF_HTTP_HDR_ST_REASON:
            /* End of the reason phrase? */
            if (c == '\r')
            {
                /* Yes */
                respOut->reasonLen = (uint16_t)(i - respOut->reasonOff);
                sc.st = SSF_HTTP_HDR_ST_LF;
            }
            /* No, it must be a reason phrase byte */
            else if (_SSFHTTPHdrIsValueChar(c) == false) return SSF_HTTP_HDR_MALFORMED;
            else { /* No, more reason phrase */ }
            break;

        default:
            r = _SSFHTTPHdrScanField(&sc, c, i, respOut->fields, &respOut->fieldCount,
                                     &respOut->headLen);
            if (r != SSF_HTTP_HDR_INCOMPLETE) return r;
            break;
        }
    }
    return (bufLen > lim) ? SSF_HTTP_HDR_MALFORMED : SSF_HTTP_HDR_INCOMPLETE;
}

/* --------------------------------------------------------------------------------------------- */
/* Takes request-target byte c at index i, or the SP that ends it; false if it is not valid.     */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFHTTPHdrScanReqTarget(SSFHTTPHdrScan_t *sc, uint8_t c, size_t i,
                                     SSFHTTPHdrRequest_t *reqOut)
{
    SSF_REQUIRE(sc != NULL);
    SSF_REQUIRE(reqOut != NULL);

    /* Is it the first byte of the target? */
    if (sc->st == SSF_HTTP_HDR_ST_REQ_TARGET_FIRST)
    {
        /* Yes, a target is visible ASCII; its form and escapes are the caller's to check */
        if (_SSFHTTPHdrIsVChar(c) == false) return false;
        reqOut->targetOff = (uint16_t)i;
        sc->st = SSF_HTTP_HDR_ST_REQ_TARGET;
    }
    /* No, is it the end of the target? */
    else if (c == ' ')
    {
        /* Yes */
        reqOut->targetLen = (uint16_t)(i - reqOut->targetOff);
        sc->st = SSF_HTTP_HDR_ST_REQ_VERSION;
    }
    /* No, it must be visible ASCII */
    else if (_SSFHTTPHdrIsVChar(c) == false) return false;
    else { /* No, more target */ }
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Takes request-line byte c at index i; false if it is not valid there.                         */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFHTTPHdrScanReqLine(SSFHTTPHdrScan_t *sc, uint8_t c, size_t i,
                                   SSFHTTPHdrRequest_t *reqOut)
{
    size_t v;

    switch (sc->st)
    {
    case SSF_HTTP_HDR_ST_REQ_LEAD:
        /* Is it a leading empty line (RFC 9112 2.2)? */
        if (c == '\r')
        {
            /* Yes */
            sc->st = SSF_HTTP_HDR_ST_REQ_LEAD_LF;
        }
        /* No, does the method start here? */
        else if (_SSFHTTPHdrIsTChar(c))
        {
            /* Yes */
            reqOut->lineOff = (uint16_t)i;
            reqOut->methodOff = (uint16_t)i;
            sc->st = SSF_HTTP_HDR_ST_REQ_METHOD;
        }
        else { /* No */ return false; }
        break;

    case SSF_HTTP_HDR_ST_REQ_LEAD_LF:
        if (c != '\n') return false;
        sc->st = SSF_HTTP_HDR_ST_REQ_LEAD;
        break;

    case SSF_HTTP_HDR_ST_REQ_METHOD:
        /* End of the method? */
        if (c == ' ')
        {
            /* Yes */
            reqOut->methodLen = (uint16_t)(i - reqOut->methodOff);
            sc->st = SSF_HTTP_HDR_ST_REQ_TARGET_FIRST;
        }
        /* No, it must be a method byte */
        else if (_SSFHTTPHdrIsTChar(c) == false) return false;
        else { /* No, more method */ }
        break;

    case SSF_HTTP_HDR_ST_REQ_TARGET_FIRST:
    case SSF_HTTP_HDR_ST_REQ_TARGET:
        return _SSFHTTPHdrScanReqTarget(sc, c, i, reqOut);

    case SSF_HTTP_HDR_ST_REQ_VERSION:
        /* "HTTP/" DIGIT "." DIGIT, each at a fixed position after the target's SP */
        v = i - ((size_t)reqOut->targetOff + reqOut->targetLen + 1u);
        if (!_SSFHTTPHdrVersionByte(c, v, &reqOut->versionMajor, &reqOut->versionMinor))
        {
            return false;
        }
        if (v == (SSF_HTTP_HDR_VERSION_LEN - 1u)) sc->st = SSF_HTTP_HDR_ST_REQ_LINE_CR;
        break;

    case SSF_HTTP_HDR_ST_REQ_LINE_CR:
        if (c != '\r') return false;
        sc->st = SSF_HTTP_HDR_ST_REQ_LINE_LF;
        break;

    case SSF_HTTP_HDR_ST_REQ_LINE_LF:
        if (c != '\n') return false;
        reqOut->lineLen = (uint16_t)((i - 1u) - reqOut->lineOff);
        sc->st = SSF_HTTP_HDR_ST_LINE_START;
        break;

    default:
        SSF_ERROR();
    }
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns COMPLETE with *reqOut filled, INCOMPLETE if valid so far, else MALFORMED.             */
/* --------------------------------------------------------------------------------------------- */
SSFHTTPHdrParse_t SSFHTTPHdrParseRequest(const uint8_t *buf, size_t bufLen,
                                         SSFHTTPHdrRequest_t *reqOut)
{
    SSFHTTPHdrScan_t sc;
    size_t lim = (bufLen > SSF_HTTP_HDR_MAX_HEAD_SIZE) ? SSF_HTTP_HDR_MAX_HEAD_SIZE : bufLen;
    size_t i;
    SSFHTTPHdrParse_t r;

    SSF_REQUIRE((buf != NULL) || (bufLen == 0));
    SSF_REQUIRE(reqOut != NULL);

    memset(reqOut, 0, sizeof(*reqOut));
    memset(&sc, 0, sizeof(sc));
    sc.st = SSF_HTTP_HDR_ST_REQ_LEAD;
    for (i = 0; i < lim; i++)
    {
        /* Is the request line still being parsed? */
        if (sc.st >= SSF_HTTP_HDR_ST_REQ_LEAD)
        {
            /* Yes */
            if (_SSFHTTPHdrScanReqLine(&sc, buf[i], i, reqOut) == false)
            {
                reqOut->error = SSF_HTTP_HDR_REQ_ERR_LINE;
                return SSF_HTTP_HDR_MALFORMED;
            }
            continue;
        }
        /* No, a field line or the final empty line */
        r = _SSFHTTPHdrScanField(&sc, buf[i], i, reqOut->fields, &reqOut->fieldCount,
                                 &reqOut->headLen);
        /* Did the field section end or fail? */
        if (r == SSF_HTTP_HDR_MALFORMED)
        {
            /* Yes, failed */
            reqOut->error = (sc.isFull) ? SSF_HTTP_HDR_REQ_ERR_TOO_MANY_FIELDS :
                                          SSF_HTTP_HDR_REQ_ERR_FIELD;
            return r;
        }
        if (r == SSF_HTTP_HDR_COMPLETE) return r;
    }
    /* Is there more than the largest head allows? */
    if (bufLen > lim)
    {
        /* Yes */
        reqOut->error = SSF_HTTP_HDR_REQ_ERR_TOO_LARGE;
        return SSF_HTTP_HDR_MALFORMED;
    }
    return SSF_HTTP_HDR_INCOMPLETE;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if field i of fields is named nameStr, case-insensitively.                       */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFHTTPHdrIsNamed(const uint8_t *buf, const SSFHTTPHdrFieldRef_t *fields, uint16_t i,
                               SSFCStrIn_t nameStr)
{
    SSF_REQUIRE(buf != NULL);
    SSF_REQUIRE(fields != NULL);
    SSF_REQUIRE(nameStr != NULL);

    return _SSFHTTPHdrEquals(&buf[fields[i].nameOff], fields[i].nameLen, nameStr, true);
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true with the next field named nameStr at or after *indexInOut, else false.           */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFHTTPHdrFind(const uint8_t *buf, const SSFHTTPHdrFieldRef_t *fields,
                            uint16_t fieldCount, SSFCStrIn_t nameStr, uint16_t *indexInOut,
                            const uint8_t **valueOut, size_t *valueLenOut)
{
    uint16_t i;

    SSF_REQUIRE(buf != NULL);
    SSF_REQUIRE(fields != NULL);
    SSF_REQUIRE(fieldCount <= SSF_HTTP_CONFIG_MAX_FIELDS);
    SSF_REQUIRE(nameStr != NULL);
    SSF_REQUIRE(indexInOut != NULL);
    SSF_REQUIRE(valueOut != NULL);
    SSF_REQUIRE(valueLenOut != NULL);

    for (i = *indexInOut; i < fieldCount; i++)
    {
        /* Field has the wanted name? */
        if (_SSFHTTPHdrIsNamed(buf, fields, i, nameStr))
        {
            /* Yes, return its value and resume point */
            *valueOut = &buf[fields[i].valueOff];
            *valueLenOut = fields[i].valueLen;
            *indexInOut = (uint16_t)(i + 1u);
            return true;
        }
    }
    return false;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns the number of fields named nameStr.                                                   */
/* --------------------------------------------------------------------------------------------- */
static uint16_t _SSFHTTPHdrCount(const uint8_t *buf, const SSFHTTPHdrFieldRef_t *fields,
                                 uint16_t fieldCount, SSFCStrIn_t nameStr)
{
    uint16_t i;
    uint16_t n = 0;

    SSF_REQUIRE(buf != NULL);
    SSF_REQUIRE(fields != NULL);
    SSF_REQUIRE(fieldCount <= SSF_HTTP_CONFIG_MAX_FIELDS);
    SSF_REQUIRE(nameStr != NULL);

    for (i = 0; i < fieldCount; i++) { if (_SSFHTTPHdrIsNamed(buf, fields, i, nameStr)) n++; }
    return n;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if exactly one field is named nameStr and its value equals valueStr.             */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFHTTPHdrIsOnly(const uint8_t *buf, const SSFHTTPHdrFieldRef_t *fields,
                              uint16_t fieldCount, SSFCStrIn_t nameStr, SSFCStrIn_t valueStr,
                              bool isCaseInsensitive)
{
    uint16_t idx = 0;
    const uint8_t *v;
    size_t vLen;

    SSF_REQUIRE(buf != NULL);
    SSF_REQUIRE(fields != NULL);
    SSF_REQUIRE(nameStr != NULL);
    SSF_REQUIRE(valueStr != NULL);

    if (_SSFHTTPHdrCount(buf, fields, fieldCount, nameStr) != 1u) return false;
    if (_SSFHTTPHdrFind(buf, fields, fieldCount, nameStr, &idx, &v, &vLen) == false) return false;
    return _SSFHTTPHdrEquals(v, vLen, valueStr, isCaseInsensitive);
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true with the next list element of v, OWS trimmed, in [*startOut, *endOut).           */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFHTTPHdrNextElement(const uint8_t *v, size_t vLen, size_t *posInOut,
                                   size_t *startOut, size_t *endOut)
{
    size_t i;
    size_t start;
    size_t end;
    bool isQuoted = false;

    SSF_REQUIRE((v != NULL) || (vLen == 0));
    SSF_REQUIRE(posInOut != NULL);
    SSF_REQUIRE(startOut != NULL);
    SSF_REQUIRE(endOut != NULL);

    /* n commas separate n + 1 elements, so an empty value or a trailing comma yields one */
    if (*posInOut > vLen) return false;
    i = *posInOut;
    while ((i < vLen) && ((v[i] == ' ') || (v[i] == '\t'))) i++;
    start = i;

    /* A comma inside a quoted-string is part of the element (RFC 9110 5.6.1, 5.6.4) */
    while ((i < vLen) && (isQuoted || (v[i] != ',')))
    {
        /* Is it a quoted-pair, or a quote that opens or closes a quoted-string? */
        if (isQuoted && (v[i] == '\\') && ((i + 1u) < vLen))
        {
            /* Yes, the escaped byte is taken as it is */
            i++;
        }
        else if (v[i] == '"')
        {
            /* Yes */
            isQuoted = (isQuoted == false);
        }
        else { /* No */ }
        i++;
    }
    end = i;
    while ((end > start) && ((v[end - 1u] == ' ') || (v[end - 1u] == '\t'))) end--;
    *startOut = start;
    *endOut = end;
    *posInOut = i + 1u;
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if a list element of any field named nameStr equals tokenStr case-insensitively. */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFHTTPHdrHasToken(const uint8_t *buf, const SSFHTTPHdrFieldRef_t *fields,
                                uint16_t fieldCount, SSFCStrIn_t nameStr, SSFCStrIn_t tokenStr)
{
    uint16_t idx = 0;
    const uint8_t *v;
    size_t vLen;

    SSF_REQUIRE(buf != NULL);
    SSF_REQUIRE(fields != NULL);
    SSF_REQUIRE(nameStr != NULL);
    SSF_REQUIRE(tokenStr != NULL);

    if (tokenStr[0] == 0) return false;
    while (_SSFHTTPHdrFind(buf, fields, fieldCount, nameStr, &idx, &v, &vLen))
    {
        size_t pos = 0;
        size_t start;
        size_t end;

        /* Empty elements are skipped (RFC 9110 5.6.1) */
        while (_SSFHTTPHdrNextElement(v, vLen, &pos, &start, &end))
        {
            if ((end > start) && _SSFHTTPHdrEquals(&v[start], end - start, tokenStr, true))
            { return true; }
        }
    }
    return false;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true with *valueOut set if s[0..sLen) is 1*DIGIT of at most UINT64_MAX, else false.   */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFHTTPHdrCLValue(const uint8_t *s, size_t sLen, uint64_t *valueOut)
{
    char digits[SSF_DEC_MAX_STR_SIZE];
    size_t i;

    SSF_REQUIRE((s != NULL) || (sLen == 0));
    SSF_REQUIRE(valueOut != NULL);

    /* Only digits: ssfdec would also take spaces, a fraction, an exponent and trailing text */
    if (sLen == 0) return false;
    for (i = 0; i < sLen; i++)
    {
        if (SSFIsDigit(s[i]) == false) return false;
    }

    /* Leading zeros do not change the value, and ssfdec counts them against its digit limit */
    while ((sLen > 1u) && (s[0] == '0'))
    {
        s++;
        sLen--;
    }
    if (sLen > SSF_DEC_MAX_STR_LEN) return false;

    /* ssfdec takes a NUL-terminated string and checks for overflow */
    memcpy(digits, s, sLen);
    digits[sLen] = '\0';
    return SSFDecStrToUInt(digits, valueOut);
}

/* --------------------------------------------------------------------------------------------- */
/* Returns NONE, VALID with *lenOut set, or INVALID for the Content-Length fields.               */
/* --------------------------------------------------------------------------------------------- */
static SSFHTTPHdrCL_t _SSFHTTPHdrCL(const uint8_t *buf, const SSFHTTPHdrFieldRef_t *fields,
                                    uint16_t fieldCount, uint64_t *lenOut)
{
    uint16_t idx = 0;
    const uint8_t *v;
    size_t vLen;
    uint64_t first = 0;
    bool isSeen = false;

    SSF_REQUIRE(buf != NULL);
    SSF_REQUIRE(fields != NULL);
    SSF_REQUIRE(fieldCount <= SSF_HTTP_CONFIG_MAX_FIELDS);
    SSF_REQUIRE(lenOut != NULL);

    *lenOut = 0;

    /* All Content-Length fields, in order, are read as one list */
    while (_SSFHTTPHdrFind(buf, fields, fieldCount, "content-length", &idx, &v, &vLen))
    {
        size_t pos = 0;
        size_t start;
        size_t end;

        while (_SSFHTTPHdrNextElement(v, vLen, &pos, &start, &end))
        {
            uint64_t value;

            /* Is the element 1*DIGIT with a value of at most UINT64_MAX (RFC 9110 8.6)? */
            if (_SSFHTTPHdrCLValue(&v[start], end - start, &value) == false)
            {
                /* No */
                return SSF_HTTP_HDR_CL_INVALID;
            }
            /* Yes, is it the first value? */
            if (isSeen == false)
            {
                /* Yes, every other must equal it */
                first = value;
                isSeen = true;
            }
            else if (value != first)
            {
                /* No, and it differs: the framing is ambiguous (RFC 9112 6.3) */
                return SSF_HTTP_HDR_CL_INVALID;
            }
            else { /* No, a repeat of the same value, collapsed (RFC 9110 8.6) */ }
        }
    }
    if (isSeen == false) return SSF_HTTP_HDR_CL_NONE;
    *lenOut = first;
    return SSF_HTTP_HDR_CL_VALID;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true with the token length of transfer-coding e and whether parameters follow it.     */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFHTTPHdrCoding(const uint8_t *e, size_t eLen, size_t *tokenLenOut,
                              bool *isParamOut)
{
    size_t i = 0;

    SSF_REQUIRE(e != NULL);
    SSF_REQUIRE(tokenLenOut != NULL);
    SSF_REQUIRE(isParamOut != NULL);

    /* transfer-coding = token *( OWS ";" OWS transfer-parameter ) (RFC 9110 10.1.4) */
    while ((i < eLen) && _SSFHTTPHdrIsTChar(e[i])) i++;
    if (i == 0) return false;
    *tokenLenOut = i;
    while ((i < eLen) && ((e[i] == ' ') || (e[i] == '\t'))) i++;
    *isParamOut = (i < eLen);
    return ((i == eLen) || (e[i] == ';'));
}

/* --------------------------------------------------------------------------------------------- */
/* Returns NONE, CHUNKED, OTHER or INVALID for the Transfer-Encoding fields.                     */
/* --------------------------------------------------------------------------------------------- */
static SSFHTTPHdrTE_t _SSFHTTPHdrTE(const uint8_t *buf, const SSFHTTPHdrFieldRef_t *fields,
                                    uint16_t fieldCount)
{
    uint16_t idx = 0;
    const uint8_t *v;
    size_t vLen;
    uint32_t chunkedCount = 0;
    bool isField = false;
    bool isCoding = false;
    bool isLastChunked = false;

    SSF_REQUIRE(buf != NULL);
    SSF_REQUIRE(fields != NULL);
    SSF_REQUIRE(fieldCount <= SSF_HTTP_CONFIG_MAX_FIELDS);

    /* All Transfer-Encoding fields, in order, are one list of codings (RFC 9112 6.1) */
    while (_SSFHTTPHdrFind(buf, fields, fieldCount, "transfer-encoding", &idx, &v, &vLen))
    {
        size_t pos = 0;
        size_t start;
        size_t end;

        isField = true;
        while (_SSFHTTPHdrNextElement(v, vLen, &pos, &start, &end))
        {
            size_t tokenLen;
            bool isParam;

            /* Empty elements are skipped (RFC 9110 5.6.1.2) */
            if (end == start) continue;

            /* Is the element a transfer-coding? */
            if (_SSFHTTPHdrCoding(&v[start], end - start, &tokenLen, &isParam) == false)
            {
                /* No */
                return SSF_HTTP_HDR_TE_INVALID;
            }
            isCoding = true;
            isLastChunked = _SSFHTTPHdrEquals(&v[start], tokenLen, "chunked", true);

            /* Is it chunked with a parameter, or chunked again (RFC 9112 6.1, 7.1)? */
            if (isLastChunked && (isParam || (chunkedCount > 0u)))
            {
                /* Yes */
                return SSF_HTTP_HDR_TE_INVALID;
            }
            if (isLastChunked) chunkedCount++;
        }
    }

    /* Is there no field, a field naming no coding, or chunked as the final coding? */
    if (isField == false) return SSF_HTTP_HDR_TE_NONE;
    if (isCoding == false) return SSF_HTTP_HDR_TE_INVALID;
    if (isLastChunked) return SSF_HTTP_HDR_TE_CHUNKED;

    /* No, other codings last: a response is then delimited by close (RFC 9112 6.3) */
    return SSF_HTTP_HDR_TE_OTHER;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true with the next field named nameStr in a response head, else false.                */
/* --------------------------------------------------------------------------------------------- */
bool SSFHTTPHdrFindField(const uint8_t *buf, const SSFHTTPHdrResponse_t *resp, SSFCStrIn_t nameStr,
                         uint16_t *indexInOut, const uint8_t **valueOut, size_t *valueLenOut)
{
    SSF_REQUIRE(resp != NULL);

    return _SSFHTTPHdrFind(buf, resp->fields, resp->fieldCount, nameStr, indexInOut, valueOut,
                           valueLenOut);
}

/* --------------------------------------------------------------------------------------------- */
/* Returns the number of fields named nameStr in a response head.                                */
/* --------------------------------------------------------------------------------------------- */
uint16_t SSFHTTPHdrFieldCount(const uint8_t *buf, const SSFHTTPHdrResponse_t *resp,
                              SSFCStrIn_t nameStr)
{
    SSF_REQUIRE(resp != NULL);

    return _SSFHTTPHdrCount(buf, resp->fields, resp->fieldCount, nameStr);
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if one field of a response head is named nameStr and its value is valueStr.      */
/* --------------------------------------------------------------------------------------------- */
bool SSFHTTPHdrFieldIsOnly(const uint8_t *buf, const SSFHTTPHdrResponse_t *resp,
                           SSFCStrIn_t nameStr, SSFCStrIn_t valueStr, bool isCaseInsensitive)
{
    SSF_REQUIRE(resp != NULL);

    return _SSFHTTPHdrIsOnly(buf, resp->fields, resp->fieldCount, nameStr, valueStr,
                             isCaseInsensitive);
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if a list element of a response field named nameStr equals tokenStr.             */
/* --------------------------------------------------------------------------------------------- */
bool SSFHTTPHdrFieldHasToken(const uint8_t *buf, const SSFHTTPHdrResponse_t *resp,
                             SSFCStrIn_t nameStr, SSFCStrIn_t tokenStr)
{
    SSF_REQUIRE(resp != NULL);

    return _SSFHTTPHdrHasToken(buf, resp->fields, resp->fieldCount, nameStr, tokenStr);
}

/* --------------------------------------------------------------------------------------------- */
/* Returns NONE, VALID with *lenOut set, or INVALID for a response head's Content-Length.        */
/* --------------------------------------------------------------------------------------------- */
SSFHTTPHdrCL_t SSFHTTPHdrContentLength(const uint8_t *buf, const SSFHTTPHdrResponse_t *resp,
                                       uint64_t *lenOut)
{
    SSF_REQUIRE(resp != NULL);

    return _SSFHTTPHdrCL(buf, resp->fields, resp->fieldCount, lenOut);
}

/* --------------------------------------------------------------------------------------------- */
/* Returns NONE, CHUNKED, OTHER or INVALID for a response head's Transfer-Encoding.              */
/* --------------------------------------------------------------------------------------------- */
SSFHTTPHdrTE_t SSFHTTPHdrTransferEncoding(const uint8_t *buf, const SSFHTTPHdrResponse_t *resp)
{
    SSF_REQUIRE(resp != NULL);

    return _SSFHTTPHdrTE(buf, resp->fields, resp->fieldCount);
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true with the next field named nameStr in a request head, else false.                 */
/* --------------------------------------------------------------------------------------------- */
bool SSFHTTPHdrReqFindField(const uint8_t *buf, const SSFHTTPHdrRequest_t *req, SSFCStrIn_t nameStr,
                            uint16_t *indexInOut, const uint8_t **valueOut, size_t *valueLenOut)
{
    SSF_REQUIRE(req != NULL);

    return _SSFHTTPHdrFind(buf, req->fields, req->fieldCount, nameStr, indexInOut, valueOut,
                           valueLenOut);
}

/* --------------------------------------------------------------------------------------------- */
/* Returns the number of fields named nameStr in a request head.                                 */
/* --------------------------------------------------------------------------------------------- */
uint16_t SSFHTTPHdrReqFieldCount(const uint8_t *buf, const SSFHTTPHdrRequest_t *req,
                                 SSFCStrIn_t nameStr)
{
    SSF_REQUIRE(req != NULL);

    return _SSFHTTPHdrCount(buf, req->fields, req->fieldCount, nameStr);
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if one field of a request head is named nameStr and its value is valueStr.       */
/* --------------------------------------------------------------------------------------------- */
bool SSFHTTPHdrReqFieldIsOnly(const uint8_t *buf, const SSFHTTPHdrRequest_t *req,
                              SSFCStrIn_t nameStr, SSFCStrIn_t valueStr, bool isCaseInsensitive)
{
    SSF_REQUIRE(req != NULL);

    return _SSFHTTPHdrIsOnly(buf, req->fields, req->fieldCount, nameStr, valueStr,
                             isCaseInsensitive);
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if a list element of a request field named nameStr equals tokenStr.              */
/* --------------------------------------------------------------------------------------------- */
bool SSFHTTPHdrReqFieldHasToken(const uint8_t *buf, const SSFHTTPHdrRequest_t *req,
                                SSFCStrIn_t nameStr, SSFCStrIn_t tokenStr)
{
    SSF_REQUIRE(req != NULL);

    return _SSFHTTPHdrHasToken(buf, req->fields, req->fieldCount, nameStr, tokenStr);
}

/* --------------------------------------------------------------------------------------------- */
/* Returns NONE, VALID with *lenOut set, or INVALID for a request head's Content-Length.         */
/* --------------------------------------------------------------------------------------------- */
SSFHTTPHdrCL_t SSFHTTPHdrReqContentLength(const uint8_t *buf, const SSFHTTPHdrRequest_t *req,
                                          uint64_t *lenOut)
{
    SSF_REQUIRE(req != NULL);

    return _SSFHTTPHdrCL(buf, req->fields, req->fieldCount, lenOut);
}

/* --------------------------------------------------------------------------------------------- */
/* Returns NONE, CHUNKED, OTHER or INVALID for a request head's Transfer-Encoding.               */
/* --------------------------------------------------------------------------------------------- */
SSFHTTPHdrTE_t SSFHTTPHdrReqTransferEncoding(const uint8_t *buf, const SSFHTTPHdrRequest_t *req)
{
    SSF_REQUIRE(req != NULL);

    return _SSFHTTPHdrTE(buf, req->fields, req->fieldCount);
}

/* --------------------------------------------------------------------------------------------- */
/* Takes one chunk-size digit c, counting the line and keeping it unless a leading zero.         */
/* --------------------------------------------------------------------------------------------- */
static void _SSFHTTPHdrChunkDigit(SSFHTTPHdrChunked_t *dec, uint8_t c, uint8_t nextState)
{
    SSF_REQUIRE(dec != NULL);
    SSF_REQUIRE(SSFIsHex(c));

    /* Is the size above UINT64_MAX (RFC 9112 7.1)? */
    if (dec->digitCount == SSF_HTTP_HDR_CHUNK_SIZE_MAX_DIGITS)
    {
        /* Yes */
        dec->state = SSF_HTTP_HDR_CK_MALFORMED;
        return;
    }
    /* No, is it a digit to keep, not a leading zero? */
    if ((dec->digitCount > 0u) || (c != '0'))
    {
        /* Yes */
        dec->digits[dec->digitCount] = (char)c;
        dec->digitCount++;
    }
    dec->state = nextState;
}

/* --------------------------------------------------------------------------------------------- */
/* Sets dec->remain from the chunk-size digits held.                                             */
/* --------------------------------------------------------------------------------------------- */
static void _SSFHTTPHdrChunkSize(SSFHTTPHdrChunked_t *dec)
{
    char hex[SSF_HTTP_HDR_CHUNK_SIZE_MAX_DIGITS];
    uint8_t bytes[sizeof(uint64_t)];
    size_t hexLen = 0;
    size_t byteLen;
    size_t i;

    SSF_REQUIRE(dec != NULL);
    SSF_REQUIRE(dec->digitCount <= SSF_HTTP_HDR_CHUNK_SIZE_MAX_DIGITS);

    /* ssfhex decodes digit pairs: an odd count gets a leading zero */
    if ((dec->digitCount & 1u) != 0u) hex[hexLen++] = '0';
    memcpy(&hex[hexLen], dec->digits, dec->digitCount);
    hexLen += dec->digitCount;
    SSF_ENSURE(SSFHexBytesToBin(hex, hexLen, bytes, sizeof(bytes), &byteLen, false));

    /* The bytes are big-endian */
    dec->remain = 0;
    for (i = 0; i < byteLen; i++) dec->remain = ((dec->remain << 8) | bytes[i]);
}

/* --------------------------------------------------------------------------------------------- */
/* Ends the chunk-size line at its CR: the digits become the chunk length.                       */
/* --------------------------------------------------------------------------------------------- */
static void _SSFHTTPHdrChunkLineEnd(SSFHTTPHdrChunked_t *dec)
{
    SSF_REQUIRE(dec != NULL);

    _SSFHTTPHdrChunkSize(dec);
    dec->state = SSF_HTTP_HDR_CK_SIZE_LF;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns the chunk-ext state after byte c in state, one of the name states (EXT_BWS to         */
/* EXT_NAME_BWS); MALFORMED if c is not valid there, SIZE_LF at the CR that ends the line.       */
/* --------------------------------------------------------------------------------------------- */
static uint8_t _SSFHTTPHdrChunkExtName(uint8_t state, uint8_t c, bool isBws)
{
    uint8_t next = SSF_HTTP_HDR_CK_MALFORMED;

    switch (state)
    {
    case SSF_HTTP_HDR_CK_EXT_BWS:
        /* BWS ";" */
        if (isBws) next = SSF_HTTP_HDR_CK_EXT_BWS;
        else if (c == ';') next = SSF_HTTP_HDR_CK_EXT_NAME_FIRST;
        break;

    case SSF_HTTP_HDR_CK_EXT_NAME_FIRST:
        /* BWS chunk-ext-name */
        if (isBws) next = SSF_HTTP_HDR_CK_EXT_NAME_FIRST;
        else if (_SSFHTTPHdrIsTChar(c)) next = SSF_HTTP_HDR_CK_EXT_NAME;
        break;

    case SSF_HTTP_HDR_CK_EXT_NAME:
        /* More name, "=", the next extension, BWS, or the end of the line */
        if (_SSFHTTPHdrIsTChar(c)) next = SSF_HTTP_HDR_CK_EXT_NAME;
        else if (c == '=') next = SSF_HTTP_HDR_CK_EXT_VAL_FIRST;
        else if (c == ';') next = SSF_HTTP_HDR_CK_EXT_NAME_FIRST;
        else if (isBws) next = SSF_HTTP_HDR_CK_EXT_NAME_BWS;
        else if (c == '\r') next = SSF_HTTP_HDR_CK_SIZE_LF;
        break;

    case SSF_HTTP_HDR_CK_EXT_NAME_BWS:
        /* BWS is allowed only before "=" or ";" */
        if (isBws) next = SSF_HTTP_HDR_CK_EXT_NAME_BWS;
        else if (c == '=') next = SSF_HTTP_HDR_CK_EXT_VAL_FIRST;
        else if (c == ';') next = SSF_HTTP_HDR_CK_EXT_NAME_FIRST;
        break;

    default:
        SSF_ERROR();
    }
    return next;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns the chunk-ext state after byte c in state, one of the value states (EXT_VAL_FIRST to  */
/* EXT_VAL_END); MALFORMED if c is not valid there, SIZE_LF at the CR that ends the line.        */
/* --------------------------------------------------------------------------------------------- */
static uint8_t _SSFHTTPHdrChunkExtValue(uint8_t state, uint8_t c, bool isBws)
{
    uint8_t next = SSF_HTTP_HDR_CK_MALFORMED;

    switch (state)
    {
    case SSF_HTTP_HDR_CK_EXT_VAL_FIRST:
        /* BWS, then a token or a quoted-string */
        if (isBws) next = SSF_HTTP_HDR_CK_EXT_VAL_FIRST;
        else if (c == '"') next = SSF_HTTP_HDR_CK_EXT_VAL_QUOTED;
        else if (_SSFHTTPHdrIsTChar(c)) next = SSF_HTTP_HDR_CK_EXT_VAL_TOKEN;
        break;

    case SSF_HTTP_HDR_CK_EXT_VAL_TOKEN:
        /* More token, the next extension, BWS before it, or the end of the line */
        if (_SSFHTTPHdrIsTChar(c)) next = SSF_HTTP_HDR_CK_EXT_VAL_TOKEN;
        else if (c == ';') next = SSF_HTTP_HDR_CK_EXT_NAME_FIRST;
        else if (isBws) next = SSF_HTTP_HDR_CK_EXT_BWS;
        else if (c == '\r') next = SSF_HTTP_HDR_CK_SIZE_LF;
        break;

    case SSF_HTTP_HDR_CK_EXT_VAL_QUOTED:
        /* qdtext is any field value byte but DQUOTE and backslash (RFC 9110 5.6.4) */
        if (c == '"') next = SSF_HTTP_HDR_CK_EXT_VAL_END;
        else if (c == '\\') next = SSF_HTTP_HDR_CK_EXT_VAL_QPAIR;
        else if (_SSFHTTPHdrIsValueChar(c)) next = SSF_HTTP_HDR_CK_EXT_VAL_QUOTED;
        break;

    case SSF_HTTP_HDR_CK_EXT_VAL_QPAIR:
        /* quoted-pair = "\\" ( HTAB / SP / VCHAR / obs-text ) */
        if (_SSFHTTPHdrIsValueChar(c)) next = SSF_HTTP_HDR_CK_EXT_VAL_QUOTED;
        break;

    case SSF_HTTP_HDR_CK_EXT_VAL_END:
        /* The next extension, BWS before it, or the end of the line */
        if (c == ';') next = SSF_HTTP_HDR_CK_EXT_NAME_FIRST;
        else if (isBws) next = SSF_HTTP_HDR_CK_EXT_BWS;
        else if (c == '\r') next = SSF_HTTP_HDR_CK_SIZE_LF;
        break;

    default:
        SSF_ERROR();
    }
    return next;
}

/* --------------------------------------------------------------------------------------------- */
/* Steps the chunk-ext grammar (RFC 9112 7.1.1) with byte c, ending the line at CR.              */
/* --------------------------------------------------------------------------------------------- */
static void _SSFHTTPHdrChunkExt(SSFHTTPHdrChunked_t *dec, uint8_t c)
{
    bool isBws = ((c == ' ') || (c == '\t'));
    uint8_t next;

    SSF_REQUIRE(dec != NULL);
    SSF_REQUIRE((dec->state >= SSF_HTTP_HDR_CK_EXT_BWS) &&
                (dec->state <= SSF_HTTP_HDR_CK_EXT_VAL_END));

    /* Is it in a chunk-ext-name or the BWS around one? */
    if (dec->state <= SSF_HTTP_HDR_CK_EXT_NAME_BWS)
    {
        /* Yes */
        next = _SSFHTTPHdrChunkExtName(dec->state, c, isBws);
    }
    else { /* No, in a chunk-ext-val */ next = _SSFHTTPHdrChunkExtValue(dec->state, c, isBws); }

    /* Is it the end of the chunk-size line? */
    if (next == SSF_HTTP_HDR_CK_SIZE_LF)
    {
        /* Yes */
        _SSFHTTPHdrChunkLineEnd(dec);
    }
    else { dec->state = next; }
}

/* --------------------------------------------------------------------------------------------- */
/* Prepares dec to decode one chunked body.                                                      */
/* --------------------------------------------------------------------------------------------- */
void SSFHTTPHdrChunkedInit(SSFHTTPHdrChunked_t *dec)
{
    SSF_REQUIRE(dec != NULL);

    memset(dec, 0, sizeof(*dec));
    dec->magic = SSF_HTTP_HDR_CHUNKED_MAGIC;
}

/* --------------------------------------------------------------------------------------------- */
/* Counts byte c against the chunk-size line or trailer section length limit; false, with the    */
/* stream MALFORMED, if it passes one.                                                           */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFHTTPHdrChunkCount(SSFHTTPHdrChunked_t *dec, uint8_t c)
{
    SSF_REQUIRE(dec != NULL);

    /* Is it a byte of the chunk-size line, which is limited in length? */
    if ((dec->state <= SSF_HTTP_HDR_CK_EXT_VAL_END) && (c != '\r'))
    {
        /* Yes, counted in 32 bits so a limit of 65535 cannot wrap the count; over it? */
        if (((uint32_t)dec->lineLen + 1u) > SSF_HTTP_CONFIG_MAX_CHUNK_LINE)
        {
            /* Yes */
            dec->state = SSF_HTTP_HDR_CK_MALFORMED;
            return false;
        }
        dec->lineLen++;
    }
    /* Is it a byte of a trailer field line, all of which are limited together? */
    else if (((dec->state == SSF_HTTP_HDR_CK_TRAILER_START) && (c != '\r')) ||
             (dec->state == SSF_HTTP_HDR_CK_TRAILER_NAME) ||
             (dec->state == SSF_HTTP_HDR_CK_TRAILER_VALUE) ||
             (dec->state == SSF_HTTP_HDR_CK_TRAILER_LF))
    {
        /* Yes, counted as above; over the limit? */
        if (((uint32_t)dec->trailerLen + 1u) > SSF_HTTP_CONFIG_MAX_TRAILER_SIZE)
        {
            /* Yes */
            dec->state = SSF_HTTP_HDR_CK_MALFORMED;
            return false;
        }
        dec->trailerLen++;
    }
    else { /* No, not limited */ }
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Steps the chunk-size line's digits and its CRLF (RFC 9112 7.1) with byte c.                   */
/* --------------------------------------------------------------------------------------------- */
static void _SSFHTTPHdrChunkSizeLine(SSFHTTPHdrChunked_t *dec, uint8_t c)
{
    SSF_REQUIRE(dec != NULL);

    switch (dec->state)
    {
    case SSF_HTTP_HDR_CK_SIZE_FIRST:
        /* chunk-size = 1*HEXDIG (RFC 9112 7.1) */
        if (SSFIsHex(c)) _SSFHTTPHdrChunkDigit(dec, c, SSF_HTTP_HDR_CK_SIZE);
        else dec->state = SSF_HTTP_HDR_CK_MALFORMED;
        break;

    case SSF_HTTP_HDR_CK_SIZE:
        /* Another digit, an extension, or the end of the chunk-size line */
        if (SSFIsHex(c)) _SSFHTTPHdrChunkDigit(dec, c, SSF_HTTP_HDR_CK_SIZE);
        else if (c == '\r') _SSFHTTPHdrChunkLineEnd(dec);
        else if (c == ';') dec->state = SSF_HTTP_HDR_CK_EXT_NAME_FIRST;
        else if ((c == ' ') || (c == '\t')) dec->state = SSF_HTTP_HDR_CK_EXT_BWS;
        else dec->state = SSF_HTTP_HDR_CK_MALFORMED;
        break;

    case SSF_HTTP_HDR_CK_SIZE_LF:
        /* chunk-size 0 is the last chunk; any other is followed by its data */
        if (c != '\n') dec->state = SSF_HTTP_HDR_CK_MALFORMED;
        else if (dec->remain == 0u) dec->state = SSF_HTTP_HDR_CK_TRAILER_START;
        else dec->state = SSF_HTTP_HDR_CK_DATA;
        dec->lineLen = 0;
        dec->digitCount = 0;
        break;

    default:
        SSF_ERROR();
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Steps the CRLF after chunk-data and the trailer section (RFC 9112 7.1.2) with byte c, up to   */
/* the CR of the final CRLF.                                                                     */
/* --------------------------------------------------------------------------------------------- */
static void _SSFHTTPHdrChunkTrailer(SSFHTTPHdrChunked_t *dec, uint8_t c)
{
    SSF_REQUIRE(dec != NULL);

    switch (dec->state)
    {
    case SSF_HTTP_HDR_CK_DATA_CR:
        dec->state = (c == '\r') ? SSF_HTTP_HDR_CK_DATA_LF : SSF_HTTP_HDR_CK_MALFORMED;
        break;

    case SSF_HTTP_HDR_CK_DATA_LF:
        dec->state = (c == '\n') ? SSF_HTTP_HDR_CK_SIZE_FIRST : SSF_HTTP_HDR_CK_MALFORMED;
        break;

    case SSF_HTTP_HDR_CK_TRAILER_START:
        /* The final CRLF, or a trailer field name; a leading SP or HTAB is obs-fold */
        if (c == '\r') dec->state = SSF_HTTP_HDR_CK_END_LF;
        else if (_SSFHTTPHdrIsTChar(c)) dec->state = SSF_HTTP_HDR_CK_TRAILER_NAME;
        else dec->state = SSF_HTTP_HDR_CK_MALFORMED;
        break;

    case SSF_HTTP_HDR_CK_TRAILER_NAME:
        /* field-name ":" with no whitespace between (RFC 9112 5.1) */
        if (c == ':') dec->state = SSF_HTTP_HDR_CK_TRAILER_VALUE;
        else if (_SSFHTTPHdrIsTChar(c) == false) dec->state = SSF_HTTP_HDR_CK_MALFORMED;
        else { /* More name */ }
        break;

    case SSF_HTTP_HDR_CK_TRAILER_VALUE:
        /* Field value bytes up to CR; the field is discarded (RFC 9112 7.1.2) */
        if (c == '\r') dec->state = SSF_HTTP_HDR_CK_TRAILER_LF;
        else if (_SSFHTTPHdrIsValueChar(c) == false) dec->state = SSF_HTTP_HDR_CK_MALFORMED;
        else { /* More value */ }
        break;

    case SSF_HTTP_HDR_CK_TRAILER_LF:
        dec->state = (c == '\n') ? SSF_HTTP_HDR_CK_TRAILER_START : SSF_HTTP_HDR_CK_MALFORMED;
        break;

    default:
        SSF_ERROR();
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Returns MORE, DONE or MALFORMED, consuming chunked framing; yields at most one data span.     */
/* --------------------------------------------------------------------------------------------- */
SSFHTTPHdrChunk_t SSFHTTPHdrChunkedDecode(SSFHTTPHdrChunked_t *dec, const uint8_t *in,
                                         size_t inLen, size_t *usedOut,
                                         const uint8_t **dataOut, size_t *dataLenOut)
{
    size_t i;

    SSF_REQUIRE(dec != NULL);
    SSF_REQUIRE(dec->magic == SSF_HTTP_HDR_CHUNKED_MAGIC);
    SSF_REQUIRE((in != NULL) || (inLen == 0));
    SSF_REQUIRE(usedOut != NULL);
    SSF_REQUIRE(dataOut != NULL);
    SSF_REQUIRE(dataLenOut != NULL);

    *usedOut = 0;
    *dataOut = NULL;
    *dataLenOut = 0;
    if (dec->state == SSF_HTTP_HDR_CK_DONE) return SSF_HTTP_HDR_CHUNK_DONE;

    for (i = 0; (i < inLen) && (dec->state != SSF_HTTP_HDR_CK_MALFORMED); i++)
    {
        uint8_t c = in[i];

        /* Is the byte over the chunk-size line or trailer section limit? */
        if (_SSFHTTPHdrChunkCount(dec, c) == false) break;

        switch (dec->state)
        {
        case SSF_HTTP_HDR_CK_SIZE_FIRST:
        case SSF_HTTP_HDR_CK_SIZE:
        case SSF_HTTP_HDR_CK_SIZE_LF:
            _SSFHTTPHdrChunkSizeLine(dec, c);
            break;

        case SSF_HTTP_HDR_CK_DATA:
        {
            /* As much of the chunk-data as is here, returned at once as the span */
            size_t n = inLen - i;

            if ((uint64_t)n > dec->remain) n = (size_t)dec->remain;
            dec->remain -= (uint64_t)n;
            if (dec->remain == 0u) dec->state = SSF_HTTP_HDR_CK_DATA_CR;
            *dataOut = &in[i];
            *dataLenOut = n;
            *usedOut = i + n;
            return SSF_HTTP_HDR_CHUNK_MORE;
        }

        case SSF_HTTP_HDR_CK_END_LF:
            /* Is this the LF that ends the body? */
            if (c == '\n')
            {
                /* Yes, what follows is not part of it */
                dec->state = SSF_HTTP_HDR_CK_DONE;
                *usedOut = i + 1u;
                return SSF_HTTP_HDR_CHUNK_DONE;
            }
            dec->state = SSF_HTTP_HDR_CK_MALFORMED;
            break;

        default:
            /* Is it in a chunk extension (EXT_BWS to EXT_VAL_END, in enum order)? */
            if ((dec->state >= SSF_HTTP_HDR_CK_EXT_BWS) &&
                (dec->state <= SSF_HTTP_HDR_CK_EXT_VAL_END))
            {
                /* Yes */
                _SSFHTTPHdrChunkExt(dec, c);
            }
            /* No, after the data or in the trailer section */
            else { _SSFHTTPHdrChunkTrailer(dec, c); }
            break;
        }
    }

    /* A malformed stream reports nothing consumed: it is unusable */
    if (dec->state == SSF_HTTP_HDR_CK_MALFORMED) return SSF_HTTP_HDR_CHUNK_MALFORMED;
    *usedOut = inLen;
    return SSF_HTTP_HDR_CHUNK_MORE;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true with the chunk-size line for chunkLen appended at bufOut[*lenInOut], else false. */
/* --------------------------------------------------------------------------------------------- */
bool SSFHTTPHdrChunkBegin(uint8_t *bufOut, size_t bufSize, size_t *lenInOut, uint64_t chunkLen)
{
    uint8_t be[sizeof(uint64_t)];
    size_t first = 0;
    size_t n;
    size_t i;
    size_t hexLen;

    SSF_REQUIRE(bufOut != NULL);
    SSF_REQUIRE(lenInOut != NULL);
    SSF_REQUIRE(*lenInOut <= bufSize);
    SSF_REQUIRE(chunkLen > 0u);

    /* chunkLen as big-endian bytes, leading zero bytes dropped (RFC 9112 7.1: 1*HEXDIG) */
    for (i = 0; i < sizeof(be); i++)
    {
        be[i] = (uint8_t)(chunkLen >> (8u * ((sizeof(be) - 1u) - i)));
    }
    while ((first < (sizeof(be) - 1u)) && (be[first] == 0u)) first++;
    n = sizeof(be) - first;

    /* Do two digits per byte and CRLF fit? */
    if (((2u * n) + 2u) > (bufSize - *lenInOut)) return false;

    /* Yes, ssfhex writes a NUL after the digits, where the CR goes next */
    SSF_ENSURE(SSFHexBinToBytes(&be[first], n, (SSFCStrOut_t)&bufOut[*lenInOut], (2u * n) + 1u,
                                &hexLen, false, SSF_HEX_CASE_UPPER));
    SSF_ENSURE(hexLen == (2u * n));
    *lenInOut += hexLen;
    _SSFHTTPHdrPut(bufOut, lenInOut, "\r\n", 2u);
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true with the CRLF ending a chunk's data appended at bufOut[*lenInOut], else false.   */
/* --------------------------------------------------------------------------------------------- */
bool SSFHTTPHdrChunkEnd(uint8_t *bufOut, size_t bufSize, size_t *lenInOut)
{
    SSF_REQUIRE(bufOut != NULL);
    SSF_REQUIRE(lenInOut != NULL);
    SSF_REQUIRE(*lenInOut <= bufSize);

    if ((bufSize - *lenInOut) < 2u) return false;
    _SSFHTTPHdrPut(bufOut, lenInOut, "\r\n", 2u);
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true with the last chunk and final CRLF appended at bufOut[*lenInOut], else false.    */
/* --------------------------------------------------------------------------------------------- */
bool SSFHTTPHdrChunkLast(uint8_t *bufOut, size_t bufSize, size_t *lenInOut)
{
    SSF_REQUIRE(bufOut != NULL);
    SSF_REQUIRE(lenInOut != NULL);
    SSF_REQUIRE(*lenInOut <= bufSize);

    /* last-chunk, then an empty trailer section and the final CRLF (RFC 9112 7.1) */
    if ((bufSize - *lenInOut) < 5u) return false;
    _SSFHTTPHdrPut(bufOut, lenInOut, "0\r\n\r\n", 5u);
    return true;
}
