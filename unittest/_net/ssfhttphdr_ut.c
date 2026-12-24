/* --------------------------------------------------------------------------------------------- */
/* Small System Framework                                                                        */
/*                                                                                               */
/* ssfhttphdr_ut.c                                                                               */
/* Unit tests for the HTTP/1.1 message head codec.                                               */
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
#include <stdio.h>
#include <string.h>
#include "ssfport.h"
#include "ssf.h"
#include "ssfassert.h"
#include "ssfhttphdr.h"
#include "ssfdec.h"

#if SSF_CONFIG_HTTPHDR_UNIT_TEST == 1

/* --------------------------------------------------------------------------------------------- */
/* Local defines and data                                                                        */
/* --------------------------------------------------------------------------------------------- */
#define SSF_HTTPHDR_UT_BUF_SIZE     (512u)
#define SSF_HTTPHDR_UT_CANARY       (0xA5u)
#define SSF_HTTPHDR_UT_CSTR(s)      ((const uint8_t *)(s)), (sizeof(s) - 1u)

/* A Content-Length head and the length it must yield */
typedef struct
{
    const char *fields;
    uint64_t len;
} SSFHTTPHdrUTCLValid_t;

/* A chunked body, its verdict, the data it yields, and the bytes consumed when DONE */
typedef struct
{
    const uint8_t *body;
    size_t bodyLen;
    SSFHTTPHdrChunk_t verdict;
    const uint8_t *data;
    size_t dataLen;
    size_t used;
} SSFHTTPHdrUTChunkVec_t;

#define SSF_HTTPHDR_UT_DONE(b, d) \
    { SSF_HTTPHDR_UT_CSTR(b), SSF_HTTP_HDR_CHUNK_DONE, SSF_HTTPHDR_UT_CSTR(d), sizeof(b) - 1u }
#define SSF_HTTPHDR_UT_DONE_AT(b, d, u) \
    { SSF_HTTPHDR_UT_CSTR(b), SSF_HTTP_HDR_CHUNK_DONE, SSF_HTTPHDR_UT_CSTR(d), (u) }
#define SSF_HTTPHDR_UT_MORE(b, d) \
    { SSF_HTTPHDR_UT_CSTR(b), SSF_HTTP_HDR_CHUNK_MORE, SSF_HTTPHDR_UT_CSTR(d), 0 }
#define SSF_HTTPHDR_UT_BAD(b, d) \
    { SSF_HTTPHDR_UT_CSTR(b), SSF_HTTP_HDR_CHUNK_MALFORMED, SSF_HTTPHDR_UT_CSTR(d), 0 }

static const SSFHTTPHdrUTChunkVec_t _utChunkVecs[] =
{
    /* RFC 9112 7.1: an empty body; last-chunk = 1*("0") */
    SSF_HTTPHDR_UT_DONE("0\r\n\r\n", ""),
    SSF_HTTPHDR_UT_DONE("000\r\n\r\n", ""),

    /* MDN, Transfer-Encoding, "Response with chunked encoding" example body */
    SSF_HTTPHDR_UT_DONE("7\r\nWelcome\r\n1c\r\nto Mozilla Developer Network\r\n0\r\n\r\n",
                        "Welcometo Mozilla Developer Network"),

    /* Wikipedia, "Chunked transfer encoding", encoded data example */
    SSF_HTTPHDR_UT_DONE("4\r\nWiki\r\n7\r\npedia i\r\nB\r\nn \r\nchunks.\r\n0\r\n\r\n",
                        "Wikipedia in \r\nchunks."),

    /* chunk-size: either case, leading zeros, 16 significant digits */
    SSF_HTTPHDR_UT_DONE("a\r\n0123456789\r\n0\r\n\r\n", "0123456789"),
    SSF_HTTPHDR_UT_DONE("A\r\n0123456789\r\n0\r\n\r\n", "0123456789"),
    SSF_HTTPHDR_UT_DONE("0001\r\nx\r\n0\r\n\r\n", "x"),
    SSF_HTTPHDR_UT_DONE("000000000000000000000001\r\nx\r\n0\r\n\r\n", "x"),
    SSF_HTTPHDR_UT_MORE("FFFFFFFFFFFFFFFF\r\nabc", "abc"),
    SSF_HTTPHDR_UT_MORE("0000FFFFFFFFFFFFFFFF\r\nabc", "abc"),

    /* chunk-data is any octets, CR, LF and NUL included */
    SSF_HTTPHDR_UT_DONE("3\r\n\r\n\0\r\n2\r\n0\n\r\n0\r\n\r\n", "\r\n\0" "0\n"),

    /* What follows the body is not consumed */
    SSF_HTTPHDR_UT_DONE_AT("0\r\n\r\nHTTP/1.1 200 OK\r\n", "", 5u),
    SSF_HTTPHDR_UT_DONE_AT("1\r\nz\r\n0\r\n\r\n\r\n", "z", 11u),

    /* Incomplete bodies */
    SSF_HTTPHDR_UT_MORE("5\r\nab", "ab"),
    SSF_HTTPHDR_UT_MORE("5\r\nabcde\r\n", "abcde"),
    SSF_HTTPHDR_UT_MORE("0\r\n", ""),
    SSF_HTTPHDR_UT_MORE("0\r\n\r", ""),
    SSF_HTTPHDR_UT_MORE("12", ""),

    /* Malformed chunk-size lines (signs, prefixes, whitespace, overflow) */
    SSF_HTTPHDR_UT_BAD(" 1\r\nx\r\n0\r\n\r\n", ""),
    SSF_HTTPHDR_UT_BAD("+1\r\nx\r\n0\r\n\r\n", ""),
    SSF_HTTPHDR_UT_BAD("-1\r\nx\r\n0\r\n\r\n", ""),
    SSF_HTTPHDR_UT_BAD("0x1\r\nx\r\n0\r\n\r\n", ""),
    SSF_HTTPHDR_UT_BAD("g\r\n", ""),
    SSF_HTTPHDR_UT_BAD("\r\n", ""),
    SSF_HTTPHDR_UT_BAD("1 \r\nx\r\n0\r\n\r\n", ""),
    SSF_HTTPHDR_UT_BAD("1\t\r\nx\r\n0\r\n\r\n", ""),
    SSF_HTTPHDR_UT_BAD("10000000000000000\r\n", ""),
    SSF_HTTPHDR_UT_BAD("00010000000000000000\r\n", ""),

    /* Bare LF or bare CR, and data of the wrong length */
    SSF_HTTPHDR_UT_BAD("1\nx\r\n0\r\n\r\n", ""),
    SSF_HTTPHDR_UT_BAD("1\r\rx\r\n0\r\n\r\n", ""),
    SSF_HTTPHDR_UT_BAD("1\r\nx\n0\r\n\r\n", "x"),
    SSF_HTTPHDR_UT_BAD("1\r\nx\r\r0\r\n\r\n", "x"),
    SSF_HTTPHDR_UT_BAD("1\r\nxy\r\n0\r\n\r\n", "x"),
    SSF_HTTPHDR_UT_BAD("2\r\nx\r\n0\r\n\r\n", "x\r"),
    SSF_HTTPHDR_UT_BAD("0\r\n\n", ""),
    SSF_HTTPHDR_UT_BAD("0\r\n\r\r", ""),
    SSF_HTTPHDR_UT_BAD("0\n\r\n", ""),
    SSF_HTTPHDR_UT_BAD("0\r\n\x01\r\n\r\n", ""),

    /* RFC 9112 7.1.1: extensions are validated, then ignored */
    SSF_HTTPHDR_UT_DONE("1;a\r\nx\r\n0\r\n\r\n", "x"),
    SSF_HTTPHDR_UT_DONE("1 ; a = b\r\nx\r\n0\r\n\r\n", "x"),
    SSF_HTTPHDR_UT_DONE("1\t;\ta\t=\tb\r\nx\r\n0\r\n\r\n", "x"),
    SSF_HTTPHDR_UT_DONE("1;a=\"x;y\\\"z\"\r\nx\r\n0\r\n\r\n", "x"),
    SSF_HTTPHDR_UT_DONE("1;a=b;c=\"\";d\r\nx\r\n0\r\n\r\n", "x"),
    SSF_HTTPHDR_UT_DONE("1;a=b ;c\r\nx\r\n0\r\n\r\n", "x"),
    SSF_HTTPHDR_UT_DONE("1;a=\"b\" ;c\r\nx\r\n0\r\n\r\n", "x"),
    SSF_HTTPHDR_UT_DONE("1;a ;b\r\nx\r\n0\r\n\r\n", "x"),
    SSF_HTTPHDR_UT_DONE("1;!#$%&'*+-.^_`|~=!#$%&'*+-.^_`|~\r\nx\r\n0\r\n\r\n", "x"),
    SSF_HTTPHDR_UT_DONE("1;a=\"\x80\\\x81\\\t\\ \"\r\nx\r\n0\r\n\r\n", "x"),
    SSF_HTTPHDR_UT_DONE("0;a=b\r\n\r\n", ""),
    SSF_HTTPHDR_UT_DONE("1;a;b\r\nx\r\n0\r\n\r\n", "x"),
    SSF_HTTPHDR_UT_DONE("1 \t ;a=b \t;c\r\nx\r\n0\r\n\r\n", "x"),
    SSF_HTTPHDR_UT_DONE("1;a \t =b\r\nx\r\n0\r\n\r\n", "x"),
    SSF_HTTPHDR_UT_DONE("0 ;a\r\n\r\n", ""),

    /* Malformed extensions, including the bare-LF and quoting forms of published research */
    SSF_HTTPHDR_UT_BAD("1;\r\nx\r\n0\r\n\r\n", ""),
    SSF_HTTPHDR_UT_BAD("1;=x\r\nx\r\n0\r\n\r\n", ""),
    SSF_HTTPHDR_UT_BAD("1;a=\r\nx\r\n0\r\n\r\n", ""),
    SSF_HTTPHDR_UT_BAD("1;a b\r\nx\r\n0\r\n\r\n", ""),
    SSF_HTTPHDR_UT_BAD("1;a=b c\r\nx\r\n0\r\n\r\n", ""),
    SSF_HTTPHDR_UT_BAD("1;a \r\nx\r\n0\r\n\r\n", ""),
    SSF_HTTPHDR_UT_BAD("1;a=b \r\nx\r\n0\r\n\r\n", ""),
    SSF_HTTPHDR_UT_BAD("1;a=\"b\" \r\nx\r\n0\r\n\r\n", ""),
    SSF_HTTPHDR_UT_BAD("1;a=\"b\"c\r\nx\r\n0\r\n\r\n", ""),
    SSF_HTTPHDR_UT_BAD("1;\"a\"=b\r\nx\r\n0\r\n\r\n", ""),
    SSF_HTTPHDR_UT_BAD("1;a=\"x\r\nx\r\n0\r\n\r\n", ""),
    SSF_HTTPHDR_UT_BAD("1;a=\"x\x01\"\r\nx\r\n0\r\n\r\n", ""),
    SSF_HTTPHDR_UT_BAD("1;a=\"x\\\r\"\r\nx\r\n0\r\n\r\n", ""),
    SSF_HTTPHDR_UT_BAD("1;a=\"\n\"\r\nx\r\n0\r\n\r\n", ""),
    SSF_HTTPHDR_UT_BAD("1;a\nx\r\n0\r\n\r\n", ""),
    SSF_HTTPHDR_UT_BAD("1;a=b\nx\r\n0\r\n\r\n", ""),
    SSF_HTTPHDR_UT_BAD("1;a=\"b\"\nx\r\n0\r\n\r\n", ""),
    SSF_HTTPHDR_UT_BAD("1 ;\r\nx\r\n0\r\n\r\n", ""),
    SSF_HTTPHDR_UT_BAD("1;a=b=c\r\nx\r\n0\r\n\r\n", ""),
    SSF_HTTPHDR_UT_BAD("1;a,b\r\nx\r\n0\r\n\r\n", ""),
    SSF_HTTPHDR_UT_BAD("1;a=\x80\r\nx\r\n0\r\n\r\n", ""),
    SSF_HTTPHDR_UT_BAD("0;\r\n\r\n", ""),

    /* RFC 9112 7.1.2: trailer fields are checked like head fields, then discarded */
    SSF_HTTPHDR_UT_DONE("0\r\nA: b\r\n\r\n", ""),
    SSF_HTTPHDR_UT_DONE("0\r\nA: b\r\nC:\r\nExpires: Wed, 21 Oct 2015 07:28:00 GMT\r\n\r\n", ""),
    SSF_HTTPHDR_UT_DONE("1\r\nx\r\n0;e=1\r\nA:\t\x80 b \t\r\n\r\n", "x"),
    SSF_HTTPHDR_UT_DONE_AT("0\r\nA: b\r\n\r\nHTTP", "", 11u),
    SSF_HTTPHDR_UT_MORE("0\r\nA", ""),
    SSF_HTTPHDR_UT_MORE("0\r\nA: b", ""),
    SSF_HTTPHDR_UT_MORE("0\r\nA: b\r\n", ""),

    /* Malformed trailers: obs-fold, whitespace before the colon, no name, CTLs, bare LF */
    SSF_HTTPHDR_UT_BAD("0\r\nA: b\r\n c\r\n\r\n", ""),
    SSF_HTTPHDR_UT_BAD("0\r\n\tA: b\r\n\r\n", ""),
    SSF_HTTPHDR_UT_BAD("0\r\nA : b\r\n\r\n", ""),
    SSF_HTTPHDR_UT_BAD("0\r\n: b\r\n\r\n", ""),
    SSF_HTTPHDR_UT_BAD("0\r\nA b\r\n\r\n", ""),
    SSF_HTTPHDR_UT_BAD("0\r\nA\r\n\r\n", ""),
    SSF_HTTPHDR_UT_BAD("0\r\nA: b\x01\r\n\r\n", ""),
    SSF_HTTPHDR_UT_BAD("0\r\nA: b\x7f\r\n\r\n", ""),
    SSF_HTTPHDR_UT_BAD("0\r\nA: b\n\r\n", ""),
    SSF_HTTPHDR_UT_BAD("0\r\nA: b\r\r\n\r\n", ""),
    SSF_HTTPHDR_UT_BAD("0\r\nA: b\r\n\n", ""),
    SSF_HTTPHDR_UT_BAD("0\r\n(A): b\r\n\r\n", ""),
};

/* Characters written out from RFC 9110 5.6.2 and 5.5, independently of ssfhttphdr.c */
#define SSF_HTTPHDR_UT_TCHAR "!#$%&'*+-.^_`|~0123456789" \
                             "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
#define SSF_HTTPHDR_UT_HEX "0123456789ABCDEFabcdef"

/* The most fields a detailed parsing case holds; below it those cases are skipped */
#define SSF_HTTPHDR_UT_FIELDS (8u)
#define SSF_HTTPHDR_UT_HAS_FIELDS (SSF_HTTP_CONFIG_MAX_FIELDS >= SSF_HTTPHDR_UT_FIELDS)

/* The chunk-line and trailer limits the chunked vectors need; below them they are skipped */
#define SSF_HTTPHDR_UT_HAS_CHUNK_LIMITS ((SSF_HTTP_CONFIG_MAX_CHUNK_LINE >= 64u) && \
                                         (SSF_HTTP_CONFIG_MAX_TRAILER_SIZE >= 64u))

static uint8_t _utBuf[SSF_HTTPHDR_UT_BUF_SIZE];
static uint8_t _utBig[SSF_HTTP_HDR_MAX_HEAD_SIZE + 64u];
static char _utLongStr[32767];            /* 32766 'a's: sums past 64 KiB (H01) */
static uint8_t _utWide[32767];           /* Room for >= 32766 bytes left (H01) */
static SSFHTTPHdrResponse_t _utResp;

/* --------------------------------------------------------------------------------------------- */
/* Returns true if the value of the only field named nameStr equals valueStr exactly.            */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFHTTPHdrUTValueIs(const uint8_t *buf, SSFCStrIn_t nameStr, SSFCStrIn_t valueStr)
{
    uint16_t idx = 0;
    const uint8_t *v;
    size_t vLen;

    SSF_REQUIRE(buf != NULL);
    SSF_REQUIRE(nameStr != NULL);
    SSF_REQUIRE(valueStr != NULL);

    /* Exactly one field with this name? */
    if (SSFHTTPHdrFieldCount(buf, &_utResp, nameStr) != 1u) return false;
    if (SSFHTTPHdrFindField(buf, &_utResp, nameStr, &idx, &v, &vLen) == false) return false;
    return ((vLen == strlen(valueStr)) && (memcmp(v, valueStr, vLen) == 0));
}

/* --------------------------------------------------------------------------------------------- */
/* Parses textStr, returning the result.                                                         */
/* --------------------------------------------------------------------------------------------- */
static SSFHTTPHdrParse_t _SSFHTTPHdrUTParse(const char *textStr)
{
    SSF_REQUIRE(textStr != NULL);

    return SSFHTTPHdrParseResponse((const uint8_t *)textStr, strlen(textStr), &_utResp);
}

/* --------------------------------------------------------------------------------------------- */
/* Tests the request head builder.                                                               */
/* --------------------------------------------------------------------------------------------- */
static void _SSFHTTPHdrUTBuild(void)
{
    static const char expected[] =
        "GET /mqtt?x=%2F HTTP/1.1\r\nHost: broker.example:8080\r\nUpgrade: websocket\r\n"
        "X-Empty: \r\n\r\n";
    static const char *const badMethods[] = { "", "G T", "GET\r", "G\x01T", "G:T", "G/T" };
    static const char *const goodTargets[] =
    { "/", "*", "/a/b?c=d&e=%2f;f=@:!$'()*+,~-._", "host.example:443", "http://h/p?q",
      "/azAZ09", "/%09%90%af%AF%Fa" };
    static const char *const badTargets[] =
    { "", "/a b", "/a\r\n", "/a#f", "/%zz", "/%4", "/%", "/\x7f", "/\x80", "/a\"", "/<", "/{",
      "/a\\b", "/^", "/`", "/|", "/}", "/>", "/a\tb", "/%4g", "/%g4", "/%41#", "/%41 ",
      "/%/0", "/%0:",
      "/a[1]", "/a?x[]=2", "/a[", "/a]" };          /* RFC 3986 3.3, 3.4: neither has brackets */
    static const char *const goodHosts[] = { "a", "a-b.c_d~1", "10.0.0.1", "A.EXAMPLE", "zZ09" };
    static const char *const badHosts[] =
    { "", "a b", "a:1", "a/b", "a\r", "[::1]", "a@b", "a%41", "a?b", "a#b" };
    static const char *const goodNames[] = { "X-Custom", "!#$%&'*+-.^_`|~0aZ", "z9", "Hostx",
                                             "Hos" };
    static const char *const badNames[] = { "", "A B", "A:B", "A\r", "Host", "hOsT", "A\x80" };
    static const char *const goodValues[] = { "", "a", "a b\tc", "\x80\xff", "Bearer ab+/==" };
    static const char *const badValues[] = { "\r", "a\nb", "a\rb", "\x01", "a\x7f", " a", "a ",
                                             "\ta", "a\t" };
    const char *long21850;
    size_t len;
    size_t full;
    size_t size;
    size_t i;

    /* Requires */
    SSF_ASSERT_TEST((void)SSFHTTPHdrReqBegin(NULL, 1, &len, "GET", "/", "h", 0));
    SSF_ASSERT_TEST((void)SSFHTTPHdrReqBegin(_utBuf, 1, NULL, "GET", "/", "h", 0));
    SSF_ASSERT_TEST((void)SSFHTTPHdrReqBegin(_utBuf, 1, &len, NULL, "/", "h", 0));
    SSF_ASSERT_TEST((void)SSFHTTPHdrReqBegin(_utBuf, 1, &len, "GET", NULL, "h", 0));
    SSF_ASSERT_TEST((void)SSFHTTPHdrReqBegin(_utBuf, 1, &len, "GET", "/", NULL, 0));
    len = 0;
    SSF_ASSERT_TEST((void)SSFHTTPHdrReqAddField(NULL, 1, &len, "A", "b"));
    SSF_ASSERT_TEST((void)SSFHTTPHdrReqAddField(_utBuf, 1, NULL, "A", "b"));
    SSF_ASSERT_TEST((void)SSFHTTPHdrReqAddField(_utBuf, 1, &len, NULL, "b"));
    SSF_ASSERT_TEST((void)SSFHTTPHdrReqAddField(_utBuf, 1, &len, "A", NULL));
    /* A len past size is a contract violation */
    len = 2;
    SSF_ASSERT_TEST((void)SSFHTTPHdrReqAddField(_utBuf, 1, &len, "A", "b"));
    SSF_ASSERT_TEST((void)SSFHTTPHdrReqEnd(NULL, 1, &len));
    SSF_ASSERT_TEST((void)SSFHTTPHdrReqEnd(_utBuf, 1, NULL));
    SSF_ASSERT_TEST((void)SSFHTTPHdrReqEnd(_utBuf, 1, &len));

    /* A whole head, byte exact */
    SSF_ASSERT(SSFHTTPHdrReqBegin(_utBuf, sizeof(_utBuf), &len, "GET", "/mqtt?x=%2F",
                                  "broker.example", 8080));
    SSF_ASSERT(SSFHTTPHdrReqAddField(_utBuf, sizeof(_utBuf), &len, "Upgrade", "websocket"));
    SSF_ASSERT(SSFHTTPHdrReqAddField(_utBuf, sizeof(_utBuf), &len, "X-Empty", ""));
    SSF_ASSERT(SSFHTTPHdrReqEnd(_utBuf, sizeof(_utBuf), &len));
    SSF_ASSERT(len == (sizeof(expected) - 1u));
    SSF_ASSERT(memcmp(_utBuf, expected, len) == 0);
    full = len;

    /* Exact fits: request line 16, Host 12, field 8 and empty line 2 bytes, none to spare */
    SSF_ASSERT(SSFHTTPHdrReqBegin(_utBuf, 28, &len, "GET", "/", "h", 80));
    SSF_ASSERT(len == 28u);
    SSF_ASSERT(SSFHTTPHdrReqBegin(_utBuf, 27, &len, "GET", "/", "h", 80) == false);
    len = 28;
    SSF_ASSERT(SSFHTTPHdrReqAddField(_utBuf, 35, &len, "A", "bcd") == false);
    SSF_ASSERT(SSFHTTPHdrReqAddField(_utBuf, 36, &len, "A", "bcd"));
    SSF_ASSERT(len == 36u);
    SSF_ASSERT(SSFHTTPHdrReqEnd(_utBuf, 37, &len) == false);
    SSF_ASSERT(SSFHTTPHdrReqEnd(_utBuf, 38, &len));
    /* A 1-digit port */
    SSF_ASSERT(SSFHTTPHdrReqBegin(_utBuf, 27, &len, "GET", "/", "h", 7));
    SSF_ASSERT((len == 27u) && (memcmp(_utBuf, "GET / HTTP/1.1\r\nHost: h:7\r\n", len) == 0));

    /* Port 0 omits the port */
    SSF_ASSERT(SSFHTTPHdrReqBegin(_utBuf, sizeof(_utBuf), &len, "OPTIONS", "*", "h", 0));
    SSF_ASSERT(len == strlen("OPTIONS * HTTP/1.1\r\nHost: h\r\n"));
    SSF_ASSERT(memcmp(_utBuf, "OPTIONS * HTTP/1.1\r\nHost: h\r\n", len) == 0);
    SSF_ASSERT(SSFHTTPHdrReqBegin(_utBuf, sizeof(_utBuf), &len, "GET", "/", "h", 65535));
    SSF_ASSERT(memcmp(_utBuf, "GET / HTTP/1.1\r\nHost: h:65535\r\n", len) == 0);

    /* Every buffer size: fits or fails, never writes past size, failure keeps the length */
    for (size = 0; size <= full + 1u; size++)
    {
        bool ok;
        size_t before;

        memset(_utBuf, SSF_HTTPHDR_UT_CANARY, sizeof(_utBuf));
        len = 99;
        ok = SSFHTTPHdrReqBegin(_utBuf, size, &len, "GET", "/mqtt?x=%2F", "broker.example",
                                8080);
        if (ok == false) { SSF_ASSERT(len == 0); }
        /* Did the head so far fit? */
        if (ok)
        {
            /* Yes, a refused field leaves len alone */
            before = len;
            ok = SSFHTTPHdrReqAddField(_utBuf, size, &len, "Upgrade", "websocket");
            if (ok == false) { SSF_ASSERT(len == before); }
        }
        /* Did the head so far fit? */
        if (ok)
        {
            /* Yes, a refused field leaves len alone */
            before = len;
            ok = SSFHTTPHdrReqAddField(_utBuf, size, &len, "X-Empty", "");
            if (ok == false) { SSF_ASSERT(len == before); }
        }
        /* Did the head so far fit? */
        if (ok)
        {
            /* Yes, a refused end leaves len alone */
            before = len;
            ok = SSFHTTPHdrReqEnd(_utBuf, size, &len);
            if (ok == false) { SSF_ASSERT(len == before); }
        }
        SSF_ASSERT(ok == (size >= full));
        if (ok) { SSF_ASSERT((len == full) && (memcmp(_utBuf, expected, full) == 0)); }
        for (i = size; i < sizeof(_utBuf); i++) SSF_ASSERT(_utBuf[i] == SSF_HTTPHDR_UT_CANARY);
    }

    /* Methods */
    for (i = 0; i < (sizeof(badMethods) / sizeof(badMethods[0])); i++)
    {
        len = 99;
        SSF_ASSERT(SSFHTTPHdrReqBegin(_utBuf, sizeof(_utBuf), &len, badMethods[i], "/", "h", 0) ==
                   false);
        SSF_ASSERT(len == 0);
    }
    SSF_ASSERT(SSFHTTPHdrReqBegin(_utBuf, sizeof(_utBuf), &len, "CONNECT", "h:443", "h", 443));

    /* Targets */
    for (i = 0; i < (sizeof(goodTargets) / sizeof(goodTargets[0])); i++)
    {
        SSF_ASSERT(SSFHTTPHdrReqBegin(_utBuf, sizeof(_utBuf), &len, "GET", goodTargets[i], "h",
                                      0));
    }
    for (i = 0; i < (sizeof(badTargets) / sizeof(badTargets[0])); i++)
    {
        SSF_ASSERT(SSFHTTPHdrReqBegin(_utBuf, sizeof(_utBuf), &len, "GET", badTargets[i], "h",
                                      0) == false);
    }

    /* Hosts */
    for (i = 0; i < (sizeof(goodHosts) / sizeof(goodHosts[0])); i++)
    {
        SSF_ASSERT(SSFHTTPHdrReqBegin(_utBuf, sizeof(_utBuf), &len, "GET", "/", goodHosts[i],
                                      0));
    }
    for (i = 0; i < (sizeof(badHosts) / sizeof(badHosts[0])); i++)
    {
        SSF_ASSERT(SSFHTTPHdrReqBegin(_utBuf, sizeof(_utBuf), &len, "GET", "/", badHosts[i], 0) ==
                   false);
    }

    /* Field names and values */
    SSF_ASSERT(SSFHTTPHdrReqBegin(_utBuf, sizeof(_utBuf), &len, "GET", "/", "h", 0));
    full = len;
    for (i = 0; i < (sizeof(goodNames) / sizeof(goodNames[0])); i++)
    {
        len = full;
        SSF_ASSERT(SSFHTTPHdrReqAddField(_utBuf, sizeof(_utBuf), &len, goodNames[i], "v"));
        SSF_ASSERT(len == ((full + strlen(goodNames[i])) + strlen(": v\r\n")));
    }
    for (i = 0; i < (sizeof(badNames) / sizeof(badNames[0])); i++)
    {
        len = full;
        SSF_ASSERT(SSFHTTPHdrReqAddField(_utBuf, sizeof(_utBuf), &len, badNames[i], "v") == false);
        SSF_ASSERT(len == full);
    }
    for (i = 0; i < (sizeof(goodValues) / sizeof(goodValues[0])); i++)
    {
        len = full;
        SSF_ASSERT(SSFHTTPHdrReqAddField(_utBuf, sizeof(_utBuf), &len, "A", goodValues[i]));
        SSF_ASSERT(memcmp(&_utBuf[full + 3u], goodValues[i], strlen(goodValues[i])) == 0);
    }
    for (i = 0; i < (sizeof(badValues) / sizeof(badValues[0])); i++)
    {
        len = full;
        SSF_ASSERT(SSFHTTPHdrReqAddField(_utBuf, sizeof(_utBuf), &len, "A", badValues[i]) ==
                   false);
        SSF_ASSERT(len == full);
    }

    /* Unterminated strings one byte longer than the scan bound are refused without overread */
    {
        static char noNul[8];

        memset(noNul, 'a', sizeof(noNul));
        len = 0;
        SSF_ASSERT(SSFHTTPHdrReqAddField(_utBuf, sizeof(noNul) - 1u, &len, "A", noNul) == false);
        SSF_ASSERT(SSFHTTPHdrReqAddField(_utBuf, sizeof(noNul) - 1u, &len, noNul, "v") == false);
        SSF_ASSERT(SSFHTTPHdrReqBegin(_utBuf, sizeof(noNul) - 1u, &len, noNul, "/", "h", 0) ==
                   false);
        SSF_ASSERT(SSFHTTPHdrReqBegin(_utBuf, sizeof(noNul) - 1u, &len, "G", noNul, "h", 0) ==
                   false);
        SSF_ASSERT(SSFHTTPHdrReqBegin(_utBuf, sizeof(noNul) - 1u, &len, "G", "/", noNul, 0) ==
                   false);
    }

    /* A string longer than the space left is refused without scanning past it */
    memset(_utBig, 'a', sizeof(_utBig) - 1u);
    _utBig[sizeof(_utBig) - 1u] = 0;
    len = full;
    SSF_ASSERT(SSFHTTPHdrReqAddField(_utBuf, sizeof(_utBuf), &len, "A", (const char *)_utBig) ==
               false);
    SSF_ASSERT(SSFHTTPHdrReqBegin(_utBuf, sizeof(_utBuf), &len, "GET", "/", (const char *)_utBig,
                                  0) == false);

    /* Lengths that each fit but sum past 64 KiB are refused, not wrapped on 16-bit size_t (H01) */
    memset(_utLongStr, 'a', sizeof(_utLongStr) - 1u);
    _utLongStr[sizeof(_utLongStr) - 1u] = 0;
    long21850 = &_utLongStr[sizeof(_utLongStr) - 1u - 21850u];
    SSF_ASSERT(SSFHTTPHdrReqBegin(_utWide, 22000u, &len, long21850, long21850, long21850, 0) ==
               false);
    SSF_ASSERT(len == 0u);
    len = 0;
    SSF_ASSERT(SSFHTTPHdrReqAddField(_utWide, sizeof(_utWide), &len, _utLongStr, _utLongStr) ==
               false);
    SSF_ASSERT(len == 0u);

    /* bufSize SIZE_MAX is usable: the NUL-scan bound does not wrap to 0 (H02) */
    len = 0;
    SSF_ASSERT(SSFHTTPHdrReqBegin(_utBuf, SIZE_MAX, &len, "GET", "/", "h", 0));
    SSF_ASSERT((len == 25u) && (memcmp(_utBuf, "GET / HTTP/1.1\r\nHost: h\r\n", 25u) == 0));
    SSF_ASSERT(SSFHTTPHdrReqAddField(_utBuf, SIZE_MAX, &len, "A", "b"));
    SSF_ASSERT((len == 31u) && (memcmp(&_utBuf[25], "A: b\r\n", 6u) == 0));
}

/* --------------------------------------------------------------------------------------------- */
/* Tests response head parsing.                                                                  */
/* --------------------------------------------------------------------------------------------- */
static void _SSFHTTPHdrUTParseHead(void)
{
    static const char ws[] =
        "HTTP/1.1 101 Switching Protocols\r\n"
        "Upgrade: websocket\r\n"
        "Connection:Upgrade\r\n"
        "Sec-WebSocket-Accept: \t s3pPLMBiTxaQ9kYGzzhZRbK+xOo= \t\r\n"
        "X-Empty:\r\n"
        "X-Obs: \x80\xff\r\n"
        "X-Inner: a  b\tc\r\n"
        "\r\n";
    static const char *const malformed[] =
    {
        /* Status line */
        "HTTP/1.1 10\r\n\r\n", "HTTP/1.1 1011\r\n\r\n", "HTTP/1.1 099 x\r\n\r\n",
        "HTTP/1.1 600 x\r\n\r\n", "http/1.1 101 x\r\n\r\n", "HTTP/11 101 x\r\n\r\n",
        "HTTP/1.1  101 x\r\n\r\n", "HTTP/1.1\t101 x\r\n\r\n", "HTTP/1.1 1a1 x\r\n\r\n",
        " HTTP/1.1 101 x\r\n\r\n", "\r\nHTTP/1.1 101 x\r\n\r\n", "HTTP/1.1 101 \x01\r\n\r\n",
        "HTTP/1.1 101 x\n\r\n", "HTTP/1.1 101 x\r\r\n\r\n", "HTTP/1.1 101 x\rX\r\n\r\n",
        "HTTP/1.1 101x\r\n\r\n", "HTTP/a.1 101 x\r\n\r\n", "HTTP/1.b 101 x\r\n\r\n",
        "HTTP/1.1 101 a\x7f\r\n\r\n", "HTTP/1.1\r\n\r\n",
        "\r\n\r\n", "HTTP/1.1 101 x\r\n\n", "HTTP/1.1 101 x\r\n\rX",
        "HTTP/1.1 101 x\r\nA: b\r\n\r\r",    /* The empty line's CR, then not LF (V03) */
        /* Fields */
        "HTTP/1.1 101 x\r\nName : v\r\n\r\n", "HTTP/1.1 101 x\r\nName\t: v\r\n\r\n",
        "HTTP/1.1 101 x\r\n: v\r\n\r\n", "HTTP/1.1 101 x\r\nNa me: v\r\n\r\n",
        "HTTP/1.1 101 x\r\nName v\r\n\r\n", "HTTP/1.1 101 x\r\nName:\x01\r\n\r\n",
        ("HTTP/1.1 101 x\r\nName: a\x7f" "b\r\n\r\n"),
        "HTTP/1.1 101 x\r\nA: b\r\n c\r\n\r\n", "HTTP/1.1 101 x\r\nA: b\r\n\tc\r\n\r\n",
        "HTTP/1.1 101 x\r\nA: b\nC: d\r\n\r\n", "HTTP/1.1 101 x\r\nA: b\rC: d\r\n\r\n",
        "HTTP/1.1 101 x\r\nA: b\r\nX\r\n\r\n", "HTTP/1.1 101 x\r\nA\x80: b\r\n\r\n",
        "HTTP/1.1 101 x\r\nA(: b\r\n\r\n", "HTTP/1.1 101 x\r\n\x01: b\r\n\r\n",
        /* Early: no terminator needed to see these */
        "HTTP/1.1 10\r\n", "HTTP/1.1 101 x\r\nA b\r\n", "HTTP/1.1 101 x\n", "HTTPS",
        "HTTP/1.1 101 x\r\n c",
    };
    static const char *const incomplete[] =
    { "", "H", "HTTP/1.1", "HTTP/1.1 101 x", "HTTP/1.1 101 x\r", "HTTP/1.1 101 x\r\n",
      "HTTP/1.1 101 x\r\nA: b", "HTTP/1.1 101 x\r\nA: b\r\n", "HTTP/1.1 101 x\r\nA: b\r\n\r" };
    size_t wsLen = sizeof(ws) - 1u;
    size_t i;
    size_t n;
    const uint8_t *v;
    size_t vLen;
    uint16_t idx;

    /* Requires */
    SSF_ASSERT_TEST((void)SSFHTTPHdrParseResponse(NULL, 1, &_utResp));
    SSF_ASSERT_TEST((void)SSFHTTPHdrParseResponse(_utBuf, 1, NULL));
    SSF_ASSERT(SSFHTTPHdrParseResponse(NULL, 0, &_utResp) == SSF_HTTP_HDR_INCOMPLETE);

    /* Minimal */
    SSF_ASSERT(_SSFHTTPHdrUTParse("HTTP/1.1 101 Switching Protocols\r\n\r\n") ==
               SSF_HTTP_HDR_COMPLETE);
    SSF_ASSERT(_utResp.headLen == 36u);
    SSF_ASSERT(_utResp.status == 101u);
    SSF_ASSERT((_utResp.versionMajor == 1u) && (_utResp.versionMinor == 1u));
    SSF_ASSERT((_utResp.reasonOff == 13u) && (_utResp.reasonLen == 19u));
    SSF_ASSERT(_utResp.fieldCount == 0);
    SSF_ASSERT(_SSFHTTPHdrUTParse("HTTP/1.0 599\r\n\r\n") == SSF_HTTP_HDR_COMPLETE);
    SSF_ASSERT((_utResp.status == 599u) && (_utResp.versionMinor == 0u));
    SSF_ASSERT(_utResp.reasonLen == 0);
    SSF_ASSERT(_SSFHTTPHdrUTParse("HTTP/2.0 100 \r\n\r\n") == SSF_HTTP_HDR_COMPLETE);
    SSF_ASSERT((_utResp.status == 100u) && (_utResp.versionMajor == 2u));
    SSF_ASSERT(_utResp.reasonLen == 0);
    SSF_ASSERT(_SSFHTTPHdrUTParse("HTTP/1.1 200 a \tb\x80\r\n\r\n") == SSF_HTTP_HDR_COMPLETE);
    SSF_ASSERT(_utResp.reasonLen == 5u);
    SSF_ASSERT(_SSFHTTPHdrUTParse("HTTP/1.1 200 \tx\r\n\r\n") == SSF_HTTP_HDR_COMPLETE);
    /* The reason is raw, not trimmed */
    SSF_ASSERT((_utResp.reasonOff == 13u) && (_utResp.reasonLen == 2u));

    /* Case folding at the ends of the alphabet */
    SSF_ASSERT(_SSFHTTPHdrUTParse("HTTP/1.1 200 x\r\nZA: aZ\r\n\r\n") == SSF_HTTP_HDR_COMPLETE);
    SSF_ASSERT(SSFHTTPHdrFieldIsOnly((const uint8_t *)"HTTP/1.1 200 x\r\nZA: aZ\r\n\r\n", &_utResp,
                                     "za", "Az", true));

    /* A whitespace-only value is empty, positioned at the end of its line */
    SSF_ASSERT(_SSFHTTPHdrUTParse("HTTP/1.1 200 x\r\nA: \t \r\n\r\n") == SSF_HTTP_HDR_COMPLETE);
    SSF_ASSERT((_utResp.fieldCount == 1u) && (_utResp.fields[0].valueLen == 0));
    SSF_ASSERT(_utResp.fields[0].valueOff == 21u);

    /* Does the field cap allow the detailed cases? */
    if (SSF_HTTPHDR_UT_HAS_FIELDS)
    {
        /* Yes, a typical upgrade response; bytes after the head are not examined */
        memcpy(_utBuf, ws, wsLen);
        memcpy(&_utBuf[wsLen], "\x82\x00\r\x01\n", 5);
        SSF_ASSERT(SSFHTTPHdrParseResponse(_utBuf, wsLen + 5u, &_utResp) == SSF_HTTP_HDR_COMPLETE);
        SSF_ASSERT(_utResp.headLen == wsLen);
        SSF_ASSERT(_utResp.fieldCount == 6u);
        SSF_ASSERT(_SSFHTTPHdrUTValueIs(_utBuf, "upgrade", "websocket"));
        SSF_ASSERT(_SSFHTTPHdrUTValueIs(_utBuf, "CONNECTION", "Upgrade"));
        SSF_ASSERT(_SSFHTTPHdrUTValueIs(_utBuf, "Sec-WebSocket-Accept",
                                        "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="));
        SSF_ASSERT(_SSFHTTPHdrUTValueIs(_utBuf, "X-Empty", ""));
        SSF_ASSERT(_SSFHTTPHdrUTValueIs(_utBuf, "X-Obs", "\x80\xff"));
        SSF_ASSERT(_SSFHTTPHdrUTValueIs(_utBuf, "X-Inner", "a  b\tc"));
        SSF_ASSERT((_utResp.fields[0].nameOff == 34u) && (_utResp.fields[0].nameLen == 7u));
        SSF_ASSERT((_utResp.fields[0].valueOff == 43u) && (_utResp.fields[0].valueLen == 9u));
        /* X-Empty */
        SSF_ASSERT(_utResp.fields[3].valueLen == 0);

        /* Every proper prefix is INCOMPLETE */
        for (n = 0; n < wsLen; n++)
        { SSF_ASSERT(SSFHTTPHdrParseResponse(_utBuf, n, &_utResp) == SSF_HTTP_HDR_INCOMPLETE); }
    }
    for (i = 0; i < (sizeof(incomplete) / sizeof(incomplete[0])); i++)
    { SSF_ASSERT(_SSFHTTPHdrUTParse(incomplete[i]) == SSF_HTTP_HDR_INCOMPLETE); }

    /* Malformed; the cases with an embedded NUL are measured with sizeof, not strlen */
    for (i = 0; i < (sizeof(malformed) / sizeof(malformed[0])); i++)
    { SSF_ASSERT(_SSFHTTPHdrUTParse(malformed[i]) == SSF_HTTP_HDR_MALFORMED); }
    SSF_ASSERT(SSFHTTPHdrParseResponse(SSF_HTTPHDR_UT_CSTR("HTTP/1.1 101 a\0b\r\n\r\n"),
                                       &_utResp) == SSF_HTTP_HDR_MALFORMED);
    SSF_ASSERT(SSFHTTPHdrParseResponse(SSF_HTTPHDR_UT_CSTR("HTTP/1.1 101 x\r\nN: a\0b\r\n\r\n"),
                                       &_utResp) == SSF_HTTP_HDR_MALFORMED);
    SSF_ASSERT(SSFHTTPHdrParseResponse(SSF_HTTPHDR_UT_CSTR("HTTP/1.1 101 x\r\n\0: b\r\n\r\n"),
                                       &_utResp) == SSF_HTTP_HDR_MALFORMED);

    /* Field count limit */
    n = (size_t)snprintf((char *)_utBig, sizeof(_utBig), "HTTP/1.1 200 OK\r\n");
    for (i = 0; i < SSF_HTTP_CONFIG_MAX_FIELDS; i++)
    { n += (size_t)snprintf((char *)&_utBig[n], sizeof(_utBig) - n, "F%u: %u\r\n", (unsigned)i,
                            (unsigned)i); }
    memcpy(&_utBig[n], "\r\n", 2);
    SSF_ASSERT(SSFHTTPHdrParseResponse(_utBig, n + 2u, &_utResp) == SSF_HTTP_HDR_COMPLETE);
    SSF_ASSERT(_utResp.fieldCount == SSF_HTTP_CONFIG_MAX_FIELDS);
    memcpy(&_utBig[n], "X: y\r\n\r\n", 8);
    SSF_ASSERT(SSFHTTPHdrParseResponse(_utBig, n + 8u, &_utResp) == SSF_HTTP_HDR_MALFORMED);
    SSF_ASSERT(SSFHTTPHdrParseResponse(_utBig, n + 4u, &_utResp) == SSF_HTTP_HDR_INCOMPLETE);
    SSF_ASSERT(SSFHTTPHdrParseResponse(_utBig, n + 6u, &_utResp) == SSF_HTTP_HDR_MALFORMED);

    /* The default holds a CDN's head of 25 to 26 fields (HTTPC-V02, U77) */
#if SSF_HTTP_CONFIG_MAX_FIELDS >= 48
    n = (size_t)snprintf((char *)_utBig, sizeof(_utBig), "HTTP/1.1 200 OK\r\n");
    for (i = 0; i < 48u; i++)
    { n += (size_t)snprintf((char *)&_utBig[n], sizeof(_utBig) - n, "cf-f%u: %u\r\n", (unsigned)i,
                            (unsigned)i); }
    memcpy(&_utBig[n], "\r\n", 2);
    SSF_ASSERT(SSFHTTPHdrParseResponse(_utBig, n + 2u, &_utResp) == SSF_HTTP_HDR_COMPLETE);
    SSF_ASSERT(_utResp.fieldCount == 48u);
#endif /* SSF_HTTP_CONFIG_MAX_FIELDS >= 48 */

    /* Head size limit: the maximum is accepted, one more byte or no end past it is MALFORMED */
    for (n = 0; n <= 1u; n++)
    {
        size_t head = SSF_HTTP_HDR_MAX_HEAD_SIZE + n;
        size_t pre = strlen("HTTP/1.1 200 OK\r\nA: ");

        memcpy(_utBig, "HTTP/1.1 200 OK\r\nA: ", pre);
        memset(&_utBig[pre], 'v', ((head - pre) - 4u));
        memcpy(&_utBig[head - 4u], "\r\n\r\n", 4);
        SSF_ASSERT(SSFHTTPHdrParseResponse(_utBig, head, &_utResp) ==
                   ((n == 0) ? SSF_HTTP_HDR_COMPLETE : SSF_HTTP_HDR_MALFORMED));
        if (n == 0) { SSF_ASSERT(_utResp.headLen == SSF_HTTP_HDR_MAX_HEAD_SIZE); }
    }
    memset(&_utBig[20], 'v', sizeof(_utBig) - 20u);
    SSF_ASSERT(SSFHTTPHdrParseResponse(_utBig, SSF_HTTP_HDR_MAX_HEAD_SIZE, &_utResp) ==
               SSF_HTTP_HDR_INCOMPLETE);
    SSF_ASSERT(SSFHTTPHdrParseResponse(_utBig, sizeof(_utBig), &_utResp) ==
               SSF_HTTP_HDR_MALFORMED);
    memcpy(&_utBig[SSF_HTTP_HDR_MAX_HEAD_SIZE - 3u], "\r\n\r", 3);
    SSF_ASSERT(SSFHTTPHdrParseResponse(_utBig, SSF_HTTP_HDR_MAX_HEAD_SIZE, &_utResp) ==
               SSF_HTTP_HDR_INCOMPLETE);
    _utBig[SSF_HTTP_HDR_MAX_HEAD_SIZE] = '\n';                 /* One past the maximum */
    SSF_ASSERT(SSFHTTPHdrParseResponse(_utBig, SSF_HTTP_HDR_MAX_HEAD_SIZE + 1u, &_utResp) ==
               SSF_HTTP_HDR_MALFORMED);

    /* Does the field cap allow the detailed cases? */
    if (SSF_HTTPHDR_UT_HAS_FIELDS)
    {
        /* Yes, lookups: duplicates, case, tokens */
        SSF_ASSERT(_SSFHTTPHdrUTParse("HTTP/1.1 101 x\r\nConnection: keep-alive, Upgrade\r\n"
                                      "A: 1\r\nconnection: ,,\tclose\t,\r\nA: 2\r\nB: Upgrades\r\n"
                                      "C: up grade\r\nD:\r\nE: Up\r\n\r\n") ==
                   SSF_HTTP_HDR_COMPLETE);
        {
            const char *text = (const char *)"HTTP/1.1 101 x\r\nConnection: keep-alive, Upgrade\r\n"
                               "A: 1\r\nconnection: ,,\tclose\t,\r\nA: 2\r\nB: Upgrades\r\n"
                               "C: up grade\r\nD:\r\nE: Up\r\n\r\n";
            const uint8_t *b = (const uint8_t *)text;

            SSF_ASSERT_TEST((void)SSFHTTPHdrFieldCount(NULL, &_utResp, "A"));
            SSF_ASSERT_TEST((void)SSFHTTPHdrFieldCount(b, NULL, "A"));
            SSF_ASSERT_TEST((void)SSFHTTPHdrFieldCount(b, &_utResp, NULL));
            idx = 0;
            SSF_ASSERT_TEST((void)SSFHTTPHdrFindField(NULL, &_utResp, "A", &idx, &v, &vLen));
            SSF_ASSERT_TEST((void)SSFHTTPHdrFindField(b, NULL, "A", &idx, &v, &vLen));
            SSF_ASSERT_TEST((void)SSFHTTPHdrFindField(b, &_utResp, NULL, &idx, &v, &vLen));
            SSF_ASSERT_TEST((void)SSFHTTPHdrFindField(b, &_utResp, "A", NULL, &v, &vLen));
            SSF_ASSERT_TEST((void)SSFHTTPHdrFindField(b, &_utResp, "A", &idx, NULL, &vLen));
            SSF_ASSERT_TEST((void)SSFHTTPHdrFindField(b, &_utResp, "A", &idx, &v, NULL));
            SSF_ASSERT_TEST((void)SSFHTTPHdrFieldIsOnly(NULL, &_utResp, "A", "1", true));
            SSF_ASSERT_TEST((void)SSFHTTPHdrFieldIsOnly(b, NULL, "A", "1", true));
            SSF_ASSERT_TEST((void)SSFHTTPHdrFieldIsOnly(b, &_utResp, NULL, "1", true));
            SSF_ASSERT_TEST((void)SSFHTTPHdrFieldIsOnly(b, &_utResp, "A", NULL, true));
            SSF_ASSERT_TEST((void)SSFHTTPHdrFieldHasToken(NULL, &_utResp, "A", "1"));
            SSF_ASSERT_TEST((void)SSFHTTPHdrFieldHasToken(b, NULL, "A", "1"));
            SSF_ASSERT_TEST((void)SSFHTTPHdrFieldHasToken(b, &_utResp, NULL, "1"));
            SSF_ASSERT_TEST((void)SSFHTTPHdrFieldHasToken(b, &_utResp, "A", NULL));

            SSF_ASSERT(SSFHTTPHdrFieldCount(b, &_utResp, "a") == 2u);
            SSF_ASSERT(SSFHTTPHdrFieldCount(b, &_utResp, "CONNECTION") == 2u);
            SSF_ASSERT(SSFHTTPHdrFieldCount(b, &_utResp, "Z") == 0);
            SSF_ASSERT(SSFHTTPHdrFieldCount(b, &_utResp, "") == 0);
            SSF_ASSERT(SSFHTTPHdrFieldCount(b, &_utResp, "Connectio") == 0);
            SSF_ASSERT(SSFHTTPHdrFieldCount(b, &_utResp, "Connections") == 0);

            idx = 0;
            SSF_ASSERT(SSFHTTPHdrFindField(b, &_utResp, "a", &idx, &v, &vLen));
            SSF_ASSERT((idx == 2u) && (vLen == 1u) && (v[0] == '1'));
            SSF_ASSERT(SSFHTTPHdrFindField(b, &_utResp, "a", &idx, &v, &vLen));
            SSF_ASSERT((idx == 4u) && (vLen == 1u) && (v[0] == '2'));
            SSF_ASSERT(SSFHTTPHdrFindField(b, &_utResp, "a", &idx, &v, &vLen) == false);
            SSF_ASSERT(idx == 4u);
            idx = 200;
            SSF_ASSERT(SSFHTTPHdrFindField(b, &_utResp, "a", &idx, &v, &vLen) == false);

            SSF_ASSERT(SSFHTTPHdrFieldIsOnly(b, &_utResp, "b", "upgrades", true));
            SSF_ASSERT(SSFHTTPHdrFieldIsOnly(b, &_utResp, "b", "upgrades", false) == false);
            SSF_ASSERT(SSFHTTPHdrFieldIsOnly(b, &_utResp, "b", "Upgrades", false));
            SSF_ASSERT(SSFHTTPHdrFieldIsOnly(b, &_utResp, "b", "Upgrade", true) == false);
            SSF_ASSERT(SSFHTTPHdrFieldIsOnly(b, &_utResp, "b", "Upgradess", true) == false);
            /* Two fields, then none */
            SSF_ASSERT(SSFHTTPHdrFieldIsOnly(b, &_utResp, "a", "1", true) == false);
            SSF_ASSERT(SSFHTTPHdrFieldIsOnly(b, &_utResp, "z", "", true) == false);
            SSF_ASSERT(SSFHTTPHdrFieldIsOnly(b, &_utResp, "d", "", false));

            SSF_ASSERT(SSFHTTPHdrFieldHasToken(b, &_utResp, "connection", "upgrade"));
            SSF_ASSERT(SSFHTTPHdrFieldHasToken(b, &_utResp, "connection", "KEEP-ALIVE"));
            SSF_ASSERT(SSFHTTPHdrFieldHasToken(b, &_utResp, "connection", "close"));
            SSF_ASSERT(SSFHTTPHdrFieldHasToken(b, &_utResp, "connection", "") == false);
            SSF_ASSERT(SSFHTTPHdrFieldHasToken(b, &_utResp, "connection", "keep") == false);
            SSF_ASSERT(SSFHTTPHdrFieldHasToken(b, &_utResp, "b", "upgrade") == false);
            SSF_ASSERT(SSFHTTPHdrFieldHasToken(b, &_utResp, "c", "up") == false);
            SSF_ASSERT(SSFHTTPHdrFieldHasToken(b, &_utResp, "c", "up grade"));
            SSF_ASSERT(SSFHTTPHdrFieldHasToken(b, &_utResp, "d", "") == false);
            SSF_ASSERT(SSFHTTPHdrFieldHasToken(b, &_utResp, "e", "upgrade") == false);
            SSF_ASSERT(SSFHTTPHdrFieldHasToken(b, &_utResp, "e", "up"));
            SSF_ASSERT(SSFHTTPHdrFieldHasToken(b, &_utResp, "z", "up") == false);
            SSF_ASSERT(SSFHTTPHdrFieldHasToken(b, &_utResp, "E", "UP"));
            SSF_ASSERT(SSFHTTPHdrFieldHasToken(b, &_utResp, "Connection", "Close"));
            SSF_ASSERT(SSFHTTPHdrFieldIsOnly(b, &_utResp, "e", "uP", true));
            SSF_ASSERT(SSFHTTPHdrFieldIsOnly(b, &_utResp, "e", "UZ", true) == false);
        }
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Parses a 200 head holding fieldsStr[0..fieldsLen) into _utBig; returns the parse result.      */
/* --------------------------------------------------------------------------------------------- */
static SSFHTTPHdrParse_t _SSFHTTPHdrUTCLHeadN(const char *fieldsStr, size_t fieldsLen)
{
    static const char start[] = "HTTP/1.1 200 OK\r\n";

    SSF_REQUIRE(fieldsStr != NULL);

    SSF_ASSERT((sizeof(start) - 1u + fieldsLen + 2u) <= sizeof(_utBig));
    memcpy(_utBig, start, sizeof(start) - 1u);
    memcpy(&_utBig[sizeof(start) - 1u], fieldsStr, fieldsLen);
    memcpy(&_utBig[sizeof(start) - 1u + fieldsLen], "\r\n", 2u);
    return SSFHTTPHdrParseResponse(_utBig, sizeof(start) - 1u + fieldsLen + 2u, &_utResp);
}

/* --------------------------------------------------------------------------------------------- */
/* Parses a 200 head holding fieldsStr into _utBig; returns the parse result.                    */
/* --------------------------------------------------------------------------------------------- */
static SSFHTTPHdrParse_t _SSFHTTPHdrUTCLHead(const char *fieldsStr)
{
    SSF_REQUIRE(fieldsStr != NULL);

    return _SSFHTTPHdrUTCLHeadN(fieldsStr, strlen(fieldsStr));
}

/* --------------------------------------------------------------------------------------------- */
/* Returns SSFHTTPHdrContentLength() for a 200 head holding fieldsStr, which must parse.         */
/* --------------------------------------------------------------------------------------------- */
static SSFHTTPHdrCL_t _SSFHTTPHdrUTCL(const char *fieldsStr, uint64_t *lenOut)
{
    SSFHTTPHdrCL_t cl;

    SSF_REQUIRE(fieldsStr != NULL);
    SSF_REQUIRE(lenOut != NULL);

    SSF_ASSERT(_SSFHTTPHdrUTCLHead(fieldsStr) == SSF_HTTP_HDR_COMPLETE);
    *lenOut = 0xA5A5A5A5A5A5A5A5ull;
    cl = SSFHTTPHdrContentLength(_utBig, &_utResp, lenOut);
    /* *lenOut is meaningful only for VALID */
    if (cl != SSF_HTTP_HDR_CL_VALID) SSF_ASSERT(*lenOut == 0u);
    return cl;
}

/* --------------------------------------------------------------------------------------------- */
/* Checks SSFHTTPHdrContentLength() (RFC 9110 8.6, RFC 9112 6.3).                                */
/* --------------------------------------------------------------------------------------------- */
static void _SSFHTTPHdrUTContentLength(void)
{
    uint64_t len;

    /* DBC */
    SSF_ASSERT(_SSFHTTPHdrUTCLHead("Content-Length: 1\r\n") == SSF_HTTP_HDR_COMPLETE);
    SSF_ASSERT_TEST((void)SSFHTTPHdrContentLength(NULL, &_utResp, &len));
    SSF_ASSERT_TEST((void)SSFHTTPHdrContentLength(_utBig, NULL, &len));
    SSF_ASSERT_TEST((void)SSFHTTPHdrContentLength(_utBig, &_utResp, NULL));
    _utResp.fieldCount = SSF_HTTP_CONFIG_MAX_FIELDS + 1u;
    SSF_ASSERT_TEST((void)SSFHTTPHdrContentLength(_utBig, &_utResp, &len));

    /* RFC 9110 8.6: the same decimal value repeated as a list is that one value */
    SSF_ASSERT(_SSFHTTPHdrUTCL("Content-Length: 42, 42\r\n", &len) == SSF_HTTP_HDR_CL_VALID);
    SSF_ASSERT(len == 42u);

    /* RFC 9110 8.6: the example field line */
    SSF_ASSERT(_SSFHTTPHdrUTCL("Content-Length: 3495\r\n", &len) == SSF_HTTP_HDR_CL_VALID);
    SSF_ASSERT(len == 3495u);

    /* RFC 9112 6.3 #5: differing values, as two fields or as one list, are invalid */
    SSF_ASSERT(_SSFHTTPHdrUTCL("Content-Length: 42\r\nContent-Length: 43\r\n", &len) ==
               SSF_HTTP_HDR_CL_INVALID);
    SSF_ASSERT(_SSFHTTPHdrUTCL("Content-Length: 42, 43\r\n", &len) == SSF_HTTP_HDR_CL_INVALID);

    /* No Content-Length field; names that only look alike */
    {
        static const char *none[] =
        {
            "", "Content-Lengt: 5\r\n", "Content-Length-X: 5\r\n", "XContent-Length: 5\r\n",
            "Content-Type: text/plain\r\nTransfer-Encoding: chunked\r\n",
        };
        size_t i;

        for (i = 0; i < (sizeof(none) / sizeof(none[0])); i++)
        {
            SSF_ASSERT(_SSFHTTPHdrUTCL(none[i], &len) == SSF_HTTP_HDR_CL_NONE);
        }
    }

    /* Valid values (RFC 9110 8.6: 1*DIGIT, any value >= 0; repeats of one value collapse) */
    {
        static const SSFHTTPHdrUTCLValid_t valid[] =
        {
            { "Content-Length: 0\r\n", 0u },
            { "Content-Length: 1\r\n", 1u },
            { "Content-Length: 007\r\n", 7u },
            { "Content-Length: 00\r\n", 0u },
            { "Content-Length: 18446744073709551615\r\n", 18446744073709551615ull },
            { "content-length: 5\r\n", 5u },
            { "CONTENT-LENGTH: 5\r\n", 5u },
            { "Content-Length:5\r\n", 5u },
            { "Content-Length: \t 5 \t\r\n", 5u },
            { "Content-Length: 42,42\r\n", 42u },
            { "Content-Length: 42 , 42\r\n", 42u },
            { "Content-Length: 42\t,\t42\r\n", 42u },
            { "Content-Length: 42, 042\r\n", 42u },
            { "Content-Length: 0, 00, 000\r\n", 0u },
            { "Content-Length: 5\r\nContent-Length: 5\r\nContent-Length: 5\r\n", 5u },
            { "Content-Length: 5\r\nX: y\r\ncontent-length: 5, 5\r\n", 5u },
        };
        size_t i;

        for (i = 0; i < (sizeof(valid) / sizeof(valid[0])); i++)
        {
            SSF_ASSERT(_SSFHTTPHdrUTCL(valid[i].fields, &len) == SSF_HTTP_HDR_CL_VALID);
            SSF_ASSERT(len == valid[i].len);
        }
    }

    /* Invalid values: not 1*DIGIT, empty elements, over UINT64_MAX, conflicting repeats */
    {
        static const char *invalid[] =
        {
            "Content-Length: 18446744073709551616\r\n", "Content-Length: 99999999999999999999\r\n",
            "Content-Length: +1\r\n", "Content-Length: -1\r\n", "Content-Length: 0x10\r\n",
            "Content-Length: 1.0\r\n", "Content-Length: 1.5\r\n", "Content-Length: 1e3\r\n",
            "Content-Length: 3.7e2\r\n", "Content-Length: 4 2\r\n", "Content-Length: 42abc\r\n",
            "Content-Length: 42 x\r\n", "Content-Length: x42\r\n", "Content-Length: \"42\"\r\n",
            "Content-Length:\r\n", "Content-Length: \t \r\n", "Content-Length: ,\r\n",
            "Content-Length: 42,\r\n", "Content-Length: ,42\r\n", "Content-Length: 42,,42\r\n",
            "Content-Length: 42, ,42\r\n", "Content-Length: 42 ,\t\r\n",
            "Content-Length: 42\r\nContent-Length:\r\n",
            "Content-Length: 42\r\nContent-Length: x\r\n",
            "Content-Length: 42\r\nContent-Length: 42, 43\r\n", "Content-Length: 4\x80\r\n",
            "Content-Length: 42;q=1\r\n", "Content-Length: 42, 42, 43\r\n",
        };
        size_t i;

        for (i = 0; i < (sizeof(invalid) / sizeof(invalid[0])); i++)
        {
            SSF_ASSERT(_SSFHTTPHdrUTCL(invalid[i], &len) == SSF_HTTP_HDR_CL_INVALID);
        }
    }

    /* As many Content-Length fields as a head may hold */
    {
        static char fields[SSF_HTTP_CONFIG_MAX_FIELDS * 32u];
        size_t n = 0;
        uint32_t i;

        for (i = 0; i < SSF_HTTP_CONFIG_MAX_FIELDS; i++)
        {
            memcpy(&fields[n], "Content-Length: 5\r\n", 19u);
            n += 19u;
        }
        fields[n] = '\0';
        SSF_ASSERT(_SSFHTTPHdrUTCL(fields, &len) == SSF_HTTP_HDR_CL_VALID);
        SSF_ASSERT(len == 5u);
        memcpy(&fields[n - 3u], "6\r\n", 3u);
        SSF_ASSERT(_SSFHTTPHdrUTCL(fields, &len) == SSF_HTTP_HDR_CL_INVALID);
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if the head parser refuses byte c inside a field value (CTL other than HTAB).    */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFHTTPHdrUTIsValueCtl(uint32_t c)
{
    return ((c < 0x20u) && (c != '\t')) || (c == 0x7Fu);
}

/* --------------------------------------------------------------------------------------------- */
/* Checks SSFHTTPHdrContentLength() on every byte value and at the UINT64_MAX edge.              */
/* --------------------------------------------------------------------------------------------- */
static void _SSFHTTPHdrUTContentLengthEdges(void)
{
    static char text[256];
    uint64_t len;
    uint32_t c;
    size_t n;
    size_t i;

    /* Every byte as the whole value: only a digit is valid; the head parser refuses CTLs */
    for (c = 0; c < 256u; c++)
    {
        SSFHTTPHdrParse_t r;

        memcpy(text, "Content-Length: ", 16u);
        text[16] = (char)c;
        memcpy(&text[17], "\r\n", 2u);
        r = _SSFHTTPHdrUTCLHeadN(text, 19u);
        SSF_ASSERT((r == SSF_HTTP_HDR_COMPLETE) == (_SSFHTTPHdrUTIsValueCtl(c) == false));
        if (r != SSF_HTTP_HDR_COMPLETE) continue;
        len = 0xA5A5A5A5A5A5A5A5ull;
        /* Is c a digit? */
        if (SSFIsDigit((char)c))
        {
            /* Yes, valid */
            SSF_ASSERT(SSFHTTPHdrContentLength(_utBig, &_utResp, &len) == SSF_HTTP_HDR_CL_VALID);
            SSF_ASSERT(len == (uint64_t)(c - '0'));
        }
        else
        {
            /* No, invalid */
            SSF_ASSERT(SSFHTTPHdrContentLength(_utBig, &_utResp, &len) ==
                       SSF_HTTP_HDR_CL_INVALID);
            SSF_ASSERT(len == 0u);
        }
    }

    /* Every byte between two digits: "4c2" is valid only for a digit c */
    for (c = 0; c < 256u; c++)
    {
        SSFHTTPHdrParse_t r;

        memcpy(text, "Content-Length: 4", 17u);
        text[17] = (char)c;
        memcpy(&text[18], "2\r\n", 3u);
        r = _SSFHTTPHdrUTCLHeadN(text, 21u);
        SSF_ASSERT((r == SSF_HTTP_HDR_COMPLETE) == (_SSFHTTPHdrUTIsValueCtl(c) == false));
        if (r != SSF_HTTP_HDR_COMPLETE) continue;
        len = 0xA5A5A5A5A5A5A5A5ull;
        /* Is c a digit? */
        if (SSFIsDigit((char)c))
        {
            /* Yes, valid */
            SSF_ASSERT(SSFHTTPHdrContentLength(_utBig, &_utResp, &len) == SSF_HTTP_HDR_CL_VALID);
            SSF_ASSERT(len == (402u + (10u * (uint64_t)(c - '0'))));
        }
        else
        {
            /* No, invalid */
            SSF_ASSERT(SSFHTTPHdrContentLength(_utBig, &_utResp, &len) ==
                       SSF_HTTP_HDR_CL_INVALID);
            SSF_ASSERT(len == 0u);
        }
    }

    /* UINT64_MAX / 10 followed by each digit: valid through UINT64_MAX, invalid past it */
    for (c = '0'; c <= '9'; c++)
    {
        n = (size_t)snprintf(text, sizeof(text), "Content-Length: 1844674407370955161%c\r\n",
                             (char)c);
        /* At most UINT64_MAX? */
        if (c <= '5')
        {
            /* Yes, valid */
            SSF_ASSERT(_SSFHTTPHdrUTCL(text, &len) == SSF_HTTP_HDR_CL_VALID);
            SSF_ASSERT(len == (18446744073709551610ull + (uint64_t)(c - '0')));
        }
        else
        {
            /* No, invalid */
            SSF_ASSERT(_SSFHTTPHdrUTCL(text, &len) == SSF_HTTP_HDR_CL_INVALID);
        }
        SSF_ASSERT(n < sizeof(text));
    }

    /* Leading zeros are any number long and do not count against ssfdec's digit limit */
    memcpy(text, "Content-Length: ", 16u);
    n = 16u;
    for (i = 0; i < 100u; i++) text[n++] = '0';
    memcpy(&text[n], "\r\n", 3u);
    SSF_ASSERT(_SSFHTTPHdrUTCL(text, &len) == SSF_HTTP_HDR_CL_VALID);
    SSF_ASSERT(len == 0u);
    memcpy(&text[n], "1\r\n", 4u);
    SSF_ASSERT(_SSFHTTPHdrUTCL(text, &len) == SSF_HTTP_HDR_CL_VALID);
    SSF_ASSERT(len == 1u);
    n = 16u;
    for (i = 0; i < 30u; i++) text[n++] = '0';
    memcpy(&text[n], "18446744073709551615\r\n", 23u);
    SSF_ASSERT(_SSFHTTPHdrUTCL(text, &len) == SSF_HTTP_HDR_CL_VALID);
    SSF_ASSERT(len == 18446744073709551615ull);

    /* SSF_DEC_MAX_STR_LEN significant digits fit ssfdec; one more is past UINT64_MAX */
    for (i = 0; i <= 3u; i += 3u)
    {
        size_t z;

        n = 16u;
        for (z = 0; z < i; z++) text[n++] = '0';
        text[n++] = '1';
        for (z = 1; z < SSF_DEC_MAX_STR_LEN; z++) text[n++] = '0';
        memcpy(&text[n], "\r\n", 3u);
        SSF_ASSERT(_SSFHTTPHdrUTCL(text, &len) == SSF_HTTP_HDR_CL_VALID);
        SSF_ASSERT(len == 10000000000000000000ull);
        memcpy(&text[n], "0\r\n", 4u);
        SSF_ASSERT(_SSFHTTPHdrUTCL(text, &len) == SSF_HTTP_HDR_CL_INVALID);
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Returns SSFHTTPHdrTransferEncoding() for a 200 head holding fieldsStr, which must parse.      */
/* --------------------------------------------------------------------------------------------- */
static SSFHTTPHdrTE_t _SSFHTTPHdrUTTE(const char *fieldsStr)
{
    SSF_REQUIRE(fieldsStr != NULL);

    SSF_ASSERT(_SSFHTTPHdrUTCLHead(fieldsStr) == SSF_HTTP_HDR_COMPLETE);
    return SSFHTTPHdrTransferEncoding(_utBig, &_utResp);
}

/* --------------------------------------------------------------------------------------------- */
/* Checks SSFHTTPHdrTransferEncoding() (RFC 9112 6.1, 6.3, 7).                                   */
/* --------------------------------------------------------------------------------------------- */
static void _SSFHTTPHdrUTTransferEncoding(void)
{
    /* DBC */
    SSF_ASSERT(_SSFHTTPHdrUTCLHead("Transfer-Encoding: chunked\r\n") == SSF_HTTP_HDR_COMPLETE);
    SSF_ASSERT_TEST((void)SSFHTTPHdrTransferEncoding(NULL, &_utResp));
    SSF_ASSERT_TEST((void)SSFHTTPHdrTransferEncoding(_utBig, NULL));
    _utResp.fieldCount = SSF_HTTP_CONFIG_MAX_FIELDS + 1u;
    SSF_ASSERT_TEST((void)SSFHTTPHdrTransferEncoding(_utBig, &_utResp));

    /* RFC 9112 6.1: gzip applied, then chunked as the final coding */
    SSF_ASSERT(_SSFHTTPHdrUTTE("Transfer-Encoding: gzip, chunked\r\n") ==
               SSF_HTTP_HDR_TE_CODED_CHUNKED);

    /* RFC 9112 6.3 #3: chunked final is chunked; chunked not final is close-delimited */
    SSF_ASSERT(_SSFHTTPHdrUTTE("Transfer-Encoding: chunked\r\n") == SSF_HTTP_HDR_TE_CHUNKED);
    SSF_ASSERT(_SSFHTTPHdrUTTE("Transfer-Encoding: chunked, gzip\r\n") == SSF_HTTP_HDR_TE_OTHER);

    /* RFC 9112 6.1: chunked applied twice, in one list or across fields */
    SSF_ASSERT(_SSFHTTPHdrUTTE("Transfer-Encoding: chunked, chunked\r\n") ==
               SSF_HTTP_HDR_TE_INVALID);
    SSF_ASSERT(_SSFHTTPHdrUTTE("Transfer-Encoding: chunked\r\nTransfer-Encoding: chunked\r\n") ==
               SSF_HTTP_HDR_TE_INVALID);

    /* RFC 9112 7.1: chunked defines no parameters; their presence is an error */
    SSF_ASSERT(_SSFHTTPHdrUTTE("Transfer-Encoding: chunked;q=1\r\n") == SSF_HTTP_HDR_TE_INVALID);

    /* Hand vectors from the grammar and published Transfer-Encoding obfuscations */
    {
        static const char *none[] =
        {
            "", "Transfer-Encodings: chunked\r\n", "Transfer-Encodin: chunked\r\n",
            "X-Transfer-Encoding: chunked\r\n", "Content-Length: 5\r\n",
        };
        static const char *chunked[] =
        {
            "Transfer-Encoding: Chunked\r\n", "Transfer-Encoding: CHUNKED\r\n",
            "transfer-encoding: chunked\r\n", "Transfer-Encoding: chunked,\r\n",
            "Transfer-Encoding: , chunked\r\n", "Transfer-Encoding: ,,chunked,,\r\n",
            "Transfer-Encoding:\r\nTransfer-Encoding: chunked\r\n",
            "Transfer-Encoding: chunked\r\nTransfer-Encoding: ,\r\n",
            "Transfer-Encoding:  \t chunked \t \r\n",
        };
        static const char *coded[] =
        {
            "Transfer-Encoding: gzip,chunked\r\n", "Transfer-Encoding: gzip , chunked\r\n",
            "Transfer-Encoding: gzip\t,\tchunked\r\n",
            "Transfer-Encoding: gzip;level=1, chunked\r\n",
            "Transfer-Encoding: gzip ; level=1, chunked\r\n",
            "Transfer-Encoding: gzip\r\nTransfer-Encoding: chunked\r\n",
            "Transfer-Encoding: identity, chunked\r\n", "Transfer-Encoding: a, b, CHUNKED\r\n",
            "Transfer-Encoding: ,gzip,,chunked,\r\n",
        };
        static const char *other[] =
        {
            "Transfer-Encoding: gzip\r\n", "Transfer-Encoding: identity\r\n",
            "Transfer-Encoding: xchunked\r\n", "Transfer-Encoding: chunked2\r\n",
            "Transfer-Encoding: chunk\r\n", "Transfer-Encoding: chunked-x\r\n",
            "Transfer-Encoding: chunked, identity\r\n",
            "Transfer-Encoding: chunked\r\nTransfer-Encoding: gzip\r\n",
            "Transfer-Encoding: gzip;q=\"x\"\r\n", "Transfer-Encoding: gzip;\r\n",
            "Transfer-Encoding: gzip\t;level=1\r\n",
            "Transfer-Encoding: x;y=\"a,b\"\r\n", "Transfer-Encoding: x;y=\"a\\\",chunked\"\r\n",
        };
        static const char *invalid[] =
        {
            "Transfer-Encoding: Chunked, CHUNKED\r\n",
            "Transfer-Encoding: gzip, chunked, chunked\r\n",
            "Transfer-Encoding: chunked, gzip, chunked\r\n",
            "Transfer-Encoding: chunked ; x=y\r\n",
            "Transfer-Encoding: chunked;\r\n", "Transfer-Encoding: chunked x\r\n",
            "Transfer-Encoding: \"chunked\"\r\n", "Transfer-Encoding: chunked/1\r\n",
            "Transfer-Encoding: chu nked\r\n", "Transfer-Encoding: [chunked]\r\n",
            "Transfer-Encoding: =chunked\r\n", "Transfer-Encoding:\r\n",
            "Transfer-Encoding: , ,\r\n", "Transfer-Encoding:\r\nTransfer-Encoding: ,\r\n",
            "Transfer-Encoding: chunked\x80\r\n", "Transfer-Encoding: gzip, ;x=y\r\n",
            "Transfer-Encoding: \"chunked\", chunked\r\n", "Transfer-Encoding: chunked\t;x=y\r\n",
        };
        size_t i;

        for (i = 0; i < (sizeof(none) / sizeof(none[0])); i++)
        { SSF_ASSERT(_SSFHTTPHdrUTTE(none[i]) == SSF_HTTP_HDR_TE_NONE); }
        for (i = 0; i < (sizeof(chunked) / sizeof(chunked[0])); i++)
        { SSF_ASSERT(_SSFHTTPHdrUTTE(chunked[i]) == SSF_HTTP_HDR_TE_CHUNKED); }
        for (i = 0; i < (sizeof(coded) / sizeof(coded[0])); i++)
        { SSF_ASSERT(_SSFHTTPHdrUTTE(coded[i]) == SSF_HTTP_HDR_TE_CODED_CHUNKED); }
        for (i = 0; i < (sizeof(other) / sizeof(other[0])); i++)
        { SSF_ASSERT(_SSFHTTPHdrUTTE(other[i]) == SSF_HTTP_HDR_TE_OTHER); }
        for (i = 0; i < (sizeof(invalid) / sizeof(invalid[0])); i++)
        { SSF_ASSERT(_SSFHTTPHdrUTTE(invalid[i]) == SSF_HTTP_HDR_TE_INVALID); }
    }

    /* Field-name and folding tricks are refused by the head parser, never reaching this */
    SSF_ASSERT(_SSFHTTPHdrUTCLHead("Transfer-Encoding : chunked\r\n") == SSF_HTTP_HDR_MALFORMED);
    SSF_ASSERT(_SSFHTTPHdrUTCLHead("Transfer-Encoding:\x0b" "chunked\r\n") ==
               SSF_HTTP_HDR_MALFORMED);
    SSF_ASSERT(_SSFHTTPHdrUTCLHead("Transfer-Encoding: gzip\r\n chunked\r\n") ==
               SSF_HTTP_HDR_MALFORMED);

    /* Transfer-Encoding and Content-Length are judged independently; combining them is the
       caller's (RFC 9112 6.3 #3) */
    {
        uint64_t len;

        SSF_ASSERT(_SSFHTTPHdrUTTE("Transfer-Encoding: chunked\r\nContent-Length: 5\r\n") ==
                   SSF_HTTP_HDR_TE_CHUNKED);
        SSF_ASSERT(SSFHTTPHdrContentLength(_utBig, &_utResp, &len) == SSF_HTTP_HDR_CL_VALID);
        SSF_ASSERT(len == 5u);
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if c is a tchar, written out from RFC 9110 5.6.2 independently of ssfhttphdr.c.  */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFHTTPHdrUTIsTChar(uint32_t c)
{
    return ((c != 0u) && (c < 0x80u) &&
            (strchr("!#$%&'*+-.^_`|~0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz",
                    (int)c) != NULL));
}

/* --------------------------------------------------------------------------------------------- */
/* Checks SSFHTTPHdrTransferEncoding() on every byte next to "chunked" and at the field maximum. */
/* --------------------------------------------------------------------------------------------- */
static void _SSFHTTPHdrUTTransferEncodingEdges(void)
{
    static char fields[SSF_HTTP_CONFIG_MAX_FIELDS * 32u];
    char text[40];
    uint32_t c;
    uint32_t form;
    size_t n;
    uint32_t i;

    /* form 0: "chunked<c>", 1: "<c>chunked", 2: "<c>" alone */
    for (form = 0; form < 3u; form++)
    {
        for (c = 0; c < 256u; c++)
        {
            SSFHTTPHdrParse_t r;
            SSFHTTPHdrTE_t expected;
            bool isOws = ((c == ' ') || (c == '\t'));

            memcpy(text, "Transfer-Encoding: ", 19u);
            n = 19u;
            if (form == 1u) text[n++] = (char)c;
            /* Is there a coding? */
            if (form != 2u)
            {
                /* Yes */
                memcpy(&text[n], "chunked", 7u);
                n += 7u;
            }
            if (form != 1u) text[n++] = (char)c;
            memcpy(&text[n], "\r\n", 2u);
            n += 2u;
            r = _SSFHTTPHdrUTCLHeadN(text, n);
            SSF_ASSERT((r == SSF_HTTP_HDR_COMPLETE) == (_SSFHTTPHdrUTIsValueCtl(c) == false));
            if (r != SSF_HTTP_HDR_COMPLETE) continue;

            /* A tchar makes another coding; OWS and ',' leave chunked alone; else not a coding */
            if (_SSFHTTPHdrUTIsTChar(c)) expected = SSF_HTTP_HDR_TE_OTHER;
            else if ((isOws || (c == ',')) && (form != 2u)) expected = SSF_HTTP_HDR_TE_CHUNKED;
            else expected = SSF_HTTP_HDR_TE_INVALID;
            SSF_ASSERT(SSFHTTPHdrTransferEncoding(_utBig, &_utResp) == expected);
        }
    }

    /* The field maximum: other codings in every field but the last, which is chunked */
    n = 0;
    for (i = 0; i < SSF_HTTP_CONFIG_MAX_FIELDS; i++)
    {
        bool isLast = ((i + 1u) == SSF_HTTP_CONFIG_MAX_FIELDS);
        const char *f = isLast ? "Transfer-Encoding: chunked\r\n" : "Transfer-Encoding: gzip\r\n";

        memcpy(&fields[n], f, strlen(f));
        n += strlen(f);
    }
    fields[n] = '\0';
    SSF_ASSERT(_SSFHTTPHdrUTTE(fields) == ((SSF_HTTP_CONFIG_MAX_FIELDS > 1u) ?
                                           SSF_HTTP_HDR_TE_CODED_CHUNKED :
                                           SSF_HTTP_HDR_TE_CHUNKED));

    /* chunked in every field */
    n = 0;
    for (i = 0; i < SSF_HTTP_CONFIG_MAX_FIELDS; i++)
    {
        memcpy(&fields[n], "Transfer-Encoding: chunked\r\n", 28u);
        n += 28u;
    }
    fields[n] = '\0';
    SSF_ASSERT(_SSFHTTPHdrUTTE(fields) == SSF_HTTP_HDR_TE_INVALID);
}

/* --------------------------------------------------------------------------------------------- */
/* Decodes body in pieces: first cut bytes, then at most step each; returns the verdict.         */
/* --------------------------------------------------------------------------------------------- */
static SSFHTTPHdrChunk_t _SSFHTTPHdrUTChunkedRunCut(const uint8_t *body, size_t bodyLen,
                                                    size_t cut, size_t step, uint8_t *dataOut,
                                                    size_t dataSize, size_t *dataLenOut,
                                                    size_t *usedOut)
{
    SSFHTTPHdrChunked_t dec;
    SSFHTTPHdrChunk_t r = SSF_HTTP_HDR_CHUNK_MORE;
    size_t pos = 0;

    SSF_REQUIRE((body != NULL) || (bodyLen == 0));
    SSF_REQUIRE(step > 0u);
    SSF_REQUIRE(dataOut != NULL);
    SSF_REQUIRE(dataLenOut != NULL);
    SSF_REQUIRE(usedOut != NULL);

    SSFHTTPHdrChunkedInit(&dec);
    *dataLenOut = 0;
    while (r == SSF_HTTP_HDR_CHUNK_MORE)
    {
        size_t avail = bodyLen - pos;
        size_t want = (pos == 0u) ? cut : step;
        size_t piece = (avail < want) ? avail : want;
        size_t done = 0;

        /* Feed one piece until it is used up or the body ends */
        while (r == SSF_HTTP_HDR_CHUNK_MORE)
        {
            const uint8_t *span;
            size_t spanLen;
            size_t used;

            r = SSFHTTPHdrChunkedDecode(&dec, &body[pos + done], piece - done, &used, &span,
                                        &spanLen);
            SSF_ASSERT(used <= (piece - done));
            /* Is there a span? */
            if (spanLen > 0u)
            {
                /* Yes, inside the consumed bytes, at their tail */
                SSF_ASSERT(r == SSF_HTTP_HDR_CHUNK_MORE);
                SSF_ASSERT(span == &body[pos + done + used - spanLen]);
                SSF_ASSERT((*dataLenOut + spanLen) <= dataSize);
                memcpy(&dataOut[*dataLenOut], span, spanLen);
                *dataLenOut += spanLen;
            }
            else SSF_ASSERT(span == NULL);
            if (r != SSF_HTTP_HDR_CHUNK_MORE) SSF_ASSERT((r != SSF_HTTP_HDR_CHUNK_MALFORMED) ||
                                                         (used == 0u));
            done += used;
            if (done == piece) break;
            SSF_ASSERT((used > 0u) || (r != SSF_HTTP_HDR_CHUNK_MORE));
        }
        pos += done;
        if ((r == SSF_HTTP_HDR_CHUNK_MORE) && (pos == bodyLen)) break;
    }
    *usedOut = pos;
    return r;
}

/* --------------------------------------------------------------------------------------------- */
/* Decodes body in pieces of at most step bytes; returns the verdict and the data.               */
/* --------------------------------------------------------------------------------------------- */
static SSFHTTPHdrChunk_t _SSFHTTPHdrUTChunkedRun(const uint8_t *body, size_t bodyLen, size_t step,
                                                 uint8_t *dataOut, size_t dataSize,
                                                 size_t *dataLenOut, size_t *usedOut)
{
    SSF_REQUIRE(body != NULL);
    SSF_REQUIRE(dataOut != NULL);
    SSF_REQUIRE(dataLenOut != NULL);
    SSF_REQUIRE(usedOut != NULL);

    return _SSFHTTPHdrUTChunkedRunCut(body, bodyLen, step, step, dataOut, dataSize, dataLenOut,
                                      usedOut);
}

/* Reference decoder state: a whole-buffer recursive descent, independent of the streaming one */
typedef struct
{
    const uint8_t *b;
    size_t len;
    size_t pos;
    size_t lineLen;                  /* Bytes of the current chunk-size line */
    size_t trailerLen;               /* Bytes of trailer field lines */
    bool isLine;                     /* Counting the chunk-size line */
    bool isTrailer;                  /* Counting trailer field lines */
    bool isMore;                     /* Ran out of input */
    bool isBad;                      /* A grammar or limit violation */
} SSFHTTPHdrUTRef_t;

/* --------------------------------------------------------------------------------------------- */
/* Returns true if c is in setStr; NUL never is.                                                 */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFHTTPHdrUTIn(int c, const char *setStr)
{
    SSF_REQUIRE(setStr != NULL);

    return ((c > 0) && (strchr(setStr, c) != NULL));
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if c may appear in a field value (RFC 9110 5.5): HTAB, SP, VCHAR, obs-text.      */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFHTTPHdrUTIsValue(int c)
{
    return ((c == '\t') || ((c >= 0x20) && (c <= 0xFF) && (c != 0x7F)));
}

/* --------------------------------------------------------------------------------------------- */
/* Returns the next byte without taking it, or -1 at the end (noting that more input is needed). */
/* --------------------------------------------------------------------------------------------- */
static int _SSFHTTPHdrUTRefPeek(SSFHTTPHdrUTRef_t *r)
{
    SSF_REQUIRE(r != NULL);

    if (r->isBad || r->isMore) return -1;
    /* Out of input? */
    if (r->pos >= r->len)
    {
        /* Yes */
        r->isMore = true;
        return -1;
    }
    return r->b[r->pos];
}

/* --------------------------------------------------------------------------------------------- */
/* Takes the next byte, counting it against the limit of the section it belongs to.              */
/* --------------------------------------------------------------------------------------------- */
static void _SSFHTTPHdrUTRefTake(SSFHTTPHdrUTRef_t *r)
{
    SSF_REQUIRE(r != NULL);

    /* A size line byte, before its CR? */
    if (r->isLine && (r->b[r->pos] != '\r'))
    {
        /* Yes, counted against the line limit */
        r->lineLen++;
        if (r->lineLen > SSF_HTTP_CONFIG_MAX_CHUNK_LINE) r->isBad = true;
    }
    /* A trailer byte? */
    if (r->isTrailer)
    {
        /* Yes, counted against the trailer limit */
        r->trailerLen++;
        if (r->trailerLen > SSF_HTTP_CONFIG_MAX_TRAILER_SIZE) r->isBad = true;
    }
    r->pos++;
}

/* --------------------------------------------------------------------------------------------- */
/* Takes byte c if it is next; returns true if taken, else marks bad (unless out of input).      */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFHTTPHdrUTRefExpect(SSFHTTPHdrUTRef_t *r, int c)
{
    int n = _SSFHTTPHdrUTRefPeek(r);

    SSF_REQUIRE(r != NULL);

    /* Is c next? */
    if (n == c)
    {
        /* Yes */
        _SSFHTTPHdrUTRefTake(r);
        return (r->isBad == false);
    }
    /* No, bad unless out of input */
    if (n >= 0) r->isBad = true;
    return false;
}

/* --------------------------------------------------------------------------------------------- */
/* Takes any run of SP / HTAB (BWS); returns false if input ran out or a limit was passed.       */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFHTTPHdrUTRefBws(SSFHTTPHdrUTRef_t *r)
{
    int n;

    SSF_REQUIRE(r != NULL);

    while (((n = _SSFHTTPHdrUTRefPeek(r)) == ' ') || (n == '\t')) _SSFHTTPHdrUTRefTake(r);
    return ((r->isBad == false) && (r->isMore == false));
}

/* --------------------------------------------------------------------------------------------- */
/* Takes 1*tchar; returns false if there is none, input ran out, or a limit was passed.          */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFHTTPHdrUTRefToken(SSFHTTPHdrUTRef_t *r)
{
    size_t start;
    int n;

    SSF_REQUIRE(r != NULL);

    start = r->pos;
    while (_SSFHTTPHdrUTIn(n = _SSFHTTPHdrUTRefPeek(r), SSF_HTTPHDR_UT_TCHAR))
    {
        _SSFHTTPHdrUTRefTake(r);
    }
    if ((r->pos == start) && (n >= 0)) r->isBad = true;
    return ((r->isBad == false) && (r->isMore == false));
}

/* --------------------------------------------------------------------------------------------- */
/* Takes a quoted-string (RFC 9110 5.6.4); returns false on any failure.                         */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFHTTPHdrUTRefQuoted(SSFHTTPHdrUTRef_t *r)
{
    int n;

    SSF_REQUIRE(r != NULL);

    if (_SSFHTTPHdrUTRefExpect(r, '"') == false) return false;
    while ((n = _SSFHTTPHdrUTRefPeek(r)) != '"')
    {
        if (n < 0) return false;
        /* A quoted-pair? */
        if (n == '\\')
        {
            /* Yes, the next byte is taken as is */
            _SSFHTTPHdrUTRefTake(r);
            n = _SSFHTTPHdrUTRefPeek(r);
            if (n < 0) return false;
        }
        /* Not a value byte? */
        if (_SSFHTTPHdrUTIsValue(n) == false)
        {
            /* Yes, bad */
            r->isBad = true;
            return false;
        }
        _SSFHTTPHdrUTRefTake(r);
    }
    _SSFHTTPHdrUTRefTake(r);
    return (r->isBad == false);
}

/* --------------------------------------------------------------------------------------------- */
/* Reference decode of body (RFC 9112 7.1, 7.1.1, 7.1.2, 7.1.3); returns the verdict and data.   */
/* --------------------------------------------------------------------------------------------- */
static SSFHTTPHdrChunk_t _SSFHTTPHdrUTChunkedRef(const uint8_t *body, size_t bodyLen,
                                                 uint8_t *dataOut, size_t dataSize,
                                                 size_t *dataLenOut, size_t *usedOut)
{
    SSFHTTPHdrUTRef_t r;
    int n;

    SSF_REQUIRE(body != NULL);
    SSF_REQUIRE(dataOut != NULL);
    SSF_REQUIRE(dataLenOut != NULL);
    SSF_REQUIRE(usedOut != NULL);

    memset(&r, 0, sizeof(r));
    r.b = body;
    r.len = bodyLen;
    *dataLenOut = 0;
    *usedOut = 0;

    while (true)
    {
        uint64_t size = 0;
        size_t sig = 0;
        size_t take;

        /* chunk-size, with at most 16 significant hex digits */
        r.isLine = true;
        r.lineLen = 0;
        /* No hex digit first? */
        if (_SSFHTTPHdrUTIn(_SSFHTTPHdrUTRefPeek(&r), SSF_HTTPHDR_UT_HEX) == false)
        {
            /* Yes, bad unless out of input */
            if (r.isMore == false) r.isBad = true;
            goto end;
        }
        while (_SSFHTTPHdrUTIn(n = _SSFHTTPHdrUTRefPeek(&r), SSF_HTTPHDR_UT_HEX))
        {
            static const char hex[] = SSF_HTTPHDR_UT_HEX;   /* One object for the subtraction */
            uint64_t d = (uint64_t)(strchr(hex, n) - hex);

            if (d >= 16u) d -= 6u;
            if ((sig > 0u) || (d != 0u)) sig++;
            if (sig > 16u) { r.isBad = true; goto end; }
            size = (size << 4) | d;
            _SSFHTTPHdrUTRefTake(&r);
            if (r.isBad) goto end;
        }

        /* chunk-ext = *( BWS ";" BWS name [ BWS "=" BWS value ] ) */
        while ((n = _SSFHTTPHdrUTRefPeek(&r)) != '\r')
        {
            size_t save;

            if (n < 0) goto end;
            if (_SSFHTTPHdrUTRefBws(&r) == false) goto end;
            if (_SSFHTTPHdrUTRefExpect(&r, ';') == false) goto end;
            if (_SSFHTTPHdrUTRefBws(&r) == false) goto end;
            if (_SSFHTTPHdrUTRefToken(&r) == false) goto end;
            save = r.pos;
            if (_SSFHTTPHdrUTRefBws(&r) == false) goto end;
            /* Does a value follow? */
            if (_SSFHTTPHdrUTRefPeek(&r) == '=')
            {
                /* Yes, a token or a quoted string */
                _SSFHTTPHdrUTRefTake(&r);
                if (_SSFHTTPHdrUTRefBws(&r) == false) goto end;
                n = _SSFHTTPHdrUTRefPeek(&r);
                if (n == '"') { if (_SSFHTTPHdrUTRefQuoted(&r) == false) goto end; }
                else if (_SSFHTTPHdrUTRefToken(&r) == false) goto end;
            }
            else
            {
                /* No value: the BWS belongs to the next ";" (a byte count is unchanged) */
                r.lineLen -= (r.pos - save);
                r.pos = save;
            }
        }
        /* The size line's limit counts the bytes before its CRLF */
        if (_SSFHTTPHdrUTRefExpect(&r, '\r') == false) goto end;
        r.isLine = false;
        if (_SSFHTTPHdrUTRefExpect(&r, '\n') == false) goto end;
        if (size == 0u) break;

        /* chunk-data and its CRLF */
        take = r.len - r.pos;
        if ((uint64_t)take > size) take = (size_t)size;
        SSF_ASSERT((*dataLenOut + take) <= dataSize);
        memcpy(&dataOut[*dataLenOut], &r.b[r.pos], take);
        *dataLenOut += take;
        r.pos += take;
        if ((uint64_t)take < size) { r.isMore = true; goto end; }
        if ((_SSFHTTPHdrUTRefExpect(&r, '\r') == false) ||
            (_SSFHTTPHdrUTRefExpect(&r, '\n') == false))
        { goto end; }
    }

    /* trailer-section = *( field-line CRLF ), then the final CRLF */
    while ((n = _SSFHTTPHdrUTRefPeek(&r)) != '\r')
    {
        if (n < 0) goto end;
        r.isTrailer = true;
        if (_SSFHTTPHdrUTRefToken(&r) == false) goto end;
        if (_SSFHTTPHdrUTRefExpect(&r, ':') == false) goto end;
        while (_SSFHTTPHdrUTIsValue(n = _SSFHTTPHdrUTRefPeek(&r)))
        {
            _SSFHTTPHdrUTRefTake(&r);
            if (r.isBad) goto end;
        }
        if ((_SSFHTTPHdrUTRefExpect(&r, '\r') == false) ||
            (_SSFHTTPHdrUTRefExpect(&r, '\n') == false))
        { goto end; }
        r.isTrailer = false;
    }
    if ((_SSFHTTPHdrUTRefExpect(&r, '\r') == false) || (_SSFHTTPHdrUTRefExpect(&r, '\n') == false))
    { goto end; }
    *usedOut = r.pos;
    return SSF_HTTP_HDR_CHUNK_DONE;

end:
    if (r.isBad) return SSF_HTTP_HDR_CHUNK_MALFORMED;
    *usedOut = bodyLen;
    return SSF_HTTP_HDR_CHUNK_MORE;
}

/* --------------------------------------------------------------------------------------------- */
/* Checks one chunked vector at every two-way split and every piece size.                        */
/* --------------------------------------------------------------------------------------------- */
static void _SSFHTTPHdrUTChunkedVector(const SSFHTTPHdrUTChunkVec_t *v)
{
    static uint8_t data[512];
    size_t dataLen;
    size_t used;
    size_t n;

    SSF_REQUIRE(v != NULL);
    SSF_REQUIRE(v->bodyLen > 0u);

    /* The reference decoder agrees with the hand-written expectation */
    SSF_ASSERT(_SSFHTTPHdrUTChunkedRef(v->body, v->bodyLen, data, sizeof(data), &dataLen,
                                       &used) == v->verdict);
    SSF_ASSERT((dataLen == v->dataLen) && (memcmp(data, v->data, dataLen) == 0));
    if (v->verdict == SSF_HTTP_HDR_CHUNK_DONE) SSF_ASSERT(used == v->used);

    for (n = 1; n <= v->bodyLen; n++)
    {
        uint32_t form;

        /* form 0: first piece of n, then the rest; form 1: pieces of n */
        for (form = 0; form < 2u; form++)
        {
            SSFHTTPHdrChunk_t r = (form == 0u) ?
                _SSFHTTPHdrUTChunkedRunCut(v->body, v->bodyLen, n, v->bodyLen, data,
                                           sizeof(data), &dataLen, &used) :
                _SSFHTTPHdrUTChunkedRun(v->body, v->bodyLen, n, data, sizeof(data), &dataLen,
                                        &used);

            SSF_ASSERT(r == v->verdict);
            SSF_ASSERT((dataLen == v->dataLen) && (memcmp(data, v->data, dataLen) == 0));
            if (r == SSF_HTTP_HDR_CHUNK_DONE) SSF_ASSERT(used == v->used);
            if (r == SSF_HTTP_HDR_CHUNK_MORE) SSF_ASSERT(used == v->bodyLen);
        }
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Checks SSFHTTPHdrChunkedInit() and SSFHTTPHdrChunkedDecode() (RFC 9112 7.1).                  */
/* --------------------------------------------------------------------------------------------- */
static void _SSFHTTPHdrUTChunked(void)
{
    SSFHTTPHdrChunked_t dec;
    uint8_t data[64];
    const uint8_t *span;
    size_t spanLen;
    size_t used;
    size_t dataLen;

    /* DBC */
    SSF_ASSERT_TEST(SSFHTTPHdrChunkedInit(NULL));
    memset(&dec, 0, sizeof(dec));
    SSF_ASSERT_TEST((void)SSFHTTPHdrChunkedDecode(&dec, data, 1u, &used, &span, &spanLen));
    SSFHTTPHdrChunkedInit(&dec);
    SSF_ASSERT_TEST((void)SSFHTTPHdrChunkedDecode(NULL, data, 1u, &used, &span, &spanLen));
    SSF_ASSERT_TEST((void)SSFHTTPHdrChunkedDecode(&dec, NULL, 1u, &used, &span, &spanLen));
    SSF_ASSERT_TEST((void)SSFHTTPHdrChunkedDecode(&dec, data, 1u, NULL, &span, &spanLen));
    SSF_ASSERT_TEST((void)SSFHTTPHdrChunkedDecode(&dec, data, 1u, &used, NULL, &spanLen));
    SSF_ASSERT_TEST((void)SSFHTTPHdrChunkedDecode(&dec, data, 1u, &used, &span, NULL));

    /* No input is legal and consumes nothing */
    SSF_ASSERT(SSFHTTPHdrChunkedDecode(&dec, NULL, 0u, &used, &span, &spanLen) ==
               SSF_HTTP_HDR_CHUNK_MORE);
    SSF_ASSERT((used == 0u) && (span == NULL) && (spanLen == 0u));

    /* RFC 9112 7.1: an empty body is the last chunk and the final CRLF; 1*("0") */
    SSF_ASSERT(_SSFHTTPHdrUTChunkedRun(SSF_HTTPHDR_UT_CSTR("0\r\n\r\n"), 64u, data, sizeof(data),
                                       &dataLen, &used) == SSF_HTTP_HDR_CHUNK_DONE);
    SSF_ASSERT((dataLen == 0u) && (used == 5u));
    SSF_ASSERT(_SSFHTTPHdrUTChunkedRun(SSF_HTTPHDR_UT_CSTR("000\r\n\r\n"), 64u, data,
                                       sizeof(data), &dataLen, &used) ==
               ((SSF_HTTP_CONFIG_MAX_CHUNK_LINE >= 3u) ? SSF_HTTP_HDR_CHUNK_DONE :
                                                         SSF_HTTP_HDR_CHUNK_MALFORMED));
    SSF_ASSERT((SSF_HTTP_CONFIG_MAX_CHUNK_LINE < 3u) || ((dataLen == 0u) && (used == 7u)));

    /* Do the limits allow the vectors? */
    if (SSF_HTTPHDR_UT_HAS_CHUNK_LIMITS)
    {
        /* Yes, every vector, at every split */
        size_t i;

        for (i = 0; i < (sizeof(_utChunkVecs) / sizeof(_utChunkVecs[0])); i++)
        {
            _SSFHTTPHdrUTChunkedVector(&_utChunkVecs[i]);
        }
    }

    /* SSF_HTTP_CONFIG_MAX_CHUNK_LINE bytes of size line, counting leading zeros and extensions */
    {
        static uint8_t body[SSF_HTTP_CONFIG_MAX_CHUNK_LINE + 32u];
        uint32_t form;

        /* form 0: zeros then "1"; form 1: "1;" then an extension name, valid from 3 bytes */
        for (form = 0; form < ((SSF_HTTP_CONFIG_MAX_CHUNK_LINE >= 3u) ? 2u : 1u); form++)
        {
            size_t n = 0;
            size_t lineLen;

            for (lineLen = SSF_HTTP_CONFIG_MAX_CHUNK_LINE;
                 lineLen <= (SSF_HTTP_CONFIG_MAX_CHUNK_LINE + 1u); lineLen++)
            {
                size_t k;

                n = 0;
                /* Leading zeros? */
                if (form == 0u)
                {
                    /* Yes */
                    for (k = 1; k < lineLen; k++) body[n++] = '0';
                    body[n++] = '1';
                }
                else
                {
                    /* No */
                    body[n++] = '1';
                    body[n++] = ';';
                    for (k = 2; k < lineLen; k++) body[n++] = 'e';
                }
                memcpy(&body[n], "\r\nx\r\n0\r\n\r\n", 10u);
                n += 10u;
                SSF_ASSERT(_SSFHTTPHdrUTChunkedRun(body, n, n, data, sizeof(data), &dataLen,
                                                   &used) ==
                           ((lineLen <= SSF_HTTP_CONFIG_MAX_CHUNK_LINE) ?
                            SSF_HTTP_HDR_CHUNK_DONE : SSF_HTTP_HDR_CHUNK_MALFORMED));
                SSF_ASSERT(_SSFHTTPHdrUTChunkedRun(body, n, 1u, data, sizeof(data), &dataLen,
                                                   &used) ==
                           ((lineLen <= SSF_HTTP_CONFIG_MAX_CHUNK_LINE) ?
                            SSF_HTTP_HDR_CHUNK_DONE : SSF_HTTP_HDR_CHUNK_MALFORMED));
                SSF_ASSERT(_SSFHTTPHdrUTChunkedRef(body, n, data, sizeof(data), &dataLen,
                                                   &used) ==
                           ((lineLen <= SSF_HTTP_CONFIG_MAX_CHUNK_LINE) ?
                            SSF_HTTP_HDR_CHUNK_DONE : SSF_HTTP_HDR_CHUNK_MALFORMED));
            }
        }
    }

    /* SSF_HTTP_CONFIG_MAX_TRAILER_SIZE bytes of trailer field lines, CRLFs included */
    {
        static uint8_t body[SSF_HTTP_CONFIG_MAX_TRAILER_SIZE + 32u];
        size_t trailerLen;

        for (trailerLen = SSF_HTTP_CONFIG_MAX_TRAILER_SIZE;
             trailerLen <= (SSF_HTTP_CONFIG_MAX_TRAILER_SIZE + 1u); trailerLen++)
        {
            size_t n = 0;
            size_t k;
            SSFHTTPHdrChunk_t expected = (trailerLen <= SSF_HTTP_CONFIG_MAX_TRAILER_SIZE) ?
                                         SSF_HTTP_HDR_CHUNK_DONE : SSF_HTTP_HDR_CHUNK_MALFORMED;

            /* "0" CRLF, one trailer line "A:vvv" CRLF of trailerLen bytes, the final CRLF */
            if (trailerLen < 5u) continue;
            memcpy(body, "0\r\nA:", 5u);
            n = 5u;
            for (k = 0; k < (trailerLen - 4u); k++) body[n++] = 'v';
            memcpy(&body[n], "\r\n\r\n", 4u);
            n += 4u;
            SSF_ASSERT(_SSFHTTPHdrUTChunkedRun(body, n, n, data, sizeof(data), &dataLen,
                                               &used) == expected);
            SSF_ASSERT(_SSFHTTPHdrUTChunkedRun(body, n, 1u, data, sizeof(data), &dataLen,
                                               &used) == expected);
            SSF_ASSERT(_SSFHTTPHdrUTChunkedRef(body, n, data, sizeof(data), &dataLen,
                                               &used) == expected);
        }
    }

    /* Every byte value at each grammar position, against the reference decoder */
    {
        static const char *tmpl[] =
        {
            "X\r\nab\r\n0\r\n\r\n", "1X\r\na\r\n0\r\n\r\n", "1 X\r\na\r\n0\r\n\r\n",
            "1;X\r\na\r\n0\r\n\r\n", "1;aX\r\na\r\n0\r\n\r\n", "1;a X\r\na\r\n0\r\n\r\n",
            "1;a=X\r\na\r\n0\r\n\r\n", "1;a=bX\r\na\r\n0\r\n\r\n",
            "1;a=\"X\"\r\na\r\n0\r\n\r\n", "1;a=\"\\X\"\r\na\r\n0\r\n\r\n",
            "1;a=\"b\"X\r\na\r\n0\r\n\r\n", "1\rX\na\r\n0\r\n\r\n", "1\r\nX\r\n0\r\n\r\n",
            "1\r\naX\n0\r\n\r\n", "1\r\na\rX0\r\n\r\n", "0\r\nX: b\r\n\r\n",
            "0\r\nAX: b\r\n\r\n", "0\r\nA:X\r\n\r\n", "0\r\nA:b\rX\r\n", "0\r\n\rX",
            "0\r\nA:b\r\nX\r\n",
        };
        uint8_t body[32];
        uint8_t refData[32];
        size_t refLen;
        size_t refUsed;
        size_t t;
        uint32_t c;

        for (t = 0; t < (sizeof(tmpl) / sizeof(tmpl[0])); t++)
        {
            size_t len = strlen(tmpl[t]);
            size_t x = (size_t)(strchr(tmpl[t], 'X') - tmpl[t]);

            SSF_ASSERT(len <= sizeof(body));
            for (c = 0; c < 256u; c++)
            {
                SSFHTTPHdrChunk_t expected;
                size_t step;

                memcpy(body, tmpl[t], len);
                body[x] = (uint8_t)c;
                expected = _SSFHTTPHdrUTChunkedRef(body, len, refData, sizeof(refData), &refLen,
                                                   &refUsed);
                for (step = 1; step <= len; step += (len - 1u))
                {
                    SSF_ASSERT(_SSFHTTPHdrUTChunkedRun(body, len, step, data, sizeof(data),
                                                       &dataLen, &used) == expected);
                    SSF_ASSERT((dataLen == refLen) && (memcmp(data, refData, dataLen) == 0));
                    if (expected != SSF_HTTP_HDR_CHUNK_MALFORMED) SSF_ASSERT(used == refUsed);
                }
            }
        }
    }

    /* DONE and MALFORMED are sticky and consume nothing more */
    SSFHTTPHdrChunkedInit(&dec);
    SSF_ASSERT(SSFHTTPHdrChunkedDecode(&dec, SSF_HTTPHDR_UT_CSTR("0\r\n\r\n0\r\n"), &used,
                                       &span, &spanLen) == SSF_HTTP_HDR_CHUNK_DONE);
    SSF_ASSERT(used == 5u);
    SSF_ASSERT(SSFHTTPHdrChunkedDecode(&dec, SSF_HTTPHDR_UT_CSTR("0\r\n\r\n"), &used, &span,
                                       &spanLen) == SSF_HTTP_HDR_CHUNK_DONE);
    SSF_ASSERT((used == 0u) && (span == NULL) && (spanLen == 0u));
    SSFHTTPHdrChunkedInit(&dec);
    SSF_ASSERT(SSFHTTPHdrChunkedDecode(&dec, SSF_HTTPHDR_UT_CSTR("1\r\nx\r\nz"), &used, &span,
                                       &spanLen) == SSF_HTTP_HDR_CHUNK_MORE);
    SSF_ASSERT(SSFHTTPHdrChunkedDecode(&dec, SSF_HTTPHDR_UT_CSTR("\r\nz"), &used, &span,
                                       &spanLen) == SSF_HTTP_HDR_CHUNK_MALFORMED);
    SSF_ASSERT(SSFHTTPHdrChunkedDecode(&dec, SSF_HTTPHDR_UT_CSTR("0\r\n\r\n"), &used, &span,
                                       &spanLen) == SSF_HTTP_HDR_CHUNK_MALFORMED);
    SSF_ASSERT((used == 0u) && (span == NULL) && (spanLen == 0u));
    SSFHTTPHdrChunkedInit(&dec);
    SSF_ASSERT(SSFHTTPHdrChunkedDecode(&dec, NULL, 0u, &used, &span, &spanLen) ==
               SSF_HTTP_HDR_CHUNK_MORE);
}

/* --------------------------------------------------------------------------------------------- */
/* Checks SSFHTTPHdrChunkBegin(), SSFHTTPHdrChunkEnd() and SSFHTTPHdrChunkLast().                */
/* --------------------------------------------------------------------------------------------- */
static void _SSFHTTPHdrUTChunkEncode(void)
{
    uint8_t buf[64];
    size_t len;

    /* DBC */
    len = 0;
    SSF_ASSERT_TEST((void)SSFHTTPHdrChunkBegin(NULL, sizeof(buf), &len, 1u));
    SSF_ASSERT_TEST((void)SSFHTTPHdrChunkBegin(buf, sizeof(buf), NULL, 1u));
    SSF_ASSERT_TEST((void)SSFHTTPHdrChunkBegin(buf, sizeof(buf), &len, 0u));
    SSF_ASSERT_TEST((void)SSFHTTPHdrChunkEnd(NULL, sizeof(buf), &len));
    SSF_ASSERT_TEST((void)SSFHTTPHdrChunkEnd(buf, sizeof(buf), NULL));
    SSF_ASSERT_TEST((void)SSFHTTPHdrChunkLast(NULL, sizeof(buf), &len));
    SSF_ASSERT_TEST((void)SSFHTTPHdrChunkLast(buf, sizeof(buf), NULL));
    len = sizeof(buf) + 1u;
    SSF_ASSERT_TEST((void)SSFHTTPHdrChunkBegin(buf, sizeof(buf), &len, 1u));
    SSF_ASSERT_TEST((void)SSFHTTPHdrChunkEnd(buf, sizeof(buf), &len));
    SSF_ASSERT_TEST((void)SSFHTTPHdrChunkLast(buf, sizeof(buf), &len));

    /* chunk-size as whole bytes of hex, upper case (RFC 9112 7.1: 1*HEXDIG) */
    len = 0;
    SSF_ASSERT(SSFHTTPHdrChunkBegin(buf, sizeof(buf), &len, 0x1Cu));
    SSF_ASSERT((len == 4u) && (memcmp(buf, "1C\r\n", 4u) == 0));

    /* Exact bytes at every byte-width boundary, formatted independently with snprintf */
    {
        uint64_t lens[7u + (3u * 63u)];
        size_t count = 0;
        size_t i;
        uint32_t k;

        lens[count++] = 1u;
        lens[count++] = 9u;
        lens[count++] = 0xAu;
        lens[count++] = 0xFu;
        lens[count++] = 0xFFFu;
        lens[count++] = 0x1000u;
        lens[count++] = 18446744073709551615ull;
        for (k = 1; k < 64u; k++)
        {
            lens[count++] = (uint64_t)1u << k;
            lens[count++] = ((uint64_t)1u << k) - 1u;
            lens[count++] = ((uint64_t)1u << k) + 1u;
        }
        SSF_ASSERT(count == (sizeof(lens) / sizeof(lens[0])));
        for (i = 0; i < count; i++)
        {
            char expected[32];
            int width = 2;

            while ((width < 16) && ((lens[i] >> (4 * width)) != 0u)) width += 2;
            (void)snprintf(expected, sizeof(expected), "%0*llX\r\n", width,
                           (unsigned long long)lens[i]);
            len = 0;
            SSF_ASSERT(SSFHTTPHdrChunkBegin(buf, sizeof(buf), &len, lens[i]));
            SSF_ASSERT((len == strlen(expected)) && (memcmp(buf, expected, len) == 0));
            SSF_ASSERT(len <= SSF_HTTP_HDR_CHUNK_BEGIN_MAX_LEN);
        }
        len = 0;
        SSF_ASSERT(SSFHTTPHdrChunkBegin(buf, sizeof(buf), &len, 18446744073709551615ull));
        SSF_ASSERT(len == SSF_HTTP_HDR_CHUNK_BEGIN_MAX_LEN);
    }

    /* The CRLF after data, and the last chunk with the empty trailer section */
    len = 0;
    SSF_ASSERT(SSFHTTPHdrChunkEnd(buf, sizeof(buf), &len));
    SSF_ASSERT(SSFHTTPHdrChunkLast(buf, sizeof(buf), &len));
    SSF_ASSERT((len == 7u) && (memcmp(buf, "\r\n0\r\n\r\n", 7u) == 0));

    /* Exactly enough room, and one byte short: false with the length and buffer unchanged */
    {
        static const uint64_t fitLens[] = { 1u, 0x100u, 0x10000u, 18446744073709551615ull };
        size_t off;

        for (off = 0; off <= 7u; off += 7u)
        {
            size_t f;
            uint32_t fn;

            for (fn = 0; fn < (2u + (sizeof(fitLens) / sizeof(fitLens[0]))); fn++)
            {
                uint8_t canary[64];
                size_t need;
                bool ok;

                if (fn == 0u) need = 2u;
                else if (fn == 1u) need = 5u;
                else
                {
                    /* No */
                    len = 0;
                    SSF_ASSERT(SSFHTTPHdrChunkBegin(buf, sizeof(buf), &len, fitLens[fn - 2u]));
                    need = len;
                }
                for (f = 0; f < 2u; f++)
                {
                    size_t size = off + need - f;

                    memset(buf, SSF_HTTPHDR_UT_CANARY, sizeof(buf));
                    memcpy(canary, buf, sizeof(canary));
                    len = off;
                    if (fn == 0u) ok = SSFHTTPHdrChunkEnd(buf, size, &len);
                    else if (fn == 1u) ok = SSFHTTPHdrChunkLast(buf, size, &len);
                    else ok = SSFHTTPHdrChunkBegin(buf, size, &len, fitLens[fn - 2u]);
                    SSF_ASSERT(ok == (f == 0u));
                    if (ok) SSF_ASSERT(len == (off + need));
                    else SSF_ASSERT((len == off) && (memcmp(buf, canary, sizeof(buf)) == 0));
                }
            }
        }
    }

    /* The MDN and Wikipedia example bodies, re-encoded chunk by chunk, exact bytes */
    {
        static const char mdn[] = "07\r\nWelcome\r\n1C\r\nto Mozilla Developer Network\r\n"
                                  "0\r\n\r\n";
        static const char wiki[] = "04\r\nWiki\r\n07\r\npedia i\r\n0B\r\nn \r\nchunks.\r\n"
                                   "0\r\n\r\n";
        static const char *mdnChunks[] = { "Welcome", "to Mozilla Developer Network" };
        static const char *wikiChunks[] = { "Wiki", "pedia i", "n \r\nchunks." };
        uint8_t out[128];
        uint32_t ex;

        for (ex = 0; ex < 2u; ex++)
        {
            const char **chunks = (ex == 0u) ? mdnChunks : wikiChunks;
            size_t chunkCount = (ex == 0u) ? 2u : 3u;
            const char *expected = (ex == 0u) ? mdn : wiki;
            size_t c;

            len = 0;
            for (c = 0; c < chunkCount; c++)
            {
                size_t cl = strlen(chunks[c]);

                SSF_ASSERT(SSFHTTPHdrChunkBegin(out, sizeof(out), &len, cl));
                memcpy(&out[len], chunks[c], cl);
                len += cl;
                SSF_ASSERT(SSFHTTPHdrChunkEnd(out, sizeof(out), &len));
            }
            SSF_ASSERT(SSFHTTPHdrChunkLast(out, sizeof(out), &len));
            SSF_ASSERT((len == strlen(expected)) && (memcmp(out, expected, len) == 0));
        }
    }

    /* Round trips: chunked, encoded, decoded by both; does the line limit take every digit? */
    if (SSF_HTTP_CONFIG_MAX_CHUNK_LINE >= SSF_HTTP_HDR_CHUNK_SIZE_MAX_DIGITS)
    {
        /* Yes */
        static uint8_t content[300];
        static uint8_t enc[4096];
        static uint8_t dec[400];
        static const size_t patterns[] = { 1u, 2u, 7u, 64u, 299u, 300u, 0u };
        size_t contentLen;
        size_t p;
        size_t i;

        for (i = 0; i < sizeof(content); i++) content[i] = (uint8_t)((i * 31u) + 7u);
        for (contentLen = 0; contentLen <= sizeof(content); contentLen += 13u)
        {
            for (p = 0; p < (sizeof(patterns) / sizeof(patterns[0])); p++)
            {
                size_t pos = 0;
                size_t piece = 1;
                size_t encLen = 0;
                size_t decLen;
                size_t used;
                size_t step;

                /* Pattern 0 cuts uneven pieces of 1, 2, 3, ... bytes */
                while (pos < contentLen)
                {
                    size_t cl = (patterns[p] != 0u) ? patterns[p] : piece++;

                    if (cl > (contentLen - pos)) cl = contentLen - pos;
                    SSF_ASSERT(SSFHTTPHdrChunkBegin(enc, sizeof(enc), &encLen, cl));
                    memcpy(&enc[encLen], &content[pos], cl);
                    encLen += cl;
                    SSF_ASSERT(SSFHTTPHdrChunkEnd(enc, sizeof(enc), &encLen));
                    pos += cl;
                }
                SSF_ASSERT(SSFHTTPHdrChunkLast(enc, sizeof(enc), &encLen));
                memcpy(&enc[encLen], "HTTP/1.1", 8u);
                for (step = 1; step <= (encLen + 8u); step += (encLen + 7u))
                {
                    SSF_ASSERT(_SSFHTTPHdrUTChunkedRun(enc, encLen + 8u, step, dec, sizeof(dec),
                                                       &decLen, &used) ==
                               SSF_HTTP_HDR_CHUNK_DONE);
                    SSF_ASSERT((used == encLen) && (decLen == contentLen));
                    SSF_ASSERT((contentLen == 0u) || (memcmp(dec, content, contentLen) == 0));
                }
                SSF_ASSERT(_SSFHTTPHdrUTChunkedRef(enc, encLen + 8u, dec, sizeof(dec), &decLen,
                                                   &used) == SSF_HTTP_HDR_CHUNK_DONE);
                SSF_ASSERT((used == encLen) && (decLen == contentLen));
                SSF_ASSERT((contentLen == 0u) || (memcmp(dec, content, contentLen) == 0));
            }
        }
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Checks SSFHTTPHdrFieldHasToken() on the list shapes the shared element walk handles.          */
/* --------------------------------------------------------------------------------------------- */
static void _SSFHTTPHdrUTListShapes(void)
{
    const uint8_t *b = _utBig;

    SSF_ASSERT(_SSFHTTPHdrUTCLHead("A: x,\r\nB: ,x\r\nC: ,,x,,\r\nD: \t,\tx\t,\t\r\nE: ,\r\n"
                                   "F: x y , z\r\nG:\r\n") == SSF_HTTP_HDR_COMPLETE);
    SSF_ASSERT(SSFHTTPHdrFieldHasToken(b, &_utResp, "a", "x"));
    SSF_ASSERT(SSFHTTPHdrFieldHasToken(b, &_utResp, "b", "x"));
    SSF_ASSERT(SSFHTTPHdrFieldHasToken(b, &_utResp, "c", "x"));
    SSF_ASSERT(SSFHTTPHdrFieldHasToken(b, &_utResp, "d", "x"));
    SSF_ASSERT(SSFHTTPHdrFieldHasToken(b, &_utResp, "e", "x") == false);
    SSF_ASSERT(SSFHTTPHdrFieldHasToken(b, &_utResp, "f", "x y"));
    SSF_ASSERT(SSFHTTPHdrFieldHasToken(b, &_utResp, "f", "z"));
    SSF_ASSERT(SSFHTTPHdrFieldHasToken(b, &_utResp, "f", "x") == false);
    SSF_ASSERT(SSFHTTPHdrFieldHasToken(b, &_utResp, "g", "x") == false);

    /* Commas inside a quoted-string, escaped quotes, and an unterminated quote */
    SSF_ASSERT(_SSFHTTPHdrUTCLHead("A: \"x,y\", z\r\nB: \"a\\\",b\", c\r\nC: \"a,b\r\n"
                                   "D: \"a\\\r\n") == SSF_HTTP_HDR_COMPLETE);
    SSF_ASSERT(SSFHTTPHdrFieldHasToken(b, &_utResp, "a", "\"x,y\""));
    SSF_ASSERT(SSFHTTPHdrFieldHasToken(b, &_utResp, "a", "z"));
    SSF_ASSERT(SSFHTTPHdrFieldHasToken(b, &_utResp, "a", "y\"") == false);
    SSF_ASSERT(SSFHTTPHdrFieldHasToken(b, &_utResp, "b", "\"a\\\",b\""));
    SSF_ASSERT(SSFHTTPHdrFieldHasToken(b, &_utResp, "b", "c"));
    SSF_ASSERT(SSFHTTPHdrFieldHasToken(b, &_utResp, "b", "b\"") == false);
    SSF_ASSERT(SSFHTTPHdrFieldHasToken(b, &_utResp, "c", "\"a,b"));
    SSF_ASSERT(SSFHTTPHdrFieldHasToken(b, &_utResp, "c", "b") == false);
    SSF_ASSERT(SSFHTTPHdrFieldHasToken(b, &_utResp, "d", "\"a\\"));
}

static SSFHTTPHdrRequest_t _utReq;

/* --------------------------------------------------------------------------------------------- */
/* Parses request textStr, returning the result.                                                 */
/* --------------------------------------------------------------------------------------------- */
static SSFHTTPHdrParse_t _SSFHTTPHdrUTReq(const char *textStr)
{
    SSF_REQUIRE(textStr != NULL);

    return SSFHTTPHdrParseRequest((const uint8_t *)textStr, strlen(textStr), &_utReq);
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if textStr parses MALFORMED with error err.                                      */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFHTTPHdrUTReqBad(const char *textStr, SSFHTTPHdrReqError_t err)
{
    SSF_REQUIRE(textStr != NULL);

    return ((_SSFHTTPHdrUTReq(textStr) == SSF_HTTP_HDR_MALFORMED) && (_utReq.error == err));
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if buf[off..off+len) equals textStr.                                             */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFHTTPHdrUTSpanIs(const char *buf, uint16_t off, uint16_t len, const char *textStr)
{
    SSF_REQUIRE(buf != NULL);
    SSF_REQUIRE(textStr != NULL);

    return ((len == strlen(textStr)) && (memcmp(&buf[off], textStr, len) == 0));
}

/* --------------------------------------------------------------------------------------------- */
/* Tests the request head parser.                                                                */
/* --------------------------------------------------------------------------------------------- */
static void _SSFHTTPHdrUTParseRequest(void)
{
    static const char get[] = "GET /a/b?c=1 HTTP/1.1\r\nHost: x.example\r\n\r\n";
    static const char lead[] = "\r\n\r\nPOST * HTTP/1.0\r\n\r\n";
    size_t i;
    size_t n;

    /* A complete head */
    SSF_ASSERT(_SSFHTTPHdrUTReq(get) == SSF_HTTP_HDR_COMPLETE);
    SSF_ASSERT(_utReq.error == SSF_HTTP_HDR_REQ_ERR_NONE);
    SSF_ASSERT(_utReq.headLen == (sizeof(get) - 1u));
    SSF_ASSERT(_utReq.lineOff == 0);
    SSF_ASSERT(_utReq.lineLen == 21u);
    SSF_ASSERT(_SSFHTTPHdrUTSpanIs(get, _utReq.methodOff, _utReq.methodLen, "GET"));
    SSF_ASSERT(_SSFHTTPHdrUTSpanIs(get, _utReq.targetOff, _utReq.targetLen, "/a/b?c=1"));
    SSF_ASSERT((_utReq.versionMajor == 1u) && (_utReq.versionMinor == 1u));
    SSF_ASSERT(_utReq.fieldCount == 1u);
    SSF_ASSERT(_SSFHTTPHdrUTSpanIs(get, _utReq.fields[0].nameOff, _utReq.fields[0].nameLen,
                                   "Host"));
    SSF_ASSERT(_SSFHTTPHdrUTSpanIs(get, _utReq.fields[0].valueOff, _utReq.fields[0].valueLen,
                                   "x.example"));

    /* Bytes after the head (a body or the next request) are not part of it */
    {
        char more[sizeof(get) + 8u];

        memcpy(more, get, sizeof(get) - 1u);
        memcpy(&more[sizeof(get) - 1u], "GET / HT", 9u);
        SSF_ASSERT(_SSFHTTPHdrUTReq(more) == SSF_HTTP_HDR_COMPLETE);
        SSF_ASSERT(_utReq.headLen == (sizeof(get) - 1u));
    }

    /* Every proper prefix is INCOMPLETE; lineLen is set once the request line has ended */
    for (n = 0; n < (sizeof(get) - 1u); n++)
    {
        SSF_ASSERT(SSFHTTPHdrParseRequest((const uint8_t *)get, n, &_utReq) ==
                   SSF_HTTP_HDR_INCOMPLETE);
        SSF_ASSERT(_utReq.lineLen == ((n >= 23u) ? 21u : 0u));
    }

    /* Empty lines before the request line are skipped (RFC 9112 2.2) */
    SSF_ASSERT(_SSFHTTPHdrUTReq(lead) == SSF_HTTP_HDR_COMPLETE);
    SSF_ASSERT(_utReq.lineOff == 4u);
    SSF_ASSERT(_SSFHTTPHdrUTSpanIs(lead, _utReq.methodOff, _utReq.methodLen, "POST"));
    SSF_ASSERT(_SSFHTTPHdrUTSpanIs(lead, _utReq.targetOff, _utReq.targetLen, "*"));
    SSF_ASSERT((_utReq.versionMajor == 1u) && (_utReq.versionMinor == 0u));
    SSF_ASSERT(_utReq.fieldCount == 0);
    SSF_ASSERT(_utReq.headLen == (sizeof(lead) - 1u));
    SSF_ASSERT(_SSFHTTPHdrUTReq("\r\n") == SSF_HTTP_HDR_INCOMPLETE);
    SSF_ASSERT(_SSFHTTPHdrUTReq("") == SSF_HTTP_HDR_INCOMPLETE);
    SSF_ASSERT(_SSFHTTPHdrUTReqBad("\nGET / HTTP/1.1\r\n\r\n", SSF_HTTP_HDR_REQ_ERR_LINE));
    SSF_ASSERT(_SSFHTTPHdrUTReqBad("\r\rGET / HTTP/1.1\r\n\r\n", SSF_HTTP_HDR_REQ_ERR_LINE));

    /* Target forms (RFC 9112 3.2) and characters browsers leave unescaped in a query */
    SSF_ASSERT(_SSFHTTPHdrUTReq("GET http://h.example:8080/p?q HTTP/1.1\r\n\r\n") ==
               SSF_HTTP_HDR_COMPLETE);
    SSF_ASSERT(_SSFHTTPHdrUTReq("CONNECT h.example:443 HTTP/1.1\r\n\r\n") ==
               SSF_HTTP_HDR_COMPLETE);
    SSF_ASSERT(_SSFHTTPHdrUTReq("GET /p?a={1}|^`\"<>\\ HTTP/1.1\r\n\r\n") ==
               SSF_HTTP_HDR_COMPLETE);
    SSF_ASSERT(_SSFHTTPHdrUTReq("get / HTTP/1.1\r\n\r\n") == SSF_HTTP_HDR_COMPLETE);
    SSF_ASSERT(_SSFHTTPHdrUTReq("M-SEARCH * HTTP/1.1\r\n\r\n") == SSF_HTTP_HDR_COMPLETE);

    /* A syntactically valid version other than 1.x is left to the caller (505) */
    SSF_ASSERT(_SSFHTTPHdrUTReq("GET / HTTP/2.0\r\n\r\n") == SSF_HTTP_HDR_COMPLETE);
    SSF_ASSERT((_utReq.versionMajor == 2u) && (_utReq.versionMinor == 0u));

    /* Malformed request lines (RFC 9112 3) */
    SSF_ASSERT(_SSFHTTPHdrUTReqBad(" GET / HTTP/1.1\r\n\r\n", SSF_HTTP_HDR_REQ_ERR_LINE));
    SSF_ASSERT(_SSFHTTPHdrUTReqBad("GET  / HTTP/1.1\r\n\r\n", SSF_HTTP_HDR_REQ_ERR_LINE));
    SSF_ASSERT(_SSFHTTPHdrUTReqBad("GET /  HTTP/1.1\r\n\r\n", SSF_HTTP_HDR_REQ_ERR_LINE));
    SSF_ASSERT(_SSFHTTPHdrUTReqBad("GET / HTTP/1.1 \r\n\r\n", SSF_HTTP_HDR_REQ_ERR_LINE));
    SSF_ASSERT(_SSFHTTPHdrUTReqBad("GET HTTP/1.1\r\n\r\n", SSF_HTTP_HDR_REQ_ERR_LINE));
    SSF_ASSERT(_SSFHTTPHdrUTReqBad("GET /\r\n\r\n", SSF_HTTP_HDR_REQ_ERR_LINE));
    SSF_ASSERT(_SSFHTTPHdrUTReqBad("GET\r\n\r\n", SSF_HTTP_HDR_REQ_ERR_LINE));
    SSF_ASSERT(_SSFHTTPHdrUTReqBad("GET\t/ HTTP/1.1\r\n\r\n", SSF_HTTP_HDR_REQ_ERR_LINE));
    SSF_ASSERT(_SSFHTTPHdrUTReqBad("G@T / HTTP/1.1\r\n\r\n", SSF_HTTP_HDR_REQ_ERR_LINE));
    SSF_ASSERT(_SSFHTTPHdrUTReqBad("GET / http/1.1\r\n\r\n", SSF_HTTP_HDR_REQ_ERR_LINE));
    SSF_ASSERT(_SSFHTTPHdrUTReqBad("GET / HTTP/1.10\r\n\r\n", SSF_HTTP_HDR_REQ_ERR_LINE));
    SSF_ASSERT(_SSFHTTPHdrUTReqBad("GET / HTTP/1\r\n\r\n", SSF_HTTP_HDR_REQ_ERR_LINE));
    SSF_ASSERT(_SSFHTTPHdrUTReqBad("GET / HTTP/a.1\r\n\r\n", SSF_HTTP_HDR_REQ_ERR_LINE));
    SSF_ASSERT(_SSFHTTPHdrUTReqBad("GET / HTTP/1,1\r\n\r\n", SSF_HTTP_HDR_REQ_ERR_LINE));
    SSF_ASSERT(_SSFHTTPHdrUTReqBad("GET / HTTP/1.1\n\r\n", SSF_HTTP_HDR_REQ_ERR_LINE));
    SSF_ASSERT(_SSFHTTPHdrUTReqBad("GET / HTTP/1.1\rx\r\n", SSF_HTTP_HDR_REQ_ERR_LINE));
    SSF_ASSERT(_SSFHTTPHdrUTReqBad("GET / HTTP/1.1\r\n\r\r", SSF_HTTP_HDR_REQ_ERR_FIELD));
    SSF_ASSERT(_SSFHTTPHdrUTReqBad("GET /\x7f HTTP/1.1\r\n\r\n", SSF_HTTP_HDR_REQ_ERR_LINE));
    SSF_ASSERT(_SSFHTTPHdrUTReqBad("GET /\x80 HTTP/1.1\r\n\r\n", SSF_HTTP_HDR_REQ_ERR_LINE));
    SSF_ASSERT(_SSFHTTPHdrUTReqBad("GET /\x01 HTTP/1.1\r\n\r\n", SSF_HTTP_HDR_REQ_ERR_LINE));
    SSF_ASSERT(_SSFHTTPHdrUTReqBad("GET /\r HTTP/1.1\r\n\r\n", SSF_HTTP_HDR_REQ_ERR_LINE));

    /* Every byte other than a tchar or SP ends the method as malformed */
    for (i = 1; i < 256u; i++)
    {
        char text[] = "G?T / HTTP/1.1\r\n\r\n";

        text[1] = (char)i;
        /* Is the byte a tchar? */
        if (_SSFHTTPHdrUTIsTChar((uint32_t)i))
        {
            /* Yes, a longer method */
            SSF_ASSERT(_SSFHTTPHdrUTReq(text) == SSF_HTTP_HDR_COMPLETE);
        }
        /* No, malformed; SP makes a method "G", a target "T", then no version */
        else SSF_ASSERT(_SSFHTTPHdrUTReqBad(text, SSF_HTTP_HDR_REQ_ERR_LINE));
    }

    /* Malformed field lines (RFC 9112 2.2, 5.1, 5.2) */
    SSF_ASSERT(_SSFHTTPHdrUTReqBad("GET / HTTP/1.1\r\nHost : x\r\n\r\n",
                                   SSF_HTTP_HDR_REQ_ERR_FIELD));
    SSF_ASSERT(_SSFHTTPHdrUTReqBad("GET / HTTP/1.1\r\n Host: x\r\n\r\n",
                                   SSF_HTTP_HDR_REQ_ERR_FIELD));
    SSF_ASSERT(_SSFHTTPHdrUTReqBad("GET / HTTP/1.1\r\nA: b\r\n c\r\n\r\n",
                                   SSF_HTTP_HDR_REQ_ERR_FIELD));
    SSF_ASSERT(_SSFHTTPHdrUTReqBad("GET / HTTP/1.1\r\nA: b\n\r\n", SSF_HTTP_HDR_REQ_ERR_FIELD));
    SSF_ASSERT(_SSFHTTPHdrUTReqBad("GET / HTTP/1.1\r\nA: b\x7f\r\n\r\n",
                                   SSF_HTTP_HDR_REQ_ERR_FIELD));
    SSF_ASSERT(_SSFHTTPHdrUTReqBad("GET / HTTP/1.1\r\n: b\r\n\r\n", SSF_HTTP_HDR_REQ_ERR_FIELD));
    SSF_ASSERT(_SSFHTTPHdrUTReqBad("GET / HTTP/1.1\r\nA\r\n\r\n", SSF_HTTP_HDR_REQ_ERR_FIELD));

    /* Field values: OWS trimmed, empty allowed */
    if (SSF_HTTPHDR_UT_HAS_FIELDS)
    {
        SSF_ASSERT(_SSFHTTPHdrUTReq("GET / HTTP/1.1\r\nA:\t b c \t\r\nB:\r\n\r\n") ==
                   SSF_HTTP_HDR_COMPLETE);
        SSF_ASSERT((_utReq.fieldCount == 2u) && (_utReq.fields[0].valueLen == 3u) &&
                   (_utReq.fields[1].valueLen == 0));
    }

    /* Field cap: exactly the cap is accepted, one more is TOO_MANY_FIELDS (431) */
    {
        static char many[64u + ((SSF_HTTP_CONFIG_MAX_FIELDS + 1u) * 6u)];
        size_t pos;
        uint32_t f;

        for (f = 0; f <= SSF_HTTP_CONFIG_MAX_FIELDS; f++)
        {
            pos = (size_t)snprintf(many, sizeof(many), "GET / HTTP/1.1\r\n");
            for (i = 0; i < f; i++) { memcpy(&many[pos], "A: b\r\n", 6u); pos += 6u; }
            memcpy(&many[pos], "\r\n", 3u);
            SSF_ASSERT(_SSFHTTPHdrUTReq(many) == SSF_HTTP_HDR_COMPLETE);
            SSF_ASSERT(_utReq.fieldCount == f);
        }
        pos = (size_t)snprintf(many, sizeof(many), "GET / HTTP/1.1\r\n");
        for (i = 0; i <= SSF_HTTP_CONFIG_MAX_FIELDS; i++)
        { memcpy(&many[pos], "A: b\r\n", 6u); pos += 6u; }
        memcpy(&many[pos], "\r\n", 3u);
        SSF_ASSERT(_SSFHTTPHdrUTReqBad(many, SSF_HTTP_HDR_REQ_ERR_TOO_MANY_FIELDS));
    }

    /* Head size: past SSF_HTTP_HDR_MAX_HEAD_SIZE is TOO_LARGE; lineLen tells 414 from 431 */
    memset(_utBig, 'a', sizeof(_utBig));
    memcpy(_utBig, "GET /", 5u);
    SSF_ASSERT(SSFHTTPHdrParseRequest(_utBig, SSF_HTTP_HDR_MAX_HEAD_SIZE, &_utReq) ==
               SSF_HTTP_HDR_INCOMPLETE);
    SSF_ASSERT(_utReq.lineLen == 0);
    SSF_ASSERT(SSFHTTPHdrParseRequest(_utBig, sizeof(_utBig), &_utReq) ==
               SSF_HTTP_HDR_MALFORMED);
    SSF_ASSERT(_utReq.error == SSF_HTTP_HDR_REQ_ERR_TOO_LARGE);
    SSF_ASSERT(_utReq.lineLen == 0);
    memcpy(_utBig, "GET / HTTP/1.1\r\nA: ", 19u);
    SSF_ASSERT(SSFHTTPHdrParseRequest(_utBig, sizeof(_utBig), &_utReq) ==
               SSF_HTTP_HDR_MALFORMED);
    SSF_ASSERT(_utReq.error == SSF_HTTP_HDR_REQ_ERR_TOO_LARGE);
    SSF_ASSERT(_utReq.lineLen == 14u);

    /* DBC */
    SSF_ASSERT_TEST(SSFHTTPHdrParseRequest(NULL, 1, &_utReq));
    SSF_ASSERT_TEST(SSFHTTPHdrParseRequest((const uint8_t *)get, sizeof(get), NULL));
    SSF_ASSERT(SSFHTTPHdrParseRequest(NULL, 0, &_utReq) == SSF_HTTP_HDR_INCOMPLETE);
}

/* --------------------------------------------------------------------------------------------- */
/* Tests the field accessors on a parsed request head.                                           */
/* --------------------------------------------------------------------------------------------- */
static void _SSFHTTPHdrUTRequestFields(void)
{
    static const char head[] = "POST /u HTTP/1.1\r\nHost: a\r\nHost: b\r\n"
                               "Connection: keep-alive, Upgrade\r\nContent-Length: 42, 42\r\n"
                               "Expect: 100-continue\r\n\r\n";
    static const char te[] = "POST /u HTTP/1.1\r\nTransfer-Encoding: gzip, chunked\r\n\r\n";
    static const char cl[] = "POST /u HTTP/1.1\r\nContent-Length: 1\r\nContent-Length: 2\r\n\r\n";
    const uint8_t *b = (const uint8_t *)head;
    uint16_t idx = 0;
    const uint8_t *v;
    size_t vLen;
    uint64_t len;

    SSF_ASSERT(_SSFHTTPHdrUTReq(head) == SSF_HTTP_HDR_COMPLETE);
    SSF_ASSERT(SSFHTTPHdrReqFieldCount(b, &_utReq, "host") == 2u);
    SSF_ASSERT(SSFHTTPHdrReqFieldCount(b, &_utReq, "x") == 0);
    SSF_ASSERT(SSFHTTPHdrReqFindField(b, &_utReq, "HOST", &idx, &v, &vLen));
    SSF_ASSERT((vLen == 1u) && (v[0] == 'a'));
    SSF_ASSERT(SSFHTTPHdrReqFindField(b, &_utReq, "host", &idx, &v, &vLen));
    SSF_ASSERT((vLen == 1u) && (v[0] == 'b'));
    SSF_ASSERT(SSFHTTPHdrReqFindField(b, &_utReq, "host", &idx, &v, &vLen) == false);
    SSF_ASSERT(SSFHTTPHdrReqFieldIsOnly(b, &_utReq, "host", "a", true) == false);
    SSF_ASSERT(SSFHTTPHdrReqFieldIsOnly(b, &_utReq, "expect", "100-Continue", true));
    SSF_ASSERT(SSFHTTPHdrReqFieldIsOnly(b, &_utReq, "expect", "100-Continue", false) == false);
    SSF_ASSERT(SSFHTTPHdrReqFieldHasToken(b, &_utReq, "connection", "upgrade"));
    SSF_ASSERT(SSFHTTPHdrReqFieldHasToken(b, &_utReq, "connection", "close") == false);
    SSF_ASSERT(SSFHTTPHdrReqContentLength(b, &_utReq, &len) == SSF_HTTP_HDR_CL_VALID);
    SSF_ASSERT(len == 42u);
    SSF_ASSERT(SSFHTTPHdrReqTransferEncoding(b, &_utReq) == SSF_HTTP_HDR_TE_NONE);

    SSF_ASSERT(_SSFHTTPHdrUTReq(te) == SSF_HTTP_HDR_COMPLETE);
    SSF_ASSERT(SSFHTTPHdrReqTransferEncoding((const uint8_t *)te, &_utReq) ==
               SSF_HTTP_HDR_TE_CODED_CHUNKED);
    SSF_ASSERT(SSFHTTPHdrReqContentLength((const uint8_t *)te, &_utReq, &len) ==
               SSF_HTTP_HDR_CL_NONE);
    SSF_ASSERT(_SSFHTTPHdrUTReq(cl) == SSF_HTTP_HDR_COMPLETE);
    SSF_ASSERT(SSFHTTPHdrReqContentLength((const uint8_t *)cl, &_utReq, &len) ==
               SSF_HTTP_HDR_CL_INVALID);

    /* DBC */
    idx = 0;
    SSF_ASSERT_TEST(SSFHTTPHdrReqFindField(NULL, &_utReq, "a", &idx, &v, &vLen));
    SSF_ASSERT_TEST(SSFHTTPHdrReqFindField(b, NULL, "a", &idx, &v, &vLen));
    SSF_ASSERT_TEST(SSFHTTPHdrReqFieldCount(b, &_utReq, NULL));
    SSF_ASSERT_TEST(SSFHTTPHdrReqContentLength(b, &_utReq, NULL));
    SSF_ASSERT_TEST(SSFHTTPHdrReqTransferEncoding(b, NULL));
}

/* Status codes and reason phrases written out from RFC 9110 15 and RFC 6585 */
typedef struct
{
    uint16_t status;
    const char *reason;
} SSFHTTPHdrUTReason_t;

static const SSFHTTPHdrUTReason_t _utReasons[] =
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

/* IMF-fixdate vectors (RFC 9110 5.6.7); the first is the RFC's own example */
typedef struct
{
    uint64_t unixSec;
    const char *date;
} SSFHTTPHdrUTDate_t;

static const SSFHTTPHdrUTDate_t _utDates[] =
{
    { 784111777ull, "Sun, 06 Nov 1994 08:49:37 GMT" },
    { 0ull, "Thu, 01 Jan 1970 00:00:00 GMT" },
    { 951782400ull, "Tue, 29 Feb 2000 00:00:00 GMT" },
    { 1709208000ull, "Thu, 29 Feb 2024 12:00:00 GMT" },
    { 7258118399ull, "Tue, 31 Dec 2199 23:59:59 GMT" }
};

/* --------------------------------------------------------------------------------------------- */
/* Tests the response head builder, reason phrases and HTTP-date.                                */
/* --------------------------------------------------------------------------------------------- */
static void _SSFHTTPHdrUTRespBuild(void)
{
    static const char ok[] = "HTTP/1.1 200 OK\r\n";
    char date[SSF_HTTP_HDR_DATE_SIZE];
    char text[64];
    size_t len;
    uint32_t i;
    uint32_t s;

    /* Every status in the table has its phrase; every other has an empty one */
    for (s = 100u; s <= 599u; s++)
    {
        const char *expect = "";

        for (i = 0; i < (sizeof(_utReasons) / sizeof(_utReasons[0])); i++)
        { if (_utReasons[i].status == s) expect = _utReasons[i].reason; }
        SSF_ASSERT(strcmp(SSFHTTPHdrReasonPhrase((uint16_t)s), expect) == 0);
    }
    SSF_ASSERT(strcmp(SSFHTTPHdrReasonPhrase(0), "") == 0);
    SSF_ASSERT(strcmp(SSFHTTPHdrReasonPhrase(65535u), "") == 0);

    /* Status line with the standard phrase, a custom one, an empty one */
    SSF_ASSERT(SSFHTTPHdrRespBegin(_utBuf, sizeof(_utBuf), &len, 200u, NULL));
    SSF_ASSERT((len == (sizeof(ok) - 1u)) && (memcmp(_utBuf, ok, len) == 0));
    SSF_ASSERT(SSFHTTPHdrRespBegin(_utBuf, sizeof(_utBuf), &len, 299u, NULL));
    SSF_ASSERT((len == 15u) && (memcmp(_utBuf, "HTTP/1.1 299 \r\n", len) == 0));
    SSF_ASSERT(SSFHTTPHdrRespBegin(_utBuf, sizeof(_utBuf), &len, 404u, "Gone\tFishing \x80"));
    SSF_ASSERT((len == 29u) && (memcmp(_utBuf, "HTTP/1.1 404 Gone\tFishing \x80\r\n", len) == 0));
    SSF_ASSERT(SSFHTTPHdrRespBegin(_utBuf, sizeof(_utBuf), &len, 100u, ""));
    SSF_ASSERT((len == 15u) && (memcmp(_utBuf, "HTTP/1.1 100 \r\n", len) == 0));
    SSF_ASSERT(SSFHTTPHdrRespBegin(_utBuf, sizeof(_utBuf), &len, 599u, NULL));
    SSF_ASSERT((len == 15u) && (memcmp(_utBuf, "HTTP/1.1 599 \r\n", len) == 0));

    /* A reason that could inject a line, or a control byte, is refused */
    SSF_ASSERT(SSFHTTPHdrRespBegin(_utBuf, sizeof(_utBuf), &len, 200u, "OK\r\nX: y") == false);
    SSF_ASSERT(len == 0);
    SSF_ASSERT(SSFHTTPHdrRespBegin(_utBuf, sizeof(_utBuf), &len, 200u, "O\nK") == false);
    SSF_ASSERT(SSFHTTPHdrRespBegin(_utBuf, sizeof(_utBuf), &len, 200u, "O\x7fK") == false);
    SSF_ASSERT(SSFHTTPHdrRespBegin(_utBuf, sizeof(_utBuf), &len, 200u, "O\x01K") == false);

    /* Exact fit, and one byte short */
    SSF_ASSERT(SSFHTTPHdrRespBegin(_utBuf, sizeof(ok) - 1u, &len, 200u, NULL));
    SSF_ASSERT(len == (sizeof(ok) - 1u));
    SSF_ASSERT(SSFHTTPHdrRespBegin(_utBuf, sizeof(ok) - 2u, &len, 200u, NULL) == false);
    SSF_ASSERT(len == 0);
    SSF_ASSERT(SSFHTTPHdrRespBegin(_utBuf, 0, &len, 200u, NULL) == false);

    /* A whole response head, then parsed back */
    SSF_ASSERT(SSFHTTPHdrRespBegin(_utBuf, sizeof(_utBuf), &len, 204u, NULL));
    SSF_ASSERT(SSFHTTPHdrReqAddField(_utBuf, sizeof(_utBuf), &len, "Allow", "GET, HEAD"));
    SSF_ASSERT(SSFHTTPHdrReqEnd(_utBuf, sizeof(_utBuf), &len));
    SSF_ASSERT(SSFHTTPHdrParseResponse(_utBuf, len, &_utResp) == SSF_HTTP_HDR_COMPLETE);
    SSF_ASSERT((_utResp.status == 204u) && (_utResp.headLen == len));
    SSF_ASSERT(_SSFHTTPHdrUTValueIs(_utBuf, "allow", "GET, HEAD"));

    /* DBC */
    SSF_ASSERT_TEST(SSFHTTPHdrRespBegin(NULL, 1, &len, 200u, NULL));
    SSF_ASSERT_TEST(SSFHTTPHdrRespBegin(_utBuf, sizeof(_utBuf), NULL, 200u, NULL));
    SSF_ASSERT_TEST(SSFHTTPHdrRespBegin(_utBuf, sizeof(_utBuf), &len, 99u, NULL));
    SSF_ASSERT_TEST(SSFHTTPHdrRespBegin(_utBuf, sizeof(_utBuf), &len, 600u, NULL));

    /* HTTP-date: vectors, fractions of a second dropped */
    for (i = 0; i < (sizeof(_utDates) / sizeof(_utDates[0])); i++)
    {
        SSFPortTick_t sys = (SSFPortTick_t)(_utDates[i].unixSec * SSF_TICKS_PER_SEC);

        memset(date, 'x', sizeof(date));
        SSF_ASSERT(SSFHTTPHdrDate(sys, date, sizeof(date)));
        SSF_ASSERT(strcmp(date, _utDates[i].date) == 0);
        SSF_ASSERT(SSFHTTPHdrDate(sys + (SSF_TICKS_PER_SEC - 1u), date, sizeof(date)));
        SSF_ASSERT(strcmp(date, _utDates[i].date) == 0);
    }

    /* Too small a buffer, or a time past what ssfdtime holds, is refused with "" */
    memset(text, 'x', sizeof(text));
    SSF_ASSERT(SSFHTTPHdrDate(0, text, SSF_HTTP_HDR_DATE_SIZE - 1u) == false);
    SSF_ASSERT(text[0] == 0);
    SSF_ASSERT(SSFHTTPHdrDate(0, text, sizeof(text)));
    SSF_ASSERT(strlen(text) == (SSF_HTTP_HDR_DATE_SIZE - 1u));
    SSF_ASSERT(SSFHTTPHdrDate((SSFPortTick_t)((7258118399ull + 1u) * SSF_TICKS_PER_SEC), text,
                              sizeof(text)) == false);
    SSF_ASSERT(text[0] == 0);
    SSF_ASSERT_TEST(SSFHTTPHdrDate(0, NULL, sizeof(date)));
    SSF_ASSERT_TEST(SSFHTTPHdrDate(0, date, 0));
}

/* --------------------------------------------------------------------------------------------- */
/* Performs unit test on ssfhttphdr external interface.                                          */
/* --------------------------------------------------------------------------------------------- */
void SSFHTTPHdrUnitTest(void)
{
    _SSFHTTPHdrUTBuild();
    _SSFHTTPHdrUTParseHead();
    /* Does the field cap allow the tests that build heads of several fields? */
    if (SSF_HTTPHDR_UT_HAS_FIELDS)
    {
        /* Yes */
        _SSFHTTPHdrUTContentLength();
        _SSFHTTPHdrUTContentLengthEdges();
        _SSFHTTPHdrUTTransferEncoding();
        _SSFHTTPHdrUTTransferEncodingEdges();
        _SSFHTTPHdrUTListShapes();
        _SSFHTTPHdrUTRequestFields();
    }
    _SSFHTTPHdrUTParseRequest();
    _SSFHTTPHdrUTRespBuild();
    _SSFHTTPHdrUTChunked();
    _SSFHTTPHdrUTChunkEncode();
}

#endif /* SSF_CONFIG_HTTPHDR_UNIT_TEST */
