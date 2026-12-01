/* --------------------------------------------------------------------------------------------- */
/* Small System Framework                                                                        */
/*                                                                                               */
/* ssfuri_ut.c                                                                                   */
/* Unit tests for the strict RFC 3986 URI parser, resolver and percent codec.                    */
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
#include <string.h>
#include "ssfassert.h"
#include "ssfport.h"
#include "ssfuri.h"

#if SSF_CONFIG_URI_UNIT_TEST == 1

/* --------------------------------------------------------------------------------------------- */
/* Checks that every SSF_REQUIRE of every function asserts.                                      */
/* --------------------------------------------------------------------------------------------- */
static void _SSFURIUTContracts(void)
{
    SSFURIRef_t ref;
    bool isTLS;
    uint16_t port;
    char host[16];
    char target[16];
    char out[16];
    char path[8];
    uint8_t bin[16];
    size_t len;

    /* SSFURIParse */
    SSF_ASSERT_TEST(SSFURIParse(NULL, 4u, false, &ref));
    SSF_ASSERT_TEST(SSFURIParse("a:b", 4u, false, NULL));

    /* SSFURIParseHTTP: NULL pointers and empty outputs */
    SSF_ASSERT_TEST(SSFURIParseHTTP(NULL, 9u, &isTLS, host, sizeof(host), &port, target,
                                    sizeof(target)));
    SSF_ASSERT_TEST(SSFURIParseHTTP("http://h", 9u, NULL, host, sizeof(host), &port, target,
                                    sizeof(target)));
    SSF_ASSERT_TEST(SSFURIParseHTTP("http://h", 9u, &isTLS, NULL, sizeof(host), &port, target,
                                    sizeof(target)));
    SSF_ASSERT_TEST(SSFURIParseHTTP("http://h", 9u, &isTLS, host, 0u, &port, target,
                                    sizeof(target)));
    SSF_ASSERT_TEST(SSFURIParseHTTP("http://h", 9u, &isTLS, host, sizeof(host), NULL, target,
                                    sizeof(target)));
    SSF_ASSERT_TEST(SSFURIParseHTTP("http://h", 9u, &isTLS, host, sizeof(host), &port, NULL,
                                    sizeof(target)));
    SSF_ASSERT_TEST(SSFURIParseHTTP("http://h", 9u, &isTLS, host, sizeof(host), &port, target,
                                    0u));

    /* SSFURIParseHTTP: outputs overlapping each other or the input */
    SSF_ASSERT_TEST(SSFURIParseHTTP("http://h", 9u, &isTLS, out, 8u, &port, &out[4],
                                    8u));
    SSF_ASSERT_TEST(SSFURIParseHTTP("http://h", 9u, &isTLS, out, 8u, &port, out, 8u));
    (void)memcpy(out, "http://h", 9u);
    SSF_ASSERT_TEST(SSFURIParseHTTP(out, 9u, &isTLS, &out[8], 8u, &port, target,
                                    sizeof(target)));
    SSF_ASSERT_TEST(SSFURIParseHTTP(out, 9u, &isTLS, host, sizeof(host), &port, out, 9u));

    /* SSFURIResolve: NULL pointers and empty output */
    SSF_ASSERT_TEST(SSFURIResolve(NULL, 9u, "g", 2u, out, sizeof(out), &len));
    SSF_ASSERT_TEST(SSFURIResolve("http://a/", 10u, NULL, 2u, out, sizeof(out), &len));
    SSF_ASSERT_TEST(SSFURIResolve("http://a/", 10u, "g", 2u, NULL, sizeof(out), &len));
    SSF_ASSERT_TEST(SSFURIResolve("http://a/", 10u, "g", 2u, out, 0u, &len));
    SSF_ASSERT_TEST(SSFURIResolve("http://a/", 10u, "g", 2u, out, sizeof(out), NULL));

    /* SSFURIResolve: output overlapping an input */
    (void)memcpy(out, "http://a/", 10u);
    SSF_ASSERT_TEST(SSFURIResolve(out, 10u, "g", 2u, &out[4], 12u, &len));
    (void)memcpy(target, "g", 2u);
    SSF_ASSERT_TEST(SSFURIResolve("http://a/", 10u, target, 2u, target, sizeof(target), &len));

    /* SSFURIRemoveDotSegments */
    SSF_ASSERT_TEST(SSFURIRemoveDotSegments(NULL, sizeof(path)));
    (void)memcpy(path, "/a/./b", 7u);
    SSF_ASSERT_TEST(SSFURIRemoveDotSegments(path, 0u));
    SSF_ASSERT_TEST(SSFURIRemoveDotSegments(path, 6u));

    /* SSFURIPctEncode */
    SSF_ASSERT_TEST(SSFURIPctEncode(NULL, 1u, out, sizeof(out), &len));
    SSF_ASSERT_TEST(SSFURIPctEncode(bin, 1u, NULL, sizeof(out), &len));
    SSF_ASSERT_TEST(SSFURIPctEncode(bin, 1u, out, 0u, &len));
    SSF_ASSERT_TEST(SSFURIPctEncode(bin, 1u, out, sizeof(out), NULL));
    SSF_ASSERT_TEST(SSFURIPctEncode((const uint8_t *)&out[2], 4u, out, sizeof(out), &len));

    /* SSFURIPctDecode */
    SSF_ASSERT_TEST(SSFURIPctDecode(NULL, 1u, bin, sizeof(bin), &len));
    SSF_ASSERT_TEST(SSFURIPctDecode("a", 1u, NULL, sizeof(bin), &len));
    SSF_ASSERT_TEST(SSFURIPctDecode("a", 1u, bin, sizeof(bin), NULL));
    (void)memcpy(bin, "abcd", 4u);
    SSF_ASSERT_TEST(SSFURIPctDecode((const char *)bin, 4u, &bin[1], 8u, &len));
    SSF_ASSERT_TEST(SSFURIPctDecode((const char *)&bin[1], 3u, bin, 8u, &len));
}

/* --------------------------------------------------------------------------------------------- */
/* Checks that an exact alias of input and output is allowed for SSFURIPctDecode().              */
/* --------------------------------------------------------------------------------------------- */
static void _SSFURIUTDecodeAlias(void)
{
    uint8_t buf[8];
    size_t len;

    (void)memcpy(buf, "abc", 4u);
    (void)SSFURIPctDecode((const char *)buf, 3u, buf, sizeof(buf), &len);
}

/* --------------------------------------------------------------------------------------------- */
/* Runs the ssfuri unit tests.                                                                   */
/* --------------------------------------------------------------------------------------------- */
void SSFURIUnitTest(void)
{
    _SSFURIUTContracts();
    _SSFURIUTDecodeAlias();
}
#endif /* SSF_CONFIG_URI_UNIT_TEST */
