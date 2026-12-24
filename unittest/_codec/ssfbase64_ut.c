/* --------------------------------------------------------------------------------------------- */
/* Small System Framework                                                                        */
/*                                                                                               */
/* ssfbase64_ut.c                                                                                */
/* Provides Base64 encoder/decoder interface unit test.                                          */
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
#include <string.h>
#include "ssfbase64.h"
#include "ssfassert.h"

#if SSF_CONFIG_BASE64_UNIT_TEST == 1

/* Low level block encode/decode */
uint8_t SSFBase64Dec32To24(const char *b32, uint8_t *b24out, size_t b24outSize);
void SSFBase64Enc24To32(const uint8_t *b24in, size_t b24inLen, char *b32out, size_t b32outSize);

typedef struct SSBase64UT
{
    uint8_t *unencoded;
    uint8_t unencodedLen;
    char *encoded;
} SSBase64UT_t;

SSBase64UT_t _b64BlockUT[] = {
    { (uint8_t *)"", 0, "" },
    { (uint8_t *)"a", 1, "YQ==" },
    { (uint8_t *)"ab", 2, "YWI=" },
    { (uint8_t *)"abc", 3, "YWJj" },
    { (uint8_t *)"\x00", 1, "AA==" },
    { (uint8_t *)"\x00\x00", 2, "AAA=" },
    { (uint8_t *)"\x00\x00\x00", 3, "AAAA" },
    { (uint8_t *)"\x00\x01\x02", 3, "AAEC" },
    { (uint8_t *)"\x80", 1, "gA==" },
    { (uint8_t *)"\xff\x80\x5a", 3, "/4Ba" },
    { (uint8_t *)"\xff", 1, "/w==" },
    { (uint8_t *)"\xff\xff", 2, "//8=" },
    { (uint8_t *)"\xff\xff\xff", 3, "////" },
    { (uint8_t *)"\x55", 1, "VQ==" },
    { (uint8_t *)"\x55\x55", 2, "VVU=" },
    { (uint8_t *)"\x55\x55\x55", 3, "VVVV" },
    { (uint8_t *)"\x66", 1, "Zg==" },
    { (uint8_t *)"\x66\x66", 2, "ZmY=" },
    { (uint8_t *)"\x66\x66\x66", 3, "ZmZm" },
};

SSBase64UT_t _b64StringUT[] = {
    { (uint8_t *)"f", 1, "Zg==" },               /* RFC 4648 10 */
    { (uint8_t *)"fo", 2, "Zm8=" },
    { (uint8_t *)"foo", 3, "Zm9v" },
    { (uint8_t *)"foob", 4, "Zm9vYg==" },
    { (uint8_t *)"fooba", 5, "Zm9vYmE=" },
    { (uint8_t *)"foobar", 6, "Zm9vYmFy" },
    { (uint8_t *)"a", 1, "YQ==" },
    { (uint8_t *)"ab", 2, "YWI=" },
    { (uint8_t *)"abc", 3, "YWJj" },
    { (uint8_t *)"abcd", 4, "YWJjZA==" },
    { (uint8_t *)"abcde", 5, "YWJjZGU=" },
    { (uint8_t *)"abcdef", 6, "YWJjZGVm" },
    { (uint8_t *)
        "\x00\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0a\x0b\x0c\x0d\x0e\x0f\x10\x12\x13\x14"
        "\x15\x16\x17\x18\x19\x1a\x1b\x1c\x1d\x1e\x1f\xe0\xe1\xe2\xe3\xe4\xe5\xe6\xe7\xe8"
        "\xe9\xea\xeb\xec\xed\xee\xef\xf0\xf1\xf2\xf3\xf4\xf5\xf6\xf7\xf8\xf9\xfa\xfb\xfc"
        "\xfd\xfe\xff\x00", 64,
        "AAECAwQFBgcICQoLDA0ODxASExQVFhcYGRobHB0eH+Dh4uPk5ebn6Onq6+zt7u/w8fLz9PX29/j5+vv8"
        "/f7/AA==" },
};

/* --------------------------------------------------------------------------------------------- */
/* Returns reference alphabet index of ch, 64 for '=', else 65.                                  */
/* --------------------------------------------------------------------------------------------- */
static uint8_t _SSFBase64UTRefEnc(uint8_t ch)
{
    static const char alphabet[] =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=";
    uint8_t i;

    for (i = 0; i < 65u; i++)
    {
        if (((uint8_t)alphabet[i]) == ch) return i;
    }
    return 65u;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns reference block decode length of q into out, 0 if invalid.                           */
/* --------------------------------------------------------------------------------------------- */
static uint8_t _SSFBase64UTRefDec(const char *q, uint8_t *out)
{
    uint8_t a;
    uint8_t b;
    uint8_t c;
    uint8_t d;

    SSF_REQUIRE(q != NULL);
    SSF_REQUIRE(out != NULL);

    a = _SSFBase64UTRefEnc((uint8_t)q[0]);
    b = _SSFBase64UTRefEnc((uint8_t)q[1]);
    c = _SSFBase64UTRefEnc((uint8_t)q[2]);
    d = _SSFBase64UTRefEnc((uint8_t)q[3]);

    /* Any character outside the alphabet, or padding in the first two positions? */
    if ((a >= 64u) || (b >= 64u) || (c >= 65u) || (d >= 65u)) return 0;
    /* Padding in position 3 followed by a non-pad? */
    if ((c == 64u) && (d != 64u)) return 0;
    /* 1-byte block with non-zero unused low bits? */
    if ((c == 64u) && ((b & 0x0Fu) != 0u)) return 0;
    /* 2-byte block with non-zero unused low bits? */
    if ((d == 64u) && (c != 64u) && ((c & 0x03u) != 0u)) return 0;
    out[0] = (uint8_t)((a << 2) | (b >> 4));
    if (c == 64u) return 1;
    out[1] = (uint8_t)((b << 4) | (c >> 2));
    if (d == 64u) return 2;
    out[2] = (uint8_t)((c << 6) | d);
    return 3;
}

/* --------------------------------------------------------------------------------------------- */
/* Reference block encoder: the table encoder ssfbase64 used before AWSPROV-G07.                 */
/* --------------------------------------------------------------------------------------------- */
static void _SSFBase64UTRefEnc24(const uint8_t *in, size_t inLen, char out[4])
{
    static const char alphabet[] =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    uint8_t b0;
    uint8_t b1;
    uint8_t b2;

    SSF_REQUIRE(in != NULL);
    SSF_REQUIRE((inLen >= 1u) && (inLen <= 3u));

    b0 = in[0];
    b1 = (inLen >= 2u) ? in[1] : 0u;
    b2 = (inLen >= 3u) ? in[2] : 0u;
    out[0] = alphabet[b0 >> 2];
    out[1] = alphabet[((b0 << 4) & 0x3Fu) | (b1 >> 4)];
    out[2] = (inLen >= 2u) ? alphabet[((b1 << 2) & 0x3Fu) | (b2 >> 6)] : '=';
    out[3] = (inLen >= 3u) ? alphabet[b2 & 0x3Fu] : '=';
}

/* Scrub hook: counts calls and records whether the encoder's b24 copy was ever left non-zero */
static uint32_t _utB64ScrubCalls;
static bool _utB64ScrubDirty;
static void _SSFBase64UTScrubHook(const uint8_t *b24, size_t b24Size)
{
    size_t i;

    SSF_REQUIRE(b24 != NULL);
    SSF_REQUIRE(b24Size == 3u);

    _utB64ScrubCalls++;
    for (i = 0; i < b24Size; i++)
    {
        /* Byte left non-zero? */
        if (b24[i] != 0u)
        {
            /* Yes, record the leak */
            _utB64ScrubDirty = true;
        }
    }
}

/* --------------------------------------------------------------------------------------------- */
/* AWSPROV-G07: constant-time encoder against the reference, the b24 wipe, short last blocks.   */
/* Not inlined: the caller uses setjmp (SSF_ASSERT_TEST), which would clobber these locals.     */
/* --------------------------------------------------------------------------------------------- */
SSF_NOINLINE
static void _SSFBase64UTG07(void)
{
    char b32[4];
    char encodedBigStr[128];
    size_t outLen;

    /* AWSPROV-G07: every 1-, 2- and 3-byte block encodes as the reference table encoder does */
    {
        uint32_t x;
        uint8_t in[3];
        char got[4];
        char exp[4];

        for (x = 0; x < 0x1000000ul; x++)
        {
            in[0] = (uint8_t)(x >> 16);
            in[1] = (uint8_t)(x >> 8);
            in[2] = (uint8_t)x;
            /* 1-byte blocks: every value of in[0], once per in[0] */
            if ((x & 0xFFFFul) == 0u)
            {
                memset(got, 0xA5, sizeof(got));
                SSFBase64Enc24To32(in, 1, got, sizeof(got));
                _SSFBase64UTRefEnc24(in, 1, exp);
                SSF_ASSERT(memcmp(got, exp, sizeof(got)) == 0);
            }
            /* 2-byte blocks: every value of in[0..1], once per pair */
            if ((x & 0xFFul) == 0u)
            {
                memset(got, 0xA5, sizeof(got));
                SSFBase64Enc24To32(in, 2, got, sizeof(got));
                _SSFBase64UTRefEnc24(in, 2, exp);
                SSF_ASSERT(memcmp(got, exp, sizeof(got)) == 0);
            }
            SSFBase64Enc24To32(in, 3, got, sizeof(got));
            _SSFBase64UTRefEnc24(in, 3, exp);
            SSF_ASSERT(memcmp(got, exp, sizeof(got)) == 0);
        }
    }

    /* AWSPROV-G07: the encoder wipes its b24 copy on every return, direct and via Encode */
    {
        static const uint8_t ones[7] = { 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu };
        size_t len;

        _utB64ScrubCalls = 0;
        _utB64ScrubDirty = false;
        _ssfBase64UTScrubHook = _SSFBase64UTScrubHook;
        for (len = 1; len <= 3u; len++)
        {
            SSFBase64Enc24To32(ones, len, b32, sizeof(b32));
        }
        SSF_ASSERT(_utB64ScrubCalls == 3u);
        /* 7 bytes are three blocks: 3, 3 and 1 */
        SSF_ASSERT(SSFBase64Encode(ones, sizeof(ones), encodedBigStr, sizeof(encodedBigStr),
                                   &outLen));
        SSF_ASSERT(outLen == 12u);
        SSF_ASSERT(memcmp(encodedBigStr, "/////////w==", 13) == 0);
        SSF_ASSERT(_utB64ScrubCalls == 6u);
        _ssfBase64UTScrubHook = NULL;
        SSF_ASSERT(_utB64ScrubDirty == false);
    }

    /* AWSPROV-G07: a short last block reads only its own bytes (exact-size heap input in ASan) */
    {
        size_t len;

        for (len = 1; len <= 5u; len++)
        {
            uint8_t *in = (uint8_t *)malloc(len);

            SSF_ASSERT(in != NULL);
            memset(in, 0x66, len);
            SSF_ASSERT(SSFBase64Encode(in, len, encodedBigStr, sizeof(encodedBigStr), &outLen));
            SSF_ASSERT(outLen == (4u * ((len + 2u) / 3u)));
            free(in);
        }
        SSF_ASSERT(memcmp(encodedBigStr, "ZmZmZmY=", 9) == 0);
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Performs unit test on Base64 external interface.                                              */
/* --------------------------------------------------------------------------------------------- */
void SSFBase64UnitTest(void)
{
    volatile uint32_t i;
    uint8_t b24[3];
    char b32[4];
    char encodedStr[5];
    uint8_t decodedBin[3];
    char encodedBigStr[128];
    uint8_t decodedBigBin[128];
    size_t outLen;

    /* Check NULL pointer cases */
    SSF_ASSERT_TEST(SSFBase64Dec32To24(NULL, b24, sizeof(b24)));
    SSF_ASSERT_TEST(SSFBase64Dec32To24(_b64BlockUT[1].encoded, NULL, sizeof(b24)));

    SSF_ASSERT_TEST(SSFBase64Enc24To32(NULL, _b64BlockUT[1].unencodedLen, b32, sizeof(b32)));
    SSF_ASSERT_TEST(SSFBase64Enc24To32(_b64BlockUT[1].unencoded, _b64BlockUT[1].unencodedLen, NULL,
                                       sizeof(b32)));

    SSF_ASSERT_TEST(SSFBase64Encode(NULL, _b64BlockUT[1].unencodedLen,
                                    _b64BlockUT[1].encoded, sizeof(_b64BlockUT[1].encoded),
                                    &outLen));

    /* KEY-03: every false leaves nothing behind: the bytes decoded (plus up to 2 of the   */
    /* failing block) zeroed and *binLenOut 0, both part way through and for a bad length */
    {
        uint8_t kOut[8];
        size_t kLen;
        size_t k;

        memset(kOut, 0xEEu, sizeof(kOut));
        kLen = 0x5Au;
        SSF_ASSERT(SSFBase64Decode("AQIDBA=x", 8u, kOut, sizeof(kOut), &kLen) == false);
        SSF_ASSERT(kLen == 0u);
        for (k = 0; k < 5u; k++) SSF_ASSERT(kOut[k] == 0u);
        for (; k < sizeof(kOut); k++) SSF_ASSERT(kOut[k] == 0xEEu);

        memset(kOut, 0xEEu, sizeof(kOut));
        kLen = 0x5Au;
        SSF_ASSERT(SSFBase64Decode("AQIDB", 5u, kOut, sizeof(kOut), &kLen) == false);
        SSF_ASSERT(kLen == 0u);

        memset(kOut, 0xEEu, sizeof(kOut));
        kLen = 0x5Au;
        SSF_ASSERT(SSFBase64Decode("AQIDBAUG", 8u, kOut, 4u, &kLen) == false);
        SSF_ASSERT(kLen == 0u);
        for (k = 0; k < 4u; k++) SSF_ASSERT(kOut[k] == 0u);
        for (; k < sizeof(kOut); k++) SSF_ASSERT(kOut[k] == 0xEEu);
    }

    SSF_ASSERT_TEST(SSFBase64Decode(NULL, strlen(_b64BlockUT[1].encoded),
                                   decodedBin, sizeof(decodedBin), &outLen));
    SSF_ASSERT_TEST(SSFBase64Decode(_b64BlockUT[1].encoded, strlen(_b64BlockUT[1].encoded),
                                   NULL, sizeof(decodedBin), &outLen));
    SSF_ASSERT_TEST(SSFBase64Decode(_b64BlockUT[1].encoded, strlen(_b64BlockUT[1].encoded),
                                   decodedBin, sizeof(decodedBin), NULL));

    /* Check length constraints */
    SSF_ASSERT_TEST(SSFBase64Dec32To24(_b64BlockUT[1].encoded, b24, 0));

    SSF_ASSERT_TEST(SSFBase64Enc24To32(_b64BlockUT[1].unencoded, 0, b32, sizeof(b32)));
    SSF_ASSERT_TEST(SSFBase64Enc24To32(_b64BlockUT[1].unencoded, _b64BlockUT[1].unencodedLen, b32,
                                       3));


    for (i = 0; i < (sizeof(_b64BlockUT) / sizeof(SSBase64UT_t)); i++)
    {
        /* AUDIT B64-1: block decoder reads 4 chars; empty vector is covered by Decode below */
        if (_b64BlockUT[i].unencodedLen != 0)
        {
            SSF_ASSERT(SSFBase64Dec32To24(_b64BlockUT[i].encoded, b24, sizeof(b24)) ==
                       _b64BlockUT[i].unencodedLen);
            SSF_ASSERT(memcmp(b24, _b64BlockUT[i].unencoded, _b64BlockUT[i].unencodedLen) == 0);
        }
        if (_b64BlockUT[i].unencodedLen == 0)
        {
            SSF_ASSERT_TEST(SSFBase64Enc24To32(_b64BlockUT[i].unencoded,
                                               _b64BlockUT[i].unencodedLen, b32, sizeof(b32)));
        } else
        {
            SSFBase64Enc24To32(_b64BlockUT[i].unencoded, _b64BlockUT[i].unencodedLen, b32,
                               sizeof(b32));
            SSF_ASSERT(memcmp(b32, _b64BlockUT[i].encoded, strlen(_b64BlockUT[i].encoded)) == 0);
        }

        SSF_ASSERT(SSFBase64Encode(_b64BlockUT[i].unencoded, _b64BlockUT[i].unencodedLen,
                                   encodedStr, sizeof(encodedStr), &outLen));
        SSF_ASSERT(outLen == strlen(encodedStr));
        SSF_ASSERT(outLen == strlen(_b64BlockUT[i].encoded));
        SSF_ASSERT(memcmp(_b64BlockUT[i].encoded, encodedStr, outLen + 1) == 0);

        SSF_ASSERT(SSFBase64Decode(_b64BlockUT[i].encoded, strlen(_b64BlockUT[i].encoded),
                                   decodedBin, sizeof(decodedBin), &outLen));
        SSF_ASSERT(outLen == _b64BlockUT[i].unencodedLen);
        SSF_ASSERT(memcmp(_b64BlockUT[i].unencoded, decodedBin, outLen) == 0);
    }

    for (i = 0; i < (sizeof(_b64StringUT) / sizeof(SSBase64UT_t)); i++)
    {
        SSF_ASSERT(SSFBase64Encode(_b64StringUT[i].unencoded, _b64StringUT[i].unencodedLen,
                                   encodedBigStr, sizeof(encodedBigStr), &outLen));
        SSF_ASSERT(outLen == strlen(encodedBigStr));
        SSF_ASSERT(outLen == strlen(_b64StringUT[i].encoded));
        SSF_ASSERT(memcmp(_b64StringUT[i].encoded, encodedBigStr, outLen + 1) == 0);

        SSF_ASSERT(SSFBase64Decode(_b64StringUT[i].encoded, strlen(_b64StringUT[i].encoded),
                                   decodedBigBin, sizeof(decodedBigBin), &outLen));
        SSF_ASSERT(outLen == _b64StringUT[i].unencodedLen);
        SSF_ASSERT(memcmp(_b64StringUT[i].unencoded, decodedBigBin, outLen) == 0);
    }
    SSF_ASSERT_TEST(SSFBase64Encode((uint8_t *)"abc", 0, encodedStr, 0, &outLen));
    SSF_ASSERT(SSFBase64Decode("abcd", 4, decodedBin, 2, &outLen) == false);

    /* KEY-02: a padded (short) block must be the last; RFC 4648 has no interior padding */
    SSF_ASSERT(SSFBase64Decode("QQ==QUJD", 8, decodedBigBin, sizeof(decodedBigBin), &outLen) ==
               false);
    SSF_ASSERT(SSFBase64Decode("QUI=QUJD", 8, decodedBigBin, sizeof(decodedBigBin), &outLen) ==
               false);
    SSF_ASSERT(SSFBase64Decode("QUJDQUI=", 8, decodedBigBin, sizeof(decodedBigBin), &outLen) ==
               true);
    SSF_ASSERT(outLen == 5u);

    /* Exactly-sized output for padded input: "YQ==" decodes to "a" (1 byte), outSize=1 succeeds */
    SSF_ASSERT(SSFBase64Decode("YQ==", 4, decodedBigBin, 1, &outLen) == true);
    SSF_ASSERT(outLen == 1);
    SSF_ASSERT(decodedBigBin[0] == 'a');

    /* "YWI=" decodes to "ab" (2 bytes) - outSize=2 must succeed */
    SSF_ASSERT(SSFBase64Decode("YWI=", 4, decodedBigBin, 2, &outLen) == true);
    SSF_ASSERT(outLen == 2);
    SSF_ASSERT(memcmp(decodedBigBin, "ab", 2) == 0);

    /* "YWJjZA==" decodes to "abcd" (4 bytes) - outSize=4 must succeed */
    SSF_ASSERT(SSFBase64Decode("YWJjZA==", 8, decodedBigBin, 4, &outLen) == true);
    SSF_ASSERT(outLen == 4);
    SSF_ASSERT(memcmp(decodedBigBin, "abcd", 4) == 0);

    /* "YWJjZGU=" decodes to "abcde" (5 bytes) - outSize=5 must succeed */
    SSF_ASSERT(SSFBase64Decode("YWJjZGU=", 8, decodedBigBin, 5, &outLen) == true);
    SSF_ASSERT(outLen == 5);
    SSF_ASSERT(memcmp(decodedBigBin, "abcde", 5) == 0);

    /* Output too small: "YWJj" decodes to "abc" (3 bytes), outSize=2 must fail */
    SSF_ASSERT(SSFBase64Decode("YWJj", 4, decodedBigBin, 2, &outLen) == false);

    /* "YWI=" decodes to "ab" (2 bytes) - outSize=1 must fail */
    SSF_ASSERT(SSFBase64Decode("YWI=", 4, decodedBigBin, 1, &outLen) == false);

    /* SSFBase64Encode with outLen == NULL must not crash */
    SSF_ASSERT(SSFBase64Encode((uint8_t *)"abc", 3, encodedBigStr, sizeof(encodedBigStr), NULL));
    SSF_ASSERT(memcmp(encodedBigStr, "YWJj", 5) == 0);

    /* SSFBase64Encode returns false when output buffer too small (> 0 but insufficient) */
    SSF_ASSERT(SSFBase64Encode((uint8_t *)"a", 1, encodedBigStr, 4, &outLen) == false);
    SSF_ASSERT(SSFBase64Encode((uint8_t *)"a", 1, encodedBigStr, 1, &outLen) == false);
    SSF_ASSERT(SSFBase64Encode((uint8_t *)"abcd", 4, encodedBigStr, 5, &outLen) == false);
    /* Exactly-sized multi-block output must succeed: 4 bytes encode to 8 chars + null = 9 */
    SSF_ASSERT(SSFBase64Encode((uint8_t *)"abcd", 4, encodedBigStr, 9, &outLen) == true);
    SSF_ASSERT(outLen == 8);
    SSF_ASSERT(memcmp(encodedBigStr, "YWJjZA==", 9) == 0);
    /* One byte short must fail */
    SSF_ASSERT(SSFBase64Encode((uint8_t *)"abcd", 4, encodedBigStr, 8, &outLen) == false);

    /* SSFBase64Decode with non-multiple-of-4 input length must return false */
    SSF_ASSERT(SSFBase64Decode("YWJ", 3, decodedBigBin, sizeof(decodedBigBin), &outLen) == false);
    SSF_ASSERT(SSFBase64Decode("YWJjZ", 5, decodedBigBin, sizeof(decodedBigBin), &outLen) == false);
    SSF_ASSERT(SSFBase64Decode("Y", 1, decodedBigBin, sizeof(decodedBigBin), &outLen) == false);

    /* SSFBase64Decode with invalid base64 characters must return false */
    SSF_ASSERT(SSFBase64Decode("!@#$", 4, decodedBigBin, sizeof(decodedBigBin), &outLen) == false);
    SSF_ASSERT(SSFBase64Decode("YW.j", 4, decodedBigBin, sizeof(decodedBigBin), &outLen) == false);
    SSF_ASSERT(SSFBase64Decode("YWJ ", 4, decodedBigBin, sizeof(decodedBigBin), &outLen) == false);

    /* SSFBase64Dec32To24 with invalid padding pattern "AA=A" (pad c but non-pad d) must return 0 */
    SSF_ASSERT(SSFBase64Dec32To24("AA=A", b24, sizeof(b24)) == 0);
    /* Invalid: pad in first two positions */
    SSF_ASSERT(SSFBase64Dec32To24("=AAA", b24, sizeof(b24)) == 0);
    SSF_ASSERT(SSFBase64Dec32To24("A=AA", b24, sizeof(b24)) == 0);

    /* RFC 4648 3.5 non-canonical (low bits set), 1-byte: b=0b0001, 0b1111, "/x==" not "/w==" */
    SSF_ASSERT(SSFBase64Dec32To24("AB==", b24, sizeof(b24)) == 0);
    SSF_ASSERT(SSFBase64Dec32To24("AP==", b24, sizeof(b24)) == 0);
    SSF_ASSERT(SSFBase64Dec32To24("/x==", b24, sizeof(b24)) == 0);
    /* 2-byte output, c low 2 bits = 0b01, 0b11; "//9=" (canonical is "//8=") */
    SSF_ASSERT(SSFBase64Dec32To24("AAB=", b24, sizeof(b24)) == 0);
    SSF_ASSERT(SSFBase64Dec32To24("AAD=", b24, sizeof(b24)) == 0);
    SSF_ASSERT(SSFBase64Dec32To24("//9=", b24, sizeof(b24)) == 0);

    /* Sanity: the canonical forms still decode successfully. */
    SSF_ASSERT((SSFBase64Dec32To24("AA==", b24, sizeof(b24)) == 1) && (b24[0] == 0x00));
    SSF_ASSERT((SSFBase64Dec32To24("/w==", b24, sizeof(b24)) == 1) && (b24[0] == 0xFF));
    SSF_ASSERT((SSFBase64Dec32To24("AAA=", b24, sizeof(b24)) == 2) &&
               (b24[0] == 0x00) && (b24[1] == 0x00));
    SSF_ASSERT((SSFBase64Dec32To24("//8=", b24, sizeof(b24)) == 2) &&
               (b24[0] == 0xFF) && (b24[1] == 0xFF));

    /* SSFBase64Decode must also reject the non-canonical forms end-to-end. */
    SSF_ASSERT(SSFBase64Decode("AB==", 4, decodedBigBin, sizeof(decodedBigBin), &outLen)
               == false);
    SSF_ASSERT(SSFBase64Decode("AAB=", 4, decodedBigBin, sizeof(decodedBigBin), &outLen)
               == false);

    /* SSFBase64Dec32To24 with b24outSize=1 on non-padded 2-byte block must return 0 */
    SSF_ASSERT(SSFBase64Dec32To24("YWI=", b24, 1) == 0);
    /* SSFBase64Dec32To24 with b24outSize=2 on non-padded 3-byte block must return 0 */
    SSF_ASSERT(SSFBase64Dec32To24("YWJj", b24, 2) == 0);
    /* SSFBase64Dec32To24 with b24outSize=1 on padded 1-byte block must succeed */
    SSF_ASSERT(SSFBase64Dec32To24("YQ==", b24, 1) == 1);
    SSF_ASSERT(b24[0] == 'a');
    /* SSFBase64Dec32To24 with b24outSize=2 on padded 2-byte block must succeed */
    SSF_ASSERT(SSFBase64Dec32To24("YWI=", b24, 2) == 2);
    SSF_ASSERT(memcmp(b24, "ab", 2) == 0);

    /* SAFE-02 / PEM-01: every byte value in every quad position decodes as the reference does */
    {
        static const char *bases[] = { "QUJD", "+/90", "zZaA", "AA==", "AAA=", "//8=", "Yg==" };
        size_t bi;
        uint16_t v;
        uint8_t pos;

        for (bi = 0; bi < (sizeof(bases) / sizeof(bases[0])); bi++)
        {
            for (pos = 0; pos < 4u; pos++)
            {
                for (v = 0; v < 256u; v++)
                {
                    char q[4];
                    uint8_t got[3] = { 0xA5u, 0xA5u, 0xA5u };
                    uint8_t exp[3] = { 0xA5u, 0xA5u, 0xA5u };
                    uint8_t gotLen;
                    uint8_t expLen;

                    memcpy(q, bases[bi], 4);
                    q[pos] = (char)v;
                    gotLen = SSFBase64Dec32To24(q, got, sizeof(got));
                    expLen = _SSFBase64UTRefDec(q, exp);
                    SSF_ASSERT(gotLen == expLen);
                    SSF_ASSERT(memcmp(got, exp, sizeof(got)) == 0);
                }
            }
        }
    }

    /* SSFBase64Decode with outSize=0 and empty input must succeed (vacuous decode) */
    outLen = 99;
    SSF_ASSERT(SSFBase64Decode("", 0, decodedBigBin, 0, &outLen) == true);
    SSF_ASSERT(outLen == 0);

    _SSFBase64UTG07();
}
#endif /* SSF_CONFIG_BASE64_UNIT_TEST */

