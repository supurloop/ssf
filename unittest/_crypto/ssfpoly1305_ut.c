/* --------------------------------------------------------------------------------------------- */
/* Small System Framework                                                                        */
/*                                                                                               */
/* ssfpoly1305_ut.c                                                                              */
/* Provides Poly1305 MAC unit test (RFC 8439).                                                   */
/*                                                                                               */
/* BSD-3-Clause License                                                                          */
/* Copyright 2024 Supurloop Software LLC                                                         */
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
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include "ssfport.h"
#include "ssfassert.h"
#include "ssfpoly1305.h"
#include "ssfchacha20.h"

/* Cross-validate against OpenSSL when libcrypto is linked, else RFC 8439 KATs cover it. */
#if (SSF_CONFIG_HAVE_OPENSSL == 1) && (SSF_CONFIG_POLY1305_UNIT_TEST == 1)
#define SSF_POLY1305_OSSL_VERIFY 1
#else
#define SSF_POLY1305_OSSL_VERIFY 0
#endif

#if SSF_POLY1305_OSSL_VERIFY == 1
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <openssl/params.h>
#endif

#if SSF_CONFIG_POLY1305_UNIT_TEST == 1

#define RFC_KAT_POLY1305_KEY
#include "rfc_kat.h"

#if SSF_POLY1305_OSSL_VERIFY == 1

/* --------------------------------------------------------------------------------------------- */
/* OpenSSL cross-check helpers.                                                                  */
/* --------------------------------------------------------------------------------------------- */

/* One-shot Poly1305 via OpenSSL's EVP_MAC ("POLY1305" provider). */
static void _OSSLPoly1305(const uint8_t key[SSF_POLY1305_KEY_SIZE],
                          const uint8_t *msg, size_t msgLen,
                          uint8_t tag[SSF_POLY1305_TAG_SIZE])
{
    EVP_MAC *mac = EVP_MAC_fetch(NULL, "POLY1305", NULL);
    EVP_MAC_CTX *ctx;
    OSSL_PARAM params[2];
    size_t outL = 0;

    SSF_ASSERT(mac != NULL);
    ctx = EVP_MAC_CTX_new(mac);
    SSF_ASSERT(ctx != NULL);

    params[0] = OSSL_PARAM_construct_octet_string("key", (void *)key, SSF_POLY1305_KEY_SIZE);
    params[1] = OSSL_PARAM_construct_end();
    SSF_ASSERT(EVP_MAC_init(ctx, NULL, 0u, params) == 1);
    if (msgLen > 0u) SSF_ASSERT(EVP_MAC_update(ctx, msg, msgLen) == 1);
    SSF_ASSERT(EVP_MAC_final(ctx, tag, &outL, SSF_POLY1305_TAG_SIZE) == 1);
    SSF_ASSERT(outL == SSF_POLY1305_TAG_SIZE);

    EVP_MAC_CTX_free(ctx);
    EVP_MAC_free(mac);
}

/* --------------------------------------------------------------------------------------------- */
/* Random fuzz over lengths around the 16-byte block: SSF one-shot and split vs OpenSSL.         */
/* --------------------------------------------------------------------------------------------- */
static void _VerifyPoly1305AgainstOpenSSLRandom(void)
{
    static const size_t lens[] = {0u, 1u, 15u, 16u, 17u, 31u, 32u, 33u, 63u, 64u, 65u, 127u, 128u,
                                  129u, 256u, 1024u, 4096u};
    uint8_t key[SSF_POLY1305_KEY_SIZE];
    uint8_t msg[4096];
    uint8_t tagSSF[SSF_POLY1305_TAG_SIZE];
    uint8_t tagSSFInc[SSF_POLY1305_TAG_SIZE];
    uint8_t tagOSSL[SSF_POLY1305_TAG_SIZE];
    size_t lIdx;
    int iter;

    for (lIdx = 0; lIdx < (sizeof(lens) / sizeof(lens[0])); lIdx++)
    {
        for (iter = 0; iter < 10; iter++)
        {
            size_t len = lens[lIdx];
            SSFPoly1305Context_t ctx = {0};

            SSF_ASSERT(RAND_bytes(key, sizeof(key)) == 1);
            if (len > 0u) SSF_ASSERT(RAND_bytes(msg, (int)len) == 1);

            SSFPoly1305Mac(len ? msg : NULL, len, key, sizeof(key), tagSSF, sizeof(tagSSF));
            _OSSLPoly1305(key, msg, len, tagOSSL);
            SSF_ASSERT(memcmp(tagSSF, tagOSSL, SSF_POLY1305_TAG_SIZE) == 0);

            /* Incremental: feed first half then second half. */
            SSFPoly1305Begin(&ctx, key, sizeof(key));
            if (len > 0u)
            {
                SSFPoly1305Update(&ctx, msg, len / 2u);
                SSFPoly1305Update(&ctx, &msg[len / 2u], len - len / 2u);
            }
            SSFPoly1305End(&ctx, tagSSFInc, sizeof(tagSSFInc));
            SSF_ASSERT(memcmp(tagSSFInc, tagOSSL, SSF_POLY1305_TAG_SIZE) == 0);
        }
    }
}
#endif /* SSF_POLY1305_OSSL_VERIFY */

/* --------------------------------------------------------------------------------------------- */
/* Poly1305 key generation, RFC 8439 Section 2.6.2 and Appendix A.4.                             */
/* --------------------------------------------------------------------------------------------- */
static void _UTRFCKats(void)
{
    static const uint8_t zeros[SSF_POLY1305_KEY_SIZE] = { 0 };
    uint8_t otk[SSF_POLY1305_KEY_SIZE];
    uint32_t i;

    for (i = 0; i < (sizeof(_rfcKatPolyKey) / sizeof(_rfcKatPolyKey[0])); i++)
    {
        const RFCKatPolyKey_t *t = &_rfcKatPolyKey[i];

        /* The key is the start of the ChaCha20 block with counter 0 (RFC 8439 2.6) */
        SSFChaCha20Encrypt(zeros, sizeof(zeros), (const uint8_t *)t->key, t->keyLen,
                           (const uint8_t *)t->nonce, t->nonceLen, 0u, otk, sizeof(otk));
        SSF_ASSERT((t->otkLen == sizeof(otk)) && (memcmp(otk, t->otk, sizeof(otk)) == 0));
    }
}

/* --------------------------------------------------------------------------------------------- */
/* RFC 8439 Section 2.5.2 test vector                                                            */
/* --------------------------------------------------------------------------------------------- */
void SSFPoly1305UnitTest(void)
{
    _UTRFCKats();

    /* RFC 8439 Section 2.5.2 */
    static const uint8_t key[] = {
        0x85, 0xd6, 0xbe, 0x78, 0x57, 0x55, 0x6d, 0x33,
        0x7f, 0x44, 0x52, 0xfe, 0x42, 0xd5, 0x06, 0xa8,
        0x01, 0x03, 0x80, 0x8a, 0xfb, 0x0d, 0xb2, 0xfd,
        0x4a, 0xbf, 0xf6, 0xaf, 0x41, 0x49, 0xf5, 0x1b
    };
    static const uint8_t msg[] = {
        0x43, 0x72, 0x79, 0x70, 0x74, 0x6f, 0x67, 0x72,
        0x61, 0x70, 0x68, 0x69, 0x63, 0x20, 0x46, 0x6f,
        0x72, 0x75, 0x6d, 0x20, 0x52, 0x65, 0x73, 0x65,
        0x61, 0x72, 0x63, 0x68, 0x20, 0x47, 0x72, 0x6f,
        0x75, 0x70
    };
    static const uint8_t expected_tag[] = {
        0xa8, 0x06, 0x1d, 0xc1, 0x30, 0x51, 0x36, 0xc6,
        0xc2, 0x2b, 0x8b, 0xaf, 0x0c, 0x01, 0x27, 0xa9
    };
    uint8_t tag[16];

    /* Test RFC 8439 Section 2.5.2 vector */
    SSFPoly1305Mac(msg, sizeof(msg), key, sizeof(key), tag, sizeof(tag));
    SSF_ASSERT(memcmp(tag, expected_tag, sizeof(expected_tag)) == 0);

    /* Empty message with r=1, s=0 must emit the all-zero tag. */
    {
        static const uint8_t zeroKey[32] = {
            0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
        };
        static const uint8_t expectedZeroTag[16] = {0};
        uint8_t emptyTag[16];

        SSFPoly1305Mac(NULL, 0, zeroKey, sizeof(zeroKey), emptyTag, sizeof(emptyTag));
        SSF_ASSERT(memcmp(emptyTag, expectedZeroTag, sizeof(expectedZeroTag)) == 0);
    }

    /* RFC 8439 Sec. A.3 TV1: all-zero key + 64-byte all-zero msg -> all-zero tag. */
    {
        static const uint8_t tv1Key[32] = {0};
        static const uint8_t tv1Msg[64] = {0};
        static const uint8_t expectedTag[16] = {0};
        uint8_t tv1Tag[16];

        SSFPoly1305Mac(tv1Msg, sizeof(tv1Msg), tv1Key, sizeof(tv1Key), tv1Tag, sizeof(tv1Tag));
        SSF_ASSERT(memcmp(tv1Tag, expectedTag, sizeof(expectedTag)) == 0);
    }

    /* RFC 8439 Sec. A.3 TV5: r=2, s=0, msg=ff x 16 wraps past 2^130 (c * 5 carry path). */
    {
        static const uint8_t tv5Key[32] = {
            0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
        };
        static const uint8_t carryMsg[16] = {
            0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
            0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF
        };
        static const uint8_t expectedTag[16] = {
            0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
        };
        uint8_t tv5Tag[16];

        SSFPoly1305Mac(carryMsg, sizeof(carryMsg), tv5Key, sizeof(tv5Key), tv5Tag, sizeof(tv5Tag));
        SSF_ASSERT(memcmp(tv5Tag, expectedTag, sizeof(expectedTag)) == 0);
    }

    /* r=0 edge (A.3 TV2 key, Sec. 2.5.2 msg): the tag is exactly s for any message. */
    {
        static const uint8_t r0Key[32] = {
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x36, 0xE5, 0xF6, 0xB5, 0xC5, 0xE0, 0x60, 0x70,
            0xF0, 0xEF, 0xCA, 0x96, 0x22, 0x7A, 0x86, 0x3E
        };
        static const uint8_t expectedTag[16] = {
            0x36, 0xE5, 0xF6, 0xB5, 0xC5, 0xE0, 0x60, 0x70,
            0xF0, 0xEF, 0xCA, 0x96, 0x22, 0x7A, 0x86, 0x3E
        };
        uint8_t r0Tag[16];

        SSFPoly1305Mac(msg, sizeof(msg), r0Key, sizeof(r0Key), r0Tag, sizeof(r0Tag));
        SSF_ASSERT(memcmp(r0Tag, expectedTag, sizeof(expectedTag)) == 0);
    }

    /* RFC 8439 Sec. A.3 TV3: r != 0, s = 0, 375-byte multi-block text (pure r mixing). */
    {
        static const uint8_t tv3Key[] = {
            0x36u, 0xE5u, 0xF6u, 0xB5u, 0xC5u, 0xE0u, 0x60u, 0x70u,
            0xF0u, 0xEFu, 0xCAu, 0x96u, 0x22u, 0x7Au, 0x86u, 0x3Eu,
            0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
            0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u
        };
        static const uint8_t text[] = {
            0x41u, 0x6Eu, 0x79u, 0x20u, 0x73u, 0x75u, 0x62u, 0x6Du,
            0x69u, 0x73u, 0x73u, 0x69u, 0x6Fu, 0x6Eu, 0x20u, 0x74u,
            0x6Fu, 0x20u, 0x74u, 0x68u, 0x65u, 0x20u, 0x49u, 0x45u,
            0x54u, 0x46u, 0x20u, 0x69u, 0x6Eu, 0x74u, 0x65u, 0x6Eu,
            0x64u, 0x65u, 0x64u, 0x20u, 0x62u, 0x79u, 0x20u, 0x74u,
            0x68u, 0x65u, 0x20u, 0x43u, 0x6Fu, 0x6Eu, 0x74u, 0x72u,
            0x69u, 0x62u, 0x75u, 0x74u, 0x6Fu, 0x72u, 0x20u, 0x66u,
            0x6Fu, 0x72u, 0x20u, 0x70u, 0x75u, 0x62u, 0x6Cu, 0x69u,
            0x63u, 0x61u, 0x74u, 0x69u, 0x6Fu, 0x6Eu, 0x20u, 0x61u,
            0x73u, 0x20u, 0x61u, 0x6Cu, 0x6Cu, 0x20u, 0x6Fu, 0x72u,
            0x20u, 0x70u, 0x61u, 0x72u, 0x74u, 0x20u, 0x6Fu, 0x66u,
            0x20u, 0x61u, 0x6Eu, 0x20u, 0x49u, 0x45u, 0x54u, 0x46u,
            0x20u, 0x49u, 0x6Eu, 0x74u, 0x65u, 0x72u, 0x6Eu, 0x65u,
            0x74u, 0x2Du, 0x44u, 0x72u, 0x61u, 0x66u, 0x74u, 0x20u,
            0x6Fu, 0x72u, 0x20u, 0x52u, 0x46u, 0x43u, 0x20u, 0x61u,
            0x6Eu, 0x64u, 0x20u, 0x61u, 0x6Eu, 0x79u, 0x20u, 0x73u,
            0x74u, 0x61u, 0x74u, 0x65u, 0x6Du, 0x65u, 0x6Eu, 0x74u,
            0x20u, 0x6Du, 0x61u, 0x64u, 0x65u, 0x20u, 0x77u, 0x69u,
            0x74u, 0x68u, 0x69u, 0x6Eu, 0x20u, 0x74u, 0x68u, 0x65u,
            0x20u, 0x63u, 0x6Fu, 0x6Eu, 0x74u, 0x65u, 0x78u, 0x74u,
            0x20u, 0x6Fu, 0x66u, 0x20u, 0x61u, 0x6Eu, 0x20u, 0x49u,
            0x45u, 0x54u, 0x46u, 0x20u, 0x61u, 0x63u, 0x74u, 0x69u,
            0x76u, 0x69u, 0x74u, 0x79u, 0x20u, 0x69u, 0x73u, 0x20u,
            0x63u, 0x6Fu, 0x6Eu, 0x73u, 0x69u, 0x64u, 0x65u, 0x72u,
            0x65u, 0x64u, 0x20u, 0x61u, 0x6Eu, 0x20u, 0x22u, 0x49u,
            0x45u, 0x54u, 0x46u, 0x20u, 0x43u, 0x6Fu, 0x6Eu, 0x74u,
            0x72u, 0x69u, 0x62u, 0x75u, 0x74u, 0x69u, 0x6Fu, 0x6Eu,
            0x22u, 0x2Eu, 0x20u, 0x53u, 0x75u, 0x63u, 0x68u, 0x20u,
            0x73u, 0x74u, 0x61u, 0x74u, 0x65u, 0x6Du, 0x65u, 0x6Eu,
            0x74u, 0x73u, 0x20u, 0x69u, 0x6Eu, 0x63u, 0x6Cu, 0x75u,
            0x64u, 0x65u, 0x20u, 0x6Fu, 0x72u, 0x61u, 0x6Cu, 0x20u,
            0x73u, 0x74u, 0x61u, 0x74u, 0x65u, 0x6Du, 0x65u, 0x6Eu,
            0x74u, 0x73u, 0x20u, 0x69u, 0x6Eu, 0x20u, 0x49u, 0x45u,
            0x54u, 0x46u, 0x20u, 0x73u, 0x65u, 0x73u, 0x73u, 0x69u,
            0x6Fu, 0x6Eu, 0x73u, 0x2Cu, 0x20u, 0x61u, 0x73u, 0x20u,
            0x77u, 0x65u, 0x6Cu, 0x6Cu, 0x20u, 0x61u, 0x73u, 0x20u,
            0x77u, 0x72u, 0x69u, 0x74u, 0x74u, 0x65u, 0x6Eu, 0x20u,
            0x61u, 0x6Eu, 0x64u, 0x20u, 0x65u, 0x6Cu, 0x65u, 0x63u,
            0x74u, 0x72u, 0x6Fu, 0x6Eu, 0x69u, 0x63u, 0x20u, 0x63u,
            0x6Fu, 0x6Du, 0x6Du, 0x75u, 0x6Eu, 0x69u, 0x63u, 0x61u,
            0x74u, 0x69u, 0x6Fu, 0x6Eu, 0x73u, 0x20u, 0x6Du, 0x61u,
            0x64u, 0x65u, 0x20u, 0x61u, 0x74u, 0x20u, 0x61u, 0x6Eu,
            0x79u, 0x20u, 0x74u, 0x69u, 0x6Du, 0x65u, 0x20u, 0x6Fu,
            0x72u, 0x20u, 0x70u, 0x6Cu, 0x61u, 0x63u, 0x65u, 0x2Cu,
            0x20u, 0x77u, 0x68u, 0x69u, 0x63u, 0x68u, 0x20u, 0x61u,
            0x72u, 0x65u, 0x20u, 0x61u, 0x64u, 0x64u, 0x72u, 0x65u,
            0x73u, 0x73u, 0x65u, 0x64u, 0x20u, 0x74u, 0x6Fu
        };
        static const uint8_t expectedTag[] = {
            0xF3u, 0x47u, 0x7Eu, 0x7Cu, 0xD9u, 0x54u, 0x17u, 0xAFu,
            0x89u, 0xA6u, 0xB8u, 0x79u, 0x4Cu, 0x31u, 0x0Cu, 0xF0u
        };
        uint8_t tv3Tag[16];

        SSFPoly1305Mac(text, sizeof(text), tv3Key, sizeof(tv3Key), tv3Tag, sizeof(tv3Tag));
        SSF_ASSERT(memcmp(tv3Tag, expectedTag, sizeof(expectedTag)) == 0);

        /* RFC 8439 Sec. A.3 TV2: same 375-byte text, r = 0, s = 36 e5..3e -> tag = s. */
        {
            static const uint8_t tv2Key[32] = {
                0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
                0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
                0x36u, 0xE5u, 0xF6u, 0xB5u, 0xC5u, 0xE0u, 0x60u, 0x70u,
                0xF0u, 0xEFu, 0xCAu, 0x96u, 0x22u, 0x7Au, 0x86u, 0x3Eu
            };
            static const uint8_t tv2Tag[16] = {
                0x36u, 0xE5u, 0xF6u, 0xB5u, 0xC5u, 0xE0u, 0x60u, 0x70u,
                0xF0u, 0xEFu, 0xCAu, 0x96u, 0x22u, 0x7Au, 0x86u, 0x3Eu
            };

            SSF_ASSERT(sizeof(text) == 375u);
            SSFPoly1305Mac(text, sizeof(text), tv2Key, sizeof(tv2Key), tv3Tag, sizeof(tv3Tag));
            SSF_ASSERT(memcmp(tv3Tag, tv2Tag, sizeof(tv2Tag)) == 0);
            SSF_ASSERT(SSFPoly1305Verify(text, sizeof(text), tv2Key, sizeof(tv2Key), tv2Tag));
        }
    }

    /* RFC 8439 Sec. A.3 TV6: r=2, s=ff x 16 -- s-addition carry through all four words. */
    {
        static const uint8_t tv6Key[] = {
            0x02u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
            0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
            0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu,
            0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu
        };
        static const uint8_t text[16] = {
            0x02u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
            0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u
        };
        static const uint8_t expectedTag[] = {
            0x03u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
            0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u
        };
        uint8_t tv6Tag[16];

        SSFPoly1305Mac(text, sizeof(text), tv6Key, sizeof(tv6Key), tv6Tag, sizeof(tv6Tag));
        SSF_ASSERT(memcmp(tv6Tag, expectedTag, sizeof(expectedTag)) == 0);
    }

    /* RFC 8439 Sec. A.3 TV7: r=1, s=0, h pushed to/past p -- constant-time h - p select. */
    {
        static const uint8_t tv7Key[] = {
            0x01u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
            0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
            0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
            0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u
        };
        static const uint8_t text[] = {
            0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu,
            0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu,
            0xF0u, 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu,
            0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu,
            0x11u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
            0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u
        };
        static const uint8_t expectedTag[] = {
            0x05u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
            0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u
        };
        uint8_t tv7Tag[16];

        SSFPoly1305Mac(text, sizeof(text), tv7Key, sizeof(tv7Key), tv7Tag, sizeof(tv7Tag));
        SSF_ASSERT(memcmp(tv7Tag, expectedTag, sizeof(expectedTag)) == 0);
    }

    /* RFC 8439 Sec. A.3 TV9: r=2, s=0, msg=fd ff..ff -- MulR c * 5 carry-back edge. */
    {
        static const uint8_t tv9Key[] = {
            0x02u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
            0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
            0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
            0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u
        };
        static const uint8_t text[] = {
            0xFDu, 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu,
            0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu
        };
        static const uint8_t expectedTag[] = {
            0xFAu, 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu,
            0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu
        };
        uint8_t tv9Tag[16];

        SSFPoly1305Mac(text, sizeof(text), tv9Key, sizeof(tv9Key), tv9Tag, sizeof(tv9Tag));
        SSF_ASSERT(memcmp(tv9Tag, expectedTag, sizeof(expectedTag)) == 0);
    }

    /* RFC 8439 Sec. A.3 TV4: 127-byte Jabberwocky text, full random-looking key. */
    {
        static const uint8_t tv4Key[32] = {
            0x1Cu, 0x92u, 0x40u, 0xA5u, 0xEBu, 0x55u, 0xD3u, 0x8Au,
            0xF3u, 0x33u, 0x88u, 0x86u, 0x04u, 0xF6u, 0xB5u, 0xF0u,
            0x47u, 0x39u, 0x17u, 0xC1u, 0x40u, 0x2Bu, 0x80u, 0x09u,
            0x9Du, 0xCAu, 0x5Cu, 0xBCu, 0x20u, 0x70u, 0x75u, 0xC0u
        };
        static const uint8_t text[] = {
            0x27u, 0x54u, 0x77u, 0x61u, 0x73u, 0x20u, 0x62u, 0x72u,
            0x69u, 0x6Cu, 0x6Cu, 0x69u, 0x67u, 0x2Cu, 0x20u, 0x61u,
            0x6Eu, 0x64u, 0x20u, 0x74u, 0x68u, 0x65u, 0x20u, 0x73u,
            0x6Cu, 0x69u, 0x74u, 0x68u, 0x79u, 0x20u, 0x74u, 0x6Fu,
            0x76u, 0x65u, 0x73u, 0x0Au, 0x44u, 0x69u, 0x64u, 0x20u,
            0x67u, 0x79u, 0x72u, 0x65u, 0x20u, 0x61u, 0x6Eu, 0x64u,
            0x20u, 0x67u, 0x69u, 0x6Du, 0x62u, 0x6Cu, 0x65u, 0x20u,
            0x69u, 0x6Eu, 0x20u, 0x74u, 0x68u, 0x65u, 0x20u, 0x77u,
            0x61u, 0x62u, 0x65u, 0x3Au, 0x0Au, 0x41u, 0x6Cu, 0x6Cu,
            0x20u, 0x6Du, 0x69u, 0x6Du, 0x73u, 0x79u, 0x20u, 0x77u,
            0x65u, 0x72u, 0x65u, 0x20u, 0x74u, 0x68u, 0x65u, 0x20u,
            0x62u, 0x6Fu, 0x72u, 0x6Fu, 0x67u, 0x6Fu, 0x76u, 0x65u,
            0x73u, 0x2Cu, 0x0Au, 0x41u, 0x6Eu, 0x64u, 0x20u, 0x74u,
            0x68u, 0x65u, 0x20u, 0x6Du, 0x6Fu, 0x6Du, 0x65u, 0x20u,
            0x72u, 0x61u, 0x74u, 0x68u, 0x73u, 0x20u, 0x6Fu, 0x75u,
            0x74u, 0x67u, 0x72u, 0x61u, 0x62u, 0x65u, 0x2Eu
        };
        static const uint8_t expectedTag[16] = {
            0x45u, 0x41u, 0x66u, 0x9Au, 0x7Eu, 0xAAu, 0xEEu, 0x61u,
            0xE7u, 0x08u, 0xDCu, 0x7Cu, 0xBCu, 0xC5u, 0xEBu, 0x62u
        };
        uint8_t tv4Tag[16];
        SSFPoly1305Context_t ctx = {0};

        SSFPoly1305Mac(text, sizeof(text), tv4Key, sizeof(tv4Key), tv4Tag, sizeof(tv4Tag));
        SSF_ASSERT(memcmp(tv4Tag, expectedTag, sizeof(expectedTag)) == 0);
        SSF_ASSERT(SSFPoly1305Verify(text, sizeof(text), tv4Key, sizeof(tv4Key), expectedTag));

        /* Streaming with an odd first chunk gives the same tag. */
        memset(tv4Tag, 0, sizeof(tv4Tag));
        SSFPoly1305Begin(&ctx, tv4Key, sizeof(tv4Key));
        SSFPoly1305Update(&ctx, text, 7u);
        SSFPoly1305Update(&ctx, &text[7], sizeof(text) - 7u);
        SSFPoly1305End(&ctx, tv4Tag, sizeof(tv4Tag));
        SSF_ASSERT(memcmp(tv4Tag, expectedTag, sizeof(expectedTag)) == 0);
    }

    /* DeInit wipes an abandoned context (key r and s included) so it can Begin again; it */
    /* also accepts a context already wiped by End or never begun (SYM-12).                */
    {
        static const uint8_t zero[sizeof(SSFPoly1305Context_t)] = {0};
        SSFPoly1305Context_t ctx = {0};
        uint8_t k[SSF_POLY1305_KEY_SIZE];
        uint8_t t[SSF_POLY1305_TAG_SIZE];

        memset(k, 0x5Au, sizeof(k));
        SSFPoly1305Begin(&ctx, k, sizeof(k));
        SSFPoly1305Update(&ctx, k, 5u);
        SSFPoly1305DeInit(&ctx);
        SSF_ASSERT(memcmp(&ctx, zero, sizeof(ctx)) == 0);
        SSFPoly1305DeInit(&ctx);
        SSF_ASSERT(memcmp(&ctx, zero, sizeof(ctx)) == 0);
        SSFPoly1305Begin(&ctx, k, sizeof(k));
        SSFPoly1305End(&ctx, t, sizeof(t));
        SSFPoly1305DeInit(&ctx);
        SSF_ASSERT_TEST(SSFPoly1305DeInit(NULL));
    }

    /* RFC 8439 Sec. A.3 TV8: r=1, s=0, polynomial result exactly 2^130 - 5 -> zero tag. */
    {
        static const uint8_t tv8Key[32] = {
            0x01u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
            0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
            0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
            0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u
        };
        static const uint8_t text[] = {
            0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu,
            0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu,
            0xFBu, 0xFEu, 0xFEu, 0xFEu, 0xFEu, 0xFEu, 0xFEu, 0xFEu,
            0xFEu, 0xFEu, 0xFEu, 0xFEu, 0xFEu, 0xFEu, 0xFEu, 0xFEu,
            0x01u, 0x01u, 0x01u, 0x01u, 0x01u, 0x01u, 0x01u, 0x01u,
            0x01u, 0x01u, 0x01u, 0x01u, 0x01u, 0x01u, 0x01u, 0x01u
        };
        static const uint8_t expectedTag[16] = {
            0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
            0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u
        };
        uint8_t tv8Tag[16];
        SSFPoly1305Context_t ctx = {0};

        SSFPoly1305Mac(text, sizeof(text), tv8Key, sizeof(tv8Key), tv8Tag, sizeof(tv8Tag));
        SSF_ASSERT(memcmp(tv8Tag, expectedTag, sizeof(expectedTag)) == 0);
        SSF_ASSERT(SSFPoly1305Verify(text, sizeof(text), tv8Key, sizeof(tv8Key), expectedTag));

        /* Streaming with an odd first chunk gives the same tag. */
        memset(tv8Tag, 0, sizeof(tv8Tag));
        SSFPoly1305Begin(&ctx, tv8Key, sizeof(tv8Key));
        SSFPoly1305Update(&ctx, text, 7u);
        SSFPoly1305Update(&ctx, &text[7], sizeof(text) - 7u);
        SSFPoly1305End(&ctx, tv8Tag, sizeof(tv8Tag));
        SSF_ASSERT(memcmp(tv8Tag, expectedTag, sizeof(expectedTag)) == 0);
    }

    /* RFC 8439 Sec. A.3 TV10: 5*H+L-type reduction gives a 131-bit intermediate result. */
    {
        static const uint8_t tv10Key[32] = {
            0x01u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
            0x04u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
            0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
            0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u
        };
        static const uint8_t text[] = {
            0xE3u, 0x35u, 0x94u, 0xD7u, 0x50u, 0x5Eu, 0x43u, 0xB9u,
            0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
            0x33u, 0x94u, 0xD7u, 0x50u, 0x5Eu, 0x43u, 0x79u, 0xCDu,
            0x01u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
            0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
            0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
            0x01u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
            0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u
        };
        static const uint8_t expectedTag[16] = {
            0x14u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
            0x55u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u
        };
        uint8_t tv10Tag[16];
        SSFPoly1305Context_t ctx = {0};

        SSFPoly1305Mac(text, sizeof(text), tv10Key, sizeof(tv10Key), tv10Tag, sizeof(tv10Tag));
        SSF_ASSERT(memcmp(tv10Tag, expectedTag, sizeof(expectedTag)) == 0);
        SSF_ASSERT(SSFPoly1305Verify(text, sizeof(text), tv10Key, sizeof(tv10Key), expectedTag));

        /* Streaming with an odd first chunk gives the same tag. */
        memset(tv10Tag, 0, sizeof(tv10Tag));
        SSFPoly1305Begin(&ctx, tv10Key, sizeof(tv10Key));
        SSFPoly1305Update(&ctx, text, 7u);
        SSFPoly1305Update(&ctx, &text[7], sizeof(text) - 7u);
        SSFPoly1305End(&ctx, tv10Tag, sizeof(tv10Tag));
        SSF_ASSERT(memcmp(tv10Tag, expectedTag, sizeof(expectedTag)) == 0);
    }

    /* RFC 8439 Sec. A.3 TV11: 5*H+L-type reduction gives a 131-bit final result. */
    {
        static const uint8_t tv11Key[32] = {
            0x01u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
            0x04u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
            0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
            0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u
        };
        static const uint8_t text[] = {
            0xE3u, 0x35u, 0x94u, 0xD7u, 0x50u, 0x5Eu, 0x43u, 0xB9u,
            0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
            0x33u, 0x94u, 0xD7u, 0x50u, 0x5Eu, 0x43u, 0x79u, 0xCDu,
            0x01u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
            0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
            0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u
        };
        static const uint8_t expectedTag[16] = {
            0x13u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
            0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u
        };
        uint8_t tv11Tag[16];
        SSFPoly1305Context_t ctx = {0};

        SSFPoly1305Mac(text, sizeof(text), tv11Key, sizeof(tv11Key), tv11Tag, sizeof(tv11Tag));
        SSF_ASSERT(memcmp(tv11Tag, expectedTag, sizeof(expectedTag)) == 0);
        SSF_ASSERT(SSFPoly1305Verify(text, sizeof(text), tv11Key, sizeof(tv11Key), expectedTag));

        /* Streaming with an odd first chunk gives the same tag. */
        memset(tv11Tag, 0, sizeof(tv11Tag));
        SSFPoly1305Begin(&ctx, tv11Key, sizeof(tv11Key));
        SSFPoly1305Update(&ctx, text, 7u);
        SSFPoly1305Update(&ctx, &text[7], sizeof(text) - 7u);
        SSFPoly1305End(&ctx, tv11Tag, sizeof(tv11Tag));
        SSF_ASSERT(memcmp(tv11Tag, expectedTag, sizeof(expectedTag)) == 0);
    }

    /* End zeroizes the whole context (key-derived r, s, accumulator, buffer and magic). */
    {
        SSFPoly1305Context_t ctx;
        uint8_t zeros[sizeof(SSFPoly1305Context_t)];
        uint8_t zTag[16];

        memset(zeros, 0, sizeof(zeros));
        memset(&ctx, 0, sizeof(ctx));
        SSFPoly1305Begin(&ctx, key, sizeof(key));
        SSFPoly1305Update(&ctx, msg, 5u); /* leave a partial block buffered */
        SSF_ASSERT(memcmp(&ctx, zeros, sizeof(ctx)) != 0);
        SSFPoly1305End(&ctx, zTag, sizeof(zTag));
        SSF_ASSERT(memcmp(&ctx, zeros, sizeof(ctx)) == 0);

        /* Same after a block-aligned message (no partial block at End). */
        SSFPoly1305Begin(&ctx, key, sizeof(key));
        SSFPoly1305Update(&ctx, msg, 32u);
        SSFPoly1305End(&ctx, zTag, sizeof(zTag));
        SSF_ASSERT(memcmp(&ctx, zeros, sizeof(ctx)) == 0);
    }

    /* Streaming Begin/Update/End must match one-shot Mac for several chunkings. */
    {
        SSFPoly1305Context_t ctx = {0};
        uint8_t streamTag[16];
        size_t i;

        /* Single Update over the whole message -- should match Mac exactly. */
        SSFPoly1305Begin(&ctx, key, sizeof(key));
        SSFPoly1305Update(&ctx, msg, sizeof(msg));
        SSFPoly1305End(&ctx, streamTag, sizeof(streamTag));
        SSF_ASSERT(memcmp(streamTag, expected_tag, sizeof(expected_tag)) == 0);

        /* Byte-by-byte Update -- exercises the partial-block drain on every single call. */
        SSFPoly1305Begin(&ctx, key, sizeof(key));
        for (i = 0; i < sizeof(msg); i++) SSFPoly1305Update(&ctx, &msg[i], 1u);
        SSFPoly1305End(&ctx, streamTag, sizeof(streamTag));
        SSF_ASSERT(memcmp(streamTag, expected_tag, sizeof(expected_tag)) == 0);

        /* Boundary-straddling chunks 1, 15, 17, 1 (total 34 = sizeof(msg)). */
        SSFPoly1305Begin(&ctx, key, sizeof(key));
        SSFPoly1305Update(&ctx, &msg[0],  1u);
        SSFPoly1305Update(&ctx, &msg[1],  15u);
        SSFPoly1305Update(&ctx, &msg[16], 17u);
        SSFPoly1305Update(&ctx, &msg[33], 1u);
        SSFPoly1305End(&ctx, streamTag, sizeof(streamTag));
        SSF_ASSERT(memcmp(streamTag, expected_tag, sizeof(expected_tag)) == 0);

        /* Zero-length Updates mixed with real ones -- must be a no-op. */
        SSFPoly1305Begin(&ctx, key, sizeof(key));
        SSFPoly1305Update(&ctx, NULL, 0u);
        SSFPoly1305Update(&ctx, msg, 10u);
        SSFPoly1305Update(&ctx, NULL, 0u);
        SSFPoly1305Update(&ctx, &msg[10], sizeof(msg) - 10u);
        SSFPoly1305Update(&ctx, NULL, 0u);
        SSFPoly1305End(&ctx, streamTag, sizeof(streamTag));
        SSF_ASSERT(memcmp(streamTag, expected_tag, sizeof(expected_tag)) == 0);

        /* Begin/End with no data -- tag should equal s (for this RFC vector, nonzero). */
        {
            uint8_t emptyStreamTag[16];
            uint8_t emptyOneShotTag[16];
            SSFPoly1305Begin(&ctx, key, sizeof(key));
            SSFPoly1305End(&ctx, emptyStreamTag, sizeof(emptyStreamTag));
            SSFPoly1305Mac(NULL, 0u, key, sizeof(key), emptyOneShotTag, sizeof(emptyOneShotTag));
            SSF_ASSERT(memcmp(emptyStreamTag, emptyOneShotTag, sizeof(emptyStreamTag)) == 0);
        }
    }

    /* An oversized tag buffer must leave bytes 16..N-1 untouched. */
    {
        uint8_t oversizedTag[32];
        size_t i;

        memset(oversizedTag, 0xCCu, sizeof(oversizedTag));
        SSFPoly1305Mac(msg, sizeof(msg), key, sizeof(key), oversizedTag, sizeof(oversizedTag));
        SSF_ASSERT(memcmp(oversizedTag, expected_tag, 16u) == 0);
        for (i = 16u; i < sizeof(oversizedTag); i++) SSF_ASSERT(oversizedTag[i] == 0xCCu);
    }

    /* Length walk 0..32: one-shot Mac and byte-by-byte streaming give the same tag. */
    {
        static const uint8_t walkKey[32] = {
            0xABu, 0xCDu, 0xEFu, 0x01u, 0x23u, 0x45u, 0x67u, 0x89u,
            0xFEu, 0xDCu, 0xBAu, 0x98u, 0x76u, 0x54u, 0x32u, 0x10u,
            0x11u, 0x22u, 0x33u, 0x44u, 0x55u, 0x66u, 0x77u, 0x88u,
            0x99u, 0xAAu, 0xBBu, 0xCCu, 0xDDu, 0xEEu, 0xFFu, 0x00u
        };
        uint8_t walkMsg[33];
        uint8_t macTag[16];
        uint8_t streamTag[16];
        SSFPoly1305Context_t walkCtx = {0};
        size_t len;
        size_t i;

        for (i = 0; i < sizeof(walkMsg); i++) walkMsg[i] = (uint8_t)((i * 7u + 0x5Au) & 0xFFu);

        for (len = 0; len <= 32u; len++)
        {
            SSFPoly1305Mac(len ? walkMsg : NULL, len, walkKey, sizeof(walkKey),
                           macTag, sizeof(macTag));

            SSFPoly1305Begin(&walkCtx, walkKey, sizeof(walkKey));
            for (i = 0; i < len; i++) SSFPoly1305Update(&walkCtx, &walkMsg[i], 1u);
            SSFPoly1305End(&walkCtx, streamTag, sizeof(streamTag));

            SSF_ASSERT(memcmp(macTag, streamTag, 16u) == 0);
        }
    }

    /* Every 2-chunk split point 0..64 of a 64-byte message must match one-shot Mac. */
    {
        static const uint8_t splitKey[32] = {
            0x10u, 0x21u, 0x32u, 0x43u, 0x54u, 0x65u, 0x76u, 0x87u,
            0x98u, 0xA9u, 0xBAu, 0xCBu, 0xDCu, 0xEDu, 0xFEu, 0x0Fu,
            0xF0u, 0xE1u, 0xD2u, 0xC3u, 0xB4u, 0xA5u, 0x96u, 0x87u,
            0x78u, 0x69u, 0x5Au, 0x4Bu, 0x3Cu, 0x2Du, 0x1Eu, 0x0Fu
        };
        uint8_t splitMsg[64];
        uint8_t splitMacTag[16];
        uint8_t splitStreamTag[16];
        SSFPoly1305Context_t splitCtx = {0};
        size_t splitPoint;
        size_t i;

        for (i = 0; i < sizeof(splitMsg); i++) splitMsg[i] = (uint8_t)((i * 13u + 0xA3u) & 0xFFu);

        SSFPoly1305Mac(splitMsg, sizeof(splitMsg), splitKey, sizeof(splitKey),
                       splitMacTag, sizeof(splitMacTag));

        for (splitPoint = 0; splitPoint <= sizeof(splitMsg); splitPoint++)
        {
            SSFPoly1305Begin(&splitCtx, splitKey, sizeof(splitKey));
            SSFPoly1305Update(&splitCtx, splitMsg, splitPoint);
            SSFPoly1305Update(&splitCtx, &splitMsg[splitPoint], sizeof(splitMsg) - splitPoint);
            SSFPoly1305End(&splitCtx, splitStreamTag, sizeof(splitStreamTag));
            SSF_ASSERT(memcmp(splitStreamTag, splitMacTag, 16u) == 0);
        }
    }

    /* SSFPoly1305Verify: positive correctness -- RFC 8439 Sec. 2.5.2 vector accepts. */
    {
        SSF_ASSERT(SSFPoly1305Verify(msg, sizeof(msg), key, sizeof(key), expected_tag) == true);
    }

    /* SSFPoly1305Verify: a single-bit flip in any of the 16 bytes rejects. */
    {
        uint8_t wrongTag[16];
        size_t i;

        memcpy(wrongTag, expected_tag, sizeof(wrongTag));
        wrongTag[0] ^= 0x01u;
        SSF_ASSERT(SSFPoly1305Verify(msg, sizeof(msg), key, sizeof(key), wrongTag) == false);

        /* Flip every byte position once to confirm the compare looks at all 16 bytes. */
        for (i = 0; i < 16u; i++)
        {
            memcpy(wrongTag, expected_tag, sizeof(wrongTag));
            wrongTag[i] ^= 0x80u;
            SSF_ASSERT(SSFPoly1305Verify(msg, sizeof(msg), key, sizeof(key), wrongTag) == false);
        }
    }

    /* SSFPoly1305Verify: round-trip -- Mac followed by Verify of the computed tag accepts. */
    {
        uint8_t computedTag[16];

        /* Empty message round-trip. */
        SSFPoly1305Mac(NULL, 0u, key, sizeof(key), computedTag, sizeof(computedTag));
        SSF_ASSERT(SSFPoly1305Verify(NULL, 0u, key, sizeof(key), computedTag) == true);

        /* Multi-block round-trip with deterministic message content. */
        {
            uint8_t multiBlockMsg[64];
            size_t i;
            for (i = 0; i < sizeof(multiBlockMsg); i++) multiBlockMsg[i] = (uint8_t)(i ^ 0xA5u);
            SSFPoly1305Mac(multiBlockMsg, sizeof(multiBlockMsg), key, sizeof(key),
                           computedTag, sizeof(computedTag));
            SSF_ASSERT(SSFPoly1305Verify(multiBlockMsg, sizeof(multiBlockMsg), key, sizeof(key),
                                         computedTag) == true);
        }
    }

    /* SSFPoly1305Verify DBC: msg NULL only with msgLen 0; key and expectedTag non-NULL. */
    {
        static const uint8_t scratchKey[32] = {0};
        static const uint8_t scratchMsg[16] = {0};
        static const uint8_t scratchTag[16] = {0};

        SSF_ASSERT_TEST(SSFPoly1305Verify(NULL, 1u, scratchKey, sizeof(scratchKey), scratchTag));
        SSF_ASSERT_TEST(SSFPoly1305Verify(scratchMsg, sizeof(scratchMsg), NULL, sizeof(scratchKey),
                                          scratchTag));
        SSF_ASSERT_TEST(SSFPoly1305Verify(scratchMsg, sizeof(scratchMsg), scratchKey, 0u,
                                          scratchTag));
        SSF_ASSERT_TEST(SSFPoly1305Verify(scratchMsg, sizeof(scratchMsg), scratchKey, 31u,
                                          scratchTag));
        SSF_ASSERT_TEST(SSFPoly1305Verify(scratchMsg, sizeof(scratchMsg), scratchKey, 33u,
                                          scratchTag));
        SSF_ASSERT_TEST(SSFPoly1305Verify(scratchMsg, sizeof(scratchMsg), scratchKey,
                                          sizeof(scratchKey), NULL));

        /* msg == NULL with msgLen == 0 is permitted; the result is unconstrained. */
        (void)SSFPoly1305Verify(NULL, 0u, scratchKey, sizeof(scratchKey), scratchTag);
    }

    /* Context-magic checks reject sequences other than Begin -> (Update*) -> End. */
    {
        SSFPoly1305Context_t ctx = {0};
        uint8_t scratchTag[16];

        /* Begin must refuse a context that is already initialised. */
        SSFPoly1305Begin(&ctx, key, sizeof(key));
        SSF_ASSERT_TEST(SSFPoly1305Begin(&ctx, key, sizeof(key)));
        SSFPoly1305End(&ctx, scratchTag, sizeof(scratchTag));   /* End wipes ctx -> magic == 0. */

        /* Begin must refuse a context filled with non-zero garbage (requires magic == 0). */
        memset(&ctx, 0xC3u, sizeof(ctx));
        SSF_ASSERT_TEST(SSFPoly1305Begin(&ctx, key, sizeof(key)));
        memset(&ctx, 0, sizeof(ctx));   /* restore zero-init for the cases below */

        /* Update / End must refuse an uninitialised context (magic == 0). */
        SSF_ASSERT_TEST(SSFPoly1305Update(&ctx, msg, sizeof(msg)));
        SSF_ASSERT_TEST(SSFPoly1305End(&ctx, scratchTag, sizeof(scratchTag)));

        /* End wipes ctx, so a second Update / End on it must assert (no silent tag = s). */
        SSFPoly1305Begin(&ctx, key, sizeof(key));
        SSFPoly1305End(&ctx, scratchTag, sizeof(scratchTag));
        SSF_ASSERT_TEST(SSFPoly1305Update(&ctx, msg, 1u));
        SSF_ASSERT_TEST(SSFPoly1305End(&ctx, scratchTag, sizeof(scratchTag)));
    }

    /* SSFPoly1305Begin DBC: ctx non-NULL; key non-NULL with length SSF_POLY1305_KEY_SIZE. */
    {
        SSFPoly1305Context_t scratchCtx = {0};
        static const uint8_t scratchKey[32] = {0};

        SSF_ASSERT_TEST(SSFPoly1305Begin(NULL, scratchKey, sizeof(scratchKey)));
        SSF_ASSERT_TEST(SSFPoly1305Begin(&scratchCtx, NULL, sizeof(scratchKey)));
        SSF_ASSERT_TEST(SSFPoly1305Begin(&scratchCtx, scratchKey, 0u));
        SSF_ASSERT_TEST(SSFPoly1305Begin(&scratchCtx, scratchKey, 1u));
        SSF_ASSERT_TEST(SSFPoly1305Begin(&scratchCtx, scratchKey, 31u));
        SSF_ASSERT_TEST(SSFPoly1305Begin(&scratchCtx, scratchKey, 33u));
        SSF_ASSERT_TEST(SSFPoly1305Begin(&scratchCtx, scratchKey, 64u));
        /* scratchCtx remains zero-init since every assert fires before Begin sets magic. */
    }

    /* SSFPoly1305Update DBC: ctx non-NULL and initialised; msg NULL only with msgLen 0. */
    {
        SSFPoly1305Context_t scratchCtx = {0};
        static const uint8_t scratchKey[32] = {0};
        static const uint8_t scratchMsg[8] = {0};
        uint8_t scratchTag[16];

        SSFPoly1305Begin(&scratchCtx, scratchKey, sizeof(scratchKey));
        SSF_ASSERT_TEST(SSFPoly1305Update(NULL, scratchMsg, sizeof(scratchMsg)));
        SSF_ASSERT_TEST(SSFPoly1305Update(&scratchCtx, NULL, 1u));

        /* Permitted edge: NULL msg with msgLen == 0 must not assert. */
        SSFPoly1305Update(&scratchCtx, NULL, 0u);

        /* Successful End wipes the still-initialised ctx so it goes out of scope clean. */
        SSFPoly1305End(&scratchCtx, scratchTag, sizeof(scratchTag));
    }

    /* SSFPoly1305End DBC: ctx initialised; tag non-NULL; tagSize >= SSF_POLY1305_TAG_SIZE. */
    {
        SSFPoly1305Context_t scratchCtx = {0};
        static const uint8_t scratchKey[32] = {0};
        uint8_t scratchTag[16];

        SSFPoly1305Begin(&scratchCtx, scratchKey, sizeof(scratchKey));
        SSF_ASSERT_TEST(SSFPoly1305End(NULL, scratchTag, sizeof(scratchTag)));
        SSF_ASSERT_TEST(SSFPoly1305End(&scratchCtx, NULL, sizeof(scratchTag)));
        SSF_ASSERT_TEST(SSFPoly1305End(&scratchCtx, scratchTag, 0u));
        SSF_ASSERT_TEST(SSFPoly1305End(&scratchCtx, scratchTag, 1u));
        SSF_ASSERT_TEST(SSFPoly1305End(&scratchCtx, scratchTag, 15u));

        /* Successful End to clean up the still-initialised ctx. */
        SSFPoly1305End(&scratchCtx, scratchTag, sizeof(scratchTag));
    }

    /* SSFPoly1305Mac DBC: each contract violation must assert. */
    {
        static const uint8_t scratchKey[32] = {0};
        static const uint8_t scratchMsg[8] = {0};
        uint8_t scratchTag[16];

        SSF_ASSERT_TEST(SSFPoly1305Mac(NULL, 1u, scratchKey, sizeof(scratchKey),
                                       scratchTag, sizeof(scratchTag)));
        SSF_ASSERT_TEST(SSFPoly1305Mac(scratchMsg, sizeof(scratchMsg), NULL, sizeof(scratchKey),
                                       scratchTag, sizeof(scratchTag)));
        SSF_ASSERT_TEST(SSFPoly1305Mac(scratchMsg, sizeof(scratchMsg), scratchKey, 0u,
                                       scratchTag, sizeof(scratchTag)));
        SSF_ASSERT_TEST(SSFPoly1305Mac(scratchMsg, sizeof(scratchMsg), scratchKey, 31u,
                                       scratchTag, sizeof(scratchTag)));
        SSF_ASSERT_TEST(SSFPoly1305Mac(scratchMsg, sizeof(scratchMsg), scratchKey, 33u,
                                       scratchTag, sizeof(scratchTag)));
        SSF_ASSERT_TEST(SSFPoly1305Mac(scratchMsg, sizeof(scratchMsg), scratchKey,
                                       sizeof(scratchKey), NULL, sizeof(scratchTag)));
        SSF_ASSERT_TEST(SSFPoly1305Mac(scratchMsg, sizeof(scratchMsg), scratchKey,
                                       sizeof(scratchKey), scratchTag, 0u));
        SSF_ASSERT_TEST(SSFPoly1305Mac(scratchMsg, sizeof(scratchMsg), scratchKey,
                                       sizeof(scratchKey), scratchTag, 15u));

        /* Permitted edge: NULL msg with msgLen == 0 must not assert. */
        SSFPoly1305Mac(NULL, 0u, scratchKey, sizeof(scratchKey), scratchTag, sizeof(scratchTag));
    }

#if SSF_POLY1305_OSSL_VERIFY == 1
    _VerifyPoly1305AgainstOpenSSLRandom();
#endif
}

#endif /* SSF_CONFIG_POLY1305_UNIT_TEST */
