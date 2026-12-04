/* --------------------------------------------------------------------------------------------- */
/* Small System Framework                                                                        */
/*                                                                                               */
/* ssfaescmac_ut.c                                                                               */
/* Provides unit tests for the ssfaescmac AES-CMAC module.                                       */
/*                                                                                               */
/* Vectors: RFC 4493 Section 4; NIST CMAC examples (AES_CMAC.pdf) for AES-192/256.               */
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
#include "ssfaescmac.h"
#include "ssfcrypt.h"
#include "wycheproof_aescmac.h"

/* Cross-validate against OpenSSL when libcrypto is linked, else the spec vectors cover it. */
#if (SSF_CONFIG_HAVE_OPENSSL == 1) && (SSF_CONFIG_AESCMAC_UNIT_TEST == 1)
#define SSF_AESCMAC_OSSL_VERIFY 1
#else
#define SSF_AESCMAC_OSSL_VERIFY 0
#endif

#if SSF_AESCMAC_OSSL_VERIFY == 1
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <openssl/params.h>
#endif

#if SSF_CONFIG_AESCMAC_UNIT_TEST == 1

/* --------------------------------------------------------------------------------------------- */
/* Vectors.                                                                                      */
/* --------------------------------------------------------------------------------------------- */
/* Message shared by RFC 4493 Section 4 and the NIST CMAC examples (first 0/16/20/40/64 bytes). */
static const uint8_t _msg[64] = {
    0x6bu, 0xc1u, 0xbeu, 0xe2u, 0x2eu, 0x40u, 0x9fu, 0x96u,
    0xe9u, 0x3du, 0x7eu, 0x11u, 0x73u, 0x93u, 0x17u, 0x2au,
    0xaeu, 0x2du, 0x8au, 0x57u, 0x1eu, 0x03u, 0xacu, 0x9cu,
    0x9eu, 0xb7u, 0x6fu, 0xacu, 0x45u, 0xafu, 0x8eu, 0x51u,
    0x30u, 0xc8u, 0x1cu, 0x46u, 0xa3u, 0x5cu, 0xe4u, 0x11u,
    0xe5u, 0xfbu, 0xc1u, 0x19u, 0x1au, 0x0au, 0x52u, 0xefu,
    0xf6u, 0x9fu, 0x24u, 0x45u, 0xdfu, 0x4fu, 0x9bu, 0x17u,
    0xadu, 0x2bu, 0x41u, 0x7bu, 0xe6u, 0x6cu, 0x37u, 0x10u
};

#define _NUM_LENS (5u)
static const size_t _lens[_NUM_LENS] = { 0u, 16u, 20u, 40u, 64u };

typedef struct
{
    size_t keyLen;
    uint8_t key[32];
    uint8_t k1[16];
    uint8_t k2[16];
    uint8_t tag[_NUM_LENS][16];   /* Tags for _lens[]. */
} _CMACVector_t;

/* AES-128: RFC 4493 Section 4 (L, K1, K2; lengths 0, 16, 40, 64) and NIST examples (length 20). */
/* AES-192 / AES-256: NIST CMAC examples (K1, K2; lengths 0, 16, 20, 64). The 40-byte tags for   */
/* AES-192 / AES-256 are the SP 800-38B (2005) appendix examples, confirmed with OpenSSL 4.0.3.  */
static const _CMACVector_t _vectors[3] = {
    {
        16u,
        { 0x2bu, 0x7eu, 0x15u, 0x16u, 0x28u, 0xaeu, 0xd2u, 0xa6u,
          0xabu, 0xf7u, 0x15u, 0x88u, 0x09u, 0xcfu, 0x4fu, 0x3cu },
        { 0xfbu, 0xeeu, 0xd6u, 0x18u, 0x35u, 0x71u, 0x33u, 0x66u,
          0x7cu, 0x85u, 0xe0u, 0x8fu, 0x72u, 0x36u, 0xa8u, 0xdeu },
        { 0xf7u, 0xddu, 0xacu, 0x30u, 0x6au, 0xe2u, 0x66u, 0xccu,
          0xf9u, 0x0bu, 0xc1u, 0x1eu, 0xe4u, 0x6du, 0x51u, 0x3bu },
        {
            { 0xbbu, 0x1du, 0x69u, 0x29u, 0xe9u, 0x59u, 0x37u, 0x28u,
              0x7fu, 0xa3u, 0x7du, 0x12u, 0x9bu, 0x75u, 0x67u, 0x46u },
            { 0x07u, 0x0au, 0x16u, 0xb4u, 0x6bu, 0x4du, 0x41u, 0x44u,
              0xf7u, 0x9bu, 0xddu, 0x9du, 0xd0u, 0x4au, 0x28u, 0x7cu },
            { 0x7du, 0x85u, 0x44u, 0x9eu, 0xa6u, 0xeau, 0x19u, 0xc8u,
              0x23u, 0xa7u, 0xbfu, 0x78u, 0x83u, 0x7du, 0xfau, 0xdeu },
            { 0xdfu, 0xa6u, 0x67u, 0x47u, 0xdeu, 0x9au, 0xe6u, 0x30u,
              0x30u, 0xcau, 0x32u, 0x61u, 0x14u, 0x97u, 0xc8u, 0x27u },
            { 0x51u, 0xf0u, 0xbeu, 0xbfu, 0x7eu, 0x3bu, 0x9du, 0x92u,
              0xfcu, 0x49u, 0x74u, 0x17u, 0x79u, 0x36u, 0x3cu, 0xfeu }
        }
    },
    {
        24u,
        { 0x8eu, 0x73u, 0xb0u, 0xf7u, 0xdau, 0x0eu, 0x64u, 0x52u,
          0xc8u, 0x10u, 0xf3u, 0x2bu, 0x80u, 0x90u, 0x79u, 0xe5u,
          0x62u, 0xf8u, 0xeau, 0xd2u, 0x52u, 0x2cu, 0x6bu, 0x7bu },
        { 0x44u, 0x8au, 0x5bu, 0x1cu, 0x93u, 0x51u, 0x4bu, 0x27u,
          0x3eu, 0xe6u, 0x43u, 0x9du, 0xd4u, 0xdau, 0xa2u, 0x96u },
        { 0x89u, 0x14u, 0xb6u, 0x39u, 0x26u, 0xa2u, 0x96u, 0x4eu,
          0x7du, 0xccu, 0x87u, 0x3bu, 0xa9u, 0xb5u, 0x45u, 0x2cu },
        {
            { 0xd1u, 0x7du, 0xdfu, 0x46u, 0xadu, 0xaau, 0xcdu, 0xe5u,
              0x31u, 0xcau, 0xc4u, 0x83u, 0xdeu, 0x7au, 0x93u, 0x67u },
            { 0x9eu, 0x99u, 0xa7u, 0xbfu, 0x31u, 0xe7u, 0x10u, 0x90u,
              0x06u, 0x62u, 0xf6u, 0x5eu, 0x61u, 0x7cu, 0x51u, 0x84u },
            { 0x3du, 0x75u, 0xc1u, 0x94u, 0xedu, 0x96u, 0x07u, 0x04u,
              0x44u, 0xa9u, 0xfau, 0x7eu, 0xc7u, 0x40u, 0xecu, 0xf8u },
            { 0x8au, 0x1du, 0xe5u, 0xbeu, 0x2eu, 0xb3u, 0x1au, 0xadu,
              0x08u, 0x9au, 0x82u, 0xe6u, 0xeeu, 0x90u, 0x8bu, 0x0eu },
            { 0xa1u, 0xd5u, 0xdfu, 0x0eu, 0xedu, 0x79u, 0x0fu, 0x79u,
              0x4du, 0x77u, 0x58u, 0x96u, 0x59u, 0xf3u, 0x9au, 0x11u }
        }
    },
    {
        32u,
        { 0x60u, 0x3du, 0xebu, 0x10u, 0x15u, 0xcau, 0x71u, 0xbeu,
          0x2bu, 0x73u, 0xaeu, 0xf0u, 0x85u, 0x7du, 0x77u, 0x81u,
          0x1fu, 0x35u, 0x2cu, 0x07u, 0x3bu, 0x61u, 0x08u, 0xd7u,
          0x2du, 0x98u, 0x10u, 0xa3u, 0x09u, 0x14u, 0xdfu, 0xf4u },
        { 0xcau, 0xd1u, 0xedu, 0x03u, 0x29u, 0x9eu, 0xedu, 0xacu,
          0x2eu, 0x9au, 0x99u, 0x80u, 0x86u, 0x21u, 0x50u, 0x2fu },
        { 0x95u, 0xa3u, 0xdau, 0x06u, 0x53u, 0x3du, 0xdbu, 0x58u,
          0x5du, 0x35u, 0x33u, 0x01u, 0x0cu, 0x42u, 0xa0u, 0xd9u },
        {
            { 0x02u, 0x89u, 0x62u, 0xf6u, 0x1bu, 0x7bu, 0xf8u, 0x9eu,
              0xfcu, 0x6bu, 0x55u, 0x1fu, 0x46u, 0x67u, 0xd9u, 0x83u },
            { 0x28u, 0xa7u, 0x02u, 0x3fu, 0x45u, 0x2eu, 0x8fu, 0x82u,
              0xbdu, 0x4bu, 0xf2u, 0x8du, 0x8cu, 0x37u, 0xc3u, 0x5cu },
            { 0x15u, 0x67u, 0x27u, 0xdcu, 0x08u, 0x78u, 0x94u, 0x4au,
              0x02u, 0x3cu, 0x1fu, 0xe0u, 0x3bu, 0xadu, 0x6du, 0x93u },
            { 0xaau, 0xf3u, 0xd8u, 0xf1u, 0xdeu, 0x56u, 0x40u, 0xc2u,
              0x32u, 0xf5u, 0xb1u, 0x69u, 0xb9u, 0xc9u, 0x11u, 0xe6u },
            { 0xe1u, 0x99u, 0x21u, 0x90u, 0x54u, 0x9fu, 0x6eu, 0xd5u,
              0x69u, 0x6au, 0x2cu, 0x05u, 0x6cu, 0x31u, 0x54u, 0x10u }
        }
    }
};

/* --------------------------------------------------------------------------------------------- */
/* Scrub hook: every buffer reported must already be all zero.                                   */
/* --------------------------------------------------------------------------------------------- */
static uint32_t _scrubCalls;
static uint32_t _scrubDirty;

static void _ScrubCheck(const void *buf, size_t len)
{
    const uint8_t *b = (const uint8_t *)buf;
    size_t i;

    _scrubCalls++;
    for (i = 0; i < len; i++)
    {
        if (b[i] != 0u) { _scrubDirty++; break; }
    }
}

/* Returns true when all n bytes at p are zero. */
static bool _IsZero(const void *p, size_t n)
{
    const uint8_t *b = (const uint8_t *)p;
    size_t i;

    for (i = 0; i < n; i++)
    {
        if (b[i] != 0u) return false;
    }
    return true;
}

/* Incremental CMAC with the message split into up to three pieces at s1 <= s2. */
static void _CMACSplit3(const _CMACVector_t *v, const uint8_t *msg, size_t len, size_t s1,
                        size_t s2, uint8_t tag[16])
{
    SSFAESCMACContext_t ctx = {0};

    SSFAESCMACBegin(&ctx, v->key, v->keyLen);
    SSFAESCMACUpdate(&ctx, msg, s1);
    SSFAESCMACUpdate(&ctx, msg + s1, s2 - s1);
    SSFAESCMACUpdate(&ctx, msg + s2, len - s2);
    SSFAESCMACEnd(&ctx, tag, 16u);
}

#if SSF_AESCMAC_OSSL_VERIFY == 1
/* --------------------------------------------------------------------------------------------- */
/* OpenSSL cross-check (black-box oracle only).                                                  */
/* --------------------------------------------------------------------------------------------- */
static void _OSSLCMAC(const uint8_t *key, size_t keyLen, const uint8_t *msg, size_t msgLen,
                      uint8_t tag[16])
{
    EVP_MAC *mac = EVP_MAC_fetch(NULL, "CMAC", NULL);
    EVP_MAC_CTX *ctx;
    OSSL_PARAM params[3];
    size_t outL = 0;
    const char *cipher = (keyLen == 16u) ? "AES-128-CBC" :
                         ((keyLen == 24u) ? "AES-192-CBC" : "AES-256-CBC");

    SSF_ASSERT(mac != NULL);
    ctx = EVP_MAC_CTX_new(mac);
    SSF_ASSERT(ctx != NULL);
    params[0] = OSSL_PARAM_construct_utf8_string("cipher", (char *)cipher, 0);
    params[1] = OSSL_PARAM_construct_octet_string("key", (void *)key, keyLen);
    params[2] = OSSL_PARAM_construct_end();
    SSF_ASSERT(EVP_MAC_init(ctx, NULL, 0u, params) == 1);
    if (msgLen > 0u) SSF_ASSERT(EVP_MAC_update(ctx, msg, msgLen) == 1);
    SSF_ASSERT(EVP_MAC_final(ctx, tag, &outL, 16u) == 1);
    SSF_ASSERT(outL == 16u);
    EVP_MAC_CTX_free(ctx);
    EVP_MAC_free(mac);
}

/* Random keys, lengths and split points: one-shot and incremental equal OpenSSL. */
static void _VerifyAESCMACAgainstOpenSSLRandom(void)
{
    static const size_t keyLens[3] = { 16u, 24u, 32u };
    uint8_t key[32];
    uint8_t msg[300];
    uint8_t tagSSF[16];
    uint8_t tagOSSL[16];
    uint8_t r[4];
    uint32_t iter;
    size_t len;
    size_t s1;
    size_t s2;
    SSFAESCMACContext_t ctx;

    for (iter = 0; iter < 600u; iter++)
    {
        size_t keyLen = keyLens[iter % 3u];

        SSF_ASSERT(RAND_bytes(key, (int)keyLen) == 1);
        SSF_ASSERT(RAND_bytes(r, sizeof(r)) == 1);
        len = (size_t)((((uint32_t)r[0] << 8) | r[1]) % (sizeof(msg) + 1u));
        SSF_ASSERT(RAND_bytes(msg, sizeof(msg)) == 1);
        s1 = (len == 0u) ? 0u : (size_t)(r[2] % (len + 1u));
        s2 = s1 + ((len == s1) ? 0u : (size_t)(r[3] % (len - s1 + 1u)));

        _OSSLCMAC(key, keyLen, msg, len, tagOSSL);
        SSFAESCMAC(key, keyLen, msg, len, tagSSF, sizeof(tagSSF));
        SSF_ASSERT(memcmp(tagSSF, tagOSSL, 16u) == 0);

        memset(&ctx, 0, sizeof(ctx));
        SSFAESCMACBegin(&ctx, key, keyLen);
        SSFAESCMACUpdate(&ctx, msg, s1);
        SSFAESCMACUpdate(&ctx, msg + s1, s2 - s1);
        SSFAESCMACUpdate(&ctx, msg + s2, len - s2);
        SSFAESCMACEnd(&ctx, tagSSF, sizeof(tagSSF));
        SSF_ASSERT(memcmp(tagSSF, tagOSSL, 16u) == 0);
    }
}
#endif /* SSF_AESCMAC_OSSL_VERIFY */

/* --------------------------------------------------------------------------------------------- */
/* Unit test entry.                                                                              */
/* --------------------------------------------------------------------------------------------- */
void SSFAESCMACUnitTest(void)
{
    size_t vi;
    size_t li;

    /* T1: subkeys for all three key sizes; both dbl branches (RFC 4493: L MSB 0, K1 MSB 1). */
    for (vi = 0; vi < 3u; vi++)
    {
        const _CMACVector_t *v = &_vectors[vi];
        SSFAESCMACContext_t ctx = {0};

        SSFAESCMACBegin(&ctx, v->key, v->keyLen);
        SSF_ASSERT(memcmp(ctx.k1, v->k1, 16u) == 0);
        SSF_ASSERT(memcmp(ctx.k2, v->k2, 16u) == 0);
        SSF_ASSERT(ctx.xLen == 0u);
        SSFAESCMACDeInit(&ctx);
    }
    {
        static const uint8_t l[16] = { 0x7du, 0xf7u, 0x6bu, 0x0cu, 0x1au, 0xb8u, 0x99u, 0xb3u,
                                       0x3eu, 0x42u, 0xf0u, 0x47u, 0xb9u, 0x1bu, 0x54u, 0x6fu };
        uint8_t b[16];
        uint8_t e[16];

        memcpy(b, l, 16u);
        _SSFAESCMACDbl(b);
        SSF_ASSERT(memcmp(b, _vectors[0].k1, 16u) == 0);
        _SSFAESCMACDbl(b);
        SSF_ASSERT(memcmp(b, _vectors[0].k2, 16u) == 0);

        /* MSB only: shifts out entirely, leaving Rb. */
        memset(b, 0, 16u); b[0] = 0x80u;
        memset(e, 0, 16u); e[15] = 0x87u;
        _SSFAESCMACDbl(b);
        SSF_ASSERT(memcmp(b, e, 16u) == 0);

        /* LSB only: plain shift, no reduction. */
        memset(b, 0, 16u); b[15] = 0x01u;
        memset(e, 0, 16u); e[15] = 0x02u;
        _SSFAESCMACDbl(b);
        SSF_ASSERT(memcmp(b, e, 16u) == 0);

        /* Carry crosses every byte boundary. */
        memset(b, 0x80u, 16u);
        memset(e, 0x01u, 16u); e[0] = 0x01u; e[15] = (uint8_t)(0x00u ^ 0x87u);
        _SSFAESCMACDbl(b);
        SSF_ASSERT(memcmp(b, e, 16u) == 0);

        /* All ones: 0xff..fe xor 0x87. */
        memset(b, 0xffu, 16u);
        memset(e, 0xffu, 16u); e[15] = (uint8_t)(0xfeu ^ 0x87u);
        _SSFAESCMACDbl(b);
        SSF_ASSERT(memcmp(b, e, 16u) == 0);
    }

    /* T2 / T3: one-shot spec vectors, all key sizes and lengths. */
    for (vi = 0; vi < 3u; vi++)
    {
        for (li = 0; li < _NUM_LENS; li++)
        {
            uint8_t tag[16];

            memset(tag, 0xa5u, sizeof(tag));
            SSFAESCMAC(_vectors[vi].key, _vectors[vi].keyLen, _msg, _lens[li], tag, sizeof(tag));
            SSF_ASSERT(memcmp(tag, _vectors[vi].tag[li], 16u) == 0);
        }
    }
    /* Empty message may pass msg == NULL. */
    {
        uint8_t tag[16];

        SSFAESCMAC(_vectors[0].key, 16u, NULL, 0u, tag, sizeof(tag));
        SSF_ASSERT(memcmp(tag, _vectors[0].tag[0], 16u) == 0);
    }

    /* T4: incremental equals one-shot / the vector at every split, for all key sizes. */
    for (vi = 0; vi < 3u; vi++)
    {
        const _CMACVector_t *v = &_vectors[vi];
        uint8_t ref[16];
        uint8_t tag[16];
        size_t len;
        size_t s1;
        size_t s2;

        /* Every single split point of every length 0..64. */
        for (len = 0; len <= sizeof(_msg); len++)
        {
            SSFAESCMAC(v->key, v->keyLen, _msg, len, ref, sizeof(ref));
            for (s1 = 0; s1 <= len; s1++)
            {
                _CMACSplit3(v, _msg, len, s1, s1, tag);
                SSF_ASSERT(memcmp(tag, ref, 16u) == 0);
            }
        }

        /* Every pair of split points of the 64-byte message. */
        for (s1 = 0; s1 <= sizeof(_msg); s1++)
        {
            for (s2 = s1; s2 <= sizeof(_msg); s2++)
            {
                _CMACSplit3(v, _msg, sizeof(_msg), s1, s2, tag);
                SSF_ASSERT(memcmp(tag, v->tag[_NUM_LENS - 1u], 16u) == 0);
            }
        }

        /* Byte at a time, with zero-length Updates interleaved (NULL allowed when len 0). */
        for (li = 0; li < _NUM_LENS; li++)
        {
            SSFAESCMACContext_t ctx = {0};
            size_t i;

            SSFAESCMACBegin(&ctx, v->key, v->keyLen);
            SSFAESCMACUpdate(&ctx, NULL, 0u);
            for (i = 0; i < _lens[li]; i++)
            {
                SSFAESCMACUpdate(&ctx, &_msg[i], 1u);
                SSFAESCMACUpdate(&ctx, _msg, 0u);
            }
            SSFAESCMACEnd(&ctx, tag, sizeof(tag));
            SSF_ASSERT(memcmp(tag, v->tag[li], 16u) == 0);
        }
    }

    /* T5: truncation keeps the leading tagSize bytes and leaves the rest of the buffer alone. */
    for (vi = 0; vi < 3u; vi++)
    {
        size_t tagSize;

        for (tagSize = SSF_AESCMAC_TAG_MIN_SIZE; tagSize <= SSF_AESCMAC_TAG_MAX_SIZE; tagSize++)
        {
            uint8_t buf[20];
            SSFAESCMACContext_t ctx = {0};
            size_t i;

            memset(buf, 0xa5u, sizeof(buf));
            SSFAESCMAC(_vectors[vi].key, _vectors[vi].keyLen, _msg, 40u, buf, tagSize);
            SSF_ASSERT(memcmp(buf, _vectors[vi].tag[3], tagSize) == 0);
            for (i = tagSize; i < sizeof(buf); i++) SSF_ASSERT(buf[i] == 0xa5u);

            memset(buf, 0xa5u, sizeof(buf));
            SSFAESCMACBegin(&ctx, _vectors[vi].key, _vectors[vi].keyLen);
            SSFAESCMACUpdate(&ctx, _msg, 40u);
            SSFAESCMACEnd(&ctx, buf, tagSize);
            SSF_ASSERT(memcmp(buf, _vectors[vi].tag[3], tagSize) == 0);
            for (i = tagSize; i < sizeof(buf); i++) SSF_ASSERT(buf[i] == 0xa5u);
        }
    }

    /* T6: zeroization after End and DeInit; scrub hook sees wiped secret locals. */
    {
        SSFAESCMACContext_t ctx = {0};
        uint8_t tag[16];

        SSFAESCMACBegin(&ctx, _vectors[2].key, 32u);
        SSFAESCMACUpdate(&ctx, _msg, 20u);
        SSFAESCMACEnd(&ctx, tag, sizeof(tag));
        SSF_ASSERT(_IsZero(&ctx, sizeof(ctx)));

        SSFAESCMACBegin(&ctx, _vectors[2].key, 32u);
        SSFAESCMACUpdate(&ctx, _msg, 20u);
        SSFAESCMACDeInit(&ctx);
        SSF_ASSERT(_IsZero(&ctx, sizeof(ctx)));

        _scrubCalls = 0u;
        _scrubDirty = 0u;
        _SSFAESCMACScrubTestHook = _ScrubCheck;
        SSFAESCMACBegin(&ctx, _vectors[1].key, 24u);       /* wipes L */
        SSF_ASSERT(_scrubCalls == 1u);
        SSFAESCMACUpdate(&ctx, _msg, 64u);
        SSFAESCMACEnd(&ctx, tag, 8u);                       /* wipes the full tag */
        SSF_ASSERT(_scrubCalls == 2u);
        SSFAESCMAC(_vectors[0].key, 16u, _msg, 16u, tag, 12u);
        SSF_ASSERT(_scrubCalls == 4u);
        _SSFAESCMACScrubTestHook = NULL;
        SSF_ASSERT(_scrubDirty == 0u);
    }

    /* T7: EndRestart gives each message's tag under one key schedule; key state is kept. */
    for (vi = 0; vi < 3u; vi++)
    {
        const _CMACVector_t *v = &_vectors[vi];
        SSFAESCMACContext_t ctx = {0};
        SSFAESCMACContext_t snap;
        uint8_t tag[16];

        SSFAESCMACBegin(&ctx, v->key, v->keyLen);
        memcpy(&snap, &ctx, sizeof(ctx));
        for (li = 0; li < _NUM_LENS; li++)
        {
            SSFAESCMACUpdate(&ctx, _msg, _lens[li]);
            _SSFAESCMACEndRestart(&ctx, tag);
            SSF_ASSERT(memcmp(tag, v->tag[li], 16u) == 0);
            SSF_ASSERT(memcmp(&ctx.sched, &snap.sched, sizeof(ctx.sched)) == 0);
            SSF_ASSERT(memcmp(ctx.k1, snap.k1, 16u) == 0);
            SSF_ASSERT(memcmp(ctx.k2, snap.k2, 16u) == 0);
            SSF_ASSERT(_IsZero(ctx.x, sizeof(ctx.x)));
            SSF_ASSERT(ctx.xLen == 0u);
            SSF_ASSERT(ctx.magic == snap.magic);
        }
        /* After a restart, a regular End still works and zeroizes. */
        SSFAESCMACUpdate(&ctx, _msg, 16u);
        SSFAESCMACEnd(&ctx, tag, sizeof(tag));
        SSF_ASSERT(memcmp(tag, v->tag[1], 16u) == 0);
        SSF_ASSERT(_IsZero(&ctx, sizeof(ctx)));
        SSFCryptSecureZero(&snap, sizeof(snap));
    }

    /* T8: DBC. */
    {
        SSFAESCMACContext_t ctx = {0};
        uint8_t key[16] = {0};
        uint8_t tag[16];

        /* Begin arguments. */
        SSF_ASSERT_TEST(SSFAESCMACBegin(NULL, key, sizeof(key)));
        SSF_ASSERT_TEST(SSFAESCMACBegin(&ctx, NULL, sizeof(key)));
        SSF_ASSERT_TEST(SSFAESCMACBegin(&ctx, key, 0u));
        SSF_ASSERT_TEST(SSFAESCMACBegin(&ctx, key, 8u));
        SSF_ASSERT_TEST(SSFAESCMACBegin(&ctx, key, 17u));
        SSF_ASSERT_TEST(SSFAESCMACBegin(&ctx, key, 25u));
        SSF_ASSERT_TEST(SSFAESCMACBegin(&ctx, key, 33u));

        /* Never begun. */
        memset(&ctx, 0, sizeof(ctx));
        SSF_ASSERT_TEST(SSFAESCMACUpdate(&ctx, _msg, 1u));
        SSF_ASSERT_TEST(SSFAESCMACEnd(&ctx, tag, sizeof(tag)));
        SSF_ASSERT_TEST(SSFAESCMACDeInit(&ctx));
        SSF_ASSERT_TEST(_SSFAESCMACEndRestart(&ctx, tag));

        /* Begun: bad arguments, double Begin. */
        SSFAESCMACBegin(&ctx, key, sizeof(key));
        SSF_ASSERT_TEST(SSFAESCMACBegin(&ctx, key, sizeof(key)));
        SSF_ASSERT_TEST(SSFAESCMACUpdate(NULL, _msg, 1u));
        SSF_ASSERT_TEST(SSFAESCMACUpdate(&ctx, NULL, 1u));
        SSF_ASSERT_TEST(SSFAESCMACEnd(NULL, tag, sizeof(tag)));
        SSF_ASSERT_TEST(SSFAESCMACEnd(&ctx, NULL, sizeof(tag)));
        SSF_ASSERT_TEST(SSFAESCMACEnd(&ctx, tag, 7u));
        SSF_ASSERT_TEST(SSFAESCMACEnd(&ctx, tag, 17u));
        SSF_ASSERT_TEST(_SSFAESCMACEndRestart(NULL, tag));
        SSF_ASSERT_TEST(_SSFAESCMACEndRestart(&ctx, NULL));
        SSF_ASSERT_TEST(SSFAESCMACDeInit(NULL));

        /* After End and after DeInit. */
        SSFAESCMACEnd(&ctx, tag, sizeof(tag));
        SSF_ASSERT_TEST(SSFAESCMACUpdate(&ctx, _msg, 1u));
        SSF_ASSERT_TEST(SSFAESCMACEnd(&ctx, tag, sizeof(tag)));
        SSF_ASSERT_TEST(SSFAESCMACDeInit(&ctx));
        SSFAESCMACBegin(&ctx, key, sizeof(key));
        SSFAESCMACDeInit(&ctx);
        SSF_ASSERT_TEST(SSFAESCMACUpdate(&ctx, _msg, 1u));
        SSF_ASSERT_TEST(SSFAESCMACEnd(&ctx, tag, sizeof(tag)));
        SSF_ASSERT_TEST(SSFAESCMACDeInit(&ctx));

        /* One-shot arguments. */
        SSF_ASSERT_TEST(SSFAESCMAC(NULL, sizeof(key), _msg, 1u, tag, sizeof(tag)));
        SSF_ASSERT_TEST(SSFAESCMAC(key, 0u, _msg, 1u, tag, sizeof(tag)));
        SSF_ASSERT_TEST(SSFAESCMAC(key, 17u, _msg, 1u, tag, sizeof(tag)));
        SSF_ASSERT_TEST(SSFAESCMAC(key, sizeof(key), NULL, 1u, tag, sizeof(tag)));
        SSF_ASSERT_TEST(SSFAESCMAC(key, sizeof(key), _msg, 1u, NULL, sizeof(tag)));
        SSF_ASSERT_TEST(SSFAESCMAC(key, sizeof(key), _msg, 1u, tag, 7u));
        SSF_ASSERT_TEST(SSFAESCMAC(key, sizeof(key), _msg, 1u, tag, 17u));

        /* Dbl argument. */
        SSF_ASSERT_TEST(_SSFAESCMACDbl(NULL));
    }

    /* T9: Wycheproof: a valid tag matches, an invalid one does not; incremental agrees. */
    {
        size_t wi;

        for (wi = 0; wi < SSF_WYCHEPROOF_AESCMAC_N; wi++)
        {
            const SSFWycheproofAESCMACTest_t *w = &_wpAESCMAC[wi];
            SSFAESCMACContext_t ctx = {0};
            uint8_t tag[16];
            uint8_t tag2[16];
            size_t half = (size_t)w->msgLen / 2u;

            SSFAESCMAC(w->key, w->keyLen, w->msg, w->msgLen, tag, sizeof(tag));
            SSF_ASSERT((memcmp(tag, w->tag, 16u) == 0) == w->valid);

            SSFAESCMACBegin(&ctx, w->key, w->keyLen);
            SSFAESCMACUpdate(&ctx, w->msg, half);
            SSFAESCMACUpdate(&ctx, w->msg + half, (size_t)w->msgLen - half);
            SSFAESCMACEnd(&ctx, tag2, sizeof(tag2));
            SSF_ASSERT(memcmp(tag, tag2, 16u) == 0);
        }
    }

    /* T10: Begin fully re-initializes a context that is not live but not zero. */
    {
        SSFAESCMACContext_t ctx = {0};
        SSFAESCMACContext_t stale;
        uint8_t tag[16];

        SSFAESCMACBegin(&ctx, _vectors[2].key, 32u);
        SSFAESCMACUpdate(&ctx, _msg, 20u);
        memcpy(&stale, &ctx, sizeof(ctx));
        SSFAESCMACDeInit(&ctx);

        /* Stale schedule (its magic still set), subkeys, x and xLen; only the magic cleared. */
        memcpy(&ctx, &stale, sizeof(ctx));
        ctx.magic = 0u;
        SSFAESCMACBegin(&ctx, _vectors[0].key, 16u);
        SSFAESCMACUpdate(&ctx, _msg, 40u);
        SSFAESCMACEnd(&ctx, tag, sizeof(tag));
        SSF_ASSERT(memcmp(tag, _vectors[0].tag[3], 16u) == 0);
        SSFCryptSecureZero(&stale, sizeof(stale));
    }

#if SSF_AESCMAC_OSSL_VERIFY == 1
    _VerifyAESCMACAgainstOpenSSLRandom();
#endif
}
#endif /* SSF_CONFIG_AESCMAC_UNIT_TEST */
