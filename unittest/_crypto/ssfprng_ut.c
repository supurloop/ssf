/* --------------------------------------------------------------------------------------------- */
/* Small System Framework                                                                        */
/*                                                                                               */
/* ssfprng_ut.c                                                                                  */
/* Provides unit test for cryptographically secure capable pseudo random number generator (PRNG).*/
/*                                                                                               */
/* BSD-3-Clause License                                                                          */
/* Copyright 2022 Supurloop Software LLC                                                         */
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
#include <stdio.h>
#include <stdlib.h>
#include "ssfprng.h"
#include "ssfassert.h"

/* --------------------------------------------------------------------------------------------- */
/* Performs unit test on PRNG external interface.                                                */
/* --------------------------------------------------------------------------------------------- */
/* Wipe hook recorder (TLS audit N6): counts wipes and bytes, and whether all left zeros */
extern void (*_ssfprngScrubTestHook)(const void *buf, size_t len);
static uint32_t _utWipeCount;
static size_t _utWipeBytes;
static bool _utWipeAllZero;

/* Records one wipe */
static void _UTPRNGWipeHook(const void *buf, size_t len)
{
    const uint8_t *b = (const uint8_t *)buf;
    size_t i;

    _utWipeCount++;
    _utWipeBytes += len;
    for (i = 0; i < len; i++)
    {
        /* Is this byte left nonzero? */
        if (b[i] != 0u) _utWipeAllZero = false;
    }
}

/* Starts recording wipes */
static void _UTPRNGWipeStart(void)
{
    _utWipeCount = 0;
    _utWipeBytes = 0;
    _utWipeAllZero = true;
    _ssfprngScrubTestHook = _UTPRNGWipeHook;
}

/* Stops recording; asserts count wipes of bytes bytes in all, every one left zero */
static void _UTPRNGWipeCheck(uint32_t count, size_t bytes)
{
    _ssfprngScrubTestHook = NULL;
    SSF_ASSERT(_utWipeCount == count);
    SSF_ASSERT(_utWipeBytes == bytes);
    SSF_ASSERT(_utWipeAllZero);
}

void SSFPRNGUnitTest(void)
{
    SSFPRNGContext_t context;
    SSFPRNGContext_t contextZero;
    uint8_t entropy[SSF_PRNG_ENTROPY_SIZE] = { 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14,
                                               15 };
    uint8_t random[SSF_PRNG_RANDOM_MAX_SIZE];
    size_t i;
    uint64_t lastCount;

    SSF_ASSERT_TEST(SSFPRNGInitContext(NULL, entropy, sizeof(entropy)));
    SSF_ASSERT_TEST(SSFPRNGInitContext(&context, NULL, sizeof(entropy)));
    SSF_ASSERT_TEST(SSFPRNGInitContext(&context, entropy, sizeof(entropy) - 1));
    SSF_ASSERT_TEST(SSFPRNGInitContext(&context, entropy, sizeof(entropy) + 1));
    SSF_ASSERT_TEST(SSFPRNGInitContext(&context, entropy, 0));

    SSF_ASSERT_TEST(SSFPRNGDeInitContext(NULL));
    /* ReInit needs a seeded context: it mixes the old key in */
    memset(&context, 0, sizeof(context));
    SSF_ASSERT_TEST(SSFPRNGReInitContext(&context, entropy, sizeof(entropy)));
    SSF_ASSERT_TEST(SSFPRNGReInitContext(NULL, entropy, sizeof(entropy)));
    memset(&context, 0, sizeof(context));
    SSF_ASSERT_TEST(SSFPRNGDeInitContext(&context));

    SSF_ASSERT_TEST(SSFPRNGGetRandom(NULL, random, sizeof(random)));
    SSF_ASSERT_TEST(SSFPRNGGetRandom(&context, NULL, sizeof(random)));
    SSF_ASSERT_TEST(SSFPRNGGetRandom(&context, random, 0));
    SSF_ASSERT_TEST(SSFPRNGGetRandom(&context, random, sizeof(random) + 1));
    SSF_ASSERT_TEST(SSFPRNGGetRandom(&context, random, sizeof(random)));

    SSFPRNGInitContext(&context, entropy, sizeof(entropy));

    for (i = 1; i <= SSF_PRNG_RANDOM_MAX_SIZE; i++)
    {
        lastCount = context.count;
        SSFPRNGGetRandom(&context, random, i);
        SSF_ASSERT((lastCount + 1) == context.count);
    }

    SSFPRNGDeInitContext(&context);
    memset(&contextZero, 0, sizeof(contextZero));
    SSF_ASSERT(memcmp(&context, &contextZero, sizeof(context)) == 0);

    /* Same entropy produces deterministic (repeatable) output */
    {
        SSFPRNGContext_t ctx1;
        SSFPRNGContext_t ctx2;
        uint8_t r1[SSF_PRNG_RANDOM_MAX_SIZE];
        uint8_t r2[SSF_PRNG_RANDOM_MAX_SIZE];

        SSFPRNGInitContext(&ctx1, entropy, sizeof(entropy));
        SSFPRNGInitContext(&ctx2, entropy, sizeof(entropy));
        SSFPRNGGetRandom(&ctx1, r1, sizeof(r1));
        SSFPRNGGetRandom(&ctx2, r2, sizeof(r2));
        SSF_ASSERT(memcmp(r1, r2, sizeof(r1)) == 0);
        SSFPRNGDeInitContext(&ctx1);
        SSFPRNGDeInitContext(&ctx2);
    }

    /* Different entropy produces different output */
    {
        SSFPRNGContext_t ctx1;
        SSFPRNGContext_t ctx2;
        uint8_t e1[SSF_PRNG_ENTROPY_SIZE] = {0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15};
        uint8_t e2[SSF_PRNG_ENTROPY_SIZE] = {15, 14, 13, 12, 11, 10, 9, 8, 7, 6, 5, 4, 3, 2, 1, 0};
        uint8_t r1[SSF_PRNG_RANDOM_MAX_SIZE];
        uint8_t r2[SSF_PRNG_RANDOM_MAX_SIZE];

        SSFPRNGInitContext(&ctx1, e1, sizeof(e1));
        SSFPRNGInitContext(&ctx2, e2, sizeof(e2));
        SSFPRNGGetRandom(&ctx1, r1, sizeof(r1));
        SSFPRNGGetRandom(&ctx2, r2, sizeof(r2));
        SSF_ASSERT(memcmp(r1, r2, sizeof(r1)) != 0);
        SSFPRNGDeInitContext(&ctx1);
        SSFPRNGDeInitContext(&ctx2);
    }

    /* SSFPRNGReInitContext changes output with new entropy */
    {
        SSFPRNGContext_t ctx;
        uint8_t e1[SSF_PRNG_ENTROPY_SIZE] = {0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15};
        uint8_t e2[SSF_PRNG_ENTROPY_SIZE] = {0xFF, 0xFE, 0xFD, 0xFC, 0xFB, 0xFA, 0xF9, 0xF8,
                                              0xF7, 0xF6, 0xF5, 0xF4, 0xF3, 0xF2, 0xF1, 0xF0};
        uint8_t r1[SSF_PRNG_RANDOM_MAX_SIZE];
        uint8_t r2[SSF_PRNG_RANDOM_MAX_SIZE];

        SSFPRNGInitContext(&ctx, e1, sizeof(e1));
        SSFPRNGGetRandom(&ctx, r1, sizeof(r1));
        SSFPRNGReInitContext(&ctx, e2, sizeof(e2));
        SSFPRNGGetRandom(&ctx, r2, sizeof(r2));
        SSF_ASSERT(memcmp(r1, r2, sizeof(r1)) != 0);
        SSFPRNGDeInitContext(&ctx);
    }

    /* Consecutive GetRandom calls produce different output */
    {
        SSFPRNGContext_t ctx;
        uint8_t r1[SSF_PRNG_RANDOM_MAX_SIZE];
        uint8_t r2[SSF_PRNG_RANDOM_MAX_SIZE];
        uint8_t r3[SSF_PRNG_RANDOM_MAX_SIZE];

        SSFPRNGInitContext(&ctx, entropy, sizeof(entropy));
        SSFPRNGGetRandom(&ctx, r1, sizeof(r1));
        SSFPRNGGetRandom(&ctx, r2, sizeof(r2));
        SSFPRNGGetRandom(&ctx, r3, sizeof(r3));
        SSF_ASSERT(memcmp(r1, r2, sizeof(r1)) != 0);
        SSF_ASSERT(memcmp(r2, r3, sizeof(r2)) != 0);
        SSF_ASSERT(memcmp(r1, r3, sizeof(r1)) != 0);
        SSFPRNGDeInitContext(&ctx);
    }

    /* (Hardening) Backtracking resistance: GetRandom re-keys, so the key changes per draw. */
    {
        SSFPRNGContext_t ctx;
        uint8_t seedKey[SSF_PRNG_ENTROPY_SIZE] = {0, 1, 2, 3, 4, 5, 6, 7,
                                                  8, 9, 10, 11, 12, 13, 14, 15};
        uint8_t out[SSF_PRNG_RANDOM_MAX_SIZE];

        SSFPRNGInitContext(&ctx, seedKey, sizeof(seedKey));
        SSF_ASSERT(memcmp(ctx.entropy, seedKey, sizeof(seedKey)) == 0);
        SSFPRNGGetRandom(&ctx, out, sizeof(out));
        SSF_ASSERT(memcmp(ctx.entropy, seedKey, sizeof(seedKey)) != 0);
        SSFPRNGDeInitContext(&ctx);
    }

    /* Random output is non-trivial (not all zeros) */
    {
        SSFPRNGContext_t ctx;
        uint8_t r[SSF_PRNG_RANDOM_MAX_SIZE];
        uint8_t zeros[SSF_PRNG_RANDOM_MAX_SIZE];

        memset(zeros, 0, sizeof(zeros));
        SSFPRNGInitContext(&ctx, entropy, sizeof(entropy));
        SSFPRNGGetRandom(&ctx, r, sizeof(r));
        SSF_ASSERT(memcmp(r, zeros, sizeof(r)) != 0);
        SSFPRNGDeInitContext(&ctx);
    }

    /* AUDIT PRNG-1/PRNG-2/KEYGEN-1: count from 0, BE count, AES key size (KATs: openssl enc). */
    {
#if (SSF_EC_CONFIG_ENABLE_P384 == 1) || (SSF_RSA_CONFIG_ENABLE_4096 == 1) || \
    (SSF_PRNG_CONFIG_KEY_BITS == 256)
        static const uint32_t expectBits = 256u;
        static const uint8_t out1Known[SSF_PRNG_RANDOM_MAX_SIZE] = {
            0xF2u, 0x90u, 0x00u, 0xB6u, 0x2Au, 0x49u, 0x9Fu, 0xD0u,
            0xA9u, 0xF3u, 0x9Au, 0x6Au, 0xDDu, 0x2Eu, 0x77u, 0x80u
        };
        static const uint8_t out2Known[SSF_PRNG_RANDOM_MAX_SIZE] = {
            0x86u, 0x9Cu, 0xE1u, 0xC4u, 0xDCu, 0xB5u, 0x47u, 0x8Du,
            0xD8u, 0x31u, 0xDBu, 0x73u, 0xC7u, 0xB2u, 0xF2u, 0x0Du
        };
        static const uint8_t reseedKnown[SSF_PRNG_RANDOM_MAX_SIZE] = {
            0xE9u, 0xCCu, 0x57u, 0xD0u, 0x38u, 0x61u, 0xD6u, 0x6Eu,
            0xD7u, 0x22u, 0x6Eu, 0x03u, 0xE4u, 0x3Cu, 0x79u, 0x5Fu
        };
#else
        static const uint32_t expectBits = 128u;
        static const uint8_t out1Known[SSF_PRNG_RANDOM_MAX_SIZE] = {
            0xC6u, 0xA1u, 0x3Bu, 0x37u, 0x87u, 0x8Fu, 0x5Bu, 0x82u,
            0x6Fu, 0x4Fu, 0x81u, 0x62u, 0xA1u, 0xC8u, 0xD8u, 0x79u
        };
        static const uint8_t out2Known[SSF_PRNG_RANDOM_MAX_SIZE] = {
            0xB6u, 0xD3u, 0x90u, 0x3Fu, 0xA2u, 0xA8u, 0x7Au, 0x2Du,
            0x49u, 0x75u, 0x8Cu, 0x7Fu, 0xACu, 0x67u, 0x91u, 0xF7u
        };
        static const uint8_t reseedKnown[SSF_PRNG_RANDOM_MAX_SIZE] = {
            0x6Eu, 0x72u, 0xBDu, 0x89u, 0xC5u, 0xE4u, 0x13u, 0x0Bu,
            0x0Au, 0xFBu, 0x0Cu, 0x03u, 0xCEu, 0x7Du, 0x51u, 0x0Bu
        };
#endif
        SSFPRNGContext_t ctx;
        uint8_t entropyKnown[SSF_PRNG_ENTROPY_SIZE];
        uint8_t otherSeed[SSF_PRNG_ENTROPY_SIZE];
        uint8_t knownRandom[SSF_PRNG_RANDOM_MAX_SIZE];
        size_t k;

        /* The seed size follows the derived key size. */
        SSF_ASSERT(((uint32_t)SSF_PRNG_ENTROPY_SIZE * 8u) == expectBits);

        for (k = 0; k < sizeof(entropyKnown); k++) entropyKnown[k] = (uint8_t)k;
        for (k = 0; k < sizeof(otherSeed); k++) otherSeed[k] = (uint8_t)(0xF0u - k);

        SSFPRNGInitContext(&ctx, entropyKnown, sizeof(entropyKnown));
        SSF_ASSERT(ctx.count == 0u);

        SSFPRNGGetRandom(&ctx, knownRandom, sizeof(knownRandom));
        SSF_ASSERT(memcmp(knownRandom, out1Known, sizeof(knownRandom)) == 0);
        SSFPRNGGetRandom(&ctx, knownRandom, sizeof(knownRandom));
        SSF_ASSERT(memcmp(knownRandom, out2Known, sizeof(knownRandom)) == 0);
        SSF_ASSERT(ctx.count == 2u);

        /* HASH-06: ReInit mixes: key_i = AES_key(BE count || 0x03 + i || 0) XOR seed_i, count */
        /* 0 (reseedKnown: Python cryptography AES as oracle, model checked on out1/out2). */
        SSFPRNGReInitContext(&ctx, otherSeed, sizeof(otherSeed));
        SSF_ASSERT(ctx.count == 0u);
        SSFPRNGGetRandom(&ctx, knownRandom, sizeof(knownRandom));
        SSF_ASSERT(memcmp(knownRandom, reseedKnown, sizeof(knownRandom)) == 0);

        /* Init still replaces the state: the documented stream restarts. */
        SSFPRNGInitContext(&ctx, entropyKnown, sizeof(entropyKnown));
        SSFPRNGGetRandom(&ctx, knownRandom, sizeof(knownRandom));
        SSF_ASSERT(memcmp(knownRandom, out1Known, sizeof(knownRandom)) == 0);

        SSFPRNGDeInitContext(&ctx);
    }

    /* The stack scrub in GetRandom must not disturb deterministic output for the same seed. */
    {
        SSFPRNGContext_t ctxA;
        SSFPRNGContext_t ctxB;
        uint8_t rA[SSF_PRNG_RANDOM_MAX_SIZE];
        uint8_t rB[SSF_PRNG_RANDOM_MAX_SIZE];

        SSFPRNGInitContext(&ctxA, entropy, sizeof(entropy));
        SSFPRNGGetRandom(&ctxA, rA, sizeof(rA));

        /* Extra calls exercise the scrub path before ctxB's first call is compared. */
        {
            uint8_t scratch[SSF_PRNG_RANDOM_MAX_SIZE];
            SSFPRNGGetRandom(&ctxA, scratch, sizeof(scratch));
            SSFPRNGGetRandom(&ctxA, scratch, 1u);
            SSFPRNGGetRandom(&ctxA, scratch, 7u);
        }

        SSFPRNGInitContext(&ctxB, entropy, sizeof(entropy));
        SSFPRNGGetRandom(&ctxB, rB, sizeof(rB));
        SSF_ASSERT(memcmp(rA, rB, sizeof(rA)) == 0);

        SSFPRNGDeInitContext(&ctxA);
        SSFPRNGDeInitContext(&ctxB);
    }

    /* TLS audit N6: each function wipes its key-bearing locals, DeInit the whole context */
    {
        SSFPRNGContext_t ctx;
        SSFPRNGContext_t ctxZero;
        uint8_t r[SSF_PRNG_RANDOM_MAX_SIZE];

        SSFPRNGInitContext(&ctx, entropy, sizeof(entropy));
        _UTPRNGWipeStart();
        SSFPRNGGetRandom(&ctx, r, sizeof(r));
        _UTPRNGWipeCheck(3u, (2u * SSF_AES_BLOCK_SIZE) + SSF_PRNG_ENTROPY_SIZE);
        _UTPRNGWipeStart();
        SSFPRNGReInitContext(&ctx, entropy, sizeof(entropy));
        _UTPRNGWipeCheck(2u, SSF_AES_BLOCK_SIZE + SSF_PRNG_ENTROPY_SIZE);
        _UTPRNGWipeStart();
        SSFPRNGDeInitContext(&ctx);
        _UTPRNGWipeCheck(1u, sizeof(ctx));
        memset(&ctxZero, 0, sizeof(ctxZero));
        SSF_ASSERT(memcmp(&ctx, &ctxZero, sizeof(ctx)) == 0);
    }
}
