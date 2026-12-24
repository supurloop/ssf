/* --------------------------------------------------------------------------------------------- */
/* Small System Framework                                                                        */
/*                                                                                               */
/* ssfmlkem_ut.c                                                                                 */
/* Provides unit test for the ML-KEM interface                                                   */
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
#include <stdio.h>
#include <string.h>
#include "ssfassert.h"
#include "ssfmlkem.h"
#include "ssfsha3.h"

#if (SSF_CONFIG_HAVE_OPENSSL == 1) && (SSF_CONFIG_MLKEM_UNIT_TEST == 1)
#include <openssl/opensslv.h>
/* Are the OpenSSL headers 3.5 or later, the first with ML-KEM (OSSL_PKEY_PARAM_ML_KEM_SEED)? */
#if OPENSSL_VERSION_NUMBER >= 0x30500000L
/* Yes, cross-check against OpenSSL */
#define SSF_MLKEM_OSSL_VERIFY 1
#include <openssl/evp.h>
#include <openssl/params.h>
#include <openssl/core_names.h>
#else
/* No, skip the OpenSSL cross-check */
#define SSF_MLKEM_OSSL_VERIFY 0
#endif
#else
#define SSF_MLKEM_OSSL_VERIFY 0
#endif

#if SSF_CONFIG_MLKEM_UNIT_TEST == 1
#if SSF_MLKEM_ENABLE

/* 1 runs the C2SP CCTV intermediate values (T6); 0 leaves them out (smaller test image). */
#ifndef SSF_MLKEM_UT_CCTV_INTERMEDIATE
#define SSF_MLKEM_UT_CCTV_INTERMEDIATE (1u)
#endif

/* 1 runs the NIST ACVP keyGen / encapsulation / decapsulation vectors (T9); 0 leaves them out. */
#ifndef SSF_MLKEM_UT_ACVP
#define SSF_MLKEM_UT_ACVP (1u)
#endif

/* 1 runs the C2SP Wycheproof ML-KEM vectors (T17); 0 leaves them out. */
#ifndef SSF_MLKEM_UT_WYCHEPROOF
#define SSF_MLKEM_UT_WYCHEPROOF (1u)
#endif

/* 1 runs the C2SP CCTV modulus, strcmp and unluckysample vectors (T14, T18); 0 leaves them out. */
#ifndef SSF_MLKEM_UT_CCTV
#define SSF_MLKEM_UT_CCTV (1u)
#endif

/* Cases per enabled set of the CCTV accumulated test (T18): 1000 or 10000 (the CCTV count), */
/* the two counts whose digests are known; 0 leaves the test out.                            */
#ifndef SSF_MLKEM_UT_ACCUMULATED_COUNT
#define SSF_MLKEM_UT_ACCUMULATED_COUNT (1000u)
#endif
#if (SSF_MLKEM_UT_ACCUMULATED_COUNT != 0u) && (SSF_MLKEM_UT_ACCUMULATED_COUNT != 1000u) && \
    (SSF_MLKEM_UT_ACCUMULATED_COUNT != 10000u)
#error SSF_MLKEM_UT_ACCUMULATED_COUNT must be 0, 1000 or 10000.
#endif

#if SSF_MLKEM_UT_CCTV_INTERMEDIATE == 1
#include "cctv_mlkem_intermediate.h"
#endif
#if SSF_MLKEM_UT_ACVP == 1
#include "acvp_mlkem.h"
#endif
#if SSF_MLKEM_UT_WYCHEPROOF == 1
#include "wycheproof_mlkem.h"
#endif
#if SSF_MLKEM_UT_CCTV == 1
#include "cctv_mlkem.h"
#endif

#define UT_N (SSF_MLKEM_N)
#define UT_Q (SSF_MLKEM_Q)
#define UT_KMAX (4u)

/* --------------------------------------------------------------------------------------------- */
/* Test helpers, written from the FIPS 203 definitions and independent of ssfmlkem.c.            */
/* --------------------------------------------------------------------------------------------- */
static uint32_t _utRand = 0x12345678u;

/* Returns the next value of a fixed-seed xorshift32 generator (test data only). */
static uint32_t _UTRand(void)
{
    _utRand ^= _utRand << 13;
    _utRand ^= _utRand >> 17;
    _utRand ^= _utRand << 5;
    return _utRand;
}

/* Fills f with random coefficients in [0, q). */
static void _UTRandPoly(uint16_t *f)
{
    uint32_t i;
    for (i = 0; i < UT_N; i++) f[i] = (uint16_t)(_UTRand() % UT_Q);
}

/* Returns base^e mod q by square and multiply. */
static uint32_t _UTPowQ(uint32_t base, uint32_t e)
{
    uint32_t r = 1u;
    base %= UT_Q;
    while (e != 0u)
    {
        if ((e & 1u) != 0u) r = (r * base) % UT_Q;
        base = (base * base) % UT_Q;
        e >>= 1;
    }
    return r;
}

/* Returns the 7-bit reversal of i (FIPS 203 BitRev7). */
static uint32_t _UTBitRev7(uint32_t i)
{
    uint32_t r = 0;
    uint32_t b;
    for (b = 0; b < 7u; b++) r |= ((i >> b) & 1u) << (6u - b);
    return r;
}

/* Returns gamma_i = zeta^(2 BitRev7(i) + 1) mod q (FIPS 203 Algorithm 11). */
static uint32_t _UTGamma(uint32_t i)
{
    return _UTPowQ(17u, (2u * _UTBitRev7(i)) + 1u);
}

/* NTT by its definition (FIPS 203 4.3): the pair (2i, 2i + 1) holds f mod (X^2 - gamma_i). */
static void _UTNTTDef(uint16_t *out, const uint16_t *f)
{
    uint32_t i;
    uint32_t j;
    for (i = 0; i < 128u; i++)
    {
        uint32_t g = _UTGamma(i);
        uint32_t gp = 1u;
        uint64_t even = 0;
        uint64_t odd = 0;
        for (j = 0; j < 128u; j++)
        {
            even += (uint64_t)f[2u * j] * gp;
            odd += (uint64_t)f[(2u * j) + 1u] * gp;
            gp = (gp * g) % UT_Q;
        }
        out[2u * i] = (uint16_t)(even % UT_Q);
        out[(2u * i) + 1u] = (uint16_t)(odd % UT_Q);
    }
}

/* Schoolbook product of a and b mod (X^256 + 1, q). */
static void _UTPolyMulDef(uint16_t *c, const uint16_t *a, const uint16_t *b)
{
    int64_t acc[UT_N];
    uint32_t i;
    uint32_t j;
    memset(acc, 0, sizeof(acc));
    for (i = 0; i < UT_N; i++)
    {
        for (j = 0; j < UT_N; j++)
        {
            int64_t p = (int64_t)a[i] * b[j];
            if ((i + j) < UT_N) acc[i + j] += p;
            else acc[i + j - UT_N] -= p;
        }
    }
    for (i = 0; i < UT_N; i++)
    {
        int64_t r = acc[i] % (int64_t)UT_Q;
        if (r < 0) r += UT_Q;
        c[i] = (uint16_t)r;
    }
}

/* ByteEncode_d through a bit array, as written in FIPS 203 Algorithms 3 and 5. */
static void _UTByteEncodeDef(uint8_t *out, const uint16_t *f, uint32_t d)
{
    static uint8_t bits[UT_N * 12u];
    uint32_t m = (d < 12u) ? (1u << d) : UT_Q;
    uint32_t i;
    uint32_t j;
    for (i = 0; i < UT_N; i++)
    {
        uint32_t a = f[i] % m;
        for (j = 0; j < d; j++)
        {
            bits[(i * d) + j] = (uint8_t)(a % 2u);
            a = (a - bits[(i * d) + j]) / 2u;
        }
    }
    memset(out, 0, 32u * d);
    for (i = 0; i < UT_N * d; i++) out[i / 8u] = (uint8_t)(out[i / 8u] + (bits[i] << (i % 8u)));
}

/* ByteDecode_d through a bit array, as written in FIPS 203 Algorithms 4 and 6. */
static void _UTByteDecodeDef(uint16_t *f, const uint8_t *in, uint32_t d)
{
    static uint8_t bits[UT_N * 12u];
    uint32_t m = (d < 12u) ? (1u << d) : UT_Q;
    uint32_t i;
    uint32_t j;
    for (i = 0; i < 32u * d; i++)
    {
        uint32_t c = in[i];
        for (j = 0; j < 8u; j++)
        {
            bits[(8u * i) + j] = (uint8_t)(c % 2u);
            c /= 2u;
        }
    }
    for (i = 0; i < UT_N; i++)
    {
        uint32_t v = 0;
        for (j = 0; j < d; j++) v += (uint32_t)bits[(i * d) + j] << j;
        f[i] = (uint16_t)(v % m);
    }
}

/* Returns true if two polynomials are equal. */
static bool _UTPolyEq(const uint16_t *a, const uint16_t *b)
{
    return memcmp(a, b, UT_N * sizeof(uint16_t)) == 0;
}

/* --------------------------------------------------------------------------------------------- */
/* Parameter sets enabled in this build (FIPS 203 Table 2) and their sizes.                     */
/* --------------------------------------------------------------------------------------------- */
typedef struct
{
    uint16_t n;
    SSFMLKEMParam_t p;
    uint8_t k;
    uint8_t eta1;
    uint8_t eta2;
    uint8_t du;
    uint8_t dv;
    uint16_t ekLen;
    uint16_t dkLen;
    uint16_t cLen;
} _UTSet_t;

static const _UTSet_t _utSets[] =
{
#if SSF_MLKEM_CONFIG_ENABLE_512 == 1
    { 512u, SSF_MLKEM_PARAM_512, 2u, 3u, 2u, 10u, 4u, 800u, 1632u, 768u },
#endif
#if SSF_MLKEM_CONFIG_ENABLE_768 == 1
    { 768u, SSF_MLKEM_PARAM_768, 3u, 2u, 2u, 10u, 4u, 1184u, 2400u, 1088u },
#endif
#if SSF_MLKEM_CONFIG_ENABLE_1024 == 1
    { 1024u, SSF_MLKEM_PARAM_1024, 4u, 2u, 2u, 11u, 5u, 1568u, 3168u, 1568u },
#endif
};
#define UT_SET_COUNT (sizeof(_utSets) / sizeof(_utSets[0]))

#if (SSF_MLKEM_UT_CCTV_INTERMEDIATE == 1) || (SSF_MLKEM_UT_ACVP == 1) || \
    (SSF_MLKEM_UT_WYCHEPROOF == 1) || (SSF_MLKEM_UT_CCTV == 1)
/* Returns the enabled set with parameter-set number n (512, 768, 1024). */
static const _UTSet_t *_UTFindSet(uint16_t n)
{
    uint32_t i;
    for (i = 0; i < UT_SET_COUNT; i++)
    {
        if (_utSets[i].n == n) return &_utSets[i];
    }
    SSF_ASSERT(false);
    return NULL;
}
#endif /* any vector source */

#if SSF_MLKEM_CONFIG_ENABLE_512 == 1
#include "rfc_mlkem.h"
/* --------------------------------------------------------------------------------------------- */
/* Tests the RFC 9935 C.4 inconsistent ML-KEM-512 keys 2 to 4 and the RFC 9936 example.          */
/* --------------------------------------------------------------------------------------------- */
static void _UTRFCExamples(void)
{
    static uint8_t ek[800];
    static uint8_t dk[1632];
    static uint8_t ct[768];
    uint8_t seed[SSF_MLKEM_SEED_SIZE];
    uint8_t key[SSF_MLKEM_SHARED_SIZE];
    uint8_t key2[SSF_MLKEM_SHARED_SIZE];
    uint8_t md[32];
    uint32_t i;

    for (i = 0; i < sizeof(seed); i++) seed[i] = (uint8_t)i;
    for (i = 0; i < (sizeof(_rfc9935Bad) / sizeof(_rfc9935Bad[0])); i++)
    {
        const RFC9935Bad_t *v = &_rfc9935Bad[i];
        bool isHashBad = (v->off == 1568u);     /* H(ek) changed; else s, or z, changed */

        SSFMLKEMExpandKey(SSF_MLKEM_PARAM_512, seed, ek, sizeof(ek), dk, sizeof(dk));
        SSF_ASSERT(dk[v->off] != v->val);
        dk[v->off] = v->val;
        SSFSHA3_256(dk, sizeof(dk), md, sizeof(md));
        SSF_ASSERT(memcmp(md, v->sha3, sizeof(md)) == 0);
        /* The FIPS 203 7.3 hash check sees only the changed hash */
        SSF_ASSERT(SSFMLKEMCheckDecapsKey(SSF_MLKEM_PARAM_512, dk, sizeof(dk)) ==
                   (isHashBad == false));
        SSF_ASSERT(SSFMLKEMEncaps(SSF_MLKEM_PARAM_512, ek, sizeof(ek), ct, sizeof(ct), key));
        SSF_ASSERT(SSFMLKEMDecaps(SSF_MLKEM_PARAM_512, dk, sizeof(dk), ct, sizeof(ct), key2) ==
                   (isHashBad == false));
        /* Is the hash good? */
        if (isHashBad == false)
        {
            /* Yes, a changed s gives another key; a changed z is not seen by a good ciphertext */
            SSF_ASSERT((memcmp(key, key2, sizeof(key)) == 0) == (v->off == 1631u));
        }
    }

    memcpy(seed, _rfc9936Seed, sizeof(seed));
    memcpy(ct, _rfc9936Ct, sizeof(ct));
    SSF_ASSERT(SSFMLKEMDecapsFromSeed(SSF_MLKEM_PARAM_512, seed, ct, sizeof(ct), key));
    SSF_ASSERT(memcmp(key, _rfc9936Key, sizeof(key)) == 0);
}
#endif /* SSF_MLKEM_CONFIG_ENABLE_512 */

static uint8_t _utEk[SSF_MLKEM_1024_EK_SIZE];
static uint8_t _utDk[SSF_MLKEM_1024_DK_SIZE];
static uint8_t _utC[SSF_MLKEM_1024_CT_SIZE];
static uint8_t _utC2[SSF_MLKEM_1024_CT_SIZE];

/* Fills buf with len bytes from the test generator. */
static void _UTRandBytes(uint8_t *buf, size_t len)
{
    size_t i;
    for (i = 0; i < len; i++) buf[i] = (uint8_t)_UTRand();
}

/* SampleNTT as written in FIPS 203 Algorithm 7: three XOF bytes per step. */
static void _UTSampleNTTDef(uint16_t *a, const uint8_t *rho, uint8_t j, uint8_t i)
{
    SSFSHA3Context_t ctx;
    uint8_t in[34];
    uint8_t c[3];
    uint32_t n = 0;

    memcpy(in, rho, 32u);
    in[32] = j;
    in[33] = i;
    SSFSHAKE128Begin(&ctx);
    SSFSHAKEAbsorb(&ctx, in, sizeof(in));
    while (n < UT_N)
    {
        uint32_t d1;
        uint32_t d2;
        SSFSHAKESqueeze(&ctx, c, 3u);
        d1 = c[0] + (256u * (c[1] % 16u));
        d2 = (c[1] / 16u) + (16u * c[2]);
        if (d1 < UT_Q) { a[n] = (uint16_t)d1; n++; }
        if ((d2 < UT_Q) && (n < UT_N)) { a[n] = (uint16_t)d2; n++; }
    }
    SSFSHAKEDeInit(&ctx);
}

/* SamplePolyCBD_eta(PRF_eta(s, n)) as written in FIPS 203 Algorithm 8 and section 4.1. */
static void _UTSampleCBDDef(uint16_t *f, const uint8_t *s, uint8_t n, uint32_t eta)
{
    static uint8_t bits[64u * 3u * 8u];
    uint8_t in[33];
    uint8_t b[64u * 3u];
    uint32_t i;
    uint32_t j;

    memcpy(in, s, 32u);
    in[32] = n;
    SSFSHAKE256(in, sizeof(in), b, 64u * eta);
    for (i = 0; i < (64u * eta); i++)
    {
        for (j = 0; j < 8u; j++) bits[(8u * i) + j] = (uint8_t)((b[i] >> j) & 1u);
    }
    for (i = 0; i < UT_N; i++)
    {
        uint32_t x = 0;
        uint32_t y = 0;
        for (j = 0; j < eta; j++)
        {
            x += bits[(2u * i * eta) + j];
            y += bits[(2u * i * eta) + eta + j];
        }
        f[i] = (uint16_t)((x + UT_Q - y) % UT_Q);
    }
}

/* Returns J(z || c) = SHAKE256(z || c, 32) (FIPS 203 section 4.1), computed in the test. */
static void _UTJ(uint8_t out[32], const uint8_t *z, const uint8_t *c, size_t cLen)
{
    SSFSHA3Context_t ctx;
    SSFSHAKE256Begin(&ctx);
    SSFSHAKEAbsorb(&ctx, z, 32u);
    SSFSHAKEAbsorb(&ctx, c, cLen);
    SSFSHAKESqueeze(&ctx, out, 32u);
    SSFSHAKEDeInit(&ctx);
}

/* T12: scrub hook recorder */
static uint32_t _utScrubCount;
static size_t _utScrubLen;
static bool _utScrubAllZero;

static void _UTScrubHook(const void *buf, size_t len)
{
    const uint8_t *b = (const uint8_t *)buf;
    size_t i;
    _utScrubCount++;
    _utScrubLen = len;
    for (i = 0; i < len; i++)
    {
        if (b[i] != 0u) _utScrubAllZero = false;
    }
}

/* Starts recording scrub-hook calls. */
static void _UTScrubStart(void)
{
    _utScrubCount = 0;
    _utScrubLen = 0;
    _utScrubAllZero = true;
    _ssfmlkemScrubTestHook = _UTScrubHook;
}

/* Stops recording; asserts exactly one wipe of an all-zero workspace of at least minLen bytes. */
static void _UTScrubCheck(size_t minLen)
{
    _ssfmlkemScrubTestHook = NULL;
    SSF_ASSERT(_utScrubCount == 1u);
    SSF_ASSERT(_utScrubLen >= minLen);
    SSF_ASSERT(_utScrubAllZero);
}

#if SSF_MLKEM_OSSL_VERIFY == 1
/* T11: OpenSSL ML-KEM as a black-box oracle on the internal functions of one set. */
static void _UTOpenSSLSet(const _UTSet_t *st)
{
    char name[16];
    uint32_t n;

    snprintf(name, sizeof(name), "ML-KEM-%u", (unsigned)st->n);
    for (n = 0; n < 100u; n++)
    {
        uint8_t seed[64];
        uint8_t m[32];
        uint8_t k1[32];
        uint8_t k2[32];
        static uint8_t buf[SSF_MLKEM_1024_DK_SIZE];
        size_t len;
        size_t klen;
        EVP_PKEY_CTX *ctx;
        EVP_PKEY *pkey = NULL;
        OSSL_PARAM params[2];

        _UTRandBytes(seed, sizeof(seed));
        _UTRandBytes(m, sizeof(m));

        /* Key generation from the seed d || z */
        ctx = EVP_PKEY_CTX_new_from_name(NULL, name, NULL);
        SSF_ASSERT(ctx != NULL);
        SSF_ASSERT(EVP_PKEY_keygen_init(ctx) == 1);
        params[0] = OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_ML_KEM_SEED, seed, 64u);
        params[1] = OSSL_PARAM_construct_end();
        SSF_ASSERT(EVP_PKEY_CTX_set_params(ctx, params) == 1);
        SSF_ASSERT(EVP_PKEY_generate(ctx, &pkey) == 1);
        EVP_PKEY_CTX_free(ctx);
        _SSFMLKEMUTKeyGenInternal(st->p, seed, &seed[32], _utEk, _utDk);
        SSF_ASSERT(EVP_PKEY_get_octet_string_param(pkey, OSSL_PKEY_PARAM_PUB_KEY, buf,
                                                   sizeof(buf), &len) == 1);
        SSF_ASSERT((len == st->ekLen) && (memcmp(buf, _utEk, len) == 0));
        SSF_ASSERT(EVP_PKEY_get_octet_string_param(pkey, OSSL_PKEY_PARAM_PRIV_KEY, buf,
                                                   sizeof(buf), &len) == 1);
        SSF_ASSERT((len == st->dkLen) && (memcmp(buf, _utDk, len) == 0));

        /* Encapsulation with m */
        ctx = EVP_PKEY_CTX_new_from_pkey(NULL, pkey, NULL);
        SSF_ASSERT(ctx != NULL);
        params[0] = OSSL_PARAM_construct_octet_string(OSSL_KEM_PARAM_IKME, m, 32u);
        SSF_ASSERT(EVP_PKEY_encapsulate_init(ctx, params) == 1);
        len = sizeof(buf);
        klen = sizeof(k1);
        SSF_ASSERT(EVP_PKEY_encapsulate(ctx, buf, &len, k1, &klen) == 1);
        EVP_PKEY_CTX_free(ctx);
        _SSFMLKEMUTEncapsInternal(st->p, _utEk, m, k2, _utC);
        SSF_ASSERT((len == st->cLen) && (memcmp(buf, _utC, len) == 0));
        SSF_ASSERT((klen == 32u) && (memcmp(k1, k2, 32u) == 0));

        /* Decapsulation of SSF's ciphertext, then of a corrupted one */
        ctx = EVP_PKEY_CTX_new_from_pkey(NULL, pkey, NULL);
        SSF_ASSERT(ctx != NULL);
        SSF_ASSERT(EVP_PKEY_decapsulate_init(ctx, NULL) == 1);
        _utC[_UTRand() % st->cLen] ^= (uint8_t)(1u << (n % 8u));
        klen = sizeof(k1);
        SSF_ASSERT(EVP_PKEY_decapsulate(ctx, k1, &klen, _utC, st->cLen) == 1);
        _SSFMLKEMUTDecapsInternal(st->p, _utDk, _utC, k2);
        SSF_ASSERT((klen == 32u) && (memcmp(k1, k2, 32u) == 0));
        EVP_PKEY_CTX_free(ctx);
        EVP_PKEY_free(pkey);
    }
}
#endif /* SSF_MLKEM_OSSL_VERIFY */

/* --------------------------------------------------------------------------------------------- */
/* T7..T12 of one enabled parameter set.                                                         */
/* --------------------------------------------------------------------------------------------- */
static void _UTSet(const _UTSet_t *st)
{
    uint8_t d[32];
    uint8_t z[32];
    uint8_t m[32];
    uint8_t k1[32];
    uint8_t k2[32];
    uint8_t kb[32];
    uint32_t c1Len = 32u * st->du * st->k;
    uint32_t n;

    /* ---- T10: round trips; one flipped ciphertext bit gives J(z || c) ---- */
    for (n = 0; n < 50u; n++)
    {
        uint32_t pos;

        _UTRandBytes(d, sizeof(d));
        _UTRandBytes(z, sizeof(z));
        _UTRandBytes(m, sizeof(m));
        _SSFMLKEMUTKeyGenInternal(st->p, d, z, _utEk, _utDk);
        SSF_ASSERT(memcmp(&_utDk[384u * st->k], _utEk, st->ekLen) == 0);
        SSF_ASSERT(memcmp(&_utDk[st->dkLen - 32u], z, 32u) == 0);
        _SSFMLKEMUTEncapsInternal(st->p, _utEk, m, k1, _utC);
        _SSFMLKEMUTDecapsInternal(st->p, _utDk, _utC, k2);
        SSF_ASSERT(memcmp(k1, k2, 32u) == 0);

        if (n == 0u) pos = 0;
        else if (n == 1u) pos = c1Len - 1u;
        else if (n == 2u) pos = c1Len;
        else if (n == 3u) pos = st->cLen - 1u;
        else pos = _UTRand() % st->cLen;
        memcpy(_utC2, _utC, st->cLen);
        _utC2[pos] ^= (uint8_t)(1u << (n % 8u));
        _SSFMLKEMUTDecapsInternal(st->p, _utDk, _utC2, k2);
        _UTJ(kb, z, _utC2, st->cLen);
        SSF_ASSERT(memcmp(k2, kb, 32u) == 0);
        SSF_ASSERT(memcmp(k2, k1, 32u) != 0);
    }

    /* ---- T12: each internal function wipes its workspace once; outputs unchanged ---- */
    {
        uint8_t k3[32];
        size_t minLen = (size_t)(st->k + 2u) * UT_N * sizeof(uint16_t);

        memcpy(_utC2, _utC, st->cLen);
        _UTScrubStart();
        _SSFMLKEMUTKeyGenInternal(st->p, d, z, _utEk, _utDk);
        _UTScrubCheck(minLen);
        _UTScrubStart();
        _SSFMLKEMUTEncapsInternal(st->p, _utEk, m, k3, _utC);
        _UTScrubCheck(minLen);
        SSF_ASSERT(memcmp(_utC, _utC2, st->cLen) == 0);
        SSF_ASSERT(memcmp(k3, k1, 32u) == 0);
        _UTScrubStart();
        _SSFMLKEMUTDecapsInternal(st->p, _utDk, _utC, k3);
        _UTScrubCheck(minLen);
        SSF_ASSERT(memcmp(k3, k1, 32u) == 0);
    }

#if SSF_MLKEM_OSSL_VERIFY == 1
    /* ---- T11: OpenSSL cross-check ---- */
    _UTOpenSSLSet(st);
#endif
}

#if SSF_MLKEM_UT_ACVP == 1
/* ---- T9: NIST ACVP vectors of one set ---- */
static void _UTACVPSet(const SSFMLKEMACVPSet_t *vs)
{
    const _UTSet_t *st = _UTFindSet(vs->paramSet);
    uint8_t k[32];
    uint32_t i;

    for (i = 0; i < vs->keyGenCount; i++)
    {
        const SSFMLKEMACVPKeyGen_t *t = &vs->keyGen[i];
        _SSFMLKEMUTKeyGenInternal(st->p, t->d, t->z, _utEk, _utDk);
        SSF_ASSERT(memcmp(_utDk, t->dk, st->dkLen) == 0);
        SSF_ASSERT(memcmp(_utEk, &t->dk[384u * st->k], st->ekLen) == 0);
    }
    for (i = 0; i < vs->encapCount; i++)
    {
        const SSFMLKEMACVPEncap_t *t = &vs->encap[i];
        _SSFMLKEMUTEncapsInternal(st->p, t->ek, t->m, k, _utC);
        SSF_ASSERT(memcmp(_utC, t->c, st->cLen) == 0);
        SSF_ASSERT(memcmp(k, t->k, 32u) == 0);
    }
    for (i = 0; i < vs->decapCount; i++)
    {
        const SSFMLKEMACVPDecap_t *t = &vs->decap[i];
        _SSFMLKEMUTDecapsInternal(st->p, t->key, t->c, k);
        SSF_ASSERT(memcmp(k, t->k, 32u) == 0);
    }

    /* T14 / T15: the encapsulation- and decapsulation-key check groups */
    for (i = 0; i < vs->ekCheckCount; i++)
    {
        const SSFMLKEMACVPKeyCheck_t *t = &vs->ekCheck[i];
        SSF_ASSERT(SSFMLKEMCheckEncapsKey(st->p, t->key, st->ekLen) == (t->pass != 0u));
        SSF_ASSERT(SSFMLKEMEncaps(st->p, t->key, st->ekLen, _utC, sizeof(_utC), k) ==
                   (t->pass != 0u));
    }
    for (i = 0; i < vs->dkCheckCount; i++)
    {
        const SSFMLKEMACVPKeyCheck_t *t = &vs->dkCheck[i];
        SSF_ASSERT(SSFMLKEMCheckDecapsKey(st->p, t->key, st->dkLen) == (t->pass != 0u));
    }

    /* T16: decapsulation through the public functions, expanded keys and seeds (tr1) */
    for (i = 0; i < vs->decapCount; i++)
    {
        const SSFMLKEMACVPDecap_t *t = &vs->decap[i];
        SSF_ASSERT(SSFMLKEMDecaps(st->p, t->key, st->dkLen, t->c, st->cLen, k));
        SSF_ASSERT(memcmp(k, t->k, 32u) == 0);
    }
    for (i = 0; i < vs->decapSeedCount; i++)
    {
        const SSFMLKEMACVPDecap_t *t = &vs->decapSeed[i];
        SSF_ASSERT(SSFMLKEMDecapsFromSeed(st->p, t->key, t->c, st->cLen, k));
        SSF_ASSERT(memcmp(k, t->k, 32u) == 0);
        SSFMLKEMExpandKey(st->p, t->key, _utEk, sizeof(_utEk), _utDk, sizeof(_utDk));
        SSF_ASSERT(SSFMLKEMDecaps(st->p, _utDk, st->dkLen, t->c, st->cLen, k));
        SSF_ASSERT(memcmp(k, t->k, 32u) == 0);
    }
}
#endif /* SSF_MLKEM_UT_ACVP */

#if SSF_MLKEM_UT_CCTV_INTERMEDIATE == 1
/* --------------------------------------------------------------------------------------------- */
/* T6 helpers: K-PKE arithmetic steps on the CCTV intermediate values.                           */
/* --------------------------------------------------------------------------------------------- */
static uint16_t _utA[UT_KMAX * UT_KMAX][UT_N];
static uint16_t _utSHat[UT_KMAX][UT_N];
static uint16_t _utTHat[UT_KMAX][UT_N];
static uint16_t _utRHat[UT_KMAX][UT_N];
static uint16_t _utU[UT_KMAX][UT_N];
static uint16_t _utUd[UT_KMAX][UT_N];
static uint16_t _utV[UT_N];
static uint16_t _utMu[UT_N];
static uint16_t _utAcc[UT_N];
static uint16_t _utTmp[UT_N];
static uint8_t _utEnc[32u * 12u * UT_KMAX * UT_KMAX];

/* Decodes count ByteEncode_12 polynomials from in into out. */
static void _UTDecode12(uint16_t (*out)[UT_N], const uint8_t *in, uint32_t count)
{
    uint32_t i;
    for (i = 0; i < count; i++) _SSFMLKEMUTByteDecode(out[i], &in[384u * i], 12u);
}

/* Asserts that the count polynomials p encode (ByteEncode_12) to exp. */
static void _UTAssertEnc12(uint16_t (*p)[UT_N], const uint8_t *exp, uint32_t count)
{
    uint32_t i;
    for (i = 0; i < count; i++) _SSFMLKEMUTByteEncode(&_utEnc[384u * i], p[i], 12u);
    SSF_ASSERT(memcmp(_utEnc, exp, 384u * count) == 0);
}

/* acc = sum over j of a[j] o b[j] in the NTT domain (k terms). */
static void _UTDot(uint16_t *acc, uint16_t (*a)[UT_N], uint16_t (*b)[UT_N], uint32_t k)
{
    uint32_t j;
    uint32_t c;
    memset(acc, 0, UT_N * sizeof(uint16_t));
    for (j = 0; j < k; j++)
    {
        _SSFMLKEMUTMultiplyNTTs(_utTmp, a[j], b[j]);
        for (c = 0; c < UT_N; c++) acc[c] = _SSFMLKEMUTAdd(acc[c], _utTmp[c]);
    }
}

/* Adds count ByteEncode_12 polynomials from in to p. */
static void _UTAddEnc12(uint16_t *p, const uint8_t *in)
{
    uint32_t c;
    _SSFMLKEMUTByteDecode(_utTmp, in, 12u);
    for (c = 0; c < UT_N; c++) p[c] = _SSFMLKEMUTAdd(p[c], _utTmp[c]);
}

/* Runs every K-PKE arithmetic step of one CCTV intermediate-value set. */
static void _UTCCTVSet(const SSFMLKEMCCTVInt_t *tv)
{
    uint32_t k = tv->k;
    uint32_t i;
    uint32_t c;
    uint16_t tmp[UT_KMAX][UT_N];

    /* NTT(s), NTT(e), NTT(r) */
    _UTDecode12(_utSHat, tv->s, k);
    for (i = 0; i < k; i++) _SSFMLKEMUTNTT(_utSHat[i]);
    _UTAssertEnc12(_utSHat, tv->NTTs, k);
    _UTDecode12(tmp, tv->e, k);
    for (i = 0; i < k; i++) _SSFMLKEMUTNTT(tmp[i]);
    _UTAssertEnc12(tmp, tv->NTTe, k);
    _UTDecode12(_utRHat, tv->r, k);
    for (i = 0; i < k; i++) _SSFMLKEMUTNTT(_utRHat[i]);
    _UTAssertEnc12(_utRHat, tv->NTTr, k);

    /* t-hat = A o s-hat + e-hat, A[i][j] at index i k + j (K-PKE.KeyGen) */
    _UTDecode12(_utA, tv->A, k * k);
    for (i = 0; i < k; i++)
    {
        _UTDot(_utTHat[i], &_utA[i * k], _utSHat, k);
        _UTAddEnc12(_utTHat[i], &tv->NTTe[384u * i]);
    }
    _UTAssertEnc12(_utTHat, tv->t, k);

    /* u = InvNTT(A^T o r-hat) + e1 (K-PKE.Encrypt) */
    _UTDecode12(_utA, tv->AT, k * k);
    for (i = 0; i < k; i++)
    {
        _UTDot(_utU[i], &_utA[i * k], _utRHat, k);
        _SSFMLKEMUTInvNTT(_utU[i]);
        _UTAddEnc12(_utU[i], &tv->e1[384u * i]);
    }
    _UTAssertEnc12(_utU, tv->u, k);

    /* mu = Decompress_1(ByteDecode_1(m)) */
    _SSFMLKEMUTByteDecode(_utMu, tv->m, 1u);
    for (c = 0; c < UT_N; c++) _utMu[c] = _SSFMLKEMUTDecompress(_utMu[c], 1u);
    _SSFMLKEMUTByteEncode(_utEnc, _utMu, 12u);
    SSF_ASSERT(memcmp(_utEnc, tv->mu, 384u) == 0);

    /* v = InvNTT(t-hat o r-hat) + e2 + mu */
    _UTDot(_utV, _utTHat, _utRHat, k);
    _SSFMLKEMUTInvNTT(_utV);
    _UTAddEnc12(_utV, tv->e2);
    for (c = 0; c < UT_N; c++) _utV[c] = _SSFMLKEMUTAdd(_utV[c], _utMu[c]);
    SSF_ASSERT(_UTPolyEq(_utV, tv->v));

    /* c1 = ByteEncode_du(Compress_du(u)), c2 = ByteEncode_dv(Compress_dv(v)) */
    for (i = 0; i < k; i++)
    {
        for (c = 0; c < UT_N; c++) _utTmp[c] = _SSFMLKEMUTCompress(_utU[i][c], tv->du);
        _SSFMLKEMUTByteEncode(&_utEnc[32u * tv->du * i], _utTmp, tv->du);
    }
    SSF_ASSERT(memcmp(_utEnc, tv->c1, 32u * tv->du * k) == 0);
    for (c = 0; c < UT_N; c++) _utTmp[c] = _SSFMLKEMUTCompress(_utV[c], tv->dv);
    _SSFMLKEMUTByteEncode(_utEnc, _utTmp, tv->dv);
    SSF_ASSERT(memcmp(_utEnc, tv->c2, 32u * tv->dv) == 0);

    /* u' = Decompress_du(ByteDecode_du(c1)), NTT(u'), v' (K-PKE.Decrypt) */
    for (i = 0; i < k; i++)
    {
        _SSFMLKEMUTByteDecode(_utUd[i], &tv->c1[32u * tv->du * i], tv->du);
        for (c = 0; c < UT_N; c++) _utUd[i][c] = _SSFMLKEMUTDecompress(_utUd[i][c], tv->du);
    }
    _UTAssertEnc12(_utUd, tv->ud, k);
    for (i = 0; i < k; i++) _SSFMLKEMUTNTT(_utUd[i]);
    _UTAssertEnc12(_utUd, tv->NTTud, k);
    _SSFMLKEMUTByteDecode(_utV, tv->c2, tv->dv);
    for (c = 0; c < UT_N; c++) _utV[c] = _SSFMLKEMUTDecompress(_utV[c], tv->dv);
    _SSFMLKEMUTByteEncode(_utEnc, _utV, 12u);
    SSF_ASSERT(memcmp(_utEnc, tv->vd, 384u) == 0);

    /* w = v' - InvNTT(s-hat o NTT(u')), m = ByteEncode_1(Compress_1(w)) */
    _UTDot(_utAcc, _utSHat, _utUd, k);
    _SSFMLKEMUTInvNTT(_utAcc);
    for (c = 0; c < UT_N; c++) _utAcc[c] = _SSFMLKEMUTSub(_utV[c], _utAcc[c]);
    _SSFMLKEMUTByteEncode(_utEnc, _utAcc, 12u);
    SSF_ASSERT(memcmp(_utEnc, tv->w, 384u) == 0);
    for (c = 0; c < UT_N; c++) _utAcc[c] = _SSFMLKEMUTCompress(_utAcc[c], 1u);
    _SSFMLKEMUTByteEncode(_utEnc, _utAcc, 1u);
    SSF_ASSERT(memcmp(_utEnc, tv->m, 32u) == 0);
}

/* T8: the sampling and the ML-KEM internal functions on one CCTV set. */
static void _UTCCTVSet2(const SSFMLKEMCCTVInt_t *tv)
{
    const _UTSet_t *st = _UTFindSet(tv->paramSet);
    uint32_t k = tv->k;
    uint32_t i;
    uint32_t j;
    uint8_t in[64u + 32u];
    uint8_t g[64];
    uint8_t kk[32];

    /* The CCTV files follow the FIPS 203 draft's key generation, (rho, sigma) = G(d), without  */
    /* the final standard's k byte (G(d || k), Algorithm 13). Confirm that, so the checks below */
    /* start from the files' own rho and sigma; final key generation is checked by T9 (ACVP)  */
    /* and T11 (OpenSSL), and KeyGen_internal must not match these ek and dk.                 */
    SSFSHA3_512(tv->d, 32u, g, sizeof(g));
    SSF_ASSERT(memcmp(g, tv->rho, 32u) == 0);
    SSF_ASSERT(memcmp(&g[32], tv->sigma, 32u) == 0);
    memcpy(in, tv->d, 32u);
    in[32] = (uint8_t)k;
    SSFSHA3_512(in, 33u, g, sizeof(g));
    SSF_ASSERT(memcmp(g, tv->rho, 32u) != 0);

    /* A-hat[i, j] = SampleNTT(rho || j || i); A^T[i, j] = SampleNTT(rho || i || j) */
    for (i = 0; i < k; i++)
    {
        for (j = 0; j < k; j++)
        {
            _SSFMLKEMUTSampleNTT(_utTmp, tv->rho, (uint8_t)j, (uint8_t)i);
            _SSFMLKEMUTByteEncode(_utEnc, _utTmp, 12u);
            SSF_ASSERT(memcmp(_utEnc, &tv->A[384u * ((i * k) + j)], 384u) == 0);
            _SSFMLKEMUTSampleNTT(_utTmp, tv->rho, (uint8_t)i, (uint8_t)j);
            _SSFMLKEMUTByteEncode(_utEnc, _utTmp, 12u);
            SSF_ASSERT(memcmp(_utEnc, &tv->AT[384u * ((i * k) + j)], 384u) == 0);
        }
    }

    /* s, e from sigma (N = i, k + i, eta1); y, e1, e2 from r (N = i, k + i, 2k) */
    for (i = 0; i < k; i++)
    {
        _SSFMLKEMUTSampleCBD(_utTmp, tv->sigma, (uint8_t)i, st->eta1);
        _SSFMLKEMUTByteEncode(_utEnc, _utTmp, 12u);
        SSF_ASSERT(memcmp(_utEnc, &tv->s[384u * i], 384u) == 0);
        _SSFMLKEMUTSampleCBD(_utTmp, tv->sigma, (uint8_t)(k + i), st->eta1);
        _SSFMLKEMUTByteEncode(_utEnc, _utTmp, 12u);
        SSF_ASSERT(memcmp(_utEnc, &tv->e[384u * i], 384u) == 0);
        _SSFMLKEMUTSampleCBD(_utTmp, tv->rSeed, (uint8_t)i, st->eta1);
        _SSFMLKEMUTByteEncode(_utEnc, _utTmp, 12u);
        SSF_ASSERT(memcmp(_utEnc, &tv->r[384u * i], 384u) == 0);
        _SSFMLKEMUTSampleCBD(_utTmp, tv->rSeed, (uint8_t)(k + i), st->eta2);
        _SSFMLKEMUTByteEncode(_utEnc, _utTmp, 12u);
        SSF_ASSERT(memcmp(_utEnc, &tv->e1[384u * i], 384u) == 0);
    }
    _SSFMLKEMUTSampleCBD(_utTmp, tv->rSeed, (uint8_t)(2u * k), st->eta2);
    _SSFMLKEMUTByteEncode(_utEnc, _utTmp, 12u);
    SSF_ASSERT(memcmp(_utEnc, tv->e2, 384u) == 0);

    /* The files' ek and dk follow from their rho and sigma: t-hat (T6) and s-hat encoded, and */
    /* dk = dkPKE || ek || H(ek) || z                                                        */
    SSF_ASSERT(memcmp(tv->ek, tv->t, 384u * k) == 0);
    SSF_ASSERT(memcmp(&tv->ek[384u * k], tv->rho, 32u) == 0);
    SSF_ASSERT(memcmp(tv->dk, tv->NTTs, 384u * k) == 0);
    SSF_ASSERT(memcmp(&tv->dk[384u * k], tv->ek, st->ekLen) == 0);
    SSFSHA3_256(tv->ek, st->ekLen, kk, sizeof(kk));
    SSF_ASSERT(memcmp(kk, tv->Hek, 32u) == 0);
    SSF_ASSERT(memcmp(&tv->dk[st->dkLen - 64u], tv->Hek, 32u) == 0);
    SSF_ASSERT(memcmp(&tv->dk[st->dkLen - 32u], tv->z, 32u) == 0);

    /* (K, r) = G(m || H(ek)); Encaps_internal(ek, m) -> K, c */
    memcpy(in, tv->m, 32u);
    memcpy(&in[32], tv->Hek, 32u);
    SSFSHA3_512(in, 64u, g, sizeof(g));
    SSF_ASSERT(memcmp(g, tv->K, 32u) == 0);
    SSF_ASSERT(memcmp(&g[32], tv->rSeed, 32u) == 0);
    _SSFMLKEMUTEncapsInternal(st->p, tv->ek, tv->m, kk, _utC);
    SSF_ASSERT(memcmp(kk, tv->K, 32u) == 0);
    SSF_ASSERT(memcmp(_utC, tv->c, st->cLen) == 0);

    /* Decaps_internal(dk, c) -> K; K-bar = J(z || c) */
    _SSFMLKEMUTDecapsInternal(st->p, tv->dk, tv->c, kk);
    SSF_ASSERT(memcmp(kk, tv->K, 32u) == 0);
    _UTJ(kk, tv->z, tv->c, st->cLen);
    SSF_ASSERT(memcmp(kk, tv->KBar, 32u) == 0);
}
#endif /* SSF_MLKEM_UT_CCTV_INTERMEDIATE */

/* --------------------------------------------------------------------------------------------- */
/* T13..T21 helpers: the public API.                                                             */
/* --------------------------------------------------------------------------------------------- */
#if SSF_MLKEM_UT_WYCHEPROOF == 1
/* Returns true if SHA3-256(data) equals digest. */
static bool _UTSha3Eq(const uint8_t *data, size_t len, const uint8_t *digest)
{
    uint8_t h[32];
    SSFSHA3_256(data, len, h, sizeof(h));
    return memcmp(h, digest, sizeof(h)) == 0;
}
#endif /* SSF_MLKEM_UT_WYCHEPROOF */

/* Returns true if the len bytes at b are all zero. */
static bool _UTIsZero(const uint8_t *b, size_t len)
{
    size_t i;
    for (i = 0; i < len; i++)
    {
        if (b[i] != 0u) return false;
    }
    return true;
}

/* Sets 12-bit coefficient i of a ByteEncode_12 string to v. */
static void _UTSet12(uint8_t *b, uint32_t i, uint16_t v)
{
    uint8_t *p = &b[3u * (i >> 1)];
    if ((i & 1u) == 0u)
    {
        p[0] = (uint8_t)v;
        p[1] = (uint8_t)((p[1] & 0xF0u) | (v >> 8));
    }
    else
    {
        p[1] = (uint8_t)((p[1] & 0x0Fu) | ((v & 0x0Fu) << 4));
        p[2] = (uint8_t)(v >> 4);
    }
}

/* Returns 12-bit coefficient i of a ByteEncode_12 string. */
static uint16_t _UTGet12(const uint8_t *b, uint32_t i)
{
    const uint8_t *p = &b[3u * (i >> 1)];
    if ((i & 1u) == 0u) return (uint16_t)(p[0] | ((p[1] & 0x0Fu) << 8));
    return (uint16_t)((p[1] >> 4) | (p[2] << 4));
}

/* Asserts that Encaps refuses ek (ekLen bytes) and zeroes its outputs, and that */
/* CheckEncapsKey agrees.                                                        */
static void _UTEkBad(const _UTSet_t *st, const uint8_t *ek, size_t ekLen)
{
    uint8_t k[32];

    SSF_ASSERT(SSFMLKEMCheckEncapsKey(st->p, ek, ekLen) == false);
    memset(_utC2, 0xA5, sizeof(_utC2));
    memset(k, 0xA5, sizeof(k));
    SSF_ASSERT(SSFMLKEMEncaps(st->p, ek, ekLen, _utC2, sizeof(_utC2), k) == false);
    SSF_ASSERT(_UTIsZero(_utC2, st->cLen) && _UTIsZero(k, sizeof(k)));
}

/* Asserts that Decaps refuses (dk, c) and zeroes the key. */
static void _UTDecapsBad(const _UTSet_t *st, const uint8_t *dk, size_t dkLen, const uint8_t *c,
                         size_t cLen)
{
    uint8_t k[32];

    memset(k, 0xA5, sizeof(k));
    SSF_ASSERT(SSFMLKEMDecaps(st->p, dk, dkLen, c, cLen, k) == false);
    SSF_ASSERT(_UTIsZero(k, sizeof(k)));
}

/* --------------------------------------------------------------------------------------------- */
/* Fills the stack below the caller with non-zero bytes, so the next call's uninitialized      */
/* workspace does not start out zero (as the previous call's wipe would otherwise leave it).   */
/* --------------------------------------------------------------------------------------------- */
#if defined(__GNUC__) || defined(__clang__)
__attribute__((noinline))
#endif
static void _UTDirtyStack(void)
{
    volatile uint8_t fill[8192];
    size_t i;

    for (i = 0; i < sizeof(fill); i++) fill[i] = 0xA5u;
    SSF_ASSERT(fill[_UTRand() % sizeof(fill)] == 0xA5u);
}

/* --------------------------------------------------------------------------------------------- */
/* T13, T14, T15, T21 of one enabled parameter set.                                             */
/* --------------------------------------------------------------------------------------------- */
static void _UTPublicSet(const _UTSet_t *st)
{
    static uint8_t ek2[SSF_MLKEM_1024_EK_SIZE];
    static uint8_t dk2[SSF_MLKEM_1024_DK_SIZE];
    uint8_t seed[SSF_MLKEM_SEED_SIZE];
    uint8_t seed2[SSF_MLKEM_SEED_SIZE];
    uint8_t k1[32];
    uint8_t k2[32];
    uint8_t k3[32];
    uint8_t kb[32];
    uint32_t i;
    uint32_t n;
    uint16_t v;

    /* ---- T13: KeyGen -> Encaps -> Decaps / DecapsFromSeed; ExpandKey; rejection ---- */
    for (n = 0; n < 50u; n++)
    {
        uint32_t pos = _UTRand() % st->cLen;

        SSF_ASSERT(SSFMLKEMKeyGen(st->p, _utEk, sizeof(_utEk), seed));
        if (n == 0u) memcpy(seed2, seed, sizeof(seed));
        else if (n == 1u) SSF_ASSERT(memcmp(seed, seed2, sizeof(seed)) != 0);
        SSFMLKEMExpandKey(st->p, seed, ek2, sizeof(ek2), _utDk, sizeof(_utDk));
        SSF_ASSERT(memcmp(ek2, _utEk, st->ekLen) == 0);
        _SSFMLKEMUTKeyGenInternal(st->p, seed, &seed[32], ek2, dk2);
        SSF_ASSERT(memcmp(dk2, _utDk, st->dkLen) == 0);
        SSF_ASSERT(SSFMLKEMCheckEncapsKey(st->p, _utEk, st->ekLen));
        SSF_ASSERT(SSFMLKEMCheckDecapsKey(st->p, _utDk, st->dkLen));

        SSF_ASSERT(SSFMLKEMEncaps(st->p, _utEk, st->ekLen, _utC, sizeof(_utC), k1));
        /* A genuine ciphertext is accepted whatever the stack held before the call */
        _UTDirtyStack();
        SSF_ASSERT(SSFMLKEMDecaps(st->p, _utDk, st->dkLen, _utC, st->cLen, k2));
        SSF_ASSERT(memcmp(k1, k2, 32u) == 0);
        _UTDirtyStack();
        SSF_ASSERT(SSFMLKEMDecapsFromSeed(st->p, seed, _utC, st->cLen, k3));
        SSF_ASSERT(memcmp(k1, k3, 32u) == 0);

        memcpy(_utC2, _utC, st->cLen);
        _utC2[pos] ^= (uint8_t)(1u << (n % 8u));
        _UTJ(kb, &seed[32], _utC2, st->cLen);
        SSF_ASSERT(SSFMLKEMDecaps(st->p, _utDk, st->dkLen, _utC2, st->cLen, k2));
        SSF_ASSERT(memcmp(k2, kb, 32u) == 0);
        SSF_ASSERT(SSFMLKEMDecapsFromSeed(st->p, seed, _utC2, st->cLen, k3));
        SSF_ASSERT(memcmp(k3, kb, 32u) == 0);
    }

    /* Random ciphertexts: DecapsFromSeed agrees with Decaps */
    for (n = 0; n < 20u; n++)
    {
        _UTRandBytes(_utC2, st->cLen);
        SSF_ASSERT(SSFMLKEMDecaps(st->p, _utDk, st->dkLen, _utC2, st->cLen, k2));
        SSF_ASSERT(SSFMLKEMDecapsFromSeed(st->p, seed, _utC2, st->cLen, k3));
        SSF_ASSERT(memcmp(k2, k3, 32u) == 0);
    }

    /* Entropy failure: KeyGen and Encaps return false with their outputs zeroed */
    _ssfmlkemUTEntropyFail = true;
    memset(ek2, 0xA5, sizeof(ek2));
    memset(seed2, 0xA5, sizeof(seed2));
    SSF_ASSERT(SSFMLKEMKeyGen(st->p, ek2, sizeof(ek2), seed2) == false);
    SSF_ASSERT(_UTIsZero(ek2, st->ekLen) && _UTIsZero(seed2, sizeof(seed2)));
    memset(_utC2, 0xA5, sizeof(_utC2));
    memset(k1, 0xA5, sizeof(k1));
    SSF_ASSERT(SSFMLKEMEncaps(st->p, _utEk, st->ekLen, _utC2, sizeof(_utC2), k1) == false);
    SSF_ASSERT(_UTIsZero(_utC2, st->cLen) && _UTIsZero(k1, sizeof(k1)));
    _ssfmlkemUTEntropyFail = false;

    /* ---- T14: FIPS 203 7.2 on a valid ek ---- */
    memcpy(ek2, _utEk, st->ekLen);
    for (i = 0; i < 256u * st->k; i++)
    {
        uint16_t old = _UTGet12(ek2, i);

        _UTSet12(ek2, i, (uint16_t)(UT_Q - 1u));
        SSF_ASSERT(SSFMLKEMCheckEncapsKey(st->p, ek2, st->ekLen));
        _UTSet12(ek2, i, (uint16_t)UT_Q);
        SSF_ASSERT(SSFMLKEMCheckEncapsKey(st->p, ek2, st->ekLen) == false);
        _UTSet12(ek2, i, 4095u);
        SSF_ASSERT(SSFMLKEMCheckEncapsKey(st->p, ek2, st->ekLen) == false);
        _UTSet12(ek2, i, old);
    }
    SSF_ASSERT(memcmp(ek2, _utEk, st->ekLen) == 0);
    for (v = (uint16_t)UT_Q; v < 4096u; v++)
    {
        _UTSet12(ek2, 0, v);
        _UTEkBad(st, ek2, st->ekLen);
        _UTSet12(ek2, 0, _UTGet12(_utEk, 0));
        _UTSet12(ek2, (256u * st->k) - 1u, v);
        _UTEkBad(st, ek2, st->ekLen);
        _UTSet12(ek2, (256u * st->k) - 1u, _UTGet12(_utEk, (256u * st->k) - 1u));
    }
    _UTEkBad(st, _utEk, st->ekLen - 1u);
    _UTEkBad(st, _utEk, st->ekLen + 1u);
    _UTEkBad(st, _utEk, 0);

    /* ---- T15: FIPS 203 7.3: H(ek) in dk, dk and c lengths ---- */
    SSF_ASSERT(SSFMLKEMEncaps(st->p, _utEk, st->ekLen, _utC, sizeof(_utC), k1));
    memcpy(dk2, _utDk, st->dkLen);
    for (i = 768u * st->k + 32u; i < 768u * st->k + 64u; i++)
    {
        dk2[i] ^= 0x01u;
        SSF_ASSERT(SSFMLKEMCheckDecapsKey(st->p, dk2, st->dkLen) == false);
        _UTDecapsBad(st, dk2, st->dkLen, _utC, st->cLen);
        dk2[i] ^= 0x01u;
    }
    dk2[384u * st->k] ^= 0x80u;   /* First byte of the embedded ek */
    SSF_ASSERT(SSFMLKEMCheckDecapsKey(st->p, dk2, st->dkLen) == false);
    _UTDecapsBad(st, dk2, st->dkLen, _utC, st->cLen);
    dk2[384u * st->k] ^= 0x80u;
    SSF_ASSERT(SSFMLKEMCheckDecapsKey(st->p, dk2, st->dkLen));
    SSF_ASSERT(SSFMLKEMCheckDecapsKey(st->p, dk2, st->dkLen - 1u) == false);
    SSF_ASSERT(SSFMLKEMCheckDecapsKey(st->p, dk2, st->dkLen + 1u) == false);
    _UTDecapsBad(st, dk2, st->dkLen - 1u, _utC, st->cLen);
    _UTDecapsBad(st, dk2, st->dkLen + 1u, _utC, st->cLen);
    _UTDecapsBad(st, dk2, st->dkLen, _utC, st->cLen - 1u);
    _UTDecapsBad(st, dk2, st->dkLen, _utC, st->cLen + 1u);
    _UTDecapsBad(st, dk2, st->dkLen, _utC, 0);
    memset(k3, 0xA5, sizeof(k3));
    SSF_ASSERT(SSFMLKEMDecapsFromSeed(st->p, seed, _utC, st->cLen - 1u, k3) == false);
    SSF_ASSERT(_UTIsZero(k3, sizeof(k3)));
    SSF_ASSERT(SSFMLKEMDecapsFromSeed(st->p, seed, _utC, st->cLen + 1u, k3) == false);
    SSF_ASSERT(SSFMLKEMDecapsFromSeed(st->p, seed, _utC, 0, k3) == false);
    SSF_ASSERT(SSFMLKEMDecaps(st->p, dk2, st->dkLen, _utC, st->cLen, k2));
    SSF_ASSERT(memcmp(k1, k2, 32u) == 0);

    /* ---- T21: each public call wipes one workspace; outputs as without the hook ---- */
    {
        size_t minLen = (size_t)(st->k + 2u) * UT_N * sizeof(uint16_t);

        _UTScrubStart();
        SSFMLKEMExpandKey(st->p, seed, ek2, sizeof(ek2), dk2, sizeof(dk2));
        _UTScrubCheck(minLen);
        SSF_ASSERT(memcmp(dk2, _utDk, st->dkLen) == 0);
        _UTScrubStart();
        SSF_ASSERT(SSFMLKEMKeyGen(st->p, ek2, sizeof(ek2), seed2));
        _UTScrubCheck(minLen);
        _UTScrubStart();
        SSF_ASSERT(SSFMLKEMEncaps(st->p, _utEk, st->ekLen, _utC, sizeof(_utC), k1));
        _UTScrubCheck(minLen);
        _UTScrubStart();
        SSF_ASSERT(SSFMLKEMDecaps(st->p, _utDk, st->dkLen, _utC, st->cLen, k2));
        _UTScrubCheck(minLen);
        _UTScrubStart();
        SSF_ASSERT(SSFMLKEMDecapsFromSeed(st->p, seed, _utC, st->cLen, k3));
        _UTScrubCheck(minLen + (UT_N * sizeof(uint16_t)));
        SSF_ASSERT((memcmp(k1, k2, 32u) == 0) && (memcmp(k1, k3, 32u) == 0));
    }
}

#if SSF_MLKEM_UT_WYCHEPROOF == 1
/* --------------------------------------------------------------------------------------------- */
/* T17: C2SP Wycheproof vectors of one set.                                                      */
/* --------------------------------------------------------------------------------------------- */
static void _UTWPSet(const SSFMLKEMWPSet_t *vs)
{
    const _UTSet_t *st = _UTFindSet(vs->paramSet);
    uint8_t k[32];
    uint32_t i;

    for (i = 0; i < vs->decapsCount; i++)
    {
        const SSFMLKEMWPDecaps_t *t = &vs->decaps[i];
        if (t->valid != 0u)
        {
            SSF_ASSERT(SSFMLKEMDecapsFromSeed(st->p, t->seed, t->c, t->cLen, k));
            SSF_ASSERT(memcmp(k, t->k, 32u) == 0);
            SSFMLKEMExpandKey(st->p, t->seed, _utEk, sizeof(_utEk), _utDk, sizeof(_utDk));
            SSF_ASSERT(_UTSha3Eq(_utEk, st->ekLen, t->ekHash));
            SSF_ASSERT(SSFMLKEMDecaps(st->p, _utDk, st->dkLen, t->c, t->cLen, k));
            SSF_ASSERT(memcmp(k, t->k, 32u) == 0);
        }
        else
        {
            memset(k, 0xA5, sizeof(k));
            SSF_ASSERT(SSFMLKEMDecapsFromSeed(st->p, t->seed, t->c, t->cLen, k) == false);
            SSF_ASSERT(_UTIsZero(k, sizeof(k)));
            SSFMLKEMExpandKey(st->p, t->seed, _utEk, sizeof(_utEk), _utDk, sizeof(_utDk));
            _UTDecapsBad(st, _utDk, st->dkLen, t->c, t->cLen);
        }
    }
    for (i = 0; i < vs->encapsCount; i++)
    {
        const SSFMLKEMWPEncaps_t *t = &vs->encaps[i];
        if (t->valid != 0u)
        {
            SSF_ASSERT(SSFMLKEMCheckEncapsKey(st->p, t->ek, t->ekLen));
            _SSFMLKEMUTEncapsInternal(st->p, t->ek, t->m, k, _utC);
            SSF_ASSERT(_UTSha3Eq(_utC, st->cLen, t->cHash));
            SSF_ASSERT(memcmp(k, t->k, 32u) == 0);
            SSF_ASSERT(SSFMLKEMEncaps(st->p, t->ek, t->ekLen, _utC, sizeof(_utC), k));
        }
        else
        {
            _UTEkBad(st, t->ek, t->ekLen);
        }
    }
    for (i = 0; i < vs->keyGenCount; i++)
    {
        const SSFMLKEMWPKeyGen_t *t = &vs->keyGen[i];
        SSFMLKEMExpandKey(st->p, t->seed, _utEk, sizeof(_utEk), _utDk, sizeof(_utDk));
        SSF_ASSERT(_UTSha3Eq(_utEk, st->ekLen, t->ekHash));
        SSF_ASSERT(_UTSha3Eq(_utDk, st->dkLen, t->dkHash));
    }
    for (i = 0; i < vs->semiCount; i++)
    {
        const SSFMLKEMWPSemi_t *t = &vs->semi[i];
        if (t->valid != 0u)
        {
            SSF_ASSERT(SSFMLKEMDecaps(st->p, t->dk, t->dkLen, t->c, t->cLen, k));
            SSF_ASSERT(memcmp(k, t->k, 32u) == 0);
        }
        else
        {
            _UTDecapsBad(st, t->dk, t->dkLen, t->c, t->cLen);
        }
    }
}
#endif /* SSF_MLKEM_UT_WYCHEPROOF */

#if SSF_MLKEM_UT_CCTV == 1
/* --------------------------------------------------------------------------------------------- */
/* T14 / T18: C2SP CCTV modulus, strcmp and unluckysample vectors of one set.                    */
/* --------------------------------------------------------------------------------------------- */
static void _UTCCTVVecSet(const SSFMLKEMCCTV_t *vs)
{
    static uint8_t ek[SSF_MLKEM_1024_EK_SIZE];
    const _UTSet_t *st = _UTFindSet(vs->paramSet);
    uint8_t k[32];
    uint32_t i;

    SSF_ASSERT(SSFMLKEMDecaps(st->p, vs->strcmpDk, st->dkLen, vs->strcmpC, st->cLen, k));
    SSF_ASSERT(memcmp(k, vs->strcmpK, 32u) == 0);

    SSF_ASSERT(SSFMLKEMCheckEncapsKey(st->p, vs->unluckyEk, st->ekLen));
    _SSFMLKEMUTEncapsInternal(st->p, vs->unluckyEk, vs->unluckyM, k, _utC);
    SSF_ASSERT(memcmp(_utC, vs->unluckyC, st->cLen) == 0);
    SSF_ASSERT(memcmp(k, vs->unluckyK, 32u) == 0);
    SSF_ASSERT(SSFMLKEMDecaps(st->p, vs->unluckyDk, st->dkLen, vs->unluckyC, st->cLen, k));
    SSF_ASSERT(memcmp(k, vs->unluckyK, 32u) == 0);

    SSF_ASSERT(SSFMLKEMCheckEncapsKey(st->p, vs->modBaseEk, st->ekLen));
    for (i = 0; i < vs->modCount; i++)
    {
        memcpy(ek, vs->modBaseEk, st->ekLen);
        _UTSet12(ek, vs->modPairs[2u * i], vs->modPairs[(2u * i) + 1u]);
        _UTEkBad(st, ek, st->ekLen);
    }
}
#endif /* SSF_MLKEM_UT_CCTV */

#if SSF_MLKEM_UT_ACCUMULATED_COUNT != 0u
/* --------------------------------------------------------------------------------------------- */
/* T18: the C2SP CCTV accumulated test of one set. A SHAKE128 stream with empty input draws d,  */
/* z, m and a random ciphertext per case; ek, dk, c, K and the K of the random ciphertext go    */
/* into a running SHAKE128 whose first 32 bytes are compared at the end. CCTV publishes digests */
/* for the FIPS 203 draft's key generation; these are for the final standard, computed by SSF  */
/* and by OpenSSL (black box), which agree.                                                     */
/* --------------------------------------------------------------------------------------------- */
static void _UTAccumulated(const _UTSet_t *st)
{
#if SSF_MLKEM_UT_ACCUMULATED_COUNT == 1000u
    static const char *expect[3] = {
        "9144b1054d29546b0f7fdd2e48dbb6d68c573dd468845c5e97eb2dba77a8f1e9",
        "5706194c22e3e0977b570e636de7364abce0609b341433cc4eb48062080b7c76",
        "df23d235ef494a38b2de2deda2704bb1312dd88ef6987ec4fc6f08fe5963ed7f" };
#else
    static const char *expect[3] = {
        "705dcffc87f4e67e35a09dcaa31772e86f3341bd3ccf1e78a5fef99ae6a35a13",
        "f959d18d3d1180121433bf0e05f11e7908cf9d03edc150b2b07cb90bef5bc1c1",
        "e3bf82b013307b2e9d47dde791ff6dfc82e694e6382404abdb948b908b75bad5" };
#endif
    static SSFSHA3Context_t rng;
    static SSFSHA3Context_t acc;
    uint8_t seed[64];
    uint8_t m[32];
    uint8_t k1[32];
    uint8_t k2[32];
    uint8_t h[32];
    char hex[65];
    uint32_t n;

    SSFSHAKE128Begin(&rng);
    SSFSHAKE128Begin(&acc);
    for (n = 0; n < SSF_MLKEM_UT_ACCUMULATED_COUNT; n++)
    {
        SSFSHAKESqueeze(&rng, seed, sizeof(seed));
        SSFSHAKESqueeze(&rng, m, sizeof(m));
        SSFSHAKESqueeze(&rng, _utC2, st->cLen);
        SSFMLKEMExpandKey(st->p, seed, _utEk, sizeof(_utEk), _utDk, sizeof(_utDk));
        _SSFMLKEMUTEncapsInternal(st->p, _utEk, m, k1, _utC);
        SSF_ASSERT(SSFMLKEMDecaps(st->p, _utDk, st->dkLen, _utC, st->cLen, k2));
        SSF_ASSERT(memcmp(k1, k2, 32u) == 0);
        SSFSHAKEAbsorb(&acc, _utEk, st->ekLen);
        SSFSHAKEAbsorb(&acc, _utDk, st->dkLen);
        SSFSHAKEAbsorb(&acc, _utC, st->cLen);
        SSFSHAKEAbsorb(&acc, k1, 32u);
        SSF_ASSERT(SSFMLKEMDecaps(st->p, _utDk, st->dkLen, _utC2, st->cLen, k2));
        if ((n % 8u) == 0u)
        {
            SSF_ASSERT(SSFMLKEMDecapsFromSeed(st->p, seed, _utC2, st->cLen, k1));
            SSF_ASSERT(memcmp(k1, k2, 32u) == 0);
        }
        SSFSHAKEAbsorb(&acc, k2, 32u);
    }
    SSFSHAKESqueeze(&acc, h, sizeof(h));
    SSFSHAKEDeInit(&acc);
    SSFSHAKEDeInit(&rng);
    for (n = 0; n < 32u; n++) snprintf(&hex[2u * n], 3, "%02x", h[n]);
    SSF_ASSERT(strcmp(hex, expect[(st->n == 512u) ? 0 : ((st->n == 768u) ? 1 : 2)]) == 0);
}
#endif /* SSF_MLKEM_UT_ACCUMULATED_COUNT */

#if SSF_MLKEM_OSSL_VERIFY == 1
/* --------------------------------------------------------------------------------------------- */
/* T19: OpenSSL encapsulates to SSF's keys and decapsulates SSF's ciphertexts.                   */
/* --------------------------------------------------------------------------------------------- */
static void _UTOpenSSLPublicSet(const _UTSet_t *st)
{
    char name[16];
    uint32_t n;

    snprintf(name, sizeof(name), "ML-KEM-%u", (unsigned)st->n);
    for (n = 0; n < 100u; n++)
    {
        uint8_t seed[64];
        uint8_t k1[32];
        uint8_t k2[32];
        static uint8_t buf[SSF_MLKEM_1024_DK_SIZE];
        size_t len;
        size_t klen;
        EVP_PKEY_CTX *ctx;
        EVP_PKEY *pkey = NULL;
        OSSL_PARAM params[2];

        /* OpenSSL encapsulates to SSF's ek; SSF decapsulates */
        SSF_ASSERT(SSFMLKEMKeyGen(st->p, _utEk, sizeof(_utEk), seed));
        ctx = EVP_PKEY_CTX_new_from_name(NULL, name, NULL);
        SSF_ASSERT((ctx != NULL) && (EVP_PKEY_fromdata_init(ctx) == 1));
        params[0] = OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_PUB_KEY, _utEk, st->ekLen);
        params[1] = OSSL_PARAM_construct_end();
        SSF_ASSERT(EVP_PKEY_fromdata(ctx, &pkey, EVP_PKEY_PUBLIC_KEY, params) == 1);
        EVP_PKEY_CTX_free(ctx);
        ctx = EVP_PKEY_CTX_new_from_pkey(NULL, pkey, NULL);
        SSF_ASSERT((ctx != NULL) && (EVP_PKEY_encapsulate_init(ctx, NULL) == 1));
        len = sizeof(buf);
        klen = sizeof(k1);
        SSF_ASSERT(EVP_PKEY_encapsulate(ctx, buf, &len, k1, &klen) == 1);
        SSF_ASSERT((len == st->cLen) && (klen == 32u));
        EVP_PKEY_CTX_free(ctx);
        EVP_PKEY_free(pkey);
        pkey = NULL;
        SSF_ASSERT(SSFMLKEMDecapsFromSeed(st->p, seed, buf, len, k2));
        SSF_ASSERT(memcmp(k1, k2, 32u) == 0);
        SSFMLKEMExpandKey(st->p, seed, _utEk, sizeof(_utEk), _utDk, sizeof(_utDk));
        SSF_ASSERT(SSFMLKEMDecaps(st->p, _utDk, st->dkLen, buf, len, k2));
        SSF_ASSERT(memcmp(k1, k2, 32u) == 0);

        /* SSF encapsulates to OpenSSL's ek; OpenSSL decapsulates */
        ctx = EVP_PKEY_CTX_new_from_name(NULL, name, NULL);
        SSF_ASSERT((ctx != NULL) && (EVP_PKEY_keygen_init(ctx) == 1));
        SSF_ASSERT(EVP_PKEY_generate(ctx, &pkey) == 1);
        EVP_PKEY_CTX_free(ctx);
        SSF_ASSERT(EVP_PKEY_get_octet_string_param(pkey, OSSL_PKEY_PARAM_PUB_KEY, buf,
                                                   sizeof(buf), &len) == 1);
        SSF_ASSERT(SSFMLKEMEncaps(st->p, buf, len, _utC, sizeof(_utC), k1));
        ctx = EVP_PKEY_CTX_new_from_pkey(NULL, pkey, NULL);
        SSF_ASSERT((ctx != NULL) && (EVP_PKEY_decapsulate_init(ctx, NULL) == 1));
        klen = sizeof(k2);
        SSF_ASSERT(EVP_PKEY_decapsulate(ctx, k2, &klen, _utC, st->cLen) == 1);
        SSF_ASSERT((klen == 32u) && (memcmp(k1, k2, 32u) == 0));
        EVP_PKEY_CTX_free(ctx);
        EVP_PKEY_free(pkey);
    }
}
#endif /* SSF_MLKEM_OSSL_VERIFY */

/* T20: contract checks of the public functions on one enabled set. */
static void _UTDBCPublic(const _UTSet_t *st)
{
    static uint8_t seed[SSF_MLKEM_SEED_SIZE];
    static uint8_t k[32];
    SSFMLKEMParam_t p = st->p;
    size_t ekS = sizeof(_utEk);
    size_t dkS = sizeof(_utDk);
    size_t cS = sizeof(_utC);

    SSF_ASSERT_TEST(SSFMLKEMKeyGen(SSF_MLKEM_PARAM_MIN, _utEk, ekS, seed));
    SSF_ASSERT_TEST(SSFMLKEMKeyGen(SSF_MLKEM_PARAM_MAX, _utEk, ekS, seed));
    SSF_ASSERT_TEST(SSFMLKEMKeyGen(p, NULL, ekS, seed));
    SSF_ASSERT_TEST(SSFMLKEMKeyGen(p, _utEk, st->ekLen - 1u, seed));
    SSF_ASSERT_TEST(SSFMLKEMKeyGen(p, _utEk, ekS, NULL));

    SSF_ASSERT_TEST(SSFMLKEMExpandKey(SSF_MLKEM_PARAM_MAX, seed, _utEk, ekS, _utDk, dkS));
    SSF_ASSERT_TEST(SSFMLKEMExpandKey(p, NULL, _utEk, ekS, _utDk, dkS));
    SSF_ASSERT_TEST(SSFMLKEMExpandKey(p, seed, NULL, ekS, _utDk, dkS));
    SSF_ASSERT_TEST(SSFMLKEMExpandKey(p, seed, _utEk, st->ekLen - 1u, _utDk, dkS));
    SSF_ASSERT_TEST(SSFMLKEMExpandKey(p, seed, _utEk, ekS, NULL, dkS));
    SSF_ASSERT_TEST(SSFMLKEMExpandKey(p, seed, _utEk, ekS, _utDk, st->dkLen - 1u));

    SSF_ASSERT_TEST(SSFMLKEMEncaps(SSF_MLKEM_PARAM_MIN, _utEk, st->ekLen, _utC, cS, k));
    SSF_ASSERT_TEST(SSFMLKEMEncaps(p, NULL, st->ekLen, _utC, cS, k));
    SSF_ASSERT_TEST(SSFMLKEMEncaps(p, _utEk, st->ekLen, NULL, cS, k));
    SSF_ASSERT_TEST(SSFMLKEMEncaps(p, _utEk, st->ekLen, _utC, st->cLen - 1u, k));
    SSF_ASSERT_TEST(SSFMLKEMEncaps(p, _utEk, st->ekLen, _utC, cS, NULL));

    SSF_ASSERT_TEST(SSFMLKEMDecaps(SSF_MLKEM_PARAM_MAX, _utDk, st->dkLen, _utC, st->cLen, k));
    SSF_ASSERT_TEST(SSFMLKEMDecaps(p, NULL, st->dkLen, _utC, st->cLen, k));
    SSF_ASSERT_TEST(SSFMLKEMDecaps(p, _utDk, st->dkLen, NULL, st->cLen, k));
    SSF_ASSERT_TEST(SSFMLKEMDecaps(p, _utDk, st->dkLen, _utC, st->cLen, NULL));

    SSF_ASSERT_TEST(SSFMLKEMDecapsFromSeed(SSF_MLKEM_PARAM_MIN, seed, _utC, st->cLen, k));
    SSF_ASSERT_TEST(SSFMLKEMDecapsFromSeed(p, NULL, _utC, st->cLen, k));
    SSF_ASSERT_TEST(SSFMLKEMDecapsFromSeed(p, seed, NULL, st->cLen, k));
    SSF_ASSERT_TEST(SSFMLKEMDecapsFromSeed(p, seed, _utC, st->cLen, NULL));

    SSF_ASSERT_TEST(SSFMLKEMCheckEncapsKey(SSF_MLKEM_PARAM_MAX, _utEk, st->ekLen));
    SSF_ASSERT_TEST(SSFMLKEMCheckEncapsKey(p, NULL, st->ekLen));
    SSF_ASSERT_TEST(SSFMLKEMCheckDecapsKey(SSF_MLKEM_PARAM_MIN, _utDk, st->dkLen));
    SSF_ASSERT_TEST(SSFMLKEMCheckDecapsKey(p, NULL, st->dkLen));

#if SSF_MLKEM_CONFIG_ENABLE_512 != 1
    SSF_ASSERT_TEST(SSFMLKEMKeyGen(SSF_MLKEM_PARAM_512, _utEk, ekS, seed));
    SSF_ASSERT_TEST(SSFMLKEMDecaps(SSF_MLKEM_PARAM_512, _utDk, 1632u, _utC, 768u, k));
#endif
#if SSF_MLKEM_CONFIG_ENABLE_768 != 1
    SSF_ASSERT_TEST(SSFMLKEMEncaps(SSF_MLKEM_PARAM_768, _utEk, 1184u, _utC, cS, k));
    SSF_ASSERT_TEST(SSFMLKEMDecapsFromSeed(SSF_MLKEM_PARAM_768, seed, _utC, 1088u, k));
#endif
#if SSF_MLKEM_CONFIG_ENABLE_1024 != 1
    SSF_ASSERT_TEST(SSFMLKEMExpandKey(SSF_MLKEM_PARAM_1024, seed, _utEk, ekS, _utDk, dkS));
    SSF_ASSERT_TEST(SSFMLKEMCheckEncapsKey(SSF_MLKEM_PARAM_1024, _utEk, 1568u));
#endif
}

/* Contract checks of the seams, kept out of SSFMLKEMUnitTest so setjmp does not clobber its   */
/* locals.                                                                                       */
static void _UTDBC(void)
{
    static uint8_t seed[32];
    static uint16_t f[UT_N];

    SSF_ASSERT_TEST(_SSFMLKEMUTKeyGenInternal(SSF_MLKEM_PARAM_MIN, seed, seed, _utEk, _utDk));
    SSF_ASSERT_TEST(_SSFMLKEMUTKeyGenInternal(SSF_MLKEM_PARAM_MAX, seed, seed, _utEk, _utDk));
    SSF_ASSERT_TEST(_SSFMLKEMUTEncapsInternal(SSF_MLKEM_PARAM_MAX, _utEk, seed, seed, _utC));
    SSF_ASSERT_TEST(_SSFMLKEMUTDecapsInternal(SSF_MLKEM_PARAM_MIN, _utDk, _utC, seed));
#if SSF_MLKEM_CONFIG_ENABLE_512 != 1
    SSF_ASSERT_TEST(_SSFMLKEMUTKeyGenInternal(SSF_MLKEM_PARAM_512, seed, seed, _utEk, _utDk));
#endif
#if SSF_MLKEM_CONFIG_ENABLE_768 != 1
    SSF_ASSERT_TEST(_SSFMLKEMUTKeyGenInternal(SSF_MLKEM_PARAM_768, seed, seed, _utEk, _utDk));
#endif
#if SSF_MLKEM_CONFIG_ENABLE_1024 != 1
    SSF_ASSERT_TEST(_SSFMLKEMUTKeyGenInternal(SSF_MLKEM_PARAM_1024, seed, seed, _utEk, _utDk));
#endif
    SSF_ASSERT_TEST(_SSFMLKEMUTSampleCBD(f, seed, 0, 1u));
    SSF_ASSERT_TEST(_SSFMLKEMUTSampleCBD(f, seed, 0, 4u));
}

/* --------------------------------------------------------------------------------------------- */
/* Performs ML-KEM unit test.                                                                    */
/* --------------------------------------------------------------------------------------------- */
void SSFMLKEMUnitTest(void)
{
    static const uint8_t ds[] = { 1u, 4u, 5u, 10u, 11u };
    static uint16_t f[UT_N];
    static uint16_t g[UT_N];
    static uint16_t h[UT_N];
    static uint16_t r[UT_N];
    static uint8_t b1[32u * 12u];
    static uint8_t b2[32u * 12u];
    uint32_t i;
    uint32_t j;
    uint32_t n;

    /* ---- T1: zeta table and gamma values from zeta = 17 and BitRev7 ---- */
    {
        const uint16_t *z = _SSFMLKEMUTGetZetas();

        /* 17 is a primitive 256th root of unity mod q: 17^128 = -1, so its order is 256 */
        SSF_ASSERT(_UTPowQ(17u, 128u) == (UT_Q - 1u));
        SSF_ASSERT(_UTPowQ(17u, 256u) == 1u);
        for (i = 0; i < 128u; i++) SSF_ASSERT(z[i] == _UTPowQ(17u, _UTBitRev7(i)));

        /* gamma_2i = zeta[64 + i], gamma_2i+1 = q - zeta[64 + i] (ssfmlkem.c relies on it) */
        for (i = 0; i < 64u; i++)
        {
            SSF_ASSERT(_UTGamma(2u * i) == z[64u + i]);
            SSF_ASSERT(_UTGamma((2u * i) + 1u) == (UT_Q - z[64u + i]));
        }
    }

    /* ---- T2: arithmetic, exhaustive over the whole input range ---- */
    {
        uint32_t a;
        uint32_t bb;
        for (a = 0; a < (1ul << 24); a++) SSF_ASSERT(_SSFMLKEMUTDivQ(a) == (a / UT_Q));
        for (a = 0; a < UT_Q; a++)
        {
            for (bb = 0; bb < UT_Q; bb++)
            {
                SSF_ASSERT(_SSFMLKEMUTAdd((uint16_t)a, (uint16_t)bb) == ((a + bb) % UT_Q));
                SSF_ASSERT(_SSFMLKEMUTSub((uint16_t)a, (uint16_t)bb) ==
                           ((a + UT_Q - bb) % UT_Q));
                SSF_ASSERT(_SSFMLKEMUTMul((uint16_t)a, (uint16_t)bb) == ((a * bb) % UT_Q));
            }
        }
    }

    /* ---- T3: NTT against its definition, inverse, and multiplication ---- */
    for (n = 0; n < (100u + UT_N); n++)
    {
        /* Unit vectors X^j first, then random polynomials */
        if (n < UT_N) { memset(f, 0, sizeof(f)); f[n] = 1u; }
        else _UTRandPoly(f);
        memcpy(g, f, sizeof(f));
        _SSFMLKEMUTNTT(g);
        _UTNTTDef(h, f);
        SSF_ASSERT(_UTPolyEq(g, h));
        _SSFMLKEMUTInvNTT(g);
        SSF_ASSERT(_UTPolyEq(g, f));
    }
    for (n = 0; n < 52u; n++)
    {
        if (n == 0u)
        {
            /* All q - 1 */
            for (i = 0; i < UT_N; i++)
            {
                f[i] = (uint16_t)(UT_Q - 1u);
                g[i] = (uint16_t)(UT_Q - 1u);
            }
        }
        else if (n == 1u)
        {
            /* X^255 * X^255 = X^510 = -X^254 */
            memset(f, 0, sizeof(f));
            memset(g, 0, sizeof(g));
            f[255] = 1u;
            g[255] = 1u;
        }
        else { _UTRandPoly(f); _UTRandPoly(g); }
        _UTPolyMulDef(r, f, g);
        if (n == 1u)
        {
            for (i = 0; i < UT_N; i++) SSF_ASSERT(r[i] == ((i == 254u) ? (UT_Q - 1u) : 0u));
        }
        _SSFMLKEMUTNTT(f);
        _SSFMLKEMUTNTT(g);
        _SSFMLKEMUTMultiplyNTTs(h, f, g);
        _SSFMLKEMUTInvNTT(h);
        SSF_ASSERT(_UTPolyEq(h, r));
    }

    /* ---- T4: Compress / Decompress, exhaustive (FIPS 203 4.2.1) ---- */
    for (j = 0; j < sizeof(ds); j++)
    {
        uint32_t d = ds[j];
        /* round(q / 2^(d+1)) */
        uint32_t bound = ((2u * UT_Q) + (1u << (d + 1u))) / (1u << (d + 2u));
        for (i = 0; i < UT_Q; i++)
        {
            uint32_t y = _SSFMLKEMUTCompress((uint16_t)i, (uint8_t)d);
            uint32_t x;
            uint32_t diff;
            SSF_ASSERT(y == ((((i << (d + 1u)) + UT_Q) / (2u * UT_Q)) % (1u << d)));
            x = _SSFMLKEMUTDecompress((uint16_t)y, (uint8_t)d);
            diff = (x >= i) ? (x - i) : (i - x);
            if (diff > (UT_Q / 2u)) diff = UT_Q - diff;
            SSF_ASSERT(diff <= bound);
        }
        for (i = 0; i < (1u << d); i++)
        {
            SSF_ASSERT(_SSFMLKEMUTDecompress((uint16_t)i, (uint8_t)d) ==
                       (((2u * UT_Q * i) + (1u << d)) / (1u << (d + 1u))));
        }
    }

    /* ---- T5: ByteEncode / ByteDecode against FIPS 203 Algorithms 3..6 ---- */
    for (j = 1; j <= 12u; j++)
    {
        uint32_t m = (j < 12u) ? (1u << j) : UT_Q;
        for (n = 0; n < 20u; n++)
        {
            for (i = 0; i < UT_N; i++) f[i] = (uint16_t)(_UTRand() % m);
            _SSFMLKEMUTByteEncode(b1, f, (uint8_t)j);
            _UTByteEncodeDef(b2, f, j);
            SSF_ASSERT(memcmp(b1, b2, 32u * j) == 0);
            _SSFMLKEMUTByteDecode(g, b1, (uint8_t)j);
            SSF_ASSERT(_UTPolyEq(g, f));

            /* Decode of arbitrary bytes, including 12-bit values >= q */
            for (i = 0; i < (32u * j); i++) b1[i] = (uint8_t)_UTRand();
            _SSFMLKEMUTByteDecode(g, b1, (uint8_t)j);
            _UTByteDecodeDef(h, b1, j);
            SSF_ASSERT(_UTPolyEq(g, h));
        }
    }
    memset(b1, 0xFF, 384u);
    _SSFMLKEMUTByteDecode(g, b1, 12u);
    for (i = 0; i < UT_N; i++) SSF_ASSERT(g[i] == (4095u - UT_Q));
    for (i = 0; i < UT_N; i += 2u)
    {
        /* Every coefficient encodes q = 0xD01: decodes to 0 */
        b1[(3u * i) / 2u] = 0x01u;
        b1[((3u * i) / 2u) + 1u] = 0x1Du;
        b1[((3u * i) / 2u) + 2u] = 0xD0u;
    }
    _SSFMLKEMUTByteDecode(g, b1, 12u);
    for (i = 0; i < UT_N; i++) SSF_ASSERT(g[i] == 0u);

#if SSF_MLKEM_UT_CCTV_INTERMEDIATE == 1
    /* ---- T6: CCTV intermediate values, every K-PKE arithmetic step ---- */
    for (i = 0; i < SSF_CCTV_MLKEM_INT_COUNT; i++) _UTCCTVSet(&_cctvMLKEMInt[i]);
#endif /* SSF_MLKEM_UT_CCTV_INTERMEDIATE */

    /* ---- T7: SampleNTT and SamplePolyCBD against FIPS 203 Algorithms 7 and 8 ---- */
    for (n = 0; n < 8u; n++)
    {
        uint8_t seed[32];
        uint8_t a;
        uint8_t bb;

        _UTRandBytes(seed, sizeof(seed));
        for (a = 0; a < 4u; a++)
        {
            for (bb = 0; bb < 4u; bb++)
            {
                /* A sentinel after the output catches a write past coefficient 255, which   */
                /* would leave the 256 outputs unchanged                                      */
                static uint16_t fs[UT_N + 1u];
                fs[UT_N] = 0xA5A5u;
                _SSFMLKEMUTSampleNTT(fs, seed, a, bb);
                SSF_ASSERT(fs[UT_N] == 0xA5A5u);
                _UTSampleNTTDef(g, seed, a, bb);
                SSF_ASSERT(_UTPolyEq(fs, g));
                for (i = 0; i < UT_N; i++) SSF_ASSERT(fs[i] < UT_Q);
            }
        }
        for (j = 2; j <= 3u; j++)
        {
            uint8_t nn = (uint8_t)_UTRand();
            _SSFMLKEMUTSampleCBD(f, seed, nn, (uint8_t)j);
            _UTSampleCBDDef(g, seed, nn, j);
            SSF_ASSERT(_UTPolyEq(f, g));
        }
    }
    for (j = 2; j <= 3u; j++)
    {
        /* Coefficient distribution of CBD_eta over 2^16 samples: chi-square against the */
        /* binomial P(v) = C(2 eta, eta + v) / 2^(2 eta), v in [-eta, eta]               */
        static const uint32_t binom[7] = { 1u, 6u, 15u, 20u, 15u, 6u, 1u }; /* C(6, x) */
        static const uint32_t binom4[5] = { 1u, 4u, 6u, 4u, 1u };          /* C(4, x) */
        uint32_t count[7];
        double chi = 0.0;
        uint8_t seed[32];
        uint32_t v;

        memset(count, 0, sizeof(count));
        _UTRandBytes(seed, sizeof(seed));
        for (n = 0; n < 256u; n++)
        {
            _SSFMLKEMUTSampleCBD(f, seed, (uint8_t)n, (uint8_t)j);
            for (i = 0; i < UT_N; i++)
            {
                v = (f[i] <= j) ? (f[i] + j) : (f[i] + j - UT_Q);
                SSF_ASSERT(v <= (2u * j));
                count[v]++;
            }
        }
        for (v = 0; v <= (2u * j); v++)
        {
            double e = 65536.0 * (double)((j == 3u) ? binom[v] : binom4[v]) /
                       (double)(1u << (2u * j));
            chi += ((double)count[v] - e) * ((double)count[v] - e) / e;
        }
        /* 4 or 6 degrees of freedom: 30 is far beyond the 99.99th percentile (about 23) */
        SSF_ASSERT(chi < 30.0);
    }

#if SSF_MLKEM_UT_CCTV_INTERMEDIATE == 1
    /* ---- T8: CCTV intermediate values, sampling and the ML-KEM internal functions ---- */
    for (i = 0; i < SSF_CCTV_MLKEM_INT_COUNT; i++) _UTCCTVSet2(&_cctvMLKEMInt[i]);
#endif /* SSF_MLKEM_UT_CCTV_INTERMEDIATE */

#if SSF_MLKEM_UT_ACVP == 1
    /* ---- T9: NIST ACVP keyGen, encapsulation and decapsulation vectors ---- */
    for (i = 0; i < SSF_ACVP_MLKEM_SET_COUNT; i++) _UTACVPSet(&_acvpMLKEMSets[i]);
#endif /* SSF_MLKEM_UT_ACVP */

    /* ---- T10..T12 per enabled set ---- */
    for (i = 0; i < UT_SET_COUNT; i++) _UTSet(&_utSets[i]);

    /* ---- T13..T15, T21: the public functions per enabled set ---- */
    for (i = 0; i < UT_SET_COUNT; i++) _UTPublicSet(&_utSets[i]);

#if SSF_MLKEM_UT_WYCHEPROOF == 1
    /* ---- T17: C2SP Wycheproof ---- */
    for (i = 0; i < SSF_WP_MLKEM_SET_COUNT; i++) _UTWPSet(&_wpMLKEMSets[i]);
#endif /* SSF_MLKEM_UT_WYCHEPROOF */

#if SSF_MLKEM_UT_CCTV == 1
    /* ---- T14, T18: C2SP CCTV modulus, strcmp, unluckysample ---- */
    for (i = 0; i < SSF_CCTV_MLKEM_SET_COUNT; i++) _UTCCTVVecSet(&_cctvMLKEMSets[i]);
#endif /* SSF_MLKEM_UT_CCTV */

#if SSF_MLKEM_UT_ACCUMULATED_COUNT != 0u
    /* ---- T18: C2SP CCTV accumulated test, final-standard digests ---- */
    for (i = 0; i < UT_SET_COUNT; i++) _UTAccumulated(&_utSets[i]);
#endif /* SSF_MLKEM_UT_ACCUMULATED_COUNT */

#if SSF_MLKEM_OSSL_VERIFY == 1
    /* ---- T19: OpenSSL with the public functions ---- */
    for (i = 0; i < UT_SET_COUNT; i++) _UTOpenSSLPublicSet(&_utSets[i]);
#endif

#if SSF_MLKEM_CONFIG_ENABLE_512 == 1
    /* ---- RFC 9935 C.4 and RFC 9936 examples ---- */
    _UTRFCExamples();
#endif

    /* ---- T20 and the seams: contract checks ---- */
    _UTDBC();
    _UTDBCPublic(&_utSets[0]);
}

#else /* SSF_MLKEM_ENABLE */
void SSFMLKEMUnitTest(void)
{
}
#endif /* SSF_MLKEM_ENABLE */
#endif /* SSF_CONFIG_MLKEM_UNIT_TEST */
