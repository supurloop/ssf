/* --------------------------------------------------------------------------------------------- */
/* Small System Framework                                                                        */
/*                                                                                               */
/* ssfmldsa_ut.c                                                                               */
/* Provides ML-DSA unit test.                                                                  */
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
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include "ssfassert.h"
#include "ssfmldsa.h"
#include "ssfsha3.h"
#include "ssfsha2.h"

#if (SSF_CONFIG_HAVE_OPENSSL == 1) && (SSF_CONFIG_MLDSA_UNIT_TEST == 1)
#include <openssl/opensslv.h>
/* Are the OpenSSL headers 3.5 or later, the first with ML-DSA? */
#if OPENSSL_VERSION_NUMBER >= 0x30500000L
/* Yes, cross-check against OpenSSL */
#define SSF_MLDSA_OSSL_VERIFY 1
#include <openssl/evp.h>
#include <openssl/params.h>
#include <openssl/core_names.h>
#else
/* No, skip the OpenSSL cross-check */
#define SSF_MLDSA_OSSL_VERIFY 0
#endif
#else
#define SSF_MLDSA_OSSL_VERIFY 0
#endif

#if SSF_CONFIG_MLDSA_UNIT_TEST == 1
#if SSF_MLDSA_ENABLE

/* 1 runs the C2SP CCTV exhaustive field-operation vector (A5, about 100 M lines hashed); */
/* 0 leaves it out.                                                                        */
#ifndef SSF_MLDSA_UT_CCTV_FIELD
#define SSF_MLDSA_UT_CCTV_FIELD (0u)
#endif

/* 1 runs the NIST ACVP vectors; 0 leaves them out (smaller test image). */
/* Iterations of the C2SP CCTV accumulated test per enabled set: 100, or 10000 (U07). */
#ifndef SSF_MLDSA_UT_CCTV_ITERATIONS
#define SSF_MLDSA_UT_CCTV_ITERATIONS (100u)
#endif

#ifndef SSF_MLDSA_UT_ACVP
#define SSF_MLDSA_UT_ACVP (1u)
#endif

/* 1 runs the C2SP Wycheproof vectors; 0 leaves them out. */
#ifndef SSF_MLDSA_UT_WYCHEPROOF
#define SSF_MLDSA_UT_WYCHEPROOF (1u)
#endif

#if SSF_MLDSA_UT_ACVP == 1
#include "acvp_mldsa.h"
#endif
#if SSF_MLDSA_UT_WYCHEPROOF == 1
#include "wycheproof_mldsa.h"
#endif

#define UT_N (SSF_MLDSA_N)
#define UT_Q ((int32_t)SSF_MLDSA_Q)
#define UT_ZETA (1753u)                      /* FIPS 204 section 4: a 512th root of unity */
#define UT_D (13)                            /* Dropped bits of t */
#define UT_GAMMA2_88 ((UT_Q - 1) / 88)       /* ML-DSA-44 */
#define UT_GAMMA2_32 ((UT_Q - 1) / 32)       /* ML-DSA-65 and ML-DSA-87 */
#define UT_R_MOD_Q (4193792)                 /* 2^32 mod q; recomputed in A1 */

/* --------------------------------------------------------------------------------------------- */
/* Test helpers, written from the FIPS 204 definitions and independent of ssfmldsa.c.            */
/* --------------------------------------------------------------------------------------------- */
static uint32_t _utRand = 0x2468ACE1u;

/* Returns the next value of a fixed-seed xorshift32 generator (test data only). */
static uint32_t _UTRand(void)
{
    _utRand ^= _utRand << 13;
    _utRand ^= _utRand >> 17;
    _utRand ^= _utRand << 5;
    return _utRand;
}

/* Returns a mod q in [0, q) for any a. */
static int32_t _UTModQ(int64_t a)
{
    int64_t r = a % UT_Q;
    if (r < 0) r += UT_Q;
    return (int32_t)r;
}

/* Returns base^e mod q by square and multiply. */
static int32_t _UTPowQ(int64_t base, uint32_t e)
{
    uint64_t r = 1u;
    uint64_t b = (uint64_t)_UTModQ(base);
    while (e != 0u)
    {
        if ((e & 1u) != 0u) r = (r * b) % (uint64_t)UT_Q;
        b = (b * b) % (uint64_t)UT_Q;
        e >>= 1;
    }
    return (int32_t)r;
}

/* Returns the 8-bit reversal of i (FIPS 204 Algorithm 43 BitRev8). */
static uint32_t _UTBitRev8(uint32_t i)
{
    uint32_t r = 0;
    uint32_t b;
    for (b = 0; b < 8u; b++) r |= ((i >> b) & 1u) << (7u - b);
    return r;
}

/* Fills f with random coefficients in [0, q). */
static void _UTRandPoly(int32_t *f)
{
    uint32_t i;
    for (i = 0; i < UT_N; i++) f[i] = (int32_t)(_UTRand() % (uint32_t)UT_Q);
}

/* h = f * g in Z_q[X] / (X^256 + 1) by the schoolbook method. */
static void _UTSchoolbook(int32_t *h, const int32_t *f, const int32_t *g)
{
    static int64_t acc[UT_N];
    uint32_t i;
    uint32_t j;

    memset(acc, 0, sizeof(acc));
    for (i = 0; i < UT_N; i++)
    {
        for (j = 0; j < UT_N; j++)
        {
            int64_t p = ((int64_t)f[i] * g[j]) % UT_Q;
            if (i + j < UT_N) acc[i + j] = (acc[i + j] + p) % UT_Q;
            else acc[i + j - UT_N] = (acc[i + j - UT_N] - p) % UT_Q;
        }
    }
    for (i = 0; i < UT_N; i++) h[i] = _UTModQ(acc[i]);
}

/* fh[i] = f(zeta^(2 BitRev8(i) + 1)) mod q: the NTT by its definition (FIPS 204 section 7.5). */
static void _UTNTTByDefinition(int32_t *fh, const int32_t *f)
{
    uint32_t i;
    uint32_t j;

    for (i = 0; i < UT_N; i++)
    {
        uint64_t x = (uint64_t)_UTPowQ(UT_ZETA, 2u * _UTBitRev8(i) + 1u);
        uint64_t acc = 0u;
        for (j = UT_N; j > 0u; j--)
        {
            acc = (acc * x + (uint64_t)_UTModQ(f[j - 1u])) % (uint64_t)UT_Q;
        }
        fh[i] = (int32_t)acc;
    }
}

/* r mod+- m for even m: the representative in (-m/2, m/2]. */
static int32_t _UTModPMEven(int32_t r, int32_t m)
{
    int32_t x = r % m;
    if (x > m / 2) x -= m;
    return x;
}

/* FIPS 204 Algorithm 36 Decompose, as written, with division. */
static int32_t _UTDecompose(int32_t r, int32_t gamma2, int32_t *r0Out)
{
    int32_t r0 = _UTModPMEven(r, 2 * gamma2);
    int32_t r1;

    if (r - r0 == UT_Q - 1) { r1 = 0; r0 = r0 - 1; }
    else r1 = (r - r0) / (2 * gamma2);
    *r0Out = r0;
    return r1;
}

/* FIPS 204 Algorithm 40 UseHint, as written. */
static int32_t _UTUseHint(uint32_t h, int32_t r, int32_t gamma2)
{
    int32_t m = (UT_Q - 1) / (2 * gamma2);
    int32_t r0;
    int32_t r1 = _UTDecompose(r, gamma2, &r0);

    if ((h == 1u) && (r0 > 0)) return (r1 + 1) % m;
    if ((h == 1u) && (r0 <= 0)) return (r1 - 1 + m) % m;
    return r1;
}

/* A1: the constants, from their definitions. */
static void _UTConstants(void)
{
    const int32_t *z = _SSFMLDSAUTGetZetas();
    uint32_t i;

    /* q = 2^23 - 2^13 + 1; zeta has order 512: zeta^256 = -1 */
    SSF_ASSERT(UT_Q == (1 << 23) - (1 << 13) + 1);
    SSF_ASSERT(_UTPowQ(UT_ZETA, 256u) == UT_Q - 1);
    SSF_ASSERT(_UTPowQ(UT_ZETA, 512u) == 1);
    SSF_ASSERT(_UTModQ((int64_t)1 << 32) == UT_R_MOD_Q);

    /* zetas[i] = zeta^BitRev8(i) * 2^32 mod q, in [0, q) */
    for (i = 0; i < UT_N; i++)
    {
        uint64_t want = ((uint64_t)_UTPowQ(UT_ZETA, _UTBitRev8(i)) * (uint64_t)UT_R_MOD_Q) %
                        (uint64_t)UT_Q;
        SSF_ASSERT(z[i] == (int32_t)want);
    }

    /* The shifts of negative values this module relies on are arithmetic */
    {
        volatile int32_t m32 = -8;
        volatile int64_t m64 = -((int64_t)1 << 40);
        SSF_ASSERT((m32 >> 1) == -4);
        SSF_ASSERT((m32 >> 31) == -1);
        SSF_ASSERT((m64 >> 32) == -256);
    }
}

/* Checks one Montgomery reduction: r 2^32 = a (mod q) and |r| < q. */
static void _UTMontOne(int64_t a)
{
    int32_t r = _SSFMLDSAUTMontReduce(a);

    SSF_ASSERT((r > -UT_Q) && (r < UT_Q));
    SSF_ASSERT(_UTModQ((int64_t)r * UT_R_MOD_Q) == _UTModQ(a));
}

/* Checks the reductions of one 32-bit value. */
static void _UTReduceOne(int32_t a)
{
    int32_t r = _SSFMLDSAUTReduce32(a);
    int32_t f = _SSFMLDSAUTFreeze(a);

    SSF_ASSERT((r >= -2096896) && (r <= 10477312));
    SSF_ASSERT(_UTModQ(r) == _UTModQ(a));
    SSF_ASSERT(f == _UTModQ(a));
}

/* A2: Montgomery reduction and the 32-bit reductions. */
static void _UTReductions(void)
{
    const int64_t lim = ((int64_t)1 << 31) * UT_Q;   /* |a| < 2^31 q */
    uint32_t i;

    _UTMontOne(0);
    _UTMontOne(1);
    _UTMontOne(-1);
    _UTMontOne(lim - 1);
    _UTMontOne(-(lim - 1));
    _UTMontOne((int64_t)UT_Q * UT_Q);
    _UTMontOne(-(int64_t)UT_Q * UT_Q);
    _UTMontOne(((int64_t)1 << 32));
    _UTMontOne(-((int64_t)1 << 32));
    for (i = 0; i < 1000000u; i++)
    {
        uint64_t u = ((uint64_t)_UTRand() << 32) | _UTRand();
        int64_t a = (int64_t)(u % (uint64_t)(2 * lim - 1)) - (lim - 1);
        _UTMontOne(a);
    }
    /* MontMul form: a b / 2^32 for values in the NTT's working range */
    for (i = 0; i < 100000u; i++)
    {
        int64_t a = (int64_t)(_UTRand() % (uint32_t)(18 * UT_Q)) - 9 * (int64_t)UT_Q;
        int64_t b = (int64_t)(_UTRand() % (uint32_t)(18 * UT_Q)) - 9 * (int64_t)UT_Q;
        _UTMontOne(a * b);
    }

    _UTReduceOne(0);
    _UTReduceOne(1);
    _UTReduceOne(-1);
    _UTReduceOne(UT_Q);
    _UTReduceOne(UT_Q - 1);
    _UTReduceOne(-UT_Q);
    _UTReduceOne(INT32_MAX);
    _UTReduceOne(INT32_MIN);
    _UTReduceOne((1 << 23) - 1);
    _UTReduceOne(1 << 23);
    _UTReduceOne(-(1 << 23));
    for (i = 0; i < 1000000u; i++) _UTReduceOne((int32_t)_UTRand());

    /* Centre: r mod+- q for canonical r */
    SSF_ASSERT(_SSFMLDSAUTCentre(0) == 0);
    SSF_ASSERT(_SSFMLDSAUTCentre((UT_Q - 1) / 2) == (UT_Q - 1) / 2);
    SSF_ASSERT(_SSFMLDSAUTCentre((UT_Q + 1) / 2) == -(UT_Q - 1) / 2);
    SSF_ASSERT(_SSFMLDSAUTCentre(UT_Q - 1) == -1);
}

/* Checks NTT against its definition, its inverse, and the working-range bound, for f. */
static void _UTNTTOne(const int32_t *f)
{
    static int32_t w[UT_N];
    static int32_t want[UT_N];
    uint32_t i;

    memcpy(w, f, sizeof(w));
    _SSFMLDSAUTNTT(w);
    _UTNTTByDefinition(want, f);
    for (i = 0; i < UT_N; i++)
    {
        /* Lazy reduction: outputs stay inside 9 q in magnitude */
        SSF_ASSERT((w[i] > -9 * (int64_t)UT_Q) && (w[i] < 9 * (int64_t)UT_Q));
        SSF_ASSERT(_SSFMLDSAUTFreeze(w[i]) == _UTModQ(want[i]));
        w[i] = _SSFMLDSAUTFreeze(w[i]);
    }
    _SSFMLDSAUTInvNTTPlain(w);
    for (i = 0; i < UT_N; i++) SSF_ASSERT(_SSFMLDSAUTFreeze(w[i]) == _UTModQ(f[i]));
}

/* Checks f * g through the transforms against the schoolbook product. */
static void _UTProductOne(const int32_t *f, const int32_t *g)
{
    static int32_t fh[UT_N];
    static int32_t gh[UT_N];
    static int32_t acc[UT_N];
    static int32_t want[UT_N];
    uint32_t i;

    memcpy(fh, f, sizeof(fh));
    memcpy(gh, g, sizeof(gh));
    _SSFMLDSAUTNTT(fh);
    _SSFMLDSAUTNTT(gh);
    memset(acc, 0, sizeof(acc));
    _SSFMLDSAUTMulAcc(acc, fh, gh);
    _SSFMLDSAUTInvNTT(acc);
    _UTSchoolbook(want, f, g);
    for (i = 0; i < UT_N; i++) SSF_ASSERT(_SSFMLDSAUTFreeze(acc[i]) == want[i]);
}

/* A3: the transforms. */
static void _UTTransforms(void)
{
    static int32_t f[UT_N];
    static int32_t g[UT_N];
    uint32_t i;
    uint32_t n;

    /* Unit vectors, constants, the extremes of the input range, random */
    memset(f, 0, sizeof(f));
    _UTNTTOne(f);
    for (n = 0; n < UT_N; n += 17u)
    {
        memset(f, 0, sizeof(f));
        f[n] = 1;
        _UTNTTOne(f);
        f[n] = UT_Q - 1;
        _UTNTTOne(f);
    }
    for (i = 0; i < UT_N; i++) f[i] = UT_Q - 1;
    _UTNTTOne(f);
    for (i = 0; i < UT_N; i++) f[i] = -(UT_Q - 1);
    _UTNTTOne(f);
    for (i = 0; i < UT_N; i++) f[i] = ((i & 1u) != 0u) ? (UT_Q - 1) : -(UT_Q - 1);
    _UTNTTOne(f);
    for (i = 0; i < UT_N; i++) f[i] = ((i & 128u) != 0u) ? (UT_Q - 1) : -(UT_Q - 1);
    _UTNTTOne(f);
    for (n = 0; n < 20u; n++)
    {
        _UTRandPoly(f);
        _UTNTTOne(f);
    }

    /* Products */
    for (n = 0; n < 10u; n++)
    {
        _UTRandPoly(f);
        _UTRandPoly(g);
        _UTProductOne(f, g);
    }
    for (i = 0; i < UT_N; i++) f[i] = g[i] = UT_Q - 1;
    _UTProductOne(f, g);
    memset(f, 0, sizeof(f));
    memset(g, 0, sizeof(g));
    _UTProductOne(f, g);
    f[255] = 1;
    g[255] = 1;                  /* X^255 X^255 = X^510 = -X^254 */
    _UTProductOne(f, g);
    f[255] = 0;
    f[0] = 1;                    /* 1 * g = g */
    _UTRandPoly(g);
    _UTProductOne(f, g);

    /* The accumulator adds: acc = f g + f g */
    {
        static int32_t fh[UT_N];
        static int32_t gh[UT_N];
        static int32_t acc[UT_N];
        static int32_t want[UT_N];

        _UTRandPoly(f);
        memcpy(fh, f, sizeof(fh));
        memcpy(gh, g, sizeof(gh));
        _SSFMLDSAUTNTT(fh);
        _SSFMLDSAUTNTT(gh);
        memset(acc, 0, sizeof(acc));
        _SSFMLDSAUTMulAcc(acc, fh, gh);
        _SSFMLDSAUTMulAcc(acc, fh, gh);
        for (i = 0; i < UT_N; i++) acc[i] = _SSFMLDSAUTFreeze(acc[i]);
        _SSFMLDSAUTInvNTT(acc);
        _UTSchoolbook(want, f, g);
        for (i = 0; i < UT_N; i++)
        {
            SSF_ASSERT(_SSFMLDSAUTFreeze(acc[i]) == _UTModQ(2 * (int64_t)want[i]));
        }
    }
}

/* A4: the rounding functions, for every r in [0, q), with gamma2. */
static void _UTRounding(int32_t gamma2)
{
    const int32_t zs[] = { gamma2, -gamma2, 1, -1 };
    const int32_t m = (UT_Q - 1) / (2 * gamma2);
    int32_t r;
    uint32_t i;

    for (r = 0; r < UT_Q; r++)
    {
        int32_t w0;
        int32_t w1 = _UTDecompose(r, gamma2, &w0);
        int32_t g0;
        int32_t g1 = _SSFMLDSAUTDecompose(r, gamma2, &g0);

        SSF_ASSERT((g1 == w1) && (g0 == w0));
        SSF_ASSERT((g1 >= 0) && (g1 < m));
        SSF_ASSERT(_SSFMLDSAUTHighBits(r, gamma2) == w1);
        SSF_ASSERT(_SSFMLDSAUTLowBits(r, gamma2) == w0);
        SSF_ASSERT(_SSFMLDSAUTUseHint(0u, r, gamma2) == w1);
        SSF_ASSERT(_SSFMLDSAUTUseHint(1u, r, gamma2) == _UTUseHint(1u, r, gamma2));

        /* FIPS 204 section 7.4: UseHint(MakeHint(z, r), r) = HighBits(r + z), |z| <= gamma2 */
        for (i = 0; i < (sizeof(zs) / sizeof(zs[0])); i++)
        {
            int32_t z = _UTModQ(zs[i]);
            int32_t v = _UTModQ((int64_t)r + zs[i]);
            int32_t v0;
            int32_t v1 = _UTDecompose(v, gamma2, &v0);
            uint32_t h = _SSFMLDSAUTMakeHint(z, r, gamma2);

            SSF_ASSERT(h == ((v1 != w1) ? 1u : 0u));
            SSF_ASSERT(_SSFMLDSAUTUseHint(h, r, gamma2) == v1);
        }
    }

    /* A dense sample of the other offsets */
    for (i = 0; i < 2000000u; i++)
    {
        int32_t zr = (int32_t)(_UTRand() % (uint32_t)(2 * gamma2 + 1)) - gamma2;
        int32_t v;
        int32_t v0;
        int32_t v1;
        uint32_t h;

        r = (int32_t)(_UTRand() % (uint32_t)UT_Q);
        v = _UTModQ((int64_t)r + zr);
        v1 = _UTDecompose(v, gamma2, &v0);
        h = _SSFMLDSAUTMakeHint(_UTModQ(zr), r, gamma2);
        SSF_ASSERT(h <= 1u);
        SSF_ASSERT(_SSFMLDSAUTUseHint(h, r, gamma2) == v1);
    }
}

/* A4: Power2Round and Centre for every r in [0, q). */
static void _UTPower2Round(void)
{
    int32_t r;

    for (r = 0; r < UT_Q; r++)
    {
        int32_t w0 = _UTModPMEven(r, 1 << UT_D);
        int32_t w1 = (r - w0) / (1 << UT_D);
        int32_t g0;
        int32_t g1 = _SSFMLDSAUTPower2Round(r, &g0);
        int32_t c = (r > (UT_Q - 1) / 2) ? (r - UT_Q) : r;

        SSF_ASSERT((g1 == w1) && (g0 == w0));
        SSF_ASSERT(_SSFMLDSAUTCentre(r) == c);
    }
}

#if SSF_MLDSA_UT_CCTV_FIELD == 1
/* A5: the C2SP CCTV ML-DSA exhaustive field vector: twelve decimal lines per r into SHAKE128. */
static void _UTCCTVField(void)
{
    static const uint8_t want[32] =
    {
        0xf9u, 0x30u, 0x66u, 0x34u, 0x17u, 0x27u, 0x81u, 0x56u, 0xabu, 0x05u, 0xd9u, 0x40u,
        0x29u, 0x4au, 0x77u, 0x21u, 0x0au, 0x80u, 0x9cu, 0x92u, 0x4du, 0x8au, 0xb6u, 0x3eu,
        0xc7u, 0x2fu, 0x45u, 0x26u, 0x24u, 0x76u, 0x02u, 0xc7u
    };
    static const int32_t gs[2] = { UT_GAMMA2_88, UT_GAMMA2_32 };
    SSFSHA3Context_t ctx;
    uint8_t out[32];
    char line[200];
    int32_t r;

    SSFSHAKE128Begin(&ctx);
    for (r = 0; r < UT_Q; r++)
    {
        int32_t c = _SSFMLDSAUTCentre(r);
        int32_t p0;
        int32_t p1 = _SSFMLDSAUTPower2Round(r, &p0);
        int n = snprintf(line, sizeof(line), "%d\n%d\n%d\n%d\n", (int)c, (int)((c < 0) ? -c : c),
                         (int)p1, (int)_UTModQ(p0));
        uint32_t g;

        for (g = 0; g < 2u; g++)
        {
            int32_t lo = _SSFMLDSAUTLowBits(r, gs[g]);
            n += snprintf(&line[n], sizeof(line) - (size_t)n, "%d\n%d\n%d\n%d\n",
                          (int)_SSFMLDSAUTHighBits(r, gs[g]),
                          (int)_SSFMLDSAUTUseHint(1u, r, gs[g]), (int)lo,
                          (int)((lo < 0) ? -lo : lo));
        }
        SSFSHAKEAbsorb(&ctx, (const uint8_t *)line, (size_t)n);
    }
    SSFSHAKESqueeze(&ctx, out, sizeof(out));
    SSFSHAKEDeInit(&ctx);
    SSF_ASSERT(memcmp(out, want, sizeof(want)) == 0);
}
#endif /* SSF_MLDSA_UT_CCTV_FIELD */

/* --------------------------------------------------------------------------------------------- */
/* T02 helpers: the FIPS 204 conversion, sampling and encoding algorithms transcribed as         */
/* written, on bit arrays and one-shot SHAKE output; independent of ssfmldsa.c.                  */
/* --------------------------------------------------------------------------------------------- */
#define UT_XOF_BYTES (4096u)
#define UT_KMAX (8u)
#define UT_OMEGA_MAX (80u)

static uint8_t _utXof[UT_XOF_BYTES];
static uint8_t _utBits[UT_N * 20u];

/* Returns bitlen(x): the number of bits of x. */
static uint32_t _UTBitLen(uint32_t x)
{
    uint32_t n = 0;
    while (x != 0u) { n++; x >>= 1; }
    return n;
}

/* FIPS 204 Algorithm 12 BytesToBits. */
static void _UTBytesToBits(uint8_t *bits, const uint8_t *z, size_t len)
{
    size_t i;
    uint32_t j;
    for (i = 0; i < len; i++)
    {
        uint8_t zi = z[i];
        for (j = 0; j < 8u; j++) { bits[8u * i + j] = zi % 2u; zi = (uint8_t)(zi / 2u); }
    }
}

/* FIPS 204 Algorithm 10 BitsToInteger. */
static uint32_t _UTBitsToInteger(const uint8_t *y, uint32_t alpha)
{
    uint32_t x = 0;
    uint32_t i;
    for (i = 1; i <= alpha; i++) x = 2u * x + y[alpha - i];
    return x;
}

/* FIPS 204 Algorithms 16 / 17: packs n coefficients as fromB ? (b - w) : w in bitlen bits. */
static void _UTBitPack(uint8_t *out, const int32_t *w, uint32_t n, uint32_t bitlen, int32_t b,
                       bool fromB)
{
    uint32_t i;
    uint32_t j;

    memset(out, 0, (n * bitlen) / 8u);
    for (i = 0; i < n; i++)
    {
        uint32_t v = (uint32_t)(fromB ? (b - w[i]) : w[i]);
        for (j = 0; j < bitlen; j++)
        {
            uint32_t pos = i * bitlen + j;
            out[pos / 8u] |= (uint8_t)(((v >> j) & 1u) << (pos % 8u));
        }
    }
}

/* FIPS 204 Algorithm 30 RejNTTPoly with seed rho || s || r; returns the bytes consumed. */
static uint32_t _UTRejNTTPoly(int32_t *a, const uint8_t *rho, uint8_t s, uint8_t r)
{
    uint8_t in[34];
    uint32_t j = 0;
    uint32_t pos = 0;

    memcpy(in, rho, 32);
    in[32] = s;
    in[33] = r;
    SSFSHAKE128(in, sizeof(in), _utXof, sizeof(_utXof));
    while (j < UT_N)
    {
        uint32_t b0 = _utXof[pos];
        uint32_t b1 = _utXof[pos + 1u];
        uint32_t b2 = _utXof[pos + 2u];
        uint32_t z;

        SSF_ASSERT(pos + 3u <= sizeof(_utXof));
        pos += 3u;
        if (b2 > 127u) b2 -= 128u;
        z = 65536u * b2 + 256u * b1 + b0;
        if (z < (uint32_t)UT_Q) a[j++] = (int32_t)z;
    }
    return pos;
}

/* FIPS 204 Algorithm 31 RejBoundedPoly with seed rho || IntegerToBytes(index, 2). */
static void _UTRejBoundedPoly(int32_t *a, const uint8_t *rho, uint16_t index, uint32_t eta)
{
    uint8_t in[66];
    uint32_t j = 0;
    uint32_t pos = 0;

    memcpy(in, rho, 64);
    in[64] = (uint8_t)(index % 256u);
    in[65] = (uint8_t)(index / 256u);
    SSFSHAKE256(in, sizeof(in), _utXof, sizeof(_utXof));
    while (j < UT_N)
    {
        uint32_t z = _utXof[pos];
        uint32_t h[2];
        uint32_t n;

        SSF_ASSERT(pos < sizeof(_utXof));
        pos++;
        h[0] = z % 16u;
        h[1] = z / 16u;
        for (n = 0; n < 2u; n++)
        {
            /* Algorithm 15 CoeffFromHalfByte */
            if ((eta == 2u) && (h[n] < 15u) && (j < UT_N)) a[j++] = 2 - (int32_t)(h[n] % 5u);
            else if ((eta == 4u) && (h[n] < 9u) && (j < UT_N)) a[j++] = 4 - (int32_t)h[n];
        }
    }
}

/* FIPS 204 Algorithm 34 ExpandMask for one index (mu + r given as index). */
static void _UTExpandMask(int32_t *y, const uint8_t *rho, uint16_t index, int32_t gamma1)
{
    uint8_t in[66];
    uint32_t c = 1u + _UTBitLen((uint32_t)gamma1 - 1u);
    uint32_t i;

    memcpy(in, rho, 64);
    in[64] = (uint8_t)(index % 256u);
    in[65] = (uint8_t)(index / 256u);
    SSFSHAKE256(in, sizeof(in), _utXof, 32u * c);
    _UTBytesToBits(_utBits, _utXof, 32u * c);
    for (i = 0; i < UT_N; i++) y[i] = gamma1 - (int32_t)_UTBitsToInteger(&_utBits[i * c], c);
}

/* FIPS 204 Algorithm 29 SampleInBall. */
static void _UTSampleInBall(int32_t *c, const uint8_t *rho, size_t rhoLen, uint32_t tau)
{
    uint8_t h[64];
    uint32_t pos = 8;
    uint32_t i;

    SSFSHAKE256(rho, rhoLen, _utXof, sizeof(_utXof));
    _UTBytesToBits(h, _utXof, 8);
    memset(c, 0, UT_N * sizeof(int32_t));
    for (i = UT_N - tau; i < UT_N; i++)
    {
        uint32_t j = _utXof[pos++];
        while (j > i) j = _utXof[pos++];
        SSF_ASSERT(pos < sizeof(_utXof));
        c[i] = c[j];
        c[j] = (h[i + tau - UT_N] == 0u) ? 1 : -1;
    }
}

/* FIPS 204 Algorithm 20 HintBitPack; h is k rows of 256 values in {0, 1}. */
static void _UTHintBitPack(uint8_t *y, const uint8_t *h, uint32_t omega, uint32_t k)
{
    uint32_t idx = 0;
    uint32_t i;
    uint32_t j;

    memset(y, 0, omega + k);
    for (i = 0; i < k; i++)
    {
        for (j = 0; j < UT_N; j++)
        {
            if (h[i * UT_N + j] != 0u) y[idx++] = (uint8_t)j;
        }
        y[omega + i] = (uint8_t)idx;
    }
}

/* FIPS 204 Algorithm 21 HintBitUnpack; returns false for the algorithm's "bottom". */
static bool _UTHintBitUnpack(uint8_t *h, const uint8_t *y, uint32_t omega, uint32_t k)
{
    uint32_t idx = 0;
    uint32_t i;

    memset(h, 0, k * UT_N);
    for (i = 0; i < k; i++)
    {
        uint32_t first;
        if ((y[omega + i] < idx) || (y[omega + i] > omega)) return false;
        first = idx;
        while (idx < y[omega + i])
        {
            if ((idx > first) && (y[idx - 1u] >= y[idx])) return false;
            h[i * UT_N + y[idx]] = 1u;
            idx++;
        }
    }
    for (i = idx; i < omega; i++)
    {
        if (y[i] != 0u) return false;
    }
    return true;
}

static void _UTRandBytes(uint8_t *b, size_t n)
{
    size_t i;
    for (i = 0; i < n; i++) b[i] = (uint8_t)(_UTRand() >> 13);
}

/* B1: the samplers against the transcriptions. */
static void _UTSamplers(void)
{
    static const uint8_t taus[3] = { 39u, 49u, 60u };
    static const uint8_t cLens[3] = { 32u, 48u, 64u };
    static int32_t a[UT_N];
    static int32_t want[UT_N];
    static int32_t b[UT_N];
    static int32_t acc[UT_N];
    uint8_t rho[64];
    uint32_t n;
    uint32_t i;
    uint32_t rejected = 0;

    for (n = 0; n < 40u; n++)
    {
        uint8_t s = (uint8_t)(n % 7u);
        uint8_t r = (uint8_t)(n % 8u);
        uint16_t index = (uint16_t)((n < 20u) ? n : (n * 1009u));
        uint32_t used;
        uint32_t nz;

        _UTRandBytes(rho, sizeof(rho));

        /* RejNTTPoly: plain, and multiplied into an accumulator as it is sampled */
        used = _UTRejNTTPoly(want, rho, s, r);
        rejected += (used / 3u) - UT_N;
        memset(a, 0xA5, sizeof(a));
        _SSFMLDSAUTRejNTTPoly(a, rho, s, r);
        SSF_ASSERT(memcmp(a, want, sizeof(a)) == 0);
        for (i = 0; i < UT_N; i++) SSF_ASSERT((a[i] >= 0) && (a[i] < UT_Q));
        _UTRandPoly(b);
        _UTRandPoly(acc);
        memcpy(a, acc, sizeof(a));
        _SSFMLDSAUTRejNTTMulAcc(acc, rho, s, r, b);
        for (i = 0; i < UT_N; i++)
        {
            /* (acc - old) 2^32 = A b (mod q) */
            int64_t d = (int64_t)_UTModQ((int64_t)acc[i] - a[i]) * UT_R_MOD_Q;
            SSF_ASSERT(_UTModQ(d) == _UTModQ((int64_t)want[i] * b[i]));
        }

        /* RejBoundedPoly, eta 2 and 4 */
        _UTRejBoundedPoly(want, rho, index, 2u);
        memset(a, 0xA5, sizeof(a));
        _SSFMLDSAUTRejBoundedPoly(a, rho, index, 2u);
        SSF_ASSERT(memcmp(a, want, sizeof(a)) == 0);
        for (i = 0; i < UT_N; i++) SSF_ASSERT((a[i] >= -2) && (a[i] <= 2));
        _UTRejBoundedPoly(want, rho, index, 4u);
        memset(a, 0xA5, sizeof(a));
        _SSFMLDSAUTRejBoundedPoly(a, rho, index, 4u);
        SSF_ASSERT(memcmp(a, want, sizeof(a)) == 0);
        for (i = 0; i < UT_N; i++) SSF_ASSERT((a[i] >= -4) && (a[i] <= 4));

        /* ExpandMask, gamma1 2^17 and 2^19 */
        _UTExpandMask(want, rho, index, 1 << 17);
        memset(a, 0xA5, sizeof(a));
        _SSFMLDSAUTExpandMask(a, rho, index, 17u);
        SSF_ASSERT(memcmp(a, want, sizeof(a)) == 0);
        for (i = 0; i < UT_N; i++) SSF_ASSERT((a[i] > -(1 << 17)) && (a[i] <= (1 << 17)));
        _UTExpandMask(want, rho, index, 1 << 19);
        memset(a, 0xA5, sizeof(a));
        _SSFMLDSAUTExpandMask(a, rho, index, 19u);
        SSF_ASSERT(memcmp(a, want, sizeof(a)) == 0);
        for (i = 0; i < UT_N; i++) SSF_ASSERT((a[i] > -(1 << 19)) && (a[i] <= (1 << 19)));

        /* SampleInBall, each tau with its c~ length */
        _UTSampleInBall(want, rho, cLens[n % 3u], taus[n % 3u]);
        memset(a, 0xA5, sizeof(a));
        _SSFMLDSAUTSampleInBall(a, rho, cLens[n % 3u], taus[n % 3u]);
        SSF_ASSERT(memcmp(a, want, sizeof(a)) == 0);
        nz = 0;
        for (i = 0; i < UT_N; i++)
        {
            SSF_ASSERT((a[i] >= -1) && (a[i] <= 1));
            if (a[i] != 0) nz++;
        }
        SSF_ASSERT(nz == taus[n % 3u]);
    }
    /* The data reached RejNTTPoly's rejection path */
    SSF_ASSERT(rejected > 0u);

    /* The acceptance boundary: seeds (found by search) whose candidates include exactly q, */
    /* which is rejected, and exactly q - 1, which is accepted as coefficient 112           */
    {
        static const uint8_t rhoQ[32] =
        {
        0xc5u, 0x25u, 0x22u, 0x99u, 0x7cu, 0x03u, 0x79u, 0xb1u, 0xaeu, 0x6au, 0xceu, 0x33u,
        0x95u, 0xfbu, 0x24u, 0x02u, 0x6au, 0x4du, 0xfdu, 0x24u, 0xd4u, 0x67u, 0x85u, 0x8du,
        0xa7u, 0x11u, 0xaau, 0xf4u, 0xf0u, 0x9cu, 0x2du, 0x54u
        };
        static const uint8_t rhoQm1[32] =
        {
        0x54u, 0xcfu, 0x43u, 0xa6u, 0xd4u, 0xf0u, 0x16u, 0x6fu, 0x1fu, 0x13u, 0x5au, 0x8eu,
        0x6au, 0x6cu, 0xa4u, 0xbcu, 0x47u, 0x10u, 0x06u, 0x9du, 0x0au, 0xa2u, 0x6fu, 0xabu,
        0x4eu, 0x36u, 0xc2u, 0xc2u, 0x1eu, 0xc6u, 0x2cu, 0x14u
        };

        (void)_UTRejNTTPoly(want, rhoQ, 2u, 6u);
        _SSFMLDSAUTRejNTTPoly(a, rhoQ, 2u, 6u);
        SSF_ASSERT(memcmp(a, want, sizeof(a)) == 0);
        for (i = 0; i < UT_N; i++) SSF_ASSERT(a[i] < UT_Q);
        (void)_UTRejNTTPoly(want, rhoQm1, 1u, 4u);
        _SSFMLDSAUTRejNTTPoly(a, rhoQm1, 1u, 4u);
        SSF_ASSERT(memcmp(a, want, sizeof(a)) == 0);
        SSF_ASSERT(a[112] == UT_Q - 1);
    }
}

/* B2: one encoding: n coefficients in [lo, hi], packed as fromB ? (b - w) : w in bits. */
static void _UTPackOne(uint8_t bits, int32_t lo, int32_t hi, int32_t b, bool fromB)
{
    static int32_t w[UT_N];
    static int32_t back[UT_N];
    static uint8_t got[(UT_N * 20u / 8u) + 1u];
    static uint8_t want[UT_N * 20u / 8u];
    const size_t len = (UT_N * (size_t)bits) / 8u;
    const uint32_t maxField = (uint32_t)(fromB ? (b - lo) : hi);
    uint32_t n;
    uint32_t i;

    for (n = 0; n < 12u; n++)
    {
        for (i = 0; i < UT_N; i++)
        {
            if (n == 0u) w[i] = lo;
            else if (n == 1u) w[i] = hi;
            else if (n == 2u) w[i] = ((i & 1u) != 0u) ? lo : hi;
            else w[i] = lo + (int32_t)(_UTRand() % (uint32_t)(hi - lo + 1));
        }
        memset(got, 0xA5, sizeof(got));
        _SSFMLDSAUTPack(got, w, UT_N, bits, b, fromB);
        _UTBitPack(want, w, UT_N, bits, b, fromB);
        SSF_ASSERT(memcmp(got, want, len) == 0);
        SSF_ASSERT(got[len] == 0xA5u);
        memset(back, 0x5A, sizeof(back));
        SSF_ASSERT(_SSFMLDSAUTUnpack(back, got, UT_N, bits, b, fromB, maxField) == 0u);
        SSF_ASSERT(memcmp(back, w, sizeof(w)) == 0);

        /* A reader given a smaller limit than a field present reports it */
        if ((n >= 3u) && (maxField > 0u))
        {
            uint32_t big = 0;
            for (i = 0; i < UT_N; i++)
            {
                uint32_t v = (uint32_t)(fromB ? (b - w[i]) : w[i]);
                if (v > big) big = v;
            }
            if (big > 0u)
            {
                SSF_ASSERT(_SSFMLDSAUTUnpack(back, got, UT_N, bits, b, fromB, big - 1u) != 0u);
                SSF_ASSERT(_SSFMLDSAUTUnpack(back, got, UT_N, bits, b, fromB, big) == 0u);
            }
        }
    }
}

/* B2: the secret-key readers reject each out-of-range field, wherever it is. */
static void _UTPackReject(uint8_t bits, int32_t eta)
{
    static int32_t w[UT_N];
    static int32_t back[UT_N];
    static uint8_t buf[UT_N * 4u / 8u];
    uint32_t i;
    uint32_t v;

    for (i = 0; i < UT_N; i += 5u)
    {
        for (v = (uint32_t)(2 * eta) + 1u; v < (1u << bits); v++)
        {
            memset(w, 0, sizeof(w));
            w[i] = eta - (int32_t)v;          /* Packs as field value v */
            _UTBitPack(buf, w, UT_N, bits, eta, true);
            SSF_ASSERT(_SSFMLDSAUTUnpack(back, buf, UT_N, bits, eta, true,
                                         (uint32_t)(2 * eta)) != 0u);
        }
        memset(w, 0, sizeof(w));
        w[i] = -eta;                          /* The largest valid field */
        _UTBitPack(buf, w, UT_N, bits, eta, true);
        SSF_ASSERT(_SSFMLDSAUTUnpack(back, buf, UT_N, bits, eta, true,
                                     (uint32_t)(2 * eta)) == 0u);
    }
}

/* B2: every encoding of FIPS 204 section 7.2. */
static void _UTEncodings(void)
{
    static int32_t w[16];
    static int32_t back[16];
    uint8_t buf[40];
    uint8_t want[40];
    uint32_t i;

    _UTPackOne(10u, 0, 1023, 1023, false);                         /* t1 */
    _UTPackOne(13u, -4095, 4096, 4096, true);                      /* t0 */
    _UTPackOne(3u, -2, 2, 2, true);                                /* s, eta 2 */
    _UTPackOne(4u, -4, 4, 4, true);                                /* s, eta 4 */
    _UTPackOne(18u, -((1 << 17) - 1), 1 << 17, 1 << 17, true);     /* z, gamma1 2^17 */
    _UTPackOne(20u, -((1 << 19) - 1), 1 << 19, 1 << 19, true);     /* z, gamma1 2^19 */
    _UTPackOne(6u, 0, 43, 43, false);                              /* w1, gamma2 (q-1)/88 */
    _UTPackOne(4u, 0, 15, 15, false);                              /* w1, gamma2 (q-1)/32 */
    _UTPackReject(3u, 2);
    _UTPackReject(4u, 4);

    /* A partial group: 16 coefficients of 18 and of 20 bits */
    for (i = 0; i < 16u; i++) w[i] = (1 << 17) - (int32_t)(_UTRand() % (1u << 18));
    _SSFMLDSAUTPack(buf, w, 16u, 18u, 1 << 17, true);
    _UTBitPack(want, w, 16u, 18u, 1 << 17, true);
    SSF_ASSERT(memcmp(buf, want, 36) == 0);
    SSF_ASSERT(_SSFMLDSAUTUnpack(back, buf, 16u, 18u, 1 << 17, true, (1u << 18) - 1u) == 0u);
    SSF_ASSERT(memcmp(back, w, sizeof(w)) == 0);
    for (i = 0; i < 16u; i++) w[i] = (1 << 19) - (int32_t)(_UTRand() % (1u << 20));
    _SSFMLDSAUTPack(buf, w, 16u, 20u, 1 << 19, true);
    _UTBitPack(want, w, 16u, 20u, 1 << 19, true);
    SSF_ASSERT(memcmp(buf, want, 40) == 0);
    SSF_ASSERT(_SSFMLDSAUTUnpack(back, buf, 16u, 20u, 1 << 19, true, (1u << 20) - 1u) == 0u);
    SSF_ASSERT(memcmp(back, w, sizeof(w)) == 0);
}

/* B3: hint decoding for (omega, k). */
static void _UTHints(uint8_t omega, uint8_t k)
{
    static uint8_t h[UT_KMAX * UT_N];
    static uint8_t h2[UT_KMAX * UT_N];
    uint8_t y[UT_OMEGA_MAX + UT_KMAX];
    uint8_t m[UT_OMEGA_MAX + UT_KMAX];
    const uint32_t len = (uint32_t)omega + k;
    uint32_t n;
    uint32_t i;

    /* Zero hints */
    memset(h, 0, sizeof(h));
    _UTHintBitPack(y, h, omega, k);
    SSF_ASSERT(_SSFMLDSAUTHintCheck(y, omega, k) == true);

    /* omega ones in one row: the first, and the last */
    for (i = 0; i < omega; i++) h[i * 3u] = 1u;
    _UTHintBitPack(y, h, omega, k);
    SSF_ASSERT(_SSFMLDSAUTHintCheck(y, omega, k) == true);
    memset(h, 0, sizeof(h));
    for (i = 0; i < omega; i++) h[((uint32_t)k - 1u) * UT_N + UT_N - 1u - i] = 1u;
    _UTHintBitPack(y, h, omega, k);
    SSF_ASSERT(_SSFMLDSAUTHintCheck(y, omega, k) == true);
    SSF_ASSERT(_UTHintBitUnpack(h2, y, omega, k) == true);
    SSF_ASSERT(memcmp(h, h2, (size_t)k * UT_N) == 0);

    /* A valid spread of hints, then each malformed class from it */
    memset(h, 0, sizeof(h));
    for (i = 0; i < k; i++) { h[i * UT_N + 3u] = 1u; h[i * UT_N + 200u] = 1u; }
    _UTHintBitPack(y, h, omega, k);
    SSF_ASSERT(_SSFMLDSAUTHintCheck(y, omega, k) == true);

    memcpy(m, y, len);
    m[omega + k - 1u] = (uint8_t)(omega + 1u);        /* Count above omega */
    SSF_ASSERT(_SSFMLDSAUTHintCheck(m, omega, k) == false);
    for (i = 0; i < omega; i++) m[i] = (uint8_t)i;    /* Count above omega and nothing else */
    for (i = 0; i < k; i++) m[omega + i] = (uint8_t)(omega + 1u);
    SSF_ASSERT(_SSFMLDSAUTHintCheck(m, omega, k) == false);
    for (i = 0; i < k; i++) m[omega + i] = omega;     /* The same with the count at omega */
    SSF_ASSERT(_SSFMLDSAUTHintCheck(m, omega, k) == true);
    memcpy(m, y, len);
    m[omega + 1u] = 1u;                               /* Count decreasing */
    SSF_ASSERT(_SSFMLDSAUTHintCheck(m, omega, k) == false);
    memcpy(m, y, len);
    m[1] = m[0];                                      /* Index equal */
    SSF_ASSERT(_SSFMLDSAUTHintCheck(m, omega, k) == false);
    memcpy(m, y, len);
    m[1] = (uint8_t)(m[0] - 1u);                      /* Index decreasing */
    SSF_ASSERT(_SSFMLDSAUTHintCheck(m, omega, k) == false);
    memcpy(m, y, len);
    m[omega - 1u] = 1u;                               /* Padding not zero */
    SSF_ASSERT(_SSFMLDSAUTHintCheck(m, omega, k) == false);
    memcpy(m, y, len);
    m[2u * k] = 7u;                                   /* First padding byte not zero */
    SSF_ASSERT(_SSFMLDSAUTHintCheck(m, omega, k) == false);
    memcpy(m, y, len);
    m[2] = m[1];                                      /* Equal across a row boundary: allowed */
    SSF_ASSERT(_SSFMLDSAUTHintCheck(m, omega, k) == _UTHintBitUnpack(h2, m, omega, k));

    /* Random valid hints, and random changes to them: the check agrees with Algorithm 21 */
    for (n = 0; n < 20000u; n++)
    {
        uint32_t total = _UTRand() % ((uint32_t)omega + 1u);
        bool want;

        memset(h, 0, (size_t)k * UT_N);
        for (i = 0; i < total; i++) h[_UTRand() % ((uint32_t)k * UT_N)] = 1u;
        _UTHintBitPack(y, h, omega, k);
        SSF_ASSERT(_SSFMLDSAUTHintCheck(y, omega, k) == true);
        for (i = 0; i < 1u + (n % 3u); i++)
        {
            uint32_t pos = _UTRand() % len;
            uint32_t kind = _UTRand() % 4u;
            if (kind == 0u) y[pos] = (uint8_t)_UTRand();
            else if (kind == 1u) y[pos] = (uint8_t)(y[pos] + 1u);
            else if (kind == 2u) y[pos] = (uint8_t)(y[pos] - 1u);
            else y[pos] = y[_UTRand() % len];
        }
        want = _UTHintBitUnpack(h2, y, omega, k);
        SSF_ASSERT(_SSFMLDSAUTHintCheck(y, omega, k) == want);
    }
}

/* --------------------------------------------------------------------------------------------- */
/* T03: verification                                                                             */
/* --------------------------------------------------------------------------------------------- */
typedef struct
{
    SSFMLDSAParam_t p;
    uint32_t n;                 /* 44, 65 or 87 */
    uint8_t k;
    uint8_t l;
    uint8_t eta;
    size_t pkSize;
    size_t skSize;
    size_t sigSize;
#if SSF_MLDSA_UT_ACVP == 1
    const SSFMLDSAACVPSigVer_t *acvpSigVer;
    uint32_t acvpSigVerCount;
    const SSFMLDSAACVPKeyGen_t *acvpKeyGen;
    uint32_t acvpKeyGenCount;
#if SSF_MLDSA_CONFIG_ENABLE_SIGN == 1
    const SSFMLDSAACVPSigGen_t *acvpSigGen;
    uint32_t acvpSigGenCount;
#endif
#endif
#if SSF_MLDSA_UT_WYCHEPROOF == 1
    const SSFMLDSAWycheproofVerify_t *wyVerify;
    uint32_t wyVerifyCount;
#if SSF_MLDSA_CONFIG_ENABLE_SIGN == 1
    const SSFMLDSAWycheproofSign_t *wySign;
    uint32_t wySignCount;
#endif
#endif
} _UTSet_t;

#if SSF_MLDSA_CONFIG_ENABLE_SIGN == 1
#define UT_SET_ACVP_SIGN(n) _acvpMLDSA##n##SigGen, SSF_ACVP_MLDSA_##n##_SIGGEN_COUNT,
#define UT_SET_WY_SIGN(n) _wycheproofMLDSA##n##Sign, SSF_WYCHEPROOF_MLDSA_##n##_SIGN_COUNT,
#else
#define UT_SET_ACVP_SIGN(n)
#define UT_SET_WY_SIGN(n)
#endif

#if SSF_MLDSA_UT_ACVP == 1
#define UT_SET_ACVP(n) _acvpMLDSA##n##SigVer, SSF_ACVP_MLDSA_##n##_SIGVER_COUNT, \
                       _acvpMLDSA##n##KeyGen, SSF_ACVP_MLDSA_##n##_KEYGEN_COUNT, \
                       UT_SET_ACVP_SIGN(n)
#else
#define UT_SET_ACVP(n)
#endif
#if SSF_MLDSA_UT_WYCHEPROOF == 1
#define UT_SET_WY(n) _wycheproofMLDSA##n##Verify, SSF_WYCHEPROOF_MLDSA_##n##_VERIFY_COUNT, \
                     UT_SET_WY_SIGN(n)
#else
#define UT_SET_WY(n)
#endif
#define UT_SET(n, k, l, eta) { SSF_MLDSA_PARAM_##n, n##u, k, l, eta, SSF_MLDSA_##n##_PK_SIZE, \
                              SSF_MLDSA_##n##_SK_SIZE, SSF_MLDSA_##n##_SIG_SIZE, \
                              UT_SET_ACVP(n) UT_SET_WY(n) }

static const _UTSet_t _utSets[] =
{
#if SSF_MLDSA_CONFIG_ENABLE_44 == 1
    UT_SET(44, 4u, 4u, 2u),
#endif
#if SSF_MLDSA_CONFIG_ENABLE_65 == 1
    UT_SET(65, 6u, 5u, 4u),
#endif
#if SSF_MLDSA_CONFIG_ENABLE_87 == 1
    UT_SET(87, 8u, 7u, 2u),
#endif
};
#define UT_SET_COUNT (sizeof(_utSets) / sizeof(_utSets[0]))

static uint8_t _utPk[SSF_MLDSA_MAX_PK_SIZE + 1u];
static uint8_t _utSig[SSF_MLDSA_MAX_SIG_SIZE + 1u];
#if SSF_MLDSA_CONFIG_ENABLE_SIGN == 1
static uint8_t _utSk[SSF_MLDSA_MAX_SK_SIZE + 1u];
static uint8_t _utPk2[SSF_MLDSA_MAX_PK_SIZE + 1u];
static uint8_t _utSk2[SSF_MLDSA_MAX_SK_SIZE + 1u];
#endif

/* Verifies through Begin / Update / End with the message cut by chunking style c. */
static bool _UTVerifyStream(SSFMLDSAParam_t p, const uint8_t *pk, size_t pkLen,
                            const uint8_t *msg, size_t msgLen, const uint8_t *ctx, size_t ctxLen,
                            const uint8_t *sig, size_t sigLen, uint32_t c)
{
    SSFMLDSAContext_t context;
    size_t off = 0;

    SSFMLDSAVerifyBegin(&context, p, pk, pkLen, ctx, ctxLen);
    if (c == 5u) SSFMLDSAUpdate(&context, NULL, 0);
    while (off < msgLen)
    {
        size_t n;
        if (c == 0u) n = msgLen;                       /* All at once */
        else if (c == 1u) n = 1u;                      /* Byte by byte */
        else if (c == 2u) n = 135u;                    /* One under the SHAKE256 rate */
        else if (c == 3u) n = 136u;                    /* The rate */
        else if (c == 4u) n = 137u;                    /* One over */
        else n = 1u + (_UTRand() % 300u);              /* Uneven, with empty updates */
        if (n > msgLen - off) n = msgLen - off;
        SSFMLDSAUpdate(&context, &msg[off], n);
        if (c == 5u) SSFMLDSAUpdate(&context, &msg[off], 0);
        off += n;
    }
    return SSFMLDSAVerifyEnd(&context, pk, pkLen, sig, sigLen);
}

/* Verifies through Begin / Update / MuEnd and then SSFMLDSAVerifyMu. */
static bool _UTVerifyViaMu(SSFMLDSAParam_t p, const uint8_t *pk, size_t pkLen,
                           const uint8_t *msg, size_t msgLen, const uint8_t *ctx, size_t ctxLen,
                           const uint8_t *sig, size_t sigLen)
{
    SSFMLDSAContext_t context;
    uint8_t mu[SSF_MLDSA_MU_SIZE];

    SSFMLDSAVerifyBegin(&context, p, pk, pkLen, ctx, ctxLen);
    SSFMLDSAUpdate(&context, msg, msgLen);
    /* DSA-03: MuEnd is false exactly when Begin noted a bad key length or context string */
    if (SSFMLDSAMuEnd(&context, mu) != (SSFMLDSACheckPublicKey(p, pk, pkLen) && (ctxLen <= 255u)))
    {
        SSF_ASSERT(false);
    }
    return SSFMLDSAVerifyMu(p, pk, pkLen, mu, sig, sigLen);
}

#if SSF_MLDSA_UT_ACVP == 1
/* C1: ACVP sigVer, every test; C4: the pure tests also through the stream and mu paths. */
static void _UTACVPSigVer(const _UTSet_t *set)
{
    uint32_t i;
    uint32_t c;

    for (i = 0; i < set->acvpSigVerCount; i++)
    {
        const SSFMLDSAACVPSigVer_t *t = &set->acvpSigVer[i];

        if (t->iface == SSF_ACVP_MLDSA_IFACE_PURE)
        {
            SSF_ASSERT(SSFMLDSAVerify(set->p, t->pk, set->pkSize, t->msg, t->msgLen, t->ctx,
                                      t->ctxLen, t->sig, set->sigSize) == t->pass);
            for (c = 0; c < 6u; c++)
            {
                if ((c == 1u) && (i > 2u)) continue;   /* Byte by byte on a few only */
                SSF_ASSERT(_UTVerifyStream(set->p, t->pk, set->pkSize, t->msg, t->msgLen,
                                           t->ctx, t->ctxLen, t->sig, set->sigSize, c) ==
                           t->pass);
            }
            SSF_ASSERT(_UTVerifyViaMu(set->p, t->pk, set->pkSize, t->msg, t->msgLen, t->ctx,
                                      t->ctxLen, t->sig, set->sigSize) == t->pass);
        }
        else if (t->iface == SSF_ACVP_MLDSA_IFACE_MU)
        {
            SSF_ASSERT(t->msgLen == SSF_MLDSA_MU_SIZE);
            SSF_ASSERT(SSFMLDSAVerifyMu(set->p, t->pk, set->pkSize, t->msg, t->sig,
                                        set->sigSize) == t->pass);

            /* The lengths are checked on this path too: the same key and signature inside */
            /* longer buffers are refused                                                   */
            memcpy(_utPk, t->pk, set->pkSize);
            memcpy(_utSig, t->sig, set->sigSize);
            SSF_ASSERT(SSFMLDSAVerifyMu(set->p, _utPk, set->pkSize, t->msg, _utSig,
                                        set->sigSize) == t->pass);
            SSF_ASSERT(SSFMLDSAVerifyMu(set->p, _utPk, set->pkSize + 1u, t->msg, _utSig,
                                        set->sigSize) == false);
            SSF_ASSERT(SSFMLDSAVerifyMu(set->p, _utPk, set->pkSize, t->msg, _utSig,
                                        set->sigSize + 1u) == false);
            SSF_ASSERT(SSFMLDSAVerifyMu(set->p, _utPk, set->pkSize - 1u, t->msg, _utSig,
                                        set->sigSize) == false);
        }
        else
        {
            SSF_ASSERT(_SSFMLDSAUTVerifyInternal(set->p, t->pk, set->pkSize, t->msg, t->msgLen,
                                                 t->sig, set->sigSize) == t->pass);
        }
    }
}

/* C3: each way a valid signature must be refused, from the set's first passing pure test. */
static void _UTVerifyRefusals(const _UTSet_t *set)
{
    const SSFMLDSAACVPSigVer_t *t = NULL;
    static uint8_t msg[16384];
    uint32_t i;
    size_t pos;

    for (i = 0; i < set->acvpSigVerCount; i++)
    {
        if ((set->acvpSigVer[i].iface == SSF_ACVP_MLDSA_IFACE_PURE) && set->acvpSigVer[i].pass)
        {
            t = &set->acvpSigVer[i];
            break;
        }
    }
    SSF_ASSERT(t != NULL);
    SSF_ASSERT((t->msgLen >= 1u) && (t->msgLen <= sizeof(msg)));
    memcpy(_utPk, t->pk, set->pkSize);
    memcpy(_utSig, t->sig, set->sigSize);
    SSF_ASSERT(SSFMLDSAVerify(set->p, _utPk, set->pkSize, t->msg, t->msgLen, t->ctx, t->ctxLen,
                              _utSig, set->sigSize) == true);
    SSF_ASSERT(SSFMLDSACheckPublicKey(set->p, _utPk, set->pkSize) == true);
    SSF_ASSERT(SSFMLDSACheckPublicKey(set->p, _utPk, set->pkSize - 1u) == false);
    SSF_ASSERT(SSFMLDSACheckPublicKey(set->p, _utPk, set->pkSize + 1u) == false);
    SSF_ASSERT(SSFMLDSACheckPublicKey(set->p, _utPk, 0) == false);

    /* One bit changed anywhere in the signature: c~, each part of z, the hint */
    for (pos = 0; pos < set->sigSize; pos += 37u)
    {
        _utSig[pos] ^= (uint8_t)(1u << (pos % 8u));
        SSF_ASSERT(SSFMLDSAVerify(set->p, _utPk, set->pkSize, t->msg, t->msgLen, t->ctx,
                                  t->ctxLen, _utSig, set->sigSize) == false);
        _utSig[pos] ^= (uint8_t)(1u << (pos % 8u));
    }
    _utSig[set->sigSize - 1u] ^= 0x01u;
    SSF_ASSERT(SSFMLDSAVerify(set->p, _utPk, set->pkSize, t->msg, t->msgLen, t->ctx, t->ctxLen,
                              _utSig, set->sigSize) == false);
    _utSig[set->sigSize - 1u] ^= 0x01u;

    /* One bit changed in the public key: rho, and each row of t1 */
    for (pos = 0; pos < set->pkSize; pos += 101u)
    {
        _utPk[pos] ^= 0x10u;
        SSF_ASSERT(SSFMLDSAVerify(set->p, _utPk, set->pkSize, t->msg, t->msgLen, t->ctx,
                                  t->ctxLen, _utSig, set->sigSize) == false);
        _utPk[pos] ^= 0x10u;
    }

    /* Lengths */
    SSF_ASSERT(SSFMLDSAVerify(set->p, _utPk, set->pkSize, t->msg, t->msgLen, t->ctx, t->ctxLen,
                              _utSig, set->sigSize - 1u) == false);
    SSF_ASSERT(SSFMLDSAVerify(set->p, _utPk, set->pkSize, t->msg, t->msgLen, t->ctx, t->ctxLen,
                              _utSig, set->sigSize + 1u) == false);
    SSF_ASSERT(SSFMLDSAVerify(set->p, _utPk, set->pkSize, t->msg, t->msgLen, t->ctx, t->ctxLen,
                              _utSig, 0) == false);
    SSF_ASSERT(SSFMLDSAVerify(set->p, _utPk, set->pkSize - 1u, t->msg, t->msgLen, t->ctx,
                              t->ctxLen, _utSig, set->sigSize) == false);
    SSF_ASSERT(SSFMLDSAVerify(set->p, _utPk, set->pkSize + 1u, t->msg, t->msgLen, t->ctx,
                              t->ctxLen, _utSig, set->sigSize) == false);
    SSF_ASSERT(_UTVerifyStream(set->p, _utPk, set->pkSize, t->msg, t->msgLen, t->ctx,
                               t->ctxLen, _utSig, set->sigSize - 1u, 0u) == false);
    SSF_ASSERT(_UTVerifyStream(set->p, _utPk, set->pkSize + 1u, t->msg, t->msgLen, t->ctx,
                               t->ctxLen, _utSig, set->sigSize, 0u) == false);
    SSF_ASSERT(_UTVerifyViaMu(set->p, _utPk, set->pkSize - 1u, t->msg, t->msgLen, t->ctx,
                              t->ctxLen, _utSig, set->sigSize) == false);

    /* Another set's lengths are not this set's */
    for (i = 0; i < UT_SET_COUNT; i++)
    {
        if (_utSets[i].p == set->p) continue;
        SSF_ASSERT(SSFMLDSAVerify(_utSets[i].p, _utPk, set->pkSize, t->msg, t->msgLen, t->ctx,
                                  t->ctxLen, _utSig, set->sigSize) == false);
    }

    /* Another message, a shorter one, another context string */
    memcpy(msg, t->msg, t->msgLen);
    msg[t->msgLen - 1u] ^= 0x01u;
    SSF_ASSERT(SSFMLDSAVerify(set->p, _utPk, set->pkSize, msg, t->msgLen, t->ctx, t->ctxLen,
                              _utSig, set->sigSize) == false);
    SSF_ASSERT(SSFMLDSAVerify(set->p, _utPk, set->pkSize, t->msg, t->msgLen - 1u, t->ctx,
                              t->ctxLen, _utSig, set->sigSize) == false);
    SSF_ASSERT(SSFMLDSAVerify(set->p, _utPk, set->pkSize, NULL, 0, t->ctx, t->ctxLen, _utSig,
                              set->sigSize) == false);
    SSF_ASSERT(SSFMLDSAVerify(set->p, _utPk, set->pkSize, t->msg, t->msgLen, msg, 1u, _utSig,
                              set->sigSize) == false);
    if (t->ctxLen != 0u)
    {
        SSF_ASSERT(SSFMLDSAVerify(set->p, _utPk, set->pkSize, t->msg, t->msgLen, NULL, 0,
                                  _utSig, set->sigSize) == false);
        SSF_ASSERT(SSFMLDSAVerify(set->p, _utPk, set->pkSize, t->msg, t->msgLen, t->ctx,
                                  t->ctxLen - 1u, _utSig, set->sigSize) == false);
    }

    /* C4: the key given at End is not the key given at Begin */
    {
        SSFMLDSAContext_t context;

        SSFMLDSAVerifyBegin(&context, set->p, _utPk, set->pkSize, t->ctx, t->ctxLen);
        SSFMLDSAUpdate(&context, t->msg, t->msgLen);
        _utPk[set->pkSize - 1u] ^= 0x80u;
        SSF_ASSERT(SSFMLDSAVerifyEnd(&context, _utPk, set->pkSize, _utSig, set->sigSize) ==
                   false);
        _utPk[set->pkSize - 1u] ^= 0x80u;

        /* End wiped the context */
        for (pos = 0; pos < sizeof(context); pos++)
        {
            SSF_ASSERT(((const uint8_t *)&context)[pos] == 0u);
        }

        /* A context abandoned with DeInit is wiped too, and can be begun again */
        SSFMLDSAVerifyBegin(&context, set->p, _utPk, set->pkSize, t->ctx, t->ctxLen);
        SSFMLDSAUpdate(&context, t->msg, (t->msgLen < 5u) ? t->msgLen : 5u);
        SSFMLDSADeInit(&context);
        for (pos = 0; pos < sizeof(context); pos++)
        {
            SSF_ASSERT(((const uint8_t *)&context)[pos] == 0u);
        }
        SSFMLDSAVerifyBegin(&context, set->p, _utPk, set->pkSize, t->ctx, t->ctxLen);
        SSFMLDSAUpdate(&context, t->msg, t->msgLen);
        SSF_ASSERT(SSFMLDSAVerifyEnd(&context, _utPk, set->pkSize, _utSig, set->sigSize) ==
                   true);
    }
}
#endif /* SSF_MLDSA_UT_ACVP */

#if SSF_MLDSA_UT_WYCHEPROOF == 1
/* The contract check of one over-long context string, in its own function so setjmp does not */
/* clobber the caller's locals.                                                                */
static void _UTContextTooLong(const _UTSet_t *set, const SSFMLDSAWycheproofVerify_t *t)
{
    SSFMLDSAContext_t context;
    uint8_t mu[SSF_MLDSA_MU_SIZE];
    uint8_t alias[SSF_MLDSA_MU_SIZE];

    SSF_ASSERT(SSFMLDSAVerify(set->p, t->pk, t->pkLen, t->msg, t->msgLen, t->ctx, t->ctxLen,
                              t->sig, t->sigLen) == false);
    SSF_ASSERT(_UTVerifyStream(set->p, t->pk, t->pkLen, t->msg, t->msgLen, t->ctx, t->ctxLen,
                               t->sig, t->sigLen, 1u) == false);
    /* The mu of such a context belongs to no key: not the mu of the same bytes as an empty  */
    /* context string and a message starting with them (the length byte cannot encode 256+) */
    SSFMLDSAVerifyBegin(&context, set->p, t->pk, t->pkLen, t->ctx, t->ctxLen);
    SSFMLDSAUpdate(&context, t->msg, t->msgLen);
    /* DSA-03: MuEnd refuses such a context and zeroes mu */
    memset(mu, 0xA5, sizeof(mu));
    SSF_ASSERT(SSFMLDSAMuEnd(&context, mu) == false);
    {
        size_t k;
        uint8_t any = 0u;

        for (k = 0u; k < sizeof(mu); k++) any |= mu[k];
        SSF_ASSERT(any == 0u);
    }
    SSF_ASSERT(SSFMLDSAVerifyMu(set->p, t->pk, t->pkLen, mu, t->sig, t->sigLen) == false);
    SSFMLDSAVerifyBegin(&context, set->p, t->pk, t->pkLen, NULL, 0);
    SSFMLDSAUpdate(&context, t->ctx, t->ctxLen);
    SSFMLDSAUpdate(&context, t->msg, t->msgLen);
    SSF_ASSERT(SSFMLDSAMuEnd(&context, alias));
    SSF_ASSERT(memcmp(mu, alias, sizeof(mu)) != 0);
}

/* C2: Wycheproof verify, every test, one-shot and stream. */
static void _UTWycheproofVerify(const _UTSet_t *set)
{
    uint32_t i;
    uint32_t tooLong = 0;

    for (i = 0; i < set->wyVerifyCount; i++)
    {
        const SSFMLDSAWycheproofVerify_t *t = &set->wyVerify[i];

        SSF_ASSERT(SSFMLDSACheckPublicKey(set->p, t->pk, t->pkLen) ==
                   (t->pkLen == set->pkSize));

        /* A context string over 255 bytes is refused (FIPS 204 Algorithm 3 line 1) */
        if (t->ctxLen > SSF_MLDSA_CTX_MAX_SIZE)
        {
            SSF_ASSERT(t->valid == false);
            _UTContextTooLong(set, t);
            tooLong++;
            continue;
        }
        SSF_ASSERT(SSFMLDSAVerify(set->p, t->pk, t->pkLen, t->msg, t->msgLen, t->ctx,
                                  t->ctxLen, t->sig, t->sigLen) == t->valid);
        SSF_ASSERT(_UTVerifyStream(set->p, t->pk, t->pkLen, t->msg, t->msgLen, t->ctx,
                                   t->ctxLen, t->sig, t->sigLen, 5u) == t->valid);
    }
    SSF_ASSERT(tooLong == 5u);
}
#endif /* SSF_MLDSA_UT_WYCHEPROOF */

/* C3: the norm test at its bound. */
static void _UTNorm(void)
{
    static int32_t w[UT_N];
    uint32_t n;

    memset(w, 0, sizeof(w));
    SSF_ASSERT(_SSFMLDSAUTNormExceeds(w, 1) == false);
    SSF_ASSERT(_SSFMLDSAUTNormExceeds(w, 0) == true);
    for (n = 0; n < UT_N; n += 51u)
    {
        w[n] = 130993;                               /* gamma1 - beta - 1 for ML-DSA-44 */
        SSF_ASSERT(_SSFMLDSAUTNormExceeds(w, 130994) == false);
        SSF_ASSERT(_SSFMLDSAUTNormExceeds(w, 130993) == true);
        w[n] = -130993;
        SSF_ASSERT(_SSFMLDSAUTNormExceeds(w, 130994) == false);
        SSF_ASSERT(_SSFMLDSAUTNormExceeds(w, 130993) == true);
        w[n] = 130994;
        SSF_ASSERT(_SSFMLDSAUTNormExceeds(w, 130994) == true);
        w[n] = -130994;
        SSF_ASSERT(_SSFMLDSAUTNormExceeds(w, 130994) == true);
        w[n] = -(UT_Q - 1);
        SSF_ASSERT(_SSFMLDSAUTNormExceeds(w, 130994) == true);
        w[n] = UT_Q - 1;
        SSF_ASSERT(_SSFMLDSAUTNormExceeds(w, UT_Q - 1) == true);
        SSF_ASSERT(_SSFMLDSAUTNormExceeds(w, UT_Q) == false);
        w[n] = 0;
    }
}

/* C5: contract checks of the public verify functions, kept out of SSFMLDSAUnitTest so setjmp */
/* does not clobber its locals.                                                                */
static void _UTVerifyDBC(const _UTSet_t *set)
{
    static SSFMLDSAContext_t context;
    static uint8_t mu[SSF_MLDSA_MU_SIZE];
    static uint8_t ctx[SSF_MLDSA_CTX_MAX_SIZE + 1u];
    const SSFMLDSAParam_t p = set->p;

    memset(_utPk, 0, sizeof(_utPk));
    memset(_utSig, 0, sizeof(_utSig));

    /* The parameter set */
    SSF_ASSERT_TEST(SSFMLDSAVerify(SSF_MLDSA_PARAM_MIN, _utPk, 1, mu, 1, NULL, 0, _utSig, 1));
    SSF_ASSERT_TEST(SSFMLDSAVerify(SSF_MLDSA_PARAM_MAX, _utPk, 1, mu, 1, NULL, 0, _utSig, 1));
    SSF_ASSERT_TEST(SSFMLDSAVerifyMu(SSF_MLDSA_PARAM_MAX, _utPk, 1, mu, _utSig, 1));
    SSF_ASSERT_TEST(SSFMLDSACheckPublicKey(SSF_MLDSA_PARAM_MIN, _utPk, 1));
    SSF_ASSERT_TEST(SSFMLDSAVerifyBegin(&context, SSF_MLDSA_PARAM_MAX, _utPk, 1, NULL, 0));
#if SSF_MLDSA_CONFIG_ENABLE_44 != 1
    SSF_ASSERT_TEST(SSFMLDSAVerify(SSF_MLDSA_PARAM_44, _utPk, 1, mu, 1, NULL, 0, _utSig, 1));
    SSF_ASSERT_TEST(SSFMLDSAVerifyBegin(&context, SSF_MLDSA_PARAM_44, _utPk, 1, NULL, 0));
#endif
#if SSF_MLDSA_CONFIG_ENABLE_65 != 1
    SSF_ASSERT_TEST(SSFMLDSAVerifyMu(SSF_MLDSA_PARAM_65, _utPk, 1, mu, _utSig, 1));
#endif
#if SSF_MLDSA_CONFIG_ENABLE_87 != 1
    SSF_ASSERT_TEST(SSFMLDSACheckPublicKey(SSF_MLDSA_PARAM_87, _utPk, 1));
#endif

    /* Pointers and the context string length */
    SSF_ASSERT_TEST(SSFMLDSAVerify(p, NULL, 1, mu, 1, NULL, 0, _utSig, 1));
    SSF_ASSERT_TEST(SSFMLDSAVerify(p, _utPk, 1, NULL, 1, NULL, 0, _utSig, 1));
    SSF_ASSERT_TEST(SSFMLDSAVerify(p, _utPk, 1, mu, 1, NULL, 1, _utSig, 1));
    SSF_ASSERT_TEST(SSFMLDSAVerify(p, _utPk, 1, mu, 1, NULL, 0, NULL, 1));
    SSF_ASSERT_TEST(SSFMLDSAVerifyMu(p, NULL, 1, mu, _utSig, 1));
    SSF_ASSERT_TEST(SSFMLDSAVerifyMu(p, _utPk, 1, NULL, _utSig, 1));
    SSF_ASSERT_TEST(SSFMLDSAVerifyMu(p, _utPk, 1, mu, NULL, 1));
    SSF_ASSERT_TEST(SSFMLDSACheckPublicKey(p, NULL, 1));
    SSF_ASSERT_TEST(SSFMLDSAVerifyBegin(NULL, p, _utPk, 1, NULL, 0));
    SSF_ASSERT_TEST(SSFMLDSAVerifyBegin(&context, p, NULL, 1, NULL, 0));
    SSF_ASSERT_TEST(SSFMLDSAVerifyBegin(&context, p, _utPk, 1, NULL, 1));

    /* The longest context string is accepted */
    SSF_ASSERT(SSFMLDSAVerify(p, _utPk, set->pkSize, mu, 1, ctx, SSF_MLDSA_CTX_MAX_SIZE, _utSig,
                              set->sigSize) == false);

    /* A context that was not begun, or was ended */
    memset(&context, 0, sizeof(context));
    SSF_ASSERT_TEST(SSFMLDSAUpdate(&context, mu, 1));
    SSF_ASSERT_TEST(SSFMLDSAVerifyEnd(&context, _utPk, 1, _utSig, 1));
    SSF_ASSERT_TEST(SSFMLDSAMuEnd(&context, mu));
    SSF_ASSERT_TEST(SSFMLDSADeInit(&context));
    SSF_ASSERT_TEST(SSFMLDSAUpdate(NULL, mu, 1));
    SSF_ASSERT_TEST(SSFMLDSAVerifyEnd(NULL, _utPk, 1, _utSig, 1));
    SSF_ASSERT_TEST(SSFMLDSAMuEnd(NULL, mu));
    SSF_ASSERT_TEST(SSFMLDSADeInit(NULL));

    SSFMLDSAVerifyBegin(&context, p, _utPk, set->pkSize, NULL, 0);
    SSF_ASSERT_TEST(SSFMLDSAUpdate(&context, NULL, 1));
    SSF_ASSERT_TEST(SSFMLDSAVerifyEnd(&context, NULL, 1, _utSig, 1));
    SSF_ASSERT_TEST(SSFMLDSAVerifyEnd(&context, _utPk, 1, NULL, 1));
    SSF_ASSERT_TEST(SSFMLDSAMuEnd(&context, NULL));
    SSF_ASSERT(SSFMLDSAVerifyEnd(&context, _utPk, set->pkSize, _utSig, set->sigSize) == false);
    SSF_ASSERT_TEST(SSFMLDSAUpdate(&context, mu, 1));
    SSF_ASSERT_TEST(SSFMLDSAVerifyEnd(&context, _utPk, set->pkSize, _utSig, set->sigSize));

    SSFMLDSAVerifyBegin(&context, p, _utPk, set->pkSize, NULL, 0);
    SSFMLDSAMuEnd(&context, mu);
    SSF_ASSERT_TEST(SSFMLDSAMuEnd(&context, mu));
}

#if SSF_MLDSA_CONFIG_ENABLE_SIGN == 1
/* Most rows of A over the enabled sets: the module sizes its signing workspace by it */
#if SSF_MLDSA_CONFIG_ENABLE_87 == 1
#define UT_SIGN_K (8u)
#elif SSF_MLDSA_CONFIG_ENABLE_65 == 1
#define UT_SIGN_K (6u)
#else
#define UT_SIGN_K (4u)
#endif

/* --------------------------------------------------------------------------------------------- */
/* T04: key generation                                                                           */
/* --------------------------------------------------------------------------------------------- */
#define UT_SCRUB_SIZES (16u)
static size_t _utScrubLen[UT_SCRUB_SIZES];     /* The sizes of workspace wiped ... */
static uint32_t _utScrubCount[UT_SCRUB_SIZES]; /* ... and how many of each */

/* Checks each wiped workspace is zero and counts the wipes by size. */
static void _UTScrubHook(const void *buf, size_t len)
{
    const uint8_t *b = (const uint8_t *)buf;
    size_t i;

    for (i = 0; i < len; i++) SSF_ASSERT(b[i] == 0u);
    for (i = 0; i < UT_SCRUB_SIZES; i++)
    {
        if (_utScrubCount[i] == 0u) _utScrubLen[i] = len;
        if (_utScrubLen[i] == len) break;
    }
    SSF_ASSERT(i < UT_SCRUB_SIZES);
    _utScrubCount[i]++;
}

static void _UTScrubReset(void)
{
    memset(_utScrubCount, 0, sizeof(_utScrubCount));
}

/* Returns the number of workspaces of len bytes wiped since the last reset. */
static uint32_t _UTScrubbed(size_t len)
{
    uint32_t i;

    for (i = 0; i < UT_SCRUB_SIZES; i++)
    {
        if ((_utScrubCount[i] != 0u) && (_utScrubLen[i] == len)) return _utScrubCount[i];
    }
    return 0;
}

/* Rewrites t0 and tr of secret key sk to match its rho, s1 and s2, whatever they hold,   */
/* using the arithmetic seams: t = A s1 + s2 computed apart from the module's key code.   */
static void _UTResealSk(const _UTSet_t *set, uint8_t *sk)
{
    static int32_t acc[UT_N];
    static int32_t work[UT_N];
    static uint8_t pk[SSF_MLDSA_MAX_PK_SIZE];
    const uint8_t sBits = (set->eta == 2u) ? 3u : 4u;
    const size_t sLen = 32u * (size_t)sBits;
    const size_t s2Off = 128u + (set->l * sLen);
    const size_t t0Off = s2Off + (set->k * sLen);
    uint32_t i;
    uint32_t j;
    uint32_t n;

    memcpy(pk, sk, 32);
    for (i = 0; i < set->k; i++)
    {
        memset(acc, 0, sizeof(acc));
        for (j = 0; j < set->l; j++)
        {
            (void)_SSFMLDSAUTUnpack(work, &sk[128u + (j * sLen)], UT_N, sBits, set->eta, true,
                                    15u);
            _SSFMLDSAUTNTT(work);
            _SSFMLDSAUTRejNTTMulAcc(acc, sk, (uint8_t)j, (uint8_t)i, work);
        }
        for (n = 0; n < UT_N; n++) acc[n] = _SSFMLDSAUTFreeze(acc[n]);
        _SSFMLDSAUTInvNTT(acc);
        (void)_SSFMLDSAUTUnpack(work, &sk[s2Off + (i * sLen)], UT_N, sBits, set->eta, true, 15u);
        for (n = 0; n < UT_N; n++)
        {
            acc[n] = _SSFMLDSAUTPower2Round(_SSFMLDSAUTFreeze(acc[n] + work[n]), &work[n]);
        }
        _SSFMLDSAUTPack(&pk[32u + (i * 320u)], acc, UT_N, 10u, 0, false);
        _SSFMLDSAUTPack(&sk[t0Off + (i * 416u)], work, UT_N, 13u, 4096, true);
    }
    SSFSHAKE256(pk, set->pkSize, &sk[64], 64);
}

#if SSF_MLDSA_UT_ACVP == 1
/* D1: ACVP keyGen, every test: the generated keys hash to the expected values. */
static void _UTACVPKeyGen(const _UTSet_t *set)
{
    uint8_t hash[32];
    uint32_t i;

    for (i = 0; i < set->acvpKeyGenCount; i++)
    {
        const SSFMLDSAACVPKeyGen_t *t = &set->acvpKeyGen[i];

        memset(_utPk, 0xA5, sizeof(_utPk));
        memset(_utSk, 0xA5, sizeof(_utSk));
        SSFMLDSAExpandKey(set->p, t->seed, _utPk, set->pkSize, _utSk, set->skSize);
        SSFSHA256(_utPk, (uint32_t)set->pkSize, hash, sizeof(hash));
        SSF_ASSERT(memcmp(hash, t->pkHash, sizeof(hash)) == 0);
        SSFSHA256(_utSk, (uint32_t)set->skSize, hash, sizeof(hash));
        SSF_ASSERT(memcmp(hash, t->skHash, sizeof(hash)) == 0);
        SSF_ASSERT((_utPk[set->pkSize] == 0xA5u) && (_utSk[set->skSize] == 0xA5u));
        SSF_ASSERT(SSFMLDSACheckSecretKey(set->p, _utSk, set->skSize) == true);
    }
}
#endif /* SSF_MLDSA_UT_ACVP */

/* Returns CheckSecretKey of _utSk with byte pos XORed with x, restoring it after. */
static bool _UTCheckSkChanged(const _UTSet_t *set, size_t pos, uint8_t x)
{
    bool r;

    _utSk[pos] ^= x;
    r = SSFMLDSACheckSecretKey(set->p, _utSk, set->skSize);
    _utSk[pos] ^= x;
    return r;
}

/* D2: KeyGen, ExpandKey with either output omitted, and CheckSecretKey's refusals. */
static void _UTKeyGen(const _UTSet_t *set)
{
    const uint8_t sBits = (set->eta == 2u) ? 3u : 4u;
    const size_t sLen = 32u * (size_t)sBits;
    const size_t s1Off = 128u;
    const size_t s2Off = s1Off + (set->l * sLen);
    const size_t t0Off = s2Off + (set->k * sLen);
    uint8_t seed[SSF_MLDSA_SEED_SIZE];
    uint8_t seed2[SSF_MLDSA_SEED_SIZE];
    size_t pos;
    uint32_t i;

    SSF_ASSERT(t0Off + (set->k * 416u) == set->skSize);

    /* KeyGen: a fresh seed each call; pk is the seed's public key */
    memset(_utPk, 0xA5, sizeof(_utPk));
    SSF_ASSERT(SSFMLDSAKeyGen(set->p, _utPk, set->pkSize, seed) == true);
    SSF_ASSERT(_utPk[set->pkSize] == 0xA5u);
    SSF_ASSERT(SSFMLDSAKeyGen(set->p, _utPk2, set->pkSize, seed2) == true);
    SSF_ASSERT(memcmp(seed, seed2, sizeof(seed)) != 0);
    SSF_ASSERT(memcmp(_utPk, _utPk2, set->pkSize) != 0);
    SSF_ASSERT(SSFMLDSACheckPublicKey(set->p, _utPk, set->pkSize) == true);

    /* ExpandKey: both outputs, and each alone, agree */
    memset(_utPk2, 0xA5, sizeof(_utPk2));
    memset(_utSk, 0xA5, sizeof(_utSk));
    SSFMLDSAExpandKey(set->p, seed, _utPk2, set->pkSize, _utSk, set->skSize);
    SSF_ASSERT(memcmp(_utPk, _utPk2, set->pkSize) == 0);
    SSF_ASSERT((_utPk2[set->pkSize] == 0xA5u) && (_utSk[set->skSize] == 0xA5u));
    memset(_utPk2, 0x5A, sizeof(_utPk2));
    SSFMLDSAExpandKey(set->p, seed, _utPk2, set->pkSize, NULL, 0);
    SSF_ASSERT(memcmp(_utPk, _utPk2, set->pkSize) == 0);
    SSF_ASSERT(_utPk2[set->pkSize] == 0x5Au);
    memset(_utSk2, 0x5A, sizeof(_utSk2));
    SSFMLDSAExpandKey(set->p, seed, NULL, 0, _utSk2, set->skSize);
    SSF_ASSERT(memcmp(_utSk, _utSk2, set->skSize) == 0);
    SSF_ASSERT(_utSk2[set->skSize] == 0x5Au);

    /* The secret key's layout: rho as in pk, and tr = H(pk) */
    SSF_ASSERT(memcmp(_utSk, _utPk, 32) == 0);
    SSFSHAKE256(_utPk, set->pkSize, _utSk2, 64);
    SSF_ASSERT(memcmp(&_utSk[64], _utSk2, 64) == 0);

    /* CheckSecretKey: the key, then each part changed */
    SSF_ASSERT(SSFMLDSACheckSecretKey(set->p, _utSk, set->skSize) == true);
    SSF_ASSERT(SSFMLDSACheckSecretKey(set->p, _utSk, set->skSize - 1u) == false);
    SSF_ASSERT(SSFMLDSACheckSecretKey(set->p, _utSk, set->skSize + 1u) == false);
    SSF_ASSERT(SSFMLDSACheckSecretKey(set->p, _utSk, 0) == false);
    SSF_ASSERT(_UTCheckSkChanged(set, 0u, 0x01u) == false);               /* rho */
    SSF_ASSERT(_UTCheckSkChanged(set, 31u, 0x80u) == false);
    SSF_ASSERT(_UTCheckSkChanged(set, 32u, 0x01u) == true);               /* K: any value */
    SSF_ASSERT(_UTCheckSkChanged(set, 63u, 0x80u) == true);
    SSF_ASSERT(_UTCheckSkChanged(set, 64u, 0x01u) == false);              /* tr */
    SSF_ASSERT(_UTCheckSkChanged(set, 127u, 0x80u) == false);
    for (pos = t0Off; pos < set->skSize; pos += 97u)                      /* t0 */
    {
        SSF_ASSERT(_UTCheckSkChanged(set, pos, 0x04u) == false);
    }
    SSF_ASSERT(_UTCheckSkChanged(set, set->skSize - 1u, 0x80u) == false);

    /* s1 and s2: the first coefficient of each polynomial moved to another value in range  */
    /* (t no longer matches), and to one out of range                                       */
    for (i = 0; i < (uint32_t)set->l + set->k; i++)
    {
        uint8_t first;
        uint8_t field;

        pos = s1Off + (i * sLen);
        first = _utSk[pos];
        field = (uint8_t)(first & ((1u << sBits) - 1u));
        if (set->eta == 2u)
        {
            /* Fields 0..4 are valid: 0 <-> 1 keeps it in range, 7 is out of range */
            SSF_ASSERT(field <= 4u);
            _utSk[pos] = (uint8_t)((first & 0xF8u) | ((field == 0u) ? 1u : 0u));
            SSF_ASSERT(SSFMLDSACheckSecretKey(set->p, _utSk, set->skSize) == false);
            _utSk[pos] = (uint8_t)((first & 0xF8u) | 5u);
            SSF_ASSERT(SSFMLDSACheckSecretKey(set->p, _utSk, set->skSize) == false);
            _utSk[pos] = (uint8_t)(first | 0x07u);
            SSF_ASSERT(SSFMLDSACheckSecretKey(set->p, _utSk, set->skSize) == false);
        }
        else
        {
            /* Fields 0..8 are valid: 0 <-> 1 keeps it in range, 9 and 15 are out of range */
            SSF_ASSERT(field <= 8u);
            _utSk[pos] = (uint8_t)((first & 0xF0u) | ((field == 0u) ? 1u : 0u));
            SSF_ASSERT(SSFMLDSACheckSecretKey(set->p, _utSk, set->skSize) == false);
            _utSk[pos] = (uint8_t)((first & 0xF0u) | 9u);
            SSF_ASSERT(SSFMLDSACheckSecretKey(set->p, _utSk, set->skSize) == false);
            _utSk[pos] = (uint8_t)(first | 0x0Fu);
            SSF_ASSERT(SSFMLDSACheckSecretKey(set->p, _utSk, set->skSize) == false);
        }
        _utSk[pos] = first;
    }
    SSF_ASSERT(SSFMLDSACheckSecretKey(set->p, _utSk, set->skSize) == true);

    /* A key whose t0 and tr were made to match an s1 or s2 coefficient that is out of     */
    /* range is refused for the range alone; the same with a coefficient in range is       */
    /* accepted, which shows the rewritten t0 and tr are the right ones                    */
    for (i = 0; i < (uint32_t)set->l + set->k; i += 3u)
    {
        const uint8_t mask = (uint8_t)((1u << sBits) - 1u);
        const uint8_t out[2] = { (uint8_t)((2u * set->eta) + 1u), mask };
        uint32_t v;

        pos = s1Off + (i * sLen);
        memcpy(_utSk2, _utSk, set->skSize);
        _utSk2[pos] = (uint8_t)((_utSk2[pos] & (uint8_t)~mask) |
                                (((_utSk2[pos] & mask) == 0u) ? 1u : 0u));
        _UTResealSk(set, _utSk2);
        SSF_ASSERT(memcmp(_utSk2, _utSk, set->skSize) != 0);
        SSF_ASSERT(SSFMLDSACheckSecretKey(set->p, _utSk2, set->skSize) == true);
        for (v = 0; v < 2u; v++)
        {
            memcpy(_utSk2, _utSk, set->skSize);
            _utSk2[pos] = (uint8_t)((_utSk2[pos] & (uint8_t)~mask) | out[v]);
            _UTResealSk(set, _utSk2);
            SSF_ASSERT(SSFMLDSACheckSecretKey(set->p, _utSk2, set->skSize) == false);
        }
    }
    memcpy(_utSk2, _utSk, set->skSize);
    _UTResealSk(set, _utSk2);
    SSF_ASSERT(memcmp(_utSk2, _utSk, set->skSize) == 0);

    /* Another set's key is not this set's */
    for (i = 0; i < UT_SET_COUNT; i++)
    {
        if (_utSets[i].p == set->p) continue;
        SSF_ASSERT(SSFMLDSACheckSecretKey(_utSets[i].p, _utSk, set->skSize) == false);
    }

    /* The workspaces are wiped: both polynomials, and the seeds or the packed row */
    _ssfmldsaScrubTestHook = _UTScrubHook;
    _UTScrubReset();
    SSFMLDSAExpandKey(set->p, seed, _utPk2, set->pkSize, _utSk2, set->skSize);
    SSF_ASSERT((_UTScrubbed(1024u) == 2u) && (_UTScrubbed(128u) == 1u));
    _UTScrubReset();
    SSF_ASSERT(SSFMLDSAKeyGen(set->p, _utPk2, set->pkSize, seed2) == true);
    SSF_ASSERT((_UTScrubbed(1024u) == 2u) && (_UTScrubbed(128u) == 1u));
    _UTScrubReset();
    SSF_ASSERT(SSFMLDSACheckSecretKey(set->p, _utSk, set->skSize) == true);
    SSF_ASSERT((_UTScrubbed(1024u) == 2u) && (_UTScrubbed(416u) == 1u));
    _ssfmldsaScrubTestHook = NULL;

    /* Entropy failure: false, and both outputs zero */
    memset(_utPk2, 0xA5, sizeof(_utPk2));
    memset(seed2, 0xA5, sizeof(seed2));
    _ssfmldsaUTEntropyFail = true;
    SSF_ASSERT(SSFMLDSAKeyGen(set->p, _utPk2, set->pkSize, seed2) == false);
    _ssfmldsaUTEntropyFail = false;
    for (pos = 0; pos < set->pkSize; pos++) SSF_ASSERT(_utPk2[pos] == 0u);
    SSF_ASSERT(_utPk2[set->pkSize] == 0xA5u);
    for (pos = 0; pos < sizeof(seed2); pos++) SSF_ASSERT(seed2[pos] == 0u);
}

#if SSF_MLDSA_OSSL_VERIFY == 1
/* D3: OpenSSL makes the same keys from the same seed. */
static void _UTOpenSSLKeyGen(const _UTSet_t *set)
{
    char name[16];
    uint32_t n;

    snprintf(name, sizeof(name), "ML-DSA-%u", (unsigned)set->n);
    for (n = 0; n < 100u; n++)
    {
        uint8_t seed[SSF_MLDSA_SEED_SIZE];
        size_t len = 0;
        EVP_PKEY_CTX *ctx;
        EVP_PKEY *pkey = NULL;
        OSSL_PARAM params[2];

        if (n == 0u) memset(seed, 0, sizeof(seed));
        else if (n == 1u) memset(seed, 0xFF, sizeof(seed));
        else _UTRandBytes(seed, sizeof(seed));
        SSFMLDSAExpandKey(set->p, seed, _utPk, set->pkSize, _utSk, set->skSize);

        ctx = EVP_PKEY_CTX_new_from_name(NULL, name, NULL);
        SSF_ASSERT((ctx != NULL) && (EVP_PKEY_fromdata_init(ctx) == 1));
        params[0] = OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_ML_DSA_SEED, seed,
                                                      sizeof(seed));
        params[1] = OSSL_PARAM_construct_end();
        SSF_ASSERT(EVP_PKEY_fromdata(ctx, &pkey, EVP_PKEY_KEYPAIR, params) == 1);
        EVP_PKEY_CTX_free(ctx);
        SSF_ASSERT(EVP_PKEY_get_octet_string_param(pkey, OSSL_PKEY_PARAM_PUB_KEY, _utPk2,
                                                   sizeof(_utPk2), &len) == 1);
        SSF_ASSERT((len == set->pkSize) && (memcmp(_utPk, _utPk2, len) == 0));
        SSF_ASSERT(EVP_PKEY_get_octet_string_param(pkey, OSSL_PKEY_PARAM_PRIV_KEY, _utSk2,
                                                   sizeof(_utSk2), &len) == 1);
        SSF_ASSERT((len == set->skSize) && (memcmp(_utSk, _utSk2, len) == 0));
        EVP_PKEY_free(pkey);
    }
}
#endif /* SSF_MLDSA_OSSL_VERIFY */

/* Contract checks of the key functions, kept out of SSFMLDSAUnitTest so setjmp does not      */
/* clobber its locals.                                                                         */
static void _UTKeyGenDBC(const _UTSet_t *set)
{
    static uint8_t seed[SSF_MLDSA_SEED_SIZE];
    const SSFMLDSAParam_t p = set->p;

    SSF_ASSERT_TEST(SSFMLDSAKeyGen(SSF_MLDSA_PARAM_MIN, _utPk, sizeof(_utPk), seed));
    SSF_ASSERT_TEST(SSFMLDSAKeyGen(SSF_MLDSA_PARAM_MAX, _utPk, sizeof(_utPk), seed));
    SSF_ASSERT_TEST(SSFMLDSAKeyGen(p, NULL, sizeof(_utPk), seed));
    SSF_ASSERT_TEST(SSFMLDSAKeyGen(p, _utPk, set->pkSize - 1u, seed));
    SSF_ASSERT_TEST(SSFMLDSAKeyGen(p, _utPk, sizeof(_utPk), NULL));
    SSF_ASSERT_TEST(SSFMLDSAExpandKey(SSF_MLDSA_PARAM_MAX, seed, _utPk, sizeof(_utPk), _utSk,
                                      sizeof(_utSk)));
    SSF_ASSERT_TEST(SSFMLDSAExpandKey(p, NULL, _utPk, sizeof(_utPk), _utSk, sizeof(_utSk)));
    SSF_ASSERT_TEST(SSFMLDSAExpandKey(p, seed, NULL, 0, NULL, 0));
    SSF_ASSERT_TEST(SSFMLDSAExpandKey(p, seed, _utPk, set->pkSize - 1u, _utSk, sizeof(_utSk)));
    SSF_ASSERT_TEST(SSFMLDSAExpandKey(p, seed, _utPk, sizeof(_utPk), _utSk, set->skSize - 1u));
    SSF_ASSERT_TEST(SSFMLDSACheckSecretKey(SSF_MLDSA_PARAM_MIN, _utSk, set->skSize));
    SSF_ASSERT_TEST(SSFMLDSACheckSecretKey(p, NULL, set->skSize));
#if SSF_MLDSA_CONFIG_ENABLE_44 != 1
    SSF_ASSERT_TEST(SSFMLDSAKeyGen(SSF_MLDSA_PARAM_44, _utPk, sizeof(_utPk), seed));
    SSF_ASSERT_TEST(SSFMLDSACheckSecretKey(SSF_MLDSA_PARAM_44, _utSk, sizeof(_utSk)));
#endif
#if SSF_MLDSA_CONFIG_ENABLE_65 != 1
    SSF_ASSERT_TEST(SSFMLDSAExpandKey(SSF_MLDSA_PARAM_65, seed, _utPk, sizeof(_utPk), _utSk,
                                      sizeof(_utSk)));
#endif
#if SSF_MLDSA_CONFIG_ENABLE_87 != 1
    SSF_ASSERT_TEST(SSFMLDSAKeyGen(SSF_MLDSA_PARAM_87, _utPk, sizeof(_utPk), seed));
#endif
}

/* --------------------------------------------------------------------------------------------- */
/* T05: signing                                                                                  */
/* --------------------------------------------------------------------------------------------- */
#define UT_IFACE_PURE (0u)      /* Message and context string (the vector headers' values) */
#define UT_IFACE_MU (1u)        /* mu given */
#define UT_IFACE_INTERNAL (2u)  /* The formatted message M' given */

static uint8_t _utSig2[SSF_MLDSA_MAX_SIG_SIZE + 1u];
static uint32_t _utSignWay;     /* Chooses the public entry a vector case signs through */

static bool _UTAllZero(const uint8_t *b, size_t n)
{
    size_t i;

    for (i = 0; i < n; i++)
    {
        if (b[i] != 0u) return false;
    }
    return true;
}

/* Checks that a signing call refuses, leaves a zero signature and writes no further. */
#define UT_REFUSED(call) do { \
    memset(_utSig, 0xA5, sizeof(_utSig)); \
    SSF_ASSERT((call) == false); \
    SSF_ASSERT(_UTAllZero(_utSig, set->sigSize) && (_utSig[set->sigSize] == 0xA5u)); \
} while (0)

/* Checks that a signing call into buffer b succeeds and writes no further. */
#define UT_SIGNED(b, call) do { \
    memset((b), 0xA5, sizeof(b)); \
    SSF_ASSERT((call) == true); \
    SSF_ASSERT((b)[set->sigSize] == 0xA5u); \
} while (0)

/* Signs one vector with its rnd through the Sign_internal seam, and a deterministic vector    */
/* also through one public entry, taken in turn from case to case: SignMuDeterministic,       */
/* SignDeterministic, SignBegin / Update / SignEndDeterministic (not the vectors that take    */
/* more than 8 attempts: they are there for the loop, and the entries add nothing to it).     */
/* muOpt, if given with a message, must be what MuEnd computes. With pkOpt the signature is   */
/* also verified.                                                                             */
static void _UTSignCase(const _UTSet_t *set, const uint8_t *sk, const uint8_t *pkOpt,
                        uint8_t iface, const uint8_t *msg, size_t msgLen, const uint8_t *ctx,
                        size_t ctxLen, const uint8_t *muOpt, const uint8_t *rndOpt,
                        const uint8_t *sigHash)
{
    const SSFMLDSAParam_t p = set->p;
    SSFMLDSAContext_t context;
    SSFSHA3Context_t shake;
    uint8_t mu[SSF_MLDSA_MU_SIZE];
    uint8_t rnd[32];
    uint8_t hash[32];

    if (iface == UT_IFACE_PURE)
    {
        SSFMLDSASignBegin(&context, p, sk, set->skSize, ctx, ctxLen);
        SSFMLDSAUpdate(&context, msg, msgLen);
        SSFMLDSAMuEnd(&context, mu);
        SSF_ASSERT((muOpt == NULL) || (memcmp(mu, muOpt, sizeof(mu)) == 0));
    }
    else if (iface == UT_IFACE_INTERNAL)
    {
        /* mu = H(tr || M', 64) */
        SSFSHAKE256Begin(&shake);
        SSFSHAKEAbsorb(&shake, &sk[64], 64);
        SSFSHAKEAbsorb(&shake, msg, msgLen);
        SSFSHAKESqueeze(&shake, mu, sizeof(mu));
        SSFSHAKEDeInit(&shake);
    }
    else
    {
        memcpy(mu, muOpt, sizeof(mu));
    }

    memset(rnd, 0, sizeof(rnd));
    if (rndOpt != NULL) memcpy(rnd, rndOpt, sizeof(rnd));
    UT_SIGNED(_utSig, _SSFMLDSAUTSignMuRnd(p, sk, set->skSize, mu, rnd, _utSig, set->sigSize));
    SSFSHA256(_utSig, (uint32_t)set->sigSize, hash, sizeof(hash));
    SSF_ASSERT(memcmp(hash, sigHash, sizeof(hash)) == 0);

    if ((rndOpt == NULL) && (_ssfmldsaUTAttempts <= 8u))
    {
        /* One public entry per case, in turn; a case with mu alone has only the first */
        const uint32_t way = (iface == UT_IFACE_PURE) ? (_utSignWay++ % 3u) : 0u;

        if (way == 0u)
        {
            UT_SIGNED(_utSig2, SSFMLDSASignMuDeterministic(p, sk, set->skSize, mu, _utSig2,
                                                           set->sigSize));
        }
        else if (way == 1u)
        {
            UT_SIGNED(_utSig2, SSFMLDSASignDeterministic(p, sk, set->skSize, msg, msgLen, ctx,
                                                         ctxLen, _utSig2, set->sigSize));
        }
        else
        {
            SSFMLDSASignBegin(&context, p, sk, set->skSize, ctx, ctxLen);
            SSFMLDSAUpdate(&context, msg, msgLen / 3u);
            SSFMLDSAUpdate(&context, &msg[msgLen / 3u], msgLen - (msgLen / 3u));
            UT_SIGNED(_utSig2, SSFMLDSASignEndDeterministic(&context, sk, set->skSize, _utSig2,
                                                            set->sigSize));
        }
        SSF_ASSERT(memcmp(_utSig, _utSig2, set->sigSize) == 0);
    }
    if (pkOpt != NULL)
    {
        if (iface == UT_IFACE_PURE)
        {
            SSF_ASSERT(SSFMLDSAVerify(p, pkOpt, set->pkSize, msg, msgLen, ctx, ctxLen, _utSig,
                                      set->sigSize) == true);
        }
        else
        {
            SSF_ASSERT(SSFMLDSAVerifyMu(p, pkOpt, set->pkSize, mu, _utSig, set->sigSize) ==
                       true);
        }
    }
}

/* Every signing entry refuses secret key sk of skLen bytes, leaving a zero signature. */
static void _UTSignRefused(const _UTSet_t *set, const uint8_t *sk, size_t skLen)
{
    static const uint8_t mu[SSF_MLDSA_MU_SIZE] = { 1u, 2u, 3u };
    const SSFMLDSAParam_t p = set->p;
    SSFMLDSAContext_t context;

    UT_REFUSED(SSFMLDSASign(p, sk, skLen, mu, 5, NULL, 0, _utSig, set->sigSize));
    UT_REFUSED(SSFMLDSASignDeterministic(p, sk, skLen, mu, 5, mu, 3, _utSig, set->sigSize));
    UT_REFUSED(SSFMLDSASignMu(p, sk, skLen, mu, _utSig, set->sigSize));
    UT_REFUSED(SSFMLDSASignMuDeterministic(p, sk, skLen, mu, _utSig, set->sigSize));
    SSFMLDSASignBegin(&context, p, sk, skLen, NULL, 0);
    SSFMLDSAUpdate(&context, mu, 5);
    UT_REFUSED(SSFMLDSASignEnd(&context, sk, skLen, _utSig, set->sigSize));
    SSFMLDSASignBegin(&context, p, sk, skLen, mu, 3);
    UT_REFUSED(SSFMLDSASignEndDeterministic(&context, sk, skLen, _utSig, set->sigSize));
}

#if SSF_MLDSA_UT_ACVP == 1
/* E1: ACVP sigGen, every test, the keys expanded from their seeds. */
static void _UTACVPSigGen(const _UTSet_t *set)
{
    uint32_t i;

    for (i = 0; i < set->acvpSigGenCount; i++)
    {
        const SSFMLDSAACVPSigGen_t *t = &set->acvpSigGen[i];

        SSFMLDSAExpandKey(set->p, t->seed, _utPk, set->pkSize, _utSk, set->skSize);
        _UTSignCase(set, _utSk, _utPk, t->iface, t->msg, t->msgLen, t->ctx, t->ctxLen,
                    (t->iface == UT_IFACE_MU) ? t->msg : NULL, t->rnd, t->sigHash);
    }
}
#endif /* SSF_MLDSA_UT_ACVP */

#if SSF_MLDSA_UT_WYCHEPROOF == 1
/* The contract check of one over-long context string, in its own function so setjmp does not */
/* clobber the caller's locals.                                                                */
static void _UTSignContextTooLong(const _UTSet_t *set, const uint8_t *sk,
                                  const SSFMLDSAWycheproofSign_t *t)
{
    SSFMLDSAContext_t context;

    UT_REFUSED(SSFMLDSASignDeterministic(set->p, sk, set->skSize, t->msg, t->msgLen, t->ctx,
                                         t->ctxLen, _utSig, set->sigSize));
    UT_REFUSED(SSFMLDSASign(set->p, sk, set->skSize, t->msg, t->msgLen, t->ctx, t->ctxLen,
                            _utSig, set->sigSize));
    /* Is the key a seed? */
    if (t->seeded)
    {
        /* Yes */
        UT_REFUSED(SSFMLDSASignFromSeed(set->p, t->key, t->msg, t->msgLen, t->ctx, t->ctxLen,
                                        _utSig, set->sigSize));
    }
    SSFMLDSASignBegin(&context, set->p, sk, set->skSize, t->ctx, t->ctxLen);
    SSFMLDSAUpdate(&context, t->msg, t->msgLen);
    UT_REFUSED(SSFMLDSASignEnd(&context, sk, set->skSize, _utSig, set->sigSize));
}

/* E2: Wycheproof sign, the seed and expanded-key files; E5: its tests reach each rejection   */
/* of the signing loop.                                                                       */
static void _UTWycheproofSign(const _UTSet_t *set)
{
    uint32_t tooLong = 0;
    uint32_t refused = 0;
    uint32_t i;

    memset(_ssfmldsaUTRejects, 0, sizeof(_ssfmldsaUTRejects));
    for (i = 0; i < set->wySignCount; i++)
    {
        const SSFMLDSAWycheproofSign_t *t = &set->wySign[i];
        const uint8_t *sk = t->key;
        const uint8_t *pk = NULL;

        if (t->seeded)
        {
            SSF_ASSERT(t->keyLen == SSF_MLDSA_SEED_SIZE);
            SSFMLDSAExpandKey(set->p, t->key, _utPk, set->pkSize, _utSk, set->skSize);
            sk = _utSk;
            pk = _utPk;
        }
        if (t->valid == false)
        {
            if (t->ctxLen > SSF_MLDSA_CTX_MAX_SIZE)
            {
                /* Refused (FIPS 204 Algorithm 2 line 1) */
                SSF_ASSERT(t->seeded || (t->keyLen == set->skSize));
                _UTSignContextTooLong(set, sk, t);
                tooLong++;
            }
            else
            {
                /* A secret key of the wrong length, or with s1 or s2 out of range */
                SSF_ASSERT(t->seeded == false);
                SSF_ASSERT(SSFMLDSACheckSecretKey(set->p, t->key, t->keyLen) == false);
                _UTSignRefused(set, t->key, t->keyLen);
                refused++;
            }
            continue;
        }
        SSF_ASSERT(t->seeded || (t->keyLen == set->skSize));
        SSF_ASSERT(SSFMLDSACheckSecretKey(set->p, sk, set->skSize) == true);
        _UTSignCase(set, sk, pk, (uint8_t)((t->msg != NULL) ? UT_IFACE_PURE : UT_IFACE_MU),
                    t->msg, t->msgLen, t->ctx, t->ctxLen, t->mu, t->rnd, t->sigHash);
    }
    SSF_ASSERT((tooLong == 2u) && (refused == 4u));

    /* E5: each rejection of the signing loop was taken: ||z||, ||r0||, more than omega    */
    /* hints, and ||c t0||, which only ML-DSA-44 can reach: its bound gamma2 is 95232,     */
    /* and ||c t0|| is at most tau 2^12 = 159744 there but 200704 and 245760, both below   */
    /* gamma2 = 261888, in ML-DSA-65 and ML-DSA-87                                         */
    SSF_ASSERT((_ssfmldsaUTRejects[0] != 0u) && (_ssfmldsaUTRejects[1] != 0u) &&
               (_ssfmldsaUTRejects[3] != 0u));
    SSF_ASSERT((_ssfmldsaUTRejects[2] != 0u) == (set->n == 44u));
}
#endif /* SSF_MLDSA_UT_WYCHEPROOF */

/* E3: the C2SP CCTV accumulated test: seeds read from one SHAKE128, each public key and the  */
/* deterministic signature of the empty message written to another, one result compared.      */
static void _UTCCTVAccumulated(const _UTSet_t *set)
{
    static const struct
    {
        uint32_t n;
        uint32_t iterations;
        const char *result;
    } want[] =
    {
        { 44u, 100u, "d51148e1f9f4fa1a723a6cf42e25f2a99eb5c1b378b3d2dbbd561b1203beeae4" },
        { 44u, 10000u, "e7fd21f6a59bcba60d65adc44404bb29a7c00e5d8d3ec06a732c00a306a7d143" },
        { 65u, 100u, "8358a1843220194417cadbc2651295cd8fc65125b5a5c1a239a16dc8b57ca199" },
        { 65u, 10000u, "5ff5e196f0b830c3b10a9eb5358e7c98a3a20136cb677f3ae3b90175c3ace329" },
        { 87u, 100u, "8c3ad714777622b8f21ce31bb35f71394f23bc0fcf3c78ace5d608990f3b061b" },
        { 87u, 10000u, "80a8cf39317f7d0be0e24972c51ac152bd2a3e09bc0c32ce29dd82c4e7385e60" },
    };
    SSFSHA3Context_t source;
    SSFSHA3Context_t acc;
    uint8_t seed[SSF_MLDSA_SEED_SIZE];
    uint8_t out[32];
    char hex[65];
    uint32_t i;
    uint32_t row;

    for (row = 0; row < (sizeof(want) / sizeof(want[0])); row++)
    {
        if ((want[row].n == set->n) && (want[row].iterations == SSF_MLDSA_UT_CCTV_ITERATIONS))
        {
            break;
        }
    }
    SSF_ASSERT(row < (sizeof(want) / sizeof(want[0])));

    SSFSHAKE128Begin(&source);
    SSFSHAKE128Begin(&acc);
    for (i = 0; i < SSF_MLDSA_UT_CCTV_ITERATIONS; i++)
    {
        SSFSHAKESqueeze(&source, seed, sizeof(seed));
        SSFMLDSAExpandKey(set->p, seed, _utPk, set->pkSize, _utSk, set->skSize);
        SSFSHAKEAbsorb(&acc, _utPk, set->pkSize);
        SSF_ASSERT(SSFMLDSASignDeterministic(set->p, _utSk, set->skSize, NULL, 0, NULL, 0,
                                             _utSig, set->sigSize) == true);
        SSFSHAKEAbsorb(&acc, _utSig, set->sigSize);
        SSF_ASSERT(SSFMLDSAVerify(set->p, _utPk, set->pkSize, NULL, 0, NULL, 0, _utSig,
                                  set->sigSize) == true);
    }
    SSFSHAKESqueeze(&acc, out, sizeof(out));
    SSFSHAKEDeInit(&source);
    SSFSHAKEDeInit(&acc);
    for (i = 0; i < sizeof(out); i++) snprintf(&hex[2u * i], 3, "%02x", (unsigned)out[i]);
    SSF_ASSERT(strcmp(hex, want[row].result) == 0);
}

/* E5..E8: hedged signing, entropy failure, the attempt limit, the stream's key check, keys   */
/* out of range, and the wipes on each way out.                                               */
static void _UTSign(const _UTSet_t *set)
{
    static const uint8_t ctx[4] = { 0x63u, 0x74u, 0x78u, 0x00u };
    const SSFMLDSAParam_t p = set->p;
    const size_t t0Off = 128u + (32u * (size_t)((set->eta == 2u) ? 3u : 4u) *
                                 ((size_t)set->l + set->k));
    const size_t wBytes = (size_t)UT_SIGN_K * UT_N * sizeof(int32_t);
    SSFMLDSAContext_t context;
    uint8_t seed[SSF_MLDSA_SEED_SIZE];
    uint8_t seed2[SSF_MLDSA_SEED_SIZE];
    uint8_t msg[200];
    uint8_t mu[SSF_MLDSA_MU_SIZE];
    uint32_t attempts;
    uint32_t i;

    _UTRandBytes(seed, sizeof(seed));
    _UTRandBytes(seed2, sizeof(seed2));
    _UTRandBytes(msg, sizeof(msg));
    SSFMLDSAExpandKey(p, seed, _utPk, set->pkSize, _utSk, set->skSize);
    SSF_ASSERT(_ssfmldsaUTAttemptLimit == 814u);

    /* E6: hedged signatures of one message differ and verify, by every hedged entry */
    UT_SIGNED(_utSig, SSFMLDSASign(p, _utSk, set->skSize, msg, sizeof(msg), ctx, sizeof(ctx),
                                   _utSig, set->sigSize));
    UT_SIGNED(_utSig2, SSFMLDSASign(p, _utSk, set->skSize, msg, sizeof(msg), ctx, sizeof(ctx),
                                    _utSig2, set->sigSize));
    SSF_ASSERT(memcmp(_utSig, _utSig2, set->sigSize) != 0);
    SSF_ASSERT(SSFMLDSAVerify(p, _utPk, set->pkSize, msg, sizeof(msg), ctx, sizeof(ctx), _utSig,
                              set->sigSize) == true);
    SSF_ASSERT(SSFMLDSAVerify(p, _utPk, set->pkSize, msg, sizeof(msg), ctx, sizeof(ctx),
                              _utSig2, set->sigSize) == true);
    SSF_ASSERT(SSFMLDSAVerify(p, _utPk, set->pkSize, msg, sizeof(msg), NULL, 0, _utSig,
                              set->sigSize) == false);

    SSFMLDSASignBegin(&context, p, _utSk, set->skSize, ctx, sizeof(ctx));
    SSFMLDSAUpdate(&context, msg, sizeof(msg));
    SSFMLDSAMuEnd(&context, mu);
    SSF_ASSERT(_UTAllZero((const uint8_t *)&context, sizeof(context)));
    UT_SIGNED(_utSig, SSFMLDSASignMu(p, _utSk, set->skSize, mu, _utSig, set->sigSize));
    SSF_ASSERT(memcmp(_utSig, _utSig2, set->sigSize) != 0);
    SSF_ASSERT(SSFMLDSAVerify(p, _utPk, set->pkSize, msg, sizeof(msg), ctx, sizeof(ctx), _utSig,
                              set->sigSize) == true);

    SSFMLDSASignBegin(&context, p, _utSk, set->skSize, ctx, sizeof(ctx));
    SSFMLDSAUpdate(&context, msg, sizeof(msg));
    UT_SIGNED(_utSig2, SSFMLDSASignEnd(&context, _utSk, set->skSize, _utSig2, set->sigSize));
    SSF_ASSERT(_UTAllZero((const uint8_t *)&context, sizeof(context)));
    SSF_ASSERT(memcmp(_utSig, _utSig2, set->sigSize) != 0);
    SSF_ASSERT(SSFMLDSAVerify(p, _utPk, set->pkSize, msg, sizeof(msg), ctx, sizeof(ctx),
                              _utSig2, set->sigSize) == true);

    UT_SIGNED(_utSig, SSFMLDSASignFromSeed(p, seed, msg, sizeof(msg), ctx, sizeof(ctx), _utSig,
                                           set->sigSize));
    SSF_ASSERT(memcmp(_utSig, _utSig2, set->sigSize) != 0);
    SSF_ASSERT(SSFMLDSAVerify(p, _utPk, set->pkSize, msg, sizeof(msg), ctx, sizeof(ctx), _utSig,
                              set->sigSize) == true);
    UT_SIGNED(_utSig, SSFMLDSASignFromSeed(p, seed, NULL, 0, NULL, 0, _utSig, set->sigSize));
    SSF_ASSERT(SSFMLDSAVerify(p, _utPk, set->pkSize, NULL, 0, NULL, 0, _utSig, set->sigSize) ==
               true);

    /* E6: without entropy the hedged entries refuse; the deterministic ones do not need it */
    _ssfmldsaUTEntropyFail = true;
    UT_REFUSED(SSFMLDSASign(p, _utSk, set->skSize, msg, sizeof(msg), ctx, sizeof(ctx), _utSig,
                            set->sigSize));
    UT_REFUSED(SSFMLDSASignMu(p, _utSk, set->skSize, mu, _utSig, set->sigSize));
    UT_REFUSED(SSFMLDSASignFromSeed(p, seed, msg, sizeof(msg), ctx, sizeof(ctx), _utSig,
                                    set->sigSize));
    SSFMLDSASignBegin(&context, p, _utSk, set->skSize, ctx, sizeof(ctx));
    UT_REFUSED(SSFMLDSASignEnd(&context, _utSk, set->skSize, _utSig, set->sigSize));
    SSF_ASSERT(_UTAllZero((const uint8_t *)&context, sizeof(context)));
    UT_SIGNED(_utSig, SSFMLDSASignDeterministic(p, _utSk, set->skSize, msg, sizeof(msg), ctx,
                                                sizeof(ctx), _utSig, set->sigSize));
    UT_SIGNED(_utSig2, SSFMLDSASignMuDeterministic(p, _utSk, set->skSize, mu, _utSig2,
                                                   set->sigSize));
    SSF_ASSERT(memcmp(_utSig, _utSig2, set->sigSize) == 0);
    SSFMLDSASignBegin(&context, p, _utSk, set->skSize, ctx, sizeof(ctx));
    SSFMLDSAUpdate(&context, msg, sizeof(msg));
    UT_SIGNED(_utSig2, SSFMLDSASignEndDeterministic(&context, _utSk, set->skSize, _utSig2,
                                                    set->sigSize));
    SSF_ASSERT(memcmp(_utSig, _utSig2, set->sigSize) == 0);
    _ssfmldsaUTEntropyFail = false;

    /* E5: a signature needing n attempts is refused at a limit of n - 1 and made at n */
    for (i = 0; ; i++)
    {
        msg[0] = (uint8_t)i;
        UT_SIGNED(_utSig2, SSFMLDSASignDeterministic(p, _utSk, set->skSize, msg, sizeof(msg),
                                                     NULL, 0, _utSig2, set->sigSize));
        if (_ssfmldsaUTAttempts >= 3u) break;
        SSF_ASSERT(i < 255u);
    }
    attempts = _ssfmldsaUTAttempts;
    _ssfmldsaUTAttemptLimit = attempts - 1u;
    UT_REFUSED(SSFMLDSASignDeterministic(p, _utSk, set->skSize, msg, sizeof(msg), NULL, 0,
                                         _utSig, set->sigSize));
    SSF_ASSERT(_ssfmldsaUTAttempts == (attempts - 1u));
    _ssfmldsaUTAttemptLimit = attempts;
    UT_SIGNED(_utSig, SSFMLDSASignDeterministic(p, _utSk, set->skSize, msg, sizeof(msg), NULL,
                                                0, _utSig, set->sigSize));
    SSF_ASSERT(_ssfmldsaUTAttempts == attempts);
    SSF_ASSERT(memcmp(_utSig, _utSig2, set->sigSize) == 0);

    /* E7: the workspaces are wiped on each way out: w, two polynomials, rho'', the packed  */
    /* w1, rnd and mu; the limit reached, a signature made, a key refused, no entropy       */
    _ssfmldsaScrubTestHook = _UTScrubHook;
    _ssfmldsaUTAttemptLimit = attempts - 1u;
    _UTScrubReset();
    UT_REFUSED(SSFMLDSASignDeterministic(p, _utSk, set->skSize, msg, sizeof(msg), NULL, 0,
                                         _utSig, set->sigSize));
    SSF_ASSERT((_UTScrubbed(wBytes) == 1u) && (_UTScrubbed(1024u) == 2u) &&
               (_UTScrubbed(192u) == 1u) && (_UTScrubbed(32u) == 1u));
    /* 64 bytes: rho'', mu, and the mask sampler's group, twice per polynomial and attempt */
    SSF_ASSERT(_UTScrubbed(64u) == (2u + (2u * set->l * (attempts - 1u))));
    _ssfmldsaUTAttemptLimit = 814u;
    _UTScrubReset();
    UT_SIGNED(_utSig, SSFMLDSASignDeterministic(p, _utSk, set->skSize, msg, sizeof(msg), NULL,
                                                0, _utSig, set->sigSize));
    SSF_ASSERT((_UTScrubbed(wBytes) == 1u) && (_UTScrubbed(1024u) == 2u) &&
               (_UTScrubbed(192u) == 1u) && (_UTScrubbed(32u) == 1u));
    memcpy(_utSk2, _utSk, set->skSize);
    _utSk2[128] |= 0x0Fu;
    _UTScrubReset();
    UT_REFUSED(SSFMLDSASignDeterministic(p, _utSk2, set->skSize, msg, sizeof(msg), NULL, 0,
                                         _utSig, set->sigSize));
    SSF_ASSERT((_UTScrubbed(wBytes) == 1u) && (_UTScrubbed(1024u) == 2u) &&
               (_UTScrubbed(192u) == 1u) && (_UTScrubbed(32u) == 1u) &&
               (_UTScrubbed(64u) == 2u));
    _UTScrubReset();
    UT_SIGNED(_utSig, SSFMLDSASignFromSeed(p, seed, msg, sizeof(msg), NULL, 0, _utSig,
                                           set->sigSize));
    SSF_ASSERT((_UTScrubbed(wBytes) == 1u) && (_UTScrubbed(1024u) == 4u) &&
               (_UTScrubbed(SSF_MLDSA_MAX_SK_SIZE) == 1u));
    _ssfmldsaUTEntropyFail = true;
    _UTScrubReset();
    UT_REFUSED(SSFMLDSASign(p, _utSk, set->skSize, msg, sizeof(msg), NULL, 0, _utSig,
                            set->sigSize));
    SSF_ASSERT((_UTScrubbed(wBytes) == 0u) && (_UTScrubbed(32u) == 1u) &&
               (_UTScrubbed(64u) == 1u));
    SSFMLDSASignBegin(&context, p, _utSk, set->skSize, NULL, 0);
    _UTScrubReset();
    UT_REFUSED(SSFMLDSASignEnd(&context, _utSk, set->skSize, _utSig, set->sigSize));
    SSF_ASSERT((_UTScrubbed(wBytes) == 0u) && (_UTScrubbed(32u) == 1u) &&
               (_UTScrubbed(64u) == 1u));
    _ssfmldsaUTEntropyFail = false;
    _ssfmldsaScrubTestHook = NULL;

    /* A secret key with the first s1 or the last s2 coefficient out of range is refused */
    _UTSignRefused(set, _utSk2, set->skSize);
    memcpy(_utSk2, _utSk, set->skSize);
    _utSk2[t0Off - 1u] |= 0xF0u;
    _UTSignRefused(set, _utSk2, set->skSize);

    /* E8: SignEnd refuses a key that is not the one given at Begin, or of another length */
    memcpy(_utSk2, _utSk, set->skSize);
    _utSk2[64u + 63u] ^= 0x01u;
    SSFMLDSASignBegin(&context, p, _utSk, set->skSize, NULL, 0);
    SSFMLDSAUpdate(&context, msg, sizeof(msg));
    UT_REFUSED(SSFMLDSASignEndDeterministic(&context, _utSk2, set->skSize, _utSig,
                                            set->sigSize));
    SSF_ASSERT(_UTAllZero((const uint8_t *)&context, sizeof(context)));
    SSFMLDSASignBegin(&context, p, _utSk, set->skSize - 1u, NULL, 0);
    UT_REFUSED(SSFMLDSASignEndDeterministic(&context, _utSk, set->skSize, _utSig,
                                            set->sigSize));
    SSFMLDSASignBegin(&context, p, _utSk, set->skSize, NULL, 0);
    UT_REFUSED(SSFMLDSASignEndDeterministic(&context, _utSk, set->skSize - 1u, _utSig,
                                            set->sigSize));
    /* A wrong length at Begin is remembered: a key whose tr field is zero, which is what */
    /* the context then holds, is refused too                                             */
    memcpy(_utSk2, _utSk, set->skSize);
    memset(&_utSk2[64], 0, 64u);
    SSFMLDSASignBegin(&context, p, _utSk2, set->skSize - 1u, NULL, 0);
    UT_REFUSED(SSFMLDSASignEndDeterministic(&context, _utSk2, set->skSize, _utSig,
                                            set->sigSize));

    /* Verification wipes its three polynomials and mu on each path past the length check */
    UT_SIGNED(_utSig, SSFMLDSASignDeterministic(p, _utSk, set->skSize, msg, sizeof(msg), NULL,
                                                0, _utSig, set->sigSize));
    _ssfmldsaScrubTestHook = _UTScrubHook;
    _UTScrubReset();
    SSF_ASSERT(SSFMLDSAVerify(p, _utPk, set->pkSize, msg, sizeof(msg), NULL, 0, _utSig,
                              set->sigSize));
    SSF_ASSERT((_UTScrubbed(1024u) == 3u) && (_UTScrubbed(64u) == 1u));
    _utSig[set->sigSize - 1u] ^= 0x80u;     /* Malformed hint: refused before the rows */
    _UTScrubReset();
    SSF_ASSERT(!SSFMLDSAVerify(p, _utPk, set->pkSize, msg, sizeof(msg), NULL, 0, _utSig,
                               set->sigSize));
    SSF_ASSERT((_UTScrubbed(1024u) == 3u) && (_UTScrubbed(64u) == 1u));
    _utSig[set->sigSize - 1u] ^= 0x80u;
    SSFMLDSAVerifyBegin(&context, p, _utPk, set->pkSize, NULL, 0);
    SSFMLDSAUpdate(&context, msg, sizeof(msg));
    _UTScrubReset();
    SSF_ASSERT(SSFMLDSAVerifyEnd(&context, _utPk, set->pkSize, _utSig, set->sigSize));
    SSF_ASSERT((_UTScrubbed(1024u) == 3u) && (_UTScrubbed(64u) == 2u));
    _ssfmldsaScrubTestHook = NULL;
    SSFMLDSASignBegin(&context, p, _utSk, set->skSize, NULL, 0);
    UT_REFUSED(SSFMLDSASignEndDeterministic(&context, _utSk, set->skSize + 1u, _utSig,
                                            set->sigSize));

    /* VerifyEnd refuses a key that is not the one given at Begin, even with a signature  */
    /* that key made over the mu of the first key (it verifies as such through VerifyMu)  */
    SSFMLDSAExpandKey(p, seed2, _utPk2, set->pkSize, _utSk2, set->skSize);
    SSFMLDSAVerifyBegin(&context, p, _utPk, set->pkSize, ctx, sizeof(ctx));
    SSFMLDSAUpdate(&context, msg, sizeof(msg));
    SSFMLDSAMuEnd(&context, mu);
    UT_SIGNED(_utSig, SSFMLDSASignMuDeterministic(p, _utSk2, set->skSize, mu, _utSig,
                                                  set->sigSize));
    SSF_ASSERT(SSFMLDSAVerifyMu(p, _utPk2, set->pkSize, mu, _utSig, set->sigSize) == true);
    SSFMLDSAVerifyBegin(&context, p, _utPk, set->pkSize, ctx, sizeof(ctx));
    SSFMLDSAUpdate(&context, msg, sizeof(msg));
    SSF_ASSERT(SSFMLDSAVerifyEnd(&context, _utPk2, set->pkSize, _utSig, set->sigSize) == false);

    /* A signature is for one set only */
    for (i = 0; i < UT_SET_COUNT; i++)
    {
        const size_t other = _utSets[i].sigSize;

        if (_utSets[i].p == p) continue;
        memset(_utSig, 0xA5, sizeof(_utSig));
        SSF_ASSERT(SSFMLDSASignDeterministic(_utSets[i].p, _utSk, set->skSize, msg, sizeof(msg),
                                             NULL, 0, _utSig, other) == false);
        SSF_ASSERT(_UTAllZero(_utSig, other) && (_utSig[other] == 0xA5u));
    }
}

#if SSF_MLDSA_OSSL_VERIFY == 1
/* E4: OpenSSL's deterministic signature is ours byte for byte, each verifies the other's     */
/* hedged signature, and OpenSSL refuses ours once changed.                                   */
static void _UTOpenSSLSign(const _UTSet_t *set)
{
    char name[16];
    EVP_SIGNATURE *alg;
    uint32_t n;

    snprintf(name, sizeof(name), "ML-DSA-%u", (unsigned)set->n);
    alg = EVP_SIGNATURE_fetch(NULL, name, NULL);
    SSF_ASSERT(alg != NULL);
    for (n = 0; n < 100u; n++)
    {
        uint8_t seed[SSF_MLDSA_SEED_SIZE];
        uint8_t msg[300];
        uint8_t ctx[255];
        const size_t msgLen = (n == 0u) ? 0u : (_UTRand() % (sizeof(msg) + 1u));
        const size_t ctxLen = ((n % 4u) == 0u) ? 0u :
                              (((n % 4u) == 1u) ? 255u : (_UTRand() % 256u));
        size_t len;
        int det;
        EVP_PKEY_CTX *kctx;
        EVP_PKEY_CTX *sctx;
        EVP_PKEY *pkey = NULL;
        OSSL_PARAM params[3];

        _UTRandBytes(seed, sizeof(seed));
        _UTRandBytes(msg, sizeof(msg));
        _UTRandBytes(ctx, sizeof(ctx));
        SSFMLDSAExpandKey(set->p, seed, _utPk, set->pkSize, _utSk, set->skSize);
        kctx = EVP_PKEY_CTX_new_from_name(NULL, name, NULL);
        SSF_ASSERT((kctx != NULL) && (EVP_PKEY_fromdata_init(kctx) == 1));
        params[0] = OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_ML_DSA_SEED, seed,
                                                      sizeof(seed));
        params[1] = OSSL_PARAM_construct_end();
        SSF_ASSERT(EVP_PKEY_fromdata(kctx, &pkey, EVP_PKEY_KEYPAIR, params) == 1);
        EVP_PKEY_CTX_free(kctx);

        params[0] = OSSL_PARAM_construct_octet_string(OSSL_SIGNATURE_PARAM_CONTEXT_STRING, ctx,
                                                      ctxLen);
        params[1] = OSSL_PARAM_construct_int(OSSL_SIGNATURE_PARAM_DETERMINISTIC, &det);
        params[2] = OSSL_PARAM_construct_end();

        /* Deterministic: the same bytes */
        det = 1;
        sctx = EVP_PKEY_CTX_new_from_pkey(NULL, pkey, NULL);
        SSF_ASSERT((sctx != NULL) && (EVP_PKEY_sign_message_init(sctx, alg, params) == 1));
        len = set->sigSize;
        SSF_ASSERT(EVP_PKEY_sign(sctx, _utSig2, &len, msg, msgLen) == 1);
        EVP_PKEY_CTX_free(sctx);
        SSF_ASSERT(len == set->sigSize);
        SSF_ASSERT(SSFMLDSASignDeterministic(set->p, _utSk, set->skSize, msg, msgLen, ctx,
                                             ctxLen, _utSig, set->sigSize) == true);
        SSF_ASSERT(memcmp(_utSig, _utSig2, set->sigSize) == 0);

        /* OpenSSL's hedged signature verifies here */
        det = 0;
        sctx = EVP_PKEY_CTX_new_from_pkey(NULL, pkey, NULL);
        SSF_ASSERT((sctx != NULL) && (EVP_PKEY_sign_message_init(sctx, alg, params) == 1));
        len = set->sigSize;
        SSF_ASSERT(EVP_PKEY_sign(sctx, _utSig2, &len, msg, msgLen) == 1);
        EVP_PKEY_CTX_free(sctx);
        SSF_ASSERT(memcmp(_utSig, _utSig2, set->sigSize) != 0);
        SSF_ASSERT(SSFMLDSAVerify(set->p, _utPk, set->pkSize, msg, msgLen, ctx, ctxLen, _utSig2,
                                  set->sigSize) == true);

        /* Our hedged signature verifies there, and not once changed */
        SSF_ASSERT(SSFMLDSASign(set->p, _utSk, set->skSize, msg, msgLen, ctx, ctxLen, _utSig,
                                set->sigSize) == true);
        sctx = EVP_PKEY_CTX_new_from_pkey(NULL, pkey, NULL);
        SSF_ASSERT((sctx != NULL) && (EVP_PKEY_verify_message_init(sctx, alg, params) == 1));
        SSF_ASSERT(EVP_PKEY_verify(sctx, _utSig, set->sigSize, msg, msgLen) == 1);
        EVP_PKEY_CTX_free(sctx);
        _utSig[_UTRand() % set->sigSize] ^= 0x10u;
        sctx = EVP_PKEY_CTX_new_from_pkey(NULL, pkey, NULL);
        SSF_ASSERT((sctx != NULL) && (EVP_PKEY_verify_message_init(sctx, alg, params) == 1));
        SSF_ASSERT(EVP_PKEY_verify(sctx, _utSig, set->sigSize, msg, msgLen) != 1);
        EVP_PKEY_CTX_free(sctx);
        EVP_PKEY_free(pkey);
    }
    EVP_SIGNATURE_free(alg);
}
#endif /* SSF_MLDSA_OSSL_VERIFY */

/* Contract checks of the signing functions, kept out of SSFMLDSAUnitTest so setjmp does not  */
/* clobber its locals.                                                                         */
static void _UTSignDBC(const _UTSet_t *set)
{
    static uint8_t seed[SSF_MLDSA_SEED_SIZE];
    static uint8_t mu[SSF_MLDSA_MU_SIZE];
    static SSFMLDSAContext_t context;
    const SSFMLDSAParam_t p = set->p;
    const size_t skLen = set->skSize;
    const size_t sigLen = set->sigSize;

    SSF_ASSERT_TEST(SSFMLDSASign(SSF_MLDSA_PARAM_MIN, _utSk, skLen, mu, 1, mu, 1, _utSig,
                                 sigLen));
    SSF_ASSERT_TEST(SSFMLDSASign(SSF_MLDSA_PARAM_MAX, _utSk, skLen, mu, 1, mu, 1, _utSig,
                                 sigLen));
    SSF_ASSERT_TEST(SSFMLDSASign(p, NULL, skLen, mu, 1, mu, 1, _utSig, sigLen));
    SSF_ASSERT_TEST(SSFMLDSASign(p, _utSk, skLen, NULL, 1, mu, 1, _utSig, sigLen));
    SSF_ASSERT_TEST(SSFMLDSASign(p, _utSk, skLen, mu, 1, NULL, 1, _utSig, sigLen));
    SSF_ASSERT_TEST(SSFMLDSASign(p, _utSk, skLen, mu, 1, mu, 1, NULL, sigLen));
    SSF_ASSERT_TEST(SSFMLDSASign(p, _utSk, skLen, mu, 1, mu, 1, _utSig, sigLen - 1u));
    SSF_ASSERT_TEST(SSFMLDSASignDeterministic(p, NULL, skLen, mu, 1, mu, 1, _utSig, sigLen));
    SSF_ASSERT_TEST(SSFMLDSASignDeterministic(p, _utSk, skLen, mu, 1, mu, 1, _utSig,
                                              sigLen - 1u));
    SSF_ASSERT_TEST(SSFMLDSASignFromSeed(SSF_MLDSA_PARAM_MAX, seed, mu, 1, mu, 1, _utSig,
                                         sigLen));
    SSF_ASSERT_TEST(SSFMLDSASignFromSeed(p, NULL, mu, 1, mu, 1, _utSig, sigLen));
    /* SignFromSeed checks every argument before it expands the key: nothing is wiped */
    _ssfmldsaScrubTestHook = _UTScrubHook;
    _UTScrubReset();
    SSF_ASSERT_TEST(SSFMLDSASignFromSeed(p, seed, NULL, 1, mu, 1, _utSig, sigLen));
    SSF_ASSERT_TEST(SSFMLDSASignFromSeed(p, seed, mu, 1, mu, 1, NULL, sigLen));
    SSF_ASSERT_TEST(SSFMLDSASignFromSeed(p, seed, mu, 1, mu, 1, _utSig, sigLen - 1u));
    SSF_ASSERT((_UTScrubbed(1024u) == 0u) && (_UTScrubbed(SSF_MLDSA_MAX_SK_SIZE) == 0u));
    _ssfmldsaScrubTestHook = NULL;
    SSF_ASSERT_TEST(SSFMLDSASignMu(SSF_MLDSA_PARAM_MIN, _utSk, skLen, mu, _utSig, sigLen));
    SSF_ASSERT_TEST(SSFMLDSASignMu(p, NULL, skLen, mu, _utSig, sigLen));
    SSF_ASSERT_TEST(SSFMLDSASignMu(p, _utSk, skLen, NULL, _utSig, sigLen));
    SSF_ASSERT_TEST(SSFMLDSASignMu(p, _utSk, skLen, mu, NULL, sigLen));
    SSF_ASSERT_TEST(SSFMLDSASignMu(p, _utSk, skLen, mu, _utSig, sigLen - 1u));
    SSF_ASSERT_TEST(SSFMLDSASignMuDeterministic(SSF_MLDSA_PARAM_MAX, _utSk, skLen, mu, _utSig,
                                                sigLen));
    SSF_ASSERT_TEST(SSFMLDSASignMuDeterministic(p, NULL, skLen, mu, _utSig, sigLen));
    SSF_ASSERT_TEST(SSFMLDSASignMuDeterministic(p, _utSk, skLen, NULL, _utSig, sigLen));
    SSF_ASSERT_TEST(SSFMLDSASignMuDeterministic(p, _utSk, skLen, mu, NULL, sigLen));
    SSF_ASSERT_TEST(SSFMLDSASignMuDeterministic(p, _utSk, skLen, mu, _utSig, sigLen - 1u));

    SSF_ASSERT_TEST(SSFMLDSASignBegin(NULL, p, _utSk, skLen, mu, 1));
    SSF_ASSERT_TEST(SSFMLDSASignBegin(&context, SSF_MLDSA_PARAM_MIN, _utSk, skLen, mu, 1));
    SSF_ASSERT_TEST(SSFMLDSASignBegin(&context, p, NULL, skLen, mu, 1));
    SSF_ASSERT_TEST(SSFMLDSASignBegin(&context, p, _utSk, skLen, NULL, 1));

    /* SignEnd: a context that is not begun, or begun for verifying, and bad arguments */
    memset(&context, 0, sizeof(context));
    SSF_ASSERT_TEST(SSFMLDSASignEnd(&context, _utSk, skLen, _utSig, sigLen));
    SSF_ASSERT_TEST(SSFMLDSASignEndDeterministic(&context, _utSk, skLen, _utSig, sigLen));
    SSFMLDSAVerifyBegin(&context, p, _utPk, set->pkSize, NULL, 0);
    SSF_ASSERT_TEST(SSFMLDSASignEnd(&context, _utSk, skLen, _utSig, sigLen));
    SSF_ASSERT_TEST(SSFMLDSASignEndDeterministic(&context, _utSk, skLen, _utSig, sigLen));
    SSFMLDSADeInit(&context);
    SSFMLDSASignBegin(&context, p, _utSk, skLen, NULL, 0);
    SSF_ASSERT_TEST(SSFMLDSASignEnd(NULL, _utSk, skLen, _utSig, sigLen));
    SSF_ASSERT_TEST(SSFMLDSASignEnd(&context, NULL, skLen, _utSig, sigLen));
    SSF_ASSERT_TEST(SSFMLDSASignEnd(&context, _utSk, skLen, NULL, sigLen));
    SSF_ASSERT_TEST(SSFMLDSASignEnd(&context, _utSk, skLen, _utSig, sigLen - 1u));
    SSF_ASSERT_TEST(SSFMLDSASignEndDeterministic(&context, _utSk, skLen, _utSig, sigLen - 1u));

    /* A context begun for signing does not end a verification */
    SSF_ASSERT_TEST(SSFMLDSAVerifyEnd(&context, _utPk, set->pkSize, _utSig, sigLen));
    SSFMLDSADeInit(&context);
#if SSF_MLDSA_CONFIG_ENABLE_44 != 1
    SSF_ASSERT_TEST(SSFMLDSASign(SSF_MLDSA_PARAM_44, _utSk, skLen, mu, 1, mu, 1, _utSig,
                                 sizeof(_utSig)));
    SSF_ASSERT_TEST(SSFMLDSASignBegin(&context, SSF_MLDSA_PARAM_44, _utSk, skLen, mu, 1));
#endif
#if SSF_MLDSA_CONFIG_ENABLE_65 != 1
    SSF_ASSERT_TEST(SSFMLDSASignMu(SSF_MLDSA_PARAM_65, _utSk, skLen, mu, _utSig,
                                   sizeof(_utSig)));
    SSF_ASSERT_TEST(SSFMLDSASignFromSeed(SSF_MLDSA_PARAM_65, seed, mu, 1, mu, 1, _utSig,
                                         sizeof(_utSig)));
#endif
#if SSF_MLDSA_CONFIG_ENABLE_87 != 1
    SSF_ASSERT_TEST(SSFMLDSASignDeterministic(SSF_MLDSA_PARAM_87, _utSk, skLen, mu, 1, mu, 1,
                                              _utSig, sizeof(_utSig)));
    SSF_ASSERT_TEST(SSFMLDSASignMuDeterministic(SSF_MLDSA_PARAM_87, _utSk, skLen, mu, _utSig,
                                                sizeof(_utSig)));
#endif
}
#endif /* SSF_MLDSA_CONFIG_ENABLE_SIGN */

/* --------------------------------------------------------------------------------------------- */
/* Performs unit test on ssfmldsa's external interface.                                          */
/* --------------------------------------------------------------------------------------------- */
void SSFMLDSAUnitTest(void)
{
    uint32_t i;

    /* ---- A1: constants ---- */
    _UTConstants();

    /* ---- A2: reductions ---- */
    _UTReductions();

    /* ---- A3: NTT, inverse NTT, products ---- */
    _UTTransforms();

    /* ---- A4: rounding, exhaustive, both gamma2 ---- */
    _UTPower2Round();
    _UTRounding(UT_GAMMA2_88);
    _UTRounding(UT_GAMMA2_32);

#if SSF_MLDSA_UT_CCTV_FIELD == 1
    /* ---- A5: C2SP CCTV exhaustive field vector ---- */
    _UTCCTVField();
#endif

    /* ---- B1: samplers ---- */
    _UTSamplers();

    /* ---- B2: encodings ---- */
    _UTEncodings();

    /* ---- B3: hint decoding ---- */
    _UTHints(80u, 4u);
    _UTHints(55u, 6u);
    _UTHints(75u, 8u);

    /* ---- C3: the norm test ---- */
    _UTNorm();

    for (i = 0; i < UT_SET_COUNT; i++)
    {
#if SSF_MLDSA_UT_ACVP == 1
        /* ---- C1, C4: ACVP sigVer; C3, C4: refusals and the context ---- */
        _UTACVPSigVer(&_utSets[i]);
        _UTVerifyRefusals(&_utSets[i]);
#endif
#if SSF_MLDSA_UT_WYCHEPROOF == 1
        /* ---- C2: Wycheproof verify ---- */
        _UTWycheproofVerify(&_utSets[i]);
#endif
    }

    /* ---- C5: contract checks ---- */
    _UTVerifyDBC(&_utSets[0]);

#if SSF_MLDSA_CONFIG_ENABLE_SIGN == 1
    for (i = 0; i < UT_SET_COUNT; i++)
    {
#if SSF_MLDSA_UT_ACVP == 1
        /* ---- D1: ACVP keyGen ---- */
        _UTACVPKeyGen(&_utSets[i]);
#endif
        /* ---- D2: KeyGen, ExpandKey, CheckSecretKey ---- */
        _UTKeyGen(&_utSets[i]);
#if SSF_MLDSA_OSSL_VERIFY == 1
        /* ---- D3: OpenSSL keys from the same seed ---- */
        _UTOpenSSLKeyGen(&_utSets[i]);
#endif
    }
    _UTKeyGenDBC(&_utSets[0]);

    for (i = 0; i < UT_SET_COUNT; i++)
    {
#if SSF_MLDSA_UT_ACVP == 1
        /* ---- E1: ACVP sigGen ---- */
        _UTACVPSigGen(&_utSets[i]);
#endif
#if SSF_MLDSA_UT_WYCHEPROOF == 1
        /* ---- E2, E5: Wycheproof sign ---- */
        _UTWycheproofSign(&_utSets[i]);
#endif
        /* ---- E3: C2SP CCTV accumulated ---- */
        _UTCCTVAccumulated(&_utSets[i]);
        /* ---- E5..E8: limits, hedging, wipes, the stream ---- */
        _UTSign(&_utSets[i]);
#if SSF_MLDSA_OSSL_VERIFY == 1
        /* ---- E4: OpenSSL both ways ---- */
        _UTOpenSSLSign(&_utSets[i]);
#endif
    }
    _UTSignDBC(&_utSets[0]);
#endif /* SSF_MLDSA_CONFIG_ENABLE_SIGN */
}

#else /* SSF_MLDSA_ENABLE */
void SSFMLDSAUnitTest(void)
{
}
#endif /* SSF_MLDSA_ENABLE */
#endif /* SSF_CONFIG_MLDSA_UNIT_TEST */
