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

#if SSF_CONFIG_MLDSA_UNIT_TEST == 1
#if SSF_MLDSA_ENABLE

/* 1 runs the C2SP CCTV exhaustive field-operation vector (A5, about 100 M lines hashed); */
/* 0 leaves it out.                                                                        */
#ifndef SSF_MLDSA_UT_CCTV_FIELD
#define SSF_MLDSA_UT_CCTV_FIELD (0u)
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
/* Performs unit test on ssfmldsa's external interface.                                          */
/* --------------------------------------------------------------------------------------------- */
void SSFMLDSAUnitTest(void)
{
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
}

#else /* SSF_MLDSA_ENABLE */
void SSFMLDSAUnitTest(void)
{
}
#endif /* SSF_MLDSA_ENABLE */
#endif /* SSF_CONFIG_MLDSA_UNIT_TEST */
