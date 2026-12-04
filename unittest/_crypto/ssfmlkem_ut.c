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

#if SSF_CONFIG_MLKEM_UNIT_TEST == 1
#if SSF_MLKEM_ENABLE

/* 1 runs the C2SP CCTV intermediate values (T6); 0 leaves them out (smaller test image). */
#ifndef SSF_MLKEM_UT_CCTV_INTERMEDIATE
#define SSF_MLKEM_UT_CCTV_INTERMEDIATE (1u)
#endif

#if SSF_MLKEM_UT_CCTV_INTERMEDIATE == 1
#include "cctv_mlkem_intermediate.h"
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
#endif /* SSF_MLKEM_UT_CCTV_INTERMEDIATE */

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
}

#else /* SSF_MLKEM_ENABLE */
void SSFMLKEMUnitTest(void)
{
}
#endif /* SSF_MLKEM_ENABLE */
#endif /* SSF_CONFIG_MLKEM_UNIT_TEST */
