/* --------------------------------------------------------------------------------------------- */
/* Small System Framework                                                                        */
/*                                                                                               */
/* ssfmlkem.c                                                                                    */
/* Provides ML-KEM interface: module-lattice key encapsulation (FIPS 203)                        */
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
#include <stddef.h>
#include "ssfport.h"
#include "ssfassert.h"
#include "ssfmlkem.h"

#if ((SSF_MLKEM_CONFIG_ENABLE_512 != 0u) && (SSF_MLKEM_CONFIG_ENABLE_512 != 1u)) || \
    ((SSF_MLKEM_CONFIG_ENABLE_768 != 0u) && (SSF_MLKEM_CONFIG_ENABLE_768 != 1u)) || \
    ((SSF_MLKEM_CONFIG_ENABLE_1024 != 0u) && (SSF_MLKEM_CONFIG_ENABLE_1024 != 1u))
#error SSF_MLKEM_CONFIG_ENABLE_512, _768 and _1024 must each be 0 or 1.
#endif

#if SSF_MLKEM_ENABLE
#if SSF_SHA3_CONFIG_ENABLE != 1
#error ssfmlkem requires SSF_SHA3_CONFIG_ENABLE to be 1 when any ML-KEM parameter set is enabled.
#endif

/* T01: the arithmetic has no public entry point yet (the API arrives in T03), so it is built  */
/* only with the unit test, which reaches it through the _SSFMLKEMUT* seams.                   */
#if SSF_CONFIG_MLKEM_UNIT_TEST == 1

/* --------------------------------------------------------------------------------------------- */
/* Local defines                                                                                 */
/* --------------------------------------------------------------------------------------------- */
#define SSF_MLKEM_HALF_Q (1664u)       /* floor(q / 2), the Compress rounding term */
#define SSF_MLKEM_DIVQ_MULT (40317u)   /* floor(2^27 / q), _SSFMLKEMDivQ */
#define SSF_MLKEM_INV128 (3303u)       /* 128^-1 mod q, the inverse NTT's final factor */

/* --------------------------------------------------------------------------------------------- */
/* Local variables                                                                               */
/* --------------------------------------------------------------------------------------------- */
/* zeta^BitRev7(i) mod q for i = 0..127, zeta = 17 (FIPS 203 4.3). Generated from the definition */
/* and checked against it by the unit test. Entries 64..127 also give the MultiplyNTTs gammas:   */
/* gamma_2i = zeta[64 + i], gamma_2i+1 = q - zeta[64 + i] (BitRev7(2i) = BitRev6(i),             */
/* BitRev7(64 + i) = 2 BitRev6(i) + 1, BitRev7(2i + 1) = 64 + BitRev6(i) and zeta^128 = -1).     */
static const uint16_t _SSFMLKEMZeta[128] =
{
    1u, 1729u, 2580u, 3289u, 2642u, 630u, 1897u, 848u, 1062u, 1919u, 193u, 797u,
    2786u, 3260u, 569u, 1746u, 296u, 2447u, 1339u, 1476u, 3046u, 56u, 2240u, 1333u,
    1426u, 2094u, 535u, 2882u, 2393u, 2879u, 1974u, 821u, 289u, 331u, 3253u, 1756u,
    1197u, 2304u, 2277u, 2055u, 650u, 1977u, 2513u, 632u, 2865u, 33u, 1320u, 1915u,
    2319u, 1435u, 807u, 452u, 1438u, 2868u, 1534u, 2402u, 2647u, 2617u, 1481u, 648u,
    2474u, 3110u, 1227u, 910u, 17u, 2761u, 583u, 2649u, 1637u, 723u, 2288u, 1100u,
    1409u, 2662u, 3281u, 233u, 756u, 2156u, 3015u, 3050u, 1703u, 1651u, 2789u, 1789u,
    1847u, 952u, 1461u, 2687u, 939u, 2308u, 2437u, 2388u, 733u, 2337u, 268u, 641u,
    1584u, 2298u, 2037u, 3220u, 375u, 2549u, 2090u, 1645u, 1063u, 319u, 2773u, 757u,
    2099u, 561u, 2466u, 2594u, 2804u, 1092u, 403u, 1026u, 1143u, 2150u, 2775u, 886u,
    1722u, 1212u, 1874u, 1029u, 2110u, 2935u, 885u, 2154u
};

/* --------------------------------------------------------------------------------------------- */
/* Mod-q arithmetic. Coefficients are canonical, in [0, q). No division or data-dependent branch */
/* is used, so the time does not depend on the (possibly secret) values.                         */
/* --------------------------------------------------------------------------------------------- */

/* --------------------------------------------------------------------------------------------- */
/* Returns floor(x / q) for x < 2^24. The estimate ((x >> 8) * 40317) >> 19 is low by 0 or 1;    */
/* one branch-free correction makes it exact.                                                    */
/* --------------------------------------------------------------------------------------------- */
static uint32_t _SSFMLKEMDivQ(uint32_t x)
{
    uint32_t qe = ((x >> 8) * SSF_MLKEM_DIVQ_MULT) >> 19;
    uint32_t r = x - (qe * SSF_MLKEM_Q);  /* In [0, 2q) */

    /* r - q wraps to a value with the top bit set exactly when r < q */
    return qe + 1u - ((r - SSF_MLKEM_Q) >> 31);
}

/* --------------------------------------------------------------------------------------------- */
/* Returns x mod q for x < 2^24.                                                                 */
/* --------------------------------------------------------------------------------------------- */
static uint16_t _SSFMLKEMReduce(uint32_t x)
{
    return (uint16_t)(x - (_SSFMLKEMDivQ(x) * SSF_MLKEM_Q));
}

/* --------------------------------------------------------------------------------------------- */
/* Returns (a + b) mod q.                                                                        */
/* --------------------------------------------------------------------------------------------- */
static uint16_t _SSFMLKEMAdd(uint16_t a, uint16_t b)
{
    uint32_t s = (uint32_t)a + b - SSF_MLKEM_Q;

    s += SSF_MLKEM_Q & (0u - (s >> 31));
    return (uint16_t)s;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns (a - b) mod q.                                                                        */
/* --------------------------------------------------------------------------------------------- */
static uint16_t _SSFMLKEMSub(uint16_t a, uint16_t b)
{
    uint32_t d = (uint32_t)a - b;

    d += SSF_MLKEM_Q & (0u - (d >> 31));
    return (uint16_t)d;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns (a * b) mod q.                                                                        */
/* --------------------------------------------------------------------------------------------- */
static uint16_t _SSFMLKEMMul(uint16_t a, uint16_t b)
{
    return _SSFMLKEMReduce((uint32_t)a * b);
}

/* --------------------------------------------------------------------------------------------- */
/* Computes the NTT of f in place (FIPS 203 Algorithm 9).                                        */
/* --------------------------------------------------------------------------------------------- */
static void _SSFMLKEMNTT(uint16_t f[SSF_MLKEM_N])
{
    uint32_t i = 1u;
    uint32_t len;
    uint32_t start;
    uint32_t j;

    for (len = 128u; len >= 2u; len >>= 1)
    {
        for (start = 0; start < SSF_MLKEM_N; start += 2u * len)
        {
            uint16_t zeta = _SSFMLKEMZeta[i];

            i++;
            for (j = start; j < (start + len); j++)
            {
                uint16_t t = _SSFMLKEMMul(zeta, f[j + len]);

                f[j + len] = _SSFMLKEMSub(f[j], t);
                f[j] = _SSFMLKEMAdd(f[j], t);
            }
        }
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Computes the inverse NTT of f in place (FIPS 203 Algorithm 10).                               */
/* --------------------------------------------------------------------------------------------- */
static void _SSFMLKEMInvNTT(uint16_t f[SSF_MLKEM_N])
{
    uint32_t i = 127u;
    uint32_t len;
    uint32_t start;
    uint32_t j;

    for (len = 2u; len <= 128u; len <<= 1)
    {
        for (start = 0; start < SSF_MLKEM_N; start += 2u * len)
        {
            uint16_t zeta = _SSFMLKEMZeta[i];

            i--;
            for (j = start; j < (start + len); j++)
            {
                uint16_t t = f[j];

                f[j] = _SSFMLKEMAdd(t, f[j + len]);
                f[j + len] = _SSFMLKEMMul(zeta, _SSFMLKEMSub(f[j + len], t));
            }
        }
    }
    for (j = 0; j < SSF_MLKEM_N; j++) f[j] = _SSFMLKEMMul(f[j], SSF_MLKEM_INV128);
}

/* --------------------------------------------------------------------------------------------- */
/* Computes the product of the degree-one polynomials (f0 + f1 X)(g0 + g1 X) mod (X^2 - gamma)   */
/* into h[0], h[1] (FIPS 203 Algorithm 12). Each sum is kept below 2^24 for _SSFMLKEMReduce.     */
/* --------------------------------------------------------------------------------------------- */
static void _SSFMLKEMBaseCaseMultiply(uint16_t *h, const uint16_t *f, const uint16_t *g,
                                      uint16_t gamma)
{
    uint16_t a1b1 = _SSFMLKEMMul(f[1], g[1]);

    h[0] = _SSFMLKEMReduce(((uint32_t)f[0] * g[0]) + _SSFMLKEMMul(a1b1, gamma));
    h[1] = _SSFMLKEMReduce(((uint32_t)f[0] * g[1]) + _SSFMLKEMMul(f[1], g[0]));
}

/* --------------------------------------------------------------------------------------------- */
/* Computes h = f o g, the product in the NTT domain (FIPS 203 Algorithm 11). h may alias       */
/* neither input.                                                                                */
/* --------------------------------------------------------------------------------------------- */
static void _SSFMLKEMMultiplyNTTs(uint16_t h[SSF_MLKEM_N], const uint16_t f[SSF_MLKEM_N],
                                  const uint16_t g[SSF_MLKEM_N])
{
    uint32_t i;

    for (i = 0; i < 64u; i++)
    {
        uint16_t zeta = _SSFMLKEMZeta[64u + i];

        _SSFMLKEMBaseCaseMultiply(&h[4u * i], &f[4u * i], &g[4u * i], zeta);
        _SSFMLKEMBaseCaseMultiply(&h[(4u * i) + 2u], &f[(4u * i) + 2u], &g[(4u * i) + 2u],
                                  (uint16_t)(SSF_MLKEM_Q - zeta));
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Encodes the d-bit values of f (d = 1..12) into 32 d bytes of b, least significant bit first   */
/* (FIPS 203 Algorithms 3 and 5). For d < 12 only the low d bits of each value are used.         */
/* --------------------------------------------------------------------------------------------- */
static void _SSFMLKEMByteEncode(uint8_t *b, const uint16_t f[SSF_MLKEM_N], uint8_t d)
{
    uint32_t mask = (1ul << d) - 1u;
    uint32_t acc = 0;
    uint32_t bits = 0;
    uint32_t i;

    for (i = 0; i < SSF_MLKEM_N; i++)
    {
        acc |= ((uint32_t)f[i] & mask) << bits;
        bits += d;
        while (bits >= 8u)
        {
            *b = (uint8_t)acc;
            b++;
            acc >>= 8;
            bits -= 8u;
        }
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Decodes 32 d bytes of b into the d-bit values of f (d = 1..12; FIPS 203 Algorithms 4 and 6).  */
/* For d = 12 each value is reduced mod q.                                                       */
/* --------------------------------------------------------------------------------------------- */
static void _SSFMLKEMByteDecode(uint16_t f[SSF_MLKEM_N], const uint8_t *b, uint8_t d)
{
    uint32_t mask = (1ul << d) - 1u;
    uint32_t acc = 0;
    uint32_t bits = 0;
    uint32_t i;

    for (i = 0; i < SSF_MLKEM_N; i++)
    {
        uint32_t v;

        while (bits < d)
        {
            acc |= (uint32_t)(*b) << bits;
            b++;
            bits += 8u;
        }
        v = acc & mask;
        acc >>= d;
        bits -= d;
        if (d == 12u)
        {
            /* v < 2q: one branch-free conditional subtraction */
            v -= SSF_MLKEM_Q;
            v += SSF_MLKEM_Q & (0u - (v >> 31));
        }
        f[i] = (uint16_t)v;
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Returns Compress_d(x) = round(2^d x / q) mod 2^d for x in [0, q), d = 1..11 (FIPS 203 4.2.1). */
/* q is odd and x < q, so there are no ties and the rounding is floor((2^d x + 1664) / q).       */
/* --------------------------------------------------------------------------------------------- */
static uint16_t _SSFMLKEMCompress(uint16_t x, uint8_t d)
{
    return (uint16_t)(_SSFMLKEMDivQ(((uint32_t)x << d) + SSF_MLKEM_HALF_Q) & ((1ul << d) - 1u));
}

/* --------------------------------------------------------------------------------------------- */
/* Returns Decompress_d(y) = round(q y / 2^d) for y in [0, 2^d), d = 1..11 (FIPS 203 4.2.1).     */
/* --------------------------------------------------------------------------------------------- */
static uint16_t _SSFMLKEMDecompress(uint16_t y, uint8_t d)
{
    return (uint16_t)((((uint32_t)y * SSF_MLKEM_Q) + (1ul << (d - 1u))) >> d);
}

/* --------------------------------------------------------------------------------------------- */
/* Unit test seams.                                                                              */
/* --------------------------------------------------------------------------------------------- */
uint32_t _SSFMLKEMUTDivQ(uint32_t x) { return _SSFMLKEMDivQ(x); }
uint16_t _SSFMLKEMUTAdd(uint16_t a, uint16_t b) { return _SSFMLKEMAdd(a, b); }
uint16_t _SSFMLKEMUTSub(uint16_t a, uint16_t b) { return _SSFMLKEMSub(a, b); }
uint16_t _SSFMLKEMUTMul(uint16_t a, uint16_t b) { return _SSFMLKEMMul(a, b); }
const uint16_t *_SSFMLKEMUTGetZetas(void) { return _SSFMLKEMZeta; }
void _SSFMLKEMUTNTT(uint16_t f[SSF_MLKEM_N]) { _SSFMLKEMNTT(f); }
void _SSFMLKEMUTInvNTT(uint16_t f[SSF_MLKEM_N]) { _SSFMLKEMInvNTT(f); }
void _SSFMLKEMUTMultiplyNTTs(uint16_t h[SSF_MLKEM_N], const uint16_t f[SSF_MLKEM_N],
                             const uint16_t g[SSF_MLKEM_N])
{
    _SSFMLKEMMultiplyNTTs(h, f, g);
}
void _SSFMLKEMUTByteEncode(uint8_t *b, const uint16_t f[SSF_MLKEM_N], uint8_t d)
{
    _SSFMLKEMByteEncode(b, f, d);
}
void _SSFMLKEMUTByteDecode(uint16_t f[SSF_MLKEM_N], const uint8_t *b, uint8_t d)
{
    _SSFMLKEMByteDecode(f, b, d);
}
uint16_t _SSFMLKEMUTCompress(uint16_t x, uint8_t d) { return _SSFMLKEMCompress(x, d); }
uint16_t _SSFMLKEMUTDecompress(uint16_t y, uint8_t d) { return _SSFMLKEMDecompress(y, d); }

#endif /* SSF_CONFIG_MLKEM_UNIT_TEST */
#endif /* SSF_MLKEM_ENABLE */
