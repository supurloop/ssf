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
#include <string.h>
#include "ssfport.h"
#include "ssfassert.h"
#include "ssfmlkem.h"
#include "ssfsha3.h"
#include "ssfcrypt.h"

#if ((SSF_MLKEM_CONFIG_ENABLE_512 != 0u) && (SSF_MLKEM_CONFIG_ENABLE_512 != 1u)) || \
    ((SSF_MLKEM_CONFIG_ENABLE_768 != 0u) && (SSF_MLKEM_CONFIG_ENABLE_768 != 1u)) || \
    ((SSF_MLKEM_CONFIG_ENABLE_1024 != 0u) && (SSF_MLKEM_CONFIG_ENABLE_1024 != 1u))
#error SSF_MLKEM_CONFIG_ENABLE_512, _768 and _1024 must each be 0 or 1.
#endif

#if SSF_MLKEM_ENABLE
#if SSF_SHA3_CONFIG_ENABLE != 1
#error ssfmlkem requires SSF_SHA3_CONFIG_ENABLE to be 1 when any ML-KEM parameter set is enabled.
#endif

/* T01..T02: no public entry point yet (the API arrives in T03), so the module is built only   */
/* with the unit test, which reaches it through the _SSFMLKEMUT* seams.                        */
#if SSF_CONFIG_MLKEM_UNIT_TEST == 1

/* Test-only hook fired after each internal function's workspace is wiped; NULL in production. */
void (*_SSFMLKEMScrubTestHook)(const void *buf, size_t len) = NULL;
#define _SSF_MLKEM_SCRUB_HOOK(b) \
    do { if (_SSFMLKEMScrubTestHook != NULL) _SSFMLKEMScrubTestHook(&(b), sizeof(b)); } while (0)

/* --------------------------------------------------------------------------------------------- */
/* Local defines                                                                                 */
/* --------------------------------------------------------------------------------------------- */
#define SSF_MLKEM_HALF_Q (1664u)       /* floor(q / 2), the Compress rounding term */
#define SSF_MLKEM_DIVQ_MULT (40317u)   /* floor(2^27 / q), _SSFMLKEMDivQ */
#define SSF_MLKEM_INV128 (3303u)       /* 128^-1 mod q, the inverse NTT's final factor */
#define SSF_MLKEM_POLY_BYTES (384u)    /* ByteEncode_12 of one polynomial */
#define SSF_MLKEM_SYM_BYTES (32u)      /* Seeds, hashes, m, K */

/* Largest k of the enabled sets: sizes the workspace, so the stack follows the largest set */
#if SSF_MLKEM_CONFIG_ENABLE_1024 == 1
#define SSF_MLKEM_KMAX (4u)
#elif SSF_MLKEM_CONFIG_ENABLE_768 == 1
#define SSF_MLKEM_KMAX (3u)
#else
#define SSF_MLKEM_KMAX (2u)
#endif

/* --------------------------------------------------------------------------------------------- */
/* Local types                                                                                   */
/* --------------------------------------------------------------------------------------------- */
/* Parameter set values (FIPS 203 section 8, Table 2) */
typedef struct
{
    uint8_t k;
    uint8_t eta1;
    uint8_t eta2;
    uint8_t du;
    uint8_t dv;
} _SSFMLKEMParams_t;

/* Everything an internal function computes, secret or not: one local per top-level internal  */
/* function, wiped once before it returns (FIPS 203 section 3.3).                             */
typedef struct
{
    uint16_t poly[SSF_MLKEM_KMAX + 2u][SSF_MLKEM_N]; /* k vector entries, accumulator, scratch */
    union
    {
        uint8_t xof[SSF_SHAKE128_RATE_BYTE_SIZE];    /* One SampleNTT XOF block */
        uint8_t prf[64u * 3u];                       /* PRF_eta output, eta <= 3 */
    } buf;
    SSFSHA3Context_t hash;                           /* G, H, J, PRF and XOF state */
    uint8_t g[2u * SSF_MLKEM_SYM_BYTES];             /* G output: (rho, sigma) or (K, r) */
    uint8_t m[SSF_MLKEM_SYM_BYTES];                  /* Decrypted message m' */
    uint8_t h[SSF_MLKEM_SYM_BYTES];                  /* H(ek) */
    uint8_t kBar[SSF_MLKEM_SYM_BYTES];               /* Implicit-rejection key */
    uint32_t diff;                                   /* Re-encryption difference (Decaps) */
} _SSFMLKEMWork_t;

/* --------------------------------------------------------------------------------------------- */
/* Local variables                                                                               */
/* --------------------------------------------------------------------------------------------- */
/* zeta^BitRev7(i) mod q for i = 0..127, zeta = 17 (FIPS 203 4.3). Generated from the definition */
/* and checked against it by the unit test. Entries 64..127 also give the MultiplyNTTs gammas:   */
/* gamma_2i = zeta[64 + i], gamma_2i+1 = q - zeta[64 + i] (BitRev7(2i) = BitRev6(i),             */
/* BitRev7(64 + i) = 2 BitRev6(i) + 1, BitRev7(2i + 1) = 64 + BitRev6(i) and zeta^128 = -1).     */
static const _SSFMLKEMParams_t _SSFMLKEMParams[SSF_MLKEM_PARAM_MAX] =
{
    { 2u, 3u, 2u, 10u, 4u },   /* ML-KEM-512 */
    { 3u, 2u, 2u, 10u, 4u },   /* ML-KEM-768 */
    { 4u, 2u, 2u, 11u, 5u },   /* ML-KEM-1024 */
};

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
/* Adds the product of the degree-one polynomials (f0 + f1 X)(g0 + g1 X) mod (X^2 - gamma) to   */
/* h[0], h[1] (FIPS 203 Algorithm 12). Each sum is kept below 2^24 for _SSFMLKEMReduce.          */
/* --------------------------------------------------------------------------------------------- */
static void _SSFMLKEMBaseCaseMultiplyAcc(uint16_t *h, const uint16_t *f, const uint16_t *g,
                                         uint16_t gamma)
{
    uint16_t a1b1 = _SSFMLKEMMul(f[1], g[1]);

    h[0] = _SSFMLKEMAdd(h[0],
                        _SSFMLKEMReduce(((uint32_t)f[0] * g[0]) + _SSFMLKEMMul(a1b1, gamma)));
    h[1] = _SSFMLKEMAdd(h[1],
                        _SSFMLKEMReduce(((uint32_t)f[0] * g[1]) + _SSFMLKEMMul(f[1], g[0])));
}

/* --------------------------------------------------------------------------------------------- */
/* Computes h = h + f o g, adding the product in the NTT domain (FIPS 203 Algorithm 11). h may   */
/* alias neither input.                                                                          */
/* --------------------------------------------------------------------------------------------- */
static void _SSFMLKEMMultiplyNTTsAcc(uint16_t h[SSF_MLKEM_N], const uint16_t f[SSF_MLKEM_N],
                                     const uint16_t g[SSF_MLKEM_N])
{
    uint32_t i;

    for (i = 0; i < 64u; i++)
    {
        uint16_t zeta = _SSFMLKEMZeta[64u + i];

        _SSFMLKEMBaseCaseMultiplyAcc(&h[4u * i], &f[4u * i], &g[4u * i], zeta);
        _SSFMLKEMBaseCaseMultiplyAcc(&h[(4u * i) + 2u], &f[(4u * i) + 2u], &g[(4u * i) + 2u],
                                     (uint16_t)(SSF_MLKEM_Q - zeta));
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Computes h = f o g, the product in the NTT domain (FIPS 203 Algorithm 11). h may alias       */
/* neither input.                                                                                */
/* --------------------------------------------------------------------------------------------- */
static void _SSFMLKEMMultiplyNTTs(uint16_t h[SSF_MLKEM_N], const uint16_t f[SSF_MLKEM_N],
                                  const uint16_t g[SSF_MLKEM_N])
{
    memset(h, 0, SSF_MLKEM_N * sizeof(uint16_t));
    _SSFMLKEMMultiplyNTTsAcc(h, f, g);
}

/* --------------------------------------------------------------------------------------------- */
/* Adds g to f coefficient by coefficient.                                                       */
/* --------------------------------------------------------------------------------------------- */
static void _SSFMLKEMPolyAdd(uint16_t f[SSF_MLKEM_N], const uint16_t g[SSF_MLKEM_N])
{
    uint32_t i;

    for (i = 0; i < SSF_MLKEM_N; i++) f[i] = _SSFMLKEMAdd(f[i], g[i]);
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
/* Replaces each coefficient of f with Compress_d of it.                                         */
/* --------------------------------------------------------------------------------------------- */
static void _SSFMLKEMPolyCompress(uint16_t f[SSF_MLKEM_N], uint8_t d)
{
    uint32_t i;

    for (i = 0; i < SSF_MLKEM_N; i++) f[i] = _SSFMLKEMCompress(f[i], d);
}

/* --------------------------------------------------------------------------------------------- */
/* Replaces each coefficient of f with Decompress_d of it.                                       */
/* --------------------------------------------------------------------------------------------- */
static void _SSFMLKEMPolyDecompress(uint16_t f[SSF_MLKEM_N], uint8_t d)
{
    uint32_t i;

    for (i = 0; i < SSF_MLKEM_N; i++) f[i] = _SSFMLKEMDecompress(f[i], d);
}

/* --------------------------------------------------------------------------------------------- */
/* Samples a = SampleNTT(rho || j || i), an NTT-domain polynomial from the XOF SHAKE128         */
/* (FIPS 203 Algorithm 7). The XOF stream is read one 168-byte block at a time, which gives the */
/* same bytes as the algorithm's 3-byte reads. Only public data (rho) is involved, so the      */
/* data-dependent number of reads leaks nothing.                                                */
/* --------------------------------------------------------------------------------------------- */
static void _SSFMLKEMSampleNTT(_SSFMLKEMWork_t *w, uint16_t a[SSF_MLKEM_N], const uint8_t *rho,
                               uint8_t j, uint8_t i)
{
    uint8_t idx[2];
    uint32_t n = 0;

    idx[0] = j;
    idx[1] = i;
    SSFSHAKE128Begin(&w->hash);
    SSFSHAKEAbsorb(&w->hash, rho, SSF_MLKEM_SYM_BYTES);
    SSFSHAKEAbsorb(&w->hash, idx, sizeof(idx));
    while (n < SSF_MLKEM_N)
    {
        uint32_t pos;

        SSFSHAKESqueeze(&w->hash, w->buf.xof, sizeof(w->buf.xof));
        for (pos = 0; (pos < sizeof(w->buf.xof)) && (n < SSF_MLKEM_N); pos += 3u)
        {
            const uint8_t *c = &w->buf.xof[pos];
            uint32_t d1 = (uint32_t)c[0] | (((uint32_t)c[1] & 0x0Fu) << 8);
            uint32_t d2 = ((uint32_t)c[1] >> 4) | ((uint32_t)c[2] << 4);

            if (d1 < SSF_MLKEM_Q) { a[n] = (uint16_t)d1; n++; }
            if ((d2 < SSF_MLKEM_Q) && (n < SSF_MLKEM_N)) { a[n] = (uint16_t)d2; n++; }
        }
    }
    SSFSHAKEDeInit(&w->hash);
}

/* --------------------------------------------------------------------------------------------- */
/* Samples f = SamplePolyCBD_eta(PRF_eta(s, n)) (FIPS 203 Algorithm 8 and section 4.1), eta 2   */
/* or 3: coefficient i is the sum of eta bits minus the sum of the next eta bits.               */
/* --------------------------------------------------------------------------------------------- */
static void _SSFMLKEMSampleCBD(_SSFMLKEMWork_t *w, uint16_t f[SSF_MLKEM_N], const uint8_t *s,
                               uint8_t n, uint8_t eta)
{
    uint32_t i;
    uint32_t j;
    uint32_t bit = 0;

    SSFSHAKE256Begin(&w->hash);
    SSFSHAKEAbsorb(&w->hash, s, SSF_MLKEM_SYM_BYTES);
    SSFSHAKEAbsorb(&w->hash, &n, 1u);
    SSFSHAKESqueeze(&w->hash, w->buf.prf, 64u * (size_t)eta);
    SSFSHAKEDeInit(&w->hash);
    for (i = 0; i < SSF_MLKEM_N; i++)
    {
        uint16_t x = 0;
        uint16_t y = 0;

        for (j = 0; j < eta; j++, bit++)
        {
            x = (uint16_t)(x + ((w->buf.prf[bit >> 3] >> (bit & 7u)) & 1u));
        }
        for (j = 0; j < eta; j++, bit++)
        {
            y = (uint16_t)(y + ((w->buf.prf[bit >> 3] >> (bit & 7u)) & 1u));
        }
        f[i] = _SSFMLKEMSub(x, y);
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Computes out = G(a || b) = SHA3-512(a || b) (FIPS 203 section 4.1).                          */
/* --------------------------------------------------------------------------------------------- */
static void _SSFMLKEMG(_SSFMLKEMWork_t *w, uint8_t out[2u * SSF_MLKEM_SYM_BYTES],
                       const uint8_t *a, size_t aLen, const uint8_t *b, size_t bLen)
{
    SSFSHA3_512Begin(&w->hash);
    SSFSHA3_512Update(&w->hash, a, aLen);
    SSFSHA3_512Update(&w->hash, b, bLen);
    SSFSHA3_512End(&w->hash, out, 2u * SSF_MLKEM_SYM_BYTES);
}

/* --------------------------------------------------------------------------------------------- */
/* Computes out = H(in) = SHA3-256(in) (FIPS 203 section 4.1) with the workspace's context, so   */
/* no second hash context is stacked on top of the workspace.                                    */
/* --------------------------------------------------------------------------------------------- */
static void _SSFMLKEMH(_SSFMLKEMWork_t *w, uint8_t out[SSF_MLKEM_SYM_BYTES], const uint8_t *in,
                       size_t inLen)
{
    SSFSHA3_256Begin(&w->hash);
    SSFSHA3_256Update(&w->hash, in, inLen);
    SSFSHA3_256End(&w->hash, out, SSF_MLKEM_SYM_BYTES);
}

/* --------------------------------------------------------------------------------------------- */
/* Computes out = J(z || c) = SHAKE256(z || c, 32) (FIPS 203 section 4.1).                     */
/* --------------------------------------------------------------------------------------------- */
static void _SSFMLKEMJ(_SSFMLKEMWork_t *w, uint8_t out[SSF_MLKEM_SYM_BYTES], const uint8_t *z,
                       const uint8_t *c, size_t cLen)
{
    SSFSHAKE256Begin(&w->hash);
    SSFSHAKEAbsorb(&w->hash, z, SSF_MLKEM_SYM_BYTES);
    SSFSHAKEAbsorb(&w->hash, c, cLen);
    SSFSHAKESqueeze(&w->hash, out, SSF_MLKEM_SYM_BYTES);
    SSFSHAKEDeInit(&w->hash);
}

/* --------------------------------------------------------------------------------------------- */
/* Writes the encoded row to out + off, or, when cmp is not NULL, ORs its difference from the   */
/* bytes at cmp + off into w->diff without branching on the data.                               */
/* --------------------------------------------------------------------------------------------- */
static void _SSFMLKEMEmit(_SSFMLKEMWork_t *w, const uint8_t *row, uint8_t *out,
                          const uint8_t *cmp, size_t off, size_t len)
{
    size_t i;

    if (cmp != NULL)
    {
        for (i = 0; i < len; i++) w->diff |= (uint32_t)(row[i] ^ cmp[off + i]);
    }
    else
    {
        memcpy(&out[off], row, len);
    }
}

/* --------------------------------------------------------------------------------------------- */
/* K-PKE.KeyGen(d) (FIPS 203 Algorithm 13): writes ek (384 k + 32 bytes) and dkPKE (384 k).      */
/* s-hat stays in poly[0..k-1]; poly[k] accumulates a row of t-hat; poly[k + 1] holds one        */
/* A-hat entry, then e[i].                                                                       */
/* --------------------------------------------------------------------------------------------- */
static void _SSFMLKEMKPKEKeyGen(_SSFMLKEMWork_t *w, const _SSFMLKEMParams_t *prm,
                                const uint8_t *d, uint8_t *ek, uint8_t *dkPKE)
{
    uint8_t k = prm->k;
    const uint8_t *rho = &ek[SSF_MLKEM_POLY_BYTES * k];
    const uint8_t *sigma = &w->g[SSF_MLKEM_SYM_BYTES];
    uint16_t *acc = w->poly[k];
    uint16_t *tmp = w->poly[k + 1u];
    uint8_t i;
    uint8_t j;

    /* (rho, sigma) = G(d || k); rho is public and goes straight to the end of ek */
    _SSFMLKEMG(w, w->g, d, SSF_MLKEM_SYM_BYTES, &k, 1u);
    memcpy(&ek[SSF_MLKEM_POLY_BYTES * k], w->g, SSF_MLKEM_SYM_BYTES);

    /* s-hat = NTT(s), s[j] from PRF counter j */
    for (j = 0; j < k; j++)
    {
        _SSFMLKEMSampleCBD(w, w->poly[j], sigma, j, prm->eta1);
        _SSFMLKEMNTT(w->poly[j]);
        _SSFMLKEMByteEncode(&dkPKE[SSF_MLKEM_POLY_BYTES * j], w->poly[j], 12u);
    }

    /* t-hat[i] = sum_j A-hat[i, j] o s-hat[j] + NTT(e[i]), e[i] from PRF counter k + i */
    for (i = 0; i < k; i++)
    {
        memset(acc, 0, SSF_MLKEM_N * sizeof(uint16_t));
        for (j = 0; j < k; j++)
        {
            _SSFMLKEMSampleNTT(w, tmp, rho, j, i);
            _SSFMLKEMMultiplyNTTsAcc(acc, tmp, w->poly[j]);
        }
        _SSFMLKEMSampleCBD(w, tmp, sigma, (uint8_t)(k + i), prm->eta1);
        _SSFMLKEMNTT(tmp);
        _SSFMLKEMPolyAdd(acc, tmp);
        _SSFMLKEMByteEncode(&ek[SSF_MLKEM_POLY_BYTES * i], acc, 12u);
    }
}

/* --------------------------------------------------------------------------------------------- */
/* K-PKE.Encrypt(ek, m, r) (FIPS 203 Algorithm 14). Writes the ciphertext to c, or, when cmp is  */
/* not NULL, ORs its difference from cmp into w->diff instead (Decaps; c unused). y-hat stays   */
/* in poly[0..k-1]; poly[k] accumulates; poly[k + 1] holds an A^T entry, e1[i], t-hat[i], e2    */
/* and mu in turn, and, once added, the bytes of the encoded row (at most 352 < 512).            */
/* --------------------------------------------------------------------------------------------- */
static void _SSFMLKEMKPKEEncrypt(_SSFMLKEMWork_t *w, const _SSFMLKEMParams_t *prm,
                                 const uint8_t *ek, const uint8_t *m, const uint8_t *r,
                                 uint8_t *c, const uint8_t *cmp)
{
    uint8_t k = prm->k;
    const uint8_t *rho = &ek[SSF_MLKEM_POLY_BYTES * k];
    size_t rowLen = 32u * (size_t)prm->du;
    uint16_t *acc = w->poly[k];
    uint16_t *tmp = w->poly[k + 1u];
    uint8_t *row = (uint8_t *)tmp;
    uint8_t i;
    uint8_t j;

    /* y-hat = NTT(y), y[j] from PRF counter j */
    for (j = 0; j < k; j++)
    {
        _SSFMLKEMSampleCBD(w, w->poly[j], r, j, prm->eta1);
        _SSFMLKEMNTT(w->poly[j]);
    }

    /* u[i] = InvNTT(sum_j A^T[i, j] o y-hat[j]) + e1[i]; c1 row i = Encode(Compress(u[i])) */
    for (i = 0; i < k; i++)
    {
        memset(acc, 0, SSF_MLKEM_N * sizeof(uint16_t));
        for (j = 0; j < k; j++)
        {
            _SSFMLKEMSampleNTT(w, tmp, rho, i, j);
            _SSFMLKEMMultiplyNTTsAcc(acc, tmp, w->poly[j]);
        }
        _SSFMLKEMInvNTT(acc);
        _SSFMLKEMSampleCBD(w, tmp, r, (uint8_t)(k + i), prm->eta2);
        _SSFMLKEMPolyAdd(acc, tmp);
        _SSFMLKEMPolyCompress(acc, prm->du);
        _SSFMLKEMByteEncode(row, acc, prm->du);
        _SSFMLKEMEmit(w, row, c, cmp, rowLen * i, rowLen);
    }

    /* v = InvNTT(sum_i t-hat[i] o y-hat[i]) + e2 + mu; c2 = Encode_dv(Compress_dv(v)) */
    memset(acc, 0, SSF_MLKEM_N * sizeof(uint16_t));
    for (i = 0; i < k; i++)
    {
        _SSFMLKEMByteDecode(tmp, &ek[SSF_MLKEM_POLY_BYTES * i], 12u);
        _SSFMLKEMMultiplyNTTsAcc(acc, tmp, w->poly[i]);
    }
    _SSFMLKEMInvNTT(acc);
    _SSFMLKEMSampleCBD(w, tmp, r, (uint8_t)(2u * k), prm->eta2);
    _SSFMLKEMPolyAdd(acc, tmp);
    _SSFMLKEMByteDecode(tmp, m, 1u);
    _SSFMLKEMPolyDecompress(tmp, 1u);
    _SSFMLKEMPolyAdd(acc, tmp);
    _SSFMLKEMPolyCompress(acc, prm->dv);
    _SSFMLKEMByteEncode(row, acc, prm->dv);
    _SSFMLKEMEmit(w, row, c, cmp, rowLen * k, 32u * (size_t)prm->dv);
}

/* --------------------------------------------------------------------------------------------- */
/* K-PKE.Decrypt(dkPKE, c) (FIPS 203 Algorithm 15): writes the message to m. s-hat is decoded    */
/* into poly[0..k-1]; poly[k] accumulates; poly[k + 1] holds u'[i], then v'.                     */
/* --------------------------------------------------------------------------------------------- */
static void _SSFMLKEMKPKEDecrypt(_SSFMLKEMWork_t *w, const _SSFMLKEMParams_t *prm,
                                 const uint8_t *dkPKE, const uint8_t *c, uint8_t *m)
{
    uint8_t k = prm->k;
    size_t rowLen = 32u * (size_t)prm->du;
    uint16_t *acc = w->poly[k];
    uint16_t *tmp = w->poly[k + 1u];
    uint8_t i;
    uint32_t n;

    for (i = 0; i < k; i++)
    {
        _SSFMLKEMByteDecode(w->poly[i], &dkPKE[SSF_MLKEM_POLY_BYTES * i], 12u);
    }

    /* acc = sum_i s-hat[i] o NTT(u'[i]), u'[i] = Decompress_du(ByteDecode_du(c1 row i)) */
    memset(acc, 0, SSF_MLKEM_N * sizeof(uint16_t));
    for (i = 0; i < k; i++)
    {
        _SSFMLKEMByteDecode(tmp, &c[rowLen * i], prm->du);
        _SSFMLKEMPolyDecompress(tmp, prm->du);
        _SSFMLKEMNTT(tmp);
        _SSFMLKEMMultiplyNTTsAcc(acc, w->poly[i], tmp);
    }
    _SSFMLKEMInvNTT(acc);

    /* w = v' - InvNTT(acc); m = ByteEncode_1(Compress_1(w)) */
    _SSFMLKEMByteDecode(tmp, &c[rowLen * k], prm->dv);
    _SSFMLKEMPolyDecompress(tmp, prm->dv);
    for (n = 0; n < SSF_MLKEM_N; n++) acc[n] = _SSFMLKEMSub(tmp[n], acc[n]);
    _SSFMLKEMPolyCompress(acc, 1u);
    _SSFMLKEMByteEncode(m, acc, 1u);
}

/* --------------------------------------------------------------------------------------------- */
/* ML-KEM.KeyGen_internal(d, z) (FIPS 203 Algorithm 16): ek = ekPKE,                             */
/* dk = dkPKE || ek || H(ek) || z.                                                               */
/* --------------------------------------------------------------------------------------------- */
static void _SSFMLKEMKeyGenInternal(const _SSFMLKEMParams_t *prm, const uint8_t *d,
                                    const uint8_t *z, uint8_t *ek, uint8_t *dk)
{
    _SSFMLKEMWork_t w;
    size_t ekLen = (SSF_MLKEM_POLY_BYTES * (size_t)prm->k) + SSF_MLKEM_SYM_BYTES;
    uint8_t *p = &dk[SSF_MLKEM_POLY_BYTES * (size_t)prm->k];

    _SSFMLKEMKPKEKeyGen(&w, prm, d, ek, dk);
    memcpy(p, ek, ekLen);
    _SSFMLKEMH(&w, &p[ekLen], ek, ekLen);
    memcpy(&p[ekLen + SSF_MLKEM_SYM_BYTES], z, SSF_MLKEM_SYM_BYTES);
    SSFCryptSecureZero(&w, sizeof(w));
    _SSF_MLKEM_SCRUB_HOOK(w);
}

/* --------------------------------------------------------------------------------------------- */
/* ML-KEM.Encaps_internal(ek, m) (FIPS 203 Algorithm 17): (K, r) = G(m || H(ek)),                */
/* c = K-PKE.Encrypt(ek, m, r).                                                                  */
/* --------------------------------------------------------------------------------------------- */
static void _SSFMLKEMEncapsInternal(const _SSFMLKEMParams_t *prm, const uint8_t *ek,
                                    const uint8_t *m, uint8_t *key, uint8_t *c)
{
    _SSFMLKEMWork_t w;
    size_t ekLen = (SSF_MLKEM_POLY_BYTES * (size_t)prm->k) + SSF_MLKEM_SYM_BYTES;

    _SSFMLKEMH(&w, w.h, ek, ekLen);
    _SSFMLKEMG(&w, w.g, m, SSF_MLKEM_SYM_BYTES, w.h, sizeof(w.h));
    _SSFMLKEMKPKEEncrypt(&w, prm, ek, m, &w.g[SSF_MLKEM_SYM_BYTES], c, NULL);
    memcpy(key, w.g, SSF_MLKEM_SYM_BYTES);
    SSFCryptSecureZero(&w, sizeof(w));
    _SSF_MLKEM_SCRUB_HOOK(w);
}

/* --------------------------------------------------------------------------------------------- */
/* ML-KEM.Decaps_internal(dk, c) (FIPS 203 Algorithm 18): decrypts, re-encrypts in compare mode  */
/* and returns K' if the ciphertexts match, else the implicit-rejection key J(z || c), chosen   */
/* with a mask rather than a branch.                                                             */
/* --------------------------------------------------------------------------------------------- */
static void _SSFMLKEMDecapsInternal(const _SSFMLKEMParams_t *prm, const uint8_t *dk,
                                    const uint8_t *c, uint8_t *key)
{
    _SSFMLKEMWork_t w;
    size_t pkeLen = SSF_MLKEM_POLY_BYTES * (size_t)prm->k;
    const uint8_t *ek = &dk[pkeLen];
    const uint8_t *h = &ek[pkeLen + SSF_MLKEM_SYM_BYTES];
    const uint8_t *z = &h[SSF_MLKEM_SYM_BYTES];
    size_t cLen = 32u * (((size_t)prm->du * prm->k) + prm->dv);
    uint8_t mask;
    size_t i;

    _SSFMLKEMKPKEDecrypt(&w, prm, dk, c, w.m);
    _SSFMLKEMG(&w, w.g, w.m, sizeof(w.m), h, SSF_MLKEM_SYM_BYTES);
    _SSFMLKEMJ(&w, w.kBar, z, c, cLen);
    w.diff = 0;
    _SSFMLKEMKPKEEncrypt(&w, prm, ek, w.m, &w.g[SSF_MLKEM_SYM_BYTES], NULL, c);

    /* mask is 0xFF when c differs from the re-encryption, 0x00 when it matches */
    mask = (uint8_t)(0u - ((w.diff | (0u - w.diff)) >> 31));
    for (i = 0; i < SSF_MLKEM_SYM_BYTES; i++)
    {
        key[i] = (uint8_t)(w.g[i] ^ ((w.g[i] ^ w.kBar[i]) & mask));
    }
    SSFCryptSecureZero(&w, sizeof(w));
    _SSF_MLKEM_SCRUB_HOOK(w);
}

/* --------------------------------------------------------------------------------------------- */
/* Returns the parameters of an enabled set.                                                     */
/* --------------------------------------------------------------------------------------------- */
static const _SSFMLKEMParams_t *_SSFMLKEMGetParams(SSFMLKEMParam_t p)
{
    SSF_REQUIRE((p > SSF_MLKEM_PARAM_MIN) && (p < SSF_MLKEM_PARAM_MAX));
#if SSF_MLKEM_CONFIG_ENABLE_512 != 1
    SSF_REQUIRE(p != SSF_MLKEM_PARAM_512);
#endif
#if SSF_MLKEM_CONFIG_ENABLE_768 != 1
    SSF_REQUIRE(p != SSF_MLKEM_PARAM_768);
#endif
#if SSF_MLKEM_CONFIG_ENABLE_1024 != 1
    SSF_REQUIRE(p != SSF_MLKEM_PARAM_1024);
#endif
    return &_SSFMLKEMParams[p];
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
void _SSFMLKEMUTSampleNTT(uint16_t a[SSF_MLKEM_N], const uint8_t rho[32], uint8_t j, uint8_t i)
{
    _SSFMLKEMWork_t w;

    _SSFMLKEMSampleNTT(&w, a, rho, j, i);
    SSFCryptSecureZero(&w, sizeof(w));
}
void _SSFMLKEMUTSampleCBD(uint16_t f[SSF_MLKEM_N], const uint8_t s[32], uint8_t n, uint8_t eta)
{
    _SSFMLKEMWork_t w;

    SSF_REQUIRE((eta == 2u) || (eta == 3u));
    _SSFMLKEMSampleCBD(&w, f, s, n, eta);
    SSFCryptSecureZero(&w, sizeof(w));
}
void _SSFMLKEMUTKeyGenInternal(SSFMLKEMParam_t p, const uint8_t d[32], const uint8_t z[32],
                               uint8_t *ek, uint8_t *dk)
{
    _SSFMLKEMKeyGenInternal(_SSFMLKEMGetParams(p), d, z, ek, dk);
}
void _SSFMLKEMUTEncapsInternal(SSFMLKEMParam_t p, const uint8_t *ek, const uint8_t m[32],
                               uint8_t k[SSF_MLKEM_SHARED_SIZE], uint8_t *c)
{
    _SSFMLKEMEncapsInternal(_SSFMLKEMGetParams(p), ek, m, k, c);
}
void _SSFMLKEMUTDecapsInternal(SSFMLKEMParam_t p, const uint8_t *dk, const uint8_t *c,
                               uint8_t k[SSF_MLKEM_SHARED_SIZE])
{
    _SSFMLKEMDecapsInternal(_SSFMLKEMGetParams(p), dk, c, k);
}

#endif /* SSF_CONFIG_MLKEM_UNIT_TEST */
#endif /* SSF_MLKEM_ENABLE */
