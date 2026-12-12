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

#if SSF_CONFIG_MLKEM_UNIT_TEST == 1
/* Test-only hook fired after each top-level function's workspace is wiped. */
void (*_ssfmlkemScrubTestHook)(const void *buf, size_t len) = NULL;
#define _SSF_MLKEM_SCRUB_HOOK(b) \
    do { if (_ssfmlkemScrubTestHook != NULL) _ssfmlkemScrubTestHook(&(b), sizeof(b)); } while (0)

/* Test-only: true makes the module's entropy requests fail. */
bool _ssfmlkemUTEntropyFail = false;
#else
#define _SSF_MLKEM_SCRUB_HOOK(b) do { } while (0)
#endif /* SSF_CONFIG_MLKEM_UNIT_TEST */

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

/* Everything an operation computes, secret or not; wiped once by the public function */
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
static const _SSFMLKEMParams_t _SSFMLKEMParams[SSF_MLKEM_PARAM_MAX] =
{
    { 2u, 3u, 2u, 10u, 4u },   /* ML-KEM-512 */
    { 3u, 2u, 2u, 10u, 4u },   /* ML-KEM-768 */
    { 4u, 2u, 2u, 11u, 5u },   /* ML-KEM-1024 */
};

/* zeta^BitRev7(i) mod q for i = 0..127, zeta = 17 (FIPS 203 4.3) */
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
/* Local functions                                                                               */
/* --------------------------------------------------------------------------------------------- */

/* --------------------------------------------------------------------------------------------- */
/* Returns all ones if the top bit of x is set, else 0, hidden from the optimizer.               */
/* --------------------------------------------------------------------------------------------- */
static uint32_t _SSFMLKEMSignMask(uint32_t x)
{
    uint32_t m = 0u - (x >> 31);

    SSF_CT_VALUE_BARRIER(m);
    return m;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns floor(x / q) for x < 2^24 without a division.                                         */
/* --------------------------------------------------------------------------------------------- */
static uint32_t _SSFMLKEMDivQ(uint32_t x)
{
    uint32_t qe = ((x >> 8) * SSF_MLKEM_DIVQ_MULT) >> 19;
    uint32_t r = x - (qe * SSF_MLKEM_Q);  /* In [0, 2q) */

    /* r - q wraps to a value with the top bit set exactly when r < q: then qe, else qe + 1 */
    return (qe + 1u) + _SSFMLKEMSignMask(r - SSF_MLKEM_Q);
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
    uint32_t s = ((uint32_t)a + b) - SSF_MLKEM_Q;

    s += SSF_MLKEM_Q & _SSFMLKEMSignMask(s);
    return (uint16_t)s;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns (a - b) mod q.                                                                        */
/* --------------------------------------------------------------------------------------------- */
static uint16_t _SSFMLKEMSub(uint16_t a, uint16_t b)
{
    uint32_t d = (uint32_t)a - b;

    d += SSF_MLKEM_Q & _SSFMLKEMSignMask(d);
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
/* Computes the NTT of fInOut in place (FIPS 203 Algorithm 9).                                   */
/* --------------------------------------------------------------------------------------------- */
static void _SSFMLKEMNTT(uint16_t fInOut[SSF_MLKEM_N])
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
                uint16_t t = _SSFMLKEMMul(zeta, fInOut[j + len]);

                fInOut[j + len] = _SSFMLKEMSub(fInOut[j], t);
                fInOut[j] = _SSFMLKEMAdd(fInOut[j], t);
            }
        }
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Computes the inverse NTT of fInOut in place (FIPS 203 Algorithm 10).                          */
/* --------------------------------------------------------------------------------------------- */
static void _SSFMLKEMInvNTT(uint16_t fInOut[SSF_MLKEM_N])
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
                uint16_t t = fInOut[j];

                fInOut[j] = _SSFMLKEMAdd(t, fInOut[j + len]);
                fInOut[j + len] = _SSFMLKEMMul(zeta, _SSFMLKEMSub(fInOut[j + len], t));
            }
        }
    }
    for (j = 0; j < SSF_MLKEM_N; j++) fInOut[j] = _SSFMLKEMMul(fInOut[j], SSF_MLKEM_INV128);
}

/* --------------------------------------------------------------------------------------------- */
/* Adds (f0 + f1 X)(g0 + g1 X) mod (X^2 - gamma) to hInOut[0], hInOut[1] (FIPS 203 Alg. 12).     */
/* --------------------------------------------------------------------------------------------- */
static void _SSFMLKEMBaseCaseMultiplyAcc(uint16_t *hInOut, const uint16_t *f, const uint16_t *g,
                                         uint16_t gamma)
{
    uint16_t a1b1 = _SSFMLKEMMul(f[1], g[1]);

    hInOut[0] = _SSFMLKEMAdd(hInOut[0],
                        _SSFMLKEMReduce(((uint32_t)f[0] * g[0]) + _SSFMLKEMMul(a1b1, gamma)));
    hInOut[1] = _SSFMLKEMAdd(hInOut[1],
                        _SSFMLKEMReduce(((uint32_t)f[0] * g[1]) + _SSFMLKEMMul(f[1], g[0])));
}

/* --------------------------------------------------------------------------------------------- */
/* Computes hInOut += f o g in the NTT domain (FIPS 203 Algorithm 11); hInOut aliases neither.   */
/* --------------------------------------------------------------------------------------------- */
static void _SSFMLKEMMultiplyNTTsAcc(uint16_t hInOut[SSF_MLKEM_N], const uint16_t f[SSF_MLKEM_N],
                                     const uint16_t g[SSF_MLKEM_N])
{
    uint32_t i;

    for (i = 0; i < 64u; i++)
    {
        uint16_t zeta = _SSFMLKEMZeta[64u + i];

        _SSFMLKEMBaseCaseMultiplyAcc(&hInOut[4u * i], &f[4u * i], &g[4u * i], zeta);
        _SSFMLKEMBaseCaseMultiplyAcc(&hInOut[(4u * i) + 2u], &f[(4u * i) + 2u], &g[(4u * i) + 2u],
                                     (uint16_t)(SSF_MLKEM_Q - zeta));
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Adds g to fInOut coefficient by coefficient.                                                  */
/* --------------------------------------------------------------------------------------------- */
static void _SSFMLKEMPolyAdd(uint16_t fInOut[SSF_MLKEM_N], const uint16_t g[SSF_MLKEM_N])
{
    uint32_t i;

    for (i = 0; i < SSF_MLKEM_N; i++) fInOut[i] = _SSFMLKEMAdd(fInOut[i], g[i]);
}

/* --------------------------------------------------------------------------------------------- */
/* Encodes the d-bit values of f into 32 d bytes of bytesOut (FIPS 203 Algorithms 3 and 5).      */
/* --------------------------------------------------------------------------------------------- */
static void _SSFMLKEMByteEncode(uint8_t *bytesOut, const uint16_t f[SSF_MLKEM_N], uint8_t d)
{
    uint32_t mask = (uint32_t)((1ul << d) - 1u);
    uint32_t acc = 0;
    uint32_t bits = 0;
    uint32_t i;

    for (i = 0; i < SSF_MLKEM_N; i++)
    {
        acc |= ((uint32_t)f[i] & mask) << bits;
        bits += d;
        while (bits >= 8u)
        {
            *bytesOut = (uint8_t)acc;
            bytesOut++;
            acc >>= 8;
            bits -= 8u;
        }
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Decodes 32 d bytes of b into fOut, reduced mod q for d = 12 (FIPS 203 Algorithms 4, 6).       */
/* --------------------------------------------------------------------------------------------- */
static void _SSFMLKEMByteDecode(uint16_t fOut[SSF_MLKEM_N], const uint8_t *b, uint8_t d)
{
    uint32_t mask = (uint32_t)((1ul << d) - 1u);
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
        /* Is this a 12-bit decode, whose values may reach 2q - 1? */
        if (d == 12u)
        {
            /* Yes, reduce v < 2q with one branch-free conditional subtraction */
            v -= SSF_MLKEM_Q;
            v += SSF_MLKEM_Q & _SSFMLKEMSignMask(v);
        }
        fOut[i] = (uint16_t)v;
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Returns Compress_d(x) for x in [0, q), d = 1..11 (FIPS 203 section 4.2.1).                    */
/* --------------------------------------------------------------------------------------------- */
static uint16_t _SSFMLKEMCompress(uint16_t x, uint8_t d)
{
    return (uint16_t)(_SSFMLKEMDivQ(((uint32_t)x << d) + SSF_MLKEM_HALF_Q) & ((1ul << d) - 1u));
}

/* --------------------------------------------------------------------------------------------- */
/* Returns Decompress_d(y) for y in [0, 2^d), d = 1..11 (FIPS 203 section 4.2.1).                */
/* --------------------------------------------------------------------------------------------- */
static uint16_t _SSFMLKEMDecompress(uint16_t y, uint8_t d)
{
    return (uint16_t)((((uint32_t)y * SSF_MLKEM_Q) + (1ul << (d - 1u))) >> d);
}

/* --------------------------------------------------------------------------------------------- */
/* Replaces each coefficient of fInOut with Compress_d of it.                                    */
/* --------------------------------------------------------------------------------------------- */
static void _SSFMLKEMPolyCompress(uint16_t fInOut[SSF_MLKEM_N], uint8_t d)
{
    uint32_t i;

    for (i = 0; i < SSF_MLKEM_N; i++) fInOut[i] = _SSFMLKEMCompress(fInOut[i], d);
}

/* --------------------------------------------------------------------------------------------- */
/* Replaces each coefficient of fInOut with Decompress_d of it.                                  */
/* --------------------------------------------------------------------------------------------- */
static void _SSFMLKEMPolyDecompress(uint16_t fInOut[SSF_MLKEM_N], uint8_t d)
{
    uint32_t i;

    for (i = 0; i < SSF_MLKEM_N; i++) fInOut[i] = _SSFMLKEMDecompress(fInOut[i], d);
}

/* --------------------------------------------------------------------------------------------- */
/* Samples aOut = SampleNTT(rho || j || i) from SHAKE128 (FIPS 203 Algorithm 7).                 */
/* --------------------------------------------------------------------------------------------- */
static void _SSFMLKEMSampleNTT(_SSFMLKEMWork_t *w, uint16_t aOut[SSF_MLKEM_N], const uint8_t *rho,
                               uint8_t j, uint8_t i)
{
    uint8_t idx[2];
    uint32_t n = 0;

    SSF_REQUIRE(w != NULL);
    SSF_REQUIRE(aOut != NULL);
    SSF_REQUIRE(rho != NULL);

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

            /* Is the first candidate below q? */
            if (d1 < SSF_MLKEM_Q)
            {
                /* Yes, accept it */
                aOut[n] = (uint16_t)d1;
                n++;
            }
            /* Is the second candidate below q, with room left for it? */
            if ((d2 < SSF_MLKEM_Q) && (n < SSF_MLKEM_N))
            {
                /* Yes, accept it */
                aOut[n] = (uint16_t)d2;
                n++;
            }
        }
    }
    SSFSHAKEDeInit(&w->hash);
}

/* --------------------------------------------------------------------------------------------- */
/* Samples fOut = SamplePolyCBD_eta(PRF_eta(s, n)), eta 2 or 3 (FIPS 203 Algorithm 8).           */
/* --------------------------------------------------------------------------------------------- */
static void _SSFMLKEMSampleCBD(_SSFMLKEMWork_t *w, uint16_t fOut[SSF_MLKEM_N], const uint8_t *s,
                               uint8_t n, uint8_t eta)
{
    uint32_t i;
    uint32_t j;
    uint32_t bit = 0;

    SSF_REQUIRE(w != NULL);
    SSF_REQUIRE(fOut != NULL);
    SSF_REQUIRE(s != NULL);
    SSF_REQUIRE((eta == 2u) || (eta == 3u));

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
        fOut[i] = _SSFMLKEMSub(x, y);
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Computes hashOut = G(a || b) = SHA3-512(a || b) (FIPS 203 section 4.1).                       */
/* --------------------------------------------------------------------------------------------- */
static void _SSFMLKEMG(_SSFMLKEMWork_t *w, uint8_t hashOut[2u * SSF_MLKEM_SYM_BYTES],
                       const uint8_t *a, size_t aLen, const uint8_t *b, size_t bLen)
{
    SSF_REQUIRE(w != NULL);
    SSF_REQUIRE(hashOut != NULL);
    SSF_REQUIRE(a != NULL);
    SSF_REQUIRE(b != NULL);

    SSFSHA3_512Begin(&w->hash);
    SSFSHA3_512Update(&w->hash, a, aLen);
    SSFSHA3_512Update(&w->hash, b, bLen);
    SSFSHA3_512End(&w->hash, hashOut, 2u * SSF_MLKEM_SYM_BYTES);
}

/* --------------------------------------------------------------------------------------------- */
/* Computes out = H(msg) = SHA3-256(msg) with the workspace context (FIPS 203 4.1).              */
/* --------------------------------------------------------------------------------------------- */
static void _SSFMLKEMH(_SSFMLKEMWork_t *w, uint8_t hashOut[SSF_MLKEM_SYM_BYTES],
                       const uint8_t *msg, size_t msgLen)
{
    SSF_REQUIRE(w != NULL);
    SSF_REQUIRE(hashOut != NULL);
    SSF_REQUIRE(msg != NULL);

    SSFSHA3_256Begin(&w->hash);
    SSFSHA3_256Update(&w->hash, msg, msgLen);
    SSFSHA3_256End(&w->hash, hashOut, SSF_MLKEM_SYM_BYTES);
}

/* --------------------------------------------------------------------------------------------- */
/* Computes hashOut = J(z || c) = SHAKE256(z || c, 32) (FIPS 203 section 4.1).                   */
/* --------------------------------------------------------------------------------------------- */
static void _SSFMLKEMJ(_SSFMLKEMWork_t *w, uint8_t hashOut[SSF_MLKEM_SYM_BYTES], const uint8_t *z,
                       const uint8_t *c, size_t cLen)
{
    SSF_REQUIRE(w != NULL);
    SSF_REQUIRE(hashOut != NULL);
    SSF_REQUIRE(z != NULL);
    SSF_REQUIRE(c != NULL);

    SSFSHAKE256Begin(&w->hash);
    SSFSHAKEAbsorb(&w->hash, z, SSF_MLKEM_SYM_BYTES);
    SSFSHAKEAbsorb(&w->hash, c, cLen);
    SSFSHAKESqueeze(&w->hash, hashOut, SSF_MLKEM_SYM_BYTES);
    SSFSHAKEDeInit(&w->hash);
}

/* --------------------------------------------------------------------------------------------- */
/* Writes row to cOutOpt + off, or ORs its difference from cmpOpt + off into w->diff.            */
/* --------------------------------------------------------------------------------------------- */
static void _SSFMLKEMEmit(_SSFMLKEMWork_t *w, const uint8_t *row, uint8_t *cOutOpt,
                          const uint8_t *cmpOpt, size_t off, size_t len)
{
    size_t i;

    SSF_REQUIRE(w != NULL);
    SSF_REQUIRE(row != NULL);
    SSF_REQUIRE((cOutOpt == NULL) != (cmpOpt == NULL));

    /* Is the row to be compared rather than written? */
    if (cmpOpt != NULL)
    {
        /* Yes, accumulate the difference without branching on the data */
        for (i = 0; i < len; i++) w->diff |= (uint32_t)(row[i] ^ cmpOpt[off + i]);
    }
    else
    {
        /* No, write it */
        memcpy(&cOutOpt[off], row, len);
    }
}

/* --------------------------------------------------------------------------------------------- */
/* K-PKE.KeyGen(d) (FIPS 203 Algorithm 13); dkPKEOutOpt optional, ekOutOpt too if hekInOutOpt.   */
/* --------------------------------------------------------------------------------------------- */
static void _SSFMLKEMKPKEKeyGen(_SSFMLKEMWork_t *w, const _SSFMLKEMParams_t *prm,
                                const uint8_t *d, uint8_t *ekOutOpt, uint8_t *dkPKEOutOpt,
                                SSFSHA3Context_t *hekInOutOpt)
{
    uint8_t k;
    const uint8_t *rho;
    const uint8_t *sigma;
    uint16_t *acc;
    uint16_t *tmp;
    uint8_t i;
    uint8_t j;

    SSF_REQUIRE(w != NULL);
    SSF_REQUIRE(prm != NULL);
    SSF_REQUIRE((prm->k >= 2u) && (prm->k <= SSF_MLKEM_KMAX));
    SSF_REQUIRE(d != NULL);
    SSF_REQUIRE((ekOutOpt != NULL) || (hekInOutOpt != NULL));

    k = prm->k;
    rho = w->g;
    sigma = &w->g[SSF_MLKEM_SYM_BYTES];
    acc = w->poly[k];
    tmp = w->poly[k + 1u];

    /* (rho, sigma) = G(d || k) */
    _SSFMLKEMG(w, w->g, d, SSF_MLKEM_SYM_BYTES, &k, 1u);

    /* s-hat = NTT(s), s[j] from PRF counter j */
    for (j = 0; j < k; j++)
    {
        _SSFMLKEMSampleCBD(w, w->poly[j], sigma, j, prm->eta1);
        _SSFMLKEMNTT(w->poly[j]);
        /* Is dkPKEOutOpt wanted? */
        if (dkPKEOutOpt != NULL)
        {
            /* Yes, encode s-hat[j] into it */
            _SSFMLKEMByteEncode(&dkPKEOutOpt[SSF_MLKEM_POLY_BYTES * j], w->poly[j], 12u);
        }
    }

    /* t-hat[i] = sum_j A-hat[i, j] o s-hat[j] + NTT(e[i]), e[i] from PRF counter k + i */
    for (i = 0; i < k; i++)
    {
        uint8_t *row;

        memset(acc, 0, SSF_MLKEM_N * sizeof(uint16_t));
        for (j = 0; j < k; j++)
        {
            _SSFMLKEMSampleNTT(w, tmp, rho, j, i);
            _SSFMLKEMMultiplyNTTsAcc(acc, tmp, w->poly[j]);
        }
        _SSFMLKEMSampleCBD(w, tmp, sigma, (uint8_t)(k + i), prm->eta1);
        _SSFMLKEMNTT(tmp);
        _SSFMLKEMPolyAdd(acc, tmp);
        /* Encode into ekOutOpt, or into the free scratch polynomial when ekOutOpt is not wanted */
        row = (ekOutOpt != NULL) ? &ekOutOpt[SSF_MLKEM_POLY_BYTES * i] : (uint8_t *)tmp;
        _SSFMLKEMByteEncode(row, acc, 12u);
        /* Is H(ek) being streamed? */
        if (hekInOutOpt != NULL)
        {
            /* Yes, absorb the row */
            SSFSHA3_256Update(hekInOutOpt, row, SSF_MLKEM_POLY_BYTES);
        }
    }
    /* Is ekOutOpt wanted? */
    if (ekOutOpt != NULL)
    {
        /* Yes, append rho */
        memcpy(&ekOutOpt[SSF_MLKEM_POLY_BYTES * k], rho, SSF_MLKEM_SYM_BYTES);
    }
    /* Is H(ek) being streamed? */
    if (hekInOutOpt != NULL)
    {
        /* Yes, absorb rho */
        SSFSHA3_256Update(hekInOutOpt, rho, SSF_MLKEM_SYM_BYTES);
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Finishes K-PKE.Encrypt: v from acc, c2 written or compared (FIPS 203 Algorithm 14).           */
/* --------------------------------------------------------------------------------------------- */
static void _SSFMLKEMEncryptV(_SSFMLKEMWork_t *w, const _SSFMLKEMParams_t *prm, uint16_t *acc,
                              uint16_t *tmp, const uint8_t *m, const uint8_t *r, uint8_t *cOutOpt,
                              const uint8_t *cmpOpt)
{
    size_t off;

    SSF_REQUIRE(w != NULL);
    SSF_REQUIRE(prm != NULL);
    SSF_REQUIRE(acc != NULL);
    SSF_REQUIRE(tmp != NULL);
    SSF_REQUIRE(m != NULL);
    SSF_REQUIRE(r != NULL);
    SSF_REQUIRE((cOutOpt == NULL) != (cmpOpt == NULL));

    off = (32u * (size_t)prm->du) * prm->k;
    _SSFMLKEMInvNTT(acc);
    _SSFMLKEMSampleCBD(w, tmp, r, (uint8_t)(2u * prm->k), prm->eta2);
    _SSFMLKEMPolyAdd(acc, tmp);
    _SSFMLKEMByteDecode(tmp, m, 1u);
    _SSFMLKEMPolyDecompress(tmp, 1u);
    _SSFMLKEMPolyAdd(acc, tmp);
    _SSFMLKEMPolyCompress(acc, prm->dv);
    _SSFMLKEMByteEncode((uint8_t *)tmp, acc, prm->dv);
    _SSFMLKEMEmit(w, (uint8_t *)tmp, cOutOpt, cmpOpt, off, 32u * (size_t)prm->dv);
}

/* --------------------------------------------------------------------------------------------- */
/* Accumulates row i of u in K-PKE.Encrypt: acc = sum_j A^T[i, j] o y-hat[j].                    */
/* --------------------------------------------------------------------------------------------- */
static void _SSFMLKEMEncryptURowAcc(_SSFMLKEMWork_t *w, const _SSFMLKEMParams_t *prm,
                                    uint16_t *acc, uint16_t *tmp, const uint8_t *rho, uint8_t i)
{
    uint8_t j;

    SSF_REQUIRE(w != NULL);
    SSF_REQUIRE(prm != NULL);
    SSF_REQUIRE((prm->k >= 2u) && (prm->k <= SSF_MLKEM_KMAX));
    SSF_REQUIRE(acc != NULL);
    SSF_REQUIRE(tmp != NULL);
    SSF_REQUIRE(rho != NULL);
    SSF_REQUIRE(i < prm->k);

    memset(acc, 0, SSF_MLKEM_N * sizeof(uint16_t));
    for (j = 0; j < prm->k; j++)
    {
        _SSFMLKEMSampleNTT(w, tmp, rho, i, j);
        _SSFMLKEMMultiplyNTTsAcc(acc, tmp, w->poly[j]);
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Finishes row i of u in K-PKE.Encrypt: c1 row i written or compared.                           */
/* --------------------------------------------------------------------------------------------- */
static void _SSFMLKEMEncryptURowEnd(_SSFMLKEMWork_t *w, const _SSFMLKEMParams_t *prm,
                                    uint16_t *acc, uint16_t *tmp, const uint8_t *r, uint8_t i,
                                    uint8_t *cOutOpt, const uint8_t *cmpOpt)
{
    size_t rowLen;

    SSF_REQUIRE(w != NULL);
    SSF_REQUIRE(prm != NULL);
    SSF_REQUIRE(acc != NULL);
    SSF_REQUIRE(tmp != NULL);
    SSF_REQUIRE(r != NULL);
    SSF_REQUIRE(i < prm->k);
    SSF_REQUIRE((cOutOpt == NULL) != (cmpOpt == NULL));

    rowLen = 32u * (size_t)prm->du;
    _SSFMLKEMInvNTT(acc);
    _SSFMLKEMSampleCBD(w, tmp, r, (uint8_t)(prm->k + i), prm->eta2);
    _SSFMLKEMPolyAdd(acc, tmp);
    _SSFMLKEMPolyCompress(acc, prm->du);
    _SSFMLKEMByteEncode((uint8_t *)tmp, acc, prm->du);
    _SSFMLKEMEmit(w, (uint8_t *)tmp, cOutOpt, cmpOpt, rowLen * i, rowLen);
}

/* --------------------------------------------------------------------------------------------- */
/* Samples y-hat = NTT(y) into poly[0..k-1], y[j] from PRF(r, j).                                */
/* --------------------------------------------------------------------------------------------- */
static void _SSFMLKEMEncryptY(_SSFMLKEMWork_t *w, const _SSFMLKEMParams_t *prm, const uint8_t *r)
{
    uint8_t j;

    SSF_REQUIRE(w != NULL);
    SSF_REQUIRE(prm != NULL);
    SSF_REQUIRE((prm->k >= 2u) && (prm->k <= SSF_MLKEM_KMAX));
    SSF_REQUIRE(r != NULL);

    for (j = 0; j < prm->k; j++)
    {
        _SSFMLKEMSampleCBD(w, w->poly[j], r, j, prm->eta1);
        _SSFMLKEMNTT(w->poly[j]);
    }
}

/* --------------------------------------------------------------------------------------------- */
/* K-PKE.Encrypt(ek, m, r) (FIPS 203 Alg. 14): cOutOpt written, or compared when cmpOpt is set.  */
/* --------------------------------------------------------------------------------------------- */
static void _SSFMLKEMKPKEEncrypt(_SSFMLKEMWork_t *w, const _SSFMLKEMParams_t *prm,
                                 const uint8_t *ek, const uint8_t *m, const uint8_t *r,
                                 uint8_t *cOutOpt, const uint8_t *cmpOpt)
{
    uint8_t k;
    const uint8_t *rho;
    uint16_t *acc;
    uint16_t *tmp;
    uint8_t i;

    SSF_REQUIRE(w != NULL);
    SSF_REQUIRE(prm != NULL);
    SSF_REQUIRE((prm->k >= 2u) && (prm->k <= SSF_MLKEM_KMAX));
    SSF_REQUIRE(ek != NULL);
    SSF_REQUIRE(m != NULL);
    SSF_REQUIRE(r != NULL);
    SSF_REQUIRE((cOutOpt == NULL) != (cmpOpt == NULL));

    k = prm->k;
    rho = &ek[SSF_MLKEM_POLY_BYTES * k];
    acc = w->poly[k];
    tmp = w->poly[k + 1u];

    _SSFMLKEMEncryptY(w, prm, r);
    for (i = 0; i < k; i++)
    {
        _SSFMLKEMEncryptURowAcc(w, prm, acc, tmp, rho, i);
        _SSFMLKEMEncryptURowEnd(w, prm, acc, tmp, r, i, cOutOpt, cmpOpt);
    }

    /* v accumulator: sum_i t-hat[i] o y-hat[i], t-hat[i] decoded from ek */
    memset(acc, 0, SSF_MLKEM_N * sizeof(uint16_t));
    for (i = 0; i < k; i++)
    {
        _SSFMLKEMByteDecode(tmp, &ek[SSF_MLKEM_POLY_BYTES * i], 12u);
        _SSFMLKEMMultiplyNTTsAcc(acc, tmp, w->poly[i]);
    }
    _SSFMLKEMEncryptV(w, prm, acc, tmp, m, r, cOutOpt, cmpOpt);
}

/* --------------------------------------------------------------------------------------------- */
/* K-PKE.Decrypt(dkPKE, c) (FIPS 203 Algorithm 15); dkPKE NULL: s-hat already in poly.           */
/* --------------------------------------------------------------------------------------------- */
static void _SSFMLKEMKPKEDecrypt(_SSFMLKEMWork_t *w, const _SSFMLKEMParams_t *prm,
                                 const uint8_t *dkPKE, const uint8_t *c, uint8_t *mOut)
{
    uint8_t k;
    size_t rowLen;
    uint16_t *acc;
    uint16_t *tmp;
    uint8_t i;
    uint32_t n;

    SSF_REQUIRE(w != NULL);
    SSF_REQUIRE(prm != NULL);
    SSF_REQUIRE((prm->k >= 2u) && (prm->k <= SSF_MLKEM_KMAX));
    SSF_REQUIRE(c != NULL);
    SSF_REQUIRE(mOut != NULL);

    k = prm->k;
    rowLen = 32u * (size_t)prm->du;
    acc = w->poly[k];
    tmp = w->poly[k + 1u];

    /* Is s-hat to be decoded from dkPKE? */
    if (dkPKE != NULL)
    {
        /* Yes, decode it into poly[0..k-1] */
        for (i = 0; i < k; i++)
        {
            _SSFMLKEMByteDecode(w->poly[i], &dkPKE[SSF_MLKEM_POLY_BYTES * i], 12u);
        }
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
    _SSFMLKEMByteEncode(mOut, acc, 1u);
}

/* --------------------------------------------------------------------------------------------- */
/* ML-KEM.KeyGen_internal(d, z) (FIPS 203 Algorithm 16).                                         */
/* --------------------------------------------------------------------------------------------- */
static void _SSFMLKEMKeyGenInternal(_SSFMLKEMWork_t *w, const _SSFMLKEMParams_t *prm,
                                    const uint8_t *d, const uint8_t *z, uint8_t *ekOut,
                                    uint8_t *dkOut)
{
    size_t ekLen;
    uint8_t *p;

    SSF_REQUIRE(w != NULL);
    SSF_REQUIRE(prm != NULL);
    SSF_REQUIRE(d != NULL);
    SSF_REQUIRE(z != NULL);
    SSF_REQUIRE(ekOut != NULL);
    SSF_REQUIRE(dkOut != NULL);

    ekLen = (SSF_MLKEM_POLY_BYTES * (size_t)prm->k) + SSF_MLKEM_SYM_BYTES;
    p = &dkOut[SSF_MLKEM_POLY_BYTES * (size_t)prm->k];
    _SSFMLKEMKPKEKeyGen(w, prm, d, ekOut, dkOut, NULL);
    memcpy(p, ekOut, ekLen);
    _SSFMLKEMH(w, &p[ekLen], ekOut, ekLen);
    memcpy(&p[ekLen + SSF_MLKEM_SYM_BYTES], z, SSF_MLKEM_SYM_BYTES);
}

/* --------------------------------------------------------------------------------------------- */
/* ML-KEM.Encaps_internal(ek, m) (FIPS 203 Algorithm 17).                                        */
/* --------------------------------------------------------------------------------------------- */
static void _SSFMLKEMEncapsInternal(_SSFMLKEMWork_t *w, const _SSFMLKEMParams_t *prm,
                                    const uint8_t *ek, const uint8_t *m, uint8_t *keyOut,
                                    uint8_t *cOut)
{
    size_t ekLen;

    SSF_REQUIRE(w != NULL);
    SSF_REQUIRE(prm != NULL);
    SSF_REQUIRE(ek != NULL);
    SSF_REQUIRE(m != NULL);
    SSF_REQUIRE(keyOut != NULL);
    SSF_REQUIRE(cOut != NULL);

    ekLen = (SSF_MLKEM_POLY_BYTES * (size_t)prm->k) + SSF_MLKEM_SYM_BYTES;
    _SSFMLKEMH(w, w->h, ek, ekLen);
    _SSFMLKEMG(w, w->g, m, SSF_MLKEM_SYM_BYTES, w->h, sizeof(w->h));
    _SSFMLKEMKPKEEncrypt(w, prm, ek, m, &w->g[SSF_MLKEM_SYM_BYTES], cOut, NULL);
    memcpy(keyOut, w->g, SSF_MLKEM_SYM_BYTES);
}

/* --------------------------------------------------------------------------------------------- */
/* Writes K' if the re-encryption matched (w->diff 0), else K-bar, without a branch.             */
/* --------------------------------------------------------------------------------------------- */
static void _SSFMLKEMSelectKey(_SSFMLKEMWork_t *w, uint8_t *keyOut)
{
    uint32_t mask;
    size_t i;
    uint32_t neg;

    SSF_REQUIRE(w != NULL);
    SSF_REQUIRE(keyOut != NULL);

    neg = 0u - w->diff;
    /* All ones when c differs from the re-encryption; the barrier keeps the OR from folding */
    SSF_CT_VALUE_BARRIER(neg);
    mask = _SSFMLKEMSignMask(w->diff | neg);
    for (i = 0; i < SSF_MLKEM_SYM_BYTES; i++)
    {
        keyOut[i] = (uint8_t)(w->g[i] ^ ((w->g[i] ^ w->kBar[i]) & (uint8_t)mask));
    }
}

/* --------------------------------------------------------------------------------------------- */
/* ML-KEM.Decaps_internal(dk, c) (FIPS 203 Algorithm 18), with implicit rejection.               */
/* --------------------------------------------------------------------------------------------- */
static void _SSFMLKEMDecapsInternal(_SSFMLKEMWork_t *w, const _SSFMLKEMParams_t *prm,
                                    const uint8_t *dk, const uint8_t *c, uint8_t *keyOut)
{
    size_t pkeLen;
    const uint8_t *ek;
    const uint8_t *h;
    const uint8_t *z;
    size_t cLen;

    SSF_REQUIRE(w != NULL);
    SSF_REQUIRE(prm != NULL);
    SSF_REQUIRE(dk != NULL);
    SSF_REQUIRE(c != NULL);
    SSF_REQUIRE(keyOut != NULL);

    pkeLen = SSF_MLKEM_POLY_BYTES * (size_t)prm->k;
    ek = &dk[pkeLen];
    h = &ek[pkeLen + SSF_MLKEM_SYM_BYTES];
    z = &h[SSF_MLKEM_SYM_BYTES];
    cLen = 32u * (((size_t)prm->du * prm->k) + prm->dv);

    _SSFMLKEMKPKEDecrypt(w, prm, dk, c, w->m);
    _SSFMLKEMG(w, w->g, w->m, sizeof(w->m), h, SSF_MLKEM_SYM_BYTES);
    _SSFMLKEMJ(w, w->kBar, z, c, cLen);
    w->diff = 0;
    _SSFMLKEMKPKEEncrypt(w, prm, ek, w->m, &w->g[SSF_MLKEM_SYM_BYTES], NULL, c);
    _SSFMLKEMSelectKey(w, keyOut);
}

/* --------------------------------------------------------------------------------------------- */
/* Workspace of DecapsFromSeed: the common one plus vAcc, the H(ek) context and (rho, sigma).    */
/* --------------------------------------------------------------------------------------------- */
typedef struct
{
    _SSFMLKEMWork_t w;
    uint16_t vAcc[SSF_MLKEM_N];
    SSFSHA3Context_t hek;
    uint8_t rs[2u * SSF_MLKEM_SYM_BYTES];
} _SSFMLKEMSeedWork_t;

/* --------------------------------------------------------------------------------------------- */
/* ML-KEM.Decaps of c with dk = KeyGen_internal(d, z), without forming dk.                       */
/* --------------------------------------------------------------------------------------------- */
static void _SSFMLKEMDecapsFromSeedInternal(_SSFMLKEMSeedWork_t *sw, const _SSFMLKEMParams_t *prm,
                                            const uint8_t *seed, const uint8_t *c, uint8_t *keyOut)
{
    _SSFMLKEMWork_t *w;
    uint8_t k;
    const uint8_t *rho;
    const uint8_t *sigma;
    const uint8_t *r;
    uint16_t *acc;
    uint16_t *tmp;
    size_t cLen;
    uint8_t i;

    SSF_REQUIRE(sw != NULL);
    SSF_REQUIRE(prm != NULL);
    SSF_REQUIRE((prm->k >= 2u) && (prm->k <= SSF_MLKEM_KMAX));
    SSF_REQUIRE(seed != NULL);
    SSF_REQUIRE(c != NULL);
    SSF_REQUIRE(keyOut != NULL);

    w = &sw->w;
    k = prm->k;
    rho = sw->rs;
    sigma = &sw->rs[SSF_MLKEM_SYM_BYTES];
    r = &w->g[SSF_MLKEM_SYM_BYTES];
    acc = w->poly[k];
    tmp = w->poly[k + 1u];
    cLen = 32u * (((size_t)prm->du * k) + prm->dv);

    /* Pass 1: s-hat into poly[0..k-1], H(ek) into w->h, (rho, sigma) kept */
    SSFSHA3_256Begin(&sw->hek);
    _SSFMLKEMKPKEKeyGen(w, prm, seed, NULL, NULL, &sw->hek);
    SSFSHA3_256End(&sw->hek, w->h, sizeof(w->h));
    memcpy(sw->rs, w->g, sizeof(sw->rs));

    /* Pass 2: m' = Decrypt(s-hat, c); (K', r') = G(m' || h); K-bar = J(z || c) */
    _SSFMLKEMKPKEDecrypt(w, prm, NULL, c, w->m);
    _SSFMLKEMG(w, w->g, w->m, sizeof(w->m), w->h, sizeof(w->h));
    _SSFMLKEMJ(w, w->kBar, &seed[SSF_MLKEM_SYM_BYTES], c, cLen);

    /* Pass 3: re-encrypt m' with r' in compare mode */
    w->diff = 0;
    _SSFMLKEMEncryptY(w, prm, r);
    memset(sw->vAcc, 0, sizeof(sw->vAcc));
    for (i = 0; i < k; i++)
    {
        _SSFMLKEMEncryptURowAcc(w, prm, acc, tmp, rho, i);
        _SSFMLKEMSampleCBD(w, tmp, sigma, i, prm->eta1);
        _SSFMLKEMNTT(tmp);
        _SSFMLKEMMultiplyNTTsAcc(sw->vAcc, acc, tmp);
        _SSFMLKEMEncryptURowEnd(w, prm, acc, tmp, r, i, NULL, c);
    }
    for (i = 0; i < k; i++)
    {
        _SSFMLKEMSampleCBD(w, tmp, sigma, (uint8_t)(k + i), prm->eta1);
        _SSFMLKEMNTT(tmp);
        _SSFMLKEMMultiplyNTTsAcc(sw->vAcc, tmp, w->poly[i]);
    }
    _SSFMLKEMEncryptV(w, prm, sw->vAcc, tmp, w->m, r, NULL, c);
    _SSFMLKEMSelectKey(w, keyOut);
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if every coefficient of ek is below q (FIPS 203 7.2 modulus check).              */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFMLKEMEkReduced(const _SSFMLKEMParams_t *prm, const uint8_t *ek)
{
    size_t i;

    SSF_REQUIRE(prm != NULL);
    SSF_REQUIRE(ek != NULL);

    for (i = 0; i < (SSF_MLKEM_POLY_BYTES * (size_t)prm->k); i += 3u)
    {
        uint16_t a = (uint16_t)(ek[i] | ((ek[i + 1u] & 0x0Fu) << 8));
        uint16_t b = (uint16_t)((ek[i + 1u] >> 4) | (ek[i + 2u] << 4));

        /* Is either coefficient q or more? */
        if ((a >= SSF_MLKEM_Q) || (b >= SSF_MLKEM_Q))
        {
            /* Yes, ek is not reduced; it is public, so the early exit leaks nothing */
            return false;
        }
    }
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if the H(ek) stored in dk is correct (FIPS 203 7.3 hash check).                  */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFMLKEMDkHashOk(SSFSHA3Context_t *ctx, const _SSFMLKEMParams_t *prm,
                              const uint8_t *dk)
{
    size_t pkeLen;
    size_t ekLen;
    uint8_t h[SSF_MLKEM_SYM_BYTES];

    SSF_REQUIRE(ctx != NULL);
    SSF_REQUIRE(prm != NULL);
    SSF_REQUIRE(dk != NULL);

    pkeLen = SSF_MLKEM_POLY_BYTES * (size_t)prm->k;
    ekLen = pkeLen + SSF_MLKEM_SYM_BYTES;
    SSFSHA3_256Begin(ctx);
    SSFSHA3_256Update(ctx, &dk[pkeLen], ekLen);
    SSFSHA3_256End(ctx, h, sizeof(h));
    return memcmp(h, &dk[pkeLen + ekLen], sizeof(h)) == 0;
}

/* --------------------------------------------------------------------------------------------- */
/* Sizes of a parameter set.                                                                     */
/* --------------------------------------------------------------------------------------------- */
#define _SSF_MLKEM_EK_LEN(prm) ((SSF_MLKEM_POLY_BYTES * (size_t)(prm)->k) + SSF_MLKEM_SYM_BYTES)
#define _SSF_MLKEM_DK_LEN(prm) (((2u * SSF_MLKEM_POLY_BYTES) * (size_t)(prm)->k) + \
                                (3u * SSF_MLKEM_SYM_BYTES))
#define _SSF_MLKEM_C_LEN(prm) (32u * (((size_t)(prm)->du * (prm)->k) + (prm)->dv))

/* --------------------------------------------------------------------------------------------- */
/* Fills buf with len bytes from the port's entropy source; false if none are available.         */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFMLKEMEntropy(uint8_t *bufOut, size_t len)
{
    SSF_REQUIRE(len <= UINT16_MAX);

#if SSF_CONFIG_MLKEM_UNIT_TEST == 1
    /* Is the unit test simulating an entropy failure? */
    if (_ssfmlkemUTEntropyFail)
    {
        /* Yes, fail */
        return false;
    }
#endif
    return SSFPortGetEntropy(bufOut, (uint16_t)len);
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
/* Generates a key pair (FIPS 203 Algorithm 19) as ek and the 64-byte seed d || z.               */
/* --------------------------------------------------------------------------------------------- */
bool SSFMLKEMKeyGen(SSFMLKEMParam_t p, uint8_t *ekOut, size_t ekSize,
                    uint8_t seedOut[SSF_MLKEM_SEED_SIZE])
{
    const _SSFMLKEMParams_t *prm = _SSFMLKEMGetParams(p);
    _SSFMLKEMWork_t w;

    SSF_REQUIRE(ekOut != NULL);
    SSF_REQUIRE(ekSize >= _SSF_MLKEM_EK_LEN(prm));
    SSF_REQUIRE(seedOut != NULL);

    /* Did the entropy source fail? */
    if (!_SSFMLKEMEntropy(seedOut, SSF_MLKEM_SEED_SIZE))
    {
        /* Yes, zero the outputs and fail */
        SSFCryptSecureZero(seedOut, SSF_MLKEM_SEED_SIZE);
        memset(ekOut, 0, _SSF_MLKEM_EK_LEN(prm));
        return false;
    }
    /* No, compute ek only: the seed is the decapsulation key */
    _SSFMLKEMKPKEKeyGen(&w, prm, seedOut, ekOut, NULL, NULL);
    SSFCryptSecureZero(&w, sizeof(w));
    _SSF_MLKEM_SCRUB_HOOK(w);
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Expands a seed d || z to ek and dk (ML-KEM.KeyGen_internal).                                  */
/* --------------------------------------------------------------------------------------------- */
void SSFMLKEMExpandKey(SSFMLKEMParam_t p, const uint8_t seed[SSF_MLKEM_SEED_SIZE], uint8_t *ekOut,
                       size_t ekSize, uint8_t *dkOut, size_t dkSize)
{
    const _SSFMLKEMParams_t *prm = _SSFMLKEMGetParams(p);
    _SSFMLKEMWork_t w;

    SSF_REQUIRE(seed != NULL);
    SSF_REQUIRE(ekOut != NULL);
    SSF_REQUIRE(ekSize >= _SSF_MLKEM_EK_LEN(prm));
    SSF_REQUIRE(dkOut != NULL);
    SSF_REQUIRE(dkSize >= _SSF_MLKEM_DK_LEN(prm));

    _SSFMLKEMKeyGenInternal(&w, prm, seed, &seed[SSF_MLKEM_SYM_BYTES], ekOut, dkOut);
    SSFCryptSecureZero(&w, sizeof(w));
    _SSF_MLKEM_SCRUB_HOOK(w);
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if ek passes the FIPS 203 7.2 encapsulation key check (length, modulus).         */
/* --------------------------------------------------------------------------------------------- */
bool SSFMLKEMCheckEncapsKey(SSFMLKEMParam_t p, const uint8_t *ek, size_t ekLen)
{
    const _SSFMLKEMParams_t *prm = _SSFMLKEMGetParams(p);

    SSF_REQUIRE(ek != NULL);

    return (ekLen == _SSF_MLKEM_EK_LEN(prm)) && _SSFMLKEMEkReduced(prm, ek);
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if dk passes the FIPS 203 7.3 decapsulation key checks (length, hash).           */
/* --------------------------------------------------------------------------------------------- */
bool SSFMLKEMCheckDecapsKey(SSFMLKEMParam_t p, const uint8_t *dk, size_t dkLen)
{
    const _SSFMLKEMParams_t *prm = _SSFMLKEMGetParams(p);
    SSFSHA3Context_t ctx;

    SSF_REQUIRE(dk != NULL);

    return (dkLen == _SSF_MLKEM_DK_LEN(prm)) && _SSFMLKEMDkHashOk(&ctx, prm, dk);
}

/* --------------------------------------------------------------------------------------------- */
/* ML-KEM.Encaps (FIPS 203 Algorithm 20) after the 7.2 check of ek.                              */
/* --------------------------------------------------------------------------------------------- */
bool SSFMLKEMEncaps(SSFMLKEMParam_t p, const uint8_t *ek, size_t ekLen, uint8_t *cOut,
                    size_t cSize, uint8_t keyOut[SSF_MLKEM_SHARED_SIZE])
{
    const _SSFMLKEMParams_t *prm = _SSFMLKEMGetParams(p);
    _SSFMLKEMWork_t w;
    bool ok = false;

    SSF_REQUIRE(ek != NULL);
    SSF_REQUIRE(cOut != NULL);
    SSF_REQUIRE(cSize >= _SSF_MLKEM_C_LEN(prm));
    SSF_REQUIRE(keyOut != NULL);

    /* Does ek pass the 7.2 check, and did the entropy source supply m? */
    if ((ekLen == _SSF_MLKEM_EK_LEN(prm)) && _SSFMLKEMEkReduced(prm, ek) &&
        _SSFMLKEMEntropy(w.m, sizeof(w.m)))
    {
        /* Yes, encapsulate */
        _SSFMLKEMEncapsInternal(&w, prm, ek, w.m, keyOut, cOut);
        ok = true;
    }
    else
    {
        /* No, zero the outputs */
        memset(cOut, 0, _SSF_MLKEM_C_LEN(prm));
        memset(keyOut, 0, SSF_MLKEM_SHARED_SIZE);
    }
    SSFCryptSecureZero(&w, sizeof(w));
    _SSF_MLKEM_SCRUB_HOOK(w);
    return ok;
}

/* --------------------------------------------------------------------------------------------- */
/* ML-KEM.Decaps (FIPS 203 Algorithm 21) after the 7.3 checks of dk and c.                       */
/* --------------------------------------------------------------------------------------------- */
bool SSFMLKEMDecaps(SSFMLKEMParam_t p, const uint8_t *dk, size_t dkLen, const uint8_t *c,
                    size_t cLen, uint8_t keyOut[SSF_MLKEM_SHARED_SIZE])
{
    const _SSFMLKEMParams_t *prm = _SSFMLKEMGetParams(p);
    _SSFMLKEMWork_t w;
    bool ok = false;

    SSF_REQUIRE(dk != NULL);
    SSF_REQUIRE(c != NULL);
    SSF_REQUIRE(keyOut != NULL);

    /* Do c and dk pass the 7.3 checks? */
    if ((cLen == _SSF_MLKEM_C_LEN(prm)) && (dkLen == _SSF_MLKEM_DK_LEN(prm)) &&
        _SSFMLKEMDkHashOk(&w.hash, prm, dk))
    {
        /* Yes, decapsulate */
        _SSFMLKEMDecapsInternal(&w, prm, dk, c, keyOut);
        ok = true;
    }
    else
    {
        /* No, zero the output */
        memset(keyOut, 0, SSF_MLKEM_SHARED_SIZE);
    }
    SSFCryptSecureZero(&w, sizeof(w));
    _SSF_MLKEM_SCRUB_HOOK(w);
    return ok;
}

/* --------------------------------------------------------------------------------------------- */
/* ML-KEM.Decaps with the key as its 64-byte seed d || z, after the 7.3 check of c.              */
/* --------------------------------------------------------------------------------------------- */
bool SSFMLKEMDecapsFromSeed(SSFMLKEMParam_t p, const uint8_t seed[SSF_MLKEM_SEED_SIZE],
                            const uint8_t *c, size_t cLen, uint8_t keyOut[SSF_MLKEM_SHARED_SIZE])
{
    const _SSFMLKEMParams_t *prm = _SSFMLKEMGetParams(p);
    _SSFMLKEMSeedWork_t sw;

    SSF_REQUIRE(seed != NULL);
    SSF_REQUIRE(c != NULL);
    SSF_REQUIRE(keyOut != NULL);

    /* Does c have the wrong length (7.3)? */
    if (cLen != _SSF_MLKEM_C_LEN(prm))
    {
        /* Yes, zero the output and fail */
        memset(keyOut, 0, SSF_MLKEM_SHARED_SIZE);
        return false;
    }
    /* No, decapsulate */
    _SSFMLKEMDecapsFromSeedInternal(&sw, prm, seed, c, keyOut);
    SSFCryptSecureZero(&sw, sizeof(sw));
    _SSF_MLKEM_SCRUB_HOOK(sw);
    return true;
}

#if SSF_CONFIG_MLKEM_UNIT_TEST == 1
/* --------------------------------------------------------------------------------------------- */
/* Unit test seams.                                                                              */
/* --------------------------------------------------------------------------------------------- */
uint32_t _SSFMLKEMUTDivQ(uint32_t x) { return _SSFMLKEMDivQ(x); }
uint16_t _SSFMLKEMUTAdd(uint16_t a, uint16_t b) { return _SSFMLKEMAdd(a, b); }
uint16_t _SSFMLKEMUTSub(uint16_t a, uint16_t b) { return _SSFMLKEMSub(a, b); }
uint16_t _SSFMLKEMUTMul(uint16_t a, uint16_t b) { return _SSFMLKEMMul(a, b); }
const uint16_t *_SSFMLKEMUTGetZetas(void) { return _SSFMLKEMZeta; }
void _SSFMLKEMUTNTT(uint16_t fInOut[SSF_MLKEM_N])
{
    SSF_REQUIRE(fInOut != NULL);

    _SSFMLKEMNTT(fInOut);
}
void _SSFMLKEMUTInvNTT(uint16_t fInOut[SSF_MLKEM_N])
{
    SSF_REQUIRE(fInOut != NULL);

    _SSFMLKEMInvNTT(fInOut);
}
void _SSFMLKEMUTMultiplyNTTs(uint16_t hOut[SSF_MLKEM_N], const uint16_t f[SSF_MLKEM_N],
                             const uint16_t g[SSF_MLKEM_N])
{
    SSF_REQUIRE(hOut != NULL);
    SSF_REQUIRE(f != NULL);
    SSF_REQUIRE(g != NULL);

    memset(hOut, 0, SSF_MLKEM_N * sizeof(uint16_t));
    _SSFMLKEMMultiplyNTTsAcc(hOut, f, g);
}
void _SSFMLKEMUTByteEncode(uint8_t *bytesOut, const uint16_t f[SSF_MLKEM_N], uint8_t d)
{
    SSF_REQUIRE(bytesOut != NULL);
    SSF_REQUIRE(f != NULL);

    _SSFMLKEMByteEncode(bytesOut, f, d);
}
void _SSFMLKEMUTByteDecode(uint16_t fOut[SSF_MLKEM_N], const uint8_t *b, uint8_t d)
{
    SSF_REQUIRE(fOut != NULL);
    SSF_REQUIRE(b != NULL);

    _SSFMLKEMByteDecode(fOut, b, d);
}
uint16_t _SSFMLKEMUTCompress(uint16_t x, uint8_t d) { return _SSFMLKEMCompress(x, d); }
uint16_t _SSFMLKEMUTDecompress(uint16_t y, uint8_t d) { return _SSFMLKEMDecompress(y, d); }
void _SSFMLKEMUTSampleNTT(uint16_t aOut[SSF_MLKEM_N], const uint8_t rho[32], uint8_t j, uint8_t i)
{
    _SSFMLKEMWork_t w;

    SSF_REQUIRE(aOut != NULL);
    SSF_REQUIRE(rho != NULL);

    _SSFMLKEMSampleNTT(&w, aOut, rho, j, i);
    SSFCryptSecureZero(&w, sizeof(w));
}
void _SSFMLKEMUTSampleCBD(uint16_t fOut[SSF_MLKEM_N], const uint8_t s[32], uint8_t n, uint8_t eta)
{
    _SSFMLKEMWork_t w;

    SSF_REQUIRE(fOut != NULL);
    SSF_REQUIRE(s != NULL);
    SSF_REQUIRE((eta == 2u) || (eta == 3u));

    _SSFMLKEMSampleCBD(&w, fOut, s, n, eta);
    SSFCryptSecureZero(&w, sizeof(w));
}
void _SSFMLKEMUTKeyGenInternal(SSFMLKEMParam_t p, const uint8_t d[32], const uint8_t z[32],
                               uint8_t *ekOut, uint8_t *dkOut)
{
    const _SSFMLKEMParams_t *prm = _SSFMLKEMGetParams(p);
    _SSFMLKEMWork_t w;

    SSF_REQUIRE(d != NULL);
    SSF_REQUIRE(z != NULL);
    SSF_REQUIRE(ekOut != NULL);
    SSF_REQUIRE(dkOut != NULL);

    _SSFMLKEMKeyGenInternal(&w, prm, d, z, ekOut, dkOut);
    SSFCryptSecureZero(&w, sizeof(w));
    _SSF_MLKEM_SCRUB_HOOK(w);
}
void _SSFMLKEMUTEncapsInternal(SSFMLKEMParam_t p, const uint8_t *ek, const uint8_t m[32],
                               uint8_t kOut[SSF_MLKEM_SHARED_SIZE], uint8_t *cOut)
{
    const _SSFMLKEMParams_t *prm = _SSFMLKEMGetParams(p);
    _SSFMLKEMWork_t w;

    SSF_REQUIRE(ek != NULL);
    SSF_REQUIRE(m != NULL);
    SSF_REQUIRE(kOut != NULL);
    SSF_REQUIRE(cOut != NULL);

    _SSFMLKEMEncapsInternal(&w, prm, ek, m, kOut, cOut);
    SSFCryptSecureZero(&w, sizeof(w));
    _SSF_MLKEM_SCRUB_HOOK(w);
}
void _SSFMLKEMUTDecapsInternal(SSFMLKEMParam_t p, const uint8_t *dk, const uint8_t *c,
                               uint8_t kOut[SSF_MLKEM_SHARED_SIZE])
{
    const _SSFMLKEMParams_t *prm = _SSFMLKEMGetParams(p);
    _SSFMLKEMWork_t w;

    SSF_REQUIRE(dk != NULL);
    SSF_REQUIRE(c != NULL);
    SSF_REQUIRE(kOut != NULL);

    _SSFMLKEMDecapsInternal(&w, prm, dk, c, kOut);
    SSFCryptSecureZero(&w, sizeof(w));
    _SSF_MLKEM_SCRUB_HOOK(w);
}

#endif /* SSF_CONFIG_MLKEM_UNIT_TEST */
#endif /* SSF_MLKEM_ENABLE */
