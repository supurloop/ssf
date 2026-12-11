/* --------------------------------------------------------------------------------------------- */
/* Small System Framework                                                                        */
/*                                                                                               */
/* ssfslhdsa_ut.c                                                                                */
/* Provides unit test for ssfslhdsa (SLH-DSA, FIPS 205)                                          */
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
#include "ssfslhdsa.h"
#include "ssfsha2.h"
#include "ssfsha3.h"

#if (SSF_CONFIG_HAVE_OPENSSL == 1) && (SSF_CONFIG_SLHDSA_UNIT_TEST == 1)
#include <openssl/opensslv.h>
/* Are the OpenSSL headers 3.5 or later, the first with SLH-DSA? */
#if OPENSSL_VERSION_NUMBER >= 0x30500000L
/* Yes, the OpenSSL oracle can run */
#define SSF_SLHDSA_OSSL_HAVE 1
#include <openssl/evp.h>
#include <openssl/params.h>
#include <openssl/core_names.h>
#else
/* No, it is left out */
#define SSF_SLHDSA_OSSL_HAVE 0
#endif
#else
#define SSF_SLHDSA_OSSL_HAVE 0
#endif

#if SSF_CONFIG_SLHDSA_UNIT_TEST == 1
#if SSF_SLHDSA_ENABLE

/* 1 runs the stored NIST ACVP tests (9 per set, U01); 0 leaves them out (a smaller image). */
#ifndef SSF_SLHDSA_UT_ACVP
#define SSF_SLHDSA_UT_ACVP (1u)
#endif

/* 1 runs every pure and internal ACVP test from build/acvp_slhdsa_full.h, which             */
/* tools/gen_acvp_slhdsa.py --full writes on the host; it is not committed.                   */
#ifndef SSF_SLHDSA_UT_ACVP_FULL
#define SSF_SLHDSA_UT_ACVP_FULL (0u)
#endif

/* 1 runs the OpenSSL oracle (B3) when OpenSSL 3.5 or later is linked; 0 leaves it out. */
#ifndef SSF_SLHDSA_UT_ORACLE
#define SSF_SLHDSA_UT_ORACLE (1u)
#endif

/* Multiplies the oracle's key counts (U03): 1 per run, higher for a task result or audit. */
#ifndef SSF_SLHDSA_UT_ORACLE_SCALE
#define SSF_SLHDSA_UT_ORACLE_SCALE (1u)
#endif

#if (SSF_SLHDSA_UT_ORACLE == 1) && (SSF_SLHDSA_OSSL_HAVE == 1)
#define SSF_SLHDSA_OSSL 1
#else
#define SSF_SLHDSA_OSSL 0
#endif

#if SSF_SLHDSA_UT_ACVP == 1
#if SSF_SLHDSA_UT_ACVP_FULL == 1
#include "../build/acvp_slhdsa_full.h"
#else
#include "acvp_slhdsa.h"
#endif
#endif

#define UT_ADRS SSF_SLHDSA_UT_ADRS_SIZE
#define UT_N_MAX (32u)
#define UT_LEN_MAX (67u)
#define UT_M_MAX (49u)

/* One row of FIPS 205 Table 2 as written in the standard */
typedef struct
{
    SSFSLHDSAParam_t p;
    uint8_t n;
    uint8_t h;
    uint8_t d;
    uint8_t hp;
    uint8_t a;
    uint8_t k;
    uint8_t lgw;
    uint8_t m;
    uint8_t category;
    uint32_t pkSize;
    uint32_t sigSize;
    uint32_t pkMacro;
    uint32_t sigMacro;
} UTTable2_t;

static const UTTable2_t _utTable2[] =
{
    { SSF_SLHDSA_PARAM_SHA2_128S, 16, 63, 7, 9, 12, 14, 4, 30, 1, 32, 7856,
      SSF_SLHDSA_SHA2_128S_PK_SIZE, SSF_SLHDSA_SHA2_128S_SIG_SIZE },
    { SSF_SLHDSA_PARAM_SHA2_128F, 16, 66, 22, 3, 6, 33, 4, 34, 1, 32, 17088,
      SSF_SLHDSA_SHA2_128F_PK_SIZE, SSF_SLHDSA_SHA2_128F_SIG_SIZE },
    { SSF_SLHDSA_PARAM_SHA2_192S, 24, 63, 7, 9, 14, 17, 4, 39, 3, 48, 16224,
      SSF_SLHDSA_SHA2_192S_PK_SIZE, SSF_SLHDSA_SHA2_192S_SIG_SIZE },
    { SSF_SLHDSA_PARAM_SHA2_192F, 24, 66, 22, 3, 8, 33, 4, 42, 3, 48, 35664,
      SSF_SLHDSA_SHA2_192F_PK_SIZE, SSF_SLHDSA_SHA2_192F_SIG_SIZE },
    { SSF_SLHDSA_PARAM_SHA2_256S, 32, 64, 8, 8, 14, 22, 4, 47, 5, 64, 29792,
      SSF_SLHDSA_SHA2_256S_PK_SIZE, SSF_SLHDSA_SHA2_256S_SIG_SIZE },
    { SSF_SLHDSA_PARAM_SHA2_256F, 32, 68, 17, 4, 9, 35, 4, 49, 5, 64, 49856,
      SSF_SLHDSA_SHA2_256F_PK_SIZE, SSF_SLHDSA_SHA2_256F_SIG_SIZE },
    { SSF_SLHDSA_PARAM_SHAKE_128S, 16, 63, 7, 9, 12, 14, 4, 30, 1, 32, 7856,
      SSF_SLHDSA_SHAKE_128S_PK_SIZE, SSF_SLHDSA_SHAKE_128S_SIG_SIZE },
    { SSF_SLHDSA_PARAM_SHAKE_128F, 16, 66, 22, 3, 6, 33, 4, 34, 1, 32, 17088,
      SSF_SLHDSA_SHAKE_128F_PK_SIZE, SSF_SLHDSA_SHAKE_128F_SIG_SIZE },
    { SSF_SLHDSA_PARAM_SHAKE_192S, 24, 63, 7, 9, 14, 17, 4, 39, 3, 48, 16224,
      SSF_SLHDSA_SHAKE_192S_PK_SIZE, SSF_SLHDSA_SHAKE_192S_SIG_SIZE },
    { SSF_SLHDSA_PARAM_SHAKE_192F, 24, 66, 22, 3, 8, 33, 4, 42, 3, 48, 35664,
      SSF_SLHDSA_SHAKE_192F_PK_SIZE, SSF_SLHDSA_SHAKE_192F_SIG_SIZE },
    { SSF_SLHDSA_PARAM_SHAKE_256S, 32, 64, 8, 8, 14, 22, 4, 47, 5, 64, 29792,
      SSF_SLHDSA_SHAKE_256S_PK_SIZE, SSF_SLHDSA_SHAKE_256S_SIG_SIZE },
    { SSF_SLHDSA_PARAM_SHAKE_256F, 32, 68, 17, 4, 9, 35, 4, 49, 5, 64, 49856,
      SSF_SLHDSA_SHAKE_256F_PK_SIZE, SSF_SLHDSA_SHAKE_256F_SIG_SIZE },
};
#define UT_SETS (sizeof(_utTable2) / sizeof(_utTable2[0]))

static uint64_t _utRand = 0x9E3779B97F4A7C15ull;
static uint8_t _utCat[8192];
static uint8_t _utIn[8192];
static uint8_t _utMsg[8192];

/* --------------------------------------------------------------------------------------------- */
/* Returns the next value of a fixed xorshift64 sequence.                                        */
/* --------------------------------------------------------------------------------------------- */
static uint64_t _UTRand64(void)
{
    _utRand ^= (_utRand << 13);
    _utRand ^= (_utRand >> 7);
    _utRand ^= (_utRand << 17);
    return _utRand;
}

/* --------------------------------------------------------------------------------------------- */
/* Fills buf[0..len) from the fixed sequence.                                                    */
/* --------------------------------------------------------------------------------------------- */
static void _UTFill(uint8_t *buf, size_t len)
{
    size_t i;

    for (i = 0; i < len; i++) buf[i] = (uint8_t)_UTRand64();
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if the set's family is built.                                                    */
/* --------------------------------------------------------------------------------------------- */
static bool _UTSetOn(SSFSLHDSAParam_t p)
{
    if (p < SSF_SLHDSA_PARAM_SHAKE_128S) return (SSF_SLHDSA_CONFIG_ENABLE_SHA2 == 1);
    return (SSF_SLHDSA_CONFIG_ENABLE_SHAKE == 1);
}

/* --------------------------------------------------------------------------------------------- */
/* Writes v as a big-endian value of len bytes (FIPS 205 Algorithm 3, toByte).                   */
/* --------------------------------------------------------------------------------------------- */
static void _UTToByte(uint8_t *out, uint64_t v, size_t len)
{
    size_t i;

    for (i = 0; i < len; i++)
    {
        out[len - 1u - i] = (i < 8u) ? (uint8_t)(v >> (8u * i)) : 0u;
    }
}

/* --------------------------------------------------------------------------------------------- */
/* ADRS^c = ADRS[3] || ADRS[8:16] || ADRS[19] || ADRS[20:32] (FIPS 205 11.2).                    */
/* --------------------------------------------------------------------------------------------- */
static void _UTAdrsC(const uint8_t adrs[UT_ADRS], uint8_t out[SSF_SLHDSA_UT_ADRSC_SIZE])
{
    out[0] = adrs[3];
    memcpy(&out[1], &adrs[8], 8u);
    out[9] = adrs[19];
    memcpy(&out[10], &adrs[20], 12u);
}

/* --------------------------------------------------------------------------------------------- */
/* out = Trunc_n(SHA-x(PK.seed || toByte(0, bl - n) || ADRS^c || in)) or, for SHAKE,             */
/* SHAKE256(PK.seed || ADRS || in, 8n): one tweakable hash written out from FIPS 205 11.1, 11.2. */
/* --------------------------------------------------------------------------------------------- */
static void _UTTweak(const UTTable2_t *t, bool big, const uint8_t *pkSeed,
                     const uint8_t adrs[UT_ADRS], const uint8_t *in, size_t inLen, uint8_t *out)
{
    uint8_t full[64];
    size_t at = 0;
    size_t bl = big ? 128u : 64u;

    SSF_ASSERT((bl + SSF_SLHDSA_UT_ADRSC_SIZE + inLen) <= sizeof(_utCat));
    memcpy(_utCat, pkSeed, t->n);
    at = t->n;
    /* Is it a SHAKE set? */
    if (t->p >= SSF_SLHDSA_PARAM_SHAKE_128S)
    {
        /* Yes, PK.seed || ADRS || in */
        memcpy(&_utCat[at], adrs, UT_ADRS);
        at += UT_ADRS;
        memcpy(&_utCat[at], in, inLen);
        at += inLen;
#if SSF_SLHDSA_CONFIG_ENABLE_SHAKE == 1
        SSFSHAKE256(_utCat, at, out, t->n);
#else
        SSF_ASSERT(false); /* Only SHAKE sets come here, and none is built */
#endif
        return;
    }
    /* No, PK.seed padded to a block || ADRS^c || in */
    memset(&_utCat[at], 0, bl - t->n);
    at = bl;
    _UTAdrsC(adrs, &_utCat[at]);
    at += SSF_SLHDSA_UT_ADRSC_SIZE;
    memcpy(&_utCat[at], in, inLen);
    at += inLen;
    if (big) SSFSHA512(_utCat, (uint32_t)at, full, sizeof(full));
    else SSFSHA256(_utCat, (uint32_t)at, full, 32u);
    memcpy(out, full, t->n);
}

/* --------------------------------------------------------------------------------------------- */
/* H_msg(R, PK.seed, PK.root, M) to m bytes, written out from FIPS 205 11.1, 11.2 and the MGF1   */
/* of RFC 8017 B.2.1: T = Hash(mgfSeed || C) for counter C = 0, 1, .., the first m bytes kept.   */
/* --------------------------------------------------------------------------------------------- */
static void _UTHmsg(const UTTable2_t *t, const uint8_t *r, const uint8_t *pkSeed,
                    const uint8_t *pkRoot, const uint8_t *msg, size_t msgLen, uint8_t *out)
{
    uint8_t seed[32u + 32u + 64u + 4u];
    uint8_t full[64];
    size_t at = 0;
    size_t dl;
    size_t done = 0;
    uint32_t c = 0;
    bool big = (t->category != 1u);

    SSF_ASSERT(((3u * t->n) + msgLen) <= sizeof(_utCat));
    memcpy(&_utCat[at], r, t->n); at += t->n;
    memcpy(&_utCat[at], pkSeed, t->n); at += t->n;
    memcpy(&_utCat[at], pkRoot, t->n); at += t->n;
    if (msgLen > 0u) memcpy(&_utCat[at], msg, msgLen);
    at += msgLen;
    /* Is it a SHAKE set? */
    if (t->p >= SSF_SLHDSA_PARAM_SHAKE_128S)
    {
        /* Yes, SHAKE256(R || PK.seed || PK.root || M, 8m) */
#if SSF_SLHDSA_CONFIG_ENABLE_SHAKE == 1
        SSFSHAKE256(_utCat, at, out, t->m);
#else
        SSF_ASSERT(false); /* Only SHAKE sets come here, and none is built */
#endif
        return;
    }
    /* No, MGF1-SHA-x(R || PK.seed || SHA-x(R || PK.seed || PK.root || M), m) */
    dl = big ? 64u : 32u;
    if (big) SSFSHA512(_utCat, (uint32_t)at, full, sizeof(full));
    else SSFSHA256(_utCat, (uint32_t)at, full, 32u);
    memcpy(seed, r, t->n);
    memcpy(&seed[t->n], pkSeed, t->n);
    memcpy(&seed[2u * t->n], full, dl);
    while (done < t->m)
    {
        _UTToByte(&seed[(2u * t->n) + dl], c, 4u);
        if (big) SSFSHA512(seed, (uint32_t)((2u * t->n) + dl + 4u), full, sizeof(full));
        else SSFSHA256(seed, (uint32_t)((2u * t->n) + dl + 4u), full, 32u);
        memcpy(&out[done], full, ((t->m - done) < dl) ? (t->m - done) : dl);
        done += ((t->m - done) < dl) ? (t->m - done) : dl;
        c++;
    }
}

/* --------------------------------------------------------------------------------------------- */
/* base_2b as FIPS 205 Algorithm 4 writes it, into an array.                                     */
/* --------------------------------------------------------------------------------------------- */
static void _UTBase2bAlg4(const uint8_t *x, uint8_t b, uint32_t outLen, uint32_t *out)
{
    uint32_t in = 0;
    uint32_t bits = 0;
    uint32_t total = 0;
    uint32_t o;

    for (o = 0; o < outLen; o++)
    {
        while (bits < b)
        {
            total = (total << 8) + x[in];
            in++;
            bits += 8u;
        }
        bits -= b;
        out[o] = (total >> bits) & ((1ul << b) - 1u);
    }
}

/* --------------------------------------------------------------------------------------------- */
/* The i-th b-bit value of x read one bit at a time, most significant bit first.                 */
/* --------------------------------------------------------------------------------------------- */
static uint32_t _UTBase2bBits(const uint8_t *x, uint8_t b, uint32_t i)
{
    uint32_t v = 0;
    uint32_t pos;
    uint8_t t;

    for (t = 0; t < b; t++)
    {
        pos = (i * b) + t;
        v = (v << 1) | ((x[pos / 8u] >> (7u - (pos % 8u))) & 1u);
    }
    return v;
}

/* --------------------------------------------------------------------------------------------- */
/* The len base-w digits WOTS+ chains are run from: msg, then its checksum (FIPS 205 Algorithm 8 */
/* lines 1..7, w = 16, len2 = 3).                                                                */
/* --------------------------------------------------------------------------------------------- */
static void _UTWotsDigits(const UTTable2_t *t, const uint8_t *msg, uint8_t *digits)
{
    uint32_t v[UT_LEN_MAX];
    uint32_t csum = 0;
    uint8_t cb[2];
    uint32_t i;
    uint32_t len1 = 2u * t->n;

    _UTBase2bAlg4(msg, 4u, len1, v);
    for (i = 0; i < len1; i++) csum += (15u - v[i]);
    csum <<= ((8u - ((3u * 4u) % 8u)) % 8u);
    _UTToByte(cb, csum, 2u);
    _UTBase2bAlg4(cb, 4u, 3u, &v[len1]);
    for (i = 0; i < (len1 + 3u); i++) digits[i] = (uint8_t)v[i];
}

/* --------------------------------------------------------------------------------------------- */
/* chain(X, i, s) as FIPS 205 Algorithm 5 writes it, with F written out.                         */
/* --------------------------------------------------------------------------------------------- */
static void _UTChain(const UTTable2_t *t, const uint8_t *pkSeed, const uint8_t adrsIn[UT_ADRS],
                     const uint8_t *x, uint32_t i, uint32_t s, uint8_t *out)
{
    uint8_t adrs[UT_ADRS];
    uint8_t tmp[UT_N_MAX];
    uint32_t j;

    memcpy(adrs, adrsIn, UT_ADRS);
    memcpy(tmp, x, t->n);
    for (j = i; j < (i + s); j++)
    {
        _UTToByte(&adrs[28], j, 4u);
        _UTTweak(t, false, pkSeed, adrs, tmp, t->n, tmp);
    }
    memcpy(out, tmp, t->n);
}

/* --------------------------------------------------------------------------------------------- */
/* A1: the parameter table against FIPS 205 Table 2 and the values derived from it.              */
/* --------------------------------------------------------------------------------------------- */
static void _UTA1Params(void)
{
    SSFSLHDSAUTParams_t got;
    const UTTable2_t *t;
    uint32_t i;
    uint32_t len;

    for (i = 0; i < UT_SETS; i++)
    {
        t = &_utTable2[i];
        SSF_ASSERT(t->p == (SSFSLHDSAParam_t)i);
        SSF_ASSERT(t->pkMacro == t->pkSize);
        SSF_ASSERT(t->sigMacro == t->sigSize);
        SSF_ASSERT(t->h == (t->d * t->hp));
        len = (2u * t->n) + 3u;
        /* Algorithm 20 line 1: |SIG| = (1 + k(1 + a) + h + d len) n */
        SSF_ASSERT(t->sigSize == ((1u + (t->k * (1u + t->a)) + t->h + (t->d * len)) * t->n));
        SSF_ASSERT(t->pkSize == (2u * t->n));
        SSF_ASSERT(t->pkSize <= SSF_SLHDSA_PK_SIZE_MAX);
        SSF_ASSERT(t->sigSize <= SSF_SLHDSA_SIG_SIZE_MAX);
        if (!_UTSetOn(t->p)) continue;

        memset(&got, 0xA5, sizeof(got));
        _SSFSLHDSAUTGetParams(t->p, &got);
        SSF_ASSERT(got.n == t->n);
        SSF_ASSERT(got.h == t->h);
        SSF_ASSERT(got.d == t->d);
        SSF_ASSERT(got.hp == t->hp);
        SSF_ASSERT(got.a == t->a);
        SSF_ASSERT(got.k == t->k);
        SSF_ASSERT(got.m == t->m);
        SSF_ASSERT(got.len == len);
        SSF_ASSERT(got.shake == ((t->p >= SSF_SLHDSA_PARAM_SHAKE_128S) ? 1u : 0u));
        SSF_ASSERT(got.category == t->category);
        SSF_ASSERT(got.sigSize == t->sigSize);
        /* Algorithm 20 lines 7..9 */
        SSF_ASSERT(got.mdSize == (((uint32_t)t->k * t->a) + 7u) / 8u);
        SSF_ASSERT(got.treeSize == (((uint32_t)t->h - t->hp) + 7u) / 8u);
        SSF_ASSERT(got.leafSize == ((uint32_t)t->hp + 7u) / 8u);
        SSF_ASSERT((got.mdSize + got.treeSize + got.leafSize) == t->m);
    }
}

/* --------------------------------------------------------------------------------------------- */
/* A2: every ADRS setter and getter against FIPS 205 Table 1 written out; ADRS^c (11.2).         */
/* --------------------------------------------------------------------------------------------- */
static void _UTA2Adrs(void)
{
    static const uint64_t vals[] = { 0u, 1u, 0x12345678u, 0xFFFFFFFFu,
                                     0x0123456789ABCDEFull, 0xFFFFFFFFFFFFFFFFull };
    uint8_t adrs[UT_ADRS];
    uint8_t exp[UT_ADRS];
    uint8_t c[SSF_SLHDSA_UT_ADRSC_SIZE];
    uint8_t ce[SSF_SLHDSA_UT_ADRSC_SIZE];
    uint32_t i;
    uint32_t r;
    uint8_t f;

    for (f = 0; f <= SSF_SLHDSA_UT_ADRS_HASH; f++)
    {
        for (i = 0; i < (sizeof(vals) / sizeof(vals[0])); i++)
        {
            /* Fields of 4 bytes take only 32-bit values; the tree address takes 64 */
            if ((f != SSF_SLHDSA_UT_ADRS_TREE) && (vals[i] > 0xFFFFFFFFu)) continue;
            _UTFill(adrs, sizeof(adrs));
            memcpy(exp, adrs, sizeof(exp));
            switch (f)
            {
            case SSF_SLHDSA_UT_ADRS_LAYER: _UTToByte(&exp[0], vals[i], 4u); break;
            case SSF_SLHDSA_UT_ADRS_TREE: _UTToByte(&exp[4], vals[i], 12u); break;
            case SSF_SLHDSA_UT_ADRS_TYPE_AND_CLEAR:
                _UTToByte(&exp[16], vals[i], 4u);
                memset(&exp[20], 0, 12u);
                break;
            case SSF_SLHDSA_UT_ADRS_KEY_PAIR: _UTToByte(&exp[20], vals[i], 4u); break;
            case SSF_SLHDSA_UT_ADRS_CHAIN: _UTToByte(&exp[24], vals[i], 4u); break;
            default: _UTToByte(&exp[28], vals[i], 4u); break;
            }
            _SSFSLHDSAUTAdrsSet(adrs, f, vals[i]);
            SSF_ASSERT(memcmp(adrs, exp, sizeof(exp)) == 0);
        }
    }
    /* The tree address's top 4 bytes are always written as zero */
    memset(adrs, 0xFF, sizeof(adrs));
    _SSFSLHDSAUTAdrsSet(adrs, SSF_SLHDSA_UT_ADRS_TREE, 0xFFFFFFFFFFFFFFFFull);
    SSF_ASSERT((adrs[4] == 0u) && (adrs[5] == 0u) && (adrs[6] == 0u) && (adrs[7] == 0u));

    for (r = 0; r < 64u; r++)
    {
        _UTFill(adrs, sizeof(adrs));
        SSF_ASSERT(_SSFSLHDSAUTAdrsGet(adrs, SSF_SLHDSA_UT_ADRS_KEY_PAIR) ==
                   ((((uint32_t)adrs[20]) << 24) | (((uint32_t)adrs[21]) << 16) |
                    (((uint32_t)adrs[22]) << 8) | adrs[23]));
        SSF_ASSERT(_SSFSLHDSAUTAdrsGet(adrs, SSF_SLHDSA_UT_ADRS_HASH) ==
                   ((((uint32_t)adrs[28]) << 24) | (((uint32_t)adrs[29]) << 16) |
                    (((uint32_t)adrs[30]) << 8) | adrs[31]));
        _UTAdrsC(adrs, ce);
        memset(c, 0xA5, sizeof(c));
        _SSFSLHDSAUTAdrsC(adrs, c);
        SSF_ASSERT(memcmp(c, ce, sizeof(c)) == 0);
    }
    /* ADRS^c by position: every byte of ADRS marked with its index */
    for (i = 0; i < UT_ADRS; i++) adrs[i] = (uint8_t)i;
    _SSFSLHDSAUTAdrsC(adrs, c);
    SSF_ASSERT(c[0] == 3u);
    for (i = 0; i < 8u; i++) SSF_ASSERT(c[1u + i] == (8u + i));
    SSF_ASSERT(c[9] == 19u);
    for (i = 0; i < 12u; i++) SSF_ASSERT(c[10u + i] == (20u + i));
}

/* --------------------------------------------------------------------------------------------- */
/* A3: base_2b against two references; the WOTS+ digits and checksum.                           */
/* --------------------------------------------------------------------------------------------- */
static void _UTA3Base2b(void)
{
    static const uint8_t bs[] = { 4u, 6u, 8u, 9u, 12u, 14u };
    uint8_t x[64];
    uint32_t ref[(64u * 8u) / 4u];
    uint8_t digits[UT_LEN_MAX];
    uint8_t exp[UT_LEN_MAX];
    uint32_t outLen;
    uint32_t r;
    uint32_t i;
    uint32_t bi;
    uint32_t s;
    uint32_t csum;
    const UTTable2_t *t;

    for (r = 0; r < 34u; r++)
    {
        /* Random input, then all zeros, all ones and alternating bits */
        if (r < 30u) _UTFill(x, sizeof(x));
        else memset(x, (r == 30u) ? 0x00 : ((r == 31u) ? 0xFF : ((r == 32u) ? 0xAA : 0x55)),
                    sizeof(x));
        for (bi = 0; bi < sizeof(bs); bi++)
        {
            outLen = (uint32_t)((sizeof(x) * 8u) / bs[bi]);
            _UTBase2bAlg4(x, bs[bi], outLen, ref);
            for (i = 0; i < outLen; i++)
            {
                SSF_ASSERT(ref[i] == _UTBase2bBits(x, bs[bi], i));
                SSF_ASSERT(_SSFSLHDSAUTBase2b(x, bs[bi], i) == ref[i]);
            }
        }
    }

    for (s = 0; s < UT_SETS; s++)
    {
        t = &_utTable2[s];
        if (!_UTSetOn(t->p)) continue;
        for (r = 0; r < 18u; r++)
        {
            /* Random messages, then the maximum (all 0x00) and minimum (all 0xFF) checksum */
            if (r < 16u) _UTFill(x, t->n);
            else memset(x, (r == 16u) ? 0x00 : 0xFF, t->n);
            _UTWotsDigits(t, x, exp);
            memset(digits, 0xA5, sizeof(digits));
            _SSFSLHDSAUTWotsDigits(t->p, x, digits);
            SSF_ASSERT(memcmp(digits, exp, (2u * t->n) + 3u) == 0);
            if (r == 16u)
            {
                csum = 15u * 2u * t->n;
                SSF_ASSERT(digits[2u * t->n] == ((csum >> 8) & 15u));
                SSF_ASSERT(digits[(2u * t->n) + 1u] == ((csum >> 4) & 15u));
                SSF_ASSERT(digits[(2u * t->n) + 2u] == (csum & 15u));
            }
            if (r == 17u)
            {
                for (i = 0; i < ((2u * t->n) + 3u); i++)
                {
                    SSF_ASSERT(digits[i] == ((i < (2u * t->n)) ? 15u : 0u));
                }
            }
        }
    }
}

/* --------------------------------------------------------------------------------------------- */
/* A4: F, H, T and H_msg of every enabled set against the plain FIPS 205 definitions.            */
/* --------------------------------------------------------------------------------------------- */
static void _UTA4Hashes(void)
{
    static const size_t pieces[] = { 1u, 3u, 7u, 64u, 5000u };
    static const size_t msgLens[] = { 0u, 1u, 55u, 56u, 63u, 64u, 111u, 112u, 127u, 128u, 135u,
                                      136u, 137u, 1000u, 3000u };
    uint8_t pkSeed[UT_N_MAX];
    uint8_t pkRoot[UT_N_MAX];
    uint8_t r[UT_N_MAX];
    uint8_t adrs[UT_ADRS];
    uint8_t got[UT_M_MAX + 1u];
    uint8_t exp[UT_M_MAX + 1u];
    const UTTable2_t *t;
    size_t inLens[4];
    uint32_t s;
    uint32_t rep;
    uint32_t i;
    uint32_t j;
    bool big;

    for (s = 0; s < UT_SETS; s++)
    {
        t = &_utTable2[s];
        if (!_UTSetOn(t->p)) continue;
        big = (t->p < SSF_SLHDSA_PARAM_SHAKE_128S) && (t->category != 1u);
        for (rep = 0; rep < 8u; rep++)
        {
            _UTFill(pkSeed, t->n);
            _UTFill(adrs, sizeof(adrs));
            _UTFill(_utIn, sizeof(_utIn));

            /* F: SHA-256 in every SHA2 category */
            _UTTweak(t, false, pkSeed, adrs, _utIn, t->n, exp);
            memset(got, 0xA5, sizeof(got));
            _SSFSLHDSAUTF(t->p, pkSeed, adrs, _utIn, got);
            SSF_ASSERT(memcmp(got, exp, t->n) == 0);

            /* H: SHA-512 in categories 3 and 5 */
            _UTTweak(t, big, pkSeed, adrs, _utIn, 2u * t->n, exp);
            memset(got, 0xA5, sizeof(got));
            _SSFSLHDSAUTH(t->p, pkSeed, adrs, _utIn, &_utIn[t->n], got);
            SSF_ASSERT(memcmp(got, exp, t->n) == 0);

            /* T over one value, the WOTS+ chain ends (len) and the FORS roots (k) */
            inLens[0] = t->n;
            inLens[1] = (size_t)((2u * t->n) + 3u) * t->n;
            inLens[2] = (size_t)t->k * t->n;
            inLens[3] = 0x101u;
            for (i = 0; i < 4u; i++)
            {
                _UTTweak(t, big, pkSeed, adrs, _utIn, inLens[i], exp);
                for (j = 0; j < (sizeof(pieces) / sizeof(pieces[0])); j++)
                {
                    memset(got, 0xA5, sizeof(got));
                    _SSFSLHDSAUTT(t->p, pkSeed, adrs, _utIn, inLens[i], pieces[j], got);
                    SSF_ASSERT(memcmp(got, exp, t->n) == 0);
                }
            }
        }

        /* H_msg over messages around every block and rate boundary */
        for (i = 0; i < (sizeof(msgLens) / sizeof(msgLens[0])); i++)
        {
            _UTFill(r, t->n);
            _UTFill(pkSeed, t->n);
            _UTFill(pkRoot, t->n);
            _UTFill(_utMsg, msgLens[i]);
            _UTHmsg(t, r, pkSeed, pkRoot, _utMsg, msgLens[i], exp);
            for (j = 0; j < (sizeof(pieces) / sizeof(pieces[0])); j++)
            {
                memset(got, 0xA5, sizeof(got));
                _SSFSLHDSAUTHmsg(t->p, r, pkSeed, pkRoot, (msgLens[i] == 0u) ? NULL : _utMsg,
                                 msgLens[i], pieces[j], got);
                SSF_ASSERT(memcmp(got, exp, t->m) == 0);
                SSF_ASSERT(got[t->m] == 0xA5u);
            }
        }
    }
}

/* --------------------------------------------------------------------------------------------- */
/* A5: chain against Algorithm 5 written out, and chain(chain(x, i, s1), i + s1, s2) =           */
/* chain(x, i, s1 + s2); s = 0 returns x.                                                        */
/* --------------------------------------------------------------------------------------------- */
static void _UTA5Chain(void)
{
    uint8_t pkSeed[UT_N_MAX];
    uint8_t adrs[UT_ADRS];
    uint8_t x[UT_N_MAX];
    uint8_t a[UT_N_MAX];
    uint8_t b[UT_N_MAX];
    uint8_t exp[UT_N_MAX];
    const UTTable2_t *t;
    uint32_t s;
    uint32_t i;
    uint32_t s1;
    uint32_t s2;

    for (s = 0; s < UT_SETS; s++)
    {
        t = &_utTable2[s];
        if (!_UTSetOn(t->p)) continue;
        _UTFill(pkSeed, t->n);
        _UTFill(adrs, sizeof(adrs));
        _UTFill(x, t->n);
        for (i = 0; i < 16u; i++)
        {
            for (s1 = 0; (i + s1) < 16u; s1++)
            {
                _UTChain(t, pkSeed, adrs, x, i, s1, exp);
                _SSFSLHDSAUTChain(t->p, pkSeed, adrs, x, (uint8_t)i, (uint8_t)s1, a);
                SSF_ASSERT(memcmp(a, exp, t->n) == 0);
                if (s1 == 0u) SSF_ASSERT(memcmp(a, x, t->n) == 0);
                /* Only a few splits per start: the reference above covers every (i, s) */
                if ((s1 % 5u) != 1u) continue;
                for (s2 = 0; (i + s1 + s2) < 16u; s2 += 3u)
                {
                    _SSFSLHDSAUTChain(t->p, pkSeed, adrs, a, (uint8_t)(i + s1), (uint8_t)s2, b);
                    _SSFSLHDSAUTChain(t->p, pkSeed, adrs, x, (uint8_t)i, (uint8_t)(s1 + s2), exp);
                    SSF_ASSERT(memcmp(b, exp, t->n) == 0);
                }
            }
        }
    }
}

/* --------------------------------------------------------------------------------------------- */
/* A6: wots_pkFromSig against Algorithms 5 and 8 written out with every chain end kept.          */
/* --------------------------------------------------------------------------------------------- */
static void _UTA6Wots(void)
{
    uint8_t pkSeed[UT_N_MAX];
    uint8_t adrs[UT_ADRS];
    uint8_t pkAdrs[UT_ADRS];
    uint8_t chainAdrs[UT_ADRS];
    uint8_t msg[UT_N_MAX];
    uint8_t digits[UT_LEN_MAX];
    uint8_t got[UT_N_MAX];
    uint8_t exp[UT_N_MAX];
    uint8_t *sig = _utIn;
    uint8_t *ends = &_utIn[UT_LEN_MAX * UT_N_MAX];
    const UTTable2_t *t;
    uint32_t len;
    uint32_t s;
    uint32_t rep;
    uint32_t i;

    for (s = 0; s < UT_SETS; s++)
    {
        t = &_utTable2[s];
        if (!_UTSetOn(t->p)) continue;
        len = (2u * t->n) + 3u;
        for (rep = 0; rep < 6u; rep++)
        {
            _UTFill(pkSeed, t->n);
            _UTFill(sig, (size_t)len * t->n);
            if (rep < 4u) _UTFill(msg, t->n);
            else memset(msg, (rep == 4u) ? 0x00 : 0xFF, t->n);
            /* A WOTS_HASH address: layer, tree and key pair set, chain and hash cleared */
            _UTFill(adrs, sizeof(adrs));
            adrs[0] = 0; adrs[1] = 0; adrs[2] = 0;
            memset(&adrs[4], 0, 4u);
            _UTToByte(&adrs[16], 0u, 4u);
            memset(&adrs[24], 0, 8u);

            _UTWotsDigits(t, msg, digits);
            memcpy(chainAdrs, adrs, sizeof(chainAdrs));
            for (i = 0; i < len; i++)
            {
                _UTToByte(&chainAdrs[24], i, 4u);
                _UTChain(t, pkSeed, chainAdrs, &sig[(size_t)i * t->n], digits[i],
                         15u - digits[i], &ends[(size_t)i * t->n]);
            }
            /* wotspkADRS: type WOTS_PK, the key pair kept */
            memcpy(pkAdrs, adrs, sizeof(pkAdrs));
            _UTToByte(&pkAdrs[16], 1u, 4u);
            memset(&pkAdrs[20], 0, 12u);
            memcpy(&pkAdrs[20], &adrs[20], 4u);
            _UTTweak(t, (t->p < SSF_SLHDSA_PARAM_SHAKE_128S) && (t->category != 1u), pkSeed,
                     pkAdrs, ends, (size_t)len * t->n, exp);

            memset(got, 0xA5, sizeof(got));
            _SSFSLHDSAUTWotsPkFromSig(t->p, pkSeed, adrs, sig, msg, got);
            SSF_ASSERT(memcmp(got, exp, t->n) == 0);
        }
    }
}

/* --------------------------------------------------------------------------------------------- */
/* T02: verification                                                                             */
/* --------------------------------------------------------------------------------------------- */
static uint8_t _utSig[SSF_SLHDSA_SIG_SIZE_MAX + 1u];
static uint8_t _utPk[SSF_SLHDSA_PK_SIZE_MAX];
static uint8_t _utCtx[SSF_SLHDSA_CTX_MAX_SIZE + 1u];

/* --------------------------------------------------------------------------------------------- */
/* Returns the set's public key and signature sizes.                                             */
/* --------------------------------------------------------------------------------------------- */
static const UTTable2_t *_UTRow(SSFSLHDSAParam_t p)
{
    SSF_ASSERT((p > SSF_SLHDSA_PARAM_MIN) && (p < SSF_SLHDSA_PARAM_MAX));
    return &_utTable2[p];
}

/* --------------------------------------------------------------------------------------------- */
/* Verifies through Begin / Update / End with the message in pieces chosen by mode: 0 one piece, */
/* 1 single bytes, 2 random sizes, 3 random sizes with empty updates between, 4 a NULL empty     */
/* update first then one piece, 5 two halves. Returns End's verdict (false if Begin refused).    */
/* --------------------------------------------------------------------------------------------- */
static bool _UTStream(SSFSLHDSAParam_t p, const uint8_t *pk, size_t pkLen, const uint8_t *msg,
                      size_t msgLen, const uint8_t *ctx, size_t ctxLen, const uint8_t *sig,
                      size_t sigLen, uint8_t mode)
{
    SSFSLHDSAContext_t c;
    size_t at = 0;
    size_t step;
    uint32_t i;

    memset(&c, 0, sizeof(c));
    if (!SSFSLHDSAVerifyBegin(&c, p, pk, pkLen, ctx, ctxLen, sig, sigLen))
    {
        /* A refused Begin leaves a failed context: Update is ignored, End returns false and */
        /* wipes it                                                                          */
        SSFSLHDSAVerifyUpdate(&c, msg, msgLen);
        SSF_ASSERT(SSFSLHDSAVerifyEnd(&c, pk, pkLen, sig, sigLen) == false);
        for (i = 0; i < sizeof(c); i++) SSF_ASSERT(((const uint8_t *)&c)[i] == 0u);
        return false;
    }
    if (mode == 4u) SSFSLHDSAVerifyUpdate(&c, NULL, 0);
    while (at < msgLen)
    {
        switch (mode)
        {
        case 1u: step = 1u; break;
        case 2u: case 3u: step = 1u + (size_t)(_UTRand64() % 700u); break;
        case 5u: step = (msgLen + 1u) / 2u; break;
        default: step = msgLen; break;
        }
        if (step > (msgLen - at)) step = msgLen - at;
        SSFSLHDSAVerifyUpdate(&c, &msg[at], step);
        if (mode == 3u) SSFSLHDSAVerifyUpdate(&c, &msg[at], 0);
        at += step;
    }
    return SSFSLHDSAVerifyEnd(&c, pk, pkLen, sig, sigLen);
}

#if SSF_SLHDSA_UT_ACVP == 1
/* The ACVP tests of each set */
typedef struct
{
    SSFSLHDSAParam_t p;
    const SSFSLHDSAACVPTest_t *tests;
    uint32_t count;
} UTAcvpSet_t;

static const UTAcvpSet_t _utAcvp[] =
{
#if SSF_SLHDSA_CONFIG_ENABLE_SHA2 == 1
    { SSF_SLHDSA_PARAM_SHA2_128S, _acvpSLHDSASHA2128S, SSF_ACVP_SLHDSA_SHA2_128S_COUNT },
    { SSF_SLHDSA_PARAM_SHA2_128F, _acvpSLHDSASHA2128F, SSF_ACVP_SLHDSA_SHA2_128F_COUNT },
    { SSF_SLHDSA_PARAM_SHA2_192S, _acvpSLHDSASHA2192S, SSF_ACVP_SLHDSA_SHA2_192S_COUNT },
    { SSF_SLHDSA_PARAM_SHA2_192F, _acvpSLHDSASHA2192F, SSF_ACVP_SLHDSA_SHA2_192F_COUNT },
    { SSF_SLHDSA_PARAM_SHA2_256S, _acvpSLHDSASHA2256S, SSF_ACVP_SLHDSA_SHA2_256S_COUNT },
    { SSF_SLHDSA_PARAM_SHA2_256F, _acvpSLHDSASHA2256F, SSF_ACVP_SLHDSA_SHA2_256F_COUNT },
#endif
#if SSF_SLHDSA_CONFIG_ENABLE_SHAKE == 1
    { SSF_SLHDSA_PARAM_SHAKE_128S, _acvpSLHDSASHAKE128S, SSF_ACVP_SLHDSA_SHAKE_128S_COUNT },
    { SSF_SLHDSA_PARAM_SHAKE_128F, _acvpSLHDSASHAKE128F, SSF_ACVP_SLHDSA_SHAKE_128F_COUNT },
    { SSF_SLHDSA_PARAM_SHAKE_192S, _acvpSLHDSASHAKE192S, SSF_ACVP_SLHDSA_SHAKE_192S_COUNT },
    { SSF_SLHDSA_PARAM_SHAKE_192F, _acvpSLHDSASHAKE192F, SSF_ACVP_SLHDSA_SHAKE_192F_COUNT },
    { SSF_SLHDSA_PARAM_SHAKE_256S, _acvpSLHDSASHAKE256S, SSF_ACVP_SLHDSA_SHAKE_256S_COUNT },
    { SSF_SLHDSA_PARAM_SHAKE_256F, _acvpSLHDSASHAKE256F, SSF_ACVP_SLHDSA_SHAKE_256F_COUNT },
#endif
};
#define UT_ACVP_SETS (sizeof(_utAcvp) / sizeof(_utAcvp[0]))

/* --------------------------------------------------------------------------------------------- */
/* B1, B2: the ACVP sigVer tests (pure through Verify and the stream, internal through the M'    */
/* seam) and the sigGen signatures, each with its expected result.                               */
/* --------------------------------------------------------------------------------------------- */
static void _UTB1Acvp(void)
{
    const SSFSLHDSAACVPTest_t *t;
    const UTTable2_t *row;
    uint32_t s;
    uint32_t i;
    uint32_t pass = 0;
    uint32_t fail = 0;

    for (s = 0; s < UT_ACVP_SETS; s++)
    {
        row = _UTRow(_utAcvp[s].p);
        for (i = 0; i < _utAcvp[s].count; i++)
        {
            t = &_utAcvp[s].tests[i];
            /* Is it the pure (external) form? */
            if (t->iface == SSF_ACVP_SLHDSA_IFACE_PURE)
            {
                /* Yes, one-shot and streamed */
                SSF_ASSERT(SSFSLHDSAVerify(_utAcvp[s].p, t->pk, row->pkSize, t->msg, t->msgLen,
                                           t->ctx, t->ctxLen, t->sig, t->sigLen) == t->pass);
                SSF_ASSERT(_UTStream(_utAcvp[s].p, t->pk, row->pkSize, t->msg, t->msgLen,
                                     t->ctx, t->ctxLen, t->sig, t->sigLen,
                                     (uint8_t)(i % 6u)) == t->pass);
            }
            else
            {
                /* No, internal: M' given */
                SSF_ASSERT(_SSFSLHDSAUTVerifyInternal(_utAcvp[s].p, t->pk, row->pkSize, t->msg,
                                                      t->msgLen, t->sig, t->sigLen, NULL) ==
                           t->pass);
            }
            if (t->pass) pass++;
            else fail++;
        }
    }
    SSF_ASSERT((pass > 0u) && (fail > 0u));
}

/* --------------------------------------------------------------------------------------------- */
/* Returns the first valid pure ACVP test of set entry s.                                        */
/* --------------------------------------------------------------------------------------------- */
static const SSFSLHDSAACVPTest_t *_UTValid(uint32_t s)
{
    uint32_t i;

    for (i = 0; i < _utAcvp[s].count; i++)
    {
        if ((_utAcvp[s].tests[i].pass) &&
            (_utAcvp[s].tests[i].iface == SSF_ACVP_SLHDSA_IFACE_PURE) &&
            (_utAcvp[s].tests[i].msgLen > 0u))
        {
            return &_utAcvp[s].tests[i];
        }
    }
    SSF_ASSERT(false);
    return NULL;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns the first valid internal ACVP test of set entry s.                                    */
/* --------------------------------------------------------------------------------------------- */
static const SSFSLHDSAACVPTest_t *_UTValidInternal(uint32_t s)
{
    uint32_t i;

    for (i = 0; i < _utAcvp[s].count; i++)
    {
        if ((_utAcvp[s].tests[i].pass) &&
            (_utAcvp[s].tests[i].iface == SSF_ACVP_SLHDSA_IFACE_INTERNAL))
        {
            return &_utAcvp[s].tests[i];
        }
    }
    SSF_ASSERT(false);
    return NULL;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if the valid test t verifies with bit 0 of byte at of the signature flipped.     */
/* --------------------------------------------------------------------------------------------- */
static bool _UTSigFlip(SSFSLHDSAParam_t p, const SSFSLHDSAACVPTest_t *t, size_t at)
{
    const UTTable2_t *row = _UTRow(p);

    SSF_ASSERT(at < t->sigLen);
    memcpy(_utSig, t->sig, t->sigLen);
    _utSig[at] ^= 1u;
    return SSFSLHDSAVerify(p, t->pk, row->pkSize, t->msg, t->msgLen, t->ctx, t->ctxLen, _utSig,
                           t->sigLen);
}

/* --------------------------------------------------------------------------------------------- */
/* B4: refusals from one valid signature per set: one bit of each part of the signature, every   */
/* byte of pk, the ends of the message and context, wrong lengths, a context string over 255     */
/* bytes, another set, another context.                                                          */
/* --------------------------------------------------------------------------------------------- */
static void _UTB4Refuse(void)
{
    SSFSLHDSAContext_t c;
    const SSFSLHDSAACVPTest_t *t;
    const UTTable2_t *row;
    const UTTable2_t *other;
    SSFSLHDSAParam_t p;
    size_t n;
    size_t len;
    size_t fors;
    size_t ht;
    size_t xmss;
    size_t offs[12];
    uint32_t s;
    uint32_t i;

    for (s = 0; s < UT_ACVP_SETS; s++)
    {
        p = _utAcvp[s].p;
        row = _UTRow(p);
        t = _UTValid(s);
        SSF_ASSERT(SSFSLHDSAVerify(p, t->pk, row->pkSize, t->msg, t->msgLen, t->ctx, t->ctxLen,
                                   t->sig, t->sigLen) == true);
        /* A context string over 255 bytes is refused (FIPS 205 Algorithm 24 lines 1..3), the */
        /* context left failed, and a new Begin may follow                                     */
        SSF_ASSERT(SSFSLHDSAVerify(p, t->pk, row->pkSize, t->msg, t->msgLen, _utCtx,
                                   SSF_SLHDSA_CTX_MAX_SIZE + 1u, t->sig, t->sigLen) == false);
        memset(&c, 0xA5, sizeof(c));
        SSF_ASSERT(SSFSLHDSAVerifyBegin(&c, p, t->pk, row->pkSize, _utCtx,
                                        SSF_SLHDSA_CTX_MAX_SIZE + 1u, t->sig, t->sigLen) == false);
        SSF_ASSERT(SSFSLHDSAVerifyBegin(&c, p, t->pk, row->pkSize, _utCtx, SSF_SLHDSA_CTX_MAX_SIZE,
                                        t->sig, t->sigLen) == true);
        SSFSLHDSADeInit(&c);
        n = row->n;
        len = (2u * n) + 3u;
        fors = n;
        ht = n + ((size_t)row->k * (1u + row->a) * n);
        xmss = ((size_t)row->hp + len) * n;
        /* R; FORS secret value and path node of the first and last tree; the first and last */
        /* layer's WOTS+ chain value and XMSS path node; the last byte                        */
        offs[0] = 0;
        offs[1] = fors;
        offs[2] = fors + n;
        offs[3] = fors + (((size_t)row->k - 1u) * (1u + row->a) * n);
        offs[4] = ht - 1u;
        offs[5] = ht;
        offs[6] = ht + (len * n);
        offs[7] = ht + (((size_t)row->d - 1u) * xmss);
        offs[8] = ht + (((size_t)row->d - 1u) * xmss) + (len * n) + (((size_t)row->hp - 1u) * n);
        offs[9] = ht + (len * n) - 1u;
        offs[10] = ht + (((size_t)row->d - 1u) * xmss) + (len * n) - 1u;
        offs[11] = t->sigLen - 1u;
        SSF_ASSERT(offs[8] == (t->sigLen - n));
        for (i = 0; i < (sizeof(offs) / sizeof(offs[0])); i++)
        {
            SSF_ASSERT(_UTSigFlip(p, t, offs[i]) == false);
        }

        /* Every byte of pk */
        for (i = 0; i < row->pkSize; i++)
        {
            memcpy(_utPk, t->pk, row->pkSize);
            _utPk[i] ^= 0x80u;
            SSF_ASSERT(SSFSLHDSAVerify(p, _utPk, row->pkSize, t->msg, t->msgLen, t->ctx,
                                       t->ctxLen, t->sig, t->sigLen) == false);
        }

        /* The first and last byte of the message and of the context; a shorter context */
        SSF_ASSERT(t->msgLen <= sizeof(_utMsg));
        memcpy(_utMsg, t->msg, t->msgLen);
        _utMsg[0] ^= 1u;
        SSF_ASSERT(SSFSLHDSAVerify(p, t->pk, row->pkSize, _utMsg, t->msgLen, t->ctx, t->ctxLen,
                                   t->sig, t->sigLen) == false);
        _utMsg[0] ^= 1u;
        _utMsg[t->msgLen - 1u] ^= 1u;
        SSF_ASSERT(SSFSLHDSAVerify(p, t->pk, row->pkSize, _utMsg, t->msgLen, t->ctx, t->ctxLen,
                                   t->sig, t->sigLen) == false);
        SSF_ASSERT(SSFSLHDSAVerify(p, t->pk, row->pkSize, t->msg, t->msgLen - 1u, t->ctx,
                                   t->ctxLen, t->sig, t->sigLen) == false);
        /* Has it a context string? */
        if (t->ctxLen > 0u)
        {
            /* Yes */
            memcpy(_utCtx, t->ctx, t->ctxLen);
            _utCtx[0] ^= 1u;
            SSF_ASSERT(SSFSLHDSAVerify(p, t->pk, row->pkSize, t->msg, t->msgLen, _utCtx, t->ctxLen,
                                       t->sig, t->sigLen) == false);
            _utCtx[0] ^= 1u;
            _utCtx[t->ctxLen - 1u] ^= 1u;
            SSF_ASSERT(SSFSLHDSAVerify(p, t->pk, row->pkSize, t->msg, t->msgLen, _utCtx, t->ctxLen,
                                       t->sig, t->sigLen) == false);
            SSF_ASSERT(SSFSLHDSAVerify(p, t->pk, row->pkSize, t->msg, t->msgLen, t->ctx,
                                       t->ctxLen - 1u, t->sig, t->sigLen) == false);
            SSF_ASSERT(SSFSLHDSAVerify(p, t->pk, row->pkSize, t->msg, t->msgLen, NULL, 0,
                                       t->sig, t->sigLen) == false);
        }
        else
        {
            /* No, a context string of one byte */
            _utCtx[0] = 0u;
            SSF_ASSERT(SSFSLHDSAVerify(p, t->pk, row->pkSize, t->msg, t->msgLen, _utCtx, 1u,
                                       t->sig, t->sigLen) == false);
        }

        /* Lengths: the signature one byte short and long, another set's length; pk short, long */
        memcpy(_utSig, t->sig, t->sigLen);
        _utSig[t->sigLen] = 0u;
        SSF_ASSERT(SSFSLHDSAVerify(p, t->pk, row->pkSize, t->msg, t->msgLen, t->ctx, t->ctxLen,
                                   _utSig, t->sigLen - 1u) == false);
        SSF_ASSERT(SSFSLHDSAVerify(p, t->pk, row->pkSize, t->msg, t->msgLen, t->ctx, t->ctxLen,
                                   _utSig, t->sigLen + 1u) == false);
        other = _UTRow((SSFSLHDSAParam_t)(((uint32_t)p) ^ 1u));
        SSF_ASSERT(SSFSLHDSAVerify(p, t->pk, row->pkSize, t->msg, t->msgLen, t->ctx, t->ctxLen,
                                   _utSig, other->sigSize) == false);
        SSF_ASSERT(SSFSLHDSAVerify(p, t->pk, row->pkSize - 1u, t->msg, t->msgLen, t->ctx,
                                   t->ctxLen, t->sig, t->sigLen) == false);
        memcpy(_utPk, t->pk, row->pkSize);
        SSF_ASSERT(SSFSLHDSAVerify(p, _utPk, row->pkSize + 1u, t->msg, t->msgLen, t->ctx,
                                   t->ctxLen, t->sig, t->sigLen) == false);
        SSF_ASSERT(SSFSLHDSAVerify(p, _utPk, 0, t->msg, t->msgLen, t->ctx, t->ctxLen, t->sig,
                                   0) == false);

#if (SSF_SLHDSA_CONFIG_ENABLE_SHA2 == 1) && (SSF_SLHDSA_CONFIG_ENABLE_SHAKE == 1)
        /* The same bytes under the other family's set of the same sizes */
        SSF_ASSERT(SSFSLHDSAVerify((SSFSLHDSAParam_t)(((uint32_t)p + 6u) % 12u), t->pk,
                                   row->pkSize, t->msg, t->msgLen, t->ctx, t->ctxLen, t->sig,
                                   t->sigLen) == false);
#endif
        /* The internal form of the same bytes: M' is not the message */
        SSF_ASSERT(_SSFSLHDSAUTVerifyInternal(p, t->pk, row->pkSize, t->msg, t->msgLen, t->sig,
                                              t->sigLen, NULL) == false);

        /* The final comparison covers every byte of PK.root (H_msg keeps the real PK.root) */
        t = _UTValidInternal(s);
        memcpy(_utPk, t->pk, row->pkSize);
        SSF_ASSERT(_SSFSLHDSAUTVerifyInternal(p, t->pk, row->pkSize, t->msg, t->msgLen, t->sig,
                                              t->sigLen, &_utPk[n]) == true);
        for (i = 0; i < n; i++)
        {
            _utPk[n + i] ^= 0x01u;
            SSF_ASSERT(_SSFSLHDSAUTVerifyInternal(p, t->pk, row->pkSize, t->msg, t->msgLen,
                                                  t->sig, t->sigLen, &_utPk[n]) == false);
            _utPk[n + i] ^= 0x01u;
        }
    }
}

/* --------------------------------------------------------------------------------------------- */
/* B5: streaming: six chunkings agree; a key or R changed between Begin and End is refused, and  */
/* so is a change elsewhere in the signature; DeInit wipes.                                      */
/* --------------------------------------------------------------------------------------------- */
static void _UTB5Stream(void)
{
    const SSFSLHDSAACVPTest_t *t;
    const UTTable2_t *row;
    SSFSLHDSAContext_t c;
    SSFSLHDSAParam_t p;
    uint32_t s;
    uint32_t i;
    uint8_t mode;

    for (s = 0; s < UT_ACVP_SETS; s++)
    {
        p = _utAcvp[s].p;
        row = _UTRow(p);
        t = _UTValid(s);
        for (mode = 0; mode < 6u; mode++)
        {
            SSF_ASSERT(_UTStream(p, t->pk, row->pkSize, t->msg, t->msgLen, t->ctx, t->ctxLen,
                                 t->sig, t->sigLen, mode) == true);
        }

        /* pk changed after Begin */
        memcpy(_utPk, t->pk, row->pkSize);
        memset(&c, 0, sizeof(c));
        SSF_ASSERT(SSFSLHDSAVerifyBegin(&c, p, _utPk, row->pkSize, t->ctx, t->ctxLen, t->sig,
                                        t->sigLen) == true);
        SSFSLHDSAVerifyUpdate(&c, t->msg, t->msgLen);
        _utPk[row->pkSize - 1u] ^= 1u;
        SSF_ASSERT(SSFSLHDSAVerifyEnd(&c, _utPk, row->pkSize, t->sig, t->sigLen) == false);
        for (i = 0; i < sizeof(c); i++) SSF_ASSERT(((const uint8_t *)&c)[i] == 0u);

        /* R changed after Begin, then another part of the signature */
        memcpy(_utSig, t->sig, t->sigLen);
        SSF_ASSERT(SSFSLHDSAVerifyBegin(&c, p, t->pk, row->pkSize, t->ctx, t->ctxLen, _utSig,
                                        t->sigLen) == true);
        SSFSLHDSAVerifyUpdate(&c, t->msg, t->msgLen);
        _utSig[row->n - 1u] ^= 1u;
        SSF_ASSERT(SSFSLHDSAVerifyEnd(&c, t->pk, row->pkSize, _utSig, t->sigLen) == false);
        _utSig[row->n - 1u] ^= 1u;
        SSF_ASSERT(SSFSLHDSAVerifyBegin(&c, p, t->pk, row->pkSize, t->ctx, t->ctxLen, _utSig,
                                        t->sigLen) == true);
        SSFSLHDSAVerifyUpdate(&c, t->msg, t->msgLen);
        _utSig[row->n] ^= 1u;
        SSF_ASSERT(SSFSLHDSAVerifyEnd(&c, t->pk, row->pkSize, _utSig, t->sigLen) == false);

        /* A different length at End */
        SSF_ASSERT(SSFSLHDSAVerifyBegin(&c, p, t->pk, row->pkSize, t->ctx, t->ctxLen, t->sig,
                                        t->sigLen) == true);
        SSFSLHDSAVerifyUpdate(&c, t->msg, t->msgLen);
        SSF_ASSERT(SSFSLHDSAVerifyEnd(&c, t->pk, row->pkSize, t->sig, t->sigLen - 1u) == false);

        /* After a refused Begin (wrong sigLen, then wrong pkLen) any of DeInit, End or a new */
        /* Begin may follow; Update is ignored; DeInit wipes                                  */
        memset(&c, 0, sizeof(c));
        SSF_ASSERT(SSFSLHDSAVerifyBegin(&c, p, t->pk, row->pkSize, t->ctx, t->ctxLen, t->sig,
                                        t->sigLen + 1u) == false);
        SSFSLHDSAVerifyUpdate(&c, t->msg, t->msgLen);
        SSFSLHDSADeInit(&c);
        for (i = 0; i < sizeof(c); i++) SSF_ASSERT(((const uint8_t *)&c)[i] == 0u);
        SSF_ASSERT(SSFSLHDSAVerifyBegin(&c, p, t->pk, row->pkSize - 1u, t->ctx, t->ctxLen,
                                        t->sig, t->sigLen) == false);
        SSF_ASSERT(SSFSLHDSAVerifyBegin(&c, p, t->pk, row->pkSize, t->ctx, t->ctxLen, t->sig,
                                        t->sigLen + 1u) == false);
        SSF_ASSERT(SSFSLHDSAVerifyBegin(&c, p, t->pk, row->pkSize, t->ctx, t->ctxLen, t->sig,
                                        t->sigLen) == true);
        SSFSLHDSAVerifyUpdate(&c, t->msg, t->msgLen);
        SSF_ASSERT(SSFSLHDSAVerifyEnd(&c, t->pk, row->pkSize, t->sig, t->sigLen) == true);
        for (i = 0; i < sizeof(c); i++) SSF_ASSERT(((const uint8_t *)&c)[i] == 0u);
    }
}

/* Wipes seen by the hook since the last reset, by size */
#define UT_WIPE_SIZES (8u)
static size_t _utWipeLen[UT_WIPE_SIZES];
static uint32_t _utWipeCount[UT_WIPE_SIZES];

/* --------------------------------------------------------------------------------------------- */
/* Checks that each buffer the module reports wiping is zero, and counts it by size.             */
/* --------------------------------------------------------------------------------------------- */
static void _UTScrubHook(const void *buf, size_t len)
{
    const uint8_t *b = (const uint8_t *)buf;
    size_t i;

    for (i = 0; i < len; i++) SSF_ASSERT(b[i] == 0u);
    for (i = 0; i < UT_WIPE_SIZES; i++)
    {
        if (_utWipeCount[i] == 0u) _utWipeLen[i] = len;
        if (_utWipeLen[i] == len) break;
    }
    SSF_ASSERT(i < UT_WIPE_SIZES);
    _utWipeCount[i]++;
}

/* --------------------------------------------------------------------------------------------- */
/* Clears the wipe counts.                                                                       */
/* --------------------------------------------------------------------------------------------- */
static void _UTWipeReset(void)
{
    memset(_utWipeLen, 0, sizeof(_utWipeLen));
    memset(_utWipeCount, 0, sizeof(_utWipeCount));
}

/* --------------------------------------------------------------------------------------------- */
/* Returns how many wipes of len bytes the hook saw since the last reset.                        */
/* --------------------------------------------------------------------------------------------- */
static uint32_t _UTWiped(size_t len)
{
    uint32_t i;

    for (i = 0; i < UT_WIPE_SIZES; i++)
    {
        if ((_utWipeCount[i] != 0u) && (_utWipeLen[i] == len)) return _utWipeCount[i];
    }
    return 0;
}

/* --------------------------------------------------------------------------------------------- */
/* Checks the wipes of one whole verification of set row: the digest (49 bytes), the hash state, */
/* the context, every 32-byte node and ADRS (5 + 2d), the M' prefix (2), and for SHA2 each       */
/* tweakable hash's ADRS^c                                                                       */
/* (22) and digest (64), H_msg's inner digest and MGF1 counter (64, 4) and each MGF1 digest.     */
/* --------------------------------------------------------------------------------------------- */
static void _UTWipesOfVerify(const UTTable2_t *row)
{
    uint32_t mgf;

    SSF_ASSERT(_UTWiped(UT_M_MAX) == 1u);
    SSF_ASSERT(_UTWiped(_SSFSLHDSAUTHashStateSize()) == 1u);
    SSF_ASSERT(_UTWiped(sizeof(SSFSLHDSAContext_t)) == 1u);
    SSF_ASSERT(_UTWiped(UT_N_MAX) == (5u + (2u * (uint32_t)row->d)));
    SSF_ASSERT(_UTWiped(2u) == 1u);   /* The M' prefix 0x00 || |ctx| */
    /* Is it a SHA2 set? */
    if (row->p < SSF_SLHDSA_PARAM_SHAKE_128S)
    {
        /* Yes */
        mgf = (row->category == 1u) ? ((row->m + 31u) / 32u) : 1u;
        SSF_ASSERT(_UTWiped(SSF_SLHDSA_UT_ADRSC_SIZE) > 0u);
        SSF_ASSERT(_UTWiped(64u) == (_UTWiped(SSF_SLHDSA_UT_ADRSC_SIZE) + 2u + mgf));
        SSF_ASSERT(_UTWiped(4u) == 1u);
    }
    else
    {
        /* No, SHAKE wipes its own state */
        SSF_ASSERT((_UTWiped(SSF_SLHDSA_UT_ADRSC_SIZE) == 0u) && (_UTWiped(64u) == 0u) &&
                   (_UTWiped(4u) == 0u));
    }
}

/* --------------------------------------------------------------------------------------------- */
/* B6: every exit path, true and false, wipes what it used (FIPS 205 3.1).                       */
/* --------------------------------------------------------------------------------------------- */
static void _UTB6Wipe(void)
{
    const SSFSLHDSAACVPTest_t *t;
    const UTTable2_t *row;
    SSFSLHDSAContext_t c;
    SSFSLHDSAParam_t p;
    uint32_t s;

    _ssfslhdsaScrubTestHook = _UTScrubHook;
    for (s = 0; s < UT_ACVP_SETS; s++)
    {
        p = _utAcvp[s].p;
        row = _UTRow(p);
        t = _UTValid(s);

        /* Valid, then invalid: the whole verification's buffers */
        _UTWipeReset();
        SSF_ASSERT(SSFSLHDSAVerify(p, t->pk, row->pkSize, t->msg, t->msgLen, t->ctx, t->ctxLen,
                                   t->sig, t->sigLen) == true);
        _UTWipesOfVerify(row);
        _UTWipeReset();
        SSF_ASSERT(_UTSigFlip(p, t, t->sigLen - 1u) == false);
        _UTWipesOfVerify(row);

        /* Refused at End: the context only */
        _UTWipeReset();
        memset(&c, 0, sizeof(c));
        SSF_ASSERT(SSFSLHDSAVerifyBegin(&c, p, t->pk, row->pkSize, t->ctx, t->ctxLen, t->sig,
                                        t->sigLen) == true);
        SSF_ASSERT(SSFSLHDSAVerifyEnd(&c, t->pk, row->pkSize - 1u, t->sig, t->sigLen) == false);
        SSF_ASSERT((_UTWiped(sizeof(SSFSLHDSAContext_t)) == 1u) && (_UTWiped(UT_M_MAX) == 0u));

        /* Abandoned: the context only */
        _UTWipeReset();
        SSF_ASSERT(SSFSLHDSAVerifyBegin(&c, p, t->pk, row->pkSize, t->ctx, t->ctxLen, t->sig,
                                        t->sigLen) == true);
        SSFSLHDSADeInit(&c);
        SSF_ASSERT(_UTWiped(sizeof(SSFSLHDSAContext_t)) == 1u);

        /* Refused at Begin: nothing derived from the inputs was made */
        _UTWipeReset();
        SSF_ASSERT(SSFSLHDSAVerify(p, t->pk, row->pkSize, t->msg, t->msgLen, t->ctx, t->ctxLen,
                                   t->sig, t->sigLen + 1u) == false);
        SSF_ASSERT(SSFSLHDSAVerify(p, t->pk, row->pkSize, t->msg, t->msgLen, _utCtx,
                                   SSF_SLHDSA_CTX_MAX_SIZE + 1u, t->sig, t->sigLen) == false);
        SSF_ASSERT(_utWipeCount[0] == 0u);
    }
    _ssfslhdsaScrubTestHook = NULL;
}
#endif /* SSF_SLHDSA_UT_ACVP */

#if SSF_SLHDSA_OSSL == 1
static uint8_t _utBig[1048576u];

static const char *const _utOsslNames[] =
{
    "SLH-DSA-SHA2-128s", "SLH-DSA-SHA2-128f", "SLH-DSA-SHA2-192s", "SLH-DSA-SHA2-192f",
    "SLH-DSA-SHA2-256s", "SLH-DSA-SHA2-256f", "SLH-DSA-SHAKE-128s", "SLH-DSA-SHAKE-128f",
    "SLH-DSA-SHAKE-192s", "SLH-DSA-SHAKE-192f", "SLH-DSA-SHAKE-256s", "SLH-DSA-SHAKE-256f"
};

/* --------------------------------------------------------------------------------------------- */
/* Signs msg with ctx under pkey with OpenSSL; returns the signature length.                     */
/* --------------------------------------------------------------------------------------------- */
static size_t _UTOsslSign(EVP_PKEY *pkey, EVP_SIGNATURE *alg, const uint8_t *msg, size_t msgLen,
                          const uint8_t *ctx, size_t ctxLen, uint8_t *sig)
{
    EVP_PKEY_CTX *sctx;
    OSSL_PARAM params[2];
    size_t len = SSF_SLHDSA_SIG_SIZE_MAX;

    params[0] = OSSL_PARAM_construct_octet_string(OSSL_SIGNATURE_PARAM_CONTEXT_STRING,
                                                  (void *)ctx, ctxLen);
    params[1] = OSSL_PARAM_construct_end();
    sctx = EVP_PKEY_CTX_new_from_pkey(NULL, pkey, NULL);
    SSF_ASSERT((sctx != NULL) &&
               (EVP_PKEY_sign_message_init(sctx, alg, (ctxLen > 0u) ? params : NULL) == 1));
    SSF_ASSERT(EVP_PKEY_sign(sctx, sig, &len, msg, msgLen) == 1);
    EVP_PKEY_CTX_free(sctx);
    return len;
}

/* --------------------------------------------------------------------------------------------- */
/* Checks one OpenSSL signature: accepted one-shot and streamed, refused with one bit of the     */
/* signature or the message changed.                                                             */
/* --------------------------------------------------------------------------------------------- */
static void _UTOsslCheck(SSFSLHDSAParam_t p, const uint8_t *pk, const uint8_t *msg,
                         size_t msgLen, const uint8_t *ctx, size_t ctxLen, size_t sigLen)
{
    const UTTable2_t *row = _UTRow(p);
    size_t at;

    SSF_ASSERT(sigLen == row->sigSize);
    SSF_ASSERT(SSFSLHDSAVerify(p, pk, row->pkSize, (msgLen > 0u) ? msg : NULL, msgLen,
                               (ctxLen > 0u) ? ctx : NULL, ctxLen, _utSig, sigLen) == true);
    SSF_ASSERT(_UTStream(p, pk, row->pkSize, msg, msgLen, ctx, ctxLen, _utSig, sigLen,
                         (uint8_t)(_UTRand64() % 6u)) == true);
    at = (size_t)(_UTRand64() % sigLen);
    _utSig[at] ^= (uint8_t)(1u << (_UTRand64() % 8u));
    SSF_ASSERT(SSFSLHDSAVerify(p, pk, row->pkSize, msg, msgLen, ctx, ctxLen, _utSig, sigLen) ==
               false);
    memset(_utSig, 0, sigLen);
}

/* --------------------------------------------------------------------------------------------- */
/* B3: OpenSSL as an oracle: fresh keys and signatures for every enabled set with contexts of 0, */
/* 1 and 255 bytes and messages of 0, 1, 64 and 1000 bytes, and a 1 MB message for one "f" set   */
/* of each family (U03: 3 keys of 2 signatures for an "s" set, 10 for an "f" set, times          */
/* SSF_SLHDSA_UT_ORACLE_SCALE).                                                                  */
/* --------------------------------------------------------------------------------------------- */
static void _UTB3Oracle(void)
{
    static const size_t ctxLens[] = { 0u, 1u, 255u };
    static const size_t msgLens[] = { 0u, 1u, 64u, 1000u };
    EVP_PKEY_CTX *kctx;
    EVP_PKEY *pkey;
    EVP_SIGNATURE *alg;
    const UTTable2_t *row;
    size_t pkLen;
    size_t sigLen;
    size_t ctxLen;
    size_t msgLen;
    uint32_t s;
    uint32_t keys;
    uint32_t key;
    uint32_t j;
    uint32_t count = 0;

    for (s = 0; s < UT_SETS; s++)
    {
        row = &_utTable2[s];
        if (!_UTSetOn(row->p)) continue;
        alg = EVP_SIGNATURE_fetch(NULL, _utOsslNames[s], NULL);
        SSF_ASSERT(alg != NULL);
        keys = ((row->hp > 4u) ? 3u : 10u) * SSF_SLHDSA_UT_ORACLE_SCALE;
        for (key = 0; key < keys; key++)
        {
            pkey = NULL;
            kctx = EVP_PKEY_CTX_new_from_name(NULL, _utOsslNames[s], NULL);
            SSF_ASSERT((kctx != NULL) && (EVP_PKEY_keygen_init(kctx) == 1));
            SSF_ASSERT(EVP_PKEY_generate(kctx, &pkey) == 1);
            EVP_PKEY_CTX_free(kctx);
            pkLen = 0;
            SSF_ASSERT(EVP_PKEY_get_octet_string_param(pkey, OSSL_PKEY_PARAM_PUB_KEY, _utPk,
                                                       sizeof(_utPk), &pkLen) == 1);
            SSF_ASSERT(pkLen == row->pkSize);
            for (j = 0; j < 2u; j++)
            {
                ctxLen = ctxLens[(count + j) % 3u];
                msgLen = msgLens[(count / 3u + j) % 4u];
                _UTFill(_utCtx, ctxLen);
                _UTFill(_utMsg, msgLen);
                sigLen = _UTOsslSign(pkey, alg, _utMsg, msgLen, _utCtx, ctxLen, _utSig);
                _UTOsslCheck(row->p, _utPk, _utMsg, msgLen, _utCtx, ctxLen, sigLen);
            }
            count++;
            /* One 1 MB message for the first key of each family's 128f set */
            if ((key == 0u) && ((row->p == SSF_SLHDSA_PARAM_SHA2_128F) ||
                                (row->p == SSF_SLHDSA_PARAM_SHAKE_128F)))
            {
                _UTFill(_utBig, sizeof(_utBig));
                sigLen = _UTOsslSign(pkey, alg, _utBig, sizeof(_utBig), _utCtx, 1u, _utSig);
                _UTOsslCheck(row->p, _utPk, _utBig, sizeof(_utBig), _utCtx, 1u, sigLen);
            }
            EVP_PKEY_free(pkey);
        }
        EVP_SIGNATURE_free(alg);
    }
}
#endif /* SSF_SLHDSA_OSSL */

/* --------------------------------------------------------------------------------------------- */
/* B7: naming a set whose family is not built is a contract violation.                           */
/* --------------------------------------------------------------------------------------------- */
static void _UTB7Disabled(const UTTable2_t *row)
{
    SSF_ASSERT_TEST(SSFSLHDSAGetPKSize(row->p));
    SSF_ASSERT_TEST(SSFSLHDSAGetSigSize(row->p));
    SSF_ASSERT_TEST(SSFSLHDSACheckPublicKey(row->p, _utPk, row->pkSize));
    SSF_ASSERT_TEST(SSFSLHDSAVerify(row->p, _utPk, row->pkSize, NULL, 0, NULL, 0, _utSig,
                                    row->sigSize));
}

/* --------------------------------------------------------------------------------------------- */
/* B7: the sizes and key check of every set; returns the last enabled set.                      */
/* --------------------------------------------------------------------------------------------- */
static SSFSLHDSAParam_t _UTB7Sizes(void)
{
    SSFSLHDSAParam_t p = SSF_SLHDSA_PARAM_MIN;
    const UTTable2_t *row;
    uint32_t s;

    for (s = 0; s < UT_SETS; s++)
    {
        row = &_utTable2[s];
        /* Is the set's family built? */
        if (!_UTSetOn(row->p))
        {
            /* No, naming it is a contract violation */
            _UTB7Disabled(row);
            continue;
        }
        p = row->p;
        SSF_ASSERT(SSFSLHDSAGetPKSize(p) == row->pkSize);
        SSF_ASSERT(SSFSLHDSAGetSigSize(p) == row->sigSize);
        SSF_ASSERT(SSFSLHDSACheckPublicKey(p, _utPk, row->pkSize) == true);
        SSF_ASSERT(SSFSLHDSACheckPublicKey(p, _utPk, row->pkSize - 1u) == false);
        SSF_ASSERT(SSFSLHDSACheckPublicKey(p, _utPk, row->pkSize + 1u) == false);
        SSF_ASSERT(SSFSLHDSACheckPublicKey(p, _utPk, 0) == false);
    }
    return p;
}

/* --------------------------------------------------------------------------------------------- */
/* B7: the DBC and context-lifecycle contract cases, on the enabled set p.                       */
/* --------------------------------------------------------------------------------------------- */
static void _UTB7Contract(SSFSLHDSAParam_t p)
{
    SSFSLHDSAContext_t c;
    const UTTable2_t *row = _UTRow(p);

    SSF_ASSERT_TEST(SSFSLHDSAGetPKSize(SSF_SLHDSA_PARAM_MIN));
    SSF_ASSERT_TEST(SSFSLHDSAGetSigSize(SSF_SLHDSA_PARAM_MAX));
    SSF_ASSERT_TEST(SSFSLHDSACheckPublicKey(SSF_SLHDSA_PARAM_MAX, _utPk, 32u));
    SSF_ASSERT_TEST(SSFSLHDSACheckPublicKey(p, NULL, row->pkSize));

    SSF_ASSERT_TEST(SSFSLHDSAVerify(SSF_SLHDSA_PARAM_MIN, _utPk, row->pkSize, NULL, 0, NULL, 0,
                                    _utSig, row->sigSize));
    SSF_ASSERT_TEST(SSFSLHDSAVerify(SSF_SLHDSA_PARAM_MAX, _utPk, row->pkSize, NULL, 0, NULL, 0,
                                    _utSig, row->sigSize));
    SSF_ASSERT_TEST(SSFSLHDSAVerify(p, NULL, row->pkSize, NULL, 0, NULL, 0, _utSig,
                                    row->sigSize));
    SSF_ASSERT_TEST(SSFSLHDSAVerify(p, _utPk, row->pkSize, NULL, 0, NULL, 0, NULL,
                                    row->sigSize));
    SSF_ASSERT_TEST(SSFSLHDSAVerify(p, _utPk, row->pkSize, NULL, 1u, NULL, 0, _utSig,
                                    row->sigSize));
    SSF_ASSERT_TEST(SSFSLHDSAVerify(p, _utPk, row->pkSize, NULL, 0, NULL, 1u, _utSig,
                                    row->sigSize));

    memset(&c, 0, sizeof(c));
    SSF_ASSERT_TEST(SSFSLHDSAVerifyBegin(NULL, p, _utPk, row->pkSize, NULL, 0, _utSig,
                                         row->sigSize));
    SSF_ASSERT_TEST(SSFSLHDSAVerifyBegin(&c, p, NULL, row->pkSize, NULL, 0, _utSig,
                                         row->sigSize));
    SSF_ASSERT_TEST(SSFSLHDSAVerifyBegin(&c, p, _utPk, row->pkSize, NULL, 0, NULL,
                                         row->sigSize));
    SSF_ASSERT_TEST(SSFSLHDSAVerifyBegin(&c, p, _utPk, row->pkSize, NULL, 1u, _utSig,
                                         row->sigSize));
    SSF_ASSERT_TEST(SSFSLHDSAVerifyBegin(&c, SSF_SLHDSA_PARAM_MAX, _utPk, row->pkSize, NULL, 0,
                                         _utSig, row->sigSize));
    /* A context used without Begin, or after End */
    SSF_ASSERT_TEST(SSFSLHDSAVerifyUpdate(&c, _utMsg, 1u));
    SSF_ASSERT_TEST(SSFSLHDSAVerifyEnd(&c, _utPk, row->pkSize, _utSig, row->sigSize));
    SSF_ASSERT_TEST(SSFSLHDSADeInit(&c));
    SSF_ASSERT_TEST(SSFSLHDSAVerifyUpdate(NULL, _utMsg, 1u));
    SSF_ASSERT_TEST(SSFSLHDSAVerifyEnd(NULL, _utPk, row->pkSize, _utSig, row->sigSize));
    SSF_ASSERT_TEST(SSFSLHDSADeInit(NULL));
    SSF_ASSERT(SSFSLHDSAVerifyBegin(&c, p, _utPk, row->pkSize, NULL, 0, _utSig, row->sigSize) ==
               true);
    /* Begin on a context already begun; NULL arguments to a begun context */
    SSF_ASSERT_TEST(SSFSLHDSAVerifyBegin(&c, p, _utPk, row->pkSize, NULL, 0, _utSig,
                                         row->sigSize));
    SSF_ASSERT_TEST(SSFSLHDSAVerifyUpdate(&c, NULL, 1u));
    SSF_ASSERT_TEST(SSFSLHDSAVerifyEnd(&c, NULL, row->pkSize, _utSig, row->sigSize));
    SSF_ASSERT_TEST(SSFSLHDSAVerifyEnd(&c, _utPk, row->pkSize, NULL, row->sigSize));
    SSF_ASSERT(SSFSLHDSAVerifyEnd(&c, _utPk, row->pkSize, _utSig, row->sigSize) == false);
    SSF_ASSERT_TEST(SSFSLHDSAVerifyEnd(&c, _utPk, row->pkSize, _utSig, row->sigSize));
    SSF_ASSERT_TEST(SSFSLHDSAVerifyUpdate(&c, _utMsg, 1u));
}
#endif /* SSF_SLHDSA_ENABLE */

/* --------------------------------------------------------------------------------------------- */
/* Performs the ssfslhdsa unit test.                                                             */
/* --------------------------------------------------------------------------------------------- */
void SSFSLHDSAUnitTest(void)
{
#if SSF_SLHDSA_ENABLE
    _UTA1Params();
    _UTA2Adrs();
    _UTA3Base2b();
    _UTA4Hashes();
    _UTA5Chain();
    _UTA6Wots();
#if SSF_SLHDSA_UT_ACVP == 1
    _UTB1Acvp();
    _UTB4Refuse();
    _UTB5Stream();
    _UTB6Wipe();
#endif
#if SSF_SLHDSA_OSSL == 1
    _UTB3Oracle();
#endif
    _UTB7Contract(_UTB7Sizes());
#endif /* SSF_SLHDSA_ENABLE */
}
#endif /* SSF_CONFIG_SLHDSA_UNIT_TEST */
