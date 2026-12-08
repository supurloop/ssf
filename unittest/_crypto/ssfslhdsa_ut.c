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

#if SSF_CONFIG_SLHDSA_UNIT_TEST == 1
#if SSF_SLHDSA_ENABLE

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
static uint8_t _utMsg[3000];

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
        SSFSHAKE256(_utCat, at, out, t->n);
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
        SSFSHAKE256(_utCat, at, out, t->m);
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
#endif /* SSF_SLHDSA_ENABLE */
}
#endif /* SSF_CONFIG_SLHDSA_UNIT_TEST */
