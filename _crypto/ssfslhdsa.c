/* --------------------------------------------------------------------------------------------- */
/* Small System Framework                                                                        */
/*                                                                                               */
/* ssfslhdsa.c                                                                                   */
/* Provides SLH-DSA stateless hash-based signature verification (FIPS 205)                       */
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
#include "ssfslhdsa.h"
#include "ssfsha2.h"
#include "ssfsha3.h"
#include "ssfcrypt.h"

#if (SSF_SLHDSA_CONFIG_ENABLE_SHA2 != 0u) && (SSF_SLHDSA_CONFIG_ENABLE_SHA2 != 1u)
#error SSF_SLHDSA_CONFIG_ENABLE_SHA2 must be 0 or 1.
#endif
#if (SSF_SLHDSA_CONFIG_ENABLE_SHAKE != 0u) && (SSF_SLHDSA_CONFIG_ENABLE_SHAKE != 1u)
#error SSF_SLHDSA_CONFIG_ENABLE_SHAKE must be 0 or 1.
#endif
#if (SSF_SLHDSA_CONFIG_ENABLE_SHAKE == 1) && (SSF_SHA3_CONFIG_ENABLE != 1)
#error The SSF_SLHDSA SHAKE sets need ssfsha3 (SSF_SHA3_CONFIG_ENABLE 1).
#endif

#if SSF_SLHDSA_ENABLE
#if SSF_CONFIG_SLHDSA_UNIT_TEST == 1
/* Test-only hook fired after a function wipes a workspace. */
void (*_ssfslhdsaScrubTestHook)(const void *buf, size_t len) = NULL;
#define _SSF_SLHDSA_SCRUB_HOOK(b) \
    do { if (_ssfslhdsaScrubTestHook != NULL) _ssfslhdsaScrubTestHook(&(b), sizeof(b)); } while (0)
#else
#define _SSF_SLHDSA_SCRUB_HOOK(b) do { } while (0)
#endif /* SSF_CONFIG_SLHDSA_UNIT_TEST */

/* Wipes object b, which held data derived from the inputs (FIPS 205 3.1). */
#define _SSF_SLHDSA_SCRUB(b) \
    do { SSFCryptSecureZero(&(b), sizeof(b)); _SSF_SLHDSA_SCRUB_HOOK(b); } while (0)

/* --------------------------------------------------------------------------------------------- */
/* Local defines                                                                                 */
/* --------------------------------------------------------------------------------------------- */
#define SSF_SLHDSA_CONTEXT_MAGIC (0x534C4844ul)    /* Streaming context validity marker */
#define SSF_SLHDSA_N_MAX (32u)              /* Largest n */
#define SSF_SLHDSA_M_MAX (49u)              /* Largest m */
#define SSF_SLHDSA_ADRS_SIZE (32u)          /* ADRS (FIPS 205 4.2) */
#define SSF_SLHDSA_ADRSC_SIZE (22u)         /* ADRS^c (FIPS 205 11.2) */
#define SSF_SLHDSA_W_MAX (15u)              /* Largest base-w digit, w - 1 (w = 16) */
#define SSF_SLHDSA_SETS_PER_FAMILY (6u)     /* Rows of FIPS 205 Table 2 per hash family */

/* Byte offsets of the ADRS words (FIPS 205 Figure 2) */
#define SSF_SLHDSA_ADRS_LAYER (0u)
#define SSF_SLHDSA_ADRS_TREE (4u)
#define SSF_SLHDSA_ADRS_TYPE (16u)
#define SSF_SLHDSA_ADRS_KEY_PAIR (20u)
#define SSF_SLHDSA_ADRS_CHAIN (24u)         /* Also the tree height */
#define SSF_SLHDSA_ADRS_HASH (28u)          /* Also the tree index */

/* ADRS types (FIPS 205 4.2) */
#define SSF_SLHDSA_WOTS_HASH (0u)
#define SSF_SLHDSA_WOTS_PK (1u)
#define SSF_SLHDSA_TREE (2u)
#define SSF_SLHDSA_FORS_TREE (3u)
#define SSF_SLHDSA_FORS_ROOTS (4u)

/* Hash function of a tweakable-hash context */
#define SSF_SLHDSA_KIND_SHA256 (0u)
#define SSF_SLHDSA_KIND_SHA512 (1u)
#define SSF_SLHDSA_KIND_SHAKE (2u)

/* One row of FIPS 205 Table 2 with the values derived from it */
typedef struct
{
    uint8_t n;                          /* Hash output bytes */
    uint8_t h;                          /* Hypertree height */
    uint8_t d;                          /* Hypertree layers */
    uint8_t hp;                         /* XMSS tree height h' */
    uint8_t a;                          /* FORS tree height */
    uint8_t k;                          /* FORS trees */
    uint8_t m;                          /* Message digest bytes */
    uint8_t len;                        /* WOTS+ chains, 2n + 3 */
    uint8_t category;                   /* Security category */
    uint8_t mdSize;                     /* Digest bytes of md, ceil(k a / 8) */
    uint8_t treeSize;                   /* Digest bytes of idx_tree, ceil((h - h') / 8) */
    uint8_t leafSize;                   /* Digest bytes of idx_leaf, ceil(h' / 8) */
    uint16_t sigSize;                   /* Signature bytes, (1 + k(1 + a) + h + d len) n */
} SSFSLHDSAParams_t;

/* FIPS 205 Table 2; one row serves the SHA2 and the SHAKE set of the same name */
static const SSFSLHDSAParams_t _SSFSLHDSAParams[SSF_SLHDSA_SETS_PER_FAMILY] =
{
    { 16u, 63u, 7u, 9u, 12u, 14u, 30u, 35u, 1u, 21u, 7u, 2u, 7856u },     /* 128s */
    { 16u, 66u, 22u, 3u, 6u, 33u, 34u, 35u, 1u, 25u, 8u, 1u, 17088u },    /* 128f */
    { 24u, 63u, 7u, 9u, 14u, 17u, 39u, 51u, 3u, 30u, 7u, 2u, 16224u },    /* 192s */
    { 24u, 66u, 22u, 3u, 8u, 33u, 42u, 51u, 3u, 33u, 8u, 1u, 35664u },    /* 192f */
    { 32u, 64u, 8u, 8u, 14u, 22u, 47u, 67u, 5u, 39u, 7u, 1u, 29792u },    /* 256s */
    { 32u, 68u, 17u, 4u, 9u, 35u, 49u, 67u, 5u, 40u, 8u, 1u, 49856u },    /* 256f */
};

#if SSF_SLHDSA_CONFIG_ENABLE_SHA2 == 1
/* Zero padding of PK.seed to a full SHA-256 or SHA-512 block */
static const uint8_t _SSFSLHDSAZeros[SSF_SHA2_64_BLOCK_BYTE_SIZE - 16u] = { 0u };
#endif

/* The set and key of one verification */
typedef struct
{
    const SSFSLHDSAParams_t *prm;       /* The set's row of Table 2 */
    const uint8_t *pkSeed;              /* PK.seed, n bytes */
    uint8_t shake;                      /* 1 for the SHAKE family */
    uint8_t big;                        /* 1 if H, T and H_msg use SHA-512 (SHA2, category 3, 5) */
} SSFSLHDSASet_t;

/* Hash state of one verification: the set and, for SHA2, PK.seed's block already compressed */
typedef struct
{
    SSFSLHDSASet_t s;                   /* The set and key */
#if SSF_SLHDSA_CONFIG_ENABLE_SHA2 == 1
    SSFSHA2_32Context_t s256;           /* SHA-256 after PK.seed || toByte(0, 64 - n) */
    SSFSHA2_64Context_t s512;           /* SHA-512 after PK.seed || toByte(0, 128 - n), if big */
#endif
} SSFSLHDSAHash_t;

/* --------------------------------------------------------------------------------------------- */
/* Internal: reads a big-endian u32.                                                             */
/* --------------------------------------------------------------------------------------------- */
static uint32_t _SSFSLHDSAGet32(const uint8_t *b)
{
    return (((uint32_t)b[0]) << 24) | (((uint32_t)b[1]) << 16) | (((uint32_t)b[2]) << 8) |
           ((uint32_t)b[3]);
}

/* --------------------------------------------------------------------------------------------- */
/* Internal: writes a big-endian u32.                                                            */
/* --------------------------------------------------------------------------------------------- */
static void _SSFSLHDSAPut32(uint8_t *bytesOut, uint32_t v)
{
    bytesOut[0] = (uint8_t)(v >> 24); bytesOut[1] = (uint8_t)(v >> 16);
    bytesOut[2] = (uint8_t)(v >> 8); bytesOut[3] = (uint8_t)v;
}

/* --------------------------------------------------------------------------------------------- */
/* Internal: returns the row of Table 2 for an enabled set, and whether it is a SHAKE set.       */
/* --------------------------------------------------------------------------------------------- */
static const SSFSLHDSAParams_t *_SSFSLHDSAGetParams(SSFSLHDSAParam_t p, uint8_t *shakeOut)
{
    SSF_REQUIRE((p > SSF_SLHDSA_PARAM_MIN) && (p < SSF_SLHDSA_PARAM_MAX));
    SSF_REQUIRE(shakeOut != NULL);

    *shakeOut = (p >= SSF_SLHDSA_PARAM_SHAKE_128S) ? 1u : 0u;
    SSF_REQUIRE(((*shakeOut == 0u) && (SSF_SLHDSA_CONFIG_ENABLE_SHA2 == 1)) ||
                ((*shakeOut == 1u) && (SSF_SLHDSA_CONFIG_ENABLE_SHAKE == 1)));
    return &_SSFSLHDSAParams[(uint32_t)p % SSF_SLHDSA_SETS_PER_FAMILY];
}

/* --------------------------------------------------------------------------------------------- */
/* Internal: writes a 4-byte ADRS word at offset off (FIPS 205 Table 1 setters).                 */
/* --------------------------------------------------------------------------------------------- */
static void _SSFSLHDSAAdrsSet32(uint8_t *adrsInOut, uint8_t off, uint32_t v)
{
    _SSFSLHDSAPut32(&adrsInOut[off], v);
}

/* --------------------------------------------------------------------------------------------- */
/* Internal: ADRS.setTreeAddress(t): toByte(t, 12), its top 4 bytes zero.                        */
/* --------------------------------------------------------------------------------------------- */
static void _SSFSLHDSAAdrsSetTree(uint8_t *adrsInOut, uint64_t t)
{
    _SSFSLHDSAPut32(&adrsInOut[SSF_SLHDSA_ADRS_TREE], 0u);
    _SSFSLHDSAPut32(&adrsInOut[SSF_SLHDSA_ADRS_TREE + 4u], (uint32_t)(t >> 32));
    _SSFSLHDSAPut32(&adrsInOut[SSF_SLHDSA_ADRS_TREE + 8u], (uint32_t)t);
}

/* --------------------------------------------------------------------------------------------- */
/* Internal: ADRS.setTypeAndClear(Y): the type, then the last 12 bytes zero.                     */
/* --------------------------------------------------------------------------------------------- */
static void _SSFSLHDSAAdrsSetType(uint8_t *adrsInOut, uint32_t type)
{
    _SSFSLHDSAPut32(&adrsInOut[SSF_SLHDSA_ADRS_TYPE], type);
    memset(&adrsInOut[SSF_SLHDSA_ADRS_KEY_PAIR], 0,
           SSF_SLHDSA_ADRS_SIZE - SSF_SLHDSA_ADRS_KEY_PAIR);
}

/* --------------------------------------------------------------------------------------------- */
/* Internal: adrscOut = ADRS[3] || ADRS[8:16] || ADRS[19] || ADRS[20:32] (ADRS^c, FIPS 205 11.2) */
/* --------------------------------------------------------------------------------------------- */
static void _SSFSLHDSAAdrsC(const uint8_t *adrs, uint8_t *adrscOut)
{
    adrscOut[0] = adrs[SSF_SLHDSA_ADRS_LAYER + 3u];
    memcpy(&adrscOut[1], &adrs[SSF_SLHDSA_ADRS_TREE + 4u], 8u);
    adrscOut[9] = adrs[SSF_SLHDSA_ADRS_TYPE + 3u];
    memcpy(&adrscOut[10], &adrs[SSF_SLHDSA_ADRS_KEY_PAIR], 12u);
}

/* --------------------------------------------------------------------------------------------- */
/* Internal: the i-th b-bit value of x, most significant bit first (FIPS 205 Algorithm 4).       */
/* --------------------------------------------------------------------------------------------- */
static uint32_t _SSFSLHDSABase2b(const uint8_t *x, uint8_t b, uint32_t i)
{
    uint32_t start = i * b;
    uint32_t end = start + b;
    uint32_t at = start / 8u;
    uint32_t v = 0;

    while ((at * 8u) < end)
    {
        v = (v << 8) | x[at];
        at++;
    }
    return (v >> ((at * 8u) - end)) & ((((uint32_t)1u) << b) - 1u);
}

/* --------------------------------------------------------------------------------------------- */
/* Internal: the WOTS+ checksum of the n-byte msg shifted to 16 bits (Algorithm 8 lines 1..5).   */
/* --------------------------------------------------------------------------------------------- */
static uint32_t _SSFSLHDSAWotsCsum(const uint8_t *msg, uint8_t n)
{
    uint32_t csum = 0;
    uint32_t i;

    for (i = 0; i < (2u * (uint32_t)n); i++)
    {
        csum += (SSF_SLHDSA_W_MAX - _SSFSLHDSABase2b(msg, 4u, i));
    }
    return (csum << 4);
}

/* --------------------------------------------------------------------------------------------- */
/* Internal: digit i of msg || its checksum in base w (Algorithm 8 lines 1..7, len2 = 3).        */
/* --------------------------------------------------------------------------------------------- */
static uint8_t _SSFSLHDSAWotsDigit(const uint8_t *msg, uint8_t n, uint32_t csum, uint32_t i)
{
    /* Is it a digit of the message? */
    if (i < (2u * (uint32_t)n)) return (uint8_t)_SSFSLHDSABase2b(msg, 4u, i);
    /* No, of the 2-byte checksum */
    return (uint8_t)((csum >> (12u - (4u * (i - (2u * (uint32_t)n))))) & SSF_SLHDSA_W_MAX);
}

/* --------------------------------------------------------------------------------------------- */
/* Internal: fills in the set and key of a verification.                                         */
/* --------------------------------------------------------------------------------------------- */
static void _SSFSLHDSASetInit(SSFSLHDSASet_t *st, SSFSLHDSAParam_t p, const uint8_t *pkSeed)
{
    SSF_REQUIRE(st != NULL);
    SSF_REQUIRE(pkSeed != NULL);

    st->prm = _SSFSLHDSAGetParams(p, &st->shake);
    st->pkSeed = pkSeed;
    st->big = ((st->shake == 0u) && (st->prm->category != 1u)) ? 1u : 0u;
}

/* --------------------------------------------------------------------------------------------- */
/* Internal: prepares the hash state; SHA2 sets compress PK.seed's block once (FIPS 205 11.2).   */
/* --------------------------------------------------------------------------------------------- */
static void _SSFSLHDSAHashInit(SSFSLHDSAHash_t *hcOut, const SSFSLHDSASet_t *st)
{
    SSF_REQUIRE(hcOut != NULL);
    SSF_REQUIRE(st != NULL);

    memset(hcOut, 0, sizeof(*hcOut));
    hcOut->s = *st;
#if SSF_SLHDSA_CONFIG_ENABLE_SHA2 == 1
    /* Is it a SHA2 set? */
    if (hcOut->s.shake == 0u)
    {
        /* Yes, F always uses SHA-256; H, T and H_msg use SHA-512 in categories 3 and 5 */
        SSFSHA256Begin(&hcOut->s256);
        SSFSHA256Update(&hcOut->s256, st->pkSeed, st->prm->n);
        SSFSHA256Update(&hcOut->s256, _SSFSLHDSAZeros, SSF_SHA2_32_BLOCK_BYTE_SIZE - st->prm->n);
        /* Do H, T and H_msg use SHA-512? */
        if (hcOut->s.big == 1u)
        {
            /* Yes */
            SSFSHA512Begin(&hcOut->s512);
            SSFSHA512Update(&hcOut->s512, st->pkSeed, st->prm->n);
            SSFSHA512Update(&hcOut->s512, _SSFSLHDSAZeros,
                            SSF_SHA2_64_BLOCK_BYTE_SIZE - st->prm->n);
        }
    }
#endif
}

/* --------------------------------------------------------------------------------------------- */
/* Internal: wipes the hash state.                                                               */
/* --------------------------------------------------------------------------------------------- */
static void _SSFSLHDSAHashDeInit(SSFSLHDSAHash_t *hc)
{
    SSF_REQUIRE(hc != NULL);

    _SSF_SLHDSA_SCRUB(*hc);
}

/* --------------------------------------------------------------------------------------------- */
/* Internal: feeds in[0..len) to an open hash.                                                   */
/* --------------------------------------------------------------------------------------------- */
static void _SSFSLHDSAThUpdate(SSFSLHDSAHashState_t *th, const uint8_t *in, size_t len)
{
#if SSF_SLHDSA_CONFIG_ENABLE_SHA2 == 1
    uint32_t chunk;
#endif

#if SSF_SLHDSA_CONFIG_ENABLE_SHAKE == 1
    /* Is it SHAKE256? */
    if (th->kind == SSF_SLHDSA_KIND_SHAKE) { SSFSHAKEAbsorb(&th->u.shake, in, len); return; }
#endif
#if SSF_SLHDSA_CONFIG_ENABLE_SHA2 == 1
    /* SHA-256 and SHA-512 take a uint32_t length: feed in chunks */
    while (len > 0u)
    {
        chunk = (len > 0x80000000ul) ? 0x80000000ul : (uint32_t)len;
        /* Is it SHA-512? */
        if (th->kind == SSF_SLHDSA_KIND_SHA512) SSFSHA512Update(&th->u.s512, in, chunk);
        /* No, SHA-256 */
        else SSFSHA256Update(&th->u.s256, in, chunk);
        in = &in[chunk];
        len -= chunk;
    }
#endif
}

/* --------------------------------------------------------------------------------------------- */
/* Internal: finishes an open hash into hashOut[0..outLen), hashLen at most the digest size.     */
/* --------------------------------------------------------------------------------------------- */
static void _SSFSLHDSAThEnd(SSFSLHDSAHashState_t *th, uint8_t *hashOut, size_t hashLen)
{
#if SSF_SLHDSA_CONFIG_ENABLE_SHA2 == 1
    uint8_t full[SSF_SHA2_512_BYTE_SIZE];
#endif

#if SSF_SLHDSA_CONFIG_ENABLE_SHAKE == 1
    /* Is it SHAKE256? */
    if (th->kind == SSF_SLHDSA_KIND_SHAKE)
    {
        /* Yes, squeeze and wipe */
        SSFSHAKESqueeze(&th->u.shake, hashOut, hashLen);
        SSFSHAKEDeInit(&th->u.shake);
        return;
    }
#endif
#if SSF_SLHDSA_CONFIG_ENABLE_SHA2 == 1
    /* No, Trunc of the full digest (End wipes the SHA-2 context): is it SHA-512? */
    if (th->kind == SSF_SLHDSA_KIND_SHA512) SSFSHA512End(&th->u.s512, full, sizeof(full));
    /* No, SHA-256 */
    else SSFSHA256End(&th->u.s256, full, SSF_SHA2_256_BYTE_SIZE);
    memcpy(hashOut, full, hashLen);
    _SSF_SLHDSA_SCRUB(full);
#endif
}

/* --------------------------------------------------------------------------------------------- */
/* Internal: opens a tweakable hash at adrs (FIPS 205 11.1, 11.2); big selects SHA-512.          */
/* --------------------------------------------------------------------------------------------- */
static void _SSFSLHDSAThBegin(const SSFSLHDSAHash_t *hc, uint8_t big, const uint8_t *adrs,
                              SSFSLHDSAHashState_t *thOut)
{
#if SSF_SLHDSA_CONFIG_ENABLE_SHA2 == 1
    uint8_t c[SSF_SLHDSA_ADRSC_SIZE];
#endif

#if SSF_SLHDSA_CONFIG_ENABLE_SHAKE == 1
    /* Is it a SHAKE set? */
    if (hc->s.shake == 1u)
    {
        /* Yes */
        thOut->kind = SSF_SLHDSA_KIND_SHAKE;
        SSFSHAKE256Begin(&thOut->u.shake);
        SSFSHAKEAbsorb(&thOut->u.shake, hc->s.pkSeed, hc->s.prm->n);
        SSFSHAKEAbsorb(&thOut->u.shake, adrs, SSF_SLHDSA_ADRS_SIZE);
        return;
    }
#endif
#if SSF_SLHDSA_CONFIG_ENABLE_SHA2 == 1
    /* No, a SHA2 set: copy the context that has compressed PK.seed's block */
    _SSFSLHDSAAdrsC(adrs, c);
    /* Is it SHA-512? */
    if (big == 1u)
    {
        /* Yes */
        thOut->kind = SSF_SLHDSA_KIND_SHA512;
        thOut->u.s512 = hc->s512;
        SSFSHA512Update(&thOut->u.s512, c, sizeof(c));
    }
    else
    {
        /* No, SHA-256 */
        thOut->kind = SSF_SLHDSA_KIND_SHA256;
        thOut->u.s256 = hc->s256;
        SSFSHA256Update(&thOut->u.s256, c, sizeof(c));
    }
    _SSF_SLHDSA_SCRUB(c);
#endif
    (void)big;
}

/* --------------------------------------------------------------------------------------------- */
/* Internal: hashOut = F(PK.seed, ADRS, in), n bytes; hashOut may be in.                         */
/* --------------------------------------------------------------------------------------------- */
static void _SSFSLHDSAF(const SSFSLHDSAHash_t *hc, const uint8_t *adrs, const uint8_t *in,
                        uint8_t *hashOut)
{
    SSFSLHDSAHashState_t th;

    _SSFSLHDSAThBegin(hc, 0u, adrs, &th);
    _SSFSLHDSAThUpdate(&th, in, hc->s.prm->n);
    _SSFSLHDSAThEnd(&th, hashOut, hc->s.prm->n);
}

/* --------------------------------------------------------------------------------------------- */
/* Internal: hashOut = H(PK.seed, ADRS, left || right), n bytes; hashOut may be left or right.   */
/* --------------------------------------------------------------------------------------------- */
static void _SSFSLHDSAH(const SSFSLHDSAHash_t *hc, const uint8_t *adrs, const uint8_t *left,
                        const uint8_t *right, uint8_t *hashOut)
{
    SSFSLHDSAHashState_t th;

    _SSFSLHDSAThBegin(hc, hc->s.big, adrs, &th);
    _SSFSLHDSAThUpdate(&th, left, hc->s.prm->n);
    _SSFSLHDSAThUpdate(&th, right, hc->s.prm->n);
    _SSFSLHDSAThEnd(&th, hashOut, hc->s.prm->n);
}

/* --------------------------------------------------------------------------------------------- */
/* Internal: opens T_l(PK.seed, ADRS, ..); its inputs follow through _SSFSLHDSAThUpdate.         */
/* --------------------------------------------------------------------------------------------- */
static void _SSFSLHDSATBegin(const SSFSLHDSAHash_t *hc, const uint8_t *adrs,
                             SSFSLHDSAHashState_t *thOut)
{
    _SSFSLHDSAThBegin(hc, hc->s.big, adrs, thOut);
}

/* --------------------------------------------------------------------------------------------- */
/* Internal: opens H_msg(R, PK.seed, PK.root, ..); the message follows (FIPS 205 11.1, 11.2).    */
/* --------------------------------------------------------------------------------------------- */
static void _SSFSLHDSAHmsgBegin(const SSFSLHDSASet_t *st, const uint8_t *r, const uint8_t *pkRoot,
                                SSFSLHDSAHashState_t *thOut)
{
    SSF_REQUIRE(st != NULL);
    SSF_REQUIRE(r != NULL);
    SSF_REQUIRE(pkRoot != NULL);
    SSF_REQUIRE(thOut != NULL);

#if SSF_SLHDSA_CONFIG_ENABLE_SHAKE == 1
    /* Is it a SHAKE set? */
    if (st->shake == 1u)
    {
        /* Yes, SHAKE256(R || PK.seed || PK.root || M, 8m) */
        thOut->kind = SSF_SLHDSA_KIND_SHAKE;
        SSFSHAKE256Begin(&thOut->u.shake);
    }
#endif
#if SSF_SLHDSA_CONFIG_ENABLE_SHA2 == 1
    /* Is it a SHA2 set? */
    if (st->shake == 0u)
    {
        /* Yes, SHA-x(R || PK.seed || PK.root || M), x = 512 in categories 3 and 5 */
        thOut->kind = (st->big == 1u) ? SSF_SLHDSA_KIND_SHA512 : SSF_SLHDSA_KIND_SHA256;
        /* Is it SHA-512? */
        if (st->big == 1u) SSFSHA512Begin(&thOut->u.s512);
        /* No, SHA-256 */
        else SSFSHA256Begin(&thOut->u.s256);
    }
#endif
    _SSFSLHDSAThUpdate(thOut, r, st->prm->n);
    _SSFSLHDSAThUpdate(thOut, st->pkSeed, st->prm->n);
    _SSFSLHDSAThUpdate(thOut, pkRoot, st->prm->n);
}

/* --------------------------------------------------------------------------------------------- */
/* Internal: finishes H_msg into digestOut; SHA2: MGF1 (FIPS 205 11.2, RFC 8017 B.2.1).          */
/* --------------------------------------------------------------------------------------------- */
static void _SSFSLHDSAHmsgEnd(const SSFSLHDSASet_t *st, const uint8_t *r,
                              SSFSLHDSAHashState_t *thInOut, uint8_t *digestOut)
{
#if SSF_SLHDSA_CONFIG_ENABLE_SHA2 == 1
    uint8_t inner[SSF_SHA2_512_BYTE_SIZE];
    uint8_t counter[4];
    uint8_t kind;
    size_t dl;
    size_t done = 0;
    size_t take;
    uint32_t c = 0;
#endif

    SSF_REQUIRE(st != NULL);
    SSF_REQUIRE(r != NULL);
    SSF_REQUIRE(thInOut != NULL);
    SSF_REQUIRE(digestOut != NULL);

#if SSF_SLHDSA_CONFIG_ENABLE_SHAKE == 1
    /* Is it a SHAKE set? */
    if (st->shake == 1u) { _SSFSLHDSAThEnd(thInOut, digestOut, st->prm->m); return; }
#endif
#if SSF_SLHDSA_CONFIG_ENABLE_SHA2 == 1
    /* No, the inner digest, then MGF1 over R || PK.seed || that digest, each call reusing th */
    dl = (st->big == 1u) ? SSF_SHA2_512_BYTE_SIZE : SSF_SHA2_256_BYTE_SIZE;
    kind = thInOut->kind;
    _SSFSLHDSAThEnd(thInOut, inner, dl);
    while (done < st->prm->m)
    {
        _SSFSLHDSAPut32(counter, c);
        thInOut->kind = kind;
        /* Is it SHA-512? */
        if (kind == SSF_SLHDSA_KIND_SHA512) SSFSHA512Begin(&thInOut->u.s512);
        /* No, SHA-256 */
        else SSFSHA256Begin(&thInOut->u.s256);
        _SSFSLHDSAThUpdate(thInOut, r, st->prm->n);
        _SSFSLHDSAThUpdate(thInOut, st->pkSeed, st->prm->n);
        _SSFSLHDSAThUpdate(thInOut, inner, dl);
        _SSFSLHDSAThUpdate(thInOut, counter, sizeof(counter));
        take = ((st->prm->m - done) < dl) ? (st->prm->m - done) : dl;
        _SSFSLHDSAThEnd(thInOut, &digestOut[done], take);
        done += take;
        c++;
    }
    _SSF_SLHDSA_SCRUB(inner);
    _SSF_SLHDSA_SCRUB(counter);
#endif
}

/* --------------------------------------------------------------------------------------------- */
/* Internal: xInOut = chain(xInOut, start, steps) in place (FIPS 205 Alg. 5); start + steps < w. */
/* --------------------------------------------------------------------------------------------- */
static void _SSFSLHDSAChain(const SSFSLHDSAHash_t *hc, uint8_t *adrsInOut, uint8_t *xInOut,
                            uint32_t start, uint32_t steps)
{
    uint32_t j;

    for (j = start; j < (start + steps); j++)
    {
        _SSFSLHDSAAdrsSet32(adrsInOut, SSF_SLHDSA_ADRS_HASH, j);
        _SSFSLHDSAF(hc, adrsInOut, xInOut, xInOut);
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Internal: pkOut = wots_pkFromSig(sig, msg, PK.seed, ADRS) (FIPS 205 Algorithm 8).             */
/* --------------------------------------------------------------------------------------------- */
static void _SSFSLHDSAWotsPkFromSig(const SSFSLHDSAHash_t *hc, SSFSLHDSAHashState_t *th,
                                    uint8_t *adrsInOut, const uint8_t *sig, const uint8_t *msg,
                                    uint8_t *pkOut)
{
    uint8_t pkAdrs[SSF_SLHDSA_ADRS_SIZE];
    uint8_t tmp[SSF_SLHDSA_N_MAX];
    uint32_t csum;
    uint32_t i;
    uint8_t digit;
    uint8_t n;

    SSF_REQUIRE(hc != NULL);
    SSF_REQUIRE(th != NULL);
    SSF_REQUIRE(adrsInOut != NULL);
    SSF_REQUIRE(sig != NULL);
    SSF_REQUIRE(msg != NULL);
    SSF_REQUIRE(pkOut != NULL);

    n = hc->s.prm->n;
    csum = _SSFSLHDSAWotsCsum(msg, n);
    /* wotspkADRS: type WOTS_PK, the same key pair (Algorithm 8 lines 13..15) */
    memcpy(pkAdrs, adrsInOut, sizeof(pkAdrs));
    _SSFSLHDSAAdrsSetType(pkAdrs, SSF_SLHDSA_WOTS_PK);
    _SSFSLHDSAAdrsSet32(pkAdrs, SSF_SLHDSA_ADRS_KEY_PAIR,
                        _SSFSLHDSAGet32(&adrsInOut[SSF_SLHDSA_ADRS_KEY_PAIR]));
    _SSFSLHDSATBegin(hc, pkAdrs, th);
    for (i = 0; i < hc->s.prm->len; i++)
    {
        digit = _SSFSLHDSAWotsDigit(msg, n, csum, i);
        _SSFSLHDSAAdrsSet32(adrsInOut, SSF_SLHDSA_ADRS_CHAIN, i);
        memcpy(tmp, &sig[i * (uint32_t)n], n);
        _SSFSLHDSAChain(hc, adrsInOut, tmp, digit, SSF_SLHDSA_W_MAX - (uint32_t)digit);
        _SSFSLHDSAThUpdate(th, tmp, n);
    }
    _SSFSLHDSAThEnd(th, pkOut, n);
    _SSF_SLHDSA_SCRUB(tmp);
    _SSF_SLHDSA_SCRUB(pkAdrs);
}

/* --------------------------------------------------------------------------------------------- */
/* Internal: nodeInOut = xmss_pkFromSig(idx, sigX, node, PK.seed, ADRS) (FIPS 205 Algorithm 11). */
/* --------------------------------------------------------------------------------------------- */
static void _SSFSLHDSAXmssPkFromSig(const SSFSLHDSAHash_t *hc, SSFSLHDSAHashState_t *th,
                                    uint8_t *adrsInOut, uint32_t idx, const uint8_t *sigX,
                                    uint8_t *nodeInOut)
{
    const uint8_t *auth;
    uint32_t k;
    uint8_t n;

    SSF_REQUIRE(hc != NULL);
    SSF_REQUIRE(adrsInOut != NULL);
    SSF_REQUIRE(sigX != NULL);
    SSF_REQUIRE(nodeInOut != NULL);

    n = hc->s.prm->n;
    auth = &sigX[(uint32_t)hc->s.prm->len * n];
    /* The WOTS+ public key of leaf idx from the WOTS+ signature over node */
    _SSFSLHDSAAdrsSetType(adrsInOut, SSF_SLHDSA_WOTS_HASH);
    _SSFSLHDSAAdrsSet32(adrsInOut, SSF_SLHDSA_ADRS_KEY_PAIR, idx);
    _SSFSLHDSAWotsPkFromSig(hc, th, adrsInOut, sigX, nodeInOut, nodeInOut);

    /* Up the authentication path to the root */
    _SSFSLHDSAAdrsSetType(adrsInOut, SSF_SLHDSA_TREE);
    _SSFSLHDSAAdrsSet32(adrsInOut, SSF_SLHDSA_ADRS_HASH, idx);
    for (k = 0; k < hc->s.prm->hp; k++)
    {
        _SSFSLHDSAAdrsSet32(adrsInOut, SSF_SLHDSA_ADRS_CHAIN, k + 1u);
        _SSFSLHDSAAdrsSet32(adrsInOut, SSF_SLHDSA_ADRS_HASH,
                            _SSFSLHDSAGet32(&adrsInOut[SSF_SLHDSA_ADRS_HASH]) >> 1);
        /* Is the node a left child (floor(idx / 2^k) even)? */
        if (((idx >> k) & 1u) == 0u)
        {
            /* Yes, the path node is on the right */
            _SSFSLHDSAH(hc, adrsInOut, nodeInOut, &auth[k * (uint32_t)n], nodeInOut);
        }
        else
        {
            /* No, the path node is on the left */
            _SSFSLHDSAH(hc, adrsInOut, &auth[k * (uint32_t)n], nodeInOut, nodeInOut);
        }
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Internal: true if ht_verify of nodeInOut reaches pkRoot (FIPS 205 Algorithm 13).              */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFSLHDSAHtVerify(const SSFSLHDSAHash_t *hc, SSFSLHDSAHashState_t *th,
                               uint8_t *nodeInOut, const uint8_t *sigHt, uint64_t idxTree,
                               uint32_t idxLeaf, const uint8_t *pkRoot)
{
    uint8_t adrs[SSF_SLHDSA_ADRS_SIZE];
    uint32_t xmssSize;
    uint32_t j;
    bool valid;

    SSF_REQUIRE(hc != NULL);
    SSF_REQUIRE(nodeInOut != NULL);
    SSF_REQUIRE(sigHt != NULL);
    SSF_REQUIRE(pkRoot != NULL);

    xmssSize = ((uint32_t)hc->s.prm->hp + hc->s.prm->len) * hc->s.prm->n;
    memset(adrs, 0, sizeof(adrs));
    _SSFSLHDSAAdrsSetTree(adrs, idxTree);
    _SSFSLHDSAXmssPkFromSig(hc, th, adrs, idxLeaf, sigHt, nodeInOut);
    for (j = 1u; j < hc->s.prm->d; j++)
    {
        idxLeaf = (uint32_t)(idxTree & ((((uint32_t)1u) << hc->s.prm->hp) - 1u));
        idxTree >>= hc->s.prm->hp;
        _SSFSLHDSAAdrsSet32(adrs, SSF_SLHDSA_ADRS_LAYER, j);
        _SSFSLHDSAAdrsSetTree(adrs, idxTree);
        _SSFSLHDSAXmssPkFromSig(hc, th, adrs, idxLeaf, &sigHt[j * xmssSize], nodeInOut);
    }
    /* Is the top root PK.root? A public comparison: verification holds no secret key */
    valid = (memcmp(nodeInOut, pkRoot, hc->s.prm->n) == 0);
    _SSF_SLHDSA_SCRUB(adrs);
    return valid;
}

/* --------------------------------------------------------------------------------------------- */
/* Internal: pkOut = fors_pkFromSig(sigFors, md, PK.seed, ADRS) (FIPS 205 Algorithm 17).         */
/* --------------------------------------------------------------------------------------------- */
static void _SSFSLHDSAForsPkFromSig(const SSFSLHDSAHash_t *hc, SSFSLHDSAHashState_t *th,
                                    uint8_t *adrsInOut, const uint8_t *sigFors, const uint8_t *md,
                                    uint8_t *pkOut)
{
    uint8_t pkAdrs[SSF_SLHDSA_ADRS_SIZE];
    uint8_t node[SSF_SLHDSA_N_MAX];
    const uint8_t *sk;
    const uint8_t *auth;
    uint32_t idx;
    uint32_t i;
    uint32_t j;
    uint8_t n;
    uint8_t a;

    SSF_REQUIRE(hc != NULL);
    SSF_REQUIRE(adrsInOut != NULL);
    SSF_REQUIRE(sigFors != NULL);
    SSF_REQUIRE(md != NULL);
    SSF_REQUIRE(pkOut != NULL);

    n = hc->s.prm->n;
    a = hc->s.prm->a;
    /* forspkADRS: type FORS_ROOTS, the same key pair (Algorithm 17 lines 21..23) */
    memcpy(pkAdrs, adrsInOut, sizeof(pkAdrs));
    _SSFSLHDSAAdrsSetType(pkAdrs, SSF_SLHDSA_FORS_ROOTS);
    _SSFSLHDSAAdrsSet32(pkAdrs, SSF_SLHDSA_ADRS_KEY_PAIR,
                        _SSFSLHDSAGet32(&adrsInOut[SSF_SLHDSA_ADRS_KEY_PAIR]));
    _SSFSLHDSATBegin(hc, pkAdrs, th);
    for (i = 0; i < hc->s.prm->k; i++)
    {
        /* The leaf of tree i at index indices[i], from its revealed secret value */
        idx = _SSFSLHDSABase2b(md, a, i);
        sk = &sigFors[i * ((uint32_t)a + 1u) * n];
        auth = &sk[n];
        _SSFSLHDSAAdrsSet32(adrsInOut, SSF_SLHDSA_ADRS_CHAIN, 0u);
        _SSFSLHDSAAdrsSet32(adrsInOut, SSF_SLHDSA_ADRS_HASH, (i << a) + idx);
        _SSFSLHDSAF(hc, adrsInOut, sk, node);
        /* Up the authentication path to the root of tree i */
        for (j = 0; j < a; j++)
        {
            _SSFSLHDSAAdrsSet32(adrsInOut, SSF_SLHDSA_ADRS_CHAIN, j + 1u);
            _SSFSLHDSAAdrsSet32(adrsInOut, SSF_SLHDSA_ADRS_HASH,
                                _SSFSLHDSAGet32(&adrsInOut[SSF_SLHDSA_ADRS_HASH]) >> 1);
            /* Is the node a left child (floor(indices[i] / 2^j) even)? */
            if (((idx >> j) & 1u) == 0u)
            {
                /* Yes, the path node is on the right */
                _SSFSLHDSAH(hc, adrsInOut, node, &auth[j * (uint32_t)n], node);
            }
            else
            {
                /* No, the path node is on the left */
                _SSFSLHDSAH(hc, adrsInOut, &auth[j * (uint32_t)n], node, node);
            }
        }
        _SSFSLHDSAThUpdate(th, node, n);
    }
    _SSFSLHDSAThEnd(th, pkOut, n);
    _SSF_SLHDSA_SCRUB(node);
    _SSF_SLHDSA_SCRUB(pkAdrs);
}

/* --------------------------------------------------------------------------------------------- */
/* Internal: reads a big-endian integer of len bytes (toInt, FIPS 205 Algorithm 2), len <= 8.    */
/* --------------------------------------------------------------------------------------------- */
static uint64_t _SSFSLHDSAToInt(const uint8_t *x, uint8_t len)
{
    uint64_t v = 0;
    uint8_t i;

    SSF_REQUIRE(x != NULL);
    SSF_REQUIRE(len <= 8u);

    for (i = 0; i < len; i++) v = (v << 8) | x[i];
    return v;
}

/* --------------------------------------------------------------------------------------------- */
/* Internal: slh_verify_internal from H_msg's state on (FIPS 205 Algorithm 20 lines 6..16).      */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFSLHDSAFinish(const SSFSLHDSASet_t *st, SSFSLHDSAHashState_t *hmsgInOut,
                             const uint8_t *r, const uint8_t *pkRoot, const uint8_t *sig)
{
    SSFSLHDSAHash_t hc;
    uint8_t digest[SSF_SLHDSA_M_MAX];
    uint8_t adrs[SSF_SLHDSA_ADRS_SIZE];
    uint8_t node[SSF_SLHDSA_N_MAX];
    const SSFSLHDSAParams_t *prm;
    uint64_t idxTree;
    uint32_t idxLeaf;
    uint32_t treeBits;
    bool valid;

    SSF_REQUIRE(st != NULL);
    SSF_REQUIRE(hmsgInOut != NULL);
    SSF_REQUIRE(r != NULL);
    SSF_REQUIRE(pkRoot != NULL);
    SSF_REQUIRE(sig != NULL);

    prm = st->prm;
    /* digest = H_msg(R, PK.seed, PK.root, M'), split into md, idx_tree and idx_leaf */
    _SSFSLHDSAHmsgEnd(st, r, hmsgInOut, digest);
    treeBits = (uint32_t)prm->h - prm->hp;
    idxTree = _SSFSLHDSAToInt(&digest[prm->mdSize], prm->treeSize);
    /* Is idx_tree narrower than 64 bits (every set but 256f)? */
    if (treeBits < 64u) idxTree &= ((((uint64_t)1u) << treeBits) - 1u);
    idxLeaf = (uint32_t)_SSFSLHDSAToInt(&digest[prm->mdSize + prm->treeSize], prm->leafSize);
    idxLeaf &= ((((uint32_t)1u) << prm->hp) - 1u);

    /* PK_FORS from SIG_FORS, then the hypertree from SIG_HT up to PK.root */
    _SSFSLHDSAHashInit(&hc, st);
    memset(adrs, 0, sizeof(adrs));
    _SSFSLHDSAAdrsSetTree(adrs, idxTree);
    _SSFSLHDSAAdrsSetType(adrs, SSF_SLHDSA_FORS_TREE);
    _SSFSLHDSAAdrsSet32(adrs, SSF_SLHDSA_ADRS_KEY_PAIR, idxLeaf);
    _SSFSLHDSAForsPkFromSig(&hc, hmsgInOut, adrs, &sig[prm->n], digest, node);
    valid = _SSFSLHDSAHtVerify(&hc, hmsgInOut, node,
                               &sig[(1u + ((uint32_t)prm->k * (1u + prm->a))) * prm->n],
                               idxTree, idxLeaf, pkRoot);
    _SSF_SLHDSA_SCRUB(digest);
    _SSF_SLHDSA_SCRUB(adrs);
    _SSF_SLHDSA_SCRUB(node);
    _SSFSLHDSAHashDeInit(&hc);
    return valid;
}

/* --------------------------------------------------------------------------------------------- */
/* Internal: checks the lengths, copies pk and R and starts H_msg; on false the context failed. */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFSLHDSABegin(SSFSLHDSAContext_t *context, SSFSLHDSAParam_t p, const uint8_t *pk,
                            size_t pkLen, size_t ctxLen, const uint8_t *sig, size_t sigLen)
{
    SSFSLHDSASet_t st;

    SSF_REQUIRE(context != NULL);
    SSF_REQUIRE((context->magic != SSF_SLHDSA_CONTEXT_MAGIC) || context->failed);
    SSF_REQUIRE(pk != NULL);
    SSF_REQUIRE(sig != NULL);

    memset(context, 0, sizeof(*context));
    _SSFSLHDSASetInit(&st, p, context->pk);
    /* Is pk or sig the wrong length or ctx over 255 bytes (FIPS 205 Algorithms 20, 24)? */
    if ((pkLen != (2u * (size_t)st.prm->n)) || (sigLen != st.prm->sigSize) ||
        (ctxLen > SSF_SLHDSA_CTX_MAX_SIZE))
    {
        /* Yes, mark it failed: Update ignores it, End returns false; DeInit or Begin may follow */
        context->failed = true;
        context->magic = SSF_SLHDSA_CONTEXT_MAGIC;
        return false;
    }
    /* No, keep copies: End checks the key and R it is given against them */
    memcpy(context->pk, pk, pkLen);
    memcpy(context->r, sig, st.prm->n);
    context->param = (uint8_t)p;
    _SSFSLHDSAHmsgBegin(&st, context->r, &context->pk[st.prm->n], &context->hmsg);
    context->magic = SSF_SLHDSA_CONTEXT_MAGIC;
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Starts a streaming verification of a pure SLH-DSA signature; see ssfslhdsa.md.                */
/* --------------------------------------------------------------------------------------------- */
bool SSFSLHDSAVerifyBegin(SSFSLHDSAContext_t *context, SSFSLHDSAParam_t p, const uint8_t *pk,
                          size_t pkLen, const uint8_t *ctxOpt, size_t ctxLen, const uint8_t *sig,
                          size_t sigLen)
{
    uint8_t prefix[2];

    SSF_REQUIRE((ctxOpt != NULL) || (ctxLen == 0u));

    if (!_SSFSLHDSABegin(context, p, pk, pkLen, ctxLen, sig, sigLen)) return false;
    /* M' = toByte(0, 1) || toByte(|ctx|, 1) || ctx || M (FIPS 205 Algorithm 24) */
    prefix[0] = 0u;
    prefix[1] = (uint8_t)ctxLen;
    _SSFSLHDSAThUpdate(&context->hmsg, prefix, sizeof(prefix));
    _SSFSLHDSAThUpdate(&context->hmsg, ctxOpt, ctxLen);
    _SSF_SLHDSA_SCRUB(prefix);
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Feeds the next message bytes of a streaming verification.                                     */
/* --------------------------------------------------------------------------------------------- */
void SSFSLHDSAVerifyUpdate(SSFSLHDSAContext_t *context, const uint8_t *msgOpt, size_t msgLen)
{
    SSF_REQUIRE(context != NULL);
    SSF_REQUIRE(context->magic == SSF_SLHDSA_CONTEXT_MAGIC);
    SSF_REQUIRE((msgOpt != NULL) || (msgLen == 0u));

    /* Did Begin succeed? */
    if (!context->failed) _SSFSLHDSAThUpdate(&context->hmsg, msgOpt, msgLen);
}

/* --------------------------------------------------------------------------------------------- */
/* Returns the verdict of a streaming verification and wipes the context.                        */
/* --------------------------------------------------------------------------------------------- */
bool SSFSLHDSAVerifyEnd(SSFSLHDSAContext_t *context, const uint8_t *pk, size_t pkLen,
                        const uint8_t *sig, size_t sigLen)
{
    SSFSLHDSASet_t st;
    bool valid = false;

    SSF_REQUIRE(context != NULL);
    SSF_REQUIRE(context->magic == SSF_SLHDSA_CONTEXT_MAGIC);
    SSF_REQUIRE(pk != NULL);
    SSF_REQUIRE(sig != NULL);

    /* Did Begin succeed? */
    if (!context->failed)
    {
        /* Yes, are pk and R the ones Begin was given? The rest of sig is read only here */
        _SSFSLHDSASetInit(&st, (SSFSLHDSAParam_t)context->param, context->pk);
        if ((pkLen == (2u * (size_t)st.prm->n)) && (sigLen == st.prm->sigSize) &&
            (memcmp(pk, context->pk, pkLen) == 0) && (memcmp(sig, context->r, st.prm->n) == 0))
        {
            /* Yes, R from the copy just compared, so the caller's buffer is read for it once */
            valid = _SSFSLHDSAFinish(&st, &context->hmsg, context->r, &context->pk[st.prm->n],
                                     sig);
        }
    }
    _SSF_SLHDSA_SCRUB(*context);
    return valid;
}

/* --------------------------------------------------------------------------------------------- */
/* Abandons a streaming verification and wipes the context.                                      */
/* --------------------------------------------------------------------------------------------- */
void SSFSLHDSADeInit(SSFSLHDSAContext_t *context)
{
    SSF_REQUIRE(context != NULL);
    SSF_REQUIRE(context->magic == SSF_SLHDSA_CONTEXT_MAGIC);

    _SSF_SLHDSA_SCRUB(*context);
}

/* --------------------------------------------------------------------------------------------- */
/* Verifies a pure SLH-DSA signature over msgOpt with context string ctxOpt; see ssfslhdsa.md.   */
/* --------------------------------------------------------------------------------------------- */
bool SSFSLHDSAVerify(SSFSLHDSAParam_t p, const uint8_t *pk, size_t pkLen, const uint8_t *msgOpt,
                     size_t msgLen, const uint8_t *ctxOpt, size_t ctxLen, const uint8_t *sig,
                     size_t sigLen)
{
    SSFSLHDSAContext_t context;

    SSF_REQUIRE((msgOpt != NULL) || (msgLen == 0u));

    memset(&context, 0, sizeof(context));
    if (!SSFSLHDSAVerifyBegin(&context, p, pk, pkLen, ctxOpt, ctxLen, sig, sigLen)) return false;
    SSFSLHDSAVerifyUpdate(&context, msgOpt, msgLen);
    return SSFSLHDSAVerifyEnd(&context, pk, pkLen, sig, sigLen);
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if pk has the length of a public key of the set (FIPS 205 3.1).                  */
/* --------------------------------------------------------------------------------------------- */
bool SSFSLHDSACheckPublicKey(SSFSLHDSAParam_t p, const uint8_t *pk, size_t pkLen)
{
    uint8_t shake;

    SSF_REQUIRE(pk != NULL);

    return (pkLen == (2u * (size_t)_SSFSLHDSAGetParams(p, &shake)->n));
}

/* --------------------------------------------------------------------------------------------- */
/* Returns the public key size of the set in bytes.                                              */
/* --------------------------------------------------------------------------------------------- */
size_t SSFSLHDSAGetPKSize(SSFSLHDSAParam_t p)
{
    uint8_t shake;

    SSF_REQUIRE((p > SSF_SLHDSA_PARAM_MIN) && (p < SSF_SLHDSA_PARAM_MAX));

    return 2u * (size_t)_SSFSLHDSAGetParams(p, &shake)->n;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns the signature size of the set in bytes.                                               */
/* --------------------------------------------------------------------------------------------- */
size_t SSFSLHDSAGetSigSize(SSFSLHDSAParam_t p)
{
    uint8_t shake;

    SSF_REQUIRE((p > SSF_SLHDSA_PARAM_MIN) && (p < SSF_SLHDSA_PARAM_MAX));

    return _SSFSLHDSAGetParams(p, &shake)->sigSize;
}

/* --------------------------------------------------------------------------------------------- */
/* Unit test seams                                                                               */
/* --------------------------------------------------------------------------------------------- */
#if SSF_CONFIG_SLHDSA_UNIT_TEST == 1
void _SSFSLHDSAUTGetParams(SSFSLHDSAParam_t p, SSFSLHDSAUTParams_t *paramsOut)
{
    const SSFSLHDSAParams_t *prm;
    uint8_t shake;

    SSF_REQUIRE(paramsOut != NULL);

    prm = _SSFSLHDSAGetParams(p, &shake);
    paramsOut->n = prm->n; paramsOut->h = prm->h; paramsOut->d = prm->d; paramsOut->hp = prm->hp;
    paramsOut->a = prm->a; paramsOut->k = prm->k; paramsOut->m = prm->m; paramsOut->len = prm->len;
    paramsOut->shake = shake; paramsOut->category = prm->category; paramsOut->mdSize = prm->mdSize;
    paramsOut->treeSize = prm->treeSize; paramsOut->leafSize = prm->leafSize;
    paramsOut->sigSize = prm->sigSize;
}

void _SSFSLHDSAUTAdrsSet(uint8_t adrsInOut[SSF_SLHDSA_UT_ADRS_SIZE], uint8_t field, uint64_t v)
{
    static const uint8_t offs[] = { SSF_SLHDSA_ADRS_LAYER, SSF_SLHDSA_ADRS_TREE,
                                    SSF_SLHDSA_ADRS_TYPE, SSF_SLHDSA_ADRS_KEY_PAIR,
                                    SSF_SLHDSA_ADRS_CHAIN, SSF_SLHDSA_ADRS_HASH };

    SSF_REQUIRE(adrsInOut != NULL);
    SSF_REQUIRE(field <= SSF_SLHDSA_UT_ADRS_HASH);

    /* Is it the tree address? */
    if (field == SSF_SLHDSA_UT_ADRS_TREE) _SSFSLHDSAAdrsSetTree(adrsInOut, v);
    /* No, is it the type (and clear)? */
    else if (field == SSF_SLHDSA_UT_ADRS_TYPE_AND_CLEAR)
    {
        _SSFSLHDSAAdrsSetType(adrsInOut, (uint32_t)v);
    }
    /* No, a 4-byte word */
    else _SSFSLHDSAAdrsSet32(adrsInOut, offs[field], (uint32_t)v);
}

uint32_t _SSFSLHDSAUTAdrsGet(const uint8_t adrs[SSF_SLHDSA_UT_ADRS_SIZE], uint8_t field)
{
    SSF_REQUIRE(adrs != NULL);
    SSF_REQUIRE((field == SSF_SLHDSA_UT_ADRS_KEY_PAIR) || (field == SSF_SLHDSA_UT_ADRS_HASH));

    return _SSFSLHDSAGet32(&adrs[(field == SSF_SLHDSA_UT_ADRS_KEY_PAIR) ?
                                 SSF_SLHDSA_ADRS_KEY_PAIR : SSF_SLHDSA_ADRS_HASH]);
}

void _SSFSLHDSAUTAdrsC(const uint8_t adrs[SSF_SLHDSA_UT_ADRS_SIZE],
                       uint8_t adrscOut[SSF_SLHDSA_UT_ADRSC_SIZE])
{
    SSF_REQUIRE(adrs != NULL);
    SSF_REQUIRE(adrscOut != NULL);

    _SSFSLHDSAAdrsC(adrs, adrscOut);
}

uint32_t _SSFSLHDSAUTBase2b(const uint8_t *x, uint8_t b, uint32_t i)
{
    SSF_REQUIRE(x != NULL);
    SSF_REQUIRE((b >= 1u) && (b <= 16u));

    return _SSFSLHDSABase2b(x, b, i);
}

void _SSFSLHDSAUTWotsDigits(SSFSLHDSAParam_t p, const uint8_t *msg, uint8_t *digitsOut)
{
    const SSFSLHDSAParams_t *prm;
    uint8_t shake;
    uint32_t csum;
    uint32_t i;

    SSF_REQUIRE(msg != NULL);
    SSF_REQUIRE(digitsOut != NULL);

    prm = _SSFSLHDSAGetParams(p, &shake);
    csum = _SSFSLHDSAWotsCsum(msg, prm->n);
    for (i = 0; i < prm->len; i++) digitsOut[i] = _SSFSLHDSAWotsDigit(msg, prm->n, csum, i);
}

void _SSFSLHDSAUTF(SSFSLHDSAParam_t p, const uint8_t *pkSeed,
                   const uint8_t adrs[SSF_SLHDSA_UT_ADRS_SIZE], const uint8_t *in, uint8_t *hashOut)
{
    SSFSLHDSAHash_t hc;
    SSFSLHDSASet_t st;

    SSF_REQUIRE(pkSeed != NULL);
    SSF_REQUIRE(adrs != NULL);
    SSF_REQUIRE(in != NULL);
    SSF_REQUIRE(hashOut != NULL);

    _SSFSLHDSASetInit(&st, p, pkSeed);
    _SSFSLHDSAHashInit(&hc, &st);
    _SSFSLHDSAF(&hc, adrs, in, hashOut);
    _SSFSLHDSAHashDeInit(&hc);
}

void _SSFSLHDSAUTH(SSFSLHDSAParam_t p, const uint8_t *pkSeed,
                   const uint8_t adrs[SSF_SLHDSA_UT_ADRS_SIZE], const uint8_t *left,
                   const uint8_t *right, uint8_t *hashOut)
{
    SSFSLHDSAHash_t hc;
    SSFSLHDSASet_t st;

    SSF_REQUIRE(pkSeed != NULL);
    SSF_REQUIRE(adrs != NULL);
    SSF_REQUIRE(left != NULL);
    SSF_REQUIRE(right != NULL);
    SSF_REQUIRE(hashOut != NULL);

    _SSFSLHDSASetInit(&st, p, pkSeed);
    _SSFSLHDSAHashInit(&hc, &st);
    _SSFSLHDSAH(&hc, adrs, left, right, hashOut);
    _SSFSLHDSAHashDeInit(&hc);
}

/* Feeds in[0..inLen) to thInOut in pieces of 1, 2, .. piece bytes, repeating */
static void _SSFSLHDSAUTFeed(SSFSLHDSAHashState_t *thInOut, const uint8_t *in, size_t inLen,
                             size_t piece)
{
    size_t sz = 1u;
    size_t c;

    SSF_REQUIRE(piece >= 1u);

    while (inLen > 0u)
    {
        c = (sz < inLen) ? sz : inLen;
        _SSFSLHDSAThUpdate(thInOut, in, c);
        in = &in[c];
        inLen -= c;
        sz = (sz % piece) + 1u;
    }
}

void _SSFSLHDSAUTT(SSFSLHDSAParam_t p, const uint8_t *pkSeed,
                   const uint8_t adrs[SSF_SLHDSA_UT_ADRS_SIZE], const uint8_t *in, size_t inLen,
                   size_t piece, uint8_t *hashOut)
{
    SSFSLHDSAHash_t hc;
    SSFSLHDSASet_t st;
    SSFSLHDSAHashState_t th;

    SSF_REQUIRE(pkSeed != NULL);
    SSF_REQUIRE(adrs != NULL);
    SSF_REQUIRE((in != NULL) || (inLen == 0u));
    SSF_REQUIRE(piece >= 1u);
    SSF_REQUIRE(hashOut != NULL);

    _SSFSLHDSASetInit(&st, p, pkSeed);
    _SSFSLHDSAHashInit(&hc, &st);
    _SSFSLHDSATBegin(&hc, adrs, &th);
    _SSFSLHDSAUTFeed(&th, in, inLen, piece);
    _SSFSLHDSAThEnd(&th, hashOut, st.prm->n);
    _SSFSLHDSAHashDeInit(&hc);
}

void _SSFSLHDSAUTHmsg(SSFSLHDSAParam_t p, const uint8_t *r, const uint8_t *pkSeed,
                      const uint8_t *pkRoot, const uint8_t *msgOpt, size_t msgLen, size_t piece,
                      uint8_t *hashOut)
{
    SSFSLHDSASet_t st;
    SSFSLHDSAHashState_t th;

    SSF_REQUIRE((msgOpt != NULL) || (msgLen == 0u));

    _SSFSLHDSASetInit(&st, p, pkSeed);
    _SSFSLHDSAHmsgBegin(&st, r, pkRoot, &th);
    _SSFSLHDSAUTFeed(&th, msgOpt, msgLen, piece);
    _SSFSLHDSAHmsgEnd(&st, r, &th, hashOut);
}

void _SSFSLHDSAUTChain(SSFSLHDSAParam_t p, const uint8_t *pkSeed,
                       const uint8_t adrs[SSF_SLHDSA_UT_ADRS_SIZE], const uint8_t *x,
                       uint8_t start, uint8_t steps, uint8_t *hashOut)
{
    SSFSLHDSAHash_t hc;
    SSFSLHDSASet_t st;
    uint8_t a[SSF_SLHDSA_ADRS_SIZE];
    uint8_t tmp[SSF_SLHDSA_N_MAX];

    SSF_REQUIRE((start + (uint32_t)steps) <= SSF_SLHDSA_W_MAX);

    _SSFSLHDSASetInit(&st, p, pkSeed);
    _SSFSLHDSAHashInit(&hc, &st);
    memcpy(a, adrs, sizeof(a));
    memcpy(tmp, x, st.prm->n);
    _SSFSLHDSAChain(&hc, a, tmp, start, steps);
    memcpy(hashOut, tmp, st.prm->n);
    _SSF_SLHDSA_SCRUB(tmp);
    _SSF_SLHDSA_SCRUB(a);
    _SSFSLHDSAHashDeInit(&hc);
}

void _SSFSLHDSAUTWotsPkFromSig(SSFSLHDSAParam_t p, const uint8_t *pkSeed,
                               const uint8_t adrs[SSF_SLHDSA_UT_ADRS_SIZE], const uint8_t *sig,
                               const uint8_t *msg, uint8_t *pkOut)
{
    SSFSLHDSAHash_t hc;
    SSFSLHDSAHashState_t th;
    SSFSLHDSASet_t st;
    uint8_t a[SSF_SLHDSA_ADRS_SIZE];

    SSF_REQUIRE(pkSeed != NULL);
    SSF_REQUIRE(adrs != NULL);
    SSF_REQUIRE(sig != NULL);
    SSF_REQUIRE(msg != NULL);
    SSF_REQUIRE(pkOut != NULL);

    _SSFSLHDSASetInit(&st, p, pkSeed);
    _SSFSLHDSAHashInit(&hc, &st);
    memcpy(a, adrs, sizeof(a));
    _SSFSLHDSAWotsPkFromSig(&hc, &th, a, sig, msg, pkOut);
    _SSF_SLHDSA_SCRUB(a);
    _SSFSLHDSAHashDeInit(&hc);
}

bool _SSFSLHDSAUTVerifyInternal(SSFSLHDSAParam_t p, const uint8_t *pk, size_t pkLen,
                                const uint8_t *mPrimeOpt, size_t mPrimeLen, const uint8_t *sig,
                                size_t sigLen, const uint8_t *rootOpt)
{
    SSFSLHDSAContext_t context;
    SSFSLHDSASet_t st;
    bool valid;

    SSF_REQUIRE(pk != NULL);
    SSF_REQUIRE((mPrimeOpt != NULL) || (mPrimeLen == 0u));
    SSF_REQUIRE(sig != NULL);

    memset(&context, 0, sizeof(context));
    if (!_SSFSLHDSABegin(&context, p, pk, pkLen, 0u, sig, sigLen)) return false;
    SSFSLHDSAVerifyUpdate(&context, mPrimeOpt, mPrimeLen);
    /* Is PK.root kept for the final check? */
    if (rootOpt == NULL) return SSFSLHDSAVerifyEnd(&context, pk, pkLen, sig, sigLen);
    _SSFSLHDSASetInit(&st, p, context.pk);
    valid = _SSFSLHDSAFinish(&st, &context.hmsg, context.r, rootOpt, sig);
    _SSF_SLHDSA_SCRUB(context);
    return valid;
}

size_t _SSFSLHDSAUTHashStateSize(void)
{
    return sizeof(SSFSLHDSAHash_t);
}
#endif /* SSF_CONFIG_SLHDSA_UNIT_TEST */
#endif /* SSF_SLHDSA_ENABLE */
