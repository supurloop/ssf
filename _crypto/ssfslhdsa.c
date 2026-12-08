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
void (*_SSFSLHDSAScrubTestHook)(const void *buf, size_t len) = NULL;
#define _SSF_SLHDSA_SCRUB_HOOK(b) \
    do { if (_SSFSLHDSAScrubTestHook != NULL) _SSFSLHDSAScrubTestHook(&(b), sizeof(b)); } while (0)
#else
#define _SSF_SLHDSA_SCRUB_HOOK(b) do { } while (0)
#endif /* SSF_CONFIG_SLHDSA_UNIT_TEST */

/* Wipes object b, which held data derived from the inputs (FIPS 205 3.1). */
#define _SSF_SLHDSA_SCRUB(b) \
    do { SSFCryptSecureZero(&(b), sizeof(b)); _SSF_SLHDSA_SCRUB_HOOK(b); } while (0)

/* --------------------------------------------------------------------------------------------- */
/* Local defines                                                                                 */
/* --------------------------------------------------------------------------------------------- */
#define SSF_SLHDSA_N_MAX (32u)              /* Largest n */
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
static const SSFSLHDSAParams_t _ssfSLHDSAParams[SSF_SLHDSA_SETS_PER_FAMILY] =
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
static const uint8_t _ssfSLHDSAZeros[SSF_SHA2_64_BLOCK_BYTE_SIZE - 16u] = { 0u };
#endif

/* Hash state of one verification: the set and, for SHA2, PK.seed's block already compressed */
typedef struct
{
    const SSFSLHDSAParams_t *prm;       /* The set's row of Table 2 */
    const uint8_t *pkSeed;              /* PK.seed, n bytes */
    uint8_t shake;                      /* 1 for the SHAKE family */
    uint8_t big;                        /* 1 if H, T and H_msg use SHA-512 (SHA2, category 3, 5) */
#if SSF_SLHDSA_CONFIG_ENABLE_SHA2 == 1
    SSFSHA2_32Context_t s256;           /* SHA-256 after PK.seed || toByte(0, 64 - n) */
    SSFSHA2_64Context_t s512;           /* SHA-512 after PK.seed || toByte(0, 128 - n), if big */
#endif
} SSFSLHDSAHash_t;

/* One open hash: a tweakable hash or H_msg */
typedef struct
{
    union
    {
#if SSF_SLHDSA_CONFIG_ENABLE_SHA2 == 1
        SSFSHA2_32Context_t s256;
        SSFSHA2_64Context_t s512;
#endif
#if SSF_SLHDSA_CONFIG_ENABLE_SHAKE == 1
        SSFSHA3Context_t shake;
#endif
    } u;
    uint8_t kind;                       /* SSF_SLHDSA_KIND_* */
} SSFSLHDSATh_t;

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
static void _SSFSLHDSAPut32(uint8_t *b, uint32_t v)
{
    b[0] = (uint8_t)(v >> 24); b[1] = (uint8_t)(v >> 16); b[2] = (uint8_t)(v >> 8);
    b[3] = (uint8_t)v;
}

/* --------------------------------------------------------------------------------------------- */
/* Internal: returns the row of Table 2 for an enabled set, and whether it is a SHAKE set.       */
/* --------------------------------------------------------------------------------------------- */
static const SSFSLHDSAParams_t *_SSFSLHDSAGetParams(SSFSLHDSAParam_t p, uint8_t *shake)
{
    SSF_REQUIRE((p > SSF_SLHDSA_PARAM_MIN) && (p < SSF_SLHDSA_PARAM_MAX));
    SSF_REQUIRE(shake != NULL);

    *shake = (p >= SSF_SLHDSA_PARAM_SHAKE_128S) ? 1u : 0u;
    SSF_REQUIRE(((*shake == 0u) && (SSF_SLHDSA_CONFIG_ENABLE_SHA2 == 1)) ||
                ((*shake == 1u) && (SSF_SLHDSA_CONFIG_ENABLE_SHAKE == 1)));
    return &_ssfSLHDSAParams[(uint32_t)p % SSF_SLHDSA_SETS_PER_FAMILY];
}

/* --------------------------------------------------------------------------------------------- */
/* Internal: writes a 4-byte ADRS word at offset off (FIPS 205 Table 1 setters).                 */
/* --------------------------------------------------------------------------------------------- */
static void _SSFSLHDSAAdrsSet32(uint8_t *adrs, uint8_t off, uint32_t v)
{
    _SSFSLHDSAPut32(&adrs[off], v);
}

/* --------------------------------------------------------------------------------------------- */
/* Internal: ADRS.setTreeAddress(t): toByte(t, 12), its top 4 bytes zero.                        */
/* --------------------------------------------------------------------------------------------- */
static void _SSFSLHDSAAdrsSetTree(uint8_t *adrs, uint64_t t)
{
    _SSFSLHDSAPut32(&adrs[SSF_SLHDSA_ADRS_TREE], 0u);
    _SSFSLHDSAPut32(&adrs[SSF_SLHDSA_ADRS_TREE + 4u], (uint32_t)(t >> 32));
    _SSFSLHDSAPut32(&adrs[SSF_SLHDSA_ADRS_TREE + 8u], (uint32_t)t);
}

/* --------------------------------------------------------------------------------------------- */
/* Internal: ADRS.setTypeAndClear(Y): the type, then the last 12 bytes zero.                     */
/* --------------------------------------------------------------------------------------------- */
static void _SSFSLHDSAAdrsSetType(uint8_t *adrs, uint32_t type)
{
    _SSFSLHDSAPut32(&adrs[SSF_SLHDSA_ADRS_TYPE], type);
    memset(&adrs[SSF_SLHDSA_ADRS_KEY_PAIR], 0, SSF_SLHDSA_ADRS_SIZE - SSF_SLHDSA_ADRS_KEY_PAIR);
}

/* --------------------------------------------------------------------------------------------- */
/* Internal: out = ADRS^c = ADRS[3] || ADRS[8:16] || ADRS[19] || ADRS[20:32] (FIPS 205 11.2).    */
/* --------------------------------------------------------------------------------------------- */
static void _SSFSLHDSAAdrsC(const uint8_t *adrs, uint8_t *out)
{
    out[0] = adrs[SSF_SLHDSA_ADRS_LAYER + 3u];
    memcpy(&out[1], &adrs[SSF_SLHDSA_ADRS_TREE + 4u], 8u);
    out[9] = adrs[SSF_SLHDSA_ADRS_TYPE + 3u];
    memcpy(&out[10], &adrs[SSF_SLHDSA_ADRS_KEY_PAIR], 12u);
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
    return (v >> ((at * 8u) - end)) & ((1ul << b) - 1u);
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
/* Internal: prepares the hash state for a set and PK.seed; the SHA2 sets compress the padded    */
/* PK.seed block here once, for every later call (FIPS 205 11.2).                                */
/* --------------------------------------------------------------------------------------------- */
static void _SSFSLHDSAHashInit(SSFSLHDSAHash_t *hc, SSFSLHDSAParam_t p, const uint8_t *pkSeed)
{
    SSF_REQUIRE(hc != NULL);
    SSF_REQUIRE(pkSeed != NULL);

    memset(hc, 0, sizeof(*hc));
    hc->prm = _SSFSLHDSAGetParams(p, &hc->shake);
    hc->pkSeed = pkSeed;
    hc->big = ((hc->shake == 0u) && (hc->prm->category != 1u)) ? 1u : 0u;
#if SSF_SLHDSA_CONFIG_ENABLE_SHA2 == 1
    /* Is it a SHA2 set? */
    if (hc->shake == 0u)
    {
        /* Yes, F always uses SHA-256; H, T and H_msg use SHA-512 in categories 3 and 5 */
        SSFSHA256Begin(&hc->s256);
        SSFSHA256Update(&hc->s256, pkSeed, hc->prm->n);
        SSFSHA256Update(&hc->s256, _ssfSLHDSAZeros, SSF_SHA2_32_BLOCK_BYTE_SIZE - hc->prm->n);
        /* Do H, T and H_msg use SHA-512? */
        if (hc->big == 1u)
        {
            /* Yes */
            SSFSHA512Begin(&hc->s512);
            SSFSHA512Update(&hc->s512, pkSeed, hc->prm->n);
            SSFSHA512Update(&hc->s512, _ssfSLHDSAZeros, SSF_SHA2_64_BLOCK_BYTE_SIZE - hc->prm->n);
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
static void _SSFSLHDSAThUpdate(SSFSLHDSATh_t *th, const uint8_t *in, size_t len)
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
        else SSFSHA256Update(&th->u.s256, in, chunk);
        in = &in[chunk];
        len -= chunk;
    }
#endif
}

/* --------------------------------------------------------------------------------------------- */
/* Internal: finishes an open hash into out[0..outLen), outLen at most the digest size.          */
/* --------------------------------------------------------------------------------------------- */
static void _SSFSLHDSAThEnd(SSFSLHDSATh_t *th, uint8_t *out, size_t outLen)
{
#if SSF_SLHDSA_CONFIG_ENABLE_SHA2 == 1
    uint8_t full[SSF_SHA2_512_BYTE_SIZE];
#endif

#if SSF_SLHDSA_CONFIG_ENABLE_SHAKE == 1
    /* Is it SHAKE256? */
    if (th->kind == SSF_SLHDSA_KIND_SHAKE)
    {
        /* Yes, squeeze and wipe */
        SSFSHAKESqueeze(&th->u.shake, out, outLen);
        SSFSHAKEDeInit(&th->u.shake);
        return;
    }
#endif
#if SSF_SLHDSA_CONFIG_ENABLE_SHA2 == 1
    /* No, Trunc of the full digest; End wipes the SHA-2 context */
    if (th->kind == SSF_SLHDSA_KIND_SHA512) SSFSHA512End(&th->u.s512, full, sizeof(full));
    else SSFSHA256End(&th->u.s256, full, SSF_SHA2_256_BYTE_SIZE);
    memcpy(out, full, outLen);
    _SSF_SLHDSA_SCRUB(full);
#endif
}

/* --------------------------------------------------------------------------------------------- */
/* Internal: opens a tweakable hash at adrs: SHA-x(PK.seed || toByte(0, bl - n) || ADRS^c || ..) */
/* from the precomputed block, or SHAKE256(PK.seed || ADRS || ..); big selects SHA-512.          */
/* --------------------------------------------------------------------------------------------- */
static void _SSFSLHDSAThBegin(const SSFSLHDSAHash_t *hc, uint8_t big, const uint8_t *adrs,
                              SSFSLHDSATh_t *th)
{
#if SSF_SLHDSA_CONFIG_ENABLE_SHA2 == 1
    uint8_t c[SSF_SLHDSA_ADRSC_SIZE];
#endif

#if SSF_SLHDSA_CONFIG_ENABLE_SHAKE == 1
    /* Is it a SHAKE set? */
    if (hc->shake == 1u)
    {
        /* Yes */
        th->kind = SSF_SLHDSA_KIND_SHAKE;
        SSFSHAKE256Begin(&th->u.shake);
        SSFSHAKEAbsorb(&th->u.shake, hc->pkSeed, hc->prm->n);
        SSFSHAKEAbsorb(&th->u.shake, adrs, SSF_SLHDSA_ADRS_SIZE);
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
        th->kind = SSF_SLHDSA_KIND_SHA512;
        th->u.s512 = hc->s512;
        SSFSHA512Update(&th->u.s512, c, sizeof(c));
    }
    else
    {
        /* No, SHA-256 */
        th->kind = SSF_SLHDSA_KIND_SHA256;
        th->u.s256 = hc->s256;
        SSFSHA256Update(&th->u.s256, c, sizeof(c));
    }
    _SSF_SLHDSA_SCRUB(c);
#endif
    (void)big;
}

/* --------------------------------------------------------------------------------------------- */
/* Internal: out = F(PK.seed, ADRS, in), n bytes; out may be in.                                 */
/* --------------------------------------------------------------------------------------------- */
static void _SSFSLHDSAF(const SSFSLHDSAHash_t *hc, const uint8_t *adrs, const uint8_t *in,
                        uint8_t *out)
{
    SSFSLHDSATh_t th;

    _SSFSLHDSAThBegin(hc, 0u, adrs, &th);
    _SSFSLHDSAThUpdate(&th, in, hc->prm->n);
    _SSFSLHDSAThEnd(&th, out, hc->prm->n);
}

/* --------------------------------------------------------------------------------------------- */
/* Internal: out = H(PK.seed, ADRS, left || right), n bytes; out may be left or right.           */
/* --------------------------------------------------------------------------------------------- */
static void _SSFSLHDSAH(const SSFSLHDSAHash_t *hc, const uint8_t *adrs, const uint8_t *left,
                        const uint8_t *right, uint8_t *out)
{
    SSFSLHDSATh_t th;

    _SSFSLHDSAThBegin(hc, hc->big, adrs, &th);
    _SSFSLHDSAThUpdate(&th, left, hc->prm->n);
    _SSFSLHDSAThUpdate(&th, right, hc->prm->n);
    _SSFSLHDSAThEnd(&th, out, hc->prm->n);
}

/* --------------------------------------------------------------------------------------------- */
/* Internal: opens T_l(PK.seed, ADRS, ..); its inputs follow through _SSFSLHDSAThUpdate.         */
/* --------------------------------------------------------------------------------------------- */
static void _SSFSLHDSATBegin(const SSFSLHDSAHash_t *hc, const uint8_t *adrs, SSFSLHDSATh_t *th)
{
    _SSFSLHDSAThBegin(hc, hc->big, adrs, th);
}

/* --------------------------------------------------------------------------------------------- */
/* Internal: opens H_msg(R, PK.seed, PK.root, ..); the message follows through                   */
/* _SSFSLHDSAThUpdate (FIPS 205 11.1, 11.2).                                                     */
/* --------------------------------------------------------------------------------------------- */
static void _SSFSLHDSAHmsgBegin(const SSFSLHDSAHash_t *hc, const uint8_t *r,
                                const uint8_t *pkRoot, SSFSLHDSATh_t *th)
{
    SSF_REQUIRE(hc != NULL);
    SSF_REQUIRE(r != NULL);
    SSF_REQUIRE(pkRoot != NULL);
    SSF_REQUIRE(th != NULL);

#if SSF_SLHDSA_CONFIG_ENABLE_SHAKE == 1
    /* Is it a SHAKE set? */
    if (hc->shake == 1u)
    {
        /* Yes, SHAKE256(R || PK.seed || PK.root || M, 8m) */
        th->kind = SSF_SLHDSA_KIND_SHAKE;
        SSFSHAKE256Begin(&th->u.shake);
    }
#endif
#if SSF_SLHDSA_CONFIG_ENABLE_SHA2 == 1
    /* Is it a SHA2 set? */
    if (hc->shake == 0u)
    {
        /* Yes, SHA-x(R || PK.seed || PK.root || M), x = 512 in categories 3 and 5 */
        th->kind = (hc->big == 1u) ? SSF_SLHDSA_KIND_SHA512 : SSF_SLHDSA_KIND_SHA256;
        /* Is it SHA-512? */
        if (hc->big == 1u) SSFSHA512Begin(&th->u.s512);
        else SSFSHA256Begin(&th->u.s256);
    }
#endif
    _SSFSLHDSAThUpdate(th, r, hc->prm->n);
    _SSFSLHDSAThUpdate(th, hc->pkSeed, hc->prm->n);
    _SSFSLHDSAThUpdate(th, pkRoot, hc->prm->n);
}

/* --------------------------------------------------------------------------------------------- */
/* Internal: finishes H_msg into digest[0..m). SHA2: MGF1-SHA-x(R || PK.seed || SHA-x(..), m)    */
/* (FIPS 205 11.2, RFC 8017 B.2.1).                                                              */
/* --------------------------------------------------------------------------------------------- */
static void _SSFSLHDSAHmsgEnd(const SSFSLHDSAHash_t *hc, const uint8_t *r, SSFSLHDSATh_t *th,
                              uint8_t *digest)
{
#if SSF_SLHDSA_CONFIG_ENABLE_SHA2 == 1
    uint8_t inner[SSF_SHA2_512_BYTE_SIZE];
    uint8_t counter[4];
    SSFSLHDSATh_t mgf;
    size_t dl;
    size_t done = 0;
    size_t take;
    uint32_t c = 0;
#endif

    SSF_REQUIRE(hc != NULL);
    SSF_REQUIRE(r != NULL);
    SSF_REQUIRE(th != NULL);
    SSF_REQUIRE(digest != NULL);

#if SSF_SLHDSA_CONFIG_ENABLE_SHAKE == 1
    /* Is it a SHAKE set? */
    if (hc->shake == 1u) { _SSFSLHDSAThEnd(th, digest, hc->prm->m); return; }
#endif
#if SSF_SLHDSA_CONFIG_ENABLE_SHA2 == 1
    /* No, the inner digest, then MGF1 over R || PK.seed || that digest */
    dl = (hc->big == 1u) ? SSF_SHA2_512_BYTE_SIZE : SSF_SHA2_256_BYTE_SIZE;
    _SSFSLHDSAThEnd(th, inner, dl);
    while (done < hc->prm->m)
    {
        _SSFSLHDSAPut32(counter, c);
        mgf.kind = th->kind;
        /* Is it SHA-512? */
        if (mgf.kind == SSF_SLHDSA_KIND_SHA512) SSFSHA512Begin(&mgf.u.s512);
        else SSFSHA256Begin(&mgf.u.s256);
        _SSFSLHDSAThUpdate(&mgf, r, hc->prm->n);
        _SSFSLHDSAThUpdate(&mgf, hc->pkSeed, hc->prm->n);
        _SSFSLHDSAThUpdate(&mgf, inner, dl);
        _SSFSLHDSAThUpdate(&mgf, counter, sizeof(counter));
        take = ((hc->prm->m - done) < dl) ? (hc->prm->m - done) : dl;
        _SSFSLHDSAThEnd(&mgf, &digest[done], take);
        done += take;
        c++;
    }
    _SSF_SLHDSA_SCRUB(inner);
    _SSF_SLHDSA_SCRUB(counter);
#endif
}

/* --------------------------------------------------------------------------------------------- */
/* Internal: x = chain(x, start, steps) in place (FIPS 205 Algorithm 5); start + steps <= w - 1. */
/* --------------------------------------------------------------------------------------------- */
static void _SSFSLHDSAChain(const SSFSLHDSAHash_t *hc, uint8_t *adrs, uint8_t *x, uint32_t start,
                            uint32_t steps)
{
    uint32_t j;

    for (j = start; j < (start + steps); j++)
    {
        _SSFSLHDSAAdrsSet32(adrs, SSF_SLHDSA_ADRS_HASH, j);
        _SSFSLHDSAF(hc, adrs, x, x);
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Internal: out = wots_pkFromSig(sig, msg, PK.seed, ADRS) (FIPS 205 Algorithm 8); each chain    */
/* end goes into T_len as it is made. adrs is a WOTS_HASH address; its chain and hash change.    */
/* --------------------------------------------------------------------------------------------- */
static void _SSFSLHDSAWotsPkFromSig(const SSFSLHDSAHash_t *hc, uint8_t *adrs, const uint8_t *sig,
                                    const uint8_t *msg, uint8_t *out)
{
    SSFSLHDSATh_t th;
    uint8_t pkAdrs[SSF_SLHDSA_ADRS_SIZE];
    uint8_t tmp[SSF_SLHDSA_N_MAX];
    uint32_t csum;
    uint32_t i;
    uint8_t digit;
    uint8_t n;

    SSF_REQUIRE(hc != NULL);
    SSF_REQUIRE(adrs != NULL);
    SSF_REQUIRE(sig != NULL);
    SSF_REQUIRE(msg != NULL);
    SSF_REQUIRE(out != NULL);

    n = hc->prm->n;
    csum = _SSFSLHDSAWotsCsum(msg, n);
    /* wotspkADRS: type WOTS_PK, the same key pair (Algorithm 8 lines 13..15) */
    memcpy(pkAdrs, adrs, sizeof(pkAdrs));
    _SSFSLHDSAAdrsSetType(pkAdrs, SSF_SLHDSA_WOTS_PK);
    _SSFSLHDSAAdrsSet32(pkAdrs, SSF_SLHDSA_ADRS_KEY_PAIR,
                        _SSFSLHDSAGet32(&adrs[SSF_SLHDSA_ADRS_KEY_PAIR]));
    _SSFSLHDSATBegin(hc, pkAdrs, &th);
    for (i = 0; i < hc->prm->len; i++)
    {
        digit = _SSFSLHDSAWotsDigit(msg, n, csum, i);
        _SSFSLHDSAAdrsSet32(adrs, SSF_SLHDSA_ADRS_CHAIN, i);
        memcpy(tmp, &sig[i * (uint32_t)n], n);
        _SSFSLHDSAChain(hc, adrs, tmp, digit, SSF_SLHDSA_W_MAX - (uint32_t)digit);
        _SSFSLHDSAThUpdate(&th, tmp, n);
    }
    _SSFSLHDSAThEnd(&th, out, n);
    _SSF_SLHDSA_SCRUB(tmp);
    _SSF_SLHDSA_SCRUB(pkAdrs);
}

/* --------------------------------------------------------------------------------------------- */
/* Unit test seams                                                                               */
/* --------------------------------------------------------------------------------------------- */
#if SSF_CONFIG_SLHDSA_UNIT_TEST == 1
void _SSFSLHDSAUTGetParams(SSFSLHDSAParam_t p, SSFSLHDSAUTParams_t *out)
{
    const SSFSLHDSAParams_t *prm;
    uint8_t shake;

    SSF_REQUIRE(out != NULL);

    prm = _SSFSLHDSAGetParams(p, &shake);
    out->n = prm->n; out->h = prm->h; out->d = prm->d; out->hp = prm->hp; out->a = prm->a;
    out->k = prm->k; out->m = prm->m; out->len = prm->len; out->shake = shake;
    out->category = prm->category; out->mdSize = prm->mdSize; out->treeSize = prm->treeSize;
    out->leafSize = prm->leafSize; out->sigSize = prm->sigSize;
}

void _SSFSLHDSAUTAdrsSet(uint8_t adrs[SSF_SLHDSA_UT_ADRS_SIZE], uint8_t field, uint64_t v)
{
    static const uint8_t offs[] = { SSF_SLHDSA_ADRS_LAYER, SSF_SLHDSA_ADRS_TREE,
                                    SSF_SLHDSA_ADRS_TYPE, SSF_SLHDSA_ADRS_KEY_PAIR,
                                    SSF_SLHDSA_ADRS_CHAIN, SSF_SLHDSA_ADRS_HASH };

    SSF_REQUIRE(adrs != NULL);
    SSF_REQUIRE(field <= SSF_SLHDSA_UT_ADRS_HASH);

    if (field == SSF_SLHDSA_UT_ADRS_TREE) _SSFSLHDSAAdrsSetTree(adrs, v);
    else if (field == SSF_SLHDSA_UT_ADRS_TYPE_AND_CLEAR) _SSFSLHDSAAdrsSetType(adrs, (uint32_t)v);
    else _SSFSLHDSAAdrsSet32(adrs, offs[field], (uint32_t)v);
}

uint32_t _SSFSLHDSAUTAdrsGet(const uint8_t adrs[SSF_SLHDSA_UT_ADRS_SIZE], uint8_t field)
{
    SSF_REQUIRE(adrs != NULL);
    SSF_REQUIRE((field == SSF_SLHDSA_UT_ADRS_KEY_PAIR) || (field == SSF_SLHDSA_UT_ADRS_HASH));

    return _SSFSLHDSAGet32(&adrs[(field == SSF_SLHDSA_UT_ADRS_KEY_PAIR) ?
                                 SSF_SLHDSA_ADRS_KEY_PAIR : SSF_SLHDSA_ADRS_HASH]);
}

void _SSFSLHDSAUTAdrsC(const uint8_t adrs[SSF_SLHDSA_UT_ADRS_SIZE],
                       uint8_t out[SSF_SLHDSA_UT_ADRSC_SIZE])
{
    SSF_REQUIRE(adrs != NULL);
    SSF_REQUIRE(out != NULL);

    _SSFSLHDSAAdrsC(adrs, out);
}

uint32_t _SSFSLHDSAUTBase2b(const uint8_t *x, uint8_t b, uint32_t i)
{
    SSF_REQUIRE(x != NULL);
    SSF_REQUIRE((b >= 1u) && (b <= 16u));

    return _SSFSLHDSABase2b(x, b, i);
}

void _SSFSLHDSAUTWotsDigits(SSFSLHDSAParam_t p, const uint8_t *msg, uint8_t *digits)
{
    const SSFSLHDSAParams_t *prm;
    uint8_t shake;
    uint32_t csum;
    uint32_t i;

    SSF_REQUIRE(msg != NULL);
    SSF_REQUIRE(digits != NULL);

    prm = _SSFSLHDSAGetParams(p, &shake);
    csum = _SSFSLHDSAWotsCsum(msg, prm->n);
    for (i = 0; i < prm->len; i++) digits[i] = _SSFSLHDSAWotsDigit(msg, prm->n, csum, i);
}

void _SSFSLHDSAUTF(SSFSLHDSAParam_t p, const uint8_t *pkSeed,
                   const uint8_t adrs[SSF_SLHDSA_UT_ADRS_SIZE], const uint8_t *in, uint8_t *out)
{
    SSFSLHDSAHash_t hc;

    _SSFSLHDSAHashInit(&hc, p, pkSeed);
    _SSFSLHDSAF(&hc, adrs, in, out);
    _SSFSLHDSAHashDeInit(&hc);
}

void _SSFSLHDSAUTH(SSFSLHDSAParam_t p, const uint8_t *pkSeed,
                   const uint8_t adrs[SSF_SLHDSA_UT_ADRS_SIZE], const uint8_t *left,
                   const uint8_t *right, uint8_t *out)
{
    SSFSLHDSAHash_t hc;

    _SSFSLHDSAHashInit(&hc, p, pkSeed);
    _SSFSLHDSAH(&hc, adrs, left, right, out);
    _SSFSLHDSAHashDeInit(&hc);
}

/* Feeds in[0..inLen) to th in pieces of 1, 2, .. piece bytes, repeating */
static void _SSFSLHDSAUTFeed(SSFSLHDSATh_t *th, const uint8_t *in, size_t inLen, size_t piece)
{
    size_t sz = 1u;
    size_t c;

    SSF_REQUIRE(piece >= 1u);

    while (inLen > 0u)
    {
        c = (sz < inLen) ? sz : inLen;
        _SSFSLHDSAThUpdate(th, in, c);
        in = &in[c];
        inLen -= c;
        sz = (sz % piece) + 1u;
    }
}

void _SSFSLHDSAUTT(SSFSLHDSAParam_t p, const uint8_t *pkSeed,
                   const uint8_t adrs[SSF_SLHDSA_UT_ADRS_SIZE], const uint8_t *in, size_t inLen,
                   size_t piece, uint8_t *out)
{
    SSFSLHDSAHash_t hc;
    SSFSLHDSATh_t th;

    _SSFSLHDSAHashInit(&hc, p, pkSeed);
    _SSFSLHDSATBegin(&hc, adrs, &th);
    _SSFSLHDSAUTFeed(&th, in, inLen, piece);
    _SSFSLHDSAThEnd(&th, out, hc.prm->n);
    _SSFSLHDSAHashDeInit(&hc);
}

void _SSFSLHDSAUTHmsg(SSFSLHDSAParam_t p, const uint8_t *r, const uint8_t *pkSeed,
                      const uint8_t *pkRoot, const uint8_t *msgOpt, size_t msgLen, size_t piece,
                      uint8_t *out)
{
    SSFSLHDSAHash_t hc;
    SSFSLHDSATh_t th;

    SSF_REQUIRE((msgOpt != NULL) || (msgLen == 0u));

    _SSFSLHDSAHashInit(&hc, p, pkSeed);
    _SSFSLHDSAHmsgBegin(&hc, r, pkRoot, &th);
    _SSFSLHDSAUTFeed(&th, msgOpt, msgLen, piece);
    _SSFSLHDSAHmsgEnd(&hc, r, &th, out);
    _SSFSLHDSAHashDeInit(&hc);
}

void _SSFSLHDSAUTChain(SSFSLHDSAParam_t p, const uint8_t *pkSeed,
                       const uint8_t adrs[SSF_SLHDSA_UT_ADRS_SIZE], const uint8_t *x,
                       uint8_t start, uint8_t steps, uint8_t *out)
{
    SSFSLHDSAHash_t hc;
    uint8_t a[SSF_SLHDSA_ADRS_SIZE];
    uint8_t tmp[SSF_SLHDSA_N_MAX];

    SSF_REQUIRE((start + (uint32_t)steps) <= SSF_SLHDSA_W_MAX);

    _SSFSLHDSAHashInit(&hc, p, pkSeed);
    memcpy(a, adrs, sizeof(a));
    memcpy(tmp, x, hc.prm->n);
    _SSFSLHDSAChain(&hc, a, tmp, start, steps);
    memcpy(out, tmp, hc.prm->n);
    _SSFSLHDSAHashDeInit(&hc);
}

void _SSFSLHDSAUTWotsPkFromSig(SSFSLHDSAParam_t p, const uint8_t *pkSeed,
                               const uint8_t adrs[SSF_SLHDSA_UT_ADRS_SIZE], const uint8_t *sig,
                               const uint8_t *msg, uint8_t *out)
{
    SSFSLHDSAHash_t hc;
    uint8_t a[SSF_SLHDSA_ADRS_SIZE];

    _SSFSLHDSAHashInit(&hc, p, pkSeed);
    memcpy(a, adrs, sizeof(a));
    _SSFSLHDSAWotsPkFromSig(&hc, a, sig, msg, out);
    _SSFSLHDSAHashDeInit(&hc);
}
#endif /* SSF_CONFIG_SLHDSA_UNIT_TEST */
#endif /* SSF_SLHDSA_ENABLE */
