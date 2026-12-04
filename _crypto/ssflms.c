/* --------------------------------------------------------------------------------------------- */
/* Small System Framework                                                                        */
/*                                                                                               */
/* ssflms.c                                                                                      */
/* Provides LMS / HSS hash-based signature verification interface (RFC 8554)                     */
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
#include "ssflms.h"
#include "ssfsha2.h"

#if (SSF_LMS_CONFIG_ENABLE_SHA256_M32 != 0u) && (SSF_LMS_CONFIG_ENABLE_SHA256_M32 != 1u)
#error SSF_LMS_CONFIG_ENABLE_SHA256_M32 must be 0 or 1.
#endif
#if (SSF_LMS_CONFIG_MAX_LEVELS < 1u) || (SSF_LMS_CONFIG_MAX_LEVELS > 8u)
#error SSF_LMS_CONFIG_MAX_LEVELS must be 1..8.
#endif

#if SSF_LMS_ENABLE
/* --------------------------------------------------------------------------------------------- */
/* Local defines                                                                                 */
/* --------------------------------------------------------------------------------------------- */
#define SSF_LMS_I_SIZE (16u)            /* Tree identifier I */
#define SSF_LMS_MAX_N (32u)             /* Largest n or m of the enabled families */
#define SSF_LMS_D_PBLC (0x8080u)        /* Domain separators (RFC 8554 4.3, 4.5, 5.3) */
#define SSF_LMS_D_MESG (0x8181u)
#define SSF_LMS_D_LEAF (0x8282u)
#define SSF_LMS_D_INTR (0x8383u)
#define SSF_LMS_SIG_FIXED (12u)         /* q, LM-OTS type and LMS type in an LMS signature */

/* LM-OTS parameters (RFC 8554 Table 1) */
typedef struct
{
    uint8_t n;                          /* Hash output bytes */
    uint8_t w;                          /* Winternitz width in bits */
    uint16_t p;                         /* Chains */
    uint8_t ls;                         /* Checksum left shift */
} SSFLMSOtsParams_t;

/* LMS parameters (RFC 8554 Table 2) */
typedef struct
{
    uint8_t m;                          /* Node bytes */
    uint8_t h;                          /* Tree height */
} SSFLMSTreeParams_t;

/* --------------------------------------------------------------------------------------------- */
/* Internal: reads a big-endian u32.                                                             */
/* --------------------------------------------------------------------------------------------- */
static uint32_t _SSFLMSGet32(const uint8_t *b)
{
    return (((uint32_t)b[0]) << 24) | (((uint32_t)b[1]) << 16) | (((uint32_t)b[2]) << 8) |
           ((uint32_t)b[3]);
}

/* --------------------------------------------------------------------------------------------- */
/* Internal: writes a big-endian u32.                                                            */
/* --------------------------------------------------------------------------------------------- */
static void _SSFLMSPut32(uint8_t *b, uint32_t v)
{
    b[0] = (uint8_t)(v >> 24); b[1] = (uint8_t)(v >> 16); b[2] = (uint8_t)(v >> 8);
    b[3] = (uint8_t)v;
}

/* --------------------------------------------------------------------------------------------- */
/* Internal: returns true and the parameters if otsType is an enabled LM-OTS typecode.           */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFLMSOtsParams(uint32_t otsType, SSFLMSOtsParams_t *op)
{
    SSF_REQUIRE(op != NULL);

    switch (otsType)
    {
    case SSF_LMOTS_SHA256_N32_W1: op->n = 32u; op->w = 1u; op->p = 265u; op->ls = 7u; break;
    case SSF_LMOTS_SHA256_N32_W2: op->n = 32u; op->w = 2u; op->p = 133u; op->ls = 6u; break;
    case SSF_LMOTS_SHA256_N32_W4: op->n = 32u; op->w = 4u; op->p = 67u; op->ls = 4u; break;
    case SSF_LMOTS_SHA256_N32_W8: op->n = 32u; op->w = 8u; op->p = 34u; op->ls = 0u; break;
    default: return false;
    }
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Internal: returns true and the parameters if lmsType is an enabled LMS typecode.              */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFLMSTreeParams(uint32_t lmsType, SSFLMSTreeParams_t *tp)
{
    SSF_REQUIRE(tp != NULL);

    switch (lmsType)
    {
    case SSF_LMS_SHA256_M32_H5: tp->m = 32u; tp->h = 5u; break;
    case SSF_LMS_SHA256_M32_H10: tp->m = 32u; tp->h = 10u; break;
    case SSF_LMS_SHA256_M32_H15: tp->m = 32u; tp->h = 15u; break;
    case SSF_LMS_SHA256_M32_H20: tp->m = 32u; tp->h = 20u; break;
    case SSF_LMS_SHA256_M32_H25: tp->m = 32u; tp->h = 25u; break;
    default: return false;
    }
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Internal: returns the length of an LM-OTS signature, 4 + n * (p + 1).                         */
/* --------------------------------------------------------------------------------------------- */
static size_t _SSFLMSOtsSigLen(const SSFLMSOtsParams_t *op)
{
    SSF_REQUIRE(op != NULL);

    return 4u + ((size_t)op->n * ((size_t)op->p + 1u));
}

/* --------------------------------------------------------------------------------------------- */
/* Internal: returns the length of the LMS signature at sig[0..avail), or 0 if not well formed.  */
/* --------------------------------------------------------------------------------------------- */
static size_t _SSFLMSSigLen(const uint8_t *sig, size_t avail)
{
    SSFLMSOtsParams_t op;
    SSFLMSTreeParams_t tp;
    size_t otsLen;
    size_t len;

    SSF_REQUIRE(sig != NULL);

    /* Are q and the LM-OTS type there, and is the type known? */
    if ((avail < 8u) || (!_SSFLMSOtsParams(_SSFLMSGet32(&sig[4]), &op))) return 0;
    otsLen = _SSFLMSOtsSigLen(&op);
    /* Is the LMS type there, and is it known? */
    if ((avail < (8u + otsLen)) || (!_SSFLMSTreeParams(_SSFLMSGet32(&sig[4u + otsLen]), &tp)))
    {
        /* No */
        return 0;
    }
    /* Yes, does the whole signature fit? */
    len = SSF_LMS_SIG_FIXED + (otsLen - 4u) + ((size_t)tp.m * (size_t)tp.h);
    return (len <= avail) ? len : 0u;
}

/* --------------------------------------------------------------------------------------------- */
/* Internal: returns the length of the LMS public key at pub[0..avail) and its parameters, or 0 */
/* if it is not well formed.                                                                     */
/* --------------------------------------------------------------------------------------------- */
static size_t _SSFLMSPubLen(const uint8_t *pub, size_t avail, SSFLMSOtsParams_t *op,
                            SSFLMSTreeParams_t *tp)
{
    size_t len;

    SSF_REQUIRE(pub != NULL);
    SSF_REQUIRE(op != NULL);
    SSF_REQUIRE(tp != NULL);

    /* Are both types there and known? */
    if ((avail < 8u) || (!_SSFLMSTreeParams(_SSFLMSGet32(pub), tp)) ||
        (!_SSFLMSOtsParams(_SSFLMSGet32(&pub[4]), op)))
    {
        /* No */
        return 0;
    }
    /* Yes, does the whole key fit? */
    len = 8u + SSF_LMS_I_SIZE + tp->m;
    return (len <= avail) ? len : 0u;
}

/* --------------------------------------------------------------------------------------------- */
/* Internal: returns coef(S, i, w), the i-th w-bit value of S (RFC 8554 3.1.3).                  */
/* --------------------------------------------------------------------------------------------- */
static uint8_t _SSFLMSCoef(const uint8_t *s, size_t i, uint8_t w)
{
    uint8_t perByte = (uint8_t)(8u / w);
    uint8_t shift = (uint8_t)(8u - ((w * (uint8_t)(i % perByte)) + w));

    SSF_REQUIRE(s != NULL);

    return (uint8_t)((s[(i * w) / 8u] >> shift) & ((1u << w) - 1u));
}

/* --------------------------------------------------------------------------------------------- */
/* Internal: feeds msg[0..len) to a SHA-256 context in chunks the uint32_t length can carry.     */
/* --------------------------------------------------------------------------------------------- */
static void _SSFLMSHashMsg(SSFSHA2_32Context_t *ctx, const uint8_t *msg, size_t len)
{
    uint32_t chunk;

    SSF_REQUIRE(ctx != NULL);
    SSF_REQUIRE((msg != NULL) || (len == 0u));

    while (len > 0u)
    {
        chunk = (len > 0x80000000ul) ? 0x80000000ul : (uint32_t)len;
        SSFSHA256Update(ctx, msg, chunk);
        msg = &msg[chunk];
        len -= chunk;
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Internal: computes the LM-OTS public key candidate Kc (RFC 8554 Algorithm 4b, step 3).        */
/* --------------------------------------------------------------------------------------------- */
static void _SSFLMSOtsCandidate(const SSFLMSOtsParams_t *op, const uint8_t *id, uint32_t q,
                                const uint8_t *otsSig, const uint8_t *msg, size_t msgLen,
                                uint8_t *kc)
{
    SSFSHA2_32Context_t ctx;
    uint8_t qc[SSF_LMS_MAX_N + 2u];     /* Q || Cksm(Q) */
    uint8_t chain[SSF_LMS_I_SIZE + 4u + 2u + 1u + SSF_LMS_MAX_N];
    uint16_t sum = 0;
    uint16_t i;
    uint8_t a;
    uint8_t j;
    uint8_t top = (uint8_t)((1u << op->w) - 1u);
    const uint8_t *c = &otsSig[4];
    const uint8_t *y = &otsSig[4u + op->n];

    SSF_REQUIRE(op != NULL);
    SSF_REQUIRE(id != NULL);
    SSF_REQUIRE(otsSig != NULL);
    SSF_REQUIRE((msg != NULL) || (msgLen == 0u));
    SSF_REQUIRE(kc != NULL);

    /* Q = H(I || u32str(q) || u16str(D_MESG) || C || message) */
    memcpy(chain, id, SSF_LMS_I_SIZE);
    _SSFLMSPut32(&chain[SSF_LMS_I_SIZE], q);
    chain[SSF_LMS_I_SIZE + 4u] = (uint8_t)(SSF_LMS_D_MESG >> 8);
    chain[SSF_LMS_I_SIZE + 5u] = (uint8_t)SSF_LMS_D_MESG;
    SSFSHA256Begin(&ctx);
    SSFSHA256Update(&ctx, chain, SSF_LMS_I_SIZE + 6u);
    SSFSHA256Update(&ctx, c, op->n);
    _SSFLMSHashMsg(&ctx, msg, msgLen);
    SSFSHA256End(&ctx, qc, op->n);

    /* Cksm(Q) (Algorithm 2), appended big-endian */
    for (i = 0; i < (uint16_t)((op->n * 8u) / op->w); i++)
    {
        sum = (uint16_t)(sum + (top - _SSFLMSCoef(qc, i, op->w)));
    }
    sum = (uint16_t)(sum << op->ls);
    qc[op->n] = (uint8_t)(sum >> 8);
    qc[op->n + 1u] = (uint8_t)sum;

    /* Kc = H(I || u32str(q) || u16str(D_PBLC) || z[0] || ... || z[p-1]) */
    chain[SSF_LMS_I_SIZE + 4u] = (uint8_t)(SSF_LMS_D_PBLC >> 8);
    chain[SSF_LMS_I_SIZE + 5u] = (uint8_t)SSF_LMS_D_PBLC;
    SSFSHA256Begin(&ctx);
    SSFSHA256Update(&ctx, chain, SSF_LMS_I_SIZE + 6u);
    for (i = 0; i < op->p; i++)
    {
        /* Complete chain i from step a: tmp = H(I || u32str(q) || u16str(i) || u8str(j) || tmp) */
        a = _SSFLMSCoef(qc, i, op->w);
        chain[SSF_LMS_I_SIZE + 4u] = (uint8_t)(i >> 8);
        chain[SSF_LMS_I_SIZE + 5u] = (uint8_t)i;
        memcpy(&chain[SSF_LMS_I_SIZE + 7u], &y[(size_t)i * op->n], op->n);
        for (j = a; j < top; j++)
        {
            chain[SSF_LMS_I_SIZE + 6u] = j;
            SSFSHA256(chain, SSF_LMS_I_SIZE + 7u + op->n, &chain[SSF_LMS_I_SIZE + 7u], op->n);
        }
        SSFSHA256Update(&ctx, &chain[SSF_LMS_I_SIZE + 7u], op->n);
    }
    SSFSHA256End(&ctx, kc, op->n);
}

/* --------------------------------------------------------------------------------------------- */
/* Internal: true if sig is a valid LMS signature of msg under the LMS public key (Algorithm 6). */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFLMSVerifyTree(const uint8_t *pub, size_t pubLen, const uint8_t *sig,
                              size_t sigLen, const uint8_t *msg, size_t msgLen)
{
    SSFLMSOtsParams_t op = { 0u, 0u, 0u, 0u };
    SSFLMSTreeParams_t tp = { 0u, 0u };
    uint8_t node[SSF_LMS_I_SIZE + 4u + 2u + (2u * SSF_LMS_MAX_N)];
    uint8_t *tmp = &node[SSF_LMS_I_SIZE + 6u];
    const uint8_t *id = &pub[8];
    const uint8_t *path;
    uint32_t q;
    uint32_t r;
    uint8_t level;
    size_t otsLen;

    SSF_REQUIRE(pub != NULL);
    SSF_REQUIRE(sig != NULL);
    SSF_REQUIRE((msg != NULL) || (msgLen == 0u));

    /* Is the public key well formed, with its exact length (Algorithm 6 steps 1, 2)? */
    if ((pubLen == 0u) || (_SSFLMSPubLen(pub, pubLen, &op, &tp) != pubLen)) return false;
    otsLen = _SSFLMSOtsSigLen(&op);

    /* Is the signature exactly an LMS signature of the key's types (Algorithm 6a step 2)? */
    if ((sigLen < (SSF_LMS_SIG_FIXED + (otsLen - 4u))) ||
        (memcmp(&sig[4], &pub[4], 4u) != 0) || (memcmp(&sig[4u + otsLen], pub, 4u) != 0) ||
        (sigLen != (SSF_LMS_SIG_FIXED + (otsLen - 4u) + ((size_t)tp.m * tp.h))))
    {
        /* No */
        return false;
    }
    /* Is q a leaf of the tree? */
    q = _SSFLMSGet32(sig);
    if (q >= (1ul << tp.h)) return false;

    /* Kc from the LM-OTS signature, then the leaf: H(I || u32str(r) || u16str(D_LEAF) || Kc) */
    _SSFLMSOtsCandidate(&op, id, q, &sig[4], msg, msgLen, tmp);
    memcpy(node, id, SSF_LMS_I_SIZE);
    r = (1ul << tp.h) + q;
    _SSFLMSPut32(&node[SSF_LMS_I_SIZE], r);
    node[SSF_LMS_I_SIZE + 4u] = (uint8_t)(SSF_LMS_D_LEAF >> 8);
    node[SSF_LMS_I_SIZE + 5u] = (uint8_t)SSF_LMS_D_LEAF;
    SSFSHA256(node, SSF_LMS_I_SIZE + 6u + op.n, tmp, tp.m);

    /* Up the path: H(I || u32str(r / 2) || u16str(D_INTR) || left || right) */
    path = &sig[8u + otsLen];
    node[SSF_LMS_I_SIZE + 4u] = (uint8_t)(SSF_LMS_D_INTR >> 8);
    node[SSF_LMS_I_SIZE + 5u] = (uint8_t)SSF_LMS_D_INTR;
    for (level = 0; level < tp.h; level++)
    {
        /* Is the node a right child (odd)? */
        if ((r & 1u) == 1u)
        {
            /* Yes, the path node is on the left */
            memcpy(&tmp[tp.m], tmp, tp.m);
            memcpy(tmp, &path[(size_t)level * tp.m], tp.m);
        }
        else
        {
            /* No, the path node is on the right */
            memcpy(&tmp[tp.m], &path[(size_t)level * tp.m], tp.m);
        }
        r >>= 1;
        _SSFLMSPut32(&node[SSF_LMS_I_SIZE], r);
        SSFSHA256(node, SSF_LMS_I_SIZE + 6u + (2u * (uint32_t)tp.m), tmp, tp.m);
    }
    /* Is the candidate root T[1]? */
    return (memcmp(tmp, &pub[8u + SSF_LMS_I_SIZE], tp.m) == 0);
}

/* --------------------------------------------------------------------------------------------- */
/* Verifies an HSS signature over msgOpt[0..msgLen) with an HSS public key; see ssflms.md.       */
/* --------------------------------------------------------------------------------------------- */
bool SSFLMSVerify(const uint8_t *pub, size_t pubLen, const uint8_t *sig, size_t sigLen,
                  const uint8_t *msgOpt, size_t msgLen)
{
    const uint8_t *key;
    size_t keyLen;
    size_t at = 4u;
    size_t sl;
    size_t pl;
    SSFLMSOtsParams_t op;
    SSFLMSTreeParams_t tp;
    uint32_t levels;
    uint32_t i;

    SSF_REQUIRE(pub != NULL);
    SSF_REQUIRE(sig != NULL);
    SSF_REQUIRE((msgOpt != NULL) || (msgLen == 0u));

    /* Are L and Nspk there, L in 1..MAX_LEVELS, and Nspk = L - 1 (RFC 8554 6.3)? */
    if ((pubLen < 4u) || (sigLen < 4u)) return false;
    levels = _SSFLMSGet32(pub);
    if ((levels < 1u) || (levels > SSF_LMS_CONFIG_MAX_LEVELS) ||
        (_SSFLMSGet32(sig) != (levels - 1u)))
    {
        /* No */
        return false;
    }
    /* Yes, each level's LMS signature over the next level's public key */
    key = &pub[4];
    keyLen = pubLen - 4u;
    for (i = 0; i < (levels - 1u); i++)
    {
        sl = _SSFLMSSigLen(&sig[at], sigLen - at);
        if (sl == 0u) return false;
        pl = _SSFLMSPubLen(&sig[at + sl], sigLen - at - sl, &op, &tp);
        if (pl == 0u) return false;
        if (!_SSFLMSVerifyTree(key, keyLen, &sig[at], sl, &sig[at + sl], pl)) return false;
        key = &sig[at + sl];
        keyLen = pl;
        at += (sl + pl);
    }
    /* The last level's signature over the message is the rest of the signature, exactly */
    return _SSFLMSVerifyTree(key, keyLen, &sig[at], sigLen - at, msgOpt, msgLen);
}

/* --------------------------------------------------------------------------------------------- */
/* Verifies an LMS signature over msgOpt[0..msgLen) with an LMS public key; see ssflms.md.       */
/* --------------------------------------------------------------------------------------------- */
bool SSFLMSVerifyTree(const uint8_t *pub, size_t pubLen, const uint8_t *sig, size_t sigLen,
                      const uint8_t *msgOpt, size_t msgLen)
{
    SSF_REQUIRE(pub != NULL);
    SSF_REQUIRE(sig != NULL);
    SSF_REQUIRE((msgOpt != NULL) || (msgLen == 0u));

    return _SSFLMSVerifyTree(pub, pubLen, sig, sigLen, msgOpt, msgLen);
}
#endif /* SSF_LMS_ENABLE */
