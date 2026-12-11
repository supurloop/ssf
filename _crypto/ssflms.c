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
#if (SSF_LMS_CONFIG_ENABLE_SHA256_M24 != 0u) && (SSF_LMS_CONFIG_ENABLE_SHA256_M24 != 1u)
#error SSF_LMS_CONFIG_ENABLE_SHA256_M24 must be 0 or 1.
#endif
#if (SSF_LMS_CONFIG_ENABLE_SHAKE_M32 != 0u) && (SSF_LMS_CONFIG_ENABLE_SHAKE_M32 != 1u)
#error SSF_LMS_CONFIG_ENABLE_SHAKE_M32 must be 0 or 1.
#endif
#if (SSF_LMS_CONFIG_ENABLE_SHAKE_M24 != 0u) && (SSF_LMS_CONFIG_ENABLE_SHAKE_M24 != 1u)
#error SSF_LMS_CONFIG_ENABLE_SHAKE_M24 must be 0 or 1.
#endif
#if SSF_LMS_ENABLE_SHAKE && (SSF_SHA3_CONFIG_ENABLE != 1)
#error The SSF_LMS SHAKE families need ssfsha3 (SSF_SHA3_CONFIG_ENABLE 1).
#endif
#if (SSF_LMS_CONFIG_MAX_LEVELS < 1u) || (SSF_LMS_CONFIG_MAX_LEVELS > 8u)
#error SSF_LMS_CONFIG_MAX_LEVELS must be 1..8.
#endif

#if SSF_LMS_ENABLE
/* Verification only: every stack and context buffer below holds public data (key, signature,   */
/* message digest and the values computed from them), so none is wiped after use.               */
#define SSF_LMS_CONTEXT_MAGIC (0x4C4D5331ul)    /* Streaming context validity marker */

/* --------------------------------------------------------------------------------------------- */
/* Local defines                                                                                 */
/* --------------------------------------------------------------------------------------------- */
#define SSF_LMS_I_SIZE (16u)            /* Tree identifier I */
#define SSF_LMS_MAX_N (32u)             /* Largest n or m */
#define SSF_LMS_D_PBLC (0x8080u)        /* Domain separators (RFC 8554 4.3, 4.5, 5.3) */
#define SSF_LMS_D_MESG (0x8181u)
#define SSF_LMS_D_LEAF (0x8282u)
#define SSF_LMS_D_INTR (0x8383u)
#define SSF_LMS_SIG_FIXED (12u)         /* q, LM-OTS type and LMS type in an LMS signature */
#define SSF_LMS_PREFIX (SSF_LMS_I_SIZE + 6u)    /* I || u32str(q or r) || u16str(D or i) */
#define SSF_LMS_FAMILY_SHAKE_M32 (2u)   /* Families 0..3: SHA-256 M32, M24, SHAKE M32, M24 */

/* LM-OTS parameters (RFC 8554 Table 1, RFC 9858 Table 1) */
typedef struct
{
    uint8_t family;                     /* Hash family, 0..3 */
    uint8_t n;                          /* Hash output bytes */
    uint8_t w;                          /* Winternitz width in bits */
    uint16_t p;                         /* Chains */
    uint8_t ls;                         /* Checksum left shift */
} SSFLMSOtsParams_t;

/* LMS parameters (RFC 8554 Table 2, RFC 9858 Table 2) */
typedef struct
{
    uint8_t family;                     /* Hash family, 0..3 */
    uint8_t m;                          /* Node bytes */
    uint8_t h;                          /* Tree height */
} SSFLMSTreeParams_t;

/* p and ls by n (32, 24) and width index (W1, W2, W4, W8) */
static const uint16_t _SSFLMSOtsP[2][4] = { { 265u, 133u, 67u, 34u }, { 200u, 101u, 51u, 26u } };
static const uint8_t _SSFLMSOtsLs[2][4] = { { 7u, 6u, 4u, 0u }, { 8u, 6u, 4u, 0u } };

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
static void _SSFLMSPut32(uint8_t *bytesOut, uint32_t v)
{
    bytesOut[0] = (uint8_t)(v >> 24); bytesOut[1] = (uint8_t)(v >> 16);
    bytesOut[2] = (uint8_t)(v >> 8); bytesOut[3] = (uint8_t)v;
}

/* --------------------------------------------------------------------------------------------- */
/* Internal: returns true if the hash family (0..3) is enabled.                                  */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFLMSFamilyOn(uint8_t family)
{
    switch (family)
    {
    case 0u: return (SSF_LMS_CONFIG_ENABLE_SHA256_M32 == 1);
    case 1u: return (SSF_LMS_CONFIG_ENABLE_SHA256_M24 == 1);
    case 2u: return (SSF_LMS_CONFIG_ENABLE_SHAKE_M32 == 1);
    default: return (SSF_LMS_CONFIG_ENABLE_SHAKE_M24 == 1);
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Internal: returns true and the parameters if otsType is an enabled LM-OTS typecode.           */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFLMSOtsParams(uint32_t otsType, SSFLMSOtsParams_t *opOut)
{
    uint8_t idx;

    SSF_REQUIRE(opOut != NULL);

    /* Is it one of the 16 codes 1..16 (four families of four widths)? */
    if ((otsType < SSF_LMOTS_SHA256_N32_W1) || (otsType > SSF_LMOTS_SHAKE_N24_W8)) return false;
    idx = (uint8_t)(otsType - SSF_LMOTS_SHA256_N32_W1);
    opOut->family = (uint8_t)(idx / 4u);
    if (!_SSFLMSFamilyOn(opOut->family)) return false;
    opOut->n = ((opOut->family & 1u) == 1u) ? 24u : 32u;
    opOut->w = (uint8_t)(1u << (idx % 4u));
    opOut->p = _SSFLMSOtsP[opOut->family & 1u][idx % 4u];
    opOut->ls = _SSFLMSOtsLs[opOut->family & 1u][idx % 4u];
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Internal: returns true and the parameters if lmsType is an enabled LMS typecode.              */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFLMSTreeParams(uint32_t lmsType, SSFLMSTreeParams_t *tpOut)
{
    uint8_t idx;

    SSF_REQUIRE(tpOut != NULL);

    /* Is it one of the 20 codes 5..24 (four families of five heights)? */
    if ((lmsType < SSF_LMS_SHA256_M32_H5) || (lmsType > SSF_LMS_SHAKE_M24_H25)) return false;
    idx = (uint8_t)(lmsType - SSF_LMS_SHA256_M32_H5);
    tpOut->family = (uint8_t)(idx / 5u);
    if (!_SSFLMSFamilyOn(tpOut->family)) return false;
    tpOut->m = ((tpOut->family & 1u) == 1u) ? 24u : 32u;
    tpOut->h = (uint8_t)(5u * ((idx % 5u) + 1u));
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
/* if it is not well formed or its two types use different hash functions (SP 800-208 4).        */
/* --------------------------------------------------------------------------------------------- */
static size_t _SSFLMSPubLen(const uint8_t *pub, size_t avail, SSFLMSOtsParams_t *opOut,
                            SSFLMSTreeParams_t *tpOut)
{
    size_t len;

    SSF_REQUIRE(pub != NULL);
    SSF_REQUIRE(opOut != NULL);
    SSF_REQUIRE(tpOut != NULL);

    /* Are both types there, known and of one hash family? */
    if ((avail < 8u) || (!_SSFLMSTreeParams(_SSFLMSGet32(pub), tpOut)) ||
        (!_SSFLMSOtsParams(_SSFLMSGet32(&pub[4]), opOut)) || (opOut->family != tpOut->family))
    {
        /* No */
        return 0;
    }
    /* Yes, does the whole key fit? */
    len = 8u + SSF_LMS_I_SIZE + tpOut->m;
    return (len <= avail) ? len : 0u;
}

/* --------------------------------------------------------------------------------------------- */
/* Internal: returns coef(S, i, w), the i-th w-bit value of S (RFC 8554 3.1.3).                  */
/* --------------------------------------------------------------------------------------------- */
static uint8_t _SSFLMSCoef(const uint8_t *s, size_t i, uint8_t w)
{
    uint8_t perByte = (uint8_t)(8u / w);
    uint8_t shift = (uint8_t)(8u - (((uint32_t)w * (uint32_t)(i % perByte)) + w));

    SSF_REQUIRE(s != NULL);

    return (uint8_t)((s[(i * w) / 8u] >> shift) & ((1u << w) - 1u));
}

/* --------------------------------------------------------------------------------------------- */
/* Internal: starts the family's hash in the context.                                            */
/* --------------------------------------------------------------------------------------------- */
static void _SSFLMSHashBegin(SSFLMSContext_t *ctx, uint8_t family)
{
    SSF_REQUIRE(ctx != NULL);

#if SSF_LMS_ENABLE_SHAKE
    /* Is it a SHAKE256 family? */
    if (family >= SSF_LMS_FAMILY_SHAKE_M32) { SSFSHAKE256Begin(&ctx->hash.sha3); return; }
#endif
#if SSF_LMS_ENABLE_SHA256
    SSFSHA256Begin(&ctx->hash.sha2);
#endif
    (void)family;
}

/* --------------------------------------------------------------------------------------------- */
/* Internal: feeds in[0..len) to the family's hash in the context.                               */
/* --------------------------------------------------------------------------------------------- */
static void _SSFLMSHashUpdate(SSFLMSContext_t *ctx, uint8_t family, const uint8_t *in,
                              size_t len)
{
    uint32_t chunk;

    SSF_REQUIRE(ctx != NULL);
    SSF_REQUIRE((in != NULL) || (len == 0u));

#if SSF_LMS_ENABLE_SHAKE
    /* Is it a SHAKE256 family? */
    if (family >= SSF_LMS_FAMILY_SHAKE_M32) { SSFSHAKEAbsorb(&ctx->hash.sha3, in, len); return; }
#endif
#if SSF_LMS_ENABLE_SHA256
    /* SHA-256 takes a uint32_t length: feed in chunks */
    while (len > 0u)
    {
        chunk = (len > 0x80000000ul) ? 0x80000000ul : (uint32_t)len;
        SSFSHA256Update(&ctx->hash.sha2, in, chunk);
        in = &in[chunk];
        len -= chunk;
    }
#endif
    (void)family; (void)chunk;
}

/* --------------------------------------------------------------------------------------------- */
/* Internal: finishes the family's hash in the context into hashOut[0..n).                       */
/* --------------------------------------------------------------------------------------------- */
static void _SSFLMSHashEnd(SSFLMSContext_t *ctx, uint8_t family, uint8_t *hashOut, uint8_t n)
{
#if SSF_LMS_ENABLE_SHA256
    uint8_t full[32];
#endif

    SSF_REQUIRE(ctx != NULL);
    SSF_REQUIRE(hashOut != NULL);

#if SSF_LMS_ENABLE_SHAKE
    /* Is it a SHAKE256 family? Yes, SHAKE256/256 or SHAKE256/192 */
    if (family >= SSF_LMS_FAMILY_SHAKE_M32)
    {
        SSFSHAKESqueeze(&ctx->hash.sha3, hashOut, n);
        SSFSHAKEDeInit(&ctx->hash.sha3);
        return;
    }
#endif
#if SSF_LMS_ENABLE_SHA256
    /* SHA-256, or SHA-256/192: its leftmost 24 bytes (RFC 9858 2.1) */
    SSFSHA256End(&ctx->hash.sha2, full, sizeof(full));
    memcpy(hashOut, full, n);
#endif
    (void)family;
}

/* --------------------------------------------------------------------------------------------- */
/* Internal: hashOut[0..n) = the family's hash of msg[0..msgLen) (msgLen > 0). hashOut may lie   */
/* inside msg: callers hash a buffer into its own tail. SHA-256 goes through a local;            */
/* SSFSHAKE256 absorbs all of msg before it writes hashOut, which this depends on (ssfsha3.md).  */
/* --------------------------------------------------------------------------------------------- */
static void _SSFLMSHash(uint8_t family, const uint8_t *msg, size_t msgLen, uint8_t *hashOut,
                        uint8_t n)
{
#if SSF_LMS_ENABLE_SHA256
    uint8_t full[32];
#endif

    SSF_REQUIRE(msg != NULL);
    SSF_REQUIRE(hashOut != NULL);

#if SSF_LMS_ENABLE_SHAKE
    /* Is it a SHAKE256 family? */
    if (family >= SSF_LMS_FAMILY_SHAKE_M32) { SSFSHAKE256(msg, msgLen, hashOut, n); return; }
#endif
#if SSF_LMS_ENABLE_SHA256
    SSFSHA256(msg, (uint32_t)msgLen, full, sizeof(full));
    memcpy(hashOut, full, n);
#endif
    (void)family;
}

/* --------------------------------------------------------------------------------------------- */
/* Internal: true if sig is exactly an LMS signature of the LMS key's types with a leaf q.       */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFLMSPrepare(const uint8_t *key, size_t keyLen, const uint8_t *sig, size_t sigLen,
                           SSFLMSOtsParams_t *opOut, SSFLMSTreeParams_t *tpOut)
{
    size_t otsLen;

    SSF_REQUIRE(key != NULL);
    SSF_REQUIRE(sig != NULL);
    SSF_REQUIRE(opOut != NULL);
    SSF_REQUIRE(tpOut != NULL);

    /* Is the public key well formed, with its exact length (Algorithm 6 steps 1, 2)? */
    if ((keyLen == 0u) || (_SSFLMSPubLen(key, keyLen, opOut, tpOut) != keyLen)) return false;
    otsLen = _SSFLMSOtsSigLen(opOut);

    /* Is the signature exactly an LMS signature of the key's types (Algorithm 6a step 2)? */
    if ((sigLen < (SSF_LMS_SIG_FIXED + (otsLen - 4u))) ||
        (memcmp(&sig[4], &key[4], 4u) != 0) || (memcmp(&sig[4u + otsLen], key, 4u) != 0) ||
        (sigLen != (SSF_LMS_SIG_FIXED + (otsLen - 4u) + ((size_t)tpOut->m * tpOut->h))))
    {
        /* No */
        return false;
    }
    /* Is q a leaf of the tree? */
    return (_SSFLMSGet32(sig) < (1ul << tpOut->h));
}

/* --------------------------------------------------------------------------------------------- */
/* Internal: starts Q = H(I || u32str(q) || u16str(D_MESG) || C || message) in the context.      */
/* --------------------------------------------------------------------------------------------- */
static void _SSFLMSQBegin(SSFLMSContext_t *ctx, const SSFLMSOtsParams_t *op, const uint8_t *key,
                          const uint8_t *sig)
{
    uint8_t prefix[SSF_LMS_PREFIX];

    SSF_REQUIRE(ctx != NULL);
    SSF_REQUIRE(op != NULL);
    SSF_REQUIRE(key != NULL);
    SSF_REQUIRE(sig != NULL);

    memcpy(prefix, &key[8], SSF_LMS_I_SIZE);
    memcpy(&prefix[SSF_LMS_I_SIZE], sig, 4u);
    prefix[SSF_LMS_I_SIZE + 4u] = (uint8_t)(SSF_LMS_D_MESG >> 8);
    prefix[SSF_LMS_I_SIZE + 5u] = (uint8_t)SSF_LMS_D_MESG;
    _SSFLMSHashBegin(ctx, op->family);
    _SSFLMSHashUpdate(ctx, op->family, prefix, sizeof(prefix));
    _SSFLMSHashUpdate(ctx, op->family, &sig[8], op->n);
}

/* --------------------------------------------------------------------------------------------- */
/* Internal: true if the LM-OTS signature with Q leads up the path to the key's root T[1].       */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFLMSRoot(SSFLMSContext_t *ctx, const SSFLMSOtsParams_t *op,
                        const SSFLMSTreeParams_t *tp, const uint8_t *key, const uint8_t *sig,
                        const uint8_t *q)
{
    uint8_t qc[SSF_LMS_MAX_N + 2u];     /* Q || Cksm(Q) */
    uint8_t chain[SSF_LMS_PREFIX + 1u + SSF_LMS_MAX_N];
    uint8_t node[SSF_LMS_PREFIX + (2u * SSF_LMS_MAX_N)];
    uint8_t *tmp = &node[SSF_LMS_PREFIX];
    const uint8_t *y = &sig[8u + op->n];
    const uint8_t *path = &sig[8u + _SSFLMSOtsSigLen(op)];
    uint8_t top = (uint8_t)((1u << op->w) - 1u);
    uint16_t sum = 0;
    uint16_t i;
    uint32_t r;
    uint8_t a;
    uint8_t j;

    SSF_REQUIRE(ctx != NULL);
    SSF_REQUIRE(op != NULL);
    SSF_REQUIRE(tp != NULL);
    SSF_REQUIRE(key != NULL);
    SSF_REQUIRE(sig != NULL);
    SSF_REQUIRE(q != NULL);

    /* Cksm(Q) (Algorithm 2), appended big-endian */
    memcpy(qc, q, op->n);
    for (i = 0; i < (uint16_t)((op->n * 8u) / op->w); i++)
    {
        sum = (uint16_t)(sum + (top - _SSFLMSCoef(qc, i, op->w)));
    }
    sum = (uint16_t)(sum << op->ls);
    qc[op->n] = (uint8_t)(sum >> 8);
    qc[op->n + 1u] = (uint8_t)sum;

    /* Kc = H(I || u32str(q) || u16str(D_PBLC) || z[0] || ... || z[p-1]) (Algorithm 4b) */
    memcpy(chain, &key[8], SSF_LMS_I_SIZE);
    memcpy(&chain[SSF_LMS_I_SIZE], sig, 4u);
    chain[SSF_LMS_I_SIZE + 4u] = (uint8_t)(SSF_LMS_D_PBLC >> 8);
    chain[SSF_LMS_I_SIZE + 5u] = (uint8_t)SSF_LMS_D_PBLC;
    _SSFLMSHashBegin(ctx, op->family);
    _SSFLMSHashUpdate(ctx, op->family, chain, SSF_LMS_PREFIX);
    for (i = 0; i < op->p; i++)
    {
        /* Complete chain i from step a: tmp = H(I || u32str(q) || u16str(i) || u8str(j) || tmp) */
        a = _SSFLMSCoef(qc, i, op->w);
        chain[SSF_LMS_I_SIZE + 4u] = (uint8_t)(i >> 8);
        chain[SSF_LMS_I_SIZE + 5u] = (uint8_t)i;
        memcpy(&chain[SSF_LMS_PREFIX + 1u], &y[(size_t)i * op->n], op->n);
        for (j = a; j < top; j++)
        {
            chain[SSF_LMS_PREFIX] = j;
            _SSFLMSHash(op->family, chain, SSF_LMS_PREFIX + 1u + op->n,
                        &chain[SSF_LMS_PREFIX + 1u], op->n);
        }
        _SSFLMSHashUpdate(ctx, op->family, &chain[SSF_LMS_PREFIX + 1u], op->n);
    }
    _SSFLMSHashEnd(ctx, op->family, tmp, op->n);

    /* The leaf: H(I || u32str(r) || u16str(D_LEAF) || Kc), r = 2^h + q (Algorithm 6a) */
    memcpy(node, &key[8], SSF_LMS_I_SIZE);
    r = (uint32_t)((1ul << tp->h) + _SSFLMSGet32(sig));
    _SSFLMSPut32(&node[SSF_LMS_I_SIZE], r);
    node[SSF_LMS_I_SIZE + 4u] = (uint8_t)(SSF_LMS_D_LEAF >> 8);
    node[SSF_LMS_I_SIZE + 5u] = (uint8_t)SSF_LMS_D_LEAF;
    _SSFLMSHash(tp->family, node, SSF_LMS_PREFIX + op->n, tmp, tp->m);

    /* Up the path: H(I || u32str(r / 2) || u16str(D_INTR) || left || right) */
    node[SSF_LMS_I_SIZE + 4u] = (uint8_t)(SSF_LMS_D_INTR >> 8);
    node[SSF_LMS_I_SIZE + 5u] = (uint8_t)SSF_LMS_D_INTR;
    for (i = 0; i < tp->h; i++)
    {
        /* Is the node a right child (odd)? */
        if ((r & 1u) == 1u)
        {
            /* Yes, the path node is on the left */
            memcpy(&tmp[tp->m], tmp, tp->m);
            memcpy(tmp, &path[(size_t)i * tp->m], tp->m);
        }
        else
        {
            /* No, the path node is on the right */
            memcpy(&tmp[tp->m], &path[(size_t)i * tp->m], tp->m);
        }
        r >>= 1;
        _SSFLMSPut32(&node[SSF_LMS_I_SIZE], r);
        _SSFLMSHash(tp->family, node, SSF_LMS_PREFIX + (2u * (size_t)tp->m), tmp, tp->m);
    }
    /* Is the candidate root T[1]? */
    return (memcmp(tmp, &key[8u + SSF_LMS_I_SIZE], tp->m) == 0);
}

/* --------------------------------------------------------------------------------------------- */
/* Internal: true if sig is a valid LMS signature of msg under key (context hash as scratch).    */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFLMSVerifyLevel(SSFLMSContext_t *ctx, const uint8_t *key, size_t keyLen,
                               const uint8_t *sig, size_t sigLen, const uint8_t *msg,
                               size_t msgLen)
{
    SSFLMSOtsParams_t op;
    SSFLMSTreeParams_t tp;
    uint8_t q[SSF_LMS_MAX_N];

    SSF_REQUIRE(ctx != NULL);

    if (!_SSFLMSPrepare(key, keyLen, sig, sigLen, &op, &tp)) return false;
    _SSFLMSQBegin(ctx, &op, key, sig);
    _SSFLMSHashUpdate(ctx, op.family, msg, msgLen);
    _SSFLMSHashEnd(ctx, op.family, q, op.n);
    return _SSFLMSRoot(ctx, &op, &tp, key, sig, q);
}

/* --------------------------------------------------------------------------------------------- */
/* Internal: Begin for HSS (hss true) or a bare LMS tree; see SSFLMSVerifyBegin.                 */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFLMSBegin(SSFLMSContext_t *ctx, bool hss, const uint8_t *pub, size_t pubLen,
                         const uint8_t *sig, size_t sigLen)
{
    SSFLMSOtsParams_t op;
    SSFLMSTreeParams_t tp;
    const uint8_t *key = pub;
    size_t keyLen = pubLen;
    size_t at = 0;
    size_t sl;
    size_t pl;
    uint32_t levels = 1u;
    uint32_t i;

    SSF_REQUIRE(ctx != NULL);
    /* A context left by a false Begin holds nothing and may be begun again */
    SSF_REQUIRE((ctx->magic != SSF_LMS_CONTEXT_MAGIC) || ctx->failed);
    SSF_REQUIRE(pub != NULL);
    SSF_REQUIRE(sig != NULL);

    memset(ctx, 0, sizeof(*ctx));
    ctx->failed = true;
    /* Is it HSS? */
    if (hss)
    {
        /* Yes, are L and Nspk there, L in 1..MAX_LEVELS, and Nspk = L - 1 (RFC 8554 6.3)? */
        if ((pubLen < 4u) || (sigLen < 4u)) goto done;
        levels = _SSFLMSGet32(pub);
        if ((levels < 1u) || (levels > SSF_LMS_CONFIG_MAX_LEVELS) ||
            (_SSFLMSGet32(sig) != (levels - 1u)))
        {
            /* No */
            goto done;
        }
        key = &pub[4];
        keyLen = pubLen - 4u;
        at = 4u;
    }
    /* Is the top key well formed? Its family is every level's (U06, SP 800-208 4) */
    if (_SSFLMSPubLen(key, keyLen, &op, &tp) == 0u) goto done;
    ctx->family = tp.family;

    /* Each upper level's LMS signature over the next level's public key */
    for (i = 0; i < (levels - 1u); i++)
    {
        sl = _SSFLMSSigLen(&sig[at], sigLen - at);
        if (sl == 0u) goto done;
        pl = _SSFLMSPubLen(&sig[at + sl], sigLen - at - sl, &op, &tp);
        if ((pl == 0u) || (tp.family != ctx->family)) goto done;
        if (!_SSFLMSVerifyLevel(ctx, key, keyLen, &sig[at], sl, &sig[at + sl], pl)) goto done;
        key = &sig[at + sl];
        keyLen = pl;
        at += (sl + pl);
    }
    /* The last level's signature is the rest of the signature, exactly; start its Q */
    if (!_SSFLMSPrepare(key, keyLen, &sig[at], sigLen - at, &op, &tp)) goto done;
    ctx->family = op.family;
    /* End checks against this copy of the key, not the caller's memory: when L > 1 the key lies */
    /* in sig, and whoever could write there after Begin would choose the key (lms_audit A01)    */
    SSF_ASSERT(keyLen <= sizeof(ctx->key));
    memcpy(ctx->key, key, keyLen);
    _SSFLMSQBegin(ctx, &op, ctx->key, &sig[at]);
    ctx->sig = &sig[at];
    ctx->failed = false;
done:
    ctx->magic = SSF_LMS_CONTEXT_MAGIC;
    return (ctx->failed == false);
}

/* --------------------------------------------------------------------------------------------- */
/* Starts streaming verification of an HSS signature; see ssflms.md.                             */
/* --------------------------------------------------------------------------------------------- */
bool SSFLMSVerifyBegin(SSFLMSContext_t *ctx, const uint8_t *pub, size_t pubLen,
                       const uint8_t *sig, size_t sigLen)
{
    return _SSFLMSBegin(ctx, true, pub, pubLen, sig, sigLen);
}

/* --------------------------------------------------------------------------------------------- */
/* Starts streaming verification of a bare LMS signature; see ssflms.md.                         */
/* --------------------------------------------------------------------------------------------- */
bool SSFLMSVerifyTreeBegin(SSFLMSContext_t *ctx, const uint8_t *pub, size_t pubLen,
                           const uint8_t *sig, size_t sigLen)
{
    return _SSFLMSBegin(ctx, false, pub, pubLen, sig, sigLen);
}

/* --------------------------------------------------------------------------------------------- */
/* Feeds the next message bytes; ignored after a false Begin.                                    */
/* --------------------------------------------------------------------------------------------- */
void SSFLMSVerifyUpdate(SSFLMSContext_t *ctx, const uint8_t *msgOpt, size_t msgLen)
{
    SSF_REQUIRE(ctx != NULL);
    SSF_REQUIRE(ctx->magic == SSF_LMS_CONTEXT_MAGIC);
    SSF_REQUIRE((msgOpt != NULL) || (msgLen == 0u));

    /* Did Begin succeed? */
    if (ctx->failed == false) _SSFLMSHashUpdate(ctx, ctx->family, msgOpt, msgLen);
}

/* --------------------------------------------------------------------------------------------- */
/* Returns the verdict and wipes the context.                                                    */
/* --------------------------------------------------------------------------------------------- */
bool SSFLMSVerifyEnd(SSFLMSContext_t *ctx)
{
    SSFLMSOtsParams_t op;
    SSFLMSTreeParams_t tp;
    uint8_t q[SSF_LMS_MAX_N];
    bool valid = false;
    bool known;

    SSF_REQUIRE(ctx != NULL);
    SSF_REQUIRE(ctx->magic == SSF_LMS_CONTEXT_MAGIC);

    /* Did Begin succeed? */
    if (ctx->failed == false)
    {
        /* Yes, finish Q and check the last level with the key Begin checked and kept. Every  */
        /* length comes from that key: the signature memory is only read within the bounds    */
        /* Begin checked, and a change to it can only make the result false                   */
        known = (_SSFLMSPubLen(ctx->key, sizeof(ctx->key), &op, &tp) != 0u);
        SSF_ASSERT(known);
        _SSFLMSHashEnd(ctx, ctx->family, q, op.n);
        valid = _SSFLMSRoot(ctx, &op, &tp, ctx->key, ctx->sig, q);
    }
    memset(ctx, 0, sizeof(*ctx));
    return valid;
}

/* --------------------------------------------------------------------------------------------- */
/* Abandons a stream and wipes the context.                                                      */
/* --------------------------------------------------------------------------------------------- */
void SSFLMSVerifyDeInit(SSFLMSContext_t *ctx)
{
    SSF_REQUIRE(ctx != NULL);
    SSF_REQUIRE(ctx->magic == SSF_LMS_CONTEXT_MAGIC);

    memset(ctx, 0, sizeof(*ctx));
}

/* --------------------------------------------------------------------------------------------- */
/* Verifies an HSS signature over msgOpt[0..msgLen) with an HSS public key; see ssflms.md.       */
/* --------------------------------------------------------------------------------------------- */
bool SSFLMSVerify(const uint8_t *pub, size_t pubLen, const uint8_t *sig, size_t sigLen,
                  const uint8_t *msgOpt, size_t msgLen)
{
    SSFLMSContext_t ctx;

    SSF_REQUIRE((msgOpt != NULL) || (msgLen == 0u));

    memset(&ctx, 0, sizeof(ctx));
    (void)SSFLMSVerifyBegin(&ctx, pub, pubLen, sig, sigLen);
    SSFLMSVerifyUpdate(&ctx, msgOpt, msgLen);
    return SSFLMSVerifyEnd(&ctx);
}

/* --------------------------------------------------------------------------------------------- */
/* Verifies an LMS signature over msgOpt[0..msgLen) with an LMS public key; see ssflms.md.       */
/* --------------------------------------------------------------------------------------------- */
bool SSFLMSVerifyTree(const uint8_t *pub, size_t pubLen, const uint8_t *sig, size_t sigLen,
                      const uint8_t *msgOpt, size_t msgLen)
{
    SSFLMSContext_t ctx;

    SSF_REQUIRE((msgOpt != NULL) || (msgLen == 0u));

    memset(&ctx, 0, sizeof(ctx));
    (void)SSFLMSVerifyTreeBegin(&ctx, pub, pubLen, sig, sigLen);
    SSFLMSVerifyUpdate(&ctx, msgOpt, msgLen);
    return SSFLMSVerifyEnd(&ctx);
}
#endif /* SSF_LMS_ENABLE */
