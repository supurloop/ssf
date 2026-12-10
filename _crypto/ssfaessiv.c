/* --------------------------------------------------------------------------------------------- */
/* Small System Framework                                                                        */
/*                                                                                               */
/* ssfaessiv.c                                                                                   */
/* Provides AES-SIV deterministic authenticated encryption per RFC 5297.                         */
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
#include <string.h>
#include "ssfassert.h"
#include "ssfaescmac.h"
#include "ssfaesctr.h"
#include "ssfaessiv.h"
#include "ssfcrypt.h"

/* --------------------------------------------------------------------------------------------- */
/* Module defines.                                                                               */
/* --------------------------------------------------------------------------------------------- */
#define SSF_AESSIV_CTR_CONTEXT_MAGIC (0x41534956ul) /* 'ASIV': CTRBegin sets, CTRDeInit clears. */
#define SSF_AESSIV_BLOCK_SIZE        SSF_AESCMAC_BLOCK_SIZE
#define SSF_AESSIV_PAD               (0x80u)       /* First byte of the 10^i padding. */

/* Compile-time bounds checks via typedef-array idiom (size becomes -1 on failure). */
typedef char _ssf_aessiv_sa_v_size[(SSF_AESSIV_V_SIZE == SSF_AESSIV_BLOCK_SIZE) ? 1 : -1];

#if SSF_CONFIG_AESSIV_UNIT_TEST == 1
/* Test-only hook fired after each secret local is wiped; NULL in production. */
void (*_ssfaessivScrubTestHook)(const void *buf, size_t len) = NULL;
#define _SSF_AESSIV_SCRUB_HOOK(b) \
    do { if (_ssfaessivScrubTestHook != NULL) _ssfaessivScrubTestHook((b), sizeof(b)); } while (0)
/* As above for a wiped object that is not an array. */
#define _SSF_AESSIV_SCRUB_HOOK_OBJ(o) \
    do { if (_ssfaessivScrubTestHook != NULL) _ssfaessivScrubTestHook(&(o), sizeof(o)); } while (0)
#else
#define _SSF_AESSIV_SCRUB_HOOK(b) do { } while (0)
#define _SSF_AESSIV_SCRUB_HOOK_OBJ(o) do { } while (0)
#endif /* SSF_CONFIG_AESSIV_UNIT_TEST */

/* Arguments shared by Encrypt, Decrypt and Tag. */
#define SSF_AESSIV_REQUIRE_COMMON(key, keyLen, ad, adCount) do { \
    SSF_REQUIRE((key) != NULL); \
    SSF_REQUIRE(((keyLen) == 32u) || ((keyLen) == 48u) || ((keyLen) == 64u)); \
    SSF_REQUIRE(((ad) != NULL) || ((adCount) == 0u)); \
    SSF_REQUIRE((adCount) <= SSF_AESSIV_MAX_AD); \
    SSF_REQUIRE(_SSFAESSIVADValid((ad), (adCount))); } while (0)

/* --------------------------------------------------------------------------------------------- */
/* Returns true when every AD component has data or is empty.                                    */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFAESSIVADValid(const SSFAESSIVAD_t *ad, size_t adCount)
{
    size_t i;

    SSF_REQUIRE((ad != NULL) || (adCount == 0u));

    for (i = 0; i < adCount; i++)
    {
        /* Does this component have a length but no data? */
        if ((ad[i].data == NULL) && (ad[i].dataLen != 0u))
        {
            /* Yes, the AD list is invalid. */
            return false;
        }
    }
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* S2V (RFC 5297 Sec. 2.4) under K1 over the AD components, then pt as the last string, to vOut. */
/* --------------------------------------------------------------------------------------------- */
static void _SSFAESSIVS2V(const uint8_t *k1, size_t halfLen, const SSFAESSIVAD_t *ad,
                          size_t adCount, const uint8_t *pt, size_t ptLen,
                          uint8_t vOut[SSF_AESSIV_V_SIZE])
{
    SSFAESCMACContext_t cmac = {0};
    uint8_t d[SSF_AESSIV_BLOCK_SIZE];
    uint8_t t[SSF_AESSIV_BLOCK_SIZE];
    size_t i;
    size_t j;

    SSF_REQUIRE(k1 != NULL);
    SSF_REQUIRE((halfLen == 16u) || (halfLen == 24u) || (halfLen == 32u));
    SSF_REQUIRE(((ad != NULL) || (adCount == 0u)) && (adCount <= SSF_AESSIV_MAX_AD));
    SSF_REQUIRE((pt != NULL) || (ptLen == 0u));
    SSF_REQUIRE(vOut != NULL);

    SSFAESCMACBegin(&cmac, k1, halfLen);

    /* D = AES-CMAC(K, <zero>) */
    memset(t, 0, sizeof(t));
    SSFAESCMACUpdate(&cmac, t, sizeof(t));
    _SSFAESCMACEndRestart(&cmac, d);

    /* For each AD component: D = dbl(D) xor AES-CMAC(K, S_i) */
    for (j = 0; j < adCount; j++)
    {
        SSFAESCMACUpdate(&cmac, ad[j].data, ad[j].dataLen);
        _SSFAESCMACEndRestart(&cmac, t);
        _SSFAESCMACDbl(d);
        for (i = 0; i < SSF_AESSIV_BLOCK_SIZE; i++) d[i] ^= t[i];
    }

    /* Is the plaintext at least one block long? */
    if (ptLen >= SSF_AESSIV_BLOCK_SIZE)
    {
        /* Yes, T = S_n xorend D: all but the last 16 bytes as is, then the last 16 xor D. */
        SSFAESCMACUpdate(&cmac, pt, ptLen - SSF_AESSIV_BLOCK_SIZE);
        for (i = 0; i < SSF_AESSIV_BLOCK_SIZE; i++)
        {
            t[i] = (uint8_t)(pt[(ptLen - SSF_AESSIV_BLOCK_SIZE) + i] ^ d[i]);
        }
    }
    else
    {
        /* No, T = dbl(D) xor pad(S_n). */
        _SSFAESCMACDbl(d);
        memset(t, 0, sizeof(t));
        if (ptLen > 0u) memcpy(t, pt, ptLen);
        t[ptLen] = SSF_AESSIV_PAD;
        for (i = 0; i < SSF_AESSIV_BLOCK_SIZE; i++) t[i] ^= d[i];
    }
    SSFAESCMACUpdate(&cmac, t, sizeof(t));

    /* V = AES-CMAC(K, T) */
    _SSFAESCMACEndRestart(&cmac, vOut);
    SSFAESCMACDeInit(&cmac);
    _SSF_AESSIV_SCRUB_HOOK_OBJ(cmac);
    SSFCryptSecureZero(d, sizeof(d));
    _SSF_AESSIV_SCRUB_HOOK(d);
    SSFCryptSecureZero(t, sizeof(t));
    _SSF_AESSIV_SCRUB_HOOK(t);
}

/* --------------------------------------------------------------------------------------------- */
/* Q = V with bits 63 and 31 cleared, the MSBs of bytes 8 and 12 (RFC 5297 Sec. 2.6).            */
/* --------------------------------------------------------------------------------------------- */
static void _SSFAESSIVQ(const uint8_t v[SSF_AESSIV_V_SIZE], uint8_t qOut[SSF_AESSIV_V_SIZE])
{
    SSF_REQUIRE(v != NULL);
    SSF_REQUIRE(qOut != NULL);

    memcpy(qOut, v, SSF_AESSIV_V_SIZE);
    qOut[8] &= 0x7fu;
    qOut[12] &= 0x7fu;
}

/* --------------------------------------------------------------------------------------------- */
/* CTR under K2 starting from Q(v); src == dstOut allowed.                                       */
/* --------------------------------------------------------------------------------------------- */
static void _SSFAESSIVCTR(const uint8_t *k2, size_t halfLen, const uint8_t v[SSF_AESSIV_V_SIZE],
                          const uint8_t *src, uint8_t *dstOut, size_t srcLen)
{
    uint8_t q[SSF_AESSIV_V_SIZE];

    SSF_REQUIRE(k2 != NULL);
    SSF_REQUIRE((halfLen == 16u) || (halfLen == 24u) || (halfLen == 32u));
    SSF_REQUIRE(v != NULL);
    SSF_REQUIRE((src != NULL) || (srcLen == 0u));
    SSF_REQUIRE((dstOut != NULL) || (srcLen == 0u));

    _SSFAESSIVQ(v, q);
    SSFAESCTR(k2, halfLen, q, src, dstOut, srcLen);
}

/* --------------------------------------------------------------------------------------------- */
/* Computes the synthetic IV vOut of pt under the AD components without encrypting.              */
/* --------------------------------------------------------------------------------------------- */
void SSFAESSIVTag(const uint8_t *key, size_t keyLen, const SSFAESSIVAD_t *ad, size_t adCount,
                  const uint8_t *pt, size_t ptLen, uint8_t *vOut)
{
    SSF_AESSIV_REQUIRE_COMMON(key, keyLen, ad, adCount);
    SSF_REQUIRE((pt != NULL) || (ptLen == 0u));
    SSF_REQUIRE(vOut != NULL);

    _SSFAESSIVS2V(key, keyLen >> 1, ad, adCount, pt, ptLen, vOut);
}

/* --------------------------------------------------------------------------------------------- */
/* SIV-Encrypt (RFC 5297 Sec. 2.6): v = S2V(K1, AD, pt); ct = CTR(K2, Q(v), pt). ct == pt ok.     */
/* --------------------------------------------------------------------------------------------- */
void SSFAESSIVEncrypt(const uint8_t *key, size_t keyLen, const SSFAESSIVAD_t *ad, size_t adCount,
                      const uint8_t *pt, size_t ptLen, uint8_t *vOut, uint8_t *ctOut,
                      size_t ctSize)
{
    size_t halfLen = keyLen >> 1;

    SSF_AESSIV_REQUIRE_COMMON(key, keyLen, ad, adCount);
    SSF_REQUIRE((pt != NULL) || (ptLen == 0u));
    SSF_REQUIRE(vOut != NULL);
    SSF_REQUIRE((ctOut != NULL) || (ptLen == 0u));
    SSF_REQUIRE(ctSize >= ptLen);

    /* S2V reads all of pt before CTR writes ct, so in place works. */
    _SSFAESSIVS2V(key, halfLen, ad, adCount, pt, ptLen, vOut);
    _SSFAESSIVCTR(key + halfLen, halfLen, vOut, pt, ctOut, ptLen);
}

/* --------------------------------------------------------------------------------------------- */
/* SIV-Decrypt (RFC 5297 Sec. 2.7): true and pt only if S2V(K1, AD, pt) == v. ct == pt ok.       */
/* --------------------------------------------------------------------------------------------- */
bool SSFAESSIVDecrypt(const uint8_t *key, size_t keyLen, const SSFAESSIVAD_t *ad, size_t adCount,
                      const uint8_t *ct, size_t ctLen, const uint8_t *v, uint8_t *ptOut,
                      size_t ptSize)
{
    size_t halfLen = keyLen >> 1;
    uint8_t t[SSF_AESSIV_V_SIZE];
    bool ok;

    SSF_AESSIV_REQUIRE_COMMON(key, keyLen, ad, adCount);
    SSF_REQUIRE((ct != NULL) || (ctLen == 0u));
    SSF_REQUIRE(v != NULL);
    SSF_REQUIRE((ptOut != NULL) || (ctLen == 0u));
    SSF_REQUIRE(ptSize >= ctLen);

    _SSFAESSIVCTR(key + halfLen, halfLen, v, ct, ptOut, ctLen);
    _SSFAESSIVS2V(key, halfLen, ad, adCount, ptOut, ctLen, t);
    ok = SSFCryptCTMemEq(t, v, SSF_AESSIV_V_SIZE);
    /* Does the recomputed V differ from the received one? */
    if (!ok)
    {
        /* Yes, release no unauthenticated plaintext. */
        if (ctLen > 0u) SSFCryptSecureZero(ptOut, ctLen);
    }
    SSFCryptSecureZero(t, sizeof(t));
    _SSF_AESSIV_SCRUB_HOOK(t);
    return ok;
}

/* --------------------------------------------------------------------------------------------- */
/* Starts a CTR stream with K2 from Q(v), for encrypting a plaintext in chunks after Tag.        */
/* --------------------------------------------------------------------------------------------- */
void SSFAESSIVCTRBegin(SSFAESSIVCTRContext_t *ctx, const uint8_t *key, size_t keyLen,
                       const uint8_t *v)
{
    uint8_t q[SSF_AESSIV_V_SIZE];
    size_t halfLen = keyLen >> 1;

    SSF_REQUIRE(ctx != NULL);
    SSF_REQUIRE(ctx->magic != SSF_AESSIV_CTR_CONTEXT_MAGIC);
    SSF_REQUIRE(key != NULL);
    SSF_REQUIRE((keyLen == 32u) || (keyLen == 48u) || (keyLen == 64u));
    SSF_REQUIRE(v != NULL);

    _SSFAESSIVQ(v, q);
    /* A never-initialized ctx may hold any bytes; SSFAESCTRBegin needs ctr not marked live. */
    memset(&ctx->ctr, 0, sizeof(ctx->ctr));
    SSFAESCTRBegin(&ctx->ctr, key + halfLen, halfLen, q);

    /* Mark valid last so any earlier assert leaves magic unset and Crypt/DeInit fail. */
    ctx->magic = SSF_AESSIV_CTR_CONTEXT_MAGIC;
}

/* --------------------------------------------------------------------------------------------- */
/* Encrypts the next len bytes of the stream; in == out allowed. Authenticates nothing.          */
/* --------------------------------------------------------------------------------------------- */
void SSFAESSIVCTRCrypt(SSFAESSIVCTRContext_t *ctx, const uint8_t *src, uint8_t *dstOut,
                       size_t srcLen)
{
    SSF_REQUIRE(ctx != NULL);
    SSF_REQUIRE(ctx->magic == SSF_AESSIV_CTR_CONTEXT_MAGIC);
    SSF_REQUIRE((src != NULL) || (srcLen == 0u));
    SSF_REQUIRE((dstOut != NULL) || (srcLen == 0u));

    SSFAESCTRCrypt(&ctx->ctr, src, dstOut, srcLen);
}

/* --------------------------------------------------------------------------------------------- */
/* Securely zeroizes a CTR stream context.                                                       */
/* --------------------------------------------------------------------------------------------- */
void SSFAESSIVCTRDeInit(SSFAESSIVCTRContext_t *ctx)
{
    SSF_REQUIRE(ctx != NULL);
    SSF_REQUIRE(ctx->magic == SSF_AESSIV_CTR_CONTEXT_MAGIC);

    SSFAESCTRDeInit(&ctx->ctr);
    SSFCryptSecureZero(ctx, sizeof(*ctx));
}
