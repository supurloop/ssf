/* --------------------------------------------------------------------------------------------- */
/* Small System Framework                                                                        */
/*                                                                                               */
/* ssfaescmac.c                                                                                  */
/* Provides AES-CMAC message authentication per RFC 4493 and NIST SP 800-38B.                    */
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
#include "ssfaes.h"
#include "ssfaescmac.h"
#include "ssfcrypt.h"


/* --------------------------------------------------------------------------------------------- */
/* Module defines.                                                                               */
/* --------------------------------------------------------------------------------------------- */
#define SSF_AESCMAC_CONTEXT_MAGIC (0x41434D43ul) /* 'ACMC': set by Begin, cleared by End/DeInit. */
#define SSF_AESCMAC_RB            (0x87u)        /* Low byte of R_128 (RFC 4493 const_Rb). */
#define SSF_AESCMAC_PAD           (0x80u)        /* First byte of the 10^i padding. */

/* Compile-time bounds checks via typedef-array idiom (size becomes -1 on failure). */
typedef char _ssf_aescmac_sa_block_size[(SSF_AESCMAC_BLOCK_SIZE == 16u) ? 1 : -1];
typedef char _ssf_aescmac_sa_tag_max[(SSF_AESCMAC_TAG_MAX_SIZE == SSF_AESCMAC_BLOCK_SIZE) ? 1 : -1];

#if SSF_CONFIG_AESCMAC_UNIT_TEST == 1
/* Test-only hook fired after each secret local is wiped; NULL in production. */
void (*_SSFAESCMACScrubTestHook)(const void *buf, size_t len) = NULL;
#define _SSF_AESCMAC_SCRUB_HOOK(b) \
    do { if (_SSFAESCMACScrubTestHook != NULL) _SSFAESCMACScrubTestHook((b), sizeof(b)); } while (0)
#else
#define _SSF_AESCMAC_SCRUB_HOOK(b) do { } while (0)
#endif /* SSF_CONFIG_AESCMAC_UNIT_TEST */

/* --------------------------------------------------------------------------------------------- */
/* Doubles block in GF(2^128) in place (RFC 4493 Sec. 2.3): left shift by one bit, then xor Rb   */
/* into the last byte if the bit shifted out was 1. Branch-free: block may hold the secret L.    */
/* --------------------------------------------------------------------------------------------- */
static void _SSFAESCMACDblNoCheck(uint8_t block[SSF_AESCMAC_BLOCK_SIZE])
{
    uint8_t mask;
    size_t i;

    /* 0xff when the MSB is set, else 0x00. */
    mask = (uint8_t)(0u - (uint8_t)(block[0] >> 7));
    for (i = 0; i < (SSF_AESCMAC_BLOCK_SIZE - 1u); i++)
    {
        block[i] = (uint8_t)((block[i] << 1) | (block[i + 1u] >> 7));
    }
    block[SSF_AESCMAC_BLOCK_SIZE - 1u] = (uint8_t)((block[SSF_AESCMAC_BLOCK_SIZE - 1u] << 1) ^
                                                   (SSF_AESCMAC_RB & mask));
}

/* --------------------------------------------------------------------------------------------- */
/* Computes the full 16-byte tag of the message absorbed so far into tag (RFC 4493 Sec. 2.4      */
/* steps 4..6). Leaves x modified; callers reset or zeroize the context afterwards.              */
/* --------------------------------------------------------------------------------------------- */
static void _SSFAESCMACFinal(SSFAESCMACContext_t *ctx, uint8_t tag[SSF_AESCMAC_BLOCK_SIZE])
{
    const uint8_t *k;
    size_t i;

    SSF_REQUIRE(ctx != NULL);
    SSF_REQUIRE(ctx->magic == SSF_AESCMAC_CONTEXT_MAGIC);
    SSF_REQUIRE(tag != NULL);

    /* Hold-back means xLen == 16 only when the last block is complete, and xLen == 0 only for   */
    /* the empty message (which RFC 4493 pads).                                                   */
    if (ctx->xLen == SSF_AESCMAC_BLOCK_SIZE)
    {
        /* Complete last block: M_last = M_n xor K1. */
        k = ctx->k1;
    }
    else
    {
        /* Incomplete (or empty) last block: M_last = padding(M_n) xor K2. */
        ctx->x[ctx->xLen] ^= SSF_AESCMAC_PAD;
        k = ctx->k2;
    }
    for (i = 0; i < SSF_AESCMAC_BLOCK_SIZE; i++)
    {
        ctx->x[i] ^= k[i];
    }

    /* ctx magic checked above; its schedule is set with it at Begin. dbc_hot_audit.txt item C */
    _SSFAESKSBlockEncryptNoCheck(&ctx->sched, ctx->x, tag);
}

/* --------------------------------------------------------------------------------------------- */
/* Initializes an incremental AES-CMAC context: key schedule and subkeys K1, K2.                 */
/* --------------------------------------------------------------------------------------------- */
void SSFAESCMACBegin(SSFAESCMACContext_t *ctx, const uint8_t *key, size_t keyLen)
{
    uint8_t l[SSF_AESCMAC_BLOCK_SIZE];

    SSF_REQUIRE(ctx != NULL);
    SSF_REQUIRE(ctx->magic != SSF_AESCMAC_CONTEXT_MAGIC);
    SSF_REQUIRE(key != NULL);
    SSF_REQUIRE((keyLen == 16u) || (keyLen == 24u) || (keyLen == 32u));

    ctx->sched.magic = 0u;
    SSFAESKeyScheduleInit(&ctx->sched, key, keyLen);

    /* L = AES-K(0^128); K1 = dbl(L); K2 = dbl(K1) (RFC 4493 Sec. 2.3). */
    memset(l, 0, sizeof(l));
    _SSFAESKSBlockEncryptNoCheck(&ctx->sched, l, l);
    memcpy(ctx->k1, l, sizeof(ctx->k1));
    _SSFAESCMACDblNoCheck(ctx->k1);
    memcpy(ctx->k2, ctx->k1, sizeof(ctx->k2));
    _SSFAESCMACDblNoCheck(ctx->k2);
    SSFCryptSecureZero(l, sizeof(l));
    _SSF_AESCMAC_SCRUB_HOOK(l);

    memset(ctx->x, 0, sizeof(ctx->x));
    ctx->xLen = 0u;

    /* Mark valid last so any earlier assert leaves magic unset and Update/End/DeInit fail. */
    ctx->magic = SSF_AESCMAC_CONTEXT_MAGIC;
}

/* --------------------------------------------------------------------------------------------- */
/* Absorbs dataLen bytes. The last block received is held back until End or more data arrives,  */
/* because CMAC treats the final block differently.                                              */
/* --------------------------------------------------------------------------------------------- */
void SSFAESCMACUpdate(SSFAESCMACContext_t *ctx, const uint8_t *data, size_t dataLen)
{
    size_t take;
    size_t i;

    SSF_REQUIRE(ctx != NULL);
    SSF_REQUIRE(ctx->magic == SSF_AESCMAC_CONTEXT_MAGIC);
    SSF_REQUIRE((data != NULL) || (dataLen == 0u));

    while (dataLen > 0u)
    {
        /* Is the held block full while more data follows? */
        if (ctx->xLen == SSF_AESCMAC_BLOCK_SIZE)
        {
            /* Yes, it is not the last block: C_i = AES-K(C_{i-1} xor M_i). */
            /* ctx magic checked above; schedule set with it at Begin. dbc_hot_audit.txt item C */
            _SSFAESKSBlockEncryptNoCheck(&ctx->sched, ctx->x, ctx->x);
            ctx->xLen = 0u;
        }

        /* Xor as many bytes as fit into the current block. */
        take = SSF_AESCMAC_BLOCK_SIZE - ctx->xLen;
        if (take > dataLen) take = dataLen;
        for (i = 0; i < take; i++)
        {
            ctx->x[ctx->xLen + i] ^= data[i];
        }
        ctx->xLen += take;
        data += take;
        dataLen -= take;
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Outputs the leading tagSize bytes of the tag, then zeroizes the context.                      */
/* --------------------------------------------------------------------------------------------- */
void SSFAESCMACEnd(SSFAESCMACContext_t *ctx, uint8_t *tag, size_t tagSize)
{
    uint8_t t[SSF_AESCMAC_BLOCK_SIZE];

    SSF_REQUIRE(ctx != NULL);
    SSF_REQUIRE(ctx->magic == SSF_AESCMAC_CONTEXT_MAGIC);
    SSF_REQUIRE(tag != NULL);
    SSF_REQUIRE((tagSize >= SSF_AESCMAC_TAG_MIN_SIZE) && (tagSize <= SSF_AESCMAC_TAG_MAX_SIZE));

    _SSFAESCMACFinal(ctx, t);

    /* SP 800-38B Sec. 6.2: T = MSB_Tlen(C_n). */
    memcpy(tag, t, tagSize);
    SSFCryptSecureZero(t, sizeof(t));
    _SSF_AESCMAC_SCRUB_HOOK(t);
    SSFCryptSecureZero(ctx, sizeof(*ctx));
}

/* --------------------------------------------------------------------------------------------- */
/* Securely zeroizes an AES-CMAC context without producing a tag.                                */
/* --------------------------------------------------------------------------------------------- */
void SSFAESCMACDeInit(SSFAESCMACContext_t *ctx)
{
    SSF_REQUIRE(ctx != NULL);
    SSF_REQUIRE(ctx->magic == SSF_AESCMAC_CONTEXT_MAGIC);

    SSFCryptSecureZero(ctx, sizeof(*ctx));
}

/* --------------------------------------------------------------------------------------------- */
/* Single-call AES-CMAC.                                                                         */
/* --------------------------------------------------------------------------------------------- */
void SSFAESCMAC(const uint8_t *key, size_t keyLen, const uint8_t *msg, size_t msgLen,
                uint8_t *tag, size_t tagSize)
{
    SSFAESCMACContext_t ctx = {0};

    SSF_REQUIRE(key != NULL);
    SSF_REQUIRE((keyLen == 16u) || (keyLen == 24u) || (keyLen == 32u));
    SSF_REQUIRE((msg != NULL) || (msgLen == 0u));
    SSF_REQUIRE(tag != NULL);
    SSF_REQUIRE((tagSize >= SSF_AESCMAC_TAG_MIN_SIZE) && (tagSize <= SSF_AESCMAC_TAG_MAX_SIZE));

    SSFAESCMACBegin(&ctx, key, keyLen);
    SSFAESCMACUpdate(&ctx, msg, msgLen);
    SSFAESCMACEnd(&ctx, tag, tagSize);
}

/* --------------------------------------------------------------------------------------------- */
/* Internal to ssfaessiv: doubles block in GF(2^128) in place.                                   */
/* --------------------------------------------------------------------------------------------- */
void _SSFAESCMACDbl(uint8_t block[SSF_AESCMAC_BLOCK_SIZE])
{
    SSF_REQUIRE(block != NULL);

    _SSFAESCMACDblNoCheck(block);
}

/* --------------------------------------------------------------------------------------------- */
/* Internal to ssfaessiv: writes the full tag of the message so far, then starts a new message   */
/* under the same key schedule and subkeys.                                                      */
/* --------------------------------------------------------------------------------------------- */
void _SSFAESCMACEndRestart(SSFAESCMACContext_t *ctx, uint8_t tag[SSF_AESCMAC_BLOCK_SIZE])
{
    SSF_REQUIRE(ctx != NULL);
    SSF_REQUIRE(ctx->magic == SSF_AESCMAC_CONTEXT_MAGIC);
    SSF_REQUIRE(tag != NULL);

    _SSFAESCMACFinal(ctx, tag);
    SSFCryptSecureZero(ctx->x, sizeof(ctx->x));
    ctx->xLen = 0u;
}
