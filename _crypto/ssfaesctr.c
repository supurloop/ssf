/* --------------------------------------------------------------------------------------------- */
/* Small System Framework                                                                        */
/*                                                                                               */
/* ssfaesctr.c                                                                                   */
/* Provides AES-CTR confidentiality-only stream cipher per NIST SP 800-38A Sec. 6.5.             */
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
#include "ssfaesctr.h"
#include "ssfcrypt.h"
#include "ssfusexport.h"

/* --------------------------------------------------------------------------------------------- */
/* Module defines.                                                                               */
/* --------------------------------------------------------------------------------------------- */
#define SSF_AESCTR_CONTEXT_MAGIC (0x41435452ul) /* 'ACTR' -- set by Begin, cleared by DeInit. */

/* Compile-time bounds checks via typedef-array idiom (size becomes -1 on failure). */
typedef char _ssf_aesctr_sa_block_size[(SSF_AESCTR_BLOCK_SIZE == 16u) ? 1 : -1];
typedef char _ssf_aesctr_sa_key_max[(SSF_AESCTR_KEY_MAX_SIZE >= 32u) ? 1 : -1];

/* --------------------------------------------------------------------------------------------- */
/* Increments the 128-bit counter as a big-endian integer (NIST SP 800-38A Sec. B.1).            */
/* --------------------------------------------------------------------------------------------- */
static void _SSFAESCTRIncCounter(uint8_t counterInOut[SSF_AESCTR_BLOCK_SIZE])
{
    int i;

    SSF_REQUIRE(counterInOut != NULL);

    for (i = (int)SSF_AESCTR_BLOCK_SIZE - 1; i >= 0; i--)
    {
        counterInOut[i]++;
        if (counterInOut[i] != 0u) break;
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Generate the next 16-byte keystream block by encrypting the current counter, then increment.  */
/* --------------------------------------------------------------------------------------------- */
static void _SSFAESCTRNextKeystream(SSFAESCTRContext_t *ctx)
{
    SSF_REQUIRE(ctx != NULL);
    SSF_REQUIRE(ctx->magic == SSF_AESCTR_CONTEXT_MAGIC);

    /* ctx magic checked above; its schedule is set with it at init. wip/dbc_hot_audit.txt item C */
    _SSFAESKSBlockEncryptNoCheck(&ctx->sched, ctx->counter, ctx->ks);
    _SSFAESCTRIncCounter(ctx->counter);
    ctx->ksOff = 0u;
}

/* --------------------------------------------------------------------------------------------- */
/* Initializes an incremental AES-CTR context with key and initial counter.                      */
/* --------------------------------------------------------------------------------------------- */
void SSFAESCTRBegin(SSFAESCTRContext_t *ctx, const uint8_t *key, size_t keyLen, const uint8_t *iv)
{
    SSF_REQUIRE(ctx != NULL);
    SSF_REQUIRE(ctx->magic != SSF_AESCTR_CONTEXT_MAGIC);
    SSF_REQUIRE(key != NULL);
    SSF_REQUIRE((keyLen == 16u) || (keyLen == 24u) || (keyLen == 32u));
    SSF_REQUIRE(iv != NULL);

    ctx->sched.magic = 0u;
    SSFAESKeyScheduleInit(&ctx->sched, key, keyLen);
    memcpy(ctx->counter, iv, SSF_AESCTR_BLOCK_SIZE);
    /* ksOff == BLOCK_SIZE means "no buffered keystream"; the first Crypt call will refill. */
    ctx->ksOff = SSF_AESCTR_BLOCK_SIZE;

    /* Mark valid last so any earlier assert leaves magic unset and Crypt/DeInit fail loudly. */
    ctx->magic = SSF_AESCTR_CONTEXT_MAGIC;
}

/* --------------------------------------------------------------------------------------------- */
/* Encrypts or decrypts (CTR is symmetric) len bytes from in into out, in-place safe.            */
/* --------------------------------------------------------------------------------------------- */
void SSFAESCTRCrypt(SSFAESCTRContext_t *ctx, const uint8_t *src, uint8_t *dstOut, size_t srcLen)
{
    size_t take;
    size_t i;

    SSF_REQUIRE(ctx != NULL);
    SSF_REQUIRE(ctx->magic == SSF_AESCTR_CONTEXT_MAGIC);
    SSF_REQUIRE((src != NULL) || (srcLen == 0u));
    SSF_REQUIRE((dstOut != NULL) || (srcLen == 0u));

    while (srcLen > 0u)
    {
        /* Is the keystream buffer empty? */
        if (ctx->ksOff >= SSF_AESCTR_BLOCK_SIZE)
        {
            /* Yes, generate the next keystream block. */
            _SSFAESCTRNextKeystream(ctx);
        }

        /* How many bytes can we consume from this keystream block? */
        take = SSF_AESCTR_BLOCK_SIZE - ctx->ksOff;
        if (take > srcLen) take = srcLen;

/* Disable false positive Visual Studio Code Analysis warning */
#ifdef _WIN32
#pragma warning(push)
#pragma warning(disable:6385)
#endif
        for (i = 0; i < take; i++)
        {
            dstOut[i] = (uint8_t)(src[i] ^ ctx->ks[ctx->ksOff + i]);
        }
#ifdef _WIN32
#pragma warning(pop)
#endif

        ctx->ksOff += take;
        src += take;
        dstOut += take;
        srcLen -= take;
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Securely zeroizes an AES-CTR context.                                                         */
/* --------------------------------------------------------------------------------------------- */
void SSFAESCTRDeInit(SSFAESCTRContext_t *ctx)
{
    SSF_REQUIRE(ctx != NULL);
    SSF_REQUIRE(ctx->magic == SSF_AESCTR_CONTEXT_MAGIC);

    SSFCryptSecureZero(ctx, sizeof(*ctx));
}

/* --------------------------------------------------------------------------------------------- */
/* Single-call AES-CTR encryption/decryption.                                                    */
/* --------------------------------------------------------------------------------------------- */
void SSFAESCTR(const uint8_t *key, size_t keyLen, const uint8_t *iv, const uint8_t *src,
               uint8_t *dstOut, size_t srcLen)
{
    SSFAESCTRContext_t ctx = {0};

    SSF_REQUIRE(key != NULL);
    SSF_REQUIRE((keyLen == 16u) || (keyLen == 24u) || (keyLen == 32u));
    SSF_REQUIRE(iv != NULL);
    SSF_REQUIRE((src != NULL) || (srcLen == 0u));
    SSF_REQUIRE((dstOut != NULL) || (srcLen == 0u));

    SSFAESCTRBegin(&ctx, key, keyLen, iv);
    SSFAESCTRCrypt(&ctx, src, dstOut, srcLen);
    SSFAESCTRDeInit(&ctx);
}

