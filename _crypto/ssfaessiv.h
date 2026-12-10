/* --------------------------------------------------------------------------------------------- */
/* Small System Framework                                                                        */
/*                                                                                               */
/* ssfaessiv.h                                                                                   */
/* Provides AES-SIV deterministic authenticated encryption per RFC 5297.                         */
/*                                                                                               */
/* https://www.rfc-editor.org/rfc/rfc5297                                                        */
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
#ifndef SSF_AESSIV_H_INCLUDE
#define SSF_AESSIV_H_INCLUDE

#ifdef __cplusplus
extern "C" {
#endif

#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>
#include "ssfport.h"
#include "ssfaesctr.h"

/* --------------------------------------------------------------------------------------------- */
/* Defines and typedefs                                                                          */
/* --------------------------------------------------------------------------------------------- */
#define SSF_AESSIV_V_SIZE  (16u)   /* Synthetic IV (the tag) size. */
#define SSF_AESSIV_MAX_AD  (126u)  /* Most associated data components (RFC 5297 Sec. 2.6, 7). */

/* One associated data component; data may be NULL only when dataLen is 0. */
typedef struct
{
    const uint8_t *data;
    size_t dataLen;
} SSFAESSIVAD_t;

/* Streaming CTR context for encrypting from a known V (Tag first, then Begin / Crypt / DeInit). */
typedef struct SSFAESSIVCTRContext
{
    SSFAESCTRContext_t ctr;    /* K2 schedule, counter from Q, buffered keystream (secret). */
    uint32_t magic;
} SSFAESSIVCTRContext_t;

/* --------------------------------------------------------------------------------------------- */
/* External interface                                                                            */
/* --------------------------------------------------------------------------------------------- */
void SSFAESSIVEncrypt(const uint8_t *key, size_t keyLen,
                      const SSFAESSIVAD_t *ad, size_t adCount,
                      const uint8_t *pt, size_t ptLen,
                      uint8_t *vOut, uint8_t *ctOut, size_t ctSize);
bool SSFAESSIVDecrypt(const uint8_t *key, size_t keyLen,
                      const SSFAESSIVAD_t *ad, size_t adCount,
                      const uint8_t *ct, size_t ctLen,
                      const uint8_t *v, uint8_t *ptOut, size_t ptSize);
void SSFAESSIVTag(const uint8_t *key, size_t keyLen,
                  const SSFAESSIVAD_t *ad, size_t adCount,
                  const uint8_t *pt, size_t ptLen, uint8_t *vOut);
void SSFAESSIVCTRBegin(SSFAESSIVCTRContext_t *ctx, const uint8_t *key, size_t keyLen,
                       const uint8_t *v);
void SSFAESSIVCTRCrypt(SSFAESSIVCTRContext_t *ctx, const uint8_t *src, uint8_t *dstOut,
                       size_t srcLen);
void SSFAESSIVCTRDeInit(SSFAESSIVCTRContext_t *ctx);

/* --------------------------------------------------------------------------------------------- */
/* Unit test                                                                                     */
/* --------------------------------------------------------------------------------------------- */
#if SSF_CONFIG_AESSIV_UNIT_TEST == 1
void SSFAESSIVUnitTest(void);

/* Test-only hook fired after each secret local is wiped; NULL in production. */
extern void (*_ssfaessivScrubTestHook)(const void *buf, size_t len);
#endif /* SSF_CONFIG_AESSIV_UNIT_TEST */

#ifdef __cplusplus
}
#endif
#endif /* SSF_AESSIV_H_INCLUDE */
