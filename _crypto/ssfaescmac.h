/* --------------------------------------------------------------------------------------------- */
/* Small System Framework                                                                        */
/*                                                                                               */
/* ssfaescmac.h                                                                                  */
/* Provides AES-CMAC message authentication per RFC 4493 and NIST SP 800-38B.                    */
/*                                                                                               */
/* https://www.rfc-editor.org/rfc/rfc4493                                                        */
/* https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-38B.pdf                     */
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
#ifndef SSF_AESCMAC_H_INCLUDE
#define SSF_AESCMAC_H_INCLUDE

#ifdef __cplusplus
extern "C" {
#endif

#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>
#include "ssfport.h"
#include "ssfaes.h"

/* --------------------------------------------------------------------------------------------- */
/* Defines and typedefs                                                                          */
/* --------------------------------------------------------------------------------------------- */
#define SSF_AESCMAC_BLOCK_SIZE    SSF_AES_BLOCK_SIZE  /* Always 16. */
#define SSF_AESCMAC_TAG_MIN_SIZE  (8u)                /* Shortest truncated tag (SP 800-38B). */
#define SSF_AESCMAC_TAG_MAX_SIZE  (16u)               /* Full, untruncated tag. */

typedef struct SSFAESCMACContext
{
    SSFAESKeySchedule_t sched;                  /* Round keys expanded once at Begin (secret). */
    uint8_t  k1[SSF_AESCMAC_BLOCK_SIZE];        /* Subkey for a complete last block (secret). */
    uint8_t  k2[SSF_AESCMAC_BLOCK_SIZE];        /* Subkey for a padded last block (secret). */
    uint8_t  x[SSF_AESCMAC_BLOCK_SIZE];         /* Chain value xor partial block (secret). */
    size_t   xLen;                              /* Message bytes in the current block, 0..16. */
    uint32_t magic;
} SSFAESCMACContext_t;

/* --------------------------------------------------------------------------------------------- */
/* External interface                                                                            */
/* --------------------------------------------------------------------------------------------- */
void SSFAESCMAC(const uint8_t *key, size_t keyLen, const uint8_t *msg, size_t msgLen,
                uint8_t *tag, size_t tagSize);
void SSFAESCMACBegin(SSFAESCMACContext_t *ctx, const uint8_t *key, size_t keyLen);
void SSFAESCMACUpdate(SSFAESCMACContext_t *ctx, const uint8_t *data, size_t dataLen);
void SSFAESCMACEnd(SSFAESCMACContext_t *ctx, uint8_t *tag, size_t tagSize);
void SSFAESCMACDeInit(SSFAESCMACContext_t *ctx);

/* Internal to ssfaessiv (S2V); not a public API. _SSFAESCMACDbl doubles a 16-byte block in      */
/* GF(2^128) in place. _SSFAESCMACEndRestart writes the full 16-byte tag of the message so far,  */
/* then starts a new message under the same key (context stays valid; DeInit when done).        */
void _SSFAESCMACDbl(uint8_t block[SSF_AESCMAC_BLOCK_SIZE]);
void _SSFAESCMACEndRestart(SSFAESCMACContext_t *ctx, uint8_t tag[SSF_AESCMAC_BLOCK_SIZE]);

/* --------------------------------------------------------------------------------------------- */
/* Unit test                                                                                     */
/* --------------------------------------------------------------------------------------------- */
#if SSF_CONFIG_AESCMAC_UNIT_TEST == 1
void SSFAESCMACUnitTest(void);

/* Test-only hook fired after each secret local is wiped; NULL in production. */
extern void (*_SSFAESCMACScrubTestHook)(const void *buf, size_t len);
#endif /* SSF_CONFIG_AESCMAC_UNIT_TEST */

#ifdef __cplusplus
}
#endif
#endif /* SSF_AESCMAC_H_INCLUDE */
