/* --------------------------------------------------------------------------------------------- */
/* Small System Framework                                                                        */
/*                                                                                               */
/* ssfsha3.h                                                                                     */
/* Provides SHA-3 interface: Keccak-f[1600], sponge, SHA3-224..512, SHAKE (FIPS 202)             */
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
#ifndef SSF_SHA3_H_INCLUDE
#define SSF_SHA3_H_INCLUDE

#ifdef __cplusplus
extern "C" {
#endif

#include <stdint.h>
#include <stddef.h>
#include "ssfport.h"

/* --------------------------------------------------------------------------------------------- */
/* Defines                                                                                       */
/* --------------------------------------------------------------------------------------------- */
#define SSF_SHA3_STATE_LANES (25u)
#define SSF_SHA3_STATE_BYTE_SIZE (200u)

#define SSF_SHA3_224_BYTE_SIZE (28u)
#define SSF_SHA3_256_BYTE_SIZE (32u)
#define SSF_SHA3_384_BYTE_SIZE (48u)
#define SSF_SHA3_512_BYTE_SIZE (64u)

#define SSF_SHA3_224_RATE_BYTE_SIZE (144u)
#define SSF_SHA3_256_RATE_BYTE_SIZE (136u)
#define SSF_SHA3_384_RATE_BYTE_SIZE (104u)
#define SSF_SHA3_512_RATE_BYTE_SIZE (72u)
#define SSF_SHAKE128_RATE_BYTE_SIZE (168u)
#define SSF_SHAKE256_RATE_BYTE_SIZE (136u)

#define SSF_SHA3_SPONGE_MAX_RATE_BYTE_SIZE (192u)

/* Sponge domain bytes: domain-separation bits and the first pad bit (FIPS 202 Appendix B.2) */
#define SSF_SHA3_DOMAIN_SHA3 (0x06u)
#define SSF_SHA3_DOMAIN_SHAKE (0x1Fu)

/* --------------------------------------------------------------------------------------------- */
/* Incremental context type                                                                      */
/* --------------------------------------------------------------------------------------------- */
typedef struct
{
    uint64_t state[SSF_SHA3_STATE_LANES]; /* Keccak state, lane (x, y) at index x + 5y */
    uint8_t rate;                         /* Rate in bytes, a multiple of 8 from 8 to 192 */
    uint8_t pos;                          /* Next byte offset within the rate */
    uint8_t domain;                       /* Domain bits and first pad bit, e.g. 0x06 */
    uint8_t squeezing;                    /* 0 while absorbing, 1 once padded */
    uint16_t digestSize;                  /* SHA-3 digest size in bytes, 0 for the sponge */
    uint32_t magic;                       /* Context validity marker */
} SSFSHA3Context_t;

/* --------------------------------------------------------------------------------------------- */
/* External interface                                                                            */
/* --------------------------------------------------------------------------------------------- */
#if SSF_SHA3_CONFIG_ENABLE == 1
void SSFSHA3KeccakF1600(uint64_t stateInOut[SSF_SHA3_STATE_LANES]);

void SSFSHA3SpongeBegin(SSFSHA3Context_t *context, size_t rateSize, uint8_t domain);
void SSFSHA3SpongeAbsorb(SSFSHA3Context_t *context, const uint8_t *msg, size_t msgLen);
void SSFSHA3SpongeSqueeze(SSFSHA3Context_t *context, uint8_t *hashOut, size_t hashSize);
void SSFSHA3SpongeDeInit(SSFSHA3Context_t *context);

void SSFSHA3(const uint8_t *msg, size_t msgLen, uint8_t *hashOut, size_t hashSize,
             uint16_t hashBitSize);
#define SSFSHA3_224(in, inLen, out, outSize) SSFSHA3((in), (inLen), (out), (outSize), 224)
#define SSFSHA3_256(in, inLen, out, outSize) SSFSHA3((in), (inLen), (out), (outSize), 256)
#define SSFSHA3_384(in, inLen, out, outSize) SSFSHA3((in), (inLen), (out), (outSize), 384)
#define SSFSHA3_512(in, inLen, out, outSize) SSFSHA3((in), (inLen), (out), (outSize), 512)

void SSFSHA3Begin(SSFSHA3Context_t *context, uint16_t hashBitSize);
void SSFSHA3Update(SSFSHA3Context_t *context, const uint8_t *msg, size_t msgLen);
void SSFSHA3End(SSFSHA3Context_t *context, uint8_t *hashOut, size_t hashSize);

#define SSFSHA3_224Begin(context)             SSFSHA3Begin((context), 224)
#define SSFSHA3_224Update(context, in, inLen) SSFSHA3Update((context), (in), (inLen))
#define SSFSHA3_224End(context, out, outSize) SSFSHA3End((context), (out), (outSize))

#define SSFSHA3_256Begin(context)             SSFSHA3Begin((context), 256)
#define SSFSHA3_256Update(context, in, inLen) SSFSHA3Update((context), (in), (inLen))
#define SSFSHA3_256End(context, out, outSize) SSFSHA3End((context), (out), (outSize))

#define SSFSHA3_384Begin(context)             SSFSHA3Begin((context), 384)
#define SSFSHA3_384Update(context, in, inLen) SSFSHA3Update((context), (in), (inLen))
#define SSFSHA3_384End(context, out, outSize) SSFSHA3End((context), (out), (outSize))

#define SSFSHA3_512Begin(context)             SSFSHA3Begin((context), 512)
#define SSFSHA3_512Update(context, in, inLen) SSFSHA3Update((context), (in), (inLen))
#define SSFSHA3_512End(context, out, outSize) SSFSHA3End((context), (out), (outSize))

void SSFSHA3Shake(const uint8_t *msg, size_t msgLen, uint8_t *hashOut, size_t hashLen,
                  uint16_t securityBits);
#define SSFSHAKE128(in, inLen, out, outLen) SSFSHA3Shake((in), (inLen), (out), (outLen), 128)
#define SSFSHAKE256(in, inLen, out, outLen) SSFSHA3Shake((in), (inLen), (out), (outLen), 256)

#define SSFSHAKE128Begin(context) \
    SSFSHA3SpongeBegin((context), SSF_SHAKE128_RATE_BYTE_SIZE, SSF_SHA3_DOMAIN_SHAKE)
#define SSFSHAKE256Begin(context) \
    SSFSHA3SpongeBegin((context), SSF_SHAKE256_RATE_BYTE_SIZE, SSF_SHA3_DOMAIN_SHAKE)
#define SSFSHAKEAbsorb(context, in, inLen) SSFSHA3SpongeAbsorb((context), (in), (inLen))
#define SSFSHAKESqueeze(context, out, outLen) SSFSHA3SpongeSqueeze((context), (out), (outLen))
#define SSFSHAKEDeInit(context) SSFSHA3SpongeDeInit(context)
#endif /* SSF_SHA3_CONFIG_ENABLE */

/* --------------------------------------------------------------------------------------------- */
/* Unit test                                                                                     */
/* --------------------------------------------------------------------------------------------- */
#if SSF_CONFIG_SHA3_UNIT_TEST == 1
void SSFSHA3UnitTest(void);

#if SSF_SHA3_CONFIG_ENABLE == 1
/* Test-only hook fired after each secret local is wiped. */
extern void (*_ssfsha3ScrubTestHook)(const void *buf, size_t len);

void _SSFSHA3UTRound(uint64_t stateInOut[SSF_SHA3_STATE_LANES], uint8_t ir);
void _SSFSHA3UTRoundForm(uint64_t stateInOut[SSF_SHA3_STATE_LANES], uint8_t ir, uint8_t fast);
void _SSFSHA3UTKeccakF1600Form(uint64_t stateInOut[SSF_SHA3_STATE_LANES], uint8_t fast);
void _SSFSHA3UTGetTables(const uint64_t **rcOut, const uint8_t **rhoOut, const uint8_t **piOut);
#endif /* SSF_SHA3_CONFIG_ENABLE */
#endif /* SSF_CONFIG_SHA3_UNIT_TEST */

#ifdef __cplusplus
}
#endif

#endif /* SSF_SHA3_H_INCLUDE */
