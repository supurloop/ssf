/* --------------------------------------------------------------------------------------------- */
/* Small System Framework                                                                        */
/*                                                                                               */
/* ssfmlkem.h                                                                                    */
/* Provides ML-KEM interface: module-lattice key encapsulation (FIPS 203)                        */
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
#ifndef SSF_MLKEM_H_INCLUDE
#define SSF_MLKEM_H_INCLUDE

#ifdef __cplusplus
extern "C" {
#endif

#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>
#include "ssfport.h"

/* --------------------------------------------------------------------------------------------- */
/* Defines                                                                                       */
/* --------------------------------------------------------------------------------------------- */
#define SSF_MLKEM_ENABLE ((SSF_MLKEM_CONFIG_ENABLE_512 == 1) || \
                          (SSF_MLKEM_CONFIG_ENABLE_768 == 1) || \
                          (SSF_MLKEM_CONFIG_ENABLE_1024 == 1))

#define SSF_MLKEM_N (256u)                 /* Coefficients per polynomial */
#define SSF_MLKEM_Q (3329u)                /* Modulus q */
#define SSF_MLKEM_SEED_SIZE (64u)          /* Decapsulation key seed d || z */
#define SSF_MLKEM_SHARED_SIZE (32u)        /* Shared secret K */

/* Key and ciphertext sizes in bytes (FIPS 203 section 8, Table 3) */
#define SSF_MLKEM_512_EK_SIZE (800u)
#define SSF_MLKEM_512_DK_SIZE (1632u)
#define SSF_MLKEM_512_CT_SIZE (768u)
#define SSF_MLKEM_768_EK_SIZE (1184u)
#define SSF_MLKEM_768_DK_SIZE (2400u)
#define SSF_MLKEM_768_CT_SIZE (1088u)
#define SSF_MLKEM_1024_EK_SIZE (1568u)
#define SSF_MLKEM_1024_DK_SIZE (3168u)
#define SSF_MLKEM_1024_CT_SIZE (1568u)

/* Parameter set selection. Every value stays defined whichever sets the configuration */
/* enables, so the values are stable; only enabled sets may be used.                   */
typedef enum
{
    SSF_MLKEM_PARAM_MIN = -1,
    SSF_MLKEM_PARAM_512,   /* ML-KEM-512, security category 1 */
    SSF_MLKEM_PARAM_768,   /* ML-KEM-768, security category 3 */
    SSF_MLKEM_PARAM_1024,  /* ML-KEM-1024, security category 5 */
    SSF_MLKEM_PARAM_MAX,
} SSFMLKEMParam_t;

/* --------------------------------------------------------------------------------------------- */
/* External interface                                                                            */
/* --------------------------------------------------------------------------------------------- */
#if SSF_MLKEM_ENABLE
bool SSFMLKEMKeyGen(SSFMLKEMParam_t p, uint8_t *ek, size_t ekSize,
                    uint8_t seed[SSF_MLKEM_SEED_SIZE]);
void SSFMLKEMExpandKey(SSFMLKEMParam_t p, const uint8_t seed[SSF_MLKEM_SEED_SIZE], uint8_t *ek,
                       size_t ekSize, uint8_t *dk, size_t dkSize);
bool SSFMLKEMEncaps(SSFMLKEMParam_t p, const uint8_t *ek, size_t ekLen, uint8_t *c, size_t cSize,
                    uint8_t key[SSF_MLKEM_SHARED_SIZE]);
bool SSFMLKEMDecaps(SSFMLKEMParam_t p, const uint8_t *dk, size_t dkLen, const uint8_t *c,
                    size_t cLen, uint8_t key[SSF_MLKEM_SHARED_SIZE]);
bool SSFMLKEMDecapsFromSeed(SSFMLKEMParam_t p, const uint8_t seed[SSF_MLKEM_SEED_SIZE],
                            const uint8_t *c, size_t cLen, uint8_t key[SSF_MLKEM_SHARED_SIZE]);
bool SSFMLKEMCheckEncapsKey(SSFMLKEMParam_t p, const uint8_t *ek, size_t ekLen);
bool SSFMLKEMCheckDecapsKey(SSFMLKEMParam_t p, const uint8_t *dk, size_t dkLen);
#endif /* SSF_MLKEM_ENABLE */

/* --------------------------------------------------------------------------------------------- */
/* Unit test                                                                                     */
/* --------------------------------------------------------------------------------------------- */
#if SSF_CONFIG_MLKEM_UNIT_TEST == 1
void SSFMLKEMUnitTest(void);

#if SSF_MLKEM_ENABLE
/* Test seams onto the internal arithmetic (ssfmlkem.c) */
uint32_t _SSFMLKEMUTDivQ(uint32_t x);
uint16_t _SSFMLKEMUTAdd(uint16_t a, uint16_t b);
uint16_t _SSFMLKEMUTSub(uint16_t a, uint16_t b);
uint16_t _SSFMLKEMUTMul(uint16_t a, uint16_t b);
const uint16_t *_SSFMLKEMUTGetZetas(void);
void _SSFMLKEMUTNTT(uint16_t f[SSF_MLKEM_N]);
void _SSFMLKEMUTInvNTT(uint16_t f[SSF_MLKEM_N]);
void _SSFMLKEMUTMultiplyNTTs(uint16_t h[SSF_MLKEM_N], const uint16_t f[SSF_MLKEM_N],
                             const uint16_t g[SSF_MLKEM_N]);
void _SSFMLKEMUTByteEncode(uint8_t *b, const uint16_t f[SSF_MLKEM_N], uint8_t d);
void _SSFMLKEMUTByteDecode(uint16_t f[SSF_MLKEM_N], const uint8_t *b, uint8_t d);
uint16_t _SSFMLKEMUTCompress(uint16_t x, uint8_t d);
uint16_t _SSFMLKEMUTDecompress(uint16_t y, uint8_t d);

/* Test-only hook fired after the workspace of each internal ML-KEM function is wiped. */
extern void (*_SSFMLKEMScrubTestHook)(const void *buf, size_t len);

void _SSFMLKEMUTSampleNTT(uint16_t a[SSF_MLKEM_N], const uint8_t rho[32], uint8_t j, uint8_t i);
void _SSFMLKEMUTSampleCBD(uint16_t f[SSF_MLKEM_N], const uint8_t s[32], uint8_t n, uint8_t eta);
void _SSFMLKEMUTKeyGenInternal(SSFMLKEMParam_t p, const uint8_t d[32], const uint8_t z[32],
                               uint8_t *ek, uint8_t *dk);
void _SSFMLKEMUTEncapsInternal(SSFMLKEMParam_t p, const uint8_t *ek, const uint8_t m[32],
                               uint8_t k[SSF_MLKEM_SHARED_SIZE], uint8_t *c);
void _SSFMLKEMUTDecapsInternal(SSFMLKEMParam_t p, const uint8_t *dk, const uint8_t *c,
                               uint8_t k[SSF_MLKEM_SHARED_SIZE]);

/* Test-only: true makes the module's entropy requests fail (KeyGen / Encaps error paths). */
extern bool _SSFMLKEMUTEntropyFail;
#endif /* SSF_MLKEM_ENABLE */
#endif /* SSF_CONFIG_MLKEM_UNIT_TEST */

#ifdef __cplusplus
}
#endif

#endif /* SSF_MLKEM_H_INCLUDE */
