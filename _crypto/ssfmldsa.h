/* --------------------------------------------------------------------------------------------- */
/* Small System Framework                                                                        */
/*                                                                                               */
/* ssfmldsa.h                                                                                  */
/* Provides ML-DSA interface: module-lattice digital signatures (FIPS 204)                     */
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
#ifndef SSF_MLDSA_H_INCLUDE
#define SSF_MLDSA_H_INCLUDE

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
#define SSF_MLDSA_ENABLE ((SSF_MLDSA_CONFIG_ENABLE_44 == 1) || \
                          (SSF_MLDSA_CONFIG_ENABLE_65 == 1) || \
                          (SSF_MLDSA_CONFIG_ENABLE_87 == 1))

#define SSF_MLDSA_N (256u)                 /* Coefficients per polynomial */
#define SSF_MLDSA_Q (8380417)              /* Modulus q = 2^23 - 2^13 + 1 */
#define SSF_MLDSA_SEED_SIZE (32u)          /* Private key seed xi */
#define SSF_MLDSA_MU_SIZE (64u)            /* Message representative mu */
#define SSF_MLDSA_CTX_MAX_SIZE (255u)      /* Longest context string */

/* Key and signature sizes in bytes (FIPS 204 section 4, Table 2) */
#define SSF_MLDSA_44_PK_SIZE (1312u)
#define SSF_MLDSA_44_SK_SIZE (2560u)
#define SSF_MLDSA_44_SIG_SIZE (2420u)
#define SSF_MLDSA_65_PK_SIZE (1952u)
#define SSF_MLDSA_65_SK_SIZE (4032u)
#define SSF_MLDSA_65_SIG_SIZE (3309u)
#define SSF_MLDSA_87_PK_SIZE (2592u)
#define SSF_MLDSA_87_SK_SIZE (4896u)
#define SSF_MLDSA_87_SIG_SIZE (4627u)

/* Largest sizes over the enabled parameter sets */
#if SSF_MLDSA_CONFIG_ENABLE_87 == 1
#define SSF_MLDSA_MAX_PK_SIZE SSF_MLDSA_87_PK_SIZE
#define SSF_MLDSA_MAX_SK_SIZE SSF_MLDSA_87_SK_SIZE
#define SSF_MLDSA_MAX_SIG_SIZE SSF_MLDSA_87_SIG_SIZE
#elif SSF_MLDSA_CONFIG_ENABLE_65 == 1
#define SSF_MLDSA_MAX_PK_SIZE SSF_MLDSA_65_PK_SIZE
#define SSF_MLDSA_MAX_SK_SIZE SSF_MLDSA_65_SK_SIZE
#define SSF_MLDSA_MAX_SIG_SIZE SSF_MLDSA_65_SIG_SIZE
#elif SSF_MLDSA_CONFIG_ENABLE_44 == 1
#define SSF_MLDSA_MAX_PK_SIZE SSF_MLDSA_44_PK_SIZE
#define SSF_MLDSA_MAX_SK_SIZE SSF_MLDSA_44_SK_SIZE
#define SSF_MLDSA_MAX_SIG_SIZE SSF_MLDSA_44_SIG_SIZE
#endif

/* Parameter set selection; every value is defined, but only enabled sets may be used */
typedef enum
{
    SSF_MLDSA_PARAM_MIN = -1,
    SSF_MLDSA_PARAM_44,    /* ML-DSA-44, security category 2 */
    SSF_MLDSA_PARAM_65,    /* ML-DSA-65, security category 3 */
    SSF_MLDSA_PARAM_87,    /* ML-DSA-87, security category 5 */
    SSF_MLDSA_PARAM_MAX,
} SSFMLDSAParam_t;

/* --------------------------------------------------------------------------------------------- */
/* Unit test                                                                                     */
/* --------------------------------------------------------------------------------------------- */
#if SSF_CONFIG_MLDSA_UNIT_TEST == 1
void SSFMLDSAUnitTest(void);

#if SSF_MLDSA_ENABLE
/* Test seams onto the internal arithmetic (ssfmldsa.c) */
int32_t _SSFMLDSAUTMontReduce(int64_t a);
int32_t _SSFMLDSAUTReduce32(int32_t a);
int32_t _SSFMLDSAUTFreeze(int32_t a);
int32_t _SSFMLDSAUTCentre(int32_t r);
const int32_t *_SSFMLDSAUTGetZetas(void);
void _SSFMLDSAUTNTT(int32_t w[SSF_MLDSA_N]);
void _SSFMLDSAUTInvNTT(int32_t w[SSF_MLDSA_N]);
void _SSFMLDSAUTInvNTTPlain(int32_t w[SSF_MLDSA_N]);
void _SSFMLDSAUTMulAcc(int32_t acc[SSF_MLDSA_N], const int32_t a[SSF_MLDSA_N],
                       const int32_t b[SSF_MLDSA_N]);
int32_t _SSFMLDSAUTPower2Round(int32_t r, int32_t *r0);
int32_t _SSFMLDSAUTDecompose(int32_t r, int32_t gamma2, int32_t *r0);
int32_t _SSFMLDSAUTHighBits(int32_t r, int32_t gamma2);
int32_t _SSFMLDSAUTLowBits(int32_t r, int32_t gamma2);
uint32_t _SSFMLDSAUTMakeHint(int32_t z, int32_t r, int32_t gamma2);
int32_t _SSFMLDSAUTUseHint(uint32_t h, int32_t r, int32_t gamma2);

/* Test seams onto the samplers and encodings (ssfmldsa.c) */
void _SSFMLDSAUTRejNTTPoly(int32_t a[SSF_MLDSA_N], const uint8_t rho[32], uint8_t s, uint8_t r);
void _SSFMLDSAUTRejNTTMulAcc(int32_t acc[SSF_MLDSA_N], const uint8_t rho[32], uint8_t s,
                             uint8_t r, const int32_t b[SSF_MLDSA_N]);
void _SSFMLDSAUTRejBoundedPoly(int32_t a[SSF_MLDSA_N], const uint8_t rho[64], uint16_t index,
                               uint8_t eta);
void _SSFMLDSAUTExpandMask(int32_t y[SSF_MLDSA_N], const uint8_t rho[64], uint16_t index,
                           uint8_t gamma1Bits);
void _SSFMLDSAUTSampleInBall(int32_t c[SSF_MLDSA_N], const uint8_t *cTilde, size_t cTildeLen,
                             uint8_t tau);
void _SSFMLDSAUTPack(uint8_t *out, const int32_t *w, uint32_t n, uint8_t bits, int32_t b,
                     bool fromB);
uint32_t _SSFMLDSAUTUnpack(int32_t *w, const uint8_t *in, uint32_t n, uint8_t bits, int32_t b,
                           bool fromB, uint32_t maxField);
bool _SSFMLDSAUTHintCheck(const uint8_t *y, uint8_t omega, uint8_t k);

/* Test-only hook fired after a function wipes a secret workspace. */
extern void (*_SSFMLDSAScrubTestHook)(const void *buf, size_t len);
#endif /* SSF_MLDSA_ENABLE */
#endif /* SSF_CONFIG_MLDSA_UNIT_TEST */

#ifdef __cplusplus
}
#endif

#endif /* SSF_MLDSA_H_INCLUDE */
