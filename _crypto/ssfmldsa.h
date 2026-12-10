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
#include "ssfsha3.h"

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

#if SSF_MLDSA_ENABLE
/* Message-hashing context of the Begin / Update / End calls; the caller owns the storage */
typedef struct
{
    SSFSHA3Context_t shake;             /* H(tr || 0 || len(ctx) || ctx || M) so far */
    uint8_t tr[SSF_MLDSA_MU_SIZE];      /* Hash of the public key given at Begin */
    uint8_t param;                      /* SSFMLDSAParam_t given at Begin */
    uint8_t inputsOk;                   /* Begin's key had the set's length, ctx <= 255 bytes */
    uint8_t role;                       /* Verifying or signing */
    uint32_t magic;
} SSFMLDSAContext_t;

/* --------------------------------------------------------------------------------------------- */
/* External interface                                                                            */
/* No output buffer of any function may overlap any of its inputs, even partly (in particular    */
/* mu and sig of the SignMu functions); an overlap is not detected.                              */
/* --------------------------------------------------------------------------------------------- */
bool SSFMLDSAVerify(SSFMLDSAParam_t p, const uint8_t *pk, size_t pkLen, const uint8_t *msgOpt,
                    size_t msgLen, const uint8_t *ctxOpt, size_t ctxLen, const uint8_t *sig,
                    size_t sigLen);
void SSFMLDSAVerifyBegin(SSFMLDSAContext_t *context, SSFMLDSAParam_t p, const uint8_t *pk,
                         size_t pkLen, const uint8_t *ctxOpt, size_t ctxLen);
void SSFMLDSAUpdate(SSFMLDSAContext_t *context, const uint8_t *dataOpt, size_t dataLen);
bool SSFMLDSAVerifyEnd(SSFMLDSAContext_t *context, const uint8_t *pk, size_t pkLen,
                       const uint8_t *sig, size_t sigLen);
void SSFMLDSAMuEnd(SSFMLDSAContext_t *context, uint8_t muOut[SSF_MLDSA_MU_SIZE]);
bool SSFMLDSAVerifyMu(SSFMLDSAParam_t p, const uint8_t *pk, size_t pkLen,
                      const uint8_t mu[SSF_MLDSA_MU_SIZE], const uint8_t *sig, size_t sigLen);
bool SSFMLDSACheckPublicKey(SSFMLDSAParam_t p, const uint8_t *pk, size_t pkLen);
void SSFMLDSADeInit(SSFMLDSAContext_t *context);

#if SSF_MLDSA_CONFIG_ENABLE_SIGN == 1
bool SSFMLDSAKeyGen(SSFMLDSAParam_t p, uint8_t *pkOut, size_t pkSize,
                    uint8_t seedOut[SSF_MLDSA_SEED_SIZE]);
void SSFMLDSAExpandKey(SSFMLDSAParam_t p, const uint8_t seed[SSF_MLDSA_SEED_SIZE],
                       uint8_t *pkOutOpt, size_t pkSize, uint8_t *skOutOpt, size_t skSize);
bool SSFMLDSACheckSecretKey(SSFMLDSAParam_t p, const uint8_t *sk, size_t skLen);
bool SSFMLDSASign(SSFMLDSAParam_t p, const uint8_t *sk, size_t skLen, const uint8_t *msgOpt,
                  size_t msgLen, const uint8_t *ctxOpt, size_t ctxLen, uint8_t *sigOut,
                  size_t sigSize);
bool SSFMLDSASignDeterministic(SSFMLDSAParam_t p, const uint8_t *sk, size_t skLen,
                               const uint8_t *msgOpt, size_t msgLen, const uint8_t *ctxOpt,
                               size_t ctxLen, uint8_t *sigOut, size_t sigSize);
bool SSFMLDSASignFromSeed(SSFMLDSAParam_t p, const uint8_t seed[SSF_MLDSA_SEED_SIZE],
                          const uint8_t *msgOpt, size_t msgLen, const uint8_t *ctxOpt,
                          size_t ctxLen, uint8_t *sigOut, size_t sigSize);
void SSFMLDSASignBegin(SSFMLDSAContext_t *context, SSFMLDSAParam_t p, const uint8_t *sk,
                       size_t skLen, const uint8_t *ctxOpt, size_t ctxLen);
bool SSFMLDSASignEnd(SSFMLDSAContext_t *context, const uint8_t *sk, size_t skLen, uint8_t *sigOut,
                     size_t sigSize);
bool SSFMLDSASignEndDeterministic(SSFMLDSAContext_t *context, const uint8_t *sk, size_t skLen,
                                  uint8_t *sigOut, size_t sigSize);
bool SSFMLDSASignMu(SSFMLDSAParam_t p, const uint8_t *sk, size_t skLen,
                    const uint8_t mu[SSF_MLDSA_MU_SIZE], uint8_t *sigOut, size_t sigSize);
bool SSFMLDSASignMuDeterministic(SSFMLDSAParam_t p, const uint8_t *sk, size_t skLen,
                                 const uint8_t mu[SSF_MLDSA_MU_SIZE], uint8_t *sigOut,
                                 size_t sigSize);
#endif /* SSF_MLDSA_CONFIG_ENABLE_SIGN */
#endif /* SSF_MLDSA_ENABLE */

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
void _SSFMLDSAUTNTT(int32_t wInOut[SSF_MLDSA_N]);
void _SSFMLDSAUTInvNTT(int32_t wInOut[SSF_MLDSA_N]);
void _SSFMLDSAUTInvNTTPlain(int32_t wInOut[SSF_MLDSA_N]);
void _SSFMLDSAUTMulAcc(int32_t accInOut[SSF_MLDSA_N], const int32_t a[SSF_MLDSA_N],
                       const int32_t b[SSF_MLDSA_N]);
int32_t _SSFMLDSAUTPower2Round(int32_t r, int32_t *r0Out);
int32_t _SSFMLDSAUTDecompose(int32_t r, int32_t gamma2, int32_t *r0Out);
int32_t _SSFMLDSAUTHighBits(int32_t r, int32_t gamma2);
int32_t _SSFMLDSAUTLowBits(int32_t r, int32_t gamma2);
uint32_t _SSFMLDSAUTMakeHint(int32_t z, int32_t r, int32_t gamma2);
int32_t _SSFMLDSAUTUseHint(uint32_t h, int32_t r, int32_t gamma2);

/* Test seams onto the samplers and encodings (ssfmldsa.c) */
void _SSFMLDSAUTRejNTTPoly(int32_t aOut[SSF_MLDSA_N], const uint8_t rho[32], uint8_t s, uint8_t r);
void _SSFMLDSAUTRejNTTMulAcc(int32_t accInOut[SSF_MLDSA_N], const uint8_t rho[32], uint8_t s,
                             uint8_t r, const int32_t b[SSF_MLDSA_N]);
void _SSFMLDSAUTRejBoundedPoly(int32_t aOut[SSF_MLDSA_N], const uint8_t rho[64], uint16_t index,
                               uint8_t eta);
void _SSFMLDSAUTExpandMask(int32_t yOut[SSF_MLDSA_N], const uint8_t rho[64], uint16_t index,
                           uint8_t gamma1Bits);
void _SSFMLDSAUTSampleInBall(int32_t cOut[SSF_MLDSA_N], const uint8_t *cTilde, size_t cTildeLen,
                             uint8_t tau);
void _SSFMLDSAUTPack(uint8_t *bytesOut, const int32_t *w, uint32_t n, uint8_t bits, int32_t b,
                     bool fromB);
uint32_t _SSFMLDSAUTUnpack(int32_t *wOut, const uint8_t *in, uint32_t n, uint8_t bits, int32_t b,
                           bool fromB, uint32_t maxField);
bool _SSFMLDSAUTHintCheck(const uint8_t *y, uint8_t omega, uint8_t k);
bool _SSFMLDSAUTNormExceeds(const int32_t w[SSF_MLDSA_N], int32_t bound);

/* Verify_internal (FIPS 204 Algorithm 8) with the formatted message M' given directly */
bool _SSFMLDSAUTVerifyInternal(SSFMLDSAParam_t p, const uint8_t *pk, size_t pkLen,
                               const uint8_t *mPrime, size_t mPrimeLen, const uint8_t *sig,
                               size_t sigLen);

/* Test-only hook fired after a function wipes a secret workspace. */
extern void (*_ssfmldsaScrubTestHook)(const void *buf, size_t len);

/* Test-only: true makes the module's entropy requests fail (KeyGen / Sign error paths). */
extern bool _ssfmldsaUTEntropyFail;

#if SSF_MLDSA_CONFIG_ENABLE_SIGN == 1
/* Sign_internal (FIPS 204 Algorithm 7) from mu on, with rnd given */
bool _SSFMLDSAUTSignMuRnd(SSFMLDSAParam_t p, const uint8_t *sk, size_t skLen,
                          const uint8_t mu[SSF_MLDSA_MU_SIZE], const uint8_t rnd[32],
                          uint8_t *sigOut, size_t sigSize);

/* Test-only: the signing loop's attempt limit (814 by default), the attempts the last     */
/* signature took, and how many attempts were rejected by each test since the unit test   */
/* last cleared them: ||z||, ||r0||, ||c t0||, more than omega hints.                      */
extern uint32_t _ssfmldsaUTAttemptLimit;
extern uint32_t _ssfmldsaUTAttempts;
extern uint32_t _ssfmldsaUTRejects[4];
#endif /* SSF_MLDSA_CONFIG_ENABLE_SIGN */
#endif /* SSF_MLDSA_ENABLE */
#endif /* SSF_CONFIG_MLDSA_UNIT_TEST */

#ifdef __cplusplus
}
#endif

#endif /* SSF_MLDSA_H_INCLUDE */
