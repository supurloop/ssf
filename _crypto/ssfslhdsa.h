/* --------------------------------------------------------------------------------------------- */
/* Small System Framework                                                                        */
/*                                                                                               */
/* ssfslhdsa.h                                                                                   */
/* Provides SLH-DSA stateless hash-based signature verification (FIPS 205)                       */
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
#ifndef SSF_SLHDSA_H_INCLUDE
#define SSF_SLHDSA_H_INCLUDE

#ifdef __cplusplus
extern "C" {
#endif

#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>
#include "ssfport.h"
#include "ssfsha2.h"
#include "ssfsha3.h"

/* --------------------------------------------------------------------------------------------- */
/* Defines                                                                                       */
/* --------------------------------------------------------------------------------------------- */
#define SSF_SLHDSA_ENABLE ((SSF_SLHDSA_CONFIG_ENABLE_SHA2 == 1) || \
                           (SSF_SLHDSA_CONFIG_ENABLE_SHAKE == 1))

#define SSF_SLHDSA_CTX_MAX_SIZE (255u)     /* Longest context string */

/* Public key and signature sizes in bytes (FIPS 205 Table 2) */
#define SSF_SLHDSA_SHA2_128S_PK_SIZE (32u)
#define SSF_SLHDSA_SHA2_128S_SIG_SIZE (7856u)
#define SSF_SLHDSA_SHA2_128F_PK_SIZE (32u)
#define SSF_SLHDSA_SHA2_128F_SIG_SIZE (17088u)
#define SSF_SLHDSA_SHA2_192S_PK_SIZE (48u)
#define SSF_SLHDSA_SHA2_192S_SIG_SIZE (16224u)
#define SSF_SLHDSA_SHA2_192F_PK_SIZE (48u)
#define SSF_SLHDSA_SHA2_192F_SIG_SIZE (35664u)
#define SSF_SLHDSA_SHA2_256S_PK_SIZE (64u)
#define SSF_SLHDSA_SHA2_256S_SIG_SIZE (29792u)
#define SSF_SLHDSA_SHA2_256F_PK_SIZE (64u)
#define SSF_SLHDSA_SHA2_256F_SIG_SIZE (49856u)
#define SSF_SLHDSA_SHAKE_128S_PK_SIZE (32u)
#define SSF_SLHDSA_SHAKE_128S_SIG_SIZE (7856u)
#define SSF_SLHDSA_SHAKE_128F_PK_SIZE (32u)
#define SSF_SLHDSA_SHAKE_128F_SIG_SIZE (17088u)
#define SSF_SLHDSA_SHAKE_192S_PK_SIZE (48u)
#define SSF_SLHDSA_SHAKE_192S_SIG_SIZE (16224u)
#define SSF_SLHDSA_SHAKE_192F_PK_SIZE (48u)
#define SSF_SLHDSA_SHAKE_192F_SIG_SIZE (35664u)
#define SSF_SLHDSA_SHAKE_256S_PK_SIZE (64u)
#define SSF_SLHDSA_SHAKE_256S_SIG_SIZE (29792u)
#define SSF_SLHDSA_SHAKE_256F_PK_SIZE (64u)
#define SSF_SLHDSA_SHAKE_256F_SIG_SIZE (49856u)

/* Largest sizes over the enabled sets: each family builds all six of its sets */
#if SSF_SLHDSA_ENABLE
#define SSF_SLHDSA_PK_SIZE_MAX (64u)
#define SSF_SLHDSA_SIG_SIZE_MAX (49856u)
#endif

/* Parameter set selection; every value is defined, but only the enabled families may be used */
typedef enum
{
    SSF_SLHDSA_PARAM_MIN = -1,
    SSF_SLHDSA_PARAM_SHA2_128S,     /* SLH-DSA-SHA2-128s, security category 1 */
    SSF_SLHDSA_PARAM_SHA2_128F,     /* SLH-DSA-SHA2-128f, security category 1 */
    SSF_SLHDSA_PARAM_SHA2_192S,     /* SLH-DSA-SHA2-192s, security category 3 */
    SSF_SLHDSA_PARAM_SHA2_192F,     /* SLH-DSA-SHA2-192f, security category 3 */
    SSF_SLHDSA_PARAM_SHA2_256S,     /* SLH-DSA-SHA2-256s, security category 5 */
    SSF_SLHDSA_PARAM_SHA2_256F,     /* SLH-DSA-SHA2-256f, security category 5 */
    SSF_SLHDSA_PARAM_SHAKE_128S,    /* SLH-DSA-SHAKE-128s, security category 1 */
    SSF_SLHDSA_PARAM_SHAKE_128F,    /* SLH-DSA-SHAKE-128f, security category 1 */
    SSF_SLHDSA_PARAM_SHAKE_192S,    /* SLH-DSA-SHAKE-192s, security category 3 */
    SSF_SLHDSA_PARAM_SHAKE_192F,    /* SLH-DSA-SHAKE-192f, security category 3 */
    SSF_SLHDSA_PARAM_SHAKE_256S,    /* SLH-DSA-SHAKE-256s, security category 5 */
    SSF_SLHDSA_PARAM_SHAKE_256F,    /* SLH-DSA-SHAKE-256f, security category 5 */
    SSF_SLHDSA_PARAM_MAX,
} SSFSLHDSAParam_t;

#if SSF_SLHDSA_ENABLE
/* One open hash of the module: SHA-256, SHA-512 or SHAKE256 */
typedef struct
{
    union
    {
#if SSF_SLHDSA_CONFIG_ENABLE_SHA2 == 1
        SSFSHA2_32Context_t s256;
        SSFSHA2_64Context_t s512;
#endif
#if SSF_SLHDSA_CONFIG_ENABLE_SHAKE == 1
        SSFSHA3Context_t shake;
#endif
    } u;
    uint8_t kind;                               /* Which hash is open */
} SSFSLHDSAHashState_t;

/* Streaming verification context of the Begin / Update / End calls; the caller owns it */
typedef struct
{
    SSFSLHDSAHashState_t hmsg;                  /* H_msg over R || PK.seed || PK.root || M' */
    uint8_t r[SSF_SLHDSA_PK_SIZE_MAX / 2u];     /* R of the signature given at Begin */
    uint8_t pk[SSF_SLHDSA_PK_SIZE_MAX];         /* Public key given at Begin */
    uint8_t param;                              /* SSFSLHDSAParam_t given at Begin */
    bool failed;                                /* Begin returned false; End will too */
    uint32_t magic;                             /* Context validity marker */
} SSFSLHDSAContext_t;

/* --------------------------------------------------------------------------------------------- */
/* External interface                                                                            */
/* --------------------------------------------------------------------------------------------- */
bool SSFSLHDSAVerify(SSFSLHDSAParam_t p, const uint8_t *pk, size_t pkLen, const uint8_t *msgOpt,
                     size_t msgLen, const uint8_t *ctxOpt, size_t ctxLen, const uint8_t *sig,
                     size_t sigLen);
bool SSFSLHDSAVerifyBegin(SSFSLHDSAContext_t *context, SSFSLHDSAParam_t p, const uint8_t *pk,
                          size_t pkLen, const uint8_t *ctxOpt, size_t ctxLen, const uint8_t *sig,
                          size_t sigLen);
void SSFSLHDSAVerifyUpdate(SSFSLHDSAContext_t *context, const uint8_t *msgOpt, size_t msgLen);
bool SSFSLHDSAVerifyEnd(SSFSLHDSAContext_t *context, const uint8_t *pk, size_t pkLen,
                        const uint8_t *sig, size_t sigLen);
void SSFSLHDSADeInit(SSFSLHDSAContext_t *context);
bool SSFSLHDSACheckPublicKey(SSFSLHDSAParam_t p, const uint8_t *pk, size_t pkLen);
size_t SSFSLHDSAGetPKSize(SSFSLHDSAParam_t p);
size_t SSFSLHDSAGetSigSize(SSFSLHDSAParam_t p);
#endif /* SSF_SLHDSA_ENABLE */

/* --------------------------------------------------------------------------------------------- */
/* Unit test                                                                                     */
/* --------------------------------------------------------------------------------------------- */
#if SSF_CONFIG_SLHDSA_UNIT_TEST == 1
void SSFSLHDSAUnitTest(void);

#if SSF_SLHDSA_ENABLE
#define SSF_SLHDSA_UT_ADRS_SIZE (32u)       /* ADRS (FIPS 205 4.2) */
#define SSF_SLHDSA_UT_ADRSC_SIZE (22u)      /* Compressed ADRS of the SHA2 sets (FIPS 205 11.2) */

/* ADRS fields of the test seams: setters 0..5, getters 3 and 5 (FIPS 205 Table 1) */
#define SSF_SLHDSA_UT_ADRS_LAYER (0u)
#define SSF_SLHDSA_UT_ADRS_TREE (1u)
#define SSF_SLHDSA_UT_ADRS_TYPE_AND_CLEAR (2u)
#define SSF_SLHDSA_UT_ADRS_KEY_PAIR (3u)
#define SSF_SLHDSA_UT_ADRS_CHAIN (4u)
#define SSF_SLHDSA_UT_ADRS_HASH (5u)

/* One row of the module's parameter table (FIPS 205 Table 2 and derived values) */
typedef struct
{
    uint8_t n;                          /* Hash output bytes */
    uint8_t h;                          /* Hypertree height */
    uint8_t d;                          /* Hypertree layers */
    uint8_t hp;                         /* XMSS tree height h' */
    uint8_t a;                          /* FORS tree height */
    uint8_t k;                          /* FORS trees */
    uint8_t m;                          /* Message digest bytes */
    uint8_t len;                        /* WOTS+ chains, 2n + 3 */
    uint8_t shake;                      /* 1 for the SHAKE family, 0 for SHA2 */
    uint8_t category;                   /* Security category 1, 3 or 5 */
    uint8_t mdSize;                     /* Digest bytes of md */
    uint8_t treeSize;                   /* Digest bytes of idx_tree */
    uint8_t leafSize;                   /* Digest bytes of idx_leaf */
    uint32_t sigSize;                   /* Signature bytes */
} SSFSLHDSAUTParams_t;

/* Test seams onto the parameter table, ADRS and the digit encodings (ssfslhdsa.c) */
void _SSFSLHDSAUTGetParams(SSFSLHDSAParam_t p, SSFSLHDSAUTParams_t *paramsOut);
void _SSFSLHDSAUTAdrsSet(uint8_t adrsInOut[SSF_SLHDSA_UT_ADRS_SIZE], uint8_t field, uint64_t v);
uint32_t _SSFSLHDSAUTAdrsGet(const uint8_t adrs[SSF_SLHDSA_UT_ADRS_SIZE], uint8_t field);
void _SSFSLHDSAUTAdrsC(const uint8_t adrs[SSF_SLHDSA_UT_ADRS_SIZE],
                       uint8_t adrscOut[SSF_SLHDSA_UT_ADRSC_SIZE]);
uint32_t _SSFSLHDSAUTBase2b(const uint8_t *x, uint8_t b, uint32_t i);
void _SSFSLHDSAUTWotsDigits(SSFSLHDSAParam_t p, const uint8_t *msg, uint8_t *digitsOut);

/* Test seams onto the hash layer and WOTS+ (FIPS 205 11.1, 11.2, Algorithms 5 and 8); T and */
/* H_msg take their input in pieces of 1, 2, .. piece bytes, repeating                       */
void _SSFSLHDSAUTF(SSFSLHDSAParam_t p, const uint8_t *pkSeed,
                   const uint8_t adrs[SSF_SLHDSA_UT_ADRS_SIZE], const uint8_t *in,
                   uint8_t *hashOut);
void _SSFSLHDSAUTH(SSFSLHDSAParam_t p, const uint8_t *pkSeed,
                   const uint8_t adrs[SSF_SLHDSA_UT_ADRS_SIZE], const uint8_t *left,
                   const uint8_t *right, uint8_t *hashOut);
void _SSFSLHDSAUTT(SSFSLHDSAParam_t p, const uint8_t *pkSeed,
                   const uint8_t adrs[SSF_SLHDSA_UT_ADRS_SIZE], const uint8_t *in, size_t inLen,
                   size_t piece, uint8_t *hashOut);
void _SSFSLHDSAUTHmsg(SSFSLHDSAParam_t p, const uint8_t *r, const uint8_t *pkSeed,
                      const uint8_t *pkRoot, const uint8_t *msgOpt, size_t msgLen, size_t piece,
                      uint8_t *hashOut);
void _SSFSLHDSAUTChain(SSFSLHDSAParam_t p, const uint8_t *pkSeed,
                       const uint8_t adrs[SSF_SLHDSA_UT_ADRS_SIZE], const uint8_t *x,
                       uint8_t start, uint8_t steps, uint8_t *hashOut);
void _SSFSLHDSAUTWotsPkFromSig(SSFSLHDSAParam_t p, const uint8_t *pkSeed,
                               const uint8_t adrs[SSF_SLHDSA_UT_ADRS_SIZE], const uint8_t *sig,
                               const uint8_t *msg, uint8_t *pkOut);

/* slh_verify_internal (FIPS 205 Algorithm 20) with the formatted message M' given directly; */
/* a rootOpt other than NULL replaces PK.root in the final comparison only (not in H_msg)     */
bool _SSFSLHDSAUTVerifyInternal(SSFSLHDSAParam_t p, const uint8_t *pk, size_t pkLen,
                                const uint8_t *mPrimeOpt, size_t mPrimeLen, const uint8_t *sig,
                                size_t sigLen, const uint8_t *rootOpt);

/* Size of the module's per-verification hash state, as its wipe reports it */
size_t _SSFSLHDSAUTHashStateSize(void);

/* Test-only hook fired after a function wipes a workspace (FIPS 205 3.1). */
extern void (*_ssfslhdsaScrubTestHook)(const void *buf, size_t len);
#endif /* SSF_SLHDSA_ENABLE */
#endif /* SSF_CONFIG_SLHDSA_UNIT_TEST */

#ifdef __cplusplus
}
#endif

#endif /* SSF_SLHDSA_H_INCLUDE */
