/* --------------------------------------------------------------------------------------------- */
/* Small System Framework                                                                        */
/*                                                                                               */
/* ssfrsa.h                                                                                      */
/* Provides RSA digital signature (PKCS#1 v1.5, PSS) and key generation interface.               */
/*                                                                                               */
/* RFC 8017: PKCS #1: RSA Cryptography Specifications Version 2.2                                */
/* FIPS 186-5: Digital Signature Standard (DSS)                                                  */
/*                                                                                               */
/* BSD-3-Clause License                                                                          */
/* Copyright 2024 Supurloop Software LLC                                                         */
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
#ifndef SSF_RSA_H_INCLUDE
#define SSF_RSA_H_INCLUDE

#ifdef __cplusplus
extern "C" {
#endif

#include <stdint.h>
#include <stdbool.h>
#include "ssfport.h"
#include "ssfbn.h"

/* --------------------------------------------------------------------------------------------- */
/* Module enable gate: SSF_RSA_ANY_ENABLED is 1 when at least one RSA key size is enabled.       */
/* --------------------------------------------------------------------------------------------- */
#if (SSF_RSA_CONFIG_ENABLE_2048 == 1) || \
    (SSF_RSA_CONFIG_ENABLE_3072 == 1) || \
    (SSF_RSA_CONFIG_ENABLE_4096 == 1)
#define SSF_RSA_ANY_ENABLED (1u)
#else
#define SSF_RSA_ANY_ENABLED (0u)
#endif

/* Hash algorithm selection for RSA padding (and ssfx509's hash id for every scheme) */
typedef enum
{
    SSF_RSA_HASH_MIN = -1,
    SSF_RSA_HASH_SHA256,   /* SHA-256 (32-byte hash, for RSA-2048+) */
    SSF_RSA_HASH_SHA384,   /* SHA-384 (48-byte hash, for RSA-3072+) */
    SSF_RSA_HASH_SHA512,   /* SHA-512 (64-byte hash, for RSA-4096) */
    SSF_RSA_HASH_MAX,
} SSFRSAHash_t;

#if SSF_RSA_ANY_ENABLED == 1

/* The BN module's working width must hold a 2N-limb product for any enabled RSA size. */
#if SSF_RSA_CONFIG_ENABLE_4096 == 1
#if SSF_BN_CONFIG_MAX_BITS < 8192
#error SSF_BN_CONFIG_MAX_BITS must be >= 8192 for RSA-4096 support (2 x 4096-bit modulus).
#endif
#elif SSF_RSA_CONFIG_ENABLE_3072 == 1
#if SSF_BN_CONFIG_MAX_BITS < 6144
#error SSF_BN_CONFIG_MAX_BITS must be >= 6144 for RSA-3072 support (2 x 3072-bit modulus).
#endif
#elif SSF_RSA_CONFIG_ENABLE_2048 == 1
#if SSF_BN_CONFIG_MAX_BITS < 4096
#error SSF_BN_CONFIG_MAX_BITS must be >= 4096 for RSA-2048 support (2 x 2048-bit modulus).
#endif
#endif

/* --------------------------------------------------------------------------------------------- */
/* Defines and typedefs                                                                          */
/* --------------------------------------------------------------------------------------------- */

/* Maximum key size in bits, derived from the largest enabled key size. */
#if SSF_RSA_CONFIG_ENABLE_4096 == 1
#define SSF_RSA_MAX_KEY_BITS (4096u)
#elif SSF_RSA_CONFIG_ENABLE_3072 == 1
#define SSF_RSA_MAX_KEY_BITS (3072u)
#else
#define SSF_RSA_MAX_KEY_BITS (2048u)
#endif

/* Maximum key size in bytes. */
#define SSF_RSA_MAX_KEY_BYTES (SSF_RSA_MAX_KEY_BITS / 8u)

#if (SSF_RSA_CONFIG_VERIFY_MIN_BITS < 1024u) || \
    (SSF_RSA_CONFIG_VERIFY_MIN_BITS > SSF_RSA_MAX_KEY_BITS)
#error SSF_RSA_CONFIG_VERIFY_MIN_BITS must be 1024..SSF_RSA_MAX_KEY_BITS.
#endif

/* Maximum signature size in bytes (equal to key size). */
#define SSF_RSA_MAX_SIG_SIZE SSF_RSA_MAX_KEY_BYTES

/* Maximum DER-encoded public key size: SEQUENCE header 4, n 4 + 1 + key bytes, e up to 2 + 33 */
/* (the decoders accept a 256-bit e) */
#define SSF_RSA_MAX_PUB_KEY_DER_SIZE (SSF_RSA_MAX_KEY_BYTES + 44u)

/* Maximum DER-encoded private key size. */
#define SSF_RSA_MAX_PRIV_KEY_DER_SIZE ((5u * SSF_RSA_MAX_KEY_BYTES) + 200u)

/* Stack bytes scrubbed below each sign / keygen entry point's frame on return. */
#define SSF_RSA_STACK_SCRUB_L      ((size_t)SSF_BN_MAX_MOD_LIMBS)
#define SSF_RSA_STACK_SCRUB_T      ((size_t)1u << SSF_BN_MODEXP_WIN_K)

/* Signing: the deeper of the CRT exponentiation chain and the blinding inverse chain */
#define SSF_RSA_SIGN_STACK_SCRUB_EXP \
    ((SSF_RSA_STACK_SCRUB_L * (24u + (2u * SSF_RSA_STACK_SCRUB_T))) + 456u + \
     (8u * SSF_RSA_STACK_SCRUB_T) + \
     (((SSF_RSA_STACK_SCRUB_T >= 32u) && (SSF_RSA_STACK_SCRUB_T < 256u)) ? 8u : 0u))
#define SSF_RSA_SIGN_STACK_SCRUB_INV \
    (((SSF_RSA_STACK_SCRUB_L * 229u) / 4u) + 536u)
#define SSF_RSA_SIGN_STACK_SCRUB_BYTES \
    (((SSF_RSA_SIGN_STACK_SCRUB_EXP > SSF_RSA_SIGN_STACK_SCRUB_INV) ? \
      SSF_RSA_SIGN_STACK_SCRUB_EXP : SSF_RSA_SIGN_STACK_SCRUB_INV) + \
     (size_t)SSF_RSA_CONFIG_STACK_SCRUB_MARGIN)
/* Key generation: the deepest of the prime-width Miller-Rabin chain, the q^-1 mod p chain (the */
/* deepest for K < 4) and the derive stage (its own frame and the SSFBNMod below it; never the  */
/* deepest of the three, kept so a change to that stage cannot leave the scrub short unseen)    */
#define SSF_RSA_KEYGEN_STACK_SCRUB_MR \
    ((SSF_RSA_STACK_SCRUB_L * (20u + (2u * SSF_RSA_STACK_SCRUB_T))) + 400u + \
     (8u * SSF_RSA_STACK_SCRUB_T) + ((SSF_RSA_STACK_SCRUB_T >= 32u) ? 8u : 0u))
#define SSF_RSA_KEYGEN_STACK_SCRUB_INV \
    (((SSF_RSA_STACK_SCRUB_L * 181u) / 4u) + 320u)
#define SSF_RSA_KEYGEN_STACK_SCRUB_DERIVE \
    ((SSF_RSA_STACK_SCRUB_L * 42u) + 344u)
#define SSF_RSA_KEYGEN_STACK_SCRUB_MAX2(a, b) (((a) > (b)) ? (a) : (b))
#define SSF_RSA_KEYGEN_STACK_SCRUB_BYTES \
    (SSF_RSA_KEYGEN_STACK_SCRUB_MAX2(SSF_RSA_KEYGEN_STACK_SCRUB_MR, \
        SSF_RSA_KEYGEN_STACK_SCRUB_MAX2(SSF_RSA_KEYGEN_STACK_SCRUB_INV, \
                                        SSF_RSA_KEYGEN_STACK_SCRUB_DERIVE)) + \
     (size_t)SSF_RSA_CONFIG_STACK_SCRUB_MARGIN)

/* --------------------------------------------------------------------------------------------- */
/* External interface: key generation                                                            */
/* --------------------------------------------------------------------------------------------- */
#if SSF_RSA_CONFIG_ENABLE_KEYGEN == 1
bool SSFRSAKeyGen(uint16_t bits, uint8_t *privKeyDerOut, size_t privKeyDerSize,
                  size_t *privKeyDerLenOut, uint8_t *pubKeyDerOut, size_t pubKeyDerSize,
                  size_t *pubKeyDerLenOut);
#endif /* SSF_RSA_CONFIG_ENABLE_KEYGEN */

/* --------------------------------------------------------------------------------------------- */
/* External interface: key validation                                                            */
/* --------------------------------------------------------------------------------------------- */
bool SSFRSAPubKeyIsValid(const uint8_t *pubKeyDer, size_t pubKeyDerLen);
bool SSFRSAPrivKeyIsValid(const uint8_t *privKeyDer, size_t privKeyDerLen);

/* --------------------------------------------------------------------------------------------- */
/* FIPS 186-5 A.1.1 key-pair criteria checked after keygen (halfBits = nlen / 2).                */
/* --------------------------------------------------------------------------------------------- */
bool SSFRSAFipsPrimeDistanceOK(const SSFBN_t *p, const SSFBN_t *q, uint16_t halfBits);
bool SSFRSAFipsDLowerBoundOK(const SSFBN_t *d, uint16_t halfBits);
bool SSFRSAFipsECoprimeOK(const SSFBN_t *e, const SSFBN_t *pMinus1, const SSFBN_t *qMinus1);

/* --------------------------------------------------------------------------------------------- */
/* External interface: PKCS#1 v1.5 signature (RFC 8017 Section 8.2)                              */
/* --------------------------------------------------------------------------------------------- */
#if SSF_RSA_CONFIG_ENABLE_PKCS1_V15 == 1
bool SSFRSASignPKCS1(const uint8_t *privKeyDer, size_t privKeyDerLen, SSFRSAHash_t hash,
                     const uint8_t *hashVal, size_t hashLen, uint8_t *sigOut, size_t sigSize,
                     size_t *sigLenOut);
bool SSFRSAVerifyPKCS1(const uint8_t *pubKeyDer, size_t pubKeyDerLen, SSFRSAHash_t hash,
                       const uint8_t *hashVal, size_t hashLen, const uint8_t *sig, size_t sigLen);
#endif /* SSF_RSA_CONFIG_ENABLE_PKCS1_V15 */

/* --------------------------------------------------------------------------------------------- */
/* External interface: RSA-PSS signature (RFC 8017 Section 8.1)                                  */
/* --------------------------------------------------------------------------------------------- */
#if SSF_RSA_CONFIG_ENABLE_PSS == 1
bool SSFRSASignPSS(const uint8_t *privKeyDer, size_t privKeyDerLen, SSFRSAHash_t hash,
                   const uint8_t *hashVal, size_t hashLen, uint8_t *sigOut, size_t sigSize,
                   size_t *sigLenOut);
bool SSFRSAVerifyPSS(const uint8_t *pubKeyDer, size_t pubKeyDerLen, SSFRSAHash_t hash,
                     const uint8_t *hashVal, size_t hashLen, size_t saltLen,
                     const uint8_t *sig, size_t sigLen);
#endif /* SSF_RSA_CONFIG_ENABLE_PSS */

#endif /* SSF_RSA_ANY_ENABLED == 1 */

/* --------------------------------------------------------------------------------------------- */
/* Unit test (declared even when no RSA key size is enabled)                                     */
/* --------------------------------------------------------------------------------------------- */
#if SSF_CONFIG_RSA_UNIT_TEST == 1
void SSFRSAUnitTest(void);
/* Fired twice per private operation: with r and rInv (the rest NULL), then with the rest. */
extern void (*_ssfrsaSignBlindTestHook)(void *ctx, const SSFBN_t *r, const SSFBN_t *rInv,
                                        const SSFBN_t *expBlindP, const SSFBN_t *expBlindQ,
                                        const SSFBN_t *cIn, const SSFBN_t *cBlind,
                                        const SSFBN_t *n);
extern void *_ssfrsaSignBlindTestHookCtx;

/* Test-only hook fired after each secret local is wiped. */
extern void (*_ssfrsaScrubTestHook)(const void *buf, size_t len);

/* Test-only hook fired with the stack-scrub buffer after each sign / keygen stack scrub. */
extern void (*_ssfrsaStackScrubTestHook)(const void *buf, size_t len);

#if SSF_RSA_CONFIG_ENABLE_PKCS1_V15 == 1
/* Test-only: the EMSA-PKCS1-v1_5 encoding of hashVal, emLen bytes; false if emLen is too short. */
bool _SSFRSAEmsaPkcs1EncodeTest(SSFRSAHash_t hash, const uint8_t *hashVal, size_t hashLen,
                                uint8_t *emOut, size_t emLen);
#endif /* SSF_RSA_CONFIG_ENABLE_PKCS1_V15 */

#if SSF_RSA_CONFIG_ENABLE_KEYGEN == 1
/* Test-only hook: may alter the encoded private key before KeyGen's consistency test. */
extern void (*_ssfrsaKeyGenPCTTestHook)(uint8_t *privDer, size_t privDerLen);

/* Test-only: keygen's d = 65537^(-1) mod lambda (t: nLimbs + 1 limbs of scratch). */
void _SSFRSAInvE65537Test(SSFBN_t *dOut, const SSFBN_t *lambda, SSFBN_t *t, uint16_t nLimbs);

/* Test-only: keygen's e coprime check for e = 65537; true if x is not a multiple of 65537. */
bool _SSFRSAECoprime65537Test(const SSFBN_t *x);

/* Test-only: keygen's derive stage (d, dp, dq from p, q); false if e is not coprime to both. */
bool _SSFRSAKeyGenDeriveTest(uint16_t nLimbs, const SSFBN_t *p, const SSFBN_t *q, SSFBN_t *dOut,
                             SSFBN_t *dpOut, SSFBN_t *dqOut);
#endif /* SSF_RSA_CONFIG_ENABLE_KEYGEN */
#endif /* SSF_CONFIG_RSA_UNIT_TEST */

#ifdef __cplusplus
}
#endif

#endif /* SSF_RSA_H_INCLUDE */

