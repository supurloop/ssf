/* --------------------------------------------------------------------------------------------- */
/* Small System Framework                                                                        */
/*                                                                                               */
/* ssfpkey.h                                                                                     */
/* Provides private key decoding: PKCS#8, SEC 1 and PKCS#1, in DER or PEM.                       */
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
#ifndef SSF_PKEY_H_INCLUDE
#define SSF_PKEY_H_INCLUDE

#ifdef __cplusplus
extern "C" {
#endif

#include <stdint.h>
#include <stdbool.h>
#include "ssfport.h"

/* --------------------------------------------------------------------------------------------- */
/* Defines                                                                                       */
/* --------------------------------------------------------------------------------------------- */
#define SSF_PKEY_MAX_PRIV_SIZE (48u) /* P-384 scalar; P-256 is 32, an Ed25519 seed 32 */
#define SSF_PKEY_MAX_PUB_SIZE (97u) /* P-384 uncompressed point; P-256 is 65, Ed25519 32 */
#define SSF_PKEY_MLDSA_TR_SIZE (64u) /* ML-DSA: tr, the SHAKE256 hash of the public key */
#define SSF_PKEY_EC_DER_MAX_SIZE (185u) /* Any EC or Ed25519 key, any format (P-384 PKCS#8) */
#define SSF_PKEY_EC_PEM_MAX_SIZE (307u) /* Its PEM, NUL included                          */

typedef enum
{
    SSF_PKEY_TYPE_MIN = -1,
    SSF_PKEY_TYPE_NONE, /* No key: a zeroed, wiped or failed-decode SSFPKey_t */
    SSF_PKEY_TYPE_RSA, /* rsaDer: PKCS#1 RSAPrivateKey for SSFRSASign*() */
    SSF_PKEY_TYPE_P256, /* priv: 32-byte scalar; pub: 65-byte uncompressed point */
    SSF_PKEY_TYPE_P384, /* priv: 48-byte scalar; pub: 97-byte uncompressed point */
    SSF_PKEY_TYPE_ED25519, /* priv: 32-byte seed; pub: 32-byte public key */
    SSF_PKEY_TYPE_MLDSA44, /* ML-DSA (FIPS 204), built with signing: priv: the 32-byte seed, */
    SSF_PKEY_TYPE_MLDSA65, /* or mldsaSk: the expanded key in caller memory (privLen 0); */
    SSF_PKEY_TYPE_MLDSA87, /* pub: tr, the 64-byte SHAKE256 hash of the public key */
    SSF_PKEY_TYPE_MAX,
} SSFPKeyType_t;

/* Encodings SSFPKeyEncodeDER() / SSFPKeyEncodePEM() write. */
typedef enum
{
    SSF_PKEY_FORMAT_MIN = -1,
    SSF_PKEY_FORMAT_PKCS8, /* PrivateKeyInfo v1, "PRIVATE KEY": RSA, P-256, P-384, Ed25519 */
    SSF_PKEY_FORMAT_SEC1, /* ECPrivateKey, "EC PRIVATE KEY": P-256, P-384 */
    SSF_PKEY_FORMAT_PKCS1, /* RSAPrivateKey, "RSA PRIVATE KEY": RSA */
    SSF_PKEY_FORMAT_MAX,
} SSFPKeyFormat_t;

/* A decoded private key in the form the SSF signing functions take. */
typedef struct
{
    SSFPKeyType_t type;
    const uint8_t *rsaDer;
    size_t rsaDerLen;
    const uint8_t *mldsaSk;
    size_t mldsaSkLen;
    uint8_t priv[SSF_PKEY_MAX_PRIV_SIZE];
    size_t privLen;
    uint8_t pub[SSF_PKEY_MAX_PUB_SIZE];
    size_t pubLen;
} SSFPKey_t;

/* --------------------------------------------------------------------------------------------- */
/* External Interface                                                                            */
/* --------------------------------------------------------------------------------------------- */

/* Decodes and validates an unencrypted PKCS#8, SEC 1 or PKCS#1 DER private key. An RSA key   */
/* and an ML-DSA expanded key (RFC 9881 6, expandedKey form) stay in der, which must outlive   */
/* the key.                                                                                    */
bool SSFPKeyDecodeDER(const uint8_t *der, size_t derLen, SSFPKey_t *keyOut);

/* Decodes the one private key block of a PEM buffer into derBuf, then as SSFPKeyDecodeDER(). */
bool SSFPKeyDecodePEM(const char *pem, size_t pemLen, uint8_t *derBuf, size_t derBufSize,
                      SSFPKey_t *keyOut);

/* Builds a P-256 / P-384 key from its raw big-endian scalar; derives and sets pub. */
bool SSFPKeyFromECPriv(SSFPKeyType_t type, const uint8_t *priv, size_t privLen,
                       SSFPKey_t *keyOut);

/* Builds an ML-DSA key from its 32-byte seed (copied) or its expanded key (checked and kept */
/* by pointer: the caller's memory must outlive the key); false for a set or signing not built. */
bool SSFPKeyFromMLDSA(SSFPKeyType_t type, const uint8_t *key, size_t keyLen,
                      SSFPKey_t *keyOut);

/* Zeroes the whole key structure. */
void SSFPKeyWipe(SSFPKey_t *key);

/* Encodes key as DER in format, as OpenSSL writes it; derOutOpt NULL only measures. */
bool SSFPKeyEncodeDER(const SSFPKey_t *key, SSFPKeyFormat_t format, uint8_t *derOutOpt,
                      size_t derSize, size_t *derLenOut);

/* Encodes key as one PEM block with a NUL, using derBufOpt as DER scratch (wiped);           */
/* pemOutOpt NULL only measures, and derBufOpt may then be NULL.                               */
bool SSFPKeyEncodePEM(const SSFPKey_t *key, SSFPKeyFormat_t format, uint8_t *derBufOpt,
                      size_t derBufSize, char *pemOutOpt, size_t pemSize, size_t *pemLenOut);

/* --------------------------------------------------------------------------------------------- */
/* Unit test                                                                                     */
/* --------------------------------------------------------------------------------------------- */
#if SSF_CONFIG_PKEY_UNIT_TEST == 1
void SSFPKeyUnitTest(void);
#endif /* SSF_CONFIG_PKEY_UNIT_TEST */

#ifdef __cplusplus
}
#endif

#endif /* SSF_PKEY_H_INCLUDE */
