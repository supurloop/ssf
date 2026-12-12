/* --------------------------------------------------------------------------------------------- */
/* Small System Framework                                                                        */
/*                                                                                               */
/* ssfchacha20poly1305.c                                                                         */
/* Provides ChaCha20-Poly1305 AEAD implementation (RFC 7539).                                    */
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
#include <stdint.h>
#include <string.h>
#include "ssfport.h"
#include "ssfassert.h"
#include "ssfchacha20.h"
#include "ssfpoly1305.h"
#include "ssfchacha20poly1305.h"
#include "ssfcrypt.h"
#include "ssfusexport.h"

/* --------------------------------------------------------------------------------------------- */
/* Streams auth || pad16 || ct || pad16 || le64(authLen) || le64(ctLen) into Poly1305.           */
/* --------------------------------------------------------------------------------------------- */
static void _SSFChaCha20Poly1305ComputeTag(const uint8_t *auth, size_t authLen, const uint8_t *ct,
                                           size_t ctLen, const uint8_t *otk, uint8_t *tagOut,
                                           size_t tagSize)
{
    static const uint8_t pad16[15] = { 0 };
    SSFPoly1305Context_t ctx = {0};
    uint8_t lengths[16];

    SSF_REQUIRE((auth != NULL) || (authLen == 0u));
    SSF_REQUIRE((ct != NULL) || (ctLen == 0u));
    SSF_REQUIRE(otk != NULL);
    SSF_REQUIRE(tagOut != NULL);
    SSF_REQUIRE(tagSize >= SSF_POLY1305_TAG_SIZE);

    SSFPoly1305Begin(&ctx, otk, SSF_POLY1305_KEY_SIZE);

    /* AAD + zero pad to 16-byte boundary. */
    if (authLen > 0u) SSFPoly1305Update(&ctx, auth, authLen);
    SSFPoly1305Update(&ctx, pad16, (16u - (authLen & 15u)) & 15u);

    /* Ciphertext + zero pad to 16-byte boundary. */
    if (ctLen > 0u) SSFPoly1305Update(&ctx, ct, ctLen);
    SSFPoly1305Update(&ctx, pad16, (16u - (ctLen & 15u)) & 15u);

    /* le64(authLen) || le64(ctLen). */
    SSF_PUTU64LE(&lengths[0], (uint64_t)authLen);
    SSF_PUTU64LE(&lengths[8], (uint64_t)ctLen);
    SSFPoly1305Update(&ctx, lengths, sizeof(lengths));

    SSFPoly1305End(&ctx, tagOut, tagSize);
}

/* --------------------------------------------------------------------------------------------- */
/* Performs ChaCha20-Poly1305 AEAD encryption (RFC 7539 Section 2.8).                            */
/* --------------------------------------------------------------------------------------------- */
void SSFChaCha20Poly1305Encrypt(const uint8_t *pt, size_t ptLen, const uint8_t *iv, size_t ivLen,
                                const uint8_t *auth, size_t authLen, const uint8_t *key,
                                size_t keyLen, uint8_t *tagOut, size_t tagSize, uint8_t *ctOut,
                                size_t ctSize)
{
    uint8_t otk[SSF_POLY1305_KEY_SIZE];
    uint8_t zeros[SSF_POLY1305_KEY_SIZE];

    SSF_REQUIRE(iv != NULL);
    SSF_REQUIRE(key != NULL);
    SSF_REQUIRE(tagOut != NULL);
    SSF_REQUIRE(keyLen == SSF_CCP_KEY_SIZE);
    SSF_REQUIRE(ivLen == SSF_CCP_NONCE_SIZE);
    SSF_REQUIRE(tagSize >= SSF_CCP_TAG_SIZE);
    SSF_REQUIRE(ptLen <= ctSize);
    SSF_REQUIRE(ptLen < ((uint32_t)512u * 1024u * 1024u));
    SSF_REQUIRE((auth != NULL) || (authLen == 0u));
    SSF_REQUIRE((pt != NULL) || (ptLen == 0u));
    SSF_REQUIRE((ctOut != NULL) || (ptLen == 0u));

    /* Generate Poly1305 one-time key using counter=0 */
    memset(zeros, 0, sizeof(zeros));
    SSFChaCha20Encrypt(zeros, sizeof(zeros), key, keyLen, iv, ivLen, 0, otk, sizeof(otk));

    /* Is there plaintext to encrypt? */
    if (ptLen > 0)
    {
        /* Yes, encrypt it using counter=1 */
        SSFChaCha20Encrypt(pt, ptLen, key, keyLen, iv, ivLen, 1, ctOut, ctSize);
    }

    /* Compute Poly1305 tag over auth || pad || ct || pad || lengths */
    _SSFChaCha20Poly1305ComputeTag(auth, authLen, ctOut, ptLen, otk, tagOut, SSF_CCP_TAG_SIZE);

    /* Zeroize one-time key */
    SSFCryptSecureZero(otk, sizeof(otk));
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if ChaCha20-Poly1305 AEAD decryption/authentication successful else false.       */
/* --------------------------------------------------------------------------------------------- */
bool SSFChaCha20Poly1305Decrypt(const uint8_t *ct, size_t ctLen, const uint8_t *iv, size_t ivLen,
                                const uint8_t *auth, size_t authLen, const uint8_t *key,
                                size_t keyLen, const uint8_t *tag, size_t tagLen, uint8_t *ptOut,
                                size_t ptSize)
{
    uint8_t otk[SSF_POLY1305_KEY_SIZE];
    uint8_t zeros[SSF_POLY1305_KEY_SIZE];
    uint8_t computedTag[SSF_CCP_TAG_SIZE];

    SSF_REQUIRE(iv != NULL);
    SSF_REQUIRE(key != NULL);
    SSF_REQUIRE(tag != NULL);
    SSF_REQUIRE(keyLen == SSF_CCP_KEY_SIZE);
    SSF_REQUIRE(ivLen == SSF_CCP_NONCE_SIZE);
    SSF_REQUIRE(tagLen == SSF_CCP_TAG_SIZE);
    SSF_REQUIRE(ctLen <= ptSize);
    SSF_REQUIRE((auth != NULL) || (authLen == 0u));
    SSF_REQUIRE((ct != NULL) || (ctLen == 0u));
    SSF_REQUIRE((ptOut != NULL) || (ctLen == 0u));

    /* Is ctLen, which may come from the wire, at or above the 512 MiB cap? */
    if (ctLen >= ((uint32_t)512u * 1024u * 1024u))
    {
        /* Yes, refuse it without reading ct or writing ptOut */
        return false;
    }

    /* Generate Poly1305 one-time key using counter=0 */
    memset(zeros, 0, sizeof(zeros));
    SSFChaCha20Encrypt(zeros, sizeof(zeros), key, keyLen, iv, ivLen, 0, otk, sizeof(otk));

    /* Compute expected tag BEFORE decrypting */
    _SSFChaCha20Poly1305ComputeTag(auth, authLen, ct, ctLen, otk, computedTag, sizeof(computedTag));

    /* Zeroize one-time key */
    SSFCryptSecureZero(otk, sizeof(otk));

    /* Do the tags differ (constant-time compare, so no differing byte position leaks)? */
    if (SSFCryptCTMemEq(computedTag, tag, SSF_CCP_TAG_SIZE) == false)
    {
        /* Yes, scrub computedTag: it holds the correct tag a forger wants to recover */
        SSFCryptSecureZero(computedTag, sizeof(computedTag));
        /* Zero ptOut as GCM, CCM and SIV do, so every AEAD fails the same way */
        if (ctLen > 0u) memset(ptOut, 0, ctLen);
        return false;
    }

    /* No, is there ciphertext to decrypt? */
    if (ctLen > 0)
    {
        /* Yes, decrypt it using counter=1 */
        SSFChaCha20Encrypt(ct, ctLen, key, keyLen, iv, ivLen, 1, ptOut, ptSize);
    }

    /* Scrub computedTag for symmetry with the failure path. */
    SSFCryptSecureZero(computedTag, sizeof(computedTag));
    return true;
}

