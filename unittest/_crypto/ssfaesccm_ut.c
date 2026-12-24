/* --------------------------------------------------------------------------------------------- */
/* Small System Framework                                                                        */
/*                                                                                               */
/* ssfaesccm_ut.c                                                                                */
/* Provides unit tests for the ssfaesccm AES-CCM module.                                         */
/* Test vectors from RFC 3610 and NIST SP 800-38C.                                               */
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
#include "ssfassert.h"
#include "ssfaesccm.h"

/* Cross-validate against OpenSSL when libcrypto is linked, else SP 800-38C KATs cover it. */
#if (SSF_CONFIG_HAVE_OPENSSL == 1) && (SSF_CONFIG_AESCCM_UNIT_TEST == 1)
#define SSF_AESCCM_OSSL_VERIFY 1
#else
#define SSF_AESCCM_OSSL_VERIFY 0
#endif

#if SSF_AESCCM_OSSL_VERIFY == 1
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <string.h>
#endif

#if SSF_CONFIG_AESCCM_UNIT_TEST == 1

#define RFC_KAT_AESCCM
#include "rfc_kat.h"

#if SSF_AESCCM_OSSL_VERIFY == 1

/* --------------------------------------------------------------------------------------------- */
/* OpenSSL cross-check helpers.                                                                  */
/* --------------------------------------------------------------------------------------------- */

/* Map keyLen to the OpenSSL AES-CCM EVP_CIPHER. */
static const EVP_CIPHER *_OSSLAESCCMCipher(size_t keyLen)
{
    switch (keyLen)
    {
        case 16u: return EVP_aes_128_ccm();
        case 24u: return EVP_aes_192_ccm();
        case 32u: return EVP_aes_256_ccm();
        default: SSF_ASSERT(0); return NULL;
    }
}

/* Compute AES-CCM via OpenSSL EVP (pt length announced before AAD); outputs ct and tag. */
static void _OSSLAESCCMEncrypt(const uint8_t *pt, size_t ptLen,
                               const uint8_t *nonce, size_t nonceLen,
                               const uint8_t *aad, size_t aadLen,
                               const uint8_t *key, size_t keyLen,
                               uint8_t *tag, size_t tagLen,
                               uint8_t *ct)
{
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    int outL = 0;
    int outL2 = 0;

    uint8_t dummy = 0u;
    const uint8_t *ptIn = (ptLen > 0u) ? pt : &dummy;
    uint8_t *ctOut = (ptLen > 0u) ? ct : &dummy;

    SSF_ASSERT(ctx != NULL);
    SSF_ASSERT(EVP_EncryptInit_ex(ctx, _OSSLAESCCMCipher(keyLen), NULL, NULL, NULL) == 1);
    SSF_ASSERT(EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_IVLEN, (int)nonceLen, NULL) == 1);
    SSF_ASSERT(EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_TAG, (int)tagLen, NULL) == 1);
    SSF_ASSERT(EVP_EncryptInit_ex(ctx, NULL, NULL, key, nonce) == 1);
    /* Announce the total pt length up-front so B0 encodes it; the data-feed update relies on it. */
    SSF_ASSERT(EVP_EncryptUpdate(ctx, NULL, &outL, NULL, (int)ptLen) == 1);
    if (aadLen > 0u)
    {
        SSF_ASSERT(EVP_EncryptUpdate(ctx, NULL, &outL, aad, (int)aadLen) == 1);
    }
    /* Always feed data, even at ptLen 0, to finalize the tag; a dummy avoids a NULL AAD update. */
    SSF_ASSERT(EVP_EncryptUpdate(ctx, ctOut, &outL, ptIn, (int)ptLen) == 1);
    SSF_ASSERT((size_t)outL == ptLen);
    SSF_ASSERT(EVP_EncryptFinal_ex(ctx, ctOut + outL, &outL2) == 1);
    SSF_ASSERT(outL2 == 0);
    SSF_ASSERT(EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_GET_TAG, (int)tagLen, tag) == 1);
    EVP_CIPHER_CTX_free(ctx);
}

/* Decrypt + verify via OpenSSL; true iff the tag verified (checked in DecryptUpdate). */
static bool _OSSLAESCCMDecrypt(const uint8_t *ct, size_t ctLen,
                               const uint8_t *nonce, size_t nonceLen,
                               const uint8_t *aad, size_t aadLen,
                               const uint8_t *key, size_t keyLen,
                               const uint8_t *tag, size_t tagLen,
                               uint8_t *pt)
{
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    int outL = 0;
    int rc = 0;
    bool ok;

    uint8_t dummy = 0u;
    const uint8_t *ctIn = (ctLen > 0u) ? ct : &dummy;
    uint8_t *ptOut = (ctLen > 0u) ? pt : &dummy;

    SSF_ASSERT(ctx != NULL);
    SSF_ASSERT(EVP_DecryptInit_ex(ctx, _OSSLAESCCMCipher(keyLen), NULL, NULL, NULL) == 1);
    SSF_ASSERT(EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_IVLEN, (int)nonceLen, NULL) == 1);
    SSF_ASSERT(EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_TAG, (int)tagLen, (void *)tag) == 1);
    SSF_ASSERT(EVP_DecryptInit_ex(ctx, NULL, NULL, key, nonce) == 1);
    /* Mirror the encrypt path: always announce length, conditional AAD, always feed data. */
    SSF_ASSERT(EVP_DecryptUpdate(ctx, NULL, &outL, NULL, (int)ctLen) == 1);
    if (aadLen > 0u)
    {
        SSF_ASSERT(EVP_DecryptUpdate(ctx, NULL, &outL, aad, (int)aadLen) == 1);
    }
    /* CCM verifies the tag inside DecryptUpdate, so its return value is the auth result. */
    rc = EVP_DecryptUpdate(ctx, ptOut, &outL, ctIn, (int)ctLen);
    ok = (rc == 1);
    EVP_CIPHER_CTX_free(ctx);
    return ok;
}

/* --------------------------------------------------------------------------------------------- */
/* Random fuzz over key/nonce/tag/pt/AAD sizes: SSF vs OpenSSL, cross-decrypt, tamper. */
/* --------------------------------------------------------------------------------------------- */
static void _VerifyAESCCMAgainstOpenSSLRandom(void)
{
    static const size_t keyLens[]   = {16u, 24u, 32u};
    static const size_t nonceLens[] = {7u, 8u, 11u, 12u, 13u};
    static const size_t tagLens[]   = {4u, 6u, 8u, 10u, 12u, 14u, 16u};
    static const size_t ptLens[]    = {0u, 1u, 15u, 16u, 17u, 31u, 32u, 33u, 64u, 100u, 256u};
    static const size_t aadLens[]   = {0u, 1u, 15u, 16u, 17u, 64u, 100u};
    uint8_t key[32];
    uint8_t nonce[13];
    uint8_t aad[100];
    uint8_t pt[256];
    uint8_t ctSSF[256];
    uint8_t ctOSSL[256];
    uint8_t tagSSF[16];
    uint8_t tagOSSL[16];
    uint8_t back[256];
    size_t kIdx;
    size_t nIdx;
    size_t tIdx;
    size_t pIdx;
    size_t aIdx;

    for (kIdx = 0; kIdx < (sizeof(keyLens) / sizeof(keyLens[0])); kIdx++)
    {
        for (nIdx = 0; nIdx < (sizeof(nonceLens) / sizeof(nonceLens[0])); nIdx++)
        {
            for (tIdx = 0; tIdx < (sizeof(tagLens) / sizeof(tagLens[0])); tIdx++)
            {
                for (pIdx = 0; pIdx < (sizeof(ptLens) / sizeof(ptLens[0])); pIdx++)
                {
                    for (aIdx = 0; aIdx < (sizeof(aadLens) / sizeof(aadLens[0])); aIdx++)
                    {
                        size_t keyLen   = keyLens[kIdx];
                        size_t nonceLen = nonceLens[nIdx];
                        size_t tagLen   = tagLens[tIdx];
                        size_t ptLen    = ptLens[pIdx];
                        size_t aadLen   = aadLens[aIdx];

                        SSF_ASSERT(RAND_bytes(key, (int)keyLen) == 1);
                        SSF_ASSERT(RAND_bytes(nonce, (int)nonceLen) == 1);
                        if (aadLen > 0u) SSF_ASSERT(RAND_bytes(aad, (int)aadLen) == 1);
                        if (ptLen > 0u)  SSF_ASSERT(RAND_bytes(pt, (int)ptLen) == 1);

                        /* Encrypt: SSF and OpenSSL must produce identical ciphertext + tag. */
                        SSFAESCCMEncrypt(ptLen ? pt : NULL, ptLen, nonce, nonceLen,
                                         aadLen ? aad : NULL, aadLen, key, keyLen,
                                         tagSSF, tagLen, ctSSF, ptLen);
                        _OSSLAESCCMEncrypt(ptLen ? pt : NULL, ptLen, nonce, nonceLen,
                                           aadLen ? aad : NULL, aadLen, key, keyLen,
                                           tagOSSL, tagLen, ctOSSL);
                        if (ptLen > 0u) SSF_ASSERT(memcmp(ctSSF, ctOSSL, ptLen) == 0);
                        SSF_ASSERT(memcmp(tagSSF, tagOSSL, tagLen) == 0);

                        /* SSF decrypts OpenSSL's ciphertext successfully. */
                        SSF_ASSERT(SSFAESCCMDecrypt(ctOSSL, ptLen, nonce, nonceLen,
                                                    aadLen ? aad : NULL, aadLen, key, keyLen,
                                                    tagOSSL, tagLen, back, ptLen) == true);
                        if (ptLen > 0u) SSF_ASSERT(memcmp(back, pt, ptLen) == 0);

                        /* OpenSSL decrypts SSF's ciphertext successfully. */
                        memset(back, 0, sizeof(back));
                        SSF_ASSERT(_OSSLAESCCMDecrypt(ctSSF, ptLen, nonce, nonceLen,
                                                      aadLen ? aad : NULL, aadLen, key, keyLen,
                                                      tagSSF, tagLen, back) == true);
                        if (ptLen > 0u) SSF_ASSERT(memcmp(back, pt, ptLen) == 0);

                        /* Tamper ct: both must reject. (Skip when ptLen == 0.) */
                        if (ptLen > 0u)
                        {
                            ctSSF[0] ^= 0x01u;
                            SSF_ASSERT(SSFAESCCMDecrypt(ctSSF, ptLen, nonce, nonceLen,
                                                        aadLen ? aad : NULL, aadLen, key, keyLen,
                                                        tagSSF, tagLen, back, ptLen) == false);
                            SSF_ASSERT(_OSSLAESCCMDecrypt(ctSSF, ptLen, nonce, nonceLen,
                                                          aadLen ? aad : NULL, aadLen, key, keyLen,
                                                          tagSSF, tagLen, back) == false);
                            ctSSF[0] ^= 0x01u;
                        }

                        /* Tamper aad: both must reject. (Skip when aadLen == 0.) */
                        if (aadLen > 0u)
                        {
                            aad[0] ^= 0x01u;
                            SSF_ASSERT(SSFAESCCMDecrypt(ctSSF, ptLen, nonce, nonceLen,
                                                        aad, aadLen, key, keyLen,
                                                        tagSSF, tagLen, back, ptLen) == false);
                            SSF_ASSERT(_OSSLAESCCMDecrypt(ctSSF, ptLen, nonce, nonceLen,
                                                          aad, aadLen, key, keyLen,
                                                          tagSSF, tagLen, back) == false);
                            aad[0] ^= 0x01u;
                        }

                        /* Tamper tag: both must reject. */
                        tagSSF[0] ^= 0x01u;
                        SSF_ASSERT(SSFAESCCMDecrypt(ctSSF, ptLen, nonce, nonceLen,
                                                    aadLen ? aad : NULL, aadLen, key, keyLen,
                                                    tagSSF, tagLen, back, ptLen) == false);
                        SSF_ASSERT(_OSSLAESCCMDecrypt(ctSSF, ptLen, nonce, nonceLen,
                                                      aadLen ? aad : NULL, aadLen, key, keyLen,
                                                      tagSSF, tagLen, back) == false);
                        tagSSF[0] ^= 0x01u;
                    }
                }
            }
        }
    }
}
#endif /* SSF_AESCCM_OSSL_VERIFY */

/* --------------------------------------------------------------------------------------------- */
/* AUDIT CCM-3: scrub-hook callback; counts calls and any buffer that is not all zero. */
/* --------------------------------------------------------------------------------------------- */
static uint32_t _scrubCalls;
static uint32_t _scrubDirty;
static void _ScrubCheck(const void *buf, size_t len)
{
    const uint8_t *b = (const uint8_t *)buf;
    size_t i;

    SSF_ASSERT(buf != NULL);
    _scrubCalls++;
    for (i = 0; i < len; i++)
    {
        if (b[i] != 0u)
        {
            _scrubDirty++;
            break;
        }
    }
}

/* --------------------------------------------------------------------------------------------- */
/* The 24 packet vectors of RFC 3610 Section 8.                                                  */
/* --------------------------------------------------------------------------------------------- */
static void _UTRFCKats(void)
{
    uint8_t ct[32];
    uint8_t pt[32];
    uint8_t tag[16];
    uint32_t i;

    for (i = 0; i < (sizeof(_rfcKatAESCCM) / sizeof(_rfcKatAESCCM[0])); i++)
    {
        const RFCKatAESCCM_t *t = &_rfcKatAESCCM[i];
        const uint8_t *key = (const uint8_t *)t->key;
        const uint8_t *nonce = (const uint8_t *)t->nonce;
        const uint8_t *aad = (const uint8_t *)t->aad;
        size_t tagLen = (size_t)t->outLen - t->ptLen;

        SSF_ASSERT((t->ptLen <= sizeof(ct)) && (tagLen <= sizeof(tag)));
        SSFAESCCMEncrypt((const uint8_t *)t->pt, t->ptLen, nonce, t->nonceLen, aad, t->aadLen, key,
                         t->keyLen, tag, tagLen, ct, t->ptLen);
        SSF_ASSERT(memcmp(ct, t->out, t->ptLen) == 0);
        SSF_ASSERT(memcmp(tag, &t->out[t->ptLen], tagLen) == 0);
        SSF_ASSERT(SSFAESCCMDecrypt(ct, t->ptLen, nonce, t->nonceLen, aad, t->aadLen, key,
                                    t->keyLen, tag, tagLen, pt, t->ptLen));
        SSF_ASSERT(memcmp(pt, t->pt, t->ptLen) == 0);
        tag[0] ^= 1u;
        SSF_ASSERT(!SSFAESCCMDecrypt(ct, t->ptLen, nonce, t->nonceLen, aad, t->aadLen, key,
                                     t->keyLen, tag, tagLen, pt, t->ptLen));
    }
}

void SSFAESCCMUnitTest(void)
{
    _UTRFCKats();

    /* (Hardening) L = 2: a 65536-byte payload overflows: Encrypt asserts, Decrypt returns false */
    {
        static uint8_t big[65536];
        static uint8_t out[65536];
        static const uint8_t key[16] = { 0 };
        static const uint8_t nonce13[13] = { 0 };
        uint8_t tag[16] = { 0 };

        /* Encrypt at exactly the 2^16 boundary must trip the length-field guard. */
        SSF_ASSERT_TEST(SSFAESCCMEncrypt(big, sizeof(big), nonce13, sizeof(nonce13),
                                         NULL, 0u, key, sizeof(key), tag, sizeof(tag),
                                         out, sizeof(out)));

        /* One byte below the boundary is a valid length and must NOT assert. */
        SSFAESCCMEncrypt(big, sizeof(big) - 1u, nonce13, sizeof(nonce13), NULL, 0u,
                         key, sizeof(key), tag, sizeof(tag), out, sizeof(out) - 1u);

        /* Decrypt: an over-long ciphertext is necessarily forged -> reject with false, no halt. */
        SSF_ASSERT(SSFAESCCMDecrypt(big, sizeof(big), nonce13, sizeof(nonce13),
                                    NULL, 0u, key, sizeof(key), tag, sizeof(tag),
                                    out, sizeof(out)) == false);
    }

    /* aadLen >= 0xFF00 needs the unsupported long length form: Encrypt traps, Decrypt (a */
    /* length a receiver may take from the wire, SYM-06) returns false and writes nothing.   */
    {
        static uint8_t aadBig[0xFF00];
        static const uint8_t key[16] = { 0 };
        static const uint8_t nonce[12] = { 0 };
        uint8_t pt[4] = { 0 };
        uint8_t ct[4];
        uint8_t tag[16] = { 0 };

        /* Encrypt with aadLen == 0xFF00 must assert. */
        SSF_ASSERT_TEST(SSFAESCCMEncrypt(pt, sizeof(pt), nonce, sizeof(nonce),
                                         aadBig, sizeof(aadBig), key, sizeof(key),
                                         tag, sizeof(tag), ct, sizeof(ct)));

        /* aadLen one below the boundary is valid and must NOT assert. */
        SSFAESCCMEncrypt(pt, sizeof(pt), nonce, sizeof(nonce), aadBig, sizeof(aadBig) - 1u,
                         key, sizeof(key), tag, sizeof(tag), ct, sizeof(ct));

        /* Decrypt refuses the oversized AAD without trapping. */
        memset(pt, 0xEEu, sizeof(pt));
        SSF_ASSERT(SSFAESCCMDecrypt(ct, sizeof(ct), nonce, sizeof(nonce),
                                    aadBig, sizeof(aadBig), key, sizeof(key),
                                    tag, sizeof(tag), pt, sizeof(pt)) == false);
        SSF_ASSERT(pt[0] == 0xEEu);
    }

    /* ---- NIST SP 800-38C Example 1: AES-128, Nonce=7, Tag=4 ---- */
    {
        static const uint8_t key[] = {
            0x40u, 0x41u, 0x42u, 0x43u, 0x44u, 0x45u, 0x46u, 0x47u,
            0x48u, 0x49u, 0x4Au, 0x4Bu, 0x4Cu, 0x4Du, 0x4Eu, 0x4Fu
        };
        static const uint8_t nonce[] = { 0x10u, 0x11u, 0x12u, 0x13u, 0x14u, 0x15u, 0x16u };
        static const uint8_t aad[] = { 0x00u, 0x01u, 0x02u, 0x03u, 0x04u, 0x05u, 0x06u, 0x07u };
        static const uint8_t pt[] = { 0x20u, 0x21u, 0x22u, 0x23u };
        static const uint8_t expectedCt[] = { 0x71u, 0x62u, 0x01u, 0x5Bu };
        static const uint8_t expectedTag[] = { 0x4Du, 0xACu, 0x25u, 0x5Du };
        uint8_t ct[4];
        uint8_t tag[4];
        uint8_t dec[4];

        SSFAESCCMEncrypt(pt, sizeof(pt), nonce, sizeof(nonce), aad, sizeof(aad),
                         key, sizeof(key), tag, sizeof(tag), ct, sizeof(ct));
        SSF_ASSERT(memcmp(ct, expectedCt, sizeof(expectedCt)) == 0);
        SSF_ASSERT(memcmp(tag, expectedTag, sizeof(expectedTag)) == 0);

        SSF_ASSERT(SSFAESCCMDecrypt(ct, sizeof(ct), nonce, sizeof(nonce), aad, sizeof(aad),
                   key, sizeof(key), tag, sizeof(tag), dec, sizeof(dec)) == true);
        SSF_ASSERT(memcmp(dec, pt, sizeof(pt)) == 0);
    }

    /* ---- NIST SP 800-38C Example 2: AES-128, Nonce=8, Tag=6 ---- */
    {
        static const uint8_t key[] = {
            0x40u, 0x41u, 0x42u, 0x43u, 0x44u, 0x45u, 0x46u, 0x47u,
            0x48u, 0x49u, 0x4Au, 0x4Bu, 0x4Cu, 0x4Du, 0x4Eu, 0x4Fu
        };
        static const uint8_t nonce[] = {
            0x10u, 0x11u, 0x12u, 0x13u, 0x14u, 0x15u, 0x16u, 0x17u
        };
        static const uint8_t aad[] = {
            0x00u, 0x01u, 0x02u, 0x03u, 0x04u, 0x05u, 0x06u, 0x07u,
            0x08u, 0x09u, 0x0Au, 0x0Bu, 0x0Cu, 0x0Du, 0x0Eu, 0x0Fu
        };
        static const uint8_t pt[] = {
            0x20u, 0x21u, 0x22u, 0x23u, 0x24u, 0x25u, 0x26u, 0x27u,
            0x28u, 0x29u, 0x2Au, 0x2Bu, 0x2Cu, 0x2Du, 0x2Eu, 0x2Fu
        };
        static const uint8_t expectedCt[] = {
            0xD2u, 0xA1u, 0xF0u, 0xE0u, 0x51u, 0xEAu, 0x5Fu, 0x62u,
            0x08u, 0x1Au, 0x77u, 0x92u, 0x07u, 0x3Du, 0x59u, 0x3Du
        };
        static const uint8_t expectedTag[] = { 0x1Fu, 0xC6u, 0x4Fu, 0xBFu, 0xACu, 0xCDu };
        uint8_t ct[16];
        uint8_t tag[6];
        uint8_t dec[16];

        SSFAESCCMEncrypt(pt, sizeof(pt), nonce, sizeof(nonce), aad, sizeof(aad),
                         key, sizeof(key), tag, sizeof(tag), ct, sizeof(ct));
        SSF_ASSERT(memcmp(ct, expectedCt, sizeof(expectedCt)) == 0);
        SSF_ASSERT(memcmp(tag, expectedTag, sizeof(expectedTag)) == 0);

        SSF_ASSERT(SSFAESCCMDecrypt(ct, sizeof(ct), nonce, sizeof(nonce), aad, sizeof(aad),
                   key, sizeof(key), tag, sizeof(tag), dec, sizeof(dec)) == true);
        SSF_ASSERT(memcmp(dec, pt, sizeof(pt)) == 0);
    }

    /* ---- NIST SP 800-38C Example 3: AES-128, Nonce=12, Tag=8 ---- */
    {
        static const uint8_t key[] = {
            0x40u, 0x41u, 0x42u, 0x43u, 0x44u, 0x45u, 0x46u, 0x47u,
            0x48u, 0x49u, 0x4Au, 0x4Bu, 0x4Cu, 0x4Du, 0x4Eu, 0x4Fu
        };
        static const uint8_t nonce[] = {
            0x10u, 0x11u, 0x12u, 0x13u, 0x14u, 0x15u, 0x16u, 0x17u,
            0x18u, 0x19u, 0x1Au, 0x1Bu
        };
        static const uint8_t aad[] = {
            0x00u, 0x01u, 0x02u, 0x03u, 0x04u, 0x05u, 0x06u, 0x07u,
            0x08u, 0x09u, 0x0Au, 0x0Bu, 0x0Cu, 0x0Du, 0x0Eu, 0x0Fu,
            0x10u, 0x11u, 0x12u, 0x13u
        };
        static const uint8_t pt[] = {
            0x20u, 0x21u, 0x22u, 0x23u, 0x24u, 0x25u, 0x26u, 0x27u,
            0x28u, 0x29u, 0x2Au, 0x2Bu, 0x2Cu, 0x2Du, 0x2Eu, 0x2Fu,
            0x30u, 0x31u, 0x32u, 0x33u, 0x34u, 0x35u, 0x36u, 0x37u
        };
        static const uint8_t expectedCt[] = {
            0xE3u, 0xB2u, 0x01u, 0xA9u, 0xF5u, 0xB7u, 0x1Au, 0x7Au,
            0x9Bu, 0x1Cu, 0xEAu, 0xECu, 0xCDu, 0x97u, 0xE7u, 0x0Bu,
            0x61u, 0x76u, 0xAAu, 0xD9u, 0xA4u, 0x42u, 0x8Au, 0xA5u
        };
        static const uint8_t expectedTag[] = {
            0x48u, 0x43u, 0x92u, 0xFBu, 0xC1u, 0xB0u, 0x99u, 0x51u
        };
        uint8_t ct[24];
        uint8_t tag[8];
        uint8_t dec[24];

        SSFAESCCMEncrypt(pt, sizeof(pt), nonce, sizeof(nonce), aad, sizeof(aad),
                         key, sizeof(key), tag, sizeof(tag), ct, sizeof(ct));
        SSF_ASSERT(memcmp(ct, expectedCt, sizeof(expectedCt)) == 0);
        SSF_ASSERT(memcmp(tag, expectedTag, sizeof(expectedTag)) == 0);

        SSF_ASSERT(SSFAESCCMDecrypt(ct, sizeof(ct), nonce, sizeof(nonce), aad, sizeof(aad),
                   key, sizeof(key), tag, sizeof(tag), dec, sizeof(dec)) == true);
        SSF_ASSERT(memcmp(dec, pt, sizeof(pt)) == 0);
    }

    /* ---- Tag tamper detection ---- */
    {
        static const uint8_t key[] = {
            0x40u, 0x41u, 0x42u, 0x43u, 0x44u, 0x45u, 0x46u, 0x47u,
            0x48u, 0x49u, 0x4Au, 0x4Bu, 0x4Cu, 0x4Du, 0x4Eu, 0x4Fu
        };
        static const uint8_t nonce[] = { 0x10u, 0x11u, 0x12u, 0x13u, 0x14u, 0x15u, 0x16u };
        static const uint8_t aad[] = { 0x00u, 0x01u, 0x02u, 0x03u };
        static const uint8_t pt[] = { 0xAAu, 0xBBu, 0xCCu, 0xDDu };
        uint8_t ct[4];
        uint8_t tag[8];
        uint8_t dec[4];
        uint8_t badTag[8];

        SSFAESCCMEncrypt(pt, sizeof(pt), nonce, sizeof(nonce), aad, sizeof(aad),
                         key, sizeof(key), tag, sizeof(tag), ct, sizeof(ct));

        /* Tamper with the tag */
        memcpy(badTag, tag, sizeof(tag));
        badTag[0] ^= 0x01u;
        SSF_ASSERT(SSFAESCCMDecrypt(ct, sizeof(ct), nonce, sizeof(nonce), aad, sizeof(aad),
                   key, sizeof(key), badTag, sizeof(badTag), dec, sizeof(dec)) == false);
        /* Plaintext should be zeroed on failure */
        SSF_ASSERT(dec[0] == 0 && dec[1] == 0 && dec[2] == 0 && dec[3] == 0);
    }

    /* ---- Ciphertext tamper detection ---- */
    {
        static const uint8_t key[] = {
            0x40u, 0x41u, 0x42u, 0x43u, 0x44u, 0x45u, 0x46u, 0x47u,
            0x48u, 0x49u, 0x4Au, 0x4Bu, 0x4Cu, 0x4Du, 0x4Eu, 0x4Fu
        };
        static const uint8_t nonce[] = { 0x10u, 0x11u, 0x12u, 0x13u, 0x14u, 0x15u, 0x16u };
        static const uint8_t pt[] = { 0x11u, 0x22u, 0x33u, 0x44u };
        uint8_t ct[4];
        uint8_t tag[8];
        uint8_t dec[4];

        SSFAESCCMEncrypt(pt, sizeof(pt), nonce, sizeof(nonce), NULL, 0,
                         key, sizeof(key), tag, sizeof(tag), ct, sizeof(ct));

        /* Tamper with ciphertext */
        ct[0] ^= 0xFFu;
        memset(dec, 0xEEu, sizeof(dec));
        SSF_ASSERT(SSFAESCCMDecrypt(ct, sizeof(ct), nonce, sizeof(nonce), NULL, 0,
                   key, sizeof(key), tag, sizeof(tag), dec, sizeof(dec)) == false);
        /* Plaintext should be zeroed on failure */
        SSF_ASSERT(dec[0] == 0 && dec[1] == 0 && dec[2] == 0 && dec[3] == 0);
    }

    /* ---- No AAD (plaintext only) ---- */
    {
        static const uint8_t key[16] = { 0 };
        static const uint8_t nonce[12] = { 0 };
        static const uint8_t pt[] = { 0x01u, 0x02u, 0x03u, 0x04u };
        uint8_t ct[4];
        uint8_t tag[16];
        uint8_t dec[4];

        SSFAESCCMEncrypt(pt, sizeof(pt), nonce, sizeof(nonce), NULL, 0,
                         key, sizeof(key), tag, sizeof(tag), ct, sizeof(ct));
        SSF_ASSERT(SSFAESCCMDecrypt(ct, sizeof(ct), nonce, sizeof(nonce), NULL, 0,
                   key, sizeof(key), tag, sizeof(tag), dec, sizeof(dec)) == true);
        SSF_ASSERT(memcmp(dec, pt, sizeof(pt)) == 0);
    }

    /* ---- AAD only (no plaintext) ---- */
    {
        static const uint8_t key[16] = { 0 };
        static const uint8_t nonce[12] = { 0 };
        static const uint8_t aad[] = { 0xABu, 0xCDu };
        uint8_t tag[8];

        SSFAESCCMEncrypt(NULL, 0, nonce, sizeof(nonce), aad, sizeof(aad),
                         key, sizeof(key), tag, sizeof(tag), NULL, 0);
        /* Verify the tag is non-zero */
        {
            uint32_t i;
            bool allZero = true;
            for (i = 0; i < sizeof(tag); i++) { if (tag[i] != 0) allZero = false; }
            SSF_ASSERT(allZero == false);
        }
        SSF_ASSERT(SSFAESCCMDecrypt(NULL, 0, nonce, sizeof(nonce), aad, sizeof(aad),
                   key, sizeof(key), tag, sizeof(tag), NULL, 0) == true);
    }

    /* AUDIT CCM-2: counter 2^32 + 0x0102 with L = 5 must not wrap: field reads 01 00 00 01 02 */
    {
        static const uint8_t nonce10[10] = {
            0x50u, 0x51u, 0x52u, 0x53u, 0x54u, 0x55u, 0x56u, 0x57u, 0x58u, 0x59u
        };
        static const uint8_t want[16] = {
            0x04u, /* flags = L - 1 */
            0x50u, 0x51u, 0x52u, 0x53u, 0x54u, 0x55u, 0x56u, 0x57u, 0x58u, 0x59u,
            0x01u, 0x00u, 0x00u, 0x01u, 0x02u /* counter, L = 5 bytes */
        };
        uint8_t a[16];

        _SSFAESCCMFormatCtrForTest(a, nonce10, sizeof(nonce10), ((uint64_t)1u << 32) + 0x0102u);
        SSF_ASSERT(memcmp(a, want, sizeof(want)) == 0);
    }

    /* AUDIT CCM-1: auth-only decrypt (pt NULL, ctLen 0) with a bad tag returns false, no memset */
    {
        static const uint8_t key[16] = {
            0x10u, 0x21u, 0x32u, 0x43u, 0x54u, 0x65u, 0x76u, 0x87u,
            0x98u, 0xA9u, 0xBAu, 0xCBu, 0xDCu, 0xEDu, 0xFEu, 0x0Fu
        };
        static const uint8_t nonce[13] = {
            0x01u, 0x02u, 0x03u, 0x04u, 0x05u, 0x06u, 0x07u,
            0x08u, 0x09u, 0x0Au, 0x0Bu, 0x0Cu, 0x0Du
        };
        static const uint8_t aad[20] = {
            0xA0u, 0xA1u, 0xA2u, 0xA3u, 0xA4u, 0xA5u, 0xA6u, 0xA7u, 0xA8u, 0xA9u,
            0xAAu, 0xABu, 0xACu, 0xADu, 0xAEu, 0xAFu, 0xB0u, 0xB1u, 0xB2u, 0xB3u
        };
        uint8_t tag[8];

        SSFAESCCMEncrypt(NULL, 0, nonce, sizeof(nonce), aad, sizeof(aad), key, sizeof(key),
                         tag, sizeof(tag), NULL, 0);
        SSF_ASSERT(SSFAESCCMDecrypt(NULL, 0, nonce, sizeof(nonce), aad, sizeof(aad), key,
                                    sizeof(key), tag, sizeof(tag), NULL, 0) == true);
        tag[3] ^= 0x01u;
        SSF_ASSERT(SSFAESCCMDecrypt(NULL, 0, nonce, sizeof(nonce), aad, sizeof(aad), key,
                                    sizeof(key), tag, sizeof(tag), NULL, 0) == false);
    }

    /* ---- 16-byte tag (TLS 1.3 CCM) ---- */
    {
        static const uint8_t key[16] = {
            0xC0u, 0xC1u, 0xC2u, 0xC3u, 0xC4u, 0xC5u, 0xC6u, 0xC7u,
            0xC8u, 0xC9u, 0xCAu, 0xCBu, 0xCCu, 0xCDu, 0xCEu, 0xCFu
        };
        static const uint8_t nonce[12] = {
            0xA0u, 0xA1u, 0xA2u, 0xA3u, 0xA4u, 0xA5u, 0xA6u, 0xA7u,
            0xA8u, 0xA9u, 0xAAu, 0xABu
        };
        static const uint8_t pt[] = { 'H', 'e', 'l', 'l', 'o' };
        uint8_t ct[5];
        uint8_t tag[16];
        uint8_t dec[5];

        SSFAESCCMEncrypt(pt, sizeof(pt), nonce, sizeof(nonce), NULL, 0,
                         key, sizeof(key), tag, sizeof(tag), ct, sizeof(ct));
        SSF_ASSERT(SSFAESCCMDecrypt(ct, sizeof(ct), nonce, sizeof(nonce), NULL, 0,
                   key, sizeof(key), tag, sizeof(tag), dec, sizeof(dec)) == true);
        SSF_ASSERT(memcmp(dec, pt, sizeof(pt)) == 0);
    }

    /* AES-192 and AES-256 known answers (no OpenSSL needed); expected values from Python */
    /* `cryptography` AESCCM used as a black-box oracle (SP 800-38C examples are AES-128 only) */
    {
        static const uint8_t pt[24] = {
            0x20u, 0x21u, 0x22u, 0x23u, 0x24u, 0x25u, 0x26u, 0x27u,
            0x28u, 0x29u, 0x2Au, 0x2Bu, 0x2Cu, 0x2Du, 0x2Eu, 0x2Fu,
            0x30u, 0x31u, 0x32u, 0x33u, 0x34u, 0x35u, 0x36u, 0x37u
        };
        static const uint8_t aad[8] = {
            0x00u, 0x01u, 0x02u, 0x03u, 0x04u, 0x05u, 0x06u, 0x07u
        };
        /* key = 40 41 ... 57, nonce = 10 11 ... 1A (11 bytes), tag 10 bytes */
        static const uint8_t ct192[24] = {
            0x22u, 0x4Fu, 0xC6u, 0xE6u, 0x3Du, 0xF4u, 0xE6u, 0x66u,
            0xFEu, 0x85u, 0xEBu, 0xA9u, 0xACu, 0xF8u, 0x3Au, 0xF7u,
            0x13u, 0x91u, 0xC7u, 0xDFu, 0xCAu, 0xA1u, 0x7Eu, 0x62u
        };
        static const uint8_t tag192[10] = {
            0x26u, 0xD8u, 0xEBu, 0x95u, 0x44u, 0xF0u, 0x9Au, 0xA2u,
            0xA1u, 0x4Bu
        };
        /* key = 40 41 ... 5F, nonce = 10 11 ... 1C (13 bytes), tag 16 bytes */
        static const uint8_t ct256[24] = {
            0x40u, 0x52u, 0x7Du, 0xBFu, 0x45u, 0x71u, 0x97u, 0xDCu,
            0xF6u, 0xB4u, 0x7Bu, 0x20u, 0xE9u, 0x74u, 0xD1u, 0x74u,
            0x1Cu, 0x6Au, 0xD6u, 0x94u, 0x8Fu, 0x9Fu, 0x0Eu, 0x50u
        };
        static const uint8_t tag256[16] = {
            0xCEu, 0x2Eu, 0xD3u, 0xFBu, 0x16u, 0xE0u, 0xF5u, 0x04u,
            0x51u, 0x25u, 0x9Du, 0x63u, 0xAAu, 0x7Au, 0x9Cu, 0xE7u
        };
        const uint8_t *wantCt[2] = { ct192, ct256 };
        const uint8_t *wantTag[2] = { tag192, tag256 };
        static const size_t keyLens[2] = { 24u, 32u };
        static const size_t nonceLens[2] = { 11u, 13u };
        static const size_t tagLens[2] = { 10u, 16u };
        uint8_t key[32];
        uint8_t nonce[13];
        uint8_t ct[24];
        uint8_t dec[24];
        uint8_t tag[16];
        uint8_t zero[24];
        uint8_t k;
        uint8_t c;

        for (k = 0; k < (uint8_t)sizeof(key); k++) key[k] = (uint8_t)(0x40u + k);
        for (k = 0; k < (uint8_t)sizeof(nonce); k++) nonce[k] = (uint8_t)(0x10u + k);
        memset(zero, 0, sizeof(zero));

        for (c = 0; c < 2u; c++)
        {
            /* Known answer, separate buffers */
            SSFAESCCMEncrypt(pt, sizeof(pt), nonce, nonceLens[c], aad, sizeof(aad), key,
                             keyLens[c], tag, tagLens[c], ct, sizeof(ct));
            SSF_ASSERT(memcmp(ct, wantCt[c], sizeof(ct)) == 0);
            SSF_ASSERT(memcmp(tag, wantTag[c], tagLens[c]) == 0);
            SSF_ASSERT(SSFAESCCMDecrypt(wantCt[c], sizeof(ct), nonce, nonceLens[c], aad,
                                        sizeof(aad), key, keyLens[c], wantTag[c], tagLens[c],
                                        dec, sizeof(dec)) == true);
            SSF_ASSERT(memcmp(dec, pt, sizeof(pt)) == 0);

            /* In place (ct == pt): same ciphertext and tag, then decrypt in place */
            memcpy(dec, pt, sizeof(dec));
            memset(tag, 0, sizeof(tag));
            SSFAESCCMEncrypt(dec, sizeof(dec), nonce, nonceLens[c], aad, sizeof(aad), key,
                             keyLens[c], tag, tagLens[c], dec, sizeof(dec));
            SSF_ASSERT(memcmp(dec, wantCt[c], sizeof(dec)) == 0);
            SSF_ASSERT(memcmp(tag, wantTag[c], tagLens[c]) == 0);
            SSF_ASSERT(SSFAESCCMDecrypt(dec, sizeof(dec), nonce, nonceLens[c], aad, sizeof(aad),
                                        key, keyLens[c], tag, tagLens[c], dec,
                                        sizeof(dec)) == true);
            SSF_ASSERT(memcmp(dec, pt, sizeof(pt)) == 0);

            /* In place with a tampered tag: false and the buffer is zeroed */
            memcpy(dec, wantCt[c], sizeof(dec));
            tag[tagLens[c] - 1u] ^= 0x01u;
            SSF_ASSERT(SSFAESCCMDecrypt(dec, sizeof(dec), nonce, nonceLens[c], aad, sizeof(aad),
                                        key, keyLens[c], tag, tagLens[c], dec,
                                        sizeof(dec)) == false);
            SSF_ASSERT(memcmp(dec, zero, sizeof(dec)) == 0);
            tag[tagLens[c] - 1u] ^= 0x01u;

            /* Tampered AAD and tampered nonce: false and pt is zeroed */
            {
                uint8_t badAad[8];
                uint8_t badNonce[13];

                memcpy(badAad, aad, sizeof(badAad));
                badAad[7] ^= 0x01u;
                memset(dec, 0xEEu, sizeof(dec));
                SSF_ASSERT(SSFAESCCMDecrypt(wantCt[c], sizeof(ct), nonce, nonceLens[c], badAad,
                                            sizeof(badAad), key, keyLens[c], wantTag[c],
                                            tagLens[c], dec, sizeof(dec)) == false);
                SSF_ASSERT(memcmp(dec, zero, sizeof(dec)) == 0);

                memcpy(badNonce, nonce, sizeof(badNonce));
                badNonce[0] ^= 0x01u;
                memset(dec, 0xEEu, sizeof(dec));
                SSF_ASSERT(SSFAESCCMDecrypt(wantCt[c], sizeof(ct), badNonce, nonceLens[c], aad,
                                            sizeof(aad), key, keyLens[c], wantTag[c],
                                            tagLens[c], dec, sizeof(dec)) == false);
                SSF_ASSERT(memcmp(dec, zero, sizeof(dec)) == 0);
            }
        }
    }

    /* Contract: bad nonceLen, keyLen, tagLen, NULL pointers and short outputs trap. */
    {
        uint8_t cBuf[16] = { 0 };
        uint8_t cNonce[14] = { 0 };
        uint8_t cKey[32] = { 0 };
        uint8_t cTag[18] = { 0 };

        /* nonceLen outside 7..13 */
        SSF_ASSERT_TEST(SSFAESCCMEncrypt(cBuf, 16u, cNonce, 6u, NULL, 0u, cKey, 16u, cTag, 8u,
                                         cBuf, 16u));
        SSF_ASSERT_TEST(SSFAESCCMEncrypt(cBuf, 16u, cNonce, 14u, NULL, 0u, cKey, 16u, cTag, 8u,
                                         cBuf, 16u));
        SSF_ASSERT_TEST(SSFAESCCMDecrypt(cBuf, 16u, cNonce, 6u, NULL, 0u, cKey, 16u, cTag, 8u,
                                         cBuf, 16u));
        SSF_ASSERT_TEST(SSFAESCCMDecrypt(cBuf, 16u, cNonce, 14u, NULL, 0u, cKey, 16u, cTag, 8u,
                                         cBuf, 16u));
        /* keyLen not 16, 24 or 32 */
        SSF_ASSERT_TEST(SSFAESCCMEncrypt(cBuf, 16u, cNonce, 12u, NULL, 0u, cKey, 0u, cTag, 8u,
                                         cBuf, 16u));
        SSF_ASSERT_TEST(SSFAESCCMEncrypt(cBuf, 16u, cNonce, 12u, NULL, 0u, cKey, 15u, cTag, 8u,
                                         cBuf, 16u));
        SSF_ASSERT_TEST(SSFAESCCMEncrypt(cBuf, 16u, cNonce, 12u, NULL, 0u, cKey, 20u, cTag, 8u,
                                         cBuf, 16u));
        SSF_ASSERT_TEST(SSFAESCCMEncrypt(cBuf, 16u, cNonce, 12u, NULL, 0u, cKey, 33u, cTag, 8u,
                                         cBuf, 16u));
        SSF_ASSERT_TEST(SSFAESCCMDecrypt(cBuf, 16u, cNonce, 12u, NULL, 0u, cKey, 0u, cTag, 8u,
                                         cBuf, 16u));
        SSF_ASSERT_TEST(SSFAESCCMDecrypt(cBuf, 16u, cNonce, 12u, NULL, 0u, cKey, 15u, cTag, 8u,
                                         cBuf, 16u));
        SSF_ASSERT_TEST(SSFAESCCMDecrypt(cBuf, 16u, cNonce, 12u, NULL, 0u, cKey, 20u, cTag, 8u,
                                         cBuf, 16u));
        SSF_ASSERT_TEST(SSFAESCCMDecrypt(cBuf, 16u, cNonce, 12u, NULL, 0u, cKey, 33u, cTag, 8u,
                                         cBuf, 16u));
        /* tagLen odd, below 4 or above 16 */
        SSF_ASSERT_TEST(SSFAESCCMEncrypt(cBuf, 16u, cNonce, 12u, NULL, 0u, cKey, 16u, cTag, 2u,
                                         cBuf, 16u));
        SSF_ASSERT_TEST(SSFAESCCMEncrypt(cBuf, 16u, cNonce, 12u, NULL, 0u, cKey, 16u, cTag, 5u,
                                         cBuf, 16u));
        SSF_ASSERT_TEST(SSFAESCCMEncrypt(cBuf, 16u, cNonce, 12u, NULL, 0u, cKey, 16u, cTag, 15u,
                                         cBuf, 16u));
        SSF_ASSERT_TEST(SSFAESCCMEncrypt(cBuf, 16u, cNonce, 12u, NULL, 0u, cKey, 16u, cTag, 18u,
                                         cBuf, 16u));
        SSF_ASSERT_TEST(SSFAESCCMDecrypt(cBuf, 16u, cNonce, 12u, NULL, 0u, cKey, 16u, cTag, 2u,
                                         cBuf, 16u));
        SSF_ASSERT_TEST(SSFAESCCMDecrypt(cBuf, 16u, cNonce, 12u, NULL, 0u, cKey, 16u, cTag, 5u,
                                         cBuf, 16u));
        SSF_ASSERT_TEST(SSFAESCCMDecrypt(cBuf, 16u, cNonce, 12u, NULL, 0u, cKey, 16u, cTag, 15u,
                                         cBuf, 16u));
        SSF_ASSERT_TEST(SSFAESCCMDecrypt(cBuf, 16u, cNonce, 12u, NULL, 0u, cKey, 16u, cTag, 18u,
                                         cBuf, 16u));

        /* NULL pointers with non-zero lengths, and NULL nonce/key/tag */
        SSF_ASSERT_TEST(SSFAESCCMEncrypt(NULL, 16u, cNonce, 12u, NULL, 0u, cKey, 16u, cTag, 8u,
                                         cBuf, 16u));
        SSF_ASSERT_TEST(SSFAESCCMEncrypt(cBuf, 16u, NULL, 12u, NULL, 0u, cKey, 16u, cTag, 8u,
                                         cBuf, 16u));
        SSF_ASSERT_TEST(SSFAESCCMEncrypt(cBuf, 16u, cNonce, 12u, NULL, 4u, cKey, 16u, cTag, 8u,
                                         cBuf, 16u));
        SSF_ASSERT_TEST(SSFAESCCMEncrypt(cBuf, 16u, cNonce, 12u, NULL, 0u, NULL, 16u, cTag, 8u,
                                         cBuf, 16u));
        SSF_ASSERT_TEST(SSFAESCCMEncrypt(cBuf, 16u, cNonce, 12u, NULL, 0u, cKey, 16u, NULL, 8u,
                                         cBuf, 16u));
        SSF_ASSERT_TEST(SSFAESCCMEncrypt(cBuf, 16u, cNonce, 12u, NULL, 0u, cKey, 16u, cTag, 8u,
                                         NULL, 16u));
        SSF_ASSERT_TEST(SSFAESCCMEncrypt(cBuf, 16u, cNonce, 12u, NULL, 0u, cKey, 16u, cTag, 8u,
                                         cBuf, 15u));
        SSF_ASSERT_TEST(SSFAESCCMDecrypt(NULL, 16u, cNonce, 12u, NULL, 0u, cKey, 16u, cTag, 8u,
                                         cBuf, 16u));
        SSF_ASSERT_TEST(SSFAESCCMDecrypt(cBuf, 16u, NULL, 12u, NULL, 0u, cKey, 16u, cTag, 8u,
                                         cBuf, 16u));
        SSF_ASSERT_TEST(SSFAESCCMDecrypt(cBuf, 16u, cNonce, 12u, NULL, 4u, cKey, 16u, cTag, 8u,
                                         cBuf, 16u));
        SSF_ASSERT_TEST(SSFAESCCMDecrypt(cBuf, 16u, cNonce, 12u, NULL, 0u, NULL, 16u, cTag, 8u,
                                         cBuf, 16u));
        SSF_ASSERT_TEST(SSFAESCCMDecrypt(cBuf, 16u, cNonce, 12u, NULL, 0u, cKey, 16u, NULL, 8u,
                                         cBuf, 16u));
        SSF_ASSERT_TEST(SSFAESCCMDecrypt(cBuf, 16u, cNonce, 12u, NULL, 0u, cKey, 16u, cTag, 8u,
                                         NULL, 16u));
        SSF_ASSERT_TEST(SSFAESCCMDecrypt(cBuf, 16u, cNonce, 12u, NULL, 0u, cKey, 16u, cTag, 8u,
                                         cBuf, 15u));
    }

#if SSF_AESCCM_OSSL_VERIFY == 1
    _VerifyAESCCMAgainstOpenSSLRandom();
#endif

    /* ---- AUDIT CCM-3: secret locals are wiped before return (scrub hook sees zeros) ---- */
    {
        _scrubCalls = 0u;
        _scrubDirty = 0u;
        static const uint8_t key[16] = { 0x66u };
        static const uint8_t nonce[13] = { 0x77u };
        uint8_t pt[40];
        uint8_t ct[40];
        uint8_t out[40];
        uint8_t tag[16];
        uint32_t calls;

        memset(pt, 0x88, sizeof(pt));
        _ssfaesccmScrubTestHook = _ScrubCheck;
        SSFAESCCMEncrypt(pt, sizeof(pt), nonce, sizeof(nonce), NULL, 0, key, sizeof(key), tag,
                         sizeof(tag), ct, sizeof(ct));
        calls = _scrubCalls;
        /* The CBC-MAC state and block, the key stream and counter blocks, and the raw tag */
        SSF_ASSERT(calls == 5u);
        SSF_ASSERT(SSFAESCCMDecrypt(ct, sizeof(ct), nonce, sizeof(nonce), NULL, 0, key,
                                    sizeof(key), tag, sizeof(tag), out, sizeof(out)) == true);
        SSF_ASSERT(_scrubCalls > calls);
        calls = _scrubCalls;
        tag[0] ^= 1u;
        SSF_ASSERT(SSFAESCCMDecrypt(ct, sizeof(ct), nonce, sizeof(nonce), NULL, 0, key,
                                    sizeof(key), tag, sizeof(tag), out, sizeof(out)) == false);
        _ssfaesccmScrubTestHook = NULL;
        SSF_ASSERT(_scrubCalls > calls);
        SSF_ASSERT(_scrubDirty == 0u);
    }
}
#endif /* SSF_CONFIG_AESCCM_UNIT_TEST */
