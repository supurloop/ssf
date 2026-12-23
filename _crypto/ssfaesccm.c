/* --------------------------------------------------------------------------------------------- */
/* Small System Framework                                                                        */
/*                                                                                               */
/* ssfaesccm.c                                                                                   */
/* Provides AES-CCM (Counter with CBC-MAC) authenticated encryption (RFC 3610, SP 800-38C).      */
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
#include "ssfaes.h"
#include "ssfaesccm.h"
#include "ssfcrypt.h"
#include "ssfusexport.h"

#if SSF_CONFIG_AESCCM_UNIT_TEST == 1
/* Test-only hook fired after each secret local is wiped; NULL in production. */
void (*_ssfaesccmScrubTestHook)(const void *buf, size_t len) = NULL;
#define _SSF_AESCCM_SCRUB_HOOK(b) \
    do { if (_ssfaesccmScrubTestHook != NULL) _ssfaesccmScrubTestHook((b), sizeof(b)); } while (0)
#else
#define _SSF_AESCCM_SCRUB_HOOK(b) do { } while (0)
#endif /* SSF_CONFIG_AESCCM_UNIT_TEST */

/* --------------------------------------------------------------------------------------------- */
/* XOR 16 bytes: dst ^= src                                                                      */
/* --------------------------------------------------------------------------------------------- */
static void _SSFAESCCMXorBlock(uint8_t *dstInOut, const uint8_t *src)
{
    uint32_t i;

    for (i = 0; i < SSF_AESCCM_BLOCK_SIZE; i++) dstInOut[i] ^= src[i];
}

/* --------------------------------------------------------------------------------------------- */
/* Encrypt a single 16-byte block using the AES key.                                             */
/* --------------------------------------------------------------------------------------------- */
static void _SSFAESCCMEncBlock(const SSFAESKeySchedule_t *ks, const uint8_t *block,
                               uint8_t *blockOut)
{
    /* No checks: runs per block; ks is built by the caller and in / out are 16-byte blocks */
    _SSFAESKSBlockEncryptNoCheck(ks, block, blockOut);
}

/* --------------------------------------------------------------------------------------------- */
/* Formats the B_0 block per RFC 3610 section 2.2.                                               */
/* --------------------------------------------------------------------------------------------- */
static void _SSFAESCCMFormatB0(uint8_t b0Out[SSF_AESCCM_BLOCK_SIZE], const uint8_t *nonce,
                               size_t nonceLen, size_t aadLen, size_t ptLen, size_t tagLen)
{
    uint32_t L = (uint32_t)(15u - nonceLen);
    size_t q = ptLen;
    uint32_t i;

    SSF_REQUIRE(b0Out != NULL);
    SSF_REQUIRE(nonce != NULL);
    SSF_REQUIRE((nonceLen >= 7u) && (nonceLen <= 13u));
    SSF_REQUIRE((tagLen >= 4u) && (tagLen <= 16u));

    memset(b0Out, 0, SSF_AESCCM_BLOCK_SIZE);

    /* Flags byte */
    b0Out[0] = (uint8_t)(((aadLen > 0) ? 0x40u : 0x00u) |
                       (((tagLen - 2u) / 2u) << 3) |
                       (L - 1u));

    /* Nonce */
    memcpy(&b0Out[1], nonce, nonceLen);

    /* Plaintext length in L bytes, big-endian */
    for (i = 0; i < L; i++)
    {
        b0Out[15u - i] = (uint8_t)(q & 0xFFu);
        q >>= 8;
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Formats counter block A_i per RFC 3610 section 2.3.                                           */
/* --------------------------------------------------------------------------------------------- */
static void _SSFAESCCMFormatCtr(uint8_t aOut[SSF_AESCCM_BLOCK_SIZE], const uint8_t *nonce,
                                size_t nonceLen, uint64_t counter)
{
    uint32_t L = (uint32_t)(15u - nonceLen);
    uint64_t c = counter; /* L <= 8, so 64 bits cover the whole counter field */
    uint32_t i;

    SSF_REQUIRE(aOut != NULL);
    SSF_REQUIRE(nonce != NULL);
    SSF_REQUIRE((nonceLen >= 7u) && (nonceLen <= 13u));

    memset(aOut, 0, SSF_AESCCM_BLOCK_SIZE);
    aOut[0] = (uint8_t)(L - 1u);
    memcpy(&aOut[1], nonce, nonceLen);

    /* Counter in L bytes, big-endian */
    for (i = 0; i < L; i++)
    {
        aOut[15u - i] = (uint8_t)(c & 0xFFu);
        c >>= 8;
    }
}

#if SSF_CONFIG_AESCCM_UNIT_TEST == 1
/* Test-only wrapper exposing _SSFAESCCMFormatCtr so a unit test can pin counters >= 2^32. */
void _SSFAESCCMFormatCtrForTest(uint8_t aOut[16], const uint8_t *nonce, size_t nonceLen,
                                uint64_t counter)
{
    SSF_REQUIRE(aOut != NULL);
    SSF_REQUIRE(nonce != NULL);
    SSF_REQUIRE((nonceLen >= 7u) && (nonceLen <= 13u));

    _SSFAESCCMFormatCtr(aOut, nonce, nonceLen, counter);
}
#endif /* SSF_CONFIG_AESCCM_UNIT_TEST */

/* --------------------------------------------------------------------------------------------- */
/* Computes CBC-MAC tag T over (B_0 || AAD || plaintext) per RFC 3610 section 2.2.               */
/* --------------------------------------------------------------------------------------------- */
static void _SSFAESCCMComputeTag(const SSFAESKeySchedule_t *ks, const uint8_t *nonce,
                                 size_t nonceLen, const uint8_t *aad, size_t aadLen,
                                 const uint8_t *data, size_t dataLen, size_t tagLen,
                                 uint8_t *tagOut)
{
    uint8_t x[SSF_AESCCM_BLOCK_SIZE];
    uint8_t b[SSF_AESCCM_BLOCK_SIZE];
    size_t chunk;
    size_t aadDone;
    size_t done = 0;

    SSF_REQUIRE(ks != NULL);
    SSF_REQUIRE(nonce != NULL);
    SSF_REQUIRE((aad != NULL) || (aadLen == 0));
    SSF_REQUIRE(aadLen < 0xFF00u);
    SSF_REQUIRE((data != NULL) || (dataLen == 0));
    SSF_REQUIRE(tagLen <= SSF_AESCCM_BLOCK_SIZE);
    SSF_REQUIRE(tagOut != NULL);

    /* Process B_0 */
    _SSFAESCCMFormatB0(b, nonce, nonceLen, aadLen, dataLen, tagLen);
    _SSFAESCCMEncBlock(ks, b, x);

    /* Is there AAD to authenticate? */
    if (aadLen > 0)
    {
        /* Yes, encode the AAD length (only aadLen < 0xFF00 = 65280 is supported) */
        memset(b, 0, SSF_AESCCM_BLOCK_SIZE);
        b[0] = (uint8_t)((aadLen >> 8) & 0xFFu);
        b[1] = (uint8_t)(aadLen & 0xFFu);

        /* Fill the rest of the first block with AAD data */
        chunk = aadLen;
        if (chunk > (SSF_AESCCM_BLOCK_SIZE - 2u)) chunk = SSF_AESCCM_BLOCK_SIZE - 2u;
        memcpy(&b[2], aad, chunk);
        _SSFAESCCMXorBlock(x, b);
        _SSFAESCCMEncBlock(ks, x, x);

        /* Process remaining AAD blocks */
        aadDone = chunk;
        while (aadDone < aadLen)
        {
            memset(b, 0, SSF_AESCCM_BLOCK_SIZE);
            chunk = aadLen - aadDone;
            if (chunk > SSF_AESCCM_BLOCK_SIZE) chunk = SSF_AESCCM_BLOCK_SIZE;
            memcpy(b, &aad[aadDone], chunk);
            _SSFAESCCMXorBlock(x, b);
            _SSFAESCCMEncBlock(ks, x, x);
            aadDone += chunk;
        }
    }

    /* Process plaintext/data blocks */
    while (done < dataLen)
    {
        chunk = dataLen - done;
        if (chunk > SSF_AESCCM_BLOCK_SIZE) chunk = SSF_AESCCM_BLOCK_SIZE;
        memset(b, 0, SSF_AESCCM_BLOCK_SIZE);
        memcpy(b, &data[done], chunk);
        _SSFAESCCMXorBlock(x, b);
        _SSFAESCCMEncBlock(ks, x, x);
        done += chunk;
    }

    /* Tag is the first tagLen bytes of x */
    memcpy(tagOut, x, tagLen);
    SSFCryptSecureZero(x, sizeof(x));
    _SSF_AESCCM_SCRUB_HOOK(x);
    SSFCryptSecureZero(b, sizeof(b));
    _SSF_AESCCM_SCRUB_HOOK(b);
}

/* --------------------------------------------------------------------------------------------- */
/* Applies CTR mode encryption/decryption and encrypts/decrypts the tag using S_0.               */
/* --------------------------------------------------------------------------------------------- */
static void _SSFAESCCMCtr(const SSFAESKeySchedule_t *ks, const uint8_t *nonce, size_t nonceLen,
                          const uint8_t *src, size_t srcLen, uint8_t *dstOut, const uint8_t *tagIn,
                          uint8_t *tagOut, size_t tagLen)
{
    uint8_t a[SSF_AESCCM_BLOCK_SIZE];
    uint8_t s[SSF_AESCCM_BLOCK_SIZE];
    uint64_t counter = 1; /* 64-bit so the block counter cannot wrap at 2^32 blocks */
    size_t done = 0;
    size_t chunk;
    uint32_t j;

    SSF_REQUIRE(ks != NULL);
    SSF_REQUIRE(nonce != NULL);
    SSF_REQUIRE((src != NULL) || (srcLen == 0));
    SSF_REQUIRE((dstOut != NULL) || (srcLen == 0));
    SSF_REQUIRE(tagIn != NULL);
    SSF_REQUIRE(tagOut != NULL);
    SSF_REQUIRE(tagLen <= SSF_AESCCM_BLOCK_SIZE);

    /* Encrypt/decrypt the data using S_1, S_2, ... */
    while (done < srcLen)
    {
        chunk = srcLen - done;
        if (chunk > SSF_AESCCM_BLOCK_SIZE) chunk = SSF_AESCCM_BLOCK_SIZE;

        _SSFAESCCMFormatCtr(a, nonce, nonceLen, counter);
        _SSFAESCCMEncBlock(ks, a, s);

        for (j = 0; j < (uint32_t)chunk; j++)
        {
            dstOut[done + j] = src[done + j] ^ s[j];
        }

        done += chunk;
        counter++;
    }

    /* Encrypt/decrypt the tag using S_0 */
    _SSFAESCCMFormatCtr(a, nonce, nonceLen, 0);
    _SSFAESCCMEncBlock(ks, a, s);
    for (j = 0; j < (uint32_t)tagLen; j++)
    {
        tagOut[j] = tagIn[j] ^ s[j];
    }
    SSFCryptSecureZero(a, sizeof(a));
    _SSF_AESCCM_SCRUB_HOOK(a);
    SSFCryptSecureZero(s, sizeof(s));
    _SSF_AESCCM_SCRUB_HOOK(s);
}

/* --------------------------------------------------------------------------------------------- */
/* Encrypt and authenticate.                                                                     */
/* --------------------------------------------------------------------------------------------- */
void SSFAESCCMEncrypt(const uint8_t *pt, size_t ptLen, const uint8_t *nonce, size_t nonceLen,
                      const uint8_t *aad, size_t aadLen, const uint8_t *key, size_t keyLen,
                      uint8_t *tagOut, size_t tagSize, uint8_t *ctOut, size_t ctSize)
{
    uint8_t cbcTag[SSF_AESCCM_BLOCK_SIZE];
    SSFAESKeySchedule_t ks = {0};

    SSF_REQUIRE((pt != NULL) || (ptLen == 0));
    SSF_REQUIRE(nonce != NULL);
    SSF_REQUIRE((nonceLen >= 7u) && (nonceLen <= 13u));
    SSF_REQUIRE((aad != NULL) || (aadLen == 0));
    SSF_REQUIRE(aadLen < 0xFF00u);
    SSF_REQUIRE(key != NULL);
    SSF_REQUIRE((keyLen == 16u) || (keyLen == 24u) || (keyLen == 32u));
    SSF_REQUIRE(tagOut != NULL);
    SSF_REQUIRE((tagSize >= 4u) && (tagSize <= 16u) && ((tagSize & 1u) == 0));
    SSF_REQUIRE((ctOut != NULL) || (ptLen == 0));
    SSF_REQUIRE(ctSize >= ptLen);
    {
        uint32_t L = (uint32_t)(15u - nonceLen);
        SSF_REQUIRE((L >= 8u) || ((uint64_t)ptLen < ((uint64_t)1u << (8u * L))));
    }

    /* Expand the round keys once for the CBC-MAC and CTR passes. */
    SSFAESKeyScheduleInit(&ks, key, keyLen);

    /* Step 1: Compute CBC-MAC tag over (B_0 || AAD || plaintext) */
    _SSFAESCCMComputeTag(&ks, nonce, nonceLen, aad, aadLen, pt, ptLen, tagSize, cbcTag);

    /* Step 2: CTR encrypt the plaintext and encrypt the tag with S_0 */
    _SSFAESCCMCtr(&ks, nonce, nonceLen, pt, ptLen, ctOut, cbcTag, tagOut, tagSize);

    SSFAESKeyScheduleDeInit(&ks);
    SSFCryptSecureZero(cbcTag, sizeof(cbcTag));
    _SSF_AESCCM_SCRUB_HOOK(cbcTag);
}

/* --------------------------------------------------------------------------------------------- */
/* If tag verifies, decrypts ct into pt, returns true, else zeroes pt and returns false.         */
/* --------------------------------------------------------------------------------------------- */
bool SSFAESCCMDecrypt(const uint8_t *ct, size_t ctLen, const uint8_t *nonce, size_t nonceLen,
                      const uint8_t *aad, size_t aadLen, const uint8_t *key, size_t keyLen,
                      const uint8_t *tag, size_t tagLen, uint8_t *ptOut, size_t ptSize)
{
    uint8_t decTag[SSF_AESCCM_BLOCK_SIZE];
    uint8_t cbcTag[SSF_AESCCM_BLOCK_SIZE];
    SSFAESKeySchedule_t ks = {0};

    SSF_REQUIRE((ct != NULL) || (ctLen == 0));
    SSF_REQUIRE(nonce != NULL);
    SSF_REQUIRE((nonceLen >= 7u) && (nonceLen <= 13u));
    SSF_REQUIRE((aad != NULL) || (aadLen == 0));
    SSF_REQUIRE(key != NULL);
    SSF_REQUIRE((keyLen == 16u) || (keyLen == 24u) || (keyLen == 32u));
    SSF_REQUIRE(tag != NULL);
    SSF_REQUIRE((tagLen >= 4u) && (tagLen <= 16u) && ((tagLen & 1u) == 0));
    SSF_REQUIRE((ptOut != NULL) || (ctLen == 0));
    SSF_REQUIRE(ptSize >= ctLen);

    /* Does aadLen, which may come from the wire, need the unsupported long length form? */
    if (aadLen >= 0xFF00u)
    {
        /* Yes, refuse it without reading ct or writing ptOut */
        return false;
    }
    {
        uint32_t L = (uint32_t)(15u - nonceLen);
        /* Is ctLen too large for the L-byte length field? */
        if ((L < 8u) && ((uint64_t)ctLen >= ((uint64_t)1u << (8u * L))))
        {
            /* Yes, it cannot be encoded */
            return false;
        }
    }

    /* Expand the round keys once for the CTR and CBC-MAC passes. */
    SSFAESKeyScheduleInit(&ks, key, keyLen);

    /* Step 1: CTR decrypt the ciphertext and decrypt the tag */
    _SSFAESCCMCtr(&ks, nonce, nonceLen, ct, ctLen, ptOut, tag, decTag, tagLen);

    /* Step 2: Compute CBC-MAC tag over (B_0 || AAD || decrypted plaintext) */
    _SSFAESCCMComputeTag(&ks, nonce, nonceLen, aad, aadLen, ptOut, ctLen, tagLen, cbcTag);

    SSFAESKeyScheduleDeInit(&ks);

    /* Step 3: Do the tags differ (constant-time compare)? */
    if (SSFCryptCTMemEq(cbcTag, decTag, tagLen) == false)
    {
        /* Yes, authentication failed; is there plaintext to zero (pt may be NULL)? */
        if (ctLen > 0u)
        {
            /* Yes, never release unauthenticated plaintext */
            memset(ptOut, 0, ctLen);
        }
        /* Wipe both tags */
        SSFCryptSecureZero(decTag, sizeof(decTag));
        _SSF_AESCCM_SCRUB_HOOK(decTag);
        SSFCryptSecureZero(cbcTag, sizeof(cbcTag));
        _SSF_AESCCM_SCRUB_HOOK(cbcTag);
        return false;
    }
    /* No, tags match; return success. */
    SSFCryptSecureZero(decTag, sizeof(decTag));
    _SSF_AESCCM_SCRUB_HOOK(decTag);
    SSFCryptSecureZero(cbcTag, sizeof(cbcTag));
    _SSF_AESCCM_SCRUB_HOOK(cbcTag);
    return true;
}

