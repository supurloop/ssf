/* --------------------------------------------------------------------------------------------- */
/* Small System Framework                                                                        */
/*                                                                                               */
/* ssftls.c                                                                                      */
/* Provides TLS 1.3 core: key schedule, Finished, transcript hash, record protection (RFC 8446). */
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
#include "ssftls.h"
#include "ssfstr.h"
#include "ssfhkdf.h"
#include "ssfaesgcm.h"
#include "ssfaesccm.h"
#include "ssfchacha20poly1305.h"
#include "ssfcrypt.h"
#include "ssfusexport.h"

/* --------------------------------------------------------------------------------------------- */
/* Module Defines                                                                                */
/* --------------------------------------------------------------------------------------------- */
#define SSF_TLS_RECORD_MAGIC (0x544C5352ul)
#define SSF_TLS_TRANSCRIPT_MAGIC (0x544C5354ul)

/* RFC 8446 Sec. 7.1: "tls13 " + label fills opaque label<7..255>, so label <= 249 bytes. */
#define SSF_TLS_HKDF_LABEL_MAX_LEN (249u)

#if SSF_CONFIG_TLS_UNIT_TEST == 1
void (*_ssftlsFinishedKeyScrubTestHook)(void *ctx, const uint8_t *finishedKey, size_t len) = NULL;
void *_ssftlsFinishedKeyScrubTestHookCtx = NULL;
#endif

/* --------------------------------------------------------------------------------------------- */
/* Key schedule: HKDF-Expand-Label (RFC 8446 Section 7.1)                                        */
/* --------------------------------------------------------------------------------------------- */
void SSFTLSHkdfExpandLabel(SSFHMACHash_t hash, const uint8_t *secret, size_t secretLen,
                           const char *labelStr, const uint8_t *context, size_t contextLen,
                           uint8_t *okmOut, size_t okmLen)
{
    uint8_t hkdfLabel[2 + 1 + 6 + SSF_TLS_HKDF_LABEL_MAX_LEN + 1 + SSF_TLS_MAX_HASH_SIZE];
    size_t labelLen;
    size_t pos = 0;

    SSF_REQUIRE(secret != NULL);
    SSF_REQUIRE(labelStr != NULL);
    SSF_REQUIRE(okmOut != NULL);
    SSF_REQUIRE(okmLen <= 255u);
    SSF_REQUIRE(contextLen <= SSF_TLS_MAX_HASH_SIZE);
    SSF_REQUIRE((context != NULL) || (contextLen == 0u));
    SSF_REQUIRE(SSFStrLen(labelStr, SSF_TLS_HKDF_LABEL_MAX_LEN + 1u, &labelLen));
    SSF_REQUIRE(labelLen >= 1u);

    /* uint16 Length */
    hkdfLabel[pos++] = (uint8_t)((okmLen >> 8) & 0xFFu);
    hkdfLabel[pos++] = (uint8_t)(okmLen & 0xFFu);

    /* uint8 label length (including "tls13 " prefix) */
    hkdfLabel[pos++] = (uint8_t)(6u + labelLen);

    /* "tls13 " prefix + label */
    memcpy(&hkdfLabel[pos], "tls13 ", 6);
    pos += 6;
    memcpy(&hkdfLabel[pos], labelStr, labelLen);
    pos += labelLen;

    /* uint8 context length + context */
    hkdfLabel[pos++] = (uint8_t)contextLen;

    /* Is there context to append? */
    if (contextLen > 0u)
    {
        /* Yes, copy it after its length byte. */
        memcpy(&hkdfLabel[pos], context, contextLen);
        pos += contextLen;
    }
    /* No, the zero length byte alone encodes an empty context. */

    SSFHKDFExpand(hash, secret, secretLen, hkdfLabel, pos, okmOut, okmLen);
}

/* --------------------------------------------------------------------------------------------- */
/* Key schedule: Derive-Secret (RFC 8446 Section 7.1)                                            */
/* --------------------------------------------------------------------------------------------- */
void SSFTLSDeriveSecret(SSFHMACHash_t hash, const uint8_t *secret, size_t secretLen,
                        const char *labelStr, const uint8_t *transcriptHash,
                        size_t transcriptHashLen, uint8_t *okmOut, size_t okmLen)
{
    SSF_REQUIRE(secret != NULL);
    SSF_REQUIRE(labelStr != NULL);
    SSF_REQUIRE(transcriptHash != NULL);
    SSF_REQUIRE(okmOut != NULL);

    SSFTLSHkdfExpandLabel(hash, secret, secretLen, labelStr,
                          transcriptHash, transcriptHashLen, okmOut, okmLen);
}

/* --------------------------------------------------------------------------------------------- */
/* Key schedule: derive traffic key and IV from traffic secret (RFC 8446 Section 7.3)            */
/* --------------------------------------------------------------------------------------------- */
void SSFTLSDeriveTrafficKeys(SSFHMACHash_t hash, const uint8_t *trafficSecret,
                             size_t trafficSecretLen, uint8_t *keyOut, size_t keyLen,
                             uint8_t *ivOut, size_t ivLen)
{
    SSF_REQUIRE(trafficSecret != NULL);
    SSF_REQUIRE(keyOut != NULL);
    SSF_REQUIRE(ivOut != NULL);

    SSFTLSHkdfExpandLabel(hash, trafficSecret, trafficSecretLen, "key", NULL, 0, keyOut, keyLen);
    SSFTLSHkdfExpandLabel(hash, trafficSecret, trafficSecretLen, "iv", NULL, 0, ivOut, ivLen);
}

/* --------------------------------------------------------------------------------------------- */
/* Key schedule: compute Finished verify_data (RFC 8446 Section 4.4.4)                           */
/* --------------------------------------------------------------------------------------------- */
void SSFTLSComputeFinished(SSFHMACHash_t hash, const uint8_t *baseKey, size_t baseKeyLen,
                           const uint8_t *transcriptHash, size_t transcriptHashLen,
                           uint8_t *verifyDataOut, size_t verifyDataLen)
{
    uint8_t finishedKey[SSF_TLS_MAX_HASH_SIZE];

    SSF_REQUIRE(baseKey != NULL);
    SSF_REQUIRE(transcriptHash != NULL);
    SSF_REQUIRE(verifyDataOut != NULL);
    SSF_REQUIRE(verifyDataLen <= SSF_TLS_MAX_HASH_SIZE);

    /* finished_key = HKDF-Expand-Label(BaseKey, "finished", "", Hash.length) */
    SSFTLSHkdfExpandLabel(hash, baseKey, baseKeyLen, "finished", NULL, 0,
                          finishedKey, verifyDataLen);

    /* verify_data = HMAC(finished_key, transcript_hash) */
    SSFHMAC(hash, finishedKey, verifyDataLen, transcriptHash, transcriptHashLen,
            verifyDataOut, verifyDataLen);

    SSFCryptSecureZero(finishedKey, sizeof(finishedKey));
#if SSF_CONFIG_TLS_UNIT_TEST == 1
    /* Is a scrub test hook installed? */
    if (_ssftlsFinishedKeyScrubTestHook != NULL)
    {
        /* Yes, let it check finishedKey was wiped */
        _ssftlsFinishedKeyScrubTestHook(_ssftlsFinishedKeyScrubTestHookCtx,
                                        finishedKey, sizeof(finishedKey));
    }
#endif
}

/* --------------------------------------------------------------------------------------------- */
/* Transcript hash: start a running hash of handshake messages.                                  */
/* --------------------------------------------------------------------------------------------- */
void SSFTLSTranscriptInit(SSFTLSTranscript_t *t, SSFHMACHash_t hash)
{
    SSF_REQUIRE(t != NULL);
    SSF_REQUIRE(t->magic != SSF_TLS_TRANSCRIPT_MAGIC);
    SSF_REQUIRE((hash == SSF_HMAC_HASH_SHA256) || (hash == SSF_HMAC_HASH_SHA384));

    memset(t, 0, sizeof(*t));
    t->hmac = hash;
    switch (hash)
    {
    case SSF_HMAC_HASH_SHA256:
        t->hashLen = SSF_SHA2_256_BYTE_SIZE;
        SSFSHA256Begin(&t->ctx.sha256);
        break;
    case SSF_HMAC_HASH_SHA384:
        t->hashLen = SSF_SHA2_384_BYTE_SIZE;
        SSFSHA384Begin(&t->ctx.sha384);
        break;
    default:
        SSF_ASSERT(false);
        break;
    }
    t->magic = SSF_TLS_TRANSCRIPT_MAGIC;
}

/* --------------------------------------------------------------------------------------------- */
/* Transcript hash: wipe the running hash so the context may be initialized again.               */
/* --------------------------------------------------------------------------------------------- */
void SSFTLSTranscriptDeInit(SSFTLSTranscript_t *t)
{
    SSF_REQUIRE(t != NULL);
    SSF_REQUIRE(t->magic == SSF_TLS_TRANSCRIPT_MAGIC);

    SSFCryptSecureZero(t, sizeof(*t));
}

/* --------------------------------------------------------------------------------------------- */
/* Transcript hash: append dataLen bytes of handshake data.                                      */
/* --------------------------------------------------------------------------------------------- */
void SSFTLSTranscriptUpdate(SSFTLSTranscript_t *t, const uint8_t *data, size_t dataLen)
{
    SSF_REQUIRE(t != NULL);
    SSF_REQUIRE(t->magic == SSF_TLS_TRANSCRIPT_MAGIC);
    SSF_REQUIRE((data != NULL) || (dataLen == 0u));
#if SIZE_MAX > UINT32_MAX
    SSF_REQUIRE(dataLen <= (size_t)UINT32_MAX);
#endif

    switch (t->hmac)
    {
    case SSF_HMAC_HASH_SHA256:
        SSFSHA256Update(&t->ctx.sha256, data, (uint32_t)dataLen);
        break;
    case SSF_HMAC_HASH_SHA384:
        SSFSHA384Update(&t->ctx.sha384, data, (uint32_t)dataLen);
        break;
    default:
        SSF_ASSERT(false);
        break;
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Transcript hash: write the current hash to hashOut without finalizing the running hash.       */
/* --------------------------------------------------------------------------------------------- */
void SSFTLSTranscriptHash(const SSFTLSTranscript_t *t, uint8_t *hashOut, size_t hashSize)
{
    SSF_REQUIRE(t != NULL);
    SSF_REQUIRE(t->magic == SSF_TLS_TRANSCRIPT_MAGIC);
    SSF_REQUIRE(hashOut != NULL);
    SSF_REQUIRE(hashSize >= t->hashLen);

    /* Snapshot: copy context, finalize the copy (leaves original intact) */
    switch (t->hmac)
    {
    case SSF_HMAC_HASH_SHA256:
    {
        SSFSHA2_32Context_t tmp;
        memcpy(&tmp, &t->ctx.sha256, sizeof(tmp));
        SSFSHA256End(&tmp, hashOut, (uint32_t)hashSize);
        break;
    }
    case SSF_HMAC_HASH_SHA384:
    {
        SSFSHA2_64Context_t tmp;
        memcpy(&tmp, &t->ctx.sha384, sizeof(tmp));
        SSFSHA384End(&tmp, hashOut, (uint32_t)hashSize);
        break;
    }
    default:
        SSF_ASSERT(false);
        break;
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Returns the RFC 8446 traffic key length for cipherSuite, or 0 if the suite is unsupported.    */
/* --------------------------------------------------------------------------------------------- */
static size_t _SSFTLSKeySizeForSuite(uint16_t cipherSuite)
{
    switch (cipherSuite)
    {
    case SSF_TLS_CS_AES_128_GCM_SHA256:
    case SSF_TLS_CS_AES_128_CCM_SHA256:
    case SSF_TLS_CS_AES_128_CCM_8_SHA256:
        return 16u;
    case SSF_TLS_CS_AES_256_GCM_SHA384:
    case SSF_TLS_CS_CHACHA20_POLY1305_SHA256:
        return 32u;
    default:
        return 0u;
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Record layer: initialize state                                                                */
/* --------------------------------------------------------------------------------------------- */
void SSFTLSRecordStateInit(SSFTLSRecordState_t *state, uint16_t cipherSuite, const uint8_t *key,
                           size_t keyLen, const uint8_t *iv, size_t ivLen)
{
    SSF_REQUIRE(state != NULL);
    SSF_REQUIRE(state->magic != SSF_TLS_RECORD_MAGIC);
    SSF_REQUIRE(key != NULL);
    SSF_REQUIRE(iv != NULL);
    SSF_REQUIRE(ivLen == SSF_TLS_IV_SIZE);
    SSF_REQUIRE(keyLen <= SSF_TLS_MAX_KEY_SIZE);
    SSF_REQUIRE(_SSFTLSKeySizeForSuite(cipherSuite) != 0u);
    SSF_REQUIRE(keyLen == _SSFTLSKeySizeForSuite(cipherSuite));

    memset(state, 0, sizeof(*state));
    memcpy(state->key, key, keyLen);
    memcpy(state->iv, iv, ivLen);
    state->keyLen = (uint16_t)keyLen;
    state->cipherSuite = cipherSuite;
    state->seqNum = 0;
    state->magic = SSF_TLS_RECORD_MAGIC;
}

/* --------------------------------------------------------------------------------------------- */
/* Securely wipe the traffic key/IV from a record state (call on connection close or rekey).     */
/* --------------------------------------------------------------------------------------------- */
void SSFTLSRecordStateDeInit(SSFTLSRecordState_t *state)
{
    SSF_REQUIRE(state != NULL);
    SSF_REQUIRE(state->magic == SSF_TLS_RECORD_MAGIC);

    SSFCryptSecureZero(state, sizeof(*state));
}

/* --------------------------------------------------------------------------------------------- */
/* Record layer: build per-record nonce = IV XOR pad64(sequence_number)                          */
/* --------------------------------------------------------------------------------------------- */
static void _SSFTLSBuildNonce(const SSFTLSRecordState_t *state, uint8_t nonceOut[SSF_TLS_IV_SIZE])
{
    uint8_t i;

    SSF_REQUIRE(state != NULL);
    SSF_REQUIRE(nonceOut != NULL);

    memcpy(nonceOut, state->iv, SSF_TLS_IV_SIZE);

    /* XOR sequence number (big-endian) into the rightmost 8 bytes of the IV */
    for (i = 0; i < 8u; i++)
    {
        nonceOut[(SSF_TLS_IV_SIZE - 1u) - i] ^= (uint8_t)((state->seqNum >> (i * 8u)) & 0xFFu);
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Returns the AEAD tag size for cipherSuite (16, or 8 for CCM_8), or 0 if unsupported.          */
/* --------------------------------------------------------------------------------------------- */
static size_t _SSFTLSAeadTagSize(uint16_t cipherSuite)
{
    switch (cipherSuite)
    {
    case SSF_TLS_CS_AES_128_GCM_SHA256:
    case SSF_TLS_CS_AES_256_GCM_SHA384:
    case SSF_TLS_CS_AES_128_CCM_SHA256:
    case SSF_TLS_CS_CHACHA20_POLY1305_SHA256:
        return SSF_TLS_AEAD_TAG_SIZE; /* 16 */
    case SSF_TLS_CS_AES_128_CCM_8_SHA256:
        return 8u;
    default:
        return 0u; /* Unsupported */
    }
}

/* --------------------------------------------------------------------------------------------- */
/* If pt fits, encrypts it into a TLS 1.3 record (RFC 8446 5.2) and returns true, else false.    */
/* --------------------------------------------------------------------------------------------- */
bool SSFTLSRecordEncrypt(SSFTLSRecordState_t *state, uint8_t contentType, const uint8_t *pt,
                         size_t ptLen, uint8_t *recordOut, size_t recordSize, size_t *recordLenOut)
{
    size_t tagLen;
    size_t innerLen;
    size_t cipherLen;
    size_t totalLen;
    uint8_t nonce[SSF_TLS_IV_SIZE];
    uint8_t *inner;
    uint8_t *ct;

    SSF_REQUIRE(state != NULL);
    SSF_REQUIRE(state->magic == SSF_TLS_RECORD_MAGIC);
    SSF_REQUIRE(pt != NULL);
    SSF_REQUIRE(recordOut != NULL);
    SSF_REQUIRE(recordLenOut != NULL);
    SSF_REQUIRE(contentType != 0u);
    SSF_REQUIRE((pt == &recordOut[SSF_TLS_RECORD_HEADER_SIZE]) ||
                ((((uintptr_t)pt) + ptLen) <= ((uintptr_t)recordOut)) ||
                (((uintptr_t)pt) >= (((uintptr_t)recordOut) + recordSize)));

    /* Is the sequence number at the RFC 8446 Sec. 5.3 wrap boundary where nonces would repeat? */
    if (state->seqNum == UINT64_MAX) return false;

    tagLen = _SSFTLSAeadTagSize(state->cipherSuite);
    /* Is the cipher suite without a supported AEAD tag size? */
    if (tagLen == 0u) return false;

    /* Is ptLen over the RFC 8446 Sec. 5.1 limit (checked before ptLen + 1 is formed)? */
    if (ptLen > 0x4000u)
    {
        /* Yes, record too large */
        return false;
    }
    /* No, ptLen + 1 cannot wrap */

    innerLen = ptLen + 1u; /* plaintext + inner content type */
    cipherLen = innerLen + tagLen;
    totalLen = SSF_TLS_RECORD_HEADER_SIZE + cipherLen;

    /* Is the record buffer too small, or the ciphertext over the RFC 8446 Sec. 5.2 limit? */
    if (recordSize < totalLen) return false;
    if (cipherLen > (0x4000u + 256u)) return false;

    /* Build the record header, which is the AEAD additional data */
    recordOut[0] = SSF_TLS_CT_APPLICATION; /* Outer type is always application_data */
    recordOut[1] = 0x03u;
    recordOut[2] = 0x03u; /* Legacy version 0x0303 */
    recordOut[3] = (uint8_t)((cipherLen >> 8) & 0xFFu);
    recordOut[4] = (uint8_t)(cipherLen & 0xFFu);

    /* Build inner plaintext: plaintext || content_type */
    inner = &recordOut[SSF_TLS_RECORD_HEADER_SIZE];

    /* Is the plaintext somewhere other than the record body? */
    if (pt != inner)
    {
        /* Yes, copy it in */
        memcpy(inner, pt, ptLen);
    }
    /* No, it is already in place */
    inner[ptLen] = contentType;

    /* Build nonce */
    _SSFTLSBuildNonce(state, nonce);

    /* AEAD encrypt in-place and place the tag of size `tagLen` immediately after. */
    ct = &recordOut[SSF_TLS_RECORD_HEADER_SIZE];
    {
        uint8_t tag[SSF_TLS_AEAD_TAG_SIZE];

        switch (state->cipherSuite)
        {
        case SSF_TLS_CS_AES_128_GCM_SHA256:
        case SSF_TLS_CS_AES_256_GCM_SHA384:
            SSFAESGCMEncrypt(inner, innerLen, nonce, SSF_TLS_IV_SIZE,
                             recordOut, SSF_TLS_RECORD_HEADER_SIZE,
                             state->key, state->keyLen,
                             tag, tagLen, ct, innerLen);
            break;
        case SSF_TLS_CS_AES_128_CCM_SHA256:
        case SSF_TLS_CS_AES_128_CCM_8_SHA256:
            SSFAESCCMEncrypt(inner, innerLen, nonce, SSF_TLS_IV_SIZE,
                             recordOut, SSF_TLS_RECORD_HEADER_SIZE,
                             state->key, state->keyLen,
                             tag, tagLen, ct, innerLen);
            break;
        case SSF_TLS_CS_CHACHA20_POLY1305_SHA256:
            SSFChaCha20Poly1305Encrypt(inner, innerLen, nonce, SSF_TLS_IV_SIZE,
                                       recordOut, SSF_TLS_RECORD_HEADER_SIZE,
                                       state->key, state->keyLen,
                                       tag, tagLen, ct, innerLen);
            break;
        default:
            /* Unreachable: _SSFTLSAeadTagSize rejected this above. */
            return false;
        }
        /* The nonce is write_iv XOR a public sequence number: it reveals the IV */
        SSFCryptSecureZero(nonce, sizeof(nonce));
        memcpy(&ct[innerLen], tag, tagLen);
    }

    state->seqNum++;
    *recordLenOut = totalLen;
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Record layer: decrypt a TLS 1.3 record.                                                       */
/* --------------------------------------------------------------------------------------------- */
bool SSFTLSRecordDecrypt(SSFTLSRecordState_t *state, const uint8_t *hdr, const uint8_t *frag,
                         size_t fragLen, uint8_t *ptOut, size_t ptSize, size_t *ptLenOut,
                         uint8_t *contentTypeOut)
{
    size_t tagLen;
    size_t innerLen;
    uint8_t nonce[SSF_TLS_IV_SIZE];
    const uint8_t *ct;
    const uint8_t *tag;

    SSF_REQUIRE(state != NULL);
    SSF_REQUIRE(state->magic == SSF_TLS_RECORD_MAGIC);
    SSF_REQUIRE(hdr != NULL);
    SSF_REQUIRE(frag != NULL);
    SSF_REQUIRE(ptOut != NULL);
    SSF_REQUIRE(ptLenOut != NULL);
    SSF_REQUIRE(contentTypeOut != NULL);
    SSF_REQUIRE((ptOut == frag) || ((((uintptr_t)ptOut) + ptSize) <= ((uintptr_t)frag)) ||
                (((uintptr_t)ptOut) >= (((uintptr_t)frag) + fragLen)));
    SSF_REQUIRE(((((uintptr_t)ptOut) + ptSize) <= ((uintptr_t)hdr)) ||
                (((uintptr_t)ptOut) >= (((uintptr_t)hdr) + SSF_TLS_RECORD_HEADER_SIZE)));

    /* Is the sequence number at the RFC 8446 Sec. 5.3 wrap boundary where replays could pass? */
    if (state->seqNum == UINT64_MAX) return false;

    tagLen = _SSFTLSAeadTagSize(state->cipherSuite);
    /* Is the cipher suite without a supported AEAD tag size? */
    if (tagLen == 0u) return false;

    /* Is the header type wrong, or its length not the fragment's length? */
    if (hdr[0] != SSF_TLS_CT_APPLICATION) return false;
    if (((((size_t)hdr[3]) << 8) | ((size_t)hdr[4])) != fragLen) return false;

    /* Is the fragment too short for a tag, or over the RFC 8446 Sec. 5.2 limit of 2^14 + 256? */
    if (fragLen < (tagLen + 1u)) return false;
    if (fragLen > (0x4000u + 256u)) return false;

    innerLen = fragLen - tagLen;
    /* Is the inner plaintext over the RFC 8446 Sec. 5.4 limit of 2^14 + 1? */
    if (innerLen > (0x4000u + 1u))
    {
        /* Yes, record overflow */
        return false;
    }
    /* No, is ptOut too small for it? */
    if (ptSize < innerLen) return false;

    ct = frag;
    tag = &ct[innerLen];

    /* Build nonce */
    _SSFTLSBuildNonce(state, nonce);

    /* AEAD decrypt */
    {
        bool ok;

        switch (state->cipherSuite)
        {
        case SSF_TLS_CS_AES_128_GCM_SHA256:
        case SSF_TLS_CS_AES_256_GCM_SHA384:
            ok = SSFAESGCMDecrypt(ct, innerLen, nonce, SSF_TLS_IV_SIZE,
                                  hdr, SSF_TLS_RECORD_HEADER_SIZE,
                                  state->key, state->keyLen,
                                  tag, tagLen, ptOut, innerLen);
            break;
        case SSF_TLS_CS_AES_128_CCM_SHA256:
        case SSF_TLS_CS_AES_128_CCM_8_SHA256:
            ok = SSFAESCCMDecrypt(ct, innerLen, nonce, SSF_TLS_IV_SIZE,
                                  hdr, SSF_TLS_RECORD_HEADER_SIZE,
                                  state->key, state->keyLen,
                                  tag, tagLen, ptOut, innerLen);
            break;
        case SSF_TLS_CS_CHACHA20_POLY1305_SHA256:
            ok = SSFChaCha20Poly1305Decrypt(ct, innerLen, nonce, SSF_TLS_IV_SIZE,
                                             hdr, SSF_TLS_RECORD_HEADER_SIZE,
                                             state->key, state->keyLen,
                                             tag, tagLen, ptOut, innerLen);
            break;
        default:
            /* Unreachable: _SSFTLSAeadTagSize rejected this above. */
            return false;
        }
        /* The nonce is write_iv XOR a public sequence number: it reveals the IV */
        SSFCryptSecureZero(nonce, sizeof(nonce));
        /* Did authentication fail? */
        if (!ok) return false;
    }

    state->seqNum++;

    /* Strip inner content type (last byte of plaintext). Skip zero-padding. */
    {
        size_t i = innerLen;

        /* Is the last remaining byte zero padding? */
        while ((i > 0u) && (ptOut[i - 1u] == 0u))
        {
            /* Yes, skip it */
            i--;
        }
        /* Is the plaintext all padding with no content type? */
        if (i == 0u)
        {
            /* Yes, authentic but invalid (RFC 8446 5.4): report type 0 for unexpected_message */
            *contentTypeOut = 0u;
            *ptLenOut = 0u;
            return true;
        }
        /* No */
        i--;
        *contentTypeOut = ptOut[i];
        *ptLenOut = i;
    }

    return true;
}
