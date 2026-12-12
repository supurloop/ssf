/* --------------------------------------------------------------------------------------------- */
/* Small System Framework                                                                        */
/*                                                                                               */
/* ssfhmac.c                                                                                     */
/* Provides HMAC (RFC 2104) keyed-hash message authentication code implementation.               */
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
#include "ssfhmac.h"
#include "ssfcrypt.h"
#include "ssfusexport.h"

/* --------------------------------------------------------------------------------------------- */
/* Module defines.                                                                               */
/* --------------------------------------------------------------------------------------------- */
#define SSF_HMAC_CONTEXT_MAGIC (0x484D4143ul) /* 'HMAC' -- set by Begin, cleared by DeInit. */

/* Compile-time bounds checks via typedef-array idiom (size becomes -1 on failure). */
typedef char _ssf_hmac_sa_block_sha1_256_fits[(64u  <= SSF_HMAC_MAX_BLOCK_SIZE)  ? 1 : -1];
typedef char _ssf_hmac_sa_block_sha384_512_fits[(128u <= SSF_HMAC_MAX_BLOCK_SIZE) ? 1 : -1];
typedef char _ssf_hmac_sa_hash_max_fits[(64u  <= SSF_HMAC_MAX_HASH_SIZE)         ? 1 : -1];
#if SSF_HMAC_CONFIG_ENABLE_SHA3 == 1
typedef char _ssf_hmac_sa_block_sha3_fits[(144u <= SSF_HMAC_MAX_BLOCK_SIZE) ? 1 : -1];
/* The SHA-3 context must not enlarge the hash union (sized by the SHA-512 context). */
typedef char _ssf_hmac_sa_sha3_ctx_fits[(sizeof(SSFSHA3Context_t) <= sizeof(SSFSHA2_64Context_t)) ?
                                        1 : -1];
#endif

/* --------------------------------------------------------------------------------------------- */
/* Returns the block size in bytes for the given hash algorithm.                                 */
/* --------------------------------------------------------------------------------------------- */
static size_t _SSFHMACGetBlockSize(SSFHMACHash_t hash)
{
    SSF_REQUIRE((hash > SSF_HMAC_HASH_MIN) && (hash < SSF_HMAC_HASH_MAX));

    switch (hash)
    {
    case SSF_HMAC_HASH_SHA1:   return 64u;
    case SSF_HMAC_HASH_SHA256: return 64u;
    case SSF_HMAC_HASH_SHA384: return 128u;
    case SSF_HMAC_HASH_SHA512: return 128u;
#if SSF_HMAC_CONFIG_ENABLE_SHA3 == 1
    case SSF_HMAC_HASH_SHA3_224: return SSF_SHA3_224_RATE_BYTE_SIZE;
    case SSF_HMAC_HASH_SHA3_256: return SSF_SHA3_256_RATE_BYTE_SIZE;
    case SSF_HMAC_HASH_SHA3_384: return SSF_SHA3_384_RATE_BYTE_SIZE;
    case SSF_HMAC_HASH_SHA3_512: return SSF_SHA3_512_RATE_BYTE_SIZE;
#endif
    default: SSF_ASSERT(false); return 0;
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Returns the output (hash) size in bytes for the given hash algorithm.                         */
/* --------------------------------------------------------------------------------------------- */
size_t SSFHMACGetHashSize(SSFHMACHash_t hash)
{
    SSF_REQUIRE((hash > SSF_HMAC_HASH_MIN) && (hash < SSF_HMAC_HASH_MAX));

    switch (hash)
    {
    case SSF_HMAC_HASH_SHA1:   return 20u;
    case SSF_HMAC_HASH_SHA256: return 32u;
    case SSF_HMAC_HASH_SHA384: return 48u;
    case SSF_HMAC_HASH_SHA512: return 64u;
#if SSF_HMAC_CONFIG_ENABLE_SHA3 == 1
    case SSF_HMAC_HASH_SHA3_224: return SSF_SHA3_224_BYTE_SIZE;
    case SSF_HMAC_HASH_SHA3_256: return SSF_SHA3_256_BYTE_SIZE;
    case SSF_HMAC_HASH_SHA3_384: return SSF_SHA3_384_BYTE_SIZE;
    case SSF_HMAC_HASH_SHA3_512: return SSF_SHA3_512_BYTE_SIZE;
#endif
    default: SSF_ASSERT(false); return 0;
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Hash dispatch: Begin                                                                          */
/* --------------------------------------------------------------------------------------------- */
static void _SSFHMACHashBegin(SSFHMACContext_t *ctx)
{
    SSF_REQUIRE(ctx != NULL);
    SSF_REQUIRE((ctx->hash > SSF_HMAC_HASH_MIN) && (ctx->hash < SSF_HMAC_HASH_MAX));

    switch (ctx->hash)
    {
    case SSF_HMAC_HASH_SHA1:   SSFSHA1Begin(&ctx->hashCtx.sha1);     break;
    case SSF_HMAC_HASH_SHA256: SSFSHA256Begin(&ctx->hashCtx.sha2_32); break;
    case SSF_HMAC_HASH_SHA384: SSFSHA2_64Begin(&ctx->hashCtx.sha2_64, 384, 0); break;
    case SSF_HMAC_HASH_SHA512: SSFSHA512Begin(&ctx->hashCtx.sha2_64); break;
#if SSF_HMAC_CONFIG_ENABLE_SHA3 == 1
    case SSF_HMAC_HASH_SHA3_224: SSFSHA3Begin(&ctx->hashCtx.sha3, 224); break;
    case SSF_HMAC_HASH_SHA3_256: SSFSHA3Begin(&ctx->hashCtx.sha3, 256); break;
    case SSF_HMAC_HASH_SHA3_384: SSFSHA3Begin(&ctx->hashCtx.sha3, 384); break;
    case SSF_HMAC_HASH_SHA3_512: SSFSHA3Begin(&ctx->hashCtx.sha3, 512); break;
#endif
    default: SSF_ASSERT(false); break;
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Hash dispatch: feed a single chunk whose length already fits in uint32_t.                     */
/* --------------------------------------------------------------------------------------------- */
static void _SSFHMACHashUpdateChunk(SSFHMACContext_t *ctx, const uint8_t *data, uint32_t dataLen)
{
    SSF_REQUIRE(ctx != NULL);
    SSF_REQUIRE((ctx->hash > SSF_HMAC_HASH_MIN) && (ctx->hash < SSF_HMAC_HASH_MAX));
    SSF_REQUIRE((data != NULL) || (dataLen == 0u));

    switch (ctx->hash)
    {
    case SSF_HMAC_HASH_SHA1:   SSFSHA1Update(&ctx->hashCtx.sha1, data, dataLen); break;
    case SSF_HMAC_HASH_SHA256: SSFSHA256Update(&ctx->hashCtx.sha2_32, data, dataLen); break;
    case SSF_HMAC_HASH_SHA384: SSFSHA2_64Update(&ctx->hashCtx.sha2_64, data, dataLen); break;
    case SSF_HMAC_HASH_SHA512: SSFSHA512Update(&ctx->hashCtx.sha2_64, data, dataLen); break;
#if SSF_HMAC_CONFIG_ENABLE_SHA3 == 1
    case SSF_HMAC_HASH_SHA3_224:
    case SSF_HMAC_HASH_SHA3_256:
    case SSF_HMAC_HASH_SHA3_384:
    case SSF_HMAC_HASH_SHA3_512: SSFSHA3Update(&ctx->hashCtx.sha3, data, dataLen); break;
#endif
    default: SSF_ASSERT(false); break;
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Hash dispatch: chunk a size_t-sized input into uint32_t-bounded SHA Update calls.             */
/* --------------------------------------------------------------------------------------------- */
static void _SSFHMACHashUpdate(SSFHMACContext_t *ctx, const uint8_t *data, size_t dataLen)
{
    SSF_REQUIRE(ctx != NULL);
    SSF_REQUIRE((ctx->hash > SSF_HMAC_HASH_MIN) && (ctx->hash < SSF_HMAC_HASH_MAX));
    SSF_REQUIRE((data != NULL) || (dataLen == 0u));

#if SIZE_MAX > UINT32_MAX
    /* On 64-bit size_t hosts, peel off UINT32_MAX-sized chunks (loop never runs on 32-bit). */
    while (dataLen > (size_t)UINT32_MAX)
    {
        _SSFHMACHashUpdateChunk(ctx, data, UINT32_MAX);
        data += (size_t)UINT32_MAX;
        dataLen -= (size_t)UINT32_MAX;
    }
#endif
    /* Is there data left to hash? */
    if (dataLen > 0u)
    {
        /* Yes, hash the remainder in one chunk */
        _SSFHMACHashUpdateChunk(ctx, data, (uint32_t)dataLen);
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Hash dispatch: End                                                                            */
/* --------------------------------------------------------------------------------------------- */
static void _SSFHMACHashEnd(SSFHMACContext_t *ctx, uint8_t *hashOut, size_t hashSize)
{
    SSF_REQUIRE(ctx != NULL);
    SSF_REQUIRE((ctx->hash > SSF_HMAC_HASH_MIN) && (ctx->hash < SSF_HMAC_HASH_MAX));
    SSF_REQUIRE(hashOut != NULL);

    switch (ctx->hash)
    {
    case SSF_HMAC_HASH_SHA1:
        SSFSHA1End(&ctx->hashCtx.sha1, hashOut);
        break;
    case SSF_HMAC_HASH_SHA256:
        SSFSHA256End(&ctx->hashCtx.sha2_32, hashOut, (uint32_t)hashSize);
        break;
    case SSF_HMAC_HASH_SHA384:
        SSFSHA2_64End(&ctx->hashCtx.sha2_64, hashOut, (uint32_t)hashSize);
        break;
    case SSF_HMAC_HASH_SHA512:
        SSFSHA512End(&ctx->hashCtx.sha2_64, hashOut, (uint32_t)hashSize);
        break;
#if SSF_HMAC_CONFIG_ENABLE_SHA3 == 1
    case SSF_HMAC_HASH_SHA3_224:
    case SSF_HMAC_HASH_SHA3_256:
    case SSF_HMAC_HASH_SHA3_384:
    case SSF_HMAC_HASH_SHA3_512:
        SSFSHA3End(&ctx->hashCtx.sha3, hashOut, hashSize);
        break;
#endif
    default: SSF_ASSERT(false); break;
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Initializes an incremental HMAC context (RFC 2104 steps 1-4).                                 */
/* --------------------------------------------------------------------------------------------- */
void SSFHMACBegin(SSFHMACContext_t *ctx, SSFHMACHash_t hash, const uint8_t *key, size_t keyLen)
{
    size_t blockSize;
    size_t hashSize;
    uint8_t keyPrime[SSF_HMAC_MAX_BLOCK_SIZE];
    uint8_t iKeyPad[SSF_HMAC_MAX_BLOCK_SIZE];
    size_t i;

    SSF_REQUIRE(ctx != NULL);
    SSF_REQUIRE(ctx->magic == 0u);
    SSF_REQUIRE(key != NULL);
    SSF_REQUIRE(keyLen > 0u);
    SSF_REQUIRE((hash > SSF_HMAC_HASH_MIN) && (hash < SSF_HMAC_HASH_MAX));

    ctx->hash = hash;
    blockSize = _SSFHMACGetBlockSize(hash);
    hashSize = SSFHMACGetHashSize(hash);

    /* Step 1: K' is the zero-padded key, or its hash if the key is longer than blockSize */
    memset(keyPrime, 0, blockSize);
    /* Is the key longer than the block size? */
    if (keyLen > blockSize)
    {
        /* Yes, hash it to K' of length hashSize */
        SSFHMACContext_t tmpCtx;
        tmpCtx.hash = hash;
        _SSFHMACHashBegin(&tmpCtx);
        _SSFHMACHashUpdate(&tmpCtx, key, keyLen);
        _SSFHMACHashEnd(&tmpCtx, keyPrime, hashSize);
    }
    else
    {
        /* No, K' is the key zero-padded */
        memcpy(keyPrime, key, keyLen);
    }

/* Disable false positive Visual Studio Code Analysis warning */
#ifdef _WIN32
#pragma warning(push)
#pragma warning(disable:6385)
#endif
    /* Step 2: Compute iKeyPad = K' XOR 0x36 and oKeyPad = K' XOR 0x5C */
    for (i = 0; i < blockSize; i++)
    {
        iKeyPad[i] = keyPrime[i] ^ 0x36u;
        ctx->oKeyPad[i] = keyPrime[i] ^ 0x5Cu;
    }
#ifdef _WIN32
#pragma warning(pop)
#endif

    /* Step 3: Start the inner hash: H(iKeyPad || ...) */
    _SSFHMACHashBegin(ctx);
    _SSFHMACHashUpdate(ctx, iKeyPad, blockSize);

    /* Zeroize key-derived stack state. oKeyPad lives in ctx until SSFHMACEnd. */
    SSFCryptSecureZero(keyPrime, sizeof(keyPrime));
    SSFCryptSecureZero(iKeyPad, sizeof(iKeyPad));

    /* Mark the context valid last so any earlier assert leaves magic unset. */
    ctx->magic = SSF_HMAC_CONTEXT_MAGIC;
}

/* --------------------------------------------------------------------------------------------- */
/* Feeds message data into the HMAC computation.                                                 */
/* --------------------------------------------------------------------------------------------- */
void SSFHMACUpdate(SSFHMACContext_t *ctx, const uint8_t *data, size_t dataLen)
{
    SSF_REQUIRE(ctx != NULL);
    SSF_REQUIRE(ctx->magic == SSF_HMAC_CONTEXT_MAGIC);
    SSF_REQUIRE((data != NULL) || (dataLen == 0));

    _SSFHMACHashUpdate(ctx, data, dataLen);
}

/* --------------------------------------------------------------------------------------------- */
/* Finalizes the HMAC computation and produces the MAC output (RFC 2104 steps 5-7).              */
/* --------------------------------------------------------------------------------------------- */
void SSFHMACEnd(SSFHMACContext_t *ctx, uint8_t *macOut, size_t macSize)
{
    size_t blockSize;
    size_t hashSize;
    uint8_t innerHash[SSF_HMAC_MAX_HASH_SIZE];

    SSF_REQUIRE(ctx != NULL);
    SSF_REQUIRE(ctx->magic == SSF_HMAC_CONTEXT_MAGIC);
    SSF_REQUIRE(macOut != NULL);

    hashSize = SSFHMACGetHashSize(ctx->hash);
    blockSize = _SSFHMACGetBlockSize(ctx->hash);

    /* Strict equality: HMAC writes exactly hashSize; truncation is the caller's job. */
    SSF_REQUIRE(macSize == hashSize);

    /* Step 5: Finalize the inner hash */
    _SSFHMACHashEnd(ctx, innerHash, hashSize);

    /* Step 6: Compute the outer hash: H(oKeyPad || innerHash) */
    _SSFHMACHashBegin(ctx);
    _SSFHMACHashUpdate(ctx, ctx->oKeyPad, blockSize);
    _SSFHMACHashUpdate(ctx, innerHash, hashSize);

    /* Step 7: Finalize the outer hash */
    _SSFHMACHashEnd(ctx, macOut, macSize);

    /* innerHash and oKeyPad are derived from the key: clear them now, not at DeInit */
    SSFCryptSecureZero(innerHash, sizeof(innerHash));
    SSFCryptSecureZero(ctx->oKeyPad, sizeof(ctx->oKeyPad));
}

/* --------------------------------------------------------------------------------------------- */
/* Securely zeroize an HMAC context.                                                             */
/* --------------------------------------------------------------------------------------------- */
void SSFHMACDeInit(SSFHMACContext_t *ctx)
{
    SSF_REQUIRE(ctx != NULL);
    SSF_REQUIRE(ctx->magic == SSF_HMAC_CONTEXT_MAGIC);
    SSFCryptSecureZero(ctx, sizeof(*ctx));
}

/* --------------------------------------------------------------------------------------------- */
/* Single-call HMAC.                                                                             */
/* --------------------------------------------------------------------------------------------- */
bool SSFHMAC(SSFHMACHash_t hash, const uint8_t *key, size_t keyLen, const uint8_t *msg,
             size_t msgLen, uint8_t *macOut, size_t macSize)
{
    SSFHMACContext_t ctx = {0};

    SSF_REQUIRE(key != NULL);
    SSF_REQUIRE(keyLen > 0u);
    SSF_REQUIRE((msg != NULL) || (msgLen == 0));
    SSF_REQUIRE(macOut != NULL);
    SSF_REQUIRE((hash > SSF_HMAC_HASH_MIN) && (hash < SSF_HMAC_HASH_MAX));
    SSF_REQUIRE(macSize == SSFHMACGetHashSize(hash));

    SSFHMACBegin(&ctx, hash, key, keyLen);
    SSFHMACUpdate(&ctx, msg, msgLen);
    SSFHMACEnd(&ctx, macOut, macSize);
    SSFHMACDeInit(&ctx);
    return true;
}

#if SSF_CONFIG_HMAC_UNIT_TEST == 1
/* --------------------------------------------------------------------------------------------- */
/* Test hook: feed data through the chunking loop with a caller-supplied chunk max.              */
/* --------------------------------------------------------------------------------------------- */
void _SSFHMACTestHookUpdateChunked(SSFHMACContext_t *ctx, const uint8_t *data, size_t dataLen,
                                   uint32_t chunkMax)
{
    SSF_REQUIRE(ctx != NULL);
    SSF_REQUIRE(ctx->magic == SSF_HMAC_CONTEXT_MAGIC);
    SSF_REQUIRE((data != NULL) || (dataLen == 0));
    SSF_REQUIRE(chunkMax > 0u);

    while (dataLen > 0u)
    {
        uint32_t chunk;
        if (dataLen > (size_t)chunkMax)
        {
            chunk = chunkMax;
        }
        else
        {
            chunk = (uint32_t)dataLen;
        }
        _SSFHMACHashUpdateChunk(ctx, data, chunk);
        data += chunk;
        dataLen -= chunk;
    }
}
#endif /* SSF_CONFIG_HMAC_UNIT_TEST */

