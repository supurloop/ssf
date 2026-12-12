/* --------------------------------------------------------------------------------------------- */
/* Small System Framework                                                                        */
/*                                                                                               */
/* ssfsha2.c                                                                                     */
/* Provides SHA2 interface: SHA256, SHA224, SHA512, SHA384, SHA512/224, or SHA512/256            */
/*                                                                                               */
/* BSD-3-Clause License                                                                          */
/* Copyright 2021 Supurloop Software LLC                                                         */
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
#include "ssfport.h"
#include "ssfassert.h"
#include "ssfsha2.h"
#include "ssfcrypt.h"
#include "ssfusexport.h"

#if SSF_CONFIG_SHA2_UNIT_TEST == 1
/* Test-only hook fired after each secret local is wiped; NULL in production. */
void (*_ssfsha2ScrubTestHook)(const void *buf, size_t len) = NULL;
#define _SSF_SHA2_SCRUB_HOOK(b) \
    do { if (_ssfsha2ScrubTestHook != NULL) _ssfsha2ScrubTestHook((b), sizeof(b)); } while (0)
#else
#define _SSF_SHA2_SCRUB_HOOK(b) do { } while (0)
#endif /* SSF_CONFIG_SHA2_UNIT_TEST */

/* --------------------------------------------------------------------------------------------- */
/* Local defines                                                                                 */
/* --------------------------------------------------------------------------------------------- */
#define RR(x, n, b) (((x) >> (n)) | ((x) << ((b) - (n))))
#define RR32(x, n) RR(x, n, 32)
#define RR64(x, n) RR(x, n, 64)

#define SSF_SHA256_MIN_PAD_SIZE_BYTES (sizeof(uint64_t) + 1)
#define SSF_SHA256_HASH_SIZE_BYTES (32u)
#define SSF_SHA256_BLOCK_SIZE_BYTES (64u)
#define SSF_SHA256_MIN_PADDABLE_SIZE_BYTES (SSF_SHA256_BLOCK_SIZE_BYTES - \
                                            SSF_SHA256_MIN_PAD_SIZE_BYTES)

#define SSF_SHA512_MIN_PAD_SIZE_BYTES ((sizeof(uint64_t) << 1) + 1)
#define SSF_SHA512_HASH_SIZE_BYTES (64u)
#define SSF_SHA512_INTERNAL_SIZE_BYTES (80u)
#define SSF_SHA512_BLOCK_SIZE_BYTES (128u)
#define SSF_SHA512_MIN_PADDABLE_SIZE_BYTES (SSF_SHA512_BLOCK_SIZE_BYTES - \
                                            SSF_SHA512_MIN_PAD_SIZE_BYTES)

#define SSF_SHA2_32_CONTEXT_MAGIC (0x32C01984ul)
#define SSF_SHA2_64_CONTEXT_MAGIC (0x64C05172ul)

/* --------------------------------------------------------------------------------------------- */
/* Local variables                                                                               */
/* --------------------------------------------------------------------------------------------- */
/* SHA2_32 */
static const uint32_t _SSFSHA2Const32[64] =
{
   0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
   0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
   0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
   0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
   0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
   0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
   0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
   0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
};

/* SHA2_64 */
static const uint64_t _SSFSHA2Const64[SSF_SHA512_INTERNAL_SIZE_BYTES] =
{
    0x428a2f98d728ae22, 0x7137449123ef65cd, 0xb5c0fbcfec4d3b2f, 0xe9b5dba58189dbbc,
    0x3956c25bf348b538, 0x59f111f1b605d019, 0x923f82a4af194f9b, 0xab1c5ed5da6d8118,
    0xd807aa98a3030242, 0x12835b0145706fbe, 0x243185be4ee4b28c, 0x550c7dc3d5ffb4e2,
    0x72be5d74f27b896f, 0x80deb1fe3b1696b1, 0x9bdc06a725c71235, 0xc19bf174cf692694,
    0xe49b69c19ef14ad2, 0xefbe4786384f25e3, 0x0fc19dc68b8cd5b5, 0x240ca1cc77ac9c65,
    0x2de92c6f592b0275, 0x4a7484aa6ea6e483, 0x5cb0a9dcbd41fbd4, 0x76f988da831153b5,
    0x983e5152ee66dfab, 0xa831c66d2db43210, 0xb00327c898fb213f, 0xbf597fc7beef0ee4,
    0xc6e00bf33da88fc2, 0xd5a79147930aa725, 0x06ca6351e003826f, 0x142929670a0e6e70,
    0x27b70a8546d22ffc, 0x2e1b21385c26c926, 0x4d2c6dfc5ac42aed, 0x53380d139d95b3df,
    0x650a73548baf63de, 0x766a0abb3c77b2a8, 0x81c2c92e47edaee6, 0x92722c851482353b,
    0xa2bfe8a14cf10364, 0xa81a664bbc423001, 0xc24b8b70d0f89791, 0xc76c51a30654be30,
    0xd192e819d6ef5218, 0xd69906245565a910, 0xf40e35855771202a, 0x106aa07032bbd1b8,
    0x19a4c116b8d2d0c8, 0x1e376c085141ab53, 0x2748774cdf8eeb99, 0x34b0bcb5e19b48a8,
    0x391c0cb3c5c95a63, 0x4ed8aa4ae3418acb, 0x5b9cca4f7763e373, 0x682e6ff3d6b2b8a3,
    0x748f82ee5defb2fc, 0x78a5636f43172f60, 0x84c87814a1f0ab72, 0x8cc702081a6439ec,
    0x90befffa23631e28, 0xa4506cebde82bde9, 0xbef9a3f7b2c67915, 0xc67178f2e372532b,
    0xca273eceea26619c, 0xd186b8c721c0c207, 0xeada7dd6cde0eb1e, 0xf57d4f7fee6ed178,
    0x06f067aa72176fba, 0x0a637dc5a2c898a6, 0x113f9804bef90dae, 0x1b710b35131c471b,
    0x28db77f523047d84, 0x32caab7b40c72493, 0x3c9ebe0a15c9bebc, 0x431d67c49c100d4c,
    0x4cc5d4becb3e42b6, 0x597f299cfc657e2a, 0x5fcb6fab3ad6faec, 0x6c44198c4a475817
};

/* --------------------------------------------------------------------------------------------- */
/* Computes SHA256 or SHA224 of msg into hashOut.                                                */
/* --------------------------------------------------------------------------------------------- */
void SSFSHA2_32(const uint8_t *msg, uint32_t msgLen, uint8_t *hashOut, uint32_t hashSize,
                uint16_t hashBitSize)
{
    SSFSHA2_32Context_t context;

    SSF_ASSERT((msg != NULL) || (msgLen == 0u));
    SSF_ASSERT(hashOut != NULL);
    SSF_ASSERT((hashBitSize == 256) || (hashBitSize == 224));
    SSF_ASSERT(hashSize >= (uint32_t)(hashBitSize >> 3));

    SSFSHA2_32Begin(&context, hashBitSize);
    SSFSHA2_32Update(&context, msg, msgLen);
    SSFSHA2_32End(&context, hashOut, hashSize);
}

/* --------------------------------------------------------------------------------------------- */
/* Computes SHA512, SHA384, SHA512/224, or SHA512/256 of msg into hashOut.                       */
/* --------------------------------------------------------------------------------------------- */
void SSFSHA2_64(const uint8_t *msg, uint32_t msgLen, uint8_t *hashOut, uint32_t hashSize,
                uint16_t hashBitSize, uint16_t truncationBitSize)
{
    SSFSHA2_64Context_t context;

    SSF_ASSERT((msg != NULL) || (msgLen == 0u));
    SSF_ASSERT(hashOut != NULL);
    SSF_ASSERT(((hashBitSize == 512) && ((truncationBitSize == 0) || (truncationBitSize == 256) ||
                                         (truncationBitSize == 224))) ||
               ((hashBitSize == 384) && (truncationBitSize == 0)));
    /* Is the output untruncated (SHA-512 or SHA-384)? */
    if (((hashBitSize == 512) && (truncationBitSize == 0)) || (hashBitSize == 384))
    {
        /* Yes, hashOut must hold the full hash */
        SSF_ASSERT(hashSize >= (uint32_t)(hashBitSize >> 3));
    }
    else
    {
        /* No, hashOut must hold the truncated hash */
        SSF_ASSERT(hashSize >= (uint32_t)(truncationBitSize >> 3));
    }

    SSFSHA2_64Begin(&context, hashBitSize, truncationBitSize);
    SSFSHA2_64Update(&context, msg, msgLen);
    SSFSHA2_64End(&context, hashOut, hashSize);
}

/* --------------------------------------------------------------------------------------------- */
/* Processes one 64-byte block, updating the SHA256 or SHA224 running hash state hsInOut[0..7].  */
/* --------------------------------------------------------------------------------------------- */
static void _SSFSHA2_32Block(uint32_t *hsInOut, const uint8_t *block)
{
    uint32_t a;
    uint32_t b;
    uint32_t c;
    uint32_t d;
    uint32_t e;
    uint32_t f;
    uint32_t g;
    uint32_t hh;
    uint32_t ch;
    uint32_t temp1;
    uint32_t maj;
    uint32_t temp2;
    uint32_t s0;
    uint32_t s1;
    uint32_t i;
    uint32_t j;
    uint32_t w[SSF_SHA256_BLOCK_SIZE_BYTES];

    /* Big-endian word loads independent of host byte order */
    for (i = 0; i < 16; i++)
    {
        j = i << 2;
        w[i] = SSF_GETU32BE(&block[j]);
    }

    for (i = 16; i < SSF_SHA256_BLOCK_SIZE_BYTES; i++)
    {
        s0 = (RR32(w[i - 15], 7)) ^ (RR32(w[i - 15], 18)) ^ (w[i - 15] >> 3);
        s1 = (RR32(w[i - 2], 17)) ^ (RR32(w[i - 2], 19)) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }

    a = hsInOut[0]; b = hsInOut[1]; c = hsInOut[2]; d = hsInOut[3];
    e = hsInOut[4]; f = hsInOut[5]; g = hsInOut[6]; hh = hsInOut[7];

    for (i = 0; i < SSF_SHA256_BLOCK_SIZE_BYTES; i++)
    {
        s1 = (RR32(e, 6)) ^ (RR32(e, 11)) ^ (RR32(e, 25));
        ch = (e & f) ^ ((~e) & g);
        temp1 = hh + s1 + ch + _SSFSHA2Const32[i] + w[i];
        s0 = (RR32(a, 2)) ^ (RR32(a, 13)) ^ (RR32(a, 22));
        maj = (a & b) ^ (a & c) ^ (b & c);
        temp2 = s0 + maj;

        hh = g; g = f; f = e; e = d + temp1; d = c; c = b; b = a; a = temp1 + temp2;
    }

    hsInOut[0] += a; hsInOut[1] += b; hsInOut[2] += c; hsInOut[3] += d;
    hsInOut[4] += e; hsInOut[5] += f; hsInOut[6] += g; hsInOut[7] += hh;
    SSFCryptSecureZero(w, sizeof(w));
    _SSF_SHA2_SCRUB_HOOK(w);
}

/* --------------------------------------------------------------------------------------------- */
/* Processes one 128-byte block, updating the SHA512/384/512-224/512-256 running hash state.     */
/* --------------------------------------------------------------------------------------------- */
static void _SSFSHA2_64Block(uint64_t *hsInOut, const uint8_t *block)
{
    uint64_t a;
    uint64_t b;
    uint64_t c;
    uint64_t d;
    uint64_t e;
    uint64_t f;
    uint64_t g;
    uint64_t hh;
    uint64_t ch;
    uint64_t temp1;
    uint64_t maj;
    uint64_t temp2;
    uint64_t s0;
    uint64_t s1;
    uint32_t i;
    uint32_t j;
    uint64_t w[SSF_SHA512_INTERNAL_SIZE_BYTES];

    /* Big-endian word loads independent of host byte order */
    for (i = 0; i < 16; i++)
    {
        j = i << 3;
        w[i] = SSF_GETU64BE(&block[j]);
    }

    for (i = 16; i < 80; i++)
    {
        s0 = (RR64(w[i - 15], 1)) ^ (RR64(w[i - 15], 8)) ^ (w[i - 15] >> 7);
        s1 = (RR64(w[i - 2], 19)) ^ (RR64(w[i - 2], 61)) ^ (w[i - 2] >> 6);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }

    a = hsInOut[0]; b = hsInOut[1]; c = hsInOut[2]; d = hsInOut[3];
    e = hsInOut[4]; f = hsInOut[5]; g = hsInOut[6]; hh = hsInOut[7];

    for (i = 0; i < 80; i++)
    {
        s1 = (RR64(e, 14)) ^ (RR64(e, 18)) ^ (RR64(e, 41));
        ch = (e & f) ^ ((~e) & g);
        temp1 = hh + s1 + ch + _SSFSHA2Const64[i] + w[i];
        s0 = (RR64(a, 28)) ^ (RR64(a, 34)) ^ (RR64(a, 39));
        maj = (a & b) ^ (a & c) ^ (b & c);
        temp2 = s0 + maj;

        hh = g; g = f; f = e; e = d + temp1; d = c; c = b; b = a; a = temp1 + temp2;
    }

    hsInOut[0] += a; hsInOut[1] += b; hsInOut[2] += c; hsInOut[3] += d;
    hsInOut[4] += e; hsInOut[5] += f; hsInOut[6] += g; hsInOut[7] += hh;
    SSFCryptSecureZero(w, sizeof(w));
    _SSF_SHA2_SCRUB_HOOK(w);
}

/* SHA-256 and SHA-224 initial hash values (FIPS 180-4 5.3.3, 5.3.2) */
static const uint32_t _SSFSHA2InitHash32[2][8] =
{
    { 0x6a09e667u, 0xbb67ae85u, 0x3c6ef372u, 0xa54ff53au,
      0x510e527fu, 0x9b05688cu, 0x1f83d9abu, 0x5be0cd19u },
    { 0xc1059ed8u, 0x367cd507u, 0x3070dd17u, 0xf70e5939u,
      0xffc00b31u, 0x68581511u, 0x64f98fa7u, 0xbefa4fa4u }
};

/* SHA-512, SHA-384, SHA-512/256 and SHA-512/224 initial hash values (FIPS 180-4 5.3.4-5.3.6) */
static const uint64_t _SSFSHA2InitHash64[4][8] =
{
    { 0x6a09e667f3bcc908ull, 0xbb67ae8584caa73bull, 0x3c6ef372fe94f82bull, 0xa54ff53a5f1d36f1ull,
      0x510e527fade682d1ull, 0x9b05688c2b3e6c1full, 0x1f83d9abfb41bd6bull, 0x5be0cd19137e2179ull },
    { 0xcbbb9d5dc1059ed8ull, 0x629a292a367cd507ull, 0x9159015a3070dd17ull, 0x152fecd8f70e5939ull,
      0x67332667ffc00b31ull, 0x8eb44a8768581511ull, 0xdb0c2e0d64f98fa7ull, 0x47b5481dbefa4fa4ull },
    { 0x22312194FC2BF72Cull, 0x9F555FA3C84C64C2ull, 0x2393B86B6F53B151ull, 0x963877195940EABDull,
      0x96283EE2A88EFFE3ull, 0xBE5E1E2553863992ull, 0x2B0199FC2C85B8AAull, 0x0EB72DDC81C52CA2ull },
    { 0x8C3D37C819544DA2ull, 0x73E1996689DCD4D6ull, 0x1DFAB7AE32FF9C82ull, 0x679DD514582F9FCFull,
      0x0F6D2B697BD44DA8ull, 0x77E36F7304C48942ull, 0x3F9D85A86A1D36C8ull, 0x1112E6AD91D692A1ull }
};

/* --------------------------------------------------------------------------------------------- */
/* Begins a SHA256 or SHA224 incremental hash context.                                           */
/* --------------------------------------------------------------------------------------------- */
void SSFSHA2_32Begin(SSFSHA2_32Context_t *context, uint16_t hashBitSize)
{
    SSF_ASSERT(context != NULL);
    SSF_ASSERT((hashBitSize == 256) || (hashBitSize == 224));

    memset(context, 0, sizeof(SSFSHA2_32Context_t));
    context->hashBitSize = hashBitSize;

    /* Row 0 is SHA-256, row 1 SHA-224 */
    memcpy(context->h, _SSFSHA2InitHash32[(hashBitSize == 256u) ? 0u : 1u], sizeof(context->h));
    context->magic = SSF_SHA2_32_CONTEXT_MAGIC;
}

/* --------------------------------------------------------------------------------------------- */
/* Feeds a chunk of input data into a SHA256 or SHA224 incremental hash context.                 */
/* --------------------------------------------------------------------------------------------- */
void SSFSHA2_32Update(SSFSHA2_32Context_t *context, const uint8_t *msg, uint32_t msgLen)
{
    uint32_t copyLen;

    SSF_ASSERT(context != NULL);
    SSF_ASSERT(context->magic == SSF_SHA2_32_CONTEXT_MAGIC);
    SSF_REQUIRE(context->bufLen < SSF_SHA256_BLOCK_SIZE_BYTES);
    SSF_ASSERT((msg != NULL) || (msgLen == 0));

    while (msgLen > 0)
    {
        copyLen = SSF_SHA256_BLOCK_SIZE_BYTES - context->bufLen;
        if (copyLen > msgLen) copyLen = msgLen;

        memcpy(&context->buf[context->bufLen], msg, copyLen);
        context->bufLen += copyLen;
        SSF_REQUIRE(context->totalBits <= (UINT64_MAX - (((uint64_t)copyLen) << 3)));
        context->totalBits += ((uint64_t)copyLen) << 3;
        msg += copyLen;
        msgLen -= copyLen;

        /* Is the buffer a full block? */
        if (context->bufLen == SSF_SHA256_BLOCK_SIZE_BYTES)
        {
            /* Yes, compress it and empty the buffer */
            _SSFSHA2_32Block(context->h, context->buf);
            context->bufLen = 0;
        }
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Ends a SHA256 or SHA224 incremental hash, writing the digest to hashOut.                      */
/* --------------------------------------------------------------------------------------------- */
void SSFSHA2_32End(SSFSHA2_32Context_t *context, uint8_t *hashOut, uint32_t hashSize)
{
    uint8_t pad[SSF_SHA256_BLOCK_SIZE_BYTES];
    uint64_t totalBits;

    SSF_ASSERT(context != NULL);
    SSF_ASSERT(context->magic == SSF_SHA2_32_CONTEXT_MAGIC);
    SSF_REQUIRE(context->bufLen < SSF_SHA256_BLOCK_SIZE_BYTES);
    SSF_ASSERT(hashOut != NULL);
    SSF_ASSERT(hashSize >= (uint32_t)(context->hashBitSize >> 3));

    totalBits = context->totalBits;

    /* Build final padded block(s) from the partial buffer */
    memcpy(pad, context->buf, context->bufLen);
    memset(&pad[context->bufLen], 0, sizeof(pad) - context->bufLen);

    /* Does the length field no longer fit after the 0x80 byte in this block? */
    if (context->bufLen > SSF_SHA256_MIN_PADDABLE_SIZE_BYTES)
    {
        /* Yes, padding splits across two blocks */
        pad[context->bufLen] = 0x80;
        _SSFSHA2_32Block(context->h, pad);
        memset(pad, 0, sizeof(pad));
    }
    else
    {
        /* No, the 0x80 byte and length share this block */
        pad[context->bufLen] = 0x80;
    }

    /* Append big-endian message bit length in last 8 bytes of pad */
    SSF_PUTU64BE(&pad[SSF_SHA256_BLOCK_SIZE_BYTES - 8], totalBits);
    _SSFSHA2_32Block(context->h, pad);

    /* Accumulate hash into hashOut as big-endian words */
    SSF_PUTU32BE(&hashOut[0], context->h[0]);
    SSF_PUTU32BE(&hashOut[4], context->h[1]);
    SSF_PUTU32BE(&hashOut[8], context->h[2]);
    SSF_PUTU32BE(&hashOut[12], context->h[3]);
    SSF_PUTU32BE(&hashOut[16], context->h[4]);
    SSF_PUTU32BE(&hashOut[20], context->h[5]);
    SSF_PUTU32BE(&hashOut[24], context->h[6]);

    /* Is this full SHA-256 rather than SHA-224? */
    if (context->hashBitSize != 224)
    {
        /* Yes, emit the eighth word */
        SSF_PUTU32BE(&hashOut[28], context->h[7]);
    }
    /* No, SHA-224 stops after seven words */

    /* Zeroize pad -- it holds trailing message bytes and the encoded bit length. */
    SSFCryptSecureZero(pad, sizeof(pad));

    /* Invalidate context to prevent reuse without re-init */
    SSFCryptSecureZero(context, sizeof(SSFSHA2_32Context_t));
}

/* --------------------------------------------------------------------------------------------- */
/* Begins a SHA512, SHA384, SHA512/224, or SHA512/256 incremental hash context.                  */
/* --------------------------------------------------------------------------------------------- */
void SSFSHA2_64Begin(SSFSHA2_64Context_t *context, uint16_t hashBitSize,
                     uint16_t truncationBitSize)
{
    uint8_t row;

    SSF_ASSERT(context != NULL);
    SSF_ASSERT(((hashBitSize == 512) && ((truncationBitSize == 0) || (truncationBitSize == 256) ||
                                         (truncationBitSize == 224))) ||
               ((hashBitSize == 384) && (truncationBitSize == 0)));

    memset(context, 0, sizeof(SSFSHA2_64Context_t));
    context->hashBitSize = hashBitSize;
    context->truncationBitSize = truncationBitSize;

    /* Is it SHA-384? (rows: SHA-512, SHA-384, SHA-512/256, SHA-512/224) */
    if (hashBitSize == 384)
    {
        /* Yes */
        row = 1u;
    }
    /* No, is it SHA-512 untruncated? */
    else if (truncationBitSize == 0)
    {
        /* Yes */
        row = 0u;
    }
    /* No, is it SHA-512/256? */
    else if (truncationBitSize == 256)
    {
        /* Yes */
        row = 2u;
    }
    else
    {
        /* No, SHA-512/224 */
        row = 3u;
    }
    memcpy(context->h, _SSFSHA2InitHash64[row], sizeof(context->h));
    context->magic = SSF_SHA2_64_CONTEXT_MAGIC;
}

/* --------------------------------------------------------------------------------------------- */
/* Feeds a chunk of input data into a SHA512/384/512-224/512-256 incremental hash context.       */
/* --------------------------------------------------------------------------------------------- */
void SSFSHA2_64Update(SSFSHA2_64Context_t *context, const uint8_t *msg, uint32_t msgLen)
{
    uint32_t copyLen;

    SSF_ASSERT(context != NULL);
    SSF_ASSERT(context->magic == SSF_SHA2_64_CONTEXT_MAGIC);
    SSF_REQUIRE(context->bufLen < SSF_SHA512_BLOCK_SIZE_BYTES);
    SSF_ASSERT((msg != NULL) || (msgLen == 0));

    while (msgLen > 0)
    {
        copyLen = SSF_SHA512_BLOCK_SIZE_BYTES - context->bufLen;
        if (copyLen > msgLen) copyLen = msgLen;

        memcpy(&context->buf[context->bufLen], msg, copyLen);
        context->bufLen += copyLen;

        /* Does this chunk carry out of the low 64 bits of the 128-bit length? */
        if (context->totalBits > (UINT64_MAX - (((uint64_t)copyLen) << 3)))
        {
            /* Yes, carry into the high word (FIPS 180-4 Sec. 5.1.2) */
            context->totalBitsHi++;
        }
        /* No, the low word alone holds the count */
        context->totalBits += ((uint64_t)copyLen) << 3;
        msg += copyLen;
        msgLen -= copyLen;

        /* Is the buffer a full block? */
        if (context->bufLen == SSF_SHA512_BLOCK_SIZE_BYTES)
        {
            /* Yes, compress it and empty the buffer */
            _SSFSHA2_64Block(context->h, context->buf);
            context->bufLen = 0;
        }
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Ends a SHA512, SHA384, SHA512/224, or SHA512/256 incremental hash, writing digest to hashOut. */
/* --------------------------------------------------------------------------------------------- */
void SSFSHA2_64End(SSFSHA2_64Context_t *context, uint8_t *hashOut, uint32_t hashSize)
{
    uint8_t pad[SSF_SHA512_BLOCK_SIZE_BYTES];
    uint64_t totalBits;

    SSF_ASSERT(context != NULL);
    SSF_ASSERT(context->magic == SSF_SHA2_64_CONTEXT_MAGIC);
    SSF_REQUIRE(context->bufLen < SSF_SHA512_BLOCK_SIZE_BYTES);
    SSF_ASSERT(hashOut != NULL);
    /* Is the output untruncated (SHA-512 or SHA-384)? */
    if (((context->hashBitSize == 512) && (context->truncationBitSize == 0)) ||
        (context->hashBitSize == 384))
    {
        /* Yes, hashOut must hold the full hash */
        SSF_ASSERT(hashSize >= (uint32_t)(context->hashBitSize >> 3));
    }
    else
    {
        /* No, hashOut must hold the truncated hash */
        SSF_ASSERT(hashSize >= (uint32_t)(context->truncationBitSize >> 3));
    }

    totalBits = context->totalBits;

    /* Build final padded block(s) from the partial buffer */
    memcpy(pad, context->buf, context->bufLen);
    memset(&pad[context->bufLen], 0, sizeof(pad) - context->bufLen);

    /* Does the length field no longer fit after the 0x80 byte in this block? */
    if (context->bufLen > SSF_SHA512_MIN_PADDABLE_SIZE_BYTES)
    {
        /* Yes, padding splits across two blocks */
        pad[context->bufLen] = 0x80;
        _SSFSHA2_64Block(context->h, pad);
        memset(pad, 0, sizeof(pad));
    }
    else
    {
        /* No, the 0x80 byte and length share this block */
        pad[context->bufLen] = 0x80;
    }

    /* Append the 128-bit big-endian message bit length in the last 16 bytes of pad */
    SSF_PUTU64BE(&pad[SSF_SHA512_BLOCK_SIZE_BYTES - 16], context->totalBitsHi);
    SSF_PUTU64BE(&pad[SSF_SHA512_BLOCK_SIZE_BYTES - 8], totalBits);
    _SSFSHA2_64Block(context->h, pad);

    /* Accumulate hash into hashOut as big-endian words */
    SSF_PUTU64BE(&hashOut[0], context->h[0]);

    SSF_PUTU64BE(&hashOut[8], context->h[1]);
    SSF_PUTU64BE(&hashOut[16], context->h[2]);

    /* Is this SHA-512/224? */
    if (context->truncationBitSize == 224)
    {
        /* Yes, only the high 32 bits of the fourth word are output */
        SSF_PUTU32BE(&hashOut[24], (uint32_t)(context->h[3] >> 32));
    }
    else
    {
        /* No, the whole fourth word is output */
        SSF_PUTU64BE(&hashOut[24], context->h[3]);
    }

    /* Is the output longer than 256 bits (SHA-384 or SHA-512)? */
    if (context->truncationBitSize == 0)
    {
        /* Yes, words five and six */
        SSF_PUTU64BE(&hashOut[32], context->h[4]);
        SSF_PUTU64BE(&hashOut[40], context->h[5]);
    }
    /* No, SHA-512/224 and SHA-512/256 stop at four words */

    /* Is this untruncated SHA-512? */
    if ((context->hashBitSize == 512) && (context->truncationBitSize == 0))
    {
        /* Yes, words seven and eight */
        SSF_PUTU64BE(&hashOut[48], context->h[6]);
        SSF_PUTU64BE(&hashOut[56], context->h[7]);
    }
    /* No, SHA-384 stops at six words */

    /* Zeroize pad -- it holds trailing message bytes and the encoded bit length. */
    SSFCryptSecureZero(pad, sizeof(pad));

    /* Invalidate context to prevent reuse without re-init */
    SSFCryptSecureZero(context, sizeof(SSFSHA2_64Context_t));
}

