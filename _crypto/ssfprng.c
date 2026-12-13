/* --------------------------------------------------------------------------------------------- */
/* Small System Framework                                                                        */
/*                                                                                               */
/* ssfprng.c                                                                                     */
/* Provides a cryptographically secure capable pseudo random number generator (PRNG).            */
/*                                                                                               */
/* BSD-3-Clause License                                                                          */
/* Copyright 2022 Supurloop Software LLC                                                         */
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
#include <stdbool.h>
#include "ssfport.h"
#include "ssfassert.h"
#include "ssfaes.h"
#include "ssfprng.h"
#include "ssfcrypt.h"
#include "ssfusexport.h"

/* --------------------------------------------------------------------------------------------- */
/* Module defines.                                                                               */
/* --------------------------------------------------------------------------------------------- */
#define SSF_PRNG_MAGIC (0x584C5845)

/* Secret wipes; unit-test builds report each one, after it, to _ssfprngScrubTestHook (N6) */
#if SSF_CONFIG_PRNG_UNIT_TEST == 1
void (*_ssfprngScrubTestHook)(const void *buf, size_t len) = NULL;
#define _SSF_PRNG_WIPE(p, n) do { SSFCryptSecureZero((p), (n)); \
    if (_ssfprngScrubTestHook != NULL) _ssfprngScrubTestHook((p), (n)); } while (0)
#else
#define _SSF_PRNG_WIPE(p, n) SSFCryptSecureZero((p), (n))
#endif

/* AES block cipher matching the effective key size. */
#if SSF_PRNG_KEY_BITS == 256u
#define SSF_PRNG_AES_BLOCK_ENCRYPT SSFAES256BlockEncrypt
#else
#define SSF_PRNG_AES_BLOCK_ENCRYPT SSFAES128BlockEncrypt
#endif

/* --------------------------------------------------------------------------------------------- */
/* Inits or reinits a PRNG context with entropy.                                                 */
/* --------------------------------------------------------------------------------------------- */
void SSFPRNGInitContext(SSFPRNGContext_t *context, const uint8_t *entropy, size_t entropyLen)
{
    SSF_REQUIRE(context != NULL);
    SSF_REQUIRE(entropy != NULL);
    SSF_REQUIRE(entropyLen == SSF_PRNG_ENTROPY_SIZE);

    memcpy(context->entropy, entropy, SSF_PRNG_ENTROPY_SIZE);
    /* The counter starts at zero as documented */
    context->count = 0u;
    context->magic = SSF_PRNG_MAGIC;
}

/* --------------------------------------------------------------------------------------------- */
/* Reseeds context: key_i = AES_key(BE count || 0x03 + i || 0...) XOR entropy_i.                 */
/* --------------------------------------------------------------------------------------------- */
void SSFPRNGReInitContext(SSFPRNGContext_t *context, const uint8_t *entropy, size_t entropyLen)
{
    uint8_t pt[SSF_AES_BLOCK_SIZE];
    uint8_t newKey[SSF_PRNG_ENTROPY_SIZE];
    uint8_t i;
    size_t j;

    SSF_REQUIRE(context != NULL);
    SSF_REQUIRE(context->magic == SSF_PRNG_MAGIC);
    SSF_REQUIRE(entropy != NULL);
    SSF_REQUIRE(entropyLen == SSF_PRNG_ENTROPY_SIZE);

    SSF_PUTU64BE(pt, context->count);
    memset(&pt[sizeof(uint64_t)], 0, SSF_AES_BLOCK_SIZE - sizeof(uint64_t));
    /* Separators 0x03 / 0x04 are unused by output (0x00) and re-key (0x01 / 0x02) under this key */
    for (i = 0; i < (uint8_t)(SSF_PRNG_ENTROPY_SIZE / SSF_AES_BLOCK_SIZE); i++)
    {
        pt[sizeof(uint64_t)] = (uint8_t)(0x03u + i);
        SSF_PRNG_AES_BLOCK_ENCRYPT(pt, sizeof(pt), &newKey[(size_t)i * SSF_AES_BLOCK_SIZE],
                                   SSF_AES_BLOCK_SIZE, context->entropy, SSF_PRNG_ENTROPY_SIZE);
    }
    for (j = 0; j < SSF_PRNG_ENTROPY_SIZE; j++)
    {
        context->entropy[j] = (uint8_t)(newKey[j] ^ entropy[j]);
    }
    context->count = 0u;

    _SSF_PRNG_WIPE(pt, sizeof(pt));
    _SSF_PRNG_WIPE(newKey, sizeof(newKey));
}

/* --------------------------------------------------------------------------------------------- */
/* Deinits a PRNG context.                                                                       */
/* --------------------------------------------------------------------------------------------- */
void SSFPRNGDeInitContext(SSFPRNGContext_t *context)
{
    SSF_REQUIRE(context != NULL);
    SSF_REQUIRE(context->magic == SSF_PRNG_MAGIC);

    _SSF_PRNG_WIPE(context, sizeof(SSFPRNGContext_t));
}

/* --------------------------------------------------------------------------------------------- */
/* Copies 1 to SSF_PRNG_RANDOM_MAX_SIZE bytes of random numbers into user buffer.                */
/* --------------------------------------------------------------------------------------------- */
void SSFPRNGGetRandom(SSFPRNGContext_t *context, uint8_t *randomOut, size_t randomSize)
{
    uint8_t pt[SSF_AES_BLOCK_SIZE];
    uint8_t ct[SSF_AES_BLOCK_SIZE];
    uint8_t newKey[SSF_PRNG_ENTROPY_SIZE];
    uint8_t i;

    SSF_REQUIRE(context != NULL);
    SSF_REQUIRE(randomOut != NULL);
    SSF_REQUIRE((randomSize > 0) && (randomSize <= SSF_PRNG_RANDOM_MAX_SIZE));
    SSF_REQUIRE(context->magic == SSF_PRNG_MAGIC);

    /* Output block: ct = AES_key(BE count || zeros), identical on every host. */
    SSF_PUTU64BE(pt, context->count);
    memset(&pt[sizeof(uint64_t)], 0, SSF_AES_BLOCK_SIZE - sizeof(uint64_t));
    SSF_PRNG_AES_BLOCK_ENCRYPT(pt, sizeof(pt), ct, sizeof(ct), context->entropy,
                               SSF_PRNG_ENTROPY_SIZE);

    /* Copy requested number of random numbers to user buffer */
    memcpy(randomOut, ct, randomSize);

    /* Re-key under the current key, one block per 16 key bytes, separators 0x01 / 0x02 */
    for (i = 0; i < (uint8_t)(SSF_PRNG_ENTROPY_SIZE / SSF_AES_BLOCK_SIZE); i++)
    {
        pt[sizeof(uint64_t)] = (uint8_t)(0x01u + i);
        SSF_PRNG_AES_BLOCK_ENCRYPT(pt, sizeof(pt), &newKey[(size_t)i * SSF_AES_BLOCK_SIZE],
                                   SSF_AES_BLOCK_SIZE, context->entropy, SSF_PRNG_ENTROPY_SIZE);
    }
    memcpy(context->entropy, newKey, SSF_PRNG_ENTROPY_SIZE);
    context->count++;

    /* Scrub stack secrets: count block, output keystream and the copy of the new key. */
    _SSF_PRNG_WIPE(pt, sizeof(pt));
    _SSF_PRNG_WIPE(ct, sizeof(ct));
    _SSF_PRNG_WIPE(newKey, sizeof(newKey));
}

