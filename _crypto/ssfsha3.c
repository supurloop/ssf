/* --------------------------------------------------------------------------------------------- */
/* Small System Framework                                                                        */
/*                                                                                               */
/* ssfsha3.c                                                                                     */
/* Provides SHA-3 interface: Keccak-f[1600], sponge, SHA3-224..512, SHAKE (FIPS 202)             */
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
#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include "ssfport.h"
#include "ssfassert.h"
#include "ssfsha3.h"
#include "ssfcrypt.h"

#if (SSF_SHA3_CONFIG_ENABLE != 0u) && (SSF_SHA3_CONFIG_ENABLE != 1u)
#error SSF_SHA3_CONFIG_ENABLE must be 0 or 1.
#endif

#if (SSF_SHA3_CONFIG_FAST_PERMUTATION != 0u) && (SSF_SHA3_CONFIG_FAST_PERMUTATION != 1u)
#error SSF_SHA3_CONFIG_FAST_PERMUTATION must be 0 or 1.
#endif

#if SSF_SHA3_CONFIG_ENABLE == 1

/* Permutation forms built: the configured one, and both in unit-test builds */
#define SSF_SHA3_BUILD_COMPACT ((SSF_SHA3_CONFIG_FAST_PERMUTATION == 0u) || \
                                (SSF_CONFIG_SHA3_UNIT_TEST == 1))
#define SSF_SHA3_BUILD_FAST ((SSF_SHA3_CONFIG_FAST_PERMUTATION == 1u) || \
                             (SSF_CONFIG_SHA3_UNIT_TEST == 1))

#if SSF_CONFIG_SHA3_UNIT_TEST == 1
/* Test-only hook fired after each secret local is wiped; NULL in production. */
void (*_ssfsha3ScrubTestHook)(const void *buf, size_t len) = NULL;
#define _SSF_SHA3_SCRUB_HOOK(b) \
    do { if (_ssfsha3ScrubTestHook != NULL) _ssfsha3ScrubTestHook(&(b), sizeof(b)); } while (0)
#else
#define _SSF_SHA3_SCRUB_HOOK(b) do { } while (0)
#endif /* SSF_CONFIG_SHA3_UNIT_TEST */

/* --------------------------------------------------------------------------------------------- */
/* Local defines                                                                                 */
/* --------------------------------------------------------------------------------------------- */
#define SSF_SHA3_ROUNDS (24u)
#define SSF_SHA3_LANE_BYTE_SIZE (8u)
#define SSF_SHA3_PAD_LAST_BIT (0x80u)
#define SSF_SHA3_CONTEXT_MAGIC (0x53484133ul)

/* Rotates a 64-bit lane left by n, 1 <= n <= 63. */
#define SSF_SHA3_ROL64(v, n) (((v) << (n)) | ((v) >> (64u - (n))))

#if SSF_SHA3_BUILD_COMPACT
/* Compact permutation temporaries, wiped once per permutation. */
typedef struct
{
    uint64_t c[5];
    uint64_t row[2];
    uint64_t carry;
} _SSFSHA3Temp_t;
#endif /* SSF_SHA3_BUILD_COMPACT */

#if SSF_SHA3_BUILD_FAST
/* Fast permutation temporaries: the second state, wiped once per permutation. */
typedef struct
{
    uint64_t e[SSF_SHA3_STATE_LANES];
} _SSFSHA3FastTemp_t;
#endif /* SSF_SHA3_BUILD_FAST */

/* --------------------------------------------------------------------------------------------- */
/* Local constants (FIPS 202 Algorithms 2, 3, 5 and 6)                                           */
/* --------------------------------------------------------------------------------------------- */
/* RC[ir] for rounds ir = 0..23 (Algorithm 6). */
static const uint64_t _SSFSHA3RC[SSF_SHA3_ROUNDS] =
{
    0x0000000000000001ull, 0x0000000000008082ull, 0x800000000000808Aull, 0x8000000080008000ull,
    0x000000000000808Bull, 0x0000000080000001ull, 0x8000000080008081ull, 0x8000000000008009ull,
    0x000000000000008Aull, 0x0000000000000088ull, 0x0000000080008009ull, 0x000000008000000Aull,
    0x000000008000808Bull, 0x800000000000008Bull, 0x8000000000008089ull, 0x8000000000008003ull,
    0x8000000000008002ull, 0x8000000000000080ull, 0x000000000000800Aull, 0x800000008000000Aull,
    0x8000000080008081ull, 0x8000000000008080ull, 0x0000000080000001ull, 0x8000000080008008ull
};

#if SSF_SHA3_BUILD_COMPACT
#define SSF_SHA3_PI_CYCLE_LANES (24u)

/* Rho rotation of the t-th lane of the walk from (1, 0): (t + 1)(t + 2) / 2 mod 64 (Alg. 2). */
static const uint8_t _SSFSHA3Rho[SSF_SHA3_PI_CYCLE_LANES] =
{
    1u, 3u, 6u, 10u, 15u, 21u, 28u, 36u, 45u, 55u, 2u, 14u,
    27u, 41u, 56u, 8u, 25u, 43u, 62u, 18u, 39u, 61u, 20u, 44u
};

/* Index x + 5y to which pi moves the t-th lane of the walk: (x, y) -> (y, 2x + 3y) (Alg. 3). */
static const uint8_t _SSFSHA3Pi[SSF_SHA3_PI_CYCLE_LANES] =
{
    10u, 7u, 11u, 17u, 18u, 3u, 5u, 16u, 8u, 21u, 24u, 4u,
    15u, 23u, 19u, 13u, 12u, 2u, 20u, 14u, 22u, 9u, 6u, 1u
};

/* (x + k) mod 5 for x + k in 0..9, so theta's column indexing needs no division. */
static const uint8_t _SSFSHA3Mod5[10] = { 0u, 1u, 2u, 3u, 4u, 0u, 1u, 2u, 3u, 4u };

/* --------------------------------------------------------------------------------------------- */
/* Applies round ir of Keccak-p[1600]: theta, rho, pi, chi, iota.                                */
/* --------------------------------------------------------------------------------------------- */
static void _SSFSHA3Round(uint64_t *aInOut, _SSFSHA3Temp_t *t, uint8_t ir)
{
    uint32_t x;
    uint32_t y;
    uint32_t i;
    uint32_t n;
    uint32_t lo;
    uint32_t hi;
    uint32_t swap;
    uint64_t d;
    uint64_t next;

    /* Theta: XOR each lane with the parities of two neighboring columns */
    for (x = 0; x < 5u; x++)
    {
        t->c[x] = aInOut[x] ^ aInOut[x + 5u] ^ aInOut[x + 10u] ^ aInOut[x + 15u] ^ aInOut[x + 20u];
    }
    for (x = 0; x < 5u; x++)
    {
        d = t->c[_SSFSHA3Mod5[x + 4u]] ^ SSF_SHA3_ROL64(t->c[_SSFSHA3Mod5[x + 1u]], 1u);
        aInOut[x] ^= d;
        aInOut[x + 5u] ^= d;
        aInOut[x + 10u] ^= d;
        aInOut[x + 15u] ^= d;
        aInOut[x + 20u] ^= d;
    }

    /* Rho and pi: move each lane along the single 24-lane pi cycle, rotating it as it moves. */
    /* The lane is rotated as two 32-bit halves: a 64-bit rotate by an amount read from a    */
    /* table is slow on 32-bit cores.                                                        */
    t->carry = aInOut[1];
    for (i = 0; i < SSF_SHA3_PI_CYCLE_LANES; i++)
    {
        next = aInOut[_SSFSHA3Pi[i]];
        lo = (uint32_t)t->carry;
        hi = (uint32_t)(t->carry >> 32);
        n = _SSFSHA3Rho[i];

        /* Is the rotation 32 bits or more? */
        if ((n & 32u) != 0u)
        {
            /* Yes, swap the halves, which rotates by 32 */
            swap = lo;
            lo = hi;
            hi = swap;
        }

        /* Rotate by the amount left, 1 to 31: no rho amount is a multiple of 32 */
        n &= 31u;
        aInOut[_SSFSHA3Pi[i]] = (((uint64_t)((hi << n) | (lo >> (32u - n)))) << 32) |
                           ((lo << n) | (hi >> (32u - n)));
        t->carry = next;
    }

    /* Chi: nonlinear mix along each row, in place; only the first two lanes are needed again */
    for (y = 0; y < 25u; y += 5u)
    {
        t->row[0] = aInOut[y];
        t->row[1] = aInOut[y + 1u];
        aInOut[y] ^= (~aInOut[y + 1u]) & aInOut[y + 2u];
        aInOut[y + 1u] ^= (~aInOut[y + 2u]) & aInOut[y + 3u];
        aInOut[y + 2u] ^= (~aInOut[y + 3u]) & aInOut[y + 4u];
        aInOut[y + 3u] ^= (~aInOut[y + 4u]) & t->row[0];
        aInOut[y + 4u] ^= (~t->row[0]) & t->row[1];
    }

    /* Iota: break symmetry with the round constant */
    aInOut[0] ^= _SSFSHA3RC[ir];
}

/* --------------------------------------------------------------------------------------------- */
/* Applies Keccak-f[1600] (24 compact rounds) to the state, then wipes the temporaries.          */
/* --------------------------------------------------------------------------------------------- */
static void _SSFSHA3KeccakF1600Compact(uint64_t *aInOut)
{
    _SSFSHA3Temp_t t;
    uint8_t ir;

    for (ir = 0; ir < SSF_SHA3_ROUNDS; ir++)
    {
        _SSFSHA3Round(aInOut, &t, ir);
    }
    SSFCryptSecureZero(&t, sizeof(t));
    _SSF_SHA3_SCRUB_HOOK(t);
}
#endif /* SSF_SHA3_BUILD_COMPACT */

#if SSF_SHA3_BUILD_FAST
/* --------------------------------------------------------------------------------------------- */
/* Applies round ir of Keccak-p[1600] from a into eOut: theta, rho, pi and chi fused, then iota. */
/* --------------------------------------------------------------------------------------------- */
static void _SSFSHA3FastRound(const uint64_t *a, uint64_t *eOut, uint8_t ir)
{
    uint64_t c0;
    uint64_t c1;
    uint64_t c2;
    uint64_t c3;
    uint64_t c4;
    uint64_t d0;
    uint64_t d1;
    uint64_t d2;
    uint64_t d3;
    uint64_t d4;
    uint64_t b0;
    uint64_t b1;
    uint64_t b2;
    uint64_t b3;
    uint64_t b4;

    /* Theta: the parity of each column, then the value XORed into each column */
    c0 = a[0] ^ a[5] ^ a[10] ^ a[15] ^ a[20];
    c1 = a[1] ^ a[6] ^ a[11] ^ a[16] ^ a[21];
    c2 = a[2] ^ a[7] ^ a[12] ^ a[17] ^ a[22];
    c3 = a[3] ^ a[8] ^ a[13] ^ a[18] ^ a[23];
    c4 = a[4] ^ a[9] ^ a[14] ^ a[19] ^ a[24];
    d0 = c4 ^ SSF_SHA3_ROL64(c1, 1u);
    d1 = c0 ^ SSF_SHA3_ROL64(c2, 1u);
    d2 = c1 ^ SSF_SHA3_ROL64(c3, 1u);
    d3 = c2 ^ SSF_SHA3_ROL64(c4, 1u);
    d4 = c3 ^ SSF_SHA3_ROL64(c0, 1u);

    /* Row 0: theta, rho and pi gather its five lanes; then chi and iota */
    b0 = (a[0] ^ d0);
    b1 = SSF_SHA3_ROL64((a[6] ^ d1), 44u);
    b2 = SSF_SHA3_ROL64((a[12] ^ d2), 43u);
    b3 = SSF_SHA3_ROL64((a[18] ^ d3), 21u);
    b4 = SSF_SHA3_ROL64((a[24] ^ d4), 14u);
    eOut[0] = (b0 ^ ((~b1) & b2)) ^ _SSFSHA3RC[ir];
    eOut[1] = b1 ^ ((~b2) & b3);
    eOut[2] = b2 ^ ((~b3) & b4);
    eOut[3] = b3 ^ ((~b4) & b0);
    eOut[4] = b4 ^ ((~b0) & b1);

    /* Row 1: theta, rho and pi gather its five lanes; then chi */
    b0 = SSF_SHA3_ROL64((a[3] ^ d3), 28u);
    b1 = SSF_SHA3_ROL64((a[9] ^ d4), 20u);
    b2 = SSF_SHA3_ROL64((a[10] ^ d0), 3u);
    b3 = SSF_SHA3_ROL64((a[16] ^ d1), 45u);
    b4 = SSF_SHA3_ROL64((a[22] ^ d2), 61u);
    eOut[5] = b0 ^ ((~b1) & b2);
    eOut[6] = b1 ^ ((~b2) & b3);
    eOut[7] = b2 ^ ((~b3) & b4);
    eOut[8] = b3 ^ ((~b4) & b0);
    eOut[9] = b4 ^ ((~b0) & b1);

    /* Row 2: theta, rho and pi gather its five lanes; then chi */
    b0 = SSF_SHA3_ROL64((a[1] ^ d1), 1u);
    b1 = SSF_SHA3_ROL64((a[7] ^ d2), 6u);
    b2 = SSF_SHA3_ROL64((a[13] ^ d3), 25u);
    b3 = SSF_SHA3_ROL64((a[19] ^ d4), 8u);
    b4 = SSF_SHA3_ROL64((a[20] ^ d0), 18u);
    eOut[10] = b0 ^ ((~b1) & b2);
    eOut[11] = b1 ^ ((~b2) & b3);
    eOut[12] = b2 ^ ((~b3) & b4);
    eOut[13] = b3 ^ ((~b4) & b0);
    eOut[14] = b4 ^ ((~b0) & b1);

    /* Row 3: theta, rho and pi gather its five lanes; then chi */
    b0 = SSF_SHA3_ROL64((a[4] ^ d4), 27u);
    b1 = SSF_SHA3_ROL64((a[5] ^ d0), 36u);
    b2 = SSF_SHA3_ROL64((a[11] ^ d1), 10u);
    b3 = SSF_SHA3_ROL64((a[17] ^ d2), 15u);
    b4 = SSF_SHA3_ROL64((a[23] ^ d3), 56u);
    eOut[15] = b0 ^ ((~b1) & b2);
    eOut[16] = b1 ^ ((~b2) & b3);
    eOut[17] = b2 ^ ((~b3) & b4);
    eOut[18] = b3 ^ ((~b4) & b0);
    eOut[19] = b4 ^ ((~b0) & b1);

    /* Row 4: theta, rho and pi gather its five lanes; then chi */
    b0 = SSF_SHA3_ROL64((a[2] ^ d2), 62u);
    b1 = SSF_SHA3_ROL64((a[8] ^ d3), 55u);
    b2 = SSF_SHA3_ROL64((a[14] ^ d4), 39u);
    b3 = SSF_SHA3_ROL64((a[15] ^ d0), 41u);
    b4 = SSF_SHA3_ROL64((a[21] ^ d1), 2u);
    eOut[20] = b0 ^ ((~b1) & b2);
    eOut[21] = b1 ^ ((~b2) & b3);
    eOut[22] = b2 ^ ((~b3) & b4);
    eOut[23] = b3 ^ ((~b4) & b0);
    eOut[24] = b4 ^ ((~b0) & b1);
}

/* --------------------------------------------------------------------------------------------- */
/* Applies Keccak-f[1600] (12 pairs of fused rounds) to the state, then wipes the temporaries.   */
/* --------------------------------------------------------------------------------------------- */
static void _SSFSHA3KeccakF1600Fast(uint64_t *aInOut)
{
    _SSFSHA3FastTemp_t t;
    uint8_t ir;

    for (ir = 0; ir < SSF_SHA3_ROUNDS; ir += 2u)
    {
        _SSFSHA3FastRound(aInOut, t.e, ir);
        _SSFSHA3FastRound(t.e, aInOut, (uint8_t)(ir + 1u));
    }
    SSFCryptSecureZero(&t, sizeof(t));
    _SSF_SHA3_SCRUB_HOOK(t);
}
#endif /* SSF_SHA3_BUILD_FAST */

#if SSF_SHA3_CONFIG_FAST_PERMUTATION == 1u
#define _SSFSHA3KeccakF1600(a) _SSFSHA3KeccakF1600Fast(a)
#else
#define _SSFSHA3KeccakF1600(a) _SSFSHA3KeccakF1600Compact(a)
#endif

/* --------------------------------------------------------------------------------------------- */
/* Applies the Keccak-f[1600] permutation to a 25-lane state in place.                           */
/* --------------------------------------------------------------------------------------------- */
void SSFSHA3KeccakF1600(uint64_t stateInOut[SSF_SHA3_STATE_LANES])
{
    SSF_REQUIRE(stateInOut != NULL);

    _SSFSHA3KeccakF1600(stateInOut);
}

/* --------------------------------------------------------------------------------------------- */
/* XORs bytes into the rate part of the state, permuting each time the rate fills.               */
/* --------------------------------------------------------------------------------------------- */
static void _SSFSHA3AbsorbBytes(SSFSHA3Context_t *context, const uint8_t *msg, size_t msgLen)
{
    uint64_t *state = context->state;
    uint8_t pos = context->pos;
    uint8_t rate = context->rate;

    /* XOR in single bytes up to the next lane boundary */
    while ((msgLen > 0u) && ((pos & 7u) != 0u))
    {
        state[pos >> 3] ^= ((uint64_t)*msg) << (8u * (pos & 7u));
        pos++;
        msg++;
        msgLen--;
    }

    /* Did those bytes fill the rate part of the state? */
    if (pos == rate)
    {
        /* Yes, permute and start a new block */
        _SSFSHA3KeccakF1600(state);
        pos = 0;
    }

    /* XOR in whole little-endian lanes; the position is on a lane boundary or no input is left */
    while (msgLen >= SSF_SHA3_LANE_BYTE_SIZE)
    {
        state[pos >> 3] ^= ((uint64_t)msg[0]) | (((uint64_t)msg[1]) << 8) |
                           (((uint64_t)msg[2]) << 16) | (((uint64_t)msg[3]) << 24) |
                           (((uint64_t)msg[4]) << 32) | (((uint64_t)msg[5]) << 40) |
                           (((uint64_t)msg[6]) << 48) | (((uint64_t)msg[7]) << 56);
        pos = (uint8_t)(pos + SSF_SHA3_LANE_BYTE_SIZE);
        msg += SSF_SHA3_LANE_BYTE_SIZE;
        msgLen -= SSF_SHA3_LANE_BYTE_SIZE;

        /* Is the rate part of the state full? */
        if (pos == rate)
        {
            /* Yes, permute and start a new block */
            _SSFSHA3KeccakF1600(state);
            pos = 0;
        }
    }

    /* XOR in the bytes left; they are short of a lane, so they cannot fill the rate */
    while (msgLen > 0u)
    {
        state[pos >> 3] ^= ((uint64_t)*msg) << (8u * (pos & 7u));
        pos++;
        msg++;
        msgLen--;
    }
    context->pos = pos;
}

/* --------------------------------------------------------------------------------------------- */
/* Applies pad10*1 with the domain bits (FIPS 202 B.2), permutes and switches to squeezing.      */
/* --------------------------------------------------------------------------------------------- */
static void _SSFSHA3Pad(SSFSHA3Context_t *context)
{
    uint8_t last = (uint8_t)(context->rate - 1u);

    context->state[context->pos >> 3] ^=
        ((uint64_t)context->domain) << (8u * (context->pos & 7u));
    context->state[last >> 3] ^= ((uint64_t)SSF_SHA3_PAD_LAST_BIT) << (8u * (last & 7u));
    _SSFSHA3KeccakF1600(context->state);
    context->pos = 0;
    context->squeezing = 1u;
}

/* --------------------------------------------------------------------------------------------- */
/* Copies bytes out of the rate part of the state, permuting each time the rate is used up.      */
/* --------------------------------------------------------------------------------------------- */
static void _SSFSHA3SqueezeBytes(SSFSHA3Context_t *context, uint8_t *hashOut, size_t hashSize)
{
    uint64_t *state = context->state;
    uint64_t lane;
    uint8_t pos = context->pos;
    uint8_t rate = context->rate;

    while (hashSize > 0u)
    {
        /* Has all of the rate part been output? */
        if (pos == rate)
        {
            /* Yes, permute for the next block */
            _SSFSHA3KeccakF1600(state);
            pos = 0;
        }

        /* Is the position on a lane boundary with room for a whole lane of output? */
        if (((pos & 7u) == 0u) && (hashSize >= SSF_SHA3_LANE_BYTE_SIZE))
        {
            /* Yes, write a whole little-endian lane */
            lane = state[pos >> 3];
            hashOut[0] = (uint8_t)lane;
            hashOut[1] = (uint8_t)(lane >> 8);
            hashOut[2] = (uint8_t)(lane >> 16);
            hashOut[3] = (uint8_t)(lane >> 24);
            hashOut[4] = (uint8_t)(lane >> 32);
            hashOut[5] = (uint8_t)(lane >> 40);
            hashOut[6] = (uint8_t)(lane >> 48);
            hashOut[7] = (uint8_t)(lane >> 56);
            pos = (uint8_t)(pos + SSF_SHA3_LANE_BYTE_SIZE);
            hashOut += SSF_SHA3_LANE_BYTE_SIZE;
            hashSize -= SSF_SHA3_LANE_BYTE_SIZE;
        }
        else
        {
            /* No, write one byte from its place in its lane */
            *hashOut = (uint8_t)(state[pos >> 3] >> (8u * (pos & 7u)));
            pos++;
            hashOut++;
            hashSize--;
        }
    }
    context->pos = pos;
}

/* --------------------------------------------------------------------------------------------- */
/* Zeroes the whole context, which also invalidates it.                                          */
/* --------------------------------------------------------------------------------------------- */
static void _SSFSHA3Wipe(SSFSHA3Context_t *context)
{
    SSFCryptSecureZero(context, sizeof(SSFSHA3Context_t));
    _SSF_SHA3_SCRUB_HOOK(*context);
}

/* --------------------------------------------------------------------------------------------- */
/* Starts a sponge with the given rate in bytes and domain byte (domain bits and first pad bit). */
/* --------------------------------------------------------------------------------------------- */
void SSFSHA3SpongeBegin(SSFSHA3Context_t *context, size_t rateSize, uint8_t domain)
{
    SSF_REQUIRE(context != NULL);
    SSF_REQUIRE((rateSize >= SSF_SHA3_LANE_BYTE_SIZE) &&
                (rateSize <= SSF_SHA3_SPONGE_MAX_RATE_BYTE_SIZE));
    SSF_REQUIRE((rateSize % SSF_SHA3_LANE_BYTE_SIZE) == 0u);
    SSF_REQUIRE((domain != 0u) && (domain < SSF_SHA3_PAD_LAST_BIT));

    memset(context, 0, sizeof(SSFSHA3Context_t));
    context->rate = (uint8_t)rateSize;
    context->domain = domain;
    context->magic = SSF_SHA3_CONTEXT_MAGIC;
}

/* --------------------------------------------------------------------------------------------- */
/* Absorbs input into a sponge that has not started squeezing.                                   */
/* --------------------------------------------------------------------------------------------- */
void SSFSHA3SpongeAbsorb(SSFSHA3Context_t *context, const uint8_t *msg, size_t msgLen)
{
    SSF_REQUIRE(context != NULL);
    SSF_REQUIRE((msg != NULL) || (msgLen == 0u));
    SSF_REQUIRE(context->magic == SSF_SHA3_CONTEXT_MAGIC);
    SSF_REQUIRE(context->digestSize == 0u);
    SSF_REQUIRE(context->squeezing == 0u);

    _SSFSHA3AbsorbBytes(context, msg, msgLen);
}

/* --------------------------------------------------------------------------------------------- */
/* Squeezes output from a sponge, padding first if it is still absorbing.                        */
/* --------------------------------------------------------------------------------------------- */
void SSFSHA3SpongeSqueeze(SSFSHA3Context_t *context, uint8_t *hashOut, size_t hashSize)
{
    SSF_REQUIRE(context != NULL);
    SSF_REQUIRE((hashOut != NULL) || (hashSize == 0u));
    SSF_REQUIRE(context->magic == SSF_SHA3_CONTEXT_MAGIC);
    SSF_REQUIRE(context->digestSize == 0u);

    /* Is the sponge still absorbing? */
    if (context->squeezing == 0u)
    {
        /* Yes, pad the input and switch to squeezing */
        _SSFSHA3Pad(context);
    }
    _SSFSHA3SqueezeBytes(context, hashOut, hashSize);
}

/* --------------------------------------------------------------------------------------------- */
/* Ends a sponge and wipes its context.                                                          */
/* --------------------------------------------------------------------------------------------- */
void SSFSHA3SpongeDeInit(SSFSHA3Context_t *context)
{
    SSF_REQUIRE(context != NULL);
    SSF_REQUIRE(context->magic == SSF_SHA3_CONTEXT_MAGIC);

    _SSFSHA3Wipe(context);
}

/* --------------------------------------------------------------------------------------------- */
/* Starts an incremental SHA3-224, SHA3-256, SHA3-384 or SHA3-512 hash.                          */
/* --------------------------------------------------------------------------------------------- */
void SSFSHA3Begin(SSFSHA3Context_t *context, uint16_t hashBitSize)
{
    SSF_REQUIRE(context != NULL);
    SSF_REQUIRE((hashBitSize == 224u) || (hashBitSize == 256u) || (hashBitSize == 384u) ||
                (hashBitSize == 512u));

    SSFSHA3SpongeBegin(context, SSF_SHA3_STATE_BYTE_SIZE - (hashBitSize / 4u),
                       SSF_SHA3_DOMAIN_SHA3);
    context->digestSize = (uint16_t)(hashBitSize / 8u);
}

/* --------------------------------------------------------------------------------------------- */
/* Feeds a chunk of input into an incremental SHA-3 hash.                                        */
/* --------------------------------------------------------------------------------------------- */
void SSFSHA3Update(SSFSHA3Context_t *context, const uint8_t *msg, size_t msgLen)
{
    SSF_REQUIRE(context != NULL);
    SSF_REQUIRE((msg != NULL) || (msgLen == 0u));
    SSF_REQUIRE(context->magic == SSF_SHA3_CONTEXT_MAGIC);
    SSF_REQUIRE(context->digestSize != 0u);
    SSF_REQUIRE(context->squeezing == 0u);

    _SSFSHA3AbsorbBytes(context, msg, msgLen);
}

/* --------------------------------------------------------------------------------------------- */
/* Finishes an incremental SHA-3 hash, writes the digest and wipes the context.                  */
/* --------------------------------------------------------------------------------------------- */
void SSFSHA3End(SSFSHA3Context_t *context, uint8_t *hashOut, size_t hashSize)
{
    SSF_REQUIRE(context != NULL);
    SSF_REQUIRE(hashOut != NULL);
    SSF_REQUIRE(context->magic == SSF_SHA3_CONTEXT_MAGIC);
    SSF_REQUIRE(context->digestSize != 0u);
    SSF_REQUIRE(context->squeezing == 0u);
    SSF_REQUIRE(hashSize >= context->digestSize);

    _SSFSHA3Pad(context);
    _SSFSHA3SqueezeBytes(context, hashOut, context->digestSize);
    _SSFSHA3Wipe(context);
}

/* --------------------------------------------------------------------------------------------- */
/* Computes SHA3-224, SHA3-256, SHA3-384 or SHA3-512 of a message in one call.                   */
/* --------------------------------------------------------------------------------------------- */
void SSFSHA3(const uint8_t *msg, size_t msgLen, uint8_t *hashOut, size_t hashSize,
             uint16_t hashBitSize)
{
    SSFSHA3Context_t context;

    SSF_REQUIRE(msg != NULL);
    SSF_REQUIRE(hashOut != NULL);
    SSF_REQUIRE((hashBitSize == 224u) || (hashBitSize == 256u) || (hashBitSize == 384u) ||
                (hashBitSize == 512u));
    SSF_REQUIRE(hashSize >= (size_t)(hashBitSize / 8u));

    SSFSHA3Begin(&context, hashBitSize);
    SSFSHA3Update(&context, msg, msgLen);
    SSFSHA3End(&context, hashOut, hashSize);
}

/* --------------------------------------------------------------------------------------------- */
/* Computes SHAKE128 or SHAKE256 of a message, writing outLen bytes of output, in one call.      */
/* --------------------------------------------------------------------------------------------- */
void SSFSHA3Shake(const uint8_t *msg, size_t msgLen, uint8_t *hashOut, size_t hashLen,
                  uint16_t securityBits)
{
    SSFSHA3Context_t context;

    SSF_REQUIRE(msg != NULL);
    SSF_REQUIRE(hashOut != NULL);
    SSF_REQUIRE(hashLen > 0u);
    SSF_REQUIRE((securityBits == 128u) || (securityBits == 256u));

    SSFSHA3SpongeBegin(&context, SSF_SHA3_STATE_BYTE_SIZE - (securityBits / 4u),
                       SSF_SHA3_DOMAIN_SHAKE);
    SSFSHA3SpongeAbsorb(&context, msg, msgLen);
    SSFSHA3SpongeSqueeze(&context, hashOut, hashLen);
    SSFSHA3SpongeDeInit(&context);
}

#if SSF_CONFIG_SHA3_UNIT_TEST == 1
/* --------------------------------------------------------------------------------------------- */
/* Unit test seam: applies one round ir to the state.                                            */
/* --------------------------------------------------------------------------------------------- */
void _SSFSHA3UTRound(uint64_t stateInOut[SSF_SHA3_STATE_LANES], uint8_t ir)
{
    _SSFSHA3UTRoundForm(stateInOut, ir, SSF_SHA3_CONFIG_FAST_PERMUTATION);
}

/* --------------------------------------------------------------------------------------------- */
/* Unit test seam: applies one round ir of the compact (fast 0) or fused (fast 1) form.          */
/* --------------------------------------------------------------------------------------------- */
void _SSFSHA3UTRoundForm(uint64_t stateInOut[SSF_SHA3_STATE_LANES], uint8_t ir, uint8_t fast)
{
    _SSFSHA3Temp_t t;
    _SSFSHA3FastTemp_t f;

    SSF_REQUIRE(stateInOut != NULL);
    SSF_REQUIRE(ir < SSF_SHA3_ROUNDS);
    SSF_REQUIRE(fast <= 1u);

    /* Is the fused form wanted? */
    if (fast == 1u)
    {
        /* Yes, round into the second state and copy it back */
        _SSFSHA3FastRound(stateInOut, f.e, ir);
        memcpy(stateInOut, f.e, sizeof(f.e));
    }
    else
    {
        /* No, compact round in place */
        _SSFSHA3Round(stateInOut, &t, ir);
    }
    SSFCryptSecureZero(&t, sizeof(t));
    SSFCryptSecureZero(&f, sizeof(f));
}

/* --------------------------------------------------------------------------------------------- */
/* Unit test seam: applies the compact (fast 0) or fused (fast 1) Keccak-f[1600].                */
/* --------------------------------------------------------------------------------------------- */
void _SSFSHA3UTKeccakF1600Form(uint64_t stateInOut[SSF_SHA3_STATE_LANES], uint8_t fast)
{
    SSF_REQUIRE(stateInOut != NULL);
    SSF_REQUIRE(fast <= 1u);

    /* Is the fused form wanted? */
    if (fast == 1u)
    {
        /* Yes */
        _SSFSHA3KeccakF1600Fast(stateInOut);
    }
    else
    {
        /* No */
        _SSFSHA3KeccakF1600Compact(stateInOut);
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Unit test seam: returns the module's constant tables.                                         */
/* --------------------------------------------------------------------------------------------- */
void _SSFSHA3UTGetTables(const uint64_t **rcOut, const uint8_t **rhoOut, const uint8_t **piOut)
{
    SSF_REQUIRE(rcOut != NULL);
    SSF_REQUIRE(rhoOut != NULL);
    SSF_REQUIRE(piOut != NULL);

    *rcOut = _SSFSHA3RC;
    *rhoOut = _SSFSHA3Rho;
    *piOut = _SSFSHA3Pi;
}
#endif /* SSF_CONFIG_SHA3_UNIT_TEST */
#endif /* SSF_SHA3_CONFIG_ENABLE */
