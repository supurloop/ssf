/* --------------------------------------------------------------------------------------------- */
/* Small System Framework                                                                        */
/*                                                                                               */
/* ssfsha3.c                                                                                     */
/* Provides SHA-3 interface: Keccak-f[1600] permutation (FIPS 202)                               */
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
#include "ssfport.h"
#include "ssfassert.h"
#include "ssfsha3.h"
#include "ssfcrypt.h"

#if (SSF_SHA3_CONFIG_ENABLE != 0u) && (SSF_SHA3_CONFIG_ENABLE != 1u)
#error SSF_SHA3_CONFIG_ENABLE must be 0 or 1.
#endif

#if SSF_SHA3_CONFIG_ENABLE == 1

#if SSF_CONFIG_SHA3_UNIT_TEST == 1
/* Test-only hook fired after each secret local is wiped; NULL in production. */
void (*_SSFSHA3ScrubTestHook)(const void *buf, size_t len) = NULL;
#define _SSF_SHA3_SCRUB_HOOK(b) \
    do { if (_SSFSHA3ScrubTestHook != NULL) _SSFSHA3ScrubTestHook(&(b), sizeof(b)); } while (0)
#else
#define _SSF_SHA3_SCRUB_HOOK(b) do { } while (0)
#endif /* SSF_CONFIG_SHA3_UNIT_TEST */

/* --------------------------------------------------------------------------------------------- */
/* Local defines                                                                                 */
/* --------------------------------------------------------------------------------------------- */
#define SSF_SHA3_ROUNDS (24u)
#define SSF_SHA3_PI_CYCLE_LANES (24u)

/* Rotates a 64-bit lane left by n, 1 <= n <= 63. */
#define SSF_SHA3_ROL64(v, n) (((v) << (n)) | ((v) >> (64u - (n))))

/* Permutation temporaries, wiped once per permutation. */
typedef struct
{
    uint64_t c[5];
    uint64_t row[5];
    uint64_t carry;
} _SSFSHA3Temp_t;

/* --------------------------------------------------------------------------------------------- */
/* Local constants (FIPS 202 Algorithms 2, 3, 5 and 6)                                          */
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

/* (x + k) mod 5 for x + k in 0..9, so column and row indexing needs no division. */
static const uint8_t _SSFSHA3Mod5[10] = { 0u, 1u, 2u, 3u, 4u, 0u, 1u, 2u, 3u, 4u };

/* --------------------------------------------------------------------------------------------- */
/* Applies round ir of Keccak-p[1600]: theta, rho, pi, chi, iota.                                */
/* --------------------------------------------------------------------------------------------- */
static void _SSFSHA3Round(uint64_t *a, _SSFSHA3Temp_t *t, uint8_t ir)
{
    uint8_t x;
    uint8_t y;
    uint8_t i;
    uint64_t d;
    uint64_t next;

    /* Theta: XOR each lane with the parities of two neighboring columns */
    for (x = 0; x < 5u; x++)
    {
        t->c[x] = a[x] ^ a[x + 5u] ^ a[x + 10u] ^ a[x + 15u] ^ a[x + 20u];
    }
    for (x = 0; x < 5u; x++)
    {
        d = t->c[_SSFSHA3Mod5[x + 4u]] ^ SSF_SHA3_ROL64(t->c[_SSFSHA3Mod5[x + 1u]], 1u);
        for (y = 0; y < 25u; y += 5u)
        {
            a[x + y] ^= d;
        }
    }

    /* Rho and pi: move each lane along the single 24-lane pi cycle, rotating it as it moves */
    t->carry = a[1];
    for (i = 0; i < SSF_SHA3_PI_CYCLE_LANES; i++)
    {
        next = a[_SSFSHA3Pi[i]];
        a[_SSFSHA3Pi[i]] = SSF_SHA3_ROL64(t->carry, _SSFSHA3Rho[i]);
        t->carry = next;
    }

    /* Chi: nonlinear mix along each row */
    for (y = 0; y < 25u; y += 5u)
    {
        for (x = 0; x < 5u; x++)
        {
            t->row[x] = a[y + x];
        }
        for (x = 0; x < 5u; x++)
        {
            a[y + x] = t->row[x] ^
                       ((~t->row[_SSFSHA3Mod5[x + 1u]]) & t->row[_SSFSHA3Mod5[x + 2u]]);
        }
    }

    /* Iota: break symmetry with the round constant */
    a[0] ^= _SSFSHA3RC[ir];
}

/* --------------------------------------------------------------------------------------------- */
/* Applies Keccak-f[1600] (24 rounds) to the state, then wipes the temporaries.                  */
/* --------------------------------------------------------------------------------------------- */
static void _SSFSHA3KeccakF1600(uint64_t *a)
{
    _SSFSHA3Temp_t t;
    uint8_t ir;

    for (ir = 0; ir < SSF_SHA3_ROUNDS; ir++)
    {
        _SSFSHA3Round(a, &t, ir);
    }
    SSFCryptSecureZero(&t, sizeof(t));
    _SSF_SHA3_SCRUB_HOOK(t);
}

/* --------------------------------------------------------------------------------------------- */
/* Applies the Keccak-f[1600] permutation to a 25-lane state in place.                           */
/* --------------------------------------------------------------------------------------------- */
void SSFSHA3KeccakF1600(uint64_t state[SSF_SHA3_STATE_LANES])
{
    SSF_REQUIRE(state != NULL);

    _SSFSHA3KeccakF1600(state);
}

#if SSF_CONFIG_SHA3_UNIT_TEST == 1
/* --------------------------------------------------------------------------------------------- */
/* Unit test seam: applies one round ir to the state.                                            */
/* --------------------------------------------------------------------------------------------- */
void _SSFSHA3UTRound(uint64_t state[SSF_SHA3_STATE_LANES], uint8_t ir)
{
    _SSFSHA3Temp_t t;

    SSF_REQUIRE(state != NULL);
    SSF_REQUIRE(ir < SSF_SHA3_ROUNDS);

    _SSFSHA3Round(state, &t, ir);
    SSFCryptSecureZero(&t, sizeof(t));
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
