/* --------------------------------------------------------------------------------------------- */
/* Small System Framework                                                                        */
/*                                                                                               */
/* ssfx25519.c                                                                                   */
/* Provides X25519 Diffie-Hellman key exchange implementation (RFC 7748).                        */
/* GF(2^255-19) arithmetic from ssffe25519 (shared with ssfed25519) plus local add / sub.        */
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
#include <string.h>
#include "ssfassert.h"
#include "ssffe25519.h"
#include "ssfx25519.h"
#include "ssfcrypt.h"
#include "ssfusexport.h"

/* Secret wipes; unit-test builds report each one, after it, to _ssfx25519ScrubTestHook (N6) */
#if SSF_CONFIG_X25519_UNIT_TEST == 1
void (*_ssfx25519ScrubTestHook)(const void *buf, size_t len) = NULL;
#define _SSF_X25519_WIPE(p, n) do { SSFCryptSecureZero((p), (n)); \
    if (_ssfx25519ScrubTestHook != NULL) _ssfx25519ScrubTestHook((p), (n)); } while (0)
#else
#define _SSF_X25519_WIPE(p, n) SSFCryptSecureZero((p), (n))
#endif

/* --------------------------------------------------------------------------------------------- */
/* Field arithmetic: GF(2^255 - 19); add, sub, import and small multiply (rest in ssffe25519)    */
/* --------------------------------------------------------------------------------------------- */

/* --------------------------------------------------------------------------------------------- */
/* rOut = a + b mod p, fully reduced, in constant time; needs a + b below 2^257 - 38.            */
/* --------------------------------------------------------------------------------------------- */
static void _SSFX25519FeAdd(SSFFE25519_t *rOut, const SSFFE25519_t *a, const SSFFE25519_t *b)
{
    uint64_t carry = 0;
    uint8_t i;

    for (i = 0; i < 8u; i++)
    {
        carry += (uint64_t)a->v[i] + (uint64_t)b->v[i];
        rOut->v[i] = (uint32_t)carry;
        carry >>= 32;
    }
    /* 2^256 mod p = 38; one fold suffices as the ladder's sums of reduced values stay in range */
    {
        uint64_t c = SSF_CT_MUL32(38u, carry);
        for (i = 0; i < 8u; i++)
        {
            c += (uint64_t)rOut->v[i];
            rOut->v[i] = (uint32_t)c;
            c >>= 32;
        }
    }

    /* Fully reduce so output is in [0, p). */
    SSFFE25519Reduce(rOut);
}

/* --------------------------------------------------------------------------------------------- */
/* rOut = a - b mod p, fully reduced; the borrow fold is branch-free (constant time).            */
/* --------------------------------------------------------------------------------------------- */
static void _SSFX25519FeSub(SSFFE25519_t *rOut, const SSFFE25519_t *a, const SSFFE25519_t *b)
{
    uint64_t borrow = 0;
    uint64_t carry = 0;
    uint8_t i;

    for (i = 0; i < 8u; i++)
    {
        uint64_t diff = ((uint64_t)a->v[i] - (uint64_t)b->v[i]) - borrow;
        rOut->v[i] = (uint32_t)diff;
        borrow = (diff >> 63) & 1u;
    }

    /* Conditionally add 2p: borrow is 0 or 1, so the addend is 2 * p.v[i] under its mask. */
    {
        uint32_t mask = 0u - (uint32_t)borrow;

        SSF_CT_VALUE_BARRIER(mask);
        for (i = 0; i < 8u; i++)
        {
            carry += (uint64_t)rOut->v[i] + (2u * (uint64_t)(SSFFE25519Prime.v[i] & mask));
            rOut->v[i] = (uint32_t)carry;
            carry >>= 32;
        }
    }

    /* Fully reduce so output is in [0, p) (Wycheproof tcId 57 depends on it). */
    SSFFE25519Reduce(rOut);
}

/* --------------------------------------------------------------------------------------------- */
/* rOut = a * c mod p, fully reduced, where c is a small uint32_t constant.                      */
/* --------------------------------------------------------------------------------------------- */
static void _SSFX25519FeMulSmall(SSFFE25519_t *rOut, const SSFFE25519_t *a, uint32_t c)
{
    uint64_t carry = 0;
    uint8_t i;

    for (i = 0; i < 8u; i++)
    {
        carry += SSF_CT_MUL32(a->v[i], c);
        rOut->v[i] = (uint32_t)carry;
        carry >>= 32;
    }

    /* Fold carry * 38 back unconditionally (2^256 = 38 mod p), twice; the second cannot carry */
    {
        uint64_t c2 = SSF_CT_MUL32(carry, 38u);
        for (i = 0; i < 8u; i++)
        {
            c2 += (uint64_t)rOut->v[i];
            rOut->v[i] = (uint32_t)c2;
            c2 >>= 32;
        }
        c2 = SSF_CT_MUL32(c2, 38u);
        for (i = 0; i < 8u; i++)
        {
            c2 += (uint64_t)rOut->v[i];
            rOut->v[i] = (uint32_t)c2;
            c2 >>= 32;
        }
    }

    /* Reduce to [0, p). */
    SSFFE25519Reduce(rOut);
}

/* --------------------------------------------------------------------------------------------- */
/* Imports aOut from 32 little-endian bytes at b, clearing bit 255 as RFC 7748 Sec. 5 requires.  */
/* --------------------------------------------------------------------------------------------- */
static void _SSFX25519FeFromBytes(SSFFE25519_t *aOut, const uint8_t *b)
{
    uint8_t i;

    SSF_REQUIRE(aOut != NULL);
    SSF_REQUIRE(b != NULL);

    for (i = 0; i < 8u; i++)
    {
        aOut->v[i] = ((uint32_t)b[i * 4u]) |
                  ((uint32_t)b[(i * 4u) + 1u] << 8) |
                  ((uint32_t)b[(i * 4u) + 2u] << 16) |
                  ((uint32_t)b[(i * 4u) + 3u] << 24);
    }
    aOut->v[7] &= 0x7FFFFFFFu;
}

#if (SSF_X25519_CONFIG_ENABLE_STACK_SCRUB != 0u) && (SSF_X25519_CONFIG_ENABLE_STACK_SCRUB != 1u)
#error SSF_X25519_CONFIG_ENABLE_STACK_SCRUB must be 0 or 1.
#endif

#if SSF_X25519_CONFIG_ENABLE_STACK_SCRUB == 1
#if SSF_X25519_CONFIG_STACK_SCRUB_SIZE < 1
#error SSF_X25519_CONFIG_STACK_SCRUB_SIZE must be > 0 when the stack scrub is enabled.
#endif

/* --------------------------------------------------------------------------------------------- */
/* Zeroes SSF_X25519_CONFIG_STACK_SCRUB_SIZE bytes of stack below the caller (ladder residue).   */
/* --------------------------------------------------------------------------------------------- */
SSF_NOINLINE
static void _SSFX25519StackScrub(void)
{
    volatile uint8_t scratch[SSF_X25519_CONFIG_STACK_SCRUB_SIZE];
    size_t i;
    for (i = 0; i < sizeof(scratch); i++) scratch[i] = 0u;
    SSF_OPTIMIZER_BARRIER(scratch);
}
#else /* SSF_X25519_CONFIG_ENABLE_STACK_SCRUB */
/* Stack scrub disabled by configuration; call sites compile to nothing. */
#define _SSFX25519StackScrub() do { } while (0)
#endif /* SSF_X25519_CONFIG_ENABLE_STACK_SCRUB */

/* --------------------------------------------------------------------------------------------- */
/* X25519 scalar multiplication (RFC 7748 Sec. 5; constant-time Montgomery ladder on x-coords).  */
/* --------------------------------------------------------------------------------------------- */
static void _SSFX25519ScalarMul(uint8_t uOut[32], const uint8_t scalar[32],
                                const uint8_t point[32])
{
    uint8_t k[32];
    SSFFE25519_t x_1;
    SSFFE25519_t x_2;
    SSFFE25519_t z_2;
    SSFFE25519_t x_3;
    SSFFE25519_t z_3;
    SSFFE25519_t A;
    SSFFE25519_t AA;
    SSFFE25519_t B;
    SSFFE25519_t BB;
    SSFFE25519_t E;
    SSFFE25519_t C;
    SSFFE25519_t D;
    SSFFE25519_t DA;
    SSFFE25519_t CB;
    SSFFE25519_t t;
    int16_t i;
    uint32_t swap = 0;

    SSF_REQUIRE(uOut != NULL);
    SSF_REQUIRE(scalar != NULL);
    SSF_REQUIRE(point != NULL);

    /* Copy and clamp the scalar */
    memcpy(k, scalar, 32);
    k[0]  &= 248u;
    k[31] &= 127u;
    k[31] |= 64u;

    /* Import the u-coordinate */
    _SSFX25519FeFromBytes(&x_1, point);

    /* Initialize: x_2 = 1, z_2 = 0 (point at infinity) */
    SSFFE25519SetOne(&x_2);
    SSFFE25519SetZero(&z_2);

    /* x_3 = u, z_3 = 1 */
    SSFFE25519Copy(&x_3, &x_1);
    SSFFE25519SetOne(&z_3);

    /* Montgomery ladder: bit 254 down to bit 0 */
    for (i = 254; i >= 0; i--)
    {
        uint32_t bit = (uint32_t)((k[i >> 3] >> (i & 7)) & 1u);

        SSFFE25519CSwap(&x_2, &x_3, swap ^ bit);
        SSFFE25519CSwap(&z_2, &z_3, swap ^ bit);
        swap = bit;

        _SSFX25519FeAdd(&A, &x_2, &z_2);
        SSFFE25519Sqr(&AA, &A);
        _SSFX25519FeSub(&B, &x_2, &z_2);
        SSFFE25519Sqr(&BB, &B);
        _SSFX25519FeSub(&E, &AA, &BB);
        _SSFX25519FeAdd(&C, &x_3, &z_3);
        _SSFX25519FeSub(&D, &x_3, &z_3);
        SSFFE25519Mul(&DA, &D, &A);
        SSFFE25519Mul(&CB, &C, &B);

        _SSFX25519FeAdd(&t, &DA, &CB);
        SSFFE25519Sqr(&x_3, &t);
        _SSFX25519FeSub(&t, &DA, &CB);
        SSFFE25519Sqr(&t, &t);
        SSFFE25519Mul(&z_3, &x_1, &t);

        SSFFE25519Mul(&x_2, &AA, &BB);

        /* z_2 = E * (AA + a24 * E), where a24 = 121665 */
        _SSFX25519FeMulSmall(&t, &E, 121665u);
        _SSFX25519FeAdd(&t, &AA, &t);
        SSFFE25519Mul(&z_2, &E, &t);
    }

    SSFFE25519CSwap(&x_2, &x_3, swap);
    SSFFE25519CSwap(&z_2, &z_3, swap);

    /* Result = x_2 * z_2^(-1) */
    SSFFE25519Inv(&z_2, &z_2);
    SSFFE25519Mul(&x_2, &x_2, &z_2);
    SSFFE25519ToBytes(uOut, &x_2);

    /* Zeroize the clamped scalar plus every SSFFE25519_t local that touched the secret. */
    _SSF_X25519_WIPE(k, sizeof(k));
    _SSF_X25519_WIPE(&x_1, sizeof(x_1));
    _SSF_X25519_WIPE(&x_2, sizeof(x_2));
    _SSF_X25519_WIPE(&z_2, sizeof(z_2));
    _SSF_X25519_WIPE(&x_3, sizeof(x_3));
    _SSF_X25519_WIPE(&z_3, sizeof(z_3));
    _SSF_X25519_WIPE(&A, sizeof(A));
    _SSF_X25519_WIPE(&AA, sizeof(AA));
    _SSF_X25519_WIPE(&B, sizeof(B));
    _SSF_X25519_WIPE(&BB, sizeof(BB));
    _SSF_X25519_WIPE(&E, sizeof(E));
    _SSF_X25519_WIPE(&C, sizeof(C));
    _SSF_X25519_WIPE(&D, sizeof(D));
    _SSF_X25519_WIPE(&DA, sizeof(DA));
    _SSF_X25519_WIPE(&CB, sizeof(CB));
    _SSF_X25519_WIPE(&t, sizeof(t));
    /* Deep-frame scrub is invoked at the public-API boundary (one frame shallower). */
}

/* --------------------------------------------------------------------------------------------- */
/* Generate an X25519 key pair.                                                                  */
/* --------------------------------------------------------------------------------------------- */
bool SSFX25519KeyGen(uint8_t privKeyOut[32], uint8_t pubKeyOut[32])
{
    static const uint8_t basepoint[32] = { 9 }; /* u = 9 */

    SSF_REQUIRE(privKeyOut != NULL);
    SSF_REQUIRE(pubKeyOut != NULL);

    if (!SSFPortGetEntropy(privKeyOut, 32u)) return false;

    _SSFX25519ScalarMul(pubKeyOut, privKeyOut, basepoint);
    _SSFX25519StackScrub();
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Compute the public key from a private key.                                                    */
/* --------------------------------------------------------------------------------------------- */
void SSFX25519PubKeyFromPrivKey(const uint8_t privKey[32], uint8_t pubKeyOut[32])
{
    static const uint8_t basepoint[32] = { 9 };

    SSF_REQUIRE(privKey != NULL);
    SSF_REQUIRE(pubKeyOut != NULL);

    _SSFX25519ScalarMul(pubKeyOut, privKey, basepoint);
    _SSFX25519StackScrub();
}

/* --------------------------------------------------------------------------------------------- */
/* Compute X25519 shared secret.                                                                 */
/* --------------------------------------------------------------------------------------------- */
bool SSFX25519ComputeSecret(const uint8_t privKey[32], const uint8_t peerPubKey[32],
                            uint8_t secretOut[32])
{
    uint8_t i;
    uint8_t zero = 0;

    SSF_REQUIRE(privKey != NULL);
    SSF_REQUIRE(peerPubKey != NULL);
    SSF_REQUIRE(secretOut != NULL);

    _SSFX25519ScalarMul(secretOut, privKey, peerPubKey);
    _SSFX25519StackScrub();

    /* Check for all-zero output (low-order point attack) */
    for (i = 0; i < 32u; i++) zero |= secretOut[i];
    /* Is the shared secret all zero? */
    if (zero == 0u) return false;

    return true;
}

