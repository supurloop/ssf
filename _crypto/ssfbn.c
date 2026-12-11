/* --------------------------------------------------------------------------------------------- */
/* Small System Framework                                                                        */
/*                                                                                               */
/* ssfbn.c                                                                                       */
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
#include "ssfbn.h"
#include "ssfcrypt.h"
#include "ssfusexport.h"

/* --------------------------------------------------------------------------------------------- */
/* Module defines.                                                                               */
/* --------------------------------------------------------------------------------------------- */
/* SSF_BN_MAX_LIMBS must fit in int16_t so a->len + b->len can't overflow uint16_t. */
#if (SSF_BN_MAX_LIMBS > 32767u)
#error "SSF_BN_MAX_LIMBS must fit in int16_t to keep uint16_t sums safe in Mul/Square"
#endif

/* SSF_BN_KARATSUBA_THRESHOLD, SSF_BN_MODEXP_WIN_K and SSF_BN_CONFIG_ASM come from ssfbn_opt.h */
/* or ssfcrypt_opt.h                                                                            */

/* Karatsuba step 7 stays inside the 2n-limb result only for n >= 4 */
#if (SSF_BN_KARATSUBA_THRESHOLD < 4)
#error "SSF_BN_KARATSUBA_THRESHOLD must be >= 4 (Karatsuba step 7 overruns r for n < 4)"
#endif
#define SSF_BN_MODEXP_TBL_N        ((uint32_t)1u << SSF_BN_MODEXP_WIN_K)
#if ((SSF_BN_MODEXP_WIN_K < 1u) || (SSF_BN_MODEXP_WIN_K > 8u))
#error SSF_BN_MODEXP_WIN_K must be 1 to 8 (a 2^k-entry table on the stack)
#endif
#define SSF_BN_NUM_SMALL_PRIMES \
    (sizeof(_SSFBNSmallPrimeHalfGaps) / sizeof(_SSFBNSmallPrimeHalfGaps[0]))

#if SSF_CONFIG_BN_UNIT_TEST == 1
/* Test-only count of SSFBNMod calls. */
uint32_t _ssfbnModCallCount = 0u;

/* Test-only count of SSFBNGenPrime candidates rejected by trial division. */
uint32_t _ssfbnTrialDivRejects = 0u;

/* Test-only count of candidates rejected by the base-2 pretest. */
uint32_t _ssfbnB2Rejects = 0u;

/* Test-only least and greatest low limb of the Miller-Rabin witnesses used since last reset. */
uint32_t _ssfbnMRWitnessMin = 0xFFFFFFFFu;
uint32_t _ssfbnMRWitnessMax = 0u;

/* Test-only count of NIST field multiplies computed as squares. */
uint32_t _ssfbnNistSquares = 0u;

/* Test-only hook fired after each secret local is wiped; NULL in production. */
void (*_ssfbnScrubTestHook)(const void *buf, size_t bufSize) = NULL;
#define _SSF_BN_SCRUB_HOOK(p, n) \
    do { if (_ssfbnScrubTestHook != NULL) { _ssfbnScrubTestHook((p), (n)); } } while (0)

/* Test-only counters: Karatsuba propagation iterations, exporter scans. */
uint32_t _ssfbnKaratsubaPropIters = 0u;
uint32_t _ssfbnToBytesScans = 0u;

/* Test-only counts of the modular doublings and Montgomery squarings SSFBNMontInit runs. */
uint32_t _ssfbnMontInitDoublings = 0u;
uint32_t _ssfbnMontInitSquarings = 0u;

/* Test-only counts: SSFBNMontInit's limb shifts, and the add-backs they needed (0 to 2 each). */
uint32_t _ssfbnMontInitShifts = 0u;
uint32_t _ssfbnMontInitShiftAddBacks = 0u;

/* Test-only counts: MontMul inner-loop and MontSquare carry-loop iterations. */
uint32_t _ssfbnMontMulIters = 0u;
uint32_t _ssfbnMontSqrCarryIters = 0u;

/* Test-only count of SSFBNSquare's diagonal carry steps, fixed at a->len */
uint32_t _ssfbnSquareCarryIters = 0u;

/* Test-only count of the P-256 / P-384 reductions' correction passes */
uint32_t _ssfbnNistCorrPasses = 0u;

/* Test-only count of full NIST prime comparisons in SSFBNModMulNIST */
uint32_t _ssfbnNistPrimeCmps = 0u;

/* Test-only count of full-width entry points (ModExpMont[Pub], ModMulCT, ModInvExt, ModMul). */
uint32_t _ssfbnFullWidthCalls = 0u;

/* Test-only count of the slow ModMulCT / ModInvExt algorithms (shift-subtract, Euclid) */
uint32_t _ssfbnSlowPathCalls = 0u;

/* Test-only count of SSFBNMod's shift-and-subtract (even modulus) reductions */
uint32_t _ssfbnModShiftCalls = 0u;

/* Test-only count of the constant-time division and gcd steps (fixed by the operand widths) */
uint32_t _ssfbnCTSteps = 0u;

/* Test-only count of SSFBNModInvCT's 30-divstep batches (fixed by the modulus width) */
uint32_t _ssfbnModInvCTBatches = 0u;

/* Test-only count of SSFBNModInvCT batches that left d or e outside (-2m, m) */
uint32_t _ssfbnModInvCTRangeErrs = 0u;

/* Test-only: when true the safegcd core flips bit 0 of its result (a simulated fault) */
bool _ssfbnModInvCTFaultTest = false;

/* Test-only count of table limbs _SSFBNModExpSelect read (2^K * len per call) */
uint32_t _ssfbnModExpSelectReads = 0u;
#define _SSF_BN_COUNT(c) do { (c)++; } while (0)
#define _SSF_BN_COUNT_ADD(c, n) do { (c) += (n); } while (0)
#else
#define _SSF_BN_SCRUB_HOOK(p, n) do { } while (0)
#define _SSF_BN_COUNT(c) do { } while (0)
#define _SSF_BN_COUNT_ADD(c, n) do { } while (0)
#endif /* SSF_CONFIG_BN_UNIT_TEST */

/* --------------------------------------------------------------------------------------------- */
/* Module data.                                                                                  */
/* --------------------------------------------------------------------------------------------- */
/* NIST primes need a cap that holds the 2N-limb product their fast reductions consume */
#if SSF_BN_CONFIG_MAX_BITS >= 512
/* P-256: 2^256 - 2^224 + 2^192 + 2^96 - 1; in flash, shared with the curve code */
const SSFBNLimb_t SSFBNNistP256Limbs[8] =
{
    0xFFFFFFFFul, 0xFFFFFFFFul, 0xFFFFFFFFul, 0x00000000ul,
    0x00000000ul, 0x00000000ul, 0x00000001ul, 0xFFFFFFFFul
};
const SSFBN_t SSFBNNistP256 = { (SSFBNLimb_t *)SSFBNNistP256Limbs, 8, 8 };
#endif /* SSF_BN_CONFIG_MAX_BITS >= 512 */

#if SSF_BN_CONFIG_MAX_BITS >= 768
/* P-384: 2^384 - 2^128 - 2^96 + 2^32 - 1; in flash, shared with the curve code */
const SSFBNLimb_t SSFBNNistP384Limbs[12] =
{
    0xFFFFFFFFul, 0x00000000ul, 0x00000000ul, 0xFFFFFFFFul,
    0xFFFFFFFEul, 0xFFFFFFFFul, 0xFFFFFFFFul, 0xFFFFFFFFul,
    0xFFFFFFFFul, 0xFFFFFFFFul, 0xFFFFFFFFul, 0xFFFFFFFFul
};
const SSFBN_t SSFBNNistP384 = { (SSFBNLimb_t *)SSFBNNistP384Limbs, 12, 12 };
#endif /* SSF_BN_CONFIG_MAX_BITS >= 768 */

/* The descriptors above cast away const: the assignment functions trap on one as an output */
#if SSF_BN_CONFIG_MAX_BITS >= 768
#define _SSF_BN_REQUIRE_WRITABLE(x) \
    SSF_REQUIRE(((const SSFBNLimb_t *)(x)->limbs != SSFBNNistP256Limbs) && \
                ((const SSFBNLimb_t *)(x)->limbs != SSFBNNistP384Limbs))
#elif SSF_BN_CONFIG_MAX_BITS >= 512
#define _SSF_BN_REQUIRE_WRITABLE(x) \
    SSF_REQUIRE((const SSFBNLimb_t *)(x)->limbs != SSFBNNistP256Limbs)
#else
#define _SSF_BN_REQUIRE_WRITABLE(x) do { } while (0)
#endif

/* The 254 odd primes 3 to 1613 for trial division, each as half its gap from the prior (from 1) */
static const uint8_t _SSFBNSmallPrimeHalfGaps[] = {
     1,  1,  1,  2,  1,  2,  1,  2,  3,  1,  3,  2,  1,  2,  3,  3,  1,  3,  2,  1,  3,  2,  3,  4,
     2,  1,  2,  1,  2,  7,  2,  3,  1,  5,  1,  3,  3,  2,  3,  3,  1,  5,  1,  2,  1,  6,  6,  2,
     1,  2,  3,  1,  5,  3,  3,  3,  1,  3,  2,  1,  5,  7,  2,  1,  2,  7,  3,  5,  1,  2,  3,  4,
     3,  3,  2,  3,  4,  2,  4,  5,  1,  5,  1,  3,  2,  3,  4,  2,  1,  2,  6,  4,  2,  4,  2,  3,
     6,  1,  9,  3,  5,  3,  3,  1,  3,  5,  3,  3,  1,  3,  3,  2,  1,  6,  5,  1,  2,  3,  3,  1,
     6,  2,  3,  4,  5,  4,  5,  4,  3,  3,  2,  4,  3,  2,  4,  2,  7,  5,  6,  1,  5,  1,  2,  1,
     5,  7,  2,  1,  2,  7,  2,  1,  2, 10,  2,  4,  5,  4,  2,  3,  3,  7,  2,  3,  3,  4,  3,  6,
     2,  3,  1,  5,  1,  3,  5,  1,  5,  1,  3,  9,  2,  1,  2,  3,  3,  4,  3,  3, 11,  1,  5,  4,
     5,  3,  3,  4,  6,  2,  3,  3,  1,  3,  6,  5,  9,  1,  2,  3,  1,  3,  2,  1,  2,  6,  1,  3,
    17,  3,  3,  4,  9,  5,  7,  2,  1,  2,  3,  4,  2,  1,  3,  6,  5,  1,  2,  1,  2,  3,  6,  6,
     4,  6,  3,  2,  3,  4,  2,  4,  2,  7,  2,  3,  1,  2
};

/* --------------------------------------------------------------------------------------------- */
/* Adds n limbs of a + b into r and returns the final carry.                                     */
/* --------------------------------------------------------------------------------------------- */
static SSFBNLimb_t _SSFBNRawAdd(SSFBNLimb_t *rOut, const SSFBNLimb_t *a, const SSFBNLimb_t *b,
                                uint16_t n)
{
    SSFBNLimb_t carry = 0u;
    uint32_t i; /* 32-bit counter: a uint16_t costs a zero-extend per limb */

    SSF_REQUIRE(rOut != NULL);
    SSF_REQUIRE(a != NULL);
    SSF_REQUIRE(b != NULL);
    SSF_REQUIRE(n >= 1u);

    /* One 64-bit sum per limb, the carry its top word: add / add-with-carry, no compare */
    for (i = 0u; i < (uint32_t)n; i++)
    {
        SSFBNDLimb_t s = ((SSFBNDLimb_t)a[i] + (SSFBNDLimb_t)b[i]) + (SSFBNDLimb_t)carry;
        rOut[i] = (SSFBNLimb_t)s;
        carry = (SSFBNLimb_t)(s >> SSF_BN_LIMB_BITS);
    }
    return carry;
}

/* --------------------------------------------------------------------------------------------- */
/* Subtracts n limbs of b from a into r and returns the final borrow.                            */
/* --------------------------------------------------------------------------------------------- */
static SSFBNLimb_t _SSFBNRawSub(SSFBNLimb_t *rOut, const SSFBNLimb_t *a, const SSFBNLimb_t *b,
                                uint16_t n)
{
    SSFBNLimb_t borrow = 0u;
    uint32_t i; /* 32-bit counter: a uint16_t costs a zero-extend per limb */

    SSF_REQUIRE(rOut != NULL);
    SSF_REQUIRE(a != NULL);
    SSF_REQUIRE(b != NULL);
    SSF_REQUIRE(n >= 1u);

    /* One 64-bit difference per limb, the borrow its sign bit: no compare */
    for (i = 0u; i < (uint32_t)n; i++)
    {
        SSFBNDLimb_t d = ((SSFBNDLimb_t)a[i] - (SSFBNDLimb_t)b[i]) - (SSFBNDLimb_t)borrow;
        rOut[i] = (SSFBNLimb_t)d;
        borrow = (SSFBNLimb_t)(d >> 63);
    }
    return borrow;
}

/* --------------------------------------------------------------------------------------------- */
/* Constant-time three-way compare of n limbs; returns 0, -1, or +1.                             */
/* --------------------------------------------------------------------------------------------- */
static int8_t _SSFBNRawCmp(const SSFBNLimb_t *a, const SSFBNLimb_t *b, uint16_t n)
{
    uint32_t gt = 0;
    uint32_t lt = 0;
    int16_t i;

    SSF_REQUIRE(a != NULL);
    SSF_REQUIRE(b != NULL);
    SSF_REQUIRE(n >= 1u);

    for (i = (int16_t)(n - 1u); i >= 0; i--)
    {
        /* live: all ones until the first differing limb from the top decides the result */
        uint32_t live = 0u - (1u ^ (gt | lt));

        SSF_CT_VALUE_BARRIER(live);
        gt |= SSFCryptCTLt(b[i], a[i]) & live;
        lt |= SSFCryptCTLt(a[i], b[i]) & live;
    }
    return (int8_t)((int32_t)gt - (int32_t)lt);
}

/* --------------------------------------------------------------------------------------------- */
/* Sets a to zero with the specified working limb count.                                         */
/* --------------------------------------------------------------------------------------------- */
void SSFBNSetZero(SSFBN_t *aOut, uint16_t numLimbs)
{
    SSF_REQUIRE(aOut != NULL);
    SSF_REQUIRE(aOut->limbs != NULL);
    _SSF_BN_REQUIRE_WRITABLE(aOut);
    SSF_REQUIRE(numLimbs >= 1u);
    SSF_REQUIRE(numLimbs <= SSF_BN_MAX_LIMBS);
    SSF_REQUIRE(numLimbs <= aOut->cap);

    memset(aOut->limbs, 0, (size_t)numLimbs * sizeof(SSFBNLimb_t));
    aOut->len = numLimbs;
}

/* --------------------------------------------------------------------------------------------- */
/* Sets a to a small integer value with the specified working limb count.                        */
/* --------------------------------------------------------------------------------------------- */
void SSFBNSetUint32(SSFBN_t *aOut, uint32_t val, uint16_t numLimbs)
{
    SSF_REQUIRE(aOut != NULL);
    SSF_REQUIRE(aOut->limbs != NULL);
    _SSF_BN_REQUIRE_WRITABLE(aOut);
    SSF_REQUIRE(numLimbs >= 1u);
    SSF_REQUIRE(numLimbs <= SSF_BN_MAX_LIMBS);
    SSF_REQUIRE(numLimbs <= aOut->cap);

    memset(aOut->limbs, 0, (size_t)numLimbs * sizeof(SSFBNLimb_t));
    aOut->limbs[0] = val;
    aOut->len = numLimbs;
}

/* --------------------------------------------------------------------------------------------- */
/* Sets a to 1 with the specified working limb count.                                            */
/* --------------------------------------------------------------------------------------------- */
void SSFBNSetOne(SSFBN_t *aOut, uint16_t numLimbs)
{
    SSF_REQUIRE(aOut != NULL);
    SSF_REQUIRE(aOut->limbs != NULL);
    _SSF_BN_REQUIRE_WRITABLE(aOut);
    SSF_REQUIRE(numLimbs >= 1u);
    SSF_REQUIRE(numLimbs <= SSF_BN_MAX_LIMBS);
    SSF_REQUIRE(numLimbs <= aOut->cap);

    SSFBNSetUint32(aOut, 1u, numLimbs);
}

/* --------------------------------------------------------------------------------------------- */
/* Copies src to dst.                                                                            */
/* --------------------------------------------------------------------------------------------- */
void SSFBNCopy(SSFBN_t *dstOut, const SSFBN_t *src)
{
    SSF_REQUIRE(dstOut != NULL);
    SSF_REQUIRE(dstOut->limbs != NULL);
    SSF_REQUIRE(src != NULL);
    SSF_REQUIRE(src->limbs != NULL);
    _SSF_BN_REQUIRE_WRITABLE(dstOut);
    SSF_REQUIRE(src->len <= dstOut->cap);
    SSF_ASSUME(src->len <= dstOut->cap);

    /* Are source and destination distinct storage (memcpy must not copy onto itself)? */
    if (dstOut->limbs != src->limbs)
    {
        /* Yes */
        memcpy(dstOut->limbs, src->limbs, (size_t)src->len * sizeof(SSFBNLimb_t));
    }
    /* No, only the length can change */
    dstOut->len = src->len;
}

/* --------------------------------------------------------------------------------------------- */
/* If data fits in numLimbs then writes a, sets a->len = numLimbs, returns true, else false.     */
/* --------------------------------------------------------------------------------------------- */
bool SSFBNFromBytes(SSFBN_t *aOut, const uint8_t *data, size_t dataLen, uint16_t numLimbs)
{
    SSFBNLimb_t *l;
    SSFBNLimb_t *lEnd;
    SSFBNLimb_t v;
    size_t maxBytes;
    size_t i;
    size_t k;

    SSF_REQUIRE(aOut != NULL);
    SSF_REQUIRE(aOut->limbs != NULL);
    _SSF_BN_REQUIRE_WRITABLE(aOut);
    SSF_REQUIRE((data != NULL) || (dataLen == 0));
    SSF_REQUIRE(numLimbs >= 1u);
    SSF_REQUIRE(numLimbs <= SSF_BN_MAX_LIMBS);
    SSF_REQUIRE(numLimbs <= aOut->cap);

    maxBytes = (size_t)numLimbs * sizeof(SSFBNLimb_t);
    if (dataLen > maxBytes) return false;

    aOut->len = numLimbs;
    l = aOut->limbs;
    lEnd = &aOut->limbs[numLimbs];

    /* data[dataLen - 1] is the least significant byte: whole limbs are taken four bytes at a */
    /* time from the end of data, most significant byte of each first                        */
    for (i = dataLen; i >= sizeof(SSFBNLimb_t); i -= sizeof(SSFBNLimb_t))
    {
        *l++ = ((SSFBNLimb_t)data[i - 4u] << 24) | ((SSFBNLimb_t)data[i - 3u] << 16) |
               ((SSFBNLimb_t)data[i - 2u] << 8) | (SSFBNLimb_t)data[i - 1u];
    }
    /* Are one to three bytes left at the front of data? */
    if (i > 0u)
    {
        /* Yes, they are the top limb's low bytes */
        v = 0u;
        for (k = 0u; k < i; k++) v = (v << 8) | (SSFBNLimb_t)data[k];
        *l++ = v;
    }
    /* No */

    /* The limbs above the data are zero */
    while (l != lEnd) *l++ = 0u;

    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* If outSize holds a then writes out (BE, zero-padded leading), returns true, else false.       */
/* --------------------------------------------------------------------------------------------- */
bool SSFBNToBytes(const SSFBN_t *a, uint8_t *bytesOut, size_t bytesSize)
{
    size_t i;

    SSF_REQUIRE(a != NULL);
    SSF_REQUIRE(a->limbs != NULL);
    SSF_REQUIRE(a->len >= 1u);
    SSF_REQUIRE(bytesOut != NULL);

    /* Is out narrower than a's limbs, so whether a fits depends on its value? */
    if (bytesSize < ((size_t)a->len * sizeof(SSFBNLimb_t)))
    {
        /* Yes, find the minimum byte length needed to represent a (variable-time) */
        {
            size_t actualBytes;
            int16_t li;

            _SSF_BN_COUNT(_ssfbnToBytesScans);
            for (li = (int16_t)(a->len - 1u); li >= 0; li--)
            {
                if (a->limbs[li] != 0u) break;
            }
            /* Does a have any non-zero limbs? */
            if (li >= 0)
            {
                /* Yes, count the significant bytes in the top non-zero limb. */
                SSFBNLimb_t top = a->limbs[li];
                actualBytes = (size_t)li * sizeof(SSFBNLimb_t);
                while (top != 0u)
                {
                    actualBytes++;
                    top >>= 8;
                }
            }
            else
            {
                /* No, represent zero as a single 0x00 byte. */
                actualBytes = 1u;
            }

            /* Is the caller's buffer large enough to hold the significant bytes? */
            if (bytesSize < actualBytes)
            {
                /* No, report failure so the caller can grow the buffer. */
                return false;
            }
        }
    }
    /* No, every limb fits, so no value-dependent scan is needed */

    memset(bytesOut, 0, bytesSize);

    /* Write LE limbs into the tail of the BE buffer; limbs past outSize are already zero. */
    for (i = 0; i < (size_t)a->len; i++)
    {
        SSFBNLimb_t limb = a->limbs[i];
        size_t limbOffset = i * sizeof(SSFBNLimb_t);
        uint16_t b;

        /* Does this limb's byte range reach into out[]? */
        if (limbOffset >= bytesSize)
        {
            /* No, further limbs are entirely past the buffer -- stop. */
            break;
        }

        for (b = 0; b < sizeof(SSFBNLimb_t); b++)
        {
            /* Does byte b of this limb fall inside the output buffer? */
            if ((limbOffset + b) >= bytesSize)
            {
                /* No, the remaining high bytes of this limb don't fit -- stop this limb. */
                break;
            }
            /* Yes, write the byte into its big-endian slot. */
            bytesOut[((bytesSize - 1u) - limbOffset) - b] = (uint8_t)(limb & 0xFFu);
            limb >>= 8;
        }
    }

    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* If data fits in numLimbs writes a (LE), sets a->len = numLimbs, returns true, else false.     */
/* --------------------------------------------------------------------------------------------- */
bool SSFBNFromBytesLE(SSFBN_t *aOut, const uint8_t *data, size_t dataLen, uint16_t numLimbs)
{
    size_t maxBytes;
    size_t i;

    SSF_REQUIRE(aOut != NULL);
    SSF_REQUIRE(aOut->limbs != NULL);
    SSF_REQUIRE((data != NULL) || (dataLen == 0));
    SSF_REQUIRE(numLimbs >= 1u);
    SSF_REQUIRE(numLimbs <= SSF_BN_MAX_LIMBS);
    SSF_REQUIRE(numLimbs <= aOut->cap);

    maxBytes = (size_t)numLimbs * sizeof(SSFBNLimb_t);

    /* Does the input fit in numLimbs worth of bytes? */
    if (dataLen > maxBytes)
    {
        /* No, the high bytes would be truncated -- reject. */
        return false;
    }

    memset(aOut->limbs, 0, maxBytes);
    aOut->len = numLimbs;

    /* Pack each byte into its limb at its byte offset. */
    for (i = 0; i < dataLen; i++)
    {
        uint16_t limbIdx = (uint16_t)(i / sizeof(SSFBNLimb_t));
        uint16_t byteIdx = (uint16_t)(i % sizeof(SSFBNLimb_t));
        aOut->limbs[limbIdx] |= (((SSFBNLimb_t)data[i]) << (byteIdx * 8u));
    }

    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* If outSize holds a then writes out (LE, zero-padded high), returns true, else false.          */
/* --------------------------------------------------------------------------------------------- */
bool SSFBNToBytesLE(const SSFBN_t *a, uint8_t *bytesOut, size_t bytesSize)
{
    size_t actualBytes;
    int16_t li;
    size_t i;

    SSF_REQUIRE(a != NULL);
    SSF_REQUIRE(a->limbs != NULL);
    SSF_REQUIRE(a->len >= 1u);
    SSF_REQUIRE(bytesOut != NULL);

    /* Write every limb unless out is narrower than a's limbs */
    actualBytes = (size_t)a->len * sizeof(SSFBNLimb_t);

    /* Is out narrower than a's limbs, so whether a fits depends on its value? */
    if (bytesSize < actualBytes)
    {
        /* Yes, count the minimum bytes needed to represent a (variable-time) */
        _SSF_BN_COUNT(_ssfbnToBytesScans);
        for (li = (int16_t)(a->len - 1u); li >= 0; li--)
        {
            if (a->limbs[li] != 0u) break;
        }
        /* Does a have any non-zero limbs? */
        if (li >= 0)
        {
            /* Yes, count significant bytes within the top non-zero limb. */
            SSFBNLimb_t top = a->limbs[li];
            actualBytes = (size_t)li * sizeof(SSFBNLimb_t);
            while (top != 0u)
            {
                actualBytes++;
                top >>= 8;
            }
        }
        else
        {
            /* No, the value is zero -- represent as a single 0x00 byte. */
            actualBytes = 1u;
        }

        /* Is the caller's buffer large enough for the significant bytes? */
        if (bytesSize < actualBytes)
        {
            /* No, report failure. */
            return false;
        }
    }
    /* No, every limb fits, so no value-dependent scan is needed */

    memset(bytesOut, 0, bytesSize);

    /* Each byte goes to its linear offset: data[i] = limb[i/4] >> (i%4 * 8). */
    for (i = 0; i < actualBytes; i++)
    {
        uint16_t limbIdx = (uint16_t)(i / sizeof(SSFBNLimb_t));
        uint16_t byteIdx = (uint16_t)(i % sizeof(SSFBNLimb_t));
        bytesOut[i] = (uint8_t)((a->limbs[limbIdx] >> (byteIdx * 8u)) & 0xFFu);
    }

    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* If a is zero then returns true, else false.                                                   */
/* --------------------------------------------------------------------------------------------- */
bool SSFBNIsZero(const SSFBN_t *a)
{
    SSFBNLimb_t bits = 0;
    uint16_t i;

    SSF_REQUIRE(a != NULL);
    SSF_REQUIRE(a->limbs != NULL);

    for (i = 0; i < a->len; i++)
    {
        bits |= a->limbs[i];
    }
    return (bits == 0u);
}

/* --------------------------------------------------------------------------------------------- */
/* If a is one then returns true, else false.                                                    */
/* --------------------------------------------------------------------------------------------- */
bool SSFBNIsOne(const SSFBN_t *a)
{
    SSFBNLimb_t bits;
    uint16_t i;

    SSF_REQUIRE(a != NULL);
    SSF_REQUIRE(a->limbs != NULL);
    SSF_REQUIRE(a->len >= 1u);

    /* Fold limb[0]^1 into the OR-accumulator so the result is one CT comparison. */
    bits = a->limbs[0] ^ 1u;
    for (i = 1; i < a->len; i++)
    {
        bits |= a->limbs[i];
    }
    return (bits == 0u);
}

/* SSFBNIsEven and SSFBNIsOdd are macros in ssfbn.h. */

/* --------------------------------------------------------------------------------------------- */
/* Returns 0 if a equals b, -1 if a < b, +1 if a > b; constant-time.                             */
/* --------------------------------------------------------------------------------------------- */
int8_t SSFBNCmp(const SSFBN_t *a, const SSFBN_t *b)
{
    SSF_REQUIRE(a != NULL);
    SSF_REQUIRE(a->limbs != NULL);
    SSF_REQUIRE(b != NULL);
    SSF_REQUIRE(b->limbs != NULL);
    SSF_REQUIRE(a->len == b->len);
    SSF_REQUIRE(a->len >= 1u);

    return _SSFBNRawCmp(a->limbs, b->limbs, a->len);
}

/* --------------------------------------------------------------------------------------------- */
/* Returns 0 if a equals val, -1 if a < val, +1 if a > val. Reads every limb, but branches on   */
/* whether a has high limbs and on limb 0 against val: not constant time.                        */
/* --------------------------------------------------------------------------------------------- */
int8_t SSFBNCmpUint32(const SSFBN_t *a, uint32_t val)
{
    uint16_t i;
    SSFBNLimb_t highBits = 0;

    SSF_REQUIRE(a != NULL);
    SSF_REQUIRE(a->limbs != NULL);
    SSF_REQUIRE(a->len >= 1u);

    /* OR together all limbs above limb[0]; any set bit means a > val regardless of limb[0]. */
    for (i = 1; i < a->len; i++)
    {
        highBits |= a->limbs[i];
    }

    /* Does a have any content above limb[0]? */
    if (highBits != 0u)
    {
        /* Yes, a > val since val fits entirely in a single limb. */
        return 1;
    }
    /* No, the comparison reduces to limb[0] vs val. */
    if (a->limbs[0] < val) return -1;
    if (a->limbs[0] > val) return 1;
    return 0;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns the bit length of a (most significant set bit index + 1), or 0 if a is zero.          */
/* --------------------------------------------------------------------------------------------- */
uint32_t SSFBNBitLen(const SSFBN_t *a)
{
    int16_t i;

    SSF_REQUIRE(a != NULL);
    SSF_REQUIRE(a->limbs != NULL);

    for (i = (int16_t)(a->len - 1u); i >= 0; i--)
    {
        if (a->limbs[i] != 0u)
        {
            SSFBNLimb_t limb = a->limbs[i];
            uint32_t bits = (uint32_t)i * SSF_BN_LIMB_BITS;

            while (limb != 0u)
            {
                bits++;
                limb >>= 1;
            }
            return bits;
        }
    }
    return 0;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns the number of trailing zero bits (index of the lowest set bit).                       */
/* --------------------------------------------------------------------------------------------- */
uint32_t SSFBNTrailingZeros(const SSFBN_t *a)
{
    uint16_t i;
    SSFBNLimb_t limb;
    uint32_t pos;

    SSF_REQUIRE(a != NULL);
    SSF_REQUIRE(a->limbs != NULL);

    /* Scan low-to-high for the first non-zero limb. */
    for (i = 0; i < a->len; i++)
    {
        /* Is this limb non-zero? */
        if (a->limbs[i] != 0u)
        {
            /* Yes, the lowest set bit of a lives in this limb. */
            break;
        }
    }
    SSF_REQUIRE(i < a->len);

    /* Within the limb, shift right until the low bit is set, counting steps. */
    limb = a->limbs[i];
    pos = 0;
    while ((limb & 1u) == 0u)
    {
        limb >>= 1;
        pos++;
    }

    return ((uint32_t)i * SSF_BN_LIMB_BITS) + pos;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns the trailing zero bit count (32 * len when a is zero), constant time in a's value.    */
/* --------------------------------------------------------------------------------------------- */
uint32_t SSFBNTrailingZerosCT(const SSFBN_t *a)
{
    uint32_t found = 0u; /* all ones once a nonzero limb has been seen */
    uint32_t result = 0u;
    uint16_t i;

    SSF_REQUIRE(a != NULL);
    SSF_REQUIRE(a->limbs != NULL);

    /* Read every limb; only the lowest nonzero one contributes its position */
    for (i = 0u; i < a->len; i++)
    {
        SSFBNLimb_t limb = a->limbs[i];
        SSFBNLimb_t low = limb & (0u - limb); /* the lowest set bit alone (0 for 0) */
        uint32_t nz = 0u - SSFCryptCTNonZero(limb);
        uint32_t take;
        uint32_t pos;

        SSF_CT_VALUE_BARRIER(nz);
        take = nz & ~found;
        SSF_CT_VALUE_BARRIER(take);

        /* The bit index of the single set bit in low, one masked test per index bit */
        pos = (SSFCryptCTNonZero(low & 0xFFFF0000u) << 4) |
              (SSFCryptCTNonZero(low & 0xFF00FF00u) << 3) |
              (SSFCryptCTNonZero(low & 0xF0F0F0F0u) << 2) |
              (SSFCryptCTNonZero(low & 0xCCCCCCCCu) << 1) |
              SSFCryptCTNonZero(low & 0xAAAAAAAAu);

        result |= take & (((uint32_t)i * SSF_BN_LIMB_BITS) + pos);
        found |= nz;
    }

    /* No set bit: every bit is a trailing zero */
    result |= ~found & ((uint32_t)a->len * SSF_BN_LIMB_BITS);
    return result;
}

/* --------------------------------------------------------------------------------------------- */
/* Shifts a left by 1 bit in place.                                                              */
/* --------------------------------------------------------------------------------------------- */
void SSFBNShiftLeft1(SSFBN_t *aInOut)
{
    SSFBNLimb_t carry = 0;
    uint16_t i;

    SSF_REQUIRE(aInOut != NULL);
    SSF_REQUIRE(aInOut->limbs != NULL);

    for (i = 0; i < aInOut->len; i++)
    {
        SSFBNLimb_t newCarry = aInOut->limbs[i] >> (SSF_BN_LIMB_BITS - 1u);
        aInOut->limbs[i] = (aInOut->limbs[i] << 1) | carry;
        carry = newCarry;
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Shifts a right by 1 bit in place.                                                             */
/* --------------------------------------------------------------------------------------------- */
void SSFBNShiftRight1(SSFBN_t *aInOut)
{
    SSFBNLimb_t carry = 0;
    int16_t i;

    SSF_REQUIRE(aInOut != NULL);
    SSF_REQUIRE(aInOut->limbs != NULL);

    for (i = (int16_t)(aInOut->len - 1u); i >= 0; i--)
    {
        SSFBNLimb_t newCarry = aInOut->limbs[i] << (SSF_BN_LIMB_BITS - 1u);
        aInOut->limbs[i] = (aInOut->limbs[i] >> 1) | carry;
        carry = newCarry;
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Shifts a left by nBits in place.                                                              */
/* --------------------------------------------------------------------------------------------- */
void SSFBNShiftLeft(SSFBN_t *aInOut, uint32_t nBits)
{
    uint16_t limbShift;
    uint32_t bitShift;
    uint16_t n;
    int16_t i;

    SSF_REQUIRE(aInOut != NULL);
    SSF_REQUIRE(aInOut->limbs != NULL);

    n = aInOut->len;

    /* Does the shift zero the entire value? */
    if (nBits >= ((uint32_t)n * SSF_BN_LIMB_BITS))
    {
        /* Yes, clear all limbs. */
        memset(aInOut->limbs, 0, (size_t)n * sizeof(SSFBNLimb_t));
        return;
    }
    /* Is this a no-op? */
    if (nBits == 0u)
    {
        /* Yes, nothing to do. */
        return;
    }

    limbShift = (uint16_t)(nBits / SSF_BN_LIMB_BITS);
    bitShift = nBits % SSF_BN_LIMB_BITS;

    /* Limb-shift pass: move a[i - limbShift] to a[i], top-down to avoid overwriting sources. */
    if (limbShift > 0u)
    {
        for (i = (int16_t)(n - 1u); i >= (int16_t)limbShift; i--)
        {
            aInOut->limbs[i] = aInOut->limbs[i - limbShift];
        }
        /* Zero the freed low limbs. */
        for (i = 0; i < (int16_t)limbShift; i++)
        {
            aInOut->limbs[i] = 0u;
        }
    }

    /* bitShift == 0 skipped to avoid `limb >> 32` UB on 32-bit limbs. */
    if (bitShift != 0u)
    {
        SSFBNLimb_t carry = 0u;
        for (i = (int16_t)limbShift; i < (int16_t)n; i++)
        {
            SSFBNLimb_t limb = aInOut->limbs[i];
            SSFBNLimb_t newCarry = (SSFBNLimb_t)(limb >> (SSF_BN_LIMB_BITS - bitShift));
            aInOut->limbs[i] = (SSFBNLimb_t)((limb << bitShift) | carry);
            carry = newCarry;
        }
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Shifts a right by nBits in place. Mirror of SSFBNShiftLeft.                                   */
/* --------------------------------------------------------------------------------------------- */
void SSFBNShiftRight(SSFBN_t *aInOut, uint32_t nBits)
{
    uint16_t limbShift;
    uint32_t bitShift;
    uint16_t n;
    uint16_t i;

    SSF_REQUIRE(aInOut != NULL);
    SSF_REQUIRE(aInOut->limbs != NULL);

    n = aInOut->len;

    /* Does the shift zero the entire value? */
    if (nBits >= ((uint32_t)n * SSF_BN_LIMB_BITS))
    {
        /* Yes, clear all limbs. */
        memset(aInOut->limbs, 0, (size_t)n * sizeof(SSFBNLimb_t));
        return;
    }
    /* Is this a no-op? */
    if (nBits == 0u)
    {
        /* Yes, nothing to do. */
        return;
    }

    limbShift = (uint16_t)(nBits / SSF_BN_LIMB_BITS);
    bitShift = nBits % SSF_BN_LIMB_BITS;

    /* Limb-shift pass: move a[i + limbShift] to a[i], bottom-up to avoid overwriting sources. */
    if (limbShift > 0u)
    {
        for (i = 0; (i + limbShift) < n; i++)
        {
            aInOut->limbs[i] = aInOut->limbs[i + limbShift];
        }
        /* Zero the freed high limbs. */
        for (i = (uint16_t)(n - limbShift); i < n; i++)
        {
            aInOut->limbs[i] = 0u;
        }
    }

    /* Bit-shift pass (0 < bitShift < 32). */
    if (bitShift != 0u)
    {
        SSFBNLimb_t carry = 0u;
        uint16_t top = (uint16_t)(n - limbShift);
        for (i = top; i > 0u; i--)
        {
            SSFBNLimb_t limb = aInOut->limbs[i - 1u];
            SSFBNLimb_t newCarry = (SSFBNLimb_t)(limb << (SSF_BN_LIMB_BITS - bitShift));
            aInOut->limbs[i - 1u] = (SSFBNLimb_t)((limb >> bitShift) | carry);
            carry = newCarry;
        }
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Shifts a right by nBits (< 32 * len) in place, constant time in nBits and in a's value.       */
/* --------------------------------------------------------------------------------------------- */
void SSFBNShiftRightCT(SSFBN_t *aInOut, uint32_t nBits)
{
    uint32_t width;
    uint32_t sh;
    uint32_t b;
    uint16_t n;
    uint16_t i;

    SSF_REQUIRE(aInOut != NULL);
    SSF_REQUIRE(aInOut->limbs != NULL);
    SSF_REQUIRE(nBits < ((uint32_t)aInOut->len * SSF_BN_LIMB_BITS));

    n = aInOut->len;
    width = (uint32_t)n * SSF_BN_LIMB_BITS;

    /* One pass per bit b of nBits: shift by 2^b, keep the result only when bit b is set. */
    /* The pass count and every index depend only on the public length.                    */
    for (b = 0u, sh = 1u; sh < width; b++, sh <<= 1)
    {
        uint32_t m = 0u - ((nBits >> b) & 1u);

        SSF_CT_VALUE_BARRIER(m);

        /* Bottom-up: a[i] is rewritten only after every source above it has been read */
        for (i = 0u; i < n; i++)
        {
            SSFBNLimb_t v;

            /* Is this pass a shift within limbs? (public) */
            if (sh < SSF_BN_LIMB_BITS)
            {
                /* Yes, combine this limb with the low bits of the next one */
                SSFBNLimb_t hi = ((uint16_t)(i + 1u) < n) ? aInOut->limbs[i + 1u] : 0u;
                v = (aInOut->limbs[i] >> sh) | (hi << (SSF_BN_LIMB_BITS - sh));
            }
            else
            {
                /* No, move whole limbs down by sh / 32 */
                uint32_t src = (uint32_t)i + (sh / SSF_BN_LIMB_BITS);
                v = (src < n) ? aInOut->limbs[src] : 0u;
            }
            aInOut->limbs[i] = (v & m) | (aInOut->limbs[i] & ~m);
        }
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Returns the final carry from r = a + b.                                                       */
/* --------------------------------------------------------------------------------------------- */
SSFBNLimb_t SSFBNAdd(SSFBN_t *rOut, const SSFBN_t *a, const SSFBN_t *b)
{
    SSF_REQUIRE(rOut != NULL);
    SSF_REQUIRE(rOut->limbs != NULL);
    SSF_REQUIRE(a != NULL);
    SSF_REQUIRE(a->limbs != NULL);
    SSF_REQUIRE(b != NULL);
    SSF_REQUIRE(b->limbs != NULL);
    SSF_REQUIRE(a->len == b->len);
    SSF_REQUIRE(a->len >= 1u);
    SSF_REQUIRE(a->len <= rOut->cap);

    rOut->len = a->len;
    return _SSFBNRawAdd(rOut->limbs, a->limbs, b->limbs, a->len);
}

/* --------------------------------------------------------------------------------------------- */
/* Returns the final borrow from r = a - b.                                                      */
/* --------------------------------------------------------------------------------------------- */
SSFBNLimb_t SSFBNSub(SSFBN_t *rOut, const SSFBN_t *a, const SSFBN_t *b)
{
    SSF_REQUIRE(rOut != NULL);
    SSF_REQUIRE(rOut->limbs != NULL);
    SSF_REQUIRE(a != NULL);
    SSF_REQUIRE(a->limbs != NULL);
    SSF_REQUIRE(b != NULL);
    SSF_REQUIRE(b->limbs != NULL);
    SSF_REQUIRE(a->len == b->len);
    SSF_REQUIRE(a->len >= 1u);
    SSF_REQUIRE(a->len <= rOut->cap);

    rOut->len = a->len;
    return _SSFBNRawSub(rOut->limbs, a->limbs, b->limbs, a->len);
}

/* --------------------------------------------------------------------------------------------- */
/* Returns the final carry from r = a + b where b is a single 32-bit value.                      */
/* --------------------------------------------------------------------------------------------- */
SSFBNLimb_t SSFBNAddUint32(SSFBN_t *rOut, const SSFBN_t *a, uint32_t b)
{
    SSFBNDLimb_t carry;
    uint16_t i;

    SSF_REQUIRE(rOut != NULL);
    SSF_REQUIRE(rOut->limbs != NULL);
    SSF_REQUIRE(a != NULL);
    SSF_REQUIRE(a->limbs != NULL);
    SSF_REQUIRE(a->len >= 1u);
    SSF_REQUIRE(a->len <= rOut->cap);

    rOut->len = a->len;
    /* First iteration adds b; subsequent iterations only propagate the carry. */
    carry = (SSFBNDLimb_t)b;
    for (i = 0; i < a->len; i++)
    {
        carry += (SSFBNDLimb_t)a->limbs[i];
        rOut->limbs[i] = (SSFBNLimb_t)carry;
        carry >>= SSF_BN_LIMB_BITS;
    }
    return (SSFBNLimb_t)carry;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns the final borrow from r = a - b where b is a single 32-bit value.                     */
/* --------------------------------------------------------------------------------------------- */
SSFBNLimb_t SSFBNSubUint32(SSFBN_t *rOut, const SSFBN_t *a, uint32_t b)
{
    SSFBNLimb_t borrow;
    SSFBNLimb_t sub;
    uint16_t i;

    SSF_REQUIRE(rOut != NULL);
    SSF_REQUIRE(rOut->limbs != NULL);
    SSF_REQUIRE(a != NULL);
    SSF_REQUIRE(a->limbs != NULL);
    SSF_REQUIRE(a->len >= 1u);
    SSF_REQUIRE(a->len <= rOut->cap);

    rOut->len = a->len;
    /* sub carries b into limb 0 then zeroes; only the borrow propagates through higher limbs. */
    borrow = 0;
    sub = b;
    for (i = 0; i < a->len; i++)
    {
        SSFBNDLimb_t diff = ((SSFBNDLimb_t)a->limbs[i] -
                             (SSFBNDLimb_t)sub) -
                            (SSFBNDLimb_t)borrow;
        rOut->limbs[i] = (SSFBNLimb_t)diff;
        borrow = (SSFBNLimb_t)((diff >> SSF_BN_LIMB_BITS) & 1u);
        sub = 0u;
    }
    return borrow;
}

/* --------------------------------------------------------------------------------------------- */
/* One row-kernel limb: r = low(a * b + x + c), c = high(...); exact since the sum <= 2^64 - 1.  */
/* ARM UMAAL (ARMv7E-M, v8-M Mainline with DSP, AArch32 A/R v6+) does it in one instruction     */
/* with fixed timing. Cores with no widening multiply (ARMv6-M, v8-M Baseline) build it from the */
/* 16-bit halves of a and b in 32-bit arithmetic. Every other target, and SSF_BN_CONFIG_ASM 0   */
/* on a UMAAL target, uses the 64-bit C expression in the caller's prod.                         */
/* --------------------------------------------------------------------------------------------- */
#if (SSF_BN_CONFIG_ASM == 1) && defined(__GNUC__) && defined(__ARM_ARCH) && \
    !defined(__aarch64__) && \
    (defined(__ARM_FEATURE_DSP) || \
     ((__ARM_ARCH >= 6) && (__ARM_ARCH_PROFILE != 'M') && \
      (defined(__thumb2__) || !defined(__thumb__))))
#define _SSF_BN_ROW_KERNEL_ID (1u)
#define _SSF_BN_ROW_UNROLL (8u)
#define _SSF_BN_MAC(r, x, b, a, c) \
    do { \
        SSFBNLimb_t _lo = (x); \
        __asm__("umaal %0, %1, %2, %3" : "+r"(_lo), "+r"(c) : "r"(a), "r"(b)); \
        (r) = _lo; \
    } while (0)
#elif defined(__ARM_ARCH_6M__) || defined(__ARM_ARCH_8M_BASE__)
#define _SSF_BN_ROW_KERNEL_ID (2u)
#define _SSF_BN_ROW_UNROLL (4u)
/* aLo, aHi are the caller's halves of a; each line is at most (2^16 - 1)^2 + 2 * (2^16 - 1) */
#define _SSF_BN_MAC(r, x, b, a, c) \
    do { \
        SSFBNLimb_t _b = (b); \
        SSFBNLimb_t _x = (x); \
        SSFBNLimb_t _t0 = ((aLo * (_b & 0xFFFFu)) + (_x & 0xFFFFu)) + ((c) & 0xFFFFu); \
        SSFBNLimb_t _t1 = ((aLo * (_b >> 16)) + (_t0 >> 16)) + (_x >> 16); \
        SSFBNLimb_t _t2 = ((aHi * (_b & 0xFFFFu)) + (_t1 & 0xFFFFu)) + ((c) >> 16); \
        (r) = (_t2 << 16) | (_t0 & 0xFFFFu); \
        (c) = ((aHi * (_b >> 16)) + (_t1 >> 16)) + (_t2 >> 16); \
    } while (0)
#else
#define _SSF_BN_ROW_KERNEL_ID (0u)
#define _SSF_BN_ROW_UNROLL (8u)
#define _SSF_BN_MAC(r, x, b, a, c) \
    do { \
        prod = (SSF_CT_MUL32((a), (b)) + (SSFBNDLimb_t)(x)) + \
               (SSFBNDLimb_t)(c); \
        (r) = (SSFBNLimb_t)prod; \
        (c) = (SSFBNLimb_t)(prod >> SSF_BN_LIMB_BITS); \
    } while (0)
#endif

/* --------------------------------------------------------------------------------------------- */
/* r[j] = low(a * b[j] + x[j] + carry) over n limbs; returns the carry out. r may be x or x - 1. */
/* --------------------------------------------------------------------------------------------- */
static SSFBNLimb_t _SSFBNMulAddRow(SSFBNLimb_t *rOut, const SSFBNLimb_t *x, const SSFBNLimb_t *b,
                                   SSFBNLimb_t a, uint32_t n, SSFBNLimb_t carry)
{
#if _SSF_BN_ROW_KERNEL_ID == 0
    SSFBNDLimb_t prod;
#elif _SSF_BN_ROW_KERNEL_ID == 2
    const SSFBNLimb_t aLo = a & 0xFFFFu;
    const SSFBNLimb_t aHi = a >> 16;
#endif

    /* No argument checks by design: innermost hot loop, callers pass checked limb arrays. */
    /* A check here runs once per limb product: measure before adding one. */
    /* a * b + x + carry <= 2^64 - 1, so it is exact. */
    /* Each x[j] is read before r[j] is written, so r == x - 1 shifts the result down safely. */

    /* Is n odd? */
    if ((n & 1u) != 0u)
    {
        /* Yes, do one limb */
        _SSF_BN_MAC(rOut[0], x[0], b[0], a, carry);
        rOut++;
        x++;
        b++;
    }
    /* Is a pair of limbs left over from the groups below? */
    if ((n & 2u) != 0u)
    {
        /* Yes, do two limbs */
        _SSF_BN_MAC(rOut[0], x[0], b[0], a, carry);
        _SSF_BN_MAC(rOut[1], x[1], b[1], a, carry);
        rOut += 2;
        x += 2;
        b += 2;
    }
#if _SSF_BN_ROW_UNROLL == 8
    /* Are four limbs left over from the groups of eight below? */
    if ((n & 4u) != 0u)
    {
        /* Yes, do four limbs */
        _SSF_BN_MAC(rOut[0], x[0], b[0], a, carry);
        _SSF_BN_MAC(rOut[1], x[1], b[1], a, carry);
        _SSF_BN_MAC(rOut[2], x[2], b[2], a, carry);
        _SSF_BN_MAC(rOut[3], x[3], b[3], a, carry);
        rOut += 4;
        x += 4;
        b += 4;
    }
#endif

    /* Is there a whole group of limbs left? */
    n &= ~(uint32_t)(_SSF_BN_ROW_UNROLL - 1u);
    if (n != 0u)
    {
        /* Yes, the rest of the row runs one group per pass, with one branch per group */
        const SSFBNLimb_t *bEnd = &b[n];

        do
        {
            _SSF_BN_MAC(rOut[0], x[0], b[0], a, carry);
            _SSF_BN_MAC(rOut[1], x[1], b[1], a, carry);
            _SSF_BN_MAC(rOut[2], x[2], b[2], a, carry);
            _SSF_BN_MAC(rOut[3], x[3], b[3], a, carry);
#if _SSF_BN_ROW_UNROLL == 8
            _SSF_BN_MAC(rOut[4], x[4], b[4], a, carry);
            _SSF_BN_MAC(rOut[5], x[5], b[5], a, carry);
            _SSF_BN_MAC(rOut[6], x[6], b[6], a, carry);
            _SSF_BN_MAC(rOut[7], x[7], b[7], a, carry);
#endif
            rOut += _SSF_BN_ROW_UNROLL;
            x += _SSF_BN_ROW_UNROLL;
            b += _SSF_BN_ROW_UNROLL;
        } while (b != bEnd);
    }
    return carry;
}

#if SSF_CONFIG_BN_UNIT_TEST == 1
/* --------------------------------------------------------------------------------------------- */
/* Test-only: the _SSFBNMulAddRow body built (0 C, 1 ARM UMAAL, 2 C with 16-bit halves).         */
/* --------------------------------------------------------------------------------------------- */
uint32_t _SSFBNRowKernelId(void)
{
    return _SSF_BN_ROW_KERNEL_ID;
}

/* --------------------------------------------------------------------------------------------- */
/* Test-only entry to _SSFBNMulAddRow.                                                           */
/* --------------------------------------------------------------------------------------------- */
SSFBNLimb_t _SSFBNMulAddRowTest(SSFBNLimb_t *rOut, const SSFBNLimb_t *x, const SSFBNLimb_t *b,
                                SSFBNLimb_t a, uint32_t n, SSFBNLimb_t carry)
{
    SSF_REQUIRE(rOut != NULL);
    SSF_REQUIRE(x != NULL);
    SSF_REQUIRE(b != NULL);

    return _SSFBNMulAddRow(rOut, x, b, a, n, carry);
}
#endif /* SSF_CONFIG_BN_UNIT_TEST */

/* --------------------------------------------------------------------------------------------- */
/* Schoolbook multiply on raw limb pointers; r is overwritten with na + nb limbs.                */
/* --------------------------------------------------------------------------------------------- */
static void _SSFBNSchoolbookMulRaw(SSFBNLimb_t *rOut, const SSFBNLimb_t *a, uint16_t na,
                                   const SSFBNLimb_t *b, uint16_t nb)
{
    uint16_t i;

    SSF_REQUIRE(rOut != NULL);
    SSF_REQUIRE(a != NULL);
    SSF_REQUIRE(b != NULL);
    SSF_REQUIRE(na >= 1u);
    SSF_REQUIRE(nb >= 1u);
    SSF_REQUIRE(((uint32_t)na + (uint32_t)nb) <= (uint32_t)SSF_BN_MAX_LIMBS);

    memset(rOut, 0, (size_t)(na + nb) * sizeof(SSFBNLimb_t));

    /* No zero-limb skip: secret-data paths require timing independent of operand bits. */
    for (i = 0; i < na; i++)
    {
        SSFBNLimb_t carry = _SSFBNMulAddRow(&rOut[i], &rOut[i], b, a[i], nb, 0u);
/* Disable false positive Visual Studio Code Analysis warning */
#ifdef _WIN32
#pragma warning(push)
#pragma warning(disable:6385)
#endif
        rOut[i + nb] += carry;
#ifdef _WIN32
#pragma warning(pop)
#endif
    }
}

/* --------------------------------------------------------------------------------------------- */
/* One-level Karatsuba mul for same-size even-length operands; r must be 2n limbs, no alias.     */
/* --------------------------------------------------------------------------------------------- */
static void _SSFBNKaratsubaMul(SSFBNLimb_t *rOut, const SSFBNLimb_t *a, const SSFBNLimb_t *b,
                               uint16_t n)
{
    /* half+1-limb sum buffers and n+2-limb mid product, sized for the largest allowed n: */
    /* 2n <= SSF_BN_MAX_LIMBS, so half <= SSF_BN_MAX_LIMBS / 4                            */
    SSFBNLimb_t sumA[(SSF_BN_MAX_LIMBS / 4u) + 1u];
    SSFBNLimb_t sumB[(SSF_BN_MAX_LIMBS / 4u) + 1u];
    SSFBNLimb_t mid[(SSF_BN_MAX_LIMBS / 2u) + 2u];
    uint16_t half;
    uint16_t i;
    SSFBNLimb_t borrow;
    SSFBNDLimb_t addCarry;

    SSF_REQUIRE(rOut != NULL);
    SSF_REQUIRE(a != NULL);
    SSF_REQUIRE(b != NULL);
    SSF_REQUIRE(n >= 1u);
    SSF_REQUIRE((uint32_t)(n * 2u) <= (uint32_t)SSF_BN_MAX_LIMBS);
    SSF_REQUIRE(n >= SSF_BN_KARATSUBA_THRESHOLD);
    SSF_REQUIRE((n & 1u) == 0u);

    half = (uint16_t)(n / 2u);

    /* Step 1: z0 = aL * bL -> r[0..n-1]. */
    _SSFBNSchoolbookMulRaw(rOut, a, half, b, half);

    /* Step 2: z2 = aH * bH -> r[n..2n-1]. */
    _SSFBNSchoolbookMulRaw(&rOut[n], &a[half], half, &b[half], half);

    /* Step 3: sumA = aL + aH, sumB = bL + bH, each (half+1) limbs including the carry bit. */
    sumA[half] = _SSFBNRawAdd(sumA, a, &a[half], half);
    sumB[half] = _SSFBNRawAdd(sumB, b, &b[half], half);

    /* Step 4: mid = sumA * sumB -> up to 2*(half+1) = n+2 limbs. */
    _SSFBNSchoolbookMulRaw(mid, sumA, (uint16_t)(half + 1u), sumB, (uint16_t)(half + 1u));

    /* Step 5: mid -= z0 (occupying r[0..n-1]). */
    borrow = _SSFBNRawSub(mid, mid, rOut, n);
    /* Fixed two-limb borrow propagation; a zero borrow subtracts nothing */
    for (i = n; i < (uint16_t)(n + 2u); i++)
    {
        _SSF_BN_COUNT(_ssfbnKaratsubaPropIters);
        SSFBNDLimb_t diff = (SSFBNDLimb_t)mid[i] - (SSFBNDLimb_t)borrow;
        mid[i] = (SSFBNLimb_t)diff;
        borrow = (SSFBNLimb_t)((diff >> SSF_BN_LIMB_BITS) & 1u);
    }

    /* Step 6: mid -= z2 (occupying r[n..2n-1]). */
    borrow = _SSFBNRawSub(mid, mid, &rOut[n], n);
    /* Fixed two-limb borrow propagation; a zero borrow subtracts nothing */
    for (i = n; i < (uint16_t)(n + 2u); i++)
    {
        _SSF_BN_COUNT(_ssfbnKaratsubaPropIters);
        SSFBNDLimb_t diff = (SSFBNDLimb_t)mid[i] - (SSFBNDLimb_t)borrow;
        mid[i] = (SSFBNLimb_t)diff;
        borrow = (SSFBNLimb_t)((diff >> SSF_BN_LIMB_BITS) & 1u);
    }

    /* Step 7: r[half .. half+n+1] += mid[0 .. n+1], propagate carry through higher r limbs. */
    addCarry = 0;
    for (i = 0; i < (uint16_t)(n + 2u); i++)
    {
        addCarry += ((SSFBNDLimb_t)rOut[half + i] + (SSFBNDLimb_t)mid[i]);
        rOut[half + i] = (SSFBNLimb_t)addCarry;
        addCarry >>= SSF_BN_LIMB_BITS;
    }
    /* Tail carry propagation to the top of r, fixed length; a zero carry adds nothing */
    for (i = (uint16_t)((half + n) + 2u); i < (uint16_t)(2u * n); i++)
    {
        _SSF_BN_COUNT(_ssfbnKaratsubaPropIters);
        addCarry += (SSFBNDLimb_t)rOut[i];
        rOut[i] = (SSFBNLimb_t)addCarry;
        addCarry >>= SSF_BN_LIMB_BITS;
    }
}

/* --------------------------------------------------------------------------------------------- */
/* r = a * b without argument checks; Karatsuba at threshold for same-size even lengths.         */
/* --------------------------------------------------------------------------------------------- */
static void _SSFBNMulCore(SSFBN_t *rOut, const SSFBN_t *a, const SSFBN_t *b)
{
    uint16_t rLen;
    uint16_t i;

    /* No argument checks by design: SSFBNMul and _SSFBNModMulNISTFast check before calling. */
    /* Removing them made P-256 / P-384 0.4 to 0.65% faster (measured). */
    rLen = (uint16_t)(a->len + b->len);

    /* Is this a same-size, even-length multiply at or above the Karatsuba threshold? */
    if ((a->len == b->len) &&
        (a->len >= SSF_BN_KARATSUBA_THRESHOLD) &&
        ((a->len & 1u) == 0u))
    {
        /* Yes, dispatch to Karatsuba -- ~0.75*n^2 single-limb multiplies vs n^2 schoolbook. */
        _SSFBNKaratsubaMul(rOut->limbs, a->limbs, b->limbs, a->len);
        rOut->len = rLen;
        return;
    }

    /* No, use schoolbook (handles asymmetric-length or small-operand cases). */
    memset(rOut->limbs, 0, (size_t)rLen * sizeof(SSFBNLimb_t));
    rOut->len = rLen;

    for (i = 0; i < a->len; i++)
    {
        SSFBNDLimb_t carry = 0;
        uint16_t j;

        /* No zero-limb skip -- see _SSFBNSchoolbookMulRaw for rationale. */
        for (j = 0; j < b->len; j++)
        {
            SSFBNDLimb_t prod = (SSF_CT_MUL32(a->limbs[i], b->limbs[j]) +
                                 (SSFBNDLimb_t)rOut->limbs[i + j]) + carry;
            rOut->limbs[i + j] = (SSFBNLimb_t)prod;
            carry = prod >> SSF_BN_LIMB_BITS;
        }
/* Disable false positive Visual Studio Code Analysis warning */
#ifdef _WIN32
#pragma warning(push)
#pragma warning(disable:6385)
#endif
        rOut->limbs[i + b->len] += (SSFBNLimb_t)carry;
#ifdef _WIN32
#pragma warning(pop)
#endif
    }
}

/* --------------------------------------------------------------------------------------------- */
/* r = a * b; Karatsuba for same-size even-length operands at threshold, else schoolbook.        */
/* --------------------------------------------------------------------------------------------- */
void SSFBNMul(SSFBN_t *rOut, const SSFBN_t *a, const SSFBN_t *b)
{
    SSF_REQUIRE(rOut != NULL);
    SSF_REQUIRE(rOut->limbs != NULL);
    SSF_REQUIRE(a != NULL);
    SSF_REQUIRE(a->limbs != NULL);
    SSF_REQUIRE(b != NULL);
    SSF_REQUIRE(b->limbs != NULL);
    SSF_REQUIRE(rOut != a);
    SSF_REQUIRE(rOut != b);
    SSF_REQUIRE(a->len >= 1u);
    SSF_REQUIRE(b->len >= 1u);
    SSF_REQUIRE(a->len <= a->cap);
    SSF_REQUIRE(b->len <= b->cap);
    SSF_REQUIRE(((uint32_t)a->len + (uint32_t)b->len) <= (uint32_t)SSF_BN_MAX_LIMBS);
    SSF_REQUIRE(((uint32_t)a->len + (uint32_t)b->len) <= (uint32_t)rOut->cap);

    _SSFBNMulCore(rOut, a, b);
}

/* --------------------------------------------------------------------------------------------- */
/* r = a * b where b is a single 32-bit value.                                                   */
/* --------------------------------------------------------------------------------------------- */
void SSFBNMulUint32(SSFBN_t *rOut, const SSFBN_t *a, uint32_t b)
{
    SSFBNDLimb_t carry;
    uint16_t rLen;
    uint16_t i;

    SSF_REQUIRE(rOut != NULL);
    SSF_REQUIRE(rOut->limbs != NULL);
    SSF_REQUIRE(a != NULL);
    SSF_REQUIRE(a->limbs != NULL);
    SSF_REQUIRE(rOut != a);
    SSF_REQUIRE(a->len >= 1u);

    SSF_REQUIRE(((uint32_t)a->len + 1u) <= (uint32_t)SSF_BN_MAX_LIMBS);
    rLen = (uint16_t)(a->len + 1u);
    SSF_REQUIRE(rLen <= rOut->cap);

    carry = 0;
    for (i = 0; i < a->len; i++)
    {
        carry += SSF_CT_MUL32(a->limbs[i], b);
        rOut->limbs[i] = (SSFBNLimb_t)carry;
        carry >>= SSF_BN_LIMB_BITS;
    }
    rOut->limbs[a->len] = (SSFBNLimb_t)carry;
    rOut->len = rLen;
}

/* --------------------------------------------------------------------------------------------- */
/* t[0 .. 2n) = (2 * t) + a[i]^2 at limb 2i, i < n: completes a square from its upper triangle.  */
/* --------------------------------------------------------------------------------------------- */
static void _SSFBNSquareDoubleAddDiag(SSFBNLimb_t *t, const SSFBNLimb_t *a, uint32_t n)
{
    const SSFBNLimb_t zero = 0u;
    SSFBNLimb_t lo;
    SSFBNLimb_t hi;
    SSFBNLimb_t shiftCarry = 0u;
    SSFBNLimb_t carry = 0u;
    uint32_t i;

    /* No argument checks by design: one fixed pass per squaring, callers pass checked arrays. */

    for (i = 0u; i < n; i++)
    {
        /* The row kernel's step squares a[i]; each body needs its own working names */
        const SSFBNLimb_t ai = a[i];
#if _SSF_BN_ROW_KERNEL_ID == 0
        SSFBNDLimb_t prod;
#elif _SSF_BN_ROW_KERNEL_ID == 2
        const SSFBNLimb_t aLo = ai & 0xFFFFu;
        const SSFBNLimb_t aHi = ai >> 16;
#endif

        /* Two limbs per step: shift them left one bit, add a[i]^2 and the running carry. */
        /* Low limb: low(a[i]^2 + shifted + carry), exact as in the row kernel; carry takes */
        /* the high word. High limb: the same step with a zero multiplicand adds that word  */
        /* to the shifted high limb and leaves the carry out (0 or 1). Written as a 64-bit   */
        /* sum of the two, clang for ARMv6-M tests the carry with a compare and a branch.    */
        lo = t[2u * i];
        hi = t[(2u * i) + 1u];
        _SSF_BN_MAC(t[2u * i], (SSFBNLimb_t)((lo << 1) | shiftCarry), ai, ai, carry);
        _SSF_BN_MAC(t[(2u * i) + 1u],
                    (SSFBNLimb_t)((hi << 1) | (lo >> (SSF_BN_LIMB_BITS - 1u))), zero, ai, carry);
        shiftCarry = hi >> (SSF_BN_LIMB_BITS - 1u);
    }
}

/* --------------------------------------------------------------------------------------------- */
/* r = a * a via triangular squaring (strict upper triangle, doubled, then diagonal added).      */
/* --------------------------------------------------------------------------------------------- */
void SSFBNSquare(SSFBN_t *rOut, const SSFBN_t *a)
{
    uint32_t n;
    uint32_t i;
    uint16_t rLen;

    SSF_REQUIRE(rOut != NULL);
    SSF_REQUIRE(rOut->limbs != NULL);
    SSF_REQUIRE(a != NULL);
    SSF_REQUIRE(a->limbs != NULL);
    SSF_REQUIRE(rOut != a);
    SSF_REQUIRE(a->len >= 1u);
    SSF_REQUIRE(a->len <= a->cap);
    SSF_REQUIRE(((uint32_t)a->len * 2u) <= (uint32_t)SSF_BN_MAX_LIMBS);

    n = (uint32_t)a->len;
    rLen = (uint16_t)(n * 2u);
    SSF_REQUIRE(rLen <= rOut->cap);

    memset(rOut->limbs, 0, (size_t)rLen * sizeof(SSFBNLimb_t));
    rOut->len = rLen;

    /* Step 1: strict upper triangle a[i]*a[j] (i<j); one row-kernel call per row, as in      */
    /* SSFBNMontSquare. r[2n-1] stays 0 so step 2 fits. No zero-limb skip.                     */
    for (i = 0u; (i + 1u) < n; i++)
    {
        rOut->limbs[i + n] += _SSFBNMulAddRow(&rOut->limbs[(2u * i) + 1u],
                                              &rOut->limbs[(2u * i) + 1u], &a->limbs[i + 1u],
                                              a->limbs[i], (n - i) - 1u, 0u);
    }

    /* Steps 2 and 3: double the upper triangle and add the diagonal a[i]^2, in one fixed pass */
    _SSFBNSquareDoubleAddDiag(rOut->limbs, a->limbs, n);
    _SSF_BN_COUNT_ADD(_ssfbnSquareCarryIters, n);
}

/* --------------------------------------------------------------------------------------------- */
/* r = (a + b) mod m.                                                                            */
/* --------------------------------------------------------------------------------------------- */
void SSFBNModAdd(SSFBN_t *rOut, const SSFBN_t *a, const SSFBN_t *b, const SSFBN_t *m)
{
    SSFBNLimb_t carry;
    SSFBNLimb_t borrow;
    SSFBNLimb_t mask;
    SSFBNDLimb_t addCarry;
    uint32_t i;

    SSF_REQUIRE(rOut != NULL);
    SSF_REQUIRE(rOut->limbs != NULL);
    SSF_REQUIRE(a != NULL);
    SSF_REQUIRE(a->limbs != NULL);
    SSF_REQUIRE(b != NULL);
    SSF_REQUIRE(b->limbs != NULL);
    SSF_REQUIRE(m != NULL);
    SSF_REQUIRE(m->limbs != NULL);
    SSF_REQUIRE(a->len == m->len);
    SSF_REQUIRE(b->len == m->len);
    SSF_REQUIRE(m->len >= 1u);
    SSF_REQUIRE(m->len <= rOut->cap);

    rOut->len = m->len;
    carry = _SSFBNRawAdd(rOut->limbs, a->limbs, b->limbs, m->len);

    /* Subtract m in place, no temporary */
    borrow = _SSFBNRawSub(rOut->limbs, rOut->limbs, m->limbs, m->len);

    /* a + b < m exactly when the add did not carry and the subtract borrowed: add m back, CT */
    mask = (SSFBNLimb_t)(0u - (SSFCryptCTIsZero(carry) & SSFCryptCTNonZero(borrow)));
    SSF_CT_VALUE_BARRIER(mask);
    addCarry = 0u;
    for (i = 0u; i < m->len; i++)
    {
        addCarry += ((SSFBNDLimb_t)rOut->limbs[i] + (SSFBNDLimb_t)(m->limbs[i] & mask));
        rOut->limbs[i] = (SSFBNLimb_t)addCarry;
        addCarry >>= SSF_BN_LIMB_BITS;
    }
}

/* --------------------------------------------------------------------------------------------- */
/* r = (a - b) mod m.                                                                            */
/* --------------------------------------------------------------------------------------------- */
void SSFBNModSub(SSFBN_t *rOut, const SSFBN_t *a, const SSFBN_t *b, const SSFBN_t *m)
{
    SSFBNLimb_t borrow;

    SSF_REQUIRE(rOut != NULL);
    SSF_REQUIRE(rOut->limbs != NULL);
    SSF_REQUIRE(a != NULL);
    SSF_REQUIRE(a->limbs != NULL);
    SSF_REQUIRE(b != NULL);
    SSF_REQUIRE(b->limbs != NULL);
    SSF_REQUIRE(m != NULL);
    SSF_REQUIRE(m->limbs != NULL);
    SSF_REQUIRE(a->len == m->len);
    SSF_REQUIRE(b->len == m->len);
    SSF_REQUIRE(m->len >= 1u);
    SSF_REQUIRE(m->len <= rOut->cap);

    rOut->len = m->len;
    borrow = _SSFBNRawSub(rOut->limbs, a->limbs, b->limbs, m->len);

    /* If borrow, add m back; CT via value-masked add. */
    {
        SSFBNLimb_t mask = (SSFBNLimb_t)(0u - SSFCryptCTNonZero(borrow));
        SSFBNDLimb_t carry = 0;
        uint32_t i;
        SSF_CT_VALUE_BARRIER(mask);
        for (i = 0; i < m->len; i++)
        {
            carry += ((SSFBNDLimb_t)rOut->limbs[i] + (SSFBNDLimb_t)(m->limbs[i] & mask));
            rOut->limbs[i] = (SSFBNLimb_t)carry;
            carry >>= SSF_BN_LIMB_BITS;
        }
    }
}

/* --------------------------------------------------------------------------------------------- */
/* q = a / b (when qOutOpt) and rem = a mod b, at outLen limbs, constant time: one restoring    */
/* step per bit of a's width, the partial remainder below 2b in b's width plus a carry bit. The  */
/* step count and every index come from the widths; no bit length is measured.                   */
/* --------------------------------------------------------------------------------------------- */
static void _SSFBNDivModCT(SSFBN_t *qOutOpt, SSFBN_t *remOut, const SSFBN_t *a, const SSFBN_t *b,
                           uint16_t outLen)
{
    SSFBN_DEFINE(r, SSF_BN_MAX_LIMBS);
    SSFBN_DEFINE(t, SSF_BN_MAX_LIMBS);
    uint16_t n = b->len;
    uint32_t bit;
    uint16_t j;

    SSF_REQUIRE((n <= outLen) && (outLen <= remOut->cap));
    SSF_REQUIRE((qOutOpt == NULL) || ((a->len <= outLen) && (outLen <= qOutOpt->cap)));

    SSFBNSetZero(&r, n);
    t.len = n;
    if (qOutOpt != NULL) SSFBNSetZero(qOutOpt, outLen);

    for (bit = (uint32_t)a->len * SSF_BN_LIMB_BITS; bit > 0u; )
    {
        SSFBNLimb_t carry = r.limbs[n - 1u] >> (SSF_BN_LIMB_BITS - 1u);
        SSFBNLimb_t mask;

        _SSF_BN_COUNT(_ssfbnCTSteps);
        bit--;

        /* r = 2r + the next bit of a; r was below b, so 2r + 1 < 2b and carry is its top bit */
        SSFBNShiftLeft1(&r);
        r.limbs[0] |= (a->limbs[bit / SSF_BN_LIMB_BITS] >> (bit % SSF_BN_LIMB_BITS)) & 1u;

        /* Take b off where carry:r >= b, that is where carry is set or r - b does not borrow */
        mask = 0u - (carry | (_SSFBNRawSub(t.limbs, r.limbs, b->limbs, n) ^ 1u));
        SSF_CT_VALUE_BARRIER(mask);
        for (j = 0u; j < n; j++) r.limbs[j] = (t.limbs[j] & mask) | (r.limbs[j] & ~mask);
        if (qOutOpt != NULL)
        {
            qOutOpt->limbs[bit / SSF_BN_LIMB_BITS] |= (mask & 1u) << (bit % SSF_BN_LIMB_BITS);
        }
    }

    SSFBNSetZero(remOut, outLen);
    memcpy(remOut->limbs, r.limbs, (size_t)n * sizeof(SSFBNLimb_t));
    SSFBNZeroize(&r);
    _SSF_BN_SCRUB_HOOK(r.limbs, (size_t)r.cap * sizeof(SSFBNLimb_t));
    SSFBNZeroize(&t);
    _SSF_BN_SCRUB_HOOK(t.limbs, (size_t)t.cap * sizeof(SSFBNLimb_t));
}

/* --------------------------------------------------------------------------------------------- */
/* r = a mod m for odd m, constant-time: a in modulus-width chunks folded in Montgomery form.    */
/* --------------------------------------------------------------------------------------------- */
static void _SSFBNModMont(SSFBN_t *rOut, const SSFBN_t *a, const SSFBN_t *m)
{
    SSFBNMONT_DEFINE(ctx, SSF_BN_MAX_MOD_LIMBS);
    SSFBN_DEFINE(acc, SSF_BN_MAX_MOD_LIMBS);
    SSFBN_DEFINE(c, SSF_BN_MAX_MOD_LIMBS);
    uint16_t n;

    SSF_REQUIRE(rOut != NULL);
    SSF_REQUIRE(a != NULL);
    SSF_REQUIRE(m != NULL);
    SSF_REQUIRE(m->len <= SSF_BN_MAX_MOD_LIMBS);
    SSF_REQUIRE(a->len <= (2u * m->len));
    SSF_REQUIRE((m->limbs[0] & 1u) != 0u);

    n = m->len;
    SSFBNMontInit(&ctx, m);

    /* Is a wider than m? (lengths are public) */
    if (a->len > n)
    {
        /* Yes, a = hi * R + lo: acc = hi * R^2, c = lo * R, so acc + c = a * R (mod m) */
        c.len = (uint16_t)(a->len - n);
        memcpy(c.limbs, &a->limbs[n], (size_t)c.len * sizeof(SSFBNLimb_t));
        SSFBNMontConvertIn(&acc, &c, &ctx);
        SSFBNMontMul(&acc, &acc, &ctx.rr, &ctx);
        c.len = n;
        memcpy(c.limbs, a->limbs, (size_t)n * sizeof(SSFBNLimb_t));
        SSFBNMontConvertIn(&c, &c, &ctx);
        SSFBNModAdd(&acc, &acc, &c, m);
    }
    else
    {
        /* No, acc = a * R (mod m) directly */
        c.len = a->len;
        memcpy(c.limbs, a->limbs, (size_t)a->len * sizeof(SSFBNLimb_t));
        SSFBNMontConvertIn(&acc, &c, &ctx);
    }

    /* Each chunk is < R and R^2 mod m < m, so every product is exact; r = acc * R^-1 = a */
    SSFBNMontConvertOut(rOut, &acc, &ctx);

    /* Zeroize the intermediates and the context, since m may be a secret prime */
    SSFBNZeroize(&acc);
    _SSF_BN_SCRUB_HOOK(acc.limbs, (size_t)acc.cap * sizeof(SSFBNLimb_t));
    SSFBNZeroize(&c);
    _SSF_BN_SCRUB_HOOK(c.limbs, (size_t)c.cap * sizeof(SSFBNLimb_t));
    SSFBNZeroize(&ctx.mod);
    _SSF_BN_SCRUB_HOOK(ctx.mod.limbs, (size_t)ctx.mod.cap * sizeof(SSFBNLimb_t));
    SSFBNZeroize(&ctx.rr);
    _SSF_BN_SCRUB_HOOK(ctx.rr.limbs, (size_t)ctx.rr.cap * sizeof(SSFBNLimb_t));
}

/* --------------------------------------------------------------------------------------------- */
/* r = a mod m. a->len may be up to 2 * m->len. Constant-time.                                   */
/* --------------------------------------------------------------------------------------------- */
void SSFBNMod(SSFBN_t *rOut, const SSFBN_t *a, const SSFBN_t *m)
{
#if SSF_CONFIG_BN_UNIT_TEST == 1
    _ssfbnModCallCount++;
#endif /* SSF_CONFIG_BN_UNIT_TEST */

    SSF_REQUIRE(rOut != NULL);
    SSF_REQUIRE(rOut->limbs != NULL);
    SSF_REQUIRE(a != NULL);
    SSF_REQUIRE(a->limbs != NULL);
    SSF_REQUIRE(m != NULL);
    SSF_REQUIRE(m->limbs != NULL);
    SSF_REQUIRE(SSFBNIsZero(m) == false);
    SSF_REQUIRE(a->len <= (2u * m->len));
    SSF_REQUIRE(a->len <= SSF_BN_MAX_LIMBS);
    SSF_REQUIRE(m->len >= 1u);
    SSF_REQUIRE(m->len <= rOut->cap);

    /* Is m odd and no wider than a Montgomery modulus, as RSA's p, q and n are? */
    if (((m->limbs[0] & 1u) != 0u) && (m->len <= SSF_BN_MAX_MOD_LIMBS))
    {
        /* Yes, constant-time Montgomery reduction; m's parity and length are public */
        _SSFBNModMont(rOut, a, m);
    }
    else
    {
        /* No, Montgomery needs an odd modulus: constant-time shift-and-subtract */
        _SSF_BN_COUNT(_ssfbnModShiftCalls);
        _SSFBNDivModCT(NULL, rOut, a, m, m->len);
    }
}

/* --------------------------------------------------------------------------------------------- */
/* r = (a * b) mod m.                                                                            */
/* --------------------------------------------------------------------------------------------- */
void SSFBNModMul(SSFBN_t *rOut, const SSFBN_t *a, const SSFBN_t *b, const SSFBN_t *m)
{
    SSFBN_DEFINE(prod, SSF_BN_MAX_LIMBS);

    _SSF_BN_COUNT(_ssfbnFullWidthCalls);

    SSF_REQUIRE(rOut != NULL);
    SSF_REQUIRE(rOut->limbs != NULL);
    SSF_REQUIRE(a != NULL);
    SSF_REQUIRE(a->limbs != NULL);
    SSF_REQUIRE(b != NULL);
    SSF_REQUIRE(b->limbs != NULL);
    SSF_REQUIRE(m != NULL);
    SSF_REQUIRE(m->limbs != NULL);
    SSF_REQUIRE(a->len == m->len);
    SSF_REQUIRE(b->len == m->len);
    SSF_REQUIRE(m->len >= 1u);
    SSF_REQUIRE(((uint32_t)a->len + (uint32_t)b->len) <= (uint32_t)SSF_BN_MAX_LIMBS);
    SSF_REQUIRE(m->len <= rOut->cap);

    SSFBNMul(&prod, a, b);
    SSFBNMod(rOut, &prod, m);
}

/* --------------------------------------------------------------------------------------------- */
/* r = (a * b) mod m, constant-time, by fixed-iteration shift-and-subtract (any m).              */
/* --------------------------------------------------------------------------------------------- */
static void _SSFBNModMulCTShift(SSFBN_t *rOut, const SSFBN_t *a, const SSFBN_t *b,
                                const SSFBN_t *m)
{
    SSFBN_DEFINE(prod, SSF_BN_MAX_LIMBS);
    SSFBN_DEFINE(shifted, SSF_BN_MAX_LIMBS);
    SSFBN_DEFINE(tmp, SSF_BN_MAX_LIMBS);
    uint16_t i;
    uint16_t j;
    uint16_t prodLen;
    uint32_t nIters;
    uint32_t k;
    SSFBNLimb_t mask;
    SSFBNLimb_t borrow;

    _SSF_BN_COUNT(_ssfbnSlowPathCalls);

    /* prod = a * b. SSFBNMul has no zero-limb shortcut so it is CT over (a, b). */
    SSFBNMul(&prod, a, b);
    prodLen = (uint16_t)(2u * m->len);
    prod.len = prodLen;

    /* shifted = m << (m->len * 32). Place m in the high half of a 2n-limb buffer; low half is 0. */
    SSFBNSetZero(&shifted, prodLen);
    for (i = 0; i < m->len; i++)
    {
        shifted.limbs[i + m->len] = m->limbs[i];
    }
    shifted.len = prodLen;
    tmp.len = prodLen;

    /* Fixed-iteration shift-and-subtract: nIters = m->len * 32 + 1 covers all possible shifts. */
    nIters = ((uint32_t)m->len * SSF_BN_LIMB_BITS) + 1u;
    for (k = 0; k < nIters; k++)
    {
        borrow = _SSFBNRawSub(tmp.limbs, prod.limbs, shifted.limbs, prodLen);
        /* mask = all-ones if borrow == 0 (subtract was valid, i.e. prod >= shifted), else 0. */
        mask = (SSFBNLimb_t)(borrow - 1u);
        SSF_CT_VALUE_BARRIER(mask);
        for (j = 0; j < prodLen; j++)
        {
            prod.limbs[j] = (tmp.limbs[j] & mask) | (prod.limbs[j] & ~mask);
        }
        SSFBNShiftRight1(&shifted);
    }

    /* After the loop, prod < m and the high m->len limbs of prod are zero. Copy the low half. */
    rOut->len = m->len;
    memcpy(rOut->limbs, prod.limbs, (size_t)m->len * sizeof(SSFBNLimb_t));
}

/* --------------------------------------------------------------------------------------------- */
/* r = (a * b) mod m for odd m, constant-time, by two Montgomery multiplies.                     */
/* --------------------------------------------------------------------------------------------- */
static void _SSFBNModMulCTMont(SSFBN_t *rOut, const SSFBN_t *a, const SSFBN_t *b, const SSFBN_t *m)
{
    SSFBNLimb_t rrL[SSF_BN_MAX_MOD_LIMBS];
    SSFBNMont_t ctx;
    SSFBN_DEFINE(t, SSF_BN_MAX_MOD_LIMBS);

    SSF_REQUIRE(rOut != NULL);
    SSF_REQUIRE(a != NULL);
    SSF_REQUIRE(b != NULL);
    SSF_REQUIRE(m != NULL);
    SSF_REQUIRE(m->len <= SSF_BN_MAX_MOD_LIMBS);
    SSF_REQUIRE((m->limbs[0] & 1u) != 0u);

    /* The context's modulus is m itself, read where it lies; only R^2 is the context's own. */
    /* r may still be m: r is written once, by the last SSFBNMontMul's final subtract, which */
    /* reads each limb of m before it writes that limb of r. r may not overlap m otherwise.  */
    ctx.mod.limbs = m->limbs;
    ctx.mod.len = m->len;
    ctx.mod.cap = m->cap;
    ctx.rr.limbs = rrL;
    ctx.rr.len = 0u;
    ctx.rr.cap = SSF_BN_MAX_MOD_LIMBS;
    ctx.mp = 0u;
    ctx.len = 0u;

    /* a * b * R^-1, then times R^2 * R^-1: exact when a < m or b < m (the other < R) */
    SSFBNMontInit(&ctx, m);
    SSFBNMontMul(&t, a, b, &ctx);
    SSFBNMontMul(rOut, &t, &ctx.rr, &ctx);

    /* Zeroize the intermediate, and R^2 mod m in case m is a secret prime */
    SSFBNZeroize(&t);
    _SSF_BN_SCRUB_HOOK(t.limbs, (size_t)t.cap * sizeof(SSFBNLimb_t));
    SSFBNZeroize(&ctx.rr);
    _SSF_BN_SCRUB_HOOK(ctx.rr.limbs, (size_t)ctx.rr.cap * sizeof(SSFBNLimb_t));
}

/* --------------------------------------------------------------------------------------------- */
/* r = (a * b) mod m, constant-time.                                                             */
/* --------------------------------------------------------------------------------------------- */
void SSFBNModMulCT(SSFBN_t *rOut, const SSFBN_t *a, const SSFBN_t *b, const SSFBN_t *m)
{
    uint8_t aLtM;
    uint8_t bLtM;

    SSF_REQUIRE(rOut != NULL);
    SSF_REQUIRE(rOut->limbs != NULL);
    SSF_REQUIRE(a != NULL);
    SSF_REQUIRE(a->limbs != NULL);
    SSF_REQUIRE(b != NULL);
    SSF_REQUIRE(b->limbs != NULL);
    SSF_REQUIRE(m != NULL);
    SSF_REQUIRE(m->limbs != NULL);
    SSF_REQUIRE(a->len == m->len);
    SSF_REQUIRE(b->len == m->len);
    SSF_REQUIRE(m->len >= 1u);
    SSF_REQUIRE(SSFBNIsZero(m) == false);
    /* Odd m goes through Montgomery (no 2N-limb product); even m forms the full product (BN-04) */
    SSF_REQUIRE(((m->limbs[0] & 1u) != 0u) ? (m->len <= SSF_BN_MAX_MOD_LIMBS) :
                ((2u * (uint32_t)m->len) <= (uint32_t)SSF_BN_MAX_LIMBS));
    SSF_REQUIRE(m->len <= rOut->cap);

    _SSF_BN_COUNT(_ssfbnFullWidthCalls);

    /* Exact only if a < m or b < m; compares combined branch-free */
    aLtM = (uint8_t)(SSFBNCmp(a, m) < 0);
    bLtM = (uint8_t)(SSFBNCmp(b, m) < 0);
    SSF_REQUIRE((aLtM | bLtM) != 0u);

    /* Is m odd, as every in-tree caller's (RSA n, p, q; prime moduli) is? */
    if ((m->limbs[0] & 1u) != 0u)
    {
        /* Yes, use the faster Montgomery reduction; m is public */
        _SSFBNModMulCTMont(rOut, a, b, m);
    }
    else
    {
        /* No, Montgomery needs an odd modulus */
        _SSFBNModMulCTShift(rOut, a, b, m);
    }
}

/* --------------------------------------------------------------------------------------------- */
/* r = (a * b) mod m for odd m, constant-time; SSFBNModMulCT without its even-modulus path.      */
/* --------------------------------------------------------------------------------------------- */
void SSFBNModMulCTOdd(SSFBN_t *rOut, const SSFBN_t *a, const SSFBN_t *b, const SSFBN_t *m)
{
    uint8_t aLtM;
    uint8_t bLtM;

    SSF_REQUIRE(rOut != NULL);
    SSF_REQUIRE(rOut->limbs != NULL);
    SSF_REQUIRE(a != NULL);
    SSF_REQUIRE(a->limbs != NULL);
    SSF_REQUIRE(b != NULL);
    SSF_REQUIRE(b->limbs != NULL);
    SSF_REQUIRE(m != NULL);
    SSF_REQUIRE(m->limbs != NULL);
    SSF_REQUIRE(a->len == m->len);
    SSF_REQUIRE(b->len == m->len);
    SSF_REQUIRE(m->len >= 1u);
    SSF_REQUIRE((m->limbs[0] & 1u) != 0u);
    SSF_REQUIRE(m->len <= SSF_BN_MAX_MOD_LIMBS); /* Montgomery: no 2N-limb product (BN-04) */
    SSF_REQUIRE(m->len <= rOut->cap);

    _SSF_BN_COUNT(_ssfbnFullWidthCalls);

    /* Exact only if a < m or b < m; compares combined branch-free */
    aLtM = (uint8_t)(SSFBNCmp(a, m) < 0);
    bLtM = (uint8_t)(SSFBNCmp(b, m) < 0);
    SSF_REQUIRE((aLtM | bLtM) != 0u);

    _SSFBNModMulCTMont(rOut, a, b, m);
}

/* --------------------------------------------------------------------------------------------- */
/* r = (a * a) mod m.                                                                            */
/* --------------------------------------------------------------------------------------------- */
void SSFBNModSquare(SSFBN_t *rOut, const SSFBN_t *a, const SSFBN_t *m)
{
    SSFBN_DEFINE(prod, SSF_BN_MAX_LIMBS);

    SSF_REQUIRE(rOut != NULL);
    SSF_REQUIRE(rOut->limbs != NULL);
    SSF_REQUIRE(a != NULL);
    SSF_REQUIRE(a->limbs != NULL);
    SSF_REQUIRE(m != NULL);
    SSF_REQUIRE(m->limbs != NULL);
    SSF_REQUIRE(a->len == m->len);
    SSF_REQUIRE(m->len >= 1u);
    SSF_REQUIRE(((uint32_t)a->len * 2u) <= (uint32_t)SSF_BN_MAX_LIMBS);
    SSF_REQUIRE(m->len <= rOut->cap);

    SSFBNSquare(&prod, a);
    SSFBNMod(rOut, &prod, m);
}

/* --------------------------------------------------------------------------------------------- */
/* Shifts a left by nBits (< 32 * len) in place, constant time in nBits and in a's value.        */
/* --------------------------------------------------------------------------------------------- */
static void _SSFBNShiftLeftCT(SSFBN_t *aInOut, uint32_t nBits)
{
    uint32_t width = (uint32_t)aInOut->len * SSF_BN_LIMB_BITS;
    uint32_t sh;
    uint32_t b;
    uint16_t i;

    SSF_REQUIRE(nBits < width);

    /* One pass per bit b of nBits, as SSFBNShiftRightCT; top-down, so every source is unread */
    for (b = 0u, sh = 1u; sh < width; b++, sh <<= 1)
    {
        uint32_t m = 0u - ((nBits >> b) & 1u);

        SSF_CT_VALUE_BARRIER(m);
        for (i = aInOut->len; i > 0u; )
        {
            SSFBNLimb_t v;

            i--;
            /* Is this pass a shift within limbs? (public) */
            if (sh < SSF_BN_LIMB_BITS)
            {
                /* Yes, combine this limb with the high bits of the one below */
                SSFBNLimb_t lo = (i > 0u) ? aInOut->limbs[i - 1u] : 0u;
                v = (aInOut->limbs[i] << sh) | (lo >> (SSF_BN_LIMB_BITS - sh));
            }
            else
            {
                /* No, move whole limbs up by sh / 32 */
                uint32_t d = sh / SSF_BN_LIMB_BITS;
                v = ((uint32_t)i >= d) ? aInOut->limbs[(uint32_t)i - d] : 0u;
            }
            aInOut->limbs[i] = (v & m) | (aInOut->limbs[i] & ~m);
        }
    }
}

/* --------------------------------------------------------------------------------------------- */
/* r = gcd(a, b), constant time but for whether a or b is zero: the common twos are taken out,  */
/* then a binary gcd runs a fixed 2 * 32 * len steps (each takes a bit off u + v at least).      */
/* --------------------------------------------------------------------------------------------- */
void SSFBNGcd(SSFBN_t *rOut, const SSFBN_t *a, const SSFBN_t *b)
{
    SSFBN_DEFINE(u, SSF_BN_MAX_LIMBS);
    SSFBN_DEFINE(v, SSF_BN_MAX_LIMBS);
    SSFBN_DEFINE(t, SSF_BN_MAX_LIMBS);
    uint32_t tzA;
    uint32_t tzB;
    uint32_t k;
    uint32_t i;

    SSF_REQUIRE(rOut != NULL);
    SSF_REQUIRE(rOut->limbs != NULL);
    SSF_REQUIRE(a != NULL);
    SSF_REQUIRE(a->limbs != NULL);
    SSF_REQUIRE(b != NULL);
    SSF_REQUIRE(b->limbs != NULL);
    SSF_REQUIRE(a->len == b->len);
    SSF_REQUIRE(a->len >= 1u);
    SSF_REQUIRE(a->len <= rOut->cap);

    if (SSFBNIsZero(a)) { SSFBNCopy(rOut, b); return; }
    if (SSFBNIsZero(b)) { SSFBNCopy(rOut, a); return; }

    SSFBNCopy(&u, a);
    SSFBNCopy(&v, b);
    t.len = u.len;

    /* k = min(tz(a), tz(b)); taking 2^k out leaves u or v odd; make u the odd one */
    tzA = SSFBNTrailingZerosCT(&u);
    tzB = SSFBNTrailingZerosCT(&v);
    k = tzA ^ ((tzA ^ tzB) & (0u - SSFCryptCTLt(tzB, tzA)));
    SSFBNShiftRightCT(&u, k);
    SSFBNShiftRightCT(&v, k);
    SSFBNCondSwap(&u, &v, (u.limbs[0] & 1u) ^ 1u);

    /* u stays odd: where v is odd, swap so that v >= u and take u off v; then halve v */
    for (i = 0u; i < (2u * SSF_BN_LIMB_BITS * (uint32_t)u.len); i++)
    {
        SSFBNLimb_t odd = v.limbs[0] & 1u;

        _SSF_BN_COUNT(_ssfbnCTSteps);
        SSFBNCondSwap(&u, &v, odd & _SSFBNRawSub(t.limbs, v.limbs, u.limbs, u.len));
        (void)_SSFBNRawSub(t.limbs, v.limbs, u.limbs, u.len);
        SSFBNCondCopy(&v, &t, odd);
        SSFBNShiftRight1(&v);
    }

    /* v is zero and u the odd part of the gcd: put the common twos back */
    _SSFBNShiftLeftCT(&u, k);
    SSFBNCopy(rOut, &u);
    SSFBNZeroize(&u);
    SSFBNZeroize(&v);
    SSFBNZeroize(&t);
}

/* --------------------------------------------------------------------------------------------- */
/* Computes q = a / b and rem = a mod b, constant time (_SSFBNDivModCT).                         */
/* --------------------------------------------------------------------------------------------- */
/* Not inlined so LTO keeps its frame off SSFRSAKeyGen's frame (the stack peak) */
SSF_NOINLINE
void SSFBNDivMod(SSFBN_t *qOut, SSFBN_t *remOut, const SSFBN_t *a, const SSFBN_t *b)
{
    uint16_t workLen;

    SSF_REQUIRE(qOut != NULL);
    SSF_REQUIRE(qOut->limbs != NULL);
    SSF_REQUIRE(remOut != NULL);
    SSF_REQUIRE(remOut->limbs != NULL);
    SSF_REQUIRE(a != NULL);
    SSF_REQUIRE(a->limbs != NULL);
    SSF_REQUIRE(b != NULL);
    SSF_REQUIRE(b->limbs != NULL);
    SSF_REQUIRE(qOut != remOut);
    SSF_REQUIRE(qOut != a);
    SSF_REQUIRE(qOut != b);
    SSF_REQUIRE(remOut != a);
    SSF_REQUIRE(remOut != b);
    SSF_REQUIRE(a->len >= 1u);
    SSF_REQUIRE(b->len >= 1u);
    SSF_REQUIRE(SSFBNIsZero(b) == false);

    workLen = (a->len > b->len) ? a->len : b->len;
    SSF_REQUIRE(workLen <= qOut->cap);
    SSF_REQUIRE(workLen <= remOut->cap);

    _SSFBNDivModCT(qOut, remOut, a, b, workLen);
}

/* --------------------------------------------------------------------------------------------- */
/* Variable-time q = a / b and rem = a mod b by shift-subtract, for Euclid's public operands.    */
/* --------------------------------------------------------------------------------------------- */
static void _SSFBNDivModVar(SSFBN_t *qOut, SSFBN_t *remOut, const SSFBN_t *a, const SSFBN_t *b)
{
    SSFBN_DEFINE(shifted, SSF_BN_MAX_LIMBS);
    uint32_t aBits;
    uint32_t bBits;
    int32_t shift;
    uint16_t workLen;

    workLen = (a->len > b->len) ? a->len : b->len;
    SSF_REQUIRE(workLen <= qOut->cap);
    SSF_REQUIRE(workLen <= remOut->cap);

    SSFBNSetZero(qOut, workLen);
    SSFBNSetZero(remOut, workLen);
    memcpy(remOut->limbs, a->limbs, (size_t)a->len * sizeof(SSFBNLimb_t));

    aBits = SSFBNBitLen(remOut);
    bBits = SSFBNBitLen(b);

    shift = (int32_t)(aBits - bBits);
    if (shift < 0) return;

    SSFBNSetZero(&shifted, workLen);
    {
        uint16_t i;
        for (i = 0; (i < b->len) && (i < workLen); i++) shifted.limbs[i] = b->limbs[i];
    }
    SSFBNShiftLeft(&shifted, (uint32_t)shift);

    while (shift >= 0)
    {
        SSFBNShiftLeft1(qOut);
        /* Does the remaining dividend contain another copy of the current shifted divisor? */
        if (_SSFBNRawCmp(remOut->limbs, shifted.limbs, workLen) >= 0)
        {
            /* Yes, subtract it and set the new quotient's low bit. */
            _SSFBNRawSub(remOut->limbs, remOut->limbs, shifted.limbs, workLen);
            SSFBNSetBit(qOut, 0u);
        }
        SSFBNShiftRight1(&shifted);
        shift--;
    }
}

/* --------------------------------------------------------------------------------------------- */
/* If gcd(a, m) == 1 writes r = a^(-1) mod m by extended Euclid and returns true (any m).        */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFBNModInvExtEuclid(SSFBN_t *rOut, const SSFBN_t *a, const SSFBN_t *m)
{
    /* Track only s, with its sign apart; values stay below m, so only prod needs 2N limbs */
    SSFBN_DEFINE(old_r, SSF_BN_MAX_MOD_LIMBS);
    SSFBN_DEFINE(cur_r, SSF_BN_MAX_MOD_LIMBS);
    SSFBN_DEFINE(old_s, SSF_BN_MAX_MOD_LIMBS);
    SSFBN_DEFINE(cur_s, SSF_BN_MAX_MOD_LIMBS);
    SSFBN_DEFINE(quotient, SSF_BN_MAX_MOD_LIMBS);
    SSFBN_DEFINE(tmp_r, SSF_BN_MAX_MOD_LIMBS);
    SSFBN_DEFINE(tmp_s, SSF_BN_MAX_MOD_LIMBS);
    SSFBN_DEFINE(prod, SSF_BN_MAX_LIMBS);       /* quotient * cur_s: the only 2N-wide local */
    bool oldSNeg = false;
    bool curSNeg = false;
    uint16_t len;

    SSF_REQUIRE(rOut != NULL);
    SSF_REQUIRE(a != NULL);
    SSF_REQUIRE(m != NULL);
    SSF_REQUIRE(m->len <= SSF_BN_MAX_MOD_LIMBS);

    _SSF_BN_COUNT(_ssfbnSlowPathCalls);

    len = m->len;

    if (SSFBNIsZero(a)) return false;

    /* old_r = m, cur_r = a (reduced mod m if needed) */
    SSFBNCopy(&old_r, m);
    SSFBNCopy(&cur_r, a);

    /* Is a at least m? */
    if (SSFBNCmp(&cur_r, m) >= 0)
    {
        /* Yes, reduce it */
        SSFBNMod(&cur_r, &cur_r, m);
    }
    if (SSFBNIsZero(&cur_r)) return false;

    /* old_s = 0, cur_s = 1 */
    SSFBNSetZero(&old_s, len);
    SSFBNSetOne(&cur_s, len);

    while (SSFBNIsZero(&cur_r) == false)
    {
        bool tmpNeg;

        _SSFBNDivModVar(&quotient, &tmp_r, &old_r, &cur_r);

        /* tmp_s = old_s - quotient * cur_s with sign tracking; reduce mod m to bound product. */
        {
            SSFBN_DEFINE(qxs, SSF_BN_MAX_MOD_LIMBS);
            SSF_ENSURE(((uint32_t)quotient.len + (uint32_t)cur_s.len) <=
                       (uint32_t)SSF_BN_MAX_LIMBS);
            SSFBNMul(&prod, &quotient, &cur_s);
            SSFBNMod(&qxs, &prod, m);

            /* Do old_s and qxs share the same sign? */
            if (oldSNeg == curSNeg)
            {
                /* Yes, subtract magnitudes; is old_s at least qxs? */
                if (SSFBNCmp(&old_s, &qxs) >= 0)
                {
                    /* Yes, the difference keeps old_s's sign */
                    SSFBNSub(&tmp_s, &old_s, &qxs);
                    tmpNeg = oldSNeg;
                }
                else
                {
                    /* No, the difference takes the opposite sign */
                    SSFBNSub(&tmp_s, &qxs, &old_s);
                    tmpNeg = (oldSNeg == false);
                }
            }
            else
            {
                /* No, add magnitudes. */
                SSFBNModAdd(&tmp_s, &old_s, &qxs, m);
                tmpNeg = oldSNeg;
            }
        }

        /* Shift: old = cur, cur = tmp. */
        SSFBNCopy(&old_r, &cur_r);
        SSFBNCopy(&cur_r, &tmp_r);
        SSFBNCopy(&old_s, &cur_s);
        oldSNeg = curSNeg;
        SSFBNCopy(&cur_s, &tmp_s);
        curSNeg = tmpNeg;
    }

    /* Did the algorithm converge with gcd == 1? */
    if (SSFBNIsOne(&old_r) == false) return false;

    /* Build the result in tmp_r (free after the loop): r may alias a or m, both still read */
    /* Is old_s negative and non-zero? */
    if ((oldSNeg) && (SSFBNIsZero(&old_s) == false))
    {
        /* Yes, normalize to the positive representative by computing m - old_s. */
        SSFBNSub(&tmp_r, m, &old_s);
    }
    else
    {
        /* No, old_s is already in [0, m). */
        SSFBNCopy(&tmp_r, &old_s);
    }

    SSF_ENSURE(SSFBNCmp(&tmp_r, m) < 0);

    /* Verify a * x mod m == 1; catches a non-coprime case where the algorithm produced garbage. */
    {
        SSFBN_DEFINE(check, SSF_BN_MAX_MOD_LIMBS);
        SSFBNModMul(&check, a, &tmp_r, m);
        if (SSFBNIsOne(&check) == false) return false;
    }

    /* Verified: only now write r */
    SSFBNCopy(rOut, &tmp_r);
    return true;
}

#if SSF_CONFIG_BN_UNIT_TEST == 1
/* --------------------------------------------------------------------------------------------- */
/* Test-only: extended Euclid, an inverse oracle independent of safegcd (any m).                 */
/* --------------------------------------------------------------------------------------------- */
bool _SSFBNModInvEuclidTest(SSFBN_t *rOut, const SSFBN_t *a, const SSFBN_t *m)
{
    SSF_REQUIRE((rOut != NULL) && (a != NULL) && (m != NULL));
    SSF_REQUIRE((a->len == m->len) && (m->len >= 1u) && (m->len <= SSF_BN_MAX_MOD_LIMBS));
    SSF_REQUIRE(m->len <= rOut->cap);

    return _SSFBNModInvExtEuclid(rOut, a, m);
}
#endif /* SSF_CONFIG_BN_UNIT_TEST */

/* --------------------------------------------------------------------------------------------- */
/* If a^(-1) mod m exists then writes r, returns true, else false.                               */
/* --------------------------------------------------------------------------------------------- */
bool SSFBNModInvExt(SSFBN_t *rOut, const SSFBN_t *a, const SSFBN_t *m)
{
    SSF_REQUIRE(rOut != NULL);
    SSF_REQUIRE(rOut->limbs != NULL);
    SSF_REQUIRE(a != NULL);
    SSF_REQUIRE(a->limbs != NULL);
    SSF_REQUIRE(m != NULL);
    SSF_REQUIRE(m->limbs != NULL);
    SSF_REQUIRE(a->len == m->len);
    SSF_REQUIRE(m->len >= 1u);
    SSF_REQUIRE(m->len <= rOut->cap);
    SSF_REQUIRE(m->len <= SSF_BN_MAX_MOD_LIMBS);

    _SSF_BN_COUNT(_ssfbnFullWidthCalls);

    /* Is m odd? */
    if ((m->limbs[0] & 1u) != 0u)
    {
        /* Yes, the constant-time safegcd (faster than Euclid; any a, reduced or not) */
        return SSFBNModInvCT(rOut, a, m);
    }
    /* No, extended Euclid handles even m (RSA keygen's lambda) */
    return _SSFBNModInvExtEuclid(rOut, a, m);
}

/* --------------------------------------------------------------------------------------------- */
/* If gcd(a, m) == 1 writes r = a^(-1) mod m (odd m, a < m) by safegcd, returns true.            */
/* --------------------------------------------------------------------------------------------- */
bool SSFBNModInvOdd(SSFBN_t *rOut, const SSFBN_t *a, const SSFBN_t *m)
{
    SSF_REQUIRE(rOut != NULL);
    SSF_REQUIRE(rOut->limbs != NULL);
    SSF_REQUIRE(a != NULL);
    SSF_REQUIRE(a->limbs != NULL);
    SSF_REQUIRE(m != NULL);
    SSF_REQUIRE(m->limbs != NULL);
    SSF_REQUIRE(a->len == m->len);
    SSF_REQUIRE(m->len >= 1u);
    SSF_REQUIRE(m->len <= rOut->cap);
    SSF_REQUIRE(m->len <= SSF_BN_MAX_MOD_LIMBS);
    SSF_REQUIRE((m->limbs[0] & 1u) != 0u);
    SSF_REQUIRE(SSFBNCmp(a, m) < 0);

    _SSF_BN_COUNT(_ssfbnFullWidthCalls);

    /* The constant-time safegcd; a = 0 and a sharing a factor with m return false */
    return SSFBNModInvCT(rOut, a, m);
}

/* --------------------------------------------------------------------------------------------- */
/* Constant-time modular inverse: Bernstein-Yang safegcd ("Fast constant-time gcd computation    */
/* and modular inversion", TCHES 2019), with signed 30-bit limbs as described in libsecp256k1's  */
/* doc/safegcd_implementation.md. Written from the paper and that description.                   */
/* --------------------------------------------------------------------------------------------- */
#define _SSF_BN_S30_BITS (30u)
#define _SSF_BN_S30_MASK (0x3FFFFFFFul)

/* Signed 30-bit limbs for n 32-bit limbs: at least 32n + 2 bits, so the top limb keeps a sign */
#define _SSF_BN_S30_LIMBS(n) ((((32u * (uint32_t)(n)) + 2u) + 29u) / 30u)
#define _SSF_BN_S30_MAX_LIMBS _SSF_BN_S30_LIMBS(SSF_BN_MAX_MOD_LIMBS)

/* The signed-limb code needs two's complement, arithmetic right shifts of negative values, */
/* and modular narrowing of uint32_t values above INT32_MAX to int32_t (all implementation-  */
/* defined; every target compiler does all three)                                            */
typedef char _SSFBNS30ArithShiftCheck_t[((((int32_t)-2) >> 1) == (int32_t)-1) &&
                                        ((((int64_t)-2) >> 1) == (int64_t)-1) &&
                                        (((int32_t)0xFFFFFFFEu) == (int32_t)-2) &&
                                        (((int32_t)0x80000000u) == INT32_MIN) ? 1 : -1];

/* 2x2 transition matrix of 30 divsteps: 2^30 * (f', g') = (u * f + v * g, q * f + r * g) */
typedef struct
{
    int32_t u;
    int32_t v;
    int32_t q;
    int32_t r;
} _SSFBNS30Trans_t;

/* --------------------------------------------------------------------------------------------- */
/* Runs 30 divsteps on the low bits of f (odd) and g, sets t, returns the new delta.             */
/* --------------------------------------------------------------------------------------------- */
static int32_t _SSFBNS30Divsteps(int32_t delta, uint32_t f0, uint32_t g0, _SSFBNS30Trans_t *tOut)
{
    uint32_t u = 1u;
    uint32_t v = 0u;
    uint32_t q = 0u;
    uint32_t r = 1u;
    uint32_t f = f0;
    uint32_t g = g0;
    uint32_t d = (uint32_t)delta;
    uint32_t c1;
    uint32_t c2;
    uint32_t x;
    uint32_t i;

    /* No argument checks by design: called per batch by SSFBNModInvCT only, with its locals. */

    /* Each step is divstep(delta, f, g) of the paper, branch-free; |delta| stays below 2^31 */
    for (i = 0u; i < _SSF_BN_S30_BITS; i++)
    {
        /* c1 all ones when delta > 0 and g is odd: then (f, g) = (g, -f) and delta = -delta */
        c1 = 0u - d;
        c2 = g & 1u;
        SSF_CT_VALUE_BARRIER(c1);
        SSF_CT_VALUE_BARRIER(c2);
        c1 = (0u - (c1 >> 31)) & (0u - c2);
        x = (f ^ g) & c1;
        f ^= x;
        g ^= x;
        g = (g ^ c1) - c1;
        x = (u ^ q) & c1;
        u ^= x;
        q ^= x;
        q = (q ^ c1) - c1;
        x = (v ^ r) & c1;
        v ^= x;
        r ^= x;
        r = (r ^ c1) - c1;
        d = (d ^ c1) - c1;

        /* c2 all ones when g is odd (always after a swap): g += f, and its row adds f's row */
        c2 = g & 1u;
        SSF_CT_VALUE_BARRIER(c2);
        c2 = 0u - c2;
        g += f & c2;
        q += u & c2;
        r += v & c2;

        /* g is now even: halve it, and double f's row to keep the common scale 2^i */
        d++;
        g >>= 1;
        u <<= 1;
        v <<= 1;
    }
    /* |u| + |v| <= 2^30 and |q| + |r| <= 2^30: each fits an int32_t */
    tOut->u = (int32_t)u;
    tOut->v = (int32_t)v;
    tOut->q = (int32_t)q;
    tOut->r = (int32_t)r;
    return (int32_t)d;
}

/* --------------------------------------------------------------------------------------------- */
/* (f, g) = t * (f, g) / 2^30 over n signed 30-bit limbs (the low 30 bits cancel exactly).       */
/* --------------------------------------------------------------------------------------------- */
static void _SSFBNS30UpdateFG(int32_t *fInOut, int32_t *gInOut, uint16_t n,
                              const _SSFBNS30Trans_t *t)
{
    const int64_t u = t->u;
    const int64_t v = t->v;
    const int64_t q = t->q;
    const int64_t r = t->r;
    int64_t cf;
    int64_t cg;
    uint16_t i;

    /* No argument checks by design: called per batch by SSFBNModInvCT only, with its locals. */

    /* Limbs below the top are in [0, 2^30) and |u| + |v| <= 2^30: each sum fits 62 bits */
    cf = SSF_CT_SMUL32(u, fInOut[0]) + SSF_CT_SMUL32(v, gInOut[0]);
    cg = SSF_CT_SMUL32(q, fInOut[0]) + SSF_CT_SMUL32(r, gInOut[0]);
    cf >>= _SSF_BN_S30_BITS;
    cg >>= _SSF_BN_S30_BITS;
    for (i = 1u; i < n; i++)
    {
        cf += SSF_CT_SMUL32(u, fInOut[i]) + SSF_CT_SMUL32(v, gInOut[i]);
        cg += SSF_CT_SMUL32(q, fInOut[i]) + SSF_CT_SMUL32(r, gInOut[i]);
        fInOut[i - 1u] = (int32_t)((uint32_t)cf & _SSF_BN_S30_MASK);
        gInOut[i - 1u] = (int32_t)((uint32_t)cg & _SSF_BN_S30_MASK);
        cf >>= _SSF_BN_S30_BITS;
        cg >>= _SSF_BN_S30_BITS;
    }
    fInOut[n - 1u] = (int32_t)cf;
    gInOut[n - 1u] = (int32_t)cg;
}

/* --------------------------------------------------------------------------------------------- */
/* (d, e) = (t * (d, e) + (md, me) * m) / 2^30 with md, me making it exact; d, e in (-2m, m).    */
/* --------------------------------------------------------------------------------------------- */
static void _SSFBNS30UpdateDE(int32_t *dInOut, int32_t *eInOut, uint16_t n,
                              const _SSFBNS30Trans_t *t, const int32_t *m, uint32_t mInv30)
{
    const int64_t u = t->u;
    const int64_t v = t->v;
    const int64_t q = t->q;
    const int64_t r = t->r;
    int32_t sd;
    int32_t se;
    int32_t md;
    int32_t me;
    int64_t cd;
    int64_t ce;
    uint16_t i;

    /* No argument checks by design: called per batch by SSFBNModInvCT only, with its locals. */

    /* Add m once per negative input, so the result stays in (-2m, m) (safegcd doc, sec. 7) */
    sd = dInOut[n - 1u] >> 31;
    se = eInOut[n - 1u] >> 31;
    md = (t->u & sd) + (t->v & se);
    me = (t->q & sd) + (t->r & se);
    cd = SSF_CT_SMUL32(u, dInOut[0]) + SSF_CT_SMUL32(v, eInOut[0]);
    ce = SSF_CT_SMUL32(q, dInOut[0]) + SSF_CT_SMUL32(r, eInOut[0]);

    /* Adjust md, me so the low 30 bits of cd + md * m and ce + me * m are zero */
    md -= (int32_t)(((mInv30 * (uint32_t)cd) + (uint32_t)md) & _SSF_BN_S30_MASK);
    me -= (int32_t)(((mInv30 * (uint32_t)ce) + (uint32_t)me) & _SSF_BN_S30_MASK);
    cd += SSF_CT_SMUL32(m[0], md);
    ce += SSF_CT_SMUL32(m[0], me);
    cd >>= _SSF_BN_S30_BITS;
    ce >>= _SSF_BN_S30_BITS;
    for (i = 1u; i < n; i++)
    {
        cd += (SSF_CT_SMUL32(u, dInOut[i]) + SSF_CT_SMUL32(v, eInOut[i])) + SSF_CT_SMUL32(m[i], md);
        ce += (SSF_CT_SMUL32(q, dInOut[i]) + SSF_CT_SMUL32(r, eInOut[i])) + SSF_CT_SMUL32(m[i], me);
        dInOut[i - 1u] = (int32_t)((uint32_t)cd & _SSF_BN_S30_MASK);
        eInOut[i - 1u] = (int32_t)((uint32_t)ce & _SSF_BN_S30_MASK);
        cd >>= _SSF_BN_S30_BITS;
        ce >>= _SSF_BN_S30_BITS;
    }
    dInOut[n - 1u] = (int32_t)cd;
    eInOut[n - 1u] = (int32_t)ce;
}

/* --------------------------------------------------------------------------------------------- */
/* Propagates carries so limbs 0..n-2 are in [0, 2^30) and the top limb holds the sign.          */
/* --------------------------------------------------------------------------------------------- */
static void _SSFBNS30Carry(int32_t *xInOut, uint16_t n)
{
    uint16_t i;

    for (i = 0u; (uint16_t)(i + 1u) < n; i++)
    {
        xInOut[i + 1u] += xInOut[i] >> _SSF_BN_S30_BITS;
        xInOut[i] = (int32_t)((uint32_t)xInOut[i] & _SSF_BN_S30_MASK);
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Adds m to x when x is negative (mask from the sign of the top limb), then carries.            */
/* --------------------------------------------------------------------------------------------- */
static void _SSFBNS30AddIfNeg(int32_t *xInOut, const int32_t *m, uint16_t n)
{
    int32_t neg = xInOut[n - 1u] >> 31;
    uint16_t i;

    SSF_CT_VALUE_BARRIER(neg);
    for (i = 0u; i < n; i++) xInOut[i] += m[i] & neg;
    _SSFBNS30Carry(xInOut, n);
}

/* --------------------------------------------------------------------------------------------- */
/* Writes the n32 32-bit limbs of a as n signed 30-bit limbs (a >= 0; n * 30 >= 32 * n32).       */
/* --------------------------------------------------------------------------------------------- */
static void _SSFBNToS30(int32_t *oOut, uint16_t n, const SSFBNLimb_t *a, uint16_t n32)
{
    uint64_t acc = 0u;
    uint32_t bits = 0u;
    uint16_t i;
    uint16_t j = 0u;

    for (i = 0u; i < n; i++)
    {
        /* Fewer than 30 bits buffered and input left (lengths are public)? */
        if ((bits < _SSF_BN_S30_BITS) && (j < n32))
        {
            /* Yes, load the next 32-bit limb above them */
            acc |= (uint64_t)a[j] << bits;
            j++;
            bits += SSF_BN_LIMB_BITS;
        }
        /* No */
        oOut[i] = (int32_t)((uint32_t)acc & _SSF_BN_S30_MASK);
        acc >>= _SSF_BN_S30_BITS;
        bits = (bits > _SSF_BN_S30_BITS) ? (bits - _SSF_BN_S30_BITS) : 0u;
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Writes the n signed 30-bit limbs of x (normalized, 0 <= x < 2^(32 * n32)) as n32 limbs.       */
/* --------------------------------------------------------------------------------------------- */
static void _SSFBNFromS30(SSFBNLimb_t *o, uint16_t n32, const int32_t *x, uint16_t n)
{
    uint64_t acc = 0u;
    uint32_t bits = 0u;
    uint16_t i;
    uint16_t j = 0u;

    for (i = 0u; i < n32; i++)
    {
        /* Load 30-bit limbs until 32 bits are buffered or the input ends (public lengths) */
        while ((bits < SSF_BN_LIMB_BITS) && (j < n))
        {
            acc |= (uint64_t)(uint32_t)x[j] << bits;
            j++;
            bits += _SSF_BN_S30_BITS;
        }
        o[i] = (SSFBNLimb_t)acc;
        acc >>= SSF_BN_LIMB_BITS;
        bits = (bits > SSF_BN_LIMB_BITS) ? (bits - SSF_BN_LIMB_BITS) : 0u;
    }
}

#if SSF_CONFIG_BN_UNIT_TEST == 1
/* --------------------------------------------------------------------------------------------- */
/* Test-only: returns true when x * k + y * j > 0 (x, y in signed 30-bit limbs, k, j small).     */
/* --------------------------------------------------------------------------------------------- */
/* Not inlined: constant k, j would let -Wstrict-overflow fold the test-only arithmetic */
SSF_NOINLINE
static bool _SSFBNS30IsPos(const int32_t *x, int32_t k, const int32_t *y, int32_t j, uint16_t n)
{
    int64_t acc = 0;
    bool lowNonZero = false;
    uint16_t i;

    for (i = 0u; i < n; i++)
    {
        acc += ((int64_t)x[i] * k) + ((int64_t)y[i] * j);
        /* Below the top limb? */
        if ((uint16_t)(i + 1u) < n)
        {
            /* Yes, keep the low 30 bits (non-negative) aside and carry the rest */
            lowNonZero = lowNonZero || (((uint32_t)acc & _SSF_BN_S30_MASK) != 0u);
            acc >>= _SSF_BN_S30_BITS;
        }
        /* No */
    }
    return (acc > 0) || ((acc == 0) && lowNonZero);
}

/* --------------------------------------------------------------------------------------------- */
/* Test-only: counts a range error when d or e is outside (-2m, m).                              */
/* --------------------------------------------------------------------------------------------- */
static void _SSFBNS30CheckRange(const int32_t *d, const int32_t *e, const int32_t *m, uint16_t n)
{
    /* Is d + 2m > 0, m - d > 0, e + 2m > 0 and m - e > 0? */
    if (!(_SSFBNS30IsPos(d, 1, m, 2, n) && _SSFBNS30IsPos(m, 1, d, -1, n) &&
          _SSFBNS30IsPos(e, 1, m, 2, n) && _SSFBNS30IsPos(m, 1, e, -1, n)))
    {
        /* No */
        _ssfbnModInvCTRangeErrs++;
    }
    /* Yes */
}

/* --------------------------------------------------------------------------------------------- */
/* Test-only: one d, e update from d = kd * m + cd, e = ke * m + ce; returns its range errors.   */
/* --------------------------------------------------------------------------------------------- */
uint32_t _SSFBNModInvCTUpdateDETest(const SSFBN_t *m, int32_t kd, int32_t cd, int32_t ke,
                                    int32_t ce, const int32_t uvqr[4])
{
    int32_t ms[_SSF_BN_S30_MAX_LIMBS];
    int32_t d[_SSF_BN_S30_MAX_LIMBS];
    int32_t e[_SSF_BN_S30_MAX_LIMBS];
    _SSFBNS30Trans_t t;
    uint32_t mInv30;
    uint32_t before;
    uint16_t n;
    uint16_t i;

    SSF_REQUIRE(m != NULL);
    SSF_REQUIRE(uvqr != NULL);
    SSF_REQUIRE((m->len >= 1u) && (m->len <= SSF_BN_MAX_MOD_LIMBS));
    SSF_REQUIRE((m->limbs[0] & 1u) != 0u);

    n = (uint16_t)_SSF_BN_S30_LIMBS(m->len);
    mInv30 = m->limbs[0];
    for (i = 0u; i < 4u; i++) mInv30 *= 2u - (m->limbs[0] * mInv30);
    mInv30 &= _SSF_BN_S30_MASK;
    _SSFBNToS30(ms, n, m->limbs, m->len);
    for (i = 0u; i < n; i++)
    {
        d[i] = kd * ms[i];
        e[i] = ke * ms[i];
    }
    d[0] += cd;
    e[0] += ce;
    _SSFBNS30Carry(d, n);
    _SSFBNS30Carry(e, n);
    t.u = uvqr[0];
    t.v = uvqr[1];
    t.q = uvqr[2];
    t.r = uvqr[3];

    /* The inputs must be in range themselves */
    before = _ssfbnModInvCTRangeErrs;
    _SSFBNS30CheckRange(d, e, ms, n);
    SSF_REQUIRE(_ssfbnModInvCTRangeErrs == before);
    _SSFBNS30UpdateDE(d, e, n, &t, ms, mInv30);
    _SSFBNS30CheckRange(d, e, ms, n);
    return _ssfbnModInvCTRangeErrs - before;
}
#endif /* SSF_CONFIG_BN_UNIT_TEST */

/* --------------------------------------------------------------------------------------------- */
/* Divsteps that bring g to zero when f^2 + 4g^2 <= 5 * 2^(2 * bits): Bernstein-Yang Thm 11.2,   */
/* floor((49d + 80) / 17) for d < 46 and floor((49d + 57) / 17) for d >= 46 (741 at 256 bits).    */
/* Holds for odd f = m and any g = a below 2^bits, a >= m included.                              */
/* --------------------------------------------------------------------------------------------- */
static uint32_t _SSFBNS30Steps(uint32_t bits)
{
    return (bits < 46u) ? (((49u * bits) + 80u) / 17u) : (((49u * bits) + 57u) / 17u);
}

#if SSF_CONFIG_BN_UNIT_TEST == 1
/* --------------------------------------------------------------------------------------------- */
/* Test-only: the safegcd divstep count for a bits-wide modulus.                                 */
/* --------------------------------------------------------------------------------------------- */
uint32_t _SSFBNModInvCTStepsTest(uint32_t bits)
{
    return _SSFBNS30Steps(bits);
}
#endif /* SSF_CONFIG_BN_UNIT_TEST */

/* --------------------------------------------------------------------------------------------- */
/* safegcd: r = a^(-1) mod m if gcd(a, m) == 1; f, g, d, e, ms hold cap signed 30-bit limbs.     */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFBNModInvCTCore(SSFBN_t *rOut, const SSFBN_t *a, const SSFBN_t *m, int32_t *f,
                               int32_t *g, int32_t *d, int32_t *e, int32_t *ms, uint16_t cap)
{
    _SSFBNS30Trans_t t;
    uint32_t mInv30;
    uint32_t steps;
    uint32_t batch;
    uint32_t bits;
    uint32_t zf;
    uint32_t zg;
    int32_t delta = 1;
    int32_t sf;
    uint16_t n;
    uint16_t i;
    bool ok;

    SSF_REQUIRE(f != NULL);
    SSF_REQUIRE(g != NULL);
    SSF_REQUIRE(d != NULL);
    SSF_REQUIRE(e != NULL);
    SSF_REQUIRE(ms != NULL);
    SSF_REQUIRE(_SSF_BN_S30_LIMBS(m->len) <= cap);

    /* Is m one, where every value is 0 (m is public)? */
    if (SSFBNIsOne(m)) return false;
    /* No */

    bits = SSF_BN_LIMB_BITS * (uint32_t)m->len;
    steps = _SSFBNS30Steps(bits);
    n = (uint16_t)_SSF_BN_S30_LIMBS(m->len);

    /* m^-1 mod 2^32 by Newton (m * m == 1 mod 8; each step doubles the correct bits) */
    mInv30 = m->limbs[0];
    for (i = 0u; i < 4u; i++) mInv30 *= 2u - (m->limbs[0] * mInv30);
    mInv30 &= _SSF_BN_S30_MASK;

    /* f = m, g = a, d = 0, e = 1: invariants f == d * a and g == e * a (mod m) */
    _SSFBNToS30(ms, n, m->limbs, m->len);
    _SSFBNToS30(g, n, a->limbs, a->len);
    memcpy(f, ms, (size_t)n * sizeof(int32_t));
    memset(d, 0, (size_t)n * sizeof(int32_t));
    memset(e, 0, (size_t)n * sizeof(int32_t));
    e[0] = 1;

    /* A fixed number of batches, set by m's width alone: the run time does not depend on a */
    for (batch = 0u; batch < ((steps + (_SSF_BN_S30_BITS - 1u)) / _SSF_BN_S30_BITS); batch++)
    {
        _SSF_BN_COUNT(_ssfbnModInvCTBatches);
        delta = _SSFBNS30Divsteps(delta, (uint32_t)f[0], (uint32_t)g[0], &t);
        _SSFBNS30UpdateDE(d, e, n, &t, ms, mInv30);
        _SSFBNS30UpdateFG(f, g, n, &t);
#if SSF_CONFIG_BN_UNIT_TEST == 1
        _SSFBNS30CheckRange(d, e, ms, n);
#endif /* SSF_CONFIG_BN_UNIT_TEST */
    }

    /* g == 0 now and f == +-gcd(a, m); an inverse exists when f is 1 or -1 */
    sf = f[n - 1u] >> 31;
    zg = 0u;
    zf = (uint32_t)f[0] ^ (((uint32_t)sf & _SSF_BN_S30_MASK) | (~(uint32_t)sf & 1u));
    for (i = 0u; i < n; i++) zg |= (uint32_t)g[i];
    for (i = 1u; (uint16_t)(i + 1u) < n; i++)
    {
        zf |= (uint32_t)f[i] ^ ((uint32_t)sf & _SSF_BN_S30_MASK);
    }
    zf |= (uint32_t)(f[n - 1u] ^ sf);
    SSF_ASSERT(zg == 0u);
    ok = (zf == 0u);

    /* r = d * f mod m: d in (-2m, m) -> (-m, m), negate when f = -1, then into [0, m) */
    _SSFBNS30AddIfNeg(d, ms, n);
    for (i = 0u; i < n; i++) d[i] = (d[i] ^ sf) - sf;
    _SSFBNS30Carry(d, n);
    _SSFBNS30AddIfNeg(d, ms, n);

#if SSF_CONFIG_BN_UNIT_TEST == 1
    /* Test-only fault injection: the a * r == 1 check in the callers must catch it */
    if (_ssfbnModInvCTFaultTest) d[0] ^= 1;
#endif /* SSF_CONFIG_BN_UNIT_TEST */

    /* Is a invertible (the answer is returned, so this branch leaks nothing more)? */
    if (ok)
    {
        /* Yes, r = d */
        _SSFBNFromS30(rOut->limbs, m->len, d, n);
        rOut->len = m->len;
    }
    /* No */

    /* Zeroize: a may be secret (an ECDSA nonce, a Z coordinate, the RSA blinding factor) */
    SSFCryptSecureZero(f, (size_t)cap * sizeof(int32_t));
    _SSF_BN_SCRUB_HOOK(f, (size_t)cap * sizeof(int32_t));
    SSFCryptSecureZero(g, (size_t)cap * sizeof(int32_t));
    _SSF_BN_SCRUB_HOOK(g, (size_t)cap * sizeof(int32_t));
    SSFCryptSecureZero(d, (size_t)cap * sizeof(int32_t));
    _SSF_BN_SCRUB_HOOK(d, (size_t)cap * sizeof(int32_t));
    SSFCryptSecureZero(e, (size_t)cap * sizeof(int32_t));
    _SSF_BN_SCRUB_HOOK(e, (size_t)cap * sizeof(int32_t));
    /* m is public in every in-tree caller, but the public entry points accept a secret prime */
    SSFCryptSecureZero(ms, (size_t)cap * sizeof(int32_t));
    _SSF_BN_SCRUB_HOOK(ms, (size_t)cap * sizeof(int32_t));
    SSFCryptSecureZero(&t, sizeof(t));
    return ok;
}

/* --------------------------------------------------------------------------------------------- */
/* If gcd(a, m) == 1 writes r = a^(-1) mod m (odd m > 1, a < 2^(32 * m->len)), returns true;   */
/* false for even m.                                                                             */
/* --------------------------------------------------------------------------------------------- */
/* Not inlined so LTO keeps its frame off the RSA private operation's frame (the stack peak) */
SSF_NOINLINE
bool SSFBNModInvCT(SSFBN_t *rOut, const SSFBN_t *a, const SSFBN_t *m)
{
    int32_t f[_SSF_BN_S30_MAX_LIMBS];
    int32_t g[_SSF_BN_S30_MAX_LIMBS];
    int32_t d[_SSF_BN_S30_MAX_LIMBS];
    int32_t e[_SSF_BN_S30_MAX_LIMBS];
    int32_t ms[_SSF_BN_S30_MAX_LIMBS];
    SSFBN_DEFINE(x, SSF_BN_MAX_MOD_LIMBS); /* the candidate inverse, copied to r once checked */
    SSFBN_DEFINE(t, SSF_BN_MAX_MOD_LIMBS); /* a * x mod m */
    bool ok;

    SSF_REQUIRE(rOut != NULL);
    SSF_REQUIRE(rOut->limbs != NULL);
    SSF_REQUIRE(a != NULL);
    SSF_REQUIRE(a->limbs != NULL);
    SSF_REQUIRE(m != NULL);
    SSF_REQUIRE(m->limbs != NULL);
    SSF_REQUIRE(a->len == m->len);
    SSF_REQUIRE(m->len >= 1u);
    SSF_REQUIRE(m->len <= rOut->cap);
    SSF_REQUIRE(m->len <= SSF_BN_MAX_MOD_LIMBS);

    /* Is m even (safegcd needs an odd modulus)? */
    if (SSFBNIsEven(m))
    {
        /* Yes, m's parity is public (as in SSFBNModInvSmall); SSFBNModInvExt handles even m */
        return false;
    }
    /* No */

    ok = _SSFBNModInvCTCore(&x, a, m, f, g, d, e, ms, (uint16_t)_SSF_BN_S30_MAX_LIMBS);
    /* Was an inverse found? */
    if (ok)
    {
        /* Yes, check a * x == 1 (mod m) in constant time (x < m), to catch a fault in the */
        /* computation; r is written only when it holds (a is still intact if r aliases a) */
        SSFBNModMulCTOdd(&t, a, &x, m);
        ok = SSFBNIsOne(&t);
        if (ok) SSFBNCopy(rOut, &x);
    }
    /* No */

    SSFBNZeroize(&x);
    _SSF_BN_SCRUB_HOOK(x.limbs, (size_t)x.cap * sizeof(SSFBNLimb_t));
    SSFBNZeroize(&t);
    _SSF_BN_SCRUB_HOOK(t.limbs, (size_t)t.cap * sizeof(SSFBNLimb_t));
    return ok;
}

#if SSF_BN_CONFIG_MAX_BITS >= 512
/* --------------------------------------------------------------------------------------------- */
/* Adds c * k (coefficients in {-1, 0, 1}) to n limbs of r in constant time; returns the carry.  */
/* --------------------------------------------------------------------------------------------- */
static int32_t _SSFBNNistFold(SSFBNLimb_t *rInOut, const int8_t *coef, uint16_t n, int32_t c)
{
    int32_t carry = 0;
    uint64_t w;
    uint16_t i;

    SSF_REQUIRE(rInOut != NULL);
    SSF_REQUIRE(coef != NULL);
    SSF_REQUIRE(n >= 1u);
    SSF_REQUIRE((c >= -8) && (c <= 8));

    /* k = 2^(32n) mod p; c is the reduction's net carry; the returned carry is signed */
    for (i = 0u; i < n; i++)
    {
        /* w = v + 64 for v = r[i] + coef * c + carry; the bias keeps every operand unsigned */
        w = (uint64_t)rInOut[i] + (uint64_t)(uint32_t)((((int32_t)coef[i] * c) + carry) + 64);
        rInOut[i] = (SSFBNLimb_t)(w - 64u);
        /* floor(v / 2^32) is -1, 0 or 1: no division and no shift of a negative value */
        carry = ((int32_t)((w + 0xFFFFFFC0u) >> 32)) - 1;
    }
    return carry;
}
#endif /* SSF_BN_CONFIG_MAX_BITS >= 512 */

/* --------------------------------------------------------------------------------------------- */
/* Reduces a 512-bit product (16 limbs) modulo NIST P-256 to 8 limbs. NIST SP 800-186 G.1.2.     */
/* --------------------------------------------------------------------------------------------- */
#if SSF_BN_CONFIG_MAX_BITS >= 512
static void _SSFBNReduceP256(SSFBN_t *rOut, const SSFBN_t *t)
{
    /* Name the 32-bit words: t = (c15 c14 ... c1 c0) where c0 = t->limbs[0] etc. */
    const SSFBNLimb_t *c;
    const uint64_t bias = (uint64_t)1u << 35; /* keeps every column sum non-negative */
    uint64_t w;
    int32_t carry = 0;
    SSFBN_DEFINE(tmp, 8u);

    SSF_REQUIRE(rOut != NULL);
    SSF_REQUIRE(rOut->limbs != NULL);
    SSF_REQUIRE(rOut->cap >= 8u);
    SSF_REQUIRE(t != NULL);
    SSF_REQUIRE(t->limbs != NULL);
    SSF_REQUIRE(t->len >= 16u);

    c = t->limbs;

    /* One pass: word j of the result is the signed sum, over the NIST SP 800-186 terms       */
    /* (s1 + 2 s2 + ... - d1 - ...), of their words in column j, plus the carry from column   */
    /* j - 1. w = sum + 2^35 + carry is never negative, so carry = (w >> 32) - 8 needs no      */
    /* shift of a negative value; |carry| <= 8 throughout                                     */
    rOut->len = 8u;
    /* Column 0 */
    w = ((uint64_t)c[0] + c[8] + c[9] + bias) -
        ((uint64_t)c[11] + c[12] + c[13] + c[14]);
    w += (uint64_t)(int64_t)carry;
    rOut->limbs[0] = (SSFBNLimb_t)w;
    carry = (int32_t)(w >> 32) - 8;
    /* Column 1 */
    w = ((uint64_t)c[1] + c[9] + c[10] + bias) -
        ((uint64_t)c[12] + c[13] + c[14] + c[15]);
    w += (uint64_t)(int64_t)carry;
    rOut->limbs[1] = (SSFBNLimb_t)w;
    carry = (int32_t)(w >> 32) - 8;
    /* Column 2 */
    w = ((uint64_t)c[2] + c[10] + c[11] + bias) -
        ((uint64_t)c[13] + c[14] + c[15]);
    w += (uint64_t)(int64_t)carry;
    rOut->limbs[2] = (SSFBNLimb_t)w;
    carry = (int32_t)(w >> 32) - 8;
    /* Column 3 */
    w = ((uint64_t)c[3] + c[11] + c[11] + c[12] + c[12] + c[13] + bias) -
        ((uint64_t)c[15] + c[8] + c[9]);
    w += (uint64_t)(int64_t)carry;
    rOut->limbs[3] = (SSFBNLimb_t)w;
    carry = (int32_t)(w >> 32) - 8;
    /* Column 4 */
    w = ((uint64_t)c[4] + c[12] + c[12] + c[13] + c[13] + c[14] + bias) -
        ((uint64_t)c[9] + c[10]);
    w += (uint64_t)(int64_t)carry;
    rOut->limbs[4] = (SSFBNLimb_t)w;
    carry = (int32_t)(w >> 32) - 8;
    /* Column 5 */
    w = ((uint64_t)c[5] + c[13] + c[13] + c[14] + c[14] + c[15] + bias) -
        ((uint64_t)c[10] + c[11]);
    w += (uint64_t)(int64_t)carry;
    rOut->limbs[5] = (SSFBNLimb_t)w;
    carry = (int32_t)(w >> 32) - 8;
    /* Column 6 */
    w = ((uint64_t)c[6] + c[14] + c[14] + c[15] + c[15] + c[14] + c[13] + bias) -
        ((uint64_t)c[8] + c[9]);
    w += (uint64_t)(int64_t)carry;
    rOut->limbs[6] = (SSFBNLimb_t)w;
    carry = (int32_t)(w >> 32) - 8;
    /* Column 7 */
    w = ((uint64_t)c[7] + c[15] + c[15] + c[15] + c[8] + bias) -
        ((uint64_t)c[10] + c[11] + c[12] + c[13]);
    w += (uint64_t)(int64_t)carry;
    rOut->limbs[7] = (SSFBNLimb_t)w;
    carry = (int32_t)(w >> 32) - 8;

    /* r + carry * 2^256 is the value, carry in [-4, 6]; 2^256 == k mod p */
    {
        static const int8_t k256[8] = { 1, 0, 0, -1, 0, 0, -1, 1 };
        SSFBNLimb_t subBorrow;
        SSFBNLimb_t mask;
        int32_t e;
        uint16_t j;

        /* k = 2^224 - 2^192 - 2^96 + 1; |net * k| < 2^227, so e is -1, 0 or 1 */
        _SSF_BN_COUNT(_ssfbnNistCorrPasses);
        e = _SSFBNNistFold(rOut->limbs, k256, 8u, carry);

        /* Folding e cannot carry again: r + e * k stays in [0, 2^256) */
        _SSF_BN_COUNT(_ssfbnNistCorrPasses);
        e = _SSFBNNistFold(rOut->limbs, k256, 8u, e);
        SSF_ASSERT(e == 0);

        /* r < 2^256 < 2p: one masked conditional subtraction gives [0, p) */
        _SSF_BN_COUNT(_ssfbnNistCorrPasses);
        tmp.len = 8;
        subBorrow = _SSFBNRawSub(tmp.limbs, rOut->limbs, SSFBNNistP256.limbs, 8);
        mask = (SSFBNLimb_t)(subBorrow - 1u);
        SSF_CT_VALUE_BARRIER(mask);
        for (j = 0u; j < 8u; j++)
        {
            rOut->limbs[j] = (tmp.limbs[j] & mask) | (rOut->limbs[j] & ~mask);
        }
    }
}
#endif /* SSF_BN_CONFIG_MAX_BITS >= 512 */

/* --------------------------------------------------------------------------------------------- */
/* Reduces a 768-bit product (24 limbs) modulo NIST P-384 to 12 limbs. NIST SP 800-186 G.1.3.    */
/* --------------------------------------------------------------------------------------------- */
#if SSF_BN_CONFIG_MAX_BITS >= 768
static void _SSFBNReduceP384(SSFBN_t *rOut, const SSFBN_t *t)
{
    const SSFBNLimb_t *c;
    const uint64_t bias = (uint64_t)1u << 35; /* keeps every column sum non-negative */
    uint64_t w;
    int32_t carry = 0;
    SSFBN_DEFINE(tmp, 12u);

    SSF_REQUIRE(rOut != NULL);
    SSF_REQUIRE(rOut->limbs != NULL);
    SSF_REQUIRE(rOut->cap >= 12u);
    SSF_REQUIRE(t != NULL);
    SSF_REQUIRE(t->limbs != NULL);
    SSF_REQUIRE(t->len >= 24u);

    c = t->limbs;

    /* One pass: word j of the result is the signed sum, over the NIST SP 800-186 terms       */
    /* (s1 + 2 s2 + ... - d1 - ...), of their words in column j, plus the carry from column   */
    /* j - 1. w = sum + 2^35 + carry is never negative, so carry = (w >> 32) - 8 needs no      */
    /* shift of a negative value; |carry| <= 8 throughout                                     */
    rOut->len = 12u;
    /* Column 0 */
    w = ((uint64_t)c[0] + c[12] + c[21] + c[20] + bias) -
        ((uint64_t)c[23]);
    w += (uint64_t)(int64_t)carry;
    rOut->limbs[0] = (SSFBNLimb_t)w;
    carry = (int32_t)(w >> 32) - 8;
    /* Column 1 */
    w = ((uint64_t)c[1] + c[13] + c[22] + c[23] + bias) -
        ((uint64_t)c[12] + c[20]);
    w += (uint64_t)(int64_t)carry;
    rOut->limbs[1] = (SSFBNLimb_t)w;
    carry = (int32_t)(w >> 32) - 8;
    /* Column 2 */
    w = ((uint64_t)c[2] + c[14] + c[23] + bias) -
        ((uint64_t)c[13] + c[21]);
    w += (uint64_t)(int64_t)carry;
    rOut->limbs[2] = (SSFBNLimb_t)w;
    carry = (int32_t)(w >> 32) - 8;
    /* Column 3 */
    w = ((uint64_t)c[3] + c[15] + c[12] + c[20] + c[21] + bias) -
        ((uint64_t)c[14] + c[22] + c[23]);
    w += (uint64_t)(int64_t)carry;
    rOut->limbs[3] = (SSFBNLimb_t)w;
    carry = (int32_t)(w >> 32) - 8;
    /* Column 4 */
    w = ((uint64_t)c[4] + c[21] + c[21] + c[16] + c[13] + c[12] + c[20] + c[22] + bias) -
        ((uint64_t)c[15] + c[23] + c[23]);
    w += (uint64_t)(int64_t)carry;
    rOut->limbs[4] = (SSFBNLimb_t)w;
    carry = (int32_t)(w >> 32) - 8;
    /* Column 5 */
    w = ((uint64_t)c[5] + c[22] + c[22] + c[17] + c[14] + c[13] + c[21] + c[23] + bias) -
        ((uint64_t)c[16]);
    w += (uint64_t)(int64_t)carry;
    rOut->limbs[5] = (SSFBNLimb_t)w;
    carry = (int32_t)(w >> 32) - 8;
    /* Column 6 */
    w = ((uint64_t)c[6] + c[23] + c[23] + c[18] + c[15] + c[14] + c[22] + bias) -
        ((uint64_t)c[17]);
    w += (uint64_t)(int64_t)carry;
    rOut->limbs[6] = (SSFBNLimb_t)w;
    carry = (int32_t)(w >> 32) - 8;
    /* Column 7 */
    w = ((uint64_t)c[7] + c[19] + c[16] + c[15] + c[23] + bias) -
        ((uint64_t)c[18]);
    w += (uint64_t)(int64_t)carry;
    rOut->limbs[7] = (SSFBNLimb_t)w;
    carry = (int32_t)(w >> 32) - 8;
    /* Column 8 */
    w = ((uint64_t)c[8] + c[20] + c[17] + c[16] + bias) -
        ((uint64_t)c[19]);
    w += (uint64_t)(int64_t)carry;
    rOut->limbs[8] = (SSFBNLimb_t)w;
    carry = (int32_t)(w >> 32) - 8;
    /* Column 9 */
    w = ((uint64_t)c[9] + c[21] + c[18] + c[17] + bias) -
        ((uint64_t)c[20]);
    w += (uint64_t)(int64_t)carry;
    rOut->limbs[9] = (SSFBNLimb_t)w;
    carry = (int32_t)(w >> 32) - 8;
    /* Column 10 */
    w = ((uint64_t)c[10] + c[22] + c[19] + c[18] + bias) -
        ((uint64_t)c[21]);
    w += (uint64_t)(int64_t)carry;
    rOut->limbs[10] = (SSFBNLimb_t)w;
    carry = (int32_t)(w >> 32) - 8;
    /* Column 11 */
    w = ((uint64_t)c[11] + c[23] + c[20] + c[19] + bias) -
        ((uint64_t)c[22]);
    w += (uint64_t)(int64_t)carry;
    rOut->limbs[11] = (SSFBNLimb_t)w;
    carry = (int32_t)(w >> 32) - 8;

    /* r + carry * 2^384 is the value, carry in [-3, 7]; 2^384 == k mod p */
    {
        static const int8_t k384[12] = { 1, -1, 0, 1, 1, 0, 0, 0, 0, 0, 0, 0 };
        SSFBNLimb_t subBorrow;
        SSFBNLimb_t mask;
        int32_t e;
        uint16_t j;

        /* k = 2^128 + 2^96 - 2^32 + 1; |net * k| < 2^132, so e is -1, 0 or 1 */
        _SSF_BN_COUNT(_ssfbnNistCorrPasses);
        e = _SSFBNNistFold(rOut->limbs, k384, 12u, carry);

        /* Folding e cannot carry again: r + e * k stays in [0, 2^384) */
        _SSF_BN_COUNT(_ssfbnNistCorrPasses);
        e = _SSFBNNistFold(rOut->limbs, k384, 12u, e);
        SSF_ASSERT(e == 0);

        /* r < 2^384 < 2p: one masked conditional subtraction gives [0, p) */
        _SSF_BN_COUNT(_ssfbnNistCorrPasses);
        tmp.len = 12;
        subBorrow = _SSFBNRawSub(tmp.limbs, rOut->limbs, SSFBNNistP384.limbs, 12);
        mask = (SSFBNLimb_t)(subBorrow - 1u);
        SSF_CT_VALUE_BARRIER(mask);
        for (j = 0u; j < 12u; j++)
        {
            rOut->limbs[j] = (tmp.limbs[j] & mask) | (rOut->limbs[j] & ~mask);
        }
    }
}
#endif /* SSF_BN_CONFIG_MAX_BITS >= 768 */

#if SSF_CONFIG_BN_UNIT_TEST == 1
/* --------------------------------------------------------------------------------------------- */
/* Test-only: r = t mod m via the P-256 / P-384 fast reduction; m must be one of the two.        */
/* --------------------------------------------------------------------------------------------- */
void _SSFBNReduceNISTForTest(SSFBN_t *rOut, const SSFBN_t *t, const SSFBN_t *m)
{
    SSF_REQUIRE(rOut != NULL);
    SSF_REQUIRE(t != NULL);
    SSF_REQUIRE(m != NULL);

#if SSF_BN_CONFIG_MAX_BITS >= 512
    /* Is m the P-256 prime? */
    if ((m->len == 8u) && (_SSFBNRawCmp(m->limbs, SSFBNNistP256.limbs, 8) == 0))
    {
        /* Yes */
        _SSFBNReduceP256(rOut, t);
        return;
    }
#endif /* SSF_BN_CONFIG_MAX_BITS >= 512 */
#if SSF_BN_CONFIG_MAX_BITS >= 768
    /* Is m the P-384 prime? */
    if ((m->len == 12u) && (_SSFBNRawCmp(m->limbs, SSFBNNistP384.limbs, 12) == 0))
    {
        /* Yes */
        _SSFBNReduceP384(rOut, t);
        return;
    }
#endif /* SSF_BN_CONFIG_MAX_BITS >= 768 */
    /* No, not a supported prime */
    SSF_REQUIRE(false);
}
#endif /* SSF_CONFIG_BN_UNIT_TEST */

/* --------------------------------------------------------------------------------------------- */
/* True if the n-limb m is the NIST prime at p: by pointer, else by a counted limb compare.      */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFBNIsNistPrime(const SSFBN_t *m, const SSFBN_t *p)
{
    SSF_REQUIRE(m != NULL);
    SSF_REQUIRE(p != NULL);

    /* Is it the wrong width for this prime? */
    if (m->len != p->len) return false;

    /* No, is it the library's own prime storage, as every ssfec caller passes? */
    if (m->limbs == p->limbs) return true;

    /* No, a caller's copy: compare the limbs */
    _SSF_BN_COUNT(_ssfbnNistPrimeCmps);
    return (_SSFBNRawCmp(m->limbs, p->limbs, p->len) == 0);
}

/* --------------------------------------------------------------------------------------------- */
/* Returns &SSFBNNistP256 or &SSFBNNistP384 if m is that prime, else NULL (one compare).   */
/* --------------------------------------------------------------------------------------------- */
static const SSFBN_t *_SSFBNNistPrimeOf(const SSFBN_t *m)
{
    SSF_REQUIRE(m != NULL);

#if SSF_BN_CONFIG_MAX_BITS >= 512
    if (_SSFBNIsNistPrime(m, &SSFBNNistP256)) return &SSFBNNistP256;
#endif /* SSF_BN_CONFIG_MAX_BITS >= 512 */
#if SSF_BN_CONFIG_MAX_BITS >= 768
    if (_SSFBNIsNistPrime(m, &SSFBNNistP384)) return &SSFBNNistP384;
#endif /* SSF_BN_CONFIG_MAX_BITS >= 768 */
    (void)m;
    return NULL;
}

/* --------------------------------------------------------------------------------------------- */
/* r = (a * b) mod p by fast reduction, for p the NIST prime returned by _SSFBNNistPrimeOf.      */
/* --------------------------------------------------------------------------------------------- */
static void _SSFBNModMulNISTFast(SSFBN_t *rOut, const SSFBN_t *a, const SSFBN_t *b,
                                 const SSFBN_t *p)
{
    SSF_REQUIRE(rOut != NULL);
    SSF_REQUIRE(a != NULL);
    SSF_REQUIRE(b != NULL);
    SSF_REQUIRE(p != NULL);

#if SSF_BN_CONFIG_MAX_BITS >= 512
    /* Product of two curve-width operands: 2 x 12 limbs for P-384, 2 x 8 for P-256 */
#if SSF_BN_CONFIG_MAX_BITS >= 768
    SSFBN_DEFINE(prod, 24u);
#else
    SSFBN_DEFINE(prod, 16u);
#endif

    /* Callers checked pointers, limbs and a->len == b->len == p->len; prod holds 2 * p->len. */
    /* Only len <= cap is not yet established, so only it is checked. */
    SSF_REQUIRE(a->len <= a->cap);
    SSF_REQUIRE(b->len <= b->cap);
    /* Is this a square (the same object twice: a property of the call site, not a value)? */
    if (a == b)
    {
        /* Yes, the dedicated square: about half the cross products of a general multiply */
        SSFBNSquare(&prod, a);
#if SSF_CONFIG_BN_UNIT_TEST == 1
        _ssfbnNistSquares++;
#endif
    }
    else
    {
        /* No */
        _SSFBNMulCore(&prod, a, b);
    }
#if SSF_BN_CONFIG_MAX_BITS >= 768
    /* Is p the P-384 prime? */
    if (p == &SSFBNNistP384)
    {
        /* Yes */
        _SSFBNReduceP384(rOut, &prod);
        return;
    }
#endif /* SSF_BN_CONFIG_MAX_BITS >= 768 */
    _SSFBNReduceP256(rOut, &prod);
#else
    /* No NIST prime is built at this cap, so _SSFBNNistPrimeOf never returns one */
    (void)rOut;
    (void)a;
    (void)b;
    (void)p;
    SSF_ERROR();
#endif /* SSF_BN_CONFIG_MAX_BITS >= 512 */
}

/* --------------------------------------------------------------------------------------------- */
/* r = (a * b) mod m via NIST fast reduction for P-256/P-384, else falls back to SSFBNModMul.    */
/* --------------------------------------------------------------------------------------------- */
void SSFBNModMulNIST(SSFBN_t *rOut, const SSFBN_t *a, const SSFBN_t *b, const SSFBN_t *m)
{
    const SSFBN_t *p;

    SSF_REQUIRE(rOut != NULL);
    SSF_REQUIRE(rOut->limbs != NULL);
    SSF_REQUIRE(a != NULL);
    SSF_REQUIRE(a->limbs != NULL);
    SSF_REQUIRE(b != NULL);
    SSF_REQUIRE(b->limbs != NULL);
    SSF_REQUIRE(m != NULL);
    SSF_REQUIRE(m->limbs != NULL);
    SSF_REQUIRE(a->len == m->len);
    SSF_REQUIRE(b->len == m->len);
    SSF_REQUIRE(m->len >= 1u);
    SSF_REQUIRE(m->len <= rOut->cap);

    p = _SSFBNNistPrimeOf(m);
    /* Is m one of the NIST primes? */
    if (p != NULL)
    {
        /* Yes */
        _SSFBNModMulNISTFast(rOut, a, b, p);
    }
    else
    {
        /* No, fall back to generic */
        SSFBNModMul(rOut, a, b, m);
    }
}

/* --------------------------------------------------------------------------------------------- */
/* r = (a * b) mod m for m the P-256 or P-384 prime only; SSFBNModMulNIST without its fallback.  */
/* --------------------------------------------------------------------------------------------- */
void SSFBNModMulNISTPrime(SSFBN_t *rOut, const SSFBN_t *a, const SSFBN_t *b, const SSFBN_t *m)
{
    const SSFBN_t *p;

    SSF_REQUIRE(rOut != NULL);
    SSF_REQUIRE(rOut->limbs != NULL);
    SSF_REQUIRE(a != NULL);
    SSF_REQUIRE(a->limbs != NULL);
    SSF_REQUIRE(b != NULL);
    SSF_REQUIRE(b->limbs != NULL);
    SSF_REQUIRE(m != NULL);
    SSF_REQUIRE(m->limbs != NULL);
    SSF_REQUIRE(a->len == m->len);
    SSF_REQUIRE(b->len == m->len);
    SSF_REQUIRE(m->len >= 1u);
    SSF_REQUIRE(m->len <= rOut->cap);

    p = _SSFBNNistPrimeOf(m);
    SSF_REQUIRE(p != NULL);
    _SSFBNModMulNISTFast(rOut, a, b, p);
}

/* --------------------------------------------------------------------------------------------- */
/* If a^(-1) mod m exists for prime m and is verified then writes r, returns true, else false.   */
/* r may alias a or m: the inverse is built in a local and written to r only once verified.      */
/* --------------------------------------------------------------------------------------------- */
/* Not inlined so its frame stays off its caller's frame */
SSF_NOINLINE
bool SSFBNModInv(SSFBN_t *rOut, const SSFBN_t *a, const SSFBN_t *m)
{
    SSFBN_DEFINE(t, SSF_BN_MAX_MOD_LIMBS); /* m - 2, then a * x mod m: both below m */
    SSFBN_DEFINE(x, SSF_BN_MAX_MOD_LIMBS); /* candidate inverse; r may alias a or m */
    bool ok;

    SSF_REQUIRE(rOut != NULL);
    SSF_REQUIRE(rOut->limbs != NULL);
    SSF_REQUIRE(a != NULL);
    SSF_REQUIRE(a->limbs != NULL);
    SSF_REQUIRE(m != NULL);
    SSF_REQUIRE(m->limbs != NULL);
    SSF_REQUIRE(a->len == m->len);
    SSF_REQUIRE(m->len >= 1u);
    SSF_REQUIRE(m->len <= rOut->cap);
    SSF_REQUIRE(m->len <= SSF_BN_MAX_MOD_LIMBS);

    if (SSFBNIsZero(a)) return false;

    /* Is m even? (m is public in every caller, so this branch leaks nothing secret.) */
    if (SSFBNIsEven(m))
    {
        /* Yes, no Fermat inverse exists and Montgomery needs an odd modulus. */
        return false;
    }
    /* No, odd modulus; the a * r == 1 check below rejects non-prime / non-coprime cases. */

    (void)SSFBNSubUint32(&t, m, 2u);
    SSFBNModExp(&x, a, &t, m);

    /* Verify a * x mod m == 1 in constant time (m is odd here; x < m meets the precondition) */
    SSFBNModMulCTOdd(&t, a, &x, m);
    ok = SSFBNIsOne(&t);

    /* Verified? */
    if (ok)
    {
        /* Yes, only now write r: a and m are no longer read */
        SSFBNCopy(rOut, &x);
    }

    /* t held m - 2 and x the inverse, both secret when m is */
    SSFBNZeroize(&t);
    SSFBNZeroize(&x);
    _SSF_BN_SCRUB_HOOK(t.limbs, (size_t)t.cap * sizeof(SSFBNLimb_t));
    _SSF_BN_SCRUB_HOOK(x.limbs, (size_t)x.cap * sizeof(SSFBNLimb_t));
    return ok;
}

/* --------------------------------------------------------------------------------------------- */
/* If a^(-1) mod m exists (m of at most SSF_BN_SMALL_MAX_LIMBS limbs) then sets r, returns true. */
/* --------------------------------------------------------------------------------------------- */
bool SSFBNModInvSmall(SSFBN_t *rOut, const SSFBN_t *a, const SSFBN_t *m)
{
    int32_t f[_SSF_BN_S30_LIMBS(SSF_BN_SMALL_MAX_LIMBS)];
    int32_t g[_SSF_BN_S30_LIMBS(SSF_BN_SMALL_MAX_LIMBS)];
    int32_t d[_SSF_BN_S30_LIMBS(SSF_BN_SMALL_MAX_LIMBS)];
    int32_t e[_SSF_BN_S30_LIMBS(SSF_BN_SMALL_MAX_LIMBS)];
    int32_t ms[_SSF_BN_S30_LIMBS(SSF_BN_SMALL_MAX_LIMBS)];
    SSFBN_DEFINE(t, SSF_BN_SMALL_MAX_LIMBS);
    SSFBN_DEFINE(x, SSF_BN_SMALL_MAX_LIMBS); /* the candidate inverse, copied to r once checked */
    bool ok;

    SSF_REQUIRE(rOut != NULL);
    SSF_REQUIRE(rOut->limbs != NULL);
    SSF_REQUIRE(a != NULL);
    SSF_REQUIRE(a->limbs != NULL);
    SSF_REQUIRE(m != NULL);
    SSF_REQUIRE(m->limbs != NULL);
    SSF_REQUIRE(m->len >= 1u);
    SSF_REQUIRE(m->len <= SSF_BN_SMALL_MAX_LIMBS);
    SSF_REQUIRE(a->len == m->len);
    SSF_REQUIRE(m->len <= rOut->cap);

    /* Is m even (safegcd needs an odd modulus)? */
    if (SSFBNIsEven(m))
    {
        /* Yes, m is public in every caller, so this branch leaks nothing secret */
        return false;
    }
    /* No, constant-time safegcd at curve width (a = 0 and m = 1 return false) */
    ok = _SSFBNModInvCTCore(&x, a, m, f, g, d, e, ms,
                            (uint16_t)_SSF_BN_S30_LIMBS(SSF_BN_SMALL_MAX_LIMBS));
    /* Was an inverse found? */
    if (ok)
    {
        /* Yes, check a * x == 1 (mod m) in constant time, to catch a fault in the computation; */
        /* r is written only when it holds (a is still intact if r aliases a)                 */
        SSFBNModMulSmall(&t, a, &x, m);
        ok = SSFBNIsOne(&t);
        if (ok) SSFBNCopy(rOut, &x);
        SSFBNZeroize(&t);
        _SSF_BN_SCRUB_HOOK(t.limbs, (size_t)t.cap * sizeof(SSFBNLimb_t));
    }
    /* No */

    /* x is the inverse of a, which may be secret (an ECDSA nonce, a Z coordinate) */
    SSFBNZeroize(&x);
    _SSF_BN_SCRUB_HOOK(x.limbs, (size_t)x.cap * sizeof(SSFBNLimb_t));
    return ok;
}

/* --------------------------------------------------------------------------------------------- */
/* r = (a * b) mod m for odd m of <= SSF_BN_SMALL_MAX_LIMBS limbs and b < m; constant-time.      */
/* --------------------------------------------------------------------------------------------- */
void SSFBNModMulSmall(SSFBN_t *rOut, const SSFBN_t *a, const SSFBN_t *b, const SSFBN_t *m)
{
    SSFBNMONT_DEFINE(ctx, SSF_BN_SMALL_MAX_LIMBS);
    SSFBN_DEFINE(t, SSF_BN_SMALL_MAX_LIMBS);

    SSF_REQUIRE(rOut != NULL);
    SSF_REQUIRE(rOut->limbs != NULL);
    SSF_REQUIRE(a != NULL);
    SSF_REQUIRE(a->limbs != NULL);
    SSF_REQUIRE(b != NULL);
    SSF_REQUIRE(b->limbs != NULL);
    SSF_REQUIRE(m != NULL);
    SSF_REQUIRE(m->limbs != NULL);
    SSF_REQUIRE(m->len >= 1u);
    SSF_REQUIRE(m->len <= SSF_BN_SMALL_MAX_LIMBS);
    SSF_REQUIRE(a->len == m->len);
    SSF_REQUIRE(b->len == m->len);
    SSF_REQUIRE(m->len <= rOut->cap);
    SSF_REQUIRE((m->limbs[0] & 1u) != 0u);

    /* a * b * R^-1, then times R^2 * R^-1: exact for any a < R when b < m */
    SSFBNMontInit(&ctx, m);
    SSFBNMontMul(&t, a, b, &ctx);
    SSFBNMontMul(rOut, &t, &ctx.rr, &ctx);

    /* Zeroize the intermediate, and the context in case m is a secret prime */
    SSFBNZeroize(&t);
    _SSF_BN_SCRUB_HOOK(t.limbs, (size_t)t.cap * sizeof(SSFBNLimb_t));
    SSFBNZeroize(&ctx.mod);
    _SSF_BN_SCRUB_HOOK(ctx.mod.limbs, (size_t)ctx.mod.cap * sizeof(SSFBNLimb_t));
    SSFBNZeroize(&ctx.rr);
    _SSF_BN_SCRUB_HOOK(ctx.rr.limbs, (size_t)ctx.rr.cap * sizeof(SSFBNLimb_t));
}

/* --------------------------------------------------------------------------------------------- */
/* r = r * 2^32 mod m for r < m and m with its top bit set, n >= 2 limbs; constant time.         */
/* --------------------------------------------------------------------------------------------- */
/* Not inlined so its frame stays off SSFBNMontInit's frame (on the RSA sign stack peak) */
SSF_NOINLINE
static void _SSFBNMontInitShiftLimb(SSFBNLimb_t *rInOut, const SSFBNLimb_t *m, uint32_t n)
{
    SSFBNDLimb_t acc;
    SSFBNLimb_t rem;
    SSFBNLimb_t d;
    SSFBNLimb_t lo;
    SSFBNLimb_t q;
    SSFBNLimb_t ge;
    SSFBNLimb_t full;
    SSFBNLimb_t prev;
    SSFBNLimb_t cur;
    SSFBNLimb_t mulCarry;
    SSFBNLimb_t borrow;
    SSFBNLimb_t top;
    SSFBNLimb_t mask;
    uint32_t i;
    uint32_t j;

    SSF_REQUIRE(rInOut != NULL);
    SSF_REQUIRE(m != NULL);
    SSF_REQUIRE(n >= 2u);
    SSF_REQUIRE((m[n - 1u] >> (SSF_BN_LIMB_BITS - 1u)) != 0u);

    /* Quotient estimate: r's top two limbs over m's top limb, capped at 2^32 - 1 (0 to 2 high) */
    d = m[n - 1u];
    lo = rInOut[n - 2u];
    full = 0u - (1u ^ SSFCryptCTLt(rInOut[n - 1u], d));
    SSF_CT_VALUE_BARRIER(full);
    rem = rInOut[n - 1u] & ~full;
    q = 0u;
    for (i = 0u; i < SSF_BN_LIMB_BITS; i++)
    {
        /* rem < d: shift in the next bit of lo; the bit shifted out counts as rem >= d */
        ge = rem >> (SSF_BN_LIMB_BITS - 1u);
        rem = (rem << 1) | ((lo >> ((SSF_BN_LIMB_BITS - 1u) - i)) & 1u);
        ge |= 1u ^ SSFCryptCTLt(rem, d);
        mask = 0u - ge;
        SSF_CT_VALUE_BARRIER(mask);
        rem -= d & mask;
        q = (q << 1) | ge;
    }
    q |= full;

    /* r = (r * 2^32) - (q * m) in one pass; top is the limb above r: 0, -1 or -2 */
    prev = 0u;
    mulCarry = 0u;
    borrow = 0u;
    for (j = 0u; j < n; j++)
    {
        acc = SSF_CT_MUL32(q, m[j]) + (SSFBNDLimb_t)mulCarry;
        mulCarry = (SSFBNLimb_t)(acc >> SSF_BN_LIMB_BITS);
        cur = rInOut[j];
        acc = ((SSFBNDLimb_t)prev - (SSFBNDLimb_t)(SSFBNLimb_t)acc) - (SSFBNDLimb_t)borrow;
        rInOut[j] = (SSFBNLimb_t)acc;
        borrow = (SSFBNLimb_t)(acc >> 63);
        prev = cur;
    }
    top = (prev - mulCarry) - borrow;

    /* Add m back while the result is negative: always two masked passes */
    for (i = 0u; i < 2u; i++)
    {
        mask = 0u - (top >> (SSF_BN_LIMB_BITS - 1u));
        SSF_CT_VALUE_BARRIER(mask);
        _SSF_BN_COUNT_ADD(_ssfbnMontInitShiftAddBacks, mask & 1u);
        acc = 0u;
        for (j = 0u; j < n; j++)
        {
            acc += ((SSFBNDLimb_t)rInOut[j] + (SSFBNDLimb_t)(m[j] & mask));
            rInOut[j] = (SSFBNLimb_t)acc;
            acc >>= SSF_BN_LIMB_BITS;
        }
        top += (SSFBNLimb_t)acc;
    }
}

#if SSF_CONFIG_BN_UNIT_TEST == 1
/* --------------------------------------------------------------------------------------------- */
/* Test-only entry to _SSFBNMontInitShiftLimb.                                                   */
/* --------------------------------------------------------------------------------------------- */
void _SSFBNMontInitShiftLimbTest(SSFBNLimb_t *rInOut, const SSFBNLimb_t *m, uint32_t n)
{
    SSF_REQUIRE(rInOut != NULL);
    SSF_REQUIRE(m != NULL);

    _SSFBNMontInitShiftLimb(rInOut, m, n);
}
#endif /* SSF_CONFIG_BN_UNIT_TEST */

/* --------------------------------------------------------------------------------------------- */
/* Initializes Montgomery context for the given odd modulus m.                                   */

/* --------------------------------------------------------------------------------------------- */
void SSFBNMontInit(SSFBNMont_t *ctx, const SSFBN_t *m)
{
    uint16_t i;
    uint32_t k;
    uint32_t w;
    uint32_t bitLen;
    uint32_t j;
    uint32_t s;
    SSFBN_t *r2 = &ctx->rr; /* built in place: MontSquare reads ctx->mod and mp, not rr */

    SSF_REQUIRE(ctx != NULL);
    SSF_REQUIRE(ctx->mod.limbs != NULL);
    SSF_REQUIRE(ctx->rr.limbs != NULL);
    SSF_REQUIRE(m != NULL);
    SSF_REQUIRE(m->limbs != NULL);
    SSF_REQUIRE(m->len >= 1u);
    SSF_REQUIRE(m->len <= ctx->mod.cap);
    SSF_REQUIRE(m->len <= ctx->rr.cap);
    SSF_REQUIRE(m->len <= SSF_BN_MAX_MOD_LIMBS);
    SSF_REQUIRE((m->limbs[0] & 1u) != 0u);

    /* Is m the context's own modulus buffer, already filled in by the caller? */
    if (m->limbs != ctx->mod.limbs)
    {
        /* No, copy it in */
        SSFBNCopy(&ctx->mod, m);
    }
    /* Yes, it is in place */
    ctx->mod.len = m->len;
    ctx->len = m->len;

    /* mp = -m^(-1) mod 2^32 via Newton iteration; 5 iters reach 32-bit accuracy. */
    {
        SSFBNLimb_t x = 1;
        SSFBNLimb_t m0 = ctx->mod.limbs[0];

        for (i = 0; i < 5; i++)
        {
            x = x * (2u - (m0 * x));
        }
        ctx->mp = (SSFBNLimb_t)(0u - x);
    }

    /* R^2 mod m for R = 2^w, w = 32 * len = j * 2^s; w can exceed 16 bits */
    w = (uint32_t)ctx->len * SSF_BN_LIMB_BITS;
    bitLen = SSFBNBitLen(&ctx->mod);
    /* From here only ctx->mod is read, so m may alias ctx->rr */
    SSFBNSetZero(r2, ctx->len);

    /* Is m greater than 1, so R^2 mod m is nonzero? */
    if (bitLen > 1u)
    {
        /* Yes, start at 2^(bitLen - 1), the largest power of two below m */
        r2->limbs[(bitLen - 1u) / SSF_BN_LIMB_BITS] =
            (SSFBNLimb_t)((SSFBNLimb_t)1u << ((bitLen - 1u) % SSF_BN_LIMB_BITS));

        /* Is the top bit of m's top limb set (RSA and NIST moduli), with at least 2 limbs? */
        if ((bitLen == w) && (ctx->len >= 2u))
        {
            /* Yes, split len into limb shifts j and squarings s: len = j * 2^s */
            j = (uint32_t)ctx->len;
            s = 0u;
            while ((j & 1u) == 0u)
            {
                j >>= 1;
                s++;
            }

            /* Move factors of two from s into j while j limb shifts cost less than a squaring */
            while ((s > 0u) && ((j * 8u) <= (uint32_t)ctx->len))
            {
                j <<= 1;
                s--;
            }

            /* One doubling gives 2^w mod m (1 in Montgomery form); each shift adds 32 bits */
            SSFBNModAdd(r2, r2, r2, &ctx->mod);
            _SSF_BN_COUNT(_ssfbnMontInitDoublings);
            for (k = 0u; k < j; k++)
            {
                _SSFBNMontInitShiftLimb(r2->limbs, ctx->mod.limbs, (uint32_t)ctx->len);
                _SSF_BN_COUNT(_ssfbnMontInitShifts);
            }
        }
        else
        {
            /* No, split w into its odd part j and power-of-two exponent s */
            j = w;
            s = 0u;
            while ((j & 1u) == 0u)
            {
                j >>= 1;
                s++;
            }

            /* Move factors of two from s into j up to j = len (len doublings ~ one squaring) */
            while ((s > 0u) && ((j << 1) <= (uint32_t)ctx->len))
            {
                j <<= 1;
                s--;
            }

            /* Double to 2^(w + j) mod m, which is 2^j in Montgomery form */
            for (k = 0u; k < (((w - bitLen) + 1u) + j); k++)
            {
                SSFBNModAdd(r2, r2, r2, &ctx->mod);
                _SSF_BN_COUNT(_ssfbnMontInitDoublings);
            }
        }

        /* Each Montgomery square doubles the offset, ending at 2^(2w) = R^2 */
        for (k = 0u; k < s; k++)
        {
            SSFBNMontSquare(r2, r2, ctx);
            _SSF_BN_COUNT(_ssfbnMontInitSquarings);
        }
    }
    /* No, r2 stays 0 */
}

/* --------------------------------------------------------------------------------------------- */
/* Zeroes len limbs through a volatile pointer so the stores cannot be optimized away.           */
/* --------------------------------------------------------------------------------------------- */
static void _SSFBNWipeLimbs(SSFBNLimb_t *p, size_t len)
{
    volatile SSFBNLimb_t *v = (volatile SSFBNLimb_t *)p;

    SSF_REQUIRE(p != NULL);

    /* Four limbs per pass: this runs over the whole scratch after every multiply and square */
    while (len >= 4u)
    {
        v[0] = 0u;
        v[1] = 0u;
        v[2] = 0u;
        v[3] = 0u;
        v += 4;
        len -= 4u;
    }
    while (len > 0u) { *v++ = 0u; len--; }
}

#if SSF_CONFIG_BN_UNIT_TEST == 1
/* --------------------------------------------------------------------------------------------- */
/* Test-only entry to _SSFBNWipeLimbs.                                                           */
/* --------------------------------------------------------------------------------------------- */
void _SSFBNWipeLimbsTest(SSFBNLimb_t *p, size_t len)
{
    SSF_REQUIRE(p != NULL);

    _SSFBNWipeLimbs(p, len);
}
#endif /* SSF_CONFIG_BN_UNIT_TEST */

/* --------------------------------------------------------------------------------------------- */
/* r = t mod m for the reduced accumulator t < 2m (t[n] its top word), constant time.            */
/* --------------------------------------------------------------------------------------------- */
static void _SSFBNMontFinish(SSFBN_t *rOut, const SSFBNLimb_t *t, const SSFBNMont_t *ctx,
                             uint32_t n)
{
    SSFBNLimb_t *rl;
    SSFBNLimb_t borrow;
    SSFBNLimb_t mask;
    uint32_t i;

    /* No argument checks by design: the tail of every Montgomery multiply, square and reduction. */

    /* Unconditional subtract straight out of t puts r in [-m, m); r is never t */
    rOut->len = (uint16_t)n;
    rl = rOut->limbs;
    borrow = _SSFBNRawSub(rl, t, ctx->mod.limbs, (uint16_t)n);

    /* If it borrowed and t had no top word then t < m: put t back. Constant time: every limb */
    /* is read and rewritten, and the mask (not a branch) picks t's limb or the difference's. */
    mask = (SSFBNLimb_t)(0u - (SSFCryptCTNonZero(borrow) & SSFCryptCTIsZero(t[n])));
    SSF_CT_VALUE_BARRIER(mask);
    for (i = 0u; i < n; i++)
    {
        rl[i] ^= (rl[i] ^ t[i]) & mask;
    }
}

/* --------------------------------------------------------------------------------------------- */
/* r = a * b * R^(-1) mod m. a and b must be in Montgomery form. CIOS algorithm.                 */
/* --------------------------------------------------------------------------------------------- */
void SSFBNMontMul(SSFBN_t *rOut, const SSFBN_t *a, const SSFBN_t *b, const SSFBNMont_t *ctx)
{
    SSFBNLimb_t t[SSF_BN_MAX_MOD_LIMBS + 2]; /* modulus width, not the BN cap */
    SSFBNDLimb_t sum;
    SSFBNLimb_t carry;
    SSFBNLimb_t u;
    uint32_t n;
    uint32_t i;

    SSF_REQUIRE(rOut != NULL);
    SSF_REQUIRE(rOut->limbs != NULL);
    SSF_REQUIRE(a != NULL);
    SSF_REQUIRE(a->limbs != NULL);
    SSF_REQUIRE(b != NULL);
    SSF_REQUIRE(b->limbs != NULL);
    SSF_REQUIRE(ctx != NULL);
    SSF_REQUIRE(ctx->mod.limbs != NULL);
    SSF_REQUIRE(ctx->len >= 1u);
    SSF_REQUIRE(ctx->len <= SSF_BN_MAX_MOD_LIMBS);
    SSF_REQUIRE(ctx->len <= rOut->cap);
    SSF_REQUIRE(ctx->len <= a->cap);
    SSF_REQUIRE(ctx->len <= b->cap);
    SSF_REQUIRE(a->len == ctx->len);
    SSF_REQUIRE(b->len == ctx->len);

    n = (uint32_t)ctx->len;
    memset(t, 0, ((size_t)n + 2u) * sizeof(SSFBNLimb_t));

    for (i = 0u; i < n; i++)
    {
        /* t += a[i] * b */
        carry = _SSFBNMulAddRow(t, t, b->limbs, a->limbs[i], n, 0u);
        _SSF_BN_COUNT_ADD(_ssfbnMontMulIters, n);
        sum = (SSFBNDLimb_t)t[n] + (SSFBNDLimb_t)carry;
        t[n] = (SSFBNLimb_t)sum;
        t[n + 1u] = (SSFBNLimb_t)(sum >> SSF_BN_LIMB_BITS);

        /* t = (t + (t[0] * mp mod 2^32) * m) / 2^32, the word shift fused in */
        u = t[0] * ctx->mp;

        /* Word 0 of t + u * m is zero by the choice of u; only its carry is kept */
        carry = (SSFBNLimb_t)((SSF_CT_MUL32(u, ctx->mod.limbs[0]) + (SSFBNDLimb_t)t[0]) >>
                              SSF_BN_LIMB_BITS);

        /* Words 1..n-1 land one limb down: t[j - 1] = low(u * m[j] + t[j] + carry) */
        carry = _SSFBNMulAddRow(t, &t[1], &ctx->mod.limbs[1], u, n - 1u, carry);
        _SSF_BN_COUNT_ADD(_ssfbnMontMulIters, n - 1u);
        sum = (SSFBNDLimb_t)t[n] + (SSFBNDLimb_t)carry;
        t[n - 1u] = (SSFBNLimb_t)sum;
/* Disable false positive Visual Studio Code Analysis warning */
#ifdef _WIN32
#pragma warning(push)
#pragma warning(disable:6385)
#endif
        t[n] = t[n + 1u] + (SSFBNLimb_t)(sum >> SSF_BN_LIMB_BITS);
        t[n + 1u] = 0u;
#ifdef _WIN32
#pragma warning(pop)
#endif
    }

    /* r = t mod m (t < 2m), constant time; a and b are not read past here, so r may be either */
    _SSFBNMontFinish(rOut, t, ctx, n);

    /* t ends holding the unreduced result, secret whenever m or an operand is */
    _SSFBNWipeLimbs(t, (size_t)n + 2u);
}

/* --------------------------------------------------------------------------------------------- */
/* r = a * a * R^(-1) mod m using SOS squaring (faster than SSFBNMontMul(r, a, a, ctx)).         */
/* --------------------------------------------------------------------------------------------- */
void SSFBNMontSquare(SSFBN_t *rOut, const SSFBN_t *a, const SSFBNMont_t *ctx)
{
    /* Local square: SSFBNSquare's rLen <= MAX_LIMBS requirement caps n at MAX_LIMBS / 2 */
    SSFBNLimb_t t[(2u * SSF_BN_MAX_MOD_LIMBS) + 1u]; /* modulus width */
    SSFBNDLimb_t sum;
    SSFBNLimb_t carry;
    SSFBNLimb_t hi = 0u;
    SSFBNLimb_t u;
    uint32_t n;
    uint32_t i;

    SSF_REQUIRE(rOut != NULL);
    SSF_REQUIRE(rOut->limbs != NULL);
    SSF_REQUIRE(a != NULL);
    SSF_REQUIRE(a->limbs != NULL);
    SSF_REQUIRE(ctx != NULL);
    SSF_REQUIRE(ctx->mod.limbs != NULL);

    n = (uint32_t)ctx->len;
    SSF_REQUIRE(n >= 1u);
    SSF_REQUIRE(n <= SSF_BN_MAX_MOD_LIMBS);
    SSF_REQUIRE(n <= rOut->cap);
    SSF_REQUIRE(n <= a->cap);
    SSF_REQUIRE(a->len == n);

    /* Only t[0 .. n) has to start at zero: row i reads t[2i+1 .. n+i), and what it reads at */
    /* n and above are earlier rows' carries. The rows leave t[2n-1] and t[2n] unwritten.   */
    memset(t, 0, (size_t)n * sizeof(SSFBNLimb_t));
    t[(2u * n) - 1u] = 0u;
    t[2u * n] = 0u;

    /* Strict upper triangle a[i] * a[j] (i < j): row i adds a[i] * a[i+1..n-1] at t[2i+1], */
    /* and its carry is the first value written at t[i + n]                                 */
    for (i = 0u; (i + 1u) < n; i++)
    {
        t[i + n] = _SSFBNMulAddRow(&t[(2u * i) + 1u], &t[(2u * i) + 1u], &a->limbs[i + 1u],
                                   a->limbs[i], (n - i) - 1u, 0u);
    }

    /* Double the triangle and add the squares a[i]^2: t = a * a over 2n limbs */
    _SSFBNSquareDoubleAddDiag(t, a->limbs, n);
    _SSF_BN_COUNT_ADD(_ssfbnMontSqrCarryIters, n);

    /* SOS reduction to a * a * R^-1 (+ at most m) in the upper half; row carries deferred, fixed */
    for (i = 0u; i < n; i++)
    {
        /* t[i..i+n-1] += u * m (low n limbs of the product). */
        u = (SSFBNLimb_t)(t[i] * ctx->mp);
        carry = _SSFBNMulAddRow(&t[i], &t[i], ctx->mod.limbs, u, n, 0u);

        /* Add this row's carry and the previous row's deferred carry at t[i + n] */
        sum = ((SSFBNDLimb_t)t[i + n] + (SSFBNDLimb_t)carry) + (SSFBNDLimb_t)hi;
        t[i + n] = (SSFBNLimb_t)sum;
        hi = (SSFBNLimb_t)(sum >> SSF_BN_LIMB_BITS);
        _SSF_BN_COUNT(_ssfbnMontSqrCarryIters);
    }

    /* The result is < 2m < 2R, so the last deferred carry is t[2n]'s only bit */
    t[2u * n] = (SSFBNLimb_t)(t[2u * n] + hi);

    /* r = t[n..] mod m, constant time; a is not read past here, so r may be a */
    _SSFBNMontFinish(rOut, &t[n], ctx, n);

    /* t ends holding the unreduced result, secret whenever m or an operand is */
    _SSFBNWipeLimbs(t, (2u * (size_t)n) + 1u);
}

/* --------------------------------------------------------------------------------------------- */
/* Converts a to Montgomery form: aR = a * R mod m.                                              */
/* --------------------------------------------------------------------------------------------- */
void SSFBNMontConvertIn(SSFBN_t *aROut, const SSFBN_t *a, const SSFBNMont_t *ctx)
{
    uint16_t i;

    SSF_REQUIRE(aROut != NULL);
    SSF_REQUIRE(aROut->limbs != NULL);
    SSF_REQUIRE(a != NULL);
    SSF_REQUIRE(a->limbs != NULL);
    SSF_REQUIRE(ctx != NULL);
    SSF_REQUIRE(ctx->mod.limbs != NULL);
    SSF_REQUIRE(ctx->rr.limbs != NULL);
    SSF_REQUIRE(ctx->len >= 1u);
    SSF_REQUIRE(ctx->len <= aROut->cap);
    SSF_REQUIRE(a->len <= ctx->len);

    /* Zero-extend a into aR in place; safe when aR aliases a */
    for (i = 0u; i < a->len; i++) aROut->limbs[i] = a->limbs[i];
    for (; i < ctx->len; i++) aROut->limbs[i] = 0u;
    aROut->len = ctx->len;

    /* aR = MontMul(a, R^2) = a * R^2 * R^(-1) mod m = a * R mod m (MontMul allows r == a) */
    SSFBNMontMul(aROut, aROut, &ctx->rr, ctx);
}

/* --------------------------------------------------------------------------------------------- */
/* Converts aR from Montgomery form: a = aR * R^(-1) mod m.                                      */
/* --------------------------------------------------------------------------------------------- */
void SSFBNMontConvertOut(SSFBN_t *aOut, const SSFBN_t *aR, const SSFBNMont_t *ctx)
{
    SSFBNLimb_t t[SSF_BN_MAX_MOD_LIMBS + 2]; /* modulus width, not the BN cap */
    uint32_t n;
    uint32_t i;

    SSF_REQUIRE(aOut != NULL);
    SSF_REQUIRE(aOut->limbs != NULL);
    SSF_REQUIRE(aR != NULL);
    SSF_REQUIRE(aR->limbs != NULL);
    SSF_REQUIRE(ctx != NULL);
    SSF_REQUIRE(ctx->mod.limbs != NULL);
    SSF_REQUIRE(ctx->len >= 1u);
    SSF_REQUIRE(ctx->len <= SSF_BN_MAX_MOD_LIMBS);
    SSF_REQUIRE(ctx->len <= aOut->cap);
    SSF_REQUIRE(aR->len == ctx->len);

    /* a = aR * R^(-1) mod m: MontMul(aR, 1) without its multiply rows (b = 1 adds aR once, */
    /* so start from t = aR and run only the n reduction rows)                              */
    n = (uint32_t)ctx->len;
    memcpy(t, aR->limbs, (size_t)n * sizeof(SSFBNLimb_t));
    t[n] = 0u;
    t[n + 1u] = 0u;
    for (i = 0u; i < n; i++)
    {
        /* One reduction row, as in SSFBNMontMul: t = (t + u * m) / 2^32 */
        SSFBNLimb_t u = t[0] * ctx->mp;
        SSFBNLimb_t carry;
        SSFBNDLimb_t sum;

        carry = (SSFBNLimb_t)((SSF_CT_MUL32(u, ctx->mod.limbs[0]) + (SSFBNDLimb_t)t[0]) >>
                              SSF_BN_LIMB_BITS);
        carry = _SSFBNMulAddRow(t, &t[1], &ctx->mod.limbs[1], u, n - 1u, carry);
        _SSF_BN_COUNT_ADD(_ssfbnMontMulIters, n - 1u);
        sum = (SSFBNDLimb_t)t[n] + (SSFBNDLimb_t)carry;
        t[n - 1u] = (SSFBNLimb_t)sum;
/* Disable false positive Visual Studio Code Analysis warning */
#ifdef _WIN32
#pragma warning(push)
#pragma warning(disable:6385)
#endif
        t[n] = t[n + 1u] + (SSFBNLimb_t)(sum >> SSF_BN_LIMB_BITS);
        t[n + 1u] = 0;
#ifdef _WIN32
#pragma warning(pop)
#endif
    }

    /* aR < R, so t < 2m here: one constant-time conditional subtract */
    _SSFBNMontFinish(aOut, t, ctx, n);

    /* t ends holding the unreduced result, secret whenever m or an operand is */
    _SSFBNWipeLimbs(t, (size_t)n + 2u);
}

/* --------------------------------------------------------------------------------------------- */
/* dst[j] = tbl[w * cap + j] for j < len (len >= 1): every one of the 2^K entries is read for    */
/* every limb, in the same order whatever w is, and the masks are arithmetic (no compare to      */
/* branch on). Two entries per pass over the limbs, each mask made once per pass.                */
/* --------------------------------------------------------------------------------------------- */
/* Not inlined: on its own (Thumb-2) the two table pointers, two masks and dst stay in registers */
SSF_NOINLINE
static void _SSFBNModExpSelect(SSFBNLimb_t *dstOut, const SSFBNLimb_t *tbl, uint16_t cap,
                               uint16_t len, uint32_t w)
{
    const SSFBNLimb_t *p0;
    const SSFBNLimb_t *p1;
    SSFBNLimb_t *d;
    SSFBNLimb_t *dEnd = &dstOut[len];
    SSFBNLimb_t m0;
    SSFBNLimb_t m1;
    uint32_t i;

    /* No argument checks by design: once per window, on _SSFBNModExpMontCore's own store. */

    for (i = 0u; i < SSF_BN_MODEXP_TBL_N; i += 2u)
    {
        p0 = &tbl[(size_t)i * cap];
        p1 = &p0[cap];
        /* (i ^ w) - 1 has its top bit set iff i == w; the masks are all ones or zero, and */
        /* stay opaque to the optimizer                                                    */
        m0 = 0u - (((i ^ w) - 1u) >> 31);
        m1 = 0u - ((((i + 1u) ^ w) - 1u) >> 31);
        SSF_CT_VALUE_BARRIER(m0);
        SSF_CT_VALUE_BARRIER(m1);
        d = dstOut;
        /* Is this the first pair? */
        if (i == 0u)
        {
            /* Yes, it overwrites dst */
            do
            {
                *d = (*p0++ & m0) | (*p1++ & m1);
                d++;
            } while (d != dEnd);
        }
        else
        {
            /* No, it is OR-ed in: at most one entry of all the passes is not masked to zero */
            do
            {
                *d = (*d | (*p0++ & m0)) | (*p1++ & m1);
                d++;
            } while (d != dEnd);
        }
        _SSF_BN_COUNT_ADD(_ssfbnModExpSelectReads, 2u * (uint32_t)len);
    }
}

#if SSF_CONFIG_BN_UNIT_TEST == 1
/* --------------------------------------------------------------------------------------------- */
/* Test-only entry to _SSFBNModExpSelect.                                                        */
/* --------------------------------------------------------------------------------------------- */
void _SSFBNModExpSelectTest(SSFBNLimb_t *dstOut, const SSFBNLimb_t *tbl, uint16_t cap,
                            uint16_t len, uint32_t w)
{
    SSF_REQUIRE(dstOut != NULL);
    SSF_REQUIRE(tbl != NULL);
    SSF_REQUIRE(len >= 1u);
    SSF_REQUIRE(len <= cap);

    _SSFBNModExpSelect(dstOut, tbl, cap, len, w);
}
#endif /* SSF_CONFIG_BN_UNIT_TEST */

/* --------------------------------------------------------------------------------------------- */
/* r = a^e mod ctx->mod, constant-time fixed-window over caller storage that is wiped after.     */
/* store holds the table and the pick, (SSF_BN_MODEXP_TBL_N + 1) * cap limbs. The running value */
/* is kept in r, so r may be neither e nor the context's modulus, both read throughout. r may   */
/* be a: the base is read before the running value is first written.                            */
/* --------------------------------------------------------------------------------------------- */
static void _SSFBNModExpMontCore(SSFBN_t *rOut, const SSFBN_t *a, const SSFBN_t *e,
                                 const SSFBNMont_t *ctx, SSFBNLimb_t *store, uint16_t cap)
{
    SSFBN_t table[SSF_BN_MODEXP_TBL_N];
    SSFBN_t picked;
    uint32_t nWindows;
    uint32_t winIdx;
    uint32_t w;
    uint32_t k;
    uint32_t bp;
    uint32_t bitOffset;

    _SSF_BN_COUNT(_ssfbnFullWidthCalls);

    SSF_REQUIRE(rOut != NULL);
    SSF_REQUIRE(rOut->limbs != NULL);
    SSF_REQUIRE(a != NULL);
    SSF_REQUIRE(a->limbs != NULL);
    SSF_REQUIRE(e != NULL);
    SSF_REQUIRE(e->limbs != NULL);
    SSF_REQUIRE(ctx != NULL);
    SSF_REQUIRE(ctx->mod.limbs != NULL);
    SSF_REQUIRE(ctx->len >= 1u);
    SSF_REQUIRE(ctx->len <= rOut->cap);
    SSF_REQUIRE(store != NULL);
    SSF_REQUIRE(ctx->len <= cap);
    SSF_REQUIRE(rOut->limbs != e->limbs);
    SSF_REQUIRE(rOut->limbs != ctx->mod.limbs);

    /* Wire up the table and working descriptors over the caller's storage. */
    for (w = 0u; w < SSF_BN_MODEXP_TBL_N; w++)
    {
        table[w].limbs = &store[(size_t)w * cap];
        table[w].len = 0u;
        table[w].cap = cap;
    }
    picked.limbs = &store[(size_t)SSF_BN_MODEXP_TBL_N * cap];
    picked.len = 0u;
    picked.cap = cap;

    /* table[1] = Mont(a), table[0] = Mont(1) converted in place, table[i] = Mont(a)^i */
    SSFBNMontConvertIn(&table[1], a, ctx);
    SSFBNSetOne(&table[0], ctx->len);
    SSFBNMontConvertIn(&table[0], &table[0], ctx);
    for (w = 2u; w < SSF_BN_MODEXP_TBL_N; w++)
    {
        SSFBNMontMul(&table[w], &table[w - 1u], &table[1], ctx);
    }

    /* Running value = Mont(1); picked is fully overwritten by each window's select. */
    SSFBNCopy(rOut, &table[0]);
    picked.len = ctx->len;

    /* nWindows = ceil(max(e->len, ctx->len) * 32 / k); bits past e->len read as 0 */
    {
        uint16_t expLen = (e->len > ctx->len) ? e->len : ctx->len;
        nWindows = (((uint32_t)expLen * SSF_BN_LIMB_BITS) + (SSF_BN_MODEXP_WIN_K - 1u)) /
                   SSF_BN_MODEXP_WIN_K;
    }
    for (winIdx = 0u; winIdx < nWindows; winIdx++)
    {
        /* Square k times. */
        for (k = 0u; k < SSF_BN_MODEXP_WIN_K; k++)
        {
            SSFBNMontSquare(rOut, rOut, ctx);
        }

        /* Decode this window's k-bit value (MSB first). */
        bitOffset = ((nWindows - 1u) - winIdx) * SSF_BN_MODEXP_WIN_K;
        w = 0u;
        for (k = 0u; k < SSF_BN_MODEXP_WIN_K; k++)
        {
            bp = bitOffset + ((SSF_BN_MODEXP_WIN_K - 1u) - k);
            w = (w << 1) | (uint32_t)SSFBNGetBit(e, bp);
        }

        /* CT table lookup: every limb of every entry is read; address/timing independent of w. */
        _SSFBNModExpSelect(picked.limbs, store, cap, ctx->len, w);

        /* r = r * picked (= aM^w). */
        SSFBNMontMul(rOut, rOut, &picked, ctx);
    }

    /* Convert the running value out of Montgomery form, in place. */
    SSFBNMontConvertOut(rOut, rOut, ctx);

    /* Zeroize secret material. Not r, which now holds the answer. */
    SSFBNZeroize(&picked);
    for (w = 0u; w < SSF_BN_MODEXP_TBL_N; w++)
    {
        SSFBNZeroize(&table[w]);
    }
}

/* --------------------------------------------------------------------------------------------- */
/* r = a^e mod m. Constant-time fixed-window via SSFBNModExpMont.                                */
/* --------------------------------------------------------------------------------------------- */
void SSFBNModExp(SSFBN_t *rOut, const SSFBN_t *a, const SSFBN_t *e, const SSFBN_t *m)
{
    SSFBNMONT_DEFINE(mont, SSF_BN_MAX_MOD_LIMBS); /* a modulus is at most this wide */

    SSF_REQUIRE(rOut != NULL);
    SSF_REQUIRE(rOut->limbs != NULL);
    SSF_REQUIRE(a != NULL);
    SSF_REQUIRE(a->limbs != NULL);
    SSF_REQUIRE(e != NULL);
    SSF_REQUIRE(e->limbs != NULL);
    SSF_REQUIRE(m != NULL);
    SSF_REQUIRE(m->limbs != NULL);
    SSF_REQUIRE(m->len >= 1u);
    SSF_REQUIRE(m->len <= rOut->cap);
    SSF_REQUIRE(m->len <= SSF_BN_MAX_MOD_LIMBS);

    SSFBNMontInit(&mont, m);
    SSFBNModExpMont(rOut, a, e, &mont);

    /* The context holds m (an RSA CRT prime here) and R^2 mod m: wipe it (BN-02) */
    SSFBNZeroize(&mont.mod);
    SSFBNZeroize(&mont.rr);
    SSFCryptSecureZero(&mont.mp, sizeof(mont.mp));
}

/* --------------------------------------------------------------------------------------------- */
/* r = a^e mod m using precomputed Montgomery context; constant-time fixed-window.               */
/* --------------------------------------------------------------------------------------------- */
void SSFBNModExpMont(SSFBN_t *rOut, const SSFBN_t *a, const SSFBN_t *e, const SSFBNMont_t *ctx)
{
    /* Residues only -- never the 2N raw-mul intermediate. See ssfbn.md "MAX_MOD_LIMBS". */
    SSFBNLimb_t store[(SSF_BN_MODEXP_TBL_N + 2u) * SSF_BN_MAX_MOD_LIMBS] = {0u};
    SSFBN_t res;

    SSF_REQUIRE(rOut != NULL);
    SSF_REQUIRE(a != NULL);
    SSF_REQUIRE(e != NULL);
    SSF_REQUIRE(ctx != NULL);
    SSF_REQUIRE(ctx->len <= SSF_BN_MAX_MOD_LIMBS);
    SSF_REQUIRE(rOut->limbs != NULL);
    SSF_REQUIRE(ctx->len <= rOut->cap);

    /* The core keeps its running value in its result, which may then be neither e nor the  */
    /* modulus. Here r may be either, as it always could: the core gets a result of its own */
    /* in the last slot of the storage, copied out and wiped after.                         */
    res.limbs = &store[(size_t)(SSF_BN_MODEXP_TBL_N + 1u) * SSF_BN_MAX_MOD_LIMBS];
    res.len = 0u;
    res.cap = SSF_BN_MAX_MOD_LIMBS;
    _SSFBNModExpMontCore(&res, a, e, ctx, store, SSF_BN_MAX_MOD_LIMBS);
    SSFBNCopy(rOut, &res);
    SSFBNZeroize(&res);
    _SSF_BN_SCRUB_HOOK(store, sizeof(store));
}

/* --------------------------------------------------------------------------------------------- */
/* r = a^e mod m for m of at most SSF_BN_HALF_MOD_LIMBS limbs; constant-time fixed-window.       */
/* --------------------------------------------------------------------------------------------- */
void SSFBNModExpHalf(SSFBN_t *rOut, const SSFBN_t *a, const SSFBN_t *e, const SSFBN_t *m)
{
    SSFBNLimb_t rrL[SSF_BN_HALF_MOD_LIMBS];
    SSFBNMont_t mont;
    SSFBNLimb_t store[(SSF_BN_MODEXP_TBL_N + 1u) * SSF_BN_HALF_MOD_LIMBS] = {0u};

    SSF_REQUIRE(rOut != NULL);
    SSF_REQUIRE(rOut->limbs != NULL);
    SSF_REQUIRE(a != NULL);
    SSF_REQUIRE(a->limbs != NULL);
    SSF_REQUIRE(e != NULL);
    SSF_REQUIRE(e->limbs != NULL);
    SSF_REQUIRE(m != NULL);
    SSF_REQUIRE(m->limbs != NULL);
    SSF_REQUIRE(m->len >= 1u);
    SSF_REQUIRE(m->len <= rOut->cap);
    SSF_REQUIRE(m->len <= SSF_BN_HALF_MOD_LIMBS);

    /* The context's modulus is m itself, read where it lies (SSFBNMontInit takes a modulus */
    /* already in place); only R^2 is the context's own. r may then be neither m nor e: the  */
    /* core, which keeps the running value in r, checks both.                               */
    mont.mod.limbs = m->limbs;
    mont.mod.len = m->len;
    mont.mod.cap = m->cap;
    mont.rr.limbs = rrL;
    mont.rr.len = 0u;
    mont.rr.cap = SSF_BN_HALF_MOD_LIMBS;
    mont.mp = 0u;
    mont.len = 0u;
    SSFBNMontInit(&mont, m);

    _SSFBNModExpMontCore(rOut, a, e, &mont, store, SSF_BN_HALF_MOD_LIMBS);
    _SSF_BN_SCRUB_HOOK(store, sizeof(store));

    /* The context holds R^2 mod m (m an RSA prime): wipe it too */
    SSFBNZeroize(&mont.rr);
    _SSF_BN_SCRUB_HOOK(mont.rr.limbs, (size_t)mont.rr.cap * sizeof(SSFBNLimb_t));
}

/* --------------------------------------------------------------------------------------------- */
/* Variable-time r = a^e mod m; PUBLIC-EXPONENT USE ONLY (see ssfbn.md).                         */
/* --------------------------------------------------------------------------------------------- */
void SSFBNModExpPub(SSFBN_t *rOut, const SSFBN_t *a, const SSFBN_t *e, const SSFBN_t *m)
{
    SSFBNMONT_DEFINE(mont, SSF_BN_MAX_MOD_LIMBS); /* a modulus is at most this wide */

    SSF_REQUIRE(rOut != NULL);
    SSF_REQUIRE(rOut->limbs != NULL);
    SSF_REQUIRE(a != NULL);
    SSF_REQUIRE(a->limbs != NULL);
    SSF_REQUIRE(e != NULL);
    SSF_REQUIRE(e->limbs != NULL);
    SSF_REQUIRE(rOut != e);
    SSF_REQUIRE(m != NULL);
    SSF_REQUIRE(m->limbs != NULL);
    SSF_REQUIRE(m->len >= 1u);
    SSF_REQUIRE(m->len <= rOut->cap);
    SSF_REQUIRE(m->len <= SSF_BN_MAX_MOD_LIMBS);

    SSFBNMontInit(&mont, m);
    SSFBNModExpMontPub(rOut, a, e, &mont);
}

/* --------------------------------------------------------------------------------------------- */
/* Variable-time ModExp, any exponent of eBits >= 1 bits: left-to-right binary method.           */
/* --------------------------------------------------------------------------------------------- */
/* Not inlined so its base buffer stays off SSFBNModExpMontPub's frame (the RSA verify path) */
SSF_NOINLINE
static void _SSFBNModExpMontPubAny(SSFBN_t *rOut, const SSFBN_t *a, const SSFBN_t *e,
                                   const SSFBNMont_t *ctx, uint32_t eBits)
{
    SSFBN_DEFINE(aM, SSF_BN_MAX_MOD_LIMBS); /* a residue: at ctx->len, never above it */
    uint32_t i;

    /* No argument checks by design: SSFBNModExpMontPub checks before calling. */

    /* Convert a to Montgomery form once; a and ctx->rr are not read again, so r may be */
    /* either from here on.                                                              */
    SSFBNMontConvertIn(&aM, a, ctx);

    /* The top bit of e is set, so start from aM and process the remaining bits */
    SSFBNCopy(rOut, &aM);

    /* Left-to-right square-and-multiply over bits eBits - 2 down to 0; leaks e's weight */
    for (i = eBits - 1u; i-- > 0u;)
    {
        SSFBNMontSquare(rOut, rOut, ctx);
        /* Is bit i of e set? */
        if (SSFBNGetBit(e, i) != 0u)
        {
            /* Yes, multiply the running result by the base. */
            SSFBNMontMul(rOut, rOut, &aM, ctx);
        }
    }

    SSFBNMontConvertOut(rOut, rOut, ctx);
}

/* --------------------------------------------------------------------------------------------- */
/* Variable-time ModExp with precomputed Montgomery context. r may be a or &ctx->rr (which then  */
/* no longer holds R^2); r must not be e or the context's modulus.                               */
/* --------------------------------------------------------------------------------------------- */
void SSFBNModExpMontPub(SSFBN_t *rOut, const SSFBN_t *a, const SSFBN_t *e, const SSFBNMont_t *ctx)
{
    uint32_t eBits;
    uint32_t i;
    bool lastOnly;

    _SSF_BN_COUNT(_ssfbnFullWidthCalls);

    SSF_REQUIRE(rOut != NULL);
    SSF_REQUIRE(rOut->limbs != NULL);
    SSF_REQUIRE(a != NULL);
    SSF_REQUIRE(a->limbs != NULL);
    SSF_REQUIRE(e != NULL);
    SSF_REQUIRE(e->limbs != NULL);
    SSF_REQUIRE(rOut != e);
    SSF_REQUIRE(ctx != NULL);
    SSF_REQUIRE(ctx->mod.limbs != NULL);
    SSF_REQUIRE(ctx->rr.limbs != NULL);
    SSF_REQUIRE(rOut->limbs != ctx->mod.limbs);
    SSF_REQUIRE(ctx->len >= 1u);
    SSF_REQUIRE(ctx->len <= rOut->cap);
    SSF_REQUIRE(ctx->len <= SSF_BN_MAX_MOD_LIMBS);

    eBits = SSFBNBitLen(e);

    /* Is the exponent zero? */
    if (eBits == 0u)
    {
        /* Yes, a^0 mod m = 1 mod m, which matches SSFBNModExpMont. */
        SSFBNSetOne(rOut, ctx->len);

        /* Is the modulus 1? (public value) */
        if (SSFBNCmpUint32(&ctx->mod, 1u) == 0)
        {
            /* Yes, everything is 0 mod 1. */
            SSFBNSetZero(rOut, ctx->len);
        }
        return;
    }

    SSF_REQUIRE(a->len <= ctx->len);

    /* Is e = 2^k + 1 (3, 17, 65537: the top bit and bit 0 its only set bits), with r apart */
    /* from a and a at the modulus length? (e, the lengths and the aliasing are public)     */
    lastOnly = (eBits >= 2u) && (SSFBNGetBit(e, 0u) != 0u) && (rOut != a) &&
               (rOut->limbs != a->limbs) && (a->len == ctx->len);
    for (i = 1u; lastOnly && ((i + 1u) < eBits); i++)
    {
        if (SSFBNGetBit(e, i) != 0u) lastOnly = false;
    }
    if (lastOnly)
    {
        /* Yes, the only multiply is the last one, and a stays intact for it. r = a * R: */
        /* R^2 is read as an operand before r is written, so r may be &ctx->rr.           */
        SSFBNMontMul(rOut, a, &ctx->rr, ctx);

        /* k squarings: r = a^(2^k) * R */
        for (i = eBits - 1u; i-- > 0u;)
        {
            SSFBNMontSquare(rOut, rOut, ctx);
        }

        /* Multiply by a itself, not a * R: (a^(2^k) * R) * a * R^-1 = a^e, already out of */
        /* Montgomery form. Exact, as r < m.                                               */
        SSFBNMontMul(rOut, rOut, a, ctx);
        return;
    }

    /* No, the general method */
    _SSFBNModExpMontPubAny(rOut, a, e, ctx, eBits);
}

/* --------------------------------------------------------------------------------------------- */
/* Constant-time conditional swap of a and b's limbs when swap != 0.                             */
/* --------------------------------------------------------------------------------------------- */
void SSFBNCondSwap(SSFBN_t *aInOut, SSFBN_t *bInOut, SSFBNLimb_t swap)
{
    SSFBNLimb_t mask;
    uint16_t i;

    SSF_REQUIRE(aInOut != NULL);
    SSF_REQUIRE(aInOut->limbs != NULL);
    SSF_REQUIRE(bInOut != NULL);
    SSF_REQUIRE(bInOut->limbs != NULL);
    SSF_REQUIRE(aInOut->len == bInOut->len);

    mask = (SSFBNLimb_t)(0u - SSFCryptCTNonZero(swap));
    SSF_CT_VALUE_BARRIER(mask);

    for (i = 0; i < aInOut->len; i++)
    {
        SSFBNLimb_t diff = (aInOut->limbs[i] ^ bInOut->limbs[i]) & mask;
        aInOut->limbs[i] ^= diff;
        bInOut->limbs[i] ^= diff;
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Constant-time conditional copy of src into dst when sel != 0.                                 */
/* --------------------------------------------------------------------------------------------- */
void SSFBNCondCopy(SSFBN_t *dstInOut, const SSFBN_t *src, SSFBNLimb_t sel)
{
    SSFBNLimb_t mask;
    uint16_t i;

    SSF_REQUIRE(dstInOut != NULL);
    SSF_REQUIRE(dstInOut->limbs != NULL);
    SSF_REQUIRE(src != NULL);
    SSF_REQUIRE(src->limbs != NULL);
    SSF_REQUIRE(dstInOut->len == src->len);

    mask = (SSFBNLimb_t)(0u - SSFCryptCTNonZero(sel));
    SSF_CT_VALUE_BARRIER(mask);

    for (i = 0; i < dstInOut->len; i++)
    {
        dstInOut->limbs[i] = (src->limbs[i] & mask) | (dstInOut->limbs[i] & ~mask);
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Zeroes a's limb storage (cap limbs) and clears len; volatile defeats dead-store elision.      */
/* --------------------------------------------------------------------------------------------- */
void SSFBNZeroize(SSFBN_t *aOut)
{
    volatile SSFBNLimb_t *p;
    uint16_t i;

    SSF_REQUIRE(aOut != NULL);
    SSF_REQUIRE(aOut->limbs != NULL);
    _SSF_BN_REQUIRE_WRITABLE(aOut);

    /* Volatile write defeats dead-store elimination; struct fields stay so a remains usable. */
    p = (volatile SSFBNLimb_t *)aOut->limbs;
    for (i = 0; i < aOut->cap; i++)
    {
        p[i] = 0u;
    }
    aOut->len = 0;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns a mod d via successive 64-bit modulo across limbs from MSB to LSB.                    */
/* --------------------------------------------------------------------------------------------- */
uint32_t SSFBNModUint32(const SSFBN_t *a, uint32_t d)
{
    uint64_t r = 0;
    int16_t i;

    SSF_REQUIRE(a != NULL);
    SSF_REQUIRE(a->limbs != NULL);
    SSF_REQUIRE(d != 0u);

    for (i = (int16_t)(a->len - 1u); i >= 0; i--)
    {
        r = ((r << SSF_BN_LIMB_BITS) | (uint64_t)a->limbs[i]) % (uint64_t)d;
    }
    return (uint32_t)r;
}

/* --------------------------------------------------------------------------------------------- */
/* One Barrett step: x mod d for x < d * 2^16, m = floor(2^32 / d). Constant time in x.          */
/* --------------------------------------------------------------------------------------------- */
static inline uint32_t _SSFBNModSmallStep(uint32_t x, uint32_t d, uint32_t m)
{
    /* m <= 2^32 / d < m + 1 and x < 2^32, so q is x / d or one less, and r is in [0, 2d) */
    uint32_t q = (uint32_t)(SSF_CT_MUL32(x, m) >> 32);
    uint32_t r = x - (q * d);

    /* One masked subtract of d when r >= d, built without a compare (C1) */
    r -= d & (0u - (1u ^ SSFCryptCTLt(r, d)));
    return r;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns a mod d for odd d in [3, 65535], constant time in a (run time set by a->len alone).   */
/* --------------------------------------------------------------------------------------------- */
/* Not inlined: the one divide (m from the public d) stays here, out of the callers' bodies */
SSF_NOINLINE
uint32_t SSFBNModSmallCT(const SSFBN_t *a, uint32_t d)
{
    uint32_t m;
    uint32_t r = 0u;
    uint16_t i;

    SSF_REQUIRE(a != NULL);
    SSF_REQUIRE(a->limbs != NULL);
    SSF_REQUIRE((d >= 3u) && (d <= 0xFFFFu) && ((d & 1u) != 0u));

    /* m = floor(2^32 / d), from the public d only (d odd, so 2^32 / d is not an integer and */
    /* floor((2^32 - 1) / d) is the same value); the secret a never reaches a divide          */
    m = 0xFFFFFFFFu / d;

    /* Two 16-bit digits per limb, most significant first: r < d keeps (r << 16) | h < d * 2^16 */
    for (i = a->len; i > 0u; i--)
    {
        r = _SSFBNModSmallStep((r << 16) | (a->limbs[i - 1u] >> 16), d, m);
        r = _SSFBNModSmallStep((r << 16) | (a->limbs[i - 1u] & 0xFFFFu), d, m);
    }
    return r;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if no odd prime 3..1613 divides p, else false; exits at the first divisor.     */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFBNTrialDivPass(const SSFBN_t *p)
{
    uint32_t d = 1u;
    uint16_t i;

    SSF_REQUIRE(p != NULL);
    SSF_REQUIRE(p->limbs != NULL);

    for (i = 0; i < SSF_BN_NUM_SMALL_PRIMES; i++)
    {
        /* Does the next small prime divide p? The remainder is constant time, so an accepted */
        /* candidate (p or q: it runs all 254) leaks nothing; the early exit is taken only by  */
        /* rejected candidates, which are discarded (each attempt draws a fresh one)          */
        d += 2u * (uint32_t)_SSFBNSmallPrimeHalfGaps[i];
        if (SSFBNModSmallCT(p, d) == 0u)
        {
            /* Yes, fail */
            return false;
        }
    }
    return true;
}

#if SSF_CONFIG_BN_UNIT_TEST == 1
/* --------------------------------------------------------------------------------------------- */
/* Test-only entry to SSFBNGenPrime's trial division.                                            */
/* --------------------------------------------------------------------------------------------- */
bool _SSFBNTrialDivPassTest(const SSFBN_t *p)
{
    SSF_REQUIRE(p != NULL);

    return _SSFBNTrialDivPass(p);
}
#endif /* SSF_CONFIG_BN_UNIT_TEST */

/* --------------------------------------------------------------------------------------------- */
/* Fills numLimbs of a with random bytes from prng; sets a->len = numLimbs.                      */
/* --------------------------------------------------------------------------------------------- */
void SSFBNRandom(SSFBN_t *aOut, uint16_t numLimbs, SSFPRNGContext_t *prngInOut)
{
    size_t byteLen;
    size_t generated;
    uint8_t *buf;

    SSF_REQUIRE(aOut != NULL);
    SSF_REQUIRE(aOut->limbs != NULL);
    SSF_REQUIRE(numLimbs >= 1u);
    SSF_REQUIRE(numLimbs <= aOut->cap);
    SSF_REQUIRE(prngInOut != NULL);

    /* Fill the limb storage as a byte stream, chunked by SSF_PRNG_RANDOM_MAX_SIZE per call. */
    byteLen = (size_t)numLimbs * sizeof(SSFBNLimb_t);
    buf = (uint8_t *)aOut->limbs;
    generated = 0;
    while (generated < byteLen)
    {
        size_t chunk = byteLen - generated;

        /* Is the remaining request larger than one PRNG call can satisfy? */
        if (chunk > SSF_PRNG_RANDOM_MAX_SIZE)
        {
            /* Yes, clamp to the max. Subsequent iterations cover the rest. */
            chunk = SSF_PRNG_RANDOM_MAX_SIZE;
        }
        SSFPRNGGetRandom(prngInOut, &buf[generated], chunk);
        generated += chunk;
    }
    aOut->len = numLimbs;
}

/* --------------------------------------------------------------------------------------------- */
/* If a uniform random a in [0, bound) is drawn within the retry cap returns true, else false.   */
/* --------------------------------------------------------------------------------------------- */
bool SSFBNRandomBelow(SSFBN_t *aOut, const SSFBN_t *bound, SSFPRNGContext_t *prngInOut)
{
    uint32_t bitLen;
    uint16_t topLimb;
    uint16_t topBit;
    SSFBNLimb_t topMask;
    uint16_t attempts;

    SSF_REQUIRE(aOut != NULL);
    SSF_REQUIRE(aOut->limbs != NULL);
    SSF_REQUIRE(bound != NULL);
    SSF_REQUIRE(bound->limbs != NULL);
    SSF_REQUIRE(bound->len >= 1u);
    SSF_REQUIRE(bound->len <= aOut->cap);
    SSF_REQUIRE(prngInOut != NULL);
    SSF_REQUIRE(SSFBNIsZero(bound) == false);

    bitLen = SSFBNBitLen(bound);
    topLimb = (uint16_t)((bitLen - 1u) / SSF_BN_LIMB_BITS);
    topBit = (uint16_t)((bitLen - 1u) % SSF_BN_LIMB_BITS);

    /* Is topBit the limb's highest bit, where 1u << (topBit + 1u) would be UB? */
    if (topBit == (SSF_BN_LIMB_BITS - 1u))
    {
        /* Yes, keep the whole top limb */
        topMask = (SSFBNLimb_t)(~(SSFBNLimb_t)0u);
    }
    else
    {
        /* No, keep bits [0, topBit] of the top limb */
        topMask = (SSFBNLimb_t)(((SSFBNLimb_t)1u << (topBit + 1u)) - 1u);
    }

    for (attempts = 0; attempts < 100u; attempts++)
    {
        uint16_t i;

        SSFBNRandom(aOut, bound->len, prngInOut);

        /* Zero limbs above topLimb (SSFBNRandom filled bound->len, so only those need clearing). */
        for (i = (uint16_t)(topLimb + 1u); i < bound->len; i++)
        {
            aOut->limbs[i] = 0u;
        }
        aOut->limbs[topLimb] &= topMask;

        /* Is the draw within the target range? */
        if (SSFBNCmp(aOut, bound) < 0)
        {
            /* Yes, accept. */
            return true;
        }
        /* No, re-draw. */
    }
    return false;
}

/* Squarings per Miller-Rabin round on the constant-time path: covers every s <= 64. */
#define _SSF_BN_MR_CT_SQUARINGS (64u)

/* --------------------------------------------------------------------------------------------- */
/* Returns all ones when a == b (same len), else 0; reads every limb, no branch on the values.   */
/* --------------------------------------------------------------------------------------------- */
static uint32_t _SSFBNEqMask(const SSFBN_t *a, const SSFBN_t *b)
{
    SSFBNLimb_t diff = 0u;
    uint32_t m;
    uint16_t i;

    for (i = 0u; i < a->len; i++)
    {
        diff |= a->limbs[i] ^ b->limbs[i];
    }
    m = 0u - SSFCryptCTIsZero(diff);
    SSF_CT_VALUE_BARRIER(m);
    return m;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if the round passes: xM = Mont(a^d), with n - 1 = 2^s * d (see the caller).      */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFBNMRRoundPasses(SSFBN_t *xInOut, const SSFBN_t *mOne, const SSFBN_t *mNm1,
                                uint32_t s, const SSFBNMont_t *mont)
{
    uint32_t r;
    bool cont;

    /* n passes this round iff x == 1, or x^(2^j) == n - 1 for some j in [0, s - 1]. Once */
    /* x reaches 1 it stays 1 and never meets n - 1, so "1 before n - 1" needs no flag.   */
    /* Is s small enough for the fixed squaring count? (s > 64 has probability 2^-64)     */
    if (s <= _SSF_BN_MR_CT_SQUARINGS)
    {
        /* Yes, square a fixed 63 times; the comparisons count only while j < s */
        uint32_t pass = _SSFBNEqMask(xInOut, mOne) | _SSFBNEqMask(xInOut, mNm1);

        for (r = 1u; r < _SSF_BN_MR_CT_SQUARINGS; r++)
        {
            uint32_t live = 0u - SSFCryptCTLt(r, s);

            SSF_CT_VALUE_BARRIER(live);
            SSFBNMontSquare(xInOut, xInOut, mont);
            pass |= live & _SSFBNEqMask(xInOut, mNm1);
        }
        cont = (pass != 0u);
    }
    else
    {
        /* No, exact variable-time loop: s - 1 squarings, stopping at n - 1 or 1 */
        cont = (_SSFBNEqMask(xInOut, mOne) | _SSFBNEqMask(xInOut, mNm1)) != 0u;
        for (r = 1u; (r < s) && (cont == false); r++)
        {
            SSFBNMontSquare(xInOut, xInOut, mont);
            /* Did squaring hit n - 1? */
            if (_SSFBNEqMask(xInOut, mNm1) != 0u)
            {
                /* Yes, witness inconclusive. */
                cont = true;
            }
            /* Did squaring reach 1 without first passing through n - 1? */
            else if (_SSFBNEqMask(xInOut, mOne) != 0u)
            {
                /* Yes, definitive composite via non-trivial sqrt(1). */
                break;
            }
            /* No, keep squaring */
        }
    }

    return cont;
}

/* --------------------------------------------------------------------------------------------- */
/* Limbs of zeroed work storage Miller-Rabin needs for a candidate of at most cap limbs: four  */
/* residues, R^2 for the Montgomery context (its modulus is the candidate, where it lies) and  */
/* the exponentiation's table and pick (its running value is kept in x)                       */
#define _SSF_BN_MR_WORK_LIMBS(cap) ((5u + (SSF_BN_MODEXP_TBL_N + 1u)) * (cap))

/* --------------------------------------------------------------------------------------------- */
/* Miller-Rabin over the caller's zeroed work storage: true if n passes every round.             */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFBNMillerRabinCore(const SSFBN_t *n, uint16_t rounds, SSFPRNGContext_t *prngInOut,
                                  bool base2, SSFBNLimb_t *work, uint16_t cap)
{
    SSFBN_t d;
    SSFBN_t x;
    SSFBN_t mOne;
    SSFBN_t mNm1;
    SSFBN_t tmp;
    SSFBNMont_t mont; /* candidate is a Montgomery modulus */
    SSFBNLimb_t *store;
    uint32_t s = 0;
    uint16_t round;
    bool ok = false;

    SSF_REQUIRE(n != NULL);
    SSF_REQUIRE(n->limbs != NULL);
    SSF_REQUIRE(work != NULL);
    SSF_REQUIRE(cap <= SSF_BN_MAX_MOD_LIMBS);
    SSF_REQUIRE(n->len <= cap);
    SSF_REQUIRE(prngInOut != NULL);

    /* Wire the working values over the caller's storage, cap limbs each. The context's modulus */
    /* is the candidate itself (SSFBNMontInit takes a modulus already in place); it is read     */
    /* only. tmp, the base-2 pretest's temporary, is the exponentiation's pick slot, which     */
    /* the exponentiation overwrites before it reads it.                                       */
    d.limbs = &work[0];
    x.limbs = &work[(size_t)cap];
    mOne.limbs = &work[2u * (size_t)cap];
    mNm1.limbs = &work[3u * (size_t)cap];
    mont.rr.limbs = &work[4u * (size_t)cap];
    store = &work[5u * (size_t)cap];
    tmp.limbs = &store[(size_t)SSF_BN_MODEXP_TBL_N * (size_t)cap];
    mont.mod.limbs = n->limbs;
    d.len = 0u;
    x.len = 0u;
    mOne.len = 0u;
    mNm1.len = 0u;
    tmp.len = 0u;
    mont.mod.len = n->len;
    mont.rr.len = 0u;
    d.cap = cap;
    x.cap = cap;
    mOne.cap = cap;
    mNm1.cap = cap;
    tmp.cap = cap;
    mont.mod.cap = n->cap;
    mont.rr.cap = cap;
    mont.mp = 0u;
    mont.len = 0u;

    /* Small cases: the witness range [2, n-2] is empty for n <= 3, so handle 0..3 directly */
    if (SSFBNCmpUint32(n, 1u) <= 0) return false;
    if (SSFBNCmpUint32(n, 3u) <= 0) return true;
    if (SSFBNIsEven(n)) return false;
    /* From here n >= 5 and odd; the witness range [2, n-2] is non-empty. */

    /* Precompute Montgomery context for n, and Mont(1) and Mont(n - 1) to compare against. */
    SSFBNMontInit(&mont, n);
    SSFBNSetOne(&mOne, n->len);
    SSFBNMontConvertIn(&mOne, &mOne, &mont);

    /* d = n - 1 for now. */
    (void)SSFBNSubUint32(&d, n, 1u);
    SSFBNMontConvertIn(&mNm1, &d, &mont);

    /* Write n-1 = 2^s * d; n-1 is even (n odd, n > 3), so 1 <= s < bitLen(n). s is secret: */
    /* the count and the shift are constant time.                                           */
    s = SSFBNTrailingZerosCT(&d);
    SSFBNShiftRightCT(&d, s);

    /* Run the base-2 pretest first? (SSFBNGenPrime: rejects most composites more cheaply) */
    if (base2)
    {
        /* Yes, x = Mont(2^d): per bit of d, square, double mod n, keep the double if the bit */
        /* is set. Every bit below bitLen(n) runs (d < 2^(bitLen(n) - 1); bitLen(n) public). */
        uint32_t i;

        SSFBNCopy(&x, &mOne);
        for (i = SSFBNBitLen(n) - 1u; i > 0u; i--)
        {
            SSFBNMontSquare(&x, &x, &mont);
            SSFBNModAdd(&tmp, &x, &x, n);
            SSFBNCondCopy(&x, &tmp, (SSFBNLimb_t)SSFBNGetBit(&d, i - 1u));
        }

        /* Did base 2 prove n composite? (a prime always passes; no PRNG draw was made) */
        if (!_SSFBNMRRoundPasses(&x, &mOne, &mNm1, s, &mont))
        {
            /* Yes, reject before the random rounds. */
#if SSF_CONFIG_BN_UNIT_TEST == 1
            _ssfbnB2Rejects++;
#endif
            goto cleanup;
        }
        /* No, continue with the random-base rounds. */
    }

    for (round = 0; round < rounds; round++)
    {
        /* Pick random witness in [2, n-2], drawn into x. */
        {
            uint16_t attempts;

            for (attempts = 0; attempts < 100u; attempts++)
            {
                SSFBNRandom(&x, n->len, prngInOut);

                /* Mask candidate to bitLen(n)-1 bits; clear limbs above topLimb. */
                {
                    uint32_t nBits = SSFBNBitLen(n);
                    uint16_t topLimb = (uint16_t)((nBits - 1u) / SSF_BN_LIMB_BITS);
                    uint16_t topBit = (uint16_t)((nBits - 1u) % SSF_BN_LIMB_BITS);
                    uint16_t k;
                    x.limbs[topLimb] &= (((SSFBNLimb_t)1u << topBit) - 1u);
                    for (k = (uint16_t)(topLimb + 1u); k < n->len; k++)
                    {
                        x.limbs[k] = 0u;
                    }
                }

                /* Add 3: the draw is below 2^(bitLen(n) - 1), so the sum fits n's limbs. */
                (void)SSFBNAddUint32(&x, &x, 3u);

                /* Is the draw below n-3, that is, draw + 3 below n? */
                if (SSFBNCmp(&x, n) < 0)
                {
                    /* Yes, accept it. */
                    break;
                }
                /* No, re-draw. */
            }
            /* Was every draw out of range (chance at most 2^-100)? */
            if (attempts >= 100u)
            {
                /* Yes, no witness was tested: report not proven prime */
                goto cleanup;
            }

            /* No, take 1 back: the witness is the draw + 2, in [2, n-2]. */
            (void)SSFBNSubUint32(&x, &x, 1u);
#if SSF_CONFIG_BN_UNIT_TEST == 1
            if (x.limbs[0] < _ssfbnMRWitnessMin) _ssfbnMRWitnessMin = x.limbs[0];
            if (x.limbs[0] > _ssfbnMRWitnessMax) _ssfbnMRWitnessMax = x.limbs[0];
#endif
        }

        /* x = x^d mod n in place (the base is read before the result is written), then into */
        /* Montgomery form for the squarings.                                                 */
        _SSFBNModExpMontCore(&x, &x, &d, &mont, store, cap);
        SSFBNMontConvertIn(&x, &x, &mont);

        /* Did this witness prove n composite? (only the verdict is branched on) */
        if (!_SSFBNMRRoundPasses(&x, &mOne, &mNm1, s, &mont))
        {
            /* Yes, reject; composites are discarded, so exiting early reveals nothing kept. */
            goto cleanup;
        }
        /* No, n is still a probable prime. */
    }

    ok = true;

cleanup:
    /* Wipe every working value derived from the candidate. Not mont.mod: it is the candidate. */
    SSFBNZeroize(&d);
    _SSF_BN_SCRUB_HOOK(d.limbs, (size_t)d.cap * sizeof(SSFBNLimb_t));
    SSFBNZeroize(&x);
    _SSF_BN_SCRUB_HOOK(x.limbs, (size_t)x.cap * sizeof(SSFBNLimb_t));
    SSFBNZeroize(&mOne);
    _SSF_BN_SCRUB_HOOK(mOne.limbs, (size_t)mOne.cap * sizeof(SSFBNLimb_t));
    SSFBNZeroize(&mNm1);
    _SSF_BN_SCRUB_HOOK(mNm1.limbs, (size_t)mNm1.cap * sizeof(SSFBNLimb_t));
    SSFBNZeroize(&mont.rr);
    _SSF_BN_SCRUB_HOOK(mont.rr.limbs, (size_t)mont.rr.cap * sizeof(SSFBNLimb_t));
    SSFBNZeroize(&tmp);
    _SSF_BN_SCRUB_HOOK(tmp.limbs, (size_t)tmp.cap * sizeof(SSFBNLimb_t));
    return ok;
}

/* --------------------------------------------------------------------------------------------- */
/* If n passes all rounds of Miller-Rabin then returns true (n is probably prime), else false.   */
/* --------------------------------------------------------------------------------------------- */
bool SSFBNIsProbablePrime(const SSFBN_t *n, uint16_t rounds, SSFPRNGContext_t *prngInOut)
{
    SSFBNLimb_t work[_SSF_BN_MR_WORK_LIMBS(SSF_BN_MAX_MOD_LIMBS)] = {0u};

    SSF_REQUIRE(n != NULL);
    SSF_REQUIRE(prngInOut != NULL);
    SSF_REQUIRE(rounds >= 1u);

    return _SSFBNMillerRabinCore(n, rounds, prngInOut, false, work, SSF_BN_MAX_MOD_LIMBS);
}

/* --------------------------------------------------------------------------------------------- */
/* Test entry: SSFBNGenPrime's primality test (base-2 pretest, then the random-base rounds).     */
/* --------------------------------------------------------------------------------------------- */
bool _SSFBNIsProbablePrimeB2(const SSFBN_t *n, uint16_t rounds, SSFPRNGContext_t *prngInOut)
{
    SSFBNLimb_t work[_SSF_BN_MR_WORK_LIMBS(SSF_BN_MAX_MOD_LIMBS)] = {0u};

    SSF_REQUIRE(n != NULL);
    SSF_REQUIRE(prngInOut != NULL);

    return _SSFBNMillerRabinCore(n, rounds, prngInOut, true, work, SSF_BN_MAX_MOD_LIMBS);
}

/* --------------------------------------------------------------------------------------------- */
/* Prime search over the caller's zeroed Miller-Rabin work storage for candidates of cap limbs.  */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFBNGenPrimeCore(SSFBN_t *p, uint16_t bitLen, uint16_t rounds,
                               SSFPRNGContext_t *prngInOut, SSFBNLimb_t *work, uint16_t cap)
{
    uint16_t limbs;
    uint16_t topBit;
    uint16_t nextBit;
    uint32_t attempts;

    SSF_REQUIRE(p != NULL);
    SSF_REQUIRE(p->limbs != NULL);
    SSF_REQUIRE(bitLen >= 16u);
    SSF_REQUIRE(bitLen <= (SSF_BN_CONFIG_MAX_BITS / 2u));
    SSF_REQUIRE(bitLen <= ((uint32_t)cap * SSF_BN_LIMB_BITS));
    SSF_REQUIRE(prngInOut != NULL);
    SSF_REQUIRE(work != NULL);

    limbs = (uint16_t)SSF_BN_BITS_TO_LIMBS(bitLen);
    SSF_REQUIRE(limbs <= p->cap);
    topBit = (uint16_t)(bitLen - 1u);
    nextBit = (uint16_t)(bitLen - 2u);

    for (attempts = 0; attempts < 50000u; attempts++)
    {
        /* Draw the candidate straight into p, keep bitLen bits, force the top two and the low */
        SSFBNRandom(p, limbs, prngInOut);

        /* Does bitLen end inside the top limb? */
        if ((bitLen % SSF_BN_LIMB_BITS) != 0u)
        {
            /* Yes, clear the bits above bitLen */
            p->limbs[limbs - 1u] &=
                (SSFBNLimb_t)(((SSFBNLimb_t)1u << (bitLen % SSF_BN_LIMB_BITS)) - 1u);
        }
        p->limbs[topBit / SSF_BN_LIMB_BITS] |= ((SSFBNLimb_t)1u << (topBit % SSF_BN_LIMB_BITS));
        p->limbs[nextBit / SSF_BN_LIMB_BITS] |= ((SSFBNLimb_t)1u << (nextBit % SSF_BN_LIMB_BITS));
        p->limbs[0] |= 1u;

        /* Does an odd prime up to 1613 divide p (p is far larger than any of them)? */
        if (!_SSFBNTrialDivPass(p))
        {
            /* Yes, try the next candidate */
#if SSF_CONFIG_BN_UNIT_TEST == 1
            _ssfbnTrialDivRejects++;
#endif
            continue;
        }

        /* Is the candidate a probable prime (base-2 pretest, then the random-base rounds)? */
        if (_SSFBNMillerRabinCore(p, rounds, prngInOut, true, work, cap))
        {
            /* Yes, accept */
            return true;
        }
        /* No, draw another candidate */
    }

    /* No prime found: wipe the last candidate */
    SSFBNZeroize(p);
    return false;
}

/* --------------------------------------------------------------------------------------------- */
/* If a random bitLen-bit prime is found within the cap then writes p, returns true, else false. */
/* --------------------------------------------------------------------------------------------- */
bool SSFBNGenPrime(SSFBN_t *primeOut, uint16_t bitLen, uint16_t rounds,
                   SSFPRNGContext_t *prngInOut)
{
    SSFBNLimb_t work[_SSF_BN_MR_WORK_LIMBS(SSF_BN_MAX_MOD_LIMBS)] = {0u};

    SSF_REQUIRE(primeOut != NULL);
    SSF_REQUIRE(prngInOut != NULL);
    SSF_REQUIRE(rounds >= 1u);

    return _SSFBNGenPrimeCore(primeOut, bitLen, rounds, prngInOut, work, SSF_BN_MAX_MOD_LIMBS);
}

/* --------------------------------------------------------------------------------------------- */
/* SSFBNGenPrime for a prime of at most SSF_BN_HALF_MOD_LIMBS limbs, on about half the stack.    */
/* Not inlined so LTO keeps its work storage off the caller's frame (RSA key generation's peak). */
/* --------------------------------------------------------------------------------------------- */
SSF_NOINLINE
bool SSFBNGenPrimeHalf(SSFBN_t *primeOut, uint16_t bitLen, uint16_t rounds,
                       SSFPRNGContext_t *prngInOut)
{
    SSFBNLimb_t work[_SSF_BN_MR_WORK_LIMBS(SSF_BN_HALF_MOD_LIMBS)] = {0u};

    SSF_REQUIRE(primeOut != NULL);
    SSF_REQUIRE(prngInOut != NULL);
    SSF_REQUIRE(rounds >= 1u);

    return _SSFBNGenPrimeCore(primeOut, bitLen, rounds, prngInOut, work, SSF_BN_HALF_MOD_LIMBS);
}

