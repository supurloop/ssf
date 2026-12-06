/* --------------------------------------------------------------------------------------------- */
/* Small System Framework                                                                        */
/*                                                                                               */
/* ssfmldsa.c                                                                                  */
/* Provides ML-DSA interface: module-lattice digital signatures (FIPS 204)                     */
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
#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include "ssfport.h"
#include "ssfassert.h"
#include "ssfmldsa.h"
#include "ssfsha3.h"
#include "ssfcrypt.h"

#if ((SSF_MLDSA_CONFIG_ENABLE_44 != 0u) && (SSF_MLDSA_CONFIG_ENABLE_44 != 1u)) || \
    ((SSF_MLDSA_CONFIG_ENABLE_65 != 0u) && (SSF_MLDSA_CONFIG_ENABLE_65 != 1u)) || \
    ((SSF_MLDSA_CONFIG_ENABLE_87 != 0u) && (SSF_MLDSA_CONFIG_ENABLE_87 != 1u))
#error SSF_MLDSA_CONFIG_ENABLE_44, _65 and _87 must each be 0 or 1.
#endif
#if (SSF_MLDSA_CONFIG_ENABLE_SIGN != 0u) && (SSF_MLDSA_CONFIG_ENABLE_SIGN != 1u)
#error SSF_MLDSA_CONFIG_ENABLE_SIGN must be 0 or 1.
#endif

#if SSF_MLDSA_ENABLE
#if SSF_SHA3_CONFIG_ENABLE != 1
#error ssfmldsa requires SSF_SHA3_CONFIG_ENABLE to be 1 when any ML-DSA parameter set is enabled.
#endif

#if SSF_CONFIG_MLDSA_UNIT_TEST == 1
/* Test-only hook fired after a function wipes a secret workspace. */
void (*_SSFMLDSAScrubTestHook)(const void *buf, size_t len) = NULL;
#define _SSF_MLDSA_SCRUB_HOOK(b) \
    do { if (_SSFMLDSAScrubTestHook != NULL) _SSFMLDSAScrubTestHook(&(b), sizeof(b)); } while (0)
#else
#define _SSF_MLDSA_SCRUB_HOOK(b) do { } while (0)
#endif /* SSF_CONFIG_MLDSA_UNIT_TEST */

/* Wipes object b, which held secret data. */
#define _SSF_MLDSA_SCRUB(b) \
    do { SSFCryptSecureZero(&(b), sizeof(b)); _SSF_MLDSA_SCRUB_HOOK(b); } while (0)

/* --------------------------------------------------------------------------------------------- */
/* Local defines                                                                                 */
/* --------------------------------------------------------------------------------------------- */
#define SSF_MLDSA_QI ((int32_t)SSF_MLDSA_Q)    /* q as a signed 32-bit value */
#define SSF_MLDSA_D (13)                       /* Dropped bits of t (FIPS 204 Table 1) */
#define SSF_MLDSA_QINV (58728449u)             /* q^-1 mod 2^32 (FIPS 204 Algorithm 49) */
#define SSF_MLDSA_HALF_Q (4190208)             /* (q - 1) / 2 */
#define SSF_MLDSA_GAMMA2_88 (95232)            /* (q - 1) / 88: ML-DSA-44 */
#define SSF_MLDSA_GAMMA2_32 (261888)           /* (q - 1) / 32: ML-DSA-65 and ML-DSA-87 */

/* Final factors of the inverse NTT, in Montgomery form (multiplied in by _SSFMLDSAMontMul):  */
/* 2^64 / 256 mod q takes the transform of a Montgomery product (which carries 2^-32) to the  */
/* plain result; 2^32 / 256 mod q is the plain inverse, used by the unit test only.           */
#define SSF_MLDSA_INVNTT_PRODUCT (41978)
#define SSF_MLDSA_INVNTT_PLAIN (16382)

#define SSF_MLDSA_RHO_SIZE (32u)               /* Public seed rho */
#define SSF_MLDSA_CRH_SIZE (64u)               /* rho', rho'', tr, mu */
#define SSF_MLDSA_REJNTT_CHUNK (48u)           /* XOF bytes per squeeze: 16 candidates */
#define SSF_MLDSA_REJBOUNDED_CHUNK (16u)       /* XOF bytes per squeeze: 32 candidates */
#define SSF_MLDSA_MASK_GROUP (16u)             /* Coefficients per ExpandMask squeeze */

/* The masks below take the sign of a value with an arithmetic right shift, which C leaves */
/* to the implementation for negative values; refuse to build where it is not arithmetic.  */
typedef char _SSFMLDSAShiftCheck32[(((int32_t)-8) >> 1) == -4 ? 1 : -1];
typedef char _SSFMLDSAShiftCheck64[((-((int64_t)1 << 40)) >> 32) == -256 ? 1 : -1];

/* --------------------------------------------------------------------------------------------- */
/* Local variables                                                                               */
/* --------------------------------------------------------------------------------------------- */
/* zeta^BitRev8(i) * 2^32 mod q for i = 0..255, zeta = 1753 (FIPS 204 section 7.5, Appendix B, */
/* scaled to Montgomery form); entry 0 is not used.                                             */
static const int32_t _SSFMLDSAZeta[SSF_MLDSA_N] =
{
    4193792, 25847, 5771523, 7861508, 237124, 7602457, 7504169, 466468,
    1826347, 2353451, 8021166, 6288512, 3119733, 5495562, 3111497, 2680103,
    2725464, 1024112, 7300517, 3585928, 7830929, 7260833, 2619752, 6271868,
    6262231, 4520680, 6980856, 5102745, 1757237, 8360995, 4010497, 280005,
    2706023, 95776, 3077325, 3530437, 6718724, 4788269, 5842901, 3915439,
    4519302, 5336701, 3574422, 5512770, 3539968, 8079950, 2348700, 7841118,
    6681150, 6736599, 3505694, 4558682, 3507263, 6239768, 6779997, 3699596,
    811944, 531354, 954230, 3881043, 3900724, 5823537, 2071892, 5582638,
    4450022, 6851714, 4702672, 5339162, 6927966, 3475950, 2176455, 6795196,
    7122806, 1939314, 4296819, 7380215, 5190273, 5223087, 4747489, 126922,
    3412210, 7396998, 2147896, 2715295, 5412772, 4686924, 7969390, 5903370,
    7709315, 7151892, 8357436, 7072248, 7998430, 1349076, 1852771, 6949987,
    5037034, 264944, 508951, 3097992, 44288, 7280319, 904516, 3958618,
    4656075, 8371839, 1653064, 5130689, 2389356, 8169440, 759969, 7063561,
    189548, 4827145, 3159746, 6529015, 5971092, 8202977, 1315589, 1341330,
    1285669, 6795489, 7567685, 6940675, 5361315, 4499357, 4751448, 3839961,
    2091667, 3407706, 2316500, 3817976, 5037939, 2244091, 5933984, 4817955,
    266997, 2434439, 7144689, 3513181, 4860065, 4621053, 7183191, 5187039,
    900702, 1859098, 909542, 819034, 495491, 6767243, 8337157, 7857917,
    7725090, 5257975, 2031748, 3207046, 4823422, 7855319, 7611795, 4784579,
    342297, 286988, 5942594, 4108315, 3437287, 5038140, 1735879, 203044,
    2842341, 2691481, 5790267, 1265009, 4055324, 1247620, 2486353, 1595974,
    4613401, 1250494, 2635921, 4832145, 5386378, 1869119, 1903435, 7329447,
    7047359, 1237275, 5062207, 6950192, 7929317, 1312455, 3306115, 6417775,
    7100756, 1917081, 5834105, 7005614, 1500165, 777191, 2235880, 3406031,
    7838005, 5548557, 6709241, 6533464, 5796124, 4656147, 594136, 4603424,
    6366809, 2432395, 2454455, 8215696, 1957272, 3369112, 185531, 7173032,
    5196991, 162844, 1616392, 3014001, 810149, 1652634, 4686184, 6581310,
    5341501, 3523897, 3866901, 269760, 2213111, 7404533, 1717735, 472078,
    7953734, 1723600, 6577327, 1910376, 6712985, 7276084, 8119771, 4546524,
    5441381, 6144432, 7959518, 6094090, 183443, 7403526, 1612842, 4834730,
    7826001, 3919660, 8332111, 7018208, 3937738, 1400424, 7534263, 1976782
};

/* --------------------------------------------------------------------------------------------- */
/* Local functions                                                                               */
/* --------------------------------------------------------------------------------------------- */

/* --------------------------------------------------------------------------------------------- */
/* Returns r = a 2^-32 mod q with |r| < q, for |a| < 2^31 q (FIPS 204 Algorithm 49).             */
/* --------------------------------------------------------------------------------------------- */
static int32_t _SSFMLDSAMontReduce(int64_t a)
{
    /* t = a q^-1 mod+- 2^32, so a - t q is a multiple of 2^32 */
    int32_t t = (int32_t)((uint32_t)(uint64_t)a * SSF_MLDSA_QINV);

    return (int32_t)((a - SSF_CT_SMUL32(t, SSF_MLDSA_QI)) >> 32);
}

/* --------------------------------------------------------------------------------------------- */
/* Returns a b 2^-32 mod q with magnitude below q, for |a| |b| < 2^31 q.                         */
/* --------------------------------------------------------------------------------------------- */
static int32_t _SSFMLDSAMontMul(int32_t a, int32_t b)
{
    return _SSFMLDSAMontReduce(SSF_CT_SMUL32(a, b));
}

/* --------------------------------------------------------------------------------------------- */
/* Returns a value congruent to a mod q in [-2096896, 10477312], for any a.                      */
/* --------------------------------------------------------------------------------------------- */
static int32_t _SSFMLDSAReduce32(int32_t a)
{
    /* a = hi 2^23 + lo with 0 <= lo < 2^23 and -256 <= hi <= 255; 2^23 = 2^13 - 1 (mod q) */
    int32_t hi = a >> 23;
    int32_t lo = a & 0x7FFFFF;

    return lo + (hi * 8191);
}

/* --------------------------------------------------------------------------------------------- */
/* Returns a mod q in [0, q), for any a.                                                         */
/* --------------------------------------------------------------------------------------------- */
static int32_t _SSFMLDSAFreeze(int32_t a)
{
    int32_t r = _SSFMLDSAReduce32(a);

    /* r is in (-q, 2q): add q where negative, then take q off where not below q */
    r += SSF_MLDSA_QI & (r >> 31);
    r -= SSF_MLDSA_QI & ~((r - SSF_MLDSA_QI) >> 31);
    return r;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns r mod+- q, in [-(q - 1) / 2, (q - 1) / 2], for r in [0, q).                           */
/* --------------------------------------------------------------------------------------------- */
static int32_t _SSFMLDSACentre(int32_t r)
{
    return r - (SSF_MLDSA_QI & ((SSF_MLDSA_HALF_Q - r) >> 31));
}

/* --------------------------------------------------------------------------------------------- */
/* In-place NTT (FIPS 204 Algorithm 41). Inputs below q in magnitude; outputs below 9 q: each of */
/* the eight layers adds a Montgomery product, itself below q in magnitude, to a coefficient.    */
/* --------------------------------------------------------------------------------------------- */
static void _SSFMLDSANTT(int32_t w[SSF_MLDSA_N])
{
    uint32_t m = 0;
    uint32_t len;
    uint32_t start;
    uint32_t j;

    for (len = SSF_MLDSA_N / 2u; len >= 1u; len >>= 1)
    {
        for (start = 0; start < SSF_MLDSA_N; start += 2u * len)
        {
            int32_t z;

            m++;
            z = _SSFMLDSAZeta[m];
            for (j = start; j < start + len; j++)
            {
                int32_t t = _SSFMLDSAMontMul(z, w[j + len]);
                w[j + len] = w[j] - t;
                w[j] = w[j] + t;
            }
        }
    }
}

/* --------------------------------------------------------------------------------------------- */
/* In-place inverse NTT (FIPS 204 Algorithm 42) with final factor f in Montgomery form. Inputs   */
/* below q in magnitude: a sum doubles at most once per layer, so it stays below 256 q < 2^31,   */
/* and each product is below q. Outputs below q in magnitude.                                    */
/* --------------------------------------------------------------------------------------------- */
static void _SSFMLDSAInvNTT(int32_t w[SSF_MLDSA_N], int32_t f)
{
    uint32_t m = SSF_MLDSA_N;
    uint32_t len;
    uint32_t start;
    uint32_t j;

    for (len = 1u; len < SSF_MLDSA_N; len <<= 1)
    {
        for (start = 0; start < SSF_MLDSA_N; start += 2u * len)
        {
            int32_t z;

            m--;
            z = -_SSFMLDSAZeta[m];
            for (j = start; j < start + len; j++)
            {
                int32_t t = w[j];
                w[j] = t + w[j + len];
                w[j + len] = _SSFMLDSAMontMul(z, t - w[j + len]);
            }
        }
    }
    for (j = 0; j < SSF_MLDSA_N; j++) w[j] = _SSFMLDSAMontMul(f, w[j]);
}

/* --------------------------------------------------------------------------------------------- */
/* acc += a o b 2^-32, coefficient by coefficient; each term is below q in magnitude and the     */
/* caller keeps the sum in range.                                                                */
/* --------------------------------------------------------------------------------------------- */
static void _SSFMLDSAMulAcc(int32_t acc[SSF_MLDSA_N], const int32_t a[SSF_MLDSA_N],
                            const int32_t b[SSF_MLDSA_N])
{
    uint32_t n;

    for (n = 0; n < SSF_MLDSA_N; n++) acc[n] += _SSFMLDSAMontMul(a[n], b[n]);
}

/* --------------------------------------------------------------------------------------------- */
/* Power2Round (FIPS 204 Algorithm 35) for r in [0, q): returns r1, sets *r0 in (-2^12, 2^12].   */
/* --------------------------------------------------------------------------------------------- */
static int32_t _SSFMLDSAPower2Round(int32_t r, int32_t *r0)
{
    int32_t r1 = (r + (1 << (SSF_MLDSA_D - 1)) - 1) >> SSF_MLDSA_D;

    *r0 = r - (r1 << SSF_MLDSA_D);
    return r1;
}

/* --------------------------------------------------------------------------------------------- */
/* Decompose (FIPS 204 Algorithm 36) for r in [0, q): returns r1, sets *r0. No division and no   */
/* branch on r: 2 gamma2 is 186 * 2^10 or 1023 * 2^9, and the quotient by 186 or 1023 of a value */
/* below 2^13 or 2^14 is a multiply and a shift (exact for every r in [0, q); the unit test      */
/* compares all of them with the algorithm as written).                                          */
/* --------------------------------------------------------------------------------------------- */
static int32_t _SSFMLDSADecompose(int32_t r, int32_t gamma2, int32_t *r0Out)
{
    int32_t alpha = gamma2 << 1;
    int32_t r1;
    int32_t r0;
    int32_t m;
    int32_t d;

    /* r1 = floor(r / alpha); gamma2 is a public parameter */
    if (gamma2 == SSF_MLDSA_GAMMA2_88)
    {
        r1 = (int32_t)((((uint32_t)r >> 10) * 2819u) >> 19);
    }
    else
    {
        r1 = (int32_t)((((uint32_t)r >> 9) * 16401u) >> 24);
    }
    r0 = r - (r1 * alpha);

    /* r0 = r mod+- alpha: above gamma2, move alpha from r0 into r1 */
    m = (gamma2 - r0) >> 31;
    r0 -= alpha & m;
    r1 -= m;

    /* r - r0 = q - 1 is the wrap-around case: r1 = 0 and r0 one lower */
    d = (r - r0) ^ (SSF_MLDSA_QI - 1);
    m = ~((d | -d) >> 31);
    r1 &= ~m;
    r0 += m;

    *r0Out = r0;
    return r1;
}

/* --------------------------------------------------------------------------------------------- */
/* HighBits (FIPS 204 Algorithm 37) for r in [0, q).                                             */
/* --------------------------------------------------------------------------------------------- */
static int32_t _SSFMLDSAHighBits(int32_t r, int32_t gamma2)
{
    int32_t r0;

    return _SSFMLDSADecompose(r, gamma2, &r0);
}

/* --------------------------------------------------------------------------------------------- */
/* LowBits (FIPS 204 Algorithm 38) for r in [0, q).                                              */
/* --------------------------------------------------------------------------------------------- */
static int32_t _SSFMLDSALowBits(int32_t r, int32_t gamma2)
{
    int32_t r0;

    (void)_SSFMLDSADecompose(r, gamma2, &r0);
    return r0;
}

/* --------------------------------------------------------------------------------------------- */
/* MakeHint (FIPS 204 Algorithm 39) for z and r in [0, q): 1 if adding z changes r's high bits.  */
/* --------------------------------------------------------------------------------------------- */
static uint32_t _SSFMLDSAMakeHint(int32_t z, int32_t r, int32_t gamma2)
{
    int32_t v = r + z;
    int32_t d;

    v -= SSF_MLDSA_QI & ~((v - SSF_MLDSA_QI) >> 31);
    d = _SSFMLDSAHighBits(r, gamma2) ^ _SSFMLDSAHighBits(v, gamma2);
    return ((uint32_t)(d | -d)) >> 31;
}

/* --------------------------------------------------------------------------------------------- */
/* UseHint (FIPS 204 Algorithm 40) for h in {0, 1} and r in [0, q).                              */
/* --------------------------------------------------------------------------------------------- */
static int32_t _SSFMLDSAUseHint(uint32_t h, int32_t r, int32_t gamma2)
{
    int32_t m = (gamma2 == SSF_MLDSA_GAMMA2_88) ? 44 : 16;   /* (q - 1) / (2 gamma2) */
    int32_t r0;
    int32_t r1 = _SSFMLDSADecompose(r, gamma2, &r0);
    int32_t step = (((-r0) >> 31) & 2) - 1;                   /* +1 if r0 > 0, else -1 */

    /* r1 + step mod m where h is 1 */
    r1 += step & -(int32_t)(h & 1u);
    r1 += m & (r1 >> 31);
    r1 -= m & ~((r1 - m) >> 31);
    return r1;
}

/* --------------------------------------------------------------------------------------------- */
/* Packs n coefficients, least significant bit first (FIPS 204 Algorithms 16 and 17): each field */
/* is bits wide (at most 20) and holds b - w where fromB, else w. n bits is a multiple of 8.     */
/* --------------------------------------------------------------------------------------------- */
static void _SSFMLDSAPack(uint8_t *out, const int32_t *w, uint32_t n, uint8_t bits, int32_t b,
                          bool fromB)
{
    uint32_t acc = 0;
    uint32_t have = 0;
    uint32_t i;

    for (i = 0; i < n; i++)
    {
        uint32_t v = (uint32_t)(fromB ? (b - w[i]) : w[i]);

        /* Fewer than 8 bits are waiting, so 20 more fit */
        acc |= v << have;
        have += bits;
        while (have >= 8u)
        {
            *out = (uint8_t)acc;
            out++;
            acc >>= 8;
            have -= 8u;
        }
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Unpacks n coefficients (FIPS 204 Algorithms 18 and 19): w = b - field where fromB, else the   */
/* field. Returns 0 if every field is at most maxField, else non-zero; the test of the fields    */
/* does not branch on them.                                                                      */
/* --------------------------------------------------------------------------------------------- */
static uint32_t _SSFMLDSAUnpack(int32_t *w, const uint8_t *in, uint32_t n, uint8_t bits,
                                int32_t b, bool fromB, uint32_t maxField)
{
    const uint32_t mask = ((uint32_t)1u << bits) - 1u;
    uint32_t acc = 0;
    uint32_t have = 0;
    uint32_t bad = 0;
    uint32_t i;

    for (i = 0; i < n; i++)
    {
        uint32_t v;

        /* Fewer than 20 bits are waiting, so 8 more fit */
        while (have < bits)
        {
            acc |= (uint32_t)(*in) << have;
            in++;
            have += 8u;
        }
        v = acc & mask;
        acc >>= bits;
        have -= bits;
        bad |= maxField - v;                   /* Top bit set where v > maxField */
        w[i] = fromB ? (b - (int32_t)v) : (int32_t)v;
    }
    return bad >> 31;
}

/* --------------------------------------------------------------------------------------------- */
/* RejNTTPoly (FIPS 204 Algorithm 30) for matrix entry A[r][s], seed rho || s || r (Algorithm    */
/* 32), consumed as it is sampled so that A is never stored: with b NULL, acc[n] = a[n]; else    */
/* acc[n] += a[n] b[n] 2^-32. rho and A are public.                                              */
/* --------------------------------------------------------------------------------------------- */
static void _SSFMLDSARejNTTMulAcc(int32_t acc[SSF_MLDSA_N], const uint8_t rho[SSF_MLDSA_RHO_SIZE],
                                  uint8_t s, uint8_t r, const int32_t *b)
{
    SSFSHA3Context_t xof;
    uint8_t buf[SSF_MLDSA_REJNTT_CHUNK];
    uint8_t idx[2];
    uint32_t n = 0;
    uint32_t i;

    idx[0] = s;
    idx[1] = r;
    SSFSHAKE128Begin(&xof);
    SSFSHAKEAbsorb(&xof, rho, SSF_MLDSA_RHO_SIZE);
    SSFSHAKEAbsorb(&xof, idx, sizeof(idx));
    while (n < SSF_MLDSA_N)
    {
        SSFSHAKESqueeze(&xof, buf, sizeof(buf));
        for (i = 0; (i < sizeof(buf)) && (n < SSF_MLDSA_N); i += 3u)
        {
            /* CoeffFromThreeBytes (Algorithm 14): 23 bits, accepted below q */
            int32_t a = (int32_t)(((uint32_t)(buf[i + 2u] & 0x7Fu) << 16) |
                                  ((uint32_t)buf[i + 1u] << 8) | (uint32_t)buf[i]);

            if (a < SSF_MLDSA_QI)
            {
                if (b == NULL) acc[n] = a;
                else acc[n] += _SSFMLDSAMontMul(a, b[n]);
                n++;
            }
        }
    }
    SSFSHAKEDeInit(&xof);
}

/* --------------------------------------------------------------------------------------------- */
/* RejBoundedPoly (FIPS 204 Algorithm 31) with seed rho || IntegerToBytes(index, 2): a secret    */
/* polynomial with coefficients in [-eta, eta], eta 2 or 4.                                      */
/* --------------------------------------------------------------------------------------------- */
static void _SSFMLDSARejBoundedPoly(int32_t a[SSF_MLDSA_N], const uint8_t rho[SSF_MLDSA_CRH_SIZE],
                                    uint16_t index, uint8_t eta)
{
    SSFSHA3Context_t xof;
    uint8_t buf[SSF_MLDSA_REJBOUNDED_CHUNK];
    uint8_t idx[2];
    uint32_t n = 0;
    uint32_t i;

    idx[0] = (uint8_t)(index & 0xFFu);
    idx[1] = (uint8_t)(index >> 8);
    SSFSHAKE256Begin(&xof);
    SSFSHAKEAbsorb(&xof, rho, SSF_MLDSA_CRH_SIZE);
    SSFSHAKEAbsorb(&xof, idx, sizeof(idx));
    while (n < SSF_MLDSA_N)
    {
        SSFSHAKESqueeze(&xof, buf, sizeof(buf));

        /* Two half bytes per byte, low half first */
        for (i = 0; (i < (2u * sizeof(buf))) && (n < SSF_MLDSA_N); i++)
        {
            uint32_t h = ((uint32_t)buf[i >> 1] >> ((i & 1u) << 2)) & 0x0Fu;

            /* CoeffFromHalfByte (Algorithm 15) */
            if (eta == 2u)
            {
                if (h < 15u)
                {
                    /* h mod 5 without a division: (h 13) >> 6 is floor(h / 5) for h < 15 */
                    a[n] = 2 - (int32_t)(h - (5u * ((h * 13u) >> 6)));
                    n++;
                }
            }
            else if (h < 9u)
            {
                a[n] = 4 - (int32_t)h;
                n++;
            }
        }
    }
    SSFSHAKEDeInit(&xof);
    _SSF_MLDSA_SCRUB(buf);
}

/* --------------------------------------------------------------------------------------------- */
/* One polynomial of ExpandMask (FIPS 204 Algorithm 34): seed rho || IntegerToBytes(index, 2),   */
/* index = mu + r; secret coefficients in (-gamma1, gamma1], gamma1 = 2^gamma1Bits (17 or 19).   */
/* --------------------------------------------------------------------------------------------- */
static void _SSFMLDSAExpandMask(int32_t y[SSF_MLDSA_N], const uint8_t rho[SSF_MLDSA_CRH_SIZE],
                                uint16_t index, uint8_t gamma1Bits)
{
    const uint8_t bits = (uint8_t)(gamma1Bits + 1u);
    const size_t groupLen = (SSF_MLDSA_MASK_GROUP * (size_t)bits) / 8u;
    SSFSHA3Context_t xof;
    uint8_t buf[(SSF_MLDSA_MASK_GROUP * 20u) / 8u];
    uint8_t idx[2];
    uint32_t n;

    idx[0] = (uint8_t)(index & 0xFFu);
    idx[1] = (uint8_t)(index >> 8);
    SSFSHAKE256Begin(&xof);
    SSFSHAKEAbsorb(&xof, rho, SSF_MLDSA_CRH_SIZE);
    SSFSHAKEAbsorb(&xof, idx, sizeof(idx));
    for (n = 0; n < SSF_MLDSA_N; n += SSF_MLDSA_MASK_GROUP)
    {
        /* BitUnpack(v, gamma1 - 1, gamma1), a whole number of bytes at a time */
        SSFSHAKESqueeze(&xof, buf, groupLen);
        (void)_SSFMLDSAUnpack(&y[n], buf, SSF_MLDSA_MASK_GROUP, bits,
                              (int32_t)1 << gamma1Bits, true, ((uint32_t)1u << bits) - 1u);
    }
    SSFSHAKEDeInit(&xof);
    _SSF_MLDSA_SCRUB(buf);
}

/* --------------------------------------------------------------------------------------------- */
/* SampleInBall (FIPS 204 Algorithm 29): the challenge polynomial with tau coefficients of +-1   */
/* and the rest 0, from the commitment hash c~.                                                  */
/* --------------------------------------------------------------------------------------------- */
static void _SSFMLDSASampleInBall(int32_t c[SSF_MLDSA_N], const uint8_t *cTilde,
                                  size_t cTildeLen, uint8_t tau)
{
    SSFSHA3Context_t xof;
    uint8_t signs[8];
    uint8_t j;
    uint32_t i;

    memset(c, 0, SSF_MLDSA_N * sizeof(int32_t));
    SSFSHAKE256Begin(&xof);
    SSFSHAKEAbsorb(&xof, cTilde, cTildeLen);
    SSFSHAKESqueeze(&xof, signs, sizeof(signs));
    for (i = SSF_MLDSA_N - tau; i < SSF_MLDSA_N; i++)
    {
        uint32_t bit = i + tau - SSF_MLDSA_N;

        /* j uniform in [0, i] by rejection */
        do
        {
            SSFSHAKESqueeze(&xof, &j, 1u);
        } while (j > i);
        c[i] = c[j];
        c[j] = 1 - (2 * (int32_t)((signs[bit >> 3] >> (bit & 7u)) & 1u));
    }
    SSFSHAKEDeInit(&xof);
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if y, omega + k bytes, is a hint encoding that HintBitUnpack accepts (FIPS 204   */
/* Algorithm 21): counts non-decreasing and at most omega, indices strictly increasing inside a  */
/* polynomial, unused index bytes zero. Row i's indices are then the bytes of y from position    */
/* y[omega + i - 1] (0 for row 0) up to, not including, position y[omega + i]. The signature is  */
/* public.                                                                                       */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFMLDSAHintCheck(const uint8_t *y, uint8_t omega, uint8_t k)
{
    uint32_t index = 0;
    uint32_t i;

    for (i = 0; i < k; i++)
    {
        uint32_t end = y[(uint32_t)omega + i];
        uint32_t first = index;

        if ((end < index) || (end > omega)) return false;
        for (; index < end; index++)
        {
            if ((index > first) && (y[index - 1u] >= y[index])) return false;
        }
    }
    for (; index < omega; index++)
    {
        if (y[index] != 0u) return false;
    }
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Unit test seams                                                                               */
/* --------------------------------------------------------------------------------------------- */
#if SSF_CONFIG_MLDSA_UNIT_TEST == 1
int32_t _SSFMLDSAUTMontReduce(int64_t a) { return _SSFMLDSAMontReduce(a); }
int32_t _SSFMLDSAUTReduce32(int32_t a) { return _SSFMLDSAReduce32(a); }
int32_t _SSFMLDSAUTFreeze(int32_t a) { return _SSFMLDSAFreeze(a); }
int32_t _SSFMLDSAUTCentre(int32_t r) { return _SSFMLDSACentre(r); }
const int32_t *_SSFMLDSAUTGetZetas(void) { return _SSFMLDSAZeta; }
void _SSFMLDSAUTNTT(int32_t w[SSF_MLDSA_N]) { _SSFMLDSANTT(w); }
void _SSFMLDSAUTInvNTT(int32_t w[SSF_MLDSA_N]) { _SSFMLDSAInvNTT(w, SSF_MLDSA_INVNTT_PRODUCT); }
void _SSFMLDSAUTInvNTTPlain(int32_t w[SSF_MLDSA_N])
{
    _SSFMLDSAInvNTT(w, SSF_MLDSA_INVNTT_PLAIN);
}
void _SSFMLDSAUTMulAcc(int32_t acc[SSF_MLDSA_N], const int32_t a[SSF_MLDSA_N],
                       const int32_t b[SSF_MLDSA_N])
{
    _SSFMLDSAMulAcc(acc, a, b);
}
int32_t _SSFMLDSAUTPower2Round(int32_t r, int32_t *r0) { return _SSFMLDSAPower2Round(r, r0); }
int32_t _SSFMLDSAUTDecompose(int32_t r, int32_t gamma2, int32_t *r0)
{
    return _SSFMLDSADecompose(r, gamma2, r0);
}
int32_t _SSFMLDSAUTHighBits(int32_t r, int32_t gamma2) { return _SSFMLDSAHighBits(r, gamma2); }
int32_t _SSFMLDSAUTLowBits(int32_t r, int32_t gamma2) { return _SSFMLDSALowBits(r, gamma2); }
uint32_t _SSFMLDSAUTMakeHint(int32_t z, int32_t r, int32_t gamma2)
{
    return _SSFMLDSAMakeHint(z, r, gamma2);
}
int32_t _SSFMLDSAUTUseHint(uint32_t h, int32_t r, int32_t gamma2)
{
    return _SSFMLDSAUseHint(h, r, gamma2);
}
void _SSFMLDSAUTRejNTTPoly(int32_t a[SSF_MLDSA_N], const uint8_t rho[32], uint8_t s, uint8_t r)
{
    _SSFMLDSARejNTTMulAcc(a, rho, s, r, NULL);
}
void _SSFMLDSAUTRejNTTMulAcc(int32_t acc[SSF_MLDSA_N], const uint8_t rho[32], uint8_t s,
                             uint8_t r, const int32_t b[SSF_MLDSA_N])
{
    _SSFMLDSARejNTTMulAcc(acc, rho, s, r, b);
}
void _SSFMLDSAUTRejBoundedPoly(int32_t a[SSF_MLDSA_N], const uint8_t rho[64], uint16_t index,
                               uint8_t eta)
{
    _SSFMLDSARejBoundedPoly(a, rho, index, eta);
}
void _SSFMLDSAUTExpandMask(int32_t y[SSF_MLDSA_N], const uint8_t rho[64], uint16_t index,
                           uint8_t gamma1Bits)
{
    _SSFMLDSAExpandMask(y, rho, index, gamma1Bits);
}
void _SSFMLDSAUTSampleInBall(int32_t c[SSF_MLDSA_N], const uint8_t *cTilde, size_t cTildeLen,
                             uint8_t tau)
{
    _SSFMLDSASampleInBall(c, cTilde, cTildeLen, tau);
}
void _SSFMLDSAUTPack(uint8_t *out, const int32_t *w, uint32_t n, uint8_t bits, int32_t b,
                     bool fromB)
{
    _SSFMLDSAPack(out, w, n, bits, b, fromB);
}
uint32_t _SSFMLDSAUTUnpack(int32_t *w, const uint8_t *in, uint32_t n, uint8_t bits, int32_t b,
                           bool fromB, uint32_t maxField)
{
    return _SSFMLDSAUnpack(w, in, n, bits, b, fromB, maxField);
}
bool _SSFMLDSAUTHintCheck(const uint8_t *y, uint8_t omega, uint8_t k)
{
    return _SSFMLDSAHintCheck(y, omega, k);
}
#endif /* SSF_CONFIG_MLDSA_UNIT_TEST */
#endif /* SSF_MLDSA_ENABLE */
