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
void (*_ssfmldsaScrubTestHook)(const void *buf, size_t len) = NULL;
#define _SSF_MLDSA_SCRUB_HOOK(b) \
    do { if (_ssfmldsaScrubTestHook != NULL) _ssfmldsaScrubTestHook(&(b), sizeof(b)); } while (0)

/* Test-only: true makes the module's entropy requests fail. */
bool _ssfmldsaUTEntropyFail = false;

#if SSF_MLDSA_CONFIG_ENABLE_SIGN == 1
/* Test-only: the signing loop's attempt limit, the last signature's attempts, and the */
/* attempts each test rejected.                                                         */
uint32_t _ssfmldsaUTAttemptLimit = 814u;
uint32_t _ssfmldsaUTAttempts = 0;
uint32_t _ssfmldsaUTRejects[4] = { 0u, 0u, 0u, 0u };
#define _SSF_MLDSA_ATTEMPT_LIMIT (_ssfmldsaUTAttemptLimit)
#define _SSF_MLDSA_UT_ATTEMPTS(n) do { _ssfmldsaUTAttempts = (n); } while (0)
#define _SSF_MLDSA_UT_REJECT(t) do { _ssfmldsaUTRejects[t]++; } while (0)
#endif
#else
#define _SSF_MLDSA_SCRUB_HOOK(b) do { } while (0)
#define _SSF_MLDSA_ATTEMPT_LIMIT (SSF_MLDSA_SIGN_ATTEMPT_LIMIT)
#define _SSF_MLDSA_UT_ATTEMPTS(n) do { } while (0)
#define _SSF_MLDSA_UT_REJECT(t) do { } while (0)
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
#define SSF_MLDSA_T1_BITS (10u)                /* bitlen(q - 1) - d */
#define SSF_MLDSA_T1_BYTES (320u)              /* One packed polynomial of t1 */
#define SSF_MLDSA_W1_MAX_BYTES (192u)          /* One packed polynomial of w1, 6 bits each */
#define SSF_MLDSA_T0_BITS (13u)                /* d */
#define SSF_MLDSA_T0_BYTES (416u)              /* One packed polynomial of t0 */
#define SSF_MLDSA_SK_K_OFFSET (32u)            /* Secret key: rho, then K */
#define SSF_MLDSA_SK_TR_OFFSET (64u)           /* then tr */
#define SSF_MLDSA_SK_S1_OFFSET (128u)          /* then s1, s2 and t0 */
#define SSF_MLDSA_RND_SIZE (32u)               /* Per-signature randomness rnd */
#define SSF_MLDSA_SIGN_ATTEMPT_LIMIT (814u)    /* FIPS 204 Appendix C, Table 3 */
#define SSF_MLDSA_CONTEXT_MAGIC (0x4D4C4453ul) /* "MLDS" */
#define SSF_MLDSA_ROLE_VERIFY (1u)
#define SSF_MLDSA_ROLE_SIGN (2u)

/* Most rows of A over the enabled sets: sizes the signing workspace */
#if SSF_MLDSA_CONFIG_ENABLE_87 == 1
#define SSF_MLDSA_KMAX (8u)
#elif SSF_MLDSA_CONFIG_ENABLE_65 == 1
#define SSF_MLDSA_KMAX (6u)
#else
#define SSF_MLDSA_KMAX (4u)
#endif

/* Functions only key generation and signing use are also built for the unit test's seams */
#define SSF_MLDSA_SIGN_PARTS ((SSF_MLDSA_CONFIG_ENABLE_SIGN == 1) || \
                              (SSF_CONFIG_MLDSA_UNIT_TEST == 1))

/* The masks below take the sign of a value with an arithmetic right shift, which C leaves */
/* to the implementation for negative values; refuse to build where it is not arithmetic.  */
typedef char _SSFMLDSAShiftCheck32[(((int32_t)-8) >> 1) == -4 ? 1 : -1];
typedef char _SSFMLDSAShiftCheck64[((-((int64_t)1 << 40)) >> 32) == -256 ? 1 : -1];
/* The Montgomery reduction converts a uint32_t above INT32_MAX to int32_t, which C also   */
/* leaves to the implementation; refuse to build where it does not wrap.                   */
typedef char _SSFMLDSAConvCheck32[((int32_t)0xFFFFFFFFu) == -1 ? 1 : -1];

/* --------------------------------------------------------------------------------------------- */
/* Local types                                                                                   */
/* --------------------------------------------------------------------------------------------- */
/* Parameter set values (FIPS 204 section 4, Tables 1 and 2) */
typedef struct
{
    uint8_t k;            /* Rows of A */
    uint8_t l;            /* Columns of A */
    uint8_t eta;          /* Private key range */
    uint8_t tau;          /* Non-zero coefficients of the challenge c */
    uint8_t beta;         /* tau eta */
    uint8_t gamma1Bits;   /* gamma1 = 2^gamma1Bits */
    uint8_t omega;        /* Most hints in a signature */
    uint8_t cTildeLen;    /* lambda / 4: bytes of the commitment hash c~ */
    int32_t gamma2;       /* Low-order rounding range */
    uint16_t pkSize;
    uint16_t skSize;
    uint16_t sigSize;
} _SSFMLDSAParams_t;

/* --------------------------------------------------------------------------------------------- */
/* Local variables                                                                               */
/* --------------------------------------------------------------------------------------------- */
static const _SSFMLDSAParams_t _SSFMLDSAParams[SSF_MLDSA_PARAM_MAX] =
{
    { 4u, 4u, 2u, 39u, 78u, 17u, 80u, 32u, SSF_MLDSA_GAMMA2_88,
      SSF_MLDSA_44_PK_SIZE, SSF_MLDSA_44_SK_SIZE, SSF_MLDSA_44_SIG_SIZE },   /* ML-DSA-44 */
    { 6u, 5u, 4u, 49u, 196u, 19u, 55u, 48u, SSF_MLDSA_GAMMA2_32,
      SSF_MLDSA_65_PK_SIZE, SSF_MLDSA_65_SK_SIZE, SSF_MLDSA_65_SIG_SIZE },   /* ML-DSA-65 */
    { 8u, 7u, 2u, 60u, 120u, 19u, 75u, 64u, SSF_MLDSA_GAMMA2_32,
      SSF_MLDSA_87_PK_SIZE, SSF_MLDSA_87_SK_SIZE, SSF_MLDSA_87_SIG_SIZE },   /* ML-DSA-87 */
};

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
/* Returns all ones if x is negative, else 0. x and the mask are hidden from the optimizer:      */
/* otherwise clang for Cortex-M0/M0+/M23 folds (c - r) >> 31 into a compare and a branch on r.   */
/* --------------------------------------------------------------------------------------------- */
static int32_t _SSFMLDSASignMask(int32_t x)
{
    int32_t m;

    SSF_CT_VALUE_BARRIER(x);
    m = x >> 31;
    SSF_CT_VALUE_BARRIER(m);
    return m;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns a mod q in [0, q), for any a.                                                         */
/* --------------------------------------------------------------------------------------------- */
static int32_t _SSFMLDSAFreeze(int32_t a)
{
    int32_t r = _SSFMLDSAReduce32(a);

    /* r is in (-q, 2q): add q where negative, then take q off where not below q */
    r += SSF_MLDSA_QI & _SSFMLDSASignMask(r);
    r -= SSF_MLDSA_QI & ~_SSFMLDSASignMask(r - SSF_MLDSA_QI);
    return r;
}

#if SSF_MLDSA_SIGN_PARTS
/* --------------------------------------------------------------------------------------------- */
/* Returns r mod+- q, in [-(q - 1) / 2, (q - 1) / 2], for r in [0, q).                           */
/* --------------------------------------------------------------------------------------------- */
static int32_t _SSFMLDSACentre(int32_t r)
{
    return r - (SSF_MLDSA_QI & _SSFMLDSASignMask(SSF_MLDSA_HALF_Q - r));
}

#endif /* SSF_MLDSA_SIGN_PARTS */

/* --------------------------------------------------------------------------------------------- */
/* In-place NTT (FIPS 204 Algorithm 41). Inputs below q in magnitude; outputs below 9 q: each of */
/* the eight layers adds a Montgomery product, itself below q in magnitude, to a coefficient.    */
/* --------------------------------------------------------------------------------------------- */
static void _SSFMLDSANTT(int32_t wInOut[SSF_MLDSA_N])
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
                int32_t t = _SSFMLDSAMontMul(z, wInOut[j + len]);
                wInOut[j + len] = wInOut[j] - t;
                wInOut[j] = wInOut[j] + t;
            }
        }
    }
}

/* --------------------------------------------------------------------------------------------- */
/* In-place inverse NTT (FIPS 204 Algorithm 42) with final factor f in Montgomery form. Inputs   */
/* below q in magnitude: a sum doubles at most once per layer, so it stays below 256 q < 2^31,   */
/* and each product is below q. Outputs below q in magnitude.                                    */
/* --------------------------------------------------------------------------------------------- */
static void _SSFMLDSAInvNTT(int32_t wInOut[SSF_MLDSA_N], int32_t f)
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
                int32_t t = wInOut[j];
                wInOut[j] = t + wInOut[j + len];
                wInOut[j + len] = _SSFMLDSAMontMul(z, t - wInOut[j + len]);
            }
        }
    }
    for (j = 0; j < SSF_MLDSA_N; j++) wInOut[j] = _SSFMLDSAMontMul(f, wInOut[j]);
}

#if SSF_MLDSA_SIGN_PARTS
/* --------------------------------------------------------------------------------------------- */
/* Power2Round (FIPS 204 Algorithm 35), r in [0, q): returns r1, sets *r0Out in (-2^12, 2^12].   */
/* --------------------------------------------------------------------------------------------- */
static int32_t _SSFMLDSAPower2Round(int32_t r, int32_t *r0Out)
{
    int32_t r1 = (r + (1 << (SSF_MLDSA_D - 1)) - 1) >> SSF_MLDSA_D;

    *r0Out = r - (r1 << SSF_MLDSA_D);
    return r1;
}

#endif /* SSF_MLDSA_SIGN_PARTS */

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
    m = _SSFMLDSASignMask(gamma2 - r0);
    r0 -= alpha & m;
    r1 -= m;

    /* r - r0 = q - 1 is the wrap-around case: r1 = 0 and r0 one lower */
    d = (r - r0) ^ (SSF_MLDSA_QI - 1);
    m = ~_SSFMLDSASignMask(d | -d);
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

#if SSF_MLDSA_SIGN_PARTS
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

    v -= SSF_MLDSA_QI & ~_SSFMLDSASignMask(v - SSF_MLDSA_QI);
    d = _SSFMLDSAHighBits(r, gamma2) ^ _SSFMLDSAHighBits(v, gamma2);
    return (uint32_t)(-_SSFMLDSASignMask(d | -d));
}

#endif /* SSF_MLDSA_SIGN_PARTS */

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
static void _SSFMLDSAPack(uint8_t *bytesOut, const int32_t *w, uint32_t n, uint8_t bits, int32_t b,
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
            *bytesOut = (uint8_t)acc;
            bytesOut++;
            acc >>= 8;
            have -= 8u;
        }
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Unpacks n coefficients (FIPS 204 Algorithms 18 and 19): wOut = b - field where fromB, else    */
/* the field. Returns 0 if every field is at most maxField, else non-zero; the test of the       */
/* fields does not branch on them.                                                               */
/* --------------------------------------------------------------------------------------------- */
static uint32_t _SSFMLDSAUnpack(int32_t *wOut, const uint8_t *in, uint32_t n, uint8_t bits,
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
        wOut[i] = fromB ? (b - (int32_t)v) : (int32_t)v;
    }
    return bad >> 31;
}

/* --------------------------------------------------------------------------------------------- */
/* RejNTTPoly (FIPS 204 Algorithm 30) for matrix entry A[r][s], seed rho || s || r (Algorithm    */
/* 32), consumed as it is sampled so that A is never stored: with b NULL, accInOut[n] = a[n];    */
/* else accInOut[n] += a[n] b[n] 2^-32. rho and A are public.                                    */
/* --------------------------------------------------------------------------------------------- */
static void _SSFMLDSARejNTTMulAcc(int32_t accInOut[SSF_MLDSA_N],
                                  const uint8_t rho[SSF_MLDSA_RHO_SIZE], uint8_t s, uint8_t r,
                                  const int32_t *b)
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
                if (b == NULL) accInOut[n] = a;
                else accInOut[n] += _SSFMLDSAMontMul(a, b[n]);
                n++;
            }
        }
    }
    SSFSHAKEDeInit(&xof);
}

#if SSF_MLDSA_SIGN_PARTS
/* --------------------------------------------------------------------------------------------- */
/* RejBoundedPoly (FIPS 204 Algorithm 31) with seed rho || IntegerToBytes(index, 2): in aOut, a  */
/* secret polynomial with coefficients in [-eta, eta], eta 2 or 4.                               */
/* --------------------------------------------------------------------------------------------- */
static void _SSFMLDSARejBoundedPoly(int32_t aOut[SSF_MLDSA_N],
                                    const uint8_t rho[SSF_MLDSA_CRH_SIZE], uint16_t index,
                                    uint8_t eta)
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
                    aOut[n] = 2 - (int32_t)(h - (5u * ((h * 13u) >> 6)));
                    n++;
                }
            }
            else if (h < 9u)
            {
                aOut[n] = 4 - (int32_t)h;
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
/* The polynomial is stored in yInOut, or with add true added to what yInOut holds.              */
/* --------------------------------------------------------------------------------------------- */
static void _SSFMLDSAExpandMask(int32_t yInOut[SSF_MLDSA_N], const uint8_t rho[SSF_MLDSA_CRH_SIZE],
                                uint16_t index, uint8_t gamma1Bits, bool add)
{
    int32_t group[SSF_MLDSA_MASK_GROUP];
    uint32_t g;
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
        (void)_SSFMLDSAUnpack(group, buf, SSF_MLDSA_MASK_GROUP, bits,
                              (int32_t)1 << gamma1Bits, true, ((uint32_t)1u << bits) - 1u);
        for (g = 0; g < SSF_MLDSA_MASK_GROUP; g++)
        {
            yInOut[n + g] = group[g] + (add ? yInOut[n + g] : 0);
        }
    }
    SSFSHAKEDeInit(&xof);
    _SSF_MLDSA_SCRUB(buf);
    _SSF_MLDSA_SCRUB(group);
}

#endif /* SSF_MLDSA_SIGN_PARTS */

/* --------------------------------------------------------------------------------------------- */
/* SampleInBall (FIPS 204 Algorithm 29): in cOut, the challenge polynomial with tau coefficients */
/* of +-1 and the rest 0, from the commitment hash c~.                                           */
/* --------------------------------------------------------------------------------------------- */
static void _SSFMLDSASampleInBall(int32_t cOut[SSF_MLDSA_N], const uint8_t *cTilde,
                                  size_t cTildeLen, uint8_t tau)
{
    SSFSHA3Context_t xof;
    uint8_t signs[8];
    uint8_t j;
    uint32_t i;

    memset(cOut, 0, SSF_MLDSA_N * sizeof(int32_t));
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
        cOut[i] = cOut[j];
        cOut[j] = 1 - (2 * (int32_t)((signs[bit >> 3] >> (bit & 7u)) & 1u));
    }
    SSFSHAKEDeInit(&xof);
    /* In signing these come from a candidate that may be rejected */
    SSFCryptSecureZero(signs, sizeof(signs));
    SSFCryptSecureZero(&j, sizeof(j));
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
/* Returns true if any coefficient of w, each below q in magnitude, has magnitude >= bound; the  */
/* test does not branch on the coefficients.                                                     */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFMLDSANormExceeds(const int32_t w[SSF_MLDSA_N], int32_t bound)
{
    int32_t bad = 0;
    uint32_t n;

    for (n = 0; n < SSF_MLDSA_N; n++)
    {
        int32_t m = _SSFMLDSASignMask(w[n]);
        int32_t a = (w[n] ^ m) - m;             /* |w[n]| */

        bad |= (bound - 1 - a);                 /* Negative where a >= bound */
    }
    return (((uint32_t)bad) >> 31) != 0u;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns the values of enabled parameter set p; any other p is a contract violation.           */
/* --------------------------------------------------------------------------------------------- */
static const _SSFMLDSAParams_t *_SSFMLDSAGetParams(SSFMLDSAParam_t p)
{
    SSF_REQUIRE((p > SSF_MLDSA_PARAM_MIN) && (p < SSF_MLDSA_PARAM_MAX));
#if SSF_MLDSA_CONFIG_ENABLE_44 != 1
    SSF_REQUIRE(p != SSF_MLDSA_PARAM_44);
#endif
#if SSF_MLDSA_CONFIG_ENABLE_65 != 1
    SSF_REQUIRE(p != SSF_MLDSA_PARAM_65);
#endif
#if SSF_MLDSA_CONFIG_ENABLE_87 != 1
    SSF_REQUIRE(p != SSF_MLDSA_PARAM_87);
#endif
    return &_SSFMLDSAParams[p];
}

/* --------------------------------------------------------------------------------------------- */
/* Starts mu = H(tr || M', 64) with M' = 0 || len(ctx) || ctx || M (FIPS 204 Algorithms 2, 3, 7  */
/* and 8): absorbs everything before M.                                                          */
/* --------------------------------------------------------------------------------------------- */
static void _SSFMLDSAMuBegin(SSFSHA3Context_t *shakeOut, const uint8_t tr[SSF_MLDSA_CRH_SIZE],
                             const uint8_t *ctxOpt, size_t ctxLen)
{
    uint8_t head[2];

    head[0] = 0u;                   /* Pure ML-DSA domain separator */
    head[1] = (uint8_t)ctxLen;
    SSFSHAKE256Begin(shakeOut);
    SSFSHAKEAbsorb(shakeOut, tr, SSF_MLDSA_CRH_SIZE);
    SSFSHAKEAbsorb(shakeOut, head, sizeof(head));
    if (ctxLen != 0u) SSFSHAKEAbsorb(shakeOut, ctxOpt, ctxLen);
}

/* --------------------------------------------------------------------------------------------- */
/* The rows of Verify_internal, after the hint and z checks: true if c~' equals c~. cHat, acc   */
/* and work are the caller's three polynomials and buf its w1 buffer.                           */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFMLDSAVerifyRows(const _SSFMLDSAParams_t *ps, const uint8_t *pk,
                                const uint8_t mu[SSF_MLDSA_CRH_SIZE], const uint8_t *sig,
                                int32_t cHat[SSF_MLDSA_N], int32_t acc[SSF_MLDSA_N],
                                int32_t work[SSF_MLDSA_N], uint8_t *buf)
{
    const uint8_t zBits = (uint8_t)(ps->gamma1Bits + 1u);
    const size_t zLen = (SSF_MLDSA_N * (size_t)zBits) / 8u;
    const int32_t gamma1 = (int32_t)1 << ps->gamma1Bits;
    const uint8_t w1Bits = (ps->gamma2 == SSF_MLDSA_GAMMA2_88) ? 6u : 4u;
    const uint8_t *z = &sig[ps->cTildeLen];
    const uint8_t *h = &z[ps->l * zLen];
    SSFSHA3Context_t hash;
    uint32_t i;
    uint32_t j;
    uint32_t n;

    /* c = SampleInBall(c~), transformed */
    _SSFMLDSASampleInBall(cHat, sig, ps->cTildeLen, ps->tau);
    _SSFMLDSANTT(cHat);

    /* c~' = H(mu || w1Encode(w1')), one row of w1' at a time */
    SSFSHAKE256Begin(&hash);
    SSFSHAKEAbsorb(&hash, mu, SSF_MLDSA_CRH_SIZE);
    for (i = 0; i < ps->k; i++)
    {
        uint32_t x = (i == 0u) ? 0u : h[(uint32_t)ps->omega + i - 1u];
        uint32_t end = h[(uint32_t)ps->omega + i];

        /* acc = sum over j of A[i][j] o NTT(z[j]), carrying 2^-32; at most l q in magnitude */
        memset(acc, 0, SSF_MLDSA_N * sizeof(int32_t));
        for (j = 0; j < ps->l; j++)
        {
            (void)_SSFMLDSAUnpack(work, &z[j * zLen], SSF_MLDSA_N, zBits, gamma1, true,
                                  ((uint32_t)1u << zBits) - 1u);
            _SSFMLDSANTT(work);
            _SSFMLDSARejNTTMulAcc(acc, pk, (uint8_t)j, (uint8_t)i, work);
        }

        /* Less NTT(c) o NTT(t1[i] 2^d); t1 2^d is at most q - 1 */
        (void)_SSFMLDSAUnpack(work, &pk[SSF_MLDSA_RHO_SIZE + (i * SSF_MLDSA_T1_BYTES)],
                              SSF_MLDSA_N, SSF_MLDSA_T1_BITS, 0, false,
                              ((uint32_t)1u << SSF_MLDSA_T1_BITS) - 1u);
        for (n = 0; n < SSF_MLDSA_N; n++) work[n] *= (int32_t)1 << SSF_MLDSA_D;
        _SSFMLDSANTT(work);
        for (n = 0; n < SSF_MLDSA_N; n++)
        {
            acc[n] = _SSFMLDSAFreeze(acc[n] - _SSFMLDSAMontMul(cHat[n], work[n]));
        }

        /* w'approx[i], then w1'[i] = UseHint(h[i], w'approx[i]) */
        _SSFMLDSAInvNTT(acc, SSF_MLDSA_INVNTT_PRODUCT);
        for (n = 0; n < SSF_MLDSA_N; n++)
        {
            acc[n] = _SSFMLDSAFreeze(acc[n]);
            work[n] = _SSFMLDSAHighBits(acc[n], ps->gamma2);
        }
        for (; x < end; x++)
        {
            work[h[x]] = _SSFMLDSAUseHint(1u, acc[h[x]], ps->gamma2);
        }
        _SSFMLDSAPack(buf, work, SSF_MLDSA_N, w1Bits, 0, false);
        SSFSHAKEAbsorb(&hash, buf, (SSF_MLDSA_N * (size_t)w1Bits) / 8u);
    }
    SSFSHAKESqueeze(&hash, buf, ps->cTildeLen);
    SSFSHAKEDeInit(&hash);
    return memcmp(buf, sig, ps->cTildeLen) == 0;
}

/* --------------------------------------------------------------------------------------------- */
/* Verify_internal (FIPS 204 Algorithm 8) from mu on; pk and sig have the set's lengths. Row by  */
/* row with three polynomials: A is used as it is sampled and z is unpacked again for each row.  */
/* The inputs are public; the intermediate values are still wiped (FIPS 204 section 3.6.3).      */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFMLDSAVerifyInternal(const _SSFMLDSAParams_t *ps, const uint8_t *pk,
                                    const uint8_t mu[SSF_MLDSA_CRH_SIZE], const uint8_t *sig)
{
    const uint8_t zBits = (uint8_t)(ps->gamma1Bits + 1u);
    const size_t zLen = (SSF_MLDSA_N * (size_t)zBits) / 8u;
    const int32_t gamma1 = (int32_t)1 << ps->gamma1Bits;
    const uint8_t *z = &sig[ps->cTildeLen];
    const uint8_t *h = &z[ps->l * zLen];
    int32_t cHat[SSF_MLDSA_N];
    int32_t acc[SSF_MLDSA_N];
    int32_t work[SSF_MLDSA_N];
    uint8_t buf[SSF_MLDSA_W1_MAX_BYTES];
    uint32_t j;
    bool ok;

    /* sigDecode: the hint must be well formed */
    ok = _SSFMLDSAHintCheck(h, ps->omega, ps->k);

    /* ||z|| < gamma1 - beta */
    for (j = 0; ok && (j < ps->l); j++)
    {
        (void)_SSFMLDSAUnpack(work, &z[j * zLen], SSF_MLDSA_N, zBits, gamma1, true,
                              ((uint32_t)1u << zBits) - 1u);
        if (_SSFMLDSANormExceeds(work, gamma1 - (int32_t)ps->beta)) ok = false;
    }
    if (ok) ok = _SSFMLDSAVerifyRows(ps, pk, mu, sig, cHat, acc, work, buf);

    /* FIPS 204 section 3.6.3: a verifier's intermediate values are destroyed too */
    _SSF_MLDSA_SCRUB(cHat);
    _SSF_MLDSA_SCRUB(acc);
    _SSF_MLDSA_SCRUB(work);
    _SSF_MLDSA_SCRUB(buf);
    return ok;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if sig is a valid ML-DSA signature of the message with representative mu under   */
/* public key pk (FIPS 204 Algorithm 8 from mu on; "external mu"). False for a pk or sig of the  */
/* wrong length, a malformed signature, or one that does not verify. The caller must have made   */
/* mu with this same pk.                                                                         */
/* --------------------------------------------------------------------------------------------- */
bool SSFMLDSAVerifyMu(SSFMLDSAParam_t p, const uint8_t *pk, size_t pkLen,
                      const uint8_t mu[SSF_MLDSA_MU_SIZE], const uint8_t *sig, size_t sigLen)
{
    const _SSFMLDSAParams_t *ps = _SSFMLDSAGetParams(p);

    SSF_REQUIRE(pk != NULL);
    SSF_REQUIRE(mu != NULL);
    SSF_REQUIRE(sig != NULL);

    if ((pkLen != ps->pkSize) || (sigLen != ps->sigSize)) return false;
    return _SSFMLDSAVerifyInternal(ps, pk, mu, sig);
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if sig is a valid ML-DSA signature of msg with context string ctx (0 to 255      */
/* bytes) under public key pk (FIPS 204 Algorithm 3). False for a pk or sig of the wrong length, */
/* a longer context string, a malformed signature, or one that does not verify.                  */
/* --------------------------------------------------------------------------------------------- */
bool SSFMLDSAVerify(SSFMLDSAParam_t p, const uint8_t *pk, size_t pkLen, const uint8_t *msgOpt,
                    size_t msgLen, const uint8_t *ctxOpt, size_t ctxLen, const uint8_t *sig,
                    size_t sigLen)
{
    const _SSFMLDSAParams_t *ps = _SSFMLDSAGetParams(p);
    SSFSHA3Context_t shake;
    uint8_t mu[SSF_MLDSA_CRH_SIZE];
    bool ok;

    SSF_REQUIRE(pk != NULL);
    SSF_REQUIRE((msgOpt != NULL) || (msgLen == 0u));
    SSF_REQUIRE((ctxOpt != NULL) || (ctxLen == 0u));
    SSF_REQUIRE(sig != NULL);

    /* Is a length wrong, or the context string over 255 bytes (FIPS 204 Algorithm 3 line 1)? */
    if ((pkLen != ps->pkSize) || (sigLen != ps->sigSize) || (ctxLen > SSF_MLDSA_CTX_MAX_SIZE))
    {
        /* Yes */
        return false;
    }

    /* mu = H(H(pk) || M'); the key cannot change inside this call, so it is hashed once */
    SSFSHAKE256(pk, pkLen, mu, sizeof(mu));
    _SSFMLDSAMuBegin(&shake, mu, ctxOpt, ctxLen);
    if (msgLen != 0u) SSFSHAKEAbsorb(&shake, msgOpt, msgLen);
    SSFSHAKESqueeze(&shake, mu, sizeof(mu));
    SSFSHAKEDeInit(&shake);
    ok = _SSFMLDSAVerifyInternal(ps, pk, mu, sig);
    _SSF_MLDSA_SCRUB(mu);
    return ok;
}

/* --------------------------------------------------------------------------------------------- */
/* Starts verifying a message given in pieces, with context string ctx (0 to 255 bytes), under   */
/* public key pk. Follow with SSFMLDSAUpdate calls and SSFMLDSAVerifyEnd or SSFMLDSAMuEnd.       */
/* --------------------------------------------------------------------------------------------- */
void SSFMLDSAVerifyBegin(SSFMLDSAContext_t *context, SSFMLDSAParam_t p, const uint8_t *pk,
                         size_t pkLen, const uint8_t *ctxOpt, size_t ctxLen)
{
    const _SSFMLDSAParams_t *ps = _SSFMLDSAGetParams(p);
    SSF_REQUIRE(context != NULL);
    SSF_REQUIRE(pk != NULL);
    SSF_REQUIRE((ctxOpt != NULL) || (ctxLen == 0u));

    /* A key of the wrong length is hashed as given and noted. A context string over 255 bytes */
    /* is noted and tr left zero, the hash of no key (its length byte would not encode it).    */
    /* Either way SSFMLDSAVerifyEnd and SSFMLDSAMuEnd then return false.                       */
    memset(context->tr, 0, sizeof(context->tr));
    if (ctxLen <= SSF_MLDSA_CTX_MAX_SIZE) SSFSHAKE256(pk, pkLen, context->tr, sizeof(context->tr));
    _SSFMLDSAMuBegin(&context->shake, context->tr, ctxOpt, ctxLen);
    context->param = (uint8_t)p;
    context->inputsOk = (uint8_t)((pkLen == ps->pkSize) && (ctxLen <= SSF_MLDSA_CTX_MAX_SIZE));
    context->role = SSF_MLDSA_ROLE_VERIFY;
    context->magic = SSF_MLDSA_CONTEXT_MAGIC;
}

/* --------------------------------------------------------------------------------------------- */
/* Adds the next piece of the message to a context started by a Begin call.                      */
/* --------------------------------------------------------------------------------------------- */
void SSFMLDSAUpdate(SSFMLDSAContext_t *context, const uint8_t *dataOpt, size_t dataLen)
{
    SSF_REQUIRE(context != NULL);
    SSF_REQUIRE(context->magic == SSF_MLDSA_CONTEXT_MAGIC);
    SSF_REQUIRE((dataOpt != NULL) || (dataLen == 0u));

    if (dataLen != 0u) SSFSHAKEAbsorb(&context->shake, dataOpt, dataLen);
}

/* --------------------------------------------------------------------------------------------- */
/* Ends a verification started by SSFMLDSAVerifyBegin: returns true if sig is a valid signature  */
/* of the message under pk. pk must be the key given at Begin: a key that hashes differently is  */
/* refused, so a key buffer changed between the calls cannot make a signature verify. The        */
/* context is wiped and must be begun again before reuse.                                        */
/* --------------------------------------------------------------------------------------------- */
bool SSFMLDSAVerifyEnd(SSFMLDSAContext_t *context, const uint8_t *pk, size_t pkLen,
                       const uint8_t *sig, size_t sigLen)
{
    const _SSFMLDSAParams_t *ps;
    uint8_t mu[SSF_MLDSA_CRH_SIZE];
    uint8_t tr[SSF_MLDSA_CRH_SIZE];
    bool ok;

    SSF_REQUIRE(context != NULL);
    SSF_REQUIRE(context->magic == SSF_MLDSA_CONTEXT_MAGIC);
    SSF_REQUIRE(context->role == SSF_MLDSA_ROLE_VERIFY);
    SSF_REQUIRE(pk != NULL);
    SSF_REQUIRE(sig != NULL);

    ps = _SSFMLDSAGetParams((SSFMLDSAParam_t)context->param);
    SSFSHAKESqueeze(&context->shake, mu, sizeof(mu));
    ok = (context->inputsOk != 0u) && (pkLen == ps->pkSize) && (sigLen == ps->sigSize);
    if (ok)
    {
        SSFSHAKE256(pk, pkLen, tr, sizeof(tr));
        ok = (memcmp(tr, context->tr, sizeof(tr)) == 0);
    }
    SSFMLDSADeInit(context);

    if (ok) ok = _SSFMLDSAVerifyInternal(ps, pk, mu, sig);
    _SSF_MLDSA_SCRUB(mu);
    _SSF_MLDSA_SCRUB(tr);
    return ok;
}

/* --------------------------------------------------------------------------------------------- */
/* Ends a context started by a Begin call by writing the message representative mu, for          */
/* SSFMLDSAVerifyMu or a signer that takes mu. The context is wiped. Nothing ties mu to the key  */
/* later used with it: the caller must use the key given at Begin. Returns false, with mu        */
/* zeroed, when Begin noted a key of the wrong length or a context string over 255 bytes.        */
/* --------------------------------------------------------------------------------------------- */
bool SSFMLDSAMuEnd(SSFMLDSAContext_t *context, uint8_t muOut[SSF_MLDSA_MU_SIZE])
{
    bool ok;

    SSF_REQUIRE(context != NULL);
    SSF_REQUIRE(context->magic == SSF_MLDSA_CONTEXT_MAGIC);
    SSF_REQUIRE(muOut != NULL);

    ok = (context->inputsOk != 0u);
    /* Are the Begin inputs valid? */
    if (ok)
    {
        /* Yes, squeeze mu */
        SSFSHAKESqueeze(&context->shake, muOut, SSF_MLDSA_MU_SIZE);
    }
    else
    {
        /* No, a mu of no key: give none */
        memset(muOut, 0, SSF_MLDSA_MU_SIZE);
    }
    SSFMLDSADeInit(context);
    return ok;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if pk has the length of parameter set p's public key. FIPS 204 defines no other  */
/* public-key check: every bit pattern of that length decodes.                                   */
/* --------------------------------------------------------------------------------------------- */
bool SSFMLDSACheckPublicKey(SSFMLDSAParam_t p, const uint8_t *pk, size_t pkLen)
{
    const _SSFMLDSAParams_t *ps = _SSFMLDSAGetParams(p);

    SSF_REQUIRE(pk != NULL);

    return pkLen == ps->pkSize;
}

/* --------------------------------------------------------------------------------------------- */
/* Wipes a context started by a Begin call; use it to abandon a message part way.                */
/* --------------------------------------------------------------------------------------------- */
void SSFMLDSADeInit(SSFMLDSAContext_t *context)
{
    SSF_REQUIRE(context != NULL);
    SSF_REQUIRE(context->magic == SSF_MLDSA_CONTEXT_MAGIC);

    SSFSHAKEDeInit(&context->shake);
    SSFCryptSecureZero(context, sizeof(*context));
}

#if SSF_MLDSA_CONFIG_ENABLE_SIGN == 1
/* Bits of one packed coefficient of s1 or s2: bitlen(2 eta) */
#define _SSF_MLDSA_S_BITS(ps) ((uint8_t)(((ps)->eta == 2u) ? 3u : 4u))
/* Bytes of one packed polynomial of s1 or s2 */
#define _SSF_MLDSA_S_BYTES(ps) ((SSF_MLDSA_N * (size_t)_SSF_MLDSA_S_BITS(ps)) / 8u)
/* Offsets of s2 and t0 in the secret key */
#define _SSF_MLDSA_SK_S2_OFFSET(ps) \
    (SSF_MLDSA_SK_S1_OFFSET + ((size_t)(ps)->l * _SSF_MLDSA_S_BYTES(ps)))
#define _SSF_MLDSA_SK_T0_OFFSET(ps) \
    (_SSF_MLDSA_SK_S2_OFFSET(ps) + ((size_t)(ps)->k * _SSF_MLDSA_S_BYTES(ps)))

/* --------------------------------------------------------------------------------------------- */
/* Fills bufOut with len bytes from the port's entropy source; false if none are available.      */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFMLDSAEntropy(uint8_t *bufOut, size_t len)
{
    /* The port takes a 16-bit length; refuse to truncate a larger request */
    SSF_REQUIRE(len <= UINT16_MAX);

#if SSF_CONFIG_MLDSA_UNIT_TEST == 1
    /* Is the unit test simulating an entropy failure? */
    if (_ssfmldsaUTEntropyFail)
    {
        /* Yes, fail */
        return false;
    }
#endif
    return SSFPortGetEntropy(bufOut, (uint16_t)len);
}

/* --------------------------------------------------------------------------------------------- */
/* Row i of t = A s1 + s2, rounded (FIPS 204 Algorithm 6 lines 5 and 6): t1[i] in acc, t0[i] in  */
/* work. s1 and s2 are sampled from rhoPrimeOpt (and, with skOutOpt, packed into that secret     */
/* key as they are first sampled), or, with rhoPrimeOpt NULL, unpacked from secret key skInOpt.  */
/* Returns non-zero if an unpacked coefficient was outside [-eta, eta]. s1 is sampled or         */
/* unpacked again for every row, so only two polynomials are held.                               */
/* --------------------------------------------------------------------------------------------- */
static uint32_t _SSFMLDSAComputeT(const _SSFMLDSAParams_t *ps, const uint8_t *rho,
                                  const uint8_t *rhoPrimeOpt, const uint8_t *skInOpt,
                                  uint8_t *skOutOpt, uint32_t i, int32_t acc[SSF_MLDSA_N],
                                  int32_t work[SSF_MLDSA_N])
{
    const uint8_t sBits = _SSF_MLDSA_S_BITS(ps);
    const size_t sLen = _SSF_MLDSA_S_BYTES(ps);
    const size_t s2Off = _SSF_MLDSA_SK_S2_OFFSET(ps) + (i * sLen);
    uint32_t bad = 0;
    uint32_t j;
    uint32_t n;

    /* acc = sum over j of A[i][j] o NTT(s1[j]), carrying 2^-32; at most l q in magnitude */
    memset(acc, 0, SSF_MLDSA_N * sizeof(int32_t));
    for (j = 0; j < ps->l; j++)
    {
        const size_t s1Off = SSF_MLDSA_SK_S1_OFFSET + (j * sLen);

        if (rhoPrimeOpt != NULL)
        {
            _SSFMLDSARejBoundedPoly(work, rhoPrimeOpt, (uint16_t)j, ps->eta);
            if ((skOutOpt != NULL) && (i == 0u))
            {
                _SSFMLDSAPack(&skOutOpt[s1Off], work, SSF_MLDSA_N, sBits, ps->eta, true);
            }
        }
        else
        {
            bad |= _SSFMLDSAUnpack(work, &skInOpt[s1Off], SSF_MLDSA_N, sBits, ps->eta, true,
                                   2u * (uint32_t)ps->eta);
        }
        _SSFMLDSANTT(work);
        _SSFMLDSARejNTTMulAcc(acc, rho, (uint8_t)j, (uint8_t)i, work);
    }
    for (n = 0; n < SSF_MLDSA_N; n++) acc[n] = _SSFMLDSAFreeze(acc[n]);
    _SSFMLDSAInvNTT(acc, SSF_MLDSA_INVNTT_PRODUCT);

    /* work = s2[i] */
    if (rhoPrimeOpt != NULL)
    {
        _SSFMLDSARejBoundedPoly(work, rhoPrimeOpt, (uint16_t)(ps->l + i), ps->eta);
        if (skOutOpt != NULL)
        {
            _SSFMLDSAPack(&skOutOpt[s2Off], work, SSF_MLDSA_N, sBits, ps->eta, true);
        }
    }
    else
    {
        bad |= _SSFMLDSAUnpack(work, &skInOpt[s2Off], SSF_MLDSA_N, sBits, ps->eta, true,
                               2u * (uint32_t)ps->eta);
    }

    /* (t1, t0) = Power2Round(A s1 + s2) */
    for (n = 0; n < SSF_MLDSA_N; n++)
    {
        acc[n] = _SSFMLDSAPower2Round(_SSFMLDSAFreeze(acc[n] + work[n]), &work[n]);
    }
    return bad;
}

/* --------------------------------------------------------------------------------------------- */
/* ML-DSA.KeyGen_internal (FIPS 204 Algorithm 6): expands seed xi to the public key and / or the */
/* secret key; either output may be NULL. One row of t at a time, tr hashed as the rows of t1    */
/* are made.                                                                                     */
/* --------------------------------------------------------------------------------------------- */
static void _SSFMLDSAKeyGenInternal(const _SSFMLDSAParams_t *ps,
                                    const uint8_t xi[SSF_MLDSA_SEED_SIZE], uint8_t *pkOutOpt,
                                    uint8_t *skOutOpt)
{
    int32_t acc[SSF_MLDSA_N];
    int32_t work[SSF_MLDSA_N];
    SSFSHA3Context_t hash;
    uint8_t seeds[SSF_MLDSA_RHO_SIZE + SSF_MLDSA_CRH_SIZE + 32u];   /* rho, rho', K */
    uint8_t buf[SSF_MLDSA_T1_BYTES];
    uint8_t kl[2];
    uint32_t i;

    /* (rho, rho', K) = H(xi || k || l, 128) */
    kl[0] = ps->k;
    kl[1] = ps->l;
    SSFSHAKE256Begin(&hash);
    SSFSHAKEAbsorb(&hash, xi, SSF_MLDSA_SEED_SIZE);
    SSFSHAKEAbsorb(&hash, kl, sizeof(kl));
    SSFSHAKESqueeze(&hash, seeds, sizeof(seeds));
    SSFSHAKEDeInit(&hash);

    if (pkOutOpt != NULL) memcpy(pkOutOpt, seeds, SSF_MLDSA_RHO_SIZE);
    if (skOutOpt != NULL)
    {
        memcpy(skOutOpt, seeds, SSF_MLDSA_RHO_SIZE);
        memcpy(&skOutOpt[SSF_MLDSA_SK_K_OFFSET], &seeds[SSF_MLDSA_RHO_SIZE + SSF_MLDSA_CRH_SIZE],
               32u);
    }

    /* tr = H(pk, 64), pk = rho || t1 */
    SSFSHAKE256Begin(&hash);
    SSFSHAKEAbsorb(&hash, seeds, SSF_MLDSA_RHO_SIZE);
    for (i = 0; i < ps->k; i++)
    {
        (void)_SSFMLDSAComputeT(ps, seeds, &seeds[SSF_MLDSA_RHO_SIZE], NULL, skOutOpt, i, acc,
                                work);
        _SSFMLDSAPack(buf, acc, SSF_MLDSA_N, SSF_MLDSA_T1_BITS, 0, false);
        SSFSHAKEAbsorb(&hash, buf, sizeof(buf));
        if (pkOutOpt != NULL)
        {
            memcpy(&pkOutOpt[SSF_MLDSA_RHO_SIZE + (i * SSF_MLDSA_T1_BYTES)], buf, sizeof(buf));
        }
        if (skOutOpt != NULL)
        {
            _SSFMLDSAPack(&skOutOpt[_SSF_MLDSA_SK_T0_OFFSET(ps) + (i * SSF_MLDSA_T0_BYTES)], work,
                          SSF_MLDSA_N, SSF_MLDSA_T0_BITS, (int32_t)1 << (SSF_MLDSA_D - 1),
                          true);
        }
    }
    SSFSHAKESqueeze(&hash, buf, SSF_MLDSA_CRH_SIZE);
    SSFSHAKEDeInit(&hash);
    if (skOutOpt != NULL) memcpy(&skOutOpt[SSF_MLDSA_SK_TR_OFFSET], buf, SSF_MLDSA_CRH_SIZE);

    _SSF_MLDSA_SCRUB(acc);
    _SSF_MLDSA_SCRUB(work);
    _SSF_MLDSA_SCRUB(seeds);
}

/* --------------------------------------------------------------------------------------------- */
/* Generates a key pair (FIPS 204 Algorithm 1) as the public key and the 32-byte seed xi, which  */
/* is the private key: sign with it directly or expand it with SSFMLDSAExpandKey. False, with    */
/* both outputs zero, if the entropy source fails.                                               */
/* --------------------------------------------------------------------------------------------- */
bool SSFMLDSAKeyGen(SSFMLDSAParam_t p, uint8_t *pkOut, size_t pkSize,
                    uint8_t seedOut[SSF_MLDSA_SEED_SIZE])
{
    const _SSFMLDSAParams_t *ps = _SSFMLDSAGetParams(p);

    SSF_REQUIRE(pkOut != NULL);
    SSF_REQUIRE(pkSize >= ps->pkSize);
    SSF_REQUIRE(seedOut != NULL);

    /* Did the entropy source fail? */
    if (!_SSFMLDSAEntropy(seedOut, SSF_MLDSA_SEED_SIZE))
    {
        /* Yes, zero the outputs and fail */
        SSFCryptSecureZero(seedOut, SSF_MLDSA_SEED_SIZE);
        memset(pkOut, 0, ps->pkSize);
        return false;
    }
    _SSFMLDSAKeyGenInternal(ps, seedOut, pkOut, NULL);
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Expands seed xi to the public key, the expanded secret key, or both (ML-DSA.KeyGen_internal). */
/* --------------------------------------------------------------------------------------------- */
void SSFMLDSAExpandKey(SSFMLDSAParam_t p, const uint8_t seed[SSF_MLDSA_SEED_SIZE],
                       uint8_t *pkOutOpt, size_t pkSize, uint8_t *skOutOpt, size_t skSize)
{
    const _SSFMLDSAParams_t *ps = _SSFMLDSAGetParams(p);

    SSF_REQUIRE(seed != NULL);
    SSF_REQUIRE((pkOutOpt != NULL) || (skOutOpt != NULL));
    SSF_REQUIRE((pkOutOpt == NULL) || (pkSize >= ps->pkSize));
    SSF_REQUIRE((skOutOpt == NULL) || (skSize >= ps->skSize));

    _SSFMLDSAKeyGenInternal(ps, seed, pkOutOpt, skOutOpt);
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if sk is a consistent expanded secret key of parameter set p: the right length,  */
/* s1 and s2 in [-eta, eta], and t0 and tr equal to the values that rho, s1 and s2 give. K       */
/* cannot be checked: any value is a valid K. The time taken does not depend on which check      */
/* fails.                                                                                        */
/* --------------------------------------------------------------------------------------------- */
bool SSFMLDSACheckSecretKey(SSFMLDSAParam_t p, const uint8_t *sk, size_t skLen)
{
    const _SSFMLDSAParams_t *ps = _SSFMLDSAGetParams(p);
    int32_t acc[SSF_MLDSA_N];
    int32_t work[SSF_MLDSA_N];
    SSFSHA3Context_t hash;
    uint8_t buf[SSF_MLDSA_T0_BYTES];
    uint32_t bad = 0;
    uint32_t i;

    SSF_REQUIRE(sk != NULL);

    if (skLen != ps->skSize) return false;

    SSFSHAKE256Begin(&hash);
    SSFSHAKEAbsorb(&hash, sk, SSF_MLDSA_RHO_SIZE);
    for (i = 0; i < ps->k; i++)
    {
        bad |= _SSFMLDSAComputeT(ps, sk, NULL, sk, NULL, i, acc, work);
        _SSFMLDSAPack(buf, acc, SSF_MLDSA_N, SSF_MLDSA_T1_BITS, 0, false);
        SSFSHAKEAbsorb(&hash, buf, SSF_MLDSA_T1_BYTES);
        _SSFMLDSAPack(buf, work, SSF_MLDSA_N, SSF_MLDSA_T0_BITS,
                      (int32_t)1 << (SSF_MLDSA_D - 1), true);
        bad |= SSFCryptCTMemEq(buf, &sk[_SSF_MLDSA_SK_T0_OFFSET(ps) + (i * SSF_MLDSA_T0_BYTES)],
                               SSF_MLDSA_T0_BYTES) ? 0u : 1u;
    }
    SSFSHAKESqueeze(&hash, buf, SSF_MLDSA_CRH_SIZE);
    SSFSHAKEDeInit(&hash);
    bad |= SSFCryptCTMemEq(buf, &sk[SSF_MLDSA_SK_TR_OFFSET], SSF_MLDSA_CRH_SIZE) ? 0u : 1u;

    _SSF_MLDSA_SCRUB(acc);
    _SSF_MLDSA_SCRUB(work);
    _SSF_MLDSA_SCRUB(buf);
    return bad == 0u;
}
/* --------------------------------------------------------------------------------------------- */
/* ML-DSA.Sign_internal (FIPS 204 Algorithm 7) from mu on. sk has the set's length; sig receives */
/* the signature. False, with sig zero, if s1 or s2 of sk is out of range or the attempt limit   */
/* is reached.                                                                                   */
/*                                                                                               */
/* A is used as it is sampled and s1, s2, t0 are unpacked from sk when needed; the k polynomials */
/* of w are kept between the passes of an attempt (k + 2 polynomials in all):                    */
/*   A  column by column: y[j] is expanded and transformed once and every row adds               */
/*      A[i][j] o NTT(y[j]) to w[i]; then w1 is hashed with mu into c~, and c follows.           */
/*   B  z[j] = y[j] + c s1[j], with y[j] expanded again, tested and packed into sig.             */
/*   C  r[i] = w[i] - c s2[i] replaces w[i] and its low bits are tested.                         */
/*   D  c t0[i] is tested and the hints are made from it and r[i].                               */
/* A rejected candidate is secret. Each test runs over its whole vector before the attempt is    */
/* rejected, so which coefficient failed does not show; and sig, which holds parts of the last   */
/* candidate, is wiped unless a signature is returned. What time and memory access do show, per  */
/* attempt: which of the standard's tests rejected it; the bytes SampleInBall discarded and the  */
/* positions it wrote (c is a function of y and public values only); and, for a candidate that   */
/* passed the z and r0 tests, where pass D stored its hints (a function of z, c, the public key  */
/* and t0).                                                                                      */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFMLDSASignInternal(const _SSFMLDSAParams_t *ps, const uint8_t *sk,
                                  const uint8_t mu[SSF_MLDSA_CRH_SIZE],
                                  const uint8_t rnd[SSF_MLDSA_RND_SIZE], uint8_t *sigOut)
{
    const uint8_t sBits = _SSF_MLDSA_S_BITS(ps);
    const size_t sLen = _SSF_MLDSA_S_BYTES(ps);
    const uint8_t zBits = (uint8_t)(ps->gamma1Bits + 1u);
    const size_t zLen = (SSF_MLDSA_N * (size_t)zBits) / 8u;
    const int32_t gamma1 = (int32_t)1 << ps->gamma1Bits;
    const uint8_t w1Bits = (ps->gamma2 == SSF_MLDSA_GAMMA2_88) ? 6u : 4u;
    const uint8_t *s1 = &sk[SSF_MLDSA_SK_S1_OFFSET];
    const uint8_t *s2 = &sk[_SSF_MLDSA_SK_S2_OFFSET(ps)];
    const uint8_t *t0 = &sk[_SSF_MLDSA_SK_T0_OFFSET(ps)];
    uint8_t *z = &sigOut[ps->cTildeLen];
    uint8_t *h = &z[ps->l * zLen];
    int32_t w[SSF_MLDSA_KMAX][SSF_MLDSA_N];
    int32_t cHat[SSF_MLDSA_N];
    int32_t work[SSF_MLDSA_N];
    SSFSHA3Context_t hash;
    uint8_t rhoPP[SSF_MLDSA_CRH_SIZE];
    uint8_t buf[SSF_MLDSA_W1_MAX_BYTES];
    uint32_t attempt = 0;
    uint32_t bad = 0;
    uint32_t count;
    uint32_t i;
    uint32_t j;
    uint32_t n;
    bool done = false;

    /* skDecode: s1 and s2 must be in [-eta, eta]; tested once, over all of them */
    for (i = 0; i < ((uint32_t)ps->l + ps->k); i++)
    {
        bad |= _SSFMLDSAUnpack(work, &s1[i * sLen], SSF_MLDSA_N, sBits, ps->eta, true,
                               2u * (uint32_t)ps->eta);
    }

    /* rho'' = H(K || rnd || mu, 64) */
    SSFSHAKE256Begin(&hash);
    SSFSHAKEAbsorb(&hash, &sk[SSF_MLDSA_SK_K_OFFSET], 32u);
    SSFSHAKEAbsorb(&hash, rnd, SSF_MLDSA_RND_SIZE);
    SSFSHAKEAbsorb(&hash, mu, SSF_MLDSA_CRH_SIZE);
    SSFSHAKESqueeze(&hash, rhoPP, sizeof(rhoPP));
    SSFSHAKEDeInit(&hash);

    while ((bad == 0u) && (done == false) && (attempt < _SSF_MLDSA_ATTEMPT_LIMIT))
    {
        const uint16_t kappa = (uint16_t)(attempt * ps->l);

        attempt++;

        /* A: w = NTT^-1(A o NTT(y)); each w[i] gathers l products of magnitude below q */
        memset(w, 0, sizeof(w));
        for (j = 0; j < ps->l; j++)
        {
            _SSFMLDSAExpandMask(work, rhoPP, (uint16_t)(kappa + j), ps->gamma1Bits, false);
            _SSFMLDSANTT(work);
            for (i = 0; i < ps->k; i++)
            {
                _SSFMLDSARejNTTMulAcc(w[i], sk, (uint8_t)j, (uint8_t)i, work);
            }
        }

        /* c~ = H(mu || w1Encode(HighBits(w))), into the signature */
        SSFSHAKE256Begin(&hash);
        SSFSHAKEAbsorb(&hash, mu, SSF_MLDSA_CRH_SIZE);
        for (i = 0; i < ps->k; i++)
        {
            for (n = 0; n < SSF_MLDSA_N; n++) w[i][n] = _SSFMLDSAFreeze(w[i][n]);
            _SSFMLDSAInvNTT(w[i], SSF_MLDSA_INVNTT_PRODUCT);
            for (n = 0; n < SSF_MLDSA_N; n++)
            {
                w[i][n] = _SSFMLDSAFreeze(w[i][n]);
                work[n] = _SSFMLDSAHighBits(w[i][n], ps->gamma2);
            }
            _SSFMLDSAPack(buf, work, SSF_MLDSA_N, w1Bits, 0, false);
            SSFSHAKEAbsorb(&hash, buf, (SSF_MLDSA_N * (size_t)w1Bits) / 8u);
        }
        SSFSHAKESqueeze(&hash, sigOut, ps->cTildeLen);
        SSFSHAKEDeInit(&hash);

        /* c = SampleInBall(c~), transformed */
        _SSFMLDSASampleInBall(cHat, sigOut, ps->cTildeLen, ps->tau);
        _SSFMLDSANTT(cHat);

        /* B: z = y + c s1; ||z|| < gamma1 - beta */
        for (j = 0; j < ps->l; j++)
        {
            (void)_SSFMLDSAUnpack(work, &s1[j * sLen], SSF_MLDSA_N, sBits, ps->eta, true,
                                  2u * (uint32_t)ps->eta);
            _SSFMLDSANTT(work);
            for (n = 0; n < SSF_MLDSA_N; n++) work[n] = _SSFMLDSAMontMul(cHat[n], work[n]);
            _SSFMLDSAInvNTT(work, SSF_MLDSA_INVNTT_PRODUCT);
            for (n = 0; n < SSF_MLDSA_N; n++)
            {
                work[n] = _SSFMLDSACentre(_SSFMLDSAFreeze(work[n]));
            }
            _SSFMLDSAExpandMask(work, rhoPP, (uint16_t)(kappa + j), ps->gamma1Bits, true);
            bad |= _SSFMLDSANormExceeds(work, gamma1 - (int32_t)ps->beta) ? 1u : 0u;
            _SSFMLDSAPack(&z[j * zLen], work, SSF_MLDSA_N, zBits, gamma1, true);
        }
        if (bad != 0u)
        {
            _SSF_MLDSA_UT_REJECT(0);
        }
        else
        {
            /* C: r = w - c s2, kept in w; ||LowBits(r)|| < gamma2 - beta */
            for (i = 0; i < ps->k; i++)
            {
                (void)_SSFMLDSAUnpack(work, &s2[i * sLen], SSF_MLDSA_N, sBits, ps->eta, true,
                                      2u * (uint32_t)ps->eta);
                _SSFMLDSANTT(work);
                for (n = 0; n < SSF_MLDSA_N; n++)
                {
                    work[n] = _SSFMLDSAMontMul(cHat[n], work[n]);
                }
                _SSFMLDSAInvNTT(work, SSF_MLDSA_INVNTT_PRODUCT);
                for (n = 0; n < SSF_MLDSA_N; n++)
                {
                    w[i][n] = _SSFMLDSAFreeze(w[i][n] - work[n]);
                    work[n] = _SSFMLDSALowBits(w[i][n], ps->gamma2);
                }
                bad |= _SSFMLDSANormExceeds(work, ps->gamma2 - (int32_t)ps->beta) ? 1u : 0u;
            }
            if (bad != 0u)
            {
                _SSF_MLDSA_UT_REJECT(1);
            }
            else
            {
                /* D: ||c t0|| < gamma2, and h = MakeHint(-c t0, r + c t0) with at most */
                /* omega ones, written as HintBitPack does (Algorithm 20)               */
                count = 0;
                memset(h, 0, (size_t)ps->omega + ps->k);
                for (i = 0; i < ps->k; i++)
                {
                    (void)_SSFMLDSAUnpack(work, &t0[i * SSF_MLDSA_T0_BYTES], SSF_MLDSA_N,
                                          SSF_MLDSA_T0_BITS, (int32_t)1 << (SSF_MLDSA_D - 1),
                                          true, ((uint32_t)1u << SSF_MLDSA_T0_BITS) - 1u);
                    _SSFMLDSANTT(work);
                    for (n = 0; n < SSF_MLDSA_N; n++)
                    {
                        work[n] = _SSFMLDSAMontMul(cHat[n], work[n]);
                    }
                    _SSFMLDSAInvNTT(work, SSF_MLDSA_INVNTT_PRODUCT);
                    for (n = 0; n < SSF_MLDSA_N; n++)
                    {
                        work[n] = _SSFMLDSACentre(_SSFMLDSAFreeze(work[n]));
                    }
                    bad |= _SSFMLDSANormExceeds(work, ps->gamma2) ? 1u : 0u;
                    for (n = 0; n < SSF_MLDSA_N; n++)
                    {
                        const uint32_t one = _SSFMLDSAMakeHint(
                            _SSFMLDSAFreeze(-work[n]), _SSFMLDSAFreeze(w[i][n] + work[n]),
                            ps->gamma2);
                        /* The index goes to the next free place, the last place once all  */
                        /* are used (the attempt is then rejected if another one arrives), */
                        /* and is kept only where the hint is one                          */
                        const uint32_t last = (uint32_t)ps->omega - 1u;
                        const uint8_t keep = (uint8_t)(0u - one);
                        uint32_t full = 0u - ((last - count) >> 31);
                        uint32_t pos;

                        SSF_CT_VALUE_BARRIER(full);
                        pos = count ^ ((count ^ last) & full);

                        h[pos] = (uint8_t)((h[pos] & (uint8_t)~keep) | ((uint8_t)n & keep));
                        count += one;
                    }
                    /* The count so far, held at omega when beyond it */
                    {
                        uint32_t over = 0u - (((uint32_t)ps->omega - count) >> 31);

                        SSF_CT_VALUE_BARRIER(over);
                        h[(uint32_t)ps->omega + i] =
                            (uint8_t)(count ^ ((count ^ (uint32_t)ps->omega) & over));
                    }
                }
                if (bad != 0u)
                {
                    _SSF_MLDSA_UT_REJECT(2);
                }
                else if (count > ps->omega)
                {
                    _SSF_MLDSA_UT_REJECT(3);
                    bad = 1u;
                }
                else
                {
                    done = true;
                }
            }
        }

        /* A rejected attempt is forgotten; the next one writes over what it left in sig */
        if (done == false) bad = 0u;
    }
    _SSF_MLDSA_UT_ATTEMPTS(attempt);

    /* A bad key, or the attempt limit: the same result, and nothing in the signature */
    if (done == false) SSFCryptSecureZero(sigOut, ps->sigSize);

    _SSF_MLDSA_SCRUB(w);
    _SSF_MLDSA_SCRUB(cHat);
    _SSF_MLDSA_SCRUB(work);
    _SSF_MLDSA_SCRUB(rhoPP);
    _SSF_MLDSA_SCRUB(buf);
    return done;
}

/* --------------------------------------------------------------------------------------------- */
/* Signs mu with secret key sk: hedged (rnd from the entropy source) or deterministic (rnd       */
/* zero). False, with sig zero, for an sk of the wrong length or with s1 / s2 out of range, an   */
/* entropy failure, or the attempt limit.                                                        */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFMLDSASignMuCommon(const _SSFMLDSAParams_t *ps, const uint8_t *sk, size_t skLen,
                                  const uint8_t mu[SSF_MLDSA_CRH_SIZE], bool hedged,
                                  uint8_t *sigOut)
{
    uint8_t rnd[SSF_MLDSA_RND_SIZE];
    bool ok = (skLen == ps->skSize);

    memset(rnd, 0, sizeof(rnd));
    if (ok && hedged) ok = _SSFMLDSAEntropy(rnd, sizeof(rnd));
    if (ok) ok = _SSFMLDSASignInternal(ps, sk, mu, rnd, sigOut);
    else SSFCryptSecureZero(sigOut, ps->sigSize);
    _SSF_MLDSA_SCRUB(rnd);
    return ok;
}

/* --------------------------------------------------------------------------------------------- */
/* Signs a whole message: mu = H(tr || 0 || len(ctx) || ctx || M) with tr from sk, then          */
/* _SSFMLDSASignMuCommon.                                                                        */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFMLDSASignCommon(SSFMLDSAParam_t p, const uint8_t *sk, size_t skLen,
                                const uint8_t *msgOpt, size_t msgLen, const uint8_t *ctxOpt,
                                size_t ctxLen, bool hedged, uint8_t *sigOut, size_t sigSize)
{
    const _SSFMLDSAParams_t *ps = _SSFMLDSAGetParams(p);
    SSFSHA3Context_t shake;
    uint8_t mu[SSF_MLDSA_CRH_SIZE];
    bool ok;

    SSF_REQUIRE(sk != NULL);
    SSF_REQUIRE((msgOpt != NULL) || (msgLen == 0u));
    SSF_REQUIRE((ctxOpt != NULL) || (ctxLen == 0u));
    SSF_REQUIRE(sigOut != NULL);
    SSF_REQUIRE(sigSize >= ps->sigSize);

    if ((skLen != ps->skSize) || (ctxLen > SSF_MLDSA_CTX_MAX_SIZE))
    {
        SSFCryptSecureZero(sigOut, ps->sigSize);
        return false;
    }
    _SSFMLDSAMuBegin(&shake, &sk[SSF_MLDSA_SK_TR_OFFSET], ctxOpt, ctxLen);
    if (msgLen != 0u) SSFSHAKEAbsorb(&shake, msgOpt, msgLen);
    SSFSHAKESqueeze(&shake, mu, sizeof(mu));
    SSFSHAKEDeInit(&shake);
    ok = _SSFMLDSASignMuCommon(ps, sk, skLen, mu, hedged, sigOut);
    _SSF_MLDSA_SCRUB(mu);
    return ok;
}

/* --------------------------------------------------------------------------------------------- */
/* Signs msg with context string ctx (0 to 255 bytes) and expanded secret key sk, hedged: with   */
/* fresh randomness as well as the key's (FIPS 204 Algorithm 2). sig receives the set's          */
/* signature size. False, with sig zero, for an sk of the wrong length or with s1 / s2 out of    */
/* range, a longer context string, an entropy failure, or (never in practice) the attempt limit. */
/* --------------------------------------------------------------------------------------------- */
bool SSFMLDSASign(SSFMLDSAParam_t p, const uint8_t *sk, size_t skLen, const uint8_t *msgOpt,
                  size_t msgLen, const uint8_t *ctxOpt, size_t ctxLen, uint8_t *sigOut,
                  size_t sigSize)
{
    return _SSFMLDSASignCommon(p, sk, skLen, msgOpt, msgLen, ctxOpt, ctxLen, true, sigOut, sigSize);
}

/* --------------------------------------------------------------------------------------------- */
/* As SSFMLDSASign, deterministic: the same key and message give the same signature, and no      */
/* entropy is needed (FIPS 204 Algorithm 2 with rnd zero).                                       */
/* --------------------------------------------------------------------------------------------- */
bool SSFMLDSASignDeterministic(SSFMLDSAParam_t p, const uint8_t *sk, size_t skLen,
                               const uint8_t *msgOpt, size_t msgLen, const uint8_t *ctxOpt,
                               size_t ctxLen, uint8_t *sigOut, size_t sigSize)
{
    return _SSFMLDSASignCommon(p, sk, skLen, msgOpt, msgLen, ctxOpt, ctxLen, false, sigOut,
                               sigSize);
}

/* --------------------------------------------------------------------------------------------- */
/* As SSFMLDSASign, from the 32-byte seed: the expanded key is made on the stack, used and       */
/* wiped.                                                                                        */
/* --------------------------------------------------------------------------------------------- */
bool SSFMLDSASignFromSeed(SSFMLDSAParam_t p, const uint8_t seed[SSF_MLDSA_SEED_SIZE],
                          const uint8_t *msgOpt, size_t msgLen, const uint8_t *ctxOpt,
                          size_t ctxLen, uint8_t *sigOut, size_t sigSize)
{
    const _SSFMLDSAParams_t *ps = _SSFMLDSAGetParams(p);
    uint8_t sk[SSF_MLDSA_MAX_SK_SIZE];
    bool ok;

    /* Every argument is checked before the key is expanded, so that no contract failure */
    /* leaves the key on the stack                                                       */
    SSF_REQUIRE(seed != NULL);
    SSF_REQUIRE((msgOpt != NULL) || (msgLen == 0u));
    SSF_REQUIRE((ctxOpt != NULL) || (ctxLen == 0u));
    SSF_REQUIRE(sigOut != NULL);
    SSF_REQUIRE(sigSize >= ps->sigSize);

    /* Is the context string over 255 bytes (FIPS 204 Algorithm 2 line 1)? */
    if (ctxLen > SSF_MLDSA_CTX_MAX_SIZE)
    {
        /* Yes, refused before the key is made */
        SSFCryptSecureZero(sigOut, ps->sigSize);
        return false;
    }
    _SSFMLDSAKeyGenInternal(ps, seed, NULL, sk);
    ok = _SSFMLDSASignCommon(p, sk, ps->skSize, msgOpt, msgLen, ctxOpt, ctxLen, true, sigOut,
                             sigSize);
    _SSF_MLDSA_SCRUB(sk);
    return ok;
}

/* --------------------------------------------------------------------------------------------- */
/* Signs mu, the message representative made with this key's public key (by SSFMLDSAMuEnd or     */
/* another module), hedged. Returns as SSFMLDSASign.                                             */
/* --------------------------------------------------------------------------------------------- */
bool SSFMLDSASignMu(SSFMLDSAParam_t p, const uint8_t *sk, size_t skLen,
                    const uint8_t mu[SSF_MLDSA_MU_SIZE], uint8_t *sigOut, size_t sigSize)
{
    const _SSFMLDSAParams_t *ps = _SSFMLDSAGetParams(p);

    SSF_REQUIRE(sk != NULL);
    SSF_REQUIRE(mu != NULL);
    SSF_REQUIRE(sigOut != NULL);
    SSF_REQUIRE(sigSize >= ps->sigSize);

    return _SSFMLDSASignMuCommon(ps, sk, skLen, mu, true, sigOut);
}

/* --------------------------------------------------------------------------------------------- */
/* As SSFMLDSASignMu, deterministic.                                                             */
/* --------------------------------------------------------------------------------------------- */
bool SSFMLDSASignMuDeterministic(SSFMLDSAParam_t p, const uint8_t *sk, size_t skLen,
                                 const uint8_t mu[SSF_MLDSA_MU_SIZE], uint8_t *sigOut,
                                 size_t sigSize)
{
    const _SSFMLDSAParams_t *ps = _SSFMLDSAGetParams(p);

    SSF_REQUIRE(sk != NULL);
    SSF_REQUIRE(mu != NULL);
    SSF_REQUIRE(sigOut != NULL);
    SSF_REQUIRE(sigSize >= ps->sigSize);

    return _SSFMLDSASignMuCommon(ps, sk, skLen, mu, false, sigOut);
}

/* --------------------------------------------------------------------------------------------- */
/* Starts signing a message given in pieces, with context string ctx (0 to 255 bytes) and        */
/* expanded secret key sk. Follow with SSFMLDSAUpdate calls and SSFMLDSASignEnd,                 */
/* SSFMLDSASignEndDeterministic or SSFMLDSAMuEnd. Only the public-key hash tr is read from sk    */
/* here.                                                                                         */
/* --------------------------------------------------------------------------------------------- */
void SSFMLDSASignBegin(SSFMLDSAContext_t *context, SSFMLDSAParam_t p, const uint8_t *sk,
                       size_t skLen, const uint8_t *ctxOpt, size_t ctxLen)
{
    const _SSFMLDSAParams_t *ps = _SSFMLDSAGetParams(p);

    SSF_REQUIRE(context != NULL);
    SSF_REQUIRE(sk != NULL);
    SSF_REQUIRE((ctxOpt != NULL) || (ctxLen == 0u));

    /* A key of the wrong length or a context string over 255 bytes is noted and tr left zero, */
    /* the hash of no key: SSFMLDSASignEnd and SSFMLDSAMuEnd then return false                 */
    memset(context->tr, 0, sizeof(context->tr));
    context->inputsOk = (uint8_t)((skLen == ps->skSize) && (ctxLen <= SSF_MLDSA_CTX_MAX_SIZE));
    if (context->inputsOk != 0u)
    {
        memcpy(context->tr, &sk[SSF_MLDSA_SK_TR_OFFSET], sizeof(context->tr));
    }
    _SSFMLDSAMuBegin(&context->shake, context->tr, ctxOpt, ctxLen);
    context->param = (uint8_t)p;
    context->role = SSF_MLDSA_ROLE_SIGN;
    context->magic = SSF_MLDSA_CONTEXT_MAGIC;
}

/* --------------------------------------------------------------------------------------------- */
/* Ends a signature started by SSFMLDSASignBegin. sk must be the key given at Begin: one with a  */
/* different public-key hash is refused. The context is wiped.                                   */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFMLDSASignEndCommon(SSFMLDSAContext_t *context, const uint8_t *sk, size_t skLen,
                                   bool hedged, uint8_t *sigOut, size_t sigSize)
{
    const _SSFMLDSAParams_t *ps;
    uint8_t mu[SSF_MLDSA_CRH_SIZE];
    bool ok;

    SSF_REQUIRE(context != NULL);
    SSF_REQUIRE(context->magic == SSF_MLDSA_CONTEXT_MAGIC);
    SSF_REQUIRE(context->role == SSF_MLDSA_ROLE_SIGN);
    SSF_REQUIRE(sk != NULL);
    SSF_REQUIRE(sigOut != NULL);

    ps = _SSFMLDSAGetParams((SSFMLDSAParam_t)context->param);
    SSF_REQUIRE(sigSize >= ps->sigSize);

    SSFSHAKESqueeze(&context->shake, mu, sizeof(mu));
    ok = (context->inputsOk != 0u) && (skLen == ps->skSize);
    if (ok)
    {
        ok = SSFCryptCTMemEq(&sk[SSF_MLDSA_SK_TR_OFFSET], context->tr, sizeof(context->tr));
    }
    SSFMLDSADeInit(context);
    if (ok) ok = _SSFMLDSASignMuCommon(ps, sk, skLen, mu, hedged, sigOut);
    else SSFCryptSecureZero(sigOut, ps->sigSize);
    _SSF_MLDSA_SCRUB(mu);
    return ok;
}

/* --------------------------------------------------------------------------------------------- */
/* Ends a signature started by SSFMLDSASignBegin, hedged. Returns as SSFMLDSASign, and false     */
/* also for a key that is not the one given at Begin. The context is wiped.                      */
/* --------------------------------------------------------------------------------------------- */
bool SSFMLDSASignEnd(SSFMLDSAContext_t *context, const uint8_t *sk, size_t skLen, uint8_t *sigOut,
                     size_t sigSize)
{
    return _SSFMLDSASignEndCommon(context, sk, skLen, true, sigOut, sigSize);
}

/* --------------------------------------------------------------------------------------------- */
/* As SSFMLDSASignEnd, deterministic.                                                            */
/* --------------------------------------------------------------------------------------------- */
bool SSFMLDSASignEndDeterministic(SSFMLDSAContext_t *context, const uint8_t *sk, size_t skLen,
                                  uint8_t *sigOut, size_t sigSize)
{
    return _SSFMLDSASignEndCommon(context, sk, skLen, false, sigOut, sigSize);
}
#endif /* SSF_MLDSA_CONFIG_ENABLE_SIGN */

/* --------------------------------------------------------------------------------------------- */
/* Unit test seams                                                                               */
/* --------------------------------------------------------------------------------------------- */
#if SSF_CONFIG_MLDSA_UNIT_TEST == 1
int32_t _SSFMLDSAUTMontReduce(int64_t a) { return _SSFMLDSAMontReduce(a); }
int32_t _SSFMLDSAUTReduce32(int32_t a) { return _SSFMLDSAReduce32(a); }
int32_t _SSFMLDSAUTFreeze(int32_t a) { return _SSFMLDSAFreeze(a); }
int32_t _SSFMLDSAUTCentre(int32_t r) { return _SSFMLDSACentre(r); }
const int32_t *_SSFMLDSAUTGetZetas(void) { return _SSFMLDSAZeta; }
void _SSFMLDSAUTNTT(int32_t wInOut[SSF_MLDSA_N]) { _SSFMLDSANTT(wInOut); }
void _SSFMLDSAUTInvNTT(int32_t wInOut[SSF_MLDSA_N])
{
    _SSFMLDSAInvNTT(wInOut, SSF_MLDSA_INVNTT_PRODUCT);
}
void _SSFMLDSAUTInvNTTPlain(int32_t wInOut[SSF_MLDSA_N])
{
    _SSFMLDSAInvNTT(wInOut, SSF_MLDSA_INVNTT_PLAIN);
}
void _SSFMLDSAUTMulAcc(int32_t accInOut[SSF_MLDSA_N], const int32_t a[SSF_MLDSA_N],
                       const int32_t b[SSF_MLDSA_N])
{
    uint32_t n;

    for (n = 0; n < SSF_MLDSA_N; n++) accInOut[n] += _SSFMLDSAMontMul(a[n], b[n]);
}
int32_t _SSFMLDSAUTPower2Round(int32_t r, int32_t *r0Out)
{
    return _SSFMLDSAPower2Round(r, r0Out);
}
int32_t _SSFMLDSAUTDecompose(int32_t r, int32_t gamma2, int32_t *r0Out)
{
    return _SSFMLDSADecompose(r, gamma2, r0Out);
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
void _SSFMLDSAUTRejNTTPoly(int32_t aOut[SSF_MLDSA_N], const uint8_t rho[32], uint8_t s, uint8_t r)
{
    _SSFMLDSARejNTTMulAcc(aOut, rho, s, r, NULL);
}
void _SSFMLDSAUTRejNTTMulAcc(int32_t accInOut[SSF_MLDSA_N], const uint8_t rho[32], uint8_t s,
                             uint8_t r, const int32_t b[SSF_MLDSA_N])
{
    _SSFMLDSARejNTTMulAcc(accInOut, rho, s, r, b);
}
void _SSFMLDSAUTRejBoundedPoly(int32_t aOut[SSF_MLDSA_N], const uint8_t rho[64], uint16_t index,
                               uint8_t eta)
{
    _SSFMLDSARejBoundedPoly(aOut, rho, index, eta);
}
void _SSFMLDSAUTExpandMask(int32_t yOut[SSF_MLDSA_N], const uint8_t rho[64], uint16_t index,
                           uint8_t gamma1Bits)
{
    _SSFMLDSAExpandMask(yOut, rho, index, gamma1Bits, false);
}
void _SSFMLDSAUTSampleInBall(int32_t cOut[SSF_MLDSA_N], const uint8_t *cTilde, size_t cTildeLen,
                             uint8_t tau)
{
    _SSFMLDSASampleInBall(cOut, cTilde, cTildeLen, tau);
}
void _SSFMLDSAUTPack(uint8_t *bytesOut, const int32_t *w, uint32_t n, uint8_t bits, int32_t b,
                     bool fromB)
{
    _SSFMLDSAPack(bytesOut, w, n, bits, b, fromB);
}
uint32_t _SSFMLDSAUTUnpack(int32_t *wOut, const uint8_t *in, uint32_t n, uint8_t bits, int32_t b,
                           bool fromB, uint32_t maxField)
{
    return _SSFMLDSAUnpack(wOut, in, n, bits, b, fromB, maxField);
}
bool _SSFMLDSAUTHintCheck(const uint8_t *y, uint8_t omega, uint8_t k)
{
    return _SSFMLDSAHintCheck(y, omega, k);
}
bool _SSFMLDSAUTNormExceeds(const int32_t w[SSF_MLDSA_N], int32_t bound)
{
    return _SSFMLDSANormExceeds(w, bound);
}
bool _SSFMLDSAUTVerifyInternal(SSFMLDSAParam_t p, const uint8_t *pk, size_t pkLen,
                               const uint8_t *mPrime, size_t mPrimeLen, const uint8_t *sig,
                               size_t sigLen)
{
    const _SSFMLDSAParams_t *ps = _SSFMLDSAGetParams(p);
    SSFSHA3Context_t shake;
    uint8_t mu[SSF_MLDSA_CRH_SIZE];

    if ((pkLen != ps->pkSize) || (sigLen != ps->sigSize)) return false;
    SSFSHAKE256(pk, pkLen, mu, sizeof(mu));
    SSFSHAKE256Begin(&shake);
    SSFSHAKEAbsorb(&shake, mu, sizeof(mu));
    if (mPrimeLen != 0u) SSFSHAKEAbsorb(&shake, mPrime, mPrimeLen);
    SSFSHAKESqueeze(&shake, mu, sizeof(mu));
    SSFSHAKEDeInit(&shake);
    return _SSFMLDSAVerifyInternal(ps, pk, mu, sig);
}
#if SSF_MLDSA_CONFIG_ENABLE_SIGN == 1
bool _SSFMLDSAUTSignMuRnd(SSFMLDSAParam_t p, const uint8_t *sk, size_t skLen,
                          const uint8_t mu[SSF_MLDSA_MU_SIZE], const uint8_t rnd[32],
                          uint8_t *sigOut, size_t sigSize)
{
    const _SSFMLDSAParams_t *ps = _SSFMLDSAGetParams(p);

    SSF_REQUIRE((skLen == ps->skSize) && (sigSize >= ps->sigSize));
    return _SSFMLDSASignInternal(ps, sk, mu, rnd, sigOut);
}
#endif /* SSF_MLDSA_CONFIG_ENABLE_SIGN */
#endif /* SSF_CONFIG_MLDSA_UNIT_TEST */
#endif /* SSF_MLDSA_ENABLE */
