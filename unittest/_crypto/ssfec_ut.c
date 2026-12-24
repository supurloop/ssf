/* --------------------------------------------------------------------------------------------- */
/* Small System Framework                                                                        */
/*                                                                                               */
/* ssfec_ut.c                                                                                    */
/* Provides unit tests for the ssfec elliptic curve point arithmetic module.                     */
/* Test vectors from FIPS 186-5 and SEC 1 v2.                                                    */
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
#include "ssfec.h"
#include "ssfport.h"
#include "ssfprng.h"
#if SSF_CONFIG_EC_MICROBENCH == 1
#include "ssfecdsa.h"
#include "ssfsha2.h"
#include <stdio.h>
#endif

/* Cross-check SSFEC against OpenSSL EC_POINT/EC_GROUP when SSF_CONFIG_HAVE_OPENSSL is 1. */
#if (SSF_CONFIG_HAVE_OPENSSL == 1) && (SSF_CONFIG_EC_UNIT_TEST == 1)
#define SSF_EC_OSSL_VERIFY 1
#else
#define SSF_EC_OSSL_VERIFY 0
#endif

#if SSF_EC_OSSL_VERIFY == 1
#include <openssl/bn.h>
#include <openssl/ec.h>
#include <openssl/obj_mac.h>
#include <openssl/rand.h>
#include <string.h>
#include <stdio.h>
#endif

#if SSF_CONFIG_EC_UNIT_TEST == 1

#if SSF_EC_OSSL_VERIFY == 1

/* --------------------------------------------------------------------------------------------- */
/* OpenSSL EC cross-check helpers -- analogous to the BIGNUM helpers in ssfbn_ut.c.              */
/* --------------------------------------------------------------------------------------------- */

/* Convert an SSFBN_t to a BIGNUM via the canonical big-endian byte representation. */
static void _ECToOSSLBN(BIGNUM *dst, const SSFBN_t *src)
{
    uint8_t buf[SSF_EC_MAX_LIMBS * sizeof(SSFBNLimb_t)];
    size_t outSize;

    SSF_REQUIRE(dst != NULL);
    SSF_REQUIRE(src != NULL);

    outSize = ((size_t)src->len) * sizeof(SSFBNLimb_t);
    SSF_ASSERT(outSize <= sizeof(buf));
    SSF_ASSERT(SSFBNToBytes(src, buf, outSize) == true);
    SSF_ASSERT(BN_bin2bn(buf, (int)outSize, dst) != NULL);
}

/* Convert a BIGNUM into an SSFBN_t at the curve's limb count. The BIGNUM must fit. */
static void _ECFromOSSLBN(SSFBN_t *dst, const BIGNUM *src, uint16_t numLimbs)
{
    uint8_t buf[SSF_EC_MAX_LIMBS * sizeof(SSFBNLimb_t)];
    size_t outSize;

    SSF_REQUIRE(dst != NULL);
    SSF_REQUIRE(src != NULL);
    SSF_REQUIRE(numLimbs > 0u);

    outSize = ((size_t)numLimbs) * sizeof(SSFBNLimb_t);
    SSF_ASSERT(outSize <= sizeof(buf));
    SSF_ASSERT(BN_num_bytes(src) <= (int)outSize);
    SSF_ASSERT(BN_bn2binpad(src, buf, (int)outSize) == (int)outSize);
    SSF_ASSERT(SSFBNFromBytes(dst, buf, outSize, numLimbs) == true);
}

/* Get the OpenSSL EC group for a given curve. */
static EC_GROUP *_ECGetOSSLGroup(SSFECCurve_t curve)
{
    int nid;
    EC_GROUP *g;

    SSF_REQUIRE((curve > SSF_EC_CURVE_MIN) && (curve < SSF_EC_CURVE_MAX));

    nid = (curve == SSF_EC_CURVE_P256) ? NID_X9_62_prime256v1 : NID_secp384r1;
    g = EC_GROUP_new_by_curve_name(nid);
    SSF_ASSERT(g != NULL);
    return g;
}

/* Convert SSFECPoint_t to OpenSSL EC_POINT. Identity points map to OpenSSL infinity. */
static void _ECPointToOSSL(EC_POINT *dst, const SSFECPoint_t *src,
                           SSFECCurve_t curve, EC_GROUP *group, BN_CTX *ctx)
{
    SSF_REQUIRE(dst != NULL);
    SSF_REQUIRE(src != NULL);
    SSF_REQUIRE((curve > SSF_EC_CURVE_MIN) && (curve < SSF_EC_CURVE_MAX));
    SSF_REQUIRE(group != NULL);
    SSF_REQUIRE(ctx != NULL);

    /* Is the source point the identity? */
    if (SSFECPointIsIdentity(src))
    {
        /* Yes, map it to OpenSSL infinity */
        SSF_ASSERT(EC_POINT_set_to_infinity(group, dst) == 1);
    }
    else
    {
        /* No, set its affine coordinates */
        SSFBN_DEFINE(ax, SSF_EC_MAX_LIMBS);
        SSFBN_DEFINE(ay, SSF_EC_MAX_LIMBS);
        BIGNUM *bnX = BN_new();
        BIGNUM *bnY = BN_new();
        SSF_ASSERT(SSFECPointToAffine(&ax, &ay, src, curve) == true);
        _ECToOSSLBN(bnX, &ax);
        _ECToOSSLBN(bnY, &ay);
        SSF_ASSERT(EC_POINT_set_affine_coordinates(group, dst, bnX, bnY, ctx) == 1);
        BN_free(bnX); BN_free(bnY);
    }
}

/* Convert OpenSSL EC_POINT to SSFECPoint_t (always Z=1 on output, since OpenSSL is affine). */
static void _ECPointFromOSSL(SSFECPoint_t *dst, const EC_POINT *src,
                             SSFECCurve_t curve, EC_GROUP *group, BN_CTX *ctx)
{
    const SSFECCurveParams_t *c;

    SSF_REQUIRE(dst != NULL);
    SSF_REQUIRE(src != NULL);
    SSF_REQUIRE((curve > SSF_EC_CURVE_MIN) && (curve < SSF_EC_CURVE_MAX));
    SSF_REQUIRE(group != NULL);
    SSF_REQUIRE(ctx != NULL);

    c = SSFECGetCurveParams(curve);
    SSF_ASSERT(c != NULL);

    /* Is the OpenSSL point at infinity? */
    if (EC_POINT_is_at_infinity(group, src))
    {
        /* Yes, map it to the SSF identity */
        SSFECPointSetIdentity(dst, curve);
    }
    else
    {
        /* No, copy its affine coordinates */
        SSFBN_DEFINE(ax, SSF_EC_MAX_LIMBS);
        SSFBN_DEFINE(ay, SSF_EC_MAX_LIMBS);
        BIGNUM *bnX = BN_new();
        BIGNUM *bnY = BN_new();
        SSF_ASSERT(EC_POINT_get_affine_coordinates(group, src, bnX, bnY, ctx) == 1);
        _ECFromOSSLBN(&ax, bnX, c->limbs);
        _ECFromOSSLBN(&ay, bnY, c->limbs);
        SSFECPointFromAffine(dst, &ax, &ay, curve);
        BN_free(bnX); BN_free(bnY);
    }
}

/* Deep-copy an SSFECPoint_t; aliasing tests snapshot and restore P/Q with it. */
static void _ECPointCopy(SSFECPoint_t *dst, const SSFECPoint_t *src)
{
    SSF_REQUIRE(dst != NULL);
    SSF_REQUIRE(src != NULL);

    SSFBNCopy(&dst->x, &src->x);
    SSFBNCopy(&dst->y, &src->y);
    SSFBNCopy(&dst->z, &src->z);
}

/* Compare an SSFECPoint_t to an OpenSSL EC_POINT by comparing affine coordinates. */
static bool _ECPointEqOSSL(const SSFECPoint_t *a, const EC_POINT *b,
                           SSFECCurve_t curve, EC_GROUP *group, BN_CTX *ctx)
{
    bool aIsId;
    int  bIsId;

    SSF_REQUIRE(a != NULL);
    SSF_REQUIRE(b != NULL);
    SSF_REQUIRE((curve > SSF_EC_CURVE_MIN) && (curve < SSF_EC_CURVE_MAX));
    SSF_REQUIRE(group != NULL);
    SSF_REQUIRE(ctx != NULL);

    aIsId = SSFECPointIsIdentity(a);
    bIsId = EC_POINT_is_at_infinity(group, b);

    /* Is exactly one of the two points the identity? */
    if (aIsId != (bIsId != 0))
    {
        /* Yes, the points differ. */
        return false;
    }
    if (aIsId) return true;

    {
        const SSFECCurveParams_t *c = SSFECGetCurveParams(curve);
        SSFBN_DEFINE(ax, SSF_EC_MAX_LIMBS);
        SSFBN_DEFINE(ay, SSF_EC_MAX_LIMBS);
        SSFBN_DEFINE(bx, SSF_EC_MAX_LIMBS);
        SSFBN_DEFINE(by, SSF_EC_MAX_LIMBS);
        BIGNUM *bnBx = BN_new();
        BIGNUM *bnBy = BN_new();
        bool eq;

        SSF_ASSERT(SSFECPointToAffine(&ax, &ay, a, curve) == true);
        SSF_ASSERT(EC_POINT_get_affine_coordinates(group, b, bnBx, bnBy, ctx) == 1);
        _ECFromOSSLBN(&bx, bnBx, c->limbs);
        _ECFromOSSLBN(&by, bnBy, c->limbs);
        eq = ((SSFBNCmp(&ax, &bx) == 0) && (SSFBNCmp(&ay, &by) == 0));

        BN_free(bnBx); BN_free(bnBy);
        return eq;
    }
}

/* Per-curve cross-check vs OpenSSL of every public op (Tests 1-9 below). */
static void _ECVerifyAtCurve(SSFECCurve_t curve, uint16_t iters)
{
    const SSFECCurveParams_t *c = SSFECGetCurveParams(curve);
    EC_GROUP *group = _ECGetOSSLGroup(curve);
    BN_CTX *ctx = BN_CTX_new();
    BIGNUM *bnK1 = BN_new();
    BIGNUM *bnK2 = BN_new();
    BIGNUM *bnOrder = BN_new();
    EC_POINT *osslP = EC_POINT_new(group);
    EC_POINT *osslQ = EC_POINT_new(group);
    EC_POINT *osslR = EC_POINT_new(group);
    EC_POINT *osslT = EC_POINT_new(group);
    SSFECPOINT_DEFINE(G,    SSF_EC_MAX_LIMBS);
    SSFECPOINT_DEFINE(P,    SSF_EC_MAX_LIMBS);
    SSFECPOINT_DEFINE(Q,    SSF_EC_MAX_LIMBS);
    SSFECPOINT_DEFINE(R,    SSF_EC_MAX_LIMBS);
    SSFBN_DEFINE(k1, SSF_EC_MAX_LIMBS);
    SSFBN_DEFINE(k2, SSF_EC_MAX_LIMBS);
    uint16_t i;

    SSF_REQUIRE((curve > SSF_EC_CURVE_MIN) && (curve < SSF_EC_CURVE_MAX));
    SSF_REQUIRE(iters > 0u);
    SSF_ASSERT(c != NULL);
    SSF_ASSERT(ctx != NULL);
    SSF_ASSERT((bnK1 != NULL) && (bnK2 != NULL) && (bnOrder != NULL));
    SSF_ASSERT((osslP != NULL) && (osslQ != NULL) && (osslR != NULL) && (osslT != NULL));

    SSF_ASSERT(EC_GROUP_get_order(group, bnOrder, ctx) == 1);
    SSFECPointFromAffine(&G, &c->gx, &c->gy, curve);

    /* === Test 1: Generator matches OpenSSL =================================================== */
    {
        const EC_POINT *osslG = EC_GROUP_get0_generator(group);
        SSF_ASSERT(_ECPointEqOSSL(&G, osslG, curve, group, ctx) == true);
        SSF_ASSERT(SSFECPointOnCurve(&G, curve) == true);
        SSF_ASSERT(EC_POINT_is_on_curve(group, osslG, ctx) == 1);
    }

    /* === Per-iteration random tests ========================================================== */
    for (i = 0; i < iters; i++)
    {
        /* Random scalars k1, k2 in [1, n-1]. */
        SSF_ASSERT(BN_rand_range(bnK1, bnOrder) == 1);
        if (BN_is_zero(bnK1)) BN_one(bnK1);
        SSF_ASSERT(BN_rand_range(bnK2, bnOrder) == 1);
        if (BN_is_zero(bnK2)) BN_one(bnK2);
        _ECFromOSSLBN(&k1, bnK1, c->limbs);
        _ECFromOSSLBN(&k2, bnK2, c->limbs);

        /* === Test 4: ScalarMul on G: SSF [k1]G vs OpenSSL [k1]G ============================= */
        SSFECScalarMul(&P, &k1, &G, curve);
        SSF_ASSERT(EC_POINT_mul(group, osslP, bnK1, NULL, NULL, ctx) == 1);
        SSF_ASSERT(_ECPointEqOSSL(&P, osslP, curve, group, ctx) == true);

        /* P is now [k1]G in both libs. Build Q = [k2]G similarly. */
        SSFECScalarMul(&Q, &k2, &G, curve);
        SSF_ASSERT(EC_POINT_mul(group, osslQ, bnK2, NULL, NULL, ctx) == 1);
        SSF_ASSERT(_ECPointEqOSSL(&Q, osslQ, curve, group, ctx) == true);

        /* === Test 2: PointAdd: P + Q ======================================================== */
        SSFECPointAdd(&R, &P, &Q, curve);
        SSF_ASSERT(EC_POINT_add(group, osslR, osslP, osslQ, ctx) == 1);
        SSF_ASSERT(_ECPointEqOSSL(&R, osslR, curve, group, ctx) == true);

        /* === Test 3: PointDouble (via Add(P, P)): 2P ======================================== */
        SSFECPointAdd(&R, &P, &P, curve);
        SSF_ASSERT(EC_POINT_dbl(group, osslR, osslP, ctx) == 1);
        SSF_ASSERT(_ECPointEqOSSL(&R, osslR, curve, group, ctx) == true);

        /* === Test 5: ScalarMul on arbitrary point: [k2]P (where P = [k1]G) ================== */
        SSFECScalarMul(&R, &k2, &P, curve);
        SSF_ASSERT(EC_POINT_mul(group, osslR, NULL, osslP, bnK2, ctx) == 1);
        SSF_ASSERT(_ECPointEqOSSL(&R, osslR, curve, group, ctx) == true);

        /* === Test 7: ScalarMulDual: [k1]P + [k2]Q ========================================== */
        SSFECScalarMulDual(&R, &k1, &P, &k2, &Q, curve);
        SSF_ASSERT(EC_POINT_mul(group, osslT, NULL, osslP, bnK1, ctx) == 1);
        SSF_ASSERT(EC_POINT_mul(group, osslR, NULL, osslQ, bnK2, ctx) == 1);
        SSF_ASSERT(EC_POINT_add(group, osslR, osslT, osslR, ctx) == 1);
        SSF_ASSERT(_ECPointEqOSSL(&R, osslR, curve, group, ctx) == true);

        /* === Test 8: ScalarMulDualBase: [k1]G + [k2]Q (needs any fixed-base table) ======== */
#if (SSF_EC_CONFIG_FIXED_BASE_P256 == 1) || (SSF_EC_CONFIG_FIXED_BASE_P384 == 1)
        SSFECScalarMulDualBase(&R, &k1, &k2, &Q, curve);
        SSF_ASSERT(EC_POINT_mul(group, osslR, bnK1, osslQ, bnK2, ctx) == 1);
        SSF_ASSERT(_ECPointEqOSSL(&R, osslR, curve, group, ctx) == true);
#endif /* SSF_EC_CONFIG_FIXED_BASE_P256 || SSF_EC_CONFIG_FIXED_BASE_P384 */

        /* === Test 9: PointEncode/Decode roundtrip ========================================== */
        {
            uint8_t sec1[1u + ((2u * SSF_EC_MAX_LIMBS) * sizeof(SSFBNLimb_t))];
            uint8_t osslSec1[1u + ((2u * SSF_EC_MAX_LIMBS) * sizeof(SSFBNLimb_t))];
            size_t sec1Len;
            size_t osslSec1Len;
            SSFECPOINT_DEFINE(decoded, SSF_EC_MAX_LIMBS);

            /* Encode P with both libs. */
            SSF_ASSERT(SSFECPointEncode(&P, curve, sec1, sizeof(sec1), &sec1Len) == true);
            osslSec1Len = EC_POINT_point2oct(group, osslP, POINT_CONVERSION_UNCOMPRESSED,
                                             osslSec1, sizeof(osslSec1), ctx);
            SSF_ASSERT(osslSec1Len > 0u);
            SSF_ASSERT(sec1Len == osslSec1Len);
            SSF_ASSERT(memcmp(sec1, osslSec1, sec1Len) == 0);

            /* Decode SSF's encoding back via SSF -- must round-trip. */
            SSF_ASSERT(SSFECPointDecode(&decoded, curve, sec1, sec1Len) == true);
            SSF_ASSERT(_ECPointEqOSSL(&decoded, osslP, curve, group, ctx) == true);

            /* Decode OpenSSL's encoding via SSF -- must accept and equal P. */
            SSF_ASSERT(SSFECPointDecode(&decoded, curve, osslSec1, osslSec1Len) == true);
            SSF_ASSERT(_ECPointEqOSSL(&decoded, osslP, curve, group, ctx) == true);
        }

        /* === Aliasing: output shares storage with an input; must match the non-aliased call. == */
        {
            SSFECPOINT_DEFINE(Psave, SSF_EC_MAX_LIMBS);
            SSFECPOINT_DEFINE(Qsave, SSF_EC_MAX_LIMBS);
            EC_POINT *osslAdd = EC_POINT_new(group);
            EC_POINT *osslMul = EC_POINT_new(group);
            SSF_ASSERT((osslAdd != NULL) && (osslMul != NULL));

            _ECPointCopy(&Psave, &P);
            _ECPointCopy(&Qsave, &Q);

            /* Reference: P + Q (OpenSSL) and [k2]P (OpenSSL). */
            SSF_ASSERT(EC_POINT_add(group, osslAdd, osslP, osslQ, ctx) == 1);
            SSF_ASSERT(EC_POINT_mul(group, osslMul, NULL, osslP, bnK2, ctx) == 1);

            /* Add aliasing: r = first input.   P := P + Q */
            SSFECPointAdd(&P, &P, &Q, curve);
            SSF_ASSERT(_ECPointEqOSSL(&P, osslAdd, curve, group, ctx) == true);
            _ECPointCopy(&P, &Psave);

            /* Add aliasing: r = second input.  Q := P + Q */
            SSFECPointAdd(&Q, &P, &Q, curve);
            SSF_ASSERT(_ECPointEqOSSL(&Q, osslAdd, curve, group, ctx) == true);
            _ECPointCopy(&Q, &Qsave);

            /* Add aliasing: r = both inputs.   P := P + P (= 2P, doubling via aliased Add) */
            SSF_ASSERT(EC_POINT_dbl(group, osslAdd, osslP, ctx) == 1);
            SSFECPointAdd(&P, &P, &P, curve);
            SSF_ASSERT(_ECPointEqOSSL(&P, osslAdd, curve, group, ctx) == true);
            _ECPointCopy(&P, &Psave);

            /* ScalarMul aliasing: r = input point.  P := [k2]P */
            SSFECScalarMul(&P, &k2, &P, curve);
            SSF_ASSERT(_ECPointEqOSSL(&P, osslMul, curve, group, ctx) == true);
            _ECPointCopy(&P, &Psave);

            EC_POINT_free(osslAdd);
            EC_POINT_free(osslMul);
        }
    }

#if (SSF_EC_CONFIG_FIXED_BASE_P256 == 1) || (SSF_EC_CONFIG_FIXED_BASE_P384 == 1)
    /* === Test 6: Fixed-base ScalarMulBase{P256|P384} matches OpenSSL [k]G =================== */
    for (i = 0; i < iters; i++)
    {
        SSF_ASSERT(BN_rand_range(bnK1, bnOrder) == 1);
        if (BN_is_zero(bnK1)) BN_one(bnK1);
        _ECFromOSSLBN(&k1, bnK1, c->limbs);

#if SSF_EC_CONFIG_FIXED_BASE_P256 == 1
        if (curve == SSF_EC_CURVE_P256)
        {
            SSFECScalarMulBaseP256(&R, &k1);
            SSF_ASSERT(EC_POINT_mul(group, osslR, bnK1, NULL, NULL, ctx) == 1);
            SSF_ASSERT(_ECPointEqOSSL(&R, osslR, curve, group, ctx) == true);
        }
#endif
#if SSF_EC_CONFIG_FIXED_BASE_P384 == 1
        if (curve == SSF_EC_CURVE_P384)
        {
            SSFECScalarMulBaseP384(&R, &k1);
            SSF_ASSERT(EC_POINT_mul(group, osslR, bnK1, NULL, NULL, ctx) == 1);
            SSF_ASSERT(_ECPointEqOSSL(&R, osslR, curve, group, ctx) == true);
        }
#endif
    }
#endif

    /* === Identity-handling sanity: SSF identity round-trips through OpenSSL ============== */
    {
        SSFECPOINT_DEFINE(O, SSF_EC_MAX_LIMBS);
        SSFECPointSetIdentity(&O, curve);
        SSF_ASSERT(EC_POINT_set_to_infinity(group, osslT) == 1);
        SSF_ASSERT(_ECPointEqOSSL(&O, osslT, curve, group, ctx) == true);
    }

    /* === Edge scalars: k = 0, 1, n-1, n cross-checked with OpenSSL ======================= */
    {
        SSFBN_DEFINE(kEdge, SSF_EC_MAX_LIMBS);
        BIGNUM *bnEdge = BN_new();

        /* k = 0 -> identity */
        SSFBNSetZero(&kEdge, c->limbs);
        BN_zero(bnEdge);
        SSFECScalarMul(&R, &kEdge, &G, curve);
        SSF_ASSERT(EC_POINT_mul(group, osslR, bnEdge, NULL, NULL, ctx) == 1);
        SSF_ASSERT(_ECPointEqOSSL(&R, osslR, curve, group, ctx) == true);
        SSF_ASSERT(SSFECPointIsIdentity(&R) == true);

        /* k = 1 -> G */
        SSFBNSetUint32(&kEdge, 1u, c->limbs);
        BN_one(bnEdge);
        SSFECScalarMul(&R, &kEdge, &G, curve);
        SSF_ASSERT(EC_POINT_mul(group, osslR, bnEdge, NULL, NULL, ctx) == 1);
        SSF_ASSERT(_ECPointEqOSSL(&R, osslR, curve, group, ctx) == true);

        /* k = n-1 -> -G */
        SSFBNCopy(&kEdge, &c->n);
        (void)SSFBNSubUint32(&kEdge, &kEdge, 1u);
        SSF_ASSERT(BN_copy(bnEdge, bnOrder) != NULL);
        SSF_ASSERT(BN_sub_word(bnEdge, 1) == 1);
        SSFECScalarMul(&R, &kEdge, &G, curve);
        SSF_ASSERT(EC_POINT_mul(group, osslR, bnEdge, NULL, NULL, ctx) == 1);
        SSF_ASSERT(_ECPointEqOSSL(&R, osslR, curve, group, ctx) == true);

        /* k = n -> identity (curve order kills G) */
        SSFBNCopy(&kEdge, &c->n);
        SSF_ASSERT(BN_copy(bnEdge, bnOrder) != NULL);
        SSFECScalarMul(&R, &kEdge, &G, curve);
        SSF_ASSERT(EC_POINT_mul(group, osslR, bnEdge, NULL, NULL, ctx) == 1);
        SSF_ASSERT(_ECPointEqOSSL(&R, osslR, curve, group, ctx) == true);
        SSF_ASSERT(SSFECPointIsIdentity(&R) == true);

#if SSF_EC_CONFIG_FIXED_BASE_P256 == 1
        if (curve == SSF_EC_CURVE_P256)
        {
            SSFBNSetZero(&kEdge, c->limbs);
            BN_zero(bnEdge);
            SSFECScalarMulBaseP256(&R, &kEdge);
            SSF_ASSERT(EC_POINT_mul(group, osslR, bnEdge, NULL, NULL, ctx) == 1);
            SSF_ASSERT(_ECPointEqOSSL(&R, osslR, curve, group, ctx) == true);

            SSFBNSetUint32(&kEdge, 1u, c->limbs);
            BN_one(bnEdge);
            SSFECScalarMulBaseP256(&R, &kEdge);
            SSF_ASSERT(EC_POINT_mul(group, osslR, bnEdge, NULL, NULL, ctx) == 1);
            SSF_ASSERT(_ECPointEqOSSL(&R, osslR, curve, group, ctx) == true);

            SSFBNCopy(&kEdge, &c->n);
            (void)SSFBNSubUint32(&kEdge, &kEdge, 1u);
            SSF_ASSERT(BN_copy(bnEdge, bnOrder) != NULL);
            SSF_ASSERT(BN_sub_word(bnEdge, 1) == 1);
            SSFECScalarMulBaseP256(&R, &kEdge);
            SSF_ASSERT(EC_POINT_mul(group, osslR, bnEdge, NULL, NULL, ctx) == 1);
            SSF_ASSERT(_ECPointEqOSSL(&R, osslR, curve, group, ctx) == true);
        }
#endif
#if SSF_EC_CONFIG_FIXED_BASE_P384 == 1
        if (curve == SSF_EC_CURVE_P384)
        {
            SSFBNSetZero(&kEdge, c->limbs);
            BN_zero(bnEdge);
            SSFECScalarMulBaseP384(&R, &kEdge);
            SSF_ASSERT(EC_POINT_mul(group, osslR, bnEdge, NULL, NULL, ctx) == 1);
            SSF_ASSERT(_ECPointEqOSSL(&R, osslR, curve, group, ctx) == true);

            SSFBNSetUint32(&kEdge, 1u, c->limbs);
            BN_one(bnEdge);
            SSFECScalarMulBaseP384(&R, &kEdge);
            SSF_ASSERT(EC_POINT_mul(group, osslR, bnEdge, NULL, NULL, ctx) == 1);
            SSF_ASSERT(_ECPointEqOSSL(&R, osslR, curve, group, ctx) == true);
        }
#endif
        BN_free(bnEdge);
    }

    /* === ScalarMul on identity input -> identity (cross-checked with OpenSSL) ============== */
    {
        SSFECPOINT_DEFINE(Oin, SSF_EC_MAX_LIMBS);
        SSFBN_DEFINE(kArbit, SSF_EC_MAX_LIMBS);
        BIGNUM *bnArbit = BN_new();

        SSFECPointSetIdentity(&Oin, curve);
        SSF_ASSERT(EC_POINT_set_to_infinity(group, osslT) == 1);

        SSFBNSetUint32(&kArbit, 12345u, c->limbs);
        SSF_ASSERT(BN_set_word(bnArbit, 12345u) == 1);

        SSFECScalarMul(&R, &kArbit, &Oin, curve);
        SSF_ASSERT(EC_POINT_mul(group, osslR, NULL, osslT, bnArbit, ctx) == 1);
        SSF_ASSERT(_ECPointEqOSSL(&R, osslR, curve, group, ctx) == true);
        SSF_ASSERT(SSFECPointIsIdentity(&R) == true);

        BN_free(bnArbit);
    }

    /* === PointAdd identity edge cases cross-checked with OpenSSL ========================== */
    {
        SSFECPOINT_DEFINE(Oin, SSF_EC_MAX_LIMBS);
        SSFECPOINT_DEFINE(NegG, SSF_EC_MAX_LIMBS);
        SSFBN_DEFINE(negY, SSF_EC_MAX_LIMBS);

        SSFECPointSetIdentity(&Oin, curve);
        SSF_ASSERT(EC_POINT_set_to_infinity(group, osslT) == 1);

        /* G + O = G */
        SSFECPointAdd(&R, &G, &Oin, curve);
        SSF_ASSERT(EC_POINT_copy(osslP, EC_GROUP_get0_generator(group)) == 1);
        SSF_ASSERT(EC_POINT_add(group, osslR, osslP, osslT, ctx) == 1);
        SSF_ASSERT(_ECPointEqOSSL(&R, osslR, curve, group, ctx) == true);

        /* O + G = G */
        SSFECPointAdd(&R, &Oin, &G, curve);
        SSF_ASSERT(EC_POINT_add(group, osslR, osslT, osslP, ctx) == 1);
        SSF_ASSERT(_ECPointEqOSSL(&R, osslR, curve, group, ctx) == true);

        /* G + (-G) = O */
        SSFBNSub(&negY, &c->p, &c->gy);
        SSFBNCopy(&NegG.x, &c->gx);
        SSFBNCopy(&NegG.y, &negY);
        SSFBNSetOne(&NegG.z, c->limbs);
        SSFECPointAdd(&R, &G, &NegG, curve);
        _ECPointToOSSL(osslQ, &NegG, curve, group, ctx);
        SSF_ASSERT(EC_POINT_add(group, osslR, osslP, osslQ, ctx) == 1);
        SSF_ASSERT(_ECPointEqOSSL(&R, osslR, curve, group, ctx) == true);
        SSF_ASSERT(SSFECPointIsIdentity(&R) == true);
    }

    /* === Random non-G base points generated by OpenSSL, cross-checked ==================== */
    {
        SSFECPOINT_DEFINE(Pbase, SSF_EC_MAX_LIMBS);
        SSFECPOINT_DEFINE(Qbase, SSF_EC_MAX_LIMBS);
        EC_POINT *osslPbase = EC_POINT_new(group);
        EC_POINT *osslQbase = EC_POINT_new(group);
        BIGNUM   *bnR = BN_new();
        uint16_t  it;
        SSF_ASSERT((osslPbase != NULL) && (osslQbase != NULL) && (bnR != NULL));

        for (it = 0; it < 6u; it++)
        {
            /* Build Pbase = [r]G via OpenSSL only. */
            SSF_ASSERT(BN_rand_range(bnR, bnOrder) == 1);
            if (BN_is_zero(bnR)) BN_one(bnR);
            SSF_ASSERT(EC_POINT_mul(group, osslPbase, bnR, NULL, NULL, ctx) == 1);
            _ECPointFromOSSL(&Pbase, osslPbase, curve, group, ctx);

            /* Sanity: SSF agrees this point is on the curve. */
            SSF_ASSERT(SSFECPointOnCurve(&Pbase, curve) == true);

            /* Build a second non-G base Qbase the same way for the Add test. */
            SSF_ASSERT(BN_rand_range(bnR, bnOrder) == 1);
            if (BN_is_zero(bnR)) BN_one(bnR);
            SSF_ASSERT(EC_POINT_mul(group, osslQbase, bnR, NULL, NULL, ctx) == 1);
            _ECPointFromOSSL(&Qbase, osslQbase, curve, group, ctx);

            /* Random scalars k1, k2. */
            SSF_ASSERT(BN_rand_range(bnK1, bnOrder) == 1);
            if (BN_is_zero(bnK1)) BN_one(bnK1);
            SSF_ASSERT(BN_rand_range(bnK2, bnOrder) == 1);
            if (BN_is_zero(bnK2)) BN_one(bnK2);
            _ECFromOSSLBN(&k1, bnK1, c->limbs);
            _ECFromOSSLBN(&k2, bnK2, c->limbs);

            /* SSFECScalarMul on the non-G base. */
            SSFECScalarMul(&R, &k1, &Pbase, curve);
            SSF_ASSERT(EC_POINT_mul(group, osslR, NULL, osslPbase, bnK1, ctx) == 1);
            SSF_ASSERT(_ECPointEqOSSL(&R, osslR, curve, group, ctx) == true);

            /* SSFECPointAdd of two non-G bases. */
            SSFECPointAdd(&R, &Pbase, &Qbase, curve);
            SSF_ASSERT(EC_POINT_add(group, osslR, osslPbase, osslQbase, ctx) == 1);
            SSF_ASSERT(_ECPointEqOSSL(&R, osslR, curve, group, ctx) == true);

            /* SSFECScalarMulDual on two non-G bases. */
            SSFECScalarMulDual(&R, &k1, &Pbase, &k2, &Qbase, curve);
            SSF_ASSERT(EC_POINT_mul(group, osslT, NULL, osslPbase, bnK1, ctx) == 1);
            SSF_ASSERT(EC_POINT_mul(group, osslR, NULL, osslQbase, bnK2, ctx) == 1);
            SSF_ASSERT(EC_POINT_add(group, osslR, osslT, osslR, ctx) == 1);
            SSF_ASSERT(_ECPointEqOSSL(&R, osslR, curve, group, ctx) == true);
        }

        EC_POINT_free(osslPbase);
        EC_POINT_free(osslQbase);
        BN_free(bnR);
    }

    /* === Scalars k > n: SSFECScalarMul must match OpenSSL's reduction mod n ============= */
    {
        SSFBN_DEFINE(kBig, SSF_EC_MAX_LIMBS);
        BIGNUM  *bnBig    = BN_new();
        BIGNUM  *bnDelta  = BN_new();
        BIGNUM  *bnReduce = BN_new();
        uint16_t it;
        SSF_ASSERT((bnBig != NULL) && (bnDelta != NULL) && (bnReduce != NULL));

        for (it = 0; it < 4u; it++)
        {
            /* Random delta in [1, 2^32): bnBig = n + delta is > n and < 2^curve_bits. */
            SSF_ASSERT(BN_rand(bnDelta, 32, BN_RAND_TOP_ANY, BN_RAND_BOTTOM_ANY) == 1);
            if (BN_is_zero(bnDelta)) BN_one(bnDelta);
            SSF_ASSERT(BN_add(bnBig, bnOrder, bnDelta) == 1);
            SSF_ASSERT(BN_cmp(bnBig, bnOrder) > 0);
            _ECFromOSSLBN(&kBig, bnBig, c->limbs);

            /* SSF [kBig]G must equal OpenSSL [kBig]G (which internally reduces mod n). */
            SSFECScalarMul(&R, &kBig, &G, curve);
            SSF_ASSERT(EC_POINT_mul(group, osslR, bnBig, NULL, NULL, ctx) == 1);
            SSF_ASSERT(_ECPointEqOSSL(&R, osslR, curve, group, ctx) == true);

            /* Sanity: kBig and (kBig mod n) must produce the same point. */
            SSF_ASSERT(BN_mod(bnReduce, bnBig, bnOrder, ctx) == 1);
            SSF_ASSERT(EC_POINT_mul(group, osslT, bnReduce, NULL, NULL, ctx) == 1);
            SSF_ASSERT(_ECPointEqOSSL(&R, osslT, curve, group, ctx) == true);

            /* The fixed-base comb does not reduce: k >= n is a caller error and traps (EC-1). */
#if SSF_EC_CONFIG_FIXED_BASE_P256 == 1
            if (curve == SSF_EC_CURVE_P256)
            {
                SSF_ASSERT_TEST(SSFECScalarMulBaseP256(&R, &kBig));
            }
#endif
#if SSF_EC_CONFIG_FIXED_BASE_P384 == 1
            if (curve == SSF_EC_CURVE_P384)
            {
                SSF_ASSERT_TEST(SSFECScalarMulBaseP384(&R, &kBig));
            }
#endif
        }

        BN_free(bnBig);
        BN_free(bnDelta);
        BN_free(bnReduce);
    }

    BN_free(bnK1); BN_free(bnK2); BN_free(bnOrder);
    EC_POINT_free(osslP); EC_POINT_free(osslQ);
    EC_POINT_free(osslR); EC_POINT_free(osslT);
    EC_GROUP_free(group);
    BN_CTX_free(ctx);
}

#endif /* SSF_EC_OSSL_VERIFY */

#if (SSF_EC_CONFIG_FIXED_BASE_P256 == 1) || (SSF_EC_CONFIG_FIXED_BASE_P384 == 1)
/* --------------------------------------------------------------------------------------------- */
/* Calls the public fixed-base comb entry point for curve (AUDIT EC-1 test helper).              */
/* --------------------------------------------------------------------------------------------- */
static void _SSFECUTCombMul(SSFECPoint_t *r, const SSFBN_t *k, SSFECCurve_t curve)
{
    SSF_REQUIRE(r != NULL);
    SSF_REQUIRE(k != NULL);
    SSF_REQUIRE((curve > SSF_EC_CURVE_MIN) && (curve < SSF_EC_CURVE_MAX));

#if SSF_EC_CONFIG_FIXED_BASE_P256 == 1
    if (curve == SSF_EC_CURVE_P256) { SSFECScalarMulBaseP256(r, k); return; }
#endif
#if SSF_EC_CONFIG_FIXED_BASE_P384 == 1
    if (curve == SSF_EC_CURVE_P384) { SSFECScalarMulBaseP384(r, k); return; }
#endif
    SSF_ERROR();
}
#endif /* SSF_EC_CONFIG_FIXED_BASE_P256 || SSF_EC_CONFIG_FIXED_BASE_P384 */

/* Suppress C6262 (large stack frame); the host test environment has ample stack. */
#ifdef _WIN32
#pragma warning(push)
#pragma warning(disable:6262)
#endif
#if (SSF_EC_CONFIG_FIXED_BASE_P256 == 1) || (SSF_EC_CONFIG_FIXED_BASE_P384 == 1)
/* --------------------------------------------------------------------------------------------- */
/* Tests the comb multiplies take a scalar held in fewer limbs than the curve has.               */
/* --------------------------------------------------------------------------------------------- */
static void _SSFECUTShortScalar(SSFECCurve_t curve)
{
    const SSFECCurveParams_t *c = SSFECGetCurveParams(curve);
    SSFECPOINT_DEFINE(g, SSF_EC_MAX_LIMBS);
    SSFECPOINT_DEFINE(got, SSF_EC_MAX_LIMBS);
    SSFECPOINT_DEFINE(want, SSF_EC_MAX_LIMBS);
    SSFBN_DEFINE(kShort, SSF_EC_MAX_LIMBS);
    SSFBN_DEFINE(kFull, SSF_EC_MAX_LIMBS);
    SSFBN_DEFINE(gx, SSF_EC_MAX_LIMBS);
    SSFBN_DEFINE(gy, SSF_EC_MAX_LIMBS);
    SSFBN_DEFINE(wx, SSF_EC_MAX_LIMBS);
    SSFBN_DEFINE(wy, SSF_EC_MAX_LIMBS);
    uint16_t len;

    SSF_REQUIRE(c != NULL);

    SSFECPointFromAffine(&g, &c->gx, &c->gy, curve);
    for (len = 1u; len <= c->limbs; len++)
    {
        SSFBNSetUint32(&kShort, 5u, len);
        SSFBNSetUint32(&kFull, 5u, c->limbs);
        SSFECScalarMul(&want, &kFull, &g, curve);
        SSF_ASSERT(SSFECPointToAffine(&wx, &wy, &want, curve) == true);

#if SSF_EC_CONFIG_FIXED_BASE_P256 == 1
        if (curve == SSF_EC_CURVE_P256) SSFECScalarMulBaseP256(&got, &kShort);
#endif
#if SSF_EC_CONFIG_FIXED_BASE_P384 == 1
        if (curve == SSF_EC_CURVE_P384) SSFECScalarMulBaseP384(&got, &kShort);
#endif
        SSF_ASSERT(SSFECPointToAffine(&gx, &gy, &got, curve) == true);
        SSF_ASSERT(SSFBNCmp(&gx, &wx) == 0);
        SSF_ASSERT(SSFBNCmp(&gy, &wy) == 0);

        /* 5G + 2G = 7G */
        SSFBNSetUint32(&kFull, 7u, c->limbs);
        SSFECScalarMul(&want, &kFull, &g, curve);
        SSF_ASSERT(SSFECPointToAffine(&wx, &wy, &want, curve) == true);
        SSFBNSetUint32(&kFull, 2u, c->limbs);
        SSFECScalarMulDualBase(&got, &kShort, &kFull, &g, curve);
        SSF_ASSERT(SSFECPointToAffine(&gx, &gy, &got, curve) == true);
        SSF_ASSERT(SSFBNCmp(&gx, &wx) == 0);
        SSF_ASSERT(SSFBNCmp(&gy, &wy) == 0);
    }
}
#endif /* SSF_EC_CONFIG_FIXED_BASE_P256 || SSF_EC_CONFIG_FIXED_BASE_P384 */

/* --------------------------------------------------------------------------------------------- */
/* ToAffine zeroization audit                                                                    */
/* --------------------------------------------------------------------------------------------- */
typedef struct
{
    bool sawHook;
    bool nonZero;
} _SSFECUTInvAudit_t;

/* Returns true if every limb of bn up to its capacity is zero. */
static bool _ECUTLimbsAllZero(const SSFBN_t *bn)
{
    uint16_t i;

    SSF_REQUIRE(bn != NULL);
    SSF_REQUIRE(bn->limbs != NULL);

    for (i = 0u; i < bn->cap; i++)
    {
        /* Is this limb non-zero? */
        if (bn->limbs[i] != 0u)
        {
            /* Yes, residue */
            return false;
        }
        /* No */
    }
    return true;
}

/* ToAffine exit hook: records whether any of the three Z inverses was left non-zero. */
static void _ECUTToAffineHook(void *ctx, const SSFBN_t *zInv, const SSFBN_t *zInv2,
                              const SSFBN_t *zInv3)
{
    _SSFECUTInvAudit_t *a;

    SSF_REQUIRE(ctx != NULL);
    SSF_REQUIRE(zInv != NULL);
    SSF_REQUIRE(zInv2 != NULL);
    SSF_REQUIRE(zInv3 != NULL);

    a = (_SSFECUTInvAudit_t *)ctx;
    a->sawHook = true;
    /* Was any inverse left non-zero? */
    if ((!_ECUTLimbsAllZero(zInv)) || (!_ECUTLimbsAllZero(zInv2)) ||
        (!_ECUTLimbsAllZero(zInv3)))
    {
        /* Yes */
        a->nonZero = true;
    }
    /* No */
}

/* Returns ToAffine's result on pt after asserting the hook saw all three inverses wiped. */
static bool _ECUTToAffineAudited(SSFBN_t *x, SSFBN_t *y, const SSFECPoint_t *pt,
                                 SSFECCurve_t curve)
{
    _SSFECUTInvAudit_t audit = { false, false };
    bool ok;

    SSF_REQUIRE(x != NULL);
    SSF_REQUIRE(y != NULL);
    SSF_REQUIRE(pt != NULL);

    _ssfecToAffineTestExitHookCtx = &audit;
    _ssfecToAffineTestExitHook = _ECUTToAffineHook;
    ok = SSFECPointToAffine(x, y, pt, curve);
    _ssfecToAffineTestExitHook = NULL;
    _ssfecToAffineTestExitHookCtx = NULL;
    SSF_ASSERT(audit.sawHook);
    SSF_ASSERT(audit.nonZero == false);
    return ok;
}

/* Asserts ToAffine on Z == 1, Z != 1, Z == 0 and Z == p for curve, inverses wiped each time. */
static void _ECUTToAffineAudit(SSFECCurve_t curve)
{
    const SSFECCurveParams_t *c = SSFECGetCurveParams(curve);
    SSFECPOINT_DEFINE(G, SSF_EC_MAX_LIMBS);
    SSFECPOINT_DEFINE(P, SSF_EC_MAX_LIMBS);
    SSFBN_DEFINE(k, SSF_EC_MAX_LIMBS);
    SSFBN_DEFINE(x, SSF_EC_MAX_LIMBS);
    SSFBN_DEFINE(y, SSF_EC_MAX_LIMBS);
    SSFBN_DEFINE(x0, SSF_EC_MAX_LIMBS);
    SSFBN_DEFINE(y0, SSF_EC_MAX_LIMBS);

    SSF_REQUIRE(c != NULL);

    /* Z == 1: G converts to its own affine coordinates */
    SSFECPointFromAffine(&G, &c->gx, &c->gy, curve);
    SSF_ASSERT(_ECUTToAffineAudited(&x, &y, &G, curve));
    SSF_ASSERT((SSFBNCmp(&x, &c->gx) == 0) && (SSFBNCmp(&y, &c->gy) == 0));

    /* Z != 1: 3 * G from the scalar mul converts to a point on the curve, not G */
    SSFBNSetUint32(&k, 3u, c->limbs);
    SSFECScalarMul(&P, &k, &G, curve);
    SSF_ASSERT(SSFBNIsOne(&P.z) == false);
    SSF_ASSERT(_ECUTToAffineAudited(&x, &y, &P, curve));
    SSF_ASSERT(SSFBNCmp(&x, &c->gx) != 0);
    SSFECPointFromAffine(&P, &x, &y, curve);
    SSF_ASSERT(SSFECPointOnCurve(&P, curve));

    /* Z == 0 (identity): refused, x and y unchanged */
    SSFBNCopy(&x0, &x);
    SSFBNCopy(&y0, &y);
    SSFECPointSetIdentity(&P, curve);
    SSF_ASSERT(_ECUTToAffineAudited(&x, &y, &P, curve) == false);
    SSF_ASSERT((SSFBNCmp(&x, &x0) == 0) && (SSFBNCmp(&y, &y0) == 0));

    /* Z == p (non-zero, but 0 mod p): refused by the inversion, x and y unchanged */
    SSFECPointFromAffine(&P, &c->gx, &c->gy, curve);
    SSFBNCopy(&P.z, &c->p);
    SSF_ASSERT(_ECUTToAffineAudited(&x, &y, &P, curve) == false);
    SSF_ASSERT((SSFBNCmp(&x, &x0) == 0) && (SSFBNCmp(&y, &y0) == 0));
}

/* Asserts a and b are the same point (both identity, or equal affine coordinates). */
static void _ECUTAssertSamePoint(const SSFECPoint_t *a, const SSFECPoint_t *b, SSFECCurve_t curve)
{
    SSFBN_DEFINE(ax, SSF_EC_MAX_LIMBS);
    SSFBN_DEFINE(ay, SSF_EC_MAX_LIMBS);
    SSFBN_DEFINE(bx, SSF_EC_MAX_LIMBS);
    SSFBN_DEFINE(by, SSF_EC_MAX_LIMBS);

    SSF_REQUIRE(a != NULL);
    SSF_REQUIRE(b != NULL);

    SSF_ASSERT(SSFECPointIsIdentity(a) == SSFECPointIsIdentity(b));
    if (SSFECPointIsIdentity(a)) return;
    SSF_ASSERT(SSFECPointToAffine(&ax, &ay, a, curve));
    SSF_ASSERT(SSFECPointToAffine(&bx, &by, b, curve));
    SSF_ASSERT((SSFBNCmp(&ax, &bx) == 0) && (SSFBNCmp(&ay, &by) == 0));
}

/* outPt = affine pt rescaled to Jacobian (l^2 x, l^3 y, l), so its Z is l, not 1. */
static void _ECUTRescale(SSFECPoint_t *outPt, const SSFECPoint_t *pt, uint32_t l,
                         SSFECCurve_t curve)
{
    const SSFECCurveParams_t *c = SSFECGetCurveParams(curve);
    SSFBN_DEFINE(lam, SSF_EC_MAX_LIMBS);
    SSFBN_DEFINE(l2, SSF_EC_MAX_LIMBS);
    SSFBN_DEFINE(l3, SSF_EC_MAX_LIMBS);

    SSF_REQUIRE(outPt != NULL);
    SSF_REQUIRE(pt != NULL);
    SSF_REQUIRE(c != NULL);
    SSF_REQUIRE(l != 0u);

    SSFBNSetUint32(&lam, l, c->limbs);
    SSFBNModMul(&l2, &lam, &lam, &c->p);
    SSFBNModMul(&l3, &l2, &lam, &c->p);
    SSFBNModMul(&outPt->x, &pt->x, &l2, &c->p);
    SSFBNModMul(&outPt->y, &pt->y, &l3, &c->p);
    SSFBNCopy(&outPt->z, &lam);
}

/* outPt = -pt = (X, p - Y, Z). */
static void _ECUTNegate(SSFECPoint_t *outPt, const SSFECPoint_t *pt, SSFECCurve_t curve)
{
    const SSFECCurveParams_t *c = SSFECGetCurveParams(curve);

    SSF_REQUIRE(outPt != NULL);
    SSF_REQUIRE(pt != NULL);
    SSF_REQUIRE(c != NULL);

    SSFBNCopy(&outPt->x, &pt->x);
    SSFBNSub(&outPt->y, &c->p, &pt->y);
    SSFBNCopy(&outPt->z, &pt->z);
}

/* dst = src, coordinate by coordinate. */
static void _ECUTCopyPoint(SSFECPoint_t *dst, const SSFECPoint_t *src)
{
    SSF_REQUIRE(dst != NULL);
    SSF_REQUIRE(src != NULL);

    SSFBNCopy(&dst->x, &src->x);
    SSFBNCopy(&dst->y, &src->y);
    SSFBNCopy(&dst->z, &src->z);
}

/* Point-add special cases for the full, mixed and no-double adds on curve. */
static void _ECUTAddCases(SSFECCurve_t curve)
{
    const SSFECCurveParams_t *c = SSFECGetCurveParams(curve);
    SSFECPOINT_DEFINE(G1, SSF_EC_MAX_LIMBS);
    SSFECPOINT_DEFINE(G2, SSF_EC_MAX_LIMBS);
    SSFECPOINT_DEFINE(G3, SSF_EC_MAX_LIMBS);
    SSFECPOINT_DEFINE(G1p, SSF_EC_MAX_LIMBS);
    SSFECPOINT_DEFINE(G1q, SSF_EC_MAX_LIMBS);
    SSFECPOINT_DEFINE(G2p, SSF_EC_MAX_LIMBS);
    SSFECPOINT_DEFINE(NegG1, SSF_EC_MAX_LIMBS);
    SSFECPOINT_DEFINE(NegG1q, SSF_EC_MAX_LIMBS);
    SSFECPOINT_DEFINE(O, SSF_EC_MAX_LIMBS);
    SSFECPOINT_DEFINE(R, SSF_EC_MAX_LIMBS);
    SSFBN_DEFINE(k, SSF_EC_MAX_LIMBS);
    SSFBN_DEFINE(x, SSF_EC_MAX_LIMBS);
    SSFBN_DEFINE(y, SSF_EC_MAX_LIMBS);
    uint32_t i;

    SSF_REQUIRE(c != NULL);

    /* Affine G, 2G, 3G from the scalar mul; Jacobian copies with Z = 5, 11, 7 */
    SSFECPointFromAffine(&G1, &c->gx, &c->gy, curve);
    for (i = 2u; i <= 3u; i++)
    {
        SSFBNSetUint32(&k, i, c->limbs);
        SSFECScalarMul(&R, &k, &G1, curve);
        SSF_ASSERT(SSFECPointToAffine(&x, &y, &R, curve));
        SSFECPointFromAffine((i == 2u) ? &G2 : &G3, &x, &y, curve);
    }
    _ECUTRescale(&G1p, &G1, 5u, curve);
    _ECUTRescale(&G1q, &G1, 11u, curve);
    _ECUTRescale(&G2p, &G2, 7u, curve);
    _ECUTNegate(&NegG1, &G1, curve);
    _ECUTNegate(&NegG1q, &G1q, curve);
    SSFECPointSetIdentity(&O, curve);
    SSF_ASSERT(SSFBNIsOne(&G1p.z) == false);
    SSF_ASSERT(SSFBNIsOne(&G2p.z) == false);

    /* Full add (both operands Jacobian, Z != 1) */
    SSFECPointAdd(&R, &G1p, &G2p, curve);
    _ECUTAssertSamePoint(&R, &G3, curve);
    SSFECPointAdd(&R, &G1p, &G1q, curve);
    _ECUTAssertSamePoint(&R, &G2, curve);
    SSFECPointAdd(&R, &G1p, &NegG1q, curve);
    _ECUTAssertSamePoint(&R, &O, curve);
    SSFECPointAdd(&R, &G1p, &O, curve);
    _ECUTAssertSamePoint(&R, &G1, curve);
    SSFECPointAdd(&R, &O, &G2p, curve);
    _ECUTAssertSamePoint(&R, &G2, curve);
    SSFECPointAdd(&R, &O, &O, curve);
    _ECUTAssertSamePoint(&R, &O, curve);
    _ECUTCopyPoint(&R, &G1p);
    SSFECPointAdd(&R, &R, &G2p, curve);
    _ECUTAssertSamePoint(&R, &G3, curve);
    _ECUTCopyPoint(&R, &G2p);
    SSFECPointAdd(&R, &G1p, &R, curve);
    _ECUTAssertSamePoint(&R, &G3, curve);

    /* Mixed add (q affine or identity) */
    _SSFECPointAddMixedForTest(&R, &G2p, &G1, curve);
    _ECUTAssertSamePoint(&R, &G3, curve);
    _SSFECPointAddMixedForTest(&R, &G1p, &G1, curve);
    _ECUTAssertSamePoint(&R, &G2, curve);
    _SSFECPointAddMixedForTest(&R, &G1p, &NegG1, curve);
    _ECUTAssertSamePoint(&R, &O, curve);
    _SSFECPointAddMixedForTest(&R, &G1p, &O, curve);
    _ECUTAssertSamePoint(&R, &G1, curve);
    _SSFECPointAddMixedForTest(&R, &O, &G1, curve);
    _ECUTAssertSamePoint(&R, &G1, curve);
    _SSFECPointAddMixedForTest(&R, &O, &O, curve);
    _ECUTAssertSamePoint(&R, &O, curve);
    _ECUTCopyPoint(&R, &G2p);
    _SSFECPointAddMixedForTest(&R, &R, &G1, curve);
    _ECUTAssertSamePoint(&R, &G3, curve);

    /* No-double add (q affine or identity, never p == q) */
    _SSFECPointAddMixedNoDoubleForTest(&R, &G2p, &G1, curve);
    _ECUTAssertSamePoint(&R, &G3, curve);
    _SSFECPointAddMixedNoDoubleForTest(&R, &G1p, &NegG1, curve);
    _ECUTAssertSamePoint(&R, &O, curve);
    _SSFECPointAddMixedNoDoubleForTest(&R, &G1p, &O, curve);
    _ECUTAssertSamePoint(&R, &G1, curve);
    _SSFECPointAddMixedNoDoubleForTest(&R, &O, &G1, curve);
    _ECUTAssertSamePoint(&R, &G1, curve);
    _SSFECPointAddMixedNoDoubleForTest(&R, &O, &O, curve);
    _ECUTAssertSamePoint(&R, &O, curve);
    _ECUTCopyPoint(&R, &G2p);
    _SSFECPointAddMixedNoDoubleForTest(&R, &R, &G1, curve);
    _ECUTAssertSamePoint(&R, &G3, curve);
}

void SSFECUnitTest(void)
{
    /* SSFECPOINT_DEFINE leaves storage uninitialized; unit-test builds fill it with a pattern */
    {
        uint16_t i;
        SSFECPOINT_DEFINE(fp, 4u);

        SSF_ASSERT(fp.x.cap == 4u);
        SSF_ASSERT(fp.y.cap == 4u);
        SSF_ASSERT(fp.z.cap == 4u);
        for (i = 0; i < 4u; i++)
        {
            SSF_ASSERT(fp_x_storage[i] == SSF_BN_UT_UNINIT_FILL);
            SSF_ASSERT(fp_y_storage[i] == SSF_BN_UT_UNINIT_FILL);
            SSF_ASSERT(fp_z_storage[i] == SSF_BN_UT_UNINIT_FILL);
        }
    }

    /* ---- ECC item 3: comb select of mask = sum of [2^(j*d)] G over its bits; 0 -> (0, 0) ---- */
#if (SSF_EC_CONFIG_FIXED_BASE_P256 == 1) || (SSF_EC_CONFIG_FIXED_BASE_P384 == 1)
    {
        static const SSFECCurve_t curves[2] = { SSF_EC_CURVE_P256, SSF_EC_CURVE_P384 };
        static const bool built[2] = { (SSF_EC_CONFIG_FIXED_BASE_P256 == 1),
                                       (SSF_EC_CONFIG_FIXED_BASE_P384 == 1) };
        SSFECPOINT_DEFINE(picked, SSF_EC_MAX_LIMBS);
        SSFECPOINT_DEFINE(G, SSF_EC_MAX_LIMBS);
        SSFECPOINT_DEFINE(R, SSF_EC_MAX_LIMBS);
        SSFBN_DEFINE(s, SSF_EC_MAX_LIMBS);
        SSFBN_DEFINE(ex, SSF_EC_MAX_LIMBS);
        SSFBN_DEFINE(ey, SSF_EC_MAX_LIMBS);
        uint32_t mask;
        uint32_t j;
        uint16_t ci;

        for (ci = 0u; ci < 2u; ci++)
        {
            const SSFECCurveParams_t *c;
            uint32_t d;

            /* Is this curve's comb table compiled in? */
            if (!built[ci]) continue;
            c = SSFECGetCurveParams(curves[ci]);
            SSF_ASSERT(c != NULL);
            d = ((c->bytes * 8u) + SSF_EC_FIXED_BASE_COMB_H - 1u) / SSF_EC_FIXED_BASE_COMB_H;
            SSFECPointFromAffine(&G, &c->gx, &c->gy, curves[ci]);
            for (mask = 0u; mask < (1u << SSF_EC_FIXED_BASE_COMB_H); mask++)
            {
                /* Fill picked with garbage first: the select must overwrite every word */
                memset(picked.x.limbs, 0xA5, (size_t)picked.x.cap * sizeof(SSFBNLimb_t));
                memset(picked.y.limbs, 0x5A, (size_t)picked.y.cap * sizeof(SSFBNLimb_t));
                _SSFECCombSelectForTest(&picked, curves[ci], mask);
                SSF_ASSERT(picked.x.len == c->limbs);
                SSF_ASSERT(picked.y.len == c->limbs);

                /* Is the mask 0 (no entry: the runtime discards that add)? */
                if (mask == 0u)
                {
                    /* Yes, the select gives (0, 0) */
                    SSF_ASSERT(SSFBNIsZero(&picked.x));
                    SSF_ASSERT(SSFBNIsZero(&picked.y));
                    continue;
                }

                /* No, expected = [sum of 2^(j*d) over set bits j] G by the generic scalar mul */
                SSFBNSetZero(&s, c->limbs);
                for (j = 0u; j < SSF_EC_FIXED_BASE_COMB_H; j++)
                {
                    /* Is strip j in the mask? */
                    if ((mask & (1u << j)) != 0u) SSFBNSetBit(&s, j * d);
                }
                SSFECScalarMul(&R, &s, &G, curves[ci]);
                SSF_ASSERT(SSFECPointToAffine(&ex, &ey, &R, curves[ci]));
                SSF_ASSERT(SSFBNCmp(&picked.x, &ex) == 0);
                SSF_ASSERT(SSFBNCmp(&picked.y, &ey) == 0);
            }
            /* Mask 1 is the generator G */
            _SSFECCombSelectForTest(&picked, curves[ci], 1u);
            SSF_ASSERT(SSFBNCmp(&picked.x, &c->gx) == 0);
            SSF_ASSERT(SSFBNCmp(&picked.y, &c->gy) == 0);
        }
    }
#endif

    /* ---- Generator G matches SP 800-186 3.2.1.3 / 3.2.1.4 ---- */
    {
        uint8_t got[48];
#if SSF_EC_CONFIG_ENABLE_P256 == 1
        static const uint8_t p256Gx[32] = {
            0x6B, 0x17, 0xD1, 0xF2, 0xE1, 0x2C, 0x42, 0x47, 0xF8, 0xBC, 0xE6, 0xE5, 0x63, 0xA4,
            0x40, 0xF2, 0x77, 0x03, 0x7D, 0x81, 0x2D, 0xEB, 0x33, 0xA0, 0xF4, 0xA1, 0x39, 0x45,
            0xD8, 0x98, 0xC2, 0x96 };
        static const uint8_t p256Gy[32] = {
            0x4F, 0xE3, 0x42, 0xE2, 0xFE, 0x1A, 0x7F, 0x9B, 0x8E, 0xE7, 0xEB, 0x4A, 0x7C, 0x0F,
            0x9E, 0x16, 0x2B, 0xCE, 0x33, 0x57, 0x6B, 0x31, 0x5E, 0xCE, 0xCB, 0xB6, 0x40, 0x68,
            0x37, 0xBF, 0x51, 0xF5 };
        const SSFECCurveParams_t *c256 = SSFECGetCurveParams(SSF_EC_CURVE_P256);

        SSF_ASSERT(SSFBNToBytes(&c256->gx, got, 32u));
        SSF_ASSERT(memcmp(got, p256Gx, 32u) == 0);
        SSF_ASSERT(SSFBNToBytes(&c256->gy, got, 32u));
        SSF_ASSERT(memcmp(got, p256Gy, 32u) == 0);
#endif
#if SSF_EC_CONFIG_ENABLE_P384 == 1
        static const uint8_t p384Gx[48] = {
            0xAA, 0x87, 0xCA, 0x22, 0xBE, 0x8B, 0x05, 0x37, 0x8E, 0xB1, 0xC7, 0x1E, 0xF3, 0x20,
            0xAD, 0x74, 0x6E, 0x1D, 0x3B, 0x62, 0x8B, 0xA7, 0x9B, 0x98, 0x59, 0xF7, 0x41, 0xE0,
            0x82, 0x54, 0x2A, 0x38, 0x55, 0x02, 0xF2, 0x5D, 0xBF, 0x55, 0x29, 0x6C, 0x3A, 0x54,
            0x5E, 0x38, 0x72, 0x76, 0x0A, 0xB7 };
        static const uint8_t p384Gy[48] = {
            0x36, 0x17, 0xDE, 0x4A, 0x96, 0x26, 0x2C, 0x6F, 0x5D, 0x9E, 0x98, 0xBF, 0x92, 0x92,
            0xDC, 0x29, 0xF8, 0xF4, 0x1D, 0xBD, 0x28, 0x9A, 0x14, 0x7C, 0xE9, 0xDA, 0x31, 0x13,
            0xB5, 0xF0, 0xB8, 0xC0, 0x0A, 0x60, 0xB1, 0xCE, 0x1D, 0x7E, 0x81, 0x9D, 0x7A, 0x43,
            0x1D, 0x7C, 0x90, 0xEA, 0x0E, 0x5F };
        const SSFECCurveParams_t *c384 = SSFECGetCurveParams(SSF_EC_CURVE_P384);

        SSF_ASSERT(SSFBNToBytes(&c384->gx, got, 48u));
        SSF_ASSERT(memcmp(got, p384Gx, 48u) == 0);
        SSF_ASSERT(SSFBNToBytes(&c384->gy, got, 48u));
        SSF_ASSERT(memcmp(got, p384Gy, 48u) == 0);
#endif
        (void)got;
    }

    /* ---- ToAffine wipes zInv, zInv2, zInv3 on every return ---- */
#if SSF_EC_CONFIG_ENABLE_P256 == 1
    _ECUTToAffineAudit(SSF_EC_CURVE_P256);
    _ECUTAddCases(SSF_EC_CURVE_P256);
#endif
#if SSF_EC_CONFIG_ENABLE_P384 == 1
    _ECUTToAffineAudit(SSF_EC_CURVE_P384);
    _ECUTAddCases(SSF_EC_CURVE_P384);
#endif

#if SSF_EC_OSSL_VERIFY == 1
    /* OpenSSL EC cross-check runs first so any disagreement surfaces before self-tests. */
    SSF_UT_PRINTF("--- ssfec OpenSSL cross-check ---\n");
#if SSF_EC_CONFIG_ENABLE_P256 == 1
    _ECVerifyAtCurve(SSF_EC_CURVE_P256, 20u);
#endif
#if SSF_EC_CONFIG_ENABLE_P384 == 1
    _ECVerifyAtCurve(SSF_EC_CURVE_P384, 12u);
#endif
    SSF_UT_PRINTF("--- end OpenSSL cross-check ---\n");
#endif
#if SSF_CONFIG_BN_UNIT_TEST == 1
    /* ---- BN-O8: curve p is the NIST prime storage, so ModMulNIST makes no prime compare ---- */
    {
        SSFBN_DEFINE(kBN, SSF_EC_MAX_LIMBS);
        SSFECPOINT_DEFINE(R, SSF_EC_MAX_LIMBS);
        SSFECPOINT_DEFINE(G, SSF_EC_MAX_LIMBS);
        const SSFECCurveParams_t *c;

#if SSF_EC_CONFIG_ENABLE_P256 == 1
        c = SSFECGetCurveParams(SSF_EC_CURVE_P256);
        SSF_ASSERT(c->p.limbs == SSFBNNistP256.limbs);
        SSFECPointFromAffine(&G, &c->gx, &c->gy, SSF_EC_CURVE_P256);
        SSFBNSetUint32(&kBN, 0x12345u, c->limbs);
        _ssfbnNistPrimeCmps = 0u;
        SSFECScalarMul(&R, &kBN, &G, SSF_EC_CURVE_P256);
        SSF_ASSERT(_ssfbnNistPrimeCmps == 0u);
#endif /* SSF_EC_CONFIG_ENABLE_P256 */
#if SSF_EC_CONFIG_ENABLE_P384 == 1
        c = SSFECGetCurveParams(SSF_EC_CURVE_P384);
        SSF_ASSERT(c->p.limbs == SSFBNNistP384.limbs);
        SSFECPointFromAffine(&G, &c->gx, &c->gy, SSF_EC_CURVE_P384);
        SSFBNSetUint32(&kBN, 0x12345u, c->limbs);
        _ssfbnNistPrimeCmps = 0u;
        SSFECScalarMul(&R, &kBN, &G, SSF_EC_CURVE_P384);
        SSF_ASSERT(_ssfbnNistPrimeCmps == 0u);
#endif /* SSF_EC_CONFIG_ENABLE_P384 */
    }
#endif /* SSF_CONFIG_BN_UNIT_TEST */
#if SSF_EC_CONFIG_ENABLE_P256 == 1
    /* ---- P-256: generator is on curve ---- */
    {
        const SSFECCurveParams_t *c = SSFECGetCurveParams(SSF_EC_CURVE_P256);
        SSFECPOINT_DEFINE(G, SSF_EC_MAX_LIMBS);

        SSF_ASSERT(c != NULL);
        SSFECPointFromAffine(&G, &c->gx, &c->gy, SSF_EC_CURVE_P256);
        SSF_ASSERT(SSFECPointOnCurve(&G, SSF_EC_CURVE_P256) == true);
        SSF_ASSERT(SSFECPointValidate(&G, SSF_EC_CURVE_P256) == true);
        SSF_ASSERT(SSFECPointIsIdentity(&G) == false);
    }

    /* ---- P-256: identity handling ---- */
    {
        SSFECPOINT_DEFINE(O, SSF_EC_MAX_LIMBS);

        SSFECPointSetIdentity(&O, SSF_EC_CURVE_P256);
        SSF_ASSERT(SSFECPointIsIdentity(&O) == true);
    }

    /* ---- P-256: SEC 1 encode/decode roundtrip of generator ---- */
    {
        const SSFECCurveParams_t *c = SSFECGetCurveParams(SSF_EC_CURVE_P256);
        SSFECPOINT_DEFINE(G, SSF_EC_MAX_LIMBS);
        SSFECPOINT_DEFINE(G2, SSF_EC_MAX_LIMBS);
        uint8_t enc[SSF_EC_MAX_ENCODED_SIZE];
        size_t encLen;

        SSFECPointFromAffine(&G, &c->gx, &c->gy, SSF_EC_CURVE_P256);
        SSF_ASSERT(SSFECPointEncode(&G, SSF_EC_CURVE_P256, enc, sizeof(enc), &encLen) == true);
        SSF_ASSERT(encLen == 65u);
        SSF_ASSERT(enc[0] == 0x04u);

        SSF_ASSERT(SSFECPointDecode(&G2, SSF_EC_CURVE_P256, enc, encLen) == true);
        {
            SSFBN_DEFINE(x1, SSF_EC_MAX_LIMBS);
            SSFBN_DEFINE(y1, SSF_EC_MAX_LIMBS);
            SSFBN_DEFINE(x2, SSF_EC_MAX_LIMBS);
            SSFBN_DEFINE(y2, SSF_EC_MAX_LIMBS);
            SSF_ASSERT(SSFECPointToAffine(&x1, &y1, &G, SSF_EC_CURVE_P256) == true);
            SSF_ASSERT(SSFECPointToAffine(&x2, &y2, &G2, SSF_EC_CURVE_P256) == true);
            SSF_ASSERT(SSFBNCmp(&x1, &x2) == 0);
            SSF_ASSERT(SSFBNCmp(&y1, &y2) == 0);
        }
    }

    /* ---- P-256: invalid point rejection ---- */
    {
        uint8_t bad[65];
        SSFECPOINT_DEFINE(pt, SSF_EC_MAX_LIMBS);

        /* All zeros (not on curve) */
        memset(bad, 0, sizeof(bad));
        bad[0] = 0x04u;
        SSF_ASSERT(SSFECPointDecode(&pt, SSF_EC_CURVE_P256, bad, 65) == false);

        /* Wrong format byte */
        bad[0] = 0x05u;
        SSF_ASSERT(SSFECPointDecode(&pt, SSF_EC_CURVE_P256, bad, 65) == false);

        /* Wrong length */
        bad[0] = 0x04u;
        SSF_ASSERT(SSFECPointDecode(&pt, SSF_EC_CURVE_P256, bad, 64) == false);
    }

    /* ---- P-256: SEC1 v2 2.3.3 rejection of all non-0x04 forms (compressed/hybrid/inf) ---- */
    {
        const SSFECCurveParams_t *c = SSFECGetCurveParams(SSF_EC_CURVE_P256);
        SSFECPOINT_DEFINE(G, SSF_EC_MAX_LIMBS);
        SSFECPOINT_DEFINE(decoded, SSF_EC_MAX_LIMBS);
        uint8_t enc[65];
        size_t encLen;

        /* Get a valid uncompressed encoding of G to lift X / X||Y from. */
        SSFECPointFromAffine(&G, &c->gx, &c->gy, SSF_EC_CURVE_P256);
        SSF_ASSERT(SSFECPointEncode(&G, SSF_EC_CURVE_P256, enc, sizeof(enc), &encLen) == true);
        SSF_ASSERT(encLen == 65u);

        /* (1) Compressed even (0x02 || X, length 33). */
        {
            uint8_t comp[33];
            comp[0] = 0x02u;
            memcpy(&comp[1], &enc[1], c->bytes);
            SSF_ASSERT(SSFECPointDecode(&decoded, SSF_EC_CURVE_P256, comp, sizeof(comp)) == false);
        }

        /* (2) Compressed odd (0x03 || X, length 33). */
        {
            uint8_t comp[33];
            comp[0] = 0x03u;
            memcpy(&comp[1], &enc[1], c->bytes);
            SSF_ASSERT(SSFECPointDecode(&decoded, SSF_EC_CURVE_P256, comp, sizeof(comp)) == false);
        }

        /* (3) Hybrid even (0x06 || X || Y, length 65). Even though X||Y is valid, format reject. */
        {
            uint8_t hyb[65];
            memcpy(hyb, enc, sizeof(hyb));
            hyb[0] = 0x06u;
            SSF_ASSERT(SSFECPointDecode(&decoded, SSF_EC_CURVE_P256, hyb, sizeof(hyb)) == false);
        }

        /* (4) Hybrid odd (0x07 || X || Y, length 65). */
        {
            uint8_t hyb[65];
            memcpy(hyb, enc, sizeof(hyb));
            hyb[0] = 0x07u;
            SSF_ASSERT(SSFECPointDecode(&decoded, SSF_EC_CURVE_P256, hyb, sizeof(hyb)) == false);
        }

        /* (5) Point at infinity (0x00, length 1). SSF should reject the encoding entirely. */
        {
            uint8_t infBuf[1] = { 0x00u };
            SSF_ASSERT(SSFECPointDecode(&decoded, SSF_EC_CURVE_P256, infBuf, 1u) == false);
        }

        /* (6) Compressed-format length (33) with a 0x04 prefix must be rejected. */
        {
            uint8_t comp[33];
            comp[0] = 0x04u;
            memcpy(&comp[1], &enc[1], c->bytes);
            SSF_ASSERT(SSFECPointDecode(&decoded, SSF_EC_CURVE_P256, comp, sizeof(comp)) == false);
        }

        /* (7) Other arbitrary nonsense prefixes (0x01, 0x08, 0xFF) -- all rejected at any size. */
        {
            uint8_t nonsense[65];
            const uint8_t bad_prefixes[] = { 0x01u, 0x08u, 0xFFu };
            size_t pi;
            memcpy(nonsense, enc, sizeof(nonsense));
            for (pi = 0; pi < (sizeof(bad_prefixes) / sizeof(bad_prefixes[0])); pi++)
            {
                nonsense[0] = bad_prefixes[pi];
                SSF_ASSERT(SSFECPointDecode(&decoded, SSF_EC_CURVE_P256,
                                            nonsense, sizeof(nonsense)) == false);
            }
        }
    }

    /* ---- P-256: Z = p (non-zero, non-one, not invertible) makes the validators fail ---- */
    {
        const SSFECCurveParams_t *c = SSFECGetCurveParams(SSF_EC_CURVE_P256);
        SSFECPOINT_DEFINE(badPt, SSF_EC_MAX_LIMBS);

        SSFBNSetUint32(&badPt.x, 1u, c->limbs);
        SSFBNSetUint32(&badPt.y, 1u, c->limbs);
        SSFBNCopy(&badPt.z, &c->p); /* Z = p => non-zero, non-one, ModInv(Z, p) fails */

        SSF_ASSERT(SSFECPointOnCurve(&badPt, SSF_EC_CURVE_P256) == false);
        SSF_ASSERT(SSFECPointValidate(&badPt, SSF_EC_CURVE_P256) == false);
    }

#if SSF_EC_CONFIG_ENABLE_P384 == 1
    /* ---- P-384: SEC1 format-specific rejection (mirror of P-256) ---- */
    {
        const SSFECCurveParams_t *c = SSFECGetCurveParams(SSF_EC_CURVE_P384);
        SSFECPOINT_DEFINE(G, SSF_EC_MAX_LIMBS);
        SSFECPOINT_DEFINE(decoded, SSF_EC_MAX_LIMBS);
        uint8_t enc[97]; /* 1 + 2*48 */
        size_t encLen;

        SSFECPointFromAffine(&G, &c->gx, &c->gy, SSF_EC_CURVE_P384);
        SSF_ASSERT(SSFECPointEncode(&G, SSF_EC_CURVE_P384, enc, sizeof(enc), &encLen) == true);
        SSF_ASSERT(encLen == 97u);

        /* Compressed even/odd (length 49). */
        {
            uint8_t comp[49];
            memcpy(&comp[1], &enc[1], c->bytes);
            comp[0] = 0x02u;
            SSF_ASSERT(SSFECPointDecode(&decoded, SSF_EC_CURVE_P384, comp, sizeof(comp)) == false);
            comp[0] = 0x03u;
            SSF_ASSERT(SSFECPointDecode(&decoded, SSF_EC_CURVE_P384, comp, sizeof(comp)) == false);
        }

        /* Hybrid even/odd (length 97). */
        {
            uint8_t hyb[97];
            memcpy(hyb, enc, sizeof(hyb));
            hyb[0] = 0x06u;
            SSF_ASSERT(SSFECPointDecode(&decoded, SSF_EC_CURVE_P384, hyb, sizeof(hyb)) == false);
            hyb[0] = 0x07u;
            SSF_ASSERT(SSFECPointDecode(&decoded, SSF_EC_CURVE_P384, hyb, sizeof(hyb)) == false);
        }

        /* Infinity. */
        {
            uint8_t infBuf[1] = { 0x00u };
            SSF_ASSERT(SSFECPointDecode(&decoded, SSF_EC_CURVE_P384, infBuf, 1u) == false);
        }
    }
#endif /* SSF_EC_CONFIG_ENABLE_P384 */

    /* ---- P-256: 1 * G = G ---- */
    {
        const SSFECCurveParams_t *c = SSFECGetCurveParams(SSF_EC_CURVE_P256);
        SSFECPOINT_DEFINE(G, SSF_EC_MAX_LIMBS);
        SSFECPOINT_DEFINE(R, SSF_EC_MAX_LIMBS);
        SSFBN_DEFINE(one, SSF_EC_MAX_LIMBS);
        SSFBN_DEFINE(rx, SSF_EC_MAX_LIMBS);
        SSFBN_DEFINE(ry, SSF_EC_MAX_LIMBS);

        SSFECPointFromAffine(&G, &c->gx, &c->gy, SSF_EC_CURVE_P256);
        SSFBNSetUint32(&one, 1u, c->limbs);
        SSFECScalarMul(&R, &one, &G, SSF_EC_CURVE_P256);

        SSF_ASSERT(SSFECPointToAffine(&rx, &ry, &R, SSF_EC_CURVE_P256) == true);
        SSF_ASSERT(SSFBNCmp(&rx, &c->gx) == 0);
        SSF_ASSERT(SSFBNCmp(&ry, &c->gy) == 0);
    }

    /* ---- P-256: G + G = 2 * G consistency ---- */
    {
        const SSFECCurveParams_t *c = SSFECGetCurveParams(SSF_EC_CURVE_P256);
        SSFECPOINT_DEFINE(G, SSF_EC_MAX_LIMBS);
        SSFECPOINT_DEFINE(sum, SSF_EC_MAX_LIMBS);
        SSFECPOINT_DEFINE(dbl, SSF_EC_MAX_LIMBS);
        SSFBN_DEFINE(two, SSF_EC_MAX_LIMBS);
        SSFBN_DEFINE(sx, SSF_EC_MAX_LIMBS);
        SSFBN_DEFINE(sy, SSF_EC_MAX_LIMBS);
        SSFBN_DEFINE(dx, SSF_EC_MAX_LIMBS);
        SSFBN_DEFINE(dy, SSF_EC_MAX_LIMBS);

        SSFECPointFromAffine(&G, &c->gx, &c->gy, SSF_EC_CURVE_P256);

        /* sum = G + G */
        SSFECPointAdd(&sum, &G, &G, SSF_EC_CURVE_P256);

        /* dbl = 2 * G */
        SSFBNSetUint32(&two, 2u, c->limbs);
        SSFECScalarMul(&dbl, &two, &G, SSF_EC_CURVE_P256);

        SSF_ASSERT(SSFECPointToAffine(&sx, &sy, &sum, SSF_EC_CURVE_P256) == true);
        SSF_ASSERT(SSFECPointToAffine(&dx, &dy, &dbl, SSF_EC_CURVE_P256) == true);
        SSF_ASSERT(SSFBNCmp(&sx, &dx) == 0);
        SSF_ASSERT(SSFBNCmp(&sy, &dy) == 0);
    }

    /* ---- P-256: n * G = identity (order verification) ---- */
    {
        const SSFECCurveParams_t *c = SSFECGetCurveParams(SSF_EC_CURVE_P256);
        SSFECPOINT_DEFINE(G, SSF_EC_MAX_LIMBS);
        SSFECPOINT_DEFINE(R, SSF_EC_MAX_LIMBS);

        SSFECPointFromAffine(&G, &c->gx, &c->gy, SSF_EC_CURVE_P256);
        SSFECScalarMul(&R, &c->n, &G, SSF_EC_CURVE_P256);
        SSF_ASSERT(SSFECPointIsIdentity(&R) == true);
    }

    /* ---- P-256: SSFECScalarMul edge cases (window boundaries for windowed impl) ---- */
    {
        const SSFECCurveParams_t *c = SSFECGetCurveParams(SSF_EC_CURVE_P256);
        SSFECPOINT_DEFINE(G,    SSF_EC_MAX_LIMBS);
        SSFECPOINT_DEFINE(R,    SSF_EC_MAX_LIMBS);
        SSFECPOINT_DEFINE(Acc,  SSF_EC_MAX_LIMBS);
        SSFBN_DEFINE(k, SSF_EC_MAX_LIMBS);
        SSFBN_DEFINE(rx, SSF_EC_MAX_LIMBS);
        SSFBN_DEFINE(ry, SSF_EC_MAX_LIMBS);
        SSFBN_DEFINE(ax, SSF_EC_MAX_LIMBS);
        SSFBN_DEFINE(ay, SSF_EC_MAX_LIMBS);
        uint32_t small_k;

        SSFECPointFromAffine(&G, &c->gx, &c->gy, SSF_EC_CURVE_P256);

        /* k = 0 -> identity */
        SSFBNSetZero(&k, c->limbs);
        SSFECScalarMul(&R, &k, &G, SSF_EC_CURVE_P256);
        SSF_ASSERT(SSFECPointIsIdentity(&R) == true);

        /* k = 1 -> G */
        SSFBNSetUint32(&k, 1u, c->limbs);
        SSFECScalarMul(&R, &k, &G, SSF_EC_CURVE_P256);
        SSF_ASSERT(SSFECPointToAffine(&rx, &ry, &R, SSF_EC_CURVE_P256) == true);
        SSF_ASSERT(SSFBNCmp(&rx, &c->gx) == 0);
        SSF_ASSERT(SSFBNCmp(&ry, &c->gy) == 0);

        /* [small_k]G via ScalarMul must match repeated adds across 4-bit window boundaries. */
        {
            const uint32_t edges[] = { 2u, 3u, 15u, 16u, 17u, 31u, 32u, 33u };
            size_t ei;
            for (ei = 0; ei < (sizeof(edges) / sizeof(edges[0])); ei++)
            {
                uint32_t step;
                small_k = edges[ei];

                /* Acc = small_k * G via repeated addition. */
                SSFBNCopy(&Acc.x, &G.x); SSFBNCopy(&Acc.y, &G.y); SSFBNCopy(&Acc.z, &G.z);
                for (step = 1u; step < small_k; step++)
                {
                    SSFECPointAdd(&Acc, &Acc, &G, SSF_EC_CURVE_P256);
                }

                /* R = small_k * G via SSFECScalarMul. */
                SSFBNSetUint32(&k, small_k, c->limbs);
                SSFECScalarMul(&R, &k, &G, SSF_EC_CURVE_P256);

                SSF_ASSERT(SSFECPointToAffine(&rx, &ry, &R,   SSF_EC_CURVE_P256) == true);
                SSF_ASSERT(SSFECPointToAffine(&ax, &ay, &Acc, SSF_EC_CURVE_P256) == true);
                SSF_ASSERT(SSFBNCmp(&rx, &ax) == 0);
                SSF_ASSERT(SSFBNCmp(&ry, &ay) == 0);
            }
        }
    }

    /* ---- P-256: G + identity = G ---- */
    {
        const SSFECCurveParams_t *c = SSFECGetCurveParams(SSF_EC_CURVE_P256);
        SSFECPOINT_DEFINE(G, SSF_EC_MAX_LIMBS);
        SSFECPOINT_DEFINE(O, SSF_EC_MAX_LIMBS);
        SSFECPOINT_DEFINE(R, SSF_EC_MAX_LIMBS);
        SSFBN_DEFINE(rx, SSF_EC_MAX_LIMBS);
        SSFBN_DEFINE(ry, SSF_EC_MAX_LIMBS);

        SSFECPointFromAffine(&G, &c->gx, &c->gy, SSF_EC_CURVE_P256);
        SSFECPointSetIdentity(&O, SSF_EC_CURVE_P256);
        SSFECPointAdd(&R, &G, &O, SSF_EC_CURVE_P256);

        SSF_ASSERT(SSFECPointToAffine(&rx, &ry, &R, SSF_EC_CURVE_P256) == true);
        SSF_ASSERT(SSFBNCmp(&rx, &c->gx) == 0);
        SSF_ASSERT(SSFBNCmp(&ry, &c->gy) == 0);
    }

    /* ---- P-256: identity + G = G (z1==0 cascade override) ---- */
    {
        const SSFECCurveParams_t *c = SSFECGetCurveParams(SSF_EC_CURVE_P256);
        SSFECPOINT_DEFINE(G, SSF_EC_MAX_LIMBS);
        SSFECPOINT_DEFINE(O, SSF_EC_MAX_LIMBS);
        SSFECPOINT_DEFINE(R, SSF_EC_MAX_LIMBS);
        SSFBN_DEFINE(rx, SSF_EC_MAX_LIMBS);
        SSFBN_DEFINE(ry, SSF_EC_MAX_LIMBS);

        SSFECPointFromAffine(&G, &c->gx, &c->gy, SSF_EC_CURVE_P256);
        SSFECPointSetIdentity(&O, SSF_EC_CURVE_P256);
        SSFECPointAdd(&R, &O, &G, SSF_EC_CURVE_P256);

        SSF_ASSERT(SSFECPointToAffine(&rx, &ry, &R, SSF_EC_CURVE_P256) == true);
        SSF_ASSERT(SSFBNCmp(&rx, &c->gx) == 0);
        SSF_ASSERT(SSFBNCmp(&ry, &c->gy) == 0);
    }

    /* ---- P-256: identity + identity = identity (both z==0 cascade) ---- */
    {
        SSFECPOINT_DEFINE(O1, SSF_EC_MAX_LIMBS);
        SSFECPOINT_DEFINE(O2, SSF_EC_MAX_LIMBS);
        SSFECPOINT_DEFINE(R, SSF_EC_MAX_LIMBS);

        SSFECPointSetIdentity(&O1, SSF_EC_CURVE_P256);
        SSFECPointSetIdentity(&O2, SSF_EC_CURVE_P256);
        SSFECPointAdd(&R, &O1, &O2, SSF_EC_CURVE_P256);
        SSF_ASSERT(SSFECPointIsIdentity(&R) == true);
    }

    /* ---- P-256: G + (-G) = identity (H==0, R!=0 cascade -- P + -Q case) ---- */
    {
        const SSFECCurveParams_t *c = SSFECGetCurveParams(SSF_EC_CURVE_P256);
        SSFECPOINT_DEFINE(G, SSF_EC_MAX_LIMBS);
        SSFECPOINT_DEFINE(negG, SSF_EC_MAX_LIMBS);
        SSFECPOINT_DEFINE(R, SSF_EC_MAX_LIMBS);
        SSFBN_DEFINE(negY, SSF_EC_MAX_LIMBS);

        SSFECPointFromAffine(&G, &c->gx, &c->gy, SSF_EC_CURVE_P256);
        /* -G = (gx, p - gy, 1) */
        SSFBNSub(&negY, &c->p, &c->gy);
        SSFECPointFromAffine(&negG, &c->gx, &negY, SSF_EC_CURVE_P256);
        SSFECPointAdd(&R, &G, &negG, SSF_EC_CURVE_P256);
        SSF_ASSERT(SSFECPointIsIdentity(&R) == true);
    }

    /* ---- P-256: G + G = 2G via Add must equal Double(G) (H==0, R==0 cascade) ---- */
    {
        const SSFECCurveParams_t *c = SSFECGetCurveParams(SSF_EC_CURVE_P256);
        SSFECPOINT_DEFINE(G, SSF_EC_MAX_LIMBS);
        SSFECPOINT_DEFINE(viaAdd, SSF_EC_MAX_LIMBS);
        SSFECPOINT_DEFINE(viaScalar, SSF_EC_MAX_LIMBS);
        SSFBN_DEFINE(two, SSF_EC_MAX_LIMBS);
        SSFBN_DEFINE(addX, SSF_EC_MAX_LIMBS);
        SSFBN_DEFINE(addY, SSF_EC_MAX_LIMBS);
        SSFBN_DEFINE(scX, SSF_EC_MAX_LIMBS);
        SSFBN_DEFINE(scY, SSF_EC_MAX_LIMBS);

        SSFECPointFromAffine(&G, &c->gx, &c->gy, SSF_EC_CURVE_P256);
        SSFECPointAdd(&viaAdd, &G, &G, SSF_EC_CURVE_P256);

        SSFBNSetUint32(&two, 2u, c->limbs);
        SSFECScalarMul(&viaScalar, &two, &G, SSF_EC_CURVE_P256);

        SSF_ASSERT(SSFECPointToAffine(&addX, &addY, &viaAdd,    SSF_EC_CURVE_P256) == true);
        SSF_ASSERT(SSFECPointToAffine(&scX,  &scY,  &viaScalar, SSF_EC_CURVE_P256) == true);
        SSF_ASSERT(SSFBNCmp(&addX, &scX) == 0);
        SSF_ASSERT(SSFBNCmp(&addY, &scY) == 0);
    }

    /* ---- P-256: dual scalar mul consistency: u1*G + u2*G = (u1+u2)*G ---- */
    {
        const SSFECCurveParams_t *c = SSFECGetCurveParams(SSF_EC_CURVE_P256);
        SSFECPOINT_DEFINE(G, SSF_EC_MAX_LIMBS);
        SSFECPOINT_DEFINE(R1, SSF_EC_MAX_LIMBS);
        SSFECPOINT_DEFINE(R2, SSF_EC_MAX_LIMBS);
        SSFBN_DEFINE(u1, SSF_EC_MAX_LIMBS);
        SSFBN_DEFINE(u2, SSF_EC_MAX_LIMBS);
        SSFBN_DEFINE(uSum, SSF_EC_MAX_LIMBS);
        SSFBN_DEFINE(r1x, SSF_EC_MAX_LIMBS);
        SSFBN_DEFINE(r1y, SSF_EC_MAX_LIMBS);
        SSFBN_DEFINE(r2x, SSF_EC_MAX_LIMBS);
        SSFBN_DEFINE(r2y, SSF_EC_MAX_LIMBS);

        SSFECPointFromAffine(&G, &c->gx, &c->gy, SSF_EC_CURVE_P256);
        SSFBNSetUint32(&u1, 3u, c->limbs);
        SSFBNSetUint32(&u2, 5u, c->limbs);

        /* R1 = 3*G + 5*G via dual scalar mul */
        SSFECScalarMulDual(&R1, &u1, &G, &u2, &G, SSF_EC_CURVE_P256);

        /* R2 = 8*G via scalar mul */
        SSFBNSetUint32(&uSum, 8u, c->limbs);
        SSFECScalarMul(&R2, &uSum, &G, SSF_EC_CURVE_P256);

        SSF_ASSERT(SSFECPointToAffine(&r1x, &r1y, &R1, SSF_EC_CURVE_P256) == true);
        SSF_ASSERT(SSFECPointToAffine(&r2x, &r2y, &R2, SSF_EC_CURVE_P256) == true);
        SSF_ASSERT(SSFBNCmp(&r1x, &r2x) == 0);
        SSF_ASSERT(SSFBNCmp(&r1y, &r2y) == 0);
    }
#endif /* SSF_EC_CONFIG_ENABLE_P256 */

#if SSF_EC_CONFIG_ENABLE_P384 == 1
    /* ---- P-384: generator is on curve ---- */
    {
        const SSFECCurveParams_t *c = SSFECGetCurveParams(SSF_EC_CURVE_P384);
        SSFECPOINT_DEFINE(G, SSF_EC_MAX_LIMBS);

        SSF_ASSERT(c != NULL);
        SSFECPointFromAffine(&G, &c->gx, &c->gy, SSF_EC_CURVE_P384);
        SSF_ASSERT(SSFECPointOnCurve(&G, SSF_EC_CURVE_P384) == true);
        SSF_ASSERT(SSFECPointValidate(&G, SSF_EC_CURVE_P384) == true);
    }

    /* ---- P-384: 1 * G = G ---- */
    {
        const SSFECCurveParams_t *c = SSFECGetCurveParams(SSF_EC_CURVE_P384);
        SSFECPOINT_DEFINE(G, SSF_EC_MAX_LIMBS);
        SSFECPOINT_DEFINE(R, SSF_EC_MAX_LIMBS);
        SSFBN_DEFINE(one, SSF_EC_MAX_LIMBS);
        SSFBN_DEFINE(rx, SSF_EC_MAX_LIMBS);
        SSFBN_DEFINE(ry, SSF_EC_MAX_LIMBS);

        SSFECPointFromAffine(&G, &c->gx, &c->gy, SSF_EC_CURVE_P384);
        SSFBNSetUint32(&one, 1u, c->limbs);
        SSFECScalarMul(&R, &one, &G, SSF_EC_CURVE_P384);

        SSF_ASSERT(SSFECPointToAffine(&rx, &ry, &R, SSF_EC_CURVE_P384) == true);
        SSF_ASSERT(SSFBNCmp(&rx, &c->gx) == 0);
        SSF_ASSERT(SSFBNCmp(&ry, &c->gy) == 0);
    }

    /* ---- P-384: n * G = identity ---- */
    {
        const SSFECCurveParams_t *c = SSFECGetCurveParams(SSF_EC_CURVE_P384);
        SSFECPOINT_DEFINE(G, SSF_EC_MAX_LIMBS);
        SSFECPOINT_DEFINE(R, SSF_EC_MAX_LIMBS);

        SSFECPointFromAffine(&G, &c->gx, &c->gy, SSF_EC_CURVE_P384);
        SSFECScalarMul(&R, &c->n, &G, SSF_EC_CURVE_P384);
        SSF_ASSERT(SSFECPointIsIdentity(&R) == true);
    }

    /* ---- NIST KAT: P-384 [d]G from RFC 6979 Sec. A.2.6 (mirror of the P-256 KAT) ---- */
    {
        static const uint8_t d_bytes[] = {
            0x6Bu, 0x9Du, 0x3Du, 0xADu, 0x2Eu, 0x1Bu, 0x8Cu, 0x1Cu,
            0x05u, 0xB1u, 0x98u, 0x75u, 0xB6u, 0x65u, 0x9Fu, 0x4Du,
            0xE2u, 0x3Cu, 0x3Bu, 0x66u, 0x7Bu, 0xF2u, 0x97u, 0xBAu,
            0x9Au, 0xA4u, 0x77u, 0x40u, 0x78u, 0x71u, 0x37u, 0xD8u,
            0x96u, 0xD5u, 0x72u, 0x4Eu, 0x4Cu, 0x70u, 0xA8u, 0x25u,
            0xF8u, 0x72u, 0xC9u, 0xEAu, 0x60u, 0xD2u, 0xEDu, 0xF5u
        };
        static const uint8_t expected_x[] = {
            0xECu, 0x3Au, 0x4Eu, 0x41u, 0x5Bu, 0x4Eu, 0x19u, 0xA4u,
            0x56u, 0x86u, 0x18u, 0x02u, 0x9Fu, 0x42u, 0x7Fu, 0xA5u,
            0xDAu, 0x9Au, 0x8Bu, 0xC4u, 0xAEu, 0x92u, 0xE0u, 0x2Eu,
            0x06u, 0xAAu, 0xE5u, 0x28u, 0x6Bu, 0x30u, 0x0Cu, 0x64u,
            0xDEu, 0xF8u, 0xF0u, 0xEAu, 0x90u, 0x55u, 0x86u, 0x60u,
            0x64u, 0xA2u, 0x54u, 0x51u, 0x54u, 0x80u, 0xBCu, 0x13u
        };
        static const uint8_t expected_y[] = {
            0x80u, 0x15u, 0xD9u, 0xB7u, 0x2Du, 0x7Du, 0x57u, 0x24u,
            0x4Eu, 0xA8u, 0xEFu, 0x9Au, 0xC0u, 0xC6u, 0x21u, 0x89u,
            0x67u, 0x08u, 0xA5u, 0x93u, 0x67u, 0xF9u, 0xDFu, 0xB9u,
            0xF5u, 0x4Cu, 0xA8u, 0x4Bu, 0x3Fu, 0x1Cu, 0x9Du, 0xB1u,
            0x28u, 0x8Bu, 0x23u, 0x1Cu, 0x3Au, 0xE0u, 0xD4u, 0xFEu,
            0x73u, 0x44u, 0xFDu, 0x25u, 0x33u, 0x26u, 0x47u, 0x20u
        };
        const SSFECCurveParams_t *c = SSFECGetCurveParams(SSF_EC_CURVE_P384);
        SSFECPOINT_DEFINE(G, SSF_EC_MAX_LIMBS);
        SSFECPOINT_DEFINE(Q, SSF_EC_MAX_LIMBS);
        SSFBN_DEFINE(d, SSF_EC_MAX_LIMBS);
        SSFBN_DEFINE(qx, SSF_EC_MAX_LIMBS);
        SSFBN_DEFINE(qy, SSF_EC_MAX_LIMBS);
        SSFBN_DEFINE(expx, SSF_EC_MAX_LIMBS);
        SSFBN_DEFINE(expy, SSF_EC_MAX_LIMBS);

        SSFECPointFromAffine(&G, &c->gx, &c->gy, SSF_EC_CURVE_P384);
        SSF_ASSERT(SSFBNFromBytes(&d,    d_bytes,    sizeof(d_bytes),    c->limbs) == true);
        SSF_ASSERT(SSFBNFromBytes(&expx, expected_x, sizeof(expected_x), c->limbs) == true);
        SSF_ASSERT(SSFBNFromBytes(&expy, expected_y, sizeof(expected_y), c->limbs) == true);

        SSFECScalarMul(&Q, &d, &G, SSF_EC_CURVE_P384);
        SSF_ASSERT(SSFECPointToAffine(&qx, &qy, &Q, SSF_EC_CURVE_P384) == true);
        SSF_ASSERT(SSFBNCmp(&qx, &expx) == 0);
        SSF_ASSERT(SSFBNCmp(&qy, &expy) == 0);

#if SSF_EC_CONFIG_FIXED_BASE_P384 == 1
        SSFECScalarMulBaseP384(&Q, &d);
        SSF_ASSERT(SSFECPointToAffine(&qx, &qy, &Q, SSF_EC_CURVE_P384) == true);
        SSF_ASSERT(SSFBNCmp(&qx, &expx) == 0);
        SSF_ASSERT(SSFBNCmp(&qy, &expy) == 0);
#endif
    }

    /* ---- FIPS 186-5 PKV negative tests for P-384: coordinate out of range, off curve ---- */
    {
        const SSFECCurveParams_t *c = SSFECGetCurveParams(SSF_EC_CURVE_P384);
        SSFECPOINT_DEFINE(badPt, SSF_EC_MAX_LIMBS);
        SSFECPOINT_DEFINE(decoded, SSF_EC_MAX_LIMBS);
        SSFBN_DEFINE(badY, SSF_EC_MAX_LIMBS);
        uint8_t bad[97]; /* 1 + 2*48 for P-384 */

        /* PKV failure (2): off-curve via (G.x, G.y + 1). */
        badY.len = c->limbs;
        SSFBNCopy(&badY, &c->gy);
        (void)SSFBNAddUint32(&badY, &badY, 1u);
        SSFBNCopy(&badPt.x, &c->gx);
        SSFBNCopy(&badPt.y, &badY);
        SSFBNSetOne(&badPt.z, c->limbs);
        SSF_ASSERT(SSFECPointOnCurve(&badPt, SSF_EC_CURVE_P384) == false);
        SSF_ASSERT(SSFECPointValidate(&badPt, SSF_EC_CURVE_P384) == false);

        /* Same via SEC1 decode. */
        bad[0] = 0x04u;
        SSF_ASSERT(SSFBNToBytes(&c->gx, &bad[1],             c->bytes) == true);
        SSF_ASSERT(SSFBNToBytes(&badY,  &bad[1u + c->bytes], c->bytes) == true);
        SSF_ASSERT(SSFECPointDecode(&decoded, SSF_EC_CURVE_P384, bad, sizeof(bad)) == false);

        /* PKV failure (1): Q_x = p (out of range). */
        SSFBNCopy(&badPt.x, &c->p);
        SSFBNCopy(&badPt.y, &c->gy);
        SSFBNSetOne(&badPt.z, c->limbs);
        SSF_ASSERT(SSFECPointValidate(&badPt, SSF_EC_CURVE_P384) == false);
        SSF_ASSERT(SSFBNToBytes(&c->p,  &bad[1],             c->bytes) == true);
        SSF_ASSERT(SSFBNToBytes(&c->gy, &bad[1u + c->bytes], c->bytes) == true);
        SSF_ASSERT(SSFECPointDecode(&decoded, SSF_EC_CURVE_P384, bad, sizeof(bad)) == false);

        /* PKV failure (1): Q_y = p (out of range). */
        SSFBNCopy(&badPt.x, &c->gx);
        SSFBNCopy(&badPt.y, &c->p);
        SSFBNSetOne(&badPt.z, c->limbs);
        SSF_ASSERT(SSFECPointValidate(&badPt, SSF_EC_CURVE_P384) == false);
        SSF_ASSERT(SSFBNToBytes(&c->gx, &bad[1],             c->bytes) == true);
        SSF_ASSERT(SSFBNToBytes(&c->p,  &bad[1u + c->bytes], c->bytes) == true);
        SSF_ASSERT(SSFECPointDecode(&decoded, SSF_EC_CURVE_P384, bad, sizeof(bad)) == false);

        /* PKV failure (2): all-zeros (0, 0) -- not on curve. */
        memset(bad, 0, sizeof(bad));
        bad[0] = 0x04u;
        SSF_ASSERT(SSFECPointDecode(&decoded, SSF_EC_CURVE_P384, bad, sizeof(bad)) == false);

        /* PKV positive: the curve generator must validate. */
        SSFBNCopy(&badPt.x, &c->gx);
        SSFBNCopy(&badPt.y, &c->gy);
        SSFBNSetOne(&badPt.z, c->limbs);
        SSF_ASSERT(SSFECPointValidate(&badPt, SSF_EC_CURVE_P384) == true);
    }
#endif /* SSF_EC_CONFIG_ENABLE_P384 */

    /* === Algebraic identity stress tests (commutativity, associativity, distributivity) === */

#if SSF_EC_CONFIG_ENABLE_P256 == 1
    {
        const SSFECCurveParams_t *c = SSFECGetCurveParams(SSF_EC_CURVE_P256);
        SSFECPOINT_DEFINE(G,  SSF_EC_MAX_LIMBS);
        SSFECPOINT_DEFINE(P,  SSF_EC_MAX_LIMBS);
        SSFECPOINT_DEFINE(Q,  SSF_EC_MAX_LIMBS);
        SSFECPOINT_DEFINE(R,  SSF_EC_MAX_LIMBS);
        SSFECPOINT_DEFINE(L,  SSF_EC_MAX_LIMBS);
        SSFECPOINT_DEFINE(M,  SSF_EC_MAX_LIMBS);
        SSFBN_DEFINE(k1, SSF_EC_MAX_LIMBS);
        SSFBN_DEFINE(k2, SSF_EC_MAX_LIMBS);
        SSFBN_DEFINE(kSum, SSF_EC_MAX_LIMBS);
        SSFBN_DEFINE(lx, SSF_EC_MAX_LIMBS);
        SSFBN_DEFINE(ly, SSF_EC_MAX_LIMBS);
        SSFBN_DEFINE(mx, SSF_EC_MAX_LIMBS);
        SSFBN_DEFINE(my, SSF_EC_MAX_LIMBS);
        SSFPRNGContext_t prng;
        uint8_t seed[SSF_PRNG_ENTROPY_SIZE];
        uint16_t i;

        for (i = 0; i < sizeof(seed); i++) seed[i] = (uint8_t)(0x77u ^ i);
        SSFPRNGInitContext(&prng, seed, sizeof(seed));
        SSFECPointFromAffine(&G, &c->gx, &c->gy, SSF_EC_CURVE_P256);

        /* Commutativity: P + Q == Q + P (100 random pairs). */
        for (i = 0; i < 100u; i++)
        {
            SSFBNRandomBelow(&k1, &c->n, &prng);
            SSFBNRandomBelow(&k2, &c->n, &prng);
            SSFECScalarMul(&P, &k1, &G, SSF_EC_CURVE_P256);
            SSFECScalarMul(&Q, &k2, &G, SSF_EC_CURVE_P256);

            SSFECPointAdd(&L, &P, &Q, SSF_EC_CURVE_P256);
            SSFECPointAdd(&M, &Q, &P, SSF_EC_CURVE_P256);
            SSF_ASSERT(SSFECPointToAffine(&lx, &ly, &L, SSF_EC_CURVE_P256) == true);
            SSF_ASSERT(SSFECPointToAffine(&mx, &my, &M, SSF_EC_CURVE_P256) == true);
            SSF_ASSERT(SSFBNCmp(&lx, &mx) == 0);
            SSF_ASSERT(SSFBNCmp(&ly, &my) == 0);
        }

        /* Associativity: (P + Q) + R == P + (Q + R) (50 random triples). */
        for (i = 0; i < 50u; i++)
        {
            SSFBNRandomBelow(&k1, &c->n, &prng);
            SSFBNRandomBelow(&k2, &c->n, &prng);
            SSFECScalarMul(&P, &k1, &G, SSF_EC_CURVE_P256);
            SSFECScalarMul(&Q, &k2, &G, SSF_EC_CURVE_P256);
            SSFBNRandomBelow(&k1, &c->n, &prng);
            SSFECScalarMul(&R, &k1, &G, SSF_EC_CURVE_P256);

            /* (P + Q) + R */
            SSFECPointAdd(&L, &P, &Q, SSF_EC_CURVE_P256);
            SSFECPointAdd(&L, &L, &R, SSF_EC_CURVE_P256);
            /* P + (Q + R) */
            SSFECPointAdd(&M, &Q, &R, SSF_EC_CURVE_P256);
            SSFECPointAdd(&M, &P, &M, SSF_EC_CURVE_P256);

            SSF_ASSERT(SSFECPointToAffine(&lx, &ly, &L, SSF_EC_CURVE_P256) == true);
            SSF_ASSERT(SSFECPointToAffine(&mx, &my, &M, SSF_EC_CURVE_P256) == true);
            SSF_ASSERT(SSFBNCmp(&lx, &mx) == 0);
            SSF_ASSERT(SSFBNCmp(&ly, &my) == 0);
        }

        /* Scalar additivity: [k1]G + [k2]G == [k1+k2 mod n]G (50 iters). */
        for (i = 0; i < 50u; i++)
        {
            SSFBNRandomBelow(&k1, &c->n, &prng);
            SSFBNRandomBelow(&k2, &c->n, &prng);
            SSFBNModAdd(&kSum, &k1, &k2, &c->n); /* CT-correct (k1 + k2) mod n */

            SSFECScalarMul(&P, &k1, &G, SSF_EC_CURVE_P256);
            SSFECScalarMul(&Q, &k2, &G, SSF_EC_CURVE_P256);
            SSFECPointAdd(&L, &P, &Q, SSF_EC_CURVE_P256);
            SSFECScalarMul(&M, &kSum, &G, SSF_EC_CURVE_P256);

            /* Is [k1+k2]G the identity (kSum happened to be 0)? */
            if (SSFECPointIsIdentity(&M))
            {
                /* Yes, so must L be */
                SSF_ASSERT(SSFECPointIsIdentity(&L) == true);
            }
            else
            {
                /* No, L must equal [k1+k2]G */
                SSF_ASSERT(SSFECPointToAffine(&lx, &ly, &L, SSF_EC_CURVE_P256) == true);
                SSF_ASSERT(SSFECPointToAffine(&mx, &my, &M, SSF_EC_CURVE_P256) == true);
                SSF_ASSERT(SSFBNCmp(&lx, &mx) == 0);
                SSF_ASSERT(SSFBNCmp(&ly, &my) == 0);
            }
        }

        /* Distributivity: [k](P + Q) == [k]P + [k]Q (30 iters; uses 2 base points). */
        for (i = 0; i < 30u; i++)
        {
            SSFECPOINT_DEFINE(Pin, SSF_EC_MAX_LIMBS);
            SSFECPOINT_DEFINE(Qin, SSF_EC_MAX_LIMBS);
            SSFECPOINT_DEFINE(Sum, SSF_EC_MAX_LIMBS);
            SSFBN_DEFINE(kx, SSF_EC_MAX_LIMBS);

            SSFBNRandomBelow(&kx, &c->n, &prng);
            SSFECScalarMul(&Pin, &kx, &G, SSF_EC_CURVE_P256);
            SSFBNRandomBelow(&kx, &c->n, &prng);
            SSFECScalarMul(&Qin, &kx, &G, SSF_EC_CURVE_P256);
            SSFBNRandomBelow(&kx, &c->n, &prng); /* the multiplier k */

            /* L = [k]P + [k]Q */
            SSFECScalarMul(&P, &kx, &Pin, SSF_EC_CURVE_P256);
            SSFECScalarMul(&Q, &kx, &Qin, SSF_EC_CURVE_P256);
            SSFECPointAdd(&L, &P, &Q, SSF_EC_CURVE_P256);
            /* M = [k](P + Q) */
            SSFECPointAdd(&Sum, &Pin, &Qin, SSF_EC_CURVE_P256);
            SSFECScalarMul(&M, &kx, &Sum, SSF_EC_CURVE_P256);

            /* Is [k]P + [k]Q the identity? */
            if (SSFECPointIsIdentity(&L))
            {
                /* Yes, so must [k](P + Q) be */
                SSF_ASSERT(SSFECPointIsIdentity(&M) == true);
            }
            else
            {
                /* No, [k](P + Q) must equal [k]P + [k]Q */
                SSF_ASSERT(SSFECPointToAffine(&lx, &ly, &L, SSF_EC_CURVE_P256) == true);
                SSF_ASSERT(SSFECPointToAffine(&mx, &my, &M, SSF_EC_CURVE_P256) == true);
                SSF_ASSERT(SSFBNCmp(&lx, &mx) == 0);
                SSF_ASSERT(SSFBNCmp(&ly, &my) == 0);
            }
        }

        SSFPRNGDeInitContext(&prng);
    }
#endif /* SSF_EC_CONFIG_ENABLE_P256 */

#if SSF_EC_CONFIG_ENABLE_P384 == 1
    /* Same identities for P-384 with reduced iter counts. */
    {
        const SSFECCurveParams_t *c = SSFECGetCurveParams(SSF_EC_CURVE_P384);
        SSFECPOINT_DEFINE(G,  SSF_EC_MAX_LIMBS);
        SSFECPOINT_DEFINE(P,  SSF_EC_MAX_LIMBS);
        SSFECPOINT_DEFINE(Q,  SSF_EC_MAX_LIMBS);
        SSFECPOINT_DEFINE(L,  SSF_EC_MAX_LIMBS);
        SSFECPOINT_DEFINE(M,  SSF_EC_MAX_LIMBS);
        SSFBN_DEFINE(k1, SSF_EC_MAX_LIMBS);
        SSFBN_DEFINE(k2, SSF_EC_MAX_LIMBS);
        SSFBN_DEFINE(kSum, SSF_EC_MAX_LIMBS);
        SSFBN_DEFINE(lx, SSF_EC_MAX_LIMBS);
        SSFBN_DEFINE(ly, SSF_EC_MAX_LIMBS);
        SSFBN_DEFINE(mx, SSF_EC_MAX_LIMBS);
        SSFBN_DEFINE(my, SSF_EC_MAX_LIMBS);
        SSFPRNGContext_t prng;
        uint8_t seed[SSF_PRNG_ENTROPY_SIZE];
        uint16_t i;

        for (i = 0; i < sizeof(seed); i++) seed[i] = (uint8_t)(0x99u ^ i);
        SSFPRNGInitContext(&prng, seed, sizeof(seed));
        SSFECPointFromAffine(&G, &c->gx, &c->gy, SSF_EC_CURVE_P384);

        /* Commutativity: 50 iters. */
        for (i = 0; i < 50u; i++)
        {
            SSFBNRandomBelow(&k1, &c->n, &prng);
            SSFBNRandomBelow(&k2, &c->n, &prng);
            SSFECScalarMul(&P, &k1, &G, SSF_EC_CURVE_P384);
            SSFECScalarMul(&Q, &k2, &G, SSF_EC_CURVE_P384);
            SSFECPointAdd(&L, &P, &Q, SSF_EC_CURVE_P384);
            SSFECPointAdd(&M, &Q, &P, SSF_EC_CURVE_P384);
            SSF_ASSERT(SSFECPointToAffine(&lx, &ly, &L, SSF_EC_CURVE_P384) == true);
            SSF_ASSERT(SSFECPointToAffine(&mx, &my, &M, SSF_EC_CURVE_P384) == true);
            SSF_ASSERT(SSFBNCmp(&lx, &mx) == 0);
            SSF_ASSERT(SSFBNCmp(&ly, &my) == 0);
        }

        /* Scalar additivity: 25 iters (associativity skipped -- covered amply by P-256). */
        for (i = 0; i < 25u; i++)
        {
            SSFBNRandomBelow(&k1, &c->n, &prng);
            SSFBNRandomBelow(&k2, &c->n, &prng);
            SSFBNModAdd(&kSum, &k1, &k2, &c->n); /* CT-correct (k1 + k2) mod n */

            SSFECScalarMul(&P, &k1, &G, SSF_EC_CURVE_P384);
            SSFECScalarMul(&Q, &k2, &G, SSF_EC_CURVE_P384);
            SSFECPointAdd(&L, &P, &Q, SSF_EC_CURVE_P384);
            SSFECScalarMul(&M, &kSum, &G, SSF_EC_CURVE_P384);

            /* Is [k1+k2]G the identity? */
            if (SSFECPointIsIdentity(&M))
            {
                /* Yes, so must L be */
                SSF_ASSERT(SSFECPointIsIdentity(&L) == true);
            }
            else
            {
                /* No, L must equal [k1+k2]G */
                SSF_ASSERT(SSFECPointToAffine(&lx, &ly, &L, SSF_EC_CURVE_P384) == true);
                SSF_ASSERT(SSFECPointToAffine(&mx, &my, &M, SSF_EC_CURVE_P384) == true);
                SSF_ASSERT(SSFBNCmp(&lx, &mx) == 0);
                SSF_ASSERT(SSFBNCmp(&ly, &my) == 0);
            }
        }

        SSFPRNGDeInitContext(&prng);
    }
#endif /* SSF_EC_CONFIG_ENABLE_P384 */

#if SSF_EC_CONFIG_FIXED_BASE_P256 == 1
    _SSFECUTShortScalar(SSF_EC_CURVE_P256);

    /* ---- Fixed-base P-256: SSFECScalarMulBaseP256 must agree with SSFECScalarMul ---- */
    {
        const SSFECCurveParams_t *c = SSFECGetCurveParams(SSF_EC_CURVE_P256);
        SSFECPOINT_DEFINE(G, SSF_EC_MAX_LIMBS);
        SSFECPOINT_DEFINE(viaBase, SSF_EC_MAX_LIMBS);
        SSFECPOINT_DEFINE(viaLadder, SSF_EC_MAX_LIMBS);
        SSFBN_DEFINE(k, SSF_EC_MAX_LIMBS);
        SSFBN_DEFINE(bx, SSF_EC_MAX_LIMBS);
        SSFBN_DEFINE(by, SSF_EC_MAX_LIMBS);
        SSFBN_DEFINE(lx, SSF_EC_MAX_LIMBS);
        SSFBN_DEFINE(ly, SSF_EC_MAX_LIMBS);
        SSFPRNGContext_t prng;
        uint8_t seed[SSF_PRNG_ENTROPY_SIZE];
        uint16_t i;

        for (i = 0; i < sizeof(seed); i++) seed[i] = (uint8_t)(0x33u ^ i);
        SSFPRNGInitContext(&prng, seed, sizeof(seed));
        SSFECPointFromAffine(&G, &c->gx, &c->gy, SSF_EC_CURVE_P256);

        /* k = 1: result must equal G. */
        SSFBNSetUint32(&k, 1u, c->limbs);
        SSFECScalarMulBaseP256(&viaBase, &k);
        SSF_ASSERT(SSFECPointToAffine(&bx, &by, &viaBase, SSF_EC_CURVE_P256) == true);
        SSF_ASSERT(SSFBNCmp(&bx, &c->gx) == 0);
        SSF_ASSERT(SSFBNCmp(&by, &c->gy) == 0);

        /* k = 2: result must equal 2*G via SSFECScalarMul. */
        SSFBNSetUint32(&k, 2u, c->limbs);
        SSFECScalarMulBaseP256(&viaBase, &k);
        SSFECScalarMul(&viaLadder, &k, &G, SSF_EC_CURVE_P256);
        SSF_ASSERT(SSFECPointToAffine(&bx, &by, &viaBase,   SSF_EC_CURVE_P256) == true);
        SSF_ASSERT(SSFECPointToAffine(&lx, &ly, &viaLadder, SSF_EC_CURVE_P256) == true);
        SSF_ASSERT(SSFBNCmp(&bx, &lx) == 0);
        SSF_ASSERT(SSFBNCmp(&by, &ly) == 0);

        /* Random k parity sweep -- fixed-base must match the ladder for arbitrary scalars. */
        for (i = 0; i < 32u; i++)
        {
            SSFBNRandomBelow(&k, &c->n, &prng);

            SSFECScalarMulBaseP256(&viaBase, &k);
            SSFECScalarMul(&viaLadder, &k, &G, SSF_EC_CURVE_P256);

            SSF_ASSERT(SSFECPointToAffine(&bx, &by, &viaBase,   SSF_EC_CURVE_P256) == true);
            SSF_ASSERT(SSFECPointToAffine(&lx, &ly, &viaLadder, SSF_EC_CURVE_P256) == true);
            SSF_ASSERT(SSFBNCmp(&bx, &lx) == 0);
            SSF_ASSERT(SSFBNCmp(&by, &ly) == 0);
        }

        SSFPRNGDeInitContext(&prng);
    }
#endif /* SSF_EC_CONFIG_FIXED_BASE_P256 */

#if SSF_EC_CONFIG_FIXED_BASE_P384 == 1
    _SSFECUTShortScalar(SSF_EC_CURVE_P384);

    /* ---- Fixed-base P-384: SSFECScalarMulBaseP384 must agree with SSFECScalarMul ---- */
    {
        const SSFECCurveParams_t *c = SSFECGetCurveParams(SSF_EC_CURVE_P384);
        SSFECPOINT_DEFINE(G, SSF_EC_MAX_LIMBS);
        SSFECPOINT_DEFINE(viaBase, SSF_EC_MAX_LIMBS);
        SSFECPOINT_DEFINE(viaLadder, SSF_EC_MAX_LIMBS);
        SSFBN_DEFINE(k, SSF_EC_MAX_LIMBS);
        SSFBN_DEFINE(bx, SSF_EC_MAX_LIMBS);
        SSFBN_DEFINE(by, SSF_EC_MAX_LIMBS);
        SSFBN_DEFINE(lx, SSF_EC_MAX_LIMBS);
        SSFBN_DEFINE(ly, SSF_EC_MAX_LIMBS);
        SSFPRNGContext_t prng;
        uint8_t seed[SSF_PRNG_ENTROPY_SIZE];
        uint16_t i;

        for (i = 0; i < sizeof(seed); i++) seed[i] = (uint8_t)(0x55u ^ i);
        SSFPRNGInitContext(&prng, seed, sizeof(seed));
        SSFECPointFromAffine(&G, &c->gx, &c->gy, SSF_EC_CURVE_P384);

        SSFBNSetUint32(&k, 1u, c->limbs);
        SSFECScalarMulBaseP384(&viaBase, &k);
        SSF_ASSERT(SSFECPointToAffine(&bx, &by, &viaBase, SSF_EC_CURVE_P384) == true);
        SSF_ASSERT(SSFBNCmp(&bx, &c->gx) == 0);
        SSF_ASSERT(SSFBNCmp(&by, &c->gy) == 0);

        SSFBNSetUint32(&k, 2u, c->limbs);
        SSFECScalarMulBaseP384(&viaBase, &k);
        SSFECScalarMul(&viaLadder, &k, &G, SSF_EC_CURVE_P384);
        SSF_ASSERT(SSFECPointToAffine(&bx, &by, &viaBase,   SSF_EC_CURVE_P384) == true);
        SSF_ASSERT(SSFECPointToAffine(&lx, &ly, &viaLadder, SSF_EC_CURVE_P384) == true);
        SSF_ASSERT(SSFBNCmp(&bx, &lx) == 0);
        SSF_ASSERT(SSFBNCmp(&by, &ly) == 0);

        for (i = 0; i < 16u; i++)
        {
            SSFBNRandomBelow(&k, &c->n, &prng);

            SSFECScalarMulBaseP384(&viaBase, &k);
            SSFECScalarMul(&viaLadder, &k, &G, SSF_EC_CURVE_P384);

            SSF_ASSERT(SSFECPointToAffine(&bx, &by, &viaBase,   SSF_EC_CURVE_P384) == true);
            SSF_ASSERT(SSFECPointToAffine(&lx, &ly, &viaLadder, SSF_EC_CURVE_P384) == true);
            SSF_ASSERT(SSFBNCmp(&bx, &lx) == 0);
            SSF_ASSERT(SSFBNCmp(&by, &ly) == 0);
        }

        SSFPRNGDeInitContext(&prng);
    }
#endif /* SSF_EC_CONFIG_FIXED_BASE_P384 */

#if (SSF_EC_CONFIG_FIXED_BASE_P256 == 1) || (SSF_EC_CONFIG_FIXED_BASE_P384 == 1)
    /* ---- SSFECScalarMulDualBase parity vs SSFECScalarMulDual (Shamir's trick reference) ---- */
    {
        SSFPRNGContext_t prng;
        uint8_t seed[SSF_PRNG_ENTROPY_SIZE];
        uint16_t i;

        for (i = 0; i < sizeof(seed); i++) seed[i] = (uint8_t)(0x77u ^ i);
        SSFPRNGInitContext(&prng, seed, sizeof(seed));

#if SSF_EC_CONFIG_FIXED_BASE_P256 == 1
        {
            const SSFECCurveParams_t *c = SSFECGetCurveParams(SSF_EC_CURVE_P256);
            SSFECPOINT_DEFINE(G, SSF_EC_MAX_LIMBS);
            SSFECPOINT_DEFINE(Q, SSF_EC_MAX_LIMBS);
            SSFECPOINT_DEFINE(viaShamir, SSF_EC_MAX_LIMBS);
            SSFECPOINT_DEFINE(viaDualBase, SSF_EC_MAX_LIMBS);
            SSFBN_DEFINE(u1, SSF_EC_MAX_LIMBS);
            SSFBN_DEFINE(u2, SSF_EC_MAX_LIMBS);
            SSFBN_DEFINE(d, SSF_EC_MAX_LIMBS);
            SSFBN_DEFINE(sx, SSF_EC_MAX_LIMBS);
            SSFBN_DEFINE(sy, SSF_EC_MAX_LIMBS);
            SSFBN_DEFINE(dx, SSF_EC_MAX_LIMBS);
            SSFBN_DEFINE(dy, SSF_EC_MAX_LIMBS);

            SSFECPointFromAffine(&G, &c->gx, &c->gy, SSF_EC_CURVE_P256);
            SSFBNSetUint32(&d, 0x12345678u, c->limbs);
            SSFECScalarMul(&Q, &d, &G, SSF_EC_CURVE_P256);

            for (i = 0; i < 16u; i++)
            {
                SSFBNRandomBelow(&u1, &c->n, &prng);
                SSFBNRandomBelow(&u2, &c->n, &prng);

                SSFECScalarMulDual(&viaShamir, &u1, &G, &u2, &Q, SSF_EC_CURVE_P256);
                SSFECScalarMulDualBase(&viaDualBase, &u1, &u2, &Q, SSF_EC_CURVE_P256);

                SSF_ASSERT(SSFECPointToAffine(&sx, &sy, &viaShamir,   SSF_EC_CURVE_P256) == true);
                SSF_ASSERT(SSFECPointToAffine(&dx, &dy, &viaDualBase, SSF_EC_CURVE_P256) == true);
                SSF_ASSERT(SSFBNCmp(&sx, &dx) == 0);
                SSF_ASSERT(SSFBNCmp(&sy, &dy) == 0);
            }

            /* EC-02: wNAF recoding of u2 = 2^256 - 1 carries out of the curve width; also a */
            /* u2 shorter than the curve (len 1) whose copy must not pick up stale limbs     */
            {
                uint16_t k;

                SSFBNSetUint32(&u1, 1u, c->limbs);
                SSFBNSetZero(&u2, c->limbs);
                for (k = 0; k < c->limbs; k++) u2.limbs[k] = 0xFFFFFFFFu;
                SSFECScalarMulDual(&viaShamir, &u1, &G, &u2, &Q, SSF_EC_CURVE_P256);
                SSFECScalarMulDualBase(&viaDualBase, &u1, &u2, &Q, SSF_EC_CURVE_P256);
                SSF_ASSERT(SSFECPointToAffine(&sx, &sy, &viaShamir,   SSF_EC_CURVE_P256) == true);
                SSF_ASSERT(SSFECPointToAffine(&dx, &dy, &viaDualBase, SSF_EC_CURVE_P256) == true);
                SSF_ASSERT(SSFBNCmp(&sx, &dx) == 0);
                SSF_ASSERT(SSFBNCmp(&sy, &dy) == 0);

                SSFBNSetUint32(&u2, 0x1234567u, 1u);
                SSFECScalarMulDual(&viaShamir, &u1, &G, &u2, &Q, SSF_EC_CURVE_P256);
                SSFECScalarMulDualBase(&viaDualBase, &u1, &u2, &Q, SSF_EC_CURVE_P256);
                SSF_ASSERT(SSFECPointToAffine(&sx, &sy, &viaShamir,   SSF_EC_CURVE_P256) == true);
                SSF_ASSERT(SSFECPointToAffine(&dx, &dy, &viaDualBase, SSF_EC_CURVE_P256) == true);
                SSF_ASSERT(SSFBNCmp(&sx, &dx) == 0);
                SSF_ASSERT(SSFBNCmp(&sy, &dy) == 0);
            }
        }
#endif /* SSF_EC_CONFIG_FIXED_BASE_P256 */

#if SSF_EC_CONFIG_FIXED_BASE_P384 == 1
        {
            const SSFECCurveParams_t *c = SSFECGetCurveParams(SSF_EC_CURVE_P384);
            SSFECPOINT_DEFINE(G, SSF_EC_MAX_LIMBS);
            SSFECPOINT_DEFINE(Q, SSF_EC_MAX_LIMBS);
            SSFECPOINT_DEFINE(viaShamir, SSF_EC_MAX_LIMBS);
            SSFECPOINT_DEFINE(viaDualBase, SSF_EC_MAX_LIMBS);
            SSFBN_DEFINE(u1, SSF_EC_MAX_LIMBS);
            SSFBN_DEFINE(u2, SSF_EC_MAX_LIMBS);
            SSFBN_DEFINE(d, SSF_EC_MAX_LIMBS);
            SSFBN_DEFINE(sx, SSF_EC_MAX_LIMBS);
            SSFBN_DEFINE(sy, SSF_EC_MAX_LIMBS);
            SSFBN_DEFINE(dx, SSF_EC_MAX_LIMBS);
            SSFBN_DEFINE(dy, SSF_EC_MAX_LIMBS);

            SSFECPointFromAffine(&G, &c->gx, &c->gy, SSF_EC_CURVE_P384);
            SSFBNSetUint32(&d, 0x87654321u, c->limbs);
            SSFECScalarMul(&Q, &d, &G, SSF_EC_CURVE_P384);

            for (i = 0; i < 8u; i++)
            {
                SSFBNRandomBelow(&u1, &c->n, &prng);
                SSFBNRandomBelow(&u2, &c->n, &prng);

                SSFECScalarMulDual(&viaShamir, &u1, &G, &u2, &Q, SSF_EC_CURVE_P384);
                SSFECScalarMulDualBase(&viaDualBase, &u1, &u2, &Q, SSF_EC_CURVE_P384);

                SSF_ASSERT(SSFECPointToAffine(&sx, &sy, &viaShamir,   SSF_EC_CURVE_P384) == true);
                SSF_ASSERT(SSFECPointToAffine(&dx, &dy, &viaDualBase, SSF_EC_CURVE_P384) == true);
                SSF_ASSERT(SSFBNCmp(&sx, &dx) == 0);
                SSF_ASSERT(SSFBNCmp(&sy, &dy) == 0);
            }
        }
#endif /* SSF_EC_CONFIG_FIXED_BASE_P384 */

        SSFPRNGDeInitContext(&prng);
    }
#endif /* fixed-base configured */

#if SSF_EC_CONFIG_ENABLE_P256 == 1
    /* ---- Mixed (Jacobian + affine) addition: must equal full Jacobian add when q has Z=1 --- */
    {
        const SSFECCurveParams_t *c = SSFECGetCurveParams(SSF_EC_CURVE_P256);
        SSFECPOINT_DEFINE(G,        SSF_EC_MAX_LIMBS);
        SSFECPOINT_DEFINE(P,        SSF_EC_MAX_LIMBS); /* Jacobian (Z != 1) */
        SSFECPOINT_DEFINE(Q,        SSF_EC_MAX_LIMBS); /* affine (Z == 1) */
        SSFECPOINT_DEFINE(viaMixed, SSF_EC_MAX_LIMBS);
        SSFECPOINT_DEFINE(viaFull,  SSF_EC_MAX_LIMBS);
        SSFBN_DEFINE(scalar,        SSF_EC_MAX_LIMBS);
        SSFBN_DEFINE(mx, SSF_EC_MAX_LIMBS);
        SSFBN_DEFINE(my, SSF_EC_MAX_LIMBS);
        SSFBN_DEFINE(fx, SSF_EC_MAX_LIMBS);
        SSFBN_DEFINE(fy, SSF_EC_MAX_LIMBS);

        SSFECPointFromAffine(&G, &c->gx, &c->gy, SSF_EC_CURVE_P256);

        /* P = [3]G -- has Z != 1 in Jacobian form. */
        SSFBNSetUint32(&scalar, 3u, c->limbs);
        SSFECScalarMul(&P, &scalar, &G, SSF_EC_CURVE_P256);

        /* Q = G -- affine (Z = 1) by construction of SSFECPointFromAffine. */
        SSFBNCopy(&Q.x, &G.x); SSFBNCopy(&Q.y, &G.y); SSFBNCopy(&Q.z, &G.z);

        _SSFECPointAddMixedForTest(&viaMixed, &P, &Q, SSF_EC_CURVE_P256);
        SSFECPointAdd(&viaFull, &P, &Q, SSF_EC_CURVE_P256);

        SSF_ASSERT(SSFECPointToAffine(&mx, &my, &viaMixed, SSF_EC_CURVE_P256) == true);
        SSF_ASSERT(SSFECPointToAffine(&fx, &fy, &viaFull,  SSF_EC_CURVE_P256) == true);
        SSF_ASSERT(SSFBNCmp(&mx, &fx) == 0);
        SSF_ASSERT(SSFBNCmp(&my, &fy) == 0);

        /* Mixed-add edge: p is identity, result must be q (= G). */
        {
            SSFECPOINT_DEFINE(O, SSF_EC_MAX_LIMBS);
            SSFECPointSetIdentity(&O, SSF_EC_CURVE_P256);
            _SSFECPointAddMixedForTest(&viaMixed, &O, &Q, SSF_EC_CURVE_P256);
            SSF_ASSERT(SSFECPointToAffine(&mx, &my, &viaMixed, SSF_EC_CURVE_P256) == true);
            SSF_ASSERT(SSFBNCmp(&mx, &c->gx) == 0);
            SSF_ASSERT(SSFBNCmp(&my, &c->gy) == 0);
        }

        /* Mixed-add edge: q is identity (Z=0), result must be p. */
        {
            SSFECPOINT_DEFINE(O, SSF_EC_MAX_LIMBS);
            SSFECPointSetIdentity(&O, SSF_EC_CURVE_P256);
            _SSFECPointAddMixedForTest(&viaMixed, &P, &O, SSF_EC_CURVE_P256);
            SSF_ASSERT(SSFECPointToAffine(&mx, &my, &viaMixed, SSF_EC_CURVE_P256) == true);
            SSF_ASSERT(SSFECPointToAffine(&fx, &fy, &P,        SSF_EC_CURVE_P256) == true);
            SSF_ASSERT(SSFBNCmp(&mx, &fx) == 0);
            SSF_ASSERT(SSFBNCmp(&my, &fy) == 0);
        }

        /* Mixed-add edge: p == q (Q is affine), result = 2*Q. */
        _SSFECPointAddMixedForTest(&viaMixed, &Q, &Q, SSF_EC_CURVE_P256);
        SSFBNSetUint32(&scalar, 2u, c->limbs);
        SSFECScalarMul(&viaFull, &scalar, &G, SSF_EC_CURVE_P256);
        SSF_ASSERT(SSFECPointToAffine(&mx, &my, &viaMixed, SSF_EC_CURVE_P256) == true);
        SSF_ASSERT(SSFECPointToAffine(&fx, &fy, &viaFull,  SSF_EC_CURVE_P256) == true);
        SSF_ASSERT(SSFBNCmp(&mx, &fx) == 0);
        SSF_ASSERT(SSFBNCmp(&my, &fy) == 0);

        /* Mixed-add edge: p == -q (with q affine, p = -q). Result = identity. */
        {
            SSFECPOINT_DEFINE(negG, SSF_EC_MAX_LIMBS);
            SSFBN_DEFINE(negY, SSF_EC_MAX_LIMBS);
            SSFBNSub(&negY, &c->p, &c->gy);
            SSFECPointFromAffine(&negG, &c->gx, &negY, SSF_EC_CURVE_P256);
            _SSFECPointAddMixedForTest(&viaMixed, &negG, &Q, SSF_EC_CURVE_P256);
            SSF_ASSERT(SSFECPointIsIdentity(&viaMixed) == true);
        }

        /* ---- No-double mixed add: must agree with mixed-add for P != Q ---- */

        /* General case: same result as full mixed-add when P != Q. */
        _SSFECPointAddMixedNoDoubleForTest(&viaMixed, &P, &Q, SSF_EC_CURVE_P256);
        SSFECPointAdd(&viaFull, &P, &Q, SSF_EC_CURVE_P256);
        SSF_ASSERT(SSFECPointToAffine(&mx, &my, &viaMixed, SSF_EC_CURVE_P256) == true);
        SSF_ASSERT(SSFECPointToAffine(&fx, &fy, &viaFull,  SSF_EC_CURVE_P256) == true);
        SSF_ASSERT(SSFBNCmp(&mx, &fx) == 0);
        SSF_ASSERT(SSFBNCmp(&my, &fy) == 0);

        /* P is identity -> result is Q. */
        {
            SSFECPOINT_DEFINE(O, SSF_EC_MAX_LIMBS);
            SSFECPointSetIdentity(&O, SSF_EC_CURVE_P256);
            _SSFECPointAddMixedNoDoubleForTest(&viaMixed, &O, &Q, SSF_EC_CURVE_P256);
            SSF_ASSERT(SSFECPointToAffine(&mx, &my, &viaMixed, SSF_EC_CURVE_P256) == true);
            SSF_ASSERT(SSFBNCmp(&mx, &c->gx) == 0);
            SSF_ASSERT(SSFBNCmp(&my, &c->gy) == 0);
        }

        /* Q is identity -> result is P. */
        {
            SSFECPOINT_DEFINE(O, SSF_EC_MAX_LIMBS);
            SSFECPointSetIdentity(&O, SSF_EC_CURVE_P256);
            _SSFECPointAddMixedNoDoubleForTest(&viaMixed, &P, &O, SSF_EC_CURVE_P256);
            SSF_ASSERT(SSFECPointToAffine(&mx, &my, &viaMixed, SSF_EC_CURVE_P256) == true);
            SSF_ASSERT(SSFECPointToAffine(&fx, &fy, &P,        SSF_EC_CURVE_P256) == true);
            SSF_ASSERT(SSFBNCmp(&mx, &fx) == 0);
            SSF_ASSERT(SSFBNCmp(&my, &fy) == 0);
        }

        /* P == -Q -> identity. (Q is affine G; build -G in Jacobian and add.) */
        {
            SSFECPOINT_DEFINE(negG, SSF_EC_MAX_LIMBS);
            SSFBN_DEFINE(negY, SSF_EC_MAX_LIMBS);
            SSFBNSub(&negY, &c->p, &c->gy);
            SSFECPointFromAffine(&negG, &c->gx, &negY, SSF_EC_CURVE_P256);
            _SSFECPointAddMixedNoDoubleForTest(&viaMixed, &negG, &Q, SSF_EC_CURVE_P256);
            SSF_ASSERT(SSFECPointIsIdentity(&viaMixed) == true);
        }
    }
#endif /* SSF_EC_CONFIG_ENABLE_P256 */

#if SSF_EC_CONFIG_ENABLE_P256 == 1
#if (SSF_EC_CONFIG_FIXED_BASE_P256 == 1) || (SSF_EC_CONFIG_FIXED_BASE_P384 == 1)
    /* ---- Variable-time wNAF scalar mul must agree with constant-time SSFECScalarMul ---- */
    {
        const SSFECCurveParams_t *c = SSFECGetCurveParams(SSF_EC_CURVE_P256);
        SSFECPOINT_DEFINE(G, SSF_EC_MAX_LIMBS);
        SSFECPOINT_DEFINE(Q, SSF_EC_MAX_LIMBS);
        SSFECPOINT_DEFINE(viaCT, SSF_EC_MAX_LIMBS);
        SSFECPOINT_DEFINE(viaWNAF, SSF_EC_MAX_LIMBS);
        SSFBN_DEFINE(k, SSF_EC_MAX_LIMBS);
        SSFBN_DEFINE(d, SSF_EC_MAX_LIMBS);
        SSFBN_DEFINE(cx, SSF_EC_MAX_LIMBS);
        SSFBN_DEFINE(cy, SSF_EC_MAX_LIMBS);
        SSFBN_DEFINE(wx, SSF_EC_MAX_LIMBS);
        SSFBN_DEFINE(wy, SSF_EC_MAX_LIMBS);
        SSFPRNGContext_t prng;
        uint8_t seed[SSF_PRNG_ENTROPY_SIZE];
        uint16_t i;

        for (i = 0; i < sizeof(seed); i++) seed[i] = (uint8_t)(0xCCu ^ i);
        SSFPRNGInitContext(&prng, seed, sizeof(seed));

        SSFECPointFromAffine(&G, &c->gx, &c->gy, SSF_EC_CURVE_P256);
        SSFBNSetUint32(&d, 0xDEADBEEFu, c->limbs);
        SSFECScalarMul(&Q, &d, &G, SSF_EC_CURVE_P256);

        /* k = 0 -> identity */
        SSFBNSetZero(&k, c->limbs);
        _SSFECScalarMulVTwNAFForTest(&viaWNAF, &k, &Q, SSF_EC_CURVE_P256);
        SSF_ASSERT(SSFECPointIsIdentity(&viaWNAF) == true);

        /* k = 1 -> Q */
        SSFBNSetUint32(&k, 1u, c->limbs);
        _SSFECScalarMulVTwNAFForTest(&viaWNAF, &k, &Q, SSF_EC_CURVE_P256);
        SSFECScalarMul(&viaCT, &k, &Q, SSF_EC_CURVE_P256);
        SSF_ASSERT(SSFECPointToAffine(&cx, &cy, &viaCT,   SSF_EC_CURVE_P256) == true);
        SSF_ASSERT(SSFECPointToAffine(&wx, &wy, &viaWNAF, SSF_EC_CURVE_P256) == true);
        SSF_ASSERT(SSFBNCmp(&cx, &wx) == 0);
        SSF_ASSERT(SSFBNCmp(&cy, &wy) == 0);

        /* Edge values that exercise wNAF window boundaries. */
        {
            const uint32_t edges[] = { 2u, 3u, 15u, 16u, 17u, 31u, 32u, 33u, 0xDEADBEEFu };
            size_t ei;
            for (ei = 0; ei < (sizeof(edges) / sizeof(edges[0])); ei++)
            {
                SSFBNSetUint32(&k, edges[ei], c->limbs);
                _SSFECScalarMulVTwNAFForTest(&viaWNAF, &k, &Q, SSF_EC_CURVE_P256);
                SSFECScalarMul(&viaCT,   &k, &Q, SSF_EC_CURVE_P256);
                SSF_ASSERT(SSFECPointToAffine(&cx, &cy, &viaCT,   SSF_EC_CURVE_P256) == true);
                SSF_ASSERT(SSFECPointToAffine(&wx, &wy, &viaWNAF, SSF_EC_CURVE_P256) == true);
                SSF_ASSERT(SSFBNCmp(&cx, &wx) == 0);
                SSF_ASSERT(SSFBNCmp(&cy, &wy) == 0);
            }
        }

        /* Random parity sweep -- Q is Jacobian (not Z=1). */
        for (i = 0; i < 16u; i++)
        {
            SSFBNRandomBelow(&k, &c->n, &prng);
            _SSFECScalarMulVTwNAFForTest(&viaWNAF, &k, &Q, SSF_EC_CURVE_P256);
            SSFECScalarMul(&viaCT, &k, &Q, SSF_EC_CURVE_P256);
            SSF_ASSERT(SSFECPointToAffine(&cx, &cy, &viaCT,   SSF_EC_CURVE_P256) == true);
            SSF_ASSERT(SSFECPointToAffine(&wx, &wy, &viaWNAF, SSF_EC_CURVE_P256) == true);
            SSF_ASSERT(SSFBNCmp(&cx, &wx) == 0);
            SSF_ASSERT(SSFBNCmp(&cy, &wy) == 0);
        }

        /* Affine-input sweep (G has Z=1) hits the wNAF mixed-add path for +/-table[0]. */
        for (i = 0; i < 8u; i++)
        {
            SSFBNRandomBelow(&k, &c->n, &prng);
            _SSFECScalarMulVTwNAFForTest(&viaWNAF, &k, &G, SSF_EC_CURVE_P256);
            SSFECScalarMul(&viaCT, &k, &G, SSF_EC_CURVE_P256);
            SSF_ASSERT(SSFECPointToAffine(&cx, &cy, &viaCT,   SSF_EC_CURVE_P256) == true);
            SSF_ASSERT(SSFECPointToAffine(&wx, &wy, &viaWNAF, SSF_EC_CURVE_P256) == true);
            SSF_ASSERT(SSFBNCmp(&cx, &wx) == 0);
            SSF_ASSERT(SSFBNCmp(&cy, &wy) == 0);
        }

        SSFPRNGDeInitContext(&prng);
    }
#endif /* SSF_EC_CONFIG_FIXED_BASE_P256 || SSF_EC_CONFIG_FIXED_BASE_P384 */

    /* ---- Public SSFECPointAdd: results must match for any combination of Z=1 / Jacobian ---- */
    {
        const SSFECCurveParams_t *c = SSFECGetCurveParams(SSF_EC_CURVE_P256);
        SSFECPOINT_DEFINE(G,    SSF_EC_MAX_LIMBS); /* affine (Z=1)   */
        SSFECPOINT_DEFINE(Pjac, SSF_EC_MAX_LIMBS); /* Jacobian (Z!=1) */
        SSFECPOINT_DEFINE(R,    SSF_EC_MAX_LIMBS);
        SSFECPOINT_DEFINE(Rref, SSF_EC_MAX_LIMBS);
        SSFBN_DEFINE(d, SSF_EC_MAX_LIMBS);
        SSFBN_DEFINE(rx, SSF_EC_MAX_LIMBS);
        SSFBN_DEFINE(ry, SSF_EC_MAX_LIMBS);
        SSFBN_DEFINE(refx, SSF_EC_MAX_LIMBS);
        SSFBN_DEFINE(refy, SSF_EC_MAX_LIMBS);

        SSFECPointFromAffine(&G, &c->gx, &c->gy, SSF_EC_CURVE_P256);
        SSFBNSetUint32(&d, 3u, c->limbs);
        SSFECScalarMul(&Pjac, &d, &G, SSF_EC_CURVE_P256);

        /* q affine: Pjac + G should equal 4*G. */
        SSFBNSetUint32(&d, 4u, c->limbs);
        SSFECScalarMul(&Rref, &d, &G, SSF_EC_CURVE_P256);
        SSFECPointAdd(&R, &Pjac, &G, SSF_EC_CURVE_P256);
        SSF_ASSERT(SSFECPointToAffine(&rx,   &ry,   &R,    SSF_EC_CURVE_P256) == true);
        SSF_ASSERT(SSFECPointToAffine(&refx, &refy, &Rref, SSF_EC_CURVE_P256) == true);
        SSF_ASSERT(SSFBNCmp(&rx, &refx) == 0);
        SSF_ASSERT(SSFBNCmp(&ry, &refy) == 0);

        /* p affine (and commutativity): G + Pjac = 4*G. */
        SSFECPointAdd(&R, &G, &Pjac, SSF_EC_CURVE_P256);
        SSF_ASSERT(SSFECPointToAffine(&rx, &ry, &R, SSF_EC_CURVE_P256) == true);
        SSF_ASSERT(SSFBNCmp(&rx, &refx) == 0);
        SSF_ASSERT(SSFBNCmp(&ry, &refy) == 0);

        /* Both affine: G + G = 2*G. */
        SSFBNSetUint32(&d, 2u, c->limbs);
        SSFECScalarMul(&Rref, &d, &G, SSF_EC_CURVE_P256);
        SSFECPointAdd(&R, &G, &G, SSF_EC_CURVE_P256);
        SSF_ASSERT(SSFECPointToAffine(&rx,   &ry,   &R,    SSF_EC_CURVE_P256) == true);
        SSF_ASSERT(SSFECPointToAffine(&refx, &refy, &Rref, SSF_EC_CURVE_P256) == true);
        SSF_ASSERT(SSFBNCmp(&rx, &refx) == 0);
        SSF_ASSERT(SSFBNCmp(&ry, &refy) == 0);

        /* Both Jacobian: Pjac + Pjac = 6*G (no fast path). */
        SSFBNSetUint32(&d, 6u, c->limbs);
        SSFECScalarMul(&Rref, &d, &G, SSF_EC_CURVE_P256);
        SSFECPointAdd(&R, &Pjac, &Pjac, SSF_EC_CURVE_P256);
        SSF_ASSERT(SSFECPointToAffine(&rx,   &ry,   &R,    SSF_EC_CURVE_P256) == true);
        SSF_ASSERT(SSFECPointToAffine(&refx, &refy, &Rref, SSF_EC_CURVE_P256) == true);
        SSF_ASSERT(SSFBNCmp(&rx, &refx) == 0);
        SSF_ASSERT(SSFBNCmp(&ry, &refy) == 0);
    }

    /* ---- (Gap 1) Aliasing: SSFECPointAdd and SSFECScalarMul must work with output==input ---- */
    {
        const SSFECCurveParams_t *c = SSFECGetCurveParams(SSF_EC_CURVE_P256);
        SSFECPOINT_DEFINE(G,    SSF_EC_MAX_LIMBS);
        SSFECPOINT_DEFINE(P,    SSF_EC_MAX_LIMBS);
        SSFECPOINT_DEFINE(Q,    SSF_EC_MAX_LIMBS);
        SSFECPOINT_DEFINE(Rref, SSF_EC_MAX_LIMBS);
        SSFBN_DEFINE(refx, SSF_EC_MAX_LIMBS);
        SSFBN_DEFINE(refy, SSF_EC_MAX_LIMBS);
        SSFBN_DEFINE(rx, SSF_EC_MAX_LIMBS);
        SSFBN_DEFINE(ry, SSF_EC_MAX_LIMBS);
        SSFBN_DEFINE(d, SSF_EC_MAX_LIMBS);

        SSFECPointFromAffine(&G, &c->gx, &c->gy, SSF_EC_CURVE_P256);
        SSFBNSetUint32(&d, 3u, c->limbs);
        SSFECScalarMul(&P, &d, &G, SSF_EC_CURVE_P256); /* P = 3G (Jacobian) */
        SSFBNSetUint32(&d, 5u, c->limbs);
        SSFECScalarMul(&Q, &d, &G, SSF_EC_CURVE_P256); /* Q = 5G (Jacobian) */
        SSFBNSetUint32(&d, 8u, c->limbs);
        SSFECScalarMul(&Rref, &d, &G, SSF_EC_CURVE_P256); /* Rref = 8G */
        SSF_ASSERT(SSFECPointToAffine(&refx, &refy, &Rref, SSF_EC_CURVE_P256) == true);

        /* Case 1a: SSFECPointAdd(&P, &P, &Q) -- output aliases first input. */
        {
            SSFECPOINT_DEFINE(Plocal, SSF_EC_MAX_LIMBS);
            SSFBNCopy(&Plocal.x, &P.x); SSFBNCopy(&Plocal.y, &P.y); SSFBNCopy(&Plocal.z, &P.z);
            SSFECPointAdd(&Plocal, &Plocal, &Q, SSF_EC_CURVE_P256);
            SSF_ASSERT(SSFECPointToAffine(&rx, &ry, &Plocal, SSF_EC_CURVE_P256) == true);
            SSF_ASSERT(SSFBNCmp(&rx, &refx) == 0);
            SSF_ASSERT(SSFBNCmp(&ry, &refy) == 0);
        }

        /* Case 1b: SSFECPointAdd(&Q, &P, &Q) -- output aliases second input. */
        {
            SSFECPOINT_DEFINE(Qlocal, SSF_EC_MAX_LIMBS);
            SSFBNCopy(&Qlocal.x, &Q.x); SSFBNCopy(&Qlocal.y, &Q.y); SSFBNCopy(&Qlocal.z, &Q.z);
            SSFECPointAdd(&Qlocal, &P, &Qlocal, SSF_EC_CURVE_P256);
            SSF_ASSERT(SSFECPointToAffine(&rx, &ry, &Qlocal, SSF_EC_CURVE_P256) == true);
            SSF_ASSERT(SSFBNCmp(&rx, &refx) == 0);
            SSF_ASSERT(SSFBNCmp(&ry, &refy) == 0);
        }

        /* Case 1c: SSFECPointAdd(&P, &P, &P) -- both inputs aliased to output (P+P=2P=6G). */
        {
            SSFECPOINT_DEFINE(Plocal, SSF_EC_MAX_LIMBS);
            SSFECPOINT_DEFINE(Rref6, SSF_EC_MAX_LIMBS);
            SSFBN_DEFINE(refx6, SSF_EC_MAX_LIMBS);
            SSFBN_DEFINE(refy6, SSF_EC_MAX_LIMBS);
            SSFBNCopy(&Plocal.x, &P.x); SSFBNCopy(&Plocal.y, &P.y); SSFBNCopy(&Plocal.z, &P.z);
            SSFBNSetUint32(&d, 6u, c->limbs);
            SSFECScalarMul(&Rref6, &d, &G, SSF_EC_CURVE_P256);
            SSF_ASSERT(SSFECPointToAffine(&refx6, &refy6, &Rref6, SSF_EC_CURVE_P256) == true);

            SSFECPointAdd(&Plocal, &Plocal, &Plocal, SSF_EC_CURVE_P256);
            SSF_ASSERT(SSFECPointToAffine(&rx, &ry, &Plocal, SSF_EC_CURVE_P256) == true);
            SSF_ASSERT(SSFBNCmp(&rx, &refx6) == 0);
            SSF_ASSERT(SSFBNCmp(&ry, &refy6) == 0);
        }

        /* Case 1d: SSFECScalarMul(&P, &k, &P) -- output aliases input point ([5]*3G = 15G). */
        {
            SSFECPOINT_DEFINE(Plocal, SSF_EC_MAX_LIMBS);
            SSFECPOINT_DEFINE(Rref15, SSF_EC_MAX_LIMBS);
            SSFBN_DEFINE(refx15, SSF_EC_MAX_LIMBS);
            SSFBN_DEFINE(refy15, SSF_EC_MAX_LIMBS);
            SSFBNCopy(&Plocal.x, &P.x); SSFBNCopy(&Plocal.y, &P.y); SSFBNCopy(&Plocal.z, &P.z);
            SSFBNSetUint32(&d, 5u, c->limbs);
            SSFECScalarMul(&Plocal, &d, &Plocal, SSF_EC_CURVE_P256);

            SSFBNSetUint32(&d, 15u, c->limbs);
            SSFECScalarMul(&Rref15, &d, &G, SSF_EC_CURVE_P256);
            SSF_ASSERT(SSFECPointToAffine(&refx15, &refy15, &Rref15, SSF_EC_CURVE_P256) == true);
            SSF_ASSERT(SSFECPointToAffine(&rx, &ry, &Plocal, SSF_EC_CURVE_P256) == true);
            SSF_ASSERT(SSFBNCmp(&rx, &refx15) == 0);
            SSF_ASSERT(SSFBNCmp(&ry, &refy15) == 0);
        }
    }

#if SSF_EC_CONFIG_FIXED_BASE_P256 == 1
    /* ---- (Gap 2) Comb table validation: [2^(i*d)]G via comb must equal direct ScalarMul ---- */
    {
        const SSFECCurveParams_t *c = SSFECGetCurveParams(SSF_EC_CURVE_P256);
        SSFECPOINT_DEFINE(G, SSF_EC_MAX_LIMBS);
        SSFECPOINT_DEFINE(viaComb, SSF_EC_MAX_LIMBS);
        SSFECPOINT_DEFINE(viaMul, SSF_EC_MAX_LIMBS);
        SSFBN_DEFINE(k, SSF_EC_MAX_LIMBS);
        SSFBN_DEFINE(cx, SSF_EC_MAX_LIMBS);
        SSFBN_DEFINE(cy, SSF_EC_MAX_LIMBS);
        SSFBN_DEFINE(mx, SSF_EC_MAX_LIMBS);
        SSFBN_DEFINE(my, SSF_EC_MAX_LIMBS);
        uint32_t d_bits = ((256u + SSF_EC_FIXED_BASE_COMB_H) - 1u) / SSF_EC_FIXED_BASE_COMB_H;
        uint32_t i;

        SSFECPointFromAffine(&G, &c->gx, &c->gy, SSF_EC_CURVE_P256);

        for (i = 0; i < SSF_EC_FIXED_BASE_COMB_H; i++)
        {
            uint32_t bit_pos = i * d_bits;
            if (bit_pos >= (((uint32_t)c->limbs) * SSF_BN_LIMB_BITS)) break;

            SSFBNSetZero(&k, c->limbs);
            SSFBNSetBit(&k, bit_pos);

            SSFECScalarMulBaseP256(&viaComb, &k);
            SSFECScalarMul(&viaMul, &k, &G, SSF_EC_CURVE_P256);

            SSF_ASSERT(SSFECPointToAffine(&cx, &cy, &viaComb, SSF_EC_CURVE_P256) == true);
            SSF_ASSERT(SSFECPointToAffine(&mx, &my, &viaMul,  SSF_EC_CURVE_P256) == true);
            SSF_ASSERT(SSFBNCmp(&cx, &mx) == 0);
            SSF_ASSERT(SSFBNCmp(&cy, &my) == 0);
        }
    }
#endif /* SSF_EC_CONFIG_FIXED_BASE_P256 */

    /* ---- (Gap 3) KAT: [d]G for the RFC 6979 A.2.5 P-256 test vector ---- */
    {
        static const uint8_t d_bytes[] = {
            0xC9u, 0xAFu, 0xA9u, 0xD8u, 0x45u, 0xBAu, 0x75u, 0x16u,
            0x6Bu, 0x5Cu, 0x21u, 0x57u, 0x67u, 0xB1u, 0xD6u, 0x93u,
            0x4Eu, 0x50u, 0xC3u, 0xDBu, 0x36u, 0xE8u, 0x9Bu, 0x12u,
            0x7Bu, 0x8Au, 0x62u, 0x2Bu, 0x12u, 0x0Fu, 0x67u, 0x21u
        };
        static const uint8_t expected_x[] = {
            0x60u, 0xFEu, 0xD4u, 0xBAu, 0x25u, 0x5Au, 0x9Du, 0x31u,
            0xC9u, 0x61u, 0xEBu, 0x74u, 0xC6u, 0x35u, 0x6Du, 0x68u,
            0xC0u, 0x49u, 0xB8u, 0x92u, 0x3Bu, 0x61u, 0xFAu, 0x6Cu,
            0xE6u, 0x69u, 0x62u, 0x2Eu, 0x60u, 0xF2u, 0x9Fu, 0xB6u
        };
        static const uint8_t expected_y[] = {
            0x79u, 0x03u, 0xFEu, 0x10u, 0x08u, 0xB8u, 0xBCu, 0x99u,
            0xA4u, 0x1Au, 0xE9u, 0xE9u, 0x56u, 0x28u, 0xBCu, 0x64u,
            0xF2u, 0xF1u, 0xB2u, 0x0Cu, 0x2Du, 0x7Eu, 0x9Fu, 0x51u,
            0x77u, 0xA3u, 0xC2u, 0x94u, 0xD4u, 0x46u, 0x22u, 0x99u
        };
        const SSFECCurveParams_t *c = SSFECGetCurveParams(SSF_EC_CURVE_P256);
        SSFECPOINT_DEFINE(G, SSF_EC_MAX_LIMBS);
        SSFECPOINT_DEFINE(Q, SSF_EC_MAX_LIMBS);
        SSFBN_DEFINE(d, SSF_EC_MAX_LIMBS);
        SSFBN_DEFINE(qx, SSF_EC_MAX_LIMBS);
        SSFBN_DEFINE(qy, SSF_EC_MAX_LIMBS);
        SSFBN_DEFINE(expx, SSF_EC_MAX_LIMBS);
        SSFBN_DEFINE(expy, SSF_EC_MAX_LIMBS);

        SSFECPointFromAffine(&G, &c->gx, &c->gy, SSF_EC_CURVE_P256);
        SSF_ASSERT(SSFBNFromBytes(&d, d_bytes, sizeof(d_bytes), c->limbs) == true);
        SSF_ASSERT(SSFBNFromBytes(&expx, expected_x, sizeof(expected_x), c->limbs) == true);
        SSF_ASSERT(SSFBNFromBytes(&expy, expected_y, sizeof(expected_y), c->limbs) == true);

        /* Path A: variable-base scalar mul. */
        SSFECScalarMul(&Q, &d, &G, SSF_EC_CURVE_P256);
        SSF_ASSERT(SSFECPointToAffine(&qx, &qy, &Q, SSF_EC_CURVE_P256) == true);
        SSF_ASSERT(SSFBNCmp(&qx, &expx) == 0);
        SSF_ASSERT(SSFBNCmp(&qy, &expy) == 0);

#if SSF_EC_CONFIG_FIXED_BASE_P256 == 1
        /* Path B: fixed-base comb. Same expected coordinates. */
        SSFECScalarMulBaseP256(&Q, &d);
        SSF_ASSERT(SSFECPointToAffine(&qx, &qy, &Q, SSF_EC_CURVE_P256) == true);
        SSF_ASSERT(SSFBNCmp(&qx, &expx) == 0);
        SSF_ASSERT(SSFBNCmp(&qy, &expy) == 0);
#endif
    }

    /* ---- (Gap 4) Off-curve (G.x, G.y + 1): PointValidate / PointDecode must reject ---- */
    {
        const SSFECCurveParams_t *c = SSFECGetCurveParams(SSF_EC_CURVE_P256);
        SSFECPOINT_DEFINE(badPt, SSF_EC_MAX_LIMBS);
        SSFECPOINT_DEFINE(decoded, SSF_EC_MAX_LIMBS);
        SSFBN_DEFINE(badY, SSF_EC_MAX_LIMBS);
        uint8_t bad_sec1[65];

        badY.len = c->limbs;
        SSFBNCopy(&badY, &c->gy);
        (void)SSFBNAddUint32(&badY, &badY, 1u); /* G.y + 1 < p for P-256 */

        SSFBNCopy(&badPt.x, &c->gx);
        SSFBNCopy(&badPt.y, &badY);
        SSFBNSetOne(&badPt.z, c->limbs);

        SSF_ASSERT(SSFECPointOnCurve(&badPt, SSF_EC_CURVE_P256) == false);
        SSF_ASSERT(SSFECPointValidate(&badPt, SSF_EC_CURVE_P256) == false);

        /* Also rejected via SEC1 decode. */
        bad_sec1[0] = 0x04u;
        SSF_ASSERT(SSFBNToBytes(&c->gx, &bad_sec1[1], c->bytes) == true);
        SSF_ASSERT(SSFBNToBytes(&badY,  &bad_sec1[1u + c->bytes], c->bytes) == true);
        SSF_ASSERT(SSFECPointDecode(&decoded, SSF_EC_CURVE_P256, bad_sec1, sizeof(bad_sec1)) ==
                   false);
    }

    /* ---- (Gap 5) Coordinate boundary: PointOnCurve rejects (G.x, p-1) cleanly ---- */
    {
        const SSFECCurveParams_t *c = SSFECGetCurveParams(SSF_EC_CURVE_P256);
        SSFECPOINT_DEFINE(boundPt, SSF_EC_MAX_LIMBS);
        SSFBN_DEFINE(pMinus1, SSF_EC_MAX_LIMBS);

        pMinus1.len = c->limbs;
        SSFBNCopy(&pMinus1, &c->p);
        (void)SSFBNSubUint32(&pMinus1, &pMinus1, 1u);

        SSFBNCopy(&boundPt.x, &pMinus1);
        SSFBNCopy(&boundPt.y, &pMinus1);
        SSFBNSetOne(&boundPt.z, c->limbs);

        /* Must complete without crashing; expected result is "not on curve". */
        SSF_ASSERT(SSFECPointOnCurve(&boundPt, SSF_EC_CURVE_P256) == false);
    }

    /* ---- (Gap 7) k = n-1: [n-1]G = -G (same x-coord, y = p - G.y) ---- */
    {
        const SSFECCurveParams_t *c = SSFECGetCurveParams(SSF_EC_CURVE_P256);
        SSFECPOINT_DEFINE(G, SSF_EC_MAX_LIMBS);
        SSFECPOINT_DEFINE(R, SSF_EC_MAX_LIMBS);
        SSFBN_DEFINE(k, SSF_EC_MAX_LIMBS);
        SSFBN_DEFINE(rx, SSF_EC_MAX_LIMBS);
        SSFBN_DEFINE(ry, SSF_EC_MAX_LIMBS);
        SSFBN_DEFINE(expY, SSF_EC_MAX_LIMBS);

        SSFECPointFromAffine(&G, &c->gx, &c->gy, SSF_EC_CURVE_P256);

        k.len = c->limbs;
        SSFBNCopy(&k, &c->n);
        (void)SSFBNSubUint32(&k, &k, 1u); /* k = n - 1 */

        SSFECScalarMul(&R, &k, &G, SSF_EC_CURVE_P256);
        SSF_ASSERT(SSFECPointToAffine(&rx, &ry, &R, SSF_EC_CURVE_P256) == true);

        expY.len = c->limbs;
        SSFBNSub(&expY, &c->p, &c->gy);
        SSF_ASSERT(SSFBNCmp(&rx, &c->gx) == 0);
        SSF_ASSERT(SSFBNCmp(&ry, &expY) == 0);

#if SSF_EC_CONFIG_FIXED_BASE_P256 == 1
        SSFECScalarMulBaseP256(&R, &k);
        SSF_ASSERT(SSFECPointToAffine(&rx, &ry, &R, SSF_EC_CURVE_P256) == true);
        SSF_ASSERT(SSFBNCmp(&rx, &c->gx) == 0);
        SSF_ASSERT(SSFBNCmp(&ry, &expY) == 0);
#endif
    }

    /* === Comprehensive interface edge-case coverage ======================================= */

    /* ---- Edge: SSFECGetCurveParams with invalid enum returns NULL ---- */
    {
        SSF_ASSERT(SSFECGetCurveParams((SSFECCurve_t)0xFFu) == NULL);
    }

    /* ---- Edge: SSFECPointSetIdentity is idempotent ---- */
    {
        SSFECPOINT_DEFINE(O, SSF_EC_MAX_LIMBS);
        SSFECPointSetIdentity(&O, SSF_EC_CURVE_P256);
        SSF_ASSERT(SSFECPointIsIdentity(&O) == true);
        SSFECPointSetIdentity(&O, SSF_EC_CURVE_P256);
        SSF_ASSERT(SSFECPointIsIdentity(&O) == true);
    }

    /* ---- Edge: PointToAffine with Z=1 input round-trips through the full inversion ---- */
    {
        const SSFECCurveParams_t *c = SSFECGetCurveParams(SSF_EC_CURVE_P256);
        SSFECPOINT_DEFINE(G,  SSF_EC_MAX_LIMBS);
        SSFBN_DEFINE(rx, SSF_EC_MAX_LIMBS);
        SSFBN_DEFINE(ry, SSF_EC_MAX_LIMBS);

        SSFECPointFromAffine(&G, &c->gx, &c->gy, SSF_EC_CURVE_P256);
        /* G has Z=1. PointToAffine must produce affine coords equal to (gx, gy). */
        SSF_ASSERT(SSFECPointToAffine(&rx, &ry, &G, SSF_EC_CURVE_P256) == true);
        SSF_ASSERT(SSFBNCmp(&rx, &c->gx) == 0);
        SSF_ASSERT(SSFBNCmp(&ry, &c->gy) == 0);
    }

    /* ---- Edge: PointToAffine returns false for identity input ---- */
    {
        SSFECPOINT_DEFINE(O, SSF_EC_MAX_LIMBS);
        SSFBN_DEFINE(rx, SSF_EC_MAX_LIMBS);
        SSFBN_DEFINE(ry, SSF_EC_MAX_LIMBS);
        SSFECPointSetIdentity(&O, SSF_EC_CURVE_P256);
        SSF_ASSERT(SSFECPointToAffine(&rx, &ry, &O, SSF_EC_CURVE_P256) == false);
    }

    /* ---- Edge: FromAffine then ToAffine round-trip preserves coordinates ---- */
    {
        const SSFECCurveParams_t *c = SSFECGetCurveParams(SSF_EC_CURVE_P256);
        SSFECPOINT_DEFINE(P, SSF_EC_MAX_LIMBS);
        SSFECPOINT_DEFINE(G, SSF_EC_MAX_LIMBS);
        SSFBN_DEFINE(rx, SSF_EC_MAX_LIMBS);
        SSFBN_DEFINE(ry, SSF_EC_MAX_LIMBS);
        SSFBN_DEFINE(srcx, SSF_EC_MAX_LIMBS);
        SSFBN_DEFINE(srcy, SSF_EC_MAX_LIMBS);
        SSFBN_DEFINE(d, SSF_EC_MAX_LIMBS);

        /* Use a Jacobian point's affine coords as source. */
        SSFECPointFromAffine(&G, &c->gx, &c->gy, SSF_EC_CURVE_P256);
        SSFBNSetUint32(&d, 7u, c->limbs);
        SSFECScalarMul(&P, &d, &G, SSF_EC_CURVE_P256); /* P = 7G in Jacobian */
        SSF_ASSERT(SSFECPointToAffine(&srcx, &srcy, &P, SSF_EC_CURVE_P256) == true);

        /* Round-trip: those affine coords -> FromAffine -> ToAffine should equal originals. */
        SSFECPointFromAffine(&P, &srcx, &srcy, SSF_EC_CURVE_P256);
        SSF_ASSERT(SSFECPointToAffine(&rx, &ry, &P, SSF_EC_CURVE_P256) == true);
        SSF_ASSERT(SSFBNCmp(&rx, &srcx) == 0);
        SSF_ASSERT(SSFBNCmp(&ry, &srcy) == 0);
    }

    /* ---- Edge: PointOnCurve / PointValidate reject identity ---- */
    {
        SSFECPOINT_DEFINE(O, SSF_EC_MAX_LIMBS);
        SSFECPointSetIdentity(&O, SSF_EC_CURVE_P256);
        SSF_ASSERT(SSFECPointOnCurve(&O, SSF_EC_CURVE_P256) == false);
        SSF_ASSERT(SSFECPointValidate(&O, SSF_EC_CURVE_P256) == false);
#if SSF_EC_CONFIG_ENABLE_P384 == 1
        {
            SSFECPOINT_DEFINE(O384, SSF_EC_MAX_LIMBS);
            SSFECPointSetIdentity(&O384, SSF_EC_CURVE_P384);
            SSF_ASSERT(SSFECPointOnCurve(&O384, SSF_EC_CURVE_P384) == false);
            SSF_ASSERT(SSFECPointValidate(&O384, SSF_EC_CURVE_P384) == false);
        }
#endif
    }

    /* ---- Edge: PointAdd mixed-add path, both orderings, checked against [k+1]G ---- */
    {
        const SSFECCurveParams_t *c = SSFECGetCurveParams(SSF_EC_CURVE_P256);
        SSFECPOINT_DEFINE(G,     SSF_EC_MAX_LIMBS);
        SSFECPOINT_DEFINE(Pjac,  SSF_EC_MAX_LIMBS);
        SSFECPOINT_DEFINE(Rqaff, SSF_EC_MAX_LIMBS);
        SSFECPOINT_DEFINE(Rpaff, SSF_EC_MAX_LIMBS);
        SSFECPOINT_DEFINE(Rref,  SSF_EC_MAX_LIMBS);
        SSFBN_DEFINE(k, SSF_EC_MAX_LIMBS);
        SSFBN_DEFINE(rxA, SSF_EC_MAX_LIMBS);
        SSFBN_DEFINE(ryA, SSF_EC_MAX_LIMBS);
        SSFBN_DEFINE(rxB, SSF_EC_MAX_LIMBS);
        SSFBN_DEFINE(ryB, SSF_EC_MAX_LIMBS);
        SSFBN_DEFINE(rxR, SSF_EC_MAX_LIMBS);
        SSFBN_DEFINE(ryR, SSF_EC_MAX_LIMBS);

        SSFECPointFromAffine(&G, &c->gx, &c->gy, SSF_EC_CURVE_P256); /* G has Z = 1 */
        SSFBNSetUint32(&k, 3u, c->limbs);
        SSFECScalarMul(&Pjac, &k, &G, SSF_EC_CURVE_P256); /* Pjac = [3]G, Z != 1 */

        SSFECPointAdd(&Rqaff, &Pjac, &G,    SSF_EC_CURVE_P256); /* q affine -> mixed */
        SSFECPointAdd(&Rpaff, &G,    &Pjac, SSF_EC_CURVE_P256); /* p affine -> mixed swap */

        SSFBNSetUint32(&k, 4u, c->limbs);
        SSFECScalarMul(&Rref, &k, &G, SSF_EC_CURVE_P256); /* [4]G */

        SSF_ASSERT(SSFECPointToAffine(&rxA, &ryA, &Rqaff, SSF_EC_CURVE_P256) == true);
        SSF_ASSERT(SSFECPointToAffine(&rxB, &ryB, &Rpaff, SSF_EC_CURVE_P256) == true);
        SSF_ASSERT(SSFECPointToAffine(&rxR, &ryR, &Rref,  SSF_EC_CURVE_P256) == true);
        SSF_ASSERT(SSFBNCmp(&rxA, &rxR) == 0);
        SSF_ASSERT(SSFBNCmp(&ryA, &ryR) == 0);
        SSF_ASSERT(SSFBNCmp(&rxB, &rxR) == 0);
        SSF_ASSERT(SSFBNCmp(&ryB, &ryR) == 0);
    }

    /* ---- Edge: PointValidate rejects coordinates >= p ---- */
    {
        const SSFECCurveParams_t *c = SSFECGetCurveParams(SSF_EC_CURVE_P256);
        SSFECPOINT_DEFINE(badPt, SSF_EC_MAX_LIMBS);

        /* x = p (out of range), y = G.y, Z = 1. */
        SSFBNCopy(&badPt.x, &c->p);
        SSFBNCopy(&badPt.y, &c->gy);
        SSFBNSetOne(&badPt.z, c->limbs);
        SSF_ASSERT(SSFECPointValidate(&badPt, SSF_EC_CURVE_P256) == false);

        /* x = G.x, y = p (out of range). */
        SSFBNCopy(&badPt.x, &c->gx);
        SSFBNCopy(&badPt.y, &c->p);
        SSFBNSetOne(&badPt.z, c->limbs);
        SSF_ASSERT(SSFECPointValidate(&badPt, SSF_EC_CURVE_P256) == false);
    }

    /* ---- Edge: PointEncode rejects insufficient buffer (returns false, doesn't write) ---- */
    {
        const SSFECCurveParams_t *c = SSFECGetCurveParams(SSF_EC_CURVE_P256);
        SSFECPOINT_DEFINE(G, SSF_EC_MAX_LIMBS);
        uint8_t asmall[10]; /* Too small: needs 65 bytes for P-256 */
        size_t outLen = 0xDEADBEEFu;

        SSFECPointFromAffine(&G, &c->gx, &c->gy, SSF_EC_CURVE_P256);
        SSF_ASSERT(SSFECPointEncode(&G, SSF_EC_CURVE_P256, asmall, sizeof(asmall), &outLen) ==
                   false);
        /* outLen must NOT be updated on failure (caller reads it as "use this many bytes"). */
        SSF_ASSERT(outLen == 0xDEADBEEFu);

        /* Exact size succeeds. */
        {
            uint8_t exact[65];
            SSF_ASSERT(SSFECPointEncode(&G, SSF_EC_CURVE_P256, exact, sizeof(exact), &outLen) ==
                       true);
            SSF_ASSERT(outLen == 65u);
        }
    }

    /* ---- Edge: PointEncode of identity fails (no affine coords) ---- */
    {
        SSFECPOINT_DEFINE(O, SSF_EC_MAX_LIMBS);
        uint8_t enc[65];
        size_t outLen;
        SSFECPointSetIdentity(&O, SSF_EC_CURVE_P256);
        SSF_ASSERT(SSFECPointEncode(&O, SSF_EC_CURVE_P256, enc, sizeof(enc), &outLen) == false);
    }

    /* ---- Edge: PointDecode rejects (0, 0) -- not on curve ---- */
    {
        SSFECPOINT_DEFINE(decoded, SSF_EC_MAX_LIMBS);
        uint8_t allZero[65] = { 0 };
        allZero[0] = 0x04u;
        SSF_ASSERT(SSFECPointDecode(&decoded, SSF_EC_CURVE_P256, allZero, sizeof(allZero)) ==
                   false);
    }

    /* ---- Edge: PointDecode rejects coords >= p ---- */
    {
        const SSFECCurveParams_t *c = SSFECGetCurveParams(SSF_EC_CURVE_P256);
        SSFECPOINT_DEFINE(decoded, SSF_EC_MAX_LIMBS);
        uint8_t bad[65];
        SSFBN_DEFINE(maxBytes, SSF_EC_MAX_LIMBS);

        /* x = p, y = G.y. */
        bad[0] = 0x04u;
        SSF_ASSERT(SSFBNToBytes(&c->p,  &bad[1],            c->bytes) == true);
        SSF_ASSERT(SSFBNToBytes(&c->gy, &bad[1u + c->bytes], c->bytes) == true);
        SSF_ASSERT(SSFECPointDecode(&decoded, SSF_EC_CURVE_P256, bad, sizeof(bad)) == false);

        /* x = G.x, y = p. */
        SSF_ASSERT(SSFBNToBytes(&c->gx, &bad[1],             c->bytes) == true);
        SSF_ASSERT(SSFBNToBytes(&c->p,  &bad[1u + c->bytes], c->bytes) == true);
        SSF_ASSERT(SSFECPointDecode(&decoded, SSF_EC_CURVE_P256, bad, sizeof(bad)) == false);
        (void)maxBytes;
    }

    /* ---- Edge: SEC1 Encode -> Decode roundtrip preserves a non-G point ---- */
    {
        const SSFECCurveParams_t *c = SSFECGetCurveParams(SSF_EC_CURVE_P256);
        SSFECPOINT_DEFINE(G, SSF_EC_MAX_LIMBS);
        SSFECPOINT_DEFINE(P, SSF_EC_MAX_LIMBS);
        SSFECPOINT_DEFINE(decoded, SSF_EC_MAX_LIMBS);
        SSFBN_DEFINE(rx, SSF_EC_MAX_LIMBS);
        SSFBN_DEFINE(ry, SSF_EC_MAX_LIMBS);
        SSFBN_DEFINE(dx, SSF_EC_MAX_LIMBS);
        SSFBN_DEFINE(dy, SSF_EC_MAX_LIMBS);
        SSFBN_DEFINE(d, SSF_EC_MAX_LIMBS);
        uint8_t enc[65];
        size_t encLen;

        SSFECPointFromAffine(&G, &c->gx, &c->gy, SSF_EC_CURVE_P256);
        SSFBNSetUint32(&d, 12345u, c->limbs);
        SSFECScalarMul(&P, &d, &G, SSF_EC_CURVE_P256);

        SSF_ASSERT(SSFECPointEncode(&P, SSF_EC_CURVE_P256, enc, sizeof(enc), &encLen) == true);
        SSF_ASSERT(SSFECPointDecode(&decoded, SSF_EC_CURVE_P256, enc, encLen) == true);

        SSF_ASSERT(SSFECPointToAffine(&rx, &ry, &P,       SSF_EC_CURVE_P256) == true);
        SSF_ASSERT(SSFECPointToAffine(&dx, &dy, &decoded, SSF_EC_CURVE_P256) == true);
        SSF_ASSERT(SSFBNCmp(&rx, &dx) == 0);
        SSF_ASSERT(SSFBNCmp(&ry, &dy) == 0);
    }

    /* ---- Edge: ScalarMul on identity input -> identity for any k ---- */
    {
        const SSFECCurveParams_t *c = SSFECGetCurveParams(SSF_EC_CURVE_P256);
        SSFECPOINT_DEFINE(O, SSF_EC_MAX_LIMBS);
        SSFECPOINT_DEFINE(R, SSF_EC_MAX_LIMBS);
        SSFBN_DEFINE(k, SSF_EC_MAX_LIMBS);

        SSFECPointSetIdentity(&O, SSF_EC_CURVE_P256);

        /* k = 1: [1] * O = O */
        SSFBNSetUint32(&k, 1u, c->limbs);
        SSFECScalarMul(&R, &k, &O, SSF_EC_CURVE_P256);
        SSF_ASSERT(SSFECPointIsIdentity(&R) == true);

        /* k = 12345: [k] * O = O */
        SSFBNSetUint32(&k, 12345u, c->limbs);
        SSFECScalarMul(&R, &k, &O, SSF_EC_CURVE_P256);
        SSF_ASSERT(SSFECPointIsIdentity(&R) == true);
    }

    /* ---- Edge: ScalarMulDual with zero scalars ---- */
    {
        const SSFECCurveParams_t *c = SSFECGetCurveParams(SSF_EC_CURVE_P256);
        SSFECPOINT_DEFINE(G, SSF_EC_MAX_LIMBS);
        SSFECPOINT_DEFINE(P, SSF_EC_MAX_LIMBS); /* = 3G */
        SSFECPOINT_DEFINE(R, SSF_EC_MAX_LIMBS);
        SSFECPOINT_DEFINE(Ref, SSF_EC_MAX_LIMBS);
        SSFBN_DEFINE(zero, SSF_EC_MAX_LIMBS);
        SSFBN_DEFINE(d, SSF_EC_MAX_LIMBS);
        SSFBN_DEFINE(rx, SSF_EC_MAX_LIMBS);
        SSFBN_DEFINE(ry, SSF_EC_MAX_LIMBS);
        SSFBN_DEFINE(refx, SSF_EC_MAX_LIMBS);
        SSFBN_DEFINE(refy, SSF_EC_MAX_LIMBS);

        SSFECPointFromAffine(&G, &c->gx, &c->gy, SSF_EC_CURVE_P256);
        SSFBNSetUint32(&d, 3u, c->limbs);
        SSFECScalarMul(&P, &d, &G, SSF_EC_CURVE_P256);
        SSFBNSetZero(&zero, c->limbs);

        /* [0]G + [0]P = identity */
        SSFECScalarMulDual(&R, &zero, &G, &zero, &P, SSF_EC_CURVE_P256);
        SSF_ASSERT(SSFECPointIsIdentity(&R) == true);

        /* [1]G + [0]P = G */
        SSFBNSetUint32(&d, 1u, c->limbs);
        SSFECScalarMulDual(&R, &d, &G, &zero, &P, SSF_EC_CURVE_P256);
        SSF_ASSERT(SSFECPointToAffine(&rx, &ry, &R, SSF_EC_CURVE_P256) == true);
        SSF_ASSERT(SSFBNCmp(&rx, &c->gx) == 0);
        SSF_ASSERT(SSFBNCmp(&ry, &c->gy) == 0);

        /* [0]G + [1]P = P (whose affine = 3G's affine) */
        SSFECScalarMulDual(&R, &zero, &G, &d, &P, SSF_EC_CURVE_P256);
        SSFBNSetUint32(&d, 3u, c->limbs);
        SSFECScalarMul(&Ref, &d, &G, SSF_EC_CURVE_P256);
        SSF_ASSERT(SSFECPointToAffine(&rx,   &ry,   &R,   SSF_EC_CURVE_P256) == true);
        SSF_ASSERT(SSFECPointToAffine(&refx, &refy, &Ref, SSF_EC_CURVE_P256) == true);
        SSF_ASSERT(SSFBNCmp(&rx, &refx) == 0);
        SSF_ASSERT(SSFBNCmp(&ry, &refy) == 0);
    }

#if SSF_EC_CONFIG_FIXED_BASE_P256 == 1
    /* ---- Edge: ScalarMulDualBase with zero scalars ---- */
    {
        const SSFECCurveParams_t *c = SSFECGetCurveParams(SSF_EC_CURVE_P256);
        SSFECPOINT_DEFINE(G, SSF_EC_MAX_LIMBS);
        SSFECPOINT_DEFINE(Q, SSF_EC_MAX_LIMBS);
        SSFECPOINT_DEFINE(R, SSF_EC_MAX_LIMBS);
        SSFECPOINT_DEFINE(Ref, SSF_EC_MAX_LIMBS);
        SSFBN_DEFINE(zero, SSF_EC_MAX_LIMBS);
        SSFBN_DEFINE(d, SSF_EC_MAX_LIMBS);
        SSFBN_DEFINE(rx, SSF_EC_MAX_LIMBS);
        SSFBN_DEFINE(ry, SSF_EC_MAX_LIMBS);
        SSFBN_DEFINE(refx, SSF_EC_MAX_LIMBS);
        SSFBN_DEFINE(refy, SSF_EC_MAX_LIMBS);

        SSFECPointFromAffine(&G, &c->gx, &c->gy, SSF_EC_CURVE_P256);
        SSFBNSetUint32(&d, 5u, c->limbs);
        SSFECScalarMul(&Q, &d, &G, SSF_EC_CURVE_P256);
        SSFBNSetZero(&zero, c->limbs);

        /* [0]G + [0]Q = identity */
        SSFECScalarMulDualBase(&R, &zero, &zero, &Q, SSF_EC_CURVE_P256);
        SSF_ASSERT(SSFECPointIsIdentity(&R) == true);

        /* [k]G + [0]Q = [k]G */
        SSFBNSetUint32(&d, 7u, c->limbs);
        SSFECScalarMulDualBase(&R, &d, &zero, &Q, SSF_EC_CURVE_P256);
        SSFECScalarMul(&Ref, &d, &G, SSF_EC_CURVE_P256);
        SSF_ASSERT(SSFECPointToAffine(&rx,   &ry,   &R,   SSF_EC_CURVE_P256) == true);
        SSF_ASSERT(SSFECPointToAffine(&refx, &refy, &Ref, SSF_EC_CURVE_P256) == true);
        SSF_ASSERT(SSFBNCmp(&rx, &refx) == 0);
        SSF_ASSERT(SSFBNCmp(&ry, &refy) == 0);

        /* [0]G + [k]Q = [k]Q */
        SSFECScalarMulDualBase(&R, &zero, &d, &Q, SSF_EC_CURVE_P256);
        SSFECScalarMul(&Ref, &d, &Q, SSF_EC_CURVE_P256);
        SSF_ASSERT(SSFECPointToAffine(&rx,   &ry,   &R,   SSF_EC_CURVE_P256) == true);
        SSF_ASSERT(SSFECPointToAffine(&refx, &refy, &Ref, SSF_EC_CURVE_P256) == true);
        SSF_ASSERT(SSFBNCmp(&rx, &refx) == 0);
        SSF_ASSERT(SSFBNCmp(&ry, &refy) == 0);
    }
#endif /* SSF_EC_CONFIG_FIXED_BASE_P256 */

    /* ---- Edge: ScalarMulDual with one input point being identity ---- */
    {
        const SSFECCurveParams_t *c = SSFECGetCurveParams(SSF_EC_CURVE_P256);
        SSFECPOINT_DEFINE(G, SSF_EC_MAX_LIMBS);
        SSFECPOINT_DEFINE(O, SSF_EC_MAX_LIMBS);
        SSFECPOINT_DEFINE(R, SSF_EC_MAX_LIMBS);
        SSFECPOINT_DEFINE(Ref, SSF_EC_MAX_LIMBS);
        SSFBN_DEFINE(u1, SSF_EC_MAX_LIMBS);
        SSFBN_DEFINE(u2, SSF_EC_MAX_LIMBS);
        SSFBN_DEFINE(rx, SSF_EC_MAX_LIMBS);
        SSFBN_DEFINE(ry, SSF_EC_MAX_LIMBS);
        SSFBN_DEFINE(refx, SSF_EC_MAX_LIMBS);
        SSFBN_DEFINE(refy, SSF_EC_MAX_LIMBS);

        SSFECPointFromAffine(&G, &c->gx, &c->gy, SSF_EC_CURVE_P256);
        SSFECPointSetIdentity(&O, SSF_EC_CURVE_P256);

        /* [3]G + [5]O = [3]G */
        SSFBNSetUint32(&u1, 3u, c->limbs);
        SSFBNSetUint32(&u2, 5u, c->limbs);
        SSFECScalarMulDual(&R, &u1, &G, &u2, &O, SSF_EC_CURVE_P256);
        SSFECScalarMul(&Ref, &u1, &G, SSF_EC_CURVE_P256);
        SSF_ASSERT(SSFECPointToAffine(&rx,   &ry,   &R,   SSF_EC_CURVE_P256) == true);
        SSF_ASSERT(SSFECPointToAffine(&refx, &refy, &Ref, SSF_EC_CURVE_P256) == true);
        SSF_ASSERT(SSFBNCmp(&rx, &refx) == 0);
        SSF_ASSERT(SSFBNCmp(&ry, &refy) == 0);
    }
#endif /* SSF_EC_CONFIG_ENABLE_P256 */

#if 0 /* GENERATE_AFFINE_COMB_TABLES: set to 1, run, paste the affine table dumps into the .h */
    {
        struct curve_spec {
            SSFECCurve_t curve;
            uint16_t nLimbs;
            uint32_t dBits;
            const char *label;
        };
        static const struct curve_spec specs[] = {
            { SSF_EC_CURVE_P256,  8u, 64u, "P-256" },
            { SSF_EC_CURVE_P384, 12u, 96u, "P-384" },
        };
        size_t si;

        for (si = 0; si < (sizeof(specs) / sizeof(specs[0])); si++)
        {
            const SSFECCurveParams_t *c = SSFECGetCurveParams(specs[si].curve);
            SSFECPOINT_DEFINE(G,    SSF_EC_MAX_LIMBS);
            SSFECPOINT_DEFINE(t1,   SSF_EC_MAX_LIMBS);
            SSFECPOINT_DEFINE(t2,   SSF_EC_MAX_LIMBS);
            SSFECPOINT_DEFINE(t3,   SSF_EC_MAX_LIMBS);
            SSFECPOINT_DEFINE(t4,   SSF_EC_MAX_LIMBS);
            SSFECPOINT_DEFINE(t5,   SSF_EC_MAX_LIMBS);
            SSFECPOINT_DEFINE(t6,   SSF_EC_MAX_LIMBS);
            SSFECPOINT_DEFINE(t7,   SSF_EC_MAX_LIMBS);
            SSFECPOINT_DEFINE(t8,   SSF_EC_MAX_LIMBS);
            SSFECPOINT_DEFINE(t9,   SSF_EC_MAX_LIMBS);
            SSFECPOINT_DEFINE(t10,  SSF_EC_MAX_LIMBS);
            SSFECPOINT_DEFINE(t11,  SSF_EC_MAX_LIMBS);
            SSFECPOINT_DEFINE(t12,  SSF_EC_MAX_LIMBS);
            SSFECPOINT_DEFINE(t13,  SSF_EC_MAX_LIMBS);
            SSFECPOINT_DEFINE(t14,  SSF_EC_MAX_LIMBS);
            SSFECPOINT_DEFINE(t15,  SSF_EC_MAX_LIMBS);
            SSFECPOINT_DEFINE(zero, SSF_EC_MAX_LIMBS);
            SSFBN_DEFINE(scalar, SSF_EC_MAX_LIMBS);
            SSFECPoint_t *all[16];
            uint16_t pi;

            SSFECPointFromAffine(&G, &c->gx, &c->gy, specs[si].curve);
            SSFECPointSetIdentity(&zero, specs[si].curve);

            SSFBNCopy(&t1.x, &G.x); SSFBNCopy(&t1.y, &G.y); SSFBNCopy(&t1.z, &G.z);
            SSFBNSetZero(&scalar, c->limbs); SSFBNSetBit(&scalar, specs[si].dBits);
            SSFECScalarMul(&t2, &scalar, &G, specs[si].curve);
            SSFBNSetZero(&scalar, c->limbs); SSFBNSetBit(&scalar, 2u * specs[si].dBits);
            SSFECScalarMul(&t4, &scalar, &G, specs[si].curve);
            SSFBNSetZero(&scalar, c->limbs); SSFBNSetBit(&scalar, 3u * specs[si].dBits);
            SSFECScalarMul(&t8, &scalar, &G, specs[si].curve);
            SSFECPointAdd(&t3,  &t1, &t2, specs[si].curve);
            SSFECPointAdd(&t5,  &t1, &t4, specs[si].curve);
            SSFECPointAdd(&t6,  &t2, &t4, specs[si].curve);
            SSFECPointAdd(&t7,  &t3, &t4, specs[si].curve);
            SSFECPointAdd(&t9,  &t1, &t8, specs[si].curve);
            SSFECPointAdd(&t10, &t2, &t8, specs[si].curve);
            SSFECPointAdd(&t11, &t3, &t8, specs[si].curve);
            SSFECPointAdd(&t12, &t4, &t8, specs[si].curve);
            SSFECPointAdd(&t13, &t5, &t8, specs[si].curve);
            SSFECPointAdd(&t14, &t6, &t8, specs[si].curve);
            SSFECPointAdd(&t15, &t7, &t8, specs[si].curve);

            all[0]=&zero; all[1]=&t1;  all[2]=&t2;  all[3]=&t3;
            all[4]=&t4;   all[5]=&t5;  all[6]=&t6;  all[7]=&t7;
            all[8]=&t8;   all[9]=&t9;  all[10]=&t10; all[11]=&t11;
            all[12]=&t12; all[13]=&t13; all[14]=&t14; all[15]=&t15;

            /* Convert each non-identity entry to affine (Z=1). */
            for (pi = 1; pi < 16u; pi++)
            {
                SSFBN_DEFINE(ax, SSF_EC_MAX_LIMBS);
                SSFBN_DEFINE(ay, SSF_EC_MAX_LIMBS);
                SSF_ASSERT(SSFECPointToAffine(&ax, &ay, all[pi], specs[si].curve) == true);
                SSFBNCopy(&all[pi]->x, &ax);
                SSFBNCopy(&all[pi]->y, &ay);
                SSFBNSetUint32(&all[pi]->z, 1u, c->limbs);
            }

            SSF_UT_PRINTF("\n/* === BEGIN %s AFFINE COMB TABLE DUMP === */\n", specs[si].label);
            for (pi = 0; pi < 16u; pi++)
            {
                uint16_t lim;
                uint16_t li;
                const SSFBN_t *coords[3] = { &all[pi]->x, &all[pi]->y, &all[pi]->z };
                SSF_UT_PRINTF("    /* table[%2u] */\n    {\n", (unsigned)pi);
                for (lim = 0; lim < 3u; lim++)
                {
                    SSF_UT_PRINTF("        { ");
                    for (li = 0; li < specs[si].nLimbs; li++)
                    {
                        SSFBNLimb_t v = (li < coords[lim]->len) ? coords[lim]->limbs[li] : 0u;
                        SSF_UT_PRINTF("0x%08Xu%s", (unsigned)v,
                               ((li + 1u) < specs[si].nLimbs) ? ", " : "");
                    }
                    SSF_UT_PRINTF(" },\n");
                }
                SSF_UT_PRINTF("    },\n");
            }
            SSF_UT_PRINTF("/* === END %s AFFINE COMB TABLE DUMP === */\n\n", specs[si].label);
        }
    }
#endif

    /* ---- AUDIT EC-1: fixed-base comb traps unless k < n and k->len <= curve limbs ---- */
#if (SSF_EC_CONFIG_FIXED_BASE_P256 == 1) || (SSF_EC_CONFIG_FIXED_BASE_P384 == 1)
    {
        SSFECCurve_t combCurves[2];
        uint8_t nCurves = 0u;
        uint8_t ci;

#if SSF_EC_CONFIG_FIXED_BASE_P256 == 1
        combCurves[nCurves++] = SSF_EC_CURVE_P256;
#endif
#if SSF_EC_CONFIG_FIXED_BASE_P384 == 1
        combCurves[nCurves++] = SSF_EC_CURVE_P384;
#endif
        for (ci = 0u; ci < nCurves; ci++)
        {
            SSFECCurve_t curve = combCurves[ci];
            const SSFECCurveParams_t *c = SSFECGetCurveParams(curve);
            SSFECPOINT_DEFINE(G, SSF_EC_MAX_LIMBS);
            SSFECPOINT_DEFINE(R, SSF_EC_MAX_LIMBS);
            SSFECPOINT_DEFINE(Rref, SSF_EC_MAX_LIMBS);
            SSFBN_DEFINE(k, SSF_BN_MAX_LIMBS);
            SSFBN_DEFINE(u2, SSF_BN_MAX_LIMBS);
            SSFBN_DEFINE(ax, SSF_EC_MAX_LIMBS);
            SSFBN_DEFINE(ay, SSF_EC_MAX_LIMBS);
            SSFBN_DEFINE(bx, SSF_EC_MAX_LIMBS);
            SSFBN_DEFINE(by, SSF_EC_MAX_LIMBS);

            SSFECPointFromAffine(&G, &c->gx, &c->gy, curve);
            SSFBNSetUint32(&u2, 5u, c->limbs);

            /* k = n and k = n + 2 must trap (comb directly, and DualBase u1). */
            SSFBNCopy(&k, &c->n);
            SSF_ASSERT_TEST(_SSFECUTCombMul(&R, &k, curve));
            SSF_ASSERT_TEST(SSFECScalarMulDualBase(&R, &k, &u2, &G, curve));
            (void)SSFBNAddUint32(&k, &k, 2u);
            SSF_ASSERT_TEST(_SSFECUTCombMul(&R, &k, curve));

            /* k->len above the curve's limb count must trap. */
            SSFBNSetUint32(&k, 1u, (uint16_t)(c->limbs + 1u));
            SSF_ASSERT_TEST(_SSFECUTCombMul(&R, &k, curve));

            /* Control: k = n - 1 gives -G, matching the generic constant-time ScalarMul. */
            SSFBNCopy(&k, &c->n);
            (void)SSFBNSubUint32(&k, &k, 1u);
            _SSFECUTCombMul(&R, &k, curve);
            SSFECScalarMul(&Rref, &k, &G, curve);
            SSF_ASSERT(SSFECPointToAffine(&ax, &ay, &R, curve) == true);
            SSF_ASSERT(SSFECPointToAffine(&bx, &by, &Rref, curve) == true);
            SSF_ASSERT((SSFBNCmp(&ax, &bx) == 0) && (SSFBNCmp(&ay, &by) == 0));

            /* Control: k = 0 gives the identity; DualBase with u1 = 0 equals [u2]G. */
            SSFBNSetZero(&k, c->limbs);
            _SSFECUTCombMul(&R, &k, curve);
            SSF_ASSERT(SSFECPointIsIdentity(&R) == true);
            SSFECScalarMulDualBase(&R, &k, &u2, &G, curve);
            SSFECScalarMul(&Rref, &u2, &G, curve);
            SSF_ASSERT(SSFECPointToAffine(&ax, &ay, &R, curve) == true);
            SSF_ASSERT(SSFECPointToAffine(&bx, &by, &Rref, curve) == true);
            SSF_ASSERT((SSFBNCmp(&ax, &bx) == 0) && (SSFBNCmp(&ay, &by) == 0));
        }
    }
#endif /* SSF_EC_CONFIG_FIXED_BASE_P256 || SSF_EC_CONFIG_FIXED_BASE_P384 */

#if SSF_CONFIG_EC_MICROBENCH == 1
    /* === Microbenchmark: [k]G scalar multiplication over random scalars ================== */
    {
        SSFPRNGContext_t prng;
        uint8_t seed[SSF_PRNG_ENTROPY_SIZE];
        uint16_t i;
        SSFPortTick_t t0;
        SSFPortTick_t t1;

        for (i = 0; i < sizeof(seed); i++) seed[i] = (uint8_t)(0xA5u ^ i);
        SSFPRNGInitContext(&prng, seed, sizeof(seed));

        SSF_UT_PRINTF("\n--- ssfec microbenchmark (ms for iter count shown) ---\n");

#if SSF_EC_CONFIG_ENABLE_P256 == 1
        {
            const SSFECCurveParams_t *c = SSFECGetCurveParams(SSF_EC_CURVE_P256);
            SSFECPOINT_DEFINE(G, SSF_EC_MAX_LIMBS);
            SSFECPOINT_DEFINE(R, SSF_EC_MAX_LIMBS);
            SSFBN_DEFINE(k, SSF_EC_MAX_LIMBS);
            const uint32_t iters = 2000u;

            SSFECPointFromAffine(&G, &c->gx, &c->gy, SSF_EC_CURVE_P256);
            t0 = SSFPortGetTick64();
            for (i = 0; i < iters; i++)
            {
                SSFBNRandomBelow(&k, &c->n, &prng);
                SSFECScalarMul(&R, &k, &G, SSF_EC_CURVE_P256);
            }
            t1 = SSFPortGetTick64();
            SSF_UT_PRINTF("  ScalarMul       P-256 [k]G   %u iter: %llu ms\n",
                   (unsigned)iters, (unsigned long long)(t1 - t0));

#if SSF_EC_CONFIG_FIXED_BASE_P256 == 1
            t0 = SSFPortGetTick64();
            for (i = 0; i < iters; i++)
            {
                SSFBNRandomBelow(&k, &c->n, &prng);
                SSFECScalarMulBaseP256(&R, &k);
            }
            t1 = SSFPortGetTick64();
            SSF_UT_PRINTF("  BaseP256 [k]G (fixed-base) %u iter: %llu ms\n",
                   (unsigned)iters, (unsigned long long)(t1 - t0));
#endif /* SSF_EC_CONFIG_FIXED_BASE_P256 */
        }
#endif /* SSF_EC_CONFIG_ENABLE_P256 */

#if SSF_EC_CONFIG_ENABLE_P384 == 1
        {
            const SSFECCurveParams_t *c = SSFECGetCurveParams(SSF_EC_CURVE_P384);
            SSFECPOINT_DEFINE(G, SSF_EC_MAX_LIMBS);
            SSFECPOINT_DEFINE(R, SSF_EC_MAX_LIMBS);
            SSFBN_DEFINE(k, SSF_EC_MAX_LIMBS);
            const uint32_t iters = 1000u;

            SSFECPointFromAffine(&G, &c->gx, &c->gy, SSF_EC_CURVE_P384);
            t0 = SSFPortGetTick64();
            for (i = 0; i < iters; i++)
            {
                SSFBNRandomBelow(&k, &c->n, &prng);
                SSFECScalarMul(&R, &k, &G, SSF_EC_CURVE_P384);
            }
            t1 = SSFPortGetTick64();
            SSF_UT_PRINTF("  ScalarMul       P-384 [k]G   %u iter: %llu ms\n",
                   (unsigned)iters, (unsigned long long)(t1 - t0));

#if SSF_EC_CONFIG_FIXED_BASE_P384 == 1
            t0 = SSFPortGetTick64();
            for (i = 0; i < iters; i++)
            {
                SSFBNRandomBelow(&k, &c->n, &prng);
                SSFECScalarMulBaseP384(&R, &k);
            }
            t1 = SSFPortGetTick64();
            SSF_UT_PRINTF("  BaseP384 [k]G (fixed-base) %u iter: %llu ms\n",
                   (unsigned)iters, (unsigned long long)(t1 - t0));
#endif /* SSF_EC_CONFIG_FIXED_BASE_P384 */
        }
#endif /* SSF_EC_CONFIG_ENABLE_P384 */

#if SSF_EC_CONFIG_ENABLE_P256 == 1
        /* Dual scalar mul (ECDSA verify hot path): u1*G + u2*Q. */
        {
            const SSFECCurveParams_t *c = SSFECGetCurveParams(SSF_EC_CURVE_P256);
            SSFECPOINT_DEFINE(G, SSF_EC_MAX_LIMBS);
            SSFECPOINT_DEFINE(Q, SSF_EC_MAX_LIMBS);
            SSFECPOINT_DEFINE(R, SSF_EC_MAX_LIMBS);
            SSFBN_DEFINE(u1, SSF_EC_MAX_LIMBS);
            SSFBN_DEFINE(u2, SSF_EC_MAX_LIMBS);
            SSFBN_DEFINE(d, SSF_EC_MAX_LIMBS);
            const uint32_t iters = 1000u;

            SSFECPointFromAffine(&G, &c->gx, &c->gy, SSF_EC_CURVE_P256);
            /* Build a representative public key Q = [d]G. */
            SSFBNSetUint32(&d, 0xDEADBEEFu, c->limbs);
            SSFECScalarMul(&Q, &d, &G, SSF_EC_CURVE_P256);

            t0 = SSFPortGetTick64();
            for (i = 0; i < iters; i++)
            {
                SSFBNRandomBelow(&u1, &c->n, &prng);
                SSFBNRandomBelow(&u2, &c->n, &prng);
                SSFECScalarMulDual(&R, &u1, &G, &u2, &Q, SSF_EC_CURVE_P256);
            }
            t1 = SSFPortGetTick64();
            SSF_UT_PRINTF("  ScalarMulDual   P-256 (Shamir)  %u iter: %llu ms\n",
                   (unsigned)iters, (unsigned long long)(t1 - t0));

#if SSF_EC_CONFIG_FIXED_BASE_P256 == 1
            t0 = SSFPortGetTick64();
            for (i = 0; i < iters; i++)
            {
                SSFBNRandomBelow(&u1, &c->n, &prng);
                SSFBNRandomBelow(&u2, &c->n, &prng);
                SSFECScalarMulDualBase(&R, &u1, &u2, &Q, SSF_EC_CURVE_P256);
            }
            t1 = SSFPortGetTick64();
            SSF_UT_PRINTF("  DualBase P-256 (fixed+windowed) %u iter: %llu ms\n",
                   (unsigned)iters, (unsigned long long)(t1 - t0));
#endif /* SSF_EC_CONFIG_FIXED_BASE_P256 */
        }
#endif /* SSF_EC_CONFIG_ENABLE_P256 */

#if SSF_EC_CONFIG_ENABLE_P384 == 1
        {
            const SSFECCurveParams_t *c = SSFECGetCurveParams(SSF_EC_CURVE_P384);
            SSFECPOINT_DEFINE(G, SSF_EC_MAX_LIMBS);
            SSFECPOINT_DEFINE(Q, SSF_EC_MAX_LIMBS);
            SSFECPOINT_DEFINE(R, SSF_EC_MAX_LIMBS);
            SSFBN_DEFINE(u1, SSF_EC_MAX_LIMBS);
            SSFBN_DEFINE(u2, SSF_EC_MAX_LIMBS);
            SSFBN_DEFINE(d, SSF_EC_MAX_LIMBS);
            const uint32_t iters = 500u;

            SSFECPointFromAffine(&G, &c->gx, &c->gy, SSF_EC_CURVE_P384);
            SSFBNSetUint32(&d, 0xCAFEBABEu, c->limbs);
            SSFECScalarMul(&Q, &d, &G, SSF_EC_CURVE_P384);

            t0 = SSFPortGetTick64();
            for (i = 0; i < iters; i++)
            {
                SSFBNRandomBelow(&u1, &c->n, &prng);
                SSFBNRandomBelow(&u2, &c->n, &prng);
                SSFECScalarMulDual(&R, &u1, &G, &u2, &Q, SSF_EC_CURVE_P384);
            }
            t1 = SSFPortGetTick64();
            SSF_UT_PRINTF("  ScalarMulDual   P-384 (Shamir)  %u iter: %llu ms\n",
                   (unsigned)iters, (unsigned long long)(t1 - t0));

#if SSF_EC_CONFIG_FIXED_BASE_P384 == 1
            t0 = SSFPortGetTick64();
            for (i = 0; i < iters; i++)
            {
                SSFBNRandomBelow(&u1, &c->n, &prng);
                SSFBNRandomBelow(&u2, &c->n, &prng);
                SSFECScalarMulDualBase(&R, &u1, &u2, &Q, SSF_EC_CURVE_P384);
            }
            t1 = SSFPortGetTick64();
            SSF_UT_PRINTF("  DualBase P-384 (fixed+windowed) %u iter: %llu ms\n",
                   (unsigned)iters, (unsigned long long)(t1 - t0));
#endif /* SSF_EC_CONFIG_FIXED_BASE_P384 */
        }
#endif /* SSF_EC_CONFIG_ENABLE_P384 */

        /* End-to-end ECDSA sign / keygen / ECDH benchmarks through the ssfecdsa code path. */
#if SSF_EC_CONFIG_ENABLE_P256 == 1
        {
            const SSFECCurveParams_t *c = SSFECGetCurveParams(SSF_EC_CURVE_P256);
            uint8_t privKey[32];
            uint8_t pubKey[1 + 64];
            uint8_t sig[SSF_ECDSA_MAX_SIG_SIZE];
            uint8_t hash[32];
            size_t pubKeyLen;
            size_t sigLen;
            const uint32_t iters = 500u;

            (void)c;
            /* Deterministic placeholder hash; actual content doesn't matter for timing. */
            for (i = 0; i < (uint16_t)sizeof(hash); i++) hash[i] = (uint8_t)(0x42u ^ i);

            /* Fresh keypair for the sign/verify bench loops. */
            SSF_ASSERT(SSFECDSAKeyGen(SSF_EC_CURVE_P256, privKey, sizeof(privKey),
                                      pubKey, sizeof(pubKey), &pubKeyLen) == true);

            t0 = SSFPortGetTick64();
            for (i = 0; i < iters; i++)
            {
                uint8_t pkBuf[32];
                uint8_t pubBuf[1 + 64];
                size_t pkLen;
                SSFECDSAKeyGen(SSF_EC_CURVE_P256, pkBuf, sizeof(pkBuf),
                               pubBuf, sizeof(pubBuf), &pkLen);
            }
            t1 = SSFPortGetTick64();
            SSF_UT_PRINTF("  ECDSAKeyGen     P-256        %u iter: %llu ms\n",
                   (unsigned)iters, (unsigned long long)(t1 - t0));

            sigLen = 0;
#if SSF_ECDSA_CONFIG_ENABLE_SIGN == 1
            t0 = SSFPortGetTick64();
            for (i = 0; i < iters; i++)
            {
                SSF_ASSERT(SSFECDSASign(SSF_EC_CURVE_P256, privKey, sizeof(privKey),
                                        hash, sizeof(hash), sig, sizeof(sig),
                                        &sigLen) == true);
            }
            t1 = SSFPortGetTick64();
            SSF_UT_PRINTF("  ECDSASign       P-256        %u iter: %llu ms\n",
                   (unsigned)iters, (unsigned long long)(t1 - t0));

            t0 = SSFPortGetTick64();
            for (i = 0; i < iters; i++)
            {
                SSF_ASSERT(SSFECDSAVerify(SSF_EC_CURVE_P256, pubKey, pubKeyLen,
                                          hash, sizeof(hash),
                                          sig, sigLen) == true);
            }
            t1 = SSFPortGetTick64();
            SSF_UT_PRINTF("  ECDSAVerify     P-256        %u iter: %llu ms\n",
                   (unsigned)iters, (unsigned long long)(t1 - t0));
#endif /* SSF_ECDSA_CONFIG_ENABLE_SIGN -- sig produced by Sign feeds Verify */
        }
#endif /* SSF_EC_CONFIG_ENABLE_P256 */

        SSF_UT_PRINTF("--- end ssfec microbenchmark ---\n");

        SSFPRNGDeInitContext(&prng);
    }
#endif /* SSF_CONFIG_EC_MICROBENCH */

    /* ---- AUDIT EC-3: SSFECScalarMul traps on a scalar wider than the curve ---- */
#if SSF_EC_CONFIG_ENABLE_P256 == 1
    {
        const SSFECCurveParams_t *c = SSFECGetCurveParams(SSF_EC_CURVE_P256);
        SSFECPOINT_DEFINE(G, SSF_EC_MAX_LIMBS);
        SSFECPOINT_DEFINE(R, SSF_EC_MAX_LIMBS);
        SSFBN_DEFINE(k, SSF_BN_MAX_LIMBS);
        SSFBN_DEFINE(u, SSF_BN_MAX_LIMBS);

        SSFECPointFromAffine(&G, &c->gx, &c->gy, SSF_EC_CURVE_P256);
        SSFBNSetUint32(&k, 5u, (uint16_t)(c->limbs + 1u));
        SSF_ASSERT_TEST(SSFECScalarMul(&R, &k, &G, SSF_EC_CURVE_P256));
        /* The dual and variable-time multiplies trap the same way (EC-S1) */
        SSFBNSetUint32(&u, 3u, c->limbs);
        SSF_ASSERT_TEST(SSFECScalarMulDual(&R, &k, &G, &u, &G, SSF_EC_CURVE_P256));
        SSF_ASSERT_TEST(SSFECScalarMulDual(&R, &u, &G, &k, &G, SSF_EC_CURVE_P256));
#if SSF_EC_CONFIG_FIXED_BASE_P256 == 1
        SSF_ASSERT_TEST(SSFECScalarMulDualBase(&R, &u, &k, &G, SSF_EC_CURVE_P256));
        SSF_ASSERT_TEST(_SSFECScalarMulVTwNAFForTest(&R, &k, &G, SSF_EC_CURVE_P256));
#endif /* SSF_EC_CONFIG_FIXED_BASE_P256 */
        k.len = c->limbs;
        SSFECScalarMul(&R, &k, &G, SSF_EC_CURVE_P256);
        SSF_ASSERT(SSFECPointIsIdentity(&R) == false);
    }
#endif /* SSF_EC_CONFIG_ENABLE_P256 */
}
#ifdef _WIN32
#pragma warning(pop)
#endif
#endif /* SSF_CONFIG_EC_UNIT_TEST */
