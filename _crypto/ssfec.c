/* --------------------------------------------------------------------------------------------- */
/* Small System Framework                                                                        */
/*                                                                                               */
/* ssfec.c                                                                                       */
/* Provides elliptic curve point arithmetic over NIST prime curves P-256 and P-384.              */
/*                                                                                               */
/* FIPS 186-5: Digital Signature Standard (DSS)                                                  */
/* NIST SP 800-186: Recommendations for Discrete Logarithm-based Cryptography                    */
/* SEC 1 v2: Elliptic Curve Cryptography                                                         */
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
#include "ssfcrypt.h"
#include "ssfusexport.h"

#if SSF_CONFIG_EC_UNIT_TEST == 1
/* Test-only exit hook fired AFTER zeroization, BEFORE return; NULL in production. */
void (*_ssfecToAffineTestExitHook)(void *ctx, const SSFBN_t *zInv, const SSFBN_t *zInv2,
                                   const SSFBN_t *zInv3) = NULL;
void *_ssfecToAffineTestExitHookCtx = NULL;
#endif /* SSF_CONFIG_EC_UNIT_TEST */

/* --------------------------------------------------------------------------------------------- */
/* NIST curve parameters (SP 800-186 3.2.1.3 / 3.2.1.4, little-endian limb order)                */
/* --------------------------------------------------------------------------------------------- */

/* --------------------------------------------------------------------------------------------- */
/* P-256 / secp256r1 parameters                                                                  */
/* --------------------------------------------------------------------------------------------- */
#if SSF_EC_CONFIG_ENABLE_P256 == 1
/* a = p - 3 */
static const SSFBNLimb_t _SSFECP256CoefA[8] = {
    0xFFFFFFFCul, 0xFFFFFFFFul, 0xFFFFFFFFul, 0x00000000ul,
    0x00000000ul, 0x00000000ul, 0x00000001ul, 0xFFFFFFFFul
};
/* b = 5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B */
static const SSFBNLimb_t _SSFECP256CoefB[8] = {
    0x27D2604Bul, 0x3BCE3C3Eul, 0xCC53B0F6ul, 0x651D06B0ul,
    0x769886BCul, 0xB3EBBD55ul, 0xAA3A93E7ul, 0x5AC635D8ul
};
/* Gx = 6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296 */
static const SSFBNLimb_t _SSFECP256Gx[8] = {
    0xD898C296ul, 0xF4A13945ul, 0x2DEB33A0ul, 0x77037D81ul,
    0x63A440F2ul, 0xF8BCE6E5ul, 0xE12C4247ul, 0x6B17D1F2ul
};
/* Gy = 4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5 */
static const SSFBNLimb_t _SSFECP256Gy[8] = {
    0x37BF51F5ul, 0xCBB64068ul, 0x6B315ECEul, 0x2BCE3357ul,
    0x7C0F9E16ul, 0x8EE7EB4Aul, 0xFE1A7F9Bul, 0x4FE342E2ul
};
/* n = FFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551 */
static const SSFBNLimb_t _SSFECP256Order[8] = {
    0xFC632551ul, 0xF3B9CAC2ul, 0xA7179E84ul, 0xBCE6FAADul,
    0xFFFFFFFFul, 0xFFFFFFFFul, 0x00000000ul, 0xFFFFFFFFul
};
static const SSFECCurveParams_t _SSFECP256Params =
{
    { (SSFBNLimb_t *)SSFBNNistP256Limbs, 8, 8 }, /* p: shared with ssfbn */
    { (SSFBNLimb_t *)_SSFECP256CoefA,  8, 8 },
    { (SSFBNLimb_t *)_SSFECP256CoefB,  8, 8 },
    { (SSFBNLimb_t *)_SSFECP256Gx, 8, 8 },
    { (SSFBNLimb_t *)_SSFECP256Gy, 8, 8 },
    { (SSFBNLimb_t *)_SSFECP256Order,  8, 8 },
    8,   /* limbs */
    32   /* bytes */
};
#endif /* SSF_EC_CONFIG_ENABLE_P256 */

/* --------------------------------------------------------------------------------------------- */
/* P-384 / secp384r1 parameters                                                                  */
/* --------------------------------------------------------------------------------------------- */
#if SSF_EC_CONFIG_ENABLE_P384 == 1
/* a = p - 3 */
static const SSFBNLimb_t _SSFECP384CoefA[12] = {
    0xFFFFFFFCul, 0x00000000ul, 0x00000000ul, 0xFFFFFFFFul,
    0xFFFFFFFEul, 0xFFFFFFFFul, 0xFFFFFFFFul, 0xFFFFFFFFul,
    0xFFFFFFFFul, 0xFFFFFFFFul, 0xFFFFFFFFul, 0xFFFFFFFFul
};
/* b = B3312FA7E23EE7E4...2A85C8EDD3EC2AEF (SP 800-186 3.2.1.4) */
static const SSFBNLimb_t _SSFECP384CoefB[12] = {
    0xD3EC2AEFul, 0x2A85C8EDul, 0x8A2ED19Dul, 0xC656398Dul,
    0x5013875Aul, 0x0314088Ful, 0xFE814112ul, 0x181D9C6Eul,
    0xE3F82D19ul, 0x988E056Bul, 0xE23EE7E4ul, 0xB3312FA7ul
};
/* Gx = AA87CA22BE8B0537...3A545E3872760AB7 (SP 800-186 3.2.1.4) */
static const SSFBNLimb_t _SSFECP384Gx[12] = {
    0x72760AB7ul, 0x3A545E38ul, 0xBF55296Cul, 0x5502F25Dul,
    0x82542A38ul, 0x59F741E0ul, 0x8BA79B98ul, 0x6E1D3B62ul,
    0xF320AD74ul, 0x8EB1C71Eul, 0xBE8B0537ul, 0xAA87CA22ul
};
/* Gy = 3617DE4A96262C6F...7A431D7C90EA0E5F (SP 800-186 3.2.1.4) */
static const SSFBNLimb_t _SSFECP384Gy[12] = {
    0x90EA0E5Ful, 0x7A431D7Cul, 0x1D7E819Dul, 0x0A60B1CEul,
    0xB5F0B8C0ul, 0xE9DA3113ul, 0x289A147Cul, 0xF8F41DBDul,
    0x9292DC29ul, 0x5D9E98BFul, 0x96262C6Ful, 0x3617DE4Aul
};
/* n = FFFFFFFFFFFFFFFF...ECEC196ACCC52973 (SP 800-186 3.2.1.4) */
static const SSFBNLimb_t _SSFECP384Order[12] = {
    0xCCC52973ul, 0xECEC196Aul, 0x48B0A77Aul, 0x581A0DB2ul,
    0xF4372DDFul, 0xC7634D81ul, 0xFFFFFFFFul, 0xFFFFFFFFul,
    0xFFFFFFFFul, 0xFFFFFFFFul, 0xFFFFFFFFul, 0xFFFFFFFFul
};
static const SSFECCurveParams_t _SSFECP384Params =
{
    { (SSFBNLimb_t *)SSFBNNistP384Limbs, 12, 12 }, /* p: shared with ssfbn */
    { (SSFBNLimb_t *)_SSFECP384CoefA,  12, 12 },
    { (SSFBNLimb_t *)_SSFECP384CoefB,  12, 12 },
    { (SSFBNLimb_t *)_SSFECP384Gx, 12, 12 },
    { (SSFBNLimb_t *)_SSFECP384Gy, 12, 12 },
    { (SSFBNLimb_t *)_SSFECP384Order,  12, 12 },
    12,  /* limbs */
    48   /* bytes */
};
#endif /* SSF_EC_CONFIG_ENABLE_P384 */

/* --------------------------------------------------------------------------------------------- */
/* Returns curve parameters for the given curve.                                                 */
/* --------------------------------------------------------------------------------------------- */
const SSFECCurveParams_t *SSFECGetCurveParams(SSFECCurve_t curve)
{
    switch (curve)
    {
#if SSF_EC_CONFIG_ENABLE_P256 == 1
    case SSF_EC_CURVE_P256: return &_SSFECP256Params;
#endif
#if SSF_EC_CONFIG_ENABLE_P384 == 1
    case SSF_EC_CURVE_P384: return &_SSFECP384Params;
#endif
    default: return NULL;
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Internal: point doubling in Jacobian coords (EFD dbl-2001-b, a=-3 opt, 3M+5S, may alias p).   */
/* --------------------------------------------------------------------------------------------- */
static void _SSFECPointDouble(SSFECPoint_t *rOut, const SSFECPoint_t *p,
                              const SSFECCurveParams_t *c)
{
    SSFBN_DEFINE(delta, SSF_EC_MAX_LIMBS);
    SSFBN_DEFINE(gamma, SSF_EC_MAX_LIMBS);
    SSFBN_DEFINE(beta, SSF_EC_MAX_LIMBS);
    SSFBN_DEFINE(alpha, SSF_EC_MAX_LIMBS);
    SSFBN_DEFINE(tmp, SSF_EC_MAX_LIMBS);

    SSF_REQUIRE(rOut != NULL);
    SSF_REQUIRE(rOut->x.limbs != NULL);
    SSF_REQUIRE(rOut->y.limbs != NULL);
    SSF_REQUIRE(rOut->z.limbs != NULL);
    SSF_REQUIRE(p != NULL);
    SSF_REQUIRE(p->x.limbs != NULL);
    SSF_REQUIRE(p->y.limbs != NULL);
    SSF_REQUIRE(p->z.limbs != NULL);
    SSF_REQUIRE(c != NULL);
    SSF_REQUIRE(rOut->x.cap >= c->limbs);
    SSF_REQUIRE(rOut->y.cap >= c->limbs);
    SSF_REQUIRE(rOut->z.cap >= c->limbs);

    /* Formulas produce Z3 = 0 when Z1 = 0, preserving the identity. */

    /* delta = Z1^2 */
    SSFBNModMulNISTPrime(&delta, &p->z, &p->z, &c->p);

    /* gamma = Y1^2 */
    SSFBNModMulNISTPrime(&gamma, &p->y, &p->y, &c->p);

    /* beta = X1 * gamma = X1 * Y1^2 */
    SSFBNModMulNISTPrime(&beta, &p->x, &gamma, &c->p);

    /* alpha = 3 * (X1 - delta) * (X1 + delta)  [a = -3 optimization] */
    SSFBNModSub(&tmp, &p->x, &delta, &c->p);
    SSFBNModAdd(&alpha, &p->x, &delta, &c->p);
    SSFBNModMulNISTPrime(&alpha, &tmp, &alpha, &c->p);
    SSFBNModAdd(&tmp, &alpha, &alpha, &c->p);
    SSFBNModAdd(&alpha, &tmp, &alpha, &c->p);

    /* Z3 = (Y1 + Z1)^2 - gamma - delta (must compute before overwriting rOut->x or rOut->y). */
    SSFBNModAdd(&tmp, &p->y, &p->z, &c->p);
    SSFBNModMulNISTPrime(&rOut->z, &tmp, &tmp, &c->p);
    SSFBNModSub(&rOut->z, &rOut->z, &gamma, &c->p);
    SSFBNModSub(&rOut->z, &rOut->z, &delta, &c->p);

    /* X3 = alpha^2 - 8 * beta */
    SSFBNModMulNISTPrime(&rOut->x, &alpha, &alpha, &c->p);
    SSFBNModAdd(&tmp, &beta, &beta, &c->p);
    SSFBNModAdd(&tmp, &tmp, &tmp, &c->p); /* 4 * beta */
    SSFBNModAdd(&delta, &tmp, &tmp, &c->p); /* 8 * beta (reuse delta) */
    SSFBNModSub(&rOut->x, &rOut->x, &delta, &c->p);

    /* Y3 = alpha * (4 * beta - X3) - 8 * gamma^2 */
    SSFBNModSub(&tmp, &tmp, &rOut->x, &c->p); /* 4*beta - X3 (tmp was 4*beta) */
    SSFBNModMulNISTPrime(&tmp, &alpha, &tmp, &c->p);
    SSFBNModMulNISTPrime(&gamma, &gamma, &gamma, &c->p); /* gamma^2 = Y1^4 */
    SSFBNModAdd(&gamma, &gamma, &gamma, &c->p); /* 2 * Y1^4 */
    SSFBNModAdd(&gamma, &gamma, &gamma, &c->p); /* 4 * Y1^4 */
    SSFBNModAdd(&gamma, &gamma, &gamma, &c->p); /* 8 * Y1^4 */
    SSFBNModSub(&rOut->y, &tmp, &gamma, &c->p);

    /* Zeroize scratch holding values derived from the secret scalar. */
    SSFBNZeroize(&delta);
    SSFBNZeroize(&gamma);
    SSFBNZeroize(&beta);
    SSFBNZeroize(&alpha);
    SSFBNZeroize(&tmp);
}

/* --------------------------------------------------------------------------------------------- */
/* Internal: full Jacobian point addition (12M+4S; rOut may alias p or q).                       */
/* --------------------------------------------------------------------------------------------- */
static void _SSFECPointAddFull(SSFECPoint_t *rOut, const SSFECPoint_t *p, const SSFECPoint_t *q,
                               const SSFECCurveParams_t *c)
{
    SSFBN_DEFINE(t1, SSF_EC_MAX_LIMBS);
    SSFBN_DEFINE(t2, SSF_EC_MAX_LIMBS);
    SSFBN_DEFINE(t3, SSF_EC_MAX_LIMBS);
    SSFBN_DEFINE(t4, SSF_EC_MAX_LIMBS);
    SSFBN_DEFINE(t5, SSF_EC_MAX_LIMBS);
    SSFBN_DEFINE(t6, SSF_EC_MAX_LIMBS);
    SSFECPOINT_DEFINE(P, SSF_EC_MAX_LIMBS);
    SSFECPOINT_DEFINE(Q, SSF_EC_MAX_LIMBS);
    SSFECPOINT_DEFINE(dblP, SSF_EC_MAX_LIMBS);
    SSFECPOINT_DEFINE(zeroPt, SSF_EC_MAX_LIMBS);
    SSFBNLimb_t z1z;
    SSFBNLimb_t z2z;
    SSFBNLimb_t hz;
    SSFBNLimb_t rz;
    SSFBNLimb_t hzAndRz;
    SSFBNLimb_t hzAndNotRz;

    SSF_REQUIRE(rOut != NULL);
    SSF_REQUIRE(rOut->x.limbs != NULL);
    SSF_REQUIRE(rOut->y.limbs != NULL);
    SSF_REQUIRE(rOut->z.limbs != NULL);
    SSF_REQUIRE(p != NULL);
    SSF_REQUIRE(p->x.limbs != NULL);
    SSF_REQUIRE(p->y.limbs != NULL);
    SSF_REQUIRE(p->z.limbs != NULL);
    SSF_REQUIRE(q != NULL);
    SSF_REQUIRE(q->x.limbs != NULL);
    SSF_REQUIRE(q->y.limbs != NULL);
    SSF_REQUIRE(q->z.limbs != NULL);
    SSF_REQUIRE(c != NULL);
    SSF_REQUIRE(rOut->x.cap >= c->limbs);
    SSF_REQUIRE(rOut->y.cap >= c->limbs);
    SSF_REQUIRE(rOut->z.cap >= c->limbs);

    /* Save p and q so general formulas can run unconditionally even when rOut aliases. */
    SSFBNCopy(&P.x, &p->x); SSFBNCopy(&P.y, &p->y); SSFBNCopy(&P.z, &p->z);
    SSFBNCopy(&Q.x, &q->x); SSFBNCopy(&Q.y, &q->y); SSFBNCopy(&Q.z, &q->z);

    /* Pre-compute Double(P) for the P==Q select branch (before rOut is touched). */
    _SSFECPointDouble(&dblP, &P, c);

    /* zeroPt = identity (X=0, Y=1, Z=0) for the P == -Q branch. */
    SSFBNSetZero(&zeroPt.x, c->limbs);
    SSFBNSetOne(&zeroPt.y, c->limbs);
    SSFBNSetZero(&zeroPt.z, c->limbs);

    /* z1_sq = Z1^2, z2_sq = Z2^2 */
    SSFBNModMulNISTPrime(&t1, &P.z, &P.z, &c->p); /* t1 = Z1^2 */
    SSFBNModMulNISTPrime(&t2, &Q.z, &Q.z, &c->p); /* t2 = Z2^2 */

    /* z1_cu = Z1 * Z1^2, z2_cu = Z2 * Z2^2 */
    SSFBNModMulNISTPrime(&t3, &P.z, &t1, &c->p); /* t3 = Z1^3 */
    SSFBNModMulNISTPrime(&t4, &Q.z, &t2, &c->p); /* t4 = Z2^3 */

    /* U1 = X1 * Z2^2, U2 = X2 * Z1^2 */
    SSFBNModMulNISTPrime(&t5, &P.x, &t2, &c->p); /* t5 = U1 = X1*Z2^2 */
    SSFBNModMulNISTPrime(&t2, &Q.x, &t1, &c->p); /* t2 = U2 = X2*Z1^2 (reuse t2) */

    /* S1 = Y1 * Z2^3, S2 = Y2 * Z1^3 */
    SSFBNModMulNISTPrime(&t1, &P.y, &t4, &c->p); /* t1 = S1 = Y1*Z2^3 (reuse t1) */
    SSFBNModMulNISTPrime(&t4, &Q.y, &t3, &c->p); /* t4 = S2 = Y2*Z1^3 (reuse t4) */

    /* H = U2 - U1, R = S2 - S1 */
    SSFBNModSub(&t3, &t2, &t5, &c->p); /* t3 = H = U2 - U1 (reuse t3) */
    SSFBNModSub(&t2, &t4, &t1, &c->p); /* t2 = R = S2 - S1 (reuse t2) */

    /* Capture special-case flags before the formulas overwrite their inputs. */
    z1z = (SSFBNLimb_t)SSFBNIsZero(&P.z);
    z2z = (SSFBNLimb_t)SSFBNIsZero(&Q.z);
    hz  = (SSFBNLimb_t)SSFBNIsZero(&t3); /* H == 0 */
    rz  = (SSFBNLimb_t)SSFBNIsZero(&t2); /* R == 0 */

    /* t4 = H^2 */
    SSFBNModMulNISTPrime(&t4, &t3, &t3, &c->p);
    /* t6 = H^3 */
    SSFBNModMulNISTPrime(&t6, &t3, &t4, &c->p);
    /* U1H2 = U1 * H^2 */
    SSFBNModMulNISTPrime(&t5, &t5, &t4, &c->p);

    /* Z3 = Z1 * Z2 * H */
    SSFBNModMulNISTPrime(&rOut->z, &P.z, &Q.z, &c->p);
    SSFBNModMulNISTPrime(&rOut->z, &rOut->z, &t3, &c->p);

    /* X3 = R^2 - H^3 - 2 * U1H2 */
    SSFBNModMulNISTPrime(&rOut->x, &t2, &t2, &c->p);
    SSFBNModSub(&rOut->x, &rOut->x, &t6, &c->p);
    SSFBNModAdd(&t4, &t5, &t5, &c->p);
    SSFBNModSub(&rOut->x, &rOut->x, &t4, &c->p);

    /* Y3 = R * (U1H2 - X3) - S1 * H^3 */
    SSFBNModSub(&t5, &t5, &rOut->x, &c->p);
    SSFBNModMulNISTPrime(&t5, &t2, &t5, &c->p);
    SSFBNModMulNISTPrime(&t1, &t1, &t6, &c->p);
    SSFBNModSub(&rOut->y, &t5, &t1, &c->p);

    /* CT cascade: default = general add; later overrides win (z1z is highest priority). */
    hzAndRz    = hz & rz;
    hzAndNotRz = hz & ((SSFBNLimb_t)1u ^ rz);

    SSFBNCondCopy(&rOut->x, &zeroPt.x, hzAndNotRz);
    SSFBNCondCopy(&rOut->y, &zeroPt.y, hzAndNotRz);
    SSFBNCondCopy(&rOut->z, &zeroPt.z, hzAndNotRz);

    SSFBNCondCopy(&rOut->x, &dblP.x, hzAndRz);
    SSFBNCondCopy(&rOut->y, &dblP.y, hzAndRz);
    SSFBNCondCopy(&rOut->z, &dblP.z, hzAndRz);

    SSFBNCondCopy(&rOut->x, &P.x, z2z);
    SSFBNCondCopy(&rOut->y, &P.y, z2z);
    SSFBNCondCopy(&rOut->z, &P.z, z2z);

    SSFBNCondCopy(&rOut->x, &Q.x, z1z);
    SSFBNCondCopy(&rOut->y, &Q.y, z1z);
    SSFBNCondCopy(&rOut->z, &Q.z, z1z);

    /* Zeroize scratch holding values derived from the secret scalar. */
    SSFBNZeroize(&t1); SSFBNZeroize(&t2); SSFBNZeroize(&t3);
    SSFBNZeroize(&t4); SSFBNZeroize(&t5); SSFBNZeroize(&t6);
    SSFBNZeroize(&P.x); SSFBNZeroize(&P.y); SSFBNZeroize(&P.z);
    SSFBNZeroize(&Q.x); SSFBNZeroize(&Q.y); SSFBNZeroize(&Q.z);
    SSFBNZeroize(&dblP.x); SSFBNZeroize(&dblP.y); SSFBNZeroize(&dblP.z);
}

/* --------------------------------------------------------------------------------------------- */
/* Internal: mixed-coordinate addition; q->z must be 1 (affine) or 0 (identity). May alias.      */
/* --------------------------------------------------------------------------------------------- */
static void _SSFECPointAddMixed(SSFECPoint_t *rOut, const SSFECPoint_t *p, const SSFECPoint_t *q,
                                const SSFECCurveParams_t *c)
{
    SSFBN_DEFINE(t1, SSF_EC_MAX_LIMBS);
    SSFBN_DEFINE(t2, SSF_EC_MAX_LIMBS);
    SSFBN_DEFINE(t3, SSF_EC_MAX_LIMBS);
    SSFBN_DEFINE(t4, SSF_EC_MAX_LIMBS);
    SSFBN_DEFINE(t5, SSF_EC_MAX_LIMBS);
    SSFBN_DEFINE(t6, SSF_EC_MAX_LIMBS);
    SSFECPOINT_DEFINE(P, SSF_EC_MAX_LIMBS);
    SSFECPOINT_DEFINE(Q, SSF_EC_MAX_LIMBS);
    SSFECPOINT_DEFINE(dblP, SSF_EC_MAX_LIMBS);
    SSFECPOINT_DEFINE(zeroPt, SSF_EC_MAX_LIMBS);
    SSFBNLimb_t z1z;
    SSFBNLimb_t z2z;
    SSFBNLimb_t hz;
    SSFBNLimb_t rz;
    SSFBNLimb_t hzAndRz;
    SSFBNLimb_t hzAndNotRz;

    SSF_REQUIRE(rOut != NULL);
    SSF_REQUIRE(rOut->x.limbs != NULL);
    SSF_REQUIRE(rOut->y.limbs != NULL);
    SSF_REQUIRE(rOut->z.limbs != NULL);
    SSF_REQUIRE(p != NULL);
    SSF_REQUIRE(p->x.limbs != NULL);
    SSF_REQUIRE(p->y.limbs != NULL);
    SSF_REQUIRE(p->z.limbs != NULL);
    SSF_REQUIRE(q != NULL);
    SSF_REQUIRE(q->x.limbs != NULL);
    SSF_REQUIRE(q->y.limbs != NULL);
    SSF_REQUIRE(q->z.limbs != NULL);
    SSF_REQUIRE(c != NULL);
    SSF_REQUIRE(rOut->x.cap >= c->limbs);
    SSF_REQUIRE(rOut->y.cap >= c->limbs);
    SSF_REQUIRE(rOut->z.cap >= c->limbs);

    /* Save p, q so the formulas can run safely even when rOut aliases either. */
    SSFBNCopy(&P.x, &p->x); SSFBNCopy(&P.y, &p->y); SSFBNCopy(&P.z, &p->z);
    SSFBNCopy(&Q.x, &q->x); SSFBNCopy(&Q.y, &q->y); SSFBNCopy(&Q.z, &q->z);

    /* Pre-compute Double(P) for the P==Q case. */
    _SSFECPointDouble(&dblP, &P, c);

    /* zeroPt = identity */
    SSFBNSetZero(&zeroPt.x, c->limbs);
    SSFBNSetOne(&zeroPt.y, c->limbs);
    SSFBNSetZero(&zeroPt.z, c->limbs);

    /* General mixed-coordinate add (assume Z2 = 1; U1 = X1, S1 = Y1). */
    SSFBNModMulNISTPrime(&t1, &P.z, &P.z, &c->p); /* t1 = Z1^2 */
    SSFBNModMulNISTPrime(&t3, &P.z, &t1, &c->p); /* t3 = Z1^3 */
    SSFBNModMulNISTPrime(&t2, &Q.x, &t1, &c->p); /* t2 = U2 = X2 * Z1^2 */
    SSFBNModMulNISTPrime(&t4, &Q.y, &t3, &c->p); /* t4 = S2 = Y2 * Z1^3 */
    SSFBNModSub(&t3, &t2, &P.x, &c->p); /* t3 = H = U2 - X1 (U1 = X1) */
    SSFBNModSub(&t2, &t4, &P.y, &c->p); /* t2 = R = S2 - Y1 (S1 = Y1) */

    /* Capture flags before continuing. */
    z1z = (SSFBNLimb_t)SSFBNIsZero(&P.z);
    z2z = (SSFBNLimb_t)SSFBNIsZero(&Q.z);
    hz  = (SSFBNLimb_t)SSFBNIsZero(&t3);
    rz  = (SSFBNLimb_t)SSFBNIsZero(&t2);

    SSFBNModMulNISTPrime(&t4, &t3, &t3, &c->p); /* t4 = H^2 */
    SSFBNModMulNISTPrime(&t6, &t3, &t4, &c->p); /* t6 = H^3 */
    SSFBNModMulNISTPrime(&t5, &P.x, &t4, &c->p); /* t5 = U1*H^2 = X1*H^2 */

    /* Z3 = Z1 * H (skipping the Z1*Z2 step from the full add). */
    SSFBNModMulNISTPrime(&rOut->z, &P.z, &t3, &c->p);

    /* X3 = R^2 - H^3 - 2 * U1*H^2 */
    SSFBNModMulNISTPrime(&rOut->x, &t2, &t2, &c->p);
    SSFBNModSub(&rOut->x, &rOut->x, &t6, &c->p);
    SSFBNModAdd(&t4, &t5, &t5, &c->p);
    SSFBNModSub(&rOut->x, &rOut->x, &t4, &c->p);

    /* Y3 = R * (U1*H^2 - X3) - S1 * H^3 = R * (X1*H^2 - X3) - Y1 * H^3 */
    SSFBNModSub(&t5, &t5, &rOut->x, &c->p);
    SSFBNModMulNISTPrime(&t5, &t2, &t5, &c->p);
    SSFBNModMulNISTPrime(&t1, &P.y, &t6, &c->p); /* t1 = Y1 * H^3 (reuse t1) */
    SSFBNModSub(&rOut->y, &t5, &t1, &c->p);

    /* CT cascade -- same priority order as the full add. */
    hzAndRz    = hz & rz;
    hzAndNotRz = hz & ((SSFBNLimb_t)1u ^ rz);

    SSFBNCondCopy(&rOut->x, &zeroPt.x, hzAndNotRz);
    SSFBNCondCopy(&rOut->y, &zeroPt.y, hzAndNotRz);
    SSFBNCondCopy(&rOut->z, &zeroPt.z, hzAndNotRz);

    SSFBNCondCopy(&rOut->x, &dblP.x, hzAndRz);
    SSFBNCondCopy(&rOut->y, &dblP.y, hzAndRz);
    SSFBNCondCopy(&rOut->z, &dblP.z, hzAndRz);

    SSFBNCondCopy(&rOut->x, &P.x, z2z);
    SSFBNCondCopy(&rOut->y, &P.y, z2z);
    SSFBNCondCopy(&rOut->z, &P.z, z2z);

    SSFBNCondCopy(&rOut->x, &Q.x, z1z);
    SSFBNCondCopy(&rOut->y, &Q.y, z1z);
    SSFBNCondCopy(&rOut->z, &Q.z, z1z);

    /* Zeroize scratch. */
    SSFBNZeroize(&t1); SSFBNZeroize(&t2); SSFBNZeroize(&t3);
    SSFBNZeroize(&t4); SSFBNZeroize(&t5); SSFBNZeroize(&t6);
    SSFBNZeroize(&P.x); SSFBNZeroize(&P.y); SSFBNZeroize(&P.z);
    SSFBNZeroize(&Q.x); SSFBNZeroize(&Q.y); SSFBNZeroize(&Q.z);
    SSFBNZeroize(&dblP.x); SSFBNZeroize(&dblP.y); SSFBNZeroize(&dblP.z);
}

#if SSF_CONFIG_EC_UNIT_TEST == 1
/* --------------------------------------------------------------------------------------------- */
/* Unit test access to _SSFECPointAddMixed.                                                      */
/* --------------------------------------------------------------------------------------------- */
void _SSFECPointAddMixedForTest(SSFECPoint_t *rOut, const SSFECPoint_t *p, const SSFECPoint_t *q,
                                SSFECCurve_t curve)
{
    SSF_REQUIRE(rOut != NULL);
    SSF_REQUIRE(p != NULL);
    SSF_REQUIRE(q != NULL);

    _SSFECPointAddMixed(rOut, p, q, SSFECGetCurveParams(curve));
}
#endif

/* --------------------------------------------------------------------------------------------- */
/* Internal: comb-runtime mixed addition; caller MUST guarantee P != Q (skips Double(P) setup).  */
/* --------------------------------------------------------------------------------------------- */
static void _SSFECPointAddMixedNoDouble(SSFECPoint_t *rOut, const SSFECPoint_t *p,
                                        const SSFECPoint_t *q, const SSFECCurveParams_t *c)
{
    SSFBN_DEFINE(t1, SSF_EC_MAX_LIMBS);
    SSFBN_DEFINE(t2, SSF_EC_MAX_LIMBS);
    SSFBN_DEFINE(t3, SSF_EC_MAX_LIMBS);
    SSFBN_DEFINE(t4, SSF_EC_MAX_LIMBS);
    SSFBN_DEFINE(t5, SSF_EC_MAX_LIMBS);
    SSFBN_DEFINE(t6, SSF_EC_MAX_LIMBS);
    SSFECPOINT_DEFINE(P, SSF_EC_MAX_LIMBS);
    SSFECPOINT_DEFINE(Q, SSF_EC_MAX_LIMBS);
    SSFECPOINT_DEFINE(zeroPt, SSF_EC_MAX_LIMBS);
    SSFBNLimb_t z1z;
    SSFBNLimb_t z2z;
    SSFBNLimb_t hz;
    SSFBNLimb_t rz;
    SSFBNLimb_t hzAndNotRz;

    SSF_REQUIRE(rOut != NULL);
    SSF_REQUIRE(rOut->x.limbs != NULL);
    SSF_REQUIRE(rOut->y.limbs != NULL);
    SSF_REQUIRE(rOut->z.limbs != NULL);
    SSF_REQUIRE(p != NULL);
    SSF_REQUIRE(p->x.limbs != NULL);
    SSF_REQUIRE(p->y.limbs != NULL);
    SSF_REQUIRE(p->z.limbs != NULL);
    SSF_REQUIRE(q != NULL);
    SSF_REQUIRE(q->x.limbs != NULL);
    SSF_REQUIRE(q->y.limbs != NULL);
    SSF_REQUIRE(q->z.limbs != NULL);
    SSF_REQUIRE(c != NULL);
    SSF_REQUIRE(rOut->x.cap >= c->limbs);
    SSF_REQUIRE(rOut->y.cap >= c->limbs);
    SSF_REQUIRE(rOut->z.cap >= c->limbs);

    /* Save p, q for safe aliasing of rOut. */
    SSFBNCopy(&P.x, &p->x); SSFBNCopy(&P.y, &p->y); SSFBNCopy(&P.z, &p->z);
    SSFBNCopy(&Q.x, &q->x); SSFBNCopy(&Q.y, &q->y); SSFBNCopy(&Q.z, &q->z);

    SSFBNSetZero(&zeroPt.x, c->limbs);
    SSFBNSetOne(&zeroPt.y, c->limbs);
    SSFBNSetZero(&zeroPt.z, c->limbs);

    /* General mixed-coordinate add (assume Z2 = 1) -- same formulas as _SSFECPointAddMixed. */
    SSFBNModMulNISTPrime(&t1, &P.z, &P.z, &c->p);
    SSFBNModMulNISTPrime(&t3, &P.z, &t1, &c->p);
    SSFBNModMulNISTPrime(&t2, &Q.x, &t1, &c->p);
    SSFBNModMulNISTPrime(&t4, &Q.y, &t3, &c->p);
    SSFBNModSub(&t3, &t2, &P.x, &c->p);
    SSFBNModSub(&t2, &t4, &P.y, &c->p);

    z1z = (SSFBNLimb_t)SSFBNIsZero(&P.z);
    z2z = (SSFBNLimb_t)SSFBNIsZero(&Q.z);
    hz  = (SSFBNLimb_t)SSFBNIsZero(&t3);
    rz  = (SSFBNLimb_t)SSFBNIsZero(&t2);

    SSFBNModMulNISTPrime(&t4, &t3, &t3, &c->p);
    SSFBNModMulNISTPrime(&t6, &t3, &t4, &c->p);
    SSFBNModMulNISTPrime(&t5, &P.x, &t4, &c->p);

    SSFBNModMulNISTPrime(&rOut->z, &P.z, &t3, &c->p);

    SSFBNModMulNISTPrime(&rOut->x, &t2, &t2, &c->p);
    SSFBNModSub(&rOut->x, &rOut->x, &t6, &c->p);
    SSFBNModAdd(&t4, &t5, &t5, &c->p);
    SSFBNModSub(&rOut->x, &rOut->x, &t4, &c->p);

    SSFBNModSub(&t5, &t5, &rOut->x, &c->p);
    SSFBNModMulNISTPrime(&t5, &t2, &t5, &c->p);
    SSFBNModMulNISTPrime(&t1, &P.y, &t6, &c->p);
    SSFBNModSub(&rOut->y, &t5, &t1, &c->p);

    /* CT cascade: three overrides only (caller guarantees P != Q so no doubling case). */
    hzAndNotRz = hz & ((SSFBNLimb_t)1u ^ rz);

    SSFBNCondCopy(&rOut->x, &zeroPt.x, hzAndNotRz);
    SSFBNCondCopy(&rOut->y, &zeroPt.y, hzAndNotRz);
    SSFBNCondCopy(&rOut->z, &zeroPt.z, hzAndNotRz);

    SSFBNCondCopy(&rOut->x, &P.x, z2z);
    SSFBNCondCopy(&rOut->y, &P.y, z2z);
    SSFBNCondCopy(&rOut->z, &P.z, z2z);

    SSFBNCondCopy(&rOut->x, &Q.x, z1z);
    SSFBNCondCopy(&rOut->y, &Q.y, z1z);
    SSFBNCondCopy(&rOut->z, &Q.z, z1z);

    /* Zeroize scratch. */
    SSFBNZeroize(&t1); SSFBNZeroize(&t2); SSFBNZeroize(&t3);
    SSFBNZeroize(&t4); SSFBNZeroize(&t5); SSFBNZeroize(&t6);
    SSFBNZeroize(&P.x); SSFBNZeroize(&P.y); SSFBNZeroize(&P.z);
    SSFBNZeroize(&Q.x); SSFBNZeroize(&Q.y); SSFBNZeroize(&Q.z);
}

#if SSF_CONFIG_EC_UNIT_TEST == 1
/* --------------------------------------------------------------------------------------------- */
/* Unit test access to _SSFECPointAddMixedNoDouble.                                              */
/* --------------------------------------------------------------------------------------------- */
void _SSFECPointAddMixedNoDoubleForTest(SSFECPoint_t *rOut, const SSFECPoint_t *p,
                                        const SSFECPoint_t *q, SSFECCurve_t curve)
{
    SSF_REQUIRE(rOut != NULL);
    SSF_REQUIRE(p != NULL);
    SSF_REQUIRE(q != NULL);

    _SSFECPointAddMixedNoDouble(rOut, p, q, SSFECGetCurveParams(curve));
}
#endif

/* --------------------------------------------------------------------------------------------- */
/* Set point to identity.                                                                        */
/* --------------------------------------------------------------------------------------------- */
void SSFECPointSetIdentity(SSFECPoint_t *ptOut, SSFECCurve_t curve)
{
    const SSFECCurveParams_t *c = SSFECGetCurveParams(curve);

    SSF_REQUIRE(ptOut != NULL);
    SSF_REQUIRE(ptOut->x.limbs != NULL);
    SSF_REQUIRE(ptOut->y.limbs != NULL);
    SSF_REQUIRE(ptOut->z.limbs != NULL);
    SSF_REQUIRE(c != NULL);
    SSF_REQUIRE(ptOut->x.cap >= c->limbs);
    SSF_REQUIRE(ptOut->y.cap >= c->limbs);
    SSF_REQUIRE(ptOut->z.cap >= c->limbs);

    SSFBNSetZero(&ptOut->x, c->limbs);
    SSFBNSetOne(&ptOut->y, c->limbs);
    SSFBNSetZero(&ptOut->z, c->limbs);
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if point is identity (Z == 0).                                                   */
/* --------------------------------------------------------------------------------------------- */
bool SSFECPointIsIdentity(const SSFECPoint_t *pt)
{
    SSF_REQUIRE(pt != NULL);
    SSF_REQUIRE(pt->z.limbs != NULL);

    return SSFBNIsZero(&pt->z);
}

/* --------------------------------------------------------------------------------------------- */
/* Set Jacobian point from affine coordinates.                                                   */
/* --------------------------------------------------------------------------------------------- */
void SSFECPointFromAffine(SSFECPoint_t *ptOut, const SSFBN_t *x, const SSFBN_t *y,
                          SSFECCurve_t curve)
{
    const SSFECCurveParams_t *c = SSFECGetCurveParams(curve);

    SSF_REQUIRE(ptOut != NULL);
    SSF_REQUIRE(ptOut->x.limbs != NULL);
    SSF_REQUIRE(ptOut->y.limbs != NULL);
    SSF_REQUIRE(ptOut->z.limbs != NULL);
    SSF_REQUIRE(x != NULL);
    SSF_REQUIRE(x->limbs != NULL);
    SSF_REQUIRE(y != NULL);
    SSF_REQUIRE(y->limbs != NULL);
    SSF_REQUIRE(c != NULL);
    SSF_REQUIRE(ptOut->x.cap >= x->len);
    SSF_REQUIRE(ptOut->y.cap >= y->len);
    SSF_REQUIRE(ptOut->z.cap >= c->limbs);

    SSFBNCopy(&ptOut->x, x);
    SSFBNCopy(&ptOut->y, y);
    SSFBNSetOne(&ptOut->z, c->limbs);
}

/* --------------------------------------------------------------------------------------------- */
/* If pt is not identity, writes affine xOut = X/Z^2 and yOut = Y/Z^3, returns true, else false. */
/* --------------------------------------------------------------------------------------------- */
bool SSFECPointToAffine(SSFBN_t *xOut, SSFBN_t *yOut, const SSFECPoint_t *pt, SSFECCurve_t curve)
{
    const SSFECCurveParams_t *c = SSFECGetCurveParams(curve);
    SSFBN_DEFINE(zInv, SSF_EC_MAX_LIMBS);
    SSFBN_DEFINE(zInv2, SSF_EC_MAX_LIMBS);
    SSFBN_DEFINE(zInv3, SSF_EC_MAX_LIMBS);
    bool ok = false;

    SSF_REQUIRE(xOut != NULL);
    SSF_REQUIRE(xOut->limbs != NULL);
    SSF_REQUIRE(yOut != NULL);
    SSF_REQUIRE(yOut->limbs != NULL);
    SSF_REQUIRE(pt != NULL);
    SSF_REQUIRE(pt->x.limbs != NULL);
    SSF_REQUIRE(pt->y.limbs != NULL);
    SSF_REQUIRE(pt->z.limbs != NULL);
    SSF_REQUIRE(c != NULL);
    SSF_REQUIRE(xOut->cap >= c->limbs);
    SSF_REQUIRE(yOut->cap >= c->limbs);

    /* Is it the identity (Z = 0, which has no affine coordinates)? */
    if (SSFBNIsZero(&pt->z)) goto cleanup;

    /* zInv = Z^(-1) mod p, constant-time at curve width */
    if (!SSFBNModInvSmall(&zInv, &pt->z, &c->p)) goto cleanup;

    /* zInv2 = Z^(-2), zInv3 = Z^(-3) */
    SSFBNModMulNISTPrime(&zInv2, &zInv, &zInv, &c->p);
    SSFBNModMulNISTPrime(&zInv3, &zInv2, &zInv, &c->p);

    /* x = X * Z^(-2), y = Y * Z^(-3) */
    SSFBNModMulNISTPrime(xOut, &pt->x, &zInv2, &c->p);
    SSFBNModMulNISTPrime(yOut, &pt->y, &zInv3, &c->p);
    ok = true;

cleanup:
    /* Wipe the Z inverses, which reveal Z. */
    SSFBNZeroize(&zInv);
    SSFBNZeroize(&zInv2);
    SSFBNZeroize(&zInv3);
#if SSF_CONFIG_EC_UNIT_TEST == 1
    /* Is a test exit hook installed? */
    if (_ssfecToAffineTestExitHook != NULL)
    {
        /* Yes, let it check the inverses were wiped */
        _ssfecToAffineTestExitHook(_ssfecToAffineTestExitHookCtx, &zInv, &zInv2, &zInv3);
    }
#endif
    return ok;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if point lies on the curve y^2 = x^3 + ax + b (mod p).                           */
/* --------------------------------------------------------------------------------------------- */
bool SSFECPointOnCurve(const SSFECPoint_t *pt, SSFECCurve_t curve)
{
    const SSFECCurveParams_t *c = SSFECGetCurveParams(curve);
    SSFBN_DEFINE(ax, SSF_EC_MAX_LIMBS);
    SSFBN_DEFINE(ay, SSF_EC_MAX_LIMBS);
    SSFBN_DEFINE(lhs, SSF_EC_MAX_LIMBS);
    SSFBN_DEFINE(rhs, SSF_EC_MAX_LIMBS);
    SSFBN_DEFINE(tmp, SSF_EC_MAX_LIMBS);

    SSF_REQUIRE(pt != NULL);
    SSF_REQUIRE(pt->x.limbs != NULL);
    SSF_REQUIRE(pt->y.limbs != NULL);
    SSF_REQUIRE(pt->z.limbs != NULL);
    SSF_REQUIRE(c != NULL);

    /* Is it the identity (Z = 0)? */
    if (SSFBNIsZero(&pt->z)) return false;

    /* Is the point already affine (Z = 1)? */
    if (SSFBNIsOne(&pt->z))
    {
        /* Yes, use the coordinates directly. */
        SSFBNCopy(&ax, &pt->x);
        SSFBNCopy(&ay, &pt->y);
    }
    else
    {
        /* No, convert to affine coordinates. */
        if (!SSFECPointToAffine(&ax, &ay, pt, curve)) return false;
    }

    /* lhs = y^2 mod p */
    SSFBNModMulNISTPrime(&lhs, &ay, &ay, &c->p);

    /* rhs = x^3 + a*x + b mod p */
    SSFBNModMulNISTPrime(&rhs, &ax, &ax, &c->p); /* x^2 */
    SSFBNModMulNISTPrime(&rhs, &rhs, &ax, &c->p); /* x^3 */
    SSFBNModMulNISTPrime(&tmp, &c->a, &ax, &c->p); /* a*x */
    SSFBNModAdd(&rhs, &rhs, &tmp, &c->p); /* x^3 + a*x */
    SSFBNModAdd(&rhs, &rhs, &c->b, &c->p); /* x^3 + a*x + b */

    return (SSFBNCmp(&lhs, &rhs) == 0);
}

/* --------------------------------------------------------------------------------------------- */
/* If pt is in [0, p-1], on-curve, and not identity, returns true, else false.                   */
/* --------------------------------------------------------------------------------------------- */
bool SSFECPointValidate(const SSFECPoint_t *pt, SSFECCurve_t curve)
{
    const SSFECCurveParams_t *c = SSFECGetCurveParams(curve);
    SSFBN_DEFINE(ax, SSF_EC_MAX_LIMBS);
    SSFBN_DEFINE(ay, SSF_EC_MAX_LIMBS);

    SSF_REQUIRE(pt != NULL);
    SSF_REQUIRE(pt->x.limbs != NULL);
    SSF_REQUIRE(pt->y.limbs != NULL);
    SSF_REQUIRE(pt->z.limbs != NULL);
    SSF_REQUIRE(c != NULL);

    /* Is it the identity (Z = 0)? */
    if (SSFBNIsZero(&pt->z)) return false;

    /* Is the point already affine (Z = 1)? */
    if (SSFBNIsOne(&pt->z))
    {
        /* Yes, use the coordinates directly. */
        SSFBNCopy(&ax, &pt->x);
        SSFBNCopy(&ay, &pt->y);
    }
    else
    {
        /* No, convert to affine coordinates. */
        if (!SSFECPointToAffine(&ax, &ay, pt, curve)) return false;
    }

    /* Is x outside [0, p-1]? */
    if (SSFBNCmp(&ax, &c->p) >= 0) return false;

    /* Is y outside [0, p-1]? */
    if (SSFBNCmp(&ay, &c->p) >= 0) return false;

    /* Check on curve */
    return SSFECPointOnCurve(pt, curve);
}

/* --------------------------------------------------------------------------------------------- */
/* Encode point in SEC 1 uncompressed format: 0x04 || X || Y.                                    */
/* --------------------------------------------------------------------------------------------- */
bool SSFECPointEncode(const SSFECPoint_t *pt, SSFECCurve_t curve, uint8_t *octetsOut,
                      size_t octetsSize, size_t *octetsLenOut)
{
    const SSFECCurveParams_t *c = SSFECGetCurveParams(curve);
    size_t encLen;
    SSFBN_DEFINE(ax, SSF_EC_MAX_LIMBS);
    SSFBN_DEFINE(ay, SSF_EC_MAX_LIMBS);

    SSF_REQUIRE(pt != NULL);
    SSF_REQUIRE(pt->x.limbs != NULL);
    SSF_REQUIRE(pt->y.limbs != NULL);
    SSF_REQUIRE(pt->z.limbs != NULL);
    SSF_REQUIRE(octetsOut != NULL);
    SSF_REQUIRE(octetsLenOut != NULL);
    SSF_REQUIRE(c != NULL);

    encLen = 1u + (2u * (size_t)c->bytes);
    /* Is octetsOut too small for the encoding? */
    if (octetsSize < encLen) return false;

    /* Convert to affine */
    if (!SSFECPointToAffine(&ax, &ay, pt, curve)) return false;

    /* Write format byte */
    octetsOut[0] = 0x04u;

    /* Write X and Y as big-endian, zero-padded to coordinate length */
    if (!SSFBNToBytes(&ax, &octetsOut[1], c->bytes)) return false;
    if (!SSFBNToBytes(&ay, &octetsOut[1u + c->bytes], c->bytes)) return false;

    *octetsLenOut = encLen;
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Decode SEC 1 uncompressed point. Validates the decoded point.                                 */
/* --------------------------------------------------------------------------------------------- */
bool SSFECPointDecode(SSFECPoint_t *ptOut, SSFECCurve_t curve, const uint8_t *octets,
                      size_t octetsLen)
{
    const SSFECCurveParams_t *c = SSFECGetCurveParams(curve);
    size_t encLen;

    SSF_REQUIRE(ptOut != NULL);
    SSF_REQUIRE(ptOut->x.limbs != NULL);
    SSF_REQUIRE(ptOut->y.limbs != NULL);
    SSF_REQUIRE(ptOut->z.limbs != NULL);
    SSF_REQUIRE(octets != NULL);
    SSF_REQUIRE(c != NULL);
    SSF_REQUIRE(ptOut->x.cap >= c->limbs);
    SSF_REQUIRE(ptOut->y.cap >= c->limbs);
    SSF_REQUIRE(ptOut->z.cap >= c->limbs);

    encLen = 1u + (2u * (size_t)c->bytes);
    /* Is octets the wrong length for this curve? */
    if (octetsLen != encLen) return false;

    /* Is it not the uncompressed format? */
    if (octets[0] != 0x04u) return false;

    /* Import X and Y */
    if (!SSFBNFromBytes(&ptOut->x, &octets[1], c->bytes, c->limbs)) return false;
    if (!SSFBNFromBytes(&ptOut->y, &octets[1u + c->bytes], c->bytes, c->limbs)) return false;

    /* Z = 1 (affine) */
    SSFBNSetOne(&ptOut->z, c->limbs);

    /* Validate the point */
    if (!SSFECPointValidate(ptOut, curve)) return false;

    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Point addition rOut = p + q (Jacobian); affine fast path when either operand has Z = 1.       */
/* --------------------------------------------------------------------------------------------- */
void SSFECPointAdd(SSFECPoint_t *rOut, const SSFECPoint_t *p, const SSFECPoint_t *q,
                   SSFECCurve_t curve)
{
    const SSFECCurveParams_t *c = SSFECGetCurveParams(curve);

    SSF_REQUIRE(rOut != NULL);
    SSF_REQUIRE(rOut->x.limbs != NULL);
    SSF_REQUIRE(rOut->y.limbs != NULL);
    SSF_REQUIRE(rOut->z.limbs != NULL);
    SSF_REQUIRE(p != NULL);
    SSF_REQUIRE(p->x.limbs != NULL);
    SSF_REQUIRE(p->y.limbs != NULL);
    SSF_REQUIRE(p->z.limbs != NULL);
    SSF_REQUIRE(q != NULL);
    SSF_REQUIRE(q->x.limbs != NULL);
    SSF_REQUIRE(q->y.limbs != NULL);
    SSF_REQUIRE(q->z.limbs != NULL);
    SSF_REQUIRE(c != NULL);
    SSF_REQUIRE(rOut->x.cap >= c->limbs);
    SSF_REQUIRE(rOut->y.cap >= c->limbs);
    SSF_REQUIRE(rOut->z.cap >= c->limbs);

    /* Is q affine (Z = 1)? */
    if ((q->z.len >= 1u) && SSFBNIsOne(&q->z))
    {
        /* Yes, use the mixed-coordinate add. */
        _SSFECPointAddMixed(rOut, p, q, c);
        return;
    }
    /* Is p affine (Z = 1)? */
    if ((p->z.len >= 1u) && SSFBNIsOne(&p->z))
    {
        /* Yes, swap operands so the Z=1 one is q in the mixed-add contract. */
        _SSFECPointAddMixed(rOut, q, p, c);
        return;
    }
    _SSFECPointAddFull(rOut, p, q, c);
}

#define _SSF_EC_VAR_WINDOW_K (4u)
#define _SSF_EC_VAR_TABLE_N  ((uint32_t)1u << _SSF_EC_VAR_WINDOW_K) /* 16 */

/* --------------------------------------------------------------------------------------------- */
/* Constant-time scalar multiplication rOut = k * p (4-bit windowed scan); k is in [1, n-1].     */
/* --------------------------------------------------------------------------------------------- */
void SSFECScalarMul(SSFECPoint_t *rOut, const SSFBN_t *k, const SSFECPoint_t *p,
                    SSFECCurve_t curve)
{
    const SSFECCurveParams_t *c = SSFECGetCurveParams(curve);
    SSFBNLimb_t tableStorage[_SSF_EC_VAR_TABLE_N][3][SSF_EC_MAX_LIMBS];
    SSFECPoint_t table[_SSF_EC_VAR_TABLE_N];
    SSFECPOINT_DEFINE(picked, SSF_EC_MAX_LIMBS);
    uint32_t bits;
    uint32_t nWindows;
    uint32_t winIdx;
    uint32_t w;
    uint32_t bp;
    uint32_t bitOffset;
    int32_t i;

    SSF_REQUIRE(rOut != NULL);
    SSF_REQUIRE(rOut->x.limbs != NULL);
    SSF_REQUIRE(rOut->y.limbs != NULL);
    SSF_REQUIRE(rOut->z.limbs != NULL);
    SSF_REQUIRE(k != NULL);
    SSF_REQUIRE(k->limbs != NULL);
    SSF_REQUIRE(p != NULL);
    SSF_REQUIRE(p->x.limbs != NULL);
    SSF_REQUIRE(p->y.limbs != NULL);
    SSF_REQUIRE(p->z.limbs != NULL);
    SSF_REQUIRE(c != NULL);
    SSF_REQUIRE(rOut->x.cap >= c->limbs);
    SSF_REQUIRE(rOut->y.cap >= c->limbs);
    SSF_REQUIRE(rOut->z.cap >= c->limbs);
    SSF_REQUIRE(k->len <= c->limbs);

    bits = (uint32_t)c->limbs * SSF_BN_LIMB_BITS;

    /* Wire up SSFECPoint_t descriptors over the local backing storage. */
    for (i = 0; i < (int32_t)_SSF_EC_VAR_TABLE_N; i++)
    {
        table[i].x.limbs = tableStorage[i][0];
        table[i].x.cap = SSF_EC_MAX_LIMBS;
        table[i].x.len = 0u;
        table[i].y.limbs = tableStorage[i][1];
        table[i].y.cap = SSF_EC_MAX_LIMBS;
        table[i].y.len = 0u;
        table[i].z.limbs = tableStorage[i][2];
        table[i].z.cap = SSF_EC_MAX_LIMBS;
        table[i].z.len = 0u;
    }

    /* table[0] = identity */
    SSFBNSetZero(&table[0].x, c->limbs);
    SSFBNSetOne(&table[0].y, c->limbs);
    SSFBNSetZero(&table[0].z, c->limbs);

    /* table[1] = P */
    SSFBNCopy(&table[1].x, &p->x);
    SSFBNCopy(&table[1].y, &p->y);
    SSFBNCopy(&table[1].z, &p->z);

    /* table[i] = table[i-1] + P for i = 2..15. */
    for (w = 2u; w < _SSF_EC_VAR_TABLE_N; w++)
    {
        _SSFECPointAddFull(&table[w], &table[w - 1u], &table[1], c);
    }

    /* R = identity */
    SSFBNSetZero(&rOut->x, c->limbs);
    SSFBNSetOne(&rOut->y, c->limbs);
    SSFBNSetZero(&rOut->z, c->limbs);

    /* nWindows = bits / 4 (bits divisible by 4 for P-256 / P-384). */
    nWindows = bits / _SSF_EC_VAR_WINDOW_K;

    for (winIdx = 0; winIdx < nWindows; winIdx++)
    {
        uint32_t step;

        /* R = 16 * R: four consecutive doublings. */
        for (step = 0; step < _SSF_EC_VAR_WINDOW_K; step++)
        {
            _SSFECPointDouble(rOut, rOut, c);
        }

        /* Decode this window's value (MSB first within k). */
        bitOffset = ((nWindows - 1u) - winIdx) * _SSF_EC_VAR_WINDOW_K;
        w = 0u;
        for (step = 0; step < _SSF_EC_VAR_WINDOW_K; step++)
        {
            bp = bitOffset + ((_SSF_EC_VAR_WINDOW_K - 1u) - step);
            w = (w << 1) | (uint32_t)SSFBNGetBit(k, bp);
        }

        /* Constant-time lookup: mask-select the entry matching w by SSFCryptCTEq, never by == */
        SSFBNSetZero(&picked.x, c->limbs);
        SSFBNSetOne(&picked.y, c->limbs);
        SSFBNSetZero(&picked.z, c->limbs);
        for (i = 0; i < (int32_t)_SSF_EC_VAR_TABLE_N; i++)
        {
            SSFBNLimb_t sel = (SSFBNLimb_t)SSFCryptCTEq((uint32_t)i, w);
            SSFBNCondCopy(&picked.x, &table[i].x, sel);
            SSFBNCondCopy(&picked.y, &table[i].y, sel);
            SSFBNCondCopy(&picked.z, &table[i].z, sel);
        }

        /* R = R + table[w] (full Jacobian add -- table entries have arbitrary Z). */
        _SSFECPointAddFull(rOut, rOut, &picked, c);
    }

    /* Zeroize scratch (table and picked carry secret-derived data). */
    for (i = 0; i < (int32_t)_SSF_EC_VAR_TABLE_N; i++)
    {
        SSFBNZeroize(&table[i].x);
        SSFBNZeroize(&table[i].y);
        SSFBNZeroize(&table[i].z);
    }
    SSFBNZeroize(&picked.x);
    SSFBNZeroize(&picked.y);
    SSFBNZeroize(&picked.z);
}

/* --------------------------------------------------------------------------------------------- */
/* Dual scalar mul rOut = u1 * p + u2 * q (Shamir's trick, NOT constant-time).                   */
/* --------------------------------------------------------------------------------------------- */
void SSFECScalarMulDual(SSFECPoint_t *rOut, const SSFBN_t *u1, const SSFECPoint_t *p,
                        const SSFBN_t *u2, const SSFECPoint_t *q, SSFECCurve_t curve)
{
    const SSFECCurveParams_t *c = SSFECGetCurveParams(curve);
    /* table[0]=identity, [1]=P, [2]=Q, [3]=P+Q. */
    SSFECPOINT_DEFINE(table0, SSF_EC_MAX_LIMBS);
    SSFECPOINT_DEFINE(table1, SSF_EC_MAX_LIMBS);
    SSFECPOINT_DEFINE(table2, SSF_EC_MAX_LIMBS);
    SSFECPOINT_DEFINE(table3, SSF_EC_MAX_LIMBS);
    SSFECPoint_t *table[4] = { &table0, &table1, &table2, &table3 };
    uint32_t bits;
    int32_t i;

    SSF_REQUIRE(rOut != NULL);
    SSF_REQUIRE(rOut->x.limbs != NULL);
    SSF_REQUIRE(rOut->y.limbs != NULL);
    SSF_REQUIRE(rOut->z.limbs != NULL);
    SSF_REQUIRE(u1 != NULL);
    SSF_REQUIRE(u1->limbs != NULL);
    SSF_REQUIRE(p != NULL);
    SSF_REQUIRE(p->x.limbs != NULL);
    SSF_REQUIRE(p->y.limbs != NULL);
    SSF_REQUIRE(p->z.limbs != NULL);
    SSF_REQUIRE(u2 != NULL);
    SSF_REQUIRE(u2->limbs != NULL);
    SSF_REQUIRE(q != NULL);
    SSF_REQUIRE(q->x.limbs != NULL);
    SSF_REQUIRE(q->y.limbs != NULL);
    SSF_REQUIRE(q->z.limbs != NULL);
    SSF_REQUIRE(c != NULL);
    SSF_REQUIRE(rOut->x.cap >= c->limbs);
    SSF_REQUIRE(rOut->y.cap >= c->limbs);
    SSF_REQUIRE(rOut->z.cap >= c->limbs);
    SSF_REQUIRE(u1->len <= c->limbs);
    SSF_REQUIRE(u2->len <= c->limbs);

    bits = (uint32_t)c->limbs * SSF_BN_LIMB_BITS;

    /* Build precomputation table: table[0] = identity. */
    SSFBNSetZero(&table[0]->x, c->limbs);
    SSFBNSetOne(&table[0]->y, c->limbs);
    SSFBNSetZero(&table[0]->z, c->limbs);

    /* table[1] = P */
    SSFBNCopy(&table[1]->x, &p->x);
    SSFBNCopy(&table[1]->y, &p->y);
    SSFBNCopy(&table[1]->z, &p->z);

    /* table[2] = Q */
    SSFBNCopy(&table[2]->x, &q->x);
    SSFBNCopy(&table[2]->y, &q->y);
    SSFBNCopy(&table[2]->z, &q->z);

    /* table[3] = P + Q */
    _SSFECPointAddFull(table[3], table[1], table[2], c);

    /* R = identity */
    SSFBNCopy(&rOut->x, &table[0]->x);
    SSFBNCopy(&rOut->y, &table[0]->y);
    SSFBNCopy(&rOut->z, &table[0]->z);

    /* Interleaved double-and-add */
    for (i = (int32_t)(bits - 1u); i >= 0; i--)
    {
        uint8_t b1 = SSFBNGetBit(u1, (uint32_t)i);
        uint8_t b2 = SSFBNGetBit(u2, (uint32_t)i);
        uint8_t idx = (uint8_t)((b2 << 1) | b1);

        /* R = 2 * R */
        _SSFECPointDouble(rOut, rOut, c);

        /* Does this bit pair select a non-identity table entry? */
        if (idx != 0u)
        {
            /* Yes, R = R + table[idx]. */
            _SSFECPointAddFull(rOut, rOut, table[idx], c);
        }
    }
}

#if (SSF_EC_CONFIG_FIXED_BASE_P256 == 1) || (SSF_EC_CONFIG_FIXED_BASE_P384 == 1)

/* --------------------------------------------------------------------------------------------- */
/* Fixed-base scalar multiplication via the Lim-Lee comb table.                                  */
/* --------------------------------------------------------------------------------------------- */

#if (SSF_EC_FIXED_BASE_COMB_H != 4u) && (SSF_EC_FIXED_BASE_COMB_H != 5u) && \
    (SSF_EC_FIXED_BASE_COMB_H != 6u)
#error "SSF_EC_FIXED_BASE_COMB_H must be 4, 5, or 6"
#endif

#define _SSF_EC_COMB_H      (SSF_EC_FIXED_BASE_COMB_H)
#define _SSF_EC_COMB_NTABLE (1u << _SSF_EC_COMB_H)

/* Affine comb entry (Z is implicitly 1); entry 0 is a sentinel handled as the identity. */
typedef struct
{
    SSFBN_t x;
    SSFBN_t y;
} _SSFECCombAffine_t;

/* --------------------------------------------------------------------------------------------- */
/* pickedOut.x / .y = table[mask].x / .y, constant time: every entry and every word is read.     */
/* --------------------------------------------------------------------------------------------- */
/* Not inlined: inside _SSFECScalarMulComb the loop runs out of registers on ARMv6-M (each      */
/* operand reloaded from the stack), and the mask array stays in this leaf frame, beside the    */
/* comb's deeper multiply path rather than on top of it                                          */
SSF_NOINLINE
static void _SSFECCombSelect(SSFECPoint_t *pickedOut, const _SSFECCombAffine_t *table, uint16_t n,
                             uint32_t mask)
{
    SSFBNLimb_t m[_SSF_EC_COMB_NTABLE];
    uint32_t i;
    uint16_t j;

    SSF_REQUIRE(pickedOut != NULL);
    SSF_REQUIRE(table != NULL);
    SSF_REQUIRE(n <= pickedOut->x.cap);
    SSF_REQUIRE(n <= pickedOut->y.cap);

    /* One all-ones / zero mask per entry, built without a compare on the secret index */
    for (i = 0u; i < _SSF_EC_COMB_NTABLE; i++)
    {
        SSFBNLimb_t mi = 0u - (SSFBNLimb_t)SSFCryptCTEq(i, mask);

        SSF_CT_VALUE_BARRIER(mi);
        m[i] = mi;
    }

    /* Word by word: OR in every entry's word under its mask; only table[mask] survives */
    for (j = 0u; j < n; j++)
    {
        SSFBNLimb_t ax = 0u;
        SSFBNLimb_t ay = 0u;

        for (i = 0u; i < _SSF_EC_COMB_NTABLE; i++)
        {
            ax |= table[i].x.limbs[j] & m[i];
            ay |= table[i].y.limbs[j] & m[i];
        }
        pickedOut->x.limbs[j] = ax;
        pickedOut->y.limbs[j] = ay;
    }
    pickedOut->x.len = n;
    pickedOut->y.len = n;

    /* The masks encode the secret index */
    SSFCryptSecureZero(m, sizeof(m));
}

/* --------------------------------------------------------------------------------------------- */
/* Internal: constant-time comb scalar mul rOut = k * G over table with strip width dBits.       */
/* --------------------------------------------------------------------------------------------- */
static void _SSFECScalarMulComb(SSFECPoint_t *rOut, const SSFBN_t *k, const SSFECCurveParams_t *c,
                                const _SSFECCombAffine_t *table, uint32_t dBits)
{
    SSFECPOINT_DEFINE(picked, SSF_EC_MAX_LIMBS);
    SSFECPOINT_DEFINE(rSaved, SSF_EC_MAX_LIMBS);
    int32_t j;

    SSF_REQUIRE(rOut != NULL);
    SSF_REQUIRE(rOut->x.limbs != NULL);
    SSF_REQUIRE(rOut->y.limbs != NULL);
    SSF_REQUIRE(rOut->z.limbs != NULL);
    SSF_REQUIRE(k != NULL);
    SSF_REQUIRE(k->limbs != NULL);
    SSF_REQUIRE(c != NULL);
    SSF_REQUIRE(table != NULL);
    SSF_REQUIRE(dBits >= 1u);
    SSF_REQUIRE(rOut->x.cap >= c->limbs);
    SSF_REQUIRE(rOut->y.cap >= c->limbs);
    SSF_REQUIRE(rOut->z.cap >= c->limbs);
    SSF_REQUIRE(k->len <= c->limbs);
    {
        SSFBN_DEFINE(kPad, SSF_EC_MAX_LIMBS);

        SSFBNCopy(&kPad, k);
        kPad.len = c->limbs;
        SSF_REQUIRE(SSFBNCmp(&kPad, &c->n) < 0);
        SSFBNZeroize(&kPad);
    }

    /* R = identity */
    SSFBNSetZero(&rOut->x, c->limbs);
    SSFBNSetOne(&rOut->y, c->limbs);
    SSFBNSetZero(&rOut->z, c->limbs);

    for (j = (int32_t)(dBits - 1u); j >= 0; j--)
    {
        uint8_t mask;
        uint8_t i;
        SSFBNLimb_t maskIsZero;

        _SSFECPointDouble(rOut, rOut, c);

        /* Decode the comb mask: bit i of mask = bit (j + i*dBits) of k (j is public). */
        mask = 0u;
        for (i = 0u; i < (uint8_t)_SSF_EC_COMB_H; i++)
        {
            mask |= (uint8_t)((uint8_t)SSFBNGetBit(k, (uint32_t)j + ((uint32_t)i * dBits)) << i);
        }

        /* Constant-time table lookup: every entry's X and Y read once (Z is implicitly 1). */
        SSFBNSetOne(&picked.z, c->limbs);
        _SSFECCombSelect(&picked, table, c->limbs, mask);

        /* Save rOut so we can CT-restore it when mask == 0 (table[0] is a sentinel). */
        SSFBNCopy(&rSaved.x, &rOut->x);
        SSFBNCopy(&rSaved.y, &rOut->y);
        SSFBNCopy(&rSaved.z, &rOut->z);

        /* Comb-runtime guarantees R != table[mask] so the no-double variant is safe. */
        _SSFECPointAddMixedNoDouble(rOut, rOut, &picked, c);

        /* CT-restore rOut when mask == 0 (the add output was garbage from the sentinel). */
        maskIsZero = (SSFBNLimb_t)SSFCryptCTIsZero(mask);
        SSFBNCondCopy(&rOut->x, &rSaved.x, maskIsZero);
        SSFBNCondCopy(&rOut->y, &rSaved.y, maskIsZero);
        SSFBNCondCopy(&rOut->z, &rSaved.z, maskIsZero);
    }

    /* Zeroize scratch (picked and rSaved carry secret-derived data). */
    SSFBNZeroize(&picked.x);
    SSFBNZeroize(&picked.y);
    SSFBNZeroize(&picked.z);
    SSFBNZeroize(&rSaved.x);
    SSFBNZeroize(&rSaved.y);
    SSFBNZeroize(&rSaved.z);
}


/* Per-curve strip width d = ceil(nbits / h). Multiplied by h it covers >= nbits. */
#define _SSF_EC_P256_COMB_D (((256u + _SSF_EC_COMB_H) - 1u) / _SSF_EC_COMB_H)
#define _SSF_EC_P384_COMB_D (((384u + _SSF_EC_COMB_H) - 1u) / _SSF_EC_COMB_H)

/* Initializer-list helpers: expand M(0)..M(N-1) to build the comb-table descriptors. */
#define _SSF_EC_LIST_16(M) \
    M( 0),M( 1),M( 2),M( 3),M( 4),M( 5),M( 6),M( 7), \
    M( 8),M( 9),M(10),M(11),M(12),M(13),M(14),M(15)
#define _SSF_EC_LIST_32(M) _SSF_EC_LIST_16(M), \
    M(16),M(17),M(18),M(19),M(20),M(21),M(22),M(23), \
    M(24),M(25),M(26),M(27),M(28),M(29),M(30),M(31)
#define _SSF_EC_LIST_64(M) _SSF_EC_LIST_32(M), \
    M(32),M(33),M(34),M(35),M(36),M(37),M(38),M(39), \
    M(40),M(41),M(42),M(43),M(44),M(45),M(46),M(47), \
    M(48),M(49),M(50),M(51),M(52),M(53),M(54),M(55), \
    M(56),M(57),M(58),M(59),M(60),M(61),M(62),M(63)

#if _SSF_EC_COMB_H == 4u
#define _SSF_EC_LIST_NTABLE(M) _SSF_EC_LIST_16(M)
#elif _SSF_EC_COMB_H == 5u
#define _SSF_EC_LIST_NTABLE(M) _SSF_EC_LIST_32(M)
#elif _SSF_EC_COMB_H == 6u
#define _SSF_EC_LIST_NTABLE(M) _SSF_EC_LIST_64(M)
#endif
#endif /* SSF_EC_CONFIG_FIXED_BASE_P256 || SSF_EC_CONFIG_FIXED_BASE_P384 */

#if SSF_EC_CONFIG_FIXED_BASE_P256 == 1

#if _SSF_EC_COMB_H == 4u
#  include "ssfec_p256_comb_table_h4.h"
#elif _SSF_EC_COMB_H == 5u
#  include "ssfec_p256_comb_table_h5.h"
#elif _SSF_EC_COMB_H == 6u
#  include "ssfec_p256_comb_table_h6.h"
#endif

#define _SSF_EC_P256_COMB_ENTRY(idx)                                              \
    {                                                                             \
        { (SSFBNLimb_t *)_SSFECP256CombStorage[(idx)][0], 8u, 8u },               \
        { (SSFBNLimb_t *)_SSFECP256CombStorage[(idx)][1], 8u, 8u },               \
    }

/* Comb descriptor table in .rodata; the const-cast on .limbs is safe (read-only access). */
static const _SSFECCombAffine_t _SSFECP256CombTable[_SSF_EC_COMB_NTABLE] = {
    _SSF_EC_LIST_NTABLE(_SSF_EC_P256_COMB_ENTRY)
};

/* --------------------------------------------------------------------------------------------- */
/* Constant-time fixed-base scalar multiplication rOut = k * G on P-256 via the comb table.      */
/* --------------------------------------------------------------------------------------------- */
void SSFECScalarMulBaseP256(SSFECPoint_t *rOut, const SSFBN_t *k)
{
    SSF_REQUIRE(rOut != NULL);
    SSF_REQUIRE(rOut->x.limbs != NULL);
    SSF_REQUIRE(rOut->y.limbs != NULL);
    SSF_REQUIRE(rOut->z.limbs != NULL);
    SSF_REQUIRE(k != NULL);
    SSF_REQUIRE(k->limbs != NULL);
    SSF_REQUIRE(rOut->x.cap >= 8u);
    SSF_REQUIRE(rOut->y.cap >= 8u);
    SSF_REQUIRE(rOut->z.cap >= 8u);

    _SSFECScalarMulComb(rOut, k, SSFECGetCurveParams(SSF_EC_CURVE_P256),
                        _SSFECP256CombTable, _SSF_EC_P256_COMB_D);
}

#endif /* SSF_EC_CONFIG_FIXED_BASE_P256 */

#if SSF_EC_CONFIG_FIXED_BASE_P384 == 1

#if _SSF_EC_COMB_H == 4u
#  include "ssfec_p384_comb_table_h4.h"
#elif _SSF_EC_COMB_H == 5u
#  include "ssfec_p384_comb_table_h5.h"
#elif _SSF_EC_COMB_H == 6u
#  include "ssfec_p384_comb_table_h6.h"
#endif

#define _SSF_EC_P384_COMB_ENTRY(idx)                                                \
    {                                                                               \
        { (SSFBNLimb_t *)_SSFECP384CombStorage[(idx)][0], 12u, 12u },               \
        { (SSFBNLimb_t *)_SSFECP384CombStorage[(idx)][1], 12u, 12u },               \
    }

static const _SSFECCombAffine_t _SSFECP384CombTable[_SSF_EC_COMB_NTABLE] = {
    _SSF_EC_LIST_NTABLE(_SSF_EC_P384_COMB_ENTRY)
};

/* --------------------------------------------------------------------------------------------- */
/* Constant-time fixed-base scalar multiplication rOut = k * G on P-384 via the comb table.      */
/* --------------------------------------------------------------------------------------------- */
void SSFECScalarMulBaseP384(SSFECPoint_t *rOut, const SSFBN_t *k)
{
    SSF_REQUIRE(rOut != NULL);
    SSF_REQUIRE(rOut->x.limbs != NULL);
    SSF_REQUIRE(rOut->y.limbs != NULL);
    SSF_REQUIRE(rOut->z.limbs != NULL);
    SSF_REQUIRE(k != NULL);
    SSF_REQUIRE(k->limbs != NULL);
    SSF_REQUIRE(rOut->x.cap >= 12u);
    SSF_REQUIRE(rOut->y.cap >= 12u);
    SSF_REQUIRE(rOut->z.cap >= 12u);

    _SSFECScalarMulComb(rOut, k, SSFECGetCurveParams(SSF_EC_CURVE_P384),
                        _SSFECP384CombTable, _SSF_EC_P384_COMB_D);
}

#endif /* SSF_EC_CONFIG_FIXED_BASE_P384 */

#if (SSF_CONFIG_EC_UNIT_TEST == 1) && \
    ((SSF_EC_CONFIG_FIXED_BASE_P256 == 1) || (SSF_EC_CONFIG_FIXED_BASE_P384 == 1))
/* --------------------------------------------------------------------------------------------- */
/* Test-only: pickedOut = comb select of entry mask; expectOut = that entry read directly.       */
/* --------------------------------------------------------------------------------------------- */
void _SSFECCombSelectForTest(SSFECPoint_t *pickedOut, SSFECPoint_t *expectOut, SSFECCurve_t curve,
                             uint32_t mask)
{
    const _SSFECCombAffine_t *table = NULL;
    const SSFECCurveParams_t *c = SSFECGetCurveParams(curve);

    SSF_REQUIRE(pickedOut != NULL);
    SSF_REQUIRE(expectOut != NULL);
    SSF_REQUIRE(mask < _SSF_EC_COMB_NTABLE);
#if SSF_EC_CONFIG_FIXED_BASE_P256 == 1
    /* Is the curve P-256? */
    if (curve == SSF_EC_CURVE_P256) table = _SSFECP256CombTable;
#endif
#if SSF_EC_CONFIG_FIXED_BASE_P384 == 1
    /* Is the curve P-384? */
    if (curve == SSF_EC_CURVE_P384) table = _SSFECP384CombTable;
#endif
    SSF_REQUIRE(table != NULL);

    _SSFECCombSelect(pickedOut, table, c->limbs, mask);
    SSFBNCopy(&expectOut->x, &table[mask].x);
    SSFBNCopy(&expectOut->y, &table[mask].y);
}
#endif

#if (SSF_EC_CONFIG_FIXED_BASE_P256 == 1) || (SSF_EC_CONFIG_FIXED_BASE_P384 == 1)

#define _SSF_EC_VTWNAF_W            (5u)
#define _SSF_EC_VTWNAF_TABLE_SIZE   (1u << (_SSF_EC_VTWNAF_W - 2u)) /* 8 odd multiples */
#define _SSF_EC_VTWNAF_MAX_DIGITS   ((SSF_EC_MAX_COORD_BYTES * 8u) + 1u)

/* --------------------------------------------------------------------------------------------- */
/* Internal: variable-time scalar mul via 5-bit signed-digit wNAF (PUBLIC-INPUT ONLY).           */
/* --------------------------------------------------------------------------------------------- */
static void _SSFECScalarMulVTwNAF(SSFECPoint_t *rOut, const SSFBN_t *k, const SSFECPoint_t *p,
                                  const SSFECCurveParams_t *c)
{
    SSFBNLimb_t tableStorage[_SSF_EC_VTWNAF_TABLE_SIZE][3][SSF_EC_MAX_LIMBS];
    SSFECPoint_t table[_SSF_EC_VTWNAF_TABLE_SIZE]; /* table[i] = [(2i+1)] P */
    SSFECPOINT_DEFINE(twoP, SSF_EC_MAX_LIMBS);
    SSFECPOINT_DEFINE(neg, SSF_EC_MAX_LIMBS);
    SSFBN_DEFINE(kCopy, SSF_EC_MAX_LIMBS + 1u); /* + 1: a negative digit's add may carry out */
    int8_t digits[_SSF_EC_VTWNAF_MAX_DIGITS];
    size_t nDigits = 0;
    size_t i;
    bool inputAffine; /* true when caller's P has Z = 1 (e.g. from PointDecode / PointFromAffine) */

    SSF_REQUIRE(rOut != NULL);
    SSF_REQUIRE(rOut->x.limbs != NULL);
    SSF_REQUIRE(rOut->y.limbs != NULL);
    SSF_REQUIRE(rOut->z.limbs != NULL);
    SSF_REQUIRE(k != NULL);
    SSF_REQUIRE(k->limbs != NULL);
    SSF_REQUIRE(p != NULL);
    SSF_REQUIRE(p->x.limbs != NULL);
    SSF_REQUIRE(p->y.limbs != NULL);
    SSF_REQUIRE(p->z.limbs != NULL);
    SSF_REQUIRE(c != NULL);
    SSF_REQUIRE(rOut->x.cap >= c->limbs);
    SSF_REQUIRE(rOut->y.cap >= c->limbs);
    SSF_REQUIRE(rOut->z.cap >= c->limbs);
    SSF_REQUIRE(k->len <= c->limbs);

    /* Wire up table descriptors. */
    for (i = 0; i < _SSF_EC_VTWNAF_TABLE_SIZE; i++)
    {
        table[i].x.limbs = tableStorage[i][0];
        table[i].x.cap = SSF_EC_MAX_LIMBS;
        table[i].x.len = 0u;
        table[i].y.limbs = tableStorage[i][1];
        table[i].y.cap = SSF_EC_MAX_LIMBS;
        table[i].y.len = 0u;
        table[i].z.limbs = tableStorage[i][2];
        table[i].z.cap = SSF_EC_MAX_LIMBS;
        table[i].z.len = 0u;
    }

    /* Precompute table[0] = P, twoP = 2P, table[i] = table[i-1] + 2P for i = 1..7. */
    SSFBNCopy(&table[0].x, &p->x);
    SSFBNCopy(&table[0].y, &p->y);
    SSFBNCopy(&table[0].z, &p->z);
    inputAffine = (table[0].z.len >= 1u) && SSFBNIsOne(&table[0].z);
    _SSFECPointDouble(&twoP, p, c);

    /* Is P affine (Z = 1) for the first add table[1] = table[0] + twoP? */
    if (inputAffine)
    {
        /* Yes, use the mixed-coordinate add. */
        _SSFECPointAddMixed(&table[1], &twoP, &table[0], c);
    }
    else
    {
        /* No, use the full Jacobian add. */
        _SSFECPointAddFull(&table[1], &table[0], &twoP, c);
    }

    /* Subsequent table[i] for i >= 2: both operands are Jacobian (twoP and table[i-1]). */
    for (i = 2; i < _SSF_EC_VTWNAF_TABLE_SIZE; i++)
    {
        _SSFECPointAddFull(&table[i], &table[i - 1], &twoP, c);
    }

    /* wNAF digits, LSB-first; k gets a spare limb as recoding 2^bits - 1 carries into it */
    SSFBNSetZero(&kCopy, (uint16_t)(c->limbs + 1u));
    memcpy(kCopy.limbs, k->limbs, (size_t)k->len * sizeof(SSFBNLimb_t));
    while (!SSFBNIsZero(&kCopy))
    {
        int8_t d;

        /* Is kCopy odd? */
        if ((kCopy.limbs[0] & 1u) != 0u)
        {
            /* Yes, emit a non-zero odd digit from the low 5 bits. */
            uint32_t lo = kCopy.limbs[0] & ((1u << _SSF_EC_VTWNAF_W) - 1u);

            /* Is the window value in the upper half (negative digit)? */
            if (lo >= (1u << (_SSF_EC_VTWNAF_W - 1u)))
            {
                /* Yes, d = lo - 32, then kCopy -= d (kCopy += |d|). */
                d = (int8_t)((int32_t)lo - (1 << _SSF_EC_VTWNAF_W));
                (void)SSFBNAddUint32(&kCopy, &kCopy, (uint32_t)(-(int32_t)d));
            }
            else
            {
                /* No, d = lo, then kCopy -= d. */
                d = (int8_t)lo;
                (void)SSFBNSubUint32(&kCopy, &kCopy, (uint32_t)d);
            }
        }
        else
        {
            /* No, emit a zero digit. */
            d = 0;
        }

        /* Is there room for another digit? */
        if (nDigits < _SSF_EC_VTWNAF_MAX_DIGITS)
        {
            /* Yes, store it. */
            digits[nDigits++] = d;
        }
        SSFBNShiftRight1(&kCopy);
    }

    /* R = identity */
    SSFBNSetZero(&rOut->x, c->limbs);
    SSFBNSetOne(&rOut->y, c->limbs);
    SSFBNSetZero(&rOut->z, c->limbs);

    /* Process digits MSB-first; mixed-add against table[0] when P was affine (Z=1). */
    for (i = nDigits; (i--) > 0u; )
    {
        int8_t d = digits[i];

        _SSFECPointDouble(rOut, rOut, c);

        /* Is the digit positive? */
        if (d > 0)
        {
            /* Yes, add table[(d - 1) / 2]. */
            int32_t idx = ((d - 1) / 2);

            /* Is this the affine table[0] entry? */
            if ((idx == 0) && inputAffine)
            {
                /* Yes, use the mixed-coordinate add. */
                _SSFECPointAddMixed(rOut, rOut, &table[0], c);
            }
            else
            {
                /* No, use the full Jacobian add. */
                _SSFECPointAddFull(rOut, rOut, &table[idx], c);
            }
        }
        /* Is the digit negative? */
        else if (d < 0)
        {
            /* Yes, add the negation of table[(-d - 1) / 2]. */
            int32_t idx = (((-d) - 1) / 2);

            /* neg = -table[idx] = (X, p - Y, Z) */
            SSFBNCopy(&neg.x, &table[idx].x);
            SSFBNSub(&neg.y, &c->p, &table[idx].y);
            SSFBNCopy(&neg.z, &table[idx].z);

            /* Is this the affine table[0] entry? */
            if ((idx == 0) && inputAffine)
            {
                /* Yes, use the mixed-coordinate add. */
                _SSFECPointAddMixed(rOut, rOut, &neg, c);
            }
            else
            {
                /* No, use the full Jacobian add. */
                _SSFECPointAddFull(rOut, rOut, &neg, c);
            }
        }
    }
}

#if SSF_CONFIG_EC_UNIT_TEST == 1
/* --------------------------------------------------------------------------------------------- */
/* Unit test access to _SSFECScalarMulVTwNAF.                                                    */
/* --------------------------------------------------------------------------------------------- */
void _SSFECScalarMulVTwNAFForTest(SSFECPoint_t *rOut, const SSFBN_t *k, const SSFECPoint_t *p,
                                  SSFECCurve_t curve)
{
    SSF_REQUIRE(rOut != NULL);
    SSF_REQUIRE(k != NULL);
    SSF_REQUIRE(p != NULL);

    _SSFECScalarMulVTwNAF(rOut, k, p, SSFECGetCurveParams(curve));
}
#endif

/* --------------------------------------------------------------------------------------------- */
/* Specialized dual scalar mul for ECDSA verify: rOut = u1 * G + u2 * q (NOT constant-time).     */
/* --------------------------------------------------------------------------------------------- */
void SSFECScalarMulDualBase(SSFECPoint_t *rOut, const SSFBN_t *u1, const SSFBN_t *u2,
                            const SSFECPoint_t *q, SSFECCurve_t curve)
{
    const SSFECCurveParams_t *c = SSFECGetCurveParams(curve);
    SSFECPOINT_DEFINE(R1, SSF_EC_MAX_LIMBS); /* [u1] G */
    SSFECPOINT_DEFINE(R2, SSF_EC_MAX_LIMBS); /* [u2] q */
    bool didFixedBase = false;

    SSF_REQUIRE(rOut != NULL);
    SSF_REQUIRE(rOut->x.limbs != NULL);
    SSF_REQUIRE(rOut->y.limbs != NULL);
    SSF_REQUIRE(rOut->z.limbs != NULL);
    SSF_REQUIRE(u1 != NULL);
    SSF_REQUIRE(u1->limbs != NULL);
    SSF_REQUIRE(u2 != NULL);
    SSF_REQUIRE(u2->limbs != NULL);
    SSF_REQUIRE(q != NULL);
    SSF_REQUIRE(q->x.limbs != NULL);
    SSF_REQUIRE(q->y.limbs != NULL);
    SSF_REQUIRE(q->z.limbs != NULL);
    SSF_REQUIRE(c != NULL);
    SSF_REQUIRE(rOut->x.cap >= c->limbs);
    SSF_REQUIRE(rOut->y.cap >= c->limbs);
    SSF_REQUIRE(rOut->z.cap >= c->limbs);
    SSF_REQUIRE(u1->len <= c->limbs);
    SSF_REQUIRE(u2->len <= c->limbs);

#if SSF_EC_CONFIG_FIXED_BASE_P256 == 1
    /* Is the curve P-256? */
    if (curve == SSF_EC_CURVE_P256)
    {
        /* Yes, use the P-256 fixed-base comb. */
        SSFECScalarMulBaseP256(&R1, u1);
        didFixedBase = true;
    }
#endif
#if SSF_EC_CONFIG_FIXED_BASE_P384 == 1
    /* Is the curve P-384? */
    if (curve == SSF_EC_CURVE_P384)
    {
        /* Yes, use the P-384 fixed-base comb. */
        SSFECScalarMulBaseP384(&R1, u1);
        didFixedBase = true;
    }
#endif

    /* Is no fixed-base comb available for this curve? */
    if (!didFixedBase)
    {
        /* Yes, use the generic constant-time scalar mul on G. */
        SSFECPOINT_DEFINE(G, SSF_EC_MAX_LIMBS);

        SSFECPointFromAffine(&G, &c->gx, &c->gy, curve);
        SSFECScalarMul(&R1, u1, &G, curve);
    }

    /* [u2] q via the variable-time wNAF; u2 is public. */
    _SSFECScalarMulVTwNAF(&R2, u2, q, c);

    /* rOut = R1 + R2 */
    SSFECPointAdd(rOut, &R1, &R2, curve);

    /* Zeroize scratch. */
    SSFBNZeroize(&R1.x); SSFBNZeroize(&R1.y); SSFBNZeroize(&R1.z);
    SSFBNZeroize(&R2.x); SSFBNZeroize(&R2.y); SSFBNZeroize(&R2.z);
}

#endif /* SSF_EC_CONFIG_FIXED_BASE_P256 || SSF_EC_CONFIG_FIXED_BASE_P384 */

