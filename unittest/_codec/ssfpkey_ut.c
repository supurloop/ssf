/* --------------------------------------------------------------------------------------------- */
/* Small System Framework                                                                        */
/*                                                                                               */
/* ssfpkey_ut.c                                                                                  */
/* Provides unit tests for private key decoding.                                                 */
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
#include <stdio.h>
#include <string.h>
#include "ssfpkey.h"
#include "ssfpem.h"
#include "ssfbase64.h"
#include "ssfecdsa.h"
#include "ssfed25519.h"
#include "ssfrsa.h"
#include "ssfsha2.h"
#include "ssfport.h"

#if SSF_CONFIG_PKEY_UNIT_TEST == 1
#include "ssfpkey_ut_fix.h"
#define RFC_PEM_8410
#include "rfc_pem.h"
#include "ssfmldsa.h"
#include "ssfpkey_ut_mldsa.h"

#if SSF_CONFIG_HAVE_OPENSSL == 1
/* AWSPROV-G06: OpenSSL is the reference encoder for random keys */
#include <openssl/evp.h>
#include <openssl/x509.h>
#endif /* SSF_CONFIG_HAVE_OPENSSL */

/* OIDs, value bytes only */
static const uint8_t _utOidRSA[] = { 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x01 };
static const uint8_t _utOidEC[] = { 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01 };
static const uint8_t _utOidP256[] = { 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07 };
static const uint8_t _utOidP384[] = { 0x2B, 0x81, 0x04, 0x00, 0x22 };
static const uint8_t _utOidEd25519[] = { 0x2B, 0x65, 0x70 };
static const uint8_t _utOidX25519[] = { 0x2B, 0x65, 0x6E };

/* P-256 group order n */
static const uint8_t _utP256N[32] = {
    0xFF, 0xFF, 0xFF, 0xFF, 0x00, 0x00, 0x00, 0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
    0xBC, 0xE6, 0xFA, 0xAD, 0xA7, 0x17, 0x9E, 0x84, 0xF3, 0xB9, 0xCA, 0xC2, 0xFC, 0x63, 0x25, 0x51
};

/* P-384 group order n */
static const uint8_t _utP384N[48] = {
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xC7, 0x63, 0x4D, 0x81, 0xF4, 0x37, 0x2D, 0xDF,
    0x58, 0x1A, 0x0D, 0xB2, 0x48, 0xB0, 0xA7, 0x7A, 0xEC, 0xEC, 0x19, 0x6A, 0xCC, 0xC5, 0x29, 0x73
};

/* ---- A tiny DER writer for building test inputs ---- */
typedef struct
{
    uint8_t b[2048];
    size_t len;
} _UTDer_t;

/* Appends pLen raw bytes from p to d. */
static void _UTPut(_UTDer_t *d, const uint8_t *p, size_t pLen)
{
    SSF_REQUIRE(d != NULL);
    SSF_REQUIRE((p != NULL) || (pLen == 0u));
    SSF_ASSERT((d->len + pLen) <= sizeof(d->b));

    /* Empty value? */
    if (pLen == 0u) return;
    memcpy(&d->b[d->len], p, pLen);
    d->len += pLen;
}

/* Appends one byte to d. */
static void _UTByte(_UTDer_t *d, uint8_t x)
{
    SSF_REQUIRE(d != NULL);

    _UTPut(d, &x, 1u);
}

/* Appends tag, length and value. */
static void _UTTLV(_UTDer_t *d, uint8_t tag, const uint8_t *v, size_t vLen)
{
    SSF_REQUIRE(d != NULL);
    SSF_REQUIRE((v != NULL) || (vLen == 0u));
    SSF_REQUIRE(vLen <= 0xFFFFu);

    _UTByte(d, tag);
    /* Short form length? */
    if (vLen < 0x80u)
    {
        /* Yes, one length byte */
        _UTByte(d, (uint8_t)vLen);
    }
    /* One byte long form length? */
    else if (vLen < 0x100u)
    {
        /* Yes, 0x81 prefix */
        _UTByte(d, 0x81u);
        _UTByte(d, (uint8_t)vLen);
    }
    else
    {
        /* No, 0x82 prefix with two length bytes */
        _UTByte(d, 0x82u);
        _UTByte(d, (uint8_t)(vLen >> 8));
        _UTByte(d, (uint8_t)vLen);
    }
    _UTPut(d, v, vLen);
}

/* Appends tag + length + the contents of inner. */
static void _UTWrap(_UTDer_t *d, uint8_t tag, const _UTDer_t *inner)
{
    SSF_REQUIRE(d != NULL);
    SSF_REQUIRE(inner != NULL);
    SSF_REQUIRE(inner->len <= sizeof(inner->b));

    _UTTLV(d, tag, inner->b, inner->len);
}

/* Appends a one byte INTEGER. */
static void _UTInt(_UTDer_t *d, uint8_t v)
{
    SSF_REQUIRE(d != NULL);

    _UTTLV(d, 0x02u, &v, 1u);
}

/* SEC 1 ECPrivateKey: version, scalar, optional [0] curve OID, optional [1] public key. */
static void _UTSEC1(_UTDer_t *out, uint8_t version, const uint8_t *scalar, size_t scalarLen,
                    const uint8_t *curveOidOpt, size_t curveOidLen, const uint8_t *pubOpt,
                    size_t pubLen)
{
    _UTDer_t seq;
    _UTDer_t ctx;
    _UTDer_t bits;

    SSF_REQUIRE(out != NULL);
    SSF_REQUIRE(scalar != NULL);

    memset(&seq, 0, sizeof(seq));
    _UTInt(&seq, version);
    _UTTLV(&seq, 0x04u, scalar, scalarLen);
    /* Curve OID supplied? */
    if (curveOidOpt != NULL)
    {
        /* Yes, add [0] */
        memset(&ctx, 0, sizeof(ctx));
        _UTTLV(&ctx, 0x06u, curveOidOpt, curveOidLen);
        _UTWrap(&seq, 0xA0u, &ctx);
    }
    /* Public key supplied? */
    if (pubOpt != NULL)
    {
        /* Yes, add [1] BIT STRING */
        memset(&bits, 0, sizeof(bits));
        _UTByte(&bits, 0x00u);
        _UTPut(&bits, pubOpt, pubLen);
        memset(&ctx, 0, sizeof(ctx));
        _UTWrap(&ctx, 0x03u, &bits);
        _UTWrap(&seq, 0xA1u, &ctx);
    }
    memset(out, 0, sizeof(*out));
    _UTWrap(out, 0x30u, &seq);
}

/* SEC 1 ECPrivateKey: version 1, the 32-byte scalar priv, then tail as raw bytes. */
static void _UTSEC1Tail(_UTDer_t *out, const uint8_t *priv, const _UTDer_t *tail)
{
    _UTDer_t seq;

    SSF_REQUIRE(out != NULL);
    SSF_REQUIRE(priv != NULL);
    SSF_REQUIRE(tail != NULL);

    memset(&seq, 0, sizeof(seq));
    _UTInt(&seq, 1u);
    _UTTLV(&seq, 0x04u, priv, 32u);
    _UTPut(&seq, tail->b, tail->len);
    memset(out, 0, sizeof(*out));
    _UTWrap(out, 0x30u, &seq);
}

/* PKCS#8: version, AlgorithmIdentifier, OCTET STRING inner, raw extra bytes; paramsTag 0 = none. */
static void _UTPKCS8(_UTDer_t *out, uint8_t version, const uint8_t *oid, size_t oidLen,
                     uint8_t paramsTag, const uint8_t *paramsOpt, size_t paramsLen,
                     const uint8_t *inner, size_t innerLen, const uint8_t *extraOpt,
                     size_t extraLen)
{
    _UTDer_t seq;
    _UTDer_t alg;

    SSF_REQUIRE(out != NULL);
    SSF_REQUIRE(oid != NULL);
    SSF_REQUIRE(inner != NULL);

    memset(&seq, 0, sizeof(seq));
    memset(&alg, 0, sizeof(alg));
    _UTInt(&seq, version);
    _UTTLV(&alg, 0x06u, oid, oidLen);
    /* Parameters wanted? */
    if (paramsTag != 0u) _UTTLV(&alg, paramsTag, paramsOpt, paramsLen);
    _UTWrap(&seq, 0x30u, &alg);
    _UTTLV(&seq, 0x04u, inner, innerLen);
    /* Extra trailing fields supplied? */
    if (extraOpt != NULL) _UTPut(&seq, extraOpt, extraLen);
    memset(out, 0, sizeof(*out));
    _UTWrap(out, 0x30u, &seq);
}

/* Ed25519 PKCS#8 with the given seed length and optional [1] public key. */
static void _UTEd25519(_UTDer_t *out, uint8_t version, size_t seedLen, const uint8_t *pubOpt,
                       uint8_t paramsTag)
{
    _UTDer_t inner;
    _UTDer_t extra;
    _UTDer_t bits;
    uint8_t seed[40];

    SSF_REQUIRE(out != NULL);
    SSF_REQUIRE(seedLen <= sizeof(seed));

    memset(seed, 0x11, sizeof(seed));
    memcpy(seed, _pkEd25519Seed, (seedLen < 32u) ? seedLen : 32u);
    memset(&inner, 0, sizeof(inner));
    _UTTLV(&inner, 0x04u, seed, seedLen);
    memset(&extra, 0, sizeof(extra));
    /* Public key supplied? */
    if (pubOpt != NULL)
    {
        /* Yes, add [1] */
        memset(&bits, 0, sizeof(bits));
        _UTByte(&bits, 0x00u);
        _UTPut(&bits, pubOpt, 32u);
        _UTWrap(&extra, 0x81u, &bits);
    }
    _UTPKCS8(out, version, _utOidEd25519, sizeof(_utOidEd25519), paramsTag, NULL, 0,
             inner.b, inner.len, (pubOpt != NULL) ? extra.b : NULL, extra.len);
}

/* Wraps der as a PEM block with the given label. */
static size_t _UTPem(char *out, size_t outSize, const char *labelStr, const uint8_t *der,
                     size_t derLen)
{
    size_t n;
    size_t b64Len;

    SSF_REQUIRE(out != NULL);
    SSF_REQUIRE(labelStr != NULL);
    SSF_REQUIRE(der != NULL);

    n = (size_t)snprintf(out, outSize, "-----BEGIN %s-----\n", labelStr);
    SSF_ASSERT(SSFBase64Encode(der, derLen, &out[n], (outSize - n), &b64Len));
    n += b64Len;
    n += (size_t)snprintf(&out[n], (outSize - n), "\n-----END %s-----\n", labelStr);
    SSF_ASSERT(n < outSize);
    return n;
}

/* True if every byte of p is zero. */
static bool _UTAllZero(const void *p, size_t pSize)
{
    const uint8_t *b = (const uint8_t *)p;
    size_t i;

    SSF_REQUIRE(p != NULL);

    for (i = 0; i < pSize; i++)
    {
        if (b[i] != 0u) return false;
    }
    return true;
}

/* Expects der to be refused, with the key wiped. */
static void _UTRefuseDER(const uint8_t *der, size_t derLen)
{
    SSFPKey_t key;

    SSF_REQUIRE(der != NULL);

    memset(&key, 0xAA, sizeof(key));
    SSF_ASSERT(SSFPKeyDecodeDER(der, derLen, &key) == false);
    SSF_ASSERT(_UTAllZero(&key, sizeof(key)));
    SSF_ASSERT(key.type == SSF_PKEY_TYPE_NONE);
}

/* Expects pem to be refused, with the key and the whole DER buffer wiped. */
static void _UTRefusePEM(const char *pem, size_t pemLen)
{
    static uint8_t buf[2048];
    SSFPKey_t key;

    SSF_REQUIRE(pem != NULL);

    memset(&key, 0xAA, sizeof(key));
    memset(buf, 0xAA, sizeof(buf));
    SSF_ASSERT(SSFPKeyDecodePEM(pem, pemLen, buf, sizeof(buf), &key) == false);
    SSF_ASSERT((_UTAllZero(&key, sizeof(key))) && (key.type == SSF_PKEY_TYPE_NONE));
    SSF_ASSERT(_UTAllZero(buf, sizeof(buf)));
}

/* Checks an EC key decoded to the expected values and that it signs. */
static void _UTCheckEC(const SSFPKey_t *key, SSFPKeyType_t type, const uint8_t *priv,
                       size_t privLen, const uint8_t *pub, size_t pubLen)
{
    uint8_t hash[SSF_SHA2_256_BYTE_SIZE];
    uint8_t sig[SSF_ECDSA_MAX_SIG_SIZE];
    size_t sigLen;
    SSFECCurve_t curve = (type == SSF_PKEY_TYPE_P256) ? SSF_EC_CURVE_P256 : SSF_EC_CURVE_P384;

    SSF_REQUIRE(key != NULL);
    SSF_REQUIRE((type == SSF_PKEY_TYPE_P256) || (type == SSF_PKEY_TYPE_P384));
    SSF_REQUIRE(priv != NULL);
    SSF_REQUIRE(pub != NULL);

    SSF_ASSERT(key->type == type);
    SSF_ASSERT((key->privLen == privLen) && (memcmp(key->priv, priv, privLen) == 0));
    SSF_ASSERT((key->pubLen == pubLen) && (memcmp(key->pub, pub, pubLen) == 0));
    SSF_ASSERT((key->rsaDer == NULL) && (key->rsaDerLen == 0u));
#if SSF_ECDSA_CONFIG_ENABLE_SIGN == 1
    SSFSHA256((const uint8_t *)"pkey", 4u, hash, sizeof(hash));
    SSF_ASSERT(SSFECDSASign(curve, key->priv, key->privLen, hash, sizeof(hash), sig, sizeof(sig),
                            &sigLen));
    SSF_ASSERT(SSFECDSAVerify(curve, pub, pubLen, hash, sizeof(hash), sig, sigLen));
#endif /* SSF_ECDSA_CONFIG_ENABLE_SIGN */
}

/* Checks an Ed25519 key decoded to the fixture and that it signs. */
static void _UTCheckEd25519(const SSFPKey_t *key)
{
    uint8_t sig[SSF_ED25519_SIG_SIZE];

    SSF_REQUIRE(key != NULL);

    SSF_ASSERT(key->type == SSF_PKEY_TYPE_ED25519);
    SSF_ASSERT((key->privLen == 32u) && (memcmp(key->priv, _pkEd25519Seed, 32u) == 0));
    SSF_ASSERT((key->pubLen == 32u) && (memcmp(key->pub, _pkEd25519Pub, 32u) == 0));
    SSF_ASSERT(SSFEd25519Sign(key->priv, key->pub, (const uint8_t *)"pkey", 4u, sig));
    SSF_ASSERT(SSFEd25519Verify(_pkEd25519Pub, (const uint8_t *)"pkey", 4u, sig));
}

/* Checks an RSA key decoded to the fixture and that it signs. */
static void _UTCheckRSA(const SSFPKey_t *key)
{
    SSF_REQUIRE(key != NULL);

#if SSF_RSA_CONFIG_ENABLE_2048 == 1                  /* The RSA fixture is an RSA-2048 key */
    {
        uint8_t hash[SSF_SHA2_256_BYTE_SIZE];
        static uint8_t sig[SSF_RSA_MAX_SIG_SIZE];
        size_t sigLen;

        SSF_ASSERT(key->type == SSF_PKEY_TYPE_RSA);
        SSF_ASSERT(key->rsaDerLen == sizeof(_pkRSAPKCS1Der));
        SSF_ASSERT(memcmp(key->rsaDer, _pkRSAPKCS1Der, sizeof(_pkRSAPKCS1Der)) == 0);
        SSF_ASSERT((key->privLen == 0u) && (key->pubLen == 0u));
#if SSF_RSA_CONFIG_ENABLE_PSS == 1
        SSFSHA256((const uint8_t *)"pkey", 4u, hash, sizeof(hash));
        SSF_ASSERT(SSFRSASignPSS(key->rsaDer, key->rsaDerLen, SSF_RSA_HASH_SHA256, hash,
                                 sizeof(hash), sig, sizeof(sig), &sigLen));
        SSF_ASSERT(SSFRSAVerifyPSS(_pkRSAPubDer, sizeof(_pkRSAPubDer), SSF_RSA_HASH_SHA256, hash,
                                   sizeof(hash), sizeof(hash), sig, sigLen));
#endif /* SSF_RSA_CONFIG_ENABLE_PSS */
    }
#else
    (void)key;
#endif /* SSF_RSA_CONFIG_ENABLE_2048 */
}

/* Checks SSFPKeyFromECPriv() refuses the scalar and leaves the whole key zero. */
static void _UTFromECPrivRefuse(SSFPKeyType_t type, const uint8_t *priv, size_t privLen)
{
    SSFPKey_t key;

    SSF_REQUIRE(priv != NULL);

    memset(&key, 0xAA, sizeof(key));
    SSF_ASSERT(SSFPKeyFromECPriv(type, priv, privLen, &key) == false);
    SSF_ASSERT((_UTAllZero(&key, sizeof(key))) && (key.type == SSF_PKEY_TYPE_NONE));
}

/* Checks the SSFPKeyFromECPriv() length and overlap contracts for one enabled curve. */
static void _UTFromECPrivContract(SSFPKeyType_t type, const uint8_t *priv, const uint8_t *pub)
{
    static struct
    {
        uint8_t pre[SSF_PKEY_MAX_PRIV_SIZE];
        SSFPKey_t key;
        uint8_t post[SSF_PKEY_MAX_PRIV_SIZE];
    } area;
    static SSFPKey_t key;
    static uint8_t s[SSF_PKEY_MAX_PRIV_SIZE];
    static uint8_t *kp;
    static size_t size;
    static size_t otherSize;
    static size_t pubLen;

    SSF_REQUIRE((type == SSF_PKEY_TYPE_P256) || (type == SSF_PKEY_TYPE_P384));
    SSF_REQUIRE(priv != NULL);
    SSF_REQUIRE(pub != NULL);

    size = ((type == SSF_PKEY_TYPE_P256) ? 32u : 48u);
    otherSize = ((type == SSF_PKEY_TYPE_P256) ? 48u : 32u);
    pubLen = 1u + (2u * size);

    /* ---- A length other than the curve size is a programming error ---- */
    SSF_ASSERT_TEST(SSFPKeyFromECPriv(type, priv, 0u, &key));
    SSF_ASSERT_TEST(SSFPKeyFromECPriv(type, priv, (size - 1u), &key));
    SSF_ASSERT_TEST(SSFPKeyFromECPriv(type, priv, (size + 1u), &key));
    memset(s, 0x11, sizeof(s));
    SSF_ASSERT_TEST(SSFPKeyFromECPriv(type, s, otherSize, &key));

    /* ---- priv overlapping keyOut is a programming error; adjacent is fine ---- */
    kp = (uint8_t *)&area.key;
    SSF_ASSERT_TEST(SSFPKeyFromECPriv(type, area.key.priv, size, &area.key));
    SSF_ASSERT_TEST(SSFPKeyFromECPriv(type, (kp - (size - 1u)), size, &area.key));
    SSF_ASSERT_TEST(SSFPKeyFromECPriv(type, ((kp + sizeof(area.key)) - 1u), size, &area.key));
    memcpy((kp - size), priv, size);
    SSF_ASSERT(SSFPKeyFromECPriv(type, (kp - size), size, &area.key));
    _UTCheckEC(&area.key, type, priv, size, pub, pubLen);
    memcpy((kp + sizeof(area.key)), priv, size);
    SSF_ASSERT(SSFPKeyFromECPriv(type, (kp + sizeof(area.key)), size, &area.key));
    _UTCheckEC(&area.key, type, priv, size, pub, pubLen);

    SSFPKeyWipe(&key);
    memset(&area, 0, sizeof(area));
    memset(s, 0, sizeof(s));
}

/* Runs the SSFPKeyFromECPriv() tests for one enabled curve. */
static void _UTFromECPrivCurve(SSFPKeyType_t type, const uint8_t *priv, const uint8_t *pub,
                               const uint8_t *sec1Der, size_t sec1DerLen, const uint8_t *n)
{
    SSFPKey_t key;
    SSFPKey_t ref;
    uint8_t s[SSF_PKEY_MAX_PRIV_SIZE];
    uint8_t genPub[SSF_PKEY_MAX_PUB_SIZE];
    size_t genPubLen;
    SSFECCurve_t curve = ((type == SSF_PKEY_TYPE_P256) ? SSF_EC_CURVE_P256 : SSF_EC_CURVE_P384);
    size_t size = ((type == SSF_PKEY_TYPE_P256) ? 32u : 48u);
    size_t pubLen = 1u + (2u * size);
    size_t i;

    SSF_REQUIRE((type == SSF_PKEY_TYPE_P256) || (type == SSF_PKEY_TYPE_P384));
    SSF_REQUIRE(priv != NULL);
    SSF_REQUIRE(pub != NULL);
    SSF_REQUIRE(sec1Der != NULL);
    SSF_REQUIRE(n != NULL);

    /* ---- Same key as the SEC 1 decode, every stale byte overwritten ---- */
    memset(&key, 0xAA, sizeof(key));
    SSF_ASSERT(SSFPKeyFromECPriv(type, priv, size, &key));
    _UTCheckEC(&key, type, priv, size, pub, pubLen);
    SSF_ASSERT(_UTAllZero(&key.priv[size], (sizeof(key.priv) - size)));
    SSF_ASSERT(_UTAllZero(&key.pub[pubLen], (sizeof(key.pub) - pubLen)));
    SSF_ASSERT(SSFPKeyDecodeDER(sec1Der, sec1DerLen, &ref));
    SSF_ASSERT(memcmp(&key, &ref, sizeof(key)) == 0);

    /* ---- Scalar range ends, and a leading zero byte within the fixed width ---- */
    memset(s, 0, sizeof(s));
    s[size - 1u] = 1u;
    SSF_ASSERT(SSFPKeyFromECPriv(type, s, size, &key));
    SSF_ASSERT((key.type == type) && (key.privLen == size) && (memcmp(key.priv, s, size) == 0));
    SSF_ASSERT(key.pubLen == pubLen);
    memcpy(s, n, size);
    s[size - 1u]--;
    SSF_ASSERT(SSFPKeyFromECPriv(type, s, size, &key));
    SSF_ASSERT((key.privLen == size) && (memcmp(key.priv, s, size) == 0));
    memcpy(s, priv, size);
    s[0] = 0u;
    SSF_ASSERT(SSFPKeyFromECPriv(type, s, size, &key));
    SSF_ASSERT((key.priv[0] == 0u) && (memcmp(key.priv, s, size) == 0));

    /* ---- Scalars outside [1, n - 1] ---- */
    memset(s, 0, sizeof(s));
    _UTFromECPrivRefuse(type, s, size);
    _UTFromECPrivRefuse(type, n, size);
    memcpy(s, n, size);
    s[size - 1u]++;
    _UTFromECPrivRefuse(type, s, size);
    memset(s, 0xFF, sizeof(s));
    _UTFromECPrivRefuse(type, s, size);

    /* ---- A failure wipes a valid key already in keyOut ---- */
    SSF_ASSERT(SSFPKeyFromECPriv(type, priv, size, &key));
    memset(s, 0, sizeof(s));
    SSF_ASSERT(SSFPKeyFromECPriv(type, s, size, &key) == false);
    SSF_ASSERT(_UTAllZero(&key, sizeof(key)));

    /* ---- Generated keys rebuild to the generated public key ---- */
    for (i = 0; i < 4u; i++)
    {
        SSF_ASSERT(SSFECDSAKeyGen(curve, s, sizeof(s), genPub, sizeof(genPub), &genPubLen));
        SSF_ASSERT(SSFPKeyFromECPriv(type, s, size, &key));
        _UTCheckEC(&key, type, s, size, genPub, genPubLen);
    }

    _UTFromECPrivContract(type, priv, pub);

    SSFPKeyWipe(&key);
    SSFPKeyWipe(&ref);
    memset(s, 0, sizeof(s));
}

/* Runs the SSFPKeyFromECPriv() tests. */
static void _UTFromECPriv(void)
{
    SSFPKey_t key;

#if SSF_EC_CONFIG_ENABLE_P256 == 1
    _UTFromECPrivCurve(SSF_PKEY_TYPE_P256, _pkP256Priv, _pkP256Pub, _pkP256SEC1Der,
                       sizeof(_pkP256SEC1Der), _utP256N);
#else
    _UTFromECPrivRefuse(SSF_PKEY_TYPE_P256, _pkP256Priv, 32u);
    _UTFromECPrivRefuse(SSF_PKEY_TYPE_P256, _pkP256Priv, 31u);
#endif /* SSF_EC_CONFIG_ENABLE_P256 */
#if SSF_EC_CONFIG_ENABLE_P384 == 1
    _UTFromECPrivCurve(SSF_PKEY_TYPE_P384, _pkP384Priv, _pkP384Pub, _pkP384SEC1Der,
                       sizeof(_pkP384SEC1Der), _utP384N);
#else
    _UTFromECPrivRefuse(SSF_PKEY_TYPE_P384, _pkP384Priv, 48u);
    _UTFromECPrivRefuse(SSF_PKEY_TYPE_P384, _pkP384Priv, 47u);
#endif /* SSF_EC_CONFIG_ENABLE_P384 */

    /* ---- Contract: NULL pointers, and a type that is not an EC curve ---- */
    SSF_ASSERT_TEST(SSFPKeyFromECPriv(SSF_PKEY_TYPE_P256, NULL, 32u, &key));
    SSF_ASSERT_TEST(SSFPKeyFromECPriv(SSF_PKEY_TYPE_P256, _pkP256Priv, 32u, NULL));
    SSF_ASSERT_TEST(SSFPKeyFromECPriv(SSF_PKEY_TYPE_NONE, _pkP256Priv, 32u, &key));
    SSF_ASSERT_TEST(SSFPKeyFromECPriv(SSF_PKEY_TYPE_RSA, _pkP256Priv, 32u, &key));
    SSF_ASSERT_TEST(SSFPKeyFromECPriv(SSF_PKEY_TYPE_ED25519, _pkP256Priv, 32u, &key));
    SSF_ASSERT_TEST(SSFPKeyFromECPriv(SSF_PKEY_TYPE_MIN, _pkP256Priv, 32u, &key));
    SSF_ASSERT_TEST(SSFPKeyFromECPriv(SSF_PKEY_TYPE_MAX, _pkP256Priv, 32u, &key));
}

/* Curve availability: a key for a curve compiled out must be refused, not decoded */
#define _UT_P256 (SSF_EC_CONFIG_ENABLE_P256 == 1)
#define _UT_P384 (SSF_EC_CONFIG_ENABLE_P384 == 1)
#define _UT_RSA (SSF_RSA_CONFIG_ENABLE_2048 == 1)   /* The RSA fixture is RSA-2048 */
#define _UT_RSA_GOOD(_decode) do { \
    if (_UT_RSA) { SSF_ASSERT(_decode); _UTCheckRSA(&key); } \
    else { SSF_ASSERT(!(_decode)); } } while (0)
#define _UT_EC_GOOD(_built, _decode, ...) do { \
    if (_built) { SSF_ASSERT(_decode); _UTCheckEC(&key, __VA_ARGS__); } \
    else { SSF_ASSERT(!(_decode)); } } while (0)
#define _UT_PEM(_pem) SSFPKeyDecodePEM((_pem), strlen(_pem), buf, sizeof(buf), &key)
#define _UT_DER(_der) SSFPKeyDecodeDER((_der), sizeof(_der), &key)
#define _UT_K256 SSF_PKEY_TYPE_P256, _pkP256Priv, 32u, _pkP256Pub, 65u
#define _UT_K384 SSF_PKEY_TYPE_P384, _pkP384Priv, 48u, _pkP384Pub, 97u

/* ======================================================================================== */
/* AWSPROV-G06: encoder tests                                                               */
/* ======================================================================================== */

/* PEM label for a format, as the encoder writes it */
static const char *_UTEncLabel(SSFPKeyFormat_t format)
{
    if (format == SSF_PKEY_FORMAT_PKCS8) return "PRIVATE KEY";
    if (format == SSF_PKEY_FORMAT_SEC1) return "EC PRIVATE KEY";
    return "RSA PRIVATE KEY";
}

/* Decodes the first PEM block of pemStr into der; returns its length. */
static size_t _UTPemToDer(const char *pemStr, uint8_t *der, size_t derSize)
{
    size_t pos = 0;
    const char *label;
    size_t labelLen;
    size_t derLen;

    SSF_REQUIRE(pemStr != NULL);
    SSF_REQUIRE(der != NULL);

    SSF_ASSERT(SSFPEMDecodeNext(pemStr, strlen(pemStr), &pos, &label, &labelLen, der, derSize,
                                &derLen) == SSF_PEM_BLOCK);
    return derLen;
}

/* Checks that two keys are the same key (RSA: the same PKCS#1 bytes). */
static void _UTEncSameKey(const SSFPKey_t *a, const SSFPKey_t *b)
{
    SSF_REQUIRE(a != NULL);
    SSF_REQUIRE(b != NULL);

    SSF_ASSERT(a->type == b->type);
    SSF_ASSERT((a->privLen == b->privLen) && (memcmp(a->priv, b->priv, a->privLen) == 0));
    SSF_ASSERT((a->pubLen == b->pubLen) && (memcmp(a->pub, b->pub, a->pubLen) == 0));
    SSF_ASSERT(a->rsaDerLen == b->rsaDerLen);
    SSF_ASSERT((a->rsaDerLen == 0u) || (memcmp(a->rsaDer, b->rsaDer, a->rsaDerLen) == 0));
}

/* Encodes key in format, as DER and PEM, and checks every contract against the expected bytes. */
static void _UTEncExpect(const SSFPKey_t *key, SSFPKeyFormat_t format, const uint8_t *expDer,
                         size_t expDerLen, const char *expPemOpt)
{
    static uint8_t der[4096];
    static uint8_t derBuf[4096];
    static char pem[8192];
    SSFPKey_t back;
    size_t len;
    size_t pemLen;

    SSF_REQUIRE(key != NULL);
    SSF_REQUIRE(expDer != NULL);
    SSF_REQUIRE((expDerLen >= 2u) && (expDerLen < sizeof(der)));

    /* ---- DER: measure, exact size, nothing written past it ---- */
    len = 99;
    SSF_ASSERT(SSFPKeyEncodeDER(key, format, NULL, 0, &len) && (len == expDerLen));
    memset(der, 0xA5, sizeof(der));
    len = 99;
    SSF_ASSERT(SSFPKeyEncodeDER(key, format, der, expDerLen, &len) && (len == expDerLen));
    SSF_ASSERT(memcmp(der, expDer, expDerLen) == 0);
    SSF_ASSERT(der[expDerLen] == 0xA5u);
    /* ---- DER: one byte short fails, zeroes the buffer, still reports the length ---- */
    memset(der, 0xA5, sizeof(der));
    len = 99;
    SSF_ASSERT(SSFPKeyEncodeDER(key, format, der, expDerLen - 1u, &len) == false);
    SSF_ASSERT((len == expDerLen) && _UTAllZero(der, expDerLen - 1u) &&
               (der[expDerLen - 1u] == 0xA5u));
    /* ---- DER and PEM: a zero-size output fails without writing, length still reported ---- */
    der[0] = 0xA5u;
    len = 99;
    SSF_ASSERT((SSFPKeyEncodeDER(key, format, der, 0, &len) == false) && (len == expDerLen));
    SSF_ASSERT(der[0] == 0xA5u);
    /* ---- DER: decodes back to the same key ---- */
    SSF_ASSERT(SSFPKeyEncodeDER(key, format, der, sizeof(der), &len) && (len == expDerLen));
    SSF_ASSERT(SSFPKeyDecodeDER(der, len, &back));
    _UTEncSameKey(key, &back);

    /* ---- PEM ---- */
    if (expPemOpt == NULL) return;
    pemLen = strlen(expPemOpt);
    len = 99;
    SSF_ASSERT(SSFPKeyEncodePEM(key, format, NULL, 0, NULL, 0, &len) && (len == pemLen));
    /* Measuring with a derBuf given also leaves it zero */
    memset(derBuf, 0xA5, sizeof(derBuf));
    len = 99;
    SSF_ASSERT(SSFPKeyEncodePEM(key, format, derBuf, sizeof(derBuf), NULL, 0, &len));
    SSF_ASSERT((len == pemLen) && _UTAllZero(derBuf, sizeof(derBuf)));
    memset(derBuf, 0xA5, sizeof(derBuf));
    memset(pem, 0xA5, sizeof(pem));
    SSF_ASSERT(SSFPKeyEncodePEM(key, format, derBuf, expDerLen, pem, pemLen + 1u, &len));
    SSF_ASSERT((len == pemLen) && (memcmp(pem, expPemOpt, pemLen + 1u) == 0));
    SSF_ASSERT(_UTAllZero(derBuf, expDerLen) && (derBuf[expDerLen] == 0xA5u));
    /* The PEM decodes back to the same key */
    SSF_ASSERT(SSFPKeyDecodePEM(pem, len, derBuf, sizeof(derBuf), &back));
    if (key->type != SSF_PKEY_TYPE_RSA) _UTEncSameKey(key, &back);
    else
    {
        SSF_ASSERT((back.rsaDerLen == key->rsaDerLen) &&
                   (memcmp(back.rsaDer, key->rsaDer, key->rsaDerLen) == 0));
    }
    /* A zero-size PEM output fails without writing it */
    memset(pem, 0xA5, 1u);
    len = 99;
    SSF_ASSERT((SSFPKeyEncodePEM(key, format, derBuf, sizeof(derBuf), pem, 0, &len) == false) &&
               (len == pemLen) && ((uint8_t)pem[0] == 0xA5u));
    /* PEM buffer one short: fails, both buffers zero, length reported */
    memset(derBuf, 0xA5, sizeof(derBuf));
    memset(pem, 0xA5, sizeof(pem));
    len = 99;
    SSF_ASSERT(SSFPKeyEncodePEM(key, format, derBuf, sizeof(derBuf), pem, pemLen, &len) == false);
    SSF_ASSERT((len == pemLen) && _UTAllZero(pem, pemLen) && ((uint8_t)pem[pemLen] == 0xA5u));
    SSF_ASSERT(_UTAllZero(derBuf, sizeof(derBuf)));
    /* DER scratch one short: fails, both buffers zero, length reported */
    memset(derBuf, 0xA5, sizeof(derBuf));
    memset(pem, 0xA5, sizeof(pem));
    len = 99;
    SSF_ASSERT(SSFPKeyEncodePEM(key, format, derBuf, expDerLen - 1u, pem, sizeof(pem), &len) ==
               false);
    SSF_ASSERT((len == pemLen) && _UTAllZero(pem, sizeof(pem)));
    SSF_ASSERT(_UTAllZero(derBuf, expDerLen - 1u) && (derBuf[expDerLen - 1u] == 0xA5u));
}

/* Expects key in format to be refused: false, length 0, both outputs zeroed. */
static void _UTEncRefuse(const SSFPKey_t *key, SSFPKeyFormat_t format)
{
    static uint8_t der[512];
    static char pem[1024];
    size_t len;

    SSF_REQUIRE(key != NULL);

    len = 99;
    SSF_ASSERT((SSFPKeyEncodeDER(key, format, NULL, 0, &len) == false) && (len == 0u));
    memset(der, 0xA5, sizeof(der));
    len = 99;
    SSF_ASSERT((SSFPKeyEncodeDER(key, format, der, sizeof(der), &len) == false) && (len == 0u));
    SSF_ASSERT(_UTAllZero(der, sizeof(der)));
    len = 99;
    SSF_ASSERT((SSFPKeyEncodePEM(key, format, NULL, 0, NULL, 0, &len) == false) && (len == 0u));
    memset(der, 0xA5, sizeof(der));
    memset(pem, 0xA5, sizeof(pem));
    len = 99;
    SSF_ASSERT((SSFPKeyEncodePEM(key, format, der, sizeof(der), pem, sizeof(pem), &len) ==
                false) && (len == 0u));
    SSF_ASSERT(_UTAllZero(der, sizeof(der)) && _UTAllZero(pem, sizeof(pem)));
}

/* Checks the structural checks on a copy of a good key. */
static void _UTEncStructure(const SSFPKey_t *good, SSFPKeyFormat_t format)
{
    static uint8_t over[0x10000u];   /* An rsaDer over 64 KB that overlaps no other buffer */
    SSFPKey_t k;

    SSF_REQUIRE(good != NULL);

    if (good->type == SSF_PKEY_TYPE_RSA)
    {
        SSF_ASSERT(good->rsaDerLen < sizeof(over));
        memcpy(over, good->rsaDer, good->rsaDerLen);
        k = *good; k.rsaDer = NULL; _UTEncRefuse(&k, format);
        k = *good; k.rsaDerLen = 0; _UTEncRefuse(&k, format);
        k = *good; k.rsaDer = over; k.rsaDerLen = sizeof(over);           /* over 64 KB */
        _UTEncRefuse(&k, format);
        k = *good; k.privLen = 1u; _UTEncRefuse(&k, format);
        k = *good; k.pubLen = 1u; _UTEncRefuse(&k, format);
        return;
    }
    k = *good; k.privLen--; _UTEncRefuse(&k, format);
    k = *good; k.privLen++; _UTEncRefuse(&k, format);
    k = *good; k.pubLen--; _UTEncRefuse(&k, format);
    k = *good; k.pubLen++; _UTEncRefuse(&k, format);
    k = *good; k.rsaDer = _pkRSAPKCS1Der; k.rsaDerLen = 1u; _UTEncRefuse(&k, format);
    k = *good; k.rsaDer = _pkRSAPKCS1Der; _UTEncRefuse(&k, format);       /* length 0 */
    k = *good; k.rsaDerLen = 1u; _UTEncRefuse(&k, format);              /* pointer NULL */
    /* EC public key must be an uncompressed point */
    if (good->type != SSF_PKEY_TYPE_ED25519)
    {
        k = *good; k.pub[0] = 0x02u; _UTEncRefuse(&k, format);
    }
}

/* Contract violations: NULL pointers, no key, bad type or format, overlapping output. */
static void _UTEncContract(const SSFPKey_t *good)
{
    static uint8_t der[512];
    static char pem[1024];
    SSFPKey_t k;
    size_t len;

    SSF_REQUIRE(good != NULL);

    SSF_ASSERT_TEST(SSFPKeyEncodeDER(NULL, SSF_PKEY_FORMAT_PKCS8, der, sizeof(der), &len));
    SSF_ASSERT_TEST(SSFPKeyEncodeDER(good, SSF_PKEY_FORMAT_PKCS8, der, sizeof(der), NULL));
    SSF_ASSERT_TEST(SSFPKeyEncodeDER(good, SSF_PKEY_FORMAT_MIN, der, sizeof(der), &len));
    SSF_ASSERT_TEST(SSFPKeyEncodeDER(good, SSF_PKEY_FORMAT_MAX, der, sizeof(der), &len));
    SSFPKeyWipe(&k);
    SSF_ASSERT_TEST(SSFPKeyEncodeDER(&k, SSF_PKEY_FORMAT_PKCS8, der, sizeof(der), &len));
    k = *good; k.type = SSF_PKEY_TYPE_MIN;
    SSF_ASSERT_TEST(SSFPKeyEncodeDER(&k, SSF_PKEY_FORMAT_PKCS8, der, sizeof(der), &len));
    k = *good; k.type = SSF_PKEY_TYPE_MAX;
    SSF_ASSERT_TEST(SSFPKeyEncodeDER(&k, SSF_PKEY_FORMAT_PKCS8, der, sizeof(der), &len));
    k = *good;
    SSF_ASSERT_TEST(SSFPKeyEncodeDER(&k, SSF_PKEY_FORMAT_PKCS8, (uint8_t *)&k, sizeof(k), &len));
    SSF_ASSERT_TEST(SSFPKeyEncodeDER(&k, SSF_PKEY_FORMAT_PKCS8, ((uint8_t *)&k) + 8, 8u, &len));

    SSF_ASSERT_TEST(SSFPKeyEncodePEM(NULL, SSF_PKEY_FORMAT_PKCS8, der, sizeof(der), pem,
                                     sizeof(pem), &len));
    SSF_ASSERT_TEST(SSFPKeyEncodePEM(good, SSF_PKEY_FORMAT_PKCS8, der, sizeof(der), pem,
                                     sizeof(pem), NULL));
    SSF_ASSERT_TEST(SSFPKeyEncodePEM(good, SSF_PKEY_FORMAT_MAX, der, sizeof(der), pem,
                                     sizeof(pem), &len));
    /* derBuf may be NULL only to measure */
    SSF_ASSERT_TEST(SSFPKeyEncodePEM(good, SSF_PKEY_FORMAT_PKCS8, NULL, 0, pem, sizeof(pem),
                                     &len));
    SSF_ASSERT_TEST(SSFPKeyEncodePEM(good, SSF_PKEY_FORMAT_PKCS8, der, sizeof(der),
                                     (char *)der + 16, 64u, &len));
    k = *good;
    SSF_ASSERT_TEST(SSFPKeyEncodePEM(&k, SSF_PKEY_FORMAT_PKCS8, der, sizeof(der), (char *)&k,
                                     sizeof(k), &len));
    SSF_ASSERT_TEST(SSFPKeyEncodePEM(&k, SSF_PKEY_FORMAT_PKCS8, (uint8_t *)&k, sizeof(k), pem,
                                     sizeof(pem), &len));
    SSFPKeyWipe(&k);
    SSF_ASSERT_TEST(SSFPKeyEncodePEM(&k, SSF_PKEY_FORMAT_PKCS8, der, sizeof(der), pem,
                                     sizeof(pem), &len));

    /* Output right before or right after the key touches it but does not overlap: allowed */
    {
        static union { SSFPKey_t k[3]; uint8_t b[3u * sizeof(SSFPKey_t)]; } adj;

        memset(&adj, 0, sizeof(adj));
        adj.k[1] = *good;
        SSF_ASSERT(SSFPKeyEncodeDER(&adj.k[1], SSF_PKEY_FORMAT_PKCS8, adj.b,
                                    sizeof(SSFPKey_t), &len) || (len > sizeof(SSFPKey_t)));
        SSF_ASSERT(SSFPKeyEncodeDER(&adj.k[1], SSF_PKEY_FORMAT_PKCS8,
                                    &adj.b[2u * sizeof(SSFPKey_t)], sizeof(SSFPKey_t), &len) ||
                   (len > sizeof(SSFPKey_t)));
    }
}

#if SSF_CONFIG_HAVE_OPENSSL == 1
/* Returns OpenSSL's DER of pk: PKCS#8 if isPKCS8, else its traditional form (SEC 1, PKCS#1). */
static size_t _UTOsslDer(EVP_PKEY *pk, bool isPKCS8, uint8_t *out, size_t outSize)
{
    unsigned char *p = NULL;
    int n;

    SSF_REQUIRE(pk != NULL);
    SSF_REQUIRE(out != NULL);

    if (isPKCS8)
    {
        PKCS8_PRIV_KEY_INFO *p8 = EVP_PKEY2PKCS8(pk);
        SSF_ASSERT(p8 != NULL);
        n = i2d_PKCS8_PRIV_KEY_INFO(p8, &p);
        PKCS8_PRIV_KEY_INFO_free(p8);
    }
    else n = i2d_PrivateKey(pk, &p);
    SSF_ASSERT((n > 0) && ((size_t)n <= outSize));
    memcpy(out, p, (size_t)n);
    OPENSSL_free(p);
    return (size_t)n;
}

/* SSF and OpenSSL encode key the same, in both formats, and OpenSSL reads SSF's back. */
static void _UTEncOsslSame(const SSFPKey_t *key, EVP_PKEY *pkOpt)
{
    static uint8_t ours[4096];
    static uint8_t theirs[4096];
    size_t ourLen;
    size_t theirLen;
    const unsigned char *cp;
    EVP_PKEY *pk = pkOpt;
    SSFPKeyFormat_t trad = (key->type == SSF_PKEY_TYPE_RSA) ? SSF_PKEY_FORMAT_PKCS1 :
                                                              SSF_PKEY_FORMAT_SEC1;
    bool hasTrad = (key->type != SSF_PKEY_TYPE_ED25519);

    SSF_REQUIRE(key != NULL);

    SSF_ASSERT(SSFPKeyEncodeDER(key, SSF_PKEY_FORMAT_PKCS8, ours, sizeof(ours), &ourLen));
    /* No OpenSSL key given: OpenSSL loads SSF's PKCS#8 */
    if (pk == NULL)
    {
        cp = ours;
        pk = d2i_AutoPrivateKey(NULL, &cp, (long)ourLen);
        SSF_ASSERT((pk != NULL) && (cp == (ours + ourLen)));
    }
    theirLen = _UTOsslDer(pk, true, theirs, sizeof(theirs));
    SSF_ASSERT((ourLen == theirLen) && (memcmp(ours, theirs, ourLen) == 0));
    if (hasTrad)
    {
        SSF_ASSERT(SSFPKeyEncodeDER(key, trad, ours, sizeof(ours), &ourLen));
        theirLen = _UTOsslDer(pk, false, theirs, sizeof(theirs));
        SSF_ASSERT((ourLen == theirLen) && (memcmp(ours, theirs, ourLen) == 0));
        /* OpenSSL also reads SSF's traditional form */
        {
            EVP_PKEY *pk2;
            cp = ours;
            pk2 = d2i_AutoPrivateKey(NULL, &cp, (long)ourLen);
            SSF_ASSERT((pk2 != NULL) && (EVP_PKEY_eq(pk, pk2) == 1));
            EVP_PKEY_free(pk2);
        }
    }
    if (pkOpt == NULL) EVP_PKEY_free(pk);
}

/* Random keys from OpenSSL, and SSF keys with leading zero bytes, against OpenSSL. */
static void _UTEncOpenSSL(void)
{
    static uint8_t der[4096];
    SSFPKey_t key;
    size_t len;
    uint32_t i;
    int c;

    for (c = 0; c < 3; c++)
    {
        static const char *alg[] = { "EC", "EC", "ED25519" };
        static const char *grp[] = { "P-256", "P-384", NULL };
        bool built = (c == 0) ? _UT_P256 : ((c == 1) ? _UT_P384 : true);

        if (!built) continue;
        for (i = 0; i < 40u; i++)
        {
            EVP_PKEY *pk = (grp[c] != NULL) ? EVP_PKEY_Q_keygen(NULL, NULL, alg[c], grp[c]) :
                                              EVP_PKEY_Q_keygen(NULL, NULL, alg[c]);
            SSF_ASSERT(pk != NULL);
            len = _UTOsslDer(pk, true, der, sizeof(der));
            SSF_ASSERT(SSFPKeyDecodeDER(der, len, &key));
            _UTEncOsslSame(&key, pk);
            EVP_PKEY_free(pk);
        }
    }
    /* Scalars with leading zero bytes: written at full size, as OpenSSL writes them */
    for (c = 0; c < 2; c++)
    {
        SSFPKeyType_t type = (c == 0) ? SSF_PKEY_TYPE_P256 : SSF_PKEY_TYPE_P384;
        size_t size = (c == 0) ? 32u : 48u;
        uint8_t d[48];
        size_t z;

        if (!((c == 0) ? _UT_P256 : _UT_P384)) continue;
        for (z = 1; z < size; z += 7u)
        {
            memset(d, 0, sizeof(d));
            for (i = (uint32_t)z; i < size; i++) d[i] = (uint8_t)(0x11u * (i + 1u));
            SSF_ASSERT(SSFPKeyFromECPriv(type, d, size, &key));
            _UTEncOsslSame(&key, NULL);
        }
    }
    /* One RSA key of each built size (RSA-4096 PKCS#8 is about 2.35 KB, long-form lengths) */
    {
        static const struct { size_t bits; bool built; } rsa[] = {
            { 2048u, (SSF_RSA_CONFIG_ENABLE_2048 == 1) }, { 3072u, (SSF_RSA_CONFIG_ENABLE_3072 == 1) },
            { 4096u, (SSF_RSA_CONFIG_ENABLE_4096 == 1) } };
        size_t ri;

        for (ri = 0; ri < (sizeof(rsa) / sizeof(rsa[0])); ri++)
        {
            EVP_PKEY *pk;

            if (!rsa[ri].built) continue;
            pk = EVP_PKEY_Q_keygen(NULL, NULL, "RSA", rsa[ri].bits);
            SSF_ASSERT(pk != NULL);
            len = _UTOsslDer(pk, false, der, sizeof(der));
            SSF_ASSERT(SSFPKeyDecodeDER(der, len, &key));
            _UTEncOsslSame(&key, pk);
            EVP_PKEY_free(pk);
        }
    }
}
#endif /* SSF_CONFIG_HAVE_OPENSSL */

/* Encoder: OpenSSL fixtures byte for byte, across formats, refusals, structure, contract. */
static void _UTEncode(void)
{
    static uint8_t buf[2048];
    static uint8_t fix[2048];
    SSFPKey_t key;
    size_t n;

    SSF_ASSERT(SSF_PKEY_FORMAT_PKCS8 != SSF_PKEY_FORMAT_SEC1);
    SSF_ASSERT(strcmp(_UTEncLabel(SSF_PKEY_FORMAT_PKCS1), "RSA PRIVATE KEY") == 0);

#if SSF_EC_CONFIG_ENABLE_P256 == 1
    /* ---- P-256: every source gives the fixture bytes in both formats ---- */
    {
        static const char *srcs[] = { _pkP256SEC1Pem, _pkP256PKCS8Pem, _pkP256SEC1NoPubPem,
                                      _pkP256ParamsSEC1Pem };
        size_t si;

        for (si = 0; si < (sizeof(srcs) / sizeof(srcs[0])); si++)
        {
            SSF_ASSERT(SSFPKeyDecodePEM(srcs[si], strlen(srcs[si]), buf, sizeof(buf), &key));
            _UTEncExpect(&key, SSF_PKEY_FORMAT_SEC1, _pkP256SEC1Der, sizeof(_pkP256SEC1Der),
                         _pkP256SEC1Pem);
            _UTEncExpect(&key, SSF_PKEY_FORMAT_PKCS8, _pkP256PKCS8Der, sizeof(_pkP256PKCS8Der),
                         _pkP256PKCS8Pem);
        }
        SSF_ASSERT(SSFPKeyFromECPriv(SSF_PKEY_TYPE_P256, _pkP256Priv, 32u, &key));
        _UTEncExpect(&key, SSF_PKEY_FORMAT_SEC1, _pkP256SEC1Der, sizeof(_pkP256SEC1Der),
                     _pkP256SEC1Pem);
        _UTEncExpect(&key, SSF_PKEY_FORMAT_PKCS8, _pkP256PKCS8Der, sizeof(_pkP256PKCS8Der),
                     _pkP256PKCS8Pem);
        _UTEncRefuse(&key, SSF_PKEY_FORMAT_PKCS1);
        _UTEncStructure(&key, SSF_PKEY_FORMAT_SEC1);
        _UTEncStructure(&key, SSF_PKEY_FORMAT_PKCS8);
        _UTEncContract(&key);
        /* A scalar with leading zero bytes is written at the full 32 bytes */
        {
            uint8_t d[32];
            memset(d, 0, sizeof(d));
            d[31] = 0x01u;
            SSF_ASSERT(SSFPKeyFromECPriv(SSF_PKEY_TYPE_P256, d, sizeof(d), &key));
            SSF_ASSERT(SSFPKeyEncodeDER(&key, SSF_PKEY_FORMAT_SEC1, buf, sizeof(buf), &n));
            SSF_ASSERT((n == sizeof(_pkP256SEC1Der)) && (buf[5] == 0x04u) && (buf[6] == 32u));
            SSF_ASSERT(memcmp(&buf[7], d, sizeof(d)) == 0);
        }
    }
#endif /* SSF_EC_CONFIG_ENABLE_P256 */
#if SSF_EC_CONFIG_ENABLE_P384 == 1
    /* ---- P-384 ---- */
    {
        size_t pk8Len = _UTPemToDer(_pkP384PKCS8Pem, fix, sizeof(fix));

        SSF_ASSERT(pk8Len == SSF_PKEY_EC_DER_MAX_SIZE);
        SSF_ASSERT((strlen(_pkP384PKCS8Pem) + 1u) == SSF_PKEY_EC_PEM_MAX_SIZE);
        SSF_ASSERT(SSFPKeyDecodePEM(_pkP384SEC1Pem, strlen(_pkP384SEC1Pem), buf, sizeof(buf),
                                    &key));
        _UTEncExpect(&key, SSF_PKEY_FORMAT_SEC1, _pkP384SEC1Der, sizeof(_pkP384SEC1Der),
                     _pkP384SEC1Pem);
        _UTEncExpect(&key, SSF_PKEY_FORMAT_PKCS8, fix, pk8Len, _pkP384PKCS8Pem);
        SSF_ASSERT(SSFPKeyFromECPriv(SSF_PKEY_TYPE_P384, _pkP384Priv, 48u, &key));
        _UTEncExpect(&key, SSF_PKEY_FORMAT_PKCS8, fix, pk8Len, _pkP384PKCS8Pem);
        _UTEncRefuse(&key, SSF_PKEY_FORMAT_PKCS1);
        _UTEncStructure(&key, SSF_PKEY_FORMAT_SEC1);
        _UTEncStructure(&key, SSF_PKEY_FORMAT_PKCS8);
    }
#endif /* SSF_EC_CONFIG_ENABLE_P384 */
    /* ---- A key on a compiled-out curve has no encoding (only a hand-built one exists) ---- */
    {
        static const struct { SSFPKeyType_t t; size_t priv; size_t pub; bool built; } off[] = {
            { SSF_PKEY_TYPE_P256, 32u, 65u, _UT_P256 }, { SSF_PKEY_TYPE_P384, 48u, 97u, _UT_P384 } };
        size_t oi;

        for (oi = 0; oi < (sizeof(off) / sizeof(off[0])); oi++)
        {
            if (off[oi].built) continue;
            SSFPKeyWipe(&key);
            key.type = off[oi].t;
            key.privLen = off[oi].priv;
            key.pubLen = off[oi].pub;
            memset(key.priv, 0x11, key.privLen);
            memset(key.pub, 0x22, key.pubLen);
            key.pub[0] = 0x04u;
            _UTEncRefuse(&key, SSF_PKEY_FORMAT_PKCS8);
            _UTEncRefuse(&key, SSF_PKEY_FORMAT_SEC1);
        }
    }
    /* ---- Ed25519: PKCS#8 only ---- */
    SSF_ASSERT(SSFPKeyDecodeDER(_pkEd25519PKCS8Der, sizeof(_pkEd25519PKCS8Der), &key));
    _UTEncExpect(&key, SSF_PKEY_FORMAT_PKCS8, _pkEd25519PKCS8Der, sizeof(_pkEd25519PKCS8Der),
                 _pkEd25519PKCS8Pem);
    _UTEncRefuse(&key, SSF_PKEY_FORMAT_SEC1);
    _UTEncRefuse(&key, SSF_PKEY_FORMAT_PKCS1);
    _UTEncStructure(&key, SSF_PKEY_FORMAT_PKCS8);
    _UTEncContract(&key);
#if SSF_RSA_CONFIG_ENABLE_2048 == 1
    /* ---- RSA: PKCS#1 <-> PKCS#8 ---- */
    {
        size_t pk8Len = _UTPemToDer(_pkRSAPKCS8Pem, fix, sizeof(fix));

        SSF_ASSERT(pk8Len == (sizeof(_pkRSAPKCS1Der) + 26u));
        SSF_ASSERT(SSFPKeyDecodeDER(_pkRSAPKCS1Der, sizeof(_pkRSAPKCS1Der), &key));
        _UTEncExpect(&key, SSF_PKEY_FORMAT_PKCS1, _pkRSAPKCS1Der, sizeof(_pkRSAPKCS1Der),
                     _pkRSAPKCS1Pem);
        _UTEncExpect(&key, SSF_PKEY_FORMAT_PKCS8, fix, pk8Len, _pkRSAPKCS8Pem);
        SSF_ASSERT(SSFPKeyDecodePEM(_pkRSAPKCS8Pem, strlen(_pkRSAPKCS8Pem), buf, sizeof(buf),
                                    &key));
        _UTEncExpect(&key, SSF_PKEY_FORMAT_PKCS1, _pkRSAPKCS1Der, sizeof(_pkRSAPKCS1Der),
                     _pkRSAPKCS1Pem);
        _UTEncRefuse(&key, SSF_PKEY_FORMAT_SEC1);
        _UTEncStructure(&key, SSF_PKEY_FORMAT_PKCS1);
        _UTEncStructure(&key, SSF_PKEY_FORMAT_PKCS8);
        _UTEncContract(&key);
        /* Output overlapping the PKCS#1 bytes the key points at */
        memcpy(fix, _pkRSAPKCS1Der, sizeof(_pkRSAPKCS1Der));
        SSF_ASSERT(SSFPKeyDecodeDER(fix, sizeof(_pkRSAPKCS1Der), &key));
        SSF_ASSERT_TEST(SSFPKeyEncodeDER(&key, SSF_PKEY_FORMAT_PKCS1, fix + 100, 100u, &n));
        SSF_ASSERT_TEST(SSFPKeyEncodePEM(&key, SSF_PKEY_FORMAT_PKCS1, buf, sizeof(buf),
                                         (char *)fix, sizeof(fix), &n));
        /* A PEM buffer too small to reach the DER encode: only the entry check sees it */
        SSF_ASSERT_TEST(SSFPKeyEncodePEM(&key, SSF_PKEY_FORMAT_PKCS1, fix + 8, 64u, (char *)buf,
                                         16u, &n));
    }
#endif /* SSF_RSA_CONFIG_ENABLE_2048 */
#if SSF_CONFIG_HAVE_OPENSSL == 1
    _UTEncOpenSSL();
#endif /* SSF_CONFIG_HAVE_OPENSSL */
}

/* --------------------------------------------------------------------------------------------- */
/* ML-DSA private keys (wip/mldsa_plan.txt 15.5 L7): RFC 9881 6 forms, Appendix C.1 and C.4 keys. */
/* --------------------------------------------------------------------------------------------- */
#define _UT_MLDSA_SIGN (SSF_MLDSA_ENABLE && (SSF_MLDSA_CONFIG_ENABLE_SIGN == 1))
#define _UT_MLDSA_SEED_AT (22u)        /* The seed in a seed-form PrivateKeyInfo */
#define _UT_MLDSA_BOTH_SEED_AT (30u)   /* The seed in a both-form PrivateKeyInfo */

#if _UT_MLDSA_SIGN
/* Writes v1 PrivateKeyInfo der, its hdrLen-byte header replaced, as v2 with public key pk [1]. */
static size_t _UTMldsaV2(uint8_t *out, size_t outSize, const uint8_t *der, size_t derLen,
                         size_t hdrLen, const uint8_t *pk, size_t pkLen)
{
    size_t n = derLen - hdrLen;
    size_t len = n + 5u + pkLen;                    /* 81 82 xx xx 00, then pk */

    SSF_ASSERT((len + 4u) <= outSize);
    out[0] = 0x30u; out[1] = 0x82u; out[2] = (uint8_t)(len >> 8); out[3] = (uint8_t)len;
    memcpy(&out[4], &der[hdrLen], n);
    SSF_ASSERT((out[4] == 0x02u) && (out[5] == 0x01u) && (out[6] == 0u));
    out[6] = 1u;                                    /* v2 */
    n += 4u;
    out[n] = 0x81u; out[n + 1u] = 0x82u;
    out[n + 2u] = (uint8_t)((pkLen + 1u) >> 8); out[n + 3u] = (uint8_t)(pkLen + 1u);
    out[n + 4u] = 0u;                               /* no unused bits */
    memcpy(&out[n + 5u], pk, pkLen);
    return n + 5u + pkLen;
}

/* Checks key is the RFC seed 00 01 .. 1f of a set whose public key hashes to tr */
static void _UTMldsaIsSeed(const SSFPKey_t *key, SSFPKeyType_t type, const uint8_t *tr)
{
    uint8_t i;

    SSF_ASSERT((key->type == type) && (key->privLen == SSF_MLDSA_SEED_SIZE));
    for (i = 0; i < SSF_MLDSA_SEED_SIZE; i++) SSF_ASSERT(key->priv[i] == i);
    SSF_ASSERT(_UTAllZero(&key->priv[SSF_MLDSA_SEED_SIZE],
                          sizeof(key->priv) - SSF_MLDSA_SEED_SIZE));
    SSF_ASSERT((key->mldsaSk == NULL) && (key->mldsaSkLen == 0u));
    SSF_ASSERT((key->rsaDer == NULL) && (key->rsaDerLen == 0u));
    SSF_ASSERT((key->pubLen == SSF_PKEY_MLDSA_TR_SIZE) &&
               (memcmp(key->pub, tr, SSF_PKEY_MLDSA_TR_SIZE) == 0));
    SSF_ASSERT(_UTAllZero(&key->pub[SSF_PKEY_MLDSA_TR_SIZE],
                          sizeof(key->pub) - SSF_PKEY_MLDSA_TR_SIZE));
}

/* Checks key is the expanded key sk of a set whose public key hashes to tr */
static void _UTMldsaIsExpanded(const SSFPKey_t *key, SSFPKeyType_t type, const uint8_t *sk,
                               size_t skLen, const uint8_t *tr)
{
    SSF_ASSERT((key->type == type) && (key->privLen == 0u));
    SSF_ASSERT(_UTAllZero(key->priv, sizeof(key->priv)));
    SSF_ASSERT((key->mldsaSk == sk) && (key->mldsaSkLen == skLen));           /* zero copy */
    SSF_ASSERT((key->rsaDer == NULL) && (key->rsaDerLen == 0u));
    SSF_ASSERT((key->pubLen == SSF_PKEY_MLDSA_TR_SIZE) &&
               (memcmp(key->pub, tr, SSF_PKEY_MLDSA_TR_SIZE) == 0));
}

/* One set: the three RFC forms, the constructor, signing with both key forms, and refusals */
static void _UTMldsaSet(SSFPKeyType_t type, SSFMLDSAParam_t p, size_t pkSize, size_t skSize,
                        size_t sigSize, const uint8_t *seedDer, const uint8_t *expDer,
                        size_t expLen, const uint8_t *bothDer, size_t bothLen,
                        const uint8_t *tr)
{
    static uint8_t buf[5200];
    static uint8_t bad[5200];
    static uint8_t v2[7600];
    static char pem[7200];
    static uint8_t pk[SSF_MLDSA_MAX_PK_SIZE];
    static uint8_t sig[SSF_MLDSA_MAX_SIG_SIZE];
    static const uint8_t msg[] = "ssfpkey ML-DSA";
    uint8_t trOut[SSF_PKEY_MLDSA_TR_SIZE];
    const uint8_t *sk = &expDer[expLen - skSize];
    SSFPKey_t key;
    SSFPKey_t key2;
    size_t n;

    SSF_ASSERT((bothLen <= sizeof(bad)) && (expLen <= sizeof(buf)));

    /* The three forms, DER */
    SSF_ASSERT(SSFPKeyDecodeDER(seedDer, 54u, &key));
    _UTMldsaIsSeed(&key, type, tr);
    SSF_ASSERT(SSFPKeyDecodeDER(expDer, expLen, &key));
    _UTMldsaIsExpanded(&key, type, sk, skSize, tr);
    SSF_ASSERT(SSFPKeyDecodeDER(bothDer, bothLen, &key));
    _UTMldsaIsSeed(&key, type, tr);                                     /* the seed is kept */

    /* PEM: the seed form, and the expanded form left in the DER buffer */
    n = _UTPem(pem, sizeof(pem), "PRIVATE KEY", seedDer, 54u);
    SSF_ASSERT(SSFPKeyDecodePEM(pem, n, buf, sizeof(buf), &key));
    _UTMldsaIsSeed(&key, type, tr);
    n = _UTPem(pem, sizeof(pem), "PRIVATE KEY", expDer, expLen);
    SSF_ASSERT(SSFPKeyDecodePEM(pem, n, buf, sizeof(buf), &key));
    _UTMldsaIsExpanded(&key, type, &buf[expLen - skSize], skSize, tr);
    SSF_ASSERT(memcmp(key.mldsaSk, sk, skSize) == 0);

    /* The constructor: a seed is copied, an expanded key is kept by pointer */
    SSF_ASSERT(SSFPKeyFromMLDSA(type, &seedDer[_UT_MLDSA_SEED_AT], SSF_MLDSA_SEED_SIZE, &key));
    _UTMldsaIsSeed(&key, type, tr);
    SSF_ASSERT(SSFPKeyFromMLDSA(type, sk, skSize, &key2));
    _UTMldsaIsExpanded(&key2, type, sk, skSize, tr);

    /* tr is the hash of the seed's public key; both key forms sign for that public key */
    SSFMLDSAExpandKey(p, key.priv, pk, sizeof(pk), NULL, 0);
    SSFSHAKE256(pk, pkSize, trOut, sizeof(trOut));
    SSF_ASSERT(memcmp(trOut, tr, sizeof(trOut)) == 0);
    SSF_ASSERT(SSFMLDSASignFromSeed(p, key.priv, msg, sizeof(msg), NULL, 0, sig, sizeof(sig)));
    SSF_ASSERT(SSFMLDSAVerify(p, pk, pkSize, msg, sizeof(msg), NULL, 0, sig, sigSize));
    SSF_ASSERT(SSFMLDSASign(p, key2.mldsaSk, key2.mldsaSkLen, msg, sizeof(msg), NULL, 0, sig,
                            sizeof(sig)));
    SSF_ASSERT(SSFMLDSAVerify(p, pk, pkSize, msg, sizeof(msg), NULL, 0, sig, sigSize));

    /* No encoding is written for an ML-DSA key */
    SSF_ASSERT(SSFPKeyEncodeDER(&key, SSF_PKEY_FORMAT_PKCS8, NULL, 0, &n) == false);
    SSF_ASSERT(SSFPKeyEncodeDER(&key2, SSF_PKEY_FORMAT_PKCS8, NULL, 0, &n) == false);

    /* Constructor refusals: neither a seed nor the set's expanded key size; a damaged key */
    memset(&key, 0xAA, sizeof(key));
    SSF_ASSERT(SSFPKeyFromMLDSA(type, sk, skSize - 1u, &key) == false);
    SSF_ASSERT(_UTAllZero(&key, sizeof(key)));
    SSF_ASSERT(SSFPKeyFromMLDSA(type, sk, SSF_MLDSA_SEED_SIZE + 1u, &key) == false);
    memcpy(bad, sk, skSize);
    bad[SSF_MLDSA_SEED_SIZE + SSF_MLDSA_SEED_SIZE] ^= 0x01u;                    /* tr */
    SSF_ASSERT(SSFPKeyFromMLDSA(type, bad, skSize, &key) == false);
    memcpy(bad, sk, skSize);
    bad[skSize - 1u] ^= 0x01u;                                                  /* t0 */
    SSF_ASSERT(SSFPKeyFromMLDSA(type, bad, skSize, &key) == false);
    SSF_ASSERT(_UTAllZero(&key, sizeof(key)));

    /* The set's OID with one more byte, refused */
    SSF_ASSERT((seedDer[1] == 0x34u) && (seedDer[6] == 0x0Bu) && (seedDer[8] == 0x09u));
    memcpy(bad, seedDer, 18u);
    bad[1] = 0x35u;
    bad[6] = 0x0Cu;
    bad[8] = 0x0Au;
    bad[18] = 0x01u;
    memcpy(&bad[19], &seedDer[18], 36u);
    _UTRefuseDER(bad, 55u);
    memcpy(&bad[18], &seedDer[18], 36u);
    bad[1] = 0x34u;
    bad[6] = 0x0Bu;
    bad[8] = 0x09u;
    SSF_ASSERT(SSFPKeyDecodeDER(bad, 54u, &key));                      /* control */

    /* Seed form refusals */
    memcpy(bad, seedDer, 54u);
    bad[20] = 0x81u;                                                    /* [1] is no seed */
    _UTRefuseDER(bad, 54u);
    bad[20] = 0xA0u;                                                    /* constructed [0] */
    _UTRefuseDER(bad, 54u);
    memcpy(bad, seedDer, 54u);
    bad[1] = 0x33u; bad[19] = 0x21u; bad[21] = 0x1Fu;                   /* a 31-byte seed */
    _UTRefuseDER(bad, 53u);
    memcpy(bad, seedDer, 54u);
    bad[1] = 0x35u; bad[19] = 0x23u; bad[21] = 0x21u; bad[54] = 0u;     /* a 33-byte seed */
    _UTRefuseDER(bad, 55u);
    memcpy(bad, seedDer, 54u);
    bad[1] = 0x35u; bad[19] = 0x23u; bad[54] = 0u;                      /* a byte after it */
    _UTRefuseDER(bad, 55u);
    memcpy(bad, seedDer, 54u);
    bad[17] = 0x14u;                                                    /* no such set */
    _UTRefuseDER(bad, 54u);
    bad[17] = 0x10u;
    _UTRefuseDER(bad, 54u);
    memcpy(bad, seedDer, 54u);
    bad[16] ^= 0x01u;                                                   /* another OID arc */
    _UTRefuseDER(bad, 54u);
    bad[16] ^= 0x01u;
    bad[10] ^= 0x01u;
    _UTRefuseDER(bad, 54u);
    memcpy(bad, seedDer, 7u);                                           /* NULL parameters */
    bad[1] = 0x36u; bad[6] = 0x0Du;
    memcpy(&bad[7], &seedDer[7], 11u);
    bad[18] = 0x05u; bad[19] = 0x00u;
    memcpy(&bad[20], &seedDer[18], 36u);
    _UTRefuseDER(bad, 56u);
    memcpy(bad, seedDer, 54u);                                          /* v2 with another key's */
    bad[1] = 0x38u; bad[4] = 0x01u;
    bad[54] = 0x81u; bad[55] = 0x02u; bad[56] = 0x00u; bad[57] = 0x55u;
    _UTRefuseDER(bad, 58u);
    bad[1] = 0x34u;                                                     /* v2 without one: fine */
    SSF_ASSERT(SSFPKeyDecodeDER(bad, 54u, &key));
    _UTMldsaIsSeed(&key, type, tr);

    /* v2 with the public key (RFC 9881 6): taken in every form if it is the key's own */
    n = _UTMldsaV2(v2, sizeof(v2), seedDer, 54u, 2u, pk, pkSize);
    SSF_ASSERT(SSFPKeyDecodeDER(v2, n, &key));
    _UTMldsaIsSeed(&key, type, tr);
    v2[6] = 0u;                                                         /* v1 has none */
    _UTRefuseDER(v2, n);
    v2[6] = 1u;
    v2[n - 1u] ^= 0x01u;                                                /* another key's */
    _UTRefuseDER(v2, n);
    v2[n - 1u] ^= 0x01u;
    v2[n - pkSize - 1u] = 1u;                                           /* unused bits */
    _UTRefuseDER(v2, n);
    n = _UTMldsaV2(v2, sizeof(v2), seedDer, 54u, 2u, pk, pkSize - 1u);  /* a byte short */
    _UTRefuseDER(v2, n);
    n = _UTMldsaV2(v2, sizeof(v2), seedDer, 54u, 2u, tr, SSF_PKEY_MLDSA_TR_SIZE);
    _UTRefuseDER(v2, n);                                                /* tr is no public key */
    n = _UTMldsaV2(v2, sizeof(v2), bothDer, bothLen, 4u, pk, pkSize);
    SSF_ASSERT(SSFPKeyDecodeDER(v2, n, &key));
    _UTMldsaIsSeed(&key, type, tr);
    n = _UTMldsaV2(v2, sizeof(v2), expDer, expLen, 4u, pk, pkSize);
    SSF_ASSERT(SSFPKeyDecodeDER(v2, n, &key));
    _UTMldsaIsExpanded(&key, type, &v2[expLen - skSize], skSize, tr);
    v2[n - pkSize] ^= 0x80u;
    _UTRefuseDER(v2, n);

    /* Expanded form refusals: a damaged key, a key one byte short */
    memcpy(bad, expDer, expLen);
    bad[expLen - skSize + (2u * SSF_MLDSA_SEED_SIZE)] ^= 0x80u;          /* tr */
    _UTRefuseDER(bad, expLen);
    memcpy(bad, expDer, expLen);
    bad[expLen - 1u] ^= 0x01u;                                          /* t0 */
    _UTRefuseDER(bad, expLen);
    _UTRefuseDER(expDer, expLen - 1u);
    n = _UTPem(pem, sizeof(pem), "PRIVATE KEY", bad, expLen);           /* wipes the buffer */
    memset(&key, 0xAA, sizeof(key));
    memset(buf, 0xAA, sizeof(buf));
    SSF_ASSERT(SSFPKeyDecodePEM(pem, n, buf, sizeof(buf), &key) == false);
    SSF_ASSERT((_UTAllZero(&key, sizeof(key))) && (_UTAllZero(buf, sizeof(buf))));

    /* Both form refusals (RFC 9881 8.2): a seed or an expanded key that is not the other's */
    memcpy(bad, bothDer, bothLen);
    bad[_UT_MLDSA_BOTH_SEED_AT] ^= 0x01u;
    _UTRefuseDER(bad, bothLen);
    memcpy(bad, bothDer, bothLen);
    bad[bothLen - skSize + 1u] ^= 0x01u;                                /* rho */
    _UTRefuseDER(bad, bothLen);
    memcpy(bad, bothDer, bothLen);
    bad[bothLen - skSize + SSF_MLDSA_SEED_SIZE] ^= 0x01u;               /* K: only the seed tells */
    _UTRefuseDER(bad, bothLen);
    /* A third element in the SEQUENCE (a NULL), the three enclosing lengths two longer */
    memcpy(bad, bothDer, bothLen);
    SSF_ASSERT((bad[1] == 0x82u) && (bad[21] == 0x82u) && (bad[25] == 0x82u));
    bad[bothLen] = 0x05u; bad[bothLen + 1u] = 0x00u;
    for (n = 0; n < 3u; n++)
    {
        static const uint8_t at[3] = { 2u, 22u, 26u };
        size_t len = ((((size_t)bad[at[n]]) << 8) | bad[at[n] + 1u]) + 2u;

        bad[at[n]] = (uint8_t)(len >> 8); bad[at[n] + 1u] = (uint8_t)len;
    }
    _UTRefuseDER(bad, bothLen + 2u);
    /* ... and the same NULL after the SEQUENCE, inside the OCTET STRING */
    memcpy(&bad[26], &bothDer[26], 2u);
    _UTRefuseDER(bad, bothLen + 2u);
}
#endif /* _UT_MLDSA_SIGN */

static void _UTMldsa(void)
{
    SSFPKey_t key;

#if _UT_MLDSA_SIGN
#if SSF_MLDSA_CONFIG_ENABLE_44 == 1
    _UTMldsaSet(SSF_PKEY_TYPE_MLDSA44, SSF_MLDSA_PARAM_44, SSF_MLDSA_44_PK_SIZE,
                SSF_MLDSA_44_SK_SIZE, SSF_MLDSA_44_SIG_SIZE, _utPKeyMldsa44Seed,
                _utPKeyMldsa44Expanded, sizeof(_utPKeyMldsa44Expanded), _utPKeyMldsa44Both,
                sizeof(_utPKeyMldsa44Both), _utPKeyMldsa44Tr);
    /* RFC 9881 Appendix C.4: seed and expanded key disagree; wrong tr; wrong t0 */
    _UTRefuseDER(_utPKeyMldsa44Bad1, sizeof(_utPKeyMldsa44Bad1));
    _UTRefuseDER(_utPKeyMldsa44Bad2, sizeof(_utPKeyMldsa44Bad2));
    _UTRefuseDER(_utPKeyMldsa44Bad3, sizeof(_utPKeyMldsa44Bad3));
#endif
#if SSF_MLDSA_CONFIG_ENABLE_65 == 1
    _UTMldsaSet(SSF_PKEY_TYPE_MLDSA65, SSF_MLDSA_PARAM_65, SSF_MLDSA_65_PK_SIZE,
                SSF_MLDSA_65_SK_SIZE, SSF_MLDSA_65_SIG_SIZE, _utPKeyMldsa65Seed,
                _utPKeyMldsa65Expanded, sizeof(_utPKeyMldsa65Expanded), _utPKeyMldsa65Both,
                sizeof(_utPKeyMldsa65Both), _utPKeyMldsa65Tr);
#endif
#if SSF_MLDSA_CONFIG_ENABLE_87 == 1
    _UTMldsaSet(SSF_PKEY_TYPE_MLDSA87, SSF_MLDSA_PARAM_87, SSF_MLDSA_87_PK_SIZE,
                SSF_MLDSA_87_SK_SIZE, SSF_MLDSA_87_SIG_SIZE, _utPKeyMldsa87Seed,
                _utPKeyMldsa87Expanded, sizeof(_utPKeyMldsa87Expanded), _utPKeyMldsa87Both,
                sizeof(_utPKeyMldsa87Both), _utPKeyMldsa87Tr);
#endif
#if (SSF_MLDSA_CONFIG_ENABLE_44 == 1) && (SSF_MLDSA_CONFIG_ENABLE_65 == 1)
    {
        /* A set's expanded key under another set's OID or type is refused */
        static uint8_t bad[sizeof(_utPKeyMldsa44Expanded)];

        memcpy(bad, _utPKeyMldsa44Expanded, sizeof(bad));
        bad[19] = 0x12u;
        _UTRefuseDER(bad, sizeof(bad));
        SSF_ASSERT(SSFPKeyFromMLDSA(SSF_PKEY_TYPE_MLDSA65,
                                    &bad[sizeof(bad) - SSF_MLDSA_44_SK_SIZE],
                                    SSF_MLDSA_44_SK_SIZE, &key) == false);
    }
#endif
#endif /* _UT_MLDSA_SIGN */

    /* A set that is not built, or any set without signing, is refused by every entry */
#if (!_UT_MLDSA_SIGN) || (SSF_MLDSA_CONFIG_ENABLE_44 != 1)
    _UTRefuseDER(_utPKeyMldsa44Seed, sizeof(_utPKeyMldsa44Seed));
    memset(&key, 0xAA, sizeof(key));
    SSF_ASSERT(SSFPKeyFromMLDSA(SSF_PKEY_TYPE_MLDSA44, &_utPKeyMldsa44Seed[_UT_MLDSA_SEED_AT],
                                SSF_MLDSA_SEED_SIZE, &key) == false);
    SSF_ASSERT(_UTAllZero(&key, sizeof(key)));
#endif
#if (!_UT_MLDSA_SIGN) || (SSF_MLDSA_CONFIG_ENABLE_65 != 1)
    _UTRefuseDER(_utPKeyMldsa65Seed, sizeof(_utPKeyMldsa65Seed));
    SSF_ASSERT(SSFPKeyFromMLDSA(SSF_PKEY_TYPE_MLDSA65, &_utPKeyMldsa65Seed[_UT_MLDSA_SEED_AT],
                                SSF_MLDSA_SEED_SIZE, &key) == false);
#endif
#if (!_UT_MLDSA_SIGN) || (SSF_MLDSA_CONFIG_ENABLE_87 != 1)
    _UTRefuseDER(_utPKeyMldsa87Seed, sizeof(_utPKeyMldsa87Seed));
    SSF_ASSERT(SSFPKeyFromMLDSA(SSF_PKEY_TYPE_MLDSA87, &_utPKeyMldsa87Seed[_UT_MLDSA_SEED_AT],
                                SSF_MLDSA_SEED_SIZE, &key) == false);
#endif
    (void)key;
}

/* Runs the private key decoder unit tests. */
void SSFPKeyUnitTest(void)
{
    static uint8_t buf[2048];
    static char pem[4096];
    static _UTDer_t d;
    static _UTDer_t inner;
    SSFPKey_t key;
    size_t n;

    /* ======== RFC 8410: the 10.3 keys decode, the Appendix A keys are refused ======== */
    {
        static const uint8_t priv[] =
        {
            0xD4u, 0xEEu, 0x72u, 0xDBu, 0xF9u, 0x13u, 0x58u, 0x4Au, 0xD5u, 0xB6u, 0xD8u, 0xF1u,
            0xF7u, 0x69u, 0xF8u, 0xADu, 0x3Au, 0xFEu, 0x7Cu, 0x28u, 0xCBu, 0xF1u, 0xD4u, 0xFBu,
            0xE0u, 0x97u, 0xA8u, 0x8Fu, 0x44u, 0x75u, 0x58u, 0x42u
        };
        static const uint8_t pub[] =
        {
            0x19u, 0xBFu, 0x44u, 0x09u, 0x69u, 0x84u, 0xCDu, 0xFEu, 0x85u, 0x41u, 0xBAu, 0xC1u,
            0x67u, 0xDCu, 0x3Bu, 0x96u, 0xC8u, 0x50u, 0x86u, 0xAAu, 0x30u, 0xB6u, 0xB6u, 0xCBu,
            0x0Cu, 0x5Cu, 0x38u, 0xADu, 0x70u, 0x31u, 0x66u, 0xE1u
        };
        const char *good[] = { _rfc8410Key, _rfc8410KeyPub };
        const char *bad[] = { _rfc8410BadBer, _rfc8410BadX25519, _rfc8410BadFirst,
                              _rfc8410BadLast };
        uint32_t i;

        for (i = 0; i < (sizeof(good) / sizeof(good[0])); i++)
        {
            SSF_ASSERT(_UT_PEM(good[i]) && (key.type == SSF_PKEY_TYPE_ED25519));
            SSF_ASSERT((key.privLen == 32u) && (memcmp(key.priv, priv, 32u) == 0));
            SSF_ASSERT((key.pubLen == 32u) && (memcmp(key.pub, pub, 32u) == 0));
        }
        for (i = 0; i < (sizeof(bad) / sizeof(bad[0])); i++)
        { _UTRefusePEM(bad[i], strlen(bad[i])); }
    }

    /* ======== Good keys, PEM (every format OpenSSL writes) ======== */
    _UT_RSA_GOOD(_UT_PEM(_pkRSAPKCS1Pem));
    _UT_RSA_GOOD(_UT_PEM(_pkRSAPKCS8Pem));
    SSF_ASSERT((!_UT_RSA) ||
               ((key.rsaDer >= buf) && (key.rsaDer < (buf + sizeof(buf))))); /* points into buf */

    _UT_EC_GOOD(_UT_P256, _UT_PEM(_pkP256SEC1Pem), _UT_K256);
    _UT_EC_GOOD(_UT_P256, _UT_PEM(_pkP256SEC1NoPubPem), _UT_K256); /* pub derived */
    _UT_EC_GOOD(_UT_P256, _UT_PEM(_pkP256ParamsSEC1Pem), _UT_K256); /* EC PARAMETERS skipped */
    _UT_EC_GOOD(_UT_P256, _UT_PEM(_pkP256PKCS8Pem), _UT_K256);
    _UT_EC_GOOD(_UT_P384, _UT_PEM(_pkP384SEC1Pem), _UT_K384);
    _UT_EC_GOOD(_UT_P384, _UT_PEM(_pkP384PKCS8Pem), _UT_K384);
    SSF_ASSERT(SSFPKeyDecodePEM(_pkEd25519PKCS8Pem, strlen(_pkEd25519PKCS8Pem), buf, sizeof(buf),
                                &key));
    _UTCheckEd25519(&key);

    /* ======== Good keys, DER ======== */
    _UT_RSA_GOOD(_UT_DER(_pkRSAPKCS1Der));
    SSF_ASSERT((!_UT_RSA) || (key.rsaDer == _pkRSAPKCS1Der));             /* zero copy */
    _UT_EC_GOOD(_UT_P256, _UT_DER(_pkP256SEC1Der), _UT_K256);
    _UT_EC_GOOD(_UT_P256, _UT_DER(_pkP256PKCS8Der), _UT_K256);
    _UT_EC_GOOD(_UT_P384, _UT_DER(_pkP384SEC1Der), _UT_K384);
    SSF_ASSERT(SSFPKeyDecodeDER(_pkEd25519PKCS8Der, sizeof(_pkEd25519PKCS8Der), &key));
    _UTCheckEd25519(&key);

    /* ======== SSFPKeyWipe ======== */
    SSFPKeyWipe(&key);
    SSF_ASSERT((_UTAllZero(&key, sizeof(key))) && (key.type == SSF_PKEY_TYPE_NONE));
    SSF_ASSERT(((int)SSF_PKEY_TYPE_NONE) == 0);

    /* ======== Ed25519 v2 (OneAsymmetricKey with public key) ======== */
    _UTEd25519(&d, 1u, 32u, _pkEd25519Pub, 0u);
    SSF_ASSERT(SSFPKeyDecodeDER(d.b, d.len, &key));
    _UTCheckEd25519(&key);
    {
        uint8_t bad[32];
        memcpy(bad, _pkEd25519Pub, 32u);
        bad[31] ^= 0x01u;
        _UTEd25519(&d, 1u, 32u, bad, 0u);                      /* public key does not match */
        _UTRefuseDER(d.b, d.len);
    }
    _UTEd25519(&d, 0u, 32u, _pkEd25519Pub, 0u);                /* v1 must not carry one */
    _UTRefuseDER(d.b, d.len);
    _UTEd25519(&d, 2u, 32u, NULL, 0u);                         /* unknown version */
    _UTRefuseDER(d.b, d.len);
    _UTEd25519(&d, 0u, 31u, NULL, 0u);                         /* seed length */
    _UTRefuseDER(d.b, d.len);
    _UTEd25519(&d, 0u, 33u, NULL, 0u);
    _UTRefuseDER(d.b, d.len);
    _UTEd25519(&d, 0u, 32u, NULL, 0x05u);                      /* parameters must be absent */
    _UTRefuseDER(d.b, d.len);
    _UTEd25519(&d, 0u, 32u, NULL, 0u);                         /* control: built form decodes */
    SSF_ASSERT(SSFPKeyDecodeDER(d.b, d.len, &key));
    _UTCheckEd25519(&key);

    /* ======== PKCS#8 attributes [0] are skipped ======== */
    {
        static const uint8_t attrs[] = { 0xA0, 0x00 };
        memset(&inner, 0, sizeof(inner));
        _UTTLV(&inner, 0x04u, _pkEd25519Seed, 32u);
        _UTPKCS8(&d, 0u, _utOidEd25519, sizeof(_utOidEd25519), 0u, NULL, 0, inner.b, inner.len,
                 attrs, sizeof(attrs));
        SSF_ASSERT(SSFPKeyDecodeDER(d.b, d.len, &key));
        _UTCheckEd25519(&key);
    }

    /* ======== Unknown algorithm (X25519 is a key-agreement key) ======== */
    memset(&inner, 0, sizeof(inner));
    _UTTLV(&inner, 0x04u, _pkEd25519Seed, 32u);
    _UTPKCS8(&d, 0u, _utOidX25519, sizeof(_utOidX25519), 0u, NULL, 0, inner.b, inner.len, NULL, 0);
    _UTRefuseDER(d.b, d.len);

    /* ======== PKCS#8 structure, each refused with an otherwise good key ======== */
    {
        _UTDer_t extra;
        static const uint8_t nullTLV[] = { 0x05u, 0x00u };

        /* Control: an Ed25519 v1 key and a v2 key with its public key */
        _UTPKCS8(&d, 0u, _utOidEd25519, sizeof(_utOidEd25519), 0u, NULL, 0, inner.b, inner.len,
                 NULL, 0);
        SSF_ASSERT(SSFPKeyDecodeDER(d.b, d.len, &key));
        memset(&extra, 0, sizeof(extra));
        _UTByte(&extra, 0x81u); _UTByte(&extra, 33u); _UTByte(&extra, 0x00u);
        _UTPut(&extra, _pkEd25519Pub, 32u);
        _UTPKCS8(&d, 1u, _utOidEd25519, sizeof(_utOidEd25519), 0u, NULL, 0, inner.b, inner.len,
                 extra.b, extra.len);
        SSF_ASSERT(SSFPKeyDecodeDER(d.b, d.len, &key));
        _UTCheckEd25519(&key);
        /* A public key [1] whose unused-bits count is not 0 */
        extra.b[2] = 0x01u;
        _UTPKCS8(&d, 1u, _utOidEd25519, sizeof(_utOidEd25519), 0u, NULL, 0, inner.b, inner.len,
                 extra.b, extra.len);
        _UTRefuseDER(d.b, d.len);
        /* An element after the last field */
        _UTPKCS8(&d, 0u, _utOidEd25519, sizeof(_utOidEd25519), 0u, NULL, 0, inner.b, inner.len,
                 nullTLV, sizeof(nullTLV));
        _UTRefuseDER(d.b, d.len);
        /* An element after the Ed25519 seed */
        memset(&extra, 0, sizeof(extra));
        _UTPut(&extra, inner.b, inner.len);
        _UTPut(&extra, nullTLV, sizeof(nullTLV));
        _UTPKCS8(&d, 0u, _utOidEd25519, sizeof(_utOidEd25519), 0u, NULL, 0, extra.b, extra.len,
                 NULL, 0);
        _UTRefuseDER(d.b, d.len);
#if SSF_EC_CONFIG_ENABLE_P256 == 1
        /* A SEC 1 key that names its own curve, under an EC wrapper with no curve or under */
        /* an unknown algorithm                                                            */
        _UTSEC1(&extra, 1u, _pkP256Priv, 32u, _utOidP256, sizeof(_utOidP256), NULL, 0);
        _UTPKCS8(&d, 0u, _utOidEC, sizeof(_utOidEC), 0x06u, _utOidP256, sizeof(_utOidP256),
                 extra.b, extra.len, NULL, 0);
        SSF_ASSERT(SSFPKeyDecodeDER(d.b, d.len, &key));                   /* control */
        _UTPKCS8(&d, 0u, _utOidEC, sizeof(_utOidEC), 0u, NULL, 0, extra.b, extra.len, NULL, 0);
        _UTRefuseDER(d.b, d.len);
        _UTPKCS8(&d, 0u, _utOidX25519, sizeof(_utOidX25519), 0u, NULL, 0, extra.b, extra.len,
                 NULL, 0);
        _UTRefuseDER(d.b, d.len);
#endif
    }

#if SSF_EC_CONFIG_ENABLE_P256 == 1 /* The built forms below use P-256 key material */
    /* ======== SEC 1 built forms ======== */
    _UTSEC1(&d, 1u, _pkP256Priv, 32u, _utOidP256, sizeof(_utOidP256), NULL, 0);
    SSF_ASSERT(SSFPKeyDecodeDER(d.b, d.len, &key));                       /* control */
    _UTCheckEC(&key, SSF_PKEY_TYPE_P256, _pkP256Priv, 32u, _pkP256Pub, 65u);
    _UTSEC1(&d, 0u, _pkP256Priv, 32u, _utOidP256, sizeof(_utOidP256), NULL, 0);
    _UTRefuseDER(d.b, d.len);                                              /* version 0 */
    _UTSEC1(&d, 2u, _pkP256Priv, 32u, _utOidP256, sizeof(_utOidP256), NULL, 0);
    _UTRefuseDER(d.b, d.len);                                              /* version 2 */
    _UTSEC1(&d, 1u, _pkP256Priv, 32u, NULL, 0, _pkP256Pub, 65u);
    _UTRefuseDER(d.b, d.len);                          /* standalone SEC 1 needs the curve */
    _UTSEC1(&d, 1u, _pkP384Priv, 48u, NULL, 0, _pkP384Pub, 97u);
    _UTRefuseDER(d.b, d.len);                          /* ... whatever the scalar's size */

    /* An RSA key with an empty body, PKCS#1 (PEM) and PKCS#8 (DER and PEM) */
    _UTRefusePEM("-----BEGIN RSA PRIVATE KEY-----\n-----END RSA PRIVATE KEY-----\n",
                 strlen("-----BEGIN RSA PRIVATE KEY-----\n-----END RSA PRIVATE KEY-----\n"));
    _UTPKCS8(&d, 0u, _utOidRSA, sizeof(_utOidRSA), 0x05u, NULL, 0, buf, 0, NULL, 0);
    _UTRefuseDER(d.b, d.len);
    SSF_ASSERT(SSFPEMEncode("PRIVATE KEY", d.b, d.len, pem, sizeof(pem), &n));
    _UTRefusePEM(pem, n);
    {
        static const uint8_t unk[] = { 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x08 };
        _UTSEC1(&d, 1u, _pkP256Priv, 32u, unk, sizeof(unk), NULL, 0);
        _UTRefuseDER(d.b, d.len);                      /* unknown curve */
    }
    {
        /* Explicit curve parameters ([0] holding a SEQUENCE) are refused */
        static const uint8_t explicitParams[] = {
            0x30, 0x31, 0x02, 0x01, 0x01, 0x04, 0x20,
            0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01,
            0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01,
            0x01, 0x01, 0x01, 0x01,
            0xA0, 0x0A, 0x30, 0x08, 0x02, 0x01, 0x01, 0x30, 0x03, 0x06, 0x01, 0x00 };
        _UTRefuseDER(explicitParams, sizeof(explicitParams));
    }
    {
        uint8_t s[33];
        memset(s, 0, sizeof(s));
        _UTSEC1(&d, 1u, s, 32u, _utOidP256, sizeof(_utOidP256), NULL, 0);
        _UTRefuseDER(d.b, d.len);                      /* scalar 0 */
        _UTSEC1(&d, 1u, _utP256N, 32u, _utOidP256, sizeof(_utOidP256), NULL, 0);
        _UTRefuseDER(d.b, d.len);                      /* scalar n */
        memcpy(s, _utP256N, 32u);
        s[31]--;
        _UTSEC1(&d, 1u, s, 32u, _utOidP256, sizeof(_utOidP256), NULL, 0);
        SSF_ASSERT(SSFPKeyDecodeDER(d.b, d.len, &key));  /* n - 1 is the largest valid scalar */
        SSF_ASSERT((key.privLen == 32u) && (memcmp(key.priv, s, 32u) == 0) && (key.pubLen == 65u));
        /* KEY-05: a scalar shorter than the curve is refused (RFC 5915 section 3 fixes its */
        /* length), including one with its leading zero byte dropped                        */
        memset(s, 0, sizeof(s));
        memcpy(&s[1], &_pkP256Priv[1], 31u);
        s[0] = 0;
        _UTSEC1(&d, 1u, &s[1], 31u, _utOidP256, sizeof(_utOidP256), NULL, 0);
        _UTRefuseDER(d.b, d.len);
        /* ... and a full P-256 scalar labelled P-384 (with no public key to say otherwise) */
        _UTSEC1(&d, 1u, _pkP256Priv, 32u, _utOidP384, sizeof(_utOidP384), NULL, 0);
        _UTRefuseDER(d.b, d.len);
        /* Longer than the curve is refused, even with a leading zero */
        s[0] = 0;
        memcpy(&s[1], _pkP256Priv, 32u);
        _UTSEC1(&d, 1u, s, 33u, _utOidP256, sizeof(_utOidP256), NULL, 0);
        _UTRefuseDER(d.b, d.len);
    }
    {
        /* Public key must match the private key, uncompressed */
        uint8_t pub[65];
        memcpy(pub, _pkP256Pub, 65u);
        pub[64] ^= 0x01u;
        _UTSEC1(&d, 1u, _pkP256Priv, 32u, _utOidP256, sizeof(_utOidP256), pub, 65u);
        _UTRefuseDER(d.b, d.len);
        _UTSEC1(&d, 1u, _pkP256Priv, 32u, _utOidP256, sizeof(_utOidP256), _pkP384Pub, 97u);
        _UTRefuseDER(d.b, d.len);
        pub[0] = (uint8_t)(0x02u | (_pkP256Pub[64] & 1u));            /* compressed form */
        memcpy(&pub[1], &_pkP256Pub[1], 32u);
        _UTSEC1(&d, 1u, _pkP256Priv, 32u, _utOidP256, sizeof(_utOidP256), pub, 33u);
        _UTRefuseDER(d.b, d.len);
        _UTSEC1(&d, 1u, _pkP256Priv, 32u, _utOidP256, sizeof(_utOidP256), _pkP256Pub, 65u);
        SSF_ASSERT(SSFPKeyDecodeDER(d.b, d.len, &key));                 /* control */
    }
    {
        /* The parameters [0] and publicKey [1] wrappers, built by hand: a malformed one is */
        /* refused even when the curve and public key it holds are right                   */
        _UTDer_t tail;
        _UTDer_t curve;
        _UTDer_t bits;

        memset(&curve, 0, sizeof(curve));
        _UTTLV(&curve, 0x06u, _utOidP256, sizeof(_utOidP256));     /* OID, 10 bytes */
        memset(&bits, 0, sizeof(bits));
        _UTByte(&bits, 0x03u);                                     /* BIT STRING, 68 bytes */
        _UTByte(&bits, 66u);
        _UTByte(&bits, 0x00u);
        _UTPut(&bits, _pkP256Pub, 65u);

        /* Control: [0] { OID } [1] { BIT STRING } */
        memset(&tail, 0, sizeof(tail));
        _UTWrap(&tail, 0xA0u, &curve);
        _UTWrap(&tail, 0xA1u, &bits);
        _UTSEC1Tail(&d, _pkP256Priv, &tail);
        SSF_ASSERT(SSFPKeyDecodeDER(d.b, d.len, &key));
        _UTCheckEC(&key, SSF_PKEY_TYPE_P256, _pkP256Priv, 32u, _pkP256Pub, 65u);

        /* An element after the OID in [0] */
        memset(&tail, 0, sizeof(tail));
        _UTByte(&tail, 0xA0u); _UTByte(&tail, 12u); _UTPut(&tail, curve.b, curve.len);
        _UTByte(&tail, 0x05u); _UTByte(&tail, 0x00u);
        _UTSEC1Tail(&d, _pkP256Priv, &tail);
        _UTRefuseDER(d.b, d.len);
        /* A [0] length past the end of the key */
        memset(&tail, 0, sizeof(tail));
        _UTByte(&tail, 0xA0u); _UTByte(&tail, 0x7Fu); _UTPut(&tail, curve.b, curve.len);
        _UTSEC1Tail(&d, _pkP256Priv, &tail);
        _UTRefuseDER(d.b, d.len);
        /* A [1] length past the end of the key */
        memset(&tail, 0, sizeof(tail));
        _UTWrap(&tail, 0xA0u, &curve);
        _UTByte(&tail, 0xA1u); _UTByte(&tail, 0x7Fu); _UTPut(&tail, bits.b, bits.len);
        _UTSEC1Tail(&d, _pkP256Priv, &tail);
        _UTRefuseDER(d.b, d.len);
        /* An element after the BIT STRING in [1] */
        memset(&tail, 0, sizeof(tail));
        _UTWrap(&tail, 0xA0u, &curve);
        _UTByte(&tail, 0xA1u); _UTByte(&tail, 70u); _UTPut(&tail, bits.b, bits.len);
        _UTByte(&tail, 0x05u); _UTByte(&tail, 0x00u);
        _UTSEC1Tail(&d, _pkP256Priv, &tail);
        _UTRefuseDER(d.b, d.len);
        /* An element after [1] */
        memset(&tail, 0, sizeof(tail));
        _UTWrap(&tail, 0xA0u, &curve);
        _UTWrap(&tail, 0xA1u, &bits);
        _UTByte(&tail, 0x05u); _UTByte(&tail, 0x00u);
        _UTSEC1Tail(&d, _pkP256Priv, &tail);
        _UTRefuseDER(d.b, d.len);
        /* A BIT STRING with unused bits, for a key whose point ends in a 0 bit (DER refuses */
        /* a set padding bit before ssfpkey sees the count)                                 */
        {
            uint8_t priv[32];
            SSFPKey_t k;

            memcpy(priv, _pkP256Priv, sizeof(priv));
            do
            {
                priv[31]++;
                SSF_ASSERT(SSFPKeyFromECPriv(SSF_PKEY_TYPE_P256, priv, sizeof(priv), &k));
            } while ((k.pub[64] & 1u) != 0u);
            memcpy(&bits.b[3], k.pub, 65u);
            memset(&tail, 0, sizeof(tail));
            _UTWrap(&tail, 0xA0u, &curve);
            _UTWrap(&tail, 0xA1u, &bits);
            _UTSEC1Tail(&d, priv, &tail);
            SSF_ASSERT(SSFPKeyDecodeDER(d.b, d.len, &key));               /* control */
            bits.b[2] = 0x01u;
            memset(&tail, 0, sizeof(tail));
            _UTWrap(&tail, 0xA0u, &curve);
            _UTWrap(&tail, 0xA1u, &bits);
            _UTSEC1Tail(&d, priv, &tail);
            _UTRefuseDER(d.b, d.len);
            SSFPKeyWipe(&k);
        }
        /* A public key that is a prefix of the derived one */
        _UTSEC1(&d, 1u, _pkP256Priv, 32u, _utOidP256, sizeof(_utOidP256), _pkP256Pub, 64u);
        _UTRefuseDER(d.b, d.len);
    }

    /* ======== PKCS#8 EC wrapper ======== */
    {
        _UTDer_t sec1;
        _UTSEC1(&sec1, 1u, _pkP256Priv, 32u, NULL, 0, NULL, 0);
        _UTPKCS8(&d, 0u, _utOidEC, sizeof(_utOidEC), 0x06u, _utOidP256, sizeof(_utOidP256),
                 sec1.b, sec1.len, NULL, 0);
        SSF_ASSERT(SSFPKeyDecodeDER(d.b, d.len, &key));                 /* curve from wrapper */
        _UTCheckEC(&key, SSF_PKEY_TYPE_P256, _pkP256Priv, 32u, _pkP256Pub, 65u);
        _UTPKCS8(&d, 0u, _utOidEC, sizeof(_utOidEC), 0u, NULL, 0, sec1.b, sec1.len, NULL, 0);
        _UTRefuseDER(d.b, d.len);                                       /* no curve at all */
        _UTPKCS8(&d, 0u, _utOidEC, sizeof(_utOidEC), 0x05u, NULL, 0, sec1.b, sec1.len, NULL, 0);
        _UTRefuseDER(d.b, d.len);                                       /* NULL params */
        _UTSEC1(&sec1, 1u, _pkP256Priv, 32u, _utOidP256, sizeof(_utOidP256), NULL, 0);
        _UTPKCS8(&d, 0u, _utOidEC, sizeof(_utOidEC), 0x06u, _utOidP256, sizeof(_utOidP256),
                 sec1.b, sec1.len, NULL, 0);
        SSF_ASSERT(SSFPKeyDecodeDER(d.b, d.len, &key));                 /* both agree */
        _UTPKCS8(&d, 0u, _utOidEC, sizeof(_utOidEC), 0x06u, _utOidP384, sizeof(_utOidP384),
                 sec1.b, sec1.len, NULL, 0);
        _UTRefuseDER(d.b, d.len);                                       /* they disagree */
        _UTPKCS8(&d, 0u, _utOidEC, sizeof(_utOidEC), 0x06u, _utOidP256, sizeof(_utOidP256),
                 sec1.b, (sec1.len - 1u), NULL, 0);
        _UTRefuseDER(d.b, d.len);                                       /* inner truncated */
    }

#endif /* SSF_EC_CONFIG_ENABLE_P256 */

    /* ======== PKCS#8 RSA wrapper ======== */
    _UTPKCS8(&d, 0u, _utOidRSA, sizeof(_utOidRSA), 0x05u, NULL, 0, _pkRSAPKCS1Der,
             sizeof(_pkRSAPKCS1Der), NULL, 0);
    _UT_RSA_GOOD(SSFPKeyDecodeDER(d.b, d.len, &key));                   /* control */
    _UTPKCS8(&d, 0u, _utOidRSA, sizeof(_utOidRSA), 0u, NULL, 0, _pkRSAPKCS1Der,
             sizeof(_pkRSAPKCS1Der), NULL, 0);
    _UTRefuseDER(d.b, d.len);                                           /* params must be NULL */
    {
        /* v2 RSA key carrying a public key: refused (it cannot be checked) */
        static const uint8_t rsaPub[] = { 0x81, 0x03, 0x00, 0x01, 0x02 };
        _UTPKCS8(&d, 1u, _utOidRSA, sizeof(_utOidRSA), 0x05u, NULL, 0, _pkRSAPKCS1Der,
                 sizeof(_pkRSAPKCS1Der), rsaPub, sizeof(rsaPub));
        _UTRefuseDER(d.b, d.len);
        _UTPKCS8(&d, 1u, _utOidRSA, sizeof(_utOidRSA), 0x05u, NULL, 0, _pkRSAPKCS1Der,
                 sizeof(_pkRSAPKCS1Der), NULL, 0);
        SSF_ASSERT((SSFPKeyDecodeDER(d.b, d.len, &key)) == _UT_RSA);   /* v2 without it is fine */
    }
    _UTPKCS8(&d, 0u, _utOidRSA, sizeof(_utOidRSA), 0x05u, NULL, 0, _pkP256SEC1Der,
             sizeof(_pkP256SEC1Der), NULL, 0);
    _UTRefuseDER(d.b, d.len);                                           /* EC key under RSA OID */
    _UTPKCS8(&d, 0u, _utOidEC, sizeof(_utOidEC), 0x06u, _utOidP256, sizeof(_utOidP256),
             _pkRSAPKCS1Der, sizeof(_pkRSAPKCS1Der), NULL, 0);
    _UTRefuseDER(d.b, d.len);                                           /* RSA key under EC OID */

    /* ======== PKCS#1 damage ======== */
    memcpy(d.b, _pkRSAPKCS1Der, sizeof(_pkRSAPKCS1Der));
    d.b[40] ^= 0x01u;                                                   /* inside the modulus */
    _UTRefuseDER(d.b, sizeof(_pkRSAPKCS1Der));

    /* ======== Framing: truncated, trailing bytes, garbage ======== */
    _UTRefuseDER(_pkP256SEC1Der, (sizeof(_pkP256SEC1Der) - 1u));
    _UTRefuseDER(_pkP256PKCS8Der, (sizeof(_pkP256PKCS8Der) - 1u));
    _UTRefuseDER(_pkRSAPKCS1Der, (sizeof(_pkRSAPKCS1Der) - 1u));
    memcpy(d.b, _pkP256SEC1Der, sizeof(_pkP256SEC1Der));
    d.b[sizeof(_pkP256SEC1Der)] = 0x00u;
    _UTRefuseDER(d.b, (sizeof(_pkP256SEC1Der) + 1u));
    memcpy(d.b, _pkEd25519PKCS8Der, sizeof(_pkEd25519PKCS8Der));
    d.b[sizeof(_pkEd25519PKCS8Der)] = 0x00u;
    _UTRefuseDER(d.b, (sizeof(_pkEd25519PKCS8Der) + 1u));
    {
        static const uint8_t junk1[] = { 0x30, 0x00 };
        static const uint8_t junk2[] = { 0x30, 0x03, 0x02, 0x01, 0x00 };
        static const uint8_t junk3[] = { 0x04, 0x02, 0x00, 0x00 };
        _UTRefuseDER(junk1, sizeof(junk1));
        _UTRefuseDER(junk2, sizeof(junk2));
        _UTRefuseDER(junk3, sizeof(junk3));
    }

    /* ======== PEM refusals (key and the whole DER buffer wiped) ======== */
    _UTRefusePEM(_pkP256EncPem, strlen(_pkP256EncPem));                 /* encrypted PKCS#8 */
    n = (size_t)snprintf(pem, sizeof(pem), "%s%s", _pkP256SEC1Pem, _pkP256PKCS8Pem);
    _UTRefusePEM(pem, n);                                               /* two key blocks */
    n = (size_t)snprintf(pem, sizeof(pem), "\xEF\xBB\xBF%s%s", _pkP256SEC1Pem, _pkP256PKCS8Pem);
    _UTRefusePEM(pem, n);                                               /* and a byte order mark */
    n = (size_t)snprintf(pem, sizeof(pem), "\xEF\xBB\xBF%s", _pkP256SEC1Pem);
    SSF_ASSERT((SSFPKeyDecodePEM(pem, n, buf, sizeof(buf), &key)) == _UT_P256); /* one key */
    n = (size_t)snprintf(pem, sizeof(pem), "%s%s", _pkP256PKCS8Pem, _pkP256EncPem);
    _UTRefusePEM(pem, n);                                               /* key + encrypted key */
    n = (size_t)snprintf(pem, sizeof(pem), "-----BEGIN EC PARAMETERS-----\nBggqhkjOPQMBBw==\n"
                         "-----END EC PARAMETERS-----\n");
    _UTRefusePEM(pem, n);                                               /* no key block */
    _UTRefusePEM("", 0);
    n = (size_t)snprintf(pem, sizeof(pem), "%s-----BEGIN X-----\nA*==\n-----END X-----\n",
                         _pkP256SEC1Pem);
    _UTRefusePEM(pem, n);                                               /* later block malformed */
    n = _UTPem(pem, sizeof(pem), "EC PRIVATE KEY", _pkP256PKCS8Der, sizeof(_pkP256PKCS8Der));
    _UTRefusePEM(pem, n);                                               /* label says SEC 1 */
    n = _UTPem(pem, sizeof(pem), "PRIVATE KEY", _pkP256SEC1Der, sizeof(_pkP256SEC1Der));
    _UTRefusePEM(pem, n);                                               /* label says PKCS#8 */
    n = _UTPem(pem, sizeof(pem), "RSA PRIVATE KEY", _pkP256SEC1Der, sizeof(_pkP256SEC1Der));
    _UTRefusePEM(pem, n);                                               /* label says PKCS#1 */
    n = _UTPem(pem, sizeof(pem), "PRIVATE KEY", _pkP256PKCS8Der, sizeof(_pkP256PKCS8Der));
    SSF_ASSERT((SSFPKeyDecodePEM(pem, n, buf, sizeof(buf), &key)) == _UT_P256); /* control */
    {
        /* DER buffer too small: refused, buffer wiped */
        uint8_t tiny[64];
        memset(tiny, 0xAA, sizeof(tiny));
        memset(&key, 0xAA, sizeof(key));
        SSF_ASSERT(SSFPKeyDecodePEM(_pkP256PKCS8Pem, strlen(_pkP256PKCS8Pem), tiny, sizeof(tiny),
                                    &key) == false);
        SSF_ASSERT((_UTAllZero(tiny, sizeof(tiny))) && (_UTAllZero(&key, sizeof(key))));
    }
    {
        /* A key block's DER that fails validation also wipes the buffer */
        uint8_t bad[sizeof(_pkP256SEC1Der)];
        memcpy(bad, _pkP256SEC1Der, sizeof(bad));
        bad[4] = 0x02u;                                                 /* SEC 1 version 2 */
        n = _UTPem(pem, sizeof(pem), "EC PRIVATE KEY", bad, sizeof(bad));
        _UTRefusePEM(pem, n);
    }

    /* ======== SSFPKeyFromECPriv ======== */
    _UTFromECPriv();

    /* ======== AWSPROV-G06: encoders ======== */
    _UTEncode();

    /* ======== ML-DSA keys (RFC 9881) ======== */
    _UTMldsa();
}
#endif /* SSF_CONFIG_PKEY_UNIT_TEST */
