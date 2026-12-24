/* --------------------------------------------------------------------------------------------- */
/* Small System Framework                                                                        */
/*                                                                                               */
/* ssfpkey.c                                                                                     */
/* Provides private key decoding: PKCS#8, SEC 1 and PKCS#1, in DER or PEM.                       */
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
#include "ssfpkey.h"
#include "ssfpem.h"
#include "ssfasn1.h"
#include "ssfstr.h"
#include "ssfcrypt.h"
#include "ssfecdsa.h"
#include "ssfed25519.h"
#include "ssfrsa.h"
#include "ssfmldsa.h"
#include "ssfsha3.h"

/* --------------------------------------------------------------------------------------------- */
/* Local defines                                                                                 */
/* --------------------------------------------------------------------------------------------- */
#define SSF_PKEY_TAG_ATTRS   ((uint16_t)0xA0u) /* PKCS#8 attributes [0] IMPLICIT SET */
#define SSF_PKEY_TAG_PKCS8PUB ((uint16_t)0x81u) /* OneAsymmetricKey publicKey [1] IMPLICIT BITS */
#define SSF_PKEY_TAG_EC_CURVE ((uint16_t)0xA0u) /* ECPrivateKey parameters [0] EXPLICIT */
#define SSF_PKEY_TAG_EC_PUB   ((uint16_t)0xA1u) /* ECPrivateKey publicKey [1] EXPLICIT */

#define SSF_PKEY_TAG_MLDSA_SEED ((uint16_t)0x80u) /* ML-DSA-PrivateKey seed [0] IMPLICIT OCTETS */
#define SSF_PKEY_MLDSA_TR_AT (64u) /* tr in an expanded key: rho || K || tr || ... (FIPS 204) */

/* ML-DSA private keys need the signing half of ssfmldsa */
#define _SSF_PKEY_MLDSA (SSF_MLDSA_ENABLE && (SSF_MLDSA_CONFIG_ENABLE_SIGN == 1))

/* OID value bytes */
static const uint8_t _SSFPKeyOidRSA[] = { 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x01 };
static const uint8_t _SSFPKeyOidEC[] = { 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01 };
static const uint8_t _SSFPKeyOidEd25519[] = { 0x2B, 0x65, 0x70 };
#if _SSF_PKEY_MLDSA
/* id-ml-dsa-44 / 65 / 87 are this stem then 0x11 / 0x12 / 0x13 (RFC 9881 2) */
static const uint8_t _SSFPKeyOidMLDSAStem[] = { 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03 };
#endif
#if SSF_EC_CONFIG_ENABLE_P256 == 1
static const uint8_t _SSFPKeyOidP256[] = { 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07 };
#endif
#if SSF_EC_CONFIG_ENABLE_P384 == 1
static const uint8_t _SSFPKeyOidP384[] = { 0x2B, 0x81, 0x04, 0x00, 0x22 };
#endif

/* --------------------------------------------------------------------------------------------- */
/* Returns true if the OID value oid[0..oidLen) equals ref.                                      */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFPKeyOidIs(const uint8_t *oid, uint32_t oidLen, const uint8_t *ref, size_t refLen)
{
    SSF_REQUIRE(oid != NULL);
    SSF_REQUIRE(ref != NULL);

    return ((oidLen == refLen) && (memcmp(oid, ref, refLen) == 0));
}

/* --------------------------------------------------------------------------------------------- */
/* Maps a named-curve OID to a key type; SSF_PKEY_TYPE_NONE if not an enabled curve.             */
/* --------------------------------------------------------------------------------------------- */
static SSFPKeyType_t _SSFPKeyCurveType(const uint8_t *oid, uint32_t oidLen)
{
    SSF_REQUIRE(oid != NULL);

#if SSF_EC_CONFIG_ENABLE_P256 == 1
    if (_SSFPKeyOidIs(oid, oidLen, _SSFPKeyOidP256, sizeof(_SSFPKeyOidP256)))
    {
        return SSF_PKEY_TYPE_P256;
    }
#endif
#if SSF_EC_CONFIG_ENABLE_P384 == 1
    if (_SSFPKeyOidIs(oid, oidLen, _SSFPKeyOidP384, sizeof(_SSFPKeyOidP384)))
    {
        return SSF_PKEY_TYPE_P384;
    }
#endif
    (void)oid;
    (void)oidLen;
    return SSF_PKEY_TYPE_NONE;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if pubOpt is NULL or equals key's derived public key, else false.                */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFPKeyPubMatches(const uint8_t *pubOpt, uint32_t pubLen, const SSFPKey_t *key)
{
    SSF_REQUIRE((pubOpt != NULL) || (pubLen == 0u));
    SSF_REQUIRE(key != NULL);

    /* Is there no public key in the file? */
    if (pubOpt == NULL) return true;
    /* No, it must be the derived one */
    return ((pubLen == key->pubLen) && (memcmp(pubOpt, key->pub, pubLen) == 0));
}

/* --------------------------------------------------------------------------------------------- */
/* Reads any SEC 1 parameters [0] at seq; true with the curve, theirs or else the wrapper's.     */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFPKeySEC1Curve(SSFASN1Cursor_t *seq, SSFPKeyType_t wrapperTypeOpt,
                              SSFPKeyType_t *typeOut)
{
    SSFASN1Cursor_t ctx;
    const uint8_t *oid;
    uint32_t oidLen;
    uint16_t tag;

    SSF_REQUIRE(seq != NULL);
    SSF_REQUIRE((wrapperTypeOpt == SSF_PKEY_TYPE_NONE) || (wrapperTypeOpt == SSF_PKEY_TYPE_P256) ||
                (wrapperTypeOpt == SSF_PKEY_TYPE_P384));
    SSF_REQUIRE(typeOut != NULL);

    *typeOut = wrapperTypeOpt;
    /* Are parameters [0] EXPLICIT present? */
    if ((SSFASN1DecPeekTag(seq, &tag)) && (tag == SSF_PKEY_TAG_EC_CURVE))
    {
        /* Yes, are they anything but one named curve? */
        if ((!SSFASN1DecOpenConstructed(seq, SSF_PKEY_TAG_EC_CURVE, &ctx, seq)) ||
            (!SSFASN1DecGetOIDRaw(&ctx, &oid, &oidLen, &ctx)) || (!SSFASN1DecIsEmpty(&ctx)))
        {
            return false;
        }
        *typeOut = _SSFPKeyCurveType(oid, oidLen);
        /* Does it disagree with a wrapper curve? */
        if ((wrapperTypeOpt != SSF_PKEY_TYPE_NONE) && (*typeOut != wrapperTypeOpt)) return false;
    }
    return (*typeOut != SSF_PKEY_TYPE_NONE);
}

/* --------------------------------------------------------------------------------------------- */
/* Reads any SEC 1 publicKey [1] at seq; true with *pubOut the point, or NULL without one.       */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFPKeySEC1Pub(SSFASN1Cursor_t *seq, const uint8_t **pubOut, uint32_t *pubLenOut)
{
    SSFASN1Cursor_t ctx;
    uint8_t unused;
    uint16_t tag;

    SSF_REQUIRE(seq != NULL);
    SSF_REQUIRE(pubOut != NULL);
    SSF_REQUIRE(pubLenOut != NULL);

    *pubOut = NULL;
    *pubLenOut = 0;
    /* Is publicKey [1] EXPLICIT BIT STRING absent? */
    if ((!SSFASN1DecPeekTag(seq, &tag)) || (tag != SSF_PKEY_TAG_EC_PUB)) return true;
    /* No, it must be a whole-byte BIT STRING and nothing else */
    return ((SSFASN1DecOpenConstructed(seq, SSF_PKEY_TAG_EC_PUB, &ctx, seq)) &&
            (SSFASN1DecGetBitString(&ctx, pubOut, pubLenOut, &unused, &ctx)) &&
            (unused == 0u) && (SSFASN1DecIsEmpty(&ctx)));
}

/* --------------------------------------------------------------------------------------------- */
/* Decodes a SEC 1 ECPrivateKey (RFC 5915), setting priv and the derived and checked pub.        */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFPKeyDecodeSEC1(const uint8_t *der, size_t derLen, SSFPKeyType_t wrapperTypeOpt,
                               SSFPKey_t *keyOut)
{
    SSFASN1Cursor_t cur = { der, (uint32_t)derLen };
    SSFASN1Cursor_t seq;
    SSFASN1Cursor_t next;
    uint64_t version;
    const uint8_t *scalar;
    uint32_t scalarLen;
    const uint8_t *pub;
    uint32_t pubLen;
    SSFPKeyType_t type;
    SSFECCurve_t curve;
    size_t size;

    SSF_REQUIRE(der != NULL);
    SSF_REQUIRE((wrapperTypeOpt == SSF_PKEY_TYPE_NONE) || (wrapperTypeOpt == SSF_PKEY_TYPE_P256) ||
                (wrapperTypeOpt == SSF_PKEY_TYPE_P384));
    SSF_REQUIRE(keyOut != NULL);

    if (derLen > 0xFFFFFFFFu) return false;
    if (!SSFASN1DecOpenConstructed(&cur, SSF_ASN1_TAG_SEQUENCE, &seq, &next)) return false;
    if (!SSFASN1DecIsEmpty(&next)) return false;
    /* Is the version missing or not 1? */
    if ((!SSFASN1DecGetIntU64(&seq, &version, &seq)) || (version != 1u)) return false;
    if (!SSFASN1DecGetOctetString(&seq, &scalar, &scalarLen, &seq)) return false;

    /* The curve, from parameters [0] or the wrapper, then any publicKey [1], then the end */
    if (!_SSFPKeySEC1Curve(&seq, wrapperTypeOpt, &type)) return false;
    if (!_SSFPKeySEC1Pub(&seq, &pub, &pubLen)) return false;
    if (!SSFASN1DecIsEmpty(&seq)) return false;

    curve = ((type == SSF_PKEY_TYPE_P256) ? SSF_EC_CURVE_P256 : SSF_EC_CURVE_P384);
    size = ((type == SSF_PKEY_TYPE_P256) ? 32u : 48u);
    /* Is the scalar not the curve size (RFC 5915 3)? Not padded: may be a smaller curve's key */
    if (scalarLen != size) return false;
    memcpy(keyOut->priv, scalar, scalarLen);
    keyOut->privLen = size;

    /* Derive the public key, which also checks 1 <= d <= n - 1 */
    if (!SSFECDSAPubKeyFromPrivKey(curve, keyOut->priv, size, keyOut->pub, sizeof(keyOut->pub),
                                   &keyOut->pubLen)) return false;
    if (!_SSFPKeyPubMatches(pub, pubLen, keyOut)) return false;
    keyOut->type = type;
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Accepts a PKCS#1 RSAPrivateKey after full validation; the key points at der (zero copy).      */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFPKeyDecodePKCS1(const uint8_t *der, size_t derLen, SSFPKey_t *keyOut)
{
    SSF_REQUIRE(der != NULL);
    SSF_REQUIRE(keyOut != NULL);

#if SSF_RSA_ANY_ENABLED == 0
    /* No RSA key size is built: an RSA key is refused, like a key on a compiled-out curve */
    (void)der;
    (void)derLen;
    (void)keyOut;
    return false;
#else
    /* An empty RSA key body (PKCS#1, or a PKCS#8 OCTET STRING) is malformed, not a key */
    if (derLen == 0u) return false;
    if (!SSFRSAPrivKeyIsValid(der, derLen)) return false;
    keyOut->type = SSF_PKEY_TYPE_RSA;
    keyOut->rsaDer = der;
    keyOut->rsaDerLen = derLen;
    return true;
#endif /* SSF_RSA_ANY_ENABLED */
}

#if _SSF_PKEY_MLDSA
/* --------------------------------------------------------------------------------------------- */
/* Returns true and the parameter set and expanded key size of an ML-DSA key type that is built. */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFPKeyMLDSASet(SSFPKeyType_t type, SSFMLDSAParam_t *paramOut, size_t *skSizeOut)
{
    SSF_REQUIRE(paramOut != NULL);
    SSF_REQUIRE(skSizeOut != NULL);

    switch (type)
    {
#if SSF_MLDSA_CONFIG_ENABLE_44 == 1
    case SSF_PKEY_TYPE_MLDSA44:
        *paramOut = SSF_MLDSA_PARAM_44;
        *skSizeOut = SSF_MLDSA_44_SK_SIZE;
        return true;
#endif
#if SSF_MLDSA_CONFIG_ENABLE_65 == 1
    case SSF_PKEY_TYPE_MLDSA65:
        *paramOut = SSF_MLDSA_PARAM_65;
        *skSizeOut = SSF_MLDSA_65_SK_SIZE;
        return true;
#endif
#if SSF_MLDSA_CONFIG_ENABLE_87 == 1
    case SSF_PKEY_TYPE_MLDSA87:
        *paramOut = SSF_MLDSA_PARAM_87;
        *skSizeOut = SSF_MLDSA_87_SK_SIZE;
        return true;
#endif
    default:
        return false;
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Sets a wiped key from an ML-DSA seed, an expanded key, or both when they agree (RFC 9881 6).  */
/* --------------------------------------------------------------------------------------------- */
SSF_NOINLINE
static bool _SSFPKeyMLDSASetKey(SSFPKeyType_t type, const uint8_t *seedOpt, const uint8_t *skOpt,
                                size_t skLen, SSFPKey_t *keyOut)
{
    uint8_t expanded[SSF_MLDSA_MAX_SK_SIZE];
    SSFMLDSAParam_t p;
    size_t skSize;
    bool ok;

    SSF_REQUIRE((seedOpt != NULL) || (skOpt != NULL));
    SSF_REQUIRE((skOpt != NULL) || (skLen == 0u));
    SSF_REQUIRE(keyOut != NULL);

    if (!_SSFPKeyMLDSASet(type, &p, &skSize)) return false;
    /* Is there a seed? */
    if (seedOpt != NULL)
    {
        /* Yes, the key is the seed; an expanded key beside it must be the seed's own */
        SSFMLDSAExpandKey(p, seedOpt, NULL, 0, expanded, sizeof(expanded));
        ok = ((skOpt == NULL) ||
              ((skLen == skSize) && SSFCryptCTMemEq(expanded, skOpt, skSize)));
        /* Is any expanded key the seed's own? */
        if (ok)
        {
            /* Yes, keep the seed and tr */
            memcpy(keyOut->priv, seedOpt, SSF_MLDSA_SEED_SIZE);
            keyOut->privLen = SSF_MLDSA_SEED_SIZE;
            memcpy(keyOut->pub, &expanded[SSF_PKEY_MLDSA_TR_AT], SSF_PKEY_MLDSA_TR_SIZE);
        }
        SSFCryptSecureZero(expanded, sizeof(expanded));
    }
    else
    {
        /* No, the expanded key stays where it is once it is found consistent */
        ok = SSFMLDSACheckSecretKey(p, skOpt, skLen);
        /* Is the expanded key consistent? */
        if (ok)
        {
            /* Yes, point at it and keep tr */
            keyOut->mldsaSk = skOpt;
            keyOut->mldsaSkLen = skLen;
            memcpy(keyOut->pub, &skOpt[SSF_PKEY_MLDSA_TR_AT], SSF_PKEY_MLDSA_TR_SIZE);
        }
    }
    /* Was the key accepted? */
    if (ok)
    {
        /* Yes, tr is the public value */
        keyOut->pubLen = SSF_PKEY_MLDSA_TR_SIZE;
        keyOut->type = type;
    }
    return ok;
}

/* --------------------------------------------------------------------------------------------- */
/* Decodes ML-DSA-PrivateKey: seed [0], expandedKey, or both if they agree (RFC 9881 6).         */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFPKeyDecodeMLDSA(const uint8_t *inner, uint32_t innerLen, SSFPKeyType_t type,
                                SSFPKey_t *keyOut)
{
    SSFASN1Cursor_t c = { inner, innerLen };
    SSFASN1Cursor_t both;
    SSFASN1Cursor_t next;
    const uint8_t *seed = NULL;
    const uint8_t *sk = NULL;
    uint32_t seedLen = 0;
    uint32_t skLen = 0;
    uint16_t tag;

    SSF_REQUIRE(inner != NULL);
    SSF_REQUIRE(keyOut != NULL);

    if (!SSFASN1DecPeekTag(&c, &tag)) return false;
    /* Is it the seed form? */
    if (tag == SSF_PKEY_TAG_MLDSA_SEED)
    {
        /* Yes */
        if (!SSFASN1DecGetTLV(&c, &tag, &seed, &seedLen, &next)) return false;
    }
    /* No, is it the expanded key form? */
    else if (tag == SSF_ASN1_TAG_OCTET_STRING)
    {
        /* Yes */
        if (!SSFASN1DecGetOctetString(&c, &sk, &skLen, &next)) return false;
    }
    /* No, is it both, in a SEQUENCE? */
    else if (tag == SSF_ASN1_TAG_SEQUENCE)
    {
        /* Yes, is it anything but the seed and the expanded key? */
        if ((!SSFASN1DecOpenConstructed(&c, SSF_ASN1_TAG_SEQUENCE, &both, &next)) ||
            (!SSFASN1DecGetOctetString(&both, &seed, &seedLen, &both)) ||
            (!SSFASN1DecGetOctetString(&both, &sk, &skLen, &both)) ||
            (!SSFASN1DecIsEmpty(&both))) return false;
    }
    /* No, not an ML-DSA-PrivateKey */
    else return false;
    /* Does anything follow, or is the seed the wrong size? */
    if ((!SSFASN1DecIsEmpty(&next)) || ((seed != NULL) && (seedLen != SSF_MLDSA_SEED_SIZE)))
    {
        /* Yes */
        return false;
    }
    return _SSFPKeyMLDSASetKey(type, seed, sk, skLen, keyOut);
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if pubOpt is NULL or the public key whose hash tr key holds, else false.         */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFPKeyMLDSAPubMatches(const uint8_t *pubOpt, uint32_t pubLen, const SSFPKey_t *key)
{
    uint8_t tr[SSF_PKEY_MLDSA_TR_SIZE];

    SSF_REQUIRE((pubOpt != NULL) || (pubLen == 0u));
    SSF_REQUIRE(key != NULL);

    /* Is there no public key in the file? */
    if (pubOpt == NULL) return true;
    /* No, its hash must be tr (FIPS 204 Algorithm 6), which only the key's own public key has */
    SSFSHAKE256(pubOpt, pubLen, tr, sizeof(tr));
    return (memcmp(tr, key->pub, sizeof(tr)) == 0);
}
#endif /* _SSF_PKEY_MLDSA */

#if _SSF_PKEY_MLDSA
/* --------------------------------------------------------------------------------------------- */
/* Maps an id-ml-dsa-44 / 65 / 87 OID to its key type; SSF_PKEY_TYPE_NONE for any other OID.     */
/* --------------------------------------------------------------------------------------------- */
static SSFPKeyType_t _SSFPKeyMLDSAOidType(const uint8_t *oid, uint32_t oidLen)
{
    uint8_t last;

    SSF_REQUIRE(oid != NULL);

    /* Is it not the ML-DSA stem and one more byte? */
    if ((oidLen != (sizeof(_SSFPKeyOidMLDSAStem) + 1u)) ||
        (memcmp(oid, _SSFPKeyOidMLDSAStem, sizeof(_SSFPKeyOidMLDSAStem)) != 0))
    {
        /* Yes */
        return SSF_PKEY_TYPE_NONE;
    }
    /* No, the last byte names the set */
    last = oid[sizeof(_SSFPKeyOidMLDSAStem)];
    if (last == 0x11u) return SSF_PKEY_TYPE_MLDSA44;
    if (last == 0x12u) return SSF_PKEY_TYPE_MLDSA65;
    if (last == 0x13u) return SSF_PKEY_TYPE_MLDSA87;
    return SSF_PKEY_TYPE_NONE;
}
#endif /* _SSF_PKEY_MLDSA */

/* --------------------------------------------------------------------------------------------- */
/* Reads a PKCS#8 AlgorithmIdentifier at seq; true with the key type (for EC, the curve's).      */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFPKeyPKCS8Alg(SSFASN1Cursor_t *seq, SSFPKeyType_t *typeOut)
{
    SSFASN1Cursor_t alg;
    const uint8_t *oid;
    uint32_t oidLen;
    const uint8_t *curveOid;
    uint32_t curveOidLen;

    SSF_REQUIRE(seq != NULL);
    SSF_REQUIRE(typeOut != NULL);

    *typeOut = SSF_PKEY_TYPE_NONE;
    /* Is it not a SEQUENCE starting with an OID? */
    if ((!SSFASN1DecOpenConstructed(seq, SSF_ASN1_TAG_SEQUENCE, &alg, seq)) ||
        (!SSFASN1DecGetOIDRaw(&alg, &oid, &oidLen, &alg))) return false;
    /* Is it RSA, which has NULL parameters? */
    if (_SSFPKeyOidIs(oid, oidLen, _SSFPKeyOidRSA, sizeof(_SSFPKeyOidRSA)))
    {
        /* Yes */
        if (!SSFASN1DecGetNull(&alg, &alg)) return false;
        *typeOut = SSF_PKEY_TYPE_RSA;
    }
    /* No, is it EC, whose parameter is the curve? */
    else if (_SSFPKeyOidIs(oid, oidLen, _SSFPKeyOidEC, sizeof(_SSFPKeyOidEC)))
    {
        /* Yes */
        if (!SSFASN1DecGetOIDRaw(&alg, &curveOid, &curveOidLen, &alg)) return false;
        *typeOut = _SSFPKeyCurveType(curveOid, curveOidLen);
    }
    /* No, is it Ed25519? */
    else if (_SSFPKeyOidIs(oid, oidLen, _SSFPKeyOidEd25519, sizeof(_SSFPKeyOidEd25519)))
    {
        /* Yes */
        *typeOut = SSF_PKEY_TYPE_ED25519;
    }
#if _SSF_PKEY_MLDSA
    /* No, ML-DSA or unknown */
    else *typeOut = _SSFPKeyMLDSAOidType(oid, oidLen);
#endif /* _SSF_PKEY_MLDSA */
    /* Is the algorithm known and not followed by unexpected parameters? */
    return ((*typeOut != SSF_PKEY_TYPE_NONE) && (SSFASN1DecIsEmpty(&alg)));
}

/* --------------------------------------------------------------------------------------------- */
/* Reads any PKCS#8 attributes [0] and publicKey [1] (v2 only), then the end; NULL if no key.    */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFPKeyPKCS8Tail(SSFASN1Cursor_t *seq, uint64_t version, const uint8_t **pubOut,
                              uint32_t *pubLenOut)
{
    uint16_t tag;

    SSF_REQUIRE(seq != NULL);
    SSF_REQUIRE(pubOut != NULL);
    SSF_REQUIRE(pubLenOut != NULL);

    *pubOut = NULL;
    *pubLenOut = 0;
    /* Are attributes [0] present? */
    if ((SSFASN1DecPeekTag(seq, &tag)) && (tag == SSF_PKEY_TAG_ATTRS))
    {
        /* Yes, skip them */
        if (!SSFASN1DecSkip(seq, seq)) return false;
    }
    /* Is publicKey [1] present? */
    if ((SSFASN1DecPeekTag(seq, &tag)) && (tag == SSF_PKEY_TAG_PKCS8PUB))
    {
        /* Yes, is this not v2, which alone allows it, or is it not a whole-byte BIT STRING? */
        if ((version != 1u) ||
            (!SSFASN1DecGetTLV(seq, &tag, pubOut, pubLenOut, seq)) ||
            (*pubLenOut < 1u) || ((*pubOut)[0] != 0u)) return false;
        (*pubOut)++;
        (*pubLenOut)--;
    }
    return SSFASN1DecIsEmpty(seq);
}

/* --------------------------------------------------------------------------------------------- */
/* Decodes an Ed25519 CurvePrivateKey (RFC 8410), setting priv, the seed, and the derived pub.   */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFPKeyDecodeEd25519(const uint8_t *inner, uint32_t innerLen, SSFPKey_t *keyOut)
{
    SSFASN1Cursor_t c = { inner, innerLen };
    const uint8_t *seed;
    uint32_t seedLen;

    SSF_REQUIRE(inner != NULL);
    SSF_REQUIRE(keyOut != NULL);

    /* Is it anything but one OCTET STRING of the seed's size? */
    if ((!SSFASN1DecGetOctetString(&c, &seed, &seedLen, &c)) || (!SSFASN1DecIsEmpty(&c)) ||
        (seedLen != SSF_ED25519_SEED_SIZE)) return false;
    memcpy(keyOut->priv, seed, SSF_ED25519_SEED_SIZE);
    keyOut->privLen = SSF_ED25519_SEED_SIZE;
    SSFEd25519PubKeyFromSeed(keyOut->priv, keyOut->pub);
    keyOut->pubLen = SSF_ED25519_PUB_KEY_SIZE;
    keyOut->type = SSF_PKEY_TYPE_ED25519;
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Decodes PKCS#8 PrivateKeyInfo (v1) / OneAsymmetricKey (v2), RFC 5208 / RFC 5958.              */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFPKeyDecodePKCS8(const uint8_t *der, size_t derLen, SSFPKey_t *keyOut)
{
    SSFASN1Cursor_t cur = { der, (uint32_t)derLen };
    SSFASN1Cursor_t seq;
    SSFASN1Cursor_t next;
    uint64_t version;
    const uint8_t *inner;
    uint32_t innerLen;
    const uint8_t *pub;
    uint32_t pubLen;
    SSFPKeyType_t type;

    SSF_REQUIRE(der != NULL);
    SSF_REQUIRE(keyOut != NULL);

    if (derLen > 0xFFFFFFFFu) return false;
    if (!SSFASN1DecOpenConstructed(&cur, SSF_ASN1_TAG_SEQUENCE, &seq, &next)) return false;
    if (!SSFASN1DecIsEmpty(&next)) return false;
    /* Is the version missing or not v1 or v2? */
    if ((!SSFASN1DecGetIntU64(&seq, &version, &seq)) || (version > 1u)) return false;
    /* The algorithm, the key, then any attributes and public key */
    if (!_SSFPKeyPKCS8Alg(&seq, &type)) return false;
    if (!SSFASN1DecGetOctetString(&seq, &inner, &innerLen, &seq)) return false;
    if (!_SSFPKeyPKCS8Tail(&seq, version, &pub, &pubLen)) return false;

    switch (type)
    {
    case SSF_PKEY_TYPE_RSA:
        /* Refuse a public key that cannot be checked without re-encoding the key */
        return ((pub == NULL) && _SSFPKeyDecodePKCS1(inner, innerLen, keyOut));
#if _SSF_PKEY_MLDSA
    case SSF_PKEY_TYPE_MLDSA44:
    case SSF_PKEY_TYPE_MLDSA65:
    case SSF_PKEY_TYPE_MLDSA87:
        return (_SSFPKeyDecodeMLDSA(inner, innerLen, type, keyOut) &&
                _SSFPKeyMLDSAPubMatches(pub, pubLen, keyOut));
#endif /* _SSF_PKEY_MLDSA */
    case SSF_PKEY_TYPE_ED25519:
        if (!_SSFPKeyDecodeEd25519(inner, innerLen, keyOut)) return false;
        break;
    default:
        /* EC: the SEC 1 key under the wrapper's curve */
        if (!_SSFPKeyDecodeSEC1(inner, innerLen, type, keyOut)) return false;
        break;
    }
    return _SSFPKeyPubMatches(pub, pubLen, keyOut);
}

/* --------------------------------------------------------------------------------------------- */
/* Decodes an unencrypted private key in DER; see ssfpkey.h.                                     */
/* --------------------------------------------------------------------------------------------- */
bool SSFPKeyDecodeDER(const uint8_t *der, size_t derLen, SSFPKey_t *keyOut)
{
    SSFASN1Cursor_t cur;
    SSFASN1Cursor_t seq;
    SSFASN1Cursor_t next;
    uint64_t version;
    uint16_t tag;
    bool ok = false;

    SSF_REQUIRE(der != NULL);
    SSF_REQUIRE(keyOut != NULL);

    SSFPKeyWipe(keyOut);
    if (derLen > 0xFFFFFFFFu) return false;

    cur.buf = der;
    cur.bufLen = (uint32_t)derLen;
    /* Is there an element after the version to tell the formats apart? */
    if ((SSFASN1DecOpenConstructed(&cur, SSF_ASN1_TAG_SEQUENCE, &seq, &next)) &&
        (SSFASN1DecGetIntU64(&seq, &version, &seq)) && (SSFASN1DecPeekTag(&seq, &tag)))
    {
        /* Yes, SEQUENCE is PKCS#8, OCTET STRING is SEC 1, INTEGER is PKCS#1 */
        if (tag == SSF_ASN1_TAG_SEQUENCE) ok = _SSFPKeyDecodePKCS8(der, derLen, keyOut);
        else if (tag == SSF_ASN1_TAG_OCTET_STRING)
        {
            ok = _SSFPKeyDecodeSEC1(der, derLen, SSF_PKEY_TYPE_NONE, keyOut);
        }
        else if (tag == SSF_ASN1_TAG_INTEGER) ok = _SSFPKeyDecodePKCS1(der, derLen, keyOut);
    }
    if (!ok) SSFPKeyWipe(keyOut);
    return ok;
}

/* --------------------------------------------------------------------------------------------- */
/* Decodes the one private key block of a PEM buffer; see ssfpkey.h.                             */
/* --------------------------------------------------------------------------------------------- */
bool SSFPKeyDecodePEM(const char *pem, size_t pemLen, uint8_t *derBuf, size_t derBufSize,
                      SSFPKey_t *keyOut)
{
    size_t pos = 0;
    size_t keyPos = 0;
    size_t start;
    const char *label;
    size_t labelLen;
    size_t derLen;
    uint8_t format = 0; /* 1 PKCS#8, 2 SEC 1, 3 PKCS#1 */
    uint8_t keyBlocks = 0;
    SSFPEMResult_t r;
    bool ok = false;

    SSF_REQUIRE(pem != NULL);
    SSF_REQUIRE(derBuf != NULL);
    SSF_REQUIRE(keyOut != NULL);

    SSFPKeyWipe(keyOut);

    /* Check every block and find the one key block without decoding the others */
    for (;;)
    {
        start = pos;
        r = SSFPEMDecodeNext(pem, pemLen, &pos, &label, &labelLen, NULL, 0, &derLen);
        if (r == SSF_PEM_END) break;
        if (r != SSF_PEM_BLOCK) goto done;
        /* Is it an encrypted key, which is not supported? */
        if (SSFPEMLabelIs(label, labelLen, "ENCRYPTED PRIVATE KEY")) goto done;
        /* Is it a key label? The format follows it; other blocks are skipped */
        if (SSFPEMLabelIs(label, labelLen, "PRIVATE KEY")) format = 1;
        else if (SSFPEMLabelIs(label, labelLen, "EC PRIVATE KEY")) format = 2;
        else if (SSFPEMLabelIs(label, labelLen, "RSA PRIVATE KEY")) format = 3;
        else continue;
        keyPos = start;
        keyBlocks++;
        /* Is there more than one key block? */
        if (keyBlocks > 1u) goto done;
    }
    if (keyBlocks != 1u) goto done;

    /* Decode the key block and parse it as its label says */
    pos = keyPos;
    if (SSFPEMDecodeNext(pem, pemLen, &pos, &label, &labelLen, derBuf, derBufSize, &derLen) !=
        SSF_PEM_BLOCK) goto done;
    if (format == 1u) ok = _SSFPKeyDecodePKCS8(derBuf, derLen, keyOut);
    else if (format == 2u) ok = _SSFPKeyDecodeSEC1(derBuf, derLen, SSF_PKEY_TYPE_NONE, keyOut);
    else ok = _SSFPKeyDecodePKCS1(derBuf, derLen, keyOut);

done:
    /* Did the decode fail? */
    if (!ok)
    {
        /* Yes, wipe the key and the DER buffer */
        SSFPKeyWipe(keyOut);
        if (derBufSize > 0u) SSFCryptSecureZero(derBuf, derBufSize);
    }
    return ok;
}

/* --------------------------------------------------------------------------------------------- */
/* Builds a P-256 / P-384 key from its raw big-endian scalar; see ssfpkey.h.                     */
/* --------------------------------------------------------------------------------------------- */
bool SSFPKeyFromECPriv(SSFPKeyType_t type, const uint8_t *priv, size_t privLen,
                       SSFPKey_t *keyOut)
{
    SSFECCurve_t curve;
    size_t size;

    SSF_REQUIRE(priv != NULL);
    SSF_REQUIRE(keyOut != NULL);
    SSF_REQUIRE((type == SSF_PKEY_TYPE_P256) || (type == SSF_PKEY_TYPE_P384));

    /* Is the key's curve built? */
#if SSF_EC_CONFIG_ENABLE_P256 == 1
    if (type == SSF_PKEY_TYPE_P256)
    {
        /* Yes, P-256 */
        curve = SSF_EC_CURVE_P256;
        size = 32u;
    }
    else
#endif
#if SSF_EC_CONFIG_ENABLE_P384 == 1
    if (type == SSF_PKEY_TYPE_P384)
    {
        /* Yes, P-384 */
        curve = SSF_EC_CURVE_P384;
        size = 48u;
    }
    else
#endif
    {
        /* No, refuse the key as the decoders do */
        SSFPKeyWipe(keyOut);
        return false;
    }
    SSF_REQUIRE(privLen == size);
    SSF_REQUIRE(((uintptr_t)priv >= ((uintptr_t)keyOut + sizeof(*keyOut))) ||
                (((uintptr_t)priv + size) <= (uintptr_t)keyOut));

    SSFPKeyWipe(keyOut);
    memcpy(keyOut->priv, priv, size);
    /* Is the scalar outside [1, n - 1]? */
    if (!SSFECDSAPubKeyFromPrivKey(curve, keyOut->priv, size, keyOut->pub, sizeof(keyOut->pub),
                                   &keyOut->pubLen))
    {
        /* Yes, leave no part of it behind */
        SSFPKeyWipe(keyOut);
        return false;
    }
    keyOut->privLen = size;
    keyOut->type = type;
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Builds an ML-DSA key from its seed or its expanded key; see ssfpkey.h.                        */
/* --------------------------------------------------------------------------------------------- */
bool SSFPKeyFromMLDSA(SSFPKeyType_t type, const uint8_t *key, size_t keyLen, SSFPKey_t *keyOut)
{
    bool ok = false;

    SSF_REQUIRE(key != NULL);
    SSF_REQUIRE(keyOut != NULL);
    SSF_REQUIRE((type == SSF_PKEY_TYPE_MLDSA44) || (type == SSF_PKEY_TYPE_MLDSA65) ||
                (type == SSF_PKEY_TYPE_MLDSA87));
    SSF_REQUIRE(((uintptr_t)key >= ((uintptr_t)keyOut + sizeof(*keyOut))) ||
                (((uintptr_t)key + keyLen) <= (uintptr_t)keyOut));

    SSFPKeyWipe(keyOut);
#if _SSF_PKEY_MLDSA
    /* Is it a seed? */
    if (keyLen == SSF_MLDSA_SEED_SIZE) ok = _SSFPKeyMLDSASetKey(type, key, NULL, 0, keyOut);
    else ok = _SSFPKeyMLDSASetKey(type, NULL, key, keyLen, keyOut);
#else
    (void)type;
    (void)keyLen;
#endif /* _SSF_PKEY_MLDSA */
    if (!ok) SSFPKeyWipe(keyOut);
    return ok;
}

/* --------------------------------------------------------------------------------------------- */
/* Zeroes the whole key structure.                                                               */
/* --------------------------------------------------------------------------------------------- */
void SSFPKeyWipe(SSFPKey_t *key)
{
    SSF_REQUIRE(key != NULL);

    SSFCryptSecureZero(key, sizeof(*key));
}

/* --------------------------------------------------------------------------------------------- */
/* Encoder                                                                                       */
/* --------------------------------------------------------------------------------------------- */
/* DER writer, buf NULL only measures; writes are measured first and fit; no key byte copies */
typedef struct
{
    uint8_t *buf;
    uint32_t size;
    uint32_t len;
} _SSFPKeyW_t;

/* --------------------------------------------------------------------------------------------- */
/* Returns where w writes next, or NULL when w only measures.                                    */
/* --------------------------------------------------------------------------------------------- */
static uint8_t *_SSFPKeyWAt(const _SSFPKeyW_t *w)
{
    SSF_REQUIRE(w != NULL);

    return ((w->buf == NULL) ? NULL : &w->buf[w->len]);
}

/* --------------------------------------------------------------------------------------------- */
/* Returns the room w has left (0 when it only measures).                                        */
/* --------------------------------------------------------------------------------------------- */
static uint32_t _SSFPKeyWRoom(const _SSFPKeyW_t *w)
{
    SSF_REQUIRE(w != NULL);
    SSF_REQUIRE((w->buf == NULL) || (w->len <= w->size));

    return ((w->buf == NULL) ? 0u : (w->size - w->len));
}

/* --------------------------------------------------------------------------------------------- */
/* Adds n written (or measured) bytes to w.                                                      */
/* --------------------------------------------------------------------------------------------- */
static void _SSFPKeyWAdd(_SSFPKeyW_t *w, bool isOk, uint32_t n)
{
    SSF_REQUIRE(w != NULL);

    SSF_ASSERT(isOk);
    w->len += n;
    SSF_ASSERT((w->buf == NULL) || (w->len <= w->size));
}

/* --------------------------------------------------------------------------------------------- */
/* Writes a tag and length.                                                                      */
/* --------------------------------------------------------------------------------------------- */
static void _SSFPKeyWTL(_SSFPKeyW_t *w, uint16_t tag, uint32_t contentLen)
{
    uint32_t n;
    bool isOk;

    SSF_REQUIRE(w != NULL);

    isOk = SSFASN1EncTagLen(_SSFPKeyWAt(w), _SSFPKeyWRoom(w), tag, contentLen, &n);
    _SSFPKeyWAdd(w, isOk, n);
}

/* --------------------------------------------------------------------------------------------- */
/* Writes a small INTEGER (a version).                                                           */
/* --------------------------------------------------------------------------------------------- */
static void _SSFPKeyWInt(_SSFPKeyW_t *w, uint64_t v)
{
    uint32_t n;
    bool isOk;

    SSF_REQUIRE(w != NULL);

    isOk = SSFASN1EncIntU64(_SSFPKeyWAt(w), _SSFPKeyWRoom(w), v, &n);
    _SSFPKeyWAdd(w, isOk, n);
}

/* --------------------------------------------------------------------------------------------- */
/* Writes an OID from its value bytes.                                                           */
/* --------------------------------------------------------------------------------------------- */
static void _SSFPKeyWOID(_SSFPKeyW_t *w, const uint8_t *oid, size_t oidLen)
{
    uint32_t n;
    bool isOk;

    SSF_REQUIRE(w != NULL);
    SSF_REQUIRE(oid != NULL);

    isOk = SSFASN1EncOIDRaw(_SSFPKeyWAt(w), _SSFPKeyWRoom(w), oid, (uint32_t)oidLen, &n);
    _SSFPKeyWAdd(w, isOk, n);
}

/* --------------------------------------------------------------------------------------------- */
/* Writes an OCTET STRING of p[0..pLen).                                                         */
/* --------------------------------------------------------------------------------------------- */
static void _SSFPKeyWOctets(_SSFPKeyW_t *w, const uint8_t *p, size_t pLen)
{
    uint32_t n;
    bool isOk;

    SSF_REQUIRE(w != NULL);
    SSF_REQUIRE(p != NULL);

    isOk = SSFASN1EncOctetString(_SSFPKeyWAt(w), _SSFPKeyWRoom(w), p, (uint32_t)pLen, &n);
    _SSFPKeyWAdd(w, isOk, n);
}

/* --------------------------------------------------------------------------------------------- */
/* Returns the OID of an EC key's curve.                                                         */
/* --------------------------------------------------------------------------------------------- */
static const uint8_t *_SSFPKeyCurveOid(SSFPKeyType_t type, size_t *oidLenOut)
{
    SSF_REQUIRE(oidLenOut != NULL);

#if SSF_EC_CONFIG_ENABLE_P256 == 1
    if (type == SSF_PKEY_TYPE_P256)
    {
        *oidLenOut = sizeof(_SSFPKeyOidP256);
        return _SSFPKeyOidP256;
    }
#endif
#if SSF_EC_CONFIG_ENABLE_P384 == 1
    if (type == SSF_PKEY_TYPE_P384)
    {
        *oidLenOut = sizeof(_SSFPKeyOidP384);
        return _SSFPKeyOidP384;
    }
#endif
    (void)type;
    *oidLenOut = 0;
    return NULL;
}

/* --------------------------------------------------------------------------------------------- */
/* Writes SEC 1 ECPrivateKey contents: version 1, scalar, [0] curve if isWithCurve, [1] pub.     */
/* --------------------------------------------------------------------------------------------- */
static void _SSFPKeyWSEC1Content(_SSFPKeyW_t *w, const SSFPKey_t *key, bool isWithCurve)
{
    const uint8_t *oid;
    size_t oidLen;
    uint32_t n;
    bool isOk;
    uint32_t bitLen;

    SSF_REQUIRE(w != NULL);
    SSF_REQUIRE(key != NULL);

    _SSFPKeyWInt(w, 1u);
    _SSFPKeyWOctets(w, key->priv, key->privLen);
    /* Does the encoding name the curve? */
    if (isWithCurve)
    {
        /* Yes, parameters [0] EXPLICIT { namedCurve } */
        oid = _SSFPKeyCurveOid(key->type, &oidLen);
        SSF_ASSERT(oid != NULL);
        _SSFPKeyWTL(w, SSF_PKEY_TAG_EC_CURVE, (uint32_t)(oidLen + 2u));
        _SSFPKeyWOID(w, oid, oidLen);
    }
    /* publicKey [1] EXPLICIT BIT STRING, no unused bits; sizing it cannot fail */
    isOk = SSFASN1EncBitString(NULL, 0, key->pub, (uint32_t)key->pubLen, 0u, &bitLen);
    SSF_ASSERT(isOk);
    _SSFPKeyWTL(w, SSF_PKEY_TAG_EC_PUB, bitLen);
    isOk = SSFASN1EncBitString(_SSFPKeyWAt(w), _SSFPKeyWRoom(w),
                               key->pub, (uint32_t)key->pubLen, 0u, &n);
    _SSFPKeyWAdd(w, isOk, n);
}

/* --------------------------------------------------------------------------------------------- */
/* Writes a SEC 1 ECPrivateKey.                                                                  */
/* --------------------------------------------------------------------------------------------- */
static void _SSFPKeyWSEC1(_SSFPKeyW_t *w, const SSFPKey_t *key, bool isWithCurve)
{
    _SSFPKeyW_t m = { NULL, 0, 0 };

    SSF_REQUIRE(w != NULL);
    SSF_REQUIRE(key != NULL);

    _SSFPKeyWSEC1Content(&m, key, isWithCurve);
    _SSFPKeyWTL(w, SSF_ASN1_TAG_SEQUENCE, m.len);
    _SSFPKeyWSEC1Content(w, key, isWithCurve);
}

/* --------------------------------------------------------------------------------------------- */
/* Writes the PKCS#8 AlgorithmIdentifier contents for key.                                       */
/* --------------------------------------------------------------------------------------------- */
static void _SSFPKeyWAlgContent(_SSFPKeyW_t *w, const SSFPKey_t *key)
{
    const uint8_t *oid;
    size_t oidLen;
    uint32_t n;
    bool isOk;

    SSF_REQUIRE(w != NULL);
    SSF_REQUIRE(key != NULL);

    /* Is the key RSA? */
    if (key->type == SSF_PKEY_TYPE_RSA)
    {
        /* Yes, rsaEncryption with NULL parameters (RFC 8017) */
        _SSFPKeyWOID(w, _SSFPKeyOidRSA, sizeof(_SSFPKeyOidRSA));
        isOk = SSFASN1EncNull(_SSFPKeyWAt(w), _SSFPKeyWRoom(w), &n);
        _SSFPKeyWAdd(w, isOk, n);
    }
    /* Is the key Ed25519? */
    else if (key->type == SSF_PKEY_TYPE_ED25519)
    {
        /* Yes, id-Ed25519 with parameters absent (RFC 8410) */
        _SSFPKeyWOID(w, _SSFPKeyOidEd25519, sizeof(_SSFPKeyOidEd25519));
    }
    else
    {
        /* No, id-ecPublicKey with the named curve */
        oid = _SSFPKeyCurveOid(key->type, &oidLen);
        SSF_ASSERT(oid != NULL);
        _SSFPKeyWOID(w, _SSFPKeyOidEC, sizeof(_SSFPKeyOidEC));
        _SSFPKeyWOID(w, oid, oidLen);
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Writes the PKCS#8 privateKey OCTET STRING contents: PKCS#1, SEC 1 without [0], or the seed.   */
/* --------------------------------------------------------------------------------------------- */
static void _SSFPKeyWInner(_SSFPKeyW_t *w, const SSFPKey_t *key)
{
    SSF_REQUIRE(w != NULL);
    SSF_REQUIRE(key != NULL);

    /* Is the key RSA? */
    if (key->type == SSF_PKEY_TYPE_RSA)
    {
        /* Yes, its PKCS#1 DER as is */
        _SSFPKeyWAdd(w, true, (uint32_t)key->rsaDerLen);
        if (w->buf != NULL) memcpy(&w->buf[w->len - key->rsaDerLen], key->rsaDer, key->rsaDerLen);
    }
    /* No, is it Ed25519? */
    else if (key->type == SSF_PKEY_TYPE_ED25519)
    {
        /* Yes, CurvePrivateKey ::= OCTET STRING (RFC 8410) */
        _SSFPKeyWOctets(w, key->priv, key->privLen);
    }
    /* No, EC: SEC 1 without [0] */
    else _SSFPKeyWSEC1(w, key, false);
}

/* --------------------------------------------------------------------------------------------- */
/* Writes the PKCS#8 PrivateKeyInfo contents: version 0, AlgorithmIdentifier, privateKey.        */
/* --------------------------------------------------------------------------------------------- */
static void _SSFPKeyWPKCS8Content(_SSFPKeyW_t *w, const SSFPKey_t *key)
{
    _SSFPKeyW_t m = { NULL, 0, 0 };

    SSF_REQUIRE(w != NULL);
    SSF_REQUIRE(key != NULL);

    _SSFPKeyWInt(w, 0u);
    _SSFPKeyWAlgContent(&m, key);
    _SSFPKeyWTL(w, SSF_ASN1_TAG_SEQUENCE, m.len);
    _SSFPKeyWAlgContent(w, key);
    m.len = 0;
    _SSFPKeyWInner(&m, key);
    _SSFPKeyWTL(w, SSF_ASN1_TAG_OCTET_STRING, m.len);
    _SSFPKeyWInner(w, key);
}

/* --------------------------------------------------------------------------------------------- */
/* Writes key in format.                                                                         */
/* --------------------------------------------------------------------------------------------- */
static void _SSFPKeyWrite(_SSFPKeyW_t *w, const SSFPKey_t *key, SSFPKeyFormat_t format)
{
    _SSFPKeyW_t m = { NULL, 0, 0 };

    SSF_REQUIRE(w != NULL);
    SSF_REQUIRE(key != NULL);
    SSF_REQUIRE((format > SSF_PKEY_FORMAT_MIN) && (format < SSF_PKEY_FORMAT_MAX));

    /* Is the format PKCS#8? */
    if (format == SSF_PKEY_FORMAT_PKCS8)
    {
        /* Yes, measure the contents, then wrap them in a SEQUENCE */
        _SSFPKeyWPKCS8Content(&m, key);
        _SSFPKeyWTL(w, SSF_ASN1_TAG_SEQUENCE, m.len);
        _SSFPKeyWPKCS8Content(w, key);
    }
    /* No, is it SEC 1? */
    else if (format == SSF_PKEY_FORMAT_SEC1) _SSFPKeyWSEC1(w, key, true);
    /* No, PKCS#1: the key's own DER */
    else _SSFPKeyWInner(w, key);
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if key's fields agree with its type and format has an encoding for that type.    */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFPKeyIsEncodable(const SSFPKey_t *key, SSFPKeyFormat_t format)
{
    size_t oidLen;

    SSF_REQUIRE(key != NULL);

    /* Is the key RSA? */
    if (key->type == SSF_PKEY_TYPE_RSA)
    {
        /* Yes, a PKCS#1 DER (RSA-4096 is about 2.4 KB) and no EC fields */
        return ((format != SSF_PKEY_FORMAT_SEC1) && (key->rsaDer != NULL) &&
                (key->rsaDerLen > 0u) && (key->rsaDerLen <= 0xFFFFu) && (key->privLen == 0u) &&
                (key->pubLen == 0u));
    }
    /* No, is an RSA field set, or is it ML-DSA, which has no encoding here? */
    if ((key->rsaDer != NULL) || (key->rsaDerLen != 0u) || (key->mldsaSk != NULL)) return false;
    /* Is the key Ed25519? */
    if (key->type == SSF_PKEY_TYPE_ED25519)
    {
        /* Yes, PKCS#8 only: a 32-byte seed and its 32-byte public key */
        return ((format == SSF_PKEY_FORMAT_PKCS8) && (key->privLen == SSF_ED25519_SEED_SIZE) &&
                (key->pubLen == SSF_ED25519_PUB_KEY_SIZE));
    }
    /* No, EC: is the format PKCS#1 or the curve not built? */
    if ((format == SSF_PKEY_FORMAT_PKCS1) || (_SSFPKeyCurveOid(key->type, &oidLen) == NULL))
    {
        /* Yes, no encoding */
        return false;
    }
    /* No, is it P-256? */
    if (key->type == SSF_PKEY_TYPE_P256)
    {
        /* Yes, are its scalar and point not 32 and 65 bytes? */
        if ((key->privLen != 32u) || (key->pubLen != 65u)) return false;
    }
    /* No, P-384: are its scalar and point not 48 and 97 bytes? */
    else if ((key->privLen != 48u) || (key->pubLen != 97u)) return false;
    /* Is the point uncompressed? */
    return (key->pub[0] == 0x04u);
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if [a, a + aLen) and [b, b + bLen) do not overlap.                               */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFPKeyIsApart(const void *a, size_t aLen, const void *b, size_t bLen)
{
    uintptr_t ua = (uintptr_t)a;
    uintptr_t ub = (uintptr_t)b;

    /* Is either range empty? */
    if ((a == NULL) || (b == NULL) || (aLen == 0u) || (bLen == 0u)) return true;
    /* Compare by distance, so a huge length cannot wrap the address arithmetic */
    if (ua < ub) return (aLen <= (ub - ua));
    return (bLen <= (ua - ub));
}

/* --------------------------------------------------------------------------------------------- */
/* Encodes key as DER in format; see ssfpkey.h.                                                  */
/* --------------------------------------------------------------------------------------------- */
bool SSFPKeyEncodeDER(const SSFPKey_t *key, SSFPKeyFormat_t format, uint8_t *derOutOpt,
                      size_t derSize, size_t *derLenOut)
{
    _SSFPKeyW_t w = { NULL, 0, 0 };
    bool isOk;

    SSF_REQUIRE(key != NULL);
    SSF_REQUIRE(derLenOut != NULL);
    SSF_REQUIRE((key->type > SSF_PKEY_TYPE_NONE) && (key->type < SSF_PKEY_TYPE_MAX));
    SSF_REQUIRE((format > SSF_PKEY_FORMAT_MIN) && (format < SSF_PKEY_FORMAT_MAX));
    SSF_REQUIRE((derOutOpt == NULL) || _SSFPKeyIsApart(derOutOpt, derSize, key, sizeof(*key)));
    SSF_REQUIRE((derOutOpt == NULL) || (key->type != SSF_PKEY_TYPE_RSA) ||
                _SSFPKeyIsApart(derOutOpt, derSize, key->rsaDer, key->rsaDerLen));

    /* Measure; a key with no encoding in this format needs 0 bytes */
    *derLenOut = 0;
    isOk = _SSFPKeyIsEncodable(key, format);
    /* Has the key an encoding in this format? */
    if (isOk)
    {
        /* Yes, measure it */
        _SSFPKeyWrite(&w, key, format);
        *derLenOut = w.len;
    }
    /* Is this only a measure? */
    if (derOutOpt == NULL) return isOk;
    /* Is there no encoding, or not enough room for it? */
    if ((!isOk) || (derSize < w.len))
    {
        /* Yes, leave nothing behind */
        if (derSize > 0u) SSFCryptSecureZero(derOutOpt, derSize);
        return false;
    }
    w.buf = derOutOpt;
    w.size = (uint32_t)SSF_MIN(derSize, (size_t)0xFFFFFFFFu);
    w.len = 0;
    _SSFPKeyWrite(&w, key, format);
    SSF_ENSURE(w.len == *derLenOut);
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Encodes key as one PEM block; see ssfpkey.h.                                                  */
/* --------------------------------------------------------------------------------------------- */
bool SSFPKeyEncodePEM(const SSFPKey_t *key, SSFPKeyFormat_t format, uint8_t *derBufOpt,
                      size_t derBufSize, char *pemOutOpt, size_t pemSize, size_t *pemLenOut)
{
    const char *label;
    size_t labelLen;
    size_t derLen = 0;
    size_t need = 0;
    bool isOk;

    SSF_REQUIRE(key != NULL);
    SSF_REQUIRE(pemLenOut != NULL);
    SSF_REQUIRE((format > SSF_PKEY_FORMAT_MIN) && (format < SSF_PKEY_FORMAT_MAX));
    SSF_REQUIRE((pemOutOpt == NULL) || (derBufOpt != NULL));
    SSF_REQUIRE((pemOutOpt == NULL) || _SSFPKeyIsApart(pemOutOpt, pemSize, derBufOpt, derBufSize));
    SSF_REQUIRE((pemOutOpt == NULL) || _SSFPKeyIsApart(pemOutOpt, pemSize, key, sizeof(*key)));
    SSF_REQUIRE((pemOutOpt == NULL) || (key->type != SSF_PKEY_TYPE_RSA) ||
                _SSFPKeyIsApart(pemOutOpt, pemSize, key->rsaDer, key->rsaDerLen));
    SSF_REQUIRE(_SSFPKeyIsApart(derBufOpt, derBufSize, key, sizeof(*key)));
    SSF_REQUIRE((key->type != SSF_PKEY_TYPE_RSA) ||
                _SSFPKeyIsApart(derBufOpt, derBufSize, key->rsaDer, key->rsaDerLen));

    /* The label goes with the format */
    if (format == SSF_PKEY_FORMAT_PKCS8) label = "PRIVATE KEY";
    else if (format == SSF_PKEY_FORMAT_SEC1) label = "EC PRIVATE KEY";
    else label = "RSA PRIVATE KEY";

    /* Measure the DER, then the PEM of it */
    isOk = SSFPKeyEncodeDER(key, format, NULL, 0, &derLen);
    SSF_ASSERT(SSFStrLen(label, (SSF_PEM_MAX_LABEL_LEN + 1u), &labelLen));
    if (isOk) need = SSF_PEM_ENCODE_SIZE(labelLen, derLen) - 1u;
    *pemLenOut = need;
    /* Is this only a measure? */
    if (pemOutOpt == NULL)
    {
        /* Yes, wipe any DER scratch given */
        if (derBufOpt != NULL) SSFCryptSecureZero(derBufOpt, derBufSize);
        return isOk;
    }
    /* Encode if there is room: the DER in derBufOpt and the PEM with its NUL */
    isOk = (isOk) && (pemSize > need) &&
           SSFPKeyEncodeDER(key, format, derBufOpt, derBufSize, &derLen) &&
           SSFPEMEncode(label, derBufOpt, derLen, pemOutOpt, pemSize, pemLenOut);
    SSF_ASSERT((!isOk) || (*pemLenOut == need));
    *pemLenOut = need;
    /* The DER scratch holds the key: wipe it on every return */
    if (derBufSize > 0u) SSFCryptSecureZero(derBufOpt, derBufSize);
    /* Did the encode fail? */
    if ((!isOk) && (pemSize > 0u))
    {
        /* Yes, leave nothing behind */
        SSFCryptSecureZero(pemOutOpt, pemSize);
    }
    return isOk;
}
