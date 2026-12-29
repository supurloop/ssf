/* --------------------------------------------------------------------------------------------- */
/* Small System Framework                                                                        */
/*                                                                                               */
/* ssfx509sig.c                                                                                  */
/* Provides X.509 signature verification and public key file decoding (RFC 5280, RFC 5758).      */
/*                                                                                               */
/* BSD-3-Clause License                                                                          */
/* Copyright 2020 Supurloop Software LLC                                                         */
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
#include "ssfx509.h"
#include "ssfx509_int.h"
#include "ssfasn1.h"
#include "ssftls.h"
#include "ssfsha2.h"
#include "ssfecdsa.h"
#include "ssfrsa.h"
#include "ssfed25519.h"
#include "ssflms.h"
#include "ssfmldsa.h"
#include "ssfpem.h"

#if SSF_LMS_ENABLE || SSF_MLDSA_ENABLE || SSF_SLHDSA_ENABLE
/* id-shake256 (RFC 8702): 2.16.840.1.101.3.4.2.12, a CMS digest of HSS, ML-DSA and SLH-DSA */
static const uint8_t _SSFX509OidSHAKE256[] = {
    0x60u, 0x86u, 0x48u, 0x01u, 0x65u, 0x03u, 0x04u, 0x02u, 0x0Cu
};
#endif /* SSF_LMS_ENABLE || SSF_MLDSA_ENABLE || SSF_SLHDSA_ENABLE */
#if SSF_SLHDSA_ENABLE
/* id-shake128 (RFC 8702): 2.16.840.1.101.3.4.2.11, the SLH-DSA SHAKE 128 digest (RFC 9814 4) */
static const uint8_t _SSFX509OidSHAKE128[] = {
    0x60u, 0x86u, 0x48u, 0x01u, 0x65u, 0x03u, 0x04u, 0x02u, 0x0Bu
};
#endif /* SSF_SLHDSA_ENABLE */

/* --------------------------------------------------------------------------------------------- */
/* Returns true if digestOidOpt is absent or is exactly expectedOid, else false.                 */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFX509DigestAgrees(const uint8_t *digestOidOpt, uint32_t digestOidLen,
                                 const uint8_t *expectedOid, uint32_t expectedOidLen)
{
    SSF_REQUIRE((digestOidOpt != NULL) || (digestOidLen == 0u));
    SSF_REQUIRE(expectedOid != NULL);

    /* Is no digest algorithm given? */
    if ((digestOidOpt == NULL) || (digestOidLen == 0u))
    {
        /* Yes, nothing to disagree with */
        return true;
    }

    /* No, it must be the expected one */
    return _SSFX509OIDMatch(digestOidOpt, digestOidLen, expectedOid, expectedOidLen);
}

#if (_SSF_X509_RSA_PKCS1 == 1) || (_SSF_X509_RSA_PSS == 1)
/* --------------------------------------------------------------------------------------------- */
/* Returns the bit length of the big-endian magnitude num, whose first byte is not 0.            */
/* --------------------------------------------------------------------------------------------- */
static uint32_t _SSFX509BitLen(const uint8_t *num, uint32_t numLen)
{
    uint32_t bits;
    uint8_t top;

    SSF_REQUIRE(num != NULL);
    SSF_REQUIRE(numLen > 0u);
    SSF_REQUIRE(num[0] != 0u);

    bits = (numLen - 1u) * 8u;
    for (top = num[0]; top != 0u; top >>= 1) bits++;
    return bits;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if RSAPublicKey der has a large enough n and an odd e >= 3 that is not too wide. */
/* --------------------------------------------------------------------------------------------- */
bool _SSFX509RSAKeyPolicyOK(const uint8_t *der, uint32_t derLen)
{
    SSFASN1Cursor_t cursor;
    SSFASN1Cursor_t inner;
    SSFASN1Cursor_t next;
    const uint8_t *n;
    uint32_t nLen;
    const uint8_t *e;
    uint32_t eLen;

    SSF_REQUIRE(der != NULL);
    SSF_REQUIRE(derLen > 0u);

    cursor.buf = der;
    cursor.bufLen = derLen;
    if (!SSFASN1DecOpenConstructed(&cursor, SSF_ASN1_TAG_SEQUENCE, &inner, &next)) return false;
    if (!SSFASN1DecGetUInt(&inner, &n, &nLen, &inner)) return false;
    if (!SSFASN1DecGetUInt(&inner, &e, &eLen, &inner)) return false;

    /* SSFASN1DecGetUInt yields a minimal non-empty magnitude, so a leading 0x00 means zero */

    /* Is either value zero? */
    if ((nLen == 0u) || (eLen == 0u) || (n[0] == 0u) || (e[0] == 0u))
    {
        /* Yes, not a usable RSA key */
        return false;
    }
    /* No, is the modulus smaller than the configured minimum? */
    if (_SSFX509BitLen(n, nLen) < SSF_X509_CONFIG_RSA_MIN_BITS)
    {
        /* Yes, a key this short may be factorable */
        return false;
    }
    /* No, is the exponent even, or 1 (a signature that anyone can produce)? */
    if (((e[eLen - 1u] & 1u) == 0u) || ((eLen == 1u) && (e[0] < 3u)))
    {
        /* Yes, refuse it */
        return false;
    }
    /* No, is the exponent wider than the configured maximum? */
    if (_SSFX509BitLen(e, eLen) > SSF_X509_CONFIG_RSA_MAX_EXP_BITS)
    {
        /* Yes, the time to verify grows with its width, and a peer chooses it */
        return false;
    }
    /* No, the key meets the policy */
    return true;
}
#endif /* (_SSF_X509_RSA_PKCS1 == 1) || (_SSF_X509_RSA_PSS == 1) */

#if _SSF_X509_RSA_PKCS1 == 1
/* --------------------------------------------------------------------------------------------- */
/* Returns true if oid names SHA-256, SHA-384 or SHA-512 with *hashOut set, else false.          */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFX509HashFromOID(const uint8_t *oid, uint32_t oidLen, SSFRSAHash_t *hashOut)
{
    SSF_REQUIRE((oid != NULL) || (oidLen == 0u));
    SSF_REQUIRE(hashOut != NULL);

    /* Is the OID a supported SHA-2 hash? */
    if (_SSFX509OIDMatch(oid, oidLen, _SSFX509OidSHA256, sizeof(_SSFX509OidSHA256)))
    {
        /* Yes, SHA-256 */
        *hashOut = SSF_RSA_HASH_SHA256;
    }
    else if (_SSFX509OIDMatch(oid, oidLen, _SSFX509OidSHA384, sizeof(_SSFX509OidSHA384)))
    {
        /* Yes, SHA-384 */
        *hashOut = SSF_RSA_HASH_SHA384;
    }
    else if (_SSFX509OIDMatch(oid, oidLen, _SSFX509OidSHA512, sizeof(_SSFX509OidSHA512)))
    {
        /* Yes, SHA-512 */
        *hashOut = SSF_RSA_HASH_SHA512;
    }
    else
    {
        /* No */
        return false;
    }
    return true;
}
#endif /* _SSF_X509_RSA_PKCS1 == 1 */

/* --------------------------------------------------------------------------------------------- */
/* Returns the SHA-2 OID naming hashId with *lenOut set.                                         */
/* --------------------------------------------------------------------------------------------- */
static const uint8_t *_SSFX509OIDForHash(SSFRSAHash_t hashId, uint32_t *lenOut)
{
    SSF_REQUIRE((hashId > SSF_RSA_HASH_MIN) && (hashId < SSF_RSA_HASH_MAX));
    SSF_REQUIRE(lenOut != NULL);

    /* Is it SHA-384? */
    if (hashId == SSF_RSA_HASH_SHA384)
    {
        /* Yes */
        *lenOut = sizeof(_SSFX509OidSHA384);
        return _SSFX509OidSHA384;
    }
    /* No, is it SHA-512? */
    if (hashId == SSF_RSA_HASH_SHA512)
    {
        /* Yes */
        *lenOut = sizeof(_SSFX509OidSHA512);
        return _SSFX509OidSHA512;
    }
    /* No, SHA-256 */
    *lenOut = sizeof(_SSFX509OidSHA256);
    return _SSFX509OidSHA256;
}

/* --------------------------------------------------------------------------------------------- */
/* Digests data with the SHA-2 hash hashId selects into hash, setting *hashLenOut.               */
/* --------------------------------------------------------------------------------------------- */
static void _SSFX509Digest(SSFRSAHash_t hashId, const uint8_t *data, uint32_t dataLen,
                           uint8_t *hashOut, size_t hashSize, size_t *hashLenOut)
{
    SSF_REQUIRE((hashId > SSF_RSA_HASH_MIN) && (hashId < SSF_RSA_HASH_MAX));
    SSF_REQUIRE((data != NULL) || (dataLen == 0u));
    SSF_REQUIRE(hashOut != NULL);
    SSF_REQUIRE(hashSize >= SSF_SHA2_512_BYTE_SIZE);
    SSF_REQUIRE(hashLenOut != NULL);

    /* Is SHA-384 selected? */
    if (hashId == SSF_RSA_HASH_SHA384)
    {
        /* Yes */
        *hashLenOut = SSF_SHA2_384_BYTE_SIZE;
        SSFSHA384(data, dataLen, hashOut, SSF_SHA2_384_BYTE_SIZE);
    }
    /* No, is SHA-512 selected? */
    else if (hashId == SSF_RSA_HASH_SHA512)
    {
        /* Yes */
        *hashLenOut = SSF_SHA2_512_BYTE_SIZE;
        SSFSHA512(data, dataLen, hashOut, SSF_SHA2_512_BYTE_SIZE);
    }
    else
    {
        /* No, SHA-256 */
        *hashLenOut = SSF_SHA2_256_BYTE_SIZE;
        SSFSHA256(data, dataLen, hashOut, SSF_SHA2_256_BYTE_SIZE);
    }
}

#if SSF_MLDSA_ENABLE
/* --------------------------------------------------------------------------------------------- */
/* Returns true if oid names an enabled ML-DSA set, with paramOut and oidOut set, else false     */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFX509MLDSASet(const uint8_t *oid, uint32_t oidLen, SSFMLDSAParam_t *paramOut,
                             const uint8_t **oidOut)
{
    SSF_REQUIRE(oid != NULL);
    SSF_REQUIRE(paramOut != NULL);
    SSF_REQUIRE(oidOut != NULL);

#if SSF_MLDSA_CONFIG_ENABLE_44 == 1
    /* Is it id-ml-dsa-44? */
    if (_SSFX509OIDMatch(oid, oidLen, _SSFX509OidMLDSA44, sizeof(_SSFX509OidMLDSA44)))
    {
        /* Yes */
        *paramOut = SSF_MLDSA_PARAM_44;
        *oidOut = _SSFX509OidMLDSA44;
        return true;
    }
#endif /* SSF_MLDSA_CONFIG_ENABLE_44 */
#if SSF_MLDSA_CONFIG_ENABLE_65 == 1
    /* Is it id-ml-dsa-65? */
    if (_SSFX509OIDMatch(oid, oidLen, _SSFX509OidMLDSA65, sizeof(_SSFX509OidMLDSA65)))
    {
        /* Yes */
        *paramOut = SSF_MLDSA_PARAM_65;
        *oidOut = _SSFX509OidMLDSA65;
        return true;
    }
#endif /* SSF_MLDSA_CONFIG_ENABLE_65 */
#if SSF_MLDSA_CONFIG_ENABLE_87 == 1
    /* Is it id-ml-dsa-87? */
    if (_SSFX509OIDMatch(oid, oidLen, _SSFX509OidMLDSA87, sizeof(_SSFX509OidMLDSA87)))
    {
        /* Yes */
        *paramOut = SSF_MLDSA_PARAM_87;
        *oidOut = _SSFX509OidMLDSA87;
        return true;
    }
#endif /* SSF_MLDSA_CONFIG_ENABLE_87 */
    return false;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if no digest or one allowed for ML-DSA set p (RFC 9882 3.3 Table 1) is given     */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFX509MLDSADigestOk(SSFMLDSAParam_t p, const uint8_t *digestOidOpt,
                                  uint32_t digestOidLen)
{
    SSF_REQUIRE((p > SSF_MLDSA_PARAM_MIN) && (p < SSF_MLDSA_PARAM_MAX));
    SSF_REQUIRE((digestOidOpt != NULL) || (digestOidLen == 0u));

    /* Is no digest algorithm given, or one with 512 bits of output? */
    if ((digestOidOpt == NULL) || (digestOidLen == 0u) ||
        _SSFX509OIDMatch(digestOidOpt, digestOidLen, _SSFX509OidSHA512,
                         sizeof(_SSFX509OidSHA512)) ||
        _SSFX509OIDMatch(digestOidOpt, digestOidLen, _SSFX509OidSHAKE256,
                         sizeof(_SSFX509OidSHAKE256)))
    {
        /* Yes, suitable for every set */
        return true;
    }

    /* No, is it SHA-384? */
    if (_SSFX509OIDMatch(digestOidOpt, digestOidLen, _SSFX509OidSHA384, sizeof(_SSFX509OidSHA384)))
    {
        /* Yes, suitable for ML-DSA-44 and ML-DSA-65 */
        return (p != SSF_MLDSA_PARAM_87);
    }

    /* No, is it SHA-256? */
    if (_SSFX509OIDMatch(digestOidOpt, digestOidLen, _SSFX509OidSHA256, sizeof(_SSFX509OidSHA256)))
    {
        /* Yes, suitable for ML-DSA-44 only */
        return (p == SSF_MLDSA_PARAM_44);
    }
    return false;
}
#endif /* SSF_MLDSA_ENABLE */

#if SSF_SLHDSA_ENABLE
/* --------------------------------------------------------------------------------------------- */
/* Returns true if no digest or one allowed for SLH-DSA set p (RFC 9814 4) is given              */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFX509SLHDSADigestOk(SSFSLHDSAParam_t p, const uint8_t *digestOidOpt,
                                   uint32_t digestOidLen)
{
    size_t need;

    SSF_REQUIRE((p > SSF_SLHDSA_PARAM_MIN) && (p < SSF_SLHDSA_PARAM_MAX));
    SSF_REQUIRE((digestOidOpt != NULL) || (digestOidLen == 0u));

    need = SSFSLHDSAGetPKSize(p);
    /* Is no digest algorithm given, or one with 512 bits of output? */
    if ((digestOidOpt == NULL) || (digestOidLen == 0u) ||
        _SSFX509OIDMatch(digestOidOpt, digestOidLen, _SSFX509OidSHA512,
                         sizeof(_SSFX509OidSHA512)) ||
        _SSFX509OIDMatch(digestOidOpt, digestOidLen, _SSFX509OidSHAKE256,
                         sizeof(_SSFX509OidSHAKE256)))
    {
        /* Yes, suitable for every set (2n is at most 64) */
        return true;
    }

    /* No, is it SHA-384? */
    if (_SSFX509OIDMatch(digestOidOpt, digestOidLen, _SSFX509OidSHA384, sizeof(_SSFX509OidSHA384)))
    {
        /* Yes, suitable when 2n is at most 48 */
        return (need <= (size_t)SSF_SHA2_384_BYTE_SIZE);
    }

    /* No, is it SHA-256 or SHAKE128 (256 bits of output, RFC 8702)? */
    if (_SSFX509OIDMatch(digestOidOpt, digestOidLen, _SSFX509OidSHA256,
                         sizeof(_SSFX509OidSHA256)) ||
        _SSFX509OIDMatch(digestOidOpt, digestOidLen, _SSFX509OidSHAKE128,
                         sizeof(_SSFX509OidSHAKE128)))
    {
        /* Yes, suitable when 2n is 32 */
        return (need <= (size_t)SSF_SHA2_256_BYTE_SIZE);
    }
    /* No, unknown here */
    return false;
}
#endif /* SSF_SLHDSA_ENABLE */

/* --------------------------------------------------------------------------------------------- */
/* Decodes a DER SubjectPublicKeyInfo into keyOut; see ssfx509.md.                               */
/* --------------------------------------------------------------------------------------------- */
bool SSFX509DecodePubKeyDER(const uint8_t *der, uint32_t derLen, SSFX509PubKey_t *keyOut)
{
    SSFASN1Cursor_t cursor;
    SSFASN1Cursor_t next;

    SSF_REQUIRE(der != NULL);
    SSF_REQUIRE(keyOut != NULL);

    cursor.buf = der;
    cursor.bufLen = derLen;
    /* Is der anything but exactly one SubjectPublicKeyInfo? */
    if ((!_SSFX509ParseSPKI(&cursor, keyOut, &next)) || (!SSFASN1DecIsEmpty(&next)))
    {
        /* Yes */
        memset(keyOut, 0, sizeof(*keyOut));
        return false;
    }
    /* No */
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Decodes the one "PUBLIC KEY" PEM block into derBuf and keyOut; see ssfx509.md.                */
/* --------------------------------------------------------------------------------------------- */
bool SSFX509DecodePubKeyPEM(const char *pem, size_t pemLen, uint8_t *derBuf, size_t derBufSize,
                            SSFX509PubKey_t *keyOut)
{
    SSFPEMResult_t r;
    const char *label;
    size_t labelLen;
    size_t pos = 0;
    size_t keyPos = 0;
    size_t derLen;
    uint32_t keyBlocks = 0;

    SSF_REQUIRE(pem != NULL);
    SSF_REQUIRE(derBuf != NULL);
    SSF_REQUIRE(keyOut != NULL);

    memset(keyOut, 0, sizeof(*keyOut));

    /* Find the one "PUBLIC KEY" block; every block must be well formed */
    while (true)
    {
        size_t start = pos;

        r = SSFPEMDecodeNext(pem, pemLen, &pos, &label, &labelLen, NULL, 0, &derLen);
        if (r == SSF_PEM_END) break;
        if (r != SSF_PEM_BLOCK) return false;
        /* Is it a public key block? */
        if (SSFPEMLabelIs(label, labelLen, "PUBLIC KEY"))
        {
            /* Yes */
            keyPos = start;
            keyBlocks++;
        }
    }
    if (keyBlocks != 1u) return false;

    /* Decode it into derBuf and parse it there */
    pos = keyPos;
    if (SSFPEMDecodeNext(pem, pemLen, &pos, &label, &labelLen, derBuf, derBufSize, &derLen) !=
        SSF_PEM_BLOCK) return false;
#if SIZE_MAX > UINT32_MAX
    /* Is the DER longer than a uint32_t counts (then it cannot be a key)? */
    if (derLen > (size_t)UINT32_MAX) return false;
#endif
    return SSFX509DecodePubKeyDER(derBuf, (uint32_t)derLen, keyOut);
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if key's SubjectPublicKeyInfo algorithm OID is oid, else false.                  */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFX509KeyAlgIs(const SSFX509PubKey_t *key, const uint8_t *oid, uint32_t oidLen)
{
    SSF_REQUIRE(key != NULL);
    SSF_REQUIRE(oid != NULL);

    return _SSFX509OIDMatch(key->algOidRaw, key->algOidRawLen, oid, oidLen);
}

#if SSF_MLDSA_ENABLE
/* --------------------------------------------------------------------------------------------- */
/* Returns true if pkLen and sigLen are ML-DSA set p's key and signature sizes, else false.      */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFX509MLDSASizesOk(SSFMLDSAParam_t p, uint32_t pkLen, uint32_t sigLen)
{
    SSF_REQUIRE((p > SSF_MLDSA_PARAM_MIN) && (p < SSF_MLDSA_PARAM_MAX));

    /* Is it ML-DSA-44? */
    if (p == SSF_MLDSA_PARAM_44)
    {
        /* Yes */
        return (pkLen == SSF_MLDSA_44_PK_SIZE) && (sigLen == SSF_MLDSA_44_SIG_SIZE);
    }
    /* No, is it ML-DSA-65? */
    if (p == SSF_MLDSA_PARAM_65)
    {
        /* Yes */
        return (pkLen == SSF_MLDSA_65_PK_SIZE) && (sigLen == SSF_MLDSA_65_SIG_SIZE);
    }
    /* No, ML-DSA-87 */
    return (pkLen == SSF_MLDSA_87_PK_SIZE) && (sigLen == SSF_MLDSA_87_SIG_SIZE);
}
#endif /* SSF_MLDSA_ENABLE */

/* A signature to verify: the key, the signature and digest algorithms, the data and signature */
typedef struct
{
    const SSFX509PubKey_t *key;
    const uint8_t *sigAlgOidRaw;
    uint32_t sigAlgOidRawLen;
    const uint8_t *sigAlgParamsOpt;
    uint32_t sigAlgParamsLen;
    const uint8_t *digestAlgOidRawOpt;
    uint32_t digestAlgOidRawLen;
    const uint8_t *data;
    uint32_t dataLen;
    const uint8_t *sigOpt;
    uint32_t sigLen;
} _SSFX509SigCheck_t;

/* --------------------------------------------------------------------------------------------- */
/* Returns true if c's ECDSA signature with hash hashId verifies; sigOpt NULL skips the math.    */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFX509VerifyECDSA(const _SSFX509SigCheck_t *c, SSFRSAHash_t hashId)
{
    const SSFX509PubKey_t *key;
    SSFECCurve_t curve;
    const uint8_t *impliedOid;
    uint32_t impliedOidLen;
    uint8_t hash[SSF_SHA2_512_BYTE_SIZE];
    size_t hashLen;
    bool ok;

    SSF_REQUIRE(c != NULL);
    SSF_REQUIRE(c->key != NULL);
    SSF_REQUIRE((hashId == SSF_RSA_HASH_SHA256) || (hashId == SSF_RSA_HASH_SHA384));
    key = c->key;

    /* Is the key not an EC key or are parameters present (RFC 5758 3.2)? */
    if ((!_SSFX509KeyAlgIs(key, _SSFX509OidEcPubKey, sizeof(_SSFX509OidEcPubKey))) ||
        (c->sigAlgParamsLen != 0u))
    {
        /* Yes */
        SSF_TLS_TRACE_CERT_ERROR(_SSF_X509_TRACE_CTX,
            "VerifySig: ECDSA needs an id-ecPublicKey key and absent parameters");
        return false;
    }
    /* No, does a given digest algorithm differ from the one the signature algorithm implies? */
    impliedOid = _SSFX509OIDForHash(hashId, &impliedOidLen);
    if (!_SSFX509DigestAgrees(c->digestAlgOidRawOpt, c->digestAlgOidRawLen, impliedOid,
                              impliedOidLen))
    {
        /* Yes */
        SSF_TLS_TRACE_CERT_ERROR(_SSF_X509_TRACE_CTX,
            "VerifySig: digest algorithm disagrees with ECDSA signature algorithm");
        return false;
    }
    /* No */
    _SSFX509Digest(hashId, c->data, c->dataLen, hash, sizeof(hash), &hashLen);

#if SSF_EC_CONFIG_ENABLE_P256 == 1
    /* Is the key on P-256? */
    if (_SSFX509OIDMatch(key->ecCurveOidRaw, key->ecCurveOidRawLen, _SSFX509OidP256,
                         sizeof(_SSFX509OidP256)))
    {
        /* Yes, P-256 */
        curve = SSF_EC_CURVE_P256;
    }
    else
#endif
#if SSF_EC_CONFIG_ENABLE_P384 == 1
    /* Is the key on P-384? */
    if (_SSFX509OIDMatch(key->ecCurveOidRaw, key->ecCurveOidRawLen, _SSFX509OidP384,
                         sizeof(_SSFX509OidP384)))
    {
        /* Yes, P-384 */
        curve = SSF_EC_CURVE_P384;
    }
    else
#endif
    {
        /* No, unknown curve or one compiled out of this build; nothing to verify with */
        SSF_TLS_TRACE_CERT_ERROR(_SSF_X509_TRACE_CTX,
            "VerifySig: ECDSA key curve OID not recognized or not enabled (%lu bytes)",
            (unsigned long)key->ecCurveOidRawLen);
        return false;
    }

    /* Is it only checking? */
    if (c->sigOpt == NULL) return true;

    /* No, key's pubKey is the SEC 1 point; ssfecdsa truncates a long digest (RFC 5758 3.2) */
    ok = SSFECDSAVerify(curve, key->pubKey, (size_t)key->pubKeyLen, hash, hashLen, c->sigOpt,
                        (size_t)c->sigLen);
    SSF_TLS_TRACE_CERT_DEBUG(_SSF_X509_TRACE_CTX,
        "VerifySig: ECDSA curve=%d pubKeyLen=%lu sigLen=%lu -> %s", curve,
        (unsigned long)key->pubKeyLen, (unsigned long)c->sigLen, ok ? "OK" : "FAIL");
    return ok;
}

#if _SSF_X509_RSA_PKCS1 == 1
/* --------------------------------------------------------------------------------------------- */
/* Returns true if oid is RSA PKCS#1 v1.5, setting plain rsaEncryption and the OID's hash.       */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFX509RSAPKCS1Alg(const uint8_t *oid, uint32_t oidLen, bool *isRsaPlainOut,
                                SSFRSAHash_t *hashOut)
{
    SSF_REQUIRE(oid != NULL);
    SSF_REQUIRE(isRsaPlainOut != NULL);
    SSF_REQUIRE(hashOut != NULL);

    *isRsaPlainOut = false;
    /* Is it plain rsaEncryption, whose hash the digest algorithm names (RFC 3370 3.2)? */
    if (_SSFX509OIDMatch(oid, oidLen, _SSFX509OidRSA, sizeof(_SSFX509OidRSA)))
    {
        /* Yes, the hash is a placeholder until the digest algorithm names it */
        *isRsaPlainOut = true;
        *hashOut = SSF_RSA_HASH_SHA256;
        return true;
    }
    /* No, is it sha256WithRSAEncryption? */
    if (_SSFX509OIDMatch(oid, oidLen, _SSFX509OidRSAPKCS1SHA256,
                         sizeof(_SSFX509OidRSAPKCS1SHA256)))
    {
        /* Yes */
        *hashOut = SSF_RSA_HASH_SHA256;
        return true;
    }
    /* No, is it sha384WithRSAEncryption? */
    if (_SSFX509OIDMatch(oid, oidLen, _SSFX509OidRSAPKCS1SHA384,
                         sizeof(_SSFX509OidRSAPKCS1SHA384)))
    {
        /* Yes */
        *hashOut = SSF_RSA_HASH_SHA384;
        return true;
    }
    /* No, is it sha512WithRSAEncryption? */
    if (_SSFX509OIDMatch(oid, oidLen, _SSFX509OidRSAPKCS1SHA512,
                         sizeof(_SSFX509OidRSAPKCS1SHA512)))
    {
        /* Yes */
        *hashOut = SSF_RSA_HASH_SHA512;
        return true;
    }
    /* No */
    return false;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if c's RSA PKCS#1 v1.5 signature verifies; sigOpt NULL skips the math.           */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFX509VerifyRSAPKCS1(const _SSFX509SigCheck_t *c, bool isRsaPlain,
                                   SSFRSAHash_t hashId)
{
    const SSFX509PubKey_t *key;
    const uint8_t *impliedOid;
    uint32_t impliedOidLen;
    uint8_t hash[SSF_SHA2_512_BYTE_SIZE];
    size_t hashLen;
    bool ok;

    SSF_REQUIRE(c != NULL);
    SSF_REQUIRE(c->key != NULL);
    SSF_REQUIRE((c->sigAlgParamsOpt != NULL) || (c->sigAlgParamsLen == 0u));
    SSF_REQUIRE((hashId == SSF_RSA_HASH_SHA256) || (hashId == SSF_RSA_HASH_SHA384) ||
                (hashId == SSF_RSA_HASH_SHA512));
    key = c->key;

    /* Is the key not an rsaEncryption key? */
    if (!_SSFX509KeyAlgIs(key, _SSFX509OidRSA, sizeof(_SSFX509OidRSA)))
    {
        /* Yes */
        SSF_TLS_TRACE_CERT_ERROR(_SSF_X509_TRACE_CTX,
            "VerifySig: RSA PKCS#1 v1.5 needs an rsaEncryption key");
        return false;
    }
    /* No, are the parameters something other than absent or NULL (RFC 4055 5)? */
    if ((c->sigAlgParamsLen != 0u) &&
        ((c->sigAlgParamsLen != 2u) || (c->sigAlgParamsOpt[0] != 0x05u) ||
         (c->sigAlgParamsOpt[1] != 0x00u)))
    {
        /* Yes */
        SSF_TLS_TRACE_CERT_ERROR(_SSF_X509_TRACE_CTX,
            "VerifySig: RSA PKCS#1 v1.5 parameters must be NULL or absent (%lu bytes)",
            (unsigned long)c->sigAlgParamsLen);
        return false;
    }
    /* No, is it plain rsaEncryption? */
    if (isRsaPlain)
    {
        /* Yes, does the digest algorithm, which alone names the hash, name none supported? */
        if (!_SSFX509HashFromOID(c->digestAlgOidRawOpt, c->digestAlgOidRawLen, &hashId))
        {
            /* Yes */
            SSF_TLS_TRACE_CERT_ERROR(_SSF_X509_TRACE_CTX,
                "VerifySig: rsaEncryption needs a SHA-2 digest algorithm (%lu bytes given)",
                (unsigned long)c->digestAlgOidRawLen);
            return false;
        }
        /* No */
    }
    else
    {
        /* No, the OID names the hash; does a given digest algorithm differ from it? */
        impliedOid = _SSFX509OIDForHash(hashId, &impliedOidLen);
        if (!_SSFX509DigestAgrees(c->digestAlgOidRawOpt, c->digestAlgOidRawLen, impliedOid,
                                  impliedOidLen))
        {
            /* Yes */
            SSF_TLS_TRACE_CERT_ERROR(_SSF_X509_TRACE_CTX,
                "VerifySig: digest algorithm disagrees with RSA signature algorithm");
            return false;
        }
        /* No */
    }
    _SSFX509Digest(hashId, c->data, c->dataLen, hash, sizeof(hash), &hashLen);

    /* Does the RSA key fail the size and exponent policy? */
    if (!_SSFX509RSAKeyPolicyOK(key->pubKey, key->pubKeyLen))
    {
        /* Yes, refuse it even if the signature would verify */
        SSF_TLS_TRACE_CERT_ERROR(_SSF_X509_TRACE_CTX,
            "VerifySig: RSA key outside policy (min %u bits, odd e of 3 to %u bits)",
            (unsigned int)SSF_X509_CONFIG_RSA_MIN_BITS,
            (unsigned int)SSF_X509_CONFIG_RSA_MAX_EXP_BITS);
        return false;
    }
    /* No, is it only checking? */
    if (c->sigOpt == NULL) return true;

    /* No, verify with key's pubKey, the DER RSAPublicKey from the SPKI BIT STRING */
    ok = SSFRSAVerifyPKCS1(key->pubKey, (size_t)key->pubKeyLen, hashId, hash, hashLen,
                           c->sigOpt, (size_t)c->sigLen);
    SSF_TLS_TRACE_CERT_DEBUG(_SSF_X509_TRACE_CTX,
        "VerifySig: RSA-PKCS1 hash=%d pubKeyLen=%lu sigLen=%lu -> %s", hashId,
        (unsigned long)key->pubKeyLen, (unsigned long)c->sigLen, ok ? "OK" : "FAIL");
    return ok;
}
#endif /* _SSF_X509_RSA_PKCS1 == 1 */

#if _SSF_X509_RSA_PSS == 1
/* --------------------------------------------------------------------------------------------- */
/* Returns true if key's parameters allow an RSA-PSS signature with hash and saltLen.            */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFX509PSSKeyAllows(const SSFX509PubKey_t *key, SSFRSAHash_t hash, uint32_t saltLen)
{
    SSFRSAHash_t keyHash;
    uint32_t minSaltLen;

    SSF_REQUIRE(key != NULL);
    SSF_REQUIRE((key->algParams != NULL) || (key->algParamsLen == 0u));

    /* Is it an rsaEncryption key, or one without parameters (RFC 4055 3.3)? */
    if ((key->algParamsLen == 0u) ||
        (!_SSFX509KeyAlgIs(key, _SSFX509OidRSAPSS, sizeof(_SSFX509OidRSAPSS))))
    {
        /* Yes, it has no limits */
        return true;
    }
    /* No, do its parameters parse, with the same hash (so MGF too) and a salt no longer? */
    return ((_SSFX509ParsePSSParams(key->algParams, key->algParamsLen, &keyHash, &minSaltLen)) &&
            (keyHash == hash) && (saltLen >= minSaltLen));
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if c's RSA-PSS signature verifies; sigOpt NULL skips the math.                   */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFX509VerifyRSAPSS(const _SSFX509SigCheck_t *c)
{
    const SSFX509PubKey_t *key;
    SSFRSAHash_t hashId;
    uint32_t saltLen;
    const uint8_t *impliedOid;
    uint32_t impliedOidLen;
    uint8_t hash[SSF_SHA2_512_BYTE_SIZE];
    size_t hashLen;
    bool ok;

    SSF_REQUIRE(c != NULL);
    SSF_REQUIRE(c->key != NULL);
    key = c->key;

    /* Is the key neither rsaEncryption nor id-RSASSA-PSS (RFC 4055 1.2)? */
    if ((!_SSFX509KeyAlgIs(key, _SSFX509OidRSA, sizeof(_SSFX509OidRSA))) &&
        (!_SSFX509KeyAlgIs(key, _SSFX509OidRSAPSS, sizeof(_SSFX509OidRSAPSS))))
    {
        /* Yes */
        SSF_TLS_TRACE_CERT_ERROR(_SSF_X509_TRACE_CTX,
            "VerifySig: RSA-PSS needs an rsaEncryption or id-RSASSA-PSS key");
        return false;
    }
    /* No, are the RSASSA-PSS-params malformed or unsupported? */
    if (!_SSFX509ParsePSSParams(c->sigAlgParamsOpt, c->sigAlgParamsLen, &hashId, &saltLen))
    {
        /* Yes, never verify under substituted defaults */
        SSF_TLS_TRACE_CERT_ERROR(_SSF_X509_TRACE_CTX,
            "VerifySig: RSA-PSS parameters absent, malformed or unsupported");
        return false;
    }
    /* No, do the key's own parameters rule them out? */
    if (!_SSFX509PSSKeyAllows(key, hashId, saltLen))
    {
        /* Yes */
        SSF_TLS_TRACE_CERT_ERROR(_SSF_X509_TRACE_CTX,
            "VerifySig: RSA-PSS hash=%d saltLength %lu not allowed by the key's parameters", hashId,
            (unsigned long)saltLen);
        return false;
    }
    /* No, does a given digest algorithm differ from the hash the parameters select? */
    impliedOid = _SSFX509OIDForHash(hashId, &impliedOidLen);
    if (!_SSFX509DigestAgrees(c->digestAlgOidRawOpt, c->digestAlgOidRawLen, impliedOid,
                              impliedOidLen))
    {
        /* Yes */
        SSF_TLS_TRACE_CERT_ERROR(_SSF_X509_TRACE_CTX,
            "VerifySig: digest algorithm disagrees with RSA-PSS parameters");
        return false;
    }
    /* No */
    _SSFX509Digest(hashId, c->data, c->dataLen, hash, sizeof(hash), &hashLen);

    /* Is the salt length longer than the hash, which the verifier does not support? */
    if (saltLen > hashLen)
    {
        /* Yes, longer than the hash is never issued and is not accepted */
        SSF_TLS_TRACE_CERT_ERROR(_SSF_X509_TRACE_CTX,
            "VerifySig: RSA-PSS saltLength %lu exceeds hash length %u", (unsigned long)saltLen,
            (unsigned int)hashLen);
        return false;
    }
    /* No, does the RSA key fail the size and exponent policy? */
    if (!_SSFX509RSAKeyPolicyOK(key->pubKey, key->pubKeyLen))
    {
        /* Yes, refuse it even if the signature would verify */
        SSF_TLS_TRACE_CERT_ERROR(_SSF_X509_TRACE_CTX,
            "VerifySig: RSA key outside policy (min %u bits, odd e of 3 to %u bits)",
            (unsigned int)SSF_X509_CONFIG_RSA_MIN_BITS,
            (unsigned int)SSF_X509_CONFIG_RSA_MAX_EXP_BITS);
        return false;
    }
    /* No, is it only checking? */
    if (c->sigOpt == NULL) return true;

    /* No, verify the signature */
    ok = SSFRSAVerifyPSS(key->pubKey, (size_t)key->pubKeyLen, hashId, hash, hashLen,
                         (size_t)saltLen, c->sigOpt, (size_t)c->sigLen);
    SSF_TLS_TRACE_CERT_DEBUG(_SSF_X509_TRACE_CTX,
        "VerifySig: RSA-PSS hash=%d pubKeyLen=%lu sigLen=%lu -> %s", hashId,
        (unsigned long)key->pubKeyLen, (unsigned long)c->sigLen, ok ? "OK" : "FAIL");
    return ok;
}
#endif /* _SSF_X509_RSA_PSS == 1 */

/* --------------------------------------------------------------------------------------------- */
/* Returns true if c's Ed25519 signature verifies; sigOpt NULL skips the math.                   */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFX509VerifyEd25519(const _SSFX509SigCheck_t *c)
{
    const SSFX509PubKey_t *key;
    bool ok;

    SSF_REQUIRE(c != NULL);
    SSF_REQUIRE(c->key != NULL);
    key = c->key;

    /* Is the key not id-Ed25519 or are parameters present (RFC 8410 3)? */
    if ((!_SSFX509KeyAlgIs(key, _SSFX509OidEd25519, sizeof(_SSFX509OidEd25519))) ||
        (c->sigAlgParamsLen != 0u))
    {
        /* Yes */
        SSF_TLS_TRACE_CERT_ERROR(_SSF_X509_TRACE_CTX,
            "VerifySig: Ed25519 needs an id-Ed25519 key and absent parameters");
        return false;
    }
    /* No, is a given digest algorithm not SHA-512, its only pairing (RFC 8419)? */
    if (!_SSFX509DigestAgrees(c->digestAlgOidRawOpt, c->digestAlgOidRawLen, _SSFX509OidSHA512,
                              sizeof(_SSFX509OidSHA512)))
    {
        /* Yes */
        SSF_TLS_TRACE_CERT_ERROR(_SSF_X509_TRACE_CTX,
            "VerifySig: Ed25519 requires the SHA-512 digest algorithm");
        return false;
    }
    /* No, is the key or signature not the size Ed25519 defines? */
    if ((key->pubKeyLen != SSF_ED25519_PUB_KEY_SIZE) || (c->sigLen != SSF_ED25519_SIG_SIZE))
    {
        /* Yes, malformed */
        SSF_TLS_TRACE_CERT_ERROR(_SSF_X509_TRACE_CTX,
            "VerifySig: Ed25519 bad key/sig size (pubKey=%lu sig=%lu)",
            (unsigned long)key->pubKeyLen, (unsigned long)c->sigLen);
        return false;
    }
    /* No, is it only checking? */
    if (c->sigOpt == NULL) return true;

    /* No, verify the signature */
    ok = SSFEd25519Verify(key->pubKey, c->data, c->dataLen, c->sigOpt);
    SSF_TLS_TRACE_CERT_DEBUG(_SSF_X509_TRACE_CTX,
        "VerifySig: Ed25519 pubKeyLen=%lu sigLen=%lu -> %s",
        (unsigned long)key->pubKeyLen, (unsigned long)c->sigLen, ok ? "OK" : "FAIL");
    return ok;
}

#if SSF_LMS_ENABLE
/* --------------------------------------------------------------------------------------------- */
/* Returns true if c's HSS / LMS signature verifies; sigOpt NULL skips the math.                 */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFX509VerifyHSSLMS(const _SSFX509SigCheck_t *c)
{
    const SSFX509PubKey_t *key;
    const uint8_t *treeDigest;
    uint32_t treeDigestLen;
    bool ok;

    SSF_REQUIRE(c != NULL);
    SSF_REQUIRE(c->key != NULL);
    key = c->key;

    /* Is the key not HSS / LMS (with L and top LMS type) or are parameters present? */
    if ((!_SSFX509KeyAlgIs(key, _SSFX509OidHSSLMS, sizeof(_SSFX509OidHSSLMS))) ||
        (key->pubKeyLen < 8u) || (c->sigAlgParamsLen != 0u))
    {
        /* Yes */
        SSF_TLS_TRACE_CERT_ERROR(_SSF_X509_TRACE_CTX,
            "VerifySig: HSS/LMS needs an HSS/LMS key and absent parameters");
        return false;
    }
    /* No, is the tree's hash, the digest a CMS signer must name (RFC 9708 5), SHAKE256? */
    if ((((uint32_t)key->pubKey[4] << 24) | ((uint32_t)key->pubKey[5] << 16) |
         ((uint32_t)key->pubKey[6] << 8) | (uint32_t)key->pubKey[7]) >=
        SSF_LMS_SHAKE_M32_H5)
    {
        /* Yes, a SHAKE family LMS type (SHAKE_M32_H5 on) */
        treeDigest = _SSFX509OidSHAKE256;
        treeDigestLen = (uint32_t)sizeof(_SSFX509OidSHAKE256);
    }
    else
    {
        /* No, SHA-256 */
        treeDigest = _SSFX509OidSHA256;
        treeDigestLen = (uint32_t)sizeof(_SSFX509OidSHA256);
    }
    /* Does a given digest algorithm differ from the tree's hash? */
    if (!_SSFX509DigestAgrees(c->digestAlgOidRawOpt, c->digestAlgOidRawLen, treeDigest,
                              treeDigestLen))
    {
        /* Yes */
        SSF_TLS_TRACE_CERT_ERROR(_SSF_X509_TRACE_CTX,
            "VerifySig: digest algorithm is not the HSS/LMS tree's hash");
        return false;
    }
    /* No, is it only checking (ssflms checks types and lengths when verifying)? */
    if (c->sigOpt == NULL) return true;

    /* No; ssflms checks every type, length and level of the key and signature */
    ok = SSFLMSVerify(key->pubKey, (size_t)key->pubKeyLen, c->sigOpt, (size_t)c->sigLen,
                      c->data, (size_t)c->dataLen);
    SSF_TLS_TRACE_CERT_DEBUG(_SSF_X509_TRACE_CTX,
        "VerifySig: HSS/LMS pubKeyLen=%lu sigLen=%lu -> %s",
        (unsigned long)key->pubKeyLen, (unsigned long)c->sigLen, ok ? "OK" : "FAIL");
    return ok;
}
#endif /* SSF_LMS_ENABLE */

#if SSF_MLDSA_ENABLE
/* --------------------------------------------------------------------------------------------- */
/* Returns true if c's ML-DSA set signature (OID set) verifies; sigOpt NULL skips the math.      */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFX509VerifyMLDSA(const _SSFX509SigCheck_t *c, SSFMLDSAParam_t set,
                                const uint8_t *setOid)
{
    const SSFX509PubKey_t *key;
    bool ok;

    SSF_REQUIRE(c != NULL);
    SSF_REQUIRE(c->key != NULL);
    SSF_REQUIRE((set > SSF_MLDSA_PARAM_MIN) && (set < SSF_MLDSA_PARAM_MAX));
    SSF_REQUIRE(setOid != NULL);
    key = c->key;

    /* Is the key of another set or are parameters present (RFC 9881 2)? */
    if ((!_SSFX509KeyAlgIs(key, setOid, (uint32_t)sizeof(_SSFX509OidMLDSA44))) ||
        (c->sigAlgParamsLen != 0u))
    {
        /* Yes */
        SSF_TLS_TRACE_CERT_ERROR(_SSF_X509_TRACE_CTX,
            "VerifySig: ML-DSA needs a key of the same set and absent parameters");
        return false;
    }
    /* No, is a given digest algorithm unsuitable for the set (RFC 9882 3.3)? */
    if (!_SSFX509MLDSADigestOk(set, c->digestAlgOidRawOpt, c->digestAlgOidRawLen))
    {
        /* Yes */
        SSF_TLS_TRACE_CERT_ERROR(_SSF_X509_TRACE_CTX,
            "VerifySig: digest algorithm too weak for the ML-DSA set, or unknown");
        return false;
    }
    /* No, is the key or signature not the set's size? */
    if (!_SSFX509MLDSASizesOk(set, key->pubKeyLen, c->sigLen))
    {
        /* Yes */
        SSF_TLS_TRACE_CERT_ERROR(_SSF_X509_TRACE_CTX,
            "VerifySig: ML-DSA bad key/sig size (pubKey=%lu sig=%lu)",
            (unsigned long)key->pubKeyLen, (unsigned long)c->sigLen);
        return false;
    }
    /* No, is it only checking? */
    if (c->sigOpt == NULL) return true;

    /* No; pure ML-DSA with the empty context string */
    ok = SSFMLDSAVerify(set, key->pubKey, (size_t)key->pubKeyLen, c->data, (size_t)c->dataLen,
                        NULL, 0, c->sigOpt, (size_t)c->sigLen);
    SSF_TLS_TRACE_CERT_DEBUG(_SSF_X509_TRACE_CTX,
        "VerifySig: ML-DSA pubKeyLen=%lu sigLen=%lu -> %s",
        (unsigned long)key->pubKeyLen, (unsigned long)c->sigLen, ok ? "OK" : "FAIL");
    return ok;
}
#endif /* SSF_MLDSA_ENABLE */

#if SSF_SLHDSA_ENABLE
/* --------------------------------------------------------------------------------------------- */
/* Returns true if c's SLH-DSA set signature verifies; sigOpt NULL skips the math.               */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFX509VerifySLHDSA(const _SSFX509SigCheck_t *c, SSFSLHDSAParam_t set)
{
    const SSFX509PubKey_t *key;
    bool ok;

    SSF_REQUIRE(c != NULL);
    SSF_REQUIRE(c->key != NULL);
    SSF_REQUIRE(c->sigAlgOidRaw != NULL);
    key = c->key;

    /* Is the key of another set or are parameters present (RFC 9909 3)? */
    if ((!_SSFX509KeyAlgIs(key, c->sigAlgOidRaw, c->sigAlgOidRawLen)) ||
        (c->sigAlgParamsLen != 0u))
    {
        /* Yes */
        SSF_TLS_TRACE_CERT_ERROR(_SSF_X509_TRACE_CTX,
            "VerifySig: SLH-DSA needs a key of the same set and absent parameters");
        return false;
    }
    /* No, is a given digest algorithm too short for the set (RFC 9814 4)? */
    if (!_SSFX509SLHDSADigestOk(set, c->digestAlgOidRawOpt, c->digestAlgOidRawLen))
    {
        /* Yes */
        SSF_TLS_TRACE_CERT_ERROR(_SSF_X509_TRACE_CTX,
            "VerifySig: digest algorithm too short for the SLH-DSA set, or unknown");
        return false;
    }
    /* No, is the key or signature not the set's size? */
    if ((key->pubKeyLen != SSFSLHDSAGetPKSize(set)) || (c->sigLen != SSFSLHDSAGetSigSize(set)))
    {
        /* Yes */
        SSF_TLS_TRACE_CERT_ERROR(_SSF_X509_TRACE_CTX,
            "VerifySig: SLH-DSA bad key/sig size (pubKey=%lu sig=%lu)",
            (unsigned long)key->pubKeyLen, (unsigned long)c->sigLen);
        return false;
    }
    /* No, is it only checking? */
    if (c->sigOpt == NULL) return true;

    /* No; pure SLH-DSA with the empty context string */
    ok = SSFSLHDSAVerify(set, key->pubKey, (size_t)key->pubKeyLen, c->data, (size_t)c->dataLen,
                         NULL, 0, c->sigOpt, (size_t)c->sigLen);
    SSF_TLS_TRACE_CERT_DEBUG(_SSF_X509_TRACE_CTX,
        "VerifySig: SLH-DSA pubKeyLen=%lu sigLen=%lu -> %s",
        (unsigned long)key->pubKeyLen, (unsigned long)c->sigLen, ok ? "OK" : "FAIL");
    return ok;
}
#endif /* SSF_SLHDSA_ENABLE */

/* --------------------------------------------------------------------------------------------- */
/* Returns true if sig over data verifies with key; sigOpt NULL checks all but the math          */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFX509VerifySigKey(const SSFX509PubKey_t *key, const uint8_t *sigAlgOidRaw,
                                 uint32_t sigAlgOidRawLen, const uint8_t *sigAlgParamsOpt,
                                 uint32_t sigAlgParamsLen, const uint8_t *digestAlgOidRawOpt,
                                 uint32_t digestAlgOidRawLen, const uint8_t *data,
                                 uint32_t dataLen, const uint8_t *sigOpt, uint32_t sigLen)
{
    _SSFX509SigCheck_t c;
    bool isEcdsa256;
#if _SSF_X509_RSA_PKCS1 == 1
    bool isRsaPlain;
    SSFRSAHash_t hashId;
#endif /* _SSF_X509_RSA_PKCS1 == 1 */
#if SSF_MLDSA_ENABLE
    SSFMLDSAParam_t mldsaSet;
    const uint8_t *mldsaOid;
#endif /* SSF_MLDSA_ENABLE */
#if SSF_SLHDSA_ENABLE
    SSFSLHDSAParam_t slhdsaSet;
#endif /* SSF_SLHDSA_ENABLE */

    SSF_REQUIRE(key != NULL);
    SSF_REQUIRE(sigAlgOidRaw != NULL);
    SSF_REQUIRE((sigAlgParamsOpt != NULL) || (sigAlgParamsLen == 0u));
    SSF_REQUIRE((digestAlgOidRawOpt != NULL) || (digestAlgOidRawLen == 0u));
    SSF_REQUIRE((data != NULL) || (dataLen == 0u));

    /* Is the key empty (an untrusted issuer's key can reach here)? */
    if ((key->pubKey == NULL) || (key->pubKeyLen == 0u))
    {
        /* Yes, nothing to verify with; the verifiers would trap on it */
        SSF_TLS_TRACE_CERT_ERROR(_SSF_X509_TRACE_CTX, "VerifySig: empty public key");
        return false;
    }
    /* No, hand the key to the scheme the signature algorithm selects */
    c.key = key;
    c.sigAlgOidRaw = sigAlgOidRaw;
    c.sigAlgOidRawLen = sigAlgOidRawLen;
    c.sigAlgParamsOpt = sigAlgParamsOpt;
    c.sigAlgParamsLen = sigAlgParamsLen;
    c.digestAlgOidRawOpt = digestAlgOidRawOpt;
    c.digestAlgOidRawLen = digestAlgOidRawLen;
    c.data = data;
    c.dataLen = dataLen;
    c.sigOpt = sigOpt;
    c.sigLen = sigLen;

    isEcdsa256 = _SSFX509OIDMatch(sigAlgOidRaw, sigAlgOidRawLen, _SSFX509OidEcdsaSHA256,
                                  sizeof(_SSFX509OidEcdsaSHA256));
    /* Is it ECDSA with SHA-256 or SHA-384 (OID selects the hash, key the curve, RFC 5758)? */
    if ((isEcdsa256) ||
        (_SSFX509OIDMatch(sigAlgOidRaw, sigAlgOidRawLen, _SSFX509OidEcdsaSHA384,
                          sizeof(_SSFX509OidEcdsaSHA384))))
    {
        /* Yes */
        return _SSFX509VerifyECDSA(&c, isEcdsa256 ? SSF_RSA_HASH_SHA256 : SSF_RSA_HASH_SHA384);
    }

    /* Compiled out schemes fall through to the unsupported-algorithm rejection below */
#if _SSF_X509_RSA_PKCS1 == 1
    /* No, is it RSA PKCS#1 v1.5, by a hashed-with-RSA OID or plain rsaEncryption (RFC 3370 3.2)? */
    if (_SSFX509RSAPKCS1Alg(sigAlgOidRaw, sigAlgOidRawLen, &isRsaPlain, &hashId))
    {
        /* Yes */
        return _SSFX509VerifyRSAPKCS1(&c, isRsaPlain, hashId);
    }
#endif /* _SSF_X509_RSA_PKCS1 == 1 */

#if _SSF_X509_RSA_PSS == 1
    /* No, is it RSA-PSS, whose parameters select the hash and salt length (RFC 4055)? */
    if (_SSFX509OIDMatch(sigAlgOidRaw, sigAlgOidRawLen, _SSFX509OidRSAPSS,
                         sizeof(_SSFX509OidRSAPSS)))
    {
        /* Yes */
        return _SSFX509VerifyRSAPSS(&c);
    }
#endif /* _SSF_X509_RSA_PSS == 1 */

    /* No, is it Ed25519, which signs the data itself (RFC 8410)? */
    if (_SSFX509OIDMatch(sigAlgOidRaw, sigAlgOidRawLen, _SSFX509OidEd25519,
                         sizeof(_SSFX509OidEd25519)))
    {
        /* Yes */
        return _SSFX509VerifyEd25519(&c);
    }

#if SSF_LMS_ENABLE
    /* No, is it HSS / LMS, which signs the data itself (RFC 9802 7.1, RFC 9708 3)? */
    if (_SSFX509OIDMatch(sigAlgOidRaw, sigAlgOidRawLen, _SSFX509OidHSSLMS,
                         sizeof(_SSFX509OidHSSLMS)))
    {
        /* Yes */
        return _SSFX509VerifyHSSLMS(&c);
    }
#endif /* SSF_LMS_ENABLE */

#if SSF_MLDSA_ENABLE
    /* No, is it an enabled ML-DSA set, which signs the data itself (RFC 9881 3)? */
    if (_SSFX509MLDSASet(sigAlgOidRaw, sigAlgOidRawLen, &mldsaSet, &mldsaOid))
    {
        /* Yes */
        return _SSFX509VerifyMLDSA(&c, mldsaSet, mldsaOid);
    }
#endif /* SSF_MLDSA_ENABLE */

#if SSF_SLHDSA_ENABLE
    /* No, is it an SLH-DSA set of an enabled family, which signs the data itself (RFC 9909 4)? */
    if ((_SSFX509SLHDSAOid(sigAlgOidRaw, sigAlgOidRawLen, &slhdsaSet)) &&
        (((slhdsaSet < SSF_SLHDSA_PARAM_SHAKE_128S) && (SSF_SLHDSA_CONFIG_ENABLE_SHA2 == 1)) ||
         ((slhdsaSet >= SSF_SLHDSA_PARAM_SHAKE_128S) && (SSF_SLHDSA_CONFIG_ENABLE_SHAKE == 1))))
    {
        /* Yes */
        return _SSFX509VerifySLHDSA(&c, slhdsaSet);
    }
#endif /* SSF_SLHDSA_ENABLE */

    /* No */
    SSF_TLS_TRACE_CERT_ERROR(_SSF_X509_TRACE_CTX, "VerifySig: unsupported sigAlg OID (%lu bytes)",
                             (unsigned long)sigAlgOidRawLen);
    return false;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if sig over data verifies with key under sigAlg, else false.                     */
/* --------------------------------------------------------------------------------------------- */
bool SSFX509VerifySignatureKey(const SSFX509PubKey_t *key, const uint8_t *sigAlgOidRaw,
                               uint32_t sigAlgOidRawLen, const uint8_t *sigAlgParamsOpt,
                               uint32_t sigAlgParamsLen, const uint8_t *digestAlgOidRawOpt,
                               uint32_t digestAlgOidRawLen, const uint8_t *data,
                               uint32_t dataLen, const uint8_t *sig, uint32_t sigLen)
{
    SSF_REQUIRE(sig != NULL);

    return _SSFX509VerifySigKey(key, sigAlgOidRaw, sigAlgOidRawLen, sigAlgParamsOpt,
                                sigAlgParamsLen, digestAlgOidRawOpt, digestAlgOidRawLen, data,
                                dataLen, sig, sigLen);
}

/* --------------------------------------------------------------------------------------------- */
/* Sets keyOut to keyCert's public key; it points into keyCert's buffer.                         */
/* --------------------------------------------------------------------------------------------- */
static void _SSFX509KeyOfCert(const SSFX509Cert_t *keyCert, SSFX509PubKey_t *keyOut)
{
    SSF_REQUIRE(keyCert != NULL);
    SSF_REQUIRE(keyOut != NULL);

    keyOut->algOidRaw = keyCert->pubKeyAlgOidRaw;
    keyOut->algOidRawLen = keyCert->pubKeyAlgOidRawLen;
    keyOut->algParams = keyCert->pubKeyAlgParams;
    keyOut->algParamsLen = keyCert->pubKeyAlgParamsLen;
    keyOut->ecCurveOidRaw = keyCert->ecCurveOidRaw;
    keyOut->ecCurveOidRawLen = keyCert->ecCurveOidRawLen;
    keyOut->pubKey = keyCert->pubKey;
    keyOut->pubKeyLen = keyCert->pubKeyLen;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if sig over data verifies with keyCert's public key under sigAlg, else false.    */
/* --------------------------------------------------------------------------------------------- */
bool SSFX509VerifySignature(const SSFX509Cert_t *keyCert, const uint8_t *sigAlgOidRaw,
                            uint32_t sigAlgOidRawLen, const uint8_t *sigAlgParamsOpt,
                            uint32_t sigAlgParamsLen, const uint8_t *digestAlgOidRawOpt,
                            uint32_t digestAlgOidRawLen, const uint8_t *data, uint32_t dataLen,
                            const uint8_t *sig, uint32_t sigLen)
{
    SSFX509PubKey_t key;

    SSF_REQUIRE(sig != NULL);

    _SSFX509KeyOfCert(keyCert, &key);
    return _SSFX509VerifySigKey(&key, sigAlgOidRaw, sigAlgOidRawLen, sigAlgParamsOpt,
                                sigAlgParamsLen, digestAlgOidRawOpt, digestAlgOidRawLen, data,
                                dataLen, sig, sigLen);
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if SSFX509VerifySignature would pass every check but the signature math          */
/* --------------------------------------------------------------------------------------------- */
bool SSFX509CheckSignature(const SSFX509Cert_t *keyCert, const uint8_t *sigAlgOidRaw,
                           uint32_t sigAlgOidRawLen, const uint8_t *sigAlgParamsOpt,
                           uint32_t sigAlgParamsLen, const uint8_t *digestAlgOidRawOpt,
                           uint32_t digestAlgOidRawLen, uint32_t sigLen)
{
    static const uint8_t none[1] = { 0u };   /* The hashes want a pointer, even to no data */
    SSFX509PubKey_t key;

    SSF_REQUIRE(keyCert != NULL);
    SSF_REQUIRE(sigAlgOidRaw != NULL);
    SSF_REQUIRE((sigAlgParamsOpt != NULL) || (sigAlgParamsLen == 0u));
    SSF_REQUIRE((digestAlgOidRawOpt != NULL) || (digestAlgOidRawLen == 0u));

    _SSFX509KeyOfCert(keyCert, &key);
    return _SSFX509VerifySigKey(&key, sigAlgOidRaw, sigAlgOidRawLen, sigAlgParamsOpt,
                                sigAlgParamsLen, digestAlgOidRawOpt, digestAlgOidRawLen, none, 0u,
                                NULL, sigLen);
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if cert's signature over its TBS verifies with issuer's public key, else false.  */
/* --------------------------------------------------------------------------------------------- */
bool SSFX509VerifyCertSignature(const SSFX509Cert_t *cert, const SSFX509Cert_t *issuer)
{
    SSF_REQUIRE(cert != NULL);
    SSF_REQUIRE(issuer != NULL);
    SSF_REQUIRE(cert->tbsRaw != NULL);
    SSF_REQUIRE(cert->signature != NULL);

    /* The signed TBS copy of the algorithm identifier is the one that selects the scheme */
    return SSFX509VerifySignature(issuer, cert->sigAlgOidRaw, cert->sigAlgOidRawLen,
                                  cert->sigAlgParams, cert->sigAlgParamsLen, NULL, 0u, cert->tbsRaw,
                                  cert->tbsRawLen, cert->signature, cert->signatureLen);
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if cert's AKID and issuer's SKID match or either is absent, else false.          */
/* --------------------------------------------------------------------------------------------- */
bool SSFX509CheckSKIDAKID(const SSFX509Cert_t *cert, const SSFX509Cert_t *issuer)
{
    SSF_REQUIRE(cert != NULL);
    SSF_REQUIRE(issuer != NULL);

    /* Is cert's AKID absent? */
    if ((cert->akid == NULL) || (cert->akidLen == 0u))
    {
        /* Yes, nothing to compare */
        return true;
    }
    /* No, is issuer's SKID absent? */
    if ((issuer->skid == NULL) || (issuer->skidLen == 0u))
    {
        /* Yes, nothing to compare */
        return true;
    }
    /* No, they must be identical */
    if (cert->akidLen != issuer->skidLen) return false;
    return (memcmp(cert->akid, issuer->skid, cert->akidLen) == 0);
}
