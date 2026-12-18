/* --------------------------------------------------------------------------------------------- */
/* Small System Framework                                                                        */
/*                                                                                               */
/* ssfx509.c                                                                                     */
/* Provides X.509 v3 certificate parsing implementation (RFC 5280).                              */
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
#include "ssfasn1.h"
#include "ssftls.h"
#include "ssfsha2.h"
#include "ssfecdsa.h"
#include "ssfrsa.h"
#include "ssfed25519.h"
#include "ssflms.h"
#include "ssfmldsa.h"
#include "ssfpem.h"
#include "ssfstr.h"
#include "ssfutf8.h"

#if SSF_X509_CONFIG_RSA_MIN_BITS < 1024u
#error SSF_X509_CONFIG_RSA_MIN_BITS must be >= 1024.
#endif
#if SSF_X509_CONFIG_RSA_MIN_BITS < SSF_RSA_CONFIG_VERIFY_MIN_BITS
#error SSF_X509_CONFIG_RSA_MIN_BITS must be >= SSF_RSA_CONFIG_VERIFY_MIN_BITS.
#endif
#if (SSF_X509_CONFIG_RSA_MAX_EXP_BITS < 17u) || (SSF_X509_CONFIG_RSA_MAX_EXP_BITS > 256u)
#error SSF_X509_CONFIG_RSA_MAX_EXP_BITS must be 17..256.
#endif
#if (SSF_X509_CONFIG_MAX_CHAIN_DEPTH < 1u) || (SSF_X509_CONFIG_MAX_CHAIN_DEPTH > 255u)
#error SSF_X509_CONFIG_MAX_CHAIN_DEPTH must be 1 to 255 (chain lengths are uint8_t).
#endif
/* The certificate struct counts these in uint8_t: above 255 a count wraps */
#if (SSF_X509_CONFIG_MAX_EXTENSIONS < 1u) || (SSF_X509_CONFIG_MAX_EXTENSIONS > 255u)
#error SSF_X509_CONFIG_MAX_EXTENSIONS must be 1 to 255.
#endif
#if (SSF_X509_CONFIG_MAX_SAN_ENTRIES < 1u) || (SSF_X509_CONFIG_MAX_SAN_ENTRIES > 255u)
#error SSF_X509_CONFIG_MAX_SAN_ENTRIES must be 1 to 255.
#endif
#if (SSF_X509_CONFIG_MAX_NAME_CONSTRAINTS < 1u) || (SSF_X509_CONFIG_MAX_NAME_CONSTRAINTS > 255u)
#error SSF_X509_CONFIG_MAX_NAME_CONSTRAINTS must be 1 to 255.
#endif

/* Failed signature checks, against issuers sent or trust anchors, after which a chain's search  */
/* ends: each costs a signature check, and a peer needs no trusted key to cause them             */
#define _SSF_X509_MAX_FAILED_CHECKS (8u)

/* RSA signature schemes this build verifies (each also needs an RSA key size enabled) */
#if (SSF_RSA_ANY_ENABLED == 1) && (SSF_RSA_CONFIG_ENABLE_PKCS1_V15 == 1)
#define _SSF_X509_RSA_PKCS1 (1u)
#else
#define _SSF_X509_RSA_PKCS1 (0u)
#endif
#if (SSF_RSA_ANY_ENABLED == 1) && (SSF_RSA_CONFIG_ENABLE_PSS == 1)
#define _SSF_X509_RSA_PSS (1u)
#else
#define _SSF_X509_RSA_PSS (0u)
#endif

#if SSF_TLS_CONFIG_ENABLE_TRACE == 1
/* Module-scope trace context for chain verification, installed by SSFX509SetTraceCtx() */
static SSFTLSTraceCtx_t _ssfx509TraceCtx;
#define _SSF_X509_TRACE_CTX (&_ssfx509TraceCtx)

/* Caller trace callback that _SSFX509TraceAdapter() forwards each message to */
static void (*_ssfx509TraceFn)(int, int, const char *, void *);
#else
/* Tracing compiled out: the trace macros discard this NULL context */
#define _SSF_X509_TRACE_CTX ((SSFTLSTraceCtx_t *)NULL)
#endif

#if SSF_TLS_CONFIG_ENABLE_TRACE == 1
/* --------------------------------------------------------------------------------------------- */
/* Delivers a trace message to the installed int-signature callback.                             */
/* --------------------------------------------------------------------------------------------- */
static void _SSFX509TraceAdapter(SSFTLSTraceLevel_t level, SSFTLSTraceCategory_t category,
                                 const char *msgStr, void *userCtxOpt)
{
    SSF_REQUIRE(level <= SSF_TLS_TRACE_DEBUG);
    SSF_REQUIRE(category <= SSF_TLS_TRACE_ALERT);
    SSF_REQUIRE(msgStr != NULL);
    SSF_REQUIRE(_ssfx509TraceFn != NULL);

    _ssfx509TraceFn((int)level, (int)category, msgStr, userCtxOpt);
}

/* --------------------------------------------------------------------------------------------- */
/* Installs the module-wide verification trace callback; a NULL fnOpt disables tracing.          */
/* --------------------------------------------------------------------------------------------- */
void SSFX509SetTraceCtx(void (*fnOpt)(int, int, const char *, void *), void *userCtxOpt)
{
    _ssfx509TraceFn = fnOpt;
    _ssfx509TraceCtx.fn = (fnOpt != NULL) ? _SSFX509TraceAdapter : NULL;
    _ssfx509TraceCtx.userCtx = userCtxOpt;
}
#endif /* SSF_TLS_CONFIG_ENABLE_TRACE */

/* --------------------------------------------------------------------------------------------- */
/* OID constant tables (raw DER-encoded content bytes)                                           */
/* --------------------------------------------------------------------------------------------- */

/* DN attribute OIDs (2.5.4.x) */
static const uint8_t _SSFX509OidCN[]  = { 0x55u, 0x04u, 0x03u }; /* 2.5.4.3 commonName */
static const uint8_t _SSFX509OidEmailAddress[] = {                 /* 1.2.840.113549.1.9.1 */
    0x2Au, 0x86u, 0x48u, 0x86u, 0xF7u, 0x0Du, 0x01u, 0x09u, 0x01u
};
static const uint8_t _SSFX509OidC[]   = { 0x55u, 0x04u, 0x06u }; /* 2.5.4.6 countryName */
static const uint8_t _SSFX509OidL[]   = { 0x55u, 0x04u, 0x07u }; /* 2.5.4.7 localityName */
static const uint8_t _SSFX509OidST[]  = { 0x55u, 0x04u, 0x08u }; /* 2.5.4.8 stateOrProvinceName */
static const uint8_t _SSFX509OidO[]   = { 0x55u, 0x04u, 0x0Au }; /* 2.5.4.10 organizationName */
/* 2.5.4.11 organizationalUnitName */
static const uint8_t _SSFX509OidOU[] = { 0x55u, 0x04u, 0x0Bu };

/* Algorithm OIDs */
static const uint8_t _SSFX509OidEcPubKey[] = { 0x2Au, 0x86u, 0x48u, 0xCEu, 0x3Du, 0x02u, 0x01u };
static const uint8_t _SSFX509OidRSA[] = {
    0x2Au, 0x86u, 0x48u, 0x86u, 0xF7u, 0x0Du, 0x01u, 0x01u, 0x01u
};
static const uint8_t _SSFX509OidP256[] = { 0x2Au, 0x86u, 0x48u, 0xCEu, 0x3Du, 0x03u, 0x01u, 0x07u };
static const uint8_t _SSFX509OidEcdsaSHA256[] = {
    0x2Au, 0x86u, 0x48u, 0xCEu, 0x3Du, 0x04u, 0x03u, 0x02u
};

/* P-384 curve: 1.3.132.0.34 */
static const uint8_t _SSFX509OidP384[] = { 0x2Bu, 0x81u, 0x04u, 0x00u, 0x22u };

/* ecdsa-with-SHA384: 1.2.840.10045.4.3.3 */
static const uint8_t _SSFX509OidEcdsaSHA384[] = {
    0x2Au, 0x86u, 0x48u, 0xCEu, 0x3Du, 0x04u, 0x03u, 0x03u
};

/* sha256WithRSAEncryption: 1.2.840.113549.1.1.11 */
static const uint8_t _SSFX509OidRSAPKCS1SHA256[] = {
    0x2Au, 0x86u, 0x48u, 0x86u, 0xF7u, 0x0Du, 0x01u, 0x01u, 0x0Bu
};

/* sha384WithRSAEncryption: 1.2.840.113549.1.1.12 */
static const uint8_t _SSFX509OidRSAPKCS1SHA384[] = {
    0x2Au, 0x86u, 0x48u, 0x86u, 0xF7u, 0x0Du, 0x01u, 0x01u, 0x0Cu
};

/* sha512WithRSAEncryption: 1.2.840.113549.1.1.13 */
static const uint8_t _SSFX509OidRSAPKCS1SHA512[] = {
    0x2Au, 0x86u, 0x48u, 0x86u, 0xF7u, 0x0Du, 0x01u, 0x01u, 0x0Du
};

/* id-RSASSA-PSS: 1.2.840.113549.1.1.10 */
static const uint8_t _SSFX509OidRSAPSS[] = {
    0x2Au, 0x86u, 0x48u, 0x86u, 0xF7u, 0x0Du, 0x01u, 0x01u, 0x0Au
};

/* id-alg-hss-lms-hashsig (RFC 9708 3, RFC 9802 4.1): 1.2.840.113549.1.9.16.3.17, for both the */
/* SPKI and signature algorithm, no parameters                                                  */
static const uint8_t _SSFX509OidHSSLMS[] = {
    0x2Au, 0x86u, 0x48u, 0x86u, 0xF7u, 0x0Du, 0x01u, 0x09u, 0x10u, 0x03u, 0x11u
};
#if SSF_LMS_ENABLE || SSF_MLDSA_ENABLE || SSF_SLHDSA_ENABLE
/* id-shake256 (RFC 8702): 2.16.840.1.101.3.4.2.12, the CMS digest of the SHAKE HSS families */
/* and one of ML-DSA's (RFC 9882 3.3) and SLH-DSA's (RFC 9814 4)                              */
static const uint8_t _SSFX509OidSHAKE256[] = {
    0x60u, 0x86u, 0x48u, 0x01u, 0x65u, 0x03u, 0x04u, 0x02u, 0x0Cu
};
#endif /* SSF_LMS_ENABLE || SSF_MLDSA_ENABLE || SSF_SLHDSA_ENABLE */
#if SSF_SLHDSA_ENABLE
/* id-shake128 (RFC 8702): 2.16.840.1.101.3.4.2.11, the CMS digest of the SLH-DSA SHAKE 128 sets */
/* (RFC 9814 4)                                                                                 */
static const uint8_t _SSFX509OidSHAKE128[] = {
    0x60u, 0x86u, 0x48u, 0x01u, 0x65u, 0x03u, 0x04u, 0x02u, 0x0Bu
};
#endif /* SSF_SLHDSA_ENABLE */
/* id-ml-dsa-44 / 65 / 87 (RFC 9881 2): 2.16.840.1.101.3.4.3.17 / .18 / .19, each for both the */
/* SPKI and signature algorithm, no parameters                                                  */
static const uint8_t _SSFX509OidMLDSA44[] = {
    0x60u, 0x86u, 0x48u, 0x01u, 0x65u, 0x03u, 0x04u, 0x03u, 0x11u
};
static const uint8_t _SSFX509OidMLDSA65[] = {
    0x60u, 0x86u, 0x48u, 0x01u, 0x65u, 0x03u, 0x04u, 0x03u, 0x12u
};
static const uint8_t _SSFX509OidMLDSA87[] = {
    0x60u, 0x86u, 0x48u, 0x01u, 0x65u, 0x03u, 0x04u, 0x03u, 0x13u
};
/* id-slh-dsa-sha2-128s .. id-slh-dsa-shake-256f (RFC 9909 3): 2.16.840.1.101.3.4.3.20 .. .31, */
/* in SSFSLHDSAParam_t order, each for both the SPKI and signature algorithm, no parameters;     */
/* they differ only in the last byte, _SSF_X509_SLHDSA_OID_FIRST + the set                       */
static const uint8_t _SSFX509OidSLHDSAPrefix[] = {
    0x60u, 0x86u, 0x48u, 0x01u, 0x65u, 0x03u, 0x04u, 0x03u
};
#define _SSF_X509_SLHDSA_OID_FIRST (0x14u)
#define _SSF_X509_SLHDSA_OID_LEN (sizeof(_SSFX509OidSLHDSAPrefix) + 1u)
/* id-Ed25519 (RFC 8410): 1.3.101.112, for both the SPKI and signature algorithm, no parameters */
static const uint8_t _SSFX509OidEd25519[] = { 0x2Bu, 0x65u, 0x70u };

/* id-sha256: 2.16.840.1.101.3.4.2.1 (RFC 4055 hash algorithm OIDs follow) */
static const uint8_t _SSFX509OidSHA256[] = {
    0x60u, 0x86u, 0x48u, 0x01u, 0x65u, 0x03u, 0x04u, 0x02u, 0x01u
};
/* id-sha384: 2.16.840.1.101.3.4.2.2 */
static const uint8_t _SSFX509OidSHA384[] = {
    0x60u, 0x86u, 0x48u, 0x01u, 0x65u, 0x03u, 0x04u, 0x02u, 0x02u
};
/* id-sha512: 2.16.840.1.101.3.4.2.3 */
static const uint8_t _SSFX509OidSHA512[] = {
    0x60u, 0x86u, 0x48u, 0x01u, 0x65u, 0x03u, 0x04u, 0x02u, 0x03u
};
#if _SSF_X509_RSA_PSS == 1
/* id-mgf1: 1.2.840.113549.1.1.8 */
static const uint8_t _SSFX509OidMGF1[] = {
    0x2Au, 0x86u, 0x48u, 0x86u, 0xF7u, 0x0Du, 0x01u, 0x01u, 0x08u
};
#endif /* _SSF_X509_RSA_PSS == 1 */

/* id-kp-serverAuth: 1.3.6.1.5.5.7.3.1 (RFC 5280 Section 4.2.1.12 EKU OIDs follow) */
static const uint8_t _SSFX509OidEkuServerAuth[] = {
    0x2Bu, 0x06u, 0x01u, 0x05u, 0x05u, 0x07u, 0x03u, 0x01u
};
/* id-kp-clientAuth: 1.3.6.1.5.5.7.3.2 */
static const uint8_t _SSFX509OidEkuClientAuth[] = {
    0x2Bu, 0x06u, 0x01u, 0x05u, 0x05u, 0x07u, 0x03u, 0x02u
};
/* id-kp-codeSigning: 1.3.6.1.5.5.7.3.3 */
static const uint8_t _SSFX509OidEkuCodeSigning[] = {
    0x2Bu, 0x06u, 0x01u, 0x05u, 0x05u, 0x07u, 0x03u, 0x03u
};
/* id-kp-emailProtection: 1.3.6.1.5.5.7.3.4 */
static const uint8_t _SSFX509OidEkuEmailProtection[] = {
    0x2Bu, 0x06u, 0x01u, 0x05u, 0x05u, 0x07u, 0x03u, 0x04u
};
/* anyExtendedKeyUsage: 2.5.29.37.0 */
static const uint8_t _SSFX509OidEkuAny[] = { 0x55u, 0x1Du, 0x25u, 0x00u };

/* Extension OIDs (2.5.29.x) */
static const uint8_t _SSFX509OidBasicConstraints[] = { 0x55u, 0x1Du, 0x13u }; /* 2.5.29.19 */
static const uint8_t _SSFX509OidKeyUsage[]         = { 0x55u, 0x1Du, 0x0Fu }; /* 2.5.29.15 */
static const uint8_t _SSFX509OidSAN[]              = { 0x55u, 0x1Du, 0x11u }; /* 2.5.29.17 */
static const uint8_t _SSFX509OidSKID[]             = { 0x55u, 0x1Du, 0x0Eu }; /* 2.5.29.14 */
static const uint8_t _SSFX509OidAKID[]             = { 0x55u, 0x1Du, 0x23u }; /* 2.5.29.35 */
static const uint8_t _SSFX509OidEKU[]              = { 0x55u, 0x1Du, 0x25u }; /* 2.5.29.37 */
static const uint8_t _SSFX509OidNameConstraints[]  = { 0x55u, 0x1Du, 0x1Eu }; /* 2.5.29.30 */

/* --------------------------------------------------------------------------------------------- */
/* Returns true if raw OID a equals raw OID b, else false.                                       */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFX509OIDMatch(const uint8_t *a, uint32_t aLen, const uint8_t *b, uint32_t bLen)
{
    SSF_REQUIRE((a != NULL) || (aLen == 0u));
    SSF_REQUIRE((b != NULL) || (bLen == 0u));

    if (aLen != bLen) return false;
    return (memcmp(a, b, aLen) == 0);
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if a and b hold len equal bytes ignoring ASCII case; NUL is an ordinary byte.    */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFX509MemEqI(const uint8_t *a, const uint8_t *b, uint32_t len)
{
    uint32_t k;

    SSF_REQUIRE((a != NULL) || (len == 0u));
    SSF_REQUIRE((b != NULL) || (len == 0u));

    for (k = 0; k < len; k++)
    {
        /* Do the bytes differ even after ASCII case folding? */
        if (SSFStrCharToLower((char)a[k]) != SSFStrCharToLower((char)b[k]))
        {
            /* Yes */
            return false;
        }
        /* No */
    }
    return true;
}

#if _SSF_X509_RSA_PSS == 1
/* --------------------------------------------------------------------------------------------- */
/* Returns true if cursor holds exactly one SHA-2 AlgorithmIdentifier, setting *hashOut.         */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFX509PSSHashAlgId(const SSFASN1Cursor_t *cursor, SSFRSAHash_t *hashOut)
{
    SSFASN1Cursor_t algIdInner;
    SSFASN1Cursor_t after;
    const uint8_t *oidRaw;
    uint32_t oidRawLen;

    SSF_REQUIRE(cursor != NULL);
    SSF_REQUIRE(hashOut != NULL);

    /* Is it malformed: not one AlgorithmIdentifier SEQUENCE starting with an OID? */
    if ((!SSFASN1DecOpenConstructed(cursor, SSF_ASN1_TAG_SEQUENCE, &algIdInner, &after)) ||
        (!SSFASN1DecIsEmpty(&after)) ||
        (!SSFASN1DecGetOIDRaw(&algIdInner, &oidRaw, &oidRawLen, &algIdInner)))
    {
        /* Yes */
        return false;
    }
    /* No, are parameters present that are anything other than a lone NULL? */
    if ((!SSFASN1DecIsEmpty(&algIdInner)) &&
        ((!SSFASN1DecGetNull(&algIdInner, &algIdInner)) || (!SSFASN1DecIsEmpty(&algIdInner))))
    {
        /* Yes */
        return false;
    }
    /* No, absent or NULL; is the OID a supported SHA-2 hash? */
    if (_SSFX509OIDMatch(oidRaw, oidRawLen, _SSFX509OidSHA256, sizeof(_SSFX509OidSHA256)))
    {
        /* Yes, SHA-256 */
        *hashOut = SSF_RSA_HASH_SHA256;
    }
    else if (_SSFX509OIDMatch(oidRaw, oidRawLen, _SSFX509OidSHA384, sizeof(_SSFX509OidSHA384)))
    {
        /* Yes, SHA-384 */
        *hashOut = SSF_RSA_HASH_SHA384;
    }
    else if (_SSFX509OIDMatch(oidRaw, oidRawLen, _SSFX509OidSHA512, sizeof(_SSFX509OidSHA512)))
    {
        /* Yes, SHA-512 */
        *hashOut = SSF_RSA_HASH_SHA512;
    }
    else
    {
        /* No, SHA-1 or unknown */
        return false;
    }
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if paramsOpt are supported RSASSA-PSS-params (RFC 4055 3.1), setting hash/salt.  */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFX509ParsePSSParams(const uint8_t *paramsOpt, uint32_t paramsLen,
                                   SSFRSAHash_t *hashOut, uint32_t *saltLenOut)
{
    SSFASN1Cursor_t cursor;
    SSFASN1Cursor_t seqInner;
    SSFASN1Cursor_t fieldInner;
    SSFASN1Cursor_t mgfInner;
    SSFASN1Cursor_t after;
    const uint8_t *oidRaw;
    uint32_t oidRawLen;
    SSFRSAHash_t mgfHash;
    uint64_t val;
    uint16_t tag;

    SSF_REQUIRE((paramsOpt != NULL) || (paramsLen == 0u));
    SSF_REQUIRE(hashOut != NULL);
    SSF_REQUIRE(saltLenOut != NULL);

    /* Are the parameters absent? */
    if ((paramsOpt == NULL) || (paramsLen == 0u))
    {
        /* Yes, the RFC 4055 defaults select SHA-1, which is not supported */
        return false;
    }
    /* No, are they anything but exactly one SEQUENCE? */
    cursor.buf = paramsOpt;
    cursor.bufLen = paramsLen;
    if ((!SSFASN1DecOpenConstructed(&cursor, SSF_ASN1_TAG_SEQUENCE, &seqInner, &after)) ||
        (!SSFASN1DecIsEmpty(&after)))
    {
        /* Yes */
        return false;
    }
    /* No */

    /* Is [0] hashAlgorithm absent or not a supported SHA-2 hash (its default SHA-1 is not)? */
    if ((!SSFASN1DecOpenConstructed(&seqInner, SSF_ASN1_CONTEXT_EXPLICIT(0), &fieldInner,
                                    &seqInner)) || (!_SSFX509PSSHashAlgId(&fieldInner, hashOut)))
    {
        /* Yes */
        return false;
    }
    /* No */

    /* Is [1] maskGenAlgorithm absent or not MGF1 over that same hash (MGF1-SHA-1 default)? */
    if ((!SSFASN1DecOpenConstructed(&seqInner, SSF_ASN1_CONTEXT_EXPLICIT(1), &fieldInner,
                                    &seqInner)) ||
        (!SSFASN1DecOpenConstructed(&fieldInner, SSF_ASN1_TAG_SEQUENCE, &mgfInner, &after)) ||
        (!SSFASN1DecIsEmpty(&after)) ||
        (!SSFASN1DecGetOIDRaw(&mgfInner, &oidRaw, &oidRawLen, &mgfInner)) ||
        (!_SSFX509OIDMatch(oidRaw, oidRawLen, _SSFX509OidMGF1, sizeof(_SSFX509OidMGF1))) ||
        (!_SSFX509PSSHashAlgId(&mgfInner, &mgfHash)) || (mgfHash != *hashOut))
    {
        /* Yes */
        return false;
    }
    /* No */

    *saltLenOut = 20u;

    /* Is [2] saltLength present? */
    if ((SSFASN1DecPeekTag(&seqInner, &tag)) && (tag == SSF_ASN1_CONTEXT_EXPLICIT(2)))
    {
        /* Yes, is it anything but exactly one valid unsigned INTEGER? */
        if ((!SSFASN1DecOpenConstructed(&seqInner, SSF_ASN1_CONTEXT_EXPLICIT(2), &fieldInner,
                                        &seqInner)) ||
            (!SSFASN1DecGetIntU64(&fieldInner, &val, &fieldInner)) ||
            (!SSFASN1DecIsEmpty(&fieldInner)))
        {
            /* Yes */
            return false;
        }
        /* No, oversize values are capped and rejected by the caller */
        *saltLenOut = (val > 255u) ? 255u : (uint32_t)val;
    }
    /* No, the default 20 applies */

    /* Is [3] trailerField present? */
    if ((SSFASN1DecPeekTag(&seqInner, &tag)) && (tag == SSF_ASN1_CONTEXT_EXPLICIT(3)))
    {
        /* Yes, is it anything but exactly INTEGER 1 (trailerFieldBC)? */
        if ((!SSFASN1DecOpenConstructed(&seqInner, SSF_ASN1_CONTEXT_EXPLICIT(3), &fieldInner,
                                        &seqInner)) ||
            (!SSFASN1DecGetIntU64(&fieldInner, &val, &fieldInner)) ||
            (!SSFASN1DecIsEmpty(&fieldInner)) || (val != 1u))
        {
            /* Yes */
            return false;
        }
        /* No */
    }
    /* No, the default 1 applies */

    /* Is anything left: an unknown, repeated or out-of-order field? */
    if (!SSFASN1DecIsEmpty(&seqInner))
    {
        /* Yes */
        return false;
    }
    /* No */
    return true;
}
#endif /* _SSF_X509_RSA_PSS == 1 */

/* --------------------------------------------------------------------------------------------- */
/* Returns true if ch is in the ASN.1 PrintableString character set, else false.                 */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFX509IsPrintableChar(char ch)
{
    /* Is it a letter or a digit? */
    if (((ch >= 'A') && (ch <= 'Z')) || ((ch >= 'a') && (ch <= 'z')) ||
        ((ch >= '0') && (ch <= '9')))
    {
        /* Yes */
        return true;
    }
    /* No, is it a PrintableString punctuation character? */
    return ((ch != '\0') && (strchr(" '()+,-./:=?", ch) != NULL));
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if val is well formed for the accepted string type strTag, else false            */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFX509IsStringValue(uint16_t strTag, const uint8_t *val, uint32_t valLen)
{
    uint32_t i;

    SSF_REQUIRE((val != NULL) || (valLen == 0u));

    /* Is it a UTF8String that is not well-formed UTF-8 (X.680 41.16)? */
    if ((strTag == SSF_ASN1_TAG_UTF8_STRING) && (valLen > 0u) &&
        (!SSFUTF8IsValid(val, valLen, false)))
    {
        /* Yes */
        return false;
    }
    /* No */
    for (i = 0; i < valLen; i++)
    {
        /* Is the character outside a PrintableString or IA5String repertoire (X.680 41.4)? */
        if (((strTag == SSF_ASN1_TAG_PRINTABLE_STRING) &&
             (!_SSFX509IsPrintableChar((char)val[i]))) ||
            ((strTag == SSF_ASN1_TAG_IA5_STRING) && (val[i] > 0x7Fu)))
        {
            /* Yes */
            return false;
        }
        /* No */
    }
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if [buf, buf + len) is exactly one well-formed DER element, else false           */
/* --------------------------------------------------------------------------------------------- */
#define _SSF_X509_DER_MAX_DEPTH (8u)
static bool _SSFX509IsOneDER(const uint8_t *buf, uint32_t len)
{
    SSFASN1Cursor_t level[_SSF_X509_DER_MAX_DEPTH + 1u];
    SSFASN1Cursor_t next;
    const uint8_t *val;
    uint32_t valLen;
    uint32_t depth = 0u;
    uint16_t tag;
    uint8_t unusedBits;
    bool ok;
    bool b;

    SSF_REQUIRE(buf != NULL);

    level[0].buf = buf;
    level[0].bufLen = len;
    /* Is it not exactly one element? */
    if ((!SSFASN1DecSkip(&level[0], &next)) || (!SSFASN1DecIsEmpty(&next)))
    {
        /* Yes */
        return false;
    }
    /* No, walk it depth first */
    while (true)
    {
        /* Is this level done? */
        if (SSFASN1DecIsEmpty(&level[depth]))
        {
            /* Yes, was it the outermost? */
            if (depth == 0u)
            {
                /* Yes, every element was well formed */
                return true;
            }
            /* No, resume the enclosing level */
            depth--;
            continue;
        }
        /* No, read the next element's tag */
        if (!SSFASN1DecPeekTag(&level[depth], &tag)) return false;

        /* Is it constructed? */
        if ((tag & SSF_ASN1_CONSTRUCTED) != 0u)
        {
            /* Yes, is it a universal type DER encodes primitive, or nested too deep? */
            if ((((tag & SSF_ASN1_CLASS_PRIVATE) == SSF_ASN1_CLASS_UNIVERSAL) &&
                 (tag != SSF_ASN1_TAG_SEQUENCE) && (tag != SSF_ASN1_TAG_SET)) ||
                (depth >= _SSF_X509_DER_MAX_DEPTH))
            {
                /* Yes */
                return false;
            }
            /* No, descend into its content */
            if (!SSFASN1DecGetTLV(&level[depth], &tag, &val, &valLen, &level[depth])) return false;
            depth++;
            level[depth].buf = val;
            level[depth].bufLen = valLen;
            continue;
        }
        /* No, is its content valid for its type? */
        switch (tag)
        {
        case SSF_ASN1_TAG_BOOLEAN:
            ok = SSFASN1DecGetBool(&level[depth], &b, &level[depth]);
            break;
        case SSF_ASN1_TAG_INTEGER:
            ok = SSFASN1DecGetInt(&level[depth], &val, &valLen, &level[depth]);
            break;
        case SSF_ASN1_TAG_BIT_STRING:
            ok = SSFASN1DecGetBitString(&level[depth], &val, &valLen, &unusedBits,
                                        &level[depth]);
            break;
        case SSF_ASN1_TAG_NULL:
            ok = SSFASN1DecGetNull(&level[depth], &level[depth]);
            break;
        case SSF_ASN1_TAG_OID:
            ok = SSFASN1DecGetOIDRaw(&level[depth], &val, &valLen, &level[depth]);
            break;
        default:
            ok = SSFASN1DecGetTLV(&level[depth], &tag, &val, &valLen, &level[depth]);
            break;
        }
        if (!ok) return false;
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if nameCursor holds a well-formed Name, setting name's attributes, else false.   */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFX509ParseDN(const SSFASN1Cursor_t *nameCursor, SSFX509Name_t *nameOut)
{
    SSFASN1Cursor_t setInner;
    SSFASN1Cursor_t attrInner;
    SSFASN1Cursor_t pos;
    const uint8_t *oidRaw;
    uint32_t oidRawLen;
    const uint8_t *val;
    uint32_t valLen;
    uint16_t strTag;

    SSF_REQUIRE(nameCursor != NULL);
    SSF_REQUIRE(nameOut != NULL);

    /* Name is a SEQUENCE of RelativeDistinguishedName (SET) */
    pos = *nameCursor;
    while (!SSFASN1DecIsEmpty(&pos))
    {
        if (!SSFASN1DecOpenConstructed(&pos, SSF_ASN1_TAG_SET, &setInner, &pos)) return false;

        /* Each SET contains one or more AttributeTypeAndValue SEQUENCEs */
        while (!SSFASN1DecIsEmpty(&setInner))
        {
            if (!SSFASN1DecOpenConstructed(&setInner, SSF_ASN1_TAG_SEQUENCE, &attrInner, &setInner))
                return false;

            if (!SSFASN1DecGetOIDRaw(&attrInner, &oidRaw, &oidRawLen, &attrInner)) return false;

            /* Is it an emailAddress, an rfc822Name instance for Name Constraints? */
            if (_SSFX509OIDMatch(oidRaw, oidRawLen, _SSFX509OidEmailAddress,
                                 sizeof(_SSFX509OidEmailAddress)))
            {
                /* Yes, recorded before the value is read so any string type counts */
                nameOut->hasEmailAddress = true;
            }
            /* No */

            /* Is the value malformed: not one well-formed string of a supported type? */
            if ((!SSFASN1DecGetString(&attrInner, &val, &valLen, &strTag, &attrInner)) ||
                (!_SSFX509IsStringValue(strTag, val, valLen)) ||
                (!SSFASN1DecIsEmpty(&attrInner)))
            {
                /* Yes */
                return false;
            }
            /* No */

            /* Is the OID a DN field that is recorded? */
            if (_SSFX509OIDMatch(oidRaw, oidRawLen, _SSFX509OidCN, sizeof(_SSFX509OidCN)))
            {
                /* Yes, commonName */
                nameOut->cn = val;
                nameOut->cnLen = valLen;
            }
            else if (_SSFX509OIDMatch(oidRaw, oidRawLen, _SSFX509OidC, sizeof(_SSFX509OidC)))
            {
                /* Yes, countryName */
                nameOut->c = val;
                nameOut->cLen = valLen;
            }
            else if (_SSFX509OIDMatch(oidRaw, oidRawLen, _SSFX509OidST, sizeof(_SSFX509OidST)))
            {
                /* Yes, stateOrProvinceName */
                nameOut->st = val;
                nameOut->stLen = valLen;
            }
            else if (_SSFX509OIDMatch(oidRaw, oidRawLen, _SSFX509OidL, sizeof(_SSFX509OidL)))
            {
                /* Yes, localityName */
                nameOut->l = val;
                nameOut->lLen = valLen;
            }
            else if (_SSFX509OIDMatch(oidRaw, oidRawLen, _SSFX509OidO, sizeof(_SSFX509OidO)))
            {
                /* Yes, organizationName */
                nameOut->o = val;
                nameOut->oLen = valLen;
            }
            else if (_SSFX509OIDMatch(oidRaw, oidRawLen, _SSFX509OidOU, sizeof(_SSFX509OidOU)))
            {
                /* Yes, organizationalUnitName */
                nameOut->ou = val;
                nameOut->ouLen = valLen;
            }
            /* No, other attributes are left unnamed */
        }
    }
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if extsCursor holds well-formed Extensions, recorded into cert, else false.      */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFX509ParseExtensions(const SSFASN1Cursor_t *extsCursor, SSFX509Cert_t *certInOut)
{
    SSFASN1Cursor_t pos;
    SSFASN1Cursor_t extInner;
    const uint8_t *oidRaw;
    uint32_t oidRawLen;
    bool critical;
    const uint8_t *extValue;
    uint32_t extValueLen;
    uint16_t tag;

    SSF_REQUIRE(extsCursor != NULL);
    SSF_REQUIRE(certInOut != NULL);

    pos = *extsCursor;
    while (!SSFASN1DecIsEmpty(&pos))
    {
        if (!SSFASN1DecOpenConstructed(&pos, SSF_ASN1_TAG_SEQUENCE, &extInner, &pos)) return false;

        if (!SSFASN1DecGetOIDRaw(&extInner, &oidRaw, &oidRawLen, &extInner)) return false;

        {
            uint8_t dup;
            for (dup = 0; dup < certInOut->extsLen; dup++)
            {
                /* Is it a duplicate of an extension already seen (RFC 5280 Sec. 4.2 forbids)? */
                if (_SSFX509OIDMatch(certInOut->exts[dup].oidRaw, certInOut->exts[dup].oidRawLen,
                                     oidRaw, oidRawLen))
                {
                    /* Yes */
                    return false;
                }
                /* No */
            }
        }

        /* critical BOOLEAN is optional (default false) */
        critical = false;
        /* Is there a field after the OID? */
        if (!SSFASN1DecIsEmpty(&extInner))
        {
            /* Yes, is it the optional critical BOOLEAN? */
            if ((SSFASN1DecPeekTag(&extInner, &tag)) && (tag == SSF_ASN1_TAG_BOOLEAN))
            {
                /* Yes, does the critical flag fail to decode? */
                if (!SSFASN1DecGetBool(&extInner, &critical, &extInner))
                {
                    /* Yes, it must never silently read as non-critical */
                    return false;
                }
                /* No */
            }
        }

        /* Extension value is an OCTET STRING wrapping the actual value */
        if (!SSFASN1DecGetOctetString(&extInner, &extValue, &extValueLen, &extInner)) return false;
        /* Is anything left after the extension value? */
        if (!SSFASN1DecIsEmpty(&extInner))
        {
            /* Yes */
            return false;
        }
        /* No */

        /* Is the extension table full? */
        if (certInOut->extsLen >= SSF_X509_CONFIG_MAX_EXTENSIONS)
        {
            /* Yes, an unretained extension would escape the critical and duplicate checks */
            return false;
        }

        /* No, store in extension array */
        {
            certInOut->exts[certInOut->extsLen].oidRaw = oidRaw;
            certInOut->exts[certInOut->extsLen].oidRawLen = oidRawLen;
            certInOut->exts[certInOut->extsLen].critical = critical;
            certInOut->exts[certInOut->extsLen].value = extValue;
            certInOut->exts[certInOut->extsLen].valueLen = extValueLen;
            certInOut->extsLen++;
        }

        /* Is it a known extension: basicConstraints? */
        if (_SSFX509OIDMatch(oidRaw, oidRawLen, _SSFX509OidBasicConstraints,
                             sizeof(_SSFX509OidBasicConstraints)))
        {
            SSFASN1Cursor_t bcCursor = { extValue, extValueLen };
            SSFASN1Cursor_t bcInner;
            certInOut->hasBasicConstraints = true;
            certInOut->isCA = false;
            certInOut->pathLenConstraint = -1;

            /* Is the BasicConstraints body a SEQUENCE? */
            if (SSFASN1DecOpenConstructed(&bcCursor, SSF_ASN1_TAG_SEQUENCE, &bcInner, &bcCursor))
            {
                /* Yes, does it hold any fields? */
                if (!SSFASN1DecIsEmpty(&bcInner))
                {
                    /* Is the next field the optional cA BOOLEAN? */
                    if ((SSFASN1DecPeekTag(&bcInner, &tag)) && (tag == SSF_ASN1_TAG_BOOLEAN))
                    {
                        /* Yes, does the cA flag fail to decode? */
                        if (!SSFASN1DecGetBool(&bcInner, &certInOut->isCA, &bcInner))
                        {
                            /* Yes, malformed */
                            return false;
                        }
                        /* No */
                    }
                    /* Is a pathLenConstraint next? */
                    if (!SSFASN1DecIsEmpty(&bcInner))
                    {
                        uint64_t pl;

                        /* Yes, is it not a valid unsigned INTEGER? */
                        if (!SSFASN1DecGetIntU64(&bcInner, &pl, &bcInner))
                        {
                            /* Yes, a CA constraint that cannot be read must not become unlimited */
                            return false;
                        }
                        /* No, clamp so a large value stays a constraint instead of wrapping */
                        certInOut->pathLenConstraint = (pl > 127u) ? (int8_t)127 : (int8_t)pl;
                    }
                }

                /* Is anything left after pathLen, or after the SEQUENCE? */
                if ((!SSFASN1DecIsEmpty(&bcInner)) || (!SSFASN1DecIsEmpty(&bcCursor)))
                {
                    /* Yes, not the BasicConstraints DER structure */
                    return false;
                }
                /* No */
            }
            /* No, is the extension critical (RFC 5280 4.2: it must be processed)? */
            else if (critical)
            {
                /* Yes, a critical extension must not be read with fallback values */
                return false;
            }
        }
        /* No, is it keyUsage? */
        else if (_SSFX509OIDMatch(oidRaw, oidRawLen, _SSFX509OidKeyUsage,
                                  sizeof(_SSFX509OidKeyUsage)))
        {
            SSFASN1Cursor_t kuCursor = { extValue, extValueLen };
            const uint8_t *kuBits;
            uint32_t kuBitsLen;
            uint8_t kuUnused;
            certInOut->hasKeyUsage = true;

            /* Is the Key Usage body a BIT STRING? */
            if (SSFASN1DecGetBitString(&kuCursor, &kuBits, &kuBitsLen, &kuUnused, &kuCursor))
            {
                /* Yes */
                certInOut->keyUsageBits = 0;
                if (kuBitsLen >= 1u)
                    certInOut->keyUsageBits = (uint16_t)(((uint16_t)kuBits[0]) << 8);
                if (kuBitsLen >= 2u) certInOut->keyUsageBits |= (uint16_t)kuBits[1];
                /* Is anything left after the Key Usage BIT STRING? */
                if (!SSFASN1DecIsEmpty(&kuCursor))
                {
                    /* Yes */
                    return false;
                }
                /* No */
            }
            /* No, is the extension critical (RFC 5280 4.2: it must be processed)? */
            else if (critical)
            {
                /* Yes, a critical extension must not be read with fallback values */
                return false;
            }
        }
        /* No, is it subjectAltName? */
        else if (_SSFX509OIDMatch(oidRaw, oidRawLen, _SSFX509OidSAN, sizeof(_SSFX509OidSAN)))
        {
            SSFASN1Cursor_t sanCursor = { extValue, extValueLen };
            SSFASN1Cursor_t sanInner;

            /* Is the SAN body a SEQUENCE? */
            if (SSFASN1DecOpenConstructed(&sanCursor, SSF_ASN1_TAG_SEQUENCE, &sanInner, &sanCursor))
            {
                /* Yes */
                while (!SSFASN1DecIsEmpty(&sanInner))
                {
                    const uint8_t *sanVal;
                    uint32_t sanValLen;
                    uint8_t sanType;

                    /* Is the GeneralName header unreadable or its content outside the SEQUENCE? */
                    if ((!SSFASN1DecPeekTag(&sanInner, &tag)) ||
                        (!SSFASN1DecGetTLV(&sanInner, &tag, &sanVal, &sanValLen, &sanInner)))
                    {
                        /* Yes, structural DER error; the cursor could never advance past it */
                        return false;
                    }

                    /* No, the low tag bits are the GeneralName choice */
                    sanType = (uint8_t)(tag & 0x1Fu);

                    /* Is it not a GeneralName [0]..[8] (constructed only for 0, 3, 4, 5)? */
                    if (((tag & 0xFFC0u) != 0x0080u) || (sanType > 8u) ||
                        (((tag & SSF_ASN1_CONSTRUCTED) != 0u) !=
                         ((sanType == 0u) || (sanType == 3u) || (sanType == 4u) ||
                          (sanType == 5u))))
                    {
                        /* Yes */
                        return false;
                    }
                    /* No */

                    /* Record every form present, kept or not, for Name Constraints */
                    if (sanType < 16u) certInOut->sanForms |= (uint16_t)(1u << sanType);

                    /* Is the SAN table full? */
                    if (certInOut->sanLen >= SSF_X509_CONFIG_MAX_SAN_ENTRIES)
                    {
                        /* Yes, a dropped SAN would escape the Name Constraints check */
                        return false;
                    }
                    /* No */

                    /* Is it a dNSName that is empty or embeds a NUL byte? */
                    if ((sanType == SSF_X509_SAN_DNS) &&
                        ((sanValLen == 0u) || (memchr(sanVal, 0, sanValLen) != NULL)))
                    {
                        /* Yes, drop it since no hostname can match it safely */
                        continue;
                    }
                    /* No, retain it */
                    certInOut->san[certInOut->sanLen].type = sanType;
                    certInOut->san[certInOut->sanLen].val = sanVal;
                    certInOut->san[certInOut->sanLen].valLen = sanValLen;
                    certInOut->sanLen++;
                }
                /* Is anything left after the SAN SEQUENCE? */
                if (!SSFASN1DecIsEmpty(&sanCursor))
                {
                    /* Yes */
                    return false;
                }
                /* No */
            }
            /* No, is the extension critical (RFC 5280 4.2: it must be processed)? */
            else if (critical)
            {
                /* Yes, a critical extension must not be read with fallback values */
                return false;
            }
        }
        /* No, is it subjectKeyIdentifier? */
        else if (_SSFX509OIDMatch(oidRaw, oidRawLen, _SSFX509OidSKID, sizeof(_SSFX509OidSKID)))
        {
            SSFASN1Cursor_t skidCursor = { extValue, extValueLen };

            /* Is the SubjectKeyIdentifier body not an OCTET STRING? */
            if (!SSFASN1DecGetOctetString(&skidCursor, &certInOut->skid, &certInOut->skidLen,
                                          &skidCursor))
            {
                /* Yes, the decoder fills its outputs before checking the tag, so read as absent */
                certInOut->skid = NULL;
                certInOut->skidLen = 0;

                /* Is the extension critical (RFC 5280 4.2: must be processed)? */
                if (critical)
                {
                    /* Yes, a critical extension must not be read with fallback values */
                    return false;
                }
            }
            /* No, is anything left after it? */
            else if (!SSFASN1DecIsEmpty(&skidCursor))
            {
                /* Yes */
                return false;
            }
            /* No */
        }
        /* No, is it authorityKeyIdentifier? */
        else if (_SSFX509OIDMatch(oidRaw, oidRawLen, _SSFX509OidAKID, sizeof(_SSFX509OidAKID)))
        {
            SSFASN1Cursor_t akidCursor = { extValue, extValueLen };
            SSFASN1Cursor_t akidInner;

            /* Is the AuthorityKeyIdentifier body a SEQUENCE? */
            if (SSFASN1DecOpenConstructed(&akidCursor, SSF_ASN1_TAG_SEQUENCE, &akidInner,
                                          &akidCursor))
            {
                const uint8_t *akidVal;
                uint32_t akidValLen;

                /* Yes, is there a first field with a readable tag? */
                if ((!SSFASN1DecIsEmpty(&akidInner)) && (SSFASN1DecPeekTag(&akidInner, &tag)))
                {
                    /* Yes, is it keyIdentifier [0]? */
                    if (tag == SSF_ASN1_CONTEXT_IMPLICIT(0))
                    {
                        /* Yes, does the keyIdentifier fail to decode? */
                        if (!SSFASN1DecGetTLV(&akidInner, &tag, &certInOut->akid,
                                              &certInOut->akidLen, &akidInner))
                        {
                            /* Yes, malformed */
                            return false;
                        }
                        /* No */
                    }
                }
                /* Is the next field authorityCertIssuer [1]? */
                if ((SSFASN1DecPeekTag(&akidInner, &tag)) && (tag == 0xA1u))
                {
                    /* Yes, skip it */
                    if (!SSFASN1DecGetTLV(&akidInner, &tag, &akidVal, &akidValLen, &akidInner))
                        return false;
                }
                /* Is the next field authorityCertSerialNumber [2]? */
                if ((SSFASN1DecPeekTag(&akidInner, &tag)) && (tag == 0x82u))
                {
                    /* Yes, skip it */
                    if (!SSFASN1DecGetTLV(&akidInner, &tag, &akidVal, &akidValLen, &akidInner))
                        return false;
                }
                /* Is anything else, or anything out of order, in the SEQUENCE? */
                if (!SSFASN1DecIsEmpty(&akidInner))
                {
                    /* Yes, malformed */
                    return false;
                }
                /* No, is anything left after the AuthorityKeyIdentifier SEQUENCE? */
                if (!SSFASN1DecIsEmpty(&akidCursor))
                {
                    /* Yes */
                    return false;
                }
                /* No */
            }
            /* No, is the extension critical (RFC 5280 4.2: it must be processed)? */
            else if (critical)
            {
                /* Yes, a critical extension must not be read with fallback values */
                return false;
            }
        }
        /* No, is it extKeyUsage? */
        else if (_SSFX509OIDMatch(oidRaw, oidRawLen, _SSFX509OidEKU, sizeof(_SSFX509OidEKU)))
        {
            /* Extended Key Usage: SEQUENCE OF OID (RFC 5280 Section 4.2.1.12) */
            SSFASN1Cursor_t ekuCursor = { extValue, extValueLen };
            SSFASN1Cursor_t ekuInner;
            certInOut->hasExtKeyUsage = true;

            /* Is the EKU body a SEQUENCE? */
            if (SSFASN1DecOpenConstructed(&ekuCursor, SSF_ASN1_TAG_SEQUENCE,
                                          &ekuInner, &ekuCursor))
            {
                /* Yes */
                while (!SSFASN1DecIsEmpty(&ekuInner))
                {
                    const uint8_t *ekuOid;
                    uint32_t ekuOidLen;

                    /* A non-OID element is malformed, not the end of the list */
                    if (!SSFASN1DecGetOIDRaw(&ekuInner, &ekuOid, &ekuOidLen, &ekuInner))
                        return false;

                    /* Is the OID a key purpose that is recorded? */
                    if (_SSFX509OIDMatch(ekuOid, ekuOidLen, _SSFX509OidEkuServerAuth,
                                         sizeof(_SSFX509OidEkuServerAuth)))
                    {
                        /* Yes, serverAuth */
                        certInOut->ekuServerAuth = true;
                    }
                    else if (_SSFX509OIDMatch(ekuOid, ekuOidLen, _SSFX509OidEkuClientAuth,
                                              sizeof(_SSFX509OidEkuClientAuth)))
                    {
                        /* Yes, clientAuth */
                        certInOut->ekuClientAuth = true;
                    }
                    else if (_SSFX509OIDMatch(ekuOid, ekuOidLen, _SSFX509OidEkuCodeSigning,
                                              sizeof(_SSFX509OidEkuCodeSigning)))
                    {
                        /* Yes, codeSigning */
                        certInOut->ekuCodeSigning = true;
                    }
                    else if (_SSFX509OIDMatch(ekuOid, ekuOidLen, _SSFX509OidEkuEmailProtection,
                                              sizeof(_SSFX509OidEkuEmailProtection)))
                    {
                        /* Yes, emailProtection */
                        certInOut->ekuEmailProtection = true;
                    }
                    else if (_SSFX509OIDMatch(ekuOid, ekuOidLen, _SSFX509OidEkuAny,
                                              sizeof(_SSFX509OidEkuAny)))
                    {
                        /* Yes, anyExtendedKeyUsage */
                        certInOut->ekuAnyPurpose = true;
                    }
                    /* No, other purposes are ignored */
                }
                /* Is anything left after the EKU SEQUENCE? */
                if (!SSFASN1DecIsEmpty(&ekuCursor))
                {
                    /* Yes */
                    return false;
                }
                /* No */
            }
            /* No, is the extension critical (RFC 5280 4.2: it must be processed)? */
            else if (critical)
            {
                /* Yes, a critical extension must not be read with fallback values */
                return false;
            }
        }
        /* No, is it nameConstraints? */
        else if (_SSFX509OIDMatch(oidRaw, oidRawLen, _SSFX509OidNameConstraints,
                                  sizeof(_SSFX509OidNameConstraints)))
        {
            /* NameConstraints { permittedSubtrees [0], excludedSubtrees [1] }, RFC 5280 4.2.1.10 */
            SSFASN1Cursor_t ncCursor = { extValue, extValueLen };
            SSFASN1Cursor_t ncInner;
            SSFASN1Cursor_t ncAfter;
            uint8_t subtreeIdx;

            certInOut->hasNameConstraints = true;

            /* Is the body anything but exactly one non-empty SEQUENCE? */
            if ((!SSFASN1DecOpenConstructed(&ncCursor, SSF_ASN1_TAG_SEQUENCE, &ncInner,
                                            &ncAfter)) || (!SSFASN1DecIsEmpty(&ncAfter)) ||
                (SSFASN1DecIsEmpty(&ncInner)))
            {
                /* Yes, constraints that cannot be read must not be ignored */
                return false;
            }
            /* No, read permittedSubtrees [0] then excludedSubtrees [1] */

            for (subtreeIdx = 0; subtreeIdx < 2u; subtreeIdx++)
            {
                SSFASN1Cursor_t subtreesInner;
                uint16_t expectTag = (subtreeIdx == 0u) ?
                    (uint16_t)(SSF_ASN1_CONTEXT_EXPLICIT(0)) :
                    (uint16_t)(SSF_ASN1_CONTEXT_EXPLICIT(1));
                SSFX509NameConstraint_t *dest = (subtreeIdx == 0u) ?
                    certInOut->permittedSubtrees : certInOut->excludedSubtrees;
                uint8_t *destLen = (subtreeIdx == 0u) ?
                    &certInOut->permittedLen : &certInOut->excludedLen;

                /* Is this subtree list absent? */
                if ((SSFASN1DecIsEmpty(&ncInner)) || (!SSFASN1DecPeekTag(&ncInner, &tag)) ||
                    (tag != expectTag))
                {
                    /* Yes, anything left over is rejected below */
                    continue;
                }
                /* No, is it a malformed or empty GeneralSubtrees (SIZE (1..MAX))? */
                if ((!SSFASN1DecOpenConstructed(&ncInner, expectTag, &subtreesInner,
                                                &ncInner)) || (SSFASN1DecIsEmpty(&subtreesInner)))
                {
                    /* Yes */
                    return false;
                }
                /* No */

                while (!SSFASN1DecIsEmpty(&subtreesInner))
                {
                    SSFASN1Cursor_t gsInner;
                    uint16_t gnTag;
                    const uint8_t *gnVal;
                    uint32_t gnValLen;

                    /* Is the GeneralSubtree not a SEQUENCE that starts with a GeneralName? */
                    if ((!SSFASN1DecOpenConstructed(&subtreesInner, SSF_ASN1_TAG_SEQUENCE,
                                                    &gsInner, &subtreesInner)) ||
                        (!SSFASN1DecGetTLV(&gsInner, &gnTag, &gnVal, &gnValLen, &gsInner)))
                    {
                        /* Yes, a subtree that cannot be read must not be dropped */
                        return false;
                    }
                    /* No, is minimum (DEFAULT 0) or maximum encoded? */
                    if (!SSFASN1DecIsEmpty(&gsInner))
                    {
                        /* Yes, RFC 5280 forbids both, so the subtree is malformed */
                        return false;
                    }
                    /* No */

                    /* Is it a dNSName [2] or iPAddress [7], the forms that are enforced? */
                    if ((gnTag == 0x82u) || (gnTag == 0x87u))
                    {
                        /* Yes, is the subtree table full? */
                        if (*destLen >= SSF_X509_CONFIG_MAX_NAME_CONSTRAINTS)
                        {
                            /* Yes, dropping it would loosen the constraint */
                            return false;
                        }
                        /* No */
                        dest[*destLen].type = (gnTag == 0x82u) ? SSF_X509_SAN_DNS :
                                                                  SSF_X509_SAN_IP;
                        dest[*destLen].val = gnVal;
                        dest[*destLen].valLen = gnValLen;
                        (*destLen)++;
                    }
                    /* No, is it a context-specific GeneralName choice [0]..[8]? */
                    else if (((gnTag & 0xC0u) == 0x80u) && ((gnTag & 0x1Fu) <= 8u))
                    {
                        /* Yes, not enforced; subordinates using this form are rejected */
                        certInOut->ncUnenforcedForms |= (uint16_t)(1u << (gnTag & 0x1Fu));
                    }
                    else
                    {
                        /* No, not a GeneralName */
                        return false;
                    }
                }
            }

            /* Is anything left after the subtree lists (unknown or out-of-order field)? */
            if (!SSFASN1DecIsEmpty(&ncInner))
            {
                /* Yes */
                return false;
            }
            /* No, the whole extension was read */
        }
    }
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true and the key if a SubjectPublicKeyInfo SEQUENCE is at *cursor, else false.        */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFX509SLHDSAOid(const uint8_t *oid, uint32_t oidLen, SSFSLHDSAParam_t *paramOutOpt);
static bool _SSFX509ParseSPKI(const SSFASN1Cursor_t *cursor, SSFX509PubKey_t *keyOut,
                              SSFASN1Cursor_t *nextOut)
{
    SSFASN1Cursor_t spkiInner;
    SSFASN1Cursor_t pkAlgInner;
    const uint8_t *pkParam;
    uint32_t pkParamLen = 0u;
    uint8_t unusedBits;
    uint16_t tag = 0u;
    bool hasParam = false;
    bool noParamAlg;

    SSF_REQUIRE(cursor != NULL);
    SSF_REQUIRE(keyOut != NULL);
    SSF_REQUIRE(nextOut != NULL);

    memset(keyOut, 0, sizeof(*keyOut));
    if (!SSFASN1DecOpenConstructed(cursor, SSF_ASN1_TAG_SEQUENCE, &spkiInner, nextOut))
        return false;
    /* Is the AlgorithmIdentifier not a SEQUENCE starting with an OID? */
    if ((!SSFASN1DecOpenConstructed(&spkiInner, SSF_ASN1_TAG_SEQUENCE, &pkAlgInner,
                                    &spkiInner)) ||
        (!SSFASN1DecGetOIDRaw(&pkAlgInner, &keyOut->algOidRaw, &keyOut->algOidRawLen, &pkAlgInner)))
    {
        /* Yes, malformed */
        memset(keyOut, 0, sizeof(*keyOut));
        return false;
    }

    /* Is there an algorithm parameter? */
    if (!SSFASN1DecIsEmpty(&pkAlgInner))
    {
        /* Yes, is it not one well-formed element? */
        if (!_SSFX509IsOneDER(pkAlgInner.buf, pkAlgInner.bufLen))
        {
            /* Yes */
            memset(keyOut, 0, sizeof(*keyOut));
            return false;
        }
        /* No */
        hasParam = true;
        /* Is it an EC curve OID? */
        if ((SSFASN1DecPeekTag(&pkAlgInner, &tag)) && (tag == SSF_ASN1_TAG_OID))
        {
            /* Yes, does the curve OID fail to decode? */
            if (!SSFASN1DecGetOIDRaw(&pkAlgInner, &keyOut->ecCurveOidRaw, &keyOut->ecCurveOidRawLen,
                                     &pkAlgInner))
            {
                /* Yes, malformed */
                memset(keyOut, 0, sizeof(*keyOut));
                return false;
            }
        }
        /* No, does the one other parameter TLV (RSA NULL, RSA-PSS SEQUENCE) fail to decode? */
        else if (!SSFASN1DecGetTLV(&pkAlgInner, &tag, &pkParam, &pkParamLen, &pkAlgInner))
        {
            /* Yes, malformed */
            memset(keyOut, 0, sizeof(*keyOut));
            return false;
        }
        /* Nothing is left after it: it was the one element */
    }

    /* rsaEncryption takes NULL or no params (RFC 3279 2.3.1); Ed25519, HSS, ML/SLH-DSA none */
    noParamAlg = _SSFX509OIDMatch(keyOut->algOidRaw, keyOut->algOidRawLen, _SSFX509OidEd25519,
                                  sizeof(_SSFX509OidEd25519)) ||
                 _SSFX509OIDMatch(keyOut->algOidRaw, keyOut->algOidRawLen, _SSFX509OidHSSLMS,
                                  sizeof(_SSFX509OidHSSLMS)) ||
                 _SSFX509OIDMatch(keyOut->algOidRaw, keyOut->algOidRawLen, _SSFX509OidMLDSA44,
                                  sizeof(_SSFX509OidMLDSA44)) ||
                 _SSFX509OIDMatch(keyOut->algOidRaw, keyOut->algOidRawLen, _SSFX509OidMLDSA65,
                                  sizeof(_SSFX509OidMLDSA65)) ||
                 _SSFX509OIDMatch(keyOut->algOidRaw, keyOut->algOidRawLen, _SSFX509OidMLDSA87,
                                  sizeof(_SSFX509OidMLDSA87)) ||
                 _SSFX509SLHDSAOid(keyOut->algOidRaw, keyOut->algOidRawLen, NULL);
    /* Are the key's algorithm parameters wrong for its algorithm? */
    if ((hasParam && noParamAlg) ||
        (hasParam && _SSFX509OIDMatch(keyOut->algOidRaw, keyOut->algOidRawLen, _SSFX509OidRSA,
                                      sizeof(_SSFX509OidRSA)) &&
         ((tag != SSF_ASN1_TAG_NULL) || (pkParamLen != 0u))))
    {
        /* Yes */
        memset(keyOut, 0, sizeof(*keyOut));
        return false;
    }

    /* Is the public key BIT STRING missing, not last, or not in whole octets? */
    if ((!SSFASN1DecGetBitString(&spkiInner, &keyOut->pubKey, &keyOut->pubKeyLen, &unusedBits,
                                 &spkiInner)) ||
        (!SSFASN1DecIsEmpty(&spkiInner)) || (unusedBits != 0u))
    {
        /* Yes, malformed */
        memset(keyOut, 0, sizeof(*keyOut));
        return false;
    }
    /* No */
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if der is one well-formed X.509 certificate, parsed into cert, else false.       */
/* --------------------------------------------------------------------------------------------- */
bool SSFX509Parse(const uint8_t *der, uint32_t derLen, SSFX509Cert_t *certOut)
{
    SSFASN1Cursor_t cursor;
    SSFASN1Cursor_t certInner;
    SSFASN1Cursor_t tbsInner;
    SSFASN1Cursor_t pos;
    SSFASN1Cursor_t algInner;
    SSFASN1Cursor_t validityInner;
    SSFASN1Cursor_t nameSeq;
    uint16_t tag;
    const uint8_t *tbsStart;

    SSF_REQUIRE(der != NULL);
    SSF_REQUIRE(certOut != NULL);

    memset(certOut, 0, sizeof(SSFX509Cert_t));
    certOut->pathLenConstraint = -1;

    cursor.buf = der;
    cursor.bufLen = derLen;

    /* Certificate SEQUENCE */
    if (!SSFASN1DecOpenConstructed(&cursor, SSF_ASN1_TAG_SEQUENCE, &certInner, &cursor))
        return false;

    /* TBSCertificate SEQUENCE - record the raw bytes for signature verification */
    tbsStart = certInner.buf;
    if (!SSFASN1DecOpenConstructed(&certInner, SSF_ASN1_TAG_SEQUENCE, &tbsInner, &certInner))
        return false;
    certOut->tbsRaw = tbsStart;
    certOut->tbsRawLen = (uint32_t)(certInner.buf - tbsStart);

    pos = tbsInner;

    certOut->version = 0;

    /* Is the optional [0] EXPLICIT version present (default v1 = 0)? */
    if ((SSFASN1DecPeekTag(&pos, &tag)) && (tag == SSF_ASN1_CONTEXT_EXPLICIT(0)))
    {
        SSFASN1Cursor_t verInner;
        uint64_t ver;

        /* Yes, decode it */
        if (!SSFASN1DecOpenConstructed(&pos, SSF_ASN1_CONTEXT_EXPLICIT(0), &verInner, &pos))
            return false;
        if (!SSFASN1DecGetIntU64(&verInner, &ver, &verInner)) return false;

        /* Is it anything but v2 or v3 with nothing after it (DER omits the DEFAULT v1)? */
        if ((ver == 0u) || (ver > 2u) || (!SSFASN1DecIsEmpty(&verInner)))
        {
            /* Yes, malformed certificate */
            return false;
        }
        /* No */
        certOut->version = (uint8_t)ver;
    }
    /* No, v1 */

    /* Serial number */
    if (!SSFASN1DecGetInt(&pos, &certOut->serial, &certOut->serialLen, &pos)) return false;

    /* Is the serial empty, over 20 octets or negative (RFC 5280 Sec. 4.1.2.2; zero is allowed)? */
    if ((certOut->serialLen == 0u) || (certOut->serialLen > 20u) ||
        ((certOut->serial[0] & 0x80u) != 0u))
    {
        /* Yes, malformed */
        return false;
    }
    /* No */

    /* Signature algorithm (in TBS) - extract OID and optional parameters */
    if (!SSFASN1DecOpenConstructed(&pos, SSF_ASN1_TAG_SEQUENCE, &algInner, &pos)) return false;
    if (!SSFASN1DecGetOIDRaw(&algInner, &certOut->sigAlgOidRaw, &certOut->sigAlgOidRawLen,
                             &algInner))
        return false;
    /* Are algorithm parameters (e.g., PSS params) left in algInner? */
    if (algInner.bufLen > 0u)
    {
        /* Yes, are they not one well-formed element? */
        if (!_SSFX509IsOneDER(algInner.buf, algInner.bufLen))
        {
            /* Yes */
            return false;
        }
        /* No, keep them for the verifier */
        certOut->sigAlgParams = algInner.buf;
        certOut->sigAlgParamsLen = algInner.bufLen;
    }

    /* Issuer Name */
    {
        const uint8_t *issuerStart = pos.buf;
        if (!SSFASN1DecOpenConstructed(&pos, SSF_ASN1_TAG_SEQUENCE, &nameSeq, &pos)) return false;
        certOut->issuer.raw = issuerStart;
        certOut->issuer.rawLen = (uint32_t)(pos.buf - issuerStart);
        if (!_SSFX509ParseDN(&nameSeq, &certOut->issuer)) return false;
    }

    /* Validity */
    if (!SSFASN1DecOpenConstructed(&pos, SSF_ASN1_TAG_SEQUENCE, &validityInner, &pos))
        return false;
    if (!SSFASN1DecGetTime(&validityInner, &certOut->notBefore, &validityInner)) return false;
    if (!SSFASN1DecGetTime(&validityInner, &certOut->notAfter, &validityInner)) return false;

    /* Is anything left after notAfter? */
    if (!SSFASN1DecIsEmpty(&validityInner))
    {
        /* Yes, malformed */
        return false;
    }
    /* No */

    /* Subject Name */
    {
        const uint8_t *subjectStart = pos.buf;
        if (!SSFASN1DecOpenConstructed(&pos, SSF_ASN1_TAG_SEQUENCE, &nameSeq, &pos)) return false;
        certOut->subject.raw = subjectStart;
        certOut->subject.rawLen = (uint32_t)(pos.buf - subjectStart);
        if (!_SSFX509ParseDN(&nameSeq, &certOut->subject)) return false;
    }

    /* Subject Public Key Info */
    {
        SSFX509PubKey_t key;

        if (!_SSFX509ParseSPKI(&pos, &key, &pos)) return false;
        certOut->pubKeyAlgOidRaw = key.algOidRaw;
        certOut->pubKeyAlgOidRawLen = key.algOidRawLen;
        certOut->ecCurveOidRaw = key.ecCurveOidRaw;
        certOut->ecCurveOidRawLen = key.ecCurveOidRawLen;
        certOut->pubKey = key.pubKey;
        certOut->pubKeyLen = key.pubKeyLen;
        certOut->pubKeyUnusedBits = 0;
    }

    /* Is an optional issuerUniqueID [1] or subjectUniqueID [2] next? */
    while ((SSFASN1DecPeekTag(&pos, &tag)) &&
           ((tag == SSF_ASN1_CONTEXT_IMPLICIT(1)) || (tag == SSF_ASN1_CONTEXT_IMPLICIT(2))))
    {
        /* Yes, does its encoded length overrun the TBSCertificate? */
        if (!SSFASN1DecSkip(&pos, &pos))
        {
            /* Yes, malformed; a failed skip leaves pos unchanged, so stop rather than spin */
            return false;
        }
        /* No, pos is past the unique ID */
    }

    /* Are the optional Extensions [3] EXPLICIT present? */
    if ((SSFASN1DecPeekTag(&pos, &tag)) && (tag == SSF_ASN1_CONTEXT_EXPLICIT(3)))
    {
        SSFASN1Cursor_t extsOuter;
        SSFASN1Cursor_t extsSeq;

        /* Yes, is this a v1 or v2 certificate, which may not carry them (RFC 5280 4.1.2.9)? */
        if (certOut->version != 2u)
        {
            /* Yes */
            return false;
        }
        /* No */
        if (!SSFASN1DecOpenConstructed(&pos, SSF_ASN1_CONTEXT_EXPLICIT(3), &extsOuter, &pos))
            return false;
        if (!SSFASN1DecOpenConstructed(&extsOuter, SSF_ASN1_TAG_SEQUENCE, &extsSeq, &extsOuter))
            return false;

        /* Is anything left after the Extensions SEQUENCE? */
        if (!SSFASN1DecIsEmpty(&extsOuter))
        {
            /* Yes */
            return false;
        }
        /* No */
        if (!_SSFX509ParseExtensions(&extsSeq, certOut)) return false;
    }

    /* Is anything left in the TBSCertificate after its last field? */
    if (!SSFASN1DecIsEmpty(&pos))
    {
        /* Yes */
        return false;
    }
    /* No */

    /* After TBS: signatureAlgorithm SEQUENCE (outer copy) */
    if (!SSFASN1DecOpenConstructed(&certInner, SSF_ASN1_TAG_SEQUENCE, &algInner, &certInner))
        return false;
    if (!SSFASN1DecGetOIDRaw(&algInner, &certOut->outerSigAlgOidRaw,
                              &certOut->outerSigAlgOidRawLen, &algInner))
        return false;

    /* Are outer algorithm parameters present? */
    if (algInner.bufLen > 0u)
    {
        /* Yes, are they not one well-formed element? */
        if (!_SSFX509IsOneDER(algInner.buf, algInner.bufLen))
        {
            /* Yes */
            return false;
        }
        /* No, keep them so the verifier can compare against the signed TBS copy */
        certOut->outerSigAlgParams = algInner.buf;
        certOut->outerSigAlgParamsLen = algInner.bufLen;
    }

    /* signatureValue BIT STRING */
    if (!SSFASN1DecGetBitString(&certInner, &certOut->signature, &certOut->signatureLen,
                                &certOut->signatureUnusedBits, &certInner))
        return false;

    /* Is anything left after the signature, or after the Certificate? */
    if ((!SSFASN1DecIsEmpty(&certInner)) || (!SSFASN1DecIsEmpty(&cursor)))
    {
        /* Yes, bytes the signature does not cover */
        return false;
    }
    /* No */

    /* Is the signature a partial octet (no supported scheme is)? */
    if (certOut->signatureUnusedBits != 0u)
    {
        /* Yes, malformed */
        return false;
    }
    /* No */

    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if nowUnixSec is within cert's validity period, else false.                      */
/* --------------------------------------------------------------------------------------------- */
bool SSFX509IsValid(const SSFX509Cert_t *cert, uint64_t nowUnixSec)
{
    SSF_REQUIRE(cert != NULL);

    /* RFC 5280 Section 4.1.2.5: the period is inclusive at both ends */
    return ((nowUnixSec >= cert->notBefore) && (nowUnixSec <= cert->notAfter));
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if the signature algorithm is ecdsa-with-SHA256, else false.                     */
/* --------------------------------------------------------------------------------------------- */
bool SSFX509IsSigECDSASHA256(const SSFX509Cert_t *cert)
{
    SSF_REQUIRE(cert != NULL);
    return _SSFX509OIDMatch(cert->sigAlgOidRaw, cert->sigAlgOidRawLen,
                            _SSFX509OidEcdsaSHA256, sizeof(_SSFX509OidEcdsaSHA256));
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if the public key algorithm is rsaEncryption, else false.                        */
/* --------------------------------------------------------------------------------------------- */
bool SSFX509IsKeyRSA(const SSFX509Cert_t *cert)
{
    SSF_REQUIRE(cert != NULL);
    return _SSFX509OIDMatch(cert->pubKeyAlgOidRaw, cert->pubKeyAlgOidRawLen,
                            _SSFX509OidRSA, sizeof(_SSFX509OidRSA));
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if the key is id-ecPublicKey on P-256, else false.                               */
/* --------------------------------------------------------------------------------------------- */
bool SSFX509IsKeyP256(const SSFX509Cert_t *cert)
{
    SSF_REQUIRE(cert != NULL);
    return (_SSFX509OIDMatch(cert->pubKeyAlgOidRaw, cert->pubKeyAlgOidRawLen,
                             _SSFX509OidEcPubKey, sizeof(_SSFX509OidEcPubKey)) &&
            _SSFX509OIDMatch(cert->ecCurveOidRaw, cert->ecCurveOidRawLen,
                             _SSFX509OidP256, sizeof(_SSFX509OidP256)));
}

/* --------------------------------------------------------------------------------------------- */
/* CERTIFICATE GENERATION                                                                        */
/* --------------------------------------------------------------------------------------------- */

/* RFC 5280 Appendix A upper bounds on DN attribute values and a dNSName (RFC 1035 Sec. 2.3.4). */
#define _UB_COMMON_NAME             (64u)
#define _UB_ORGANIZATION_NAME       (64u)
#define _UB_ORGANIZATIONAL_UNIT     (64u)
#define _UB_STATE_NAME              (128u)
#define _UB_LOCALITY_NAME           (128u)
#define _UB_COUNTRY_NAME            (2u)
#define _UB_DNS_NAME                (253u)
/* Longest RFC 7093 key identifier method is SHA-512 */
#define _UB_KEY_IDENTIFIER          (64u)

/* Content emitter: true with *derLenOut = content octets written, or needed if derOutOpt NULL */
typedef bool (*_EncContentFn_t)(uint8_t *derOutOpt, uint32_t derSize, const void *ctx,
                                uint32_t *derLenOut);

/* Arguments for the generic content emitters below. */
typedef struct
{
    uint16_t tag;
    _EncContentFn_t fn;
    const void *arg;
} _EncNested_t;

typedef struct
{
    uint16_t tag;
    const uint8_t *data;
    uint32_t len;
} _EncTagged_t;

typedef struct
{
    const uint8_t *data;
    uint32_t len;
} _EncBytes_t;

typedef struct
{
    const uint8_t *oid;
    uint32_t oidLen;
    SSFCStrIn_t valueStr;
    uint32_t valueLen;
} _EncDNAttr_t;

typedef struct
{
    const uint8_t *oid;
    uint32_t oidLen;
    const uint8_t *params;
    uint32_t paramsLen;
} _EncAlgId_t;

typedef struct
{
    const uint8_t *oid;
    uint32_t oidLen;
    bool critical;
    _EncContentFn_t valueFn;
    const void *valueArg;
} _EncExt_t;

typedef struct
{
    const char **dns;
    const uint8_t **ips;
} _EncSubtrees_t;

typedef struct
{
    const SSFX509GenParams_t *params;
    const uint8_t *sig;
    uint32_t sigLen;
} _EncCert_t;

typedef struct
{
    const SSFX509CSRParams_t *params;
    const uint8_t *sig;
    uint32_t sigLen;
} _EncCSR_t;

/* --------------------------------------------------------------------------------------------- */
/* Returns bytes for tag wrapping content, or bytes needed when derOutOpt is NULL, else 0.       */
/* --------------------------------------------------------------------------------------------- */
static uint32_t _SSFX509EncWrap(uint8_t *derOutOpt, uint32_t derSize, uint16_t tag,
                                const uint8_t *content, uint32_t contentLen)
{
    uint32_t n;

    SSF_REQUIRE((derOutOpt != NULL) || (derSize == 0u));
    SSF_REQUIRE((content != NULL) || (contentLen == 0u));

    if (!SSFASN1EncWrap(derOutOpt, derSize, tag, content, contentLen, &n)) return 0;
    return n;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns bytes for an OBJECT IDENTIFIER, or bytes needed when derOutOpt is NULL, else 0.       */
/* --------------------------------------------------------------------------------------------- */
static uint32_t _SSFX509EncOIDRaw(uint8_t *derOutOpt, uint32_t derSize, const uint8_t *oidRaw,
                                  uint32_t oidRawLen)
{
    uint32_t n;

    SSF_REQUIRE((derOutOpt != NULL) || (derSize == 0u));
    SSF_REQUIRE(oidRaw != NULL);
    SSF_REQUIRE(oidRawLen > 0u);

    if (!SSFASN1EncOIDRaw(derOutOpt, derSize, oidRaw, oidRawLen, &n)) return 0;
    return n;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns bytes for a string of type strTag, or bytes needed when derOutOpt is NULL, else 0.    */
/* --------------------------------------------------------------------------------------------- */
static uint32_t _SSFX509EncString(uint8_t *derOutOpt, uint32_t derSize, uint16_t strTag,
                                  const uint8_t *str, uint32_t strLen)
{
    uint32_t n;

    SSF_REQUIRE((derOutOpt != NULL) || (derSize == 0u));
    SSF_REQUIRE((str != NULL) || (strLen == 0u));

    if (!SSFASN1EncString(derOutOpt, derSize, strTag, str, strLen, &n)) return 0;
    return n;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns bytes for a BOOLEAN, or bytes needed when derOutOpt is NULL, else 0.                  */
/* --------------------------------------------------------------------------------------------- */
static uint32_t _SSFX509EncBool(uint8_t *derOutOpt, uint32_t derSize, bool val)
{
    uint32_t n;

    SSF_REQUIRE((derOutOpt != NULL) || (derSize == 0u));

    if (!SSFASN1EncBool(derOutOpt, derSize, val, &n)) return 0;
    return n;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns bytes for an INTEGER from raw octets, or bytes needed when derOutOpt is NULL, else 0. */
/* --------------------------------------------------------------------------------------------- */
static uint32_t _SSFX509EncInt(uint8_t *derOutOpt, uint32_t derSize, const uint8_t *intBuf,
                               uint32_t intLen)
{
    uint32_t n;

    SSF_REQUIRE((derOutOpt != NULL) || (derSize == 0u));
    SSF_REQUIRE(intBuf != NULL);
    SSF_REQUIRE(intLen > 0u);

    if (!SSFASN1EncInt(derOutOpt, derSize, intBuf, intLen, &n)) return 0;
    return n;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns bytes for a positive INTEGER from a magnitude, or needed if derOutOpt NULL, else 0.   */
/* --------------------------------------------------------------------------------------------- */
static uint32_t _SSFX509EncUInt(uint8_t *derOutOpt, uint32_t derSize, const uint8_t *magBuf,
                                uint32_t magLen)
{
    uint32_t n;

    SSF_REQUIRE((derOutOpt != NULL) || (derSize == 0u));
    SSF_REQUIRE(magBuf != NULL);
    SSF_REQUIRE(magLen > 0u);

    if (!SSFASN1EncUInt(derOutOpt, derSize, magBuf, magLen, &n)) return 0;
    return n;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns bytes for an INTEGER from a uint64_t, or bytes needed when derOutOpt is NULL, else 0. */
/* --------------------------------------------------------------------------------------------- */
static uint32_t _SSFX509EncIntU64(uint8_t *derOutOpt, uint32_t derSize, uint64_t val)
{
    uint32_t n;

    SSF_REQUIRE((derOutOpt != NULL) || (derSize == 0u));

    if (!SSFASN1EncIntU64(derOutOpt, derSize, val, &n)) return 0;
    return n;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns bytes for a BIT STRING, or bytes needed when derOutOpt is NULL, else 0.               */
/* --------------------------------------------------------------------------------------------- */
static uint32_t _SSFX509EncBitString(uint8_t *derOutOpt, uint32_t derSize, const uint8_t *bits,
                                     uint32_t bitsLen, uint8_t unusedBits)
{
    uint32_t n;

    SSF_REQUIRE((derOutOpt != NULL) || (derSize == 0u));
    SSF_REQUIRE((bits != NULL) || (bitsLen == 0u));
    SSF_REQUIRE(unusedBits <= 7u);

    if (!SSFASN1EncBitString(derOutOpt, derSize, bits, bitsLen, unusedBits, &n)) return 0;
    return n;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns bytes for an OCTET STRING, or bytes needed when derOutOpt is NULL, else 0.            */
/* --------------------------------------------------------------------------------------------- */
static uint32_t _SSFX509EncOctetString(uint8_t *derOutOpt, uint32_t derSize, const uint8_t *octets,
                                       uint32_t octetsLen)
{
    uint32_t n;

    SSF_REQUIRE((derOutOpt != NULL) || (derSize == 0u));
    SSF_REQUIRE((octets != NULL) || (octetsLen == 0u));

    if (!SSFASN1EncOctetString(derOutOpt, derSize, octets, octetsLen, &n)) return 0;
    return n;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns bytes for a Time (UTCTime to 2049), or bytes needed if derOutOpt is NULL, else 0      */
/* --------------------------------------------------------------------------------------------- */
#define _SSF_X509_GENERALIZED_TIME_FROM (2524608000ull) /* 2050-01-01T00:00:00Z */
static uint32_t _SSFX509EncTime(uint8_t *derOutOpt, uint32_t derSize, uint64_t unixSec)
{
    uint32_t n;

    SSF_REQUIRE((derOutOpt != NULL) || (derSize == 0u));

    /* Is it 2050 or later? */
    if (unixSec >= _SSF_X509_GENERALIZED_TIME_FROM)
    {
        /* Yes */
        if (!SSFASN1EncGeneralizedTime(derOutOpt, derSize, unixSec, &n)) return 0;
    }
    else
    {
        /* No */
        if (!SSFASN1EncUTCTime(derOutOpt, derSize, unixSec, &n)) return 0;
    }
    return n;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns bytes for a tag and length header, or bytes needed when derOutOpt is NULL, else 0.    */
/* --------------------------------------------------------------------------------------------- */
static uint32_t _SSFX509EncTagLen(uint8_t *derOutOpt, uint32_t derSize, uint16_t tag,
                                  uint32_t contentLen)
{
    uint32_t n;

    SSF_REQUIRE((derOutOpt != NULL) || (derSize == 0u));

    if (!SSFASN1EncTagLen(derOutOpt, derSize, tag, contentLen, &n)) return 0;
    return n;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns derOutOpt + pos, or NULL when only measuring.                                         */
/* --------------------------------------------------------------------------------------------- */
static uint8_t *_SSFX509At(uint8_t *derOutOpt, uint32_t posInOut)
{
    return (derOutOpt == NULL) ? NULL : &derOutOpt[posInOut];
}

/* --------------------------------------------------------------------------------------------- */
/* Returns the bytes remaining in derOpt after pos, or 0 when only measuring.                    */
/* --------------------------------------------------------------------------------------------- */
static uint32_t _SSFX509Rem(const uint8_t *derOpt, uint32_t derSize, uint32_t pos)
{
    SSF_REQUIRE((derOpt == NULL) || (pos <= derSize));

    return (derOpt == NULL) ? 0u : (derSize - pos);
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if a child element produced n bytes and advances *pos by n, else false.          */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFX509Add(uint32_t *posInOut, uint32_t n)
{
    SSF_REQUIRE(posInOut != NULL);

    if (n == 0u) return false;
    /* Would the running length overflow? */
    if (n > (0xFFFFFFFFu - *posInOut))
    {
        /* Yes, too large to encode */
        return false;
    }
    *posInOut += n;
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if len raw bytes fit at *pos, copying them when writing, and advances *pos.      */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFX509AddBytes(uint8_t *derOutOpt, uint32_t derSize, uint32_t *posInOut,
                             const uint8_t *data, uint32_t len)
{
    SSF_REQUIRE((derOutOpt != NULL) || (derSize == 0u));
    SSF_REQUIRE(posInOut != NULL);
    SSF_REQUIRE((data != NULL) || (len == 0u));

    /* Would the running length overflow? */
    if (len > (0xFFFFFFFFu - *posInOut))
    {
        /* Yes, too large to encode */
        return false;
    }
    /* Is it writing? */
    if (derOutOpt != NULL)
    {
        /* Yes, do the bytes not fit? */
        if (_SSFX509Rem(derOutOpt, derSize, *posInOut) < len) return false;
        if (len > 0u) memcpy(&derOutOpt[*posInOut], data, len);
    }
    *posInOut += len;
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns bytes written or needed for tag wrapping the content fn emits, else 0 on failure.     */
/* --------------------------------------------------------------------------------------------- */
static uint32_t _SSFX509EncConstructed(uint8_t *derOutOpt, uint32_t derSize, uint16_t tag,
                                       _EncContentFn_t fn, const void *ctx)
{
    uint32_t innerLen;
    uint32_t hdrLen;
    uint32_t total;
    uint32_t written;

    SSF_REQUIRE((derOutOpt != NULL) || (derSize == 0u));
    SSF_REQUIRE(fn != NULL);

    /* Is the content not measurable? */
    if (!fn(NULL, 0, ctx, &innerLen))
    {
        /* Yes, propagate the failure */
        return 0;
    }
    hdrLen = _SSFX509EncTagLen(NULL, 0, tag, innerLen);
    if (hdrLen == 0u) return 0;
    /* Would the header and content together overflow? */
    if (innerLen > (0xFFFFFFFFu - hdrLen))
    {
        /* Yes, too large to encode */
        return 0;
    }
    total = hdrLen + innerLen;

    /* Is it only measuring? */
    if (derOutOpt == NULL) return total;

    /* Is the caller's buffer too small for the header and content? */
    if (derSize < total)
    {
        /* Yes */
        return 0;
    }

    /* No, header first since its length octets need the measured content size */
    if (_SSFX509EncTagLen(derOutOpt, derSize, tag, innerLen) != hdrLen) return 0;
    if (!fn(&derOutOpt[hdrLen], derSize - hdrLen, ctx, &written)) return 0;
    SSF_ENSURE(written == innerLen);
    return total;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if the nested constructed element arg describes is emitted, else false.          */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFX509EncNestedContent(uint8_t *derOutOpt, uint32_t derSize, const void *ctx,
                                     uint32_t *derLenOut)
{
    const _EncNested_t *n = (const _EncNested_t *)ctx;
    uint32_t pos = 0;

    SSF_REQUIRE((derOutOpt != NULL) || (derSize == 0u));
    SSF_REQUIRE(n != NULL);
    SSF_REQUIRE(n->fn != NULL);
    SSF_REQUIRE(derLenOut != NULL);

    if (!_SSFX509Add(&pos, _SSFX509EncConstructed(derOutOpt, derSize, n->tag, n->fn,
                                                  n->arg))) return false;
    *derLenOut = pos;
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if the tagged primitive arg describes is emitted, else false.                    */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFX509EncTaggedContent(uint8_t *derOutOpt, uint32_t derSize, const void *ctx,
                                     uint32_t *derLenOut)
{
    const _EncTagged_t *t = (const _EncTagged_t *)ctx;
    uint32_t pos = 0;

    SSF_REQUIRE((derOutOpt != NULL) || (derSize == 0u));
    SSF_REQUIRE(t != NULL);
    SSF_REQUIRE((t->data != NULL) || (t->len == 0u));
    SSF_REQUIRE(derLenOut != NULL);

    if (!_SSFX509Add(&pos, _SSFX509EncWrap(derOutOpt, derSize, t->tag, t->data, t->len)))
        return false;
    *derLenOut = pos;
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if the raw bytes arg describes are emitted, else false.                          */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFX509EncBytesContent(uint8_t *derOutOpt, uint32_t derSize, const void *ctx,
                                    uint32_t *derLenOut)
{
    const _EncBytes_t *b = (const _EncBytes_t *)ctx;
    uint32_t pos = 0;

    SSF_REQUIRE((derOutOpt != NULL) || (derSize == 0u));
    SSF_REQUIRE(b != NULL);
    SSF_REQUIRE((b->data != NULL) || (b->len == 0u));
    SSF_REQUIRE(derLenOut != NULL);

    if (!_SSFX509AddBytes(derOutOpt, derSize, &pos, b->data, b->len)) return false;
    *derLenOut = pos;
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Content: AttributeTypeAndValue { OID, PrintableString for countryName else UTF8String }.      */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFX509EncDNAttrSeqContent(uint8_t *derOutOpt, uint32_t derSize, const void *ctx,
                                        uint32_t *derLenOut)
{
    const _EncDNAttr_t *a = (const _EncDNAttr_t *)ctx;
    uint32_t pos = 0;
    uint16_t strTag;

    SSF_REQUIRE((derOutOpt != NULL) || (derSize == 0u));
    SSF_REQUIRE(a != NULL);
    SSF_REQUIRE(a->oid != NULL);
    SSF_REQUIRE(a->valueStr != NULL);
    SSF_REQUIRE(derLenOut != NULL);

    if (!_SSFX509Add(&pos, _SSFX509EncOIDRaw(_SSFX509At(derOutOpt, pos),
                                             _SSFX509Rem(derOutOpt, derSize, pos),
                                             a->oid, a->oidLen)))
        return false;
    /* Is it countryName, which RFC 5280 Appendix A defines as PrintableString? */
    if (_SSFX509OIDMatch(a->oid, a->oidLen, _SSFX509OidC, sizeof(_SSFX509OidC)))
    {
        /* Yes */
        strTag = SSF_ASN1_TAG_PRINTABLE_STRING;
    }
    else
    {
        /* No */
        strTag = SSF_ASN1_TAG_UTF8_STRING;
    }
    if (!_SSFX509Add(&pos, _SSFX509EncString(_SSFX509At(derOutOpt, pos),
                                             _SSFX509Rem(derOutOpt, derSize, pos),
                                             strTag, (const uint8_t *)a->valueStr,
                                             a->valueLen))) return false;
    *derLenOut = pos;
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns bytes for one RDN SET { SEQUENCE { OID, UTF8String } }, else 0 if over or not UTF-8.  */
/* --------------------------------------------------------------------------------------------- */
static uint32_t _SSFX509EncDNAttr(uint8_t *derOutOpt, uint32_t derSize, const uint8_t *oid,
                                  uint32_t oidLen, SSFCStrIn_t valueStr, uint32_t upperBound)
{
    _EncDNAttr_t attr;
    _EncNested_t seq;
    size_t valueLen;

    SSF_REQUIRE((derOutOpt != NULL) || (derSize == 0u));
    SSF_REQUIRE(oid != NULL);
    SSF_REQUIRE(valueStr != NULL);

    /* Is the value unterminated within the RFC 5280 upper bound for this attribute? */
    if (!SSFStrLen(valueStr, upperBound + 1u, &valueLen))
    {
        /* Yes, refuse to emit a non-conforming name */
        return 0;
    }
    /* No, is the value ill-formed UTF-8? */
    if (!SSFUTF8IsValid((const uint8_t *)valueStr, valueLen, false))
    {
        /* Yes, refuse to emit a non-conforming name */
        return 0;
    }
    /* No */
    attr.oid = oid;
    attr.oidLen = oidLen;
    attr.valueStr = valueStr;
    attr.valueLen = (uint32_t)valueLen;
    seq.tag = SSF_ASN1_TAG_SEQUENCE;
    seq.fn = _SSFX509EncDNAttrSeqContent;
    seq.arg = &attr;
    return _SSFX509EncConstructed(derOutOpt, derSize, SSF_ASN1_TAG_SET,
                                  _SSFX509EncNestedContent, &seq);
}

/* --------------------------------------------------------------------------------------------- */
/* Content: Name as a sequence of RDNs in C, ST, L, O, OU, CN order.                             */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFX509EncDNContent(uint8_t *derOutOpt, uint32_t derSize, const void *ctx,
                                 uint32_t *derLenOut)
{
    const SSFX509GenName_t *name = (const SSFX509GenName_t *)ctx;
    uint32_t pos = 0;
    size_t cLen;

    SSF_REQUIRE((derOutOpt != NULL) || (derSize == 0u));
    SSF_REQUIRE(name != NULL);
    SSF_REQUIRE(derLenOut != NULL);

    /* Is countryName present but not exactly two letters (RFC 5280 Appendix A)? */
    if ((name->c != NULL) &&
        ((!SSFStrLen(name->c, _UB_COUNTRY_NAME + 1u, &cLen)) || (cLen != _UB_COUNTRY_NAME)))
    {
        /* Yes, malformed */
        return false;
    }

    /* Is countryName present with a character outside PrintableString? */
    if ((name->c != NULL) &&
        ((!_SSFX509IsPrintableChar(name->c[0])) || (!_SSFX509IsPrintableChar(name->c[1]))))
    {
        /* Yes, malformed */
        return false;
    }
    /* No */

    /* Is countryName present and not encodable? */
    if ((name->c != NULL) &&
        (!_SSFX509Add(&pos, _SSFX509EncDNAttr(_SSFX509At(derOutOpt, pos),
                                              _SSFX509Rem(derOutOpt, derSize, pos),
                                              _SSFX509OidC, sizeof(_SSFX509OidC), name->c,
                                              _UB_COUNTRY_NAME))))
    {
        /* Yes */
        return false;
    }
    /* Is stateOrProvinceName present and not encodable? */
    if ((name->st != NULL) &&
        (!_SSFX509Add(&pos, _SSFX509EncDNAttr(_SSFX509At(derOutOpt, pos),
                                              _SSFX509Rem(derOutOpt, derSize, pos),
                                              _SSFX509OidST, sizeof(_SSFX509OidST), name->st,
                                              _UB_STATE_NAME))))
    {
        /* Yes */
        return false;
    }
    /* Is localityName present and not encodable? */
    if ((name->l != NULL) &&
        (!_SSFX509Add(&pos, _SSFX509EncDNAttr(_SSFX509At(derOutOpt, pos),
                                              _SSFX509Rem(derOutOpt, derSize, pos),
                                              _SSFX509OidL, sizeof(_SSFX509OidL), name->l,
                                              _UB_LOCALITY_NAME))))
    {
        /* Yes */
        return false;
    }
    /* Is organizationName present and not encodable? */
    if ((name->o != NULL) &&
        (!_SSFX509Add(&pos, _SSFX509EncDNAttr(_SSFX509At(derOutOpt, pos),
                                              _SSFX509Rem(derOutOpt, derSize, pos),
                                              _SSFX509OidO, sizeof(_SSFX509OidO), name->o,
                                              _UB_ORGANIZATION_NAME))))
    {
        /* Yes */
        return false;
    }
    /* Is organizationalUnitName present and not encodable? */
    if ((name->ou != NULL) &&
        (!_SSFX509Add(&pos, _SSFX509EncDNAttr(_SSFX509At(derOutOpt, pos),
                                              _SSFX509Rem(derOutOpt, derSize, pos),
                                              _SSFX509OidOU, sizeof(_SSFX509OidOU), name->ou,
                                              _UB_ORGANIZATIONAL_UNIT))))
    {
        /* Yes */
        return false;
    }
    /* Is commonName present and not encodable? */
    if ((name->cn != NULL) &&
        (!_SSFX509Add(&pos, _SSFX509EncDNAttr(_SSFX509At(derOutOpt, pos),
                                              _SSFX509Rem(derOutOpt, derSize, pos),
                                              _SSFX509OidCN, sizeof(_SSFX509OidCN), name->cn,
                                              _UB_COMMON_NAME))))
    {
        /* Yes */
        return false;
    }
    *derLenOut = pos;
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns bytes for a Name SEQUENCE, else 0 on failure.                                         */
/* --------------------------------------------------------------------------------------------- */
static uint32_t _SSFX509EncDN(uint8_t *derOutOpt, uint32_t derSize, const SSFX509GenName_t *name)
{
    SSF_REQUIRE((derOutOpt != NULL) || (derSize == 0u));
    SSF_REQUIRE(name != NULL);

    return _SSFX509EncConstructed(derOutOpt, derSize, SSF_ASN1_TAG_SEQUENCE,
                                  _SSFX509EncDNContent, name);
}

/* --------------------------------------------------------------------------------------------- */
/* Returns bytes for a verbatim DER Name, or bytes needed if derOutOpt is NULL, else 0           */
/* --------------------------------------------------------------------------------------------- */
static uint32_t _SSFX509EncRawName(uint8_t *derOutOpt, uint32_t derSize, const uint8_t *raw,
                                   uint32_t rawLen)
{
    SSFASN1Cursor_t c;
    SSFASN1Cursor_t inner;

    SSF_REQUIRE((derOutOpt != NULL) || (derSize == 0u));
    SSF_REQUIRE(raw != NULL);

    c.buf = raw;
    c.bufLen = rawLen;
    /* Is it anything but exactly one SEQUENCE TLV? */
    if ((!SSFASN1DecOpenConstructed(&c, SSF_ASN1_TAG_SEQUENCE, &inner, &c)) ||
        (!SSFASN1DecIsEmpty(&c))) return 0;
    /* No, is it writing? */
    if (derOutOpt != NULL)
    {
        /* Yes, is the buffer too small? */
        if (rawLen > derSize) return 0;
        memcpy(derOutOpt, raw, rawLen);
    }
    return rawLen;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if the generator name has no attributes (encodes as an empty SEQUENCE).          */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFX509GenNameIsEmpty(const SSFX509GenName_t *name)
{
    SSF_REQUIRE(name != NULL);

    return (name->cn == NULL) && (name->o == NULL) && (name->ou == NULL) && (name->c == NULL) &&
           (name->st == NULL) && (name->l == NULL);
}

/* --------------------------------------------------------------------------------------------- */
/* Content: AlgorithmIdentifier { OID, params } with optional raw DER parameters.                */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFX509EncAlgIdContent(uint8_t *derOutOpt, uint32_t derSize, const void *ctx,
                                    uint32_t *derLenOut)
{
    const _EncAlgId_t *a = (const _EncAlgId_t *)ctx;
    uint32_t pos = 0;

    SSF_REQUIRE((derOutOpt != NULL) || (derSize == 0u));
    SSF_REQUIRE(a != NULL);
    SSF_REQUIRE(a->oid != NULL);
    SSF_REQUIRE((a->params != NULL) || (a->paramsLen == 0u));
    SSF_REQUIRE(derLenOut != NULL);

    if (!_SSFX509Add(&pos, _SSFX509EncOIDRaw(_SSFX509At(derOutOpt, pos),
                                             _SSFX509Rem(derOutOpt, derSize, pos),
                                             a->oid, a->oidLen)))
        return false;
    if (!_SSFX509AddBytes(derOutOpt, derSize, &pos, a->params, a->paramsLen)) return false;
    *derLenOut = pos;
    return true;
}

/* An ASN.1 NULL TLV, the parameters of rsaEncryption */
static const uint8_t _SSFX509AsnNull[] = { 0x05u, 0x00u };

/* --------------------------------------------------------------------------------------------- */
/* Returns bytes for AlgorithmIdentifier SEQUENCE { OID, params }, else 0 on failure.            */
/* --------------------------------------------------------------------------------------------- */
static uint32_t _SSFX509EncAlgIdWithParams(uint8_t *derOutOpt, uint32_t derSize,
                                           const uint8_t *algOidRaw, uint32_t algOidRawLen,
                                           const uint8_t *paramsOpt, uint32_t paramsLen)
{
    _EncAlgId_t a;

    SSF_REQUIRE((derOutOpt != NULL) || (derSize == 0u));
    SSF_REQUIRE(algOidRaw != NULL);

    a.oid = algOidRaw;
    a.oidLen = algOidRawLen;
    a.params = paramsOpt;
    a.paramsLen = (paramsOpt == NULL) ? 0u : paramsLen;
    return _SSFX509EncConstructed(derOutOpt, derSize, SSF_ASN1_TAG_SEQUENCE,
                                  _SSFX509EncAlgIdContent, &a);
}

/* --------------------------------------------------------------------------------------------- */
/* Returns bytes for AlgorithmIdentifier SEQUENCE { OID }, else 0 on failure.                    */
/* --------------------------------------------------------------------------------------------- */
static uint32_t _SSFX509EncAlgId(uint8_t *derOutOpt, uint32_t derSize, const uint8_t *algOidRaw,
                                 uint32_t algOidRawLen)
{
    SSF_REQUIRE((derOutOpt != NULL) || (derSize == 0u));
    SSF_REQUIRE(algOidRaw != NULL);

    return _SSFX509EncAlgIdWithParams(derOutOpt, derSize, algOidRaw, algOidRawLen, NULL, 0u);
}

/* --------------------------------------------------------------------------------------------- */
/* Content: [0] EXPLICIT Version INTEGER.                                                        */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFX509EncVersionContent(uint8_t *derOutOpt, uint32_t derSize, const void *ctx,
                                      uint32_t *derLenOut)
{
    const SSFX509GenParams_t *p = (const SSFX509GenParams_t *)ctx;
    uint32_t pos = 0;

    SSF_REQUIRE((derOutOpt != NULL) || (derSize == 0u));
    SSF_REQUIRE(p != NULL);
    SSF_REQUIRE(derLenOut != NULL);

    if (!_SSFX509Add(&pos, _SSFX509EncIntU64(_SSFX509At(derOutOpt, pos),
                                             _SSFX509Rem(derOutOpt, derSize, pos),
                                             p->version))) return false;
    *derLenOut = pos;
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Content: Validity { notBefore Time, notAfter Time }.                                          */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFX509EncValidityContent(uint8_t *derOutOpt, uint32_t derSize, const void *ctx,
                                       uint32_t *derLenOut)
{
    const SSFX509GenParams_t *p = (const SSFX509GenParams_t *)ctx;
    uint32_t pos = 0;

    SSF_REQUIRE((derOutOpt != NULL) || (derSize == 0u));
    SSF_REQUIRE(p != NULL);
    SSF_REQUIRE(derLenOut != NULL);

    if (!_SSFX509Add(&pos, _SSFX509EncTime(_SSFX509At(derOutOpt, pos),
                                           _SSFX509Rem(derOutOpt, derSize, pos), p->notBefore)))
        return false;
    if (!_SSFX509Add(&pos, _SSFX509EncTime(_SSFX509At(derOutOpt, pos),
                                           _SSFX509Rem(derOutOpt, derSize, pos), p->notAfter)))
        return false;
    *derLenOut = pos;
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Content: EC AlgorithmIdentifier { OID id-ecPublicKey, OID namedCurve }.                       */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFX509EncECAlgContent(uint8_t *derOutOpt, uint32_t derSize, const void *ctx,
                                    uint32_t *derLenOut)
{
    const SSFX509GenParams_t *p = (const SSFX509GenParams_t *)ctx;
    uint32_t pos = 0;

    SSF_REQUIRE((derOutOpt != NULL) || (derSize == 0u));
    SSF_REQUIRE(p != NULL);
    SSF_REQUIRE(derLenOut != NULL);

    if (!_SSFX509Add(&pos, _SSFX509EncOIDRaw(_SSFX509At(derOutOpt, pos),
                                             _SSFX509Rem(derOutOpt, derSize, pos),
                                             p->pubKeyAlgOidRaw, p->pubKeyAlgOidRawLen)))
        return false;
    if (!_SSFX509Add(&pos, _SSFX509EncOIDRaw(_SSFX509At(derOutOpt, pos),
                                             _SSFX509Rem(derOutOpt, derSize, pos),
                                             p->ecCurveOidRaw, p->ecCurveOidRawLen)))
        return false;
    *derLenOut = pos;
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Content: SubjectPublicKeyInfo { algorithm, subjectPublicKey BIT STRING }.                     */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFX509EncSPKIContent(uint8_t *derOutOpt, uint32_t derSize, const void *ctx,
                                   uint32_t *derLenOut)
{
    const SSFX509GenParams_t *p = (const SSFX509GenParams_t *)ctx;
    uint32_t pos = 0;
    uint32_t n;

    SSF_REQUIRE((derOutOpt != NULL) || (derSize == 0u));
    SSF_REQUIRE(p != NULL);
    SSF_REQUIRE(derLenOut != NULL);

    /* Is it an EC key? */
    if (p->ecCurveOidRaw != NULL)
    {
        /* Yes, the algorithm carries the named curve as its parameter */
        n = _SSFX509EncConstructed(_SSFX509At(derOutOpt, pos), _SSFX509Rem(derOutOpt, derSize, pos),
                                   SSF_ASN1_TAG_SEQUENCE, _SSFX509EncECAlgContent, p);
    }
    /* No, is it rsaEncryption? */
    else if (_SSFX509OIDMatch(p->pubKeyAlgOidRaw, p->pubKeyAlgOidRawLen, _SSFX509OidRSA,
                              sizeof(_SSFX509OidRSA)))
    {
        /* Yes, its parameters are NULL (RFC 3279 2.3.1) */
        n = _SSFX509EncAlgIdWithParams(_SSFX509At(derOutOpt, pos),
                                       _SSFX509Rem(derOutOpt, derSize, pos), p->pubKeyAlgOidRaw,
                                       p->pubKeyAlgOidRawLen, _SSFX509AsnNull,
                                       sizeof(_SSFX509AsnNull));
    }
    else
    {
        /* No, bare algorithm identifier */
        n = _SSFX509EncAlgId(_SSFX509At(derOutOpt, pos), _SSFX509Rem(derOutOpt, derSize, pos),
                             p->pubKeyAlgOidRaw, p->pubKeyAlgOidRawLen);
    }
    if (!_SSFX509Add(&pos, n)) return false;
    if (!_SSFX509Add(&pos, _SSFX509EncBitString(_SSFX509At(derOutOpt, pos),
                                                _SSFX509Rem(derOutOpt, derSize, pos), p->pubKey,
                                                p->pubKeyLen, 0u))) return false;
    *derLenOut = pos;
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Content: Extension { OID, critical BOOLEAN OPTIONAL, extnValue OCTET STRING }.                */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFX509EncExtContent(uint8_t *derOutOpt, uint32_t derSize, const void *ctx,
                                  uint32_t *derLenOut)
{
    const _EncExt_t *e = (const _EncExt_t *)ctx;
    uint32_t pos = 0;

    SSF_REQUIRE((derOutOpt != NULL) || (derSize == 0u));
    SSF_REQUIRE(e != NULL);
    SSF_REQUIRE(e->oid != NULL);
    SSF_REQUIRE(e->valueFn != NULL);
    SSF_REQUIRE(derLenOut != NULL);

    if (!_SSFX509Add(&pos, _SSFX509EncOIDRaw(_SSFX509At(derOutOpt, pos),
                                             _SSFX509Rem(derOutOpt, derSize, pos),
                                             e->oid, e->oidLen)))
        return false;
    /* Is the extension critical and its BOOLEAN not encodable? */
    if ((e->critical) &&
        (!_SSFX509Add(&pos, _SSFX509EncBool(_SSFX509At(derOutOpt, pos),
                                            _SSFX509Rem(derOutOpt, derSize, pos),
                                            true))))
    {
        /* Yes */
        return false;
    }
    if (!_SSFX509Add(&pos, _SSFX509EncConstructed(_SSFX509At(derOutOpt, pos),
                                                  _SSFX509Rem(derOutOpt, derSize, pos),
                                                  SSF_ASN1_TAG_OCTET_STRING, e->valueFn,
                                                  e->valueArg)))
        return false;
    *derLenOut = pos;
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns bytes for one Extension SEQUENCE, else 0 on failure.                                  */
/* --------------------------------------------------------------------------------------------- */
static uint32_t _SSFX509EncExtension(uint8_t *derOutOpt, uint32_t derSize, const _EncExt_t *e)
{
    SSF_REQUIRE((derOutOpt != NULL) || (derSize == 0u));
    SSF_REQUIRE(e != NULL);

    return _SSFX509EncConstructed(derOutOpt, derSize, SSF_ASN1_TAG_SEQUENCE,
                                  _SSFX509EncExtContent, e);
}

/* --------------------------------------------------------------------------------------------- */
/* Content: BasicConstraints { cA BOOLEAN DEFAULT FALSE, pathLenConstraint INTEGER OPTIONAL }.   */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFX509EncBCSeqContent(uint8_t *derOutOpt, uint32_t derSize, const void *ctx,
                                    uint32_t *derLenOut)
{
    const SSFX509GenParams_t *p = (const SSFX509GenParams_t *)ctx;
    uint32_t pos = 0;
    uint8_t plVal;

    SSF_REQUIRE((derOutOpt != NULL) || (derSize == 0u));
    SSF_REQUIRE(p != NULL);
    SSF_REQUIRE(derLenOut != NULL);

    /* Is it a CA and its cA BOOLEAN not encodable? */
    if ((p->isCA) &&
        (!_SSFX509Add(&pos, _SSFX509EncBool(_SSFX509At(derOutOpt, pos),
                                            _SSFX509Rem(derOutOpt, derSize, pos),
                                            true))))
    {
        /* Yes */
        return false;
    }

    /* Is a path length constraint present? */
    if (p->pathLenConstraint >= 0)
    {
        /* Yes, single octet INTEGER */
        plVal = (uint8_t)p->pathLenConstraint;
        if (!_SSFX509Add(&pos, _SSFX509EncInt(_SSFX509At(derOutOpt, pos),
                                              _SSFX509Rem(derOutOpt, derSize, pos),
                                              &plVal, 1u))) return false;
    }
    *derLenOut = pos;
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Content: KeyUsage BIT STRING as a DER named bit list, trailing zero bits trimmed.             */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFX509EncKUValueContent(uint8_t *derOutOpt, uint32_t derSize, const void *ctx,
                                      uint32_t *derLenOut)
{
    const SSFX509GenParams_t *p = (const SSFX509GenParams_t *)ctx;
    uint32_t pos = 0;
    uint8_t kuBytes[2];
    uint32_t kuLen;
    uint8_t lastByte;
    uint8_t unused = 0;

    SSF_REQUIRE((derOutOpt != NULL) || (derSize == 0u));
    SSF_REQUIRE(p != NULL);
    SSF_REQUIRE(derLenOut != NULL);

    kuBytes[0] = (uint8_t)(p->keyUsageBits >> 8);
    kuBytes[1] = (uint8_t)(p->keyUsageBits & 0xFFu);

    /* DER drops trailing all-zero octets and counts the trailing zero bits of the last octet */
    kuLen = (kuBytes[1] != 0u) ? 2u : ((kuBytes[0] != 0u) ? 1u : 0u);
    /* Is any bit set? */
    if (kuLen > 0u)
    {
        /* Yes, count the trailing zero bits of the last octet */
        lastByte = kuBytes[kuLen - 1u];
        while ((lastByte & 0x01u) == 0u)
        {
            lastByte >>= 1;
            unused++;
        }
    }
    if (!_SSFX509Add(&pos, _SSFX509EncBitString(_SSFX509At(derOutOpt, pos),
                                                _SSFX509Rem(derOutOpt, derSize, pos), kuBytes,
                                                kuLen, unused)))
        return false;
    *derLenOut = pos;
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Content: ExtKeyUsageSyntax SEQUENCE OF KeyPurposeId.                                          */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFX509EncEKUSeqContent(uint8_t *derOutOpt, uint32_t derSize, const void *ctx,
                                     uint32_t *derLenOut)
{
    const SSFX509GenParams_t *p = (const SSFX509GenParams_t *)ctx;
    uint32_t pos = 0;

    SSF_REQUIRE((derOutOpt != NULL) || (derSize == 0u));
    SSF_REQUIRE(p != NULL);
    SSF_REQUIRE(derLenOut != NULL);

    /* Is serverAuth requested and not encodable? */
    if ((p->ekuServerAuth) &&
        (!_SSFX509Add(&pos, _SSFX509EncOIDRaw(_SSFX509At(derOutOpt, pos),
                                              _SSFX509Rem(derOutOpt, derSize, pos),
                                              _SSFX509OidEkuServerAuth,
                                              sizeof(_SSFX509OidEkuServerAuth)))))
    {
        /* Yes */
        return false;
    }
    /* Is clientAuth requested and not encodable? */
    if ((p->ekuClientAuth) &&
        (!_SSFX509Add(&pos, _SSFX509EncOIDRaw(_SSFX509At(derOutOpt, pos),
                                              _SSFX509Rem(derOutOpt, derSize, pos),
                                              _SSFX509OidEkuClientAuth,
                                              sizeof(_SSFX509OidEkuClientAuth)))))
    {
        /* Yes */
        return false;
    }
    /* Is codeSigning requested and not encodable? */
    if ((p->ekuCodeSigning) &&
        (!_SSFX509Add(&pos, _SSFX509EncOIDRaw(_SSFX509At(derOutOpt, pos),
                                              _SSFX509Rem(derOutOpt, derSize, pos),
                                              _SSFX509OidEkuCodeSigning,
                                              sizeof(_SSFX509OidEkuCodeSigning)))))
    {
        /* Yes */
        return false;
    }
    *derLenOut = pos;
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Content: GeneralNames with [2] dNSName and [7] iPAddress entries.                             */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFX509EncSANSeqContent(uint8_t *derOutOpt, uint32_t derSize, const void *ctx,
                                     uint32_t *derLenOut)
{
    const SSFX509GenParams_t *p = (const SSFX509GenParams_t *)ctx;
    const char **dns;
    const uint8_t **ip;
    uint32_t pos = 0;
    size_t dnsLen;

    SSF_REQUIRE((derOutOpt != NULL) || (derSize == 0u));
    SSF_REQUIRE(p != NULL);
    SSF_REQUIRE(derLenOut != NULL);

    dns = p->sanDNSNames;
    ip = p->sanIPAddrs;

    /* Is there another dNSName to emit? */
    while ((dns != NULL) && (*dns != NULL))
    {
        /* Yes, is it unterminated within the DNS name length bound? */
        if (!SSFStrLen(*dns, _UB_DNS_NAME + 1u, &dnsLen))
        {
            /* Yes, refuse to emit it */
            return false;
        }
        if (!_SSFX509Add(&pos, _SSFX509EncWrap(_SSFX509At(derOutOpt, pos),
                                               _SSFX509Rem(derOutOpt, derSize, pos),
                                               0x82u, (const uint8_t *)*dns, (uint32_t)dnsLen)))
            return false;
        dns++;
    }
    /* Is there another iPAddress to emit? */
    while ((ip != NULL) && (*ip != NULL))
    {
        /* Yes */
        if (!_SSFX509Add(&pos, _SSFX509EncWrap(_SSFX509At(derOutOpt, pos),
                                               _SSFX509Rem(derOutOpt, derSize, pos),
                                               0x87u, *ip, 4u)))
            return false;
        ip++;
    }
    *derLenOut = pos;
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Content: SubjectKeyIdentifier OCTET STRING.                                                   */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFX509EncSKIDValueContent(uint8_t *derOutOpt, uint32_t derSize, const void *ctx,
                                        uint32_t *derLenOut)
{
    const SSFX509GenParams_t *p = (const SSFX509GenParams_t *)ctx;
    uint32_t pos = 0;

    SSF_REQUIRE((derOutOpt != NULL) || (derSize == 0u));
    SSF_REQUIRE(p != NULL);
    SSF_REQUIRE(derLenOut != NULL);

    /* Is the key identifier beyond the supported bound? */
    if (p->skidLen > _UB_KEY_IDENTIFIER)
    {
        /* Yes, refuse to emit it */
        return false;
    }
    if (!_SSFX509Add(&pos, _SSFX509EncOctetString(_SSFX509At(derOutOpt, pos),
                                                  _SSFX509Rem(derOutOpt, derSize, pos), p->skid,
                                                  p->skidLen)))
        return false;
    *derLenOut = pos;
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Content: AuthorityKeyIdentifier { keyIdentifier [0] IMPLICIT OCTET STRING }.                  */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFX509EncAKIDSeqContent(uint8_t *derOutOpt, uint32_t derSize, const void *ctx,
                                      uint32_t *derLenOut)
{
    const SSFX509GenParams_t *p = (const SSFX509GenParams_t *)ctx;
    uint32_t pos = 0;

    SSF_REQUIRE((derOutOpt != NULL) || (derSize == 0u));
    SSF_REQUIRE(p != NULL);
    SSF_REQUIRE(derLenOut != NULL);

    /* Is the key identifier beyond the supported bound? */
    if (p->akidLen > _UB_KEY_IDENTIFIER)
    {
        /* Yes, refuse to emit it */
        return false;
    }
    if (!_SSFX509Add(&pos, _SSFX509EncWrap(_SSFX509At(derOutOpt, pos),
                                           _SSFX509Rem(derOutOpt, derSize, pos),
                                           0x80u, p->akid, p->akidLen)))
        return false;
    *derLenOut = pos;
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Content: GeneralSubtrees, each SEQUENCE { base GeneralName }, for the DNS and IP lists.       */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFX509EncSubtreesContent(uint8_t *derOutOpt, uint32_t derSize, const void *ctx,
                                       uint32_t *derLenOut)
{
    const _EncSubtrees_t *s = (const _EncSubtrees_t *)ctx;
    const char **dns;
    const uint8_t **ips;
    _EncTagged_t gn;
    uint32_t pos = 0;
    size_t dnsLen;

    SSF_REQUIRE((derOutOpt != NULL) || (derSize == 0u));
    SSF_REQUIRE(s != NULL);
    SSF_REQUIRE(derLenOut != NULL);

    dns = s->dns;
    ips = s->ips;

    /* Is there another dNSName subtree to emit? */
    while ((dns != NULL) && (*dns != NULL))
    {
        /* Yes, is it unterminated within the DNS name length bound? */
        if (!SSFStrLen(*dns, _UB_DNS_NAME + 1u, &dnsLen))
        {
            /* Yes, refuse to emit it */
            return false;
        }
        gn.tag = 0x82u;
        gn.data = (const uint8_t *)*dns;
        gn.len = (uint32_t)dnsLen;
        if (!_SSFX509Add(&pos, _SSFX509EncConstructed(_SSFX509At(derOutOpt, pos),
                                                      _SSFX509Rem(derOutOpt, derSize, pos),
                                                      SSF_ASN1_TAG_SEQUENCE,
                                                      _SSFX509EncTaggedContent, &gn)))
            return false;
        dns++;
    }
    /* Is there another iPAddress subtree to emit? */
    while ((ips != NULL) && (*ips != NULL))
    {
        /* Yes */
        gn.tag = 0x87u;
        gn.data = *ips;
        gn.len = 8u;
        if (!_SSFX509Add(&pos, _SSFX509EncConstructed(_SSFX509At(derOutOpt, pos),
                                                      _SSFX509Rem(derOutOpt, derSize, pos),
                                                      SSF_ASN1_TAG_SEQUENCE,
                                                      _SSFX509EncTaggedContent, &gn)))
            return false;
        ips++;
    }
    *derLenOut = pos;
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Content: NameConstraints { permittedSubtrees [0] OPTIONAL, excludedSubtrees [1] OPTIONAL }.   */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFX509EncNCSeqContent(uint8_t *derOutOpt, uint32_t derSize, const void *ctx,
                                    uint32_t *derLenOut)
{
    const SSFX509GenParams_t *p = (const SSFX509GenParams_t *)ctx;
    _EncSubtrees_t sub;
    uint32_t pos = 0;
    uint8_t idx;
    uint16_t tag;

    SSF_REQUIRE((derOutOpt != NULL) || (derSize == 0u));
    SSF_REQUIRE(p != NULL);
    SSF_REQUIRE(derLenOut != NULL);

    for (idx = 0; idx < 2u; idx++)
    {
        sub.dns = (idx == 0u) ? p->ncPermittedDNS : p->ncExcludedDNS;
        sub.ips = (idx == 0u) ? p->ncPermittedIPs : p->ncExcludedIPs;
        tag = (idx == 0u) ? SSF_ASN1_CONTEXT_EXPLICIT(0) : SSF_ASN1_CONTEXT_EXPLICIT(1);

        /* Is there any subtree in this list? */
        if (((sub.dns != NULL) && (*sub.dns != NULL)) || ((sub.ips != NULL) && (*sub.ips != NULL)))
        {
            /* Yes, emit the [n] IMPLICIT GeneralSubtrees */
            if (!_SSFX509Add(&pos, _SSFX509EncConstructed(_SSFX509At(derOutOpt, pos),
                                                          _SSFX509Rem(derOutOpt, derSize, pos), tag,
                                                          _SSFX509EncSubtreesContent, &sub)))
                return false;
        }
    }
    *derLenOut = pos;
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Content: the Extensions SEQUENCE OF Extension in BC, KU, EKU, raw, SAN, SKID, AKID, NC order. */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFX509EncExtListContent(uint8_t *derOutOpt, uint32_t derSize, const void *ctx,
                                      uint32_t *derLenOut)
{
    const SSFX509GenParams_t *p = (const SSFX509GenParams_t *)ctx;
    _EncNested_t seq;
    _EncBytes_t raw;
    _EncExt_t e;
    uint32_t pos = 0;

    SSF_REQUIRE((derOutOpt != NULL) || (derSize == 0u));
    SSF_REQUIRE(p != NULL);
    SSF_REQUIRE(derLenOut != NULL);

    seq.tag = SSF_ASN1_TAG_SEQUENCE;
    seq.arg = p;

    /* Is a Basic Constraints extension requested? */
    if (p->addBasicConstraints)
    {
        /* Yes */
        seq.fn = _SSFX509EncBCSeqContent;
        e.oid = _SSFX509OidBasicConstraints; e.oidLen = sizeof(_SSFX509OidBasicConstraints);
        e.critical = true; e.valueFn = _SSFX509EncNestedContent; e.valueArg = &seq;
        if (!_SSFX509Add(&pos, _SSFX509EncExtension(_SSFX509At(derOutOpt, pos),
                                                    _SSFX509Rem(derOutOpt, derSize, pos),
                                                    &e))) return false;
    }
    /* Is a Key Usage extension requested? */
    if (p->addKeyUsage)
    {
        /* Yes */
        e.oid = _SSFX509OidKeyUsage; e.oidLen = sizeof(_SSFX509OidKeyUsage);
        e.critical = true; e.valueFn = _SSFX509EncKUValueContent; e.valueArg = p;
        if (!_SSFX509Add(&pos, _SSFX509EncExtension(_SSFX509At(derOutOpt, pos),
                                                    _SSFX509Rem(derOutOpt, derSize, pos),
                                                    &e))) return false;
    }
    /* Is an Extended Key Usage extension requested? */
    if (p->addExtKeyUsage)
    {
        /* Yes */
        seq.fn = _SSFX509EncEKUSeqContent;
        e.oid = _SSFX509OidEKU; e.oidLen = sizeof(_SSFX509OidEKU);
        e.critical = false; e.valueFn = _SSFX509EncNestedContent; e.valueArg = &seq;
        if (!_SSFX509Add(&pos, _SSFX509EncExtension(_SSFX509At(derOutOpt, pos),
                                                    _SSFX509Rem(derOutOpt, derSize, pos),
                                                    &e))) return false;
    }
    /* Is a caller-encoded raw extension requested? */
    if (p->addRawExt)
    {
        /* Yes */
        raw.data = p->rawExtValue; raw.len = p->rawExtValueLen;
        e.oid = p->rawExtOid; e.oidLen = p->rawExtOidLen;
        e.critical = p->rawExtCritical; e.valueFn = _SSFX509EncBytesContent; e.valueArg = &raw;
        if (!_SSFX509Add(&pos, _SSFX509EncExtension(_SSFX509At(derOutOpt, pos),
                                                    _SSFX509Rem(derOutOpt, derSize, pos),
                                                    &e))) return false;
    }
    /* Is a Subject Alternative Name requested? */
    if ((p->sanDNSNames != NULL) || (p->sanIPAddrs != NULL))
    {
        /* Yes */
        seq.fn = _SSFX509EncSANSeqContent;
        e.oid = _SSFX509OidSAN; e.oidLen = sizeof(_SSFX509OidSAN);
        /* Critical when the subject is empty (RFC 5280 4.2.1.6) */
        e.critical = _SSFX509GenNameIsEmpty(&p->subject);
        e.valueFn = _SSFX509EncNestedContent; e.valueArg = &seq;
        if (!_SSFX509Add(&pos, _SSFX509EncExtension(_SSFX509At(derOutOpt, pos),
                                                    _SSFX509Rem(derOutOpt, derSize, pos),
                                                    &e))) return false;
    }
    /* Is a Subject Key Identifier requested? */
    if ((p->skid != NULL) && (p->skidLen > 0u))
    {
        /* Yes */
        e.oid = _SSFX509OidSKID; e.oidLen = sizeof(_SSFX509OidSKID);
        e.critical = false; e.valueFn = _SSFX509EncSKIDValueContent; e.valueArg = p;
        if (!_SSFX509Add(&pos, _SSFX509EncExtension(_SSFX509At(derOutOpt, pos),
                                                    _SSFX509Rem(derOutOpt, derSize, pos),
                                                    &e))) return false;
    }
    /* Is an Authority Key Identifier requested? */
    if ((p->akid != NULL) && (p->akidLen > 0u))
    {
        /* Yes */
        seq.fn = _SSFX509EncAKIDSeqContent;
        e.oid = _SSFX509OidAKID; e.oidLen = sizeof(_SSFX509OidAKID);
        e.critical = false; e.valueFn = _SSFX509EncNestedContent; e.valueArg = &seq;
        if (!_SSFX509Add(&pos, _SSFX509EncExtension(_SSFX509At(derOutOpt, pos),
                                                    _SSFX509Rem(derOutOpt, derSize, pos),
                                                    &e))) return false;
    }
    /* Is a Name Constraints extension requested? */
    if (p->addNameConstraints)
    {
        /* Yes */
        seq.fn = _SSFX509EncNCSeqContent;
        e.oid = _SSFX509OidNameConstraints; e.oidLen = sizeof(_SSFX509OidNameConstraints);
        e.critical = true; e.valueFn = _SSFX509EncNestedContent; e.valueArg = &seq;
        if (!_SSFX509Add(&pos, _SSFX509EncExtension(_SSFX509At(derOutOpt, pos),
                                                    _SSFX509Rem(derOutOpt, derSize, pos),
                                                    &e))) return false;
    }
    *derLenOut = pos;
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if p asks for at least one extension, whatever its version, else false.          */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFX509ExtensionsAsked(const SSFX509GenParams_t *p)
{
    SSF_REQUIRE(p != NULL);

    return ((p->addBasicConstraints) || (p->addKeyUsage) || (p->addExtKeyUsage) ||
            (p->addRawExt) || (p->sanDNSNames != NULL) || (p->sanIPAddrs != NULL) ||
            (p->skid != NULL) || (p->akid != NULL) || (p->addNameConstraints));
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if the TBS carries an extensions field: v3 with at least one asked for.          */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFX509HasExtensions(const SSFX509GenParams_t *p)
{
    SSF_REQUIRE(p != NULL);

    return ((p->version >= 2u) && _SSFX509ExtensionsAsked(p));
}

/* --------------------------------------------------------------------------------------------- */
/* Content: TBSCertificate fields in RFC 5280 Section 4.1 order.                                 */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFX509EncTBSContent(uint8_t *derOutOpt, uint32_t derSize, const void *ctx,
                                  uint32_t *derLenOut)
{
    const SSFX509GenParams_t *p = (const SSFX509GenParams_t *)ctx;
    _EncNested_t exts;
    uint32_t pos = 0;

    SSF_REQUIRE((derOutOpt != NULL) || (derSize == 0u));
    SSF_REQUIRE(p != NULL);
    SSF_REQUIRE(derLenOut != NULL);

    /* Is the version present (v1 omits the field)? */
    if (p->version >= 1u)
    {
        /* Yes, [0] EXPLICIT INTEGER */
        if (!_SSFX509Add(&pos, _SSFX509EncConstructed(_SSFX509At(derOutOpt, pos),
                                                      _SSFX509Rem(derOutOpt, derSize, pos),
                                                      SSF_ASN1_CONTEXT_EXPLICIT(0),
                                                      _SSFX509EncVersionContent, p)))
            return false;
    }
    /* The serial is an unsigned magnitude; encode it as a positive INTEGER */
    if (!_SSFX509Add(&pos, _SSFX509EncUInt(_SSFX509At(derOutOpt, pos),
                                           _SSFX509Rem(derOutOpt, derSize, pos),
                                           p->serial, p->serialLen)))
        return false;
    if (!_SSFX509Add(&pos, _SSFX509EncAlgIdWithParams(_SSFX509At(derOutOpt, pos),
                                                      _SSFX509Rem(derOutOpt, derSize, pos),
                                                      p->sigAlgOidRaw, p->sigAlgOidRawLen,
                                                      p->sigAlgParams, p->sigAlgParamsLen)))
        return false;
    /* Is the issuer given as Name DER (the CA certificate's own subject bytes)? */
    if (p->issuerRaw != NULL)
    {
        /* Yes, copy it verbatim so the names match byte for byte */
        if (!_SSFX509Add(&pos, _SSFX509EncRawName(_SSFX509At(derOutOpt, pos),
                                                  _SSFX509Rem(derOutOpt, derSize, pos),
                                                  p->issuerRaw, p->issuerRawLen))) return false;
    }
    /* No, encode it from its strings */
    else if (!_SSFX509Add(&pos, _SSFX509EncDN(_SSFX509At(derOutOpt, pos),
                                              _SSFX509Rem(derOutOpt, derSize, pos),
                                              &p->issuer))) return false;
    if (!_SSFX509Add(&pos, _SSFX509EncConstructed(_SSFX509At(derOutOpt, pos),
                                                  _SSFX509Rem(derOutOpt, derSize, pos),
                                                  SSF_ASN1_TAG_SEQUENCE,
                                                  _SSFX509EncValidityContent, p))) return false;
    if (!_SSFX509Add(&pos, _SSFX509EncDN(_SSFX509At(derOutOpt, pos),
                                         _SSFX509Rem(derOutOpt, derSize, pos),
                                         &p->subject))) return false;
    if (!_SSFX509Add(&pos, _SSFX509EncConstructed(_SSFX509At(derOutOpt, pos),
                                                  _SSFX509Rem(derOutOpt, derSize, pos),
                                                  SSF_ASN1_TAG_SEQUENCE,
                                                  _SSFX509EncSPKIContent, p))) return false;

    /* Are extensions requested? */
    if (_SSFX509HasExtensions(p))
    {
        /* Yes, [3] EXPLICIT SEQUENCE OF Extension */
        exts.tag = SSF_ASN1_TAG_SEQUENCE;
        exts.fn = _SSFX509EncExtListContent;
        exts.arg = p;
        if (!_SSFX509Add(&pos, _SSFX509EncConstructed(_SSFX509At(derOutOpt, pos),
                                                      _SSFX509Rem(derOutOpt, derSize, pos),
                                                      SSF_ASN1_CONTEXT_EXPLICIT(3),
                                                      _SSFX509EncNestedContent, &exts)))
            return false;
    }
    *derLenOut = pos;
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Asserts that p only asks for structures RFC 5280 allows.                                      */
/* --------------------------------------------------------------------------------------------- */
static void _SSFX509RequireGenParams(const SSFX509GenParams_t *p)
{
    const char **dns;

    SSF_REQUIRE(p != NULL);
    SSF_REQUIRE((p->version == 0u) || (p->version == 2u));
    SSF_REQUIRE((p->version == 2u) || (!_SSFX509ExtensionsAsked(p)));
    SSF_REQUIRE((p->issuerRaw == NULL) == (p->issuerRawLen == 0u));
    SSF_REQUIRE((p->skid == NULL) == (p->skidLen == 0u));
    SSF_REQUIRE((p->akid == NULL) == (p->akidLen == 0u));
    SSF_REQUIRE((!p->addExtKeyUsage) || (p->ekuServerAuth) || (p->ekuClientAuth) ||
                (p->ekuCodeSigning));
    SSF_REQUIRE(((p->sanDNSNames == NULL) && (p->sanIPAddrs == NULL)) ||
                ((p->sanDNSNames != NULL) && (p->sanDNSNames[0] != NULL)) ||
                ((p->sanIPAddrs != NULL) && (p->sanIPAddrs[0] != NULL)));
    for (dns = p->sanDNSNames; (dns != NULL) && (*dns != NULL); dns++)
    {
        SSF_REQUIRE((*dns)[0] != '\0');
    }
    SSF_REQUIRE((!p->addNameConstraints) ||
                ((p->ncPermittedDNS != NULL) && (p->ncPermittedDNS[0] != NULL)) ||
                ((p->ncPermittedIPs != NULL) && (p->ncPermittedIPs[0] != NULL)) ||
                ((p->ncExcludedDNS != NULL) && (p->ncExcludedDNS[0] != NULL)) ||
                ((p->ncExcludedIPs != NULL) && (p->ncExcludedIPs[0] != NULL)));
    SSF_REQUIRE((p->pathLenConstraint < 0) || ((p->addBasicConstraints) && (p->isCA)));
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if TBSCertificate encoded (or measured if derOutOpt NULL), with *derLenOut set   */
/* --------------------------------------------------------------------------------------------- */
bool SSFX509EncodeTBS(uint8_t *derOutOpt, uint32_t derSize, const SSFX509GenParams_t *params,
                      uint32_t *derLenOut)
{
    uint32_t total;

    SSF_REQUIRE((derOutOpt != NULL) || (derSize == 0u));
    SSF_REQUIRE(params != NULL);
    _SSFX509RequireGenParams(params);
    SSF_REQUIRE(derLenOut != NULL);

    *derLenOut = 0;
    total = _SSFX509EncConstructed(NULL, 0, SSF_ASN1_TAG_SEQUENCE, _SSFX509EncTBSContent, params);

    /* Is it unencodable or over the configured certificate size? */
    if ((total == 0u) || (total > SSF_X509_CONFIG_MAX_CERT_SIZE))
    {
        /* Yes, both passes report failure */
        return false;
    }

    /* No, is it only measuring? */
    if (derOutOpt == NULL)
    {
        /* Yes, report the size needed */
        *derLenOut = total;
        return true;
    }
    /* No, write it */
    *derLenOut = _SSFX509EncConstructed(derOutOpt, derSize, SSF_ASN1_TAG_SEQUENCE,
                                        _SSFX509EncTBSContent, params);
    return (*derLenOut != 0u);
}

/* --------------------------------------------------------------------------------------------- */
/* Content: Certificate { tbsCertificate, signatureAlgorithm, signatureValue BIT STRING }.       */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFX509EncCertContent(uint8_t *derOutOpt, uint32_t derSize, const void *ctx,
                                   uint32_t *derLenOut)
{
    const _EncCert_t *c = (const _EncCert_t *)ctx;
    uint32_t pos = 0;
    uint32_t tbsLen;

    SSF_REQUIRE((derOutOpt != NULL) || (derSize == 0u));
    SSF_REQUIRE(c != NULL);
    SSF_REQUIRE(c->params != NULL);
    SSF_REQUIRE(c->sig != NULL);
    SSF_REQUIRE(derLenOut != NULL);

    if (!SSFX509EncodeTBS(_SSFX509At(derOutOpt, pos), _SSFX509Rem(derOutOpt, derSize, pos),
                          c->params, &tbsLen)) return false;
    pos += tbsLen;
    if (!_SSFX509Add(&pos, _SSFX509EncAlgIdWithParams(_SSFX509At(derOutOpt, pos),
                                                      _SSFX509Rem(derOutOpt, derSize, pos),
                                                      c->params->sigAlgOidRaw,
                                                      c->params->sigAlgOidRawLen,
                                                      c->params->sigAlgParams,
                                                      c->params->sigAlgParamsLen)))
        return false;
    if (!_SSFX509Add(&pos, _SSFX509EncBitString(_SSFX509At(derOutOpt, pos),
                                                _SSFX509Rem(derOutOpt, derSize, pos), c->sig,
                                                c->sigLen, 0u)))
        return false;
    *derLenOut = pos;
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if Certificate encoded, or measured when derOutOpt is NULL, with *derLenOut set. */
/* --------------------------------------------------------------------------------------------- */
bool SSFX509EncodeCert(uint8_t *derOutOpt, uint32_t derSize, const SSFX509GenParams_t *params,
                       const uint8_t *signature, uint32_t signatureLen, uint32_t *derLenOut)
{
    _EncCert_t c;
    uint32_t total;

    SSF_REQUIRE((derOutOpt != NULL) || (derSize == 0u));
    SSF_REQUIRE(params != NULL);
    _SSFX509RequireGenParams(params);
    SSF_REQUIRE(signature != NULL);
    SSF_REQUIRE(derLenOut != NULL);

    *derLenOut = 0;
    c.params = params;
    c.sig = signature;
    c.sigLen = signatureLen;
    total = _SSFX509EncConstructed(NULL, 0, SSF_ASN1_TAG_SEQUENCE, _SSFX509EncCertContent, &c);

    /* Is it unencodable or over the configured certificate size? */
    if ((total == 0u) || (total > SSF_X509_CONFIG_MAX_CERT_SIZE))
    {
        /* Yes, both passes report failure */
        return false;
    }

    /* No, is it only measuring? */
    if (derOutOpt == NULL)
    {
        /* Yes, report the size needed */
        *derLenOut = total;
        return true;
    }
    /* No, write it */
    *derLenOut = _SSFX509EncConstructed(derOutOpt, derSize, SSF_ASN1_TAG_SEQUENCE,
                                        _SSFX509EncCertContent, &c);
    return (*derLenOut != 0u);
}

/* --------------------------------------------------------------------------------------------- */
/* Requires the CSR parameters to be complete: an EC key and a signature algorithm.              */
/* --------------------------------------------------------------------------------------------- */
static void _SSFX509RequireCSRParams(const SSFX509CSRParams_t *p)
{
    SSF_REQUIRE(p != NULL);
    SSF_REQUIRE(p->sigAlgOidRaw != NULL);
    SSF_REQUIRE(p->sigAlgOidRawLen > 0u);
    SSF_REQUIRE(p->pubKeyAlgOidRaw != NULL);
    SSF_REQUIRE(p->pubKeyAlgOidRawLen > 0u);
    SSF_REQUIRE(p->ecCurveOidRaw != NULL);
    SSF_REQUIRE(p->ecCurveOidRawLen > 0u);
    SSF_REQUIRE(p->pubKey != NULL);
    SSF_REQUIRE(p->pubKeyLen > 0u);
}

/* --------------------------------------------------------------------------------------------- */
/* Content: CertificationRequestInfo { version 0, subject, SPKI, attributes [0] empty }.         */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFX509EncCRIContent(uint8_t *derOutOpt, uint32_t derSize, const void *ctx,
                                  uint32_t *derLenOut)
{
    const SSFX509CSRParams_t *p = (const SSFX509CSRParams_t *)ctx;
    SSFX509GenParams_t key;
    uint32_t pos = 0;

    SSF_REQUIRE((derOutOpt != NULL) || (derSize == 0u));
    SSF_REQUIRE(p != NULL);
    SSF_REQUIRE(derLenOut != NULL);

    memset(&key, 0, sizeof(key));
    key.pubKeyAlgOidRaw = p->pubKeyAlgOidRaw;
    key.pubKeyAlgOidRawLen = p->pubKeyAlgOidRawLen;
    key.ecCurveOidRaw = p->ecCurveOidRaw;
    key.ecCurveOidRawLen = p->ecCurveOidRawLen;
    key.pubKey = p->pubKey;
    key.pubKeyLen = p->pubKeyLen;

    if (!_SSFX509Add(&pos, _SSFX509EncIntU64(_SSFX509At(derOutOpt, pos),
                                             _SSFX509Rem(derOutOpt, derSize, pos), 0u)))
        return false;
    if (!_SSFX509Add(&pos, _SSFX509EncDN(_SSFX509At(derOutOpt, pos),
                                         _SSFX509Rem(derOutOpt, derSize, pos),
                                         &p->subject))) return false;
    if (!_SSFX509Add(&pos, _SSFX509EncConstructed(_SSFX509At(derOutOpt, pos),
                                                  _SSFX509Rem(derOutOpt, derSize, pos),
                                                  SSF_ASN1_TAG_SEQUENCE,
                                                  _SSFX509EncSPKIContent, &key))) return false;
    if (!_SSFX509Add(&pos, _SSFX509EncTagLen(_SSFX509At(derOutOpt, pos),
                                             _SSFX509Rem(derOutOpt, derSize, pos),
                                             SSF_ASN1_CONTEXT_EXPLICIT(0), 0u))) return false;
    *derLenOut = pos;
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if CertificationRequestInfo encoded, or measured when derOutOpt is NULL.         */
/* --------------------------------------------------------------------------------------------- */
bool SSFX509EncodeCSRInfo(uint8_t *derOutOpt, uint32_t derSize, const SSFX509CSRParams_t *params,
                          uint32_t *derLenOut)
{
    uint32_t total;

    SSF_REQUIRE((derOutOpt != NULL) || (derSize == 0u));
    SSF_REQUIRE(params != NULL);
    _SSFX509RequireCSRParams(params);
    SSF_REQUIRE((derOutOpt == NULL) ||
                ((uintptr_t)params->pubKey >= ((uintptr_t)derOutOpt + derSize)) ||
                (((uintptr_t)params->pubKey + params->pubKeyLen) <= (uintptr_t)derOutOpt));
    SSF_REQUIRE(derLenOut != NULL);

    *derLenOut = 0;
    total = _SSFX509EncConstructed(NULL, 0, SSF_ASN1_TAG_SEQUENCE, _SSFX509EncCRIContent, params);

    /* Is it unencodable or over the configured certificate size? */
    if ((total == 0u) || (total > SSF_X509_CONFIG_MAX_CERT_SIZE))
    {
        /* Yes, both passes report failure */
        return false;
    }

    /* No, is it only measuring? */
    if (derOutOpt == NULL)
    {
        /* Yes, report the size needed */
        *derLenOut = total;
        return true;
    }
    /* No, write it */
    *derLenOut = _SSFX509EncConstructed(derOutOpt, derSize, SSF_ASN1_TAG_SEQUENCE,
                                        _SSFX509EncCRIContent, params);
    return (*derLenOut != 0u);
}

/* --------------------------------------------------------------------------------------------- */
/* Content: CertificationRequest { certificationRequestInfo, signatureAlgorithm, sig }.          */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFX509EncCSRContent(uint8_t *derOutOpt, uint32_t derSize, const void *ctx,
                                  uint32_t *derLenOut)
{
    const _EncCSR_t *c = (const _EncCSR_t *)ctx;
    uint32_t pos = 0;
    uint32_t criLen;

    SSF_REQUIRE((derOutOpt != NULL) || (derSize == 0u));
    SSF_REQUIRE(c != NULL);
    SSF_REQUIRE(c->params != NULL);
    SSF_REQUIRE(c->sig != NULL);
    SSF_REQUIRE(derLenOut != NULL);

    if (!SSFX509EncodeCSRInfo(_SSFX509At(derOutOpt, pos), _SSFX509Rem(derOutOpt, derSize, pos),
                              c->params, &criLen)) return false;
    pos += criLen;
    if (!_SSFX509Add(&pos, _SSFX509EncAlgId(_SSFX509At(derOutOpt, pos),
                                            _SSFX509Rem(derOutOpt, derSize, pos),
                                            c->params->sigAlgOidRaw,
                                            c->params->sigAlgOidRawLen))) return false;
    if (!_SSFX509Add(&pos, _SSFX509EncBitString(_SSFX509At(derOutOpt, pos),
                                                _SSFX509Rem(derOutOpt, derSize, pos), c->sig,
                                                c->sigLen, 0u))) return false;
    *derLenOut = pos;
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if CertificationRequest encoded, or measured when derOutOpt is NULL.             */
/* --------------------------------------------------------------------------------------------- */
bool SSFX509EncodeCSR(uint8_t *derOutOpt, uint32_t derSize, const SSFX509CSRParams_t *params,
                      const uint8_t *signature, uint32_t signatureLen, uint32_t *derLenOut)
{
    _EncCSR_t c;
    uint32_t total;

    SSF_REQUIRE((derOutOpt != NULL) || (derSize == 0u));
    SSF_REQUIRE(params != NULL);
    _SSFX509RequireCSRParams(params);
    SSF_REQUIRE((derOutOpt == NULL) ||
                ((uintptr_t)params->pubKey >= ((uintptr_t)derOutOpt + derSize)) ||
                (((uintptr_t)params->pubKey + params->pubKeyLen) <= (uintptr_t)derOutOpt));
    SSF_REQUIRE(signature != NULL);
    SSF_REQUIRE(signatureLen > 0u);
    SSF_REQUIRE((derOutOpt == NULL) ||
                ((uintptr_t)signature >= ((uintptr_t)derOutOpt + derSize)) ||
                (((uintptr_t)signature + signatureLen) <= (uintptr_t)derOutOpt));
    SSF_REQUIRE(derLenOut != NULL);

    *derLenOut = 0;
    c.params = params;
    c.sig = signature;
    c.sigLen = signatureLen;
    total = _SSFX509EncConstructed(NULL, 0, SSF_ASN1_TAG_SEQUENCE, _SSFX509EncCSRContent, &c);

    /* Is it unencodable or over the configured certificate size? */
    if ((total == 0u) || (total > SSF_X509_CONFIG_MAX_CERT_SIZE))
    {
        /* Yes, both passes report failure */
        return false;
    }

    /* No, is it only measuring? */
    if (derOutOpt == NULL)
    {
        /* Yes, report the size needed */
        *derLenOut = total;
        return true;
    }
    /* No, write it */
    *derLenOut = _SSFX509EncConstructed(derOutOpt, derSize, SSF_ASN1_TAG_SEQUENCE,
                                        _SSFX509EncCSRContent, &c);
    return (*derLenOut != 0u);
}

/* --------------------------------------------------------------------------------------------- */
/* ADDITIONAL OID HELPERS                                                                        */
/* --------------------------------------------------------------------------------------------- */

/* --------------------------------------------------------------------------------------------- */
/* Returns true if the key is id-ecPublicKey on P-384, else false.                               */
/* --------------------------------------------------------------------------------------------- */
bool SSFX509IsKeyP384(const SSFX509Cert_t *cert)
{
    SSF_REQUIRE(cert != NULL);
    return (_SSFX509OIDMatch(cert->pubKeyAlgOidRaw, cert->pubKeyAlgOidRawLen,
                             _SSFX509OidEcPubKey, sizeof(_SSFX509OidEcPubKey)) &&
            _SSFX509OIDMatch(cert->ecCurveOidRaw, cert->ecCurveOidRawLen,
                             _SSFX509OidP384, sizeof(_SSFX509OidP384)));
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if the signature algorithm is ecdsa-with-SHA384, else false.                     */
/* --------------------------------------------------------------------------------------------- */
bool SSFX509IsSigECDSASHA384(const SSFX509Cert_t *cert)
{
    SSF_REQUIRE(cert != NULL);
    return _SSFX509OIDMatch(cert->sigAlgOidRaw, cert->sigAlgOidRawLen,
                            _SSFX509OidEcdsaSHA384, sizeof(_SSFX509OidEcdsaSHA384));
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if the signature algorithm is id-RSASSA-PSS with hash, else false.               */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFX509IsRSAPSSHash(const SSFX509Cert_t *cert, SSFRSAHash_t hash)
{
#if _SSF_X509_RSA_PSS == 1
    SSFRSAHash_t pssHash;
    uint32_t saltLen;
#endif /* _SSF_X509_RSA_PSS == 1 */

    SSF_REQUIRE(cert != NULL);
    SSF_REQUIRE((hash > SSF_RSA_HASH_MIN) && (hash < SSF_RSA_HASH_MAX));

    /* Is the signature algorithm anything but id-RSASSA-PSS? */
    if (!_SSFX509OIDMatch(cert->sigAlgOidRaw, cert->sigAlgOidRawLen, _SSFX509OidRSAPSS,
                          sizeof(_SSFX509OidRSAPSS)))
    {
        /* Yes */
        return false;
    }
#if _SSF_X509_RSA_PSS == 1
    /* No, do the PSS parameters fail to parse? */
    if (!_SSFX509ParsePSSParams(cert->sigAlgParams, cert->sigAlgParamsLen, &pssHash, &saltLen))
    {
        /* Yes, the parameters are absent, malformed or unsupported */
        return false;
    }
    return (pssHash == hash);
#else /* _SSF_X509_RSA_PSS == 1 */
    /* No, PSS is compiled out so only the OID can be checked */
    return true;
#endif /* _SSF_X509_RSA_PSS == 1 */
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if the signature algorithm is RSA-PSS with SHA-256, else false.                  */
/* --------------------------------------------------------------------------------------------- */
bool SSFX509IsSigRSAPSSSHA256(const SSFX509Cert_t *cert)
{
    SSF_REQUIRE(cert != NULL);
    return _SSFX509IsRSAPSSHash(cert, SSF_RSA_HASH_SHA256);
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if the signature algorithm is RSA-PSS with SHA-384, else false.                  */
/* --------------------------------------------------------------------------------------------- */
bool SSFX509IsSigRSAPSSSHA384(const SSFX509Cert_t *cert)
{
    SSF_REQUIRE(cert != NULL);
    return _SSFX509IsRSAPSSHash(cert, SSF_RSA_HASH_SHA384);
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if the signature algorithm is sha256WithRSAEncryption, else false.               */
/* --------------------------------------------------------------------------------------------- */
bool SSFX509IsSigRSAPKCS1SHA256(const SSFX509Cert_t *cert)
{
    SSF_REQUIRE(cert != NULL);
    return _SSFX509OIDMatch(cert->sigAlgOidRaw, cert->sigAlgOidRawLen,
                            _SSFX509OidRSAPKCS1SHA256, sizeof(_SSFX509OidRSAPKCS1SHA256));
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if the signature algorithm is sha384WithRSAEncryption, else false.               */
/* --------------------------------------------------------------------------------------------- */
bool SSFX509IsSigRSAPKCS1SHA384(const SSFX509Cert_t *cert)
{
    SSF_REQUIRE(cert != NULL);
    return _SSFX509OIDMatch(cert->sigAlgOidRaw, cert->sigAlgOidRawLen,
                            _SSFX509OidRSAPKCS1SHA384, sizeof(_SSFX509OidRSAPKCS1SHA384));
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if the signature algorithm is sha512WithRSAEncryption, else false.               */
/* --------------------------------------------------------------------------------------------- */
bool SSFX509IsSigRSAPKCS1SHA512(const SSFX509Cert_t *cert)
{
    SSF_REQUIRE(cert != NULL);
    return _SSFX509OIDMatch(cert->sigAlgOidRaw, cert->sigAlgOidRawLen,
                            _SSFX509OidRSAPKCS1SHA512, sizeof(_SSFX509OidRSAPKCS1SHA512));
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if the subject public key algorithm is id-Ed25519 (RFC 8410), else false.        */
/* --------------------------------------------------------------------------------------------- */
bool SSFX509IsKeyEd25519(const SSFX509Cert_t *cert)
{
    SSF_REQUIRE(cert != NULL);
    return _SSFX509OIDMatch(cert->pubKeyAlgOidRaw, cert->pubKeyAlgOidRawLen,
                            _SSFX509OidEd25519, sizeof(_SSFX509OidEd25519));
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if the signature algorithm is id-Ed25519 (RFC 8410), else false.                 */
/* --------------------------------------------------------------------------------------------- */
bool SSFX509IsSigEd25519(const SSFX509Cert_t *cert)
{
    SSF_REQUIRE(cert != NULL);
    return _SSFX509OIDMatch(cert->sigAlgOidRaw, cert->sigAlgOidRawLen,
                            _SSFX509OidEd25519, sizeof(_SSFX509OidEd25519));
}

/* --------------------------------------------------------------------------------------------- */
/* CHAIN VERIFICATION                                                                            */
/* --------------------------------------------------------------------------------------------- */

/* --------------------------------------------------------------------------------------------- */
/* Returns true if hostnameStr matches a dNSName SAN value per RFC 6125 Sec. 6.4.3, else false.  */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFX509HostnameMatch(const char *hostnameStr, const uint8_t *sanVal,
                                  uint32_t sanValLen)
{
    const char *dot;
    size_t hostLenSz;
    uint32_t hostLen;
    uint32_t domainLen;
    uint32_t sanDomainLen;
    uint32_t b;
    bool baseHasDot = false;

    SSF_REQUIRE(hostnameStr != NULL);
    SSF_REQUIRE(sanVal != NULL);

    /* Is the hostname unterminated within the longest possible DNS name? */
    if (!SSFStrLen(hostnameStr, _UB_DNS_NAME + 1u, &hostLenSz))
    {
        /* Yes, nothing that long can match a dNSName */
        return false;
    }
    hostLen = (uint32_t)hostLenSz;

    /* Does the hostname or the SAN end in "." (absolute form, refused: one name, one spelling)? */
    if (((hostLen != 0u) && (hostnameStr[hostLen - 1u] == '.')) ||
        ((sanValLen != 0u) && (sanVal[sanValLen - 1u] == (uint8_t)'.')))
    {
        /* Yes, it matches nothing */
        return false;
    }

    /* No, is it a wildcard SAN of the form "*.base"? */
    if ((sanValLen >= 2u) && (sanVal[0] == (uint8_t)'*') && (sanVal[1] == (uint8_t)'.'))
    {
        /* Yes, the wildcard stands for exactly the leftmost hostname label */
        dot = hostnameStr;

        /* Is dot still inside the leftmost label? */
        while ((*dot != '\0') && (*dot != '.'))
        {
            /* Yes */
            dot++;
        }

        /* Is the leftmost label empty or not followed by a dot? */
        if ((*dot != '.') || (dot == hostnameStr))
        {
            /* Yes, nothing for the wildcard to match */
            return false;
        }

        /* Is the rest of the hostname exactly as long as ".base"? */
        domainLen = hostLen - (uint32_t)(dot - hostnameStr);
        sanDomainLen = sanValLen - 2u;
        if (domainLen != (sanDomainLen + 1u)) return false;

        /* Does base have an interior dot, so "*.com" never matches (CA/B Forum BR 3.2.2.6)? */
        for (b = 2u; b < sanValLen; b++)
        {
            /* Is this byte a dot? */
            if (sanVal[b] == (uint8_t)'.')
            {
                /* Yes */
                baseHasDot = true;
                break;
            }
        }
        if (!baseHasDot) return false;
        return _SSFX509MemEqI((const uint8_t *)dot, &sanVal[1], sanDomainLen + 1u);
    }

    /* No, exact match ignoring ASCII case */
    if (hostLen != sanValLen) return false;
    return _SSFX509MemEqI((const uint8_t *)hostnameStr, sanVal, hostLen);
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if ipStr is a dotted-decimal IPv4 address written into ipOut, else false.        */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFX509ParseIPv4(const char *ipStr, uint8_t ipOut[4])
{
    uint32_t octet;
    uint32_t i;
    uint32_t digitCount;

    SSF_REQUIRE(ipStr != NULL);
    SSF_REQUIRE(ipOut != NULL);

    for (i = 0; i < 4u; i++)
    {
        octet = 0;
        digitCount = 0;

        /* Is the next character a decimal digit? */
        while ((*ipStr >= '0') && (*ipStr <= '9'))
        {
            /* Yes, is it a second digit after a leading zero, which inet_aton reads as octal? */
            if ((digitCount == 1u) && (octet == 0u))
            {
                /* Yes, "010" is ambiguous, so it is not an IPv4 literal */
                return false;
            }
            /* No */
            octet = (octet * 10u) + (uint32_t)(*ipStr - '0');
            if (octet > 255u) return false;
            ipStr++;
            digitCount++;
        }
        if (digitCount == 0u) return false;
        ipOut[i] = (uint8_t)octet;

        /* Are more octets to come? */
        if (i < 3u)
        {
            /* Yes, a dot must separate them */
            if (*ipStr != '.') return false;
            ipStr++;
        }
    }
    return (*ipStr == '\0');
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if hostStr is only ASCII digits and dots (no DNS name is all-numeric).           */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFX509IsNumericHost(const char *hostStr)
{
    uint32_t n;

    SSF_REQUIRE(hostStr != NULL);

    for (n = 0; (hostStr[n] != '\0') && (n <= _UB_DNS_NAME); n++)
    {
        /* Is this character something other than a digit or a dot? */
        if (((hostStr[n] < '0') || (hostStr[n] > '9')) && (hostStr[n] != '.'))
        {
            /* Yes */
            return false;
        }
        /* No */
    }
    return (n > 0u);
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if hostnameStr is an IPv4 literal equal to a 4-byte iPAddress SAN, else false.   */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFX509IPAddressMatch(const char *hostnameStr, const uint8_t *sanIP,
                                   uint32_t sanIPLen)
{
    uint8_t parsedIP[4];

    SSF_REQUIRE(hostnameStr != NULL);
    SSF_REQUIRE(sanIP != NULL);

    /* Is the SAN entry not IPv4, the only form supported? */
    if (sanIPLen != 4u) return false;
    if (!_SSFX509ParseIPv4(hostnameStr, parsedIP)) return false;
    return (memcmp(parsedIP, sanIP, 4u) == 0);
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if hostnameStr is an IPv4 literal equal to the iPAddress SAN value, else false.  */
/* --------------------------------------------------------------------------------------------- */
bool SSFX509MatchIPAddress(const char *hostnameStr, const uint8_t *sanIP, uint32_t sanIPLen)
{
    SSF_REQUIRE(hostnameStr != NULL);
    SSF_REQUIRE(sanIP != NULL);

    return _SSFX509IPAddressMatch(hostnameStr, sanIP, sanIPLen);
}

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
/* Returns true if RSAPublicKey der has n of at least the minimum size, and an odd e >= 3 of at  */
/* most the maximum width.                                                                       */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFX509RSAKeyPolicyOK(const uint8_t *der, uint32_t derLen)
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

/* --------------------------------------------------------------------------------------------- */
/* Returns true if the subject public key algorithm is id-alg-hss-lms-hashsig, else false.       */
/* --------------------------------------------------------------------------------------------- */
bool SSFX509IsKeyHSSLMS(const SSFX509Cert_t *cert)
{
    SSF_REQUIRE(cert != NULL);
    return _SSFX509OIDMatch(cert->pubKeyAlgOidRaw, cert->pubKeyAlgOidRawLen,
                            _SSFX509OidHSSLMS, sizeof(_SSFX509OidHSSLMS));
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if the signature algorithm is id-alg-hss-lms-hashsig, else false.                */
/* --------------------------------------------------------------------------------------------- */
bool SSFX509IsSigHSSLMS(const SSFX509Cert_t *cert)
{
    SSF_REQUIRE(cert != NULL);
    return _SSFX509OIDMatch(cert->sigAlgOidRaw, cert->sigAlgOidRawLen,
                            _SSFX509OidHSSLMS, sizeof(_SSFX509OidHSSLMS));
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if the subject public key algorithm is id-ml-dsa-44, else false.                 */
/* --------------------------------------------------------------------------------------------- */
bool SSFX509IsKeyMLDSA44(const SSFX509Cert_t *cert)
{
    SSF_REQUIRE(cert != NULL);
    return _SSFX509OIDMatch(cert->pubKeyAlgOidRaw, cert->pubKeyAlgOidRawLen,
                            _SSFX509OidMLDSA44, sizeof(_SSFX509OidMLDSA44));
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if the subject public key algorithm is id-ml-dsa-65, else false.                 */
/* --------------------------------------------------------------------------------------------- */
bool SSFX509IsKeyMLDSA65(const SSFX509Cert_t *cert)
{
    SSF_REQUIRE(cert != NULL);
    return _SSFX509OIDMatch(cert->pubKeyAlgOidRaw, cert->pubKeyAlgOidRawLen,
                            _SSFX509OidMLDSA65, sizeof(_SSFX509OidMLDSA65));
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if the subject public key algorithm is id-ml-dsa-87, else false.                 */
/* --------------------------------------------------------------------------------------------- */
bool SSFX509IsKeyMLDSA87(const SSFX509Cert_t *cert)
{
    SSF_REQUIRE(cert != NULL);
    return _SSFX509OIDMatch(cert->pubKeyAlgOidRaw, cert->pubKeyAlgOidRawLen,
                            _SSFX509OidMLDSA87, sizeof(_SSFX509OidMLDSA87));
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if the signature algorithm is id-ml-dsa-44, else false.                          */
/* --------------------------------------------------------------------------------------------- */
bool SSFX509IsSigMLDSA44(const SSFX509Cert_t *cert)
{
    SSF_REQUIRE(cert != NULL);
    return _SSFX509OIDMatch(cert->sigAlgOidRaw, cert->sigAlgOidRawLen,
                            _SSFX509OidMLDSA44, sizeof(_SSFX509OidMLDSA44));
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if the signature algorithm is id-ml-dsa-65, else false.                          */
/* --------------------------------------------------------------------------------------------- */
bool SSFX509IsSigMLDSA65(const SSFX509Cert_t *cert)
{
    SSF_REQUIRE(cert != NULL);
    return _SSFX509OIDMatch(cert->sigAlgOidRaw, cert->sigAlgOidRawLen,
                            _SSFX509OidMLDSA65, sizeof(_SSFX509OidMLDSA65));
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if the signature algorithm is id-ml-dsa-87, else false.                          */
/* --------------------------------------------------------------------------------------------- */
bool SSFX509IsSigMLDSA87(const SSFX509Cert_t *cert)
{
    SSF_REQUIRE(cert != NULL);
    return _SSFX509OIDMatch(cert->sigAlgOidRaw, cert->sigAlgOidRawLen,
                            _SSFX509OidMLDSA87, sizeof(_SSFX509OidMLDSA87));
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if oid is an id-slh-dsa-* OID, with its set in paramOutOpt if given              */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFX509SLHDSAOid(const uint8_t *oid, uint32_t oidLen, SSFSLHDSAParam_t *paramOutOpt)
{
    uint8_t last;

    SSF_REQUIRE((oid != NULL) || (oidLen == 0u));

    /* Is it outside the SLH-DSA arc? */
    if ((oidLen != (uint32_t)_SSF_X509_SLHDSA_OID_LEN) ||
        (memcmp(oid, _SSFX509OidSLHDSAPrefix, sizeof(_SSFX509OidSLHDSAPrefix)) != 0)) return false;
    last = oid[sizeof(_SSFX509OidSLHDSAPrefix)];
    /* No, is its last byte outside the pure range? */
    if ((last < _SSF_X509_SLHDSA_OID_FIRST) ||
        (last >= (uint8_t)(_SSF_X509_SLHDSA_OID_FIRST + (uint8_t)SSF_SLHDSA_PARAM_MAX)))
    {
        /* Yes */
        return false;
    }
    /* No */
    if (paramOutOpt != NULL) *paramOutOpt = (SSFSLHDSAParam_t)(last - _SSF_X509_SLHDSA_OID_FIRST);
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if the public key algorithm is id-slh-dsa-*, with its set in paramOutOpt         */
/* --------------------------------------------------------------------------------------------- */
bool SSFX509IsKeySLHDSA(const SSFX509Cert_t *cert, SSFSLHDSAParam_t *paramOutOpt)
{
    SSF_REQUIRE(cert != NULL);
    return _SSFX509SLHDSAOid(cert->pubKeyAlgOidRaw, cert->pubKeyAlgOidRawLen, paramOutOpt);
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if the signature algorithm is id-slh-dsa-*, with its set in paramOutOpt          */
/* --------------------------------------------------------------------------------------------- */
bool SSFX509IsSigSLHDSA(const SSFX509Cert_t *cert, SSFSLHDSAParam_t *paramOutOpt)
{
    SSF_REQUIRE(cert != NULL);
    return _SSFX509SLHDSAOid(cert->sigAlgOidRaw, cert->sigAlgOidRawLen, paramOutOpt);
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
    size_t need = SSFSLHDSAGetPKSize(p);

    SSF_REQUIRE((digestOidOpt != NULL) || (digestOidLen == 0u));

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

/* --------------------------------------------------------------------------------------------- */
/* Returns true if sig over data verifies with key; sigOpt NULL checks all but the math          */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFX509VerifySigKey(const SSFX509PubKey_t *key, const uint8_t *sigAlgOidRaw,
                                 uint32_t sigAlgOidRawLen, const uint8_t *sigAlgParamsOpt,
                                 uint32_t sigAlgParamsLen, const uint8_t *digestAlgOidRawOpt,
                                 uint32_t digestAlgOidRawLen, const uint8_t *data,
                                 uint32_t dataLen, const uint8_t *sigOpt, uint32_t sigLen)
{
    const uint8_t *sig = sigOpt;
    SSFECCurve_t curve;
    SSFRSAHash_t hashId;
    const uint8_t *impliedOid;
    uint32_t impliedOidLen;
    uint8_t hash[SSF_SHA2_512_BYTE_SIZE];
    size_t hashLen;
#if _SSF_X509_RSA_PSS == 1
    uint32_t saltLen;
#endif /* _SSF_X509_RSA_PSS == 1 */
#if SSF_MLDSA_ENABLE
    SSFMLDSAParam_t mldsaSet;
    const uint8_t *mldsaOid;
#endif /* SSF_MLDSA_ENABLE */
#if SSF_SLHDSA_ENABLE
    SSFSLHDSAParam_t slhdsaSet;
#endif /* SSF_SLHDSA_ENABLE */
    bool isEcdsa256;
#if _SSF_X509_RSA_PKCS1 == 1
    bool isRsaPlain;
#endif /* _SSF_X509_RSA_PKCS1 == 1 */
    bool checkOnly;
    bool ok;

    SSF_REQUIRE(key != NULL);
    SSF_REQUIRE(sigAlgOidRaw != NULL);
    SSF_REQUIRE((sigAlgParamsOpt != NULL) || (sigAlgParamsLen == 0u));
    SSF_REQUIRE((digestAlgOidRawOpt != NULL) || (digestAlgOidRawLen == 0u));
    SSF_REQUIRE((data != NULL) || (dataLen == 0u));
    checkOnly = (sigOpt == NULL);

    /* Is the key empty (an untrusted issuer's key can reach here)? */
    if ((key->pubKey == NULL) || (key->pubKeyLen == 0u))
    {
        /* Yes, nothing to verify with; the verifiers would trap on it */
        SSF_TLS_TRACE_CERT_ERROR(_SSF_X509_TRACE_CTX, "VerifySig: empty public key");
        return false;
    }
    /* No, hand the key to the scheme the signature algorithm selects */

    /* Is it ECDSA with SHA-256 or SHA-384 (OID selects the hash, key the curve, RFC 5758)? */
    isEcdsa256 = _SSFX509OIDMatch(sigAlgOidRaw, sigAlgOidRawLen, _SSFX509OidEcdsaSHA256,
                                  sizeof(_SSFX509OidEcdsaSHA256));
    if ((isEcdsa256) ||
        (_SSFX509OIDMatch(sigAlgOidRaw, sigAlgOidRawLen, _SSFX509OidEcdsaSHA384,
                          sizeof(_SSFX509OidEcdsaSHA384))))
    {
        /* Yes, is the key not an EC key or are parameters present (RFC 5758 3.2)? */
        if ((!_SSFX509KeyAlgIs(key, _SSFX509OidEcPubKey, sizeof(_SSFX509OidEcPubKey))) ||
            (sigAlgParamsLen != 0u))
        {
            /* Yes */
            SSF_TLS_TRACE_CERT_ERROR(_SSF_X509_TRACE_CTX,
                "VerifySig: ECDSA needs an id-ecPublicKey key and absent parameters");
            return false;
        }
        /* No */
        hashId = isEcdsa256 ? SSF_RSA_HASH_SHA256 : SSF_RSA_HASH_SHA384;

        /* Does a given digest algorithm differ from the one the signature algorithm implies? */
        impliedOid = _SSFX509OIDForHash(hashId, &impliedOidLen);
        if (!_SSFX509DigestAgrees(digestAlgOidRawOpt, digestAlgOidRawLen, impliedOid,
                                  impliedOidLen))
        {
            /* Yes */
            SSF_TLS_TRACE_CERT_ERROR(_SSF_X509_TRACE_CTX,
                "VerifySig: digest algorithm disagrees with ECDSA signature algorithm");
            return false;
        }
        _SSFX509Digest(hashId, data, dataLen, hash, sizeof(hash), &hashLen);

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
        if (checkOnly) return true;

        /* No, key's pubKey is the SEC 1 point; ssfecdsa truncates a long digest (RFC 5758 3.2) */
        ok = SSFECDSAVerify(curve, key->pubKey, (size_t)key->pubKeyLen, hash, hashLen, sig,
                            (size_t)sigLen);
        SSF_TLS_TRACE_CERT_DEBUG(_SSF_X509_TRACE_CTX,
            "VerifySig: ECDSA curve=%d pubKeyLen=%lu sigLen=%lu -> %s", curve,
            (unsigned long)key->pubKeyLen, (unsigned long)sigLen, ok ? "OK" : "FAIL");
        return ok;
    }

    /* Compiled out schemes fall through to the unsupported-algorithm rejection below */
#if _SSF_X509_RSA_PKCS1 == 1
    /* Is it RSA PKCS#1 v1.5, by a hashed-with-RSA OID or plain rsaEncryption (RFC 3370 3.2)? */
    isRsaPlain = _SSFX509OIDMatch(sigAlgOidRaw, sigAlgOidRawLen, _SSFX509OidRSA,
                                  sizeof(_SSFX509OidRSA));
    if ((isRsaPlain) ||
        (_SSFX509OIDMatch(sigAlgOidRaw, sigAlgOidRawLen, _SSFX509OidRSAPKCS1SHA256,
                          sizeof(_SSFX509OidRSAPKCS1SHA256))) ||
        (_SSFX509OIDMatch(sigAlgOidRaw, sigAlgOidRawLen, _SSFX509OidRSAPKCS1SHA384,
                          sizeof(_SSFX509OidRSAPKCS1SHA384))) ||
        (_SSFX509OIDMatch(sigAlgOidRaw, sigAlgOidRawLen, _SSFX509OidRSAPKCS1SHA512,
                          sizeof(_SSFX509OidRSAPKCS1SHA512))))
    {
        /* Yes, is the key not an rsaEncryption key? */
        if (!_SSFX509KeyAlgIs(key, _SSFX509OidRSA, sizeof(_SSFX509OidRSA)))
        {
            /* Yes */
            SSF_TLS_TRACE_CERT_ERROR(_SSF_X509_TRACE_CTX,
                "VerifySig: RSA PKCS#1 v1.5 needs an rsaEncryption key");
            return false;
        }
        /* No, are the parameters something other than absent or NULL (RFC 4055 5)? */
        if ((sigAlgParamsLen != 0u) &&
            ((sigAlgParamsLen != 2u) || (sigAlgParamsOpt[0] != 0x05u) ||
             (sigAlgParamsOpt[1] != 0x00u)))
        {
            /* Yes */
            SSF_TLS_TRACE_CERT_ERROR(_SSF_X509_TRACE_CTX,
                "VerifySig: RSA PKCS#1 v1.5 parameters must be NULL or absent (%lu bytes)",
                (unsigned long)sigAlgParamsLen);
            return false;
        }
        /* No, is it plain rsaEncryption? */
        if (isRsaPlain)
        {
            /* Yes, does the digest algorithm, which alone names the hash, name none supported? */
            if (!_SSFX509HashFromOID(digestAlgOidRawOpt, digestAlgOidRawLen, &hashId))
            {
                /* Yes */
                SSF_TLS_TRACE_CERT_ERROR(_SSF_X509_TRACE_CTX,
                    "VerifySig: rsaEncryption needs a SHA-2 digest algorithm (%lu bytes given)",
                    (unsigned long)digestAlgOidRawLen);
                return false;
            }
        }
        else
        {
            /* No, the OID names the hash; is it SHA-256? */
            if (_SSFX509OIDMatch(sigAlgOidRaw, sigAlgOidRawLen, _SSFX509OidRSAPKCS1SHA256,
                                 sizeof(_SSFX509OidRSAPKCS1SHA256)))
            {
                /* Yes */
                hashId = SSF_RSA_HASH_SHA256;
            }
            /* No, is it SHA-384? */
            else if (_SSFX509OIDMatch(sigAlgOidRaw, sigAlgOidRawLen, _SSFX509OidRSAPKCS1SHA384,
                                      sizeof(_SSFX509OidRSAPKCS1SHA384)))
            {
                /* Yes */
                hashId = SSF_RSA_HASH_SHA384;
            }
            else
            {
                /* No, SHA-512 */
                hashId = SSF_RSA_HASH_SHA512;
            }
            impliedOid = _SSFX509OIDForHash(hashId, &impliedOidLen);

            /* Does a given digest algorithm differ from the OID's hash? */
            if (!_SSFX509DigestAgrees(digestAlgOidRawOpt, digestAlgOidRawLen, impliedOid,
                                      impliedOidLen))
            {
                /* Yes */
                SSF_TLS_TRACE_CERT_ERROR(_SSF_X509_TRACE_CTX,
                    "VerifySig: digest algorithm disagrees with RSA signature algorithm");
                return false;
            }
        }
        _SSFX509Digest(hashId, data, dataLen, hash, sizeof(hash), &hashLen);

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
        if (checkOnly) return true;

        /* No, verify with key's pubKey, the DER RSAPublicKey from the SPKI BIT STRING */
        ok = SSFRSAVerifyPKCS1(key->pubKey, (size_t)key->pubKeyLen, hashId, hash, hashLen,
                               sig, (size_t)sigLen);
        SSF_TLS_TRACE_CERT_DEBUG(_SSF_X509_TRACE_CTX,
            "VerifySig: RSA-PKCS1 hash=%d pubKeyLen=%lu sigLen=%lu -> %s", hashId,
            (unsigned long)key->pubKeyLen, (unsigned long)sigLen, ok ? "OK" : "FAIL");
        return ok;
    }
#endif /* _SSF_X509_RSA_PKCS1 == 1 */

#if _SSF_X509_RSA_PSS == 1
    /* Is it RSA-PSS, whose parameters select the hash and salt length (RFC 4055)? */
    if (_SSFX509OIDMatch(sigAlgOidRaw, sigAlgOidRawLen, _SSFX509OidRSAPSS,
                         sizeof(_SSFX509OidRSAPSS)))
    {
        /* Yes, is the key neither rsaEncryption nor id-RSASSA-PSS (RFC 4055 1.2)? */
        if ((!_SSFX509KeyAlgIs(key, _SSFX509OidRSA, sizeof(_SSFX509OidRSA))) &&
            (!_SSFX509KeyAlgIs(key, _SSFX509OidRSAPSS, sizeof(_SSFX509OidRSAPSS))))
        {
            /* Yes */
            SSF_TLS_TRACE_CERT_ERROR(_SSF_X509_TRACE_CTX,
                "VerifySig: RSA-PSS needs an rsaEncryption or id-RSASSA-PSS key");
            return false;
        }
        /* No, are the RSASSA-PSS-params malformed or unsupported? */
        if (!_SSFX509ParsePSSParams(sigAlgParamsOpt, sigAlgParamsLen, &hashId, &saltLen))
        {
            /* Yes, never verify under substituted defaults */
            SSF_TLS_TRACE_CERT_ERROR(_SSF_X509_TRACE_CTX,
                "VerifySig: RSA-PSS parameters absent, malformed or unsupported");
            return false;
        }
        /* No */

        /* Does a given digest algorithm differ from the hash the parameters select? */
        impliedOid = _SSFX509OIDForHash(hashId, &impliedOidLen);
        if (!_SSFX509DigestAgrees(digestAlgOidRawOpt, digestAlgOidRawLen, impliedOid,
                                  impliedOidLen))
        {
            /* Yes */
            SSF_TLS_TRACE_CERT_ERROR(_SSF_X509_TRACE_CTX,
                "VerifySig: digest algorithm disagrees with RSA-PSS parameters");
            return false;
        }
        _SSFX509Digest(hashId, data, dataLen, hash, sizeof(hash), &hashLen);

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
        if (checkOnly) return true;

        /* No, verify the signature */
        ok = SSFRSAVerifyPSS(key->pubKey, (size_t)key->pubKeyLen, hashId, hash, hashLen,
                             (size_t)saltLen, sig, (size_t)sigLen);
        SSF_TLS_TRACE_CERT_DEBUG(_SSF_X509_TRACE_CTX,
            "VerifySig: RSA-PSS hash=%d pubKeyLen=%lu sigLen=%lu -> %s", hashId,
            (unsigned long)key->pubKeyLen, (unsigned long)sigLen, ok ? "OK" : "FAIL");
        return ok;
    }
#endif /* _SSF_X509_RSA_PSS == 1 */

    /* Is it Ed25519, which signs the data itself (RFC 8410)? */
    if (_SSFX509OIDMatch(sigAlgOidRaw, sigAlgOidRawLen, _SSFX509OidEd25519,
                         sizeof(_SSFX509OidEd25519)))
    {
        /* Yes, is the key not id-Ed25519 or are parameters present (RFC 8410 3)? */
        if ((!_SSFX509KeyAlgIs(key, _SSFX509OidEd25519, sizeof(_SSFX509OidEd25519))) ||
            (sigAlgParamsLen != 0u))
        {
            /* Yes */
            SSF_TLS_TRACE_CERT_ERROR(_SSF_X509_TRACE_CTX,
                "VerifySig: Ed25519 needs an id-Ed25519 key and absent parameters");
            return false;
        }
        /* No, is a given digest algorithm not SHA-512, its only pairing (RFC 8419)? */
        if (!_SSFX509DigestAgrees(digestAlgOidRawOpt, digestAlgOidRawLen, _SSFX509OidSHA512,
                                  sizeof(_SSFX509OidSHA512)))
        {
            /* Yes */
            SSF_TLS_TRACE_CERT_ERROR(_SSF_X509_TRACE_CTX,
                "VerifySig: Ed25519 requires the SHA-512 digest algorithm");
            return false;
        }

        /* Is the key or signature not the size Ed25519 defines? */
        if ((key->pubKeyLen != SSF_ED25519_PUB_KEY_SIZE) || (sigLen != SSF_ED25519_SIG_SIZE))
        {
            /* Yes, malformed */
            SSF_TLS_TRACE_CERT_ERROR(_SSF_X509_TRACE_CTX,
                "VerifySig: Ed25519 bad key/sig size (pubKey=%lu sig=%lu)",
                (unsigned long)key->pubKeyLen, (unsigned long)sigLen);
            return false;
        }
        /* No, is it only checking? */
        if (checkOnly) return true;

        /* No, verify the signature */
        ok = SSFEd25519Verify(key->pubKey, data, dataLen, sig);
        SSF_TLS_TRACE_CERT_DEBUG(_SSF_X509_TRACE_CTX,
            "VerifySig: Ed25519 pubKeyLen=%lu sigLen=%lu -> %s",
            (unsigned long)key->pubKeyLen, (unsigned long)sigLen, ok ? "OK" : "FAIL");
        return ok;
    }

#if SSF_LMS_ENABLE
    /* Is it HSS / LMS, which signs the data itself (RFC 9802 7.1, RFC 9708 3)? */
    if (_SSFX509OIDMatch(sigAlgOidRaw, sigAlgOidRawLen, _SSFX509OidHSSLMS,
                         sizeof(_SSFX509OidHSSLMS)))
    {
        const uint8_t *treeDigest;
        uint32_t treeDigestLen;

        /* Yes, is the key not HSS / LMS (with L and top LMS type) or are parameters present? */
        if ((!_SSFX509KeyAlgIs(key, _SSFX509OidHSSLMS, sizeof(_SSFX509OidHSSLMS))) ||
            (key->pubKeyLen < 8u) || (sigAlgParamsLen != 0u))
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
        if (!_SSFX509DigestAgrees(digestAlgOidRawOpt, digestAlgOidRawLen, treeDigest,
                                  treeDigestLen))
        {
            /* Yes */
            SSF_TLS_TRACE_CERT_ERROR(_SSF_X509_TRACE_CTX,
                "VerifySig: digest algorithm is not the HSS/LMS tree's hash");
            return false;
        }
        /* No, is it only checking (ssflms checks types and lengths when verifying)? */
        if (checkOnly) return true;

        /* No; ssflms checks every type, length and level of the key and signature */
        ok = SSFLMSVerify(key->pubKey, (size_t)key->pubKeyLen, sig, (size_t)sigLen, data,
                          (size_t)dataLen);
        SSF_TLS_TRACE_CERT_DEBUG(_SSF_X509_TRACE_CTX,
            "VerifySig: HSS/LMS pubKeyLen=%lu sigLen=%lu -> %s",
            (unsigned long)key->pubKeyLen, (unsigned long)sigLen, ok ? "OK" : "FAIL");
        return ok;
    }
#endif /* SSF_LMS_ENABLE */

#if SSF_MLDSA_ENABLE
    /* Is it an enabled ML-DSA set, which signs the data itself (RFC 9881 3)? */
    if (_SSFX509MLDSASet(sigAlgOidRaw, sigAlgOidRawLen, &mldsaSet, &mldsaOid))
    {
        /* Yes, is the key of another set or are parameters present (RFC 9881 2)? */
        if ((!_SSFX509KeyAlgIs(key, mldsaOid, (uint32_t)sizeof(_SSFX509OidMLDSA44))) ||
            (sigAlgParamsLen != 0u))
        {
            /* Yes */
            SSF_TLS_TRACE_CERT_ERROR(_SSF_X509_TRACE_CTX,
                "VerifySig: ML-DSA needs a key of the same set and absent parameters");
            return false;
        }
        /* No, is a given digest algorithm unsuitable for the set (RFC 9882 3.3)? */
        if (!_SSFX509MLDSADigestOk(mldsaSet, digestAlgOidRawOpt, digestAlgOidRawLen))
        {
            /* Yes */
            SSF_TLS_TRACE_CERT_ERROR(_SSF_X509_TRACE_CTX,
                "VerifySig: digest algorithm too weak for the ML-DSA set, or unknown");
            return false;
        }
        /* No, is the key or signature not the set's size? */
        if (!_SSFX509MLDSASizesOk(mldsaSet, key->pubKeyLen, sigLen))
        {
            /* Yes */
            SSF_TLS_TRACE_CERT_ERROR(_SSF_X509_TRACE_CTX,
                "VerifySig: ML-DSA bad key/sig size (pubKey=%lu sig=%lu)",
                (unsigned long)key->pubKeyLen, (unsigned long)sigLen);
            return false;
        }
        /* No, is it only checking? */
        if (checkOnly) return true;

        /* No; pure ML-DSA with the empty context string */
        ok = SSFMLDSAVerify(mldsaSet, key->pubKey, (size_t)key->pubKeyLen, data, (size_t)dataLen,
                            NULL, 0, sig, (size_t)sigLen);
        SSF_TLS_TRACE_CERT_DEBUG(_SSF_X509_TRACE_CTX,
            "VerifySig: ML-DSA pubKeyLen=%lu sigLen=%lu -> %s",
            (unsigned long)key->pubKeyLen, (unsigned long)sigLen, ok ? "OK" : "FAIL");
        return ok;
    }
#endif /* SSF_MLDSA_ENABLE */

#if SSF_SLHDSA_ENABLE
    /* Is it an SLH-DSA set of an enabled family, which signs the data itself (RFC 9909 4)? */
    if (_SSFX509SLHDSAOid(sigAlgOidRaw, sigAlgOidRawLen, &slhdsaSet) &&
        (((slhdsaSet < SSF_SLHDSA_PARAM_SHAKE_128S) && (SSF_SLHDSA_CONFIG_ENABLE_SHA2 == 1)) ||
         ((slhdsaSet >= SSF_SLHDSA_PARAM_SHAKE_128S) && (SSF_SLHDSA_CONFIG_ENABLE_SHAKE == 1))))
    {
        /* Yes, is the key of another set or are parameters present (RFC 9909 3)? */
        if ((!_SSFX509KeyAlgIs(key, sigAlgOidRaw, sigAlgOidRawLen)) || (sigAlgParamsLen != 0u))
        {
            /* Yes */
            SSF_TLS_TRACE_CERT_ERROR(_SSF_X509_TRACE_CTX,
                "VerifySig: SLH-DSA needs a key of the same set and absent parameters");
            return false;
        }
        /* No, is a given digest algorithm too short for the set (RFC 9814 4)? */
        if (!_SSFX509SLHDSADigestOk(slhdsaSet, digestAlgOidRawOpt, digestAlgOidRawLen))
        {
            /* Yes */
            SSF_TLS_TRACE_CERT_ERROR(_SSF_X509_TRACE_CTX,
                "VerifySig: digest algorithm too short for the SLH-DSA set, or unknown");
            return false;
        }
        /* No, is the key or signature not the set's size? */
        if ((key->pubKeyLen != SSFSLHDSAGetPKSize(slhdsaSet)) ||
            (sigLen != SSFSLHDSAGetSigSize(slhdsaSet)))
        {
            /* Yes */
            SSF_TLS_TRACE_CERT_ERROR(_SSF_X509_TRACE_CTX,
                "VerifySig: SLH-DSA bad key/sig size (pubKey=%lu sig=%lu)",
                (unsigned long)key->pubKeyLen, (unsigned long)sigLen);
            return false;
        }
        /* No, is it only checking? */
        if (checkOnly) return true;

        /* No; pure SLH-DSA with the empty context string */
        ok = SSFSLHDSAVerify(slhdsaSet, key->pubKey, (size_t)key->pubKeyLen, data,
                             (size_t)dataLen, NULL, 0, sig, (size_t)sigLen);
        SSF_TLS_TRACE_CERT_DEBUG(_SSF_X509_TRACE_CTX,
            "VerifySig: SLH-DSA pubKeyLen=%lu sigLen=%lu -> %s",
            (unsigned long)key->pubKeyLen, (unsigned long)sigLen, ok ? "OK" : "FAIL");
        return ok;
    }
#endif /* SSF_SLHDSA_ENABLE */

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

/* --------------------------------------------------------------------------------------------- */
/* Returns true if issuer and subject Names are byte-identical raw DER, else false.              */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFX509NameEquals(const SSFX509Name_t *issuer, const SSFX509Name_t *subject)
{
    SSF_REQUIRE(issuer != NULL);
    SSF_REQUIRE(subject != NULL);

    /* Is either raw Name missing? */
    if ((issuer->raw == NULL) || (subject->raw == NULL))
    {
        /* Yes */
        return false;
    }
    /* No */
    if (issuer->rawLen != subject->rawLen) return false;
    return (memcmp(issuer->raw, subject->raw, issuer->rawLen) == 0);
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if a dNSName satisfies a dNSName constraint (RFC 5280 4.2.1.10), else false.     */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFX509NCDNSMatch(const uint8_t *name, uint32_t nameLen, const uint8_t *constraint,
                               uint32_t constraintLen)
{
    uint32_t offset;

    SSF_REQUIRE(name != NULL);
    SSF_REQUIRE((constraint != NULL) || (constraintLen == 0u));

    /* An empty constraint matches every name */
    if (constraintLen == 0u) return true;

    /* Is it the leading-dot form some CAs use, meaning proper subdomains only? */
    if (constraint[0] == (uint8_t)'.')
    {
        /* Yes, the name must be longer than the constraint and end with it */
        if (nameLen <= constraintLen) return false;
        return _SSFX509MemEqI(&name[nameLen - constraintLen], constraint, constraintLen);
    }

    /* No, the name is the constraint itself or ends with "." followed by the constraint */
    if (nameLen < constraintLen) return false;
    offset = nameLen - constraintLen;

    /* Is the name longer than the constraint without a "." before the suffix? */
    if ((offset != 0u) && (name[offset - 1u] != (uint8_t)'.'))
    {
        /* Yes */
        return false;
    }
    /* No */
    return _SSFX509MemEqI(&name[offset], constraint, constraintLen);
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if wildcard dNSName "*.R" has a one-label expansion inside a constraint          */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFX509NCDNSWildMatch(const uint8_t *name, uint32_t nameLen,
                                   const uint8_t *constraint, uint32_t constraintLen)
{
    const uint8_t *r;
    uint32_t rLen;
    uint32_t lLen;
    uint32_t i;

    SSF_REQUIRE(name != NULL);
    SSF_REQUIRE((constraint != NULL) || (constraintLen == 0u));

    /* Is the name other than "*." followed by a non-empty base? */
    if ((nameLen < 3u) || (name[0] != (uint8_t)'*') || (name[1] != (uint8_t)'.'))
    {
        /* Yes, no wildcard to expand */
        return false;
    }
    /* No */
    r = &name[2];
    rLen = nameLen - 2u;

    /* An empty constraint matches every name */
    if (constraintLen == 0u) return true;

    /* Is it the leading-dot form ".D", proper subdomains of D only? */
    if (constraint[0] == (uint8_t)'.')
    {
        /* Yes, L.R is one exactly when R is D or ends with ".D" */
        if ((rLen == (constraintLen - 1u)) && _SSFX509MemEqI(r, &constraint[1], rLen)) return true;
        return ((rLen > constraintLen) &&
                _SSFX509MemEqI(&r[rLen - constraintLen], constraint, constraintLen));
    }

    /* No, L.R is C or under it when R is C or under it, ... */
    if (_SSFX509NCDNSMatch(r, rLen, constraint, constraintLen)) return true;

    /* ... or when C is itself "L.R" for some one label L */
    if (constraintLen <= (rLen + 1u)) return false;
    lLen = (constraintLen - rLen) - 1u;
    if (constraint[lLen] != (uint8_t)'.') return false;
    if (!_SSFX509MemEqI(&constraint[lLen + 1u], r, rLen)) return false;
    for (i = 0; i < lLen; i++)
    {
        /* Does the part before R hold a dot, so it is more than one label? */
        if (constraint[i] == (uint8_t)'.')
        {
            /* Yes, a wildcard expansion cannot be it */
            return false;
        }
    }
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if a 4-byte IPv4 SAN lies within an 8-byte address plus mask constraint.         */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFX509NCIPMatch(const uint8_t *ip, uint32_t ipLen, const uint8_t *constraint,
                              uint32_t constraintLen)
{
    uint32_t i;

    SSF_REQUIRE(ip != NULL);
    SSF_REQUIRE(constraint != NULL);

    /* Is it other than an IPv4 SAN against an IPv4 constraint, the only form supported? */
    if ((ipLen != 4u) || (constraintLen != 8u))
    {
        /* Yes */
        return false;
    }
    /* No */
    for (i = 0; i < 4u; i++)
    {
        if ((ip[i] & constraint[4u + i]) != (constraint[i] & constraint[4u + i])) return false;
    }
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if one SAN entry matches one Name Constraints subtree of the same type           */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFX509NCSubtreeMatch(const SSFX509SAN_t *san, const SSFX509NameConstraint_t *subtree,
                                   bool excluded)
{
    uint32_t nameLen;

    SSF_REQUIRE(san != NULL);
    SSF_REQUIRE(subtree != NULL);

    if (subtree->type != san->type) return false;

    /* Is it a dNSName subtree? */
    if (subtree->type == SSF_X509_SAN_DNS)
    {
        /* Yes, the name without one trailing "." (the absolute form of the same name) */
        nameLen = san->valLen;
        if ((nameLen != 0u) && (san->val[nameLen - 1u] == (uint8_t)'.')) nameLen--;
        if (_SSFX509NCDNSMatch(san->val, nameLen, subtree->val, subtree->valLen)) return true;
        return (excluded &&
                _SSFX509NCDNSWildMatch(san->val, nameLen, subtree->val, subtree->valLen));
    }
    /* No, is it an iPAddress subtree? */
    if (subtree->type == SSF_X509_SAN_IP)
    {
        /* Yes */
        return _SSFX509NCIPMatch(san->val, san->valLen, subtree->val, subtree->valLen);
    }
    /* No, no other form is enforced */
    return false;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if an excluded iPAddress subtree cannot be evaluated against san, else false.    */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFX509NCIPExclUnchecked(const SSFX509SAN_t *san,
                                      const SSFX509NameConstraint_t *subtree)
{
    bool sanIsV4;
    bool sanIsV6;

    SSF_REQUIRE(san != NULL);
    SSF_REQUIRE(subtree != NULL);

    /* Is this anything other than an iPAddress subtree against an iPAddress SAN? */
    if ((subtree->type != SSF_X509_SAN_IP) || (san->type != SSF_X509_SAN_IP))
    {
        /* Yes, not an iPAddress pairing */
        return false;
    }
    /* No */
    sanIsV4 = (san->valLen == 4u);
    sanIsV6 = (san->valLen == 16u);

    /* Is the subtree an IPv4 address and mask, which _SSFX509NCIPMatch evaluates? */
    if (subtree->valLen == 8u)
    {
        /* Yes, only a malformed SAN length escapes it */
        return ((!sanIsV4) && (!sanIsV6));
    }
    /* No, is it IPv6-sized (32-byte address and mask, or a 16-byte address)? */
    if ((subtree->valLen == 32u) || (subtree->valLen == 16u))
    {
        /* Yes, it cannot be evaluated for any SAN that is not IPv4 */
        return (!sanIsV4);
    }
    /* No, a malformed length could cover any address */
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if every SAN of subCert satisfies ncCert's Name Constraints, else false.         */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFX509NCValidateCert(const SSFX509Cert_t *subCert, const SSFX509Cert_t *ncCert)
{
    const SSFX509SAN_t *san;
    uint16_t forms;
    bool typeHasPermitted;
    bool typeMatched;
    uint8_t s;
    uint8_t k;

    SSF_REQUIRE(subCert != NULL);
    SSF_REQUIRE(ncCert != NULL);

    /* Collect subCert's name forms: SANs, a non-empty subject (directoryName), rfc822Name */
    forms = subCert->sanForms;
    if (subCert->subject.rawLen > 2u) forms |= (uint16_t)(1u << 4);
    if (subCert->subject.hasEmailAddress) forms |= (uint16_t)(1u << 1);

    /* Does subCert carry an instance of a constrained form that is not enforced? */
    if ((ncCert->ncUnenforcedForms & forms) != 0u)
    {
        /* Yes, RFC 5280 4.2.1.10: process the constraint or reject the certificate */
        return false;
    }
    /* No */

    for (s = 0; s < subCert->sanLen; s++)
    {
        san = &subCert->san[s];

        /* Any excluded subtree matching this SAN rejects the certificate */
        for (k = 0; k < ncCert->excludedLen; k++)
        {
            if (_SSFX509NCSubtreeMatch(san, &ncCert->excludedSubtrees[k], true)) return false;
            /* An exclusion that cannot be evaluated for this SAN rejects it */
            if (_SSFX509NCIPExclUnchecked(san, &ncCert->excludedSubtrees[k])) return false;
        }

        /* With permitted subtrees of this SAN's type present, one of them must match */
        typeHasPermitted = false;
        typeMatched = false;
        for (k = 0; k < ncCert->permittedLen; k++)
        {
            if (ncCert->permittedSubtrees[k].type != san->type) continue;
            typeHasPermitted = true;
            /* Does this permitted subtree match? */
            if (_SSFX509NCSubtreeMatch(san, &ncCert->permittedSubtrees[k], false))
            {
                /* Yes */
                typeMatched = true;
                break;
            }
        }
        /* Do permitted subtrees of this type exist with none matching? */
        if ((typeHasPermitted) && (!typeMatched))
        {
            /* Yes */
            return false;
        }
        /* No */
    }
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if a critical extension OID is one this verifier understands, else false.        */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFX509IsKnownExtension(const uint8_t *oidRaw, uint32_t oidRawLen)
{
    SSF_REQUIRE(oidRaw != NULL);

    return ((_SSFX509OIDMatch(oidRaw, oidRawLen, _SSFX509OidBasicConstraints,
                              sizeof(_SSFX509OidBasicConstraints))) ||
            (_SSFX509OIDMatch(oidRaw, oidRawLen, _SSFX509OidKeyUsage,
                              sizeof(_SSFX509OidKeyUsage))) ||
            (_SSFX509OIDMatch(oidRaw, oidRawLen, _SSFX509OidSAN, sizeof(_SSFX509OidSAN))) ||
            (_SSFX509OIDMatch(oidRaw, oidRawLen, _SSFX509OidSKID, sizeof(_SSFX509OidSKID))) ||
            (_SSFX509OIDMatch(oidRaw, oidRawLen, _SSFX509OidAKID, sizeof(_SSFX509OidAKID))) ||
            (_SSFX509OIDMatch(oidRaw, oidRawLen, _SSFX509OidEKU, sizeof(_SSFX509OidEKU))) ||
            (_SSFX509OIDMatch(oidRaw, oidRawLen, _SSFX509OidNameConstraints,
                              sizeof(_SSFX509OidNameConstraints))));
}

/* Records why chain verification failed: the check's code and the chain index it rejected. */
#define _SSF_X509_VERIFY_FAIL(errOut, failCode, failIdx) do { \
    (errOut)->code = (failCode); \
    (errOut)->certIdx = (uint8_t)(failIdx); } while (0)

/* --------------------------------------------------------------------------------------------- */
/* Returns true if cert passes the per-certificate path checks, else false with *errOut set.     */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFX509PathCertCheck(const SSFX509Cert_t *cert, uint8_t idx,
                                  const uint64_t *nowUnixSecOpt, SSFX509VerifyErr_t *errOut)
{
    SSF_REQUIRE(cert != NULL);
    SSF_REQUIRE(errOut != NULL);

    /* Is it not v3, as RFC 5280 Sec. 6.1.1 (c) requires of every chain certificate? */
    if (cert->version != 2u)
    {
        /* Yes, v1 and v2 certificates cannot carry the extensions this path relies on */
        SSF_TLS_TRACE_CERT_ERROR(_SSF_X509_TRACE_CTX, "Chain: cert[%u] is v%u (must be v3)", idx,
                                 cert->version + 1u);
        _SSF_X509_VERIFY_FAIL(errOut, SSF_X509_VERIFY_ERR_VERSION, idx);
        return false;
    }

    /* Does the TBS signature algorithm OID differ from the outer one (Sec. 4.1.2.3)? */
    if ((cert->sigAlgOidRawLen != cert->outerSigAlgOidRawLen) ||
        (memcmp(cert->sigAlgOidRaw, cert->outerSigAlgOidRaw, cert->sigAlgOidRawLen) != 0))
    {
        /* Yes, the unsigned outer copy disagrees with the signed one */
        SSF_TLS_TRACE_CERT_ERROR(_SSF_X509_TRACE_CTX,
            "Chain: cert[%u] TBS sigAlg OID (%lu bytes) != outer sigAlg OID (%lu bytes)", idx,
            (unsigned long)cert->sigAlgOidRawLen, (unsigned long)cert->outerSigAlgOidRawLen);
        _SSF_X509_VERIFY_FAIL(errOut, SSF_X509_VERIFY_ERR_SIG_ALG_MISMATCH, idx);
        return false;
    }

    /* Do the TBS and outer signature algorithm parameters differ (Sec. 4.1.1.2)? */
    if ((cert->sigAlgParamsLen != cert->outerSigAlgParamsLen) ||
        ((cert->sigAlgParamsLen > 0u) &&
         (memcmp(cert->sigAlgParams, cert->outerSigAlgParams, cert->sigAlgParamsLen) != 0)))
    {
        /* Yes */
        SSF_TLS_TRACE_CERT_ERROR(_SSF_X509_TRACE_CTX,
            "Chain: cert[%u] TBS sigAlg params (%lu bytes) != outer params (%lu bytes)", idx,
            (unsigned long)cert->sigAlgParamsLen, (unsigned long)cert->outerSigAlgParamsLen);
        _SSF_X509_VERIFY_FAIL(errOut, SSF_X509_VERIFY_ERR_SIG_ALG_MISMATCH, idx);
        return false;
    }

    /* Is there a time, and is it outside the validity period? */
    if ((nowUnixSecOpt != NULL) && (!SSFX509IsValid(cert, *nowUnixSecOpt)))
    {
        /* Yes */
        SSF_TLS_TRACE_CERT_ERROR(_SSF_X509_TRACE_CTX,
            "Chain: cert[%u] not valid at time %llu (notBefore=%llu notAfter=%llu)", idx,
            (unsigned long long)*nowUnixSecOpt, (unsigned long long)cert->notBefore,
            (unsigned long long)cert->notAfter);
        _SSF_X509_VERIFY_FAIL(errOut, (*nowUnixSecOpt < cert->notBefore) ?
                              SSF_X509_VERIFY_ERR_NOT_YET_VALID : SSF_X509_VERIFY_ERR_EXPIRED,
                              idx);
        return false;
    }
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if a trust anchor issued cert, parsed into *anchorOut; *refusedOut says why not. */
/* Counts failed signature checks in *failedInOut and stops at _SSF_X509_MAX_FAILED_CHECKS.      */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFX509FindAnchor(const SSFX509Cert_t *cert, const uint8_t *certDer,
                               uint32_t certDerLen, const uint8_t **trustDer,
                               const uint32_t *trustDerLen, uint8_t trustCount,
                               const uint64_t *nowUnixSecOpt, SSFX509Cert_t *anchorOut,
                               SSFX509VerifyCode_t *refusedOut, uint8_t *failedInOut)
{
    uint8_t j;

    SSF_REQUIRE(cert != NULL);
    SSF_REQUIRE(certDer != NULL);
    SSF_REQUIRE(trustDer != NULL);
    SSF_REQUIRE(trustDerLen != NULL);
    SSF_REQUIRE(anchorOut != NULL);
    SSF_REQUIRE(refusedOut != NULL);
    SSF_REQUIRE(failedInOut != NULL);

    for (j = 0; j < trustCount; j++)
    {
        SSF_REQUIRE(trustDer[j] != NULL);
        if (!SSFX509Parse(trustDer[j], trustDerLen[j], anchorOut)) continue;
        if (!_SSFX509NameEquals(&cert->issuer, &anchorOut->subject)) continue;
        if ((nowUnixSecOpt != NULL) && (!SSFX509IsValid(anchorOut, *nowUnixSecOpt))) continue;
        if (!SSFX509CheckSKIDAKID(cert, anchorOut)) continue;
        /* Does the anchor's key fail to verify the signature? */
        if (!SSFX509VerifyCertSignature(cert, anchorOut))
        {
            /* Yes, is it one failed check too many for the chain? */
            (*failedInOut)++;
            if (*failedInOut >= _SSF_X509_MAX_FAILED_CHECKS)
            {
                /* Yes, look no further */
                return false;
            }
            continue;
        }

        /* Is the anchor cert itself (pinned), or v1 or v2, whose CA status cannot be stated? */
        if (((certDerLen == trustDerLen[j]) && (memcmp(certDer, trustDer[j], certDerLen) == 0)) ||
            (anchorOut->version != 2u))
        {
            /* Yes, it is the issuer */
            return true;
        }
        /* No, is it a v3 certificate without Basic Constraints cA TRUE (RFC 5280 4.2.1.9)? */
        if ((!anchorOut->hasBasicConstraints) || (!anchorOut->isCA))
        {
            /* Yes, it cannot issue certificates */
            SSF_TLS_TRACE_CERT_ERROR(_SSF_X509_TRACE_CTX,
                "Chain: trust anchor[%u] issued a certificate but is not a CA (hasBC=%d isCA=%d)",
                j, anchorOut->hasBasicConstraints, anchorOut->isCA);
            *refusedOut = SSF_X509_VERIFY_ERR_NOT_CA;
            continue;
        }
        /* No, does Key Usage, when present, lack keyCertSign (RFC 5280 4.2.1.3)? */
        if ((anchorOut->hasKeyUsage) &&
            ((anchorOut->keyUsageBits & SSF_X509_KU_KEY_CERT_SIGN) == 0u))
        {
            /* Yes */
            SSF_TLS_TRACE_CERT_ERROR(_SSF_X509_TRACE_CTX,
                "Chain: trust anchor[%u] Key Usage lacks keyCertSign (KU=0x%04X)", j,
                anchorOut->keyUsageBits);
            *refusedOut = SSF_X509_VERIFY_ERR_CA_KEY_USAGE;
            continue;
        }
        /* No, it is the issuer */
        return true;
    }
    return false;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if path cert chainDer[idx] parses again into *cert, else false with *errOut set. */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFX509ParsePathCert(const uint8_t **chainDer, const uint32_t *chainDerLen,
                                  uint8_t idx, SSFX509Cert_t *certOut, SSFX509VerifyErr_t *errOut)
{
    SSF_REQUIRE(chainDer != NULL);
    SSF_REQUIRE(chainDerLen != NULL);
    SSF_REQUIRE(idx < SSF_X509_CONFIG_MAX_CHAIN_DEPTH);
    SSF_REQUIRE(chainDer[idx] != NULL);
    SSF_REQUIRE(certOut != NULL);
    SSF_REQUIRE(errOut != NULL);

    /* Does it fail to parse? */
    if (!SSFX509Parse(chainDer[idx], chainDerLen[idx], certOut))
    {
        /* Yes, it parsed when the path was built, so fail closed */
        SSF_TLS_TRACE_CERT_ERROR(_SSF_X509_TRACE_CTX, "Chain: re-parse cert[%u] failed", idx);
        _SSF_X509_VERIFY_FAIL(errOut, SSF_X509_VERIFY_ERR_PARSE, idx);
        return false;
    }
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if chainDer[0] validates to a trust anchor for purpose; no time skips the dates. */
/* *failedInOut counts failed signature checks over calls; at the limit the search ends.        */
/* --------------------------------------------------------------------------------------------- */
bool SSFX509VerifyChainLimit(const uint8_t **chainDer, const uint32_t *chainDerLen,
                             uint8_t chainLen,
                             const uint8_t **trustDer, const uint32_t *trustDerLen,
                             uint8_t trustCount, SSFX509Purpose_t purpose,
                             const char *hostnameStrOpt, const uint64_t *nowUnixSecOpt,
                             uint8_t *failedInOut, SSFX509VerifyErr_t *errOut)
{
    SSFX509Cert_t slot[2];
    SSFX509Cert_t *subj = &slot[0];
    SSFX509Cert_t *iss = &slot[1];
    bool onPath[SSF_X509_CONFIG_MAX_CHAIN_DEPTH];
    uint8_t path[SSF_X509_CONFIG_MAX_CHAIN_DEPTH];
    uint8_t pathLen;
    bool matched = false;
    uint8_t numSubCAs;
    uint8_t i;
    uint8_t j;
    uint8_t e;

    SSF_REQUIRE(chainDer != NULL);
    SSF_REQUIRE(chainDerLen != NULL);
    SSF_REQUIRE(chainLen >= 1u);
    SSF_REQUIRE(chainLen <= SSF_X509_CONFIG_MAX_CHAIN_DEPTH);
    SSF_REQUIRE(trustDer != NULL);
    SSF_REQUIRE(trustDerLen != NULL);
    SSF_REQUIRE(trustCount >= 1u);
    SSF_REQUIRE((purpose > SSF_X509_PURPOSE_MIN) && (purpose < SSF_X509_PURPOSE_MAX));
    SSF_REQUIRE((purpose != SSF_X509_PURPOSE_SERVER_AUTH) ||
                ((hostnameStrOpt != NULL) && (hostnameStrOpt[0] != '\0')));
    SSF_REQUIRE((purpose != SSF_X509_PURPOSE_SERVER_AUTH_ANY_NAME) || (hostnameStrOpt == NULL));
    SSF_REQUIRE((purpose != SSF_X509_PURPOSE_CLIENT_AUTH) || (hostnameStrOpt == NULL));
    SSF_REQUIRE(failedInOut != NULL);
    SSF_REQUIRE(errOut != NULL);

    errOut->code = SSF_X509_VERIFY_OK;
    errOut->certIdx = 0;

    /* Did earlier calls already use up the failed checks allowed? */
    if (*failedInOut >= _SSF_X509_MAX_FAILED_CHECKS)
    {
        /* Yes, look no further */
        SSF_TLS_TRACE_CERT_ERROR(_SSF_X509_TRACE_CTX,
            "Chain: %u signature checks already failed, giving up", (unsigned int)*failedInOut);
        _SSF_X509_VERIFY_FAIL(errOut, SSF_X509_VERIFY_ERR_SIGNATURE, 0u);
        return false;
    }

    for (i = 0; i < chainLen; i++)
    {
        SSF_REQUIRE(chainDer[i] != NULL);
        onPath[i] = false;
    }

    /* Does the leaf fail to parse (a candidate issuer that fails is never on the path)? */
    if (!SSFX509Parse(chainDer[0], chainDerLen[0], subj))
    {
        /* Yes, malformed */
        SSF_TLS_TRACE_CERT_ERROR(_SSF_X509_TRACE_CTX, "Chain: parse cert[0] failed (%lu bytes)",
                                 (unsigned long)chainDerLen[0]);
        _SSF_X509_VERIFY_FAIL(errOut, SSF_X509_VERIFY_ERR_PARSE, 0u);
        return false;
    }
    if (!_SSFX509PathCertCheck(subj, 0u, nowUnixSecOpt, errOut)) return false;

    /* Build the path up from the leaf; *subj holds its top, each candidate is parsed into *iss */
    path[0] = 0u;
    onPath[0] = true;
    pathLen = 1u;
    for (;;)
    {
        uint8_t cur = path[pathLen - 1u];
        uint8_t next = SSF_X509_CONFIG_MAX_CHAIN_DEPTH;
        uint8_t rank = 0u;              /* 0 none named it, 1 key id, 2 signature, 3 own checks */
        SSFX509VerifyErr_t best;
        SSFX509VerifyCode_t refused = SSF_X509_VERIFY_OK;

        /* Did a trust anchor issue cur? */
        if (_SSFX509FindAnchor(subj, chainDer[cur], chainDerLen[cur], trustDer, trustDerLen,
                               trustCount, nowUnixSecOpt, iss, &refused, failedInOut))
        {
            /* Yes, the path is complete, and *iss holds the anchor from here on */
            break;
        }
        /* No, did too many checks against anchors fail? */
        if (*failedInOut >= _SSF_X509_MAX_FAILED_CHECKS)
        {
            /* Yes, look no further */
            SSF_TLS_TRACE_CERT_ERROR(_SSF_X509_TRACE_CTX,
                "Chain: %u signature checks failed at cert[%u], giving up",
                (unsigned int)*failedInOut, cur);
            _SSF_X509_VERIFY_FAIL(errOut, SSF_X509_VERIFY_ERR_SIGNATURE, cur);
            return false;
        }

        /* No, look for its issuer among the certificates sent and not yet on the path */
        best.code = SSF_X509_VERIFY_ERR_UNKNOWN_CA;
        best.certIdx = cur;
        /* Did an anchor sign cur but cannot issue (certIdx chainLen names an anchor)? */
        if (refused != SSF_X509_VERIFY_OK)
        {
            /* Yes, that is the reason unless a certificate sent gives a more specific one */
            rank = 1u;
            best.code = refused;
            best.certIdx = chainLen;
        }
        for (j = 1u; (j < chainLen) && (next == SSF_X509_CONFIG_MAX_CHAIN_DEPTH); j++)
        {
            SSFX509VerifyErr_t err;

            if (onPath[j]) continue;
            if (!SSFX509Parse(chainDer[j], chainDerLen[j], iss)) continue;
            if (!_SSFX509NameEquals(&subj->issuer, &iss->subject)) continue;
            /* Do the key identifiers disagree? */
            if (!SSFX509CheckSKIDAKID(subj, iss))
            {
                /* Yes, is no more specific reason recorded? */
                if (rank < 1u)
                {
                    /* Yes */
                    rank = 1u;
                    best.code = SSF_X509_VERIFY_ERR_KEY_ID_MISMATCH;
                    best.certIdx = cur;
                }
                continue;
            }
            /* Does the candidate fail its own checks? */
            if (!_SSFX509PathCertCheck(iss, j, nowUnixSecOpt, &err))
            {
                /* Yes, is no more specific reason recorded? */
                if (rank < 3u)
                {
                    /* Yes */
                    rank = 3u;
                    best = err;
                }
                continue;
            }
            /* No, does its key fail to verify the signature? */
            if (!SSFX509VerifyCertSignature(subj, iss))
            {
                /* Yes, is no more specific reason recorded? */
                if (rank < 2u)
                {
                    /* Yes */
                    rank = 2u;
                    best.code = SSF_X509_VERIFY_ERR_SIGNATURE;
                    best.certIdx = cur;
                }
                /* Is this one failed check too many for the chain? */
                (*failedInOut)++;
                if (*failedInOut >= _SSF_X509_MAX_FAILED_CHECKS)
                {
                    /* Yes, look no further */
                    SSF_TLS_TRACE_CERT_ERROR(_SSF_X509_TRACE_CTX,
                        "Chain: %u signature checks failed at cert[%u], giving up",
                        (unsigned int)*failedInOut, cur);
                    break;
                }
                continue;
            }
            next = j;
        }

        /* Was no issuer found? */
        if (next == SSF_X509_CONFIG_MAX_CHAIN_DEPTH)
        {
            /* Yes */
            SSF_TLS_TRACE_CERT_ERROR(_SSF_X509_TRACE_CTX,
                "Chain: no trust anchor or usable issuer for cert[%u] (code %d, cert[%u])", cur,
                (int)best.code, best.certIdx);
            _SSF_X509_VERIFY_FAIL(errOut, best.code, best.certIdx);
            return false;
        }
        path[pathLen] = next;
        onPath[next] = true;
        pathLen++;

        /* The issuer found is the new top of the path */
        {
            SSFX509Cert_t *t = subj;

            subj = iss;
            iss = t;
        }
    }

    /* Every intermediate is a CA allowed to sign, within its path length (Sec. 6.1.4 (h), (k)) */
    for (i = 1; i < pathLen; i++)
    {
        const SSFX509Cert_t *ca = subj;

        if (!_SSFX509ParsePathCert(chainDer, chainDerLen, path[i], subj, errOut)) return false;

        /* Are Basic Constraints absent or cA FALSE? */
        if ((!ca->hasBasicConstraints) || (!ca->isCA))
        {
            /* Yes */
            SSF_TLS_TRACE_CERT_ERROR(_SSF_X509_TRACE_CTX,
                "Chain: cert[%u] not a CA (hasBC=%d isCA=%d)",
                path[i], ca->hasBasicConstraints, ca->isCA);
            _SSF_X509_VERIFY_FAIL(errOut, SSF_X509_VERIFY_ERR_NOT_CA, path[i]);
            return false;
        }

        /* Does Key Usage, when present, lack keyCertSign? */
        if ((ca->hasKeyUsage) && ((ca->keyUsageBits & SSF_X509_KU_KEY_CERT_SIGN) == 0u))
        {
            /* Yes */
            SSF_TLS_TRACE_CERT_ERROR(_SSF_X509_TRACE_CTX,
                "Chain: cert[%u] is CA but Key Usage lacks keyCertSign (KU=0x%04X)", path[i],
                ca->keyUsageBits);
            _SSF_X509_VERIFY_FAIL(errOut, SSF_X509_VERIFY_ERR_CA_KEY_USAGE, path[i]);
            return false;
        }

        /* Is the subordinate CA count below it, (i - 1), over its pathLenConstraint? */
        if ((ca->pathLenConstraint >= 0) &&
            ((uint32_t)(i - 1u) > (uint32_t)ca->pathLenConstraint))
        {
            /* Yes */
            SSF_TLS_TRACE_CERT_ERROR(_SSF_X509_TRACE_CTX,
                "Chain: cert[%u] pathLenConstraint=%d but %u subordinate CAs present", path[i],
                ca->pathLenConstraint, i - 1u);
            _SSF_X509_VERIFY_FAIL(errOut, SSF_X509_VERIFY_ERR_PATH_LEN, path[i]);
            return false;
        }
    }

    /* Every path certificate after the leaf is a subordinate CA; the anchor is never on the path */
    numSubCAs = (uint8_t)(pathLen - 1u);

    /* Do the path's subordinate CAs exceed the anchor's pathLenConstraint (Sec. 6.1.4 (k))? */
    if ((iss->pathLenConstraint >= 0) &&
        ((uint32_t)numSubCAs > (uint32_t)iss->pathLenConstraint))
    {
        /* Yes */
        SSF_TLS_TRACE_CERT_ERROR(_SSF_X509_TRACE_CTX,
            "Chain: trust anchor pathLenConstraint=%d but %u subordinate CAs in chain",
            iss->pathLenConstraint, numSubCAs);
        _SSF_X509_VERIFY_FAIL(errOut, SSF_X509_VERIFY_ERR_PATH_LEN, chainLen);
        return false;
    }

    /* Every path cert's SANs must satisfy the anchor's Name Constraints (Sec. 6.1.4 (g)) */
    for (i = 0; (iss->hasNameConstraints) && (i < pathLen); i++)
    {
        if (!_SSFX509ParsePathCert(chainDer, chainDerLen, path[i], subj, errOut)) return false;

        /* Does it violate them? */
        if (!_SSFX509NCValidateCert(subj, iss))
        {
            /* Yes */
            SSF_TLS_TRACE_CERT_ERROR(_SSF_X509_TRACE_CTX,
                "Chain: cert[%u] SAN violates nameConstraints of trust anchor", path[i]);
            _SSF_X509_VERIFY_FAIL(errOut, SSF_X509_VERIFY_ERR_NAME_CONSTRAINTS, path[i]);
            return false;
        }
    }

    /* The anchor is not needed after this: *subj takes the leaf for the leaf checks */
    if (!_SSFX509ParsePathCert(chainDer, chainDerLen, 0u, subj, errOut)) return false;

    /* Does leaf EKU, when present, lack the purpose and anyExtendedKeyUsage (Sec. 4.2.1.12)? */
    if ((subj->hasExtKeyUsage) && (!subj->ekuAnyPurpose) &&
        ((((purpose == SSF_X509_PURPOSE_SERVER_AUTH) ||
           (purpose == SSF_X509_PURPOSE_SERVER_AUTH_ANY_NAME)) && (!subj->ekuServerAuth)) ||
         ((purpose == SSF_X509_PURPOSE_CODE_SIGNING) && (!subj->ekuCodeSigning)) ||
         ((purpose == SSF_X509_PURPOSE_EMAIL_PROTECTION) && (!subj->ekuEmailProtection)) ||
         ((purpose == SSF_X509_PURPOSE_CLIENT_AUTH) && (!subj->ekuClientAuth))))
    {
        /* Yes */
        SSF_TLS_TRACE_CERT_ERROR(_SSF_X509_TRACE_CTX,
            "Chain: leaf EKU lacks the purpose %d (serverAuth=%d clientAuth=%d codeSigning=%d "
            "emailProtection=%d)", purpose, subj->ekuServerAuth, subj->ekuClientAuth,
            subj->ekuCodeSigning, subj->ekuEmailProtection);
        _SSF_X509_VERIFY_FAIL(errOut, SSF_X509_VERIFY_ERR_EKU, 0u);
        return false;
    }

    /* Signed data: does leaf KU, when present, lack digitalSignature and nonRepudiation? */
    if (((purpose == SSF_X509_PURPOSE_CODE_SIGNING) ||
         (purpose == SSF_X509_PURPOSE_EMAIL_PROTECTION)) && (subj->hasKeyUsage) &&
        ((subj->keyUsageBits &
          (SSF_X509_KU_DIGITAL_SIGNATURE | SSF_X509_KU_NON_REPUDIATION)) == 0u))
    {
        /* Yes */
        SSF_TLS_TRACE_CERT_ERROR(_SSF_X509_TRACE_CTX,
            "Chain: leaf Key Usage lacks digitalSignature and nonRepudiation (KU=0x%04X)",
            subj->keyUsageBits);
        _SSF_X509_VERIFY_FAIL(errOut, SSF_X509_VERIFY_ERR_LEAF_KEY_USAGE, 0u);
        return false;
    }

    /* TLS server or client: does leaf KU, when present, lack digitalSignature (8446 4.4.2.2)? */
    if (((purpose == SSF_X509_PURPOSE_SERVER_AUTH) ||
         (purpose == SSF_X509_PURPOSE_SERVER_AUTH_ANY_NAME) ||
         (purpose == SSF_X509_PURPOSE_CLIENT_AUTH)) && (subj->hasKeyUsage) &&
        ((subj->keyUsageBits & SSF_X509_KU_DIGITAL_SIGNATURE) == 0u))
    {
        /* Yes, the key cannot sign CertificateVerify */
        SSF_TLS_TRACE_CERT_ERROR(_SSF_X509_TRACE_CTX,
            "Chain: TLS leaf Key Usage lacks digitalSignature (KU=0x%04X)",
            subj->keyUsageBits);
        _SSF_X509_VERIFY_FAIL(errOut, SSF_X509_VERIFY_ERR_LEAF_KEY_USAGE, 0u);
        return false;
    }

#if (_SSF_X509_RSA_PKCS1 == 1) || (_SSF_X509_RSA_PSS == 1)
    /* Is the leaf's key RSA, and outside the size and exponent policy its issuers met? */
    if ((_SSFX509OIDMatch(subj->pubKeyAlgOidRaw, subj->pubKeyAlgOidRawLen, _SSFX509OidRSA,
                          sizeof(_SSFX509OidRSA)) ||
         _SSFX509OIDMatch(subj->pubKeyAlgOidRaw, subj->pubKeyAlgOidRawLen, _SSFX509OidRSAPSS,
                          sizeof(_SSFX509OidRSAPSS))) &&
        ((subj->pubKeyLen == 0u) || (!_SSFX509RSAKeyPolicyOK(subj->pubKey, subj->pubKeyLen))))
    {
        /* Yes, a peer could not rely on what it signs */
        SSF_TLS_TRACE_CERT_ERROR(_SSF_X509_TRACE_CTX,
            "Chain: leaf RSA key outside policy (min %u bits, odd e of 3 to %u bits)",
            (unsigned int)SSF_X509_CONFIG_RSA_MIN_BITS,
            (unsigned int)SSF_X509_CONFIG_RSA_MAX_EXP_BITS);
        _SSF_X509_VERIFY_FAIL(errOut, SSF_X509_VERIFY_ERR_LEAF_KEY, 0u);
        return false;
    }
#endif /* (_SSF_X509_RSA_PKCS1 == 1) || (_SSF_X509_RSA_PSS == 1) */

    /* Every subordinate of a constrained intermediate satisfies its Name Constraints (6.1.4 (g)) */
    for (i = 1; i < pathLen; i++)
    {
        if (!_SSFX509ParsePathCert(chainDer, chainDerLen, path[i], iss, errOut)) return false;
        for (j = 0; (iss->hasNameConstraints) && (j < i); j++)
        {
            if (!_SSFX509ParsePathCert(chainDer, chainDerLen, path[j], subj, errOut)) return false;

            /* Does the subordinate violate them? */
            if (!_SSFX509NCValidateCert(subj, iss))
            {
                /* Yes */
                SSF_TLS_TRACE_CERT_ERROR(_SSF_X509_TRACE_CTX,
                    "Chain: cert[%u] SAN violates nameConstraints of cert[%u]", path[j], path[i]);
                _SSF_X509_VERIFY_FAIL(errOut, SSF_X509_VERIFY_ERR_NAME_CONSTRAINTS, path[j]);
                return false;
            }
        }
    }

    /* No path cert carries a critical extension this verifier does not understand (Sec. 4.2) */
    for (i = 0; i < pathLen; i++)
    {
        const SSFX509Cert_t *c = subj;

        if (!_SSFX509ParsePathCert(chainDer, chainDerLen, path[i], subj, errOut)) return false;
        for (e = 0; e < c->extsLen; e++)
        {
            if (!c->exts[e].critical) continue;
            if (_SSFX509IsKnownExtension(c->exts[e].oidRaw, c->exts[e].oidRawLen)) continue;
            SSF_TLS_TRACE_CERT_ERROR(_SSF_X509_TRACE_CTX,
                "Chain: cert[%u] has unrecognized critical extension (OID %lu bytes)", path[i],
                (unsigned long)c->exts[e].oidRawLen);
            _SSF_X509_VERIFY_FAIL(errOut, SSF_X509_VERIFY_ERR_CRITICAL_EXT, path[i]);
            return false;
        }
    }

    /* Is it server authentication, where the leaf must name hostnameStrOpt in a SAN? */
    if (purpose == SSF_X509_PURPOSE_SERVER_AUTH)
    {
        uint8_t hostIP[4];
        size_t hostLen;
        bool hostIsIPv4;
        bool hostIsIPv6;
        bool hostIsNumeric;

        /* *subj holds the last path certificate checked above: parse the leaf again */
        if (!_SSFX509ParsePathCert(chainDer, chainDerLen, 0u, subj, errOut)) return false;

        /* The reference identity type picks the one SAN type it may match (RFC 9525 6.3) */
        hostIsIPv4 = _SSFX509ParseIPv4(hostnameStrOpt, hostIP);
        /* A ':' (IPv6, unsupported) or an over-long hostname matches nothing */
        hostIsIPv6 = ((!SSFStrLen(hostnameStrOpt, _UB_DNS_NAME + 1u, &hostLen)) ||
                      (memchr(hostnameStrOpt, ':', hostLen) != NULL));
        /* A non-canonical numeric host ("010.0.0.1") matches nothing */
        hostIsNumeric = _SSFX509IsNumericHost(hostnameStrOpt);

        for (i = 0; (i < subj->sanLen) && (!matched); i++)
        {
            /* Is the hostname a DNS name and this SAN a dNSName? */
            if ((!hostIsIPv4) && (!hostIsIPv6) && (!hostIsNumeric) &&
                (subj->san[i].type == SSF_X509_SAN_DNS))
            {
                /* Yes */
                matched = _SSFX509HostnameMatch(hostnameStrOpt, subj->san[i].val,
                                                subj->san[i].valLen);
            }
            /* No, is the hostname an IPv4 literal and this SAN an iPAddress? */
            else if ((hostIsIPv4) && (subj->san[i].type == SSF_X509_SAN_IP))
            {
                /* Yes */
                matched = _SSFX509IPAddressMatch(hostnameStrOpt, subj->san[i].val,
                                                 subj->san[i].valLen);
            }
            /* No, the types differ, or an IPv6 literal, which is not supported, never matches */
        }

        /* Was the hostname not matched? */
        if (!matched)
        {
            /* Yes */
            SSF_TLS_TRACE_CERT_ERROR(_SSF_X509_TRACE_CTX,
                "Chain: hostname '%s' not matched in SAN (sanLen=%u)", hostnameStrOpt,
                subj->sanLen);
            _SSF_X509_VERIFY_FAIL(errOut, SSF_X509_VERIFY_ERR_HOSTNAME, 0u);
            return false;
        }
    }
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if chainDer[0] validates to a trust anchor for purpose; no time skips the dates. */
/* --------------------------------------------------------------------------------------------- */
bool SSFX509VerifyChainEx(const uint8_t **chainDer, const uint32_t *chainDerLen,
                          uint8_t chainLen,
                          const uint8_t **trustDer, const uint32_t *trustDerLen,
                          uint8_t trustCount, SSFX509Purpose_t purpose,
                          const char *hostnameStrOpt, const uint64_t *nowUnixSecOpt,
                          SSFX509VerifyErr_t *errOut)
{
    uint8_t failed = 0u;

    return SSFX509VerifyChainLimit(chainDer, chainDerLen, chainLen, trustDer, trustDerLen,
                                   trustCount, purpose, hostnameStrOpt, nowUnixSecOpt, &failed,
                                   errOut);
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if chainDer[0] validates to a trust anchor for purpose at nowUnixSec.            */
/* --------------------------------------------------------------------------------------------- */
bool SSFX509VerifyChainPurpose(const uint8_t **chainDer, const uint32_t *chainDerLen,
                               uint8_t chainLen,
                               const uint8_t **trustDer, const uint32_t *trustDerLen,
                               uint8_t trustCount, SSFX509Purpose_t purpose,
                               const char *hostnameStrOpt, uint64_t nowUnixSec,
                               SSFX509VerifyErr_t *errOut)
{
    SSF_REQUIRE(chainDer != NULL);
    SSF_REQUIRE(chainDerLen != NULL);
    SSF_REQUIRE(trustDer != NULL);
    SSF_REQUIRE(trustDerLen != NULL);
    SSF_REQUIRE(errOut != NULL);

    return SSFX509VerifyChainEx(chainDer, chainDerLen, chainLen, trustDer, trustDerLen,
                                trustCount, purpose, hostnameStrOpt, &nowUnixSec, errOut);
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if chainDer[0] validates to a trust anchor and is issued for hostnameStr.        */
/* --------------------------------------------------------------------------------------------- */
bool SSFX509VerifyChain(const uint8_t **chainDer, const uint32_t *chainDerLen, uint8_t chainLen,
                        const uint8_t **trustDer, const uint32_t *trustDerLen, uint8_t trustCount,
                        const char *hostnameStr, uint64_t nowUnixSec,
                        SSFX509VerifyErr_t *errOut)
{
    SSF_REQUIRE(hostnameStr != NULL);
    SSF_REQUIRE(hostnameStr[0] != '\0');

    return SSFX509VerifyChainPurpose(chainDer, chainDerLen, chainLen, trustDer, trustDerLen,
                                     trustCount, SSF_X509_PURPOSE_SERVER_AUTH, hostnameStr,
                                     nowUnixSec, errOut);
}
