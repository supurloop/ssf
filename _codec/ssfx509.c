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
const uint8_t _SSFX509OidCN[]  = { 0x55u, 0x04u, 0x03u }; /* 2.5.4.3 commonName */
static const uint8_t _SSFX509OidEmailAddress[] = {                 /* 1.2.840.113549.1.9.1 */
    0x2Au, 0x86u, 0x48u, 0x86u, 0xF7u, 0x0Du, 0x01u, 0x09u, 0x01u
};
const uint8_t _SSFX509OidC[]   = { 0x55u, 0x04u, 0x06u }; /* 2.5.4.6 countryName */
const uint8_t _SSFX509OidL[]   = { 0x55u, 0x04u, 0x07u }; /* 2.5.4.7 localityName */
const uint8_t _SSFX509OidST[]  = { 0x55u, 0x04u, 0x08u }; /* 2.5.4.8 stateOrProvinceName */
const uint8_t _SSFX509OidO[]   = { 0x55u, 0x04u, 0x0Au }; /* 2.5.4.10 organizationName */
/* 2.5.4.11 organizationalUnitName */
const uint8_t _SSFX509OidOU[] = { 0x55u, 0x04u, 0x0Bu };

/* Algorithm OIDs */
static const uint8_t _SSFX509OidEcPubKey[] = { 0x2Au, 0x86u, 0x48u, 0xCEu, 0x3Du, 0x02u, 0x01u };
const uint8_t _SSFX509OidRSA[] = {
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
const uint8_t _SSFX509OidEkuServerAuth[] = {
    0x2Bu, 0x06u, 0x01u, 0x05u, 0x05u, 0x07u, 0x03u, 0x01u
};
/* id-kp-clientAuth: 1.3.6.1.5.5.7.3.2 */
const uint8_t _SSFX509OidEkuClientAuth[] = {
    0x2Bu, 0x06u, 0x01u, 0x05u, 0x05u, 0x07u, 0x03u, 0x02u
};
/* id-kp-codeSigning: 1.3.6.1.5.5.7.3.3 */
const uint8_t _SSFX509OidEkuCodeSigning[] = {
    0x2Bu, 0x06u, 0x01u, 0x05u, 0x05u, 0x07u, 0x03u, 0x03u
};
/* id-kp-emailProtection: 1.3.6.1.5.5.7.3.4 */
static const uint8_t _SSFX509OidEkuEmailProtection[] = {
    0x2Bu, 0x06u, 0x01u, 0x05u, 0x05u, 0x07u, 0x03u, 0x04u
};
/* anyExtendedKeyUsage: 2.5.29.37.0 */
static const uint8_t _SSFX509OidEkuAny[] = { 0x55u, 0x1Du, 0x25u, 0x00u };

/* Extension OIDs (2.5.29.x) */
const uint8_t _SSFX509OidBasicConstraints[] = { 0x55u, 0x1Du, 0x13u }; /* 2.5.29.19 */
const uint8_t _SSFX509OidKeyUsage[]         = { 0x55u, 0x1Du, 0x0Fu }; /* 2.5.29.15 */
const uint8_t _SSFX509OidSAN[]              = { 0x55u, 0x1Du, 0x11u }; /* 2.5.29.17 */
const uint8_t _SSFX509OidSKID[]             = { 0x55u, 0x1Du, 0x0Eu }; /* 2.5.29.14 */
const uint8_t _SSFX509OidAKID[]             = { 0x55u, 0x1Du, 0x23u }; /* 2.5.29.35 */
const uint8_t _SSFX509OidEKU[]              = { 0x55u, 0x1Du, 0x25u }; /* 2.5.29.37 */
const uint8_t _SSFX509OidNameConstraints[]  = { 0x55u, 0x1Du, 0x1Eu }; /* 2.5.29.30 */

/* --------------------------------------------------------------------------------------------- */
/* Returns true if raw OID a equals raw OID b, else false.                                       */
/* --------------------------------------------------------------------------------------------- */
bool _SSFX509OIDMatch(const uint8_t *a, uint32_t aLen, const uint8_t *b, uint32_t bLen)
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
bool _SSFX509IsPrintableChar(char ch)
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
/* Returns true if value is a well-formed basicConstraints value, recorded into cert.            */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFX509ParseExtBasicConstraints(const uint8_t *value, uint32_t valueLen,
                                             bool critical, SSFX509Cert_t *certInOut)
{
    SSFASN1Cursor_t bcCursor = { value, valueLen };
    SSFASN1Cursor_t bcInner;
    uint16_t tag;

    SSF_REQUIRE((value != NULL) || (valueLen == 0u));
    SSF_REQUIRE(certInOut != NULL);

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
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if value is a well-formed keyUsage value, recorded into cert.                    */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFX509ParseExtKeyUsage(const uint8_t *value, uint32_t valueLen, bool critical,
                                     SSFX509Cert_t *certInOut)
{
    SSFASN1Cursor_t kuCursor = { value, valueLen };
    const uint8_t *kuBits;
    uint32_t kuBitsLen;
    uint8_t kuUnused;

    SSF_REQUIRE((value != NULL) || (valueLen == 0u));
    SSF_REQUIRE(certInOut != NULL);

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
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if value is a well-formed subjectAltName value, recorded into cert.              */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFX509ParseExtSAN(const uint8_t *value, uint32_t valueLen, bool critical,
                                SSFX509Cert_t *certInOut)
{
    SSFASN1Cursor_t sanCursor = { value, valueLen };
    SSFASN1Cursor_t sanInner;
    uint16_t tag;

    SSF_REQUIRE((value != NULL) || (valueLen == 0u));
    SSF_REQUIRE(certInOut != NULL);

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
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if value is a well-formed subjectKeyIdentifier value, recorded into cert.        */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFX509ParseExtSKID(const uint8_t *value, uint32_t valueLen, bool critical,
                                 SSFX509Cert_t *certInOut)
{
    SSFASN1Cursor_t skidCursor = { value, valueLen };

    SSF_REQUIRE((value != NULL) || (valueLen == 0u));
    SSF_REQUIRE(certInOut != NULL);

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
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if value is a well-formed authorityKeyIdentifier value, recorded into cert.      */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFX509ParseExtAKID(const uint8_t *value, uint32_t valueLen, bool critical,
                                 SSFX509Cert_t *certInOut)
{
    SSFASN1Cursor_t akidCursor = { value, valueLen };
    SSFASN1Cursor_t akidInner;
    uint16_t tag;

    SSF_REQUIRE((value != NULL) || (valueLen == 0u));
    SSF_REQUIRE(certInOut != NULL);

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
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if value is a well-formed extKeyUsage value, recorded into cert.                 */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFX509ParseExtEKU(const uint8_t *value, uint32_t valueLen, bool critical,
                                SSFX509Cert_t *certInOut)
{
    /* Extended Key Usage: SEQUENCE OF OID (RFC 5280 Section 4.2.1.12) */
    SSFASN1Cursor_t ekuCursor = { value, valueLen };
    SSFASN1Cursor_t ekuInner;

    SSF_REQUIRE((value != NULL) || (valueLen == 0u));
    SSF_REQUIRE(certInOut != NULL);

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
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if value is a well-formed nameConstraints value, recorded into cert.             */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFX509ParseExtNameConstraints(const uint8_t *value, uint32_t valueLen,
                                            SSFX509Cert_t *certInOut)
{
    /* NameConstraints { permittedSubtrees [0], excludedSubtrees [1] }, RFC 5280 4.2.1.10 */
    SSFASN1Cursor_t ncCursor = { value, valueLen };
    SSFASN1Cursor_t ncInner;
    SSFASN1Cursor_t ncAfter;
    uint8_t subtreeIdx;
    uint16_t tag;

    SSF_REQUIRE((value != NULL) || (valueLen == 0u));
    SSF_REQUIRE(certInOut != NULL);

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
    bool ok;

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

        ok = true;
        /* Is it a known extension: basicConstraints? */
        if (_SSFX509OIDMatch(oidRaw, oidRawLen, _SSFX509OidBasicConstraints,
                             sizeof(_SSFX509OidBasicConstraints)))
        {
            /* Yes */
            ok = _SSFX509ParseExtBasicConstraints(extValue, extValueLen, critical, certInOut);
        }
        /* No, is it keyUsage? */
        else if (_SSFX509OIDMatch(oidRaw, oidRawLen, _SSFX509OidKeyUsage,
                                  sizeof(_SSFX509OidKeyUsage)))
        {
            /* Yes */
            ok = _SSFX509ParseExtKeyUsage(extValue, extValueLen, critical, certInOut);
        }
        /* No, is it subjectAltName? */
        else if (_SSFX509OIDMatch(oidRaw, oidRawLen, _SSFX509OidSAN, sizeof(_SSFX509OidSAN)))
        {
            /* Yes */
            ok = _SSFX509ParseExtSAN(extValue, extValueLen, critical, certInOut);
        }
        /* No, is it subjectKeyIdentifier? */
        else if (_SSFX509OIDMatch(oidRaw, oidRawLen, _SSFX509OidSKID, sizeof(_SSFX509OidSKID)))
        {
            /* Yes */
            ok = _SSFX509ParseExtSKID(extValue, extValueLen, critical, certInOut);
        }
        /* No, is it authorityKeyIdentifier? */
        else if (_SSFX509OIDMatch(oidRaw, oidRawLen, _SSFX509OidAKID, sizeof(_SSFX509OidAKID)))
        {
            /* Yes */
            ok = _SSFX509ParseExtAKID(extValue, extValueLen, critical, certInOut);
        }
        /* No, is it extKeyUsage? */
        else if (_SSFX509OIDMatch(oidRaw, oidRawLen, _SSFX509OidEKU, sizeof(_SSFX509OidEKU)))
        {
            /* Yes */
            ok = _SSFX509ParseExtEKU(extValue, extValueLen, critical, certInOut);
        }
        /* No, is it nameConstraints? */
        else if (_SSFX509OIDMatch(oidRaw, oidRawLen, _SSFX509OidNameConstraints,
                                  sizeof(_SSFX509OidNameConstraints)))
        {
            /* Yes */
            ok = _SSFX509ParseExtNameConstraints(extValue, extValueLen, certInOut);
        }
        /* No, other extensions are kept for the critical-extension check only */

        /* Was a known extension malformed? */
        if (!ok) return false;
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
/* Returns true if an AlgorithmIdentifier is at *pos, setting its OID and parameters.            */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFX509ParseAlgId(SSFASN1Cursor_t *pos, const uint8_t **oidOut, uint32_t *oidLenOut,
                               const uint8_t **paramsOut, uint32_t *paramsLenOut)
{
    SSFASN1Cursor_t algInner;

    SSF_REQUIRE(pos != NULL);
    SSF_REQUIRE(oidOut != NULL);
    SSF_REQUIRE(oidLenOut != NULL);
    SSF_REQUIRE(paramsOut != NULL);
    SSF_REQUIRE(paramsLenOut != NULL);

    if (!SSFASN1DecOpenConstructed(pos, SSF_ASN1_TAG_SEQUENCE, &algInner, pos)) return false;
    if (!SSFASN1DecGetOIDRaw(&algInner, oidOut, oidLenOut, &algInner)) return false;

    /* Are algorithm parameters (e.g., PSS params) present? */
    if (algInner.bufLen > 0u)
    {
        /* Yes, are they not one well-formed element? */
        if (!_SSFX509IsOneDER(algInner.buf, algInner.bufLen))
        {
            /* Yes */
            return false;
        }
        /* No, keep them for the verifier */
        *paramsOut = algInner.buf;
        *paramsLenOut = algInner.bufLen;
    }
    else
    {
        /* No */
        *paramsOut = NULL;
        *paramsLenOut = 0u;
    }
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if a Name is at *pos, recorded with its raw bytes into name, else false.         */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFX509ParseName(SSFASN1Cursor_t *pos, SSFX509Name_t *nameOut)
{
    SSFASN1Cursor_t nameSeq;
    const uint8_t *nameStart;

    SSF_REQUIRE(pos != NULL);
    SSF_REQUIRE(nameOut != NULL);

    nameStart = pos->buf;
    if (!SSFASN1DecOpenConstructed(pos, SSF_ASN1_TAG_SEQUENCE, &nameSeq, pos)) return false;
    nameOut->raw = nameStart;
    nameOut->rawLen = (uint32_t)(pos->buf - nameStart);
    return _SSFX509ParseDN(&nameSeq, nameOut);
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if the TBS version and serialNumber at *pos are well formed, set in cert.        */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFX509ParseVersionSerial(SSFASN1Cursor_t *pos, SSFX509Cert_t *certInOut)
{
    uint16_t tag;

    SSF_REQUIRE(pos != NULL);
    SSF_REQUIRE(certInOut != NULL);

    certInOut->version = 0;

    /* Is the optional [0] EXPLICIT version present (default v1 = 0)? */
    if ((SSFASN1DecPeekTag(pos, &tag)) && (tag == SSF_ASN1_CONTEXT_EXPLICIT(0)))
    {
        SSFASN1Cursor_t verInner;
        uint64_t ver;

        /* Yes, decode it */
        if (!SSFASN1DecOpenConstructed(pos, SSF_ASN1_CONTEXT_EXPLICIT(0), &verInner, pos))
            return false;
        if (!SSFASN1DecGetIntU64(&verInner, &ver, &verInner)) return false;

        /* Is it anything but v2 or v3 with nothing after it (DER omits the DEFAULT v1)? */
        if ((ver == 0u) || (ver > 2u) || (!SSFASN1DecIsEmpty(&verInner)))
        {
            /* Yes, malformed certificate */
            return false;
        }
        /* No */
        certInOut->version = (uint8_t)ver;
    }
    /* No, v1 */

    /* Serial number */
    if (!SSFASN1DecGetInt(pos, &certInOut->serial, &certInOut->serialLen, pos)) return false;

    /* Is the serial empty, over 20 octets or negative (RFC 5280 Sec. 4.1.2.2; zero is allowed)? */
    if ((certInOut->serialLen == 0u) || (certInOut->serialLen > 20u) ||
        ((certInOut->serial[0] & 0x80u) != 0u))
    {
        /* Yes, malformed */
        return false;
    }
    /* No */
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if the TBS fields after the key at *pos are well formed and end it, else false.  */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFX509ParseTBSTail(SSFASN1Cursor_t *pos, SSFX509Cert_t *certInOut)
{
    uint16_t tag;

    SSF_REQUIRE(pos != NULL);
    SSF_REQUIRE(certInOut != NULL);

    /* Is an optional issuerUniqueID [1] or subjectUniqueID [2] next? */
    while ((SSFASN1DecPeekTag(pos, &tag)) &&
           ((tag == SSF_ASN1_CONTEXT_IMPLICIT(1)) || (tag == SSF_ASN1_CONTEXT_IMPLICIT(2))))
    {
        /* Yes, does its encoded length overrun the TBSCertificate? */
        if (!SSFASN1DecSkip(pos, pos))
        {
            /* Yes, malformed; a failed skip leaves pos unchanged, so stop rather than spin */
            return false;
        }
        /* No, pos is past the unique ID */
    }

    /* Are the optional Extensions [3] EXPLICIT present? */
    if ((SSFASN1DecPeekTag(pos, &tag)) && (tag == SSF_ASN1_CONTEXT_EXPLICIT(3)))
    {
        SSFASN1Cursor_t extsOuter;
        SSFASN1Cursor_t extsSeq;

        /* Yes, is this a v1 or v2 certificate, which may not carry them (RFC 5280 4.1.2.9)? */
        if (certInOut->version != 2u)
        {
            /* Yes */
            return false;
        }
        /* No */
        if (!SSFASN1DecOpenConstructed(pos, SSF_ASN1_CONTEXT_EXPLICIT(3), &extsOuter, pos))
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
        if (!_SSFX509ParseExtensions(&extsSeq, certInOut)) return false;
    }

    /* Is anything left in the TBSCertificate after its last field? */
    if (!SSFASN1DecIsEmpty(pos))
    {
        /* Yes */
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
    SSFASN1Cursor_t validityInner;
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

    /* Version and serial number */
    if (!_SSFX509ParseVersionSerial(&pos, certOut)) return false;

    /* Signature algorithm (in TBS) - extract OID and optional parameters */
    if (!_SSFX509ParseAlgId(&pos, &certOut->sigAlgOidRaw, &certOut->sigAlgOidRawLen,
                            &certOut->sigAlgParams, &certOut->sigAlgParamsLen)) return false;

    /* Issuer Name */
    if (!_SSFX509ParseName(&pos, &certOut->issuer)) return false;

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
    if (!_SSFX509ParseName(&pos, &certOut->subject)) return false;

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

    /* Unique IDs, Extensions, and nothing after them */
    if (!_SSFX509ParseTBSTail(&pos, certOut)) return false;

    /* After TBS: signatureAlgorithm SEQUENCE (outer copy), kept to compare with the TBS copy */
    if (!_SSFX509ParseAlgId(&certInner, &certOut->outerSigAlgOidRaw,
                            &certOut->outerSigAlgOidRawLen, &certOut->outerSigAlgParams,
                            &certOut->outerSigAlgParamsLen)) return false;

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

    /* Is it ECDSA with SHA-256 or SHA-384 (OID selects the hash, key the curve, RFC 5758)? */
    isEcdsa256 = _SSFX509OIDMatch(sigAlgOidRaw, sigAlgOidRawLen, _SSFX509OidEcdsaSHA256,
                                  sizeof(_SSFX509OidEcdsaSHA256));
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
    if (_SSFX509SLHDSAOid(sigAlgOidRaw, sigAlgOidRawLen, &slhdsaSet) &&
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

/* A chain being verified: the certificates sent, the path built from them, two parse slots */
typedef struct
{
    const uint8_t **chainDer;
    const uint32_t *chainDerLen;
    uint8_t chainLen;
    uint8_t path[SSF_X509_CONFIG_MAX_CHAIN_DEPTH];
    uint8_t pathLen;
    SSFX509Cert_t *subj;
    SSFX509Cert_t *iss;
    SSFX509VerifyErr_t *errOut;
} _SSFX509Chain_t;

/* --------------------------------------------------------------------------------------------- */
/* Returns the index of a sent certificate that issued ch's *subj, else MAX_CHAIN_DEPTH.         */
/* --------------------------------------------------------------------------------------------- */
static uint8_t _SSFX509FindIssuer(_SSFX509Chain_t *ch, uint8_t cur, const bool *onPath,
                                  SSFX509VerifyCode_t refused, const uint64_t *nowUnixSecOpt,
                                  uint8_t *failedInOut, SSFX509VerifyErr_t *bestOut)
{
    const SSFX509Cert_t *subj;
    SSFX509Cert_t *iss;
    uint8_t rank = 0u;                  /* 0 none named it, 1 key id, 2 signature, 3 own checks */
    uint8_t j;

    SSF_REQUIRE(ch != NULL);
    SSF_REQUIRE(onPath != NULL);
    SSF_REQUIRE(failedInOut != NULL);
    SSF_REQUIRE(bestOut != NULL);
    subj = ch->subj;
    iss = ch->iss;

    bestOut->code = SSF_X509_VERIFY_ERR_UNKNOWN_CA;
    bestOut->certIdx = cur;
    /* Did an anchor sign cur but cannot issue (certIdx chainLen names an anchor)? */
    if (refused != SSF_X509_VERIFY_OK)
    {
        /* Yes, that is the reason unless a certificate sent gives a more specific one */
        rank = 1u;
        bestOut->code = refused;
        bestOut->certIdx = ch->chainLen;
    }
    for (j = 1u; j < ch->chainLen; j++)
    {
        SSFX509VerifyErr_t err;

        if (onPath[j]) continue;
        if (!SSFX509Parse(ch->chainDer[j], ch->chainDerLen[j], iss)) continue;
        if (!_SSFX509NameEquals(&subj->issuer, &iss->subject)) continue;
        /* Do the key identifiers disagree? */
        if (!SSFX509CheckSKIDAKID(subj, iss))
        {
            /* Yes, is no more specific reason recorded? */
            if (rank < 1u)
            {
                /* Yes */
                rank = 1u;
                bestOut->code = SSF_X509_VERIFY_ERR_KEY_ID_MISMATCH;
                bestOut->certIdx = cur;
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
                *bestOut = err;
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
                bestOut->code = SSF_X509_VERIFY_ERR_SIGNATURE;
                bestOut->certIdx = cur;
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
        /* No, *iss holds the issuer */
        return j;
    }
    return SSF_X509_CONFIG_MAX_CHAIN_DEPTH;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if ch's path runs from the leaf to a trust anchor, which *ch->iss then holds.    */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFX509BuildPath(_SSFX509Chain_t *ch, const uint8_t **trustDer,
                              const uint32_t *trustDerLen, uint8_t trustCount,
                              const uint64_t *nowUnixSecOpt, uint8_t *failedInOut)
{
    bool onPath[SSF_X509_CONFIG_MAX_CHAIN_DEPTH];
    uint8_t i;

    SSF_REQUIRE(ch != NULL);
    SSF_REQUIRE(trustDer != NULL);
    SSF_REQUIRE(trustDerLen != NULL);
    SSF_REQUIRE(failedInOut != NULL);

    for (i = 0; i < ch->chainLen; i++) onPath[i] = false;

    /* Does the leaf fail to parse (a candidate issuer that fails is never on the path)? */
    if (!SSFX509Parse(ch->chainDer[0], ch->chainDerLen[0], ch->subj))
    {
        /* Yes, malformed */
        SSF_TLS_TRACE_CERT_ERROR(_SSF_X509_TRACE_CTX, "Chain: parse cert[0] failed (%lu bytes)",
                                 (unsigned long)ch->chainDerLen[0]);
        _SSF_X509_VERIFY_FAIL(ch->errOut, SSF_X509_VERIFY_ERR_PARSE, 0u);
        return false;
    }
    if (!_SSFX509PathCertCheck(ch->subj, 0u, nowUnixSecOpt, ch->errOut)) return false;

    /* Build the path up from the leaf; *subj holds its top, each candidate is parsed into *iss */
    ch->path[0] = 0u;
    onPath[0] = true;
    ch->pathLen = 1u;
    for (;;)
    {
        uint8_t cur = ch->path[ch->pathLen - 1u];
        uint8_t next;
        SSFX509VerifyErr_t best;
        SSFX509VerifyCode_t refused = SSF_X509_VERIFY_OK;

        /* Did a trust anchor issue cur? */
        if (_SSFX509FindAnchor(ch->subj, ch->chainDer[cur], ch->chainDerLen[cur], trustDer,
                               trustDerLen, trustCount, nowUnixSecOpt, ch->iss, &refused,
                               failedInOut))
        {
            /* Yes, the path is complete, and *iss holds the anchor from here on */
            return true;
        }
        /* No, did too many checks against anchors fail? */
        if (*failedInOut >= _SSF_X509_MAX_FAILED_CHECKS)
        {
            /* Yes, look no further */
            SSF_TLS_TRACE_CERT_ERROR(_SSF_X509_TRACE_CTX,
                "Chain: %u signature checks failed at cert[%u], giving up",
                (unsigned int)*failedInOut, cur);
            _SSF_X509_VERIFY_FAIL(ch->errOut, SSF_X509_VERIFY_ERR_SIGNATURE, cur);
            return false;
        }

        /* No, look for its issuer among the certificates sent and not yet on the path */
        next = _SSFX509FindIssuer(ch, cur, onPath, refused, nowUnixSecOpt, failedInOut, &best);

        /* Was no issuer found? */
        if (next == SSF_X509_CONFIG_MAX_CHAIN_DEPTH)
        {
            /* Yes */
            SSF_TLS_TRACE_CERT_ERROR(_SSF_X509_TRACE_CTX,
                "Chain: no trust anchor or usable issuer for cert[%u] (code %d, cert[%u])", cur,
                (int)best.code, best.certIdx);
            _SSF_X509_VERIFY_FAIL(ch->errOut, best.code, best.certIdx);
            return false;
        }
        /* No */
        ch->path[ch->pathLen] = next;
        onPath[next] = true;
        ch->pathLen++;

        /* The issuer found is the new top of the path */
        {
            SSFX509Cert_t *t = ch->subj;

            ch->subj = ch->iss;
            ch->iss = t;
        }
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if every CA on ch's path, and the anchor, may issue what is below it.            */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFX509CheckCAs(_SSFX509Chain_t *ch)
{
    const SSFX509Cert_t *ca;
    const SSFX509Cert_t *anchor;
    uint8_t numSubCAs;
    uint8_t i;

    SSF_REQUIRE(ch != NULL);
    ca = ch->subj;
    anchor = ch->iss;

    /* Every intermediate is a CA allowed to sign, within its path length (Sec. 6.1.4 (h), (k)) */
    for (i = 1; i < ch->pathLen; i++)
    {
        if (!_SSFX509ParsePathCert(ch->chainDer, ch->chainDerLen, ch->path[i], ch->subj,
                                   ch->errOut)) return false;

        /* Are Basic Constraints absent or cA FALSE? */
        if ((!ca->hasBasicConstraints) || (!ca->isCA))
        {
            /* Yes */
            SSF_TLS_TRACE_CERT_ERROR(_SSF_X509_TRACE_CTX,
                "Chain: cert[%u] not a CA (hasBC=%d isCA=%d)",
                ch->path[i], ca->hasBasicConstraints, ca->isCA);
            _SSF_X509_VERIFY_FAIL(ch->errOut, SSF_X509_VERIFY_ERR_NOT_CA, ch->path[i]);
            return false;
        }

        /* Does Key Usage, when present, lack keyCertSign? */
        if ((ca->hasKeyUsage) && ((ca->keyUsageBits & SSF_X509_KU_KEY_CERT_SIGN) == 0u))
        {
            /* Yes */
            SSF_TLS_TRACE_CERT_ERROR(_SSF_X509_TRACE_CTX,
                "Chain: cert[%u] is CA but Key Usage lacks keyCertSign (KU=0x%04X)", ch->path[i],
                ca->keyUsageBits);
            _SSF_X509_VERIFY_FAIL(ch->errOut, SSF_X509_VERIFY_ERR_CA_KEY_USAGE, ch->path[i]);
            return false;
        }

        /* Is the subordinate CA count below it, (i - 1), over its pathLenConstraint? */
        if ((ca->pathLenConstraint >= 0) &&
            ((uint32_t)(i - 1u) > (uint32_t)ca->pathLenConstraint))
        {
            /* Yes */
            SSF_TLS_TRACE_CERT_ERROR(_SSF_X509_TRACE_CTX,
                "Chain: cert[%u] pathLenConstraint=%d but %u subordinate CAs present",
                ch->path[i], ca->pathLenConstraint, i - 1u);
            _SSF_X509_VERIFY_FAIL(ch->errOut, SSF_X509_VERIFY_ERR_PATH_LEN, ch->path[i]);
            return false;
        }
    }

    /* Every path certificate after the leaf is a subordinate CA; the anchor is never on the path */
    numSubCAs = (uint8_t)(ch->pathLen - 1u);

    /* Do the path's subordinate CAs exceed the anchor's pathLenConstraint (Sec. 6.1.4 (k))? */
    if ((anchor->pathLenConstraint >= 0) &&
        ((uint32_t)numSubCAs > (uint32_t)anchor->pathLenConstraint))
    {
        /* Yes */
        SSF_TLS_TRACE_CERT_ERROR(_SSF_X509_TRACE_CTX,
            "Chain: trust anchor pathLenConstraint=%d but %u subordinate CAs in chain",
            anchor->pathLenConstraint, numSubCAs);
        _SSF_X509_VERIFY_FAIL(ch->errOut, SSF_X509_VERIFY_ERR_PATH_LEN, ch->chainLen);
        return false;
    }
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if every path cert's SANs satisfy the anchor's Name Constraints (6.1.4 (g)).     */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFX509CheckAnchorNC(_SSFX509Chain_t *ch)
{
    uint8_t i;

    SSF_REQUIRE(ch != NULL);

    for (i = 0; (ch->iss->hasNameConstraints) && (i < ch->pathLen); i++)
    {
        if (!_SSFX509ParsePathCert(ch->chainDer, ch->chainDerLen, ch->path[i], ch->subj,
                                   ch->errOut)) return false;

        /* Does it violate them? */
        if (!_SSFX509NCValidateCert(ch->subj, ch->iss))
        {
            /* Yes */
            SSF_TLS_TRACE_CERT_ERROR(_SSF_X509_TRACE_CTX,
                "Chain: cert[%u] SAN violates nameConstraints of trust anchor", ch->path[i]);
            _SSF_X509_VERIFY_FAIL(ch->errOut, SSF_X509_VERIFY_ERR_NAME_CONSTRAINTS, ch->path[i]);
            return false;
        }
    }
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if every subordinate of a constrained CA satisfies its constraints (6.1.4 (g)).  */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFX509CheckCANC(_SSFX509Chain_t *ch)
{
    uint8_t i;
    uint8_t j;

    SSF_REQUIRE(ch != NULL);

    for (i = 1; i < ch->pathLen; i++)
    {
        if (!_SSFX509ParsePathCert(ch->chainDer, ch->chainDerLen, ch->path[i], ch->iss,
                                   ch->errOut)) return false;
        for (j = 0; (ch->iss->hasNameConstraints) && (j < i); j++)
        {
            if (!_SSFX509ParsePathCert(ch->chainDer, ch->chainDerLen, ch->path[j], ch->subj,
                                       ch->errOut)) return false;

            /* Does the subordinate violate them? */
            if (!_SSFX509NCValidateCert(ch->subj, ch->iss))
            {
                /* Yes */
                SSF_TLS_TRACE_CERT_ERROR(_SSF_X509_TRACE_CTX,
                    "Chain: cert[%u] SAN violates nameConstraints of cert[%u]", ch->path[j],
                    ch->path[i]);
                _SSF_X509_VERIFY_FAIL(ch->errOut, SSF_X509_VERIFY_ERR_NAME_CONSTRAINTS,
                                      ch->path[j]);
                return false;
            }
        }
    }
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if ch's leaf, parsed into *ch->subj, may be used for purpose.                    */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFX509CheckLeafPurpose(_SSFX509Chain_t *ch, SSFX509Purpose_t purpose)
{
    const SSFX509Cert_t *leaf;

    SSF_REQUIRE(ch != NULL);
    SSF_REQUIRE((purpose > SSF_X509_PURPOSE_MIN) && (purpose < SSF_X509_PURPOSE_MAX));
    leaf = ch->subj;

    /* The anchor is not needed after this: *subj takes the leaf for the leaf checks */
    if (!_SSFX509ParsePathCert(ch->chainDer, ch->chainDerLen, 0u, ch->subj, ch->errOut))
        return false;

    /* Does leaf EKU, when present, lack the purpose and anyExtendedKeyUsage (Sec. 4.2.1.12)? */
    if ((leaf->hasExtKeyUsage) && (!leaf->ekuAnyPurpose) &&
        ((((purpose == SSF_X509_PURPOSE_SERVER_AUTH) ||
           (purpose == SSF_X509_PURPOSE_SERVER_AUTH_ANY_NAME)) && (!leaf->ekuServerAuth)) ||
         ((purpose == SSF_X509_PURPOSE_CODE_SIGNING) && (!leaf->ekuCodeSigning)) ||
         ((purpose == SSF_X509_PURPOSE_EMAIL_PROTECTION) && (!leaf->ekuEmailProtection)) ||
         ((purpose == SSF_X509_PURPOSE_CLIENT_AUTH) && (!leaf->ekuClientAuth))))
    {
        /* Yes */
        SSF_TLS_TRACE_CERT_ERROR(_SSF_X509_TRACE_CTX,
            "Chain: leaf EKU lacks the purpose %d (serverAuth=%d clientAuth=%d codeSigning=%d "
            "emailProtection=%d)", purpose, leaf->ekuServerAuth, leaf->ekuClientAuth,
            leaf->ekuCodeSigning, leaf->ekuEmailProtection);
        _SSF_X509_VERIFY_FAIL(ch->errOut, SSF_X509_VERIFY_ERR_EKU, 0u);
        return false;
    }

    /* Signed data: does leaf KU, when present, lack digitalSignature and nonRepudiation? */
    if (((purpose == SSF_X509_PURPOSE_CODE_SIGNING) ||
         (purpose == SSF_X509_PURPOSE_EMAIL_PROTECTION)) && (leaf->hasKeyUsage) &&
        ((leaf->keyUsageBits &
          (SSF_X509_KU_DIGITAL_SIGNATURE | SSF_X509_KU_NON_REPUDIATION)) == 0u))
    {
        /* Yes */
        SSF_TLS_TRACE_CERT_ERROR(_SSF_X509_TRACE_CTX,
            "Chain: leaf Key Usage lacks digitalSignature and nonRepudiation (KU=0x%04X)",
            leaf->keyUsageBits);
        _SSF_X509_VERIFY_FAIL(ch->errOut, SSF_X509_VERIFY_ERR_LEAF_KEY_USAGE, 0u);
        return false;
    }

    /* TLS server or client: does leaf KU, when present, lack digitalSignature (8446 4.4.2.2)? */
    if (((purpose == SSF_X509_PURPOSE_SERVER_AUTH) ||
         (purpose == SSF_X509_PURPOSE_SERVER_AUTH_ANY_NAME) ||
         (purpose == SSF_X509_PURPOSE_CLIENT_AUTH)) && (leaf->hasKeyUsage) &&
        ((leaf->keyUsageBits & SSF_X509_KU_DIGITAL_SIGNATURE) == 0u))
    {
        /* Yes, the key cannot sign CertificateVerify */
        SSF_TLS_TRACE_CERT_ERROR(_SSF_X509_TRACE_CTX,
            "Chain: TLS leaf Key Usage lacks digitalSignature (KU=0x%04X)",
            leaf->keyUsageBits);
        _SSF_X509_VERIFY_FAIL(ch->errOut, SSF_X509_VERIFY_ERR_LEAF_KEY_USAGE, 0u);
        return false;
    }

#if (_SSF_X509_RSA_PKCS1 == 1) || (_SSF_X509_RSA_PSS == 1)
    /* Is the leaf's key RSA, and outside the size and exponent policy its issuers met? */
    if ((_SSFX509OIDMatch(leaf->pubKeyAlgOidRaw, leaf->pubKeyAlgOidRawLen, _SSFX509OidRSA,
                          sizeof(_SSFX509OidRSA)) ||
         _SSFX509OIDMatch(leaf->pubKeyAlgOidRaw, leaf->pubKeyAlgOidRawLen, _SSFX509OidRSAPSS,
                          sizeof(_SSFX509OidRSAPSS))) &&
        ((leaf->pubKeyLen == 0u) || (!_SSFX509RSAKeyPolicyOK(leaf->pubKey, leaf->pubKeyLen))))
    {
        /* Yes, a peer could not rely on what it signs */
        SSF_TLS_TRACE_CERT_ERROR(_SSF_X509_TRACE_CTX,
            "Chain: leaf RSA key outside policy (min %u bits, odd e of 3 to %u bits)",
            (unsigned int)SSF_X509_CONFIG_RSA_MIN_BITS,
            (unsigned int)SSF_X509_CONFIG_RSA_MAX_EXP_BITS);
        _SSF_X509_VERIFY_FAIL(ch->errOut, SSF_X509_VERIFY_ERR_LEAF_KEY, 0u);
        return false;
    }
#endif /* (_SSF_X509_RSA_PKCS1 == 1) || (_SSF_X509_RSA_PSS == 1) */
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if no path cert carries a critical extension this verifier does not understand.  */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFX509CheckCriticalExts(_SSFX509Chain_t *ch)
{
    const SSFX509Cert_t *c;
    uint8_t i;
    uint8_t e;

    SSF_REQUIRE(ch != NULL);
    c = ch->subj;

    /* RFC 5280 Sec. 4.2 */
    for (i = 0; i < ch->pathLen; i++)
    {
        if (!_SSFX509ParsePathCert(ch->chainDer, ch->chainDerLen, ch->path[i], ch->subj,
                                   ch->errOut)) return false;
        for (e = 0; e < c->extsLen; e++)
        {
            if (!c->exts[e].critical) continue;
            if (_SSFX509IsKnownExtension(c->exts[e].oidRaw, c->exts[e].oidRawLen)) continue;
            SSF_TLS_TRACE_CERT_ERROR(_SSF_X509_TRACE_CTX,
                "Chain: cert[%u] has unrecognized critical extension (OID %lu bytes)",
                ch->path[i], (unsigned long)c->exts[e].oidRawLen);
            _SSF_X509_VERIFY_FAIL(ch->errOut, SSF_X509_VERIFY_ERR_CRITICAL_EXT, ch->path[i]);
            return false;
        }
    }
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if ch's leaf names hostnameStr in a SAN (RFC 9525), else false.                  */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFX509CheckHostname(_SSFX509Chain_t *ch, const char *hostnameStr)
{
    const SSFX509Cert_t *leaf;
    uint8_t hostIP[4];
    size_t hostLen;
    bool hostIsIPv4;
    bool hostIsIPv6;
    bool hostIsNumeric;
    bool matched = false;
    uint8_t i;

    SSF_REQUIRE(ch != NULL);
    SSF_REQUIRE(hostnameStr != NULL);
    leaf = ch->subj;

    /* *subj holds the last path certificate checked before this: parse the leaf again */
    if (!_SSFX509ParsePathCert(ch->chainDer, ch->chainDerLen, 0u, ch->subj, ch->errOut))
        return false;

    /* The reference identity type picks the one SAN type it may match (RFC 9525 6.3) */
    hostIsIPv4 = _SSFX509ParseIPv4(hostnameStr, hostIP);
    /* A ':' (IPv6, unsupported) or an over-long hostname matches nothing */
    hostIsIPv6 = ((!SSFStrLen(hostnameStr, _UB_DNS_NAME + 1u, &hostLen)) ||
                  (memchr(hostnameStr, ':', hostLen) != NULL));
    /* A non-canonical numeric host ("010.0.0.1") matches nothing */
    hostIsNumeric = _SSFX509IsNumericHost(hostnameStr);

    for (i = 0; (i < leaf->sanLen) && (!matched); i++)
    {
        /* Is the hostname a DNS name and this SAN a dNSName? */
        if ((!hostIsIPv4) && (!hostIsIPv6) && (!hostIsNumeric) &&
            (leaf->san[i].type == SSF_X509_SAN_DNS))
        {
            /* Yes */
            matched = _SSFX509HostnameMatch(hostnameStr, leaf->san[i].val, leaf->san[i].valLen);
        }
        /* No, is the hostname an IPv4 literal and this SAN an iPAddress? */
        else if ((hostIsIPv4) && (leaf->san[i].type == SSF_X509_SAN_IP))
        {
            /* Yes */
            matched = _SSFX509IPAddressMatch(hostnameStr, leaf->san[i].val, leaf->san[i].valLen);
        }
        /* No, the types differ, or an IPv6 literal, which is not supported, never matches */
    }

    /* Was the hostname not matched? */
    if (!matched)
    {
        /* Yes */
        SSF_TLS_TRACE_CERT_ERROR(_SSF_X509_TRACE_CTX,
            "Chain: hostname '%s' not matched in SAN (sanLen=%u)", hostnameStr, leaf->sanLen);
        _SSF_X509_VERIFY_FAIL(ch->errOut, SSF_X509_VERIFY_ERR_HOSTNAME, 0u);
        return false;
    }
    /* No */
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
    _SSFX509Chain_t ch;
    uint8_t i;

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
    /* No */
    for (i = 0; i < chainLen; i++)
    {
        SSF_REQUIRE(chainDer[i] != NULL);
    }
    ch.chainDer = chainDer;
    ch.chainDerLen = chainDerLen;
    ch.chainLen = chainLen;
    ch.pathLen = 0u;
    ch.subj = &slot[0];
    ch.iss = &slot[1];
    ch.errOut = errOut;

    /* RFC 5280 6.1: build the path, then check it in the order the stages are listed */
    if (!_SSFX509BuildPath(&ch, trustDer, trustDerLen, trustCount, nowUnixSecOpt, failedInOut))
        return false;
    if (!_SSFX509CheckCAs(&ch)) return false;
    if (!_SSFX509CheckAnchorNC(&ch)) return false;
    if (!_SSFX509CheckLeafPurpose(&ch, purpose)) return false;
    if (!_SSFX509CheckCANC(&ch)) return false;
    if (!_SSFX509CheckCriticalExts(&ch)) return false;

    /* Is it server authentication, where the leaf must name hostnameStrOpt in a SAN? */
    if (purpose == SSF_X509_PURPOSE_SERVER_AUTH)
    {
        /* Yes */
        return _SSFX509CheckHostname(&ch, hostnameStrOpt);
    }
    /* No */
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
