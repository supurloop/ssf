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
#include "ssfrsa.h"
#include "ssftls.h"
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

#if SSF_TLS_CONFIG_ENABLE_TRACE == 1
/* Module-wide trace context for verification, installed by SSFX509SetTraceCtx() */
SSFTLSTraceCtx_t _ssfx509TraceCtx;

/* Caller trace callback that _SSFX509TraceAdapter() forwards each message to */
static void (*_ssfx509TraceFn)(int, int, const char *, void *);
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
const uint8_t _SSFX509OidEcPubKey[] = { 0x2Au, 0x86u, 0x48u, 0xCEu, 0x3Du, 0x02u, 0x01u };
const uint8_t _SSFX509OidRSA[] = {
    0x2Au, 0x86u, 0x48u, 0x86u, 0xF7u, 0x0Du, 0x01u, 0x01u, 0x01u
};
const uint8_t _SSFX509OidP256[] = { 0x2Au, 0x86u, 0x48u, 0xCEu, 0x3Du, 0x03u, 0x01u, 0x07u };
const uint8_t _SSFX509OidEcdsaSHA256[] = {
    0x2Au, 0x86u, 0x48u, 0xCEu, 0x3Du, 0x04u, 0x03u, 0x02u
};

/* P-384 curve: 1.3.132.0.34 */
const uint8_t _SSFX509OidP384[] = { 0x2Bu, 0x81u, 0x04u, 0x00u, 0x22u };

/* ecdsa-with-SHA384: 1.2.840.10045.4.3.3 */
const uint8_t _SSFX509OidEcdsaSHA384[] = {
    0x2Au, 0x86u, 0x48u, 0xCEu, 0x3Du, 0x04u, 0x03u, 0x03u
};

/* sha256WithRSAEncryption: 1.2.840.113549.1.1.11 */
const uint8_t _SSFX509OidRSAPKCS1SHA256[] = {
    0x2Au, 0x86u, 0x48u, 0x86u, 0xF7u, 0x0Du, 0x01u, 0x01u, 0x0Bu
};

/* sha384WithRSAEncryption: 1.2.840.113549.1.1.12 */
const uint8_t _SSFX509OidRSAPKCS1SHA384[] = {
    0x2Au, 0x86u, 0x48u, 0x86u, 0xF7u, 0x0Du, 0x01u, 0x01u, 0x0Cu
};

/* sha512WithRSAEncryption: 1.2.840.113549.1.1.13 */
const uint8_t _SSFX509OidRSAPKCS1SHA512[] = {
    0x2Au, 0x86u, 0x48u, 0x86u, 0xF7u, 0x0Du, 0x01u, 0x01u, 0x0Du
};

/* id-RSASSA-PSS: 1.2.840.113549.1.1.10 */
const uint8_t _SSFX509OidRSAPSS[] = {
    0x2Au, 0x86u, 0x48u, 0x86u, 0xF7u, 0x0Du, 0x01u, 0x01u, 0x0Au
};

/* id-alg-hss-lms-hashsig (RFC 9708 3, RFC 9802 4.1): 1.2.840.113549.1.9.16.3.17, for both the */
/* SPKI and signature algorithm, no parameters                                                  */
const uint8_t _SSFX509OidHSSLMS[] = {
    0x2Au, 0x86u, 0x48u, 0x86u, 0xF7u, 0x0Du, 0x01u, 0x09u, 0x10u, 0x03u, 0x11u
};
/* id-ml-dsa-44 / 65 / 87 (RFC 9881 2): 2.16.840.1.101.3.4.3.17 / .18 / .19, each for both the */
/* SPKI and signature algorithm, no parameters                                                  */
const uint8_t _SSFX509OidMLDSA44[] = {
    0x60u, 0x86u, 0x48u, 0x01u, 0x65u, 0x03u, 0x04u, 0x03u, 0x11u
};
const uint8_t _SSFX509OidMLDSA65[] = {
    0x60u, 0x86u, 0x48u, 0x01u, 0x65u, 0x03u, 0x04u, 0x03u, 0x12u
};
const uint8_t _SSFX509OidMLDSA87[] = {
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
const uint8_t _SSFX509OidEd25519[] = { 0x2Bu, 0x65u, 0x70u };

/* id-sha256: 2.16.840.1.101.3.4.2.1 (RFC 4055 hash algorithm OIDs follow) */
const uint8_t _SSFX509OidSHA256[] = {
    0x60u, 0x86u, 0x48u, 0x01u, 0x65u, 0x03u, 0x04u, 0x02u, 0x01u
};
/* id-sha384: 2.16.840.1.101.3.4.2.2 */
const uint8_t _SSFX509OidSHA384[] = {
    0x60u, 0x86u, 0x48u, 0x01u, 0x65u, 0x03u, 0x04u, 0x02u, 0x02u
};
/* id-sha512: 2.16.840.1.101.3.4.2.3 */
const uint8_t _SSFX509OidSHA512[] = {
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
bool _SSFX509MemEqI(const uint8_t *a, const uint8_t *b, uint32_t len)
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
bool _SSFX509ParsePSSParams(const uint8_t *paramsOpt, uint32_t paramsLen,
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
bool _SSFX509ParseSPKI(const SSFASN1Cursor_t *cursor, SSFX509PubKey_t *keyOut,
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
bool _SSFX509SLHDSAOid(const uint8_t *oid, uint32_t oidLen, SSFSLHDSAParam_t *paramOutOpt)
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
