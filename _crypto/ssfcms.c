/* --------------------------------------------------------------------------------------------- */
/* Small System Framework                                                                        */
/*                                                                                               */
/* ssfcms.c                                                                                      */
/* Provides RFC 5652 CMS SignedData parsing and signature verification.                          */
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
#include "ssfcms.h"
#include "ssfasn1.h"
#include "ssfx509.h"
#include "ssfsha2.h"
#include "ssfsha3.h"
#include "ssflms.h"
#include "ssfmldsa.h"
#include "ssfslhdsa.h"
#include "ssfcrypt.h"
#include "ssftls.h"

#if SSF_X509_CONFIG_MAX_CHAIN_DEPTH < (SSF_CMS_CONFIG_MAX_CERTS + 1u)
#error SSF_X509_CONFIG_MAX_CHAIN_DEPTH must be >= SSF_CMS_CONFIG_MAX_CERTS + 1.
#endif
/* The counts are uint8_t: past 255 they would wrap and entries would be lost unseen */
#if (SSF_CMS_CONFIG_MAX_SIGNERS < 1u) || (SSF_CMS_CONFIG_MAX_SIGNERS > 255u)
#error SSF_CMS_CONFIG_MAX_SIGNERS must be 1 to 255.
#endif
#if (SSF_CMS_CONFIG_MAX_DIGEST_ALGS < 1u) || (SSF_CMS_CONFIG_MAX_DIGEST_ALGS > 255u)
#error SSF_CMS_CONFIG_MAX_DIGEST_ALGS must be 1 to 255.
#endif

/* Streaming context validity marker */
#define _SSF_CMS_STREAM_MAGIC (0x434D5331ul)

/* Purposes a signer can be verified for: signed data, not a TLS server */
#define _SSF_CMS_PURPOSE_OK(p) (((p) == SSF_X509_PURPOSE_CODE_SIGNING) || \
                                ((p) == SSF_X509_PURPOSE_EMAIL_PROTECTION))

/* SHAKE256 / SHAKE128 output size as a CMS message digest (RFC 8702 Sec. 3.1: d = 512 / 256) */
#define _SSF_CMS_SHAKE256_BYTE_SIZE (64u)
#define _SSF_CMS_SHAKE128_BYTE_SIZE (32u)

#if SSF_TLS_CONFIG_ENABLE_TRACE == 1
/* Module-scope trace context for verification diagnostics */
static SSFTLSTraceCtx_t _ssfcmsTraceCtx;
#define _SSF_CMS_TRACE_CTX (&_ssfcmsTraceCtx)

/* Caller trace callback that _SSFCMSTraceAdapter() forwards each message to */
static void (*_ssfcmsTraceFn)(int, int, const char *, void *);
#else
/* Tracing compiled out: the trace macros discard this NULL context */
#define _SSF_CMS_TRACE_CTX ((SSFTLSTraceCtx_t *)NULL)
#endif

/* --------------------------------------------------------------------------------------------- */
/* OID constants (raw DER content bytes)                                                         */
/* --------------------------------------------------------------------------------------------- */
/* id-signedData 1.2.840.113549.1.7.2 */
static const uint8_t _SSFCMSOidSignedData[] = {
    0x2Au, 0x86u, 0x48u, 0x86u, 0xF7u, 0x0Du, 0x01u, 0x07u, 0x02u
};
/* id-data 1.2.840.113549.1.7.1 */
static const uint8_t _SSFCMSOidData[] = {
    0x2Au, 0x86u, 0x48u, 0x86u, 0xF7u, 0x0Du, 0x01u, 0x07u, 0x01u
};
/* id-contentType 1.2.840.113549.1.9.3 */
static const uint8_t _SSFCMSOidAttrContentType[] = {
    0x2Au, 0x86u, 0x48u, 0x86u, 0xF7u, 0x0Du, 0x01u, 0x09u, 0x03u
};
/* id-messageDigest 1.2.840.113549.1.9.4 */
static const uint8_t _SSFCMSOidAttrMessageDigest[] = {
    0x2Au, 0x86u, 0x48u, 0x86u, 0xF7u, 0x0Du, 0x01u, 0x09u, 0x04u
};
/* id-signingTime 1.2.840.113549.1.9.5 */
static const uint8_t _SSFCMSOidAttrSigningTime[] = {
    0x2Au, 0x86u, 0x48u, 0x86u, 0xF7u, 0x0Du, 0x01u, 0x09u, 0x05u
};
/* id-aa-CMSAlgorithmProtection 1.2.840.113549.1.9.52 (RFC 6211) */
static const uint8_t _SSFCMSOidAttrAlgProtection[] = {
    0x2Au, 0x86u, 0x48u, 0x86u, 0xF7u, 0x0Du, 0x01u, 0x09u, 0x34u
};
/* id-sha256 / id-sha384 / id-sha512 (RFC 5754) */
static const uint8_t _SSFCMSOidSHA256[] = {
    0x60u, 0x86u, 0x48u, 0x01u, 0x65u, 0x03u, 0x04u, 0x02u, 0x01u
};
static const uint8_t _SSFCMSOidSHA384[] = {
    0x60u, 0x86u, 0x48u, 0x01u, 0x65u, 0x03u, 0x04u, 0x02u, 0x02u
};
static const uint8_t _SSFCMSOidSHA512[] = {
    0x60u, 0x86u, 0x48u, 0x01u, 0x65u, 0x03u, 0x04u, 0x02u, 0x03u
};
/* id-shake256 2.16.840.1.101.3.4.2.12, id-shake128 .11 (RFC 8702) */
static const uint8_t _SSFCMSOidSHAKE256[] = {
    0x60u, 0x86u, 0x48u, 0x01u, 0x65u, 0x03u, 0x04u, 0x02u, 0x0Cu
};
static const uint8_t _SSFCMSOidSHAKE128[] = {
    0x60u, 0x86u, 0x48u, 0x01u, 0x65u, 0x03u, 0x04u, 0x02u, 0x0Bu
};
#if SSF_LMS_ENABLE
/* id-alg-hss-lms-hashsig 1.2.840.113549.1.9.16.3.17 (RFC 9708) */
static const uint8_t _SSFCMSOidHSSLMS[] = {
    0x2Au, 0x86u, 0x48u, 0x86u, 0xF7u, 0x0Du, 0x01u, 0x09u, 0x10u, 0x03u, 0x11u
};
#endif /* SSF_LMS_ENABLE */
#if SSF_MLDSA_ENABLE
/* id-ml-dsa-44 / 65 / 87 2.16.840.1.101.3.4.3.17 / .18 / .19 (RFC 9882 2) less the last byte */
static const uint8_t _SSFCMSOidMLDSAStem[] = {
    0x60u, 0x86u, 0x48u, 0x01u, 0x65u, 0x03u, 0x04u, 0x03u
};
#endif /* SSF_MLDSA_ENABLE */
#if SSF_SLHDSA_ENABLE
/* id-slh-dsa-* 2.16.840.1.101.3.4.3.20 .. .31 (RFC 9814 3) in SSFSLHDSAParam_t order, less last */
static const uint8_t _SSFCMSOidSLHDSAStem[] = {
    0x60u, 0x86u, 0x48u, 0x01u, 0x65u, 0x03u, 0x04u, 0x03u
};
#define _SSF_CMS_SLHDSA_OID_FIRST (0x14u)
#endif /* SSF_SLHDSA_ENABLE */

/* DER NULL, the one parameter encoding RFC 5754 tolerates on a digest AlgorithmIdentifier */
static const uint8_t _SSFCMSDerNull[] = { 0x05u, 0x00u };

/* Context tags used by SignedData and SignerInfo */
#define _TAG_CTX0_CONSTRUCTED   ((uint16_t)0xA0u)
#define _TAG_CTX1_CONSTRUCTED   ((uint16_t)0xA1u)
#define _TAG_CTX3_CONSTRUCTED   ((uint16_t)0xA3u)
#define _TAG_CTX0_PRIMITIVE     ((uint16_t)0x80u)

#if SSF_TLS_CONFIG_ENABLE_TRACE == 1
/* --------------------------------------------------------------------------------------------- */
/* Delivers a trace message to the installed int-signature callback.                             */
/* --------------------------------------------------------------------------------------------- */
static void _SSFCMSTraceAdapter(SSFTLSTraceLevel_t level, SSFTLSTraceCategory_t category,
                                const char *msgStr, void *userCtxOpt)
{
    SSF_REQUIRE(level <= SSF_TLS_TRACE_DEBUG);
    SSF_REQUIRE(category <= SSF_TLS_TRACE_ALERT);
    SSF_REQUIRE(msgStr != NULL);
    SSF_REQUIRE(_ssfcmsTraceFn != NULL);

    _ssfcmsTraceFn((int)level, (int)category, msgStr, userCtxOpt);
}

/* --------------------------------------------------------------------------------------------- */
/* Installs the module-wide verification trace callback; a NULL fnOpt disables tracing.          */
/* --------------------------------------------------------------------------------------------- */
void SSFCMSSetTraceCtx(void (*fnOpt)(int, int, const char *, void *), void *userCtxOpt)
{
    _ssfcmsTraceFn = fnOpt;
    _ssfcmsTraceCtx.fn = (fnOpt != NULL) ? _SSFCMSTraceAdapter : NULL;
    _ssfcmsTraceCtx.userCtx = userCtxOpt;
}
#endif /* SSF_TLS_CONFIG_ENABLE_TRACE */

/* --------------------------------------------------------------------------------------------- */
/* Returns true if two byte spans are identical, else false.                                     */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFCMSSpanEquals(const uint8_t *a, uint32_t aLen, const uint8_t *b, uint32_t bLen)
{
    SSF_REQUIRE((a != NULL) || (aLen == 0u));
    SSF_REQUIRE((b != NULL) || (bLen == 0u));

    if (aLen != bLen) return false;
    if (aLen == 0u) return true;
    return (memcmp(a, b, aLen) == 0);
}

#if SSF_MLDSA_ENABLE
/* --------------------------------------------------------------------------------------------- */
/* Returns true if oid is an enabled id-ml-dsa set, with the set and its signature size.         */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFCMSMLDSASet(const uint8_t *oid, uint32_t oidLen, SSFMLDSAParam_t *paramOut,
                            uint32_t *sigSizeOut)
{
    SSF_REQUIRE((oid != NULL) || (oidLen == 0u));
    SSF_REQUIRE(paramOut != NULL);
    SSF_REQUIRE(sigSizeOut != NULL);

    /* Is it other than the common stem and one more byte? */
    if ((oidLen != (sizeof(_SSFCMSOidMLDSAStem) + 1u)) ||
        (memcmp(oid, _SSFCMSOidMLDSAStem, sizeof(_SSFCMSOidMLDSAStem)) != 0))
    {
        /* Yes */
        return false;
    }
#if SSF_MLDSA_CONFIG_ENABLE_44 == 1
    /* Is it ML-DSA-44? */
    if (oid[sizeof(_SSFCMSOidMLDSAStem)] == 0x11u)
    {
        /* Yes */
        *paramOut = SSF_MLDSA_PARAM_44;
        *sigSizeOut = SSF_MLDSA_44_SIG_SIZE;
        return true;
    }
#endif /* SSF_MLDSA_CONFIG_ENABLE_44 */
#if SSF_MLDSA_CONFIG_ENABLE_65 == 1
    /* Is it ML-DSA-65? */
    if (oid[sizeof(_SSFCMSOidMLDSAStem)] == 0x12u)
    {
        /* Yes */
        *paramOut = SSF_MLDSA_PARAM_65;
        *sigSizeOut = SSF_MLDSA_65_SIG_SIZE;
        return true;
    }
#endif /* SSF_MLDSA_CONFIG_ENABLE_65 */
#if SSF_MLDSA_CONFIG_ENABLE_87 == 1
    /* Is it ML-DSA-87? */
    if (oid[sizeof(_SSFCMSOidMLDSAStem)] == 0x13u)
    {
        /* Yes */
        *paramOut = SSF_MLDSA_PARAM_87;
        *sigSizeOut = SSF_MLDSA_87_SIG_SIZE;
        return true;
    }
#endif /* SSF_MLDSA_CONFIG_ENABLE_87 */
    return false;
}
#endif /* SSF_MLDSA_ENABLE */

#if SSF_SLHDSA_ENABLE
/* --------------------------------------------------------------------------------------------- */
/* Returns true if oid is an SLH-DSA OID whose hash family is enabled (*paramOut set).           */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFCMSSLHDSASet(const uint8_t *oid, uint32_t oidLen, SSFSLHDSAParam_t *paramOut)
{
    uint8_t last;

    SSF_REQUIRE((oid != NULL) || (oidLen == 0u));
    SSF_REQUIRE(paramOut != NULL);

    /* Is it other than the common stem and one more byte? */
    if ((oidLen != (sizeof(_SSFCMSOidSLHDSAStem) + 1u)) ||
        (memcmp(oid, _SSFCMSOidSLHDSAStem, sizeof(_SSFCMSOidSLHDSAStem)) != 0))
    {
        /* Yes */
        return false;
    }
    last = oid[sizeof(_SSFCMSOidSLHDSAStem)];
    /* Is the last byte outside the SLH-DSA sets? */
    if ((last < _SSF_CMS_SLHDSA_OID_FIRST) ||
        (last >= (_SSF_CMS_SLHDSA_OID_FIRST + (uint8_t)SSF_SLHDSA_PARAM_MAX)))
    {
        /* Yes */
        return false;
    }
    *paramOut = (SSFSLHDSAParam_t)(last - _SSF_CMS_SLHDSA_OID_FIRST);
    /* Is it a SHA2 set (they precede the SHAKE sets)? */
    if (*paramOut < SSF_SLHDSA_PARAM_SHAKE_128S) return (SSF_SLHDSA_CONFIG_ENABLE_SHA2 == 1);
    return (SSF_SLHDSA_CONFIG_ENABLE_SHAKE == 1);
}
#endif /* SSF_SLHDSA_ENABLE */

/* --------------------------------------------------------------------------------------------- */
/* Returns true if oid names SHA-256/384/512 or SHAKE256/128 (with ssfsha3), *algOut set.        */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFCMSDigestAlgFromOID(const uint8_t *oid, uint32_t oidLen, SSFCMSDigestAlg_t *algOut)
{
    SSF_REQUIRE((oid != NULL) || (oidLen == 0u));
    SSF_REQUIRE(algOut != NULL);

    if (_SSFCMSSpanEquals(oid, oidLen, _SSFCMSOidSHA256, sizeof(_SSFCMSOidSHA256)))
    {
        *algOut = SSF_CMS_DIGEST_SHA256;
    }
    else if (_SSFCMSSpanEquals(oid, oidLen, _SSFCMSOidSHA384, sizeof(_SSFCMSOidSHA384)))
    {
        *algOut = SSF_CMS_DIGEST_SHA384;
    }
    else if (_SSFCMSSpanEquals(oid, oidLen, _SSFCMSOidSHA512, sizeof(_SSFCMSOidSHA512)))
    {
        *algOut = SSF_CMS_DIGEST_SHA512;
    }
#if SSF_SHA3_CONFIG_ENABLE == 1
    else if (_SSFCMSSpanEquals(oid, oidLen, _SSFCMSOidSHAKE256, sizeof(_SSFCMSOidSHAKE256)))
    {
        *algOut = SSF_CMS_DIGEST_SHAKE256;
    }
    else if (_SSFCMSSpanEquals(oid, oidLen, _SSFCMSOidSHAKE128, sizeof(_SSFCMSOidSHAKE128)))
    {
        *algOut = SSF_CMS_DIGEST_SHAKE128;
    }
#endif /* SSF_SHA3_CONFIG_ENABLE */
    else return false;
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns the output size in bytes of a digest algorithm.                                       */
/* --------------------------------------------------------------------------------------------- */
static uint32_t _SSFCMSDigestLen(SSFCMSDigestAlg_t alg)
{
    SSF_REQUIRE((alg > SSF_CMS_DIGEST_MIN) && (alg < SSF_CMS_DIGEST_MAX));

    if (alg == SSF_CMS_DIGEST_SHA384) return SSF_SHA2_384_BYTE_SIZE;
    if (alg == SSF_CMS_DIGEST_SHA512) return SSF_SHA2_512_BYTE_SIZE;
    if (alg == SSF_CMS_DIGEST_SHAKE256) return _SSF_CMS_SHAKE256_BYTE_SIZE;
    if (alg == SSF_CMS_DIGEST_SHAKE128) return _SSF_CMS_SHAKE128_BYTE_SIZE;
    return SSF_SHA2_256_BYTE_SIZE;
}

/* --------------------------------------------------------------------------------------------- */
/* Digests data with alg into digestOut of at least _SSFCMSDigestLen(alg) bytes.                 */
/* --------------------------------------------------------------------------------------------- */
static void _SSFCMSDigest(SSFCMSDigestAlg_t alg, const uint8_t *data, uint32_t dataLen,
                          uint8_t *digestOut, uint32_t digestSize)
{
    SSF_REQUIRE((alg > SSF_CMS_DIGEST_MIN) && (alg < SSF_CMS_DIGEST_MAX));
    SSF_REQUIRE((data != NULL) || (dataLen == 0u));
    SSF_REQUIRE(digestOut != NULL);
    SSF_REQUIRE(digestSize >= _SSFCMSDigestLen(alg));

    if (alg == SSF_CMS_DIGEST_SHA384) SSFSHA384(data, dataLen, digestOut, digestSize);
    else if (alg == SSF_CMS_DIGEST_SHA512) SSFSHA512(data, dataLen, digestOut, digestSize);
#if SSF_SHA3_CONFIG_ENABLE == 1
    else if (alg == SSF_CMS_DIGEST_SHAKE256)
    {
        SSFSHAKE256(data, (size_t)dataLen, digestOut, (size_t)_SSF_CMS_SHAKE256_BYTE_SIZE);
    }
    else if (alg == SSF_CMS_DIGEST_SHAKE128)
    {
        SSFSHAKE128(data, (size_t)dataLen, digestOut, (size_t)_SSF_CMS_SHAKE128_BYTE_SIZE);
    }
#endif /* SSF_SHA3_CONFIG_ENABLE */
    else SSFSHA256(data, dataLen, digestOut, digestSize);
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if AlgorithmIdentifier parameters are absent or a DER NULL, else false.          */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFCMSParamsAbsentOrNull(const uint8_t *paramsOpt, uint32_t paramsLen)
{
    SSF_REQUIRE((paramsOpt != NULL) || (paramsLen == 0u));

    if (paramsLen == 0u) return true;
    return _SSFCMSSpanEquals(paramsOpt, paramsLen, _SSFCMSDerNull, sizeof(_SSFCMSDerNull));
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if digest params suit the OID: SHAKE absent (8702), SHA-2 absent/NULL (5754).  */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFCMSDigestParamsOk(const uint8_t *oid, uint32_t oidLen, const uint8_t *paramsOpt,
                                  uint32_t paramsLen)
{
    SSF_REQUIRE((oid != NULL) || (oidLen == 0u));
    SSF_REQUIRE((paramsOpt != NULL) || (paramsLen == 0u));

    /* Is it id-shake256 or id-shake128? */
    if (_SSFCMSSpanEquals(oid, oidLen, _SSFCMSOidSHAKE256, sizeof(_SSFCMSOidSHAKE256)) ||
        _SSFCMSSpanEquals(oid, oidLen, _SSFCMSOidSHAKE128, sizeof(_SSFCMSOidSHAKE128)))
    {
        /* Yes, parameters must be absent (RFC 8702 Sec. 2) */
        return (paramsLen == 0u);
    }
    /* No, is it SHA-256, SHA-384 or SHA-512? */
    if (_SSFCMSSpanEquals(oid, oidLen, _SSFCMSOidSHA256, sizeof(_SSFCMSOidSHA256)) ||
        _SSFCMSSpanEquals(oid, oidLen, _SSFCMSOidSHA384, sizeof(_SSFCMSOidSHA384)) ||
        _SSFCMSSpanEquals(oid, oidLen, _SSFCMSOidSHA512, sizeof(_SSFCMSOidSHA512)))
    {
        /* Yes, absent or DER NULL (RFC 5754 Sec. 2) */
        return _SSFCMSParamsAbsentOrNull(paramsOpt, paramsLen);
    }
    /* No, unknown: its parameters are its own, and a signer that uses it cannot verify */
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if two parameter encodings agree, treating absent and DER NULL as equal.         */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFCMSParamsEquivalent(const uint8_t *aOpt, uint32_t aLen, const uint8_t *bOpt,
                                    uint32_t bLen)
{
    SSF_REQUIRE((aOpt != NULL) || (aLen == 0u));
    SSF_REQUIRE((bOpt != NULL) || (bLen == 0u));

    /* Do both sides carry no parameters, in either spelling? */
    if ((_SSFCMSParamsAbsentOrNull(aOpt, aLen)) && (_SSFCMSParamsAbsentOrNull(bOpt, bLen)))
    {
        /* Yes, equivalent */
        return true;
    }

    /* No, they must be byte-identical */
    return _SSFCMSSpanEquals(aOpt, aLen, bOpt, bLen);
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if an AlgorithmIdentifier SEQUENCE { OID, params } is read at *posInOut.         */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFCMSParseAlgId(SSFASN1Cursor_t *posInOut, const uint8_t **oidRawOut,
                              uint32_t *oidRawLenOut, const uint8_t **paramsOut,
                              uint32_t *paramsLenOut)
{
    SSFASN1Cursor_t inner;

    SSF_REQUIRE(posInOut != NULL);
    SSF_REQUIRE(oidRawOut != NULL);
    SSF_REQUIRE(oidRawLenOut != NULL);
    SSF_REQUIRE(paramsOut != NULL);
    SSF_REQUIRE(paramsLenOut != NULL);

    if (!SSFASN1DecOpenConstructed(posInOut, SSF_ASN1_TAG_SEQUENCE, &inner, posInOut)) return false;
    if (!SSFASN1DecGetOIDRaw(&inner, oidRawOut, oidRawLenOut, &inner)) return false;

    /* Whatever follows the OID is the parameters, kept raw */
    *paramsOut = (inner.bufLen > 0u) ? inner.buf : NULL;
    *paramsLenOut = inner.bufLen;
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if the CMSAlgorithmProtection value at *posInOut is read into siOut, else false. */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFCMSParseAlgProtection(SSFASN1Cursor_t *posInOut, SSFCMSSignerInfo_t *siOut)
{
    SSFASN1Cursor_t inner;
    SSFASN1Cursor_t sigInner;
    uint16_t tag;
    const uint8_t *digestParams;
    uint32_t digestParamsLen;

    SSF_REQUIRE(posInOut != NULL);
    SSF_REQUIRE(siOut != NULL);

    /* CMSAlgorithmProtection ::= SEQUENCE { digestAlgorithm, signatureAlgorithm [1] IMPLICIT } */
    if (!SSFASN1DecOpenConstructed(posInOut, SSF_ASN1_TAG_SEQUENCE, &inner, posInOut)) return false;
    if (!_SSFCMSParseAlgId(&inner, &siOut->apDigestAlgOidRaw, &siOut->apDigestAlgOidRawLen,
                           &digestParams, &digestParamsLen)) return false;

    /* Are the digest params not allowed for the digest OID (RFC 6211)? */
    if (!_SSFCMSDigestParamsOk(siOut->apDigestAlgOidRaw, siOut->apDigestAlgOidRawLen, digestParams,
                               digestParamsLen))
    {
        /* Yes, the protected digestAlgorithm cannot match the SignerInfo's */
        return false;
    }

    /* Is signatureAlgorithm absent (RFC 6211 Sec. 2 requires it for a SignerInfo)? */
    if ((!SSFASN1DecPeekTag(&inner, &tag)) || (tag != _TAG_CTX1_CONSTRUCTED))
    {
        /* Yes */
        return false;
    }
    if (!SSFASN1DecOpenConstructed(&inner, _TAG_CTX1_CONSTRUCTED, &sigInner, &inner)) return false;
    if (!SSFASN1DecGetOIDRaw(&sigInner, &siOut->apSigAlgOidRaw, &siOut->apSigAlgOidRawLen,
                             &sigInner))
    {
        return false;
    }
    /* Is anything after signatureAlgorithm, such as macAlgorithm [2] (exactly one is allowed)? */
    if (!SSFASN1DecIsEmpty(&inner))
    {
        /* Yes */
        return false;
    }
    /* No */
    siOut->apSigAlgParams = (sigInner.bufLen > 0u) ? sigInner.buf : NULL;
    siOut->apSigAlgParamsLen = sigInner.bufLen;
    siOut->hasAlgProtection = true;
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if the values of one attribute of type typeOid are read from *valsInOut.         */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFCMSParseAttr(const uint8_t *typeOid, uint32_t typeOidLen,
                             SSFASN1Cursor_t *valsInOut, SSFCMSSignerInfo_t *siInOut)
{
    SSF_REQUIRE(typeOid != NULL);
    SSF_REQUIRE(valsInOut != NULL);
    SSF_REQUIRE(siInOut != NULL);

    /* Is it content-type (RFC 5652 Sec. 11.1)? */
    if (_SSFCMSSpanEquals(typeOid, typeOidLen, _SSFCMSOidAttrContentType,
                          sizeof(_SSFCMSOidAttrContentType)))
    {
        /* Yes, exactly one OID, at most one instance */
        if (siInOut->contentTypeOidRaw != NULL) return false;
        return SSFASN1DecGetOIDRaw(valsInOut, &siInOut->contentTypeOidRaw,
                                   &siInOut->contentTypeOidRawLen, valsInOut);
    }
    /* No, is it message-digest (Sec. 11.2)? */
    if (_SSFCMSSpanEquals(typeOid, typeOidLen, _SSFCMSOidAttrMessageDigest,
                          sizeof(_SSFCMSOidAttrMessageDigest)))
    {
        /* Yes, exactly one OCTET STRING, at most one instance */
        if (siInOut->messageDigest != NULL) return false;
        return SSFASN1DecGetOctetString(valsInOut, &siInOut->messageDigest,
                                        &siInOut->messageDigestLen, valsInOut);
    }
    /* No, is it signing-time (Sec. 11.3)? */
    if (_SSFCMSSpanEquals(typeOid, typeOidLen, _SSFCMSOidAttrSigningTime,
                          sizeof(_SSFCMSOidAttrSigningTime)))
    {
        /* Yes, exactly one Time, at most one instance */
        if (siInOut->hasSigningTime) return false;
        if (!SSFASN1DecGetTime(valsInOut, &siInOut->signingTime, valsInOut)) return false;
        /* Set only once the value is known to be alone, as a failed parse leaves it */
        if (!SSFASN1DecIsEmpty(valsInOut)) return false;
        siInOut->hasSigningTime = true;
        return true;
    }
    /* No, is it CMSAlgorithmProtection (RFC 6211)? */
    if (_SSFCMSSpanEquals(typeOid, typeOidLen, _SSFCMSOidAttrAlgProtection,
                          sizeof(_SSFCMSOidAttrAlgProtection)))
    {
        /* Yes, exactly one value, at most one instance */
        if (siInOut->hasAlgProtection) return false;
        return _SSFCMSParseAlgProtection(valsInOut, siInOut);
    }
    /* No, not interpreted (e.g. S/MIME capabilities), but each value must be one TLV */
    while (!SSFASN1DecIsEmpty(valsInOut))
    {
        if (!SSFASN1DecSkip(valsInOut, valsInOut)) return false;
    }
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if TLV a may precede TLV b in a DER SET OF (X.690 11.6), else false.             */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFCMSSetOfOrdered(const uint8_t *a, uint32_t aLen, const uint8_t *b, uint32_t bLen)
{
    SSF_REQUIRE(a != NULL);
    SSF_REQUIRE(b != NULL);

    /* Two TLVs of different length differ within the shorter one, at the latest in its length */
    return (memcmp(a, b, (aLen < bLen) ? aLen : bLen) <= 0);
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if the signed attributes in attrs are read into siInOut, else false.             */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFCMSParseSignedAttrs(const SSFASN1Cursor_t *attrs, SSFCMSSignerInfo_t *siInOut)
{
    SSFASN1Cursor_t pos;
    SSFASN1Cursor_t attr;
    SSFASN1Cursor_t vals;
    const uint8_t *prev = NULL;
    const uint8_t *start;
    const uint8_t *typeOid;
    uint32_t prevLen = 0;
    uint32_t len;
    uint32_t typeOidLen;

    SSF_REQUIRE(attrs != NULL);
    SSF_REQUIRE(siInOut != NULL);

    pos = *attrs;
    while (!SSFASN1DecIsEmpty(&pos))
    {
        /* Attribute ::= SEQUENCE { attrType OID, attrValues SET OF ANY } */
        start = pos.buf;
        if (!SSFASN1DecOpenConstructed(&pos, SSF_ASN1_TAG_SEQUENCE, &attr, &pos)) return false;
        len = (uint32_t)(pos.buf - start);
        /* Is it out of DER order (Sec. 5.3)? */
        if ((prev != NULL) && (!_SSFCMSSetOfOrdered(prev, prevLen, start, len))) return false;
        prev = start;
        prevLen = len;
        if (!SSFASN1DecGetOIDRaw(&attr, &typeOid, &typeOidLen, &attr)) return false;
        if (!SSFASN1DecOpenConstructed(&attr, SSF_ASN1_TAG_SET, &vals, &attr)) return false;
        /* Does anything follow the value SET? */
        if (!SSFASN1DecIsEmpty(&attr)) return false;
        /* Are the values unreadable, or more than the attribute allows? */
        if ((!_SSFCMSParseAttr(typeOid, typeOidLen, &vals, siInOut)) ||
            (!SSFASN1DecIsEmpty(&vals))) return false;
    }

    /* Is either mandatory attribute missing (Sec. 5.3)? */
    if ((siInOut->contentTypeOidRaw == NULL) || (siInOut->messageDigest == NULL))
    {
        /* Yes */
        return false;
    }
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if the version and SignerIdentifier at *innerInOut are read into siOut.          */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFCMSParseSid(SSFASN1Cursor_t *innerInOut, SSFCMSSignerInfo_t *siOut)
{
    SSFASN1Cursor_t ias;
    SSFASN1Cursor_t nameInner;
    const uint8_t *start;
    uint64_t version;
    uint16_t tag;

    SSF_REQUIRE(innerInOut != NULL);
    SSF_REQUIRE(siOut != NULL);

    if (!SSFASN1DecGetIntU64(innerInOut, &version, innerInOut)) return false;
    /* 1 (issuerAndSerialNumber) or 3 (subjectKeyIdentifier, Sec. 5.3), checked by the caller */
    SSF_REQUIRE((version == 1u) || (version == 3u));
    siOut->version = (uint8_t)version;

    if (!SSFASN1DecPeekTag(innerInOut, &tag)) return false;
    /* Is the SignerIdentifier CHOICE an issuerAndSerialNumber SEQUENCE? */
    if (tag == SSF_ASN1_TAG_SEQUENCE)
    {
        /* Yes, only valid with version 1 */
        if (version != 1u) return false;
        if (!SSFASN1DecOpenConstructed(innerInOut, SSF_ASN1_TAG_SEQUENCE, &ias, innerInOut))
        {
            return false;
        }
        start = ias.buf;
        if (!SSFASN1DecOpenConstructed(&ias, SSF_ASN1_TAG_SEQUENCE, &nameInner, &ias))
        {
            return false;
        }
        siOut->sidIssuerRaw = start;
        siOut->sidIssuerRawLen = (uint32_t)(ias.buf - start);
        if (!SSFASN1DecGetInt(&ias, &siOut->sidSerial, &siOut->sidSerialLen, &ias)) return false;
        return SSFASN1DecIsEmpty(&ias);
    }
    /* No, is it a [0] subjectKeyIdentifier? */
    if (tag == _TAG_CTX0_PRIMITIVE)
    {
        /* Yes, only valid with version 3 */
        if (version != 3u) return false;
        if (!SSFASN1DecGetTLV(innerInOut, &tag, &siOut->sidSkid, &siOut->sidSkidLen, innerInOut))
        {
            return false;
        }
        return (siOut->sidSkidLen != 0u);
    }
    /* No, not a SignerIdentifier */
    return false;
}

/* --------------------------------------------------------------------------------------------- */
/* Sets the digest OID si is checked against: its own, or none for ML/SLH-DSA without attrs.     */
/* --------------------------------------------------------------------------------------------- */
static void _SSFCMSSigDigestOid(const SSFCMSSignerInfo_t *si, const uint8_t **oidOut,
                                uint32_t *oidLenOut)
{
#if SSF_MLDSA_ENABLE
    SSFMLDSAParam_t mldsaSet;
    uint32_t mldsaSigSize;
#endif /* SSF_MLDSA_ENABLE */
#if SSF_SLHDSA_ENABLE
    SSFSLHDSAParam_t slhdsaSet;
#endif /* SSF_SLHDSA_ENABLE */

    SSF_REQUIRE(si != NULL);
    SSF_REQUIRE(oidOut != NULL);
    SSF_REQUIRE(oidLenOut != NULL);

    *oidOut = si->digestAlgOidRaw;
    *oidLenOut = si->digestAlgOidRawLen;

    /* Are signed attributes present (the digest is of the content, the signature over them)? */
    if (si->signedAttrs != NULL) return;
#if SSF_MLDSA_ENABLE
    /* No, is it an ML-DSA signature, which has no digest of its own to agree with? */
    if (_SSFCMSMLDSASet(si->sigAlgOidRaw, si->sigAlgOidRawLen, &mldsaSet, &mldsaSigSize))
    {
        /* Yes, the digest algorithm means nothing here and is ignored (RFC 9882 3.3) */
        *oidOut = NULL;
        *oidLenOut = 0u;
    }
#endif /* SSF_MLDSA_ENABLE */
#if SSF_SLHDSA_ENABLE
    /* Is it an SLH-DSA signature, whose digest algorithm has no significance here? */
    if (_SSFCMSSLHDSASet(si->sigAlgOidRaw, si->sigAlgOidRawLen, &slhdsaSet))
    {
        /* Yes, it is not compared with the set (RFC 9814 4) */
        *oidOut = NULL;
        *oidLenOut = 0u;
    }
#endif /* SSF_SLHDSA_ENABLE */
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if one SignerInfo is read from *posInOut into siOut, else false.                 */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFCMSParseSignerInfo(SSFASN1Cursor_t *posInOut, SSFCMSSignerInfo_t *siOut)
{
    SSFASN1Cursor_t inner;
    SSFASN1Cursor_t attrs;
    const uint8_t *start;
    const uint8_t *digestParams;
    uint32_t digestParamsLen;
    const uint8_t *digestOid;
    uint32_t digestOidLen;
    uint16_t tag;

    SSF_REQUIRE(posInOut != NULL);
    SSF_REQUIRE(siOut != NULL);

    memset(siOut, 0, sizeof(*siOut));
    if (!SSFASN1DecOpenConstructed(posInOut, SSF_ASN1_TAG_SEQUENCE, &inner, posInOut)) return false;
    if (!_SSFCMSParseSid(&inner, siOut)) return false;

    /* digestAlgorithm, its parameters checked once the signature algorithm is known */
    if (!_SSFCMSParseAlgId(&inner, &siOut->digestAlgOidRaw, &siOut->digestAlgOidRawLen,
                           &digestParams, &digestParamsLen)) return false;

    /* Is signedAttrs [0] IMPLICIT SET OF Attribute present? */
    if ((SSFASN1DecPeekTag(&inner, &tag)) && (tag == _TAG_CTX0_CONSTRUCTED))
    {
        /* Yes, keep the whole TLV so the verifier can re-tag it as a SET */
        start = inner.buf;
        if (!SSFASN1DecOpenConstructed(&inner, _TAG_CTX0_CONSTRUCTED, &attrs, &inner)) return false;
        siOut->signedAttrs = start;
        siOut->signedAttrsLen = (uint32_t)(inner.buf - start);
        if (!_SSFCMSParseSignedAttrs(&attrs, siOut)) return false;
    }

    /* signatureAlgorithm and signature */
    if (!_SSFCMSParseAlgId(&inner, &siOut->sigAlgOidRaw, &siOut->sigAlgOidRawLen,
                           &siOut->sigAlgParams, &siOut->sigAlgParamsLen)) return false;
    /* Unless the digest is ignored: parameters absent or NULL (RFC 5754 2; absent for SHAKE) */
    _SSFCMSSigDigestOid(siOut, &digestOid, &digestOidLen);
    if ((digestOid != NULL) &&
        (!_SSFCMSDigestParamsOk(digestOid, digestOidLen, digestParams, digestParamsLen)))
    {
        return false;
    }
    if (!SSFASN1DecGetOctetString(&inner, &siOut->signature, &siOut->signatureLen, &inner))
    {
        return false;
    }
    if (siOut->signatureLen == 0u) return false;

    /* Is unsignedAttrs [1] IMPLICIT present? */
    if ((SSFASN1DecPeekTag(&inner, &tag)) && (tag == _TAG_CTX1_CONSTRUCTED))
    {
        /* Yes, the signature does not cover it, so it is skipped unread */
        if (!SSFASN1DecSkip(&inner, &inner)) return false;
    }
    return SSFASN1DecIsEmpty(&inner);
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if the CertificateSet at certs is read into sdInOut; may raise *needVerInOut.    */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFCMSParseCertificates(const SSFASN1Cursor_t *certs, SSFCMSSignedData_t *sdInOut,
                                     uint64_t *needVerInOut)
{
    SSFASN1Cursor_t pos;
    const uint8_t *start;
    const uint8_t *val;
    uint32_t valLen;
    uint16_t tag;

    SSF_REQUIRE(certs != NULL);
    SSF_REQUIRE(sdInOut != NULL);
    SSF_REQUIRE(needVerInOut != NULL);

    pos = *certs;
    while (!SSFASN1DecIsEmpty(&pos))
    {
        if (!SSFASN1DecPeekTag(&pos, &tag)) return false;

        /* Is this CertificateChoices entry other than an X.509 certificate SEQUENCE? */
        if (tag != SSF_ASN1_TAG_SEQUENCE)
        {
            /* Yes, skip it; a v1AttrCert [1] needs SignedData version 3, a v2AttrCert [2] 4 and */
            /* any other [3] 5 (RFC 5652 5.1)                                                    */
            if ((tag >= _TAG_CTX1_CONSTRUCTED) && (tag <= _TAG_CTX3_CONSTRUCTED) &&
                (((uint64_t)tag - _TAG_CTX1_CONSTRUCTED + 3u) > *needVerInOut))
            { *needVerInOut = (uint64_t)tag - _TAG_CTX1_CONSTRUCTED + 3u; }
            if (!SSFASN1DecSkip(&pos, &pos)) return false;
            continue;
        }

        /* Is there no room to retain it (an unretained certificate would be invisible)? */
        if (sdInOut->certsLen >= SSF_CMS_CONFIG_MAX_CERTS)
        {
            /* Yes */
            return false;
        }
        start = pos.buf;
        if (!SSFASN1DecGetTLV(&pos, &tag, &val, &valLen, &pos)) return false;
        sdInOut->certs[sdInOut->certsLen].der = start;
        sdInOut->certs[sdInOut->certsLen].derLen = (uint32_t)(pos.buf - start);
        sdInOut->certsLen++;
    }
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if der is a ContentInfo carrying SignedData, whose body is set in *sdOut.        */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFCMSParseOuter(const uint8_t *der, uint32_t derLen, SSFASN1Cursor_t *sdOut)
{
    SSFASN1Cursor_t cursor;
    SSFASN1Cursor_t ci;
    SSFASN1Cursor_t wrap;
    const uint8_t *oid;
    uint32_t oidLen;

    SSF_REQUIRE(der != NULL);
    SSF_REQUIRE(sdOut != NULL);

    /* Is the DER over the configured bound? */
    if (derLen > SSF_CMS_CONFIG_MAX_DER_LEN)
    {
        /* Yes */
        return false;
    }
    cursor.buf = der;
    cursor.bufLen = derLen;

    /* ContentInfo ::= SEQUENCE { contentType id-signedData, content [0] EXPLICIT SignedData } */
    if (!SSFASN1DecOpenConstructed(&cursor, SSF_ASN1_TAG_SEQUENCE, &ci, &cursor)) return false;
    if (!SSFASN1DecIsEmpty(&cursor)) return false;
    if (!SSFASN1DecGetOIDRaw(&ci, &oid, &oidLen, &ci)) return false;
    if (!_SSFCMSSpanEquals(oid, oidLen, _SSFCMSOidSignedData, sizeof(_SSFCMSOidSignedData)))
    {
        return false;
    }
    if (!SSFASN1DecOpenConstructed(&ci, _TAG_CTX0_CONSTRUCTED, &wrap, &ci)) return false;
    if (!SSFASN1DecIsEmpty(&ci)) return false;
    if (!SSFASN1DecOpenConstructed(&wrap, SSF_ASN1_TAG_SEQUENCE, sdOut, &wrap)) return false;
    return SSFASN1DecIsEmpty(&wrap);
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if the digestAlgorithms SET at *sdInOut is read into sdOut, else false.          */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFCMSParseDigestAlgs(SSFASN1Cursor_t *sdInOut, SSFCMSSignedData_t *sdOut)
{
    SSFASN1Cursor_t set;
    const uint8_t *params;
    uint32_t paramsLen;

    SSF_REQUIRE(sdInOut != NULL);
    SSF_REQUIRE(sdOut != NULL);

    /* digestAlgorithms SET OF AlgorithmIdentifier */
    if (!SSFASN1DecOpenConstructed(sdInOut, SSF_ASN1_TAG_SET, &set, sdInOut)) return false;
    while (!SSFASN1DecIsEmpty(&set))
    {
        if (sdOut->digestAlgsLen >= SSF_CMS_CONFIG_MAX_DIGEST_ALGS) return false;
        if (!_SSFCMSParseAlgId(&set, &sdOut->digestAlgOidRaw[sdOut->digestAlgsLen],
                               &sdOut->digestAlgOidRawLen[sdOut->digestAlgsLen], &params,
                               &paramsLen)) return false;
        if (!_SSFCMSDigestParamsOk(sdOut->digestAlgOidRaw[sdOut->digestAlgsLen],
                                   sdOut->digestAlgOidRawLen[sdOut->digestAlgsLen], params,
                                   paramsLen)) return false;
        sdOut->digestAlgsLen++;
    }
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if the EncapsulatedContentInfo at *sdInOut is read into sdOut, else false.       */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFCMSParseEncap(SSFASN1Cursor_t *sdInOut, SSFCMSSignedData_t *sdOut)
{
    SSFASN1Cursor_t eci;
    SSFASN1Cursor_t econt;

    SSF_REQUIRE(sdInOut != NULL);
    SSF_REQUIRE(sdOut != NULL);

    /* EncapsulatedContentInfo ::= SEQUENCE { eContentType, eContent [0] EXPLICIT OPTIONAL } */
    if (!SSFASN1DecOpenConstructed(sdInOut, SSF_ASN1_TAG_SEQUENCE, &eci, sdInOut)) return false;
    if (!SSFASN1DecGetOIDRaw(&eci, &sdOut->eContentTypeOidRaw, &sdOut->eContentTypeOidRawLen,
                             &eci)) return false;

    /* Is eContent absent (detached content)? */
    if (SSFASN1DecIsEmpty(&eci))
    {
        /* Yes */
        return true;
    }
    /* No, attached content */
    if (!SSFASN1DecOpenConstructed(&eci, _TAG_CTX0_CONSTRUCTED, &econt, &eci)) return false;
    if (!SSFASN1DecGetOctetString(&econt, &sdOut->eContent, &sdOut->eContentLen, &econt))
    {
        return false;
    }
    if (!SSFASN1DecIsEmpty(&econt)) return false;
    if (!SSFASN1DecIsEmpty(&eci)) return false;
    sdOut->hasEContent = true;
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if the signerInfos SET at *sdInOut is read into sdOut; may raise *needVerInOut.  */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFCMSParseSigners(SSFASN1Cursor_t *sdInOut, SSFCMSSignedData_t *sdOut,
                                uint64_t *needVerInOut)
{
    SSFASN1Cursor_t set;

    SSF_REQUIRE(sdInOut != NULL);
    SSF_REQUIRE(sdOut != NULL);
    SSF_REQUIRE(needVerInOut != NULL);

    /* signerInfos SET OF SignerInfo */
    if (!SSFASN1DecOpenConstructed(sdInOut, SSF_ASN1_TAG_SET, &set, sdInOut)) return false;
    while (!SSFASN1DecIsEmpty(&set))
    {
        SSFASN1Cursor_t peek;
        SSFASN1Cursor_t next;
        uint64_t version;

        /* Every SignerInfo is a SEQUENCE that starts with its version */
        if ((!SSFASN1DecOpenConstructed(&set, SSF_ASN1_TAG_SEQUENCE, &peek, &next)) ||
            (!SSFASN1DecGetIntU64(&peek, &version, &peek))) return false;
        /* Is it a version this parser does not know (Sec. 5.1)? */
        if ((version != 1u) && (version != 3u))
        {
            /* Yes, its syntax is unknown too, so it is counted and skipped */
            sdOut->signersSkipped++;
            set = next;
            continue;
        }
        if (sdOut->signersLen >= SSF_CMS_CONFIG_MAX_SIGNERS) return false;
        if (!_SSFCMSParseSignerInfo(&set, &sdOut->signers[sdOut->signersLen])) return false;
        /* The SignedData version is at least each SignerInfo's */
        if (version > *needVerInOut) *needVerInOut = version;
        sdOut->signersLen++;
    }
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if der holds a ContentInfo carrying SignedData parsed into *sdOut, else false.   */
/* --------------------------------------------------------------------------------------------- */
bool SSFCMSParse(const uint8_t *der, uint32_t derLen, SSFCMSSignedData_t *sdOut)
{
    SSFASN1Cursor_t sd;
    SSFASN1Cursor_t set;
    uint64_t version;
    uint64_t needVer = 1u;
    uint16_t tag;

    SSF_REQUIRE(der != NULL);
    SSF_REQUIRE(sdOut != NULL);

    memset(sdOut, 0, sizeof(*sdOut));

    if (!_SSFCMSParseOuter(der, derLen, &sd)) return false;
    if (!SSFASN1DecGetIntU64(&sd, &version, &sd)) return false;

    /* Is the version past 5 (Sec. 5.1)? Which one the content needs is checked last */
    if (version > 5u)
    {
        /* Yes */
        return false;
    }
    sdOut->version = (uint8_t)version;

    if (!_SSFCMSParseDigestAlgs(&sd, sdOut)) return false;
    if (!_SSFCMSParseEncap(&sd, sdOut)) return false;

    /* Is certificates [0] IMPLICIT CertificateSet present? */
    if ((SSFASN1DecPeekTag(&sd, &tag)) && (tag == _TAG_CTX0_CONSTRUCTED))
    {
        /* Yes */
        if (!SSFASN1DecOpenConstructed(&sd, _TAG_CTX0_CONSTRUCTED, &set, &sd)) return false;
        if (!_SSFCMSParseCertificates(&set, sdOut, &needVer)) return false;
    }

    /* Is crls [1] IMPLICIT RevocationInfoChoices present? */
    if ((SSFASN1DecPeekTag(&sd, &tag)) && (tag == _TAG_CTX1_CONSTRUCTED))
    {
        /* Yes, revocation is not implemented, so each entry is skipped */
        if (!SSFASN1DecOpenConstructed(&sd, _TAG_CTX1_CONSTRUCTED, &set, &sd)) return false;
        while (!SSFASN1DecIsEmpty(&set))
        {
            /* An other [1] entry needs version 5 */
            if ((SSFASN1DecPeekTag(&set, &tag)) && (tag == _TAG_CTX1_CONSTRUCTED)) needVer = 5u;
            if (!SSFASN1DecSkip(&set, &set)) return false;
        }
    }

    if (!_SSFCMSParseSigners(&sd, sdOut, &needVer)) return false;
    if (!SSFASN1DecIsEmpty(&sd)) return false;

    /* An eContentType other than id-data needs version 3 */
    if ((needVer < 3u) &&
        (!_SSFCMSSpanEquals(sdOut->eContentTypeOidRaw, sdOut->eContentTypeOidRawLen,
                            _SSFCMSOidData, sizeof(_SSFCMSOidData)))) needVer = 3u;
    /* Is the version other than the one RFC 5652 5.1 gives this content (3 if a skipped signer */
    /* may ask for it)?                                                                         */
    if ((version != needVer) &&
        ((sdOut->signersSkipped == 0u) || (version != 3u) || (needVer > 3u)))
    {
        /* Yes */
        return false;
    }
    /* No */
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if signer signerIndex uses a supported digest algorithm, set in *algOut.         */
/* --------------------------------------------------------------------------------------------- */
bool SSFCMSGetDigestAlg(const SSFCMSSignedData_t *sd, uint8_t signerIndex,
                        SSFCMSDigestAlg_t *algOut)
{
    SSF_REQUIRE(sd != NULL);
    SSF_REQUIRE(algOut != NULL);

    /* Is it a certs-only blob (no signers), with no digest to name? */
    if (sd->signersLen == 0u) return false;
    SSF_REQUIRE(signerIndex < sd->signersLen);

    return _SSFCMSDigestAlgFromOID(sd->signers[signerIndex].digestAlgOidRaw,
                                   sd->signers[signerIndex].digestAlgOidRawLen, algOut);
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if cert is the one si identifies by issuer and serial or by SKID, else false.    */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFCMSCertMatchesSigner(const SSFX509Cert_t *cert, const SSFCMSSignerInfo_t *si)
{
    SSF_REQUIRE(cert != NULL);
    SSF_REQUIRE(si != NULL);

    /* Is the signer identified by issuer and serial? */
    if (si->version == 1u)
    {
        /* Yes, both must match */
        return (_SSFCMSSpanEquals(cert->issuer.raw, cert->issuer.rawLen, si->sidIssuerRaw,
                                  si->sidIssuerRawLen)) &&
               (_SSFCMSSpanEquals(cert->serial, cert->serialLen, si->sidSerial, si->sidSerialLen));
    }

    /* No, by subject key identifier */
    return _SSFCMSSpanEquals(cert->skid, cert->skidLen, si->sidSkid, si->sidSkidLen);
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if si's certificate is at or after *posInOut over sd's certs, then the anchors.  */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFCMSFindSignerCert(const SSFCMSSignedData_t *sd, const SSFCMSSignerInfo_t *si,
                                  const uint8_t **trustDer, const uint32_t *trustDerLen,
                                  uint8_t trustCount, uint16_t *posInOut, SSFX509Cert_t *certOut,
                                  const uint8_t **derOut, uint32_t *derLenOut)
{
    uint16_t pos;
    const uint8_t *der;
    uint32_t derLen;

    SSF_REQUIRE(sd != NULL);
    SSF_REQUIRE(si != NULL);
    SSF_REQUIRE(trustDer != NULL);
    SSF_REQUIRE(trustDerLen != NULL);
    SSF_REQUIRE(posInOut != NULL);
    SSF_REQUIRE(certOut != NULL);
    SSF_REQUIRE(derOut != NULL);
    SSF_REQUIRE(derLenOut != NULL);

    for (pos = *posInOut; pos < ((uint16_t)sd->certsLen + (uint16_t)trustCount); pos++)
    {
        /* Is it an embedded certificate? */
        if (pos < (uint16_t)sd->certsLen)
        {
            /* Yes */
            der = sd->certs[pos].der;
            derLen = sd->certs[pos].derLen;
        }
        else
        {
            /* No, a trust anchor */
            der = trustDer[pos - (uint16_t)sd->certsLen];
            derLen = trustDerLen[pos - (uint16_t)sd->certsLen];
            SSF_REQUIRE(der != NULL);
        }
        if (!SSFX509Parse(der, derLen, certOut)) continue;

        /* Is this certificate the signer's? */
        if (_SSFCMSCertMatchesSigner(certOut, si))
        {
            /* Yes, leave *posInOut at it; a search resumes from *posInOut + 1 */
            *posInOut = pos;
            *derOut = der;
            *derLenOut = derLen;
            return true;
        }
    }
    return false;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if the signer certificate is found, with its DER in derOut / derLenOut.          */
/* --------------------------------------------------------------------------------------------- */
SSF_NOINLINE
static bool _SSFCMSFindSignerDer(const SSFCMSSignedData_t *sd, const SSFCMSSignerInfo_t *si,
                                 const uint8_t **trustDer, const uint32_t *trustDerLen,
                                 uint8_t trustCount, uint16_t *posInOut, const uint8_t **derOut,
                                 uint32_t *derLenOut)
{
    SSFX509Cert_t cert;

    SSF_REQUIRE(sd != NULL);
    SSF_REQUIRE(si != NULL);
    SSF_REQUIRE(trustDer != NULL);
    SSF_REQUIRE(trustDerLen != NULL);
    SSF_REQUIRE(posInOut != NULL);
    SSF_REQUIRE(derOut != NULL);
    SSF_REQUIRE(derLenOut != NULL);

    /* Parsed certificate lives only in this frame, not across chain verification */
    return _SSFCMSFindSignerCert(sd, si, trustDer, trustDerLen, trustCount, posInOut, &cert,
                                 derOut, derLenOut);
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if signer idx's algorithms and signature length pass signerDer's key checks.     */
/* --------------------------------------------------------------------------------------------- */
SSF_NOINLINE
static bool _SSFCMSSignerSigAlgOk(const SSFCMSSignedData_t *sd, uint8_t idx,
                                  const uint8_t *signerDer, uint32_t signerDerLen)
{
    const SSFCMSSignerInfo_t *si;
    SSFX509Cert_t signerCert;
    const uint8_t *digestOid;
    uint32_t digestOidLen;

    SSF_REQUIRE(sd != NULL);
    SSF_REQUIRE(idx < sd->signersLen);
    SSF_REQUIRE(signerDer != NULL);

    si = &sd->signers[idx];
    _SSFCMSSigDigestOid(si, &digestOid, &digestOidLen);

    /* Does the certificate fail to parse again, or the signature fail a check but the math? */
    if ((!SSFX509Parse(signerDer, signerDerLen, &signerCert)) ||
        (!SSFX509CheckSignature(&signerCert, si->sigAlgOidRaw, si->sigAlgOidRawLen,
                                si->sigAlgParams, si->sigAlgParamsLen, digestOid, digestOidLen,
                                si->signatureLen)))
    {
        /* Yes */
        SSF_TLS_TRACE_CERT_ERROR(_SSF_CMS_TRACE_CTX,
                                 "CMS: signer[%u] algorithms cannot verify with its key", idx);
        return false;
    }
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if signer idx's signature verifies with the key of signerDer, else false.        */
/* --------------------------------------------------------------------------------------------- */
SSF_NOINLINE
static bool _SSFCMSVerifySignerSig(const SSFCMSSignedData_t *sd, uint8_t idx,
                                   const uint8_t *signerDer, uint32_t signerDerLen,
                                   SSFCMSVerifyResult_t *resultOut)
{
    const SSFCMSSignerInfo_t *si;
    SSFX509Cert_t signerCert;
    uint8_t attrs[SSF_CMS_CONFIG_MAX_SIGNED_ATTRS_LEN];
    const uint8_t *covered;
    uint32_t coveredLen;
    const uint8_t *digestOid;
    uint32_t digestOidLen;

    SSF_REQUIRE(sd != NULL);
    SSF_REQUIRE(idx < sd->signersLen);
    SSF_REQUIRE(signerDer != NULL);
    SSF_REQUIRE(resultOut != NULL);

    si = &sd->signers[idx];
    _SSFCMSSigDigestOid(si, &digestOid, &digestOidLen);

    /* Does the chain-verified signer certificate fail to parse again? */
    if (!SSFX509Parse(signerDer, signerDerLen, &signerCert))
    {
        /* Yes, fail closed */
        SSF_TLS_TRACE_CERT_ERROR(_SSF_CMS_TRACE_CTX, "CMS: signer[%u] certificate re-parse failed",
                                 idx);
        return false;
    }

    /* Are signed attributes present? */
    if (si->signedAttrs != NULL)
    {
        /* Yes, the signature covers them re-tagged as a SET (length checked by the caller) */
        SSF_ASSERT(si->signedAttrsLen <= sizeof(attrs));
        memcpy(attrs, si->signedAttrs, si->signedAttrsLen);
        attrs[0] = (uint8_t)SSF_ASN1_TAG_SET;
        covered = attrs;
        coveredLen = si->signedAttrsLen;
    }
    else
    {
        /* No, the signature covers the attached content itself (checked by the caller) */
        covered = sd->eContent;
        coveredLen = sd->eContentLen;
    }

    /* Does the signature fail with the signer's key under the declared algorithms? */
    if (!SSFX509VerifySignature(&signerCert, si->sigAlgOidRaw, si->sigAlgOidRawLen,
                                si->sigAlgParams, si->sigAlgParamsLen, digestOid, digestOidLen,
                                covered, coveredLen, si->signature, si->signatureLen))
    {
        /* Yes */
        SSF_TLS_TRACE_CERT_ERROR(_SSF_CMS_TRACE_CTX, "CMS: signer[%u] signature FAILED", idx);
        return false;
    }

    resultOut->signerIndex = idx;
    resultOut->signerSubject = signerCert.subject;
    resultOut->hasSigningTime = si->hasSigningTime;
    resultOut->hasSignedAttrs = (si->signedAttrs != NULL);
    resultOut->signingTime = si->signingTime;
    SSF_TLS_TRACE_CERT_DEBUG(_SSF_CMS_TRACE_CTX, "CMS: signer[%u] verified", idx);
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if signer idx's digest algorithm is supported and listed, or is ignored.         */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFCMSSignerDigestAlg(const SSFCMSSignedData_t *sd, uint8_t idx,
                                   SSFCMSDigestAlg_t *algOut)
{
    const SSFCMSSignerInfo_t *si;
    const uint8_t *digestOid;
    uint32_t digestOidLen;
    uint8_t i;
    bool listed = false;

    SSF_REQUIRE(sd != NULL);
    SSF_REQUIRE(idx < sd->signersLen);
    SSF_REQUIRE(algOut != NULL);

    si = &sd->signers[idx];

    /* Does the digest algorithm mean nothing here (ML-DSA or SLH-DSA without attributes)? */
    _SSFCMSSigDigestOid(si, &digestOid, &digestOidLen);
    if (digestOid == NULL)
    {
        /* Yes, it is ignored; *algOut names a digest that nothing is checked against */
        *algOut = SSF_CMS_DIGEST_SHA256;
        return true;
    }

    /* Is the signer's digest algorithm unsupported? */
    if (!_SSFCMSDigestAlgFromOID(si->digestAlgOidRaw, si->digestAlgOidRawLen, algOut))
    {
        /* Yes */
        SSF_TLS_TRACE_CERT_ERROR(_SSF_CMS_TRACE_CTX, "CMS: signer[%u] digest algorithm unsupported",
                                 idx);
        return false;
    }
    for (i = 0; i < sd->digestAlgsLen; i++)
    {
        /* Is this entry the signer's digest algorithm? */
        if (_SSFCMSSpanEquals(sd->digestAlgOidRaw[i], sd->digestAlgOidRawLen[i],
                              si->digestAlgOidRaw, si->digestAlgOidRawLen)) listed = true;
    }

    /* Is it missing from SignedData.digestAlgorithms? */
    if (!listed)
    {
        /* Yes */
        SSF_TLS_TRACE_CERT_ERROR(_SSF_CMS_TRACE_CTX,
                                 "CMS: signer[%u] digest algorithm not in digestAlgorithms", idx);
        return false;
    }
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true unless a CMSAlgorithmProtection attribute names other algorithms (RFC 6211).     */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFCMSAlgProtectionOk(const SSFCMSSignedData_t *sd, uint8_t idx)
{
    const SSFCMSSignerInfo_t *si;

    SSF_REQUIRE(sd != NULL);
    SSF_REQUIRE(idx < sd->signersLen);

    si = &sd->signers[idx];

    /* Does a CMSAlgorithmProtection attribute name other algorithms than in use? */
    if ((si->hasAlgProtection) &&
        ((!_SSFCMSSpanEquals(si->apDigestAlgOidRaw, si->apDigestAlgOidRawLen, si->digestAlgOidRaw,
                             si->digestAlgOidRawLen)) ||
         (!_SSFCMSSpanEquals(si->apSigAlgOidRaw, si->apSigAlgOidRawLen, si->sigAlgOidRaw,
                             si->sigAlgOidRawLen)) ||
         (!_SSFCMSParamsEquivalent(si->apSigAlgParams, si->apSigAlgParamsLen, si->sigAlgParams,
                                   si->sigAlgParamsLen))))
    {
        /* Yes, an algorithm was substituted after signing */
        SSF_TLS_TRACE_CERT_ERROR(_SSF_CMS_TRACE_CTX,
                                 "CMS: signer[%u] CMSAlgorithmProtection disagrees with SignerInfo",
                                 idx);
        return false;
    }
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if signer idx's content-type attribute is eContentType and the attributes fit.   */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFCMSSignedAttrsOk(const SSFCMSSignedData_t *sd, uint8_t idx)
{
    const SSFCMSSignerInfo_t *si;

    SSF_REQUIRE(sd != NULL);
    SSF_REQUIRE(idx < sd->signersLen);
    SSF_REQUIRE(sd->signers[idx].signedAttrs != NULL);

    si = &sd->signers[idx];

    /* Does the content-type attribute differ from eContentType? */
    if (!_SSFCMSSpanEquals(si->contentTypeOidRaw, si->contentTypeOidRawLen,
                           sd->eContentTypeOidRaw, sd->eContentTypeOidRawLen))
    {
        /* Yes */
        SSF_TLS_TRACE_CERT_ERROR(_SSF_CMS_TRACE_CTX,
                                 "CMS: signer[%u] content-type attribute != eContentType", idx);
        return false;
    }

    /* Are the attributes too long for the re-tagging buffer? */
    if (si->signedAttrsLen > (uint32_t)SSF_CMS_CONFIG_MAX_SIGNED_ATTRS_LEN)
    {
        /* Yes */
        SSF_TLS_TRACE_CERT_ERROR(_SSF_CMS_TRACE_CTX,
                                 "CMS: signer[%u] signedAttrs %lu bytes exceed limit %u", idx,
                                 (unsigned long)si->signedAttrsLen,
                                 (unsigned int)SSF_CMS_CONFIG_MAX_SIGNED_ATTRS_LEN);
        return false;
    }
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if the message-digest attribute of signer idx equals digest (constant time).     */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFCMSMessageDigestOk(const SSFCMSSignedData_t *sd, uint8_t idx,
                                   const uint8_t *digest, uint32_t digestLen)
{
    const SSFCMSSignerInfo_t *si;

    SSF_REQUIRE(sd != NULL);
    SSF_REQUIRE(idx < sd->signersLen);
    SSF_REQUIRE(digest != NULL);

    si = &sd->signers[idx];

    /* Does the message-digest attribute differ from the content digest? */
    if ((si->messageDigestLen != digestLen) ||
        (!SSFCryptCTMemEq(si->messageDigest, digest, digestLen)))
    {
        /* Yes */
        SSF_TLS_TRACE_CERT_ERROR(_SSF_CMS_TRACE_CTX,
                                 "CMS: signer[%u] message-digest does not match the content", idx);
        return false;
    }
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if signer idx's certificate is found and chains; *failedInOut counts failures.   */
/* --------------------------------------------------------------------------------------------- */
SSF_NOINLINE
static bool _SSFCMSSignerChain(const SSFCMSSignedData_t *sd, uint8_t idx, const uint8_t **trustDer,
                               const uint32_t *trustDerLen, uint8_t trustCount,
                               SSFX509Purpose_t purpose, uint64_t nowUnixSec,
                               uint8_t *failedInOut, const uint8_t **signerDerOut,
                               uint32_t *signerDerLenOut)
{
    const uint8_t *chain[SSF_X509_CONFIG_MAX_CHAIN_DEPTH];
    uint32_t chainLen[SSF_X509_CONFIG_MAX_CHAIN_DEPTH];
    uint8_t chainN;
    SSFX509VerifyErr_t verifyErr;
    uint16_t pos = 0;
    bool found = false;
    uint8_t i;

    SSF_REQUIRE(sd != NULL);
    SSF_REQUIRE(idx < sd->signersLen);
    SSF_REQUIRE(trustDer != NULL);
    SSF_REQUIRE(trustDerLen != NULL);
    SSF_REQUIRE(failedInOut != NULL);
    SSF_REQUIRE(signerDerOut != NULL);
    SSF_REQUIRE(signerDerLenOut != NULL);

    /* Try each certificate matching the signer in turn, until one chains */
    while (_SSFCMSFindSignerDer(sd, &sd->signers[idx], trustDer, trustDerLen, trustCount, &pos,
                                signerDerOut, signerDerLenOut))
    {
        found = true;

        /* Signer first, then every other embedded certificate in any order for path building */
        chain[0] = *signerDerOut;
        chainLen[0] = *signerDerLenOut;
        chainN = 1u;
        for (i = 0; i < sd->certsLen; i++)
        {
            /* Is it the signer certificate, already first? */
            if (sd->certs[i].der == *signerDerOut) continue;
            chain[chainN] = sd->certs[i].der;
            chainLen[chainN] = sd->certs[i].derLen;
            chainN++;
        }
        /* Is this candidate's chain trusted (checked before the signer key is used)? */
        if (SSFX509VerifyChainLimit(chain, chainLen, chainN, trustDer, trustDerLen, trustCount,
                                    purpose, NULL, &nowUnixSec, failedInOut, &verifyErr))
        {
            /* Yes */
            return true;
        }
        /* No, try the next candidate */
        SSF_TLS_TRACE_CERT_ERROR(_SSF_CMS_TRACE_CTX,
                                 "CMS: signer[%u] certificate chain FAILED (code %d, cert[%u])",
                                 idx, (int)verifyErr.code, verifyErr.certIdx);
        pos++;
    }
    /* Was no certificate of the signer found at all? */
    if (!found)
    {
        /* Yes */
        SSF_TLS_TRACE_CERT_ERROR(_SSF_CMS_TRACE_CTX, "CMS: signer[%u] certificate not found", idx);
    }
    *signerDerOut = NULL;
    *signerDerLenOut = 0u;
    return false;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if signer idx verifies against the content digest and the trust anchors.         */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFCMSVerifySigner(const SSFCMSSignedData_t *sd, uint8_t idx,
                                const uint8_t *digestOpt, uint32_t digestLen,
                                SSFCMSDigestAlg_t digestAlg, const uint8_t **trustDer,
                                const uint32_t *trustDerLen, uint8_t trustCount,
                                SSFX509Purpose_t purpose, uint64_t nowUnixSec,
                                uint8_t *failedInOut, SSFCMSVerifyResult_t *resultOut)
{
    const SSFCMSSignerInfo_t *si;
    SSFCMSDigestAlg_t alg;
    uint8_t computed[SSF_SHA2_512_BYTE_SIZE];
    const uint8_t *contentDigest;
    const uint8_t *signerDer;
    uint32_t signerDerLen;
    uint32_t hashLen;

    SSF_REQUIRE(sd != NULL);
    SSF_REQUIRE(idx < sd->signersLen);
    SSF_REQUIRE((digestOpt != NULL) || (digestLen == 0u));
    SSF_REQUIRE(trustDer != NULL);
    SSF_REQUIRE(trustDerLen != NULL);
    SSF_REQUIRE(failedInOut != NULL);
    SSF_REQUIRE(resultOut != NULL);

    si = &sd->signers[idx];

    /* Is the signer's digest algorithm unsupported or unlisted? */
    if (!_SSFCMSSignerDigestAlg(sd, idx, &alg))
    {
        /* Yes */
        return false;
    }
    hashLen = _SSFCMSDigestLen(alg);

    /* Did the caller supply the content digest? */
    if (digestOpt != NULL)
    {
        /* Yes, is it for another algorithm or length than this signer's? */
        if ((digestAlg != alg) || (digestLen != hashLen))
        {
            /* Yes */
            SSF_TLS_TRACE_CERT_ERROR(_SSF_CMS_TRACE_CTX,
                "CMS: signer[%u] digest algorithm %d does not match the supplied digest", idx,
                (int)alg);
            return false;
        }
        contentDigest = digestOpt;
    }
    /* No, is the content attached? */
    else if (sd->hasEContent)
    {
        /* Yes, compute the digest from it */
        _SSFCMSDigest(alg, sd->eContent, sd->eContentLen, computed, sizeof(computed));
        contentDigest = computed;
    }
    else
    {
        /* No, the content is detached, so there is nothing to digest */
        SSF_TLS_TRACE_CERT_ERROR(_SSF_CMS_TRACE_CTX,
                                 "CMS: detached content with no digest supplied");
        return false;
    }

    /* Does a CMSAlgorithmProtection attribute name other algorithms than in use? */
    if (!_SSFCMSAlgProtectionOk(sd, idx))
    {
        /* Yes */
        return false;
    }

    /* Are signed attributes present? */
    if (si->signedAttrs != NULL)
    {
        /* Yes, do content-type, the length or message-digest disagree? */
        if ((!_SSFCMSSignedAttrsOk(sd, idx)) ||
            (!_SSFCMSMessageDigestOk(sd, idx, contentDigest, hashLen)))
        {
            /* Yes */
            return false;
        }
    }
    else
    {
        /* No, the signature covers the content itself; is it other than attached id-data? */
        if ((!_SSFCMSSpanEquals(sd->eContentTypeOidRaw, sd->eContentTypeOidRawLen, _SSFCMSOidData,
                                sizeof(_SSFCMSOidData))) || (!sd->hasEContent))
        {
            /* Yes */
            SSF_TLS_TRACE_CERT_ERROR(_SSF_CMS_TRACE_CTX,
                "CMS: signer[%u] has no signedAttrs and the content is not attached id-data", idx);
            return false;
        }
        /* No, attached id-data; VerifyDigest refuses attached content, so no digest is given */
        SSF_ASSERT(digestOpt == NULL);
    }

    /* Is the signer certificate missing or its chain untrusted? */
    if (!_SSFCMSSignerChain(sd, idx, trustDer, trustDerLen, trustCount, purpose, nowUnixSec,
                            failedInOut, &signerDer, &signerDerLen))
    {
        /* Yes */
        return false;
    }

    /* Verify the signature with the chain-verified signer's key */
    return _SSFCMSVerifySignerSig(sd, idx, signerDer, signerDerLen, resultOut);
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if some signer of sd verifies the content whose digest the caller supplies.      */
/* --------------------------------------------------------------------------------------------- */
bool SSFCMSVerifyDigest(const SSFCMSSignedData_t *sd, const uint8_t *digest, uint32_t digestLen,
                        SSFCMSDigestAlg_t digestAlg, const uint8_t **trustDer,
                        const uint32_t *trustDerLen, uint8_t trustCount, SSFX509Purpose_t purpose,
                        uint64_t nowUnixSec, SSFCMSVerifyResult_t *resultOut)
{
    uint8_t failed = 0u;               /* Failed signature checks, counted over every signer */
    uint8_t i;

    SSF_REQUIRE(sd != NULL);
    SSF_REQUIRE(digest != NULL);
    SSF_REQUIRE(digestLen > 0u);
    SSF_REQUIRE((digestAlg > SSF_CMS_DIGEST_MIN) && (digestAlg < SSF_CMS_DIGEST_MAX));
    SSF_REQUIRE(trustDer != NULL);
    SSF_REQUIRE(trustDerLen != NULL);
    SSF_REQUIRE(trustCount >= 1u);
    SSF_REQUIRE(_SSF_CMS_PURPOSE_OK(purpose));
    SSF_REQUIRE(resultOut != NULL);

    memset(resultOut, 0, sizeof(*resultOut));

    /* Is the content attached? Only message-digest is checked, so its bytes could be swapped */
    if (sd->hasEContent)
    {
        /* Yes, refuse: attached content verifies through SSFCMSVerifyAttached() */
        SSF_TLS_TRACE_CERT_ERROR(_SSF_CMS_TRACE_CTX,
                                 "CMS: content is attached, use SSFCMSVerifyAttached()");
        return false;
    }
    /* No */
    for (i = 0; i < sd->signersLen; i++)
    {
        /* Does this signer verify? */
        if (_SSFCMSVerifySigner(sd, i, digest, digestLen, digestAlg, trustDer, trustDerLen,
                                trustCount, purpose, nowUnixSec, &failed, resultOut)) return true;
    }
    SSF_TLS_TRACE_CERT_ERROR(_SSF_CMS_TRACE_CTX, "CMS: no signer verified (%u present)",
                             sd->signersLen);
    return false;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if some signer of sd verifies the content attached in eContent.                  */
/* --------------------------------------------------------------------------------------------- */
bool SSFCMSVerifyAttached(const SSFCMSSignedData_t *sd, const uint8_t **trustDer,
                          const uint32_t *trustDerLen, uint8_t trustCount,
                          SSFX509Purpose_t purpose, uint64_t nowUnixSec,
                          SSFCMSVerifyResult_t *resultOut)
{
    uint8_t failed = 0u;               /* Failed signature checks, counted over every signer */
    uint8_t i;

    SSF_REQUIRE(sd != NULL);
    SSF_REQUIRE(trustDer != NULL);
    SSF_REQUIRE(trustDerLen != NULL);
    SSF_REQUIRE(trustCount >= 1u);
    SSF_REQUIRE(_SSF_CMS_PURPOSE_OK(purpose));
    SSF_REQUIRE(resultOut != NULL);

    memset(resultOut, 0, sizeof(*resultOut));

    /* Is the content detached? */
    if (!sd->hasEContent)
    {
        /* Yes, nothing to digest */
        SSF_TLS_TRACE_CERT_ERROR(_SSF_CMS_TRACE_CTX, "CMS: content is detached, supply its digest");
        return false;
    }
    for (i = 0; i < sd->signersLen; i++)
    {
        /* Does this signer verify? */
        if (_SSFCMSVerifySigner(sd, i, NULL, 0u, SSF_CMS_DIGEST_SHA256, trustDer, trustDerLen,
                                trustCount, purpose, nowUnixSec, &failed, resultOut)) return true;
    }
    SSF_TLS_TRACE_CERT_ERROR(_SSF_CMS_TRACE_CTX, "CMS: no signer verified (%u present)",
                             sd->signersLen);
    return false;
}

/* --------------------------------------------------------------------------------------------- */
/* Sets bindOut to SHA-256 of the bytes Begin checks and End rereads, so End sees any change.    */
/* --------------------------------------------------------------------------------------------- */
SSF_NOINLINE
static void _SSFCMSStreamBind(const SSFCMSStreamContext_t *ctx, uint8_t *bindOut,
                              uint32_t bindSize)
{
    const SSFCMSSignerInfo_t *si;
    SSFSHA2_32Context_t hash;

    SSF_REQUIRE(ctx != NULL);
    SSF_REQUIRE(ctx->sd != NULL);
    SSF_REQUIRE(ctx->signerIndex < ctx->sd->signersLen);
    SSF_REQUIRE(ctx->signerDer != NULL);
    SSF_REQUIRE(bindOut != NULL);
    SSF_REQUIRE(bindSize >= SSF_SHA2_256_BYTE_SIZE);

    si = &ctx->sd->signers[ctx->signerIndex];
    /* Signer cert, signed attrs, algorithm ids, eContentType; a changed signature can only fail */
    SSFSHA256Begin(&hash);
    SSFSHA256Update(&hash, ctx->signerDer, ctx->signerDerLen);
    if (si->signedAttrs != NULL) SSFSHA256Update(&hash, si->signedAttrs, si->signedAttrsLen);
    SSFSHA256Update(&hash, si->digestAlgOidRaw, si->digestAlgOidRawLen);
    SSFSHA256Update(&hash, si->sigAlgOidRaw, si->sigAlgOidRawLen);
    if (si->sigAlgParamsLen != 0u) SSFSHA256Update(&hash, si->sigAlgParams, si->sigAlgParamsLen);
    SSFSHA256Update(&hash, ctx->sd->eContentTypeOidRaw, ctx->sd->eContentTypeOidRawLen);
    SSFSHA256End(&hash, bindOut, bindSize);
}

#if SSF_LMS_ENABLE
/* --------------------------------------------------------------------------------------------- */
/* Returns true if signer idx is an HSS / LMS signer whose stream ssflms has begun, else false.  */
/* --------------------------------------------------------------------------------------------- */
SSF_NOINLINE
static bool _SSFCMSStreamBeginDirect(SSFCMSStreamContext_t *ctx)
{
    const SSFCMSSignerInfo_t *si;
    SSFX509Cert_t cert;
    SSFCMSDigestAlg_t treeAlg;
    uint32_t lmsType;

    SSF_REQUIRE(ctx != NULL);
    SSF_REQUIRE(ctx->sd != NULL);
    SSF_REQUIRE(ctx->signerIndex < ctx->sd->signersLen);
    SSF_REQUIRE(ctx->signerDer != NULL);

    si = &ctx->sd->signers[ctx->signerIndex];

    /* Does the chain-verified signer certificate fail to parse again, or hold no HSS key? */
    if ((!SSFX509Parse(ctx->signerDer, ctx->signerDerLen, &cert)) ||
        (SSFX509KeyAlg(&cert, NULL) != SSF_X509_KEY_ALG_HSSLMS) || (cert.pubKeyLen < 8u))
    {
        /* Yes */
        SSF_TLS_TRACE_CERT_ERROR(_SSF_CMS_TRACE_CTX, "CMS: signer[%u] key is not HSS/LMS",
                                 ctx->signerIndex);
        return false;
    }

    /* The top LMS type (after L) names the tree hash: SHAKE256 from SHAKE_M32_H5, else SHA-256 */
    lmsType = ((uint32_t)cert.pubKey[4] << 24) | ((uint32_t)cert.pubKey[5] << 16) |
              ((uint32_t)cert.pubKey[6] << 8) | (uint32_t)cert.pubKey[7];
    treeAlg = (lmsType >= SSF_LMS_SHAKE_M32_H5) ? SSF_CMS_DIGEST_SHAKE256 : SSF_CMS_DIGEST_SHA256;
    /* Is the digest algorithm other than the tree's hash (RFC 9708 Sec. 5)? */
    if (ctx->alg != treeAlg)
    {
        /* Yes */
        SSF_TLS_TRACE_CERT_ERROR(_SSF_CMS_TRACE_CTX,
                                 "CMS: signer[%u] digest algorithm is not the HSS/LMS tree's hash",
                                 ctx->signerIndex);
        return false;
    }

    /* ctx->u.lms needs End from here on */
    ctx->direct = true;
    /* Does ssflms reject the key or signature before any content? */
    if (!SSFLMSVerifyBegin(&ctx->u.lms, cert.pubKey, (size_t)cert.pubKeyLen, si->signature,
                           (size_t)si->signatureLen))
    {
        /* Yes */
        SSF_TLS_TRACE_CERT_ERROR(_SSF_CMS_TRACE_CTX, "CMS: signer[%u] HSS/LMS signature malformed",
                                 ctx->signerIndex);
        return false;
    }
    return true;
}
#endif /* SSF_LMS_ENABLE */

#if SSF_MLDSA_ENABLE
/* --------------------------------------------------------------------------------------------- */
/* Returns true if ML-DSA signer idx's ssfmldsa stream has begun; digest ignored (RFC 9882 3.3). */
/* --------------------------------------------------------------------------------------------- */
SSF_NOINLINE
static bool _SSFCMSStreamBeginMLDSA(SSFCMSStreamContext_t *ctx)
{
    const SSFCMSSignerInfo_t *si;
    SSFX509Cert_t cert;
    SSFMLDSAParam_t p;
    uint32_t sigSize;

    SSF_REQUIRE(ctx != NULL);
    SSF_REQUIRE(ctx->sd != NULL);
    SSF_REQUIRE(ctx->signerIndex < ctx->sd->signersLen);
    SSF_REQUIRE(ctx->signerDer != NULL);

    si = &ctx->sd->signers[ctx->signerIndex];

    /* Is the set unknown or off, the signer cert unparsable, or its key not of the set? */
    if ((!_SSFCMSMLDSASet(si->sigAlgOidRaw, si->sigAlgOidRawLen, &p, &sigSize)) ||
        (!SSFX509Parse(ctx->signerDer, ctx->signerDerLen, &cert)) ||
        (!_SSFCMSSpanEquals(cert.pubKeyAlgOidRaw, cert.pubKeyAlgOidRawLen, si->sigAlgOidRaw,
                            si->sigAlgOidRawLen)))
    {
        /* Yes */
        SSF_TLS_TRACE_CERT_ERROR(_SSF_CMS_TRACE_CTX,
                                 "CMS: signer[%u] key is not of the signature's ML-DSA set",
                                 ctx->signerIndex);
        return false;
    }

    /* Is the signature not the set's size? */
    if (si->signatureLen != sigSize)
    {
        /* Yes, it cannot verify */
        SSF_TLS_TRACE_CERT_ERROR(_SSF_CMS_TRACE_CTX, "CMS: signer[%u] ML-DSA signature malformed",
                                 ctx->signerIndex);
        return false;
    }

    /* ctx->u.mldsa needs End or DeInit from here on */
    ctx->direct = true;
    ctx->mldsa = true;
    /* A key of the wrong length under the right label fails at End: ssfmldsa remembers it */
    SSFMLDSAVerifyBegin(&ctx->u.mldsa, p, cert.pubKey, (size_t)cert.pubKeyLen, NULL, 0);
    return true;
}
#endif /* SSF_MLDSA_ENABLE */

#if SSF_SLHDSA_ENABLE
/* --------------------------------------------------------------------------------------------- */
/* Returns true if SLH-DSA signer idx's ssfslhdsa stream has begun; digest ignored (RFC 9814 4). */
/* --------------------------------------------------------------------------------------------- */
SSF_NOINLINE
static bool _SSFCMSStreamBeginSLHDSA(SSFCMSStreamContext_t *ctx)
{
    const SSFCMSSignerInfo_t *si;
    SSFX509Cert_t cert;
    SSFSLHDSAParam_t p;

    SSF_REQUIRE(ctx != NULL);
    SSF_REQUIRE(ctx->sd != NULL);
    SSF_REQUIRE(ctx->signerIndex < ctx->sd->signersLen);
    SSF_REQUIRE(ctx->signerDer != NULL);

    si = &ctx->sd->signers[ctx->signerIndex];

    /* Is the set unknown or off, the signer cert unparsable, or its key not of the set (9814 4)? */
    if ((!_SSFCMSSLHDSASet(si->sigAlgOidRaw, si->sigAlgOidRawLen, &p)) ||
        (!SSFX509Parse(ctx->signerDer, ctx->signerDerLen, &cert)) ||
        (!_SSFCMSSpanEquals(cert.pubKeyAlgOidRaw, cert.pubKeyAlgOidRawLen, si->sigAlgOidRaw,
                            si->sigAlgOidRawLen)))
    {
        /* Yes */
        SSF_TLS_TRACE_CERT_ERROR(_SSF_CMS_TRACE_CTX,
                                 "CMS: signer[%u] key is not of the signature's SLH-DSA set",
                                 ctx->signerIndex);
        return false;
    }

    /* ctx->u.slhdsa needs End or DeInit from here on, after a false Begin too */
    ctx->direct = true;
    ctx->slhdsa = true;
    /* Are the key or the signature not of the set's size (ssfslhdsa checks both)? */
    if (!SSFSLHDSAVerifyBegin(&ctx->u.slhdsa, p, cert.pubKey, (size_t)cert.pubKeyLen, NULL, 0,
                              si->signature, (size_t)si->signatureLen))
    {
        /* Yes, it cannot verify */
        SSF_TLS_TRACE_CERT_ERROR(_SSF_CMS_TRACE_CTX, "CMS: signer[%u] SLH-DSA signature malformed",
                                 ctx->signerIndex);
        return false;
    }
    return true;
}
#endif /* SSF_SLHDSA_ENABLE */

/* What a stream feeds the content to */
typedef enum
{
    SSF_CMS_STREAM_DIGEST,             /* signedAttrs: the content digest, checked at End */
    SSF_CMS_STREAM_LMS,                /* No signedAttrs: ssflms */
    SSF_CMS_STREAM_MLDSA,              /* No signedAttrs: ssfmldsa */
    SSF_CMS_STREAM_SLHDSA              /* No signedAttrs: ssfslhdsa */
} SSFCMSStreamKind_t;

/* --------------------------------------------------------------------------------------------- */
/* Returns true if signer signerIndex may stream, what it feeds set in *kindOut, else false.     */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFCMSStreamKind(const SSFCMSSignedData_t *sd, uint8_t signerIndex,
                              SSFCMSStreamKind_t *kindOut)
{
    const SSFCMSSignerInfo_t *si;
#if SSF_MLDSA_ENABLE
    SSFMLDSAParam_t mldsaSet;
    uint32_t mldsaSigSize;
#endif /* SSF_MLDSA_ENABLE */
#if SSF_SLHDSA_ENABLE
    SSFSLHDSAParam_t slhdsaSet;
#endif /* SSF_SLHDSA_ENABLE */

    SSF_REQUIRE(sd != NULL);
    SSF_REQUIRE(signerIndex < sd->signersLen);
    SSF_REQUIRE(kindOut != NULL);

    si = &sd->signers[signerIndex];
    *kindOut = SSF_CMS_STREAM_DIGEST;

    /* Are signed attributes present? */
    if (si->signedAttrs != NULL)
    {
        /* Yes, do content-type and the length agree? (message-digest is checked at End) */
        return _SSFCMSSignedAttrsOk(sd, signerIndex);
    }

    /* No, only HSS/LMS (RFC 9708 5), ML-DSA (9882 3.2), SLH-DSA (9814 4) sign id-data direct */
#if SSF_LMS_ENABLE
    /* Is it HSS/LMS? */
    if (_SSFCMSSpanEquals(si->sigAlgOidRaw, si->sigAlgOidRawLen, _SSFCMSOidHSSLMS,
                          sizeof(_SSFCMSOidHSSLMS))) *kindOut = SSF_CMS_STREAM_LMS;
#endif /* SSF_LMS_ENABLE */
#if SSF_MLDSA_ENABLE
    /* Is it ML-DSA? */
    if (_SSFCMSMLDSASet(si->sigAlgOidRaw, si->sigAlgOidRawLen, &mldsaSet, &mldsaSigSize))
    {
        /* Yes */
        *kindOut = SSF_CMS_STREAM_MLDSA;
    }
#endif /* SSF_MLDSA_ENABLE */
#if SSF_SLHDSA_ENABLE
    /* Is it SLH-DSA? */
    if (_SSFCMSSLHDSASet(si->sigAlgOidRaw, si->sigAlgOidRawLen, &slhdsaSet))
    {
        /* Yes */
        *kindOut = SSF_CMS_STREAM_SLHDSA;
    }
#endif /* SSF_SLHDSA_ENABLE */
    /* Is it none of them, with parameters, or over other than id-data? */
    if ((*kindOut == SSF_CMS_STREAM_DIGEST) || (si->sigAlgParamsLen != 0u) ||
        (!_SSFCMSSpanEquals(sd->eContentTypeOidRaw, sd->eContentTypeOidRawLen, _SSFCMSOidData,
                            sizeof(_SSFCMSOidData))))
    {
        /* Yes, it cannot stream */
        SSF_TLS_TRACE_CERT_ERROR(_SSF_CMS_TRACE_CTX,
            "CMS: signer[%u] without signedAttrs streams only HSS/LMS, ML-DSA or SLH-DSA",
            signerIndex);
        return false;
    }
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if the stream of kind for ctx's signer has begun, else false.                    */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFCMSStreamStart(SSFCMSStreamContext_t *ctx, SSFCMSStreamKind_t kind)
{
    SSF_REQUIRE(ctx != NULL);
    SSF_REQUIRE(kind <= SSF_CMS_STREAM_SLHDSA);

#if SSF_SLHDSA_ENABLE
    /* Is it SLH-DSA? */
    if (kind == SSF_CMS_STREAM_SLHDSA) return _SSFCMSStreamBeginSLHDSA(ctx);
#endif /* SSF_SLHDSA_ENABLE */
#if SSF_MLDSA_ENABLE
    /* Is it ML-DSA? */
    if (kind == SSF_CMS_STREAM_MLDSA) return _SSFCMSStreamBeginMLDSA(ctx);
#endif /* SSF_MLDSA_ENABLE */
#if SSF_LMS_ENABLE
    /* Is it HSS/LMS? */
    if (kind == SSF_CMS_STREAM_LMS) return _SSFCMSStreamBeginDirect(ctx);
#endif /* SSF_LMS_ENABLE */
    /* No, signed attributes: start the content digest */
    (void)kind;
    if (ctx->alg == SSF_CMS_DIGEST_SHA384) SSFSHA384Begin(&ctx->u.sha2_64);
    else if (ctx->alg == SSF_CMS_DIGEST_SHA512) SSFSHA512Begin(&ctx->u.sha2_64);
#if SSF_SHA3_CONFIG_ENABLE == 1
    else if (ctx->alg == SSF_CMS_DIGEST_SHAKE256) SSFSHAKE256Begin(&ctx->u.shake);
    else if (ctx->alg == SSF_CMS_DIGEST_SHAKE128) SSFSHAKE128Begin(&ctx->u.shake);
#endif /* SSF_SHA3_CONFIG_ENABLE */
    else SSFSHA256Begin(&ctx->u.sha256);
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if detached content may stream through signer signerIndex, else false.           */
/* --------------------------------------------------------------------------------------------- */
bool SSFCMSVerifyStreamBegin(SSFCMSStreamContext_t *ctx, const SSFCMSSignedData_t *sd,
                             uint8_t signerIndex, const uint8_t **trustDer,
                             const uint32_t *trustDerLen, uint8_t trustCount,
                             SSFX509Purpose_t purpose, uint64_t nowUnixSec)
{
    uint8_t failed = 0u;
    SSFCMSStreamKind_t kind;

    SSF_REQUIRE(ctx != NULL);
    SSF_REQUIRE((ctx->magic != _SSF_CMS_STREAM_MAGIC) || ctx->failed);
    SSF_REQUIRE(sd != NULL);
    SSF_REQUIRE(trustDer != NULL);
    SSF_REQUIRE(trustDerLen != NULL);
    SSF_REQUIRE(trustCount >= 1u);
    SSF_REQUIRE(_SSF_CMS_PURPOSE_OK(purpose));

    /* Failed until every pre-content check passes; Update and End accept the context either way */
    memset(ctx, 0, sizeof(*ctx));
    ctx->sd = sd;
    ctx->signerIndex = signerIndex;
    ctx->failed = true;
    ctx->magic = _SSF_CMS_STREAM_MAGIC;

    /* Is there no such signer? */
    if (signerIndex >= sd->signersLen)
    {
        /* Yes */
        SSF_TLS_TRACE_CERT_ERROR(_SSF_CMS_TRACE_CTX, "CMS: stream signer[%u] of %u", signerIndex,
                                 sd->signersLen);
        return false;
    }

    /* Is the content attached (SSFCMSVerifyAttached checks it; a stream could disagree with it)? */
    if (sd->hasEContent)
    {
        /* Yes */
        SSF_TLS_TRACE_CERT_ERROR(_SSF_CMS_TRACE_CTX,
                                 "CMS: content is attached, use SSFCMSVerifyAttached");
        return false;
    }

    /* Is the digest algorithm unsupported or unlisted, or an algorithm substituted? */
    if ((!_SSFCMSSignerDigestAlg(sd, signerIndex, &ctx->alg)) ||
        (!_SSFCMSAlgProtectionOk(sd, signerIndex)))
    {
        /* Yes */
        return false;
    }

    /* Do the signed attributes disagree, or can a signer without them not stream? */
    if (!_SSFCMSStreamKind(sd, signerIndex, &kind)) return false;

    /* Is the cert missing, its chain untrusted, or the signature sure to fail a non-math check? */
    if ((!_SSFCMSSignerChain(sd, signerIndex, trustDer, trustDerLen, trustCount, purpose,
                             nowUnixSec, &failed, &ctx->signerDer, &ctx->signerDerLen)) ||
        (!_SSFCMSSignerSigAlgOk(sd, signerIndex, ctx->signerDer, ctx->signerDerLen)))
    {
        /* Yes */
        return false;
    }

    /* Does the content digest or direct signer's stream fail to begin? */
    if (!_SSFCMSStreamStart(ctx, kind)) return false;
    /* End will accept nothing but the bytes checked above */
    _SSFCMSStreamBind(ctx, ctx->bind, sizeof(ctx->bind));
    ctx->failed = false;
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Feeds the next dataLen bytes of the detached content; ignored after a failed Begin.           */
/* --------------------------------------------------------------------------------------------- */
void SSFCMSVerifyStreamUpdate(SSFCMSStreamContext_t *ctx, const uint8_t *dataOpt,
                              uint32_t dataLen)
{
    SSF_REQUIRE(ctx != NULL);
    SSF_REQUIRE(ctx->magic == _SSF_CMS_STREAM_MAGIC);
    SSF_REQUIRE((dataOpt != NULL) || (dataLen == 0u));

    if (ctx->failed) return;
#if SSF_MLDSA_ENABLE
    /* Is it ssfmldsa's stream? */
    if (ctx->direct && ctx->mldsa)
    {
        SSFMLDSAUpdate(&ctx->u.mldsa, dataOpt, (size_t)dataLen);
        return;
    }
#endif /* SSF_MLDSA_ENABLE */
#if SSF_SLHDSA_ENABLE
    /* Is it ssfslhdsa's stream? */
    if (ctx->direct && ctx->slhdsa)
    {
        SSFSLHDSAVerifyUpdate(&ctx->u.slhdsa, dataOpt, (size_t)dataLen);
        return;
    }
#endif /* SSF_SLHDSA_ENABLE */
#if SSF_LMS_ENABLE
    /* Is it ssflms's stream? */
    if (ctx->direct)
    {
        SSFLMSVerifyUpdate(&ctx->u.lms, dataOpt, (size_t)dataLen);
        return;
    }
#endif /* SSF_LMS_ENABLE */
    /* No, the content digest: is it SHA-384 or SHA-512? */
    if ((ctx->alg == SSF_CMS_DIGEST_SHA384) || (ctx->alg == SSF_CMS_DIGEST_SHA512))
    {
        SSFSHA2_64Update(&ctx->u.sha2_64, dataOpt, dataLen);
    }
#if SSF_SHA3_CONFIG_ENABLE == 1
    /* No, is it SHAKE? */
    else if ((ctx->alg == SSF_CMS_DIGEST_SHAKE256) || (ctx->alg == SSF_CMS_DIGEST_SHAKE128))
    {
        SSFSHA3SpongeAbsorb(&ctx->u.shake, dataOpt, (size_t)dataLen);
    }
#endif /* SSF_SHA3_CONFIG_ENABLE */
    /* No, SHA-256 */
    else SSFSHA256Update(&ctx->u.sha256, dataOpt, dataLen);
}

#if SSF_LMS_ENABLE || SSF_MLDSA_ENABLE || SSF_SLHDSA_ENABLE
/* --------------------------------------------------------------------------------------------- */
/* Returns true if the signer cert parses, with resultOut and its key for a direct signer.       */
/* --------------------------------------------------------------------------------------------- */
SSF_NOINLINE
static bool _SSFCMSStreamDirectResult(const SSFCMSStreamContext_t *ctx,
                                      SSFCMSVerifyResult_t *resultOut, const uint8_t **keyOut,
                                      uint32_t *keyLenOut)
{
    SSFX509Cert_t cert;

    SSF_REQUIRE(ctx != NULL);
    SSF_REQUIRE(ctx->signerDer != NULL);
    SSF_REQUIRE(resultOut != NULL);
    SSF_REQUIRE(keyOut != NULL);
    SSF_REQUIRE(keyLenOut != NULL);

    if (!SSFX509Parse(ctx->signerDer, ctx->signerDerLen, &cert)) return false;
    *keyOut = cert.pubKey;
    *keyLenOut = cert.pubKeyLen;
    resultOut->signerIndex = ctx->signerIndex;
    resultOut->signerSubject = cert.subject;
    resultOut->hasSigningTime = false;
    resultOut->hasSignedAttrs = false;
    return true;
}
#endif /* SSF_LMS_ENABLE || SSF_MLDSA_ENABLE || SSF_SLHDSA_ENABLE */

/* --------------------------------------------------------------------------------------------- */
/* Returns true if ctx's content digest, finished in digest, and its signer's signature verify.  */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFCMSStreamAttrsEnd(SSFCMSStreamContext_t *ctx, uint8_t *digest, uint32_t digestSize,
                                  SSFCMSVerifyResult_t *resultOut)
{
    uint32_t digestLen;

    SSF_REQUIRE(ctx != NULL);
    SSF_REQUIRE(digest != NULL);
    SSF_REQUIRE(digestSize >= SSF_SHA2_512_BYTE_SIZE);
    SSF_REQUIRE(resultOut != NULL);

    digestLen = _SSFCMSDigestLen(ctx->alg);
    /* Is the content digest SHA-384 or SHA-512? */
    if ((ctx->alg == SSF_CMS_DIGEST_SHA384) || (ctx->alg == SSF_CMS_DIGEST_SHA512))
    {
        /* Yes */
        SSFSHA2_64End(&ctx->u.sha2_64, digest, digestSize);
    }
#if SSF_SHA3_CONFIG_ENABLE == 1
    /* No, is it a SHAKE? */
    else if ((ctx->alg == SSF_CMS_DIGEST_SHAKE256) || (ctx->alg == SSF_CMS_DIGEST_SHAKE128))
    {
        /* Yes */
        SSFSHA3SpongeSqueeze(&ctx->u.shake, digest, (size_t)digestLen);
    }
#endif /* SSF_SHA3_CONFIG_ENABLE */
    /* No, it is SHA-256 */
    else SSFSHA256End(&ctx->u.sha256, digest, digestSize);
    return _SSFCMSMessageDigestOk(ctx->sd, ctx->signerIndex, digest, digestLen) &&
           _SSFCMSVerifySignerSig(ctx->sd, ctx->signerIndex, ctx->signerDer, ctx->signerDerLen,
                                  resultOut);
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if the streamed content verifies under the Begin's signer; releases the context. */
/* --------------------------------------------------------------------------------------------- */
bool SSFCMSVerifyStreamEnd(SSFCMSStreamContext_t *ctx, SSFCMSVerifyResult_t *resultOut)
{
    uint8_t digest[SSF_SHA2_512_BYTE_SIZE];
    bool ok = false;
    bool bound = false;
#if SSF_LMS_ENABLE || SSF_MLDSA_ENABLE || SSF_SLHDSA_ENABLE
    const uint8_t *key = NULL;
    uint32_t keyLen = 0;
#endif /* SSF_LMS_ENABLE || SSF_MLDSA_ENABLE || SSF_SLHDSA_ENABLE */

    SSF_REQUIRE(ctx != NULL);
    SSF_REQUIRE(ctx->magic == _SSF_CMS_STREAM_MAGIC);
    SSF_REQUIRE(resultOut != NULL);

    memset(resultOut, 0, sizeof(*resultOut));

    /* Did Begin succeed? */
    if (!ctx->failed)
    {
        /* Yes, are the bytes it checked still the ones in memory? */
        _SSFCMSStreamBind(ctx, digest, sizeof(digest));
        bound = (memcmp(digest, ctx->bind, sizeof(ctx->bind)) == 0);
        if (!bound)
        {
            /* No, nothing read from them can be trusted */
            SSF_TLS_TRACE_CERT_ERROR(_SSF_CMS_TRACE_CTX,
                                     "CMS: stream signer[%u] message changed after Begin",
                                     ctx->signerIndex);
        }
    }
#if SSF_MLDSA_ENABLE
    /* Was ssfmldsa's stream begun (it needs End or DeInit)? */
    if (ctx->direct && ctx->mldsa)
    {
        /* Yes, is the message unchanged and does the signer certificate still parse? */
        if (bound && _SSFCMSStreamDirectResult(ctx, resultOut, &key, &keyLen))
        {
            /* Yes, ssfmldsa verifies content and signature with Begin's key (refusing others) */
            ok = SSFMLDSAVerifyEnd(&ctx->u.mldsa, key, (size_t)keyLen,
                                   ctx->sd->signers[ctx->signerIndex].signature,
                                   (size_t)ctx->sd->signers[ctx->signerIndex].signatureLen);
        }
        else
        {
            /* No */
            SSFMLDSADeInit(&ctx->u.mldsa);
        }
    }
    else
#endif /* SSF_MLDSA_ENABLE */
#if SSF_SLHDSA_ENABLE
    /* Was ssfslhdsa's stream begun (it needs End or DeInit)? */
    if (ctx->direct && ctx->slhdsa)
    {
        /* Yes, is the message unchanged and does the signer certificate still parse? */
        if (bound && _SSFCMSStreamDirectResult(ctx, resultOut, &key, &keyLen))
        {
            /* Yes, ssfslhdsa verifies the content with Begin's key and R (refusing others) */
            ok = SSFSLHDSAVerifyEnd(&ctx->u.slhdsa, key, (size_t)keyLen,
                                    ctx->sd->signers[ctx->signerIndex].signature,
                                    (size_t)ctx->sd->signers[ctx->signerIndex].signatureLen);
        }
        else
        {
            /* No */
            SSFSLHDSADeInit(&ctx->u.slhdsa);
        }
    }
    else
#endif /* SSF_SLHDSA_ENABLE */
#if SSF_LMS_ENABLE
    /* Was ssflms's stream begun (it needs End whether or not its Begin succeeded)? */
    if (ctx->direct)
    {
        /* Yes, ssflms verifies the content; its End also fails after its own failed Begin */
        ok = SSFLMSVerifyEnd(&ctx->u.lms) && bound &&
             _SSFCMSStreamDirectResult(ctx, resultOut, &key, &keyLen);
    }
    else
#endif /* SSF_LMS_ENABLE */
    /* No, signed attributes: is the message unchanged? */
    if (bound)
    {
        /* Yes, do message-digest and the signature verify? */
        ok = _SSFCMSStreamAttrsEnd(ctx, digest, sizeof(digest), resultOut);
    }
    /* Did verification fail? */
    if (!ok)
    {
        /* Yes, report no result */
        memset(resultOut, 0, sizeof(*resultOut));
        SSF_TLS_TRACE_CERT_ERROR(_SSF_CMS_TRACE_CTX, "CMS: stream signer[%u] FAILED",
                                 ctx->signerIndex);
    }
    memset(ctx, 0, sizeof(*ctx));
    return ok;
}

/* --------------------------------------------------------------------------------------------- */
/* Releases a begun stream without a result, e.g. when the caller abandons the content.          */
/* --------------------------------------------------------------------------------------------- */
void SSFCMSVerifyStreamDeInit(SSFCMSStreamContext_t *ctx)
{
    SSF_REQUIRE(ctx != NULL);
    SSF_REQUIRE(ctx->magic == _SSF_CMS_STREAM_MAGIC);

#if SSF_MLDSA_ENABLE
    /* Was ssfmldsa's stream begun? */
    if (ctx->direct && ctx->mldsa) SSFMLDSADeInit(&ctx->u.mldsa);
#endif /* SSF_MLDSA_ENABLE */
#if SSF_SLHDSA_ENABLE
    /* Was ssfslhdsa's stream begun? */
    if (ctx->direct && ctx->slhdsa) SSFSLHDSADeInit(&ctx->u.slhdsa);
#endif /* SSF_SLHDSA_ENABLE */
#if SSF_LMS_ENABLE
    /* Was ssflms's stream begun? */
    if (ctx->direct && (!ctx->mldsa) && (!ctx->slhdsa)) SSFLMSVerifyDeInit(&ctx->u.lms);
#endif /* SSF_LMS_ENABLE */
    memset(ctx, 0, sizeof(*ctx));
}
