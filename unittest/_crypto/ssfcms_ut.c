/* --------------------------------------------------------------------------------------------- */
/* Small System Framework                                                                        */
/*                                                                                               */
/* ssfcms_ut.c                                                                                   */
/* Provides RFC 5652 CMS SignedData unit test.                                                   */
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
#include "ssfx509.h"
#include "ssfasn1.h"
#include "ssfsha2.h"
#include "ssfsha3.h"
#include "ssfecdsa.h"
#include "ssfecdsa_ut_sign.h"                 /* SSF signer, or OpenSSL with signing off */
#include "ssfsha1.h"
#include "ssfprng.h"
#include "ssfed25519.h"
#include "ssfrsa.h"
#include "ssftls.h"
#include "ssfport.h"

#if SSF_CONFIG_CMS_UNIT_TEST == 1
#include "ssfcms_ut_pss.h"

/* The purpose every signer below is verified for, unless a test says otherwise */
#define _UT_CS SSF_X509_PURPOSE_CODE_SIGNING

/* RSA schemes ssfx509 verifies in this build (as in ssfx509.c) */
#if (SSF_RSA_ANY_ENABLED == 1) && (SSF_RSA_CONFIG_ENABLE_PKCS1_V15 == 1)
#define _UT_RSA_PKCS1_VERIFY (1u)
#else
#define _UT_RSA_PKCS1_VERIFY (0u)
#endif
#if (SSF_RSA_ANY_ENABLED == 1) && (SSF_RSA_CONFIG_ENABLE_PSS == 1)
#define _UT_RSA_PSS_VERIFY (1u)
#else
#define _UT_RSA_PSS_VERIFY (0u)
#endif

/* OpenSSL fixtures from gen.sh (ssfcms.md); AUDIT CMS-5: P-256 keys, P-384-only builds reuse */
#if SSF_EC_CONFIG_ENABLE_P256 == 1
#include "ssfcms_ut_fix.h"
#else
#include "ssfcms_ut_fix_p384.h"
#endif /* SSF_EC_CONFIG_ENABLE_P256 */

/* OIDs the tests compare against */
static const uint8_t _utOidData[] = {
    0x2Au, 0x86u, 0x48u, 0x86u, 0xF7u, 0x0Du, 0x01u, 0x07u, 0x01u
};
static const uint8_t _utOidSha256[] = {
    0x60u, 0x86u, 0x48u, 0x01u, 0x65u, 0x03u, 0x04u, 0x02u, 0x01u
};
static const uint8_t _utOidSha384[] = {
    0x60u, 0x86u, 0x48u, 0x01u, 0x65u, 0x03u, 0x04u, 0x02u, 0x02u
};
#if SSF_SHA3_CONFIG_ENABLE == 1
static const uint8_t _utOidShake128[] = {
    0x60u, 0x86u, 0x48u, 0x01u, 0x65u, 0x03u, 0x04u, 0x02u, 0x0Bu
};
#endif /* SSF_SHA3_CONFIG_ENABLE */
static const uint8_t _utOidEcdsaSha256[] = {
    0x2Au, 0x86u, 0x48u, 0xCEu, 0x3Du, 0x04u, 0x03u, 0x02u
};
static const uint8_t _utOidRsaEncryption[] = {
    0x2Au, 0x86u, 0x48u, 0x86u, 0xF7u, 0x0Du, 0x01u, 0x01u, 0x01u
};
static const uint8_t _utOidRsaPss[] = {
    0x2Au, 0x86u, 0x48u, 0x86u, 0xF7u, 0x0Du, 0x01u, 0x01u, 0x0Au
};

/* --------------------------------------------------------------------------------------------- */
/* Returns true if the span a is byte-identical to the span b, else false.                       */
/* --------------------------------------------------------------------------------------------- */
/* Returns the offset in der of the SignedData version's one value byte (CMS-04 tests).          */
/* --------------------------------------------------------------------------------------------- */
static uint32_t _utSdVersionAt(const uint8_t *der, uint32_t derLen)
{
    SSFASN1Cursor_t c;
    SSFASN1Cursor_t ci;
    SSFASN1Cursor_t wrap;
    SSFASN1Cursor_t sdc;
    const uint8_t *oid;
    const uint8_t *v;
    uint32_t oidLen;
    uint32_t vLen;
    uint16_t tag;

    SSF_REQUIRE(der != NULL);

    c.buf = der;
    c.bufLen = derLen;
    SSF_ASSERT(SSFASN1DecOpenConstructed(&c, SSF_ASN1_TAG_SEQUENCE, &ci, &c));
    SSF_ASSERT(SSFASN1DecGetOIDRaw(&ci, &oid, &oidLen, &ci));
    SSF_ASSERT(SSFASN1DecOpenConstructed(&ci, (uint16_t)0xA0u, &wrap, &ci));
    SSF_ASSERT(SSFASN1DecOpenConstructed(&wrap, SSF_ASN1_TAG_SEQUENCE, &sdc, &wrap));
    SSF_ASSERT(SSFASN1DecGetTLV(&sdc, &tag, &v, &vLen, &sdc));
    SSF_ASSERT((tag == SSF_ASN1_TAG_INTEGER) && (vLen == 1u));
    return (uint32_t)(v - der);
}

/* --------------------------------------------------------------------------------------------- */
static bool _utSpanEq(const uint8_t *a, uint32_t aLen, const uint8_t *b, uint32_t bLen)
{
    SSF_REQUIRE((a != NULL) || (aLen == 0u));
    SSF_REQUIRE((b != NULL) || (bLen == 0u));

    if (aLen != bLen) return false;
    if (aLen == 0u) return true;
    return (memcmp(a, b, aLen) == 0);
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if the span p lies entirely inside the buffer base, else false.                  */
/* --------------------------------------------------------------------------------------------- */
static bool _utSpanIn(const uint8_t *p, uint32_t len, const uint8_t *base, uint32_t baseLen)
{
    SSF_REQUIRE(p != NULL);
    SSF_REQUIRE(base != NULL);

    return ((p >= base) && ((p + len) <= (base + baseLen)));
}

/* --------------------------------------------------------------------------------------------- */
/* Verifier trace callback: counts calls and keeps the last level and message.                   */
/* --------------------------------------------------------------------------------------------- */
static uint32_t _utTraceCount;
/* Trace checks run when tracing is compiled in; with it out the callback must never fire */
#if SSF_TLS_CONFIG_ENABLE_TRACE == 1
#define _UT_TRACE_ASSERT(x) SSF_ASSERT(x)
#else
#define _UT_TRACE_ASSERT(x) SSF_ASSERT(_utTraceCount == 0u)
#endif
static uint32_t _utTraceErrors;
static int _utTraceLastLevel;
static int _utTraceLastCategory;
static void *_utTraceLastCtx;
static char _utTraceLastMsg[256];
static char _utTraceFirstMsg[256];
static bool _utTraceSawSigFail;
static bool _utTraceSawChainFail;

static bool _utContains(const char *hayStr, const char *needleStr);

static void _utTrace(int level, int category, const char *msgStr, void *ctxOpt)
{
    size_t n = 0;

    SSF_REQUIRE(msgStr != NULL);

    _utTraceLastCategory = category;
    _utTraceLastCtx = ctxOpt;
    _utTraceCount++;
    if (level == (int)SSF_TLS_TRACE_ERROR) _utTraceErrors++;
    _utTraceLastLevel = level;
    /* Is there another message character that fits the capture buffer? */
    while ((msgStr[n] != '\0') && (n < (sizeof(_utTraceLastMsg) - 1u)))
    {
        _utTraceLastMsg[n] = msgStr[n];
        n++;
    }
    _utTraceLastMsg[n] = '\0';
    if (_utTraceCount == 1u) memcpy(_utTraceFirstMsg, _utTraceLastMsg, n + 1u);
    if (_utContains(_utTraceLastMsg, "signature FAILED")) _utTraceSawSigFail = true;
    if (_utContains(_utTraceLastMsg, "certificate chain FAILED")) _utTraceSawChainFail = true;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if needleStr occurs in hayStr, else false.                                       */
/* --------------------------------------------------------------------------------------------- */
static bool _utContains(const char *hayStr, const char *needleStr)
{
    size_t i;
    size_t j;

    SSF_REQUIRE(hayStr != NULL);
    SSF_REQUIRE(needleStr != NULL);

    for (i = 0; hayStr[i] != '\0'; i++)
    {
        for (j = 0; (needleStr[j] != '\0') && (hayStr[i + j] != '\0') &&
                    (hayStr[i + j] == needleStr[j]); j++)
        {
        }
        if (needleStr[j] == '\0') return true;
    }
    return (needleStr[0] == '\0');
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true with *atOut set to the offset of the first pat in buf, else false if absent.     */
/* --------------------------------------------------------------------------------------------- */
static bool _utFind(const uint8_t *buf, uint32_t bufLen, const uint8_t *pat, uint32_t patLen,
                    uint32_t *atOut)
{
    uint32_t i;

    SSF_REQUIRE(buf != NULL);
    SSF_REQUIRE(pat != NULL);
    SSF_REQUIRE(patLen > 0u);
    SSF_REQUIRE(atOut != NULL);

    for (i = 0; (i + patLen) <= bufLen; i++)
    {
        if (memcmp(&buf[i], pat, patLen) == 0)
        {
            *atOut = i;
            return true;
        }
    }
    return false;
}

/* --------------------------------------------------------------------------------------------- */
/* Test-only CMS builder: Ed25519 signers, CMSAlgorithmProtection, over-limit counts, bad attrs  */
/* --------------------------------------------------------------------------------------------- */
static const uint8_t _utOidSignedData[] = {
    0x2Au, 0x86u, 0x48u, 0x86u, 0xF7u, 0x0Du, 0x01u, 0x07u, 0x02u
};
static const uint8_t _utOidSha512[] = {
    0x60u, 0x86u, 0x48u, 0x01u, 0x65u, 0x03u, 0x04u, 0x02u, 0x03u
};
static const uint8_t _utOidEcdsaSha384[] = {
    0x2Au, 0x86u, 0x48u, 0xCEu, 0x3Du, 0x04u, 0x03u, 0x03u
};
static const uint8_t _utOidEd25519[] = { 0x2Bu, 0x65u, 0x70u };
static const uint8_t _utOidEcPubKey[] = { 0x2Au, 0x86u, 0x48u, 0xCEu, 0x3Du, 0x02u, 0x01u };
/* AUDIT CMS-5: generated certificates use P-256 when it is enabled, else P-384 */
#if SSF_EC_CONFIG_ENABLE_P256 == 1
#define _UT_CURVE SSF_EC_CURVE_P256
#define _UT_PRIV_LEN (32u)
#define _UT_FIX_SIG_MIN (70u)
#define _UT_FIX_SIG_MAX (72u)
static const uint8_t _utOidCurve[] = { 0x2Au, 0x86u, 0x48u, 0xCEu, 0x3Du, 0x03u, 0x01u, 0x07u };
#else
#define _UT_CURVE SSF_EC_CURVE_P384
#define _UT_PRIV_LEN (48u)
#define _UT_FIX_SIG_MIN (100u)
#define _UT_FIX_SIG_MAX (104u)
static const uint8_t _utOidCurve[] = { 0x2Bu, 0x81u, 0x04u, 0x00u, 0x22u };
#endif /* SSF_EC_CONFIG_ENABLE_P256 */
static const uint8_t _utOidAttrContentType[] = {
    0x2Au, 0x86u, 0x48u, 0x86u, 0xF7u, 0x0Du, 0x01u, 0x09u, 0x03u
};
static const uint8_t _utOidAttrMessageDigest[] = {
    0x2Au, 0x86u, 0x48u, 0x86u, 0xF7u, 0x0Du, 0x01u, 0x09u, 0x04u
};
static const uint8_t _utOidAttrSigningTime[] = {
    0x2Au, 0x86u, 0x48u, 0x86u, 0xF7u, 0x0Du, 0x01u, 0x09u, 0x05u
};
static const uint8_t _utOidAttrAlgProt[] = {
    0x2Au, 0x86u, 0x48u, 0x86u, 0xF7u, 0x0Du, 0x01u, 0x09u, 0x34u
};
static const uint8_t _utOidAttrUnknown[] = {
    0x2Au, 0x86u, 0x48u, 0x86u, 0xF7u, 0x0Du, 0x01u, 0x09u, 0x0Fu
};
static const uint8_t _utOidOtherContent[] = {
    0x2Au, 0x86u, 0x48u, 0x86u, 0xF7u, 0x0Du, 0x01u, 0x07u, 0x05u
};
static const uint8_t _utDerNull[] = { 0x05u, 0x00u };

/* Everything the builder can vary; zero means the conforming default */
typedef struct
{
    bool ed25519;                       /* Ed25519 signer, else P-256 ECDSA */
    const uint8_t *priv;                /* P-256 private key or Ed25519 seed */
    const uint8_t *pub;                 /* Ed25519 public key, unused for ECDSA */
    const uint8_t *certDer;             /* signer certificate */
    uint32_t certDerLen;
    bool omitCert;                      /* leave the signer certificate out of the message */
    const uint8_t *extraDer[SSF_CMS_CONFIG_MAX_CERTS]; /* further certificates to embed */
    uint32_t extraDerLen[SSF_CMS_CONFIG_MAX_CERTS];
    uint8_t extraCount;
    bool taggedCertChoice;              /* add a [0]-tagged CertificateChoices entry */
    bool crls;                          /* add a crls [1] of crlsRaw, empty if NULL */
    const uint8_t *crlsRaw;
    uint32_t crlsRawLen;
    bool useSkid;                       /* identify the signer by SKID (version 3) */
    uint8_t siVersionOverride;          /* nonzero replaces the SignerInfo version */
    uint8_t sdVersion;                  /* zero means 1 */
    const uint8_t *digestOid;           /* SignerInfo digestAlgorithm, zero means SHA-256 */
    uint32_t digestOidLen;
    bool digestParamsBad;               /* INTEGER parameters on the digest algorithm */
    bool digestParamsNull;              /* DER NULL parameters on the digest algorithm */
    const uint8_t *setDigestOid;        /* digestAlgorithms entry when it should differ */
    uint32_t setDigestOidLen;
    uint8_t extraDigestAlgs;            /* dummy digestAlgorithms entries */
    const uint8_t *sigOid;              /* zero means ecdsa-with-SHA256 or id-Ed25519 */
    uint32_t sigOidLen;
    const uint8_t *eContentType;        /* zero means id-data */
    uint32_t eContentTypeLen;
    const uint8_t *content;
    uint32_t contentLen;
    bool attached;
    bool constructedEContent;           /* BER constructed OCTET STRING tag */
    bool noAttrs;                       /* omit signedAttrs */
    bool omitContentType;
    bool omitMessageDigest;
    bool dupContentType;
    const uint8_t *attrContentType;     /* content-type attribute value when it should differ */
    uint32_t attrContentTypeLen;
    bool wrongMessageDigest;
    bool signingTime;
    bool algProt;                       /* add CMSAlgorithmProtection */
    const uint8_t *apDigestOid;         /* zero means the SignerInfo digest algorithm */
    uint32_t apDigestOidLen;
    const uint8_t *apSigOid;            /* zero means the SignerInfo signature algorithm */
    uint32_t apSigOidLen;
    const uint8_t *apSigParams;
    uint32_t apSigParamsLen;
    const uint8_t *apDigestParams;      /* parameters on the protection's digestAlgorithm */
    uint32_t apDigestParamsLen;
    bool apOmitSig;                     /* leave out the [1] signatureAlgorithm */
    uint32_t padAttrLen;                /* add an unknown attribute carrying this many bytes */
    bool padAttrBadValue;               /* the unknown attribute's value a truncated TLV */
    const uint8_t *junkAfterAttrOid;    /* a NULL after this attribute's value SET */
    bool unsortedAttrs;                 /* signedAttrs in descending order, not DER's */
    bool unsignedAttrs;
    uint8_t signerCopies;               /* zero means 1 */
    uint8_t trailingSi;                 /* junk bytes appended inside the SignerInfo */
    bool wrongContentInfoOid;           /* ContentInfo names id-data instead of id-signedData */
    bool junkInCi;                      /* a NULL after the [0] inside the ContentInfo */
    bool junkInWrap;                    /* a NULL after SignedData inside the [0] */
    bool junkInEcont;                   /* a NULL after the OCTET STRING inside eContent [0] */
    bool noDigestAlgs;                  /* empty digestAlgorithms SET */
    bool noSigners;                     /* empty signerInfos SET */
    bool setDigestParamsBad;            /* INTEGER parameters on the digestAlgorithms entry */
    bool sidBadTag;                     /* SignerIdentifier is an OCTET STRING */
    bool skidEmpty;                     /* zero-length [0] subjectKeyIdentifier */
    bool emptySig;                      /* zero-length signature OCTET STRING */
    bool dupContentTypeValue;           /* two OIDs inside the content-type attribute's SET */
    bool dupSigningTime;                /* two signing-time attributes */
    bool dupAlgProt;                    /* two CMSAlgorithmProtection attributes */
    bool apMac;                         /* a trailing [2] macAlgorithm inside the protection */
    bool shortMessageDigest;            /* 20-byte message-digest attribute */
    bool longMessageDigest;             /* the right digest with one more byte after it */
    bool dupMessageDigest;              /* two message-digest attributes */
    bool dupMessageDigestValue;         /* two OCTET STRINGs inside the message-digest SET */
    bool dupSigningTimeValue;           /* two Times inside the signing-time attribute's SET */
    bool dupAlgProtValue;               /* two values inside the protection attribute's SET */
    bool junkInIas;                     /* a NULL after the serial in issuerAndSerialNumber */
    bool junkAfterEcont;                /* a NULL after the eContent [0] */
    bool junkInSd;                      /* a NULL after signerInfos inside SignedData */
    bool extraFirst;                    /* embed the further certificates before the signer's */
    const uint8_t *extraDigestOid;      /* dummy digestAlgorithms entries, zero means SHA-384 */
    uint32_t extraDigestOidLen;
    const uint8_t *rawDigestAlg;        /* a whole AlgorithmIdentifier added to digestAlgorithms */
    uint32_t rawDigestAlgLen;
    const uint8_t *rawSi;               /* a whole SignerInfo added to signerInfos */
    uint32_t rawSiLen;
    bool rawSiFirst;                    /* rawSi before the signers, not after them */
} _utCmsSpec_t;

/* --------------------------------------------------------------------------------------------- */
/* Returns true if an AlgorithmIdentifier is written to out with *wOut set, else false.          */
/* --------------------------------------------------------------------------------------------- */
static bool _utEncAlgId(uint8_t *out, uint32_t outSize, const uint8_t *oid, uint32_t oidLen,
                        const uint8_t *paramsOpt, uint32_t paramsLen, uint32_t *wOut)
{
    uint8_t tmp[64];
    uint32_t n;
    uint32_t w;

    SSF_REQUIRE(out != NULL);
    SSF_REQUIRE(oid != NULL);
    SSF_REQUIRE((paramsOpt != NULL) || (paramsLen == 0u));
    SSF_REQUIRE(wOut != NULL);

    if (!SSFASN1EncOIDRaw(tmp, sizeof(tmp), oid, oidLen, &w)) return false;
    n = w;
    if ((paramsLen + n) > sizeof(tmp)) return false;
    if (paramsLen > 0u) memcpy(&tmp[n], paramsOpt, paramsLen);
    n += paramsLen;
    return SSFASN1EncWrap(out, outSize, SSF_ASN1_TAG_SEQUENCE, tmp, n, wOut);
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if Attribute { type, SET { value } } is written to out with *wOut set.           */
/* --------------------------------------------------------------------------------------------- */
static const uint8_t *_utAttrJunkOid;   /* _utEncAttr appends a NULL to this attribute */
static bool _utEncAttr(uint8_t *out, uint32_t outSize, const uint8_t *typeOid, uint32_t typeOidLen,
                       const uint8_t *val, uint32_t valLen, uint32_t *wOut)
{
    static uint8_t tmp[SSF_CMS_CONFIG_MAX_DER_LEN];
    uint32_t n;
    uint32_t w;

    SSF_REQUIRE(out != NULL);
    SSF_REQUIRE(typeOid != NULL);
    SSF_REQUIRE(val != NULL);
    SSF_REQUIRE(wOut != NULL);

    if (!SSFASN1EncOIDRaw(tmp, sizeof(tmp), typeOid, typeOidLen, &w)) return false;
    n = w;
    if (!SSFASN1EncWrap(&tmp[n], sizeof(tmp) - n, SSF_ASN1_TAG_SET, val, valLen, &w)) return false;
    n += w;
    /* Junk wanted after this attribute's value SET (CMS-05)? */
    if (typeOid == _utAttrJunkOid)
    {
        /* Yes */
        if ((n + 2u) > sizeof(tmp)) return false;
        tmp[n++] = 0x05u;
        tmp[n++] = 0x00u;
    }
    return SSFASN1EncWrap(out, outSize, SSF_ASN1_TAG_SEQUENCE, tmp, n, wOut);
}

/* --------------------------------------------------------------------------------------------- */
/* Returns the digest algorithm the spec selects for the signer.                                 */
/* --------------------------------------------------------------------------------------------- */
static void _utSpecDigest(const _utCmsSpec_t *s, const uint8_t **oidOut, uint32_t *oidLenOut,
                          SSFCMSDigestAlg_t *algOut)
{
    SSF_REQUIRE(s != NULL);
    SSF_REQUIRE(oidOut != NULL);
    SSF_REQUIRE(oidLenOut != NULL);
    SSF_REQUIRE(algOut != NULL);

    /* Does the spec name the digest algorithm? */
    if (s->digestOid != NULL)
    {
        /* Yes, use it */
        *oidOut = s->digestOid;
        *oidLenOut = s->digestOidLen;
    }
    else if (s->ed25519)
    {
        /* No, Ed25519 signers default to SHA-512 */
        *oidOut = _utOidSha512;
        *oidLenOut = sizeof(_utOidSha512);
    }
    else
    {
        /* No, ECDSA signers default to SHA-256 */
        *oidOut = _utOidSha256;
        *oidLenOut = sizeof(_utOidSha256);
    }
    /* Which digest algorithm does the selected OID name? */
    if (_utSpanEq(*oidOut, *oidLenOut, _utOidSha384, sizeof(_utOidSha384)))
    {
        *algOut = SSF_CMS_DIGEST_SHA384;
    }
    else if (_utSpanEq(*oidOut, *oidLenOut, _utOidSha512, sizeof(_utOidSha512)))
    {
        *algOut = SSF_CMS_DIGEST_SHA512;
    }
    else *algOut = SSF_CMS_DIGEST_SHA256;
}

/* --------------------------------------------------------------------------------------------- */
/* Sorts the attributes in setInOut; ascending is the DER SET OF order (X.690 11.6).             */
/* --------------------------------------------------------------------------------------------- */
static void _utSortAttrs(uint8_t *setInOut, uint32_t setLen, bool descending)
{
    static uint8_t tmp[SSF_CMS_CONFIG_MAX_DER_LEN];
    SSFASN1Cursor_t cur;
    SSFASN1Cursor_t next;
    uint32_t first;
    uint32_t second;
    uint32_t len;
    int cmp;
    bool swapped;

    SSF_REQUIRE(setInOut != NULL);
    SSF_REQUIRE(setLen <= sizeof(tmp));

    /* Exchange neighbours out of order until a pass finds none */
    do
    {
        swapped = false;
        cur.buf = setInOut;
        cur.bufLen = setLen;
        while (!SSFASN1DecIsEmpty(&cur))
        {
            SSF_ASSERT(SSFASN1DecSkip(&cur, &next) == true);
            first = (uint32_t)(next.buf - cur.buf);
            /* Is this the last one? */
            if (SSFASN1DecIsEmpty(&next)) break;
            second = next.bufLen;
            SSF_ASSERT(SSFASN1DecSkip(&next, &next) == true);
            second -= next.bufLen;
            len = (first < second) ? first : second;
            cmp = memcmp(cur.buf, &cur.buf[first], len);
            /* Is it on the wrong side of the one after it? */
            if ((descending) ? (cmp < 0) : (cmp > 0))
            {
                /* Yes, exchange them */
                uint8_t *at = &setInOut[cur.buf - setInOut];

                memcpy(tmp, at, first);
                memmove(at, &at[first], second);
                memcpy(&at[second], tmp, first);
                swapped = true;
                first = second;
            }
            cur.bufLen -= first;
            cur.buf += first;
        }
    } while (swapped);
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if the signed attributes SET content is written to out with *wOut set.           */
/* --------------------------------------------------------------------------------------------- */
static bool _utEncAttrsContent(const _utCmsSpec_t *s, const uint8_t *digest, uint32_t digestLen,
                               uint8_t *out, uint32_t outSize, uint32_t *wOut)
{
    static uint8_t val[SSF_CMS_CONFIG_MAX_DER_LEN];     /* The limit test pads to the limit */
    static uint8_t pad[SSF_CMS_CONFIG_MAX_DER_LEN];
    static const uint8_t macAlg[] = { 0xA2u, 0x07u, 0x06u, 0x05u, 0x2Bu, 0x0Eu, 0x03u, 0x02u,
                                      0x1Au };
    uint8_t md[SSF_SHA2_512_BYTE_SIZE];
    const uint8_t *ct;
    uint32_t ctLen;
    const uint8_t *dOid;
    uint32_t dOidLen;
    const uint8_t *sOid;
    uint32_t sOidLen;
    SSFCMSDigestAlg_t alg;
    uint32_t pos = 0;
    uint32_t n;
    uint32_t w;
    uint8_t copies;
    uint8_t c;

    SSF_REQUIRE(s != NULL);
    SSF_REQUIRE(digest != NULL);
    SSF_REQUIRE(out != NULL);
    SSF_REQUIRE(wOut != NULL);

    _utAttrJunkOid = s->junkAfterAttrOid;

    /* content-type */
    ct = (s->attrContentType != NULL) ? s->attrContentType :
         ((s->eContentType != NULL) ? s->eContentType : _utOidData);
    ctLen = (s->attrContentType != NULL) ? s->attrContentTypeLen :
            ((s->eContentType != NULL) ? s->eContentTypeLen : sizeof(_utOidData));
    if (!s->omitContentType)
    {
        if (!SSFASN1EncOIDRaw(val, sizeof(val), ct, ctLen, &w)) return false;
        n = w;
        if (s->dupContentTypeValue)
        {
            if (!SSFASN1EncOIDRaw(&val[n], sizeof(val) - n, ct, ctLen, &w)) return false;
            n += w;
        }
        if (!_utEncAttr(&out[pos], outSize - pos, _utOidAttrContentType,
                        sizeof(_utOidAttrContentType), val, n, &w)) return false;
        pos += w;
        if (s->dupContentType)
        {
            if (!SSFASN1EncOIDRaw(val, sizeof(val), ct, ctLen, &w)) return false;
            if (!_utEncAttr(&out[pos], outSize - pos, _utOidAttrContentType,
                            sizeof(_utOidAttrContentType), val, w, &w)) return false;
            pos += w;
        }
    }

    /* signing-time, once or twice */
    copies = s->signingTime ? (s->dupSigningTime ? 2u : 1u) : 0u;
    for (c = 0; c < copies; c++)
    {
        if (!SSFASN1EncUTCTime(val, sizeof(val), 1795000000ull, &w)) return false;
        n = w;
        if (s->dupSigningTimeValue)
        {
            if (!SSFASN1EncUTCTime(&val[n], sizeof(val) - n, 1795000000ull, &w)) return false;
            n += w;
        }
        if (!_utEncAttr(&out[pos], outSize - pos, _utOidAttrSigningTime,
                        sizeof(_utOidAttrSigningTime), val, n, &w)) return false;
        pos += w;
    }

    /* CMSAlgorithmProtection { digestAlgorithm, signatureAlgorithm [1] IMPLICIT }, once or twice */
    copies = s->algProt ? (s->dupAlgProt ? 2u : 1u) : 0u;
    for (c = 0; c < copies; c++)
    {
        _utSpecDigest(s, &dOid, &dOidLen, &alg);
        if (s->apDigestOid != NULL)
        {
            dOid = s->apDigestOid;
            dOidLen = s->apDigestOidLen;
        }
        sOid = (s->apSigOid != NULL) ? s->apSigOid :
               ((s->sigOid != NULL) ? s->sigOid :
                (s->ed25519 ? _utOidEd25519 : _utOidEcdsaSha256));
        sOidLen = (s->apSigOid != NULL) ? s->apSigOidLen :
                  ((s->sigOid != NULL) ? s->sigOidLen :
                   (s->ed25519 ? sizeof(_utOidEd25519) : sizeof(_utOidEcdsaSha256)));
        if (!_utEncAlgId(pad, sizeof(pad), dOid, dOidLen, s->apDigestParams, s->apDigestParamsLen,
                         &w)) return false;
        n = w;
        if (!s->apOmitSig)
        {
            uint8_t inner[64];
            uint32_t m;

            if (!SSFASN1EncOIDRaw(inner, sizeof(inner), sOid, sOidLen, &m)) return false;
            if ((m + s->apSigParamsLen) > sizeof(inner)) return false;
            if (s->apSigParamsLen > 0u) memcpy(&inner[m], s->apSigParams, s->apSigParamsLen);
            m += s->apSigParamsLen;
            if (!SSFASN1EncWrap(&pad[n], sizeof(pad) - n, 0xA1u, inner, m, &w)) return false;
            n += w;
        }
        if (s->apMac)
        {
            memcpy(&pad[n], macAlg, sizeof(macAlg));
            n += (uint32_t)sizeof(macAlg);
        }
        if (!SSFASN1EncWrap(val, sizeof(val), SSF_ASN1_TAG_SEQUENCE, pad, n, &w)) return false;
        if (s->dupAlgProtValue)
        {
            uint32_t first = w;

            if (!SSFASN1EncWrap(&val[first], sizeof(val) - first, SSF_ASN1_TAG_SEQUENCE, pad, n,
                                &w)) return false;
            w += first;
        }
        if (!_utEncAttr(&out[pos], outSize - pos, _utOidAttrAlgProt, sizeof(_utOidAttrAlgProt),
                        val, w, &w)) return false;
        pos += w;
    }

    /* message-digest */
    if (!s->omitMessageDigest)
    {
        memcpy(md, digest, digestLen);
        if (s->wrongMessageDigest) md[0] ^= 0x01u;
        if (s->shortMessageDigest) digestLen = 20u;
        if (s->longMessageDigest)
        {
            if (digestLen >= sizeof(md)) return false;
            md[digestLen] = 0x00u;
            digestLen++;
        }
        if (!SSFASN1EncOctetString(val, sizeof(val), md, digestLen, &w)) return false;
        n = w;
        if (s->dupMessageDigestValue)
        {
            if (!SSFASN1EncOctetString(&val[n], sizeof(val) - n, md, digestLen, &w)) return false;
            n += w;
        }
        copies = s->dupMessageDigest ? 2u : 1u;
        for (c = 0; c < copies; c++)
        {
            if (!_utEncAttr(&out[pos], outSize - pos, _utOidAttrMessageDigest,
                            sizeof(_utOidAttrMessageDigest), val, n, &w)) return false;
            pos += w;
        }
    }

    /* An unknown attribute of a chosen size, to grow the set past the configured limit */
    if (s->padAttrLen > 0u)
    {
        if (s->padAttrLen > sizeof(pad)) return false;
        memset(pad, 0x41u, s->padAttrLen);
        if (!SSFASN1EncOctetString(val, sizeof(val), pad, s->padAttrLen, &w)) return false;
        /* A value that is not one whole TLV: its length claims one byte more (CMS-05) */
        if (s->padAttrBadValue)
        {
            SSF_ASSERT((s->padAttrLen < 0x80u) && (w == (2u + s->padAttrLen)));
            val[1] = (uint8_t)(val[1] + 1u);
        }
        if (!_utEncAttr(&out[pos], outSize - pos, _utOidAttrUnknown, sizeof(_utOidAttrUnknown),
                        val, w, &w)) return false;
        pos += w;
    }
    _utAttrJunkOid = NULL;
    _utSortAttrs(out, pos, s->unsortedAttrs);
    *wOut = pos;
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if the spec's SignedData is built into out as a ContentInfo with *lenOut set.    */
/* --------------------------------------------------------------------------------------------- */
static bool _utBuildCms(const _utCmsSpec_t *s, uint8_t *out, uint32_t outSize, uint32_t *lenOut)
{
    static uint8_t attrs[SSF_CMS_CONFIG_MAX_DER_LEN];
    static uint8_t signedBytes[SSF_CMS_CONFIG_MAX_DER_LEN + 4u];
    static uint8_t si[SSF_CMS_CONFIG_MAX_DER_LEN + 600u];
    static uint8_t sis[SSF_CMS_CONFIG_MAX_DER_LEN + 700u];
    static uint8_t certs[5000];
    static uint8_t sd[SSF_CMS_CONFIG_MAX_DER_LEN + 1400u];
    static uint8_t wrap[SSF_CMS_CONFIG_MAX_DER_LEN + 1408u];
    uint8_t tmp[160];
    uint8_t tmp2[80];
    uint8_t digest[SSF_SHA2_512_BYTE_SIZE];
    uint8_t hash[SSF_SHA2_512_BYTE_SIZE];
    uint8_t sig[SSF_ECDSA_MAX_SIG_SIZE];
    size_t sigLen;
    SSFX509Cert_t cert;
    SSFCMSDigestAlg_t alg;
    const uint8_t *dOid;
    uint32_t dOidLen;
    const uint8_t *sOid;
    uint32_t sOidLen;
    const uint8_t *ct;
    uint32_t ctLen;
    const uint8_t *signedPtr;
    uint32_t signedLen;
    uint32_t attrsLen = 0;
    uint32_t digestLen;
    uint32_t pos;
    uint32_t n;
    uint32_t w;
    uint8_t i;
    uint8_t copies;

    SSF_REQUIRE(s != NULL);
    SSF_REQUIRE(s->priv != NULL);
    SSF_REQUIRE(s->certDer != NULL);
    SSF_REQUIRE(s->content != NULL);
    SSF_REQUIRE(out != NULL);
    SSF_REQUIRE(lenOut != NULL);

    *lenOut = 0;
    if (!SSFX509Parse(s->certDer, s->certDerLen, &cert)) return false;
    _utSpecDigest(s, &dOid, &dOidLen, &alg);
    sOid = (s->sigOid != NULL) ? s->sigOid : (s->ed25519 ? _utOidEd25519 : _utOidEcdsaSha256);
    sOidLen = (s->sigOid != NULL) ? s->sigOidLen :
              (s->ed25519 ? sizeof(_utOidEd25519) : sizeof(_utOidEcdsaSha256));
    ct = (s->eContentType != NULL) ? s->eContentType : _utOidData;
    ctLen = (s->eContentType != NULL) ? s->eContentTypeLen : sizeof(_utOidData);

    /* Which digest algorithm covers the content? */
    if (alg == SSF_CMS_DIGEST_SHA384)
    {
        digestLen = SSF_SHA2_384_BYTE_SIZE;
        SSFSHA384(s->content, s->contentLen, digest, digestLen);
    }
    else if (alg == SSF_CMS_DIGEST_SHA512)
    {
        digestLen = SSF_SHA2_512_BYTE_SIZE;
        SSFSHA512(s->content, s->contentLen, digest, digestLen);
    }
    else
    {
        digestLen = SSF_SHA2_256_BYTE_SIZE;
        SSFSHA256(s->content, s->contentLen, digest, digestLen);
    }

    /* Does the signature cover signed attributes rather than the content itself? */
    if (!s->noAttrs)
    {
        /* Yes, sign the DER SET OF the attributes */
        if (!_utEncAttrsContent(s, digest, digestLen, attrs, sizeof(attrs), &attrsLen))
        {
            return false;
        }
        if (!SSFASN1EncWrap(signedBytes, sizeof(signedBytes), SSF_ASN1_TAG_SET, attrs, attrsLen,
                            &w)) return false;
        signedPtr = signedBytes;
        signedLen = w;
    }
    else
    {
        /* No, sign the content directly */
        signedPtr = s->content;
        signedLen = s->contentLen;
    }

    /* Is the signer Ed25519? */
    if (s->ed25519)
    {
        /* Yes, sign the bytes directly */
        SSF_REQUIRE(s->pub != NULL);
        if (!SSFEd25519Sign(s->priv, s->pub, signedPtr, signedLen, sig)) return false;
        sigLen = SSF_ED25519_SIG_SIZE;
    }
    else
    {
        /* No, ECDSA signs the hash its signature algorithm names: SHA-384, else SHA-256 */
        if (_utSpanEq(sOid, sOidLen, _utOidEcdsaSha384, sizeof(_utOidEcdsaSha384)))
        {
            SSFSHA384(signedPtr, signedLen, hash, SSF_SHA2_384_BYTE_SIZE);
            if (!_SSFECDSAUTSign(_UT_CURVE, s->priv, _UT_PRIV_LEN, hash, SSF_SHA2_384_BYTE_SIZE,
                                 sig, sizeof(sig), &sigLen)) return false;
        }
        else
        {
            SSFSHA256(signedPtr, signedLen, hash, SSF_SHA2_256_BYTE_SIZE);
            if (!_SSFECDSAUTSign(_UT_CURVE, s->priv, _UT_PRIV_LEN, hash, SSF_SHA2_256_BYTE_SIZE,
                                 sig, sizeof(sig), &sigLen)) return false;
        }
    }

    /* SignerInfo */
    pos = 0;
    if (!SSFASN1EncIntU64(&si[pos], sizeof(si) - pos,
                          (s->siVersionOverride != 0u) ? s->siVersionOverride :
                          (s->useSkid ? 3u : 1u), &w)) return false;
    pos += w;
    /* Which SignerIdentifier form does the spec select? */
    if (s->sidBadTag)
    {
        if (!SSFASN1EncOctetString(&si[pos], sizeof(si) - pos, cert.skid, cert.skidLen, &w))
        {
            return false;
        }
        pos += w;
    }
    else if (s->useSkid)
    {
        if (!SSFASN1EncWrap(&si[pos], sizeof(si) - pos, 0x80u, cert.skid,
                            s->skidEmpty ? 0u : cert.skidLen, &w))
        {
            return false;
        }
        pos += w;
    }
    else
    {
        if ((cert.issuer.rawLen + 26u) > sizeof(tmp)) return false;
        memcpy(tmp, cert.issuer.raw, cert.issuer.rawLen);
        n = cert.issuer.rawLen;
        if (!SSFASN1EncInt(&tmp[n], sizeof(tmp) - n, cert.serial, cert.serialLen, &w)) return false;
        n += w;
        if (s->junkInIas)
        {
            memcpy(&tmp[n], _utDerNull, sizeof(_utDerNull));
            n += (uint32_t)sizeof(_utDerNull);
        }
        if (!SSFASN1EncWrap(&si[pos], sizeof(si) - pos, SSF_ASN1_TAG_SEQUENCE, tmp, n, &w))
        {
            return false;
        }
        pos += w;
    }
    /* Does the digest algorithm carry invalid parameters? */
    if (s->digestParamsBad)
    {
        /* Yes, add an INTEGER as its parameters */
        if (!SSFASN1EncIntU64(tmp2, sizeof(tmp2), 7u, &w)) return false;
        if (!_utEncAlgId(&si[pos], sizeof(si) - pos, dOid, dOidLen, tmp2, w, &w)) return false;
    }
    else if (s->digestParamsNull)
    {
        /* No, NULL ones */
        if (!_utEncAlgId(&si[pos], sizeof(si) - pos, dOid, dOidLen, _utDerNull,
                         sizeof(_utDerNull), &w)) return false;
    }
    else
    {
        /* No, leave the parameters absent */
        if (!_utEncAlgId(&si[pos], sizeof(si) - pos, dOid, dOidLen, NULL, 0u, &w)) return false;
    }
    pos += w;
    if (!s->noAttrs)
    {
        if (!SSFASN1EncWrap(&si[pos], sizeof(si) - pos, 0xA0u, attrs, attrsLen, &w)) return false;
        pos += w;
    }
    if (!_utEncAlgId(&si[pos], sizeof(si) - pos, sOid, sOidLen, NULL, 0u, &w)) return false;
    pos += w;
    if (!SSFASN1EncOctetString(&si[pos], sizeof(si) - pos, sig, s->emptySig ? 0u : (uint32_t)sigLen,
                               &w)) return false;
    pos += w;
    if (s->unsignedAttrs)
    {
        if (!SSFASN1EncOctetString(tmp2, sizeof(tmp2), (const uint8_t *)"ts", 2u, &w)) return false;
        if (!_utEncAttr(tmp, sizeof(tmp), _utOidAttrUnknown, sizeof(_utOidAttrUnknown), tmp2, w,
                        &w)) return false;
        if (!SSFASN1EncWrap(&si[pos], sizeof(si) - pos, 0xA1u, tmp, w, &w)) return false;
        pos += w;
    }
    for (i = 0; i < s->trailingSi; i++)
    {
        si[pos++] = 0x00u;
    }

    /* signerInfos SET OF, with the SignerInfo repeated as requested */
    n = 0;
    copies = (s->signerCopies == 0u) ? 1u : s->signerCopies;
    for (i = 0; i < copies; i++)
    {
        if (!SSFASN1EncWrap(&sis[n], sizeof(sis) - n, SSF_ASN1_TAG_SEQUENCE, si, pos, &w))
        {
            return false;
        }
        n += w;
    }

    /* SignedData content; version per RFC 5652 5.1 unless overridden: 3 with a version 3   */
    /* SignerInfo or an eContentType other than id-data, else 1                            */
    pos = 0;
    {
        uint8_t ver = s->sdVersion;
        uint8_t siVer = (s->siVersionOverride != 0u) ? s->siVersionOverride :
                        (s->useSkid ? 3u : 1u);
        bool isData = (s->eContentType == NULL) ||
                      ((s->eContentTypeLen == sizeof(_utOidData)) &&
                       (memcmp(s->eContentType, _utOidData, sizeof(_utOidData)) == 0));

        if (ver == 0u) ver = ((siVer == 3u) || (!isData)) ? 3u : 1u;
        if (!SSFASN1EncIntU64(&sd[pos], sizeof(sd) - pos, ver, &w)) return false;
    }
    pos += w;
    {
        static uint8_t algs[200];
        uint32_t a = 0;

        /* Which digestAlgorithms entry does the spec select? */
        if (s->setDigestParamsBad)
        {
            if (!SSFASN1EncIntU64(tmp2, sizeof(tmp2), 7u, &w)) return false;
            if (!_utEncAlgId(&algs[a], sizeof(algs) - a, dOid, dOidLen, tmp2, w, &w)) return false;
        }
        else if (!s->noDigestAlgs)
        {
            if (!_utEncAlgId(&algs[a], sizeof(algs) - a,
                             (s->setDigestOid != NULL) ? s->setDigestOid : dOid,
                             (s->setDigestOid != NULL) ? s->setDigestOidLen : dOidLen, NULL, 0u,
                             &w)) return false;
        }
        else w = 0;
        a += w;
        for (i = 0; i < s->extraDigestAlgs; i++)
        {
            if (!_utEncAlgId(&algs[a], sizeof(algs) - a,
                             (s->extraDigestOid != NULL) ? s->extraDigestOid : _utOidSha384,
                             (s->extraDigestOid != NULL) ? s->extraDigestOidLen :
                                                           (uint32_t)sizeof(_utOidSha384),
                             NULL, 0u, &w)) return false;
            a += w;
        }
        if (s->rawDigestAlg != NULL)
        {
            if ((a + s->rawDigestAlgLen) > sizeof(algs)) return false;
            memcpy(&algs[a], s->rawDigestAlg, s->rawDigestAlgLen);
            a += s->rawDigestAlgLen;
        }
        if (!SSFASN1EncWrap(&sd[pos], sizeof(sd) - pos, SSF_ASN1_TAG_SET, algs, a, &w))
        {
            return false;
        }
        pos += w;
    }
    {
        static uint8_t eci[1200];
        uint32_t e;

        if (!SSFASN1EncOIDRaw(eci, sizeof(eci), ct, ctLen, &w)) return false;
        e = w;
        if (s->attached)
        {
            static uint8_t oct[1100];

            if (!SSFASN1EncWrap(oct, sizeof(oct),
                                s->constructedEContent ? 0x24u : SSF_ASN1_TAG_OCTET_STRING,
                                s->content, s->contentLen, &w)) return false;
            if (s->junkInEcont)
            {
                memcpy(&oct[w], _utDerNull, sizeof(_utDerNull));
                w += (uint32_t)sizeof(_utDerNull);
            }
            if (!SSFASN1EncWrap(&eci[e], sizeof(eci) - e, 0xA0u, oct, w, &w)) return false;
            e += w;
            if (s->junkAfterEcont)
            {
                memcpy(&eci[e], _utDerNull, sizeof(_utDerNull));
                e += (uint32_t)sizeof(_utDerNull);
            }
        }
        if (!SSFASN1EncWrap(&sd[pos], sizeof(sd) - pos, SSF_ASN1_TAG_SEQUENCE, eci, e, &w))
        {
            return false;
        }
        pos += w;
    }
    n = 0;
    if (s->taggedCertChoice)
    {
        if (!SSFASN1EncWrap(&certs[n], sizeof(certs) - n, 0xA0u, _utDerNull, sizeof(_utDerNull),
                            &w)) return false;
        n += w;
    }
    if ((!s->omitCert) && (!s->extraFirst))
    {
        if ((n + s->certDerLen) > sizeof(certs)) return false;
        memcpy(&certs[n], s->certDer, s->certDerLen);
        n += s->certDerLen;
    }
    for (i = 0; i < s->extraCount; i++)
    {
        if ((n + s->extraDerLen[i]) > sizeof(certs)) return false;
        memcpy(&certs[n], s->extraDer[i], s->extraDerLen[i]);
        n += s->extraDerLen[i];
    }
    if ((!s->omitCert) && (s->extraFirst))
    {
        if ((n + s->certDerLen) > sizeof(certs)) return false;
        memcpy(&certs[n], s->certDer, s->certDerLen);
        n += s->certDerLen;
    }
    if (n > 0u)
    {
        if (!SSFASN1EncWrap(&sd[pos], sizeof(sd) - pos, 0xA0u, certs, n, &w)) return false;
        pos += w;
    }
    if (s->crls)
    {
        if (!SSFASN1EncWrap(&sd[pos], sizeof(sd) - pos, 0xA1u, s->crlsRaw, s->crlsRawLen,
                            &w)) return false;
        pos += w;
    }
    n = 0;
    copies = s->noSigners ? 0u : ((s->signerCopies == 0u) ? 1u : s->signerCopies);
    {
        uint32_t sisLen = 0;

        for (i = 0; i < copies; i++)
        {
            uint16_t t;
            const uint8_t *v;
            uint32_t vl;
            SSFASN1Cursor_t c = { &sis[sisLen], sizeof(sis) - sisLen };
            SSFASN1Cursor_t nx;

            if (!SSFASN1DecGetTLV(&c, &t, &v, &vl, &nx)) return false;
            sisLen += (uint32_t)(nx.buf - c.buf);
        }
        if (s->rawSi != NULL)
        {
            uint32_t at = s->rawSiFirst ? 0u : sisLen;

            if ((sisLen + s->rawSiLen) > sizeof(sis)) return false;
            memmove(&sis[at + s->rawSiLen], &sis[at], sisLen - at);
            memcpy(&sis[at], s->rawSi, s->rawSiLen);
            sisLen += s->rawSiLen;
        }
        if (!SSFASN1EncWrap(&sd[pos], sizeof(sd) - pos, SSF_ASN1_TAG_SET, sis, sisLen, &w))
        {
            return false;
        }
        pos += w;
        if (s->junkInSd)
        {
            memcpy(&sd[pos], _utDerNull, sizeof(_utDerNull));
            pos += (uint32_t)sizeof(_utDerNull);
        }
    }

    /* ContentInfo */
    if (!SSFASN1EncWrap(wrap, sizeof(wrap), SSF_ASN1_TAG_SEQUENCE, sd, pos, &w)) return false;
    if (s->junkInWrap)
    {
        memcpy(&wrap[w], _utDerNull, sizeof(_utDerNull));
        w += (uint32_t)sizeof(_utDerNull);
    }
    if (!SSFASN1EncWrap(sd, sizeof(sd), 0xA0u, wrap, w, &w)) return false;
    n = w;
    if (s->junkInCi)
    {
        memcpy(&sd[n], _utDerNull, sizeof(_utDerNull));
        n += (uint32_t)sizeof(_utDerNull);
    }
    ct = s->wrongContentInfoOid ? _utOidData : _utOidSignedData;
    ctLen = s->wrongContentInfoOid ? (uint32_t)sizeof(_utOidData) :
                                     (uint32_t)sizeof(_utOidSignedData);
    if (!SSFASN1EncOIDRaw(wrap, sizeof(wrap), ct, ctLen, &w)) return false;
    if ((w + n) > sizeof(wrap)) return false;
    memcpy(&wrap[w], sd, n);
    n += w;
    return SSFASN1EncWrap(out, outSize, SSF_ASN1_TAG_SEQUENCE, wrap, n, lenOut);
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if a certificate for a fresh key is built, self-signed or P-256 issued by a CA.  */
/* --------------------------------------------------------------------------------------------- */
/* EKU extension value (pre-encoded SEQUENCE) put in the next non-CA certificates; NULL for none */
static const uint8_t *_utLeafEku;
static uint32_t _utLeafEkuLen;

static bool _utMakeCert(bool ed25519, bool isCA, const char *cnStr, const char *issuerCnStrOpt,
                        const uint8_t *issuerPrivOpt, uint8_t *priv, uint8_t *pub, uint8_t *out,
                        uint32_t outSize, uint32_t *lenOut)
{
    static uint8_t tbs[SSF_X509_CONFIG_MAX_CERT_SIZE];
    static const uint8_t skid[20] = { 0x5Au, 0x01u, 0x02u, 0x03u, 0x04u, 0x05u, 0x06u, 0x07u,
                                      0x08u, 0x09u, 0x0Au, 0x0Bu, 0x0Cu, 0x0Du, 0x0Eu, 0x0Fu,
                                      0x10u, 0x11u, 0x12u, 0x13u };
    uint8_t serial[] = { 0x42u };
    uint8_t hash[SSF_SHA2_256_BYTE_SIZE];
    uint8_t sig[SSF_ECDSA_MAX_SIG_SIZE];
    size_t sigLen;
    size_t pubLen;
    SSFX509GenParams_t p;
    uint32_t tbsLen;

    SSF_REQUIRE(cnStr != NULL);
    SSF_REQUIRE((issuerCnStrOpt == NULL) == (issuerPrivOpt == NULL));
    SSF_REQUIRE((!ed25519) || (issuerPrivOpt == NULL));
    SSF_REQUIRE(priv != NULL);
    SSF_REQUIRE(pub != NULL);
    SSF_REQUIRE(out != NULL);
    SSF_REQUIRE(lenOut != NULL);

    *lenOut = 0;
    memset(&p, 0, sizeof(p));
    p.version = 2u;
    p.serial = serial;
    p.serialLen = sizeof(serial);
    p.issuer.cn = (issuerCnStrOpt != NULL) ? issuerCnStrOpt : cnStr;
    p.subject.cn = cnStr;
    p.notBefore = 1700000000ull;
    p.notAfter = 2000000000ull;
    p.pathLenConstraint = -1;
    p.addBasicConstraints = true;
    p.isCA = isCA;
    p.addKeyUsage = true;
    p.keyUsageBits = isCA ? SSF_X509_KU_KEY_CERT_SIGN : SSF_X509_KU_DIGITAL_SIGNATURE;
    p.skid = skid;
    p.skidLen = sizeof(skid);
    /* Does the test want an Extended Key Usage on this leaf? */
    if ((!isCA) && (_utLeafEku != NULL))
    {
        /* Yes */
        static const uint8_t ekuOid[] = { 0x55u, 0x1Du, 0x25u };

        p.addRawExt = true;
        p.rawExtOid = ekuOid;
        p.rawExtOidLen = sizeof(ekuOid);
        p.rawExtValue = _utLeafEku;
        p.rawExtValueLen = _utLeafEkuLen;
    }
    /* Is the certificate key Ed25519? */
    if (ed25519)
    {
        /* Yes, self-sign with Ed25519 */
        if (!SSFEd25519KeyGen(priv, pub)) return false;
        p.sigAlgOidRaw = _utOidEd25519;
        p.sigAlgOidRawLen = sizeof(_utOidEd25519);
        p.pubKeyAlgOidRaw = _utOidEd25519;
        p.pubKeyAlgOidRawLen = sizeof(_utOidEd25519);
        p.pubKey = pub;
        p.pubKeyLen = SSF_ED25519_PUB_KEY_SIZE;
        if (!SSFX509EncodeTBS(tbs, sizeof(tbs), &p, &tbsLen)) return false;
        if (!SSFEd25519Sign(priv, pub, tbs, tbsLen, sig)) return false;
        sigLen = SSF_ED25519_SIG_SIZE;
    }
    else
    {
        /* No, sign with ECDSA by the issuer or self */
        if (!SSFECDSAKeyGen(_UT_CURVE, priv, SSF_ECDSA_MAX_PRIV_KEY_SIZE, pub,
                            SSF_ECDSA_MAX_PUB_KEY_SIZE, &pubLen)) return false;
        p.sigAlgOidRaw = _utOidEcdsaSha256;
        p.sigAlgOidRawLen = sizeof(_utOidEcdsaSha256);
        p.pubKeyAlgOidRaw = _utOidEcPubKey;
        p.pubKeyAlgOidRawLen = sizeof(_utOidEcPubKey);
        p.ecCurveOidRaw = _utOidCurve;
        p.ecCurveOidRawLen = sizeof(_utOidCurve);
        p.pubKey = pub;
        p.pubKeyLen = (uint32_t)pubLen;
        if (!SSFX509EncodeTBS(tbs, sizeof(tbs), &p, &tbsLen)) return false;
        SSFSHA256(tbs, tbsLen, hash, sizeof(hash));
        if (!_SSFECDSAUTSign(_UT_CURVE, (issuerPrivOpt != NULL) ? issuerPrivOpt : priv,
                             _UT_PRIV_LEN, hash, sizeof(hash), sig, sizeof(sig),
                             &sigLen)) return false;
    }
    return SSFX509EncodeCert(out, outSize, &p, sig, (uint32_t)sigLen, lenOut);
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if a self-signed signer certificate for a fresh key is built with *lenOut set.   */
/* --------------------------------------------------------------------------------------------- */
static bool _utMakeSigner(bool ed25519, const char *cnStr, uint8_t *priv, uint8_t *pub,
                          uint8_t *out, uint32_t outSize, uint32_t *lenOut)
{
    SSF_REQUIRE(cnStr != NULL);
    SSF_REQUIRE(priv != NULL);
    SSF_REQUIRE(pub != NULL);
    SSF_REQUIRE(out != NULL);
    SSF_REQUIRE(lenOut != NULL);

    return _utMakeCert(ed25519, false, cnStr, NULL, NULL, priv, pub, out, outSize, lenOut);
}

/* --------------------------------------------------------------------------------------------- */
/* Production-shape firmware signatures: root -> signing CA (anchor) -> master CA -> leaf.       */
/* --------------------------------------------------------------------------------------------- */
#define _UT_GEN_CHAINS (100u)
#define _UT_GEN_CERT_SIZE (1024u)
#define _UT_GEN_UTC_LIMIT (2524608000ull)
#define _UT_GEN_DAY (86400ull)
#define _UT_GEN_PROFILE_ROOT (0u)
#define _UT_GEN_PROFILE_CA (1u)
#define _UT_GEN_PROFILE_LEAF (2u)

static const uint8_t _utOidNameO[] = { 0x55u, 0x04u, 0x0Au };
static const uint8_t _utOidNameOU[] = { 0x55u, 0x04u, 0x0Bu };
static const uint8_t _utOidNameCN[] = { 0x55u, 0x04u, 0x03u };
static const uint8_t _utOidNameSerial[] = { 0x55u, 0x04u, 0x05u };
static const uint8_t _utOidExtKU[] = { 0x55u, 0x1Du, 0x0Fu };
static const uint8_t _utOidExtCP[] = { 0x55u, 0x1Du, 0x20u };
static const uint8_t _utOidExtBC[] = { 0x55u, 0x1Du, 0x13u };
static const uint8_t _utOidExtSKID[] = { 0x55u, 0x1Du, 0x0Eu };
static const uint8_t _utOidExtAKID[] = { 0x55u, 0x1Du, 0x23u };
static const uint8_t _utOidExtCRLDP[] = { 0x55u, 0x1Du, 0x1Fu };
static const uint8_t _utOidExtAIA[] = { 0x2Bu, 0x06u, 0x01u, 0x05u, 0x05u, 0x07u, 0x01u, 0x01u };
static const uint8_t _utOidCaIssuers[] = { 0x2Bu, 0x06u, 0x01u, 0x05u, 0x05u, 0x07u, 0x30u, 0x02u };
static const uint8_t _utOidAnyPolicy[] = { 0x55u, 0x1Du, 0x20u, 0x00u };
static const uint8_t _utOidTestPolicy[] = {
    0x2Bu, 0x06u, 0x01u, 0x04u, 0x01u, 0x86u, 0x8Du, 0x1Fu, 0x01u, 0x01u };
static const uint8_t _utOidAttrTstToken[] = {
    0x2Au, 0x86u, 0x48u, 0x86u, 0xF7u, 0x0Du, 0x01u, 0x09u, 0x10u, 0x02u, 0x0Eu };
static const uint8_t _utOidTstInfo[] = {
    0x2Au, 0x86u, 0x48u, 0x86u, 0xF7u, 0x0Du, 0x01u, 0x09u, 0x10u, 0x01u, 0x04u };

/* Private key of the unit test's own root CA, on the generated certificates' curve */
#if SSF_EC_CONFIG_ENABLE_P256 == 1
static const uint8_t _utGenRootPriv[32] = {
    0x81u, 0x07u, 0x6Du, 0xB6u, 0xE7u, 0xDEu, 0x01u, 0xECu, 0xCFu, 0xD9u, 0xB8u, 0x99u, 0xB9u,
    0x29u, 0x0Au, 0x26u, 0x82u, 0x11u, 0x5Eu, 0xBBu, 0xE4u, 0x2Eu, 0x12u, 0x81u, 0x58u, 0x80u,
    0x71u, 0x2Au, 0x58u, 0xA5u, 0x20u, 0xFBu };
#else
static const uint8_t _utGenRootPriv[48] = {
    0x81u, 0x07u, 0x6Du, 0xB6u, 0xE7u, 0xDEu, 0x01u, 0xECu, 0xCFu, 0xD9u, 0xB8u, 0x99u, 0xB9u,
    0x29u, 0x0Au, 0x26u, 0x82u, 0x11u, 0x5Eu, 0xBBu, 0xE4u, 0x2Eu, 0x12u, 0x81u, 0x58u, 0x80u,
    0x71u, 0x2Au, 0x58u, 0xA5u, 0x20u, 0xFBu, 0x3Cu, 0x5Au, 0x96u, 0x0Fu, 0x27u, 0xE4u, 0x48u,
    0xB1u, 0x6Du, 0x93u, 0x05u, 0xC8u, 0x7Au, 0x1Eu, 0xD2u, 0x44u };
#endif /* SSF_EC_CONFIG_ENABLE_P256 */

/* One AttributeTypeAndValue of a Name, in encoding order */
typedef struct
{
    const uint8_t *oid;
    uint32_t oidLen;
    uint16_t strTag;
    const char *valStr;
} _utGenRdn_t;

/* One generated certificate and its key */
typedef struct
{
    uint8_t profile;
    const _utGenRdn_t *subject;
    uint8_t subjectLen;
    int8_t pathLen;
    const char *crlUrlStr;
    const char *aiaUrlStr;
    uint8_t serial[20];
    uint8_t serialLen;
    uint64_t notBefore;
    uint64_t notAfter;
    uint8_t priv[SSF_ECDSA_MAX_PRIV_KEY_SIZE];
    uint8_t pub[SSF_ECDSA_MAX_PUB_KEY_SIZE];
    uint32_t pubLen;
    uint8_t skid[SSF_SHA1_HASH_SIZE];
    uint8_t der[_UT_GEN_CERT_SIZE];
    uint32_t derLen;
} _utGenCert_t;

/* --------------------------------------------------------------------------------------------- */
/* Fills out with outLen bytes from the deterministic generator.                                 */
/* --------------------------------------------------------------------------------------------- */
static void _utGenRandom(SSFPRNGContext_t *prng, uint8_t *out, uint32_t outLen)
{
    uint32_t n;

    SSF_REQUIRE(prng != NULL);
    SSF_REQUIRE(out != NULL);

    while (outLen > 0u)
    {
        n = (outLen > SSF_PRNG_RANDOM_MAX_SIZE) ? SSF_PRNG_RANDOM_MAX_SIZE : outLen;
        SSFPRNGGetRandom(prng, out, n);
        out += n;
        outLen -= n;
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Returns a value in [0, range) from the deterministic generator.                               */
/* --------------------------------------------------------------------------------------------- */
static uint64_t _utGenRange(SSFPRNGContext_t *prng, uint64_t range)
{
    uint8_t r[8];
    uint64_t v = 0;
    uint8_t i;

    SSF_REQUIRE(prng != NULL);
    SSF_REQUIRE(range > 0u);

    _utGenRandom(prng, r, sizeof(r));
    for (i = 0; i < sizeof(r); i++) v = (v << 8) | r[i];
    return v % range;
}

/* --------------------------------------------------------------------------------------------- */
/* Gives c a P-256 key, from privOpt or the generator, and its RFC 5280 method 1 SKID.           */
/* --------------------------------------------------------------------------------------------- */
static void _utGenKey(SSFPRNGContext_t *prng, const uint8_t *privOpt, _utGenCert_t *c)
{
    size_t pubLen = 0;
    bool ok = false;
    uint8_t tries;

    SSF_REQUIRE(prng != NULL);
    SSF_REQUIRE(c != NULL);

    for (tries = 0; (tries < 8u) && (!ok); tries++)
    {
        /* Is the private key supplied? */
        if (privOpt != NULL) memcpy(c->priv, privOpt, _UT_PRIV_LEN);
        else _utGenRandom(prng, c->priv, _UT_PRIV_LEN);
        ok = SSFECDSAPubKeyFromPrivKey(_UT_CURVE, c->priv, _UT_PRIV_LEN, c->pub, sizeof(c->pub),
                                       &pubLen);
    }
    SSF_ASSERT(ok);
    c->pubLen = (uint32_t)pubLen;
    SSFSHA1(c->pub, c->pubLen, c->skid);
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if the Name for rdn[0..rdnLen) is written to out with *wOut set.                 */
/* --------------------------------------------------------------------------------------------- */
static bool _utGenEncName(const _utGenRdn_t *rdn, uint8_t rdnLen, uint8_t *out, uint32_t outSize,
                          uint32_t *wOut)
{
    uint8_t seq[256];
    uint8_t atv[96];
    uint8_t set[112];
    uint32_t n = 0;
    uint32_t m;
    uint32_t w;
    uint8_t i;

    SSF_REQUIRE(rdn != NULL);
    SSF_REQUIRE(out != NULL);
    SSF_REQUIRE(wOut != NULL);

    for (i = 0; i < rdnLen; i++)
    {
        if (!SSFASN1EncOIDRaw(atv, sizeof(atv), rdn[i].oid, rdn[i].oidLen, &w)) return false;
        m = w;
        if (!SSFASN1EncString(&atv[m], sizeof(atv) - m, rdn[i].strTag,
                              (const uint8_t *)rdn[i].valStr, (uint32_t)strlen(rdn[i].valStr),
                              &w)) return false;
        m += w;
        if (!SSFASN1EncWrap(set, sizeof(set), SSF_ASN1_TAG_SEQUENCE, atv, m, &w)) return false;
        if (!SSFASN1EncWrap(&seq[n], sizeof(seq) - n, SSF_ASN1_TAG_SET, set, w, &w)) return false;
        n += w;
    }
    return SSFASN1EncWrap(out, outSize, SSF_ASN1_TAG_SEQUENCE, seq, n, wOut);
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if t is written as UTCTime through 2049 and GeneralizedTime after (RFC 5280).    */
/* --------------------------------------------------------------------------------------------- */
static bool _utGenEncTime(uint8_t *out, uint32_t outSize, uint64_t t, uint32_t *wOut)
{
    SSF_REQUIRE(out != NULL);
    SSF_REQUIRE(wOut != NULL);

    if (t < _UT_GEN_UTC_LIMIT) return SSFASN1EncUTCTime(out, outSize, t, wOut);
    return SSFASN1EncGeneralizedTime(out, outSize, t, wOut);
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if Extension { extnID, critical, OCTET STRING { val } } is appended at *posIo.   */
/* --------------------------------------------------------------------------------------------- */
static bool _utGenEncExt(uint8_t *out, uint32_t outSize, uint32_t *posIo, const uint8_t *oid,
                         uint32_t oidLen, bool critical, const uint8_t *val, uint32_t valLen)
{
    uint8_t tmp[160];
    uint32_t n;
    uint32_t w;

    SSF_REQUIRE(out != NULL);
    SSF_REQUIRE(posIo != NULL);
    SSF_REQUIRE(oid != NULL);
    SSF_REQUIRE(val != NULL);

    if (!SSFASN1EncOIDRaw(tmp, sizeof(tmp), oid, oidLen, &w)) return false;
    n = w;
    if (critical)
    {
        if (!SSFASN1EncBool(&tmp[n], sizeof(tmp) - n, true, &w)) return false;
        n += w;
    }
    if (!SSFASN1EncOctetString(&tmp[n], sizeof(tmp) - n, val, valLen, &w)) return false;
    n += w;
    if (!SSFASN1EncWrap(&out[*posIo], outSize - *posIo, SSF_ASN1_TAG_SEQUENCE, tmp, n, &w))
    {
        return false;
    }
    *posIo += w;
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if the profile's extensions, in production order, are written to out.            */
/* --------------------------------------------------------------------------------------------- */
static bool _utGenEncExts(const _utGenCert_t *c, const _utGenCert_t *issuer, uint8_t *out,
                          uint32_t outSize, uint32_t *wOut)
{
    static const uint8_t kuCA[] = { 0x03u, 0x02u, 0x01u, 0x06u };
    static const uint8_t kuLeaf[] = { 0x03u, 0x02u, 0x07u, 0x80u };
    uint8_t bc[16];
    uint8_t cp[32];
    uint8_t skid[32];
    uint8_t akid[32];
    uint8_t crldp[128];
    uint8_t aia[128];
    uint8_t t1[112];
    uint8_t t2[112];
    uint32_t bcLen;
    uint32_t cpLen;
    uint32_t skidLen;
    uint32_t akidLen = 0;
    uint32_t crldpLen = 0;
    uint32_t aiaLen = 0;
    uint32_t pos = 0;
    uint32_t n;
    uint32_t w;
    const uint8_t *pol;
    uint32_t polLen;
    bool ok = true;

    SSF_REQUIRE(c != NULL);
    SSF_REQUIRE(issuer != NULL);
    SSF_REQUIRE(out != NULL);
    SSF_REQUIRE(wOut != NULL);

    /* basicConstraints */
    n = 0;
    if (c->profile != _UT_GEN_PROFILE_LEAF)
    {
        if (!SSFASN1EncBool(t1, sizeof(t1), true, &w)) return false;
        n = w;
        if (c->pathLen >= 0)
        {
            if (!SSFASN1EncIntU64(&t1[n], sizeof(t1) - n, (uint64_t)c->pathLen, &w)) return false;
            n += w;
        }
    }
    if (!SSFASN1EncWrap(bc, sizeof(bc), SSF_ASN1_TAG_SEQUENCE, t1, n, &bcLen)) return false;

    /* certificatePolicies */
    pol = (c->profile == _UT_GEN_PROFILE_LEAF) ? _utOidTestPolicy : _utOidAnyPolicy;
    polLen = (c->profile == _UT_GEN_PROFILE_LEAF) ? sizeof(_utOidTestPolicy) :
                                                     sizeof(_utOidAnyPolicy);
    if (!SSFASN1EncOIDRaw(t1, sizeof(t1), pol, polLen, &w)) return false;
    if (!SSFASN1EncWrap(t2, sizeof(t2), SSF_ASN1_TAG_SEQUENCE, t1, w, &w)) return false;
    if (!SSFASN1EncWrap(cp, sizeof(cp), SSF_ASN1_TAG_SEQUENCE, t2, w, &cpLen)) return false;

    /* subjectKeyIdentifier */
    if (!SSFASN1EncOctetString(skid, sizeof(skid), c->skid, sizeof(c->skid), &skidLen))
    {
        return false;
    }

    /* authorityKeyIdentifier, cRLDistributionPoints and authorityInfoAccess name the issuer */
    if (c->profile != _UT_GEN_PROFILE_ROOT)
    {
        if (!SSFASN1EncWrap(t1, sizeof(t1), 0x80u, issuer->skid, sizeof(issuer->skid), &w))
        {
            return false;
        }
        if (!SSFASN1EncWrap(akid, sizeof(akid), SSF_ASN1_TAG_SEQUENCE, t1, w, &akidLen))
        {
            return false;
        }
        if (!SSFASN1EncWrap(t1, sizeof(t1), 0x86u, (const uint8_t *)c->crlUrlStr,
                            (uint32_t)strlen(c->crlUrlStr), &w)) return false;
        if (!SSFASN1EncWrap(t2, sizeof(t2), 0xA0u, t1, w, &w)) return false;
        if (!SSFASN1EncWrap(t1, sizeof(t1), 0xA0u, t2, w, &w)) return false;
        if (!SSFASN1EncWrap(t2, sizeof(t2), SSF_ASN1_TAG_SEQUENCE, t1, w, &w)) return false;
        if (!SSFASN1EncWrap(crldp, sizeof(crldp), SSF_ASN1_TAG_SEQUENCE, t2, w, &crldpLen))
        {
            return false;
        }
        if (!SSFASN1EncOIDRaw(t1, sizeof(t1), _utOidCaIssuers, sizeof(_utOidCaIssuers), &w))
        {
            return false;
        }
        n = w;
        if (!SSFASN1EncWrap(&t1[n], sizeof(t1) - n, 0x86u, (const uint8_t *)c->aiaUrlStr,
                            (uint32_t)strlen(c->aiaUrlStr), &w)) return false;
        n += w;
        if (!SSFASN1EncWrap(t2, sizeof(t2), SSF_ASN1_TAG_SEQUENCE, t1, n, &w)) return false;
        if (!SSFASN1EncWrap(aia, sizeof(aia), SSF_ASN1_TAG_SEQUENCE, t2, w, &aiaLen))
        {
            return false;
        }
    }

    /* Which profile's extension set and order apply? */
    if (c->profile == _UT_GEN_PROFILE_ROOT)
    {
        ok = ok && _utGenEncExt(out, outSize, &pos, _utOidExtKU, sizeof(_utOidExtKU), true, kuCA,
                                sizeof(kuCA));
        ok = ok && _utGenEncExt(out, outSize, &pos, _utOidExtBC, sizeof(_utOidExtBC), true, bc,
                                bcLen);
        ok = ok && _utGenEncExt(out, outSize, &pos, _utOidExtSKID, sizeof(_utOidExtSKID), false,
                                skid, skidLen);
    }
    else if (c->profile == _UT_GEN_PROFILE_CA)
    {
        ok = ok && _utGenEncExt(out, outSize, &pos, _utOidExtKU, sizeof(_utOidExtKU), true, kuCA,
                                sizeof(kuCA));
        ok = ok && _utGenEncExt(out, outSize, &pos, _utOidExtCP, sizeof(_utOidExtCP), false, cp,
                                cpLen);
        ok = ok && _utGenEncExt(out, outSize, &pos, _utOidExtBC, sizeof(_utOidExtBC), true, bc,
                                bcLen);
        ok = ok && _utGenEncExt(out, outSize, &pos, _utOidExtSKID, sizeof(_utOidExtSKID), false,
                                skid, skidLen);
        ok = ok && _utGenEncExt(out, outSize, &pos, _utOidExtAKID, sizeof(_utOidExtAKID), false,
                                akid, akidLen);
        ok = ok && _utGenEncExt(out, outSize, &pos, _utOidExtCRLDP, sizeof(_utOidExtCRLDP), false,
                                crldp, crldpLen);
        ok = ok && _utGenEncExt(out, outSize, &pos, _utOidExtAIA, sizeof(_utOidExtAIA), false,
                                aia, aiaLen);
    }
    else
    {
        ok = ok && _utGenEncExt(out, outSize, &pos, _utOidExtBC, sizeof(_utOidExtBC), true, bc,
                                bcLen);
        ok = ok && _utGenEncExt(out, outSize, &pos, _utOidExtAKID, sizeof(_utOidExtAKID), false,
                                akid, akidLen);
        ok = ok && _utGenEncExt(out, outSize, &pos, _utOidExtAIA, sizeof(_utOidExtAIA), false,
                                aia, aiaLen);
        ok = ok && _utGenEncExt(out, outSize, &pos, _utOidExtCP, sizeof(_utOidExtCP), false, cp,
                                cpLen);
        ok = ok && _utGenEncExt(out, outSize, &pos, _utOidExtCRLDP, sizeof(_utOidExtCRLDP), false,
                                crldp, crldpLen);
        ok = ok && _utGenEncExt(out, outSize, &pos, _utOidExtSKID, sizeof(_utOidExtSKID), false,
                                skid, skidLen);
        ok = ok && _utGenEncExt(out, outSize, &pos, _utOidExtKU, sizeof(_utOidExtKU), true,
                                kuLeaf, sizeof(kuLeaf));
    }
    if (!ok) return false;
    *wOut = pos;
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if c's certificate, signed by issuer (c itself for the root), is in c->der.      */
/* --------------------------------------------------------------------------------------------- */
static bool _utGenEncCert(_utGenCert_t *c, const _utGenCert_t *issuer)
{
    static uint8_t tbs[_UT_GEN_CERT_SIZE];
    static uint8_t body[_UT_GEN_CERT_SIZE];
    static uint8_t exts[_UT_GEN_CERT_SIZE];
    uint8_t tmp[160];
    uint8_t hash[SSF_SHA2_256_BYTE_SIZE];
    uint8_t sig[SSF_ECDSA_MAX_SIG_SIZE];
    size_t sigLen;
    uint32_t tbsLen;
    uint32_t pos = 0;
    uint32_t n;
    uint32_t w;

    SSF_REQUIRE(c != NULL);
    SSF_REQUIRE(issuer != NULL);
    SSF_REQUIRE(c->subject != NULL);
    SSF_REQUIRE((c->serialLen > 0u) && (c->serialLen <= sizeof(c->serial)));

    c->derLen = 0;

    /* version [0] v3, serialNumber, signature */
    if (!SSFASN1EncIntU64(tmp, sizeof(tmp), 2u, &w)) return false;
    if (!SSFASN1EncWrap(&body[pos], sizeof(body) - pos, 0xA0u, tmp, w, &w)) return false;
    pos += w;
    if (!SSFASN1EncInt(&body[pos], sizeof(body) - pos, c->serial, c->serialLen, &w)) return false;
    pos += w;
    if (!_utEncAlgId(&body[pos], sizeof(body) - pos, _utOidEcdsaSha256, sizeof(_utOidEcdsaSha256),
                     NULL, 0u, &w)) return false;
    pos += w;

    /* issuer, validity, subject */
    if (!_utGenEncName(issuer->subject, issuer->subjectLen, &body[pos], sizeof(body) - pos, &w))
    {
        return false;
    }
    pos += w;
    if (!_utGenEncTime(tmp, sizeof(tmp), c->notBefore, &w)) return false;
    n = w;
    if (!_utGenEncTime(&tmp[n], sizeof(tmp) - n, c->notAfter, &w)) return false;
    n += w;
    if (!SSFASN1EncWrap(&body[pos], sizeof(body) - pos, SSF_ASN1_TAG_SEQUENCE, tmp, n, &w))
    {
        return false;
    }
    pos += w;
    if (!_utGenEncName(c->subject, c->subjectLen, &body[pos], sizeof(body) - pos, &w))
    {
        return false;
    }
    pos += w;

    /* subjectPublicKeyInfo */
    if (!SSFASN1EncOIDRaw(tmp, sizeof(tmp), _utOidEcPubKey, sizeof(_utOidEcPubKey), &w))
    {
        return false;
    }
    n = w;
    if (!SSFASN1EncOIDRaw(&tmp[n], sizeof(tmp) - n, _utOidCurve, sizeof(_utOidCurve), &w))
    {
        return false;
    }
    n += w;
    if (!SSFASN1EncWrap(exts, sizeof(exts), SSF_ASN1_TAG_SEQUENCE, tmp, n, &w)) return false;
    n = w;
    if (!SSFASN1EncBitString(&exts[n], sizeof(exts) - n, c->pub, c->pubLen, 0u, &w)) return false;
    n += w;
    if (!SSFASN1EncWrap(&body[pos], sizeof(body) - pos, SSF_ASN1_TAG_SEQUENCE, exts, n, &w))
    {
        return false;
    }
    pos += w;

    /* extensions [3] */
    if (!_utGenEncExts(c, issuer, exts, sizeof(exts), &n)) return false;
    if (!SSFASN1EncWrap(tbs, sizeof(tbs), SSF_ASN1_TAG_SEQUENCE, exts, n, &w)) return false;
    if (!SSFASN1EncWrap(&body[pos], sizeof(body) - pos, 0xA3u, tbs, w, &w)) return false;
    pos += w;
    if (!SSFASN1EncWrap(tbs, sizeof(tbs), SSF_ASN1_TAG_SEQUENCE, body, pos, &tbsLen)) return false;

    /* Certificate { tbsCertificate, signatureAlgorithm, signatureValue } */
    SSFSHA256(tbs, tbsLen, hash, sizeof(hash));
    if (!_SSFECDSAUTSign(_UT_CURVE, issuer->priv, _UT_PRIV_LEN, hash, sizeof(hash), sig,
                         sizeof(sig), &sigLen)) return false;
    memcpy(body, tbs, tbsLen);
    pos = tbsLen;
    if (!_utEncAlgId(&body[pos], sizeof(body) - pos, _utOidEcdsaSha256, sizeof(_utOidEcdsaSha256),
                     NULL, 0u, &w)) return false;
    pos += w;
    if (!SSFASN1EncBitString(&body[pos], sizeof(body) - pos, sig, (uint32_t)sigLen, 0u, &w))
    {
        return false;
    }
    pos += w;
    return SSFASN1EncWrap(c->der, sizeof(c->der), SSF_ASN1_TAG_SEQUENCE, body, pos, &c->derLen);
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if a detached CMS signature by leaf over digest is built into out.               */
/* --------------------------------------------------------------------------------------------- */
static bool _utGenBuildCms(SSFPRNGContext_t *prng, const _utGenCert_t *ca,
                           const _utGenCert_t *master, const _utGenCert_t *leaf,
                           const uint8_t *digest, uint64_t signingTime, uint8_t *out,
                           uint32_t outSize, uint32_t *lenOut)
{
    static uint8_t attrs[512];
    static uint8_t si[SSF_CMS_CONFIG_MAX_DER_LEN];
    static uint8_t sd[SSF_CMS_CONFIG_MAX_DER_LEN];
    static uint8_t a[SSF_CMS_CONFIG_MAX_DER_LEN];
    static uint8_t b[SSF_CMS_CONFIG_MAX_DER_LEN];
    uint8_t tmp[160];
    uint8_t hash[SSF_SHA2_256_BYTE_SIZE];
    uint8_t sig[SSF_ECDSA_MAX_SIG_SIZE];
    size_t sigLen;
    uint32_t attrsLen = 0;
    uint32_t pos;
    uint32_t n;
    uint32_t w;

    SSF_REQUIRE(prng != NULL);
    SSF_REQUIRE(ca != NULL);
    SSF_REQUIRE(master != NULL);
    SSF_REQUIRE(leaf != NULL);
    SSF_REQUIRE(digest != NULL);
    SSF_REQUIRE(out != NULL);
    SSF_REQUIRE(lenOut != NULL);

    *lenOut = 0;

    /* signedAttrs: content-type, signing-time, CMSAlgorithmProtection, message-digest */
    if (!SSFASN1EncOIDRaw(tmp, sizeof(tmp), _utOidData, sizeof(_utOidData), &w)) return false;
    if (!_utEncAttr(&attrs[attrsLen], sizeof(attrs) - attrsLen, _utOidAttrContentType,
                    sizeof(_utOidAttrContentType), tmp, w, &w)) return false;
    attrsLen += w;
    if (!SSFASN1EncUTCTime(tmp, sizeof(tmp), signingTime, &w)) return false;
    if (!_utEncAttr(&attrs[attrsLen], sizeof(attrs) - attrsLen, _utOidAttrSigningTime,
                    sizeof(_utOidAttrSigningTime), tmp, w, &w)) return false;
    attrsLen += w;
    if (!_utEncAlgId(a, sizeof(a), _utOidSha256, sizeof(_utOidSha256), _utDerNull,
                     sizeof(_utDerNull), &w)) return false;
    n = w;
    if (!SSFASN1EncOIDRaw(tmp, sizeof(tmp), _utOidEcdsaSha256, sizeof(_utOidEcdsaSha256), &w))
    {
        return false;
    }
    if (!SSFASN1EncWrap(&a[n], sizeof(a) - n, 0xA1u, tmp, w, &w)) return false;
    n += w;
    if (!SSFASN1EncWrap(tmp, sizeof(tmp), SSF_ASN1_TAG_SEQUENCE, a, n, &w)) return false;
    if (!_utEncAttr(&attrs[attrsLen], sizeof(attrs) - attrsLen, _utOidAttrAlgProt,
                    sizeof(_utOidAttrAlgProt), tmp, w, &w)) return false;
    attrsLen += w;
    if (!SSFASN1EncOctetString(tmp, sizeof(tmp), digest, SSF_SHA2_256_BYTE_SIZE, &w))
    {
        return false;
    }
    if (!_utEncAttr(&attrs[attrsLen], sizeof(attrs) - attrsLen, _utOidAttrMessageDigest,
                    sizeof(_utOidAttrMessageDigest), tmp, w, &w)) return false;
    attrsLen += w;
    _utSortAttrs(attrs, attrsLen, false);

    /* The signature covers the attributes as a SET (RFC 5652 Sec. 5.4) */
    if (!SSFASN1EncWrap(a, sizeof(a), SSF_ASN1_TAG_SET, attrs, attrsLen, &w)) return false;
    SSFSHA256(a, w, hash, sizeof(hash));
    if (!_SSFECDSAUTSign(_UT_CURVE, leaf->priv, _UT_PRIV_LEN, hash, sizeof(hash), sig, sizeof(sig),
                         &sigLen)) return false;

    /* SignerInfo v1 { issuerAndSerialNumber, sha256, [0] attrs, ecdsa-with-SHA256, sig, [1] } */
    pos = 0;
    if (!SSFASN1EncIntU64(&si[pos], sizeof(si) - pos, 1u, &w)) return false;
    pos += w;
    if (!_utGenEncName(master->subject, master->subjectLen, a, sizeof(a), &n)) return false;
    if (!SSFASN1EncInt(&a[n], sizeof(a) - n, leaf->serial, leaf->serialLen, &w)) return false;
    n += w;
    if (!SSFASN1EncWrap(&si[pos], sizeof(si) - pos, SSF_ASN1_TAG_SEQUENCE, a, n, &w)) return false;
    pos += w;
    if (!_utEncAlgId(&si[pos], sizeof(si) - pos, _utOidSha256, sizeof(_utOidSha256), _utDerNull,
                     sizeof(_utDerNull), &w)) return false;
    pos += w;
    if (!SSFASN1EncWrap(&si[pos], sizeof(si) - pos, 0xA0u, attrs, attrsLen, &w)) return false;
    pos += w;
    if (!_utEncAlgId(&si[pos], sizeof(si) - pos, _utOidEcdsaSha256, sizeof(_utOidEcdsaSha256),
                     NULL, 0u, &w)) return false;
    pos += w;
    if (!SSFASN1EncOctetString(&si[pos], sizeof(si) - pos, sig, (uint32_t)sigLen, &w))
    {
        return false;
    }
    pos += w;

    /* An RFC 3161-shaped timeStampToken the signature does not cover */
    _utGenRandom(prng, b, 1200u);
    if (!SSFASN1EncOctetString(a, sizeof(a), b, 1200u, &w)) return false;
    if (!SSFASN1EncWrap(b, sizeof(b), 0xA0u, a, w, &w)) return false;
    if (!SSFASN1EncOIDRaw(a, sizeof(a), _utOidTstInfo, sizeof(_utOidTstInfo), &n)) return false;
    memcpy(&a[n], b, w);
    n += w;
    if (!SSFASN1EncWrap(b, sizeof(b), SSF_ASN1_TAG_SEQUENCE, a, n, &w)) return false;
    if (!_utEncAlgId(tmp, sizeof(tmp), _utOidSha256, sizeof(_utOidSha256), NULL, 0u, &n))
    {
        return false;
    }
    {
        uint32_t m;

        if (!SSFASN1EncIntU64(a, sizeof(a), 3u, &m)) return false;
        if (!SSFASN1EncWrap(&a[m], sizeof(a) - m, SSF_ASN1_TAG_SET, tmp, n, &n)) return false;
        m += n;
        memcpy(&a[m], b, w);
        m += w;
        if (!SSFASN1EncWrap(&a[m], sizeof(a) - m, SSF_ASN1_TAG_SET, NULL, 0u, &w)) return false;
        m += w;
        if (!SSFASN1EncWrap(b, sizeof(b), SSF_ASN1_TAG_SEQUENCE, a, m, &w)) return false;
        if (!SSFASN1EncWrap(a, sizeof(a), 0xA0u, b, w, &w)) return false;
        if (!SSFASN1EncOIDRaw(b, sizeof(b), _utOidSignedData, sizeof(_utOidSignedData), &m))
        {
            return false;
        }
        memcpy(&b[m], a, w);
        m += w;
        if (!SSFASN1EncWrap(a, sizeof(a), SSF_ASN1_TAG_SEQUENCE, b, m, &w)) return false;
    }
    if (!_utEncAttr(b, sizeof(b), _utOidAttrTstToken, sizeof(_utOidAttrTstToken), a, w, &w))
    {
        return false;
    }
    if (!SSFASN1EncWrap(&si[pos], sizeof(si) - pos, 0xA1u, b, w, &w)) return false;
    pos += w;

    /* SignedData v1 { {sha256}, {id-data}, [0] { ca, master, leaf }, { SignerInfo } } */
    n = 0;
    if (!SSFASN1EncIntU64(&sd[n], sizeof(sd) - n, 1u, &w)) return false;
    n += w;
    if (!_utEncAlgId(tmp, sizeof(tmp), _utOidSha256, sizeof(_utOidSha256), NULL, 0u, &w))
    {
        return false;
    }
    if (!SSFASN1EncWrap(&sd[n], sizeof(sd) - n, SSF_ASN1_TAG_SET, tmp, w, &w)) return false;
    n += w;
    if (!SSFASN1EncOIDRaw(tmp, sizeof(tmp), _utOidData, sizeof(_utOidData), &w)) return false;
    if (!SSFASN1EncWrap(&sd[n], sizeof(sd) - n, SSF_ASN1_TAG_SEQUENCE, tmp, w, &w)) return false;
    n += w;
    if ((ca->derLen + master->derLen + leaf->derLen) > sizeof(a)) return false;
    memcpy(a, ca->der, ca->derLen);
    w = ca->derLen;
    memcpy(&a[w], master->der, master->derLen);
    w += master->derLen;
    memcpy(&a[w], leaf->der, leaf->derLen);
    w += leaf->derLen;
    if (!SSFASN1EncWrap(&sd[n], sizeof(sd) - n, 0xA0u, a, w, &w)) return false;
    n += w;
    if (!SSFASN1EncWrap(a, sizeof(a), SSF_ASN1_TAG_SEQUENCE, si, pos, &w)) return false;
    if (!SSFASN1EncWrap(&sd[n], sizeof(sd) - n, SSF_ASN1_TAG_SET, a, w, &w)) return false;
    n += w;

    /* ContentInfo { id-signedData, [0] SignedData } */
    if (!SSFASN1EncWrap(a, sizeof(a), SSF_ASN1_TAG_SEQUENCE, sd, n, &w)) return false;
    if (!SSFASN1EncWrap(b, sizeof(b), 0xA0u, a, w, &w)) return false;
    if (!SSFASN1EncOIDRaw(a, sizeof(a), _utOidSignedData, sizeof(_utOidSignedData), &n))
    {
        return false;
    }
    if ((n + w) > sizeof(a)) return false;
    memcpy(&a[n], b, w);
    n += w;
    return SSFASN1EncWrap(out, outSize, SSF_ASN1_TAG_SEQUENCE, a, n, lenOut);
}

/* Subject names of the generated CAs */
static const _utGenRdn_t _utGenRootName[] = {
    { _utOidNameO, sizeof(_utOidNameO), SSF_ASN1_TAG_PRINTABLE_STRING, "SSF Test" },
    { _utOidNameCN, sizeof(_utOidNameCN), SSF_ASN1_TAG_PRINTABLE_STRING, "SSF Test Root CA" } };
static const _utGenRdn_t _utGenCaName[] = {
    { _utOidNameO, sizeof(_utOidNameO), SSF_ASN1_TAG_PRINTABLE_STRING, "SSF Test" },
    { _utOidNameCN, sizeof(_utOidNameCN), SSF_ASN1_TAG_PRINTABLE_STRING,
      "SSF Firmware Signing CA" } };
static const _utGenRdn_t _utGenMasterName[] = {
    { _utOidNameO, sizeof(_utOidNameO), SSF_ASN1_TAG_PRINTABLE_STRING, "SSF Test" },
    { _utOidNameOU, sizeof(_utOidNameOU), SSF_ASN1_TAG_PRINTABLE_STRING, "Firmware Master" },
    { _utOidNameCN, sizeof(_utOidNameCN), SSF_ASN1_TAG_PRINTABLE_STRING,
      "SSF Firmware Master" } };

/* --------------------------------------------------------------------------------------------- */
/* Fills an ADCS-style 19-byte CA serial: 0x33 prefix, sequence, random middle, sequence.        */
/* --------------------------------------------------------------------------------------------- */
static void _utGenCaSerial(SSFPRNGContext_t *prng, uint8_t seq, _utGenCert_t *c)
{
    SSF_REQUIRE(prng != NULL);
    SSF_REQUIRE(c != NULL);

    memset(c->serial, 0, sizeof(c->serial));
    c->serial[0] = 0x33u;
    c->serial[4] = seq;
    _utGenRandom(prng, &c->serial[5], 8u);
    c->serial[18] = seq;
    c->serialLen = 19u;
}

/* --------------------------------------------------------------------------------------------- */
/* Generates _UT_GEN_CHAINS distinct production-shaped chains and verifies each.                 */
/* --------------------------------------------------------------------------------------------- */
static void _utGenChainsTest(void)
{
    static _utGenCert_t root;
    static _utGenCert_t ca;
    static _utGenCert_t master;
    static _utGenCert_t leaf;
    static uint8_t prevCaDer[_UT_GEN_CERT_SIZE];
    static uint8_t msg[SSF_CMS_CONFIG_MAX_DER_LEN];
    static uint8_t fw[256];
    static char leafSerialStr[4];
    _utGenRdn_t leafName[4];
    uint8_t seed[SSF_PRNG_ENTROPY_SIZE];
    uint8_t digest[SSF_SHA2_256_BYTE_SIZE];
    uint8_t bad[SSF_SHA2_256_BYTE_SIZE];
    SSFPRNGContext_t prng;
    SSFCMSSignedData_t sd;
    SSFCMSVerifyResult_t res;
    SSFCMSDigestAlg_t alg;
    SSFX509Cert_t cert;
    const uint8_t *trust[1];
    uint32_t trustLen[1];
    uint32_t prevCaDerLen = 0;
    uint32_t msgLen;
    uint64_t signingTime;
    uint64_t now;
    uint32_t k;
    uint32_t i;

    for (i = 0; i < sizeof(seed); i++) seed[i] = (uint8_t)(0x5Au ^ (i * 13u));
    SSFPRNGInitContext(&prng, seed, sizeof(seed));

    /* The unit test's private root CA, self-signed, valid 2015 to 2075 */
    memset(&root, 0, sizeof(root));
    root.profile = _UT_GEN_PROFILE_ROOT;
    root.subject = _utGenRootName;
    root.subjectLen = (uint8_t)(sizeof(_utGenRootName) / sizeof(_utGenRootName[0]));
    root.pathLen = -1;
    _utGenCaSerial(&prng, 0x01u, &root);
    root.notBefore = 1432028153ull;
    root.notAfter = 3325483010ull;
    _utGenKey(&prng, _utGenRootPriv, &root);
    SSF_ASSERT(_utGenEncCert(&root, &root));
    SSF_ASSERT(SSFX509Parse(root.der, root.derLen, &cert) == true);
    SSF_ASSERT(SSFX509VerifyCertSignature(&cert, &cert) == true);

    leafName[0].oid = _utOidNameCN;
    leafName[0].oidLen = sizeof(_utOidNameCN);
    leafName[0].strTag = SSF_ASN1_TAG_UTF8_STRING;
    leafName[0].valStr = "SSF Firmware Signature";
    leafName[1].oid = _utOidNameSerial;
    leafName[1].oidLen = sizeof(_utOidNameSerial);
    leafName[1].strTag = SSF_ASN1_TAG_PRINTABLE_STRING;
    leafName[1].valStr = leafSerialStr;
    leafName[2].oid = _utOidNameOU;
    leafName[2].oidLen = sizeof(_utOidNameOU);
    leafName[2].strTag = SSF_ASN1_TAG_UTF8_STRING;
    leafName[2].valStr = "Firmware Signature";
    leafName[3].oid = _utOidNameO;
    leafName[3].oidLen = sizeof(_utOidNameO);
    leafName[3].strTag = SSF_ASN1_TAG_UTF8_STRING;
    leafName[3].valStr = "SSF Test";

    for (k = 0; k < _UT_GEN_CHAINS; k++)
    {
        /* Signing CA: the device trust anchor, issued by the root */
        memset(&ca, 0, sizeof(ca));
        ca.profile = _UT_GEN_PROFILE_CA;
        ca.subject = _utGenCaName;
        ca.subjectLen = (uint8_t)(sizeof(_utGenCaName) / sizeof(_utGenCaName[0]));
        ca.pathLen = -1;
        ca.crlUrlStr = "http://pki.ssf.test/SSFTestRootCA.crl";
        ca.aiaUrlStr = "http://pki.ssf.test/SSFTestRootCA.cer";
        _utGenCaSerial(&prng, 0x03u, &ca);
        ca.notBefore = root.notBefore + _utGenRange(&prng, 30u * _UT_GEN_DAY);
        ca.notAfter = root.notAfter;
        _utGenKey(&prng, NULL, &ca);
        SSF_ASSERT(_utGenEncCert(&ca, &root));

        /* Master CA, pathlen 0, issued by the signing CA */
        memset(&master, 0, sizeof(master));
        master.profile = _UT_GEN_PROFILE_CA;
        master.subject = _utGenMasterName;
        master.subjectLen = (uint8_t)(sizeof(_utGenMasterName) / sizeof(_utGenMasterName[0]));
        master.pathLen = 0;
        master.crlUrlStr = "http://pki.ssf.test/SSFFirmwareSigningCA.crl";
        master.aiaUrlStr = "http://pki.ssf.test/SSFFirmwareSigningCA.cer";
        _utGenCaSerial(&prng, 0x10u, &master);
        master.notBefore = 1519808944ull + _utGenRange(&prng, 365u * _UT_GEN_DAY);
        master.notAfter = root.notAfter;
        _utGenKey(&prng, NULL, &master);
        SSF_ASSERT(_utGenEncCert(&master, &ca));

        /* Code-signing leaf with a CN-first subject and a 20-byte serial, valid 30 years */
        memset(&leaf, 0, sizeof(leaf));
        leafSerialStr[0] = (char)('0' + ((k + 1u) / 100u));
        leafSerialStr[1] = (char)('0' + (((k + 1u) / 10u) % 10u));
        leafSerialStr[2] = (char)('0' + ((k + 1u) % 10u));
        leafSerialStr[3] = '\0';
        leaf.profile = _UT_GEN_PROFILE_LEAF;
        leaf.subject = leafName;
        leaf.subjectLen = (uint8_t)(sizeof(leafName) / sizeof(leafName[0]));
        leaf.pathLen = -1;
        leaf.crlUrlStr = "http://pki.ssf.test/SSFFirmwareMaster.crl";
        leaf.aiaUrlStr = "http://pki.ssf.test/SSFFirmwareMaster.cer";
        _utGenRandom(&prng, leaf.serial, 20u);
        leaf.serial[0] = (uint8_t)((leaf.serial[0] & 0x3Fu) | 0x40u);
        leaf.serialLen = 20u;
        leaf.notBefore = 1792049823ull + _utGenRange(&prng, (3u * 365u * _UT_GEN_DAY));
        leaf.notAfter = leaf.notBefore + (10950u * _UT_GEN_DAY) - 1u;
        _utGenKey(&prng, NULL, &leaf);
        SSF_ASSERT(_utGenEncCert(&leaf, &master));

        /* A firmware image, the digest the bootloader computes, and its signature */
        _utGenRandom(&prng, fw, sizeof(fw));
        SSFSHA256(fw, sizeof(fw), digest, sizeof(digest));
        signingTime = leaf.notBefore + _utGenRange(&prng, 30u * _UT_GEN_DAY);
        now = signingTime + _utGenRange(&prng, 365u * _UT_GEN_DAY);
        SSF_ASSERT(_utGenBuildCms(&prng, &ca, &master, &leaf, digest, signingTime, msg,
                                  sizeof(msg), &msgLen));

        /* The message parses into the production shape */
        SSF_ASSERT(SSFCMSParse(msg, msgLen, &sd) == true);
        SSF_ASSERT(sd.version == 1u);
        SSF_ASSERT(sd.hasEContent == false);
        SSF_ASSERT(sd.certsLen == 3u);
        SSF_ASSERT(sd.signersLen == 1u);
        SSF_ASSERT(sd.signers[0].version == 1u);
        SSF_ASSERT(sd.signers[0].hasAlgProtection == true);
        SSF_ASSERT(sd.signers[0].hasSigningTime == true);
        SSF_ASSERT(sd.signers[0].signingTime == signingTime);
        SSF_ASSERT(_utSpanEq(sd.signers[0].sidSerial, sd.signers[0].sidSerialLen, leaf.serial,
                             leaf.serialLen) == true);
        SSF_ASSERT(SSFCMSGetDigestAlg(&sd, 0u, &alg) == true);
        SSF_ASSERT(alg == SSF_CMS_DIGEST_SHA256);

        /* Verifies against the signing CA, as a bootloader holding only that anchor would */
        trust[0] = ca.der;
        trustLen[0] = ca.derLen;
        SSF_ASSERT(SSFCMSVerifyDigest(&sd, digest, sizeof(digest), SSF_CMS_DIGEST_SHA256, trust,
                                      trustLen, 1u, _UT_CS, now, &res) == true);
        SSF_ASSERT(res.signerIndex == 0u);
        SSF_ASSERT(res.hasSigningTime == true);
        SSF_ASSERT(res.hasSignedAttrs == true);
        SSF_ASSERT(res.signingTime == signingTime);

        /* Verifies against the private root as well */
        trust[0] = root.der;
        trustLen[0] = root.derLen;
        SSF_ASSERT(SSFCMSVerifyDigest(&sd, digest, sizeof(digest), SSF_CMS_DIGEST_SHA256, trust,
                                      trustLen, 1u, _UT_CS, now, &res) == true);

        /* Fails for another image, before the leaf is valid, and under another chain's anchor */
        memcpy(bad, digest, sizeof(bad));
        bad[k % sizeof(bad)] ^= 0x01u;
        trust[0] = ca.der;
        trustLen[0] = ca.derLen;
        SSF_ASSERT(SSFCMSVerifyDigest(&sd, bad, sizeof(bad), SSF_CMS_DIGEST_SHA256, trust,
                                      trustLen, 1u, _UT_CS, now, &res) == false);
        SSF_ASSERT(SSFCMSVerifyDigest(&sd, digest, sizeof(digest), SSF_CMS_DIGEST_SHA256, trust,
                                      trustLen, 1u, _UT_CS, leaf.notBefore - 1u, &res) == false);
        if (prevCaDerLen > 0u)
        {
            trust[0] = prevCaDer;
            trustLen[0] = prevCaDerLen;
            SSF_ASSERT(SSFCMSVerifyDigest(&sd, digest, sizeof(digest), SSF_CMS_DIGEST_SHA256,
                                          trust, trustLen, 1u, _UT_CS, now, &res) == false);
        }
        memcpy(prevCaDer, ca.der, ca.derLen);
        prevCaDerLen = ca.derLen;
    }
    SSFPRNGDeInitContext(&prng);
}

/* --------------------------------------------------------------------------------------------- */
/* Streams content in chunks of chunkLen (0: whole) through signer idx; returns End's result.    */
/* --------------------------------------------------------------------------------------------- */
static bool _utStream(const SSFCMSSignedData_t *sd, uint8_t idx, const uint8_t **trust,
                      const uint32_t *trustLen, uint8_t trustCount, uint64_t now,
                      const uint8_t *content, uint32_t contentLen, uint32_t chunkLen,
                      SSFCMSVerifyResult_t *res)
{
    SSFCMSStreamContext_t ctx;
    SSFCMSStreamContext_t zero;
    uint32_t at = 0;
    uint32_t n;
    bool begun;
    bool ok;

    SSF_REQUIRE(sd != NULL);
    SSF_REQUIRE(res != NULL);

    memset(&ctx, 0, sizeof(ctx));
    memset(&zero, 0, sizeof(zero));
    begun = SSFCMSVerifyStreamBegin(&ctx, sd, idx, trust, trustLen, trustCount, _UT_CS, now);
    if (chunkLen == 0u) chunkLen = (contentLen == 0u) ? 1u : contentLen;
    while (at < contentLen)
    {
        n = ((contentLen - at) < chunkLen) ? (contentLen - at) : chunkLen;
        SSFCMSVerifyStreamUpdate(&ctx, &content[at], n);
        SSFCMSVerifyStreamUpdate(&ctx, NULL, 0u);
        at += n;
    }
    ok = SSFCMSVerifyStreamEnd(&ctx, res);

    /* Begin's answer is End's whenever Begin refused; End leaves the context zeroed */
    if (!begun) SSF_ASSERT(ok == false);
    SSF_ASSERT(memcmp(&ctx, &zero, sizeof(ctx)) == 0);
    return ok;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if Begin accepts signer idx of sd; the context is released either way.           */
/* --------------------------------------------------------------------------------------------- */
static bool _utStreamBegins(const SSFCMSSignedData_t *sd, uint8_t idx, const uint8_t **trust,
                            const uint32_t *trustLen, uint8_t trustCount, uint64_t now)
{
    SSFCMSStreamContext_t ctx;
    bool ok;

    memset(&ctx, 0, sizeof(ctx));
    ok = SSFCMSVerifyStreamBegin(&ctx, sd, idx, trust, trustLen, trustCount, _UT_CS, now);
    SSFCMSVerifyStreamDeInit(&ctx);
    return ok;
}

#if (SSF_LMS_ENABLE) && (SSF_CMS_CONFIG_MAX_SIGNERS >= 2)
/* --------------------------------------------------------------------------------------------- */
/* Returns true if in, a message with one signer, is copied to out with that signer given twice. */
/* --------------------------------------------------------------------------------------------- */
static bool _utTwoSigners(const uint8_t *in, uint32_t inLen, uint8_t *out, uint32_t outSize,
                          uint32_t *outLenOut)
{
    SSFASN1Cursor_t top = { in, inLen };
    SSFASN1Cursor_t ci;
    SSFASN1Cursor_t wrap;
    SSFASN1Cursor_t sdc;
    SSFASN1Cursor_t next;
    const uint8_t *hdr[4];
    const uint8_t *v = NULL;
    uint32_t vl = 0;
    uint32_t at;
    uint32_t l;
    uint16_t tag = 0;
    uint8_t i;

    SSF_REQUIRE(in != NULL);
    SSF_REQUIRE(out != NULL);
    SSF_REQUIRE(outLenOut != NULL);

    /* The four elements that grow: ContentInfo, its [0], SignedData and signerInfos (the last) */
    hdr[0] = in;
    if (!SSFASN1DecOpenConstructed(&top, SSF_ASN1_TAG_SEQUENCE, &ci, &next)) return false;
    if (!SSFASN1DecSkip(&ci, &ci)) return false;
    hdr[1] = ci.buf;
    if (!SSFASN1DecOpenConstructed(&ci, (uint16_t)0xA0u, &wrap, &next)) return false;
    hdr[2] = wrap.buf;
    if (!SSFASN1DecOpenConstructed(&wrap, SSF_ASN1_TAG_SEQUENCE, &sdc, &next)) return false;
    hdr[3] = NULL;
    while (!SSFASN1DecIsEmpty(&sdc))
    {
        hdr[3] = sdc.buf;
        if (!SSFASN1DecGetTLV(&sdc, &tag, &v, &vl, &sdc)) return false;
    }
    if ((hdr[3] == NULL) || (tag != SSF_ASN1_TAG_SET) || ((v + vl) != &in[inLen])) return false;
    if ((inLen + vl) > outSize) return false;

    /* Copy, repeat the one SignerInfo at the end, and add its size to each two-byte length */
    memcpy(out, in, inLen);
    memcpy(&out[inLen], v, vl);
    for (i = 0; i < 4u; i++)
    {
        at = (uint32_t)(hdr[i] - in);
        if (out[at + 1u] != 0x82u) return false;
        l = (((uint32_t)out[at + 2u]) << 8) + out[at + 3u] + vl;
        if (l > 0xFFFFu) return false;
        out[at + 2u] = (uint8_t)(l >> 8);
        out[at + 3u] = (uint8_t)(l & 0xFFu);
    }
    *outLenOut = inLen + vl;
    return true;
}
#endif /* (SSF_LMS_ENABLE) && (SSF_CMS_CONFIG_MAX_SIGNERS >= 2) */

/* --------------------------------------------------------------------------------------------- */
/* C4: the stream agrees with SSFCMSVerifyDigest on the OpenSSL detached fixtures.               */
/* --------------------------------------------------------------------------------------------- */
static void _utStreamFixturesTest(void)
{
    typedef struct
    {
        const uint8_t *der;
        uint32_t derLen;
        const uint8_t *anchor;
        uint32_t anchorLen;
    } _utStreamFix_t;
    static const _utStreamFix_t fixes[] = {
        { _utFixEcdsaChainDetached, sizeof(_utFixEcdsaChainDetached), _utFixRootDer,
          sizeof(_utFixRootDer) },
        { _utFixEcdsaCsSha384Detached, sizeof(_utFixEcdsaCsSha384Detached), _utFixRootDer,
          sizeof(_utFixRootDer) },
        { _utFixRsaPkcs1Detached, sizeof(_utFixRsaPkcs1Detached), _utFixRsaDer,
          sizeof(_utFixRsaDer) },
        { _utFixRsaPssDetached, sizeof(_utFixRsaPssDetached), _utFixRsaDer, sizeof(_utFixRsaDer) },
        { _utFixRsaChainDetached, sizeof(_utFixRsaChainDetached), _utFixRootDer,
          sizeof(_utFixRootDer) },
        { _utFixTwoSignersDetached, sizeof(_utFixTwoSignersDetached), _utFixRootDer,
          sizeof(_utFixRootDer) },
        { _utFixTwoSignersDetached, sizeof(_utFixTwoSignersDetached), _utFixRsaDer,
          sizeof(_utFixRsaDer) },
    };
    static const uint32_t chunks[] = { 0u, 1u, 63u, 64u, 65u, 137u };
    static const uint64_t times[] = { 1800000000ull, 4102444800ull };
    static uint8_t content[sizeof(_utFixContent) + 1u];
    uint8_t digest[SSF_SHA2_512_BYTE_SIZE];
    SSFCMSSignedData_t sd;
    SSFCMSVerifyResult_t res;
    SSFCMSVerifyResult_t sres;
    SSFCMSDigestAlg_t alg;
    const uint8_t *trust[1];
    uint32_t trustLen[1];
    uint32_t f;
    uint32_t t;
    uint32_t a;
    uint32_t c;
    uint8_t s;
    bool want;
    bool any = false;

    memset(&sres, 0, sizeof(sres));
    memcpy(content, _utFixContent, sizeof(_utFixContent));
    for (f = 0; f < (sizeof(fixes) / sizeof(fixes[0])); f++)
    {
        SSF_ASSERT(SSFCMSParse(fixes[f].der, fixes[f].derLen, &sd) == true);
        SSF_ASSERT(sd.hasEContent == false);
        for (s = 0; s < sd.signersLen; s++)
        {
            SSF_ASSERT(SSFCMSGetDigestAlg(&sd, s, &alg) == true);
            if (alg == SSF_CMS_DIGEST_SHA384) SSFSHA384(content, sizeof(_utFixContent), digest,
                                                        sizeof(digest));
            else SSFSHA256(content, sizeof(_utFixContent), digest, sizeof(digest));
            for (t = 0; t < (sizeof(times) / sizeof(times[0])); t++)
            {
                for (a = 0; a < 2u; a++)
                {
                    trust[0] = (a == 0u) ? fixes[f].anchor : _utFixOtherDer;
                    trustLen[0] = (a == 0u) ? fixes[f].anchorLen : sizeof(_utFixOtherDer);

                    /* Single signers only: VerifyDigest answers for "some signer" */
                    want = SSFCMSVerifyDigest(&sd, digest,
                                              (alg == SSF_CMS_DIGEST_SHA384) ? 48u : 32u, alg,
                                              trust, trustLen, 1u, _UT_CS, times[t], &res);
                    if ((sd.signersLen > 1u) && (want)) want = (res.signerIndex == s);
                    for (c = 0; c < (sizeof(chunks) / sizeof(chunks[0])); c++)
                    {
                        SSF_ASSERT(_utStream(&sd, s, trust, trustLen, 1u, times[t], content,
                                             sizeof(_utFixContent), chunks[c], &sres) == want);
                    }
                    if (!want) continue;
                    any = true;
                    SSF_ASSERT(sres.signerIndex == s);
                    SSF_ASSERT(_utSpanEq(sres.signerSubject.cn, sres.signerSubject.cnLen,
                                         res.signerSubject.cn, res.signerSubject.cnLen) == true);
                    SSF_ASSERT(sres.hasSigningTime == res.hasSigningTime);
                    SSF_ASSERT(sres.signingTime == res.signingTime);

                    /* One content byte changed, one short, one extra */
                    content[7] ^= 0x01u;
                    SSF_ASSERT(_utStream(&sd, s, trust, trustLen, 1u, times[t], content,
                                         sizeof(_utFixContent), 0u, &sres) == false);
                    content[7] ^= 0x01u;
                    SSF_ASSERT(_utStream(&sd, s, trust, trustLen, 1u, times[t], content,
                                         sizeof(_utFixContent) - 1u, 0u, &sres) == false);
                    SSF_ASSERT(_utStream(&sd, s, trust, trustLen, 1u, times[t], content,
                                         sizeof(_utFixContent) + 1u, 0u, &sres) == false);
                }
            }
        }
    }
    /* At least the P-256 chain verifies in every build that runs these fixtures */
    SSF_ASSERT(any == true);

    /* Attached content is for SSFCMSVerifyAttached; a non-HSS signer without attributes too */
    SSF_ASSERT(SSFCMSParse(_utFixEcdsaSkidAttached, sizeof(_utFixEcdsaSkidAttached), &sd) == true);
    trust[0] = _utFixRootDer;
    trustLen[0] = sizeof(_utFixRootDer);
    SSF_ASSERT(SSFCMSVerifyAttached(&sd, trust, trustLen, 1u, _UT_CS, times[0], &res) == true);
    SSF_ASSERT(_utStreamBegins(&sd, 0u, trust, trustLen, 1u, times[0]) == false);
    SSF_ASSERT(SSFCMSParse(_utFixEcdsaNoattrAttached, sizeof(_utFixEcdsaNoattrAttached), &sd) ==
               true);
    trust[0] = _utFixIntDer;
    trustLen[0] = sizeof(_utFixIntDer);
    SSF_ASSERT(SSFCMSVerifyAttached(&sd, trust, trustLen, 1u, _UT_CS, times[0], &res) == true);
    SSF_ASSERT(_utStreamBegins(&sd, 0u, trust, trustLen, 1u, times[0]) == false);

    /* Signer index out of range */
    SSF_ASSERT(SSFCMSParse(_utFixEcdsaChainDetached, sizeof(_utFixEcdsaChainDetached), &sd) ==
               true);
    trust[0] = _utFixRootDer;
    trustLen[0] = sizeof(_utFixRootDer);
    SSF_ASSERT(_utStreamBegins(&sd, 0u, trust, trustLen, 1u, times[0]) == true);
    SSF_ASSERT(_utStreamBegins(&sd, 1u, trust, trustLen, 1u, times[0]) == false);
}

#if _UT_RSA_PSS_VERIFY == 1
/* --------------------------------------------------------------------------------------------- */
/* R8-01: a signer or issuer key limited to other PSS parameters than the signature's (4056 3).  */
/* --------------------------------------------------------------------------------------------- */
static void _utPssKeyParamsTest(void)
{
    static const struct { const uint8_t *msg; uint32_t msgLen; const uint8_t *root;
                          uint32_t rootLen; bool isOk; } cases[] = {
        { _utCmsPssMsgFit, sizeof(_utCmsPssMsgFit), _utCmsPssRootFit, sizeof(_utCmsPssRootFit),
          true },
        { _utCmsPssMsgLimit, sizeof(_utCmsPssMsgLimit), _utCmsPssRootFit,
          sizeof(_utCmsPssRootFit), false },
        { _utCmsPssMsgFit, sizeof(_utCmsPssMsgFit), _utCmsPssRootLimit,
          sizeof(_utCmsPssRootLimit), false },
    };
    SSFCMSSignedData_t sd;
    SSFCMSVerifyResult_t res;
    uint8_t digest[SSF_SHA2_256_BYTE_SIZE];
    const uint8_t *trust[1];
    uint32_t trustLen[1];
    uint32_t i;

    SSFSHA256(_utCmsPssContent, sizeof(_utCmsPssContent), digest, sizeof(digest));
    for (i = 0; i < (sizeof(cases) / sizeof(cases[0])); i++)
    {
        trust[0] = cases[i].root;
        trustLen[0] = cases[i].rootLen;
        SSF_ASSERT(SSFCMSParse(cases[i].msg, cases[i].msgLen, &sd) == true);
        SSF_ASSERT(SSFCMSVerifyDigest(&sd, digest, sizeof(digest), SSF_CMS_DIGEST_SHA256,
                                      trust, trustLen, 1u, _UT_CS, 1800000000ull,
                                      &res) == cases[i].isOk);
        SSF_ASSERT(_utStream(&sd, 0u, trust, trustLen, 1u, 1800000000ull,
                             _utCmsPssContent, sizeof(_utCmsPssContent), 7u,
                             &res) == cases[i].isOk);
    }
}
#endif /* _UT_RSA_PSS_VERIFY == 1 */

/* --------------------------------------------------------------------------------------------- */
/* B03: Begin refuses, before any content, a signer whose algorithms cannot verify.              */
/* --------------------------------------------------------------------------------------------- */
static void _utStreamBeginAlgTest(void)
{
    static const uint8_t nullParams[] = { 0x05u, 0x00u };
    static const uint8_t ecdsaSha384[] = { 0x2Au, 0x86u, 0x48u, 0xCEu, 0x3Du, 0x04u, 0x03u, 0x03u };
    static const uint8_t rsaSha256[] = {
        0x2Au, 0x86u, 0x48u, 0x86u, 0xF7u, 0x0Du, 0x01u, 0x01u, 0x0Bu
    };
    static SSFCMSSignedData_t sd;
    SSFCMSSignerInfo_t keep;
    const uint8_t *trust[1];
    uint32_t trustLen[1];
    const uint64_t now = 1800000000ull;

    /* ECDSA with signed attributes: the fixture begins; each edit is refused by Begin */
    trust[0] = _utFixRootDer;
    trustLen[0] = sizeof(_utFixRootDer);
    SSF_ASSERT(SSFCMSParse(_utFixEcdsaChainDetached, sizeof(_utFixEcdsaChainDetached), &sd));
    SSF_ASSERT(sd.signers[0].signedAttrs != NULL);
    SSF_ASSERT(_utStreamBegins(&sd, 0u, trust, trustLen, 1u, now) == true);
    keep = sd.signers[0];
    sd.signers[0].sigAlgParams = nullParams;
    sd.signers[0].sigAlgParamsLen = sizeof(nullParams);
    SSF_ASSERT(_utStreamBegins(&sd, 0u, trust, trustLen, 1u, now) == false);
    sd.signers[0] = keep;
    sd.signers[0].sigAlgOidRaw = ecdsaSha384;            /* Disagrees with the SHA-256 digest */
    sd.signers[0].sigAlgOidRawLen = sizeof(ecdsaSha384);
    SSF_ASSERT(_utStreamBegins(&sd, 0u, trust, trustLen, 1u, now) == false);
    sd.signers[0].sigAlgOidRaw = rsaSha256;              /* Not the signer key's type */
    sd.signers[0].sigAlgOidRawLen = sizeof(rsaSha256);
    SSF_ASSERT(_utStreamBegins(&sd, 0u, trust, trustLen, 1u, now) == false);
    sd.signers[0] = keep;
    SSF_ASSERT(_utStreamBegins(&sd, 0u, trust, trustLen, 1u, now) == true);

#if (_UT_RSA_PKCS1_VERIFY == 1) && (_UT_RSA_PSS_VERIFY == 1)
    /* RSA-PSS: the parameters are required (the certificate is signed with PKCS#1 v1.5) */
    trust[0] = _utFixRsaDer;
    trustLen[0] = sizeof(_utFixRsaDer);
    SSF_ASSERT(SSFCMSParse(_utFixRsaPssDetached, sizeof(_utFixRsaPssDetached), &sd));
    SSF_ASSERT(_utStreamBegins(&sd, 0u, trust, trustLen, 1u, now) == true);
    sd.signers[0].sigAlgParams = NULL;
    sd.signers[0].sigAlgParamsLen = 0u;
    SSF_ASSERT(_utStreamBegins(&sd, 0u, trust, trustLen, 1u, now) == false);
#endif /* (_UT_RSA_PKCS1_VERIFY == 1) && (_UT_RSA_PSS_VERIFY == 1) */
}

#if SSF_LMS_ENABLE
/* HSS / LMS signers (wip/lms_plan.txt 13.4, gen_cms_hss.py) */
#include "ssfcms_ut_hss.h"

static const uint8_t _utOidHssLms[] = {
    0x2Au, 0x86u, 0x48u, 0x86u, 0xF7u, 0x0Du, 0x01u, 0x09u, 0x10u, 0x03u, 0x11u
};
static const uint8_t _utOidShake256[] = {
    0x60u, 0x86u, 0x48u, 0x01u, 0x65u, 0x03u, 0x04u, 0x02u, 0x0Cu
};

/* The first enabled family's fixtures, for _utStreamTamperTest */
#if SSF_LMS_CONFIG_ENABLE_SHA256_M32 == 1
#define _UT_TAMPER_HSS_M3 _utCmsHss0M3
#define _UT_TAMPER_HSS_ROOT _utCmsHss0Root
#elif SSF_LMS_CONFIG_ENABLE_SHA256_M24 == 1
#define _UT_TAMPER_HSS_M3 _utCmsHss1M3
#define _UT_TAMPER_HSS_ROOT _utCmsHss1Root
#elif SSF_LMS_CONFIG_ENABLE_SHAKE_M32 == 1
#define _UT_TAMPER_HSS_M3 _utCmsHss2M3
#define _UT_TAMPER_HSS_ROOT _utCmsHss2Root
#else
#define _UT_TAMPER_HSS_M3 _utCmsHss3M3
#define _UT_TAMPER_HSS_ROOT _utCmsHss3Root
#endif

typedef struct
{
    uint8_t family;
    bool shake;
    const uint8_t *root;
    uint32_t rootLen;
    const uint8_t *m[4];
    uint32_t mLen[4];
} _utHssFam_t;

#define _UT_HSS_FAM(f, sh) \
    { (f), (sh), _utCmsHss##f##Root, sizeof(_utCmsHss##f##Root), \
      { _utCmsHss##f##M1, _utCmsHss##f##M2, _utCmsHss##f##M3, _utCmsHss##f##M4 }, \
      { sizeof(_utCmsHss##f##M1), sizeof(_utCmsHss##f##M2), sizeof(_utCmsHss##f##M3), \
        sizeof(_utCmsHss##f##M4) } }

static const _utHssFam_t _utHssFams[] = {
#if SSF_LMS_CONFIG_ENABLE_SHA256_M32 == 1
    _UT_HSS_FAM(0, false),
#endif
#if SSF_LMS_CONFIG_ENABLE_SHA256_M24 == 1
    _UT_HSS_FAM(1, false),
#endif
#if SSF_LMS_CONFIG_ENABLE_SHAKE_M32 == 1
    _UT_HSS_FAM(2, true),
#endif
#if SSF_LMS_CONFIG_ENABLE_SHAKE_M24 == 1
    _UT_HSS_FAM(3, true),
#endif
};

/* --------------------------------------------------------------------------------------------- */
/* Returns true if a stream of the HSS content through sd's signer 0 verifies, else false.       */
/* --------------------------------------------------------------------------------------------- */
static bool _utHssStreamOk(const uint8_t *der, uint32_t derLen, const uint8_t *anchor,
                           uint32_t anchorLen)
{
    SSFCMSSignedData_t sd;
    SSFCMSVerifyResult_t res;
    const uint8_t *trust[1];
    uint32_t trustLen[1];

    if (!SSFCMSParse(der, derLen, &sd)) return false;
    trust[0] = anchor;
    trustLen[0] = anchorLen;
    return _utStream(&sd, 0u, trust, trustLen, 1u, 1800000000ull, _utCmsHssContent,
                     sizeof(_utCmsHssContent), 0u, &res);
}

/* --------------------------------------------------------------------------------------------- */
/* C1..C3, C5, C6: HSS / LMS signers per family, SHAKE256 digests, stream rejections.            */
/* --------------------------------------------------------------------------------------------- */
static void _utHssTest(void)
{
    static const uint32_t chunks[] = { 0u, 1u, 63u, 64u, 65u, 137u };
    static uint8_t buf[SSF_CMS_CONFIG_MAX_DER_LEN];
    static uint8_t content[sizeof(_utCmsHssContent) + 1u];
    uint8_t digest[64];
    SSFCMSSignedData_t sd;
    SSFCMSVerifyResult_t res;
    SSFCMSDigestAlg_t alg;
    SSFCMSStreamContext_t ctx;
    const uint8_t *trust[1];
    uint32_t trustLen[1];
    const uint64_t now = 1800000000ull;
    const _utHssFam_t *fam;
    uint32_t dLen;
    uint32_t f;
    uint32_t c;
    uint32_t at;
    uint32_t n;

    memcpy(content, _utCmsHssContent, sizeof(_utCmsHssContent));
    for (f = 0; f < (sizeof(_utHssFams) / sizeof(_utHssFams[0])); f++)
    {
        fam = &_utHssFams[f];
        trust[0] = fam->root;
        trustLen[0] = fam->rootLen;
#if SSF_LMS_ENABLE_SHAKE
        if (fam->shake)
        {
            SSFSHAKE256(content, sizeof(_utCmsHssContent), digest, 64u);
            dLen = 64u;
        }
        else
#endif /* SSF_LMS_ENABLE_SHAKE */
        {
            SSFSHA256(content, sizeof(_utCmsHssContent), digest, sizeof(digest));
            dLen = 32u;
        }

        /* ---- C1 / C2: signed attributes, detached (M1) and attached (M2) ---- */
        SSF_ASSERT(SSFCMSParse(fam->m[0], fam->mLen[0], &sd) == true);
        SSF_ASSERT((sd.hasEContent == false) && (sd.signersLen == 1u) && (sd.certsLen == 1u));
        SSF_ASSERT(_utSpanEq(sd.signers[0].sigAlgOidRaw, sd.signers[0].sigAlgOidRawLen,
                             _utOidHssLms, sizeof(_utOidHssLms)) == true);
        SSF_ASSERT(sd.signers[0].sigAlgParamsLen == 0u);
        SSF_ASSERT(_utSpanEq(sd.signers[0].digestAlgOidRaw, sd.signers[0].digestAlgOidRawLen,
                             fam->shake ? _utOidShake256 : _utOidSha256,
                             fam->shake ? sizeof(_utOidShake256) : sizeof(_utOidSha256)) == true);
        SSF_ASSERT(sd.signers[0].messageDigestLen == dLen);
        SSF_ASSERT(SSFCMSGetDigestAlg(&sd, 0u, &alg) == true);
        SSF_ASSERT(alg == (fam->shake ? SSF_CMS_DIGEST_SHAKE256 : SSF_CMS_DIGEST_SHA256));
        SSF_ASSERT(SSFCMSVerifyDigest(&sd, digest, dLen, alg, trust, trustLen, 1u, _UT_CS, now,
                                      &res) ==
                   true);
        SSF_ASSERT((res.signerIndex == 0u) && (res.hasSigningTime == true));
        SSF_ASSERT(res.hasSignedAttrs == true);
        SSF_ASSERT((res.signerSubject.cnLen == 18u) &&
                   (memcmp(res.signerSubject.cn, "SSF CMS HSS Leaf ", 17u) == 0) &&
                   (res.signerSubject.cn[17] == (char)('0' + fam->family)));

        /* Wrong length, wrong algorithm, one changed byte */
        SSF_ASSERT(SSFCMSVerifyDigest(&sd, digest, 32u, SSF_CMS_DIGEST_SHAKE256, trust, trustLen,
                                      1u, _UT_CS, now, &res) == false);
        SSF_ASSERT(SSFCMSVerifyDigest(&sd, digest, dLen,
                                      fam->shake ? SSF_CMS_DIGEST_SHA512 : SSF_CMS_DIGEST_SHAKE256,
                                      trust, trustLen, 1u, _UT_CS, now, &res) == false);
        digest[dLen - 1u] ^= 0x80u;
        SSF_ASSERT(SSFCMSVerifyDigest(&sd, digest, dLen, alg, trust, trustLen, 1u, _UT_CS, now,
                                      &res) ==
                   false);
        digest[dLen - 1u] ^= 0x80u;

        /* The stream, in every chunking; wrong, short and long content fail at End */
        for (c = 0; c < (sizeof(chunks) / sizeof(chunks[0])); c++)
        {
            SSF_ASSERT(_utStream(&sd, 0u, trust, trustLen, 1u, now, content,
                                 sizeof(_utCmsHssContent), chunks[c], &res) == true);
            SSF_ASSERT((res.signerIndex == 0u) && (res.hasSigningTime == true));
            SSF_ASSERT(res.hasSignedAttrs == true);
            SSF_ASSERT(res.signerSubject.cnLen == 18u);
        }
        content[500] ^= 0x01u;
        SSF_ASSERT(_utStream(&sd, 0u, trust, trustLen, 1u, now, content,
                             sizeof(_utCmsHssContent), 0u, &res) == false);
        content[500] ^= 0x01u;
        SSF_ASSERT(_utStream(&sd, 0u, trust, trustLen, 1u, now, content,
                             sizeof(_utCmsHssContent) - 1u, 0u, &res) == false);
        SSF_ASSERT(_utStream(&sd, 0u, trust, trustLen, 1u, now, content,
                             sizeof(_utCmsHssContent) + 1u, 0u, &res) == false);

        /* Untrusted anchor (the leaf's own root of another family, or an ECDSA root), expired */
        trust[0] = _utFixRootDer;
        trustLen[0] = sizeof(_utFixRootDer);
        SSF_ASSERT(SSFCMSVerifyDigest(&sd, digest, dLen, alg, trust, trustLen, 1u, _UT_CS, now,
                                      &res) ==
                   false);
        SSF_ASSERT(_utStreamBegins(&sd, 0u, trust, trustLen, 1u, now) == false);
        trust[0] = fam->root;
        trustLen[0] = fam->rootLen;
        SSF_ASSERT(_utStreamBegins(&sd, 0u, trust, trustLen, 1u, 4102444800ull) == false);

        /* One signature byte changed: the stream begins (well formed) but End fails */
        memcpy(buf, fam->m[0], fam->mLen[0]);
        at = (uint32_t)(sd.signers[0].signature - fam->m[0]) + sd.signers[0].signatureLen - 1u;
        buf[at] ^= 0x01u;
        SSF_ASSERT(_utHssStreamOk(buf, fam->mLen[0], fam->root, fam->rootLen) == false);
        SSF_ASSERT(SSFCMSParse(buf, fam->mLen[0], &sd) == true);
        SSF_ASSERT(_utStreamBegins(&sd, 0u, trust, trustLen, 1u, now) == true);
        SSF_ASSERT(SSFCMSVerifyDigest(&sd, digest, dLen, alg, trust, trustLen, 1u, _UT_CS, now,
                                      &res) ==
                   false);

        /* content-type attribute != eContentType (id-data -> id-signedData outside the attrs) */
        memcpy(buf, fam->m[0], fam->mLen[0]);
        SSF_ASSERT(SSFCMSParse(buf, fam->mLen[0], &sd) == true);
        at = (uint32_t)(sd.eContentTypeOidRaw - buf) + sd.eContentTypeOidRawLen - 1u;
        buf[at] = 0x02u;
        /* CMS-04: not id-data needs SignedData version 3; with it, the mismatch is reached */
        at = _utSdVersionAt(buf, fam->mLen[0]);
        SSF_ASSERT(buf[at] == 1u);
        SSF_ASSERT(SSFCMSParse(buf, fam->mLen[0], &sd) == false);
        buf[at] = 3u;
        SSF_ASSERT(SSFCMSParse(buf, fam->mLen[0], &sd) == true);
        SSF_ASSERT(_utStreamBegins(&sd, 0u, trust, trustLen, 1u, now) == false);
        SSF_ASSERT(SSFCMSVerifyDigest(&sd, digest, dLen, alg, trust, trustLen, 1u, _UT_CS, now,
                                      &res) ==
                   false);
        /* Signed attributes longer than the re-tagging buffer */
        SSF_ASSERT(SSFCMSParse(fam->m[0], fam->mLen[0], &sd) == true);
        sd.signers[0].signedAttrsLen = SSF_CMS_CONFIG_MAX_SIGNED_ATTRS_LEN + 1u;
        SSF_ASSERT(_utStreamBegins(&sd, 0u, trust, trustLen, 1u, now) == false);

        /* M2: attached, verified by VerifyAttached; refused by the stream */
        SSF_ASSERT(SSFCMSParse(fam->m[1], fam->mLen[1], &sd) == true);
        SSF_ASSERT((sd.hasEContent == true) && (sd.eContentLen == sizeof(_utCmsHssContent)));
        SSF_ASSERT(SSFCMSVerifyAttached(&sd, trust, trustLen, 1u, _UT_CS, now, &res) == true);
        SSF_ASSERT(res.hasSigningTime == true);
        SSF_ASSERT(_utStreamBegins(&sd, 0u, trust, trustLen, 1u, now) == false);
        /* CMS-02: with signed attributes VerifyDigest would check only message-digest, so    */
        /* eContent could be swapped under a valid signature: attached content is refused    */
        SSF_ASSERT(SSFCMSVerifyDigest(&sd, digest, dLen, alg, trust, trustLen, 1u, _UT_CS, now,
                                      &res) ==
                   false);
        memcpy(buf, fam->m[1], fam->mLen[1]);
        at = (uint32_t)(sd.eContent - fam->m[1]);
        buf[at + 9u] ^= 0x01u;
        SSF_ASSERT(SSFCMSParse(buf, fam->mLen[1], &sd) == true);
        SSF_ASSERT(SSFCMSVerifyAttached(&sd, trust, trustLen, 1u, _UT_CS, now, &res) == false);
        buf[at + 9u] ^= 0x01u;
        /* One byte of the signing time inside the signed attributes */
        SSF_ASSERT(SSFCMSParse(buf, fam->mLen[1], &sd) == true);
        at = (uint32_t)(sd.signers[0].signedAttrs - buf);
        for (n = 0; n < sd.signers[0].signedAttrsLen; n++)
        {
            if (memcmp(&buf[at + n], "261204120000Z", 13u) == 0) break;
        }
        SSF_ASSERT(n < sd.signers[0].signedAttrsLen);
        buf[at + n + 5u] = '1';
        SSF_ASSERT(SSFCMSParse(buf, fam->mLen[1], &sd) == true);
        SSF_ASSERT(SSFCMSVerifyAttached(&sd, trust, trustLen, 1u, _UT_CS, now, &res) == false);

        /* ---- C3: no signed attributes, detached (M3) and attached (M4) ---- */
        SSF_ASSERT(SSFCMSParse(fam->m[2], fam->mLen[2], &sd) == true);
        SSF_ASSERT((sd.hasEContent == false) && (sd.signers[0].signedAttrs == NULL));
        /* A digest cannot verify a signature over the content itself */
        SSF_ASSERT(SSFCMSVerifyDigest(&sd, digest, dLen, alg, trust, trustLen, 1u, _UT_CS, now,
                                      &res) ==
                   false);
        for (c = 0; c < (sizeof(chunks) / sizeof(chunks[0])); c++)
        {
            SSF_ASSERT(_utStream(&sd, 0u, trust, trustLen, 1u, now, content,
                                 sizeof(_utCmsHssContent), chunks[c], &res) == true);
            SSF_ASSERT((res.signerIndex == 0u) && (res.hasSigningTime == false));
            SSF_ASSERT(res.hasSignedAttrs == false);
            SSF_ASSERT((res.signerSubject.cnLen == 18u) &&
                       (res.signerSubject.cn[17] == (char)('0' + fam->family)));
        }
        content[0] ^= 0x01u;
        SSF_ASSERT(_utStream(&sd, 0u, trust, trustLen, 1u, now, content,
                             sizeof(_utCmsHssContent), 7u, &res) == false);
        content[0] ^= 0x01u;
        SSF_ASSERT(_utStream(&sd, 0u, trust, trustLen, 1u, now, content,
                             sizeof(_utCmsHssContent) - 1u, 0u, &res) == false);
        SSF_ASSERT(_utStream(&sd, 0u, trust, trustLen, 1u, now, content,
                             sizeof(_utCmsHssContent) + 1u, 0u, &res) == false);
        SSF_ASSERT(_utStream(&sd, 0u, trust, trustLen, 1u, now, content, 0u, 0u, &res) == false);
        SSF_ASSERT(_utStreamBegins(&sd, 1u, trust, trustLen, 1u, now) == false);
        SSF_ASSERT(_utStreamBegins(&sd, 0u, trust, trustLen, 1u, 4102444800ull) == false);

#if SSF_CMS_CONFIG_MAX_SIGNERS >= 2
        /* cms_audit A03: the result names the signer the caller chose, here the second */
        SSF_ASSERT(_utTwoSigners(fam->m[2], fam->mLen[2], buf, sizeof(buf), &n) == true);
        SSF_ASSERT(SSFCMSParse(buf, n, &sd) == true);
        SSF_ASSERT((sd.signersLen == 2u) && (sd.signers[1].signedAttrs == NULL));
        SSF_ASSERT(_utStream(&sd, 1u, trust, trustLen, 1u, now, content,
                             sizeof(_utCmsHssContent), 64u, &res) == true);
        SSF_ASSERT((res.signerIndex == 1u) && (res.hasSignedAttrs == false));
        SSF_ASSERT(res.signerSubject.cnLen == 18u);
        SSF_ASSERT(_utStream(&sd, 0u, trust, trustLen, 1u, now, content,
                             sizeof(_utCmsHssContent), 64u, &res) == true);
        SSF_ASSERT(res.signerIndex == 0u);
        SSF_ASSERT(SSFCMSParse(fam->m[2], fam->mLen[2], &sd) == true);
#endif /* SSF_CMS_CONFIG_MAX_SIGNERS >= 2 */

        /* Malformed HSS signatures fail at Begin: Nspk 1, LM-OTS type changed, short by one */
        memcpy(buf, fam->m[2], fam->mLen[2]);
        at = (uint32_t)(sd.signers[0].signature - fam->m[2]);
        buf[at + 3u] = 0x01u;
        SSF_ASSERT(SSFCMSParse(buf, fam->mLen[2], &sd) == true);
        SSF_ASSERT(_utStreamBegins(&sd, 0u, trust, trustLen, 1u, now) == false);
        buf[at + 3u] = 0x00u;
        buf[at + 11u] ^= 0x7Fu;
        SSF_ASSERT(SSFCMSParse(buf, fam->mLen[2], &sd) == true);
        SSF_ASSERT(_utStreamBegins(&sd, 0u, trust, trustLen, 1u, now) == false);
        buf[at + 11u] ^= 0x7Fu;
        SSF_ASSERT(SSFCMSParse(buf, fam->mLen[2], &sd) == true);
        sd.signers[0].signatureLen--;
        SSF_ASSERT(_utStreamBegins(&sd, 0u, trust, trustLen, 1u, now) == false);

        /* Signature algorithm other than HSS / LMS (last OID byte), signer not found (serial) */
        SSF_ASSERT(SSFCMSParse(buf, fam->mLen[2], &sd) == true);
        at = (uint32_t)(sd.signers[0].sigAlgOidRaw - buf) + sd.signers[0].sigAlgOidRawLen - 1u;
        buf[at] ^= 0x01u;
        SSF_ASSERT(SSFCMSParse(buf, fam->mLen[2], &sd) == true);
        SSF_ASSERT(_utStreamBegins(&sd, 0u, trust, trustLen, 1u, now) == false);
        buf[at] ^= 0x01u;
        SSF_ASSERT(SSFCMSParse(buf, fam->mLen[2], &sd) == true);
        at = (uint32_t)(sd.signers[0].sidSerial - buf);
        buf[at] ^= 0x01u;
        SSF_ASSERT(SSFCMSParse(buf, fam->mLen[2], &sd) == true);
        SSF_ASSERT(_utStreamBegins(&sd, 0u, trust, trustLen, 1u, now) == false);
        buf[at] ^= 0x01u;

        /* Digest algorithm unsupported (SHA3-224) in SignerInfo, or not in digestAlgorithms */
        SSF_ASSERT(SSFCMSParse(buf, fam->mLen[2], &sd) == true);
        at = (uint32_t)(sd.signers[0].digestAlgOidRaw - buf) + sd.signers[0].digestAlgOidRawLen -
             1u;
        n = buf[at];
        buf[at] = 0x07u;
        SSF_ASSERT(SSFCMSParse(buf, fam->mLen[2], &sd) == true);
        SSF_ASSERT(SSFCMSGetDigestAlg(&sd, 0u, &alg) == false);
        SSF_ASSERT(_utStreamBegins(&sd, 0u, trust, trustLen, 1u, now) == false);
        buf[at] = (uint8_t)n;
        SSF_ASSERT(SSFCMSParse(buf, fam->mLen[2], &sd) == true);
        at = (uint32_t)(sd.digestAlgOidRaw[0] - buf) + sd.digestAlgOidRawLen[0] - 1u;
        buf[at] = 0x07u;
        SSF_ASSERT(SSFCMSParse(buf, fam->mLen[2], &sd) == true);
        SSF_ASSERT(_utStreamBegins(&sd, 0u, trust, trustLen, 1u, now) == false);

        /* M4: attached, no attributes: VerifyAttached signs the content itself */
        SSF_ASSERT(SSFCMSParse(fam->m[3], fam->mLen[3], &sd) == true);
        SSF_ASSERT(SSFCMSVerifyAttached(&sd, trust, trustLen, 1u, _UT_CS, now, &res) == true);
        SSF_ASSERT(res.hasSigningTime == false);
        /* CMS-02: VerifyDigest refuses attached content, even with the matching digest */
        SSF_ASSERT(SSFCMSVerifyDigest(&sd, digest, dLen, alg, trust, trustLen, 1u, _UT_CS, now,
                                      &res) ==
                   false);
        SSF_ASSERT(_utStreamBegins(&sd, 0u, trust, trustLen, 1u, now) == false);
        memcpy(buf, fam->m[3], fam->mLen[3]);
        at = (uint32_t)(sd.eContent - fam->m[3]);
        buf[at] ^= 0x01u;
        SSF_ASSERT(SSFCMSParse(buf, fam->mLen[3], &sd) == true);
        SSF_ASSERT(SSFCMSVerifyAttached(&sd, trust, trustLen, 1u, _UT_CS, now, &res) == false);
    }

    /* ---- 13.4 negatives, each with a valid signature over a changed structure ---- */
#if SSF_LMS_CONFIG_ENABLE_SHAKE_M32 == 1
    trust[0] = _utCmsHss2Root;
    trustLen[0] = sizeof(_utCmsHss2Root);
    SSFSHAKE256(_utCmsHssContent, sizeof(_utCmsHssContent), digest, 64u);
    /* id-shake256 parameters MUST be absent (RFC 8702) */
    SSF_ASSERT(SSFCMSParse(_utCmsHss2ShakeNull, sizeof(_utCmsHss2ShakeNull), &sd) == false);
    /* A SHAKE tree with id-sha256: the digest matches, the pairing does not (RFC 9708 5) */
    SSF_ASSERT(SSFCMSParse(_utCmsHss2DigSha256, sizeof(_utCmsHss2DigSha256), &sd) == true);
    SSFSHA256(_utCmsHssContent, sizeof(_utCmsHssContent), digest, 32u);
    SSF_ASSERT(SSFCMSVerifyDigest(&sd, digest, 32u, SSF_CMS_DIGEST_SHA256, trust, trustLen, 1u,
                                  _UT_CS,
                                  now, &res) == false);
    SSF_ASSERT(_utHssStreamOk(_utCmsHss2DigSha256, sizeof(_utCmsHss2DigSha256), _utCmsHss2Root,
                              sizeof(_utCmsHss2Root)) == false);
    SSF_ASSERT(SSFCMSParse(_utCmsHss2DigSha256NA, sizeof(_utCmsHss2DigSha256NA), &sd) == true);
    SSF_ASSERT(_utStreamBegins(&sd, 0u, trust, trustLen, 1u, now) == false);
#endif /* SSF_LMS_CONFIG_ENABLE_SHAKE_M32 */
#if SSF_LMS_CONFIG_ENABLE_SHA256_M32 == 1
    trust[0] = _utCmsHss0Root;
    trustLen[0] = sizeof(_utCmsHss0Root);
    /* A SHA-256 tree with id-shake256 (a supported digest only when ssfsha3 is built) */
    SSF_ASSERT(SSFCMSParse(_utCmsHss0DigShakeNA, sizeof(_utCmsHss0DigShakeNA), &sd) == true);
    SSF_ASSERT(SSFCMSGetDigestAlg(&sd, 0u, &alg) == (SSF_SHA3_CONFIG_ENABLE == 1));
#if SSF_SHA3_CONFIG_ENABLE == 1
    SSF_ASSERT(alg == SSF_CMS_DIGEST_SHAKE256);
#endif
    SSF_ASSERT(_utStreamBegins(&sd, 0u, trust, trustLen, 1u, now) == false);
    /* signatureAlgorithm parameters NULL (MUST be absent) */
    SSF_ASSERT(SSFCMSParse(_utCmsHss0SigNull, sizeof(_utCmsHss0SigNull), &sd) == true);
    SSF_ASSERT(_utStreamBegins(&sd, 0u, trust, trustLen, 1u, now) == false);
    /* No signed attributes over content that is not id-data (RFC 5652 5.3) */
    SSF_ASSERT(SSFCMSParse(_utCmsHss0NotData, sizeof(_utCmsHss0NotData), &sd) == true);
    SSF_ASSERT(sd.version == 3u);
    SSF_ASSERT(_utStreamBegins(&sd, 0u, trust, trustLen, 1u, now) == false);
    /* CMSAlgorithmProtection naming ecdsa-with-SHA256 */
    SSF_ASSERT(SSFCMSParse(_utCmsHss0ApMismatch, sizeof(_utCmsHss0ApMismatch), &sd) == true);
    SSF_ASSERT(sd.signers[0].hasAlgProtection == true);
    SSF_ASSERT(_utStreamBegins(&sd, 0u, trust, trustLen, 1u, now) == false);
    /* Signer certificate with a P-256 key under an HSS signature algorithm */
    SSF_ASSERT(SSFCMSParse(_utCmsHss0EcLeaf, sizeof(_utCmsHss0EcLeaf), &sd) == true);
    SSF_ASSERT(_utStreamBegins(&sd, 0u, trust, trustLen, 1u, now) == false);
    /* Signer certificate with an HSS key too short to hold L and the LMS type */
    SSF_ASSERT(SSFCMSParse(_utCmsHss0ShortKey, sizeof(_utCmsHss0ShortKey), &sd) == true);
    SSF_ASSERT(_utStreamBegins(&sd, 0u, trust, trustLen, 1u, now) == false);

    /* ---- C6: context handling and DBC ---- */
    SSF_ASSERT(SSFCMSParse(_utCmsHss0M3, sizeof(_utCmsHss0M3), &sd) == true);
    memset(&ctx, 0, sizeof(ctx));
    SSF_ASSERT_TEST(SSFCMSVerifyStreamBegin(NULL, &sd, 0u, trust, trustLen, 1u, _UT_CS, now));
    SSF_ASSERT_TEST(SSFCMSVerifyStreamBegin(&ctx, NULL, 0u, trust, trustLen, 1u, _UT_CS, now));
    SSF_ASSERT_TEST(SSFCMSVerifyStreamBegin(&ctx, &sd, 0u, NULL, trustLen, 1u, _UT_CS, now));
    SSF_ASSERT_TEST(SSFCMSVerifyStreamBegin(&ctx, &sd, 0u, trust, NULL, 1u, _UT_CS, now));
    SSF_ASSERT_TEST(SSFCMSVerifyStreamBegin(&ctx, &sd, 0u, trust, trustLen, 0u, _UT_CS, now));
    SSF_ASSERT_TEST(SSFCMSVerifyStreamUpdate(&ctx, content, 1u));
    SSF_ASSERT_TEST(SSFCMSVerifyStreamEnd(&ctx, &res));
    SSF_ASSERT_TEST(SSFCMSVerifyStreamDeInit(&ctx));
    SSF_ASSERT(SSFCMSVerifyStreamBegin(&ctx, &sd, 0u, trust, trustLen, 1u, _UT_CS, now) == true);
    /* Begun twice without End */
    SSF_ASSERT_TEST(SSFCMSVerifyStreamBegin(&ctx, &sd, 0u, trust, trustLen, 1u, _UT_CS, now));
    SSF_ASSERT_TEST(SSFCMSVerifyStreamUpdate(NULL, content, 1u));
    SSF_ASSERT_TEST(SSFCMSVerifyStreamUpdate(&ctx, NULL, 1u));
    SSF_ASSERT_TEST(SSFCMSVerifyStreamEnd(NULL, &res));
    SSF_ASSERT_TEST(SSFCMSVerifyStreamEnd(&ctx, NULL));
    SSF_ASSERT_TEST(SSFCMSVerifyStreamDeInit(NULL));
    /* cms_audit A03: a begun context whose marker alone is wrong is refused by all three */
    ctx.magic ^= 0x01u;
    SSF_ASSERT_TEST(SSFCMSVerifyStreamUpdate(&ctx, content, 1u));
    SSF_ASSERT_TEST(SSFCMSVerifyStreamEnd(&ctx, &res));
    SSF_ASSERT_TEST(SSFCMSVerifyStreamDeInit(&ctx));
    ctx.magic ^= 0x01u;
    SSFCMSVerifyStreamDeInit(&ctx);
    SSF_ASSERT(ctx.magic == 0u);
    /* A refused Begin still leaves a context Update and End accept */
    SSF_ASSERT(SSFCMSVerifyStreamBegin(&ctx, &sd, 1u, trust, trustLen, 1u, _UT_CS, now) == false);
    SSFCMSVerifyStreamUpdate(&ctx, content, 1u);
    SSF_ASSERT(SSFCMSVerifyStreamEnd(&ctx, &res) == false);
    SSF_ASSERT(ctx.magic == 0u);
    /* After a refused Begin a new Begin may follow without End or DeInit */
    SSF_ASSERT(SSFCMSVerifyStreamBegin(&ctx, &sd, 1u, trust, trustLen, 1u, _UT_CS, now) == false);
    SSF_ASSERT(SSFCMSVerifyStreamBegin(&ctx, &sd, 1u, trust, trustLen, 1u, _UT_CS, now) == false);
    SSF_ASSERT(SSFCMSVerifyStreamBegin(&ctx, &sd, 0u, trust, trustLen, 1u, _UT_CS, now) == true);
    SSFCMSVerifyStreamDeInit(&ctx);
    SSF_ASSERT(ctx.magic == 0u);
#else
    (void)ctx;
#endif /* SSF_LMS_CONFIG_ENABLE_SHA256_M32 */
}
#endif /* SSF_LMS_ENABLE */

/* --------------------------------------------------------------------------------------------- */
/* Stream of content through signer 0 of the message parsed from buf, whose bytes change after   */
/* Begin: swapLen bytes at buf[at] are written from swap (restored before End when restore).     */
/* Begin must accept; returns End's result.                                                      */
/* --------------------------------------------------------------------------------------------- */
/* ML-DSA signers (RFC 9882; wip/mldsa_plan.txt 14.5, gen_cms_mldsa.py)                          */
/* --------------------------------------------------------------------------------------------- */
#include "ssfcms_ut_mldsa.h"

#if ((SSF_MLDSA_ENABLE) || (SSF_SLHDSA_ENABLE)) && (SSF_CMS_CONFIG_MAX_CERTS >= 2)
/* --------------------------------------------------------------------------------------------- */
/* Gives the 13-byte digest AlgorithmIdentifier at alg an INTEGER as parameters, length kept.    */
/* --------------------------------------------------------------------------------------------- */
static void _utDigestAlgIntParams(uint8_t *alg)
{
    static const uint8_t header[] = { 0x30u, 0x0Bu, 0x06u, 0x09u };

    SSF_REQUIRE(alg != NULL);
    SSF_REQUIRE(memcmp(alg, header, sizeof(header)) == 0);

    /* An OID 3 bytes shorter makes room for INTEGER 5 */
    alg[3] = 0x06u;
    alg[10] = 0x02u;
    alg[11] = 0x01u;
    alg[12] = 0x05u;
}
#endif /* (SSF_MLDSA_ENABLE || SSF_SLHDSA_ENABLE) && SSF_CMS_CONFIG_MAX_CERTS >= 2 */

static uint8_t _utMldsaBuf[SSF_CMS_CONFIG_MAX_DER_LEN];      /* A message edited by the tests */
#define _UT_MLDSA_NOW (1800000000ull)           /* 2027-01-15, within every certificate */
#define _UT_MLDSA_LATE (4102444800ull)          /* 2100-01-01, after every certificate */

/* --------------------------------------------------------------------------------------------- */
/* C1: an RFC 9882 Appendix B message of one set, signed by the RFC 9881 certificate given as    */
/* the anchor. With the set off the message parses and no signer verifies.                       */
/* --------------------------------------------------------------------------------------------- */
static void _utMldsaRfc(const uint8_t *msg, uint32_t msgLen, const uint8_t *cert,
                        uint32_t certLen, uint32_t sigSize, bool enabled)
{
    static SSFCMSSignedData_t sd;
    SSFCMSVerifyResult_t res;
    SSFCMSDigestAlg_t alg;
    uint8_t digest[SSF_SHA2_512_BYTE_SIZE];
    const uint8_t *trust[1];
    uint32_t trustLen[1];
    uint32_t at;

    SSF_REQUIRE(msgLen <= sizeof(_utMldsaBuf));

    trust[0] = cert;
    trustLen[0] = certLen;
    SSF_ASSERT(SSFCMSParse(msg, msgLen, &sd) == true);
    SSF_ASSERT((sd.signersLen == 1u) && (sd.certsLen == 0u) && (sd.hasEContent == true));
    SSF_ASSERT((sd.signers[0].signedAttrs != NULL) && (sd.signers[0].signatureLen == sigSize));
    SSF_ASSERT(sd.signers[0].sigAlgParamsLen == 0u);
    SSF_ASSERT((SSFCMSGetDigestAlg(&sd, 0u, &alg) == true) && (alg == SSF_CMS_DIGEST_SHA512));
    SSF_ASSERT(SSFCMSVerifyAttached(&sd, trust, trustLen, 1u, _UT_CS, _UT_MLDSA_NOW,
                                    &res) == enabled);
    SSF_ASSERT(res.hasSignedAttrs == enabled);
    /* CMS-02: attached content is refused by VerifyDigest, even with its digest */
    SSFSHA512(sd.eContent, sd.eContentLen, digest, sizeof(digest));
    SSF_ASSERT(SSFCMSVerifyDigest(&sd, digest, sizeof(digest), SSF_CMS_DIGEST_SHA512, trust,
                                  trustLen, 1u, _UT_CS, _UT_MLDSA_NOW, &res) == false);
    SSF_ASSERT(_utStreamBegins(&sd, 0u, trust, trustLen, 1u, _UT_MLDSA_NOW) == false);

    /* A changed content byte, a changed signature byte */
    memcpy(_utMldsaBuf, msg, msgLen);
    at = (uint32_t)(sd.eContent - msg);
    _utMldsaBuf[at] ^= 0x01u;
    SSF_ASSERT(SSFCMSParse(_utMldsaBuf, msgLen, &sd) == true);
    SSF_ASSERT(SSFCMSVerifyAttached(&sd, trust, trustLen, 1u, _UT_CS, _UT_MLDSA_NOW,
                                    &res) == false);
    _utMldsaBuf[at] ^= 0x01u;
    _utMldsaBuf[msgLen - 9u] ^= 0x40u;
    SSF_ASSERT(SSFCMSParse(_utMldsaBuf, msgLen, &sd) == true);
    SSF_ASSERT(SSFCMSVerifyAttached(&sd, trust, trustLen, 1u, _UT_CS, _UT_MLDSA_NOW,
                                    &res) == false);
    SSF_ASSERT(res.hasSignedAttrs == false);
}

#if (SSF_MLDSA_ENABLE) && (SSF_CMS_CONFIG_MAX_CERTS >= 2)
/* The six generated messages of one parameter set */
typedef struct
{
    uint32_t n;                         /* 44, 65 or 87 */
    const uint8_t *ac; uint32_t acLen;
    const uint8_t *k; uint32_t kLen;
    const uint8_t *s256; uint32_t s256Len;
    const uint8_t *s384; uint32_t s384Len;
    const uint8_t *na; uint32_t naLen;
    const uint8_t *nd; uint32_t ndLen;
} _utMldsaMsgs_t;

/* --------------------------------------------------------------------------------------------- */
/* Returns true if der, edited by the caller, parses and its detached content streams.           */
/* --------------------------------------------------------------------------------------------- */
static bool _utMldsaStreamOk(const uint8_t *der, uint32_t derLen, const uint8_t **trust,
                             const uint32_t *trustLen, uint8_t trustCount)
{
    SSFCMSSignedData_t sd;
    SSFCMSVerifyResult_t res;

    if (!SSFCMSParse(der, derLen, &sd)) return false;
    return _utStream(&sd, 0u, trust, trustLen, trustCount, _UT_MLDSA_NOW, _utCmsMldsaContent,
                     (uint32_t)sizeof(_utCmsMldsaContent) - 1u, 0u, &res);
}

/* --------------------------------------------------------------------------------------------- */
/* C2..C6 for one enabled parameter set.                                                         */
/* --------------------------------------------------------------------------------------------- */
static void _utMldsaSet(const _utMldsaMsgs_t *m)
{
    static const uint32_t chunks[] = { 0u, 1u, 7u, 26u };
    static const uint8_t nullParams[] = { 0x05u, 0x00u };
    static uint8_t certs[SSF_CMS_CONFIG_MAX_DER_LEN];   /* AC again, for the leaf to be edited */
    static uint8_t content[sizeof(_utCmsMldsaContent)];
    static SSFCMSSignedData_t sd;
    static SSFCMSSignedData_t sdc;
    static SSFX509Cert_t cert;
    SSFCMSVerifyResult_t res;
    SSFCMSDigestAlg_t alg;
    SSFCMSStreamContext_t ctx;
    uint8_t digest[SSF_SHA2_512_BYTE_SIZE];
    const uint8_t *trust[2];            /* The root, then the leaf for messages without it */
    uint32_t trustLen[2];
    const uint8_t *other[1];
    uint32_t otherLen[1];
    const uint32_t cLen = (uint32_t)sizeof(_utCmsMldsaContent) - 1u;
    uint32_t leafAt;
    uint32_t at;
    uint32_t c;
    uint8_t otherSet;
    uint8_t digestByte;

    SSF_REQUIRE(m != NULL);
    SSF_REQUIRE(m->acLen <= sizeof(_utMldsaBuf));

    memcpy(content, _utCmsMldsaContent, sizeof(content));
    other[0] = _utFixRootDer;
    otherLen[0] = sizeof(_utFixRootDer);

    /* ---- AC: signed attributes, SHA-512, attached, the leaf and its root embedded ---- */
    /* C6: larger than the 8192-byte limit of before ML-DSA                               */
    SSF_ASSERT(m->acLen > 8192u);
    SSF_ASSERT(SSFCMSParse(m->ac, m->acLen, &sd) == true);
    SSF_ASSERT((sd.signersLen == 1u) && (sd.certsLen == 2u) && (sd.hasEContent == true));
    SSF_ASSERT((sd.eContentLen == cLen) && (memcmp(sd.eContent, content, cLen) == 0));
    SSF_ASSERT(sd.signers[0].hasSigningTime == true);
    SSF_ASSERT(SSFX509Parse(sd.certs[0].der, sd.certs[0].derLen, &cert) == true);
    c = cert.isCA ? 0u : 1u;            /* Index of the root; the leaf is the other one */
    trust[0] = sd.certs[c].der;
    trustLen[0] = sd.certs[c].derLen;
    trust[1] = sd.certs[1u - c].der;
    trustLen[1] = sd.certs[1u - c].derLen;
    leafAt = (uint32_t)(trust[1] - m->ac);
    SSF_ASSERT(SSFX509Parse(trust[0], trustLen[0], &cert) == true);
    SSF_ASSERT(cert.isCA == true);
    SSF_ASSERT(SSFCMSVerifyAttached(&sd, trust, trustLen, 1u, _UT_CS, _UT_MLDSA_NOW,
                                    &res) == true);
    SSF_ASSERT((res.signerIndex == 0u) && (res.hasSignedAttrs == true));
    SSF_ASSERT((res.signerSubject.cnLen == 20u) &&
               (memcmp(res.signerSubject.cn, "SSF ML-DSA-", 11u) == 0) &&
               (memcmp(&res.signerSubject.cn[13], " Signer", 7u) == 0));
    SSF_ASSERT((SSFCMSGetDigestAlg(&sd, 0u, &alg) == true) && (alg == SSF_CMS_DIGEST_SHA512));
    /* CMS-02: attached content is refused by VerifyDigest, even with its digest; the digest */
    /* mismatches are checked on the detached message K below                               */
    SSFSHA512(content, cLen, digest, sizeof(digest));
    SSF_ASSERT(SSFCMSVerifyDigest(&sd, digest, sizeof(digest), SSF_CMS_DIGEST_SHA512, trust,
                                  trustLen, 1u, _UT_CS, _UT_MLDSA_NOW, &res) == false);
    /* Another anchor; after the certificates expire; the content is attached, not streamed */
    SSF_ASSERT(SSFCMSVerifyAttached(&sd, other, otherLen, 1u, _UT_CS, _UT_MLDSA_NOW,
                                    &res) == false);
    SSF_ASSERT(SSFCMSVerifyAttached(&sd, trust, trustLen, 1u, _UT_CS, _UT_MLDSA_LATE,
                                    &res) == false);
    SSF_ASSERT(_utStreamBegins(&sd, 0u, trust, trustLen, 1u, _UT_MLDSA_NOW) == false);

    /* A changed content byte, signature byte, message-digest byte */
    memcpy(_utMldsaBuf, m->ac, m->acLen);
    at = (uint32_t)(sd.eContent - m->ac);
    _utMldsaBuf[at] ^= 0x01u;
    SSF_ASSERT(SSFCMSParse(_utMldsaBuf, m->acLen, &sdc) == true);
    SSF_ASSERT(SSFCMSVerifyAttached(&sdc, trust, trustLen, 1u, _UT_CS, _UT_MLDSA_NOW,
                                    &res) == false);
    _utMldsaBuf[at] ^= 0x01u;
    at = (uint32_t)(sd.signers[0].signature - m->ac) + 100u;
    _utMldsaBuf[at] ^= 0x01u;
    SSF_ASSERT(SSFCMSParse(_utMldsaBuf, m->acLen, &sdc) == true);
    SSF_ASSERT(SSFCMSVerifyAttached(&sdc, trust, trustLen, 1u, _UT_CS, _UT_MLDSA_NOW,
                                    &res) == false);
    _utMldsaBuf[at] ^= 0x01u;
    at = (uint32_t)(sd.signers[0].messageDigest - m->ac);
    _utMldsaBuf[at] ^= 0x01u;
    SSF_ASSERT(SSFCMSParse(_utMldsaBuf, m->acLen, &sdc) == true);
    SSF_ASSERT(SSFCMSVerifyAttached(&sdc, trust, trustLen, 1u, _UT_CS, _UT_MLDSA_NOW,
                                    &res) == false);

    /* With attributes the digest algorithm counts: one not listed or not known fails */
    memcpy(_utMldsaBuf, m->ac, m->acLen);
    at = (uint32_t)(sd.digestAlgOidRaw[0] - m->ac) + 8u;
    _utMldsaBuf[at] ^= 0x7Fu;
    SSF_ASSERT(SSFCMSParse(_utMldsaBuf, m->acLen, &sdc) == true);
    SSF_ASSERT(SSFCMSVerifyAttached(&sdc, trust, trustLen, 1u, _UT_CS, _UT_MLDSA_NOW,
                                    &res) == false);
    _utMldsaBuf[at] ^= 0x7Fu;
    _utDigestAlgIntParams(&_utMldsaBuf[(uint32_t)(sd.signers[0].digestAlgOidRaw - m->ac) - 4u]);
    SSF_ASSERT(SSFCMSParse(_utMldsaBuf, m->acLen, &sdc) == true);
    SSF_ASSERT(SSFCMSVerifyAttached(&sdc, trust, trustLen, 1u, _UT_CS, _UT_MLDSA_NOW,
                                    &res) == false);

    /* ---- K: signed attributes, SHAKE256, detached, no certificate (the leaf is given) ---- */
    SSF_ASSERT(SSFCMSParse(m->k, m->kLen, &sd) == true);
    SSF_ASSERT((sd.certsLen == 0u) && (sd.hasEContent == false));
    SSF_ASSERT((SSFCMSGetDigestAlg(&sd, 0u, &alg) == true) && (alg == SSF_CMS_DIGEST_SHAKE256));
    SSFSHAKE256(content, cLen, digest, sizeof(digest));
    SSF_ASSERT(SSFCMSVerifyDigest(&sd, digest, sizeof(digest), SSF_CMS_DIGEST_SHAKE256, trust,
                                  trustLen, 2u, _UT_CS, _UT_MLDSA_NOW, &res) == true);
    SSF_ASSERT(res.hasSignedAttrs == true);
    /* The digest under another algorithm's name, or with one bit changed */
    SSF_ASSERT(SSFCMSVerifyDigest(&sd, digest, sizeof(digest), SSF_CMS_DIGEST_SHA512, trust,
                                  trustLen, 2u, _UT_CS, _UT_MLDSA_NOW, &res) == false);
    digest[0] ^= 0x01u;
    SSF_ASSERT(SSFCMSVerifyDigest(&sd, digest, sizeof(digest), SSF_CMS_DIGEST_SHAKE256, trust,
                                  trustLen, 2u, _UT_CS, _UT_MLDSA_NOW, &res) == false);
    digest[0] ^= 0x01u;
    SSF_ASSERT(SSFCMSVerifyAttached(&sd, trust, trustLen, 2u, _UT_CS, _UT_MLDSA_NOW,
                                    &res) == false);
    for (c = 0; c < (sizeof(chunks) / sizeof(chunks[0])); c++)
    {
        SSF_ASSERT(_utStream(&sd, 0u, trust, trustLen, 2u, _UT_MLDSA_NOW, content, cLen,
                             chunks[c], &res) == true);
        SSF_ASSERT((res.hasSignedAttrs == true) && (res.signerSubject.cnLen == 20u));
    }
    content[3] ^= 0x01u;
    SSF_ASSERT(_utStream(&sd, 0u, trust, trustLen, 2u, _UT_MLDSA_NOW, content, cLen, 0u,
                         &res) == false);
    content[3] ^= 0x01u;
    SSF_ASSERT(_utStream(&sd, 0u, trust, trustLen, 2u, _UT_MLDSA_NOW, content, cLen - 1u, 0u,
                         &res) == false);
    /* Without the leaf the signer is not found */
    SSF_ASSERT(_utStreamBegins(&sd, 0u, trust, trustLen, 1u, _UT_MLDSA_NOW) == false);

    /* ---- C4: SHA-256 only with ML-DSA-44, SHA-384 not with ML-DSA-87 (RFC 9882 Table 1) ---- */
    SSF_ASSERT(SSFCMSParse(m->s256, m->s256Len, &sd) == true);
    SSF_ASSERT((SSFCMSGetDigestAlg(&sd, 0u, &alg) == true) && (alg == SSF_CMS_DIGEST_SHA256));
    SSFSHA256(content, cLen, digest, sizeof(digest));
    SSF_ASSERT(SSFCMSVerifyDigest(&sd, digest, SSF_SHA2_256_BYTE_SIZE, SSF_CMS_DIGEST_SHA256,
                                  trust, trustLen, 2u, _UT_CS, _UT_MLDSA_NOW,
                                  &res) == (m->n == 44u));
    SSF_ASSERT(_utStream(&sd, 0u, trust, trustLen, 2u, _UT_MLDSA_NOW, content, cLen, 0u,
                         &res) == (m->n == 44u));
    SSF_ASSERT(SSFCMSParse(m->s384, m->s384Len, &sd) == true);
    SSF_ASSERT((SSFCMSGetDigestAlg(&sd, 0u, &alg) == true) && (alg == SSF_CMS_DIGEST_SHA384));
    SSFSHA384(content, cLen, digest, sizeof(digest));
    SSF_ASSERT(SSFCMSVerifyDigest(&sd, digest, SSF_SHA2_384_BYTE_SIZE, SSF_CMS_DIGEST_SHA384,
                                  trust, trustLen, 2u, _UT_CS, _UT_MLDSA_NOW,
                                  &res) == (m->n != 87u));
    SSF_ASSERT(_utStream(&sd, 0u, trust, trustLen, 2u, _UT_MLDSA_NOW, content, cLen, 0u,
                         &res) == (m->n != 87u));

    /* ---- N: no signed attributes, attached ---- */
    SSF_ASSERT(SSFCMSParse(m->na, m->naLen, &sd) == true);
    SSF_ASSERT((sd.signers[0].signedAttrs == NULL) && (sd.hasEContent == true));
    SSF_ASSERT((SSFCMSGetDigestAlg(&sd, 0u, &alg) == true) && (alg == SSF_CMS_DIGEST_SHA512));
    SSF_ASSERT(SSFCMSVerifyAttached(&sd, trust, trustLen, 2u, _UT_CS, _UT_MLDSA_NOW,
                                    &res) == true);
    SSF_ASSERT((res.hasSignedAttrs == false) && (res.hasSigningTime == false));
    SSF_ASSERT(res.signerSubject.cnLen == 20u);
    SSFSHA512(content, cLen, digest, sizeof(digest));
    SSF_ASSERT(SSFCMSVerifyDigest(&sd, digest, sizeof(digest), SSF_CMS_DIGEST_SHA512, trust,
                                  trustLen, 2u, _UT_CS, _UT_MLDSA_NOW,
                                  &res) == false); /* CMS-02 */
    SSF_ASSERT(_utStreamBegins(&sd, 0u, trust, trustLen, 2u, _UT_MLDSA_NOW) == false);
    /* C5: NULL signature parameters (RFC 9882 3.3: absent) */
    sd.signers[0].sigAlgParams = nullParams;
    sd.signers[0].sigAlgParamsLen = sizeof(nullParams);
    SSF_ASSERT(SSFCMSVerifyAttached(&sd, trust, trustLen, 2u, _UT_CS, _UT_MLDSA_NOW,
                                    &res) == false);
    /* A changed content byte */
    memcpy(_utMldsaBuf, m->na, m->naLen);
    SSF_ASSERT(SSFCMSParse(_utMldsaBuf, m->naLen, &sd) == true);
    at = (uint32_t)(sd.eContent - _utMldsaBuf);
    _utMldsaBuf[at] ^= 0x01u;
    SSF_ASSERT(SSFCMSVerifyAttached(&sd, trust, trustLen, 2u, _UT_CS, _UT_MLDSA_NOW,
                                    &res) == false);
    _utMldsaBuf[at] ^= 0x01u;
    SSF_ASSERT(SSFCMSVerifyAttached(&sd, trust, trustLen, 2u, _UT_CS, _UT_MLDSA_NOW,
                                    &res) == true);
    /* C4 (W02): the digest algorithm is ignored (RFC 9882 3.3): SHA-256 in both places, one */
    /* ssfcms does not know, one not listed and one with bad parameters all verify           */
    at = (uint32_t)(sd.signers[0].digestAlgOidRaw - _utMldsaBuf) + 8u;
    c = (uint32_t)(sd.digestAlgOidRaw[0] - _utMldsaBuf) + 8u;
    SSF_ASSERT((_utMldsaBuf[at] == 0x03u) && (_utMldsaBuf[c] == 0x03u));
    digestByte = _utMldsaBuf[at];
    _utMldsaBuf[at] = 0x01u;
    _utMldsaBuf[c] = 0x01u;
    SSF_ASSERT((SSFCMSGetDigestAlg(&sd, 0u, &alg) == true) && (alg == SSF_CMS_DIGEST_SHA256));
    SSF_ASSERT(SSFCMSVerifyAttached(&sd, trust, trustLen, 2u, _UT_CS, _UT_MLDSA_NOW,
                                    &res) == true);
    _utMldsaBuf[at] = 0x7Fu;
    _utMldsaBuf[c] = 0x7Fu;
    SSF_ASSERT(SSFCMSGetDigestAlg(&sd, 0u, &alg) == false);
    SSF_ASSERT(SSFCMSVerifyAttached(&sd, trust, trustLen, 2u, _UT_CS, _UT_MLDSA_NOW,
                                    &res) == true);
    /* A changed content byte still fails */
    _utMldsaBuf[(uint32_t)(sd.eContent - _utMldsaBuf)] ^= 0x01u;
    SSF_ASSERT(SSFCMSVerifyAttached(&sd, trust, trustLen, 2u, _UT_CS, _UT_MLDSA_NOW,
                                    &res) == false);
    _utMldsaBuf[(uint32_t)(sd.eContent - _utMldsaBuf)] ^= 0x01u;
    /* Unknown and not listed, then known and not listed */
    _utMldsaBuf[c] = digestByte;
    SSF_ASSERT(SSFCMSVerifyAttached(&sd, trust, trustLen, 2u, _UT_CS, _UT_MLDSA_NOW,
                                    &res) == true);
    _utMldsaBuf[at] = digestByte;
    _utMldsaBuf[c] = 0x7Fu;
    SSF_ASSERT(SSFCMSVerifyAttached(&sd, trust, trustLen, 2u, _UT_CS, _UT_MLDSA_NOW,
                                    &res) == true);
    _utMldsaBuf[c] = digestByte;
    /* Parameters that no digest has */
    _utDigestAlgIntParams(&_utMldsaBuf[at - 12u]);
    SSF_ASSERT(SSFCMSParse(_utMldsaBuf, m->naLen, &sd) == true);
    SSF_ASSERT(SSFCMSVerifyAttached(&sd, trust, trustLen, 2u, _UT_CS, _UT_MLDSA_NOW,
                                    &res) == true);
    memcpy(_utMldsaBuf, m->na, m->naLen);
    SSF_ASSERT(SSFCMSParse(_utMldsaBuf, m->naLen, &sd) == true);
    _utMldsaBuf[at] = 0x03u;
    _utMldsaBuf[c] = 0x03u;
    /* C5: the signature labelled as another set's (one that is on by default, so the key */
    /* check refuses it, or off, so the algorithm is unknown); content that is not id-data */
    at = (uint32_t)(sd.signers[0].sigAlgOidRaw - _utMldsaBuf) + 8u;
    otherSet = (uint8_t)((_utMldsaBuf[at] == 0x12u) ? 0x13u : 0x12u);   /* 65 <-> 87, 44 -> 65 */
    _utMldsaBuf[at] = otherSet;
    SSF_ASSERT(SSFCMSVerifyAttached(&sd, trust, trustLen, 2u, _UT_CS, _UT_MLDSA_NOW,
                                    &res) == false);
    _utMldsaBuf[at] = 0x14u;                             /* No such parameter set */
    SSF_ASSERT(SSFCMSVerifyAttached(&sd, trust, trustLen, 2u, _UT_CS, _UT_MLDSA_NOW,
                                    &res) == false);
    memcpy(_utMldsaBuf, m->na, m->naLen);
    at = (uint32_t)(sd.eContentTypeOidRaw - _utMldsaBuf) + sd.eContentTypeOidRawLen - 1u;
    _utMldsaBuf[at] = 0x02u;
    SSF_ASSERT(SSFCMSVerifyAttached(&sd, trust, trustLen, 2u, _UT_CS, _UT_MLDSA_NOW,
                                    &res) == false);

    /* ---- ND: no signed attributes, detached: ssfmldsa streams the content ---- */
    SSF_ASSERT(SSFCMSParse(m->nd, m->ndLen, &sd) == true);
    SSF_ASSERT((sd.signers[0].signedAttrs == NULL) && (sd.hasEContent == false));
    SSF_ASSERT(SSFCMSVerifyDigest(&sd, digest, sizeof(digest), SSF_CMS_DIGEST_SHA512, trust,
                                  trustLen, 2u, _UT_CS, _UT_MLDSA_NOW, &res) == false);
    SSF_ASSERT(SSFCMSVerifyAttached(&sd, trust, trustLen, 2u, _UT_CS, _UT_MLDSA_NOW,
                                    &res) == false);
    for (c = 0; c < (sizeof(chunks) / sizeof(chunks[0])); c++)
    {
        SSF_ASSERT(_utStream(&sd, 0u, trust, trustLen, 2u, _UT_MLDSA_NOW, content, cLen,
                             chunks[c], &res) == true);
        SSF_ASSERT((res.signerIndex == 0u) && (res.hasSignedAttrs == false) &&
                   (res.hasSigningTime == false) && (res.signerSubject.cnLen == 20u));
    }
    /* Changed, short, long and no content */
    content[20] ^= 0x80u;
    SSF_ASSERT(_utStream(&sd, 0u, trust, trustLen, 2u, _UT_MLDSA_NOW, content, cLen, 0u,
                         &res) == false);
    SSF_ASSERT(res.signerSubject.cn == NULL);
    content[20] ^= 0x80u;
    SSF_ASSERT(_utStream(&sd, 0u, trust, trustLen, 2u, _UT_MLDSA_NOW, content, cLen - 1u, 0u,
                         &res) == false);
    SSF_ASSERT(_utStream(&sd, 0u, trust, trustLen, 2u, _UT_MLDSA_NOW, content, cLen + 1u, 0u,
                         &res) == false);
    SSF_ASSERT(_utStream(&sd, 0u, trust, trustLen, 2u, _UT_MLDSA_NOW, content, 0u, 0u,
                         &res) == false);
    /* The signer not found, another anchor, expired; Begin then DeInit */
    SSF_ASSERT(_utStreamBegins(&sd, 0u, trust, trustLen, 1u, _UT_MLDSA_NOW) == false);
    SSF_ASSERT(_utStreamBegins(&sd, 0u, other, otherLen, 1u, _UT_MLDSA_NOW) == false);
    SSF_ASSERT(_utStreamBegins(&sd, 0u, trust, trustLen, 2u, _UT_MLDSA_LATE) == false);
    SSF_ASSERT(_utStreamBegins(&sd, 0u, trust, trustLen, 2u, _UT_MLDSA_NOW) == true);
    /* C5: NULL signature parameters; a signature one byte short (both refused at Begin) */
    sd.signers[0].sigAlgParams = nullParams;
    sd.signers[0].sigAlgParamsLen = sizeof(nullParams);
    SSF_ASSERT(_utStreamBegins(&sd, 0u, trust, trustLen, 2u, _UT_MLDSA_NOW) == false);
    SSF_ASSERT(SSFCMSParse(m->nd, m->ndLen, &sd) == true);
    sd.signers[0].signatureLen -= 1u;
    SSF_ASSERT(_utStreamBegins(&sd, 0u, trust, trustLen, 2u, _UT_MLDSA_NOW) == false);
    /* A changed signature byte: the stream begins, End fails */
    memcpy(_utMldsaBuf, m->nd, m->ndLen);
    SSF_ASSERT(SSFCMSParse(_utMldsaBuf, m->ndLen, &sd) == true);
    at = (uint32_t)(sd.signers[0].signature - _utMldsaBuf) + sd.signers[0].signatureLen - 1u;
    _utMldsaBuf[at] ^= 0x01u;
    SSF_ASSERT(_utStreamBegins(&sd, 0u, trust, trustLen, 2u, _UT_MLDSA_NOW) == true);
    SSF_ASSERT(_utMldsaStreamOk(_utMldsaBuf, m->ndLen, trust, trustLen, 2u) == false);
    _utMldsaBuf[at] ^= 0x01u;
    SSF_ASSERT(_utMldsaStreamOk(_utMldsaBuf, m->ndLen, trust, trustLen, 2u) == true);
    /* C4 (W02): the same digest algorithms stream */
    at = (uint32_t)(sd.signers[0].digestAlgOidRaw - _utMldsaBuf) + 8u;
    c = (uint32_t)(sd.digestAlgOidRaw[0] - _utMldsaBuf) + 8u;
    _utMldsaBuf[at] = 0x01u;
    _utMldsaBuf[c] = 0x01u;
    SSF_ASSERT(_utMldsaStreamOk(_utMldsaBuf, m->ndLen, trust, trustLen, 2u) == true);
    _utMldsaBuf[at] = 0x7Fu;
    _utMldsaBuf[c] = 0x7Fu;
    SSF_ASSERT(_utMldsaStreamOk(_utMldsaBuf, m->ndLen, trust, trustLen, 2u) == true);
    _utMldsaBuf[c] = digestByte;
    SSF_ASSERT(_utMldsaStreamOk(_utMldsaBuf, m->ndLen, trust, trustLen, 2u) == true);
    _utMldsaBuf[at] = digestByte;
    _utMldsaBuf[c] = 0x7Fu;
    SSF_ASSERT(_utMldsaStreamOk(_utMldsaBuf, m->ndLen, trust, trustLen, 2u) == true);
    _utMldsaBuf[c] = digestByte;
    _utDigestAlgIntParams(&_utMldsaBuf[at - 12u]);
    SSF_ASSERT(_utMldsaStreamOk(_utMldsaBuf, m->ndLen, trust, trustLen, 2u) == true);
    memcpy(_utMldsaBuf, m->nd, m->ndLen);
    _utMldsaBuf[at] = 0x03u;
    _utMldsaBuf[c] = 0x03u;
    /* C5: the signature labelled as another set's; content that is not id-data */
    at = (uint32_t)(sd.signers[0].sigAlgOidRaw - _utMldsaBuf) + 8u;
    _utMldsaBuf[at] = otherSet;
    SSF_ASSERT(_utStreamBegins(&sd, 0u, trust, trustLen, 2u, _UT_MLDSA_NOW) == false);
    /* ... and with that set's signature length too, so only the key's label refuses it */
    sd.signers[0].signatureLen = (otherSet == 0x13u) ? 4627u : 3309u;
    SSF_ASSERT(_utStreamBegins(&sd, 0u, trust, trustLen, 2u, _UT_MLDSA_NOW) == false);
    SSF_ASSERT(SSFCMSParse(_utMldsaBuf, m->ndLen, &sd) == true);
    memcpy(_utMldsaBuf, m->nd, m->ndLen);
    at = (uint32_t)(sd.eContentTypeOidRaw - _utMldsaBuf) + sd.eContentTypeOidRawLen - 1u;
    _utMldsaBuf[at] = 0x02u;
    SSF_ASSERT(_utStreamBegins(&sd, 0u, trust, trustLen, 2u, _UT_MLDSA_NOW) == false);
    memcpy(_utMldsaBuf, m->nd, m->ndLen);

    /* C3: the signer certificate changed between Begin and End (the bind): End fails and */
    /* names no signer; put back, the same stream verifies                                */
    memcpy(certs, m->ac, m->acLen);
    trust[1] = &certs[leafAt];
    SSF_ASSERT(SSFX509Parse(trust[1], trustLen[1], &cert) == true);
    at = leafAt + (uint32_t)(cert.subject.cn - trust[1]);
    for (c = 0; c < 2u; c++)
    {
        memset(&ctx, 0, sizeof(ctx));
        SSF_ASSERT(SSFCMSVerifyStreamBegin(&ctx, &sd, 0u, trust, trustLen, 2u, _UT_CS,
                                           _UT_MLDSA_NOW) == true);
        SSFCMSVerifyStreamUpdate(&ctx, content, cLen);
        if (c == 0u) certs[at] ^= 0x20u;
        SSF_ASSERT(SSFCMSVerifyStreamEnd(&ctx, &res) == (c == 1u));
        SSF_ASSERT((res.signerSubject.cn != NULL) == (c == 1u));
        if (c == 0u) certs[at] ^= 0x20u;
    }
}
#endif /* SSF_MLDSA_ENABLE && SSF_CMS_CONFIG_MAX_CERTS >= 2 */

/* --------------------------------------------------------------------------------------------- */
/* C1..C6 for ML-DSA signers.                                                                    */
/* --------------------------------------------------------------------------------------------- */
static void _utMldsaTest(void)
{
    _utMldsaRfc(_utCmsRfc9882Msg44, sizeof(_utCmsRfc9882Msg44), _utCmsRfc9881Cert44,
                sizeof(_utCmsRfc9881Cert44), 2420u, SSF_MLDSA_CONFIG_ENABLE_44 == 1);
    _utMldsaRfc(_utCmsRfc9882Msg65, sizeof(_utCmsRfc9882Msg65), _utCmsRfc9881Cert65,
                sizeof(_utCmsRfc9881Cert65), 3309u, SSF_MLDSA_CONFIG_ENABLE_65 == 1);
    _utMldsaRfc(_utCmsRfc9882Msg87, sizeof(_utCmsRfc9882Msg87), _utCmsRfc9881Cert87,
                sizeof(_utCmsRfc9881Cert87), 4627u, SSF_MLDSA_CONFIG_ENABLE_87 == 1);
#if SSF_CMS_CONFIG_MAX_CERTS >= 2
#define _UT_MLDSA_MSGS(n) \
    { n##u, _utCmsMldsa##n##AC, sizeof(_utCmsMldsa##n##AC), _utCmsMldsa##n##K, \
      sizeof(_utCmsMldsa##n##K), _utCmsMldsa##n##S256, sizeof(_utCmsMldsa##n##S256), \
      _utCmsMldsa##n##S384, sizeof(_utCmsMldsa##n##S384), _utCmsMldsa##n##N, \
      sizeof(_utCmsMldsa##n##N), _utCmsMldsa##n##ND, sizeof(_utCmsMldsa##n##ND) }
#if SSF_MLDSA_CONFIG_ENABLE_44 == 1
    {
        static const _utMldsaMsgs_t m = _UT_MLDSA_MSGS(44);
        _utMldsaSet(&m);
    }
#endif
#if SSF_MLDSA_CONFIG_ENABLE_65 == 1
    {
        static const _utMldsaMsgs_t m = _UT_MLDSA_MSGS(65);
        _utMldsaSet(&m);
    }
#endif
#if SSF_MLDSA_CONFIG_ENABLE_87 == 1
    {
        static const _utMldsaMsgs_t m = _UT_MLDSA_MSGS(87);
        _utMldsaSet(&m);
    }
#endif
#endif /* SSF_CMS_CONFIG_MAX_CERTS */
}

/* --------------------------------------------------------------------------------------------- */
/* SLH-DSA signers (RFC 9814; wip/slhdsa_plan.txt 13.5, gen_cms_slhdsa.py)                       */
/* --------------------------------------------------------------------------------------------- */
#include "ssfcms_ut_slhdsa.h"

#define _UT_SLHDSA_NOW (1800000000ull)          /* 2027-01-15, within every certificate */
#define _UT_SLHDSA_LATE (4102444800ull)         /* 2100-01-01, after every certificate */

/* The generated messages of one parameter set */
typedef struct
{
    uint32_t n2;                        /* 2n: 32, 48 or 64 */
    SSFCMSDigestAlg_t alg;              /* The set's RFC 9814 digest: AC's, N's and ND's */
    const uint8_t *ac; uint32_t acLen;
    const uint8_t *d[3]; uint32_t dLen[3];
    const SSFCMSDigestAlg_t *dAlg;      /* The digests of d[0..2] */
    const uint8_t *na; uint32_t naLen;
    const uint8_t *nd; uint32_t ndLen;
} _utSlhdsaMsgs_t;

#define _UT_SLHDSA_MSGS(nm, n2, a) \
    { n2##u, (a), _utCmsSlhdsa##nm##AC, sizeof(_utCmsSlhdsa##nm##AC), \
      { _utCmsSlhdsa##nm##D0, _utCmsSlhdsa##nm##D1, _utCmsSlhdsa##nm##D2 }, \
      { sizeof(_utCmsSlhdsa##nm##D0), sizeof(_utCmsSlhdsa##nm##D1), \
        sizeof(_utCmsSlhdsa##nm##D2) }, _utCmsSlhdsa##nm##DAlg, _utCmsSlhdsa##nm##N, \
      sizeof(_utCmsSlhdsa##nm##N), _utCmsSlhdsa##nm##ND, sizeof(_utCmsSlhdsa##nm##ND) }

/* --------------------------------------------------------------------------------------------- */
/* Returns true if ssfcms knows digest alg in this build (SHAKE needs ssfsha3).                  */
/* --------------------------------------------------------------------------------------------- */
static bool _utSlhdsaAlgKnown(SSFCMSDigestAlg_t alg)
{
    if ((alg == SSF_CMS_DIGEST_SHAKE256) || (alg == SSF_CMS_DIGEST_SHAKE128))
    {
        return (SSF_SHA3_CONFIG_ENABLE == 1);
    }
    return true;
}

#if (SSF_SLHDSA_CONFIG_ENABLE_SHA2 == 0) || (SSF_SLHDSA_CONFIG_ENABLE_SHAKE == 0) || \
    (SSF_CMS_CONFIG_MAX_CERTS < 2)
/* --------------------------------------------------------------------------------------------- */
/* Z4: one 128s set whose family is off: each message parses and none verifies, attached, by    */
/* digest or streamed (one whose digest this build does not know cannot report it).              */
/* --------------------------------------------------------------------------------------------- */
static void _utSlhdsaOff(const uint8_t *ac, uint32_t acLen, const uint8_t *const *d,
                         const uint32_t *dLen, const SSFCMSDigestAlg_t *dAlg,
                         SSFCMSDigestAlg_t alg, const uint8_t *na, uint32_t naLen,
                         const uint8_t *nd, uint32_t ndLen)
{
    static SSFCMSSignedData_t sd;
    static SSFCMSSignedData_t sdc;
    SSFCMSVerifyResult_t res;
    const uint8_t *trust[2];
    uint32_t trustLen[2];
    SSFCMSDigestAlg_t dAlgOut;
    uint32_t j;

    SSF_ASSERT(SSFCMSParse(ac, acLen, &sd) == true);
    SSF_ASSERT(SSFCMSGetDigestAlg(&sd, 0u, &dAlgOut) == _utSlhdsaAlgKnown(alg));
    SSF_ASSERT(sd.certsLen == 2u);
    trust[0] = sd.certs[0].der;
    trustLen[0] = sd.certs[0].derLen;
    trust[1] = sd.certs[1].der;
    trustLen[1] = sd.certs[1].derLen;
    SSF_ASSERT(SSFCMSVerifyAttached(&sd, trust, trustLen, 2u, _UT_CS, _UT_SLHDSA_NOW,
                                    &res) == false);
    for (j = 0; j < 3u; j++)
    {
        SSF_ASSERT(SSFCMSParse(d[j], dLen[j], &sdc) == true);
        SSF_ASSERT(SSFCMSGetDigestAlg(&sdc, 0u, &dAlgOut) == _utSlhdsaAlgKnown(dAlg[j]));
        SSF_ASSERT(_utStream(&sdc, 0u, trust, trustLen, 2u, _UT_SLHDSA_NOW,
                             _utCmsSlhdsaContent, (uint32_t)sizeof(_utCmsSlhdsaContent) - 1u,
                             0u, &res) == false);
    }
    SSF_ASSERT(SSFCMSParse(na, naLen, &sdc) == true);
    SSF_ASSERT(SSFCMSVerifyAttached(&sdc, trust, trustLen, 2u, _UT_CS, _UT_SLHDSA_NOW,
                                    &res) == false);
    SSF_ASSERT(SSFCMSParse(nd, ndLen, &sdc) == true);
    SSF_ASSERT(_utStreamBegins(&sdc, 0u, trust, trustLen, 2u, _UT_SLHDSA_NOW) == false);
}
#endif /* an SLH-DSA family off */

#if (SSF_SLHDSA_ENABLE) && (SSF_CMS_CONFIG_MAX_CERTS >= 2)
static uint8_t _utSlhdsaBuf[SSF_CMS_CONFIG_MAX_DER_LEN];     /* A message edited by the tests */

/* --------------------------------------------------------------------------------------------- */
/* Writes alg's digest of in to out (64 bytes); returns its length.                              */
/* --------------------------------------------------------------------------------------------- */
static uint32_t _utSlhdsaDigest(SSFCMSDigestAlg_t alg, const uint8_t *in, uint32_t inLen,
                                uint8_t *out)
{
    SSF_REQUIRE(out != NULL);

    if (alg == SSF_CMS_DIGEST_SHA384)
    {
        SSFSHA384(in, inLen, out, SSF_SHA2_384_BYTE_SIZE);
        return SSF_SHA2_384_BYTE_SIZE;
    }
    if (alg == SSF_CMS_DIGEST_SHA512)
    {
        SSFSHA512(in, inLen, out, SSF_SHA2_512_BYTE_SIZE);
        return SSF_SHA2_512_BYTE_SIZE;
    }
#if SSF_SHA3_CONFIG_ENABLE == 1
    if (alg == SSF_CMS_DIGEST_SHAKE256)
    {
        SSFSHAKE256(in, (size_t)inLen, out, 64u);
        return 64u;
    }
    if (alg == SSF_CMS_DIGEST_SHAKE128)
    {
        SSFSHAKE128(in, (size_t)inLen, out, 32u);
        return 32u;
    }
#endif /* SSF_SHA3_CONFIG_ENABLE */
    SSF_REQUIRE(alg == SSF_CMS_DIGEST_SHA256);
    SSFSHA256(in, inLen, out, SSF_SHA2_256_BYTE_SIZE);
    return SSF_SHA2_256_BYTE_SIZE;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if alg gives at least 2n bytes (RFC 9814 4).                                     */
/* --------------------------------------------------------------------------------------------- */
static bool _utSlhdsaDigestOk(SSFCMSDigestAlg_t alg, uint32_t n2)
{
    if (alg == SSF_CMS_DIGEST_SHA384) return (n2 <= 48u);
    if ((alg == SSF_CMS_DIGEST_SHA256) || (alg == SSF_CMS_DIGEST_SHAKE128)) return (n2 == 32u);
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if der, edited by the caller, parses and its detached content streams.           */
/* --------------------------------------------------------------------------------------------- */
static bool _utSlhdsaStreamOk(const uint8_t *der, uint32_t derLen, const uint8_t **trust,
                              const uint32_t *trustLen, uint8_t trustCount)
{
    SSFCMSSignedData_t sd;
    SSFCMSVerifyResult_t res;

    if (!SSFCMSParse(der, derLen, &sd)) return false;
    return _utStream(&sd, 0u, trust, trustLen, trustCount, _UT_SLHDSA_NOW, _utCmsSlhdsaContent,
                     (uint32_t)sizeof(_utCmsSlhdsaContent) - 1u, 0u, &res);
}

/* --------------------------------------------------------------------------------------------- */
/* Z1..Z5 for one enabled parameter set.                                                         */
/* --------------------------------------------------------------------------------------------- */
static void _utSlhdsaSet(const _utSlhdsaMsgs_t *m)
{
    static const uint32_t chunks[] = { 0u, 1u, 7u, 26u };
    static const uint8_t nullParams[] = { 0x05u, 0x00u };
    static uint8_t certs[SSF_CMS_CONFIG_MAX_DER_LEN];   /* AC again, for the leaf to be edited */
    static uint8_t content[sizeof(_utCmsSlhdsaContent)];
    static SSFCMSSignedData_t sd;
    static SSFCMSSignedData_t sdc;
    static SSFX509Cert_t cert;
    SSFCMSVerifyResult_t res;
    SSFCMSDigestAlg_t alg;
    SSFCMSDigestAlg_t same;
    SSFCMSStreamContext_t ctx;
    uint8_t digest[SSF_SHA2_512_BYTE_SIZE];
    uint32_t digestLen;
    const uint8_t *trust[2];            /* The root, then the leaf for messages without it */
    uint32_t trustLen[2];
    const uint8_t *other[1];
    uint32_t otherLen[1];
    const uint32_t cLen = (uint32_t)sizeof(_utCmsSlhdsaContent) - 1u;
    uint32_t leafAt;
    uint32_t at;
    uint32_t c;
    uint32_t j;
    uint8_t setByte;
    uint8_t sameFam;
    uint8_t digestByte;
    uint8_t sigOid[9];
    SSFCMSSignerInfo_t keep;
    bool ok;

    SSF_REQUIRE(m != NULL);
    SSF_REQUIRE(m->acLen <= sizeof(_utSlhdsaBuf));
    SSF_REQUIRE(m->acLen <= sizeof(certs));

    memcpy(content, _utCmsSlhdsaContent, sizeof(content));
    other[0] = _utFixRootDer;
    otherLen[0] = sizeof(_utFixRootDer);

    /* ---- AC: signed attributes, the set's digest, attached, the leaf and its root embedded ---- */
    /* Z5: larger than the 24576-byte limit of before SLH-DSA                                     */
    SSF_ASSERT(m->acLen > 24576u);
    SSF_ASSERT(SSFCMSParse(m->ac, m->acLen, &sd) == true);
    SSF_ASSERT((sd.signersLen == 1u) && (sd.certsLen == 2u) && (sd.hasEContent == true));
    SSF_ASSERT((sd.eContentLen == cLen) && (memcmp(sd.eContent, content, cLen) == 0));
    SSF_ASSERT(sd.signers[0].hasSigningTime == true);
    SSF_ASSERT(SSFX509Parse(sd.certs[0].der, sd.certs[0].derLen, &cert) == true);
    c = cert.isCA ? 0u : 1u;            /* Index of the root; the leaf is the other one */
    trust[0] = sd.certs[c].der;
    trustLen[0] = sd.certs[c].derLen;
    trust[1] = sd.certs[1u - c].der;
    trustLen[1] = sd.certs[1u - c].derLen;
    leafAt = (uint32_t)(trust[1] - m->ac);
    SSF_ASSERT(SSFX509Parse(trust[0], trustLen[0], &cert) == true);
    SSF_ASSERT(cert.isCA == true);
    SSF_ASSERT(SSFCMSVerifyAttached(&sd, trust, trustLen, 1u, _UT_CS, _UT_SLHDSA_NOW,
                                    &res) == true);
    SSF_ASSERT((res.signerIndex == 0u) && (res.hasSignedAttrs == true));
    SSF_ASSERT((res.signerSubject.cnLen > 19u) &&
               (memcmp(res.signerSubject.cn, "SSF SLH-DSA-", 12u) == 0) &&
               (memcmp(&res.signerSubject.cn[res.signerSubject.cnLen - 7u], " Signer", 7u) == 0));
    SSF_ASSERT((SSFCMSGetDigestAlg(&sd, 0u, &alg) == true) && (alg == m->alg));
    /* CMS-02: attached content is refused by VerifyDigest, even with its digest; the digest */
    /* mismatches are checked on the detached messages below                                */
    digestLen = _utSlhdsaDigest(m->alg, content, cLen, digest);
    SSF_ASSERT(SSFCMSVerifyDigest(&sd, digest, digestLen, m->alg, trust, trustLen, 1u, _UT_CS,
                                  _UT_SLHDSA_NOW, &res) == false);
    /* Another anchor; after the certificates expire; the content is attached, not streamed */
    SSF_ASSERT(SSFCMSVerifyAttached(&sd, other, otherLen, 1u, _UT_CS, _UT_SLHDSA_NOW,
                                    &res) == false);
    SSF_ASSERT(SSFCMSVerifyAttached(&sd, trust, trustLen, 1u, _UT_CS, _UT_SLHDSA_LATE,
                                    &res) == false);
    SSF_ASSERT(_utStreamBegins(&sd, 0u, trust, trustLen, 1u, _UT_SLHDSA_NOW) == false);
    /* A changed content byte, signature byte, message-digest byte */
    memcpy(_utSlhdsaBuf, m->ac, m->acLen);
    at = (uint32_t)(sd.eContent - m->ac);
    _utSlhdsaBuf[at] ^= 0x01u;
    SSF_ASSERT(SSFCMSParse(_utSlhdsaBuf, m->acLen, &sdc) == true);
    SSF_ASSERT(SSFCMSVerifyAttached(&sdc, trust, trustLen, 1u, _UT_CS, _UT_SLHDSA_NOW,
                                    &res) == false);
    _utSlhdsaBuf[at] ^= 0x01u;
    at = (uint32_t)(sd.signers[0].signature - m->ac) + 100u;
    _utSlhdsaBuf[at] ^= 0x01u;
    SSF_ASSERT(SSFCMSParse(_utSlhdsaBuf, m->acLen, &sdc) == true);
    SSF_ASSERT(SSFCMSVerifyAttached(&sdc, trust, trustLen, 1u, _UT_CS, _UT_SLHDSA_NOW,
                                    &res) == false);
    _utSlhdsaBuf[at] ^= 0x01u;
    at = (uint32_t)(sd.signers[0].messageDigest - m->ac);
    _utSlhdsaBuf[at] ^= 0x01u;
    SSF_ASSERT(SSFCMSParse(_utSlhdsaBuf, m->acLen, &sdc) == true);
    SSF_ASSERT(SSFCMSVerifyAttached(&sdc, trust, trustLen, 1u, _UT_CS, _UT_SLHDSA_NOW,
                                    &res) == false);
    _utSlhdsaBuf[at] ^= 0x01u;
    SSF_ASSERT(SSFCMSParse(_utSlhdsaBuf, m->acLen, &sdc) == true);
    SSF_ASSERT(SSFCMSVerifyAttached(&sdc, trust, trustLen, 1u, _UT_CS, _UT_SLHDSA_NOW,
                                    &res) == true);

    /* With attributes the digest algorithm counts: one not listed or not known fails */
    memcpy(_utSlhdsaBuf, m->ac, m->acLen);
    at = (uint32_t)(sd.digestAlgOidRaw[0] - m->ac) + 8u;
    _utSlhdsaBuf[at] ^= 0x7Fu;
    SSF_ASSERT(SSFCMSParse(_utSlhdsaBuf, m->acLen, &sdc) == true);
    SSF_ASSERT(SSFCMSVerifyAttached(&sdc, trust, trustLen, 1u, _UT_CS, _UT_SLHDSA_NOW,
                                    &res) == false);
    _utSlhdsaBuf[at] ^= 0x7Fu;
    _utDigestAlgIntParams(&_utSlhdsaBuf[(uint32_t)(sd.signers[0].digestAlgOidRaw - m->ac) - 4u]);
    SSF_ASSERT(SSFCMSParse(_utSlhdsaBuf, m->acLen, &sdc) == true);
    SSF_ASSERT(SSFCMSVerifyAttached(&sdc, trust, trustLen, 1u, _UT_CS, _UT_SLHDSA_NOW,
                                    &res) == false);

    /* ---- D0..D2: signed attributes, detached, no certificate (the leaf is given) ---- */
    /* Z3: SHA-256 and SHAKE128 only when 2n = 32, SHA-384 when 2n <= 48 (RFC 9814 4)      */
    for (j = 0; j < 3u; j++)
    {
        SSF_ASSERT(SSFCMSParse(m->d[j], m->dLen[j], &sd) == true);
        /* A digest this build does not know (SHAKE without ssfsha3) parses but never verifies */
        if (!_utSlhdsaAlgKnown(m->dAlg[j]))
        {
            SSF_ASSERT(SSFCMSGetDigestAlg(&sd, 0u, &alg) == false);
            SSF_ASSERT(_utStream(&sd, 0u, trust, trustLen, 2u, _UT_SLHDSA_NOW, content, cLen, 0u,
                                 &res) == false);
            continue;
        }
        SSF_ASSERT((sd.certsLen == 0u) && (sd.hasEContent == false));
        SSF_ASSERT((SSFCMSGetDigestAlg(&sd, 0u, &alg) == true) && (alg == m->dAlg[j]));
        ok = _utSlhdsaDigestOk(m->dAlg[j], m->n2);
        digestLen = _utSlhdsaDigest(m->dAlg[j], content, cLen, digest);
        SSF_ASSERT(SSFCMSVerifyDigest(&sd, digest, digestLen, m->dAlg[j], trust, trustLen, 2u,
                                      _UT_CS,
                                      _UT_SLHDSA_NOW, &res) == ok);
        /* The digest under the name of another algorithm of its length (SHA-256 <-> SHAKE128, */
        /* SHA-512 <-> SHAKE256), or with one bit changed                                      */
        if (m->dAlg[j] == SSF_CMS_DIGEST_SHA256) same = SSF_CMS_DIGEST_SHAKE128;
        else if (m->dAlg[j] == SSF_CMS_DIGEST_SHAKE128) same = SSF_CMS_DIGEST_SHA256;
        else if (m->dAlg[j] == SSF_CMS_DIGEST_SHA512) same = SSF_CMS_DIGEST_SHAKE256;
        else same = SSF_CMS_DIGEST_SHA512;
        SSF_ASSERT(SSFCMSVerifyDigest(&sd, digest, digestLen, same, trust, trustLen, 2u, _UT_CS,
                                      _UT_SLHDSA_NOW, &res) == false);
        digest[0] ^= 0x01u;
        SSF_ASSERT(SSFCMSVerifyDigest(&sd, digest, digestLen, m->dAlg[j], trust, trustLen, 2u,
                                      _UT_CS,
                                      _UT_SLHDSA_NOW, &res) == false);
        digest[0] ^= 0x01u;
        SSF_ASSERT(SSFCMSVerifyAttached(&sd, trust, trustLen, 2u, _UT_CS, _UT_SLHDSA_NOW,
                                        &res) == false);
        /* B03: a digest too short for the set is refused before any content */
        SSF_ASSERT(_utStreamBegins(&sd, 0u, trust, trustLen, 2u, _UT_SLHDSA_NOW) == ok);
        for (c = 0; c < (sizeof(chunks) / sizeof(chunks[0])); c++)
        {
            SSF_ASSERT(_utStream(&sd, 0u, trust, trustLen, 2u, _UT_SLHDSA_NOW, content, cLen,
                                 chunks[c], &res) == ok);
            SSF_ASSERT(res.hasSignedAttrs == ok);
        }
        if (!ok) continue;
        content[3] ^= 0x01u;
        SSF_ASSERT(_utStream(&sd, 0u, trust, trustLen, 2u, _UT_SLHDSA_NOW, content, cLen, 0u,
                             &res) == false);
        content[3] ^= 0x01u;
        SSF_ASSERT(_utStream(&sd, 0u, trust, trustLen, 2u, _UT_SLHDSA_NOW, content, cLen - 1u,
                             0u, &res) == false);
        /* Without the leaf the signer is not found */
        SSF_ASSERT(_utStreamBegins(&sd, 0u, trust, trustLen, 1u, _UT_SLHDSA_NOW) == false);
        /* B03: parameters present, the signature one byte short or another set's OID are */
        /* refused before any content                                                       */
        keep = sd.signers[0];
        sd.signers[0].sigAlgParams = nullParams;
        sd.signers[0].sigAlgParamsLen = sizeof(nullParams);
        SSF_ASSERT(_utStreamBegins(&sd, 0u, trust, trustLen, 2u, _UT_SLHDSA_NOW) == false);
        sd.signers[0] = keep;
        sd.signers[0].signatureLen--;
        SSF_ASSERT(_utStreamBegins(&sd, 0u, trust, trustLen, 2u, _UT_SLHDSA_NOW) == false);
        sd.signers[0] = keep;
        SSF_ASSERT(keep.sigAlgOidRawLen == sizeof(sigOid));
        memcpy(sigOid, keep.sigAlgOidRaw, sizeof(sigOid));
        sigOid[8] ^= 0x01u;
        sd.signers[0].sigAlgOidRaw = sigOid;
        SSF_ASSERT(_utStreamBegins(&sd, 0u, trust, trustLen, 2u, _UT_SLHDSA_NOW) == false);
        sd.signers[0] = keep;
        SSF_ASSERT(_utStreamBegins(&sd, 0u, trust, trustLen, 2u, _UT_SLHDSA_NOW) == true);
    }

    /* ---- N: no signed attributes, attached ---- */
    SSF_ASSERT(SSFCMSParse(m->na, m->naLen, &sd) == true);
    SSF_ASSERT((sd.signers[0].signedAttrs == NULL) && (sd.hasEContent == true));
    SSF_ASSERT((SSFCMSGetDigestAlg(&sd, 0u, &alg) == true) && (alg == m->alg));
    SSF_ASSERT(SSFCMSVerifyAttached(&sd, trust, trustLen, 2u, _UT_CS, _UT_SLHDSA_NOW,
                                    &res) == true);
    SSF_ASSERT((res.hasSignedAttrs == false) && (res.hasSigningTime == false));
    SSF_ASSERT(res.signerSubject.cnLen > 19u);
    SSF_ASSERT(_utStreamBegins(&sd, 0u, trust, trustLen, 2u, _UT_SLHDSA_NOW) == false);
    /* Z4: NULL signature parameters (RFC 9814 4: absent) */
    sd.signers[0].sigAlgParams = nullParams;
    sd.signers[0].sigAlgParamsLen = sizeof(nullParams);
    SSF_ASSERT(SSFCMSVerifyAttached(&sd, trust, trustLen, 2u, _UT_CS, _UT_SLHDSA_NOW,
                                    &res) == false);
    /* A changed content byte */
    memcpy(_utSlhdsaBuf, m->na, m->naLen);
    SSF_ASSERT(SSFCMSParse(_utSlhdsaBuf, m->naLen, &sd) == true);
    at = (uint32_t)(sd.eContent - _utSlhdsaBuf);
    _utSlhdsaBuf[at] ^= 0x01u;
    SSF_ASSERT(SSFCMSVerifyAttached(&sd, trust, trustLen, 2u, _UT_CS, _UT_SLHDSA_NOW,
                                    &res) == false);
    _utSlhdsaBuf[at] ^= 0x01u;
    SSF_ASSERT(SSFCMSVerifyAttached(&sd, trust, trustLen, 2u, _UT_CS, _UT_SLHDSA_NOW,
                                    &res) == true);
    /* Z3 (X02): the digest algorithm is ignored (RFC 9814 4): SHA-256 (below 2n for the 192  */
    /* and 256 sets) and SHA-384 in both places, one ssfcms does not know, one not listed and */
    /* one with bad parameters all verify                                                     */
    at = (uint32_t)(sd.signers[0].digestAlgOidRaw - _utSlhdsaBuf) + 8u;
    c = (uint32_t)(sd.digestAlgOidRaw[0] - _utSlhdsaBuf) + 8u;
    digestByte = _utSlhdsaBuf[at];
    SSF_ASSERT(_utSlhdsaBuf[c] == digestByte);
    _utSlhdsaBuf[at] = 0x01u;
    _utSlhdsaBuf[c] = 0x01u;
    SSF_ASSERT((SSFCMSGetDigestAlg(&sd, 0u, &alg) == true) && (alg == SSF_CMS_DIGEST_SHA256));
    SSF_ASSERT(SSFCMSVerifyAttached(&sd, trust, trustLen, 2u, _UT_CS, _UT_SLHDSA_NOW,
                                    &res) == true);
    _utSlhdsaBuf[at] = 0x02u;
    _utSlhdsaBuf[c] = 0x02u;
    SSF_ASSERT(SSFCMSVerifyAttached(&sd, trust, trustLen, 2u, _UT_CS, _UT_SLHDSA_NOW,
                                    &res) == true);
    _utSlhdsaBuf[at] = 0x7Fu;
    _utSlhdsaBuf[c] = 0x7Fu;
    SSF_ASSERT(SSFCMSGetDigestAlg(&sd, 0u, &alg) == false);
    SSF_ASSERT(SSFCMSVerifyAttached(&sd, trust, trustLen, 2u, _UT_CS, _UT_SLHDSA_NOW,
                                    &res) == true);
    /* A changed content byte still fails */
    _utSlhdsaBuf[(uint32_t)(sd.eContent - _utSlhdsaBuf)] ^= 0x01u;
    SSF_ASSERT(SSFCMSVerifyAttached(&sd, trust, trustLen, 2u, _UT_CS, _UT_SLHDSA_NOW,
                                    &res) == false);
    _utSlhdsaBuf[(uint32_t)(sd.eContent - _utSlhdsaBuf)] ^= 0x01u;
    /* Unknown and not listed, then known and not listed */
    _utSlhdsaBuf[c] = digestByte;
    SSF_ASSERT(SSFCMSVerifyAttached(&sd, trust, trustLen, 2u, _UT_CS, _UT_SLHDSA_NOW,
                                    &res) == true);
    _utSlhdsaBuf[at] = digestByte;
    _utSlhdsaBuf[c] = 0x7Fu;
    SSF_ASSERT(SSFCMSVerifyAttached(&sd, trust, trustLen, 2u, _UT_CS, _UT_SLHDSA_NOW,
                                    &res) == true);
    _utSlhdsaBuf[c] = digestByte;
    /* Parameters that no digest has */
    _utDigestAlgIntParams(&_utSlhdsaBuf[at - 12u]);
    SSF_ASSERT(SSFCMSParse(_utSlhdsaBuf, m->naLen, &sd) == true);
    SSF_ASSERT(SSFCMSVerifyAttached(&sd, trust, trustLen, 2u, _UT_CS, _UT_SLHDSA_NOW,
                                    &res) == true);
    memcpy(_utSlhdsaBuf, m->na, m->naLen);
    SSF_ASSERT(SSFCMSParse(_utSlhdsaBuf, m->naLen, &sd) == true);
    _utSlhdsaBuf[at] = digestByte;
    _utSlhdsaBuf[c] = digestByte;
    /* Z4: the signature labelled as another set's: the same family (the other of s / f, n the */
    /* same), the other family (off in a one-family build), past the pure sets, ML-DSA-87      */
    at = (uint32_t)(sd.signers[0].sigAlgOidRaw - _utSlhdsaBuf) + 8u;
    setByte = _utSlhdsaBuf[at];
    sameFam = (uint8_t)(setByte ^ 0x01u);
    _utSlhdsaBuf[at] = sameFam;
    SSF_ASSERT(SSFCMSVerifyAttached(&sd, trust, trustLen, 2u, _UT_CS, _UT_SLHDSA_NOW,
                                    &res) == false);
    _utSlhdsaBuf[at] = (uint8_t)((setByte < 0x1Au) ? (setByte + 6u) : (setByte - 6u));
    SSF_ASSERT(SSFCMSVerifyAttached(&sd, trust, trustLen, 2u, _UT_CS, _UT_SLHDSA_NOW,
                                    &res) == false);
    _utSlhdsaBuf[at] = 0x20u;
    SSF_ASSERT(SSFCMSVerifyAttached(&sd, trust, trustLen, 2u, _UT_CS, _UT_SLHDSA_NOW,
                                    &res) == false);
    _utSlhdsaBuf[at] = 0x13u;
    SSF_ASSERT(SSFCMSVerifyAttached(&sd, trust, trustLen, 2u, _UT_CS, _UT_SLHDSA_NOW,
                                    &res) == false);
    _utSlhdsaBuf[at] = setByte;
    SSF_ASSERT(SSFCMSVerifyAttached(&sd, trust, trustLen, 2u, _UT_CS, _UT_SLHDSA_NOW,
                                    &res) == true);
    /* Content that is not id-data */
    at = (uint32_t)(sd.eContentTypeOidRaw - _utSlhdsaBuf) + sd.eContentTypeOidRawLen - 1u;
    _utSlhdsaBuf[at] = 0x02u;
    SSF_ASSERT(SSFCMSVerifyAttached(&sd, trust, trustLen, 2u, _UT_CS, _UT_SLHDSA_NOW,
                                    &res) == false);

    /* ---- ND: no signed attributes, detached: ssfslhdsa streams the content (X05) ---- */
    SSF_ASSERT(SSFCMSParse(m->nd, m->ndLen, &sd) == true);
    SSF_ASSERT((sd.signers[0].signedAttrs == NULL) && (sd.hasEContent == false));
    digestLen = _utSlhdsaDigest(m->alg, content, cLen, digest);
    SSF_ASSERT(SSFCMSVerifyDigest(&sd, digest, digestLen, m->alg, trust, trustLen, 2u, _UT_CS,
                                  _UT_SLHDSA_NOW, &res) == false);
    SSF_ASSERT(SSFCMSVerifyAttached(&sd, trust, trustLen, 2u, _UT_CS, _UT_SLHDSA_NOW,
                                    &res) == false);
    for (c = 0; c < (sizeof(chunks) / sizeof(chunks[0])); c++)
    {
        SSF_ASSERT(_utStream(&sd, 0u, trust, trustLen, 2u, _UT_SLHDSA_NOW, content, cLen,
                             chunks[c], &res) == true);
        SSF_ASSERT((res.signerIndex == 0u) && (res.hasSignedAttrs == false) &&
                   (res.hasSigningTime == false) && (res.signerSubject.cnLen > 19u));
    }
    /* Changed, short, long and no content */
    content[20] ^= 0x80u;
    SSF_ASSERT(_utStream(&sd, 0u, trust, trustLen, 2u, _UT_SLHDSA_NOW, content, cLen, 0u,
                         &res) == false);
    SSF_ASSERT(res.signerSubject.cn == NULL);
    content[20] ^= 0x80u;
    SSF_ASSERT(_utStream(&sd, 0u, trust, trustLen, 2u, _UT_SLHDSA_NOW, content, cLen - 1u, 0u,
                         &res) == false);
    SSF_ASSERT(_utStream(&sd, 0u, trust, trustLen, 2u, _UT_SLHDSA_NOW, content, cLen + 1u, 0u,
                         &res) == false);
    SSF_ASSERT(_utStream(&sd, 0u, trust, trustLen, 2u, _UT_SLHDSA_NOW, content, 0u, 0u,
                         &res) == false);
    /* The signer not found, another anchor, expired; Begin then DeInit */
    SSF_ASSERT(_utStreamBegins(&sd, 0u, trust, trustLen, 1u, _UT_SLHDSA_NOW) == false);
    SSF_ASSERT(_utStreamBegins(&sd, 0u, other, otherLen, 1u, _UT_SLHDSA_NOW) == false);
    SSF_ASSERT(_utStreamBegins(&sd, 0u, trust, trustLen, 2u, _UT_SLHDSA_LATE) == false);
    SSF_ASSERT(_utStreamBegins(&sd, 0u, trust, trustLen, 2u, _UT_SLHDSA_NOW) == true);
    /* Z4: NULL signature parameters; a signature one byte short (both refused at Begin) */
    sd.signers[0].sigAlgParams = nullParams;
    sd.signers[0].sigAlgParamsLen = sizeof(nullParams);
    SSF_ASSERT(_utStreamBegins(&sd, 0u, trust, trustLen, 2u, _UT_SLHDSA_NOW) == false);
    SSF_ASSERT(SSFCMSParse(m->nd, m->ndLen, &sd) == true);
    sd.signers[0].signatureLen -= 1u;
    SSF_ASSERT(_utStreamBegins(&sd, 0u, trust, trustLen, 2u, _UT_SLHDSA_NOW) == false);
    /* A changed signature byte (R, read at Begin, or the last, read at End): the stream */
    /* begins, End fails                                                                  */
    memcpy(_utSlhdsaBuf, m->nd, m->ndLen);
    SSF_ASSERT(SSFCMSParse(_utSlhdsaBuf, m->ndLen, &sd) == true);
    for (c = 0; c < 2u; c++)
    {
        at = (uint32_t)(sd.signers[0].signature - _utSlhdsaBuf) +
             ((c == 0u) ? 0u : (sd.signers[0].signatureLen - 1u));
        _utSlhdsaBuf[at] ^= 0x01u;
        SSF_ASSERT(_utStreamBegins(&sd, 0u, trust, trustLen, 2u, _UT_SLHDSA_NOW) == true);
        SSF_ASSERT(_utSlhdsaStreamOk(_utSlhdsaBuf, m->ndLen, trust, trustLen, 2u) == false);
        _utSlhdsaBuf[at] ^= 0x01u;
    }
    SSF_ASSERT(_utSlhdsaStreamOk(_utSlhdsaBuf, m->ndLen, trust, trustLen, 2u) == true);
    /* Z3 (X02): the same digest algorithms stream */
    at = (uint32_t)(sd.signers[0].digestAlgOidRaw - _utSlhdsaBuf) + 8u;
    c = (uint32_t)(sd.digestAlgOidRaw[0] - _utSlhdsaBuf) + 8u;
    _utSlhdsaBuf[at] = 0x01u;
    _utSlhdsaBuf[c] = 0x01u;
    SSF_ASSERT(_utSlhdsaStreamOk(_utSlhdsaBuf, m->ndLen, trust, trustLen, 2u) == true);
    _utSlhdsaBuf[at] = 0x7Fu;
    _utSlhdsaBuf[c] = 0x7Fu;
    SSF_ASSERT(_utSlhdsaStreamOk(_utSlhdsaBuf, m->ndLen, trust, trustLen, 2u) == true);
    _utSlhdsaBuf[c] = digestByte;
    SSF_ASSERT(_utSlhdsaStreamOk(_utSlhdsaBuf, m->ndLen, trust, trustLen, 2u) == true);
    _utSlhdsaBuf[at] = digestByte;
    _utSlhdsaBuf[c] = 0x7Fu;
    SSF_ASSERT(_utSlhdsaStreamOk(_utSlhdsaBuf, m->ndLen, trust, trustLen, 2u) == true);
    _utSlhdsaBuf[c] = digestByte;
    _utDigestAlgIntParams(&_utSlhdsaBuf[at - 12u]);
    SSF_ASSERT(_utSlhdsaStreamOk(_utSlhdsaBuf, m->ndLen, trust, trustLen, 2u) == true);
    memcpy(_utSlhdsaBuf, m->nd, m->ndLen);
    _utSlhdsaBuf[at] = digestByte;
    _utSlhdsaBuf[c] = digestByte;
    SSF_ASSERT(_utSlhdsaStreamOk(_utSlhdsaBuf, m->ndLen, trust, trustLen, 2u) == true);
    /* Z4: the signature labelled as another set's; past the pure sets */
    at = (uint32_t)(sd.signers[0].sigAlgOidRaw - _utSlhdsaBuf) + 8u;
    _utSlhdsaBuf[at] = sameFam;
    SSF_ASSERT(_utStreamBegins(&sd, 0u, trust, trustLen, 2u, _UT_SLHDSA_NOW) == false);
    /* ... and with that set's signature length too (n is the same, so the key's length */
    /* passes): only the key's label refuses it                                          */
    sd.signers[0].signatureLen = (uint32_t)SSFSLHDSAGetSigSize(
        (SSFSLHDSAParam_t)(sameFam - 0x14u));
    SSF_ASSERT(_utStreamBegins(&sd, 0u, trust, trustLen, 2u, _UT_SLHDSA_NOW) == false);
    SSF_ASSERT(SSFCMSParse(_utSlhdsaBuf, m->ndLen, &sd) == true);
    _utSlhdsaBuf[at] = 0x20u;
    SSF_ASSERT(_utStreamBegins(&sd, 0u, trust, trustLen, 2u, _UT_SLHDSA_NOW) == false);
    _utSlhdsaBuf[at] = setByte;
    SSF_ASSERT(_utStreamBegins(&sd, 0u, trust, trustLen, 2u, _UT_SLHDSA_NOW) == true);
    /* Content that is not id-data */
    at = (uint32_t)(sd.eContentTypeOidRaw - _utSlhdsaBuf) + sd.eContentTypeOidRawLen - 1u;
    _utSlhdsaBuf[at] = 0x02u;
    SSF_ASSERT(_utStreamBegins(&sd, 0u, trust, trustLen, 2u, _UT_SLHDSA_NOW) == false);
    memcpy(_utSlhdsaBuf, m->nd, m->ndLen);

    /* Z2: the signer certificate changed between Begin and End (the bind): End fails and */
    /* names no signer; put back, the same stream verifies                                */
    memcpy(certs, m->ac, m->acLen);
    trust[1] = &certs[leafAt];
    SSF_ASSERT(SSFX509Parse(trust[1], trustLen[1], &cert) == true);
    at = leafAt + (uint32_t)(cert.subject.cn - trust[1]);
    for (c = 0; c < 2u; c++)
    {
        memset(&ctx, 0, sizeof(ctx));
        SSF_ASSERT(SSFCMSVerifyStreamBegin(&ctx, &sd, 0u, trust, trustLen, 2u, _UT_CS,
                                           _UT_SLHDSA_NOW) == true);
        SSFCMSVerifyStreamUpdate(&ctx, content, cLen);
        if (c == 0u) certs[at] ^= 0x20u;
        SSF_ASSERT(SSFCMSVerifyStreamEnd(&ctx, &res) == (c == 1u));
        SSF_ASSERT((res.signerSubject.cn != NULL) == (c == 1u));
        if (c == 0u) certs[at] ^= 0x20u;
    }
}
#endif /* SSF_SLHDSA_ENABLE && SSF_CMS_CONFIG_MAX_CERTS >= 2 */

/* --------------------------------------------------------------------------------------------- */
/* Z1..Z5 for SLH-DSA signers: each enabled set; the 128s set of a family that is off refused.   */
/* --------------------------------------------------------------------------------------------- */
static void _utSlhdsaTest(void)
{
#if (SSF_SLHDSA_ENABLE) && (SSF_CMS_CONFIG_MAX_CERTS >= 2)
#define _UT_SLHDSA_RUN(nm, n2, a) \
    { \
        static const _utSlhdsaMsgs_t m = _UT_SLHDSA_MSGS(nm, n2, a); \
        _utSlhdsaSet(&m); \
    }
#endif
#if (SSF_SLHDSA_CONFIG_ENABLE_SHA2 == 1) && (SSF_CMS_CONFIG_MAX_CERTS >= 2)
    _UT_SLHDSA_RUN(Sha2128s, 32, SSF_CMS_DIGEST_SHA256);
    _UT_SLHDSA_RUN(Sha2128f, 32, SSF_CMS_DIGEST_SHA256);
    _UT_SLHDSA_RUN(Sha2192s, 48, SSF_CMS_DIGEST_SHA512);
    _UT_SLHDSA_RUN(Sha2192f, 48, SSF_CMS_DIGEST_SHA512);
    _UT_SLHDSA_RUN(Sha2256s, 64, SSF_CMS_DIGEST_SHA512);
    _UT_SLHDSA_RUN(Sha2256f, 64, SSF_CMS_DIGEST_SHA512);
#else
    {
        static const uint8_t *const d[3] = { _utCmsSlhdsaSha2128sD0, _utCmsSlhdsaSha2128sD1,
                                             _utCmsSlhdsaSha2128sD2 };
        static const uint32_t dLen[3] = { sizeof(_utCmsSlhdsaSha2128sD0),
                                          sizeof(_utCmsSlhdsaSha2128sD1),
                                          sizeof(_utCmsSlhdsaSha2128sD2) };
        _utSlhdsaOff(_utCmsSlhdsaSha2128sAC, sizeof(_utCmsSlhdsaSha2128sAC), d, dLen,
                     _utCmsSlhdsaSha2128sDAlg, SSF_CMS_DIGEST_SHA256, _utCmsSlhdsaSha2128sN,
                     sizeof(_utCmsSlhdsaSha2128sN), _utCmsSlhdsaSha2128sND,
                     sizeof(_utCmsSlhdsaSha2128sND));
    }
#endif
#if (SSF_SLHDSA_CONFIG_ENABLE_SHAKE == 1) && (SSF_CMS_CONFIG_MAX_CERTS >= 2)
    _UT_SLHDSA_RUN(Shake128s, 32, SSF_CMS_DIGEST_SHAKE128);
    _UT_SLHDSA_RUN(Shake128f, 32, SSF_CMS_DIGEST_SHAKE128);
    _UT_SLHDSA_RUN(Shake192s, 48, SSF_CMS_DIGEST_SHAKE256);
    _UT_SLHDSA_RUN(Shake192f, 48, SSF_CMS_DIGEST_SHAKE256);
    _UT_SLHDSA_RUN(Shake256s, 64, SSF_CMS_DIGEST_SHAKE256);
    _UT_SLHDSA_RUN(Shake256f, 64, SSF_CMS_DIGEST_SHAKE256);
#else
    {
        static const uint8_t *const d[3] = { _utCmsSlhdsaShake128sD0, _utCmsSlhdsaShake128sD1,
                                             _utCmsSlhdsaShake128sD2 };
        static const uint32_t dLen[3] = { sizeof(_utCmsSlhdsaShake128sD0),
                                          sizeof(_utCmsSlhdsaShake128sD1),
                                          sizeof(_utCmsSlhdsaShake128sD2) };
        _utSlhdsaOff(_utCmsSlhdsaShake128sAC, sizeof(_utCmsSlhdsaShake128sAC), d, dLen,
                     _utCmsSlhdsaShake128sDAlg, SSF_CMS_DIGEST_SHAKE128, _utCmsSlhdsaShake128sN,
                     sizeof(_utCmsSlhdsaShake128sN), _utCmsSlhdsaShake128sND,
                     sizeof(_utCmsSlhdsaShake128sND));
    }
#endif
}

/* --------------------------------------------------------------------------------------------- */
static bool _utStreamSwap(uint8_t *buf, const SSFCMSSignedData_t *sd, const uint8_t *anchor,
                          uint32_t anchorLen, const uint8_t *swap, uint32_t at, uint32_t swapLen,
                          bool restore, const uint8_t *content, uint32_t contentLen,
                          SSFCMSVerifyResult_t *res)
{
    static uint8_t saved[SSF_CMS_CONFIG_MAX_DER_LEN];
    SSFCMSStreamContext_t ctx;
    const uint8_t *trust[1];
    uint32_t trustLen[1];

    SSF_REQUIRE(swapLen <= sizeof(saved));

    trust[0] = anchor;
    trustLen[0] = anchorLen;
    memset(&ctx, 0, sizeof(ctx));
    SSF_ASSERT(SSFCMSVerifyStreamBegin(&ctx, sd, 0u, trust, trustLen, 1u, _UT_CS,
                                       1800000000ull) == true);
    memcpy(saved, &buf[at], swapLen);
    memcpy(&buf[at], swap, swapLen);
    SSFCMSVerifyStreamUpdate(&ctx, content, contentLen);
    if (restore) memcpy(&buf[at], saved, swapLen);
    return SSFCMSVerifyStreamEnd(&ctx, res);
}

/* --------------------------------------------------------------------------------------------- */
/* The caller's purpose reaches the chain check (CMS-07): an S/MIME signer whose EKU allows only  */
/* emailProtection verifies for SSF_X509_PURPOSE_EMAIL_PROTECTION alone, a codeSigning signer    */
/* for SSF_X509_PURPOSE_CODE_SIGNING alone, through all three entry points.                      */
/* --------------------------------------------------------------------------------------------- */
static void _utPurposeTest(void)
{
    static const uint8_t ekuEmail[] = { 0x30u, 0x0Au, 0x06u, 0x08u, 0x2Bu, 0x06u, 0x01u, 0x05u,
                                        0x05u, 0x07u, 0x03u, 0x04u };
    static const uint8_t ekuCode[] = { 0x30u, 0x0Au, 0x06u, 0x08u, 0x2Bu, 0x06u, 0x01u, 0x05u,
                                       0x05u, 0x07u, 0x03u, 0x03u };
    static const uint8_t content[] = "purpose test content";
    static uint8_t caCert[SSF_X509_CONFIG_MAX_CERT_SIZE];
    static uint8_t leafCert[SSF_X509_CONFIG_MAX_CERT_SIZE];
    static uint8_t msg[SSF_CMS_CONFIG_MAX_DER_LEN];
    uint8_t caPriv[SSF_ECDSA_MAX_PRIV_KEY_SIZE];
    uint8_t leafPriv[SSF_ECDSA_MAX_PRIV_KEY_SIZE];
    uint8_t pub[SSF_ECDSA_MAX_PUB_KEY_SIZE];
    uint8_t digest[SSF_SHA2_256_BYTE_SIZE];
    SSFCMSSignedData_t sd;
    SSFCMSVerifyResult_t res;
    SSFCMSStreamContext_t ctx;
    _utCmsSpec_t s;
    const uint8_t *trust[1];
    uint32_t trustLen[1];
    uint32_t caLen;
    uint32_t leafLen = 0;
    uint32_t len;
    uint8_t k;
    uint8_t attached;
    SSFX509Purpose_t want;
    SSFX509Purpose_t other;

    SSFSHA256(content, sizeof(content), digest, sizeof(digest));
    SSF_ASSERT(_utMakeCert(false, true, "purpose ca", NULL, NULL, caPriv, pub, caCert,
                           sizeof(caCert), &caLen) == true);
    trust[0] = caCert;
    trustLen[0] = caLen;
    for (k = 0; k < 2u; k++)
    {
        /* k 0: S/MIME signer; k 1: firmware signer */
        _utLeafEku = (k == 0u) ? ekuEmail : ekuCode;
        _utLeafEkuLen = (k == 0u) ? sizeof(ekuEmail) : sizeof(ekuCode);
        want = (k == 0u) ? SSF_X509_PURPOSE_EMAIL_PROTECTION : SSF_X509_PURPOSE_CODE_SIGNING;
        other = (k == 0u) ? SSF_X509_PURPOSE_CODE_SIGNING : SSF_X509_PURPOSE_EMAIL_PROTECTION;
        SSF_ASSERT(_utMakeCert(false, false, "purpose signer", "purpose ca", caPriv, leafPriv,
                               pub, leafCert, sizeof(leafCert), &leafLen) == true);
        _utLeafEku = NULL;
        _utLeafEkuLen = 0;

        for (attached = 0; attached < 2u; attached++)
        {
            memset(&s, 0, sizeof(s));
            s.priv = leafPriv;
            s.certDer = leafCert;
            s.certDerLen = leafLen;
            s.content = content;
            s.contentLen = sizeof(content);
            s.attached = (attached == 1u);
            SSF_ASSERT(_utBuildCms(&s, msg, sizeof(msg), &len) == true);
            SSF_ASSERT(SSFCMSParse(msg, len, &sd) == true);
            if (attached == 1u)
            {
                SSF_ASSERT(SSFCMSVerifyAttached(&sd, trust, trustLen, 1u, want, 1800000000ull,
                                                &res) == true);
                SSF_ASSERT(SSFCMSVerifyAttached(&sd, trust, trustLen, 1u, other, 1800000000ull,
                                                &res) == false);
                continue;
            }
            SSF_ASSERT(SSFCMSVerifyDigest(&sd, digest, sizeof(digest), SSF_CMS_DIGEST_SHA256,
                                          trust, trustLen, 1u, want, 1800000000ull,
                                          &res) == true);
            SSF_ASSERT(SSFCMSVerifyDigest(&sd, digest, sizeof(digest), SSF_CMS_DIGEST_SHA256,
                                          trust, trustLen, 1u, other, 1800000000ull,
                                          &res) == false);
            memset(&ctx, 0, sizeof(ctx));
            SSF_ASSERT(SSFCMSVerifyStreamBegin(&ctx, &sd, 0u, trust, trustLen, 1u, want,
                                               1800000000ull) == true);
            SSFCMSVerifyStreamUpdate(&ctx, content, sizeof(content));
            SSF_ASSERT(SSFCMSVerifyStreamEnd(&ctx, &res) == true);
            SSF_ASSERT(SSFCMSVerifyStreamBegin(&ctx, &sd, 0u, trust, trustLen, 1u, other,
                                               1800000000ull) == false);
            SSFCMSVerifyStreamDeInit(&ctx);
        }
    }

    /* Only the signed-data purposes are accepted */
    memset(&s, 0, sizeof(s));
    s.priv = leafPriv;
    s.certDer = leafCert;
    s.certDerLen = leafLen;
    s.content = content;
    s.contentLen = sizeof(content);
    SSF_ASSERT(_utBuildCms(&s, msg, sizeof(msg), &len) == true);
    SSF_ASSERT(SSFCMSParse(msg, len, &sd) == true);
    SSF_ASSERT_TEST(SSFCMSVerifyDigest(&sd, digest, sizeof(digest), SSF_CMS_DIGEST_SHA256, trust,
                                       trustLen, 1u, SSF_X509_PURPOSE_SERVER_AUTH, 1800000000ull,
                                       &res));
    SSF_ASSERT_TEST(SSFCMSVerifyAttached(&sd, trust, trustLen, 1u, SSF_X509_PURPOSE_MAX,
                                         1800000000ull, &res));
    memset(&ctx, 0, sizeof(ctx));
    SSF_ASSERT_TEST(SSFCMSVerifyStreamBegin(&ctx, &sd, 0u, trust, trustLen, 1u,
                                            SSF_X509_PURPOSE_SERVER_AUTH_ANY_NAME, 1800000000ull));
}

#if SSF_CMS_CONFIG_MAX_CERTS >= 3
/* --------------------------------------------------------------------------------------------- */
/* Failed signature checks are counted over one verify call, not per chain (repo audit CMS-1):    */
/* decoys that match the signer and fail against anchors named like its issuer use up the count. */
/* --------------------------------------------------------------------------------------------- */
static void _utFailedChecksTest(void)
{
    static const uint8_t content[] = "failed checks test content";
    static uint8_t rootCert[SSF_X509_CONFIG_MAX_CERT_SIZE];
    static uint8_t wCert[3][SSF_X509_CONFIG_MAX_CERT_SIZE];
    static uint8_t xCert[SSF_X509_CONFIG_MAX_CERT_SIZE];
    static uint8_t gCert[SSF_X509_CONFIG_MAX_CERT_SIZE];
    static uint8_t dCert[2][SSF_X509_CONFIG_MAX_CERT_SIZE];
    static uint8_t msg[SSF_CMS_CONFIG_MAX_DER_LEN];
    uint8_t rootPriv[SSF_ECDSA_MAX_PRIV_KEY_SIZE];
    uint8_t xPriv[SSF_ECDSA_MAX_PRIV_KEY_SIZE];
    uint8_t gPriv[SSF_ECDSA_MAX_PRIV_KEY_SIZE];
    uint8_t priv[SSF_ECDSA_MAX_PRIV_KEY_SIZE];
    uint8_t pub[SSF_ECDSA_MAX_PUB_KEY_SIZE];
    uint8_t digest[SSF_SHA2_256_BYTE_SIZE];
    SSFCMSSignedData_t sd;
    SSFCMSVerifyResult_t res;
    _utCmsSpec_t s;
    const uint8_t *trust[4];
    uint32_t trustLen[4];
    uint32_t dLen[2];
    uint32_t len;
    uint32_t xLen;
    uint32_t gLen;
    uint8_t decoys;
    uint8_t attached;
    uint8_t i;
    bool ok;

    SSFSHA256(content, sizeof(content), digest, sizeof(digest));

    /* Anchors: three named fc root with keys that issued nothing here, then the real fc root */
    for (i = 0; i < 3u; i++)
    {
        SSF_ASSERT(_utMakeCert(false, true, "fc root", NULL, NULL, priv, pub, wCert[i],
                               sizeof(wCert[i]), &trustLen[i]) == true);
        trust[i] = wCert[i];
    }
    SSF_ASSERT(_utMakeCert(false, true, "fc root", NULL, NULL, rootPriv, pub, rootCert,
                           sizeof(rootCert), &trustLen[3]) == true);
    trust[3] = rootCert;

    /* The genuine signer, and decoys with its issuer and serial signed by a key not trusted */
    SSF_ASSERT(_utMakeCert(false, false, "fc signer", "fc root", rootPriv, gPriv, pub, gCert,
                           sizeof(gCert), &gLen) == true);
    SSF_ASSERT(_utMakeCert(false, true, "fc x", NULL, NULL, xPriv, pub, xCert, sizeof(xCert),
                           &xLen) == true);
    for (i = 0; i < 2u; i++)
    {
        SSF_ASSERT(_utMakeCert(false, false, "fc signer", "fc root", xPriv, priv, pub, dCert[i],
                               sizeof(dCert[i]), &dLen[i]) == true);
    }

    /* Each decoy fails against all 4 anchors, the genuine one against the 3 wrong ones: one */
    /* decoy makes 7 failed checks and verifies, two reach 8 before the genuine one is tried */
    for (decoys = 0; decoys <= 2u; decoys++)
    {
        for (attached = 0; attached < 2u; attached++)
        {
            memset(&s, 0, sizeof(s));
            s.priv = gPriv;
            s.certDer = gCert;
            s.certDerLen = gLen;
            s.content = content;
            s.contentLen = sizeof(content);
            s.attached = (attached == 1u);
            s.extraFirst = true;
            for (i = 0; i < decoys; i++)
            {
                s.extraDer[i] = dCert[i];
                s.extraDerLen[i] = dLen[i];
            }
            s.extraCount = decoys;
            SSF_ASSERT(_utBuildCms(&s, msg, sizeof(msg), &len) == true);
            SSF_ASSERT(SSFCMSParse(msg, len, &sd) == true);
            SSF_ASSERT(sd.certsLen == (decoys + 1u));
            ok = (decoys < 2u);
            if (attached == 1u)
            {
                SSF_ASSERT(SSFCMSVerifyAttached(&sd, trust, trustLen, 4u, _UT_CS, 1800000000ull,
                                                &res) == ok);
                continue;
            }
            SSF_ASSERT(SSFCMSVerifyDigest(&sd, digest, sizeof(digest), SSF_CMS_DIGEST_SHA256,
                                          trust, trustLen, 4u, _UT_CS, 1800000000ull,
                                          &res) == ok);
            SSF_ASSERT(_utStream(&sd, 0u, trust, trustLen, 4u, 1800000000ull, content,
                                 sizeof(content), 0u, &res) == ok);
        }
    }
}
#endif /* SSF_CMS_CONFIG_MAX_CERTS >= 3 */

/* --------------------------------------------------------------------------------------------- */
/* The message memory changed between Begin and End (wip/lms_audit.txt O1): End never accepts    */
/* content, a signer or attributes other than the ones Begin checked.                            */
/* --------------------------------------------------------------------------------------------- */
static void _utStreamTamperTest(void)
{
    static const uint8_t good[] = "genuine image genuine image genuine image";
    static const uint8_t evil[] = "attacker image attacker image attacker image";
    static uint8_t caCert[SSF_X509_CONFIG_MAX_CERT_SIZE];
    static uint8_t evilCaCert[SSF_X509_CONFIG_MAX_CERT_SIZE];
    static uint8_t leafCert[SSF_X509_CONFIG_MAX_CERT_SIZE];
    static uint8_t evilCert[SSF_X509_CONFIG_MAX_CERT_SIZE];
    static uint8_t buf[SSF_CMS_CONFIG_MAX_DER_LEN];
    static uint8_t other[SSF_CMS_CONFIG_MAX_DER_LEN];
    uint8_t caPriv[SSF_ECDSA_MAX_PRIV_KEY_SIZE];
    uint8_t evilCaPriv[SSF_ECDSA_MAX_PRIV_KEY_SIZE];
    uint8_t leafPriv[SSF_ECDSA_MAX_PRIV_KEY_SIZE];
    uint8_t evilPriv[SSF_ECDSA_MAX_PRIV_KEY_SIZE];
    uint8_t pub[SSF_ECDSA_MAX_PUB_KEY_SIZE];
    SSFCMSSignedData_t sd;
    SSFCMSVerifyResult_t res;
    _utCmsSpec_t s;
    const uint8_t *trust[1];
    uint32_t caLen;
    uint32_t evilCaLen;
    uint32_t leafLen;
    uint32_t evilLen = 0;
    uint32_t len;
    uint32_t otherLen;
    uint32_t at;
    uint32_t i;
    uint8_t flip;

    /* A CA (the anchor) and its signer; an attacker's CA and signer under the same names, the  */
    /* attacker's certificate as long as the genuine one (ECDSA signatures vary in length)      */
    SSF_ASSERT(_utMakeCert(false, true, "tamper ca", NULL, NULL, caPriv, pub, caCert,
                           sizeof(caCert), &caLen) == true);
    SSF_ASSERT(_utMakeCert(false, false, "tamper signer", "tamper ca", caPriv, leafPriv, pub,
                           leafCert, sizeof(leafCert), &leafLen) == true);
    SSF_ASSERT(_utMakeCert(false, true, "tamper ca", NULL, NULL, evilCaPriv, pub, evilCaCert,
                           sizeof(evilCaCert), &evilCaLen) == true);
    for (i = 0; (i < 200u) && (evilLen != leafLen); i++)
    {
        SSF_ASSERT(_utMakeCert(false, false, "tamper signer", "tamper ca", evilCaPriv, evilPriv,
                               pub, evilCert, sizeof(evilCert), &evilLen) == true);
    }
    SSF_ASSERT(evilLen == leafLen);
    trust[0] = caCert;

    /* ---- The genuine message ---- */
    memset(&s, 0, sizeof(s));
    s.priv = leafPriv;
    s.certDer = leafCert;
    s.certDerLen = leafLen;
    s.content = good;
    s.contentLen = sizeof(good);
    SSF_ASSERT(_utBuildCms(&s, buf, sizeof(buf), &len) == true);
    SSF_ASSERT(SSFCMSParse(buf, len, &sd) == true);
    SSF_ASSERT(sd.certsLen == 1u);

    /* Unchanged, and changed then restored before End: verifies */
    flip = (uint8_t)(buf[0] ^ 0xFFu);
    SSF_ASSERT(_utStreamSwap(buf, &sd, caCert, caLen, buf, 0u, len, false, good, sizeof(good),
                             &res) == true);
    SSF_ASSERT(memcmp(res.signerSubject.cn, "tamper signer", 13u) == 0);
    memset(other, 0xA5, len);
    SSF_ASSERT(_utStreamSwap(buf, &sd, caCert, caLen, other, 0u, len, true, good, sizeof(good),
                             &res) == true);

    /* One byte left changed in the signer certificate, the signed attributes or the signature */
    at = (uint32_t)(sd.certs[0].der - buf) + (sd.certs[0].derLen / 2u);
    flip = (uint8_t)(buf[at] ^ 0x01u);
    SSF_ASSERT(_utStreamSwap(buf, &sd, caCert, caLen, &flip, at, 1u, false, good, sizeof(good),
                             &res) == false);
    buf[at] ^= 0x01u;
    at = (uint32_t)(sd.signers[0].messageDigest - buf);
    flip = (uint8_t)(buf[at] ^ 0x01u);
    SSF_ASSERT(_utStreamSwap(buf, &sd, caCert, caLen, &flip, at, 1u, false, good, sizeof(good),
                             &res) == false);
    buf[at] ^= 0x01u;
    at = (uint32_t)(sd.signers[0].signature - buf) + (sd.signers[0].signatureLen - 1u);
    flip = (uint8_t)(buf[at] ^ 0x01u);
    SSF_ASSERT(_utStreamSwap(buf, &sd, caCert, caLen, &flip, at, 1u, false, good, sizeof(good),
                             &res) == false);
    buf[at] ^= 0x01u;
    SSF_ASSERT(_utStreamSwap(buf, &sd, caCert, caLen, buf, 0u, len, false, good, sizeof(good),
                             &res) == true);

    /* ---- The signer replaced: the attacker's whole message, valid under the attacker's key, */
    /* written over one that differs from it only in carrying the genuine certificate (Begin   */
    /* checks the chain, not the signature, so the attacker can supply that one first)         */
    s.priv = evilPriv;
    s.certDer = evilCert;
    s.content = evil;
    s.contentLen = sizeof(evil);
    SSF_ASSERT(_utBuildCms(&s, other, sizeof(other), &otherLen) == true);
    SSF_ASSERT(SSFCMSParse(other, otherLen, &sd) == true);
    SSF_ASSERT((sd.certsLen == 1u) && (sd.certs[0].derLen == leafLen));
    at = (uint32_t)(sd.certs[0].der - other);
    memcpy(buf, other, otherLen);
    memcpy(&buf[at], leafCert, leafLen);
    SSF_ASSERT(SSFCMSParse(buf, otherLen, &sd) == true);
    /* Left alone it fails (the signature is the attacker's); so must the swapped one */
    SSF_ASSERT(_utStreamSwap(buf, &sd, caCert, caLen, buf, 0u, otherLen, false, evil,
                             sizeof(evil), &res) == false);
    SSF_ASSERT(_utStreamSwap(buf, &sd, caCert, caLen, other, 0u, otherLen, false, evil,
                             sizeof(evil), &res) == false);
    SSF_ASSERT(res.signerSubject.cn == NULL);
    memcpy(buf, other, otherLen);
    memcpy(&buf[at], leafCert, leafLen);
    SSF_ASSERT(_utStreamSwap(buf, &sd, caCert, caLen, other, 0u, otherLen, false, good,
                             sizeof(good), &res) == false);

    /* ---- A check Begin made, undone: a message the genuine signer signed with a content-type */
    /* attribute that is not eContentType (refused by Begin and by SSFCMSVerifyDigest), written */
    /* over one that differs only in naming eContentType there                                  */
    memset(&s, 0, sizeof(s));
    s.priv = leafPriv;
    s.certDer = leafCert;
    s.certDerLen = leafLen;
    s.content = good;
    s.contentLen = sizeof(good);
    s.attrContentType = _utOidOtherContent;
    s.attrContentTypeLen = sizeof(_utOidOtherContent);
    SSF_ASSERT(_utBuildCms(&s, other, sizeof(other), &otherLen) == true);
    SSF_ASSERT(SSFCMSParse(other, otherLen, &sd) == true);
    SSF_ASSERT(_utStreamBegins(&sd, 0u, trust, &caLen, 1u, 1800000000ull) == false);
    at = (uint32_t)(sd.signers[0].contentTypeOidRaw - other);
    SSF_ASSERT(sd.signers[0].contentTypeOidRawLen == sizeof(_utOidData));
    memcpy(buf, other, otherLen);
    memcpy(&buf[at], _utOidData, sizeof(_utOidData));
    SSF_ASSERT(SSFCMSParse(buf, otherLen, &sd) == true);
    SSF_ASSERT(_utStreamSwap(buf, &sd, caCert, caLen, other, 0u, otherLen, false, good,
                             sizeof(good), &res) == false);

    /* The same with CMSAlgorithmProtection: the genuine signer's message protects another     */
    /* signature algorithm than the one it carries and verifies under (refused by Begin); the  */
    /* one that differs only in carrying the protected algorithm, ecdsa-with-SHA384 beside a   */
    /* SHA-256 digest, is refused by Begin too (B03), so no swap can start                     */
    s.attrContentType = NULL;
    s.attrContentTypeLen = 0;
    s.algProt = true;
    s.apSigOid = _utOidEcdsaSha384;
    s.apSigOidLen = sizeof(_utOidEcdsaSha384);
    SSF_ASSERT(_utBuildCms(&s, other, sizeof(other), &otherLen) == true);
    SSF_ASSERT(SSFCMSParse(other, otherLen, &sd) == true);
    SSF_ASSERT(_utStreamBegins(&sd, 0u, trust, &caLen, 1u, 1800000000ull) == false);
    at = (uint32_t)(sd.signers[0].sigAlgOidRaw - other);
    SSF_ASSERT(sd.signers[0].sigAlgOidRawLen == sizeof(_utOidEcdsaSha384));
    memcpy(buf, other, otherLen);
    memcpy(&buf[at], _utOidEcdsaSha384, sizeof(_utOidEcdsaSha384));
    SSF_ASSERT(SSFCMSParse(buf, otherLen, &sd) == true);
    SSF_ASSERT(_utStreamBegins(&sd, 0u, trust, &caLen, 1u, 1800000000ull) == false);

    /* eContentType changed after Begin compared the content-type attribute with it: the       */
    /* caller would read a content type the signer did not sign                                */
    s.algProt = false;
    s.apSigOid = NULL;
    s.apSigOidLen = 0;
    SSF_ASSERT(_utBuildCms(&s, buf, sizeof(buf), &len) == true);
    SSF_ASSERT(SSFCMSParse(buf, len, &sd) == true);
    at = (uint32_t)(sd.eContentTypeOidRaw - buf) + (sd.eContentTypeOidRawLen - 1u);
    flip = (uint8_t)(buf[at] ^ 0x04u);
    SSF_ASSERT(_utStreamSwap(buf, &sd, caCert, caLen, &flip, at, 1u, false, good, sizeof(good),
                             &res) == false);
    buf[at] ^= 0x04u;
    SSF_ASSERT(_utStreamSwap(buf, &sd, caCert, caLen, &flip, at, 1u, true, good, sizeof(good),
                             &res) == true);

#if SSF_LMS_ENABLE
    /* ---- HSS / LMS without signed attributes: the result names the signer from the          */
    /* certificate, so a certificate changed after Begin must not supply the name              */
    memcpy(buf, _UT_TAMPER_HSS_M3, sizeof(_UT_TAMPER_HSS_M3));
    len = (uint32_t)sizeof(_UT_TAMPER_HSS_M3);
    SSF_ASSERT(SSFCMSParse(buf, len, &sd) == true);
    SSF_ASSERT(_utStreamSwap(buf, &sd, _UT_TAMPER_HSS_ROOT, sizeof(_UT_TAMPER_HSS_ROOT), buf, 0u,
                             len, false, _utCmsHssContent, sizeof(_utCmsHssContent),
                             &res) == true);
    SSF_ASSERT(_utSpanIn(res.signerSubject.cn, res.signerSubject.cnLen, buf, len) == true);
    at = (uint32_t)(res.signerSubject.cn - buf);
    flip = (uint8_t)(buf[at] ^ 0x02u);
    SSF_ASSERT(_utStreamSwap(buf, &sd, _UT_TAMPER_HSS_ROOT, sizeof(_UT_TAMPER_HSS_ROOT), &flip,
                             at, 1u, false, _utCmsHssContent, sizeof(_utCmsHssContent),
                             &res) == false);
    SSF_ASSERT(res.signerSubject.cn == NULL);
#endif /* SSF_LMS_ENABLE */
}

void SSFCMSUnitTest(void)
{
    static uint8_t buf[SSF_CMS_CONFIG_MAX_DER_LEN + 1u];
    uint8_t sha256[SSF_SHA2_256_BYTE_SIZE];
    uint8_t sha384[SSF_SHA2_384_BYTE_SIZE];
    uint8_t bad[SSF_SHA2_256_BYTE_SIZE];
    SSFCMSSignedData_t sd;
    SSFCMSVerifyResult_t res;
    SSFCMSDigestAlg_t alg;
    SSFX509Cert_t cert;
    const SSFCMSSignerInfo_t *si;
    const uint8_t *trust[2];
    uint32_t trustLen[2];
    const uint64_t now = 1800000000ull;
    uint32_t at;
    uint32_t i;
    uint32_t n;

    /* ---- Streaming verification and HSS / LMS signers (wip/lms_plan.txt 13.5) ---- */
#if SSF_LMS_ENABLE
    _utHssTest();
#endif /* SSF_LMS_ENABLE */
    _utStreamFixturesTest();
    _utStreamBeginAlgTest();
#if _UT_RSA_PSS_VERIFY == 1
    _utPssKeyParamsTest();
#endif /* _UT_RSA_PSS_VERIFY == 1 */

    /* ---- ML-DSA signers (wip/mldsa_plan.txt 14.5) ---- */
    _utMldsaTest();

    /* ---- SLH-DSA signers (wip/slhdsa_plan.txt 13.5) ---- */
    _utSlhdsaTest();

#if SSF_ECDSA_UT_CAN_SIGN == 0
    /* Signing compiled out and no OpenSSL: the generated-input tests below cannot be built */
    SSF_UT_PRINTF("%s skipped: needs SSF_ECDSA_CONFIG_ENABLE_SIGN or OpenSSL\n", __func__);
    return;
#endif
    _utStreamTamperTest();
    _utPurposeTest();
#if SSF_CMS_CONFIG_MAX_CERTS >= 3
    _utFailedChecksTest();
#endif

    SSFSHA256(_utFixContent, sizeof(_utFixContent), sha256, sizeof(sha256));
    SSFSHA384(_utFixContent, sizeof(_utFixContent), sha384, sizeof(sha384));

    /* ---- Parse: P-256 three-level chain, detached content, default OpenSSL attributes ---- */
    n = sizeof(_utFixEcdsaChainDetached);
    SSF_ASSERT(SSFCMSParse(_utFixEcdsaChainDetached, n, &sd) == true);
    SSF_ASSERT(sd.version == 1u);
    SSF_ASSERT(sd.digestAlgsLen == 1u);
    SSF_ASSERT(_utSpanEq(sd.digestAlgOidRaw[0], sd.digestAlgOidRawLen[0], _utOidSha256,
                         sizeof(_utOidSha256)) == true);
    SSF_ASSERT(_utSpanEq(sd.eContentTypeOidRaw, sd.eContentTypeOidRawLen, _utOidData,
                         sizeof(_utOidData)) == true);
    SSF_ASSERT((sd.hasEContent == false) && (sd.eContent == NULL) && (sd.eContentLen == 0u));
    SSF_ASSERT(sd.certsLen == 2u);
    for (i = 0; i < sd.certsLen; i++)
    {
        SSF_ASSERT(_utSpanIn(sd.certs[i].der, sd.certs[i].derLen, _utFixEcdsaChainDetached,
                             n) == true);
        SSF_ASSERT(SSFX509Parse(sd.certs[i].der, sd.certs[i].derLen, &cert) == true);
    }
    SSF_ASSERT(sd.signersLen == 1u);
    si = &sd.signers[0];
    SSF_ASSERT(si->version == 1u);
    SSF_ASSERT((si->sidSkid == NULL) && (si->sidSkidLen == 0u));

    /* The signer identifier names the intermediate as issuer and serial 3 as set at generation */
    SSF_ASSERT(SSFX509Parse(_utFixIntDer, sizeof(_utFixIntDer), &cert) == true);
    SSF_ASSERT(_utSpanEq(si->sidIssuerRaw, si->sidIssuerRawLen, cert.subject.raw,
                         cert.subject.rawLen) == true);
    SSF_ASSERT((si->sidSerialLen == 1u) && (si->sidSerial[0] == 0x03u));
    SSF_ASSERT(_utSpanEq(si->digestAlgOidRaw, si->digestAlgOidRawLen, _utOidSha256,
                         sizeof(_utOidSha256)) == true);

    /* Signed attributes: whole [0] TLV retained, content-type and message-digest decoded */
    SSF_ASSERT((si->signedAttrs != NULL) && (si->signedAttrsLen > 0u));
    SSF_ASSERT(_utSpanIn(si->signedAttrs, si->signedAttrsLen, _utFixEcdsaChainDetached, n) == true);
    SSF_ASSERT(si->signedAttrs[0] == 0xA0u);
    SSF_ASSERT(_utSpanEq(si->contentTypeOidRaw, si->contentTypeOidRawLen, _utOidData,
                         sizeof(_utOidData)) == true);
    SSF_ASSERT(si->messageDigestLen == SSF_SHA2_256_BYTE_SIZE);
    SSF_ASSERT(memcmp(si->messageDigest, sha256, SSF_SHA2_256_BYTE_SIZE) == 0);
    SSF_ASSERT(si->hasSigningTime == true);
    SSF_ASSERT((si->signingTime > 1700000000ull) && (si->signingTime < 2000000000ull));
    SSF_ASSERT(si->hasAlgProtection == false);
    SSF_ASSERT(_utSpanEq(si->sigAlgOidRaw, si->sigAlgOidRawLen, _utOidEcdsaSha256,
                         sizeof(_utOidEcdsaSha256)) == true);
    SSF_ASSERT((si->sigAlgParams == NULL) && (si->sigAlgParamsLen == 0u));
    SSF_ASSERT((si->signatureLen >= _UT_FIX_SIG_MIN) && (si->signatureLen <= _UT_FIX_SIG_MAX));
    SSF_ASSERT(si->signature[0] == 0x30u);
    SSF_ASSERT(_utSpanIn(si->signature, si->signatureLen, _utFixEcdsaChainDetached, n) == true);
    SSF_ASSERT(SSFCMSGetDigestAlg(&sd, 0u, &alg) == true);
    SSF_ASSERT(alg == SSF_CMS_DIGEST_SHA256);

    /* ---- Verify with the file digest supplied, anchored at the root ---- */
    trust[0] = _utFixRootDer;
    trustLen[0] = sizeof(_utFixRootDer);
    SSF_ASSERT(SSFCMSVerifyDigest(&sd, sha256, sizeof(sha256), SSF_CMS_DIGEST_SHA256, trust,
                                  trustLen, 1u, _UT_CS, now, &res) == true);
    SSF_ASSERT(res.signerIndex == 0u);
    SSF_ASSERT((res.hasSigningTime == true) && (res.signingTime == si->signingTime));
    SSF_ASSERT(res.signerSubject.cnLen == 15u);
    SSF_ASSERT(memcmp(res.signerSubject.cn, "SSF Test Signer", 15u) == 0);

    /* Anchored at the intermediate, or at both in either order */
    trust[0] = _utFixIntDer;
    trustLen[0] = sizeof(_utFixIntDer);
    SSF_ASSERT(SSFCMSVerifyDigest(&sd, sha256, sizeof(sha256), SSF_CMS_DIGEST_SHA256, trust,
                                  trustLen, 1u, _UT_CS, now, &res) == true);
    trust[1] = _utFixRootDer;
    trustLen[1] = sizeof(_utFixRootDer);
    SSF_ASSERT(SSFCMSVerifyDigest(&sd, sha256, sizeof(sha256), SSF_CMS_DIGEST_SHA256, trust,
                                  trustLen, 2u, _UT_CS, now, &res) == true);
    trust[0] = _utFixRootDer;
    trustLen[0] = sizeof(_utFixRootDer);
    trust[1] = _utFixIntDer;
    trustLen[1] = sizeof(_utFixIntDer);
    SSF_ASSERT(SSFCMSVerifyDigest(&sd, sha256, sizeof(sha256), SSF_CMS_DIGEST_SHA256, trust,
                                  trustLen, 2u, _UT_CS, now, &res) == true);

    /* An unrelated anchor, or the RSA signer's certificate, anchors nothing */
    trust[0] = _utFixOtherDer;
    trustLen[0] = sizeof(_utFixOtherDer);
    SSF_ASSERT(SSFCMSVerifyDigest(&sd, sha256, sizeof(sha256), SSF_CMS_DIGEST_SHA256, trust,
                                  trustLen, 1u, _UT_CS, now, &res) == false);
    trust[0] = _utFixRsaDer;
    trustLen[0] = sizeof(_utFixRsaDer);
    SSF_ASSERT(SSFCMSVerifyDigest(&sd, sha256, sizeof(sha256), SSF_CMS_DIGEST_SHA256, trust,
                                  trustLen, 1u, _UT_CS, now, &res) == false);
    trust[0] = _utFixRootDer;
    trustLen[0] = sizeof(_utFixRootDer);

    /* A wrong digest, a digest of the wrong algorithm, or the wrong length never verifies */
    memcpy(bad, sha256, sizeof(bad));
    bad[31] ^= 0x01u;
    SSF_ASSERT(SSFCMSVerifyDigest(&sd, bad, sizeof(bad), SSF_CMS_DIGEST_SHA256, trust, trustLen,
                                  1u, _UT_CS, now, &res) == false);
    SSF_ASSERT(SSFCMSVerifyDigest(&sd, sha384, sizeof(sha384), SSF_CMS_DIGEST_SHA384, trust,
                                  trustLen, 1u, _UT_CS, now, &res) == false);
    SSF_ASSERT(SSFCMSVerifyDigest(&sd, sha256, sizeof(sha256) - 1u, SSF_CMS_DIGEST_SHA256, trust,
                                  trustLen, 1u, _UT_CS, now, &res) == false);
    SSF_ASSERT(SSFCMSVerifyDigest(&sd, sha256, sizeof(sha256), SSF_CMS_DIGEST_SHA384, trust,
                                  trustLen, 1u, _UT_CS, now, &res) == false);
#if SSF_SHA3_CONFIG_ENABLE == 1
    /* SHAKE128 (32 bytes; SLH-DSA 128 sets only, RFC 9814 4) as the signer's digest algorithm */
    /* never verifies ECDSA, even with message-digest's bytes as the digest; SHA-256 put back  */
    /* does (wip/slhdsa_plan.txt 13.5 Z3)                                                      */
    {
        static SSFCMSSignedData_t sdShake;
        uint32_t c;

        memcpy(buf, _utFixEcdsaChainDetached, n);
        at = (uint32_t)(si->digestAlgOidRaw - _utFixEcdsaChainDetached) + 8u;
        c = (uint32_t)(sd.digestAlgOidRaw[0] - _utFixEcdsaChainDetached) + 8u;
        SSF_ASSERT((buf[at] == 0x01u) && (buf[c] == 0x01u));
        buf[at] = 0x0Bu;
        buf[c] = 0x0Bu;
        SSF_ASSERT(SSFCMSParse(buf, n, &sdShake) == true);
        SSF_ASSERT((SSFCMSGetDigestAlg(&sdShake, 0u, &alg) == true) &&
                   (alg == SSF_CMS_DIGEST_SHAKE128));
        SSF_ASSERT(SSFCMSVerifyDigest(&sdShake, sha256, sizeof(sha256), SSF_CMS_DIGEST_SHAKE128,
                                      trust, trustLen, 1u, _UT_CS, now, &res) == false);
        SSF_ASSERT(SSFCMSVerifyDigest(&sdShake, sha256, sizeof(sha256), SSF_CMS_DIGEST_SHA256,
                                      trust, trustLen, 1u, _UT_CS, now, &res) == false);
        buf[at] = 0x01u;
        buf[c] = 0x01u;
        SSF_ASSERT(SSFCMSParse(buf, n, &sdShake) == true);
        SSF_ASSERT(SSFCMSVerifyDigest(&sdShake, sha256, sizeof(sha256), SSF_CMS_DIGEST_SHA256,
                                      trust, trustLen, 1u, _UT_CS, now, &res) == true);
        /* Parameters on id-shake128 (RFC 8702 2: absent) fail to parse: see the SHAKE256 test */
    }
#endif /* SSF_SHA3_CONFIG_ENABLE */

    /* Outside the signer certificate's validity, before and after */
    SSF_ASSERT(SSFCMSVerifyDigest(&sd, sha256, sizeof(sha256), SSF_CMS_DIGEST_SHA256, trust,
                                  trustLen, 1u, _UT_CS, 1700000000ull, &res) == false);
    SSF_ASSERT(SSFCMSVerifyDigest(&sd, sha256, sizeof(sha256), SSF_CMS_DIGEST_SHA256, trust,
                                  trustLen, 1u, _UT_CS, 2500000000ull, &res) == false);

    /* Detached content cannot be verified as attached */
    SSF_ASSERT(SSFCMSVerifyAttached(&sd, trust, trustLen, 1u, _UT_CS, now, &res) == false);

    /* ---- Mutations of the same message ---- */
    memcpy(buf, _utFixEcdsaChainDetached, n);

    /* One bit of the signature */
    at = (uint32_t)(si->signature - _utFixEcdsaChainDetached) + 5u;
    buf[at] ^= 0x01u;
    SSF_ASSERT(SSFCMSParse(buf, n, &sd) == true);
    SSF_ASSERT(SSFCMSVerifyDigest(&sd, sha256, sizeof(sha256), SSF_CMS_DIGEST_SHA256, trust,
                                  trustLen, 1u, _UT_CS, now, &res) == false);
    buf[at] ^= 0x01u;

    /* One bit of the message-digest attribute: the digest check fails before any signature */
    SSF_ASSERT(SSFCMSParse(buf, n, &sd) == true);
    at = (uint32_t)(sd.signers[0].messageDigest - buf);
    buf[at] ^= 0x01u;
    SSF_ASSERT(SSFCMSParse(buf, n, &sd) == true);
    SSF_ASSERT(SSFCMSVerifyDigest(&sd, sha256, sizeof(sha256), SSF_CMS_DIGEST_SHA256, trust,
                                  trustLen, 1u, _UT_CS, now, &res) == false);
    buf[at] ^= 0x01u;

    /* One bit of the signing-time attribute: the digest still matches, the signature does not */
    SSF_ASSERT(SSFCMSParse(buf, n, &sd) == true);
    at = (uint32_t)(sd.signers[0].signedAttrs - buf) + 2u;
    /* Is the first UTCTime inside signedAttrs still ahead? */
    while ((at < n) && (buf[at] != 0x17u)) at++;
    SSF_ASSERT(at < n);
    buf[at + 3u] ^= 0x01u;
    SSF_ASSERT(SSFCMSParse(buf, n, &sd) == true);
    SSF_ASSERT(SSFCMSVerifyDigest(&sd, sha256, sizeof(sha256), SSF_CMS_DIGEST_SHA256, trust,
                                  trustLen, 1u, _UT_CS, now, &res) == false);
    buf[at + 3u] ^= 0x01u;

    /* One byte inside the signer certificate: its own signature breaks or it fails to parse */
    SSF_ASSERT(SSFCMSParse(buf, n, &sd) == true);
    for (i = 0; i < sd.certsLen; i++)
    {
        SSF_ASSERT(SSFX509Parse(sd.certs[i].der, sd.certs[i].derLen, &cert) == true);
        if (_utSpanEq(cert.subject.raw, cert.subject.rawLen, sd.signers[0].sidIssuerRaw,
                      sd.signers[0].sidIssuerRawLen)) continue;
        at = (uint32_t)(cert.subject.cn - buf);
        buf[at] ^= 0x01u;
        if (SSFCMSParse(buf, n, &sd))
        {
            SSF_ASSERT(SSFCMSVerifyDigest(&sd, sha256, sizeof(sha256), SSF_CMS_DIGEST_SHA256, trust,
                                          trustLen, 1u, _UT_CS, now, &res) == false);
        }
        buf[at] ^= 0x01u;
        break;
    }

    /* SignedData version: only the one RFC 5652 5.1 gives this content (1: id-data, a */
    /* version 1 SignerInfo) parses; 3 no longer does (CMS-04), nor anything else       */
    {
        at = _utSdVersionAt(buf, n);
        SSF_ASSERT(buf[at] == 0x01u);
        at -= 2u;
        buf[at + 2u] = 0x02u;
        SSF_ASSERT(SSFCMSParse(buf, n, &sd) == false);
        buf[at + 2u] = 0x04u;
        SSF_ASSERT(SSFCMSParse(buf, n, &sd) == false);
        buf[at + 2u] = 0x03u;
        SSF_ASSERT(SSFCMSParse(buf, n, &sd) == false);
        buf[at + 2u] = 0x01u;
    }

    /* Every truncation fails to parse and none hangs; a trailing byte fails too */
    for (i = 0; i < n; i++)
    {
        SSF_ASSERT(SSFCMSParse(buf, i, &sd) == false);
    }
    buf[n] = 0x00u;
    SSF_ASSERT(SSFCMSParse(buf, n + 1u, &sd) == false);
    SSF_ASSERT(SSFCMSParse(buf, SSF_CMS_CONFIG_MAX_DER_LEN + 1u, &sd) == false);
    SSF_ASSERT(SSFCMSParse(buf, n, &sd) == true);

    /* ---- RSA PKCS#1 v1.5 rsaEncryption signatures (RFC 3370); compiled out fails closed ---- */
    n = sizeof(_utFixRsaPkcs1Detached);
    SSF_ASSERT(SSFCMSParse(_utFixRsaPkcs1Detached, n, &sd) == true);
    SSF_ASSERT((sd.signersLen == 1u) && (sd.certsLen == 1u));
    si = &sd.signers[0];
    SSF_ASSERT(_utSpanEq(si->sigAlgOidRaw, si->sigAlgOidRawLen, _utOidRsaEncryption,
                         sizeof(_utOidRsaEncryption)) == true);
    SSF_ASSERT((si->sigAlgParamsLen == 2u) && (si->sigAlgParams[0] == 0x05u));
    SSF_ASSERT(si->signatureLen == 256u);
    trust[0] = _utFixRsaDer;
    trustLen[0] = sizeof(_utFixRsaDer);
    SSF_ASSERT(SSFCMSVerifyDigest(&sd, sha256, sizeof(sha256), SSF_CMS_DIGEST_SHA256, trust,
                                  trustLen, 1u, _UT_CS, now,
                                  &res) == (_UT_RSA_PKCS1_VERIFY == 1u));
#if _UT_RSA_PKCS1_VERIFY == 1
    SSF_ASSERT(res.signerSubject.cnLen == 14u);
    SSF_ASSERT(memcmp(res.signerSubject.cn, "SSF RSA Signer", 14u) == 0);
#endif /* _UT_RSA_PKCS1_VERIFY == 1 */
    /* cms_audit A02: PKCS#1 v1.5 parameters other than NULL parse but do not verify */
    {
        static const uint8_t badParams[][2] = { { 0x30u, 0x00u }, { 0x04u, 0x00u } };
        uint32_t k;

        at = (uint32_t)(si->sigAlgParams - _utFixRsaPkcs1Detached);
        SSF_ASSERT(si->hasAlgProtection == false);
        memcpy(buf, _utFixRsaPkcs1Detached, n);
        SSF_ASSERT(SSFCMSParse(buf, n, &sd) == true);
        SSF_ASSERT(SSFCMSVerifyDigest(&sd, sha256, sizeof(sha256), SSF_CMS_DIGEST_SHA256, trust,
                                      trustLen, 1u, _UT_CS, now,
                                      &res) == (_UT_RSA_PKCS1_VERIFY == 1u));
        for (k = 0; k < (sizeof(badParams) / sizeof(badParams[0])); k++)
        {
            buf[at] = badParams[k][0];
            buf[at + 1u] = badParams[k][1];
            SSF_ASSERT(SSFCMSParse(buf, n, &sd) == true);
            SSF_ASSERT(SSFCMSVerifyDigest(&sd, sha256, sizeof(sha256), SSF_CMS_DIGEST_SHA256,
                                          trust, trustLen, 1u, _UT_CS, now, &res) == false);
        }
        SSF_ASSERT(SSFCMSParse(_utFixRsaPkcs1Detached, n, &sd) == true);
    }
    trust[0] = _utFixRootDer;
    trustLen[0] = sizeof(_utFixRootDer);
    SSF_ASSERT(SSFCMSVerifyDigest(&sd, sha256, sizeof(sha256), SSF_CMS_DIGEST_SHA256, trust,
                                  trustLen, 1u, _UT_CS, now, &res) == false);

    /* ---- RSA-PSS with SHA-256 parameters and a 32-byte salt (RFC 4056) ---- */
    n = sizeof(_utFixRsaPssDetached);
    SSF_ASSERT(SSFCMSParse(_utFixRsaPssDetached, n, &sd) == true);
    si = &sd.signers[0];
    SSF_ASSERT(_utSpanEq(si->sigAlgOidRaw, si->sigAlgOidRawLen, _utOidRsaPss,
                         sizeof(_utOidRsaPss)) == true);
    SSF_ASSERT((si->sigAlgParams != NULL) && (si->sigAlgParams[0] == 0x30u));
    /* The signer cert is self-signed with PKCS#1 v1.5, so this needs both RSA schemes */
    trust[0] = _utFixRsaDer;
    trustLen[0] = sizeof(_utFixRsaDer);
    SSF_ASSERT(SSFCMSVerifyDigest(&sd, sha256, sizeof(sha256), SSF_CMS_DIGEST_SHA256, trust,
                                  trustLen, 1u, _UT_CS, now, &res) ==
               ((_UT_RSA_PKCS1_VERIFY == 1u) && (_UT_RSA_PSS_VERIFY == 1u)));

    /* ---- Version 3 signer identified by SubjectKeyIdentifier, content attached ---- */
    n = sizeof(_utFixEcdsaSkidAttached);
    SSF_ASSERT(SSFCMSParse(_utFixEcdsaSkidAttached, n, &sd) == true);
    SSF_ASSERT(sd.version == 3u);
    si = &sd.signers[0];
    SSF_ASSERT(si->version == 3u);
    SSF_ASSERT((si->sidIssuerRaw == NULL) && (si->sidSerial == NULL));
    SSF_ASSERT((si->sidSkid != NULL) && (si->sidSkidLen == 20u));
    SSF_ASSERT((sd.hasEContent == true) && (sd.eContentLen == sizeof(_utFixContent)));
    SSF_ASSERT(memcmp(sd.eContent, _utFixContent, sizeof(_utFixContent)) == 0);
    for (i = 0; i < sd.certsLen; i++)
    {
        SSF_ASSERT(SSFX509Parse(sd.certs[i].der, sd.certs[i].derLen, &cert) == true);
        if (_utSpanEq(cert.skid, cert.skidLen, si->sidSkid, si->sidSkidLen)) break;
    }
    SSF_ASSERT(i < sd.certsLen);
    trust[0] = _utFixRootDer;
    trustLen[0] = sizeof(_utFixRootDer);
    SSF_ASSERT(SSFCMSVerifyAttached(&sd, trust, trustLen, 1u, _UT_CS, now, &res) == true);
    SSF_ASSERT(res.signerSubject.cnLen == 15u);
    SSF_ASSERT(SSFCMSVerifyDigest(&sd, sha256, sizeof(sha256), SSF_CMS_DIGEST_SHA256, trust,
                                  trustLen, 1u, _UT_CS, now,
                                  &res) == false); /* CMS-02: attached */
    trust[0] = _utFixOtherDer;
    trustLen[0] = sizeof(_utFixOtherDer);
    SSF_ASSERT(SSFCMSVerifyAttached(&sd, trust, trustLen, 1u, _UT_CS, now, &res) == false);

    /* Attached content tampered: the message-digest attribute no longer matches */
    memcpy(buf, _utFixEcdsaSkidAttached, n);
    at = (uint32_t)(sd.eContent - _utFixEcdsaSkidAttached);
    buf[at] ^= 0x01u;
    SSF_ASSERT(SSFCMSParse(buf, n, &sd) == true);
    trust[0] = _utFixRootDer;
    trustLen[0] = sizeof(_utFixRootDer);
    SSF_ASSERT(SSFCMSVerifyAttached(&sd, trust, trustLen, 1u, _UT_CS, now, &res) == false);

    /* ---- Two signers: whichever one the trust store anchors verifies ---- */
    n = sizeof(_utFixTwoSignersDetached);
    SSF_ASSERT(SSFCMSParse(_utFixTwoSignersDetached, n, &sd) == true);
    SSF_ASSERT((sd.signersLen == 2u) && (sd.certsLen == 3u));
    trust[0] = _utFixRootDer;
    trustLen[0] = sizeof(_utFixRootDer);
    SSF_ASSERT(SSFCMSVerifyDigest(&sd, sha256, sizeof(sha256), SSF_CMS_DIGEST_SHA256, trust,
                                  trustLen, 1u, _UT_CS, now, &res) == true);
    SSF_ASSERT(res.signerIndex == 0u);
    trust[0] = _utFixRsaDer;
    trustLen[0] = sizeof(_utFixRsaDer);
    SSF_ASSERT(SSFCMSVerifyDigest(&sd, sha256, sizeof(sha256), SSF_CMS_DIGEST_SHA256, trust,
                                  trustLen, 1u, _UT_CS, now,
                                  &res) == (_UT_RSA_PKCS1_VERIFY == 1u));
#if _UT_RSA_PKCS1_VERIFY == 1
    SSF_ASSERT(res.signerIndex == 1u);
    SSF_ASSERT(memcmp(res.signerSubject.cn, "SSF RSA Signer", 14u) == 0);
#endif /* _UT_RSA_PKCS1_VERIFY == 1 */
    trust[0] = _utFixOtherDer;
    trustLen[0] = sizeof(_utFixOtherDer);
    SSF_ASSERT(SSFCMSVerifyDigest(&sd, sha256, sizeof(sha256), SSF_CMS_DIGEST_SHA256, trust,
                                  trustLen, 1u, _UT_CS, now, &res) == false);
    trust[1] = _utFixRsaDer;
    trustLen[1] = sizeof(_utFixRsaDer);
    SSF_ASSERT(SSFCMSVerifyDigest(&sd, sha256, sizeof(sha256), SSF_CMS_DIGEST_SHA256, trust,
                                  trustLen, 2u, _UT_CS, now,
                                  &res) == (_UT_RSA_PKCS1_VERIFY == 1u));
#if _UT_RSA_PKCS1_VERIFY == 1
    SSF_ASSERT(res.signerIndex == 1u);
#endif /* _UT_RSA_PKCS1_VERIFY == 1 */

    /* ---- RSA signer issued by the P-256 intermediate: an RSA leaf on an ECDSA chain ---- */
    n = sizeof(_utFixRsaChainDetached);
    SSF_ASSERT(SSFCMSParse(_utFixRsaChainDetached, n, &sd) == true);
    SSF_ASSERT((sd.signersLen == 1u) && (sd.certsLen == 2u));
    si = &sd.signers[0];
    SSF_ASSERT(_utSpanEq(si->sigAlgOidRaw, si->sigAlgOidRawLen, _utOidRsaEncryption,
                         sizeof(_utOidRsaEncryption)) == true);
    SSF_ASSERT(si->signatureLen == 256u);
    trust[0] = _utFixRootDer;
    trustLen[0] = sizeof(_utFixRootDer);
    SSF_ASSERT(SSFCMSVerifyDigest(&sd, sha256, sizeof(sha256), SSF_CMS_DIGEST_SHA256, trust,
                                  trustLen, 1u, _UT_CS, now,
                                  &res) == (_UT_RSA_PKCS1_VERIFY == 1u));
#if _UT_RSA_PKCS1_VERIFY == 1
    SSF_ASSERT(res.signerSubject.cnLen == 20u);
    SSF_ASSERT(memcmp(res.signerSubject.cn, "SSF RSA Chain Signer", 20u) == 0);
#endif /* _UT_RSA_PKCS1_VERIFY == 1 */
    trust[0] = _utFixIntDer;
    trustLen[0] = sizeof(_utFixIntDer);
    SSF_ASSERT(SSFCMSVerifyDigest(&sd, sha256, sizeof(sha256), SSF_CMS_DIGEST_SHA256, trust,
                                  trustLen, 1u, _UT_CS, now,
                                  &res) == (_UT_RSA_PKCS1_VERIFY == 1u));
    trust[0] = _utFixRsaDer;
    trustLen[0] = sizeof(_utFixRsaDer);
    SSF_ASSERT(SSFCMSVerifyDigest(&sd, sha256, sizeof(sha256), SSF_CMS_DIGEST_SHA256, trust,
                                  trustLen, 1u, _UT_CS, now, &res) == false);
    trust[0] = _utFixOtherDer;
    trustLen[0] = sizeof(_utFixOtherDer);
    SSF_ASSERT(SSFCMSVerifyDigest(&sd, sha256, sizeof(sha256), SSF_CMS_DIGEST_SHA256, trust,
                                  trustLen, 1u, _UT_CS, now, &res) == false);

    /* ---- No signed attributes: the signature covers the attached content directly ---- */
    n = sizeof(_utFixEcdsaNoattrAttached);
    SSF_ASSERT(SSFCMSParse(_utFixEcdsaNoattrAttached, n, &sd) == true);
    si = &sd.signers[0];
    SSF_ASSERT((si->signedAttrs == NULL) && (si->messageDigest == NULL));
    SSF_ASSERT((si->contentTypeOidRaw == NULL) && (si->hasSigningTime == false));

    /* This message embeds only the signer, so the root cannot anchor it but its issuer can */
    SSF_ASSERT(sd.certsLen == 1u);
    trust[0] = _utFixRootDer;
    trustLen[0] = sizeof(_utFixRootDer);
    SSF_ASSERT(SSFCMSVerifyAttached(&sd, trust, trustLen, 1u, _UT_CS, now, &res) == false);
    trust[0] = _utFixIntDer;
    trustLen[0] = sizeof(_utFixIntDer);
    SSF_ASSERT(SSFCMSVerifyAttached(&sd, trust, trustLen, 1u, _UT_CS, now, &res) == true);
    SSF_ASSERT(res.hasSigningTime == false);
    /* cms_audit A01: the result says the signature covered the content, not attributes */
    SSF_ASSERT(res.hasSignedAttrs == false);
    /* CMS-02: VerifyDigest refuses attached content, even with its digest; res is zeroed */
    memset(&res, 0xA5, sizeof(res));
    SSF_ASSERT(SSFCMSVerifyDigest(&sd, sha256, sizeof(sha256), SSF_CMS_DIGEST_SHA256, trust,
                                  trustLen, 1u, _UT_CS, now, &res) == false);
    SSF_ASSERT((res.hasSignedAttrs == false) && (res.signerIndex == 0u));
    trust[0] = _utFixRootDer;
    trustLen[0] = sizeof(_utFixRootDer);

    /* ---- SHA-384 digest, P-384 signer with the codeSigning EKU under the P-256 CA ---- */
    n = sizeof(_utFixEcdsaCsSha384Detached);
    SSF_ASSERT(SSFCMSParse(_utFixEcdsaCsSha384Detached, n, &sd) == true);
    SSF_ASSERT(SSFCMSGetDigestAlg(&sd, 0u, &alg) == true);
    SSF_ASSERT(alg == SSF_CMS_DIGEST_SHA384);
    SSF_ASSERT(_utSpanEq(sd.digestAlgOidRaw[0], sd.digestAlgOidRawLen[0], _utOidSha384,
                         sizeof(_utOidSha384)) == true);
#if SSF_EC_CONFIG_ENABLE_P384 == 1
    SSF_ASSERT(SSFCMSVerifyDigest(&sd, sha384, sizeof(sha384), SSF_CMS_DIGEST_SHA384, trust,
                                  trustLen, 1u, _UT_CS, now, &res) == true);
    SSF_ASSERT(memcmp(res.signerSubject.cn, "SSF Code Signer", 15u) == 0);
#else
    /* AUDIT CFG-1: P-384 signer key unsupported in this build, so verify returns false */
    SSF_ASSERT(SSFCMSVerifyDigest(&sd, sha384, sizeof(sha384), SSF_CMS_DIGEST_SHA384, trust,
                                  trustLen, 1u, _UT_CS, now, &res) == false);
#endif
    SSF_ASSERT(SSFCMSVerifyDigest(&sd, sha256, sizeof(sha256), SSF_CMS_DIGEST_SHA256, trust,
                                  trustLen, 1u, _UT_CS, now, &res) == false);
    SSF_ASSERT(SSFCMSVerifyAttached(&sd, trust, trustLen, 1u, _UT_CS, now, &res) == false);

    /* ---- The BER streaming form OpenSSL emits by default is rejected ---- */
    SSF_ASSERT(SSFCMSParse(_utFixEcdsaChainDetachedBer, sizeof(_utFixEcdsaChainDetachedBer),
                           &sd) == false);

    /* ---- AUDIT CMS-1: the signer certificate is chained before its key is used ---- */
    n = sizeof(_utFixEcdsaChainDetached);
    SSF_ASSERT(SSFCMSParse(_utFixEcdsaChainDetached, n, &sd) == true);
    memcpy(buf, _utFixEcdsaChainDetached, n);
    at = (uint32_t)(sd.signers[0].signature - _utFixEcdsaChainDetached) + 5u;
    buf[at] ^= 0x01u;
    SSF_ASSERT(SSFCMSParse(buf, n, &sd) == true);
    trust[0] = _utFixOtherDer;
    trustLen[0] = sizeof(_utFixOtherDer);
    _utTraceSawSigFail = false;
    _utTraceSawChainFail = false;
    SSFCMSSetTraceCtx(_utTrace, NULL);
    SSF_ASSERT(SSFCMSVerifyDigest(&sd, sha256, sizeof(sha256), SSF_CMS_DIGEST_SHA256, trust,
                                  trustLen, 1u, _UT_CS, now, &res) == false);
    SSFCMSSetTraceCtx(NULL, NULL);
    _UT_TRACE_ASSERT(_utTraceSawChainFail == true);
    _UT_TRACE_ASSERT(_utTraceSawSigFail == false);

    /* Each check still fails alone: good signature + unrelated anchor, bad sig + right anchor */
    SSF_ASSERT(SSFCMSParse(_utFixEcdsaChainDetached, n, &sd) == true);
    SSF_ASSERT(SSFCMSVerifyDigest(&sd, sha256, sizeof(sha256), SSF_CMS_DIGEST_SHA256, trust,
                                  trustLen, 1u, _UT_CS, now, &res) == false);
    trust[0] = _utFixRootDer;
    trustLen[0] = sizeof(_utFixRootDer);
    SSF_ASSERT(SSFCMSParse(buf, n, &sd) == true);
    _utTraceSawSigFail = false;
    _utTraceSawChainFail = false;
    SSFCMSSetTraceCtx(_utTrace, NULL);
    SSF_ASSERT(SSFCMSVerifyDigest(&sd, sha256, sizeof(sha256), SSF_CMS_DIGEST_SHA256, trust,
                                  trustLen, 1u, _UT_CS, now, &res) == false);
    SSFCMSSetTraceCtx(NULL, NULL);
    _UT_TRACE_ASSERT(_utTraceSawSigFail == true);
    _UT_TRACE_ASSERT(_utTraceSawChainFail == false);

    /* ---- AUDIT CMS-4: two same-name CAs (old key first); the signer's AKID picks the new ---- */
    trust[0] = _utFixRollRootDer;
    trustLen[0] = sizeof(_utFixRollRootDer);
    SSF_ASSERT(SSFCMSParse(_utFixRollBoth, sizeof(_utFixRollBoth), &sd) == true);
    SSF_ASSERT(sd.certsLen == 3u);
    SSF_ASSERT(SSFCMSVerifyDigest(&sd, sha256, sizeof(sha256), SSF_CMS_DIGEST_SHA256, trust,
                                  trustLen, 1u, _UT_CS, now, &res) == true);

    /* Only the old intermediate embedded: no path to the root exists, so it still fails. */
    SSF_ASSERT(SSFCMSParse(_utFixRollOldOnly, sizeof(_utFixRollOldOnly), &sd) == true);
    SSF_ASSERT(SSFCMSVerifyDigest(&sd, sha256, sizeof(sha256), SSF_CMS_DIGEST_SHA256, trust,
                                  trustLen, 1u, _UT_CS, now, &res) == false);

    /* Without key identifiers path building tries each same-name CA and keeps the new one */
    SSF_ASSERT(SSFCMSParse(_utFixRollBothNoKid, sizeof(_utFixRollBothNoKid), &sd) == true);
    SSF_ASSERT(SSFCMSVerifyDigest(&sd, sha256, sizeof(sha256), SSF_CMS_DIGEST_SHA256, trust,
                                  trustLen, 1u, _UT_CS, now, &res) == true);
    trust[0] = _utFixRootDer;
    trustLen[0] = sizeof(_utFixRootDer);

    /* ---- Trace callback reports the reason for a failure and is silent once disabled ---- */
    n = sizeof(_utFixEcdsaChainDetached);
    SSF_ASSERT(SSFCMSParse(_utFixEcdsaChainDetached, n, &sd) == true);
    _utTraceCount = 0;
    _utTraceErrors = 0;
    _utTraceLastMsg[0] = '\0';
    SSFCMSSetTraceCtx(_utTrace, NULL);
    SSF_ASSERT(SSFCMSVerifyDigest(&sd, bad, sizeof(bad), SSF_CMS_DIGEST_SHA256, trust, trustLen,
                                  1u, _UT_CS, now, &res) == false);
    _UT_TRACE_ASSERT(_utTraceErrors >= 1u);
    _UT_TRACE_ASSERT(_utTraceLastLevel == (int)SSF_TLS_TRACE_ERROR);
    _UT_TRACE_ASSERT(_utContains(_utTraceLastMsg, "CMS:") == true);
    SSF_ASSERT(SSFCMSVerifyDigest(&sd, sha256, sizeof(sha256), SSF_CMS_DIGEST_SHA256, trust,
                                  trustLen, 1u, _UT_CS, now, &res) == true);
    _UT_TRACE_ASSERT(_utTraceLastLevel == (int)SSF_TLS_TRACE_DEBUG);
    SSFCMSSetTraceCtx(NULL, NULL);
    i = _utTraceCount;
    SSF_ASSERT(SSFCMSVerifyDigest(&sd, bad, sizeof(bad), SSF_CMS_DIGEST_SHA256, trust, trustLen,
                                  1u, _UT_CS, now, &res) == false);
    _UT_TRACE_ASSERT(_utTraceCount == i);

    /* ---- Preconditions ---- */
    SSF_ASSERT_TEST(SSFCMSParse(NULL, n, &sd));
    SSF_ASSERT_TEST(SSFCMSParse(_utFixEcdsaChainDetached, n, NULL));
    SSF_ASSERT_TEST(SSFCMSGetDigestAlg(NULL, 0u, &alg));
    SSF_ASSERT_TEST(SSFCMSGetDigestAlg(&sd, sd.signersLen, &alg));
    SSF_ASSERT_TEST(SSFCMSGetDigestAlg(&sd, 0u, NULL));
    SSF_ASSERT_TEST(SSFCMSVerifyDigest(NULL, sha256, sizeof(sha256), SSF_CMS_DIGEST_SHA256, trust,
                                       trustLen, 1u, _UT_CS, now, &res));
    SSF_ASSERT_TEST(SSFCMSVerifyDigest(&sd, NULL, sizeof(sha256), SSF_CMS_DIGEST_SHA256, trust,
                                       trustLen, 1u, _UT_CS, now, &res));
    SSF_ASSERT_TEST(SSFCMSVerifyDigest(&sd, sha256, 0u, SSF_CMS_DIGEST_SHA256, trust, trustLen, 1u,
                                       _UT_CS,
                                       now, &res));
    SSF_ASSERT_TEST(SSFCMSVerifyDigest(&sd, sha256, sizeof(sha256), SSF_CMS_DIGEST_MIN, trust,
                                       trustLen, 1u, _UT_CS, now, &res));
    SSF_ASSERT_TEST(SSFCMSVerifyDigest(&sd, sha256, sizeof(sha256), SSF_CMS_DIGEST_MAX, trust,
                                       trustLen, 1u, _UT_CS, now, &res));
    SSF_ASSERT_TEST(SSFCMSVerifyDigest(&sd, sha256, sizeof(sha256), SSF_CMS_DIGEST_SHA256, NULL,
                                       trustLen, 1u, _UT_CS, now, &res));
    SSF_ASSERT_TEST(SSFCMSVerifyDigest(&sd, sha256, sizeof(sha256), SSF_CMS_DIGEST_SHA256, trust,
                                       NULL, 1u, _UT_CS, now, &res));
    SSF_ASSERT_TEST(SSFCMSVerifyDigest(&sd, sha256, sizeof(sha256), SSF_CMS_DIGEST_SHA256, trust,
                                       trustLen, 0u, _UT_CS, now, &res));
    SSF_ASSERT_TEST(SSFCMSVerifyDigest(&sd, sha256, sizeof(sha256), SSF_CMS_DIGEST_SHA256, trust,
                                       trustLen, 1u, _UT_CS, now, NULL));
    SSF_ASSERT_TEST(SSFCMSVerifyAttached(NULL, trust, trustLen, 1u, _UT_CS, now, &res));
    SSF_ASSERT_TEST(SSFCMSVerifyAttached(&sd, NULL, trustLen, 1u, _UT_CS, now, &res));
    SSF_ASSERT_TEST(SSFCMSVerifyAttached(&sd, trust, NULL, 1u, _UT_CS, now, &res));
    SSF_ASSERT_TEST(SSFCMSVerifyAttached(&sd, trust, trustLen, 0u, _UT_CS, now, &res));
    SSF_ASSERT_TEST(SSFCMSVerifyAttached(&sd, trust, trustLen, 1u, _UT_CS, now, NULL));

    /* ---- Built messages: CMSAlgorithmProtection guard, Ed25519, limits, attribute rules ---- */
    {
        static uint8_t ecCert[SSF_X509_CONFIG_MAX_CERT_SIZE];
        static uint8_t edCert[SSF_X509_CONFIG_MAX_CERT_SIZE];
        static uint8_t caACert[SSF_X509_CONFIG_MAX_CERT_SIZE];
        static uint8_t caBCert[SSF_X509_CONFIG_MAX_CERT_SIZE];
        static uint8_t issCert[SSF_X509_CONFIG_MAX_CERT_SIZE];
        static uint8_t caAPriv[SSF_ECDSA_MAX_PRIV_KEY_SIZE];
        static uint8_t caBPriv[SSF_ECDSA_MAX_PRIV_KEY_SIZE];
        static uint8_t issPriv[SSF_ECDSA_MAX_PRIV_KEY_SIZE];
        static uint8_t caAPub[SSF_ECDSA_MAX_PUB_KEY_SIZE];
        static uint8_t caBPub[SSF_ECDSA_MAX_PUB_KEY_SIZE];
        static uint8_t issPub[SSF_ECDSA_MAX_PUB_KEY_SIZE];
        static uint8_t decoyCert[SSF_X509_CONFIG_MAX_CERT_SIZE];
        static uint8_t decoyPriv[SSF_ECDSA_MAX_PRIV_KEY_SIZE];
        static uint8_t decoyPub[SSF_ECDSA_MAX_PUB_KEY_SIZE];
        uint32_t decoyLen;
        static const uint8_t sha1Oid[] = { 0x2Bu, 0x0Eu, 0x03u, 0x02u, 0x1Au };
        static const uint8_t bogusCert[] = { 0x30u, 0x03u, 0x02u, 0x01u, 0x01u };
        uint32_t caALen;
        uint32_t caBLen;
        uint32_t issLen;
        int marker = 0;
        static uint8_t ecPriv[SSF_ECDSA_MAX_PRIV_KEY_SIZE];
        static uint8_t ecPub[SSF_ECDSA_MAX_PUB_KEY_SIZE];
        static uint8_t edSeed[SSF_ED25519_SEED_SIZE];
        static uint8_t edPub[SSF_ED25519_PUB_KEY_SIZE];
        static uint8_t msg[SSF_CMS_CONFIG_MAX_DER_LEN + 64u];
        static const uint8_t content[] = "built by the test";
        uint8_t sha512[SSF_SHA2_512_BYTE_SIZE];
        uint32_t ecCertLen;
        uint32_t edCertLen;
        uint32_t len;
        _utCmsSpec_t s;

        SSF_ASSERT(_utMakeSigner(false, "ec signer", ecPriv, ecPub, ecCert, sizeof(ecCert),
                                 &ecCertLen) == true);
        SSF_ASSERT(_utMakeSigner(true, "ed signer", edSeed, edPub, edCert, sizeof(edCert),
                                 &edCertLen) == true);
        SSFSHA256(content, sizeof(content), sha256, sizeof(sha256));
        SSFSHA384(content, sizeof(content), sha384, sizeof(sha384));
        SSFSHA512(content, sizeof(content), sha512, sizeof(sha512));
        memcpy(bad, sha256, sizeof(bad));
        bad[0] ^= 0x01u;

        /* Helper: a conforming ECDSA detached message anchored at its own self-signed signer */
        #define _SPEC_RESET() do { \
            memset(&s, 0, sizeof(s)); \
            s.priv = ecPriv; s.pub = ecPub; s.certDer = ecCert; s.certDerLen = ecCertLen; \
            s.content = content; s.contentLen = sizeof(content); \
            trust[0] = ecCert; trustLen[0] = ecCertLen; \
        } while (0)
        #define _BUILD() SSF_ASSERT(_utBuildCms(&s, msg, sizeof(msg), &len) == true)
        #define _VERIFY256() SSFCMSVerifyDigest(&sd, sha256, sizeof(sha256), \
                                                SSF_CMS_DIGEST_SHA256, trust, trustLen, 1u, \
                                                _UT_CS, now, &res)

        /* Baseline: the builder's output parses and verifies like the OpenSSL fixtures do */
        _SPEC_RESET();
        s.signingTime = true;
        _BUILD();
        SSF_ASSERT(SSFCMSParse(msg, len, &sd) == true);
        SSF_ASSERT((sd.signersLen == 1u) && (sd.certsLen == 1u) && (sd.hasEContent == false));
        SSF_ASSERT(_VERIFY256() == true);
        SSF_ASSERT((res.hasSigningTime == true) && (res.signingTime == 1795000000ull));
        SSF_ASSERT(memcmp(res.signerSubject.cn, "ec signer", 9u) == 0);

        /* CMSAlgorithmProtection that agrees with the SignerInfo passes */
        _SPEC_RESET();
        s.algProt = true;
        _BUILD();
        SSF_ASSERT(SSFCMSParse(msg, len, &sd) == true);
        SSF_ASSERT(sd.signers[0].hasAlgProtection == true);
        SSF_ASSERT(_utSpanEq(sd.signers[0].apDigestAlgOidRaw, sd.signers[0].apDigestAlgOidRawLen,
                             _utOidSha256, sizeof(_utOidSha256)) == true);
        SSF_ASSERT(_utSpanEq(sd.signers[0].apSigAlgOidRaw, sd.signers[0].apSigAlgOidRawLen,
                             _utOidEcdsaSha256, sizeof(_utOidEcdsaSha256)) == true);
        SSF_ASSERT(_VERIFY256() == true);

        /* COV-9b: each structural element's tag swapped for a wrong one fails the parse */
        {
            const SSFCMSSignerInfo_t *si0 = &sd.signers[0];
            const uint8_t *tagAt[9];
            uint32_t pos[9];
            uint8_t orig;
            uint32_t ti;

            tagAt[0] = si0->apDigestAlgOidRaw - 4;   /* AlgProtection digestAlgorithm SEQUENCE */
            tagAt[1] = si0->apSigAlgOidRaw - 2;      /* AlgProtection signatureAlgorithm OID */
            tagAt[2] = si0->contentTypeOidRaw - 2;   /* content-type attribute value OID */
            tagAt[3] = si0->messageDigest - 2;       /* message-digest attribute OCTET STRING */
            tagAt[4] = si0->sidIssuerRaw;            /* issuerAndSerialNumber issuer Name */
            tagAt[5] = si0->digestAlgOidRaw - 4;     /* SignerInfo digestAlgorithm SEQUENCE */
            tagAt[6] = si0->sigAlgOidRaw - 4;        /* SignerInfo signatureAlgorithm SEQUENCE */
            tagAt[7] = sd.digestAlgOidRaw[0] - 4;    /* SignedData digestAlgorithms entry */
            tagAt[8] = sd.eContentTypeOidRaw - 2;    /* eContentType OID */
            for (ti = 0; ti < 9u; ti++)
            {
                SSF_ASSERT((tagAt[ti] >= msg) && (tagAt[ti] < &msg[len]));
                pos[ti] = (uint32_t)(tagAt[ti] - msg);
            }
            for (ti = 0; ti < 9u; ti++)
            {
                orig = msg[pos[ti]];
                SSF_ASSERT((orig == 0x30u) || (orig == 0x06u) || (orig == 0x04u));
                msg[pos[ti]] = (orig == 0x30u) ? 0x31u : ((orig == 0x06u) ? 0x04u : 0x06u);
                SSF_ASSERT(SSFCMSParse(msg, len, &sd) == false);
                msg[pos[ti]] = orig;
            }
            SSF_ASSERT(SSFCMSParse(msg, len, &sd) == true);
            SSF_ASSERT(_VERIFY256() == true);
        }

        /* Its signatureAlgorithm params may be absent or NULL vs absent; else must match exactly */
        s.apSigParams = _utDerNull;
        s.apSigParamsLen = sizeof(_utDerNull);
        _BUILD();
        SSF_ASSERT(SSFCMSParse(msg, len, &sd) == true);
        SSF_ASSERT(_VERIFY256() == true);
        {
            static const uint8_t oddParams[] = { 0x02u, 0x01u, 0x20u };
            s.apSigParams = oddParams;
            s.apSigParamsLen = sizeof(oddParams);
            _BUILD();
            SSF_ASSERT(SSFCMSParse(msg, len, &sd) == true);
            SSF_ASSERT(_VERIFY256() == false);
        }

        /* A protection attribute naming another digest or signature algorithm is rejected */
        _SPEC_RESET();
        s.algProt = true;
        s.apDigestOid = _utOidSha384;
        s.apDigestOidLen = sizeof(_utOidSha384);
        _BUILD();
        SSF_ASSERT(SSFCMSParse(msg, len, &sd) == true);
        _utTraceCount = 0;
        _utTraceErrors = 0;
        _utTraceFirstMsg[0] = '\0';
        SSFCMSSetTraceCtx(_utTrace, NULL);
        SSF_ASSERT(_VERIFY256() == false);
        _UT_TRACE_ASSERT(_utContains(_utTraceFirstMsg, "CMSAlgorithmProtection") == true);
        SSFCMSSetTraceCtx(NULL, NULL);
        _SPEC_RESET();
        s.algProt = true;
        s.apSigOid = _utOidEcdsaSha384;
        s.apSigOidLen = sizeof(_utOidEcdsaSha384);
        _BUILD();
        SSF_ASSERT(SSFCMSParse(msg, len, &sd) == true);
        SSF_ASSERT(_VERIFY256() == false);

        /* A protection attribute without its signatureAlgorithm is malformed for a SignerInfo */
        _SPEC_RESET();
        s.algProt = true;
        s.apOmitSig = true;
        _BUILD();
        SSF_ASSERT(SSFCMSParse(msg, len, &sd) == false);

        /* AUDIT CMS-3: the protection's digestAlgorithm parameters must be absent or NULL */
        {
            static const uint8_t intParams[] = { 0x02u, 0x01u, 0x05u };

            _SPEC_RESET();
            s.algProt = true;
            s.apDigestParams = intParams;
            s.apDigestParamsLen = sizeof(intParams);
            _BUILD();
            SSF_ASSERT(SSFCMSParse(msg, len, &sd) == false);
            _SPEC_RESET();
            s.algProt = true;
            s.apDigestParams = _utDerNull;
            s.apDigestParamsLen = sizeof(_utDerNull);
            _BUILD();
            SSF_ASSERT(SSFCMSParse(msg, len, &sd) == true);
            SSF_ASSERT(_VERIFY256() == true);
        }

        /* Ed25519 with SHA-512 as RFC 8419 requires; any other digest is refused */
        _SPEC_RESET();
        s.ed25519 = true;
        s.priv = edSeed;
        s.pub = edPub;
        s.certDer = edCert;
        s.certDerLen = edCertLen;
        s.algProt = true;
        trust[0] = edCert;
        trustLen[0] = edCertLen;
        _BUILD();
        SSF_ASSERT(SSFCMSParse(msg, len, &sd) == true);
        SSF_ASSERT(SSFCMSGetDigestAlg(&sd, 0u, &alg) == true);
        SSF_ASSERT(alg == SSF_CMS_DIGEST_SHA512);
        SSF_ASSERT(SSFCMSVerifyDigest(&sd, sha512, sizeof(sha512), SSF_CMS_DIGEST_SHA512, trust,
                                      trustLen, 1u, _UT_CS, now, &res) == true);
        SSF_ASSERT(memcmp(res.signerSubject.cn, "ed signer", 9u) == 0);
        /* The stream digests SHA-512 as well (wip/lms_plan.txt 13.5 C4) */
        SSF_ASSERT(_utStream(&sd, 0u, trust, trustLen, 1u, now, s.content, s.contentLen, 37u,
                             &res) == true);
        SSF_ASSERT(memcmp(res.signerSubject.cn, "ed signer", 9u) == 0);
        SSF_ASSERT(SSFCMSVerifyDigest(&sd, sha256, sizeof(sha256), SSF_CMS_DIGEST_SHA256, trust,
                                      trustLen, 1u, _UT_CS, now, &res) == false);
        s.digestOid = _utOidSha256;
        s.digestOidLen = sizeof(_utOidSha256);
        _BUILD();
        SSF_ASSERT(SSFCMSParse(msg, len, &sd) == true);
        SSF_ASSERT(_VERIFY256() == false);
        /* Ed25519 over attached content with no attributes needs the content, which it has */
        s.digestOid = NULL;
        s.digestOidLen = 0u;
        s.noAttrs = true;
        s.attached = true;
        s.algProt = false;
        _BUILD();
        SSF_ASSERT(SSFCMSParse(msg, len, &sd) == true);
        SSF_ASSERT(SSFCMSVerifyAttached(&sd, trust, trustLen, 1u, _UT_CS, now, &res) == true);

        /* Detached, an ECDSA signer streams with signed attributes, never without them */
        _SPEC_RESET();
        _BUILD();
        SSF_ASSERT(SSFCMSParse(msg, len, &sd) == true);
        SSF_ASSERT(_utStreamBegins(&sd, 0u, trust, trustLen, 1u, now) == true);
        s.noAttrs = true;
        _BUILD();
        SSF_ASSERT(SSFCMSParse(msg, len, &sd) == true);
        SSF_ASSERT(_utStreamBegins(&sd, 0u, trust, trustLen, 1u, now) == false);

        /* Limits: one more signer, certificate or digest algorithm than configured fails */
        _SPEC_RESET();
        s.signerCopies = SSF_CMS_CONFIG_MAX_SIGNERS;
        _BUILD();
        SSF_ASSERT(SSFCMSParse(msg, len, &sd) == true);
        SSF_ASSERT(sd.signersLen == SSF_CMS_CONFIG_MAX_SIGNERS);
        SSF_ASSERT(_VERIFY256() == true);
        s.signerCopies = SSF_CMS_CONFIG_MAX_SIGNERS + 1u;
        _BUILD();
        SSF_ASSERT(SSFCMSParse(msg, len, &sd) == false);
        _SPEC_RESET();
        for (i = 0; i < (SSF_CMS_CONFIG_MAX_CERTS - 1u); i++)
        {
            s.extraDer[i] = edCert;
            s.extraDerLen[i] = edCertLen;
        }
        s.extraCount = SSF_CMS_CONFIG_MAX_CERTS - 1u;
        _BUILD();
        SSF_ASSERT(SSFCMSParse(msg, len, &sd) == true);
        SSF_ASSERT(sd.certsLen == SSF_CMS_CONFIG_MAX_CERTS);
        SSF_ASSERT(_VERIFY256() == true);
        s.extraDer[s.extraCount] = edCert;
        s.extraDerLen[s.extraCount] = edCertLen;
        s.extraCount++;
        _BUILD();
        SSF_ASSERT(SSFCMSParse(msg, len, &sd) == false);
        _SPEC_RESET();
        s.extraDigestAlgs = SSF_CMS_CONFIG_MAX_DIGEST_ALGS - 1u;
        _BUILD();
        SSF_ASSERT(SSFCMSParse(msg, len, &sd) == true);
        SSF_ASSERT(sd.digestAlgsLen == SSF_CMS_CONFIG_MAX_DIGEST_ALGS);
        SSF_ASSERT(_VERIFY256() == true);
        s.extraDigestAlgs = SSF_CMS_CONFIG_MAX_DIGEST_ALGS;
        _BUILD();
        SSF_ASSERT(SSFCMSParse(msg, len, &sd) == false);

        /* Signed attributes past the re-tagging limit parse but cannot be verified */
        _SPEC_RESET();
        s.padAttrLen = SSF_CMS_CONFIG_MAX_SIGNED_ATTRS_LEN;
        _BUILD();
        SSF_ASSERT(SSFCMSParse(msg, len, &sd) == true);
        SSF_ASSERT(sd.signers[0].signedAttrsLen > SSF_CMS_CONFIG_MAX_SIGNED_ATTRS_LEN);
        SSF_ASSERT(_VERIFY256() == false);
        s.padAttrLen = 100u;
        _BUILD();
        SSF_ASSERT(SSFCMSParse(msg, len, &sd) == true);
        SSF_ASSERT(_VERIFY256() == true);

        /* CMS-01: signed attributes of exactly the re-tagging limit verify, one byte more do not */
        {
            int32_t pad = (int32_t)SSF_CMS_CONFIG_MAX_SIGNED_ATTRS_LEN - 200;
            uint32_t k;

            _SPEC_RESET();
            for (k = 0; k < 8u; k++)
            {
                s.padAttrLen = (uint32_t)pad;
                _BUILD();
                SSF_ASSERT(SSFCMSParse(msg, len, &sd) == true);
                if (sd.signers[0].signedAttrsLen == SSF_CMS_CONFIG_MAX_SIGNED_ATTRS_LEN) break;
                pad += ((int32_t)SSF_CMS_CONFIG_MAX_SIGNED_ATTRS_LEN -
                        (int32_t)sd.signers[0].signedAttrsLen);
            }
            SSF_ASSERT(sd.signers[0].signedAttrsLen == SSF_CMS_CONFIG_MAX_SIGNED_ATTRS_LEN);
            SSF_ASSERT(_VERIFY256() == true);
            s.padAttrLen = (uint32_t)pad + 1u;
            _BUILD();
            SSF_ASSERT(SSFCMSParse(msg, len, &sd) == true);
            SSF_ASSERT(sd.signers[0].signedAttrsLen == (SSF_CMS_CONFIG_MAX_SIGNED_ATTRS_LEN + 1u));
            SSF_ASSERT(_VERIFY256() == false);
        }

        /* CMS-01: the result's subject views the embedded signer certificate's own DER */
        _SPEC_RESET();
        _BUILD();
        SSF_ASSERT(SSFCMSParse(msg, len, &sd) == true);
        memset(&res, 0xA5, sizeof(res));
        SSF_ASSERT(_VERIFY256() == true);
        SSF_ASSERT((res.signerIndex == 0u) && (res.signerSubject.raw != NULL));
        SSF_ASSERT(res.hasSignedAttrs == true); /* A01: set from the signer, not left over */
        SSF_ASSERT((res.signerSubject.raw > sd.certs[0].der) &&
                   ((res.signerSubject.raw + res.signerSubject.rawLen) <=
                    (sd.certs[0].der + sd.certs[0].derLen)));

        /* CMS-01: a signature that fails after the chain verifies leaves resultOut zeroed */
        {
            uint32_t k;
            bool zero = true;

            msg[(uint32_t)(sd.signers[0].signature - msg) + (sd.signers[0].signatureLen / 2u)] ^=
                0x01u;
            memset(&res, 0xA5, sizeof(res));
            SSF_ASSERT(_VERIFY256() == false);
            for (k = 0; k < sizeof(res); k++)
            {
                if (((const uint8_t *)&res)[k] != 0u) zero = false;
            }
            SSF_ASSERT(zero == true);
        }

        /* Attribute rules of RFC 5652 Sec. 5.3 and 11: both mandatory, neither duplicated */
        _SPEC_RESET();
        s.omitContentType = true;
        _BUILD();
        SSF_ASSERT(SSFCMSParse(msg, len, &sd) == false);
        _SPEC_RESET();
        s.omitMessageDigest = true;
        _BUILD();
        SSF_ASSERT(SSFCMSParse(msg, len, &sd) == false);
        _SPEC_RESET();
        s.dupContentType = true;
        _BUILD();
        SSF_ASSERT(SSFCMSParse(msg, len, &sd) == false);

        /* A content-type attribute that disagrees with eContentType is rejected */
        _SPEC_RESET();
        s.attrContentType = _utOidOtherContent;
        s.attrContentTypeLen = sizeof(_utOidOtherContent);
        _BUILD();
        SSF_ASSERT(SSFCMSParse(msg, len, &sd) == true);
        SSF_ASSERT(_VERIFY256() == false);

        /* A message-digest attribute that disagrees with the content is rejected */
        _SPEC_RESET();
        s.wrongMessageDigest = true;
        _BUILD();
        SSF_ASSERT(SSFCMSParse(msg, len, &sd) == true);
        SSF_ASSERT(_VERIFY256() == false);

        /* Another content type verifies through signed attributes, never without them */
        _SPEC_RESET();
        s.eContentType = _utOidOtherContent;
        s.eContentTypeLen = sizeof(_utOidOtherContent);
        _BUILD();
        SSF_ASSERT(SSFCMSParse(msg, len, &sd) == true);
        SSF_ASSERT(_VERIFY256() == true);
        s.noAttrs = true;
        s.attached = true;
        _BUILD();
        SSF_ASSERT(SSFCMSParse(msg, len, &sd) == true);
        SSF_ASSERT(SSFCMSVerifyAttached(&sd, trust, trustLen, 1u, _UT_CS, now, &res) == false);

        /* Version and identifier form must agree (Sec. 5.3) */
        _SPEC_RESET();
        s.siVersionOverride = 3u;
        _BUILD();
        SSF_ASSERT(SSFCMSParse(msg, len, &sd) == false);
        _SPEC_RESET();
        s.useSkid = true;
        s.siVersionOverride = 1u;
        _BUILD();
        SSF_ASSERT(SSFCMSParse(msg, len, &sd) == false);
        _SPEC_RESET();
        s.useSkid = true;
        _BUILD();
        SSF_ASSERT(SSFCMSParse(msg, len, &sd) == true);
        SSF_ASSERT((sd.signers[0].version == 3u) && (sd.signers[0].sidSkidLen == 20u));
        SSF_ASSERT(_VERIFY256() == true);
        _SPEC_RESET();
        s.siVersionOverride = 2u;
        _BUILD();
        SSF_ASSERT(SSFCMSParse(msg, len, &sd) == true);
        SSF_ASSERT((sd.signersLen == 0u) && (sd.signersSkipped == 1u));
        SSF_ASSERT(_VERIFY256() == false);
        SSF_ASSERT(_utStreamBegins(&sd, 0u, trust, trustLen, 1u, now) == false);

        /* A co-signer this parser cannot read or verify leaves the others usable (Sec. 5.1) */
        {
            /* Version 7, then something that is no SignerIdentifier */
            static const uint8_t siV7[] = {
                0x30u, 0x06u, 0x02u, 0x01u, 0x07u, 0x0Cu, 0x01u, 0x78u };
            /* No version at all */
            static const uint8_t siNoVer[] = { 0x30u, 0x02u, 0x05u, 0x00u };
            uint8_t first;

            for (first = 0; first < 2u; first++)
            {
                _SPEC_RESET();
                s.rawSi = siV7;
                s.rawSiLen = sizeof(siV7);
                s.rawSiFirst = (first == 1u);
                s.signerCopies = SSF_CMS_CONFIG_MAX_SIGNERS;    /* A skipped one takes no slot */
                _BUILD();
                SSF_ASSERT(SSFCMSParse(msg, len, &sd) == true);
                SSF_ASSERT((sd.signersLen == SSF_CMS_CONFIG_MAX_SIGNERS) &&
                           (sd.signersSkipped == 1u));
                SSF_ASSERT(_VERIFY256() == true);
                SSF_ASSERT(res.signerIndex == 0u);
                SSF_ASSERT(_utStreamBegins(&sd, 0u, trust, trustLen, 1u, now) == true);
                /* The SignedData version that signer asks for is unknown: 1 and 3 are taken */
                s.sdVersion = 3u;
                _BUILD();
                SSF_ASSERT(SSFCMSParse(msg, len, &sd) == true);
                SSF_ASSERT(_VERIFY256() == true);
                s.sdVersion = 0u;
                s.attached = true;
                _BUILD();
                SSF_ASSERT(SSFCMSParse(msg, len, &sd) == true);
                SSF_ASSERT(SSFCMSVerifyAttached(&sd, trust, trustLen, 1u, _UT_CS, now,
                                                &res) == true);
                /* It does not make a wrong signer good */
                _SPEC_RESET();
                s.rawSi = siV7;
                s.rawSiLen = sizeof(siV7);
                s.rawSiFirst = (first == 1u);
                s.wrongMessageDigest = true;
                _BUILD();
                SSF_ASSERT(SSFCMSParse(msg, len, &sd) == true);
                SSF_ASSERT(_VERIFY256() == false);
                /* A SignerInfo without a version is malformed */
                _SPEC_RESET();
                s.rawSi = siNoVer;
                s.rawSiLen = sizeof(siNoVer);
                s.rawSiFirst = (first == 1u);
                _BUILD();
                SSF_ASSERT(SSFCMSParse(msg, len, &sd) == false);
            }
            /* Without a skipped signer version 3 needs a reason; an eContentType that asks for */
            /* version 3 still gets it                                                          */
            _SPEC_RESET();
            s.sdVersion = 3u;
            _BUILD();
            SSF_ASSERT(SSFCMSParse(msg, len, &sd) == false);
            _SPEC_RESET();
            s.rawSi = siV7;
            s.rawSiLen = sizeof(siV7);
            s.eContentType = _utOidOtherContent;
            s.eContentTypeLen = sizeof(_utOidOtherContent);
            s.sdVersion = 1u;
            _BUILD();
            SSF_ASSERT(SSFCMSParse(msg, len, &sd) == false);
        }
#if (SSF_CMS_CONFIG_MAX_SIGNERS >= 2) && (SSF_CMS_CONFIG_MAX_DIGEST_ALGS >= 2)
        {
            /* Ed448 (RFC 8419): id-shake256-len with 512 as its parameter, unknown here */
            static const uint8_t ed448Alg[] = {
                0x30u, 0x0Fu, 0x06u, 0x09u, 0x60u, 0x86u, 0x48u, 0x01u, 0x65u, 0x03u, 0x04u, 0x02u,
                0x12u, 0x02u, 0x02u, 0x02u, 0x00u };
            static const uint8_t ed448Si[] = {
                0x30u, 0x28u, 0x02u, 0x01u, 0x01u,
                0x30u, 0x05u, 0x30u, 0x00u, 0x02u, 0x01u, 0x05u,
                0x30u, 0x0Fu, 0x06u, 0x09u, 0x60u, 0x86u, 0x48u, 0x01u, 0x65u, 0x03u, 0x04u, 0x02u,
                0x12u, 0x02u, 0x02u, 0x02u, 0x00u,
                0x30u, 0x05u, 0x06u, 0x03u, 0x2Bu, 0x65u, 0x71u,
                0x04u, 0x04u, 0x01u, 0x02u, 0x03u, 0x04u };
            SSFCMSDigestAlg_t edAlg;
            uint8_t first;

            for (first = 0; first < 2u; first++)
            {
                _SPEC_RESET();
                s.rawSi = ed448Si;
                s.rawSiLen = sizeof(ed448Si);
                s.rawSiFirst = (first == 1u);
                s.rawDigestAlg = ed448Alg;
                s.rawDigestAlgLen = sizeof(ed448Alg);
                _BUILD();
                SSF_ASSERT(SSFCMSParse(msg, len, &sd) == true);
                SSF_ASSERT((sd.signersLen == 2u) && (sd.signersSkipped == 0u));
                SSF_ASSERT(_VERIFY256() == true);
                SSF_ASSERT(res.signerIndex == first);
                SSF_ASSERT(_utStreamBegins(&sd, first, trust, trustLen, 1u, now) == true);
                /* The Ed448 signer itself never verifies */
                SSF_ASSERT(SSFCMSGetDigestAlg(&sd, (uint8_t)(1u - first), &edAlg) == false);
                SSF_ASSERT(_utStreamBegins(&sd, (uint8_t)(1u - first), trust, trustLen, 1u,
                                           now) == false);
                s.attached = true;
                _BUILD();
                SSF_ASSERT(SSFCMSParse(msg, len, &sd) == true);
                SSF_ASSERT(SSFCMSVerifyAttached(&sd, trust, trustLen, 1u, _UT_CS, now,
                                                &res) == true);
                SSF_ASSERT(res.signerIndex == first);
                s.attached = false;
                s.wrongMessageDigest = true;
                _BUILD();
                SSF_ASSERT(SSFCMSParse(msg, len, &sd) == true);
                SSF_ASSERT(_VERIFY256() == false);
            }
        }
#endif /* SSF_CMS_CONFIG_MAX_SIGNERS >= 2 && SSF_CMS_CONFIG_MAX_DIGEST_ALGS >= 2 */

        /* The signer's digest algorithm must be listed in digestAlgorithms (Sec. 5.1) */
        _SPEC_RESET();
        s.setDigestOid = _utOidSha384;
        s.setDigestOidLen = sizeof(_utOidSha384);
        _BUILD();
        SSF_ASSERT(SSFCMSParse(msg, len, &sd) == true);
        SSF_ASSERT(_VERIFY256() == false);

        /* Digest algorithm parameters other than absent or NULL fail the parse (RFC 5754) */
        _SPEC_RESET();
        s.digestParamsBad = true;
        _BUILD();
        SSF_ASSERT(SSFCMSParse(msg, len, &sd) == false);
        s.digestOid = _utOidSha384;
        s.digestOidLen = sizeof(_utOidSha384);
        _BUILD();
        SSF_ASSERT(SSFCMSParse(msg, len, &sd) == false);
        s.digestOid = _utOidSha512;
        s.digestOidLen = sizeof(_utOidSha512);
        _BUILD();
        SSF_ASSERT(SSFCMSParse(msg, len, &sd) == false);
        /* NULL parameters parse on SHA-256 (RFC 5754), not on id-shake128 (RFC 8702 2), which */
        /* parses without them (wip/slhdsa_plan.txt 13.5 Z3)                                   */
        _SPEC_RESET();
        s.digestParamsNull = true;
        _BUILD();
        SSF_ASSERT(SSFCMSParse(msg, len, &sd) == true);
#if SSF_SHA3_CONFIG_ENABLE == 1
        s.digestOid = _utOidShake128;
        s.digestOidLen = sizeof(_utOidShake128);
        _BUILD();
        SSF_ASSERT(SSFCMSParse(msg, len, &sd) == false);
        s.digestParamsNull = false;
        _BUILD();
        SSF_ASSERT(SSFCMSParse(msg, len, &sd) == true);
#endif /* SSF_SHA3_CONFIG_ENABLE */

        /* Unsigned attributes, CRLs and tagged certificate choices are skipped unread */
        _SPEC_RESET();
        s.unsignedAttrs = true;
        s.crls = true;
        s.taggedCertChoice = true;
        _BUILD();
        SSF_ASSERT(SSFCMSParse(msg, len, &sd) == true);
        SSF_ASSERT(sd.certsLen == 1u);
        SSF_ASSERT(_VERIFY256() == true);
        /* CMS-04: retagged [1], a v1AttrCert, it requires SignedData version 3 (RFC 5652 5.1) */
        {
            static const uint8_t entry[] = { 0xA0u, 0x02u, 0x05u, 0x00u };
            uint32_t entryAt;
            uint32_t verAt;
            uint8_t entry2;
            uint8_t v;

            SSF_ASSERT(_utFind(msg, len, entry, sizeof(entry), &entryAt) == true);
            msg[entryAt] = 0xA1u;
            SSF_ASSERT(SSFCMSParse(msg, len, &sd) == false);
            verAt = _utSdVersionAt(msg, len);
            SSF_ASSERT(msg[verAt] == 1u);
            msg[verAt] = 3u;
            SSF_ASSERT(SSFCMSParse(msg, len, &sd) == true);
            SSF_ASSERT((sd.version == 3u) && (sd.certsLen == 1u));
            SSF_ASSERT(_VERIFY256() == true);
            /* R8-06: retagged [2], a v2AttrCert, it requires version 4; [3], other, 5 */
            for (entry2 = 2u; entry2 <= 3u; entry2++)
            {
                msg[entryAt] = (uint8_t)(0xA0u + entry2);
                for (v = 0; v <= 7u; v++)
                {
                    msg[verAt] = v;
                    SSF_ASSERT(SSFCMSParse(msg, len, &sd) == (v == (entry2 + 2u)));
                }
                msg[verAt] = (uint8_t)(entry2 + 2u);
                SSF_ASSERT(SSFCMSParse(msg, len, &sd) == true);
                SSF_ASSERT((sd.version == (entry2 + 2u)) && (sd.certsLen == 1u));
                SSF_ASSERT(_VERIFY256() == true);
            }
        }
        /* R8-06: the highest version wins, over another content type or a skipped signer's 3 */
        {
            static const uint8_t entry[] = { 0xA0u, 0x02u, 0x05u, 0x00u };
            uint32_t at;
            uint32_t verAt;
            uint8_t k;
            uint8_t v;

            for (k = 0; k < 2u; k++)
            {
                _SPEC_RESET();
                s.taggedCertChoice = true;
                if (k == 0u)
                {
                    s.eContentType = _utOidSignedData;
                    s.eContentTypeLen = sizeof(_utOidSignedData);
                }
                else s.siVersionOverride = 4u;
                _BUILD();
                SSF_ASSERT(_utFind(msg, len, entry, sizeof(entry), &at) == true);
                msg[at] = 0xA2u;
                verAt = _utSdVersionAt(msg, len);
                for (v = 0; v <= 7u; v++)
                {
                    msg[verAt] = v;
                    SSF_ASSERT(SSFCMSParse(msg, len, &sd) == (v == 4u));
                }
            }
        }
        /* R8-06, R8-07: a crls entry is one whole TLV; an other [1] requires version 5 */
        {
            static const uint8_t crlSeq[] = { 0x30u, 0x00u, 0x30u, 0x00u };
            static const uint8_t crlOther[] = { 0x30u, 0x00u, 0xA1u, 0x00u, 0x30u, 0x00u };
            static const uint8_t crlCut[] = { 0x30u, 0x00u, 0x30u, 0x01u };
            uint32_t verAt;
            uint8_t v;

            _SPEC_RESET();
            s.crls = true;
            s.crlsRaw = crlSeq;
            s.crlsRawLen = sizeof(crlSeq);
            _BUILD();
            SSF_ASSERT(SSFCMSParse(msg, len, &sd) == true);
            SSF_ASSERT(_VERIFY256() == true);
            s.crlsRaw = crlCut;
            s.crlsRawLen = sizeof(crlCut);
            _BUILD();
            SSF_ASSERT(SSFCMSParse(msg, len, &sd) == false);
            s.crlsRaw = crlOther;
            s.crlsRawLen = sizeof(crlOther);
            _BUILD();
            verAt = _utSdVersionAt(msg, len);
            for (v = 0; v <= 7u; v++)
            {
                msg[verAt] = v;
                SSF_ASSERT(SSFCMSParse(msg, len, &sd) == (v == 5u));
            }
        }

        /* A BER constructed OCTET STRING for eContent is rejected */
        _SPEC_RESET();
        s.attached = true;
        s.constructedEContent = true;
        _BUILD();
        SSF_ASSERT(SSFCMSParse(msg, len, &sd) == false);

        /* Junk after the SignerInfo fields fails the parse */
        _SPEC_RESET();
        s.trailingSi = 2u;
        _BUILD();
        SSF_ASSERT(SSFCMSParse(msg, len, &sd) == false);

        /* The signer certificate may live only in the trust store; absent from both, no verify */
        _SPEC_RESET();
        s.omitCert = true;
        _BUILD();
        SSF_ASSERT(SSFCMSParse(msg, len, &sd) == true);
        SSF_ASSERT(sd.certsLen == 0u);
        memset(&res, 0xA5, sizeof(res));
        SSF_ASSERT(_VERIFY256() == true);
        /* CMS-01: the subject then views the trust anchor's DER */
        SSF_ASSERT((res.signerSubject.raw > trust[0]) &&
                   ((res.signerSubject.raw + res.signerSubject.rawLen) <= (trust[0] + trustLen[0])));
        trust[0] = edCert;
        trustLen[0] = edCertLen;
        SSF_ASSERT(_VERIFY256() == false);

        /* CMS-04: SignedData.version must be the one RFC 5652 5.1 gives the content: 1 for */
        /* id-data with version 1 SignerInfos, 3 with a version 3 SignerInfo                */
        _SPEC_RESET();
        _BUILD();
        SSF_ASSERT(SSFCMSParse(msg, len, &sd) == true);
        SSF_ASSERT(sd.version == 1u);
        s.sdVersion = 3u;
        _BUILD();
        SSF_ASSERT(SSFCMSParse(msg, len, &sd) == false);
        _SPEC_RESET();
        s.useSkid = true;
        _BUILD();
        SSF_ASSERT(SSFCMSParse(msg, len, &sd) == true);
        SSF_ASSERT(sd.version == 3u);
        SSF_ASSERT(_VERIFY256() == true);
        s.sdVersion = 1u;
        _BUILD();
        SSF_ASSERT(SSFCMSParse(msg, len, &sd) == false);

        /* A ContentInfo whose contentType is not id-signedData */
        _SPEC_RESET();
        s.wrongContentInfoOid = true;
        _BUILD();
        SSF_ASSERT(SSFCMSParse(msg, len, &sd) == false);

        /* Junk after the last element inside each of the three wrappers */
        _SPEC_RESET();
        s.junkInCi = true;
        _BUILD();
        SSF_ASSERT(SSFCMSParse(msg, len, &sd) == false);
        _SPEC_RESET();
        s.junkInWrap = true;
        _BUILD();
        SSF_ASSERT(SSFCMSParse(msg, len, &sd) == false);
        _SPEC_RESET();
        s.attached = true;
        s.junkInEcont = true;
        _BUILD();
        SSF_ASSERT(SSFCMSParse(msg, len, &sd) == false);

        /* signedAttrs out of DER SET OF order is refused, though signed exactly as sent */
        _SPEC_RESET();
        s.signingTime = true;
        s.algProt = true;
        _BUILD();
        SSF_ASSERT(SSFCMSParse(msg, len, &sd) == true);
        SSF_ASSERT(_VERIFY256() == true);
        s.unsortedAttrs = true;
        _BUILD();
        SSF_ASSERT(SSFCMSParse(msg, len, &sd) == false);

        /* An empty digestAlgorithms set parses, but then no signer's algorithm is listed */
        _SPEC_RESET();
        s.noDigestAlgs = true;
        _BUILD();
        SSF_ASSERT(SSFCMSParse(msg, len, &sd) == true);
        SSF_ASSERT(sd.digestAlgsLen == 0u);
        SSF_ASSERT(_VERIFY256() == false);

        /* An empty signerInfos set (a certs-only blob) parses; nothing verifies, and asking for */
        /* signer 0's digest returns false; an index past a nonzero count is still a contract   */
        _SPEC_RESET();
        s.noSigners = true;
        _BUILD();
        SSF_ASSERT(SSFCMSParse(msg, len, &sd) == true);
        SSF_ASSERT(sd.signersLen == 0u);
        SSF_ASSERT(_VERIFY256() == false);
        alg = SSF_CMS_DIGEST_SHA384;
        SSF_ASSERT(SSFCMSGetDigestAlg(&sd, 0u, &alg) == false);
        SSF_ASSERT(alg == SSF_CMS_DIGEST_SHA384);
        _SPEC_RESET();
        _BUILD();
        SSF_ASSERT(SSFCMSParse(msg, len, &sd) == true);
        SSF_ASSERT_TEST(SSFCMSGetDigestAlg(&sd, sd.signersLen, &alg));

        /* INTEGER parameters on the digestAlgorithms entry, as already tested on the signer's */
        _SPEC_RESET();
        s.setDigestParamsBad = true;
        _BUILD();
        SSF_ASSERT(SSFCMSParse(msg, len, &sd) == false);

        /* Identifier that is neither form, an empty SKID, and an empty signature */
        _SPEC_RESET();
        s.sidBadTag = true;
        _BUILD();
        SSF_ASSERT(SSFCMSParse(msg, len, &sd) == false);
        _SPEC_RESET();
        s.useSkid = true;
        s.skidEmpty = true;
        _BUILD();
        SSF_ASSERT(SSFCMSParse(msg, len, &sd) == false);
        _SPEC_RESET();
        s.emptySig = true;
        _BUILD();
        SSF_ASSERT(SSFCMSParse(msg, len, &sd) == false);

        /* CMS-05: nothing may follow an Attribute's value SET, known or unknown */
        {
            static const uint8_t *const junkOids[] = {
                _utOidAttrContentType, _utOidAttrMessageDigest, _utOidAttrSigningTime,
                _utOidAttrAlgProt, _utOidAttrUnknown
            };
            uint8_t j;

            for (j = 0; j < (sizeof(junkOids) / sizeof(junkOids[0])); j++)
            {
                _SPEC_RESET();
                s.signingTime = true;
                s.algProt = true;
                s.padAttrLen = 4u;
                _BUILD();
                SSF_ASSERT(SSFCMSParse(msg, len, &sd) == true);
                SSF_ASSERT(_VERIFY256() == true);
                s.junkAfterAttrOid = junkOids[j];
                _BUILD();
                SSF_ASSERT(SSFCMSParse(msg, len, &sd) == false);
            }
        }
        /* CMS-05: an unknown attribute's values must each be one whole TLV */
        _SPEC_RESET();
        s.padAttrLen = 4u;
        s.padAttrBadValue = true;
        _BUILD();
        SSF_ASSERT(SSFCMSParse(msg, len, &sd) == false);
        /* (Empty OIDs, as eContentType or content-type, fail in SSFASN1DecGetOIDRaw: ASN-01) */

        /* Exactly one value per attribute and at most one instance of each (Sec. 11) */
        _SPEC_RESET();
        s.dupContentTypeValue = true;
        _BUILD();
        SSF_ASSERT(SSFCMSParse(msg, len, &sd) == false);
        _SPEC_RESET();
        s.signingTime = true;
        s.dupSigningTime = true;
        _BUILD();
        SSF_ASSERT(SSFCMSParse(msg, len, &sd) == false);
        _SPEC_RESET();
        s.algProt = true;
        s.dupAlgProt = true;
        _BUILD();
        SSF_ASSERT(SSFCMSParse(msg, len, &sd) == false);

        /* Both signatureAlgorithm [1] and macAlgorithm [2]: RFC 6211 allows one (CMS-06) */
        _SPEC_RESET();
        s.algProt = true;
        s.apMac = true;
        _BUILD();
        SSF_ASSERT(SSFCMSParse(msg, len, &sd) == false);

        /* Exactly the maximum length parses, one byte more does not (Ed25519: fixed sig length) */
        {
            int32_t pad = 4000;
            uint32_t k;

            _SPEC_RESET();
            s.ed25519 = true;
            s.priv = edSeed;
            s.pub = edPub;
            s.certDer = edCert;
            s.certDerLen = edCertLen;
            for (k = 0; k < 8u; k++)
            {
                s.padAttrLen = (uint32_t)pad;
                _BUILD();
                if (len == SSF_CMS_CONFIG_MAX_DER_LEN) break;
                pad += ((int32_t)SSF_CMS_CONFIG_MAX_DER_LEN - (int32_t)len);
            }
            SSF_ASSERT(len == SSF_CMS_CONFIG_MAX_DER_LEN);
            SSF_ASSERT(SSFCMSParse(msg, len, &sd) == true);
            s.padAttrLen = (uint32_t)pad + 1u;
            _BUILD();
            SSF_ASSERT(len == (SSF_CMS_CONFIG_MAX_DER_LEN + 1u));
            SSF_ASSERT(SSFCMSParse(msg, len, &sd) == false);
        }

        /* A SHA-1 signer parses, reports no supported digest algorithm, and never verifies */
        _SPEC_RESET();
        s.digestOid = sha1Oid;
        s.digestOidLen = sizeof(sha1Oid);
        _BUILD();
        SSF_ASSERT(SSFCMSParse(msg, len, &sd) == true);
        SSF_ASSERT(SSFCMSGetDigestAlg(&sd, 0u, &alg) == false);
        SSF_ASSERT(_VERIFY256() == false);
        SSF_ASSERT(SSFCMSVerifyDigest(&sd, sha384, sizeof(sha384), SSF_CMS_DIGEST_SHA384, trust,
                                      trustLen, 1u, _UT_CS, now, &res) == false);

        /* A message-digest attribute of the wrong length takes the length branch */
        _SPEC_RESET();
        s.shortMessageDigest = true;
        _BUILD();
        SSF_ASSERT(SSFCMSParse(msg, len, &sd) == true);
        SSF_ASSERT(sd.signers[0].messageDigestLen == 20u);
        SSF_ASSERT(_VERIFY256() == false);

        /* CMS-02: with signedAttrs a matching supplied digest used to verify even when the */
        /* attached copy had changed; VerifyDigest now refuses attached content             */
        _SPEC_RESET();
        s.attached = true;
        _BUILD();
        SSF_ASSERT(SSFCMSParse(msg, len, &sd) == true);
        SSF_ASSERT(_VERIFY256() == false);
        SSF_ASSERT(SSFCMSVerifyAttached(&sd, trust, trustLen, 1u, _UT_CS, now, &res) == true);
        at = (uint32_t)(sd.eContent - msg);
        msg[at] ^= 0x01u;
        SSF_ASSERT(SSFCMSParse(msg, len, &sd) == true);
        SSF_ASSERT(_VERIFY256() == false);
        SSF_ASSERT(SSFCMSVerifyAttached(&sd, trust, trustLen, 1u, _UT_CS, now, &res) == false);

        /* Both verify functions zero the result on failure */
        _SPEC_RESET();
        s.signingTime = true;
        _BUILD();
        SSF_ASSERT(SSFCMSParse(msg, len, &sd) == true);
        SSF_ASSERT(_VERIFY256() == true);
        SSF_ASSERT((res.signerSubject.cn != NULL) && (res.hasSigningTime == true));
        SSF_ASSERT(SSFCMSVerifyDigest(&sd, bad, sizeof(bad), SSF_CMS_DIGEST_SHA256, trust, trustLen,
                                      1u, _UT_CS, now, &res) == false);
        SSF_ASSERT((res.signerIndex == 0u) && (res.signerSubject.cn == NULL));
        SSF_ASSERT((res.hasSigningTime == false) && (res.signingTime == 0u));
        SSF_ASSERT(_VERIFY256() == true);
        SSF_ASSERT(SSFCMSVerifyAttached(&sd, trust, trustLen, 1u, _UT_CS, now, &res) == false);
        SSF_ASSERT((res.signerSubject.cn == NULL) && (res.hasSigningTime == false));

        /* Chain assembly: a duplicated certificate and an unparseable one are both harmless */
        _SPEC_RESET();
        s.extraDer[0] = ecCert;
        s.extraDerLen[0] = ecCertLen;
        s.extraCount = 1u;
        _BUILD();
        SSF_ASSERT(SSFCMSParse(msg, len, &sd) == true);
        SSF_ASSERT(sd.certsLen == 2u);
        SSF_ASSERT(_VERIFY256() == true);
        _SPEC_RESET();
        s.extraDer[0] = bogusCert;
        s.extraDerLen[0] = sizeof(bogusCert);
        s.extraCount = 1u;
        _BUILD();
        SSF_ASSERT(SSFCMSParse(msg, len, &sd) == true);
        SSF_ASSERT(sd.certsLen == 2u);
        SSF_ASSERT(_VERIFY256() == true);

        /* CA-issued signer: embedded it chains to the CA anchor, absent it needs the trust store */
        SSF_ASSERT(_utMakeCert(false, true, "ec ca", NULL, NULL, caAPriv, caAPub, caACert,
                               sizeof(caACert), &caALen) == true);
        SSF_ASSERT(_utMakeCert(false, false, "issued signer", "ec ca", caAPriv, issPriv, issPub,
                               issCert, sizeof(issCert), &issLen) == true);
        _SPEC_RESET();
        s.priv = issPriv;
        s.certDer = issCert;
        s.certDerLen = issLen;
        trust[0] = caACert;
        trustLen[0] = caALen;
        _BUILD();
        SSF_ASSERT(SSFCMSParse(msg, len, &sd) == true);
        SSF_ASSERT(_VERIFY256() == true);
        SSF_ASSERT(memcmp(res.signerSubject.cn, "issued signer", 13u) == 0);
        s.omitCert = true;
        _BUILD();
        SSF_ASSERT(SSFCMSParse(msg, len, &sd) == true);
        SSF_ASSERT(sd.certsLen == 0u);
        /* Signer not found anywhere */
        SSF_ASSERT(_VERIFY256() == false);
        trust[0] = issCert;
        trustLen[0] = issLen;
        /* Found, but not self-signed */
        SSF_ASSERT(_VERIFY256() == false);
        trust[1] = caACert;
        trustLen[1] = caALen;
        SSF_ASSERT(SSFCMSVerifyDigest(&sd, sha256, sizeof(sha256), SSF_CMS_DIGEST_SHA256, trust,
                                      trustLen, 2u, _UT_CS, now,
                                      &res) == true);   /* found and anchored */

        /* Longest chain: anchor-only non-self-issued signer over MAX_CERTS out-of-order CAs */
        {
            static uint8_t lcCert[SSF_CMS_CONFIG_MAX_CERTS][SSF_X509_CONFIG_MAX_CERT_SIZE];
            static uint8_t lcPriv[SSF_CMS_CONFIG_MAX_CERTS][SSF_ECDSA_MAX_PRIV_KEY_SIZE];
            static uint8_t lcPub[SSF_ECDSA_MAX_PUB_KEY_SIZE];
            static uint8_t lcRootCert[SSF_X509_CONFIG_MAX_CERT_SIZE];
            static uint8_t lcRootPriv[SSF_ECDSA_MAX_PRIV_KEY_SIZE];
            static char lcName[SSF_CMS_CONFIG_MAX_CERTS + 1u][12];
            uint32_t lcLen[SSF_CMS_CONFIG_MAX_CERTS];
            uint32_t lcRootLen;
            uint8_t c;

            SSF_ASSERT(SSF_CMS_CONFIG_MAX_CERTS < 26u);
            for (c = 0; c <= SSF_CMS_CONFIG_MAX_CERTS; c++)
            {
                memcpy(lcName[c], "chain ca ", 9u);
                lcName[c][9] = (char)('A' + c);
                lcName[c][10] = '\0';
            }
            SSF_ASSERT(_utMakeCert(false, true, lcName[SSF_CMS_CONFIG_MAX_CERTS], NULL, NULL,
                                   lcRootPriv, lcPub, lcRootCert, sizeof(lcRootCert),
                                   &lcRootLen) == true);
            for (c = SSF_CMS_CONFIG_MAX_CERTS; c > 0u; c--)
            {
                SSF_ASSERT(_utMakeCert(false, true, lcName[c - 1u], lcName[c],
                                       (c == SSF_CMS_CONFIG_MAX_CERTS) ? lcRootPriv : lcPriv[c],
                                       lcPriv[c - 1u], lcPub, lcCert[c - 1u],
                                       sizeof(lcCert[c - 1u]), &lcLen[c - 1u]) == true);
            }
            SSF_ASSERT(_utMakeCert(false, false, "long chain signer", lcName[0], lcPriv[0],
                                   issPriv, issPub, issCert, sizeof(issCert), &issLen) == true);
            _SPEC_RESET();
            s.priv = issPriv;
            s.certDer = issCert;
            s.certDerLen = issLen;
            s.omitCert = true;
            for (c = 0; c < SSF_CMS_CONFIG_MAX_CERTS; c++)
            {
                s.extraDer[c] = lcCert[(SSF_CMS_CONFIG_MAX_CERTS - 1u) - c];
                s.extraDerLen[c] = lcLen[(SSF_CMS_CONFIG_MAX_CERTS - 1u) - c];
            }
            s.extraCount = SSF_CMS_CONFIG_MAX_CERTS;
            _BUILD();
            SSF_ASSERT(SSFCMSParse(msg, len, &sd) == true);
            SSF_ASSERT(sd.certsLen == SSF_CMS_CONFIG_MAX_CERTS);
            trust[0] = issCert;
            trustLen[0] = issLen;
            trust[1] = lcRootCert;
            trustLen[1] = lcRootLen;
            SSF_ASSERT(SSFCMSVerifyDigest(&sd, sha256, sizeof(sha256), SSF_CMS_DIGEST_SHA256,
                                          trust, trustLen, 2u, _UT_CS, now, &res) == true);
            SSF_ASSERT(memcmp(res.signerSubject.cn, "long chain signer", 17u) == 0);
            /* Signer found, root absent */
            SSF_ASSERT(_VERIFY256() == false);
            trust[0] = lcRootCert;
            trustLen[0] = lcRootLen;
            /* Root present, signer absent */
            SSF_ASSERT(_VERIFY256() == false);
        }

        /* Two anchors sharing the subject "ec ca": the one whose key signed the signer decides */
        SSF_ASSERT(_utMakeCert(false, true, "ec ca", NULL, NULL, caBPriv, caBPub, caBCert,
                               sizeof(caBCert), &caBLen) == true);
        SSF_ASSERT(_utMakeCert(false, false, "issued signer", "ec ca", caBPriv, issPriv, issPub,
                               issCert, sizeof(issCert), &issLen) == true);
        _SPEC_RESET();
        s.priv = issPriv;
        s.certDer = issCert;
        s.certDerLen = issLen;
        _BUILD();
        SSF_ASSERT(SSFCMSParse(msg, len, &sd) == true);
        trust[0] = caACert;
        trustLen[0] = caALen;
        trust[1] = caBCert;
        trustLen[1] = caBLen;
        SSF_ASSERT(SSFCMSVerifyDigest(&sd, sha256, sizeof(sha256), SSF_CMS_DIGEST_SHA256, trust,
                                      trustLen, 2u, _UT_CS, now, &res) == true);
        trust[0] = caBCert;
        trustLen[0] = caBLen;
        trust[1] = caACert;
        trustLen[1] = caALen;
        SSF_ASSERT(SSFCMSVerifyDigest(&sd, sha256, sizeof(sha256), SSF_CMS_DIGEST_SHA256, trust,
                                      trustLen, 2u, _UT_CS, now, &res) == true);
        trust[0] = caACert;
        trustLen[0] = caALen;
        SSF_ASSERT(_VERIFY256() == false);

        /* CMS-03: two embedded certificates match the SID (these all share one SKID); the */
        /* first, a self-signed decoy, does not chain, so the search goes on to the signer's */
        SSF_ASSERT(_utMakeSigner(false, "decoy", decoyPriv, decoyPub, decoyCert,
                                 sizeof(decoyCert), &decoyLen) == true);
        _SPEC_RESET();
        s.priv = issPriv;
        s.certDer = issCert;
        s.certDerLen = issLen;
        s.useSkid = true;
        s.extraDer[0] = decoyCert;
        s.extraDerLen[0] = decoyLen;
        s.extraCount = 1u;
        s.extraFirst = true;
        _BUILD();
        SSF_ASSERT(SSFCMSParse(msg, len, &sd) == true);
        SSF_ASSERT((sd.certsLen == 2u) && (sd.certs[0].der != NULL));
        SSF_ASSERT(memcmp(&msg[(uint32_t)(sd.certs[0].der - msg)], decoyCert, decoyLen) == 0);
        trust[0] = caBCert;
        trustLen[0] = caBLen;
        SSF_ASSERT(_VERIFY256() == true);
        SSF_ASSERT(memcmp(res.signerSubject.cn, "issued signer", 13u) == 0);
        SSF_ASSERT(_utStreamBegins(&sd, 0u, trust, trustLen, 1u, now) == true);
        /* No candidate chains: still refused */
        trust[0] = caACert;
        trustLen[0] = caALen;
        SSF_ASSERT(_VERIFY256() == false);

        /* Empty attached content digests the empty string */
        _SPEC_RESET();
        s.contentLen = 0u;
        s.attached = true;
        _BUILD();
        SSF_ASSERT(SSFCMSParse(msg, len, &sd) == true);
        SSF_ASSERT((sd.hasEContent == true) && (sd.eContentLen == 0u));
        SSF_ASSERT(SSFCMSVerifyAttached(&sd, trust, trustLen, 1u, _UT_CS, now, &res) == true);
        SSFSHA256(content, 0u, bad, sizeof(bad));
        SSF_ASSERT(SSFCMSVerifyDigest(&sd, bad, sizeof(bad), SSF_CMS_DIGEST_SHA256, trust, trustLen,
                                      1u, _UT_CS, now, &res) == false); /* CMS-02: attached */
        memcpy(bad, sha256, sizeof(bad));
        bad[0] ^= 0x01u;

        /* The trace callback receives the certificate category and the caller's context */
        _SPEC_RESET();
        _BUILD();
        SSF_ASSERT(SSFCMSParse(msg, len, &sd) == true);
        _utTraceLastCategory = -1;
        _utTraceLastCtx = NULL;
        SSFCMSSetTraceCtx(_utTrace, &marker);
        SSF_ASSERT(SSFCMSVerifyDigest(&sd, bad, sizeof(bad), SSF_CMS_DIGEST_SHA256, trust, trustLen,
                                      1u, _UT_CS, now, &res) == false);
        _UT_TRACE_ASSERT(_utTraceLastCategory == (int)SSF_TLS_TRACE_CERT);
        _UT_TRACE_ASSERT(_utTraceLastCtx == (void *)&marker);
        SSFCMSSetTraceCtx(NULL, NULL);

        /* ---- cms_audit A03: one test for each seeded defect the suite used to miss ---- */

        /* A digestAlgorithms entry one byte short of the signer's OID does not list it */
        _SPEC_RESET();
        s.setDigestOid = _utOidSha256;
        s.setDigestOidLen = sizeof(_utOidSha256) - 1u;
        _BUILD();
        SSF_ASSERT(SSFCMSParse(msg, len, &sd) == true);
        SSF_ASSERT(sd.digestAlgOidRawLen[0] == (sizeof(_utOidSha256) - 1u));
        SSF_ASSERT(_VERIFY256() == false);

        /* The signer's digest algorithm listed second in digestAlgorithms is found */
        _SPEC_RESET();
        s.setDigestOid = _utOidSha384;
        s.setDigestOidLen = sizeof(_utOidSha384);
        s.extraDigestAlgs = 1u;
        s.extraDigestOid = _utOidSha256;
        s.extraDigestOidLen = sizeof(_utOidSha256);
        _BUILD();
        SSF_ASSERT(SSFCMSParse(msg, len, &sd) == true);
        SSF_ASSERT(sd.digestAlgsLen == 2u);
        SSF_ASSERT(_VERIFY256() == true);

        /* Attached content is digested with the signer's own algorithm: SHA-384, SHA-512 */
        _SPEC_RESET();
        s.digestOid = _utOidSha384;
        s.digestOidLen = sizeof(_utOidSha384);
        s.sigOid = _utOidEcdsaSha384;
        s.sigOidLen = sizeof(_utOidEcdsaSha384);
        s.attached = true;
        _BUILD();
        SSF_ASSERT(SSFCMSParse(msg, len, &sd) == true);
        SSF_ASSERT(SSFCMSGetDigestAlg(&sd, 0u, &alg) == true);
        SSF_ASSERT(alg == SSF_CMS_DIGEST_SHA384);
        SSF_ASSERT(sd.signers[0].messageDigestLen == SSF_SHA2_384_BYTE_SIZE);
        SSF_ASSERT(SSFCMSVerifyAttached(&sd, trust, trustLen, 1u, _UT_CS, now, &res) == true);
        SSF_ASSERT(SSFCMSVerifyDigest(&sd, sha384, sizeof(sha384), SSF_CMS_DIGEST_SHA384, trust,
                                      trustLen, 1u, _UT_CS, now,
                                      &res) == false); /* CMS-02: attached */
        _SPEC_RESET();
        s.ed25519 = true;
        s.priv = edSeed;
        s.pub = edPub;
        s.certDer = edCert;
        s.certDerLen = edCertLen;
        s.attached = true;
        trust[0] = edCert;
        trustLen[0] = edCertLen;
        _BUILD();
        SSF_ASSERT(SSFCMSParse(msg, len, &sd) == true);
        SSF_ASSERT(sd.signers[0].messageDigestLen == SSF_SHA2_512_BYTE_SIZE);
        SSF_ASSERT(SSFCMSVerifyAttached(&sd, trust, trustLen, 1u, _UT_CS, now, &res) == true);

        /* message-digest twice, and two values in message-digest, signing-time, protection */
        _SPEC_RESET();
        s.dupMessageDigest = true;
        _BUILD();
        SSF_ASSERT(SSFCMSParse(msg, len, &sd) == false);
        _SPEC_RESET();
        s.dupMessageDigestValue = true;
        _BUILD();
        SSF_ASSERT(SSFCMSParse(msg, len, &sd) == false);
        _SPEC_RESET();
        s.signingTime = true;
        s.dupSigningTimeValue = true;
        _BUILD();
        SSF_ASSERT(SSFCMSParse(msg, len, &sd) == false);
        _SPEC_RESET();
        s.algProt = true;
        s.dupAlgProtValue = true;
        _BUILD();
        SSF_ASSERT(SSFCMSParse(msg, len, &sd) == false);

        /* A message-digest one byte longer than the digest it starts with does not match */
        _SPEC_RESET();
        s.longMessageDigest = true;
        _BUILD();
        SSF_ASSERT(SSFCMSParse(msg, len, &sd) == true);
        SSF_ASSERT(sd.signers[0].messageDigestLen == (SSF_SHA2_256_BYTE_SIZE + 1u));
        SSF_ASSERT(memcmp(sd.signers[0].messageDigest, sha256, sizeof(sha256)) == 0);
        SSF_ASSERT(_VERIFY256() == false);

        /* Junk after the serial, after the eContent [0], and after signerInfos */
        _SPEC_RESET();
        s.junkInIas = true;
        _BUILD();
        SSF_ASSERT(SSFCMSParse(msg, len, &sd) == false);
        _SPEC_RESET();
        s.attached = true;
        s.junkAfterEcont = true;
        _BUILD();
        SSF_ASSERT(SSFCMSParse(msg, len, &sd) == false);
        _SPEC_RESET();
        s.junkInSd = true;
        _BUILD();
        SSF_ASSERT(SSFCMSParse(msg, len, &sd) == false);

        /* An unparseable certificate ahead of the signer's does not end the search for it: */
        /* embedded, and among the trust anchors                                            */
        _SPEC_RESET();
        s.extraDer[0] = bogusCert;
        s.extraDerLen[0] = sizeof(bogusCert);
        s.extraCount = 1u;
        s.extraFirst = true;
        _BUILD();
        SSF_ASSERT(SSFCMSParse(msg, len, &sd) == true);
        SSF_ASSERT((sd.certsLen == 2u) && (sd.certs[0].derLen == sizeof(bogusCert)));
        SSF_ASSERT(_VERIFY256() == true);
        _SPEC_RESET();
        s.omitCert = true;
        _BUILD();
        SSF_ASSERT(SSFCMSParse(msg, len, &sd) == true);
        trust[0] = bogusCert;
        trustLen[0] = sizeof(bogusCert);
        trust[1] = ecCert;
        trustLen[1] = ecCertLen;
        SSF_ASSERT(SSFCMSVerifyDigest(&sd, sha256, sizeof(sha256), SSF_CMS_DIGEST_SHA256, trust,
                                      trustLen, 2u, _UT_CS, now, &res) == true);
        SSF_ASSERT(memcmp(res.signerSubject.cn, "ec signer", 9u) == 0);

#if SSF_CMS_CONFIG_MAX_SIGNERS >= 2
        /* Attached content, two signers, the first one's signature bad: the second verifies */
        _SPEC_RESET();
        s.attached = true;
        s.signerCopies = 2u;
        _BUILD();
        SSF_ASSERT(SSFCMSParse(msg, len, &sd) == true);
        SSF_ASSERT(sd.signersLen == 2u);
        SSF_ASSERT(SSFCMSVerifyAttached(&sd, trust, trustLen, 1u, _UT_CS, now, &res) == true);
        SSF_ASSERT(res.signerIndex == 0u);
        msg[(uint32_t)(sd.signers[0].signature - msg) + (sd.signers[0].signatureLen / 2u)] ^=
            0x01u;
        SSF_ASSERT(SSFCMSParse(msg, len, &sd) == true);
        SSF_ASSERT(SSFCMSVerifyAttached(&sd, trust, trustLen, 1u, _UT_CS, now, &res) == true);
        SSF_ASSERT(res.signerIndex == 1u);
        SSF_ASSERT(_VERIFY256() == false);                  /* CMS-02: attached */
        /* The same, detached: VerifyDigest also goes on to the second signer */
        _SPEC_RESET();
        s.signerCopies = 2u;
        _BUILD();
        SSF_ASSERT(SSFCMSParse(msg, len, &sd) == true);
        SSF_ASSERT((sd.signersLen == 2u) && (sd.hasEContent == false));
        msg[(uint32_t)(sd.signers[0].signature - msg) + (sd.signers[0].signatureLen / 2u)] ^=
            0x01u;
        SSF_ASSERT(SSFCMSParse(msg, len, &sd) == true);
        SSF_ASSERT(_VERIFY256() == true);
        SSF_ASSERT(res.signerIndex == 1u);
#endif /* SSF_CMS_CONFIG_MAX_SIGNERS >= 2 */

        /* No trust anchors is a contract violation even when no signer would reach the chain */
        _SPEC_RESET();
        s.noSigners = true;
        _BUILD();
        SSF_ASSERT(SSFCMSParse(msg, len, &sd) == true);
        SSF_ASSERT_TEST(SSFCMSVerifyDigest(&sd, sha256, sizeof(sha256), SSF_CMS_DIGEST_SHA256,
                                           trust, trustLen, 0u, _UT_CS, now, &res));

        #undef _VERIFY256
        #undef _BUILD
        #undef _SPEC_RESET
    }

    /* ---- Modeled production firmware signature, the shape ssfcms.md describes ---- */
    {
        static const uint8_t apDigestPattern[] = {
            0x06u, 0x09u, 0x60u, 0x86u, 0x48u, 0x01u, 0x65u, 0x03u, 0x04u, 0x02u, 0x01u,
            0x05u, 0x00u, 0xA1u
        };
        uint8_t fwDigest[SSF_SHA2_256_BYTE_SIZE];
        const uint8_t *leafDer;
        uint32_t leafDerLen;

        n = sizeof(_utFixModeledCms);
        SSFSHA256(_utFixFwContent, sizeof(_utFixFwContent), fwDigest, sizeof(fwDigest));
        SSF_ASSERT(SSFCMSParse(_utFixModeledCms, n, &sd) == true);
        SSF_ASSERT((sd.version == 1u) && (sd.digestAlgsLen == 1u) && (sd.hasEContent == false));
        SSF_ASSERT(_utSpanEq(sd.digestAlgOidRaw[0], sd.digestAlgOidRawLen[0], _utOidSha256,
                             sizeof(_utOidSha256)) == true);

        /* Embedded order is issuing CAs first and the signer last; the verifier must reorder */
        SSF_ASSERT(sd.certsLen == 3u);
        SSF_ASSERT(SSFX509Parse(sd.certs[0].der, sd.certs[0].derLen, &cert) == true);
        SSF_ASSERT((cert.subject.cnLen == 23u) &&
                   (memcmp(cert.subject.cn, "SSF Firmware Signing CA", 23u) == 0));
        SSF_ASSERT((cert.isCA == true) && (cert.serialLen == 19u) && (cert.serial[0] == 0x33u));
        /* GeneralizedTime, 2075 */
        SSF_ASSERT(cert.notAfter > 3300000000ull);
        SSF_ASSERT(SSFX509Parse(sd.certs[1].der, sd.certs[1].derLen, &cert) == true);
        SSF_ASSERT((cert.subject.cnLen == 19u) &&
                   (memcmp(cert.subject.cn, "SSF Firmware Master", 19u) == 0));
        SSF_ASSERT((cert.isCA == true) && (cert.pathLenConstraint == 0));
        SSF_ASSERT(SSFX509Parse(sd.certs[2].der, sd.certs[2].derLen, &cert) == true);
        SSF_ASSERT((cert.subject.cnLen == 22u) &&
                   (memcmp(cert.subject.cn, "SSF Firmware Signature", 22u) == 0));
        SSF_ASSERT((cert.isCA == false) && (cert.serialLen == 20u) && (cert.serial[0] == 0x4Au));
        SSF_ASSERT((cert.hasKeyUsage == true) &&
                   ((cert.keyUsageBits & SSF_X509_KU_DIGITAL_SIGNATURE) != 0u));
        SSF_ASSERT(cert.hasExtKeyUsage == false);
        leafDer = sd.certs[2].der;
        leafDerLen = sd.certs[2].derLen;

        /* The signer is named by the Firmware Master's name and the leaf's 20-byte serial */
        SSF_ASSERT(sd.signersLen == 1u);
        si = &sd.signers[0];
        SSF_ASSERT(si->version == 1u);
        SSF_ASSERT((si->sidSerialLen == 20u) && (si->sidSerial[0] == 0x4Au));
        SSF_ASSERT(SSFX509Parse(sd.certs[1].der, sd.certs[1].derLen, &cert) == true);
        SSF_ASSERT(_utSpanEq(si->sidIssuerRaw, si->sidIssuerRawLen, cert.subject.raw,
                             cert.subject.rawLen) == true);
        SSF_ASSERT(_utSpanEq(si->digestAlgOidRaw, si->digestAlgOidRawLen, _utOidSha256,
                             sizeof(_utOidSha256)) == true);

        /* Signed attributes: content-type, signing-time, CMSAlgorithmProtection, message-digest */
        SSF_ASSERT(si->signedAttrs != NULL);
        SSF_ASSERT(_utSpanEq(si->contentTypeOidRaw, si->contentTypeOidRawLen, _utOidData,
                             sizeof(_utOidData)) == true);
        SSF_ASSERT((si->messageDigestLen == sizeof(fwDigest)) &&
                   (memcmp(si->messageDigest, fwDigest, sizeof(fwDigest)) == 0));
        SSF_ASSERT((si->hasSigningTime == true) && (si->signingTime == 1794908631ull));
        SSF_ASSERT(si->hasAlgProtection == true);
        SSF_ASSERT(_utSpanEq(si->apDigestAlgOidRaw, si->apDigestAlgOidRawLen, _utOidSha256,
                             sizeof(_utOidSha256)) == true);
        SSF_ASSERT(_utSpanEq(si->apSigAlgOidRaw, si->apSigAlgOidRawLen, _utOidEcdsaSha256,
                             sizeof(_utOidEcdsaSha256)) == true);
        SSF_ASSERT((si->apSigAlgParams == NULL) && (si->apSigAlgParamsLen == 0u));
        SSF_ASSERT(_utSpanEq(si->sigAlgOidRaw, si->sigAlgOidRawLen, _utOidEcdsaSha256,
                             sizeof(_utOidEcdsaSha256)) == true);
        SSF_ASSERT((si->signatureLen >= _UT_FIX_SIG_MIN) && (si->signatureLen <= _UT_FIX_SIG_MAX));
        SSF_ASSERT(SSFCMSGetDigestAlg(&sd, 0u, &alg) == true);
        SSF_ASSERT(alg == SSF_CMS_DIGEST_SHA256);

        /* Verify with the firmware digest, anchored at the root the message does not carry */
        trust[0] = _utFixModRootDer;
        trustLen[0] = sizeof(_utFixModRootDer);
        SSF_ASSERT(SSFCMSVerifyDigest(&sd, fwDigest, sizeof(fwDigest), SSF_CMS_DIGEST_SHA256, trust,
                                      trustLen, 1u, _UT_CS, now, &res) == true);
        SSF_ASSERT(res.signerIndex == 0u);
        SSF_ASSERT((res.signerSubject.cnLen == 22u) &&
                   (memcmp(res.signerSubject.cn, "SSF Firmware Signature", 22u) == 0));
        SSF_ASSERT((res.hasSigningTime == true) && (res.signingTime == 1794908631ull));

        /* Either embedded CA also anchors it; the signer alone and unrelated roots do not */
        trust[0] = _utFixModFscaDer;
        trustLen[0] = sizeof(_utFixModFscaDer);
        SSF_ASSERT(SSFCMSVerifyDigest(&sd, fwDigest, sizeof(fwDigest), SSF_CMS_DIGEST_SHA256, trust,
                                      trustLen, 1u, _UT_CS, now, &res) == true);
        trust[0] = _utFixModFmDer;
        trustLen[0] = sizeof(_utFixModFmDer);
        SSF_ASSERT(SSFCMSVerifyDigest(&sd, fwDigest, sizeof(fwDigest), SSF_CMS_DIGEST_SHA256, trust,
                                      trustLen, 1u, _UT_CS, now, &res) == true);
        trust[0] = leafDer;
        trustLen[0] = leafDerLen;
        SSF_ASSERT(SSFCMSVerifyDigest(&sd, fwDigest, sizeof(fwDigest), SSF_CMS_DIGEST_SHA256, trust,
                                      trustLen, 1u, _UT_CS, now, &res) == false);
        trust[0] = _utFixOtherDer;
        trustLen[0] = sizeof(_utFixOtherDer);
        SSF_ASSERT(SSFCMSVerifyDigest(&sd, fwDigest, sizeof(fwDigest), SSF_CMS_DIGEST_SHA256, trust,
                                      trustLen, 1u, _UT_CS, now, &res) == false);
        trust[0] = _utFixRootDer;
        trustLen[0] = sizeof(_utFixRootDer);
        SSF_ASSERT(SSFCMSVerifyDigest(&sd, fwDigest, sizeof(fwDigest), SSF_CMS_DIGEST_SHA256, trust,
                                      trustLen, 1u, _UT_CS, now, &res) == false);
        trust[0] = _utFixModRootDer;
        trustLen[0] = sizeof(_utFixModRootDer);

        /* Wrong digest or algorithm, a time before the signer's notBefore or after its notAfter */
        memcpy(bad, fwDigest, sizeof(bad));
        bad[5] ^= 0x01u;
        SSF_ASSERT(SSFCMSVerifyDigest(&sd, bad, sizeof(bad), SSF_CMS_DIGEST_SHA256, trust, trustLen,
                                      1u, _UT_CS, now, &res) == false);
        SSFSHA384(_utFixFwContent, sizeof(_utFixFwContent), sha384, sizeof(sha384));
        SSF_ASSERT(SSFCMSVerifyDigest(&sd, sha384, sizeof(sha384), SSF_CMS_DIGEST_SHA384, trust,
                                      trustLen, 1u, _UT_CS, now, &res) == false);
        SSF_ASSERT(SSFCMSVerifyDigest(&sd, fwDigest, sizeof(fwDigest), SSF_CMS_DIGEST_SHA256, trust,
                                      trustLen, 1u, _UT_CS, 1790000000ull, &res) == false);
        SSF_ASSERT(SSFCMSVerifyDigest(&sd, fwDigest, sizeof(fwDigest), SSF_CMS_DIGEST_SHA256, trust,
                                      trustLen, 1u, _UT_CS, 2800000000ull, &res) == false);
        SSF_ASSERT(SSFCMSVerifyAttached(&sd, trust, trustLen, 1u, _UT_CS, now, &res) == false);

        /* The unsigned attributes are outside the signature: altering the token changes nothing */
        memcpy(buf, _utFixModeledCms, n);
        at = (uint32_t)(si->signature - _utFixModeledCms) + si->signatureLen + 40u;
        buf[at] ^= 0xFFu;
        SSF_ASSERT(SSFCMSParse(buf, n, &sd) == true);
        SSF_ASSERT(SSFCMSVerifyDigest(&sd, fwDigest, sizeof(fwDigest), SSF_CMS_DIGEST_SHA256, trust,
                                      trustLen, 1u, _UT_CS, now, &res) == true);
        buf[at] ^= 0xFFu;

        /* Substituting the protected digest algorithm is caught before the signature check */
        SSF_ASSERT(SSFCMSParse(buf, n, &sd) == true);
        SSF_ASSERT(_utFind(sd.signers[0].signedAttrs, sd.signers[0].signedAttrsLen, apDigestPattern,
                           sizeof(apDigestPattern), &at) == true);
        at += (uint32_t)(sd.signers[0].signedAttrs - buf) + 10u;
        SSF_ASSERT(buf[at] == 0x01u);
        buf[at] = 0x02u;
        SSF_ASSERT(SSFCMSParse(buf, n, &sd) == true);
        SSF_ASSERT(_utSpanEq(sd.signers[0].apDigestAlgOidRaw, sd.signers[0].apDigestAlgOidRawLen,
                             _utOidSha384, sizeof(_utOidSha384)) == true);
        _utTraceCount = 0;
        _utTraceFirstMsg[0] = '\0';
        SSFCMSSetTraceCtx(_utTrace, NULL);
        SSF_ASSERT(SSFCMSVerifyDigest(&sd, fwDigest, sizeof(fwDigest), SSF_CMS_DIGEST_SHA256, trust,
                                      trustLen, 1u, _UT_CS, now, &res) == false);
        _UT_TRACE_ASSERT(_utContains(_utTraceFirstMsg, "CMSAlgorithmProtection") == true);
        SSFCMSSetTraceCtx(NULL, NULL);
        buf[at] = 0x01u;

        /* One bit of the signature, and every truncation */
        SSF_ASSERT(SSFCMSParse(buf, n, &sd) == true);
        at = (uint32_t)(sd.signers[0].signature - buf) + 9u;
        buf[at] ^= 0x01u;
        SSF_ASSERT(SSFCMSParse(buf, n, &sd) == true);
        SSF_ASSERT(SSFCMSVerifyDigest(&sd, fwDigest, sizeof(fwDigest), SSF_CMS_DIGEST_SHA256, trust,
                                      trustLen, 1u, _UT_CS, now, &res) == false);
        buf[at] ^= 0x01u;
        for (i = 0; i < n; i++)
        {
            SSF_ASSERT(SSFCMSParse(buf, i, &sd) == false);
        }
        SSF_ASSERT(SSFCMSParse(buf, n, &sd) == true);
        SSF_ASSERT(SSFCMSVerifyDigest(&sd, fwDigest, sizeof(fwDigest), SSF_CMS_DIGEST_SHA256, trust,
                                      trustLen, 1u, _UT_CS, now, &res) == true);
    }

    /* ---- Generated production-shaped chains under the unit test's private root CA ---- */
    _utGenChainsTest();
}
#endif /* SSF_CONFIG_CMS_UNIT_TEST */
