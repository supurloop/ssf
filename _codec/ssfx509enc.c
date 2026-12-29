/* --------------------------------------------------------------------------------------------- */
/* Small System Framework                                                                        */
/*                                                                                               */
/* ssfx509enc.c                                                                                  */
/* Provides X.509 v3 certificate and PKCS#10 CSR generation (RFC 5280, RFC 2986).                */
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
#include "ssfstr.h"
#include "ssfutf8.h"

/* --------------------------------------------------------------------------------------------- */
/* CERTIFICATE GENERATION                                                                        */
/* --------------------------------------------------------------------------------------------- */

/* RFC 5280 Appendix A upper bounds on DN attribute values */
#define _UB_COMMON_NAME             (64u)
#define _UB_ORGANIZATION_NAME       (64u)
#define _UB_ORGANIZATIONAL_UNIT     (64u)
#define _UB_STATE_NAME              (128u)
#define _UB_LOCALITY_NAME           (128u)
#define _UB_COUNTRY_NAME            (2u)
/* Longest RFC 7093 key identifier method is SHA-512 */
#define _UB_KEY_IDENTIFIER          (64u)

/* RFC 5280 Sec. 4.1.2.2 bound on the serial number INTEGER content, sign octet included */
#define _UB_SERIAL_NUMBER           (20u)

/* The nine Key Usage bits of RFC 5280 4.2.1.3, digitalSignature to decipherOnly */
#define _KU_DEFINED_BITS (0xFF80u)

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
    static const uint8_t noEnd[] = { '9', '9', '9', '9', '1', '2', '3', '1', '2', '3', '5', '9',
                                     '5', '9', 'Z' };
    uint32_t n;

    SSF_REQUIRE((derOutOpt != NULL) || (derSize == 0u));

    /* Is it "no expiration" (RFC 5280 4.1.2.5)? */
    if (unixSec == SSF_ASN1_TIME_FAR_FUTURE)
    {
        /* Yes */
        if (!SSFASN1EncWrap(derOutOpt, derSize, SSF_ASN1_TAG_GENERALIZED_TIME, noEnd,
                            sizeof(noEnd), &n)) return 0;
    }
    /* No, is it 2050 or later? */
    else if (unixSec >= _SSF_X509_GENERALIZED_TIME_FROM)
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
static uint8_t *_SSFX509At(uint8_t *derOutOpt, uint32_t pos)
{
    return (derOutOpt == NULL) ? NULL : &derOutOpt[pos];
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
/* Returns true if nameStr is printable ASCII without spaces, else false.                        */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFX509DNSNameTextOk(const char *nameStr, size_t nameStrLen)
{
    size_t i;

    SSF_REQUIRE(nameStr != NULL);

    for (i = 0; i < nameStrLen; i++)
    {
        /* Is it a space, a control character or not ASCII? */
        if ((nameStr[i] < 0x21) || (nameStr[i] > 0x7E)) return false;
    }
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
        if (!_SSFX509DNSNameTextOk(*dns, dnsLen)) return false;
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
        if (!_SSFX509DNSNameTextOk(*dns, dnsLen)) return false;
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

    /* Is the serial number, less its tag and length octets, over its bound? */
    if (_SSFX509EncUInt(NULL, 0, p->serial, p->serialLen) > (_UB_SERIAL_NUMBER + 2u)) return false;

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
/* Returns true if p asks for at least one name constraints subtree (RFC 5280 4.2.1.10).         */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFX509NCSubtreeAsked(const SSFX509GenParams_t *p)
{
    SSF_REQUIRE(p != NULL);

    return ((p->ncPermittedDNS != NULL) && (p->ncPermittedDNS[0] != NULL)) ||
           ((p->ncPermittedIPs != NULL) && (p->ncPermittedIPs[0] != NULL)) ||
           ((p->ncExcludedDNS != NULL) && (p->ncExcludedDNS[0] != NULL)) ||
           ((p->ncExcludedIPs != NULL) && (p->ncExcludedIPs[0] != NULL));
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if p's raw extension has the OID of an extension p also asks for by field.       */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFX509RawExtRepeats(const SSFX509GenParams_t *p)
{
    SSF_REQUIRE(p != NULL);
    SSF_REQUIRE(p->rawExtOid != NULL);

#define _IS_RAW_EXT(oid) \
    _SSFX509OIDMatch(p->rawExtOid, p->rawExtOidLen, (oid), (uint32_t)sizeof(oid))
    return ((p->addBasicConstraints) && (_IS_RAW_EXT(_SSFX509OidBasicConstraints))) ||
           ((p->addKeyUsage) && (_IS_RAW_EXT(_SSFX509OidKeyUsage))) ||
           ((p->addExtKeyUsage) && (_IS_RAW_EXT(_SSFX509OidEKU))) ||
           (((p->sanDNSNames != NULL) || (p->sanIPAddrs != NULL)) &&
            (_IS_RAW_EXT(_SSFX509OidSAN))) ||
           ((p->skid != NULL) && (_IS_RAW_EXT(_SSFX509OidSKID))) ||
           ((p->akid != NULL) && (_IS_RAW_EXT(_SSFX509OidAKID))) ||
           ((p->addNameConstraints) && (_IS_RAW_EXT(_SSFX509OidNameConstraints)));
#undef _IS_RAW_EXT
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
    SSF_REQUIRE((!p->addKeyUsage) || ((p->keyUsageBits != 0u) &&
                                      ((p->keyUsageBits & (uint16_t)~_KU_DEFINED_BITS) == 0u)));
    SSF_REQUIRE((!p->addRawExt) || (!_SSFX509RawExtRepeats(p)));
    SSF_REQUIRE((!p->addExtKeyUsage) || (p->ekuServerAuth) || (p->ekuClientAuth) ||
                (p->ekuCodeSigning));
    SSF_REQUIRE(((p->sanDNSNames == NULL) && (p->sanIPAddrs == NULL)) ||
                ((p->sanDNSNames != NULL) && (p->sanDNSNames[0] != NULL)) ||
                ((p->sanIPAddrs != NULL) && (p->sanIPAddrs[0] != NULL)));
    for (dns = p->sanDNSNames; (dns != NULL) && (*dns != NULL); dns++)
    {
        SSF_REQUIRE((*dns)[0] != '\0');
    }
    SSF_REQUIRE((!p->addNameConstraints) || _SSFX509NCSubtreeAsked(p));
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
