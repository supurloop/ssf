/* --------------------------------------------------------------------------------------------- */
/* Small System Framework                                                                        */
/*                                                                                               */
/* ssfasn1.c                                                                                     */
/* Provides ASN.1 DER encode/decode implementation.                                              */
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
#include "ssfasn1.h"
#include "ssfdtime.h"

#if SSF_ASN1_TIME_FAR_FUTURE != (SSFDTIME_UNIX_EPOCH_SEC_MAX + 1u)
#error SSF_ASN1_TIME_FAR_FUTURE must be the first second after the ssfdtime range.
#endif

/* --------------------------------------------------------------------------------------------- */
/* Returns true if tag encodes as DER this module decodes: single byte, or 1F with 31..127.      */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFASN1IsEncodableTag(uint16_t tag)
{
    uint16_t ext = (uint16_t)(tag >> 8);

    /* Is it the high-tag-number form? */
    if ((tag & 0x1Fu) == 0x1Fu)
    {
        /* Yes, its one extension byte must hold a number the single-byte form cannot */
        return ((ext >= 31u) && (ext <= 127u));
    }
    /* No, a single-byte tag other than 0 (end-of-contents) with nothing above it */
    return ((ext == 0u) && (tag != 0u));
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if tag is one of the six DirectoryString tags SSFASN1 encodes and decodes.       */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFASN1IsStringTag(uint16_t tag)
{
    return ((tag == SSF_ASN1_TAG_UTF8_STRING) || (tag == SSF_ASN1_TAG_PRINTABLE_STRING) ||
            (tag == SSF_ASN1_TAG_IA5_STRING) || (tag == SSF_ASN1_TAG_BMP_STRING) ||
            (tag == SSF_ASN1_TAG_T61_STRING) || (tag == SSF_ASN1_TAG_UNIVERSAL_STRING));
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if str is a possible body for tag: a whole number of BMP or Universal            */
/* characters, or no NUL in the 8-bit types.                                                     */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFASN1StringBodyValid(uint16_t tag, const uint8_t *str, uint32_t strLen)
{
    SSF_REQUIRE((str != NULL) || (strLen == 0u));

    if (tag == SSF_ASN1_TAG_BMP_STRING) return ((strLen % 2u) == 0u);
    if (tag == SSF_ASN1_TAG_UNIVERSAL_STRING) return ((strLen % 4u) == 0u);
    return ((strLen == 0u) || (memchr(str, 0, strLen) == NULL));
}

/* --------------------------------------------------------------------------------------------- */
/* Returns the DER tag + length header size parsed from buf, or 0 if truncated or invalid.       */
/* --------------------------------------------------------------------------------------------- */
static uint32_t _SSFASN1ParseTL(const uint8_t *buf, uint32_t bufLen, uint16_t *tagOut,
                                uint32_t *contentLenOut)
{
    uint32_t pos = 0;
    uint32_t len;
    uint16_t tag;

    SSF_REQUIRE(tagOut != NULL);
    SSF_REQUIRE(contentLenOut != NULL);
    SSF_REQUIRE((buf != NULL) || (bufLen == 0u));

    if (bufLen < 2u) return 0;

    tag = buf[pos++];
    /* Is it the high-tag-number form, with one extension byte holding tag number 31-127? */
    if ((tag & 0x1Fu) == 0x1Fu)
    {
        uint8_t ext;
        /* Yes, read the extension byte */
        if (pos >= bufLen) return 0;
        ext = buf[pos++];
        /* Does another extension byte follow (tag number >= 128, unsupported)? */
        if ((ext & 0x80u) != 0u) return 0;
        /* Is the number below 31, which must use the single-byte form (X.690 8.1.2.4.2)? */
        if (ext < 31u) return 0;
        tag = (uint16_t)(tag | ((uint16_t)ext << 8));
        /* Is there no length byte after the two-byte tag? */
        if (pos >= bufLen) return 0;
    }
    /* Is it tag 0, end-of-contents, which exists only in BER indefinite form? */
    if (tag == 0x0000u)
    {
        /* Yes, not a DER element */
        return 0;
    }
    /* No */
    *tagOut = tag;

    /* Is the length in the short form? */
    if (buf[pos] < 0x80u)
    {
        /* Yes, a single byte */
        len = buf[pos++];
    }
    /* No, is it the indefinite form? */
    else if (buf[pos] == 0x80u)
    {
        /* Yes, not allowed in DER */
        return 0;
    }
    else
    {
        /* No, long form: first byte = 0x80 | numLenBytes */
        uint8_t numLenBytes = buf[pos++] & 0x7Fu;
        /* Is the length wider than 4 bytes? */
        if (numLenBytes > 4u) return 0;
        if ((pos + numLenBytes) > bufLen) return 0;

        /* Is the long form longer than needed: a leading 0x00 octet? */
        if (buf[pos] == 0x00u)
        {
            /* Yes, DER requires the minimum number of length octets (X.690 10.1) */
            return 0;
        }
        /* No */

        len = 0;
        while (numLenBytes > 0u)
        {
            len = (len << 8) | buf[pos++];
            numLenBytes--;
        }

        /* Would the short form have held this length? */
        if (len < 0x80u)
        {
            /* Yes, so the long form is not DER */
            return 0;
        }
        /* No, minimal long form */
    }

    *contentLenOut = len;
    return pos;
}

/* --------------------------------------------------------------------------------------------- */
/* Decoder                                                                                       */
/* --------------------------------------------------------------------------------------------- */

/* --------------------------------------------------------------------------------------------- */
bool SSFASN1DecGetTLV(const SSFASN1Cursor_t *cursor, uint16_t *tagOut, const uint8_t **valueOut,
                      uint32_t *valueLenOut, SSFASN1Cursor_t *nextOut)
{
    uint32_t headerLen;
    uint32_t contentLen;
    uint16_t tag;

    SSF_REQUIRE(cursor != NULL);
    SSF_REQUIRE((cursor->buf != NULL) || (cursor->bufLen == 0u));
    SSF_REQUIRE(tagOut != NULL);
    SSF_REQUIRE(valueOut != NULL);
    SSF_REQUIRE(valueLenOut != NULL);
    SSF_REQUIRE(nextOut != NULL);

    /* An empty cursor has no element; also lets static analysis see buf != NULL below */
    if (cursor->bufLen == 0u) return false;

    headerLen = _SSFASN1ParseTL(cursor->buf, cursor->bufLen, &tag, &contentLen);
    if (headerLen == 0) return false;
    /* Does the content overrun the buffer? headerLen <= bufLen, so this cannot overflow */
    if (contentLen > (cursor->bufLen - headerLen)) return false;

    *tagOut = tag;
    *valueOut = &cursor->buf[headerLen];
    *valueLenOut = contentLen;
    nextOut->buf = &cursor->buf[headerLen + contentLen];
    nextOut->bufLen = (cursor->bufLen - headerLen) - contentLen;
    return true;
}

/* --------------------------------------------------------------------------------------------- */
bool SSFASN1DecOpenConstructed(const SSFASN1Cursor_t *cursor, uint16_t expectedTag,
                               SSFASN1Cursor_t *innerOut, SSFASN1Cursor_t *nextOut)
{
    SSFASN1Cursor_t after;
    uint16_t tag;
    const uint8_t *value;
    uint32_t valueLen;

    SSF_REQUIRE(cursor != NULL);
    SSF_REQUIRE((expectedTag & SSF_ASN1_CONSTRUCTED) != 0u);
    SSF_REQUIRE(innerOut != NULL);
    SSF_REQUIRE(nextOut != NULL);

    if (!SSFASN1DecGetTLV(cursor, &tag, &value, &valueLen, &after)) return false;
    if (tag != expectedTag) return false;

    innerOut->buf = value;
    innerOut->bufLen = valueLen;
    *nextOut = after; /* Advance only on success */
    return true;
}

/* --------------------------------------------------------------------------------------------- */
bool SSFASN1DecPeekTag(const SSFASN1Cursor_t *cursor, uint16_t *tagOut)
{
    uint16_t tag;
    uint32_t contentLen;

    SSF_REQUIRE(cursor != NULL);
    SSF_REQUIRE(tagOut != NULL);

    /* Use _SSFASN1ParseTL so the multi-byte tag form decodes consistently */
    if (_SSFASN1ParseTL(cursor->buf, cursor->bufLen, &tag, &contentLen) == 0) return false;
    *tagOut = tag;
    return true;
}

/* --------------------------------------------------------------------------------------------- */
bool SSFASN1DecSkip(const SSFASN1Cursor_t *cursor, SSFASN1Cursor_t *nextOut)
{
    uint16_t tag;
    const uint8_t *value;
    uint32_t valueLen;

    SSF_REQUIRE(cursor != NULL);
    SSF_REQUIRE(nextOut != NULL);

    return SSFASN1DecGetTLV(cursor, &tag, &value, &valueLen, nextOut);
}

/* --------------------------------------------------------------------------------------------- */
bool SSFASN1DecIsEmpty(const SSFASN1Cursor_t *cursor)
{
    SSF_REQUIRE(cursor != NULL);
    return (cursor->bufLen == 0);
}

/* --------------------------------------------------------------------------------------------- */
bool SSFASN1DecGetBool(const SSFASN1Cursor_t *cursor, bool *valOut, SSFASN1Cursor_t *nextOut)
{
    SSFASN1Cursor_t after;
    uint16_t tag;
    const uint8_t *value;
    uint32_t valueLen;

    SSF_REQUIRE(cursor != NULL);
    SSF_REQUIRE(valOut != NULL);
    SSF_REQUIRE(nextOut != NULL);

    if (!SSFASN1DecGetTLV(cursor, &tag, &value, &valueLen, &after)) return false;
    /* Is it something other than a one-octet BOOLEAN? */
    if ((tag != SSF_ASN1_TAG_BOOLEAN) || (valueLen != 1u))
    {
        /* Yes */
        return false;
    }
    /* No, is the value something other than DER FALSE (0x00) or TRUE (0xFF)? */
    if ((value[0] != 0x00u) && (value[0] != 0xFFu))
    {
        /* Yes, not DER (X.690 11.1) */
        return false;
    }
    /* No */
    *valOut = (value[0] == 0xFFu);
    *nextOut = after; /* Advance only on success */
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if INTEGER content is non-empty, minimal two's complement DER (X.690 8.3.2).     */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFASN1IsMinimalSigned(const uint8_t *intBuf, uint32_t intLen)
{
    SSF_REQUIRE((intBuf != NULL) || (intLen == 0u));

    /* Is the content empty? */
    if (intLen == 0u)
    {
        /* Yes */
        return false;
    }
    /* No, is the first octet a 0x00 or 0xFF that only repeats the next octet's sign bit? */
    if ((intLen > 1u) &&
        (((intBuf[0] == 0x00u) && ((intBuf[1] & 0x80u) == 0u)) ||
         ((intBuf[0] == 0xFFu) && ((intBuf[1] & 0x80u) != 0u))))
    {
        /* Yes, not minimal */
        return false;
    }
    /* No, minimal encoding */
    return true;
}

/* --------------------------------------------------------------------------------------------- */
bool SSFASN1DecGetInt(const SSFASN1Cursor_t *cursor, const uint8_t **intBufOut,
                      uint32_t *intLenOut, SSFASN1Cursor_t *nextOut)
{
    SSFASN1Cursor_t after;
    uint16_t tag;

    SSF_REQUIRE(cursor != NULL);
    SSF_REQUIRE(intBufOut != NULL);
    SSF_REQUIRE(intLenOut != NULL);
    SSF_REQUIRE(nextOut != NULL);

    if (!SSFASN1DecGetTLV(cursor, &tag, intBufOut, intLenOut, &after)) return false;
    if (tag != SSF_ASN1_TAG_INTEGER) return false;

    /* Is the INTEGER empty or not minimally encoded? */
    if (!_SSFASN1IsMinimalSigned(*intBufOut, *intLenOut))
    {
        /* Yes */
        return false;
    }
    /* No */
    *nextOut = after; /* Advance only on success */
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if INTEGER content is non-empty, non-negative and minimal DER (X.690 8.3.2).     */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFASN1IsMinimalUnsigned(const uint8_t *intBuf, uint32_t intLen)
{
    SSF_REQUIRE((intBuf != NULL) || (intLen == 0u));

    /* Is the content empty or the sign bit set? */
    if ((intLen == 0u) || ((intBuf[0] & 0x80u) != 0u))
    {
        /* Yes, empty or negative */
        return false;
    }
    /* No, is a leading 0x00 present that the next byte does not need? */
    if ((intLen > 1u) && (intBuf[0] == 0x00u) && ((intBuf[1] & 0x80u) == 0u))
    {
        /* Yes, not minimal */
        return false;
    }
    /* No, minimal non-negative encoding */
    return true;
}

/* --------------------------------------------------------------------------------------------- */
bool SSFASN1DecGetIntU64(const SSFASN1Cursor_t *cursor, uint64_t *valOut, SSFASN1Cursor_t *nextOut)
{
    SSFASN1Cursor_t after;
    const uint8_t *intBuf;
    uint32_t intLen;
    uint32_t i;
    uint32_t start;

    SSF_REQUIRE(cursor != NULL);
    SSF_REQUIRE(valOut != NULL);
    SSF_REQUIRE(nextOut != NULL);

    if (!SSFASN1DecGetInt(cursor, &intBuf, &intLen, &after)) return false;

    /* Is the INTEGER empty, negative or non-minimal? */
    if (!_SSFASN1IsMinimalUnsigned(intBuf, intLen))
    {
        /* Yes */
        return false;
    }
    /* No, skip the sign byte a value with its top bit set carries */
    start = (intBuf[0] == 0x00u) ? 1u : 0u;

    /* Is the value too large for uint64_t? */
    if ((intLen - start) > 8u) return false;

    *valOut = 0;
    for (i = start; i < intLen; i++)
    {
        *valOut = (*valOut << 8) | intBuf[i];
    }
    *nextOut = after; /* Advance only on success */
    return true;
}

/* --------------------------------------------------------------------------------------------- */
bool SSFASN1DecGetUInt(const SSFASN1Cursor_t *cursor, const uint8_t **uintBufOut,
                       uint32_t *uintLenOut, SSFASN1Cursor_t *nextOut)
{
    SSFASN1Cursor_t after;
    const uint8_t *intBuf;
    uint32_t intLen;

    SSF_REQUIRE(cursor != NULL);
    SSF_REQUIRE(uintBufOut != NULL);
    SSF_REQUIRE(uintLenOut != NULL);
    SSF_REQUIRE(nextOut != NULL);

    if (!SSFASN1DecGetInt(cursor, &intBuf, &intLen, &after)) return false;

    /* Is the INTEGER negative? */
    if (!_SSFASN1IsMinimalUnsigned(intBuf, intLen))
    {
        /* Yes, not an unsigned value */
        return false;
    }
    /* No, is there a 0x00 sign octet ahead of a set top bit? */
    if ((intLen > 1u) && (intBuf[0] == 0x00u))
    {
        /* Yes, return the magnitude without it */
        intBuf++;
        intLen--;
    }
    /* No, the content is already the magnitude */
    *uintBufOut = intBuf;
    *uintLenOut = intLen;
    *nextOut = after; /* Advance only on success */
    return true;
}

/* --------------------------------------------------------------------------------------------- */
bool SSFASN1DecGetBitString(const SSFASN1Cursor_t *cursor, const uint8_t **bitsOut,
                            uint32_t *bitsLenOut, uint8_t *unusedBitsOut, SSFASN1Cursor_t *nextOut)
{
    SSFASN1Cursor_t after;
    uint16_t tag;
    const uint8_t *value;
    uint32_t valueLen;

    SSF_REQUIRE(cursor != NULL);
    SSF_REQUIRE(bitsOut != NULL);
    SSF_REQUIRE(bitsLenOut != NULL);
    SSF_REQUIRE(unusedBitsOut != NULL);
    SSF_REQUIRE(nextOut != NULL);

    if (!SSFASN1DecGetTLV(cursor, &tag, &value, &valueLen, &after)) return false;
    if (tag != SSF_ASN1_TAG_BIT_STRING) return false;
    if (valueLen < 1u) return false;

    /* Is the unused count over 7, or nonzero with no bits (X.690 8.6.2)? */
    if ((value[0] > 7u) || ((valueLen == 1u) && (value[0] != 0u)))
    {
        /* Yes */
        return false;
    }
    /* No, are any of the last octet's unused (padding) bits set (DER 11.2.1)? */
    if ((valueLen > 1u) &&
        ((value[valueLen - 1u] & (uint8_t)((1u << value[0]) - 1u)) != 0u))
    {
        /* Yes, DER requires them to be zero */
        return false;
    }
    /* No */

    *unusedBitsOut = value[0];
    *bitsOut = &value[1];
    *bitsLenOut = valueLen - 1u;
    *nextOut = after; /* Advance only on success */
    return true;
}

/* --------------------------------------------------------------------------------------------- */
bool SSFASN1DecGetOctetString(const SSFASN1Cursor_t *cursor, const uint8_t **octetsOut,
                              uint32_t *octetsLenOut, SSFASN1Cursor_t *nextOut)
{
    SSFASN1Cursor_t after;
    uint16_t tag;

    SSF_REQUIRE(cursor != NULL);
    SSF_REQUIRE(octetsOut != NULL);
    SSF_REQUIRE(octetsLenOut != NULL);
    SSF_REQUIRE(nextOut != NULL);

    if (!SSFASN1DecGetTLV(cursor, &tag, octetsOut, octetsLenOut, &after)) return false;
    if (tag != SSF_ASN1_TAG_OCTET_STRING) return false;
    *nextOut = after; /* Advance only on success */
    return true;
}

/* --------------------------------------------------------------------------------------------- */
bool SSFASN1DecGetNull(const SSFASN1Cursor_t *cursor, SSFASN1Cursor_t *nextOut)
{
    SSFASN1Cursor_t after;
    uint16_t tag;
    const uint8_t *value;
    uint32_t valueLen;

    SSF_REQUIRE(cursor != NULL);
    SSF_REQUIRE(nextOut != NULL);

    if (!SSFASN1DecGetTLV(cursor, &tag, &value, &valueLen, &after)) return false;
    /* Is it something other than an empty NULL? */
    if ((tag != SSF_ASN1_TAG_NULL) || (valueLen != 0u))
    {
        /* Yes */
        return false;
    }
    /* No */
    *nextOut = after; /* Advance only on success */
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if raw is a well-formed base-128 sub-identifier sequence (X.690 8.19.2).         */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFASN1OIDSubIdsValid(const uint8_t *raw, uint32_t rawLen)
{
    uint32_t pos;
    bool atStart = true;

    SSF_REQUIRE((raw != NULL) || (rawLen == 0u));

    if (rawLen == 0u) return false;
    for (pos = 0u; pos < rawLen; pos++)
    {
        /* Does a sub-identifier start with the padding octet 0x80? */
        if (atStart && (raw[pos] == 0x80u)) return false;
        atStart = ((raw[pos] & 0x80u) == 0u);
    }
    /* Did the last octet end a sub-identifier? */
    return atStart;
}

/* --------------------------------------------------------------------------------------------- */
bool SSFASN1DecGetOIDRaw(const SSFASN1Cursor_t *cursor, const uint8_t **oidRawOut,
                         uint32_t *oidRawLenOut, SSFASN1Cursor_t *nextOut)
{
    SSFASN1Cursor_t after;
    uint16_t tag;

    SSF_REQUIRE(cursor != NULL);
    SSF_REQUIRE(oidRawOut != NULL);
    SSF_REQUIRE(oidRawLenOut != NULL);
    SSF_REQUIRE(nextOut != NULL);

    if (!SSFASN1DecGetTLV(cursor, &tag, oidRawOut, oidRawLenOut, &after)) return false;
    if (tag != SSF_ASN1_TAG_OID) return false;
    if (!_SSFASN1OIDSubIdsValid(*oidRawOut, *oidRawLenOut)) return false;
    *nextOut = after; /* Advance only on success */
    return true;
}

/* --------------------------------------------------------------------------------------------- */
bool SSFASN1DecGetOID(const SSFASN1Cursor_t *cursor, uint32_t *oidArcsOut, uint8_t oidArcsSize,
                      uint8_t *oidArcsLenOut, SSFASN1Cursor_t *nextOut)
{
    SSFASN1Cursor_t after;
    const uint8_t *raw;
    uint32_t rawLen;
    uint32_t pos;
    uint8_t arcCount = 0;
    uint32_t firstSubId;
    uint32_t arcByteCount;

    SSF_REQUIRE(cursor != NULL);
    SSF_REQUIRE(oidArcsOut != NULL);
    SSF_REQUIRE(oidArcsSize >= 2u);
    SSF_REQUIRE(oidArcsLenOut != NULL);
    SSF_REQUIRE(nextOut != NULL);

    /* Raw checks the sub-identifier structure: non-empty, no 0x80 lead, terminated */
    if (!SSFASN1DecGetOIDRaw(cursor, &raw, &rawLen, &after)) return false;

    /* Decode the first sub-identifier (arc0 * 40 + arc1) base-128, capped at 5 bytes */
    firstSubId = 0;
    pos = 0;
    arcByteCount = 0;
    do
    {
        if (pos >= rawLen) return false;
        if (arcByteCount >= 5u) return false;
        /* Would a fifth byte overflow uint32_t? */
        if ((arcByteCount == 4u) && ((firstSubId >> 25) != 0u))
        {
            /* Yes */
            return false;
        }
        /* No */
        firstSubId = (firstSubId << 7) | (uint32_t)(raw[pos] & 0x7Fu);
        arcByteCount++;
    } while ((raw[pos++] & 0x80u) != 0u);

    /* Is arc0 0 or 1 (arc1 0..39, X.690 8.19.4)? */
    if (firstSubId < 80u)
    {
        /* Yes */
        oidArcsOut[0] = firstSubId / 40u;
        oidArcsOut[1] = firstSubId % 40u;
    }
    else
    {
        /* No, arc0 is 2 and arc1 takes the rest */
        oidArcsOut[0] = 2u;
        oidArcsOut[1] = firstSubId - 80u;
    }
    arcCount = 2;

    /* Decode the remaining sub-identifiers, one base-128 arc each */
    while (pos < rawLen)
    {
        uint32_t arc = 0;

        arcByteCount = 0;
        do
        {
            if (pos >= rawLen) return false;
            if (arcByteCount >= 5u) return false;
            /* Would a fifth byte overflow uint32_t? */
            if ((arcByteCount == 4u) && ((arc >> 25) != 0u))
            {
                /* Yes */
                return false;
            }
            /* No */
            arc = (arc << 7) | (uint32_t)(raw[pos] & 0x7Fu);
            arcByteCount++;
        } while ((raw[pos++] & 0x80u) != 0u);

        if (arcCount >= oidArcsSize) return false;
        oidArcsOut[arcCount++] = arc;
    }

    *oidArcsLenOut = arcCount;
    *nextOut = after; /* Advance only on success */
    return true;
}

/* --------------------------------------------------------------------------------------------- */
bool SSFASN1DecGetString(const SSFASN1Cursor_t *cursor, const uint8_t **strOut,
                         uint32_t *strLenOut, uint16_t *strTagOutOpt, SSFASN1Cursor_t *nextOut)
{
    SSFASN1Cursor_t after;
    uint16_t tag;

    SSF_REQUIRE(cursor != NULL);
    SSF_REQUIRE(strOut != NULL);
    SSF_REQUIRE(strLenOut != NULL);
    SSF_REQUIRE(nextOut != NULL);

    if (!SSFASN1DecGetTLV(cursor, &tag, strOut, strLenOut, &after)) return false;

    /* Is it one of the DirectoryString types (RFC 5280 4.1.2.4, legacy T61 / Universal too)? */
    if (!_SSFASN1IsStringTag(tag))
    {
        /* No */
        return false;
    }
    /* Yes, is the body impossible for its type? */
    if (!_SSFASN1StringBodyValid(tag, *strOut, *strLenOut))
    {
        /* Yes */
        return false;
    }
    /* No */
    if (strTagOutOpt != NULL) *strTagOutOpt = tag;
    *nextOut = after; /* Advance only on success */
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true and the value of the two ASCII digits at p in *valOut, else false.               */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFASN1Parse2Digit(const uint8_t *p, uint32_t *valOut)
{
    SSF_REQUIRE(p != NULL);
    SSF_REQUIRE(valOut != NULL);

    /* Is the first byte not a digit? */
    if ((p[0] < (uint8_t)'0') || (p[0] > (uint8_t)'9'))
    {
        /* Yes */
        return false;
    }
    /* No, is the second byte not a digit? */
    if ((p[1] < (uint8_t)'0') || (p[1] > (uint8_t)'9'))
    {
        /* Yes */
        return false;
    }
    /* No */
    *valOut = ((uint32_t)(p[0] - '0') * 10u) + (uint32_t)(p[1] - '0');
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true and the Unix seconds of Y/M/D/H/M/S in *unixSecOut via ssfdtime, else false.     */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFASN1YMDHMSToUnix(uint32_t year, uint32_t month, uint32_t day, uint32_t hour,
                                 uint32_t minute, uint32_t second, uint64_t *unixSecOut)
{
    SSFDTimeStruct_t ts;
    SSFPortTick_t unixSys;

    SSF_REQUIRE(unixSecOut != NULL);

    /* Is the year outside the ssfdtime range? */
    if ((year < SSFDTIME_EPOCH_YEAR_MIN) || (year > SSFDTIME_EPOCH_YEAR_MAX))
    {
        /* Yes */
        return false;
    }
    /* No, is the month out of range? */
    if ((month < 1u) || (month > 12u))
    {
        /* Yes */
        return false;
    }
    /* No */
    if (day < 1u) return false;
    /* Is the hour, minute or second out of range? */
    if ((hour > 23u) || (minute > 59u) || (second > 59u))
    {
        /* Yes */
        return false;
    }
    /* No */

    if (!SSFDTimeStructInit(&ts, (uint16_t)(year - SSFDTIME_EPOCH_YEAR_MIN),
                            (uint8_t)(month - 1u), (uint8_t)(day - 1u),
                            (uint8_t)hour, (uint8_t)minute, (uint8_t)second, 0u))
    {
        return false;
    }
    if (!SSFDTimeStructToUnix(&ts, &unixSys)) return false;

    *unixSecOut = (uint64_t)(unixSys / SSF_TICKS_PER_SEC);
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if a time after the ssfdtime range is a valid Gregorian UTC time, else false.    */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFASN1IsValidFarFutureTime(uint32_t year, uint32_t month, uint32_t day,
                                         uint32_t hour, uint32_t minute, uint32_t second)
{
    static const uint8_t daysInMonth[12] = { 31u, 28u, 31u, 30u, 31u, 30u, 31u, 31u, 30u, 31u,
                                             30u, 31u };
    uint32_t dim;

    SSF_REQUIRE(year > SSFDTIME_EPOCH_YEAR_MAX);
    SSF_REQUIRE(year <= 9999u);

    /* Is the month out of range? */
    if ((month < 1u) || (month > 12u))
    {
        /* Yes */
        return false;
    }
    /* No */
    dim = daysInMonth[month - 1u];
    /* Is it February of a Gregorian leap year? */
    if ((month == 2u) && ((((year % 4u) == 0u) && ((year % 100u) != 0u)) || ((year % 400u) == 0u)))
    {
        /* Yes, it has 29 days */
        dim = 29u;
    }
    /* No, the table length applies */

    /* Is the day, hour, minute or second out of range? */
    if ((day < 1u) || (day > dim) || (hour > 23u) || (minute > 59u) || (second > 59u))
    {
        /* Yes */
        return false;
    }
    /* No */
    return true;
}

/* --------------------------------------------------------------------------------------------- */
bool SSFASN1DecGetTime(const SSFASN1Cursor_t *cursor, uint64_t *unixSecOut,
                       SSFASN1Cursor_t *nextOut)
{
    SSFASN1Cursor_t after;
    uint16_t tag;
    const uint8_t *value;
    uint32_t valueLen;
    uint32_t year;
    uint32_t month;
    uint32_t day;
    uint32_t hour;
    uint32_t minute;
    uint32_t second;
    uint32_t pos;

    SSF_REQUIRE(cursor != NULL);
    SSF_REQUIRE(unixSecOut != NULL);
    SSF_REQUIRE(nextOut != NULL);

    if (!SSFASN1DecGetTLV(cursor, &tag, &value, &valueLen, &after)) return false;

    /* Is it a UTCTime? */
    if (tag == SSF_ASN1_TAG_UTC_TIME)
    {
        /* Yes, the DER X.509 profile requires exactly YYMMDDHHMMSSZ (13 bytes) */
        uint32_t yy;
        if (valueLen != 13u) return false;
        if (!_SSFASN1Parse2Digit(&value[0], &yy)) return false;
        year = yy + ((yy >= 50u) ? 1900u : 2000u);
        pos = 2;
    }
    /* No, is it a GeneralizedTime? */
    else if (tag == SSF_ASN1_TAG_GENERALIZED_TIME)
    {
        /* Yes, the DER X.509 profile requires exactly YYYYMMDDHHMMSSZ (15 bytes) */
        uint32_t hi;
        uint32_t lo;
        if (valueLen != 15u) return false;
        if (!_SSFASN1Parse2Digit(&value[0], &hi)) return false;
        if (!_SSFASN1Parse2Digit(&value[2], &lo)) return false;
        year = (hi * 100u) + lo;
        pos = 4;
    }
    else
    {
        /* No, not a time type */
        return false;
    }

    if (!_SSFASN1Parse2Digit(&value[pos], &month)) return false;
    pos += 2;
    if (!_SSFASN1Parse2Digit(&value[pos], &day)) return false;
    pos += 2;
    if (!_SSFASN1Parse2Digit(&value[pos], &hour)) return false;
    pos += 2;
    if (!_SSFASN1Parse2Digit(&value[pos], &minute)) return false;
    pos += 2;
    if (!_SSFASN1Parse2Digit(&value[pos], &second)) return false;
    pos += 2;

    /* Is the trailing 'Z' missing (DER X.509 profile: no offsets, no fractional seconds)? */
    if (value[pos] != (uint8_t)'Z') return false;

    /* Is the year past ssfdtime's range, as RFC 5280's 99991231235959Z is? */
    if (year > SSFDTIME_EPOCH_YEAR_MAX)
    {
        /* Yes, validate it here and saturate to the far-future value */
        if (!_SSFASN1IsValidFarFutureTime(year, month, day, hour, minute, second)) return false;
        *unixSecOut = SSF_ASN1_TIME_FAR_FUTURE;
        *nextOut = after; /* Advance only on success */
        return true;
    }
    /* No, convert it exactly through ssfdtime (strict calendar checks) */
    if (!_SSFASN1YMDHMSToUnix(year, month, day, hour, minute, second, unixSecOut)) return false;
    *nextOut = after; /* Advance only on success */
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true and the "YYYY-MM-DD" digits at p in *year, *month, *day, else false.             */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFASN1ParseYMD(const uint8_t *p, uint32_t *yearOut, uint32_t *monthOut,
                             uint32_t *dayOut)
{
    uint32_t yHi;
    uint32_t yLo;

    SSF_REQUIRE(p != NULL);
    SSF_REQUIRE(yearOut != NULL);
    SSF_REQUIRE(monthOut != NULL);
    SSF_REQUIRE(dayOut != NULL);

    /* "YYYY-MM-DD" layout: digits at [0-3], [5-6], [8-9]; dashes at [4] and [7] */
    if (!_SSFASN1Parse2Digit(&p[0], &yHi)) return false;
    if (!_SSFASN1Parse2Digit(&p[2], &yLo)) return false;
    if (p[4] != (uint8_t)'-') return false;
    if (!_SSFASN1Parse2Digit(&p[5], monthOut)) return false;
    if (p[7] != (uint8_t)'-') return false;
    if (!_SSFASN1Parse2Digit(&p[8], dayOut)) return false;
    *yearOut = (yHi * 100u) + yLo;
    return true;
}

/* --------------------------------------------------------------------------------------------- */
bool SSFASN1DecGetDate(const SSFASN1Cursor_t *cursor, uint64_t *unixSecOut,
                       SSFASN1Cursor_t *nextOut)
{
    SSFASN1Cursor_t after;
    uint16_t tag;
    const uint8_t *value;
    uint32_t valueLen;
    uint32_t year;
    uint32_t month;
    uint32_t day;

    SSF_REQUIRE(cursor != NULL);
    SSF_REQUIRE(unixSecOut != NULL);
    SSF_REQUIRE(nextOut != NULL);

    if (!SSFASN1DecGetTLV(cursor, &tag, &value, &valueLen, &after)) return false;
    if (tag != SSF_ASN1_TAG_DATE) return false;
    if (valueLen != 10u) return false; /* "YYYY-MM-DD" */
    if (!_SSFASN1ParseYMD(value, &year, &month, &day)) return false;

    if (!_SSFASN1YMDHMSToUnix(year, month, day, 0u, 0u, 0u, unixSecOut)) return false;
    *nextOut = after; /* Advance only on success */
    return true;
}

/* --------------------------------------------------------------------------------------------- */
bool SSFASN1DecGetDateTime(const SSFASN1Cursor_t *cursor, uint64_t *unixSecOut,
                           SSFASN1Cursor_t *nextOut)
{
    SSFASN1Cursor_t after;
    uint16_t tag;
    const uint8_t *value;
    uint32_t valueLen;
    uint32_t year;
    uint32_t month;
    uint32_t day;
    uint32_t hour;
    uint32_t minute;
    uint32_t second;

    SSF_REQUIRE(cursor != NULL);
    SSF_REQUIRE(unixSecOut != NULL);
    SSF_REQUIRE(nextOut != NULL);

    if (!SSFASN1DecGetTLV(cursor, &tag, &value, &valueLen, &after)) return false;
    if (tag != SSF_ASN1_TAG_DATE_TIME) return false;
    if (valueLen != 19u) return false; /* "YYYY-MM-DDTHH:MM:SS" */

    if (!_SSFASN1ParseYMD(value, &year, &month, &day)) return false;
    if (value[10] != (uint8_t)'T') return false;
    if (!_SSFASN1Parse2Digit(&value[11], &hour)) return false;
    if (value[13] != (uint8_t)':') return false;
    if (!_SSFASN1Parse2Digit(&value[14], &minute)) return false;
    if (value[16] != (uint8_t)':') return false;
    if (!_SSFASN1Parse2Digit(&value[17], &second)) return false;

    if (!_SSFASN1YMDHMSToUnix(year, month, day, hour, minute, second, unixSecOut)) return false;
    *nextOut = after; /* Advance only on success */
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Encoder                                                                                       */
/* --------------------------------------------------------------------------------------------- */

/* --------------------------------------------------------------------------------------------- */
/* Returns the number of bytes needed for the DER length field of contentLen.                    */
/* --------------------------------------------------------------------------------------------- */
static uint32_t _SSFASN1LenFieldSize(uint32_t contentLen)
{
    if (contentLen < 0x80u) return 1;
    if (contentLen <= 0xFFu) return 2;
    if (contentLen <= 0xFFFFu) return 3;
    if (contentLen <= 0xFFFFFFu) return 4;
    return 5;
}

/* --------------------------------------------------------------------------------------------- */
/* Writes the DER length field of contentLen into buf and returns the number of bytes written.   */
/* --------------------------------------------------------------------------------------------- */
static uint32_t _SSFASN1WriteLenField(uint8_t *derOut, uint32_t contentLen)
{
    SSF_REQUIRE(derOut != NULL);

    /* Does the length fit the short form? */
    if (contentLen < 0x80u)
    {
        /* Yes, one byte */
        derOut[0] = (uint8_t)contentLen;
        return 1;
    }
    /* No, does it fit one length byte? */
    else if (contentLen <= 0xFFu)
    {
        /* Yes */
        derOut[0] = 0x81u;
        derOut[1] = (uint8_t)contentLen;
        return 2;
    }
    /* No, does it fit two length bytes? */
    else if (contentLen <= 0xFFFFu)
    {
        /* Yes */
        derOut[0] = 0x82u;
        derOut[1] = (uint8_t)(contentLen >> 8);
        derOut[2] = (uint8_t)(contentLen);
        return 3;
    }
    /* No, does it fit three length bytes? */
    else if (contentLen <= 0xFFFFFFu)
    {
        /* Yes */
        derOut[0] = 0x83u;
        derOut[1] = (uint8_t)(contentLen >> 16);
        derOut[2] = (uint8_t)(contentLen >> 8);
        derOut[3] = (uint8_t)(contentLen);
        return 4;
    }
    else
    {
        /* No, four length bytes */
        derOut[0] = 0x84u;
        derOut[1] = (uint8_t)(contentLen >> 24);
        derOut[2] = (uint8_t)(contentLen >> 16);
        derOut[3] = (uint8_t)(contentLen >> 8);
        derOut[4] = (uint8_t)(contentLen);
        return 5;
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Returns the number of bytes the DER tag field of tag occupies: 1, or 2 for the high-tag form. */
/* --------------------------------------------------------------------------------------------- */
static uint32_t _SSFASN1TagFieldSize(uint16_t tag)
{
    return ((tag & 0x1Fu) == 0x1Fu) ? 2u : 1u;
}

/* --------------------------------------------------------------------------------------------- */
/* Writes the DER tag field of tag into buf and returns the number of bytes written.             */
/* --------------------------------------------------------------------------------------------- */
static uint32_t _SSFASN1WriteTagField(uint8_t *derOut, uint16_t tag)
{
    SSF_REQUIRE(derOut != NULL);

    derOut[0] = (uint8_t)(tag & 0xFFu);
    /* Is it the high-tag-number form? */
    if ((tag & 0x1Fu) == 0x1Fu)
    {
        /* Yes, write the extension byte */
        derOut[1] = (uint8_t)((tag >> 8) & 0xFFu);
        return 2u;
    }
    return 1u;
}

/* --------------------------------------------------------------------------------------------- */
bool SSFASN1EncTagLen(uint8_t *derOutOpt, uint32_t derSize, uint16_t tag, uint32_t contentLen,
                      uint32_t *derLenOut)
{
    uint32_t tagLen;
    uint32_t headerLen;

    SSF_REQUIRE(derLenOut != NULL);
    SSF_REQUIRE(_SSFASN1IsEncodableTag(tag));

    *derLenOut = 0;
    tagLen = _SSFASN1TagFieldSize(tag);
    headerLen = tagLen + _SSFASN1LenFieldSize(contentLen);

    /* Is this the sizing pass? */
    if (derOutOpt == NULL)
    {
        /* Yes, return the size only */
        *derLenOut = headerLen;
        return true;
    }
    if (derSize < headerLen) return false;

    (void)_SSFASN1WriteTagField(derOutOpt, tag);
    _SSFASN1WriteLenField(&derOutOpt[tagLen], contentLen);
    *derLenOut = headerLen;
    return true;
}

/* --------------------------------------------------------------------------------------------- */
bool SSFASN1EncBool(uint8_t *derOutOpt, uint32_t derSize, bool val, uint32_t *derLenOut)
{
    const uint32_t total = 3u; /* tag(1) + len(1) + value(1) */

    SSF_REQUIRE(derLenOut != NULL);

    *derLenOut = 0;
    /* Is this the sizing pass? */
    if (derOutOpt == NULL)
    {
        /* Yes, return the size only */
        *derLenOut = total;
        return true;
    }
    if (derSize < total) return false;

    derOutOpt[0] = SSF_ASN1_TAG_BOOLEAN;
    derOutOpt[1] = 0x01u;
    derOutOpt[2] = val ? 0xFFu : 0x00u;
    *derLenOut = total;
    return true;
}

/* --------------------------------------------------------------------------------------------- */
bool SSFASN1EncInt(uint8_t *derOutOpt, uint32_t derSize, const uint8_t *intBuf, uint32_t intLen,
                   uint32_t *derLenOut)
{
    uint32_t headerLen;
    uint32_t total;

    SSF_REQUIRE(intBuf != NULL);
    SSF_REQUIRE(intLen > 0);
    SSF_REQUIRE(derLenOut != NULL);

    *derLenOut = 0;
    headerLen = 1u + _SSFASN1LenFieldSize(intLen);
    /* Would the total length overflow? */
    if (intLen > (0xFFFFFFFFu - headerLen)) return false;
    total = headerLen + intLen;

    /* Is this the sizing pass? */
    if (derOutOpt == NULL)
    {
        /* Yes, return the size only */
        SSF_REQUIRE(_SSFASN1IsMinimalSigned(intBuf, intLen));
        *derLenOut = total;
        return true;
    }
    if (derSize < total) return false;
    SSF_REQUIRE(_SSFASN1IsMinimalSigned(intBuf, intLen));

    derOutOpt[0] = SSF_ASN1_TAG_INTEGER;
    _SSFASN1WriteLenField(&derOutOpt[1], intLen);
    memcpy(&derOutOpt[headerLen], intBuf, intLen);
    *derLenOut = total;
    return true;
}

/* --------------------------------------------------------------------------------------------- */
bool SSFASN1EncUInt(uint8_t *derOutOpt, uint32_t derSize, const uint8_t *magBuf, uint32_t magLen,
                    uint32_t *derLenOut)
{
    uint32_t contentLen;
    uint32_t headerLen;
    uint32_t total;
    bool pad;

    SSF_REQUIRE(magBuf != NULL);
    SSF_REQUIRE(magLen > 0u);
    SSF_REQUIRE(derLenOut != NULL);

    *derLenOut = 0;

    /* Are there leading zero octets to drop (keeping one, so zero encodes as 02 01 00)? */
    while ((magLen > 1u) && (magBuf[0] == 0x00u))
    {
        /* Yes */
        magBuf++;
        magLen--;
    }

    pad = ((magBuf[0] & 0x80u) != 0u); /* top bit set: a 0x00 sign octet keeps it positive */
    /* Would the total, with up to 6 header octets and a sign octet, overflow? */
    if (magLen > (0xFFFFFFFFu - 7u)) return false;
    contentLen = magLen + (pad ? 1u : 0u);
    headerLen = 1u + _SSFASN1LenFieldSize(contentLen);
    total = headerLen + contentLen;

    /* Is this the sizing pass? */
    if (derOutOpt == NULL)
    {
        /* Yes, return the size only */
        *derLenOut = total;
        return true;
    }
    if (derSize < total) return false;

    derOutOpt[0] = SSF_ASN1_TAG_INTEGER;
    _SSFASN1WriteLenField(&derOutOpt[1], contentLen);
    /* Is a 0x00 sign octet needed ahead of the magnitude? */
    if (pad)
    {
        /* Yes, keep the value positive */
        derOutOpt[headerLen] = 0x00u;
    }
    /* No, the magnitude is already a positive body */
    memcpy(&derOutOpt[headerLen + (pad ? 1u : 0u)], magBuf, magLen);
    *derLenOut = total;
    return true;
}

/* --------------------------------------------------------------------------------------------- */
bool SSFASN1EncIntU64(uint8_t *derOutOpt, uint32_t derSize, uint64_t val, uint32_t *derLenOut)
{
    uint8_t intBuf[9] = {0};
    uint32_t intLen;
    uint32_t i;

    SSF_REQUIRE(derLenOut != NULL);

    /* Is the value zero? */
    if (val == 0)
    {
        /* Yes, a single 0x00 octet */
        intBuf[0] = 0x00u;
        intLen = 1;
    }
    else
    {
        /* No, minimal big-endian: drop the leading zero bytes */
        intLen = 0;
        for (i = 0; i < 8u; i++)
        {
            uint8_t b = (uint8_t)(val >> (56u - (i * 8u)));

            /* Is this byte significant (nonzero, or after the first nonzero byte)? */
            if ((b != 0) || (intLen > 0))
            {
                /* Yes */
                intBuf[intLen++] = b;
            }
        }
        /* Is the top bit set? */
        if (intBuf[0] & 0x80u)
        {
            /* Yes, prepend a 0x00 sign octet to keep the value positive */
            memmove(&intBuf[1], intBuf, intLen);
            intBuf[0] = 0x00u;
            intLen++;
        }
    }

    return SSFASN1EncInt(derOutOpt, derSize, intBuf, intLen, derLenOut);
}

/* --------------------------------------------------------------------------------------------- */
bool SSFASN1EncBitString(uint8_t *derOutOpt, uint32_t derSize, const uint8_t *bits,
                         uint32_t bitsLen, uint8_t unusedBits, uint32_t *derLenOut)
{
    uint32_t contentLen;
    uint32_t headerLen;
    uint32_t total;

    SSF_REQUIRE((bits != NULL) || (bitsLen == 0u));
    SSF_REQUIRE(unusedBits <= 7u);
    SSF_REQUIRE(!((bitsLen == 0u) && (unusedBits != 0u)));
    SSF_REQUIRE((unusedBits == 0u) ||
                ((bits[bitsLen - 1u] & (uint8_t)((1u << unusedBits) - 1u)) == 0u));
    SSF_REQUIRE(derLenOut != NULL);

    *derLenOut = 0;
    /* Would contentLen = 1 + bitsLen overflow? */
    if (bitsLen == 0xFFFFFFFFu) return false;
    contentLen = 1u + bitsLen;
    headerLen = 1u + _SSFASN1LenFieldSize(contentLen);
    /* Would the total length overflow? */
    if (contentLen > (0xFFFFFFFFu - headerLen)) return false;
    total = headerLen + contentLen;

    /* Is this the sizing pass? */
    if (derOutOpt == NULL)
    {
        /* Yes, return the size only */
        *derLenOut = total;
        return true;
    }
    if (derSize < total) return false;

    derOutOpt[0] = SSF_ASN1_TAG_BIT_STRING;
    _SSFASN1WriteLenField(&derOutOpt[1], contentLen);
    derOutOpt[headerLen] = unusedBits;
    if (bitsLen > 0) memcpy(&derOutOpt[headerLen + 1u], bits, bitsLen);
    *derLenOut = total;
    return true;
}

/* --------------------------------------------------------------------------------------------- */
bool SSFASN1EncOctetString(uint8_t *derOutOpt, uint32_t derSize, const uint8_t *octets,
                           uint32_t octetsLen, uint32_t *derLenOut)
{
    SSF_REQUIRE((octets != NULL) || (octetsLen == 0u));
    return SSFASN1EncWrap(derOutOpt, derSize, SSF_ASN1_TAG_OCTET_STRING, octets, octetsLen,
                          derLenOut);
}

/* --------------------------------------------------------------------------------------------- */
bool SSFASN1EncNull(uint8_t *derOutOpt, uint32_t derSize, uint32_t *derLenOut)
{
    const uint32_t total = 2u;

    SSF_REQUIRE(derLenOut != NULL);

    *derLenOut = 0;
    /* Is this the sizing pass? */
    if (derOutOpt == NULL)
    {
        /* Yes, return the size only */
        *derLenOut = total;
        return true;
    }
    if (derSize < total) return false;

    derOutOpt[0] = SSF_ASN1_TAG_NULL;
    derOutOpt[1] = 0x00u;
    *derLenOut = total;
    return true;
}

/* --------------------------------------------------------------------------------------------- */
bool SSFASN1EncOIDRaw(uint8_t *derOutOpt, uint32_t derSize, const uint8_t *oidRaw,
                      uint32_t oidRawLen, uint32_t *derLenOut)
{
    SSF_REQUIRE(oidRaw != NULL);
    SSF_REQUIRE(_SSFASN1OIDSubIdsValid(oidRaw, oidRawLen));
    return SSFASN1EncWrap(derOutOpt, derSize, SSF_ASN1_TAG_OID, oidRaw, oidRawLen, derLenOut);
}

/* --------------------------------------------------------------------------------------------- */
bool SSFASN1EncString(uint8_t *derOutOpt, uint32_t derSize, uint16_t strTag, const uint8_t *str,
                      uint32_t strLen, uint32_t *derLenOut)
{
    SSF_REQUIRE((str != NULL) || (strLen == 0u));
    SSF_REQUIRE(_SSFASN1IsStringTag(strTag));
    SSF_REQUIRE(_SSFASN1StringBodyValid(strTag, str, strLen));
    return SSFASN1EncWrap(derOutOpt, derSize, strTag, str, strLen, derLenOut);
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true and the calendar struct of unixSec in *ts via ssfdtime, else false.              */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFASN1UnixSecToStruct(uint64_t unixSec, SSFDTimeStruct_t *tsOut)
{
    SSFPortTick_t unixSys;

    SSF_REQUIRE(tsOut != NULL);

    if (unixSec > SSFDTIME_UNIX_EPOCH_SEC_MAX) return false;
    unixSys = (SSFPortTick_t)unixSec * SSF_TICKS_PER_SEC;
    return SSFDTimeUnixToStruct(unixSys, tsOut, sizeof(*tsOut));
}

/* --------------------------------------------------------------------------------------------- */
/* Writes v (0..99) as two ASCII decimal digits at dst.                                          */
/* --------------------------------------------------------------------------------------------- */
static void _SSFASN1Put2Digits(uint8_t *dstOut, uint32_t v)
{
    SSF_REQUIRE(dstOut != NULL);
    SSF_REQUIRE(v < 100u);

    dstOut[0] = (uint8_t)('0' + (v / 10u));
    dstOut[1] = (uint8_t)('0' + (v % 10u));
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if unixSec is encoded as a fmtStr time string wrapped in tag, else false.        */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFASN1EncTimeFmt(uint8_t *derOutOpt, uint32_t derSize, uint64_t unixSec,
                               const char *fmtStr, uint32_t yearMax, uint16_t tag,
                               uint32_t *derLenOut)
{
    uint8_t timeStr[19];
    SSFDTimeStruct_t ts;
    uint32_t year;
    uint32_t n = 0;

    SSF_REQUIRE(fmtStr != NULL);
    SSF_REQUIRE(derLenOut != NULL);

    *derLenOut = 0;
    if (!_SSFASN1UnixSecToStruct(unixSec, &ts)) return false;

    year = (uint32_t)ts.year + SSFDTIME_EPOCH_YEAR_MIN;
    /* Is the year beyond what this form can represent? */
    if (year > yearMax) return false;

    /* No, render each field: Y/y 4/2-digit year, M, D, h, m, s, else a literal */
    for (; *fmtStr != '\0'; fmtStr++)
    {
        uint32_t v;

        switch (*fmtStr)
        {
            case 'Y':
                SSF_ASSERT((n + 4u) <= sizeof(timeStr));
                _SSFASN1Put2Digits(&timeStr[n], year / 100u);
                n += 2u;
                v = year % 100u;
                break;
            case 'y':
                v = year % 100u;
                break;
            case 'M':
                v = (uint32_t)ts.month + 1u;
                break;
            case 'D':
                v = (uint32_t)ts.day + 1u;
                break;
            case 'h':
                v = ts.hour;
                break;
            case 'm':
                v = ts.min;
                break;
            case 's':
                v = ts.sec;
                break;
            default:
                SSF_ASSERT(n < sizeof(timeStr));
                timeStr[n] = (uint8_t)*fmtStr;
                n++;
                continue;
        }
        SSF_ASSERT((n + 2u) <= sizeof(timeStr));
        _SSFASN1Put2Digits(&timeStr[n], v);
        n += 2u;
    }
    return SSFASN1EncWrap(derOutOpt, derSize, tag, timeStr, n, derLenOut);
}

/* --------------------------------------------------------------------------------------------- */
bool SSFASN1EncUTCTime(uint8_t *derOutOpt, uint32_t derSize, uint64_t unixSec,
                       uint32_t *derLenOut)
{
    SSF_REQUIRE(derLenOut != NULL);

    /* YYMMDDHHMMSSZ; YY 00..49 is 2000..2049 (RFC 5280), and ssfdtime cannot go before 1970 */
    return _SSFASN1EncTimeFmt(derOutOpt, derSize, unixSec, "yMDhmsZ", 2049u, SSF_ASN1_TAG_UTC_TIME,
                              derLenOut);
}

/* --------------------------------------------------------------------------------------------- */
bool SSFASN1EncGeneralizedTime(uint8_t *derOutOpt, uint32_t derSize, uint64_t unixSec,
                               uint32_t *derLenOut)
{
    SSF_REQUIRE(derLenOut != NULL);

    /* YYYYMMDDHHMMSSZ, 1970-2199 (the ssfdtime range) */
    return _SSFASN1EncTimeFmt(derOutOpt, derSize, unixSec, "YMDhmsZ", 9999u,
                              SSF_ASN1_TAG_GENERALIZED_TIME, derLenOut);
}

/* --------------------------------------------------------------------------------------------- */
bool SSFASN1EncDate(uint8_t *derOutOpt, uint32_t derSize, uint64_t unixSec, uint32_t *derLenOut)
{
    SSF_REQUIRE(derLenOut != NULL);

    /* YYYY-MM-DD, wrapped in multi-byte tag [UNIVERSAL 31] */
    return _SSFASN1EncTimeFmt(derOutOpt, derSize, unixSec, "Y-M-D", 9999u, SSF_ASN1_TAG_DATE,
                              derLenOut);
}

/* --------------------------------------------------------------------------------------------- */
bool SSFASN1EncDateTime(uint8_t *derOutOpt, uint32_t derSize, uint64_t unixSec,
                        uint32_t *derLenOut)
{
    SSF_REQUIRE(derLenOut != NULL);

    /* YYYY-MM-DDTHH:MM:SS, wrapped in multi-byte tag [UNIVERSAL 33] */
    return _SSFASN1EncTimeFmt(derOutOpt, derSize, unixSec, "Y-M-DTh:m:s", 9999u,
                              SSF_ASN1_TAG_DATE_TIME, derLenOut);
}

/* --------------------------------------------------------------------------------------------- */
bool SSFASN1EncWrap(uint8_t *derOutOpt, uint32_t derSize, uint16_t tag, const uint8_t *content,
                    uint32_t contentLen, uint32_t *derLenOut)
{
    uint32_t tagLen;
    uint32_t headerLen;
    uint32_t total;

    SSF_REQUIRE((content != NULL) || (contentLen == 0u));
    SSF_REQUIRE(derLenOut != NULL);
    SSF_REQUIRE(_SSFASN1IsEncodableTag(tag));

    *derLenOut = 0;
    tagLen = _SSFASN1TagFieldSize(tag);
    headerLen = tagLen + _SSFASN1LenFieldSize(contentLen);
    /* Would the total length overflow? */
    if (contentLen > (0xFFFFFFFFu - headerLen)) return false;
    total = headerLen + contentLen;

    /* Is this the sizing pass? */
    if (derOutOpt == NULL)
    {
        /* Yes, return the size only */
        *derLenOut = total;
        return true;
    }
    if (derSize < total) return false;

    /* Is there content to place? */
    if (contentLen > 0u)
    {
        /* Yes, move it before writing the header, since it may already lie in derOutOpt */
        memmove(&derOutOpt[headerLen], content, contentLen);
    }
    /* No */
    (void)_SSFASN1WriteTagField(derOutOpt, tag);
    _SSFASN1WriteLenField(&derOutOpt[tagLen], contentLen);
    *derLenOut = total;
    return true;
}
