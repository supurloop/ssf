/* libFuzzer harness: ssfasn1 DER decoder against its own encoder and its cursor contract.
 *
 * DER has exactly one encoding per value, so a decoder that accepts only DER must give back
 * values the encoder turns into the very bytes they came from. The harness walks the input as
 * a sequence of TLVs, recursing into constructed ones, and for every element:
 *
 *   - SSFASN1DecGetTLV's value lies inside the cursor and the next cursor starts right after
 *     it and ends where the cursor ends; SSFASN1DecPeekTag gives the same tag and
 *     SSFASN1DecSkip the same next cursor;
 *   - SSFASN1EncTagLen re-encodes the tag and length to exactly the header bytes (so only the
 *     minimal length form, and only tags the encoder can write, are accepted);
 *   - every typed decoder (Bool, Int, IntU64, UInt, BitString, OctetString, Null, OIDRaw, OID,
 *     String, Time, Date, DateTime) either refuses or returns the same next cursor, and its
 *     value re-encodes to exactly the element's bytes;
 *   - a constructed element opens with SSFASN1DecOpenConstructed to the same value span (a
 *     primitive tag is not passed: it traps by contract).
 *
 * Input: the bytes to walk, in a heap block of exactly their length, so ASan sees any read
 * past the end. Any disagreement aborts. Only contract-legal arguments are passed, so a failed
 * SSF_REQUIRE is a finding too.
 */
#include <stdint.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <stdbool.h>

#include "ssfport.h"
#include "ssfasn1.h"

#define CHECK(c) do { if (!(c)) { fprintf(stderr, "fuzz_asn1: %s:%d: %s\n", __FILE__, \
                                          __LINE__, #c); abort(); } } while (0)

#define FZ_MAX_DEPTH (24u)
#define FZ_OID_ARCS (32u)

static uint8_t *_enc;            /* Encoder output, as large as the input plus headroom */
static uint32_t _encSize;

/* The element [tlv, tlv + tlvLen) and the encoder's output must be the same bytes */
#define SAME_AS_ELEMENT(ok, len) do { CHECK(ok); CHECK((len) == tlvLen); \
                                      CHECK(memcmp(_enc, tlv, tlvLen) == 0); } while (0)

static bool _SameNext(const SSFASN1Cursor_t *a, const SSFASN1Cursor_t *b)
{
    return (a->buf == b->buf) && (a->bufLen == b->bufLen);
}

/* Every typed decoder on the element at cur, whose TLV is [tlv, tlv + tlvLen) */
static void _Typed(const SSFASN1Cursor_t *cur, uint16_t tag, const uint8_t *tlv, uint32_t tlvLen,
                   const SSFASN1Cursor_t *next)
{
    SSFASN1Cursor_t n;
    const uint8_t *p;
    uint32_t len;
    uint32_t encLen;
    uint64_t u64;
    uint32_t arcs[FZ_OID_ARCS];
    uint8_t arcsLen;
    uint8_t unused;
    uint16_t strTag;
    bool b;

    if (SSFASN1DecGetBool(cur, &b, &n))
    {
        CHECK(_SameNext(&n, next));
        SAME_AS_ELEMENT(SSFASN1EncBool(_enc, _encSize, b, &encLen), encLen);
    }
    if (SSFASN1DecGetInt(cur, &p, &len, &n))
    {
        CHECK(_SameNext(&n, next));
        SAME_AS_ELEMENT(SSFASN1EncInt(_enc, _encSize, p, len, &encLen), encLen);
    }
    if (SSFASN1DecGetIntU64(cur, &u64, &n))
    {
        CHECK(_SameNext(&n, next));
        SAME_AS_ELEMENT(SSFASN1EncIntU64(_enc, _encSize, u64, &encLen), encLen);
    }
    if (SSFASN1DecGetUInt(cur, &p, &len, &n))
    {
        CHECK(_SameNext(&n, next));
        SAME_AS_ELEMENT(SSFASN1EncUInt(_enc, _encSize, p, len, &encLen), encLen);
    }
    if (SSFASN1DecGetBitString(cur, &p, &len, &unused, &n))
    {
        CHECK(_SameNext(&n, next));
        SAME_AS_ELEMENT(SSFASN1EncBitString(_enc, _encSize, p, len, unused, &encLen), encLen);
    }
    if (SSFASN1DecGetOctetString(cur, &p, &len, &n))
    {
        CHECK(_SameNext(&n, next));
        SAME_AS_ELEMENT(SSFASN1EncOctetString(_enc, _encSize, p, len, &encLen), encLen);
    }
    if (SSFASN1DecGetNull(cur, &n))
    {
        CHECK(_SameNext(&n, next));
        SAME_AS_ELEMENT(SSFASN1EncNull(_enc, _encSize, &encLen), encLen);
    }
    if (SSFASN1DecGetOIDRaw(cur, &p, &len, &n))
    {
        CHECK(_SameNext(&n, next));
        SAME_AS_ELEMENT(SSFASN1EncOIDRaw(_enc, _encSize, p, len, &encLen), encLen);
        /* The arc decoder accepts only OIDs the raw one does, and at least two arcs */
    }
    if (SSFASN1DecGetOID(cur, arcs, FZ_OID_ARCS, &arcsLen, &n))
    {
        CHECK(_SameNext(&n, next));
        CHECK(SSFASN1DecGetOIDRaw(cur, &p, &len, &n));
        CHECK(arcsLen >= 2u);
    }
    if (SSFASN1DecGetString(cur, &p, &len, &strTag, &n))
    {
        CHECK(_SameNext(&n, next));
        CHECK(strTag == tag);
        SAME_AS_ELEMENT(SSFASN1EncString(_enc, _encSize, strTag, p, len, &encLen), encLen);
    }
    if (SSFASN1DecGetTime(cur, &u64, &n))
    {
        CHECK(_SameNext(&n, next));
        CHECK((tag == SSF_ASN1_TAG_UTC_TIME) || (tag == SSF_ASN1_TAG_GENERALIZED_TIME));
        /* A time before 1970 or past 2199 saturates, so only those between can be re-encoded */
        if ((u64 > 0) && (u64 < SSF_ASN1_TIME_FAR_FUTURE))
        {
            if (tag == SSF_ASN1_TAG_UTC_TIME)
            {
                SAME_AS_ELEMENT(SSFASN1EncUTCTime(_enc, _encSize, u64, &encLen), encLen);
            }
            else
            {
                SAME_AS_ELEMENT(SSFASN1EncGeneralizedTime(_enc, _encSize, u64, &encLen),
                                encLen);
            }
        }
        else CHECK((u64 == 0) || (u64 == SSF_ASN1_TIME_FAR_FUTURE));
    }
    if (SSFASN1DecGetDate(cur, &u64, &n))
    {
        CHECK(_SameNext(&n, next));
        SAME_AS_ELEMENT(SSFASN1EncDate(_enc, _encSize, u64, &encLen), encLen);
    }
    if (SSFASN1DecGetDateTime(cur, &u64, &n))
    {
        CHECK(_SameNext(&n, next));
        SAME_AS_ELEMENT(SSFASN1EncDateTime(_enc, _encSize, u64, &encLen), encLen);
    }
}

static void _Walk(const SSFASN1Cursor_t *start, uint32_t depth)
{
    SSFASN1Cursor_t cur = *start;
    SSFASN1Cursor_t next;
    SSFASN1Cursor_t skip;
    SSFASN1Cursor_t inner;
    const uint8_t *val;
    const uint8_t *end = cur.buf + cur.bufLen;
    uint32_t valLen;
    uint32_t encLen;
    uint16_t tag;
    uint16_t peek;

    while (!SSFASN1DecIsEmpty(&cur))
    {
        if (!SSFASN1DecGetTLV(&cur, &tag, &val, &valLen, &next))
        {
            CHECK(!SSFASN1DecSkip(&cur, &skip));
            return;
        }
        /* The value and the rest lie inside the cursor, in order */
        CHECK((val >= cur.buf) && (val <= end) && (valLen <= (uint32_t)(end - val)));
        CHECK(next.buf == (val + valLen));
        CHECK(next.bufLen == (uint32_t)(end - next.buf));
        CHECK(SSFASN1DecPeekTag(&cur, &peek) && (peek == tag));
        CHECK(SSFASN1DecSkip(&cur, &skip) && _SameNext(&skip, &next));

        /* The header is the encoder's: minimal length, a tag form it writes */
        CHECK(SSFASN1EncTagLen(_enc, _encSize, tag, valLen, &encLen));
        CHECK(encLen == (uint32_t)(val - cur.buf));
        CHECK(memcmp(_enc, cur.buf, encLen) == 0);

        _Typed(&cur, tag, cur.buf, (uint32_t)(next.buf - cur.buf), &next);

        if ((tag & SSF_ASN1_CONSTRUCTED) != 0u)
        {
            CHECK(SSFASN1DecOpenConstructed(&cur, tag, &inner, &skip));
            CHECK((inner.buf == val) && (inner.bufLen == valLen) && _SameNext(&skip, &next));
            if (depth < FZ_MAX_DEPTH) _Walk(&inner, depth + 1u);
        }
        cur = next;
    }
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    SSFASN1Cursor_t cur;
    uint8_t *in;

    if (size > 65536u) return 0;
    in = (uint8_t *)malloc((size != 0u) ? size : 1u);
    CHECK(in != NULL);
    if (size != 0u) memcpy(in, data, size);
    _encSize = (uint32_t)size + 32u;
    _enc = (uint8_t *)malloc(_encSize);
    CHECK(_enc != NULL);

    cur.buf = in;
    cur.bufLen = (uint32_t)size;
    _Walk(&cur, 0u);

    free(_enc);
    free(in);
    return 0;
}
