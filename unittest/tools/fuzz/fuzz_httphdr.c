/* libFuzzer harness: the ssfhttphdr response head parser, Content-Length and Transfer-Encoding
 * judgements, and the streaming chunked decoder, on arbitrary bytes.
 *
 * Input: byte 0 seeds the split pattern; the rest is a response. Each buffer handed to the module
 * is a heap block of exactly its length, so ASan sees any over-read. Checks, aborting on the
 * first disagreement:
 *   - SSFHTTPHdrParseResponse: a COMPLETE head ends with CRLF CRLF, has a status of 100..599,
 *     and every field has a non-empty token name followed by ':' and a value of field-value
 *     bytes with no leading or trailing SP / HTAB, all inside the head; the head less its last
 *     byte is INCOMPLETE;
 *   - SSFHTTPHdrContentLength and SSFHTTPHdrTransferEncoding agree with oracles written here
 *     from RFC 9110 8.6 and RFC 9112 6.1 / 7, independently of ssfhttphdr.c;
 *   - SSFHTTPHdrChunkedDecode, fed the body (the bytes after a COMPLETE head, else the whole
 *     input) in pieces chosen by the seed, gives the same verdict, data and consumed count as a
 *     one-shot decode and as a whole-buffer reference decoder written from RFC 9112 7.1; every
 *     data span lies at the tail of the bytes a call consumed;
 *   - SSFHTTPHdrChunkBegin / End / Last encode the raw input, cut into chunks by the seed, the
 *     same into a buffer of exactly the encoded length as into a large one, and the encoding
 *     decodes (one-shot, in seeded pieces, and by the reference) to DONE with every byte
 *     consumed and the input as its data.
 * Only contract-legal arguments are passed, so a failed SSF_REQUIRE is a finding too.
 *
 * Run:
 *   ./fuzz_httphdr -max_total_time=300 corpus_dir
 */
#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>
#include <stdlib.h>
#include <string.h>

#include "ssfport.h"
#include "ssfassert.h"
#include "ssfhttphdr.h"

#define FUZZ_HH_TCHAR "!#$%&'*+-.^_`|~0123456789" \
                      "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
#define FUZZ_HH_HEX "0123456789ABCDEFabcdef"

/* Returns true if c is in setStr; NUL never is */
static bool _FuzzHHIn(int c, const char *setStr)
{
    return (c > 0) && (strchr(setStr, c) != NULL);
}

/* Returns true if c may appear in a field value (RFC 9110 5.5) */
static bool _FuzzHHIsValue(int c)
{
    return (c == '\t') || ((c >= 0x20) && (c <= 0xFF) && (c != 0x7F));
}

/* Returns true if a[0..aLen) equals the lower-case lowerStr, ignoring ASCII case */
static bool _FuzzHHEqCI(const uint8_t *a, size_t aLen, const char *lowerStr)
{
    size_t i;

    if (aLen != strlen(lowerStr)) return false;
    for (i = 0; i < aLen; i++)
    {
        int c = a[i];

        if ((c >= 'A') && (c <= 'Z')) c += 'a' - 'A';
        if (c != lowerStr[i]) return false;
    }
    return true;
}

/* Returns a heap copy of p[0..n) in a block of exactly n bytes (1 if n is 0) */
static uint8_t *_FuzzHHDup(const uint8_t *p, size_t n)
{
    uint8_t *q = (uint8_t *)malloc((n > 0u) ? n : 1u);

    if (q == NULL) abort();
    if (n > 0u) memcpy(q, p, n);
    return q;
}

/* Checks a COMPLETE head */
static void _FuzzHHCheckHead(const uint8_t *buf, size_t len, const SSFHTTPHdrResponse_t *resp)
{
    SSFHTTPHdrResponse_t again;
    uint8_t *shorter;
    uint16_t f;

    if ((resp->headLen < 16u) || (resp->headLen > len)) abort();
    if (memcmp(&buf[resp->headLen - 4u], "\r\n\r\n", 4u) != 0) abort();
    if ((resp->status < 100u) || (resp->status > 599u)) abort();
    if (resp->fieldCount > SSF_HTTP_CONFIG_MAX_FIELDS) abort();
    for (f = 0; f < resp->fieldCount; f++)
    {
        const SSFHTTPHdrFieldRef_t *r = &resp->fields[f];
        size_t i;

        if ((r->nameLen == 0u) || (((size_t)r->nameOff + r->nameLen) >= resp->headLen)) abort();
        if (((size_t)r->valueOff + r->valueLen) > resp->headLen) abort();
        for (i = 0; i < r->nameLen; i++)
        {
            if (_FuzzHHIn(buf[r->nameOff + i], FUZZ_HH_TCHAR) == false) abort();
        }
        if (buf[r->nameOff + r->nameLen] != ':') abort();
        for (i = 0; i < r->valueLen; i++)
        {
            if (_FuzzHHIsValue(buf[r->valueOff + i]) == false) abort();
        }
        if ((r->valueLen > 0u) &&
            ((buf[r->valueOff] == ' ') || (buf[r->valueOff] == '\t') ||
             (buf[r->valueOff + r->valueLen - 1u] == ' ') ||
             (buf[r->valueOff + r->valueLen - 1u] == '\t')))
        {
            abort();
        }
    }

    /* The head less its last byte is valid so far, but not complete */
    shorter = _FuzzHHDup(buf, resp->headLen - 1u);
    if (SSFHTTPHdrParseResponse(shorter, resp->headLen - 1u, &again) != SSF_HTTP_HDR_INCOMPLETE)
    {
        abort();
    }
    free(shorter);
}

/* Content-Length oracle (RFC 9110 8.6): NONE / VALID with *lenOut / INVALID */
static SSFHTTPHdrCL_t _FuzzHHContentLength(const uint8_t *buf, const SSFHTTPHdrResponse_t *resp,
                                           uint64_t *lenOut)
{
    bool isSeen = false;
    uint64_t first = 0;
    uint16_t f;

    *lenOut = 0;
    for (f = 0; f < resp->fieldCount; f++)
    {
        const uint8_t *v = &buf[resp->fields[f].valueOff];
        size_t vLen = resp->fields[f].valueLen;
        size_t i = 0;

        if (_FuzzHHEqCI(&buf[resp->fields[f].nameOff], resp->fields[f].nameLen,
                        "content-length") == false)
        { continue; }

        /* n commas make n + 1 elements; each must be 1*DIGIT with OWS around it */
        while (true)
        {
            size_t s;
            size_t e;
            uint64_t value = 0;
            size_t sig = 0;

            while ((i < vLen) && ((v[i] == ' ') || (v[i] == '\t'))) i++;
            s = i;
            while ((i < vLen) && (v[i] >= '0') && (v[i] <= '9')) i++;
            e = i;
            while ((i < vLen) && ((v[i] == ' ') || (v[i] == '\t'))) i++;
            if ((e == s) || ((i < vLen) && (v[i] != ','))) return SSF_HTTP_HDR_CL_INVALID;
            for (; s < e; s++)
            {
                uint64_t d = (uint64_t)(v[s] - '0');

                if ((sig > 0u) || (d != 0u)) sig++;
                if ((sig > 20u) || (value > ((UINT64_MAX - d) / 10u)))
                {
                    return SSF_HTTP_HDR_CL_INVALID;
                }
                value = (value * 10u) + d;
            }
            if (isSeen && (value != first)) return SSF_HTTP_HDR_CL_INVALID;
            first = value;
            isSeen = true;
            if (i >= vLen) break;
            i++;
        }
    }
    if (isSeen == false) return SSF_HTTP_HDR_CL_NONE;
    *lenOut = first;
    return SSF_HTTP_HDR_CL_VALID;
}

/* Transfer-Encoding oracle (RFC 9112 6.1, 7, 7.1; RFC 9110 5.6.1, 10.1.4) */
static SSFHTTPHdrTE_t _FuzzHHTransferEncoding(const uint8_t *buf,
                                              const SSFHTTPHdrResponse_t *resp)
{
    bool isField = false;
    bool isOther = false;
    bool isLastChunked = false;
    uint32_t chunked = 0;
    uint16_t f;

    for (f = 0; f < resp->fieldCount; f++)
    {
        const uint8_t *v = &buf[resp->fields[f].valueOff];
        size_t vLen = resp->fields[f].valueLen;
        size_t i = 0;

        if (_FuzzHHEqCI(&buf[resp->fields[f].nameOff], resp->fields[f].nameLen,
                        "transfer-encoding") == false)
        { continue; }
        isField = true;

        while (i <= vLen)
        {
            size_t s;
            size_t e;
            size_t t;
            bool isQuoted = false;

            /* One element: commas inside a quoted-string do not end it */
            while ((i < vLen) && ((v[i] == ' ') || (v[i] == '\t'))) i++;
            s = i;
            while ((i < vLen) && (isQuoted || (v[i] != ',')))
            {
                if (isQuoted && (v[i] == '\\') && ((i + 1u) < vLen)) i++;
                else if (v[i] == '"') isQuoted = !isQuoted;
                i++;
            }
            e = i;
            while ((e > s) && ((v[e - 1u] == ' ') || (v[e - 1u] == '\t'))) e--;
            i++;
            if (e == s) continue;

            /* token [ OWS ";" ... ] */
            t = s;
            while ((t < e) && _FuzzHHIn(v[t], FUZZ_HH_TCHAR)) t++;
            if (t == s) return SSF_HTTP_HDR_TE_INVALID;
            isLastChunked = _FuzzHHEqCI(&v[s], t - s, "chunked");
            {
                size_t p = t;

                while ((p < e) && ((v[p] == ' ') || (v[p] == '\t'))) p++;
                if ((p < e) && (v[p] != ';')) return SSF_HTTP_HDR_TE_INVALID;
                if (isLastChunked && (p < e)) return SSF_HTTP_HDR_TE_INVALID;
            }
            if (isLastChunked && (chunked > 0u)) return SSF_HTTP_HDR_TE_INVALID;
            if (isLastChunked) chunked++;
            else isOther = true;
        }
    }
    if (isField == false) return SSF_HTTP_HDR_TE_NONE;
    if ((isOther == false) && (chunked == 0u)) return SSF_HTTP_HDR_TE_INVALID;
    if (isLastChunked == false) return SSF_HTTP_HDR_TE_OTHER;
    return isOther ? SSF_HTTP_HDR_TE_CODED_CHUNKED : SSF_HTTP_HDR_TE_CHUNKED;
}

/* Reference decoder state: a whole-buffer recursive descent (RFC 9112 7.1, 7.1.1, 7.1.2) */
typedef struct
{
    const uint8_t *b;
    size_t len;
    size_t pos;
    size_t lineLen;
    size_t trailerLen;
    bool isLine;
    bool isTrailer;
    bool isMore;
    bool isBad;
} FuzzHHRef_t;

static int _FuzzHHPeek(FuzzHHRef_t *r)
{
    if (r->isBad || r->isMore) return -1;
    if (r->pos >= r->len) { r->isMore = true; return -1; }
    return r->b[r->pos];
}

static void _FuzzHHTake(FuzzHHRef_t *r)
{
    if (r->isLine && (r->b[r->pos] != '\r') &&
        (++r->lineLen > SSF_HTTP_CONFIG_MAX_CHUNK_LINE))
    { r->isBad = true; }
    if (r->isTrailer && (++r->trailerLen > SSF_HTTP_CONFIG_MAX_TRAILER_SIZE)) r->isBad = true;
    r->pos++;
}

static bool _FuzzHHExpect(FuzzHHRef_t *r, int c)
{
    int n = _FuzzHHPeek(r);

    if (n == c) { _FuzzHHTake(r); return !r->isBad; }
    if (n >= 0) r->isBad = true;
    return false;
}

static bool _FuzzHHBws(FuzzHHRef_t *r)
{
    int n;

    while (((n = _FuzzHHPeek(r)) == ' ') || (n == '\t')) _FuzzHHTake(r);
    return !r->isBad && !r->isMore;
}

static bool _FuzzHHToken(FuzzHHRef_t *r)
{
    size_t start = r->pos;
    int n;

    while (_FuzzHHIn(n = _FuzzHHPeek(r), FUZZ_HH_TCHAR)) _FuzzHHTake(r);
    if ((r->pos == start) && (n >= 0)) r->isBad = true;
    return !r->isBad && !r->isMore;
}

static bool _FuzzHHQuoted(FuzzHHRef_t *r)
{
    int n;

    if (!_FuzzHHExpect(r, '"')) return false;
    while ((n = _FuzzHHPeek(r)) != '"')
    {
        if (n < 0) return false;
        if (n == '\\')
        {
            _FuzzHHTake(r);
            if ((n = _FuzzHHPeek(r)) < 0) return false;
        }
        if (!_FuzzHHIsValue(n)) { r->isBad = true; return false; }
        _FuzzHHTake(r);
    }
    _FuzzHHTake(r);
    return !r->isBad;
}

/* Reference decode of b[0..len); returns the verdict, the data and the consumed count */
static SSFHTTPHdrChunk_t _FuzzHHRefDecode(const uint8_t *b, size_t len, uint8_t *data,
                                          size_t *dataLen, size_t *used)
{
    FuzzHHRef_t r;
    int n;

    memset(&r, 0, sizeof(r));
    r.b = b;
    r.len = len;
    *dataLen = 0;
    *used = 0;
    while (true)
    {
        uint64_t size = 0;
        size_t sig = 0;
        size_t take;

        r.isLine = true;
        r.lineLen = 0;
        if (!_FuzzHHIn(_FuzzHHPeek(&r), FUZZ_HH_HEX)) { if (!r.isMore) r.isBad = true; goto end; }
        while (_FuzzHHIn(n = _FuzzHHPeek(&r), FUZZ_HH_HEX))
        {
            uint64_t d = (uint64_t)(strchr(FUZZ_HH_HEX, n) - FUZZ_HH_HEX);

            if (d >= 16u) d -= 6u;
            if ((sig > 0u) || (d != 0u)) sig++;
            if (sig > 16u) { r.isBad = true; goto end; }
            size = (size << 4) | d;
            _FuzzHHTake(&r);
            if (r.isBad) goto end;
        }
        while ((n = _FuzzHHPeek(&r)) != '\r')
        {
            size_t save;

            if (n < 0) goto end;
            if (!_FuzzHHBws(&r) || !_FuzzHHExpect(&r, ';') || !_FuzzHHBws(&r) || !_FuzzHHToken(&r))
            { goto end; }
            save = r.pos;
            if (!_FuzzHHBws(&r)) goto end;
            if (_FuzzHHPeek(&r) == '=')
            {
                _FuzzHHTake(&r);
                if (!_FuzzHHBws(&r)) goto end;
                if (_FuzzHHPeek(&r) == '"') { if (!_FuzzHHQuoted(&r)) goto end; }
                else if (!_FuzzHHToken(&r)) goto end;
            }
            else
            {
                r.lineLen -= (r.pos - save);
                r.pos = save;
            }
        }
        /* The size line's limit counts the bytes before its CRLF */
        if (!_FuzzHHExpect(&r, '\r')) goto end;
        r.isLine = false;
        if (!_FuzzHHExpect(&r, '\n')) goto end;
        if (size == 0u) break;
        take = r.len - r.pos;
        if ((uint64_t)take > size) take = (size_t)size;
        memcpy(&data[*dataLen], &r.b[r.pos], take);
        *dataLen += take;
        r.pos += take;
        if ((uint64_t)take < size) { r.isMore = true; goto end; }
        if (!_FuzzHHExpect(&r, '\r') || !_FuzzHHExpect(&r, '\n')) goto end;
    }
    while ((n = _FuzzHHPeek(&r)) != '\r')
    {
        if (n < 0) goto end;
        r.isTrailer = true;
        if (!_FuzzHHToken(&r) || !_FuzzHHExpect(&r, ':')) goto end;
        while (_FuzzHHIsValue(_FuzzHHPeek(&r))) { _FuzzHHTake(&r); if (r.isBad) goto end; }
        if (!_FuzzHHExpect(&r, '\r') || !_FuzzHHExpect(&r, '\n')) goto end;
        r.isTrailer = false;
    }
    if (!_FuzzHHExpect(&r, '\r') || !_FuzzHHExpect(&r, '\n')) goto end;
    *used = r.pos;
    return SSF_HTTP_HDR_CHUNK_DONE;
end:
    if (r.isBad) return SSF_HTTP_HDR_CHUNK_MALFORMED;
    *used = len;
    return SSF_HTTP_HDR_CHUNK_MORE;
}

/* Streams b[0..len) through the decoder in pieces from seed (0: one piece); returns the verdict */
static SSFHTTPHdrChunk_t _FuzzHHStream(const uint8_t *b, size_t len, uint32_t seed, uint8_t *data,
                                       size_t *dataLen, size_t *used)
{
    SSFHTTPHdrChunked_t dec;
    SSFHTTPHdrChunk_t r = SSF_HTTP_HDR_CHUNK_MORE;
    size_t pos = 0;

    SSFHTTPHdrChunkedInit(&dec);
    *dataLen = 0;
    while ((r == SSF_HTTP_HDR_CHUNK_MORE) && (pos < len))
    {
        size_t piece = len - pos;
        size_t done = 0;
        uint8_t *copy;

        /* A seeded piece size of 1..16, or the whole rest */
        if (seed != 0u)
        {
            seed = (seed * 1103515245u) + 12345u;
            if (((seed >> 16) % 8u) != 0u) piece = 1u + ((seed >> 20) % 16u);
            if (piece > (len - pos)) piece = len - pos;
        }
        copy = _FuzzHHDup(&b[pos], piece);
        while ((r == SSF_HTTP_HDR_CHUNK_MORE) && (done < piece))
        {
            const uint8_t *span;
            size_t spanLen;
            size_t u;

            r = SSFHTTPHdrChunkedDecode(&dec, &copy[done], piece - done, &u, &span, &spanLen);
            if (u > (piece - done)) abort();
            if (spanLen > 0u)
            {
                if ((r != SSF_HTTP_HDR_CHUNK_MORE) || (span != &copy[done + u - spanLen])) abort();
                memcpy(&data[*dataLen], span, spanLen);
                *dataLen += spanLen;
            }
            else if (span != NULL) abort();
            if ((r == SSF_HTTP_HDR_CHUNK_MALFORMED) && (u != 0u)) abort();
            if ((r == SSF_HTTP_HDR_CHUNK_MORE) && (u == 0u)) abort();
            done += u;
        }
        free(copy);
        pos += done;
    }
    *used = pos;
    return r;
}

/* Checks the chunked decoder on b[0..len) */
static void _FuzzHHChunked(const uint8_t *b, size_t len, uint32_t seed)
{
    uint8_t *d1 = (uint8_t *)malloc(len + 1u);
    uint8_t *d2 = (uint8_t *)malloc(len + 1u);
    uint8_t *d3 = (uint8_t *)malloc(len + 1u);
    size_t l1;
    size_t l2;
    size_t l3;
    size_t u1;
    size_t u2;
    size_t u3;
    SSFHTTPHdrChunk_t r1;
    SSFHTTPHdrChunk_t r2;
    SSFHTTPHdrChunk_t r3;

    if ((d1 == NULL) || (d2 == NULL) || (d3 == NULL)) abort();
    r1 = _FuzzHHRefDecode(b, len, d1, &l1, &u1);
    r2 = _FuzzHHStream(b, len, 0u, d2, &l2, &u2);
    r3 = _FuzzHHStream(b, len, seed | 1u, d3, &l3, &u3);
    if ((r1 != r2) || (r1 != r3)) abort();
    if ((l1 != l2) || (l1 != l3)) abort();
    if ((memcmp(d1, d2, l1) != 0) || (memcmp(d1, d3, l1) != 0)) abort();
    if ((r1 != SSF_HTTP_HDR_CHUNK_MALFORMED) && ((u1 != u2) || (u1 != u3))) abort();
    free(d1);
    free(d2);
    free(d3);
}

/* Encodes in[0..inLen) cut into seeded chunks into buf; returns the encoded length, 0 if no fit */
static size_t _FuzzHHEncode(const uint8_t *in, size_t inLen, uint32_t seed, uint8_t *buf,
                            size_t bufSize)
{
    size_t pos = 0;
    size_t len = 0;

    while (pos < inLen)
    {
        size_t cl;

        seed = (seed * 1103515245u) + 12345u;
        cl = 1u + ((seed >> 16) % 300u);
        if (cl > (inLen - pos)) cl = inLen - pos;
        if (!SSFHTTPHdrChunkBegin(buf, bufSize, &len, cl)) return 0;
        if ((bufSize - len) < cl) return 0;
        memcpy(&buf[len], &in[pos], cl);
        len += cl;
        if (!SSFHTTPHdrChunkEnd(buf, bufSize, &len)) return 0;
        pos += cl;
    }
    if (!SSFHTTPHdrChunkLast(buf, bufSize, &len)) return 0;
    return len;
}

/* Checks that the chunked encoding of in[0..inLen) decodes back to it */
static void _FuzzHHEncodeRoundTrip(const uint8_t *in, size_t inLen, uint32_t seed)
{
    size_t bigSize = (inLen * (SSF_HTTP_HDR_CHUNK_BEGIN_MAX_LEN + 3u)) + 8u;
    uint8_t *big = (uint8_t *)malloc(bigSize);
    uint8_t *exact;
    uint8_t *d1 = (uint8_t *)malloc(inLen + 1u);
    uint8_t *d2 = (uint8_t *)malloc(inLen + 1u);
    uint8_t *d3 = (uint8_t *)malloc(inLen + 1u);
    size_t encLen;
    size_t l1;
    size_t l2;
    size_t l3;
    size_t u1;
    size_t u2;
    size_t u3;

    if ((big == NULL) || (d1 == NULL) || (d2 == NULL) || (d3 == NULL)) abort();
    encLen = _FuzzHHEncode(in, inLen, seed, big, bigSize);
    if (encLen == 0u) abort();
    exact = (uint8_t *)malloc(encLen);
    if (exact == NULL) abort();
    if (_FuzzHHEncode(in, inLen, seed, exact, encLen) != encLen) abort();
    if (memcmp(exact, big, encLen) != 0) abort();

    if (_FuzzHHRefDecode(exact, encLen, d1, &l1, &u1) != SSF_HTTP_HDR_CHUNK_DONE) abort();
    if (_FuzzHHStream(exact, encLen, 0u, d2, &l2, &u2) != SSF_HTTP_HDR_CHUNK_DONE) abort();
    if (_FuzzHHStream(exact, encLen, seed | 1u, d3, &l3, &u3) != SSF_HTTP_HDR_CHUNK_DONE) abort();
    if ((u1 != encLen) || (u2 != encLen) || (u3 != encLen)) abort();
    if ((l1 != inLen) || (l2 != inLen) || (l3 != inLen)) abort();
    if ((inLen > 0u) &&
        ((memcmp(d1, in, inLen) != 0) || (memcmp(d2, in, inLen) != 0) ||
         (memcmp(d3, in, inLen) != 0)))
    {
        abort();
    }
    free(big);
    free(exact);
    free(d1);
    free(d2);
    free(d3);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    SSFHTTPHdrResponse_t resp;
    uint8_t *buf;
    size_t len;
    uint32_t seed;

    if (size < 1u) return 0;
    seed = data[0];
    len = size - 1u;
    buf = _FuzzHHDup(&data[1], len);

    if (SSFHTTPHdrParseResponse(buf, len, &resp) == SSF_HTTP_HDR_COMPLETE)
    {
        uint64_t got;
        uint64_t want;

        _FuzzHHCheckHead(buf, len, &resp);
        if (SSFHTTPHdrContentLength(buf, &resp, &got) != _FuzzHHContentLength(buf, &resp, &want))
        {
            abort();
        }
        if (got != want) abort();
        if (SSFHTTPHdrTransferEncoding(buf, &resp) != _FuzzHHTransferEncoding(buf, &resp)) abort();
        _FuzzHHChunked(&buf[resp.headLen], len - resp.headLen, seed);
    }
    else
    {
        _FuzzHHChunked(buf, len, seed);
    }
    _FuzzHHEncodeRoundTrip(buf, len, seed);
    free(buf);
    return 0;
}
