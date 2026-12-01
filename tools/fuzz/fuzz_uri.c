/* libFuzzer harness: self-consistency of the ssfuri RFC 3986 module on arbitrary bytes.
 *
 * Input: any bytes, used as a NUL-terminated string (up to the first NUL) for the parsers and
 * as raw bytes for the percent codec. Each buffer is a heap block of exactly its length, so
 * ASan sees any over-read. Checks, aborting on the first disagreement:
 *   - SSFURIParse: an accepted reference recomposes (RFC 3986 5.3) to exactly the input, its
 *     components lie inside it, and it is a URI (relative refs refused) exactly when it has a
 *     scheme; a refused one leaves the record cleared;
 *   - SSFURIParseHTTP: an accepted URI gives a non-empty lower-case host of unreserved
 *     characters, a port of 1..65535, a target starting with '/' without dot segments, and
 *     outputs that SSFHTTPHdrReqBegin() accepts; a refused one leaves every output cleared;
 *   - SSFURIResolve, with the input as the reference against a fixed base and as the base for
 *     a fixed reference: a result is an absolute URI whose path has no dot segments (the fixed
 *     base has none, and the fixed reference's path is not empty), and resolves to itself;
 *   - SSFURIRemoveDotSegments matches a reference written from RFC 3986 5.2.4 with separate
 *     buffers, never lengthens a path and is idempotent;
 *   - SSFURIPctEncode output uses upper-case hex only, decodes back to the input bytes and is
 *     a valid path; SSFURIPctDecode accepts exactly the inputs whose every '%' starts a
 *     triplet, copies every other byte as it is (so '+' stays '+'), and what it accepts
 *     re-encodes and decodes back to the same bytes.
 * Only contract-legal arguments are passed, so a failed SSF_REQUIRE is a finding too.
 *
 * Run:
 *   ./fuzz_uri -max_total_time=300 corpus_dir
 */
#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>

#include "ssfport.h"
#include "ssfassert.h"
#include "ssfuri.h"
#include "ssfhttphdr.h"

#define FUZZ_URI_BASE "http://a/b/c/d;p?q"
#define FUZZ_URI_REF "../g;x?y#s"

/* Aborts unless the reference recomposes to exactly uri[0..len) */
static void _FuzzURIRecompose(const char *uri, size_t len, const SSFURIRef_t *ref)
{
    char *out = (char *)malloc(len + 1u);
    size_t n = 0;
    bool isLiteral = (ref->hostType == SSF_URI_HOST_IPV6) ||
                     (ref->hostType == SSF_URI_HOST_IPVFUTURE);

    if (out == NULL) abort();
#define FUZZ_URI_PUT(p, l) { if ((n + (l)) > len) abort(); memcpy(&out[n], (p), (l)); n += (l); }
    if (ref->schemeLen > 0u)
    {
        FUZZ_URI_PUT(&uri[ref->schemeOff], ref->schemeLen);
        FUZZ_URI_PUT(":", 1u);
    }
    if (ref->hasAuthority)
    {
        FUZZ_URI_PUT("//", 2u);
        if (ref->hasUserinfo)
        {
            FUZZ_URI_PUT(&uri[ref->userinfoOff], ref->userinfoLen);
            FUZZ_URI_PUT("@", 1u);
        }
        if (isLiteral) FUZZ_URI_PUT("[", 1u);
        FUZZ_URI_PUT(&uri[ref->hostOff], ref->hostLen);
        if (isLiteral) FUZZ_URI_PUT("]", 1u);
        if (ref->hasPort)
        {
            FUZZ_URI_PUT(":", 1u);
            FUZZ_URI_PUT(&uri[ref->portOff], ref->portLen);
        }
    }
    else if ((ref->hostType != SSF_URI_HOST_NONE) || ref->hasUserinfo || ref->hasPort) abort();
    FUZZ_URI_PUT(&uri[ref->pathOff], ref->pathLen);
    if (ref->hasQuery)
    {
        FUZZ_URI_PUT("?", 1u);
        FUZZ_URI_PUT(&uri[ref->queryOff], ref->queryLen);
    }
    if (ref->hasFragment)
    {
        FUZZ_URI_PUT("#", 1u);
        FUZZ_URI_PUT(&uri[ref->fragmentOff], ref->fragmentLen);
    }
#undef FUZZ_URI_PUT
    if ((n != len) || (memcmp(out, uri, len) != 0)) abort();
    free(out);
}

/* Aborts unless a refused parse left the record cleared */
static void _FuzzURIIsCleared(const SSFURIRef_t *ref)
{
    SSFURIRef_t zero;

    memset(&zero, 0, sizeof(zero));
    zero.hostType = SSF_URI_HOST_NONE;
    if (memcmp(ref, &zero, sizeof(zero)) != 0) abort();
}

/* Checks SSFURIParse() on uri, a string of len characters in a block of len + 1 bytes */
static void _FuzzURIParse(const char *uri, size_t len)
{
    SSFURIRef_t ref;
    SSFURIRef_t abs;

    if (SSFURIParse(uri, len + 1u, true, &ref))
    {
        _FuzzURIRecompose(uri, len, &ref);
        if (SSFURIParse(uri, len + 1u, false, &abs) != (ref.schemeLen > 0u)) abort();
    }
    else
    {
        _FuzzURIIsCleared(&ref);
        if (SSFURIParse(uri, len + 1u, false, &abs)) abort();
    }
}

/* Checks SSFURIParseHTTP() on uri */
static void _FuzzURIParseHTTP(const char *uri, size_t len)
{
    size_t hostSize = len + 1u;
    size_t targetSize = len + 2u;
    char *host = (char *)malloc(hostSize);
    char *target = (char *)malloc(targetSize);
    uint8_t *req = (uint8_t *)malloc((2u * len) + 64u);
    size_t reqLen;
    size_t targetLen;
    size_t i;
    uint16_t port;
    bool isTLS;

    if ((host == NULL) || (target == NULL) || (req == NULL)) abort();
    if (SSFURIParseHTTP(uri, len + 1u, &isTLS, host, hostSize, &port, target, targetSize))
    {
        if ((host[0] == '\0') || (port == 0u) || (target[0] != '/')) abort();
        for (i = 0; host[i] != '\0'; i++)
        {
            char c = host[i];

            if (((c >= 'A') && (c <= 'Z')) ||
                ((((c >= 'a') && (c <= 'z')) || ((c >= '0') && (c <= '9')) ||
                  (strchr("-._~", c) != NULL)) == false))
            { abort(); }
        }
        /* The path part of the target holds no dot segments */
        targetLen = strcspn(target, "?");
        memcpy(req, target, targetLen);
        req[targetLen] = '\0';
        if (SSFURIRemoveDotSegments((char *)req, targetLen + 1u) != targetLen) abort();
        if (memcmp(req, target, targetLen) != 0) abort();
        if (SSFHTTPHdrReqBegin(req, (2u * len) + 64u, &reqLen, "GET", target, host, port) == false)
        { abort(); }
    }
    else if (isTLS || (port != 0u) || (host[0] != '\0') || (target[0] != '\0')) abort();
    free(host);
    free(target);
    free(req);
}

/* Checks one SSFURIResolve() call: a result is absolute and resolves to itself */
static void _FuzzURIResolveOne(const char *base, size_t baseSize, const char *ref, size_t refSize)
{
    size_t outSize = baseSize + refSize + 8u;
    char *out = (char *)malloc(outSize);
    char *again = (char *)malloc(outSize);
    size_t outLen;
    size_t againLen;
    SSFURIRef_t parsed;

    if ((out == NULL) || (again == NULL)) abort();
    if (SSFURIResolve(base, baseSize, ref, refSize, out, outSize, &outLen))
    {
        if (outLen != strlen(out)) abort();
        if (SSFURIParse(out, outLen + 1u, false, &parsed) == false) abort();
        memcpy(again, &out[parsed.pathOff], parsed.pathLen);
        again[parsed.pathLen] = '\0';
        if (SSFURIRemoveDotSegments(again, parsed.pathLen + 1u) != parsed.pathLen) abort();
        if (SSFURIResolve(base, baseSize, out, outLen + 1u, again, outSize, &againLen) == false)
        { abort(); }
        if ((againLen != outLen) || (memcmp(again, out, outLen) != 0)) abort();
    }
    else if ((out[0] != '\0') || (outLen != 0u)) abort();
    free(out);
    free(again);
}

/* Reference remove_dot_segments from RFC 3986 5.2.4 with separate buffers; returns out's length */
static size_t _FuzzURIRefDots(const char *inStr, size_t inLen, char *out)
{
    char *in = (char *)malloc(inLen + 1u);
    size_t outLen = 0;

    if (in == NULL) abort();
    memcpy(in, inStr, inLen + 1u);
    while (inLen > 0u)
    {
        if (strncmp(in, "../", 3) == 0) { memmove(in, &in[3], inLen - 2u); inLen -= 3u; }
        else if (strncmp(in, "./", 2) == 0) { memmove(in, &in[2], inLen - 1u); inLen -= 2u; }
        else if (strncmp(in, "/./", 3) == 0) { memmove(in, &in[2], inLen - 1u); inLen -= 2u; }
        else if (strcmp(in, "/.") == 0) { in[1] = '\0'; inLen = 1u; }
        else if ((strncmp(in, "/../", 4) == 0) || (strcmp(in, "/..") == 0))
        {
            if (inLen == 3u) { in[1] = '\0'; inLen = 1u; }
            else { memmove(in, &in[3], inLen - 2u); inLen -= 3u; }
            while ((outLen > 0u) && (out[outLen - 1u] != '/')) outLen--;
            if (outLen > 0u) outLen--;
        }
        else if ((strcmp(in, ".") == 0) || (strcmp(in, "..") == 0)) { in[0] = '\0'; inLen = 0; }
        else
        {
            size_t n = (in[0] == '/') ? 1u : 0u;

            while ((n < inLen) && (in[n] != '/')) n++;
            memcpy(&out[outLen], in, n);
            outLen += n;
            memmove(in, &in[n], inLen - n + 1u);
            inLen -= n;
        }
    }
    out[outLen] = '\0';
    free(in);
    return outLen;
}

/* Checks SSFURIRemoveDotSegments() on a copy of uri */
static void _FuzzURIDots(const char *uri, size_t len)
{
    char *path = (char *)malloc(len + 1u);
    char *once = (char *)malloc(len + 1u);
    char *ref = (char *)malloc(len + 1u);
    size_t n;

    if ((path == NULL) || (once == NULL) || (ref == NULL)) abort();
    memcpy(path, uri, len + 1u);
    n = SSFURIRemoveDotSegments(path, len + 1u);
    if ((n > len) || (n != strlen(path))) abort();
    if ((_FuzzURIRefDots(uri, len, ref) != n) || (memcmp(ref, path, n + 1u) != 0)) abort();
    free(ref);
    memcpy(once, path, n + 1u);
    if ((SSFURIRemoveDotSegments(path, len + 1u) != n) || (memcmp(path, once, n + 1u) != 0))
    {
        abort();
    }
    free(path);
    free(once);
}

/* Checks the percent codec on the raw input bytes */
static void _FuzzURIPct(const uint8_t *data, size_t size)
{
    size_t encSize = (3u * size) + 3u;
    char *enc = (char *)malloc(encSize);
    uint8_t *dec = (uint8_t *)malloc(size + 1u);
    char *re = (char *)malloc(encSize);
    uint8_t *back = (uint8_t *)malloc(size + 1u);
    size_t encLen;
    size_t decLen;
    size_t reLen;
    size_t backLen;
    size_t i;
    size_t n;
    bool isValid;
    SSFURIRef_t ref;

    if ((enc == NULL) || (dec == NULL) || (re == NULL) || (back == NULL)) abort();

    /* Encode round trip, and the encoding is a valid path segment */
    memcpy(enc, "s:", 2u);
    if (SSFURIPctEncode(data, size, &enc[2], encSize - 2u, &encLen) == false) abort();
    if (SSFURIParse(enc, encLen + 3u, false, &ref) == false) abort();
    if ((ref.pathLen != encLen) || ref.hasQuery || ref.hasFragment) abort();
    for (i = 2; i < (encLen + 2u); i++)
    {
        if ((enc[i] >= 'a') && (enc[i] <= 'f') && (enc[i - 1u] == '%')) abort();
        if ((enc[i] >= 'a') && (enc[i] <= 'f') && (i >= 3u) && (enc[i - 2u] == '%')) abort();
    }
    if (SSFURIPctDecode(&enc[2], encLen, dec, size, &decLen) == false) abort();
    if ((decLen != size) || ((size > 0u) && (memcmp(dec, data, size) != 0))) abort();

    /* Decode accepts exactly when every '%' starts a triplet, and copies other bytes as is */
    isValid = true;
    n = 0;
    for (i = 0; i < size; i++)
    {
        if (data[i] == '%')
        {
            if (((i + 2u) >= size) || (isxdigit(data[i + 1u]) == 0) ||
                (isxdigit(data[i + 2u]) == 0))
            {
                isValid = false;
                break;
            }
            i += 2u;
        }
        n++;
    }
    if (SSFURIPctDecode((const char *)data, size, dec, size, &decLen) != isValid) abort();
    if (isValid)
    {
        size_t d = 0;

        if (decLen != n) abort();
        for (i = 0; i < size; i++)
        {
            if (data[i] == '%') i += 2u;
            else if (dec[d] != data[i]) abort();
            d++;
        }
    }

    /* Whatever decodes re-encodes and decodes to the same bytes */
    if (isValid)
    {
        if (decLen > size) abort();
        if (SSFURIPctEncode(dec, decLen, re, encSize, &reLen) == false) abort();
        if (SSFURIPctDecode(re, reLen, back, size, &backLen) == false) abort();
        if ((backLen != decLen) || ((decLen > 0u) && (memcmp(back, dec, decLen) != 0))) abort();
    }
    free(enc);
    free(dec);
    free(re);
    free(back);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    char *uri;
    size_t len;
    uint8_t one = 0;

    /* A non-NULL pointer for the empty input */
    if (data == NULL) data = &one;

    /* The string form: up to the first NUL, in a block of exactly length + 1 bytes */
    len = strnlen((const char *)data, size);
    uri = (char *)malloc(len + 1u);
    if (uri == NULL) abort();
    memcpy(uri, data, len);
    uri[len] = '\0';

    _FuzzURIParse(uri, len);
    _FuzzURIParseHTTP(uri, len);
    _FuzzURIResolveOne(FUZZ_URI_BASE, sizeof(FUZZ_URI_BASE), uri, len + 1u);
    _FuzzURIResolveOne(uri, len + 1u, FUZZ_URI_REF, sizeof(FUZZ_URI_REF));
    _FuzzURIDots(uri, len);
    free(uri);

    _FuzzURIPct(data, size);
    return 0;
}
