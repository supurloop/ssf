/* --------------------------------------------------------------------------------------------- */
/* fuzz_httpd.c                                                                                  */
/* libFuzzer harness for the ssfhttpd HTTP/1.1 server, driven by hostile clients.                */
/*                                                                                               */
/* One input is a 5-byte control header followed by the clients' bytes; each FF FE FD in them    */
/* (removed) starts the next connection's bytes, up to FUZZ_HD_CONNS connections, all pending at */
/* once (so they run side by side, and more than SSF_HTTPD_CONFIG_MAX_CONNS evict idle ones):    */
/*   byte 0  recv() piece pattern (each piece 1..room bytes)                                     */
/*   byte 1  0x0F send() piece pattern, 0x10 every other send() WANT_WRITE, 0x20 shutdown() is   */
/*           WANT_WRITE once, 0x40 a used-up stream ends in ERROR (else CLOSED), 0x80 recv() is  */
/*           WANT_READ every other call                                                          */
/*   byte 2  options: 0x01 keepAliveIdle 0, 0x02 maxRequestsPerConn 3, 0x04 a CORS policy,       */
/*           0x08 allowedHostsOpt, 0x10 authFn and staticAuthFn accept, 0x20 a fallback,         */
/*           0x40 serverNameOpt and a set clock (Date), 0x80 SSE streams end at once             */
/*   byte 3  app pattern: how much bodyInFn takes, RespondStream pieces and lengths, how many    */
/*           SSE events and how large, and (0x40) whether a refused SSE stream waits for         */
/*           readyFn, as the docs advise, or retries every round                                 */
/*   byte 4  0x7F hold: a used-up stream is WANT_READ for 32 * hold recv() calls before it ends, */
/*           as a client that stays open (an SSE page, an idle keep-alive) before it goes;       */
/*           0x80 then every send() fails CLOSED too (the client is gone mid-response)           */
/* The server has a route of every kind (whole, BUFFERED, STREAMED, RespondStream, SSE, auth,    */
/* path parameters, a handler that does not respond, any method) and static files (a gzip pair,  */
/* a gzip-only file, a guarded one). SSE streams get events from the loop until they end.        */
/* Timeouts are an hour, so none fires: every connection ends when its bytes are used up.        */
/*                                                                                               */
/* Checked (any failure aborts):                                                                 */
/*   - no SSF assertion (SSFPortAssert exits, which libFuzzer reports);                          */
/*   - every connection's bytes from the server are a sequence of whole responses: status line   */
/*     "HTTP/1.1 ddd", 100 only as exactly "HTTP/1.1 100 Continue" CRLF CRLF; never both         */
/*     Content-Length and Transfer-Encoding; Transfer-Encoding only "chunked", with valid chunk  */
/*     framing; no length or body on 1xx, 204, 304; a body of Content-Length bytes (or none,     */
/*     for HEAD); a close-delimited body only last; nothing after "Connection: close"; only      */
/*     the last response may be cut short, and only if the client's stream ended first;          */
/*   - every request id a handler takes gets exactly one doneFn call, with a result in range;    */
/*   - the server makes progress: every slot is free a bounded number of Task calls after the    */
/*     bytes are used up, and Stop then leaves nothing open.                                     */
/*                                                                                               */
/* Build with -DFUZZ_HTTPD_TRACE to print each connection's response statuses.                   */
/*                                                                                               */
/* Run:                                                                                          */
/*   ./fuzz_httpd -max_total_time=600 corpus_dir tools/fuzz/seed_httpd                           */
/* --------------------------------------------------------------------------------------------- */
#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>
#include <stdlib.h>
#include <string.h>
#include <stdio.h>

#include "ssfport.h"
#include "ssfassert.h"
#include "ssfhttpd.h"
#include "ssfhttphdr.h"

#define FUZZ_HD_HDR_LEN (5u)
#define FUZZ_HD_CONNS (8u)                       /* Connections per input, at most */
#define FUZZ_HD_TX_CAP (1u << 20)                /* Server bytes kept per connection */
#define FUZZ_HD_IDS (4096u)                      /* Request ids tracked per input */
#define FUZZ_HD_ROUNDS (400000u)                 /* Task calls, at most */

#define FUZZ_HD_CHECK(c) do { if (!(c)) { \
    fprintf(stderr, "fuzz_httpd check failed: %s (line %d)\n", #c, __LINE__); abort(); } \
    } while (0)

/* One mock connection                                                                           */
typedef struct
{
    SSFNetTransport_t transport;                 /* Must be first */
    bool isOpen;
    const uint8_t *data;                         /* The client's bytes */
    size_t dataLen;
    size_t pos;
    uint32_t recvCalls;
    uint32_t holdCalls;                          /* WANT_READ given after the bytes ran out */
    uint32_t sendCalls;
    uint32_t shutdownCalls;
    bool isShut;
    uint8_t *tx;                                 /* The server's bytes */
    size_t txLen;
} FuzzHDConn_t;

static struct
{
    uint8_t rxSeed;
    uint8_t ioFlags;
    uint8_t opts;
    uint8_t appSeed;
    uint8_t hold;
    uint32_t calls;
    uint32_t pending;                            /* Connections not yet accepted */
    uint32_t accepted;
    uint32_t streams;                            /* Connections in this input */
    FuzzHDConn_t conns[FUZZ_HD_CONNS];
    FuzzHDConn_t *children[SSF_HTTPD_CONFIG_MAX_CONNS + 1u];
    uint8_t buf[FUZZ_HD_CONNS][4096];
} _fz;

/* Request ids handlers took, and their doneFn calls                                             */
static struct
{
    SSFHTTPDReqId_t ids[FUZZ_HD_IDS];
    uint8_t dones[FUZZ_HD_IDS];
    uint32_t count;
    SSFHTTPDReqId_t sse[SSF_HTTPD_CONFIG_MAX_CONNS];   /* Open SSE streams */
    uint32_t sseSent[SSF_HTTPD_CONFIG_MAX_CONNS];
    bool sseWait[SSF_HTTPD_CONFIG_MAX_CONNS];    /* Refused: waiting for readyFn */
    uint32_t outCalls;
    bool isAborted;                              /* The app aborted a response mid-body */
    uint32_t seq;                                /* App responses made */
    bool seqHead[FUZZ_HD_IDS];                   /* Response n answers a HEAD */
    char seqStr[12];
    SSFHTTPHdrField_t seqField[2];               /* X-Seq: n, and one more */
    bool isLastZero;                             /* bodyInFn took nothing last time */
} _ap;

static SSFHTTPDOpts_t _opts;
static SSFNetListener_t _listener;
static FuzzHDConn_t _childPool[SSF_HTTPD_CONFIG_MAX_CONNS + 1u];
static uint8_t _txPool[SSF_HTTPD_CONFIG_MAX_CONNS + 1u][FUZZ_HD_TX_CAP];

/* --------------------------------------------------------------------------------------------- */
/* Mock listener and transports.                                                                 */
/* --------------------------------------------------------------------------------------------- */
static bool _FuzzHDListen(SSFNetListener_t *l, SSFNetAddr_t *localInOut, uint16_t backlog)
{
    (void)l; (void)backlog;
    if (localInOut->port == 0) localInOut->port = 8080u;
    return true;
}

static void _FuzzHDCheckTx(const FuzzHDConn_t *c);

static SSFNetIOResult_t _FuzzHDAccept(SSFNetListener_t *l, SSFNetTransport_t *child,
                                      SSFNetAddr_t *peerOutOpt)
{
    FuzzHDConn_t *pc = (FuzzHDConn_t *)child;
    FuzzHDConn_t *src;

    (void)l;
    FUZZ_HD_CHECK(pc->isOpen == false);
    if (_fz.pending == 0) return SSF_NET_IO_WANT_READ;
    _fz.pending--;
    src = &_fz.conns[_fz.accepted++];
    pc->isOpen = true;
    pc->data = src->data;
    pc->dataLen = src->dataLen;
    pc->pos = 0;
    pc->recvCalls = 0;
    pc->holdCalls = 0;
    pc->sendCalls = 0;
    pc->shutdownCalls = 0;
    pc->isShut = false;
    pc->txLen = 0;
    if (peerOutOpt != NULL)
    {
        memset(peerOutOpt, 0, sizeof(*peerOutOpt));
        peerOutOpt->ip[0] = 10u;
        peerOutOpt->port = (uint16_t)(40000u + _fz.accepted);
    }
    return SSF_NET_IO_SUCCESS;
}

static void _FuzzHDListenerClose(SSFNetListener_t *l) { (void)l; }

static SSFNetIOResult_t _FuzzHDRecv(SSFNetTransport_t *t, uint8_t *bufOut, size_t bufSize,
                                    size_t *gotOut)
{
    FuzzHDConn_t *c = (FuzzHDConn_t *)t;
    size_t n;

    FUZZ_HD_CHECK(c->isOpen && (bufOut != NULL) && (bufSize > 0) && (gotOut != NULL));
    *gotOut = 0;
    c->recvCalls++;
    n = c->dataLen - c->pos;
    if ((n == 0) && (c->holdCalls < (32u * (uint32_t)(_fz.hold & 0x7Fu))))
    {
        c->holdCalls++;
        return SSF_NET_IO_WANT_READ;
    }
    if (n == 0) return (_fz.ioFlags & 0x40u) ? SSF_NET_IO_ERROR : SSF_NET_IO_CLOSED;
    if ((_fz.ioFlags & 0x80u) && ((c->recvCalls & 1u) == 0)) return SSF_NET_IO_WANT_READ;
    /* A piece of 1..room bytes */
    _fz.calls++;
    switch ((_fz.rxSeed + _fz.calls) & 3u)
    {
    case 0: n = 1u; break;
    case 1: n = (n > 7u) ? (1u + (((size_t)_fz.rxSeed * _fz.calls) % 7u)) : n; break;
    case 2: if (n > 64u) n = 64u; break;
    default: break;
    }
    if (n > bufSize) n = bufSize;
    memcpy(bufOut, &c->data[c->pos], n);
    c->pos += n;
    *gotOut = n;
    return SSF_NET_IO_SUCCESS;
}

static SSFNetIOResult_t _FuzzHDSend(SSFNetTransport_t *t, const uint8_t *buf, size_t bufLen,
                                    size_t *sentOut)
{
    FuzzHDConn_t *c = (FuzzHDConn_t *)t;
    size_t n = bufLen;
    uint8_t pat = _fz.ioFlags & 0x0Fu;

    FUZZ_HD_CHECK(c->isOpen && (c->isShut == false) && (buf != NULL) && (bufLen > 0) &&
                  (sentOut != NULL));
    *sentOut = 0;
    c->sendCalls++;
    /* Is the client gone? */
    if ((_fz.hold & 0x80u) && (c->pos == c->dataLen) &&
        (c->holdCalls >= (32u * (uint32_t)(_fz.hold & 0x7Fu)))) return SSF_NET_IO_CLOSED;
    if ((_fz.ioFlags & 0x10u) && ((c->sendCalls & 1u) == 1u)) return SSF_NET_IO_WANT_WRITE;
    if (pat != 0)
    {
        size_t most = (pat < 8u) ? pat : (size_t)(1u << (pat - 4u));
        if (n > most) n = most;
    }
    FUZZ_HD_CHECK((c->txLen + n) <= FUZZ_HD_TX_CAP);
    memcpy(&c->tx[c->txLen], buf, n);
    c->txLen += n;
    *sentOut = n;
    return SSF_NET_IO_SUCCESS;
}

static SSFNetIOResult_t _FuzzHDShutdown(SSFNetTransport_t *t)
{
    FuzzHDConn_t *c = (FuzzHDConn_t *)t;

    FUZZ_HD_CHECK(c->isOpen);
    c->shutdownCalls++;
    if ((_fz.ioFlags & 0x20u) && (c->shutdownCalls == 1u)) return SSF_NET_IO_WANT_WRITE;
    c->isShut = true;
    return SSF_NET_IO_SUCCESS;
}

static void _FuzzHDClose(SSFNetTransport_t *t)
{
    FuzzHDConn_t *c = (FuzzHDConn_t *)t;

    FUZZ_HD_CHECK(c->isOpen);
#ifdef FUZZ_HTTPD_TRACE
    printf("conn (%zu of %zu bytes read, %zu sent):", c->pos, c->dataLen, c->txLen);
#endif
    _FuzzHDCheckTx(c);
#ifdef FUZZ_HTTPD_TRACE
    printf("\n");
#endif
    c->isOpen = false;
}

/* --------------------------------------------------------------------------------------------- */
/* The oracle: c's server bytes are whole responses, framed as RFC 9112 6 and 9110 6.4 say.      */
/* --------------------------------------------------------------------------------------------- */
static bool _FuzzHDHasField(const uint8_t *h, const SSFHTTPHdrResponse_t *r, SSFCStrIn_t name)
{
    return SSFHTTPHdrFieldCount(h, r, name) > 0;
}

/* Returns the length of the chunked body at b[0..len), or SIZE_MAX if cut short                 */
static size_t _FuzzHDChunked(const uint8_t *b, size_t len)
{
    size_t i = 0;

    for (;;)
    {
        uint64_t size = 0;
        size_t digits = 0;

        while ((i < len) && (digits < 16u) &&
               (((b[i] >= '0') && (b[i] <= '9')) || ((b[i] >= 'A') && (b[i] <= 'F')) ||
                ((b[i] >= 'a') && (b[i] <= 'f'))))
        {
            size = (size << 4) | (uint64_t)((b[i] <= '9') ? (b[i] - '0') :
                                            ((b[i] | 0x20u) - 'a' + 10));
            i++;
            digits++;
        }
        if (i == len) return SIZE_MAX;
        /* The server writes chunk-size CRLF, no extensions */
        FUZZ_HD_CHECK(digits > 0);
        if ((i + 2u) > len) return SIZE_MAX;
        FUZZ_HD_CHECK((b[i] == '\r') && (b[i + 1u] == '\n'));
        i += 2u;
        if (size == 0)
        {
            /* Last chunk; the server sends no trailers */
            if ((i + 2u) > len) return SIZE_MAX;
            FUZZ_HD_CHECK((b[i] == '\r') && (b[i + 1u] == '\n'));
            return i + 2u;
        }
        if ((size + 2u) > (uint64_t)(len - i)) return SIZE_MAX;
        i += (size_t)size;
        FUZZ_HD_CHECK((b[i] == '\r') && (b[i + 1u] == '\n'));
        i += 2u;
    }
}

static bool _FuzzHDIsRespAt(const uint8_t *b, size_t len)
{
    return (len == 0) || ((len >= 9u) && (memcmp(b, "HTTP/1.1 ", 9u) == 0)) ||
           ((len < 9u) && (memcmp(b, "HTTP/1.1 ", len) == 0));
}

/* True if no body follows a head: the bytes end, or the next response starts (no body the       */
/* app or the files give starts "HTTP/1.1 ")                                                     */
static bool _FuzzHDIsHeadOnly(const uint8_t *b, size_t len)
{
    return (len == 0) || ((len >= 9u) && (memcmp(b, "HTTP/1.1 ", 9u) == 0));
}

/* True if r has X-Seq: n from the app, with *isHeadOut true if n answers a HEAD */
static bool _FuzzHDSeq(const uint8_t *h, const SSFHTTPHdrResponse_t *r, bool *isHeadOut)
{
    uint16_t idx = 0;
    const uint8_t *v;
    size_t vLen;
    uint32_t n = 0;
    size_t i;

    if (SSFHTTPHdrFindField(h, r, "x-seq", &idx, &v, &vLen) == false) return false;
    FUZZ_HD_CHECK((vLen > 0) && (vLen < 10u));
    for (i = 0; i < vLen; i++)
    {
        FUZZ_HD_CHECK((v[i] >= '0') && (v[i] <= '9'));
        n = (n * 10u) + (uint32_t)(v[i] - '0');
    }
    FUZZ_HD_CHECK((n > 0) && (n <= _ap.seq));
    if (n >= FUZZ_HD_IDS) return false;
    *isHeadOut = _ap.seqHead[n];
    return true;
}

static void _FuzzHDCheckTx(const FuzzHDConn_t *c)
{
    static const char cont[] = "HTTP/1.1 100 Continue\r\n\r\n";
    size_t off = 0;
    /* Could the server stop mid-response: the client's stream ended, or the app aborted? */
    bool isCut = (c->pos == c->dataLen) || _ap.isAborted;

    while (off < c->txLen)
    {
        const uint8_t *b = &c->tx[off];
        size_t left = c->txLen - off;
        SSFHTTPHdrResponse_t r;
        SSFHTTPHdrParse_t res;
        uint64_t cl = 0;
        size_t bodyLen;
        bool isCL;
        bool isTE;
        bool isSeq;
        bool isHead = false;

        FUZZ_HD_CHECK(_FuzzHDIsRespAt(b, left));
        res = SSFHTTPHdrParseResponse(b, left, &r);
        if (res == SSF_HTTP_HDR_INCOMPLETE) { FUZZ_HD_CHECK(isCut); return; }
        FUZZ_HD_CHECK(res == SSF_HTTP_HDR_COMPLETE);
        FUZZ_HD_CHECK((r.versionMajor == 1u) && (r.versionMinor == 1u));
        FUZZ_HD_CHECK((r.status >= 100u) && (r.status <= 599u));
#ifdef FUZZ_HTTPD_TRACE
        printf(" %u", r.status);
#endif
        if (r.status < 200u)
        {
            FUZZ_HD_CHECK((r.headLen == (sizeof(cont) - 1u)) && (memcmp(b, cont, r.headLen) == 0));
            off += r.headLen;
            continue;
        }
        isSeq = _FuzzHDSeq(b, &r, &isHead);
        isCL = _FuzzHDHasField(b, &r, "content-length");
        isTE = _FuzzHDHasField(b, &r, "transfer-encoding");
        FUZZ_HD_CHECK(!(isCL && isTE));
        if ((r.status == 204u) || (r.status == 304u))
        {
            FUZZ_HD_CHECK((isTE == false) && ((r.status == 304u) || (isCL == false)));
            bodyLen = 0;
        }
        else if (isTE)
        {
            FUZZ_HD_CHECK(SSFHTTPHdrFieldIsOnly(b, &r, "transfer-encoding", "chunked", true));
            /* No body for HEAD: known from X-Seq, else if the next response starts at once */
            if (isSeq && isHead) FUZZ_HD_CHECK(_FuzzHDIsRespAt(&b[r.headLen], left - r.headLen));
            bodyLen = (isSeq ? isHead : _FuzzHDIsHeadOnly(&b[r.headLen], left - r.headLen)) ? 0 :
                      _FuzzHDChunked(&b[r.headLen], left - r.headLen);
            if (bodyLen == SIZE_MAX) { FUZZ_HD_CHECK(isCut); return; }
        }
        else if (isCL)
        {
            FUZZ_HD_CHECK(SSFHTTPHdrContentLength(b, &r, &cl) == SSF_HTTP_HDR_CL_VALID);
            if (isSeq && isHead)
            {
                /* HEAD: no body follows */
                FUZZ_HD_CHECK(_FuzzHDIsRespAt(&b[r.headLen], left - r.headLen));
                bodyLen = 0;
            }
            else if ((isSeq == false) && (cl > 0) &&
                     _FuzzHDIsHeadOnly(&b[r.headLen], left - r.headLen))
            { bodyLen = 0; }                     /* HEAD, it seems: no body follows */
            else if (cl > (uint64_t)(left - r.headLen)) { FUZZ_HD_CHECK(isCut); return; }
            else bodyLen = (size_t)cl;
        }
        else
        {
            /* Close-delimited: the rest, and it closes */
            FUZZ_HD_CHECK(SSFHTTPHdrFieldHasToken(b, &r, "connection", "close"));
            return;
        }
        off += r.headLen + bodyLen;
        /* Nothing follows a response that says it closes */
        if (SSFHTTPHdrFieldHasToken(b, &r, "connection", "close")) FUZZ_HD_CHECK(off == c->txLen);
    }
}

/* --------------------------------------------------------------------------------------------- */
/* The app.                                                                                      */
/* --------------------------------------------------------------------------------------------- */
static void _FuzzHDTake(SSFHTTPDReq_t *req)
{
    SSFHTTPDReqId_t id = SSFHTTPDGetReqId(req);
    uint32_t i;

    /* The response gets X-Seq: n, so the oracle knows whether it answers a HEAD */
    _ap.seq++;
    if (_ap.seq < FUZZ_HD_IDS)
    { _ap.seqHead[_ap.seq] = (strcmp(SSFHTTPDGetMethod(req), "HEAD") == 0); }
    (void)snprintf(_ap.seqStr, sizeof(_ap.seqStr), "%u", (unsigned)_ap.seq);
    _ap.seqField[0].name = "X-Seq";
    _ap.seqField[0].value = _ap.seqStr;

    FUZZ_HD_CHECK((id != SSF_HTTPD_REQ_ID_NONE) && SSFHTTPDIsReqLive(id));
    for (i = 0; i < _ap.count; i++) FUZZ_HD_CHECK((_ap.ids[i] != id) || (_ap.dones[i] > 0));
    if (_ap.count < FUZZ_HD_IDS) _ap.ids[_ap.count++] = id;
}

static void _FuzzHDDone(void *ctx, SSFHTTPDReqId_t id, SSFHTTPDDone_t result)
{
    uint32_t i;

    (void)ctx;
    FUZZ_HD_CHECK((result > SSF_HTTPD_DONE_MIN) && (result < SSF_HTTPD_DONE_MAX));
    FUZZ_HD_CHECK(SSFHTTPDIsReqLive(id) == false);
    /* The latest take of id (an id may recur after its slot's generation wraps) */
    for (i = _ap.count; i > 0; i--)
    {
        if (_ap.ids[i - 1u] == id) { FUZZ_HD_CHECK(_ap.dones[i - 1u] == 0); _ap.dones[i - 1u]++;
                                     break; }
    }
    FUZZ_HD_CHECK((i > 0) || (_ap.count == FUZZ_HD_IDS));
}

static void _FuzzHDText(void *ctx, SSFHTTPDReq_t *req)
{
    static const uint8_t body[] = "hello\n";

    (void)ctx;
    _FuzzHDTake(req);
    (void)SSFHTTPDRespond(req, 200u, "text/plain", _ap.seqField, 1u, body, sizeof(body) - 1u);
}

static void _FuzzHDBuffered(void *ctx, SSFHTTPDReq_t *req)
{
    static const uint8_t xs[64] = { 'x' };
    const uint8_t *body;
    size_t bodyLen;

    (void)ctx;
    _FuzzHDTake(req);
    SSFHTTPDGetBody(req, &body, &bodyLen);
    FUZZ_HD_CHECK(body[bodyLen] == 0);
    _ap.seqField[1].name = "X-Got";
    _ap.seqField[1].value = "1";
    (void)SSFHTTPDRespond(req, (bodyLen & 1u) ? 201u : 200u, "text/plain", _ap.seqField, 2u, xs,
                          bodyLen % sizeof(xs));
}

static bool _FuzzHDBodyIn(void *ctx, SSFHTTPDReq_t *req, const uint8_t *data, size_t dataLen,
                          size_t *takenOut, bool isEnd)
{
    (void)ctx;
    FUZZ_HD_CHECK(takenOut != NULL);
    if (isEnd)
    {
        FUZZ_HD_CHECK(dataLen == 0);
        *takenOut = 0;
        (void)SSFHTTPDRespond(req, 204u, NULL, NULL, 0, NULL, 0);
        return true;
    }
    FUZZ_HD_CHECK((data != NULL) && (dataLen > 0));
    _fz.calls++;
    switch ((_fz.appSeed + _fz.calls) & 7u)
    {
    case 0: *takenOut = 0; break;                       /* Back-pressure */
    case 1: *takenOut = 1u; break;
    case 2: *takenOut = dataLen / 2u; break;
    case 3:                                             /* Refuse with a response */
        (void)SSFHTTPDRespond(req, 413u, NULL, NULL, 0, NULL, 0);
        *takenOut = 0;
        return true;
    case 4: *takenOut = 0; return false;                /* Refuse: 500 */
    default: *takenOut = dataLen; break;
    }
    /* Never take nothing twice running, so the upload progresses */
    if ((*takenOut == 0) && _ap.isLastZero) *takenOut = dataLen;
    _ap.isLastZero = (*takenOut == 0);
    return true;
}

static void _FuzzHDStreamed(void *ctx, SSFHTTPDReq_t *req)
{
    (void)ctx;
    _FuzzHDTake(req);
}

static bool _FuzzHDOut(void *ctx, SSFHTTPDReqId_t id, uint8_t *bufOut, size_t bufSize,
                       size_t *lenOut, bool *isEndOut)
{
    uint64_t *left = (uint64_t *)ctx;
    size_t n;

    FUZZ_HD_CHECK(SSFHTTPDIsReqLive(id) && (bufOut != NULL) && (bufSize > 0));
    _ap.outCalls++;
    n = (_ap.outCalls + _fz.appSeed) % 5u;
    if (n > bufSize) n = bufSize;
    if ((uint64_t)n > *left) n = (size_t)*left;
    memset(bufOut, 'o', n);
    *left -= n;
    *lenOut = n;
    *isEndOut = (*left == 0);
    if (((_fz.appSeed & 0xC0u) == 0xC0u) && ((_ap.outCalls % 50u) == 0))
    {
        _ap.isAborted = true;                    /* The response ends mid-body */
        return false;
    }
    return true;
}

static uint64_t _outLeft[SSF_HTTPD_CONFIG_MAX_CONNS];

static void _FuzzHDStream(void *ctx, SSFHTTPDReq_t *req)
{
    static uint32_t n;
    uint64_t *left = &_outLeft[n++ % SSF_HTTPD_CONFIG_MAX_CONNS];
    bool isKnown = (_fz.appSeed & 0x10u) != 0;

    (void)ctx;
    _FuzzHDTake(req);
    *left = 1u + (((uint64_t)_fz.appSeed * 37u) % 3000u);
    if (SSFHTTPDRespondStream(req, 200u, "application/octet-stream", _ap.seqField, 1u,
                              isKnown ? *left : SSF_HTTPD_LEN_UNKNOWN, _FuzzHDOut, left) == false)
    { (void)SSFHTTPDRespond(req, 503u, NULL, _ap.seqField, 1u, NULL, 0); }
}

#if SSF_HTTPD_CONFIG_ENABLE_SSE == 1
static void _FuzzHDSseNext(uint32_t i);

static void _FuzzHDReady(void *ctx, SSFHTTPDReqId_t id)
{
    uint32_t i;

    (void)ctx;
    FUZZ_HD_CHECK(SSFHTTPDIsReqLive(id));
    for (i = 0; i < SSF_HTTPD_CONFIG_MAX_CONNS; i++)
    {
        if ((_ap.sse[i] == id) && _ap.sseWait[i])
        {
            /* Room again: send from here */
            _ap.sseWait[i] = false;
            _FuzzHDSseNext(i);
        }
    }
}

static void _FuzzHDSse(void *ctx, SSFHTTPDReq_t *req)
{
    uint32_t i;
    SSFHTTPDReqId_t id;

    (void)ctx;
    _FuzzHDTake(req);
    if (SSFHTTPDSSEBegin(req, _ap.seqField, 1u, _FuzzHDReady, NULL) == false)
    {
        (void)SSFHTTPDRespond(req, 500u, NULL, _ap.seqField, 1u, NULL, 0);
        return;
    }
    id = SSFHTTPDGetReqId(req);
    if (_fz.opts & 0x80u) { (void)SSFHTTPDSSEEnd(id); return; }
    for (i = 0; i < SSF_HTTPD_CONFIG_MAX_CONNS; i++)
    {
        if (SSFHTTPDIsReqLive(_ap.sse[i]) == false)
        {
            _ap.sse[i] = id;
            _ap.sseSent[i] = 0;
            _ap.sseWait[i] = false;
            break;
        }
    }
    (void)SSFHTTPDSSESend(id, "e", "1", (const uint8_t *)"a\r\nb\rc\nd", 8u);
}

/* Sends stream i its next event, or ends it: 3..63 events of 4 or 300 bytes                     */
static void _FuzzHDSseNext(uint32_t i)
{
    static uint8_t big[300];
    uint32_t most = 3u + ((uint32_t)(_fz.appSeed & 0x0Fu) * 4u);
    size_t len = (_fz.appSeed & 0x20u) ? sizeof(big) : 4u;

    memset(big, 'z', sizeof(big));
    big[100] = '\n';
    if (_ap.sseSent[i] >= most) (void)SSFHTTPDSSEEnd(_ap.sse[i]);
    else if (SSFHTTPDSSESend(_ap.sse[i], NULL, NULL, big, len)) _ap.sseSent[i]++;
    else if (_fz.appSeed & 0x40u) _ap.sseWait[i] = true;
}

/* Sends to and ends the open SSE streams, from the loop                                         */
static void _FuzzHDSsePump(void)
{
    uint32_t i;

    for (i = 0; i < SSF_HTTPD_CONFIG_MAX_CONNS; i++)
    {
        if (SSFHTTPDIsReqLive(_ap.sse[i]) && (_ap.sseWait[i] == false)) _FuzzHDSseNext(i);
    }
}
#endif

static void _FuzzHDParams(void *ctx, SSFHTTPDReq_t *req)
{
    char v[64];
    char p[64];
    const char *s;
    size_t len;
    const uint8_t *fv;
    size_t fLen;
    uint16_t idx = 0;
    SSFNetAddr_t peer;

    (void)ctx;
    _FuzzHDTake(req);
    (void)SSFHTTPDPathParam(req, "id", v, sizeof(v), &len);
    (void)SSFHTTPDQueryParam(req, "q", v, sizeof(v), NULL);
    (void)SSFHTTPDGetQuery(req, &s, &len);
    SSFHTTPDGetPath(req, &s, &len);
    FUZZ_HD_CHECK((len > 0) && (s[0] == '/'));
    while (SSFHTTPDFindField(req, "x-a", &idx, &fv, &fLen)) { }
    (void)SSFHTTPDBasicCredentials(req, v, sizeof(v), p, sizeof(p));
    (void)SSFHTTPDBearerToken(req, v, sizeof(v));
    SSFHTTPDGetPeer(req, &peer);
    FUZZ_HD_CHECK(SSFHTTPDGetListener(req) == 0);
    FUZZ_HD_CHECK(strcmp(SSFHTTPDGetMethod(req), "GET") == 0 ||
                  strcmp(SSFHTTPDGetMethod(req), "HEAD") == 0);
    (void)SSFHTTPDRespond(req, 204u, NULL, _ap.seqField, 1u, NULL, 0);
}

static void _FuzzHDNoResponse(void *ctx, SSFHTTPDReq_t *req)
{
    (void)ctx;
    _FuzzHDTake(req);
}

static bool _FuzzHDAuth(void *ctx, SSFHTTPDReq_t *req)
{
    char user[16];
    char pass[16];

    (void)ctx;
    (void)SSFHTTPDBasicCredentials(req, user, sizeof(user), pass, sizeof(pass));
    return (_fz.opts & 0x10u) != 0;
}

static void _FuzzHDFallback(void *ctx, SSFHTTPDReq_t *req)
{
    (void)ctx;
    _FuzzHDTake(req);
    (void)SSFHTTPDRespond(req, 299u, NULL, _ap.seqField, 1u, NULL, 0);
}

static const SSFHTTPDRoute_t _routes[] =
{
    { "GET", "/", _FuzzHDText, SSF_HTTPD_BODY_NONE, 0, NULL, NULL, NULL },
    { "POST", "/b", _FuzzHDBuffered, SSF_HTTPD_BODY_BUFFERED, 200u, NULL, NULL, NULL },
    { "PUT", "/s", _FuzzHDStreamed, SSF_HTTPD_BODY_STREAMED, 5000u, NULL, _FuzzHDBodyIn, NULL },
    { "GET", "/o", _FuzzHDStream, SSF_HTTPD_BODY_NONE, 0, NULL, NULL, NULL },
#if SSF_HTTPD_CONFIG_ENABLE_SSE == 1
    { "GET", "/e", _FuzzHDSse, SSF_HTTPD_BODY_NONE, 0, NULL, NULL, NULL },
#endif
    { "GET", "/p/{id}", _FuzzHDParams, SSF_HTTPD_BODY_NONE, 0, NULL, NULL, NULL },
    { "DELETE", "/a", _FuzzHDText, SSF_HTTPD_BODY_BUFFERED, 0, _FuzzHDAuth, NULL, NULL },
    { NULL, "/n", _FuzzHDNoResponse, SSF_HTTPD_BODY_NONE, 0, NULL, NULL, NULL },
    { NULL, "/any", _FuzzHDText, SSF_HTTPD_BODY_BUFFERED, 0, NULL, NULL, NULL }
};

#if SSF_HTTPD_CONFIG_ENABLE_STATIC == 1
static const uint8_t _cssGz[] = "\x1f\x8b css";
static const uint8_t _css[] = "a{}";
static uint8_t _big[3000];
static const SSFHTTPDStatic_t _files[] =
{
    { "/s.css", "text/css", _cssGz, sizeof(_cssGz) - 1u, true, "\"cg\"", "max-age=60", false },
    { "/s.css", "text/css", _css, sizeof(_css) - 1u, false, "W/\"c\"", "max-age=60", false },
    { "/g", "text/plain", _cssGz, sizeof(_cssGz) - 1u, true, NULL, NULL, false },
    { "/big", "application/octet-stream", _big, sizeof(_big), false, "\"b\"", NULL, false },
    { "/k", "text/plain", _css, sizeof(_css) - 1u, false, NULL, "no-cache", true },
    { "/n", "text/plain", _css, sizeof(_css) - 1u, false, NULL, NULL, false }
};
#endif

#if SSF_HTTPD_CONFIG_ENABLE_CORS == 1
static const SSFCStrIn_t _origins[] = { "http://ok.example" };
static const SSFHTTPDCORS_t _cors = { _origins, 1u, true, "Content-Type", "X-Got", 600u };
#endif
static const SSFCStrIn_t _hosts[] = { "dev.local" };

static bool _FuzzHDNow(SSFPortTick_t *unixSysOutOpt)
{
    if (unixSysOutOpt != NULL) *unixSysOutOpt = SSF_TICKS_PER_SEC * 1765000000ull;
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* One input.                                                                                    */
/* --------------------------------------------------------------------------------------------- */
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    size_t i;
    size_t start;
    uint32_t rounds;

    if (size < FUZZ_HD_HDR_LEN) return 0;
    memset(&_fz, 0, sizeof(_fz));
    memset(&_ap, 0, sizeof(_ap));
    _fz.rxSeed = data[0];
    _fz.ioFlags = data[1];
    _fz.opts = data[2];
    _fz.appSeed = data[3];
    _fz.hold = data[4];
    data += FUZZ_HD_HDR_LEN;
    size -= FUZZ_HD_HDR_LEN;

    /* Split the clients' bytes at each FF FE FD; the last connection takes the rest */
    start = 0;
    i = 0;
    while (i <= size)
    {
        bool isMark = (_fz.streams < (FUZZ_HD_CONNS - 1u)) && ((i + 3u) <= size) &&
                      (data[i] == 0xFFu) && (data[i + 1u] == 0xFEu) && (data[i + 2u] == 0xFDu);

        if ((i == size) || isMark)
        {
            size_t n = i - start;

            if (n > sizeof(_fz.buf[0])) n = sizeof(_fz.buf[0]);
            memcpy(_fz.buf[_fz.streams], &data[start], n);
            _fz.conns[_fz.streams].data = _fz.buf[_fz.streams];
            _fz.conns[_fz.streams].dataLen = n;
            _fz.streams++;
            if (i == size) break;
            i += 3u;
            start = i;
            continue;
        }
        i++;
    }
    _fz.pending = _fz.streams;

    memset(&_opts, 0, sizeof(_opts));
    _listener.listen = _FuzzHDListen;
    _listener.accept = _FuzzHDAccept;
    _listener.close = _FuzzHDListenerClose;
    _opts.listeners[0] = &_listener;
    _opts.listenerCount = 1u;
    for (i = 0; i < (SSF_HTTPD_CONFIG_MAX_CONNS + 1u); i++)
    {
        memset(&_childPool[i], 0, sizeof(_childPool[i]));
        _childPool[i].transport.recv = _FuzzHDRecv;
        _childPool[i].transport.send = _FuzzHDSend;
        _childPool[i].transport.shutdown = _FuzzHDShutdown;
        _childPool[i].transport.close = _FuzzHDClose;
        _childPool[i].tx = _txPool[i];
        _opts.children[i] = &_childPool[i].transport;
    }
    _opts.routesOpt = _routes;
    _opts.routeCount = (uint16_t)(sizeof(_routes) / sizeof(_routes[0]));
#if SSF_HTTPD_CONFIG_ENABLE_STATIC == 1
    memset(_big, 'b', sizeof(_big));
    _opts.staticOpt = _files;
    _opts.staticCount = (uint16_t)(sizeof(_files) / sizeof(_files[0]));
    _opts.staticAuthFnOpt = _FuzzHDAuth;
#endif
    _opts.authChallengeOpt = "Basic realm=\"f\"";
    if (_fz.opts & 0x20u) _opts.fallbackFnOpt = _FuzzHDFallback;
#if SSF_HTTPD_CONFIG_ENABLE_CORS == 1
    if (_fz.opts & 0x04u) _opts.corsOpt = &_cors;
#endif
    if (_fz.opts & 0x08u) { _opts.allowedHostsOpt = _hosts; _opts.allowedHostCount = 1u; }
    if (_fz.opts & 0x40u) { _opts.serverNameOpt = "fuzz"; _opts.unixNowFnOpt = _FuzzHDNow; }
    _opts.headTimeout = SSF_TICKS_PER_SEC * 3600u;
    _opts.bodyIdleTimeout = SSF_TICKS_PER_SEC * 3600u;
    _opts.sendIdleTimeout = SSF_TICKS_PER_SEC * 3600u;
    _opts.keepAliveIdle = (_fz.opts & 0x01u) ? 0 : (SSF_TICKS_PER_SEC * 3600u);
    _opts.maxRequestsPerConn = (_fz.opts & 0x02u) ? 3u : 0;
    _opts.doneFnOpt = _FuzzHDDone;

    SSFHTTPDInit();
    FUZZ_HD_CHECK(SSFHTTPDStart(&_opts));
    for (rounds = 0; rounds < FUZZ_HD_ROUNDS; rounds++)
    {
        (void)SSFHTTPDTask(NULL);
#if SSF_HTTPD_CONFIG_ENABLE_SSE == 1
        _FuzzHDSsePump();
#endif
        if ((_fz.pending == 0) && (SSFHTTPDConnCount() == 0)) break;
    }
    /* Every connection ended once its bytes were used up */
    FUZZ_HD_CHECK(rounds < FUZZ_HD_ROUNDS);
    SSFHTTPDStop();
    for (i = 0; i < (SSF_HTTPD_CONFIG_MAX_CONNS + 1u); i++) FUZZ_HD_CHECK(!_childPool[i].isOpen);
    SSFHTTPDDeInit();
    /* Every request a handler took was told how it ended */
    for (i = 0; i < _ap.count; i++) FUZZ_HD_CHECK(_ap.dones[i] == 1u);
    return 0;
}
