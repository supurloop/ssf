/* --------------------------------------------------------------------------------------------- */
/* fuzz_httpc.c                                                                                  */
/* libFuzzer harness for the ssfhttpc HTTP/1.1 client, driven by a hostile server.               */
/*                                                                                               */
/* One input is a 6-byte control header followed by the server's byte stream. A mock transport   */
/* serves the stream to a real GET or HEAD request (and, on a kept connection, a second one):    */
/*   byte 0  recv() piece pattern (each piece 1..room bytes)                                     */
/*   byte 1  bodyInFn take pattern (0..all of a span; never 0 twice in a row)                    */
/*   byte 2  flags: 0x01 HEAD, 0x02 keep-alive, 0x04 a second request, 0x08 send() takes 1 byte  */
/*           per call (so a response can arrive early), 0x10 the stream ends in ERROR (else      */
/*           CLOSED), 0x20 maxBodyLen from byte 4, 0x40 isRetryAllowed, 0x80 the kept connection */
/*           idles in READY first, with any held-back bytes let go (stray bytes, a close)        */
/*   byte 3  rxBufSize = 256 + 7 * byte 3                                                        */
/*   byte 4  maxBodyLen = 16 * byte 4 (with flag 0x20)                                           */
/*   byte 5  the first connection closes after 8 * byte 5 stream bytes (0: only at the end); a   */
/*           new connection continues the stream                                                 */
/* The first FF FE FD in the stream (removed) holds the bytes after it back until the second     */
/* request is made, as a server would; if the client waits on them first, they are let go.       */
/* A connection gets no bytes until its request is all sent (it has no body: it ends in CRLF     */
/* CRLF), unless send() takes 1 byte per call, which lets a response come early.                */
/* Every connection ends in CLOSED or ERROR once the stream is used up, so every run ends        */
/* without a timeout (the timeouts are long and never fire; the unit tests cover them).          */
/*                                                                                               */
/* Checked for every request (any failure aborts):                                               */
/*   - doneFn runs exactly once; the result is in range; the status is 0 or 200..599;            */
/*   - a request that ends with its connection closed had eventFn CLOSED (or CONNECT_FAILED)     */
/*     first, and one that ends on a kept connection leaves it READY;                            */
/*   - headFn's head lies at the front of the rx buffer and equals the stream's bytes there;     */
/*   - every bodyInFn re-offer starts with exactly the bytes left untaken;                       */
/*   - a Content-Length or close-delimited body equals the stream's bytes after the head; a      */
/*     chunked body is no longer than they are; an OK Content-Length body has exactly that       */
/*     length; HEAD gets no body; no body passes maxBodyLen;                                     */
/*   - the client makes progress (a bounded number of pump rounds per request);                 */
/*   - after DeInit every allocation is freed.                                                   */
/* Server bytes may not reach an SSF assertion: SSFPortAssert exits, which libFuzzer reports.    */
/*                                                                                               */
/* Build with -DFUZZ_HTTPC_TRACE to print each request's outcome when checking seeds.            */
/*                                                                                               */
/* Run:                                                                                          */
/*   ./fuzz_httpc -max_total_time=600 corpus_dir tools/fuzz/seed_httpc                           */
/* --------------------------------------------------------------------------------------------- */
#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>
#include <stdlib.h>
#include <string.h>
#include <stdio.h>

#include "ssfport.h"
#include "ssfassert.h"
#include "ssfsm.h"
#include "ssfhttpc.h"
#include "ssfhttphdr.h"

#define FUZZ_HC_HDR_LEN (6u)
#define FUZZ_HC_F_HEAD (0x01u)
#define FUZZ_HC_F_KEEP (0x02u)
#define FUZZ_HC_F_SECOND (0x04u)
#define FUZZ_HC_F_SLOW_SEND (0x08u)
#define FUZZ_HC_F_END_ERROR (0x10u)
#define FUZZ_HC_F_MAX_BODY (0x20u)
#define FUZZ_HC_F_RETRY (0x40u)
#define FUZZ_HC_F_IDLE (0x80u)
#define FUZZ_HC_MAX_RX (256u + (7u * 255u))

#define FUZZ_HC_CHECK(c) do { if (!(c)) { \
    fprintf(stderr, "fuzz_httpc check failed: %s (line %d)\n", #c, __LINE__); abort(); } \
    } while (0)

/* The server side and the mock transport */
static struct
{
    const uint8_t *stream;
    size_t streamLen;
    size_t pos;                         /* Stream bytes handed to recv() so far */
    uint8_t splitSeed;
    uint8_t flags;
    size_t closeAt;                     /* First connection: CLOSED at this stream position */
    uint32_t conns;                     /* open() calls */
    bool isOpen;
    bool isConnDone;                    /* This connection has ended (CLOSED or ERROR given) */
    uint32_t calls;                     /* For the piece pattern */
    size_t gate;                        /* Held back from here until the second request */
    bool isGated;
    uint8_t sentTail[4];                /* Last 4 bytes sent on this connection */
    bool isReqSent;                     /* This connection's request is all sent */
    bool isAnySent;                     /* A byte of the request was sent */
} _fz;

/* One request's observations */
static struct
{
    uint32_t dones;
    SSFHTTPCResult_t result;
    uint16_t status;
    bool isHead;                        /* HEAD request */
    uint64_t maxBodyLen;
    uint8_t takeSeed;
    uint32_t takeCalls;
    bool wasZeroTake;
    bool isLinkOpen;                    /* CONNECTED seen and no CLOSED / CONNECT_FAILED since */
    bool isHeadSeen;
    size_t bodyStart;                   /* Stream offset of the body's first byte */
    bool isCLValid;
    uint64_t cl;
    SSFHTTPCFraming_t framing;
    uint64_t delivered;
    uint8_t left[FUZZ_HC_MAX_RX];       /* Bytes offered and not taken */
    size_t leftLen;
} _rq;

/* --------------------------------------------------------------------------------------------- */
/* Mock transport.                                                                               */
/* --------------------------------------------------------------------------------------------- */
static bool _FuzzHCOpen(SSFNetTransport_t *t, SSFCStrIn_t hostStr, size_t hostSize, uint16_t port)
{
    (void)t; (void)hostSize;
    FUZZ_HC_CHECK((strcmp(hostStr, "fuzz.example") == 0) && (port == 80u));
    FUZZ_HC_CHECK(_fz.isOpen == false);
    _fz.isOpen = true;
    _fz.isConnDone = false;
    _fz.isReqSent = false;
    _fz.isAnySent = false;
    memset(_fz.sentTail, 0, sizeof(_fz.sentTail));
    _fz.conns++;
    return true;
}

static SSFNetIOResult_t _FuzzHCPollOpen(SSFNetTransport_t *t)
{
    (void)t;
    FUZZ_HC_CHECK(_fz.isOpen);
    return SSF_NET_IO_SUCCESS;
}

static SSFNetIOResult_t _FuzzHCSend(SSFNetTransport_t *t, const uint8_t *buf, size_t bufLen,
                                    size_t *sentOut)
{
    (void)t;
    FUZZ_HC_CHECK(_fz.isOpen && (buf != NULL) && (bufLen > 0u) && (sentOut != NULL));
    if (_fz.isConnDone)
    {
        *sentOut = 0;
        return ((_fz.flags & FUZZ_HC_F_END_ERROR) != 0u) ? SSF_NET_IO_ERROR : SSF_NET_IO_CLOSED;
    }
    *sentOut = ((_fz.flags & FUZZ_HC_F_SLOW_SEND) != 0u) ? 1u : bufLen;
    _fz.isAnySent = true;
    {
        size_t k;

        for (k = 0; k < *sentOut; k++)
        {
            memmove(_fz.sentTail, &_fz.sentTail[1], 3u);
            _fz.sentTail[3] = buf[k];
        }
    }
    if (memcmp(_fz.sentTail, "\r\n\r\n", 4u) == 0) _fz.isReqSent = true;
    return SSF_NET_IO_SUCCESS;
}

static SSFNetIOResult_t _FuzzHCRecv(SSFNetTransport_t *t, uint8_t *buf, size_t bufSize,
                                    size_t *gotOut)
{
    size_t end = _fz.streamLen;
    size_t n;
    uint32_t r;

    (void)t;
    FUZZ_HC_CHECK(_fz.isOpen && (buf != NULL) && (bufSize > 0u) && (gotOut != NULL));
    *gotOut = 0;
    if ((_fz.conns == 1u) && (_fz.closeAt > 0u) && (_fz.closeAt < end)) end = _fz.closeAt;
    /* A slow sender is answered early, for half the seeds only after a byte (else MALFORMED) */
    if ((_fz.isReqSent == false) && (((_fz.flags & FUZZ_HC_F_SLOW_SEND) == 0u) ||
                                     ((_fz.isAnySent == false) && ((_fz.splitSeed & 1u) == 0u))) &&
        (_fz.isConnDone == false) && (_fz.pos < end))
    {
        return SSF_NET_IO_WANT_READ;    /* A server answers a request it has */
    }
    if (_fz.isGated && (_fz.gate < end))
    {
        if (_fz.pos >= _fz.gate) return SSF_NET_IO_WANT_READ;
        end = _fz.gate;
    }
    if (_fz.isConnDone || (_fz.pos >= end))
    {
        _fz.isConnDone = true;
        return ((_fz.flags & FUZZ_HC_F_END_ERROR) != 0u) ? SSF_NET_IO_ERROR : SSF_NET_IO_CLOSED;
    }

    /* A piece of 1..bufSize bytes, from the split pattern */
    r = (uint32_t)_fz.splitSeed * 2654435761u + (_fz.calls++ * 40503u);
    r ^= r >> 13;
    switch (r & 3u)
    {
    case 0: n = 1u; break;
    case 1: n = 1u + ((r >> 4) % 16u); break;
    case 2: n = 1u + ((r >> 4) % 300u); break;
    default: n = bufSize; break;
    }
    if (n > bufSize) n = bufSize;
    if (n > (end - _fz.pos)) n = end - _fz.pos;
    memcpy(buf, &_fz.stream[_fz.pos], n);
    _fz.pos += n;
    *gotOut = n;
    return SSF_NET_IO_SUCCESS;
}

static SSFNetIOResult_t _FuzzHCShutdown(SSFNetTransport_t *t)
{
    (void)t;
    FUZZ_HC_CHECK(_fz.isOpen);
    return SSF_NET_IO_SUCCESS;
}

static void _FuzzHCClose(SSFNetTransport_t *t)
{
    (void)t;
    _fz.isOpen = false;
}

static SSFNetTransport_t _fzTransport =
{
    _FuzzHCOpen, _FuzzHCPollOpen, _FuzzHCSend, _FuzzHCRecv, _FuzzHCShutdown, _FuzzHCClose
};

/* --------------------------------------------------------------------------------------------- */
/* Callbacks.                                                                                    */
/* --------------------------------------------------------------------------------------------- */
static void _FuzzHCEvent(void *ctx, SSFHTTPCConn_t *conn, SSFHTTPCEvent_t event,
                         SSFHTTPCReason_t reason)
{
    (void)ctx;
    FUZZ_HC_CHECK(conn != NULL);
    FUZZ_HC_CHECK((event > SSF_HTTPC_EVENT_MIN) && (event < SSF_HTTPC_EVENT_MAX));
    FUZZ_HC_CHECK((reason > SSF_HTTPC_REASON_MIN) && (reason < SSF_HTTPC_REASON_MAX));
    if (event == SSF_HTTPC_EVENT_CONNECTED)
    {
        FUZZ_HC_CHECK(_rq.isLinkOpen == false);
        _rq.isLinkOpen = true;
    }
    else
    {
        FUZZ_HC_CHECK(reason != SSF_HTTPC_REASON_NONE);
        _rq.isLinkOpen = false;
    }
}

static bool _FuzzHCHead(void *ctx, SSFHTTPCConn_t *conn, const uint8_t *buf,
                        const SSFHTTPHdrResponse_t *resp)
{
    size_t at;
    uint64_t cl;

    (void)ctx;
    FUZZ_HC_CHECK((conn != NULL) && (buf != NULL) && (resp != NULL));
    FUZZ_HC_CHECK(_rq.isHeadSeen == false);
    FUZZ_HC_CHECK((resp->status >= 200u) && (resp->status <= 599u));
    FUZZ_HC_CHECK((resp->headLen > 0u) && (resp->headLen <= conn->rxLen));

    /* The head is at the front of the rx buffer, as the stream sent it */
    FUZZ_HC_CHECK(_fz.pos >= conn->rxLen);
    at = _fz.pos - conn->rxLen;
    FUZZ_HC_CHECK(memcmp(&_fz.stream[at], buf, resp->headLen) == 0);
    _rq.isHeadSeen = true;
    _rq.bodyStart = at + resp->headLen;
    _rq.isCLValid = (SSFHTTPHdrContentLength(buf, resp, &cl) == SSF_HTTP_HDR_CL_VALID);
    _rq.cl = _rq.isCLValid ? cl : 0;
    _rq.framing = SSF_HTTPC_FRAMING_NONE;
    return true;
}

static bool _FuzzHCBody(void *ctx, SSFHTTPCConn_t *conn, const uint8_t *data, size_t dataLen,
                        size_t *takenOut)
{
    size_t take;
    uint32_t r;

    (void)ctx;
    FUZZ_HC_CHECK((conn != NULL) && (data != NULL) && (dataLen > 0u) && (takenOut != NULL));
    FUZZ_HC_CHECK(_rq.isHeadSeen && (_rq.isHead == false));
    FUZZ_HC_CHECK(dataLen <= FUZZ_HC_MAX_RX);
    _rq.framing = conn->framing;
    FUZZ_HC_CHECK(_rq.framing != SSF_HTTPC_FRAMING_NONE);

    /* A re-offer starts with exactly the bytes left untaken */
    FUZZ_HC_CHECK(dataLen >= _rq.leftLen);
    FUZZ_HC_CHECK(memcmp(data, _rq.left, _rq.leftLen) == 0);

    /* A Content-Length or close-delimited body is the stream's bytes after the head */
    if (_rq.framing != SSF_HTTPC_FRAMING_CHUNKED)
    {
        FUZZ_HC_CHECK((_rq.bodyStart + _rq.delivered + dataLen) <= _fz.streamLen);
        FUZZ_HC_CHECK(memcmp(&_fz.stream[_rq.bodyStart + _rq.delivered], data, dataLen) == 0);
    }

    /* Take 0..all, never 0 twice in a row */
    r = (uint32_t)_rq.takeSeed * 2246822519u + (_rq.takeCalls++ * 3266489917u);
    r ^= r >> 15;
    switch (r & 3u)
    {
    case 0: take = 0; break;
    case 1: take = 1u + ((r >> 4) % dataLen); break;
    default: take = dataLen; break;
    }
    if (take > dataLen) take = dataLen;
    if ((take == 0u) && _rq.wasZeroTake) take = dataLen;
    _rq.wasZeroTake = (take == 0u);

    _rq.delivered += take;
    _rq.leftLen = dataLen - take;
    memcpy(_rq.left, &data[take], _rq.leftLen);
    if (_rq.maxBodyLen > 0u) FUZZ_HC_CHECK(_rq.delivered <= _rq.maxBodyLen);
    if ((_rq.framing == SSF_HTTPC_FRAMING_LENGTH) && _rq.isCLValid)
    {
        FUZZ_HC_CHECK(_rq.delivered <= _rq.cl);
    }
    *takenOut = take;
    return true;
}

static void _FuzzHCDone(void *ctx, SSFHTTPCConn_t *conn, SSFHTTPCResult_t result, uint16_t status)
{
    (void)ctx;
    FUZZ_HC_CHECK(conn != NULL);
    FUZZ_HC_CHECK((result > SSF_HTTPC_RESULT_MIN) && (result < SSF_HTTPC_RESULT_MAX));
    FUZZ_HC_CHECK((status == 0u) || ((status >= 200u) && (status <= 599u)));
    FUZZ_HC_CHECK(SSFHTTPCIsBusy(conn) == false);
    _rq.dones++;
    _rq.result = result;
    _rq.status = status;
}

/* --------------------------------------------------------------------------------------------- */
/* Runs one request on conn; returns true if it ended on a kept connection.                      */
/* --------------------------------------------------------------------------------------------- */
static bool _FuzzHCRequest(SSFHTTPCConn_t *conn, uint8_t takeSeed, uint64_t maxBodyLen)
{
    SSFHTTPCReq_t req;
    SSFHTTPCState_t state;
    bool isLinkOpen = _rq.isLinkOpen;
    uint64_t rounds;
    uint64_t maxRounds;
    size_t lastPos = _fz.pos;
    uint32_t still = 0;

    memset(&_rq, 0, sizeof(_rq));
    _rq.isLinkOpen = isLinkOpen;
    _rq.isHead = ((_fz.flags & FUZZ_HC_F_HEAD) != 0u);
    _rq.takeSeed = takeSeed;
    _rq.maxBodyLen = maxBodyLen;

    memset(&req, 0, sizeof(req));
    req.method = _rq.isHead ? "HEAD" : "GET";
    req.target = "/fuzz";
    req.isRetryAllowed = ((_fz.flags & FUZZ_HC_F_RETRY) != 0u);
    req.maxBodyLen = maxBodyLen;
    req.headFnOpt = _FuzzHCHead;
    req.bodyInFnOpt = _FuzzHCBody;
    req.doneFn = _FuzzHCDone;
    FUZZ_HC_CHECK(SSFHTTPCRequest(conn, &req));
    _fz.isReqSent = false;
    _fz.isAnySent = false;

    /* Each round moves at least a byte (or a phase) along: a stall is a finding */
    maxRounds = 1000u + (8u * (uint64_t)_fz.streamLen) + (2u * 256u);
    for (rounds = 0; (_rq.dones == 0u) && (rounds < maxRounds); rounds++)
    {
        (void)SSFHTTPCTask(NULL);
        (void)SSFSMTask(NULL);

        /* Waiting on held-back bytes: let them go */
        still = (_fz.pos == lastPos) ? (still + 1u) : 0u;
        lastPos = _fz.pos;
        if (_fz.isGated && (_fz.pos >= _fz.gate) && (still > 64u)) _fz.isGated = false;
    }
    FUZZ_HC_CHECK(_rq.dones == 1u);
    (void)SSFSMTask(NULL);
    FUZZ_HC_CHECK(_rq.dones == 1u);

    /* The ending matches the connection: kept and READY, or closed with an event first */
    state = SSFHTTPCGetState(conn);
    FUZZ_HC_CHECK((state == SSF_HTTPC_STATE_READY) || (state == SSF_HTTPC_STATE_IDLE));
    FUZZ_HC_CHECK((state == SSF_HTTPC_STATE_READY) == _rq.isLinkOpen);
    FUZZ_HC_CHECK((state == SSF_HTTPC_STATE_READY) == _fz.isOpen);
    if (state == SSF_HTTPC_STATE_READY) FUZZ_HC_CHECK(_rq.result == SSF_HTTPC_RESULT_OK);
    if (_rq.result != SSF_HTTPC_RESULT_OK) FUZZ_HC_CHECK(_rq.isLinkOpen == false);

    /* An OK or EARLY body is the whole body */
    if ((_rq.result == SSF_HTTPC_RESULT_OK) || (_rq.result == SSF_HTTPC_RESULT_EARLY))
    {
        FUZZ_HC_CHECK(_rq.isHeadSeen && (_rq.status >= 200u));
        FUZZ_HC_CHECK(_rq.leftLen == 0u);
        /* OK only if the whole request was sent, else EARLY */
        FUZZ_HC_CHECK((_rq.result == SSF_HTTPC_RESULT_OK) == _fz.isReqSent);
        if (_rq.isHead) FUZZ_HC_CHECK(_rq.delivered == 0u);
        if ((_rq.framing == SSF_HTTPC_FRAMING_LENGTH) && _rq.isCLValid)
        {
            FUZZ_HC_CHECK(_rq.delivered == _rq.cl);
        }
    }
    else if (_rq.result == SSF_HTTPC_RESULT_ABORTED)
    {
        FUZZ_HC_CHECK(false);           /* The harness's callbacks never abort */
    }
#ifdef FUZZ_HTTPC_TRACE
    printf("conns %u result %d status %u framing %d delivered %llu state %d pos %zu/%zu\n",
           (unsigned)_fz.conns, (int)_rq.result, (unsigned)_rq.status, (int)_rq.framing,
           (unsigned long long)_rq.delivered, (int)state, _fz.pos, _fz.streamLen);
#endif /* FUZZ_HTTPC_TRACE */
    return state == SSF_HTTPC_STATE_READY;
}

/* --------------------------------------------------------------------------------------------- */
/* libFuzzer entry point.                                                                        */
/* --------------------------------------------------------------------------------------------- */
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    SSFHTTPCConnOpts_t opts;
    SSFHTTPCConn_t *conn;
    uint8_t *stream;
    uint64_t maxBodyLen;
    bool isKept;
    size_t i;

    if (size < FUZZ_HC_HDR_LEN) return 0;

    /* The stream in a heap block of exactly its length, so ASan sees an over-read */
    memset(&_fz, 0, sizeof(_fz));
    _fz.streamLen = size - FUZZ_HC_HDR_LEN;
    for (i = 0; (i + 3u) <= _fz.streamLen; i++)
    {
        if (memcmp(&data[FUZZ_HC_HDR_LEN + i], "\xFF\xFE\xFD", 3u) == 0) break;
    }
    if ((i + 3u) <= _fz.streamLen)
    {
        _fz.isGated = true;
        _fz.gate = i;
        _fz.streamLen -= 3u;
    }
    stream = (uint8_t *)malloc(_fz.streamLen + 1u);
    FUZZ_HC_CHECK(stream != NULL);
    if (_fz.isGated)
    {
        memcpy(stream, &data[FUZZ_HC_HDR_LEN], i);
        memcpy(&stream[i], &data[FUZZ_HC_HDR_LEN + i + 3u], _fz.streamLen - i);
    }
    else memcpy(stream, &data[FUZZ_HC_HDR_LEN], _fz.streamLen);
    _fz.stream = stream;
    _fz.splitSeed = data[0];
    _fz.flags = data[2];
    _fz.closeAt = 8u * (size_t)data[5];
    maxBodyLen = ((_fz.flags & FUZZ_HC_F_MAX_BODY) != 0u) ? (16u * (uint64_t)data[4]) : 0u;
    memset(&_rq, 0, sizeof(_rq));

    SSFSMInit(SSF_SM_MAX_ACTIVE_EVENTS, SSF_SM_MAX_ACTIVE_TIMERS);
    SSFHTTPCInit();
    memset(&opts, 0, sizeof(opts));
    opts.host = "fuzz.example";
    opts.tcp = &_fzTransport;
    opts.txBufSize = 256u;
    opts.rxBufSize = 256u + (7u * (uint32_t)data[3]);
    opts.connectTimeout = 600u * SSF_TICKS_PER_SEC;
    opts.responseTimeout = 600u * SSF_TICKS_PER_SEC;
    opts.idleTimeout = 600u * SSF_TICKS_PER_SEC;
    opts.keepAliveIdle = ((_fz.flags & FUZZ_HC_F_KEEP) != 0u) ? (600u * SSF_TICKS_PER_SEC) : 0u;
    opts.eventFnOpt = _FuzzHCEvent;
    FUZZ_HC_CHECK(SSFHTTPCOpen(&opts, &conn));

    isKept = _FuzzHCRequest(conn, data[1], maxBodyLen);
    if (isKept && ((_fz.flags & FUZZ_HC_F_IDLE) != 0u))
    {
        uint32_t k;

        /* Idle in READY: bytes now have no request; they or a close end the connection */
        _fz.isGated = false;
        _fz.isReqSent = true;
        for (k = 0; (k < 32u) && (SSFHTTPCGetState(conn) == SSF_HTTPC_STATE_READY); k++)
        {
            (void)SSFHTTPCTask(NULL);
            (void)SSFSMTask(NULL);
        }
        FUZZ_HC_CHECK((SSFHTTPCGetState(conn) == SSF_HTTPC_STATE_READY) == _rq.isLinkOpen);
        FUZZ_HC_CHECK((SSFHTTPCGetState(conn) == SSF_HTTPC_STATE_READY) == _fz.isOpen);
        isKept = true;                  /* A second request goes out either way */
    }
    if (isKept && ((_fz.flags & FUZZ_HC_F_SECOND) != 0u))
    {
        _fz.isGated = false;
        (void)_FuzzHCRequest(conn, (uint8_t)(data[1] ^ 0x5Au), maxBodyLen);
    }

    /* Close: a kept connection is shut down gracefully (CLOSED, APP_CLOSE), then freed */
    SSFHTTPCClose(conn);
    for (i = 0; i < 4u; i++)
    {
        (void)SSFSMTask(NULL);
        (void)SSFHTTPCTask(NULL);
    }
    (void)SSFSMTask(NULL);
    FUZZ_HC_CHECK(_rq.isLinkOpen == false);
    SSFHTTPCDeInit();
    SSFSMDeInit();
    FUZZ_HC_CHECK(_fz.isOpen == false);
    FUZZ_HC_CHECK(_ssfhttpcAllocCountForTest == _ssfhttpcFreeCountForTest);
    free(stream);
    return 0;
}
