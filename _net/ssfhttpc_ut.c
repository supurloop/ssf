/* --------------------------------------------------------------------------------------------- */
/* Small System Framework                                                                        */
/*                                                                                               */
/* ssfhttpc_ut.c                                                                                 */
/* Unit tests for the non-blocking HTTP/1.1 client.                                              */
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
#include <stdint.h>
#include <stdbool.h>
#include <string.h>
#include "ssfassert.h"
#include "ssfport.h"
#include "ssfsm.h"
#include "ssfhttpc.h"

#if SSF_CONFIG_HTTPC_UNIT_TEST == 1

/* --------------------------------------------------------------------------------------------- */
/* Mock TCP transport: no I/O in the M01 tests, but every operation is present.                  */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFHTTPCUTOpen(SSFNetTransport_t *t, SSFCStrIn_t hostStr, size_t hostSize,
                            uint16_t port)
{
    (void)t;
    (void)hostStr;
    (void)hostSize;
    (void)port;
    return true;
}

static SSFNetIOResult_t _SSFHTTPCUTPollOpen(SSFNetTransport_t *t)
{
    (void)t;
    return SSF_NET_IO_WANT_READ;
}

static SSFNetIOResult_t _SSFHTTPCUTSend(SSFNetTransport_t *t, const uint8_t *buf, size_t bufLen,
                                        size_t *sentOut)
{
    (void)t;
    (void)buf;
    (void)bufLen;
    *sentOut = 0;
    return SSF_NET_IO_WANT_WRITE;
}

static SSFNetIOResult_t _SSFHTTPCUTRecv(SSFNetTransport_t *t, uint8_t *buf, size_t bufSize,
                                        size_t *gotOut)
{
    (void)t;
    (void)buf;
    (void)bufSize;
    *gotOut = 0;
    return SSF_NET_IO_WANT_READ;
}

static SSFNetIOResult_t _SSFHTTPCUTShutdown(SSFNetTransport_t *t)
{
    (void)t;
    return SSF_NET_IO_SUCCESS;
}

static void _SSFHTTPCUTClose(SSFNetTransport_t *t)
{
    (void)t;
}

static SSFNetTransport_t _utTcp[SSF_HTTPC_CONFIG_MAX_CONNS + 1u];

/* --------------------------------------------------------------------------------------------- */
/* Sets *opts to valid plaintext options for host over mock transport i.                         */
/* --------------------------------------------------------------------------------------------- */
static void _SSFHTTPCUTOpts(SSFHTTPCConnOpts_t *opts, SSFCStrIn_t hostStr, uint32_t i)
{
    SSF_REQUIRE(opts != NULL);
    SSF_REQUIRE(i < (sizeof(_utTcp) / sizeof(_utTcp[0])));

    _utTcp[i].open = _SSFHTTPCUTOpen;
    _utTcp[i].pollOpen = _SSFHTTPCUTPollOpen;
    _utTcp[i].send = _SSFHTTPCUTSend;
    _utTcp[i].recv = _SSFHTTPCUTRecv;
    _utTcp[i].shutdown = _SSFHTTPCUTShutdown;
    _utTcp[i].close = _SSFHTTPCUTClose;
    memset(opts, 0, sizeof(*opts));
    opts->host = hostStr;
    opts->tcp = &_utTcp[i];
    opts->txBufSize = 512u;
    opts->rxBufSize = 1024u;
    opts->connectTimeout = SSF_TICKS_PER_SEC;
    opts->responseTimeout = SSF_TICKS_PER_SEC;
    opts->idleTimeout = SSF_TICKS_PER_SEC;
    opts->keepAliveIdle = SSF_TICKS_PER_SEC;
}

/* --------------------------------------------------------------------------------------------- */
/* Lets ssfsm handle queued events; without thread support Close() is handled at once.           */
/* --------------------------------------------------------------------------------------------- */
static void _SSFHTTPCUTDrain(void)
{
    while (SSFSMTask(NULL)) { }
}

/* --------------------------------------------------------------------------------------------- */
/* Checks Init / DeInit tracking and every contract check of the M01 interface.                  */
/* --------------------------------------------------------------------------------------------- */
static void _SSFHTTPCUTContracts(void)
{
    static const SSFTLSCTrustStore_t trust = { NULL, NULL, 0 };
    SSFHTTPCTLSOpts_t tls;
    SSFHTTPCConnOpts_t opts;
    SSFHTTPCConnOpts_t bad;
    SSFHTTPCConn_t *conn;
    SSFHTTPCConn_t *other;
    SSFPortTick_t next = 5u;
    volatile uint32_t f;

    /* Not initialized */
    _SSFHTTPCUTOpts(&opts, "example.com", 0);
    SSF_ASSERT_TEST((void)SSFHTTPCOpen(&opts, &conn));
    SSF_ASSERT_TEST(SSFHTTPCDeInit());
    SSF_ASSERT_TEST((void)SSFHTTPCTask(NULL));

    SSFHTTPCInit();
    SSF_ASSERT_TEST(SSFHTTPCInit());

    /* NULL arguments */
    SSF_ASSERT_TEST((void)SSFHTTPCOpen(NULL, &conn));
    SSF_ASSERT_TEST((void)SSFHTTPCOpen(&opts, NULL));
    SSF_ASSERT_TEST(SSFHTTPCClose(NULL));
    SSF_ASSERT_TEST((void)SSFHTTPCGetState(NULL));
    SSF_ASSERT_TEST((void)SSFHTTPCIsBusy(NULL));

    /* Each option that breaks the contract */
    memset(&tls, 0, sizeof(tls));
    for (f = 0; f < 16u; f++)
    {
        bad = opts;
        switch (f)
        {
        case 0: bad.host = NULL; break;
        case 1: bad.host = ""; break;
        case 2: bad.tcp = NULL; break;
        case 3: _utTcp[SSF_HTTPC_CONFIG_MAX_CONNS] = *opts.tcp;
                _utTcp[SSF_HTTPC_CONFIG_MAX_CONNS].open = NULL;
                bad.tcp = &_utTcp[SSF_HTTPC_CONFIG_MAX_CONNS]; break;
        case 4: _utTcp[SSF_HTTPC_CONFIG_MAX_CONNS] = *opts.tcp;
                _utTcp[SSF_HTTPC_CONFIG_MAX_CONNS].pollOpen = NULL;
                bad.tcp = &_utTcp[SSF_HTTPC_CONFIG_MAX_CONNS]; break;
        case 5: _utTcp[SSF_HTTPC_CONFIG_MAX_CONNS] = *opts.tcp;
                _utTcp[SSF_HTTPC_CONFIG_MAX_CONNS].send = NULL;
                bad.tcp = &_utTcp[SSF_HTTPC_CONFIG_MAX_CONNS]; break;
        case 6: _utTcp[SSF_HTTPC_CONFIG_MAX_CONNS] = *opts.tcp;
                _utTcp[SSF_HTTPC_CONFIG_MAX_CONNS].recv = NULL;
                bad.tcp = &_utTcp[SSF_HTTPC_CONFIG_MAX_CONNS]; break;
        case 7: _utTcp[SSF_HTTPC_CONFIG_MAX_CONNS] = *opts.tcp;
                _utTcp[SSF_HTTPC_CONFIG_MAX_CONNS].shutdown = NULL;
                bad.tcp = &_utTcp[SSF_HTTPC_CONFIG_MAX_CONNS]; break;
        case 8: _utTcp[SSF_HTTPC_CONFIG_MAX_CONNS] = *opts.tcp;
                _utTcp[SSF_HTTPC_CONFIG_MAX_CONNS].close = NULL;
                bad.tcp = &_utTcp[SSF_HTTPC_CONFIG_MAX_CONNS]; break;
        case 9: bad.txBufSize = SSF_HTTPC_CONFIG_MIN_TX_BUF_SIZE - 1u; break;
        case 10: bad.rxBufSize = SSF_HTTPC_CONFIG_MIN_RX_BUF_SIZE - 1u; break;
        case 11: bad.connectTimeout = 0; break;
        case 12: bad.responseTimeout = 0; break;
        case 13: bad.idleTimeout = 0; break;
        case 14: bad.eventCtxOpt = &tls; break;
        default: tls.trust = NULL; bad.tlsOpt = &tls; break;
        }
        SSF_ASSERT_TEST((void)SSFHTTPCOpen(&bad, &conn));
    }
    tls.trust = &trust;
    tls.traceCtxOpt = &tls;
    bad = opts;
    bad.tlsOpt = &tls;
    SSF_ASSERT_TEST((void)SSFHTTPCOpen(&bad, &conn));

    /* Pointers that are not open connections: outside the table, off a slot, free, closing */
    SSF_ASSERT(SSFHTTPCOpen(&opts, &conn));
    SSF_ASSERT_TEST((void)SSFHTTPCGetState((SSFHTTPCConn_t *)&opts));
    SSF_ASSERT_TEST((void)SSFHTTPCGetState((SSFHTTPCConn_t *)((uintptr_t)conn - 1u)));
    SSF_ASSERT_TEST((void)SSFHTTPCGetState(
        (SSFHTTPCConn_t *)((uintptr_t)conn + (SSF_HTTPC_CONFIG_MAX_CONNS * sizeof(*conn)))));
    SSF_ASSERT_TEST((void)SSFHTTPCGetState((SSFHTTPCConn_t *)(void *)((uint8_t *)conn + 1)));
    SSF_ASSERT_TEST((void)SSFHTTPCIsBusy((SSFHTTPCConn_t *)&opts));
    SSF_ASSERT_TEST(SSFHTTPCClose((SSFHTTPCConn_t *)&opts));
    other = (conn == &conn[0]) ? &conn[1] : conn;
    if (SSF_HTTPC_CONFIG_MAX_CONNS > 1u)
    {
        SSF_ASSERT_TEST((void)SSFHTTPCGetState(other));
    }
    SSFHTTPCClose(conn);
    SSF_ASSERT_TEST((void)SSFHTTPCGetState(conn));
    SSF_ASSERT_TEST(SSFHTTPCClose(conn));
#if SSF_CONFIG_ENABLE_THREAD_SUPPORT == 1
    /* A Close() not yet handled keeps its slot closing, and DeInit must wait for it */
    SSF_ASSERT_TEST(SSFHTTPCDeInit());
#endif
    _SSFHTTPCUTDrain();

    /* Nothing to pump yet: Task returns false and leaves the timeout alone */
    SSF_ASSERT(SSFHTTPCTask(NULL) == false);
    SSF_ASSERT((SSFHTTPCTask(&next) == false) && (next == 5u));
    SSFHTTPCDeInit();
    SSF_ASSERT_TEST(SSFHTTPCDeInit());
}

/* --------------------------------------------------------------------------------------------- */
/* Checks that Init needs ssfsm.                                                                 */
/* --------------------------------------------------------------------------------------------- */
static void _SSFHTTPCUTNeedsSM(void)
{
    SSFSMDeInit();
    SSF_ASSERT_TEST(SSFHTTPCInit());
    SSFSMInit(SSF_SM_MAX_ACTIVE_EVENTS, SSF_SM_MAX_ACTIVE_TIMERS);
}

/* --------------------------------------------------------------------------------------------- */
/* Checks filling, freeing and reusing the slots; each slot's machine handles its own CLOSE.     */
/* --------------------------------------------------------------------------------------------- */
static void _SSFHTTPCUTSlots(void)
{
    SSFHTTPCConnOpts_t opts;
    SSFHTTPCConn_t *conns[SSF_HTTPC_CONFIG_MAX_CONNS];
    SSFHTTPCConn_t *extra;
    uint32_t i;
    uint32_t j;

    SSFHTTPCInit();
    for (i = 0; i < SSF_HTTPC_CONFIG_MAX_CONNS; i++)
    {
        _SSFHTTPCUTOpts(&opts, "example.com", i);
        SSF_ASSERT(SSFHTTPCOpen(&opts, &conns[i]));
        SSF_ASSERT(SSFHTTPCGetState(conns[i]) == SSF_HTTPC_STATE_IDLE);
        SSF_ASSERT(SSFHTTPCIsBusy(conns[i]) == false);
        for (j = 0; j < i; j++) SSF_ASSERT(conns[j] != conns[i]);
    }

    /* No free slot */
    _SSFHTTPCUTOpts(&opts, "example.com", SSF_HTTPC_CONFIG_MAX_CONNS);
    extra = (SSFHTTPCConn_t *)&opts;
    SSF_ASSERT(SSFHTTPCOpen(&opts, &extra) == false);
    SSF_ASSERT(extra == NULL);

    /* Closing the middle slot frees it alone; while its Close() waits it is not reused */
    i = SSF_HTTPC_CONFIG_MAX_CONNS / 2u;
    SSFHTTPCClose(conns[i]);
#if SSF_CONFIG_ENABLE_THREAD_SUPPORT == 1
    SSF_ASSERT(SSFHTTPCOpen(&opts, &extra) == false);
#endif
    _SSFHTTPCUTDrain();
    for (j = 0; j < SSF_HTTPC_CONFIG_MAX_CONNS; j++)
    {
        if (j != i) SSF_ASSERT(SSFHTTPCGetState(conns[j]) == SSF_HTTPC_STATE_IDLE);
    }
    SSF_ASSERT(SSFHTTPCOpen(&opts, &extra));
    SSF_ASSERT(extra == conns[i]);
    conns[i] = extra;

    /* Close them all, in reverse; the table is empty again */
    for (i = SSF_HTTPC_CONFIG_MAX_CONNS; i > 0u; i--) SSFHTTPCClose(conns[i - 1u]);
    _SSFHTTPCUTDrain();
    for (i = 0; i < SSF_HTTPC_CONFIG_MAX_CONNS; i++)
    {
        _SSFHTTPCUTOpts(&opts, "example.com", i);
        SSF_ASSERT(SSFHTTPCOpen(&opts, &conns[i]));
    }
    SSFHTTPCDeInit();
}

/* --------------------------------------------------------------------------------------------- */
/* Checks host and tx buffer validation, and default ports.                                      */
/* --------------------------------------------------------------------------------------------- */
static void _SSFHTTPCUTValidate(void)
{
    static const char *goodHosts[] = { "example.com", "a", "192.0.2.16", "x-y_z~w.example" };
    static const char *badHosts[] = { "[::1]", "::1", "a b", "a/b", "a:80", "h\x80" };
    static const SSFTLSCTrustStore_t trust = { NULL, NULL, 0 };
    static char longHost[SSF_HTTPC_CONFIG_MAX_HOST_SIZE + 1u];
    SSFHTTPCTLSOpts_t tls;
    SSFHTTPCConnOpts_t opts;
    SSFHTTPCConn_t *conn;
    size_t i;
    uint32_t minTx;

    SSFHTTPCInit();
    for (i = 0; i < (sizeof(goodHosts) / sizeof(goodHosts[0])); i++)
    {
        _SSFHTTPCUTOpts(&opts, goodHosts[i], 0);
        SSF_ASSERT(SSFHTTPCOpen(&opts, &conn));
        SSF_ASSERT(strcmp(conn->opts.host, goodHosts[i]) == 0);
        SSF_ASSERT(conn->opts.host != goodHosts[i]);
        SSFHTTPCClose(conn);
        _SSFHTTPCUTDrain();
    }
    for (i = 0; i < (sizeof(badHosts) / sizeof(badHosts[0])); i++)
    {
        _SSFHTTPCUTOpts(&opts, badHosts[i], 0);
        conn = (SSFHTTPCConn_t *)&opts;
        SSF_ASSERT(SSFHTTPCOpen(&opts, &conn) == false);
        SSF_ASSERT(conn == NULL);
    }

    /* The longest host that fits SSF_HTTPC_CONFIG_MAX_HOST_SIZE, and one byte more */
    memset(longHost, 'h', sizeof(longHost));
    longHost[SSF_HTTPC_CONFIG_MAX_HOST_SIZE - 1u] = '\0';
    _SSFHTTPCUTOpts(&opts, longHost, 0);
    opts.txBufSize = 2u * SSF_HTTPC_CONFIG_MAX_HOST_SIZE;
    SSF_ASSERT(SSFHTTPCOpen(&opts, &conn));
    SSFHTTPCClose(conn);
    _SSFHTTPCUTDrain();
    longHost[SSF_HTTPC_CONFIG_MAX_HOST_SIZE - 1u] = 'h';
    longHost[SSF_HTTPC_CONFIG_MAX_HOST_SIZE] = '\0';
    SSF_ASSERT(SSFHTTPCOpen(&opts, &conn) == false);

    /* A tx buffer that holds the shortest request head exactly, and one byte less */
    longHost[200] = '\0';
    _SSFHTTPCUTOpts(&opts, longHost, 0);
    minTx = (uint32_t)(sizeof("GET / HTTP/1.1\r\nHost: \r\n") - 1u) + 200u;
    opts.txBufSize = minTx;
    SSF_ASSERT(SSFHTTPCOpen(&opts, &conn));
    SSFHTTPCClose(conn);
    _SSFHTTPCUTDrain();
    opts.txBufSize = minTx - 1u;
    SSF_ASSERT(SSFHTTPCOpen(&opts, &conn) == false);

    /* Default ports by scheme (RFC 9110 4.2.1, 4.2.2), an explicit port kept */
    memset(&tls, 0, sizeof(tls));
    tls.trust = &trust;
    _SSFHTTPCUTOpts(&opts, "example.com", 0);
    SSF_ASSERT(SSFHTTPCOpen(&opts, &conn) && (conn->port == 80u) && (conn->tls == NULL));
    SSFHTTPCClose(conn);
    _SSFHTTPCUTDrain();
    opts.tlsOpt = &tls;
    SSF_ASSERT(SSFHTTPCOpen(&opts, &conn) && (conn->port == 443u) && (conn->tls != NULL));
    SSFHTTPCClose(conn);
    _SSFHTTPCUTDrain();
    opts.portOpt = 8443u;
    SSF_ASSERT(SSFHTTPCOpen(&opts, &conn) && (conn->port == 8443u));
    SSFHTTPCClose(conn);
    _SSFHTTPCUTDrain();
    SSFHTTPCDeInit();
}

/* --------------------------------------------------------------------------------------------- */
/* Checks the heap block layout, allocation failure, and that nothing leaks.                     */
/* --------------------------------------------------------------------------------------------- */
static void _SSFHTTPCUTMemory(void)
{
    static const SSFTLSCTrustStore_t trust = { NULL, NULL, 0 };
    SSFHTTPCTLSOpts_t tls;
    SSFHTTPCConnOpts_t opts;
    SSFHTTPCConn_t *conn;
    SSFHTTPCConn_t *conns[SSF_HTTPC_CONFIG_MAX_CONNS];
    uint32_t allocs = _SSFHTTPCAllocCountForTest;
    uint32_t frees = _SSFHTTPCFreeCountForTest;
    uint32_t round;
    uint32_t i;

    memset(&tls, 0, sizeof(tls));
    tls.trust = &trust;
    SSFHTTPCInit();

    /* Plain: [tx][rx][host]; TLS: [session][tx][rx][host] */
    _SSFHTTPCUTOpts(&opts, "example.com", 0);
    SSF_ASSERT(SSFHTTPCOpen(&opts, &conn));
    SSF_ASSERT(conn->txBuf == (uint8_t *)conn->block);
    SSF_ASSERT(conn->rxBuf == (conn->txBuf + opts.txBufSize));
    SSF_ASSERT((const uint8_t *)conn->opts.host == (conn->rxBuf + opts.rxBufSize));
    SSFHTTPCClose(conn);
    _SSFHTTPCUTDrain();
    opts.tlsOpt = &tls;
    SSF_ASSERT(SSFHTTPCOpen(&opts, &conn));
    SSF_ASSERT((void *)conn->tls == conn->block);
    SSF_ASSERT(conn->txBuf == ((uint8_t *)conn->block + sizeof(SSFTLSCSession_t)));
    SSF_ASSERT(conn->rxBuf == (conn->txBuf + opts.txBufSize));
    SSF_ASSERT((const uint8_t *)conn->opts.host == (conn->rxBuf + opts.rxBufSize));
    SSFHTTPCClose(conn);
    _SSFHTTPCUTDrain();

    /* An allocation that fails: false, and the slot stays free */
    _SSFHTTPCAllocFailForTest = true;
    conn = (SSFHTTPCConn_t *)&opts;
    SSF_ASSERT(SSFHTTPCOpen(&opts, &conn) == false);
    SSF_ASSERT((conn == NULL) && (_SSFHTTPCAllocFailForTest == false));
    for (i = 0; i < SSF_HTTPC_CONFIG_MAX_CONNS; i++)
    {
        _SSFHTTPCUTOpts(&opts, "example.com", i);
        SSF_ASSERT(SSFHTTPCOpen(&opts, &conns[i]));
    }

    /* DeInit with every slot open frees them all */
    SSFHTTPCDeInit();
    SSF_ASSERT((_SSFHTTPCAllocCountForTest - allocs) == (_SSFHTTPCFreeCountForTest - frees));

    /* Fill and drain, several times, through Init after DeInit */
    for (round = 0; round < 3u; round++)
    {
        SSFHTTPCInit();
        for (i = 0; i < SSF_HTTPC_CONFIG_MAX_CONNS; i++)
        {
            _SSFHTTPCUTOpts(&opts, "example.com", i);
            if ((i & 1u) != 0u) opts.tlsOpt = &tls;
            SSF_ASSERT(SSFHTTPCOpen(&opts, &conns[i]));
        }
        for (i = 0; i < SSF_HTTPC_CONFIG_MAX_CONNS; i++) SSFHTTPCClose(conns[i]);
        _SSFHTTPCUTDrain();
        SSFHTTPCDeInit();
    }
    SSF_ASSERT((_SSFHTTPCAllocCountForTest - allocs) == (_SSFHTTPCFreeCountForTest - frees));
    SSF_ASSERT((_SSFHTTPCAllocCountForTest - allocs) ==
               (2u + SSF_HTTPC_CONFIG_MAX_CONNS + (3u * SSF_HTTPC_CONFIG_MAX_CONNS)));
}

/* Records doneFn calls */
static uint32_t _utDoneCount;
static SSFHTTPCResult_t _utDoneResult;
static uint16_t _utDoneStatus;

/* --------------------------------------------------------------------------------------------- */
/* doneFn: counts the calls and keeps the last result.                                           */
/* --------------------------------------------------------------------------------------------- */
static void _SSFHTTPCUTDone(void *ctx, SSFHTTPCConn_t *conn, SSFHTTPCResult_t result,
                            uint16_t status)
{
    (void)ctx;
    (void)conn;
    _utDoneCount++;
    _utDoneResult = result;
    _utDoneStatus = status;
}

/* --------------------------------------------------------------------------------------------- */
/* Sets *req to a GET of target with no body.                                                    */
/* --------------------------------------------------------------------------------------------- */
static void _SSFHTTPCUTReq(SSFHTTPCReq_t *req, SSFCStrIn_t methodStr, SSFCStrIn_t targetStr)
{
    SSF_REQUIRE(req != NULL);

    memset(req, 0, sizeof(*req));
    req->method = methodStr;
    req->target = targetStr;
    req->doneFn = _SSFHTTPCUTDone;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if the head of conn's request is exactly expectedStr.                            */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFHTTPCUTHeadIs(const SSFHTTPCConn_t *conn, const char *expectedStr)
{
    size_t n = strlen(expectedStr);

    return (conn->txLen == n) && (memcmp(conn->txBuf, expectedStr, n) == 0);
}

/* An expected request head for one request shape */
typedef struct
{
    const char *method;
    const char *target;
    const char *body;                    /* NULL => no bodyOpt */
    uint64_t bodyOutLen;                 /* > 0 => streamed body of this length */
    const char *head;                    /* Whole expected tx contents, head and body */
} SSFHTTPCUTHead_t;

#define SSF_HTTPC_UT_HOST "Host: example.com\r\n"
#define SSF_HTTPC_UT_AE "Accept-Encoding: identity\r\n"

static const SSFHTTPCUTHead_t _utHeads[] =
{
    { "GET", "/", NULL, 0, "GET / HTTP/1.1\r\n" SSF_HTTPC_UT_HOST SSF_HTTPC_UT_AE "\r\n" },
    { "HEAD", "/x?y=1", NULL, 0,
      "HEAD /x?y=1 HTTP/1.1\r\n" SSF_HTTPC_UT_HOST SSF_HTTPC_UT_AE "\r\n" },
    { "DELETE", "/item/7", NULL, 0,
      "DELETE /item/7 HTTP/1.1\r\n" SSF_HTTPC_UT_HOST SSF_HTTPC_UT_AE "\r\n" },
    /* RFC 9110 8.6: Content-Length for a body, and 0 for an empty one where content is meant */
    { "POST", "/p", "abc", 0,
      "POST /p HTTP/1.1\r\n" SSF_HTTPC_UT_HOST SSF_HTTPC_UT_AE "Content-Length: 3\r\n\r\nabc" },
    { "POST", "/p", "", 0,
      "POST /p HTTP/1.1\r\n" SSF_HTTPC_UT_HOST SSF_HTTPC_UT_AE "Content-Length: 0\r\n\r\n" },
    { "PUT", "/p", NULL, 0,
      "PUT /p HTTP/1.1\r\n" SSF_HTTPC_UT_HOST SSF_HTTPC_UT_AE "Content-Length: 0\r\n\r\n" },
    { "PATCH", "/p", NULL, 0,
      "PATCH /p HTTP/1.1\r\n" SSF_HTTPC_UT_HOST SSF_HTTPC_UT_AE "Content-Length: 0\r\n\r\n" },
    { "OPTIONS", "*", "{}", 0,
      "OPTIONS * HTTP/1.1\r\n" SSF_HTTPC_UT_HOST SSF_HTTPC_UT_AE "Content-Length: 2\r\n\r\n{}" },
    /* A streamed body: its length when known, chunked when not (RFC 9112 6.1, D11) */
    { "PUT", "/f", NULL, 1234u,
      "PUT /f HTTP/1.1\r\n" SSF_HTTPC_UT_HOST SSF_HTTPC_UT_AE "Content-Length: 1234\r\n\r\n" },
    { "POST", "/f", NULL, SSF_HTTPC_LEN_UNKNOWN,
      "POST /f HTTP/1.1\r\n" SSF_HTTPC_UT_HOST SSF_HTTPC_UT_AE
      "Transfer-Encoding: chunked\r\n\r\n" },
};

/* --------------------------------------------------------------------------------------------- */
/* bodyOutFn placeholder: never called in M02a.                                                  */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFHTTPCUTBodyOut(void *ctx, SSFHTTPCConn_t *conn, uint8_t *buf, size_t bufSize,
                               size_t *lenOut, bool *isEndOut)
{
    (void)ctx;
    (void)conn;
    (void)buf;
    (void)bufSize;
    *lenOut = 0;
    *isEndOut = true;
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Opens a connection over options opts and accepts req, then closes it; returns acceptance.     */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFHTTPCUTTry(const SSFHTTPCConnOpts_t *opts, const SSFHTTPCReq_t *req,
                           const char *expectedOpt)
{
    SSFHTTPCConn_t *conn;
    bool ok;

    SSF_ASSERT(SSFHTTPCOpen(opts, &conn));
    ok = SSFHTTPCRequest(conn, req);
    if (ok && (expectedOpt != NULL)) SSF_ASSERT(_SSFHTTPCUTHeadIs(conn, expectedOpt));
    if (ok == false) SSF_ASSERT(SSFHTTPCIsBusy(conn) == false);
    SSFHTTPCClose(conn);
    _SSFHTTPCUTDrain();
    return ok;
}

/* --------------------------------------------------------------------------------------------- */
/* Checks SSFHTTPCRequest(): contracts, the head it builds, refusals, and cancel on Close.       */
/* --------------------------------------------------------------------------------------------- */
static void _SSFHTTPCUTRequest(void)
{
    static const SSFTLSCTrustStore_t trust = { NULL, NULL, 0 };
    static const char *reserved[] =
    {
        "Host", "content-length", "TRANSFER-ENCODING", "Connection", "te", "Upgrade",
        "keep-alive", "Proxy-Connection", "eXpect"
    };
    SSFHTTPHdrField_t fields[3];
    SSFHTTPCTLSOpts_t tls;
    SSFHTTPCConnOpts_t opts;
    SSFHTTPCConn_t *conn;
    SSFHTTPCReq_t req;
    uint8_t body[64];
    char target[400];
    volatile size_t i;

    SSFHTTPCInit();
    _SSFHTTPCUTOpts(&opts, "example.com", 0);
    SSF_ASSERT(SSFHTTPCOpen(&opts, &conn));

    /* DBC */
    _SSFHTTPCUTReq(&req, "GET", "/");
    SSF_ASSERT_TEST((void)SSFHTTPCRequest(NULL, &req));
    SSF_ASSERT_TEST((void)SSFHTTPCRequest(conn, NULL));
    for (i = 0; i < 11u; i++)
    {
        _SSFHTTPCUTReq(&req, "GET", "/");
        fields[0].name = "A";
        fields[0].value = "b";
        switch (i)
        {
        case 0: req.method = NULL; break;
        case 1: req.target = NULL; break;
        case 2: req.doneFn = NULL; break;
        case 3: req.fieldCount = 1u; break;
        case 4: req.fieldsOpt = fields; break;
        case 5: req.bodyLen = 1u; break;
        case 6: req.bodyOpt = body; req.bodyLen = 1u; req.bodyOutFnOpt = _SSFHTTPCUTBodyOut;
                req.bodyOutLen = 1u; break;
        case 7: req.bodyOutLen = 5u; break;
        case 8: req.bodyOutFnOpt = _SSFHTTPCUTBodyOut; break;
        case 9: fields[0].name = NULL; req.fieldsOpt = fields; req.fieldCount = 1u; break;
        default: fields[0].value = NULL; req.fieldsOpt = fields; req.fieldCount = 1u; break;
        }
        SSF_ASSERT_TEST((void)SSFHTTPCRequest(conn, &req));
    }
    SSF_ASSERT(_utDoneCount == 0u);
    SSFHTTPCClose(conn);
    _SSFHTTPCUTReq(&req, "GET", "/");
    SSF_ASSERT_TEST((void)SSFHTTPCRequest(conn, &req));
    _SSFHTTPCUTDrain();

    /* Exact heads for each method and body shape */
    for (i = 0; i < (sizeof(_utHeads) / sizeof(_utHeads[0])); i++)
    {
        _SSFHTTPCUTReq(&req, _utHeads[i].method, _utHeads[i].target);
        if (_utHeads[i].body != NULL)
        {
            req.bodyOpt = (const uint8_t *)_utHeads[i].body;
            req.bodyLen = strlen(_utHeads[i].body);
        }
        if (_utHeads[i].bodyOutLen > 0u)
        {
            req.bodyOutFnOpt = _SSFHTTPCUTBodyOut;
            req.bodyOutLen = _utHeads[i].bodyOutLen;
        }
        SSF_ASSERT(_SSFHTTPCUTTry(&opts, &req, _utHeads[i].head));
    }

    /* Host: the scheme's default port left out (RFC 9110 7.2), any other written */
    memset(&tls, 0, sizeof(tls));
    tls.trust = &trust;
    _SSFHTTPCUTReq(&req, "GET", "/");
    opts.portOpt = 8080u;
    SSF_ASSERT(_SSFHTTPCUTTry(&opts, &req, "GET / HTTP/1.1\r\nHost: example.com:8080\r\n"
                                          SSF_HTTPC_UT_AE "\r\n"));
    opts.portOpt = 443u;
    SSF_ASSERT(_SSFHTTPCUTTry(&opts, &req, "GET / HTTP/1.1\r\nHost: example.com:443\r\n"
                                          SSF_HTTPC_UT_AE "\r\n"));
    opts.tlsOpt = &tls;
    SSF_ASSERT(_SSFHTTPCUTTry(&opts, &req, "GET / HTTP/1.1\r\nHost: example.com\r\n"
                                          SSF_HTTPC_UT_AE "\r\n"));
    opts.portOpt = 80u;
    SSF_ASSERT(_SSFHTTPCUTTry(&opts, &req, "GET / HTTP/1.1\r\nHost: example.com:80\r\n"
                                          SSF_HTTPC_UT_AE "\r\n"));
    opts.portOpt = 0;
    opts.tlsOpt = NULL;

    /* User-Agent, app fields in order, the app's own Accept-Encoding, Connection: close */
    opts.userAgentOpt = "ssf/1";
    fields[0].name = "Accept";
    fields[0].value = "application/json";
    fields[1].name = "accept-encoding";
    fields[1].value = "gzip";
    fields[2].name = "X-Empty";
    fields[2].value = "";
    _SSFHTTPCUTReq(&req, "GET", "/a");
    req.fieldsOpt = fields;
    req.fieldCount = 3u;
    SSF_ASSERT(_SSFHTTPCUTTry(&opts, &req, "GET /a HTTP/1.1\r\n" SSF_HTTPC_UT_HOST
                                          "User-Agent: ssf/1\r\nAccept: application/json\r\n"
                                          "accept-encoding: gzip\r\nX-Empty: \r\n\r\n"));
    opts.userAgentOpt = NULL;
    opts.keepAliveIdle = 0;
    _SSFHTTPCUTReq(&req, "GET", "/");
    SSF_ASSERT(_SSFHTTPCUTTry(&opts, &req, "GET / HTTP/1.1\r\n" SSF_HTTPC_UT_HOST SSF_HTTPC_UT_AE
                                          "Connection: close\r\n\r\n"));
    opts.keepAliveIdle = SSF_TICKS_PER_SEC;

    /* Reserved field names, in any case, are refused */
    for (i = 0; i < (sizeof(reserved) / sizeof(reserved[0])); i++)
    {
        fields[0].name = reserved[i];
        fields[0].value = "x";
        _SSFHTTPCUTReq(&req, "GET", "/");
        req.fieldsOpt = fields;
        req.fieldCount = 1u;
        SSF_ASSERT(_SSFHTTPCUTTry(&opts, &req, NULL) == false);
    }

    /* What the head builder refuses: a bad name, value, method, target, or User-Agent */
    fields[0].name = "A B";
    fields[0].value = "x";
    req.fieldsOpt = fields;
    req.fieldCount = 1u;
    SSF_ASSERT(_SSFHTTPCUTTry(&opts, &req, NULL) == false);
    fields[0].name = "A";
    fields[0].value = "x\r\nInjected: 1";
    SSF_ASSERT(_SSFHTTPCUTTry(&opts, &req, NULL) == false);
    _SSFHTTPCUTReq(&req, "G T", "/");
    SSF_ASSERT(_SSFHTTPCUTTry(&opts, &req, NULL) == false);
    _SSFHTTPCUTReq(&req, "GET", "/a b");
    SSF_ASSERT(_SSFHTTPCUTTry(&opts, &req, NULL) == false);
    _SSFHTTPCUTReq(&req, "GET", "/");
    opts.userAgentOpt = "bad\r\nagent";
    SSF_ASSERT(_SSFHTTPCUTTry(&opts, &req, NULL) == false);
    opts.userAgentOpt = NULL;

    /* A head too long for the tx buffer, at each place it can run out */
    memset(target, 'a', sizeof(target));
    target[0] = '/';
    target[220] = '\0';
    _SSFHTTPCUTReq(&req, "GET", target);
    for (i = 0; i < 16u; i++)
    {
        opts.userAgentOpt = (i & 1u) ? "ssf/1" : NULL;
        opts.keepAliveIdle = (i & 2u) ? 0 : SSF_TICKS_PER_SEC;
        req.bodyOpt = ((i & 12u) == 4u) ? body : NULL;
        req.bodyLen = 0;
        req.bodyOutFnOpt = ((i & 8u) != 0u) ? _SSFHTTPCUTBodyOut : NULL;
        req.bodyOutLen = ((i & 12u) == 8u) ? 99999u :
                         (((i & 12u) == 12u) ? SSF_HTTPC_LEN_UNKNOWN : 0u);
        opts.txBufSize = SSF_HTTPC_CONFIG_MIN_TX_BUF_SIZE + 160u;
        while ((opts.txBufSize > SSF_HTTPC_CONFIG_MIN_TX_BUF_SIZE) &&
               _SSFHTTPCUTTry(&opts, &req, NULL))
        {
            opts.txBufSize--;
        }
    }
    opts.txBufSize = 512u;
    opts.userAgentOpt = NULL;
    opts.keepAliveIdle = SSF_TICKS_PER_SEC;
    req.bodyOutFnOpt = NULL;
    req.bodyOutLen = 0;

    /* Head plus body exactly filling the tx buffer, and one byte over */
    memset(body, 'z', sizeof(body));
    _SSFHTTPCUTReq(&req, "POST", "/p");
    req.bodyOpt = body;
    req.bodyLen = sizeof(body);
    opts.txBufSize = (uint32_t)(strlen("POST /p HTTP/1.1\r\n" SSF_HTTPC_UT_HOST SSF_HTTPC_UT_AE
                                       "Content-Length: 64\r\n\r\n") + sizeof(body));
    SSF_ASSERT(_SSFHTTPCUTTry(&opts, &req, NULL));
    opts.txBufSize--;
    SSF_ASSERT(_SSFHTTPCUTTry(&opts, &req, NULL) == false);
    opts.txBufSize = 512u;

    /* Busy: a second request is refused and the first is untouched; the app's copies are free */
    SSF_ASSERT(SSFHTTPCOpen(&opts, &conn));
    memcpy(body, "abc", 3u);
    fields[0].name = "A";
    fields[0].value = "b";
    _SSFHTTPCUTReq(&req, "POST", "/p");
    req.bodyOpt = body;
    req.bodyLen = 3u;
    req.fieldsOpt = fields;
    req.fieldCount = 1u;
    SSF_ASSERT(SSFHTTPCRequest(conn, &req));
    memcpy(body, "XYZ", 3u);
    fields[0].name = "C";
    fields[0].value = "d";
    SSF_ASSERT(SSFHTTPCRequest(conn, &req) == false);
    SSF_ASSERT(_SSFHTTPCUTHeadIs(conn, "POST /p HTTP/1.1\r\n" SSF_HTTPC_UT_HOST "A: b\r\n"
                                       SSF_HTTPC_UT_AE "Content-Length: 3\r\n\r\nabc"));
#if SSF_CONFIG_ENABLE_THREAD_SUPPORT == 1
    /* An accepted request's event not yet handled keeps DeInit waiting */
    SSF_ASSERT_TEST(SSFHTTPCDeInit());
#endif
    _SSFHTTPCUTDrain();

    /* Close ends the request cancelled, once */
    _utDoneCount = 0;
    SSFHTTPCClose(conn);
    SSF_ASSERT((_utDoneCount == 1u) && (_utDoneResult == SSF_HTTPC_RESULT_CANCELLED) &&
               (_utDoneStatus == 0u));
    _SSFHTTPCUTDrain();
    SSF_ASSERT(_utDoneCount == 1u);

    /* Retry is kept only for idempotent methods (RFC 9110 9.2.2; methods are case-sensitive) */
    {
        static const char *methods[] = { "GET", "HEAD", "PUT", "DELETE", "OPTIONS", "TRACE",
                                         "POST", "PATCH", "get", "CONNECTX" };
        for (i = 0; i < (sizeof(methods) / sizeof(methods[0])); i++)
        {
            SSF_ASSERT(SSFHTTPCOpen(&opts, &conn));
            _SSFHTTPCUTReq(&req, methods[i], "/");
            req.isRetryAllowed = true;
            SSF_ASSERT(SSFHTTPCRequest(conn, &req));
            SSF_ASSERT(conn->req.isRetryAllowed == (i < 6u));
            SSF_ASSERT((conn->req.method == NULL) && (conn->req.target == NULL));
            SSFHTTPCClose(conn);
            _SSFHTTPCUTDrain();
        }
    }

    /* DeInit ends every request cancelled, once each */
    _utDoneCount = 0;
    for (i = 0; i < SSF_HTTPC_CONFIG_MAX_CONNS; i++)
    {
        _SSFHTTPCUTOpts(&opts, "example.com", (uint32_t)i);
        SSF_ASSERT(SSFHTTPCOpen(&opts, &conn));
        _SSFHTTPCUTReq(&req, "GET", "/");
        if ((i & 1u) == 0u) SSF_ASSERT(SSFHTTPCRequest(conn, &req));
    }
    _SSFHTTPCUTDrain();
    SSFHTTPCDeInit();
    SSF_ASSERT(_utDoneCount == ((SSF_HTTPC_CONFIG_MAX_CONNS + 1u) / 2u));
    SSF_ASSERT(_utDoneResult == SSF_HTTPC_RESULT_CANCELLED);
}

/* --------------------------------------------------------------------------------------------- */
/* Runs the ssfhttpc unit tests.                                                                 */
/* --------------------------------------------------------------------------------------------- */
void SSFHTTPCUnitTest(void)
{
    SSFSMInit(SSF_SM_MAX_ACTIVE_EVENTS, SSF_SM_MAX_ACTIVE_TIMERS);
    _SSFHTTPCUTContracts();
    _SSFHTTPCUTNeedsSM();
    _SSFHTTPCUTSlots();
    _SSFHTTPCUTValidate();
    _SSFHTTPCUTMemory();
    _SSFHTTPCUTRequest();
    SSFSMDeInit();
}
#endif /* SSF_CONFIG_HTTPC_UNIT_TEST */
