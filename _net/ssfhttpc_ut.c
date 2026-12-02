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
    SSFSMDeInit();
}
#endif /* SSF_CONFIG_HTTPC_UNIT_TEST */
