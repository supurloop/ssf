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
#include <stdio.h>
#include <stdbool.h>
#include <string.h>
#include "ssfassert.h"
#include "ssfport.h"
#include "ssfsm.h"
#include "ssfhttpc.h"
#if SSF_HTTPC_CONFIG_ENABLE_TLS == 1
#include "ssftlsc_ut_client.h"

/* The client certificate and key the https checks send: P-256 when built, Ed25519 otherwise */
#if SSF_EC_CONFIG_ENABLE_P256 == 1
#define _UT_HTTPC_CLIENT_CERT _utClientP256Cert
#define _UT_HTTPC_CLIENT_KEY _utClientP256Key
#else
#define _UT_HTTPC_CLIENT_CERT _utClientEd25519Cert
#define _UT_HTTPC_CLIENT_KEY _utClientEd25519Key
#endif
#include "ssftlsc_ut_rfc8448.h"
#include "ssftlsc_ut_r8flight.h"
#endif

#if SSF_CONFIG_HTTPC_UNIT_TEST == 1

/* --------------------------------------------------------------------------------------------- */
/* Mock TCP transport: each one scripted and observed through its _utMock entry.                 */
/* --------------------------------------------------------------------------------------------- */
/* The host the tests connect to; one character when the host limit is too small (host2) */
#if SSF_HTTPC_CONFIG_MAX_HOST_SIZE >= 12
#define SSF_HTTPC_UT_HOSTNAME "example.com"
#else
#define SSF_HTTPC_UT_HOSTNAME "e"
#endif

/* Wall-clock tests on a loaded host run in soft mode and retry if the host stalled (HTTPC-V03) */
#define SSF_HTTPC_UT_STALL (10u)
#define SSF_HTTPC_UT_TRIES (10u)

/* A timeout no test waits out */
#define SSF_HTTPC_UT_LONG (60u * SSF_TICKS_PER_SEC)

/* T8's slow-progress cases: a byte every SLOW_GAP ticks, longer than SLOW_IDLE in all */
#define SSF_HTTPC_UT_SLOW_IDLE (300u)
#define SSF_HTTPC_UT_SLOW_GAP (15u)
#define SSF_HTTPC_UT_SLOW_BODY "xxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"

/* _SSFHTTPCUTTotal T2: a deadline of T2_TOTAL, T2_PHASE spent connecting and awaiting the head */
#define SSF_HTTPC_UT_T2_TOTAL (300u)
#define SSF_HTTPC_UT_T2_PHASE (120u)

/* Soft mode, the gaps between pumps, and the active clock */
static bool _utIsSoft;
static uint32_t _utSoftLine;
static SSFPortTick_t _utLastPump;
static SSFPortTick_t _utMaxGap;
static SSFPortTick_t _utStalled;

/* Asserts x, or in soft mode records the first line where x is false */
#define SSF_HTTPC_UT_CHECK(x) do { \
    if (_utIsSoft) { if (!(x) && (_utSoftLine == 0u)) _utSoftLine = (uint32_t)__LINE__; } \
    else SSF_ASSERT(x); } while (0)

/* What a mock delivers: MAX_INTERIM + 1 interim heads and a final head, at least 2048 bytes */
#define SSF_HTTPC_UT_IN_INTERIMS (((uint32_t)SSF_HTTPC_CONFIG_MAX_INTERIM + 2u) * 26u)
#define SSF_HTTPC_UT_IN_SIZE ((SSF_HTTPC_UT_IN_INTERIMS > 2048u) ? SSF_HTTPC_UT_IN_INTERIMS : 2048u)
#define SSF_HTTPC_UT_TAKE_ALL ((size_t)0xFFFFFFFFu)  /* A send step that takes all it is offered */
#define SSF_HTTPC_UT_OVER ((size_t)0xFFFFFFFEu)      /* A send step claiming one byte too many */

/* One send() step: its result, and for SUCCESS the most bytes it takes */
typedef struct
{
    SSFNetIOResult_t r;
    size_t take;
} SSFHTTPCUTSendStep_t;

typedef struct
{
    bool isOpenRefused;                  /* open() returns false */
    bool isOpenRefusedOnce;              /* The next open() returns false, later ones true */
    const SSFNetIOResult_t *pollSeqOpt;  /* pollOpen() results; NULL => WANT_READ; last repeats */
    size_t pollSeqLen;
    size_t pollPos;
    uint32_t openCount;
    uint32_t pollCount;
    uint32_t closeCount;
    char host[SSF_HTTPC_CONFIG_MAX_HOST_SIZE];
    uint16_t port;
    const SSFHTTPCUTSendStep_t *sendSeqOpt; /* send() steps; NULL => take all; last repeats */
    size_t sendSeqLen;
    size_t sendPos;
    uint32_t sendCount;
    uint8_t out[4096];                   /* Everything sent */
    size_t outLen;
    uint8_t in[SSF_HTTPC_UT_IN_SIZE];    /* What recv() delivers, then WANT_READ or CLOSED */
    size_t inLen;
    size_t inPos;
    bool isInClosed;
    bool isInError;                      /* recv() returns ERROR once in is drained */
    const SSFNetIOResult_t *shutSeqOpt;  /* shutdown() results; NULL => SUCCESS; last repeats */
    size_t shutSeqLen;
    size_t shutPos;
    uint32_t shutCount;
    uint8_t fill;                        /* Non-zero: recv() delivers this byte once drained */
    size_t outAtClose;                   /* outLen at the last close() */
    size_t recvCap;                      /* 0 => no cap: most bytes one recv() delivers */
    bool isRecvOver;                     /* recv() claims one byte more than its room */
    SSFNetIOResult_t recvStall;          /* If SUCCESS or WANT_*: the next recv() returns it, 0 */
    bool isRecvStall;
    uint32_t recvCount;
} SSFHTTPCUTMock_t;

static SSFNetTransport_t _utTcp[SSF_HTTPC_CONFIG_MAX_CONNS + 1u];
static SSFHTTPCUTMock_t _utMock[SSF_HTTPC_CONFIG_MAX_CONNS + 1u];

/* --------------------------------------------------------------------------------------------- */
/* Returns the script of mock transport t.                                                       */
/* --------------------------------------------------------------------------------------------- */
static SSFHTTPCUTMock_t *_SSFHTTPCUTMockOf(const SSFNetTransport_t *t)
{
    size_t i = (size_t)(t - _utTcp);

    SSF_REQUIRE(t != NULL);

    SSF_ASSERT(i < (sizeof(_utTcp) / sizeof(_utTcp[0])));
    return &_utMock[i];
}

static bool _SSFHTTPCUTOpen(SSFNetTransport_t *t, SSFCStrIn_t hostStr, size_t hostSize,
                            uint16_t port)
{
    SSFHTTPCUTMock_t *m = _SSFHTTPCUTMockOf(t);
    size_t len;

    SSF_REQUIRE(t != NULL);
    SSF_REQUIRE(hostStr != NULL);

    len = strlen(hostStr);
    SSF_ASSERT((len < hostSize) && (len < sizeof(m->host)));
    memcpy(m->host, hostStr, len + 1u);
    m->port = port;
    m->openCount++;
    /* Is this open to be refused? */
    if (m->isOpenRefusedOnce)
    {
        /* Yes, once */
        m->isOpenRefusedOnce = false;
        return false;
    }
    return (m->isOpenRefused == false);
}

static SSFNetIOResult_t _SSFHTTPCUTPollOpen(SSFNetTransport_t *t)
{
    SSFHTTPCUTMock_t *m = _SSFHTTPCUTMockOf(t);
    SSFNetIOResult_t r;

    SSF_REQUIRE(t != NULL);

    m->pollCount++;
    if (m->pollSeqOpt == NULL) return SSF_NET_IO_WANT_READ;
    r = m->pollSeqOpt[m->pollPos];
    if ((m->pollPos + 1u) < m->pollSeqLen) m->pollPos++;
    return r;
}

static SSFNetIOResult_t _SSFHTTPCUTSend(SSFNetTransport_t *t, const uint8_t *buf, size_t bufLen,
                                        size_t *sentOut)
{
    SSFHTTPCUTMock_t *m = _SSFHTTPCUTMockOf(t);
    SSFHTTPCUTSendStep_t step = { SSF_NET_IO_SUCCESS, SSF_HTTPC_UT_TAKE_ALL };
    size_t n = bufLen;

    SSF_REQUIRE(t != NULL);
    SSF_REQUIRE(buf != NULL);
    SSF_REQUIRE(sentOut != NULL);

    m->sendCount++;
    *sentOut = 0;
    /* Is there a scripted send sequence? */
    if (m->sendSeqOpt != NULL)
    {
        /* Yes, the next step, the last repeated */
        step = m->sendSeqOpt[m->sendPos];
        if ((m->sendPos + 1u) < m->sendSeqLen) m->sendPos++;
    }
    if (step.r != SSF_NET_IO_SUCCESS) return step.r;
    if (step.take < n) n = step.take;
    SSF_ASSERT(n <= (sizeof(m->out) - m->outLen));
    memcpy(&m->out[m->outLen], buf, n);
    m->outLen += n;
    *sentOut = (step.take == SSF_HTTPC_UT_OVER) ? (bufLen + 1u) : n;
    return SSF_NET_IO_SUCCESS;
}

static SSFNetIOResult_t _SSFHTTPCUTRecv(SSFNetTransport_t *t, uint8_t *buf, size_t bufSize,
                                        size_t *gotOut)
{
    SSFHTTPCUTMock_t *m = _SSFHTTPCUTMockOf(t);
    size_t n = m->inLen - m->inPos;

    SSF_REQUIRE(t != NULL);
    SSF_REQUIRE(buf != NULL);
    SSF_REQUIRE(gotOut != NULL);

    m->recvCount++;
    *gotOut = 0;
    /* Is a stall result due? */
    if (m->isRecvStall)
    {
        /* Yes, once */
        m->isRecvStall = false;
        return m->recvStall;
    }
    if ((m->recvCap > 0u) && (bufSize > m->recvCap)) bufSize = m->recvCap;
    /* Out of input, with a fill byte set? */
    if ((n == 0u) && (m->fill != 0u))
    {
        /* Yes, the buffer filled with it */
        memset(buf, m->fill, bufSize);
        *gotOut = bufSize;
        return SSF_NET_IO_SUCCESS;
    }
    /* Out of input? */
    if (n == 0u)
    {
        /* Yes, an error, a close or nothing yet */
        if (m->isInError) return SSF_NET_IO_ERROR;
        return m->isInClosed ? SSF_NET_IO_CLOSED : SSF_NET_IO_WANT_READ;
    }
    if (n > bufSize) n = bufSize;
    memcpy(buf, &m->in[m->inPos], n);
    m->inPos += n;
    *gotOut = m->isRecvOver ? (bufSize + 1u) : n;
    return SSF_NET_IO_SUCCESS;
}

static SSFNetIOResult_t _SSFHTTPCUTShutdown(SSFNetTransport_t *t)
{
    SSFHTTPCUTMock_t *m = _SSFHTTPCUTMockOf(t);
    SSFNetIOResult_t r;

    SSF_REQUIRE(t != NULL);

    m->shutCount++;
    if (m->shutSeqOpt == NULL) return SSF_NET_IO_SUCCESS;
    r = m->shutSeqOpt[m->shutPos];
    if ((m->shutPos + 1u) < m->shutSeqLen) m->shutPos++;
    return r;
}

static void _SSFHTTPCUTClose(SSFNetTransport_t *t)
{
    SSF_REQUIRE(t != NULL);

    _SSFHTTPCUTMockOf(t)->closeCount++;
    _SSFHTTPCUTMockOf(t)->outAtClose = _SSFHTTPCUTMockOf(t)->outLen;
}

/* --------------------------------------------------------------------------------------------- */
/* Appends len bytes to what mock transport i delivers.                                          */
/* --------------------------------------------------------------------------------------------- */
static void _SSFHTTPCUTMockIn(uint32_t i, const void *bytes, size_t len)
{
    SSF_REQUIRE(bytes != NULL);

    SSF_ASSERT(len <= (sizeof(_utMock[i].in) - _utMock[i].inLen));
    memcpy(&_utMock[i].in[_utMock[i].inLen], bytes, len);
    _utMock[i].inLen += len;
}

/* --------------------------------------------------------------------------------------------- */
/* Sets *opts to valid plaintext options for host over mock transport i.                         */
/* --------------------------------------------------------------------------------------------- */
static void _SSFHTTPCUTOpts(SSFHTTPCConnOpts_t *opts, SSFCStrIn_t hostStr, uint32_t i)
{
    SSF_REQUIRE(hostStr != NULL);
    SSF_REQUIRE(opts != NULL);
    SSF_REQUIRE(i < (sizeof(_utTcp) / sizeof(_utTcp[0])));

    _utTcp[i].open = _SSFHTTPCUTOpen;
    _utTcp[i].pollOpen = _SSFHTTPCUTPollOpen;
    _utTcp[i].send = _SSFHTTPCUTSend;
    _utTcp[i].recv = _SSFHTTPCUTRecv;
    _utTcp[i].shutdown = _SSFHTTPCUTShutdown;
    _utTcp[i].close = _SSFHTTPCUTClose;
    memset(&_utMock[i], 0, sizeof(_utMock[i]));
    memset(opts, 0, sizeof(*opts));
    opts->host = hostStr;
    opts->tcp = &_utTcp[i];
    opts->txBufSize = 512u;
    opts->rxBufSize = 1024u;
    opts->connectTimeout = SSF_HTTPC_UT_LONG;
    opts->responseTimeout = SSF_HTTPC_UT_LONG;
    opts->idleTimeout = SSF_HTTPC_UT_LONG;
    opts->keepAliveIdle = SSF_HTTPC_UT_LONG;
}

/* --------------------------------------------------------------------------------------------- */
/* Lets ssfsm handle queued events; without thread support Close() is handled at once.           */
/* --------------------------------------------------------------------------------------------- */
static bool _utIsDrainHeld;              /* Leave graceful closes running (the CLOSING tests) */

static void _SSFHTTPCUTDrain(void)
{
    uint32_t i;
    uint32_t k;
    bool isClosing = true;

    (void)SSFSMTask(NULL);

    /* Graceful closes (HTTPC-M10) end after the pump runs shutdown(): finish them */
    for (k = 0; (k < 10u) && isClosing && (_utIsDrainHeld == false); k++)
    {
        isClosing = false;
        for (i = 0; i < SSF_HTTPC_CONFIG_MAX_CONNS; i++)
        {
            /* Is this slot open and closing? */
            if ((_SSFHTTPCSlotForTest(i)->magic != 0u) &&
                (_SSFHTTPCSlotForTest(i)->state == SSF_HTTPC_STATE_CLOSING))
            {
                /* Yes */
                isClosing = true;
            }
        }
        /* Is any slot still closing? */
        if (isClosing)
        {
            /* Yes, pump it on */
            (void)SSFHTTPCTask(NULL);
            (void)SSFSMTask(NULL);
        }
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Checks Init / DeInit tracking and every contract check of the M01 interface.                  */
/* --------------------------------------------------------------------------------------------- */
static void _SSFHTTPCUTContracts(void)
{
    static const SSFTLSRecTrustStore_t trust = { NULL, NULL, 0 };
    SSFHTTPCTLSOpts_t tls;
    SSFHTTPCConnOpts_t opts;
    SSFHTTPCConnOpts_t bad;
    SSFHTTPCConn_t *conn;
    SSFHTTPCConn_t *other;
    SSFPortTick_t next = 5u;
    volatile uint32_t f;

    /* Not initialized */
    _SSFHTTPCUTOpts(&opts, SSF_HTTPC_UT_HOSTNAME, 0);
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
#if SSF_HTTPC_CONFIG_ENABLE_TLS == 0
    /* TLS compiled out: any tlsOpt, even a valid one, is a contract failure */
    tls.traceCtxOpt = NULL;
    SSF_ASSERT_TEST((void)SSFHTTPCOpen(&bad, &conn));
#endif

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
    /* Is there a second slot? */
    if (SSF_HTTPC_CONFIG_MAX_CONNS > 1u)
    {
        /* Yes, an unopened slot is refused */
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
        _SSFHTTPCUTOpts(&opts, SSF_HTTPC_UT_HOSTNAME, i);
        SSF_ASSERT(SSFHTTPCOpen(&opts, &conns[i]));
        SSF_ASSERT(SSFHTTPCGetState(conns[i]) == SSF_HTTPC_STATE_IDLE);
        SSF_ASSERT(SSFHTTPCIsBusy(conns[i]) == false);
        for (j = 0; j < i; j++) SSF_ASSERT(conns[j] != conns[i]);
    }

    /* No free slot */
    _SSFHTTPCUTOpts(&opts, SSF_HTTPC_UT_HOSTNAME, SSF_HTTPC_CONFIG_MAX_CONNS);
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
        _SSFHTTPCUTOpts(&opts, SSF_HTTPC_UT_HOSTNAME, i);
        SSF_ASSERT(SSFHTTPCOpen(&opts, &conns[i]));
    }
    SSFHTTPCDeInit();
}

/* --------------------------------------------------------------------------------------------- */
/* Checks host and tx buffer validation, and default ports.                                      */
/* --------------------------------------------------------------------------------------------- */
static void _SSFHTTPCUTValidate(void)
{
    static const char *goodHosts[] = { SSF_HTTPC_UT_HOSTNAME, "a", "192.0.2.16",
                                       "x-y_z~w.example" };
    static const char *badHosts[] = { "[::1]", "::1", "a b", "a/b", "a:80", "h\x80" };
    static const SSFTLSRecTrustStore_t trust = { NULL, NULL, 0 };
    static char longHost[SSF_HTTPC_CONFIG_MAX_HOST_SIZE + 1u];
    SSFHTTPCTLSOpts_t tls;
    SSFHTTPCConnOpts_t opts;
    SSFHTTPCConn_t *conn;
    size_t i;
    uint32_t minTx;

    SSFHTTPCInit();
    for (i = 0; i < (sizeof(goodHosts) / sizeof(goodHosts[0])); i++)
    {
        /* Only the hosts SSF_HTTPC_CONFIG_MAX_HOST_SIZE takes; the limit is tested below */
        if (strlen(goodHosts[i]) >= SSF_HTTPC_CONFIG_MAX_HOST_SIZE) continue;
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
    opts.txBufSize = SSF_HTTPC_CONFIG_MIN_TX_BUF_SIZE + (2u * SSF_HTTPC_CONFIG_MAX_HOST_SIZE);
    SSF_ASSERT(SSFHTTPCOpen(&opts, &conn));
    SSFHTTPCClose(conn);
    _SSFHTTPCUTDrain();
    longHost[SSF_HTTPC_CONFIG_MAX_HOST_SIZE - 1u] = 'h';
    longHost[SSF_HTTPC_CONFIG_MAX_HOST_SIZE] = '\0';
    SSF_ASSERT(SSFHTTPCOpen(&opts, &conn) == false);

    /* A tx buffer holding the shortest head (200-byte host) exactly, and one byte less? */
    if (SSF_HTTPC_CONFIG_MAX_HOST_SIZE > 200u)
    {
        /* Yes */
        longHost[200] = '\0';
        _SSFHTTPCUTOpts(&opts, longHost, 0);
        minTx = (uint32_t)(sizeof("GET / HTTP/1.1\r\nHost: \r\n") - 1u) + 200u;
        opts.txBufSize = minTx;
        SSF_ASSERT(SSFHTTPCOpen(&opts, &conn));
        SSFHTTPCClose(conn);
        _SSFHTTPCUTDrain();
        opts.txBufSize = minTx - 1u;
        SSF_ASSERT(SSFHTTPCOpen(&opts, &conn) == false);
    }

    /* Default ports by scheme (RFC 9110 4.2.1, 4.2.2), an explicit port kept */
    memset(&tls, 0, sizeof(tls));
    tls.trust = &trust;
    _SSFHTTPCUTOpts(&opts, SSF_HTTPC_UT_HOSTNAME, 0);
    SSF_ASSERT(SSFHTTPCOpen(&opts, &conn) && (conn->port == 80u) && (conn->tls == NULL));
    SSFHTTPCClose(conn);
    _SSFHTTPCUTDrain();
#if SSF_HTTPC_CONFIG_ENABLE_TLS == 1
    opts.tlsOpt = &tls;
    SSF_ASSERT(SSFHTTPCOpen(&opts, &conn) && (conn->port == 443u) && (conn->tls != NULL));
    SSFHTTPCClose(conn);
    _SSFHTTPCUTDrain();
#endif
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
    static const SSFTLSRecTrustStore_t trust = { NULL, NULL, 0 };
    SSFHTTPCTLSOpts_t tls;
    SSFHTTPCConnOpts_t opts;
    SSFHTTPCConn_t *conn;
    SSFHTTPCConn_t *conns[SSF_HTTPC_CONFIG_MAX_CONNS];
    uint32_t allocs = _ssfhttpcAllocCountForTest;
    uint32_t frees = _ssfhttpcFreeCountForTest;
    uint32_t round;
    uint32_t i;

    memset(&tls, 0, sizeof(tls));
    tls.trust = &trust;
    SSFHTTPCInit();

    /* Plain: [tx][rx][host]; TLS: [session][tx][rx][host] */
    _SSFHTTPCUTOpts(&opts, SSF_HTTPC_UT_HOSTNAME, 0);
    SSF_ASSERT(SSFHTTPCOpen(&opts, &conn));
    SSF_ASSERT(conn->txBuf == (uint8_t *)conn->block);
    SSF_ASSERT(conn->rxBuf == (conn->txBuf + opts.txBufSize));
    SSF_ASSERT((const uint8_t *)conn->opts.host == (conn->rxBuf + opts.rxBufSize));
    SSFHTTPCClose(conn);
    _SSFHTTPCUTDrain();

    /* A block that does not fit a 16-bit size_t is refused before any allocation (A07) */
    _ssfhttpcSizeMaxForTest = 0xFFFFu;
    round = _ssfhttpcAllocCountForTest;
    opts.txBufSize = 0x10200u;
    SSF_ASSERT(SSFHTTPCOpen(&opts, &conn) == false);
    SSF_ASSERT(_ssfhttpcAllocCountForTest == round);
    opts.txBufSize = 0xFFFFu - opts.rxBufSize - (uint32_t)sizeof(SSF_HTTPC_UT_HOSTNAME);
    SSF_ASSERT(SSFHTTPCOpen(&opts, &conn));
    SSFHTTPCClose(conn);
    _SSFHTTPCUTDrain();
    opts.txBufSize++;
    round = _ssfhttpcAllocCountForTest;
    SSF_ASSERT(SSFHTTPCOpen(&opts, &conn) == false);
    SSF_ASSERT(_ssfhttpcAllocCountForTest == round);
    _ssfhttpcSizeMaxForTest = (uint64_t)SIZE_MAX;
    _SSFHTTPCUTOpts(&opts, SSF_HTTPC_UT_HOSTNAME, 0);
#if SSF_HTTPC_CONFIG_ENABLE_TLS == 1
    opts.tlsOpt = &tls;
#endif
    SSF_ASSERT(SSFHTTPCOpen(&opts, &conn));
#if SSF_HTTPC_CONFIG_ENABLE_TLS == 1
    SSF_ASSERT((void *)conn->tls == conn->block);
    SSF_ASSERT(conn->txBuf == ((uint8_t *)conn->block + sizeof(SSFTLSCSession_t)));
#else
    SSF_ASSERT((conn->tls == NULL) && (conn->txBuf == (uint8_t *)conn->block));
#endif
    SSF_ASSERT(conn->rxBuf == (conn->txBuf + opts.txBufSize));
    SSF_ASSERT((const uint8_t *)conn->opts.host == (conn->rxBuf + opts.rxBufSize));
    SSFHTTPCClose(conn);
    _SSFHTTPCUTDrain();

    /* An allocation that fails: false, and the slot stays free */
    _ssfhttpcAllocFailForTest = true;
    conn = (SSFHTTPCConn_t *)&opts;
    SSF_ASSERT(SSFHTTPCOpen(&opts, &conn) == false);
    SSF_ASSERT((conn == NULL) && (_ssfhttpcAllocFailForTest == false));
    for (i = 0; i < SSF_HTTPC_CONFIG_MAX_CONNS; i++)
    {
        _SSFHTTPCUTOpts(&opts, SSF_HTTPC_UT_HOSTNAME, i);
        SSF_ASSERT(SSFHTTPCOpen(&opts, &conns[i]));
    }

    /* DeInit with every slot open frees them all */
    SSFHTTPCDeInit();
    SSF_ASSERT((_ssfhttpcAllocCountForTest - allocs) == (_ssfhttpcFreeCountForTest - frees));

    /* Fill and drain, several times, through Init after DeInit */
    for (round = 0; round < 3u; round++)
    {
        SSFHTTPCInit();
        for (i = 0; i < SSF_HTTPC_CONFIG_MAX_CONNS; i++)
        {
            _SSFHTTPCUTOpts(&opts, SSF_HTTPC_UT_HOSTNAME, i);
#if SSF_HTTPC_CONFIG_ENABLE_TLS == 1
            if ((i & 1u) != 0u) opts.tlsOpt = &tls;
#endif
            SSF_ASSERT(SSFHTTPCOpen(&opts, &conns[i]));
        }
        for (i = 0; i < SSF_HTTPC_CONFIG_MAX_CONNS; i++) SSFHTTPCClose(conns[i]);
        _SSFHTTPCUTDrain();
        SSFHTTPCDeInit();
    }
    SSF_ASSERT((_ssfhttpcAllocCountForTest - allocs) == (_ssfhttpcFreeCountForTest - frees));
    /* Plain, the 0xFFFF block (A07), TLS, then the slot rounds */
    SSF_ASSERT((_ssfhttpcAllocCountForTest - allocs) ==
               (3u + SSF_HTTPC_CONFIG_MAX_CONNS + (3u * SSF_HTTPC_CONFIG_MAX_CONNS)));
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
    SSF_REQUIRE(conn != NULL);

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
    SSF_REQUIRE(methodStr != NULL);
    SSF_REQUIRE(targetStr != NULL);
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
    size_t n;

    SSF_REQUIRE(conn != NULL);
    SSF_REQUIRE(expectedStr != NULL);

    n = strlen(expectedStr);
    return ((conn->txLen == n) && (memcmp(conn->txBuf, expectedStr, n) == 0));
}

/* An expected request head for one request shape */
typedef struct
{
    const char *method;
    const char *target;
    const char *body;                    /* NULL => no bodyOpt */
    uint64_t bodyStreamLen;                 /* > 0 => streamed body of this length */
    const char *head;                    /* Whole expected tx contents, head and body */
} SSFHTTPCUTHead_t;

#define SSF_HTTPC_UT_HOST "Host: " SSF_HTTPC_UT_HOSTNAME "\r\n"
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
    { "OPTIONS", "/", "{}", 0,
      "OPTIONS / HTTP/1.1\r\n" SSF_HTTPC_UT_HOST SSF_HTTPC_UT_AE "Content-Length: 2\r\n\r\n{}" },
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
    SSF_REQUIRE(conn != NULL);
    SSF_REQUIRE(buf != NULL);
    SSF_REQUIRE(lenOut != NULL);
    SSF_REQUIRE(isEndOut != NULL);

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

    SSF_REQUIRE(opts != NULL);
    SSF_REQUIRE(req != NULL);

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
    static const SSFTLSRecTrustStore_t trust = { NULL, NULL, 0 };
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
    _SSFHTTPCUTOpts(&opts, SSF_HTTPC_UT_HOSTNAME, 0);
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
                req.bodyStreamLen = 1u; break;
        case 7: req.bodyStreamLen = 5u; break;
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
        /* Is the body in memory? */
        if (_utHeads[i].body != NULL)
        {
            /* Yes */
            req.bodyOpt = (const uint8_t *)_utHeads[i].body;
            req.bodyLen = strlen(_utHeads[i].body);
        }
        /* Is the body streamed? */
        if (_utHeads[i].bodyStreamLen > 0u)
        {
            /* Yes */
            req.bodyOutFnOpt = _SSFHTTPCUTBodyOut;
            req.bodyStreamLen = _utHeads[i].bodyStreamLen;
        }
        SSF_ASSERT(_SSFHTTPCUTTry(&opts, &req, _utHeads[i].head));
    }

    /* Host: the scheme's default port left out (RFC 9110 7.2), any other written */
    memset(&tls, 0, sizeof(tls));
    tls.trust = &trust;
    _SSFHTTPCUTReq(&req, "GET", "/");
    opts.portOpt = 8080u;
    SSF_ASSERT(_SSFHTTPCUTTry(&opts, &req, "GET / HTTP/1.1\r\nHost: " SSF_HTTPC_UT_HOSTNAME
                                          ":8080\r\n" SSF_HTTPC_UT_AE "\r\n"));
    opts.portOpt = 443u;
    SSF_ASSERT(_SSFHTTPCUTTry(&opts, &req, "GET / HTTP/1.1\r\nHost: " SSF_HTTPC_UT_HOSTNAME
                                          ":443\r\n" SSF_HTTPC_UT_AE "\r\n"));
#if SSF_HTTPC_CONFIG_ENABLE_TLS == 1
    opts.tlsOpt = &tls;
    SSF_ASSERT(_SSFHTTPCUTTry(&opts, &req, "GET / HTTP/1.1\r\nHost: " SSF_HTTPC_UT_HOSTNAME "\r\n"
                                          SSF_HTTPC_UT_AE "\r\n"));
    opts.portOpt = 80u;
    SSF_ASSERT(_SSFHTTPCUTTry(&opts, &req, "GET / HTTP/1.1\r\nHost: " SSF_HTTPC_UT_HOSTNAME
                                          ":80\r\n" SSF_HTTPC_UT_AE "\r\n"));
#endif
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
    opts.keepAliveIdle = SSF_HTTPC_UT_LONG;

    /* Methods are case-sensitive (RFC 9110 9.1): "post" with no body carries no Content-Length */
    _SSFHTTPCUTReq(&req, "post", "/");
    SSF_ASSERT(_SSFHTTPCUTTry(&opts, &req, "post / HTTP/1.1\r\n" SSF_HTTPC_UT_HOST SSF_HTTPC_UT_AE
                                          "\r\n"));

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

    /* CONNECT and TRACE, with or without a body (RFC 9110 9.3.6, 9.3.8); case-sensitive */
    {
        static const char *refused[] = { "CONNECT", "TRACE" };
        static const char *others[] = { "connect", "trace", "CONNECTX", "TRAC", "OPTIONS" };
        uint32_t j;

        for (j = 0; j < (sizeof(refused) / sizeof(refused[0])); j++)
        {
            _SSFHTTPCUTReq(&req, refused[j], "/");
            SSF_ASSERT(_SSFHTTPCUTTry(&opts, &req, NULL) == false);
            req.bodyOpt = (const uint8_t *)"x";
            SSF_ASSERT(_SSFHTTPCUTTry(&opts, &req, NULL) == false);     /* An empty body */
            req.bodyLen = 1u;
            SSF_ASSERT(_SSFHTTPCUTTry(&opts, &req, NULL) == false);
            _SSFHTTPCUTReq(&req, refused[j], "/");
            req.bodyOutFnOpt = _SSFHTTPCUTBodyOut;
            req.bodyStreamLen = 5u;
            SSF_ASSERT(_SSFHTTPCUTTry(&opts, &req, NULL) == false);
        }
        for (j = 0; j < (sizeof(others) / sizeof(others[0])); j++)
        {
            _SSFHTTPCUTReq(&req, others[j], "/");
            SSF_ASSERT(_SSFHTTPCUTTry(&opts, &req, NULL));
        }
    }

    /* A User-Agent of the app's (any case) beside userAgentOpt's (RFC 9110 5.3); either alone */
    {
        static const char *names[] = { "User-Agent", "user-agent" };
        uint32_t j;

        for (j = 0; j < (sizeof(names) / sizeof(names[0])); j++)
        {
            _SSFHTTPCUTReq(&req, "GET", "/");
            fields[0].name = "Accept";
            fields[0].value = "a/b";
            fields[1].name = names[j];
            fields[1].value = "app/1";
            req.fieldsOpt = fields;
            req.fieldCount = 2u;
            opts.userAgentOpt = "ssf/1";
            SSF_ASSERT(_SSFHTTPCUTTry(&opts, &req, NULL) == false);
            req.fieldCount = 1u;
            SSF_ASSERT(_SSFHTTPCUTTry(&opts, &req, NULL));
            req.fieldCount = 2u;
            opts.userAgentOpt = NULL;
            SSF_ASSERT(_SSFHTTPCUTTry(&opts, &req, NULL));
        }
    }

    /* Only origin-form targets (RFC 9112 3.2.1); other forms and no leading '/' refused (A10) */
    {
        static const char *notOrigin[] = { "http://evil.example/x", "*", "evil.example:443",
                                           "x@y", "?q", "" };
        static const char *origin[] = { "/", "/p?q", "/a%20b" };
        uint32_t j;

        for (j = 0; j < (sizeof(notOrigin) / sizeof(notOrigin[0])); j++)
        {
            _SSFHTTPCUTReq(&req, "GET", notOrigin[j]);
            SSF_ASSERT(_SSFHTTPCUTTry(&opts, &req, NULL) == false);
        }
        for (j = 0; j < (sizeof(origin) / sizeof(origin[0])); j++)
        {
            _SSFHTTPCUTReq(&req, "GET", origin[j]);
            SSF_ASSERT(_SSFHTTPCUTTry(&opts, &req, NULL));
        }
    }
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
        opts.keepAliveIdle = (i & 2u) ? 0 : SSF_HTTPC_UT_LONG;
        req.bodyOpt = ((i & 12u) == 4u) ? body : NULL;
        req.bodyLen = 0;
        req.bodyOutFnOpt = ((i & 8u) != 0u) ? _SSFHTTPCUTBodyOut : NULL;
        req.bodyStreamLen = ((i & 12u) == 8u) ? 99999u :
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
    opts.keepAliveIdle = SSF_HTTPC_UT_LONG;
    req.bodyOutFnOpt = NULL;
    req.bodyStreamLen = 0;

    /* A head exactly filling the tx buffer is taken; every size that cuts its Accept-Encoding */
    /* or final empty line is refused                                                        */
    {
        uint32_t full;
        uint32_t k;

        _SSFHTTPCUTReq(&req, "GET", target);
        full = (uint32_t)(strlen("GET ") + strlen(target) +
                          strlen(" HTTP/1.1\r\n" SSF_HTTPC_UT_HOST SSF_HTTPC_UT_AE "\r\n"));
        SSF_ASSERT((full - (uint32_t)strlen(SSF_HTTPC_UT_AE "\r\n")) >
                   SSF_HTTPC_CONFIG_MIN_TX_BUF_SIZE);
        opts.txBufSize = full;
        SSF_ASSERT(_SSFHTTPCUTTry(&opts, &req, NULL));
        for (k = 1u; k <= (uint32_t)strlen(SSF_HTTPC_UT_AE "\r\n"); k++)
        {
            opts.txBufSize = full - k;
            SSF_ASSERT(_SSFHTTPCUTTry(&opts, &req, NULL) == false);
        }
        opts.txBufSize = 512u;
    }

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
        static const char *methods[] = { "GET", "HEAD", "PUT", "DELETE", "OPTIONS",
                                         "POST", "PATCH", "get", "CONNECTX" };
        for (i = 0; i < (sizeof(methods) / sizeof(methods[0])); i++)
        {
            SSF_ASSERT(SSFHTTPCOpen(&opts, &conn));
            _SSFHTTPCUTReq(&req, methods[i], "/");
            req.isRetryAllowed = true;
            SSF_ASSERT(SSFHTTPCRequest(conn, &req));
            SSF_ASSERT(conn->req.isRetryAllowed == (i < 5u));
            SSF_ASSERT((conn->req.method == NULL) && (conn->req.target == NULL));
            SSFHTTPCClose(conn);
            _SSFHTTPCUTDrain();
        }
    }

    /* DeInit ends every request cancelled, once each */
    _utDoneCount = 0;
    for (i = 0; i < SSF_HTTPC_CONFIG_MAX_CONNS; i++)
    {
        _SSFHTTPCUTOpts(&opts, SSF_HTTPC_UT_HOSTNAME, (uint32_t)i);
        SSF_ASSERT(SSFHTTPCOpen(&opts, &conn));
        _SSFHTTPCUTReq(&req, "GET", "/");
        if ((i & 1u) == 0u) SSF_ASSERT(SSFHTTPCRequest(conn, &req));
    }
    _SSFHTTPCUTDrain();
    SSFHTTPCDeInit();
    SSF_ASSERT(_utDoneCount == ((SSF_HTTPC_CONFIG_MAX_CONNS + 1u) / 2u));
    SSF_ASSERT(_utDoneResult == SSF_HTTPC_RESULT_CANCELLED);
}

/* What one connection's callbacks saw: C connected, F connect failed, X closed, D done */
typedef struct
{
    char log[16];
    size_t len;
    SSFHTTPCResult_t result;
    SSFHTTPCReason_t reason;
    SSFHTTPCState_t stateAtDone;
    bool isReRequest;                    /* doneFn requests again, once */
    bool isHeadRefused;                  /* headFn returns false */
    uint16_t status;                     /* doneFn's */
    uint32_t headCount;
    uint16_t headStatus;
    uint8_t headMinor;
    uint16_t headFieldCount;
    uint8_t body[1024];                  /* Body bytes taken, in order */
    size_t bodyLen;
    size_t takeCap;                      /* > 0: most bytes taken per offer */
    uint32_t holds;                      /* Offers to take nothing from */
    uint64_t abortAt;                    /* > 0: bodyInFn returns false at this many bytes */
    bool isOverTake;                     /* bodyInFn claims one byte more than offered */
    bool isCloseInBody;                  /* bodyInFn closes the connection, then takes all */
    bool isCloseInDone;                  /* doneFn closes the connection */
    bool isCloseInEvent;                 /* eventFn closes the connection on CLOSED */
    bool isCancelInHead;                 /* headFn cancels the request (and accepts the head) */
    bool isCancelInBody;                 /* bodyInFn cancels the request, then takes as usual */
    bool isCancelInEvent;                /* eventFn cancels the request on CONNECTED */
    bool isCancelInClosed;               /* eventFn cancels the request on CLOSED */
    bool isCancelInEnd;                  /* eventFn cancels once, on CLOSED or CONNECT_FAILED */
    bool isCloseInHead;                  /* headFn closes the connection */
    const SSFHTTPCReq_t *reqInHeadOpt;   /* headFn cancels, then requests this, once */
    bool isCancelInDone;                 /* doneFn cancels (nothing to cancel then) */
    bool cancelResult;                   /* What that Cancel() returned */
    uint8_t pend[1024];                  /* The untaken bytes a re-offer must start with */
    size_t pendLen;
    uint32_t offers;
    SSFPortTick_t doneTick;              /* When doneFn ran */
    SSFPortTick_t eventTick;             /* When eventFn last ran */
} SSFHTTPCUTRec_t;

/* U68: each callback checks Task() and DeInit() refuse to run inside it; one bit per type */
static bool _utIsReentryChecked;
static uint32_t _utReentrySeen;

/* --------------------------------------------------------------------------------------------- */
/* In a callback (bit names its type): SSFHTTPCTask() and SSFHTTPCDeInit() must assert.          */
/* --------------------------------------------------------------------------------------------- */
static void _SSFHTTPCUTNoReentry(uint32_t bit)
{
    if (_utIsReentryChecked == false) return;
    SSF_ASSERT_TEST((void)SSFHTTPCTask(NULL));
    SSF_ASSERT_TEST(SSFHTTPCDeInit());
    _utReentrySeen |= bit;
}

/* --------------------------------------------------------------------------------------------- */
/* Appends c to rec's log.                                                                       */
/* --------------------------------------------------------------------------------------------- */
static void _SSFHTTPCUTLog(SSFHTTPCUTRec_t *rec, char c)
{
    SSF_REQUIRE(rec != NULL);

    SSF_ASSERT(rec->len < (sizeof(rec->log) - 1u));
    rec->log[rec->len++] = c;
    rec->log[rec->len] = '\0';
}

/* --------------------------------------------------------------------------------------------- */
/* eventFn: logs the event and keeps its reason.                                                 */
/* --------------------------------------------------------------------------------------------- */
static void _SSFHTTPCUTRecEvent(void *ctx, SSFHTTPCConn_t *conn, SSFHTTPCEvent_t event,
                                SSFHTTPCReason_t reason)
{
    SSFHTTPCUTRec_t *rec = (SSFHTTPCUTRec_t *)ctx;

    SSF_REQUIRE(ctx != NULL);
    SSF_REQUIRE(conn != NULL);

    SSF_ASSERT(conn != NULL);
    _SSFHTTPCUTNoReentry(1u);
    _SSFHTTPCUTLog(rec, (event == SSF_HTTPC_EVENT_CONNECTED) ? 'C' :
                        ((event == SSF_HTTPC_EVENT_CONNECT_FAILED) ? 'F' : 'X'));
    rec->reason = reason;
    rec->eventTick = SSFPortGetTick64();
    if (rec->isCloseInEvent && (event == SSF_HTTPC_EVENT_CLOSED)) SSFHTTPCClose(conn);
    /* Cancel on CONNECTED, or on CLOSED, as asked? */
    if ((rec->isCancelInEvent && (event == SSF_HTTPC_EVENT_CONNECTED)) ||
        (rec->isCancelInClosed && (event == SSF_HTTPC_EVENT_CLOSED)))
    {
        /* Yes */
        rec->cancelResult = SSFHTTPCCancel(conn);
    }
    /* Cancel once on the connection's end, as asked? */
    if (rec->isCancelInEnd &&
        ((event == SSF_HTTPC_EVENT_CLOSED) || (event == SSF_HTTPC_EVENT_CONNECT_FAILED)))
    {
        /* Yes */
        rec->isCancelInEnd = false;
        rec->cancelResult = SSFHTTPCCancel(conn);
    }
}

static void _SSFHTTPCUTGet(SSFHTTPCConn_t *conn, SSFHTTPCUTRec_t *rec);
static void _SSFHTTPCUTUntilFree(const SSFHTTPCConn_t *conn);
static void _SSFHTTPCUTAgain(SSFHTTPCConn_t *conn, SSFHTTPCUTRec_t *rec, const char *methodStr);

/* --------------------------------------------------------------------------------------------- */
/* Clears what rec saw, keeping it as the connection's eventFn context.                          */
/* --------------------------------------------------------------------------------------------- */
static void _SSFHTTPCUTRecReset(SSFHTTPCUTRec_t *rec)
{
    SSF_REQUIRE(rec != NULL);

    memset(rec, 0, sizeof(*rec));
}

/* The totalTimeoutOpt of requests the tests make */
static SSFPortTick_t _utTotal;

/* The isRetryAllowed of requests _SSFHTTPCUTAgain() makes */
static bool _utRetry;

/* --------------------------------------------------------------------------------------------- */
/* doneFn: logs the end of the request, its result and the state it left.                        */
/* --------------------------------------------------------------------------------------------- */
static void _SSFHTTPCUTRecDone(void *ctx, SSFHTTPCConn_t *conn, SSFHTTPCResult_t result,
                               uint16_t status)
{
    SSFHTTPCUTRec_t *rec = (SSFHTTPCUTRec_t *)ctx;

    SSF_REQUIRE(ctx != NULL);
    SSF_REQUIRE(conn != NULL);

    _SSFHTTPCUTNoReentry(2u);
    _SSFHTTPCUTLog(rec, 'D');
    rec->doneTick = SSFPortGetTick64();
    rec->result = result;
    rec->status = status;
    if (rec->isCloseInDone) SSFHTTPCClose(conn);
    if (rec->isCancelInDone) rec->cancelResult = SSFHTTPCCancel(conn);
    rec->stateAtDone = conn->state;
    /* Request again from doneFn, as asked? */
    if (rec->isReRequest)
    {
        /* Yes, once */
        rec->isReRequest = false;
        _SSFHTTPCUTGet(conn, rec);
    }
}

/* --------------------------------------------------------------------------------------------- */
/* headFn: logs H and keeps what the head said; returns false if rec says to refuse it.          */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFHTTPCUTRecHead(void *ctx, SSFHTTPCConn_t *conn, const uint8_t *buf,
                               const SSFHTTPHdrResponse_t *resp)
{
    SSFHTTPCUTRec_t *rec = (SSFHTTPCUTRec_t *)ctx;

    SSF_REQUIRE(ctx != NULL);
    SSF_REQUIRE(conn != NULL);
    SSF_REQUIRE(buf != NULL);
    SSF_REQUIRE(resp != NULL);

    SSF_ASSERT((conn != NULL) && (buf == conn->rxBuf) && (resp != NULL));
    _SSFHTTPCUTNoReentry(4u);
    _SSFHTTPCUTLog(rec, 'H');
    rec->headCount++;
    rec->headStatus = resp->status;
    rec->headMinor = resp->versionMinor;
    rec->headFieldCount = resp->fieldCount;
    if (rec->isCancelInHead) rec->cancelResult = SSFHTTPCCancel(conn);
    if (rec->isCloseInHead) SSFHTTPCClose(conn);
    if (rec->reqInHeadOpt != NULL)
    {
        SSFHTTPCReq_t req = *rec->reqInHeadOpt;

        rec->reqInHeadOpt = NULL;
        rec->cancelResult = SSFHTTPCCancel(conn);
        SSF_ASSERT(SSFHTTPCRequest(conn, &req));
    }
    return (rec->isHeadRefused == false);
}

/* --------------------------------------------------------------------------------------------- */
/* bodyInFn: takes per rec's rules, checking every re-offer starts with the untaken bytes.       */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFHTTPCUTRecBody(void *ctx, SSFHTTPCConn_t *conn, const uint8_t *data,
                               size_t dataLen, size_t *takenOut)
{
    SSFHTTPCUTRec_t *rec = (SSFHTTPCUTRec_t *)ctx;
    size_t n = dataLen;

    SSF_REQUIRE(ctx != NULL);
    SSF_REQUIRE(conn != NULL);
    SSF_REQUIRE(data != NULL);
    SSF_REQUIRE(takenOut != NULL);

    SSF_ASSERT((conn != NULL) && (data != NULL) && (dataLen > 0u) && (takenOut != NULL));
    _SSFHTTPCUTNoReentry(8u);

    /* A re-offer starts with exactly the bytes left untaken, unchanged (D07) */
    SSF_ASSERT((dataLen >= rec->pendLen) && (memcmp(data, rec->pend, rec->pendLen) == 0));
    rec->offers++;
    if (rec->isCloseInBody) SSFHTTPCClose(conn);
    if (rec->isCancelInBody) rec->cancelResult = SSFHTTPCCancel(conn);
    /* Hold the bytes this time? */
    if (rec->holds > 0u)
    {
        /* Yes, none taken */
        rec->holds--;
        n = 0;
    }
    else if ((rec->takeCap > 0u) && (n > rec->takeCap)) n = rec->takeCap;
    else { /* All of it */ }
    if ((rec->abortAt > 0u) && ((rec->bodyLen + n) >= rec->abortAt)) return false;
    /* Claim to take more than offered? */
    if (rec->isOverTake)
    {
        /* Yes, a contract violation */
        *takenOut = dataLen + 1u;
        return true;
    }
    SSF_ASSERT((rec->bodyLen + n) <= sizeof(rec->body));
    memcpy(&rec->body[rec->bodyLen], data, n);
    rec->bodyLen += n;
    rec->pendLen = dataLen - n;
    memcpy(rec->pend, &data[n], rec->pendLen);
    *takenOut = n;
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Requests GET / on conn with its callbacks logging to rec; the log is not cleared.             */
/* --------------------------------------------------------------------------------------------- */
static void _SSFHTTPCUTGet(SSFHTTPCConn_t *conn, SSFHTTPCUTRec_t *rec)
{
    SSFHTTPCReq_t req;

    SSF_REQUIRE(conn != NULL);
    SSF_REQUIRE(rec != NULL);

    _SSFHTTPCUTReq(&req, "GET", "/");
    req.doneFn = _SSFHTTPCUTRecDone;
    req.headFnOpt = _SSFHTTPCUTRecHead;
    req.bodyInFnOpt = _SSFHTTPCUTRecBody;
    req.ctxOpt = rec;
    req.totalTimeoutOpt = _utTotal;
    SSF_ASSERT(SSFHTTPCRequest(conn, &req));
}

/* --------------------------------------------------------------------------------------------- */
/* Clears rec and opens a connection over mock i whose events it logs.                           */
/* --------------------------------------------------------------------------------------------- */
static SSFHTTPCConn_t *_SSFHTTPCUTOpenRec(SSFHTTPCConnOpts_t *opts, SSFHTTPCUTRec_t *rec)
{
    SSFHTTPCConn_t *conn;

    SSF_REQUIRE(opts != NULL);
    SSF_REQUIRE(rec != NULL);

    memset(rec, 0, sizeof(*rec));
    opts->eventFnOpt = _SSFHTTPCUTRecEvent;
    opts->eventCtxOpt = rec;
    SSF_ASSERT(SSFHTTPCOpen(opts, &conn));
    return conn;
}

/* --------------------------------------------------------------------------------------------- */
/* Pumps ssfhttpc, then ssfsm, once; notes the gap since the last pump.                          */
/* --------------------------------------------------------------------------------------------- */
static void _SSFHTTPCUTPump(void)
{
    SSFPortTick_t now;
    SSFPortTick_t gap;

    (void)SSFHTTPCTask(NULL);
    _SSFHTTPCUTDrain();

    now = SSFPortGetTick64();
    gap = now - _utLastPump;
    if (gap > _utMaxGap) _utMaxGap = gap;
    if (gap > SSF_HTTPC_UT_STALL) _utStalled += gap - SSF_HTTPC_UT_STALL;
    _utLastPump = now;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns the active clock: ticks, less what gaps between pumps took over SSF_HTTPC_UT_STALL.   */
/* --------------------------------------------------------------------------------------------- */
static SSFPortTick_t _SSFHTTPCUTNow(void)
{
    return SSFPortGetTick64() - _utStalled;
}

/* --------------------------------------------------------------------------------------------- */
/* Starts a soft-mode run of a wall-clock case: no failure yet, gaps measured from now.          */
/* --------------------------------------------------------------------------------------------- */
static void _SSFHTTPCUTSoftBegin(void)
{
    _utIsSoft = true;
    _utSoftLine = 0;
    _utLastPump = SSFPortGetTick64();
    _utMaxGap = 0;
}

/* --------------------------------------------------------------------------------------------- */
/* Ends a soft-mode run; returns true if it failed while the host stalled and may run again.     */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFHTTPCUTSoftEnd(uint32_t attempt)
{
    SSFPortTick_t end;

    /* A stall after the last pump (a wait loop that timed out without pumping again) counts too */
    end = SSFPortGetTick64() - _utLastPump;
    if (end > _utMaxGap) _utMaxGap = end;

    _utIsSoft = false;
    if (_utSoftLine == 0u) return false;
    /* Did it fail while the host stalled, with tries left? */
    if ((_utMaxGap >= SSF_HTTPC_UT_STALL) && (attempt < SSF_HTTPC_UT_TRIES))
    {
        /* Yes; connections the run left closing finish first, so none reads the next run's bytes */
        end = _SSFHTTPCUTNow() + (5u * SSF_TICKS_PER_SEC);
        while ((_ssfhttpcAllocCountForTest != _ssfhttpcFreeCountForTest) &&
               (_SSFHTTPCUTNow() < end))
        {
            _SSFHTTPCUTPump();
        }
        SSF_ASSERT(_ssfhttpcAllocCountForTest == _ssfhttpcFreeCountForTest);
        return true;
    }
    printf("ssfhttpc_ut: failed on attempt %u, longest gap between pumps %u ticks\r\n",
           (unsigned int)attempt, (unsigned int)_utMaxGap);
    SSFPortAssert(__FILE__, (unsigned int)_utSoftLine);
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if rec's log ends with c.                                                        */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFHTTPCUTLast(const SSFHTTPCUTRec_t *rec, char c)
{
    SSF_REQUIRE(rec != NULL);

    return ((rec->len > 0u) && (rec->log[rec->len - 1u] == c));
}

/* --------------------------------------------------------------------------------------------- */
/* Pumps ssfhttpc and ssfsm until rec's log ends with c, for at most 5 s of the active clock.    */
/* --------------------------------------------------------------------------------------------- */
static void _SSFHTTPCUTPumpUntil(const SSFHTTPCUTRec_t *rec, char c)
{
    SSFPortTick_t end = _SSFHTTPCUTNow() + (5u * SSF_TICKS_PER_SEC);

    SSF_REQUIRE(rec != NULL);

    while ((_SSFHTTPCUTLast(rec, c) == false) && (_SSFHTTPCUTNow() < end)) _SSFHTTPCUTPump();
    SSF_HTTPC_UT_CHECK(_SSFHTTPCUTLast(rec, c));
}

/* --------------------------------------------------------------------------------------------- */
/* Checks connecting over plain TCP: results, events, the poll cadence and the deadline.         */
/* --------------------------------------------------------------------------------------------- */
static void _SSFHTTPCUTConnect(void)
{
    static const SSFNetIOResult_t wantsThenOk[] =
    {
        SSF_NET_IO_WANT_READ, SSF_NET_IO_WANT_WRITE, SSF_NET_IO_WANT_READ, SSF_NET_IO_SUCCESS
    };
    static const SSFNetIOResult_t fails[] = { SSF_NET_IO_ERROR, SSF_NET_IO_CLOSED };
    static const SSFNetIOResult_t errThenOk[] = { SSF_NET_IO_ERROR, SSF_NET_IO_SUCCESS };
    static const SSFNetIOResult_t ok[] = { SSF_NET_IO_SUCCESS };
    SSFHTTPCUTRec_t recs[SSF_HTTPC_CONFIG_MAX_CONNS];
    SSFHTTPCConn_t *conns[SSF_HTTPC_CONFIG_MAX_CONNS];
    SSFHTTPCConnOpts_t opts;
    SSFHTTPCUTRec_t rec;
    SSFHTTPCConn_t *conn;
    SSFPortTick_t to;
    uint32_t i;
    uint32_t k;

    SSFHTTPCInit();

    /* open() refused: CONNECT_FAILED, the event before doneFn, still IDLE, nothing to close */
    _SSFHTTPCUTOpts(&opts, SSF_HTTPC_UT_HOSTNAME, 0);
    conn = _SSFHTTPCUTOpenRec(&opts, &rec);
    _utMock[0].isOpenRefused = true;
    _SSFHTTPCUTGet(conn, &rec);
    _SSFHTTPCUTDrain();
    SSF_ASSERT((strcmp(rec.log, "FD") == 0) && (rec.result == SSF_HTTPC_RESULT_CONNECT_FAILED));
    SSF_ASSERT((rec.reason == SSF_HTTPC_REASON_CONNECT_FAILED) &&
               (rec.stateAtDone == SSF_HTTPC_STATE_IDLE));
    SSF_ASSERT(SSFHTTPCGetState(conn) == SSF_HTTPC_STATE_IDLE);
    SSF_ASSERT(SSFHTTPCIsBusy(conn) == false);
    SSF_ASSERT((_utMock[0].openCount == 1u) && (_utMock[0].closeCount == 0u));
    SSF_ASSERT((strcmp(_utMock[0].host, SSF_HTTPC_UT_HOSTNAME) == 0) && (_utMock[0].port == 80u));

    /* Connected after three WANTs: each lowers the next timeout to the poll cadence (U38) */
    _utMock[0].isOpenRefused = false;
    _utMock[0].pollSeqOpt = wantsThenOk;
    _utMock[0].pollSeqLen = sizeof(wantsThenOk) / sizeof(wantsThenOk[0]);
    rec.len = 0;
    _SSFHTTPCUTGet(conn, &rec);
    _SSFHTTPCUTDrain();
    SSF_ASSERT((SSFHTTPCGetState(conn) == SSF_HTTPC_STATE_CONNECTING) && (rec.len == 0u));
    SSF_ASSERT(_utMock[0].openCount == 2u);
    to = SSF_MAX_NEXT_TIMEOUT;
    SSF_ASSERT(SSFHTTPCTask(&to) == false);
    SSF_ASSERT(to == SSF_HTTPC_CONFIG_OPEN_POLL_TICKS);
    to = 1u;
    SSF_ASSERT(SSFHTTPCTask(&to) == false);
    SSF_ASSERT(to == 1u);
    SSF_ASSERT(SSFHTTPCTask(NULL) == false);
    _SSFHTTPCUTDrain();
    SSF_ASSERT((SSFHTTPCGetState(conn) == SSF_HTTPC_STATE_CONNECTING) && (rec.len == 0u));
    /* The poll that connects reports more work: the request is to be sent now (A03) */
    to = SSF_MAX_NEXT_TIMEOUT;
    SSF_ASSERT(SSFHTTPCTask(&to));
    SSF_ASSERT(to == SSF_MAX_NEXT_TIMEOUT);
    _SSFHTTPCUTDrain();
    SSF_ASSERT((strcmp(rec.log, "C") == 0) && (rec.reason == SSF_HTTPC_REASON_NONE));
    SSF_ASSERT((SSFHTTPCGetState(conn) == SSF_HTTPC_STATE_SENDING) && SSFHTTPCIsBusy(conn));
    SSF_ASSERT(_utMock[0].pollCount == 4u);

    /* Connected: not polled again; Close ends the request now and the connection on CLOSE */
    _SSFHTTPCUTPump();
    SSF_ASSERT(_utMock[0].pollCount == 4u);
    SSFHTTPCClose(conn);
    SSF_ASSERT(strncmp(rec.log, "CD", 2u) == 0);
    SSF_ASSERT(rec.result == SSF_HTTPC_RESULT_CANCELLED);
    _SSFHTTPCUTDrain();
    SSF_ASSERT((strcmp(rec.log, "CDX") == 0) && (rec.reason == SSF_HTTPC_REASON_APP_CLOSE));
    SSF_ASSERT((_utMock[0].closeCount == 1u) && (conn->magic == 0u));

    /* ERROR or CLOSED while connecting: CONNECT_FAILED, the transport closed; then it connects */
    for (i = 0; i < 2u; i++)
    {
        _SSFHTTPCUTOpts(&opts, SSF_HTTPC_UT_HOSTNAME, 0);
        opts.portOpt = 8080u;
        conn = _SSFHTTPCUTOpenRec(&opts, &rec);
        _utMock[0].pollSeqOpt = &fails[i];
        _utMock[0].pollSeqLen = 1u;
        _SSFHTTPCUTGet(conn, &rec);
        _SSFHTTPCUTDrain();
        _SSFHTTPCUTPump();
        SSF_ASSERT((strcmp(rec.log, "FD") == 0) &&
                   (rec.result == SSF_HTTPC_RESULT_CONNECT_FAILED));
        SSF_ASSERT((rec.reason == SSF_HTTPC_REASON_CONNECT_FAILED) &&
                   (rec.stateAtDone == SSF_HTTPC_STATE_IDLE));
        SSF_ASSERT((_utMock[0].closeCount == 1u) && (_utMock[0].port == 8080u));
        SSF_ASSERT(SSFHTTPCGetState(conn) == SSF_HTTPC_STATE_IDLE);
        _utMock[0].pollSeqOpt = ok;
        rec.len = 0;
        _SSFHTTPCUTGet(conn, &rec);
        _SSFHTTPCUTDrain();
        _SSFHTTPCUTPump();
        SSF_ASSERT((strcmp(rec.log, "C") == 0) && (_utMock[0].openCount == 2u));
        SSF_ASSERT(SSFHTTPCGetState(conn) == SSF_HTTPC_STATE_SENDING);
        SSFHTTPCClose(conn);
        _SSFHTTPCUTDrain();
        SSF_ASSERT((strcmp(rec.log, "CDX") == 0) && (_utMock[0].closeCount == 2u));
    }

    /* A request from doneFn after a failure connects again */
    _SSFHTTPCUTOpts(&opts, SSF_HTTPC_UT_HOSTNAME, 0);
    conn = _SSFHTTPCUTOpenRec(&opts, &rec);
    _utMock[0].pollSeqOpt = errThenOk;
    _utMock[0].pollSeqLen = 2u;
    rec.isReRequest = true;
    _SSFHTTPCUTGet(conn, &rec);
    _SSFHTTPCUTDrain();
    _SSFHTTPCUTPumpUntil(&rec, 'C');
    SSF_ASSERT(strcmp(rec.log, "FDC") == 0);
    SSF_ASSERT(SSFHTTPCGetState(conn) == SSF_HTTPC_STATE_SENDING);
    SSFHTTPCClose(conn);
    _SSFHTTPCUTDrain();

    /* Closed while connecting: cancelled, then CLOSED (APP_CLOSE); no more polls */
    _SSFHTTPCUTOpts(&opts, SSF_HTTPC_UT_HOSTNAME, 0);
    conn = _SSFHTTPCUTOpenRec(&opts, &rec);
    _SSFHTTPCUTGet(conn, &rec);
    _SSFHTTPCUTDrain();
    SSFHTTPCClose(conn);
    k = _utMock[0].pollCount;
    (void)SSFHTTPCTask(NULL);
    SSF_ASSERT(_utMock[0].pollCount == k);
    _SSFHTTPCUTDrain();
    SSF_ASSERT((strcmp(rec.log, "DX") == 0) && (rec.result == SSF_HTTPC_RESULT_CANCELLED));
    SSF_ASSERT((rec.reason == SSF_HTTPC_REASON_APP_CLOSE) && (_utMock[0].closeCount == 1u));

    /* Without an eventFn only doneFn is called */
    _SSFHTTPCUTOpts(&opts, SSF_HTTPC_UT_HOSTNAME, 0);
    conn = _SSFHTTPCUTOpenRec(&opts, &rec);
    conn->opts.eventFnOpt = NULL;
    conn->opts.eventCtxOpt = NULL;
    _utMock[0].isOpenRefused = true;
    _SSFHTTPCUTGet(conn, &rec);
    _SSFHTTPCUTDrain();
    _utMock[0].isOpenRefused = false;
    _utMock[0].pollSeqOpt = ok;
    _utMock[0].pollSeqLen = 1u;
    _SSFHTTPCUTGet(conn, &rec);
    _SSFHTTPCUTDrain();
    _SSFHTTPCUTPump();
    SSFHTTPCClose(conn);
    _SSFHTTPCUTDrain();
    SSF_ASSERT(strcmp(rec.log, "DD") == 0);

    /* The connect deadline: CONNECT_TIMEOUT, the transport closed */
    _SSFHTTPCUTOpts(&opts, SSF_HTTPC_UT_HOSTNAME, 0);
    opts.connectTimeout = 2u;
    conn = _SSFHTTPCUTOpenRec(&opts, &rec);
    _SSFHTTPCUTGet(conn, &rec);
    _SSFHTTPCUTDrain();
    _SSFHTTPCUTPumpUntil(&rec, 'D');
    SSF_ASSERT((strcmp(rec.log, "FD") == 0) && (rec.result == SSF_HTTPC_RESULT_CONNECT_TIMEOUT));
    SSF_ASSERT((rec.reason == SSF_HTTPC_REASON_CONNECT_TIMEOUT) && (_utMock[0].closeCount == 1u));
    SSF_ASSERT(SSFHTTPCGetState(conn) == SSF_HTTPC_STATE_IDLE);
    SSFHTTPCClose(conn);
    _SSFHTTPCUTDrain();

#if SSF_CONFIG_ENABLE_THREAD_SUPPORT == 1
    /* An outcome posted and not yet handled: DeInit waits; Close before it is handled wins */
    for (i = 0; i < 2u; i++)
    {
        _SSFHTTPCUTOpts(&opts, SSF_HTTPC_UT_HOSTNAME, 0);
        conn = _SSFHTTPCUTOpenRec(&opts, &rec);
        _utMock[0].pollSeqOpt = (i == 0u) ? ok : fails;
        _utMock[0].pollSeqLen = 1u;
        _SSFHTTPCUTGet(conn, &rec);
        _SSFHTTPCUTDrain();
        (void)SSFHTTPCTask(NULL);
        (void)SSFHTTPCTask(NULL);
        SSF_ASSERT(_utMock[0].pollCount == 1u);
        SSF_ASSERT_TEST(SSFHTTPCDeInit());
        SSFHTTPCClose(conn);
        _SSFHTTPCUTDrain();
        SSF_ASSERT((strcmp(rec.log, "DX") == 0) && (rec.result == SSF_HTTPC_RESULT_CANCELLED));
        SSF_ASSERT(_utMock[0].closeCount == 1u);
    }
#endif

    /* Every slot connecting at once, each on its own script */
    for (i = 0; i < SSF_HTTPC_CONFIG_MAX_CONNS; i++)
    {
        _SSFHTTPCUTOpts(&opts, SSF_HTTPC_UT_HOSTNAME, i);
        conns[i] = _SSFHTTPCUTOpenRec(&opts, &recs[i]);
        _utMock[i].pollSeqOpt = ((i % 2u) == 0u) ? wantsThenOk : fails;
        _utMock[i].pollSeqLen = ((i % 2u) == 0u) ? 4u : 1u;
        _SSFHTTPCUTGet(conns[i], &recs[i]);
    }
    _SSFHTTPCUTDrain();
    for (k = 0; k < 4u; k++) _SSFHTTPCUTPump();
    for (i = 0; i < SSF_HTTPC_CONFIG_MAX_CONNS; i++)
    {
        SSF_ASSERT(strcmp(recs[i].log, ((i % 2u) == 0u) ? "C" : "FD") == 0);
        SSF_ASSERT(_utMock[i].pollCount == (((i % 2u) == 0u) ? 4u : 1u));
    }

    /* DeInit: requests cancelled, open transports closed with CLOSED (APP_CLOSE) */
    SSFHTTPCDeInit();
    for (i = 0; i < SSF_HTTPC_CONFIG_MAX_CONNS; i++)
    {
        SSF_ASSERT(strcmp(recs[i].log, ((i % 2u) == 0u) ? "CDX" : "FD") == 0);
        SSF_ASSERT(_utMock[i].closeCount == 1u);
    }
    SSF_ASSERT(_ssfhttpcAllocCountForTest == _ssfhttpcFreeCountForTest);
}

#if SSF_HTTPC_CONFIG_ENABLE_TLS == 1
/* Release hook state: the TLS session must be wiped before its block is freed */
static uint32_t _utWipedCount;

/* --------------------------------------------------------------------------------------------- */
/* Release hook: counts released https slots whose TLS session is all zero.                      */
/* --------------------------------------------------------------------------------------------- */
static void _SSFHTTPCUTCheckWiped(const SSFHTTPCConn_t *conn)
{
    const uint8_t *b;
    size_t i;

    SSF_REQUIRE(conn != NULL);

    if (conn->tls == NULL) return;
    b = (const uint8_t *)conn->tls;
    for (i = 0; i < sizeof(*conn->tls); i++) { if (b[i] != 0u) return; }
    _utWipedCount++;
}

/* --------------------------------------------------------------------------------------------- */
/* TLS trace callback placeholder.                                                               */
/* --------------------------------------------------------------------------------------------- */
static void _SSFHTTPCUTTrace(SSFTLSTraceLevel_t level, SSFTLSTraceCategory_t category,
                             const char *msgStr, void *userCtx)
{
    SSF_REQUIRE(msgStr != NULL);

    (void)level;
    (void)category;
    (void)msgStr;
    (void)userCtx;
}

/* --------------------------------------------------------------------------------------------- */
/* Checks https: the TLS session set up by Open() and wiped at release, and handshake failures.  */
/* --------------------------------------------------------------------------------------------- */
static void _SSFHTTPCUTTls(void)
{
    static const uint8_t *anchors[1] = { _utClientRsaRootCert };
    static const uint32_t anchorLens[1] = { (uint32_t)sizeof(_utClientRsaRootCert) };
    static const uint8_t *const chain[1] = { _UT_HTTPC_CLIENT_CERT };
    static const uint32_t chainLens[1] = { (uint32_t)sizeof(_UT_HTTPC_CLIENT_CERT) };
    static const uint8_t *const other[1] = { _utClientOtherCert };
    static const uint32_t otherLens[1] = { (uint32_t)sizeof(_utClientOtherCert) };
    static const uint32_t zeroLens[1] = { 0 };
    static const SSFNetIOResult_t fails[] = { SSF_NET_IO_ERROR };
    static const SSFNetIOResult_t ok[] = { SSF_NET_IO_SUCCESS };
    static const char notTls[] = "HTTP/1.1 400 Bad Request\r\n\r\n";
    SSFTLSRecTrustStore_t trust = { anchors, anchorLens, 1u };
    SSFTLSRecTrustStore_t noTrust = { NULL, NULL, 0u };
    SSFHTTPCTLSOpts_t tls;
    SSFHTTPCConnOpts_t opts;
    SSFHTTPCUTRec_t rec;
    SSFHTTPCConn_t *conn;
    SSFHTTPCConn_t *slot0;
    SSFPKey_t key;
    uint32_t i;
    uint32_t allocs;

    SSF_ASSERT(SSFPKeyDecodeDER(_UT_HTTPC_CLIENT_KEY, sizeof(_UT_HTTPC_CLIENT_KEY), &key));
    SSFHTTPCInit();
    _ssfhttpcReleaseHookForTest = _SSFHTTPCUTCheckWiped;
    _utWipedCount = 0;

    /* Open() sets up the session: inner TCP, trust, ALPN http/1.1 (RFC 7301), cert, trace */
    memset(&tls, 0, sizeof(tls));
    tls.trust = &trust;
    tls.clientChainDerOpt = chain;
    tls.clientChainLensOpt = chainLens;
    tls.clientChainCount = 1u;
    tls.clientKeyOpt = &key;
    tls.traceFnOpt = _SSFHTTPCUTTrace;
    tls.traceCtxOpt = &rec;
    _SSFHTTPCUTOpts(&opts, SSF_HTTPC_UT_HOSTNAME, 0);
    opts.tlsOpt = &tls;
    conn = _SSFHTTPCUTOpenRec(&opts, &rec);
    slot0 = conn;
    SSF_ASSERT((conn->tls != NULL) && (conn->tls->rec.inner == &_utTcp[0]));
    SSF_ASSERT(conn->tls->trust.count == 1u);
    SSF_ASSERT(conn->tls->alpnCount == 1u);
    SSF_ASSERT(strcmp(conn->tls->alpnProtos[0], "http/1.1") == 0);
    SSF_ASSERT((conn->tls->clientChainCount == 1u) && (conn->tls->clientKey == &key));
    SSF_ASSERT((conn->tls->rec.trace.fn == _SSFHTTPCUTTrace) &&
               (conn->tls->rec.trace.userCtx == &rec));
    SSF_ASSERT(SSFTLSCGetHandshakeState(conn->tls) == SSF_TLSC_HS_IDLE);
    SSFHTTPCClose(conn);
    _SSFHTTPCUTDrain();
    SSF_ASSERT(_utWipedCount == 1u);

    /* No client certificate, no trace */
    tls.clientChainDerOpt = NULL;
    tls.clientChainLensOpt = NULL;
    tls.clientChainCount = 0;
    tls.clientKeyOpt = NULL;
    tls.traceFnOpt = NULL;
    tls.traceCtxOpt = NULL;
    conn = _SSFHTTPCUTOpenRec(&opts, &rec);
    SSF_ASSERT((conn->tls->clientChainCount == 0u) && (conn->tls->rec.trace.fn == NULL));
    SSF_ASSERT(conn->tls->alpnCount == 1u);
    SSFHTTPCClose(conn);
    _SSFHTTPCUTDrain();
    SSF_ASSERT(_utWipedCount == 2u);

    /* A client chain its key does not match, or a bad one: Open() false, nothing kept */
    for (i = 0; i < 3u; i++)
    {
        tls.clientChainDerOpt = (i == 0u) ? other : chain;
        tls.clientChainLensOpt = (i == 0u) ? otherLens : ((i == 1u) ? zeroLens : chainLens);
        tls.clientChainCount = 1u;
        tls.clientKeyOpt = (i == 2u) ? NULL : &key;
        allocs = _ssfhttpcAllocCountForTest;
        SSF_ASSERT(SSFHTTPCOpen(&opts, &conn) == false);
        SSF_ASSERT((_ssfhttpcAllocCountForTest - allocs) == 1u);
        SSF_ASSERT(_ssfhttpcAllocCountForTest == _ssfhttpcFreeCountForTest);
        SSF_ASSERT(slot0->magic == 0u);
    }
    tls.clientChainDerOpt = NULL;
    tls.clientChainLensOpt = NULL;
    tls.clientChainCount = 0;
    tls.clientKeyOpt = NULL;

    /* No trust anchors: the TLS open() refuses, CONNECT_FAILED, TCP never opened */
    tls.trust = &noTrust;
    conn = _SSFHTTPCUTOpenRec(&opts, &rec);
    _SSFHTTPCUTGet(conn, &rec);
    _SSFHTTPCUTDrain();
    SSF_ASSERT((strcmp(rec.log, "FD") == 0) && (rec.result == SSF_HTTPC_RESULT_CONNECT_FAILED));
    SSF_ASSERT(_utMock[0].openCount == 0u);
    SSFHTTPCClose(conn);
    _SSFHTTPCUTDrain();
    tls.trust = &trust;

    /* TCP connect fails under TLS (SEND_CH): CONNECT_FAILED, the default port 443 */
    _SSFHTTPCUTOpts(&opts, SSF_HTTPC_UT_HOSTNAME, 0);
    opts.tlsOpt = &tls;
    conn = _SSFHTTPCUTOpenRec(&opts, &rec);
    _utMock[0].pollSeqOpt = fails;
    _utMock[0].pollSeqLen = 1u;
    _SSFHTTPCUTGet(conn, &rec);
    _SSFHTTPCUTDrain();
    _SSFHTTPCUTPumpUntil(&rec, 'D');
    SSF_ASSERT((strcmp(rec.log, "FD") == 0) && (rec.result == SSF_HTTPC_RESULT_CONNECT_FAILED));
    SSF_ASSERT((rec.reason == SSF_HTTPC_REASON_CONNECT_FAILED) && (_utMock[0].port == 443u));
    SSF_ASSERT((_utMock[0].closeCount == 1u) && (_utMock[0].outLen == 0u));

    /* The server answers the ClientHello with something else, or hangs up: TLS_FAILED */
    for (i = 0; i < 2u; i++)
    {
        _utMock[0].pollSeqOpt = ok;
        _utMock[0].outLen = 0;
        _utMock[0].inLen = 0;
        _utMock[0].inPos = 0;
        _utMock[0].isInClosed = false;
        rec.len = 0;
        _SSFHTTPCUTGet(conn, &rec);
        _SSFHTTPCUTDrain();
        _SSFHTTPCUTPump();
        SSF_ASSERT((_utMock[0].outLen > 5u) && (_utMock[0].out[0] == SSF_TLS_CT_HANDSHAKE));
        SSF_ASSERT(SSFTLSCGetHandshakeState(conn->tls) == SSF_TLSC_HS_RECV_SH);
        SSF_ASSERT(rec.len == 0u);
        if (i == 0u) _SSFHTTPCUTMockIn(0, notTls, sizeof(notTls) - 1u);
        else _utMock[0].isInClosed = true;
        _SSFHTTPCUTPumpUntil(&rec, 'D');
        SSF_ASSERT((strcmp(rec.log, "FD") == 0) && (rec.result == SSF_HTTPC_RESULT_TLS_FAILED));
        SSF_ASSERT(rec.reason == SSF_HTTPC_REASON_TLS_FAILED);
        SSF_ASSERT(_utMock[0].closeCount == (2u + i));
        SSF_ASSERT(SSFTLSCGetHandshakeState(conn->tls) == SSF_TLSC_HS_IDLE);
    }

    /* Failures in the poll that sends the ClientHello are TLS_FAILED (HTTPC-G08) */
    for (i = 0; i < 3u; i++)
    {
        static const SSFHTTPCUTSendStep_t chThenFail[] =
        { { SSF_NET_IO_SUCCESS, 4096u }, { SSF_NET_IO_ERROR, 0u } };

        _utMock[0].pollSeqOpt = ok;
        _utMock[0].outLen = 0;
        _utMock[0].inLen = 0;
        _utMock[0].inPos = 0;
        _utMock[0].isInClosed = (i == 1u);
        if (i == 0u) _SSFHTTPCUTMockIn(0, notTls, sizeof(notTls) - 1u);
        /* The compatibility CCS failing to send? */
        if (i == 2u)
        {
            /* Yes */
            _utMock[0].sendSeqOpt = chThenFail;
            _utMock[0].sendSeqLen = 2u;
            _utMock[0].sendPos = 0;
        }
        rec.len = 0;
        _SSFHTTPCUTGet(conn, &rec);
        _SSFHTTPCUTDrain();
        _SSFHTTPCUTPumpUntil(&rec, 'D');
        SSF_ASSERT((_utMock[0].outLen > 5u) && (_utMock[0].out[0] == SSF_TLS_CT_HANDSHAKE));
        SSF_ASSERT((strcmp(rec.log, "FD") == 0) && (rec.result == SSF_HTTPC_RESULT_TLS_FAILED));
        SSF_ASSERT(rec.reason == SSF_HTTPC_REASON_TLS_FAILED);
        _utMock[0].sendSeqOpt = NULL;
        _utMock[0].sendSeqLen = 0;
    }
    _utMock[0].inLen = 0;
    _utMock[0].inPos = 0;

    /* The connect deadline during the handshake: CONNECT_TIMEOUT */
    conn->opts.connectTimeout = 2u;
    _utMock[0].isInClosed = false;
    rec.len = 0;
    _SSFHTTPCUTGet(conn, &rec);
    _SSFHTTPCUTDrain();
    _SSFHTTPCUTPumpUntil(&rec, 'D');
    SSF_ASSERT((strcmp(rec.log, "FD") == 0) && (rec.result == SSF_HTTPC_RESULT_CONNECT_TIMEOUT));
    SSF_ASSERT(rec.reason == SSF_HTTPC_REASON_CONNECT_TIMEOUT);
    SSFHTTPCClose(conn);
    _SSFHTTPCUTDrain();
    SSF_ASSERT(_utWipedCount == 4u);

/* The trace's ClientHello offers X25519, a group with no ClientHello1 share when PQ-only */
#if (SSF_CONFIG_TLSC_UNIT_TEST == 1) && (SSF_TLSC_CONFIG_ALLOW_UNAUTHENTICATED == 1) && \
    (SSF_TLSC_CONFIG_PQ_ONLY != 1u) && SSF_TLSC_UT_R8_FLIGHT
    /* RFC 8448 3 replayed, its flight re-signed (ssftlsc_ut_r8flight.h): handshake (U37),      */
    /* close_notify vs close, reuse (M07), resend (M08)                                        */
    for (i = 0; (i < 4u) && SSF_TLSC_UT_RECORD_FITS(SSF_TLSC_UT_R8_FLIGHT_RECORD_LEN) &&
                (SSF_HTTPC_CONFIG_MAX_HOST_SIZE > 6u); i++)
    {
        static const char respHead[] = "HTTP/1.1 200 OK\r\n\r\nok";
        static const char respKept[] = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";
        SSFTLSRecordState_t cst;
        static const uint8_t closeNotify[] = { 1u, 0u };
        static uint8_t flightRec[SSF_TLSC_UT_R8_FLIGHT_RECORD_LEN];
        static uint8_t cAp[32];                    /* The client's application traffic secret */
        static uint8_t sAp[32];                    /* The server's, both set by the handshake */
        const size_t flightRecLen = _UTR8FlightRecord(flightRec, sizeof(flightRec));
        size_t chRecLen = 5u + sizeof(_utR8ClientHello);
        SSFTLSRecordState_t st;
        uint8_t key16[16];
        uint8_t iv[SSF_TLS_IV_SIZE];
        uint8_t pt[256];
        size_t ptLen = 0;
        size_t recLen;
        size_t at;
        uint8_t ct = 0;
        uint32_t k;

        tls.trust = &noTrust;
        _SSFHTTPCUTOpts(&opts, "server", 0);
        opts.tlsOpt = &tls;
        conn = _SSFHTTPCUTOpenRec(&opts, &rec);
        SSFTLSCSetUnauthenticated(conn->tls, true);
        _utMock[0].pollSeqOpt = ok;
        _utMock[0].pollSeqLen = 1u;
        _SSFTLSCInjectClientHelloForTest(_utR8ClientHello, sizeof(_utR8ClientHello),
                                         _utR8ClientPriv);
        _SSFHTTPCUTGet(conn, &rec);
        _SSFHTTPCUTDrain();
        _SSFHTTPCUTPump();
        _SSFTLSCInjectClientHelloForTest(NULL, 0u, NULL);
        SSF_ASSERT((_utMock[0].outLen == (chRecLen + 6u)) &&
                   (_utMock[0].out[0] == SSF_TLS_CT_HANDSHAKE));
        SSF_ASSERT(memcmp(&_utMock[0].out[5], _utR8ClientHello, sizeof(_utR8ClientHello)) == 0);
        SSF_ASSERT(_utMock[0].out[chRecLen] == SSF_TLS_CT_CHANGE_CIPHER);
        _SSFHTTPCUTMockIn(0, _utR8ShRecord, sizeof(_utR8ShRecord));
        _SSFHTTPCUTMockIn(0, flightRec, flightRecLen);
        for (k = 0; (k < 50u) && (rec.len == 0u); k++) _SSFHTTPCUTPump();
        SSF_ASSERT((strcmp(rec.log, "C") == 0) && (rec.reason == SSF_HTTPC_REASON_NONE));
        SSF_ASSERT(SSFHTTPCGetState(conn) == SSF_HTTPC_STATE_SENDING);
        SSF_ASSERT(_utMock[0].outLen == (chRecLen + 6u + sizeof(_utR8ClientFinRecord)));
        _UTR8CheckClientFinished(&_utMock[0].out[chRecLen + 6u], sizeof(_utR8ClientFinRecord));
        /* The flight is not the trace's, so neither are the application secrets: the session's */
        memcpy(cAp, conn->tls->rec.clientAppTrafficSecret, sizeof(cAp));
        memcpy(sAp, conn->tls->rec.serverAppTrafficSecret, sizeof(sAp));

        /* The request goes out as one application_data record under the client's app keys */
        _SSFHTTPCUTPump();
        SSF_ASSERT(SSFHTTPCGetState(conn) == SSF_HTTPC_STATE_RECV_HEAD);
        at = chRecLen + 6u + sizeof(_utR8ClientFinRecord);
        SSF_ASSERT((_utMock[0].outLen > (at + 5u)) &&
                   (_utMock[0].out[at] == SSF_TLS_CT_APPLICATION));
        recLen = ((size_t)_utMock[0].out[at + 3u] << 8) | _utMock[0].out[at + 4u];
        SSF_ASSERT(_utMock[0].outLen == (at + 5u + recLen));
        SSFTLSDeriveTrafficKeys(SSF_HMAC_HASH_SHA256, cAp, sizeof(cAp),
                                key16, sizeof(key16), iv, sizeof(iv));
        memset(&st, 0, sizeof(st));
        SSFTLSRecordStateInit(&st, SSF_TLS_CS_AES_128_GCM_SHA256, key16, sizeof(key16), iv,
                              sizeof(iv));
        SSF_ASSERT(SSFTLSRecordDecrypt(&st, &_utMock[0].out[at], &_utMock[0].out[at + 5u],
                                       recLen, pt, sizeof(pt), &ptLen, &ct));
        SSFTLSRecordStateDeInit(&st);
        SSF_ASSERT((ct == SSF_TLS_CT_APPLICATION) && (ptLen == conn->txLen));
        SSF_ASSERT(memcmp(pt, "GET / HTTP/1.1\r\nHost: server\r\n"
                              "Accept-Encoding: identity\r\n\r\n", ptLen) == 0);

        /* A response under the server's app keys reaches headFn and bodyInFn, ends or drops */
        SSFTLSDeriveTrafficKeys(SSF_HMAC_HASH_SHA256, sAp, sizeof(sAp),
                                key16, sizeof(key16), iv, sizeof(iv));
        memset(&st, 0, sizeof(st));
        SSFTLSRecordStateInit(&st, SSF_TLS_CS_AES_128_GCM_SHA256, key16, sizeof(key16), iv,
                              sizeof(iv));
        SSF_ASSERT(SSFTLSRecordEncrypt(&st, SSF_TLS_CT_APPLICATION,
                                       (const uint8_t *)((i >= 2u) ? respKept : respHead),
                                       strlen((i >= 2u) ? respKept : respHead), pt, sizeof(pt),
                                       &recLen));
        _SSFHTTPCUTMockIn(0, pt, recLen);
        /* Ended by close_notify? */
        if (i == 0u)
        {
            /* Yes */
            SSF_ASSERT(SSFTLSRecordEncrypt(&st, SSF_TLS_CT_ALERT, closeNotify,
                                           sizeof(closeNotify), pt, sizeof(pt), &recLen));
            _SSFHTTPCUTMockIn(0, pt, recLen);
        }
        else if (i == 1u) _utMock[0].isInClosed = true;
        else { /* Kept: the session carries another request */ }
        _SSFHTTPCUTPumpUntil(&rec, 'D');
        SSF_ASSERT((rec.headStatus == 200u) && (rec.status == 200u));
        SSF_ASSERT((rec.bodyLen == 2u) && (memcmp(rec.body, "ok", 2u) == 0));
        /* Ended by close_notify or a bare close? */
        if (i < 2u)
        {
            /* Yes */
            SSF_ASSERT(strcmp(rec.log, "CHXD") == 0);
            SSF_ASSERT(rec.result == ((i == 0u) ? SSF_HTTPC_RESULT_OK :
                                                 SSF_HTTPC_RESULT_TRUNCATED));
            SSF_ASSERT(rec.reason == ((i == 0u) ? SSF_HTTPC_REASON_NOT_PERSISTENT :
                                                 SSF_HTTPC_REASON_PEER_CLOSED));
            SSF_ASSERT(_utMock[0].closeCount == 1u);
        }
        /* No, two requests on one session? */
        else if (i == 3u)
        {
            /* Yes */
            size_t at2;
            size_t at3;
            size_t recLen3;
            size_t recLen3x;

            /* The kept session drops (bare close) under the next GET, before any response */
            SSF_ASSERT((strcmp(rec.log, "CHD") == 0) && (conn->state == SSF_HTTPC_STATE_READY));
            _utRetry = true;
            _SSFHTTPCUTAgain(conn, &rec, "GET");
            _utRetry = false;
            _SSFTLSCInjectClientHelloForTest(_utR8ClientHello, sizeof(_utR8ClientHello),
                                             _utR8ClientPriv);
            _utMock[0].isInClosed = true;
            _SSFHTTPCUTPump();
            SSF_ASSERT(strcmp(rec.log, "X") == 0);
            SSF_ASSERT(rec.reason == SSF_HTTPC_REASON_PEER_CLOSED);
            SSF_ASSERT((conn->state == SSF_HTTPC_STATE_CONNECTING) &&
                       (_utMock[0].closeCount == 1u) && (_utMock[0].openCount == 2u));

            /* A new handshake (the same again), then the request sent once more */
            _utMock[0].isInClosed = false;
            _utMock[0].inLen = 0;
            _utMock[0].inPos = 0;
            at3 = _utMock[0].outLen;
            for (k = 0; (k < 20u) && (_utMock[0].outLen == at3); k++) _SSFHTTPCUTPump();
            _SSFTLSCInjectClientHelloForTest(NULL, 0u, NULL);
            SSF_ASSERT(memcmp(&_utMock[0].out[at3 + 5u], _utR8ClientHello,
                              sizeof(_utR8ClientHello)) == 0);
            _SSFHTTPCUTMockIn(0, _utR8ShRecord, sizeof(_utR8ShRecord));
            _SSFHTTPCUTMockIn(0, flightRec, flightRecLen);
            _SSFHTTPCUTPumpUntil(&rec, 'C');
            for (k = 0; (k < 5u) && (conn->state != SSF_HTTPC_STATE_RECV_HEAD); k++)
            {
                _SSFHTTPCUTPump();
            }
            at3 += chRecLen + 6u + sizeof(_utR8ClientFinRecord);
            recLen3 = ((size_t)_utMock[0].out[at3 + 3u] << 8) | _utMock[0].out[at3 + 4u];
            recLen3x = recLen3;
            SSFTLSDeriveTrafficKeys(SSF_HMAC_HASH_SHA256, cAp,
                                    sizeof(cAp), key16, sizeof(key16), iv,
                                    sizeof(iv));
            memset(&cst, 0, sizeof(cst));
            SSFTLSRecordStateInit(&cst, SSF_TLS_CS_AES_128_GCM_SHA256, key16, sizeof(key16), iv,
                                  sizeof(iv));
            SSF_ASSERT(SSFTLSRecordDecrypt(&cst, &_utMock[0].out[at3], &_utMock[0].out[at3 + 5u],
                                           recLen3, pt, sizeof(pt), &ptLen, &ct));
            SSFTLSRecordStateDeInit(&cst);
            SSF_ASSERT((ct == SSF_TLS_CT_APPLICATION) && (ptLen == conn->txLen) &&
                       (memcmp(pt, conn->txBuf, ptLen) == 0));

            /* The response, under the new session's first server keys */
            SSFTLSRecordStateDeInit(&st);
            SSFTLSDeriveTrafficKeys(SSF_HMAC_HASH_SHA256, sAp,
                                    sizeof(sAp), key16, sizeof(key16), iv,
                                    sizeof(iv));
            memset(&st, 0, sizeof(st));
            SSFTLSRecordStateInit(&st, SSF_TLS_CS_AES_128_GCM_SHA256, key16, sizeof(key16), iv,
                                  sizeof(iv));
            SSF_ASSERT(SSFTLSRecordEncrypt(&st, SSF_TLS_CT_APPLICATION,
                                           (const uint8_t *)respKept, sizeof(respKept) - 1u, pt,
                                           sizeof(pt), &recLen3));
            _SSFHTTPCUTMockIn(0, pt, recLen3);
            _SSFHTTPCUTPumpUntil(&rec, 'D');
            SSF_ASSERT((strcmp(rec.log, "XCHD") == 0) && (rec.result == SSF_HTTPC_RESULT_OK));
            SSF_ASSERT((rec.bodyLen == 2u) && (memcmp(rec.body, "ok", 2u) == 0));
            SSF_ASSERT(_utMock[0].openCount == 2u);

            /* M10: Close() of the kept session sends close_notify as its last record */
            at2 = _utMock[0].outLen;
            SSFHTTPCClose(conn);
            _SSFHTTPCUTDrain();
            SSF_ASSERT((strcmp(rec.log, "XCHDX") == 0) && (conn->magic == 0u));
            SSF_ASSERT(_utMock[0].outLen > at2);
            SSFTLSDeriveTrafficKeys(SSF_HMAC_HASH_SHA256, cAp,
                                    sizeof(cAp), key16, sizeof(key16), iv,
                                    sizeof(iv));
            memset(&cst, 0, sizeof(cst));
            SSFTLSRecordStateInit(&cst, SSF_TLS_CS_AES_128_GCM_SHA256, key16, sizeof(key16), iv,
                                  sizeof(iv));
            SSF_ASSERT(SSFTLSRecordDecrypt(&cst, &_utMock[0].out[at3], &_utMock[0].out[at3 + 5u],
                                           recLen3x, pt, sizeof(pt), &ptLen, &ct));
            recLen3 = ((size_t)_utMock[0].out[at2 + 3u] << 8) | _utMock[0].out[at2 + 4u];
            SSF_ASSERT(_utMock[0].outLen == (at2 + 5u + recLen3));
            SSF_ASSERT(SSFTLSRecordDecrypt(&cst, &_utMock[0].out[at2], &_utMock[0].out[at2 + 5u],
                                           recLen3, pt, sizeof(pt), &ptLen, &ct));
            SSFTLSRecordStateDeInit(&cst);
            SSF_ASSERT((ct == SSF_TLS_CT_ALERT) && (ptLen == 2u));
            /* Warning, close_notify */
            SSF_ASSERT((pt[0] == 1u) && (pt[1] == 0u));
        }
        else
        {
            /* No */
            size_t at2 = _utMock[0].outLen;
            size_t recLen2;

            /* The second request goes out under the next client sequence number */
            SSF_ASSERT((strcmp(rec.log, "CHD") == 0) && (rec.result == SSF_HTTPC_RESULT_OK));
            SSF_ASSERT((conn->state == SSF_HTTPC_STATE_READY) && (_utMock[0].closeCount == 0u));
            _SSFHTTPCUTRecReset(&rec);
            _SSFHTTPCUTGet(conn, &rec);
            _SSFHTTPCUTDrain();
            for (k = 0; (k < 5u) && (conn->state != SSF_HTTPC_STATE_RECV_HEAD); k++)
            {
                _SSFHTTPCUTPump();
            }
            SSF_ASSERT((conn->state == SSF_HTTPC_STATE_RECV_HEAD) && (_utMock[0].openCount == 1u));
            recLen2 = ((size_t)_utMock[0].out[at2 + 3u] << 8) | _utMock[0].out[at2 + 4u];
            SSF_ASSERT(_utMock[0].outLen == (at2 + 5u + recLen2));
            SSFTLSDeriveTrafficKeys(SSF_HMAC_HASH_SHA256, cAp,
                                    sizeof(cAp), key16, sizeof(key16), iv,
                                    sizeof(iv));
            memset(&cst, 0, sizeof(cst));
            SSFTLSRecordStateInit(&cst, SSF_TLS_CS_AES_128_GCM_SHA256, key16, sizeof(key16), iv,
                                  sizeof(iv));
            SSF_ASSERT(SSFTLSRecordDecrypt(&cst, &_utMock[0].out[at], &_utMock[0].out[at + 5u],
                                           ((size_t)_utMock[0].out[at + 3u] << 8) |
                                           _utMock[0].out[at + 4u], pt, sizeof(pt), &ptLen,
                                           &ct));
            SSF_ASSERT(SSFTLSRecordDecrypt(&cst, &_utMock[0].out[at2],
                                           &_utMock[0].out[at2 + 5u], recLen2, pt, sizeof(pt),
                                           &ptLen, &ct));
            SSFTLSRecordStateDeInit(&cst);
            SSF_ASSERT((ct == SSF_TLS_CT_APPLICATION) && (ptLen == conn->txLen) &&
                       (memcmp(pt, conn->txBuf, ptLen) == 0));

            /* Its response, then the server's close_notify while READY: PEER_CLOSED */
            SSF_ASSERT(SSFTLSRecordEncrypt(&st, SSF_TLS_CT_APPLICATION,
                                           (const uint8_t *)"HTTP/1.1 204 No Content\r\n\r\n",
                                           27u, pt, sizeof(pt), &recLen2));
            _SSFHTTPCUTMockIn(0, pt, recLen2);
            _SSFHTTPCUTPumpUntil(&rec, 'D');
            SSF_ASSERT((strcmp(rec.log, "HD") == 0) && (rec.status == 204u));
            SSF_ASSERT(SSFTLSRecordEncrypt(&st, SSF_TLS_CT_ALERT, closeNotify,
                                           sizeof(closeNotify), pt, sizeof(pt), &recLen2));
            _SSFHTTPCUTMockIn(0, pt, recLen2);
            _SSFHTTPCUTPumpUntil(&rec, 'X');
            SSF_ASSERT(strcmp(rec.log, "HDX") == 0);
            SSF_ASSERT(rec.reason == SSF_HTTPC_REASON_PEER_CLOSED);
            SSF_ASSERT((conn->state == SSF_HTTPC_STATE_IDLE) && (_utMock[0].closeCount == 1u));
        }
        SSFTLSRecordStateDeInit(&st);
        /* Still open? */
        if (conn->magic != 0u)
        {
            /* Yes, closed */
            SSFHTTPCClose(conn);
            _SSFHTTPCUTDrain();
        }
        SSF_ASSERT(_utWipedCount == (5u + i));
    }
#endif
    _ssfhttpcReleaseHookForTest = NULL;
    SSFHTTPCDeInit();
    SSF_ASSERT(_ssfhttpcAllocCountForTest == _ssfhttpcFreeCountForTest);
}
#endif /* SSF_HTTPC_CONFIG_ENABLE_TLS */

/* The idleTimeout of connections _SSFHTTPCUTConnected() opens, if not 0 */
static SSFPortTick_t _utIdle;

/* --------------------------------------------------------------------------------------------- */
/* Opens a connection over mock i logging to rec, requests req and pumps until connected.        */
/* --------------------------------------------------------------------------------------------- */
static SSFHTTPCConn_t *_SSFHTTPCUTConnected(uint32_t i, SSFHTTPCUTRec_t *rec,
                                            SSFHTTPCReq_t *req)
{
    static const SSFNetIOResult_t ok[] = { SSF_NET_IO_SUCCESS };
    SSFHTTPCConnOpts_t opts;
    SSFHTTPCConn_t *conn;

    SSF_REQUIRE(rec != NULL);
    SSF_REQUIRE(req != NULL);

    _SSFHTTPCUTOpts(&opts, SSF_HTTPC_UT_HOSTNAME, i);
    if (_utIdle != 0u) opts.idleTimeout = _utIdle;
    conn = _SSFHTTPCUTOpenRec(&opts, rec);
    _utMock[i].pollSeqOpt = ok;
    _utMock[i].pollSeqLen = 1u;
    req->doneFn = _SSFHTTPCUTRecDone;
    req->ctxOpt = rec;
    SSF_ASSERT(SSFHTTPCRequest(conn, req));
    _SSFHTTPCUTDrain();
    _SSFHTTPCUTPump();
    SSF_ASSERT(strcmp(rec->log, "C") == 0);
    SSF_ASSERT(SSFHTTPCGetState(conn) == SSF_HTTPC_STATE_SENDING);
    return conn;
}

/* --------------------------------------------------------------------------------------------- */
/* Pumps until conn leaves SENDING or n pumps; returns how many Task calls returned true (A03).  */
/* --------------------------------------------------------------------------------------------- */
static uint32_t _SSFHTTPCUTSendAll(const SSFHTTPCConn_t *conn, uint32_t n)
{
    uint32_t more = 0;

    SSF_REQUIRE(conn != NULL);

    while ((n > 0u) && (conn->state == SSF_HTTPC_STATE_SENDING))
    {
        if (SSFHTTPCTask(NULL)) more++;
        _SSFHTTPCUTDrain();
        n--;
    }
    return more;
}

/* --------------------------------------------------------------------------------------------- */
/* Checks sending: exact bytes, partial sends and stalls, failures, Close, and fairness.         */
/* --------------------------------------------------------------------------------------------- */
static void _SSFHTTPCUTSending(void)
{
    static const SSFHTTPCUTSendStep_t one[] = { { SSF_NET_IO_SUCCESS, 1u } };
    static const SSFHTTPCUTSendStep_t stalls[] =
    {
        { SSF_NET_IO_WANT_WRITE, 0 }, { SSF_NET_IO_SUCCESS, 7u }, { SSF_NET_IO_WANT_READ, 0 },
        { SSF_NET_IO_SUCCESS, 7u }, { SSF_NET_IO_SUCCESS, 0 }, { SSF_NET_IO_SUCCESS, 7u },
        { SSF_NET_IO_WANT_WRITE, 0 }, { SSF_NET_IO_SUCCESS, 7u }
    };
    static const SSFHTTPCUTSendStep_t failFirst[2][1] =
    {
        { { SSF_NET_IO_CLOSED, 0 } }, { { SSF_NET_IO_ERROR, 0 } }
    };
    static const SSFHTTPCUTSendStep_t failMid[2][2] =
    {
        { { SSF_NET_IO_SUCCESS, 10u }, { SSF_NET_IO_CLOSED, 0 } },
        { { SSF_NET_IO_SUCCESS, 10u }, { SSF_NET_IO_ERROR, 0 } }
    };
    static const SSFHTTPCUTSendStep_t over[] = { { SSF_NET_IO_SUCCESS, SSF_HTTPC_UT_OVER } };
    static const char getHead[] = "GET / HTTP/1.1\r\nHost: " SSF_HTTPC_UT_HOSTNAME "\r\n"
                                  "Accept-Encoding: identity\r\n\r\n";
    static const char body[] = "{\"a\":1}";
    SSFHTTPCUTRec_t recs[SSF_HTTPC_CONFIG_MAX_CONNS];
    SSFHTTPCConn_t *conns[SSF_HTTPC_CONFIG_MAX_CONNS];
    uint8_t copy[512];
    SSFHTTPCUTRec_t rec;
    SSFHTTPCConn_t *conn;
    SSFHTTPCReq_t req;
    SSFPortTick_t to;
    uint32_t i;
    uint32_t k;
    uint32_t counts[SSF_HTTPC_CONFIG_MAX_CONNS];
    bool isDone;

    SSFHTTPCInit();

    /* Exact bytes, from the tx buffer, which is left as it was (D06): GET, POST, empty PUT */
    for (i = 0; i < 3u; i++)
    {
        _SSFHTTPCUTReq(&req, (i == 0u) ? "GET" : ((i == 1u) ? "POST" : "PUT"), "/");
        /* A POST with a body? */
        if (i == 1u)
        {
            /* Yes */
            req.bodyOpt = (const uint8_t *)body;
            req.bodyLen = sizeof(body) - 1u;
        }
        conn = _SSFHTTPCUTConnected(0, &rec, &req);
        memcpy(copy, conn->txBuf, conn->txLen);
        SSF_ASSERT(_SSFHTTPCUTSendAll(conn, 5u) == 1u);
        SSF_ASSERT(SSFHTTPCGetState(conn) == SSF_HTTPC_STATE_RECV_HEAD);
        SSF_ASSERT((_utMock[0].outLen == conn->txLen) && (_utMock[0].sendCount == 1u));
        SSF_ASSERT(memcmp(_utMock[0].out, conn->txBuf, conn->txLen) == 0);
        SSF_ASSERT(memcmp(copy, conn->txBuf, conn->txLen) == 0);
        if (i == 0u) SSF_ASSERT(_SSFHTTPCUTHeadIs(conn, getHead));
        /* A POST with a body? */
        if (i == 1u)
        {
            /* Yes, sent right after the head */
            SSF_ASSERT(memcmp(&_utMock[0].out[conn->txLen - req.bodyLen], body, req.bodyLen) == 0);
        }
        SSF_ASSERT((strcmp(rec.log, "C") == 0) && SSFHTTPCIsBusy(conn));
        SSFHTTPCClose(conn);
        _SSFHTTPCUTDrain();
        SSF_ASSERT((strcmp(rec.log, "CDX") == 0) && (rec.reason == SSF_HTTPC_REASON_APP_CLOSE));
    }

    /* One byte per send(): Task returns true for every byte, the last too (A03) */
    _SSFHTTPCUTReq(&req, "GET", "/");
    conn = _SSFHTTPCUTConnected(0, &rec, &req);
    _utMock[0].sendSeqOpt = one;
    _utMock[0].sendSeqLen = 1u;
    SSF_ASSERT(_SSFHTTPCUTSendAll(conn, 1000u) == (uint32_t)conn->txLen);
    SSF_ASSERT((_utMock[0].sendCount == conn->txLen) && (_utMock[0].outLen == conn->txLen));
    SSF_ASSERT(memcmp(_utMock[0].out, getHead, conn->txLen) == 0);
    SSF_ASSERT(SSFHTTPCGetState(conn) == SSF_HTTPC_STATE_RECV_HEAD);
    SSFHTTPCClose(conn);
    _SSFHTTPCUTDrain();

    /* Stalls between takes: each lowers the next timeout to the poll ticks (U42), no byte lost */
    conn = _SSFHTTPCUTConnected(0, &rec, &req);
    _utMock[0].sendSeqOpt = stalls;
    _utMock[0].sendSeqLen = sizeof(stalls) / sizeof(stalls[0]);
    for (k = 0; (k < 100u) && (conn->state == SSF_HTTPC_STATE_SENDING); k++)
    {
        SSFNetIOResult_t r = stalls[_utMock[0].sendPos].r;
        size_t take = stalls[_utMock[0].sendPos].take;

        to = SSF_MAX_NEXT_TIMEOUT;
        SSF_ASSERT(SSFHTTPCTask(&to) == ((r == SSF_NET_IO_SUCCESS) && (take > 0u)));
        SSF_ASSERT(to == (((r == SSF_NET_IO_SUCCESS) && (take > 0u)) ?
                          SSF_MAX_NEXT_TIMEOUT : (SSFPortTick_t)SSF_HTTPC_CONFIG_OPEN_POLL_TICKS));
        _SSFHTTPCUTDrain();
    }
    SSF_ASSERT((_utMock[0].outLen == conn->txLen) && (memcmp(_utMock[0].out, getHead, 4u) == 0));
    SSF_ASSERT(memcmp(_utMock[0].out, getHead, conn->txLen) == 0);
    SSF_ASSERT(SSFHTTPCGetState(conn) == SSF_HTTPC_STATE_RECV_HEAD);
    SSFHTTPCClose(conn);
    _SSFHTTPCUTDrain();

    /* CLOSED / ERROR on the first send and mid-request: CLOSED event, then doneFn; reconnects */
    for (i = 0; i < 4u; i++)
    {
        SSFHTTPCResult_t result = ((i % 2u) == 0u) ? SSF_HTTPC_RESULT_PEER_CLOSED :
                                                     SSF_HTTPC_RESULT_TRANSPORT_ERROR;

        conn = _SSFHTTPCUTConnected(0, &rec, &req);
        _utMock[0].sendSeqOpt = (i < 2u) ? failFirst[i % 2u] : failMid[i % 2u];
        _utMock[0].sendSeqLen = (i < 2u) ? 1u : 2u;
        (void)_SSFHTTPCUTSendAll(conn, 5u);
        SSF_ASSERT((strcmp(rec.log, "CXD") == 0) && (rec.result == result));
        SSF_ASSERT(rec.reason == (((i % 2u) == 0u) ? SSF_HTTPC_REASON_PEER_CLOSED :
                                                    SSF_HTTPC_REASON_TRANSPORT_ERROR));
        SSF_ASSERT((rec.stateAtDone == SSF_HTTPC_STATE_IDLE) && (_utMock[0].closeCount == 1u));
        SSF_ASSERT(_utMock[0].outLen == ((i < 2u) ? 0u : 10u));
        SSF_ASSERT(SSFHTTPCGetState(conn) == SSF_HTTPC_STATE_IDLE);

        /* The next request connects again and sends from its first byte */
        _utMock[0].sendSeqOpt = NULL;
        _utMock[0].outLen = 0;
        rec.len = 0;
        _SSFHTTPCUTGet(conn, &rec);
        _SSFHTTPCUTDrain();
        _SSFHTTPCUTPump();
        (void)_SSFHTTPCUTSendAll(conn, 5u);
        SSF_ASSERT((strcmp(rec.log, "C") == 0) && (_utMock[0].openCount == 2u));
        SSF_ASSERT((_utMock[0].outLen == conn->txLen) &&
                   (memcmp(_utMock[0].out, getHead, conn->txLen) == 0));
        SSFHTTPCClose(conn);
        _SSFHTTPCUTDrain();
    }

    /* Close part-way through: cancelled, CLOSED (APP_CLOSE), no send() after it */
    conn = _SSFHTTPCUTConnected(0, &rec, &req);
    _utMock[0].sendSeqOpt = one;
    _utMock[0].sendSeqLen = 1u;
    (void)_SSFHTTPCUTSendAll(conn, 3u);
    SSFHTTPCClose(conn);
    k = _utMock[0].sendCount;
    _SSFHTTPCUTPump();
    _SSFHTTPCUTPump();
    SSF_ASSERT((_utMock[0].sendCount == k) && (_utMock[0].outLen == 3u));
    SSF_ASSERT((strcmp(rec.log, "CDX") == 0) && (rec.result == SSF_HTTPC_RESULT_CANCELLED));
    SSF_ASSERT((rec.reason == SSF_HTTPC_REASON_APP_CLOSE) && (_utMock[0].closeCount == 1u));

#if SSF_CONFIG_ENABLE_THREAD_SUPPORT == 1
    /* An outcome posted and not yet handled, then Close(): only CANCELLED and APP_CLOSE */
    for (i = 0; i < 2u; i++)
    {
        conn = _SSFHTTPCUTConnected(0, &rec, &req);
        _utMock[0].sendSeqOpt = (i == 0u) ? NULL : failFirst[0];
        _utMock[0].sendSeqLen = 1u;
        (void)SSFHTTPCTask(NULL);
        (void)SSFHTTPCTask(NULL);
        SSF_ASSERT(_utMock[0].sendCount == 1u);
        SSFHTTPCClose(conn);
        _SSFHTTPCUTDrain();
        SSF_ASSERT((strcmp(rec.log, "CDX") == 0) && (rec.result == SSF_HTTPC_RESULT_CANCELLED));
        SSF_ASSERT((rec.reason == SSF_HTTPC_REASON_APP_CLOSE) && (_utMock[0].closeCount == 1u));
    }
#endif

    /* A streamed request whose bodyOutFn ends short of its declared 10 bytes: ABORTED (M09) */
    _SSFHTTPCUTReq(&req, "PUT", "/f");
    req.bodyOutFnOpt = _SSFHTTPCUTBodyOut;
    req.bodyStreamLen = 10u;
    conn = _SSFHTTPCUTConnected(0, &rec, &req);
    (void)_SSFHTTPCUTSendAll(conn, 5u);
    SSF_ASSERT((strcmp(rec.log, "CXD") == 0) && (rec.result == SSF_HTTPC_RESULT_ABORTED));
    SSF_ASSERT((_utMock[0].sendCount == 1u) && (_utMock[0].outLen == conn->txHeadLen));
    SSFHTTPCClose(conn);
    _SSFHTTPCUTDrain();

    /* Every slot sending at once, taking 1..MAX bytes per send(): at most one send() per call */
    for (i = 0; i < SSF_HTTPC_CONFIG_MAX_CONNS; i++)
    {
        static SSFHTTPCUTSendStep_t takes[SSF_HTTPC_CONFIG_MAX_CONNS];

        takes[i].r = SSF_NET_IO_SUCCESS;
        takes[i].take = i + 1u;
        _SSFHTTPCUTReq(&req, "GET", "/");
        conns[i] = _SSFHTTPCUTConnected(i, &recs[i], &req);
        _utMock[i].sendSeqOpt = &takes[i];
        _utMock[i].sendSeqLen = 1u;
    }
    for (k = 0, isDone = false; (k < 200u) && (isDone == false); k++)
    {
        for (i = 0; i < SSF_HTTPC_CONFIG_MAX_CONNS; i++) counts[i] = _utMock[i].sendCount;
        _SSFHTTPCUTPump();
        isDone = true;
        for (i = 0; i < SSF_HTTPC_CONFIG_MAX_CONNS; i++)
        {
            SSF_ASSERT((_utMock[i].sendCount - counts[i]) <= 1u);
            if (conns[i]->state == SSF_HTTPC_STATE_SENDING) isDone = false;
        }
    }
    for (i = 0; i < SSF_HTTPC_CONFIG_MAX_CONNS; i++)
    {
        SSF_ASSERT(SSFHTTPCGetState(conns[i]) == SSF_HTTPC_STATE_RECV_HEAD);
        SSF_ASSERT(_utMock[i].sendCount == ((conns[i]->txLen + i) / (i + 1u)));
        SSF_ASSERT(memcmp(_utMock[i].out, getHead, conns[i]->txLen) == 0);
        SSFHTTPCClose(conns[i]);
    }
    _SSFHTTPCUTDrain();

    /* A transport claiming more bytes than it was offered asserts */
    _SSFHTTPCUTReq(&req, "GET", "/");
    conn = _SSFHTTPCUTConnected(0, &rec, &req);
    _utMock[0].sendSeqOpt = over;
    _utMock[0].sendSeqLen = 1u;
    SSF_ASSERT_TEST((void)SSFHTTPCTask(NULL));
    _utMock[0].sendSeqOpt = NULL;
    (void)_SSFHTTPCUTSendAll(conn, 5u);
    SSFHTTPCClose(conn);
    _SSFHTTPCUTDrain();
    SSFHTTPCDeInit();
    SSF_ASSERT(_ssfhttpcAllocCountForTest == _ssfhttpcFreeCountForTest);
}

/* The method and maxBodyLen of the request _SSFHTTPCUTAwaiting() makes */
static const char *_utAwaitMethod = "GET";
static uint64_t _utAwaitMaxBody;

/* --------------------------------------------------------------------------------------------- */
/* Opens over mock i with opts, requests / and pumps until it is sent (RECV_HEAD).               */
/* --------------------------------------------------------------------------------------------- */

static SSFHTTPCConn_t *_SSFHTTPCUTAwaiting(SSFHTTPCConnOpts_t *opts, uint32_t i,
                                           SSFHTTPCUTRec_t *rec, SSFPortTick_t responseTimeoutOpt)
{
    static const SSFNetIOResult_t ok[] = { SSF_NET_IO_SUCCESS };
    SSFHTTPCConn_t *conn;
    SSFHTTPCReq_t req;
    uint32_t k;

    SSF_REQUIRE(opts != NULL);
    SSF_REQUIRE(rec != NULL);

    conn = _SSFHTTPCUTOpenRec(opts, rec);
    _utMock[i].pollSeqOpt = ok;
    _utMock[i].pollSeqLen = 1u;
    _SSFHTTPCUTReq(&req, _utAwaitMethod, "/");
    req.doneFn = _SSFHTTPCUTRecDone;
    req.headFnOpt = _SSFHTTPCUTRecHead;
    req.bodyInFnOpt = _SSFHTTPCUTRecBody;
    req.ctxOpt = rec;
    req.responseTimeoutOpt = responseTimeoutOpt;
    req.maxBodyLen = _utAwaitMaxBody;
    req.totalTimeoutOpt = _utTotal;
    SSF_ASSERT(SSFHTTPCRequest(conn, &req));
    _SSFHTTPCUTDrain();
    for (k = 0; (k < 3u) && (conn->state != SSF_HTTPC_STATE_RECV_HEAD); k++) _SSFHTTPCUTPump();
    SSF_HTTPC_UT_CHECK((strcmp(rec->log, "C") == 0) && (conn->state == SSF_HTTPC_STATE_RECV_HEAD));
    return conn;
}

/* --------------------------------------------------------------------------------------------- */
/* Opens over mock 0, not kept after a response (keepAliveIdle 0), and waits for the response.  */
/* --------------------------------------------------------------------------------------------- */
static SSFHTTPCConn_t *_SSFHTTPCUTAwait(SSFHTTPCUTRec_t *rec)
{
    SSFHTTPCConnOpts_t opts;

    SSF_REQUIRE(rec != NULL);

    _SSFHTTPCUTOpts(&opts, SSF_HTTPC_UT_HOSTNAME, 0);
    opts.keepAliveIdle = 0;
    return _SSFHTTPCUTAwaiting(&opts, 0, rec, 0);
}

/* --------------------------------------------------------------------------------------------- */
/* Feeds inStr to mock 0 and pumps n times.                                                      */
/* --------------------------------------------------------------------------------------------- */
static void _SSFHTTPCUTFeed(const char *inStr, uint32_t n)
{
    SSF_REQUIRE(inStr != NULL);

    _SSFHTTPCUTMockIn(0, inStr, strlen(inStr));
    while (n > 0u)
    {
        _SSFHTTPCUTPump();
        n--;
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Closes conn and lets ssfsm handle it.                                                         */
/* --------------------------------------------------------------------------------------------- */
static void _SSFHTTPCUTEnd(SSFHTTPCConn_t *conn)
{
    SSF_REQUIRE(conn != NULL);

    SSFHTTPCClose(conn);
    _SSFHTTPCUTDrain();
}

/* --------------------------------------------------------------------------------------------- */
/* Checks that rec saw the request fail with result and reason after connecting, status 0.       */
/* --------------------------------------------------------------------------------------------- */
static void _SSFHTTPCUTFailed(const SSFHTTPCConn_t *conn, const SSFHTTPCUTRec_t *rec,
                              SSFHTTPCResult_t result, SSFHTTPCReason_t reason)
{
    SSF_REQUIRE(conn != NULL);
    SSF_REQUIRE(rec != NULL);

    SSF_HTTPC_UT_CHECK((strcmp(rec->log, "CXD") == 0) && (rec->result == result) &&
                       (rec->status == 0u));
    SSF_HTTPC_UT_CHECK((rec->reason == reason) && (rec->stateAtDone == SSF_HTTPC_STATE_IDLE));
    SSF_HTTPC_UT_CHECK((conn->state == SSF_HTTPC_STATE_IDLE) && (conn->isBusy == false));
    SSF_HTTPC_UT_CHECK(_utMock[0].closeCount == 1u);
}

/* --------------------------------------------------------------------------------------------- */
/* Checks MAX_FIELDS fields are accepted through the client, one more MALFORMED (V02, V03).      */
/* --------------------------------------------------------------------------------------------- */
static void _SSFHTTPCUTFieldCap(void)
{
    static char head[24u + (4u * 256u)];
    SSFHTTPCConnOpts_t opts;
    SSFHTTPCUTRec_t rec;
    SSFHTTPCConn_t *conn;
    size_t len;
    uint32_t i;
    uint32_t k;

    SSFHTTPCInit();
    for (i = 0; i < 2u; i++)
    {
        _SSFHTTPCUTOpts(&opts, SSF_HTTPC_UT_HOSTNAME, 0);
        opts.keepAliveIdle = 0;
        opts.rxBufSize = 2048u;
        conn = _SSFHTTPCUTAwaiting(&opts, 0, &rec, 0);
        memcpy(head, "HTTP/1.1 204 No Content\r\n", 25u);
        len = 25u;
        for (k = 0; k < (SSF_HTTP_CONFIG_MAX_FIELDS + i); k++)
        {
            memcpy(&head[len], "a:\r\n", 4u);
            len += 4u;
        }
        memcpy(&head[len], "\r\n", 3u);
        _SSFHTTPCUTFeed(head, 1u);
        /* Exactly at the field limit? */
        if (i == 0u)
        {
            /* Yes, accepted */
            SSF_ASSERT((strcmp(rec.log, "CHXD") == 0) && (rec.result == SSF_HTTPC_RESULT_OK));
            SSF_ASSERT(rec.headFieldCount == SSF_HTTP_CONFIG_MAX_FIELDS);
        }
        else _SSFHTTPCUTFailed(conn, &rec, SSF_HTTPC_RESULT_MALFORMED, SSF_HTTPC_REASON_PROTOCOL);
        _SSFHTTPCUTEnd(conn);
    }
    SSFHTTPCDeInit();
}

/* --------------------------------------------------------------------------------------------- */
/* Checks receiving the response head: interims, limits, failures, headFn, responseTimeout.      */
/* --------------------------------------------------------------------------------------------- */
static void _SSFHTTPCUTHead(void)
{
    static const char ok200[] = "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n"
                                "Content-Length: 5\r\n\r\nhello";
    static const char interim100[] = "HTTP/1.1 100 Continue\r\n\r\n";
    static const SSFHTTPCUTSendStep_t blocked[] = { { SSF_NET_IO_WANT_WRITE, 0 } };
    static const SSFNetIOResult_t connectOk[] = { SSF_NET_IO_SUCCESS };
    SSFHTTPCUTRec_t recs[SSF_HTTPC_CONFIG_MAX_CONNS];
    SSFHTTPCConn_t *conns[SSF_HTTPC_CONFIG_MAX_CONNS];
    uint32_t counts[SSF_HTTPC_CONFIG_MAX_CONNS];
    SSFHTTPCConnOpts_t opts;
    SSFHTTPCUTRec_t rec;
    SSFHTTPCConn_t *conn;
    char head[600];
    size_t len;
    size_t lfs;
    uint32_t parses;
    uint32_t i;
    uint32_t k;

    SSFHTTPCInit();

    /* T1 A final head: headFn sees it, then RECV_BODY with the head dropped, the body in place */
    conn = _SSFHTTPCUTAwait(&rec);
    _SSFHTTPCUTFeed(ok200, 1u);
    SSF_ASSERT((strcmp(rec.log, "CH") == 0) && (rec.headStatus == 200u));
    SSF_ASSERT((rec.headMinor == 1u) && (rec.headFieldCount == 2u));
    SSF_ASSERT((SSFHTTPCGetState(conn) == SSF_HTTPC_STATE_RECV_BODY) && SSFHTTPCIsBusy(conn));
    SSF_ASSERT((conn->rxLen == 5u) && (memcmp(conn->rxBuf, "hello", 5u) == 0));

    /* The buffered body is offered without another read, and completes the request */
    k = _utMock[0].recvCount;
    _SSFHTTPCUTPump();
    SSF_ASSERT(_utMock[0].recvCount == k);
    SSF_ASSERT((strcmp(rec.log, "CHXD") == 0) && (rec.result == SSF_HTTPC_RESULT_OK));
    SSF_ASSERT((rec.bodyLen == 5u) && (memcmp(rec.body, "hello", 5u) == 0));
    SSF_ASSERT(rec.reason == SSF_HTTPC_REASON_NOT_PERSISTENT);
    _SSFHTTPCUTEnd(conn);

    /* T2 One byte per recv(): parsed only when an LF arrives (D10) */
    len = sizeof(ok200) - 1u;
    for (i = 0, lfs = 0; i < len; i++) { if (ok200[i] == '\n') lfs++; }
    conn = _SSFHTTPCUTAwait(&rec);
    _utMock[0].recvCap = 1u;
    parses = _ssfhttpcParseCountForTest;
    _SSFHTTPCUTFeed(ok200, (uint32_t)len);
    SSF_ASSERT((strcmp(rec.log, "CHXD") == 0) && (rec.headStatus == 200u));
    /* + the HEAD handler's */
    SSF_ASSERT((_ssfhttpcParseCountForTest - parses) == (lfs + 1u));
    SSF_ASSERT((rec.bodyLen == 5u) && (memcmp(rec.body, "hello", 5u) == 0));
    _SSFHTTPCUTEnd(conn);

    /* T2 recv() taking nothing (SUCCESS with 0, WANT_WRITE from a TLS session) is no failure */
    for (i = 0; i < 2u; i++)
    {
        conn = _SSFHTTPCUTAwait(&rec);
        _utMock[0].recvStall = (i == 0u) ? SSF_NET_IO_SUCCESS : SSF_NET_IO_WANT_WRITE;
        _utMock[0].isRecvStall = true;
        k = _utMock[0].recvCount;
        _SSFHTTPCUTFeed(ok200, 1u);
        SSF_ASSERT((rec.len == 1u) && (conn->rxLen == 0u) && (_utMock[0].recvCount == (k + 1u)));
        _SSFHTTPCUTPump();
        SSF_ASSERT((strncmp(rec.log, "CH", 2u) == 0) && (rec.headStatus == 200u));
        _SSFHTTPCUTEnd(conn);
    }

    /* T2 The head split at every byte */
    for (i = 1u; i < len; i++)
    {
        conn = _SSFHTTPCUTAwait(&rec);
        memcpy(head, ok200, i);
        head[i] = '\0';
        _SSFHTTPCUTFeed(head, 1u);
        SSF_ASSERT(((i < (len - 5u)) ? (rec.headCount == 0u) : (rec.headCount == 1u)));
        _SSFHTTPCUTMockIn(0, &ok200[i], len - i);
        _SSFHTTPCUTPumpUntil(&rec, 'D');
        SSF_ASSERT((strcmp(rec.log, "CHXD") == 0) && (rec.headStatus == 200u));
        SSF_ASSERT((rec.result == SSF_HTTPC_RESULT_OK) && (rec.bodyLen == 5u) &&
                   (memcmp(rec.body, "hello", 5u) == 0));
        _SSFHTTPCUTEnd(conn);
    }

    /* T3 Interims: 100 then 200 in one read, 103 then 200 in two; headFn sees the 200 only */
    /* Are interim heads allowed? */
    if (SSF_HTTPC_CONFIG_MAX_INTERIM >= 1u)
    {
        /* Yes */
        conn = _SSFHTTPCUTAwait(&rec);
        _SSFHTTPCUTFeed("HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\n\r\nxy", 1u);
        SSF_ASSERT((strcmp(rec.log, "CH") == 0) && (rec.headCount == 1u) &&
                   (rec.headStatus == 200u));
        SSF_ASSERT((conn->rxLen == 2u) && (memcmp(conn->rxBuf, "xy", 2u) == 0));
        _SSFHTTPCUTEnd(conn);
        conn = _SSFHTTPCUTAwait(&rec);
        _SSFHTTPCUTFeed("HTTP/1.1 103 Early Hints\r\nLink: </s.css>; rel=preload\r\n\r\n", 1u);
        SSF_ASSERT((rec.headCount == 0u) && (conn->rxLen == 0u));
        _SSFHTTPCUTFeed("HTTP/1.1 204 No Content\r\n\r\n", 1u);
        /* U46 */
        SSF_ASSERT((strcmp(rec.log, "CHXD") == 0) && (rec.headStatus == 204u));
        _SSFHTTPCUTEnd(conn);
    }

    /* T3 MAX_INTERIM interims are skipped; one more, or a 101 alone, is MALFORMED */
    for (i = 0; i < 3u; i++)
    {
        conn = _SSFHTTPCUTAwait(&rec);
        for (k = 0; k < ((i == 2u) ? 0u : (SSF_HTTPC_CONFIG_MAX_INTERIM + i)); k++)
        {
            _SSFHTTPCUTFeed(interim100, 0);
        }
        if (i == 2u) _SSFHTTPCUTFeed("HTTP/1.1 101 Switching Protocols\r\n\r\n", 0);
        _SSFHTTPCUTFeed("HTTP/1.1 200 OK\r\n\r\n", 1u);
        /* Many interims (a large MAX_INTERIM) take more than one rx buffer: read them all */
        for (k = 0; (k < 64u) && (_utMock[0].inPos < _utMock[0].inLen); k++) _SSFHTTPCUTPump();
        /* Exactly MAX_INTERIM interims? */
        if (i == 0u)
        {
            /* Yes, skipped; the head dropped, no body bytes yet */
            SSF_ASSERT((strcmp(rec.log, "CH") == 0) && (rec.headStatus == 200u));
            /* The head dropped, no body bytes yet */
            SSF_ASSERT(conn->rxLen == 0u);
            _SSFHTTPCUTEnd(conn);
        }
        else
        {
            /* No */
            _SSFHTTPCUTFailed(conn, &rec, SSF_HTTPC_RESULT_MALFORMED, SSF_HTTPC_REASON_PROTOCOL);
            SSF_ASSERT(rec.headCount == 0u);
            _SSFHTTPCUTEnd(conn);
        }
    }

    /* T4 Version: major 1 only; HTTP/1.0 accepted */
    conn = _SSFHTTPCUTAwait(&rec);
    _SSFHTTPCUTFeed("HTTP/2.0 200 OK\r\n\r\n", 1u);
    _SSFHTTPCUTFailed(conn, &rec, SSF_HTTPC_RESULT_MALFORMED, SSF_HTTPC_REASON_PROTOCOL);
    _SSFHTTPCUTEnd(conn);
    conn = _SSFHTTPCUTAwait(&rec);
    _SSFHTTPCUTFeed("HTTP/2.0 100 Continue\r\n\r\n", 1u);
    _SSFHTTPCUTFailed(conn, &rec, SSF_HTTPC_RESULT_MALFORMED, SSF_HTTPC_REASON_PROTOCOL);
    _SSFHTTPCUTEnd(conn);
    conn = _SSFHTTPCUTAwait(&rec);
    _SSFHTTPCUTFeed("HTTP/1.0 200 OK\r\n\r\n", 1u);
    SSF_ASSERT((strcmp(rec.log, "CH") == 0) && (rec.headMinor == 0u));
    _SSFHTTPCUTEnd(conn);

    /* T5 Size: a head of exactly rxBufSize, one byte over, and garbage */
    for (i = 0; i < 2u; i++)
    {
        _SSFHTTPCUTOpts(&opts, SSF_HTTPC_UT_HOSTNAME, 0);
        opts.rxBufSize = SSF_HTTPC_CONFIG_MIN_RX_BUF_SIZE;
        conn = _SSFHTTPCUTAwaiting(&opts, 0, &rec, 0);
        len = SSF_HTTPC_CONFIG_MIN_RX_BUF_SIZE + i;
        memcpy(head, "HTTP/1.1 200 OK\r\nX: ", 20u);
        memset(&head[20], 'a', len - 24u);
        memcpy(&head[len - 4u], "\r\n\r\n", 5u);
        _SSFHTTPCUTFeed(head, 2u);
        /* A head of exactly rxBufSize? */
        if (i == 0u)
        {
            /* Yes, accepted */
            SSF_ASSERT((strcmp(rec.log, "CH") == 0) && (conn->rxLen == 0u));
            _SSFHTTPCUTEnd(conn);
        }
        else
        {
            /* No */
            _SSFHTTPCUTFailed(conn, &rec, SSF_HTTPC_RESULT_HEAD_TOO_LARGE,
                              SSF_HTTPC_REASON_PROTOCOL);
            _SSFHTTPCUTEnd(conn);
        }
    }
    conn = _SSFHTTPCUTAwait(&rec);
    _SSFHTTPCUTFeed("garbage", 1u);
    SSF_ASSERT(rec.len == 1u);
    _SSFHTTPCUTFeed("\r\n", 1u);
    _SSFHTTPCUTFailed(conn, &rec, SSF_HTTPC_RESULT_MALFORMED, SSF_HTTPC_REASON_PROTOCOL);
    _SSFHTTPCUTEnd(conn);

    /* T5 An rx buffer above the parser's 65535-byte limit: HEAD_TOO_LARGE at the limit */
    _SSFHTTPCUTOpts(&opts, SSF_HTTPC_UT_HOSTNAME, 0);
    opts.rxBufSize = 70000u;
    conn = _SSFHTTPCUTAwaiting(&opts, 0, &rec, 0);
    _SSFHTTPCUTFeed("HTTP/1.1 200 OK\r\nX: ", 1u);
    _utMock[0].fill = 'a';
    _utMock[0].recvCap = 1000u;
    for (k = 0; (k < 100u) && (rec.len == 1u); k++) _SSFHTTPCUTPump();
    _SSFHTTPCUTFailed(conn, &rec, SSF_HTTPC_RESULT_HEAD_TOO_LARGE, SSF_HTTPC_REASON_PROTOCOL);
    SSF_ASSERT((conn->rxLen >= SSF_HTTP_HDR_MAX_HEAD_SIZE) &&
               (conn->rxLen < (SSF_HTTP_HDR_MAX_HEAD_SIZE + 1000u)));
    _SSFHTTPCUTEnd(conn);

    /* T6 recv() CLOSED / ERROR before any byte and mid-head; the next request starts afresh */
    for (i = 0; i < 4u; i++)
    {
        conn = _SSFHTTPCUTAwait(&rec);
        if (i >= 2u) _SSFHTTPCUTFeed("HTTP/1.1 200 OK\r\n", 1u);
        if ((i % 2u) == 0u) _utMock[0].isInClosed = true;
        else _utMock[0].isInError = true;
        _SSFHTTPCUTPump();
        _SSFHTTPCUTFailed(conn, &rec, ((i % 2u) == 0u) ? SSF_HTTPC_RESULT_PEER_CLOSED :
                                                       SSF_HTTPC_RESULT_TRANSPORT_ERROR,
                          ((i % 2u) == 0u) ? SSF_HTTPC_REASON_PEER_CLOSED :
                                             SSF_HTTPC_REASON_TRANSPORT_ERROR);
        _utMock[0].isInClosed = false;
        _utMock[0].isInError = false;
        rec.len = 0;
        _SSFHTTPCUTGet(conn, &rec);
        _SSFHTTPCUTDrain();
        for (k = 0; (k < 3u) && (conn->state != SSF_HTTPC_STATE_RECV_HEAD); k++)
        {
            _SSFHTTPCUTPump();
        }
        SSF_ASSERT(conn->rxLen == 0u);
        _SSFHTTPCUTFeed(ok200, 1u);
        /* "hello" */
        SSF_ASSERT((strcmp(rec.log, "CH") == 0) && (conn->rxLen == 5u));
        _SSFHTTPCUTEnd(conn);
    }

    /* T7 headFn refuses: ABORTED with the status, CLOSED (CANCELLED); no headFn is fine */
    conn = _SSFHTTPCUTAwait(&rec);
    rec.isHeadRefused = true;
    _SSFHTTPCUTFeed(ok200, 1u);
    SSF_ASSERT((strcmp(rec.log, "CHXD") == 0) && (rec.result == SSF_HTTPC_RESULT_ABORTED));
    SSF_ASSERT(rec.status == 200u);
    SSF_ASSERT((rec.reason == SSF_HTTPC_REASON_CANCELLED) && (_utMock[0].closeCount == 1u));
    SSF_ASSERT(SSFHTTPCGetState(conn) == SSF_HTTPC_STATE_IDLE);
    _SSFHTTPCUTEnd(conn);
    conn = _SSFHTTPCUTAwait(&rec);
    conn->req.headFnOpt = NULL;
    _SSFHTTPCUTFeed(ok200, 1u);
    SSF_ASSERT((strcmp(rec.log, "C") == 0) &&
               (SSFHTTPCGetState(conn) == SSF_HTTPC_STATE_RECV_BODY));
    _SSFHTTPCUTEnd(conn);

    /* T8 responseTimeout: the connection's, then the request's override (D12) */
    _SSFHTTPCUTOpts(&opts, SSF_HTTPC_UT_HOSTNAME, 0);
    opts.responseTimeout = 2u;
    conn = _SSFHTTPCUTAwaiting(&opts, 0, &rec, 0);
    _SSFHTTPCUTPumpUntil(&rec, 'D');
    _SSFHTTPCUTFailed(conn, &rec, SSF_HTTPC_RESULT_RESPONSE_TIMEOUT, SSF_HTTPC_REASON_TIMEOUT);
    _SSFHTTPCUTEnd(conn);
    _SSFHTTPCUTOpts(&opts, SSF_HTTPC_UT_HOSTNAME, 0);
    opts.responseTimeout = 60u * SSF_TICKS_PER_SEC;
    conn = _SSFHTTPCUTAwaiting(&opts, 0, &rec, 2u);
    _SSFHTTPCUTPumpUntil(&rec, 'D');
    _SSFHTTPCUTFailed(conn, &rec, SSF_HTTPC_RESULT_RESPONSE_TIMEOUT, SSF_HTTPC_REASON_TIMEOUT);
    _SSFHTTPCUTEnd(conn);

    /* T8 The response timer does not run while the request is still being sent */
    _SSFHTTPCUTOpts(&opts, SSF_HTTPC_UT_HOSTNAME, 0);
    opts.responseTimeout = 2u;
    conn = _SSFHTTPCUTOpenRec(&opts, &rec);
    _utMock[0].pollSeqOpt = connectOk;
    _utMock[0].pollSeqLen = 1u;
    _utMock[0].sendSeqOpt = blocked;
    _utMock[0].sendSeqLen = 1u;
    _SSFHTTPCUTGet(conn, &rec);
    _SSFHTTPCUTDrain();
    {
        SSFPortTick_t end = SSFPortGetTick64() + 20u;

        while (SSFPortGetTick64() < end) _SSFHTTPCUTPump();
    }
    SSF_ASSERT((strcmp(rec.log, "C") == 0) && (conn->state == SSF_HTTPC_STATE_SENDING));
    _SSFHTTPCUTEnd(conn);

#if SSF_CONFIG_ENABLE_THREAD_SUPPORT == 1
    /* T9 HEAD or LINK_FAIL posted and not yet handled, then Close(): CANCELLED, APP_CLOSE only */
    for (i = 0; i < 2u; i++)
    {
        conn = _SSFHTTPCUTAwait(&rec);
        k = _utMock[0].recvCount;
        _SSFHTTPCUTMockIn(0, ok200, sizeof(ok200) - 1u);
        _utMock[0].isInClosed = (i == 1u);
        if (i == 1u) _utMock[0].inLen = 0;
        (void)SSFHTTPCTask(NULL);
        (void)SSFHTTPCTask(NULL);
        SSF_ASSERT(_utMock[0].recvCount == (k + 1u));
        SSFHTTPCClose(conn);
        _SSFHTTPCUTDrain();
        SSF_ASSERT((strcmp(rec.log, "CDX") == 0) && (rec.result == SSF_HTTPC_RESULT_CANCELLED));
        SSF_ASSERT(rec.reason == SSF_HTTPC_REASON_APP_CLOSE);
    }
#endif

    /* T9 Close while waiting for the head */
    conn = _SSFHTTPCUTAwait(&rec);
    _SSFHTTPCUTEnd(conn);
    SSF_ASSERT((strcmp(rec.log, "CDX") == 0) && (rec.reason == SSF_HTTPC_REASON_APP_CLOSE));

    /* T9 Every slot receiving at once, 1..MAX bytes per recv(): one recv() per slot per call */
    for (i = 0; i < SSF_HTTPC_CONFIG_MAX_CONNS; i++)
    {
        _SSFHTTPCUTOpts(&opts, SSF_HTTPC_UT_HOSTNAME, i);
        conns[i] = _SSFHTTPCUTAwaiting(&opts, i, &recs[i], 0);
        _SSFHTTPCUTMockIn(i, ok200, sizeof(ok200) - 1u);
        _utMock[i].recvCap = 1u + i;
    }
    for (k = 0; k < 200u; k++)
    {
        for (i = 0; i < SSF_HTTPC_CONFIG_MAX_CONNS; i++) counts[i] = _utMock[i].recvCount;
        _SSFHTTPCUTPump();
        for (i = 0; i < SSF_HTTPC_CONFIG_MAX_CONNS; i++)
        {
            SSF_ASSERT((_utMock[i].recvCount - counts[i]) <= 1u);
        }
    }
    for (i = 0; i < SSF_HTTPC_CONFIG_MAX_CONNS; i++)
    {
        /* Each body, read 1..MAX bytes at a time, arrives whole (M06 T10); kept (M07) */
        SSF_ASSERT((strcmp(recs[i].log, "CHD") == 0) && (recs[i].headStatus == 200u));
        SSF_ASSERT(SSFHTTPCGetState(conns[i]) == SSF_HTTPC_STATE_READY);
        SSF_ASSERT((recs[i].result == SSF_HTTPC_RESULT_OK) && (recs[i].bodyLen == 5u) &&
                   (memcmp(recs[i].body, "hello", 5u) == 0));
        SSFHTTPCClose(conns[i]);
    }
    _SSFHTTPCUTDrain();

    /* T11 A transport claiming more bytes than the room asserts */
    conn = _SSFHTTPCUTAwait(&rec);
    _SSFHTTPCUTMockIn(0, ok200, sizeof(ok200) - 1u);
    _utMock[0].isRecvOver = true;
    SSF_ASSERT_TEST((void)SSFHTTPCTask(NULL));
    _utMock[0].isRecvOver = false;
    _SSFHTTPCUTEnd(conn);
    SSFHTTPCDeInit();
    SSF_ASSERT(_ssfhttpcAllocCountForTest == _ssfhttpcFreeCountForTest);
}

/* One framing case: the request method, the response, and what must follow */
typedef struct
{
    const char *method;
    const char *response;
    char outcome;                        /* W waits for the body, O completes OK, F fails */
    SSFHTTPCFraming_t framing;           /* W: the framing chosen */
    uint64_t bodyLeft;                   /* W, LENGTH: the bytes to come */
    SSFHTTPCResult_t result;             /* F: the result */
    SSFHTTPCReason_t reason;             /* O, F: the CLOSED reason */
} SSFHTTPCUTFrame_t;

#define SSF_HTTPC_UT_W(m, r, f, n) \
    { (m), (r), 'W', (f), (n), SSF_HTTPC_RESULT_OK, SSF_HTTPC_REASON_NONE }
#define SSF_HTTPC_UT_O(m, r, why) \
    { (m), (r), 'O', SSF_HTTPC_FRAMING_NONE, 0, SSF_HTTPC_RESULT_OK, (why) }
#define SSF_HTTPC_UT_F(m, r, res) \
    { (m), (r), 'F', SSF_HTTPC_FRAMING_NONE, 0, (res), SSF_HTTPC_REASON_PROTOCOL }

/* RFC 9112 6.3, in its order (plan 1.2), with U46..U49 */
static const SSFHTTPCUTFrame_t _utFrames[] =
{
    /* 1 No body: a HEAD request, 204, 304, whatever the fields say; extra bytes close (U48) */
    SSF_HTTPC_UT_O("HEAD", "HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n",
                   SSF_HTTPC_REASON_NOT_PERSISTENT),
    SSF_HTTPC_UT_O("HEAD", "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n",
                   SSF_HTTPC_REASON_NOT_PERSISTENT),
    SSF_HTTPC_UT_O("GET", "HTTP/1.1 204 No Content\r\nContent-Length: 5\r\n\r\n",
                   SSF_HTTPC_REASON_NOT_PERSISTENT),
    SSF_HTTPC_UT_O("GET", "HTTP/1.1 304 Not Modified\r\nTransfer-Encoding: chunked\r\n\r\n",
                   SSF_HTTPC_REASON_NOT_PERSISTENT),
    SSF_HTTPC_UT_O("GET", "HTTP/1.0 204 No Content\r\nTransfer-Encoding: chunked\r\n\r\n",
                   SSF_HTTPC_REASON_NOT_PERSISTENT),
    SSF_HTTPC_UT_O("GET", "HTTP/1.1 204 No Content\r\n\r\nabc", SSF_HTTPC_REASON_PROTOCOL),
    SSF_HTTPC_UT_O("HEAD", "HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nabc",
                   SSF_HTTPC_REASON_PROTOCOL),
    /* The method is case-sensitive: "head" is not HEAD */
    SSF_HTTPC_UT_W("head", "HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n",
                   SSF_HTTPC_FRAMING_LENGTH, 100u),
    /* U49 Transfer-Encoding in an HTTP/1.0 response: faulty framing */
    SSF_HTTPC_UT_F("GET", "HTTP/1.0 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n",
                   SSF_HTTPC_RESULT_BAD_FRAMING),
    SSF_HTTPC_UT_F("GET", "HTTP/1.0 200 OK\r\nTransfer-Encoding: gzip\r\n"
                          "Content-Length: 5\r\n\r\n",
                   SSF_HTTPC_RESULT_BAD_FRAMING),
    /* 3 Chunked; with Content-Length too it is an error */
    SSF_HTTPC_UT_W("GET", "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked,\r\n\r\n",
                   SSF_HTTPC_FRAMING_CHUNKED, 0),
    SSF_HTTPC_UT_W("GET", "HTTP/1.1 200 OK\r\nTransfer-Encoding:\r\n"
                          "Transfer-Encoding: chunked\r\n\r\n",
                   SSF_HTTPC_FRAMING_CHUNKED, 0),
    SSF_HTTPC_UT_F("GET", "HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip, chunked\r\n"
                          "Content-Length: 5\r\n\r\n",
                   SSF_HTTPC_RESULT_BAD_FRAMING),
    SSF_HTTPC_UT_F("GET", "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n"
                          "Content-Length: 5\r\n\r\n",
                   SSF_HTTPC_RESULT_BAD_FRAMING),
    SSF_HTTPC_UT_F("GET", "HTTP/1.1 200 OK\r\nContent-Length: x\r\n"
                          "Transfer-Encoding: chunked\r\n\r\n",
                   SSF_HTTPC_RESULT_BAD_FRAMING),
    /* 4 Codings other than chunked, final or not: not decodable; invalid codings */
    SSF_HTTPC_UT_F("GET", "HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip, chunked\r\n\r\n",
                   SSF_HTTPC_RESULT_UNSUPPORTED_CODING),
    SSF_HTTPC_UT_F("GET", "HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip\r\n"
                          "Transfer-Encoding: chunked\r\n\r\n",
                   SSF_HTTPC_RESULT_UNSUPPORTED_CODING),
    SSF_HTTPC_UT_F("GET", "HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip\r\n\r\n",
                   SSF_HTTPC_RESULT_UNSUPPORTED_CODING),
    SSF_HTTPC_UT_F("GET", "HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip, chunked, gzip\r\n\r\n",
                   SSF_HTTPC_RESULT_UNSUPPORTED_CODING),
    SSF_HTTPC_UT_F("GET", "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked, chunked\r\n\r\n",
                   SSF_HTTPC_RESULT_BAD_FRAMING),
    SSF_HTTPC_UT_F("GET", "HTTP/1.1 200 OK\r\nTransfer-Encoding: \r\n\r\n",
                   SSF_HTTPC_RESULT_BAD_FRAMING),
    /* 5 Content-Length invalid or differing [9110 8.6] */
    SSF_HTTPC_UT_F("GET", "HTTP/1.1 200 OK\r\nContent-Length: 42, 43\r\n\r\n",
                   SSF_HTTPC_RESULT_BAD_FRAMING),
    SSF_HTTPC_UT_F("GET", "HTTP/1.1 200 OK\r\nContent-Length: 4x\r\n\r\n",
                   SSF_HTTPC_RESULT_BAD_FRAMING),
    SSF_HTTPC_UT_F("GET", "HTTP/1.1 200 OK\r\nContent-Length: 1\r\nContent-Length: 2\r\n\r\n",
                   SSF_HTTPC_RESULT_BAD_FRAMING),
    /* 6 A valid Content-Length; 0 completes now (U46), with extra bytes too (U48) */
    SSF_HTTPC_UT_W("GET", "HTTP/1.1 200 OK\r\nContent-Length: 42, 42\r\n\r\n",
                   SSF_HTTPC_FRAMING_LENGTH, 42u),
    SSF_HTTPC_UT_W("GET", "HTTP/1.1 200 OK\r\nContent-Length: 18446744073709551615\r\n\r\nab",
                   SSF_HTTPC_FRAMING_LENGTH, UINT64_MAX),
    SSF_HTTPC_UT_W("GET", "HTTP/1.0 200 OK\r\nContent-Length: 5\r\n\r\n",
                   SSF_HTTPC_FRAMING_LENGTH, 5u),
    SSF_HTTPC_UT_O("GET", "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n",
                   SSF_HTTPC_REASON_NOT_PERSISTENT),
    SSF_HTTPC_UT_O("GET", "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\nzz",
                   SSF_HTTPC_REASON_PROTOCOL),
    /* 7 Otherwise: until the server closes */
    SSF_HTTPC_UT_W("GET", "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\nab",
                   SSF_HTTPC_FRAMING_CLOSE, 0),
    SSF_HTTPC_UT_W("GET", "HTTP/1.0 200 OK\r\n\r\n", SSF_HTTPC_FRAMING_CLOSE, 0),
};

/* --------------------------------------------------------------------------------------------- */
/* Checks the body framing chosen for each RFC 9112 6.3 case, and completion without a body.     */
/* --------------------------------------------------------------------------------------------- */
static void _SSFHTTPCUTFraming(void)
{
    static const char ok204[] = "HTTP/1.1 204 No Content\r\n\r\n";
    SSFHTTPCUTRec_t rec;
    SSFHTTPCConn_t *conn;
    uint32_t i;
    uint32_t k;

    SSFHTTPCInit();
    for (i = 0; i < (sizeof(_utFrames) / sizeof(_utFrames[0])); i++)
    {
        const SSFHTTPCUTFrame_t *f = &_utFrames[i];
        size_t headEnd = (size_t)(strstr(f->response, "\r\n\r\n") - f->response) + 4u;

        _utAwaitMethod = f->method;
        conn = _SSFHTTPCUTAwait(&rec);
        _utAwaitMethod = "GET";
        _SSFHTTPCUTFeed(f->response, 1u);
        SSF_ASSERT(rec.headCount == 1u);
        /* Is a body to come? */
        if (f->outcome == 'W')
        {
            /* Yes, RECV_BODY with the head dropped, the bytes after it in place */
            SSF_ASSERT((strcmp(rec.log, "CH") == 0) && SSFHTTPCIsBusy(conn));
            SSF_ASSERT(SSFHTTPCGetState(conn) == SSF_HTTPC_STATE_RECV_BODY);
            SSF_ASSERT((conn->framing == f->framing) && (conn->bodyLeft == f->bodyLeft));
            SSF_ASSERT(conn->rxLen == (strlen(f->response) - headEnd));
            _SSFHTTPCUTEnd(conn);
            SSF_ASSERT(strcmp(rec.log, "CHDX") == 0);
        }
        else
        {
            /* No, done: closed (U47) with the reason, then doneFn with the head's status (D13) */
            SSF_ASSERT((strcmp(rec.log, "CHXD") == 0) && (rec.reason == f->reason));
            SSF_ASSERT(rec.result == ((f->outcome == 'O') ? SSF_HTTPC_RESULT_OK : f->result));
            SSF_ASSERT((rec.status == rec.headStatus) &&
                       (rec.stateAtDone == SSF_HTTPC_STATE_IDLE));
            SSF_ASSERT((_utMock[0].closeCount == 1u) && (SSFHTTPCIsBusy(conn) == false));
            SSF_ASSERT(SSFHTTPCGetState(conn) == SSF_HTTPC_STATE_IDLE);
            SSF_ASSERT((f->outcome == 'F') || (conn->rxLen >= headEnd));
            _SSFHTTPCUTEnd(conn);
        }
    }

    /* A request made from doneFn after a completed one connects and completes again */
    conn = _SSFHTTPCUTAwait(&rec);
    rec.isReRequest = true;
    _SSFHTTPCUTFeed(ok204, 1u);
    SSF_ASSERT((strcmp(rec.log, "CHXD") == 0) && (rec.result == SSF_HTTPC_RESULT_OK));
    for (k = 0; (k < 5u) && (conn->state != SSF_HTTPC_STATE_RECV_HEAD); k++) _SSFHTTPCUTPump();
    SSF_ASSERT((strcmp(rec.log, "CHXDC") == 0) && (_utMock[0].openCount == 2u));
    _SSFHTTPCUTFeed(ok204, 1u);
    SSF_ASSERT((strcmp(rec.log, "CHXDCHXD") == 0) && (rec.result == SSF_HTTPC_RESULT_OK));
    SSF_ASSERT((rec.status == 204u) && (_utMock[0].closeCount == 2u));
    _SSFHTTPCUTEnd(conn);
    SSFHTTPCDeInit();
    SSF_ASSERT(_ssfhttpcAllocCountForTest == _ssfhttpcFreeCountForTest);
}

/* --------------------------------------------------------------------------------------------- */
/* Waits for a response over mock 0, feeds respStr and pumps until doneFn.                       */
/* --------------------------------------------------------------------------------------------- */
static SSFHTTPCConn_t *_SSFHTTPCUTRun(SSFHTTPCUTRec_t *rec, const char *respStr, size_t recvCap)
{
    SSFHTTPCConn_t *conn;

    SSF_REQUIRE(rec != NULL);
    SSF_REQUIRE(respStr != NULL);

    conn = _SSFHTTPCUTAwait(rec);
    _utMock[0].recvCap = recvCap;
    _SSFHTTPCUTMockIn(0, respStr, strlen(respStr));
    _SSFHTTPCUTPumpUntil(rec, 'D');
    return conn;
}

/* --------------------------------------------------------------------------------------------- */
/* Checks rec saw the response's head, then the request end with result, reason and body.        */
/* --------------------------------------------------------------------------------------------- */
static void _SSFHTTPCUTGot(const SSFHTTPCUTRec_t *rec, SSFHTTPCResult_t result,
                           SSFHTTPCReason_t reason, const char *bodyStr)
{
    size_t len;

    SSF_REQUIRE(rec != NULL);
    SSF_REQUIRE(bodyStr != NULL);

    len = strlen(bodyStr);
    SSF_HTTPC_UT_CHECK((strcmp(rec->log, "CHXD") == 0) && (rec->result == result));
    SSF_HTTPC_UT_CHECK((rec->reason == reason) && (rec->status == rec->headStatus));
    SSF_HTTPC_UT_CHECK((rec->bodyLen == len) && (memcmp(rec->body, bodyStr, len) == 0));
    SSF_HTTPC_UT_CHECK(rec->stateAtDone == SSF_HTTPC_STATE_IDLE);
}

/* Seeded generator for the randomized run */
static uint32_t _utRand;

/* --------------------------------------------------------------------------------------------- */
/* Returns the next pseudo-random number.                                                        */
/* --------------------------------------------------------------------------------------------- */
static uint32_t _SSFHTTPCUTRand(void)
{
    _utRand = (_utRand * 1103515245u) + 12345u;
    return (_utRand >> 8);
}

/* --------------------------------------------------------------------------------------------- */
/* Randomized: every framing, random splits, takes, holds, aborts and server failures.           */
/* --------------------------------------------------------------------------------------------- */
static void _SSFHTTPCUTBodyRandom(void)
{
    static char resp[1600];
    static char body[256];
    SSFHTTPCUTRec_t rec;
    SSFHTTPCConn_t *conn;
    uint32_t it;
    uint32_t requests = 0;
    uint32_t dones = 0;

    _utRand = 0x5EED5EEDu;
    for (it = 0; it < 300u; it++)
    {
        uint32_t framing = _SSFHTTPCUTRand() % 3u;
        size_t bodyLen = _SSFHTTPCUTRand() % 200u;
        size_t headEnd;
        size_t len;
        size_t at;
        size_t cut;
        uint32_t mode = _SSFHTTPCUTRand() % 6u;  /* 0 cut + closed, 1 cut + error, 2 abort */
        SSFHTTPCResult_t expect = SSF_HTTPC_RESULT_OK;
        size_t expectLen = bodyLen;

        for (at = 0; at < bodyLen; at++) body[at] = (char)('a' + (_SSFHTTPCUTRand() % 26u));
        len = (size_t)snprintf(resp, sizeof(resp), "HTTP/1.1 200 OK\r\n%s\r\n",
                               (framing == 0u) ? "Content-Length: " :
                               ((framing == 1u) ? "Transfer-Encoding: chunked\r\n" : ""));
        /* Content-Length framing? */
        if (framing == 0u)
        {
            /* Yes, its value is the body length */
            len -= 2u;
            len += (size_t)snprintf(&resp[len], sizeof(resp) - len, "%u\r\n\r\n",
                                    (unsigned)bodyLen);
        }
        headEnd = len;
        /* Chunked framing? */
        if (framing == 1u)
        {
            /* Yes, the body in random chunks */
            for (at = 0; at < bodyLen; )
            {
                /* Sizes of 1 or 2 digits, with ";e=1" now and then, as the line limit allows */
                size_t n = 1u + (_SSFHTTPCUTRand() %
                                 ((SSF_HTTP_CONFIG_MAX_CHUNK_LINE >= 2u) ? 40u : 15u));
                bool isExt = ((_SSFHTTPCUTRand() % 4u) == 0u) &&
                             (SSF_HTTP_CONFIG_MAX_CHUNK_LINE >= 6u);

                if (n > (bodyLen - at)) n = bodyLen - at;
                len += (size_t)snprintf(&resp[len], sizeof(resp) - len, "%x%s\r\n",
                                        (unsigned)n, isExt ? ";e=1" : "");
                memcpy(&resp[len], &body[at], n);
                len += n;
                memcpy(&resp[len], "\r\n", 2u);
                len += 2u;
                at += n;
            }
            len += (size_t)snprintf(&resp[len], sizeof(resp) - len, "0\r\n\r\n");
        }
        else
        {
            /* No */
            memcpy(&resp[len], body, bodyLen);
            len += bodyLen;
        }
        resp[len] = '\0';

        /* Cut the message after its head and end the stream; or abort part-way */
        cut = len;
        /* Cut or aborted, with a body to cut? */
        if ((mode <= 1u) && (len > headEnd))
        {
            /* Yes, at a random point after the head */
            cut = headEnd + (_SSFHTTPCUTRand() % (len - headEnd));
            resp[cut] = '\0';
            expect = (mode == 1u) ? SSF_HTTPC_RESULT_TRANSPORT_ERROR :
                     ((framing == 2u) ? SSF_HTTPC_RESULT_OK : SSF_HTTPC_RESULT_PEER_CLOSED);
        }
        if ((mode == 2u) && (bodyLen > 0u)) expect = SSF_HTTPC_RESULT_ABORTED;

        conn = _SSFHTTPCUTAwait(&rec);
        requests++;
        if ((_SSFHTTPCUTRand() % 4u) == 0u) rec.takeCap = 1u + (_SSFHTTPCUTRand() % 10u);
        if ((_SSFHTTPCUTRand() % 3u) == 0u) rec.holds = _SSFHTTPCUTRand() % 4u;
        /* Is the app to abort? */
        if (expect == SSF_HTTPC_RESULT_ABORTED)
        {
            /* Yes, at a random body byte */
            rec.abortAt = 1u + (_SSFHTTPCUTRand() % bodyLen);
        }
        _utMock[0].recvCap = 1u + (_SSFHTTPCUTRand() % 64u);
        _utMock[0].isInClosed = (framing == 2u) || ((mode == 0u) && (cut < len));
        _utMock[0].isInError = (mode == 1u) && (cut < len);
        _SSFHTTPCUTMockIn(0, resp, cut);
        _SSFHTTPCUTPumpUntil(&rec, 'D');
        if (rec.len == 4u) dones++;

        /* doneFn once, with the result expected; the bytes delivered are the body's, in order */
        SSF_ASSERT((strcmp(rec.log, "CHXD") == 0) && (rec.result == expect));
        SSF_ASSERT(memcmp(rec.body, body, rec.bodyLen) == 0);
        /* Expected to succeed? */
        if (expect == SSF_HTTPC_RESULT_OK)
        {
            /* Yes, every body byte up to any cut */
            if ((framing == 2u) && (cut < len)) expectLen = cut - headEnd;
            SSF_ASSERT(rec.bodyLen == expectLen);
        }
        else if (expect == SSF_HTTPC_RESULT_ABORTED) SSF_ASSERT(rec.bodyLen < rec.abortAt);
        else
        {
            /* No, a cut in the last chunk's framing: all */
            SSF_ASSERT(rec.bodyLen <= bodyLen);
        }
        _SSFHTTPCUTEnd(conn);
    }
    SSF_ASSERT((dones == requests) && (requests == 300u));
}

/* --------------------------------------------------------------------------------------------- */
/* Checks body delivery: each framing, back-pressure, limits, failures and idleTimeout.          */
/* --------------------------------------------------------------------------------------------- */
static void _SSFHTTPCUTBody(void)
{
    static const char cl5[] = "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\n";
    /* With an extension and a trailer where the parser's limits allow; the body is the same */
#if (SSF_HTTP_CONFIG_MAX_CHUNK_LINE >= 7) && (SSF_HTTP_CONFIG_MAX_TRAILER_SIZE >= 8)
    static const char chunked[] = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"
                                  "5;ext=1\r\nhello\r\n6\r\n world\r\n0\r\nX-T: 1\r\n\r\n";
#else
    static const char chunked[] = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"
                                  "5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n";
#endif
    static const char chunkHead[] = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n";
    static const SSFHTTPCUTSendStep_t blocked[] = { { SSF_NET_IO_WANT_WRITE, 0 } };
    static const SSFNetIOResult_t connectOk[] = { SSF_NET_IO_SUCCESS };
    static char big[1200];
    SSFHTTPCConnOpts_t opts;
    SSFHTTPCUTRec_t rec;
    SSFHTTPCConn_t *conn;
    SSFPortTick_t end;
    SSFPortTick_t start;
    uint32_t attempt;
    uint32_t i;
    uint32_t k;

    SSFHTTPCInit();

    /* T1 Content-Length: in later reads; bytes after the body close as PROTOCOL, still OK */
    conn = _SSFHTTPCUTAwait(&rec);
    _SSFHTTPCUTFeed(cl5, 1u);
    _SSFHTTPCUTFeed("hel", 2u);
    SSF_ASSERT((strcmp(rec.log, "CH") == 0) && (rec.bodyLen == 3u) && (conn->bodyLeft == 2u));
    _SSFHTTPCUTFeed("lo", 2u);
    _SSFHTTPCUTGot(&rec, SSF_HTTPC_RESULT_OK, SSF_HTTPC_REASON_NOT_PERSISTENT, "hello");
    _SSFHTTPCUTEnd(conn);
    conn = _SSFHTTPCUTRun(&rec, "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhelloEXTRA", 0);
    _SSFHTTPCUTGot(&rec, SSF_HTTPC_RESULT_OK, SSF_HTTPC_REASON_PROTOCOL, "hello");
    _SSFHTTPCUTEnd(conn);

    /* T2 Chunked: whole, one byte per read (every split), extras after the last chunk */
    for (i = 0; i < 2u; i++)
    {
        conn = _SSFHTTPCUTRun(&rec, chunked, i);
        _SSFHTTPCUTGot(&rec, SSF_HTTPC_RESULT_OK, SSF_HTTPC_REASON_NOT_PERSISTENT,
                       "hello world");
        _SSFHTTPCUTEnd(conn);
    }
    conn = _SSFHTTPCUTAwait(&rec);
    _SSFHTTPCUTMockIn(0, chunked, sizeof(chunked) - 1u);
    _SSFHTTPCUTMockIn(0, "zz", 2u);
    _SSFHTTPCUTPumpUntil(&rec, 'D');
    _SSFHTTPCUTGot(&rec, SSF_HTTPC_RESULT_OK, SSF_HTTPC_REASON_PROTOCOL, "hello world");
    _SSFHTTPCUTEnd(conn);
    conn = _SSFHTTPCUTAwait(&rec);
    _SSFHTTPCUTMockIn(0, chunkHead, sizeof(chunkHead) - 1u);
    _SSFHTTPCUTMockIn(0, "5\r\nhelloX\r\n", 11u);
    _SSFHTTPCUTPumpUntil(&rec, 'D');
    _SSFHTTPCUTGot(&rec, SSF_HTTPC_RESULT_MALFORMED, SSF_HTTPC_REASON_PROTOCOL, "hello");
    _SSFHTTPCUTEnd(conn);

    /* T2 A chunk larger than the rx buffer arrives in spans across reads */
    memset(big, 'q', sizeof(big));
    /* Does the chunk line limit take the size line "3e8"? */
    if (SSF_HTTP_CONFIG_MAX_CHUNK_LINE >= 3u)
    {
        /* Yes */
        _SSFHTTPCUTOpts(&opts, SSF_HTTPC_UT_HOSTNAME, 0);
        opts.rxBufSize = SSF_HTTPC_CONFIG_MIN_RX_BUF_SIZE;
        conn = _SSFHTTPCUTAwaiting(&opts, 0, &rec, 0);
        _SSFHTTPCUTMockIn(0, chunkHead, sizeof(chunkHead) - 1u);
        _SSFHTTPCUTMockIn(0, "3e8\r\n", 5u);
        _SSFHTTPCUTMockIn(0, big, 1000u);
        _SSFHTTPCUTMockIn(0, "\r\n0\r\n\r\n", 7u);
        _SSFHTTPCUTPumpUntil(&rec, 'D');
        SSF_ASSERT((rec.result == SSF_HTTPC_RESULT_OK) && (rec.bodyLen == 1000u));
        SSF_ASSERT((memcmp(rec.body, big, 1000u) == 0) && (rec.offers > 3u));
        _SSFHTTPCUTEnd(conn);
    }

    /* T3 Close-delimited: the close ends it OK over plaintext (A12); an error does not */
    _SSFHTTPCUTOpts(&opts, SSF_HTTPC_UT_HOSTNAME, 0);
    conn = _SSFHTTPCUTAwait(&rec);
    _utMock[0].isInClosed = true;
    _SSFHTTPCUTFeed("HTTP/1.1 200 OK\r\n\r\nabc", 0);
    _SSFHTTPCUTPumpUntil(&rec, 'D');
    _SSFHTTPCUTGot(&rec, SSF_HTTPC_RESULT_OK, SSF_HTTPC_REASON_NOT_PERSISTENT, "abc");
    _SSFHTTPCUTEnd(conn);
    conn = _SSFHTTPCUTAwait(&rec);
    _utMock[0].isInError = true;
    _SSFHTTPCUTFeed("HTTP/1.1 200 OK\r\n\r\nabc", 0);
    _SSFHTTPCUTPumpUntil(&rec, 'D');
    _SSFHTTPCUTGot(&rec, SSF_HTTPC_RESULT_TRANSPORT_ERROR, SSF_HTTPC_REASON_TRANSPORT_ERROR,
                   "abc");
    _SSFHTTPCUTEnd(conn);

    /* T4 Back-pressure: partial takes re-offered unchanged, held bytes hold reads, false aborts */
    conn = _SSFHTTPCUTAwait(&rec);
    rec.takeCap = 2u;
    _SSFHTTPCUTMockIn(0, chunked, sizeof(chunked) - 1u);
    _SSFHTTPCUTPumpUntil(&rec, 'D');
    _SSFHTTPCUTGot(&rec, SSF_HTTPC_RESULT_OK, SSF_HTTPC_REASON_NOT_PERSISTENT, "hello world");
    SSF_ASSERT(rec.offers >= 6u);
    _SSFHTTPCUTEnd(conn);
    conn = _SSFHTTPCUTAwait(&rec);
    rec.holds = 5u;
    _SSFHTTPCUTFeed(cl5, 1u);
    _SSFHTTPCUTMockIn(0, "hel", 3u);
    _SSFHTTPCUTPump();
    k = _utMock[0].recvCount;
    _SSFHTTPCUTMockIn(0, "lo", 2u);
    for (i = 0; i < 4u; i++) _SSFHTTPCUTPump();
    SSF_ASSERT((rec.bodyLen == 0u) && (_utMock[0].recvCount == k) && (rec.offers == 5u));
    _SSFHTTPCUTPumpUntil(&rec, 'D');
    _SSFHTTPCUTGot(&rec, SSF_HTTPC_RESULT_OK, SSF_HTTPC_REASON_NOT_PERSISTENT, "hello");
    _SSFHTTPCUTEnd(conn);
    conn = _SSFHTTPCUTAwait(&rec);
    rec.abortAt = 7u;
    _SSFHTTPCUTMockIn(0, chunked, sizeof(chunked) - 1u);
    _SSFHTTPCUTPumpUntil(&rec, 'D');
    _SSFHTTPCUTGot(&rec, SSF_HTTPC_RESULT_ABORTED, SSF_HTTPC_REASON_CANCELLED, "hello");
    _SSFHTTPCUTEnd(conn);

    /* T5 maxBodyLen: Content-Length above it fails at the head (U51); delivery past it fails */
    for (i = 0; i < 6u; i++)
    {
        _utAwaitMaxBody = ((i % 2u) == 0u) ? 4u : 5u;
        if (i >= 2u) _utAwaitMaxBody = ((i % 2u) == 0u) ? 10u : 11u;
        if (i >= 4u) _utAwaitMaxBody = ((i % 2u) == 0u) ? 2u : 3u;
        conn = _SSFHTTPCUTAwait(&rec);
        _utMock[0].isInClosed = (i >= 4u);  /* The server's close ends a close-delimited body */
        _SSFHTTPCUTFeed((i < 2u) ? "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello" :
                        ((i < 4u) ? chunked : "HTTP/1.1 200 OK\r\n\r\nabc"), 0);
        _SSFHTTPCUTPumpUntil(&rec, 'D');
        /* Content-Length, or a body that passes the cap? */
        if ((i % 2u) == 0u)
        {
            /* Yes, BODY_TOO_LARGE */
            SSF_ASSERT((rec.result == SSF_HTTPC_RESULT_BODY_TOO_LARGE) &&
                       (rec.reason == SSF_HTTPC_REASON_CANCELLED) && (rec.status == 200u));
            SSF_ASSERT((i != 0u) || (rec.offers == 0u));
            SSF_ASSERT((i != 2u) || ((rec.bodyLen == 5u) &&
                                     (memcmp(rec.body, "hello", 5u) == 0)));
        }
        else SSF_ASSERT(rec.result == SSF_HTTPC_RESULT_OK);
        _SSFHTTPCUTEnd(conn);
    }
    /* T5 U51 acts on the head alone: no body byte need arrive for the request to fail */
    _utAwaitMaxBody = 4096u;
    conn = _SSFHTTPCUTAwait(&rec);
    _SSFHTTPCUTFeed("HTTP/1.1 200 OK\r\nContent-Length: 1000000\r\n\r\n", 1u);
    _SSFHTTPCUTGot(&rec, SSF_HTTPC_RESULT_BODY_TOO_LARGE, SSF_HTTPC_REASON_CANCELLED, "");
    _SSFHTTPCUTEnd(conn);
    _utAwaitMaxBody = 0;

    /* T6 No bodyInFn: the body is read and discarded, the request completes OK (U50) */
    conn = _SSFHTTPCUTAwait(&rec);
    conn->req.bodyInFnOpt = NULL;
    _SSFHTTPCUTMockIn(0, chunked, sizeof(chunked) - 1u);
    _SSFHTTPCUTPumpUntil(&rec, 'D');
    _SSFHTTPCUTGot(&rec, SSF_HTTPC_RESULT_OK, SSF_HTTPC_REASON_NOT_PERSISTENT, "");
    SSF_ASSERT(conn->bodyTotal == 11u);
    _SSFHTTPCUTEnd(conn);

    /* T7 The server closes or fails mid-body (Content-Length, chunked): the status is kept */
    for (i = 0; i < 4u; i++)
    {
        conn = _SSFHTTPCUTAwait(&rec);
        _SSFHTTPCUTMockIn(0, (i < 2u) ? cl5 : chunkHead, strlen((i < 2u) ? cl5 : chunkHead));
        _SSFHTTPCUTMockIn(0, (i < 2u) ? "he" : "5\r\nhello\r\n", (i < 2u) ? 2u : 10u);
        if ((i % 2u) == 0u) _utMock[0].isInClosed = true;
        else _utMock[0].isInError = true;
        _SSFHTTPCUTPumpUntil(&rec, 'D');
        _SSFHTTPCUTGot(&rec, ((i % 2u) == 0u) ? SSF_HTTPC_RESULT_PEER_CLOSED :
                                              SSF_HTTPC_RESULT_TRANSPORT_ERROR,
                       ((i % 2u) == 0u) ? SSF_HTTPC_REASON_PEER_CLOSED :
                                          SSF_HTTPC_REASON_TRANSPORT_ERROR,
                       (i < 2u) ? "he" : "hello");
        SSF_ASSERT((rec.status == 200u) && (_utMock[0].closeCount == 1u));
        _SSFHTTPCUTEnd(conn);
    }

    /* T7 Close() mid-body, and from inside bodyInFn: cancelled once, no more callbacks */
    conn = _SSFHTTPCUTAwait(&rec);
    _SSFHTTPCUTFeed(cl5, 1u);
    _SSFHTTPCUTFeed("he", 2u);
    _SSFHTTPCUTEnd(conn);
    SSF_ASSERT((strcmp(rec.log, "CHDX") == 0) && (rec.result == SSF_HTTPC_RESULT_CANCELLED));
    SSF_ASSERT((rec.bodyLen == 2u) && (rec.reason == SSF_HTTPC_REASON_APP_CLOSE));
    conn = _SSFHTTPCUTAwait(&rec);
    rec.isCloseInBody = true;
    _SSFHTTPCUTFeed(chunked, 3u);
    _SSFHTTPCUTDrain();
    SSF_ASSERT((strcmp(rec.log, "CHDX") == 0) && (rec.result == SSF_HTTPC_RESULT_CANCELLED));
    SSF_ASSERT((rec.offers == 1u) && (rec.bodyLen == 5u));
#if SSF_CONFIG_ENABLE_THREAD_SUPPORT == 1
    /* BODY posted and not yet handled, then Close(): only CANCELLED and APP_CLOSE */
    conn = _SSFHTTPCUTAwait(&rec);
    _SSFHTTPCUTFeed(cl5, 1u);
    _SSFHTTPCUTMockIn(0, "hello", 5u);
    (void)SSFHTTPCTask(NULL);
    SSFHTTPCClose(conn);
    _SSFHTTPCUTDrain();
    SSF_ASSERT((strcmp(rec.log, "CHDX") == 0) && (rec.offers == 0u));
#endif

    /* T8 idleTimeout: a stall or blocked send fails; slow progress and held bytes do not (D07) */
    _SSFHTTPCUTOpts(&opts, SSF_HTTPC_UT_HOSTNAME, 0);
    opts.idleTimeout = 30u;
    opts.keepAliveIdle = 0;
    conn = _SSFHTTPCUTAwaiting(&opts, 0, &rec, 0);
    _SSFHTTPCUTFeed(cl5, 1u);
    _SSFHTTPCUTFeed("he", 2u);
    _SSFHTTPCUTPumpUntil(&rec, 'D');
    _SSFHTTPCUTGot(&rec, SSF_HTTPC_RESULT_IDLE_TIMEOUT, SSF_HTTPC_REASON_TIMEOUT, "he");
    _SSFHTTPCUTEnd(conn);
    conn = _SSFHTTPCUTOpenRec(&opts, &rec);
    _utMock[0].pollSeqOpt = connectOk;
    _utMock[0].pollSeqLen = 1u;
    _utMock[0].sendSeqOpt = blocked;
    _utMock[0].sendSeqLen = 1u;
    _SSFHTTPCUTGet(conn, &rec);
    _SSFHTTPCUTDrain();
    _SSFHTTPCUTPumpUntil(&rec, 'D');
    SSF_ASSERT((strcmp(rec.log, "CXD") == 0) && (rec.result == SSF_HTTPC_RESULT_IDLE_TIMEOUT));
    SSF_ASSERT((rec.reason == SSF_HTTPC_REASON_TIMEOUT) && (rec.status == 0u));
    _SSFHTTPCUTEnd(conn);

    /* T8 Bytes received while the send is blocked are progress too (A09) */
    for (attempt = 1u; ; attempt++)
    {
        static const char early[] = "HTTP/1.1 413 Content Too Large\r\nContent-Length: 0\r\n\r\n";
        static const SSFHTTPCUTSendStep_t oneThenBlocked[] = { { SSF_NET_IO_SUCCESS, 1u },
                                                               { SSF_NET_IO_WANT_WRITE, 0 } };
        SSFPortTick_t next;
        size_t bk;

        _SSFHTTPCUTSoftBegin();
        _SSFHTTPCUTOpts(&opts, SSF_HTTPC_UT_HOSTNAME, 0);
        opts.idleTimeout = 30u;
        opts.keepAliveIdle = 0;
        conn = _SSFHTTPCUTOpenRec(&opts, &rec);
        _utMock[0].pollSeqOpt = connectOk;
        _utMock[0].pollSeqLen = 1u;
        _utMock[0].sendSeqOpt = oneThenBlocked;
        _utMock[0].sendSeqLen = 2u;
        _SSFHTTPCUTGet(conn, &rec);
        _SSFHTTPCUTDrain();
        /* One request byte goes out first: bytes before it would answer nothing (R12-02) */
        while (_utMock[0].outLen == 0u) _SSFHTTPCUTPump();
        for (bk = 0; bk < (sizeof(early) - 1u); bk++)
        {
            next = _SSFHTTPCUTNow() + 10u;
            _SSFHTTPCUTMockIn(0, &early[bk], 1u);
            while (_SSFHTTPCUTNow() < next) _SSFHTTPCUTPump();
        }
        _SSFHTTPCUTPumpUntil(&rec, 'D');
        SSF_HTTPC_UT_CHECK((rec.result == SSF_HTTPC_RESULT_EARLY) && (rec.status == 413u));
        _SSFHTTPCUTEnd(conn);
        if (_SSFHTTPCUTSoftEnd(attempt) == false) break;
    }
    for (attempt = 1u; ; attempt++)
    {
        _SSFHTTPCUTSoftBegin();
        _SSFHTTPCUTOpts(&opts, SSF_HTTPC_UT_HOSTNAME, 0);
        opts.idleTimeout = SSF_HTTPC_UT_SLOW_IDLE;
        opts.keepAliveIdle = 0;
        conn = _SSFHTTPCUTAwaiting(&opts, 0, &rec, 0);
        _SSFHTTPCUTFeed("HTTP/1.1 200 OK\r\nContent-Length: 30\r\n\r\n", 1u);
        start = SSFPortGetTick64();
        for (i = 0; i < (sizeof(SSF_HTTPC_UT_SLOW_BODY) - 1u); i++)
        {
            _SSFHTTPCUTMockIn(0, "x", 1u);
            for (end = SSFPortGetTick64() + SSF_HTTPC_UT_SLOW_GAP; SSFPortGetTick64() < end; )
            {
                _SSFHTTPCUTPump();
            }
        }
        _SSFHTTPCUTPumpUntil(&rec, 'D');
        SSF_HTTPC_UT_CHECK((SSFPortGetTick64() - start) > SSF_HTTPC_UT_SLOW_IDLE);
        _SSFHTTPCUTGot(&rec, SSF_HTTPC_RESULT_OK, SSF_HTTPC_REASON_NOT_PERSISTENT,
                       SSF_HTTPC_UT_SLOW_BODY);
        _SSFHTTPCUTEnd(conn);
        if (_SSFHTTPCUTSoftEnd(attempt) == false) break;
    }
    _SSFHTTPCUTOpts(&opts, SSF_HTTPC_UT_HOSTNAME, 0);
    opts.idleTimeout = SSF_HTTPC_UT_SLOW_IDLE;
    opts.keepAliveIdle = 0;
    conn = _SSFHTTPCUTAwaiting(&opts, 0, &rec, 0);
    rec.holds = 0xFFFFFFFFu;
    _SSFHTTPCUTFeed("HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello", 1u);
    for (end = SSFPortGetTick64() + ((SSF_HTTPC_UT_SLOW_IDLE * 3u) / 2u);
         SSFPortGetTick64() < end; )
    {
        _SSFHTTPCUTPump();
    }
    SSF_ASSERT((strcmp(rec.log, "CH") == 0) && (rec.bodyLen == 0u));
    rec.holds = 0;
    _SSFHTTPCUTPumpUntil(&rec, 'D');
    _SSFHTTPCUTGot(&rec, SSF_HTTPC_RESULT_OK, SSF_HTTPC_REASON_NOT_PERSISTENT, "hello");
    _SSFHTTPCUTEnd(conn);

    /* T8 A slow send that keeps moving does not trip idleTimeout */
    {
        static const SSFHTTPCUTSendStep_t one[] = { { SSF_NET_IO_SUCCESS, 1u } };

        for (attempt = 1u; ; attempt++)
        {
            _SSFHTTPCUTSoftBegin();
            _SSFHTTPCUTOpts(&opts, SSF_HTTPC_UT_HOSTNAME, 0);
            opts.idleTimeout = SSF_HTTPC_UT_SLOW_IDLE;
            opts.keepAliveIdle = 0;
            conn = _SSFHTTPCUTOpenRec(&opts, &rec);
            _utMock[0].pollSeqOpt = connectOk;
            _utMock[0].pollSeqLen = 1u;
            _utMock[0].sendSeqLen = 1u;
            _SSFHTTPCUTGet(conn, &rec);
            _SSFHTTPCUTDrain();
            start = SSFPortGetTick64();
            for (k = 0; (k < 100u) && (conn->state != SSF_HTTPC_STATE_RECV_HEAD) &&
                        (conn->state != SSF_HTTPC_STATE_IDLE); k++)
            {
                _utMock[0].sendSeqOpt = one;
                _SSFHTTPCUTPump();
                _utMock[0].sendSeqOpt = blocked;
                for (end = SSFPortGetTick64() + SSF_HTTPC_UT_SLOW_GAP; SSFPortGetTick64() < end; )
                {
                    _SSFHTTPCUTPump();
                }
            }
            SSF_HTTPC_UT_CHECK((strcmp(rec.log, "C") == 0) &&
                               (conn->state == SSF_HTTPC_STATE_RECV_HEAD));
            SSF_HTTPC_UT_CHECK((SSFPortGetTick64() - start) > SSF_HTTPC_UT_SLOW_IDLE);
            _SSFHTTPCUTEnd(conn);
            if (_SSFHTTPCUTSoftEnd(attempt) == false) break;
        }
    }

    /* T1 Body reads that take nothing (SUCCESS with 0, WANT_WRITE) are no failure */
    for (i = 0; i < 2u; i++)
    {
        conn = _SSFHTTPCUTAwait(&rec);
        _SSFHTTPCUTFeed(cl5, 1u);
        _utMock[0].recvStall = (i == 0u) ? SSF_NET_IO_SUCCESS : SSF_NET_IO_WANT_WRITE;
        _utMock[0].isRecvStall = true;
        _SSFHTTPCUTFeed("hello", 1u);
        SSF_ASSERT((rec.bodyLen == 0u) && (conn->state == SSF_HTTPC_STATE_RECV_BODY));
        _SSFHTTPCUTPumpUntil(&rec, 'D');
        _SSFHTTPCUTGot(&rec, SSF_HTTPC_RESULT_OK, SSF_HTTPC_REASON_NOT_PERSISTENT, "hello");
        _SSFHTTPCUTEnd(conn);
    }

    /* T9 Randomized */
    _SSFHTTPCUTBodyRandom();
    SSFHTTPCDeInit();
    SSF_ASSERT(_ssfhttpcAllocCountForTest == _ssfhttpcFreeCountForTest);
}

/* --------------------------------------------------------------------------------------------- */
/* Pumps for ticks, checking rec's log does not change meanwhile.                                */
/* --------------------------------------------------------------------------------------------- */
static void _SSFHTTPCUTQuiet(const SSFHTTPCUTRec_t *rec, SSFPortTick_t ticks)
{
    size_t len;
    SSFPortTick_t end = SSFPortGetTick64() + ticks;

    SSF_REQUIRE(rec != NULL);

    len = rec->len;
    while (SSFPortGetTick64() < end) _SSFHTTPCUTPump();
    SSF_HTTPC_UT_CHECK(rec->len == len);
}

/* --------------------------------------------------------------------------------------------- */
/* Checks the total request deadline: every phase, no restart, none when 0, nothing left over.   */
/* --------------------------------------------------------------------------------------------- */
static void _SSFHTTPCUTTotal(void)
{
    static const SSFHTTPCUTSendStep_t blocked[] = { { SSF_NET_IO_WANT_WRITE, 0 } };
    static const SSFNetIOResult_t connectOk[] = { SSF_NET_IO_SUCCESS };
    static const char cl5[] = "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\n";
    SSFHTTPCUTRec_t recs[SSF_HTTPC_CONFIG_MAX_CONNS];
    SSFHTTPCConn_t *conns[SSF_HTTPC_CONFIG_MAX_CONNS];
    SSFHTTPCConnOpts_t opts;
    SSFHTTPCUTRec_t rec;
    SSFHTTPCConn_t *conn;
    SSFPortTick_t start;
    SSFPortTick_t end;
    uint32_t attempt;
    uint32_t i;
    size_t len;

    SSFHTTPCInit();

    /* T1 Still connecting: CONNECT_FAILED with TIMEOUT (U55), then TOTAL_TIMEOUT, status 0 */
    _utTotal = 30u;
    _SSFHTTPCUTOpts(&opts, SSF_HTTPC_UT_HOSTNAME, 0);
    opts.keepAliveIdle = 0;
    conn = _SSFHTTPCUTOpenRec(&opts, &rec);
    _SSFHTTPCUTGet(conn, &rec);
    _SSFHTTPCUTDrain();
    _SSFHTTPCUTPumpUntil(&rec, 'D');
    SSF_ASSERT((strcmp(rec.log, "FD") == 0) && (rec.result == SSF_HTTPC_RESULT_TOTAL_TIMEOUT));
    SSF_ASSERT((rec.reason == SSF_HTTPC_REASON_TIMEOUT) && (rec.status == 0u));
    SSF_ASSERT((_utMock[0].closeCount == 1u) && (conn->state == SSF_HTTPC_STATE_IDLE));
    _SSFHTTPCUTEnd(conn);

    /* T1 Sending (blocked), waiting for the head, and a stalled body: CLOSED (TIMEOUT) first */
    for (i = 0; i < 4u; i++)
    {
        for (attempt = 1u; ; attempt++)
        {
            _SSFHTTPCUTSoftBegin();
            _utTotal = 30u;
            /* Blocked while sending? */
            if (i == 0u)
            {
                /* Yes */
                _SSFHTTPCUTOpts(&opts, SSF_HTTPC_UT_HOSTNAME, 0);
                opts.keepAliveIdle = 0;
                conn = _SSFHTTPCUTOpenRec(&opts, &rec);
                _utMock[0].pollSeqOpt = connectOk;
                _utMock[0].pollSeqLen = 1u;
                _utMock[0].sendSeqOpt = blocked;
                _utMock[0].sendSeqLen = 1u;
                _SSFHTTPCUTGet(conn, &rec);
                _SSFHTTPCUTDrain();
            }
            else conn = _SSFHTTPCUTAwait(&rec);
            if (i >= 2u) _SSFHTTPCUTFeed(cl5, 1u);
            if (i == 2u) _SSFHTTPCUTFeed("he", 2u);
            /* Is the app holding body bytes? */
            if (i == 3u)
            {
                /* Yes, which is no excuse for the total deadline */
                rec.holds = 0xFFFFFFFFu;
                _SSFHTTPCUTFeed("hello", 2u);
            }
            _SSFHTTPCUTPumpUntil(&rec, 'D');
            SSF_HTTPC_UT_CHECK((rec.len >= 2u) && (rec.log[rec.len - 2u] == 'X') &&
                               (rec.reason == SSF_HTTPC_REASON_TIMEOUT));
            SSF_HTTPC_UT_CHECK((rec.result == SSF_HTTPC_RESULT_TOTAL_TIMEOUT) &&
                               (rec.status == ((i >= 2u) ? 200u : 0u)));
            SSF_HTTPC_UT_CHECK((_utMock[0].closeCount == 1u) &&
                               (rec.bodyLen == ((i == 2u) ? 2u : 0u)));
            _SSFHTTPCUTEnd(conn);
            if (_SSFHTTPCUTSoftEnd(attempt) == false) break;
        }
    }
    _utTotal = 0;

    /* T2 Measured from Request(), not restarted by each phase */
    for (attempt = 1u; ; attempt++)
    {
        _SSFHTTPCUTSoftBegin();
        _utTotal = SSF_HTTPC_UT_T2_TOTAL;
        _SSFHTTPCUTOpts(&opts, SSF_HTTPC_UT_HOSTNAME, 0);
        opts.keepAliveIdle = 0;
        conn = _SSFHTTPCUTOpenRec(&opts, &rec);
        start = SSFPortGetTick64();
        _SSFHTTPCUTGet(conn, &rec);
        _SSFHTTPCUTDrain();

        /* Still connecting for a phase, nothing reported */
        len = rec.len;
        for (end = start + SSF_HTTPC_UT_T2_PHASE; SSFPortGetTick64() < end; ) _SSFHTTPCUTPump();
        SSF_HTTPC_UT_CHECK(rec.len == len);

        /* Connected and the request sent, awaiting the head for a phase */
        _utMock[0].pollSeqOpt = connectOk;
        _utMock[0].pollSeqLen = 1u;
        for (end = start + (2u * SSF_HTTPC_UT_T2_PHASE); SSFPortGetTick64() < end; )
        {
            _SSFHTTPCUTPump();
        }
        SSF_HTTPC_UT_CHECK((strcmp(rec.log, "C") == 0) &&
                           (conn->state == SSF_HTTPC_STATE_RECV_HEAD));

        /* The head and part of the body, then the body stalls until the deadline */
        _SSFHTTPCUTFeed(cl5, 1u);
        _SSFHTTPCUTFeed("he", 2u);
        SSF_HTTPC_UT_CHECK(conn->state == SSF_HTTPC_STATE_RECV_BODY);
        _SSFHTTPCUTPumpUntil(&rec, 'D');
        SSF_HTTPC_UT_CHECK((rec.result == SSF_HTTPC_RESULT_TOTAL_TIMEOUT) &&
                           ((rec.doneTick - start) >= SSF_HTTPC_UT_T2_TOTAL) &&
                           ((rec.doneTick - start) <
                            (SSF_HTTPC_UT_T2_TOTAL + SSF_HTTPC_UT_T2_PHASE)));
        _SSFHTTPCUTEnd(conn);
        if (_SSFHTTPCUTSoftEnd(attempt) == false) break;
    }

    /* T3 0: no deadline; a stalled body ends by idleTimeout only */
    _utTotal = 0;
    _SSFHTTPCUTOpts(&opts, SSF_HTTPC_UT_HOSTNAME, 0);
    opts.keepAliveIdle = 0;
    opts.idleTimeout = 60u;
    conn = _SSFHTTPCUTAwaiting(&opts, 0, &rec, 0);
    _SSFHTTPCUTFeed(cl5, 1u);
    _SSFHTTPCUTPumpUntil(&rec, 'D');
    SSF_ASSERT(rec.result == SSF_HTTPC_RESULT_IDLE_TIMEOUT);
    _SSFHTTPCUTEnd(conn);

    /* T4 No late expiry after completion, after a failure, or after Close() */
    for (i = 0; i < 3u; i++)
    {
        for (attempt = 1u; ; attempt++)
        {
            _SSFHTTPCUTSoftBegin();
            _utTotal = 30u;
            _SSFHTTPCUTOpts(&opts, SSF_HTTPC_UT_HOSTNAME, 0);
            opts.keepAliveIdle = 0;
            conn = _SSFHTTPCUTAwaiting(&opts, 0, &rec, 0);
            _utTotal = 0;
            /* After completion or a failure? */
            if (i < 2u)
            {
                /* Yes, the next request is made from doneFn */
                rec.isReRequest = true;
                if (i == 0u) _SSFHTTPCUTFeed("HTTP/1.1 204 No Content\r\n\r\n", 1u);
                else
                {
                    /* No */
                    _utMock[0].isInError = true;
                    _SSFHTTPCUTPump();
                    _utMock[0].isInError = false;
                }
                SSF_HTTPC_UT_CHECK(_SSFHTTPCUTLast(&rec, 'D'));
                for (end = SSFPortGetTick64() + 20u;
                     (SSFPortGetTick64() < end) && (conn->state != SSF_HTTPC_STATE_RECV_HEAD); )
                {
                    _SSFHTTPCUTPump();
                }
                SSF_HTTPC_UT_CHECK(SSFHTTPCIsBusy(conn) && _SSFHTTPCUTLast(&rec, 'C'));
            }
            else
            {
                /* No */
                _SSFHTTPCUTEnd(conn);
                conn = _SSFHTTPCUTAwait(&rec);
            }
            _SSFHTTPCUTQuiet(&rec, 60u);
            SSF_HTTPC_UT_CHECK(SSFHTTPCIsBusy(conn) && (conn->state == SSF_HTTPC_STATE_RECV_HEAD));
            _SSFHTTPCUTEnd(conn);
            if (_SSFHTTPCUTSoftEnd(attempt) == false) break;
        }
    }

    /* T4 doneFn closing as a failure moves to IDLE still stops TO_TOTAL, in every phase */
    for (i = 0; i < 4u; i++)
    {
        static const SSFNetIOResult_t connectFail[] = { SSF_NET_IO_ERROR };
        static const SSFHTTPCUTSendStep_t sendFail[] = { { SSF_NET_IO_ERROR, 0 } };

        for (attempt = 1u; ; attempt++)
        {
            _SSFHTTPCUTSoftBegin();
            _utTotal = 30u;
            _SSFHTTPCUTOpts(&opts, SSF_HTTPC_UT_HOSTNAME, 0);
            opts.keepAliveIdle = 0;
            conn = _SSFHTTPCUTOpenRec(&opts, &rec);
            rec.isCloseInDone = true;
            _utMock[0].pollSeqOpt = (i == 0u) ? connectFail : connectOk;
            _utMock[0].pollSeqLen = 1u;
            _utMock[0].sendSeqOpt = (i == 1u) ? sendFail : NULL;
            _utMock[0].sendSeqLen = 1u;
            _utMock[0].isInError = (i == 2u);
            _SSFHTTPCUTGet(conn, &rec);
            _utTotal = 0;
            _SSFHTTPCUTDrain();
            /* In the body: the head comes once the request is sent, then the error */
            if (i == 3u)
            {
                for (end = SSFPortGetTick64() + 20u;
                     (SSFPortGetTick64() < end) && (conn->state != SSF_HTTPC_STATE_RECV_HEAD); )
                {
                    _SSFHTTPCUTPump();
                }
                _SSFHTTPCUTMockIn(0, cl5, sizeof(cl5) - 1u);
                _utMock[0].isInError = true;
            }
            for (end = SSFPortGetTick64() + 20u;
                 (SSFPortGetTick64() < end) && (_SSFHTTPCUTLast(&rec, 'D') == false); )
            {
                _SSFHTTPCUTPump();
            }
            _SSFHTTPCUTDrain();
            SSF_HTTPC_UT_CHECK(_SSFHTTPCUTLast(&rec, 'D'));
            SSF_HTTPC_UT_CHECK(rec.result == ((i == 0u) ? SSF_HTTPC_RESULT_CONNECT_FAILED :
                                                          SSF_HTTPC_RESULT_TRANSPORT_ERROR));
            if (_SSFHTTPCUTLast(&rec, 'D') == false) _SSFHTTPCUTEnd(conn); /* failed run only */
            conn = _SSFHTTPCUTAwait(&rec);
            _SSFHTTPCUTQuiet(&rec, 60u);
            SSF_HTTPC_UT_CHECK(SSFHTTPCIsBusy(conn) && (conn->state == SSF_HTTPC_STATE_RECV_HEAD));
            _SSFHTTPCUTEnd(conn);
            if (_SSFHTTPCUTSoftEnd(attempt) == false) break;
        }
    }

    /* T6 Every slot busy with idleTimeout and TO_TOTAL running: each ends on its own deadline */
    for (attempt = 1u; ; attempt++)
    {
        _SSFHTTPCUTSoftBegin();
        for (i = 0; i < SSF_HTTPC_CONFIG_MAX_CONNS; i++)
        {
            _utTotal = 20u + (10u * i);
            _SSFHTTPCUTOpts(&opts, SSF_HTTPC_UT_HOSTNAME, i);
            conns[i] = _SSFHTTPCUTAwaiting(&opts, i, &recs[i], 0);
            _SSFHTTPCUTMockIn(i, cl5, sizeof(cl5) - 1u);
        }
        _utTotal = 0;
        _SSFHTTPCUTPumpUntil(&recs[SSF_HTTPC_CONFIG_MAX_CONNS - 1u], 'D');
        for (i = 0; i < SSF_HTTPC_CONFIG_MAX_CONNS; i++)
        {
            SSF_HTTPC_UT_CHECK((strcmp(recs[i].log, "CHXD") == 0) &&
                               (recs[i].result == SSF_HTTPC_RESULT_TOTAL_TIMEOUT));
            SSF_HTTPC_UT_CHECK((i == 0u) || (recs[i].doneTick >= recs[i - 1u].doneTick));
            SSFHTTPCClose(conns[i]);
        }
        _SSFHTTPCUTDrain();
        if (_SSFHTTPCUTSoftEnd(attempt) == false) break;
    }

    /* T5 DeInit while deadlines run */
    _utTotal = 1000u;
    conn = _SSFHTTPCUTAwait(&rec);
    _utTotal = 0;
    SSFHTTPCDeInit();
    SSF_ASSERT((strcmp(rec.log, "CDX") == 0) && (rec.result == SSF_HTTPC_RESULT_CANCELLED));
    SSF_ASSERT(_ssfhttpcAllocCountForTest == _ssfhttpcFreeCountForTest);
}

/* --------------------------------------------------------------------------------------------- */
/* Opens over mock i with keepAliveIdle ticks, requests GET / and pumps until it is sent.        */
/* --------------------------------------------------------------------------------------------- */
static SSFHTTPCConn_t *_SSFHTTPCUTKept(uint32_t i, SSFHTTPCUTRec_t *rec, SSFPortTick_t keep)
{
    SSFHTTPCConnOpts_t opts;

    SSF_REQUIRE(rec != NULL);

    _SSFHTTPCUTOpts(&opts, SSF_HTTPC_UT_HOSTNAME, i);
    opts.keepAliveIdle = keep;
    return _SSFHTTPCUTAwaiting(&opts, i, rec, 0);
}

/* --------------------------------------------------------------------------------------------- */
/* Requests GET / again on conn (mock 0) and pumps until it is sent.                             */
/* --------------------------------------------------------------------------------------------- */
static void _SSFHTTPCUTAgain(SSFHTTPCConn_t *conn, SSFHTTPCUTRec_t *rec, const char *methodStr)
{
    SSFHTTPCReq_t req;
    uint32_t k;

    SSF_REQUIRE(conn != NULL);
    SSF_REQUIRE(rec != NULL);
    SSF_REQUIRE(methodStr != NULL);

    _SSFHTTPCUTRecReset(rec);
    _SSFHTTPCUTReq(&req, methodStr, "/");
    req.isRetryAllowed = _utRetry;
    req.totalTimeoutOpt = _utTotal;
    req.doneFn = _SSFHTTPCUTRecDone;
    req.headFnOpt = _SSFHTTPCUTRecHead;
    req.bodyInFnOpt = _SSFHTTPCUTRecBody;
    req.ctxOpt = rec;
    SSF_HTTPC_UT_CHECK(SSFHTTPCRequest(conn, &req));
    _SSFHTTPCUTDrain();
    for (k = 0; (k < 5u) && (conn->state != SSF_HTTPC_STATE_RECV_HEAD); k++) _SSFHTTPCUTPump();
    SSF_HTTPC_UT_CHECK(conn->state == SSF_HTTPC_STATE_RECV_HEAD);
}

/* --------------------------------------------------------------------------------------------- */
/* Checks persistent connections: reuse, when not, READY monitoring and keepAliveIdle.           */
/* --------------------------------------------------------------------------------------------- */
static void _SSFHTTPCUTKeepAlive(void)
{
    static const struct
    {
        const char *method;
        const char *response;
        uint16_t status;
        const char *body;
    } kept[] =
    {
        { "GET", "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok", 200u, "ok" },
        { "GET", "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\n\r\n",
          200u, "abc" },
        { "HEAD", "HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n", 200u, "" },
        { "GET", "HTTP/1.1 204 No Content\r\n\r\n", 204u, "" },
        { "GET", "HTTP/1.1 200 OK\r\nConnection: keep-alive\r\nContent-Length: 0\r\n\r\n", 200u,
          "" },
    };
    static const struct
    {
        const char *response;
        SSFHTTPCReason_t reason;
    } notKept[] =
    {
        { "HTTP/1.1 200 OK\r\nConnection: Keep-Alive, CLOSE\r\nContent-Length: 2\r\n\r\nok",
          SSF_HTTPC_REASON_NOT_PERSISTENT },
        { "HTTP/1.0 200 OK\r\nContent-Length: 2\r\n\r\nok", SSF_HTTPC_REASON_NOT_PERSISTENT },
        { "HTTP/1.1 200 OK\r\n\r\nok", SSF_HTTPC_REASON_NOT_PERSISTENT },
        { "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nokzz", SSF_HTTPC_REASON_PROTOCOL },
    };
    SSFHTTPCUTRec_t recs[SSF_HTTPC_CONFIG_MAX_CONNS];
    SSFHTTPCConn_t *conns[SSF_HTTPC_CONFIG_MAX_CONNS];
    SSFHTTPCUTRec_t rec;
    SSFHTTPCConn_t *conn;
    SSFPortTick_t start;
    size_t outLen;
    const char *no204;
    const char *ok2;
    uint32_t attempt;
    uint32_t i;

    SSFHTTPCInit();

    /* T1 Every reusable response keeps the connection: one open(), one CONNECTED */
    conn = _SSFHTTPCUTKept(0, &rec, SSF_HTTPC_UT_LONG);
    for (i = 0; i < (sizeof(kept) / sizeof(kept[0])); i++)
    {
        /* A later request on the kept connection? */
        if (i > 0u)
        {
            /* Yes */
            outLen = _utMock[0].outLen;
            _SSFHTTPCUTAgain(conn, &rec, kept[i].method);
            SSF_ASSERT((_utMock[0].outLen - outLen) == conn->txLen);
            SSF_ASSERT(memcmp(&_utMock[0].out[outLen], conn->txBuf, conn->txLen) == 0);
        }
        _SSFHTTPCUTMockIn(0, kept[i].response, strlen(kept[i].response));
        _SSFHTTPCUTPumpUntil(&rec, 'D');
        SSF_ASSERT(strcmp(rec.log, (i == 0u) ? "CHD" : "HD") == 0);
        SSF_ASSERT((rec.result == SSF_HTTPC_RESULT_OK) && (rec.status == kept[i].status));
        SSF_ASSERT((rec.bodyLen == strlen(kept[i].body)) &&
                   (memcmp(rec.body, kept[i].body, rec.bodyLen) == 0));
        SSF_ASSERT((rec.stateAtDone == SSF_HTTPC_STATE_READY) &&
                   (SSFHTTPCGetState(conn) == SSF_HTTPC_STATE_READY));
        SSF_ASSERT((_utMock[0].openCount == 1u) && (_utMock[0].closeCount == 0u));
    }

    /* T4 Close() of a READY connection: CLOSED (APP_CLOSE), closed once */
    _SSFHTTPCUTEnd(conn);
    SSF_ASSERT((strcmp(rec.log, "HDX") == 0) && (rec.reason == SSF_HTTPC_REASON_APP_CLOSE));
    SSF_ASSERT(_utMock[0].closeCount == 1u);

    /* T5 Stale bytes on a kept connection before any request byte: PROTOCOL, resent once (A06) */
    no204 = "HTTP/1.1 204 No Content\r\n\r\n";
    ok2 = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";
    for (i = 0; i < 3u; i++)
    {
        static const char fresh[] = "HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nnew";
        SSFHTTPCReq_t req;
        size_t outAt;

        conn = _SSFHTTPCUTKept(0, &rec, SSF_HTTPC_UT_LONG);
        _SSFHTTPCUTMockIn(0, no204, strlen(no204));
        _SSFHTTPCUTPumpUntil(&rec, 'D');
        SSF_ASSERT(SSFHTTPCGetState(conn) == SSF_HTTPC_STATE_READY);
        _SSFHTTPCUTRecReset(&rec);
        _SSFHTTPCUTReq(&req, (i == 2u) ? "POST" : "GET", "/");
        /* A POST? */
        if (i == 2u)
        {
            /* Yes, with a body */
            req.bodyOpt = (const uint8_t *)"{}";
            req.bodyLen = 2u;
        }
        req.isRetryAllowed = (i == 0u);
        req.doneFn = _SSFHTTPCUTRecDone;
        req.headFnOpt = _SSFHTTPCUTRecHead;
        req.bodyInFnOpt = _SSFHTTPCUTRecBody;
        req.ctxOpt = &rec;
        _SSFHTTPCUTMockIn(0, ok2, strlen(ok2));
        outAt = _utMock[0].outLen;
        SSF_ASSERT(SSFHTTPCRequest(conn, &req));
        (void)SSFHTTPCTask(NULL);
        for (start = _SSFHTTPCUTNow(); conn->state != SSF_HTTPC_STATE_RECV_HEAD; )
        {
            _SSFHTTPCUTPump();
            SSF_ASSERT((_SSFHTTPCUTNow() - start) < 1000u);
        }
        SSF_ASSERT((strcmp(rec.log, "XC") == 0) && (rec.headCount == 0u));
        SSF_ASSERT((_utMock[0].openCount == 2u) && (_utMock[0].inPos == _utMock[0].inLen));
        SSF_ASSERT((_utMock[0].outLen - outAt) == conn->txLen);
        SSF_ASSERT(memcmp(&_utMock[0].out[outAt], conn->txBuf, conn->txLen) == 0);
        _SSFHTTPCUTMockIn(0, fresh, strlen(fresh));
        _SSFHTTPCUTPumpUntil(&rec, 'D');
        SSF_ASSERT((rec.result == SSF_HTTPC_RESULT_OK) && (rec.status == 200u));
        SSF_ASSERT((rec.bodyLen == 3u) && (memcmp(rec.body, "new", 3u) == 0));
        _SSFHTTPCUTEnd(conn);
        _SSFHTTPCUTUntilFree(conn);
    }

    /* T2 Not kept: Connection: close, HTTP/1.0, close-delimited, extra bytes; the next reopens */
    for (i = 0; i < (sizeof(notKept) / sizeof(notKept[0])); i++)
    {
        conn = _SSFHTTPCUTKept(0, &rec, SSF_HTTPC_UT_LONG);
        _utMock[0].isInClosed = (i == 2u);
        _SSFHTTPCUTMockIn(0, notKept[i].response, strlen(notKept[i].response));
        _SSFHTTPCUTPumpUntil(&rec, 'D');
        SSF_ASSERT((strcmp(rec.log, "CHXD") == 0) && (rec.result == SSF_HTTPC_RESULT_OK));
        SSF_ASSERT((rec.reason == notKept[i].reason) && (_utMock[0].closeCount == 1u));
        SSF_ASSERT(SSFHTTPCGetState(conn) == SSF_HTTPC_STATE_IDLE);
        _utMock[0].isInClosed = false;
        _SSFHTTPCUTAgain(conn, &rec, "GET");
        SSF_ASSERT((strcmp(rec.log, "C") == 0) && (_utMock[0].openCount == 2u));
        _SSFHTTPCUTEnd(conn);
    }

    /* T2 keepAliveIdle 0: the request says close, and the connection is not kept */
    conn = _SSFHTTPCUTKept(0, &rec, 0);
    SSF_ASSERT(strstr((const char *)_utMock[0].out, "\r\nConnection: close\r\n") != NULL);
    _SSFHTTPCUTFeed(kept[0].response, 2u);
    SSF_ASSERT((strcmp(rec.log, "CHXD") == 0) && (rec.reason == SSF_HTTPC_REASON_NOT_PERSISTENT));
    _SSFHTTPCUTEnd(conn);

    /* T3 READY ends: close, bytes, failure or keepAliveIdle; CLOSED, then the next reopens */
    for (i = 0; i < 4u; i++)
    {
        static const SSFHTTPCReason_t why[4] =
        {
            SSF_HTTPC_REASON_PEER_CLOSED, SSF_HTTPC_REASON_PROTOCOL,
            SSF_HTTPC_REASON_TRANSPORT_ERROR, SSF_HTTPC_REASON_KEEPALIVE_IDLE
        };

        for (attempt = 1u; ; attempt++)
        {
            _SSFHTTPCUTSoftBegin();
            conn = _SSFHTTPCUTKept(0, &rec, (i == 3u) ? 20u : SSF_HTTPC_UT_LONG);
            _SSFHTTPCUTFeed(kept[0].response, 2u);
            SSF_HTTPC_UT_CHECK((strcmp(rec.log, "CHD") == 0) &&
                               (conn->state == SSF_HTTPC_STATE_READY));
            start = SSFPortGetTick64();
            if (i == 0u) _utMock[0].isInClosed = true;
            if (i == 1u) _SSFHTTPCUTMockIn(0, "x", 1u);
            if (i == 2u) _utMock[0].isInError = true;
            _SSFHTTPCUTPumpUntil(&rec, 'X');
            SSF_HTTPC_UT_CHECK((strcmp(rec.log, "CHDX") == 0) && (rec.reason == why[i]));
            SSF_HTTPC_UT_CHECK((conn->state == SSF_HTTPC_STATE_IDLE) &&
                               (_utMock[0].closeCount == 1u));
            SSF_HTTPC_UT_CHECK((i != 3u) || ((rec.eventTick - start) >= 20u));
            _utMock[0].isInClosed = false;
            _utMock[0].isInError = false;
            _SSFHTTPCUTAgain(conn, &rec, "GET");
            SSF_HTTPC_UT_CHECK((strcmp(rec.log, "C") == 0) && (_utMock[0].openCount == 2u));
            _SSFHTTPCUTEnd(conn);
            if (_SSFHTTPCUTSoftEnd(attempt) == false) break;
        }
    }

    /* T3 READY reads that take nothing (SUCCESS with 0, WANT_WRITE) change nothing */
    conn = _SSFHTTPCUTKept(0, &rec, SSF_HTTPC_UT_LONG);
    _SSFHTTPCUTFeed(kept[0].response, 2u);
    for (i = 0; i < 2u; i++)
    {
        _utMock[0].recvStall = (i == 0u) ? SSF_NET_IO_SUCCESS : SSF_NET_IO_WANT_WRITE;
        _utMock[0].isRecvStall = true;
        _SSFHTTPCUTPump();
        SSF_ASSERT((strcmp(rec.log, "CHD") == 0) && (conn->state == SSF_HTTPC_STATE_READY));
    }
    _SSFHTTPCUTEnd(conn);

    /* T4 doneFn closing the connection as it is kept: closed once, APP_CLOSE */
    conn = _SSFHTTPCUTKept(0, &rec, SSF_HTTPC_UT_LONG);
    rec.isCloseInDone = true;
    _SSFHTTPCUTFeed(kept[0].response, 2u);
    _SSFHTTPCUTDrain();
    SSF_ASSERT((strcmp(rec.log, "CHDX") == 0) && (rec.reason == SSF_HTTPC_REASON_APP_CLOSE));
    SSF_ASSERT(_utMock[0].closeCount == 1u);
#if SSF_CONFIG_ENABLE_THREAD_SUPPORT == 1
    /* T4 The server's close posted, then Close() before it is handled: APP_CLOSE only */
    conn = _SSFHTTPCUTKept(0, &rec, SSF_HTTPC_UT_LONG);
    _SSFHTTPCUTFeed(kept[0].response, 2u);
    _utMock[0].isInClosed = true;
    (void)SSFHTTPCTask(NULL);
    SSFHTTPCClose(conn);
    _SSFHTTPCUTDrain();
    SSF_ASSERT((strcmp(rec.log, "CHDX") == 0) && (rec.reason == SSF_HTTPC_REASON_APP_CLOSE));
#endif

    /* T3 Without an eventFn a READY connection ends quietly */
    for (attempt = 1u; ; attempt++)
    {
        _SSFHTTPCUTSoftBegin();
        conn = _SSFHTTPCUTKept(0, &rec, 20u);
        _SSFHTTPCUTFeed(kept[0].response, 2u);
        conn->opts.eventFnOpt = NULL;
        conn->opts.eventCtxOpt = NULL;
        for (start = SSFPortGetTick64(); (SSFPortGetTick64() - start) < 40u; ) _SSFHTTPCUTPump();
        SSF_HTTPC_UT_CHECK((strcmp(rec.log, "CHD") == 0) && (conn->state == SSF_HTTPC_STATE_IDLE));
        _SSFHTTPCUTEnd(conn);
        if (_SSFHTTPCUTSoftEnd(attempt) == false) break;
    }

    /* T5 A request from doneFn reuses the connection; its own deadline and responseTimeout */
    conn = _SSFHTTPCUTKept(0, &rec, SSF_HTTPC_UT_LONG);
    rec.isReRequest = true;
    _utTotal = 30u;
    _SSFHTTPCUTFeed(kept[0].response, 2u);
    _utTotal = 0;
    start = SSFPortGetTick64();
    _SSFHTTPCUTPumpUntil(&rec, 'D');
    SSF_ASSERT(strncmp(rec.log, "CHD", 3u) == 0);
    _SSFHTTPCUTRecReset(&rec);
    _SSFHTTPCUTPumpUntil(&rec, 'D');
    SSF_ASSERT((strcmp(rec.log, "XD") == 0) && (rec.result == SSF_HTTPC_RESULT_TOTAL_TIMEOUT));
    SSF_ASSERT(((rec.doneTick - start) >= 30u) && (_utMock[0].openCount == 1u));
    _SSFHTTPCUTEnd(conn);
    conn = _SSFHTTPCUTKept(0, &rec, SSF_HTTPC_UT_LONG);
    _SSFHTTPCUTFeed(kept[0].response, 2u);
    conn->opts.responseTimeout = 20u;
    _SSFHTTPCUTAgain(conn, &rec, "GET");
    _SSFHTTPCUTPumpUntil(&rec, 'D');
    SSF_ASSERT((strcmp(rec.log, "XD") == 0) && (rec.result == SSF_HTTPC_RESULT_RESPONSE_TIMEOUT));
    _SSFHTTPCUTEnd(conn);

    /* T7 Every slot READY at once, each closed by its own keepAliveIdle */
    for (i = 0; i < SSF_HTTPC_CONFIG_MAX_CONNS; i++)
    {
        conns[i] = _SSFHTTPCUTKept(i, &recs[i], 20u + (10u * i));
        _SSFHTTPCUTMockIn(i, kept[0].response, strlen(kept[0].response));
    }
    _SSFHTTPCUTPumpUntil(&recs[SSF_HTTPC_CONFIG_MAX_CONNS - 1u], 'X');
    for (i = 0; i < SSF_HTTPC_CONFIG_MAX_CONNS; i++)
    {
        SSF_ASSERT((strcmp(recs[i].log, "CHDX") == 0) &&
                   (recs[i].reason == SSF_HTTPC_REASON_KEEPALIVE_IDLE));
        SSF_ASSERT((i == 0u) || (recs[i].eventTick >= recs[i - 1u].eventTick));
        SSFHTTPCClose(conns[i]);
    }
    _SSFHTTPCUTDrain();

    /* T4 DeInit with a READY connection: CLOSED (APP_CLOSE) */
    conn = _SSFHTTPCUTKept(0, &rec, SSF_HTTPC_UT_LONG);
    _SSFHTTPCUTFeed(kept[0].response, 2u);
    SSFHTTPCDeInit();
    SSF_ASSERT((strcmp(rec.log, "CHDX") == 0) && (rec.reason == SSF_HTTPC_REASON_APP_CLOSE));
    SSF_ASSERT(_ssfhttpcAllocCountForTest == _ssfhttpcFreeCountForTest);
}

/* --------------------------------------------------------------------------------------------- */
/* Keeps a connection over mock 0 (one request answered), then requests again with retry.        */
/* --------------------------------------------------------------------------------------------- */
static SSFHTTPCConn_t *_SSFHTTPCUTStale(SSFHTTPCUTRec_t *rec, const char *methodStr,
                                        bool isRetryAllowed)
{
    static const char keep[] = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";
    SSFHTTPCConn_t *conn;

    SSF_REQUIRE(rec != NULL);
    SSF_REQUIRE(methodStr != NULL);

    conn = _SSFHTTPCUTKept(0, rec, SSF_HTTPC_UT_LONG);
    _SSFHTTPCUTFeed(keep, 2u);
    SSF_HTTPC_UT_CHECK((strcmp(rec->log, "CHD") == 0) && (conn->state == SSF_HTTPC_STATE_READY));
    _utRetry = isRetryAllowed;
    _SSFHTTPCUTAgain(conn, rec, methodStr);
    _utRetry = false;
    return conn;
}

/* --------------------------------------------------------------------------------------------- */
/* Checks the retry of a request whose kept connection turned out stale [9112 9.3.1].           */
/* --------------------------------------------------------------------------------------------- */
static void _SSFHTTPCUTRetry(void)
{
    static const char ok[] = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";
    static const SSFHTTPCUTSendStep_t closedOnce[] =
    {
        { SSF_NET_IO_CLOSED, 0 }, { SSF_NET_IO_SUCCESS, SSF_HTTPC_UT_TAKE_ALL }
    };
    static const SSFHTTPCUTSendStep_t closedAlways[] = { { SSF_NET_IO_CLOSED, 0 } };
    static const char *const notRetried[] = { "POST", "PATCH" };
    SSFHTTPCUTRec_t rec;
    SSFHTTPCConn_t *conn;
    SSFHTTPCReq_t req;
    SSFHTTPCConnOpts_t opts0;
    SSFPortTick_t start;
    size_t outLen;
    size_t len;
    uint32_t attempt;
    uint32_t i;
    uint32_t k;
    static const SSFNetIOResult_t connectOk[] = { SSF_NET_IO_SUCCESS };

    SSFHTTPCInit();

    /* T1 The send fails on the stale connection: the stale CLOSED, CONNECTED, then OK once */
    conn = _SSFHTTPCUTKept(0, &rec, SSF_HTTPC_UT_LONG);
    _SSFHTTPCUTFeed(ok, 2u);
    _utMock[0].sendSeqOpt = closedOnce;
    _utMock[0].sendSeqLen = 2u;
    _utRetry = true;
    _SSFHTTPCUTAgain(conn, &rec, "GET");
    _utRetry = false;
    /* The stale CLOSED's reason: checked below */
    SSF_ASSERT(strcmp(rec.log, "XC") == 0);
    SSF_ASSERT((_utMock[0].openCount == 2u) && (_utMock[0].closeCount == 1u));
    _SSFHTTPCUTFeed(ok, 2u);
    SSF_ASSERT((strcmp(rec.log, "XCHD") == 0) && (rec.result == SSF_HTTPC_RESULT_OK));
    _SSFHTTPCUTEnd(conn);

    /* T1 The request went out, then the connection closed or failed: the same bytes again */
    for (i = 0; i < 2u; i++)
    {
        conn = _SSFHTTPCUTStale(&rec, (i == 0u) ? "GET" : "DELETE", true);
        len = conn->txLen;
        outLen = _utMock[0].outLen;
        if (i == 0u) _utMock[0].isInClosed = true;
        else _utMock[0].isInError = true;
        _SSFHTTPCUTPump();
        SSF_ASSERT((strcmp(rec.log, "X") == 0) && (conn->state == SSF_HTTPC_STATE_CONNECTING));
        SSF_ASSERT(rec.reason == ((i == 0u) ? SSF_HTTPC_REASON_PEER_CLOSED :
                                             SSF_HTTPC_REASON_TRANSPORT_ERROR));
        _utMock[0].isInClosed = false;
        _utMock[0].isInError = false;
        for (k = 0; (k < 5u) && (conn->state != SSF_HTTPC_STATE_RECV_HEAD); k++)
        {
            _SSFHTTPCUTPump();
        }
        SSF_ASSERT((_utMock[0].outLen == (outLen + len)) &&
                   (memcmp(&_utMock[0].out[outLen - len], &_utMock[0].out[outLen], len) == 0));
        _SSFHTTPCUTFeed(ok, 2u);
        SSF_ASSERT((strcmp(rec.log, "XCHD") == 0) && (rec.result == SSF_HTTPC_RESULT_OK));
        SSF_ASSERT(_utMock[0].openCount == 2u);
        _SSFHTTPCUTEnd(conn);
    }

    /* T2 The retry fails too: reported, no third attempt; or the retry cannot connect */
    conn = _SSFHTTPCUTKept(0, &rec, SSF_HTTPC_UT_LONG);
    _SSFHTTPCUTFeed(ok, 2u);
    _utMock[0].sendSeqOpt = closedAlways;
    _utMock[0].sendSeqLen = 1u;
    _utRetry = true;
    _SSFHTTPCUTRecReset(&rec);
    _SSFHTTPCUTReq(&req, "GET", "/");
    req.isRetryAllowed = true;
    req.doneFn = _SSFHTTPCUTRecDone;
    req.ctxOpt = &rec;
    SSF_ASSERT(SSFHTTPCRequest(conn, &req));
    _utRetry = false;
    _SSFHTTPCUTPumpUntil(&rec, 'D');
    SSF_ASSERT((strcmp(rec.log, "XCXD") == 0) && (rec.result == SSF_HTTPC_RESULT_PEER_CLOSED));
    SSF_ASSERT((_utMock[0].openCount == 2u) && (_utMock[0].closeCount == 2u));
    _SSFHTTPCUTEnd(conn);
    conn = _SSFHTTPCUTStale(&rec, "GET", true);
    _utMock[0].isOpenRefused = true;
    _utMock[0].isInClosed = true;
    _SSFHTTPCUTPump();
    _SSFHTTPCUTDrain();
    SSF_ASSERT((strcmp(rec.log, "XFD") == 0) && (rec.result == SSF_HTTPC_RESULT_CONNECT_FAILED));
    SSF_ASSERT(conn->state == SSF_HTTPC_STATE_IDLE);
    _SSFHTTPCUTEnd(conn);

    /* T3 Not retried: methods that are not idempotent, isRetryAllowed false */
    for (i = 0; i < 3u; i++)
    {
        conn = _SSFHTTPCUTStale(&rec, (i < 2u) ? notRetried[i] : "GET", (i < 2u));
        _utMock[0].isInClosed = true;
        _SSFHTTPCUTPump();
        _SSFHTTPCUTDrain();
        SSF_ASSERT((strcmp(rec.log, "XD") == 0) && (rec.result == SSF_HTTPC_RESULT_PEER_CLOSED));
        SSF_ASSERT(_utMock[0].openCount == 1u);
        _SSFHTTPCUTEnd(conn);
    }

    /* T3 A streamed body is never retried (it cannot be sent again) */
    conn = _SSFHTTPCUTKept(0, &rec, SSF_HTTPC_UT_LONG);
    _SSFHTTPCUTFeed(ok, 2u);
    _SSFHTTPCUTReq(&req, "PUT", "/f");
    req.bodyOutFnOpt = _SSFHTTPCUTBodyOut;
    req.bodyStreamLen = 10u;
    req.isRetryAllowed = true;
    req.doneFn = _SSFHTTPCUTRecDone;
    req.ctxOpt = &rec;
    SSF_ASSERT(SSFHTTPCRequest(conn, &req) && (conn->req.isRetryAllowed == false));
    _SSFHTTPCUTEnd(conn);

    /* T3 A fresh connection is not retried */
    _SSFHTTPCUTOpts(&opts0, SSF_HTTPC_UT_HOSTNAME, 0);
    conn = _SSFHTTPCUTOpenRec(&opts0, &rec);
    _utMock[0].pollSeqOpt = connectOk;
    _utMock[0].pollSeqLen = 1u;
    _utMock[0].sendSeqOpt = closedAlways;
    _utMock[0].sendSeqLen = 1u;
    _SSFHTTPCUTReq(&req, "GET", "/");
    req.isRetryAllowed = true;
    req.doneFn = _SSFHTTPCUTRecDone;
    req.ctxOpt = &rec;
    SSF_ASSERT(SSFHTTPCRequest(conn, &req));
    _SSFHTTPCUTPumpUntil(&rec, 'D');
    SSF_ASSERT((strcmp(rec.log, "CXD") == 0) && (_utMock[0].openCount == 1u));
    _SSFHTTPCUTEnd(conn);

    /* T3 A malformed head on a reused connection: not retried (not a transport failure) */
    conn = _SSFHTTPCUTStale(&rec, "GET", true);
    _SSFHTTPCUTFeed("garbage\r\n", 1u);
    _SSFHTTPCUTDrain();
    SSF_ASSERT((strcmp(rec.log, "XD") == 0) && (rec.result == SSF_HTTPC_RESULT_MALFORMED));
    SSF_ASSERT(_utMock[0].openCount == 1u);
    _SSFHTTPCUTEnd(conn);

    /* T3 Not retried after an interim head, part of a head, or a response timeout */
    for (i = ((SSF_HTTPC_CONFIG_MAX_INTERIM == 0u) ? 1u : 0u); i < 3u; i++)
    {
        /* After an interim head or part of a head? */
        if (i < 2u)
        {
            /* Yes, a stale connection */
            conn = _SSFHTTPCUTStale(&rec, "GET", true);
            _SSFHTTPCUTFeed((i == 0u) ? "HTTP/1.1 100 Continue\r\n\r\n" : "HTTP/1.1 200", 1u);
            _utMock[0].isInClosed = true;
        }
        else
        {
            /* No */
            conn = _SSFHTTPCUTKept(0, &rec, SSF_HTTPC_UT_LONG);
            _SSFHTTPCUTFeed(ok, 2u);
            conn->opts.responseTimeout = 2u;
            _utRetry = true;
            _SSFHTTPCUTAgain(conn, &rec, "GET");
            _utRetry = false;
        }
        _SSFHTTPCUTPumpUntil(&rec, 'D');
        SSF_ASSERT((strcmp(rec.log, "XD") == 0) && (_utMock[0].openCount == 1u));
        SSF_ASSERT(rec.result == ((i < 2u) ? SSF_HTTPC_RESULT_PEER_CLOSED :
                                             SSF_HTTPC_RESULT_RESPONSE_TIMEOUT));
        _SSFHTTPCUTEnd(conn);
    }

    /* T4 totalTimeoutOpt spans the retry: the request still ends 40 ticks after Request() */
    for (attempt = 1u; ; attempt++)
    {
        _SSFHTTPCUTSoftBegin();
        conn = _SSFHTTPCUTKept(0, &rec, SSF_HTTPC_UT_LONG);
        _SSFHTTPCUTFeed(ok, 2u);
        start = SSFPortGetTick64();
        _utRetry = true;
        _utTotal = 40u;
        _SSFHTTPCUTAgain(conn, &rec, "GET");
        _utRetry = false;
        _utTotal = 0;
        while ((SSFPortGetTick64() - start) < 25u) _SSFHTTPCUTPump();
        _utMock[0].pollSeqOpt = NULL;
        _utMock[0].isInClosed = true;
        _SSFHTTPCUTPump();
        _utMock[0].isInClosed = false;
        SSF_HTTPC_UT_CHECK(conn->state == SSF_HTTPC_STATE_CONNECTING);
        _SSFHTTPCUTPumpUntil(&rec, 'D');
        SSF_HTTPC_UT_CHECK((strcmp(rec.log, "XFD") == 0) &&
                           (rec.result == SSF_HTTPC_RESULT_TOTAL_TIMEOUT));
        SSF_HTTPC_UT_CHECK(((rec.doneTick - start) >= 40u) && ((rec.doneTick - start) < 90u));
        _SSFHTTPCUTEnd(conn);
        if (_SSFHTTPCUTSoftEnd(attempt) == false) break;
    }

    /* T4 The retry's response timeout starts afresh */
    for (attempt = 1u; ; attempt++)
    {
        _SSFHTTPCUTSoftBegin();
        conn = _SSFHTTPCUTStale(&rec, "GET", true);
        conn->opts.responseTimeout = 30u;
        start = SSFPortGetTick64();
        for (k = 0; (SSFPortGetTick64() - start) < 20u; k++) _SSFHTTPCUTPump();
        _utMock[0].isInClosed = true;
        _SSFHTTPCUTPump();
        _utMock[0].isInClosed = false;
        _SSFHTTPCUTPumpUntil(&rec, 'D');
        SSF_HTTPC_UT_CHECK((strcmp(rec.log, "XCXD") == 0) &&
                           (rec.result == SSF_HTTPC_RESULT_RESPONSE_TIMEOUT));
        SSF_HTTPC_UT_CHECK((rec.doneTick - start) >= 50u);
        _SSFHTTPCUTEnd(conn);
        if (_SSFHTTPCUTSoftEnd(attempt) == false) break;
    }

    /* T6 Close() while the retry connects: cancelled, CLOSED (APP_CLOSE) */
    conn = _SSFHTTPCUTStale(&rec, "GET", true);
    _utMock[0].pollSeqOpt = NULL;
    _utMock[0].isInClosed = true;
    _SSFHTTPCUTPump();
    _SSFHTTPCUTDrain();
    SSF_ASSERT(conn->state == SSF_HTTPC_STATE_CONNECTING);
    _SSFHTTPCUTEnd(conn);
    SSF_ASSERT((strcmp(rec.log, "XDX") == 0) && (rec.result == SSF_HTTPC_RESULT_CANCELLED));
    SSF_ASSERT(rec.reason == SSF_HTTPC_REASON_APP_CLOSE);

    /* T6 eventFn closing the connection on the stale CLOSED: no reconnect */
    conn = _SSFHTTPCUTStale(&rec, "GET", true);
    rec.isCloseInEvent = true;
    _utMock[0].isInClosed = true;
    _SSFHTTPCUTPump();
    _SSFHTTPCUTDrain();
    SSF_ASSERT((strcmp(rec.log, "XD") == 0) && (rec.result == SSF_HTTPC_RESULT_CANCELLED));
    SSF_ASSERT((_utMock[0].openCount == 1u) && (_utMock[0].closeCount == 1u));
#if SSF_CONFIG_ENABLE_THREAD_SUPPORT == 1
    /* T6 A queued failure, then Close(): no retry */
    conn = _SSFHTTPCUTStale(&rec, "GET", true);
    _utMock[0].isInClosed = true;
    (void)SSFHTTPCTask(NULL);
    SSFHTTPCClose(conn);
    _SSFHTTPCUTDrain();
    SSF_ASSERT((strcmp(rec.log, "DX") == 0) && (_utMock[0].openCount == 1u));
#endif
    SSFHTTPCDeInit();
    SSF_ASSERT(_ssfhttpcAllocCountForTest == _ssfhttpcFreeCountForTest);
}

/* A scripted request body source for bodyOutFn */
typedef struct
{
    const uint8_t *data;
    size_t len;
    size_t pos;
    size_t cap;                          /* > 0: most bytes per piece */
    uint32_t stalls;                     /* Calls answered "not ready" before the next piece */
    uint32_t stallEvery;                 /* Stalls put back after each piece */
    bool isAbort;                        /* Return false */
    bool isEmptyEnd;                     /* Signal the end with an empty piece after the data */
    bool isClose;                        /* Close the connection, then give a piece */
    bool isCancel;                       /* Cancel the request, then give a piece */
    uint32_t calls;
} SSFHTTPCUTSrc_t;

static SSFHTTPCUTSrc_t _utSrc;

/* --------------------------------------------------------------------------------------------- */
/* bodyOutFn: gives _utSrc's data in pieces per its script.                                      */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFHTTPCUTSrcOut(void *ctx, SSFHTTPCConn_t *conn, uint8_t *buf, size_t bufSize,
                              size_t *lenOut, bool *isEndOut)
{
    SSFHTTPCUTSrc_t *src = &_utSrc;
    size_t n;

    SSF_REQUIRE(conn != NULL);
    SSF_REQUIRE(buf != NULL);
    SSF_REQUIRE(lenOut != NULL);
    SSF_REQUIRE(isEndOut != NULL);

    (void)ctx;
    SSF_ASSERT((conn != NULL) && (buf != NULL) && (bufSize > 0u));
    _SSFHTTPCUTNoReentry(16u);
    src->calls++;
    *lenOut = 0;
    *isEndOut = false;
    if (src->isAbort) return false;
    if (src->isClose) SSFHTTPCClose(conn);
    if (src->isCancel) (void)SSFHTTPCCancel(conn);
    /* Stalls left? */
    if (src->stalls > 0u)
    {
        /* Yes, not ready this time */
        src->stalls--;
        return true;
    }
    n = src->len - src->pos;
    if (n > bufSize) n = bufSize;
    if ((src->cap > 0u) && (n > src->cap)) n = src->cap;
    memcpy(buf, &src->data[src->pos], n);
    src->pos += n;
    *lenOut = n;
    *isEndOut = (src->pos == src->len) && ((src->isEmptyEnd == false) || (n == 0u));
    src->stalls = src->stallEvery;
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Opens over mock 0 (keepAliveIdle keep) and starts a streamed PUT of bodyStreamLen; connected. */
/* --------------------------------------------------------------------------------------------- */
static SSFHTTPCConn_t *_SSFHTTPCUTUpload(SSFHTTPCUTRec_t *rec, uint64_t bodyStreamLen)
{
    SSFHTTPCReq_t req;

    SSF_REQUIRE(rec != NULL);

    _SSFHTTPCUTReq(&req, "PUT", "/up");
    req.bodyOutFnOpt = _SSFHTTPCUTSrcOut;
    req.bodyStreamLen = bodyStreamLen;
    req.headFnOpt = _SSFHTTPCUTRecHead;
    req.bodyInFnOpt = _SSFHTTPCUTRecBody;
    req.totalTimeoutOpt = _utTotal;
    return _SSFHTTPCUTConnected(0, rec, &req);
}

/* --------------------------------------------------------------------------------------------- */
/* Pumps until conn has sent its request or rec saw doneFn, at most 5 s of the active clock.     */
/* --------------------------------------------------------------------------------------------- */
static void _SSFHTTPCUTUploadAll(SSFHTTPCConn_t *conn, const SSFHTTPCUTRec_t *rec)
{
    SSFPortTick_t end = _SSFHTTPCUTNow() + (5u * SSF_TICKS_PER_SEC);

    SSF_REQUIRE(conn != NULL);
    SSF_REQUIRE(rec != NULL);

    while ((conn->state == SSF_HTTPC_STATE_SENDING) && (_SSFHTTPCUTNow() < end) &&
           ((rec->len == 0u) || (rec->log[rec->len - 1u] != 'D')))
    {
        _SSFHTTPCUTPump();
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if the n bytes at p hold needle.                                                 */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFHTTPCUTMemHas(const uint8_t *p, size_t n, const uint8_t *needle, size_t needleLen)
{
    size_t i;

    SSF_REQUIRE((p != NULL) && (needle != NULL) && (needleLen > 0u));

    for (i = 0; (i + needleLen) <= n; i++)
    { if (memcmp(&p[i], needle, needleLen) == 0) return true; }
    return false;
}

/* --------------------------------------------------------------------------------------------- */
/* Checks streamed request bodies (known and unknown length) and early responses.                */
/* --------------------------------------------------------------------------------------------- */
static void _SSFHTTPCUTStream(void)
{
    static uint8_t payload[300];
    static uint8_t decoded[400];
    static const char *earlyOk[] = {
        "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok",
        "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n",
        "HTTP/1.1 201 Created\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nok\r\n0\r\n\r\n",
        "HTTP/1.1 204 No Content\r\n\r\n",
    };
    static const size_t caps[] = { 1u, 7u, 0u };
    SSFHTTPHdrChunked_t dec;
    SSFHTTPCConnOpts_t opts;
    SSFHTTPCUTRec_t rec;
    SSFHTTPCConn_t *conn;
    SSFHTTPCReq_t req;
    SSFPortTick_t to;
    const uint8_t *data;
    size_t used;
    size_t dataLen;
    size_t at;
    size_t got;
    size_t h0;
    static char target[600];
    uint32_t i;
    uint32_t k;

    for (i = 0; i < sizeof(payload); i++) payload[i] = (uint8_t)('A' + (i % 26u));
    SSFHTTPCInit();

    /* T1 Known length: the head, then the pieces, exactly; pieces of 1, 7, all the room */
    for (i = 0; i < 4u; i++)
    {
        memset(&_utSrc, 0, sizeof(_utSrc));
        _utSrc.data = payload;
        _utSrc.len = sizeof(payload);
        _utSrc.cap = caps[i % 3u];
        _utSrc.stallEvery = (i == 3u) ? 2u : 0u;
        conn = _SSFHTTPCUTUpload(&rec, sizeof(payload));
        _SSFHTTPCUTUploadAll(conn, &rec);
        SSF_ASSERT((strcmp(rec.log, "C") == 0) && (conn->state == SSF_HTTPC_STATE_RECV_HEAD));
        SSF_ASSERT(_utMock[0].outLen == (conn->txHeadLen + sizeof(payload)));
        SSF_ASSERT(memcmp(_utMock[0].out, conn->txBuf, conn->txHeadLen) == 0);
        SSF_ASSERT(memcmp(&_utMock[0].out[conn->txHeadLen], payload, sizeof(payload)) == 0);
        SSF_ASSERT((i != 0u) || (_utSrc.calls == sizeof(payload)));
        _SSFHTTPCUTEnd(conn);
    }

    /* T1 The first ask for a piece is work; after a "not ready" the next ask waits (A03) */
    memset(&_utSrc, 0, sizeof(_utSrc));
    _utSrc.data = payload;
    _utSrc.len = 10u;
    _utSrc.stalls = 3u;
    conn = _SSFHTTPCUTUpload(&rec, 10u);
    _SSFHTTPCUTPump();
    to = SSF_MAX_NEXT_TIMEOUT;
    SSF_ASSERT(SSFHTTPCTask(&to) && (to == SSF_MAX_NEXT_TIMEOUT) && (_utSrc.calls <= 1u));
    _SSFHTTPCUTDrain();
    SSF_ASSERT(_utSrc.calls == 1u);
    to = SSF_MAX_NEXT_TIMEOUT;
    SSF_ASSERT(SSFHTTPCTask(&to) == false);
    SSF_ASSERT(to == (SSFPortTick_t)SSF_HTTPC_CONFIG_OPEN_POLL_TICKS);
    _SSFHTTPCUTDrain();
    _SSFHTTPCUTUploadAll(conn, &rec);
    SSF_ASSERT((conn->state == SSF_HTTPC_STATE_RECV_HEAD) && (_utSrc.calls == 4u));
    _SSFHTTPCUTEnd(conn);

    /* T2 Unknown length: chunked, small, empty, and pieces of 1, 7 and all the room (D11) */
    for (i = 0; i < 3u; i++)
    {
        static const char *const wire[3] =
        {
            "05\r\nhello\r\n0\r\n\r\n", "05\r\nhello\r\n0\r\n\r\n", "0\r\n\r\n"
        };

        memset(&_utSrc, 0, sizeof(_utSrc));
        _utSrc.data = (const uint8_t *)"hello";
        _utSrc.len = (i == 2u) ? 0u : 5u;
        _utSrc.isEmptyEnd = (i == 1u);
        conn = _SSFHTTPCUTUpload(&rec, SSF_HTTPC_LEN_UNKNOWN);
        SSF_ASSERT(strstr((const char *)conn->txBuf, "Transfer-Encoding: chunked\r\n") != NULL);
        _SSFHTTPCUTUploadAll(conn, &rec);
        SSF_ASSERT(conn->state == SSF_HTTPC_STATE_RECV_HEAD);
        SSF_ASSERT((_utMock[0].outLen - conn->txHeadLen) == strlen(wire[i]));
        SSF_ASSERT(memcmp(&_utMock[0].out[conn->txHeadLen], wire[i], strlen(wire[i])) == 0);
        _SSFHTTPCUTEnd(conn);
    }
    /* The chunks sent decode to the body through ssfhttphdr's decoder */
    for (i = 0; (i < 3u) && (SSF_HTTP_CONFIG_MAX_CHUNK_LINE >= SSF_HTTP_HDR_CHUNK_SIZE_MAX_DIGITS);
         i++)
    {
        memset(&_utSrc, 0, sizeof(_utSrc));
        _utSrc.data = payload;
        _utSrc.len = sizeof(payload);
        _utSrc.cap = caps[i];
        conn = _SSFHTTPCUTUpload(&rec, SSF_HTTPC_LEN_UNKNOWN);
        _SSFHTTPCUTUploadAll(conn, &rec);
        SSF_ASSERT(conn->state == SSF_HTTPC_STATE_RECV_HEAD);
        SSFHTTPHdrChunkedInit(&dec);
        at = conn->txHeadLen;
        got = 0;
        while (at < _utMock[0].outLen)
        {
            SSFHTTPHdrChunk_t r = SSFHTTPHdrChunkedDecode(&dec, &_utMock[0].out[at],
                                                          _utMock[0].outLen - at, &used, &data,
                                                          &dataLen);

            SSF_ASSERT(r != SSF_HTTP_HDR_CHUNK_MALFORMED);
            if (dataLen > 0u) memcpy(&decoded[got], data, dataLen);
            got += dataLen;
            at += used;
            if (r == SSF_HTTP_HDR_CHUNK_DONE) break;
        }
        SSF_ASSERT((at == _utMock[0].outLen) && (got == sizeof(payload)) &&
                   (memcmp(decoded, payload, got) == 0));
        _SSFHTTPCUTEnd(conn);
    }

    /* T3 Aborts: bodyOutFn false; a body short of, or past, its declared length */
    for (i = 0; i < 3u; i++)
    {
        memset(&_utSrc, 0, sizeof(_utSrc));
        _utSrc.data = payload;
        _utSrc.len = (i == 1u) ? 5u : 15u;
        _utSrc.isAbort = (i == 0u);
        conn = _SSFHTTPCUTUpload(&rec, 10u);
        _SSFHTTPCUTUploadAll(conn, &rec);
        SSF_ASSERT((strcmp(rec.log, "CXD") == 0) && (rec.result == SSF_HTTPC_RESULT_ABORTED));
        SSF_ASSERT((rec.reason == SSF_HTTPC_REASON_CANCELLED) && (rec.status == 0u));
        SSF_ASSERT((_utMock[0].closeCount == 1u) && (_utMock[0].outLen == conn->txHeadLen));
        _SSFHTTPCUTEnd(conn);
    }

    /* T4 Request() refuses a streamed request without room for one piece after its head */
    for (i = 0; i < 2u; i++)
    {
        uint64_t outLen = (i == 0u) ? 5u : SSF_HTTPC_LEN_UNKNOWN;
        size_t need = (i == 0u) ? 1u : 26u;

        _SSFHTTPCUTOpts(&opts, SSF_HTTPC_UT_HOSTNAME, 0);
        conn = _SSFHTTPCUTOpenRec(&opts, &rec);
        _SSFHTTPCUTReq(&req, "PUT", "/");
        req.bodyOutFnOpt = _SSFHTTPCUTSrcOut;
        req.bodyStreamLen = outLen;
        req.doneFn = _SSFHTTPCUTRecDone;
        req.ctxOpt = &rec;
        _utMock[0].isOpenRefused = true;
        SSF_ASSERT(SSFHTTPCRequest(conn, &req));
        _SSFHTTPCUTDrain();
        h0 = conn->txHeadLen;
        memset(target, 'a', sizeof(target));
        target[0] = '/';
        target[opts.txBufSize - need - h0 + 2u] = '\0';
        req.target = target;
        SSF_ASSERT(SSFHTTPCRequest(conn, &req) == false);
        target[opts.txBufSize - need - h0 + 1u] = '\0';
        SSF_ASSERT(SSFHTTPCRequest(conn, &req));
        SSF_ASSERT((opts.txBufSize - conn->txHeadLen) == need);
        _SSFHTTPCUTDrain();
        _SSFHTTPCUTEnd(conn);
    }

    /* T5 An early 413 mid-upload: no more pieces, EARLY with 413 (U61), connection not kept */
    memset(&_utSrc, 0, sizeof(_utSrc));
    _utSrc.data = payload;
    _utSrc.len = sizeof(payload);
    _utSrc.cap = 10u;
    _utSrc.stallEvery = 3u;
    conn = _SSFHTTPCUTUpload(&rec, sizeof(payload));
    for (i = 0; i < 10u; i++) _SSFHTTPCUTPump();
    SSF_ASSERT((conn->state == SSF_HTTPC_STATE_SENDING) && (_utSrc.pos < sizeof(payload)));
    _SSFHTTPCUTMockIn(0, "HTTP/1.1 413 Payload Too Large\r\nContent-Length: 3\r\n\r\nbig", 56u);
    _SSFHTTPCUTPumpUntil(&rec, 'D');
    SSF_ASSERT((strcmp(rec.log, "CHXD") == 0) && (rec.result == SSF_HTTPC_RESULT_EARLY));
    SSF_ASSERT((rec.status == 413u) && (rec.bodyLen == 3u) && (memcmp(rec.body, "big", 3u) == 0));
    SSF_ASSERT((rec.reason == SSF_HTTPC_REASON_NOT_PERSISTENT) && (_utSrc.pos < sizeof(payload)));
    _SSFHTTPCUTEnd(conn);

    /* T5 An early 2xx mid-upload is EARLY too, never OK for a body cut short (R12-01), whatever  */
    /* the response's framing and with a kept connection asked for                              */
    for (k = 0; k < (sizeof(earlyOk) / sizeof(earlyOk[0])); k++)
    {
        memset(&_utSrc, 0, sizeof(_utSrc));
        _utSrc.data = payload;
        _utSrc.len = sizeof(payload);
        _utSrc.cap = 10u;
        _utSrc.stallEvery = 3u;
        conn = _SSFHTTPCUTUpload(&rec, (k == 0u) ? SSF_HTTPC_LEN_UNKNOWN : sizeof(payload));
        for (i = 0; i < 10u; i++) _SSFHTTPCUTPump();
        SSF_ASSERT((conn->state == SSF_HTTPC_STATE_SENDING) && (_utSrc.pos < sizeof(payload)));
        _SSFHTTPCUTMockIn(0, earlyOk[k], strlen(earlyOk[k]));
        _SSFHTTPCUTPumpUntil(&rec, 'D');
        SSF_ASSERT((strcmp(rec.log, "CHXD") == 0) && (rec.result == SSF_HTTPC_RESULT_EARLY));
        SSF_ASSERT((rec.status / 100u) == 2u);
        SSF_ASSERT((rec.reason == SSF_HTTPC_REASON_NOT_PERSISTENT) &&
                   (_utSrc.pos < sizeof(payload)) && (_utMock[0].closeCount == 1u));
        _SSFHTTPCUTEnd(conn);
    }

    /* T5 A response before any request byte answers nothing (R12-02) [9112 9.2]: it fails, on a */
    /* new connection as on a kept one, and nothing is sent                                       */
    _SSFHTTPCUTReq(&req, "GET", "/");
    req.headFnOpt = _SSFHTTPCUTRecHead;
    conn = _SSFHTTPCUTConnected(0, &rec, &req);
    _SSFHTTPCUTMockIn(0, earlyOk[1], strlen(earlyOk[1]));
    _SSFHTTPCUTPumpUntil(&rec, 'D');
    SSF_ASSERT((strcmp(rec.log, "CXD") == 0) && (rec.result == SSF_HTTPC_RESULT_MALFORMED));
    SSF_ASSERT((rec.status == 0u) && (rec.reason == SSF_HTTPC_REASON_PROTOCOL));
    SSF_ASSERT((_utMock[0].outLen == 0u) && (_utMock[0].openCount == 1u));
    _SSFHTTPCUTEnd(conn);

    /* T5 An early 401 mid-upload whose headFn cancels and asks again with credentials (HTTPC-3): */
    /* nothing of the new request goes out on the old connection; it is sent on a new one      */
    {
        static const SSFHTTPHdrField_t auth[] = { { "Authorization", "Basic c2VjcmV0" } };
        static const uint8_t secret[] = "c2VjcmV0";
        static const char unauth[] = "HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\n\r\n";
        SSFHTTPCReq_t login;

        memset(&_utSrc, 0, sizeof(_utSrc));
        _utSrc.data = payload;
        _utSrc.len = sizeof(payload);
        _utSrc.cap = 10u;
        _utSrc.stallEvery = 3u;
        conn = _SSFHTTPCUTUpload(&rec, sizeof(payload));
        for (i = 0; i < 10u; i++) _SSFHTTPCUTPump();
        SSF_ASSERT((conn->state == SSF_HTTPC_STATE_SENDING) && (_utSrc.pos < sizeof(payload)));
        _SSFHTTPCUTReq(&login, "GET", "/login");
        login.fieldsOpt = auth;
        login.fieldCount = 1u;
        login.doneFn = _SSFHTTPCUTRecDone;
        login.ctxOpt = &rec;
        login.headFnOpt = _SSFHTTPCUTRecHead;
        login.bodyInFnOpt = _SSFHTTPCUTRecBody;
        rec.reqInHeadOpt = &login;
        _SSFHTTPCUTMockIn(0, unauth, sizeof(unauth) - 1u);
        for (i = 0; (i < 20u) && (_utMock[0].openCount < 2u); i++) _SSFHTTPCUTPump();
        SSF_ASSERT((rec.reqInHeadOpt == NULL) && rec.cancelResult);
        SSF_ASSERT((_utMock[0].closeCount == 1u) && (_utMock[0].openCount == 2u));
        SSF_ASSERT(_SSFHTTPCUTMemHas(_utMock[0].out, _utMock[0].outAtClose, secret,
                                     sizeof(secret) - 1u) == false);
        _SSFHTTPCUTDrain();
        for (i = 0; i < 10u; i++) _SSFHTTPCUTPump();
        SSF_ASSERT(_SSFHTTPCUTMemHas(&_utMock[0].out[_utMock[0].outAtClose],
                                     _utMock[0].outLen - _utMock[0].outAtClose, secret,
                                     sizeof(secret) - 1u));
        _SSFHTTPCUTFeed("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n", 4u);
        SSF_ASSERT(strcmp(rec.log, "CHDXCHD") == 0);
        SSF_ASSERT((rec.result == SSF_HTTPC_RESULT_OK) && (rec.status == 200u));
        _SSFHTTPCUTEnd(conn);
    }

    /* T5 A 100 Continue during the upload is skipped; the final response after it is normal */
    /* Are interim heads allowed? */
    if (SSF_HTTPC_CONFIG_MAX_INTERIM >= 1u)
    {
        /* Yes */
        memset(&_utSrc, 0, sizeof(_utSrc));
        _utSrc.data = payload;
        _utSrc.len = sizeof(payload);
        _utSrc.cap = 10u;
        conn = _SSFHTTPCUTUpload(&rec, sizeof(payload));
        for (i = 0; (i < 10u) && (_utMock[0].outLen == 0u); i++) _SSFHTTPCUTPump();
        SSF_ASSERT((_utMock[0].outLen > 0u) && (conn->state == SSF_HTTPC_STATE_SENDING));
        _SSFHTTPCUTMockIn(0, "HTTP/1.1 100 Continue\r\n\r\n", 25u);
        _SSFHTTPCUTUploadAll(conn, &rec);
        SSF_ASSERT((conn->state == SSF_HTTPC_STATE_RECV_HEAD) &&
                   (_utSrc.pos == sizeof(payload)));
        _SSFHTTPCUTFeed("HTTP/1.1 201 Created\r\nContent-Length: 0\r\n\r\n", 2u);
        SSF_ASSERT((strcmp(rec.log, "CHD") == 0) && (rec.status == 201u) &&
                   (conn->state == SSF_HTTPC_STATE_READY));
        _SSFHTTPCUTEnd(conn);
    }

    /* T5 The server closes, or fails, during the upload */
    for (i = 0; i < 2u; i++)
    {
        memset(&_utSrc, 0, sizeof(_utSrc));
        _utSrc.data = payload;
        _utSrc.len = sizeof(payload);
        _utSrc.stalls = 0xFFFFFFFFu;
        conn = _SSFHTTPCUTUpload(&rec, sizeof(payload));
        if (i == 0u) _utMock[0].isInClosed = true;
        else _utMock[0].isInError = true;
        _SSFHTTPCUTUploadAll(conn, &rec);
        SSF_ASSERT((strcmp(rec.log, "CXD") == 0) &&
                   (rec.result == ((i == 0u) ? SSF_HTTPC_RESULT_PEER_CLOSED :
                                               SSF_HTTPC_RESULT_TRANSPORT_ERROR)));
        _SSFHTTPCUTEnd(conn);
    }

    /* T6 bodyOutFn never ready: idleTimeout; a slow upload: totalTimeoutOpt */
    for (i = 0; i < 2u; i++)
    {
        memset(&_utSrc, 0, sizeof(_utSrc));
        _utSrc.data = payload;
        _utSrc.len = sizeof(payload);
        _utSrc.stalls = 0xFFFFFFFFu;
        _utTotal = (i == 1u) ? 30u : 0u;
        _utIdle = (i == 0u) ? 30u : 0u;
        conn = _SSFHTTPCUTUpload(&rec, sizeof(payload));
        _utTotal = 0;
        _utIdle = 0;
        _SSFHTTPCUTPumpUntil(&rec, 'D');
        SSF_ASSERT((strcmp(rec.log, "CXD") == 0) &&
                   (rec.result == ((i == 0u) ? SSF_HTTPC_RESULT_IDLE_TIMEOUT :
                                               SSF_HTTPC_RESULT_TOTAL_TIMEOUT)));
        _SSFHTTPCUTEnd(conn);
    }

    /* T7 Close() from inside bodyOutFn: cancelled, its piece not sent, no more calls */
    memset(&_utSrc, 0, sizeof(_utSrc));
    _utSrc.data = payload;
    _utSrc.len = 15u;
    _utSrc.isClose = true;
    conn = _SSFHTTPCUTUpload(&rec, 10u);
    h0 = conn->txHeadLen;
    for (i = 0; i < 4u; i++) _SSFHTTPCUTPump();
    /* (the piece, past the declared length, is not judged either: only APP_CLOSE) */
    SSF_ASSERT((strcmp(rec.log, "CDX") == 0) && (rec.result == SSF_HTTPC_RESULT_CANCELLED));
    SSF_ASSERT(rec.reason == SSF_HTTPC_REASON_APP_CLOSE);
    SSF_ASSERT((_utSrc.calls == 1u) && (_utMock[0].outLen == h0));

    /* T7 Close() from bodyOutFn's caller side: no more calls after it */
    memset(&_utSrc, 0, sizeof(_utSrc));
    _utSrc.data = payload;
    _utSrc.len = sizeof(payload);
    _utSrc.cap = 1u;
    conn = _SSFHTTPCUTUpload(&rec, sizeof(payload));
    for (i = 0; i < 6u; i++) _SSFHTTPCUTPump();
#if SSF_CONFIG_ENABLE_THREAD_SUPPORT == 1
    (void)SSFHTTPCTask(NULL);
#endif
    i = _utSrc.calls;
    SSFHTTPCClose(conn);
    _SSFHTTPCUTDrain();
    _SSFHTTPCUTPump();
    SSF_ASSERT((strcmp(rec.log, "CDX") == 0) && (_utSrc.calls == i));
    SSFHTTPCDeInit();
    SSF_ASSERT(_ssfhttpcAllocCountForTest == _ssfhttpcFreeCountForTest);
}

/* --------------------------------------------------------------------------------------------- */
/* Pumps until conn's slot is free again, for at most 5 s of the active clock.                   */
/* --------------------------------------------------------------------------------------------- */
static void _SSFHTTPCUTUntilFree(const SSFHTTPCConn_t *conn)
{
    SSFPortTick_t end = _SSFHTTPCUTNow() + (5u * SSF_TICKS_PER_SEC);

    SSF_REQUIRE(conn != NULL);

    while ((conn->magic != 0u) && (_SSFHTTPCUTNow() < end)) _SSFHTTPCUTPump();
    SSF_HTTPC_UT_CHECK(conn->magic == 0u);
}

/* What _SSFHTTPCUTReopenDone() opens and where its request logs */
static SSFHTTPCConnOpts_t _utReopenOpts;
static SSFHTTPCUTRec_t _utReopenRec;
static SSFHTTPCConn_t *_utReopenConn;

/* --------------------------------------------------------------------------------------------- */
/* doneFn: closes the connection, then opens another and requests on it.                         */
/* --------------------------------------------------------------------------------------------- */
static void _SSFHTTPCUTReopenDone(void *ctx, SSFHTTPCConn_t *conn, SSFHTTPCResult_t result,
                                  uint16_t status)
{
    SSF_REQUIRE(ctx != NULL);
    SSF_REQUIRE(conn != NULL);

    (void)status;
    *(SSFHTTPCResult_t *)ctx = result;
    SSFHTTPCClose(conn);
    _utReopenConn = _SSFHTTPCUTOpenRec(&_utReopenOpts, &_utReopenRec);
    _SSFHTTPCUTGet(_utReopenConn, &_utReopenRec);
}

/* --------------------------------------------------------------------------------------------- */
/* Checks SSFHTTPCCancel() and graceful closing (Close(), keepAliveIdle, DeInit).               */
/* --------------------------------------------------------------------------------------------- */
static void _SSFHTTPCUTCancel(void)
{
    static const SSFHTTPCUTSendStep_t blocked[] = { { SSF_NET_IO_WANT_WRITE, 0 } };
    static const SSFNetIOResult_t connectOk[] = { SSF_NET_IO_SUCCESS };
    static const SSFNetIOResult_t shutSlow[] =
    {
        SSF_NET_IO_WANT_WRITE, SSF_NET_IO_WANT_READ, SSF_NET_IO_WANT_WRITE, SSF_NET_IO_SUCCESS
    };
    static const SSFNetIOResult_t shutNever[] = { SSF_NET_IO_WANT_WRITE };
    static const SSFNetIOResult_t shutFail[] = { SSF_NET_IO_ERROR };
    static const char cl5[] = "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\n";
    static const char kept[] = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";
    static uint8_t payload[100];
    SSFHTTPCConnOpts_t opts;
    SSFHTTPCUTRec_t rec;
    SSFHTTPCConn_t *conn;
    SSFPortTick_t start;
    SSFPortTick_t to;
    uint32_t i;
    uint32_t k;

    SSFHTTPCInit();

    /* T1 Cancel before the request's event is handled, or while connecting */
    _SSFHTTPCUTOpts(&opts, SSF_HTTPC_UT_HOSTNAME, 0);
    conn = _SSFHTTPCUTOpenRec(&opts, &rec);
    _SSFHTTPCUTGet(conn, &rec);
    SSF_ASSERT(SSFHTTPCCancel(conn) && (SSFHTTPCIsBusy(conn) == false));
    SSF_ASSERT((rec.log[0] == 'D') && (rec.result == SSF_HTTPC_RESULT_CANCELLED));
    _SSFHTTPCUTDrain();
#if SSF_CONFIG_ENABLE_THREAD_SUPPORT == 1
    SSF_ASSERT((strcmp(rec.log, "D") == 0) && (_utMock[0].openCount == 0u));
#else
    SSF_ASSERT((strcmp(rec.log, "DX") == 0) && (rec.reason == SSF_HTTPC_REASON_CANCELLED));
#endif
    SSF_ASSERT((conn->state == SSF_HTTPC_STATE_IDLE) && (conn->magic != 0u));
    _SSFHTTPCUTEnd(conn);

    /* T1 Close from the doneFn Cancel() runs: freed once (HTTPC-1) */
    for (i = 0; i < 3u; i++)
    {
        /* Cancelled while awaiting the response? */
        if (i == 2u)
        {
            /* Yes */
            conn = _SSFHTTPCUTAwait(&rec);
        }
        else
        {
            /* No, before the request's event is handled, or while connecting */
            _SSFHTTPCUTOpts(&opts, SSF_HTTPC_UT_HOSTNAME, 0);
            conn = _SSFHTTPCUTOpenRec(&opts, &rec);
            _SSFHTTPCUTGet(conn, &rec);
            if (i == 1u)
            {
                _SSFHTTPCUTDrain();
                SSF_ASSERT(conn->state == SSF_HTTPC_STATE_CONNECTING);
            }
        }
        rec.isCloseInDone = true;
        SSF_ASSERT(SSFHTTPCCancel(conn));
        _SSFHTTPCUTUntilFree(conn);
        for (k = 0; k < 3u; k++) _SSFHTTPCUTPump();
        SSF_ASSERT(rec.result == SSF_HTTPC_RESULT_CANCELLED);
        SSF_ASSERT(strchr(rec.log, 'D') == strrchr(rec.log, 'D'));
        SSF_ASSERT((strchr(rec.log, 'X') == NULL) || (rec.reason == SSF_HTTPC_REASON_APP_CLOSE));
        SSF_ASSERT(_utMock[0].closeCount == _utMock[0].openCount);
        SSF_ASSERT(_ssfhttpcAllocCountForTest == _ssfhttpcFreeCountForTest);
    }

    /* T1 That doneFn also opens another connection: its request is not cancelled (HTTPC-1) */
    if (SSF_HTTPC_CONFIG_MAX_CONNS > 1u)
    {
        SSFHTTPCResult_t result = SSF_HTTPC_RESULT_MAX;

        _SSFHTTPCUTOpts(&_utReopenOpts, SSF_HTTPC_UT_HOSTNAME, 1u);
        _SSFHTTPCUTOpts(&opts, SSF_HTTPC_UT_HOSTNAME, 0);
        conn = _SSFHTTPCUTOpenRec(&opts, &rec);
        _SSFHTTPCUTGet(conn, &rec);
        _SSFHTTPCUTDrain();
        conn->req.doneFn = _SSFHTTPCUTReopenDone;
        conn->req.ctxOpt = &result;
        SSF_ASSERT(SSFHTTPCCancel(conn));
        for (k = 0; k < 3u; k++) _SSFHTTPCUTDrain();
        SSF_ASSERT(result == SSF_HTTPC_RESULT_CANCELLED);
        SSF_ASSERT((_utMock[0].openCount == 1u) && (_utMock[0].closeCount == 1u));
        SSF_ASSERT((_utReopenConn->state == SSF_HTTPC_STATE_CONNECTING) &&
                   SSFHTTPCIsBusy(_utReopenConn));
        SSF_ASSERT((_utReopenRec.log[0] == '\0') && (_utMock[1].openCount == 1u));
        SSF_ASSERT(_utMock[1].closeCount == 0u);
        _SSFHTTPCUTEnd(_utReopenConn);
        SSF_ASSERT(_ssfhttpcAllocCountForTest == _ssfhttpcFreeCountForTest);
    }

    /* T1 Cancel in each phase: CANCELLED with the status so far, then CLOSED (CANCELLED) */
    for (i = 0; i < 5u; i++)
    {
        _utMock[0].pollSeqOpt = NULL;
        /* Cancel while connecting? */
        if (i == 0u)
        {
            /* Yes */
            _SSFHTTPCUTOpts(&opts, SSF_HTTPC_UT_HOSTNAME, 0);
            conn = _SSFHTTPCUTOpenRec(&opts, &rec);
            _SSFHTTPCUTGet(conn, &rec);
            _SSFHTTPCUTDrain();
        }
        /* No, while sending from memory? */
        else if (i == 1u)
        {
            /* Yes */
            _SSFHTTPCUTOpts(&opts, SSF_HTTPC_UT_HOSTNAME, 0);
            conn = _SSFHTTPCUTOpenRec(&opts, &rec);
            _utMock[0].pollSeqOpt = connectOk;
            _utMock[0].pollSeqLen = 1u;
            _utMock[0].sendSeqOpt = blocked;
            _utMock[0].sendSeqLen = 1u;
            _SSFHTTPCUTGet(conn, &rec);
            _SSFHTTPCUTDrain();
            _SSFHTTPCUTPump();
            _SSFHTTPCUTPump();
        }
        /* No, while sending a streamed body? */
        else if (i == 2u)
        {
            /* Yes */
            memset(&_utSrc, 0, sizeof(_utSrc));
            _utSrc.data = payload;
            _utSrc.len = sizeof(payload);
            _utSrc.stalls = 0xFFFFFFFFu;
            conn = _SSFHTTPCUTUpload(&rec, sizeof(payload));
            _SSFHTTPCUTPump();
        }
        else
        {
            /* No */
            conn = _SSFHTTPCUTAwait(&rec);
            /* Receiving the body with bytes held? */
            if (i == 4u)
            {
                /* Yes */
                rec.holds = 0xFFFFFFFFu;
                _SSFHTTPCUTFeed(cl5, 1u);
                _SSFHTTPCUTFeed("hello", 2u);
            }
        }
        SSF_ASSERT(conn->state == ((i == 0u) ? SSF_HTTPC_STATE_CONNECTING :
                                   ((i < 3u) ? SSF_HTTPC_STATE_SENDING :
                                    ((i == 3u) ? SSF_HTTPC_STATE_RECV_HEAD :
                                                 SSF_HTTPC_STATE_RECV_BODY))));
        SSF_ASSERT(SSFHTTPCCancel(conn));
        SSF_ASSERT((rec.result == SSF_HTTPC_RESULT_CANCELLED) &&
                   (rec.status == ((i == 4u) ? 200u : 0u)));
        k = _utMock[0].sendCount + _utMock[0].recvCount + _utMock[0].pollCount;
        _SSFHTTPCUTPump();
        SSF_ASSERT((rec.log[rec.len - 2u] == 'D') && (rec.log[rec.len - 1u] == 'X'));
        SSF_ASSERT((rec.reason == SSF_HTTPC_REASON_CANCELLED) && (_utMock[0].closeCount == 1u));
        SSF_ASSERT((conn->state == SSF_HTTPC_STATE_IDLE) && (conn->magic != 0u));
        SSF_ASSERT((_utMock[0].sendCount + _utMock[0].recvCount + _utMock[0].pollCount) == k);
        SSF_ASSERT(SSFHTTPCCancel(conn) == false);

        /* The slot stays open: a new request connects again */
        _utMock[0].pollSeqOpt = connectOk;
        _utMock[0].pollSeqLen = 1u;
        _utMock[0].sendSeqOpt = NULL;
        _SSFHTTPCUTRecReset(&rec);
        _SSFHTTPCUTGet(conn, &rec);
        _SSFHTTPCUTDrain();
        _SSFHTTPCUTPump();
        SSF_ASSERT(strcmp(rec.log, "C") == 0);
        _SSFHTTPCUTEnd(conn);
    }

    /* T1 Nothing to cancel on a READY or IDLE connection (U63) */
    conn = _SSFHTTPCUTKept(0, &rec, SSF_HTTPC_UT_LONG);
    _SSFHTTPCUTFeed(kept, 2u);
    SSF_ASSERT((conn->state == SSF_HTTPC_STATE_READY) && (SSFHTTPCCancel(conn) == false));
    _SSFHTTPCUTDrain();
    SSF_ASSERT((strcmp(rec.log, "CHD") == 0) && (conn->state == SSF_HTTPC_STATE_READY));
    _SSFHTTPCUTEnd(conn);
    _SSFHTTPCUTOpts(&opts, SSF_HTTPC_UT_HOSTNAME, 0);
    conn = _SSFHTTPCUTOpenRec(&opts, &rec);
    SSF_ASSERT(SSFHTTPCCancel(conn) == false);
    SSF_ASSERT_TEST((void)SSFHTTPCCancel(NULL));
    _SSFHTTPCUTEnd(conn);
    SSF_ASSERT_TEST((void)SSFHTTPCCancel(conn));

    /* T2 Cancel from inside headFn (status kept), bodyInFn, eventFn on CONNECTED */
    for (i = 0; i < 3u; i++)
    {
        if (i < 2u) conn = _SSFHTTPCUTAwait(&rec);
        else
        {
            /* No */
            _SSFHTTPCUTOpts(&opts, SSF_HTTPC_UT_HOSTNAME, 0);
            conn = _SSFHTTPCUTOpenRec(&opts, &rec);
            _utMock[0].pollSeqOpt = connectOk;
            _utMock[0].pollSeqLen = 1u;
        }
        rec.isCancelInHead = (i == 0u);
        rec.isCancelInBody = (i == 1u);
        rec.isCancelInEvent = (i == 2u);
        if (i < 2u) _SSFHTTPCUTFeed("HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello", 1u);
        else
        {
            /* No */
            _SSFHTTPCUTGet(conn, &rec);
            _SSFHTTPCUTDrain();
        }
        for (k = 0; k < 4u; k++) _SSFHTTPCUTPump();
        SSF_ASSERT(rec.cancelResult && (rec.result == SSF_HTTPC_RESULT_CANCELLED));
        SSF_ASSERT(strcmp(rec.log, (i < 2u) ? "CHDX" : "CDX") == 0);
        SSF_ASSERT((rec.status == ((i < 2u) ? 200u : 0u)) &&
                   (rec.bodyLen == ((i == 1u) ? 5u : 0u)));
        SSF_ASSERT((rec.reason == SSF_HTTPC_REASON_CANCELLED) && (_utMock[0].closeCount == 1u));
        SSF_ASSERT((conn->state == SSF_HTTPC_STATE_IDLE) && (_utMock[0].sendCount <= 1u));
        _SSFHTTPCUTEnd(conn);
    }

    /* T2 Cancel or Close from headFn of a bodiless response: the request is not completed */
    for (i = 0; i < 2u; i++)
    {
        conn = _SSFHTTPCUTAwait(&rec);
        rec.isCancelInHead = (i == 0u);
        rec.isCloseInHead = (i == 1u);
        _SSFHTTPCUTFeed("HTTP/1.1 204 No Content\r\n\r\n", 1u);
        for (k = 0; k < 3u; k++) _SSFHTTPCUTPump();
        SSF_ASSERT((strcmp(rec.log, "CHDX") == 0) && (rec.result == SSF_HTTPC_RESULT_CANCELLED));
        SSF_ASSERT(rec.reason == ((i == 0u) ? SSF_HTTPC_REASON_CANCELLED :
                                             SSF_HTTPC_REASON_APP_CLOSE));
        if (i == 0u) _SSFHTTPCUTEnd(conn);
    }

    /* T2 Cancel from bodyOutFn: the piece is not sent; Close from headFn: nothing more */
    memset(&_utSrc, 0, sizeof(_utSrc));
    _utSrc.data = payload;
    _utSrc.len = sizeof(payload);
    _utSrc.isCancel = true;
    conn = _SSFHTTPCUTUpload(&rec, sizeof(payload));
    k = (uint32_t)conn->txHeadLen;
    for (i = 0; i < 4u; i++) _SSFHTTPCUTPump();
    SSF_ASSERT((strcmp(rec.log, "CDX") == 0) && (rec.reason == SSF_HTTPC_REASON_CANCELLED));
    SSF_ASSERT((_utSrc.calls == 1u) && (_utMock[0].outLen == k));
    _SSFHTTPCUTEnd(conn);
    conn = _SSFHTTPCUTAwait(&rec);
    rec.isCloseInHead = true;
    _SSFHTTPCUTFeed(kept, 1u);
    _SSFHTTPCUTDrain();
    SSF_ASSERT((strcmp(rec.log, "CHDX") == 0) && (rec.reason == SSF_HTTPC_REASON_APP_CLOSE));
    SSF_ASSERT((rec.result == SSF_HTTPC_RESULT_CANCELLED) && (rec.bodyLen == 0u));

    /* T2 Cancel from eventFn on a stale kept connection's CLOSED: no retry */
    conn = _SSFHTTPCUTKept(0, &rec, SSF_HTTPC_UT_LONG);
    _SSFHTTPCUTFeed(kept, 2u);
    _utRetry = true;
    _SSFHTTPCUTAgain(conn, &rec, "GET");
    _utRetry = false;
    rec.isCancelInClosed = true;
    _utMock[0].isInClosed = true;
    _SSFHTTPCUTPump();
    _SSFHTTPCUTDrain();
    SSF_ASSERT((strcmp(rec.log, "XD") == 0) && (rec.result == SSF_HTTPC_RESULT_CANCELLED));
    SSF_ASSERT((_utMock[0].openCount == 1u) && (conn->state == SSF_HTTPC_STATE_IDLE));
    _SSFHTTPCUTEnd(conn);

    /* T2 Cancel from eventFn as a request ends, then a Request from doneFn runs alone (A02) */
    for (i = 0; i < 4u; i++)
    {
        static const char closing[] =
            "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 0\r\n\r\n";
        static const char cutShort[] = "HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nabc";
        size_t outAtCancel;
        uint32_t dones = 0;

        _utTotal = (i == 3u) ? 30u : 0u;
        _SSFHTTPCUTOpts(&opts, SSF_HTTPC_UT_HOSTNAME, 0);
        opts.keepAliveIdle = 0;
        conn = _SSFHTTPCUTOpenRec(&opts, &rec);
        _utMock[0].isOpenRefusedOnce = (i == 1u);
        /* A connection that opens? */
        if ((i == 0u) || (i == 2u))
        {
            /* Yes */
            _utMock[0].pollSeqOpt = connectOk;
            _utMock[0].pollSeqLen = 1u;
        }
        rec.isCancelInEnd = true;
        rec.isReRequest = true;
        _SSFHTTPCUTGet(conn, &rec);
        _SSFHTTPCUTDrain();
        /* A connection that opens? */
        if ((i == 0u) || (i == 2u))
        {
            /* Yes, the new request is sent */
            for (start = _SSFHTTPCUTNow(); conn->state != SSF_HTTPC_STATE_RECV_HEAD; )
            {
                _SSFHTTPCUTPump();
                SSF_ASSERT((_SSFHTTPCUTNow() - start) < 1000u);
            }
            _SSFHTTPCUTMockIn(0, (i == 0u) ? closing : cutShort,
                              strlen((i == 0u) ? closing : cutShort));
            _utMock[0].isInClosed = (i == 2u);
        }
        _SSFHTTPCUTPumpUntil(&rec, 'D');
        SSF_ASSERT((rec.result == SSF_HTTPC_RESULT_CANCELLED) && rec.cancelResult);
        SSF_ASSERT(SSFHTTPCIsBusy(conn));

        /* The new request's connection opens and the server answers it */
        outAtCancel = _utMock[0].outLen;
        _utMock[0].isInClosed = false;
        _utMock[0].pollSeqOpt = connectOk;
        _utMock[0].pollSeqLen = 1u;
        _utTotal = 0;
        for (start = _SSFHTTPCUTNow(); conn->state != SSF_HTTPC_STATE_RECV_HEAD; )
        {
            _SSFHTTPCUTPump();
            SSF_ASSERT((_SSFHTTPCUTNow() - start) < 1000u);
        }
        SSF_ASSERT((_utMock[0].openCount == 2u) && (_utMock[0].outLen > outAtCancel));
        _SSFHTTPCUTFeed(kept, 2u);
        _SSFHTTPCUTPumpUntil(&rec, 'D');
        SSF_ASSERT((rec.result == SSF_HTTPC_RESULT_OK) && (rec.status == 200u));
        for (k = 0; k < rec.len; k++) { if (rec.log[k] == 'D') dones++; }
        SSF_ASSERT(dones == 2u);
        _SSFHTTPCUTEnd(conn);
        _SSFHTTPCUTUntilFree(conn);
    }
    _utTotal = 0;

    /* T2 Cancel from doneFn has nothing to cancel; a Request after a Cancel runs after it */
    conn = _SSFHTTPCUTAwait(&rec);
    rec.isCancelInDone = true;
    rec.cancelResult = true;
    _SSFHTTPCUTFeed(kept, 2u);
    SSF_ASSERT((rec.result == SSF_HTTPC_RESULT_OK) && (rec.cancelResult == false));
    _SSFHTTPCUTEnd(conn);
    conn = _SSFHTTPCUTAwait(&rec);
    rec.isReRequest = true;
    SSF_ASSERT(SSFHTTPCCancel(conn));
    _SSFHTTPCUTDrain();
    _SSFHTTPCUTPump();
    SSF_ASSERT((strcmp(rec.log, "CDXC") == 0) && SSFHTTPCIsBusy(conn));
    SSF_ASSERT(_utMock[0].openCount == 2u);
    _SSFHTTPCUTEnd(conn);

    /* T2 Many Request() + Cancel() before ssfsm runs: one CANCEL queued, the last runs (A05) */
    conn = _SSFHTTPCUTAwait(&rec);
    for (k = 0; k < 40u; k++)
    {
        _SSFHTTPCUTRecReset(&rec);
        SSF_ASSERT(SSFHTTPCCancel(conn));
        SSF_ASSERT((rec.result == SSF_HTTPC_RESULT_CANCELLED) && (SSFHTTPCIsBusy(conn) == false));
        _SSFHTTPCUTGet(conn, &rec);
        SSF_ASSERT(conn->pending <= 2u);
    }
    _SSFHTTPCUTRecReset(&rec);
    /* Until the last request is sent: RECV_HEAD is still the first one's while CANCEL is queued */
    for (start = _SSFHTTPCUTNow();
         (conn->pending > 0u) || (conn->state != SSF_HTTPC_STATE_RECV_HEAD); )
    {
        _SSFHTTPCUTPump();
        SSF_ASSERT((_SSFHTTPCUTNow() - start) < 1000u);
    }
    _SSFHTTPCUTFeed(kept, 2u);
    _SSFHTTPCUTPumpUntil(&rec, 'D');
    SSF_ASSERT((rec.result == SSF_HTTPC_RESULT_OK) && (rec.status == 200u));
    _SSFHTTPCUTDrain();
    SSF_ASSERT(conn->pending == 0u);
    _SSFHTTPCUTEnd(conn);
    _SSFHTTPCUTUntilFree(conn);
#if SSF_CONFIG_ENABLE_THREAD_SUPPORT == 1
    /* T2 A HEAD queued for the cancelled request, then a new Request: the HEAD is ignored */
    conn = _SSFHTTPCUTAwait(&rec);
    _SSFHTTPCUTMockIn(0, kept, sizeof(kept) - 1u);
    (void)SSFHTTPCTask(NULL);
    SSF_ASSERT(SSFHTTPCCancel(conn));
    _SSFHTTPCUTGet(conn, &rec);
    _SSFHTTPCUTDrain();
    SSF_ASSERT((strcmp(rec.log, "CDX") == 0) && (rec.headCount == 0u) && SSFHTTPCIsBusy(conn));
    _SSFHTTPCUTPump();
    SSF_ASSERT((strcmp(rec.log, "CDXC") == 0) && (_utMock[0].openCount == 2u));
    _SSFHTTPCUTEnd(conn);
    /* T2 A REQUEST queued, Cancel(), another Request: one connect, for the second */
    _SSFHTTPCUTOpts(&opts, SSF_HTTPC_UT_HOSTNAME, 0);
    conn = _SSFHTTPCUTOpenRec(&opts, &rec);
    _utMock[0].pollSeqOpt = connectOk;
    _utMock[0].pollSeqLen = 1u;
    _SSFHTTPCUTGet(conn, &rec);
    SSF_ASSERT(SSFHTTPCCancel(conn));
    _SSFHTTPCUTGet(conn, &rec);
    _SSFHTTPCUTDrain();
    _SSFHTTPCUTPump();
    SSF_ASSERT((strcmp(rec.log, "DC") == 0) && (_utMock[0].openCount == 1u));
    _SSFHTTPCUTEnd(conn);

    /* T2 READY: server bytes, a Request, then Cancel(): ignored; the connection stays READY */
    conn = _SSFHTTPCUTKept(0, &rec, SSF_HTTPC_UT_LONG);
    _SSFHTTPCUTFeed(kept, 2u);
    _SSFHTTPCUTMockIn(0, "x", 1u);
    (void)SSFHTTPCTask(NULL);
    _SSFHTTPCUTGet(conn, &rec);
    SSF_ASSERT(SSFHTTPCCancel(conn));
    _SSFHTTPCUTDrain();
    SSF_ASSERT((strcmp(rec.log, "CHDD") == 0) && (conn->state == SSF_HTTPC_STATE_READY));
    _SSFHTTPCUTEnd(conn);

    /* T5 DeInit with a Cancel not yet handled: waits (every posted event handled first) */
    conn = _SSFHTTPCUTAwait(&rec);
    SSF_ASSERT(SSFHTTPCCancel(conn));
    SSF_ASSERT_TEST(SSFHTTPCDeInit());
    _SSFHTTPCUTDrain();
    _SSFHTTPCUTEnd(conn);
#endif

    /* T3 Graceful Close: shutdown() until done, then close(), CLOSED (APP_CLOSE), slot held */
    _utIsDrainHeld = true;
    conn = _SSFHTTPCUTKept(0, &rec, SSF_HTTPC_UT_LONG);
    _SSFHTTPCUTFeed(kept, 2u);
    _utMock[0].shutSeqOpt = shutSlow;
    _utMock[0].shutSeqLen = sizeof(shutSlow) / sizeof(shutSlow[0]);
    SSFHTTPCClose(conn);
    _SSFHTTPCUTDrain();
    for (i = 0; i < 3u; i++)
    {
        SSF_ASSERT((conn->state == SSF_HTTPC_STATE_CLOSING) && (conn->magic != 0u));
        to = SSF_MAX_NEXT_TIMEOUT;
        (void)SSFHTTPCTask(&to);
        SSF_ASSERT(to == (SSFPortTick_t)SSF_HTTPC_CONFIG_OPEN_POLL_TICKS);
        _SSFHTTPCUTDrain();
        SSF_ASSERT((_utMock[0].closeCount == 0u) && (strcmp(rec.log, "CHD") == 0));
    }
    _SSFHTTPCUTPump();
    SSF_ASSERT((strcmp(rec.log, "CHDX") == 0) && (rec.reason == SSF_HTTPC_REASON_APP_CLOSE));
    SSF_ASSERT((_utMock[0].shutCount == 4u) && (_utMock[0].closeCount == 1u));
    SSF_ASSERT(conn->magic == 0u);

    /* T3 Close() mid-request: cancelled at once, then the graceful close */
    conn = _SSFHTTPCUTAwait(&rec);
    SSFHTTPCClose(conn);
    SSF_ASSERT(strcmp(rec.log, "CD") == 0);
    _SSFHTTPCUTUntilFree(conn);
    SSF_ASSERT((strcmp(rec.log, "CDX") == 0) && (_utMock[0].shutCount == 1u));

    /* T3 A shutdown that never completes is cut off at SHUTDOWN_TICKS; one that fails ends */
    for (i = 0; i < 2u; i++)
    {
        conn = _SSFHTTPCUTKept(0, &rec, SSF_HTTPC_UT_LONG);
        _SSFHTTPCUTFeed(kept, 2u);
        _utMock[0].shutSeqOpt = (i == 0u) ? shutNever : shutFail;
        _utMock[0].shutSeqLen = 1u;
        start = SSFPortGetTick64();
        SSFHTTPCClose(conn);
        _SSFHTTPCUTUntilFree(conn);
        SSF_ASSERT((strcmp(rec.log, "CHDX") == 0) && (_utMock[0].closeCount == 1u));
        SSF_ASSERT((rec.eventTick - start) >= ((i == 0u) ? SSF_HTTPC_CONFIG_SHUTDOWN_TICKS : 0u));
        SSF_ASSERT((i == 0u) || (_utMock[0].shutCount == 1u));
    }

    /* T4 keepAliveIdle: a graceful close, CLOSED (KEEPALIVE_IDLE), the slot kept (IDLE) */
    conn = _SSFHTTPCUTKept(0, &rec, 20u);
    _SSFHTTPCUTFeed(kept, 2u);
    _utMock[0].shutSeqOpt = shutSlow;
    _utMock[0].shutSeqLen = sizeof(shutSlow) / sizeof(shutSlow[0]);
    _SSFHTTPCUTPumpUntil(&rec, 'X');
    SSF_ASSERT((rec.reason == SSF_HTTPC_REASON_KEEPALIVE_IDLE) && (_utMock[0].shutCount == 4u));
    SSF_ASSERT((conn->state == SSF_HTTPC_STATE_IDLE) && (conn->magic != 0u));
    _SSFHTTPCUTEnd(conn);

    /* T4 keepAliveIdle's CLOSED with Close() from eventFn: freed once, no second CLOSED (A01) */
    conn = _SSFHTTPCUTKept(0, &rec, 20u);
    _SSFHTTPCUTFeed(kept, 2u);
    rec.isCloseInEvent = true;
    _SSFHTTPCUTPumpUntil(&rec, 'X');
    SSF_ASSERT(rec.reason == SSF_HTTPC_REASON_KEEPALIVE_IDLE);
    _SSFHTTPCUTUntilFree(conn);
    _SSFHTTPCUTDrain();
    SSF_ASSERT((strcmp(rec.log, "CHDX") == 0) && (_utMock[0].closeCount == 1u));
    conn = _SSFHTTPCUTKept(0, &rec, SSF_HTTPC_UT_LONG);
    _SSFHTTPCUTFeed(kept, 2u);
    SSF_ASSERT(strcmp(rec.log, "CHD") == 0);
    _SSFHTTPCUTEnd(conn);
    _SSFHTTPCUTUntilFree(conn);

    /* T4 Close() once keepAliveIdle's shutdown is done but not yet handled: freed once (HTTPC-2) */
    conn = _SSFHTTPCUTKept(0, &rec, 20u);
    _SSFHTTPCUTFeed(kept, 2u);
    for (start = _SSFHTTPCUTNow(); conn->state != SSF_HTTPC_STATE_CLOSING; )
    {
        _SSFHTTPCUTPump();
        SSF_ASSERT((_SSFHTTPCUTNow() - start) < 1000u);
    }
    SSF_ASSERT(_utMock[0].shutCount == 0u);
    (void)SSFHTTPCTask(NULL);
    SSF_ASSERT((_utMock[0].shutCount == 1u) && (conn->magic != 0u));
#if SSF_CONFIG_ENABLE_THREAD_SUPPORT == 1
    /* SHUT_DONE waits for ssfsm; without thread support it was handled when posted */
    SSF_ASSERT((conn->state == SSF_HTTPC_STATE_CLOSING) && (conn->pending == 1u));
#endif
    SSFHTTPCClose(conn);
    _SSFHTTPCUTUntilFree(conn);
    for (k = 0; k < 3u; k++) _SSFHTTPCUTPump();
    SSF_ASSERT((strcmp(rec.log, "CHDX") == 0) && (_utMock[0].closeCount == 1u));
    SSF_ASSERT(_ssfhttpcAllocCountForTest == _ssfhttpcFreeCountForTest);

    /* T4 A Request while keepAliveIdle shuts down: closed at once, connecting again */
    conn = _SSFHTTPCUTKept(0, &rec, 20u);
    _SSFHTTPCUTFeed(kept, 2u);
    _utMock[0].shutSeqOpt = shutNever;
    _utMock[0].shutSeqLen = 1u;
    for (start = _SSFHTTPCUTNow(); conn->state != SSF_HTTPC_STATE_CLOSING; )
    {
        _SSFHTTPCUTPump();
        SSF_ASSERT((_SSFHTTPCUTNow() - start) < 1000u);
    }
    _SSFHTTPCUTRecReset(&rec);
    _SSFHTTPCUTGet(conn, &rec);
    _SSFHTTPCUTDrain();
    SSF_ASSERT((rec.log[0] == 'X') && (rec.reason != SSF_HTTPC_REASON_APP_CLOSE));
    _SSFHTTPCUTPump();
    SSF_ASSERT((strcmp(rec.log, "XC") == 0) && (_utMock[0].openCount == 2u));
    _SSFHTTPCUTEnd(conn);
    _SSFHTTPCUTUntilFree(conn);

    /* T4 Close() or Cancel() from that CLOSED's eventFn: no new transport, one CLOSED (A04) */
    for (i = 0; i < 2u; i++)
    {
        conn = _SSFHTTPCUTKept(0, &rec, 20u);
        _SSFHTTPCUTFeed(kept, 2u);
        _utMock[0].shutSeqOpt = shutNever;
        _utMock[0].shutSeqLen = 1u;
        for (start = _SSFHTTPCUTNow(); conn->state != SSF_HTTPC_STATE_CLOSING; )
        {
            _SSFHTTPCUTPump();
            SSF_ASSERT((_SSFHTTPCUTNow() - start) < 1000u);
        }
        _SSFHTTPCUTRecReset(&rec);
        rec.isCloseInEvent = (i == 0u);
        rec.isCancelInClosed = (i == 1u);
        _SSFHTTPCUTGet(conn, &rec);
        _SSFHTTPCUTDrain();
        for (k = 0; k < 4u; k++) _SSFHTTPCUTPump();
        SSF_ASSERT((strcmp(rec.log, "XD") == 0) && (rec.result == SSF_HTTPC_RESULT_CANCELLED));
        SSF_ASSERT((rec.reason != SSF_HTTPC_REASON_APP_CLOSE) && (_utMock[0].openCount == 1u));
        if (i == 0u) SSF_ASSERT(conn->magic == 0u);
        else
        {
            /* No */
            SSF_ASSERT((conn->state == SSF_HTTPC_STATE_IDLE) && (SSFHTTPCIsBusy(conn) == false));
            _SSFHTTPCUTEnd(conn);
            _SSFHTTPCUTUntilFree(conn);
            SSF_ASSERT(strcmp(rec.log, "XD") == 0);
        }
    }

    /* T4 While keepAliveIdle shuts down: a refused Request; a Request then Cancel() */
    for (i = 0; i < 3u; i++)
    {
        conn = _SSFHTTPCUTKept(0, &rec, 20u);
        _SSFHTTPCUTFeed(kept, 2u);
        _utMock[0].shutSeqOpt = shutNever;
        _utMock[0].shutSeqLen = 1u;
        for (start = _SSFHTTPCUTNow(); conn->state != SSF_HTTPC_STATE_CLOSING; )
        {
            _SSFHTTPCUTPump();
            SSF_ASSERT((_SSFHTTPCUTNow() - start) < 1000u);
        }
        _SSFHTTPCUTRecReset(&rec);
        _utMock[0].isOpenRefused = (i == 0u);
        _SSFHTTPCUTGet(conn, &rec);
        if (i > 0u) SSF_ASSERT(SSFHTTPCCancel(conn));
        if (i == 2u) _SSFHTTPCUTGet(conn, &rec);
        _SSFHTTPCUTDrain();
        /* A refused Request? */
        if (i == 0u)
        {
            /* Yes, CONNECT_FAILED */
            SSF_ASSERT((strcmp(rec.log, "XFD") == 0) &&
                       (rec.result == SSF_HTTPC_RESULT_CONNECT_FAILED));
        }
#if SSF_CONFIG_ENABLE_THREAD_SUPPORT == 1
        /* A Cancel() alone? */
        if (i == 1u)
        {
            /* Yes, the shutdown still running */
            SSF_ASSERT((strcmp(rec.log, "D") == 0) && (conn->state == SSF_HTTPC_STATE_CLOSING));
        }
        /* A Request then Cancel()? */
        if (i == 2u)
        {
            /* Yes */
            SSF_ASSERT((strcmp(rec.log, "DX") == 0) &&
                       (conn->state == SSF_HTTPC_STATE_CONNECTING));
        }
#endif
        _SSFHTTPCUTEnd(conn);
        _SSFHTTPCUTUntilFree(conn);
    }

    /* T4 Close() while keepAliveIdle shuts down: APP_CLOSE, the slot released when done */
    conn = _SSFHTTPCUTKept(0, &rec, 20u);
    _SSFHTTPCUTFeed(kept, 2u);
    _utMock[0].shutSeqOpt = shutNever;
    _utMock[0].shutSeqLen = 1u;
    for (start = _SSFHTTPCUTNow(); conn->state != SSF_HTTPC_STATE_CLOSING; )
    {
        _SSFHTTPCUTPump();
        SSF_ASSERT((_SSFHTTPCUTNow() - start) < 1000u);
    }
    SSFHTTPCClose(conn);
    _utMock[0].shutSeqOpt = NULL;
    _SSFHTTPCUTUntilFree(conn);
    SSF_ASSERT((strcmp(rec.log, "CHDX") == 0) && (rec.reason == SSF_HTTPC_REASON_APP_CLOSE));

    /* T5 DeInit while a connection shuts down: abandoned, closed at once (U64) */
    conn = _SSFHTTPCUTKept(0, &rec, SSF_HTTPC_UT_LONG);
    _SSFHTTPCUTFeed(kept, 2u);
    _utMock[0].shutSeqOpt = shutNever;
    _utMock[0].shutSeqLen = 1u;
    SSFHTTPCClose(conn);
    _SSFHTTPCUTDrain();
    _SSFHTTPCUTPump();
    SSF_ASSERT(conn->state == SSF_HTTPC_STATE_CLOSING);
    _utIsDrainHeld = false;
    SSFHTTPCDeInit();
    SSF_ASSERT((strcmp(rec.log, "CHDX") == 0) && (rec.reason == SSF_HTTPC_REASON_APP_CLOSE));
    SSF_ASSERT(_utMock[0].closeCount == 1u);
    SSF_ASSERT(_ssfhttpcAllocCountForTest == _ssfhttpcFreeCountForTest);
}

/* --------------------------------------------------------------------------------------------- */
/* Checks SSFHTTPCBasicAuth() (RFC 7617) and SSFHTTPCBodyToBuf().                               */
/* --------------------------------------------------------------------------------------------- */
static void _SSFHTTPCUTHelpers(void)
{
    static const struct
    {
        const char *user;
        const char *pass;
        const char *value;
    } auths[] =
    {
        /* RFC 7617 2 and 2.1 (UTF-8 "123\xC2\xA3") */
        { "Aladdin", "open sesame", "Basic QWxhZGRpbjpvcGVuIHNlc2FtZQ==" },
        { "test", "123\xC2\xA3", "Basic dGVzdDoxMjPCow==" },
        /* user:pass of 1, 2, 3, 4 bytes (padding 2, 1, 0, 2), an empty user or password */
        { "", "", "Basic Og==" },
        { "a", "", "Basic YTo=" },
        { "a", "b", "Basic YTpi" },
        { "", "bc", "Basic OmJj" },
        { "ab", "c", "Basic YWI6Yw==" },
        /* ':' is allowed in the password; other bytes pass through */
        { "u", "p:w", "Basic dTpwOnc=" },
        { "\xFF", "~", "Basic /zp+" },
    };
    static const char *const ctls[] = { "\x01", "\x1F", "\x7F", "\t" };
    static const SSFNetIOResult_t connectOk[] = { SSF_NET_IO_SUCCESS };
    static uint8_t space[16];
    SSFHTTPHdrField_t field;
    SSFHTTPCBodyBuf_t bb;
    SSFHTTPCUTRec_t rec;
    SSFHTTPCConn_t *conn;
    SSFHTTPCReq_t req;
    char out[64];
    char ctlStr[8];
    size_t taken;
    size_t need;
    SSFPortTick_t end;
    SSFHTTPCConnOpts_t opts0;
    uint32_t i;

    /* T1 Vectors */
    for (i = 0; i < (sizeof(auths) / sizeof(auths[0])); i++)
    {
        memset(out, 'z', sizeof(out));
        SSF_ASSERT(SSFHTTPCBasicAuth(auths[i].user, auths[i].pass, out, sizeof(out)));
        SSF_ASSERT(strcmp(out, auths[i].value) == 0);

        /* Exactly enough room, and one byte short (left an empty string) */
        need = strlen(auths[i].value) + 1u;
        SSF_ASSERT(SSFHTTPCBasicAuth(auths[i].user, auths[i].pass, out, need));
        SSF_ASSERT(strcmp(out, auths[i].value) == 0);
        SSF_ASSERT(SSFHTTPCBasicAuth(auths[i].user, auths[i].pass, out, need - 1u) == false);
        SSF_ASSERT(out[0] == '\0');
    }
    SSF_ASSERT(SSFHTTPCBasicAuth("a", "b", out, 0) == false);

    /* T2 Refused: ':' in the user-id, a control character in either (RFC 7617 2, U66) */
    SSF_ASSERT(SSFHTTPCBasicAuth("a:b", "c", out, sizeof(out)) == false);
    SSF_ASSERT(out[0] == '\0');
    for (i = 0; i < (sizeof(ctls) / sizeof(ctls[0])); i++)
    {
        snprintf(ctlStr, sizeof(ctlStr), "x%sy", ctls[i]);
        SSF_ASSERT(SSFHTTPCBasicAuth(ctlStr, "p", out, sizeof(out)) == false);
        SSF_ASSERT(SSFHTTPCBasicAuth("u", ctlStr, out, sizeof(out)) == false);
    }
    SSF_ASSERT_TEST((void)SSFHTTPCBasicAuth(NULL, "p", out, sizeof(out)));
    SSF_ASSERT_TEST((void)SSFHTTPCBasicAuth("u", NULL, out, sizeof(out)));
    SSF_ASSERT_TEST((void)SSFHTTPCBasicAuth("u", "p", NULL, sizeof(out)));

    /* T3 BodyToBuf directly: spans appended; exact fit; one byte over keeps what fits */
    memset(&bb, 0, sizeof(bb));
    bb.buf = space;
    bb.bufSize = sizeof(space);
    conn = _SSFHTTPCSlotForTest(0);
    SSF_ASSERT(SSFHTTPCBodyToBuf(&bb, conn, (const uint8_t *)"hello ", 6u, &taken));
    SSF_ASSERT((taken == 6u) && (bb.len == 6u));
    SSF_ASSERT(SSFHTTPCBodyToBuf(&bb, conn, (const uint8_t *)"0123456789", 10u, &taken));
    SSF_ASSERT((taken == 10u) && (bb.len == 16u) && (bb.isOverflow == false));
    SSF_ASSERT(memcmp(space, "hello 0123456789", 16u) == 0);
    bb.len = 14u;
    SSF_ASSERT(SSFHTTPCBodyToBuf(&bb, conn, (const uint8_t *)"abc", 3u, &taken) == false);
    SSF_ASSERT((taken == 2u) && (bb.len == 16u) && bb.isOverflow);
    SSF_ASSERT(memcmp(&space[14], "ab", 2u) == 0);
    bb.isOverflow = false;
    SSF_ASSERT(SSFHTTPCBodyToBuf(&bb, conn, (const uint8_t *)"c", 1u, &taken) == false);
    /* Already full */
    SSF_ASSERT((taken == 0u) && (bb.len == 16u) && bb.isOverflow);
    SSF_ASSERT_TEST((void)SSFHTTPCBodyToBuf(NULL, conn, space, 1u, &taken));
    bb.len = bb.bufSize + 1u;
    SSF_ASSERT_TEST((void)SSFHTTPCBodyToBuf(&bb, conn, space, 1u, &taken));
    bb.len = 0;
    bb.buf = NULL;
    SSF_ASSERT_TEST((void)SSFHTTPCBodyToBuf(&bb, conn, space, 1u, &taken));

    /* T3 Authorization on the wire, a chunked body collected, overflow, maxBodyLen at the head */
    SSFHTTPCInit();
    for (i = 0; i < 3u; i++)
    {
        static const char *const resp[3] =
        {
            ("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"
            "4\r\n{\"a\"\r\n5\r\n:true\r\n1\r\n}\r\n0\r\n\r\n"),
            "HTTP/1.1 200 OK\r\nContent-Length: 20\r\n\r\n01234567890123456789",
            "HTTP/1.1 200 OK\r\nContent-Length: 20\r\n\r\n01234567890123456789",
        };
        SSFHTTPCConnOpts_t opts;

        memset(&bb, 0, sizeof(bb));
        bb.buf = space;
        bb.bufSize = sizeof(space);
        memset(space, 0, sizeof(space));
        SSF_ASSERT(SSFHTTPCBasicAuth("Aladdin", "open sesame", out, sizeof(out)));
        field.name = "Authorization";
        field.value = out;
        _SSFHTTPCUTOpts(&opts, SSF_HTTPC_UT_HOSTNAME, 0);
        conn = _SSFHTTPCUTOpenRec(&opts, &rec);
        _utMock[0].pollSeqOpt = connectOk;
        _utMock[0].pollSeqLen = 1u;
        _SSFHTTPCUTReq(&req, "GET", "/api");
        req.fieldsOpt = &field;
        req.fieldCount = 1u;
        req.bodyInFnOpt = SSFHTTPCBodyToBuf;
        req.ctxOpt = &bb;
        req.maxBodyLen = (i == 2u) ? sizeof(space) : 0u;
        req.doneFn = _SSFHTTPCUTDone;
        _utDoneCount = 0;
        SSF_ASSERT(SSFHTTPCRequest(conn, &req));
        for (end = _SSFHTTPCUTNow() + SSF_TICKS_PER_SEC;
             (conn->state != SSF_HTTPC_STATE_RECV_HEAD) && (_SSFHTTPCUTNow() < end); )
        {
            _SSFHTTPCUTPump();
        }
        _SSFHTTPCUTMockIn(0, resp[i], strlen(resp[i]));
        for (end = _SSFHTTPCUTNow() + SSF_TICKS_PER_SEC;
             (_utDoneCount == 0u) && (_SSFHTTPCUTNow() < end); )
        {
            _SSFHTTPCUTPump();
        }
        SSF_ASSERT(strstr((const char *)_utMock[0].out,
                          "\r\nAuthorization: Basic QWxhZGRpbjpvcGVuIHNlc2FtZQ==\r\n") != NULL);
        SSF_ASSERT((_utDoneCount == 1u) && (_utDoneStatus == 200u));
        /* The body fits? */
        if (i == 0u)
        {
            /* Yes, collected */
            SSF_ASSERT((_utDoneResult == SSF_HTTPC_RESULT_OK) && (bb.len == 10u));
            SSF_ASSERT((memcmp(space, "{\"a\":true}", 10u) == 0) && (bb.isOverflow == false));
        }
        /* No, the body overflows? */
        else if (i == 1u)
        {
            /* Yes, ABORTED */
            SSF_ASSERT((_utDoneResult == SSF_HTTPC_RESULT_ABORTED) && bb.isOverflow);
            SSF_ASSERT((bb.len == sizeof(space)) && (memcmp(space, "0123456789012345", 16u) == 0));
        }
        else
        {
            /* No */
            SSF_ASSERT((_utDoneResult == SSF_HTTPC_RESULT_BODY_TOO_LARGE) && (bb.len == 0u));
        }
        _SSFHTTPCUTEnd(conn);
    }

    /* U68: Task() and DeInit() assert from every callback type; outside them they run */
    memset(&_utSrc, 0, sizeof(_utSrc));
    _utSrc.data = (const uint8_t *)"hello";
    _utSrc.len = 5u;
    conn = _SSFHTTPCUTUpload(&rec, 5u);
    _utIsReentryChecked = true;
    _utReentrySeen = 0;
    _SSFHTTPCUTUploadAll(conn, &rec);
    _SSFHTTPCUTFeed("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok", 3u);
    _utIsReentryChecked = false;
    SSF_ASSERT((strcmp(rec.log, "CHD") == 0) && (rec.result == SSF_HTTPC_RESULT_OK));
    SSF_ASSERT(_utReentrySeen == (2u | 4u | 8u | 16u));
    _SSFHTTPCUTEnd(conn);
    _SSFHTTPCUTOpts(&opts0, SSF_HTTPC_UT_HOSTNAME, 0);
    conn = _SSFHTTPCUTOpenRec(&opts0, &rec);
    _utMock[0].pollSeqOpt = connectOk;
    _utMock[0].pollSeqLen = 1u;
    _utIsReentryChecked = true;
    _SSFHTTPCUTGet(conn, &rec);
    _SSFHTTPCUTDrain();
    _SSFHTTPCUTPump();
    _utIsReentryChecked = false;
    SSF_ASSERT((strcmp(rec.log, "C") == 0) && ((_utReentrySeen & 1u) != 0u));
    (void)SSFHTTPCTask(NULL);
    _SSFHTTPCUTEnd(conn);
    SSFHTTPCDeInit();
    SSF_ASSERT(_ssfhttpcAllocCountForTest == _ssfhttpcFreeCountForTest);
}

/* --------------------------------------------------------------------------------------------- */
/* Runs the ssfhttpc unit tests.                                                                 */
/* --------------------------------------------------------------------------------------------- */
/* --------------------------------------------------------------------------------------------- */
/* Release hook: counts released slots whose whole heap block is zero (A08).                     */
/* --------------------------------------------------------------------------------------------- */
static uint32_t _utBlockWipedCount;

static void _SSFHTTPCUTCheckBlockWiped(const SSFHTTPCConn_t *conn)
{
    const uint8_t *b;
    size_t n;
    size_t i;

    SSF_REQUIRE(conn != NULL);

    b = (const uint8_t *)conn->block;
    n = ((size_t)conn->opts.txBufSize + (size_t)conn->opts.rxBufSize +
         sizeof(SSF_HTTPC_UT_HOSTNAME));
#if SSF_HTTPC_CONFIG_ENABLE_TLS == 1
    if (conn->tls != NULL) n += sizeof(*conn->tls);
#endif
    for (i = 0; i < n; i++) { if (b[i] != 0u) return; }
    _utBlockWipedCount++;
}

/* Checks the ssfsm pool floor holds one slot's peak and four queued events (A13). */
/* --------------------------------------------------------------------------------------------- */
static uint32_t _utPeakDone;

static void _SSFHTTPCUTPeakDone(void *ctx, SSFHTTPCConn_t *conn, SSFHTTPCResult_t result,
                                uint16_t status)
{
    SSFHTTPCReq_t req;

    SSF_REQUIRE(conn != NULL);

    (void)ctx;
    (void)status;
    SSF_ASSERT(result == SSF_HTTPC_RESULT_PEER_CLOSED);
    _utPeakDone++;
    _SSFHTTPCUTReq(&req, "GET", "/");
    SSF_ASSERT(SSFHTTPCRequest(conn, &req));
    SSF_ASSERT(SSFHTTPCCancel(conn));
    SSFHTTPCClose(conn);
}

static void _SSFHTTPCUTPending(void)
{
    static const char ok[] = "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n";
    SSFHTTPCUTRec_t rec;
    SSFHTTPCConn_t *conn;
    uint32_t k;
#if SSF_CONFIG_ENABLE_THREAD_SUPPORT == 1
    SSFHTTPCReq_t req;
#endif

    SSFHTTPCInit();

    /* RECV_BODY with two timers running; the server closes and doneFn requests, cancels, closes */
    _utTotal = SSF_HTTPC_UT_LONG;
    conn = _SSFHTTPCUTAwait(&rec);
    _utTotal = 0;
    _SSFHTTPCUTFeed("HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhe", 2u);
    for (k = 0; (k < 10u) && (rec.bodyLen < 2u); k++) _SSFHTTPCUTPump();
    SSF_ASSERT((conn->state == SSF_HTTPC_STATE_RECV_BODY) && (rec.bodyLen == 2u));
    conn->req.doneFn = _SSFHTTPCUTPeakDone;
    _utPeakDone = 0;
    _utDoneCount = 0;
    _utMock[0].isInClosed = true;
    _SSFHTTPCUTUntilFree(conn);
    SSF_ASSERT(_utPeakDone == 1u);
    SSF_ASSERT(_utDoneCount == 1u);
    _utDoneCount = 0;

#if SSF_CONFIG_ENABLE_THREAD_SUPPORT == 1
    /* A kept connection: the server's close posted, then request, cancel, close before ssfsm */
    conn = _SSFHTTPCUTKept(0, &rec, SSF_HTTPC_UT_LONG);
    _SSFHTTPCUTMockIn(0, ok, strlen(ok));
    _SSFHTTPCUTPumpUntil(&rec, 'D');
    SSF_ASSERT((conn->state == SSF_HTTPC_STATE_READY) && (conn->pending == 0u));
    _utMock[0].isInClosed = true;
    (void)SSFHTTPCTask(NULL);
    SSF_ASSERT(conn->pending == 1u);
    _SSFHTTPCUTReq(&req, "GET", "/");
    SSF_ASSERT(SSFHTTPCRequest(conn, &req));
    SSF_ASSERT(SSFHTTPCCancel(conn));
    SSFHTTPCClose(conn);
    SSF_ASSERT(conn->pending == 4u);
    _SSFHTTPCUTUntilFree(conn);
    _utDoneCount = 0;
#else
    (void)ok;
#endif /* SSF_CONFIG_ENABLE_THREAD_SUPPORT */
    SSFHTTPCDeInit();
}

/* --------------------------------------------------------------------------------------------- */
/* Checks SSFHTTPCTask()'s result and *nextTimeoutInOutOpt in each phase of a request (A14).     */
/* --------------------------------------------------------------------------------------------- */
static void _SSFHTTPCUTTaskContract(void)
{
    static const SSFNetIOResult_t connectOk[] = { SSF_NET_IO_SUCCESS };
    static const SSFHTTPCUTSendStep_t blocked[] = { { SSF_NET_IO_WANT_WRITE, 0 } };
    static const char head[] = "HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nab";
    static const uint8_t payload[10] = { 0 };
    SSFHTTPCConnOpts_t opts;
    SSFHTTPCUTRec_t rec;
    SSFHTTPCConn_t *conn;
    SSFPortTick_t to;
    uint32_t k;

    SSFHTTPCInit();
    _SSFHTTPCUTOpts(&opts, SSF_HTTPC_UT_HOSTNAME, 0);
    opts.keepAliveIdle = 0;

    /* The connect is work; the head going out is work, and the timeout is never lowered */
    conn = _SSFHTTPCUTOpenRec(&opts, &rec);
    _utMock[0].pollSeqOpt = connectOk;
    _utMock[0].pollSeqLen = 1u;
    _SSFHTTPCUTGet(conn, &rec);
    _SSFHTTPCUTDrain();
    to = SSF_MAX_NEXT_TIMEOUT;
    SSF_ASSERT(SSFHTTPCTask(&to) && (to == SSF_MAX_NEXT_TIMEOUT));
    _SSFHTTPCUTDrain();
    SSF_ASSERT(conn->state == SSF_HTTPC_STATE_SENDING);
    to = SSF_MAX_NEXT_TIMEOUT;
    SSF_ASSERT(SSFHTTPCTask(&to) && (to == SSF_MAX_NEXT_TIMEOUT));
#if SSF_CONFIG_ENABLE_THREAD_SUPPORT == 1
    /* Its outcome waits for SSFSMTask(): the slot is skipped, which is no work */
    SSF_ASSERT(conn->isOutcomePosted);
    SSF_ASSERT((SSFHTTPCTask(&to) == false) && (to == SSF_MAX_NEXT_TIMEOUT));
#endif
    _SSFHTTPCUTDrain();
    SSF_ASSERT(conn->state == SSF_HTTPC_STATE_RECV_HEAD);

    /* Waiting for the server is no work and does not lower the timeout (ssfsm's timers do) */
    SSF_ASSERT((SSFHTTPCTask(&to) == false) && (to == SSF_MAX_NEXT_TIMEOUT));

    /* The head is work; the body bytes behind it are work; then nothing until more arrive */
    _SSFHTTPCUTMockIn(0, head, strlen(head));
    SSF_ASSERT(SSFHTTPCTask(&to) && (to == SSF_MAX_NEXT_TIMEOUT));
    _SSFHTTPCUTDrain();
    SSF_ASSERT(conn->state == SSF_HTTPC_STATE_RECV_BODY);
    SSF_ASSERT(SSFHTTPCTask(&to) && (to == SSF_MAX_NEXT_TIMEOUT));
    _SSFHTTPCUTDrain();
    SSF_ASSERT(rec.bodyLen == 2u);
    SSF_ASSERT((SSFHTTPCTask(&to) == false) && (to == SSF_MAX_NEXT_TIMEOUT));
    _SSFHTTPCUTMockIn(0, "cd", 2u);
    SSF_ASSERT(SSFHTTPCTask(&to) && (to == SSF_MAX_NEXT_TIMEOUT));
    _SSFHTTPCUTPumpUntil(&rec, 'D');
    SSF_ASSERT((rec.result == SSF_HTTPC_RESULT_OK) && (rec.bodyLen == 4u));
    _SSFHTTPCUTEnd(conn);

    /* A blocked send is no work and lowers the timeout to the poll cadence */
    conn = _SSFHTTPCUTOpenRec(&opts, &rec);
    _utMock[0].pollSeqOpt = connectOk;
    _utMock[0].pollSeqLen = 1u;
    _utMock[0].sendSeqOpt = blocked;
    _utMock[0].sendSeqLen = 1u;
    _SSFHTTPCUTGet(conn, &rec);
    _SSFHTTPCUTDrain();
    _SSFHTTPCUTPump();
    SSF_ASSERT(conn->state == SSF_HTTPC_STATE_SENDING);
    to = SSF_MAX_NEXT_TIMEOUT;
    SSF_ASSERT((SSFHTTPCTask(&to) == false) &&
               (to == (SSFPortTick_t)SSF_HTTPC_CONFIG_OPEN_POLL_TICKS));
    SSFHTTPCClose(conn);
    _SSFHTTPCUTUntilFree(conn);

    /* Streamed pieces of 3 bytes, each ready: every pass until the request is sent is work */
    memset(&_utSrc, 0, sizeof(_utSrc));
    _utSrc.data = payload;
    _utSrc.len = sizeof(payload);
    _utSrc.cap = 3u;
    conn = _SSFHTTPCUTUpload(&rec, sizeof(payload));
    for (k = 0; (k < 20u) && (conn->state == SSF_HTTPC_STATE_SENDING); k++)
    {
        to = SSF_MAX_NEXT_TIMEOUT;
        SSF_ASSERT(SSFHTTPCTask(&to) && (to == SSF_MAX_NEXT_TIMEOUT));
        _SSFHTTPCUTDrain();
    }
    SSF_ASSERT((conn->state == SSF_HTTPC_STATE_RECV_HEAD) && (_utSrc.pos == sizeof(payload)));
    SSF_ASSERT(_utSrc.calls >= 4u);
    SSFHTTPCClose(conn);
    _SSFHTTPCUTUntilFree(conn);
    SSF_ASSERT(_ssfhttpcAllocCountForTest == _ssfhttpcFreeCountForTest);
    SSFHTTPCDeInit();
}

/* --------------------------------------------------------------------------------------------- */
/* Request() then Close() from doneFn on failure and total deadline ends once (A14).             */
/* --------------------------------------------------------------------------------------------- */
static void _SSFHTTPCUTAgainDone(void *ctx, SSFHTTPCConn_t *conn, SSFHTTPCResult_t result,
                                 uint16_t status)
{
    SSFHTTPCReq_t req;

    SSF_REQUIRE(ctx != NULL);
    SSF_REQUIRE(conn != NULL);

    (void)status;
    *(SSFHTTPCResult_t *)ctx = result;
    _SSFHTTPCUTReq(&req, "GET", "/");
    SSF_ASSERT(SSFHTTPCRequest(conn, &req));
    SSFHTTPCClose(conn);
}

static void _SSFHTTPCUTDoneAgain(void)
{
    SSFHTTPCUTRec_t rec;
    SSFHTTPCConn_t *conn;
    SSFHTTPCResult_t first;
    uint32_t i;
    uint32_t attempt;

    SSFHTTPCInit();
    for (i = 0; i < 2u; i++)
    {
        for (attempt = 1u; ; attempt++)
        {
            _SSFHTTPCUTSoftBegin();
            _utTotal = (i == 0u) ? 0u : 30u;
            conn = _SSFHTTPCUTAwait(&rec);
            _utTotal = 0;
            conn->req.doneFn = _SSFHTTPCUTAgainDone;
            conn->req.ctxOpt = &first;
            first = SSF_HTTPC_RESULT_MAX;
            _utDoneCount = 0;
            if (i == 0u) _utMock[0].isInClosed = true;
            _SSFHTTPCUTUntilFree(conn);
            SSF_HTTPC_UT_CHECK(first == ((i == 0u) ? SSF_HTTPC_RESULT_PEER_CLOSED :
                                                     SSF_HTTPC_RESULT_TOTAL_TIMEOUT));
            SSF_ASSERT(_utDoneCount == 1u);
            /* The failure's CLOSED only: the connection was not open when doneFn closed it */
            SSF_ASSERT((strcmp(rec.log, "CX") == 0) &&
                       (rec.reason == ((i == 0u) ? SSF_HTTPC_REASON_PEER_CLOSED :
                                                   SSF_HTTPC_REASON_TIMEOUT)));
            SSF_ASSERT(_ssfhttpcAllocCountForTest == _ssfhttpcFreeCountForTest);
            if (_SSFHTTPCUTSoftEnd(attempt) == false) break;
        }
    }
    _utDoneCount = 0;
    SSFHTTPCDeInit();
}

/* --------------------------------------------------------------------------------------------- */
/* Checks a released slot's heap block is wiped, plain and https (A08).                          */
/* --------------------------------------------------------------------------------------------- */
static void _SSFHTTPCUTWipe(void)
{
    static const SSFNetIOResult_t ok[] = { SSF_NET_IO_SUCCESS };
    static const SSFHTTPHdrField_t auth[] = { { "Authorization", "Basic dXNlcjpzZWNyZXQ=" } };
    static const char answer[] = "HTTP/1.1 200 OK\r\nContent-Length: 6\r\n\r\nsecret";
#if SSF_HTTPC_CONFIG_ENABLE_TLS == 1
    static const SSFTLSRecTrustStore_t trust = { NULL, NULL, 0 };
    SSFHTTPCTLSOpts_t tls;
#endif
    SSFHTTPCConnOpts_t opts;
    SSFHTTPCUTRec_t rec;
    SSFHTTPCConn_t *conn;
    SSFHTTPCReq_t req;
    uint32_t k;

    SSFHTTPCInit();
    _ssfhttpcReleaseHookForTest = _SSFHTTPCUTCheckBlockWiped;
    _utBlockWipedCount = 0;

    /* Plain: a POST with credentials and a body, its response received, then closed */
    _SSFHTTPCUTOpts(&opts, SSF_HTTPC_UT_HOSTNAME, 0);
    conn = _SSFHTTPCUTOpenRec(&opts, &rec);
    _utMock[0].pollSeqOpt = ok;
    _utMock[0].pollSeqLen = 1u;
    _SSFHTTPCUTReq(&req, "POST", "/");
    req.fieldsOpt = auth;
    req.fieldCount = 1u;
    req.bodyOpt = (const uint8_t *)"body-secret";
    req.bodyLen = 11u;
    req.doneFn = _SSFHTTPCUTRecDone;
    req.bodyInFnOpt = _SSFHTTPCUTRecBody;
    req.ctxOpt = &rec;
    SSF_ASSERT(SSFHTTPCRequest(conn, &req));
    for (k = 0; (k < 100u) && (conn->state != SSF_HTTPC_STATE_RECV_HEAD); k++) _SSFHTTPCUTPump();
    SSF_ASSERT(conn->state == SSF_HTTPC_STATE_RECV_HEAD);
    _SSFHTTPCUTMockIn(0, answer, strlen(answer));
    _SSFHTTPCUTPumpUntil(&rec, 'D');
    SSF_ASSERT((rec.result == SSF_HTTPC_RESULT_OK) && (rec.bodyLen == 6u));
    _SSFHTTPCUTEnd(conn);
    _SSFHTTPCUTUntilFree(conn);
    SSF_ASSERT(_utBlockWipedCount == 1u);

#if SSF_HTTPC_CONFIG_ENABLE_TLS == 1
    /* https: the same request head written into the tx buffer, then closed */
    memset(&tls, 0, sizeof(tls));
    tls.trust = &trust;
    _SSFHTTPCUTOpts(&opts, SSF_HTTPC_UT_HOSTNAME, 0);
    opts.tlsOpt = &tls;
    conn = _SSFHTTPCUTOpenRec(&opts, &rec);
    SSF_ASSERT(SSFHTTPCRequest(conn, &req));
    SSFHTTPCClose(conn);
    _SSFHTTPCUTUntilFree(conn);
    SSF_ASSERT(_utBlockWipedCount == 2u);
#endif
    _ssfhttpcReleaseHookForTest = NULL;
    SSFHTTPCDeInit();
}

/* --------------------------------------------------------------------------------------------- */
/* Runs the documented app loop until conn's request ends or is sent; returns the ticks.         */
/* --------------------------------------------------------------------------------------------- */
#define SSF_HTTPC_UT_LOOP_BOUND (SSF_TICKS_PER_SEC / 2u)
#define SSF_HTTPC_UT_LOOP_PHASE (5u * SSF_TICKS_PER_SEC)

static SSFPortTick_t _SSFHTTPCUTLoop(const SSFHTTPCConn_t *conn, bool isToHead)
{
    SSFPortTick_t start = SSFPortGetTick64();
    SSFPortTick_t now = start;
    SSFPortTick_t to;
    SSFPortTick_t wake;

    SSF_REQUIRE(conn != NULL);

    while ((now - start) < SSF_HTTPC_UT_LOOP_BOUND)
    {
        to = SSF_MAX_NEXT_TIMEOUT;
        (void)SSFSMTask(&to);
        if (SSFHTTPCTask(&to)) to = 0;
        /* Has the request ended, or been sent if that is the goal? */
        if ((SSFHTTPCIsBusy(conn) == false) ||
            (isToHead && (conn->state == SSF_HTTPC_STATE_RECV_HEAD)))
        {
            /* Yes */
            break;
        }
        wake = now + to;
        if (wake > (start + SSF_HTTPC_UT_LOOP_BOUND)) wake = start + SSF_HTTPC_UT_LOOP_BOUND;
        while ((now = SSFPortGetTick64()) < wake) { /* Wait */ }
    }
    return now - start;
}

/* --------------------------------------------------------------------------------------------- */
/* Checks an app sleeping to *nextTimeoutInOutOpt never waits on a phase timer with work (A03).  */
/* --------------------------------------------------------------------------------------------- */
static void _SSFHTTPCUTLoopCadence(void)
{
    static const SSFNetIOResult_t twoPolls[] = { SSF_NET_IO_WANT_READ, SSF_NET_IO_SUCCESS };
    static const char answer[] = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";
    static const char longer[] =
        "HTTP/1.1 200 OK\r\nContent-Length: 40\r\n\r\n0123456789012345678901234567890123456789";
    static uint8_t payload[64];
    SSFHTTPCConnOpts_t opts;
    SSFHTTPCUTRec_t rec;
    SSFHTTPCConn_t *conn;
    SSFHTTPCReq_t req;
    uint32_t i;

    SSFHTTPCInit();
    for (i = 0; i < 3u; i++)
    {
        _SSFHTTPCUTOpts(&opts, SSF_HTTPC_UT_HOSTNAME, 0);
        opts.keepAliveIdle = 0;
        opts.connectTimeout = SSF_HTTPC_UT_LOOP_PHASE;
        opts.idleTimeout = SSF_HTTPC_UT_LOOP_PHASE;
        opts.responseTimeout = SSF_HTTPC_UT_LOOP_PHASE;
        conn = _SSFHTTPCUTOpenRec(&opts, &rec);
        _utMock[0].pollSeqOpt = twoPolls;
        _utMock[0].pollSeqLen = 2u;
        /* A streamed upload? */
        if (i == 1u)
        {
            /* Yes, a streamed upload in 8 pieces, every piece ready when asked */
            memset(&_utSrc, 0, sizeof(_utSrc));
            _utSrc.data = payload;
            _utSrc.len = sizeof(payload);
            _utSrc.cap = 8u;
            _SSFHTTPCUTReq(&req, "PUT", "/up");
            req.bodyOutFnOpt = _SSFHTTPCUTSrcOut;
            req.bodyStreamLen = sizeof(payload);
            req.doneFn = _SSFHTTPCUTRecDone;
            req.headFnOpt = _SSFHTTPCUTRecHead;
            req.bodyInFnOpt = _SSFHTTPCUTRecBody;
            req.ctxOpt = &rec;
            SSF_ASSERT(SSFHTTPCRequest(conn, &req));
        }
        else _SSFHTTPCUTGet(conn, &rec);

        /* Connected and sent, then answered at once: 0 and 1 in one read; 2 read 10, taken 4 */
        SSF_ASSERT(_SSFHTTPCUTLoop(conn, true) < SSF_HTTPC_UT_LOOP_BOUND);
        SSF_ASSERT((conn->state == SSF_HTTPC_STATE_RECV_HEAD) && (_utMock[0].sendCount > 0u));
        SSF_ASSERT((i != 1u) || (_utSrc.pos == sizeof(payload)));
        _SSFHTTPCUTMockIn(0, (i == 2u) ? longer : answer, strlen((i == 2u) ? longer : answer));
        /* A body read 10 bytes at a time? */
        if (i == 2u)
        {
            /* Yes */
            _utMock[0].recvCap = 10u;
            rec.takeCap = 4u;
        }
        SSF_ASSERT(_SSFHTTPCUTLoop(conn, false) < SSF_HTTPC_UT_LOOP_BOUND);
        SSF_ASSERT((rec.result == SSF_HTTPC_RESULT_OK) && (rec.status == 200u));
        SSF_ASSERT(rec.bodyLen == ((i == 2u) ? 40u : 2u));
        _SSFHTTPCUTEnd(conn);
        _SSFHTTPCUTUntilFree(conn);
    }
    SSFHTTPCDeInit();
}

void SSFHTTPCUnitTest(void)
{
    SSFSMInit(SSF_SM_MAX_ACTIVE_EVENTS, SSF_SM_MAX_ACTIVE_TIMERS);
    _SSFHTTPCUTContracts();
    _SSFHTTPCUTNeedsSM();
    _SSFHTTPCUTSlots();
    _SSFHTTPCUTValidate();
    _SSFHTTPCUTMemory();
    _SSFHTTPCUTRequest();
    _SSFHTTPCUTConnect();
#if SSF_HTTPC_CONFIG_ENABLE_TLS == 1
    _SSFHTTPCUTTls();
#endif
    _SSFHTTPCUTSending();
    _SSFHTTPCUTFieldCap();
    /* Do heads of two fields fit the field limit? Else only _SSFHTTPCUTFieldCap() covers it */
    if (SSF_HTTP_CONFIG_MAX_FIELDS >= 2u)
    {
        /* Yes */
        _SSFHTTPCUTHead();
        _SSFHTTPCUTFraming();
    }
    _SSFHTTPCUTBody();
    _SSFHTTPCUTTotal();
    if (SSF_HTTP_CONFIG_MAX_FIELDS >= 2u) _SSFHTTPCUTKeepAlive();
    _SSFHTTPCUTRetry();
    _SSFHTTPCUTStream();
    _SSFHTTPCUTCancel();
    _SSFHTTPCUTLoopCadence();
    _SSFHTTPCUTWipe();
    _SSFHTTPCUTPending();
    _SSFHTTPCUTTaskContract();
    _SSFHTTPCUTDoneAgain();
    _SSFHTTPCUTHelpers();
    SSFSMDeInit();
}
#endif /* SSF_CONFIG_HTTPC_UNIT_TEST */
