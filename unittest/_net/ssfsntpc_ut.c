/* --------------------------------------------------------------------------------------------- */
/* Small System Framework                                                                        */
/*                                                                                               */
/* ssfsntpc_ut.c                                                                                 */
/* Unit test for the SNTP client.                                                                */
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
#include <stdlib.h>
#include <string.h>
#include "ssfport.h"
#include "ssf.h"
#include "ssfassert.h"
#include "ssfsm.h"
#include "ssfnet.h"
#include "ssfsntpc.h"

#if SSF_CONFIG_SNTPC_UNIT_TEST == 1

/* --------------------------------------------------------------------------------------------- */
/* Test fixtures                                                                                 */
/* --------------------------------------------------------------------------------------------- */
/* Server names; one character each when SSF_SNTPC_CONFIG_MAX_HOST_SIZE has no room for these */
#if SSF_SNTPC_CONFIG_MAX_HOST_SIZE > 16u
#define SSF_SNTPC_UT_NAME            "pool.ntp.org"
#define SSF_SNTPC_UT_IPV4            "192.0.2.1"
#define SSF_SNTPC_UT_NAME2           "time.example.com"
#else
#define SSF_SNTPC_UT_NAME            "p"
#define SSF_SNTPC_UT_IPV4            "1"
#define SSF_SNTPC_UT_NAME2           "t"
#endif

static uint32_t _utTimeCount;
static uint32_t _utEventCount[SSF_SNTPC_EVENT_MAX];
static uint32_t _utTimeCtx;
static uint32_t _utEventCtx;
static SSFSNTPCTime_t _utLastTime;
static uint8_t _utLastEventServer;

/* What a callback does besides counting (T29) */
#define SSF_SNTPC_UT_CB_NONE         (0u)
#define SSF_SNTPC_UT_CB_IN_TIME      (1u)
#define SSF_SNTPC_UT_CB_IN_EVENT     (2u)
#define SSF_SNTPC_UT_CB_STOP         (3u)   /* Just Stop() in the event callback */
static uint32_t _utCbMode;
static uint32_t _utAfterStop;               /* Callbacks other than STOPPED after Stop() */
static SSFSNTPCState_t _utCbState;
static void _SSFSNTPCUTInCallback(void);

/* --------------------------------------------------------------------------------------------- */
/* Fake datagram transport scripted by the tests; calls outside an open transport fail the test. */
/* --------------------------------------------------------------------------------------------- */
#define SSF_SNTPC_UT_SCRIPT_MAX      (8u)
#define SSF_SNTPC_UT_DGRAM_MAX       (64u)

typedef struct
{
    SSFNetIOResult_t res;
    uint8_t data[SSF_SNTPC_UT_DGRAM_MAX];
    size_t len;
    bool isNoLatency;                /* At recv(), T3 = T2 + the time since the request was sent */
} _SSFSNTPCUTRecv_t;

typedef struct
{
    bool openResult;
    bool isOpen;
    uint32_t openCount;
    uint32_t closeCount;
    char host[SSF_SNTPC_CONFIG_MAX_HOST_SIZE];
    size_t hostSize;
    uint16_t port;
    SSFNetIOResult_t pollOpen[SSF_SNTPC_UT_SCRIPT_MAX];
    uint32_t pollOpenLen;
    uint32_t pollOpenCount;
    SSFNetIOResult_t pollOpenDefault;   /* After the script */
    SSFNetIOResult_t sendResult;
    uint32_t sendCount;
    uint8_t sent[SSF_SNTPC_UT_DGRAM_MAX];
    size_t sentLen;
    _SSFSNTPCUTRecv_t recv[SSF_SNTPC_UT_SCRIPT_MAX];
    uint32_t recvLen;
    uint32_t recvCount;
    SSFPortTick_t sentTick;          /* When the last request was sent */
    uint64_t lastTx;                 /* T3 of the last reply made latency-free at recv() */
    bool isAutoReply;                /* Queue a valid reply to each request sent */
    bool isSendShort;                /* send() reports one byte fewer than asked */
    bool isPerHost;                  /* Behave per server (below) instead of the fields above */
    uint8_t srvAction[3];            /* Per server of _SSFSNTPCUTOpts(): SSF_SNTPC_UT_SRV_ */
    char srvKod[3][4];               /* Kiss code for SSF_SNTPC_UT_SRV_KOD */
    uint8_t curSrv;                  /* The server the open names */
    uint8_t openLog[64];             /* Server of each open, in order */
    uint32_t openLogLen;
} _SSFSNTPCUTFake_t;

/* Per-server behavior (M04 tests) */
#define SSF_SNTPC_UT_SRV_REPLY       (0u)   /* Answers with a valid time */
#define SSF_SNTPC_UT_SRV_SILENT      (1u)   /* Never answers: reply timeout */
#define SSF_SNTPC_UT_SRV_REFUSE      (2u)   /* open() refuses */
#define SSF_SNTPC_UT_SRV_KOD         (3u)   /* Answers with a Kiss-o'-Death */

static _SSFSNTPCUTFake_t _utFake;
static void _SSFSNTPCUTQueueReply(void);
static void _SSFSNTPCUTPerHostReply(void);

/* --------------------------------------------------------------------------------------------- */
/* Restores the fake's defaults and clears its counts.                                           */
/* --------------------------------------------------------------------------------------------- */
static void _SSFSNTPCUTFakeReset(void)
{
    SSF_ASSERT(_utFake.isOpen == false);
    memset(&_utFake, 0, sizeof(_utFake));
    _utFake.openResult = true;
    _utFake.pollOpenDefault = SSF_NET_IO_WANT_READ;
    _utFake.sendResult = SSF_NET_IO_SUCCESS;
}

/* --------------------------------------------------------------------------------------------- */
/* Records the open; succeeds unless the fake or the server's behavior refuses it.               */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFSNTPCUTOpen(SSFNetTransport_t *t, SSFCStrIn_t hostStr, size_t hostSize,
                            uint16_t port)
{
    SSF_REQUIRE(t != NULL);
    SSF_REQUIRE(hostStr != NULL);
    SSF_REQUIRE(hostSize <= sizeof(_utFake.host));

    SSF_ASSERT(_utFake.isOpen == false);
    SSF_ASSERT((strlen(hostStr) + 1u) == hostSize);
    memcpy(_utFake.host, hostStr, hostSize);
    _utFake.hostSize = hostSize;
    _utFake.port = port;
    _utFake.openCount++;
    /* Does each server behave on its own? */
    if (_utFake.isPerHost)
    {
        static const char *hosts[] = { SSF_SNTPC_UT_NAME, SSF_SNTPC_UT_IPV4, SSF_SNTPC_UT_NAME2 };

        /* Yes, find which one is opened and log it */
        for (_utFake.curSrv = 0; strcmp(hosts[_utFake.curSrv], hostStr) != 0; _utFake.curSrv++)
        { SSF_ASSERT(_utFake.curSrv < 2u); }
        SSF_ASSERT(_utFake.openLogLen < sizeof(_utFake.openLog));
        _utFake.openLog[_utFake.openLogLen++] = _utFake.curSrv;
        _utFake.openResult = (_utFake.srvAction[_utFake.curSrv] != SSF_SNTPC_UT_SRV_REFUSE);
    }
    _utFake.isOpen = _utFake.openResult;
    return _utFake.openResult;
}
/* --------------------------------------------------------------------------------------------- */
/* Returns the next scripted pollOpen() result, else the default; SUCCESS per server.            */
/* --------------------------------------------------------------------------------------------- */
static SSFNetIOResult_t _SSFSNTPCUTPollOpen(SSFNetTransport_t *t)
{
    SSFNetIOResult_t r = _utFake.pollOpenDefault;

    SSF_REQUIRE(t != NULL);

    SSF_ASSERT(_utFake.isOpen);
    if (_utFake.pollOpenCount < _utFake.pollOpenLen) r = _utFake.pollOpen[_utFake.pollOpenCount];
    if (_utFake.isPerHost) r = SSF_NET_IO_SUCCESS;
    _utFake.pollOpenCount++;
    return r;
}
/* --------------------------------------------------------------------------------------------- */
/* Records the request sent and, if set to, queues the reply to it.                              */
/* --------------------------------------------------------------------------------------------- */
static SSFNetIOResult_t _SSFSNTPCUTSend(SSFNetTransport_t *t, const uint8_t *buf, size_t bufLen,
                                        size_t *sentOut)
{
    SSF_REQUIRE(t != NULL);
    SSF_REQUIRE(buf != NULL);
    SSF_REQUIRE(bufLen <= sizeof(_utFake.sent));
    SSF_REQUIRE(sentOut != NULL);

    SSF_ASSERT(_utFake.isOpen);
    _utFake.sendCount++;
    *sentOut = 0;
    if (_utFake.sendResult != SSF_NET_IO_SUCCESS) return _utFake.sendResult;
    memcpy(_utFake.sent, buf, bufLen);
    _utFake.sentLen = bufLen;
    _utFake.sentTick = SSFPortGetTick64();
    *sentOut = bufLen - (_utFake.isSendShort ? 1u : 0u);
    if (_utFake.isPerHost) _SSFSNTPCUTPerHostReply();
    else if (_utFake.isAutoReply) _SSFSNTPCUTQueueReply();
    return SSF_NET_IO_SUCCESS;
}
/* --------------------------------------------------------------------------------------------- */
/* Returns the next queued datagram, truncated to bufSize, or WANT_READ if none is queued.       */
/* --------------------------------------------------------------------------------------------- */
static SSFNetIOResult_t _SSFSNTPCUTRecv(SSFNetTransport_t *t, uint8_t *buf, size_t bufSize,
                                        size_t *gotOut)
{
    _SSFSNTPCUTRecv_t *r;

    SSF_REQUIRE(t != NULL);
    SSF_REQUIRE(buf != NULL);
    SSF_REQUIRE(gotOut != NULL);

    SSF_ASSERT(_utFake.isOpen);
    *gotOut = 0;
    _utFake.recvCount++;
    if (_utFake.recvLen == 0) return SSF_NET_IO_WANT_READ;
    r = &_utFake.recv[0];
    /* Is the next result a datagram? */
    if (r->res == SSF_NET_IO_SUCCESS)
    {
        /* Yes, made latency-free? */
        if (r->isNoLatency)
        {
            /* Yes, T3 = T2 + the time since the request went: delay 0 within a tick, any limit */
            uint64_t t2 = SSF_GETU64BE(&r->data[32]);

            _utFake.lastTx = t2 + (((SSFPortGetTick64() - _utFake.sentTick) << 32) /
                                   SSF_TICKS_PER_SEC);
            SSF_PUTU64BE(&r->data[40], _utFake.lastTx);
        }
        *gotOut = (r->len < bufSize) ? r->len : bufSize;
        memcpy(buf, r->data, *gotOut);
    }
    else if (r->res == SSF_NET_IO_WANT_READ) { /* No, a scripted wait */ }
    else { /* No, a scripted error */ SSF_ASSERT(r->res == SSF_NET_IO_ERROR); }
    {
        SSFNetIOResult_t res = r->res;

        _utFake.recvLen--;
        memmove(&_utFake.recv[0], &_utFake.recv[1], _utFake.recvLen * sizeof(_utFake.recv[0]));
        return res;
    }
}
/* --------------------------------------------------------------------------------------------- */
/* Fails the test: a datagram client never shuts down.                                           */
/* --------------------------------------------------------------------------------------------- */
static SSFNetIOResult_t _SSFSNTPCUTShutdown(SSFNetTransport_t *t)
{
    SSF_REQUIRE(t != NULL);

    SSF_ASSERT(false);
    return SSF_NET_IO_ERROR;
}

/* --------------------------------------------------------------------------------------------- */
/* Records the close of the open transport.                                                      */
/* --------------------------------------------------------------------------------------------- */
static void _SSFSNTPCUTClose(SSFNetTransport_t *t)
{
    SSF_REQUIRE(t != NULL);

    SSF_ASSERT(_utFake.isOpen);
    _utFake.isOpen = false;
    _utFake.closeCount++;
}

static SSFNetTransport_t _utTransport =
{
    _SSFSNTPCUTOpen, _SSFSNTPCUTPollOpen, _SSFSNTPCUTSend, _SSFSNTPCUTRecv, _SSFSNTPCUTShutdown,
    _SSFSNTPCUTClose
};

/* --------------------------------------------------------------------------------------------- */
/* Counts new times.                                                                             */
/* --------------------------------------------------------------------------------------------- */
static void _SSFSNTPCUTTimeFn(void *ctx, const SSFSNTPCTime_t *t)
{
    SSF_REQUIRE(ctx == &_utTimeCtx);
    SSF_REQUIRE(t != NULL);

    _utTimeCount++;
    if (_SSFSNTPCUTView->isStarted == false) _utAfterStop++;
    memcpy(&_utLastTime, t, sizeof(_utLastTime));
    if (_utCbMode == SSF_SNTPC_UT_CB_IN_TIME) _SSFSNTPCUTInCallback();
}

/* --------------------------------------------------------------------------------------------- */
/* Counts events by type.                                                                        */
/* --------------------------------------------------------------------------------------------- */
static void _SSFSNTPCUTEventFn(void *ctx, SSFSNTPCEvent_t event, uint8_t serverIndex)
{
    SSF_REQUIRE(ctx == &_utEventCtx);
    SSF_REQUIRE((event > SSF_SNTPC_EVENT_MIN) && (event < SSF_SNTPC_EVENT_MAX));

    _utEventCount[event]++;
    _utLastEventServer = serverIndex;
    /* Is it an event other than STOPPED after Stop()? */
    if ((_SSFSNTPCUTView->isStarted == false) && (event != SSF_SNTPC_EVENT_STOPPED))
    {
        /* Yes, count it */
        _utAfterStop++;
    }
    /* Is this callback to stop a started client? */
    if ((_utCbMode == SSF_SNTPC_UT_CB_STOP) && _SSFSNTPCUTView->isStarted)
    {
        /* Yes */
        SSFSNTPCStop();
    }
    /* Is this callback to try the API from inside, on an event other than STOPPED? */
    if ((_utCbMode == SSF_SNTPC_UT_CB_IN_EVENT) && (event != SSF_SNTPC_EVENT_STOPPED))
    {
        /* Yes */
        _SSFSNTPCUTInCallback();
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Clears the callback counters.                                                                 */
/* --------------------------------------------------------------------------------------------- */
static void _SSFSNTPCUTResetCounts(void)
{
    _utTimeCount = 0;
    memset(_utEventCount, 0, sizeof(_utEventCount));
}

/* --------------------------------------------------------------------------------------------- */
/* Runs queued ssfsm events (with thread support they wait for SSFSMTask()).                     */
/* --------------------------------------------------------------------------------------------- */
static void _SSFSNTPCUTDrain(void)
{
    uint32_t i;

    for (i = 0; (i < 8u) && SSFSMTask(NULL); i++) { }
}

/* --------------------------------------------------------------------------------------------- */
/* Fills servers and opts with a valid configuration of serverCount servers, all defaults.       */
/* --------------------------------------------------------------------------------------------- */
static void _SSFSNTPCUTOpts(SSFSNTPCOpts_t *opts, SSFSNTPCServer_t *servers, uint8_t serverCount)
{
    static const char *hosts[] = { SSF_SNTPC_UT_NAME, SSF_SNTPC_UT_IPV4, SSF_SNTPC_UT_NAME2 };
    uint8_t i;

    SSF_REQUIRE(opts != NULL);
    SSF_REQUIRE(servers != NULL);

    memset(opts, 0, sizeof(*opts));
    for (i = 0; i < serverCount; i++)
    {
        servers[i].host = hosts[i % 3u];
        servers[i].port = 0;
    }
    opts->servers = servers;
    opts->serverCount = serverCount;
    /* A start delay of up to an hour keeps a started client in WAIT_START unless a test runs it */
    opts->startJitterMax = SSF_TICKS_PER_SEC * 3600u;
}

/* --------------------------------------------------------------------------------------------- */
/* Inits the client with both callbacks.                                                         */
/* --------------------------------------------------------------------------------------------- */
static void _SSFSNTPCUTInit(void)
{
    SSFSNTPCInit(&_utTransport, _SSFSNTPCUTTimeFn, &_utTimeCtx, _SSFSNTPCUTEventFn, &_utEventCtx);
}

/* --------------------------------------------------------------------------------------------- */
/* Asserts the client is stopped and Start() with opts returns false and changes nothing.        */
/* --------------------------------------------------------------------------------------------- */
static void _SSFSNTPCUTRefused(const SSFSNTPCOpts_t *opts)
{
    SSFSNTPC_t before;

    SSF_REQUIRE(opts != NULL);

    memcpy(&before, _SSFSNTPCUTView, sizeof(before));
    SSF_ASSERT(SSFSNTPCStart(opts) == false);
    SSF_ASSERT(memcmp(&before, _SSFSNTPCUTView, sizeof(before)) == 0);
    SSF_ASSERT(SSFSNTPCGetState() == SSF_SNTPC_STATE_STOPPED);
}

/* --------------------------------------------------------------------------------------------- */
/* Asserts Start() with opts succeeds, then stops the client again.                              */
/* --------------------------------------------------------------------------------------------- */
static void _SSFSNTPCUTAccepted(const SSFSNTPCOpts_t *opts)
{
    SSF_REQUIRE(opts != NULL);

    SSF_ASSERT(SSFSNTPCStart(opts));
    _SSFSNTPCUTDrain();
    SSF_ASSERT(SSFSNTPCGetState() == SSF_SNTPC_STATE_WAIT_START);
    SSFSNTPCStop();
    _SSFSNTPCUTDrain();
    SSF_ASSERT(SSFSNTPCGetState() == SSF_SNTPC_STATE_STOPPED);
}

/* --------------------------------------------------------------------------------------------- */
/* T1 contracts and T2 the ssfsm dependency.                                                     */
/* --------------------------------------------------------------------------------------------- */
static void _SSFSNTPCUTContracts(void)
{
    SSFSNTPCOpts_t opts;
    SSFSNTPCServer_t servers[SSF_SNTPC_CONFIG_MAX_SERVERS];
    SSFNetTransport_t bad;
    SSFPortTick_t next = 5u;

    /* Before Init */
    _SSFSNTPCUTOpts(&opts, servers, 1);
    SSF_ASSERT_TEST(SSFSNTPCDeInit());
    SSF_ASSERT_TEST((void)SSFSNTPCStart(&opts));
    SSF_ASSERT_TEST(SSFSNTPCStop());
    SSF_ASSERT_TEST((void)SSFSNTPCGetState());
    SSF_ASSERT_TEST((void)SSFSNTPCTask(&next));

    /* Init arguments */
    SSF_ASSERT_TEST(SSFSNTPCInit(NULL, _SSFSNTPCUTTimeFn, NULL, NULL, NULL));
    SSF_ASSERT_TEST(SSFSNTPCInit(&_utTransport, NULL, NULL, NULL, NULL));
    SSF_ASSERT_TEST(SSFSNTPCInit(&_utTransport, _SSFSNTPCUTTimeFn, NULL, NULL, &_utEventCtx));
    memcpy(&bad, &_utTransport, sizeof(bad)); bad.open = NULL;
    SSF_ASSERT_TEST(SSFSNTPCInit(&bad, _SSFSNTPCUTTimeFn, NULL, NULL, NULL));
    memcpy(&bad, &_utTransport, sizeof(bad)); bad.pollOpen = NULL;
    SSF_ASSERT_TEST(SSFSNTPCInit(&bad, _SSFSNTPCUTTimeFn, NULL, NULL, NULL));
    memcpy(&bad, &_utTransport, sizeof(bad)); bad.send = NULL;
    SSF_ASSERT_TEST(SSFSNTPCInit(&bad, _SSFSNTPCUTTimeFn, NULL, NULL, NULL));
    memcpy(&bad, &_utTransport, sizeof(bad)); bad.recv = NULL;
    SSF_ASSERT_TEST(SSFSNTPCInit(&bad, _SSFSNTPCUTTimeFn, NULL, NULL, NULL));
    memcpy(&bad, &_utTransport, sizeof(bad)); bad.shutdown = NULL;
    SSF_ASSERT_TEST(SSFSNTPCInit(&bad, _SSFSNTPCUTTimeFn, NULL, NULL, NULL));
    memcpy(&bad, &_utTransport, sizeof(bad)); bad.close = NULL;
    SSF_ASSERT_TEST(SSFSNTPCInit(&bad, _SSFSNTPCUTTimeFn, NULL, NULL, NULL));

    /* Entropy failure (U09, U10a): Init asserts and leaves the client uninitialized */
    _ssfsntpcUTEntropyFail = true;
    SSF_ASSERT_TEST(_SSFSNTPCUTInit());
    _ssfsntpcUTEntropyFail = false;
    SSF_ASSERT(_SSFSNTPCUTView->magic == 0);
    SSF_ASSERT_TEST((void)SSFSNTPCGetState());

    /* T2: Init needs ssfsm */
    SSFSMDeInit();
    SSF_ASSERT_TEST(_SSFSNTPCUTInit());
    SSFSMInit(SSF_SM_MAX_ACTIVE_EVENTS, SSF_SM_MAX_ACTIVE_TIMERS);

    /* Init without callbacks' contexts is fine; Init twice is not */
    SSFSNTPCInit(&_utTransport, _SSFSNTPCUTTimeFn, NULL, NULL, NULL);
    SSF_ASSERT(SSFSNTPCGetState() == SSF_SNTPC_STATE_STOPPED);
    SSF_ASSERT_TEST(_SSFSNTPCUTInit());

    /* Start arguments that are programming errors (U06) */
    SSF_ASSERT_TEST((void)SSFSNTPCStart(NULL));
    _SSFSNTPCUTOpts(&opts, servers, 1);
    opts.servers = NULL;
    SSF_ASSERT_TEST((void)SSFSNTPCStart(&opts));
    _SSFSNTPCUTOpts(&opts, servers, 1);
    servers[0].host = NULL;
    SSF_ASSERT_TEST((void)SSFSNTPCStart(&opts));

    /* Stop when not started; Start while started; DeInit while started */
    SSF_ASSERT_TEST(SSFSNTPCStop());
    _SSFSNTPCUTOpts(&opts, servers, 1);
    SSF_ASSERT(SSFSNTPCStart(&opts));
    SSF_ASSERT_TEST((void)SSFSNTPCStart(&opts));
    SSF_ASSERT_TEST(SSFSNTPCDeInit());
    _SSFSNTPCUTDrain();
    SSFSNTPCStop();
    SSF_ASSERT_TEST(SSFSNTPCStop());
#if SSF_CONFIG_ENABLE_THREAD_SUPPORT == 1
    /* STOP not handled yet: not STOPPED, so Start and DeInit must wait for it */
    SSF_ASSERT_TEST((void)SSFSNTPCStart(&opts));
    SSF_ASSERT_TEST(SSFSNTPCDeInit());
#endif
    _SSFSNTPCUTDrain();

    /* T8: nothing to pump yet */
    SSF_ASSERT(SSFSNTPCTask(NULL) == false);
    SSF_ASSERT((SSFSNTPCTask(&next) == false) && (next == 5u));

    SSFSNTPCDeInit();
    SSF_ASSERT_TEST(SSFSNTPCDeInit());
}

/* --------------------------------------------------------------------------------------------- */
/* T3 refusals and T4 accepted edges.                                                            */
/* --------------------------------------------------------------------------------------------- */
static void _SSFSNTPCUTValidate(void)
{
    SSFSNTPCOpts_t opts;
    SSFSNTPCServer_t servers[SSF_SNTPC_CONFIG_MAX_SERVERS + 1u];
    char host[SSF_SNTPC_CONFIG_MAX_HOST_SIZE + 1u];
    uint8_t n;

    _SSFSNTPCUTInit();

    /* Server count */
    _SSFSNTPCUTOpts(&opts, servers, 0);
    _SSFSNTPCUTRefused(&opts);
    _SSFSNTPCUTOpts(&opts, servers, (uint8_t)(SSF_SNTPC_CONFIG_MAX_SERVERS + 1u));
    _SSFSNTPCUTRefused(&opts);
    for (n = 1; n <= SSF_SNTPC_CONFIG_MAX_SERVERS; n++)
    {
        _SSFSNTPCUTOpts(&opts, servers, n);
        _SSFSNTPCUTAccepted(&opts);
    }

    /* Hosts: empty, too long, IPv6; refused in the last server too */
    _SSFSNTPCUTOpts(&opts, servers, 1);
    servers[0].host = "";
    _SSFSNTPCUTRefused(&opts);
    memset(host, 'a', sizeof(host));
    host[SSF_SNTPC_CONFIG_MAX_HOST_SIZE] = 0;          /* MAX_HOST_SIZE chars: no room for NUL */
    servers[0].host = host;
    _SSFSNTPCUTRefused(&opts);
    host[SSF_SNTPC_CONFIG_MAX_HOST_SIZE - 1u] = 0;     /* The longest that fits */
    _SSFSNTPCUTAccepted(&opts);
    SSF_ASSERT(strcmp(_SSFSNTPCUTView->servers[0].host, host) == 0);
    servers[0].host = "::1";
    _SSFSNTPCUTRefused(&opts);
    servers[0].host = "2001:db8::1";
    _SSFSNTPCUTRefused(&opts);
    _SSFSNTPCUTOpts(&opts, servers, SSF_SNTPC_CONFIG_MAX_SERVERS);
    servers[SSF_SNTPC_CONFIG_MAX_SERVERS - 1u].host = "";
    _SSFSNTPCUTRefused(&opts);

    /* Poll interval */
    _SSFSNTPCUTOpts(&opts, servers, 1);
    opts.pollSec = 1;
    _SSFSNTPCUTRefused(&opts);
    opts.pollSec = SSF_SNTPC_POLL_SEC_MIN - 1u;
    _SSFSNTPCUTRefused(&opts);
    opts.pollSec = SSF_SNTPC_POLL_SEC_MAX + 1u;
    _SSFSNTPCUTRefused(&opts);
    opts.pollSec = UINT32_MAX;
    _SSFSNTPCUTRefused(&opts);
    opts.pollSec = SSF_SNTPC_POLL_SEC_MIN;
    _SSFSNTPCUTAccepted(&opts);
    SSF_ASSERT(_SSFSNTPCUTView->pollSec == SSF_SNTPC_POLL_SEC_MIN);
    opts.pollSec = SSF_SNTPC_POLL_SEC_MAX;
    _SSFSNTPCUTAccepted(&opts);
    SSF_ASSERT(_SSFSNTPCUTView->pollSec == SSF_SNTPC_POLL_SEC_MAX);

    /* Shortest retry after a RATE */
    _SSFSNTPCUTOpts(&opts, servers, 1);
    opts.rateFloorSec = 1;
    _SSFSNTPCUTRefused(&opts);
    opts.rateFloorSec = 59u;
    _SSFSNTPCUTRefused(&opts);
    opts.rateFloorSec = 7201u;
    _SSFSNTPCUTRefused(&opts);
    opts.rateFloorSec = UINT32_MAX;
    _SSFSNTPCUTRefused(&opts);
    opts.rateFloorSec = 60u;
    _SSFSNTPCUTAccepted(&opts);
    SSF_ASSERT(_SSFSNTPCUTView->rateFloorSec == 60u);
    opts.rateFloorSec = 7200u;
    _SSFSNTPCUTAccepted(&opts);
    SSF_ASSERT(_SSFSNTPCUTView->rateFloorSec == 7200u);

    /* Timeouts */
    _SSFSNTPCUTOpts(&opts, servers, 1);
    opts.resolveTimeout = SSF_SNTPC_TIMEOUT_MAX + 1u;
    _SSFSNTPCUTRefused(&opts);
    opts.resolveTimeout = SSF_SNTPC_TIMEOUT_MAX;
    opts.replyTimeout = SSF_SNTPC_TIMEOUT_MAX + 1u;
    _SSFSNTPCUTRefused(&opts);
    opts.replyTimeout = SSF_SNTPC_TIMEOUT_MAX;
    _SSFSNTPCUTAccepted(&opts);
    SSF_ASSERT(_SSFSNTPCUTView->resolveTimeout == SSF_SNTPC_TIMEOUT_MAX);
    SSF_ASSERT(_SSFSNTPCUTView->replyTimeout == SSF_SNTPC_TIMEOUT_MAX);

    SSFSNTPCDeInit();
}

/* --------------------------------------------------------------------------------------------- */
/* T5 defaults and copies.                                                                       */
/* --------------------------------------------------------------------------------------------- */
static void _SSFSNTPCUTDefaults(void)
{
    SSFSNTPCOpts_t opts;
    SSFSNTPCServer_t servers[SSF_SNTPC_CONFIG_MAX_SERVERS];
    char host[SSF_SNTPC_CONFIG_MAX_HOST_SIZE];
    uint8_t i;

    _SSFSNTPCUTInit();

    /* Zero fields take the defaults */
    _SSFSNTPCUTOpts(&opts, servers, SSF_SNTPC_CONFIG_MAX_SERVERS);
    opts.startJitterMax = 0;
    SSF_ASSERT(SSFSNTPCStart(&opts));
    SSF_ASSERT(_SSFSNTPCUTView->serverCount == SSF_SNTPC_CONFIG_MAX_SERVERS);
    SSF_ASSERT(_SSFSNTPCUTView->pollSec == SSF_SNTPC_POLL_SEC_DEFAULT);
    SSF_ASSERT(_SSFSNTPCUTView->resolveTimeout == SSF_SNTPC_TIMEOUT_DEFAULT);
    SSF_ASSERT(_SSFSNTPCUTView->replyTimeout == SSF_SNTPC_TIMEOUT_DEFAULT);
    SSF_ASSERT(_SSFSNTPCUTView->startJitterMax == SSF_SNTPC_START_JITTER_DEFAULT);
    SSF_ASSERT(_SSFSNTPCUTView->rateFloorSec == 7200u);
    for (i = 0; i < SSF_SNTPC_CONFIG_MAX_SERVERS; i++)
    {
        SSF_ASSERT(strcmp(_SSFSNTPCUTView->servers[i].host, servers[i].host) == 0);
        SSF_ASSERT(_SSFSNTPCUTView->servers[i].port == SSF_SNTPC_PORT_DEFAULT);
        SSF_ASSERT(_SSFSNTPCUTView->servers[i].pollSec == SSF_SNTPC_POLL_SEC_DEFAULT);
        SSF_ASSERT(_SSFSNTPCUTView->servers[i].isDisabled == false);
        SSF_ASSERT(_SSFSNTPCUTView->servers[i].notBefore == 0);
    }
    SSFSNTPCStop();
    _SSFSNTPCUTDrain();

    /* Explicit values are kept; the app's opts, servers and strings may change after Start */
    _SSFSNTPCUTOpts(&opts, servers, 1);
    strcpy(host, SSF_SNTPC_UT_NAME2);
    servers[0].host = host;
    servers[0].port = 1123u;
    opts.pollSec = 7200u;
    opts.resolveTimeout = 3u;
    opts.replyTimeout = 4u;
    opts.startJitterMax = 5u;
    opts.rateFloorSec = 600u;
    SSF_ASSERT(SSFSNTPCStart(&opts));
    memset(host, 'x', sizeof(host) - 1u);
    servers[0].port = 9u;
    memset(&opts, 0xff, sizeof(opts));
    SSF_ASSERT(_SSFSNTPCUTView->serverCount == 1u);
    SSF_ASSERT(strcmp(_SSFSNTPCUTView->servers[0].host, SSF_SNTPC_UT_NAME2) == 0);
    SSF_ASSERT(_SSFSNTPCUTView->servers[0].port == 1123u);
    SSF_ASSERT(_SSFSNTPCUTView->servers[0].pollSec == 7200u);
    SSF_ASSERT(_SSFSNTPCUTView->pollSec == 7200u);
    SSF_ASSERT(_SSFSNTPCUTView->resolveTimeout == 3u);
    SSF_ASSERT(_SSFSNTPCUTView->replyTimeout == 4u);
    SSF_ASSERT(_SSFSNTPCUTView->startJitterMax == 5u);
    SSF_ASSERT(_SSFSNTPCUTView->rateFloorSec == 600u);
    SSFSNTPCStop();
    _SSFSNTPCUTDrain();

    SSFSNTPCDeInit();
}

/* --------------------------------------------------------------------------------------------- */
/* T6 states and the STOPPED event, T7 with and without thread support.                          */
/* --------------------------------------------------------------------------------------------- */
static void _SSFSNTPCUTStates(void)
{
    SSFSNTPCOpts_t opts;
    SSFSNTPCServer_t servers[1];

    /* Init alone reports nothing */
    _SSFSNTPCUTResetCounts();
    _SSFSNTPCUTInit();
    _SSFSNTPCUTDrain();
    SSF_ASSERT(_utEventCount[SSF_SNTPC_EVENT_STOPPED] == 0);
    SSF_ASSERT(SSFSNTPCGetState() == SSF_SNTPC_STATE_STOPPED);

    /* Start -> WAIT_START; Stop -> STOPPED with one STOPPED event */
    _SSFSNTPCUTOpts(&opts, servers, 1);
    SSF_ASSERT(SSFSNTPCStart(&opts));
    SSF_ASSERT(_SSFSNTPCUTView->isStarted);
#if SSF_CONFIG_ENABLE_THREAD_SUPPORT == 1
    SSF_ASSERT(SSFSNTPCGetState() == SSF_SNTPC_STATE_STOPPED);   /* START not handled yet */
#endif
    _SSFSNTPCUTDrain();
    SSF_ASSERT(SSFSNTPCGetState() == SSF_SNTPC_STATE_WAIT_START);
    SSFSNTPCStop();
    SSF_ASSERT(_SSFSNTPCUTView->isStarted == false);
    _SSFSNTPCUTDrain();
    SSF_ASSERT(SSFSNTPCGetState() == SSF_SNTPC_STATE_STOPPED);
    SSF_ASSERT(_utEventCount[SSF_SNTPC_EVENT_STOPPED] == 1u);

    /* Start then Stop before either is handled still ends STOPPED, reported once */
    SSF_ASSERT(SSFSNTPCStart(&opts));
    SSFSNTPCStop();
    _SSFSNTPCUTDrain();
    SSF_ASSERT(SSFSNTPCGetState() == SSF_SNTPC_STATE_STOPPED);
    SSF_ASSERT(_utEventCount[SSF_SNTPC_EVENT_STOPPED] == 2u);
    SSF_ASSERT(_utTimeCount == 0);

    /* DeInit in STOPPED; Init again; no event callback means no reports */
    SSFSNTPCDeInit();
    SSF_ASSERT(_SSFSNTPCUTView->magic == 0);
    SSFSNTPCInit(&_utTransport, _SSFSNTPCUTTimeFn, &_utTimeCtx, NULL, NULL);
    SSF_ASSERT(SSFSNTPCStart(&opts));
    _SSFSNTPCUTDrain();
    SSFSNTPCStop();
    _SSFSNTPCUTDrain();
    SSF_ASSERT(SSFSNTPCGetState() == SSF_SNTPC_STATE_STOPPED);
    SSF_ASSERT(_utEventCount[SSF_SNTPC_EVENT_STOPPED] == 2u);
    SSFSNTPCDeInit();
}

/* --------------------------------------------------------------------------------------------- */
/* Reply fields; _SSFSNTPCUTReplyEncode() writes them in wire order.                             */
/* --------------------------------------------------------------------------------------------- */
#define SSF_SNTPC_UT_NONCE     (0x0123456789abcdefull)
#if SSF_SNTPC_CONFIG_ERA_PIVOT_UNIX <= 1780272000ull
#define SSF_SNTPC_UT_T2        (0xedc74a0000000000ull)   /* 2026-06-01 00:00:00 UTC */
#define SSF_SNTPC_UT_T2_SYS    (1780272000000ull)
#else
#define SSF_SNTPC_UT_T2        (0x0100000000000000ull)   /* 2036-08-19 04:48:32 UTC, in era 1 */
#define SSF_SNTPC_UT_T2_SYS    (2102755712000ull)
#endif
#define SSF_SNTPC_UT_20MS      (85899346ull)             /* 0.020 s in 32.32, rounds to 20 ms */

/* The root distance limit in ticks */
#define SSF_SNTPC_UT_DIST      \
    (((SSFPortTick_t)SSF_SNTPC_CONFIG_MAX_ROOT_DIST_MS * SSF_TICKS_PER_SEC) / 1000u)

/* Receive tick of the structural tests, sent at 0: 100 ms (uncertainty 40), else 21 ms */
#if SSF_SNTPC_CONFIG_MAX_ROOT_DIST_MS > 40u
#define SSF_SNTPC_UT_T4        (100u)
#else
#define SSF_SNTPC_UT_T4        (21u)
#endif

typedef struct
{
    uint8_t li;
    uint8_t vn;
    uint8_t mode;
    uint8_t stratum;
    int8_t precision;
    uint32_t rootDelay;
    uint32_t rootDisp;
    char refId[4];
    uint64_t ref;
    uint64_t origin;
    uint64_t rx;
    uint64_t tx;
} _SSFSNTPCUTReply_t;

/* --------------------------------------------------------------------------------------------- */
/* Sets r to a valid reply: stratum 2, T2 = SSF_SNTPC_UT_T2, T3 = T2 + 20 ms, our nonce.         */
/* --------------------------------------------------------------------------------------------- */
static void _SSFSNTPCUTReplyInit(_SSFSNTPCUTReply_t *r)
{
    SSF_REQUIRE(r != NULL);

    memset(r, 0, sizeof(*r));
    r->vn = 4u;
    r->mode = 4u;
    r->stratum = 2u;
    r->precision = -20;
    memcpy(r->refId, "GPS", 4);
    r->ref = SSF_SNTPC_UT_T2 - (1ull << 32);
    r->origin = SSF_SNTPC_UT_NONCE;
    r->rx = SSF_SNTPC_UT_T2;
    r->tx = SSF_SNTPC_UT_T2 + SSF_SNTPC_UT_20MS;
}

/* --------------------------------------------------------------------------------------------- */
/* Writes r into buf in wire order (48 bytes).                                                   */
/* --------------------------------------------------------------------------------------------- */
static void _SSFSNTPCUTReplyEncode(const _SSFSNTPCUTReply_t *r, uint8_t buf[SSF_SNTPC_PKT_SIZE])
{
    SSF_REQUIRE(r != NULL);
    SSF_REQUIRE(buf != NULL);

    buf[0] = (uint8_t)((r->li << 6) | ((r->vn & 7u) << 3) | (r->mode & 7u));
    buf[1] = r->stratum;
    buf[2] = 0;
    buf[3] = (uint8_t)r->precision;
    SSF_PUTU32BE(&buf[4], r->rootDelay);
    SSF_PUTU32BE(&buf[8], r->rootDisp);
    memcpy(&buf[12], r->refId, 4);
    SSF_PUTU64BE(&buf[16], r->ref);
    SSF_PUTU64BE(&buf[24], r->origin);
    SSF_PUTU64BE(&buf[32], r->rx);
    SSF_PUTU64BE(&buf[40], r->tx);
}

/* --------------------------------------------------------------------------------------------- */
/* Parses r sent at tick t1 and received at t4; on anything but OK checks *timeOut is untouched. */
/* --------------------------------------------------------------------------------------------- */
static SSFSNTPCReply_t _SSFSNTPCUTParse(const _SSFSNTPCUTReply_t *r, SSFPortTick_t t1,
                                        SSFPortTick_t t4, SSFSNTPCTime_t *timeOut)
{
    uint8_t buf[SSF_SNTPC_PKT_SIZE];
    SSFSNTPCTime_t t;
    SSFSNTPCReply_t res;

    SSF_REQUIRE(r != NULL);

    _SSFSNTPCUTReplyEncode(r, buf);
    memset(&t, 0x5a, sizeof(t));
    res = _SSFSNTPCParseReplyForTest(buf, sizeof(buf), SSF_SNTPC_UT_NONCE, t1, t4, &t);
    SSF_ASSERT((res > SSF_SNTPC_REPLY_MIN) && (res < SSF_SNTPC_REPLY_MAX));
    if (res != SSF_SNTPC_REPLY_OK)
    {
        SSFSNTPCTime_t untouched;

        memset(&untouched, 0x5a, sizeof(untouched));
        SSF_ASSERT(memcmp(&t, &untouched, sizeof(t)) == 0);
    }
    if (timeOut != NULL) memcpy(timeOut, &t, sizeof(t));
    return res;
}

/* --------------------------------------------------------------------------------------------- */
/* T9 the request.                                                                               */
/* --------------------------------------------------------------------------------------------- */
static void _SSFSNTPCUTRequest(void)
{
    static const uint64_t nonces[] = { 1ull, 0x0102030405060708ull, UINT64_MAX };
    uint8_t req[SSF_SNTPC_PKT_SIZE + 1u];
    uint8_t exp[SSF_SNTPC_PKT_SIZE];
    uint32_t i;

    for (i = 0; i < (sizeof(nonces) / sizeof(nonces[0])); i++)
    {
        memset(req, 0xa5, sizeof(req));
        memset(exp, 0, sizeof(exp));
        exp[0] = 0x23u;
        SSF_PUTU64BE(&exp[40], nonces[i]);
        _SSFSNTPCBuildRequestForTest(req, nonces[i]);
        SSF_ASSERT(memcmp(req, exp, sizeof(exp)) == 0);
        SSF_ASSERT(req[SSF_SNTPC_PKT_SIZE] == 0xa5u);
    }
    SSF_ASSERT(req[40] == 0xffu);
    SSF_ASSERT_TEST(_SSFSNTPCBuildRequestForTest(req, 0));
    SSF_ASSERT_TEST(_SSFSNTPCBuildRequestForTest(NULL, 1u));
}

/* --------------------------------------------------------------------------------------------- */
/* T10 C2 and T20 reads stay within len.                                                         */
/* --------------------------------------------------------------------------------------------- */
static void _SSFSNTPCUTLength(void)
{
    static const size_t lens[] = { 0, 1, 47, 48, 49, 68, 1024 };
    _SSFSNTPCUTReply_t r;
    uint8_t wire[SSF_SNTPC_PKT_SIZE];
    SSFSNTPCTime_t t;
    uint8_t *heap;
    uint32_t i;
    SSFSNTPCReply_t res;

    _SSFSNTPCUTReplyInit(&r);
    _SSFSNTPCUTReplyEncode(&r, wire);
    for (i = 0; i < (sizeof(lens) / sizeof(lens[0])); i++)
    {
        /* Exactly lens[i] bytes on the heap, so ASan sees any read past them */
        heap = (uint8_t *)malloc(lens[i] + ((lens[i] == 0) ? 1u : 0u));
        SSF_ASSERT(heap != NULL);
        if (lens[i] > 0) memset(heap, 0xee, lens[i]);
        memcpy(heap, wire, (lens[i] < sizeof(wire)) ? lens[i] : sizeof(wire));
        res = _SSFSNTPCParseReplyForTest(heap, lens[i], SSF_SNTPC_UT_NONCE, 0, SSF_SNTPC_UT_T4, &t);
        if (lens[i] < SSF_SNTPC_PKT_SIZE) SSF_ASSERT(res == SSF_SNTPC_REPLY_BAD_LENGTH);
        else SSF_ASSERT(res == SSF_SNTPC_REPLY_OK);
        free(heap);
    }

    /* Contracts */
    SSF_ASSERT_TEST((void)_SSFSNTPCParseReplyForTest(NULL, 48u, 1u, 0, 1u, &t));
    SSF_ASSERT_TEST((void)_SSFSNTPCParseReplyForTest(wire, 48u, 1u, 0, 1u, NULL));
    SSF_ASSERT_TEST((void)_SSFSNTPCParseReplyForTest(wire, 48u, 1u, 2u, 1u, &t));
    SSF_ASSERT_TEST((void)_SSFSNTPCParseReplyForTest(wire, 48u, 1u, 0, 0x4000000000000000ull,
                                                     &t));
}

/* --------------------------------------------------------------------------------------------- */
/* T11 C3, T12 C4, T13 C5, T14 C6.                                                               */
/* --------------------------------------------------------------------------------------------- */
static void _SSFSNTPCUTHeader(void)
{
    static const struct
    {
        const char *code;
        SSFSNTPCReply_t res;
    } kods[] =
    {
        { "DENY", SSF_SNTPC_REPLY_KOD_DENY }, { "RSTR", SSF_SNTPC_REPLY_KOD_RSTR },
        { "RATE", SSF_SNTPC_REPLY_KOD_RATE }, { "INIT", SSF_SNTPC_REPLY_KOD_OTHER },
        { "\0\0\0\0", SSF_SNTPC_REPLY_KOD_OTHER }, { "deny", SSF_SNTPC_REPLY_KOD_OTHER },
        { "DENZ", SSF_SNTPC_REPLY_KOD_OTHER },
    };
    _SSFSNTPCUTReply_t r;
    SSFSNTPCTime_t t;
    uint8_t v;
    uint32_t i;

    /* C3: only mode 4; only VN 3 and 4 */
    for (v = 0; v < 8u; v++)
    {
        _SSFSNTPCUTReplyInit(&r);
        r.mode = v;
        SSF_ASSERT(_SSFSNTPCUTParse(&r, 0, SSF_SNTPC_UT_T4, NULL) ==
                   ((v == 4u) ? SSF_SNTPC_REPLY_OK : SSF_SNTPC_REPLY_BAD_HEADER));
        _SSFSNTPCUTReplyInit(&r);
        r.vn = v;
        SSF_ASSERT(_SSFSNTPCUTParse(&r, 0, SSF_SNTPC_UT_T4, NULL) ==
                   (((v == 3u) || (v == 4u)) ? SSF_SNTPC_REPLY_OK : SSF_SNTPC_REPLY_BAD_HEADER));
    }

    /* C4: any one origin bit wrong, also on a KoD */
    for (i = 0; i < 64u; i++)
    {
        _SSFSNTPCUTReplyInit(&r);
        r.origin ^= (1ull << i);
        SSF_ASSERT(_SSFSNTPCUTParse(&r, 0, SSF_SNTPC_UT_T4, NULL) == SSF_SNTPC_REPLY_BAD_ORIGIN);
        r.stratum = 0;
        memcpy(r.refId, "DENY", 4);
        SSF_ASSERT(_SSFSNTPCUTParse(&r, 0, SSF_SNTPC_UT_T4, NULL) == SSF_SNTPC_REPLY_BAD_ORIGIN);
    }

    /* C5: kiss codes, matched exactly; a KoD with LI 3 and zero timestamps is still a KoD */
    for (i = 0; i < (sizeof(kods) / sizeof(kods[0])); i++)
    {
        _SSFSNTPCUTReplyInit(&r);
        r.stratum = 0;
        memcpy(r.refId, kods[i].code, 4);
        SSF_ASSERT(_SSFSNTPCUTParse(&r, 0, SSF_SNTPC_UT_T4, NULL) == kods[i].res);
        r.li = 3u;
        r.rx = 0;
        r.tx = 0;
        r.rootDelay = UINT32_MAX;
        SSF_ASSERT(_SSFSNTPCUTParse(&r, 0, SSF_SNTPC_UT_T4, NULL) == kods[i].res);
    }

    /* C6: unsynchronized */
    _SSFSNTPCUTReplyInit(&r);
    r.stratum = 16u;
    SSF_ASSERT(_SSFSNTPCUTParse(&r, 0, SSF_SNTPC_UT_T4, NULL) == SSF_SNTPC_REPLY_BAD_UNSYNC);
    r.stratum = 17u;
    SSF_ASSERT(_SSFSNTPCUTParse(&r, 0, SSF_SNTPC_UT_T4, NULL) == SSF_SNTPC_REPLY_BAD_UNSYNC);
    r.stratum = 255u;
    SSF_ASSERT(_SSFSNTPCUTParse(&r, 0, SSF_SNTPC_UT_T4, NULL) == SSF_SNTPC_REPLY_BAD_UNSYNC);
    _SSFSNTPCUTReplyInit(&r);
    r.li = 3u;
    SSF_ASSERT(_SSFSNTPCUTParse(&r, 0, SSF_SNTPC_UT_T4, NULL) == SSF_SNTPC_REPLY_BAD_UNSYNC);
    for (v = 0; v < 3u; v++)
    {
        r.li = v;
        r.stratum = (uint8_t)((v == 0) ? 1u : 15u);
        SSF_ASSERT(_SSFSNTPCUTParse(&r, 0, SSF_SNTPC_UT_T4, &t) == SSF_SNTPC_REPLY_OK);
        SSF_ASSERT((t.leap == v) && (t.stratum == r.stratum));
    }
}

/* --------------------------------------------------------------------------------------------- */
/* T15 C7 / U13, T16 time math, T17 C9 / U12, T18 C8 / U14.                                      */
/* --------------------------------------------------------------------------------------------- */
static void _SSFSNTPCUTMath(void)
{
    _SSFSNTPCUTReply_t r;
    SSFSNTPCTime_t t;
    SSFPortTick_t t3Sys = SSF_SNTPC_UT_T2_SYS + 20u;

#if SSF_SNTPC_CONFIG_MAX_ROOT_DIST_MS >= 167u
    /* C7 and U13; and the time math below, whose uncertainties reach 167 ms */
    _SSFSNTPCUTReplyInit(&r);
    r.rx = 0;
    SSF_ASSERT(_SSFSNTPCUTParse(&r, 0, 100u, NULL) == SSF_SNTPC_REPLY_BAD_TIMESTAMP);
    _SSFSNTPCUTReplyInit(&r);
    r.tx = 0;
    SSF_ASSERT(_SSFSNTPCUTParse(&r, 0, 100u, NULL) == SSF_SNTPC_REPLY_BAD_TIMESTAMP);
    _SSFSNTPCUTReplyInit(&r);
    r.tx = r.rx - 1u;
    SSF_ASSERT(_SSFSNTPCUTParse(&r, 0, 100u, NULL) == SSF_SNTPC_REPLY_BAD_TIMESTAMP);
    r.tx = r.rx;
    SSF_ASSERT(_SSFSNTPCUTParse(&r, 0, 100u, &t) == SSF_SNTPC_REPLY_OK);
    SSF_ASSERT((t.delay == 100u) && (t.unixSys == (SSF_SNTPC_UT_T2_SYS + 50u)));

    /* Time math: delay 100 - 20 = 80, time T3 + 40, uncertainty 40 + 63 + 63 */
    _SSFSNTPCUTReplyInit(&r);
    r.rootDelay = 8192u;                              /* 125 ms: half is 62.5, rounded up */
    r.rootDisp = 4096u;                               /* 62.5 ms, rounded up */
    SSF_ASSERT(_SSFSNTPCUTParse(&r, 1000u, 1100u, &t) == SSF_SNTPC_REPLY_OK);
    SSF_ASSERT(t.delay == 80u);
    SSF_ASSERT(t.unixSys == (t3Sys + 40u));
    SSF_ASSERT(t.localTick == 1100u);
    SSF_ASSERT(t.uncertainty == 166u);
    SSF_ASSERT((t.stratum == 2u) && (t.leap == 0) && (t.serverIndex == 0));
    SSF_ASSERT(memcmp(t.refId, "GPS", 4) == 0);

    /* Odd delay: the time rounds down, the uncertainty up */
    SSF_ASSERT(_SSFSNTPCUTParse(&r, 1000u, 1101u, &t) == SSF_SNTPC_REPLY_OK);
    SSF_ASSERT((t.delay == 81u) && (t.unixSys == (t3Sys + 40u)) && (t.uncertainty == 167u));
#else
    (void)t3Sys;
#endif

    /* C9 / U12: precision -20 => tolerance 1 + 1 tick; delay -2 passes */
    _SSFSNTPCUTReplyInit(&r);
    SSF_ASSERT(_SSFSNTPCUTParse(&r, 0, 18u, &t) == SSF_SNTPC_REPLY_OK);
    SSF_ASSERT((t.delay == 0) && (t.unixSys == t3Sys) && (t.uncertainty == 0));
    SSF_ASSERT(_SSFSNTPCUTParse(&r, 0, 17u, NULL) == SSF_SNTPC_REPLY_BAD_DELAY);
    /* precision -6 => 1 + ceil(15.625); delay -17 passes */
    r.precision = -6;
    SSF_ASSERT(_SSFSNTPCUTParse(&r, 0, 3u, NULL) == SSF_SNTPC_REPLY_OK);
    SSF_ASSERT(_SSFSNTPCUTParse(&r, 0, 2u, NULL) == SSF_SNTPC_REPLY_BAD_DELAY);
    /* precision -128 => 1 + 1; 0 => 1 + 1000; above 0 capped at 0 */
    r.precision = -128;
    SSF_ASSERT(_SSFSNTPCUTParse(&r, 0, 18u, NULL) == SSF_SNTPC_REPLY_OK);
    SSF_ASSERT(_SSFSNTPCUTParse(&r, 0, 17u, NULL) == SSF_SNTPC_REPLY_BAD_DELAY);
    /* Server interval 2 s, precision 0: delay -1001 passes */
    r.tx = r.rx + (2ull << 32);
    r.precision = 0;
    SSF_ASSERT(_SSFSNTPCUTParse(&r, 0, 999u, NULL) == SSF_SNTPC_REPLY_OK);
    SSF_ASSERT(_SSFSNTPCUTParse(&r, 0, 998u, NULL) == SSF_SNTPC_REPLY_BAD_DELAY);
    r.precision = 127;
    SSF_ASSERT(_SSFSNTPCUTParse(&r, 0, 999u, NULL) == SSF_SNTPC_REPLY_OK);
    SSF_ASSERT(_SSFSNTPCUTParse(&r, 0, 998u, NULL) == SSF_SNTPC_REPLY_BAD_DELAY);
    /* A huge server interval is refused without overflow */
    r.tx = r.rx + 0x7fffffff00000000ull;
    SSF_ASSERT(_SSFSNTPCUTParse(&r, 0, 100u, NULL) == SSF_SNTPC_REPLY_BAD_DELAY);
    /* ... and a huge local interval gives a huge delay, refused by C8 without overflow */
    SSF_ASSERT(_SSFSNTPCUTParse(&r, 0, 0x3fffffffffffffffull, NULL) ==
               SSF_SNTPC_REPLY_BAD_DISTANCE);

    /* C8: 40 + ceil(rootDisp / 65.536) of limit L passes, 1 more fails; under 40, none passes */
    _SSFSNTPCUTReplyInit(&r);
#if SSF_SNTPC_CONFIG_MAX_ROOT_DIST_MS >= 40u
    r.rootDisp = (uint32_t)((((uint64_t)SSF_SNTPC_CONFIG_MAX_ROOT_DIST_MS - 40u) * 65536u) /
                            1000u);
    SSF_ASSERT(_SSFSNTPCUTParse(&r, 0, 100u, &t) == SSF_SNTPC_REPLY_OK);
    SSF_ASSERT(t.uncertainty == SSF_SNTPC_UT_DIST);
    r.rootDisp++;
#endif
    SSF_ASSERT(_SSFSNTPCUTParse(&r, 0, 100u, NULL) == SSF_SNTPC_REPLY_BAD_DISTANCE);
    /* C8 at any L, delay alone: round trip 20 + 2L gives uncertainty L, passes; 1 more fails */
    _SSFSNTPCUTReplyInit(&r);
    SSF_ASSERT(_SSFSNTPCUTParse(&r, 0, 20u + (2u * SSF_SNTPC_UT_DIST), &t) ==
               SSF_SNTPC_REPLY_OK);
    SSF_ASSERT((t.delay == (2u * SSF_SNTPC_UT_DIST)) &&
               (t.uncertainty == SSF_SNTPC_UT_DIST));
    SSF_ASSERT(t.unixSys == (SSF_SNTPC_UT_T2_SYS + 20u + SSF_SNTPC_UT_DIST));
    SSF_ASSERT(_SSFSNTPCUTParse(&r, 0, 21u + (2u * SSF_SNTPC_UT_DIST), NULL) ==
               SSF_SNTPC_REPLY_BAD_DISTANCE);
    /* U14: a "negative" root delay is huge */
    _SSFSNTPCUTReplyInit(&r);
    r.rootDelay = UINT32_MAX;
    SSF_ASSERT(_SSFSNTPCUTParse(&r, 0, 100u, NULL) == SSF_SNTPC_REPLY_BAD_DISTANCE);
    _SSFSNTPCUTReplyInit(&r);
    r.rootDisp = UINT32_MAX;
    SSF_ASSERT(_SSFSNTPCUTParse(&r, 0, 100u, NULL) == SSF_SNTPC_REPLY_BAD_DISTANCE);
}

/* --------------------------------------------------------------------------------------------- */
/* T19 eras and conversions; values computed independently from RFC 5905 section 6.              */
/* --------------------------------------------------------------------------------------------- */
static void _SSFSNTPCUTEra(void)
{
    _SSFSNTPCUTReply_t r;
    SSFSNTPCTime_t t;

#if SSF_SNTPC_CONFIG_ERA_PIVOT_UNIX == 1767225600ull
    SSF_ASSERT(_SSFSNTPCNTPToUnixSysForTest(0xed00378000000000ull) == 1767225600000ull);
    SSF_ASSERT(_SSFSNTPCNTPToUnixSysForTest(0xed00377f00000000ull) == 6062192895000ull);
    SSF_ASSERT(_SSFSNTPCNTPToUnixSysForTest(0) == 2085978496000ull);
    SSF_ASSERT(_SSFSNTPCNTPToUnixSysForTest(0xffffffff00000000ull) == 2085978495000ull);
    SSF_ASSERT(_SSFSNTPCNTPToUnixSysForTest(0xed00378080000000ull) == 1767225600500ull);
    SSF_ASSERT(_SSFSNTPCNTPToUnixSysForTest(0xed003780ffffffffull) == 1767225601000ull);
    SSF_ASSERT(_SSFSNTPCNTPToUnixSysForTest(0x10000000ull) == 2085978496063ull);
    SSF_ASSERT(_SSFSNTPCNTPToUnixSysForTest(SSF_SNTPC_UT_T2 + SSF_SNTPC_UT_20MS) ==
               (SSF_SNTPC_UT_T2_SYS + 20u));
#endif
    SSF_ASSERT(_SSFSNTPCNTPToUnixSysForTest(SSF_SNTPC_UT_T2) == SSF_SNTPC_UT_T2_SYS);
    SSF_ASSERT(_SSFSNTPCNTPToUnixSysForTest(SSF_SNTPC_UT_T2 + 1u) == SSF_SNTPC_UT_T2_SYS);

    /* A clock before the pivot, or half an era past it, is refused (RFC 8633 5.2) */
    {
        const uint64_t pivot = SSF_SNTPC_CONFIG_ERA_PIVOT_UNIX + 2208988800ull;
        const struct { uint64_t sec; bool isOK; } c[] =
        {
            { pivot, true }, { pivot + 0x7fffffffull, true }, { pivot + 0x80000000ull, false },
            { pivot + 0xffffffffull, false }, { pivot - 1u, false },
            { pivot - (6u * 366u * 86400u), false }
        };
        uint32_t i;

        for (i = 0; i < (sizeof(c) / sizeof(c[0])); i++)
        {
            _SSFSNTPCUTReplyInit(&r);
            r.rx = (c[i].sec << 32) | 1u;                        /* Never 0, which is unset */
            r.tx = r.rx;
            SSF_ASSERT(_SSFSNTPCUTParse(&r, 0, 0, &t) ==
                       (c[i].isOK ? SSF_SNTPC_REPLY_OK : SSF_SNTPC_REPLY_BAD_TIMESTAMP));
        }
    }

    /* T2 and T3 straddle the 2036 wrap: delay 75, time T3 + 37, uncertainty 38 */
    _SSFSNTPCUTReplyInit(&r);
    r.rx = 0xfffffffff0000000ull;
    r.tx = 0x0000000010000000ull;
#if SSF_SNTPC_CONFIG_MAX_ROOT_DIST_MS >= 38u
    SSF_ASSERT(_SSFSNTPCUTParse(&r, 0, 200u, &t) == SSF_SNTPC_REPLY_OK);
    SSF_ASSERT(t.delay == 75u);
    SSF_ASSERT(t.unixSys == (_SSFSNTPCNTPToUnixSysForTest(r.tx) + 37u));
#else
    SSF_ASSERT(_SSFSNTPCUTParse(&r, 0, 200u, &t) == SSF_SNTPC_REPLY_BAD_DISTANCE);
#endif
}

/* --------------------------------------------------------------------------------------------- */
/* Sets r to a valid reply to the last request sent: T2 = T3, so delay = T4 - T1 >= 0.           */
/* --------------------------------------------------------------------------------------------- */
static void _SSFSNTPCUTReplyForSent(_SSFSNTPCUTReply_t *r)
{
    SSF_REQUIRE(r != NULL);

    SSF_ASSERT(_utFake.sentLen == SSF_SNTPC_PKT_SIZE);
    _SSFSNTPCUTReplyInit(r);
    r->origin = SSF_GETU64BE(&_utFake.sent[40]);
    r->tx = r->rx;
}

/* --------------------------------------------------------------------------------------------- */
/* Queues r, cut to len bytes, as the next datagram recv() returns.                              */
/* --------------------------------------------------------------------------------------------- */
static void _SSFSNTPCUTQueue(const _SSFSNTPCUTReply_t *r, size_t len)
{
    _SSFSNTPCUTRecv_t *q;

    SSF_REQUIRE(r != NULL);
    SSF_REQUIRE(len <= SSF_SNTPC_PKT_SIZE);

    SSF_ASSERT(_utFake.recvLen < SSF_SNTPC_UT_SCRIPT_MAX);
    q = &_utFake.recv[_utFake.recvLen++];
    memset(q, 0, sizeof(*q));
    q->res = SSF_NET_IO_SUCCESS;
    _SSFSNTPCUTReplyEncode(r, q->data);
    q->len = len;
}

/* --------------------------------------------------------------------------------------------- */
/* Queues a valid reply to the last request sent (the fake's auto reply).                        */
/* --------------------------------------------------------------------------------------------- */
static void _SSFSNTPCUTQueueReply(void)
{
    _SSFSNTPCUTReply_t r;

    _SSFSNTPCUTReplyForSent(&r);
    _SSFSNTPCUTQueue(&r, SSF_SNTPC_PKT_SIZE);
    _utFake.recv[_utFake.recvLen - 1u].isNoLatency = true;
}

/* --------------------------------------------------------------------------------------------- */
/* Runs the app loop once: the machine, then the pump.                                           */
/* --------------------------------------------------------------------------------------------- */
static void _SSFSNTPCUTStep(void)
{
    (void)SSFSMTask(NULL);
    (void)SSFSNTPCTask(NULL);
}

/* --------------------------------------------------------------------------------------------- */
/* Runs the app loop until the client is in state; fails the test after a second.                */
/* --------------------------------------------------------------------------------------------- */
static void _SSFSNTPCUTRunUntil(SSFSNTPCState_t state)
{
    SSFPortTick_t end = SSFPortGetTick64() + SSF_TICKS_PER_SEC;

    SSF_REQUIRE((state > SSF_SNTPC_STATE_MIN) && (state < SSF_SNTPC_STATE_MAX));

    for (_SSFSNTPCUTStep(); SSFSNTPCGetState() != state; _SSFSNTPCUTStep())
    { SSF_ASSERT(SSFPortGetTick64() < end); }
}

/* --------------------------------------------------------------------------------------------- */
/* Fills opts for one server (IPv4, port 1123) that starts at once: start delay 0..1 tick.       */
/* --------------------------------------------------------------------------------------------- */
static void _SSFSNTPCUTFastOpts(SSFSNTPCOpts_t *opts, SSFSNTPCServer_t *servers)
{
    SSF_REQUIRE(opts != NULL);
    SSF_REQUIRE(servers != NULL);

    _SSFSNTPCUTOpts(opts, servers, 1);
    servers[0].host = SSF_SNTPC_UT_IPV4;
    servers[0].port = 1123u;
    opts->startJitterMax = 1u;
}

/* --------------------------------------------------------------------------------------------- */
/* Stops the client, runs the machine, and checks STOPPED with the transport closed.             */
/* --------------------------------------------------------------------------------------------- */
static void _SSFSNTPCUTStopAll(void)
{
    if (_SSFSNTPCUTView->isStarted) SSFSNTPCStop();
    _SSFSNTPCUTDrain();
    SSF_ASSERT(SSFSNTPCGetState() == SSF_SNTPC_STATE_STOPPED);
    SSF_ASSERT(_utFake.isOpen == false);
}

/* --------------------------------------------------------------------------------------------- */
/* Asserts the interval of the last wait started is base ticks less up to 10%.                   */
/* --------------------------------------------------------------------------------------------- */
static void _SSFSNTPCUTWaitNear(SSFPortTick_t base)
{
    SSF_ASSERT(_ssfsntpcUTLastWait >= (base - (base / 10u)));
    SSF_ASSERT(_ssfsntpcUTLastWait <= base);
}

/* --------------------------------------------------------------------------------------------- */
/* T29: what a callback may and may not call; then it stops the client.                          */
/* --------------------------------------------------------------------------------------------- */
static void _SSFSNTPCUTInCallback(void)
{
    SSFSNTPCOpts_t opts;
    SSFSNTPCServer_t servers[1];

    _SSFSNTPCUTFastOpts(&opts, servers);
    _utCbState = SSFSNTPCGetState();
    SSF_ASSERT_TEST((void)SSFSNTPCTask(NULL));
    SSF_ASSERT_TEST(SSFSNTPCDeInit());
    SSF_ASSERT_TEST((void)SSFSNTPCStart(&opts));
    /* A failed query may report more than one event in a row; the first one stops */
    if (_SSFSNTPCUTView->isStarted) SSFSNTPCStop();
    SSF_ASSERT_TEST(SSFSNTPCStop());
}

/* --------------------------------------------------------------------------------------------- */
/* T21 the start delay.                                                                          */
/* --------------------------------------------------------------------------------------------- */
static void _SSFSNTPCUTStartDelay(void)
{
    SSFSNTPCOpts_t opts;
    SSFSNTPCServer_t servers[1];
    bool seen[4] = { false, false, false, false };
    uint32_t i;

    _SSFSNTPCUTFakeReset();
    _SSFSNTPCUTInit();
    _SSFSNTPCUTFastOpts(&opts, servers);
    opts.startJitterMax = 3u;
    for (i = 0; i < 400u; i++)
    {
        _ssfsntpcUTLastWait = UINT64_MAX;
        SSF_ASSERT(SSFSNTPCStart(&opts));
        _SSFSNTPCUTDrain();
        SSF_ASSERT(_ssfsntpcUTLastWait <= 3u);
        seen[_ssfsntpcUTLastWait] = true;
        _SSFSNTPCUTStopAll();
    }
    SSF_ASSERT(seen[0] && seen[1] && seen[2] && seen[3]);

    /* The largest limit: any 64-bit delay (the range has no + 1) */
    opts.startJitterMax = UINT64_MAX;
    SSF_ASSERT(SSFSNTPCStart(&opts));
    _SSFSNTPCUTDrain();
    SSF_ASSERT(SSFSNTPCGetState() == SSF_SNTPC_STATE_WAIT_START);
    _SSFSNTPCUTStopAll();

    /* The delay runs on real ticks into OPENING */
    _SSFSNTPCUTFakeReset();
    opts.startJitterMax = 2u;
    SSF_ASSERT(SSFSNTPCStart(&opts));
    _SSFSNTPCUTRunUntil(SSF_SNTPC_STATE_OPENING);
    SSF_ASSERT(_utFake.openCount == 1u);
    _SSFSNTPCUTStopAll();
    SSF_ASSERT(_utFake.closeCount == 1u);
    SSFSNTPCDeInit();
}

/* --------------------------------------------------------------------------------------------- */
/* T22 one successful query, T23 the pump's next timeout and return.                             */
/* --------------------------------------------------------------------------------------------- */
static void _SSFSNTPCUTQuery(void)
{
    SSFSNTPCOpts_t opts;
    SSFSNTPCServer_t servers[1];
    SSFPortTick_t next;
    SSFPortTick_t before;
    uint8_t zeros[39];
    uint32_t i;

    /* T22 */
    _SSFSNTPCUTFakeReset();
    _SSFSNTPCUTResetCounts();
    _utFake.pollOpen[0] = SSF_NET_IO_WANT_READ;
    _utFake.pollOpen[1] = SSF_NET_IO_WANT_WRITE;
    _utFake.pollOpen[2] = SSF_NET_IO_SUCCESS;
    _utFake.pollOpenLen = 3u;
    _utFake.isAutoReply = true;
    _SSFSNTPCUTInit();
    _SSFSNTPCUTFastOpts(&opts, servers);
    before = SSFPortGetTick64();
    SSF_ASSERT(SSFSNTPCStart(&opts));
    _SSFSNTPCUTRunUntil(SSF_SNTPC_STATE_WAIT_POLL);
    SSF_ASSERT(_utFake.openCount == 1u);
    SSF_ASSERT(strcmp(_utFake.host, SSF_SNTPC_UT_IPV4) == 0);
    SSF_ASSERT(_utFake.port == 1123u);
    SSF_ASSERT(_utFake.pollOpenCount == 3u);
    SSF_ASSERT((_utFake.sendCount == 1u) && (_utFake.sentLen == SSF_SNTPC_PKT_SIZE));
    memset(zeros, 0, sizeof(zeros));
    SSF_ASSERT((_utFake.sent[0] == 0x23u) && (memcmp(&_utFake.sent[1], zeros, 39u) == 0));
    SSF_ASSERT(SSF_GETU64BE(&_utFake.sent[40]) != 0);
    SSF_ASSERT(_utTimeCount == 1u);
    SSF_ASSERT(_utLastTime.serverIndex == 0);
    SSF_ASSERT(_utLastTime.localTick >= before);
    SSF_ASSERT(_utLastTime.localTick <= SSFPortGetTick64());
    SSF_ASSERT(_utLastTime.unixSys ==
               (_SSFSNTPCNTPToUnixSysForTest(_utFake.lastTx) + (_utLastTime.delay / 2u)));
    SSF_ASSERT(_utLastTime.stratum == 2u);
    SSF_ASSERT((_utFake.closeCount == 1u) && (_utFake.isOpen == false));
    _SSFSNTPCUTWaitNear(SSF_SNTPC_POLL_SEC_DEFAULT * SSF_TICKS_PER_SEC);
    SSF_ASSERT(_utEventCount[SSF_SNTPC_EVENT_SERVER_NO_REPLY] == 0);

    /* T23: nothing to pump while waiting to poll */
    next = SSF_MAX_NEXT_TIMEOUT;
    SSF_ASSERT(SSFSNTPCTask(&next) == false);
    SSF_ASSERT(next == SSF_MAX_NEXT_TIMEOUT);
    _SSFSNTPCUTStopAll();

    /* T23: while opening, lowered to the poll ticks, never raised; posting returns true */
    _SSFSNTPCUTFakeReset();
    SSF_ASSERT(SSFSNTPCStart(&opts));
    _SSFSNTPCUTRunUntil(SSF_SNTPC_STATE_OPENING);
    next = SSF_MAX_NEXT_TIMEOUT;
    SSF_ASSERT(SSFSNTPCTask(&next) == false);
    SSF_ASSERT(next == SSF_SNTPC_CONFIG_IO_POLL_TICKS);
    next = 0;
    SSF_ASSERT(SSFSNTPCTask(&next) == false);
    SSF_ASSERT(next == 0);
    SSF_ASSERT(SSFSNTPCTask(NULL) == false);
    _utFake.pollOpenDefault = SSF_NET_IO_SUCCESS;
    _utFake.sendResult = SSF_NET_IO_WANT_WRITE;
    next = SSF_MAX_NEXT_TIMEOUT;
    SSF_ASSERT(SSFSNTPCTask(&next) == false);
    SSF_ASSERT((next == SSF_SNTPC_CONFIG_IO_POLL_TICKS) && (_utFake.sendCount == 1u));
    /* Sent: SENT posted, then nothing more until it is handled */
    _utFake.sendResult = SSF_NET_IO_SUCCESS;
    SSF_ASSERT(SSFSNTPCTask(NULL));
    SSF_ASSERT(_utFake.sendCount == 2u);
    SSF_ASSERT(SSFSNTPCTask(NULL) == false);
    SSF_ASSERT(_utFake.sendCount == 2u);
    _SSFSNTPCUTRunUntil(SSF_SNTPC_STATE_AWAIT_REPLY);
    next = SSF_MAX_NEXT_TIMEOUT;
    SSF_ASSERT(SSFSNTPCTask(&next) == false);
    SSF_ASSERT(next == SSF_SNTPC_CONFIG_IO_POLL_TICKS);
    /* A reply held 5 ticks: the delay covers the hold, except under a 40 ms limit (none there) */
    before = SSFPortGetTick64();
    while (SSFPortGetTick64() < (before + 5u)) { }
    _SSFSNTPCUTQueueReply();
#if SSF_SNTPC_CONFIG_MAX_ROOT_DIST_MS >= 40u
    _utFake.recv[_utFake.recvLen - 1u].isNoLatency = false;
#endif
    SSF_ASSERT(SSFSNTPCTask(NULL));
    for (i = 0; i < 3u; i++) SSF_ASSERT(SSFSNTPCTask(NULL) == false);
    _SSFSNTPCUTRunUntil(SSF_SNTPC_STATE_WAIT_POLL);
    SSF_ASSERT(_utLastTime.localTick >= (before + 5u));
#if SSF_SNTPC_CONFIG_MAX_ROOT_DIST_MS >= 40u
    SSF_ASSERT(_utLastTime.delay >= 5u);
#endif
    _SSFSNTPCUTStopAll();
    SSFSNTPCDeInit();
}

/* --------------------------------------------------------------------------------------------- */
/* Starts with opts and runs until WAIT_RETRY; asserts one event and closes counted.             */
/* --------------------------------------------------------------------------------------------- */
static void _SSFSNTPCUTFailsWith(const SSFSNTPCOpts_t *opts, SSFSNTPCEvent_t event,
                                 uint32_t closes)
{
    SSF_REQUIRE(opts != NULL);
    SSF_REQUIRE((event > SSF_SNTPC_EVENT_MIN) && (event < SSF_SNTPC_EVENT_MAX));

    _SSFSNTPCUTResetCounts();
    _ssfsntpcUTLastWait = 0;
    SSF_ASSERT(SSFSNTPCStart(opts));
    _SSFSNTPCUTRunUntil(SSF_SNTPC_STATE_WAIT_RETRY);
    SSF_ASSERT(_utEventCount[event] == 1u);
    SSF_ASSERT((_utEventCount[SSF_SNTPC_EVENT_SERVER_NO_REPLY] +
                _utEventCount[SSF_SNTPC_EVENT_SERVER_BAD_REPLY]) == 1u);
    SSF_ASSERT(_utLastEventServer == 0);
    SSF_ASSERT(_utTimeCount == 0);
    SSF_ASSERT((_utFake.closeCount == closes) && (_utFake.isOpen == false));
    _SSFSNTPCUTWaitNear(SSF_TICKS_PER_SEC * 70u);
    _SSFSNTPCUTStopAll();
    _SSFSNTPCUTFakeReset();
}

/* --------------------------------------------------------------------------------------------- */
/* T24 failed queries, T25 datagrams that are not the reply (U17).                               */
/* --------------------------------------------------------------------------------------------- */
static void _SSFSNTPCUTFailures(void)
{
    SSFSNTPCOpts_t opts;
    SSFSNTPCServer_t servers[1];
    _SSFSNTPCUTReply_t r;
    uint32_t i;

    _SSFSNTPCUTFakeReset();
    _SSFSNTPCUTInit();
    _SSFSNTPCUTFastOpts(&opts, servers);
    opts.resolveTimeout = 3u;
    opts.replyTimeout = 3u;

    /* T24: resolve timeout, reply timeout, open() refused, pollOpen / send / recv errors */
    _SSFSNTPCUTFailsWith(&opts, SSF_SNTPC_EVENT_SERVER_NO_REPLY, 1u);
    _utFake.pollOpenDefault = SSF_NET_IO_SUCCESS;
    _SSFSNTPCUTFailsWith(&opts, SSF_SNTPC_EVENT_SERVER_NO_REPLY, 1u);
    _utFake.openResult = false;
    _SSFSNTPCUTFailsWith(&opts, SSF_SNTPC_EVENT_SERVER_NO_REPLY, 0);
    _utFake.pollOpenDefault = SSF_NET_IO_ERROR;
    _SSFSNTPCUTFailsWith(&opts, SSF_SNTPC_EVENT_SERVER_NO_REPLY, 1u);
    _utFake.pollOpenDefault = SSF_NET_IO_CLOSED;
    _SSFSNTPCUTFailsWith(&opts, SSF_SNTPC_EVENT_SERVER_NO_REPLY, 1u);
    _utFake.pollOpenDefault = SSF_NET_IO_SUCCESS;
    _utFake.sendResult = SSF_NET_IO_ERROR;
    _SSFSNTPCUTFailsWith(&opts, SSF_SNTPC_EVENT_SERVER_NO_REPLY, 1u);
    _utFake.pollOpenDefault = SSF_NET_IO_SUCCESS;
    _utFake.recv[0].res = SSF_NET_IO_ERROR;
    _utFake.recvLen = 1u;
    _SSFSNTPCUTFailsWith(&opts, SSF_SNTPC_EVENT_SERVER_NO_REPLY, 1u);

    /* T25: a genuine reply that fails a later check, or a KoD, is a bad reply (U16) */
    opts.replyTimeout = SSF_TICKS_PER_SEC * 10u;
    for (i = 0; i < 2u; i++)
    {
        _utFake.pollOpenDefault = SSF_NET_IO_SUCCESS;
        _SSFSNTPCUTResetCounts();
        SSF_ASSERT(SSFSNTPCStart(&opts));
        _SSFSNTPCUTRunUntil(SSF_SNTPC_STATE_AWAIT_REPLY);
        _SSFSNTPCUTReplyForSent(&r);
        /* Unsynchronized, then a kiss code other than DENY / RSTR / RATE (those are T33, T34) */
        if (i == 0) { r.stratum = 16u; }
        else
        {
            r.stratum = 0;
            memcpy(r.refId, "INIT", 4);
        }
        _SSFSNTPCUTQueue(&r, SSF_SNTPC_PKT_SIZE);
        _SSFSNTPCUTRunUntil(SSF_SNTPC_STATE_WAIT_RETRY);
        SSF_ASSERT(_utEventCount[SSF_SNTPC_EVENT_SERVER_BAD_REPLY] == 1u);
        SSF_ASSERT((_utTimeCount == 0) && (_utFake.closeCount == 1u));
        _SSFSNTPCUTStopAll();
        _SSFSNTPCUTFakeReset();
    }

    /* T25 / U17: short, wrong nonce, not a server reply: discarded, at most 4 per call */
    _utFake.pollOpenDefault = SSF_NET_IO_SUCCESS;
    _SSFSNTPCUTResetCounts();
    SSF_ASSERT(SSFSNTPCStart(&opts));
    _SSFSNTPCUTRunUntil(SSF_SNTPC_STATE_AWAIT_REPLY);
    _SSFSNTPCUTReplyForSent(&r);
    _SSFSNTPCUTQueue(&r, SSF_SNTPC_PKT_SIZE - 1u);
    r.origin ^= 1u;
    _SSFSNTPCUTQueue(&r, SSF_SNTPC_PKT_SIZE);
    r.origin ^= 1u;
    r.mode = 3u;
    _SSFSNTPCUTQueue(&r, SSF_SNTPC_PKT_SIZE);
    r.vn = 2u;
    _SSFSNTPCUTQueue(&r, SSF_SNTPC_PKT_SIZE);
    _SSFSNTPCUTQueue(&r, 1u);
    _SSFSNTPCUTReplyForSent(&r);
    _SSFSNTPCUTQueue(&r, SSF_SNTPC_PKT_SIZE);
    /* Four junk datagrams read by one call, then the fifth and the reply */
    i = _utFake.recvCount;
    SSF_ASSERT(SSFSNTPCTask(NULL));
    SSF_ASSERT((_utFake.recvCount == (i + 4u)) && (_utFake.recvLen == 2u));
    _SSFSNTPCUTDrain();
    SSF_ASSERT(SSFSNTPCGetState() == SSF_SNTPC_STATE_AWAIT_REPLY);
    SSF_ASSERT(SSFSNTPCTask(NULL));
    SSF_ASSERT(_utFake.recvLen == 0);
    _SSFSNTPCUTRunUntil(SSF_SNTPC_STATE_WAIT_POLL);
    SSF_ASSERT(_utTimeCount == 1u);
    SSF_ASSERT((_utEventCount[SSF_SNTPC_EVENT_SERVER_BAD_REPLY] +
                _utEventCount[SSF_SNTPC_EVENT_SERVER_NO_REPLY]) == 0);
    _SSFSNTPCUTStopAll();
    SSFSNTPCDeInit();
}

/* --------------------------------------------------------------------------------------------- */
/* T26 the waits lead to the next query, T27 the poll wait's range.                              */
/* --------------------------------------------------------------------------------------------- */
static void _SSFSNTPCUTWaits(void)
{
    static const uint32_t polls[] = { SSF_SNTPC_POLL_SEC_MIN, SSF_SNTPC_POLL_SEC_DEFAULT,
                                      SSF_SNTPC_POLL_SEC_MAX };
    SSFSNTPCOpts_t opts;
    SSFSNTPCServer_t servers[1];
    uint64_t nonce;
    SSFPortTick_t w;
    SSFPortTick_t p;
    bool isLow;
    bool isHigh;
    uint32_t i;
    uint32_t j;

    /* T26: WAIT_POLL -> a new query with a new nonce; WAIT_RETRY -> the same server again */
    _SSFSNTPCUTFakeReset();
    _SSFSNTPCUTResetCounts();
    _utFake.pollOpenDefault = SSF_NET_IO_SUCCESS;
    _utFake.isAutoReply = true;
    _SSFSNTPCUTInit();
    _SSFSNTPCUTFastOpts(&opts, servers);
    opts.pollSec = SSF_SNTPC_POLL_SEC_MIN;
    SSF_ASSERT(SSFSNTPCStart(&opts));
    _SSFSNTPCUTRunUntil(SSF_SNTPC_STATE_WAIT_POLL);
    _SSFSNTPCUTWaitNear(SSF_SNTPC_POLL_SEC_MIN * SSF_TICKS_PER_SEC);
    nonce = SSF_GETU64BE(&_utFake.sent[40]);
    SSFSMPutEvent(SSF_SM_SNTPC, SSF_SM_EVENT_SNTPC_TO_WAIT);
    _SSFSNTPCUTDrain();
    SSF_ASSERT(_utFake.openCount == 2u);
    _SSFSNTPCUTRunUntil(SSF_SNTPC_STATE_WAIT_POLL);
    SSF_ASSERT((_utTimeCount == 2u) && (_utFake.closeCount == 2u));
    SSF_ASSERT(SSF_GETU64BE(&_utFake.sent[40]) != nonce);
    _utFake.isAutoReply = false;
    _utFake.openResult = false;
    SSFSMPutEvent(SSF_SM_SNTPC, SSF_SM_EVENT_SNTPC_TO_WAIT);
    _SSFSNTPCUTRunUntil(SSF_SNTPC_STATE_WAIT_RETRY);
    SSF_ASSERT(_utFake.openCount == 3u);
    /* Retry waits double up to pollSec (M04) and are jittered: not all the same at the cap */
    p = SSF_TICKS_PER_SEC * 70u;
    w = 0;
    isLow = false;
    for (i = 0; i < 20u; i++)
    {
        SSFSMPutEvent(SSF_SM_SNTPC, SSF_SM_EVENT_SNTPC_TO_WAIT);
        _SSFSNTPCUTDrain();
        _SSFSNTPCUTRunUntil(SSF_SNTPC_STATE_WAIT_RETRY);
        p *= 2u;
        if (p > (SSF_SNTPC_POLL_SEC_MIN * SSF_TICKS_PER_SEC))
        { p = SSF_SNTPC_POLL_SEC_MIN * SSF_TICKS_PER_SEC; }
        _SSFSNTPCUTWaitNear(p);
        /* At the cap? */
        if (p == (SSF_SNTPC_POLL_SEC_MIN * SSF_TICKS_PER_SEC))
        {
            /* Yes, does this wait differ from the last one there? */
            if ((w != 0) && (_ssfsntpcUTLastWait != w))
            {
                /* Yes, jittered */
                isLow = true;
            }
            w = _ssfsntpcUTLastWait;
        }
    }
    SSF_ASSERT(isLow);
    _utFake.openResult = true;
    _utFake.isAutoReply = true;
    SSFSMPutEvent(SSF_SM_SNTPC, SSF_SM_EVENT_SNTPC_TO_WAIT);
    _SSFSNTPCUTRunUntil(SSF_SNTPC_STATE_WAIT_POLL);
    SSF_ASSERT((_utFake.openCount == 24u) && (strcmp(_utFake.host, SSF_SNTPC_UT_IPV4) == 0));
    SSF_ASSERT(_utTimeCount == 3u);
    _SSFSNTPCUTStopAll();
    SSFSNTPCDeInit();

    /* T27: up to 10% less, never more: a day stays a day (RFC 8633 3.7) */
    _SSFSNTPCUTInit();
    for (j = 0; j < (sizeof(polls) / sizeof(polls[0])); j++)
    {
        p = (SSFPortTick_t)polls[j] * SSF_TICKS_PER_SEC;
        isLow = false;
        isHigh = false;
        for (i = 0; i < 1000u; i++)
        {
            w = _SSFSNTPCPollWaitForTest(polls[j]);
            SSF_ASSERT((w >= (p - (p / 10u))) && (w <= p));
            if (w < (p - (p / 20u))) isLow = true;
            else isHigh = true;
        }
        SSF_ASSERT(isLow && isHigh);
    }
    SSFSNTPCDeInit();
}

/* --------------------------------------------------------------------------------------------- */
/* T28 Stop in every started state.                                                              */
/* --------------------------------------------------------------------------------------------- */
static void _SSFSNTPCUTStopEvery(void)
{
    SSFSNTPCOpts_t opts;
    SSFSNTPCServer_t servers[1];
    uint32_t polls;
    uint32_t recvs;

    _SSFSNTPCUTFakeReset();
    _SSFSNTPCUTResetCounts();
    _SSFSNTPCUTInit();
    _SSFSNTPCUTFastOpts(&opts, servers);

    /* WAIT_START */
    opts.startJitterMax = SSF_TICKS_PER_SEC * 3600u;
    SSF_ASSERT(SSFSNTPCStart(&opts));
    _SSFSNTPCUTDrain();
    SSF_ASSERT(SSFSNTPCGetState() == SSF_SNTPC_STATE_WAIT_START);
    _SSFSNTPCUTStopAll();
    SSF_ASSERT((_utFake.openCount == 0) && (_utEventCount[SSF_SNTPC_EVENT_STOPPED] == 1u));

    /* OPENING: after Stop() the pump does nothing, even before STOP is handled */
    opts.startJitterMax = 1u;
    SSF_ASSERT(SSFSNTPCStart(&opts));
    _SSFSNTPCUTRunUntil(SSF_SNTPC_STATE_OPENING);
    SSFSNTPCStop();
    polls = _utFake.pollOpenCount;
    SSF_ASSERT(SSFSNTPCTask(NULL) == false);
    SSF_ASSERT(_utFake.pollOpenCount == polls);
    _SSFSNTPCUTStopAll();
    SSF_ASSERT((_utFake.closeCount == 1u) && (_utEventCount[SSF_SNTPC_EVENT_STOPPED] == 2u));

    /* AWAIT_REPLY */
    _SSFSNTPCUTFakeReset();
    _utFake.pollOpenDefault = SSF_NET_IO_SUCCESS;
    SSF_ASSERT(SSFSNTPCStart(&opts));
    _SSFSNTPCUTRunUntil(SSF_SNTPC_STATE_AWAIT_REPLY);
    SSFSNTPCStop();
    recvs = _utFake.recvCount;
    SSF_ASSERT(SSFSNTPCTask(NULL) == false);
    SSF_ASSERT(_utFake.recvCount == recvs);
    _SSFSNTPCUTStopAll();
    SSF_ASSERT((_utFake.closeCount == 1u) && (_utEventCount[SSF_SNTPC_EVENT_STOPPED] == 3u));

    /* WAIT_POLL */
    _SSFSNTPCUTFakeReset();
    _utFake.pollOpenDefault = SSF_NET_IO_SUCCESS;
    _utFake.isAutoReply = true;
    SSF_ASSERT(SSFSNTPCStart(&opts));
    _SSFSNTPCUTRunUntil(SSF_SNTPC_STATE_WAIT_POLL);
    _SSFSNTPCUTStopAll();
    SSF_ASSERT((_utFake.closeCount == 1u) && (_utEventCount[SSF_SNTPC_EVENT_STOPPED] == 4u));

    /* WAIT_RETRY */
    _SSFSNTPCUTFakeReset();
    _utFake.openResult = false;
    SSF_ASSERT(SSFSNTPCStart(&opts));
    _SSFSNTPCUTRunUntil(SSF_SNTPC_STATE_WAIT_RETRY);
    _SSFSNTPCUTStopAll();
    SSF_ASSERT((_utFake.closeCount == 0) && (_utEventCount[SSF_SNTPC_EVENT_STOPPED] == 5u));

    /* And a query still works after all that */
    _SSFSNTPCUTFakeReset();
    _utFake.pollOpenDefault = SSF_NET_IO_SUCCESS;
    _utFake.isAutoReply = true;
    SSF_ASSERT(SSFSNTPCStart(&opts));
    _SSFSNTPCUTRunUntil(SSF_SNTPC_STATE_WAIT_POLL);
    _SSFSNTPCUTStopAll();
    SSFSNTPCDeInit();
}

/* --------------------------------------------------------------------------------------------- */
/* T29 callback rules: inside timeFn and eventFn.                                                */
/* --------------------------------------------------------------------------------------------- */
static void _SSFSNTPCUTCallbacks(void)
{
    SSFSNTPCOpts_t opts;
    SSFSNTPCServer_t servers[1];
    uint32_t i;

    _SSFSNTPCUTInit();
    _SSFSNTPCUTFastOpts(&opts, servers);

    /* Inside timeFn: Stop ends the client; nothing more is sent */
    _SSFSNTPCUTFakeReset();
    _SSFSNTPCUTResetCounts();
    _utFake.pollOpenDefault = SSF_NET_IO_SUCCESS;
    _utFake.isAutoReply = true;
    _utCbMode = SSF_SNTPC_UT_CB_IN_TIME;
    SSF_ASSERT(SSFSNTPCStart(&opts));
    for (i = 0; (i < 100000u) && (_utTimeCount == 0); i++) _SSFSNTPCUTStep();
    _utCbMode = SSF_SNTPC_UT_CB_NONE;
    SSF_ASSERT((_utTimeCount == 1u) && (_utCbState == SSF_SNTPC_STATE_AWAIT_REPLY));
    _SSFSNTPCUTDrain();
    SSF_ASSERT(SSFSNTPCGetState() == SSF_SNTPC_STATE_STOPPED);
    SSF_ASSERT((_utEventCount[SSF_SNTPC_EVENT_STOPPED] == 1u) && (_utFake.sendCount == 1u));
    SSF_ASSERT((_utFake.openCount == 1u) && (_utFake.closeCount == 1u));
    SSF_ASSERT(_SSFSNTPCUTView->callbackDepth == 0);

    /* Inside eventFn */
    _SSFSNTPCUTFakeReset();
    _SSFSNTPCUTResetCounts();
    _utFake.openResult = false;
    _utCbMode = SSF_SNTPC_UT_CB_IN_EVENT;
    SSF_ASSERT(SSFSNTPCStart(&opts));
    for (i = 0; (i < 100000u) && (_utEventCount[SSF_SNTPC_EVENT_SERVER_NO_REPLY] == 0); i++)
    { _SSFSNTPCUTStep(); }
    _utCbMode = SSF_SNTPC_UT_CB_NONE;
    SSF_ASSERT(_utEventCount[SSF_SNTPC_EVENT_SERVER_NO_REPLY] == 1u);
    SSF_ASSERT(_utCbState == SSF_SNTPC_STATE_OPENING);
    _SSFSNTPCUTDrain();
    SSF_ASSERT(SSFSNTPCGetState() == SSF_SNTPC_STATE_STOPPED);
    SSF_ASSERT((_utEventCount[SSF_SNTPC_EVENT_STOPPED] == 1u) && (_utFake.openCount == 1u));
    SSF_ASSERT(SSFSNTPCTask(NULL) == false);
    SSFSNTPCDeInit();
}

/* --------------------------------------------------------------------------------------------- */
/* Per-server behavior on a request sent: a time, a Kiss-o'-Death, or nothing.                   */
/* --------------------------------------------------------------------------------------------- */
static void _SSFSNTPCUTPerHostReply(void)
{
    _SSFSNTPCUTReply_t r;
    uint8_t action;

    SSF_REQUIRE(_utFake.curSrv < 3u);

    action = _utFake.srvAction[_utFake.curSrv];
    if (action == SSF_SNTPC_UT_SRV_SILENT) return;
    _SSFSNTPCUTReplyForSent(&r);
    if (action == SSF_SNTPC_UT_SRV_KOD)
    {
        r.stratum = 0;
        r.li = 3u;
        memcpy(r.refId, _utFake.srvKod[_utFake.curSrv], 4);
    }
    _SSFSNTPCUTQueue(&r, SSF_SNTPC_PKT_SIZE);
    _utFake.recv[_utFake.recvLen - 1u].isNoLatency = true;
}

/* --------------------------------------------------------------------------------------------- */
/* Sets server i's behavior (and kiss code).                                                     */
/* --------------------------------------------------------------------------------------------- */
static void _SSFSNTPCUTSrv(uint8_t i, uint8_t action, const char *kodOpt)
{
    SSF_REQUIRE(i < 3u);
    SSF_REQUIRE(action <= SSF_SNTPC_UT_SRV_KOD);

    _utFake.srvAction[i] = action;
    if (kodOpt != NULL) memcpy(_utFake.srvKod[i], kodOpt, 4);
}

/* --------------------------------------------------------------------------------------------- */
/* Sets the per-server fake and opts for every configured server, timing out fast.               */
/* --------------------------------------------------------------------------------------------- */
static void _SSFSNTPCUTStart3(SSFSNTPCOpts_t *opts, SSFSNTPCServer_t *servers, uint32_t pollSec)
{
    SSF_REQUIRE(opts != NULL);
    SSF_REQUIRE(servers != NULL);

    _SSFSNTPCUTFakeReset();
    _SSFSNTPCUTResetCounts();
    _utFake.isPerHost = true;
    _SSFSNTPCUTOpts(opts, servers, SSF_SNTPC_CONFIG_MAX_SERVERS);
    opts->startJitterMax = 1u;
    opts->resolveTimeout = 3u;
    opts->replyTimeout = 3u;
    opts->pollSec = pollSec;
}

/* --------------------------------------------------------------------------------------------- */
/* Runs the loop until n opens in all have happened and the client is in state.                  */
/* --------------------------------------------------------------------------------------------- */
static void _SSFSNTPCUTRunOpens(uint32_t n, SSFSNTPCState_t state)
{
    SSFPortTick_t end = SSFPortGetTick64() + SSF_TICKS_PER_SEC;

    SSF_REQUIRE(n <= sizeof(_utFake.openLog));
    SSF_REQUIRE((state > SSF_SNTPC_STATE_MIN) && (state < SSF_SNTPC_STATE_MAX));

    for (_SSFSNTPCUTStep();
         (_utFake.openLogLen < n) || (SSFSNTPCGetState() != state);
         _SSFSNTPCUTStep())
    { SSF_ASSERT(SSFPortGetTick64() < end); }
    SSF_ASSERT(_utFake.openLogLen == n);
}

/* --------------------------------------------------------------------------------------------- */
/* Ends the current wait (as its timer would) and runs until n opens and state.                  */
/* --------------------------------------------------------------------------------------------- */
static void _SSFSNTPCUTNext(uint32_t n, SSFSNTPCState_t state)
{
    SSFSMPutEvent(SSF_SM_SNTPC, SSF_SM_EVENT_SNTPC_TO_WAIT);
    _SSFSNTPCUTRunOpens(n, state);
}

/* --------------------------------------------------------------------------------------------- */
/* Asserts the opens from index from on were to the servers in exp (len of them).                */
/* --------------------------------------------------------------------------------------------- */
static void _SSFSNTPCUTOpened(uint32_t from, const char *exp)
{
    uint32_t i;

    SSF_REQUIRE(exp != NULL);

    SSF_ASSERT(_utFake.openLogLen == (from + strlen(exp)));
    for (i = 0; exp[i] != 0; i++) SSF_ASSERT(_utFake.openLog[from + i] == (uint8_t)(exp[i] - '0'));
}

/* --------------------------------------------------------------------------------------------- */
/* Asserts the last wait started ends when a server queried in this second may be asked again.   */
/* --------------------------------------------------------------------------------------------- */
static void _SSFSNTPCUTWaitFloor(uint32_t floorSec)
{
    SSF_ASSERT(_ssfsntpcUTLastWait <= ((SSFPortTick_t)floorSec * SSF_TICKS_PER_SEC));
    SSF_ASSERT(_ssfsntpcUTLastWait >= ((SSFPortTick_t)(floorSec - 1u) * SSF_TICKS_PER_SEC));
}

/* --------------------------------------------------------------------------------------------- */
/* T34a one server: retries after a RATE wait for the floor or the backoff, the later.           */
/* --------------------------------------------------------------------------------------------- */
static void _SSFSNTPCUTRateFloor(void)
{
    static const uint32_t floors[] = { 0, 60u, 600u, 7200u };
    static const uint32_t backoffs[] = { 70u, 140u, 280u, 560u, 1120u, 2240u, 3600u, 3600u };
    SSFSNTPCOpts_t opts;
    SSFSNTPCServer_t servers[SSF_SNTPC_CONFIG_MAX_SERVERS];
    uint32_t f;
    uint32_t i;

    _SSFSNTPCUTInit();
    for (f = 0; f < (sizeof(floors) / sizeof(floors[0])); f++)
    {
        uint32_t floorSec = (floors[f] == 0) ? 7200u : floors[f];

        _SSFSNTPCUTStart3(&opts, servers, SSF_SNTPC_POLL_SEC_MIN);
        opts.serverCount = 1u;
        opts.rateFloorSec = floors[f];
        _SSFSNTPCUTSrv(0, SSF_SNTPC_UT_SRV_KOD, "RATE");
        SSF_ASSERT(SSFSNTPCStart(&opts));
        _SSFSNTPCUTRunOpens(1u, SSF_SNTPC_STATE_WAIT_POLL);
        /* The normal poll keeps the doubled interval, whatever the floor */
        _SSFSNTPCUTWaitNear((SSFPortTick_t)SSF_SNTPC_POLL_SEC_MIN * 2u * SSF_TICKS_PER_SEC);

        /* Each lost query: the later of the floor and the backoff */
        _SSFSNTPCUTSrv(0, SSF_SNTPC_UT_SRV_SILENT, NULL);
        for (i = 0; i < (sizeof(backoffs) / sizeof(backoffs[0])); i++)
        {
            SSFPortTick_t b = (SSFPortTick_t)backoffs[i] * SSF_TICKS_PER_SEC;

            _SSFSNTPCUTNext(2u + i, SSF_SNTPC_STATE_WAIT_RETRY);
            SSF_ASSERT(_ssfsntpcUTLastWait >=
                       ((SSFPortTick_t)(floorSec - 1u) * SSF_TICKS_PER_SEC));
            /* Is the floor past any jitter of the backoff? */
            if (((SSFPortTick_t)(floorSec - 1u) * SSF_TICKS_PER_SEC) > b)
            {
                /* Yes, it sets the wait */
                _SSFSNTPCUTWaitFloor(floorSec);
            }
            else { /* No */ _SSFSNTPCUTWaitNear(b); }
        }

        /* A new Start forgets the RATE */
        _SSFSNTPCUTStopAll();
        SSF_ASSERT(SSFSNTPCStart(&opts));
        _SSFSNTPCUTRunOpens(10u, SSF_SNTPC_STATE_WAIT_RETRY);
        SSF_ASSERT(_SSFSNTPCUTView->servers[0].notBefore == 0);
        _SSFSNTPCUTWaitNear((SSFPortTick_t)70u * SSF_TICKS_PER_SEC);
        _SSFSNTPCUTStopAll();
    }

    /* The floor counts from the end of the lost query, not from its start before the lookup */
    _SSFSNTPCUTStart3(&opts, servers, SSF_SNTPC_POLL_SEC_MIN);
    opts.serverCount = 1u;
    opts.replyTimeout = SSF_TICKS_PER_SEC / 4u;
    _SSFSNTPCUTSrv(0, SSF_SNTPC_UT_SRV_KOD, "RATE");
    SSF_ASSERT(SSFSNTPCStart(&opts));
    _SSFSNTPCUTRunOpens(1u, SSF_SNTPC_STATE_WAIT_POLL);
    _SSFSNTPCUTSrv(0, SSF_SNTPC_UT_SRV_SILENT, NULL);
    _SSFSNTPCUTNext(2u, SSF_SNTPC_STATE_WAIT_RETRY);
    SSF_ASSERT((_ssfsntpcUTLastWait + (SSF_TICKS_PER_SEC / 8u)) >=
               ((SSFPortTick_t)7200u * SSF_TICKS_PER_SEC));
    _SSFSNTPCUTStopAll();

    /* Stopped from the callback that reports the last server disabled: nothing to pick */
    _SSFSNTPCUTStart3(&opts, servers, 0);
    opts.serverCount = 1u;
    _SSFSNTPCUTSrv(0, SSF_SNTPC_UT_SRV_KOD, "DENY");
    _utCbMode = SSF_SNTPC_UT_CB_STOP;
    SSF_ASSERT(SSFSNTPCStart(&opts));
    _SSFSNTPCUTRunOpens(1u, SSF_SNTPC_STATE_STOPPED);
    _utCbMode = SSF_SNTPC_UT_CB_NONE;
    _SSFSNTPCUTStopAll();
    SSFSNTPCDeInit();
}

/* T30 to T37 are scenarios over exactly 3 servers; T40 covers any SSF_SNTPC_CONFIG_MAX_SERVERS */
#if SSF_SNTPC_CONFIG_MAX_SERVERS == 3u
/* --------------------------------------------------------------------------------------------- */
/* T30 sticky, T31 rotation, T35 other kiss codes.                                               */
/* --------------------------------------------------------------------------------------------- */
static void _SSFSNTPCUTFailover(void)
{
    SSFSNTPCOpts_t opts;
    SSFSNTPCServer_t servers[3];

    _SSFSNTPCUTInit();

    /* T30: server 0 answers; every poll asks server 0 */
    _SSFSNTPCUTStart3(&opts, servers, 0);
    SSF_ASSERT(SSFSNTPCStart(&opts));
    _SSFSNTPCUTRunOpens(1u, SSF_SNTPC_STATE_WAIT_POLL);
    _SSFSNTPCUTNext(2u, SSF_SNTPC_STATE_WAIT_POLL);
    _SSFSNTPCUTNext(3u, SSF_SNTPC_STATE_WAIT_POLL);
    _SSFSNTPCUTOpened(0, "000");
    SSF_ASSERT((_utTimeCount == 3u) && (_utLastTime.serverIndex == 0));
    _SSFSNTPCUTStopAll();

    /* T31: server 0 silent -> server 1 at once, which answers and is kept */
    _SSFSNTPCUTStart3(&opts, servers, 0);
    _SSFSNTPCUTSrv(0, SSF_SNTPC_UT_SRV_SILENT, NULL);
    SSF_ASSERT(SSFSNTPCStart(&opts));
    _SSFSNTPCUTRunOpens(2u, SSF_SNTPC_STATE_WAIT_POLL);
    SSF_ASSERT(_utEventCount[SSF_SNTPC_EVENT_SERVER_NO_REPLY] == 1u);
    SSF_ASSERT((_utTimeCount == 1u) && (_utLastTime.serverIndex == 1u));
    _SSFSNTPCUTWaitNear(SSF_SNTPC_POLL_SEC_DEFAULT * SSF_TICKS_PER_SEC);
    _SSFSNTPCUTSrv(0, SSF_SNTPC_UT_SRV_REPLY, NULL);
    _SSFSNTPCUTNext(3u, SSF_SNTPC_STATE_WAIT_POLL);
    _SSFSNTPCUTOpened(0, "011");
    SSF_ASSERT(_utEventCount[SSF_SNTPC_EVENT_ALL_SERVERS_FAILED] == 0);

    /* ... refused open() and a failure in OPENING fail over the same way */
    _SSFSNTPCUTSrv(1u, SSF_SNTPC_UT_SRV_REFUSE, NULL);
    _SSFSNTPCUTNext(5u, SSF_SNTPC_STATE_WAIT_POLL);
    _SSFSNTPCUTOpened(0, "01112");
    SSF_ASSERT(_utLastTime.serverIndex == 2u);
    _SSFSNTPCUTStopAll();

    /* T35: another kiss code is a bad reply; the server stays enabled */
    _SSFSNTPCUTStart3(&opts, servers, 0);
    _SSFSNTPCUTSrv(0, SSF_SNTPC_UT_SRV_KOD, "INIT");
    SSF_ASSERT(SSFSNTPCStart(&opts));
    _SSFSNTPCUTRunOpens(2u, SSF_SNTPC_STATE_WAIT_POLL);
    SSF_ASSERT(_utEventCount[SSF_SNTPC_EVENT_SERVER_BAD_REPLY] == 1u);
    SSF_ASSERT(_utLastEventServer == 0);
    SSF_ASSERT(_SSFSNTPCUTView->servers[0].isDisabled == false);
    SSF_ASSERT(_utLastTime.serverIndex == 1u);
    _SSFSNTPCUTStopAll();
    SSFSNTPCDeInit();
}

/* --------------------------------------------------------------------------------------------- */
/* T32 failed passes and the backoff, T36 where a new pass starts, T37 Start resets it.          */
/* --------------------------------------------------------------------------------------------- */
static void _SSFSNTPCUTBackoff(void)
{
    static const uint32_t waits[] = { 70u, 140u, 280u, 560u, 1120u, 2240u, 3600u, 3600u };
    SSFSNTPCOpts_t opts;
    SSFSNTPCServer_t servers[3];
    uint32_t n;
    uint32_t i;

    _SSFSNTPCUTInit();
    _SSFSNTPCUTStart3(&opts, servers, SSF_SNTPC_POLL_SEC_MIN);
    _SSFSNTPCUTSrv(0, SSF_SNTPC_UT_SRV_SILENT, NULL);
    _SSFSNTPCUTSrv(1u, SSF_SNTPC_UT_SRV_REFUSE, NULL);
    _SSFSNTPCUTSrv(2u, SSF_SNTPC_UT_SRV_KOD, "0000");
    SSF_ASSERT(SSFSNTPCStart(&opts));
    _SSFSNTPCUTRunOpens(3u, SSF_SNTPC_STATE_WAIT_RETRY);
    _SSFSNTPCUTOpened(0, "012");
    SSF_ASSERT(_utEventCount[SSF_SNTPC_EVENT_SERVER_NO_REPLY] == 2u);
    SSF_ASSERT(_utEventCount[SSF_SNTPC_EVENT_SERVER_BAD_REPLY] == 1u);
    SSF_ASSERT(_utEventCount[SSF_SNTPC_EVENT_ALL_SERVERS_FAILED] == 1u);
    SSF_ASSERT(_utLastEventServer == 2u);
    _SSFSNTPCUTWaitNear(SSF_TICKS_PER_SEC * waits[0]);

    /* Each failed pass doubles the wait, up to pollSec; each pass starts at server 0 */
    n = 3u;
    for (i = 1u; i < (sizeof(waits) / sizeof(waits[0])); i++)
    {
        n += 3u;
        _SSFSNTPCUTNext(n, SSF_SNTPC_STATE_WAIT_RETRY);
        _SSFSNTPCUTOpened(n - 3u, "012");
        _SSFSNTPCUTWaitNear(SSF_TICKS_PER_SEC * waits[i]);
        SSF_ASSERT(_utEventCount[SSF_SNTPC_EVENT_ALL_SERVERS_FAILED] == (i + 1u));
    }

    /* Server 1 answers: kept; when it fails, the pass goes 1, 2, 0 and the wait is 64 s again */
    _SSFSNTPCUTSrv(1u, SSF_SNTPC_UT_SRV_REPLY, NULL);
    n += 2u;
    _SSFSNTPCUTNext(n, SSF_SNTPC_STATE_WAIT_POLL);
    _SSFSNTPCUTOpened(n - 2u, "01");
    _SSFSNTPCUTSrv(1u, SSF_SNTPC_UT_SRV_SILENT, NULL);
    n += 3u;
    _SSFSNTPCUTNext(n, SSF_SNTPC_STATE_WAIT_RETRY);
    _SSFSNTPCUTOpened(n - 3u, "120");
    _SSFSNTPCUTWaitNear(SSF_TICKS_PER_SEC * 70u);

    /* T36 (U19): the next pass starts at server 0, not after the last one tried */
    n += 3u;
    _SSFSNTPCUTNext(n, SSF_SNTPC_STATE_WAIT_RETRY);
    _SSFSNTPCUTOpened(n - 3u, "012");
    _SSFSNTPCUTWaitNear(SSF_TICKS_PER_SEC * 140u);

    /* T37: Stop in WAIT_RETRY; Start begins again at 64 s */
    _SSFSNTPCUTStopAll();
    _SSFSNTPCUTResetCounts();
    SSF_ASSERT(SSFSNTPCStart(&opts));
    n += 3u;
    _SSFSNTPCUTRunOpens(n, SSF_SNTPC_STATE_WAIT_RETRY);
    _SSFSNTPCUTWaitNear(SSF_TICKS_PER_SEC * 70u);
    SSF_ASSERT(_utEventCount[SSF_SNTPC_EVENT_ALL_SERVERS_FAILED] == 1u);
    _SSFSNTPCUTStopAll();
    SSFSNTPCDeInit();
}

/* --------------------------------------------------------------------------------------------- */
/* T33 DENY / RSTR and DISABLED, T37 Stop there and Start again.                                 */
/* --------------------------------------------------------------------------------------------- */
static void _SSFSNTPCUTDisable(void)
{
    SSFSNTPCOpts_t opts;
    SSFSNTPCServer_t servers[3];
    SSFPortTick_t next;
    uint32_t i;

    _SSFSNTPCUTInit();
    _SSFSNTPCUTStart3(&opts, servers, 0);
    _SSFSNTPCUTSrv(0, SSF_SNTPC_UT_SRV_KOD, "DENY");
    _SSFSNTPCUTSrv(1u, SSF_SNTPC_UT_SRV_KOD, "RSTR");
    SSF_ASSERT(SSFSNTPCStart(&opts));
    _SSFSNTPCUTRunOpens(3u, SSF_SNTPC_STATE_WAIT_POLL);
    SSF_ASSERT(_utEventCount[SSF_SNTPC_EVENT_SERVER_KOD_DENY] == 1u);
    SSF_ASSERT(_utEventCount[SSF_SNTPC_EVENT_SERVER_KOD_RSTR] == 1u);
    SSF_ASSERT(_utEventCount[SSF_SNTPC_EVENT_SERVER_BAD_REPLY] == 0);
    SSF_ASSERT(_SSFSNTPCUTView->servers[0].isDisabled && _SSFSNTPCUTView->servers[1].isDisabled);
    SSF_ASSERT(_utLastTime.serverIndex == 2u);

    /* Disabled servers are skipped: server 2 silent fails the pass alone */
    _SSFSNTPCUTSrv(0, SSF_SNTPC_UT_SRV_REPLY, NULL);
    _SSFSNTPCUTSrv(1u, SSF_SNTPC_UT_SRV_REPLY, NULL);
    _SSFSNTPCUTSrv(2u, SSF_SNTPC_UT_SRV_SILENT, NULL);
    _SSFSNTPCUTNext(4u, SSF_SNTPC_STATE_WAIT_RETRY);
    _SSFSNTPCUTNext(5u, SSF_SNTPC_STATE_WAIT_RETRY);
    _SSFSNTPCUTOpened(0, "01222");
    SSF_ASSERT(_utEventCount[SSF_SNTPC_EVENT_ALL_SERVERS_FAILED] == 2u);

    /* The last server disabled: ALL_SERVERS_DISABLED once, DISABLED, no timer, no I/O */
    _SSFSNTPCUTSrv(2u, SSF_SNTPC_UT_SRV_KOD, "DENY");
    _SSFSNTPCUTNext(6u, SSF_SNTPC_STATE_DISABLED);
    SSF_ASSERT(_utEventCount[SSF_SNTPC_EVENT_ALL_SERVERS_DISABLED] == 1u);
    SSF_ASSERT(_utLastEventServer == 2u);
    SSF_ASSERT(_utEventCount[SSF_SNTPC_EVENT_ALL_SERVERS_FAILED] == 2u);
    next = SSF_SM_MAX_TIMEOUT;
    (void)SSFSMTask(&next);
    SSF_ASSERT(next == SSF_SM_MAX_TIMEOUT);
    SSFSMPutEvent(SSF_SM_SNTPC, SSF_SM_EVENT_SNTPC_TO_WAIT);
    for (i = 0; i < 10u; i++) _SSFSNTPCUTStep();
    SSF_ASSERT((SSFSNTPCGetState() == SSF_SNTPC_STATE_DISABLED) && (_utFake.openLogLen == 6u));
    SSF_ASSERT(_utFake.isOpen == false);
    SSF_ASSERT(_utEventCount[SSF_SNTPC_EVENT_ALL_SERVERS_DISABLED] == 1u);

    /* T37: Stop in DISABLED; Start enables every server again */
    _SSFSNTPCUTStopAll();
    SSF_ASSERT(SSFSNTPCStart(&opts));
    _SSFSNTPCUTRunOpens(7u, SSF_SNTPC_STATE_WAIT_POLL);
    _SSFSNTPCUTOpened(6u, "0");
    SSF_ASSERT(_SSFSNTPCUTView->servers[0].isDisabled == false);
    SSF_ASSERT(_SSFSNTPCUTView->servers[2].isDisabled == false);
    _SSFSNTPCUTStopAll();
    SSFSNTPCDeInit();
}

/* --------------------------------------------------------------------------------------------- */
/* T34 RATE (U20 (b)): no time, stay, wait the doubled interval; capped; reset by Start.         */
/* --------------------------------------------------------------------------------------------- */
static void _SSFSNTPCUTRate(void)
{
    SSFSNTPCOpts_t opts;
    SSFSNTPCServer_t servers[3];
    uint32_t p = SSF_SNTPC_POLL_SEC_MIN;
    uint32_t n = 1u;

    _SSFSNTPCUTInit();
    _SSFSNTPCUTStart3(&opts, servers, SSF_SNTPC_POLL_SEC_MIN);
    _SSFSNTPCUTSrv(0, SSF_SNTPC_UT_SRV_KOD, "RATE");
    SSF_ASSERT(SSFSNTPCStart(&opts));
    _SSFSNTPCUTRunOpens(1u, SSF_SNTPC_STATE_WAIT_POLL);
    while (p < SSF_SNTPC_POLL_SEC_MAX)
    {
        p = ((2u * p) < SSF_SNTPC_POLL_SEC_MAX) ? (2u * p) : SSF_SNTPC_POLL_SEC_MAX;
        SSF_ASSERT(_SSFSNTPCUTView->servers[0].pollSec == p);
        _SSFSNTPCUTWaitNear((SSFPortTick_t)p * SSF_TICKS_PER_SEC);
        SSF_ASSERT(_utEventCount[SSF_SNTPC_EVENT_SERVER_KOD_RATE] == n);
        n++;
        _SSFSNTPCUTNext(n, SSF_SNTPC_STATE_WAIT_POLL);
    }
    /* Capped */
    SSF_ASSERT(_SSFSNTPCUTView->servers[0].pollSec == SSF_SNTPC_POLL_SEC_MAX);
    SSF_ASSERT(_SSFSNTPCUTView->servers[1].pollSec == SSF_SNTPC_POLL_SEC_MIN);
    SSF_ASSERT(_utTimeCount == 0);
    SSF_ASSERT((_utEventCount[SSF_SNTPC_EVENT_SERVER_NO_REPLY] +
                _utEventCount[SSF_SNTPC_EVENT_SERVER_BAD_REPLY] +
                _utEventCount[SSF_SNTPC_EVENT_ALL_SERVERS_FAILED]) == 0);
    {
        char exp[sizeof(_utFake.openLog) + 1u];

        memset(exp, '0', n);
        exp[n] = 0;
        _SSFSNTPCUTOpened(0, exp);                        /* Only server 0 */
    }

    /* Start resets the interval */
    _SSFSNTPCUTStopAll();
    _SSFSNTPCUTStart3(&opts, servers, SSF_SNTPC_POLL_SEC_MIN);
    SSF_ASSERT(SSFSNTPCStart(&opts));
    _SSFSNTPCUTRunOpens(1u, SSF_SNTPC_STATE_WAIT_POLL);
    SSF_ASSERT(_SSFSNTPCUTView->servers[0].pollSec == SSF_SNTPC_POLL_SEC_MIN);
    _SSFSNTPCUTStopAll();

    /* A RATE in mid-pass ends the pass without a failure; the next pass tries all again */
    _SSFSNTPCUTStart3(&opts, servers, SSF_SNTPC_POLL_SEC_MIN);
    _SSFSNTPCUTSrv(0, SSF_SNTPC_UT_SRV_SILENT, NULL);
    _SSFSNTPCUTSrv(1u, SSF_SNTPC_UT_SRV_KOD, "RATE");
    _SSFSNTPCUTSrv(2u, SSF_SNTPC_UT_SRV_SILENT, NULL);
    SSF_ASSERT(SSFSNTPCStart(&opts));
    _SSFSNTPCUTRunOpens(2u, SSF_SNTPC_STATE_WAIT_POLL);
    SSF_ASSERT(_utEventCount[SSF_SNTPC_EVENT_ALL_SERVERS_FAILED] == 0);
    _SSFSNTPCUTWaitNear(((SSFPortTick_t)SSF_SNTPC_POLL_SEC_MIN * 2u) * SSF_TICKS_PER_SEC);
    _SSFSNTPCUTSrv(1u, SSF_SNTPC_UT_SRV_SILENT, NULL);
    _SSFSNTPCUTNext(5u, SSF_SNTPC_STATE_WAIT_RETRY);
    _SSFSNTPCUTOpened(0, "01120");
    SSF_ASSERT(_utEventCount[SSF_SNTPC_EVENT_ALL_SERVERS_FAILED] == 1u);
    _SSFSNTPCUTStopAll();
    SSFSNTPCDeInit();
}

/* --------------------------------------------------------------------------------------------- */
/* T34b three servers: failover and new passes skip a server until its floor after a RATE.       */
/* --------------------------------------------------------------------------------------------- */
static void _SSFSNTPCUTRateSkip(void)
{
    /* The client context, to move a server's floor without waiting for it */
    SSFSNTPC_t *cl = (SSFSNTPC_t *)_SSFSNTPCUTView;
    SSFSNTPCOpts_t opts;
    SSFSNTPCServer_t servers[3];
    uint8_t i;

    _SSFSNTPCUTInit();

    /* Server 0 sends RATE, then a time, then is lost: the time does not lift its floor */
    _SSFSNTPCUTStart3(&opts, servers, SSF_SNTPC_POLL_SEC_MIN);
    _SSFSNTPCUTSrv(0, SSF_SNTPC_UT_SRV_KOD, "RATE");
    _SSFSNTPCUTSrv(1u, SSF_SNTPC_UT_SRV_SILENT, NULL);
    _SSFSNTPCUTSrv(2u, SSF_SNTPC_UT_SRV_SILENT, NULL);
    SSF_ASSERT(SSFSNTPCStart(&opts));
    _SSFSNTPCUTRunOpens(1u, SSF_SNTPC_STATE_WAIT_POLL);
    _SSFSNTPCUTSrv(0, SSF_SNTPC_UT_SRV_REPLY, NULL);
    _SSFSNTPCUTNext(2u, SSF_SNTPC_STATE_WAIT_POLL);
    SSF_ASSERT(_utTimeCount == 1u);
    _SSFSNTPCUTSrv(0, SSF_SNTPC_UT_SRV_SILENT, NULL);
    _SSFSNTPCUTNext(5u, SSF_SNTPC_STATE_WAIT_RETRY);
    _SSFSNTPCUTOpened(2u, "012");

    /* The next passes are servers 1 and 2 alone, on the normal backoff */
    _SSFSNTPCUTWaitNear((SSFPortTick_t)70u * SSF_TICKS_PER_SEC);
    _SSFSNTPCUTNext(7u, SSF_SNTPC_STATE_WAIT_RETRY);
    _SSFSNTPCUTOpened(5u, "12");
    _SSFSNTPCUTWaitNear((SSFPortTick_t)140u * SSF_TICKS_PER_SEC);
    SSF_ASSERT(_utEventCount[SSF_SNTPC_EVENT_ALL_SERVERS_FAILED] == 2u);

    /* Its floor passes during a pass: failover reaches it, and it is held again */
    cl->servers[0].notBefore = SSFPortGetTick64();
    _SSFSNTPCUTNext(10u, SSF_SNTPC_STATE_WAIT_RETRY);
    _SSFSNTPCUTOpened(7u, "120");
    _SSFSNTPCUTNext(12u, SSF_SNTPC_STATE_WAIT_RETRY);
    _SSFSNTPCUTOpened(10u, "12");

    /* Its floor passes during the backoff: skipped now, first in the pass after it */
    cl->servers[0].notBefore = SSFPortGetTick64() + (SSF_TICKS_PER_SEC * 200u);
    _SSFSNTPCUTNext(14u, SSF_SNTPC_STATE_WAIT_RETRY);
    _SSFSNTPCUTOpened(12u, "12");
    _SSFSNTPCUTWaitNear((SSFPortTick_t)1120u * SSF_TICKS_PER_SEC);
    cl->servers[0].notBefore = SSFPortGetTick64();    /* As if the backoff had passed */
    _SSFSNTPCUTNext(17u, SSF_SNTPC_STATE_WAIT_RETRY);
    _SSFSNTPCUTOpened(14u, "012");
    _SSFSNTPCUTStopAll();

    /* Every server held: each in turn sends RATE and is then lost */
    _SSFSNTPCUTStart3(&opts, servers, SSF_SNTPC_POLL_SEC_MIN);
    for (i = 0; i < 3u; i++) _SSFSNTPCUTSrv(i, SSF_SNTPC_UT_SRV_KOD, "RATE");
    SSF_ASSERT(SSFSNTPCStart(&opts));
    _SSFSNTPCUTRunOpens(1u, SSF_SNTPC_STATE_WAIT_POLL);
    _SSFSNTPCUTSrv(0, SSF_SNTPC_UT_SRV_SILENT, NULL);
    _SSFSNTPCUTNext(3u, SSF_SNTPC_STATE_WAIT_POLL);
    _SSFSNTPCUTSrv(1u, SSF_SNTPC_UT_SRV_SILENT, NULL);
    _SSFSNTPCUTNext(5u, SSF_SNTPC_STATE_WAIT_POLL);
    _SSFSNTPCUTSrv(2u, SSF_SNTPC_UT_SRV_SILENT, NULL);
    _SSFSNTPCUTNext(6u, SSF_SNTPC_STATE_WAIT_RETRY);
    _SSFSNTPCUTOpened(0, "001122");
    /* The wait ends at the first floor to pass: server 0, asked longest ago; then server 1 */
    _SSFSNTPCUTWaitFloor(7200u);
    _SSFSNTPCUTNext(7u, SSF_SNTPC_STATE_WAIT_RETRY);
    _SSFSNTPCUTWaitFloor(7200u);
    _SSFSNTPCUTNext(8u, SSF_SNTPC_STATE_WAIT_RETRY);
    _SSFSNTPCUTOpened(6u, "01");

    /* A disabled server is not picked, however early its floor */
    cl->servers[0].isDisabled = true;
    cl->servers[0].notBefore = 1u;
    _SSFSNTPCUTNext(9u, SSF_SNTPC_STATE_WAIT_RETRY);
    _SSFSNTPCUTNext(10u, SSF_SNTPC_STATE_WAIT_RETRY);
    _SSFSNTPCUTOpened(8u, "21");
    _SSFSNTPCUTStopAll();
    SSFSNTPCDeInit();
}

#endif /* SSF_SNTPC_CONFIG_MAX_SERVERS == 3u */

/* --------------------------------------------------------------------------------------------- */
/* T40 every configured server in turn: all failing, all disabled, the last one answering.       */
/* --------------------------------------------------------------------------------------------- */
static void _SSFSNTPCUTAllServers(void)
{
    SSFSNTPCOpts_t opts;
    SSFSNTPCServer_t servers[SSF_SNTPC_CONFIG_MAX_SERVERS];
    char exp[(2u * SSF_SNTPC_CONFIG_MAX_SERVERS) + 1u];
    uint8_t n = SSF_SNTPC_CONFIG_MAX_SERVERS;
    uint8_t i;

    _SSFSNTPCUTInit();
    for (i = 0; i < n; i++) exp[i] = (char)('0' + i);
    exp[n] = 0;

    /* All silent: a pass over each, ALL_SERVERS_FAILED from the last, the next from server 0 */
    _SSFSNTPCUTStart3(&opts, servers, SSF_SNTPC_POLL_SEC_MIN);
    for (i = 0; i < n; i++) _SSFSNTPCUTSrv(i, SSF_SNTPC_UT_SRV_SILENT, NULL);
    SSF_ASSERT(SSFSNTPCStart(&opts));
    _SSFSNTPCUTRunOpens(n, SSF_SNTPC_STATE_WAIT_RETRY);
    _SSFSNTPCUTOpened(0, exp);
    SSF_ASSERT(_utEventCount[SSF_SNTPC_EVENT_SERVER_NO_REPLY] == n);
    SSF_ASSERT(_utEventCount[SSF_SNTPC_EVENT_ALL_SERVERS_FAILED] == 1u);
    SSF_ASSERT(_utLastEventServer == (uint8_t)(n - 1u));
    _SSFSNTPCUTWaitNear(SSF_TICKS_PER_SEC * 70u);
    _SSFSNTPCUTNext(2u * n, SSF_SNTPC_STATE_WAIT_RETRY);
    _SSFSNTPCUTOpened(n, exp);
    _SSFSNTPCUTWaitNear(SSF_TICKS_PER_SEC * 140u);

    /* The last server answers: a time from it, and it is kept */
    _SSFSNTPCUTSrv((uint8_t)(n - 1u), SSF_SNTPC_UT_SRV_REPLY, NULL);
    _SSFSNTPCUTNext(3u * n, SSF_SNTPC_STATE_WAIT_POLL);
    SSF_ASSERT((_utTimeCount == 1u) && (_utLastTime.serverIndex == (uint8_t)(n - 1u)));
    _SSFSNTPCUTNext((3u * n) + 1u, SSF_SNTPC_STATE_WAIT_POLL);
    SSF_ASSERT(_utFake.openLog[3u * n] == (uint8_t)(n - 1u));
    _SSFSNTPCUTStopAll();

    /* All DENY: each disabled in turn, then ALL_SERVERS_DISABLED from the last */
    _SSFSNTPCUTStart3(&opts, servers, 0);
    for (i = 0; i < n; i++) _SSFSNTPCUTSrv(i, SSF_SNTPC_UT_SRV_KOD, "DENY");
    SSF_ASSERT(SSFSNTPCStart(&opts));
    _SSFSNTPCUTRunOpens(n, SSF_SNTPC_STATE_DISABLED);
    _SSFSNTPCUTOpened(0, exp);
    SSF_ASSERT(_utEventCount[SSF_SNTPC_EVENT_SERVER_KOD_DENY] == n);
    SSF_ASSERT(_utEventCount[SSF_SNTPC_EVENT_ALL_SERVERS_DISABLED] == 1u);
    SSF_ASSERT(_utEventCount[SSF_SNTPC_EVENT_ALL_SERVERS_FAILED] == 0);
    for (i = 0; i < n; i++) SSF_ASSERT(_SSFSNTPCUTView->servers[i].isDisabled);
    _SSFSNTPCUTStopAll();
    SSFSNTPCDeInit();
}

/* --------------------------------------------------------------------------------------------- */
/* T38 outcomes of an earlier query, or untagged, are ignored (12.3 query tags).                 */
/* --------------------------------------------------------------------------------------------- */
static void _SSFSNTPCUTStale(void)
{
    static const SSFSMEventId_t eids[] = { SSF_SM_EVENT_SNTPC_SENT, SSF_SM_EVENT_SNTPC_REPLY,
                                           SSF_SM_EVENT_SNTPC_IO_FAIL,
                                           SSF_SM_EVENT_SNTPC_TO_QUERY };
    SSFSNTPCOpts_t opts;
    SSFSNTPCServer_t servers[1];
    uint8_t stale[2];
    uint32_t s;
    uint32_t i;

    _SSFSNTPCUTFakeReset();
    _SSFSNTPCUTResetCounts();
    _SSFSNTPCUTInit();
    _SSFSNTPCUTFastOpts(&opts, servers);
    for (s = 0; s < 2u; s++)
    {
        /* s 0: in OPENING (still resolving); s 1: in AWAIT_REPLY */
        _utFake.pollOpenDefault = (s == 0) ? SSF_NET_IO_WANT_READ : SSF_NET_IO_SUCCESS;
        SSF_ASSERT(SSFSNTPCStart(&opts));
        _SSFSNTPCUTRunUntil((s == 0) ? SSF_SNTPC_STATE_OPENING : SSF_SNTPC_STATE_AWAIT_REPLY);
        stale[0] = (uint8_t)(_SSFSNTPCUTView->querySeq - 1u);
        stale[1] = _SSFSNTPCUTView->querySeq;
        for (i = 0; i < (sizeof(eids) / sizeof(eids[0])); i++)
        {
            SSFSMPutEventData(SSF_SM_SNTPC, eids[i], stale, 1u);        /* An earlier query */
            SSFSMPutEvent(SSF_SM_SNTPC, eids[i]);                       /* No tag */
            SSFSMPutEventData(SSF_SM_SNTPC, eids[i], stale, 2u);        /* Not a tag */
            _SSFSNTPCUTDrain();
        }
        SSF_ASSERT(SSFSNTPCGetState() ==
                   ((s == 0) ? SSF_SNTPC_STATE_OPENING : SSF_SNTPC_STATE_AWAIT_REPLY));
        SSF_ASSERT((_utEventCount[SSF_SNTPC_EVENT_SERVER_NO_REPLY] == 0) && (_utTimeCount == 0));
        SSF_ASSERT(_utFake.openCount == (s + 1u));
        _SSFSNTPCUTStopAll();
    }

    /* A short send (not possible on a datagram transport, but checked) fails the query */
    _SSFSNTPCUTFakeReset();
    _utFake.pollOpenDefault = SSF_NET_IO_SUCCESS;
    _utFake.isSendShort = true;
    SSF_ASSERT(SSFSNTPCStart(&opts));
    _SSFSNTPCUTRunUntil(SSF_SNTPC_STATE_WAIT_RETRY);
    SSF_ASSERT(_utEventCount[SSF_SNTPC_EVENT_SERVER_NO_REPLY] == 1u);
    _SSFSNTPCUTStopAll();
    SSFSNTPCDeInit();
}

/* --------------------------------------------------------------------------------------------- */
/* T39 (U26): once Stop() is called, no callback but STOPPED and no new I/O.                     */
/* --------------------------------------------------------------------------------------------- */
static void _SSFSNTPCUTStopQuiet(void)
{
    SSFSNTPCOpts_t opts;
    SSFSNTPCServer_t servers[3];
    uint8_t seq;

    _SSFSNTPCUTInit();

    /* Stop in the event callback of a failed query: no failover open, no ALL_SERVERS_FAILED */
    _SSFSNTPCUTStart3(&opts, servers, 0);
    _SSFSNTPCUTSrv(0, SSF_SNTPC_UT_SRV_SILENT, NULL);
    _utAfterStop = 0;
    _utCbMode = SSF_SNTPC_UT_CB_STOP;
    SSF_ASSERT(SSFSNTPCStart(&opts));
    _SSFSNTPCUTRunUntil(SSF_SNTPC_STATE_STOPPED);
    _utCbMode = SSF_SNTPC_UT_CB_NONE;
    SSF_ASSERT(_utEventCount[SSF_SNTPC_EVENT_SERVER_NO_REPLY] == 1u);
    SSF_ASSERT(_utEventCount[SSF_SNTPC_EVENT_STOPPED] == 1u);
    SSF_ASSERT((_utFake.openLogLen == 1u) && (_utFake.isOpen == false));
    SSF_ASSERT(_utAfterStop == 0);

    /* ... and in the one of a DENY: no failover open either */
    _SSFSNTPCUTStart3(&opts, servers, 0);
    _SSFSNTPCUTSrv(0, SSF_SNTPC_UT_SRV_KOD, "DENY");
    _utCbMode = SSF_SNTPC_UT_CB_STOP;
    SSF_ASSERT(SSFSNTPCStart(&opts));
    _SSFSNTPCUTRunUntil(SSF_SNTPC_STATE_STOPPED);
    _utCbMode = SSF_SNTPC_UT_CB_NONE;
    SSF_ASSERT(_utEventCount[SSF_SNTPC_EVENT_SERVER_KOD_DENY] == 1u);
    SSF_ASSERT((_utFake.openLogLen == 1u) && (_utAfterStop == 0));

#if SSF_CONFIG_ENABLE_THREAD_SUPPORT == 1
    /* Outcomes queued when Stop() is called are dropped; only thread support queues them */

    /* A reply: no time */
    _SSFSNTPCUTStart3(&opts, servers, 0);
    _SSFSNTPCUTSrv(0, SSF_SNTPC_UT_SRV_SILENT, NULL);
    SSF_ASSERT(SSFSNTPCStart(&opts));
    _SSFSNTPCUTRunUntil(SSF_SNTPC_STATE_AWAIT_REPLY);
    _SSFSNTPCUTQueueReply();
    SSF_ASSERT(SSFSNTPCTask(NULL));
    SSFSNTPCStop();
    _SSFSNTPCUTDrain();
    SSF_ASSERT(SSFSNTPCGetState() == SSF_SNTPC_STATE_STOPPED);
    SSF_ASSERT((_utTimeCount == 0) && (_utAfterStop == 0));

    /* A query timeout: no event, no failover open */
    _SSFSNTPCUTStart3(&opts, servers, 0);
    _SSFSNTPCUTSrv(0, SSF_SNTPC_UT_SRV_SILENT, NULL);
    SSF_ASSERT(SSFSNTPCStart(&opts));
    _SSFSNTPCUTRunUntil(SSF_SNTPC_STATE_AWAIT_REPLY);
    seq = _SSFSNTPCUTView->querySeq;
    SSFSMPutEventData(SSF_SM_SNTPC, SSF_SM_EVENT_SNTPC_TO_QUERY, &seq, sizeof(seq));
    SSFSNTPCStop();
    _SSFSNTPCUTDrain();
    SSF_ASSERT(SSFSNTPCGetState() == SSF_SNTPC_STATE_STOPPED);
    SSF_ASSERT((_utEventCount[SSF_SNTPC_EVENT_SERVER_NO_REPLY] == 0) && (_utAfterStop == 0));
    SSF_ASSERT(_utFake.openLogLen == 1u);

    /* A wait ending, in each wait state: no query */
    for (seq = 0; seq < 3u; seq++)
    {
        static const uint32_t opens[] = { 0, 1u, SSF_SNTPC_CONFIG_MAX_SERVERS };
        static const SSFSNTPCState_t waits[] = { SSF_SNTPC_STATE_WAIT_START,
                                                 SSF_SNTPC_STATE_WAIT_POLL,
                                                 SSF_SNTPC_STATE_WAIT_RETRY };

        _SSFSNTPCUTStart3(&opts, servers, 0);
        if (seq == 0) opts.startJitterMax = SSF_TICKS_PER_SEC * 60u;
        if (seq == 2u)
        {
            uint8_t i;

            for (i = 0; i < SSF_SNTPC_CONFIG_MAX_SERVERS; i++)
            { _SSFSNTPCUTSrv(i, SSF_SNTPC_UT_SRV_SILENT, NULL); }
        }
        SSF_ASSERT(SSFSNTPCStart(&opts));
        if (seq == 0) _SSFSNTPCUTRunUntil(SSF_SNTPC_STATE_WAIT_START);
        else _SSFSNTPCUTRunOpens(opens[seq], waits[seq]);
        SSF_ASSERT(SSFSNTPCGetState() == waits[seq]);
        SSFSMPutEvent(SSF_SM_SNTPC, SSF_SM_EVENT_SNTPC_TO_WAIT);
        SSFSNTPCStop();
        _SSFSNTPCUTDrain();
        SSF_ASSERT(SSFSNTPCGetState() == SSF_SNTPC_STATE_STOPPED);
        SSF_ASSERT((_utFake.openLogLen == opens[seq]) && (_utAfterStop == 0));
    }
#else
    (void)seq;
#endif
    SSFSNTPCDeInit();
}

/* --------------------------------------------------------------------------------------------- */
/* Performs the ssfsntpc unit test.                                                              */
/* --------------------------------------------------------------------------------------------- */
void SSFSNTPCUnitTest(void)
{
    SSFSMInit(SSF_SM_MAX_ACTIVE_EVENTS, SSF_SM_MAX_ACTIVE_TIMERS);
    _SSFSNTPCUTContracts();
    _SSFSNTPCUTValidate();
    _SSFSNTPCUTDefaults();
    _SSFSNTPCUTStates();
    _SSFSNTPCUTRequest();
    _SSFSNTPCUTLength();
    _SSFSNTPCUTHeader();
    _SSFSNTPCUTMath();
    _SSFSNTPCUTEra();
    _SSFSNTPCUTStartDelay();
    _SSFSNTPCUTQuery();
    _SSFSNTPCUTFailures();
    _SSFSNTPCUTWaits();
    _SSFSNTPCUTStopEvery();
    _SSFSNTPCUTCallbacks();
#if SSF_SNTPC_CONFIG_MAX_SERVERS == 3u
    _SSFSNTPCUTFailover();
    _SSFSNTPCUTBackoff();
    _SSFSNTPCUTDisable();
    _SSFSNTPCUTRate();
    _SSFSNTPCUTRateSkip();
#endif
    _SSFSNTPCUTRateFloor();
    _SSFSNTPCUTAllServers();
    _SSFSNTPCUTStale();
    _SSFSNTPCUTStopQuiet();
    SSFSMDeInit();
}
#endif /* SSF_CONFIG_SNTPC_UNIT_TEST */
