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
#define SSF_SNTPC_UT_NAME            "pool.ntp.org"
#define SSF_SNTPC_UT_IPV4            "192.0.2.1"
#define SSF_SNTPC_UT_NAME2           "time.example.com"

static uint32_t _utTimeCount;
static uint32_t _utEventCount[SSF_SNTPC_EVENT_MAX];
static uint32_t _utTimeCtx;
static uint32_t _utEventCtx;

/* --------------------------------------------------------------------------------------------- */
/* Fake datagram transport: M01 never touches the network, so every operation fails the test.    */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFSNTPCUTOpen(SSFNetTransport_t *t, SSFCStrIn_t hostStr, size_t hostSize,
                            uint16_t port)
{
    (void)t; (void)hostStr; (void)hostSize; (void)port;
    SSF_ASSERT(false);
    return false;
}
static SSFNetIOResult_t _SSFSNTPCUTPollOpen(SSFNetTransport_t *t)
{
    (void)t;
    SSF_ASSERT(false);
    return SSF_NET_IO_ERROR;
}
static SSFNetIOResult_t _SSFSNTPCUTSend(SSFNetTransport_t *t, const uint8_t *buf, size_t bufLen,
                                        size_t *sentOut)
{
    (void)t; (void)buf; (void)bufLen; (void)sentOut;
    SSF_ASSERT(false);
    return SSF_NET_IO_ERROR;
}
static SSFNetIOResult_t _SSFSNTPCUTRecv(SSFNetTransport_t *t, uint8_t *buf, size_t bufSize,
                                        size_t *gotOut)
{
    (void)t; (void)buf; (void)bufSize; (void)gotOut;
    SSF_ASSERT(false);
    return SSF_NET_IO_ERROR;
}
static SSFNetIOResult_t _SSFSNTPCUTShutdown(SSFNetTransport_t *t)
{
    (void)t;
    SSF_ASSERT(false);
    return SSF_NET_IO_ERROR;
}
static void _SSFSNTPCUTClose(SSFNetTransport_t *t)
{
    (void)t;
    SSF_ASSERT(false);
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
    SSF_ASSERT(ctx == &_utTimeCtx);
    SSF_ASSERT(t != NULL);
    _utTimeCount++;
}

/* --------------------------------------------------------------------------------------------- */
/* Counts events by type.                                                                        */
/* --------------------------------------------------------------------------------------------- */
static void _SSFSNTPCUTEventFn(void *ctx, SSFSNTPCEvent_t event, uint8_t serverIndex)
{
    SSF_ASSERT(ctx == &_utEventCtx);
    SSF_ASSERT((event > SSF_SNTPC_EVENT_MIN) && (event < SSF_SNTPC_EVENT_MAX));
    (void)serverIndex;
    _utEventCount[event]++;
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

    memcpy(&before, _ssfSNTPCUT, sizeof(before));
    SSF_ASSERT(SSFSNTPCStart(opts) == false);
    SSF_ASSERT(memcmp(&before, _ssfSNTPCUT, sizeof(before)) == 0);
    SSF_ASSERT(SSFSNTPCGetState() == SSF_SNTPC_STATE_STOPPED);
}

/* --------------------------------------------------------------------------------------------- */
/* Asserts Start() with opts succeeds, then stops the client again.                              */
/* --------------------------------------------------------------------------------------------- */
static void _SSFSNTPCUTAccepted(const SSFSNTPCOpts_t *opts)
{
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
    _ssfSNTPCUTEntropyFail = true;
    SSF_ASSERT_TEST(_SSFSNTPCUTInit());
    _ssfSNTPCUTEntropyFail = false;
    SSF_ASSERT(_ssfSNTPCUT->magic == 0);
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
    SSF_ASSERT(strcmp(_ssfSNTPCUT->servers[0].host, host) == 0);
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
    SSF_ASSERT(_ssfSNTPCUT->pollSec == SSF_SNTPC_POLL_SEC_MIN);
    opts.pollSec = SSF_SNTPC_POLL_SEC_MAX;
    _SSFSNTPCUTAccepted(&opts);
    SSF_ASSERT(_ssfSNTPCUT->pollSec == SSF_SNTPC_POLL_SEC_MAX);

    /* Timeouts */
    _SSFSNTPCUTOpts(&opts, servers, 1);
    opts.resolveTimeout = SSF_SNTPC_TIMEOUT_MAX + 1u;
    _SSFSNTPCUTRefused(&opts);
    opts.resolveTimeout = SSF_SNTPC_TIMEOUT_MAX;
    opts.replyTimeout = SSF_SNTPC_TIMEOUT_MAX + 1u;
    _SSFSNTPCUTRefused(&opts);
    opts.replyTimeout = SSF_SNTPC_TIMEOUT_MAX;
    _SSFSNTPCUTAccepted(&opts);
    SSF_ASSERT(_ssfSNTPCUT->resolveTimeout == SSF_SNTPC_TIMEOUT_MAX);
    SSF_ASSERT(_ssfSNTPCUT->replyTimeout == SSF_SNTPC_TIMEOUT_MAX);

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
    SSF_ASSERT(SSFSNTPCStart(&opts));
    SSF_ASSERT(_ssfSNTPCUT->serverCount == SSF_SNTPC_CONFIG_MAX_SERVERS);
    SSF_ASSERT(_ssfSNTPCUT->pollSec == SSF_SNTPC_POLL_SEC_DEFAULT);
    SSF_ASSERT(_ssfSNTPCUT->resolveTimeout == SSF_SNTPC_TIMEOUT_DEFAULT);
    SSF_ASSERT(_ssfSNTPCUT->replyTimeout == SSF_SNTPC_TIMEOUT_DEFAULT);
    SSF_ASSERT(_ssfSNTPCUT->startJitterMax == SSF_SNTPC_START_JITTER_DEFAULT);
    for (i = 0; i < SSF_SNTPC_CONFIG_MAX_SERVERS; i++)
    {
        SSF_ASSERT(strcmp(_ssfSNTPCUT->servers[i].host, servers[i].host) == 0);
        SSF_ASSERT(_ssfSNTPCUT->servers[i].port == SSF_SNTPC_PORT_DEFAULT);
        SSF_ASSERT(_ssfSNTPCUT->servers[i].pollSec == SSF_SNTPC_POLL_SEC_DEFAULT);
        SSF_ASSERT(_ssfSNTPCUT->servers[i].isDisabled == false);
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
    SSF_ASSERT(SSFSNTPCStart(&opts));
    memset(host, 'x', sizeof(host) - 1u);
    servers[0].port = 9u;
    memset(&opts, 0xff, sizeof(opts));
    SSF_ASSERT(_ssfSNTPCUT->serverCount == 1u);
    SSF_ASSERT(strcmp(_ssfSNTPCUT->servers[0].host, SSF_SNTPC_UT_NAME2) == 0);
    SSF_ASSERT(_ssfSNTPCUT->servers[0].port == 1123u);
    SSF_ASSERT(_ssfSNTPCUT->servers[0].pollSec == 7200u);
    SSF_ASSERT(_ssfSNTPCUT->pollSec == 7200u);
    SSF_ASSERT(_ssfSNTPCUT->resolveTimeout == 3u);
    SSF_ASSERT(_ssfSNTPCUT->replyTimeout == 4u);
    SSF_ASSERT(_ssfSNTPCUT->startJitterMax == 5u);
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
    SSF_ASSERT(_ssfSNTPCUT->isStarted);
#if SSF_CONFIG_ENABLE_THREAD_SUPPORT == 1
    SSF_ASSERT(SSFSNTPCGetState() == SSF_SNTPC_STATE_STOPPED);   /* START not handled yet */
#endif
    _SSFSNTPCUTDrain();
    SSF_ASSERT(SSFSNTPCGetState() == SSF_SNTPC_STATE_WAIT_START);
    SSFSNTPCStop();
    SSF_ASSERT(_ssfSNTPCUT->isStarted == false);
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
    SSF_ASSERT(_ssfSNTPCUT->magic == 0);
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
/* Performs the ssfsntpc unit test.                                                              */
/* --------------------------------------------------------------------------------------------- */
void SSFSNTPCUnitTest(void)
{
    SSFSMInit(SSF_SM_MAX_ACTIVE_EVENTS, SSF_SM_MAX_ACTIVE_TIMERS);
    _SSFSNTPCUTContracts();
    _SSFSNTPCUTValidate();
    _SSFSNTPCUTDefaults();
    _SSFSNTPCUTStates();
    SSFSMDeInit();
}
#endif /* SSF_CONFIG_SNTPC_UNIT_TEST */
