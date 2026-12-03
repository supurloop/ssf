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
/* Reply fields; _SSFSNTPCUTReplyEncode() writes them in wire order.                             */
/* --------------------------------------------------------------------------------------------- */
#define SSF_SNTPC_UT_NONCE     (0x0123456789abcdefull)
#define SSF_SNTPC_UT_T2        (0xedc74a0000000000ull)   /* 2026-06-01 00:00:00 UTC */
#define SSF_SNTPC_UT_T2_SYS    (1780272000000ull)
#define SSF_SNTPC_UT_20MS      (85899346ull)             /* 0.020 s in 32.32, rounds to 20 ms */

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
        res = _SSFSNTPCParseReplyForTest(heap, lens[i], SSF_SNTPC_UT_NONCE, 0, 100u, &t);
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
    static const struct { const char *code; SSFSNTPCReply_t res; } kods[] =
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
        SSF_ASSERT(_SSFSNTPCUTParse(&r, 0, 100u, NULL) ==
                   ((v == 4u) ? SSF_SNTPC_REPLY_OK : SSF_SNTPC_REPLY_BAD_HEADER));
        _SSFSNTPCUTReplyInit(&r);
        r.vn = v;
        SSF_ASSERT(_SSFSNTPCUTParse(&r, 0, 100u, NULL) ==
                   (((v == 3u) || (v == 4u)) ? SSF_SNTPC_REPLY_OK : SSF_SNTPC_REPLY_BAD_HEADER));
    }

    /* C4: any one origin bit wrong, also on a KoD */
    for (i = 0; i < 64u; i++)
    {
        _SSFSNTPCUTReplyInit(&r);
        r.origin ^= (1ull << i);
        SSF_ASSERT(_SSFSNTPCUTParse(&r, 0, 100u, NULL) == SSF_SNTPC_REPLY_BAD_ORIGIN);
        r.stratum = 0;
        memcpy(r.refId, "DENY", 4);
        SSF_ASSERT(_SSFSNTPCUTParse(&r, 0, 100u, NULL) == SSF_SNTPC_REPLY_BAD_ORIGIN);
    }

    /* C5: kiss codes, matched exactly; a KoD with LI 3 and zero timestamps is still a KoD */
    for (i = 0; i < (sizeof(kods) / sizeof(kods[0])); i++)
    {
        _SSFSNTPCUTReplyInit(&r);
        r.stratum = 0;
        memcpy(r.refId, kods[i].code, 4);
        SSF_ASSERT(_SSFSNTPCUTParse(&r, 0, 100u, NULL) == kods[i].res);
        r.li = 3u;
        r.rx = 0;
        r.tx = 0;
        r.rootDelay = UINT32_MAX;
        SSF_ASSERT(_SSFSNTPCUTParse(&r, 0, 100u, NULL) == kods[i].res);
    }

    /* C6: unsynchronized */
    _SSFSNTPCUTReplyInit(&r);
    r.stratum = 16u;
    SSF_ASSERT(_SSFSNTPCUTParse(&r, 0, 100u, NULL) == SSF_SNTPC_REPLY_BAD_UNSYNC);
    r.stratum = 17u;
    SSF_ASSERT(_SSFSNTPCUTParse(&r, 0, 100u, NULL) == SSF_SNTPC_REPLY_BAD_UNSYNC);
    r.stratum = 255u;
    SSF_ASSERT(_SSFSNTPCUTParse(&r, 0, 100u, NULL) == SSF_SNTPC_REPLY_BAD_UNSYNC);
    _SSFSNTPCUTReplyInit(&r);
    r.li = 3u;
    SSF_ASSERT(_SSFSNTPCUTParse(&r, 0, 100u, NULL) == SSF_SNTPC_REPLY_BAD_UNSYNC);
    for (v = 0; v < 3u; v++)
    {
        r.li = v;
        r.stratum = (uint8_t)((v == 0) ? 1u : 15u);
        SSF_ASSERT(_SSFSNTPCUTParse(&r, 0, 100u, &t) == SSF_SNTPC_REPLY_OK);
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

    /* C7 and U13 */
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

    /* C9 / U12: precision -20 => tolerance 1 + 1 tick */
    _SSFSNTPCUTReplyInit(&r);
    SSF_ASSERT(_SSFSNTPCUTParse(&r, 0, 18u, &t) == SSF_SNTPC_REPLY_OK);   /* delay -2 */
    SSF_ASSERT((t.delay == 0) && (t.unixSys == t3Sys) && (t.uncertainty == 0));
    SSF_ASSERT(_SSFSNTPCUTParse(&r, 0, 17u, NULL) == SSF_SNTPC_REPLY_BAD_DELAY);
    /* precision -6 => 1 + ceil(15.625) */
    r.precision = -6;
    SSF_ASSERT(_SSFSNTPCUTParse(&r, 0, 3u, NULL) == SSF_SNTPC_REPLY_OK);    /* delay -17 */
    SSF_ASSERT(_SSFSNTPCUTParse(&r, 0, 2u, NULL) == SSF_SNTPC_REPLY_BAD_DELAY);
    /* precision -128 => 1 + 1; 0 => 1 + 1000; above 0 capped at 0 */
    r.precision = -128;
    SSF_ASSERT(_SSFSNTPCUTParse(&r, 0, 18u, NULL) == SSF_SNTPC_REPLY_OK);
    SSF_ASSERT(_SSFSNTPCUTParse(&r, 0, 17u, NULL) == SSF_SNTPC_REPLY_BAD_DELAY);
    r.tx = r.rx + (2ull << 32);                       /* server interval 2 s */
    r.precision = 0;
    SSF_ASSERT(_SSFSNTPCUTParse(&r, 0, 999u, NULL) == SSF_SNTPC_REPLY_OK);  /* delay -1001 */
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

    /* C8: 40 + ceil(62914 / 65.536 = 959.99) = 1000 is at the limit; 62915 -> 1001 */
    _SSFSNTPCUTReplyInit(&r);
    r.rootDisp = 62914u;
    SSF_ASSERT(_SSFSNTPCUTParse(&r, 0, 100u, &t) == SSF_SNTPC_REPLY_OK);
    SSF_ASSERT(t.uncertainty == (SSF_SNTPC_CONFIG_MAX_ROOT_DIST_MS * SSF_TICKS_PER_SEC / 1000u));
    r.rootDisp = 62915u;
    SSF_ASSERT(_SSFSNTPCUTParse(&r, 0, 100u, NULL) == SSF_SNTPC_REPLY_BAD_DISTANCE);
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

    /* T2 and T3 straddle the 2036 wrap: interval 0.125 s, delay 75, time T3 + 37 */
    _SSFSNTPCUTReplyInit(&r);
    r.rx = 0xfffffffff0000000ull;
    r.tx = 0x0000000010000000ull;
    SSF_ASSERT(_SSFSNTPCUTParse(&r, 0, 200u, &t) == SSF_SNTPC_REPLY_OK);
    SSF_ASSERT(t.delay == 75u);
    SSF_ASSERT(t.unixSys == (_SSFSNTPCNTPToUnixSysForTest(r.tx) + 37u));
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
    SSFSMDeInit();
}
#endif /* SSF_CONFIG_SNTPC_UNIT_TEST */
