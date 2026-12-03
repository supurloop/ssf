/* --------------------------------------------------------------------------------------------- */
/* Small System Framework                                                                        */
/*                                                                                               */
/* ssfsntpc.c                                                                                    */
/* Provides a non-blocking SNTPv4 client (RFC 5905 section 14) over a datagram transport.        */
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
#include "ssfstr.h"
#include "ssfsm.h"
#include "ssfcrypt.h"
#include "ssfprng.h"
#include "ssfsntpc.h"

/* --------------------------------------------------------------------------------------------- */
/* Defines                                                                                       */
/* --------------------------------------------------------------------------------------------- */
#define SSF_SNTPC_INIT_MAGIC (0x534e5450ul)   /* 'SNTP' */

/* NTP packet (RFC 5905 7.3) */
#define SSF_SNTPC_REQ_HEADER            (0x23u)              /* LI 0, VN 4, mode 3 (client) */
#define SSF_SNTPC_MODE_SERVER           (4u)
#define SSF_SNTPC_OFS_ROOT_DELAY        (4u)
#define SSF_SNTPC_OFS_ROOT_DISP         (8u)
#define SSF_SNTPC_OFS_REFID             (12u)
#define SSF_SNTPC_OFS_ORIGIN            (24u)
#define SSF_SNTPC_OFS_RECEIVE           (32u)
#define SSF_SNTPC_OFS_TRANSMIT          (40u)

/* Eras (RFC 5905 6): NTP seconds of the Unix epoch in era 0, and the era length */
#define SSF_SNTPC_NTP_UNIX_OFFSET       (2208988800ll)
#define SSF_SNTPC_NTP_ERA_SEC           (4294967296ll)

/* C8 limit in ticks; the largest local round trip the parser accepts (callers pass <= 60 s) */
#define SSF_SNTPC_MAX_ROOT_DIST_TICKS   (((SSFPortTick_t)SSF_SNTPC_CONFIG_MAX_ROOT_DIST_MS * \
                                          SSF_TICKS_PER_SEC) / 1000u)
#define SSF_SNTPC_MAX_RTT_TICKS         ((SSFPortTick_t)INT64_MAX / 2u)

/* SSF_SM_SNTPC must fit SSFSMId_t (int8_t) */
typedef char _SSFSNTPCSMIdRange[(SSF_SM_MAX <= 127) ? 1 : -1];

/* ssfsm pools (U08): one timer at a time; an API event, a timer event and a pump event at once */
typedef char _SSFSNTPCSMTimers[(SSF_SM_MAX_ACTIVE_TIMERS >= SSF_SNTPC_SM_TIMERS) ? 1 : -1];
typedef char _SSFSNTPCSMEvents[(SSF_SM_MAX_ACTIVE_EVENTS >= SSF_SNTPC_SM_EVENTS) ? 1 : -1];

/* --------------------------------------------------------------------------------------------- */
/* Module variables                                                                              */
/* --------------------------------------------------------------------------------------------- */
static SSFSNTPC_t _ssfsntpc;
#if SSF_CONFIG_SNTPC_UNIT_TEST == 1
bool _ssfSNTPCUTEntropyFail;
const SSFSNTPC_t * const _ssfSNTPCUT = &_ssfsntpc;
#endif

/* --------------------------------------------------------------------------------------------- */
/* Local prototypes                                                                              */
/* --------------------------------------------------------------------------------------------- */
static void _SSFSNTPCStateStopped(SSFSMEventId_t eid, const SSFSMData_t *data,
                                  SSFSMDataLen_t dataLen, SSFVoidFn_t *superHandler);
static void _SSFSNTPCStateWaitStart(SSFSMEventId_t eid, const SSFSMData_t *data,
                                    SSFSMDataLen_t dataLen, SSFVoidFn_t *superHandler);

/* --------------------------------------------------------------------------------------------- */
/* Reports an event to the app if an event callback is installed.                                */
/* --------------------------------------------------------------------------------------------- */
static void _SSFSNTPCReport(SSFSNTPCEvent_t event, uint8_t serverIndex)
{
    SSF_REQUIRE((event > SSF_SNTPC_EVENT_MIN) && (event < SSF_SNTPC_EVENT_MAX));

    if (_ssfsntpc.eventFn != NULL) _ssfsntpc.eventFn(_ssfsntpc.eventCtx, event, serverIndex);
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if bufLen bytes of entropy were read into buf, else false.                       */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFSNTPCGetEntropy(uint8_t *buf, uint16_t bufLen)
{
    SSF_REQUIRE(buf != NULL);

#if SSF_CONFIG_SNTPC_UNIT_TEST == 1
    if (_ssfSNTPCUTEntropyFail) return false;
#endif
    return SSFPortGetEntropy(buf, bufLen);
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if every option is acceptable, else false (U06; D10, D11).                       */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFSNTPCOptsOK(const SSFSNTPCOpts_t *opts)
{
    size_t len;
    uint8_t i;

    SSF_REQUIRE(opts != NULL);

    if ((opts->serverCount < 1u) || (opts->serverCount > SSF_SNTPC_CONFIG_MAX_SERVERS))
    { return false; }
    for (i = 0; i < opts->serverCount; i++)
    {
        SSFCStrIn_t host = opts->servers[i].host;

        /* Too long (no NUL within MAX_HOST_SIZE), empty, or an IPv6 literal (D11)? */
        if (SSFStrLen(host, SSF_SNTPC_CONFIG_MAX_HOST_SIZE, &len) == false) return false;
        if (len == 0) return false;
        if (memchr(host, ':', len) != NULL) return false;
    }
    if ((opts->pollSec != 0) &&
        ((opts->pollSec < SSF_SNTPC_POLL_SEC_MIN) || (opts->pollSec > SSF_SNTPC_POLL_SEC_MAX)))
    { return false; }
    if (opts->resolveTimeout > SSF_SNTPC_TIMEOUT_MAX) return false;
    if (opts->replyTimeout > SSF_SNTPC_TIMEOUT_MAX) return false;
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Writes the 48-byte SNTP request carrying nonce as its Transmit Timestamp (RFC 5905 7.3).      */
/* --------------------------------------------------------------------------------------------- */
static void _SSFSNTPCBuildRequest(uint8_t req[SSF_SNTPC_PKT_SIZE], uint64_t nonce)
{
    SSF_REQUIRE(req != NULL);
    SSF_REQUIRE(nonce != 0);   /* A zero Transmit would match a reply with a zero Origin */

    /* LI 0, VN 4, mode 3; every other field zero so the request reveals no clock (DMIN) */
    memset(req, 0, SSF_SNTPC_PKT_SIZE);
    req[0] = SSF_SNTPC_REQ_HEADER;
    SSF_PUTU64BE(&req[SSF_SNTPC_OFS_TRANSMIT], nonce);
}

/* --------------------------------------------------------------------------------------------- */
/* Returns a 32-bit NTP fraction of a second in ticks, rounded to nearest (may be a whole one).  */
/* --------------------------------------------------------------------------------------------- */
static SSFPortTick_t _SSFSNTPCFracToTicks(uint32_t frac)
{
    return (((uint64_t)frac * SSF_TICKS_PER_SEC) + 0x80000000ull) >> 32;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns an unsigned 16.16 NTP short value in ticks, divided by div, rounded up.               */
/* --------------------------------------------------------------------------------------------- */
static SSFPortTick_t _SSFSNTPCShortToTicksUp(uint32_t shortVal, uint32_t div)
{
    uint64_t scale = 65536ull * div;

    SSF_REQUIRE(div > 0);
    return (((uint64_t)shortVal * SSF_TICKS_PER_SEC) + scale - 1u) / scale;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns an NTP 32.32 timestamp as Unix time in ticks, inside the era window (RFC 5905 6).     */
/* --------------------------------------------------------------------------------------------- */
static SSFPortTick_t _SSFSNTPCNTPToUnixSys(uint64_t ntp)
{
    int64_t unixSec = (int64_t)(ntp >> 32) - SSF_SNTPC_NTP_UNIX_OFFSET;

    /* Before the pivot in era 0 means era 1 */
    if (unixSec < (int64_t)SSF_SNTPC_CONFIG_ERA_PIVOT_UNIX) unixSec += SSF_SNTPC_NTP_ERA_SEC;
    return ((SSFPortTick_t)unixSec * SSF_TICKS_PER_SEC) + _SSFSNTPCFracToTicks((uint32_t)ntp);
}

/* --------------------------------------------------------------------------------------------- */
/* Returns the C9 tolerance in ticks: 1 tick + 2^precision s, precision capped at 0 (U12).       */
/* --------------------------------------------------------------------------------------------- */
static SSFPortTick_t _SSFSNTPCDelayTolerance(int8_t precision)
{
    uint32_t shift;

    if (precision >= 0) return 1u + SSF_TICKS_PER_SEC;
    shift = (uint32_t)(-(int32_t)precision);
    /* Ticks per second is below 2^30, so past a shift of 40 the rounded-up value is 1 tick */
    if (shift >= 40u) return 2u;
    return 1u + ((SSF_TICKS_PER_SEC + (1ull << shift) - 1u) >> shift);
}

/* --------------------------------------------------------------------------------------------- */
/* Returns the result of checking a reply to the request carrying nonce, sent at local tick t1   */
/* and received at t4 (RFC 5905 8, 7.3, 7.4; checks C2..C9, U12..U14). Fills *timeOut for OK.    */
/* --------------------------------------------------------------------------------------------- */
static SSFSNTPCReply_t _SSFSNTPCParseReply(const uint8_t *buf, size_t len, uint64_t nonce,
                                           SSFPortTick_t t1, SSFPortTick_t t4,
                                           SSFSNTPCTime_t *timeOut)
{
    uint8_t li;
    uint8_t vn;
    uint8_t stratum;
    uint64_t t2;
    uint64_t t3;
    uint64_t srv;
    SSFPortTick_t rtt;
    SSFPortTick_t srvTicks;
    SSFPortTick_t tol;
    SSFPortTick_t t3Sys;
    SSFPortTick_t uncertainty;
    int64_t delay;

    SSF_REQUIRE(buf != NULL);
    SSF_REQUIRE(timeOut != NULL);
    SSF_REQUIRE(t4 >= t1);
    SSF_REQUIRE((t4 - t1) <= SSF_SNTPC_MAX_RTT_TICKS);

    /* C2: the header; anything after it (extension fields, MAC) is ignored */
    if (len < SSF_SNTPC_PKT_SIZE) return SSF_SNTPC_REPLY_BAD_LENGTH;

    /* C3: a server reply, NTPv4 or NTPv3 */
    li = (uint8_t)(buf[0] >> 6);
    vn = (uint8_t)((buf[0] >> 3) & 7u);
    if (((buf[0] & 7u) != SSF_SNTPC_MODE_SERVER) || ((vn != 3u) && (vn != 4u)))
    { return SSF_SNTPC_REPLY_BAD_HEADER; }

    /* C4: the reply to our request; a KoD is acted on only after this */
    if (SSF_GETU64BE(&buf[SSF_SNTPC_OFS_ORIGIN]) != nonce) return SSF_SNTPC_REPLY_BAD_ORIGIN;

    /* C5: Kiss-o'-Death, before C6 because a KoD usually carries LI 3 */
    stratum = buf[1];
    if (stratum == 0)
    {
        const uint8_t *code = &buf[SSF_SNTPC_OFS_REFID];

        if (memcmp(code, "DENY", 4) == 0) return SSF_SNTPC_REPLY_KOD_DENY;
        if (memcmp(code, "RSTR", 4) == 0) return SSF_SNTPC_REPLY_KOD_RSTR;
        if (memcmp(code, "RATE", 4) == 0) return SSF_SNTPC_REPLY_KOD_RATE;
        return SSF_SNTPC_REPLY_KOD_OTHER;
    }

    /* C6: the server is synchronized */
    if ((stratum >= 16u) || (li == 3u)) return SSF_SNTPC_REPLY_BAD_UNSYNC;

    /* C7 and U13: both server timestamps set, and T3 not before T2 */
    t2 = SSF_GETU64BE(&buf[SSF_SNTPC_OFS_RECEIVE]);
    t3 = SSF_GETU64BE(&buf[SSF_SNTPC_OFS_TRANSMIT]);
    if ((t2 == 0) || (t3 == 0)) return SSF_SNTPC_REPLY_BAD_TIMESTAMP;
    srv = t3 - t2;   /* Wraps correctly across an era boundary */
    if ((int64_t)srv < 0) return SSF_SNTPC_REPLY_BAD_TIMESTAMP;

    /* C9 / U12: delay = (T4 - T1) - (T3 - T2), negative only within the tolerance */
    rtt = t4 - t1;
    tol = _SSFSNTPCDelayTolerance((int8_t)buf[3]);
    /* A server interval 3 s past rtt is past any tolerance (at most 1 s + 1 tick); */
    /* refusing it here also keeps the multiply below from overflowing.              */
    if ((srv >> 32) >= ((rtt / SSF_TICKS_PER_SEC) + 3u)) return SSF_SNTPC_REPLY_BAD_DELAY;
    srvTicks = ((srv >> 32) * SSF_TICKS_PER_SEC) + _SSFSNTPCFracToTicks((uint32_t)srv);
    delay = (int64_t)rtt - (int64_t)srvTicks;
    if (delay < -(int64_t)tol) return SSF_SNTPC_REPLY_BAD_DELAY;
    if (delay < 0) delay = 0;

    /* C8 / U14: root distance, root delay and dispersion unsigned; halves rounded up */
    uncertainty = (((SSFPortTick_t)delay + 1u) / 2u) +
                  _SSFSNTPCShortToTicksUp(SSF_GETU32BE(&buf[SSF_SNTPC_OFS_ROOT_DELAY]), 2u) +
                  _SSFSNTPCShortToTicksUp(SSF_GETU32BE(&buf[SSF_SNTPC_OFS_ROOT_DISP]), 1u);
    if (uncertainty > SSF_SNTPC_MAX_ROOT_DIST_TICKS) return SSF_SNTPC_REPLY_BAD_DISTANCE;

    /* The server's clock at local tick T4 is T3 + delay / 2 */
    t3Sys = _SSFSNTPCNTPToUnixSys(t3);
    memset(timeOut, 0, sizeof(*timeOut));
    timeOut->unixSys = t3Sys + ((SSFPortTick_t)delay / 2u);
    timeOut->localTick = t4;
    timeOut->delay = (SSFPortTick_t)delay;
    timeOut->uncertainty = uncertainty;
    timeOut->stratum = stratum;
    timeOut->leap = li;
    memcpy(timeOut->refId, &buf[SSF_SNTPC_OFS_REFID], sizeof(timeOut->refId));
    return SSF_SNTPC_REPLY_OK;
}

/* --------------------------------------------------------------------------------------------- */
/* Handles state machine events in STOPPED.                                                      */
/* --------------------------------------------------------------------------------------------- */
static void _SSFSNTPCStateStopped(SSFSMEventId_t eid, const SSFSMData_t *data,
                                  SSFSMDataLen_t dataLen, SSFVoidFn_t *superHandler)
{
    SSF_REQUIRE((eid > SSF_SM_EVENT_MIN) && (eid < SSF_SM_EVENT_MAX));
    SSF_REQUIRE((data != NULL) || (dataLen == 0));
    SSF_REQUIRE(superHandler != NULL);

    switch (eid)
    {
    case SSF_SM_EVENT_ENTRY:
        _ssfsntpc.state = SSF_SNTPC_STATE_STOPPED;
        /* Silent at init: SSFSNTPCInit() enters this state before installing the callback */
        _SSFSNTPCReport(SSF_SNTPC_EVENT_STOPPED, 0);
        break;
    case SSF_SM_EVENT_SNTPC_START:
        SSFSMTran(_SSFSNTPCStateWaitStart);
        break;
    default:
        break;
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Handles state machine events in WAIT_START; the start delay timer arrives in SNTPC-M03.       */
/* --------------------------------------------------------------------------------------------- */
static void _SSFSNTPCStateWaitStart(SSFSMEventId_t eid, const SSFSMData_t *data,
                                    SSFSMDataLen_t dataLen, SSFVoidFn_t *superHandler)
{
    SSF_REQUIRE((eid > SSF_SM_EVENT_MIN) && (eid < SSF_SM_EVENT_MAX));
    SSF_REQUIRE((data != NULL) || (dataLen == 0));
    SSF_REQUIRE(superHandler != NULL);

    switch (eid)
    {
    case SSF_SM_EVENT_ENTRY:
        _ssfsntpc.state = SSF_SNTPC_STATE_WAIT_START;
        break;
    case SSF_SM_EVENT_SNTPC_STOP:
        SSFSMTran(_SSFSNTPCStateStopped);
        break;
    default:
        break;
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Initializes the SNTP client; SSFSMInit() must come first. STOPPED on return.                  */
/* --------------------------------------------------------------------------------------------- */
void SSFSNTPCInit(SSFNetTransport_t *dgramTransport, SSFSNTPCTimeFn_t timeFn,
                  void *timeCtxOpt, SSFSNTPCEventFn_t eventFnOpt, void *eventCtxOpt)
{
    uint8_t seed[SSF_PRNG_ENTROPY_SIZE];
    bool isSeeded;

    SSF_REQUIRE(_ssfsntpc.magic != SSF_SNTPC_INIT_MAGIC);
    SSF_REQUIRE(dgramTransport != NULL);
    SSF_REQUIRE(dgramTransport->open != NULL);
    SSF_REQUIRE(dgramTransport->pollOpen != NULL);
    SSF_REQUIRE(dgramTransport->send != NULL);
    SSF_REQUIRE(dgramTransport->recv != NULL);
    SSF_REQUIRE(dgramTransport->shutdown != NULL);
    SSF_REQUIRE(dgramTransport->close != NULL);
    SSF_REQUIRE(timeFn != NULL);
    SSF_REQUIRE((eventFnOpt != NULL) || (eventCtxOpt == NULL));

    memset(&_ssfsntpc, 0, sizeof(_ssfsntpc));

    /* SSFPortGetEntropy() blocks until it has entropy: a failure is a platform fault (U10a) */
    isSeeded = _SSFSNTPCGetEntropy(seed, (uint16_t)sizeof(seed));
    SSF_ASSERT(isSeeded);
    SSFPRNGInitContext(&_ssfsntpc.prng, seed, sizeof(seed));
    SSFCryptSecureZero(seed, sizeof(seed));

    _ssfsntpc.transport = dgramTransport;
    _ssfsntpc.timeFn = timeFn;
    _ssfsntpc.timeCtx = timeCtxOpt;
    SSFSMInitHandler(SSF_SM_SNTPC, _SSFSNTPCStateStopped);   /* Enters STOPPED */
    _ssfsntpc.magic = SSF_SNTPC_INIT_MAGIC;

    /* Installed after the initial state is entered so that entry does not report STOPPED */
    _ssfsntpc.eventFn = eventFnOpt;
    _ssfsntpc.eventCtx = eventCtxOpt;
}

/* --------------------------------------------------------------------------------------------- */
/* Deinitializes the SNTP client; only valid in STOPPED.                                         */
/* --------------------------------------------------------------------------------------------- */
void SSFSNTPCDeInit(void)
{
    SSF_REQUIRE(_ssfsntpc.magic == SSF_SNTPC_INIT_MAGIC);
    SSF_REQUIRE(_ssfsntpc.isStarted == false);
    SSF_REQUIRE(_ssfsntpc.state == SSF_SNTPC_STATE_STOPPED);

    SSFSMDeInitHandler(SSF_SM_SNTPC);
    SSFPRNGDeInitContext(&_ssfsntpc.prng);
    memset(&_ssfsntpc, 0, sizeof(_ssfsntpc));
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if the client started with a copy of opts, else false with nothing changed.      */
/* --------------------------------------------------------------------------------------------- */
bool SSFSNTPCStart(const SSFSNTPCOpts_t *opts)
{
    uint8_t i;

    SSF_REQUIRE(_ssfsntpc.magic == SSF_SNTPC_INIT_MAGIC);
    SSF_REQUIRE(_ssfsntpc.isStarted == false);
    SSF_REQUIRE(_ssfsntpc.state == SSF_SNTPC_STATE_STOPPED);
    SSF_REQUIRE(opts != NULL);
    SSF_REQUIRE(opts->servers != NULL);
    for (i = 0; (i < opts->serverCount) && (i < SSF_SNTPC_CONFIG_MAX_SERVERS); i++)
    { SSF_REQUIRE(opts->servers[i].host != NULL); }

    if (_SSFSNTPCOptsOK(opts) == false) return false;

    /* Copy, applying the defaults for 0 fields */
    _ssfsntpc.serverCount = opts->serverCount;
    _ssfsntpc.pollSec = (opts->pollSec == 0) ? SSF_SNTPC_POLL_SEC_DEFAULT : opts->pollSec;
    _ssfsntpc.resolveTimeout = (opts->resolveTimeout == 0) ? SSF_SNTPC_TIMEOUT_DEFAULT :
                                                             opts->resolveTimeout;
    _ssfsntpc.replyTimeout = (opts->replyTimeout == 0) ? SSF_SNTPC_TIMEOUT_DEFAULT :
                                                         opts->replyTimeout;
    _ssfsntpc.startJitterMax = (opts->startJitterMax == 0) ? SSF_SNTPC_START_JITTER_DEFAULT :
                                                             opts->startJitterMax;
    memset(_ssfsntpc.servers, 0, sizeof(_ssfsntpc.servers));
    for (i = 0; i < opts->serverCount; i++)
    {
        SSFSNTPCServerCtx_t *sv = &_ssfsntpc.servers[i];

        SSF_ASSERT(SSFStrCpy(sv->host, sizeof(sv->host), NULL, opts->servers[i].host,
                             sizeof(sv->host)));
        sv->port = (opts->servers[i].port == 0) ? (uint16_t)SSF_SNTPC_PORT_DEFAULT :
                                                  opts->servers[i].port;
        sv->pollSec = _ssfsntpc.pollSec;
    }

    _ssfsntpc.isStarted = true;
    SSFSMPutEvent(SSF_SM_SNTPC, SSF_SM_EVENT_SNTPC_START);
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Stops the client; valid exactly once per successful Start(). STOPPED is reported later.       */
/* --------------------------------------------------------------------------------------------- */
void SSFSNTPCStop(void)
{
    SSF_REQUIRE(_ssfsntpc.magic == SSF_SNTPC_INIT_MAGIC);
    SSF_REQUIRE(_ssfsntpc.isStarted);

    _ssfsntpc.isStarted = false;
    SSFSMPutEvent(SSF_SM_SNTPC, SSF_SM_EVENT_SNTPC_STOP);
}

/* --------------------------------------------------------------------------------------------- */
/* Pumps transport I/O; returns true if more work is immediately available. Nothing yet (M01).   */
/* --------------------------------------------------------------------------------------------- */
bool SSFSNTPCTask(SSFPortTick_t *nextTimeoutOpt)
{
    SSF_REQUIRE(_ssfsntpc.magic == SSF_SNTPC_INIT_MAGIC);

    (void)nextTimeoutOpt;
    return false;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns the client's state.                                                                   */
/* --------------------------------------------------------------------------------------------- */
SSFSNTPCState_t SSFSNTPCGetState(void)
{
    SSF_REQUIRE(_ssfsntpc.magic == SSF_SNTPC_INIT_MAGIC);
    return _ssfsntpc.state;
}


#if SSF_CONFIG_SNTPC_UNIT_TEST == 1
/* --------------------------------------------------------------------------------------------- */
/* Unit test access to the codec.                                                                */
/* --------------------------------------------------------------------------------------------- */
void _SSFSNTPCBuildRequestForTest(uint8_t req[SSF_SNTPC_PKT_SIZE], uint64_t nonce)
{
    _SSFSNTPCBuildRequest(req, nonce);
}

SSFSNTPCReply_t _SSFSNTPCParseReplyForTest(const uint8_t *buf, size_t len, uint64_t nonce,
                                           SSFPortTick_t t1, SSFPortTick_t t4,
                                           SSFSNTPCTime_t *timeOut)
{
    return _SSFSNTPCParseReply(buf, len, nonce, t1, t4, timeOut);
}

SSFPortTick_t _SSFSNTPCNTPToUnixSysForTest(uint64_t ntp)
{
    return _SSFSNTPCNTPToUnixSys(ntp);
}
#endif /* SSF_CONFIG_SNTPC_UNIT_TEST */
