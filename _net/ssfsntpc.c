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
/* First time refused, in ticks: a server clock before the pivot reads as after this */
#define SSF_SNTPC_UNIX_SYS_END          (((SSFPortTick_t)SSF_SNTPC_CONFIG_ERA_PIVOT_UNIX + \
                                          0x80000000ull) * SSF_TICKS_PER_SEC)

/* Root distance limit in ticks; the largest local round trip the parser accepts */
#define SSF_SNTPC_MAX_ROOT_DIST_TICKS   (((SSFPortTick_t)SSF_SNTPC_CONFIG_MAX_ROOT_DIST_MS * \
                                          SSF_TICKS_PER_SEC) / 1000u)
#define SSF_SNTPC_MAX_RTT_TICKS         ((SSFPortTick_t)INT64_MAX / 2u)

/* The first retry wait after a failed pass; datagrams read per pump call */
#define SSF_SNTPC_RETRY_TICKS           ((SSFPortTick_t)SSF_TICKS_PER_SEC * 70u)
#define SSF_SNTPC_MAX_READS_PER_TASK    (4u)

/* SSF_SM_SNTPC must fit SSFSMId_t (int8_t) */
typedef char _SSFSNTPCSMIdRange[(SSF_SM_MAX <= 127) ? 1 : -1];

/* ssfsm pools: one timer at a time; an API event, a timer event and a pump event at once */
typedef char _SSFSNTPCSMTimers[(SSF_SM_MAX_ACTIVE_TIMERS >= SSF_SNTPC_SM_TIMERS) ? 1 : -1];
typedef char _SSFSNTPCSMEvents[(SSF_SM_MAX_ACTIVE_EVENTS >= SSF_SNTPC_SM_EVENTS) ? 1 : -1];

/* --------------------------------------------------------------------------------------------- */
/* Module variables                                                                              */
/* --------------------------------------------------------------------------------------------- */
static SSFSNTPC_t _ssfsntpc;
#if SSF_CONFIG_SNTPC_UNIT_TEST == 1
bool _ssfsntpcUTEntropyFail;
SSFPortTick_t _ssfsntpcUTLastWait;
const SSFSNTPC_t * const _SSFSNTPCUTView = &_ssfsntpc;
#endif

/* --------------------------------------------------------------------------------------------- */
/* Local prototypes                                                                              */
/* --------------------------------------------------------------------------------------------- */
static void _SSFSNTPCStateStopped(SSFSMEventId_t eid, const SSFSMData_t *data,
                                  SSFSMDataLen_t dataLen, SSFVoidFn_t *superHandler);
static void _SSFSNTPCStateWaitStart(SSFSMEventId_t eid, const SSFSMData_t *data,
                                    SSFSMDataLen_t dataLen, SSFVoidFn_t *superHandler);
static void _SSFSNTPCStateOpening(SSFSMEventId_t eid, const SSFSMData_t *data,
                                  SSFSMDataLen_t dataLen, SSFVoidFn_t *superHandler);
static void _SSFSNTPCStateAwaitReply(SSFSMEventId_t eid, const SSFSMData_t *data,
                                     SSFSMDataLen_t dataLen, SSFVoidFn_t *superHandler);
static void _SSFSNTPCStateWaitPoll(SSFSMEventId_t eid, const SSFSMData_t *data,
                                   SSFSMDataLen_t dataLen, SSFVoidFn_t *superHandler);
static void _SSFSNTPCStateWaitRetry(SSFSMEventId_t eid, const SSFSMData_t *data,
                                    SSFSMDataLen_t dataLen, SSFVoidFn_t *superHandler);
static void _SSFSNTPCStateDisabled(SSFSMEventId_t eid, const SSFSMData_t *data,
                                   SSFSMDataLen_t dataLen, SSFVoidFn_t *superHandler);

/* --------------------------------------------------------------------------------------------- */
/* Reports an event to the app if an event callback is installed.                                */
/* --------------------------------------------------------------------------------------------- */
static void _SSFSNTPCReport(SSFSNTPCEvent_t event, uint8_t serverIndex)
{
    SSF_REQUIRE((event > SSF_SNTPC_EVENT_MIN) && (event < SSF_SNTPC_EVENT_MAX));

    if (_ssfsntpc.eventFn == NULL) return;
    _ssfsntpc.callbackDepth++;
    _ssfsntpc.eventFn(_ssfsntpc.eventCtx, event, serverIndex);
    _ssfsntpc.callbackDepth--;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if bufLen bytes of entropy were read into bufOut, else false.                    */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFSNTPCGetEntropy(uint8_t *bufOut, uint16_t bufLen)
{
    SSF_REQUIRE(bufOut != NULL);
    SSF_REQUIRE(bufLen > 0);

#if SSF_CONFIG_SNTPC_UNIT_TEST == 1
    if (_ssfsntpcUTEntropyFail) return false;
#endif
    return SSFPortGetEntropy(bufOut, bufLen);
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if every option is acceptable, else false.                                       */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFSNTPCOptsOK(const SSFSNTPCOpts_t *opts)
{
    size_t len;
    uint8_t i;

    SSF_REQUIRE(opts != NULL);

    /* Is the server count out of range? */
    if ((opts->serverCount < 1u) || (opts->serverCount > SSF_SNTPC_CONFIG_MAX_SERVERS))
    {
        /* Yes */
        return false;
    }
    for (i = 0; i < opts->serverCount; i++)
    {
        SSFCStrIn_t host = opts->servers[i].host;

        /* Too long (no NUL within MAX_HOST_SIZE), empty, or an IPv6 literal? */
        if (SSFStrLen(host, SSF_SNTPC_CONFIG_MAX_HOST_SIZE, &len) == false) return false;
        if (len == 0) return false;
        if (memchr(host, ':', len) != NULL) return false;
    }
    /* Is a poll interval given, and out of range? */
    if ((opts->pollSec != 0) &&
        ((opts->pollSec < SSF_SNTPC_POLL_SEC_MIN) || (opts->pollSec > SSF_SNTPC_POLL_SEC_MAX)))
    {
        /* Yes */
        return false;
    }
    /* Is a shortest retry after a RATE given, and out of range? */
    if ((opts->rateFloorSec != 0) &&
        ((opts->rateFloorSec < SSF_SNTPC_RATE_FLOOR_SEC_MIN) ||
         (opts->rateFloorSec > SSF_SNTPC_RATE_FLOOR_SEC_MAX)))
    {
        /* Yes */
        return false;
    }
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
    SSF_REQUIRE(nonce != 0);

    /* LI 0, VN 4, mode 3; every other field zero so the request reveals no clock */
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
    return ((((uint64_t)shortVal * SSF_TICKS_PER_SEC) + scale) - 1u) / scale;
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
/* Returns the negative delay tolerance in ticks: 1 tick + 2^precision s, precision capped at 0. */
/* --------------------------------------------------------------------------------------------- */
static SSFPortTick_t _SSFSNTPCDelayTolerance(int8_t precision)
{
    uint32_t shift;

    if (precision >= 0) return 1u + SSF_TICKS_PER_SEC;
    shift = (uint32_t)(-(int32_t)precision);
    /* Ticks per second is below 2^30, so past a shift of 40 the rounded-up value is 1 tick */
    if (shift >= 40u) return 2u;
    return 1u + (((SSF_TICKS_PER_SEC + (1ull << shift)) - 1u) >> shift);
}

/* --------------------------------------------------------------------------------------------- */
/* Returns the check result of a reply to nonce sent at t1, received at t4; *timeOut set if OK.  */
/* --------------------------------------------------------------------------------------------- */
static SSFSNTPCReply_t _SSFSNTPCParseReply(const uint8_t *buf, size_t bufLen, uint64_t nonce,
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

    /* The header is required; anything after it (extension fields, MAC) is ignored */
    if (bufLen < SSF_SNTPC_PKT_SIZE) return SSF_SNTPC_REPLY_BAD_LENGTH;

    li = (uint8_t)(buf[0] >> 6);
    vn = (uint8_t)((buf[0] >> 3) & 7u);
    /* Is it something other than an NTPv4 or NTPv3 server reply? */
    if (((buf[0] & 7u) != SSF_SNTPC_MODE_SERVER) || ((vn != 3u) && (vn != 4u)))
    {
        /* Yes */
        return SSF_SNTPC_REPLY_BAD_HEADER;
    }

    /* Only the reply to our request counts; a KoD is acted on only after this */
    if (SSF_GETU64BE(&buf[SSF_SNTPC_OFS_ORIGIN]) != nonce) return SSF_SNTPC_REPLY_BAD_ORIGIN;

    /* Is it a Kiss-o'-Death? Checked before LI because a KoD usually carries LI 3 */
    stratum = buf[1];
    if (stratum == 0)
    {
        const uint8_t *code = &buf[SSF_SNTPC_OFS_REFID];

        /* Yes, which code? */
        if (memcmp(code, "DENY", 4) == 0) return SSF_SNTPC_REPLY_KOD_DENY;
        if (memcmp(code, "RSTR", 4) == 0) return SSF_SNTPC_REPLY_KOD_RSTR;
        if (memcmp(code, "RATE", 4) == 0) return SSF_SNTPC_REPLY_KOD_RATE;
        return SSF_SNTPC_REPLY_KOD_OTHER;
    }

    /* Is the server unsynchronized? */
    if ((stratum >= 16u) || (li == 3u))
    {
        /* Yes */
        return SSF_SNTPC_REPLY_BAD_UNSYNC;
    }

    t2 = SSF_GETU64BE(&buf[SSF_SNTPC_OFS_RECEIVE]);
    t3 = SSF_GETU64BE(&buf[SSF_SNTPC_OFS_TRANSMIT]);
    /* Is a server timestamp unset? */
    if ((t2 == 0) || (t3 == 0))
    {
        /* Yes */
        return SSF_SNTPC_REPLY_BAD_TIMESTAMP;
    }
    srv = t3 - t2;   /* Wraps correctly across an era boundary */
    if ((int64_t)srv < 0) return SSF_SNTPC_REPLY_BAD_TIMESTAMP;

    /* delay = (T4 - T1) - (T3 - T2), negative only within the tolerance */
    rtt = t4 - t1;
    tol = _SSFSNTPCDelayTolerance((int8_t)buf[3]);
    /* Past any tolerance by 3 s; refused here so the multiply below cannot overflow */
    if ((srv >> 32) >= ((rtt / SSF_TICKS_PER_SEC) + 3u)) return SSF_SNTPC_REPLY_BAD_DELAY;
    srvTicks = ((srv >> 32) * SSF_TICKS_PER_SEC) + _SSFSNTPCFracToTicks((uint32_t)srv);
    delay = (int64_t)rtt - (int64_t)srvTicks;
    if (delay < -(int64_t)tol) return SSF_SNTPC_REPLY_BAD_DELAY;
    if (delay < 0) delay = 0;

    /* Root distance, root delay and dispersion unsigned; halves rounded up */
    uncertainty = (((SSFPortTick_t)delay + 1u) / 2u) +
                  _SSFSNTPCShortToTicksUp(SSF_GETU32BE(&buf[SSF_SNTPC_OFS_ROOT_DELAY]), 2u) +
                  _SSFSNTPCShortToTicksUp(SSF_GETU32BE(&buf[SSF_SNTPC_OFS_ROOT_DISP]), 1u);
    if (uncertainty > SSF_SNTPC_MAX_ROOT_DIST_TICKS) return SSF_SNTPC_REPLY_BAD_DISTANCE;

    /* The server's clock at local tick T4 is T3 + delay / 2 */
    t3Sys = _SSFSNTPCNTPToUnixSys(t3);
    /* Is it over half an era past the pivot, so more likely a clock from before it? */
    if (t3Sys >= SSF_SNTPC_UNIX_SYS_END)
    {
        /* Yes */
        return SSF_SNTPC_REPLY_BAD_TIMESTAMP;
    }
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
/* Returns a random value from the client's generator.                                           */
/* --------------------------------------------------------------------------------------------- */
static uint64_t _SSFSNTPCRandom64(void)
{
    uint8_t r[sizeof(uint64_t)];

    SSFPRNGGetRandom(&_ssfsntpc.prng, r, sizeof(r));
    return SSF_GETU64BE(r);
}

/* --------------------------------------------------------------------------------------------- */
/* Returns a random value from 0 to max inclusive.                                               */
/* --------------------------------------------------------------------------------------------- */
static uint64_t _SSFSNTPCRandomUpTo(uint64_t max)
{
    uint64_t r = _SSFSNTPCRandom64();

    /* The modulo bias is below 2^-30 for every range used here */
    if (max == UINT64_MAX) return r;
    return r % (max + 1u);
}

/* --------------------------------------------------------------------------------------------- */
/* Returns base ticks less a random 0 to 10%, so base stays the longest wait.                    */
/* --------------------------------------------------------------------------------------------- */
static SSFPortTick_t _SSFSNTPCJitter(SSFPortTick_t base)
{
    return base - _SSFSNTPCRandomUpTo(base / 10u);
}

/* --------------------------------------------------------------------------------------------- */
/* Returns the wait before the next poll of pollSec, jittered.                                   */
/* --------------------------------------------------------------------------------------------- */
static SSFPortTick_t _SSFSNTPCPollWait(uint32_t pollSec)
{
    SSF_REQUIRE((pollSec >= SSF_SNTPC_POLL_SEC_MIN) && (pollSec <= SSF_SNTPC_POLL_SEC_MAX));

    return _SSFSNTPCJitter((SSFPortTick_t)pollSec * SSF_TICKS_PER_SEC);
}

/* --------------------------------------------------------------------------------------------- */
/* Starts the TO_WAIT timer for interval ticks (from a state handler).                           */
/* --------------------------------------------------------------------------------------------- */
static void _SSFSNTPCStartWait(SSFPortTick_t interval)
{
#if SSF_CONFIG_SNTPC_UNIT_TEST == 1
    _ssfsntpcUTLastWait = interval;
#endif
    SSFSMStartTimer(SSF_SM_EVENT_SNTPC_TO_WAIT, interval);
}

/* --------------------------------------------------------------------------------------------- */
/* Closes the transport if a query holds it.                                                     */
/* --------------------------------------------------------------------------------------------- */
static void _SSFSNTPCClose(void)
{
    SSF_REQUIRE(_ssfsntpc.transport != NULL);

    if (_ssfsntpc.isTransportOpen == false) return;
    _ssfsntpc.transport->close(_ssfsntpc.transport);
    _ssfsntpc.isTransportOpen = false;
}

/* --------------------------------------------------------------------------------------------- */
/* Tells the machine what the pump found, once per state.                                        */
/* --------------------------------------------------------------------------------------------- */
static void _SSFSNTPCPostOutcome(SSFSMEventId_t eid)
{
    SSF_REQUIRE((eid == SSF_SM_EVENT_SNTPC_SENT) || (eid == SSF_SM_EVENT_SNTPC_REPLY) ||
                (eid == SSF_SM_EVENT_SNTPC_IO_FAIL));
    SSF_REQUIRE(_ssfsntpc.isOutcomePosted == false);

    /* Tagged with the query, so an outcome still queued when the query ends is ignored */
    _ssfsntpc.isOutcomePosted = true;
    SSFSMPutEventData(SSF_SM_SNTPC, eid, &_ssfsntpc.querySeq, sizeof(_ssfsntpc.querySeq));
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if a pump outcome or query timer event is the current query's and not stopped.   */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFSNTPCIsCurrent(const SSFSMData_t *data, SSFSMDataLen_t dataLen)
{
    SSF_REQUIRE((data != NULL) || (dataLen == 0));

    return _ssfsntpc.isStarted && (data != NULL) && (dataLen == sizeof(_ssfsntpc.querySeq)) &&
           (data[0] == _ssfsntpc.querySeq);
}

/* --------------------------------------------------------------------------------------------- */
/* Lowers *nextTimeoutInOutOpt to the I/O poll interval.                                         */
/* --------------------------------------------------------------------------------------------- */
static void _SSFSNTPCPollSoon(SSFPortTick_t *nextTimeoutInOutOpt)
{
    /* Is there a next timeout to lower, later than the poll interval? */
    if ((nextTimeoutInOutOpt != NULL) &&
        (*nextTimeoutInOutOpt > (SSFPortTick_t)SSF_SNTPC_CONFIG_IO_POLL_TICKS))
    {
        /* Yes */
        *nextTimeoutInOutOpt = (SSFPortTick_t)SSF_SNTPC_CONFIG_IO_POLL_TICKS;
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Pumps an opening query: finish the open, then send the request (OPENING).                     */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFSNTPCPumpOpening(SSFPortTick_t *nextTimeoutInOutOpt)
{
    SSFNetTransport_t *t = _ssfsntpc.transport;
    SSFNetIOResult_t r;
    size_t sent = 0;

    SSF_REQUIRE(_ssfsntpc.state == SSF_SNTPC_STATE_OPENING);
    SSF_REQUIRE(_ssfsntpc.isTransportOpen);

    /* Is the transport still opening? */
    if (_ssfsntpc.isConnected == false)
    {
        /* Yes, poll it */
        r = t->pollOpen(t);
        /* Is the open still in progress? */
        if ((r == SSF_NET_IO_WANT_READ) || (r == SSF_NET_IO_WANT_WRITE))
        {
            /* Yes, poll again soon */
            _SSFSNTPCPollSoon(nextTimeoutInOutOpt);
            return false;
        }
        if (r != SSF_NET_IO_SUCCESS)
        {
            _SSFSNTPCPostOutcome(SSF_SM_EVENT_SNTPC_IO_FAIL);
            return true;
        }
        _ssfsntpc.isConnected = true;

        /* A fresh nonce for each query; zero is never sent */
        do { _ssfsntpc.nonce = _SSFSNTPCRandom64(); } while (_ssfsntpc.nonce == 0);
        _SSFSNTPCBuildRequest(_ssfsntpc.txBuf, _ssfsntpc.nonce);
    }

    /* Send the request: one datagram, all or nothing */
    _ssfsntpc.t1 = SSFPortGetTick64();
    r = t->send(t, _ssfsntpc.txBuf, sizeof(_ssfsntpc.txBuf), &sent);
    if (r == SSF_NET_IO_WANT_WRITE) { _SSFSNTPCPollSoon(nextTimeoutInOutOpt); return false; }
    /* Did the send fail, or send less than the whole request? */
    if ((r != SSF_NET_IO_SUCCESS) || (sent != sizeof(_ssfsntpc.txBuf)))
    {
        /* Yes */
        _SSFSNTPCPostOutcome(SSF_SM_EVENT_SNTPC_IO_FAIL);
        return true;
    }
    _SSFSNTPCPostOutcome(SSF_SM_EVENT_SNTPC_SENT);
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Pumps a sent query: reads datagrams until the reply (AWAIT_REPLY), a few per call.            */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFSNTPCPumpAwaitReply(SSFPortTick_t *nextTimeoutInOutOpt)
{
    SSFNetTransport_t *t = _ssfsntpc.transport;
    SSFNetIOResult_t r;
    SSFSNTPCReply_t reply;
    SSFPortTick_t t4;
    size_t got;
    uint32_t i;

    SSF_REQUIRE(_ssfsntpc.state == SSF_SNTPC_STATE_AWAIT_REPLY);
    SSF_REQUIRE(_ssfsntpc.isTransportOpen);

    for (i = 0; i < SSF_SNTPC_MAX_READS_PER_TASK; i++)
    {
        got = 0;
        r = t->recv(t, _ssfsntpc.rxBuf, sizeof(_ssfsntpc.rxBuf), &got);
        t4 = SSFPortGetTick64();
        if (r == SSF_NET_IO_WANT_READ) { _SSFSNTPCPollSoon(nextTimeoutInOutOpt); return (i > 0); }
        if (r != SSF_NET_IO_SUCCESS)
        {
            _SSFSNTPCPostOutcome(SSF_SM_EVENT_SNTPC_IO_FAIL);
            return true;
        }

        reply = _SSFSNTPCParseReply(_ssfsntpc.rxBuf, got, _ssfsntpc.nonce, _ssfsntpc.t1, t4,
                                    &_ssfsntpc.time);
        /* Is it not a server reply to our request? */
        if ((reply == SSF_SNTPC_REPLY_BAD_LENGTH) || (reply == SSF_SNTPC_REPLY_BAD_HEADER) ||
            (reply == SSF_SNTPC_REPLY_BAD_ORIGIN))
        {
            /* Yes, discard it and keep waiting */
            continue;
        }

        /* No, the server's answer, good or not: the machine decides */
        _ssfsntpc.reply = reply;
        _SSFSNTPCPostOutcome(SSF_SM_EVENT_SNTPC_REPLY);
        return true;
    }
    return true;   /* More datagrams may be waiting */
}

/* --------------------------------------------------------------------------------------------- */
/* Holds off retries of sv, a server that has sent RATE, for rateFloorSec from now.              */
/* --------------------------------------------------------------------------------------------- */
static void _SSFSNTPCHoldOff(SSFSNTPCServerCtx_t *sv)
{
    SSF_REQUIRE(sv != NULL);

    sv->notBefore = SSFPortGetTick64() +
                    ((SSFPortTick_t)_ssfsntpc.rateFloorSec * SSF_TICKS_PER_SEC);
}

/* --------------------------------------------------------------------------------------------- */
/* Begins a query of the current server: a new query tag, open(), the resolve timeout (OPENING). */
/* --------------------------------------------------------------------------------------------- */
static void _SSFSNTPCBeginQuery(void)
{
    SSFSNTPCServerCtx_t *sv;
    SSFNetTransport_t *t = _ssfsntpc.transport;
    size_t hostLen = 0;

    SSF_REQUIRE(_ssfsntpc.serverIndex < _ssfsntpc.serverCount);
    SSF_REQUIRE(_ssfsntpc.isTransportOpen == false);

    sv = &_ssfsntpc.servers[_ssfsntpc.serverIndex];
    SSF_REQUIRE(sv->isDisabled == false);

    _ssfsntpc.querySeq++;
    _ssfsntpc.isConnected = false;
    _ssfsntpc.isOutcomePosted = false;
    _ssfsntpc.isSent = false;
    SSF_ASSERT(SSFStrLen(sv->host, sizeof(sv->host), &hostLen));

    /* Did open() refuse? */
    if (t->open(t, sv->host, hostLen + 1u, sv->port) == false)
    {
        /* Yes, a failed query; told to the machine as a pump failure would be */
        _SSFSNTPCPostOutcome(SSF_SM_EVENT_SNTPC_IO_FAIL);
        return;
    }
    /* No, the pump takes it from here, within the resolve timeout */
    _ssfsntpc.isTransportOpen = true;
    SSFSMStartTimerData(SSF_SM_EVENT_SNTPC_TO_QUERY, _ssfsntpc.resolveTimeout,
                        &_ssfsntpc.querySeq, sizeof(_ssfsntpc.querySeq));
}

/* --------------------------------------------------------------------------------------------- */
/* Returns the next server from index from to query at tick at in this pass, else MAX_SERVERS.   */
/* --------------------------------------------------------------------------------------------- */
static uint8_t _SSFSNTPCNextServer(uint8_t from, SSFPortTick_t at)
{
    uint8_t i;
    uint8_t idx;

    SSF_REQUIRE(_ssfsntpc.serverCount > 0);
    SSF_REQUIRE(from <= _ssfsntpc.serverCount);

    for (i = 0; i < _ssfsntpc.serverCount; i++)
    {
        idx = (uint8_t)((from + i) % _ssfsntpc.serverCount);
        if (_ssfsntpc.servers[idx].isDisabled) continue;
        if ((_ssfsntpc.failedInPass & (1u << idx)) != 0) continue;
        if (_ssfsntpc.servers[idx].notBefore > at) continue;
        return idx;
    }
    return SSF_SNTPC_CONFIG_MAX_SERVERS;
}

/* --------------------------------------------------------------------------------------------- */
/* Begins a new pass: picks its first server and returns the wait until it, backoff or longer.   */
/* --------------------------------------------------------------------------------------------- */
static SSFPortTick_t _SSFSNTPCPlanPass(void)
{
    SSFPortTick_t now = SSFPortGetTick64();
    SSFPortTick_t at = now + _SSFSNTPCJitter(_ssfsntpc.backoff);
    uint8_t first;
    uint8_t i;

    _ssfsntpc.failedInPass = 0;
    first = _SSFSNTPCNextServer(0, at);
    /* Is every enabled server held off past the backoff? */
    if (first == SSF_SNTPC_CONFIG_MAX_SERVERS)
    {
        /* Yes, wait for the first that may be queried */
        for (i = 0; i < _ssfsntpc.serverCount; i++)
        {
            if (_ssfsntpc.servers[i].isDisabled) continue;
            /* Is it the first enabled one, or free earlier than the one picked? */
            if ((first == SSF_SNTPC_CONFIG_MAX_SERVERS) || (_ssfsntpc.servers[i].notBefore < at))
            {
                /* Yes, pick it */
                first = i;
                at = _ssfsntpc.servers[i].notBefore;
            }
        }
    }
    /* None is enabled only when stopped from the callback that reported the last one disabled */
    if (first != SSF_SNTPC_CONFIG_MAX_SERVERS) _ssfsntpc.serverIndex = first;
    return at - now;
}

/* --------------------------------------------------------------------------------------------- */
/* After a query that gave no time: queries the next server at once, else ends the pass.         */
/* --------------------------------------------------------------------------------------------- */
static void _SSFSNTPCFailover(void)
{
    SSFSNTPCServerCtx_t *sv;
    uint8_t next;
    uint8_t i;

    SSF_REQUIRE(_ssfsntpc.serverIndex < _ssfsntpc.serverCount);

    /* Has this server sent RATE since Start? Then its retry waits from the end of this query */
    sv = &_ssfsntpc.servers[_ssfsntpc.serverIndex];
    if (sv->notBefore != 0) _SSFSNTPCHoldOff(sv);
    _ssfsntpc.failedInPass |= (uint8_t)(1u << _ssfsntpc.serverIndex);

    /* Stopped from the event callback? */
    if (_ssfsntpc.isStarted == false)
    {
        /* Yes, no new query: STOP is on its way */
        SSFSMTran(_SSFSNTPCStateWaitRetry);
        return;
    }

    /* Every server disabled? */
    for (i = 0; (i < _ssfsntpc.serverCount) && _ssfsntpc.servers[i].isDisabled; i++) { }
    if (i == _ssfsntpc.serverCount)
    {
        /* Yes, idle until Stop() */
        _SSFSNTPCReport(SSF_SNTPC_EVENT_ALL_SERVERS_DISABLED, _ssfsntpc.serverIndex);
        SSFSMTran(_SSFSNTPCStateDisabled);
        return;
    }

    /* No, another server left in this pass? */
    next = _SSFSNTPCNextServer((uint8_t)(_ssfsntpc.serverIndex + 1u), SSFPortGetTick64());
    if (next == SSF_SNTPC_CONFIG_MAX_SERVERS)
    {
        /* No, the pass failed: back off, reported every pass */
        _SSFSNTPCReport(SSF_SNTPC_EVENT_ALL_SERVERS_FAILED, _ssfsntpc.serverIndex);
        SSFSMTran(_SSFSNTPCStateWaitRetry);
        return;
    }

    /* Yes, query it now; already OPENING? */
    _ssfsntpc.serverIndex = next;
    if (_ssfsntpc.state == SSF_SNTPC_STATE_OPENING)
    {
        /* Yes, begin it in place: a state cannot transition to itself */
        _SSFSNTPCClose();
        _SSFSNTPCBeginQuery();
    }
    else { /* No */ SSFSMTran(_SSFSNTPCStateOpening); }
}

/* --------------------------------------------------------------------------------------------- */
/* Ends the current query as failed with event, then fails over.                                 */
/* --------------------------------------------------------------------------------------------- */
static void _SSFSNTPCQueryFailed(SSFSNTPCEvent_t event)
{
    SSF_REQUIRE((event == SSF_SNTPC_EVENT_SERVER_NO_REPLY) ||
                (event == SSF_SNTPC_EVENT_SERVER_BAD_REPLY));

    _SSFSNTPCReport(event, _ssfsntpc.serverIndex);
    _SSFSNTPCFailover();
}

/* --------------------------------------------------------------------------------------------- */
/* Acts on the server's checked reply (AWAIT_REPLY): a time, a Kiss-o'-Death or a refusal.       */
/* --------------------------------------------------------------------------------------------- */
static void _SSFSNTPCOnReply(void)
{
    SSFSNTPCServerCtx_t *sv;

    SSF_REQUIRE(_ssfsntpc.serverIndex < _ssfsntpc.serverCount);
    SSF_REQUIRE(_ssfsntpc.timeFn != NULL);

    sv = &_ssfsntpc.servers[_ssfsntpc.serverIndex];
    switch (_ssfsntpc.reply)
    {
    case SSF_SNTPC_REPLY_OK:
        /* A time: deliver it, stay on this server (sticky), reset the backoff */
        _ssfsntpc.backoff = SSF_SNTPC_RETRY_TICKS;
        _ssfsntpc.failedInPass = 0;
        _ssfsntpc.time.serverIndex = _ssfsntpc.serverIndex;
        _ssfsntpc.callbackDepth++;
        _ssfsntpc.timeFn(_ssfsntpc.timeCtx, &_ssfsntpc.time);
        _ssfsntpc.callbackDepth--;
        SSFSMTran(_SSFSNTPCStateWaitPoll);
        break;
    case SSF_SNTPC_REPLY_KOD_DENY:
    case SSF_SNTPC_REPLY_KOD_RSTR:
        /* Stop querying this server until the next Start() (RFC 5905 7.4) */
        sv->isDisabled = true;
        _SSFSNTPCReport((_ssfsntpc.reply == SSF_SNTPC_REPLY_KOD_DENY) ?
                        SSF_SNTPC_EVENT_SERVER_KOD_DENY : SSF_SNTPC_EVENT_SERVER_KOD_RSTR,
                        _ssfsntpc.serverIndex);
        _SSFSNTPCFailover();
        break;
    case SSF_SNTPC_REPLY_KOD_RATE:
        /* Query this server less often: stay on it, wait its doubled interval */
        sv->pollSec = ((2u * sv->pollSec) < SSF_SNTPC_POLL_SEC_MAX) ? (2u * sv->pollSec) :
                                                                      SSF_SNTPC_POLL_SEC_MAX;
        _SSFSNTPCHoldOff(sv);
        _ssfsntpc.failedInPass = 0;
        _SSFSNTPCReport(SSF_SNTPC_EVENT_SERVER_KOD_RATE, _ssfsntpc.serverIndex);
        SSFSMTran(_SSFSNTPCStateWaitPoll);
        break;
    default:
        /* Another kiss code, or a check failed: no time from this server now */
        _SSFSNTPCQueryFailed(SSF_SNTPC_EVENT_SERVER_BAD_REPLY);
        break;
    }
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
/* Handles events common to every started state (super state of all but STOPPED).                */
/* --------------------------------------------------------------------------------------------- */
static void _SSFSNTPCStateStarted(SSFSMEventId_t eid, const SSFSMData_t *data,
                                  SSFSMDataLen_t dataLen, SSFVoidFn_t *superHandler)
{
    SSF_REQUIRE((eid > SSF_SM_EVENT_MIN) && (eid < SSF_SM_EVENT_MAX));
    SSF_REQUIRE((data != NULL) || (dataLen == 0));
    SSF_REQUIRE(superHandler != NULL);

    switch (eid)
    {
    case SSF_SM_EVENT_SNTPC_STOP:
        SSFSMTran(_SSFSNTPCStateStopped);
        break;
    default:
        /* Late pump outcomes and timers of a state already left are ignored */
        break;
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Handles state machine events in WAIT_START: a random 0..startJitterMax delay.                 */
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
        _ssfsntpc.serverIndex = 0;   /* Start() enabled every server */
        _SSFSNTPCStartWait(_SSFSNTPCRandomUpTo(_ssfsntpc.startJitterMax));
        break;
    case SSF_SM_EVENT_SNTPC_TO_WAIT:
        if (_ssfsntpc.isStarted == false) break;   /* Stopped: no new query */
        SSFSMTran(_SSFSNTPCStateOpening);
        break;
    default:
        SSF_SM_SUPER(_SSFSNTPCStateStarted);
        break;
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Handles state machine events in OPENING: open the transport, the pump sends the request.      */
/* --------------------------------------------------------------------------------------------- */
static void _SSFSNTPCStateOpening(SSFSMEventId_t eid, const SSFSMData_t *data,
                                  SSFSMDataLen_t dataLen, SSFVoidFn_t *superHandler)
{
    SSF_REQUIRE((eid > SSF_SM_EVENT_MIN) && (eid < SSF_SM_EVENT_MAX));
    SSF_REQUIRE((data != NULL) || (dataLen == 0));
    SSF_REQUIRE(superHandler != NULL);

    switch (eid)
    {
    case SSF_SM_EVENT_ENTRY:
        _ssfsntpc.state = SSF_SNTPC_STATE_OPENING;
        _SSFSNTPCBeginQuery();
        break;
    case SSF_SM_EVENT_EXIT:
        /* Kept open only while the request is out */
        if (_ssfsntpc.isSent == false) _SSFSNTPCClose();
        break;
    case SSF_SM_EVENT_SNTPC_SENT:
        if (_SSFSNTPCIsCurrent(data, dataLen) == false) break;
        _ssfsntpc.isSent = true;
        SSFSMTran(_SSFSNTPCStateAwaitReply);
        break;
    case SSF_SM_EVENT_SNTPC_TO_QUERY:
    case SSF_SM_EVENT_SNTPC_IO_FAIL:
        if (_SSFSNTPCIsCurrent(data, dataLen) == false) break;
        _SSFSNTPCQueryFailed(SSF_SNTPC_EVENT_SERVER_NO_REPLY);
        break;
    default:
        SSF_SM_SUPER(_SSFSNTPCStateStarted);
        break;
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Handles state machine events in AWAIT_REPLY: the pump reads, the machine acts on the reply.   */
/* --------------------------------------------------------------------------------------------- */
static void _SSFSNTPCStateAwaitReply(SSFSMEventId_t eid, const SSFSMData_t *data,
                                     SSFSMDataLen_t dataLen, SSFVoidFn_t *superHandler)
{
    SSF_REQUIRE((eid > SSF_SM_EVENT_MIN) && (eid < SSF_SM_EVENT_MAX));
    SSF_REQUIRE((data != NULL) || (dataLen == 0));
    SSF_REQUIRE(superHandler != NULL);

    switch (eid)
    {
    case SSF_SM_EVENT_ENTRY:
        _ssfsntpc.state = SSF_SNTPC_STATE_AWAIT_REPLY;
        _ssfsntpc.isOutcomePosted = false;
        SSFSMStartTimerData(SSF_SM_EVENT_SNTPC_TO_QUERY, _ssfsntpc.replyTimeout,
                            &_ssfsntpc.querySeq, sizeof(_ssfsntpc.querySeq));
        break;
    case SSF_SM_EVENT_EXIT:
        _ssfsntpc.isSent = false;
        _SSFSNTPCClose();
        break;
    case SSF_SM_EVENT_SNTPC_REPLY:
        if (_SSFSNTPCIsCurrent(data, dataLen) == false) break;
        _SSFSNTPCOnReply();
        break;
    case SSF_SM_EVENT_SNTPC_TO_QUERY:
    case SSF_SM_EVENT_SNTPC_IO_FAIL:
        if (_SSFSNTPCIsCurrent(data, dataLen) == false) break;
        _SSFSNTPCQueryFailed(SSF_SNTPC_EVENT_SERVER_NO_REPLY);
        break;
    default:
        SSF_SM_SUPER(_SSFSNTPCStateStarted);
        break;
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Handles state machine events in WAIT_POLL: the server's poll interval, jittered.              */
/* --------------------------------------------------------------------------------------------- */
static void _SSFSNTPCStateWaitPoll(SSFSMEventId_t eid, const SSFSMData_t *data,
                                   SSFSMDataLen_t dataLen, SSFVoidFn_t *superHandler)
{
    SSF_REQUIRE((eid > SSF_SM_EVENT_MIN) && (eid < SSF_SM_EVENT_MAX));
    SSF_REQUIRE((data != NULL) || (dataLen == 0));
    SSF_REQUIRE(superHandler != NULL);

    switch (eid)
    {
    case SSF_SM_EVENT_ENTRY:
        _ssfsntpc.state = SSF_SNTPC_STATE_WAIT_POLL;
        _SSFSNTPCStartWait(_SSFSNTPCPollWait(_ssfsntpc.servers[_ssfsntpc.serverIndex].pollSec));
        break;
    case SSF_SM_EVENT_SNTPC_TO_WAIT:
        if (_ssfsntpc.isStarted == false) break;   /* Stopped: no new query */
        SSFSMTran(_SSFSNTPCStateOpening);
        break;
    default:
        SSF_SM_SUPER(_SSFSNTPCStateStarted);
        break;
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Handles state machine events in WAIT_RETRY: the wait after a failed pass.                     */
/* --------------------------------------------------------------------------------------------- */
static void _SSFSNTPCStateWaitRetry(SSFSMEventId_t eid, const SSFSMData_t *data,
                                    SSFSMDataLen_t dataLen, SSFVoidFn_t *superHandler)
{
    SSF_REQUIRE((eid > SSF_SM_EVENT_MIN) && (eid < SSF_SM_EVENT_MAX));
    SSF_REQUIRE((data != NULL) || (dataLen == 0));
    SSF_REQUIRE(superHandler != NULL);

    switch (eid)
    {
    case SSF_SM_EVENT_ENTRY:
        _ssfsntpc.state = SSF_SNTPC_STATE_WAIT_RETRY;
        _SSFSNTPCStartWait(_SSFSNTPCPlanPass());
        /* The next failed pass waits twice as long, up to pollSec */
        _ssfsntpc.backoff *= 2u;
        if (_ssfsntpc.backoff > ((SSFPortTick_t)_ssfsntpc.pollSec * SSF_TICKS_PER_SEC))
        { _ssfsntpc.backoff = (SSFPortTick_t)_ssfsntpc.pollSec * SSF_TICKS_PER_SEC; }
        break;
    case SSF_SM_EVENT_SNTPC_TO_WAIT:
        if (_ssfsntpc.isStarted == false) break;   /* Stopped: no new query */
        /* A new pass, from the server picked on entry */
        SSFSMTran(_SSFSNTPCStateOpening);
        break;
    default:
        SSF_SM_SUPER(_SSFSNTPCStateStarted);
        break;
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Handles state machine events in DISABLED: every server refused service; only Stop() leaves.   */
/* --------------------------------------------------------------------------------------------- */
static void _SSFSNTPCStateDisabled(SSFSMEventId_t eid, const SSFSMData_t *data,
                                   SSFSMDataLen_t dataLen, SSFVoidFn_t *superHandler)
{
    SSF_REQUIRE((eid > SSF_SM_EVENT_MIN) && (eid < SSF_SM_EVENT_MAX));
    SSF_REQUIRE((data != NULL) || (dataLen == 0));
    SSF_REQUIRE(superHandler != NULL);

    switch (eid)
    {
    case SSF_SM_EVENT_ENTRY:
        _ssfsntpc.state = SSF_SNTPC_STATE_DISABLED;
        break;
    default:
        SSF_SM_SUPER(_SSFSNTPCStateStarted);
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

    /* The seed needs working entropy: a failure is a platform fault */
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
    SSF_REQUIRE(_ssfsntpc.callbackDepth == 0);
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
    SSF_REQUIRE(_ssfsntpc.callbackDepth == 0);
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
    _ssfsntpc.rateFloorSec = (opts->rateFloorSec == 0) ? SSF_SNTPC_RATE_FLOOR_SEC_DEFAULT :
                                                         opts->rateFloorSec;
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

    _ssfsntpc.backoff = SSF_SNTPC_RETRY_TICKS;
    _ssfsntpc.failedInPass = 0;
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
/* Pumps transport I/O; returns true if more work is immediately available.                      */
/* --------------------------------------------------------------------------------------------- */
bool SSFSNTPCTask(SSFPortTick_t *nextTimeoutInOutOpt)
{
    SSF_REQUIRE(_ssfsntpc.magic == SSF_SNTPC_INIT_MAGIC);
    SSF_REQUIRE(_ssfsntpc.callbackDepth == 0);

    /* Stopped (or stopping), or the machine has not handled the last outcome yet? */
    if ((_ssfsntpc.isStarted == false) || _ssfsntpc.isOutcomePosted)
    {
        /* Yes, nothing to pump */
        return false;
    }

    /* No, pump the query in progress, if any */
    if (_ssfsntpc.state == SSF_SNTPC_STATE_OPENING)
    { return _SSFSNTPCPumpOpening(nextTimeoutInOutOpt); }
    if (_ssfsntpc.state == SSF_SNTPC_STATE_AWAIT_REPLY)
    { return _SSFSNTPCPumpAwaitReply(nextTimeoutInOutOpt); }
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

SSFSNTPCReply_t _SSFSNTPCParseReplyForTest(const uint8_t *buf, size_t bufLen, uint64_t nonce,
                                           SSFPortTick_t t1, SSFPortTick_t t4,
                                           SSFSNTPCTime_t *timeOut)
{
    return _SSFSNTPCParseReply(buf, bufLen, nonce, t1, t4, timeOut);
}

SSFPortTick_t _SSFSNTPCNTPToUnixSysForTest(uint64_t ntp)
{
    return _SSFSNTPCNTPToUnixSys(ntp);
}

SSFPortTick_t _SSFSNTPCPollWaitForTest(uint32_t pollSec)
{
    return _SSFSNTPCPollWait(pollSec);
}
#endif /* SSF_CONFIG_SNTPC_UNIT_TEST */
