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
