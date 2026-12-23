/* --------------------------------------------------------------------------------------------- */
/* Small System Framework                                                                        */
/*                                                                                               */
/* ssfsntpc.h                                                                                    */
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
#ifndef SSF_SNTPC_H_INCLUDE
#define SSF_SNTPC_H_INCLUDE

#ifdef __cplusplus
extern "C" {
#endif

#include <stdint.h>
#include <stdbool.h>
#include "ssfport.h"
#include "ssfnet.h"
#include "ssfprng.h"

/* --------------------------------------------------------------------------------------------- */
/* Documentation                                                                                 */
/* --------------------------------------------------------------------------------------------- */
/* See ssfsntpc.md for the lifecycle, option limits and callback contracts. */

/* --------------------------------------------------------------------------------------------- */
/* Defines and typedefs                                                                          */
/* --------------------------------------------------------------------------------------------- */
#define SSF_SNTPC_PORT_DEFAULT          (123u)                       /* NTP server port */
#define SSF_SNTPC_POLL_SEC_MIN          (3600ul)                     /* 1 hour */
#define SSF_SNTPC_POLL_SEC_DEFAULT      (86400ul)                    /* 24 hours */
#define SSF_SNTPC_POLL_SEC_MAX          (604800ul)                   /* 7 days */
#define SSF_SNTPC_TIMEOUT_DEFAULT       (SSF_TICKS_PER_SEC * 10u)    /* Resolve and reply */
#define SSF_SNTPC_TIMEOUT_MAX           (SSF_TICKS_PER_SEC * 60u)
#define SSF_SNTPC_START_JITTER_DEFAULT  (SSF_TICKS_PER_SEC * 10u)
#define SSF_SNTPC_RATE_FLOOR_SEC_MIN    (60ul)                       /* 1 minute */
#define SSF_SNTPC_RATE_FLOOR_SEC_DEFAULT (7200ul)                    /* 2 hours */
#define SSF_SNTPC_RATE_FLOOR_SEC_MAX    (7200ul)                     /* RFC 8633 section 5.4 */

/* ssfsm pool floor: the timers and events the client can hold at once (ssfsntpc.md sizing) */
#define SSF_SNTPC_SM_TIMERS             (1u)
#define SSF_SNTPC_SM_EVENTS             (3u)

typedef enum
{
    SSF_SNTPC_STATE_MIN = -1,
    SSF_SNTPC_STATE_STOPPED,              /* Not started, or Stop() has finished */
    SSF_SNTPC_STATE_WAIT_START,           /* Started; random delay before the first query */
    SSF_SNTPC_STATE_OPENING,              /* Resolving the server name, opening the socket */
    SSF_SNTPC_STATE_AWAIT_REPLY,          /* Request sent; waiting for the reply */
    SSF_SNTPC_STATE_WAIT_POLL,            /* After a time or a RATE; waiting for the poll */
    SSF_SNTPC_STATE_WAIT_RETRY,           /* No server answered; backing off */
    SSF_SNTPC_STATE_DISABLED,             /* Every server sent DENY or RSTR; idle until Stop() */
    SSF_SNTPC_STATE_MAX
} SSFSNTPCState_t;

typedef enum
{
    SSF_SNTPC_EVENT_MIN = -1,
    SSF_SNTPC_EVENT_SERVER_KOD_DENY,      /* Server disabled until the next Start() */
    SSF_SNTPC_EVENT_SERVER_KOD_RSTR,      /* Server disabled until the next Start() */
    SSF_SNTPC_EVENT_SERVER_KOD_RATE,      /* Server's poll interval doubled */
    SSF_SNTPC_EVENT_SERVER_NO_REPLY,      /* Query failed: timeout or transport error */
    SSF_SNTPC_EVENT_SERVER_BAD_REPLY,     /* Query failed: reply refused by a check */
    SSF_SNTPC_EVENT_ALL_SERVERS_FAILED,   /* A full pass had no valid reply; backing off */
    SSF_SNTPC_EVENT_ALL_SERVERS_DISABLED, /* Every server is disabled; idle until Stop() */
    SSF_SNTPC_EVENT_STOPPED,              /* SSFSNTPCStop() has finished */
    SSF_SNTPC_EVENT_MAX
} SSFSNTPCEvent_t;

typedef struct
{
    SSFCStrIn_t host;                /* IPv4 or DNS name, < SSF_SNTPC_CONFIG_MAX_HOST_SIZE */
    uint16_t port;                   /* 0 => SSF_SNTPC_PORT_DEFAULT */
} SSFSNTPCServer_t;

typedef struct
{
    const SSFSNTPCServer_t *servers; /* 1..SSF_SNTPC_CONFIG_MAX_SERVERS, copied by Start() */
    uint8_t serverCount;
    uint32_t pollSec;                /* 0 => 86400; else 3600..604800 */
    SSFPortTick_t resolveTimeout;    /* 0 => 10 s; <= 60 s. Name lookup */
    SSFPortTick_t replyTimeout;      /* 0 => 10 s; <= 60 s. Request sent to reply */
    SSFPortTick_t startJitterMax;    /* 0 => 10 s. First query at a random 0..startJitterMax */
    uint32_t rateFloorSec;           /* 0 => 7200; else 60..7200. Shortest retry after a RATE */
} SSFSNTPCOpts_t;

typedef struct
{
    SSFPortTick_t unixSys;           /* UTC Unix time in SSF ticks, true at localTick */
    SSFPortTick_t localTick;         /* SSFPortGetTick64() when the reply arrived */
    SSFPortTick_t delay;             /* Round-trip delay, ticks */
    SSFPortTick_t uncertainty;       /* delay / 2 + root delay / 2 + root dispersion, ticks */
    uint8_t serverIndex;             /* Into SSFSNTPCOpts_t.servers */
    uint8_t stratum;                 /* 1..15 */
    uint8_t leap;                    /* Leap indicator 0..2 */
    uint8_t refId[4];                /* Server's reference ID */
} SSFSNTPCTime_t;

/* New time callback; t is valid only during the call. Runs in an ssfsm handler (ssfsntpc.md). */
typedef void (*SSFSNTPCTimeFn_t)(void *ctx, const SSFSNTPCTime_t *t);

/* Event callback; runs in an ssfsm handler. After Stop() only STOPPED is reported. */
typedef void (*SSFSNTPCEventFn_t)(void *ctx, SSFSNTPCEvent_t event, uint8_t serverIndex);

/* NTP header size; requests are exactly this, replies at least this (RFC 5905 section 7.3) */
#define SSF_SNTPC_PKT_SIZE              (48u)

/* Reply parser result: the check that refused it, a Kiss-o'-Death, or OK (ssfsntpc.md). */
typedef enum
{
    SSF_SNTPC_REPLY_MIN = -1,
    SSF_SNTPC_REPLY_OK,
    SSF_SNTPC_REPLY_KOD_DENY,
    SSF_SNTPC_REPLY_KOD_RSTR,
    SSF_SNTPC_REPLY_KOD_RATE,
    SSF_SNTPC_REPLY_KOD_OTHER,
    SSF_SNTPC_REPLY_BAD_LENGTH,           /* Shorter than SSF_SNTPC_PKT_SIZE */
    SSF_SNTPC_REPLY_BAD_HEADER,           /* Not mode 4, or VN not 3 or 4 */
    SSF_SNTPC_REPLY_BAD_ORIGIN,           /* Origin Timestamp is not our nonce */
    SSF_SNTPC_REPLY_BAD_UNSYNC,           /* Stratum 16 or more, or LI 3 */
    SSF_SNTPC_REPLY_BAD_TIMESTAMP,        /* T2 or T3 zero, or T3 before T2 */
    SSF_SNTPC_REPLY_BAD_DELAY,            /* Delay below zero past the tolerance */
    SSF_SNTPC_REPLY_BAD_DISTANCE,         /* Root distance over the limit */
    SSF_SNTPC_REPLY_MAX
} SSFSNTPCReply_t;

/* Client context: public for sizing and tests, private by contract. */
typedef struct
{
    char host[SSF_SNTPC_CONFIG_MAX_HOST_SIZE];   /* Copied by Start() */
    uint16_t port;
    uint32_t pollSec;                /* Starts at the global pollSec; KoD RATE doubles it */
    bool isDisabled;                 /* KoD DENY or RSTR received */
    SSFPortTick_t notBefore;         /* Earliest retry tick; 0 until the server sends RATE */
} SSFSNTPCServerCtx_t;

typedef struct
{
    SSFNetTransport_t *transport;
    SSFSNTPCTimeFn_t timeFn;
    void *timeCtx;
    SSFSNTPCEventFn_t eventFn;
    void *eventCtx;
    SSFPRNGContext_t prng;           /* Nonces and jitter; seeded by Init() */
    SSFSNTPCState_t state;
    bool isStarted;                  /* Between Start() and Stop(), set synchronously */
    uint8_t serverCount;
    uint32_t pollSec;
    SSFPortTick_t resolveTimeout;
    SSFPortTick_t replyTimeout;
    SSFPortTick_t startJitterMax;
    uint32_t rateFloorSec;
    SSFSNTPCServerCtx_t servers[SSF_SNTPC_CONFIG_MAX_SERVERS];
    uint8_t serverIndex;             /* The server being queried */
    uint64_t nonce;                  /* The request's Transmit Timestamp */
    SSFPortTick_t t1;                /* Local tick the request was sent */
    uint8_t txBuf[SSF_SNTPC_PKT_SIZE];
    uint8_t rxBuf[SSF_SNTPC_PKT_SIZE];
    SSFSNTPCReply_t reply;           /* The pump's verdict on the reply, for the machine */
    SSFSNTPCTime_t time;             /* Valid when reply is OK */
    bool isTransportOpen;
    bool isConnected;                /* pollOpen() succeeded; the request is built */
    bool isSent;                     /* The request went; OPENING waits for SENT */
    bool isOutcomePosted;            /* The pump told the machine; nothing more this state */
    uint32_t callbackDepth;          /* App callbacks running now */
    uint8_t querySeq;                /* Tags the current query's pump outcomes and timer */
    uint8_t failedInPass;            /* Bit per server: failed since the pass began */
    SSFPortTick_t backoff;           /* The wait after the next failed pass */
    uint32_t magic;
} SSFSNTPC_t;

/* --------------------------------------------------------------------------------------------- */
/* External interface                                                                            */
/* --------------------------------------------------------------------------------------------- */
/* Seeds the generator, registers with ssfsm (SSFSMInit() first); STOPPED on return. */
void SSFSNTPCInit(SSFNetTransport_t *dgramTransport, SSFSNTPCTimeFn_t timeFn,
                  void *timeCtxOpt, SSFSNTPCEventFn_t eventFnOpt, void *eventCtxOpt);

/* Releases the client; only valid in STOPPED. */
void SSFSNTPCDeInit(void);

/* Starts the client with a copy of opts; false, with nothing changed, if opts are refused. */
bool SSFSNTPCStart(const SSFSNTPCOpts_t *opts);

/* Stops the client; STOPPED is reported asynchronously. */
void SSFSNTPCStop(void);

/* Pumps transport I/O; returns true if more work is immediately available. */
bool SSFSNTPCTask(SSFPortTick_t *nextTimeoutInOutOpt);

/* Returns the client's state. */
SSFSNTPCState_t SSFSNTPCGetState(void);

/* --------------------------------------------------------------------------------------------- */
/* Unit test                                                                                     */
/* --------------------------------------------------------------------------------------------- */
#if SSF_CONFIG_SNTPC_UNIT_TEST == 1
extern bool _ssfsntpcUTEntropyFail;                /* Test hook: the next seed read fails */
extern const SSFSNTPC_t * const _SSFSNTPCUTView;   /* Test view of the client context */
void _SSFSNTPCBuildRequestForTest(uint8_t req[SSF_SNTPC_PKT_SIZE], uint64_t nonce);
SSFSNTPCReply_t _SSFSNTPCParseReplyForTest(const uint8_t *buf, size_t bufLen, uint64_t nonce,
                                           SSFPortTick_t t1, SSFPortTick_t t4,
                                           SSFSNTPCTime_t *timeOut);
SSFPortTick_t _SSFSNTPCNTPToUnixSysForTest(uint64_t ntp);
SSFPortTick_t _SSFSNTPCPollWaitForTest(uint32_t pollSec);
extern SSFPortTick_t _ssfsntpcUTLastWait;          /* The last TO_WAIT interval started */
void SSFSNTPCUnitTest(void);
#endif

#ifdef __cplusplus
}
#endif

#endif /* SSF_SNTPC_H_INCLUDE */
