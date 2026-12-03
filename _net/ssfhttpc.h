/* --------------------------------------------------------------------------------------------- */
/* Small System Framework                                                                        */
/*                                                                                               */
/* ssfhttpc.h                                                                                    */
/* Provides a non-blocking HTTP/1.1 client for several connections, plaintext or TLS.            */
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
#ifndef SSF_HTTPC_H_INCLUDE
#define SSF_HTTPC_H_INCLUDE

#ifdef __cplusplus
extern "C" {
#endif

#include <stdint.h>
#include <stdbool.h>
#include "ssfport.h"
#include "ssfnet.h"
#include "ssftlsc.h"
#include "ssfhttphdr.h"

/* --------------------------------------------------------------------------------------------- */
/* Documentation                                                                                 */
/* --------------------------------------------------------------------------------------------- */
/* See ssfhttpc.md for the connection model, memory, callbacks and option contracts. */

/* --------------------------------------------------------------------------------------------- */
/* Defines and typedefs                                                                          */
/* --------------------------------------------------------------------------------------------- */
typedef enum
{
    SSF_HTTPC_STATE_MIN = -1,
    SSF_HTTPC_STATE_IDLE,            /* Open, no transport */
    SSF_HTTPC_STATE_CONNECTING,      /* Transport opening, TLS handshake */
    SSF_HTTPC_STATE_READY,           /* Connected, no request */
    SSF_HTTPC_STATE_SENDING,         /* Request head or body going out */
    SSF_HTTPC_STATE_RECV_HEAD,       /* Waiting for the response head */
    SSF_HTTPC_STATE_RECV_BODY,       /* Receiving the response body */
    SSF_HTTPC_STATE_CLOSING,         /* Ending the connection */
    SSF_HTTPC_STATE_MAX
} SSFHTTPCState_t;

typedef enum
{
    SSF_HTTPC_RESULT_MIN = -1,
    SSF_HTTPC_RESULT_OK,                 /* Final response received; over plain http a body
                                            ended by the close may be cut short (A12) */
    SSF_HTTPC_RESULT_CONNECT_FAILED,     /* open() refused, or the connection attempt failed */
    SSF_HTTPC_RESULT_CONNECT_TIMEOUT,
    SSF_HTTPC_RESULT_TLS_FAILED,         /* TLS handshake failed */
    SSF_HTTPC_RESULT_TRANSPORT_ERROR,
    SSF_HTTPC_RESULT_PEER_CLOSED,        /* Closed before the response completed */
    SSF_HTTPC_RESULT_TRUNCATED,          /* Close-delimited body ended without close_notify */
    SSF_HTTPC_RESULT_RESPONSE_TIMEOUT,
    SSF_HTTPC_RESULT_IDLE_TIMEOUT,
    SSF_HTTPC_RESULT_TOTAL_TIMEOUT,
    SSF_HTTPC_RESULT_MALFORMED,          /* Bad head, bad chunking, or too many interim heads */
    SSF_HTTPC_RESULT_HEAD_TOO_LARGE,     /* Response head larger than the rx buffer */
    SSF_HTTPC_RESULT_BAD_FRAMING,        /* Transfer-Encoding with Content-Length, bad lengths */
    SSF_HTTPC_RESULT_UNSUPPORTED_CODING, /* Transfer coding other than final chunked */
    SSF_HTTPC_RESULT_BODY_TOO_LARGE,     /* Body above the request's maxBodyLen */
    SSF_HTTPC_RESULT_ABORTED,            /* A callback aborted the request */
    SSF_HTTPC_RESULT_CANCELLED,          /* SSFHTTPCCancel(), SSFHTTPCClose() or DeInit */
    SSF_HTTPC_RESULT_MAX
} SSFHTTPCResult_t;

typedef enum
{
    SSF_HTTPC_EVENT_MIN = -1,
    SSF_HTTPC_EVENT_CONNECTED,           /* Transport and TLS handshake up */
    SSF_HTTPC_EVENT_CONNECT_FAILED,      /* A connection attempt failed; reason valid */
    SSF_HTTPC_EVENT_CLOSED,              /* An open connection ended, or a connecting one was
                                            cancelled or closed; reason valid */
    SSF_HTTPC_EVENT_MAX
} SSFHTTPCEvent_t;

typedef enum
{
    SSF_HTTPC_REASON_MIN = -1,
    SSF_HTTPC_REASON_NONE,
    SSF_HTTPC_REASON_CONNECT_FAILED,
    SSF_HTTPC_REASON_CONNECT_TIMEOUT,
    SSF_HTTPC_REASON_TLS_FAILED,
    SSF_HTTPC_REASON_KEEPALIVE_IDLE,     /* An idle persistent connection was closed */
    SSF_HTTPC_REASON_NOT_PERSISTENT,     /* Connection: close, HTTP/1.0, or read to close */
    SSF_HTTPC_REASON_PEER_CLOSED,
    SSF_HTTPC_REASON_TRANSPORT_ERROR,
    SSF_HTTPC_REASON_PROTOCOL,           /* Bytes with no request, or a framing error */
    SSF_HTTPC_REASON_CANCELLED,
    SSF_HTTPC_REASON_APP_CLOSE,          /* SSFHTTPCClose() */
    SSF_HTTPC_REASON_TIMEOUT,            /* A request timed out; its result says which timeout */
    SSF_HTTPC_REASON_MAX
} SSFHTTPCReason_t;

typedef struct SSFHTTPCConn SSFHTTPCConn_t;

/* How the body of an accepted response is delimited (RFC 9112 6.3) */
typedef enum
{
    SSF_HTTPC_FRAMING_NONE,              /* No body, or none chosen yet */
    SSF_HTTPC_FRAMING_LENGTH,            /* Content-Length: bodyLeft bytes */
    SSF_HTTPC_FRAMING_CHUNKED,           /* Transfer-Encoding: chunked */
    SSF_HTTPC_FRAMING_CLOSE              /* Until the server closes the connection */
} SSFHTTPCFraming_t;

/* SSFHTTPCBodyToBuf()'s context: the app's buffer; len and isOverflow start 0 and false */
typedef struct
{
    uint8_t *buf;
    size_t bufSize;
    size_t len;                          /* Body bytes in buf */
    bool isOverflow;                     /* The body did not fit; the request was aborted */
} SSFHTTPCBodyBuf_t;

/* Head of the final response; buf and resp are valid only during the call. false aborts. */
typedef bool (*SSFHTTPCHeadFn_t)(void *ctx, SSFHTTPCConn_t *conn, const uint8_t *buf,
                                 const SSFHTTPHdrResponse_t *resp);

/* Body bytes; *takenOut 0..dataLen, the rest offered again later. false aborts. */
typedef bool (*SSFHTTPCBodyInFn_t)(void *ctx, SSFHTTPCConn_t *conn, const uint8_t *data,
                                   size_t dataLen, size_t *takenOut);

/* Next request body bytes into buf; *lenOut 0 and !*isEndOut means not ready. false aborts. */
typedef bool (*SSFHTTPCBodyOutFn_t)(void *ctx, SSFHTTPCConn_t *conn, uint8_t *buf,
                                    size_t bufSize, size_t *lenOut, bool *isEndOut);

/* Called once per accepted request; status is 0 if no final head arrived. */
typedef void (*SSFHTTPCDoneFn_t)(void *ctx, SSFHTTPCConn_t *conn, SSFHTTPCResult_t result,
                                 uint16_t status);

/* Connection life event; informational only. */
typedef void (*SSFHTTPCEventFn_t)(void *ctx, SSFHTTPCConn_t *conn, SSFHTTPCEvent_t event,
                                  SSFHTTPCReason_t reason);

/* TLS options of an https connection; app owned, must outlive the connection */
typedef struct
{
    const SSFTLSCTrustStore_t *trust;    /* Required */
    const uint8_t *const *clientChainDerOpt; /* Mutual TLS; NULL => none */
    const uint32_t *clientChainLensOpt;
    uint8_t clientChainCount;
    const SSFPKey_t *clientKeyOpt;
    SSFTLSTraceFn_t traceFnOpt;
    void *traceCtxOpt;
} SSFHTTPCTLSOpts_t;

/* Connection options; the host is copied, the rest must outlive the connection */
typedef struct
{
    SSFCStrIn_t host;                    /* DNS name or IPv4 literal */
    uint16_t portOpt;                    /* 0 => 80, or 443 with tlsOpt */
    SSFNetTransport_t *tcp;              /* App owned TCP transport */
    const SSFHTTPCTLSOpts_t *tlsOpt;     /* NULL => http */
    SSFCStrIn_t userAgentOpt;            /* Sent with each request; NULL => none */
    uint32_t txBufSize;                  /* Request head + in-memory body */
    uint32_t rxBufSize;                  /* Largest response head; body read size */
    SSFPortTick_t connectTimeout;        /* > 0. Transport open + TLS handshake */
    SSFPortTick_t responseTimeout;       /* > 0. Request sent -> response head complete */
    SSFPortTick_t idleTimeout;           /* > 0. No network progress during a request */
    SSFPortTick_t keepAliveIdle;         /* Close an idle connection after this; 0 => no reuse */
    SSFHTTPCEventFn_t eventFnOpt;        /* Connection events; NULL => none */
    void *eventCtxOpt;
} SSFHTTPCConnOpts_t;

#define SSF_HTTPC_LEN_UNKNOWN (UINT64_MAX)   /* bodyOutLen: send the body chunked */

/* ssfsm pool floor per connection slot (ssfhttpc.md, ssfsm pools). Its peak: two timers (each */
/* holds an event), the event being handled, and REQUEST, CANCEL and CLOSE posted from the     */
/* doneFn it calls: 2 timers and 4 events beyond the 2 the timers hold (A13) */
#define SSF_HTTPC_SM_TIMERS_PER_CONN (2u)
#define SSF_HTTPC_SM_EVENTS_PER_CONN (4u)

/* One request; strings and bodyOpt are copied when it is accepted */
typedef struct
{
    SSFCStrIn_t method;                  /* Token */
    SSFCStrIn_t target;                  /* Origin form, e.g. "/p?q"; must start with '/' */
    const SSFHTTPHdrField_t *fieldsOpt;  /* Extra fields; reserved names refused */
    uint32_t fieldCount;
    const uint8_t *bodyOpt;              /* Whole body, copied behind the head */
    size_t bodyLen;
    SSFHTTPCBodyOutFn_t bodyOutFnOpt;    /* Streamed body; exclusive with bodyOpt */
    uint64_t bodyOutLen;                 /* Or SSF_HTTPC_LEN_UNKNOWN */
    bool isRetryAllowed;                 /* Idempotent methods may be retried once */
    uint64_t maxBodyLen;                 /* 0 => no cap */
    SSFPortTick_t responseTimeoutOpt;    /* 0 => the connection's */
    SSFPortTick_t totalTimeoutOpt;       /* 0 => none; set it for an untrusted server */
    SSFHTTPCHeadFn_t headFnOpt;
    SSFHTTPCBodyInFn_t bodyInFnOpt;      /* NULL => body discarded */
    SSFHTTPCDoneFn_t doneFn;
    void *ctxOpt;                        /* Passed to every callback above */
} SSFHTTPCReq_t;

/* A connection slot; fields are private to ssfhttpc */
struct SSFHTTPCConn
{
    uint32_t magic;                      /* Set while open or closing */
    bool isClosing;                      /* Close() called; the pointer is dead */
    SSFHTTPCState_t state;
    SSFHTTPCConnOpts_t opts;             /* Copy; opts.host points into block */
    uint16_t port;
    SSFTLSCSession_t *tls;               /* In block; NULL for http */
    uint8_t *txBuf;                      /* In block */
    uint8_t *rxBuf;                      /* In block */
    void *block;                         /* The connection's heap block */
    bool isBusy;                         /* A request is accepted and not done */
    SSFHTTPCReq_t req;                   /* Its callbacks and options; strings not kept */
    size_t txLen;                        /* Head and copied body in txBuf */
    size_t txSent;                       /* Bytes of txBuf the transport accepted */
    size_t txHeadLen;                    /* The request head's length; streamed pieces follow it */
    uint64_t bodyOutTotal;               /* Streamed body bytes bodyOutFn gave */
    bool isBodyOutEnd;                   /* The streamed body is all staged */
    bool isBodyOutDry;                   /* bodyOutFn last said nothing was ready */
    bool isBodyInDry;                    /* bodyInFn last took none of what it was offered */
    bool isEarly;                        /* The final head came before the request was all sent */
    bool isCancelling;                   /* Cancel() ended the request; its CANCEL is queued */
    SSFHTTPCReason_t closeReason;        /* CLOSING: the reason its CLOSED event will give */
    size_t rxLen;                        /* Bytes in rxBuf */
    size_t rxScanned;                    /* Bytes of rxBuf already searched for an LF (D10) */
    uint8_t interimCount;                /* 1xx heads skipped for this request */
    bool isHeadRequest;                  /* The method was exactly HEAD: no response body */
    SSFHTTPCFraming_t framing;           /* The body's framing, chosen from the final head */
    uint64_t bodyLeft;                   /* SSF_HTTPC_FRAMING_LENGTH: body bytes still to come */
    uint64_t bodyTotal;                  /* Body bytes the app has taken, for maxBodyLen */
    size_t spanLen;                      /* Body bytes at the front of rxBuf offered, not taken */
    SSFHTTPHdrChunked_t chunked;         /* SSF_HTTPC_FRAMING_CHUNKED: the decoder */
    uint16_t status;                     /* The final response status, 0 before the head */
    bool isPeerClosed;                   /* The transport reported CLOSED while reading the body */
    bool isReusable;                     /* The final head allows another request [9112 9.3] */
    bool isReused;                       /* This attempt went out on a kept connection */
    SSFPortTick_t lastProgress;          /* Bytes moved, the app took some, or a phase began */
    uint8_t pending;                     /* Events posted to the slot's machine, not handled */
    bool isTransportOpen;                /* open() succeeded and close() is still owed */
    bool isOutcomePosted;                /* The pump posted how opening ended, not yet handled */
};

/* --------------------------------------------------------------------------------------------- */
/* External interface                                                                            */
/* --------------------------------------------------------------------------------------------- */
/* Registers the connection slots with ssfsm; call after SSFSMInit(). */
void SSFHTTPCInit(void);

/* Frees every connection and unregisters the slots; not from a callback. */
void SSFHTTPCDeInit(void);

/* Opens a connection slot for one origin; returns true with *connOut, false if none is free. */
bool SSFHTTPCOpen(const SSFHTTPCConnOpts_t *opts, SSFHTTPCConn_t **connOut);

/* Closes a connection; conn is no longer valid on return. */
void SSFHTTPCClose(SSFHTTPCConn_t *conn);

/* Accepts a request on an idle connection; returns false if busy or the request is refused. */
bool SSFHTTPCRequest(SSFHTTPCConn_t *conn, const SSFHTTPCReq_t *req);

/* Writes "Basic <base64(user:pass)>" for an Authorization field (RFC 7617); false if refused. */
bool SSFHTTPCBasicAuth(SSFCStrIn_t userStr, SSFCStrIn_t passStr, SSFCStrOut_t outStr,
                       size_t outSize);

/* bodyInFn collecting the body into the SSFHTTPCBodyBuf_t given as ctx; false on overflow. */
bool SSFHTTPCBodyToBuf(void *ctx, SSFHTTPCConn_t *conn, const uint8_t *data, size_t dataLen,
                       size_t *takenOut);

/* Ends the request in progress (doneFn CANCELLED) and drops the connection; false if none. */
bool SSFHTTPCCancel(SSFHTTPCConn_t *conn);

/* Returns the connection state. */
SSFHTTPCState_t SSFHTTPCGetState(const SSFHTTPCConn_t *conn);

/* Returns true while a request is accepted and not yet done. */
bool SSFHTTPCIsBusy(const SSFHTTPCConn_t *conn);

/* Pumps every connection; returns true if more work is immediately available. */
bool SSFHTTPCTask(SSFPortTick_t *nextTimeoutOpt);

/* --------------------------------------------------------------------------------------------- */
/* Unit test                                                                                     */
/* --------------------------------------------------------------------------------------------- */
#if SSF_CONFIG_HTTPC_UNIT_TEST == 1
void SSFHTTPCUnitTest(void);
extern bool _SSFHTTPCAllocFailForTest;
extern uint32_t _SSFHTTPCAllocCountForTest;
extern uint32_t _SSFHTTPCFreeCountForTest;
extern void (*_SSFHTTPCReleaseHookForTest)(const SSFHTTPCConn_t *conn);
extern uint32_t _SSFHTTPCParseCountForTest;
extern uint64_t _SSFHTTPCSizeMaxForTest;
SSFHTTPCConn_t *_SSFHTTPCSlotForTest(uint32_t i);
#endif /* SSF_CONFIG_HTTPC_UNIT_TEST */

#ifdef __cplusplus
}
#endif

#endif /* SSF_HTTPC_H_INCLUDE */
