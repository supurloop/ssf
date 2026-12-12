/* --------------------------------------------------------------------------------------------- */
/* Small System Framework                                                                        */
/*                                                                                               */
/* ssfhttpd.h                                                                                    */
/* Provides a non-blocking HTTP/1.1 origin server for web services used by browser apps.         */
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
#ifndef SSF_HTTPD_H_INCLUDE
#define SSF_HTTPD_H_INCLUDE

#ifdef __cplusplus
extern "C" {
#endif

#include <stdint.h>
#include <stdbool.h>
#include "ssfport.h"
#include "ssfnet.h"
#include "ssfhttphdr.h"

/* --------------------------------------------------------------------------------------------- */
/* Documentation                                                                                 */
/* --------------------------------------------------------------------------------------------- */
/* See ssfhttpd.md for the connection model, routes, memory and option contracts. */

/* --------------------------------------------------------------------------------------------- */
/* Defines and typedefs                                                                          */
/* --------------------------------------------------------------------------------------------- */
#define SSF_HTTPD_SERVER_NAME_MAX_LEN (64u)  /* Longest serverNameOpt */
#define SSF_HTTPD_ALLOW_MAX_LEN (128u)       /* Longest Allow list of every route method */
#define SSF_HTTPD_CHALLENGE_MAX_LEN (128u)   /* Longest authChallengeOpt */
#define SSF_HTTPD_LEN_UNKNOWN (UINT64_MAX)   /* SSFHTTPDRespondStream() bodyLen: not known */
#define SSF_HTTPD_ORIGIN_MAX_LEN (64u)       /* Longest SSFHTTPDCORS_t allowed origin */
#define SSF_HTTPD_CORS_LIST_MAX_LEN (128u)   /* Longest allowHeadersOpt, exposeHeadersOpt */
#define SSF_HTTPD_HOST_MAX_LEN (253u)        /* Longest allowedHostsOpt name */
#define SSF_HTTPD_STATIC_PATH_MAX_LEN (128u) /* Longest SSFHTTPDStatic_t path */
#define SSF_HTTPD_STATIC_VALUE_MAX_LEN (64u) /* Longest contentType, etagOpt, cacheControlOpt */

typedef struct SSFHTTPDReq SSFHTTPDReq_t;

/* Names one request for as long as the module stays initialized; see SSFHTTPDGetReqId() */
typedef uint32_t SSFHTTPDReqId_t;
#define SSF_HTTPD_REQ_ID_NONE (0ul)          /* No request has this id */

/* How a request given to the app ended */
typedef enum
{
    SSF_HTTPD_DONE_MIN = -1,
    SSF_HTTPD_DONE_SENT,                 /* The whole response went to the transport */
    SSF_HTTPD_DONE_CLIENT_CLOSED,        /* The client closed or failed before that */
    SSF_HTTPD_DONE_TIMEOUT,              /* The client took nothing for sendIdleTimeout */
    SSF_HTTPD_DONE_ABORTED,              /* Ended early: 500, a body error, or a broken stream */
    SSF_HTTPD_DONE_STOPPED,              /* SSFHTTPDStop() or SSFHTTPDDeInit() ended it */
    SSF_HTTPD_DONE_MAX
} SSFHTTPDDone_t;

/* How a route receives a request body */
typedef enum
{
    SSF_HTTPD_BODY_MIN = -1,
    SSF_HTTPD_BODY_NONE,                 /* A non-empty body is refused */
    SSF_HTTPD_BODY_BUFFERED,             /* Collected whole before the handler runs */
    SSF_HTTPD_BODY_STREAMED,             /* Offered to bodyInFn as it arrives */
    SSF_HTTPD_BODY_MAX
} SSFHTTPDBodyMode_t;

/* Handles one request; must start a response before it returns. */
typedef void (*SSFHTTPDHandlerFn_t)(void *ctx, SSFHTTPDReq_t *req);

/* Accepts the request's credentials before any body is read; false answers 401. */
typedef bool (*SSFHTTPDAuthFn_t)(void *ctx, SSFHTTPDReq_t *req);

/* Body bytes of a STREAMED route; *takenOut 0..dataLen, the rest offered again. false aborts. */
typedef bool (*SSFHTTPDBodyInFn_t)(void *ctx, SSFHTTPDReq_t *req, const uint8_t *data,
                                   size_t dataLen, size_t *takenOut, bool isEnd);

/* Next response body bytes into bufOut; *lenOut 0 and !*isEndOut means not ready. false aborts. */
typedef bool (*SSFHTTPDBodyOutFn_t)(void *ctx, SSFHTTPDReqId_t id, uint8_t *bufOut,
                                    size_t bufSize, size_t *lenOut, bool *isEndOut);

/* Gives the Unix time in ticks; false if the clock is not set. SSFRTCGetUnixNow() fits. */
typedef bool (*SSFHTTPDUnixNowFn_t)(SSFPortTick_t *unixSysOutOpt);

/* Tells an SSE stream's app that tx has room again after SSFHTTPDSSESend() returned false. */
typedef void (*SSFHTTPDSSEReadyFn_t)(void *ctx, SSFHTTPDReqId_t id);

/* Reports how the request id ended; the id is no longer live. */
typedef void (*SSFHTTPDDoneFn_t)(void *ctx, SSFHTTPDReqId_t id, SSFHTTPDDone_t result);

/* One route; app owned, must outlive SSFHTTPDStop() */
typedef struct
{
    SSFCStrIn_t methodOpt;               /* A method token, not CONNECT; NULL => any method */
    SSFCStrIn_t pattern;                 /* SSFMatchPath() pattern starting '/', e.g. "/led/{id}" */
    SSFHTTPDHandlerFn_t handler;
    SSFHTTPDBodyMode_t bodyMode;
    uint64_t maxBodyLen;                 /* 0 => the rx buffer room (BUFFERED) or no cap */
    SSFHTTPDAuthFn_t authFnOpt;          /* NULL => no check; else authChallengeOpt is required */
    SSFHTTPDBodyInFn_t bodyInFnOpt;      /* STREAMED only, then required */
    void *ctxOpt;                        /* Passed to handler, authFnOpt and bodyInFnOpt */
} SSFHTTPDRoute_t;

/* Cross-origin (CORS) policy; app owned, must outlive SSFHTTPDStop() */
typedef struct
{
    const SSFCStrIn_t *allowedOrigins;   /* Exact origins, e.g. "http://192.168.1.9:5173" */
    uint8_t allowedOriginCount;          /* 1..254 */
    bool allowCredentials;               /* Access-Control-Allow-Credentials: true */
    SSFCStrIn_t allowHeadersOpt;         /* Preflight Allow-Headers, e.g. "Content-Type" */
    SSFCStrIn_t exposeHeadersOpt;        /* Expose-Headers on other responses */
    uint32_t maxAgeSec;                  /* Preflight Max-Age; 0 => none */
} SSFHTTPDCORS_t;

/* One static file, served to GET and HEAD; app owned, must outlive SSFHTTPDStop() */
typedef struct
{
    SSFCStrIn_t path;                    /* Exact path as sent, e.g. "/" or "/app.js" */
    SSFCStrIn_t contentType;             /* e.g. "text/html; charset=utf-8" */
    const uint8_t *data;                 /* The bytes served, gzip-coded if isGzip */
    size_t dataLen;
    bool isGzip;                         /* Served only to clients taking gzip */
    SSFCStrIn_t etagOpt;                 /* Entity tag, e.g. "\"v12\""; NULL => none, no 304 */
    SSFCStrIn_t cacheControlOpt;         /* e.g. "max-age=3600"; NULL => none */
    bool isAuth;                         /* opts staticAuthFnOpt must accept the request */
} SSFHTTPDStatic_t;

/* Server options; copied by SSFHTTPDStart(), but what they point to is app owned */
typedef struct
{
    SSFNetListener_t *listeners[SSF_HTTPD_CONFIG_MAX_LISTENERS];
    SSFNetAddr_t locals[SSF_HTTPD_CONFIG_MAX_LISTENERS];    /* Where each listener listens */
    uint8_t listenerCount;               /* 1..SSF_HTTPD_CONFIG_MAX_LISTENERS */
    uint16_t backlog;                    /* Pending connections per listener; 0 => stack's */
    SSFNetTransport_t *children[SSF_HTTPD_CONFIG_MAX_CONNS + 1u];  /* Idle; one is the spare */
    const SSFHTTPDRoute_t *routesOpt;    /* First match wins */
    uint16_t routeCount;
    const SSFHTTPDStatic_t *staticOpt;   /* Files, after the routes; needs ..._ENABLE_STATIC */
    uint16_t staticCount;
    SSFHTTPDAuthFn_t staticAuthFnOpt;    /* Checks isAuth files' requests; NULL if none */
    void *staticAuthCtxOpt;              /* Passed to staticAuthFnOpt */
    SSFHTTPDHandlerFn_t fallbackFnOpt;   /* Unrouted requests; NULL => 404 or 405 */
    void *fallbackCtxOpt;
    SSFCStrIn_t serverNameOpt;           /* Server field; 1..64 of ' '..'~', no edge spaces */
    SSFHTTPDUnixNowFn_t unixNowFnOpt;    /* Clock for the Date field; NULL => no Date */
    SSFCStrIn_t authChallengeOpt;        /* WWW-Authenticate of a 401, e.g. Basic realm="dev" */
    const SSFHTTPDCORS_t *corsOpt;       /* NULL => no CORS; needs SSF_HTTPD_CONFIG_ENABLE_CORS */
    const SSFCStrIn_t *allowedHostsOpt;  /* Names Host may give, else 421; NULL => any Host */
    uint8_t allowedHostCount;            /* 1..255 if allowedHostsOpt, else 0 */
    SSFPortTick_t headTimeout;           /* > 0. Connection accepted or idle -> head complete */
    SSFPortTick_t bodyIdleTimeout;       /* > 0. Most time between request body bytes */
    SSFPortTick_t sendIdleTimeout;       /* > 0. Most time the client takes no response bytes */
    SSFPortTick_t keepAliveIdle;         /* Close an idle connection after this; 0 => no reuse */
    SSFPortTick_t sseKeepAlive;          /* SSE comment after this long unsent; 0 => none */
    uint16_t maxRequestsPerConn;         /* 0 => no limit */
    SSFHTTPDDoneFn_t doneFnOpt;          /* Told how each handled request ended; NULL => not */
    void *doneCtxOpt;                    /* Passed to doneFnOpt */
} SSFHTTPDOpts_t;

/* --------------------------------------------------------------------------------------------- */
/* External interface                                                                            */
/* --------------------------------------------------------------------------------------------- */
/* Initializes the server module. */
void SSFHTTPDInit(void);

/* Stops the server if it is running and deinitializes the module. */
void SSFHTTPDDeInit(void);

/* Starts listening on every listener; false, with none left listening, if one fails. */
bool SSFHTTPDStart(const SSFHTTPDOpts_t *opts);

/* Closes every connection and listener. */
void SSFHTTPDStop(void);

/* Accepts and serves connections; true if more work is ready now. Lowers */
/* *nextTimeoutInOutOpt to the most ticks until the next call is due.      */
bool SSFHTTPDTask(SSFPortTick_t *nextTimeoutInOutOpt);

/* Returns the number of open connections. */
uint8_t SSFHTTPDConnCount(void);

/* Sends a whole response with a copied body; false, with nothing sent, if it does not fit or */
/* the request already has a response.                                                       */
bool SSFHTTPDRespond(SSFHTTPDReq_t *req, uint16_t status, SSFCStrIn_t contentTypeOpt,
                     const SSFHTTPHdrField_t *fieldsOpt, uint16_t fieldCount,
                     const uint8_t *bodyOpt, size_t bodyLen);

/* Starts a response whose body bodyOutFn gives after the handler returns; false, with nothing */
/* sent, if the head does not fit or the request already has a response.                      */
bool SSFHTTPDRespondStream(SSFHTTPDReq_t *req, uint16_t status, SSFCStrIn_t contentTypeOpt,
                           const SSFHTTPHdrField_t *fieldsOpt, uint16_t fieldCount,
                           uint64_t bodyLen, SSFHTTPDBodyOutFn_t bodyOutFn, void *ctxOpt);

#if SSF_HTTPD_CONFIG_ENABLE_SSE == 1
/* Starts a Server-Sent Events stream (200, text/event-stream); false, with nothing sent, if */
/* the head does not fit or the request already has a response.                             */
bool SSFHTTPDSSEBegin(SSFHTTPDReq_t *req, const SSFHTTPHdrField_t *fieldsOpt,
                      uint16_t fieldCount, SSFHTTPDSSEReadyFn_t readyFnOpt, void *ctxOpt);

/* Queues one event whole on stream id; false, with nothing queued, if tx lacks room (then */
/* readyFnOpt is called once tx is sent) or id is not an open stream.                     */
bool SSFHTTPDSSESend(SSFHTTPDReqId_t id, SSFCStrIn_t eventOpt, SSFCStrIn_t idOpt,
                     const uint8_t *dataOpt, size_t dataLen);

/* Ends stream id once what is queued is sent; false if id is not an open stream. */
bool SSFHTTPDSSEEnd(SSFHTTPDReqId_t id);
#endif /* SSF_HTTPD_CONFIG_ENABLE_SSE */

/* Returns the request's id, also after the handler has responded. */
SSFHTTPDReqId_t SSFHTTPDGetReqId(const SSFHTTPDReq_t *req);

/* Returns true from the id's handler call until doneFn reports how it ended. */
bool SSFHTTPDIsReqLive(SSFHTTPDReqId_t id);

/* Request accessors: valid only while the request's handler runs, until it responds. */
/* Returns the request method, NUL-terminated. */
SSFCStrIn_t SSFHTTPDGetMethod(const SSFHTTPDReq_t *req);

/* Gives the raw path: up to '?' or '#', not decoded nor NUL-terminated. */
void SSFHTTPDGetPath(const SSFHTTPDReq_t *req, const char **pathOut, size_t *pathLenOut);

/* Gives the raw query after '?'; false, with "" and 0, if the target has none. */
bool SSFHTTPDGetQuery(const SSFHTTPDReq_t *req, const char **queryOut, size_t *queryLenOut);

/* Copies path parameter nameStr, percent-decoded and NUL-terminated; false if absent or bad. */
bool SSFHTTPDPathParam(const SSFHTTPDReq_t *req, SSFCStrIn_t nameStr, SSFCStrOut_t valueStrOut,
                       size_t valueStrSize, size_t *valueLenOutOpt);

/* Copies query parameter nameStr, form-decoded, NUL-terminated; false if absent or bad. */
bool SSFHTTPDQueryParam(const SSFHTTPDReq_t *req, SSFCStrIn_t nameStr, SSFCStrOut_t valueStrOut,
                        size_t valueStrSize, size_t *valueLenOutOpt);

/* Finds request field nameStr from *indexInOut on; see SSFHTTPHdrReqFindField(). */
bool SSFHTTPDFindField(const SSFHTTPDReq_t *req, SSFCStrIn_t nameStr, uint16_t *indexInOut,
                       const uint8_t **valueOut, size_t *valueLenOut);

/* Gives the request body, NUL-terminated; "" and 0 if there is none. */
void SSFHTTPDGetBody(const SSFHTTPDReq_t *req, const uint8_t **bodyOut, size_t *bodyLenOut);

/* Copies the Basic credentials (RFC 7617) of the one Authorization field, NUL-terminated; */
/* false, with "" in both, if absent, malformed or too long.                               */
bool SSFHTTPDBasicCredentials(const SSFHTTPDReq_t *req, SSFCStrOut_t userStrOut,
                              size_t userStrSize, SSFCStrOut_t passStrOut, size_t passStrSize);

/* Copies the Bearer token (RFC 6750) of the one Authorization field, NUL-terminated; false, */
/* with "", if absent, malformed or too long.                                                */
bool SSFHTTPDBearerToken(const SSFHTTPDReq_t *req, SSFCStrOut_t tokenStrOut,
                         size_t tokenStrSize);

/* Gives the client's address. */
void SSFHTTPDGetPeer(const SSFHTTPDReq_t *req, SSFNetAddr_t *peerOut);

/* Returns the index of the listener that accepted the request's connection. */
uint8_t SSFHTTPDGetListener(const SSFHTTPDReq_t *req);

/* Returns true while the server is started. */
bool SSFHTTPDIsRunning(void);

/* Returns the address listener index is listening at, with the port chosen for port 0. */
void SSFHTTPDGetLocal(uint8_t index, SSFNetAddr_t *localOut);

/* --------------------------------------------------------------------------------------------- */
/* Unit test                                                                                     */
/* --------------------------------------------------------------------------------------------- */
#if SSF_CONFIG_HTTPD_UNIT_TEST == 1
void SSFHTTPDUnitTest(void);
#endif /* SSF_CONFIG_HTTPD_UNIT_TEST */

#ifdef __cplusplus
}
#endif

#endif /* SSF_HTTPD_H_INCLUDE */
