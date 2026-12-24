/* --------------------------------------------------------------------------------------------- */
/* Small System Framework                                                                        */
/*                                                                                               */
/* ssfhttpc.c                                                                                    */
/* Non-blocking HTTP/1.1 client: connection slots, one state machine per slot.                   */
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
#include "ssfassert.h"
#include "ssfport.h"
#include "ssfstr.h"
#include "ssfdec.h"
#include "ssfmatch.h"
#include "ssfbase64.h"
#include "ssfcrypt.h"
#include "ssfsm.h"
#include "ssfhttphdr.h"
#include "ssfhttpc.h"

/* --------------------------------------------------------------------------------------------- */
/* Defines                                                                                       */
/* --------------------------------------------------------------------------------------------- */
#define SSF_HTTPC_INIT_MAGIC (0x48545043ul)  /* "HTPC" */
#define SSF_HTTPC_CONN_MAGIC (0x434f4e4eul)  /* "CONN" */
#define SSF_HTTPC_PORT_HTTP (80u)             /* RFC 9110 4.2.1 */
#define SSF_HTTPC_PORT_HTTPS (443u)           /* RFC 9110 4.2.2 */

/* Request fields ssfhttpc writes itself, or that would change framing or the connection */
static const char *const _ssfhttpcReserved[] =
{
    "Host", "Content-Length", "Transfer-Encoding", "Connection", "TE", "Upgrade", "Keep-Alive",
    "Proxy-Connection", "Expect"
};

/* Methods that define a meaning for enclosed content, sent with Content-Length even when 0 */
static const char *const _ssfhttpcContentMethods[] = { "POST", "PUT", "PATCH" };

/* Idempotent methods (RFC 9110 9.2.2), the only ones retried automatically */
static const char *const _ssfhttpcIdempotent[] =
{
    "GET", "HEAD", "PUT", "DELETE", "OPTIONS"
};

/* Methods refused: a tunnel, and a loop-back of the request (RFC 9110 9.3.6, 9.3.8) */
static const char *const _ssfhttpcRefusedMethods[] = { "CONNECT", "TRACE" };

/* The one method whose responses never have a body (RFC 9110 9.3.2); methods are case-sensitive */
static const char *const _ssfhttpcHeadMethod[] = { "HEAD" };

/* Room after the head for one chunked piece: its size line, a data byte, CRLF, the last chunk */
#define SSF_HTTPC_CHUNK_ROOM_MIN (SSF_HTTP_HDR_CHUNK_BEGIN_MAX_LEN + 1u + 2u + 5u)

/* Offered with ALPN on every https connection (RFC 7301 6, RFC 9112) */
#if SSF_HTTPC_CONFIG_ENABLE_TLS == 1
static const char *const _ssfhttpcAlpn[] = { "http/1.1" };
#endif

/* One state machine per slot, from the block reserved in ssfsm_opt.h */
typedef char _SSFHTTPCSMBlockSize[((SSF_SM_HTTPC_LAST - SSF_SM_HTTPC + 1) ==
                                   (int)SSF_HTTPC_CONFIG_MAX_CONNS) ? 1 : -1];
typedef char _SSFHTTPCSMIdRange[(SSF_SM_MAX <= 127) ? 1 : -1];
typedef char _SSFHTTPCOpenPollTicks[(SSF_HTTPC_CONFIG_OPEN_POLL_TICKS > 0u) ? 1 : -1];
typedef char _SSFHTTPCShutdownTicks[(SSF_HTTPC_CONFIG_SHUTDOWN_TICKS > 0u) ? 1 : -1];

/* ssfsm pools: each slot's peak timers and events; other machines need theirs on top */
typedef char _SSFHTTPCSMTimers[(SSF_SM_MAX_ACTIVE_TIMERS >=
                                (SSF_HTTPC_SM_TIMERS_PER_CONN * SSF_HTTPC_CONFIG_MAX_CONNS)) ?
                               1 : -1];
typedef char _SSFHTTPCSMEvents[(SSF_SM_MAX_ACTIVE_EVENTS >=
                                (SSF_HTTPC_SM_EVENTS_PER_CONN * SSF_HTTPC_CONFIG_MAX_CONNS)) ?
                               1 : -1];

/* --------------------------------------------------------------------------------------------- */
/* Module variables                                                                              */
/* --------------------------------------------------------------------------------------------- */
static uint32_t _ssfhttpcMagic;
static uint32_t _ssfhttpcCallbackDepth;      /* App callbacks running now */
static bool _ssfhttpcIsTaskMore;             /* SSFHTTPCTask() posted work for the next pass */
static SSFHTTPCConn_t _ssfhttpc[SSF_HTTPC_CONFIG_MAX_CONNS];

#if SSF_CONFIG_HTTPC_UNIT_TEST == 1
bool _ssfhttpcAllocFailForTest;
uint32_t _ssfhttpcAllocCountForTest;
uint32_t _ssfhttpcFreeCountForTest;
void (*_ssfhttpcReleaseHookForTest)(const SSFHTTPCConn_t *conn);
uint32_t _ssfhttpcParseCountForTest;
uint64_t _ssfhttpcSizeMaxForTest = (uint64_t)SIZE_MAX; /* Emulates a narrower size_t */
#endif /* SSF_CONFIG_HTTPC_UNIT_TEST */

static void _SSFHTTPCStateIdle(SSFSMEventId_t eid, const SSFSMData_t *data,
                               SSFSMDataLen_t dataLen, SSFVoidFn_t *superHandler);
static void _SSFHTTPCStateActive(SSFSMEventId_t eid, const SSFSMData_t *data,
                                 SSFSMDataLen_t dataLen, SSFVoidFn_t *superHandler);
static void _SSFHTTPCStateConnecting(SSFSMEventId_t eid, const SSFSMData_t *data,
                                     SSFSMDataLen_t dataLen, SSFVoidFn_t *superHandler);
static void _SSFHTTPCStateSending(SSFSMEventId_t eid, const SSFSMData_t *data,
                                  SSFSMDataLen_t dataLen, SSFVoidFn_t *superHandler);
static void _SSFHTTPCStateRecvHead(SSFSMEventId_t eid, const SSFSMData_t *data,
                                   SSFSMDataLen_t dataLen, SSFVoidFn_t *superHandler);
static void _SSFHTTPCStateRecvBody(SSFSMEventId_t eid, const SSFSMData_t *data,
                                   SSFSMDataLen_t dataLen, SSFVoidFn_t *superHandler);
static void _SSFHTTPCStateReady(SSFSMEventId_t eid, const SSFSMData_t *data,
                                SSFSMDataLen_t dataLen, SSFVoidFn_t *superHandler);
static void _SSFHTTPCHead(SSFHTTPCConn_t *conn);
static void _SSFHTTPCStateClosing(SSFSMEventId_t eid, const SSFSMData_t *data,
                                  SSFSMDataLen_t dataLen, SSFVoidFn_t *superHandler);

/* --------------------------------------------------------------------------------------------- */
/* Returns a heap block of size bytes, or NULL.                                                  */
/* --------------------------------------------------------------------------------------------- */
static void *_SSFHTTPCAlloc(size_t size)
{
    void *block;

    SSF_REQUIRE(size > 0u);

#if SSF_CONFIG_HTTPC_UNIT_TEST == 1
    /* A test may make one allocation fail as SSF_MALLOC would */
    block = _ssfhttpcAllocFailForTest ? NULL : SSF_MALLOC(size);
    _ssfhttpcAllocFailForTest = false;
    if (block != NULL) _ssfhttpcAllocCountForTest++;
#else
    block = SSF_MALLOC(size);
#endif /* SSF_CONFIG_HTTPC_UNIT_TEST */
    return block;
}

/* --------------------------------------------------------------------------------------------- */
/* Frees a heap block from _SSFHTTPCAlloc().                                                     */
/* --------------------------------------------------------------------------------------------- */
static void _SSFHTTPCFree(void *block)
{
    SSF_REQUIRE(block != NULL);

    SSF_FREE(block);
#if SSF_CONFIG_HTTPC_UNIT_TEST == 1
    _ssfhttpcFreeCountForTest++;
#endif /* SSF_CONFIG_HTTPC_UNIT_TEST */
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if conn is an open connection: a slot of the table, not closing.                 */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFHTTPCIsOpen(const SSFHTTPCConn_t *conn)
{
    uintptr_t at = (uintptr_t)conn;
    uintptr_t base = (uintptr_t)&_ssfhttpc[0];

    SSF_REQUIRE(conn != NULL);

    /* Is it a slot boundary inside the table? */
    if ((at < base) || (at >= (uintptr_t)&_ssfhttpc[SSF_HTTPC_CONFIG_MAX_CONNS]) ||
        (((at - base) % sizeof(_ssfhttpc[0])) != 0u))
    {
        /* No */
        return false;
    }
    /* Yes, open if in use and not closing */
    return ((conn->magic == SSF_HTTPC_CONN_MAGIC) && (conn->isClosing == false));
}

/* --------------------------------------------------------------------------------------------- */
/* Returns the slot whose state machine is running.                                              */
/* --------------------------------------------------------------------------------------------- */
static SSFHTTPCConn_t *_SSFHTTPCActive(void)
{
    int32_t i = (int32_t)SSFSMGetActive() - (int32_t)SSF_SM_HTTPC;

    SSF_ASSERT((i >= 0) && (i < (int32_t)SSF_HTTPC_CONFIG_MAX_CONNS));
    return &_ssfhttpc[i];
}

/* --------------------------------------------------------------------------------------------- */
/* Returns the slot whose machine is running, counting a posted event eid as handled.            */
/* --------------------------------------------------------------------------------------------- */
static SSFHTTPCConn_t *_SSFHTTPCTake(SSFSMEventId_t eid)
{
    SSFHTTPCConn_t *conn = _SSFHTTPCActive();

    /* Was eid posted by an API call or the pump? */
    if ((eid == SSF_SM_EVENT_HTTPC_CLOSE) || (eid == SSF_SM_EVENT_HTTPC_REQUEST) ||
        (eid == SSF_SM_EVENT_HTTPC_TRANSPORT_OPEN) || (eid == SSF_SM_EVENT_HTTPC_LINK_FAIL) ||
        (eid == SSF_SM_EVENT_HTTPC_SENT) || (eid == SSF_SM_EVENT_HTTPC_HEAD) ||
        (eid == SSF_SM_EVENT_HTTPC_BODY) || (eid == SSF_SM_EVENT_HTTPC_BODY_OUT) ||
        (eid == SSF_SM_EVENT_HTTPC_CANCEL) || (eid == SSF_SM_EVENT_HTTPC_SHUT_DONE))
    {
        /* Yes, it is handled now */
        SSF_ASSERT(conn->pending > 0u);
        conn->pending--;
        /* Is it a pump outcome, not an app's CLOSE or CANCEL? */
        if ((eid != SSF_SM_EVENT_HTTPC_CLOSE) && (eid != SSF_SM_EVENT_HTTPC_CANCEL))
        {
            /* Yes, the pump may work on the slot again */
            conn->isOutcomePosted = false;
        }
    }
    return conn;
}

/* --------------------------------------------------------------------------------------------- */
/* Posts eid with optional data to conn's machine, counting it until the machine handles it.     */
/* --------------------------------------------------------------------------------------------- */
static void _SSFHTTPCPost(SSFHTTPCConn_t *conn, SSFSMEventId_t eid, const SSFSMData_t *dataOpt,
                          SSFSMDataLen_t dataLen)
{
    SSF_REQUIRE(conn != NULL);
    SSF_REQUIRE(conn->pending < UINT8_MAX);

    conn->pending++;
    SSFSMPutEventData((SSFSMId_t)(SSF_SM_HTTPC + (int32_t)(conn - _ssfhttpc)), eid, dataOpt,
                      dataLen);
}

/* --------------------------------------------------------------------------------------------- */
/* Returns the transport conn's requests travel over: the TLS session's, else the app's TCP.     */
/* --------------------------------------------------------------------------------------------- */
static SSFNetTransport_t *_SSFHTTPCTop(SSFHTTPCConn_t *conn)
{
    SSF_REQUIRE(conn != NULL);

    return (conn->tls != NULL) ? &conn->tls->transport : conn->opts.tcp;
}

/* --------------------------------------------------------------------------------------------- */
/* Calls the app's eventFn, if it has one.                                                       */
/* --------------------------------------------------------------------------------------------- */
static void _SSFHTTPCEvent(SSFHTTPCConn_t *conn, SSFHTTPCEvent_t event, SSFHTTPCReason_t reason)
{
    SSF_REQUIRE(conn != NULL);

    /* Does the app have an eventFn? */
    if (conn->opts.eventFnOpt != NULL)
    {
        /* Yes */
        _ssfhttpcCallbackDepth++;
        conn->opts.eventFnOpt(conn->opts.eventCtxOpt, conn, event, reason);
        _ssfhttpcCallbackDepth--;
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Closes conn's transport if open() succeeded and it is not closed yet.                         */
/* --------------------------------------------------------------------------------------------- */
static void _SSFHTTPCCloseTransport(SSFHTTPCConn_t *conn)
{
    SSFNetTransport_t *top;

    SSF_REQUIRE(conn != NULL);

    /* Is the transport open? */
    if (conn->isTransportOpen)
    {
        /* Yes */
        conn->isTransportOpen = false;
        top = _SSFHTTPCTop(conn);
        top->close(top);
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Moves conn's machine to next when the handler returns; the state reads state from now.        */
/* --------------------------------------------------------------------------------------------- */
static void _SSFHTTPCTran(SSFHTTPCConn_t *conn, SSFSMHandler_t next, SSFHTTPCState_t state)
{
    SSF_REQUIRE(conn != NULL);
    SSF_REQUIRE(next != NULL);

    conn->state = state;
    SSFSMTran(next);
}

/* --------------------------------------------------------------------------------------------- */
/* Ends conn's request, if any, with result; doneFn runs once.                                   */
/* --------------------------------------------------------------------------------------------- */
static void _SSFHTTPCDone(SSFHTTPCConn_t *conn, SSFHTTPCResult_t result, uint16_t status)
{
    SSF_REQUIRE(conn != NULL);
    SSF_REQUIRE((result > SSF_HTTPC_RESULT_MIN) && (result < SSF_HTTPC_RESULT_MAX));

    /* Is a request in progress? */
    if (conn->isBusy)
    {
        /* Yes, it is over before its callback runs, which may start the next one */
        conn->isBusy = false;
        _ssfhttpcCallbackDepth++;
        conn->req.doneFn(conn->req.ctxOpt, conn, result, status);
        _ssfhttpcCallbackDepth--;
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Raises event, then ends the request with result unless eventFn cancelled it or closed conn.   */
/* --------------------------------------------------------------------------------------------- */
static void _SSFHTTPCEventDone(SSFHTTPCConn_t *conn, SSFHTTPCEvent_t event,
                               SSFHTTPCReason_t reason, SSFHTTPCResult_t result, uint16_t status)
{
    SSF_REQUIRE(conn != NULL);

    _SSFHTTPCEvent(conn, event, reason);
    /* Did the app close or cancel from its callback? */
    if (conn->isCancelling || conn->isClosing) return;
    _SSFHTTPCDone(conn, result, status);
}

/* --------------------------------------------------------------------------------------------- */
/* Ends a failed attempt to connect: transport closed, CONNECT_FAILED, then doneFn.              */
/* --------------------------------------------------------------------------------------------- */
static void _SSFHTTPCConnectFailed(SSFHTTPCConn_t *conn, SSFHTTPCResult_t result)
{
    SSFHTTPCReason_t reason = SSF_HTTPC_REASON_CONNECT_FAILED;

    SSF_REQUIRE(conn != NULL);
    SSF_REQUIRE((result == SSF_HTTPC_RESULT_CONNECT_FAILED) ||
                (result == SSF_HTTPC_RESULT_CONNECT_TIMEOUT) ||
                (result == SSF_HTTPC_RESULT_TLS_FAILED));

    if (result == SSF_HTTPC_RESULT_CONNECT_TIMEOUT) reason = SSF_HTTPC_REASON_CONNECT_TIMEOUT;
    if (result == SSF_HTTPC_RESULT_TLS_FAILED) reason = SSF_HTTPC_REASON_TLS_FAILED;
    _SSFHTTPCCloseTransport(conn);
    _SSFHTTPCEventDone(conn, SSF_HTTPC_EVENT_CONNECT_FAILED, reason, result, 0);
}

/* --------------------------------------------------------------------------------------------- */
/* Ends a request on an open connection: IDLE, closed, CLOSED with reason, then doneFn.          */
/* --------------------------------------------------------------------------------------------- */
static void _SSFHTTPCFail(SSFHTTPCConn_t *conn, SSFHTTPCResult_t result, SSFHTTPCReason_t reason,
                          uint16_t status)
{
    SSF_REQUIRE(conn != NULL);
    SSF_REQUIRE((result > SSF_HTTPC_RESULT_OK) && (result < SSF_HTTPC_RESULT_MAX));
    SSF_REQUIRE((reason > SSF_HTTPC_REASON_NONE) && (reason < SSF_HTTPC_REASON_MAX));

    _SSFHTTPCTran(conn, _SSFHTTPCStateIdle, SSF_HTTPC_STATE_IDLE);
    _SSFHTTPCCloseTransport(conn);
    _SSFHTTPCEventDone(conn, SSF_HTTPC_EVENT_CLOSED, reason, result, status);
}

/* --------------------------------------------------------------------------------------------- */
/* Ends a request whose connection failed with result, as the pump posted it.                    */
/* --------------------------------------------------------------------------------------------- */
static void _SSFHTTPCLinkFailed(SSFHTTPCConn_t *conn, SSFHTTPCResult_t result)
{
    SSFHTTPCReason_t reason = SSF_HTTPC_REASON_PROTOCOL;

    SSF_REQUIRE(conn != NULL);
    SSF_REQUIRE((result == SSF_HTTPC_RESULT_PEER_CLOSED) ||
                (result == SSF_HTTPC_RESULT_TRANSPORT_ERROR) ||
                (result == SSF_HTTPC_RESULT_MALFORMED) ||
                (result == SSF_HTTPC_RESULT_HEAD_TOO_LARGE));

    if (result == SSF_HTTPC_RESULT_PEER_CLOSED) reason = SSF_HTTPC_REASON_PEER_CLOSED;
    if (result == SSF_HTTPC_RESULT_TRANSPORT_ERROR) reason = SSF_HTTPC_REASON_TRANSPORT_ERROR;
    _SSFHTTPCFail(conn, result, reason, 0);
}

/* --------------------------------------------------------------------------------------------- */
/* Returns how many bytes of conn's rx buffer may hold a response head.                          */
/* --------------------------------------------------------------------------------------------- */
static size_t _SSFHTTPCHeadLimit(const SSFHTTPCConn_t *conn)
{
    SSF_REQUIRE(conn != NULL);

    /* The parser looks at no more than SSF_HTTP_HDR_MAX_HEAD_SIZE bytes */
    return (conn->opts.rxBufSize < SSF_HTTP_HDR_MAX_HEAD_SIZE) ? conn->opts.rxBufSize :
                                                                 SSF_HTTP_HDR_MAX_HEAD_SIZE;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns the result of parsing the head at the start of conn's rx buffer into *respOut.        */
/* --------------------------------------------------------------------------------------------- */
static SSFHTTPHdrParse_t _SSFHTTPCParseHead(const SSFHTTPCConn_t *conn,
                                            SSFHTTPHdrResponse_t *respOut)
{
    size_t limit = _SSFHTTPCHeadLimit(conn);

    SSF_REQUIRE(respOut != NULL);

#if SSF_CONFIG_HTTPC_UNIT_TEST == 1
    _ssfhttpcParseCountForTest++;
#endif /* SSF_CONFIG_HTTPC_UNIT_TEST */
    return SSFHTTPHdrParseResponse(conn->rxBuf, (conn->rxLen < limit) ? conn->rxLen : limit,
                                   respOut);
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if aStr equals one of the count listStrs, case-insensitively if asked.           */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFHTTPCIsOneOf(SSFCStrIn_t aStr, const char *const *listStrs, size_t count,
                             bool isCaseInsensitive)
{
    size_t i;
    size_t len;

    SSF_REQUIRE(aStr != NULL);
    SSF_REQUIRE(listStrs != NULL);

    for (i = 0; i < count; i++)
    {
        SSF_ASSERT(SSFStrLen(listStrs[i], SIZE_MAX, &len));

        /* Does aStr match, field names case-insensitively (RFC 9110 5.1), methods exactly (9.1)? */
        if (isCaseInsensitive ? SSFMatchStrI(aStr, listStrs[i]) :
                                SSFStrCmp(aStr, len + 1u, listStrs[i], len + 1u))
        {
            /* Yes */
            return true;
        }
    }
    return false;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true with "name: value" for a decimal value appended to the head, else false.         */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFHTTPCAddDecField(uint8_t *bufOut, size_t bufSize, size_t *lenInOut,
                                 SSFCStrIn_t nameStr, uint64_t value)
{
    char dec[SSF_DEC_MAX_STR_SIZE];

    SSF_REQUIRE(bufOut != NULL);
    SSF_REQUIRE(lenInOut != NULL);
    SSF_REQUIRE(nameStr != NULL);

    SSF_ENSURE(SSFDecUIntToStr(value, dec, sizeof(dec)) > 0u);
    return SSFHTTPHdrReqAddField(bufOut, bufSize, lenInOut, nameStr, dec);
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true with req's fields appended to the head, noting Accept-Encoding, else false.      */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFHTTPCAddAppFields(uint8_t *bufOut, size_t bufSize, size_t *lenInOut,
                                  const SSFHTTPCReq_t *req, bool isUserAgentSent,
                                  bool *isAcceptEncodingOut)
{
    uint32_t i;

    SSF_REQUIRE(bufOut != NULL);
    SSF_REQUIRE(lenInOut != NULL);
    SSF_REQUIRE(req != NULL);
    SSF_REQUIRE((req->fieldsOpt != NULL) || (req->fieldCount == 0u));
    SSF_REQUIRE(isAcceptEncodingOut != NULL);

    for (i = 0; i < req->fieldCount; i++)
    {
        SSF_REQUIRE(req->fieldsOpt[i].name != NULL);
        SSF_REQUIRE(req->fieldsOpt[i].value != NULL);

        /* Is the field one ssfhttpc owns, or refused or too large? */
        if (_SSFHTTPCIsOneOf(req->fieldsOpt[i].name, _ssfhttpcReserved,
                             sizeof(_ssfhttpcReserved) / sizeof(_ssfhttpcReserved[0]), true) ||
            (isUserAgentSent && SSFMatchStrI(req->fieldsOpt[i].name, "User-Agent")) ||
            (SSFHTTPHdrReqAddField(bufOut, bufSize, lenInOut, req->fieldsOpt[i].name,
                                   req->fieldsOpt[i].value) == false))
        {
            /* Yes */
            return false;
        }
        if (SSFMatchStrI(req->fieldsOpt[i].name, "Accept-Encoding")) *isAcceptEncodingOut = true;
    }
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true with any Accept-Encoding: identity and body framing field appended, else false.  */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFHTTPCAddFramingField(uint8_t *bufOut, size_t bufSize, size_t *lenInOut,
                                     const SSFHTTPCReq_t *req, bool isAcceptEncoding)
{
    SSF_REQUIRE(bufOut != NULL);
    SSF_REQUIRE(lenInOut != NULL);
    SSF_REQUIRE(req != NULL);
    SSF_REQUIRE(req->method != NULL);

    /* Without Accept-Encoding any coding is accepted (RFC 9110 12.5.3): no room for identity? */
    if ((isAcceptEncoding == false) &&
        (SSFHTTPHdrReqAddField(bufOut, bufSize, lenInOut, "Accept-Encoding", "identity") ==
         false))
    {
        /* Yes */
        return false;
    }
    /* No, is the body streamed with an unknown length (RFC 9110 8.6, RFC 9112 6.1)? */
    if ((req->bodyOutFnOpt != NULL) && (req->bodyStreamLen == SSF_HTTPC_LEN_UNKNOWN))
    {
        /* Yes, chunked */
        return SSFHTTPHdrReqAddField(bufOut, bufSize, lenInOut, "Transfer-Encoding", "chunked");
    }
    /* No, is it streamed with a known length? */
    if (req->bodyOutFnOpt != NULL)
    {
        /* Yes, its length */
        return _SSFHTTPCAddDecField(bufOut, bufSize, lenInOut, "Content-Length",
                                    req->bodyStreamLen);
    }
    /* No, is it in memory, or none for a method that carries content? */
    if ((req->bodyOpt != NULL) ||
        _SSFHTTPCIsOneOf(req->method, _ssfhttpcContentMethods,
                         sizeof(_ssfhttpcContentMethods) / sizeof(_ssfhttpcContentMethods[0]),
                         false))
    {
        /* Yes, Content-Length, even 0 */
        return _SSFHTTPCAddDecField(bufOut, bufSize, lenInOut, "Content-Length", req->bodyLen);
    }
    /* No, no body and no framing field */
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true with the request head built in conn's tx buffer, length in *lenOut, else false.  */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFHTTPCBuildHead(const SSFHTTPCConn_t *conn, const SSFHTTPCReq_t *req,
                               size_t *lenOut)
{
    uint8_t *buf;
    size_t size;
    size_t len;
    uint16_t hostPort;
    bool isAcceptEncoding = false;

    SSF_REQUIRE(conn != NULL);
    SSF_REQUIRE(req != NULL);
    SSF_REQUIRE(lenOut != NULL);

    buf = conn->txBuf;
    size = conn->opts.txBufSize;
    hostPort = conn->port;

    /* Is it the scheme's default port, left out of Host (RFC 9110 7.2)? */
    if (hostPort == ((conn->tls != NULL) ? SSF_HTTPC_PORT_HTTPS : SSF_HTTPC_PORT_HTTP))
    {
        /* Yes */
        hostPort = 0;
    }

    /* Is the request line, Host or User-Agent refused or too large? */
    if ((SSFHTTPHdrReqBegin(buf, size, &len, req->method, req->target, conn->opts.host,
                            hostPort) == false) ||
        ((conn->opts.userAgentOpt != NULL) &&
         (SSFHTTPHdrReqAddField(buf, size, &len, "User-Agent", conn->opts.userAgentOpt) == false)))
    {
        /* Yes */
        return false;
    }

    /* Are the app's fields, or the framing field, refused or too large? */
    if ((_SSFHTTPCAddAppFields(buf, size, &len, req, (conn->opts.userAgentOpt != NULL),
                               &isAcceptEncoding) == false) ||
        (_SSFHTTPCAddFramingField(buf, size, &len, req, isAcceptEncoding) == false))
    {
        /* Yes */
        return false;
    }

    /* Is reuse unwanted (RFC 9112 9.6), with no room to say so? */
    if ((conn->opts.keepAliveIdle == 0u) &&
        (SSFHTTPHdrReqAddField(buf, size, &len, "Connection", "close") == false))
    {
        /* Yes */
        return false;
    }
    if (SSFHTTPHdrReqEnd(buf, size, &len) == false) return false;
    *lenOut = len;
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Frees a slot and its heap block.                                                              */
/* --------------------------------------------------------------------------------------------- */
static void _SSFHTTPCRelease(SSFHTTPCConn_t *conn)
{
    size_t hostLen = 0;
    size_t blockSize;

    SSF_REQUIRE(conn != NULL);
    SSF_REQUIRE(conn->magic == SSF_HTTPC_CONN_MAGIC);
    SSF_REQUIRE(conn->isTransportOpen == false);

    /* The block's size, as Open() made it: [TLS session][tx buffer][rx buffer][host NUL] */
    SSF_ASSERT(SSFStrLen(conn->opts.host, SSF_HTTPC_CONFIG_MAX_HOST_SIZE, &hostLen));
    blockSize = (size_t)conn->opts.txBufSize + (size_t)conn->opts.rxBufSize + hostLen + 1u;

#if SSF_HTTPC_CONFIG_ENABLE_TLS == 1
    /* Is there a TLS session? */
    if (conn->tls != NULL)
    {
        /* Yes, its keys and state are wiped before the memory goes back */
        SSFTLSCDeInit(conn->tls);
        blockSize += sizeof(SSFTLSCSession_t);
    }
#endif

    /* The request (credentials, body) and response bytes are wiped too */
    SSFCryptSecureZero(conn->block, blockSize);
#if SSF_CONFIG_HTTPC_UNIT_TEST == 1
    if (_ssfhttpcReleaseHookForTest != NULL) _ssfhttpcReleaseHookForTest(conn);
#endif /* SSF_CONFIG_HTTPC_UNIT_TEST */
    _SSFHTTPCFree(conn->block);
    memset(conn, 0, sizeof(*conn));
}

/* --------------------------------------------------------------------------------------------- */
/* Ends a closing conn: transport closed, CLOSED (APP_CLOSE) if it was open, slot freed.         */
/* --------------------------------------------------------------------------------------------- */
static void _SSFHTTPCEnd(SSFHTTPCConn_t *conn)
{
    bool wasOpen;

    SSF_REQUIRE(conn != NULL);
    SSF_REQUIRE(conn->isClosing);

    wasOpen = conn->isTransportOpen;
    _SSFHTTPCCloseTransport(conn);
    if (wasOpen) _SSFHTTPCEvent(conn, SSF_HTTPC_EVENT_CLOSED, SSF_HTTPC_REASON_APP_CLOSE);
    _SSFHTTPCRelease(conn);
}

/* --------------------------------------------------------------------------------------------- */
/* Checks the arguments every state handler gets; only LINK_FAIL carries data (the result).      */
/* --------------------------------------------------------------------------------------------- */
#define SSF_HTTPC_STATE_REQUIRE() \
    SSF_REQUIRE((eid > SSF_SM_EVENT_MIN) && (eid < SSF_SM_EVENT_MAX)); \
    SSF_REQUIRE((eid == SSF_SM_EVENT_HTTPC_LINK_FAIL) ? \
                ((data != NULL) && (dataLen == 1u)) : (dataLen == 0u)); \
    SSF_REQUIRE(superHandler != NULL)

/* --------------------------------------------------------------------------------------------- */
/* Clears what one attempt at conn's request left: send progress, the response so far.           */
/* --------------------------------------------------------------------------------------------- */
static void _SSFHTTPCAttemptReset(SSFHTTPCConn_t *conn)
{
    SSF_REQUIRE(conn != NULL);

    conn->txSent = 0;
    conn->rxLen = 0;
    conn->rxScanned = 0;
    conn->interimCount = 0;
    conn->framing = SSF_HTTPC_FRAMING_NONE;
    conn->bodyLeft = 0;
    conn->bodyTotal = 0;
    conn->spanLen = 0;
    conn->status = 0;
    conn->isPeerClosed = false;
    conn->bodyOutTotal = 0;
    conn->isBodyOutEnd = false;
    conn->isBodyOutDry = false;
    conn->isBodyInDry = false;
    conn->isEarly = false;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if opening conn's transport started (-> CONNECTING), else false: failed.         */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFHTTPCOpenTransport(SSFHTTPCConn_t *conn)
{
    SSFNetTransport_t *top;
    size_t hostLen = 0;

    SSF_REQUIRE(conn != NULL);
    SSF_REQUIRE(conn->isTransportOpen == false);

    top = _SSFHTTPCTop(conn);
    SSF_ASSERT(SSFStrLen(conn->opts.host, SSF_HTTPC_CONFIG_MAX_HOST_SIZE, &hostLen));

    /* Did open() refuse? */
    if (top->open(top, conn->opts.host, hostLen + 1u, conn->port) == false)
    {
        /* Yes */
        return false;
    }
    /* No, connecting */
    conn->isTransportOpen = true;
    conn->isReused = false;
    _SSFHTTPCTran(conn, _SSFHTTPCStateConnecting, SSF_HTTPC_STATE_CONNECTING);
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Ends conn's reused connection (CLOSED, reason) and sends its request on a new one.            */
/* --------------------------------------------------------------------------------------------- */
static void _SSFHTTPCReconnect(SSFHTTPCConn_t *conn, SSFHTTPCReason_t reason)
{
    SSF_REQUIRE(conn != NULL);

    _SSFHTTPCCloseTransport(conn);
    _SSFHTTPCEvent(conn, SSF_HTTPC_EVENT_CLOSED, reason);
    _SSFHTTPCAttemptReset(conn);

    /* Did the app close the connection, or cancel the request, from its eventFn? */
    if (conn->isClosing || conn->isCancelling)
    {
        /* Yes, its CLOSE or CANCEL ends it in IDLE */
        _SSFHTTPCTran(conn, _SSFHTTPCStateIdle, SSF_HTTPC_STATE_IDLE);
    }
    /* No, did open() refuse? */
    else if (_SSFHTTPCOpenTransport(conn) == false)
    {
        /* Yes */
        _SSFHTTPCTran(conn, _SSFHTTPCStateIdle, SSF_HTTPC_STATE_IDLE);
        _SSFHTTPCConnectFailed(conn, SSF_HTTPC_RESULT_CONNECT_FAILED);
    }
    else { /* No, connecting again */ }
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if conn's request, failed with result, is being sent again on a new connection.  */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFHTTPCRetry(SSFHTTPCConn_t *conn, SSFHTTPCResult_t result)
{
    SSF_REQUIRE(conn != NULL);

    /* Did a reused connection fail before any response byte, the request retryable [9112 9.3.1]? */
    if ((conn->isReused == false) || (conn->req.isRetryAllowed == false) ||
        (conn->rxLen > 0u) || (conn->interimCount > 0u))
    {
        /* No */
        return false;
    }

    /* Yes, with no response byte only the transport can have failed */
    SSF_ASSERT((result == SSF_HTTPC_RESULT_PEER_CLOSED) ||
               (result == SSF_HTTPC_RESULT_TRANSPORT_ERROR));

    /* The stale connection ends as it did; the request is sent again, once, as it was */
    _SSFHTTPCReconnect(conn, (result == SSF_HTTPC_RESULT_PEER_CLOSED) ?
                       SSF_HTTPC_REASON_PEER_CLOSED : SSF_HTTPC_REASON_TRANSPORT_ERROR);
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Ends conn's open connection with a bounded shutdown (CLOSING), reported with reason.          */
/* --------------------------------------------------------------------------------------------- */
static void _SSFHTTPCShutdown(SSFHTTPCConn_t *conn, SSFHTTPCReason_t reason)
{
    SSF_REQUIRE(conn != NULL);
    SSF_REQUIRE(conn->isTransportOpen);

    conn->closeReason = reason;
    _SSFHTTPCTran(conn, _SSFHTTPCStateClosing, SSF_HTTPC_STATE_CLOSING);
}

/* --------------------------------------------------------------------------------------------- */
/* Finishes a Cancel(): a request accepted since then starts now, from where the machine goes.   */
/* --------------------------------------------------------------------------------------------- */
static void _SSFHTTPCCancelled(SSFHTTPCConn_t *conn)
{
    SSF_REQUIRE(conn != NULL);

    conn->isCancelling = false;
    if (conn->isBusy) _SSFHTTPCPost(conn, SSF_SM_EVENT_HTTPC_REQUEST, NULL, 0);
}

/* --------------------------------------------------------------------------------------------- */
/* IDLE: open without a transport, or a free slot. REQUEST connects; CLOSE releases the slot.    */
/* --------------------------------------------------------------------------------------------- */
static void _SSFHTTPCStateIdle(SSFSMEventId_t eid, const SSFSMData_t *data,
                               SSFSMDataLen_t dataLen, SSFVoidFn_t *superHandler)
{
    SSFHTTPCConn_t *conn;

    SSF_HTTPC_STATE_REQUIRE();
    conn = _SSFHTTPCTake(eid);

    switch (eid)
    {
    case SSF_SM_EVENT_HTTPC_CLOSE:
        _SSFHTTPCEnd(conn);
        break;
    case SSF_SM_EVENT_HTTPC_REQUEST:
        /* Is the request still in progress, not ended by Close() or Cancel() meanwhile? */
        if (conn->isBusy && (conn->isCancelling == false))
        {
            /* Yes, did open() refuse? Else the pump polls it from CONNECTING */
            if (_SSFHTTPCOpenTransport(conn) == false)
            {
                /* Yes */
                _SSFHTTPCConnectFailed(conn, SSF_HTTPC_RESULT_CONNECT_FAILED);
            }
        }
        break;
    case SSF_SM_EVENT_HTTPC_CANCEL:
        _SSFHTTPCCancelled(conn);
        break;
    default:
        /* An outcome of opening left over from a closed attempt, or an ssfsm event */
        break;
    }
}

/* --------------------------------------------------------------------------------------------- */
/* ACTIVE: the parent of the request's phases; it owns the total deadline.                       */
/* --------------------------------------------------------------------------------------------- */
static void _SSFHTTPCStateActive(SSFSMEventId_t eid, const SSFSMData_t *data,
                                 SSFSMDataLen_t dataLen, SSFVoidFn_t *superHandler)
{
    SSFHTTPCConn_t *conn;
    bool isOpening;

    SSF_HTTPC_STATE_REQUIRE();

    /* A child counted any posted event before passing it on; a closing child passes none */
    conn = _SSFHTTPCActive();

    switch (eid)
    {
    case SSF_SM_EVENT_ENTRY:
        /* Is there a total deadline? Kept across the phases, stopped when the request leaves */
        if (conn->req.totalTimeoutOpt > 0u)
        {
            /* Yes */
            SSFSMStartTimer(SSF_SM_EVENT_HTTPC_TO_TOTAL, conn->req.totalTimeoutOpt);
        }
        break;
    case SSF_SM_EVENT_HTTPC_CANCEL:
        /* The request was cancelled mid-way: the stream is not in order, closed at once */
        _SSFHTTPCTran(conn, _SSFHTTPCStateIdle, SSF_HTTPC_STATE_IDLE);
        _SSFHTTPCCloseTransport(conn);
        _SSFHTTPCEvent(conn, SSF_HTTPC_EVENT_CLOSED, SSF_HTTPC_REASON_CANCELLED);
        _SSFHTTPCCancelled(conn);
        break;
    case SSF_SM_EVENT_HTTPC_TO_TOTAL:
        isOpening = (conn->state == SSF_HTTPC_STATE_CONNECTING);
        /* Was it still connecting? */
        if (isOpening)
        {
            /* Yes, the attempt failed */
            _SSFHTTPCTran(conn, _SSFHTTPCStateIdle, SSF_HTTPC_STATE_IDLE);
            _SSFHTTPCCloseTransport(conn);
            _SSFHTTPCEventDone(conn, SSF_HTTPC_EVENT_CONNECT_FAILED, SSF_HTTPC_REASON_TIMEOUT,
                               SSF_HTTPC_RESULT_TOTAL_TIMEOUT, 0);
        }
        else
        {
            /* No, the connection closes */
            _SSFHTTPCFail(conn, SSF_HTTPC_RESULT_TOTAL_TIMEOUT, SSF_HTTPC_REASON_TIMEOUT,
                          conn->status);
        }
        break;
    default:
        break;
    }
}

/* --------------------------------------------------------------------------------------------- */
/* CONNECTING: the transport opening (TCP connect, TLS handshake) under the connect deadline.    */
/* --------------------------------------------------------------------------------------------- */
static void _SSFHTTPCStateConnecting(SSFSMEventId_t eid, const SSFSMData_t *data,
                                     SSFSMDataLen_t dataLen, SSFVoidFn_t *superHandler)
{
    SSFHTTPCConn_t *conn;

    SSF_HTTPC_STATE_REQUIRE();
    conn = _SSFHTTPCTake(eid);

    /* Did the app close or cancel? Only ssfsm's own events then pass; its event does the rest */
    if ((conn->isClosing || conn->isCancelling) && (eid > SSF_SM_EVENT_SUPER) &&
        (eid != SSF_SM_EVENT_HTTPC_CLOSE) && (eid != SSF_SM_EVENT_HTTPC_CANCEL))
    {
        /* Yes, nothing else is reported */
        return;
    }

    switch (eid)
    {
    case SSF_SM_EVENT_ENTRY:
        /* The deadline timer belongs to this state and stops when it is left */
        SSFSMStartTimer(SSF_SM_EVENT_HTTPC_TO_CONNECT, conn->opts.connectTimeout);
        break;
    case SSF_SM_EVENT_HTTPC_CLOSE:
        _SSFHTTPCTran(conn, _SSFHTTPCStateIdle, SSF_HTTPC_STATE_IDLE);
        _SSFHTTPCEnd(conn);
        break;
    case SSF_SM_EVENT_HTTPC_TRANSPORT_OPEN:
        _SSFHTTPCTran(conn, _SSFHTTPCStateSending, SSF_HTTPC_STATE_SENDING);
        _SSFHTTPCEvent(conn, SSF_HTTPC_EVENT_CONNECTED, SSF_HTTPC_REASON_NONE);
        break;
    case SSF_SM_EVENT_HTTPC_LINK_FAIL:
        _SSFHTTPCTran(conn, _SSFHTTPCStateIdle, SSF_HTTPC_STATE_IDLE);
        _SSFHTTPCConnectFailed(conn, (SSFHTTPCResult_t)data[0]);
        break;
    case SSF_SM_EVENT_HTTPC_TO_CONNECT:
        _SSFHTTPCTran(conn, _SSFHTTPCStateIdle, SSF_HTTPC_STATE_IDLE);
        _SSFHTTPCConnectFailed(conn, SSF_HTTPC_RESULT_CONNECT_TIMEOUT);
        break;
    default:
        SSF_SM_SUPER(_SSFHTTPCStateActive);
        break;
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Starts conn's idle window now: idleTimeout from the last progress.                            */
/* --------------------------------------------------------------------------------------------- */
static void _SSFHTTPCIdleArm(SSFHTTPCConn_t *conn)
{
    SSF_REQUIRE(conn != NULL);

    conn->lastProgress = SSFPortGetTick64();
    SSFSMStartTimer(SSF_SM_EVENT_HTTPC_TO_IDLE, conn->opts.idleTimeout);
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if conn's idle timer was re-armed: bytes moved, or the app holds body bytes.     */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFHTTPCIdleRearm(SSFHTTPCConn_t *conn)
{
    SSFPortTick_t since;

    SSF_REQUIRE(conn != NULL);

    /* Is the app holding body bytes? Waiting on it is not idle time */
    if (conn->spanLen > 0u)
    {
        /* Yes */
        _SSFHTTPCIdleArm(conn);
        return true;
    }

    /* No, did bytes move less than idleTimeout ago? Then wait out the rest */
    since = SSFPortGetTick64() - conn->lastProgress;
    if (since >= conn->opts.idleTimeout) return false;
    SSFSMStartTimer(SSF_SM_EVENT_HTTPC_TO_IDLE, conn->opts.idleTimeout - since);
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Pulls the next piece of a streamed body from bodyOutFn into the tx buffer after the head.     */
/* --------------------------------------------------------------------------------------------- */
static void _SSFHTTPCPullBody(SSFHTTPCConn_t *conn)
{
    uint8_t *area;
    uint8_t line[SSF_HTTP_HDR_CHUNK_BEGIN_MAX_LEN];
    size_t room;
    size_t dataOff = 0;
    size_t dataRoom;
    size_t lineLen = 0;
    size_t len = 0;
    size_t start;
    size_t end;
    bool isChunked;
    bool isEnd = false;
    bool isGiven;

    SSF_REQUIRE(conn != NULL);
    SSF_REQUIRE(conn->req.bodyOutFnOpt != NULL);
    SSF_REQUIRE(conn->isBodyOutEnd == false);

    /* The piece goes after the head; a chunk leaves room for its framing */
    area = &conn->txBuf[conn->txHeadLen];
    room = conn->opts.txBufSize - conn->txHeadLen;
    isChunked = (conn->req.bodyStreamLen == SSF_HTTPC_LEN_UNKNOWN);
    if (isChunked) dataOff = SSF_HTTP_HDR_CHUNK_BEGIN_MAX_LEN;
    dataRoom = room - dataOff - (isChunked ? (2u + 5u) : 0u);

    _ssfhttpcCallbackDepth++;
    isGiven = conn->req.bodyOutFnOpt(conn->req.ctxOpt, conn, &area[dataOff], dataRoom, &len,
                                     &isEnd);
    _ssfhttpcCallbackDepth--;
    /* Did the app close or cancel from its callback? */
    if (conn->isClosing || conn->isCancelling) return;
    /* No, did it end the request? */
    if (isGiven == false)
    {
        /* Yes */
        _SSFHTTPCFail(conn, SSF_HTTPC_RESULT_ABORTED, SSF_HTTPC_REASON_CANCELLED, 0);
        return;
    }
    SSF_ASSERT(len <= dataRoom);

    /* No, nothing ready: the pump asks again at the poll cadence, not at once */
    conn->isBodyOutDry = ((len == 0u) && (isEnd == false));

    /* Does a declared length get a piece past it, or an end before it? */
    if ((isChunked == false) &&
        ((len > (conn->req.bodyStreamLen - conn->bodyOutTotal)) ||
         (isEnd && ((conn->bodyOutTotal + len) < conn->req.bodyStreamLen))))
    {
        /* Yes */
        _SSFHTTPCFail(conn, SSF_HTTPC_RESULT_ABORTED, SSF_HTTPC_REASON_CANCELLED, 0);
        return;
    }
    conn->bodyOutTotal += len;

    /* Frame the piece as is, or chunked: size line, data, CRLF, last chunk (RFC 9112 7.1) */
    start = dataOff;
    end = dataOff + len;
    /* Chunked? */
    if (isChunked)
    {
        /* Yes, any data? */
        if (len > 0u)
        {
            /* Yes, its size line right before it, CRLF after it */
            SSF_ASSERT(SSFHTTPHdrChunkBegin(line, sizeof(line), &lineLen, len));
            start = dataOff - lineLen;
            memcpy(&area[start], line, lineLen);
            SSF_ASSERT(SSFHTTPHdrChunkEnd(area, room, &end));
        }
        /* The end of the body? */
        if (isEnd)
        {
            /* Yes, the last chunk */
            SSF_ASSERT(SSFHTTPHdrChunkLast(area, room, &end));
            conn->isBodyOutEnd = true;
        }
    }
    else { /* No, as is */ conn->isBodyOutEnd = (conn->bodyOutTotal == conn->req.bodyStreamLen); }

    /* The pump sends it */
    conn->txSent = conn->txHeadLen + start;
    conn->txLen = conn->txHeadLen + end;
}

/* --------------------------------------------------------------------------------------------- */
/* SENDING: the pump sends the request; SENT moves on to the response, LINK_FAIL ends it.        */
/* --------------------------------------------------------------------------------------------- */
static void _SSFHTTPCStateSending(SSFSMEventId_t eid, const SSFSMData_t *data,
                                  SSFSMDataLen_t dataLen, SSFVoidFn_t *superHandler)
{
    SSFHTTPCConn_t *conn;

    SSF_HTTPC_STATE_REQUIRE();
    conn = _SSFHTTPCTake(eid);

    /* Did the app close or cancel? Only ssfsm's own events then pass; its event does the rest */
    if ((conn->isClosing || conn->isCancelling) && (eid > SSF_SM_EVENT_SUPER) &&
        (eid != SSF_SM_EVENT_HTTPC_CLOSE) && (eid != SSF_SM_EVENT_HTTPC_CANCEL))
    {
        /* Yes, nothing else is reported */
        return;
    }

    switch (eid)
    {
    case SSF_SM_EVENT_ENTRY:
        _SSFHTTPCIdleArm(conn);
        break;
    case SSF_SM_EVENT_HTTPC_TO_IDLE:
        /* Has a send the server never drains made no progress for idleTimeout? */
        if (_SSFHTTPCIdleRearm(conn) == false)
        {
            /* Yes */
            _SSFHTTPCFail(conn, SSF_HTTPC_RESULT_IDLE_TIMEOUT, SSF_HTTPC_REASON_TIMEOUT, 0);
        }
        break;
    case SSF_SM_EVENT_HTTPC_CLOSE:
        /* An open connection ends with a bounded shutdown */
        _SSFHTTPCShutdown(conn, SSF_HTTPC_REASON_APP_CLOSE);
        break;
    case SSF_SM_EVENT_HTTPC_SENT:
        _SSFHTTPCTran(conn, _SSFHTTPCStateRecvHead, SSF_HTTPC_STATE_RECV_HEAD);
        break;
    case SSF_SM_EVENT_HTTPC_BODY_OUT:
        _SSFHTTPCPullBody(conn);
        break;
    case SSF_SM_EVENT_HTTPC_HEAD:
        /* An early final response: the rest is not sent and the connection is not kept */
        conn->isEarly = true;
        _SSFHTTPCHead(conn);
        break;
    case SSF_SM_EVENT_HTTPC_LINK_FAIL:
        /* Stale bytes on a kept connection before any request byte? */
        if (conn->isReused && (conn->txSent == 0u) && (conn->rxLen > 0u))
        {
            /* Yes, the request goes on a new connection */
            _SSFHTTPCReconnect(conn, SSF_HTTPC_REASON_PROTOCOL);
        }
        /* No, not a stale kept connection sent once more on a new one either? */
        else if (_SSFHTTPCRetry(conn, (SSFHTTPCResult_t)data[0]) == false)
        {
            /* Yes, it fails */
            _SSFHTTPCLinkFailed(conn, (SSFHTTPCResult_t)data[0]);
        }
        break;
    default:
        SSF_SM_SUPER(_SSFHTTPCStateActive);
        break;
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Completes conn's request: the connection kept (READY) or closed first, then doneFn.           */
/* --------------------------------------------------------------------------------------------- */
static void _SSFHTTPCComplete(SSFHTTPCConn_t *conn, uint16_t status, size_t messageLen)
{
    SSFHTTPCResult_t result;

    SSF_REQUIRE(conn != NULL);
    SSF_REQUIRE(messageLen <= conn->rxLen);

    /* OK only if the whole request was sent */
    result = conn->isEarly ? SSF_HTTPC_RESULT_EARLY : SSF_HTTPC_RESULT_OK;

    /* Kept: reusable, not early, not close-delimited, no extra bytes [9112 9.3]? */
    if (conn->isReusable && (conn->isEarly == false) &&
        (conn->framing != SSF_HTTPC_FRAMING_CLOSE) && (conn->rxLen == messageLen))
    {
        /* Yes, it waits in READY */
        conn->rxLen = 0;
        _SSFHTTPCTran(conn, _SSFHTTPCStateReady, SSF_HTTPC_STATE_READY);
    }
    else
    {
        /* No */
        _SSFHTTPCTran(conn, _SSFHTTPCStateIdle, SSF_HTTPC_STATE_IDLE);
        _SSFHTTPCCloseTransport(conn);
        _SSFHTTPCEventDone(conn, SSF_HTTPC_EVENT_CLOSED, (conn->rxLen > messageLen) ?
                           SSF_HTTPC_REASON_PROTOCOL : SSF_HTTPC_REASON_NOT_PERSISTENT,
                           result, status);
        return;
    }
    _SSFHTTPCDone(conn, result, status);
}

/* --------------------------------------------------------------------------------------------- */
/* Returns OK if a final head's fields frame a body within maxBodyLen (0: no cap), else why not. */
/* --------------------------------------------------------------------------------------------- */
static SSFHTTPCResult_t _SSFHTTPCFramingResult(SSFHTTPHdrTE_t te, SSFHTTPHdrCL_t cl, uint64_t len,
                                               uint8_t versionMinor, uint64_t maxBodyLen)
{
    /* Transfer-Encoding in HTTP/1.0 [9112 6.1], or with Content-Length [9112 6.3 #3]? */
    if (((te != SSF_HTTP_HDR_TE_NONE) && (versionMinor == 0u)) ||
        (((te == SSF_HTTP_HDR_TE_CHUNKED) || (te == SSF_HTTP_HDR_TE_CODED_CHUNKED)) &&
         (cl != SSF_HTTP_HDR_CL_NONE)))
    {
        /* Yes */
        return SSF_HTTPC_RESULT_BAD_FRAMING;
    }
    /* No, a coding other than chunked, which cannot be decoded [9112 6.1]? */
    if ((te == SSF_HTTP_HDR_TE_CODED_CHUNKED) || (te == SSF_HTTP_HDR_TE_OTHER))
    {
        /* Yes */
        return SSF_HTTPC_RESULT_UNSUPPORTED_CODING;
    }
    /* No, an invalid Transfer-Encoding or Content-Length [9112 6.3 #5]? */
    if ((te == SSF_HTTP_HDR_TE_INVALID) ||
        ((te == SSF_HTTP_HDR_TE_NONE) && (cl == SSF_HTTP_HDR_CL_INVALID)))
    {
        /* Yes */
        return SSF_HTTPC_RESULT_BAD_FRAMING;
    }
    /* No, a Content-Length over maxBodyLen, known before any byte is delivered? */
    if ((te == SSF_HTTP_HDR_TE_NONE) && (cl == SSF_HTTP_HDR_CL_VALID) && (maxBodyLen > 0u) &&
        (len > maxBodyLen))
    {
        /* Yes */
        return SSF_HTTPC_RESULT_BODY_TOO_LARGE;
    }
    /* No, the framing is usable */
    return SSF_HTTPC_RESULT_OK;
}

/* --------------------------------------------------------------------------------------------- */
/* Chooses the body framing of an accepted final head (RFC 9112 6.3), or ends the request.       */
/* --------------------------------------------------------------------------------------------- */
static void _SSFHTTPCFrame(SSFHTTPCConn_t *conn, const SSFHTTPHdrResponse_t *resp)
{
    SSFHTTPHdrTE_t te;
    SSFHTTPHdrCL_t cl;
    uint64_t len = 0;
    SSFHTTPCResult_t fail;

    SSF_REQUIRE(conn != NULL);
    SSF_REQUIRE(resp != NULL);

    /* HTTP/1.1 persists unless either side says close [9112 9.3]; HTTP/1.0 does not */
    conn->isReusable = ((resp->versionMinor >= 1u) && (conn->opts.keepAliveIdle > 0u) &&
                        (SSFHTTPHdrFieldHasToken(conn->rxBuf, resp, "Connection", "close") ==
                         false));

    /* 1. Is it a response to HEAD, a 204 or a 304, with no body whatever it says [9110 6.4.1]? */
    if (conn->isHeadRequest || (resp->status == 204u) || (resp->status == 304u))
    {
        /* Yes */
        _SSFHTTPCComplete(conn, resp->status, resp->headLen);
        return;
    }

    te = SSFHTTPHdrTransferEncoding(conn->rxBuf, resp);
    cl = SSFHTTPHdrContentLength(conn->rxBuf, resp, &len);
    conn->status = resp->status;
    fail = _SSFHTTPCFramingResult(te, cl, len, resp->versionMinor, conn->req.maxBodyLen);

    /* Is the framing unusable? */
    if (fail != SSF_HTTPC_RESULT_OK)
    {
        /* Yes, the connection cannot be trusted past the head; the app's own cap is its doing */
        _SSFHTTPCFail(conn, fail, (fail == SSF_HTTPC_RESULT_BODY_TOO_LARGE) ?
                      SSF_HTTPC_REASON_CANCELLED : SSF_HTTPC_REASON_PROTOCOL, resp->status);
    }
    /* No, is the body empty? */
    else if ((te == SSF_HTTP_HDR_TE_NONE) && (cl == SSF_HTTP_HDR_CL_VALID) && (len == 0u))
    {
        /* Yes, complete now */
        _SSFHTTPCComplete(conn, resp->status, resp->headLen);
    }
    else
    {
        /* No, the head is done with */
        conn->rxLen -= resp->headLen;
        memmove(conn->rxBuf, &conn->rxBuf[resp->headLen], conn->rxLen);
        /* 3. Chunked? */
        if (te == SSF_HTTP_HDR_TE_CHUNKED)
        {
            /* Yes */
            conn->framing = SSF_HTTPC_FRAMING_CHUNKED;
            SSFHTTPHdrChunkedInit(&conn->chunked);
        }
        /* No, 6. Content-Length? */
        else if (cl == SSF_HTTP_HDR_CL_VALID)
        {
            /* Yes */
            conn->framing = SSF_HTTPC_FRAMING_LENGTH;
            conn->bodyLeft = len;
        }
        else { /* No, 7. until close */ conn->framing = SSF_HTTPC_FRAMING_CLOSE; }
        _SSFHTTPCTran(conn, _SSFHTTPCStateRecvBody, SSF_HTTPC_STATE_RECV_BODY);
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Handles the final response head the pump found: headFn, then the body's framing.              */
/* --------------------------------------------------------------------------------------------- */
static void _SSFHTTPCHead(SSFHTTPCConn_t *conn)
{
    SSFHTTPHdrResponse_t resp;
    bool isAccepted;

    SSF_REQUIRE(conn != NULL);

    /* The pump found a final HTTP/1.x head; parsed again here rather than kept per slot */
    SSF_ASSERT(_SSFHTTPCParseHead(conn, &resp) == SSF_HTTP_HDR_COMPLETE);

    /* Does the app refuse the response, or close or cancel from headFn? */
    conn->status = resp.status;
    _ssfhttpcCallbackDepth++;
    isAccepted = ((conn->req.headFnOpt == NULL) ||
                  conn->req.headFnOpt(conn->req.ctxOpt, conn, conn->rxBuf, &resp));
    _ssfhttpcCallbackDepth--;
    /* Did the app close or cancel from its callback? */
    if (conn->isClosing || conn->isCancelling) return;
    /* No, did it refuse the response? */
    if (isAccepted == false)
    {
        /* Yes, the request ends with the status it got */
        _SSFHTTPCFail(conn, SSF_HTTPC_RESULT_ABORTED, SSF_HTTPC_REASON_CANCELLED, resp.status);
    }
    else
    {
        /* No, how is its body framed? The head and any body bytes stay in the rx buffer */
        _SSFHTTPCFrame(conn, &resp);
    }
}

/* --------------------------------------------------------------------------------------------- */
/* RECV_HEAD: the request sent, the pump reads the response head under responseTimeout.          */
/* --------------------------------------------------------------------------------------------- */
static void _SSFHTTPCStateRecvHead(SSFSMEventId_t eid, const SSFSMData_t *data,
                                   SSFSMDataLen_t dataLen, SSFVoidFn_t *superHandler)
{
    SSFHTTPCConn_t *conn;

    SSF_HTTPC_STATE_REQUIRE();
    conn = _SSFHTTPCTake(eid);

    /* Did the app close or cancel? Only ssfsm's own events then pass; its event does the rest */
    if ((conn->isClosing || conn->isCancelling) && (eid > SSF_SM_EVENT_SUPER) &&
        (eid != SSF_SM_EVENT_HTTPC_CLOSE) && (eid != SSF_SM_EVENT_HTTPC_CANCEL))
    {
        /* Yes, nothing else is reported */
        return;
    }

    switch (eid)
    {
    case SSF_SM_EVENT_ENTRY:
        /* The last request byte was just accepted; the timer stops when this state ends */
        SSFSMStartTimer(SSF_SM_EVENT_HTTPC_TO_RESPONSE, (conn->req.responseTimeoutOpt > 0u) ?
                        conn->req.responseTimeoutOpt : conn->opts.responseTimeout);
        break;
    case SSF_SM_EVENT_HTTPC_CLOSE:
        /* An open connection ends with a bounded shutdown */
        _SSFHTTPCShutdown(conn, SSF_HTTPC_REASON_APP_CLOSE);
        break;
    case SSF_SM_EVENT_HTTPC_HEAD:
        _SSFHTTPCHead(conn);
        break;
    case SSF_SM_EVENT_HTTPC_LINK_FAIL:
        /* Not a stale kept connection sent once more on a new one? */
        if (_SSFHTTPCRetry(conn, (SSFHTTPCResult_t)data[0]) == false)
        {
            /* Yes, it fails */
            _SSFHTTPCLinkFailed(conn, (SSFHTTPCResult_t)data[0]);
        }
        break;
    case SSF_SM_EVENT_HTTPC_TO_RESPONSE:
        _SSFHTTPCFail(conn, SSF_HTTPC_RESULT_RESPONSE_TIMEOUT, SSF_HTTPC_REASON_TIMEOUT, 0);
        break;
    default:
        SSF_SM_SUPER(_SSFHTTPCStateActive);
        break;
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Drops the first n bytes of conn's rx buffer.                                                  */
/* --------------------------------------------------------------------------------------------- */
static void _SSFHTTPCDrop(SSFHTTPCConn_t *conn, size_t n)
{
    SSF_REQUIRE(conn != NULL);
    SSF_REQUIRE(n <= conn->rxLen);

    conn->rxLen -= n;
    memmove(conn->rxBuf, &conn->rxBuf[n], conn->rxLen);
}

/* --------------------------------------------------------------------------------------------- */
/* Ends conn's request after its head failed with result, from RECV_BODY.                        */
/* --------------------------------------------------------------------------------------------- */
static void _SSFHTTPCBodyFail(SSFHTTPCConn_t *conn, SSFHTTPCResult_t result,
                              SSFHTTPCReason_t reason)
{
    SSF_REQUIRE(conn != NULL);

    _SSFHTTPCFail(conn, result, reason, conn->status);
}

/* --------------------------------------------------------------------------------------------- */
/* Sets conn's span to the next body bytes at the front of its rx buffer; false if malformed.    */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFHTTPCNextSpan(SSFHTTPCConn_t *conn)
{
    const uint8_t *data = NULL;
    size_t dataLen = 0;
    size_t used = 0;

    SSF_REQUIRE(conn != NULL);
    SSF_REQUIRE(conn->spanLen == 0u);

    /* Content-Length? */
    if (conn->framing == SSF_HTTPC_FRAMING_LENGTH)
    {
        /* Yes, the bytes buffered, up to what is left */
        conn->spanLen = (conn->bodyLeft < conn->rxLen) ? (size_t)conn->bodyLeft : conn->rxLen;
    }
    /* No, until close? */
    else if (conn->framing == SSF_HTTPC_FRAMING_CLOSE)
    {
        /* Yes, all of them */
        conn->spanLen = conn->rxLen;
    }
    else
    {
        /* No, chunked: the decoder takes the framing; its data span is moved to the front */
        if (SSFHTTPHdrChunkedDecode(&conn->chunked, conn->rxBuf, conn->rxLen, &used, &data,
                                    &dataLen) == SSF_HTTP_HDR_CHUNK_MALFORMED)
        { return false; }
        _SSFHTTPCDrop(conn, (dataLen > 0u) ? (size_t)(data - conn->rxBuf) : used);
        conn->spanLen = dataLen;
    }
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if conn's body has ended by its framing.                                         */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFHTTPCIsBodyEnd(SSFHTTPCConn_t *conn)
{
    uint8_t dummy = 0;
    const uint8_t *data;
    size_t dataLen;
    size_t used;

    SSF_REQUIRE(conn != NULL);

    if (conn->framing == SSF_HTTPC_FRAMING_LENGTH) return (conn->bodyLeft == 0u);
    if (conn->framing == SSF_HTTPC_FRAMING_CLOSE) return conn->isPeerClosed;

    /* Chunked: the decoder reports DONE again, consuming nothing, once the body has ended */
    return (SSFHTTPHdrChunkedDecode(&conn->chunked, &dummy, 0, &used, &data, &dataLen) ==
            SSF_HTTP_HDR_CHUNK_DONE);
}

/* --------------------------------------------------------------------------------------------- */
/* Offers conn's buffered body bytes to bodyInFn until it holds some, they run out, or it ends.  */
/* --------------------------------------------------------------------------------------------- */
static void _SSFHTTPCDeliver(SSFHTTPCConn_t *conn)
{
    size_t taken;
    bool isTaken;

    SSF_REQUIRE(conn != NULL);

    for (;;)
    {
        /* Is there no span to offer, and the next one malformed? */
        if ((conn->spanLen == 0u) && (_SSFHTTPCNextSpan(conn) == false))
        {
            /* Yes */
            _SSFHTTPCBodyFail(conn, SSF_HTTPC_RESULT_MALFORMED, SSF_HTTPC_REASON_PROTOCOL);
            return;
        }

        /* Still none? */
        if (conn->spanLen == 0u)
        {
            /* Yes, has the body ended? */
            if (_SSFHTTPCIsBodyEnd(conn))
            {
#if SSF_HTTPC_CONFIG_ENABLE_TLS == 1
                /* Yes, over TLS ended by a close without close_notify [9112 9.8]? */
                if ((conn->framing == SSF_HTTPC_FRAMING_CLOSE) && (conn->tls != NULL) &&
                    (SSFTLSCIsPeerCloseNotify(conn->tls) == false))
                {
                    /* Yes, truncated */
                    _SSFHTTPCBodyFail(conn, SSF_HTTPC_RESULT_TRUNCATED,
                                      SSF_HTTPC_REASON_PEER_CLOSED);
                    return;
                }
#endif /* SSF_HTTPC_CONFIG_ENABLE_TLS */

                /* The body is whole; any bytes still buffered follow it */
                _SSFHTTPCComplete(conn, conn->status, 0);
            }
            /* No, did the server close too soon? */
            else if (conn->isPeerClosed)
            {
                /* Yes */
                _SSFHTTPCBodyFail(conn, SSF_HTTPC_RESULT_PEER_CLOSED,
                                  SSF_HTTPC_REASON_PEER_CLOSED);
            }
            else { /* No, more bytes are needed */ }
            return;
        }

        /* No, would the body pass the request's cap? */
        if ((conn->req.maxBodyLen > 0u) &&
            (conn->spanLen > (conn->req.maxBodyLen - conn->bodyTotal)))
        {
            /* Yes */
            _SSFHTTPCBodyFail(conn, SSF_HTTPC_RESULT_BODY_TOO_LARGE, SSF_HTTPC_REASON_CANCELLED);
            return;
        }

        /* No, offer the span; without a bodyInFn the body is discarded */
        taken = conn->spanLen;
        /* Is there a bodyInFn? */
        if (conn->req.bodyInFnOpt != NULL)
        {
            /* Yes */
            taken = 0;
            _ssfhttpcCallbackDepth++;
            isTaken = conn->req.bodyInFnOpt(conn->req.ctxOpt, conn, conn->rxBuf,
                                            conn->spanLen, &taken);
            _ssfhttpcCallbackDepth--;

            /* Did the app close or cancel from its callback? Its CLOSE or CANCEL is queued */
            if (conn->isClosing || conn->isCancelling) return;
            /* Did the app end the request? */
            if (isTaken == false)
            {
                /* Yes */
                _SSFHTTPCBodyFail(conn, SSF_HTTPC_RESULT_ABORTED, SSF_HTTPC_REASON_CANCELLED);
                return;
            }
            SSF_ASSERT(taken <= conn->spanLen);

            /* No, none taken: the pump offers again at the poll cadence, not at once */
            conn->isBodyInDry = (taken == 0u);
        }

        /* The taken bytes are gone; the rest stays at the front, offered again later */
        if (taken > 0u) conn->lastProgress = SSFPortGetTick64();
        conn->bodyTotal += taken;
        if (conn->framing == SSF_HTTPC_FRAMING_LENGTH) conn->bodyLeft -= taken;
        conn->spanLen -= taken;
        _SSFHTTPCDrop(conn, taken);
        if (conn->spanLen > 0u) return;
    }
}

/* --------------------------------------------------------------------------------------------- */
/* RECV_BODY: the pump reads, this handler frames and offers the body under idleTimeout.         */
/* --------------------------------------------------------------------------------------------- */
static void _SSFHTTPCStateRecvBody(SSFSMEventId_t eid, const SSFSMData_t *data,
                                   SSFSMDataLen_t dataLen, SSFVoidFn_t *superHandler)
{
    SSFHTTPCConn_t *conn;

    SSF_HTTPC_STATE_REQUIRE();
    conn = _SSFHTTPCTake(eid);

    /* Did the app close or cancel? Only ssfsm's own events then pass; its event does the rest */
    if ((conn->isClosing || conn->isCancelling) && (eid > SSF_SM_EVENT_SUPER) &&
        (eid != SSF_SM_EVENT_HTTPC_CLOSE) && (eid != SSF_SM_EVENT_HTTPC_CANCEL))
    {
        /* Yes, nothing else is reported */
        return;
    }

    switch (eid)
    {
    case SSF_SM_EVENT_ENTRY:
        _SSFHTTPCIdleArm(conn);
        break;
    case SSF_SM_EVENT_HTTPC_CLOSE:
        /* An open connection ends with a bounded shutdown */
        _SSFHTTPCShutdown(conn, SSF_HTTPC_REASON_APP_CLOSE);
        break;
    case SSF_SM_EVENT_HTTPC_BODY:
        _SSFHTTPCDeliver(conn);
        break;
    case SSF_SM_EVENT_HTTPC_LINK_FAIL:
        _SSFHTTPCBodyFail(conn, (SSFHTTPCResult_t)data[0], SSF_HTTPC_REASON_TRANSPORT_ERROR);
        break;
    case SSF_SM_EVENT_HTTPC_TO_IDLE:
        /* No progress for idleTimeout, the app holding no bytes: has the body stalled? */
        if (_SSFHTTPCIdleRearm(conn) == false)
        {
            /* Yes */
            _SSFHTTPCBodyFail(conn, SSF_HTTPC_RESULT_IDLE_TIMEOUT, SSF_HTTPC_REASON_TIMEOUT);
        }
        break;
    default:
        SSF_SM_SUPER(_SSFHTTPCStateActive);
        break;
    }
}

/* --------------------------------------------------------------------------------------------- */
/* CLOSING: shutdown() until done or SHUTDOWN_TICKS, then close(); Close() frees the slot after. */
/* --------------------------------------------------------------------------------------------- */
static void _SSFHTTPCStateClosing(SSFSMEventId_t eid, const SSFSMData_t *data,
                                  SSFSMDataLen_t dataLen, SSFVoidFn_t *superHandler)
{
    SSFHTTPCConn_t *conn;
    bool isClosing;

    SSF_HTTPC_STATE_REQUIRE();
    conn = _SSFHTTPCTake(eid);

    switch (eid)
    {
    case SSF_SM_EVENT_ENTRY:
        /* A peer that never takes the last bytes cannot hold the connection open */
        SSFSMStartTimer(SSF_SM_EVENT_HTTPC_TO_SHUTDOWN, SSF_HTTPC_CONFIG_SHUTDOWN_TICKS);
        break;
    case SSF_SM_EVENT_HTTPC_SHUT_DONE:
    case SSF_SM_EVENT_HTTPC_TO_SHUTDOWN:
        /* Done, failed, or cut off: closed; the slot is freed only for a Close() made before */
        isClosing = conn->isClosing;
        _SSFHTTPCTran(conn, _SSFHTTPCStateIdle, SSF_HTTPC_STATE_IDLE);
        _SSFHTTPCCloseTransport(conn);
        _SSFHTTPCEvent(conn, SSF_HTTPC_EVENT_CLOSED,
                       isClosing ? SSF_HTTPC_REASON_APP_CLOSE : conn->closeReason);
        /* Is that Close()'s CLOSE handled too? A CLOSE still queued frees the slot in IDLE */
        if (isClosing && (conn->pending == 0u)) _SSFHTTPCRelease(conn);
        break;
    case SSF_SM_EVENT_HTTPC_REQUEST:
        /* A request while keepAliveIdle closes the connection, not cancelled meanwhile? */
        if (conn->isBusy && (conn->isCancelling == false))
        {
            /* Yes, closed now, then connecting */
            _SSFHTTPCCloseTransport(conn);
            _SSFHTTPCEvent(conn, SSF_HTTPC_EVENT_CLOSED, conn->closeReason);

            /* Did eventFn close or cancel? */
            if (conn->isClosing || conn->isCancelling)
            {
                /* Yes, its CLOSE or CANCEL ends it in IDLE */
                _SSFHTTPCTran(conn, _SSFHTTPCStateIdle, SSF_HTTPC_STATE_IDLE);
            }
            /* No, did open() refuse? */
            else if (_SSFHTTPCOpenTransport(conn) == false)
            {
                /* Yes */
                _SSFHTTPCTran(conn, _SSFHTTPCStateIdle, SSF_HTTPC_STATE_IDLE);
                _SSFHTTPCConnectFailed(conn, SSF_HTTPC_RESULT_CONNECT_FAILED);
            }
            else { /* No, connecting */ }
        }
        break;
    case SSF_SM_EVENT_HTTPC_CANCEL:
        _SSFHTTPCCancelled(conn);
        break;
    default:
        /* CLOSE (the app closed a connection keepAliveIdle was ending): released when done */
        break;
    }
}

/* --------------------------------------------------------------------------------------------- */
/* READY: connected, no request; the pump watches it until keepAliveIdle passes.                 */
/* --------------------------------------------------------------------------------------------- */
static void _SSFHTTPCStateReady(SSFSMEventId_t eid, const SSFSMData_t *data,
                                SSFSMDataLen_t dataLen, SSFVoidFn_t *superHandler)
{
    SSFHTTPCConn_t *conn;
    SSFHTTPCResult_t result;

    SSF_HTTPC_STATE_REQUIRE();
    conn = _SSFHTTPCTake(eid);

    /* Did the app close the connection or cancel the request? */
    if ((conn->isClosing || conn->isCancelling) && (eid > SSF_SM_EVENT_SUPER) &&
        (eid != SSF_SM_EVENT_HTTPC_CLOSE) && (eid != SSF_SM_EVENT_HTTPC_CANCEL))
    {
        /* Yes, nothing else is reported */
        return;
    }

    switch (eid)
    {
    case SSF_SM_EVENT_ENTRY:
        /* Not a child of the request parent: a reused request starts its own deadline */
        SSFSMStartTimer(SSF_SM_EVENT_HTTPC_TO_KEEPALIVE, conn->opts.keepAliveIdle);
        break;
    case SSF_SM_EVENT_HTTPC_REQUEST:
        /* The connection is up: straight to sending, no CONNECTED event */
        SSF_ASSERT(conn->isBusy);
        conn->isReused = true;
        _SSFHTTPCTran(conn, _SSFHTTPCStateSending, SSF_HTTPC_STATE_SENDING);
        break;
    case SSF_SM_EVENT_HTTPC_LINK_FAIL:
        /* Peer close, stray bytes, or a transport failure; a request meanwhile reconnects */
        result = (SSFHTTPCResult_t)data[0];
        _SSFHTTPCTran(conn, _SSFHTTPCStateIdle, SSF_HTTPC_STATE_IDLE);
        _SSFHTTPCCloseTransport(conn);
        _SSFHTTPCEvent(conn, SSF_HTTPC_EVENT_CLOSED,
                       (result == SSF_HTTPC_RESULT_PEER_CLOSED) ? SSF_HTTPC_REASON_PEER_CLOSED :
                       ((result == SSF_HTTPC_RESULT_TRANSPORT_ERROR) ?
                        SSF_HTTPC_REASON_TRANSPORT_ERROR : SSF_HTTPC_REASON_PROTOCOL));
        break;
    case SSF_SM_EVENT_HTTPC_TO_KEEPALIVE:
        /* Unused for keepAliveIdle: ended with a bounded shutdown, the slot kept */
        _SSFHTTPCShutdown(conn, SSF_HTTPC_REASON_KEEPALIVE_IDLE);
        break;
    case SSF_SM_EVENT_HTTPC_CANCEL:
        /* A request queued for this connection was cancelled before it started */
        _SSFHTTPCCancelled(conn);
        break;
    case SSF_SM_EVENT_HTTPC_CLOSE:
        /* An open connection ends with a bounded shutdown */
        _SSFHTTPCShutdown(conn, SSF_HTTPC_REASON_APP_CLOSE);
        break;
    default:
        break;
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if n bytes fit a size_t, else false.                                             */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFHTTPCFitsSize(uint64_t n)
{
#if SSF_CONFIG_HTTPC_UNIT_TEST == 1
    if (n > _ssfhttpcSizeMaxForTest) return false;
#endif
    return ((uint64_t)(size_t)n == n);
}

/* --------------------------------------------------------------------------------------------- */
/* Registers the connection slots with ssfsm.                                                    */
/* --------------------------------------------------------------------------------------------- */
void SSFHTTPCInit(void)
{
    uint32_t i;

    SSF_REQUIRE(_ssfhttpcMagic != SSF_HTTPC_INIT_MAGIC);

    memset(_ssfhttpc, 0, sizeof(_ssfhttpc));
    for (i = 0; i < SSF_HTTPC_CONFIG_MAX_CONNS; i++)
    {
        SSFSMInitHandler((SSFSMId_t)(SSF_SM_HTTPC + (int32_t)i), _SSFHTTPCStateIdle);
    }
    _ssfhttpcMagic = SSF_HTTPC_INIT_MAGIC;
}

/* --------------------------------------------------------------------------------------------- */
/* Frees every connection and unregisters the slots.                                             */
/* --------------------------------------------------------------------------------------------- */
void SSFHTTPCDeInit(void)
{
    uint32_t i;

    SSF_REQUIRE(_ssfhttpcMagic == SSF_HTTPC_INIT_MAGIC);
    SSF_REQUIRE(_ssfhttpcCallbackDepth == 0u);
    for (i = 0; i < SSF_HTTPC_CONFIG_MAX_CONNS; i++) SSF_REQUIRE(_ssfhttpc[i].pending == 0u);

    for (i = 0; i < SSF_HTTPC_CONFIG_MAX_CONNS; i++)
    {
        /* Is the slot open? */
        if (_ssfhttpc[i].magic == SSF_HTTPC_CONN_MAGIC)
        {
            /* Yes, its request ends cancelled, then the connection; no API call may use it */
            _ssfhttpc[i].isClosing = true;
            _SSFHTTPCDone(&_ssfhttpc[i], SSF_HTTPC_RESULT_CANCELLED, 0);
            _SSFHTTPCEnd(&_ssfhttpc[i]);
        }
        SSFSMDeInitHandler((SSFSMId_t)(SSF_SM_HTTPC + (int32_t)i));
    }
    _ssfhttpcMagic = 0;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true with *connOut set to a newly opened connection, else false.                      */
/* --------------------------------------------------------------------------------------------- */
bool SSFHTTPCOpen(const SSFHTTPCConnOpts_t *opts, SSFHTTPCConn_t **connOut)
{
    SSFHTTPCConn_t *conn = NULL;
    size_t hostLen = 0;
    size_t tlsSize;
    size_t blockSize;
    uint64_t total;
    size_t probeLen;
    uint8_t *block;
    SSFTLSCSession_t *tls = NULL;
    uint16_t port;
    uint32_t i;

    SSF_REQUIRE(_ssfhttpcMagic == SSF_HTTPC_INIT_MAGIC);
    SSF_REQUIRE(opts != NULL);
    SSF_REQUIRE(connOut != NULL);
    SSF_REQUIRE(opts->host != NULL);
    SSF_REQUIRE(opts->host[0] != '\0');
    SSF_REQUIRE(opts->tcp != NULL);
    SSF_REQUIRE(opts->tcp->open != NULL);
    SSF_REQUIRE(opts->tcp->pollOpen != NULL);
    SSF_REQUIRE(opts->tcp->send != NULL);
    SSF_REQUIRE(opts->tcp->recv != NULL);
    SSF_REQUIRE(opts->tcp->shutdown != NULL);
    SSF_REQUIRE(opts->tcp->close != NULL);
#if SSF_HTTPC_CONFIG_ENABLE_TLS == 0
    SSF_REQUIRE(opts->tlsOpt == NULL);
#endif
    SSF_REQUIRE((opts->tlsOpt == NULL) || (opts->tlsOpt->trust != NULL));
    SSF_REQUIRE((opts->tlsOpt == NULL) ||
                ((opts->tlsOpt->traceFnOpt != NULL) || (opts->tlsOpt->traceCtxOpt == NULL)));
    SSF_REQUIRE(opts->txBufSize >= SSF_HTTPC_CONFIG_MIN_TX_BUF_SIZE);
    SSF_REQUIRE(opts->rxBufSize >= SSF_HTTPC_CONFIG_MIN_RX_BUF_SIZE);
    SSF_REQUIRE(opts->connectTimeout > 0u);
    SSF_REQUIRE(opts->responseTimeout > 0u);
    SSF_REQUIRE(opts->idleTimeout > 0u);
    SSF_REQUIRE((opts->eventFnOpt != NULL) || (opts->eventCtxOpt == NULL));

    *connOut = NULL;

    for (i = 0; (i < SSF_HTTPC_CONFIG_MAX_CONNS) && (conn == NULL); i++)
    {
        if (_ssfhttpc[i].magic != SSF_HTTPC_CONN_MAGIC) conn = &_ssfhttpc[i];
    }
    /* Is there a free slot and a host that fits? */
    if ((conn == NULL) ||
        (SSFStrLen(opts->host, SSF_HTTPC_CONFIG_MAX_HOST_SIZE, &hostLen) == false))
    {
        /* No */
        return false;
    }

    /* Yes, one heap block: [TLS session][tx buffer][rx buffer][host NUL] */
    tlsSize = (opts->tlsOpt != NULL) ? sizeof(SSFTLSCSession_t) : 0u;
    total = (uint64_t)tlsSize + opts->txBufSize + opts->rxBufSize + (uint64_t)hostLen + 1u;
    if (_SSFHTTPCFitsSize(total) == false) return false;
    blockSize = (size_t)total;
    block = (uint8_t *)_SSFHTTPCAlloc(blockSize);
    if (block == NULL) return false;
    memset(block, 0, blockSize);

    /* The default port is the scheme's (RFC 9110 4.2.1, 4.2.2) */
    port = opts->portOpt;
    if (port == 0u) port = (opts->tlsOpt != NULL) ? SSF_HTTPC_PORT_HTTPS : SSF_HTTPC_PORT_HTTP;

    memcpy(&block[tlsSize + opts->txBufSize + opts->rxBufSize], opts->host, hostLen + 1u);
    /* Would the head builder accept the host, and does a shortest head fit the tx buffer? */
    if (SSFHTTPHdrReqBegin(&block[tlsSize], opts->txBufSize, &probeLen, "GET", "/",
                           (SSFCStrIn_t)&block[tlsSize + opts->txBufSize + opts->rxBufSize],
                           opts->portOpt) == false)
    {
        /* No */
        _SSFHTTPCFree(block);
        return false;
    }

#if SSF_HTTPC_CONFIG_ENABLE_TLS == 1
    /* Yes, https? */
    if (tlsSize > 0u)
    {
        /* Yes, a session over the app's TCP: ALPN, trace, a client chain that fits its key */
        tls = (SSFTLSCSession_t *)(void *)block;
        SSFTLSCInit(tls, opts->tcp, opts->tlsOpt->trust);
        SSFTLSCSetTrace(tls, opts->tlsOpt->traceFnOpt, opts->tlsOpt->traceCtxOpt);
        SSF_ASSERT(SSFTLSCSetALPN(tls, _ssfhttpcAlpn, 1u));
        /* Is the client chain refused? */
        if (SSFTLSCSetClientCert(tls, opts->tlsOpt->clientChainDerOpt,
                                 opts->tlsOpt->clientChainLensOpt, opts->tlsOpt->clientChainCount,
                                 opts->tlsOpt->clientKeyOpt) == false)
        {
            /* Yes */
            SSFTLSCDeInit(tls);
            _SSFHTTPCFree(block);
            return false;
        }
    }
#endif /* SSF_HTTPC_CONFIG_ENABLE_TLS */

    /* The slot is in use from here */
    memset(conn, 0, sizeof(*conn));
    conn->opts = *opts;
    conn->block = block;
    conn->tls = tls;
    conn->txBuf = &block[tlsSize];
    conn->rxBuf = &block[tlsSize + opts->txBufSize];
    conn->opts.host = (SSFCStrIn_t)&block[tlsSize + opts->txBufSize + opts->rxBufSize];
    conn->port = port;
    conn->state = SSF_HTTPC_STATE_IDLE;
    conn->magic = SSF_HTTPC_CONN_MAGIC;
    *connOut = conn;
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Closes a connection.                                                                          */
/* --------------------------------------------------------------------------------------------- */
void SSFHTTPCClose(SSFHTTPCConn_t *conn)
{
    SSF_REQUIRE(_ssfhttpcMagic == SSF_HTTPC_INIT_MAGIC);
    SSF_REQUIRE(conn != NULL);
    SSF_REQUIRE(_SSFHTTPCIsOpen(conn));

    /* The pointer is dead now; a request ends cancelled; the machine frees the slot on CLOSE */
    conn->isClosing = true;
    _SSFHTTPCDone(conn, SSF_HTTPC_RESULT_CANCELLED, 0);
    _SSFHTTPCPost(conn, SSF_SM_EVENT_HTTPC_CLOSE, NULL, 0);
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if req was accepted on conn, else false.                                         */
/* --------------------------------------------------------------------------------------------- */
bool SSFHTTPCRequest(SSFHTTPCConn_t *conn, const SSFHTTPCReq_t *req)
{
    size_t headLen = 0;

    SSF_REQUIRE(_ssfhttpcMagic == SSF_HTTPC_INIT_MAGIC);
    SSF_REQUIRE(conn != NULL);
    SSF_REQUIRE(_SSFHTTPCIsOpen(conn));
    SSF_REQUIRE(req != NULL);
    SSF_REQUIRE(req->method != NULL);
    SSF_REQUIRE(req->target != NULL);
    SSF_REQUIRE(req->doneFn != NULL);
    SSF_REQUIRE((req->fieldsOpt == NULL) == (req->fieldCount == 0u));
    SSF_REQUIRE((req->bodyOpt != NULL) || (req->bodyLen == 0u));
    SSF_REQUIRE((req->bodyOpt == NULL) || (req->bodyOutFnOpt == NULL));
    SSF_REQUIRE((req->bodyOutFnOpt != NULL) == (req->bodyStreamLen > 0u));

    /* Busy, method refused, target not origin-form (RFC 9112 3.2.1), or no room for the head and */
    /* the body or a piece?                                                                       */
    if (conn->isBusy || (req->target[0] != '/') ||
        _SSFHTTPCIsOneOf(req->method, _ssfhttpcRefusedMethods,
                         sizeof(_ssfhttpcRefusedMethods) / sizeof(_ssfhttpcRefusedMethods[0]),
                         false) ||
        (_SSFHTTPCBuildHead(conn, req, &headLen) == false) ||
        (req->bodyLen > (conn->opts.txBufSize - headLen)) ||
        ((req->bodyOutFnOpt != NULL) &&
         ((conn->opts.txBufSize - headLen) < ((req->bodyStreamLen == SSF_HTTPC_LEN_UNKNOWN) ?
                                               SSF_HTTPC_CHUNK_ROOM_MIN : 1u))))
    {
        /* Yes */
        return false;
    }

    /* No, the body goes right behind the head; nothing of the app's is kept but callbacks */
    if (req->bodyLen > 0u) memcpy(&conn->txBuf[headLen], req->bodyOpt, req->bodyLen);
    conn->txLen = headLen + req->bodyLen;
    conn->txHeadLen = headLen;
    _SSFHTTPCAttemptReset(conn);
    conn->isHeadRequest = _SSFHTTPCIsOneOf(req->method, _ssfhttpcHeadMethod, 1u, false);
    conn->req = *req;
    conn->req.method = NULL;
    conn->req.target = NULL;
    conn->req.fieldsOpt = NULL;
    conn->req.fieldCount = 0;
    conn->req.bodyOpt = NULL;
    /* Is the method not idempotent (RFC 9110 9.2.2), or the body streamed? */
    if ((_SSFHTTPCIsOneOf(req->method, _ssfhttpcIdempotent,
                          sizeof(_ssfhttpcIdempotent) / sizeof(_ssfhttpcIdempotent[0]),
                          false) == false) || (req->bodyOutFnOpt != NULL))
    {
        /* Yes, never retried */
        conn->req.isRetryAllowed = false;
    }
    conn->isBusy = true;

    /* After a Cancel() not yet handled, the CANCEL starts it; else its REQUEST does */
    if (conn->isCancelling == false) _SSFHTTPCPost(conn, SSF_SM_EVENT_HTTPC_REQUEST, NULL, 0);
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true with "Basic <base64(user:pass)>" in authStrOut (RFC 7617), else false.           */
/* --------------------------------------------------------------------------------------------- */
bool SSFHTTPCBasicAuth(SSFCStrIn_t userStr, SSFCStrIn_t passStr, SSFCStrOut_t authStrOut,
                       size_t authStrSize)
{
    static const char prefix[] = "Basic ";
    size_t userLen;
    size_t passLen;
    size_t joinLen;
    size_t groups;
    size_t at = sizeof(prefix) - 1u;
    size_t i;
    size_t j;
    size_t n;
    uint8_t group[3];

    SSF_REQUIRE(userStr != NULL);
    SSF_REQUIRE(passStr != NULL);
    SSF_REQUIRE(authStrOut != NULL);

    if (authStrSize > 0u) authStrOut[0] = '\0';

    /* Is either string longer than authStrOut, which could then never hold it encoded? */
    if ((SSFStrLen(userStr, authStrSize, &userLen) == false) ||
        (SSFStrLen(passStr, authStrSize, &passLen) == false))
    {
        /* Yes */
        return false;
    }

    /* No, the user-id has no ':', and neither has a control character (RFC 7617 2) */
    for (i = 0; i < userLen; i++)
    {
        /* Is it a ':' or a control character? */
        if ((userStr[i] == ':') || ((uint8_t)userStr[i] < 0x20u) ||
            ((uint8_t)userStr[i] == 0x7Fu))
        {
            /* Yes */
            return false;
        }
    }
    for (i = 0; i < passLen; i++)
    {
        /* Is it a control character? */
        if (((uint8_t)passStr[i] < 0x20u) || ((uint8_t)passStr[i] == 0x7Fu)) return false;
    }

    joinLen = userLen + 1u + passLen;
    groups = ((joinLen / 3u) + (((joinLen % 3u) != 0u) ? 1u : 0u));
    /* Does "Basic " + base64(user ":" pass) + NUL not fit? */
    if ((passLen > (SIZE_MAX / 2u)) || (userLen > (SIZE_MAX / 2u)) ||
        (groups > ((SIZE_MAX - sizeof(prefix)) / 4u)) ||
        (((groups * 4u) + sizeof(prefix)) > authStrSize))
    {
        /* Yes */
        return false;
    }

    /* No, user ":" pass encoded three bytes at a time, with no buffer for the joined bytes */
    memcpy(authStrOut, prefix, sizeof(prefix) - 1u);
    for (i = 0; i < joinLen; i += n)
    {
        n = ((joinLen - i) < 3u) ? (joinLen - i) : 3u;
        for (j = 0; j < n; j++)
        {
            size_t k = i + j;

            group[j] = (uint8_t)((k < userLen) ? userStr[k] :
                                 ((k == userLen) ? ':' : passStr[k - userLen - 1u]));
        }
        SSF_ASSERT(SSFBase64Encode(group, n, &authStrOut[at], authStrSize - at, NULL));
        at += 4u;
    }

    /* No password bytes are left on the stack */
    SSFCryptSecureZero(group, sizeof(group));
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true with the body span appended to the SSFHTTPCBodyBuf_t ctx, else false: overflow.  */
/* --------------------------------------------------------------------------------------------- */
bool SSFHTTPCBodyToBuf(void *ctx, SSFHTTPCConn_t *conn, const uint8_t *data, size_t dataLen,
                       size_t *takenOut)
{
    SSFHTTPCBodyBuf_t *bb = (SSFHTTPCBodyBuf_t *)ctx;
    size_t room;
    size_t n;

    SSF_REQUIRE(ctx != NULL);
    SSF_REQUIRE(conn != NULL);
    SSF_REQUIRE(data != NULL);
    SSF_REQUIRE(takenOut != NULL);
    SSF_REQUIRE((bb->buf != NULL) || (bb->bufSize == 0u));
    SSF_REQUIRE(bb->len <= bb->bufSize);
    (void)conn;

    /* Take what fits; what does not aborts the request */
    room = bb->bufSize - bb->len;
    n = (dataLen < room) ? dataLen : room;
    if (n > 0u) memcpy(&bb->buf[bb->len], data, n);
    bb->len += n;
    *takenOut = n;
    /* Did some not fit? */
    if (n < dataLen)
    {
        /* Yes */
        bb->isOverflow = true;
        return false;
    }
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if conn's request in progress was ended cancelled, else false: there was none.   */
/* --------------------------------------------------------------------------------------------- */
bool SSFHTTPCCancel(SSFHTTPCConn_t *conn)
{
    bool isPosted;

    SSF_REQUIRE(_ssfhttpcMagic == SSF_HTTPC_INIT_MAGIC);
    SSF_REQUIRE(conn != NULL);
    SSF_REQUIRE(_SSFHTTPCIsOpen(conn));

    /* Is a request in progress? Without one there is nothing to end */
    if (conn->isBusy == false) return false;

    /* Yes, it ends now, its connection dropped by the CANCEL; one CANCEL queued is enough */
    isPosted = conn->isCancelling;
    conn->isCancelling = true;
    _SSFHTTPCDone(conn, SSF_HTTPC_RESULT_CANCELLED, conn->status);
    /* Is its CANCEL still to be posted, conn neither closed nor its slot freed by doneFn? */
    if ((isPosted == false) && conn->isCancelling && (conn->isClosing == false))
    {
        /* Yes */
        _SSFHTTPCPost(conn, SSF_SM_EVENT_HTTPC_CANCEL, NULL, 0);
    }
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns the connection state.                                                                 */
/* --------------------------------------------------------------------------------------------- */
SSFHTTPCState_t SSFHTTPCGetState(const SSFHTTPCConn_t *conn)
{
    SSF_REQUIRE(_ssfhttpcMagic == SSF_HTTPC_INIT_MAGIC);
    SSF_REQUIRE(conn != NULL);
    SSF_REQUIRE(_SSFHTTPCIsOpen(conn));

    return conn->state;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true while a request is accepted and not yet done.                                    */
/* --------------------------------------------------------------------------------------------- */
bool SSFHTTPCIsBusy(const SSFHTTPCConn_t *conn)
{
    SSF_REQUIRE(_ssfhttpcMagic == SSF_HTTPC_INIT_MAGIC);
    SSF_REQUIRE(conn != NULL);
    SSF_REQUIRE(_SSFHTTPCIsOpen(conn));

    return conn->isBusy;
}

/* --------------------------------------------------------------------------------------------- */
/* Posts the pump's outcome for conn's machine; isWork makes SSFHTTPCTask() return true.         */
/* --------------------------------------------------------------------------------------------- */
static void _SSFHTTPCPostOutcome(SSFHTTPCConn_t *conn, SSFSMEventId_t eid,
                                 const SSFSMData_t *dataOpt, SSFSMDataLen_t dataLen, bool isWork)
{
    SSF_REQUIRE(conn != NULL);

    /* Set first: the event may be handled at once (thread support 0) */
    conn->isOutcomePosted = true;
    if (isWork) _ssfhttpcIsTaskMore = true;
    _SSFHTTPCPost(conn, eid, dataOpt, dataLen);
}

/* --------------------------------------------------------------------------------------------- */
/* Posts LINK_FAIL with result for conn; its machine is told once.                               */
/* --------------------------------------------------------------------------------------------- */
static void _SSFHTTPCPostFail(SSFHTTPCConn_t *conn, SSFHTTPCResult_t result)
{
    uint8_t r = (uint8_t)result;

    SSF_REQUIRE(conn != NULL);

    _SSFHTTPCPostOutcome(conn, SSF_SM_EVENT_HTTPC_LINK_FAIL, &r, sizeof(r), true);
}

/* --------------------------------------------------------------------------------------------- */
/* Lowers *nextTimeoutInOutOpt, if given, to the poll cadence of opening and blocked sends.      */
/* --------------------------------------------------------------------------------------------- */
static void _SSFHTTPCPollSoon(SSFPortTick_t *nextTimeoutInOutOpt)
{
    /* Given, and later than the poll cadence? */
    if ((nextTimeoutInOutOpt != NULL) &&
        (*nextTimeoutInOutOpt > (SSFPortTick_t)SSF_HTTPC_CONFIG_OPEN_POLL_TICKS))
    {
        /* Yes */
        *nextTimeoutInOutOpt = (SSFPortTick_t)SSF_HTTPC_CONFIG_OPEN_POLL_TICKS;
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Polls an opening conn once, posting how it ended if it did.                                   */
/* --------------------------------------------------------------------------------------------- */
static void _SSFHTTPCPumpOpen(SSFHTTPCConn_t *conn, SSFPortTick_t *nextTimeoutInOutOpt)
{
    SSFNetTransport_t *top;
    SSFNetIOResult_t r;
    SSFHTTPCResult_t result;

    SSF_REQUIRE(conn != NULL);

    top = _SSFHTTPCTop(conn);
    r = top->pollOpen(top);

    /* Still opening? */
    if ((r == SSF_NET_IO_WANT_READ) || (r == SSF_NET_IO_WANT_WRITE))
    {
        /* Yes, poll again at the open cadence */
        _SSFHTTPCPollSoon(nextTimeoutInOutOpt);
        return;
    }

    /* No, did it open? The machine is told once */
    if (r == SSF_NET_IO_SUCCESS)
    {
        /* Yes */
        _SSFHTTPCPostOutcome(conn, SSF_SM_EVENT_HTTPC_TRANSPORT_OPEN, NULL, 0, true);
    }
    else
    {
        /* No, a failure before the server saw the ClientHello is a failure to connect */
        result = SSF_HTTPC_RESULT_CONNECT_FAILED;
#if SSF_HTTPC_CONFIG_ENABLE_TLS == 1
        /* Was the ClientHello sent? */
        if ((conn->tls != NULL) && SSFTLSCIsClientHelloSent(conn->tls))
        { /* Yes */ result = SSF_HTTPC_RESULT_TLS_FAILED; }
#endif
        _SSFHTTPCPostFail(conn, result);
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Sends once from conn's tx buffer; returns true if bytes went.                                 */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFHTTPCPumpSend(SSFHTTPCConn_t *conn, SSFPortTick_t *nextTimeoutInOutOpt)
{
    SSFNetTransport_t *top;
    SSFNetIOResult_t r;
    size_t left;
    size_t sent = 0;

    SSF_REQUIRE(conn != NULL);
    SSF_REQUIRE(conn->txSent < conn->txLen);

    left = conn->txLen - conn->txSent;
    top = _SSFHTTPCTop(conn);
    r = top->send(top, &conn->txBuf[conn->txSent], left, &sent);

    /* Did the transport take bytes? */
    if ((r == SSF_NET_IO_SUCCESS) && (sent > 0u))
    {
        /* Yes; the tx buffer is never changed, so a retry can send it again */
        SSF_ASSERT(sent <= left);
        conn->txSent += sent;
        conn->lastProgress = SSFPortGetTick64();

        /* Is more of the request left, or more of a streamed body to come? */
        if (conn->txSent < conn->txLen) return true;
        if ((conn->req.bodyOutFnOpt != NULL) && (conn->isBodyOutEnd == false)) return true;

        /* No, the whole request is sent; the machine is told once */
        _SSFHTTPCPostOutcome(conn, SSF_SM_EVENT_HTTPC_SENT, NULL, 0, true);
    }
    /* No, blocked? */
    else if ((r == SSF_NET_IO_SUCCESS) || (r == SSF_NET_IO_WANT_WRITE) ||
             (r == SSF_NET_IO_WANT_READ))
    {
        /* Yes, try again at the poll cadence */
        _SSFHTTPCPollSoon(nextTimeoutInOutOpt);
    }
    else
    {
        /* No, the connection failed */
        _SSFHTTPCPostFail(conn, (r == SSF_NET_IO_CLOSED) ? SSF_HTTPC_RESULT_PEER_CLOSED :
                                                          SSF_HTTPC_RESULT_TRANSPORT_ERROR);
    }
    return false;
}

/* --------------------------------------------------------------------------------------------- */
/* Looks for the final response head in conn's rx buffer, posting HEAD or a failure if found.    */
/* --------------------------------------------------------------------------------------------- */
static void _SSFHTTPCScanHead(SSFHTTPCConn_t *conn)
{
    SSFHTTPHdrResponse_t resp;
    SSFHTTPHdrParse_t p;
    bool isLF;

    SSF_REQUIRE(conn != NULL);
    SSF_REQUIRE(conn->rxScanned <= conn->rxLen);

    memset(&resp, 0, sizeof(resp));
    /* Parse only when the new bytes hold an LF: a head cannot end without one */
    isLF = (memchr(&conn->rxBuf[conn->rxScanned], '\n', conn->rxLen - conn->rxScanned) != NULL);
    conn->rxScanned = conn->rxLen;
    p = isLF ? _SSFHTTPCParseHead(conn, &resp) : SSF_HTTP_HDR_INCOMPLETE;

    /* Interim heads are dropped and what follows parsed at once [9110 15.2], up to a limit */
    while ((p == SSF_HTTP_HDR_COMPLETE) && (resp.versionMajor == 1u) && (resp.status < 200u) &&
           (resp.status != 101u) &&
           (((uint32_t)conn->interimCount + 1u) <= SSF_HTTPC_CONFIG_MAX_INTERIM))
    {
        conn->interimCount++;
        conn->rxLen -= resp.headLen;
        memmove(conn->rxBuf, &conn->rxBuf[resp.headLen], conn->rxLen);
        conn->rxScanned = conn->rxLen;
        p = _SSFHTTPCParseHead(conn, &resp);
    }

    /* Is there a head? */
    if (p == SSF_HTTP_HDR_COMPLETE)
    {
        /* Yes, a final HTTP/1.x head? Anything else (101, too many 1xx, another version) fails */
        if ((resp.versionMajor == 1u) && (resp.status >= 200u))
        {
            /* Yes */
            _SSFHTTPCPostOutcome(conn, SSF_SM_EVENT_HTTPC_HEAD, NULL, 0, true);
        }
        else { /* No */ _SSFHTTPCPostFail(conn, SSF_HTTPC_RESULT_MALFORMED); }
    }
    /* No, is the stream unusable? */
    else if (p == SSF_HTTP_HDR_MALFORMED)
    {
        /* Yes */
        _SSFHTTPCPostFail(conn, SSF_HTTPC_RESULT_MALFORMED);
    }
    /* No, is the head too large? */
    else if (conn->rxLen >= _SSFHTTPCHeadLimit(conn))
    {
        /* Yes */
        _SSFHTTPCPostFail(conn, SSF_HTTPC_RESULT_HEAD_TOO_LARGE);
    }
    else { /* No, more bytes are needed */ }
}

/* --------------------------------------------------------------------------------------------- */
/* Reads once into conn's rx buffer; returns true if bytes came and no outcome was posted.       */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFHTTPCPumpRecv(SSFHTTPCConn_t *conn)
{
    SSFNetTransport_t *top;
    SSFNetIOResult_t r;
    size_t room;
    size_t got = 0;

    SSF_REQUIRE(conn != NULL);
    SSF_REQUIRE(conn->rxLen < conn->opts.rxBufSize);

    room = conn->opts.rxBufSize - conn->rxLen;
    top = _SSFHTTPCTop(conn);
    r = top->recv(top, &conn->rxBuf[conn->rxLen], room, &got);

    /* Did bytes arrive? */
    if ((r == SSF_NET_IO_SUCCESS) && (got > 0u))
    {
        /* Yes, progress for idleTimeout while sending too: bytes moving either way */
        SSF_ASSERT(got <= room);
        conn->rxLen += got;
        conn->lastProgress = SSFPortGetTick64();
        _SSFHTTPCScanHead(conn);
        return (conn->isOutcomePosted == false);
    }

    /* No, the server's bytes come when they come */
    if (r == SSF_NET_IO_CLOSED) _SSFHTTPCPostFail(conn, SSF_HTTPC_RESULT_PEER_CLOSED);
    /* Did the transport fail? */
    else if ((r != SSF_NET_IO_SUCCESS) && (r != SSF_NET_IO_WANT_READ) &&
             (r != SSF_NET_IO_WANT_WRITE))
    {
        /* Yes */
        _SSFHTTPCPostFail(conn, SSF_HTTPC_RESULT_TRANSPORT_ERROR);
    }
    else { /* No, nothing yet */ }
    return false;
}

/* --------------------------------------------------------------------------------------------- */
/* Reads body bytes for conn, or has buffered ones offered; returns true if bytes came.          */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFHTTPCPumpBody(SSFHTTPCConn_t *conn, SSFPortTick_t *nextTimeoutInOutOpt)
{
    SSFNetTransport_t *top;
    SSFNetIOResult_t r;
    size_t got = 0;
    bool isRead = false;
    bool isWork;

    SSF_REQUIRE(conn != NULL);

    /* Are no bytes buffered (held by the app, or after the head)? A close is handled at once */
    if (conn->rxLen == 0u)
    {
        /* Yes, read; reads are held while the app holds bytes */
        top = _SSFHTTPCTop(conn);
        r = top->recv(top, conn->rxBuf, conn->opts.rxBufSize, &got);
        /* Did bytes arrive? */
        if ((r == SSF_NET_IO_SUCCESS) && (got > 0u))
        {
            /* Yes */
            SSF_ASSERT(got <= conn->opts.rxBufSize);
            conn->rxLen = got;
            conn->lastProgress = SSFPortGetTick64();
            isRead = true;
        }
        else if (r == SSF_NET_IO_CLOSED) conn->isPeerClosed = true;
        /* No, did the transport fail? */
        else if ((r != SSF_NET_IO_SUCCESS) && (r != SSF_NET_IO_WANT_READ) &&
                 (r != SSF_NET_IO_WANT_WRITE))
        {
            /* Yes */
            _SSFHTTPCPostFail(conn, SSF_HTTPC_RESULT_TRANSPORT_ERROR);
            return false;
        }
        else { /* No, nothing yet */ }
    }

    /* Anything for the machine to offer or end? Untaken bytes are re-offered at the cadence */
    if ((conn->rxLen > 0u) || conn->isPeerClosed)
    {
        /* Yes */
        isWork = (isRead || conn->isPeerClosed || (conn->isBodyInDry == false));
        if (isWork == false) _SSFHTTPCPollSoon(nextTimeoutInOutOpt);
        _SSFHTTPCPostOutcome(conn, SSF_SM_EVENT_HTTPC_BODY, NULL, 0, isWork);
    }
    return isRead;
}

/* --------------------------------------------------------------------------------------------- */
/* Watches a READY conn: any byte, the server's close or an error ends it.                       */
/* --------------------------------------------------------------------------------------------- */
static void _SSFHTTPCPumpReady(SSFHTTPCConn_t *conn)
{
    SSFNetTransport_t *top;
    SSFNetIOResult_t r;
    size_t got = 0;

    SSF_REQUIRE(conn != NULL);

    top = _SSFHTTPCTop(conn);
    r = top->recv(top, conn->rxBuf, conn->opts.rxBufSize, &got);
    /* Bytes with no request, the stream out of step [9112 9.3]? */
    if ((r == SSF_NET_IO_SUCCESS) && (got > 0u))
    {
        /* Yes */
        _SSFHTTPCPostFail(conn, SSF_HTTPC_RESULT_MALFORMED);
    }
    else if (r == SSF_NET_IO_CLOSED) _SSFHTTPCPostFail(conn, SSF_HTTPC_RESULT_PEER_CLOSED);
    /* No, did the transport fail? */
    else if ((r != SSF_NET_IO_SUCCESS) && (r != SSF_NET_IO_WANT_READ) &&
             (r != SSF_NET_IO_WANT_WRITE))
    {
        /* Yes */
        _SSFHTTPCPostFail(conn, SSF_HTTPC_RESULT_TRANSPORT_ERROR);
    }
    else { /* No, quiet */ }
}

/* --------------------------------------------------------------------------------------------- */
/* Shuts a CLOSING conn's transport down once; posts SHUT_DONE when it is done or failed.        */
/* --------------------------------------------------------------------------------------------- */
static void _SSFHTTPCPumpShutdown(SSFHTTPCConn_t *conn, SSFPortTick_t *nextTimeoutInOutOpt)
{
    SSFNetTransport_t *top;
    SSFNetIOResult_t r;

    SSF_REQUIRE(conn != NULL);

    top = _SSFHTTPCTop(conn);
    r = top->shutdown(top);
    /* Still shutting down? */
    if ((r == SSF_NET_IO_WANT_WRITE) || (r == SSF_NET_IO_WANT_READ))
    {
        /* Yes */
        _SSFHTTPCPollSoon(nextTimeoutInOutOpt);
        return;
    }
    /* No, done or failed */
    _SSFHTTPCPostOutcome(conn, SSF_SM_EVENT_HTTPC_SHUT_DONE, NULL, 0, true);
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if bytes came before any request byte was sent; they answer nothing [9112 9.2].  */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFHTTPCPumpStale(SSFHTTPCConn_t *conn)
{
    SSFNetTransport_t *top;
    SSFNetIOResult_t r;
    size_t got = 0;

    SSF_REQUIRE(conn != NULL);
    SSF_REQUIRE(conn->rxLen == 0u);

    top = _SSFHTTPCTop(conn);
    r = top->recv(top, conn->rxBuf, conn->opts.rxBufSize, &got);
    /* Did bytes arrive? */
    if ((r == SSF_NET_IO_SUCCESS) && (got > 0u))
    {
        /* Yes */
        SSF_ASSERT(got <= conn->opts.rxBufSize);
        conn->rxLen = got;
        _SSFHTTPCPostFail(conn, SSF_HTTPC_RESULT_MALFORMED);
        return true;
    }
    if (r == SSF_NET_IO_CLOSED) _SSFHTTPCPostFail(conn, SSF_HTTPC_RESULT_PEER_CLOSED);
    /* No, did the transport fail? */
    else if ((r != SSF_NET_IO_SUCCESS) && (r != SSF_NET_IO_WANT_READ) &&
             (r != SSF_NET_IO_WANT_WRITE))
    {
        /* Yes */
        _SSFHTTPCPostFail(conn, SSF_HTTPC_RESULT_TRANSPORT_ERROR);
    }
    else { /* No, nothing: the request goes out */ }
    return false;
}

/* --------------------------------------------------------------------------------------------- */
/* Pumps a SENDING conn: reads for an early response, then sends, or asks for the next piece.    */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFHTTPCPumpSending(SSFHTTPCConn_t *conn, SSFPortTick_t *nextTimeoutInOutOpt)
{
    bool isMore;

    SSF_REQUIRE(conn != NULL);

    /* Read while sending: an early answer or close, or bytes before any request byte */
    if (conn->txSent == 0u) isMore = _SSFHTTPCPumpStale(conn);
    else isMore = _SSFHTTPCPumpRecv(conn);
    /* Is it done, or closed or cancelled by a callback, so that nothing more may go out? */
    if (conn->isOutcomePosted || (conn->state != SSF_HTTPC_STATE_SENDING) || conn->isCancelling ||
        conn->isClosing) return false;

    /* Is there a staged part of the request left to send? */
    if (conn->txSent < conn->txLen) return (_SSFHTTPCPumpSend(conn, nextTimeoutInOutOpt) || isMore);

    /* No, so the body is streamed and not ended (else SENT was posted): ask for a piece */
    SSF_ASSERT((conn->req.bodyOutFnOpt != NULL) && (conn->isBodyOutEnd == false));
    /* A bodyOutFn that had nothing ready last time is asked at the poll cadence */
    if (conn->isBodyOutDry) _SSFHTTPCPollSoon(nextTimeoutInOutOpt);
    _SSFHTTPCPostOutcome(conn, SSF_SM_EVENT_HTTPC_BODY_OUT, NULL, 0, (conn->isBodyOutDry == false));
    return isMore;
}

#if SSF_CONFIG_HTTPC_UNIT_TEST == 1
/* --------------------------------------------------------------------------------------------- */
/* Returns slot i, open or not, for the unit test.                                               */
/* --------------------------------------------------------------------------------------------- */
SSFHTTPCConn_t *_SSFHTTPCSlotForTest(uint32_t i)
{
    SSF_REQUIRE(i < SSF_HTTPC_CONFIG_MAX_CONNS);

    return &_ssfhttpc[i];
}
#endif /* SSF_CONFIG_HTTPC_UNIT_TEST */

/* --------------------------------------------------------------------------------------------- */
/* Returns true if more work is immediately available.                                           */
/* --------------------------------------------------------------------------------------------- */
bool SSFHTTPCTask(SSFPortTick_t *nextTimeoutInOutOpt)
{
    SSFHTTPCConn_t *conn;
    bool isMore = false;
    uint32_t i;

    SSF_REQUIRE(_ssfhttpcMagic == SSF_HTTPC_INIT_MAGIC);
    SSF_REQUIRE(_ssfhttpcCallbackDepth == 0u);

    /* Every slot, one operation each; what it posts is more work, unless a re-ask */
    _ssfhttpcIsTaskMore = false;
    for (i = 0; i < SSF_HTTPC_CONFIG_MAX_CONNS; i++)
    {
        conn = &_ssfhttpc[i];

        /* Is it in use, with no outcome waiting for its machine? */
        if ((conn->magic != SSF_HTTPC_CONN_MAGIC) || conn->isOutcomePosted) continue;

        /* Yes, is it shutting down (also after Close())? */
        if (conn->state == SSF_HTTPC_STATE_CLOSING)
        {
            /* Yes */
            _SSFHTTPCPumpShutdown(conn, nextTimeoutInOutOpt);
            continue;
        }

        /* No, closed or cancelled by the app: the machine handles it */
        if (conn->isClosing || conn->isCancelling) continue;

        /* Is it opening? */
        if (conn->state == SSF_HTTPC_STATE_CONNECTING)
        {
            /* Yes */
            _SSFHTTPCPumpOpen(conn, nextTimeoutInOutOpt);
        }
        /* No, sending? */
        else if (conn->state == SSF_HTTPC_STATE_SENDING)
        {
            /* Yes */
            if (_SSFHTTPCPumpSending(conn, nextTimeoutInOutOpt)) isMore = true;
        }
        /* No, reading the response head? */
        else if (conn->state == SSF_HTTPC_STATE_RECV_HEAD)
        {
            /* Yes */
            if (_SSFHTTPCPumpRecv(conn)) isMore = true;
        }
        /* No, reading the body? */
        else if (conn->state == SSF_HTTPC_STATE_RECV_BODY)
        {
            /* Yes */
            if (_SSFHTTPCPumpBody(conn, nextTimeoutInOutOpt)) isMore = true;
        }
        /* No, kept open and idle? A busy READY conn's bytes are read once it is SENDING */
        else if ((conn->state == SSF_HTTPC_STATE_READY) && (conn->isBusy == false))
        {
            /* Yes, watched */
            _SSFHTTPCPumpReady(conn);
        }
        else { /* No, nothing to pump */ }
    }
    return (isMore || _ssfhttpcIsTaskMore);
}
