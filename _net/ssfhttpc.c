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
    "GET", "HEAD", "PUT", "DELETE", "OPTIONS", "TRACE"
};

/* One state machine per slot, from the block reserved in ssfsm_opt.h */
typedef char _SSFHTTPCSMBlockSize[((SSF_SM_HTTPC_LAST - SSF_SM_HTTPC + 1) ==
                                   (int)SSF_HTTPC_CONFIG_MAX_CONNS) ? 1 : -1];
typedef char _SSFHTTPCSMIdRange[(SSF_SM_MAX <= 127) ? 1 : -1];

/* --------------------------------------------------------------------------------------------- */
/* Module variables                                                                              */
/* --------------------------------------------------------------------------------------------- */
static uint32_t _ssfhttpcMagic;
static SSFHTTPCConn_t _ssfhttpc[SSF_HTTPC_CONFIG_MAX_CONNS];

#if SSF_CONFIG_HTTPC_UNIT_TEST == 1
bool _SSFHTTPCAllocFailForTest;
uint32_t _SSFHTTPCAllocCountForTest;
uint32_t _SSFHTTPCFreeCountForTest;
#endif /* SSF_CONFIG_HTTPC_UNIT_TEST */

static void _SSFHTTPCStateIdle(SSFSMEventId_t eid, const SSFSMData_t *data,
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
    block = _SSFHTTPCAllocFailForTest ? NULL : SSF_MALLOC(size);
    _SSFHTTPCAllocFailForTest = false;
    if (block != NULL) _SSFHTTPCAllocCountForTest++;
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
    _SSFHTTPCFreeCountForTest++;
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
/* Posts eid to conn's state machine, counting it until the machine handles it.                  */
/* --------------------------------------------------------------------------------------------- */
static void _SSFHTTPCPost(SSFHTTPCConn_t *conn, SSFSMEventId_t eid)
{
    SSF_REQUIRE(conn != NULL);
    SSF_REQUIRE(conn->pending < UINT8_MAX);

    conn->pending++;
    SSFSMPutEvent((SSFSMId_t)(SSF_SM_HTTPC + (int32_t)(conn - _ssfhttpc)), eid);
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
        conn->req.doneFn(conn->req.ctxOpt, conn, result, status);
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if str equals one of the count strings in list, case-insensitively if asked.     */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFHTTPCIsOneOf(SSFCStrIn_t str, const char *const *list, size_t count,
                             bool isCaseInsensitive)
{
    size_t i;

    SSF_REQUIRE(str != NULL);
    SSF_REQUIRE(list != NULL);

    for (i = 0; i < count; i++)
    {
        size_t size = strlen(list[i]) + 1u;

        /* Field names are case-insensitive (RFC 9110 5.1), methods case-sensitive (9.1) */
        if (isCaseInsensitive ? SSFMatchStrI(str, list[i]) : SSFStrCmp(str, size, list[i], size))
        {
            return true;
        }
    }
    return false;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true with "name: value" for a decimal value appended to the head, else false.         */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFHTTPCAddDecField(uint8_t *buf, size_t bufSize, size_t *lenInOut,
                                 SSFCStrIn_t nameStr, uint64_t value)
{
    char dec[SSF_DEC_MAX_STR_SIZE];

    SSF_REQUIRE(buf != NULL);
    SSF_REQUIRE(lenInOut != NULL);
    SSF_REQUIRE(nameStr != NULL);

    SSF_ENSURE(SSFDecUIntToStr(value, dec, sizeof(dec)) > 0u);
    return SSFHTTPHdrReqAddField(buf, bufSize, lenInOut, nameStr, dec);
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true with the request head built in conn's tx buffer, length in *lenOut, else false.  */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFHTTPCBuildHead(const SSFHTTPCConn_t *conn, const SSFHTTPCReq_t *req,
                               size_t *lenOut)
{
    uint8_t *buf = conn->txBuf;
    size_t size = conn->opts.txBufSize;
    size_t len;
    uint32_t i;
    uint16_t hostPort = conn->port;
    bool isAcceptEncoding = false;

    SSF_REQUIRE(conn != NULL);
    SSF_REQUIRE(req != NULL);
    SSF_REQUIRE(lenOut != NULL);

    /* The scheme's default port is left out of Host (RFC 9110 7.2) */
    if (hostPort == ((conn->tls != NULL) ? SSF_HTTPC_PORT_HTTPS : SSF_HTTPC_PORT_HTTP))
    {
        hostPort = 0;
    }
    if (SSFHTTPHdrReqBegin(buf, size, &len, req->method, req->target, conn->opts.host,
                           hostPort) == false)
    {
        return false;
    }
    if ((conn->opts.userAgentOpt != NULL) &&
        (SSFHTTPHdrReqAddField(buf, size, &len, "User-Agent", conn->opts.userAgentOpt) == false))
    {
        return false;
    }

    /* The app's fields, none of which may be one ssfhttpc owns */
    for (i = 0; i < req->fieldCount; i++)
    {
        SSF_REQUIRE(req->fieldsOpt[i].name != NULL);
        SSF_REQUIRE(req->fieldsOpt[i].value != NULL);

        if (_SSFHTTPCIsOneOf(req->fieldsOpt[i].name, _ssfhttpcReserved,
                             sizeof(_ssfhttpcReserved) / sizeof(_ssfhttpcReserved[0]), true) ||
            (SSFHTTPHdrReqAddField(buf, size, &len, req->fieldsOpt[i].name,
                                   req->fieldsOpt[i].value) == false))
        {
            return false;
        }
        if (SSFMatchStrI(req->fieldsOpt[i].name, "Accept-Encoding")) isAcceptEncoding = true;
    }

    /* No Accept-Encoding means any coding is acceptable (RFC 9110 12.5.3); none is decoded */
    if ((isAcceptEncoding == false) &&
        (SSFHTTPHdrReqAddField(buf, size, &len, "Accept-Encoding", "identity") == false))
    {
        return false;
    }

    /* Framing of the body (RFC 9110 8.6, RFC 9112 6.1) */
    if (req->bodyOutFnOpt != NULL)
    {
        /* Streamed: its length if known, else chunked (D11) */
        if (req->bodyOutLen == SSF_HTTPC_LEN_UNKNOWN)
        {
            if (SSFHTTPHdrReqAddField(buf, size, &len, "Transfer-Encoding", "chunked") == false)
            {
                return false;
            }
        }
        else if (_SSFHTTPCAddDecField(buf, size, &len, "Content-Length", req->bodyOutLen) ==
                 false)
        {
            return false;
        }
        else { /* Content-Length written */ }
    }
    else if ((req->bodyOpt != NULL) ||
             _SSFHTTPCIsOneOf(req->method, _ssfhttpcContentMethods,
                              sizeof(_ssfhttpcContentMethods) /
                              sizeof(_ssfhttpcContentMethods[0]), false))
    {
        /* In memory, or none for a method that carries content: Content-Length, even 0 */
        if (_SSFHTTPCAddDecField(buf, size, &len, "Content-Length", req->bodyLen) == false)
        {
            return false;
        }
    }
    else { /* No body and no framing field */ }

    /* No reuse wanted: say so (RFC 9112 9.6) */
    if ((conn->opts.keepAliveIdle == 0u) &&
        (SSFHTTPHdrReqAddField(buf, size, &len, "Connection", "close") == false))
    {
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
    SSF_REQUIRE(conn != NULL);
    SSF_REQUIRE(conn->magic == SSF_HTTPC_CONN_MAGIC);

    _SSFHTTPCFree(conn->block);
    memset(conn, 0, sizeof(*conn));
}

/* --------------------------------------------------------------------------------------------- */
/* IDLE: open without a transport, or a free slot. CLOSE releases the slot.                      */
/* --------------------------------------------------------------------------------------------- */
static void _SSFHTTPCStateIdle(SSFSMEventId_t eid, const SSFSMData_t *data,
                               SSFSMDataLen_t dataLen, SSFVoidFn_t *superHandler)
{
    SSFHTTPCConn_t *conn;

    SSF_REQUIRE((eid > SSF_SM_EVENT_MIN) && (eid < SSF_SM_EVENT_MAX));
    SSF_REQUIRE(dataLen == 0u);
    SSF_REQUIRE(superHandler != NULL);
    (void)data;

    /* Is it an event an API call posted? */
    if ((eid == SSF_SM_EVENT_HTTPC_CLOSE) || (eid == SSF_SM_EVENT_HTTPC_REQUEST))
    {
        /* Yes, it is handled now */
        conn = _SSFHTTPCActive();
        SSF_ASSERT(conn->pending > 0u);
        conn->pending--;

        /* Is it the CLOSE of the slot's connection? */
        if (eid == SSF_SM_EVENT_HTTPC_CLOSE)
        {
            /* Yes, with no transport there is nothing to end: the slot is free again */
            _SSFHTTPCRelease(conn);
        }
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true with *sumInOut increased by n if it does not overflow, else false.               */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFHTTPCAddSize(size_t *sumInOut, size_t n)
{
    SSF_REQUIRE(sumInOut != NULL);

    if (n > (SIZE_MAX - *sumInOut)) return false;
    *sumInOut += n;
    return true;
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
    for (i = 0; i < SSF_HTTPC_CONFIG_MAX_CONNS; i++) SSF_REQUIRE(_ssfhttpc[i].pending == 0u);

    for (i = 0; i < SSF_HTTPC_CONFIG_MAX_CONNS; i++)
    {
        /* Is the slot open? */
        if (_ssfhttpc[i].magic == SSF_HTTPC_CONN_MAGIC)
        {
            /* Yes, its request ends cancelled; no API call may use it meanwhile */
            _ssfhttpc[i].isClosing = true;
            _SSFHTTPCDone(&_ssfhttpc[i], SSF_HTTPC_RESULT_CANCELLED, 0);
            _SSFHTTPCRelease(&_ssfhttpc[i]);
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
    size_t blockSize = 0;
    size_t probeLen;
    uint8_t *block;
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

    /* Is there a free slot and a host that fits? */
    for (i = 0; (i < SSF_HTTPC_CONFIG_MAX_CONNS) && (conn == NULL); i++)
    {
        if (_ssfhttpc[i].magic != SSF_HTTPC_CONN_MAGIC) conn = &_ssfhttpc[i];
    }
    if ((conn == NULL) ||
        (SSFStrLen(opts->host, SSF_HTTPC_CONFIG_MAX_HOST_SIZE, &hostLen) == false))
    {
        /* No */
        return false;
    }

    /* Yes, one heap block: [TLS session][tx buffer][rx buffer][host NUL] */
    tlsSize = (opts->tlsOpt != NULL) ? sizeof(SSFTLSCSession_t) : 0u;
    if ((_SSFHTTPCAddSize(&blockSize, tlsSize) == false) ||
        (_SSFHTTPCAddSize(&blockSize, opts->txBufSize) == false) ||
        (_SSFHTTPCAddSize(&blockSize, opts->rxBufSize) == false) ||
        (_SSFHTTPCAddSize(&blockSize, hostLen + 1u) == false))
    {
        return false;
    }
    block = (uint8_t *)_SSFHTTPCAlloc(blockSize);
    if (block == NULL) return false;
    memset(block, 0, blockSize);

    /* The default port is the scheme's (RFC 9110 4.2.1, 4.2.2) */
    port = opts->portOpt;
    if (port == 0u) port = (opts->tlsOpt != NULL) ? SSF_HTTPC_PORT_HTTPS : SSF_HTTPC_PORT_HTTP;

    /* Would the head builder accept the host, and does a shortest head fit the tx buffer? */
    memcpy(&block[tlsSize + opts->txBufSize + opts->rxBufSize], opts->host, hostLen + 1u);
    if (SSFHTTPHdrReqBegin(&block[tlsSize], opts->txBufSize, &probeLen, "GET", "/",
                           (SSFCStrIn_t)&block[tlsSize + opts->txBufSize + opts->rxBufSize],
                           opts->portOpt) == false)
    {
        /* No */
        _SSFHTTPCFree(block);
        return false;
    }

    /* Yes, the slot is in use from here */
    memset(conn, 0, sizeof(*conn));
    conn->opts = *opts;
    conn->block = block;
    conn->tls = (tlsSize > 0u) ? (SSFTLSCSession_t *)(void *)block : NULL;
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
    _SSFHTTPCPost(conn, SSF_SM_EVENT_HTTPC_CLOSE);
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
    SSF_REQUIRE((req->bodyOutFnOpt != NULL) == (req->bodyOutLen > 0u));

    /* Is the connection busy (D05), or the head refused or too large with the body? */
    if (conn->isBusy || (_SSFHTTPCBuildHead(conn, req, &headLen) == false) ||
        (req->bodyLen > (conn->opts.txBufSize - headLen)))
    {
        /* Yes */
        return false;
    }

    /* No, the body goes right behind the head; nothing of the app's is kept but callbacks */
    if (req->bodyLen > 0u) memcpy(&conn->txBuf[headLen], req->bodyOpt, req->bodyLen);
    conn->txLen = headLen + req->bodyLen;
    conn->req = *req;
    conn->req.method = NULL;
    conn->req.target = NULL;
    conn->req.fieldsOpt = NULL;
    conn->req.fieldCount = 0;
    conn->req.bodyOpt = NULL;
    if (_SSFHTTPCIsOneOf(req->method, _ssfhttpcIdempotent,
                         sizeof(_ssfhttpcIdempotent) / sizeof(_ssfhttpcIdempotent[0]),
                         false) == false)
    {
        conn->req.isRetryAllowed = false;
    }
    conn->isBusy = true;
    _SSFHTTPCPost(conn, SSF_SM_EVENT_HTTPC_REQUEST);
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
/* Returns true if more work is immediately available.                                           */
/* --------------------------------------------------------------------------------------------- */
bool SSFHTTPCTask(SSFPortTick_t *nextTimeoutOpt)
{
    SSF_REQUIRE(_ssfhttpcMagic == SSF_HTTPC_INIT_MAGIC);

    (void)nextTimeoutOpt;
    return false;
}
