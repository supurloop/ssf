/* --------------------------------------------------------------------------------------------- */
/* Small System Framework                                                                        */
/*                                                                                               */
/* ssfhttpd.c                                                                                    */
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
#include <stdint.h>
#include <stdbool.h>
#include <string.h>
#include "ssfport.h"
#include "ssf.h"
#include "ssfassert.h"
#include "ssfnet.h"
#include "ssfhttpd.h"
#include "ssfhttphdr.h"
#include "ssfdec.h"

/* --------------------------------------------------------------------------------------------- */
/* Defines and typedefs                                                                          */
/* --------------------------------------------------------------------------------------------- */
/* Connection slot states */
typedef enum
{
    SSF_HTTPD_CONN_FREE,             /* Child idle, ready to accept into */
    SSF_HTTPD_CONN_READ_HEAD,        /* Receiving a request head; deadline is headTimeout's */
    SSF_HTTPD_CONN_SEND,             /* Sending tx; deadline is sendIdleTimeout's */
    SSF_HTTPD_CONN_SHUTDOWN          /* Ending the stream before close; sendIdleTimeout's */
} SSFHTTPDConnState_t;

/* One connection slot; its buffers are fixed in size and never allocated */
typedef struct
{
    SSFNetTransport_t *transport;    /* The child it accepts into, from the options */
    SSFHTTPDConnState_t state;
    uint8_t listenerIndex;           /* The listener that accepted it */
    SSFPortTick_t deadline;          /* When the current state times out */
    size_t rxLen;
    size_t txLen;
    size_t txOff;                    /* tx bytes already sent */
    SSFHTTPHdrRequest_t head;        /* The parsed request head, in rx */
    uint8_t rx[SSF_HTTPD_CONFIG_RX_BUF_SIZE];
    uint8_t tx[SSF_HTTPD_CONFIG_TX_BUF_SIZE];
} SSFHTTPDConn_t;

typedef struct
{
    bool isInit;
    bool isRunning;
    SSFHTTPDOpts_t opts;             /* Copy; locals hold the bound addresses */
    SSFHTTPDConn_t conns[SSF_HTTPD_CONFIG_MAX_CONNS];
} SSFHTTPDServer_t;

/* --------------------------------------------------------------------------------------------- */
/* Module variables                                                                              */
/* --------------------------------------------------------------------------------------------- */
static SSFHTTPDServer_t _ssfhttpd;

/* --------------------------------------------------------------------------------------------- */
/* Asserts that route r meets its contract.                                                      */
/* --------------------------------------------------------------------------------------------- */
static void _SSFHTTPDCheckRoute(const SSFHTTPDRoute_t *r)
{
    SSF_REQUIRE(r != NULL);
    SSF_REQUIRE(r->handler != NULL);
    SSF_REQUIRE(r->pattern != NULL);
    SSF_REQUIRE(r->pattern[0] == '/');
    SSF_REQUIRE((r->methodOpt == NULL) || (r->methodOpt[0] != 0));
    SSF_REQUIRE((r->bodyMode > SSF_HTTPD_BODY_MIN) && (r->bodyMode < SSF_HTTPD_BODY_MAX));
    SSF_REQUIRE((r->bodyMode == SSF_HTTPD_BODY_STREAMED) == (r->bodyInFnOpt != NULL));
}

/* --------------------------------------------------------------------------------------------- */
/* Asserts that opts meets its contract.                                                         */
/* --------------------------------------------------------------------------------------------- */
static void _SSFHTTPDCheckOpts(const SSFHTTPDOpts_t *opts)
{
    uint32_t i;
    uint32_t j;

    SSF_REQUIRE(opts != NULL);
    SSF_REQUIRE((opts->listenerCount >= 1u) &&
                (opts->listenerCount <= SSF_HTTPD_CONFIG_MAX_LISTENERS));
    for (i = 0; i < opts->listenerCount; i++)
    {
        SSF_REQUIRE(opts->listeners[i] != NULL);
        for (j = 0; j < i; j++) SSF_REQUIRE(opts->listeners[j] != opts->listeners[i]);
    }
    for (i = 0; i < SSF_HTTPD_CONFIG_MAX_CONNS; i++)
    {
        SSF_REQUIRE(opts->children[i] != NULL);
        for (j = 0; j < i; j++) SSF_REQUIRE(opts->children[j] != opts->children[i]);
    }
    SSF_REQUIRE((opts->routesOpt != NULL) || (opts->routeCount == 0));
    for (i = 0; i < opts->routeCount; i++) _SSFHTTPDCheckRoute(&opts->routesOpt[i]);
    SSF_REQUIRE(opts->headTimeout > 0);
    SSF_REQUIRE(opts->bodyIdleTimeout > 0);
    SSF_REQUIRE(opts->sendIdleTimeout > 0);
    if (opts->serverNameOpt != NULL)
    {
        size_t len = strlen(opts->serverNameOpt);

        SSF_REQUIRE((len >= 1u) && (len <= SSF_HTTPD_SERVER_NAME_MAX_LEN));
        SSF_REQUIRE((opts->serverNameOpt[0] != ' ') && (opts->serverNameOpt[len - 1u] != ' '));
        for (i = 0; i < len; i++)
        {
            SSF_REQUIRE((opts->serverNameOpt[i] >= ' ') && (opts->serverNameOpt[i] <= '~'));
        }
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Closes the first count listeners.                                                             */
/* --------------------------------------------------------------------------------------------- */
static void _SSFHTTPDCloseListeners(uint8_t count)
{
    uint8_t i;

    SSF_REQUIRE(count <= _ssfhttpd.opts.listenerCount);

    for (i = 0; i < count; i++)
    {
        SSFNetListener_t *l = _ssfhttpd.opts.listeners[i];

        l->close(l);
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Closes the connection in conn at once and frees its slot.                                     */
/* --------------------------------------------------------------------------------------------- */
static void _SSFHTTPDConnClose(SSFHTTPDConn_t *conn)
{
    SSF_REQUIRE(conn != NULL);
    SSF_REQUIRE(conn->state != SSF_HTTPD_CONN_FREE);

    conn->transport->close(conn->transport);
    conn->state = SSF_HTTPD_CONN_FREE;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns a free slot, or NULL if every slot is busy.                                           */
/* --------------------------------------------------------------------------------------------- */
static SSFHTTPDConn_t *_SSFHTTPDFreeConn(void)
{
    uint32_t i;

    for (i = 0; i < SSF_HTTPD_CONFIG_MAX_CONNS; i++)
    {
        if (_ssfhttpd.conns[i].state == SSF_HTTPD_CONN_FREE) return &_ssfhttpd.conns[i];
    }
    return NULL;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if listener index adopted a pending connection into a free slot.                 */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFHTTPDAccept(uint8_t index)
{
    SSFNetListener_t *l;
    SSFHTTPDConn_t *conn;

    SSF_REQUIRE(index < _ssfhttpd.opts.listenerCount);

    /* Is every slot busy? */
    conn = _SSFHTTPDFreeConn();
    if (conn == NULL)
    {
        /* Yes, leave new connections waiting in the listener's backlog */
        return false;
    }
    /* No, adopt one if one is pending */
    l = _ssfhttpd.opts.listeners[index];
    if (l->accept(l, conn->transport, NULL) != SSF_NET_IO_SUCCESS) return false;
    conn->state = SSF_HTTPD_CONN_READ_HEAD;
    conn->listenerIndex = index;
    conn->deadline = SSFPortGetTick64() + _ssfhttpd.opts.headTimeout;
    conn->rxLen = 0;
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Appends nameStr: valueStr to conn's tx; the response must fit, so a failure asserts.          */
/* --------------------------------------------------------------------------------------------- */
static void _SSFHTTPDAddField(SSFHTTPDConn_t *conn, SSFCStrIn_t nameStr, SSFCStrIn_t valueStr)
{
    SSF_REQUIRE(conn != NULL);
    SSF_REQUIRE(nameStr != NULL);
    SSF_REQUIRE(valueStr != NULL);

    SSF_ASSERT(SSFHTTPHdrReqAddField(conn->tx, sizeof(conn->tx), &conn->txLen, nameStr,
                                     valueStr));
}

/* --------------------------------------------------------------------------------------------- */
/* Queues an error response with a text body and Connection: close, then the connection ends.    */
/* --------------------------------------------------------------------------------------------- */
static void _SSFHTTPDRespondError(SSFHTTPDConn_t *conn, uint16_t status, SSFPortTick_t now)
{
    SSFCStrIn_t reason = SSFHTTPHdrReasonPhrase(status);
    size_t reasonLen = strlen(reason);
    char lenStr[8];

    SSF_REQUIRE(conn != NULL);
    SSF_REQUIRE((status >= 400u) && (status <= 599u));
    SSF_REQUIRE(reasonLen > 0);

    /* Body is the reason phrase and LF; head and body fit since TX_BUF_SIZE >= 256 */
    SSF_ASSERT(SSFHTTPHdrRespBegin(conn->tx, sizeof(conn->tx), &conn->txLen, status, NULL));
    if (_ssfhttpd.opts.serverNameOpt != NULL)
    { _SSFHTTPDAddField(conn, "Server", _ssfhttpd.opts.serverNameOpt); }
    _SSFHTTPDAddField(conn, "Connection", "close");
    _SSFHTTPDAddField(conn, "Content-Type", "text/plain; charset=utf-8");
    SSF_ASSERT(SSFDecUIntToStr((uint64_t)reasonLen + 1u, lenStr, sizeof(lenStr)) > 0);
    _SSFHTTPDAddField(conn, "Content-Length", lenStr);
    SSF_ASSERT(SSFHTTPHdrReqEnd(conn->tx, sizeof(conn->tx), &conn->txLen));
    SSF_ASSERT((conn->txLen + reasonLen + 1u) <= sizeof(conn->tx));
    memcpy(&conn->tx[conn->txLen], reason, reasonLen);
    conn->txLen += reasonLen;
    conn->tx[conn->txLen++] = '\n';
    conn->txOff = 0;
    conn->state = SSF_HTTPD_CONN_SEND;
    conn->deadline = now + _ssfhttpd.opts.sendIdleTimeout;
}

/* --------------------------------------------------------------------------------------------- */
/* Answers the complete request head in conn.                                                    */
/* --------------------------------------------------------------------------------------------- */
static void _SSFHTTPDOnHead(SSFHTTPDConn_t *conn, SSFPortTick_t now)
{
    uint16_t hostCount;
    const SSFHTTPHdrRequest_t *h;

    SSF_REQUIRE(conn != NULL);

    h = &conn->head;
    /* Is the major version not 1? */
    if (h->versionMajor != 1u)
    {
        /* Yes, not supported */
        _SSFHTTPDRespondError(conn, 505u, now);
        return;
    }
    /* No, HTTP/1.1 and later need exactly one Host, HTTP/1.0 at most one (RFC 9112 3.2) */
    hostCount = SSFHTTPHdrReqFieldCount(conn->rx, h, "host");
    if ((hostCount > 1u) || ((h->versionMinor >= 1u) && (hostCount == 0)))
    {
        _SSFHTTPDRespondError(conn, 400u, now);
        return;
    }
    /* No routing yet */
    _SSFHTTPDRespondError(conn, 404u, now);
}

/* --------------------------------------------------------------------------------------------- */
/* Drops complete empty lines from the start of conn's rx (RFC 9112 2.2).                        */
/* --------------------------------------------------------------------------------------------- */
static void _SSFHTTPDSkipEmptyLines(SSFHTTPDConn_t *conn)
{
    size_t i = 0;

    SSF_REQUIRE(conn != NULL);

    while (((i + 1u) < conn->rxLen) && (conn->rx[i] == '\r') && (conn->rx[i + 1u] == '\n'))
    { i += 2u; }
    if (i == 0) return;
    conn->rxLen -= i;
    memmove(conn->rx, &conn->rx[i], conn->rxLen);
}

/* --------------------------------------------------------------------------------------------- */
/* Parses conn's rx; answers an error, or the request once its head is complete.                 */
/* --------------------------------------------------------------------------------------------- */
static void _SSFHTTPDParseHead(SSFHTTPDConn_t *conn, SSFPortTick_t now)
{
    SSFHTTPHdrParse_t res;

    SSF_REQUIRE(conn != NULL);

    res = SSFHTTPHdrParseRequest(conn->rx, conn->rxLen, &conn->head);
    switch (res)
    {
    case SSF_HTTP_HDR_COMPLETE:
        _SSFHTTPDOnHead(conn, now);
        break;
    case SSF_HTTP_HDR_INCOMPLETE:
        /* Is the head larger than the buffer? */
        if (conn->rxLen == sizeof(conn->rx))
        {
            /* Yes, 414 if the request line has not ended, else 431 */
            _SSFHTTPDRespondError(conn, (conn->head.lineLen == 0) ? 414u : 431u, now);
        }
        break;
    case SSF_HTTP_HDR_MALFORMED:
        switch (conn->head.error)
        {
        case SSF_HTTP_HDR_REQ_ERR_TOO_MANY_FIELDS:
            _SSFHTTPDRespondError(conn, 431u, now);
            break;
        case SSF_HTTP_HDR_REQ_ERR_TOO_LARGE:
            _SSFHTTPDRespondError(conn, (conn->head.lineLen == 0) ? 414u : 431u, now);
            break;
        default:
            _SSFHTTPDRespondError(conn, 400u, now);
            break;
        }
        break;
    default:
        SSF_ERROR();
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Receives toward a request head in conn; true if it made progress.                             */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFHTTPDPumpReadHead(SSFHTTPDConn_t *conn, SSFPortTick_t now)
{
    SSFNetIOResult_t res;
    size_t got = 0;
    bool hasLF;

    SSF_REQUIRE(conn != NULL);
    SSF_REQUIRE(conn->rxLen < sizeof(conn->rx));

    /* Has the head taken too long? Bytes arriving do not extend it. */
    if (now >= conn->deadline)
    {
        /* Yes, close at once if nothing came, else tell the client */
        if (conn->rxLen == 0) _SSFHTTPDConnClose(conn);
        else _SSFHTTPDRespondError(conn, 408u, now);
        return true;
    }
    res = conn->transport->recv(conn->transport, &conn->rx[conn->rxLen],
                                sizeof(conn->rx) - conn->rxLen, &got);
    if ((res == SSF_NET_IO_CLOSED) || (res == SSF_NET_IO_ERROR))
    {
        _SSFHTTPDConnClose(conn);
        return true;
    }
    if ((res != SSF_NET_IO_SUCCESS) || (got == 0)) return false;
    SSF_ASSERT(got <= (sizeof(conn->rx) - conn->rxLen));

    /* Parse only when a line may have ended or the buffer is full */
    hasLF = (memchr(&conn->rx[conn->rxLen], '\n', got) != NULL);
    conn->rxLen += got;
    _SSFHTTPDSkipEmptyLines(conn);
    if (hasLF || (conn->rxLen == sizeof(conn->rx))) _SSFHTTPDParseHead(conn, now);
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Sends conn's tx, then ends the stream; true if it made progress.                              */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFHTTPDPumpSend(SSFHTTPDConn_t *conn, SSFPortTick_t now)
{
    SSFNetIOResult_t res;
    size_t sent = 0;

    SSF_REQUIRE(conn != NULL);
    SSF_REQUIRE(conn->txOff < conn->txLen);

    res = conn->transport->send(conn->transport, &conn->tx[conn->txOff],
                                conn->txLen - conn->txOff, &sent);
    if ((res == SSF_NET_IO_SUCCESS) && (sent > 0))
    {
        SSF_ASSERT(sent <= (conn->txLen - conn->txOff));
        conn->txOff += sent;
        conn->deadline = now + _ssfhttpd.opts.sendIdleTimeout;
        if (conn->txOff == conn->txLen) conn->state = SSF_HTTPD_CONN_SHUTDOWN;
        return true;
    }
    /* Did the client go away or stop taking bytes for too long? */
    if ((res == SSF_NET_IO_CLOSED) || (res == SSF_NET_IO_ERROR) || (now >= conn->deadline))
    {
        /* Yes, nothing more can be sent */
        _SSFHTTPDConnClose(conn);
        return true;
    }
    /* No, try again later */
    return false;
}

/* --------------------------------------------------------------------------------------------- */
/* Ends the stream of conn, then closes it; true if it made progress.                            */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFHTTPDPumpShutdown(SSFHTTPDConn_t *conn, SSFPortTick_t now)
{
    SSFNetIOResult_t res;

    SSF_REQUIRE(conn != NULL);

    res = conn->transport->shutdown(conn->transport);
    /* Is the stream still ending, and is there time left? */
    if (((res == SSF_NET_IO_WANT_READ) || (res == SSF_NET_IO_WANT_WRITE)) &&
        (now < conn->deadline))
    {
        /* Yes, try again later */
        return false;
    }
    /* No, done or failed */
    _SSFHTTPDConnClose(conn);
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Initializes the server module.                                                                */
/* --------------------------------------------------------------------------------------------- */
void SSFHTTPDInit(void)
{
    SSF_REQUIRE(_ssfhttpd.isInit == false);

    memset(&_ssfhttpd, 0, sizeof(_ssfhttpd));
    _ssfhttpd.isInit = true;
}

/* --------------------------------------------------------------------------------------------- */
/* Stops the server if it is running and deinitializes the module.                               */
/* --------------------------------------------------------------------------------------------- */
void SSFHTTPDDeInit(void)
{
    SSF_REQUIRE(_ssfhttpd.isInit);

    SSFHTTPDStop();
    memset(&_ssfhttpd, 0, sizeof(_ssfhttpd));
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if every listener is listening, else false with none left listening.             */
/* --------------------------------------------------------------------------------------------- */
bool SSFHTTPDStart(const SSFHTTPDOpts_t *opts)
{
    uint8_t i;

    SSF_REQUIRE(_ssfhttpd.isInit);
    SSF_REQUIRE(_ssfhttpd.isRunning == false);
    _SSFHTTPDCheckOpts(opts);

    _ssfhttpd.opts = *opts;
    for (i = 0; i < _ssfhttpd.opts.listenerCount; i++)
    {
        SSFNetListener_t *l = _ssfhttpd.opts.listeners[i];

        /* Did this listener fail to listen? */
        if (l->listen(l, &_ssfhttpd.opts.locals[i], _ssfhttpd.opts.backlog) == false)
        {
            /* Yes, undo the ones before it */
            _SSFHTTPDCloseListeners(i);
            return false;
        }
    }
    for (i = 0; i < SSF_HTTPD_CONFIG_MAX_CONNS; i++)
    { _ssfhttpd.conns[i].transport = _ssfhttpd.opts.children[i]; }
    _ssfhttpd.isRunning = true;
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Closes every connection and listener.                                                         */
/* --------------------------------------------------------------------------------------------- */
void SSFHTTPDStop(void)
{
    uint32_t i;

    SSF_REQUIRE(_ssfhttpd.isInit);

    if (_ssfhttpd.isRunning == false) return;
    for (i = 0; i < SSF_HTTPD_CONFIG_MAX_CONNS; i++)
    {
        SSFHTTPDConn_t *conn = &_ssfhttpd.conns[i];

        if (conn->state != SSF_HTTPD_CONN_FREE) _SSFHTTPDConnClose(conn);
    }
    _SSFHTTPDCloseListeners(_ssfhttpd.opts.listenerCount);
    _ssfhttpd.isRunning = false;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if more work is ready now; lowers *nextTimeoutInOutOpt to the poll interval.     */
/* --------------------------------------------------------------------------------------------- */
bool SSFHTTPDTask(SSFPortTick_t *nextTimeoutInOutOpt)
{
    bool isMore = false;
    SSFPortTick_t now;
    uint8_t i;

    SSF_REQUIRE(_ssfhttpd.isInit);

    if (_ssfhttpd.isRunning == false) return false;

    /* Each connection gets at most one I/O step per call */
    now = SSFPortGetTick64();
    for (i = 0; i < SSF_HTTPD_CONFIG_MAX_CONNS; i++)
    {
        SSFHTTPDConn_t *conn = &_ssfhttpd.conns[i];
        bool isProgress;

        switch (conn->state)
        {
        case SSF_HTTPD_CONN_FREE:
            isProgress = false;
            break;
        case SSF_HTTPD_CONN_READ_HEAD:
            isProgress = _SSFHTTPDPumpReadHead(conn, now);
            break;
        case SSF_HTTPD_CONN_SEND:
            isProgress = _SSFHTTPDPumpSend(conn, now);
            break;
        case SSF_HTTPD_CONN_SHUTDOWN:
            isProgress = _SSFHTTPDPumpShutdown(conn, now);
            break;
        default:
            SSF_ERROR();
        }
        if (isProgress) isMore = true;
    }

    /* One accept per listener per call, so one busy listener cannot starve the others */
    for (i = 0; i < _ssfhttpd.opts.listenerCount; i++)
    {
        if (_SSFHTTPDAccept(i)) isMore = true;
    }

    /* Is the next poll due sooner than the caller planned? */
    if ((nextTimeoutInOutOpt != NULL) &&
        (*nextTimeoutInOutOpt > (SSFPortTick_t)SSF_HTTPD_CONFIG_POLL_TICKS))
    {
        /* Yes, lower it */
        *nextTimeoutInOutOpt = (SSFPortTick_t)SSF_HTTPD_CONFIG_POLL_TICKS;
    }
    return isMore;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns the number of open connections.                                                       */
/* --------------------------------------------------------------------------------------------- */
uint8_t SSFHTTPDConnCount(void)
{
    uint8_t n = 0;
    uint32_t i;

    SSF_REQUIRE(_ssfhttpd.isInit);

    for (i = 0; i < SSF_HTTPD_CONFIG_MAX_CONNS; i++)
    {
        if (_ssfhttpd.conns[i].state != SSF_HTTPD_CONN_FREE) n++;
    }
    return n;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true while the server is started.                                                     */
/* --------------------------------------------------------------------------------------------- */
bool SSFHTTPDIsRunning(void)
{
    SSF_REQUIRE(_ssfhttpd.isInit);

    return _ssfhttpd.isRunning;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns the address listener index is listening at.                                           */
/* --------------------------------------------------------------------------------------------- */
void SSFHTTPDGetLocal(uint8_t index, SSFNetAddr_t *localOut)
{
    SSF_REQUIRE(_ssfhttpd.isInit);
    SSF_REQUIRE(_ssfhttpd.isRunning);
    SSF_REQUIRE(index < _ssfhttpd.opts.listenerCount);
    SSF_REQUIRE(localOut != NULL);

    *localOut = _ssfhttpd.opts.locals[index];
}
