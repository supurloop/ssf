/* --------------------------------------------------------------------------------------------- */
/* Small System Framework                                                                        */
/*                                                                                               */
/* ssfhttpd_ut.c                                                                                 */
/* Unit test for the HTTP/1.1 server module.                                                     */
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
#include <stdio.h>
#include <string.h>
#include "ssfport.h"
#include "ssf.h"
#include "ssfassert.h"
#include "ssfnet.h"
#include "ssfhttpd.h"
#include "ssfcrypt.h"
#include "ssfhttphdr.h"

#if SSF_CONFIG_HTTPD_UNIT_TEST == 1

/* --------------------------------------------------------------------------------------------- */
/* Mock listener: listen() may be told to fail and picks port 8000 + n for 0; accept() takes     */
/* one of pending connections, or returns acceptResult if that is not SUCCESS.                   */
/* --------------------------------------------------------------------------------------------- */
typedef struct
{
    SSFNetListener_t listener;       /* Must be first */
    bool isListening;
    bool isListenFail;
    uint32_t listenCount;
    uint32_t closeCount;
    uint16_t backlog;
    SSFNetAddr_t local;
    uint32_t pending;                /* Connections waiting in the backlog */
    uint32_t acceptCount;
    SSFNetIOResult_t acceptResult;
} SSFHTTPDUTListener_t;

/* How a mock child behaves once accepted */
typedef struct
{
    const uint8_t *rxData;           /* Bytes the client sends */
    size_t rxDataLen;
    size_t rxChunk;                  /* Most bytes per recv(); 0 => no limit */
    SSFNetIOResult_t rxEndResult;    /* recv() once rxData is used up */
    SSFPortTick_t rxGap;             /* recv() is WANT_READ until this long after the last */
    size_t txChunk;                  /* Most bytes per send(); 0 => no limit */
    bool isSendStall;                /* Every send() is WANT_WRITE */
    bool isSendAlternate;            /* Every other send() is WANT_WRITE */
    size_t txStallAt;                /* send() is WANT_WRITE once this many are taken; 0 => no */
    SSFPortTick_t sendGap;           /* send() is WANT_WRITE until this long after the last */
    SSFNetIOResult_t sendFailResult; /* If not SUCCESS, every send() returns it */
    uint32_t shutdownWaits;          /* WANT_WRITE results before shutdown() ends */
    SSFNetIOResult_t shutdownResult; /* shutdown()'s final result */
    bool isLingerHold;               /* After shutdown(), recv() still WANT_READ, not CLOSED */
    bool isLingerSend;               /* After shutdown(), every recv() has another byte */
} SSFHTTPDUTScript_t;

/* Bytes a child keeps of what the server sent: a 3 x TX_BUF_SIZE body sent as 1-byte chunks     */
/* (6 bytes each), then the next response                                                        */
#define SSF_HTTPD_UT_TX_CAP (32768u + (24u * SSF_HTTPD_CONFIG_TX_BUF_SIZE))

/* true for the second pass: every recv() and send() of 1 byte and every other send()      */
/* WANT_WRITE, where the test sets no size or stall of its own                             */
static bool _utIsStress;
#define SSF_HTTPD_UT_WHOLE (SIZE_MAX)        /* rxChunk/txChunk: whole, even under stress */

/* Mock child transport */
typedef struct
{
    SSFNetTransport_t transport;     /* Must be first */
    bool isOpen;
    uint32_t closeCount;
    SSFHTTPDUTScript_t script;
    SSFPortTick_t lastSend;
    SSFPortTick_t lastRecv;
    size_t rxPos;
    uint32_t recvCount;
    uint32_t sendCount;
    uint32_t shutdownCount;
    uint8_t tx[SSF_HTTPD_UT_TX_CAP];  /* Bytes the server sent */
    size_t txLen;
} SSFHTTPDUTChild_t;

static SSFHTTPDUTScript_t _utScript;   /* Copied into each child accept() adopts into */

static SSFHTTPDUTListener_t _utListeners[SSF_HTTPD_CONFIG_MAX_LISTENERS + 1u];
#define SSF_HTTPD_UT_CHILDREN (SSF_HTTPD_CONFIG_MAX_CONNS + 1u)
static SSFHTTPDUTChild_t _utChildren[SSF_HTTPD_UT_CHILDREN];
static SSFHTTPDOpts_t _utOpts;
static uint32_t _utHandled;

/* --------------------------------------------------------------------------------------------- */
/* Mock listen().                                                                                */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFHTTPDUTListen(SSFNetListener_t *l, SSFNetAddr_t *localInOut, uint16_t backlog)
{
    SSFHTTPDUTListener_t *ul = (SSFHTTPDUTListener_t *)l;

    SSF_REQUIRE(l != NULL);
    SSF_REQUIRE(localInOut != NULL);

    ul->listenCount++;
    if (ul->isListening || ul->isListenFail) return false;
    if (localInOut->port == 0) localInOut->port = (uint16_t)(8000u + (ul - _utListeners));
    ul->local = *localInOut;
    ul->backlog = backlog;
    ul->isListening = true;
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Mock accept().                                                                                */
/* --------------------------------------------------------------------------------------------- */
static SSFNetIOResult_t _SSFHTTPDUTAccept(SSFNetListener_t *l, SSFNetTransport_t *child,
                                          SSFNetAddr_t *peerOutOpt)
{
    SSFHTTPDUTListener_t *ul = (SSFHTTPDUTListener_t *)l;
    SSFHTTPDUTChild_t *uc = (SSFHTTPDUTChild_t *)(void *)child;   /* child is its first member */

    SSF_REQUIRE(l != NULL);
    SSF_REQUIRE(child != NULL);
    SSF_REQUIRE(uc->isOpen == false);

    ul->acceptCount++;
    if (ul->isListening == false) return SSF_NET_IO_ERROR;
    if (ul->acceptResult != SSF_NET_IO_SUCCESS) return ul->acceptResult;
    if (ul->pending == 0) return SSF_NET_IO_WANT_READ;
    ul->pending--;
    uc->isOpen = true;
    uc->script = _utScript;
    uc->rxPos = 0;
    uc->txLen = 0;
    uc->recvCount = 0;
    uc->sendCount = 0;
    uc->shutdownCount = 0;
    uc->lastSend = SSFPortGetTick64();
    uc->lastRecv = uc->lastSend;
    if (peerOutOpt != NULL)
    {
        memset(peerOutOpt, 0, sizeof(*peerOutOpt));
        peerOutOpt->ip[0] = 10u;
        peerOutOpt->port = (uint16_t)(40000u + ul->acceptCount);
    }
    return SSF_NET_IO_SUCCESS;
}

/* --------------------------------------------------------------------------------------------- */
/* Mock child recv().                                                                            */
/* --------------------------------------------------------------------------------------------- */
static SSFNetIOResult_t _SSFHTTPDUTRecv(SSFNetTransport_t *t, uint8_t *bufOut, size_t bufSize,
                                        size_t *gotOut)
{
    SSFHTTPDUTChild_t *uc = (SSFHTTPDUTChild_t *)(void *)t;   /* t is its first member */
    size_t n;

    SSF_REQUIRE(t != NULL);
    SSF_REQUIRE(bufOut != NULL);
    SSF_REQUIRE(bufSize > 0);
    SSF_REQUIRE(gotOut != NULL);
    SSF_REQUIRE(uc->isOpen);

    uc->recvCount++;
    *gotOut = 0;
    n = uc->script.rxDataLen - uc->rxPos;
    if ((n == 0) && (uc->shutdownCount > 0) && uc->script.isLingerSend)
    {
        bufOut[0] = 'x';
        *gotOut = 1u;
        return SSF_NET_IO_SUCCESS;
    }
    if ((n == 0) && (uc->shutdownCount > 0) && (uc->script.isLingerHold == false))
    { return SSF_NET_IO_CLOSED; }                  /* The client sees FIN and closes */
    if (n == 0) return uc->script.rxEndResult;
    if ((SSFPortGetTick64() - uc->lastRecv) < uc->script.rxGap) return SSF_NET_IO_WANT_READ;
    uc->lastRecv = SSFPortGetTick64();
    if ((uc->script.rxChunk != 0) && (n > uc->script.rxChunk)) n = uc->script.rxChunk;
    if (_utIsStress && (uc->script.rxChunk == 0)) n = 1u;
    if (n > bufSize) n = bufSize;
    memcpy(bufOut, &uc->script.rxData[uc->rxPos], n);
    uc->rxPos += n;
    *gotOut = n;
    return SSF_NET_IO_SUCCESS;
}

/* --------------------------------------------------------------------------------------------- */
/* Mock child send().                                                                            */
/* --------------------------------------------------------------------------------------------- */
static SSFNetIOResult_t _SSFHTTPDUTSend(SSFNetTransport_t *t, const uint8_t *buf, size_t bufLen,
                                        size_t *sentOut)
{
    SSFHTTPDUTChild_t *uc = (SSFHTTPDUTChild_t *)(void *)t;   /* t is its first member */
    size_t n = bufLen;

    SSF_REQUIRE(t != NULL);
    SSF_REQUIRE(buf != NULL);
    SSF_REQUIRE(bufLen > 0);
    SSF_REQUIRE(sentOut != NULL);
    SSF_REQUIRE(uc->isOpen);
    SSF_REQUIRE(uc->shutdownCount == 0);

    uc->sendCount++;
    *sentOut = 0;
    if (uc->script.sendFailResult != SSF_NET_IO_SUCCESS) return uc->script.sendFailResult;
    if (uc->script.isSendStall) return SSF_NET_IO_WANT_WRITE;
    if ((uc->script.txStallAt != 0) && (uc->txLen >= uc->script.txStallAt))
    { return SSF_NET_IO_WANT_WRITE; }
    if (uc->script.isSendAlternate && ((uc->sendCount & 1u) == 1u)) return SSF_NET_IO_WANT_WRITE;
    if (_utIsStress && (uc->script.txChunk == 0) && (uc->script.txStallAt == 0) &&
        (uc->script.sendGap == 0) && ((uc->sendCount & 1u) == 1u))
    { return SSF_NET_IO_WANT_WRITE; }
    if ((SSFPortGetTick64() - uc->lastSend) < uc->script.sendGap) return SSF_NET_IO_WANT_WRITE;
    uc->lastSend = SSFPortGetTick64();
    if ((uc->script.txChunk != 0) && (n > uc->script.txChunk)) n = uc->script.txChunk;
    if (_utIsStress && (uc->script.txChunk == 0) && (uc->script.txStallAt == 0) &&
        (uc->script.sendGap == 0)) n = 1u;
    SSF_ASSERT((uc->txLen + n) <= sizeof(uc->tx));
    memcpy(&uc->tx[uc->txLen], buf, n);
    uc->txLen += n;
    *sentOut = n;
    return SSF_NET_IO_SUCCESS;
}

/* --------------------------------------------------------------------------------------------- */
/* Mock child shutdown().                                                                        */
/* --------------------------------------------------------------------------------------------- */
static SSFNetIOResult_t _SSFHTTPDUTShutdown(SSFNetTransport_t *t)
{
    SSFHTTPDUTChild_t *uc = (SSFHTTPDUTChild_t *)(void *)t;   /* t is its first member */

    SSF_REQUIRE(t != NULL);
    SSF_REQUIRE(uc->isOpen);

    uc->shutdownCount++;
    if (uc->shutdownCount <= uc->script.shutdownWaits) return SSF_NET_IO_WANT_WRITE;
    return uc->script.shutdownResult;
}

/* --------------------------------------------------------------------------------------------- */
/* Mock child close().                                                                           */
/* --------------------------------------------------------------------------------------------- */
static void _SSFHTTPDUTChildClose(SSFNetTransport_t *t)
{
    SSFHTTPDUTChild_t *uc = (SSFHTTPDUTChild_t *)(void *)t;   /* t is its first member */

    SSF_REQUIRE(t != NULL);

    uc->closeCount++;
    uc->isOpen = false;
}

/* --------------------------------------------------------------------------------------------- */
/* Mock listener close().                                                                        */
/* --------------------------------------------------------------------------------------------- */
static void _SSFHTTPDUTListenerClose(SSFNetListener_t *l)
{
    SSFHTTPDUTListener_t *ul = (SSFHTTPDUTListener_t *)l;

    SSF_REQUIRE(l != NULL);

    ul->closeCount++;
    ul->isListening = false;
}

/* --------------------------------------------------------------------------------------------- */
/* A handler that counts its calls.                                                              */
/* --------------------------------------------------------------------------------------------- */
static void _SSFHTTPDUTHandler(void *ctx, SSFHTTPDReq_t *req)
{
    (void)ctx;
    (void)req;
    _utHandled++;
}

/* --------------------------------------------------------------------------------------------- */
/* A body sink that takes everything.                                                            */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFHTTPDUTBodyIn(void *ctx, SSFHTTPDReq_t *req, const uint8_t *data, size_t dataLen,
                              size_t *takenOut, bool isEnd)
{
    (void)ctx;
    (void)req;
    (void)data;
    (void)isEnd;
    *takenOut = dataLen;
    return true;
}

static const SSFHTTPDRoute_t _utRoutes[] =
{
    { "GET", "/a", _SSFHTTPDUTHandler, SSF_HTTPD_BODY_NONE, 0, NULL, NULL, NULL },
    { NULL, "/b/{id}", _SSFHTTPDUTHandler, SSF_HTTPD_BODY_BUFFERED, 100u, NULL, NULL, NULL },
    { "PUT", "/c", _SSFHTTPDUTHandler, SSF_HTTPD_BODY_STREAMED, 0, NULL, _SSFHTTPDUTBodyIn, NULL }
};

/* --------------------------------------------------------------------------------------------- */
/* Resets the mocks and fills _utOpts with n valid listeners, every child and the routes.        */
/* --------------------------------------------------------------------------------------------- */
static void _SSFHTTPDUTSetup(uint8_t n)
{
    uint32_t i;

    SSF_REQUIRE((n >= 1u) && (n <= (SSF_HTTPD_CONFIG_MAX_LISTENERS + 1u)));

    memset(_utListeners, 0, sizeof(_utListeners));
    memset(_utChildren, 0, sizeof(_utChildren));
    memset(&_utScript, 0, sizeof(_utScript));
    _utScript.rxEndResult = SSF_NET_IO_WANT_READ;
    _utScript.shutdownResult = SSF_NET_IO_SUCCESS;
    memset(&_utOpts, 0, sizeof(_utOpts));
    for (i = 0; i < (sizeof(_utListeners) / sizeof(_utListeners[0])); i++)
    {
        _utListeners[i].listener.listen = _SSFHTTPDUTListen;
        _utListeners[i].listener.accept = _SSFHTTPDUTAccept;
        _utListeners[i].listener.close = _SSFHTTPDUTListenerClose;
    }
    for (i = 0; (i < n) && (i < SSF_HTTPD_CONFIG_MAX_LISTENERS); i++)
    {
        _utOpts.listeners[i] = &_utListeners[i].listener;
        _utOpts.locals[i].ip[0] = 127u;
        _utOpts.locals[i].ip[3] = 1u;
    }
    _utOpts.listenerCount = n;
    for (i = 0; i < SSF_HTTPD_UT_CHILDREN; i++)
    {
        _utChildren[i].transport.recv = _SSFHTTPDUTRecv;
        _utChildren[i].transport.send = _SSFHTTPDUTSend;
        _utChildren[i].transport.shutdown = _SSFHTTPDUTShutdown;
        _utChildren[i].transport.close = _SSFHTTPDUTChildClose;
        _utOpts.children[i] = &_utChildren[i].transport;
    }
    _utOpts.routesOpt = _utRoutes;
    _utOpts.routeCount = (uint16_t)(sizeof(_utRoutes) / sizeof(_utRoutes[0]));
    _utOpts.headTimeout = SSF_TICKS_PER_SEC;
    _utOpts.bodyIdleTimeout = SSF_TICKS_PER_SEC;
    _utOpts.sendIdleTimeout = SSF_TICKS_PER_SEC;
    _utOpts.keepAliveIdle = 0;                      /* Tests that keep connections set it */
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if no mock listener is listening.                                                */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFHTTPDUTNoneListening(void)
{
    uint32_t i;

    for (i = 0; i < (sizeof(_utListeners) / sizeof(_utListeners[0])); i++)
    { if (_utListeners[i].isListening) return false; }
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns the number of open mock children.                                                     */
/* --------------------------------------------------------------------------------------------- */
static uint32_t _SSFHTTPDUTOpenChildren(void)
{
    uint32_t i;
    uint32_t n = 0;

    for (i = 0; i < SSF_HTTPD_UT_CHILDREN; i++) { if (_utChildren[i].isOpen) n++; }
    return n;
}

/* --------------------------------------------------------------------------------------------- */
/* Checks that Start() with _utOpts asserts, leaving nothing listening.                          */
/* --------------------------------------------------------------------------------------------- */
static void _SSFHTTPDUTStartAsserts(void)
{
    SSF_ASSERT_TEST(SSFHTTPDStart(&_utOpts));
    SSF_ASSERT(SSFHTTPDIsRunning() == false);
    SSF_ASSERT(_SSFHTTPDUTNoneListening());
}

#if SSF_HTTPD_CONFIG_ENABLE_STATIC == 0
/* --------------------------------------------------------------------------------------------- */
/* An authFn that accepts everything.                                                            */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFHTTPDUTAuthFnAny(void *ctx, SSFHTTPDReq_t *req)
{
    (void)ctx;
    (void)req;
    return true;
}
#endif

/* --------------------------------------------------------------------------------------------- */
/* Tests Init, DeInit, Start, Stop and option checks.                                            */
/* --------------------------------------------------------------------------------------------- */
static void _SSFHTTPDUTLifecycle(void)
{
    static SSFHTTPDRoute_t bad[1];
    SSFNetAddr_t local;
    uint32_t i;

    /* Not initialized */
    _SSFHTTPDUTSetup(1u);
    SSF_ASSERT_TEST(SSFHTTPDStart(&_utOpts));
    SSF_ASSERT_TEST(SSFHTTPDStop());
    SSF_ASSERT_TEST(SSFHTTPDIsRunning());
    SSF_ASSERT_TEST(SSFHTTPDDeInit());

    SSFHTTPDInit();
    SSF_ASSERT_TEST(SSFHTTPDInit());
    SSF_ASSERT(SSFHTTPDIsRunning() == false);
    SSF_ASSERT_TEST(SSFHTTPDGetLocal(0, &local));               /* Not running */
    SSFHTTPDStop();                                               /* Harmless when stopped */

    /* Start listens on every listener with its address and the backlog; Stop closes them */
    _SSFHTTPDUTSetup(SSF_HTTPD_CONFIG_MAX_LISTENERS);
    _utOpts.backlog = 7u;
    _utOpts.locals[0].port = 80u;
    SSF_ASSERT(SSFHTTPDStart(&_utOpts));
    SSF_ASSERT(SSFHTTPDIsRunning());
    for (i = 0; i < SSF_HTTPD_CONFIG_MAX_LISTENERS; i++)
    {
        SSF_ASSERT(_utListeners[i].isListening);
        SSF_ASSERT(_utListeners[i].listenCount == 1u);
        SSF_ASSERT(_utListeners[i].backlog == 7u);
        SSF_ASSERT((_utListeners[i].local.ip[0] == 127u) && (_utListeners[i].local.ip[3] == 1u));
        SSFHTTPDGetLocal((uint8_t)i, &local);
        SSF_ASSERT(local.port == ((i == 0) ? 80u : (8000u + i)));  /* Port 0 is reported back */
        SSF_ASSERT(memcmp(local.ip, _utOpts.locals[i].ip, sizeof(local.ip)) == 0);
    }
    SSF_ASSERT(_utOpts.locals[SSF_HTTPD_CONFIG_MAX_LISTENERS - 1u].port ==
               ((SSF_HTTPD_CONFIG_MAX_LISTENERS > 1u) ? 0 : 80u));    /* The app's copy is kept */
    SSF_ASSERT_TEST(SSFHTTPDGetLocal(SSF_HTTPD_CONFIG_MAX_LISTENERS, &local));
    SSF_ASSERT_TEST(SSFHTTPDGetLocal(0, NULL));
    SSF_ASSERT_TEST(SSFHTTPDStart(&_utOpts));                    /* Already running */
    SSFHTTPDStop();
    SSF_ASSERT(SSFHTTPDIsRunning() == false);
    SSF_ASSERT(_SSFHTTPDUTNoneListening());
    for (i = 0; i < SSF_HTTPD_CONFIG_MAX_LISTENERS; i++)
    { SSF_ASSERT(_utListeners[i].closeCount == 1u); }

    /* A listener that fails: false, and the ones already listening are closed */
    _SSFHTTPDUTSetup(SSF_HTTPD_CONFIG_MAX_LISTENERS);
    _utListeners[SSF_HTTPD_CONFIG_MAX_LISTENERS - 1u].isListenFail = true;
    SSF_ASSERT(SSFHTTPDStart(&_utOpts) == false);
    SSF_ASSERT(SSFHTTPDIsRunning() == false);
    SSF_ASSERT(_SSFHTTPDUTNoneListening());
    _utListeners[SSF_HTTPD_CONFIG_MAX_LISTENERS - 1u].isListenFail = false;
    SSF_ASSERT(SSFHTTPDStart(&_utOpts));                         /* Works once it can listen */
    SSFHTTPDStop();

    /* No routes is allowed: everything goes to the fallback, or 404 */
    _SSFHTTPDUTSetup(1u);
    _utOpts.routesOpt = NULL;
    _utOpts.routeCount = 0;
    _utOpts.fallbackFnOpt = _SSFHTTPDUTHandler;
    _utOpts.keepAliveIdle = 0;
    _utOpts.maxRequestsPerConn = 1u;
    SSF_ASSERT(SSFHTTPDStart(&_utOpts));
    SSFHTTPDStop();

    /* Option contract violations assert and start nothing */
    SSF_ASSERT_TEST(SSFHTTPDStart(NULL));
    _SSFHTTPDUTSetup(1u); _utOpts.listenerCount = 0; _SSFHTTPDUTStartAsserts();
    _SSFHTTPDUTSetup(SSF_HTTPD_CONFIG_MAX_LISTENERS + 1u); _SSFHTTPDUTStartAsserts();
    _SSFHTTPDUTSetup(1u); _utOpts.listeners[0] = NULL; _SSFHTTPDUTStartAsserts();
    _SSFHTTPDUTSetup(1u); _utOpts.children[SSF_HTTPD_CONFIG_MAX_CONNS - 1u] = NULL;
    _SSFHTTPDUTStartAsserts();
    _SSFHTTPDUTSetup(1u); _utOpts.children[SSF_HTTPD_CONFIG_MAX_CONNS] = NULL;   /* Spare */
    _SSFHTTPDUTStartAsserts();
    _SSFHTTPDUTSetup(1u); _utOpts.children[SSF_HTTPD_CONFIG_MAX_CONNS] = _utOpts.children[0];
    _SSFHTTPDUTStartAsserts();
    _SSFHTTPDUTSetup(1u); _utOpts.headTimeout = 0; _SSFHTTPDUTStartAsserts();
    _SSFHTTPDUTSetup(1u); _utOpts.bodyIdleTimeout = 0; _SSFHTTPDUTStartAsserts();
    _SSFHTTPDUTSetup(1u); _utOpts.sendIdleTimeout = 0; _SSFHTTPDUTStartAsserts();
#if SSF_HTTPD_CONFIG_ENABLE_SSE == 0
    _SSFHTTPDUTSetup(1u); _utOpts.sseKeepAlive = 1u; _SSFHTTPDUTStartAsserts();
#endif
#if SSF_HTTPD_CONFIG_ENABLE_STATIC == 0
    {
        static const SSFHTTPDStatic_t file = { "/", "text/plain", NULL, 0, false, NULL, NULL,
                                               false };

        _SSFHTTPDUTSetup(1u); _utOpts.staticOpt = &file; _utOpts.staticCount = 1u;
        _SSFHTTPDUTStartAsserts();
        _SSFHTTPDUTSetup(1u); _utOpts.staticCount = 1u; _SSFHTTPDUTStartAsserts();
        _SSFHTTPDUTSetup(1u); _utOpts.staticAuthFnOpt = _SSFHTTPDUTAuthFnAny;
        _SSFHTTPDUTStartAsserts();
    }
#endif
    _SSFHTTPDUTSetup(1u); _utOpts.routesOpt = NULL; _SSFHTTPDUTStartAsserts();
    _SSFHTTPDUTSetup(1u); _utOpts.serverNameOpt = ""; _SSFHTTPDUTStartAsserts();
    _SSFHTTPDUTSetup(1u); _utOpts.serverNameOpt = " a"; _SSFHTTPDUTStartAsserts();
    _SSFHTTPDUTSetup(1u); _utOpts.serverNameOpt = "a "; _SSFHTTPDUTStartAsserts();
    _SSFHTTPDUTSetup(1u); _utOpts.serverNameOpt = "a\r\nX: y"; _SSFHTTPDUTStartAsserts();
    _SSFHTTPDUTSetup(1u); _utOpts.serverNameOpt = "a\x7f"; _SSFHTTPDUTStartAsserts();
    _SSFHTTPDUTSetup(1u);
    _utOpts.serverNameOpt = "0123456789012345678901234567890123456789012345678901234567890123x";
    _SSFHTTPDUTStartAsserts();
    _utOpts.serverNameOpt = "0123456789012345678901234567890123456789012345678901234567890123";
    SSF_ASSERT(SSFHTTPDStart(&_utOpts));                          /* 64 is the most */
    SSFHTTPDStop();
    if (SSF_HTTPD_CONFIG_MAX_LISTENERS > 1u)
    {
        _SSFHTTPDUTSetup(2u); _utOpts.listeners[1] = _utOpts.listeners[0];
        _SSFHTTPDUTStartAsserts();
    }
    if (SSF_HTTPD_CONFIG_MAX_CONNS > 1u)
    {
        _SSFHTTPDUTSetup(1u); _utOpts.children[1] = _utOpts.children[0];
        _SSFHTTPDUTStartAsserts();
    }

    /* Route contract violations */
    _SSFHTTPDUTSetup(1u); _utOpts.routesOpt = bad; _utOpts.routeCount = 1u;
    bad[0] = _utRoutes[0]; bad[0].handler = NULL; _SSFHTTPDUTStartAsserts();
    bad[0] = _utRoutes[0]; bad[0].pattern = NULL; _SSFHTTPDUTStartAsserts();
    bad[0] = _utRoutes[0]; bad[0].pattern = "a"; _SSFHTTPDUTStartAsserts();
    bad[0] = _utRoutes[0]; bad[0].pattern = ""; _SSFHTTPDUTStartAsserts();
    bad[0] = _utRoutes[0]; bad[0].methodOpt = ""; _SSFHTTPDUTStartAsserts();
    bad[0] = _utRoutes[0]; bad[0].methodOpt = "G T"; _SSFHTTPDUTStartAsserts();
    bad[0] = _utRoutes[0]; bad[0].methodOpt = "G:"; _SSFHTTPDUTStartAsserts();
    bad[0] = _utRoutes[0]; bad[0].methodOpt = "CONNECT"; _SSFHTTPDUTStartAsserts();
    bad[0] = _utRoutes[0];
    bad[0].pattern = (SSF_HTTPD_CONFIG_MAX_ROUTE_PARAMS == 1u) ? "/{a}/{b}" :
                     (SSF_HTTPD_CONFIG_MAX_ROUTE_PARAMS == 2u) ? "/{a}/{b}/{c}" :
                     (SSF_HTTPD_CONFIG_MAX_ROUTE_PARAMS == 3u) ? "/{a}/{b}/{c}/{d}" :
                     "/{a}/{b}/{c}/{d}/{e}";
    if (SSF_HTTPD_CONFIG_MAX_ROUTE_PARAMS <= 4u) _SSFHTTPDUTStartAsserts();
    bad[0] = _utRoutes[0]; bad[0].bodyMode = SSF_HTTPD_BODY_MAX; _SSFHTTPDUTStartAsserts();
    bad[0] = _utRoutes[0]; bad[0].bodyMode = SSF_HTTPD_BODY_MIN; _SSFHTTPDUTStartAsserts();
    bad[0] = _utRoutes[2]; bad[0].bodyInFnOpt = NULL; _SSFHTTPDUTStartAsserts();
    bad[0] = _utRoutes[1]; bad[0].bodyInFnOpt = _SSFHTTPDUTBodyIn; _SSFHTTPDUTStartAsserts();
    {
        /* Methods whose Allow list would not fit SSF_HTTPD_ALLOW_MAX_LEN */
        static SSFHTTPDRoute_t many[12];
        static const char *names[12] =
        { "METHOD00A", "METHOD01A", "METHOD02A", "METHOD03A", "METHOD04A", "METHOD05A",
          "METHOD06A", "METHOD07A", "METHOD08A", "METHOD09A", "METHOD10A", "METHOD11A" };

        for (i = 0; i < 12u; i++) { many[i] = _utRoutes[0]; many[i].methodOpt = names[i]; }
        _utOpts.routesOpt = many;
        _utOpts.routeCount = 12u;                   /* 12 * 11 + "OPTIONS" > 128 */
        _SSFHTTPDUTStartAsserts();
        _utOpts.routeCount = 10u;                   /* 10 * 11 + "OPTIONS" fits */
        SSF_ASSERT(SSFHTTPDStart(&_utOpts));
        SSFHTTPDStop();
        many[9].methodOpt = names[0];               /* Repeats count once */
        _utOpts.routeCount = 12u;
        many[10].methodOpt = names[1];
        many[11].methodOpt = names[2];
        SSF_ASSERT(SSFHTTPDStart(&_utOpts));
        SSFHTTPDStop();
        _utOpts.routesOpt = bad;
        _utOpts.routeCount = 1u;
    }
    bad[0] = _utRoutes[2];
    SSF_ASSERT(SSFHTTPDStart(&_utOpts));
    SSFHTTPDStop();

    /* DeInit stops a running server; Init again works */
    _SSFHTTPDUTSetup(1u);
    SSF_ASSERT(SSFHTTPDStart(&_utOpts));
    SSFHTTPDDeInit();
    SSF_ASSERT(_SSFHTTPDUTNoneListening());
    SSF_ASSERT_TEST(SSFHTTPDIsRunning());
    SSFHTTPDInit();
    SSF_ASSERT(SSFHTTPDStart(&_utOpts));
    SSFHTTPDDeInit();
    SSF_ASSERT(_utHandled == 0);
}

#if SSF_HTTPD_CONFIG_ENABLE_HEAP == 1
/* --------------------------------------------------------------------------------------------- */
/* Tests that the slots are on the heap from the first Start() until DeInit().                   */
/* --------------------------------------------------------------------------------------------- */
static void _SSFHTTPDUTHeap(void)
{
    uint32_t allocs = _ssfhttpdAllocCountForTest;
    uint32_t frees = _ssfhttpdFreeCountForTest;

    SSF_ASSERT(allocs == frees);

    /* Nothing is allocated before Start(), and the calls allowed then need no slots */
    _SSFHTTPDUTSetup(1u);
    SSFHTTPDInit();
    SSF_ASSERT(_ssfhttpdAllocCountForTest == allocs);
    SSF_ASSERT(SSFHTTPDConnCount() == 0);
    SSF_ASSERT(SSFHTTPDIsReqLive(SSF_HTTPD_REQ_ID_NONE) == false);
    SSF_ASSERT(SSFHTTPDIsReqLive(1ul << 8) == false);
#if SSF_HTTPD_CONFIG_ENABLE_SSE == 1
    SSF_ASSERT(SSFHTTPDSSESend(1ul << 8, NULL, NULL, NULL, 0) == false);
    SSF_ASSERT(SSFHTTPDSSEEnd(1ul << 8) == false);
#endif
    SSF_ASSERT(SSFHTTPDTask(NULL) == false);
    SSFHTTPDStop();
    SSFHTTPDDeInit();
    SSF_ASSERT((_ssfhttpdAllocCountForTest == allocs) && (_ssfhttpdFreeCountForTest == frees));

    /* No memory: Start() fails with nothing listening, and a later Start() works */
    SSFHTTPDInit();
    _ssfhttpdAllocFailForTest = true;
    SSF_ASSERT(SSFHTTPDStart(&_utOpts) == false);
    SSF_ASSERT(_ssfhttpdAllocFailForTest == false);
    SSF_ASSERT(SSFHTTPDIsRunning() == false);
    SSF_ASSERT(_SSFHTTPDUTNoneListening());
    SSF_ASSERT(SSFHTTPDConnCount() == 0);
    SSF_ASSERT(SSFHTTPDStart(&_utOpts));
    SSF_ASSERT(_ssfhttpdAllocCountForTest == (allocs + 1u));

    /* The block stays across Stop() and Start(), and only DeInit() frees it */
    SSFHTTPDStop();
    SSF_ASSERT(SSFHTTPDConnCount() == 0);
    SSF_ASSERT(_ssfhttpdFreeCountForTest == frees);
    SSF_ASSERT(SSFHTTPDStart(&_utOpts));
    SSF_ASSERT(_ssfhttpdAllocCountForTest == (allocs + 1u));
    SSFHTTPDDeInit();
    SSF_ASSERT(_ssfhttpdFreeCountForTest == (frees + 1u));

    /* DeInit() after a failed Start() frees nothing */
    SSFHTTPDInit();
    _ssfhttpdAllocFailForTest = true;
    SSF_ASSERT(SSFHTTPDStart(&_utOpts) == false);
    SSFHTTPDDeInit();
    SSF_ASSERT(_ssfhttpdAllocCountForTest == (allocs + 1u));
    SSF_ASSERT(_ssfhttpdFreeCountForTest == (frees + 1u));
}
#endif /* SSF_HTTPD_CONFIG_ENABLE_HEAP */

/* --------------------------------------------------------------------------------------------- */
/* Tests Task() admission: one accept per listener per call, and none while every slot is busy.  */
/* --------------------------------------------------------------------------------------------- */
static void _SSFHTTPDUTAdmission(void)
{
    SSFPortTick_t next;
    uint32_t i;
    uint8_t last = (uint8_t)(SSF_HTTPD_CONFIG_MAX_LISTENERS - 1u);

    /* Not initialized; not running */
    SSF_ASSERT_TEST(SSFHTTPDTask(NULL));
    SSF_ASSERT_TEST(SSFHTTPDConnCount());
    SSFHTTPDInit();
    next = 12345u;
    SSF_ASSERT(SSFHTTPDTask(&next) == false);
    SSF_ASSERT(next == 12345u);                                   /* Nothing to poll */
    SSF_ASSERT(SSFHTTPDConnCount() == 0);

    /* Nothing pending: no work, but the listeners must be polled again soon */
    _SSFHTTPDUTSetup(SSF_HTTPD_CONFIG_MAX_LISTENERS);
    SSF_ASSERT(SSFHTTPDStart(&_utOpts));
    next = SSF_TICKS_PER_SEC * 60u;
    SSF_ASSERT(SSFHTTPDTask(&next) == false);
    SSF_ASSERT(next == SSF_HTTPD_CONFIG_POLL_TICKS);
    next = 0;
    SSF_ASSERT(SSFHTTPDTask(&next) == false);
    SSF_ASSERT(next == 0);                                        /* Never raised */
    SSF_ASSERT(SSFHTTPDTask(NULL) == false);
    for (i = 0; i < SSF_HTTPD_CONFIG_MAX_LISTENERS; i++)
    { SSF_ASSERT(_utListeners[i].acceptCount == 3u); }
    SSF_ASSERT(SSFHTTPDConnCount() == 0);

    /* One accept per listener per Task */
    if (SSF_HTTPD_CONFIG_MAX_CONNS > SSF_HTTPD_CONFIG_MAX_LISTENERS)
    {
        for (i = 0; i < SSF_HTTPD_CONFIG_MAX_LISTENERS; i++) _utListeners[i].pending = 1u;
        _utListeners[last].pending = 2u;
        SSF_ASSERT(SSFHTTPDTask(NULL));
        SSF_ASSERT(SSFHTTPDConnCount() == SSF_HTTPD_CONFIG_MAX_LISTENERS);
        SSF_ASSERT(_SSFHTTPDUTOpenChildren() == SSF_HTTPD_CONFIG_MAX_LISTENERS);
        SSF_ASSERT(_utListeners[last].pending == 1u);
        SSF_ASSERT(SSFHTTPDTask(NULL));
        SSF_ASSERT(SSFHTTPDConnCount() == (SSF_HTTPD_CONFIG_MAX_LISTENERS + 1u));
        SSF_ASSERT(_utListeners[last].pending == 0);
        SSF_ASSERT(SSFHTTPDTask(NULL) == false);
    }

    /* Accept failures use no slot, and the other listeners still get their turn */
    if (SSF_HTTPD_CONFIG_MAX_LISTENERS > 1u)
    {
        SSFNetIOResult_t fails[] = { SSF_NET_IO_ERROR, SSF_NET_IO_CLOSED, SSF_NET_IO_WANT_WRITE };

        for (i = 0; i < (sizeof(fails) / sizeof(fails[0])); i++)
        {
            uint8_t before = SSFHTTPDConnCount();

            if ((before + 1u) >= SSF_HTTPD_CONFIG_MAX_CONNS) break;
            _utListeners[0].acceptResult = fails[i];
            _utListeners[0].pending = 1u;
            _utListeners[last].pending = 1u;
            SSF_ASSERT(SSFHTTPDTask(NULL));
            SSF_ASSERT(SSFHTTPDConnCount() == (before + 1u));
            SSF_ASSERT(_utListeners[0].pending == 1u);
            SSF_ASSERT(_SSFHTTPDUTOpenChildren() == SSFHTTPDConnCount());
            _utListeners[0].acceptResult = SSF_NET_IO_SUCCESS;
            _utListeners[0].pending = 0;
        }
    }

    /* Every slot busy: accept() is not called, so new connections wait in the backlog */
    _utListeners[0].pending = SSF_HTTPD_CONFIG_MAX_CONNS + 2u;
    for (i = 0; i < (SSF_HTTPD_CONFIG_MAX_CONNS * 2u); i++) (void)SSFHTTPDTask(NULL);
    SSF_ASSERT(SSFHTTPDConnCount() == SSF_HTTPD_CONFIG_MAX_CONNS);
    SSF_ASSERT(_SSFHTTPDUTOpenChildren() == SSF_HTTPD_CONFIG_MAX_CONNS);
    for (i = 0; i < SSF_HTTPD_CONFIG_MAX_LISTENERS; i++) _utListeners[i].acceptCount = 0;
    next = SSF_TICKS_PER_SEC;
    SSF_ASSERT(SSFHTTPDTask(&next) == false);
    SSF_ASSERT(next == SSF_HTTPD_CONFIG_POLL_TICKS);
    for (i = 0; i < SSF_HTTPD_CONFIG_MAX_LISTENERS; i++)
    { SSF_ASSERT(_utListeners[i].acceptCount == 0); }
    SSF_ASSERT(_utListeners[0].pending > 0);

    /* Stop closes every connection; a new Start reuses the children */
    SSFHTTPDStop();
    SSF_ASSERT(SSFHTTPDConnCount() == 0);
    SSF_ASSERT(_SSFHTTPDUTOpenChildren() == 0);
    for (i = 0; i < SSF_HTTPD_CONFIG_MAX_CONNS; i++)
    { SSF_ASSERT(_utChildren[i].closeCount == 1u); }
    SSF_ASSERT(SSFHTTPDTask(NULL) == false);
    _SSFHTTPDUTSetup(1u);
    _utListeners[0].pending = SSF_HTTPD_CONFIG_MAX_CONNS;
    SSF_ASSERT(SSFHTTPDStart(&_utOpts));
    for (i = 0; i < SSF_HTTPD_CONFIG_MAX_CONNS; i++) SSF_ASSERT(SSFHTTPDTask(NULL));
    SSF_ASSERT(SSFHTTPDConnCount() == SSF_HTTPD_CONFIG_MAX_CONNS);

    /* DeInit closes them too */
    SSFHTTPDDeInit();
    SSF_ASSERT(_SSFHTTPDUTOpenChildren() == 0);
    SSF_ASSERT(_SSFHTTPDUTNoneListening());
}

/* The linger time in ms, for _SSFHTTPDUTRun() (which takes ms, not ticks) */
#define SSF_HTTPD_UT_LINGER_MS \
    ((uint32_t)((SSF_HTTPD_CONFIG_LINGER_TICKS * 1000ull) / SSF_TICKS_PER_SEC))

/* --------------------------------------------------------------------------------------------- */
/* Runs Task() until no connection is open or ms milliseconds pass; returns the last child used. */
/* --------------------------------------------------------------------------------------------- */
static SSFHTTPDUTChild_t *_SSFHTTPDUTRun(uint32_t ms)
{
    SSFPortTick_t end = SSFPortGetTick64() + ((SSF_TICKS_PER_SEC * ms) / 1000u);
    uint32_t i;

    do
    {
        (void)SSFHTTPDTask(NULL);
    } while ((SSFHTTPDConnCount() > 0) && (SSFPortGetTick64() < end));
    for (i = 0; i < SSF_HTTPD_UT_CHILDREN; i++)
    {
        if ((_utChildren[i].isOpen) || (_utChildren[i].closeCount > 0)) return &_utChildren[i];
    }
    return NULL;
}

/* --------------------------------------------------------------------------------------------- */
/* Starts the server with _utOpts, with one client pending that will send data.                  */
/* --------------------------------------------------------------------------------------------- */
static void _SSFHTTPDUTOpen(const char *data, size_t dataLen)
{
    _utScript.rxData = (const uint8_t *)data;
    _utScript.rxDataLen = dataLen;
    _utListeners[0].pending = 1u;
    SSFHTTPDInit();
    SSF_ASSERT(SSFHTTPDStart(&_utOpts));
}

/* --------------------------------------------------------------------------------------------- */
/* Checks that the child got one whole response with status, Connection: close, then closed.     */
/* --------------------------------------------------------------------------------------------- */
static void _SSFHTTPDUTExpectClosed(const SSFHTTPDUTChild_t *uc, uint16_t status)
{
    SSFHTTPHdrResponse_t resp;
    uint64_t bodyLen;
    const uint8_t *v;
    size_t vLen;
    uint16_t index = 0;
    SSFCStrIn_t reason = SSFHTTPHdrReasonPhrase(status);

    SSF_ASSERT(uc != NULL);
    SSF_ASSERT(uc->isOpen == false);
    SSF_ASSERT(uc->closeCount == 1u);
    SSF_ASSERT(uc->shutdownCount >= 1u);
    SSF_ASSERT(SSFHTTPHdrParseResponse(uc->tx, uc->txLen, &resp) == SSF_HTTP_HDR_COMPLETE);
    SSF_ASSERT(resp.status == status);
    SSF_ASSERT((resp.versionMajor == 1u) && (resp.versionMinor == 1u));
    /* The status line's reason phrase is the standard one (RFC 9112 4) */
    SSF_ASSERT((resp.reasonLen == strlen(reason)) &&
               (memcmp(&uc->tx[resp.reasonOff], reason, resp.reasonLen) == 0));
    SSF_ASSERT(SSFHTTPHdrFieldIsOnly(uc->tx, &resp, "connection", "close", true));
    SSF_ASSERT(SSFHTTPHdrFieldIsOnly(uc->tx, &resp, "content-type",
                                     "text/plain; charset=utf-8", false));
    SSF_ASSERT(SSFHTTPHdrContentLength(uc->tx, &resp, &bodyLen) == SSF_HTTP_HDR_CL_VALID);
    SSF_ASSERT((resp.headLen + bodyLen) == uc->txLen);
    SSF_ASSERT(bodyLen == (strlen(reason) + 1u));
    SSF_ASSERT(memcmp(&uc->tx[resp.headLen], reason, (size_t)bodyLen - 1u) == 0);
    SSF_ASSERT(uc->tx[uc->txLen - 1u] == '\n');
    if (_utOpts.serverNameOpt == NULL)
    { SSF_ASSERT(SSFHTTPHdrFieldCount(uc->tx, &resp, "server") == 0); }
    else
    {
        SSF_ASSERT(SSFHTTPHdrFindField(uc->tx, &resp, "server", &index, &v, &vLen));
        SSF_ASSERT((vLen == strlen(_utOpts.serverNameOpt)) &&
                   (memcmp(v, _utOpts.serverNameOpt, vLen) == 0));
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Sends data in chunks of chunk bytes (0 => all), expects status and close, cleans up.          */
/* --------------------------------------------------------------------------------------------- */
static void _SSFHTTPDUTHead(const char *data, size_t dataLen, size_t chunk, uint16_t status)
{
    _SSFHTTPDUTSetup(1u);
    _utScript.rxChunk = chunk;
    _SSFHTTPDUTOpen(data, dataLen);
    _SSFHTTPDUTExpectClosed(_SSFHTTPDUTRun(2000u), status);
    SSFHTTPDDeInit();
}

#define SSF_HTTPD_UT_HEAD(s, status) _SSFHTTPDUTHead((s), sizeof(s) - 1u, 0, (status))

/* --------------------------------------------------------------------------------------------- */
/* Fills buf with a request line whose target makes it lineLen bytes, and fields as given.       */
/* --------------------------------------------------------------------------------------------- */
static size_t _SSFHTTPDUTBig(char *buf, size_t bufSize, size_t targetLen, size_t fieldLen,
                             uint32_t fieldCount)
{
    size_t n = 0;
    uint32_t i;

    SSF_REQUIRE(bufSize > (targetLen + 64u + ((fieldLen + 16u) * fieldCount)));

    memcpy(&buf[n], "GET /", 5u); n += 5u;
    memset(&buf[n], 'z', targetLen); n += targetLen;
    memcpy(&buf[n], " HTTP/1.1\r\nHost: h\r\n", 20u); n += 20u;
    for (i = 0; i < fieldCount; i++)
    {
        n += (size_t)snprintf(&buf[n], bufSize - n, "X%u: ", (unsigned)i);
        memset(&buf[n], 'v', fieldLen); n += fieldLen;
        memcpy(&buf[n], "\r\n", 2u); n += 2u;
    }
    memcpy(&buf[n], "\r\n", 2u); n += 2u;
    return n;
}

/* --------------------------------------------------------------------------------------------- */
/* Tests receiving and checking request heads, and the error responses.                          */
/* --------------------------------------------------------------------------------------------- */
static void _SSFHTTPDUTHeads(void)
{
    static char big[SSF_HTTPD_CONFIG_RX_BUF_SIZE * 3u];
    static const char ok[] = "GET /x?y=1 HTTP/1.1\r\nHost: h\r\nAccept: */*\r\n\r\n";
    SSFHTTPDUTChild_t *uc;
    size_t n;
    uint32_t i;

    /* A valid request, all at once and a byte at a time (no routes yet: 404) */
    SSF_HTTPD_UT_HEAD(ok, 404u);
    _SSFHTTPDUTHead(ok, sizeof(ok) - 1u, 1u, 404u);
    SSF_HTTPD_UT_HEAD("GET / HTTP/1.0\r\n\r\n", 404u);         /* 1.0 needs no Host */
    SSF_HTTPD_UT_HEAD("GET / HTTP/1.0\r\nHost: h\r\n\r\n", 404u);
    SSF_HTTPD_UT_HEAD("GET / HTTP/1.9\r\nHost: h\r\n\r\n", 404u); /* Answered as 1.1 */

    /* Server field from the options */
    _SSFHTTPDUTSetup(1u);
    _utOpts.serverNameOpt = "ssf";
    _SSFHTTPDUTOpen(ok, sizeof(ok) - 1u);
    _SSFHTTPDUTExpectClosed(_SSFHTTPDUTRun(2000u), 404u);
    SSFHTTPDDeInit();

    /* Leading empty lines are skipped however many there are, even more than the buffer */
    n = 0;
    while ((n + 2u) <= (SSF_HTTPD_CONFIG_RX_BUF_SIZE * 2u))
    {
        memcpy(&big[n], "\r\n", 2u);
        n += 2u;
    }
    memcpy(&big[n], ok, sizeof(ok) - 1u); n += sizeof(ok) - 1u;
    _SSFHTTPDUTHead(big, n, 0, 404u);
    _SSFHTTPDUTHead(big, n, 3u, 404u);
    SSF_HTTPD_UT_HEAD("\n\nGET / HTTP/1.1\r\nHost: h\r\n\r\n", 400u); /* Bare LF */

    /* 400: request line, field and Host errors */
    SSF_HTTPD_UT_HEAD("GET  / HTTP/1.1\r\nHost: h\r\n\r\n", 400u);
    SSF_HTTPD_UT_HEAD("GET / HTTP/1.1\nHost: h\n\n", 400u);
    SSF_HTTPD_UT_HEAD("GET / HTTP/1.1\r\nHost : h\r\n\r\n", 400u);
    SSF_HTTPD_UT_HEAD("GET / HTTP/1.1\r\nHost: h\r\n y\r\n\r\n", 400u);
    SSF_HTTPD_UT_HEAD("GET / HTTP/1.1\r\n Host: h\r\n\r\n", 400u);
    SSF_HTTPD_UT_HEAD("GET / HTTX/1.1\r\nHost: h\r\n\r\n", 400u);
    SSF_HTTPD_UT_HEAD("GET / HTTP/1.1\r\n\r\n", 400u);                         /* No Host */
    SSF_HTTPD_UT_HEAD("GET / HTTP/1.1\r\nHost: h\r\nHost: h\r\n\r\n", 400u);  /* Two */
    SSF_HTTPD_UT_HEAD("GET / HTTP/1.0\r\nHost: h\r\nHost: g\r\n\r\n", 400u);
    SSF_HTTPD_UT_HEAD("GET / HTTP/1.1\r\nHost: h\0x\r\n\r\n", 400u);        /* NUL */
    SSF_HTTPD_UT_HEAD("GET / HTTP/1.1\rHost: h\r\n\r\n", 400u);            /* Bare CR */
    SSF_HTTPD_UT_HEAD("GET / HTTP/1.1\r\nHost: h\rx\r\n\r\n", 400u);
    SSF_HTTPD_UT_HEAD("GET / HTTP/1.1\r\nHost: h\r\n\r\r\n", 400u);
    SSF_HTTPD_UT_HEAD(" GET / HTTP/1.1\r\nHost: h\r\n\r\n", 400u);          /* Spaces */
    SSF_HTTPD_UT_HEAD("GET /  HTTP/1.1\r\nHost: h\r\n\r\n", 400u);
    SSF_HTTPD_UT_HEAD("GET / HTTP/1.1 \r\nHost: h\r\n\r\n", 400u);
    SSF_HTTPD_UT_HEAD("GET\t/ HTTP/1.1\r\nHost: h\r\n\r\n", 400u);
    SSF_HTTPD_UT_HEAD("GET / http/1.1\r\nHost: h\r\n\r\n", 400u);           /* Versions */
    SSF_HTTPD_UT_HEAD("GET / HTTP/1.10\r\nHost: h\r\n\r\n", 400u);
    SSF_HTTPD_UT_HEAD("GET / HTTP/1\r\nHost: h\r\n\r\n", 400u);
    SSF_HTTPD_UT_HEAD("GET / HTTP/a.1\r\nHost: h\r\n\r\n", 400u);
    SSF_HTTPD_UT_HEAD("GET / HTTP/1,1\r\nHost: h\r\n\r\n", 400u);

    /* Host must be uri-host [ ":" port ] (RFC 9112 3.2, RFC 9110 7.2) */
    SSF_HTTPD_UT_HEAD("GET / HTTP/1.1\r\nHost: a b\r\n\r\n", 400u);
    SSF_HTTPD_UT_HEAD("GET / HTTP/1.1\r\nHost: a/b\r\n\r\n", 400u);
    SSF_HTTPD_UT_HEAD("GET / HTTP/1.1\r\nHost: u@h\r\n\r\n", 400u);
    SSF_HTTPD_UT_HEAD("GET / HTTP/1.1\r\nHost: h:8x\r\n\r\n", 400u);
    SSF_HTTPD_UT_HEAD("GET / HTTP/1.1\r\nHost: h:1:2\r\n\r\n", 400u);
    SSF_HTTPD_UT_HEAD("GET / HTTP/1.1\r\nHost: h%2\r\n\r\n", 400u);
    SSF_HTTPD_UT_HEAD("GET / HTTP/1.1\r\nHost: h%zz\r\n\r\n", 400u);
    SSF_HTTPD_UT_HEAD("GET / HTTP/1.1\r\nHost: h%4g\r\n\r\n", 400u);
    SSF_HTTPD_UT_HEAD("GET / HTTP/1.1\r\nHost: h\"\r\n\r\n", 400u);
    SSF_HTTPD_UT_HEAD("GET / HTTP/1.1\r\nHost: h\x80\r\n\r\n", 400u);
    SSF_HTTPD_UT_HEAD("GET / HTTP/1.1\r\nHost: [::1\r\n\r\n", 400u);
    SSF_HTTPD_UT_HEAD("GET / HTTP/1.1\r\nHost: [::1]x\r\n\r\n", 400u);
    SSF_HTTPD_UT_HEAD("GET / HTTP/1.1\r\nHost: [::1]:8x\r\n\r\n", 400u);
    SSF_HTTPD_UT_HEAD("GET / HTTP/1.1\r\nHost: [1::2::3]\r\n\r\n", 400u);
    SSF_HTTPD_UT_HEAD("GET / HTTP/1.1\r\nHost: [zz]\r\n\r\n", 400u);
    SSF_HTTPD_UT_HEAD("GET / HTTP/1.1\r\nHost: []\r\n\r\n", 400u);
    SSF_HTTPD_UT_HEAD("GET / HTTP/1.1\r\nHost: [1.2.3.4]\r\n\r\n", 400u);
    SSF_HTTPD_UT_HEAD("GET / HTTP/1.1\r\nHost: [v1.\r\n\r\n", 400u);
    SSF_HTTPD_UT_HEAD("GET / HTTP/1.1\r\nHost: [v1."
                      "012345678901234567890123456789012345678901234567890123456789]\r\n\r\n",
                      400u);                                /* IP-literal over 64 */
    SSF_HTTPD_UT_HEAD("GET / HTTP/1.1\r\nHost: [v1."
                      "01234567890123456789012345678901234567890123456789012345678]\r\n\r\n",
                      404u);                                /* 64 */
    SSF_HTTPD_UT_HEAD("GET / HTTP/1.1\r\nHost:\r\n\r\n", 404u);            /* Empty */
    SSF_HTTPD_UT_HEAD("GET / HTTP/1.1\r\nHost: :80\r\n\r\n", 400u);        /* Port, no host */
    SSF_HTTPD_UT_HEAD("GET / HTTP/1.1\r\nHost: :\r\n\r\n", 400u);
    SSF_HTTPD_UT_HEAD("GET / HTTP/1.0\r\nHost: :80\r\n\r\n", 400u);
    SSF_HTTPD_UT_HEAD("GET http://h/ HTTP/1.1\r\nHost: :80\r\n\r\n", 400u);
    SSF_HTTPD_UT_HEAD("GET / HTTP/1.1\r\nHost: h:\r\n\r\n", 404u);
    SSF_HTTPD_UT_HEAD("GET / HTTP/1.1\r\nHost: Az09-._~!$&'()*+,;=%4a\r\n\r\n", 404u);
    SSF_HTTPD_UT_HEAD("GET / HTTP/1.1\r\nHost: 999.1.1.1:65536\r\n\r\n", 404u);
    SSF_HTTPD_UT_HEAD("GET / HTTP/1.1\r\nHost: [::ffff:1.2.3.4]:443\r\n\r\n", 404u);
    SSF_HTTPD_UT_HEAD("GET / HTTP/1.1\r\nHost: [V7.a:b]\r\n\r\n", 404u);
    SSF_HTTPD_UT_HEAD("GET / HTTP/1.0\r\nHost: a b\r\n\r\n", 400u);       /* 1.0 too */

    /* Absolute-form must be an http(s) absolute-URI with a host and no userinfo */
    SSF_HTTPD_UT_HEAD("GET http://u@h/ HTTP/1.1\r\nHost: h\r\n\r\n", 400u);
    SSF_HTTPD_UT_HEAD("GET http://h:8x/ HTTP/1.1\r\nHost: h\r\n\r\n", 400u);
    SSF_HTTPD_UT_HEAD("GET http://h/#f HTTP/1.1\r\nHost: h\r\n\r\n", 400u);
    SSF_HTTPD_UT_HEAD("GET http:///p HTTP/1.1\r\nHost: h\r\n\r\n", 400u);
    SSF_HTTPD_UT_HEAD("GET http://:80/p HTTP/1.1\r\nHost: h\r\n\r\n", 400u);
    SSF_HTTPD_UT_HEAD("GET http://h/%zz HTTP/1.1\r\nHost: h\r\n\r\n", 400u);
    SSF_HTTPD_UT_HEAD("GET http://[::1/ HTTP/1.1\r\nHost: h\r\n\r\n", 400u);
    SSF_HTTPD_UT_HEAD("GET http://[::1]:8/z?b HTTP/1.1\r\nHost: h\r\n\r\n", 404u);
    SSF_HTTPD_UT_HEAD("GET HTTPS://h HTTP/1.1\r\nHost: x\r\n\r\n", 421u);     /* Not TLS */
    SSF_HTTPD_UT_HEAD("GET https://u@h/ HTTP/1.1\r\nHost: h\r\n\r\n", 400u);

    /* 505: major version not 1 */
    SSF_HTTPD_UT_HEAD("GET / HTTP/2.0\r\nHost: h\r\n\r\n", 505u);
    SSF_HTTPD_UT_HEAD("GET / HTTP/0.9\r\nHost: h\r\n\r\n", 505u);

    /* 414: request line does not fit; 431: fields do not fit, or too many */
    n = _SSFHTTPDUTBig(big, sizeof(big), SSF_HTTPD_CONFIG_RX_BUF_SIZE, 0, 0);
    _SSFHTTPDUTHead(big, n, 0, 414u);
    _SSFHTTPDUTHead(big, n, 7u, 414u);
    n = _SSFHTTPDUTBig(big, sizeof(big), SSF_HTTPD_CONFIG_RX_BUF_SIZE - 20u, 0, 0);
    _SSFHTTPDUTHead(big, n, 0, 431u);                      /* Line fits, Host does not */
    n = _SSFHTTPDUTBig(big, sizeof(big), 1u, SSF_HTTPD_CONFIG_RX_BUF_SIZE, 1u);
    _SSFHTTPDUTHead(big, n, 0, 431u);
    if ((SSF_HTTP_CONFIG_MAX_FIELDS * 8u) < (SSF_HTTPD_CONFIG_RX_BUF_SIZE - 64u))
    {
        n = _SSFHTTPDUTBig(big, sizeof(big), 1u, 1u, SSF_HTTP_CONFIG_MAX_FIELDS);
        _SSFHTTPDUTHead(big, n, 0, 431u);                  /* Host plus MAX_FIELDS fields */
        n = _SSFHTTPDUTBig(big, sizeof(big), 1u, 1u, SSF_HTTP_CONFIG_MAX_FIELDS - 1u);
        _SSFHTTPDUTHead(big, n, 0, 404u);                  /* Exactly MAX_FIELDS fits */
    }
    _SSFHTTPDUTSetup(1u);                                  /* Largest error response */
    _utOpts.serverNameOpt = "0123456789012345678901234567890123456789012345678901234567890123";
    n = _SSFHTTPDUTBig(big, sizeof(big), 1u, SSF_HTTPD_CONFIG_RX_BUF_SIZE, 1u);
    _SSFHTTPDUTOpen(big, n);
    _SSFHTTPDUTExpectClosed(_SSFHTTPDUTRun(2000u), 431u);
    SSFHTTPDDeInit();
    n = _SSFHTTPDUTBig(big, sizeof(big), 1u, SSF_HTTPD_CONFIG_RX_BUF_SIZE - 64u, 1u);
    SSF_ASSERT(n <= SSF_HTTPD_CONFIG_RX_BUF_SIZE);
    _SSFHTTPDUTHead(big, n, 0, 404u);                       /* A head that nearly fills rx */

    /* The client closes or fails mid-head: closed at once, nothing sent */
    for (i = 0; i < 2u; i++)
    {
        _SSFHTTPDUTSetup(1u);
        _utScript.rxEndResult = (i == 0) ? SSF_NET_IO_CLOSED : SSF_NET_IO_ERROR;
        _SSFHTTPDUTOpen("GET / HT", 8u);
        uc = _SSFHTTPDUTRun(2000u);
        SSF_ASSERT((uc != NULL) && (uc->isOpen == false) && (uc->closeCount == 1u));
        SSF_ASSERT((uc->txLen == 0) && (uc->sendCount == 0) && (uc->shutdownCount == 0));
        SSFHTTPDDeInit();
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Tests the head timeout, the send idle timeout and slow sends and shutdowns.                   */
/* --------------------------------------------------------------------------------------------- */
static void _SSFHTTPDUTTimeouts(void)
{
    static const char ok[] = "GET / HTTP/1.1\r\nHost: h\r\n\r\n";
    SSFHTTPDUTChild_t *uc;
    SSFPortTick_t start;
    SSFPortTick_t took;
    SSFPortTick_t t50 = (SSF_TICKS_PER_SEC * 50u) / 1000u;

    /* Nothing received by headTimeout: closed without a response */
    _SSFHTTPDUTSetup(1u);
    _utOpts.headTimeout = t50;
    _SSFHTTPDUTOpen("", 0);
    start = SSFPortGetTick64();
    uc = _SSFHTTPDUTRun(2000u);
    took = SSFPortGetTick64() - start;
    SSF_ASSERT((took >= t50) && (took < (t50 * 10u)));
    SSF_ASSERT((uc != NULL) && (uc->isOpen == false) && (uc->txLen == 0));
    SSFHTTPDDeInit();

    /* Part of a head by headTimeout: 408; bytes arriving do not extend it */
    _SSFHTTPDUTSetup(1u);
    _utOpts.headTimeout = t50;
    _utScript.rxChunk = 1u;
    _SSFHTTPDUTOpen(ok, sizeof(ok) - 3u);                         /* All but the last CRLF */
    start = SSFPortGetTick64();
    uc = _SSFHTTPDUTRun(2000u);
    took = SSFPortGetTick64() - start;
    SSF_ASSERT((took >= t50) && (took < (t50 * 10u)));
    _SSFHTTPDUTExpectClosed(uc, 408u);
    SSFHTTPDDeInit();

    /* Slow sends and shutdown: the response still arrives whole */
    _SSFHTTPDUTSetup(1u);
    _utScript.txChunk = 3u;
    _utScript.isSendAlternate = true;
    _utScript.shutdownWaits = 5u;
    _SSFHTTPDUTOpen(ok, sizeof(ok) - 1u);
    uc = _SSFHTTPDUTRun(2000u);
    _SSFHTTPDUTExpectClosed(uc, 404u);
    SSF_ASSERT(uc->shutdownCount == 6u);
    SSFHTTPDDeInit();

    /* Each byte taken restarts sendIdleTimeout: a slow client gets the whole response */
    _SSFHTTPDUTSetup(1u);
    _utOpts.sendIdleTimeout = t50 * 4u;                  /* Room for a host stall per gap */
    _utScript.txChunk = 2u;
    _utScript.sendGap = t50 / 2u;
    _SSFHTTPDUTOpen(ok, sizeof(ok) - 1u);
    start = SSFPortGetTick64();
    uc = _SSFHTTPDUTRun(5000u);
    SSF_ASSERT((SSFPortGetTick64() - start) > (t50 * 4u));
    _SSFHTTPDUTExpectClosed(uc, 404u);
    SSFHTTPDDeInit();

    /* shutdown() fails: closed anyway */
    _SSFHTTPDUTSetup(1u);
    _utScript.shutdownResult = SSF_NET_IO_ERROR;
    _SSFHTTPDUTOpen(ok, sizeof(ok) - 1u);
    _SSFHTTPDUTExpectClosed(_SSFHTTPDUTRun(2000u), 404u);
    SSFHTTPDDeInit();

    /* The client takes no bytes for sendIdleTimeout: closed */
    _SSFHTTPDUTSetup(1u);
    _utOpts.sendIdleTimeout = t50;
    _utScript.isSendStall = true;
    _SSFHTTPDUTOpen(ok, sizeof(ok) - 1u);
    start = SSFPortGetTick64();
    uc = _SSFHTTPDUTRun(2000u);
    took = SSFPortGetTick64() - start;
    SSF_ASSERT((took >= t50) && (took < (t50 * 10u)));
    SSF_ASSERT((uc != NULL) && (uc->isOpen == false) && (uc->txLen == 0));
    SSFHTTPDDeInit();

    /* A shutdown that never ends: closed after sendIdleTimeout */
    _SSFHTTPDUTSetup(1u);
    _utOpts.sendIdleTimeout = t50;
    _utScript.shutdownWaits = 0xffffffffu;
    _SSFHTTPDUTOpen(ok, sizeof(ok) - 1u);
    uc = _SSFHTTPDUTRun(2000u);
    SSF_ASSERT((uc != NULL) && (uc->isOpen == false) && (uc->shutdownCount > 1u));
    SSFHTTPDDeInit();

    /* send() fails: closed at once */
    _SSFHTTPDUTSetup(1u);
    _utScript.sendFailResult = SSF_NET_IO_CLOSED;
    _SSFHTTPDUTOpen(ok, sizeof(ok) - 1u);
    uc = _SSFHTTPDUTRun(2000u);
    SSF_ASSERT((uc != NULL) && (uc->isOpen == false) && (uc->shutdownCount == 0));
    SSFHTTPDDeInit();
}

/* --------------------------------------------------------------------------------------------- */
/* What a routing test handler saw                                                               */
/* --------------------------------------------------------------------------------------------- */
typedef struct
{
    uint32_t calls;
    int32_t route;                   /* ctxOpt of the route run; -1 => the fallback */
    char method[16];
    char path[64];
    char query[64];
    bool hasQuery;
    SSFNetAddr_t peer;
    uint8_t listener;
    SSFNetTransport_t *transport;
    SSFHTTPDReq_t *req;              /* Kept to show it is refused after the handler returns */
} SSFHTTPDUTSeen_t;

static SSFHTTPDUTSeen_t _utSeen;
static const char *_utParamName;     /* Param the handler looks up, and what it got */
static char _utParam[16];
static size_t _utParamSize;
static bool _utParamOk;
static size_t _utParamLen;
static const char *_utQueryName;
static char _utQuery[16];
static bool _utQueryOk;
static size_t _utQueryLen;
static const char *_utFieldName;
static char _utField[32];
static bool _utFieldOk;
static int32_t _utCtx[8] = { 0, 1, 2, 3, 4, 5, 6, 7 };
static int32_t _utCtxFallback = -1;

/* --------------------------------------------------------------------------------------------- */
/* A handler that records the request through every accessor.                                    */
/* --------------------------------------------------------------------------------------------- */
static void _SSFHTTPDUTRecord(void *ctx, SSFHTTPDReq_t *req)
{
    const char *v;
    size_t vLen;
    const uint8_t *f;
    size_t fLen;
    uint16_t index = 0;

    SSF_ASSERT(ctx != NULL);
    SSF_ASSERT(req != NULL);

    _utSeen.calls++;
    _utSeen.route = *(const int32_t *)ctx;
    _utSeen.req = req;
    SSF_ASSERT(strlen(SSFHTTPDGetMethod(req)) < sizeof(_utSeen.method));
    strcpy(_utSeen.method, SSFHTTPDGetMethod(req));
    SSFHTTPDGetPath(req, &v, &vLen);
    SSF_ASSERT(vLen < sizeof(_utSeen.path));
    memcpy(_utSeen.path, v, vLen);
    _utSeen.path[vLen] = 0;
    _utSeen.hasQuery = SSFHTTPDGetQuery(req, &v, &vLen);
    SSF_ASSERT(vLen < sizeof(_utSeen.query));
    SSF_ASSERT(_utSeen.hasQuery || (vLen == 0));
    memcpy(_utSeen.query, v, vLen);
    _utSeen.query[vLen] = 0;
    SSFHTTPDGetPeer(req, &_utSeen.peer);
    _utSeen.listener = SSFHTTPDGetListener(req);
    _utSeen.transport = SSFHTTPDGetTransport(req);
    if (_utParamName != NULL)
    {
        memset(_utParam, 0x55, sizeof(_utParam));
        _utParamOk = SSFHTTPDPathParam(req, _utParamName, _utParam, _utParamSize, &_utParamLen);
    }
    if (_utQueryName != NULL)
    {
        memset(_utQuery, 0x55, sizeof(_utQuery));
        _utQueryOk = SSFHTTPDQueryParam(req, _utQueryName, _utQuery, sizeof(_utQuery),
                                        &_utQueryLen);
    }
    if (_utFieldName != NULL)
    {
        _utFieldOk = SSFHTTPDFindField(req, _utFieldName, &index, &f, &fLen);
        if (_utFieldOk)
        {
            SSF_ASSERT(fLen < sizeof(_utField));
            memcpy(_utField, f, fLen);
            _utField[fLen] = 0;
        }
    }
}

static const SSFHTTPDRoute_t _utRouteTable[] =
{
    { "GET", "/a", _SSFHTTPDUTRecord, SSF_HTTPD_BODY_NONE, 0, NULL, NULL, &_utCtx[0] },
    { "POST", "/a", _SSFHTTPDUTRecord, SSF_HTTPD_BODY_NONE, 0, NULL, NULL, &_utCtx[1] },
    { "GET", "/led/{id}", _SSFHTTPDUTRecord, SSF_HTTPD_BODY_NONE, 0, NULL, NULL, &_utCtx[2] },
    { "HEAD", "/h", _SSFHTTPDUTRecord, SSF_HTTPD_BODY_NONE, 0, NULL, NULL, &_utCtx[3] },
    { "GET", "/h", _SSFHTTPDUTRecord, SSF_HTTPD_BODY_NONE, 0, NULL, NULL, &_utCtx[4] },
    { NULL, "/any", _SSFHTTPDUTRecord, SSF_HTTPD_BODY_NONE, 0, NULL, NULL, &_utCtx[5] },
    { "PROPFIND", "/dav", _SSFHTTPDUTRecord, SSF_HTTPD_BODY_NONE, 0, NULL, NULL, &_utCtx[6] },
    { "DELETE", "/led/{id}/x/{k}", _SSFHTTPDUTRecord, SSF_HTTPD_BODY_NONE, 0, NULL, NULL,
      &_utCtx[7] }
};

/* --------------------------------------------------------------------------------------------- */
/* Sets up n listeners with the routing test table, and the fallback if isFallback.              */
/* --------------------------------------------------------------------------------------------- */
static void _SSFHTTPDUTSetupRoutes(uint8_t n, bool isFallback)
{
    memset(&_utSeen, 0, sizeof(_utSeen));
    _SSFHTTPDUTSetup(n);
    _utOpts.routesOpt = _utRouteTable;
    _utOpts.routeCount = (uint16_t)(sizeof(_utRouteTable) / sizeof(_utRouteTable[0]));
    if (SSF_HTTPD_CONFIG_MAX_ROUTE_PARAMS < 2u) _utOpts.routeCount--;   /* Last has 2 params */
    if (isFallback)
    {
        _utOpts.fallbackFnOpt = _SSFHTTPDUTRecord;
        _utOpts.fallbackCtxOpt = &_utCtxFallback;
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Sends request; returns the status answered (0 if none), and Allow's value in allowOut.        */
/* --------------------------------------------------------------------------------------------- */
static uint16_t _SSFHTTPDUTRoute(const char *request, bool isFallback, char *allowOut,
                                 size_t allowSize)
{
    SSFHTTPDUTChild_t *uc;
    SSFHTTPHdrResponse_t resp;
    const uint8_t *v;
    size_t vLen;
    uint16_t index = 0;
    uint64_t bodyLen;

    SSF_REQUIRE(allowOut != NULL);
    SSF_REQUIRE(allowSize > 0);

    allowOut[0] = 0;
    _SSFHTTPDUTSetupRoutes(1u, isFallback);
    _SSFHTTPDUTOpen(request, strlen(request));
    uc = _SSFHTTPDUTRun(2000u);
    SSF_ASSERT((uc != NULL) && (uc->isOpen == false));
    if (SSFHTTPHdrParseResponse(uc->tx, uc->txLen, &resp) != SSF_HTTP_HDR_COMPLETE)
    {
        SSFHTTPDDeInit();
        return 0;
    }
    SSF_ASSERT(SSFHTTPHdrFieldIsOnly(uc->tx, &resp, "connection", "close", true));
    if (SSFHTTPHdrFindField(uc->tx, &resp, "allow", &index, &v, &vLen))
    {
        SSF_ASSERT(vLen < allowSize);
        memcpy(allowOut, v, vLen);
        allowOut[vLen] = 0;
        SSF_ASSERT(SSFHTTPHdrFindField(uc->tx, &resp, "allow", &index, &v, &vLen) == false);
    }
    if (resp.status == 204u)
    {
        /* No body, and no Content-Length or Content-Type (RFC 9110 8.6) */
        SSF_ASSERT(resp.headLen == uc->txLen);
        SSF_ASSERT(SSFHTTPHdrFieldCount(uc->tx, &resp, "content-length") == 0);
        SSF_ASSERT(SSFHTTPHdrFieldCount(uc->tx, &resp, "content-type") == 0);
    }
    else
    {
        SSF_ASSERT(SSFHTTPHdrContentLength(uc->tx, &resp, &bodyLen) == SSF_HTTP_HDR_CL_VALID);
        /* A HEAD request gets the body's length but not the body (RFC 9110 9.3.2) */
        if (strncmp(request, "HEAD ", 5u) == 0) bodyLen = 0;
        SSF_ASSERT((resp.headLen + bodyLen) == uc->txLen);
    }
    SSFHTTPDDeInit();
    return resp.status;
}

#define SSF_HTTPD_UT_ROUTE(r, f, status, routeNum) do { \
    SSF_ASSERT(_SSFHTTPDUTRoute((r), (f), allow, sizeof(allow)) == (status)); \
    SSF_ASSERT((_utSeen.calls == 1u) && (_utSeen.route == (routeNum))); } while (0)
#define SSF_HTTPD_UT_NOROUTE(r, f, status) do { \
    SSF_ASSERT(_SSFHTTPDUTRoute((r), (f), allow, sizeof(allow)) == (status)); \
    SSF_ASSERT(_utSeen.calls == 0); } while (0)

/* --------------------------------------------------------------------------------------------- */
/* Tests routing, the automatic answers, and the request accessors.                              */
/* --------------------------------------------------------------------------------------------- */
static void _SSFHTTPDUTRouting(void)
{
    char allow[160];

    /* Routes run in table order; a handler that does not respond gets 500 (D04) */
    SSF_HTTPD_UT_ROUTE("GET /a HTTP/1.1\r\nHost: h\r\n\r\n", false, 500u, 0);
    SSF_ASSERT(strcmp(_utSeen.method, "GET") == 0);
    SSF_ASSERT(strcmp(_utSeen.path, "/a") == 0);
    SSF_ASSERT((_utSeen.hasQuery == false) && (_utSeen.query[0] == 0));
    SSF_ASSERT((_utSeen.peer.ip[0] == 10u) && (_utSeen.peer.port == 40001u));
    SSF_ASSERT(_utSeen.listener == 0);
    SSF_HTTPD_UT_ROUTE("POST /a HTTP/1.1\r\nHost: h\r\n\r\n", false, 500u, 1);
    SSF_HTTPD_UT_ROUTE("GET /led/42 HTTP/1.1\r\nHost: h\r\n\r\n", false, 500u, 2);
    SSF_HTTPD_UT_ROUTE("PROPFIND /dav HTTP/1.1\r\nHost: h\r\n\r\n", false, 500u, 6);
    SSF_HTTPD_UT_ROUTE("BREW /any HTTP/1.1\r\nHost: h\r\n\r\n", false, 500u, 5);
    SSF_ASSERT(strcmp(_utSeen.method, "BREW") == 0);       /* Any method, even unknown */
    SSF_HTTPD_UT_ROUTE("OPTIONS /any HTTP/1.1\r\nHost: h\r\n\r\n", false, 500u, 5);

    /* A handle is refused once its handler has returned, and a pointer that is not one */
    _SSFHTTPDUTSetupRoutes(1u, false);
    _SSFHTTPDUTOpen("GET /a HTTP/1.1\r\nHost: h\r\n\r\n", 28u);
    (void)_SSFHTTPDUTRun(2000u);
    SSF_ASSERT(_utSeen.calls == 1u);
    SSF_ASSERT_TEST(SSFHTTPDGetMethod(_utSeen.req));
    SSF_ASSERT_TEST(SSFHTTPDGetMethod(NULL));
    SSF_ASSERT_TEST(SSFHTTPDGetMethod((SSFHTTPDReq_t *)&_utSeen));
    SSFHTTPDDeInit();

    /* HEAD: an explicit HEAD route first, else the GET route */
    SSF_HTTPD_UT_ROUTE("HEAD /h HTTP/1.1\r\nHost: h\r\n\r\n", false, 500u, 3);
    SSF_HTTPD_UT_ROUTE("GET /h HTTP/1.1\r\nHost: h\r\n\r\n", false, 500u, 4);
    SSF_HTTPD_UT_ROUTE("HEAD /a HTTP/1.1\r\nHost: h\r\n\r\n", false, 500u, 0);
    SSF_ASSERT(strcmp(_utSeen.method, "HEAD") == 0);

    /* 404 for no path; 405 with Allow for no method; the fallback takes both */
    SSF_HTTPD_UT_NOROUTE("GET /nope HTTP/1.1\r\nHost: h\r\n\r\n", false, 404u);
    SSF_ASSERT(allow[0] == 0);
    SSF_HTTPD_UT_NOROUTE("GET /led/ HTTP/1.1\r\nHost: h\r\n\r\n", false, 404u);
    SSF_HTTPD_UT_NOROUTE("PUT /a HTTP/1.1\r\nHost: h\r\n\r\n", false, 405u);
    SSF_ASSERT(strcmp(allow, "GET, POST, HEAD, OPTIONS") == 0);
    SSF_HTTPD_UT_NOROUTE("PROPFIND /a HTTP/1.1\r\nHost: h\r\n\r\n", false, 405u);
    SSF_HTTPD_UT_NOROUTE("POST /h HTTP/1.1\r\nHost: h\r\n\r\n", false, 405u);
    SSF_ASSERT(strcmp(allow, "HEAD, GET, OPTIONS") == 0);
    if (SSF_HTTPD_CONFIG_MAX_ROUTE_PARAMS >= 2u)
    {
        SSF_HTTPD_UT_NOROUTE("GET /led/1/x/2 HTTP/1.1\r\nHost: h\r\n\r\n", false, 405u);
        SSF_ASSERT(strcmp(allow, "DELETE, OPTIONS") == 0);
    }
    SSF_HTTPD_UT_ROUTE("GET /nope HTTP/1.1\r\nHost: h\r\n\r\n", true, 500u, -1);
    SSF_ASSERT(strcmp(_utSeen.path, "/nope") == 0);
    SSF_HTTPD_UT_ROUTE("PUT /a HTTP/1.1\r\nHost: h\r\n\r\n", true, 500u, -1);

    /* OPTIONS: answered with 204 and Allow for a known path; 404 for others; "*" is 204 */
    SSF_HTTPD_UT_NOROUTE("OPTIONS /a HTTP/1.1\r\nHost: h\r\n\r\n", false, 204u);
    SSF_ASSERT(strcmp(allow, "GET, POST, HEAD, OPTIONS") == 0);
    SSF_HTTPD_UT_NOROUTE("OPTIONS /nope HTTP/1.1\r\nHost: h\r\n\r\n", false, 404u);
    SSF_HTTPD_UT_NOROUTE("OPTIONS * HTTP/1.1\r\nHost: h\r\n\r\n", false, 204u);
    SSF_ASSERT(allow[0] == 0);
    SSF_HTTPD_UT_NOROUTE("OPTIONS * HTTP/1.1\r\nHost: h\r\n\r\n", true, 204u);
    SSF_HTTPD_UT_NOROUTE("GET * HTTP/1.1\r\nHost: h\r\n\r\n", true, 400u);

    /* 501: methods neither standard nor in a route; CONNECT always */
    SSF_HTTPD_UT_NOROUTE("BREW /a HTTP/1.1\r\nHost: h\r\n\r\n", true, 501u);
    SSF_HTTPD_UT_NOROUTE("get /a HTTP/1.1\r\nHost: h\r\n\r\n", true, 501u);
    SSF_HTTPD_UT_NOROUTE("CONNECT h:80 HTTP/1.1\r\nHost: h:80\r\n\r\n", true, 501u);
    SSF_HTTPD_UT_NOROUTE("TRACE /a HTTP/1.1\r\nHost: h\r\n\r\n", true, 501u);
    SSF_HTTPD_UT_NOROUTE("PATCH /a HTTP/1.1\r\nHost: h\r\n\r\n", false, 405u);
    SSF_HTTPD_UT_NOROUTE("DELETE /a HTTP/1.1\r\nHost: h\r\n\r\n", false, 405u);
    SSF_HTTPD_UT_NOROUTE("PUT /a HTTP/1.1\r\nHost: h\r\n\r\n", false, 405u);

    /* Request targets: absolute-form is routed by its path; others are 400 */
    SSF_HTTPD_UT_ROUTE("GET http://h/a?x=1 HTTP/1.1\r\nHost: h\r\n\r\n", false, 500u, 0);
    SSF_ASSERT(strcmp(_utSeen.path, "/a") == 0);
    SSF_ASSERT(_utSeen.hasQuery && (strcmp(_utSeen.query, "x=1") == 0));
    SSF_HTTPD_UT_ROUTE("GET HTTP://h:8/a HTTP/1.1\r\nHost: h\r\n\r\n", false, 500u, 0);
    SSF_HTTPD_UT_NOROUTE("GET HTTPS://h:8/a HTTP/1.1\r\nHost: h\r\n\r\n", true, 421u);
    SSF_HTTPD_UT_ROUTE("GET http://h HTTP/1.1\r\nHost: h\r\n\r\n", true, 500u, -1);
    SSF_ASSERT(strcmp(_utSeen.path, "/") == 0);
    SSF_ASSERT(_utSeen.hasQuery == false);
    SSF_HTTPD_UT_ROUTE("GET http://h?q HTTP/1.1\r\nHost: h\r\n\r\n", true, 500u, -1);
    SSF_ASSERT((strcmp(_utSeen.path, "/") == 0) && (strcmp(_utSeen.query, "q") == 0));
    SSF_HTTPD_UT_NOROUTE("GET ftp://h/a HTTP/1.1\r\nHost: h\r\n\r\n", true, 400u);
    SSF_HTTPD_UT_NOROUTE("GET http:/a HTTP/1.1\r\nHost: h\r\n\r\n", true, 400u);
    SSF_HTTPD_UT_NOROUTE("GET http:// HTTP/1.1\r\nHost: h\r\n\r\n", true, 400u);
    SSF_HTTPD_UT_NOROUTE("GET a HTTP/1.1\r\nHost: h\r\n\r\n", true, 400u);
    SSF_HTTPD_UT_NOROUTE("GET h:80 HTTP/1.1\r\nHost: h\r\n\r\n", true, 400u);

    /* Query views: raw, after '?'; an empty query is still present */
    SSF_HTTPD_UT_ROUTE("GET /a? HTTP/1.1\r\nHost: h\r\n\r\n", false, 500u, 0);
    SSF_ASSERT(_utSeen.hasQuery && (_utSeen.query[0] == 0));
    SSF_HTTPD_UT_ROUTE("GET /a?b=%41+c HTTP/1.1\r\nHost: h\r\n\r\n", false, 500u, 0);
    SSF_ASSERT(strcmp(_utSeen.query, "b=%41+c") == 0);

    /* No target has a fragment (RFC 9112 3.2); a bad escape or character is given raw */
    SSF_HTTPD_UT_NOROUTE("GET /a#f HTTP/1.1\r\nHost: h\r\n\r\n", true, 400u);
    SSF_HTTPD_UT_NOROUTE("GET /a?b#f HTTP/1.1\r\nHost: h\r\n\r\n", true, 400u);
    SSF_HTTPD_UT_NOROUTE("GET /a# HTTP/1.1\r\nHost: h\r\n\r\n", true, 400u);
    SSF_HTTPD_UT_ROUTE("GET /a?b=%zz|{ HTTP/1.1\r\nHost: h\r\n\r\n", false, 500u, 0);
    SSF_ASSERT(strcmp(_utSeen.query, "b=%zz|{") == 0);

    /* Path parameters: percent-decoded, NUL-terminated, bounded */
    _utParamName = "id";
    _utParamSize = sizeof(_utParam);
    SSF_HTTPD_UT_ROUTE("GET /led/42 HTTP/1.1\r\nHost: h\r\n\r\n", false, 500u, 2);
    SSF_ASSERT(_utParamOk && (_utParamLen == 2u) && (strcmp(_utParam, "42") == 0));
    SSF_HTTPD_UT_ROUTE("GET /led/a%20b+c?x HTTP/1.1\r\nHost: h\r\n\r\n", false, 500u, 2);
    SSF_ASSERT(_utParamOk && (strcmp(_utParam, "a b+c") == 0));      /* '+' kept in a path */
    SSF_HTTPD_UT_ROUTE("GET /led/a%2Fb HTTP/1.1\r\nHost: h\r\n\r\n", false, 500u, 2);
    SSF_ASSERT(_utParamOk && (strcmp(_utParam, "a/b") == 0));
    SSF_HTTPD_UT_ROUTE("GET /led/%00 HTTP/1.1\r\nHost: h\r\n\r\n", false, 500u, 2);
    SSF_ASSERT((_utParamOk == false) && (_utParam[0] == 0) && (_utParamLen == 0));
    SSF_HTTPD_UT_ROUTE("GET /led/%zz HTTP/1.1\r\nHost: h\r\n\r\n", false, 500u, 2);
    SSF_ASSERT((_utParamOk == false) && (_utParam[0] == 0));
    SSF_HTTPD_UT_ROUTE("GET /led/%4 HTTP/1.1\r\nHost: h\r\n\r\n", false, 500u, 2);
    SSF_ASSERT(_utParamOk == false);
    _utParamSize = 3u;
    SSF_HTTPD_UT_ROUTE("GET /led/123 HTTP/1.1\r\nHost: h\r\n\r\n", false, 500u, 2);
    SSF_ASSERT((_utParamOk == false) && (_utParam[0] == 0));          /* No room for NUL */
    SSF_HTTPD_UT_ROUTE("GET /led/12 HTTP/1.1\r\nHost: h\r\n\r\n", false, 500u, 2);
    SSF_ASSERT(_utParamOk && (strcmp(_utParam, "12") == 0));
    _utParamSize = sizeof(_utParam);
    if (SSF_HTTPD_CONFIG_MAX_ROUTE_PARAMS >= 2u)
    {
        _utParamName = "k";
        SSF_HTTPD_UT_ROUTE("DELETE /led/7/x/9 HTTP/1.1\r\nHost: h\r\n\r\n", false, 500u, 7);
        SSF_ASSERT(_utParamOk && (strcmp(_utParam, "9") == 0));
        _utParamName = "i";
        SSF_HTTPD_UT_ROUTE("DELETE /led/7/x/9 HTTP/1.1\r\nHost: h\r\n\r\n", false, 500u, 7);
        SSF_ASSERT((_utParamOk == false) && (_utParam[0] == 0));      /* Not a prefix match */
    }
    SSF_HTTPD_UT_ROUTE("GET /a HTTP/1.1\r\nHost: h\r\n\r\n", false, 500u, 0);
    SSF_ASSERT(_utParamOk == false);                                  /* No params at all */
    _utParamName = NULL;

    /* Query parameters: form-urlencoded, first match, names decoded too */
    _utQueryName = "x";
    SSF_HTTPD_UT_ROUTE("GET /a?x=1&x=2 HTTP/1.1\r\nHost: h\r\n\r\n", false, 500u, 0);
    SSF_ASSERT(_utQueryOk && (_utQueryLen == 1u) && (strcmp(_utQuery, "1") == 0));
    _utQueryName = "y";
    SSF_HTTPD_UT_ROUTE("GET /a?x=1&y=a+b%21 HTTP/1.1\r\nHost: h\r\n\r\n", false, 500u, 0);
    SSF_ASSERT(_utQueryOk && (strcmp(_utQuery, "a b!") == 0));
    _utQueryName = "z";
    SSF_HTTPD_UT_ROUTE("GET /a?z&y=1 HTTP/1.1\r\nHost: h\r\n\r\n", false, 500u, 0);
    SSF_ASSERT(_utQueryOk && (_utQueryLen == 0) && (_utQuery[0] == 0));
    SSF_HTTPD_UT_ROUTE("GET /a?y=1&z= HTTP/1.1\r\nHost: h\r\n\r\n", false, 500u, 0);
    SSF_ASSERT(_utQueryOk && (_utQuery[0] == 0));
    SSF_HTTPD_UT_ROUTE("GET /a?zz=1&&=2&z%=3 HTTP/1.1\r\nHost: h\r\n\r\n", false, 500u, 0);
    SSF_ASSERT((_utQueryOk == false) && (_utQuery[0] == 0));          /* zz, "", bad name */
    SSF_HTTPD_UT_ROUTE("GET /a?z=%G1 HTTP/1.1\r\nHost: h\r\n\r\n", false, 500u, 0);
    SSF_ASSERT(_utQueryOk == false);
    SSF_HTTPD_UT_ROUTE("GET /a?z=%00 HTTP/1.1\r\nHost: h\r\n\r\n", false, 500u, 0);
    SSF_ASSERT(_utQueryOk == false);
    SSF_HTTPD_UT_ROUTE("GET /a?z=0123456789abcdef HTTP/1.1\r\nHost: h\r\n\r\n", false, 500u, 0);
    SSF_ASSERT((_utQueryOk == false) && (_utQuery[0] == 0));          /* 16 + NUL > 16 */
    SSF_HTTPD_UT_ROUTE("GET /a?z=0123456789abcde HTTP/1.1\r\nHost: h\r\n\r\n", false, 500u, 0);
    SSF_ASSERT(_utQueryOk && (_utQueryLen == 15u));
    SSF_HTTPD_UT_ROUTE("GET /a?a=1&%7a=ok HTTP/1.1\r\nHost: h\r\n\r\n", false, 500u, 0);
    SSF_ASSERT(_utQueryOk && (strcmp(_utQuery, "ok") == 0));
    SSF_HTTPD_UT_ROUTE("GET /a HTTP/1.1\r\nHost: h\r\n\r\n", false, 500u, 0);
    SSF_ASSERT(_utQueryOk == false);
    _utQueryName = "zz";
    SSF_HTTPD_UT_ROUTE("GET /a?z=1 HTTP/1.1\r\nHost: h\r\n\r\n", false, 500u, 0);
    SSF_ASSERT(_utQueryOk == false);                                  /* Name is a prefix */
    _utQueryName = "z=";
    SSF_HTTPD_UT_ROUTE("GET /a?z%3D=1 HTTP/1.1\r\nHost: h\r\n\r\n", false, 500u, 0);
    SSF_ASSERT(_utQueryOk && (strcmp(_utQuery, "1") == 0));
    _utQueryName = NULL;

    /* Fields */
    _utFieldName = "x-thing";
    SSF_HTTPD_UT_ROUTE("GET /a HTTP/1.1\r\nHost: h\r\nX-Thing:  v 1 \r\n\r\n", false, 500u, 0);
    SSF_ASSERT(_utFieldOk && (strcmp(_utField, "v 1") == 0));
    SSF_HTTPD_UT_ROUTE("GET /a HTTP/1.1\r\nHost: h\r\n\r\n", false, 500u, 0);
    SSF_ASSERT(_utFieldOk == false);
    _utFieldName = NULL;

    /* The listener that accepted the connection */
    if (SSF_HTTPD_CONFIG_MAX_LISTENERS > 1u)
    {
        SSFHTTPDUTChild_t *uc;

        _SSFHTTPDUTSetupRoutes(2u, false);
        _utScript.rxData = (const uint8_t *)"GET /a HTTP/1.1\r\nHost: h\r\n\r\n";
        _utScript.rxDataLen = strlen((const char *)_utScript.rxData);
        _utListeners[1].pending = 1u;
        SSFHTTPDInit();
        SSF_ASSERT(SSFHTTPDStart(&_utOpts));
        uc = _SSFHTTPDUTRun(2000u);
        SSF_ASSERT((uc != NULL) && (_utSeen.calls == 1u) && (_utSeen.listener == 1u));
        SSF_ASSERT(_utSeen.transport == &uc->transport);
        SSFHTTPDDeInit();
    }
}

/* --------------------------------------------------------------------------------------------- */
/* What the responding handler sends, and what Respond() returned                                */
/* --------------------------------------------------------------------------------------------- */
typedef struct
{
    uint16_t status;
    SSFCStrIn_t contentTypeOpt;
    const SSFHTTPHdrField_t *fieldsOpt;
    uint16_t fieldCount;
    const uint8_t *bodyOpt;
    size_t bodyLen;
    bool result;
    uint32_t calls;
} SSFHTTPDUTRsp_t;

static SSFHTTPDUTRsp_t _utRsp;
static bool _utNowOk;
static SSFPortTick_t _utNow;
static uint8_t _utBigBody[SSF_HTTPD_CONFIG_TX_BUF_SIZE];

/* --------------------------------------------------------------------------------------------- */
/* Mock unix time source.                                                                        */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFHTTPDUTNow(SSFPortTick_t *unixSysOutOpt)
{
    if (unixSysOutOpt != NULL) *unixSysOutOpt = _utNow;
    return _utNowOk;
}

/* --------------------------------------------------------------------------------------------- */
/* A handler that responds as _utRsp says.                                                       */
/* --------------------------------------------------------------------------------------------- */
static void _SSFHTTPDUTResponder(void *ctx, SSFHTTPDReq_t *req)
{
    (void)ctx;
    _utRsp.calls++;
    _utRsp.result = SSFHTTPDRespond(req, _utRsp.status, _utRsp.contentTypeOpt, _utRsp.fieldsOpt,
                                    _utRsp.fieldCount, _utRsp.bodyOpt, _utRsp.bodyLen);
}

/* --------------------------------------------------------------------------------------------- */
/* A handler that checks Respond()'s contract, then responds 200.                                */
/* --------------------------------------------------------------------------------------------- */
static void _SSFHTTPDUTProbe(void *ctx, SSFHTTPDReq_t *req)
{
    static const char *bad[] = { "Content-Length", "transfer-encoding", "CONNECTION", "Date",
                                 "Server", "Keep-Alive", "Content-Type", "UPGRADE", "X A", "",
                                 "X:" };
    static SSFHTTPHdrField_t f;          /* static: kept across the assertion longjmps */
    static uint32_t i;
    static const uint8_t b = 0;

    (void)ctx;
    _utRsp.calls++;
    SSF_ASSERT_TEST(SSFHTTPDRespond(NULL, 200u, NULL, NULL, 0, NULL, 0));
    SSF_ASSERT_TEST(SSFHTTPDRespond(req, 199u, NULL, NULL, 0, NULL, 0));
    SSF_ASSERT_TEST(SSFHTTPDRespond(req, 600u, NULL, NULL, 0, NULL, 0));
    SSF_ASSERT_TEST(SSFHTTPDRespond(req, 101u, NULL, NULL, 0, NULL, 0));
    SSF_ASSERT_TEST(SSFHTTPDRespond(req, 204u, NULL, NULL, 0, &b, 1u));
    SSF_ASSERT_TEST(SSFHTTPDRespond(req, 205u, NULL, NULL, 0, &b, 1u));
    SSF_ASSERT_TEST(SSFHTTPDRespond(req, 426u, NULL, NULL, 0, NULL, 0));
    SSF_ASSERT_TEST(SSFHTTPDRespond(req, 304u, NULL, NULL, 0, &b, 1u));
    SSF_ASSERT_TEST(SSFHTTPDRespond(req, 200u, NULL, NULL, 0, NULL, 1u));
    SSF_ASSERT_TEST(SSFHTTPDRespond(req, 200u, NULL, NULL, 1u, NULL, 0));
    SSF_ASSERT_TEST(SSFHTTPDRespond(req, 200u, "a\r\nb", NULL, 0, NULL, 0));
    SSF_ASSERT_TEST(SSFHTTPDRespond(req, 200u, "", NULL, 0, NULL, 0));
    for (i = 0; i < (sizeof(bad) / sizeof(bad[0])); i++)
    {
        f.name = bad[i];
        f.value = "1";
        SSF_ASSERT_TEST(SSFHTTPDRespond(req, 200u, NULL, &f, 1u, NULL, 0));
    }
    f.name = "X-A";
    f.value = "a\r\nX-B: 1";
    SSF_ASSERT_TEST(SSFHTTPDRespond(req, 200u, NULL, &f, 1u, NULL, 0));
    f.value = " a";
    SSF_ASSERT_TEST(SSFHTTPDRespond(req, 200u, NULL, &f, 1u, NULL, 0));
    f.value = "a\t";
    SSF_ASSERT_TEST(SSFHTTPDRespond(req, 200u, NULL, &f, 1u, NULL, 0));
    f.name = NULL;
    SSF_ASSERT_TEST(SSFHTTPDRespond(req, 200u, NULL, &f, 1u, NULL, 0));
    f.name = "X-A";
    f.value = NULL;
    SSF_ASSERT_TEST(SSFHTTPDRespond(req, 200u, NULL, &f, 1u, NULL, 0));
    f.value = "";                                              /* An empty value is valid */
    _utRsp.result = SSFHTTPDRespond(req, 200u, NULL, &f, 1u, NULL, 0);
    SSF_ASSERT(_utRsp.result);
    SSF_ASSERT(SSFHTTPDRespond(req, 200u, NULL, NULL, 0, NULL, 0) == false);   /* Only once */
    SSF_ASSERT_TEST(SSFHTTPDGetMethod(req));                   /* Request is done with */
}

static const SSFHTTPDRoute_t _utRspRoutes[] =
{
    { NULL, "/r", _SSFHTTPDUTResponder, SSF_HTTPD_BODY_NONE, 0, NULL, NULL, NULL },
    { NULL, "/p", _SSFHTTPDUTProbe, SSF_HTTPD_BODY_NONE, 0, NULL, NULL, NULL }
};

static const SSFHTTPHdrField_t _utRspFields[] = { { "X-A", "1" }, { "Cache-Control", "no-store" } };

/* --------------------------------------------------------------------------------------------- */
/* Sets up one listener with the respond routes, keepAliveIdle ticks, and a 200 JSON response.   */
/* --------------------------------------------------------------------------------------------- */
static void _SSFHTTPDUTSetupRsp(SSFPortTick_t keepAliveIdle)
{
    _SSFHTTPDUTSetup(1u);
    _utOpts.routesOpt = _utRspRoutes;
    _utOpts.routeCount = (uint16_t)(sizeof(_utRspRoutes) / sizeof(_utRspRoutes[0]));
    _utOpts.keepAliveIdle = keepAliveIdle;
    memset(&_utRsp, 0, sizeof(_utRsp));
    _utRsp.status = 200u;
    _utRsp.contentTypeOpt = "application/json";
    _utRsp.fieldsOpt = _utRspFields;
    _utRsp.fieldCount = 2u;
    _utRsp.bodyOpt = (const uint8_t *)"{}";
    _utRsp.bodyLen = 2u;
    _utNowOk = false;
}

/* --------------------------------------------------------------------------------------------- */
/* Runs Task() for ms milliseconds.                                                              */
/* --------------------------------------------------------------------------------------------- */
static void _SSFHTTPDUTRunFor(uint32_t ms)
{
    SSFPortTick_t end = SSFPortGetTick64() + ((SSF_TICKS_PER_SEC * ms) / 1000u);

    while (SSFPortGetTick64() < end) (void)SSFHTTPDTask(NULL);
}

/* --------------------------------------------------------------------------------------------- */
/* Parses the response at *offInOut of uc's sent bytes; isHead => no body. Returns its status.   */
/* --------------------------------------------------------------------------------------------- */
static uint16_t _SSFHTTPDUTNextResp(const SSFHTTPDUTChild_t *uc, size_t *offInOut, bool isHead,
                                    SSFHTTPHdrResponse_t *respOut, const uint8_t **headOut,
                                    const uint8_t **bodyOut, size_t *bodyLenOut)
{
    uint64_t len = 0;
    const uint8_t *h;

    SSF_ASSERT(uc != NULL);
    SSF_ASSERT(*offInOut <= uc->txLen);

    h = &uc->tx[*offInOut];
    if (SSFHTTPHdrParseResponse(h, uc->txLen - *offInOut, respOut) != SSF_HTTP_HDR_COMPLETE)
    { return 0; }
    if ((respOut->status != 204u) && (respOut->status != 304u))
    {
        SSF_ASSERT(SSFHTTPHdrContentLength(h, respOut, &len) == SSF_HTTP_HDR_CL_VALID);
    }
    else SSF_ASSERT(SSFHTTPHdrFieldCount(h, respOut, "content-length") == 0);
    if (isHead) { *bodyLenOut = (size_t)len; len = 0; }
    else *bodyLenOut = (size_t)len;
    SSF_ASSERT((*offInOut + respOut->headLen + len) <= uc->txLen);
    *headOut = h;
    *bodyOut = &h[respOut->headLen];
    *offInOut += respOut->headLen + (size_t)len;
    return respOut->status;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if the response head h has exactly one field name, of value valueStr.            */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFHTTPDUTHas(const uint8_t *h, const SSFHTTPHdrResponse_t *resp, SSFCStrIn_t name,
                           SSFCStrIn_t valueStr)
{
    return SSFHTTPHdrFieldIsOnly(h, resp, name, valueStr, false);
}

#define SSF_HTTPD_UT_REQ(path) "GET " path " HTTP/1.1\r\nHost: h\r\n\r\n"
#define SSF_HTTPD_UT_REQ_CLOSE(path) "GET " path " HTTP/1.1\r\nHost: h\r\nConnection: close\r\n\r\n"

/* --------------------------------------------------------------------------------------------- */
/* Tests Respond(), keep-alive, pipelining, HEAD, Date, linger and eviction.                     */
/* --------------------------------------------------------------------------------------------- */
static void _SSFHTTPDUTRespond(void)
{
    static const char two[] = SSF_HTTPD_UT_REQ("/r") SSF_HTTPD_UT_REQ("/r");
    static const char three[] = SSF_HTTPD_UT_REQ("/r") SSF_HTTPD_UT_REQ("/nope")
                                SSF_HTTPD_UT_REQ_CLOSE("/r");
    SSFHTTPDUTChild_t *uc;
    SSFHTTPHdrResponse_t resp;
    const uint8_t *h;
    const uint8_t *body;
    size_t bodyLen;
    size_t off;
    SSFPortTick_t start;
    SSFPortTick_t took;
    SSFPortTick_t t50 = (SSF_TICKS_PER_SEC * 50u) / 1000u;
    uint32_t i;
    uint32_t chunk;

    /* A response, kept alive, then closed quietly after keepAliveIdle */
    _SSFHTTPDUTSetupRsp(t50);
    _SSFHTTPDUTOpen(SSF_HTTPD_UT_REQ("/r"), sizeof(SSF_HTTPD_UT_REQ("/r")) - 1u);
    start = SSFPortGetTick64();
    uc = _SSFHTTPDUTRun(2000u);
    took = SSFPortGetTick64() - start;
    SSF_ASSERT((took >= t50) && (took < (t50 * 10u)));
    off = 0;
    SSF_ASSERT(_SSFHTTPDUTNextResp(uc, &off, false, &resp, &h, &body, &bodyLen) == 200u);
    SSF_ASSERT(off == uc->txLen);
    SSF_ASSERT((bodyLen == 2u) && (memcmp(body, "{}", 2u) == 0));
    SSF_ASSERT(_SSFHTTPDUTHas(h, &resp, "content-type", "application/json"));
    SSF_ASSERT(_SSFHTTPDUTHas(h, &resp, "x-a", "1"));
    SSF_ASSERT(_SSFHTTPDUTHas(h, &resp, "cache-control", "no-store"));
    SSF_ASSERT(SSFHTTPHdrFieldCount(h, &resp, "connection") == 0);
    SSF_ASSERT(SSFHTTPHdrFieldCount(h, &resp, "date") == 0);
    SSF_ASSERT(SSFHTTPHdrFieldCount(h, &resp, "server") == 0);
    SSF_ASSERT(_utRsp.calls == 1u);
    SSF_ASSERT((uc->isOpen == false) && (uc->shutdownCount >= 1u) && (uc->closeCount == 1u));
    SSFHTTPDDeInit();

    /* Still open while keepAliveIdle has not passed */
    _SSFHTTPDUTSetupRsp(SSF_TICKS_PER_SEC);
    _SSFHTTPDUTOpen(SSF_HTTPD_UT_REQ("/r"), sizeof(SSF_HTTPD_UT_REQ("/r")) - 1u);
    _SSFHTTPDUTRunFor(30u);
    SSF_ASSERT(SSFHTTPDConnCount() == 1u);
    SSF_ASSERT((_utChildren[0].txLen > 0) && (_utChildren[0].shutdownCount == 0));
    SSFHTTPDDeInit();

    /* Date when the clock is set, and Server; none when the clock is not or out of range */
    _SSFHTTPDUTSetupRsp(0);
    _utOpts.unixNowFnOpt = _SSFHTTPDUTNow;
    _utOpts.serverNameOpt = "ssf";
    _utNowOk = true;
    _utNow = 784111777ull * SSF_TICKS_PER_SEC + 999u;
    _SSFHTTPDUTOpen(SSF_HTTPD_UT_REQ("/r"), sizeof(SSF_HTTPD_UT_REQ("/r")) - 1u);
    uc = _SSFHTTPDUTRun(2000u);
    off = 0;
    SSF_ASSERT(_SSFHTTPDUTNextResp(uc, &off, false, &resp, &h, &body, &bodyLen) == 200u);
    SSF_ASSERT(_SSFHTTPDUTHas(h, &resp, "date", "Sun, 06 Nov 1994 08:49:37 GMT"));
    SSF_ASSERT(_SSFHTTPDUTHas(h, &resp, "server", "ssf"));
    SSF_ASSERT(_SSFHTTPDUTHas(h, &resp, "connection", "close"));      /* keepAliveIdle 0 */
    SSFHTTPDDeInit();
    for (i = 0; i < 2u; i++)
    {
        _SSFHTTPDUTSetupRsp(0);
        _utOpts.unixNowFnOpt = _SSFHTTPDUTNow;
        _utNowOk = (i == 1u);                                         /* Unset, or 2200 */
        _utNow = ((i == 0) ? 784111777ull : 7258118400ull) * SSF_TICKS_PER_SEC;
        _SSFHTTPDUTOpen(SSF_HTTPD_UT_REQ("/nope"), sizeof(SSF_HTTPD_UT_REQ("/nope")) - 1u);
        uc = _SSFHTTPDUTRun(2000u);
        off = 0;
        SSF_ASSERT(_SSFHTTPDUTNextResp(uc, &off, false, &resp, &h, &body, &bodyLen) == 404u);
        SSF_ASSERT(SSFHTTPHdrFieldCount(h, &resp, "date") == 0);
        SSFHTTPDDeInit();
    }
    _SSFHTTPDUTSetupRsp(0);                                   /* Server-made answers too */
    _utOpts.unixNowFnOpt = _SSFHTTPDUTNow;
    _utNowOk = true;
    _utNow = 0;
    _SSFHTTPDUTOpen("GET / HTTP/1.1\r\n\r\n", 18u);
    uc = _SSFHTTPDUTRun(2000u);
    off = 0;
    SSF_ASSERT(_SSFHTTPDUTNextResp(uc, &off, false, &resp, &h, &body, &bodyLen) == 400u);
    SSF_ASSERT(_SSFHTTPDUTHas(h, &resp, "date", "Thu, 01 Jan 1970 00:00:00 GMT"));
    SSFHTTPDDeInit();

    /* Pipelined requests are answered in order on one connection, however they arrive */
    for (chunk = 0; chunk < 3u; chunk++)
    {
        _SSFHTTPDUTSetupRsp(SSF_TICKS_PER_SEC);
        _utScript.rxChunk = (chunk == 0) ? 0 : (chunk == 1u) ? 1u :
                            (sizeof(SSF_HTTPD_UT_REQ("/r")) - 1u);
        _SSFHTTPDUTOpen(three, sizeof(three) - 1u);
        uc = _SSFHTTPDUTRun(2000u);
        SSF_ASSERT((uc != NULL) && (uc->isOpen == false));
        off = 0;
        SSF_ASSERT(_SSFHTTPDUTNextResp(uc, &off, false, &resp, &h, &body, &bodyLen) == 200u);
        SSF_ASSERT(SSFHTTPHdrFieldCount(h, &resp, "connection") == 0);
        SSF_ASSERT(_SSFHTTPDUTNextResp(uc, &off, false, &resp, &h, &body, &bodyLen) == 404u);
        SSF_ASSERT(SSFHTTPHdrFieldCount(h, &resp, "connection") == 0);   /* 404 keeps it */
        SSF_ASSERT(_SSFHTTPDUTNextResp(uc, &off, false, &resp, &h, &body, &bodyLen) == 200u);
        SSF_ASSERT(_SSFHTTPDUTHas(h, &resp, "connection", "close"));
        SSF_ASSERT(off == uc->txLen);
        SSF_ASSERT(_utRsp.calls == 2u);
        SSFHTTPDDeInit();
    }

    /* maxRequestsPerConn: the last one allowed says close; the rest are not read */
    _SSFHTTPDUTSetupRsp(SSF_TICKS_PER_SEC);
    _utOpts.maxRequestsPerConn = 2u;
    _SSFHTTPDUTOpen(three, sizeof(three) - 1u);
    uc = _SSFHTTPDUTRun(2000u);
    off = 0;
    SSF_ASSERT(_SSFHTTPDUTNextResp(uc, &off, false, &resp, &h, &body, &bodyLen) == 200u);
    SSF_ASSERT(SSFHTTPHdrFieldCount(h, &resp, "connection") == 0);
    SSF_ASSERT(_SSFHTTPDUTNextResp(uc, &off, false, &resp, &h, &body, &bodyLen) == 404u);
    SSF_ASSERT(_SSFHTTPDUTHas(h, &resp, "connection", "close"));
    SSF_ASSERT((off == uc->txLen) && (_utRsp.calls == 1u) && (uc->isOpen == false));
    SSFHTTPDDeInit();

    /* HTTP/1.0: closed unless it asks for keep-alive, which is then confirmed */
    _SSFHTTPDUTSetupRsp(SSF_TICKS_PER_SEC);
    _SSFHTTPDUTOpen("GET /r HTTP/1.0\r\n\r\nGET /r HTTP/1.0\r\n\r\n", 38u);
    uc = _SSFHTTPDUTRun(2000u);
    off = 0;
    SSF_ASSERT(_SSFHTTPDUTNextResp(uc, &off, false, &resp, &h, &body, &bodyLen) == 200u);
    SSF_ASSERT(_SSFHTTPDUTHas(h, &resp, "connection", "close"));
    SSF_ASSERT((off == uc->txLen) && (_utRsp.calls == 1u));
    SSFHTTPDDeInit();
    _SSFHTTPDUTSetupRsp(SSF_TICKS_PER_SEC);
    _SSFHTTPDUTOpen("GET /r HTTP/1.0\r\nConnection: Keep-Alive\r\n\r\nGET /r HTTP/1.0\r\n\r\n",
                    62u);
    uc = _SSFHTTPDUTRun(2000u);
    off = 0;
    SSF_ASSERT(_SSFHTTPDUTNextResp(uc, &off, false, &resp, &h, &body, &bodyLen) == 200u);
    SSF_ASSERT(_SSFHTTPDUTHas(h, &resp, "connection", "keep-alive"));
    SSF_ASSERT(_SSFHTTPDUTNextResp(uc, &off, false, &resp, &h, &body, &bodyLen) == 200u);
    SSF_ASSERT(_SSFHTTPDUTHas(h, &resp, "connection", "close"));
    SSF_ASSERT((off == uc->txLen) && (_utRsp.calls == 2u));
    SSFHTTPDDeInit();

    /* HEAD: Content-Length of the body, no body bytes; the next request still parses */
    _SSFHTTPDUTSetupRsp(SSF_TICKS_PER_SEC);
    _utRsp.bodyOpt = (const uint8_t *)"hello";
    _utRsp.bodyLen = 5u;
    _SSFHTTPDUTOpen("HEAD /r HTTP/1.1\r\nHost: h\r\n\r\n" SSF_HTTPD_UT_REQ_CLOSE("/r"), 76u);
    uc = _SSFHTTPDUTRun(2000u);
    off = 0;
    SSF_ASSERT(_SSFHTTPDUTNextResp(uc, &off, true, &resp, &h, &body, &bodyLen) == 200u);
    SSF_ASSERT(bodyLen == 5u);
    SSF_ASSERT(_SSFHTTPDUTNextResp(uc, &off, false, &resp, &h, &body, &bodyLen) == 200u);
    SSF_ASSERT((bodyLen == 5u) && (memcmp(body, "hello", 5u) == 0) && (off == uc->txLen));
    SSFHTTPDDeInit();

    /* A body that does not fit the tx buffer: Respond() is false, so 500; HEAD needs no room */
    for (i = 0; i < 2u; i++)
    {
        _SSFHTTPDUTSetupRsp(SSF_TICKS_PER_SEC);
        _utRsp.bodyOpt = _utBigBody;
        _utRsp.bodyLen = sizeof(_utBigBody);
        if (i == 0) _SSFHTTPDUTOpen(SSF_HTTPD_UT_REQ("/r"), sizeof(SSF_HTTPD_UT_REQ("/r")) - 1u);
        else _SSFHTTPDUTOpen("HEAD /r HTTP/1.1\r\nHost: h\r\nConnection: close\r\n\r\n", 48u);
        uc = _SSFHTTPDUTRun(2000u);
        off = 0;
        SSF_ASSERT(_SSFHTTPDUTNextResp(uc, &off, (i == 1u), &resp, &h, &body, &bodyLen) ==
                   ((i == 0) ? 500u : 200u));
        SSF_ASSERT(_utRsp.result == (i == 1u));
        if (i == 0) SSF_ASSERT(_SSFHTTPDUTHas(h, &resp, "connection", "close"));
        else SSF_ASSERT(bodyLen == sizeof(_utBigBody));
        SSFHTTPDDeInit();
    }

    /* 204 and 304 carry no Content-Length */
    for (i = 0; i < 2u; i++)
    {
        _SSFHTTPDUTSetupRsp(0);
        _utRsp.status = (i == 0) ? 204u : 304u;
        _utRsp.contentTypeOpt = NULL;
        _utRsp.bodyOpt = NULL;
        _utRsp.bodyLen = 0;
        _SSFHTTPDUTOpen(SSF_HTTPD_UT_REQ("/r"), sizeof(SSF_HTTPD_UT_REQ("/r")) - 1u);
        uc = _SSFHTTPDUTRun(2000u);
        off = 0;
        SSF_ASSERT(_SSFHTTPDUTNextResp(uc, &off, false, &resp, &h, &body, &bodyLen) ==
                   _utRsp.status);
        SSF_ASSERT((off == uc->txLen) && _utRsp.result);
        SSFHTTPDDeInit();
    }

    /* Linger: after a closing response, reads are discarded until the client closes or */
    /* SSF_HTTPD_CONFIG_LINGER_TICKS pass                                                */
    _SSFHTTPDUTSetupRsp(SSF_TICKS_PER_SEC);
    _utScript.isLingerHold = true;
    _utScript.rxChunk = sizeof(SSF_HTTPD_UT_REQ_CLOSE("/r")) - 1u;     /* The rest comes later */
    _SSFHTTPDUTOpen(SSF_HTTPD_UT_REQ_CLOSE("/r") "GARBAGE" SSF_HTTPD_UT_REQ("/r"), 82u);
    start = SSFPortGetTick64();
    uc = _SSFHTTPDUTRun(SSF_HTTPD_UT_LINGER_MS * 3u);
    took = SSFPortGetTick64() - start;
    SSF_ASSERT((took >= SSF_HTTPD_CONFIG_LINGER_TICKS) &&
               (took < (SSF_HTTPD_CONFIG_LINGER_TICKS + (SSF_TICKS_PER_SEC / 2u))));
    SSF_ASSERT((uc->isOpen == false) && (uc->rxPos == 82u) && (_utRsp.calls == 1u));
    off = 0;
    SSF_ASSERT(_SSFHTTPDUTNextResp(uc, &off, false, &resp, &h, &body, &bodyLen) == 200u);
    SSF_ASSERT(off == uc->txLen);
    SSFHTTPDDeInit();
    _SSFHTTPDUTSetupRsp(SSF_TICKS_PER_SEC);           /* The client never stops sending (HTTPD-3) */
    _utScript.isLingerSend = true;
    _SSFHTTPDUTOpen(SSF_HTTPD_UT_REQ_CLOSE("/r"), sizeof(SSF_HTTPD_UT_REQ_CLOSE("/r")) - 1u);
    start = SSFPortGetTick64();
    uc = _SSFHTTPDUTRun(SSF_HTTPD_UT_LINGER_MS * 3u);
    took = SSFPortGetTick64() - start;
    SSF_ASSERT((took >= SSF_HTTPD_CONFIG_LINGER_TICKS) &&
               (took < (SSF_HTTPD_CONFIG_LINGER_TICKS + (SSF_TICKS_PER_SEC / 2u))));
    SSF_ASSERT((uc->isOpen == false) && (_utRsp.calls == 1u));
    SSFHTTPDDeInit();
    _SSFHTTPDUTSetupRsp(SSF_TICKS_PER_SEC);                     /* The client closes: at once */
    _SSFHTTPDUTOpen(SSF_HTTPD_UT_REQ_CLOSE("/r"), sizeof(SSF_HTTPD_UT_REQ_CLOSE("/r")) - 1u);
    start = SSFPortGetTick64();
    uc = _SSFHTTPDUTRun(2000u);
    SSF_ASSERT(((SSFPortGetTick64() - start) < t50) && (uc->isOpen == false));
    SSFHTTPDDeInit();

    /* headTimeout restarts when the next request begins, however long the last one took */
    _SSFHTTPDUTSetupRsp(SSF_TICKS_PER_SEC);
    _utOpts.headTimeout = t50;
    _utScript.sendGap = t50 * 2u;
    _utScript.rxChunk = sizeof(SSF_HTTPD_UT_REQ("/r")) - 1u;
    _SSFHTTPDUTOpen(two, sizeof(two) - 1u);
    _SSFHTTPDUTRunFor(500u);
    uc = &_utChildren[0];
    off = 0;
    SSF_ASSERT(_SSFHTTPDUTNextResp(uc, &off, false, &resp, &h, &body, &bodyLen) == 200u);
    SSF_ASSERT(_SSFHTTPDUTNextResp(uc, &off, false, &resp, &h, &body, &bodyLen) == 200u);
    SSFHTTPDDeInit();

    /* A partial next head gets headTimeout from its first byte, not keepAliveIdle */
    _SSFHTTPDUTSetupRsp(SSF_TICKS_PER_SEC * 10u);
    _utOpts.headTimeout = t50;
    _utScript.rxChunk = sizeof(SSF_HTTPD_UT_REQ("/r")) - 1u;
    _SSFHTTPDUTOpen(SSF_HTTPD_UT_REQ("/r") "GET /r HT", sizeof(SSF_HTTPD_UT_REQ("/r")) + 8u);
    uc = _SSFHTTPDUTRun(1000u);
    SSF_ASSERT((uc != NULL) && (uc->isOpen == false));
    off = 0;
    SSF_ASSERT(_SSFHTTPDUTNextResp(uc, &off, false, &resp, &h, &body, &bodyLen) == 200u);
    SSF_ASSERT(_SSFHTTPDUTNextResp(uc, &off, false, &resp, &h, &body, &bodyLen) == 408u);
    SSFHTTPDDeInit();

    /* Empty lines after a request leave the connection idle: closed quietly at keepAliveIdle */
    _SSFHTTPDUTSetupRsp(t50);
    _SSFHTTPDUTOpen(SSF_HTTPD_UT_REQ("/r") "\r\n\r\n", sizeof(SSF_HTTPD_UT_REQ("/r")) + 3u);
    uc = _SSFHTTPDUTRun(2000u);
    SSF_ASSERT((uc != NULL) && (uc->isOpen == false));
    off = 0;
    SSF_ASSERT(_SSFHTTPDUTNextResp(uc, &off, false, &resp, &h, &body, &bodyLen) == 200u);
    SSF_ASSERT(off == uc->txLen);
    SSFHTTPDDeInit();

    /* The contract of Respond(), checked from inside a handler */
    _SSFHTTPDUTSetupRsp(0);
    _SSFHTTPDUTOpen(SSF_HTTPD_UT_REQ("/p"), sizeof(SSF_HTTPD_UT_REQ("/p")) - 1u);
    uc = _SSFHTTPDUTRun(2000u);
    off = 0;
    SSF_ASSERT(_SSFHTTPDUTNextResp(uc, &off, false, &resp, &h, &body, &bodyLen) == 200u);
    SSF_ASSERT(_SSFHTTPDUTHas(h, &resp, "x-a", "") && (bodyLen == 0) && (_utRsp.calls == 1u));
    SSFHTTPDDeInit();
}

/* --------------------------------------------------------------------------------------------- */
/* Tests that a waiting connection replaces the longest-idle one when every slot is busy (D08).  */
/* --------------------------------------------------------------------------------------------- */
static void _SSFHTTPDUTEviction(void)
{
    uint32_t i;
    uint32_t open;

    /* Fill every slot with a kept-alive connection, each idle a little longer than the next */
    _SSFHTTPDUTSetupRsp(SSF_TICKS_PER_SEC * 10u);
    _utScript.rxData = (const uint8_t *)SSF_HTTPD_UT_REQ("/r");
    _utScript.rxDataLen = sizeof(SSF_HTTPD_UT_REQ("/r")) - 1u;
    SSFHTTPDInit();
    SSF_ASSERT(SSFHTTPDStart(&_utOpts));
    for (i = 0; i < SSF_HTTPD_CONFIG_MAX_CONNS; i++)
    {
        _utListeners[0].pending = 1u;
        _SSFHTTPDUTRunFor(5u);
        SSF_ASSERT(SSFHTTPDConnCount() == (i + 1u));
        SSF_ASSERT(_utChildren[i].isOpen && (_utChildren[i].txLen > 0));
    }
    SSF_ASSERT(_utRsp.calls == SSF_HTTPD_CONFIG_MAX_CONNS);

    /* Nothing waiting: no one is closed */
    _SSFHTTPDUTRunFor(5u);
    SSF_ASSERT(_SSFHTTPDUTOpenChildren() == SSF_HTTPD_CONFIG_MAX_CONNS);

    /* One waiting: the longest idle, child 0, makes room; the newcomer is served */
    _utListeners[0].pending = 1u;
    _SSFHTTPDUTRunFor(5u);
    SSF_ASSERT(_utListeners[0].pending == 0);
    SSF_ASSERT(SSFHTTPDConnCount() == SSF_HTTPD_CONFIG_MAX_CONNS);
    SSF_ASSERT((_utChildren[0].isOpen == false) && (_utChildren[0].closeCount == 1u));
    SSF_ASSERT(_utChildren[SSF_HTTPD_CONFIG_MAX_CONNS].isOpen);       /* The spare took it */
    SSF_ASSERT(_utChildren[SSF_HTTPD_CONFIG_MAX_CONNS].txLen > 0);
    SSF_ASSERT(_utRsp.calls == (SSF_HTTPD_CONFIG_MAX_CONNS + 1u));

    /* Another: now child 1 is the longest idle, not the newcomer; child 0 is the new spare */
    _utListeners[0].pending = 1u;
    _SSFHTTPDUTRunFor(5u);
    if (SSF_HTTPD_CONFIG_MAX_CONNS > 1u)
    {
        SSF_ASSERT((_utChildren[1].isOpen == false) && (_utChildren[1].closeCount == 1u));
        SSF_ASSERT(_utChildren[SSF_HTTPD_CONFIG_MAX_CONNS].isOpen);
    }
    SSF_ASSERT(_utChildren[0].isOpen && (_utChildren[0].txLen > 0));
    SSF_ASSERT(_utRsp.calls == (SSF_HTTPD_CONFIG_MAX_CONNS + 2u));
    for (open = 0, i = 0; i < SSF_HTTPD_UT_CHILDREN; i++) { if (_utChildren[i].isOpen) open++; }
    SSF_ASSERT(open == SSF_HTTPD_CONFIG_MAX_CONNS);

    /* Every slot busy but none idle: not accepted, left in the backlog */
    SSFHTTPDDeInit();
    _SSFHTTPDUTSetupRsp(SSF_TICKS_PER_SEC * 10u);
    _utScript.rxData = (const uint8_t *)"GET /r";
    _utScript.rxDataLen = 6u;
    SSFHTTPDInit();
    SSF_ASSERT(SSFHTTPDStart(&_utOpts));
    _utListeners[0].pending = SSF_HTTPD_CONFIG_MAX_CONNS + 1u;
    _SSFHTTPDUTRunFor(20u);
    SSF_ASSERT((SSFHTTPDConnCount() == SSF_HTTPD_CONFIG_MAX_CONNS) &&
               (_utListeners[0].pending == 1u));
    SSF_ASSERT(_utChildren[SSF_HTTPD_CONFIG_MAX_CONNS].isOpen == false);
    SSFHTTPDDeInit();
}

/* --------------------------------------------------------------------------------------------- */
/* What the body test handler saw                                                                */
/* --------------------------------------------------------------------------------------------- */
static uint32_t _utBodyCalls;
static uint8_t _utBody[SSF_HTTPD_CONFIG_RX_BUF_SIZE];
static size_t _utBodyLen;

/* --------------------------------------------------------------------------------------------- */
/* A handler that records the request body, checks its NUL, and responds 200 "ok".               */
/* --------------------------------------------------------------------------------------------- */
static void _SSFHTTPDUTBodyRecord(void *ctx, SSFHTTPDReq_t *req)
{
    static const uint8_t *b;         /* static: kept across the assertion longjmps */
    static size_t bLen;

    (void)ctx;
    _utBodyCalls++;
    SSFHTTPDGetBody(req, &b, &bLen);
    SSF_ASSERT((b != NULL) && (bLen < sizeof(_utBody)) && (b[bLen] == 0));
    memcpy(_utBody, b, bLen);
    _utBodyLen = bLen;
    SSF_ASSERT_TEST(SSFHTTPDGetBody(req, NULL, &bLen));
    SSF_ASSERT_TEST(SSFHTTPDGetBody(req, &b, NULL));
    SSF_ASSERT(SSFHTTPDRespond(req, 200u, NULL, NULL, 0, (const uint8_t *)"ok", 2u));
}

static const SSFHTTPDRoute_t _utBodyRoutes[] =
{
    { "POST", "/buf", _SSFHTTPDUTBodyRecord, SSF_HTTPD_BODY_BUFFERED, 0, NULL, NULL, NULL },
    { "POST", "/cap8", _SSFHTTPDUTBodyRecord, SSF_HTTPD_BODY_BUFFERED, 8u, NULL, NULL, NULL },
    { NULL, "/none", _SSFHTTPDUTBodyRecord, SSF_HTTPD_BODY_NONE, 0, NULL, NULL, NULL },
    { "POST", "/big", _SSFHTTPDUTBodyRecord, SSF_HTTPD_BODY_BUFFERED, 1000000u, NULL, NULL, NULL }
};

/* --------------------------------------------------------------------------------------------- */
/* Sets up one listener with the body routes, the fallback if isFallback, and rx chunk size.     */
/* --------------------------------------------------------------------------------------------- */
static void _SSFHTTPDUTSetupBody(size_t chunk, bool isFallback)
{
    _SSFHTTPDUTSetup(1u);
    _utOpts.routesOpt = _utBodyRoutes;
    _utOpts.routeCount = (uint16_t)(sizeof(_utBodyRoutes) / sizeof(_utBodyRoutes[0]));
    _utOpts.keepAliveIdle = (SSF_TICKS_PER_SEC * 20u) / 1000u;
    if (isFallback) _utOpts.fallbackFnOpt = _SSFHTTPDUTBodyRecord;
    _utScript.rxChunk = chunk;
    _utBodyCalls = 0;
    _utBodyLen = 0;
    memset(_utBody, 0, sizeof(_utBody));
}

/* --------------------------------------------------------------------------------------------- */
/* Sends data in chunks of chunk bytes; returns the child once the server is done with it.       */
/* --------------------------------------------------------------------------------------------- */
static SSFHTTPDUTChild_t *_SSFHTTPDUTBodyRun(const char *data, size_t dataLen, size_t chunk,
                                             bool isFallback)
{
    _SSFHTTPDUTSetupBody(chunk, isFallback);
    _SSFHTTPDUTOpen(data, dataLen);
    return _SSFHTTPDUTRun(2000u);
}

/* --------------------------------------------------------------------------------------------- */
/* Checks the next response is status, closing if isClose; returns its body length.              */
/* --------------------------------------------------------------------------------------------- */
static size_t _SSFHTTPDUTBodyResp(const SSFHTTPDUTChild_t *uc, size_t *offInOut, uint16_t status,
                                  bool isClose)
{
    SSFHTTPHdrResponse_t resp;
    const uint8_t *h = NULL;
    const uint8_t *body = NULL;
    size_t bodyLen = 0;

    SSF_ASSERT(_SSFHTTPDUTNextResp(uc, offInOut, false, &resp, &h, &body, &bodyLen) == status);
    SSF_ASSERT((SSFHTTPHdrFieldIsOnly(h, &resp, "connection", "close", true)) == isClose);
    return bodyLen;
}

#define SSF_HTTPD_UT_POST(path, fields) "POST " path " HTTP/1.1\r\nHost: h\r\n" fields "\r\n"
#define SSF_HTTPD_UT_CL(n) "Content-Length: " #n "\r\n"
#define SSF_HTTPD_UT_TE "Transfer-Encoding: chunked\r\n"
/* A chunk extension and a trailer field where the parser's limits take them */
#if SSF_HTTP_CONFIG_MAX_CHUNK_LINE >= 7u
#define SSF_HTTPD_UT_EXT ";ext=1"
#else
#define SSF_HTTPD_UT_EXT ""
#endif
#if SSF_HTTP_CONFIG_MAX_TRAILER_SIZE >= 8u
#define SSF_HTTPD_UT_TRAILER "X-T: 1\r\n"
#else
#define SSF_HTTPD_UT_TRAILER ""
#endif
#define SSF_HTTPD_UT_ONE "5" SSF_HTTPD_UT_EXT "\r\nhello\r\n6\r\n world\r\n0\r\n" \
                         SSF_HTTPD_UT_TRAILER "\r\n"

/* --------------------------------------------------------------------------------------------- */
/* Tests request bodies: framing, buffering, limits, errors and timeouts.                        */
/* --------------------------------------------------------------------------------------------- */
static void _SSFHTTPDUTBodies(void)
{
    static const char cl[] = SSF_HTTPD_UT_POST("/buf", SSF_HTTPD_UT_CL(5)) "hello"
                             SSF_HTTPD_UT_REQ_CLOSE("/none");
    static const char one[] = SSF_HTTPD_UT_POST("/buf", SSF_HTTPD_UT_TE) SSF_HTTPD_UT_ONE;
    static const char ch[] = SSF_HTTPD_UT_POST("/buf", SSF_HTTPD_UT_TE) SSF_HTTPD_UT_ONE
                             SSF_HTTPD_UT_REQ_CLOSE("/none");
    static char big[SSF_HTTPD_CONFIG_RX_BUF_SIZE * 8u];
    static const size_t chunks[] = { 0, 1u, 7u, 64u };
    SSFHTTPDUTChild_t *uc;
    size_t off;
    size_t n;
    size_t room;
    size_t headLen;
    uint32_t i;
    SSFPortTick_t start;
    SSFPortTick_t took;
    SSFPortTick_t t50 = (SSF_TICKS_PER_SEC * 50u) / 1000u;

    /* Content-Length and chunked bodies, delivered any way; the next request still parses */
    for (i = 0; i < (sizeof(chunks) / sizeof(chunks[0])); i++)
    {
        uc = _SSFHTTPDUTBodyRun(cl, sizeof(cl) - 1u, chunks[i], false);
        off = 0;
        SSF_ASSERT(_SSFHTTPDUTBodyResp(uc, &off, 200u, false) == 2u);
        (void)_SSFHTTPDUTBodyResp(uc, &off, 200u, true);
        SSF_ASSERT((off == uc->txLen) && (_utBodyCalls == 2u) && (_utBodyLen == 0));
        SSFHTTPDDeInit();

        uc = _SSFHTTPDUTBodyRun(one, sizeof(one) - 1u, chunks[i], false);
        SSF_ASSERT((_utBodyLen == 11u) && (memcmp(_utBody, "hello world", 11u) == 0));
        SSFHTTPDDeInit();

        uc = _SSFHTTPDUTBodyRun(ch, sizeof(ch) - 1u, chunks[i], false);
        off = 0;
        (void)_SSFHTTPDUTBodyResp(uc, &off, 200u, false);
        (void)_SSFHTTPDUTBodyResp(uc, &off, 200u, true);
        SSF_ASSERT((off == uc->txLen) && (_utBodyCalls == 2u));
        SSFHTTPDDeInit();
    }
    {
        static const char cl1[] = SSF_HTTPD_UT_POST("/buf", SSF_HTTPD_UT_CL(5)) "hello";

        uc = _SSFHTTPDUTBodyRun(cl1, sizeof(cl1) - 1u, 0, false);
        SSF_ASSERT((_utBodyLen == 5u) && (memcmp(_utBody, "hello", 5u) == 0));
        SSFHTTPDDeInit();
    }

    /* Empty bodies: Content-Length 0, and a chunked body with no data, even on a NONE route */
    {
        static const char empty[] = SSF_HTTPD_UT_POST("/none", SSF_HTTPD_UT_CL(0))
                                    SSF_HTTPD_UT_POST("/none", SSF_HTTPD_UT_TE) "0\r\n\r\n"
                                    SSF_HTTPD_UT_REQ_CLOSE("/none");

        uc = _SSFHTTPDUTBodyRun(empty, sizeof(empty) - 1u, 0, false);
        off = 0;
        (void)_SSFHTTPDUTBodyResp(uc, &off, 200u, false);
        (void)_SSFHTTPDUTBodyResp(uc, &off, 200u, false);
        (void)_SSFHTTPDUTBodyResp(uc, &off, 200u, true);
        SSF_ASSERT((_utBodyCalls == 3u) && (_utBodyLen == 0));
        SSFHTTPDDeInit();
    }

    /* 413: over maxBodyLen, over the buffer, or any body on a NONE route; then closed */
    {
        static const char *over[] =
        { SSF_HTTPD_UT_POST("/cap8", SSF_HTTPD_UT_CL(9)) "123456789",
          SSF_HTTPD_UT_POST("/cap8", SSF_HTTPD_UT_TE) "5\r\n12345\r\n4\r\n6789\r\n0\r\n\r\n",
          SSF_HTTPD_UT_POST("/none", SSF_HTTPD_UT_CL(1)) "1",
          SSF_HTTPD_UT_POST("/none", SSF_HTTPD_UT_TE) "1\r\n1\r\n0\r\n\r\n",
          SSF_HTTPD_UT_POST("/cap8", SSF_HTTPD_UT_CL(18446744073709551615)) };
        static const char ok8[] = SSF_HTTPD_UT_POST("/cap8", SSF_HTTPD_UT_CL(8)) "12345678";
        static const char ok8c[] = SSF_HTTPD_UT_POST("/cap8", SSF_HTTPD_UT_TE)
                                   "5\r\n12345\r\n3\r\n678\r\n0\r\n\r\n";

        for (i = 0; i < (sizeof(over) / sizeof(over[0])); i++)
        {
            uc = _SSFHTTPDUTBodyRun(over[i], strlen(over[i]), 0, false);
            off = 0;
            (void)_SSFHTTPDUTBodyResp(uc, &off, 413u, true);
            SSF_ASSERT((off == uc->txLen) && (_utBodyCalls == 0) && (uc->isOpen == false));
            SSFHTTPDDeInit();
        }
        uc = _SSFHTTPDUTBodyRun(ok8, sizeof(ok8) - 1u, 0, false);
        SSF_ASSERT((_utBodyCalls == 1u) && (_utBodyLen == 8u));
        SSFHTTPDDeInit();
        uc = _SSFHTTPDUTBodyRun(ok8c, sizeof(ok8c) - 1u, 1u, false);
        SSF_ASSERT((_utBodyCalls == 1u) && (_utBodyLen == 8u));
        SSFHTTPDDeInit();
    }

    /* The buffer's room after the head, less one for the NUL, is the most a body can be */
    for (i = 0; i < 4u; i++)
    {
        bool isChunked = (i >= 2u);
        bool isOver = ((i & 1u) == 1u);

        n = (size_t)snprintf(big, sizeof(big), "POST /big HTTP/1.1\r\nHost: h\r\n%s\r\n",
                             isChunked ? SSF_HTTPD_UT_TE : "Content-Length: 00000\r\n");
        headLen = n;
        room = SSF_HTTPD_CONFIG_RX_BUF_SIZE - headLen - 1u + (isOver ? 1u : 0);
        if (isChunked)
        {
            /* Chunks of 1 byte, so the framing is larger than the buffer */
            size_t k;

            for (k = 0; (k < room) && ((n + 16u) < sizeof(big)); k++)
            {
                memcpy(&big[n], "1\r\nx\r\n", 6u);
                n += 6u;
            }
            SSF_ASSERT(k == room);
            memcpy(&big[n], "0\r\n\r\n", 5u);
            n += 5u;
        }
        else
        {
            char num[6];

            SSF_ASSERT(snprintf(num, sizeof(num), "%05u", (unsigned)room) == 5);
            memcpy(&big[headLen - 9u], num, 5u);
            memset(&big[n], 'x', room);
            n += room;
        }
        uc = _SSFHTTPDUTBodyRun(big, n, 0, false);
        off = 0;
        (void)_SSFHTTPDUTBodyResp(uc, &off, isOver ? 413u : 200u, isOver);
        SSF_ASSERT(_utBodyCalls == (isOver ? 0 : 1u));
        if (isOver == false) SSF_ASSERT((_utBodyLen == room) && (_utBody[room - 1u] == 'x'));
        SSFHTTPDDeInit();
    }

    /* Framing errors: 400 or 501, then closed */
    {
        static const struct { const char *req; uint16_t status; } bad[] =
        {
            { SSF_HTTPD_UT_POST("/buf", SSF_HTTPD_UT_TE SSF_HTTPD_UT_CL(5)) "0\r\n\r\n", 400u },
            { SSF_HTTPD_UT_POST("/buf", SSF_HTTPD_UT_CL(5) SSF_HTTPD_UT_TE) "0\r\n\r\n", 400u },
            { "POST /buf HTTP/1.0\r\n" SSF_HTTPD_UT_TE "\r\n0\r\n\r\n", 400u },
            { SSF_HTTPD_UT_POST("/buf", "Transfer-Encoding: gzip\r\n") "x", 400u },
            { SSF_HTTPD_UT_POST("/buf", "Transfer-Encoding: chunked, chunked\r\n") "x", 400u },
            { SSF_HTTPD_UT_POST("/buf", "Transfer-Encoding: gzip, chunked\r\n") "0\r\n\r\n",
              501u },
            { SSF_HTTPD_UT_POST("/buf", "Transfer-Encoding: gzip\r\n" SSF_HTTPD_UT_TE)
              "0\r\n\r\n", 501u },
            { SSF_HTTPD_UT_POST("/buf", "Transfer-Encoding: gzip, chunked\r\n"
                                SSF_HTTPD_UT_CL(5)) "0\r\n\r\n", 400u },
            { SSF_HTTPD_UT_POST("/buf", "Content-Length: abc\r\n") "x", 400u },
            { SSF_HTTPD_UT_POST("/buf", "Content-Length: 5, 6\r\n") "hello", 400u },
            { SSF_HTTPD_UT_POST("/buf", SSF_HTTPD_UT_CL(5) SSF_HTTPD_UT_CL(6)) "hello", 400u },
            { SSF_HTTPD_UT_POST("/buf", SSF_HTTPD_UT_TE) "zz\r\nhello\r\n0\r\n\r\n", 400u },
            { SSF_HTTPD_UT_POST("/buf", SSF_HTTPD_UT_TE) "5\r\nhelloX\r\n0\r\n\r\n", 400u },
            { SSF_HTTPD_UT_POST("/nope", SSF_HTTPD_UT_TE SSF_HTTPD_UT_CL(5)) "", 400u }
        };

        for (i = 0; i < (sizeof(bad) / sizeof(bad[0])); i++)
        {
            uc = _SSFHTTPDUTBodyRun(bad[i].req, strlen(bad[i].req), 0, false);
            off = 0;
            (void)_SSFHTTPDUTBodyResp(uc, &off, bad[i].status, true);
            SSF_ASSERT((off == uc->txLen) && (_utBodyCalls == 0) && (uc->isOpen == false));
            SSFHTTPDDeInit();
        }
    }
    {
        static const char rep[] = SSF_HTTPD_UT_POST("/buf", "Content-Length: 5, 5\r\n") "hello";

        uc = _SSFHTTPDUTBodyRun(rep, sizeof(rep) - 1u, 0, false);
        SSF_ASSERT((_utBodyCalls == 1u) && (_utBodyLen == 5u));     /* Repeats of one value */
        SSFHTTPDDeInit();
    }

    /* chunked beside empty list elements is chunked alone (RFC 9110 5.6.1.2) */
    {
        static const char *alone[] =
        {
            SSF_HTTPD_UT_POST("/buf", "Transfer-Encoding: chunked,\r\n") "5\r\nhello\r\n0\r\n\r\n",
            SSF_HTTPD_UT_POST("/buf", "Transfer-Encoding:\r\n" SSF_HTTPD_UT_TE)
            "5\r\nhello\r\n0\r\n\r\n"
        };

        for (i = 0; i < (sizeof(alone) / sizeof(alone[0])); i++)
        {
            uc = _SSFHTTPDUTBodyRun(alone[i], strlen(alone[i]), 0, false);
            off = 0;
            (void)_SSFHTTPDUTBodyResp(uc, &off, 200u, false);
            SSF_ASSERT((_utBodyCalls == 1u) && (_utBodyLen == 5u) &&
                       (memcmp(_utBody, "hello", 5u) == 0));
            SSFHTTPDDeInit();
        }
    }

    /* Answers made without reading a body close the connection unless it is empty */
    {
        static const char nope[] = SSF_HTTPD_UT_POST("/nope", SSF_HTTPD_UT_CL(3)) "abc"
                                   SSF_HTTPD_UT_REQ("/none");
        static const char nope0[] = SSF_HTTPD_UT_POST("/nope", SSF_HTTPD_UT_CL(0))
                                    "PUT /buf HTTP/1.1\r\nHost: h\r\n" SSF_HTTPD_UT_CL(1) "\r\nx"
                                    SSF_HTTPD_UT_REQ_CLOSE("/none");

        uc = _SSFHTTPDUTBodyRun(nope, sizeof(nope) - 1u, 0, false);
        off = 0;
        (void)_SSFHTTPDUTBodyResp(uc, &off, 404u, true);
        SSF_ASSERT((off == uc->txLen) && (_utBodyCalls == 0));
        SSFHTTPDDeInit();
        uc = _SSFHTTPDUTBodyRun(nope0, sizeof(nope0) - 1u, 0, false);
        off = 0;
        (void)_SSFHTTPDUTBodyResp(uc, &off, 404u, false);
        (void)_SSFHTTPDUTBodyResp(uc, &off, 405u, true);              /* Body unread */
        SSF_ASSERT((off == uc->txLen) && (_utBodyCalls == 0));
        SSFHTTPDDeInit();
    }

    /* The fallback gets the body, buffered */
    {
        static const char other[] = SSF_HTTPD_UT_POST("/other", SSF_HTTPD_UT_CL(3)) "abc";

        uc = _SSFHTTPDUTBodyRun(other, sizeof(other) - 1u, 0, true);
        SSF_ASSERT((_utBodyCalls == 1u) && (_utBodyLen == 3u) &&
                   (memcmp(_utBody, "abc", 3u) == 0));
        SSFHTTPDDeInit();
    }

    /* bodyIdleTimeout: the body stalls; 408 and close */
    for (i = 0; i < 2u; i++)
    {
        static const char *stall[] = { SSF_HTTPD_UT_POST("/buf", SSF_HTTPD_UT_CL(10)) "abc",
                                       SSF_HTTPD_UT_POST("/buf", SSF_HTTPD_UT_TE) "a\r\nabc" };

        _SSFHTTPDUTSetupBody(0, false);
        _utOpts.bodyIdleTimeout = t50;
        _SSFHTTPDUTOpen(stall[i], strlen(stall[i]));
        start = SSFPortGetTick64();
        uc = _SSFHTTPDUTRun(2000u);
        took = SSFPortGetTick64() - start;
        SSF_ASSERT((took >= t50) && (took < (t50 * 10u)));
        off = 0;
        (void)_SSFHTTPDUTBodyResp(uc, &off, 408u, true);
        SSF_ASSERT(_utBodyCalls == 0);
        SSFHTTPDDeInit();
    }

    /* Bytes arriving restart it: a slow body, each byte in time, is read */
    {
        static const char slow[] = SSF_HTTPD_UT_POST("/buf", SSF_HTTPD_UT_CL(10)) "0123456789";

        _SSFHTTPDUTSetupBody(1u, false);
        _utOpts.headTimeout = SSF_TICKS_PER_SEC * 10u;   /* The head arrives byte by byte too */
        _utOpts.bodyIdleTimeout = t50 * 4u;              /* Room for a host stall per gap */
        _utScript.rxGap = t50 / 2u;
        _SSFHTTPDUTOpen(slow, sizeof(slow) - 1u);
        start = SSFPortGetTick64();
        (void)_SSFHTTPDUTRun(10000u);
        SSF_ASSERT((SSFPortGetTick64() - start) > (t50 * 4u));
        SSF_ASSERT((_utBodyCalls == 1u) && (_utBodyLen == 10u));
        SSFHTTPDDeInit();
    }

    /* The client closes mid-body: closed, nothing sent */
    for (i = 0; i < 2u; i++)
    {
        static const char *cut[] = { SSF_HTTPD_UT_POST("/buf", SSF_HTTPD_UT_CL(10)) "abc",
                                     SSF_HTTPD_UT_POST("/buf", SSF_HTTPD_UT_TE) "a\r\nabc" };

        _SSFHTTPDUTSetupBody(0, false);
        _utScript.rxEndResult = SSF_NET_IO_CLOSED;
        _SSFHTTPDUTOpen(cut[i], strlen(cut[i]));
        uc = _SSFHTTPDUTRun(2000u);
        SSF_ASSERT((uc->isOpen == false) && (uc->txLen == 0) && (_utBodyCalls == 0));
        SSFHTTPDDeInit();
    }
}

#define SSF_HTTPD_UT_100 "HTTP/1.1 100 Continue\r\n\r\n"
#define SSF_HTTPD_UT_EXPECT "Expect: 100-continue\r\n"

/* --------------------------------------------------------------------------------------------- */
/* Returns true if uc's sent bytes at *offInOut are 100 Continue, and steps past it.             */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFHTTPDUTIs100(const SSFHTTPDUTChild_t *uc, size_t *offInOut)
{
    size_t len = sizeof(SSF_HTTPD_UT_100) - 1u;

    if (((uc->txLen - *offInOut) < len) ||
        (memcmp(&uc->tx[*offInOut], SSF_HTTPD_UT_100, len) != 0)) return false;
    *offInOut += len;
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Tests Expect: 100 Continue before an accepted body, none before a refusal, 417 otherwise.     */
/* --------------------------------------------------------------------------------------------- */
static void _SSFHTTPDUTExpect(void)
{
    static const size_t chunks[] = { 0, 1u, 5u };
    SSFHTTPDUTChild_t *uc;
    size_t off;
    uint32_t i;
    uint32_t j;
    SSFPortTick_t t50 = (SSF_TICKS_PER_SEC * 50u) / 1000u;

    /* An accepted body gets 100 Continue first, however it is framed or the interim is sent */
    for (i = 0; i < 5u; i++)
    {
        static const char *ok[] =
        {
            SSF_HTTPD_UT_POST("/buf", "Expect: ,100-CONTINUE ,\t100-continue\t,\t,\r\n"
                              SSF_HTTPD_UT_CL(5)) "hello" SSF_HTTPD_UT_REQ_CLOSE("/none"),
            SSF_HTTPD_UT_POST("/buf", SSF_HTTPD_UT_EXPECT SSF_HTTPD_UT_CL(5)) "hello"
            SSF_HTTPD_UT_REQ_CLOSE("/none"),
            SSF_HTTPD_UT_POST("/buf", SSF_HTTPD_UT_EXPECT SSF_HTTPD_UT_TE)
            "5\r\nhello\r\n0\r\n\r\n" SSF_HTTPD_UT_REQ_CLOSE("/none"),
            SSF_HTTPD_UT_POST("/buf", "Expect: 100-Continue\r\n" SSF_HTTPD_UT_CL(5)) "hello"
            SSF_HTTPD_UT_REQ_CLOSE("/none"),
            SSF_HTTPD_UT_POST("/buf", SSF_HTTPD_UT_EXPECT SSF_HTTPD_UT_EXPECT
                              SSF_HTTPD_UT_CL(5)) "hello" SSF_HTTPD_UT_REQ_CLOSE("/none")
        };

        for (j = 0; j < (sizeof(chunks) / sizeof(chunks[0])); j++)
        {
            _SSFHTTPDUTSetupBody(chunks[j], false);
            _utScript.txChunk = chunks[j];
            _SSFHTTPDUTOpen(ok[i], strlen(ok[i]));
            uc = _SSFHTTPDUTRun(2000u);
            off = 0;
            SSF_ASSERT(_SSFHTTPDUTIs100(uc, &off));
            (void)_SSFHTTPDUTBodyResp(uc, &off, 200u, false);
            SSF_ASSERT((_utBodyLen == 0) && (_utBodyCalls == 2u));
            (void)_SSFHTTPDUTBodyResp(uc, &off, 200u, true);
            SSF_ASSERT(off == uc->txLen);
            SSFHTTPDDeInit();
        }
        uc = _SSFHTTPDUTBodyRun(ok[i], (size_t)(strstr(ok[i], "GET ") - ok[i]), 0, false);
        SSF_ASSERT((_utBodyLen == 5u) && (memcmp(_utBody, "hello", 5u) == 0));
        SSFHTTPDDeInit();
    }

    /* Each request of a connection gets its own: after a response, then not for the next */
    {
        static const char seq[] = SSF_HTTPD_UT_REQ("/none")
                                  SSF_HTTPD_UT_POST("/buf", SSF_HTTPD_UT_EXPECT SSF_HTTPD_UT_CL(1))
                                  "x" SSF_HTTPD_UT_POST("/buf", SSF_HTTPD_UT_CL(1)) "y"
                                  SSF_HTTPD_UT_REQ_CLOSE("/none");

        uc = _SSFHTTPDUTBodyRun(seq, sizeof(seq) - 1u, 0, false);
        off = 0;
        (void)_SSFHTTPDUTBodyResp(uc, &off, 200u, false);
        SSF_ASSERT(_SSFHTTPDUTIs100(uc, &off));
        (void)_SSFHTTPDUTBodyResp(uc, &off, 200u, false);
        SSF_ASSERT(_SSFHTTPDUTIs100(uc, &off) == false);
        (void)_SSFHTTPDUTBodyResp(uc, &off, 200u, false);
        (void)_SSFHTTPDUTBodyResp(uc, &off, 200u, true);
        SSF_ASSERT((off == uc->txLen) && (_utBodyCalls == 4u));
        SSFHTTPDDeInit();
    }

    /* No 100 Continue: no body, HTTP/1.0, or a refusal (413, 404, 405), which also closes */
    {
        static const struct { const char *req; uint16_t status; bool isClose; } no[] =
        {
            { SSF_HTTPD_UT_POST("/buf", SSF_HTTPD_UT_EXPECT) SSF_HTTPD_UT_REQ("/none"), 200u,
              false },
            { SSF_HTTPD_UT_POST("/buf", SSF_HTTPD_UT_EXPECT SSF_HTTPD_UT_CL(0))
              SSF_HTTPD_UT_REQ("/none"), 200u, false },
            { "POST /buf HTTP/1.0\r\n" SSF_HTTPD_UT_EXPECT SSF_HTTPD_UT_CL(5) "\r\nhello", 200u,
              true },
            { SSF_HTTPD_UT_POST("/cap8", SSF_HTTPD_UT_EXPECT SSF_HTTPD_UT_CL(9)), 413u, true },
            { SSF_HTTPD_UT_POST("/none", SSF_HTTPD_UT_EXPECT SSF_HTTPD_UT_CL(1)), 413u, true },
            { SSF_HTTPD_UT_POST("/nope", SSF_HTTPD_UT_EXPECT SSF_HTTPD_UT_CL(1)), 404u, true },
            { SSF_HTTPD_UT_POST("/nope", SSF_HTTPD_UT_EXPECT SSF_HTTPD_UT_TE), 404u, true },
            { "PUT /cap8 HTTP/1.1\r\nHost: h\r\n" SSF_HTTPD_UT_EXPECT SSF_HTTPD_UT_CL(1) "\r\n",
              405u, true }
        };

        for (i = 0; i < (sizeof(no) / sizeof(no[0])); i++)
        {
            uc = _SSFHTTPDUTBodyRun(no[i].req, strlen(no[i].req), 0, false);
            off = 0;
            SSF_ASSERT(_SSFHTTPDUTIs100(uc, &off) == false);
            (void)_SSFHTTPDUTBodyResp(uc, &off, no[i].status, no[i].isClose);
            SSF_ASSERT((no[i].status != 200u) || (_utBodyCalls >= 1u));
            SSF_ASSERT((no[i].status == 200u) || (_utBodyCalls == 0));
            SSFHTTPDDeInit();
        }
    }

    /* Any other expectation: 417, before routing; closed only if a body is left unread */
    {
        static const struct { const char *req; bool isClose; } other[] =
        {
            { SSF_HTTPD_UT_POST("/buf", "Expect: foo\r\n" SSF_HTTPD_UT_CL(5)) "hello", true },
            { SSF_HTTPD_UT_POST("/buf", "Expect: 100-continu\r\n" SSF_HTTPD_UT_CL(5)) "hello",
              true },
            { SSF_HTTPD_UT_POST("/buf", "Expect: 100-continuee\r\n" SSF_HTTPD_UT_CL(5)) "hello",
              true },
            { SSF_HTTPD_UT_POST("/buf", "Expect: 100-continue;a=b\r\n" SSF_HTTPD_UT_CL(5))
              "hello", true },
            { SSF_HTTPD_UT_POST("/buf", "Expect: 100 continue\r\n" SSF_HTTPD_UT_CL(5)) "hello",
              true },
            { SSF_HTTPD_UT_POST("/buf", "Expect: 200-continue\r\n" SSF_HTTPD_UT_CL(5)) "hello",
              true },
            { SSF_HTTPD_UT_POST("/buf", "Expect: 100-continue, foo\r\n" SSF_HTTPD_UT_CL(5))
              "hello", true },
            { SSF_HTTPD_UT_POST("/buf", SSF_HTTPD_UT_EXPECT "Expect: foo\r\n" SSF_HTTPD_UT_TE)
              "0\r\n\r\n", true },
            { SSF_HTTPD_UT_POST("/nope", "Expect: foo\r\n") SSF_HTTPD_UT_REQ_CLOSE("/none"),
              false },
            { "GET /none HTTP/1.0\r\nExpect: foo\r\nConnection: keep-alive\r\n\r\n"
              SSF_HTTPD_UT_REQ_CLOSE("/none"), false }
        };

        for (i = 0; i < (sizeof(other) / sizeof(other[0])); i++)
        {
            uc = _SSFHTTPDUTBodyRun(other[i].req, strlen(other[i].req), 0, false);
            off = 0;
            (void)_SSFHTTPDUTBodyResp(uc, &off, 417u, other[i].isClose);
            if (other[i].isClose == false) (void)_SSFHTTPDUTBodyResp(uc, &off, 200u, true);
            SSF_ASSERT((off == uc->txLen) && (_utBodyCalls == (other[i].isClose ? 0 : 1u)));
            SSFHTTPDDeInit();
        }
    }

    /* HEAD answered before routing gets the head only, so a kept connection stays in step */
    {
        static const struct
        {
            const char *req;
            uint16_t status;
            bool isHead;
            bool isClose;
        } early[] =
        {
            { "HEAD /none HTTP/1.1\r\nHost: h\r\nExpect: foo\r\n\r\n"
              SSF_HTTPD_UT_REQ_CLOSE("/none"), 417u, true, false },
            { "HEAD /none HTTP/1.1\r\nHost: h\r\nExpect: foo\r\n" SSF_HTTPD_UT_CL(5) "\r\nhello",
              417u, true, true },
            { "HEAD /none HTTP/1.1\r\n\r\n", 400u, true, true },
            { "HEAD /none HTTP/1.1\r\nHost: h\r\n" SSF_HTTPD_UT_CL(5) SSF_HTTPD_UT_TE "\r\n",
              400u, true, true },
            { "HEAD /none HTTP/2.0\r\nHost: h\r\n\r\n", 505u, true, true },
            /* Methods are case-sensitive, and matched whole (RFC 9110 9.1) */
            { "head /none HTTP/1.1\r\nHost: h\r\nExpect: foo\r\n\r\n"
              SSF_HTTPD_UT_REQ_CLOSE("/none"), 417u, false, false },
            { "HEA /none HTTP/1.1\r\nHost: h\r\nExpect: foo\r\n\r\n"
              SSF_HTTPD_UT_REQ_CLOSE("/none"), 417u, false, false },
            { "HEADS /none HTTP/1.1\r\nHost: h\r\nExpect: foo\r\n\r\n"
              SSF_HTTPD_UT_REQ_CLOSE("/none"), 417u, false, false }
        };
        SSFHTTPHdrResponse_t resp;
        const uint8_t *h = NULL;
        const uint8_t *body = NULL;
        size_t bodyLen = 0;

        for (i = 0; i < (sizeof(early) / sizeof(early[0])); i++)
        {
            uc = _SSFHTTPDUTBodyRun(early[i].req, strlen(early[i].req), 0, false);
            off = 0;
            SSF_ASSERT(_SSFHTTPDUTNextResp(uc, &off, early[i].isHead, &resp, &h, &body,
                                           &bodyLen) == early[i].status);
            SSF_ASSERT(bodyLen > 0);                       /* HEAD still gets the length */
            SSF_ASSERT(SSFHTTPHdrFieldIsOnly(h, &resp, "connection", "close", true) ==
                       early[i].isClose);
            if (early[i].isClose == false) (void)_SSFHTTPDUTBodyResp(uc, &off, 200u, true);
            SSF_ASSERT((off == uc->txLen) && (_utBodyCalls == (early[i].isClose ? 0 : 1u)));
            SSFHTTPDDeInit();
        }
    }

    /* The client takes no bytes of 100 Continue for sendIdleTimeout: closed, body never read */
    {
        static const char stall[] = SSF_HTTPD_UT_POST("/buf", SSF_HTTPD_UT_EXPECT
                                                      SSF_HTTPD_UT_CL(5)) "hello";
        SSFPortTick_t start;
        SSFPortTick_t took;

        _SSFHTTPDUTSetupBody(0, false);
        _utOpts.sendIdleTimeout = t50;
        _utScript.isSendStall = true;
        _SSFHTTPDUTOpen(stall, sizeof(stall) - 1u);
        start = SSFPortGetTick64();
        uc = _SSFHTTPDUTRun(2000u);
        took = SSFPortGetTick64() - start;
        SSF_ASSERT((took >= t50) && (took < (t50 * 10u)));
        SSF_ASSERT((uc->isOpen == false) && (uc->txLen == 0) && (_utBodyCalls == 0));
        SSFHTTPDDeInit();

        /* The client goes away instead */
        _SSFHTTPDUTSetupBody(0, false);
        _utScript.sendFailResult = SSF_NET_IO_CLOSED;
        _SSFHTTPDUTOpen(stall, sizeof(stall) - 1u);
        start = SSFPortGetTick64();
        uc = _SSFHTTPDUTRun(2000u);
        took = SSFPortGetTick64() - start;
        SSF_ASSERT(took < (_utOpts.sendIdleTimeout / 2u));          /* At once, not timed out */
        SSF_ASSERT((uc->isOpen == false) && (uc->txLen == 0) && (_utBodyCalls == 0));
        SSFHTTPDDeInit();

        /* After 100 Continue, bodyIdleTimeout applies to the body, not sendIdleTimeout */
        _SSFHTTPDUTSetupBody(0, false);
        _utOpts.bodyIdleTimeout = t50;
        _SSFHTTPDUTOpen(stall, sizeof(stall) - 3u);
        start = SSFPortGetTick64();
        uc = _SSFHTTPDUTRun(2000u);
        took = SSFPortGetTick64() - start;
        SSF_ASSERT((took >= t50) && (took < (t50 * 10u)));
        off = 0;
        SSF_ASSERT(_SSFHTTPDUTIs100(uc, &off));
        (void)_SSFHTTPDUTBodyResp(uc, &off, 408u, true);
        SSF_ASSERT(_utBodyCalls == 0);
        SSFHTTPDDeInit();
    }

    /* A slow client: bodyIdleTimeout starts once 100 Continue is sent */
    {
        static const char slow[] = SSF_HTTPD_UT_POST("/buf", SSF_HTTPD_UT_EXPECT
                                                     SSF_HTTPD_UT_CL(5)) "hello";

        _SSFHTTPDUTSetupBody(0, false);
        _utOpts.bodyIdleTimeout = t50;
        _utOpts.sendIdleTimeout = t50;          /* Each byte taken restarts it */
        _utScript.txChunk = 8u;
        _utScript.sendGap = t50 / 2u;                         /* 100 Continue takes 4 sends */
        _SSFHTTPDUTOpen(slow, sizeof(slow) - 1u);
        uc = _SSFHTTPDUTRun(5000u);
        off = 0;
        SSF_ASSERT(_SSFHTTPDUTIs100(uc, &off));
        (void)_SSFHTTPDUTBodyResp(uc, &off, 200u, false);
        SSF_ASSERT((_utBodyCalls == 1u) && (_utBodyLen == 5u));
        SSFHTTPDDeInit();
    }
}

/* --------------------------------------------------------------------------------------------- */
/* What the done test handler does, and what it and doneFn saw                                   */
/* --------------------------------------------------------------------------------------------- */
typedef enum
{
    SSF_HTTPD_UT_DONE_RESPOND,       /* Respond 200 */
    SSF_HTTPD_UT_DONE_NONE,          /* Return without responding */
    SSF_HTTPD_UT_DONE_TOO_BIG,       /* Respond with a body that does not fit, then return */
    SSF_HTTPD_UT_DONE_TWICE,         /* Respond, then try again */
    SSF_HTTPD_UT_DONE_BIG,           /* Respond with a body as large as fits */
    SSF_HTTPD_UT_DONE_REENTER        /* Respond, after checking lifecycle calls are refused */
} SSFHTTPDUTDoneMode_t;

#define SSF_HTTPD_UT_DONE_MAX (8u)
typedef struct
{
    SSFHTTPDUTDoneMode_t mode;
    uint32_t calls;
    SSFHTTPDReqId_t ids[SSF_HTTPD_UT_DONE_MAX];      /* Each handler call's request id */
    uint32_t doneCount;
    SSFHTTPDReqId_t doneIds[SSF_HTTPD_UT_DONE_MAX];
    SSFHTTPDDone_t results[SSF_HTTPD_UT_DONE_MAX];
    bool isLiveInDone;               /* IsReqLive(id) was true inside doneFn */
    bool isSecondRespond;            /* What the second Respond returned (TWICE) */
    bool isReenter;                  /* doneFn checks that lifecycle calls are refused */
    SSFHTTPDReq_t *lastReq;          /* The last handler call's req, kept to check it is refused */
    void *ctx;
} SSFHTTPDUTDone_t;
static SSFHTTPDUTDone_t _utDone;
static uint8_t _utDoneBig[SSF_HTTPD_CONFIG_TX_BUF_SIZE + 1u];

/* --------------------------------------------------------------------------------------------- */
/* A handler that records its request id and responds as _utDone.mode says.                      */
/* --------------------------------------------------------------------------------------------- */
static void _SSFHTTPDUTDoneHandler(void *ctx, SSFHTTPDReq_t *req)
{
    static SSFHTTPDReqId_t id;       /* static: kept across the assertion longjmps */
    static SSFPortTick_t tick;

    (void)ctx;
    id = SSFHTTPDGetReqId(req);
    SSF_ASSERT((id != SSF_HTTPD_REQ_ID_NONE) && SSFHTTPDIsReqLive(id));
    SSF_ASSERT(_utDone.calls < SSF_HTTPD_UT_DONE_MAX);
    _utDone.ids[_utDone.calls] = id;
    /* The slot's earlier request is not live, though this one is */
    SSF_ASSERT((_utDone.calls == 0) || (SSFHTTPDIsReqLive(_utDone.ids[_utDone.calls - 1u]) ==
                                        false));
    _utDone.calls++;
    _utDone.lastReq = req;
    SSF_ASSERT_TEST(SSFHTTPDGetReqId(NULL));
    switch (_utDone.mode)
    {
    case SSF_HTTPD_UT_DONE_RESPOND:
        SSF_ASSERT(SSFHTTPDRespond(req, 200u, NULL, NULL, 0, (const uint8_t *)"ok", 2u));
        SSF_ASSERT(SSFHTTPDGetReqId(req) == id);            /* Still the request's id */
        SSF_ASSERT(SSFHTTPDIsReqLive(id));
        SSF_ASSERT_TEST(SSFHTTPDGetMethod(req));            /* Views end with the response */
        break;
    case SSF_HTTPD_UT_DONE_NONE:
        break;
    case SSF_HTTPD_UT_DONE_TOO_BIG:
        SSF_ASSERT(SSFHTTPDRespond(req, 200u, NULL, NULL, 0, _utDoneBig,
                                   sizeof(_utDoneBig)) == false);
        SSF_ASSERT(SSFHTTPDGetMethod(req) != NULL);         /* No response, so views still work */
        break;
    case SSF_HTTPD_UT_DONE_TWICE:
        SSF_ASSERT(SSFHTTPDRespond(req, 201u, NULL, NULL, 0, NULL, 0));
        _utDone.isSecondRespond = SSFHTTPDRespond(req, 202u, NULL, NULL, 0, NULL, 0);
        break;
    case SSF_HTTPD_UT_DONE_BIG:
        SSF_ASSERT(SSFHTTPDRespond(req, 200u, NULL, NULL, 0, _utDoneBig, 256u));
        break;
    case SSF_HTTPD_UT_DONE_REENTER:
        tick = 0;
        SSF_ASSERT_TEST(SSFHTTPDTask(&tick));
        SSF_ASSERT_TEST(SSFHTTPDStop());
        SSF_ASSERT_TEST(SSFHTTPDDeInit());
        SSF_ASSERT_TEST(SSFHTTPDStart(&_utOpts));
        SSF_ASSERT(SSFHTTPDRespond(req, 200u, NULL, NULL, 0, NULL, 0));
        break;
    default:
        SSF_ERROR();
    }
}

/* --------------------------------------------------------------------------------------------- */
/* A doneFn that records the result.                                                             */
/* --------------------------------------------------------------------------------------------- */
static void _SSFHTTPDUTDoneFn(void *ctx, SSFHTTPDReqId_t id, SSFHTTPDDone_t result)
{
    static SSFPortTick_t tick;

    SSF_ASSERT(ctx == _utDone.ctx);
    SSF_ASSERT(_utDone.doneCount < SSF_HTTPD_UT_DONE_MAX);
    SSF_ASSERT((result > SSF_HTTPD_DONE_MIN) && (result < SSF_HTTPD_DONE_MAX));
    _utDone.doneIds[_utDone.doneCount] = id;
    _utDone.results[_utDone.doneCount] = result;
    _utDone.doneCount++;
    if (SSFHTTPDIsReqLive(id)) _utDone.isLiveInDone = true;
    /* The handler's req is refused once its handler has returned */
    SSF_ASSERT(_utDone.lastReq != NULL);
    SSF_ASSERT_TEST(SSFHTTPDGetReqId(_utDone.lastReq));
    SSF_ASSERT_TEST(SSFHTTPDRespond(_utDone.lastReq, 200u, NULL, NULL, 0, NULL, 0));
    SSF_ASSERT_TEST(SSFHTTPDGetMethod(_utDone.lastReq));
    if (_utDone.isReenter)
    {
        tick = 0;
        SSF_ASSERT_TEST(SSFHTTPDTask(&tick));
        SSF_ASSERT_TEST(SSFHTTPDStop());
        SSF_ASSERT_TEST(SSFHTTPDDeInit());
    }
}

static const SSFHTTPDRoute_t _utDoneRoutes[] =
{
    { NULL, "/d", _SSFHTTPDUTDoneHandler, SSF_HTTPD_BODY_NONE, 0, NULL, NULL, NULL }
};

/* --------------------------------------------------------------------------------------------- */
/* Sets up one listener with the done route, doneFn, and handler mode.                           */
/* --------------------------------------------------------------------------------------------- */
static void _SSFHTTPDUTSetupDone(SSFHTTPDUTDoneMode_t mode)
{
    static uint8_t ctx;

    _SSFHTTPDUTSetup(1u);
    _utOpts.routesOpt = _utDoneRoutes;
    _utOpts.routeCount = 1u;
    _utOpts.keepAliveIdle = (SSF_TICKS_PER_SEC * 20u) / 1000u;
    _utOpts.doneFnOpt = _SSFHTTPDUTDoneFn;
    _utOpts.doneCtxOpt = &ctx;
    memset(&_utDone, 0, sizeof(_utDone));
    _utDone.mode = mode;
    _utDone.ctx = &ctx;
}

#define SSF_HTTPD_UT_D SSF_HTTPD_UT_REQ("/d")
#define SSF_HTTPD_UT_D_CLOSE SSF_HTTPD_UT_REQ_CLOSE("/d")

/* --------------------------------------------------------------------------------------------- */
/* Tests the response contract: request ids, doneFn results, refused second responses.           */
/* --------------------------------------------------------------------------------------------- */
static void _SSFHTTPDUTDone(void)
{
    SSFHTTPDUTChild_t *uc;
    size_t off;
    uint32_t i;
    SSFPortTick_t start;
    SSFPortTick_t took;
    SSFPortTick_t t50 = (SSF_TICKS_PER_SEC * 50u) / 1000u;

    /* Ids nothing has: none, past the slots, never issued */
    SSFHTTPDInit();
    SSF_ASSERT(SSFHTTPDIsReqLive(SSF_HTTPD_REQ_ID_NONE) == false);
    SSF_ASSERT(SSFHTTPDIsReqLive(0x101u) == false);
    SSF_ASSERT(SSFHTTPDIsReqLive(0xFFFFFFFFul) == false);
    SSF_ASSERT(SSFHTTPDIsReqLive((1ul << 8) | SSF_HTTPD_CONFIG_MAX_CONNS) == false);
    SSFHTTPDDeInit();
    SSF_ASSERT_TEST(SSFHTTPDIsReqLive(0x101u));                 /* Not initialized */

    /* Sent responses: one SENT per handled request, in order; each request a new id */
    _SSFHTTPDUTSetupDone(SSF_HTTPD_UT_DONE_RESPOND);
    _SSFHTTPDUTOpen(SSF_HTTPD_UT_D SSF_HTTPD_UT_D SSF_HTTPD_UT_D_CLOSE,
                    3u * (sizeof(SSF_HTTPD_UT_D) - 1u) + 19u);
    uc = _SSFHTTPDUTRun(2000u);
    off = 0;
    (void)_SSFHTTPDUTBodyResp(uc, &off, 200u, false);
    (void)_SSFHTTPDUTBodyResp(uc, &off, 200u, false);
    (void)_SSFHTTPDUTBodyResp(uc, &off, 200u, true);
    SSF_ASSERT((off == uc->txLen) && (_utDone.calls == 3u) && (_utDone.doneCount == 3u));
    for (i = 0; i < 3u; i++)
    {
        SSF_ASSERT(_utDone.doneIds[i] == _utDone.ids[i]);
        SSF_ASSERT(_utDone.results[i] == SSF_HTTPD_DONE_SENT);
        SSF_ASSERT(SSFHTTPDIsReqLive(_utDone.ids[i]) == false);
        SSF_ASSERT((i == 0) || (_utDone.ids[i] != _utDone.ids[i - 1u]));
        SSF_ASSERT((i == 0) || ((_utDone.ids[i] & 0xFFu) == (_utDone.ids[i - 1u] & 0xFFu)));
    }
    SSF_ASSERT(_utDone.isLiveInDone == false);
    SSFHTTPDDeInit();

    /* No response, or one that does not fit: ABORTED at once, then 500 and close */
    for (i = 0; i < 2u; i++)
    {
        _SSFHTTPDUTSetupDone((i == 0) ? SSF_HTTPD_UT_DONE_NONE : SSF_HTTPD_UT_DONE_TOO_BIG);
        _SSFHTTPDUTOpen(SSF_HTTPD_UT_D SSF_HTTPD_UT_D, 2u * (sizeof(SSF_HTTPD_UT_D) - 1u));
        uc = _SSFHTTPDUTRun(2000u);
        off = 0;
        (void)_SSFHTTPDUTBodyResp(uc, &off, 500u, true);
        SSF_ASSERT((off == uc->txLen) && (_utDone.calls == 1u) && (_utDone.doneCount == 1u));
        SSF_ASSERT((_utDone.results[0] == SSF_HTTPD_DONE_ABORTED) &&
                   (_utDone.doneIds[0] == _utDone.ids[0]));
        SSFHTTPDDeInit();
    }

    /* A second response is refused; the first is sent */
    _SSFHTTPDUTSetupDone(SSF_HTTPD_UT_DONE_TWICE);
    _utDone.isSecondRespond = true;
    _SSFHTTPDUTOpen(SSF_HTTPD_UT_D_CLOSE, sizeof(SSF_HTTPD_UT_D_CLOSE) - 1u);
    uc = _SSFHTTPDUTRun(2000u);
    off = 0;
    (void)_SSFHTTPDUTBodyResp(uc, &off, 201u, true);
    SSF_ASSERT((off == uc->txLen) && (_utDone.isSecondRespond == false));
    SSF_ASSERT((_utDone.doneCount == 1u) && (_utDone.results[0] == SSF_HTTPD_DONE_SENT));
    SSFHTTPDDeInit();

    /* Requests the server answers itself are not the app's: no doneFn */
    _SSFHTTPDUTSetupDone(SSF_HTTPD_UT_DONE_RESPOND);
    _SSFHTTPDUTOpen(SSF_HTTPD_UT_REQ("/nope") "BAD\r\n\r\n",
                    sizeof(SSF_HTTPD_UT_REQ("/nope")) + 6u);
    uc = _SSFHTTPDUTRun(2000u);
    off = 0;
    (void)_SSFHTTPDUTBodyResp(uc, &off, 404u, false);
    (void)_SSFHTTPDUTBodyResp(uc, &off, 400u, true);
    SSF_ASSERT((_utDone.calls == 0) && (_utDone.doneCount == 0));
    SSFHTTPDDeInit();

    /* The client goes away, or fails, while the response is sent: CLIENT_CLOSED at once */
    for (i = 0; i < 2u; i++)
    {
        _SSFHTTPDUTSetupDone(SSF_HTTPD_UT_DONE_RESPOND);
        _utScript.sendFailResult = (i == 0) ? SSF_NET_IO_CLOSED : SSF_NET_IO_ERROR;
        _SSFHTTPDUTOpen(SSF_HTTPD_UT_D, sizeof(SSF_HTTPD_UT_D) - 1u);
        start = SSFPortGetTick64();
        uc = _SSFHTTPDUTRun(2000u);
        took = SSFPortGetTick64() - start;
        SSF_ASSERT(took < (_utOpts.sendIdleTimeout / 2u));
        SSF_ASSERT((uc->isOpen == false) && (_utDone.doneCount == 1u));
        SSF_ASSERT((_utDone.results[0] == SSF_HTTPD_DONE_CLIENT_CLOSED) &&
                   (_utDone.doneIds[0] == _utDone.ids[0]));
        SSFHTTPDDeInit();
    }

    /* The client takes nothing for sendIdleTimeout: TIMEOUT */
    _SSFHTTPDUTSetupDone(SSF_HTTPD_UT_DONE_RESPOND);
    _utOpts.sendIdleTimeout = t50;
    _utScript.isSendStall = true;
    _SSFHTTPDUTOpen(SSF_HTTPD_UT_D, sizeof(SSF_HTTPD_UT_D) - 1u);
    uc = _SSFHTTPDUTRun(2000u);
    SSF_ASSERT((uc->isOpen == false) && (_utDone.doneCount == 1u));
    SSF_ASSERT(_utDone.results[0] == SSF_HTTPD_DONE_TIMEOUT);
    SSFHTTPDDeInit();

    /* Partly sent, the client takes no more for sendIdleTimeout: TIMEOUT, not SENT */
    _SSFHTTPDUTSetupDone(SSF_HTTPD_UT_DONE_BIG);
    _utOpts.sendIdleTimeout = t50;
    _utScript.txChunk = 16u;
    _utScript.txStallAt = 32u;
    _SSFHTTPDUTOpen(SSF_HTTPD_UT_D, sizeof(SSF_HTTPD_UT_D) - 1u);
    uc = _SSFHTTPDUTRun(2000u);
    SSF_ASSERT((uc->isOpen == false) && (uc->txLen == 32u) && (_utDone.doneCount == 1u));
    SSF_ASSERT(_utDone.results[0] == SSF_HTTPD_DONE_TIMEOUT);
    SSFHTTPDDeInit();

    /* Stop, or DeInit, while a response is being sent: STOPPED; then the id is not live */
    for (i = 0; i < 2u; i++)
    {
        _SSFHTTPDUTSetupDone(SSF_HTTPD_UT_DONE_RESPOND);
        _utScript.isSendStall = true;
        _SSFHTTPDUTOpen(SSF_HTTPD_UT_D, sizeof(SSF_HTTPD_UT_D) - 1u);
        _SSFHTTPDUTRunFor(30u);
        SSF_ASSERT((_utDone.calls == 1u) && (_utDone.doneCount == 0));
        SSF_ASSERT(SSFHTTPDIsReqLive(_utDone.ids[0]));
        if (i == 0)
        {
            SSFHTTPDStop();
            SSF_ASSERT(SSFHTTPDIsReqLive(_utDone.ids[0]) == false);
        }
        SSFHTTPDDeInit();
        SSF_ASSERT((_utDone.doneCount == 1u) && (_utDone.results[0] == SSF_HTTPD_DONE_STOPPED));
        SSF_ASSERT(_utDone.doneIds[0] == _utDone.ids[0]);
    }

    /* Without doneFn requests end the same way */
    _SSFHTTPDUTSetupDone(SSF_HTTPD_UT_DONE_RESPOND);
    _utOpts.doneFnOpt = NULL;
    _SSFHTTPDUTOpen(SSF_HTTPD_UT_D_CLOSE, sizeof(SSF_HTTPD_UT_D_CLOSE) - 1u);
    uc = _SSFHTTPDUTRun(2000u);
    off = 0;
    (void)_SSFHTTPDUTBodyResp(uc, &off, 200u, true);
    SSF_ASSERT((_utDone.calls == 1u) && (_utDone.doneCount == 0));
    SSF_ASSERT(SSFHTTPDIsReqLive(_utDone.ids[0]) == false);
    SSFHTTPDDeInit();

    /* Lifecycle calls from a handler or doneFn are refused */
    _SSFHTTPDUTSetupDone(SSF_HTTPD_UT_DONE_REENTER);
    _utDone.isReenter = true;
    _SSFHTTPDUTOpen(SSF_HTTPD_UT_D_CLOSE, sizeof(SSF_HTTPD_UT_D_CLOSE) - 1u);
    uc = _SSFHTTPDUTRun(2000u);
    off = 0;
    (void)_SSFHTTPDUTBodyResp(uc, &off, 200u, true);
    SSF_ASSERT((_utDone.calls == 1u) && (_utDone.doneCount == 1u));
    SSFHTTPDDeInit();
    _SSFHTTPDUTSetupDone(SSF_HTTPD_UT_DONE_RESPOND);
    _utDone.isReenter = true;
    _utScript.isSendStall = true;
    _SSFHTTPDUTOpen(SSF_HTTPD_UT_D, sizeof(SSF_HTTPD_UT_D) - 1u);
    _SSFHTTPDUTRunFor(30u);
    SSFHTTPDStop();                              /* doneFn refuses Stop from inside Stop */
    SSF_ASSERT(_utDone.doneCount == 1u);
    SSFHTTPDDeInit();
}

/* --------------------------------------------------------------------------------------------- */
/* What the streamed-response test app does, and what it saw                                     */
/* --------------------------------------------------------------------------------------------- */
#define SSF_HTTPD_UT_OUT_SIZE ((SSF_HTTPD_CONFIG_TX_BUF_SIZE * 3u) + 5u)
typedef struct
{
    /* What to do */
    uint64_t bodyLen;                /* Declared to RespondStream() */
    size_t total;                    /* Bytes given in all */
    size_t pieceMax;                 /* Most bytes per call; 0 => all that fit */
    uint32_t dryEvery;               /* Give nothing on every this-th call, then for dryFor */
    SSFPortTick_t dryFor;
    SSFPortTick_t pace;              /* Give at most one piece per this many ticks; 0 => no */
    bool isEndApart;                 /* End with a call that gives no data */
    uint32_t falseAt;                /* Return false from this call; 0 => never */
    bool isOverGive;                 /* Claim one byte more than bufSize */
    uint32_t fullAt;                 /* This call fills bufSize and ends; 0 => never */
    bool isBigHead;                  /* A head that leaves tx bigHeadRoom, under a chunk's need */
    size_t bigHeadRoom;
    bool isTooBig;                   /* A head that does not fit; then Respond() */
    bool isDbc;                      /* The handler checks RespondStream()'s DBC first */
    /* What was seen */
    uint32_t handlerCalls;
    uint32_t calls;
    bool isBad;                      /* A call broke what the server promises */
    SSFHTTPDReqId_t id;
    size_t given;
    SSFPortTick_t dryUntil;
    SSFPortTick_t nextGive;
} SSFHTTPDUTOut_t;
static SSFHTTPDUTOut_t _utOut;
static uint8_t _utOutBody[SSF_HTTPD_UT_OUT_SIZE];

/* --------------------------------------------------------------------------------------------- */
/* The streamed response's bodyOutFn.                                                            */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFHTTPDUTOutFn(void *ctx, SSFHTTPDReqId_t id, uint8_t *bufOut, size_t bufSize,
                             size_t *lenOut, bool *isEndOut)
{
    size_t n;

    if ((ctx != &_utOut) || (id != _utOut.id) || (SSFHTTPDIsReqLive(id) == false) ||
        (bufOut == NULL) || (bufSize == 0) || (lenOut == NULL) || (isEndOut == NULL) ||
        (_utOut.handlerCalls != 1u) ||
        ((_utOut.bodyLen != SSF_HTTPD_LEN_UNKNOWN) &&
         (bufSize > (_utOut.bodyLen - _utOut.given)))) _utOut.isBad = true;
    _utOut.calls++;
    *lenOut = 0;
    *isEndOut = false;
    if (_utOut.calls == _utOut.falseAt) return false;
    if ((SSFPortGetTick64() < _utOut.dryUntil) || (SSFPortGetTick64() < _utOut.nextGive))
    { return true; }
    if (_utOut.pace != 0) _utOut.nextGive = SSFPortGetTick64() + _utOut.pace;
    if ((_utOut.dryEvery != 0) && ((_utOut.calls % _utOut.dryEvery) == 0))
    {
        _utOut.dryUntil = SSFPortGetTick64() + _utOut.dryFor;
        return true;
    }
    n = _utOut.total - _utOut.given;
    if (_utOut.calls == _utOut.fullAt)
    {
        _utOut.total = _utOut.given + bufSize;
        n = bufSize;
    }
    if (n > bufSize) n = bufSize;
    if ((_utOut.pieceMax != 0) && (n > _utOut.pieceMax) && (_utOut.calls != _utOut.fullAt))
    { n = _utOut.pieceMax; }
    memcpy(bufOut, &_utOutBody[_utOut.given], n);
    _utOut.given += n;
    *lenOut = n;
    if (_utOut.isOverGive) *lenOut = bufSize + 1u;
    *isEndOut = (_utOut.given == _utOut.total) && ((_utOut.isEndApart == false) || (n == 0));
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* What the streamed-body test app does, and what it saw                                         */
/* --------------------------------------------------------------------------------------------- */
#define SSF_HTTPD_UT_UP_SIZE (SSF_HTTPD_CONFIG_RX_BUF_SIZE * 4u)
typedef struct
{
    /* What to do */
    size_t takeMax;                  /* Most bytes taken per data call; 0 => all */
    uint32_t takeNoneEvery;          /* Take nothing on every this-th data call; 0 => never */
    SSFPortTick_t holdUntil;         /* Take nothing until this tick */
    bool isRefuse;                   /* The handler responds 403 */
    uint32_t respondAt;              /* Respond 202 in this data call (1 = first); 0 => no */
    uint32_t falseAt;                /* Return false from this data call; 0 => no */
    uint32_t bigAt;                  /* Respond 409 too large to fit in this data call; 0 => no */
    bool isEndSilent;                /* The end call does not respond */
    bool isOverTake;                 /* Claim one byte more than offered */
    bool isEndStream;                /* The end call answers with RespondStream() */
    /* What was seen */
    uint32_t handlerCalls;
    uint32_t dataCalls;
    uint32_t endCalls;
    bool isOrderBad;                 /* A data or end call came before the handler or after end */
    SSFHTTPDReqId_t id;
    uint8_t got[SSF_HTTPD_UT_UP_SIZE];
    size_t gotLen;
} SSFHTTPDUTUp_t;
static SSFHTTPDUTUp_t _utUp;
static uint8_t _utUpBody[SSF_HTTPD_UT_UP_SIZE];
static uint8_t _utUpBig[SSF_HTTPD_CONFIG_TX_BUF_SIZE];

/* --------------------------------------------------------------------------------------------- */
/* The streamed route's handler: runs after the head, before the body.                           */
/* --------------------------------------------------------------------------------------------- */
static void _SSFHTTPDUTUpHandler(void *ctx, SSFHTTPDReq_t *req)
{
    static const uint8_t *b;         /* static: kept across the assertion longjmps */
    static size_t bLen;

    SSF_ASSERT(ctx == &_utUp);
    _utUp.handlerCalls++;
    _utUp.id = SSFHTTPDGetReqId(req);
    _utDone.lastReq = req;
    SSF_ASSERT(strcmp(SSFHTTPDGetMethod(req), "PUT") == 0);
    SSF_ASSERT_TEST(SSFHTTPDGetBody(req, &b, &bLen));       /* Streamed: no buffered body */
    if (_utUp.isRefuse)
    {
        SSF_ASSERT(SSFHTTPDRespond(req, 403u, NULL, NULL, 0, NULL, 0));
    }
}

/* --------------------------------------------------------------------------------------------- */
/* The streamed route's bodyInFn.                                                                */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFHTTPDUTUpBodyIn(void *ctx, SSFHTTPDReq_t *req, const uint8_t *data,
                                size_t dataLen, size_t *takenOut, bool isEnd)
{
    size_t n;

    SSF_ASSERT((ctx == &_utUp) && (req != NULL) && (data != NULL) && (takenOut != NULL));
    if ((_utUp.handlerCalls != 1u) || (_utUp.endCalls != 0)) _utUp.isOrderBad = true;
    SSF_ASSERT(SSFHTTPDGetReqId(req) == _utUp.id);
    SSF_ASSERT(strcmp(SSFHTTPDGetMethod(req), "PUT") == 0);    /* The head is still there */
    if (isEnd)
    {
        SSF_ASSERT(dataLen == 0);
        _utUp.endCalls++;
        *takenOut = 0;
        if (_utUp.isEndStream)
        {
            _utOut.id = SSFHTTPDGetReqId(req);
            _utOut.handlerCalls = 1u;
            SSF_ASSERT(SSFHTTPDRespondStream(req, 200u, NULL, NULL, 0, SSF_HTTPD_LEN_UNKNOWN,
                                             _SSFHTTPDUTOutFn, &_utOut));
        }
        else if (_utUp.isEndSilent == false)
        {
            SSF_ASSERT(SSFHTTPDRespond(req, 201u, NULL, NULL, 0, NULL, 0));
        }
        return true;
    }
    SSF_ASSERT(dataLen > 0);
    _utUp.dataCalls++;
    n = dataLen;
    if ((_utUp.takeMax != 0) && (n > _utUp.takeMax)) n = _utUp.takeMax;
    if ((_utUp.takeNoneEvery != 0) && ((_utUp.dataCalls % _utUp.takeNoneEvery) == 0)) n = 0;
    if (SSFPortGetTick64() < _utUp.holdUntil) n = 0;
    SSF_ASSERT((_utUp.gotLen + n) <= sizeof(_utUp.got));
    memcpy(&_utUp.got[_utUp.gotLen], data, n);
    _utUp.gotLen += n;
    *takenOut = n;
    if (_utUp.isOverTake) *takenOut = dataLen + 1u;
    if (_utUp.dataCalls == _utUp.respondAt)
    {
        SSF_ASSERT(SSFHTTPDRespond(req, 202u, NULL, NULL, 0, NULL, 0));
    }
    if (_utUp.dataCalls == _utUp.bigAt)
    {
        SSF_ASSERT(SSFHTTPDRespond(req, 409u, NULL, NULL, 0, _utUpBig, sizeof(_utUpBig)) ==
                   false);
    }
    return (_utUp.dataCalls != _utUp.falseAt);
}

static const SSFHTTPDRoute_t _utUpRoutes[] =
{
    { "PUT", "/up", _SSFHTTPDUTUpHandler, SSF_HTTPD_BODY_STREAMED, 0, NULL, _SSFHTTPDUTUpBodyIn,
      &_utUp },
    { "PUT", "/up8", _SSFHTTPDUTUpHandler, SSF_HTTPD_BODY_STREAMED, 8u, NULL, _SSFHTTPDUTUpBodyIn,
      &_utUp },
    { NULL, "/none", _SSFHTTPDUTBodyRecord, SSF_HTTPD_BODY_NONE, 0, NULL, NULL, NULL }
};

/* --------------------------------------------------------------------------------------------- */
/* Sets up one listener with the streamed routes and doneFn; rx in chunks of chunk bytes.        */
/* --------------------------------------------------------------------------------------------- */
static void _SSFHTTPDUTSetupUp(size_t chunk)
{
    _SSFHTTPDUTSetupDone(SSF_HTTPD_UT_DONE_RESPOND);
    _utOpts.routesOpt = _utUpRoutes;
    _utOpts.routeCount = (uint16_t)(sizeof(_utUpRoutes) / sizeof(_utUpRoutes[0]));
    _utScript.rxChunk = chunk;
    memset(&_utUp, 0, sizeof(_utUp));
}

/* --------------------------------------------------------------------------------------------- */
/* Builds a PUT of _utUpBody's first bodyLen bytes to path, chunked in pieces of piece bytes     */
/* (0 => Content-Length), with extra fields, then next; returns its length.                      */
/* --------------------------------------------------------------------------------------------- */
static size_t _SSFHTTPDUTUpReq(char *out, size_t outSize, const char *path, size_t bodyLen,
                               size_t piece, const char *fields, const char *next)
{
    size_t n;
    size_t i;

    n = (size_t)snprintf(out, outSize, "PUT %s HTTP/1.1\r\nHost: h\r\n%s", path, fields);
    if (piece == 0) n += (size_t)snprintf(&out[n], outSize - n, "Content-Length: %u\r\n\r\n",
                                          (unsigned)bodyLen);
    else n += (size_t)snprintf(&out[n], outSize - n, "Transfer-Encoding: chunked\r\n\r\n");
    for (i = 0; i < bodyLen; )
    {
        size_t k = ((piece == 0) || ((bodyLen - i) < piece)) ? (bodyLen - i) : piece;

        if (piece != 0) n += (size_t)snprintf(&out[n], outSize - n, "%x\r\n", (unsigned)k);
        SSF_ASSERT((n + k + 2u) < outSize);
        memcpy(&out[n], &_utUpBody[i], k);
        n += k;
        if (piece != 0) { memcpy(&out[n], "\r\n", 2u); n += 2u; }
        i += k;
    }
    if (piece != 0) n += (size_t)snprintf(&out[n], outSize - n, "0\r\n\r\n");
    n += (size_t)snprintf(&out[n], outSize - n, "%s", next);
    SSF_ASSERT(n < outSize);
    return n;
}

/* --------------------------------------------------------------------------------------------- */
/* Tests STREAMED request bodies: order, back-pressure, refusals and failures.                   */
/* --------------------------------------------------------------------------------------------- */
static void _SSFHTTPDUTStreamed(void)
{
    static char req[SSF_HTTPD_UT_UP_SIZE * 8u];                /* Room for 1-byte chunks */
    static const size_t chunks[] = { 0, 1u, 37u };
    static const size_t pieces[] = { 0, 1u, 100u };
    SSFHTTPDUTChild_t *uc;
    size_t off;
    size_t n;
    uint32_t i;
    uint32_t j;
    uint32_t k;
    SSFPortTick_t t50 = (SSF_TICKS_PER_SEC * 50u) / 1000u;

    for (i = 0; i < sizeof(_utUpBody); i++) _utUpBody[i] = (uint8_t)((i * 7u) + (i >> 8));

    /* Bodies of any size and framing arrive whole and in order, however they are taken; the */
    /* end call responds and the connection is kept                                            */
    for (i = 0; i < (sizeof(chunks) / sizeof(chunks[0])); i++)
    {
        for (j = 0; j < (sizeof(pieces) / sizeof(pieces[0])); j++)
        {
            for (k = 0; k < 3u; k++)
            {
                static const size_t lens[] = { 11u, SSF_HTTPD_UT_UP_SIZE };
                size_t len = lens[(k == 2u) ? 1u : 0];

                if ((i == 1u) && (len > 11u)) continue;            /* 1-byte reads: slow */
                n = _SSFHTTPDUTUpReq(req, sizeof(req), "/up", len, pieces[j], "",
                                     SSF_HTTPD_UT_REQ_CLOSE("/none"));
                _SSFHTTPDUTSetupUp(chunks[i]);
                _utUp.takeMax = (k == 1u) ? 3u : 0;
                _utUp.takeNoneEvery = (k == 1u) ? 2u : 0;
                _SSFHTTPDUTOpen(req, n);
                uc = _SSFHTTPDUTRun(5000u);
                off = 0;
                (void)_SSFHTTPDUTBodyResp(uc, &off, 201u, false);
                (void)_SSFHTTPDUTBodyResp(uc, &off, 200u, true);
                SSF_ASSERT(off == uc->txLen);
                SSF_ASSERT((_utUp.gotLen == len) && (memcmp(_utUp.got, _utUpBody, len) == 0));
                SSF_ASSERT((_utUp.handlerCalls == 1u) && (_utUp.endCalls == 1u));
                SSF_ASSERT(_utUp.isOrderBad == false);
                SSF_ASSERT((_utDone.doneCount == 2u) &&       /* The upload, then /none */
                           (_utDone.results[0] == SSF_HTTPD_DONE_SENT) &&
                           (_utDone.doneIds[0] == _utUp.id));
                SSFHTTPDDeInit();
            }
        }
    }

    /* No body: the handler, then the end call */
    for (i = 0; i < 2u; i++)
    {
        static const char *none[] =
        { "PUT /up HTTP/1.1\r\nHost: h\r\n\r\n" SSF_HTTPD_UT_REQ_CLOSE("/none"),
          "PUT /up HTTP/1.1\r\nHost: h\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n"
          SSF_HTTPD_UT_REQ_CLOSE("/none") };

        _SSFHTTPDUTSetupUp(0);
        _SSFHTTPDUTOpen(none[i], strlen(none[i]));
        uc = _SSFHTTPDUTRun(2000u);
        off = 0;
        (void)_SSFHTTPDUTBodyResp(uc, &off, 201u, false);
        (void)_SSFHTTPDUTBodyResp(uc, &off, 200u, true);
        SSF_ASSERT((_utUp.dataCalls == 0) && (_utUp.endCalls == 1u) && (_utUp.gotLen == 0));
        SSFHTTPDDeInit();
    }

    /* The app holds the body longer than bodyIdleTimeout: waiting on the app is not idle */
    n = _SSFHTTPDUTUpReq(req, sizeof(req), "/up", 11u, 0, "", "");
    _SSFHTTPDUTSetupUp(0);
    _utOpts.bodyIdleTimeout = t50;
    _utUp.holdUntil = SSFPortGetTick64() + (t50 * 3u);
    _SSFHTTPDUTOpen(req, n);
    uc = _SSFHTTPDUTRun(2000u);
    off = 0;
    (void)_SSFHTTPDUTBodyResp(uc, &off, 201u, false);
    SSF_ASSERT((_utUp.gotLen == 11u) && (_utUp.dataCalls > 3u) && (_utUp.endCalls == 1u));
    SSFHTTPDDeInit();

    /* Held past bodyIdleTimeout, then the rest arrives: bodyIdleTimeout starts again when the */
    /* app takes bytes; while it holds them Task has no work to report                         */
    n = _SSFHTTPDUTUpReq(req, sizeof(req), "/up", 11u, 0, "", "");
    _SSFHTTPDUTSetupUp(n - 6u);                                 /* The head and 5 bytes first */
    _utOpts.bodyIdleTimeout = t50;
    _utUp.holdUntil = SSFPortGetTick64() + (t50 * 3u);
    _SSFHTTPDUTOpen(req, n);
    for (i = 0; (i < 1000u) && (_utUp.dataCalls == 0); i++) (void)SSFHTTPDTask(NULL);
    SSF_ASSERT((_utUp.dataCalls == 1u) && (_utUp.gotLen == 0));
    SSF_ASSERT(SSFHTTPDTask(NULL) == false);
    uc = _SSFHTTPDUTRun(2000u);
    off = 0;
    (void)_SSFHTTPDUTBodyResp(uc, &off, 201u, false);
    SSF_ASSERT((_utUp.gotLen == 11u) && (_utUp.endCalls == 1u));
    SSFHTTPDDeInit();

    /* Back-pressure: nothing more is read while offered bytes are untaken */
    n = _SSFHTTPDUTUpReq(req, sizeof(req), "/up", SSF_HTTPD_UT_UP_SIZE, 0, "", "");
    _SSFHTTPDUTSetupUp(0);
    _utUp.holdUntil = SSFPortGetTick64() + t50;
    _SSFHTTPDUTOpen(req, n);
    _SSFHTTPDUTRunFor(25u);
    uc = &_utChildren[0];
    SSF_ASSERT(uc->isOpen && (uc->rxPos <= SSF_HTTPD_CONFIG_RX_BUF_SIZE) && (_utUp.gotLen == 0));
    uc = _SSFHTTPDUTRun(5000u);
    SSF_ASSERT((_utUp.gotLen == SSF_HTTPD_UT_UP_SIZE) && (_utUp.endCalls == 1u));
    SSFHTTPDDeInit();

    /* The handler refuses: no body read, no 100 Continue; closed only if there is a body */
    for (i = 0; i < 3u; i++)
    {
        static const char *fields[] = { "", SSF_HTTPD_UT_EXPECT, "" };

        n = _SSFHTTPDUTUpReq(req, sizeof(req), "/up", (i == 2u) ? 0 : 11u, 0, fields[i],
                             SSF_HTTPD_UT_REQ_CLOSE("/none"));
        _SSFHTTPDUTSetupUp(0);
        _utUp.isRefuse = true;
        _SSFHTTPDUTOpen(req, n);
        uc = _SSFHTTPDUTRun(2000u);
        off = 0;
        SSF_ASSERT(_SSFHTTPDUTIs100(uc, &off) == false);
        (void)_SSFHTTPDUTBodyResp(uc, &off, 403u, i != 2u);
        if (i == 2u) (void)_SSFHTTPDUTBodyResp(uc, &off, 200u, true);
        SSF_ASSERT((off == uc->txLen) && (_utUp.dataCalls == 0) && (_utUp.endCalls == 0));
        SSF_ASSERT((_utDone.doneCount == ((i == 2u) ? 2u : 1u)) &&
                   (_utDone.results[0] == SSF_HTTPD_DONE_SENT));
        SSFHTTPDDeInit();
    }

    /* Expect: 100-continue: the handler accepts, then 100 Continue, then the body */
    n = _SSFHTTPDUTUpReq(req, sizeof(req), "/up", 11u, 0, SSF_HTTPD_UT_EXPECT, "");
    _SSFHTTPDUTSetupUp(0);
    _SSFHTTPDUTOpen(req, n);
    uc = _SSFHTTPDUTRun(2000u);
    off = 0;
    SSF_ASSERT(_SSFHTTPDUTIs100(uc, &off));
    (void)_SSFHTTPDUTBodyResp(uc, &off, 201u, false);
    SSF_ASSERT((_utUp.gotLen == 11u) && (_utUp.endCalls == 1u));
    SSFHTTPDDeInit();

    /* Expect: 100-continue without a body: no 100 Continue */
    n = _SSFHTTPDUTUpReq(req, sizeof(req), "/up", 0, 0, SSF_HTTPD_UT_EXPECT, "");
    _SSFHTTPDUTSetupUp(0);
    _SSFHTTPDUTOpen(req, n);
    uc = _SSFHTTPDUTRun(2000u);
    off = 0;
    SSF_ASSERT(_SSFHTTPDUTIs100(uc, &off) == false);
    (void)_SSFHTTPDUTBodyResp(uc, &off, 201u, false);
    SSFHTTPDDeInit();

    /* 100 Continue not taken: TIMEOUT; the client goes away instead: CLIENT_CLOSED */
    for (i = 0; i < 2u; i++)
    {
        n = _SSFHTTPDUTUpReq(req, sizeof(req), "/up", 11u, 0, SSF_HTTPD_UT_EXPECT, "");
        _SSFHTTPDUTSetupUp(0);
        _utOpts.sendIdleTimeout = t50;
        if (i == 0) _utScript.isSendStall = true;
        else _utScript.sendFailResult = SSF_NET_IO_CLOSED;
        _SSFHTTPDUTOpen(req, n);
        uc = _SSFHTTPDUTRun(2000u);
        SSF_ASSERT((uc->isOpen == false) && (_utUp.handlerCalls == 1u) && (_utUp.dataCalls == 0));
        SSF_ASSERT((_utDone.doneCount == 1u) && (_utDone.results[0] == ((i == 0) ?
                   SSF_HTTPD_DONE_TIMEOUT : SSF_HTTPD_DONE_CLIENT_CLOSED)));
        SSFHTTPDDeInit();
    }

    /* A response in a data call ends the body unread: sent, then closed; no end call */
    for (i = 0; i < 2u; i++)
    {
        n = _SSFHTTPDUTUpReq(req, sizeof(req), "/up", 11u, (i == 0) ? 0 : 1u, "",
                             SSF_HTTPD_UT_REQ("/none"));
        _SSFHTTPDUTSetupUp(0);
        _utUp.takeMax = 2u;
        _utUp.respondAt = 2u;
        _utUp.falseAt = (i == 1u) ? 2u : 0;                    /* false as well changes nothing */
        _SSFHTTPDUTOpen(req, n);
        uc = _SSFHTTPDUTRun(2000u);
        off = 0;
        (void)_SSFHTTPDUTBodyResp(uc, &off, 202u, true);
        SSF_ASSERT((off == uc->txLen) && (_utUp.dataCalls == 2u) && (_utUp.endCalls == 0));
        SSF_ASSERT((_utDone.doneCount == 1u) && (_utDone.results[0] == SSF_HTTPD_DONE_SENT));
        SSFHTTPDDeInit();
    }

    /* A response that does not fit in a data call sends nothing (HTTPD-4): the app takes the */
    /* rest, the end call responds, and the client sees only that, with Expect as well        */
    for (i = 0; i < 2u; i++)
    {
        n = _SSFHTTPDUTUpReq(req, sizeof(req), "/up", 11u, 0, (i == 0) ? "" : SSF_HTTPD_UT_EXPECT,
                             SSF_HTTPD_UT_REQ_CLOSE("/none"));
        _SSFHTTPDUTSetupUp(0);
        _utUp.takeMax = 2u;
        _utUp.bigAt = 2u;
        _SSFHTTPDUTOpen(req, n);
        uc = _SSFHTTPDUTRun(2000u);
        off = 0;
        if (i == 1u) SSF_ASSERT(_SSFHTTPDUTIs100(uc, &off));
        (void)_SSFHTTPDUTBodyResp(uc, &off, 201u, false);
        (void)_SSFHTTPDUTBodyResp(uc, &off, 200u, true);
        SSF_ASSERT(off == uc->txLen);
        SSF_ASSERT((_utUp.gotLen == 11u) && (memcmp(_utUp.got, _utUpBody, 11u) == 0));
        SSF_ASSERT((_utUp.dataCalls > 2u) && (_utUp.endCalls == 1u));
        SSFHTTPDDeInit();
    }

    /* false from a data call, or an end call with no response: 500, closed, ABORTED */
    for (i = 0; i < 2u; i++)
    {
        n = _SSFHTTPDUTUpReq(req, sizeof(req), "/up", 11u, 0, "", SSF_HTTPD_UT_REQ("/none"));
        _SSFHTTPDUTSetupUp(0);
        _utUp.takeMax = 2u;
        if (i == 0) _utUp.falseAt = 2u;
        else _utUp.isEndSilent = true;
        _SSFHTTPDUTOpen(req, n);
        uc = _SSFHTTPDUTRun(2000u);
        off = 0;
        (void)_SSFHTTPDUTBodyResp(uc, &off, 500u, true);
        SSF_ASSERT((off == uc->txLen) && (_utUp.endCalls == ((i == 0) ? 0 : 1u)));
        SSF_ASSERT((_utDone.doneCount == 1u) && (_utDone.results[0] == SSF_HTTPD_DONE_ABORTED));
        SSFHTTPDDeInit();
    }

    /* maxBodyLen: a Content-Length over it is refused before the handler; a chunked body that */
    /* grows over it is cut off (ABORTED); exactly maxBodyLen is taken                          */
    for (i = 0; i < 6u; i++)
    {
        size_t len = ((i & 1u) == 0) ? 9u : 8u;

        n = _SSFHTTPDUTUpReq(req, sizeof(req), "/up8", len, (i >= 2u) ? 3u : 0, "", "");
        _SSFHTTPDUTSetupUp((i >= 4u) ? 1u : 0);                 /* 1: taken between chunks */
        _SSFHTTPDUTOpen(req, n);
        uc = _SSFHTTPDUTRun(2000u);
        off = 0;
        (void)_SSFHTTPDUTBodyResp(uc, &off, (len == 9u) ? 413u : 201u, len == 9u);
        if (len == 8u)
        {
            SSF_ASSERT((_utUp.gotLen == 8u) && (_utUp.endCalls == 1u));
        }
        else if (i == 0)
        {
            SSF_ASSERT((_utUp.handlerCalls == 0) && (_utDone.doneCount == 0));
        }
        else
        {
            SSF_ASSERT((_utUp.handlerCalls == 1u) && (_utUp.endCalls == 0));
            SSF_ASSERT((_utUp.gotLen <= 8u) && (_utDone.doneCount == 1u));
            SSF_ASSERT(_utDone.results[0] == SSF_HTTPD_DONE_ABORTED);
        }
        SSFHTTPDDeInit();
    }

    /* A malformed chunk, or a stall, after the handler accepted: 400 or 408, ABORTED */
    for (i = 0; i < 2u; i++)
    {
        static const char *bad[] =
        { "PUT /up HTTP/1.1\r\nHost: h\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabcX",
          "PUT /up HTTP/1.1\r\nHost: h\r\nContent-Length: 10\r\n\r\nabc" };

        _SSFHTTPDUTSetupUp(0);
        _utOpts.bodyIdleTimeout = t50;
        _SSFHTTPDUTOpen(bad[i], strlen(bad[i]));
        uc = _SSFHTTPDUTRun(2000u);
        off = 0;
        (void)_SSFHTTPDUTBodyResp(uc, &off, (i == 0) ? 400u : 408u, true);
        SSF_ASSERT((_utUp.handlerCalls == 1u) && (_utUp.endCalls == 0));
        SSF_ASSERT((_utDone.doneCount == 1u) && (_utDone.results[0] == SSF_HTTPD_DONE_ABORTED));
        SSFHTTPDDeInit();
    }

    /* The client goes away mid-body: CLIENT_CLOSED; Stop mid-body: STOPPED */
    for (i = 0; i < 2u; i++)
    {
        static const char part[] = "PUT /up HTTP/1.1\r\nHost: h\r\nContent-Length: 10\r\n\r\nabc";

        _SSFHTTPDUTSetupUp(0);
        if (i == 0) _utScript.rxEndResult = SSF_NET_IO_CLOSED;
        _SSFHTTPDUTOpen(part, sizeof(part) - 1u);
        if (i == 0) uc = _SSFHTTPDUTRun(2000u);
        else
        {
            _SSFHTTPDUTRunFor(30u);
            SSF_ASSERT((_utUp.gotLen == 3u) && SSFHTTPDIsReqLive(_utUp.id));
            SSFHTTPDStop();
            uc = &_utChildren[0];
        }
        SSF_ASSERT((uc->isOpen == false) && (uc->txLen == 0) && (_utUp.endCalls == 0));
        SSF_ASSERT(_utDone.doneCount == 1u);
        SSF_ASSERT(_utDone.results[0] ==
                   ((i == 0) ? SSF_HTTPD_DONE_CLIENT_CLOSED : SSF_HTTPD_DONE_STOPPED));
        SSFHTTPDDeInit();
    }

    /* Claiming more than offered breaks the contract */
    n = _SSFHTTPDUTUpReq(req, sizeof(req), "/up", 11u, 0, "", "");
    _SSFHTTPDUTSetupUp(0);
    _utUp.isOverTake = true;
    _utScript.rxChunk = n;                        /* The body is there when the handler returns */
    _SSFHTTPDUTOpen(req, n);
    /* The handler checks with SSF_ASSERT_TEST, which does not nest, so it runs first */
    for (i = 0; (i < 1000u) && (_utUp.handlerCalls == 0); i++) (void)SSFHTTPDTask(NULL);
    SSF_ASSERT((_utUp.handlerCalls == 1u) && (_utUp.dataCalls == 0));
    SSF_ASSERT_TEST(SSFHTTPDTask(NULL));
    SSF_ASSERT(_utUp.dataCalls == 1u);
    SSFHTTPDDeInit();                             /* The request ends STOPPED */
    SSF_ASSERT((_utDone.doneCount == 1u) && (_utDone.results[0] == SSF_HTTPD_DONE_STOPPED));
}

/* --------------------------------------------------------------------------------------------- */
/* Tests heads that exactly fill the rx buffer, and one byte shorter, with and without a body.   */
/* --------------------------------------------------------------------------------------------- */
static void _SSFHTTPDUTFullHead(void)
{
    static const struct
    {
        const char *line;
        const char *field;
        const char *body;
        bool isUp;                   /* A streamed route, else the body routes and fallback */
        uint16_t fullStatus;         /* Expected when the head fills rx */
        uint16_t shortStatus;        /* Expected when rx has one byte more than the head */
    } cases[] =
    {
        /* Body to read and no room for any of it: refused before the handler runs */
        { "GET /none", SSF_HTTPD_UT_TE, "0\r\n\r\n", false, 431u, 200u },
        { "POST /buf", SSF_HTTPD_UT_TE, "0\r\n\r\n", false, 431u, 200u },
        { "POST /other", SSF_HTTPD_UT_TE, "0\r\n\r\n", false, 431u, 200u },
        { "PUT /up", SSF_HTTPD_UT_TE, "5\r\nhello\r\n0\r\n\r\n", true, 431u, 201u },
        { "PUT /up", SSF_HTTPD_UT_CL(5), "hello", true, 431u, 201u },
        { "PUT /up", SSF_HTTPD_UT_EXPECT SSF_HTTPD_UT_CL(5), "hello", true, 431u, 201u },
        /* A buffered body larger than the room left is still 413 */
        { "POST /buf", SSF_HTTPD_UT_CL(5), "hello", false, 413u, 413u },
        /* Nothing to read: served */
        { "GET /none", "", "", false, 200u, 200u },
        { "POST /buf", SSF_HTTPD_UT_CL(0), "", false, 200u, 200u },
        { "PUT /up", SSF_HTTPD_UT_CL(0), "", true, 201u, 201u },
        { "PUT /up", "", "", true, 201u, 201u }
    };
    static char req[SSF_HTTPD_CONFIG_RX_BUF_SIZE + 64u];
    SSFHTTPDUTChild_t *uc;
    uint32_t i;
    uint32_t shortBy;

    for (i = 0; i < (sizeof(cases) / sizeof(cases[0])); i++)
    {
        for (shortBy = 0; shortBy < 2u; shortBy++)
        {
            size_t headLen = SSF_HTTPD_CONFIG_RX_BUF_SIZE - shortBy;
            uint16_t status = (shortBy == 0) ? cases[i].fullStatus : cases[i].shortStatus;
            bool isRefused = (status >= 400u);
            size_t off = 0;
            size_t n;

            /* Pad the head to headLen with one field */
            n = (size_t)snprintf(req, sizeof(req), "%s HTTP/1.1\r\nHost: h\r\n%sX-P: ",
                                 cases[i].line, cases[i].field);
            SSF_ASSERT((n + 5u) <= headLen);
            memset(&req[n], 'a', headLen - 4u - n);
            n = headLen - 4u;
            n += (size_t)snprintf(&req[n], sizeof(req) - n, "\r\n\r\n%s", cases[i].body);
            SSF_ASSERT(n < sizeof(req));

            if (cases[i].isUp) _SSFHTTPDUTSetupUp(0);
            else _SSFHTTPDUTSetupBody(0, true);
            _SSFHTTPDUTOpen(req, n);
            uc = _SSFHTTPDUTRun(2000u);
            SSF_ASSERT((uc != NULL) && (uc->isOpen == false));
            /* Was 100 Continue asked for and the body wanted? */
            if ((isRefused == false) && (strstr(cases[i].field, "Expect") != NULL))
            {
                /* Yes, it comes first */
                SSF_ASSERT(_SSFHTTPDUTIs100(uc, &off));
            }
            (void)_SSFHTTPDUTBodyResp(uc, &off, status, isRefused);
            SSF_ASSERT(off == uc->txLen);
            if (cases[i].isUp)
            {
                size_t bodyLen = ((isRefused == false) && (cases[i].body[0] != 0)) ? 5u : 0;

                SSF_ASSERT(_utUp.handlerCalls == (isRefused ? 0 : 1u));
                SSF_ASSERT(_utUp.endCalls == _utUp.handlerCalls);
                SSF_ASSERT((_utUp.gotLen == bodyLen) && (memcmp(_utUp.got, "hello", bodyLen) == 0));
            }
            else SSF_ASSERT((_utBodyCalls == (isRefused ? 0 : 1u)) && (_utBodyLen == 0));
            SSFHTTPDDeInit();
        }
    }
}

/* --------------------------------------------------------------------------------------------- */
/* The streamed-response route's handler.                                                        */
/* --------------------------------------------------------------------------------------------- */
static void _SSFHTTPDUTOutHandler(void *ctx, SSFHTTPDReq_t *req)
{
    static char big[SSF_HTTPD_CONFIG_TX_BUF_SIZE];
    static SSFHTTPHdrField_t f;
    static SSFHTTPDReq_t *r;         /* static: kept across the assertion longjmps */
    static size_t bigLen;

    SSF_ASSERT(ctx == &_utOut);
    r = req;
    _utOut.handlerCalls++;
    _utOut.id = SSFHTTPDGetReqId(req);
    _utDone.lastReq = req;
    if (_utOut.isDbc)
    {
        SSF_ASSERT_TEST(SSFHTTPDRespondStream(r, 204u, NULL, NULL, 0, 1u, _SSFHTTPDUTOutFn,
                                              NULL));
        SSF_ASSERT_TEST(SSFHTTPDRespondStream(r, 205u, NULL, NULL, 0, 1u, _SSFHTTPDUTOutFn,
                                              NULL));
        SSF_ASSERT_TEST(SSFHTTPDRespondStream(r, 304u, NULL, NULL, 0, 1u, _SSFHTTPDUTOutFn,
                                              NULL));
        SSF_ASSERT_TEST(SSFHTTPDRespondStream(r, 199u, NULL, NULL, 0, 1u, _SSFHTTPDUTOutFn,
                                              NULL));
        SSF_ASSERT_TEST(SSFHTTPDRespondStream(r, 200u, NULL, NULL, 0, 1u, NULL, NULL));
        SSF_ASSERT_TEST(SSFHTTPDRespondStream(r, 200u, "", NULL, 0, 1u, _SSFHTTPDUTOutFn,
                                              NULL));
        SSF_ASSERT_TEST(SSFHTTPDRespondStream(NULL, 200u, NULL, NULL, 0, 1u, _SSFHTTPDUTOutFn,
                                              NULL));
        if (sizeof(size_t) == sizeof(uint64_t))
        {
            SSF_ASSERT_TEST(SSFHTTPDRespond(r, 200u, NULL, NULL, 0, (const uint8_t *)"",
                                            SIZE_MAX)); /* SSF_HTTPD_LEN_UNKNOWN */
        }
    }
    /* A head too big for tx, or one that leaves less room than a chunk's framing needs */
    bigLen = 0;
    if (_utOut.isTooBig) bigLen = sizeof(big) - 1u;
    if (_utOut.isBigHead) bigLen = sizeof(big) - 56u - _utOut.bigHeadRoom;
    memset(big, 'a', bigLen);
    big[bigLen] = 0;
    f.name = "X-Big";
    f.value = big;
    if (_utOut.isTooBig)
    {
        SSF_ASSERT(SSFHTTPDRespondStream(req, 200u, NULL, &f, 1u, _utOut.bodyLen,
                                         _SSFHTTPDUTOutFn, &_utOut) == false);
        SSF_ASSERT(SSFHTTPDRespond(req, 200u, NULL, NULL, 0, (const uint8_t *)"ok", 2u));
        return;
    }
    SSF_ASSERT(SSFHTTPDRespondStream(req, 200u, (bigLen > 0) ? NULL : "text/plain",
                                     (bigLen > 0) ? &f : NULL, (bigLen > 0) ? 1u : 0,
                                     _utOut.bodyLen, _SSFHTTPDUTOutFn, &_utOut));
    /* Only one response */
    SSF_ASSERT(SSFHTTPDRespondStream(req, 200u, NULL, NULL, 0, 1u, _SSFHTTPDUTOutFn,
                                     NULL) == false);
    SSF_ASSERT(SSFHTTPDRespond(req, 200u, NULL, NULL, 0, NULL, 0) == false);
    SSF_ASSERT(SSFHTTPDIsReqLive(_utOut.id) && (_utOut.calls == 0));
}

static const SSFHTTPDRoute_t _utOutRoutes[] =
{
    { NULL, "/o", _SSFHTTPDUTOutHandler, SSF_HTTPD_BODY_NONE, 0, NULL, NULL, &_utOut },
    { NULL, "/d", _SSFHTTPDUTDoneHandler, SSF_HTTPD_BODY_NONE, 0, NULL, NULL, NULL },
    { "PUT", "/up", _SSFHTTPDUTUpHandler, SSF_HTTPD_BODY_STREAMED, 0, NULL, _SSFHTTPDUTUpBodyIn,
      &_utUp }
};

/* --------------------------------------------------------------------------------------------- */
/* Sets up one listener with the streamed-response routes and doneFn; unknown length.            */
/* --------------------------------------------------------------------------------------------- */
static void _SSFHTTPDUTSetupOut(void)
{
    _SSFHTTPDUTSetupDone(SSF_HTTPD_UT_DONE_RESPOND);
    _utOpts.routesOpt = _utOutRoutes;
    _utOpts.routeCount = (uint16_t)(sizeof(_utOutRoutes) / sizeof(_utOutRoutes[0]));
    memset(&_utOut, 0, sizeof(_utOut));
    memset(&_utUp, 0, sizeof(_utUp));
    _utOut.bodyLen = SSF_HTTPD_LEN_UNKNOWN;
}

/* How a response body was framed */
typedef enum
{
    SSF_HTTPD_UT_FRAME_LENGTH,
    SSF_HTTPD_UT_FRAME_CHUNKED,
    SSF_HTTPD_UT_FRAME_CLOSE
} SSFHTTPDUTFrame_t;

/* --------------------------------------------------------------------------------------------- */
/* Parses the response at *offInOut of uc's sent bytes, isHead => no body, decoding its body     */
/* into got; returns its status, 0 if it is not complete.                                        */
/* --------------------------------------------------------------------------------------------- */
static uint16_t _SSFHTTPDUTOutResp(const SSFHTTPDUTChild_t *uc, size_t *offInOut, bool isHead,
                                   SSFHTTPHdrResponse_t *respOut, SSFHTTPDUTFrame_t *frameOut,
                                   uint8_t *got, size_t gotSize, size_t *gotLenOut)
{
    const uint8_t *h;
    size_t avail;
    size_t off;
    uint64_t len = 0;
    SSFHTTPHdrCL_t cl;
    SSFHTTPHdrTE_t te;

    SSF_ASSERT(uc != NULL);
    SSF_ASSERT(*offInOut <= uc->txLen);

    h = &uc->tx[*offInOut];
    avail = uc->txLen - *offInOut;
    *gotLenOut = 0;
    if (SSFHTTPHdrParseResponse(h, avail, respOut) != SSF_HTTP_HDR_COMPLETE) return 0;
    cl = SSFHTTPHdrContentLength(h, respOut, &len);
    te = SSFHTTPHdrTransferEncoding(h, respOut);
    off = respOut->headLen;
    if (cl == SSF_HTTP_HDR_CL_VALID)
    {
        SSF_ASSERT(te == SSF_HTTP_HDR_TE_NONE);
        *frameOut = SSF_HTTPD_UT_FRAME_LENGTH;
        if (isHead) len = 0;
        if ((off + len) > avail) return 0;
        SSF_ASSERT(len <= gotSize);
        memcpy(got, &h[off], (size_t)len);
        *gotLenOut = (size_t)len;
        off += (size_t)len;
    }
    else if (te == SSF_HTTP_HDR_TE_CHUNKED)
    {
        SSFHTTPHdrChunked_t dec;
        SSFHTTPHdrChunk_t r = SSF_HTTP_HDR_CHUNK_MORE;

        SSF_ASSERT(cl == SSF_HTTP_HDR_CL_NONE);
        *frameOut = SSF_HTTPD_UT_FRAME_CHUNKED;
        SSFHTTPHdrChunkedInit(&dec);
        while ((isHead == false) && (r != SSF_HTTP_HDR_CHUNK_DONE))
        {
            size_t used = 0;
            const uint8_t *data = NULL;
            size_t dataLen = 0;

            r = SSFHTTPHdrChunkedDecode(&dec, &h[off], avail - off, &used, &data, &dataLen);
            SSF_ASSERT(r != SSF_HTTP_HDR_CHUNK_MALFORMED);
            SSF_ASSERT((*gotLenOut + dataLen) <= gotSize);
            if (dataLen > 0) memcpy(&got[*gotLenOut], data, dataLen);
            *gotLenOut += dataLen;
            off += used;
            if ((r == SSF_HTTP_HDR_CHUNK_MORE) && (used == 0) && (dataLen == 0)) return 0;
        }
    }
    else
    {
        SSF_ASSERT((cl == SSF_HTTP_HDR_CL_NONE) && (te == SSF_HTTP_HDR_TE_NONE));
        *frameOut = SSF_HTTPD_UT_FRAME_CLOSE;
        if (isHead == false)
        {
            SSF_ASSERT((avail - off) <= gotSize);
            memcpy(got, &h[off], avail - off);
            *gotLenOut = avail - off;
            off = avail;
        }
    }
    *offInOut += off;
    return respOut->status;
}

/* --------------------------------------------------------------------------------------------- */
/* Sets *offOut to 0 and returns offOut.                                                         */
/* --------------------------------------------------------------------------------------------- */
static size_t *_SSFHTTPDUTZero(size_t *offOut)
{
    *offOut = 0;
    return offOut;
}

#define SSF_HTTPD_UT_O SSF_HTTPD_UT_REQ("/o")
#define SSF_HTTPD_UT_O10 "GET /o HTTP/1.0\r\n\r\n"
#define SSF_HTTPD_UT_O10KA "GET /o HTTP/1.0\r\nConnection: keep-alive\r\n\r\n"
#define SSF_HTTPD_UT_HEAD_O "HEAD /o HTTP/1.1\r\nHost: h\r\n\r\n"

/* --------------------------------------------------------------------------------------------- */
/* Checks that uc got the streamed response, framed as frame, then "ok" from /d if isNext.       */
/* --------------------------------------------------------------------------------------------- */
static void _SSFHTTPDUTOutCheck(const SSFHTTPDUTChild_t *uc, bool isHead, SSFHTTPDUTFrame_t frame,
                                bool isNext)
{
    static uint8_t got[SSF_HTTPD_UT_OUT_SIZE];
    SSFHTTPHdrResponse_t resp;
    SSFHTTPDUTFrame_t f;
    size_t gotLen;
    size_t off = 0;

    SSF_ASSERT(uc != NULL);
    SSF_ASSERT(_SSFHTTPDUTOutResp(uc, &off, isHead, &resp, &f, got, sizeof(got), &gotLen) ==
               200u);
    SSF_ASSERT(f == frame);
    SSF_ASSERT(_utOut.isBad == false);
    SSF_ASSERT(gotLen == (isHead ? 0 : _utOut.total));
    SSF_ASSERT(memcmp(got, _utOutBody, gotLen) == 0);
    if (isNext)
    {
        SSF_ASSERT(_SSFHTTPDUTOutResp(uc, &off, false, &resp, &f, got, sizeof(got), &gotLen) ==
                   200u);
        SSF_ASSERT((gotLen == 2u) && (memcmp(got, "ok", 2u) == 0));
    }
    SSF_ASSERT(off == uc->txLen);
    SSF_ASSERT(uc->isOpen == false);
    SSF_ASSERT(_utDone.doneCount == (isNext ? 2u : 1u));
    SSF_ASSERT((_utDone.doneIds[0] == _utOut.id) && (_utDone.results[0] == SSF_HTTPD_DONE_SENT));
    SSF_ASSERT(SSFHTTPDIsReqLive(_utOut.id) == false);
}

/* --------------------------------------------------------------------------------------------- */
/* Checks that uc's streamed response broke off: closed without shutdown, done result.           */
/* --------------------------------------------------------------------------------------------- */
static void _SSFHTTPDUTOutBroken(const SSFHTTPDUTChild_t *uc, SSFHTTPDDone_t result)
{
    SSF_ASSERT(uc != NULL);
    SSF_ASSERT((uc->isOpen == false) && (uc->closeCount == 1u) && (uc->shutdownCount == 0));
    SSF_ASSERT((_utDone.doneCount == 1u) && (_utDone.results[0] == result));
    SSF_ASSERT(_utDone.doneIds[0] == _utOut.id);
    SSF_ASSERT(_utOut.isBad == false);
}

/* --------------------------------------------------------------------------------------------- */
/* Tests RespondStream(): framing by length, chunked and close, pulls, aborts and endings.       */
/* --------------------------------------------------------------------------------------------- */
static void _SSFHTTPDUTRespStream(void)
{
    static char req[SSF_HTTPD_UT_UP_SIZE * 2u];
    static const size_t totals[] = { 0, 1u, 100u, SSF_HTTPD_UT_OUT_SIZE };
    static const size_t pieces[] = { 0, 1u, 37u };
    static const size_t txChunks[] = { 0, 7u };
    SSFHTTPDUTChild_t *uc;
    SSFHTTPHdrResponse_t resp;
    SSFHTTPDUTFrame_t f;
    size_t gotLen;
    size_t off;
    size_t n;
    uint32_t i;
    uint32_t j;
    uint32_t k;
    static uint32_t m;               /* static: kept across the assertion longjmps */
    SSFPortTick_t t15 = (SSF_TICKS_PER_SEC * 15u) / 1000u;
    static uint8_t got[SSF_HTTPD_UT_OUT_SIZE];

    for (i = 0; i < sizeof(_utOutBody); i++) _utOutBody[i] = (uint8_t)((i * 13u) + (i >> 8));
    for (i = 0; i < sizeof(_utUpBody); i++) _utUpBody[i] = (uint8_t)((i * 7u) + (i >> 8));

    /* Known and unknown lengths of any size, given in any pieces, reach the client whole; */
    /* the connection is kept for the pipelined request after                              */
    for (i = 0; i < (sizeof(totals) / sizeof(totals[0])); i++)
    {
        for (j = 0; j < (sizeof(pieces) / sizeof(pieces[0])); j++)
        {
            for (k = 0; k < (sizeof(txChunks) / sizeof(txChunks[0])); k++)
            {
                /* m: 0 known, 1 unknown, 2 unknown ended apart, 3 known ended by its length */
                for (m = 0; m < 4u; m++)
                {
                    static const char two[] = SSF_HTTPD_UT_O SSF_HTTPD_UT_D;
                    bool isKnown = (m == 0) || (m == 3u);

                    _SSFHTTPDUTSetupOut();
                    _utScript.txChunk = txChunks[k];
                    _utOut.total = totals[i];
                    _utOut.pieceMax = pieces[j];
                    if (isKnown) _utOut.bodyLen = totals[i];
                    _utOut.isEndApart = (m >= 2u);
                    _SSFHTTPDUTOpen(two, sizeof(two) - 1u);
                    uc = _SSFHTTPDUTRun(3000u);
                    _SSFHTTPDUTOutCheck(uc, false, isKnown ? SSF_HTTPD_UT_FRAME_LENGTH :
                                        SSF_HTTPD_UT_FRAME_CHUNKED, true);
                    /* A known length of 0 needs no call */
                    SSF_ASSERT((_utOut.calls == 0) == (isKnown && (totals[i] == 0)));
                    SSFHTTPDDeInit();
                }
            }
        }
    }

    /* A last piece that fills all the room left, after the head or in an empty tx, still */
    /* fits its framing and the last chunk                                                */
    for (m = 1u; m <= 2u; m++)
    {
        _SSFHTTPDUTSetupOut();
        _utOut.total = SSF_HTTPD_UT_OUT_SIZE;
        _utOut.pieceMax = 10u;
        _utOut.fullAt = m;
        _SSFHTTPDUTOpen(SSF_HTTPD_UT_O, sizeof(SSF_HTTPD_UT_O) - 1u);
        uc = _SSFHTTPDUTRun(3000u);
        _SSFHTTPDUTOutCheck(uc, false, SSF_HTTPD_UT_FRAME_CHUNKED, false);
        SSF_ASSERT((_utOut.calls == m) && (_utOut.total > (SSF_HTTPD_CONFIG_TX_BUF_SIZE / 2u)));
        SSFHTTPDDeInit();
    }

    /* A pull is progress even when the client takes nothing; nothing ready, or a full tx, */
    /* is not                                                                              */
    for (m = 0; m < 2u; m++)
    {
        _SSFHTTPDUTSetupOut();
        _utScript.isSendStall = true;
        _utOut.total = SSF_HTTPD_UT_OUT_SIZE;
        _utOut.pieceMax = 10u;
        if (m == 1u)
        {
            _utOut.dryEvery = 1u;
            _utOut.dryFor = SSF_TICKS_PER_SEC * 100u;
        }
        _SSFHTTPDUTOpen(SSF_HTTPD_UT_O, sizeof(SSF_HTTPD_UT_O) - 1u);
        for (i = 0; (i < 1000u) && (_utOut.handlerCalls == 0); i++) (void)SSFHTTPDTask(NULL);
        SSF_ASSERT((_utOut.handlerCalls == 1u) && (_utOut.calls == 0));
        SSF_ASSERT(SSFHTTPDTask(NULL) == (m == 0));
        SSF_ASSERT(_utOut.calls == 1u);
        for (i = 0; i < (1000u + SSF_HTTPD_CONFIG_TX_BUF_SIZE); i++) (void)SSFHTTPDTask(NULL);
        SSF_ASSERT(SSFHTTPDTask(NULL) == false);
        SSF_ASSERT((_utOut.given > 0) == (m == 0));
        SSF_ASSERT(_utOut.given < SSF_HTTPD_CONFIG_TX_BUF_SIZE);
        SSFHTTPDDeInit();
        SSF_ASSERT((_utDone.doneCount == 1u) && (_utDone.results[0] == SSF_HTTPD_DONE_STOPPED));
    }

    /* Pieces added while the client takes nothing do not put off sendIdleTimeout */
    _SSFHTTPDUTSetupOut();
    _utOpts.sendIdleTimeout = t15;
    _utScript.txStallAt = 1u;
    _utOut.total = SSF_HTTPD_UT_OUT_SIZE;
    _utOut.pieceMax = 1u;
    _utOut.pace = t15 / 3u;
    _SSFHTTPDUTOpen(SSF_HTTPD_UT_O, sizeof(SSF_HTTPD_UT_O) - 1u);
    uc = _SSFHTTPDUTRun(3000u);
    _SSFHTTPDUTOutBroken(uc, SSF_HTTPD_DONE_TIMEOUT);
    SSF_ASSERT(_utOut.given < 40u);
    SSFHTTPDDeInit();

    /* A small body goes in the same send as the head */
    for (m = 0; m < 2u; m++)
    {
        _SSFHTTPDUTSetupOut();
        _utOut.total = 100u;
        if (m == 0) _utOut.bodyLen = 100u;
        _utScript.txChunk = SSF_HTTPD_UT_WHOLE;
        _SSFHTTPDUTOpen(SSF_HTTPD_UT_O, sizeof(SSF_HTTPD_UT_O) - 1u);
        uc = _SSFHTTPDUTRun(3000u);
        _SSFHTTPDUTOutCheck(uc, false, (m == 0) ? SSF_HTTPD_UT_FRAME_LENGTH :
                            SSF_HTTPD_UT_FRAME_CHUNKED, false);
        SSF_ASSERT((uc->sendCount == 1u) && (_utOut.calls == 1u));
        SSFHTTPDDeInit();
    }

    /* An HTTP/1.0 client gets an unknown length ended by the close, whatever it asked */
    for (m = 0; m < 4u; m++)
    {
        _SSFHTTPDUTSetupOut();
        _utOut.total = (m < 2u) ? 1000u : 0;
        _utOut.pieceMax = 300u;
        _utOut.isEndApart = ((m & 1u) == 1u);
        if (m == 3u) _SSFHTTPDUTOpen(SSF_HTTPD_UT_O10KA, sizeof(SSF_HTTPD_UT_O10KA) - 1u);
        else _SSFHTTPDUTOpen(SSF_HTTPD_UT_O10, sizeof(SSF_HTTPD_UT_O10) - 1u);
        uc = _SSFHTTPDUTRun(3000u);
        _SSFHTTPDUTOutCheck(uc, false, SSF_HTTPD_UT_FRAME_CLOSE, false);
        SSF_ASSERT(_SSFHTTPDUTOutResp(uc, _SSFHTTPDUTZero(&off), false, &resp, &f, got, sizeof(got),
                                      &gotLen) == 200u);
        SSF_ASSERT(_SSFHTTPDUTHas(uc->tx, &resp, "connection", "close"));
        SSF_ASSERT((uc->shutdownCount >= 1u) && (uc->closeCount == 1u));
        SSFHTTPDDeInit();
    }

    /* An HTTP/1.0 client asking to be kept gets a known length, and is kept */
    _SSFHTTPDUTSetupOut();
    _utOut.total = 50u;
    _utOut.bodyLen = 50u;
    _SSFHTTPDUTOpen(SSF_HTTPD_UT_O10KA, sizeof(SSF_HTTPD_UT_O10KA) - 1u);
    uc = _SSFHTTPDUTRun(3000u);
    _SSFHTTPDUTOutCheck(uc, false, SSF_HTTPD_UT_FRAME_LENGTH, false);
    SSF_ASSERT(_SSFHTTPDUTOutResp(uc, _SSFHTTPDUTZero(&off), false, &resp, &f, got, sizeof(got),
                                  &gotLen) == 200u);
    SSF_ASSERT(_SSFHTTPDUTHas(uc->tx, &resp, "connection", "keep-alive"));
    SSFHTTPDDeInit();

    /* HEAD gets the head GET would, with no body and no call; the connection is kept */
    for (m = 0; m < 2u; m++)
    {
        static const char two[] = SSF_HTTPD_UT_HEAD_O SSF_HTTPD_UT_D;

        _SSFHTTPDUTSetupOut();
        _utOut.total = 100u;
        if (m == 0) _utOut.bodyLen = 100u;
        _SSFHTTPDUTOpen(two, sizeof(two) - 1u);
        uc = _SSFHTTPDUTRun(3000u);
        _SSFHTTPDUTOutCheck(uc, true, (m == 0) ? SSF_HTTPD_UT_FRAME_LENGTH :
                            SSF_HTTPD_UT_FRAME_CHUNKED, true);
        SSF_ASSERT(_utOut.calls == 0);
        SSF_ASSERT(_SSFHTTPDUTOutResp(uc, _SSFHTTPDUTZero(&off), true, &resp, &f, got, sizeof(got),
                                      &gotLen) == 200u);
        if (m == 0) SSF_ASSERT(_SSFHTTPDUTHas(uc->tx, &resp, "content-length", "100"));
        SSFHTTPDDeInit();
    }

    /* HEAD from an HTTP/1.0 client asking to be kept, unknown length: no close is forced */
    _SSFHTTPDUTSetupOut();
    _SSFHTTPDUTOpen("HEAD /o HTTP/1.0\r\nConnection: keep-alive\r\n\r\n", 44u);
    uc = _SSFHTTPDUTRun(3000u);
    _SSFHTTPDUTOutCheck(uc, true, SSF_HTTPD_UT_FRAME_CLOSE, false);
    SSF_ASSERT(_SSFHTTPDUTOutResp(uc, _SSFHTTPDUTZero(&off), true, &resp, &f, got, sizeof(got),
                                  &gotLen) == 200u);
    SSF_ASSERT(_SSFHTTPDUTHas(uc->tx, &resp, "connection", "keep-alive"));
    SSF_ASSERT(_utOut.calls == 0);
    SSFHTTPDDeInit();

    /* Time the app has nothing ready is not the client's: sends that wait first still pass */
    for (m = 0; m < 2u; m++)
    {
        _SSFHTTPDUTSetupOut();
        _utOpts.sendIdleTimeout = t15;
        _utScript.isSendAlternate = true;
        _utOut.total = 150u;
        _utOut.pieceMax = 50u;
        _utOut.dryEvery = 2u;
        _utOut.dryFor = t15 * 3u;
        if (m == 0) _utOut.bodyLen = 150u;
        _SSFHTTPDUTOpen(SSF_HTTPD_UT_O, sizeof(SSF_HTTPD_UT_O) - 1u);
        uc = _SSFHTTPDUTRun(3000u);
        _SSFHTTPDUTOutCheck(uc, false, (m == 0) ? SSF_HTTPD_UT_FRAME_LENGTH :
                            SSF_HTTPD_UT_FRAME_CHUNKED, false);
        SSF_ASSERT(_utOut.calls > 4u);
        SSFHTTPDDeInit();
    }

    /* An app with nothing ready leaves Task() idle and the connection open; Stop ends it */
    _SSFHTTPDUTSetupOut();
    _utOpts.sendIdleTimeout = t15;
    _utOut.total = 10u;
    _utOut.dryEvery = 1u;
    _utOut.dryFor = SSF_TICKS_PER_SEC * 100u;
    _SSFHTTPDUTOpen(SSF_HTTPD_UT_O, sizeof(SSF_HTTPD_UT_O) - 1u);
    for (i = 0; (i < 1000u) && (_utChildren[0].txLen == 0); i++) (void)SSFHTTPDTask(NULL);
    uc = &_utChildren[0];
    SSF_ASSERT((uc->txLen > 0) && uc->isOpen);
    _SSFHTTPDUTRunFor(50u);
    SSF_ASSERT(SSFHTTPDTask(NULL) == false);
    SSF_ASSERT(uc->isOpen && (_utDone.doneCount == 0) && (_utOut.calls > 1u));
    SSFHTTPDDeInit();
    SSF_ASSERT((_utDone.doneCount == 1u) && (_utDone.results[0] == SSF_HTTPD_DONE_STOPPED));
    SSF_ASSERT((uc->isOpen == false) && (_utOut.isBad == false));

    /* The app aborting, at once or later, or ending a known length short, cuts the response */
    /* off: the connection closes without a shutdown                                         */
    for (m = 0; m < 3u; m++)
    {
        _SSFHTTPDUTSetupOut();
        _utOut.total = 100u;
        _utOut.pieceMax = 10u;
        if (m < 2u) _utOut.falseAt = (m == 0) ? 1u : 3u;
        else { _utOut.bodyLen = 200u; }
        _SSFHTTPDUTOpen(SSF_HTTPD_UT_O, sizeof(SSF_HTTPD_UT_O) - 1u);
        uc = _SSFHTTPDUTRun(3000u);
        _SSFHTTPDUTOutBroken(uc, SSF_HTTPD_DONE_ABORTED);
        /* The first pull comes before the head is sent */
        SSF_ASSERT((uc->txLen == 0) == (m == 0));
        SSF_ASSERT(_SSFHTTPDUTOutResp(uc, _SSFHTTPDUTZero(&off), false, &resp, &f, got, sizeof(got),
                                      &gotLen) == 0);
        SSFHTTPDDeInit();
    }

    /* A client that takes nothing for sendIdleTimeout, or goes away, ends it */
    for (m = 0; m < 2u; m++)
    {
        _SSFHTTPDUTSetupOut();
        _utOpts.sendIdleTimeout = t15;
        _utScript.txStallAt = 500u;
        _utOut.total = SSF_HTTPD_UT_OUT_SIZE;
        _SSFHTTPDUTOpen(SSF_HTTPD_UT_O, sizeof(SSF_HTTPD_UT_O) - 1u);
        if (m == 1u)
        {
            for (i = 0; (i < 1000u) && (_utChildren[0].txLen < 500u); i++)
            { (void)SSFHTTPDTask(NULL); }
            _utChildren[0].script.sendFailResult = SSF_NET_IO_CLOSED;
        }
        uc = _SSFHTTPDUTRun(3000u);
        _SSFHTTPDUTOutBroken(uc, (m == 0) ? SSF_HTTPD_DONE_TIMEOUT : SSF_HTTPD_DONE_CLIENT_CLOSED);
        SSF_ASSERT((uc->txLen >= 500u) && (uc->txLen < SSF_HTTPD_UT_OUT_SIZE));
        /* The slot serves its next connection with no trace of the stream */
        _utScript.rxData = (const uint8_t *)SSF_HTTPD_UT_D_CLOSE;
        _utScript.rxDataLen = sizeof(SSF_HTTPD_UT_D_CLOSE) - 1u;
        _utScript.txStallAt = 0;
        _utListeners[0].pending = 1u;
        (void)_SSFHTTPDUTRun(3000u);
        SSF_ASSERT((_utDone.doneCount == 2u) && (_utDone.results[1] == SSF_HTTPD_DONE_SENT));
        SSF_ASSERT((_utDone.calls == 1u) && (_utOut.isBad == false));
        SSFHTTPDDeInit();
    }

    /* A head that leaves less room than a chunk needs, or none, waits for tx to empty */
    for (m = 0; m < 2u; m++)
    {
        _SSFHTTPDUTSetupOut();
        _utOut.isBigHead = true;
        _utOut.bigHeadRoom = (m == 0) ? 10u : 0;
        _utOut.total = 100u;
        _utScript.txChunk = SSF_HTTPD_UT_WHOLE;
        _SSFHTTPDUTOpen(SSF_HTTPD_UT_O, sizeof(SSF_HTTPD_UT_O) - 1u);
        uc = _SSFHTTPDUTRun(3000u);
        _SSFHTTPDUTOutCheck(uc, false, SSF_HTTPD_UT_FRAME_CHUNKED, false);
        SSF_ASSERT(_SSFHTTPDUTOutResp(uc, _SSFHTTPDUTZero(&off), false, &resp, &f, got,
                                      sizeof(got), &gotLen) == 200u);
        SSF_ASSERT(resp.headLen == (SSF_HTTPD_CONFIG_TX_BUF_SIZE - _utOut.bigHeadRoom));
        SSF_ASSERT(uc->sendCount == 2u);
        SSFHTTPDDeInit();
    }

    /* A head that does not fit sends nothing and leaves the request to Respond(), with the */
    /* connection kept as the client asked                                                  */
    _SSFHTTPDUTSetupOut();
    _utOut.isTooBig = true;
    _SSFHTTPDUTOpen(SSF_HTTPD_UT_O10KA, sizeof(SSF_HTTPD_UT_O10KA) - 1u);
    uc = _SSFHTTPDUTRun(3000u);
    SSF_ASSERT(_SSFHTTPDUTOutResp(uc, _SSFHTTPDUTZero(&off), false, &resp, &f, got, sizeof(got),
                                  &gotLen) == 200u);
    SSF_ASSERT((gotLen == 2u) && (memcmp(got, "ok", 2u) == 0) && (off == uc->txLen));
    SSF_ASSERT(_SSFHTTPDUTHas(uc->tx, &resp, "connection", "keep-alive"));
    SSF_ASSERT(_utOut.calls == 0);
    SSFHTTPDDeInit();

    /* RespondStream()'s arguments are checked */
    _SSFHTTPDUTSetupOut();
    _utOut.isDbc = true;
    _utOut.total = 5u;
    _SSFHTTPDUTOpen(SSF_HTTPD_UT_O, sizeof(SSF_HTTPD_UT_O) - 1u);
    uc = _SSFHTTPDUTRun(3000u);
    _SSFHTTPDUTOutCheck(uc, false, SSF_HTTPD_UT_FRAME_CHUNKED, false);
    SSFHTTPDDeInit();

    /* A STREAMED body's end call may answer with a stream; the next request follows */
    n = _SSFHTTPDUTUpReq(req, sizeof(req), "/up", 500u, 100u, "", SSF_HTTPD_UT_D);
    _SSFHTTPDUTSetupOut();
    _utOut.total = 300u;
    _utUp.isEndStream = true;
    _SSFHTTPDUTOpen(req, n);
    uc = _SSFHTTPDUTRun(3000u);
    SSF_ASSERT((_utUp.gotLen == 500u) && (memcmp(_utUp.got, _utUpBody, 500u) == 0));
    _SSFHTTPDUTOutCheck(uc, false, SSF_HTTPD_UT_FRAME_CHUNKED, true);
    SSFHTTPDDeInit();

    /* Giving more than bufSize breaks the contract */
    for (m = 0; m < 2u; m++)
    {
        _SSFHTTPDUTSetupOut();
        _utOut.isOverGive = true;
        _utOut.total = 5u;
        if (m == 1u) _utOut.bodyLen = 5u;
        _SSFHTTPDUTOpen(SSF_HTTPD_UT_O, sizeof(SSF_HTTPD_UT_O) - 1u);
        for (i = 0; (i < 1000u) && (_utOut.handlerCalls == 0); i++) (void)SSFHTTPDTask(NULL);
        SSF_ASSERT((_utOut.handlerCalls == 1u) && (_utOut.calls == 0));
        SSF_ASSERT_TEST(SSFHTTPDTask(NULL));
        SSF_ASSERT(_utOut.calls == 1u);
        SSFHTTPDDeInit();                         /* The request ends STOPPED */
        SSF_ASSERT((_utDone.doneCount == 1u) && (_utDone.results[0] == SSF_HTTPD_DONE_STOPPED));
    }
}

/* --------------------------------------------------------------------------------------------- */
/* What the authentication test app does, and what it saw                                        */
/* --------------------------------------------------------------------------------------------- */
typedef struct
{
    /* What to do */
    bool isAllow;                    /* authFnOpt's verdict, unless isCheckBasic */
    bool isCheckBasic;               /* Allow only Basic user, pa:ss */
    bool isDbc;                      /* authFnOpt checks the calls it may not make */
    size_t userSize;                 /* Helper output sizes; 0 => the whole buffer */
    size_t passSize;
    size_t tokenSize;
    /* What was seen */
    uint32_t authCalls;
    uint32_t handlerCalls;
    uint32_t bodyInCalls;
    bool isBasic;
    bool isBearer;
    bool isViewOk;                   /* The request accessors worked in authFnOpt */
    SSFHTTPDReq_t *authReq;          /* authFnOpt's req, kept to check it is refused later */
    const char *rxView;              /* authFnOpt's path, in the slot's rx; read after a close */
    char user[16];
    char pass[16];
    char token[48];
} SSFHTTPDUTAuth_t;
static SSFHTTPDUTAuth_t _utAuth;
#define SSF_HTTPD_UT_CHALLENGE "Basic realm=\"dev\", charset=\"UTF-8\""

/* --------------------------------------------------------------------------------------------- */
/* The authentication routes' authFnOpt.                                                         */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFHTTPDUTAuthFn(void *ctx, SSFHTTPDReq_t *req)
{
    static SSFHTTPDReq_t *r;         /* static: kept across the assertion longjmps */
    static SSFPortTick_t tick;
    static const uint8_t *b;
    static size_t bLen;
    const char *path;
    size_t pathLen;

    SSF_ASSERT(ctx == &_utAuth);
    r = req;
    _utAuth.authCalls++;
    _utAuth.authReq = req;
    SSFHTTPDGetPath(req, &path, &pathLen);
    _utAuth.rxView = path;
    _utAuth.isViewOk = (SSFHTTPDGetMethod(req) != NULL) && (pathLen == 2u) &&
                       (memcmp(path, "/a", 2u) == 0);
    memset(_utAuth.user, 'x', sizeof(_utAuth.user));
    memset(_utAuth.pass, 'x', sizeof(_utAuth.pass));
    memset(_utAuth.token, 'x', sizeof(_utAuth.token));
    _utAuth.isBasic = SSFHTTPDBasicCredentials(req, _utAuth.user, (_utAuth.userSize == 0) ?
                                               sizeof(_utAuth.user) : _utAuth.userSize,
                                               _utAuth.pass, (_utAuth.passSize == 0) ?
                                               sizeof(_utAuth.pass) : _utAuth.passSize);
    _utAuth.isBearer = SSFHTTPDBearerToken(req, _utAuth.token, (_utAuth.tokenSize == 0) ?
                                           sizeof(_utAuth.token) : _utAuth.tokenSize);
    if (_utAuth.isDbc)
    {
        tick = 0;
        SSF_ASSERT_TEST(SSFHTTPDRespond(r, 200u, NULL, NULL, 0, NULL, 0));
        SSF_ASSERT_TEST(SSFHTTPDRespondStream(r, 200u, NULL, NULL, 0, 1u, _SSFHTTPDUTOutFn,
                                              NULL));
        SSF_ASSERT_TEST(SSFHTTPDGetReqId(r));
        SSF_ASSERT_TEST(SSFHTTPDGetBody(r, &b, &bLen));
        SSF_ASSERT_TEST(SSFHTTPDTask(&tick));
        SSF_ASSERT_TEST(SSFHTTPDStop());
        SSF_ASSERT_TEST(SSFHTTPDBasicCredentials(r, NULL, 1u, _utAuth.pass, 1u));
        SSF_ASSERT_TEST(SSFHTTPDBasicCredentials(r, _utAuth.user, 0, _utAuth.pass, 1u));
        SSF_ASSERT_TEST(SSFHTTPDBasicCredentials(r, _utAuth.user, 1u, NULL, 1u));
        SSF_ASSERT_TEST(SSFHTTPDBasicCredentials(r, _utAuth.user, 1u, _utAuth.pass, 0));
        SSF_ASSERT_TEST(SSFHTTPDBearerToken(r, NULL, 1u));
        SSF_ASSERT_TEST(SSFHTTPDBearerToken(r, _utAuth.token, 0));
        SSF_ASSERT_TEST(SSFHTTPDBasicCredentials(NULL, _utAuth.user, 1u, _utAuth.pass, 1u));
    }
    if (_utAuth.isCheckBasic)
    {
        return _utAuth.isBasic && (strlen(_utAuth.user) == 4u) && (strlen(_utAuth.pass) == 5u) &&
               SSFCryptCTMemEq(_utAuth.user, "user", 4u) &&
               SSFCryptCTMemEq(_utAuth.pass, "pa:ss", 5u);
    }
    return _utAuth.isAllow;
}

/* --------------------------------------------------------------------------------------------- */
/* The authentication routes' handler.                                                           */
/* --------------------------------------------------------------------------------------------- */
static void _SSFHTTPDUTAuthHandler(void *ctx, SSFHTTPDReq_t *req)
{
    const char *path;
    size_t pathLen;

    SSF_ASSERT(ctx == &_utAuth);
    _utAuth.handlerCalls++;
    _utDone.lastReq = req;
    SSFHTTPDGetPath(req, &path, &pathLen);
    /* The helpers work in the handler too */
    if (_utAuth.isCheckBasic && (pathLen == 2u))
    {
        SSF_ASSERT(SSFHTTPDBasicCredentials(req, _utAuth.user, sizeof(_utAuth.user),
                                            _utAuth.pass, sizeof(_utAuth.pass)));
    }
    if (strcmp(SSFHTTPDGetMethod(req), "PUT") != 0)
    { SSF_ASSERT(SSFHTTPDRespond(req, 200u, NULL, NULL, 0, (const uint8_t *)"ok", 2u)); }
}

/* --------------------------------------------------------------------------------------------- */
/* The authentication PUT route's bodyInFn: takes all, answers 201 at the end.                   */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFHTTPDUTAuthBodyIn(void *ctx, SSFHTTPDReq_t *req, const uint8_t *data,
                                  size_t dataLen, size_t *takenOut, bool isEnd)
{
    (void)data;
    SSF_ASSERT(ctx == &_utAuth);
    _utAuth.bodyInCalls++;
    *takenOut = dataLen;
    if (isEnd) SSF_ASSERT(SSFHTTPDRespond(req, 201u, NULL, NULL, 0, NULL, 0));
    return true;
}

static const SSFHTTPDRoute_t _utAuthRoutes[] =
{
    { "GET", "/a", _SSFHTTPDUTAuthHandler, SSF_HTTPD_BODY_NONE, 0, _SSFHTTPDUTAuthFn, NULL,
      &_utAuth },
    { "POST", "/a", _SSFHTTPDUTAuthHandler, SSF_HTTPD_BODY_BUFFERED, 8u, _SSFHTTPDUTAuthFn, NULL,
      &_utAuth },
    { "PUT", "/a", _SSFHTTPDUTAuthHandler, SSF_HTTPD_BODY_STREAMED, 0, _SSFHTTPDUTAuthFn,
      _SSFHTTPDUTAuthBodyIn, &_utAuth },
    { "GET", "/open", _SSFHTTPDUTAuthHandler, SSF_HTTPD_BODY_NONE, 0, NULL, NULL, &_utAuth }
};

/* --------------------------------------------------------------------------------------------- */
/* Sets up one listener with the authentication routes, the challenge and doneFn.                */
/* --------------------------------------------------------------------------------------------- */
static void _SSFHTTPDUTSetupAuth(void)
{
    _SSFHTTPDUTSetupDone(SSF_HTTPD_UT_DONE_RESPOND);
    _utOpts.routesOpt = _utAuthRoutes;
    _utOpts.routeCount = (uint16_t)(sizeof(_utAuthRoutes) / sizeof(_utAuthRoutes[0]));
    _utOpts.authChallengeOpt = SSF_HTTPD_UT_CHALLENGE;
    memset(&_utAuth, 0, sizeof(_utAuth));
}

/* --------------------------------------------------------------------------------------------- */
/* Runs request data; returns the child.                                                         */
/* --------------------------------------------------------------------------------------------- */
static SSFHTTPDUTChild_t *_SSFHTTPDUTAuthRun(const char *data)
{
    _SSFHTTPDUTOpen(data, strlen(data));
    return _SSFHTTPDUTRun(3000u);
}

/* --------------------------------------------------------------------------------------------- */
/* Checks the response at *offInOut of uc is status; 401 must carry the challenge.               */
/* --------------------------------------------------------------------------------------------- */
static void _SSFHTTPDUTAuthResp(const SSFHTTPDUTChild_t *uc, size_t *offInOut, uint16_t status)
{
    SSFHTTPHdrResponse_t resp;
    const uint8_t *h;
    const uint8_t *body;
    size_t bodyLen;

    SSF_ASSERT(_SSFHTTPDUTNextResp(uc, offInOut, false, &resp, &h, &body, &bodyLen) == status);
    SSF_ASSERT((status != 401u) ==
               (SSFHTTPHdrFieldCount(h, &resp, "www-authenticate") == 0));
    if (status == 401u) SSF_ASSERT(_SSFHTTPDUTHas(h, &resp, "www-authenticate",
                                                  SSF_HTTPD_UT_CHALLENGE));
}

#define SSF_HTTPD_UT_GETA(auth) "GET /a HTTP/1.1\r\nHost: h\r\n" auth "\r\n"
#define SSF_HTTPD_UT_AUTH(v) "Authorization: " v "\r\n"
#define SSF_HTTPD_UT_GOOD SSF_HTTPD_UT_AUTH("Basic dXNlcjpwYTpzcw==")

/* One Authorization case for the helpers */
typedef struct
{
    const char *fields;              /* Authorization field lines */
    size_t userSize;                 /* 0 => the whole buffer */
    size_t passSize;
    size_t tokenSize;
    bool isBasic;
    const char *user;
    const char *pass;
    bool isBearer;
    const char *token;
} SSFHTTPDUTAuthCase_t;

/* --------------------------------------------------------------------------------------------- */
/* Tests authFnOpt, 401 and WWW-Authenticate, and the Basic and Bearer helpers.                  */
/* --------------------------------------------------------------------------------------------- */
static void _SSFHTTPDUTAuth(void)
{
    static const SSFHTTPDUTAuthCase_t cases[] =
    {
        { "", 0, 0, 0, false, "", "", false, "" },
        /* The examples of RFC 7617 2 and 2.1, and of RFC 6750 2.1 */
        { SSF_HTTPD_UT_AUTH("Basic QWxhZGRpbjpvcGVuIHNlc2FtZQ=="), 0, 0, 0, true, "Aladdin",
          "open sesame", false, "" },
        { SSF_HTTPD_UT_AUTH("Basic dGVzdDoxMjPCow=="), 0, 0, 0, true, "test", "123\xc2\xa3",
          false, "" },
        { SSF_HTTPD_UT_AUTH("Bearer mF_9.B5f-4.1JqM"), 0, 0, 0, false, "", "", true,
          "mF_9.B5f-4.1JqM" },
        { SSF_HTTPD_UT_AUTH("Basic dXNlcjpwYTpzcw=="), 0, 0, 0, true, "user", "pa:ss", false,
          "" },
        { SSF_HTTPD_UT_AUTH("basic   dXNlcjpwYTpzcw=="), 0, 0, 0, true, "user", "pa:ss",
          false, "" },
        { SSF_HTTPD_UT_AUTH("BASIC dXNlcjpwYTpzcw=="), 0, 0, 0, true, "user", "pa:ss", false,
          "" },
        { SSF_HTTPD_UT_AUTH("Basic"), 0, 0, 0, false, "", "", false, "" },
        { SSF_HTTPD_UT_AUTH("Basicx dXNlcjpwYTpzcw=="), 0, 0, 0, false, "", "", false, "" },
        { SSF_HTTPD_UT_AUTH("Basi dXNlcjpwYTpzcw=="), 0, 0, 0, false, "", "", false, "" },
        { SSF_HTTPD_UT_AUTH("Basic\tdXNlcjpwYTpzcw=="), 0, 0, 0, false, "", "", false, "" },
        { SSF_HTTPD_UT_AUTH("Basic dXNlcg=="), 0, 0, 0, false, "", "", false, "" },
        { SSF_HTTPD_UT_AUTH("Basic OnB3"), 0, 0, 0, true, "", "pw", false, "" },
        { SSF_HTTPD_UT_AUTH("Basic dXNlcjo="), 0, 0, 0, true, "user", "", false, "" },
        { SSF_HTTPD_UT_AUTH("Basic dTrDqQ=="), 0, 0, 0, true, "u", "\xc3\xa9", false, "" },
        { SSF_HTTPD_UT_AUTH("Basic dXMBZXI6cHc="), 0, 0, 0, false, "", "", false, "" },
        { SSF_HTTPD_UT_AUTH("Basic dXNlcjpwfw=="), 0, 0, 0, false, "", "", false, "" },
        { SSF_HTTPD_UT_AUTH("Basic dXMfZXI6cHc="), 0, 0, 0, false, "", "", false, "" },
        { SSF_HTTPD_UT_AUTH("Basic dXMgZXI6cHc="), 0, 0, 0, true, "us er", "pw", false, "" },
        { SSF_HTTPD_UT_AUTH("BasicdXNlcjpwYTpzcw=="), 0, 0, 0, false, "", "", false, "" },
        { SSF_HTTPD_UT_AUTH("Bearerabc"), 0, 0, 0, false, "", "", false, "" },
        { SSF_HTTPD_UT_AUTH("Basic dXNlcjpwYTpzcw"), 0, 0, 0, false, "", "", false, "" },
        { SSF_HTTPD_UT_AUTH("Basic dXNlcjpw!TpzcwAA"), 0, 0, 0, false, "", "", false, "" },
        { SSF_HTTPD_UT_AUTH("Basic dQ==OnB3"), 0, 0, 0, false, "", "", false, "" },
        { SSF_HTTPD_UT_AUTH("Basic ===="), 0, 0, 0, false, "", "", false, "" },
        { SSF_HTTPD_UT_AUTH("Basic YWJjZGVmZzp4"), 8u, 7u, 0, true, "abcdefg", "x", false, "" },
        { SSF_HTTPD_UT_AUTH("Basic YWJjZGVmZ2g6eA=="), 8u, 7u, 0, false, "", "", false, "" },
        { SSF_HTTPD_UT_AUTH("Basic YWI6Y2RlZmdo"), 8u, 7u, 0, true, "ab", "cdefgh", false, "" },
        { SSF_HTTPD_UT_AUTH("Basic YWI6Y2RlZmdoaQ=="), 8u, 7u, 0, false, "", "", false, "" },
        { SSF_HTTPD_UT_AUTH("Basic dXNlcjpwYTpzcw==") SSF_HTTPD_UT_AUTH("Basic dXNlcjpwYTpzcw=="),
          0, 0, 0, false, "", "", false, "" },
        { SSF_HTTPD_UT_AUTH("Bearer abc.DEF-_~+/123=="), 0, 0, 0, false, "", "", true,
          "abc.DEF-_~+/123==" },
        { SSF_HTTPD_UT_AUTH("bearer  x"), 0, 0, 0, false, "", "", true, "x" },
        { SSF_HTTPD_UT_AUTH("Bearer a=b"), 0, 0, 0, false, "", "", false, "" },
        { SSF_HTTPD_UT_AUTH("Bearer ="), 0, 0, 0, false, "", "", false, "" },
        { SSF_HTTPD_UT_AUTH("Bearer a b"), 0, 0, 0, false, "", "", false, "" },
        { SSF_HTTPD_UT_AUTH("Bearer a,b"), 0, 0, 0, false, "", "", false, "" },
        { SSF_HTTPD_UT_AUTH("Bearer a\"b"), 0, 0, 0, false, "", "", false, "" },
        { SSF_HTTPD_UT_AUTH("Bearer"), 0, 0, 0, false, "", "", false, "" },
        { SSF_HTTPD_UT_AUTH("Bearer 0123456"), 0, 0, 8u, false, "", "", true, "0123456" },
        { SSF_HTTPD_UT_AUTH("Bearer 01234567"), 0, 0, 8u, false, "", "", false, "" },
        { SSF_HTTPD_UT_AUTH("Bearer zZ09"), 0, 0, 0, false, "", "", true, "zZ09" },
        { SSF_HTTPD_UT_AUTH("Bearer a@b"), 0, 0, 0, false, "", "", false, "" },
        { SSF_HTTPD_UT_AUTH("Bearer a[b"), 0, 0, 0, false, "", "", false, "" },
        { SSF_HTTPD_UT_AUTH("Bearer a`b"), 0, 0, 0, false, "", "", false, "" },
        { SSF_HTTPD_UT_AUTH("Bearer a{b"), 0, 0, 0, false, "", "", false, "" },
        { SSF_HTTPD_UT_AUTH("Bearer a:b"), 0, 0, 0, false, "", "", false, "" },
        { SSF_HTTPD_UT_AUTH("Bearer a/b"), 0, 0, 0, false, "", "", true, "a/b" },
    };
    static char req[512];
    static char longChallenge[SSF_HTTPD_CHALLENGE_MAX_LEN + 2u];
    SSFHTTPDUTChild_t *uc;
    size_t off;
    uint32_t i;
    static uint32_t m;               /* static: kept across the assertion longjmps */

    /* Each Authorization case, through authFnOpt, which may read the head; every output is */
    /* NUL-terminated, "" when refused                                                       */
    for (i = 0; i < (sizeof(cases) / sizeof(cases[0])); i++)
    {
        const SSFHTTPDUTAuthCase_t *c = &cases[i];

        _SSFHTTPDUTSetupAuth();
        _utAuth.isAllow = true;
        _utAuth.userSize = c->userSize;
        _utAuth.passSize = c->passSize;
        _utAuth.tokenSize = c->tokenSize;
        (void)snprintf(req, sizeof(req), "GET /a HTTP/1.1\r\nHost: h\r\n%s\r\n", c->fields);
        uc = _SSFHTTPDUTAuthRun(req);
        _SSFHTTPDUTAuthResp(uc, _SSFHTTPDUTZero(&off), 200u);
        SSF_ASSERT((_utAuth.authCalls == 1u) && (_utAuth.handlerCalls == 1u) && _utAuth.isViewOk);
        SSF_ASSERT(_utAuth.isBasic == c->isBasic);
        SSF_ASSERT((strcmp(_utAuth.user, c->user) == 0) && (strcmp(_utAuth.pass, c->pass) == 0));
        SSF_ASSERT(_utAuth.isBearer == c->isBearer);
        SSF_ASSERT(strcmp(_utAuth.token, c->token) == 0);
        /* A refused Basic leaves nothing of the secret anywhere in the outputs */
        if (c->isBasic == false)
        {
            for (m = 0; m < ((c->userSize == 0) ? sizeof(_utAuth.user) : c->userSize); m++)
            { SSF_ASSERT(_utAuth.user[m] == 0); }
            for (m = 0; m < ((c->passSize == 0) ? sizeof(_utAuth.pass) : c->passSize); m++)
            { SSF_ASSERT(_utAuth.pass[m] == 0); }
        }
        SSFHTTPDDeInit();
    }

    /* No or wrong credentials: 401 with the challenge, the handler not run, no id; the */
    /* connection is kept; a route without authFnOpt is not checked                      */
    for (m = 0; m < 3u; m++)
    {
        static const char *const reqs[] =
        {
            SSF_HTTPD_UT_GETA("") SSF_HTTPD_UT_REQ("/open"),
            SSF_HTTPD_UT_GETA(SSF_HTTPD_UT_AUTH("Basic dXNlcjpwYTpzcQ=="))
            SSF_HTTPD_UT_REQ("/open"),
            "HEAD /a HTTP/1.1\r\nHost: h\r\n\r\n" SSF_HTTPD_UT_REQ("/open")
        };

        _SSFHTTPDUTSetupAuth();
        _utAuth.isCheckBasic = true;
        uc = _SSFHTTPDUTAuthRun(reqs[m]);
        off = 0;
        if (m == 2u)
        {
            SSFHTTPHdrResponse_t resp;
            const uint8_t *h;
            const uint8_t *body;
            size_t bodyLen;

            /* HEAD takes the GET route's check */
            SSF_ASSERT(_SSFHTTPDUTNextResp(uc, &off, true, &resp, &h, &body, &bodyLen) == 401u);
            SSF_ASSERT(_SSFHTTPDUTHas(h, &resp, "www-authenticate", SSF_HTTPD_UT_CHALLENGE));
        }
        else _SSFHTTPDUTAuthResp(uc, &off, 401u);
        _SSFHTTPDUTAuthResp(uc, &off, 200u);
        SSF_ASSERT(off == uc->txLen);
        SSF_ASSERT((_utAuth.authCalls == 1u) && (_utAuth.handlerCalls == 1u));
        SSF_ASSERT((_utDone.doneCount == 1u) && (_utDone.results[0] == SSF_HTTPD_DONE_SENT));
        SSFHTTPDDeInit();
    }

    /* A closed connection leaves nothing of its request or response in its slot: every byte */
    /* of rx from the path on, the Authorization field among them, is zero (K9-01)           */
    _SSFHTTPDUTSetupAuth();
    _utAuth.isCheckBasic = true;
    uc = _SSFHTTPDUTAuthRun("GET /a HTTP/1.1\r\nHost: h\r\nConnection: close\r\n"
                            SSF_HTTPD_UT_GOOD "\r\n");
    _SSFHTTPDUTAuthResp(uc, _SSFHTTPDUTZero(&off), 200u);
    SSF_ASSERT((uc->isOpen == false) && (_utAuth.handlerCalls == 1u) && (_utAuth.rxView != NULL));
    for (m = 0; m < 80u; m++) { SSF_ASSERT(_utAuth.rxView[m] == 0); }
    SSFHTTPDDeInit();

    /* authFnOpt's req is refused once a refusal is answered */
    _SSFHTTPDUTSetupAuth();
    _SSFHTTPDUTOpen(SSF_HTTPD_UT_GETA(""), sizeof(SSF_HTTPD_UT_GETA("")) - 1u);
    for (i = 0; (i < 1000u) && (_utChildren[0].txLen == 0); i++) (void)SSFHTTPDTask(NULL);
    SSF_ASSERT((_utAuth.authCalls == 1u) && (_utAuth.authReq != NULL));
    SSF_ASSERT_TEST(SSFHTTPDGetReqId(_utAuth.authReq));
    SSF_ASSERT_TEST(SSFHTTPDGetMethod(_utAuth.authReq));
    SSFHTTPDDeInit();

    /* A refused CONNECT closes even a kept connection: what follows it is not taken as a request */
    _SSFHTTPDUTSetupAuth();
    uc = _SSFHTTPDUTAuthRun("CONNECT h:80 HTTP/1.1\r\nHost: h:80\r\n\r\n"
                            SSF_HTTPD_UT_REQ("/open"));
    {
        SSFHTTPHdrResponse_t resp;
        const uint8_t *h;
        const uint8_t *body;
        size_t bodyLen;

        off = 0;
        SSF_ASSERT(_SSFHTTPDUTNextResp(uc, &off, false, &resp, &h, &body, &bodyLen) == 501u);
        SSF_ASSERT(_SSFHTTPDUTHas(h, &resp, "connection", "close"));
        SSF_ASSERT((off == uc->txLen) && (_utAuth.handlerCalls == 0) && (uc->isOpen == false));
    }
    SSFHTTPDDeInit();

    /* A server-made answer to HEAD has no body, so a kept connection stays in step */
    _SSFHTTPDUTSetupAuth();
    uc = _SSFHTTPDUTAuthRun("HEAD /nope HTTP/1.1\r\nHost: h\r\n\r\n" SSF_HTTPD_UT_REQ("/open"));
    {
        SSFHTTPHdrResponse_t resp;
        const uint8_t *h;
        const uint8_t *body;
        size_t bodyLen;

        off = 0;
        SSF_ASSERT(_SSFHTTPDUTNextResp(uc, &off, true, &resp, &h, &body, &bodyLen) == 404u);
        SSF_ASSERT(bodyLen == (strlen("Not Found") + 1u));
    }
    _SSFHTTPDUTAuthResp(uc, &off, 200u);
    SSF_ASSERT(off == uc->txLen);
    SSFHTTPDDeInit();

    /* Right credentials run the handler; HEAD too */
    for (m = 0; m < 2u; m++)
    {
        _SSFHTTPDUTSetupAuth();
        _utAuth.isCheckBasic = true;
        uc = _SSFHTTPDUTAuthRun((m == 0) ? SSF_HTTPD_UT_GETA(SSF_HTTPD_UT_GOOD) :
                                "HEAD /a HTTP/1.1\r\nHost: h\r\n" SSF_HTTPD_UT_GOOD "\r\n");
        if (m == 0) _SSFHTTPDUTAuthResp(uc, _SSFHTTPDUTZero(&off), 200u);
        SSF_ASSERT((_utAuth.authCalls == 1u) && (_utAuth.handlerCalls == 1u));
        SSF_ASSERT((_utDone.doneCount == 1u) && (_utDone.results[0] == SSF_HTTPD_DONE_SENT));
        SSFHTTPDDeInit();
    }

    /* A refused request with a body is answered before any of it is read, without 100     */
    /* Continue, and closes; the check comes before 413                                    */
    for (m = 0; m < 6u; m++)
    {
        static const char *const reqs[] =
        {
            "POST /a HTTP/1.1\r\nHost: h\r\nContent-Length: 5\r\n\r\nhello",
            "POST /a HTTP/1.1\r\nHost: h\r\nExpect: 100-continue\r\nContent-Length: 5\r\n\r\n",
            "POST /a HTTP/1.1\r\nHost: h\r\nContent-Length: 20\r\n\r\n",
            "PUT /a HTTP/1.1\r\nHost: h\r\nTransfer-Encoding: chunked\r\n\r\n"
            "5\r\nhello\r\n0\r\n\r\n",
            "PUT /a HTTP/1.1\r\nHost: h\r\nExpect: 100-continue\r\nContent-Length: 5\r\n\r\n",
            "POST /a HTTP/1.1\r\nHost: h\r\n" SSF_HTTPD_UT_GOOD "Content-Length: 20\r\n\r\n"
        };

        _SSFHTTPDUTSetupAuth();
        _utAuth.isCheckBasic = true;
        uc = _SSFHTTPDUTAuthRun(reqs[m]);
        _SSFHTTPDUTExpectClosed(uc, (m == 5u) ? 413u : 401u);
        _SSFHTTPDUTAuthResp(uc, _SSFHTTPDUTZero(&off), (m == 5u) ? 413u : 401u);
        SSF_ASSERT((_utAuth.authCalls == 1u) && (_utAuth.handlerCalls == 0));
        SSF_ASSERT((_utAuth.bodyInCalls == 0) && (_utDone.doneCount == 0));
        SSFHTTPDDeInit();
    }

    /* Accepted bodies are read as usual, after 100 Continue if expected */
    for (m = 0; m < 2u; m++)
    {
        static const char *const reqs[] =
        {
            "POST /a HTTP/1.1\r\nHost: h\r\n" SSF_HTTPD_UT_GOOD "Content-Length: 5\r\n\r\nhello",
            "PUT /a HTTP/1.1\r\nHost: h\r\n" SSF_HTTPD_UT_GOOD SSF_HTTPD_UT_EXPECT
            "Transfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n"
        };

        _SSFHTTPDUTSetupAuth();
        _utAuth.isCheckBasic = true;
        uc = _SSFHTTPDUTAuthRun(reqs[m]);
        off = 0;
        if (m == 1u) SSF_ASSERT(_SSFHTTPDUTIs100(uc, &off));
        _SSFHTTPDUTAuthResp(uc, &off, (m == 0) ? 200u : 201u);
        SSF_ASSERT((_utAuth.authCalls == 1u) && (_utAuth.handlerCalls == 1u));
        SSF_ASSERT((_utAuth.bodyInCalls > 0) == (m == 1u));
        SSFHTTPDDeInit();
    }

    /* authFnOpt may not answer, take the id or body, or run the lifecycle */
    _SSFHTTPDUTSetupAuth();
    _utAuth.isDbc = true;
    _utAuth.isAllow = true;
    uc = _SSFHTTPDUTAuthRun(SSF_HTTPD_UT_GETA(""));
    _SSFHTTPDUTAuthResp(uc, _SSFHTTPDUTZero(&off), 200u);
    SSF_ASSERT((_utAuth.authCalls == 1u) && (_utAuth.handlerCalls == 1u));
    SSFHTTPDDeInit();

    /* A route with authFnOpt needs a challenge: 1..128 bytes of a field value */
    memset(longChallenge, 'a', sizeof(longChallenge));
    longChallenge[SSF_HTTPD_CHALLENGE_MAX_LEN] = 0;
    for (m = 0; m < 7u; m++)
    {
        static const char *const bad[] = { NULL, "", " x", "x ", "a\x01" "b", NULL };

        _SSFHTTPDUTSetupAuth();
        SSFHTTPDInit();
        if (m == 5u)
        {
            longChallenge[SSF_HTTPD_CHALLENGE_MAX_LEN] = 'a';
            longChallenge[SSF_HTTPD_CHALLENGE_MAX_LEN + 1u] = 0;
            _utOpts.authChallengeOpt = longChallenge;
        }
        else if (m == 6u)
        {
            longChallenge[SSF_HTTPD_CHALLENGE_MAX_LEN] = 0;
            _utOpts.authChallengeOpt = longChallenge;
        }
        else _utOpts.authChallengeOpt = bad[m];
        if (m == 6u)
        {
            SSF_ASSERT(SSFHTTPDStart(&_utOpts));
        }
        else SSF_ASSERT_TEST(SSFHTTPDStart(&_utOpts));
        SSFHTTPDDeInit();
    }
    /* Without an authFnOpt route no challenge is needed */
    _SSFHTTPDUTSetupAuth();
    _utOpts.routeCount = 0;
    _utOpts.authChallengeOpt = NULL;
    SSFHTTPDInit();
    SSF_ASSERT(SSFHTTPDStart(&_utOpts));
    SSFHTTPDDeInit();
}

/* --------------------------------------------------------------------------------------------- */
/* Tests allowedHostsOpt: names, ports, addresses, absolute-form, HTTP/1.0 and the options.      */
/* --------------------------------------------------------------------------------------------- */
static void _SSFHTTPDUTHosts(void)
{
    typedef struct
    {
        const char *req;             /* Request head */
        uint16_t status;             /* 200 handled, 421 refused, 400 not a host */
    } SSFHTTPDUTHostCase_t;
    static const SSFHTTPDUTHostCase_t cases[] =
    {
        { "GET /open HTTP/1.1\r\nHost: dev.local\r\n\r\n", 200u },
        { "GET /open HTTP/1.1\r\nHost: DEV.Local:8080\r\n\r\n", 200u },
        { "GET /open HTTP/1.1\r\nHost: dev.local:\r\n\r\n", 200u },
        { "GET /open HTTP/1.1\r\nHost: my-dev_1\r\n\r\n", 200u },
        { "GET /open HTTP/1.1\r\nHost: evil.com\r\n\r\n", 421u },
        { "GET /open HTTP/1.1\r\nHost: dev.local.evil.com\r\n\r\n", 421u },
        { "GET /open HTTP/1.1\r\nHost: dev.loca\r\n\r\n", 421u },
        { "GET /open HTTP/1.1\r\nHost: xdev.local\r\n\r\n", 421u },
        { "GET /open HTTP/1.1\r\nHost: dev.local:80a\r\n\r\n", 400u },
        { "GET /open HTTP/1.1\r\nHost: dev.local:/\r\n\r\n", 400u },
        { "GET /open HTTP/1.1\r\nHost: dev.local:80:80\r\n\r\n", 400u },
        { "GET /open HTTP/1.1\r\nHost: user@dev.local\r\n\r\n", 400u },
        { "GET /open HTTP/1.1\r\nHost: :80\r\n\r\n", 400u },
        { "GET /open HTTP/1.1\r\nHost:\r\n\r\n", 421u },
        /* Addresses cannot be rebound, so any is taken */
        { "GET /open HTTP/1.1\r\nHost: 192.168.1.9\r\n\r\n", 200u },
        { "GET /open HTTP/1.1\r\nHost: 192.168.1.9:80\r\n\r\n", 200u },
        { "GET /open HTTP/1.1\r\nHost: 0.0.0.255\r\n\r\n", 200u },
        { "GET /open HTTP/1.1\r\nHost: 1.2.3.256\r\n\r\n", 421u },
        { "GET /open HTTP/1.1\r\nHost: 1.2.3\r\n\r\n", 421u },
        { "GET /open HTTP/1.1\r\nHost: 1.2.3.\r\n\r\n", 421u },
        { "GET /open HTTP/1.1\r\nHost: 1.2.3.4.5\r\n\r\n", 421u },
        { "GET /open HTTP/1.1\r\nHost: 1..3.4\r\n\r\n", 421u },
        { "GET /open HTTP/1.1\r\nHost: 1.2.3.0004\r\n\r\n", 421u },
        { "GET /open HTTP/1.1\r\nHost: 1.0002.3.4\r\n\r\n", 421u },
        { "GET /open HTTP/1.1\r\nHost: 1-2.3.4\r\n\r\n", 421u },
        { "GET /open HTTP/1.1\r\nHost: 1.2.3.4a\r\n\r\n", 421u },
        { "GET /open HTTP/1.1\r\nHost: [::1]\r\n\r\n", 200u },
        { "GET /open HTTP/1.1\r\nHost: [fe80::1]:80\r\n\r\n", 200u },
        { "GET /open HTTP/1.1\r\nHost: [::1\r\n\r\n", 400u },
        { "GET /open HTTP/1.1\r\nHost: [::1]x\r\n\r\n", 400u },
        /* Absolute-form's authority overrides Host */
        { "GET http://dev.local/open HTTP/1.1\r\nHost: evil.com\r\n\r\n", 200u },
        { "GET HTTP://dev.local:8/open?q=1 HTTP/1.1\r\nHost: evil.com\r\n\r\n", 200u },
        { "GET https://dev.local/open HTTP/1.1\r\nHost: dev.local\r\n\r\n", 421u },   /* Not TLS */
        { "GET http://evil.com/open HTTP/1.1\r\nHost: dev.local\r\n\r\n", 421u },
        { "GET http://dev.local.evil.com/open HTTP/1.1\r\nHost: dev.local\r\n\r\n", 421u },
        { "GET http://evil.com?x HTTP/1.1\r\nHost: dev.local\r\n\r\n", 421u },
        { "GET http://dev.local?x HTTP/1.1\r\nHost: evil.com\r\n\r\n", 404u },
        { "GET http://dev.local#x HTTP/1.1\r\nHost: evil.com\r\n\r\n", 400u },
        /* HTTP/1.0 may leave Host out, and then names no allowed host */
        { "GET /open HTTP/1.0\r\nHost: dev.local\r\n\r\n", 200u },
        { "GET /open HTTP/1.0\r\n\r\n", 421u },
        /* The check comes before everything else that is routed */
        { "OPTIONS * HTTP/1.1\r\nHost: evil.com\r\n\r\n", 421u },
        { "CONNECT dev.local:80 HTTP/1.1\r\nHost: evil.com\r\n\r\n", 421u },
        { "GET /a HTTP/1.1\r\nHost: evil.com\r\n\r\n", 421u },
        { "GET /nope HTTP/1.1\r\nHost: evil.com\r\n\r\n", 421u }
    };
    static SSFCStrIn_t hosts[] = { "dev.local", "My-Dev_1" };
    static char longHost[SSF_HTTPD_HOST_MAX_LEN + 2u];
    static char req[SSF_HTTPD_HOST_MAX_LEN + 64u];
    static SSFCStrIn_t bad[1];
    SSFHTTPHdrResponse_t resp;
    const uint8_t *h;
    const uint8_t *body;
    size_t bodyLen;
    SSFHTTPDUTChild_t *uc;
    size_t off;
    static uint32_t i;               /* static: kept across the assertion longjmps */

    for (i = 0; i < (sizeof(cases) / sizeof(cases[0])); i++)
    {
        _SSFHTTPDUTSetupAuth();
        _utOpts.allowedHostsOpt = hosts;
        _utOpts.allowedHostCount = 2u;
        uc = _SSFHTTPDUTAuthRun(cases[i].req);
        SSF_ASSERT(_SSFHTTPDUTNextResp(uc, _SSFHTTPDUTZero(&off), false, &resp, &h, &body,
                                       &bodyLen) == cases[i].status);
        SSF_ASSERT(_utAuth.handlerCalls == ((cases[i].status == 200u) ? 1u : 0));
        SSFHTTPDDeInit();
    }

    /* An https target is only for a connection from a TLS listener (RFC 9110 7.4) */
    for (i = 0; i < 4u; i++)
    {
        static const char *targets[] =
        {
            "GET https://dev.local/open HTTP/1.1\r\nHost: dev.local\r\n\r\n",
            "GET http://dev.local/open HTTP/1.1\r\nHost: dev.local\r\n\r\n"
            "GET /open HTTP/1.1\r\nHost: dev.local\r\n\r\n"
            "GET HTTPS://evil.com/open HTTP/1.1\r\nHost: dev.local\r\n\r\n"
        };
        bool isSecure = ((i & 1u) == 1u);

        _SSFHTTPDUTSetupAuth();
        _utOpts.allowedHostsOpt = hosts;
        _utOpts.allowedHostCount = 2u;
        _utListeners[0].listener.isSecure = isSecure;
        /* Another listener's flag does not matter */
        _utListeners[SSF_HTTPD_CONFIG_MAX_LISTENERS].listener.isSecure = (isSecure == false);
        uc = _SSFHTTPDUTAuthRun(targets[i / 2u]);
        SSF_ASSERT(_SSFHTTPDUTNextResp(uc, _SSFHTTPDUTZero(&off), false, &resp, &h, &body,
                                       &bodyLen) == (((i < 2u) && (isSecure == false)) ?
                                                     421u : 200u));
        if (i >= 2u)
        {
            SSF_ASSERT(_SSFHTTPDUTNextResp(uc, &off, false, &resp, &h, &body, &bodyLen) == 200u);
            SSF_ASSERT(_SSFHTTPDUTNextResp(uc, &off, false, &resp, &h, &body, &bodyLen) == 421u);
        }
        SSFHTTPDDeInit();
    }
#if SSF_HTTPD_CONFIG_MAX_LISTENERS >= 2u
    /* The listener that accepted the connection decides */
    for (i = 0; i < 2u; i++)
    {
        static const char https[] = "GET https://dev.local/open HTTP/1.1\r\nHost: h\r\n\r\n";

        _SSFHTTPDUTSetupAuth();
        _utOpts.listenerCount = 2u;
        _utOpts.listeners[1] = &_utListeners[1].listener;
        _utListeners[i].listener.isSecure = true;
        _utScript.rxData = (const uint8_t *)https;
        _utScript.rxDataLen = sizeof(https) - 1u;
        _utListeners[1].pending = 1u;
        SSFHTTPDInit();
        SSF_ASSERT(SSFHTTPDStart(&_utOpts));
        (void)_SSFHTTPDUTRun(2000u);
        SSF_ASSERT(_SSFHTTPDUTNextResp(&_utChildren[0], _SSFHTTPDUTZero(&off), false, &resp, &h,
                                       &body, &bodyLen) == ((i == 1u) ? 200u : 421u));
        SSFHTTPDDeInit();
    }
#endif

    /* With no list any host is taken */
    _SSFHTTPDUTSetupAuth();
    uc = _SSFHTTPDUTAuthRun("GET /open HTTP/1.1\r\nHost: evil.com\r\n\r\n"
                            "GET /open HTTP/1.0\r\n\r\n");
    SSF_ASSERT(_SSFHTTPDUTNextResp(uc, _SSFHTTPDUTZero(&off), false, &resp, &h, &body,
                                   &bodyLen) == 200u);
    SSF_ASSERT(_SSFHTTPDUTNextResp(uc, &off, false, &resp, &h, &body, &bodyLen) == 200u);
    SSFHTTPDDeInit();

    /* A refused request keeps the connection, unless its body is unread */
    _SSFHTTPDUTSetupAuth();
    _utOpts.allowedHostsOpt = hosts;
    _utOpts.allowedHostCount = 2u;
    uc = _SSFHTTPDUTAuthRun("GET /open HTTP/1.1\r\nHost: evil.com\r\n\r\n"
                            "GET /open HTTP/1.1\r\nHost: dev.local\r\n\r\n");
    SSF_ASSERT(_SSFHTTPDUTNextResp(uc, _SSFHTTPDUTZero(&off), false, &resp, &h, &body,
                                   &bodyLen) == 421u);
    SSF_ASSERT(_SSFHTTPDUTNextResp(uc, &off, false, &resp, &h, &body, &bodyLen) == 200u);
    SSFHTTPDDeInit();
    _SSFHTTPDUTSetupAuth();
    _utOpts.allowedHostsOpt = hosts;
    _utOpts.allowedHostCount = 2u;
    uc = _SSFHTTPDUTAuthRun("POST /a HTTP/1.1\r\nHost: evil.com\r\nContent-Length: 3\r\n\r\nabc");
    _SSFHTTPDUTExpectClosed(uc, 421u);
    SSF_ASSERT(_utAuth.authCalls == 0);
    SSFHTTPDDeInit();

    /* The longest name is taken, if its head fits */
    memset(longHost, 'h', sizeof(longHost));
    longHost[SSF_HTTPD_HOST_MAX_LEN] = 0;
    longHost[SSF_HTTPD_HOST_MAX_LEN + 1u] = 0;
    bad[0] = longHost;
    (void)snprintf(req, sizeof(req), "GET /open HTTP/1.1\r\nHost: %s:65535\r\n\r\n", longHost);
    if (strlen(req) <= SSF_HTTPD_CONFIG_RX_BUF_SIZE)
    {
        _SSFHTTPDUTSetupAuth();
        _utOpts.allowedHostsOpt = bad;
        _utOpts.allowedHostCount = 1u;
        uc = _SSFHTTPDUTAuthRun(req);
        SSF_ASSERT(_SSFHTTPDUTNextResp(uc, _SSFHTTPDUTZero(&off), false, &resp, &h, &body,
                                       &bodyLen) == 200u);
        SSFHTTPDDeInit();
    }

    /* The options are checked */
    for (i = 0; i < 9u; i++)
    {
        _SSFHTTPDUTSetupAuth();
        _utOpts.allowedHostsOpt = bad;
        _utOpts.allowedHostCount = 1u;
        switch (i)
        {
        case 0: _utOpts.allowedHostCount = 0; break;
        case 1: _utOpts.allowedHostsOpt = NULL; break;
        case 2: bad[0] = NULL; break;
        case 3: bad[0] = ""; break;
        case 4: longHost[SSF_HTTPD_HOST_MAX_LEN] = 'h'; bad[0] = longHost; break;
        case 5: bad[0] = "dev.local:80"; break;
        case 6: bad[0] = "dev local"; break;
        case 7: bad[0] = "dev/"; break;
        default: bad[0] = "d\x80"; break;
        }
        SSFHTTPDInit();
        SSF_ASSERT_TEST(SSFHTTPDStart(&_utOpts));
        SSFHTTPDDeInit();
        longHost[SSF_HTTPD_HOST_MAX_LEN] = 0;
    }
}

#if SSF_HTTPD_CONFIG_ENABLE_CORS == 1
/* --------------------------------------------------------------------------------------------- */
/* The CORS test app                                                                             */
/* --------------------------------------------------------------------------------------------- */
static uint32_t _utCorsCalls;
static bool _utCorsIsStream;
static bool _utCorsIsBadField;
static bool _utCorsIsOwnField;           /* The app writes Access-Control-Allow-Origin: * */

/* --------------------------------------------------------------------------------------------- */
/* The CORS routes' handler: 200 "ok" with X-A, or a stream.                                     */
/* --------------------------------------------------------------------------------------------- */
static void _SSFHTTPDUTCorsHandler(void *ctx, SSFHTTPDReq_t *req)
{
    static const SSFHTTPHdrField_t f[] = { { "X-A", "1" }, { "Vary", "Accept-Encoding" } };
    static const SSFHTTPHdrField_t bad[] = { { "access-control-allow-origin", "*" } };
    static const SSFHTTPHdrField_t bad2[] = { { "Access-Control-X", "1" } };
    static SSFHTTPDReq_t *r;         /* static: kept across the assertion longjmps */

    (void)ctx;
    r = req;
    _utCorsCalls++;
    _utDone.lastReq = req;
    if (_utCorsIsBadField)
    {
        /* With a policy the server writes every Access-Control- field */
        SSF_ASSERT_TEST(SSFHTTPDRespond(r, 200u, NULL, bad, 1u, NULL, 0));
        SSF_ASSERT_TEST(SSFHTTPDRespond(r, 200u, NULL, bad2, 1u, NULL, 0));
    }
    if (_utCorsIsOwnField)
    {
        SSF_ASSERT(SSFHTTPDRespond(req, 200u, NULL, bad, 1u, NULL, 0));
        return;
    }
    if (_utCorsIsStream)
    {
        _utOut.id = SSFHTTPDGetReqId(req);
        _utOut.handlerCalls = 1u;
        SSF_ASSERT(SSFHTTPDRespondStream(req, 200u, NULL, NULL, 0, SSF_HTTPD_LEN_UNKNOWN,
                                         _SSFHTTPDUTOutFn, &_utOut));
        return;
    }
    SSF_ASSERT(SSFHTTPDRespond(req, 200u, NULL, f, 2u, (const uint8_t *)"ok", 2u));
}

static const SSFHTTPDRoute_t _utCorsRoutes[] =
{
    { "GET", "/api", _SSFHTTPDUTCorsHandler, SSF_HTTPD_BODY_NONE, 0, NULL, NULL, NULL },
    { "PUT", "/api", _SSFHTTPDUTCorsHandler, SSF_HTTPD_BODY_BUFFERED, 0, NULL, NULL, NULL },
    { "GET", "/sec", _SSFHTTPDUTAuthHandler, SSF_HTTPD_BODY_NONE, 0, _SSFHTTPDUTAuthFn, NULL,
      &_utAuth },
    { NULL, "/any", _SSFHTTPDUTCorsHandler, SSF_HTTPD_BODY_NONE, 0, NULL, NULL, NULL },
    { "OPTIONS", "/opt", _SSFHTTPDUTCorsHandler, SSF_HTTPD_BODY_NONE, 0, NULL, NULL, NULL }
};
static SSFCStrIn_t _utCorsOrigins[] = { "http://dev:5173", "null" };
static SSFHTTPDCORS_t _utCors;

/* --------------------------------------------------------------------------------------------- */
/* Sets up one listener with the CORS routes and a full policy.                                  */
/* --------------------------------------------------------------------------------------------- */
static void _SSFHTTPDUTSetupCors(void)
{
    _SSFHTTPDUTSetupAuth();
    _utOpts.routesOpt = _utCorsRoutes;
    _utOpts.routeCount = (uint16_t)(sizeof(_utCorsRoutes) / sizeof(_utCorsRoutes[0]));
    memset(&_utCors, 0, sizeof(_utCors));
    _utCors.allowedOrigins = _utCorsOrigins;
    _utCors.allowedOriginCount = 2u;
    _utCors.allowCredentials = true;
    _utCors.allowHeadersOpt = "Content-Type, Authorization";
    _utCors.exposeHeadersOpt = "X-A";
    _utCors.maxAgeSec = 1u;
    _utOpts.corsOpt = &_utCors;
    _utCorsCalls = 0;
    _utCorsIsStream = false;
    _utCorsIsBadField = false;
    _utCorsIsOwnField = false;
    memset(&_utOut, 0, sizeof(_utOut));
}

/* What a response's CORS fields must be */
typedef struct
{
    const char *origin;              /* Allow-Origin; NULL => none */
    bool isCreds;
    const char *expose;              /* NULL => none */
    const char *methods;             /* Allow-Methods; NULL => none */
    const char *headers;
    const char *maxAge;
    bool isVary;                     /* Vary: Origin */
} SSFHTTPDUTCorsWant_t;

/* --------------------------------------------------------------------------------------------- */
/* Returns true if head h has field name exactly as valueOpt says: once with it, or not at all.  */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFHTTPDUTField(const uint8_t *h, const SSFHTTPHdrResponse_t *resp,
                             SSFCStrIn_t name, SSFCStrIn_t valueOpt)
{
    if (valueOpt == NULL) return SSFHTTPHdrFieldCount(h, resp, name) == 0;
    return SSFHTTPHdrFieldIsOnly(h, resp, name, valueOpt, false);
}

/* --------------------------------------------------------------------------------------------- */
/* Checks the next response of uc at *offInOut: status, CORS fields as w says.                   */
/* --------------------------------------------------------------------------------------------- */
static void _SSFHTTPDUTCorsResp(const SSFHTTPDUTChild_t *uc, size_t *offInOut, bool isHead,
                                uint16_t status, const SSFHTTPDUTCorsWant_t *w)
{
    SSFHTTPHdrResponse_t resp;
    const uint8_t *h;
    const uint8_t *body;
    size_t bodyLen;
    const uint8_t *v;
    size_t vLen;
    uint16_t index = 0;
    uint16_t varyOrigin = 0;

    SSF_ASSERT(_SSFHTTPDUTNextResp(uc, offInOut, isHead, &resp, &h, &body, &bodyLen) == status);
    SSF_ASSERT(_SSFHTTPDUTField(h, &resp, "access-control-allow-origin", w->origin));
    SSF_ASSERT(_SSFHTTPDUTField(h, &resp, "access-control-allow-credentials",
                                w->isCreds ? "true" : NULL));
    SSF_ASSERT(_SSFHTTPDUTField(h, &resp, "access-control-expose-headers", w->expose));
    SSF_ASSERT(_SSFHTTPDUTField(h, &resp, "access-control-allow-methods", w->methods));
    SSF_ASSERT(_SSFHTTPDUTField(h, &resp, "access-control-allow-headers", w->headers));
    SSF_ASSERT(_SSFHTTPDUTField(h, &resp, "access-control-max-age", w->maxAge));
    while (SSFHTTPHdrFindField(h, &resp, "vary", &index, &v, &vLen))
    { if ((vLen == 6u) && (memcmp(v, "Origin", 6u) == 0)) varyOrigin++; }
    SSF_ASSERT(varyOrigin == (w->isVary ? 1u : 0));
}

#define SSF_HTTPD_UT_ORIGIN "Origin: http://dev:5173\r\n"
#define SSF_HTTPD_UT_PREFLIGHT(path, extra) "OPTIONS " path " HTTP/1.1\r\nHost: h\r\n" \
    SSF_HTTPD_UT_ORIGIN "Access-Control-Request-Method: PUT\r\n" \
    "Access-Control-Request-Headers: content-type\r\n" extra "\r\n"

/* --------------------------------------------------------------------------------------------- */
/* Tests the CORS policy: preflights, fields on every response, Vary, allow-list, credentials.   */
/* --------------------------------------------------------------------------------------------- */
static void _SSFHTTPDUTCors(void)
{
    static const SSFHTTPDUTCorsWant_t pre =
    { "http://dev:5173", true, "X-A", "GET, PUT, HEAD, OPTIONS", "Content-Type, Authorization", "1",
      true };
    static const SSFHTTPDUTCorsWant_t actual =
    { "http://dev:5173", true, "X-A", NULL, NULL, NULL, true };
    static const SSFHTTPDUTCorsWant_t varyOnly = { NULL, false, NULL, NULL, NULL, NULL, true };
    static const SSFHTTPDUTCorsWant_t none = { NULL, false, NULL, NULL, NULL, NULL, false };
    static char longStr[SSF_HTTPD_CORS_LIST_MAX_LEN + 2u];
    static char origin[SSF_HTTPD_ORIGIN_MAX_LEN + 2u];
    static SSFCStrIn_t origins[1];
    SSFHTTPDUTCorsWant_t w;
    SSFHTTPDUTChild_t *uc;
    size_t off;
    static uint32_t m;               /* static: kept across the assertion longjmps */

    /* A preflight from an allowed origin is answered by the server, with no handler, credential */
    /* check or body; then an actual request; then one with no Origin, which gets only Vary      */
    _SSFHTTPDUTSetupCors();
    _utAuth.isAllow = false;
    uc = _SSFHTTPDUTAuthRun(SSF_HTTPD_UT_PREFLIGHT("/api", "")
                            "GET /api HTTP/1.1\r\nHost: h\r\n" SSF_HTTPD_UT_ORIGIN "\r\n"
                            SSF_HTTPD_UT_REQ("/api"));
    _SSFHTTPDUTCorsResp(uc, _SSFHTTPDUTZero(&off), false, 204u, &pre);
    _SSFHTTPDUTCorsResp(uc, &off, false, 200u, &actual);
    _SSFHTTPDUTCorsResp(uc, &off, false, 200u, &varyOnly);
    SSF_ASSERT((off == uc->txLen) && (_utCorsCalls == 2u));
    SSFHTTPDDeInit();

    /* The preflight skips authFnOpt; the refused request's 401 is readable by the page */
    _SSFHTTPDUTSetupCors();
    uc = _SSFHTTPDUTAuthRun(SSF_HTTPD_UT_PREFLIGHT("/sec", "")
                            "GET /sec HTTP/1.1\r\nHost: h\r\n" SSF_HTTPD_UT_ORIGIN "\r\n");
    w = pre;
    w.methods = "GET, HEAD, OPTIONS";
    _SSFHTTPDUTCorsResp(uc, _SSFHTTPDUTZero(&off), false, 204u, &w);
    _SSFHTTPDUTCorsResp(uc, &off, false, 401u, &actual);
    SSF_ASSERT((_utAuth.authCalls == 1u) && (_utAuth.handlerCalls == 0));
    SSFHTTPDDeInit();

    /* A route for any method takes the method asked for; one for OPTIONS is still bypassed */
    _SSFHTTPDUTSetupCors();
    uc = _SSFHTTPDUTAuthRun(SSF_HTTPD_UT_PREFLIGHT("/any", "") SSF_HTTPD_UT_PREFLIGHT("/opt", ""));
    w.methods = "OPTIONS, PUT";
    _SSFHTTPDUTCorsResp(uc, _SSFHTTPDUTZero(&off), false, 204u, &w);
    w.methods = "OPTIONS";
    _SSFHTTPDUTCorsResp(uc, &off, false, 204u, &w);
    SSF_ASSERT((off == uc->txLen) && (_utCorsCalls == 0));
    SSFHTTPDDeInit();

    /* A method asked for that is not a token is not echoed */
    _SSFHTTPDUTSetupCors();
    uc = _SSFHTTPDUTAuthRun("OPTIONS /any HTTP/1.1\r\nHost: h\r\n" SSF_HTTPD_UT_ORIGIN
                            "Access-Control-Request-Method: P(T\r\n\r\n");
    w.methods = "OPTIONS";
    _SSFHTTPDUTCorsResp(uc, _SSFHTTPDUTZero(&off), false, 204u, &w);
    SSFHTTPDDeInit();

    /* The origin is the request's own: a head refused before it is read, on a fresh or a */
    /* kept connection, gets no Allow-Origin                                             */
    for (m = 0; m < 2u; m++)
    {
        _SSFHTTPDUTSetupCors();
        uc = _SSFHTTPDUTAuthRun((m == 0) ?
                                "GET /api HTTP/1.1\r\nHost : h\r\n" SSF_HTTPD_UT_ORIGIN "\r\n" :
                                "GET /api HTTP/1.1\r\nHost: h\r\n" SSF_HTTPD_UT_ORIGIN "\r\n"
                                "GET /api HTTP/1.1\r\nHost : h\r\n" SSF_HTTPD_UT_ORIGIN "\r\n");
        off = 0;
        if (m == 1u) _SSFHTTPDUTCorsResp(uc, &off, false, 200u, &actual);
        _SSFHTTPDUTCorsResp(uc, &off, false, 400u, &varyOnly);
        SSFHTTPDDeInit();
    }

    /* Not a preflight: another origin, no Request-Method, a path no route takes; the "null" */
    /* origin when allowed; an OPTIONS with a body closes                                    */
    for (m = 0; m < 6u; m++)
    {
        static const char *const reqs[] =
        {
            "OPTIONS /api HTTP/1.1\r\nHost: h\r\nOrigin: http://evil\r\n"
            "Access-Control-Request-Method: PUT\r\n\r\n",
            "OPTIONS /api HTTP/1.1\r\nHost: h\r\n" SSF_HTTPD_UT_ORIGIN "\r\n",
            SSF_HTTPD_UT_PREFLIGHT("/nope", ""),
            "GET /api HTTP/1.1\r\nHost: h\r\nOrigin: null\r\n\r\n",
            SSF_HTTPD_UT_PREFLIGHT("/api", "Content-Length: 3\r\n"),
            "OPTIONS * HTTP/1.1\r\nHost: h\r\n" SSF_HTTPD_UT_ORIGIN
            "Access-Control-Request-Method: PUT\r\n\r\n"
        };
        static const uint16_t status[] = { 204u, 204u, 404u, 200u, 204u, 204u };

        _SSFHTTPDUTSetupCors();
        uc = _SSFHTTPDUTAuthRun(reqs[m]);
        w = (m == 0) ? varyOnly : actual;
        if (m == 2u) w = actual;
        if (m == 3u) w.origin = "null";
        if (m == 4u) w = pre;
        _SSFHTTPDUTCorsResp(uc, _SSFHTTPDUTZero(&off), false, status[m], &w);
        SSF_ASSERT(_utCorsCalls == ((m == 3u) ? 1u : 0));
        if (m == 4u)
        {
            SSFHTTPHdrResponse_t resp;

            SSF_ASSERT(SSFHTTPHdrParseResponse(uc->tx, uc->txLen, &resp) ==
                       SSF_HTTP_HDR_COMPLETE);
            SSF_ASSERT(_SSFHTTPDUTField(uc->tx, &resp, "connection", "close"));
        }
        SSFHTTPDDeInit();
    }

    /* Only an exact, single Origin is allowed */
    for (m = 0; m < 5u; m++)
    {
        static const char *const fields[] =
        {
            "Origin: HTTP://dev:5173\r\n", "Origin: http://dev:517\r\n",
            "Origin: http://dev:51730\r\n", "Origin: http://dev:5173/\r\n",
            SSF_HTTPD_UT_ORIGIN SSF_HTTPD_UT_ORIGIN
        };
        static char req[256];

        _SSFHTTPDUTSetupCors();
        (void)snprintf(req, sizeof(req), "GET /api HTTP/1.1\r\nHost: h\r\n%s\r\n", fields[m]);
        uc = _SSFHTTPDUTAuthRun(req);
        _SSFHTTPDUTCorsResp(uc, _SSFHTTPDUTZero(&off), false, 200u, &varyOnly);
        SSFHTTPDDeInit();
    }

    /* Server-made answers, HEAD and streams carry the fields too */
    _SSFHTTPDUTSetupCors();
    _utCorsIsStream = true;
    _utOut.bodyLen = SSF_HTTPD_LEN_UNKNOWN;
    _utOut.total = 10u;
    uc = _SSFHTTPDUTAuthRun("GET /nope HTTP/1.1\r\nHost: h\r\n" SSF_HTTPD_UT_ORIGIN "\r\n"
                            "HEAD /nope HTTP/1.1\r\nHost: h\r\n" SSF_HTTPD_UT_ORIGIN "\r\n"
                            "GET /api HTTP/1.1\r\nHost: h\r\n" SSF_HTTPD_UT_ORIGIN
                            "Connection: close\r\n\r\n");
    _SSFHTTPDUTCorsResp(uc, _SSFHTTPDUTZero(&off), false, 404u, &actual);
    _SSFHTTPDUTCorsResp(uc, &off, true, 404u, &actual);
    {
        SSFHTTPHdrResponse_t resp;

        SSF_ASSERT(SSFHTTPHdrParseResponse(&uc->tx[off], uc->txLen - off, &resp) ==
                   SSF_HTTP_HDR_COMPLETE);
        SSF_ASSERT(_SSFHTTPDUTField(&uc->tx[off], &resp, "access-control-allow-origin",
                                    "http://dev:5173"));
        SSF_ASSERT(_SSFHTTPDUTField(&uc->tx[off], &resp, "transfer-encoding", "chunked"));
    }
    SSFHTTPDDeInit();

    /* A plainer policy: no credentials, lists or max age */
    _SSFHTTPDUTSetupCors();
    _utCors.allowCredentials = false;
    _utCors.allowHeadersOpt = NULL;
    _utCors.exposeHeadersOpt = NULL;
    _utCors.maxAgeSec = 0;
    uc = _SSFHTTPDUTAuthRun(SSF_HTTPD_UT_PREFLIGHT("/api", "")
                            "GET /api HTTP/1.1\r\nHost: h\r\n" SSF_HTTPD_UT_ORIGIN "\r\n");
    w = varyOnly;
    w.origin = "http://dev:5173";
    w.methods = "GET, PUT, HEAD, OPTIONS";
    _SSFHTTPDUTCorsResp(uc, _SSFHTTPDUTZero(&off), false, 204u, &w);
    w.methods = NULL;
    _SSFHTTPDUTCorsResp(uc, &off, false, 200u, &w);
    SSFHTTPDDeInit();

    /* No policy: no fields, no Vary: Origin, and a preflight is an ordinary OPTIONS */
    _SSFHTTPDUTSetupCors();
    _utOpts.corsOpt = NULL;
    uc = _SSFHTTPDUTAuthRun(SSF_HTTPD_UT_PREFLIGHT("/api", "")
                            "GET /api HTTP/1.1\r\nHost: h\r\n" SSF_HTTPD_UT_ORIGIN "\r\n");
    _SSFHTTPDUTCorsResp(uc, _SSFHTTPDUTZero(&off), false, 204u, &none);
    _SSFHTTPDUTCorsResp(uc, &off, false, 200u, &none);
    SSFHTTPDDeInit();
    /* Then Access-Control- fields are the app's to write */
    _SSFHTTPDUTSetupCors();
    _utOpts.corsOpt = NULL;
    _utCorsIsOwnField = true;
    uc = _SSFHTTPDUTAuthRun("GET /api HTTP/1.1\r\nHost: h\r\n" SSF_HTTPD_UT_ORIGIN "\r\n");
    w = none;
    w.origin = "*";
    _SSFHTTPDUTCorsResp(uc, _SSFHTTPDUTZero(&off), false, 200u, &w);
    SSFHTTPDDeInit();

    /* Access-Control- fields are the server's with a policy, the app's without */
    _SSFHTTPDUTSetupCors();
    _utCorsIsBadField = true;
    uc = _SSFHTTPDUTAuthRun("GET /api HTTP/1.1\r\nHost: h\r\n" SSF_HTTPD_UT_ORIGIN "\r\n");
    _SSFHTTPDUTCorsResp(uc, _SSFHTTPDUTZero(&off), false, 200u, &actual);
    SSFHTTPDDeInit();

    /* The largest preflight and error fit the send buffer: longest origin, lists, Server, */
    /* Date, Allow                                                                          */
    memset(origin, 'o', sizeof(origin));
    origin[SSF_HTTPD_ORIGIN_MAX_LEN] = 0;
    origin[SSF_HTTPD_ORIGIN_MAX_LEN + 1u] = 0;
    memset(longStr, 'h', sizeof(longStr));
    longStr[SSF_HTTPD_CORS_LIST_MAX_LEN] = 0;
    longStr[SSF_HTTPD_CORS_LIST_MAX_LEN + 1u] = 0;
    for (m = 0; m < 2u; m++)
    {
        static char req[512];
        static char server[SSF_HTTPD_SERVER_NAME_MAX_LEN + 1u];

        _SSFHTTPDUTSetupCors();
        memset(server, 's', sizeof(server));
        server[SSF_HTTPD_SERVER_NAME_MAX_LEN] = 0;
        _utOpts.serverNameOpt = server;
        _utOpts.unixNowFnOpt = _SSFHTTPDUTNow;
        _utNowOk = true;
        _utNow = 0;
        origins[0] = origin;
        _utCors.allowedOrigins = origins;
        _utCors.allowedOriginCount = 1u;
        _utCors.allowHeadersOpt = longStr;
        _utCors.exposeHeadersOpt = longStr;
        _utCors.maxAgeSec = UINT32_MAX;
        (void)snprintf(req, sizeof(req), "%s /api HTTP/1.1\r\nHost: h\r\nOrigin: %s\r\n"
                       "Access-Control-Request-Method: PUT\r\nConnection: close\r\n\r\n",
                       (m == 0) ? "OPTIONS" : "DELETE", origin);
        uc = _SSFHTTPDUTAuthRun(req);
        w = pre;
        w.origin = origin;
        w.expose = longStr;
        w.headers = (m == 0) ? longStr : NULL;
        w.maxAge = (m == 0) ? "4294967295" : NULL;
        w.methods = (m == 0) ? "GET, PUT, HEAD, OPTIONS" : NULL;
        _SSFHTTPDUTCorsResp(uc, _SSFHTTPDUTZero(&off), false, (m == 0) ? 204u : 405u, &w);
        SSFHTTPDDeInit();
    }

    /* The policy is checked */
    for (m = 0; m < 15u; m++)
    {
        _SSFHTTPDUTSetupCors();
        origins[0] = "http://a";
        switch (m)
        {
        case 0: _utCors.allowedOrigins = NULL; break;
        case 1: _utCors.allowedOriginCount = 0; break;
        case 2: _utCors.allowedOriginCount = 255u; break;
        case 3: origins[0] = NULL; break;
        case 4: origins[0] = ""; break;
        case 5: origins[0] = "http://a/"; break;
        case 6: origins[0] = "http://a b"; break;
        case 7: origin[SSF_HTTPD_ORIGIN_MAX_LEN] = 'o'; origins[0] = origin; break;
        case 8: _utCors.allowHeadersOpt = ""; break;
        case 9: _utCors.allowHeadersOpt = " a"; break;
        case 10: longStr[SSF_HTTPD_CORS_LIST_MAX_LEN] = 'h'; _utCors.allowHeadersOpt = longStr;
            break;
        case 11: _utCors.exposeHeadersOpt = ""; break;
        case 12: _utCors.exposeHeadersOpt = "a\x01"; break;
        case 13: origins[0] = "*"; break;
        default: _utCors.exposeHeadersOpt = longStr; break;
        }
        if (m >= 3u)
        {
            _utCors.allowedOrigins = origins;
            _utCors.allowedOriginCount = 1u;
        }
        SSFHTTPDInit();
        SSF_ASSERT_TEST(SSFHTTPDStart(&_utOpts));
        SSFHTTPDDeInit();
        origin[SSF_HTTPD_ORIGIN_MAX_LEN] = 0;
    }
    longStr[SSF_HTTPD_CORS_LIST_MAX_LEN] = 0;
    /* The limits themselves are taken */
    _SSFHTTPDUTSetupCors();
    origins[0] = origin;
    _utCors.allowedOrigins = origins;
    _utCors.allowedOriginCount = 1u;
    _utCors.allowHeadersOpt = longStr;
    _utCors.exposeHeadersOpt = longStr;
    SSFHTTPDInit();
    SSF_ASSERT(SSFHTTPDStart(&_utOpts));
    SSFHTTPDDeInit();
}
#endif /* SSF_HTTPD_CONFIG_ENABLE_CORS */

#if SSF_HTTPD_CONFIG_ENABLE_SSE == 1
/* --------------------------------------------------------------------------------------------- */
/* SSE: events the tests send, and what a client makes of them ([SSE] 9.2.6).                    */
/* --------------------------------------------------------------------------------------------- */
typedef struct
{
    const char *event;
    const char *id;
    const char *data;
    size_t dataLen;
    const char *seen;                /* The data a client gets: line ends become LF */
} SSFHTTPDUTSseEv_t;

#define SSF_HTTPD_UT_SSE(event, id, data, seen) \
    { (event), (id), (data), sizeof(data) - 1u, (seen) }
static const SSFHTTPDUTSseEv_t _SSFHTTPDUtSseEv[] =
{
    SSF_HTTPD_UT_SSE(NULL, NULL, "hello", "hello"),
    SSF_HTTPD_UT_SSE("up", "7", "a\r\nb\rc\nd", "a\nb\nc\nd"),
    SSF_HTTPD_UT_SSE(NULL, "", "", ""),
    SSF_HTTPD_UT_SSE("x", NULL, " lead", " lead"),
    SSF_HTTPD_UT_SSE(NULL, NULL, "end\n", "end\n"),
    SSF_HTTPD_UT_SSE(NULL, " 8", "\r\n\r\n", "\n\n"),
    SSF_HTTPD_UT_SSE("", NULL, "\xc3\xa9t\xc3\xa9", "\xc3\xa9t\xc3\xa9"),
    SSF_HTTPD_UT_SSE(NULL, NULL, "cr\r", "cr\n"),
    SSF_HTTPD_UT_SSE("colon:", "i:d", "k: v", "k: v")
};
#define SSF_HTTPD_UT_SSE_EV (sizeof(_SSFHTTPDUtSseEv) / sizeof(_SSFHTTPDUtSseEv[0]))
#define SSF_HTTPD_UT_SSE_MAX (256u + (SSF_HTTPD_CONFIG_TX_BUF_SIZE / 4u))  /* Events tx holds */

typedef struct
{
    uint32_t handlerCalls;
    SSFHTTPDReqId_t id;
    uint32_t handlerSends;           /* Events the handler sends after SSEBegin */
    bool isHandlerEnd;               /* The handler ends the stream */
    bool isRespondFirst;             /* The handler responds, then tries SSEBegin */
    size_t bigLen;                   /* > 0: an X-Big field of this length, not X-A */
    bool isBigRefused;               /* SSEBegin refuses the X-Big head; the handler responds */
    bool isDbc;                      /* The handler checks SSEBegin's contract */
    bool isNoReady;                  /* SSEBegin gets no readyFn */
    uint32_t readyCalls;
    uint32_t readySends;             /* Events readyFn sends */
    bool isReadyEnd;                 /* readyFn ends the stream */
    uint8_t sent[SSF_HTTPD_UT_SSE_MAX];   /* _SSFHTTPDUtSseEv index of each event queued */
    uint32_t sentCount;
    uint8_t body[SSF_HTTPD_UT_TX_CAP];    /* The response body the client got */
    size_t bodyLen;
} SSFHTTPDUTSse_t;
static SSFHTTPDUTSse_t _utSse;

/* --------------------------------------------------------------------------------------------- */
/* Sends _SSFHTTPDUtSseEv[k] on the stream, recording it if queued; returns what SSESend did.    */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFHTTPDUTSseSend(uint32_t k)
{
    const SSFHTTPDUTSseEv_t *e = &_SSFHTTPDUtSseEv[k];

    SSF_ASSERT(k < SSF_HTTPD_UT_SSE_EV);
    if (SSFHTTPDSSESend(_utSse.id, e->event, e->id, (const uint8_t *)e->data, e->dataLen) ==
        false) return false;
    SSF_ASSERT(_utSse.sentCount < SSF_HTTPD_UT_SSE_MAX);
    _utSse.sent[_utSse.sentCount++] = (uint8_t)k;
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* An SSE readyFn: checks it may not reenter the server, then sends and ends as told.            */
/* --------------------------------------------------------------------------------------------- */
static void _SSFHTTPDUTSseReady(void *ctx, SSFHTTPDReqId_t id)
{
    static SSFPortTick_t tick;
    static uint32_t i;               /* static: kept across the assertion longjmps */

    SSF_ASSERT(ctx == &_utSse);
    SSF_ASSERT(id == _utSse.id);
    SSF_ASSERT(SSFHTTPDIsReqLive(id));
    _utSse.readyCalls++;
    tick = 0;
    SSF_ASSERT_TEST(SSFHTTPDTask(&tick));
    SSF_ASSERT_TEST(SSFHTTPDStop());
    for (i = 0; i < _utSse.readySends; i++)
    { SSF_ASSERT(_SSFHTTPDUTSseSend(i % SSF_HTTPD_UT_SSE_EV)); }
    if (_utSse.isReadyEnd) SSF_ASSERT(SSFHTTPDSSEEnd(id));
}

/* --------------------------------------------------------------------------------------------- */
/* The SSE route's handler.                                                                      */
/* --------------------------------------------------------------------------------------------- */
static void _SSFHTTPDUTSseHandler(void *ctx, SSFHTTPDReq_t *req)
{
    static char big[SSF_HTTPD_CONFIG_TX_BUF_SIZE];
    static SSFHTTPHdrField_t f;
    static SSFHTTPDReq_t *r;         /* static: kept across the assertion longjmps */
    static uint32_t i;
    bool isHead;

    SSF_ASSERT(ctx == &_utSse);
    r = req;
    _utSse.handlerCalls++;
    _utSse.id = SSFHTTPDGetReqId(req);
    _utDone.lastReq = req;
    isHead = (strcmp(SSFHTTPDGetMethod(req), "HEAD") == 0);
    if (_utSse.isDbc)
    {
        f.name = "Cache-Control";
        f.value = "no-store";
        SSF_ASSERT_TEST(SSFHTTPDSSEBegin(r, &f, 1u, NULL, NULL));
        f.name = "cache-CONTROL";
        SSF_ASSERT_TEST(SSFHTTPDSSEBegin(r, &f, 1u, NULL, NULL));
        f.name = "Content-Type";
        SSF_ASSERT_TEST(SSFHTTPDSSEBegin(r, &f, 1u, NULL, NULL));
        f.name = "Transfer-Encoding";
        SSF_ASSERT_TEST(SSFHTTPDSSEBegin(r, &f, 1u, NULL, NULL));
        SSF_ASSERT_TEST(SSFHTTPDSSEBegin(r, NULL, 1u, NULL, NULL));
        SSF_ASSERT_TEST(SSFHTTPDSSEBegin(NULL, NULL, 0, NULL, NULL));
    }
    f.name = "X-A";
    f.value = "1";
    if (_utSse.bigLen > 0)
    {
        SSF_ASSERT(_utSse.bigLen < sizeof(big));
        memset(big, 'a', _utSse.bigLen);
        big[_utSse.bigLen] = 0;
        f.name = "X-Big";
        f.value = big;
    }
    if (_utSse.isBigRefused)
    {
        SSF_ASSERT(SSFHTTPDSSEBegin(req, &f, 1u, NULL, NULL) == false);
        SSF_ASSERT(SSFHTTPDRespond(req, 200u, NULL, NULL, 0, (const uint8_t *)"ok", 2u));
        return;
    }
    if (_utSse.isRespondFirst)
    {
        SSF_ASSERT(SSFHTTPDRespond(req, 200u, NULL, NULL, 0, (const uint8_t *)"ok", 2u));
        SSF_ASSERT(SSFHTTPDSSEBegin(req, NULL, 0, NULL, NULL) == false);
        /* A live request that is not a stream */
        SSF_ASSERT(SSFHTTPDIsReqLive(_utSse.id));
        SSF_ASSERT(_SSFHTTPDUTSseSend(0) == false);
        SSF_ASSERT(SSFHTTPDSSEEnd(_utSse.id) == false);
        return;
    }
    SSF_ASSERT(_SSFHTTPDUTSseSend(0) == false);             /* Not a stream yet */
    SSF_ASSERT(SSFHTTPDSSEBegin(req, &f, 1u, _utSse.isNoReady ? NULL : _SSFHTTPDUTSseReady,
                                &_utSse));
    /* Only one response */
    SSF_ASSERT(SSFHTTPDSSEBegin(req, NULL, 0, NULL, NULL) == false);
    SSF_ASSERT(SSFHTTPDRespond(req, 200u, NULL, NULL, 0, NULL, 0) == false);
    SSF_ASSERT(SSFHTTPDRespondStream(req, 200u, NULL, NULL, 0, 1u, _SSFHTTPDUTOutFn,
                                     NULL) == false);
    SSF_ASSERT(SSFHTTPDGetReqId(req) == _utSse.id);
    /* HEAD gets the head only, so there is no stream to send on */
    for (i = 0; i < _utSse.handlerSends; i++)
    { SSF_ASSERT(_SSFHTTPDUTSseSend(i % SSF_HTTPD_UT_SSE_EV) == (isHead == false)); }
    if (_utSse.isHandlerEnd) SSF_ASSERT(SSFHTTPDSSEEnd(_utSse.id) == (isHead == false));
}

/* --------------------------------------------------------------------------------------------- */
/* A STREAMED route's handler: takes the body, which starts the stream.                          */
/* --------------------------------------------------------------------------------------------- */
static void _SSFHTTPDUTSseUpHandler(void *ctx, SSFHTTPDReq_t *req)
{
    SSF_ASSERT(ctx == &_utSse);
    _utSse.handlerCalls++;
    _utSse.id = SSFHTTPDGetReqId(req);
    _utDone.lastReq = req;
}

/* --------------------------------------------------------------------------------------------- */
/* A STREAMED route's body sink: starts the stream from the first call, data or end.            */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFHTTPDUTSseBodyIn(void *ctx, SSFHTTPDReq_t *req, const uint8_t *data,
                                 size_t dataLen, size_t *takenOut, bool isEnd)
{
    static const SSFHTTPHdrField_t f = { "X-A", "1" };

    (void)data;
    (void)isEnd;
    SSF_ASSERT(ctx == &_utSse);
    *takenOut = dataLen;
    SSF_ASSERT(SSFHTTPDSSEBegin(req, &f, 1u, NULL, NULL));
    return true;
}

static const SSFHTTPDRoute_t _SSFHTTPDUtSseRoutes[] =
{
    { "GET", "/s", _SSFHTTPDUTSseHandler, SSF_HTTPD_BODY_NONE, 0, NULL, NULL, &_utSse },
    { "PUT", "/su", _SSFHTTPDUTSseUpHandler, SSF_HTTPD_BODY_STREAMED, 0, NULL,
      _SSFHTTPDUTSseBodyIn, &_utSse },
    { NULL, "/d", _SSFHTTPDUTDoneHandler, SSF_HTTPD_BODY_NONE, 0, NULL, NULL, NULL }
};

#define SSF_HTTPD_UT_S SSF_HTTPD_UT_REQ("/s")
#define SSF_HTTPD_UT_S10 "GET /s HTTP/1.0\r\n\r\n"

/* --------------------------------------------------------------------------------------------- */
/* Sets up one listener with the SSE routes and doneFn.                                          */
/* --------------------------------------------------------------------------------------------- */
static void _SSFHTTPDUTSetupSse(void)
{
    _SSFHTTPDUTSetupDone(SSF_HTTPD_UT_DONE_RESPOND);
    _utOpts.routesOpt = _SSFHTTPDUtSseRoutes;
    _utOpts.routeCount =
        (uint16_t)(sizeof(_SSFHTTPDUtSseRoutes) / sizeof(_SSFHTTPDUtSseRoutes[0]));
    memset(&_utSse, 0, sizeof(_utSse));
}

/* --------------------------------------------------------------------------------------------- */
/* Opens the server with request, runs it ms, and returns the child it accepted into.            */
/* --------------------------------------------------------------------------------------------- */
static SSFHTTPDUTChild_t *_SSFHTTPDUTSseOpen(const char *request, uint32_t ms)
{
    SSFHTTPDUTChild_t *uc;

    _SSFHTTPDUTOpen(request, strlen(request));
    uc = _SSFHTTPDUTRun(ms);
    SSF_ASSERT(uc != NULL);
    return uc;
}

/* --------------------------------------------------------------------------------------------- */
/* Checks uc's SSE head and puts its body so far in _utSse.body; returns true if a chunked body  */
/* has ended. is10: the request was HTTP/1.0, so the body is unframed.                           */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFHTTPDUTSseBody(const SSFHTTPDUTChild_t *uc, bool is10)
{
    SSFHTTPHdrResponse_t resp;
    SSFHTTPHdrChunked_t dec;
    SSFHTTPHdrChunk_t r = SSF_HTTP_HDR_CHUNK_MORE;
    size_t off;

    SSF_ASSERT(uc != NULL);
    SSF_ASSERT(SSFHTTPHdrParseResponse(uc->tx, uc->txLen, &resp) == SSF_HTTP_HDR_COMPLETE);
    SSF_ASSERT(resp.status == 200u);
    SSF_ASSERT(_SSFHTTPDUTHas(uc->tx, &resp, "content-type", "text/event-stream"));
    SSF_ASSERT(_SSFHTTPDUTHas(uc->tx, &resp, "cache-control", "no-cache"));
    SSF_ASSERT((_utSse.bigLen > 0) || _SSFHTTPDUTHas(uc->tx, &resp, "x-a", "1"));
    SSF_ASSERT(SSFHTTPHdrFieldIsOnly(uc->tx, &resp, "connection", "close", true));
    SSF_ASSERT(SSFHTTPHdrFieldCount(uc->tx, &resp, "content-length") == 0);
    off = resp.headLen;
    _utSse.bodyLen = 0;
    if (is10)
    {
        SSF_ASSERT(SSFHTTPHdrFieldCount(uc->tx, &resp, "transfer-encoding") == 0);
        _utSse.bodyLen = uc->txLen - off;
        memcpy(_utSse.body, &uc->tx[off], _utSse.bodyLen);
        return false;
    }
    SSF_ASSERT(SSFHTTPHdrTransferEncoding(uc->tx, &resp) == SSF_HTTP_HDR_TE_CHUNKED);
    SSFHTTPHdrChunkedInit(&dec);
    while (r != SSF_HTTP_HDR_CHUNK_DONE)
    {
        size_t used = 0;
        const uint8_t *data = NULL;
        size_t dataLen = 0;

        r = SSFHTTPHdrChunkedDecode(&dec, &uc->tx[off], uc->txLen - off, &used, &data, &dataLen);
        SSF_ASSERT(r != SSF_HTTP_HDR_CHUNK_MALFORMED);
        SSF_ASSERT((_utSse.bodyLen + dataLen) <= sizeof(_utSse.body));
        if (dataLen > 0) memcpy(&_utSse.body[_utSse.bodyLen], data, dataLen);
        _utSse.bodyLen += dataLen;
        off += used;
        if ((r == SSF_HTTP_HDR_CHUNK_MORE) && (used == 0) && (dataLen == 0)) break;
    }
    /* Nothing follows the stream */
    SSF_ASSERT((r != SSF_HTTP_HDR_CHUNK_DONE) || (off == uc->txLen));
    return r == SSF_HTTP_HDR_CHUNK_DONE;
}

/* --------------------------------------------------------------------------------------------- */
/* Parses _utSse.body as a client does ([SSE] 9.2.6) and checks it holds the events in           */
/* _utSse.sent, in order; returns the number of comments.                                        */
/* --------------------------------------------------------------------------------------------- */
static uint32_t _SSFHTTPDUTSseCheck(void)
{
    static char type[32];
    static char data[64];
    static char lastId[32];
    static char expectId[32];
    size_t typeLen = 0;
    size_t dataLen = 0;
    size_t i = 0;
    uint32_t comments = 0;
    uint32_t events = 0;

    lastId[0] = 0;
    expectId[0] = 0;
    while (i < _utSse.bodyLen)
    {
        const char *line = (const char *)&_utSse.body[i];
        size_t lineLen = 0;
        const char *colon;
        size_t nameLen;
        const char *value;
        size_t valueLen;

        /* A line ends with CRLF, LF or CR; an unended line is not processed */
        while (((i + lineLen) < _utSse.bodyLen) && (line[lineLen] != '\r') &&
               (line[lineLen] != '\n')) lineLen++;
        if ((i + lineLen) == _utSse.bodyLen) break;
        i += lineLen + 1u;
        if ((line[lineLen] == '\r') && (i < _utSse.bodyLen) && (_utSse.body[i] == '\n')) i++;

        /* A blank line dispatches the event */
        if (lineLen == 0)
        {
            const SSFHTTPDUTSseEv_t *e;
            size_t k;

            if (dataLen == 0) { typeLen = 0; continue; }
            dataLen--;                       /* The last LF */
            SSF_ASSERT(events < _utSse.sentCount);
            e = &_SSFHTTPDUtSseEv[_utSse.sent[events]];
            if (e->id != NULL) { strcpy(expectId, e->id); }
            k = ((e->event != NULL) && (e->event[0] != 0)) ? strlen(e->event) : 7u;
            SSF_ASSERT(((typeLen == 0) ? 7u : typeLen) == k);
            SSF_ASSERT(memcmp((typeLen == 0) ? "message" : type,
                              ((e->event != NULL) && (e->event[0] != 0)) ? e->event : "message",
                              k) == 0);
            SSF_ASSERT((dataLen == strlen(e->seen)) && (memcmp(data, e->seen, dataLen) == 0));
            SSF_ASSERT(strcmp(lastId, expectId) == 0);
            events++;
            typeLen = 0;
            dataLen = 0;
            continue;
        }
        /* A colon first: a comment */
        if (line[0] == ':') { comments++; continue; }
        /* name: value, one space after the colon dropped */
        colon = memchr(line, ':', lineLen);
        nameLen = (colon == NULL) ? lineLen : (size_t)(colon - line);
        value = (colon == NULL) ? "" : (colon + 1);
        valueLen = (colon == NULL) ? 0 : (lineLen - nameLen - 1u);
        if ((valueLen > 0) && (value[0] == ' ')) { value++; valueLen--; }
        if ((nameLen == 5u) && (memcmp(line, "event", 5u) == 0))
        {
            SSF_ASSERT(valueLen < sizeof(type));
            memcpy(type, value, valueLen);
            typeLen = valueLen;
        }
        else if ((nameLen == 4u) && (memcmp(line, "data", 4u) == 0))
        {
            SSF_ASSERT((dataLen + valueLen + 1u) <= sizeof(data));
            memcpy(&data[dataLen], value, valueLen);
            dataLen += valueLen;
            data[dataLen++] = '\n';
        }
        else if ((nameLen == 2u) && (memcmp(line, "id", 2u) == 0))
        {
            SSF_ASSERT(valueLen < sizeof(lastId));
            memcpy(lastId, value, valueLen);
            lastId[valueLen] = 0;
        }
        else SSF_ERROR();                    /* The server writes no other field */
    }
    SSF_ASSERT(events == _utSse.sentCount);
    return comments;
}

/* --------------------------------------------------------------------------------------------- */
/* Checks the stream on uc ended as result: done once, the id retired and the child closed.      */
/* --------------------------------------------------------------------------------------------- */
static void _SSFHTTPDUTSseEnded(const SSFHTTPDUTChild_t *uc, SSFHTTPDDone_t result)
{
    SSF_ASSERT(uc != NULL);
    SSF_ASSERT((uc->isOpen == false) && (uc->closeCount == 1u));
    SSF_ASSERT(uc->shutdownCount == ((result == SSF_HTTPD_DONE_SENT) ? 1u : 0));
    SSF_ASSERT((_utDone.doneCount == 1u) && (_utDone.results[0] == result));
    SSF_ASSERT(_utDone.doneIds[0] == _utSse.id);
    SSF_ASSERT(SSFHTTPDIsReqLive(_utSse.id) == false);
    SSF_ASSERT(_SSFHTTPDUTSseSend(0) == false);
    SSF_ASSERT(SSFHTTPDSSEEnd(_utSse.id) == false);
}

/* --------------------------------------------------------------------------------------------- */
/* Tests Server-Sent Events: the head, event encoding, room, readyFn, keep-alives and endings.   */
/* --------------------------------------------------------------------------------------------- */
static void _SSFHTTPDUTSse(void)
{
    static const char one[] = "event: up\nid: 7\ndata: a\ndata: b\ndata: c\ndata: d\n\n";
    static uint8_t tooBig[SSF_HTTPD_CONFIG_TX_BUF_SIZE];
    static const size_t txChunks[] = { 0, 1u, 7u };
    SSFHTTPDUTChild_t *uc;
    SSFPortTick_t t20 = (SSF_TICKS_PER_SEC * 20u) / 1000u;
    uint32_t i;
    uint32_t j;
    uint32_t n;
    static uint32_t k;               /* static: kept across the assertion longjmps */

    /* Events from the handler and later reach the client as sent, chunked to HTTP/1.1, */
    /* close-delimited to HTTP/1.0; SSEEnd ends the request SENT and closes              */
    for (i = 0; i < 2u; i++)
    {
        for (j = 0; j < (sizeof(txChunks) / sizeof(txChunks[0])); j++)
        {
            _SSFHTTPDUTSetupSse();
            _utScript.txChunk = txChunks[j];
            _utSse.handlerSends = 2u;
            uc = _SSFHTTPDUTSseOpen((i == 0) ? SSF_HTTPD_UT_S : SSF_HTTPD_UT_S10, 30u);
            SSF_ASSERT(uc->isOpen && (_utSse.handlerCalls == 1u) && (_utDone.doneCount == 0));
            SSF_ASSERT(SSFHTTPDIsReqLive(_utSse.id));
            for (k = 0; k < (SSF_HTTPD_UT_SSE_EV * 3u); k++)
            {
                SSF_ASSERT(_SSFHTTPDUTSseSend(k % SSF_HTTPD_UT_SSE_EV));
                if ((k % 4u) == 0) _SSFHTTPDUTRunFor(2u);
            }
            _SSFHTTPDUTRunFor(30u);
            SSF_ASSERT(uc->isOpen);
            /* All of it is out before the end */
            SSF_ASSERT(_SSFHTTPDUTSseBody(uc, i == 1u) == false);
            SSF_ASSERT(_SSFHTTPDUTSseCheck() == 0);
            SSF_ASSERT(SSFHTTPDSSEEnd(_utSse.id));
            SSF_ASSERT(SSFHTTPDSSEEnd(_utSse.id) == false);
            SSF_ASSERT(_SSFHTTPDUTSseSend(0) == false);
            SSF_ASSERT(SSFHTTPDIsReqLive(_utSse.id));
            (void)_SSFHTTPDUTRun(1000u);
            SSF_ASSERT(_SSFHTTPDUTSseBody(uc, i == 1u) == (i == 0));
            SSF_ASSERT(_SSFHTTPDUTSseCheck() == 0);
            _SSFHTTPDUTSseEnded(uc, SSF_HTTPD_DONE_SENT);
            SSFHTTPDDeInit();
        }
    }

    /* Each line of data is a data field, a space after every colon */
    for (i = 0; i < 2u; i++)
    {
        _SSFHTTPDUTSetupSse();
        uc = _SSFHTTPDUTSseOpen((i == 0) ? SSF_HTTPD_UT_S : SSF_HTTPD_UT_S10, 10u);
        SSF_ASSERT(_SSFHTTPDUTSseSend(1u));
        SSF_ASSERT(SSFHTTPDSSEEnd(_utSse.id));
        (void)_SSFHTTPDUTRun(1000u);
        (void)_SSFHTTPDUTSseBody(uc, i == 1u);
        SSF_ASSERT((_utSse.bodyLen == (sizeof(one) - 1u)) &&
                   (memcmp(_utSse.body, one, _utSse.bodyLen) == 0));
        SSFHTTPDDeInit();
    }
    for (k = 0; k < SSF_HTTPD_UT_SSE_EV; k++)
    {
        static const char *const exact[] =
        {
            "data: hello\n\n", NULL, "id: \ndata: \n\n", "event: x\ndata:  lead\n\n",
            "data: end\ndata: \n\n", "id:  8\ndata: \ndata: \ndata: \n\n",
            "event: \ndata: \xc3\xa9t\xc3\xa9\n\n", "data: cr\ndata: \n\n",
            "event: colon:\nid: i:d\ndata: k: v\n\n"
        };

        SSF_ASSERT((sizeof(exact) / sizeof(exact[0])) == SSF_HTTPD_UT_SSE_EV);
        if (exact[k] == NULL) continue;
        _SSFHTTPDUTSetupSse();
        uc = _SSFHTTPDUTSseOpen(SSF_HTTPD_UT_S10, 10u);
        SSF_ASSERT(_SSFHTTPDUTSseSend(k));
        SSF_ASSERT(SSFHTTPDSSEEnd(_utSse.id));
        (void)_SSFHTTPDUTRun(1000u);
        (void)_SSFHTTPDUTSseBody(uc, true);
        SSF_ASSERT((_utSse.bodyLen == strlen(exact[k])) &&
                   (memcmp(_utSse.body, exact[k], _utSse.bodyLen) == 0));
        SSF_ASSERT(_SSFHTTPDUTSseCheck() == 0);
        SSFHTTPDDeInit();
    }

    /* Ended in the handler, with or without events: HTTP/1.1 gets the last chunk */
    for (i = 0; i < 2u; i++)
    {
        _SSFHTTPDUTSetupSse();
        _utSse.handlerSends = i * 3u;
        _utSse.isHandlerEnd = true;
        uc = _SSFHTTPDUTSseOpen(SSF_HTTPD_UT_S, 1000u);
        SSF_ASSERT(_SSFHTTPDUTSseBody(uc, false));
        SSF_ASSERT(_SSFHTTPDUTSseCheck() == 0);
        _SSFHTTPDUTSseEnded(uc, SSF_HTTPD_DONE_SENT);
        SSFHTTPDDeInit();
    }
    _SSFHTTPDUTSetupSse();
    _utSse.isHandlerEnd = true;
    uc = _SSFHTTPDUTSseOpen(SSF_HTTPD_UT_S10, 1000u);
    (void)_SSFHTTPDUTSseBody(uc, true);
    SSF_ASSERT(_utSse.bodyLen == 0);
    _SSFHTTPDUTSseEnded(uc, SSF_HTTPD_DONE_SENT);
    SSFHTTPDDeInit();

    /* HEAD gets the head only and no stream; the request is done when it is sent */
    _SSFHTTPDUTSetupSse();
    _utSse.handlerSends = 1u;
    _utSse.isHandlerEnd = true;
    uc = _SSFHTTPDUTSseOpen("HEAD /s HTTP/1.1\r\nHost: h\r\n\r\n", 1000u);
    {
        SSFHTTPHdrResponse_t resp;

        SSF_ASSERT(SSFHTTPHdrParseResponse(uc->tx, uc->txLen, &resp) == SSF_HTTP_HDR_COMPLETE);
        SSF_ASSERT((resp.status == 200u) && (resp.headLen == uc->txLen));
        SSF_ASSERT(_SSFHTTPDUTHas(uc->tx, &resp, "content-type", "text/event-stream"));
    }
    _SSFHTTPDUTSseEnded(uc, SSF_HTTPD_DONE_SENT);
    SSFHTTPDDeInit();

    /* A request answered otherwise is not a stream; a head that does not fit is refused */
    for (i = 0; i < 2u; i++)
    {
        size_t off;
        SSFHTTPHdrResponse_t resp;
        const uint8_t *h;
        const uint8_t *body;
        size_t bodyLen;

        _SSFHTTPDUTSetupSse();
        if (i == 0) _utSse.isRespondFirst = true;
        else
        {
            _utSse.bigLen = SSF_HTTPD_CONFIG_TX_BUF_SIZE - 1u;
            _utSse.isBigRefused = true;
        }
        uc = _SSFHTTPDUTSseOpen(SSF_HTTPD_UT_S, 1000u);
        SSF_ASSERT(_SSFHTTPDUTNextResp(uc, _SSFHTTPDUTZero(&off), false, &resp, &h, &body,
                                       &bodyLen) == 200u);
        SSF_ASSERT((bodyLen == 2u) && (memcmp(body, "ok", 2u) == 0));
        /* The refused stream's Connection: close is not left behind */
        SSF_ASSERT(SSFHTTPHdrFieldCount(h, &resp, "connection") == 0);
        SSF_ASSERT((_utDone.doneCount == 1u) && (_utDone.results[0] == SSF_HTTPD_DONE_SENT));
        SSFHTTPDDeInit();
    }

    /* SSEBegin's and SSESend's contracts */
    _SSFHTTPDUTSetupSse();
    _utSse.isDbc = true;
    uc = _SSFHTTPDUTSseOpen(SSF_HTTPD_UT_S, 10u);
    SSF_ASSERT(uc->isOpen && SSFHTTPDIsReqLive(_utSse.id));
    SSF_ASSERT_TEST(SSFHTTPDSSESend(_utSse.id, "a\nb", NULL, NULL, 0));
    SSF_ASSERT_TEST(SSFHTTPDSSESend(_utSse.id, "a\r", NULL, NULL, 0));
    SSF_ASSERT_TEST(SSFHTTPDSSESend(_utSse.id, NULL, "\n", NULL, 0));
    SSF_ASSERT_TEST(SSFHTTPDSSESend(_utSse.id, NULL, "1\r2", NULL, 0));
    SSF_ASSERT_TEST(SSFHTTPDSSESend(_utSse.id, NULL, NULL, NULL, 1u));
    SSF_ASSERT(SSFHTTPDSSESend(_utSse.id, "", "", NULL, 0));
    SSF_ASSERT(SSFHTTPDSSESend(SSF_HTTPD_REQ_ID_NONE, NULL, NULL, NULL, 0) == false);
    /* The live generation on the first slot past the last */
    SSF_ASSERT(SSFHTTPDSSESend((_utSse.id & ~0xFFul) | SSF_HTTPD_CONFIG_MAX_CONNS, NULL, NULL,
                               NULL, 0) == false);
    SSF_ASSERT(SSFHTTPDSSESend(0xFFFFFFFFul, NULL, NULL, NULL, 0) == false);
    SSF_ASSERT(SSFHTTPDSSEEnd(0xFFFFFFFFul) == false);
    SSFHTTPDStop();
    SSF_ASSERT(SSFHTTPDIsReqLive(_utSse.id) == false);
    SSF_ASSERT((_utDone.doneCount == 1u) && (_utDone.results[0] == SSF_HTTPD_DONE_STOPPED));
    SSF_ASSERT(SSFHTTPDSSESend(_utSse.id, NULL, NULL, NULL, 0) == false);
    SSFHTTPDDeInit();
    SSF_ASSERT_TEST(SSFHTTPDSSESend(_utSse.id, NULL, NULL, NULL, 0));
    SSF_ASSERT_TEST(SSFHTTPDSSEEnd(_utSse.id));

    /* A full tx refuses an event whole; readyFn is told once, after tx is sent, and may send */
    /* or end; with no readyFn nothing is told. Unsent bytes move up to make room.            */
    for (i = 0; i < 4u; i++)
    {
        _SSFHTTPDUTSetupSse();
        _utScript.isSendStall = true;
        _utSse.isNoReady = (i == 3u);
        _utSse.readySends = (i == 1u) ? 2u : 0;
        _utSse.isReadyEnd = (i == 2u);
        uc = _SSFHTTPDUTSseOpen(SSF_HTTPD_UT_S, 10u);
        for (n = 0; _SSFHTTPDUTSseSend(n % SSF_HTTPD_UT_SSE_EV); n++) { }
        SSF_ASSERT(n >= 4u);
        SSF_ASSERT(_SSFHTTPDUTSseSend(n % SSF_HTTPD_UT_SSE_EV) == false);
        _SSFHTTPDUTRunFor(20u);
        SSF_ASSERT(_utSse.readyCalls == 0);
        /* One byte per Task frees the front of tx, enough for a short event */
        uc->script.isSendStall = false;
        uc->script.txChunk = 1u;
        for (k = 0; k < 40u; k++) (void)SSFHTTPDTask(NULL);
        SSF_ASSERT(_SSFHTTPDUTSseSend(0));
        SSF_ASSERT(_utSse.readyCalls == 0);
        uc->script.txChunk = 0;
        _SSFHTTPDUTRunFor(30u);
        SSF_ASSERT(_utSse.readyCalls == ((i == 3u) ? 0 : 1u));
        SSF_ASSERT(uc->isOpen == (i != 2u));
        if (i != 2u)
        {
            SSF_ASSERT(_SSFHTTPDUTSseBody(uc, false) == false);
            SSF_ASSERT(SSFHTTPDSSEEnd(_utSse.id));
            (void)_SSFHTTPDUTRun(1000u);
        }
        SSF_ASSERT(_SSFHTTPDUTSseBody(uc, false));
        SSF_ASSERT(_SSFHTTPDUTSseCheck() == 0);
        _SSFHTTPDUTSseEnded(uc, SSF_HTTPD_DONE_SENT);
        SSFHTTPDDeInit();
    }

    /* An event that can never fit is refused, and readyFn is not told; the largest that fits */
    /* an empty tx (with HTTP/1.1, its framing and the last chunk's reserve) is taken, then   */
    /* refused while tx is full, and readyFn is told                                          */
    memset(tooBig, 'a', sizeof(tooBig));
    for (i = 0; i < 2u; i++)
    {
        _SSFHTTPDUTSetupSse();
        uc = _SSFHTTPDUTSseOpen((i == 0) ? SSF_HTTPD_UT_S : SSF_HTTPD_UT_S10, 10u);
        SSF_ASSERT(SSFHTTPDSSESend(_utSse.id, NULL, NULL, tooBig, sizeof(tooBig) - 7u) == false);
        _SSFHTTPDUTRunFor(20u);
        SSF_ASSERT((_utSse.readyCalls == 0) && uc->isOpen);
        for (n = SSF_HTTPD_CONFIG_TX_BUF_SIZE; n > 0; n--)
        {
            uint32_t digits = 0;

            if (i == 1u) { if ((n + 8u) <= SSF_HTTPD_CONFIG_TX_BUF_SIZE) break; continue; }
            for (k = n + 8u; k > 0; k >>= 8) digits += 2u;   /* Two hex digits a byte */
            if ((digits + 2u + n + 8u + 2u + 5u) <= SSF_HTTPD_CONFIG_TX_BUF_SIZE) break;
        }
        SSF_ASSERT(SSFHTTPDSSESend(_utSse.id, NULL, NULL, tooBig, n + 1u) == false);
        SSF_ASSERT(SSFHTTPDSSESend(_utSse.id, NULL, NULL, tooBig, n));
        SSF_ASSERT(SSFHTTPDSSESend(_utSse.id, NULL, NULL, tooBig, n) == false);
        _SSFHTTPDUTRunFor(20u);
        SSF_ASSERT(_utSse.readyCalls == 1u);
        SSF_ASSERT(SSFHTTPDSSEEnd(_utSse.id));
        (void)_SSFHTTPDUTRun(1000u);
        SSF_ASSERT(_SSFHTTPDUTSseBody(uc, i == 1u) == (i == 0));
        SSF_ASSERT(_utSse.bodyLen == (n + 8u));
        _SSFHTTPDUTSseEnded(uc, SSF_HTTPD_DONE_SENT);
        SSFHTTPDDeInit();
    }

    /* Keep-alive comments go out only when nothing else has for sseKeepAlive */
    for (i = 0; i < 3u; i++)
    {
        uint32_t comments;

        _SSFHTTPDUTSetupSse();
        _utOpts.sseKeepAlive = (i == 0) ? 0 : ((SSF_TICKS_PER_SEC * 30u) / 1000u);
        _utOpts.sendIdleTimeout = t20;      /* An empty tx is not waiting on the client */
        uc = _SSFHTTPDUTSseOpen(SSF_HTTPD_UT_S, 10u);
        /* The first is due sseKeepAlive after the head */
        SSF_ASSERT(_SSFHTTPDUTSseBody(uc, false) == false);
        SSF_ASSERT(_SSFHTTPDUTSseCheck() == 0);
        for (k = 0; k < 10u; k++)
        {
            /* i 2: an event every 10 ms leaves no gap for a comment */
            if (i == 2u) SSF_ASSERT(_SSFHTTPDUTSseSend(k % SSF_HTTPD_UT_SSE_EV));
            _SSFHTTPDUTRunFor(10u);
        }
        SSF_ASSERT(uc->isOpen && (_utDone.doneCount == 0));
        SSF_ASSERT(_SSFHTTPDUTSseBody(uc, false) == false);
        comments = _SSFHTTPDUTSseCheck();
        if (i == 1u) SSF_ASSERT((comments >= 2u) && (comments <= 4u));
        else SSF_ASSERT(comments == 0);
        SSFHTTPDDeInit();
    }

    /* The client closes, fails, or takes nothing for sendIdleTimeout; bytes it sends are */
    /* dropped and no request after the stream is answered                                */
    for (i = 0; i < 5u; i++)
    {
        static const char two[] = SSF_HTTPD_UT_S SSF_HTTPD_UT_D;

        _SSFHTTPDUTSetupSse();
        _utSse.handlerSends = 1u;
        _utOpts.sendIdleTimeout = t20;
        if (i == 0) _utScript.rxEndResult = SSF_NET_IO_CLOSED;
        if (i == 1u) _utScript.rxEndResult = SSF_NET_IO_ERROR;
        if (i == 2u) _utScript.sendFailResult = SSF_NET_IO_CLOSED;
        if (i == 3u) _utScript.isSendStall = true;
        if (i == 4u) _utScript.rxChunk = sizeof(SSF_HTTPD_UT_S) - 1u;
        uc = _SSFHTTPDUTSseOpen(two, 100u);
        SSF_ASSERT(_utDone.calls == 0);
        if (i == 4u)
        {
            SSF_ASSERT(uc->isOpen && (uc->rxPos == (sizeof(two) - 1u)));
            SSF_ASSERT(SSFHTTPDSSEEnd(_utSse.id));
            (void)_SSFHTTPDUTRun(1000u);
            SSF_ASSERT(_SSFHTTPDUTSseBody(uc, false));
            SSF_ASSERT(_SSFHTTPDUTSseCheck() == 0);
            _SSFHTTPDUTSseEnded(uc, SSF_HTTPD_DONE_SENT);
            SSF_ASSERT(_utDone.calls == 0);
        }
        else _SSFHTTPDUTSseEnded(uc, (i == 3u) ? SSF_HTTPD_DONE_TIMEOUT :
                                 SSF_HTTPD_DONE_CLIENT_CLOSED);
        SSFHTTPDDeInit();
    }

    /* A head is refused unless it leaves room for the last chunk */
    {
        size_t fixed;
        SSFHTTPHdrResponse_t resp;

        _SSFHTTPDUTSetupSse();
        _utSse.bigLen = 1u;
        uc = _SSFHTTPDUTSseOpen(SSF_HTTPD_UT_S, 10u);
        SSF_ASSERT(SSFHTTPHdrParseResponse(uc->tx, uc->txLen, &resp) == SSF_HTTP_HDR_COMPLETE);
        fixed = resp.headLen - 1u;
        SSFHTTPDDeInit();
        for (i = 4u; i <= 5u; i++)
        {
            _SSFHTTPDUTSetupSse();
            _utSse.bigLen = SSF_HTTPD_CONFIG_TX_BUF_SIZE - fixed - i;
            _utSse.isBigRefused = (i == 4u);
            _utSse.isHandlerEnd = true;
            uc = _SSFHTTPDUTSseOpen(SSF_HTTPD_UT_S, 1000u);
            if (i == 4u)
            {
                size_t off;
                const uint8_t *h;
                const uint8_t *body;
                size_t bodyLen;

                SSF_ASSERT(_SSFHTTPDUTNextResp(uc, _SSFHTTPDUTZero(&off), false, &resp, &h,
                                               &body, &bodyLen) == 200u);
                SSF_ASSERT((bodyLen == 2u) && (memcmp(body, "ok", 2u) == 0));
            }
            else
            {
                SSF_ASSERT(_SSFHTTPDUTSseBody(uc, false));
                SSF_ASSERT(_utSse.bodyLen == 0);
                _SSFHTTPDUTSseEnded(uc, SSF_HTTPD_DONE_SENT);
            }
            SSFHTTPDDeInit();
        }
    }

    /* After a quiet spell longer than sendIdleTimeout, an event or the end gets the full */
    /* sendIdleTimeout for the client to start taking it                                 */
    for (i = 0; i < 2u; i++)
    {
        _SSFHTTPDUTSetupSse();
        _utOpts.sendIdleTimeout = t20;
        uc = _SSFHTTPDUTSseOpen(SSF_HTTPD_UT_S, 10u);
        _SSFHTTPDUTRunFor(60u);
        uc->script.isSendStall = true;
        if (i == 0) SSF_ASSERT(_SSFHTTPDUTSseSend(1u));
        else SSF_ASSERT(SSFHTTPDSSEEnd(_utSse.id));
        _SSFHTTPDUTRunFor(5u);
        uc->script.isSendStall = false;
        SSF_ASSERT(uc->isOpen && (_utDone.doneCount == 0));
        _SSFHTTPDUTRunFor(10u);
        if (i == 0) SSF_ASSERT(SSFHTTPDSSEEnd(_utSse.id));
        (void)_SSFHTTPDUTRun(1000u);
        SSF_ASSERT(_SSFHTTPDUTSseBody(uc, false));
        SSF_ASSERT(_SSFHTTPDUTSseCheck() == 0);
        _SSFHTTPDUTSseEnded(uc, SSF_HTTPD_DONE_SENT);
        SSFHTTPDDeInit();
    }

    /* A client taking a byte at a time is not timed out while it keeps taking */
    _SSFHTTPDUTSetupSse();
    _utOpts.sendIdleTimeout = t20;
    uc = _SSFHTTPDUTSseOpen(SSF_HTTPD_UT_S, 10u);
    uc->script.txChunk = 1u;
    uc->script.sendGap = (SSF_TICKS_PER_SEC * 2u) / 1000u;
    SSF_ASSERT(_SSFHTTPDUTSseSend(1u));
    SSF_ASSERT(SSFHTTPDSSEEnd(_utSse.id));
    (void)_SSFHTTPDUTRun(2000u);
    SSF_ASSERT(_SSFHTTPDUTSseBody(uc, false));
    SSF_ASSERT(_SSFHTTPDUTSseCheck() == 0);
    _SSFHTTPDUTSseEnded(uc, SSF_HTTPD_DONE_SENT);
    SSFHTTPDDeInit();

    /* A stream ended while the app waits for room leaves nothing to the slot's next stream */
    _SSFHTTPDUTSetupSse();
    _utScript.isSendStall = true;
    uc = _SSFHTTPDUTSseOpen(SSF_HTTPD_UT_S, 10u);
    for (n = 0; _SSFHTTPDUTSseSend(n % SSF_HTTPD_UT_SSE_EV); n++) { }
    SSF_ASSERT(SSFHTTPDSSEEnd(_utSse.id));
    uc->script.isSendStall = false;
    (void)_SSFHTTPDUTRun(1000u);
    SSF_ASSERT(_SSFHTTPDUTSseBody(uc, false));
    SSF_ASSERT(_SSFHTTPDUTSseCheck() == 0);
    _SSFHTTPDUTSseEnded(uc, SSF_HTTPD_DONE_SENT);
    _utScript.isSendStall = false;
    _utListeners[0].pending = 1u;
    _utSse.sentCount = 0;
    SSF_ASSERT(_SSFHTTPDUTRun(30u) == uc);
    SSF_ASSERT(uc->isOpen && (_utSse.handlerCalls == 2u) && (_utSse.readyCalls == 0));
    SSF_ASSERT(_SSFHTTPDUTSseSend(0));
    SSF_ASSERT(SSFHTTPDSSEEnd(_utSse.id));
    (void)_SSFHTTPDUTRun(1000u);
    SSF_ASSERT(_SSFHTTPDUTSseBody(uc, false));
    SSF_ASSERT(_SSFHTTPDUTSseCheck() == 0);
    SSF_ASSERT((_utSse.readyCalls == 0) && (_utDone.doneCount == 2u));
    SSF_ASSERT(_utDone.results[1] == SSF_HTTPD_DONE_SENT);
    SSFHTTPDDeInit();

    /* A slot freed by a client's close serves the next connection as usual */
    {
        size_t off;
        SSFHTTPHdrResponse_t resp;
        const uint8_t *h;
        const uint8_t *body;
        size_t bodyLen;

        _SSFHTTPDUTSetupSse();
        _utScript.rxEndResult = SSF_NET_IO_CLOSED;
        uc = _SSFHTTPDUTSseOpen(SSF_HTTPD_UT_S, 100u);
        _SSFHTTPDUTSseEnded(uc, SSF_HTTPD_DONE_CLIENT_CLOSED);
        _utScript.rxData = (const uint8_t *)SSF_HTTPD_UT_D_CLOSE;
        _utScript.rxDataLen = sizeof(SSF_HTTPD_UT_D_CLOSE) - 1u;
        _utScript.rxEndResult = SSF_NET_IO_WANT_READ;
        _utListeners[0].pending = 1u;
        SSF_ASSERT(_SSFHTTPDUTRun(1000u) == uc);
        SSF_ASSERT(_SSFHTTPDUTNextResp(uc, _SSFHTTPDUTZero(&off), false, &resp, &h, &body,
                                       &bodyLen) == 200u);
        SSF_ASSERT((bodyLen == 2u) && (memcmp(body, "ok", 2u) == 0));
        SSF_ASSERT((_utDone.doneCount == 2u) && (_utDone.results[1] == SSF_HTTPD_DONE_SENT));
        SSFHTTPDDeInit();
    }

    /* A STREAMED route starts the stream from a body data call, or from the end call */
    for (i = 0; i < 2u; i++)
    {
        static const char *const reqs[] =
        {
            "PUT /su HTTP/1.1\r\nHost: h\r\nContent-Length: 3\r\n\r\nabc",
            "PUT /su HTTP/1.1\r\nHost: h\r\nContent-Length: 0\r\n\r\n"
        };

        _SSFHTTPDUTSetupSse();
        uc = _SSFHTTPDUTSseOpen(reqs[i], 20u);
        SSF_ASSERT(uc->isOpen && (_utSse.handlerCalls == 1u) && SSFHTTPDIsReqLive(_utSse.id));
        SSF_ASSERT(_SSFHTTPDUTSseSend(3u));
        SSF_ASSERT(SSFHTTPDSSEEnd(_utSse.id));
        (void)_SSFHTTPDUTRun(1000u);
        SSF_ASSERT(_SSFHTTPDUTSseBody(uc, false));
        SSF_ASSERT(_SSFHTTPDUTSseCheck() == 0);
        _SSFHTTPDUTSseEnded(uc, SSF_HTTPD_DONE_SENT);
        SSFHTTPDDeInit();
    }

    /* Stop ends an open stream */
    _SSFHTTPDUTSetupSse();
    uc = _SSFHTTPDUTSseOpen(SSF_HTTPD_UT_S, 10u);
    SSFHTTPDStop();
    SSF_ASSERT((uc->isOpen == false) && (_utDone.doneCount == 1u));
    SSF_ASSERT(_utDone.results[0] == SSF_HTTPD_DONE_STOPPED);
    SSF_ASSERT(_SSFHTTPDUTSseSend(0) == false);
    SSFHTTPDDeInit();
}
#endif /* SSF_HTTPD_CONFIG_ENABLE_SSE */

#if SSF_HTTPD_CONFIG_ENABLE_STATIC == 1
/* --------------------------------------------------------------------------------------------- */
/* Static files: their bytes, a gzip/plain pair, a gzip-only file, a guarded one, a big one.     */
/* --------------------------------------------------------------------------------------------- */
#define SSF_HTTPD_UT_STATIC_BIG ((SSF_HTTPD_CONFIG_TX_BUF_SIZE * 3u) + 5u)
static uint8_t _utStaticBig[SSF_HTTPD_UT_STATIC_BIG];
static const uint8_t _SSFHTTPDUtStaticHtml[] = "<html>hi</html>";
static const uint8_t _SSFHTTPDUtStaticJs[] = "var a=1;";
static const uint8_t _SSFHTTPDUtStaticJsGz[] = "\x1f\x8b gz js";
static const uint8_t _SSFHTTPDUtStaticCss[] = "\x1f\x8b gz css";

/* An array's bytes, as data and dataLen, without its terminator */
#define SSF_HTTPD_UT_BYTES(a) (a), (sizeof(a) - 1u)
static SSFHTTPDStatic_t _utStatic[] =
{
    { "/", "text/html; charset=utf-8", SSF_HTTPD_UT_BYTES(_SSFHTTPDUtStaticHtml), false,
      "\"h1\"", "no-cache", false },
    { "/app.js", "text/javascript", SSF_HTTPD_UT_BYTES(_SSFHTTPDUtStaticJsGz), true,
      "\"jsgz\"", "max-age=60", false },
    { "/app.js", "text/javascript", SSF_HTTPD_UT_BYTES(_SSFHTTPDUtStaticJs), false,
      "W/\"js\"", "max-age=60", false },
    { "/s.css", "text/css", SSF_HTTPD_UT_BYTES(_SSFHTTPDUtStaticCss), true, NULL, NULL,
      false },
    { "/big", "application/octet-stream", _utStaticBig, sizeof(_utStaticBig), false,
      "\"a,b\"", NULL, false },
    { "/empty", "text/plain", NULL, 0, false, NULL, NULL, false },
    { "/priv.html", "text/html", SSF_HTTPD_UT_BYTES(_SSFHTTPDUtStaticHtml), false, NULL,
      NULL, true },
    { "/x", "text/plain", SSF_HTTPD_UT_BYTES(_SSFHTTPDUtStaticJs), false, NULL, NULL,
      false },
    { "/p", "text/plain", SSF_HTTPD_UT_BYTES(_SSFHTTPDUtStaticJs), false, NULL, NULL,
      false }
};
#define SSF_HTTPD_UT_STATIC_COUNT ((uint16_t)(sizeof(_utStatic) / sizeof(_utStatic[0])))

/* Routes beside the files: /x is a route's too, and /p only takes POST */
static const SSFHTTPDRoute_t _SSFHTTPDUtStaticRoutes[] =
{
    { "GET", "/x", _SSFHTTPDUTDoneHandler, SSF_HTTPD_BODY_NONE, 0, NULL, NULL, NULL },
    { "POST", "/p", _SSFHTTPDUTDoneHandler, SSF_HTTPD_BODY_NONE, 0, NULL, NULL, NULL },
    { "POST", "/r", _SSFHTTPDUTDoneHandler, SSF_HTTPD_BODY_NONE, 0, NULL, NULL, NULL }
};

typedef struct
{
    uint32_t authCalls;
    bool isAuthOk;
    bool isAuthSawPath;              /* staticAuthFn could read the request */
    uint32_t fallbackCalls;
    SSFHTTPHdrResponse_t resp;       /* The first response */
    const uint8_t *h;
    const uint8_t *body;
    size_t bodyLen;
    SSFHTTPDUTChild_t *uc;
} SSFHTTPDUTStatic_t;
static SSFHTTPDUTStatic_t _utSt;

/* --------------------------------------------------------------------------------------------- */
/* staticAuthFnOpt: records the call and answers _utSt.isAuthOk.                                 */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFHTTPDUTStaticAuth(void *ctx, SSFHTTPDReq_t *req)
{
    const char *path;
    size_t pathLen;

    SSF_ASSERT(ctx == &_utSt);
    _utSt.authCalls++;
    SSFHTTPDGetPath(req, &path, &pathLen);
    _utSt.isAuthSawPath = (pathLen > 0) && (path[0] == '/');
    return _utSt.isAuthOk;
}

/* --------------------------------------------------------------------------------------------- */
/* A fallback that counts its calls and answers 299.                                            */
/* --------------------------------------------------------------------------------------------- */
static void _SSFHTTPDUTStaticFallback(void *ctx, SSFHTTPDReq_t *req)
{
    (void)ctx;
    _utSt.fallbackCalls++;
    _utDone.lastReq = req;
    SSF_ASSERT(SSFHTTPDRespond(req, 299u, NULL, NULL, 0, NULL, 0));
}

/* --------------------------------------------------------------------------------------------- */
/* Sets up one listener with the files, their auth and the routes; no fallback.                  */
/* --------------------------------------------------------------------------------------------- */
static void _SSFHTTPDUTSetupStatic(void)
{
    _SSFHTTPDUTSetupDone(SSF_HTTPD_UT_DONE_RESPOND);
    _utOpts.routesOpt = _SSFHTTPDUtStaticRoutes;
    _utOpts.routeCount =
        (uint16_t)(sizeof(_SSFHTTPDUtStaticRoutes) / sizeof(_SSFHTTPDUtStaticRoutes[0]));
    _utOpts.staticOpt = _utStatic;
    _utOpts.staticCount = SSF_HTTPD_UT_STATIC_COUNT;
    _utOpts.staticAuthFnOpt = _SSFHTTPDUTStaticAuth;
    _utOpts.staticAuthCtxOpt = &_utSt;
    _utOpts.authChallengeOpt = SSF_HTTPD_UT_CHALLENGE;
    memset(&_utSt, 0, sizeof(_utSt));
    _utSt.isAuthOk = true;
}

/* --------------------------------------------------------------------------------------------- */
/* Sends request, runs the server, and parses the first response into _utSt; returns its status. */
/* --------------------------------------------------------------------------------------------- */
static uint16_t _SSFHTTPDUTStaticReq(const char *request)
{
    size_t off = 0;
    uint16_t status;

    _SSFHTTPDUTOpen(request, strlen(request));
    _utSt.uc = _SSFHTTPDUTRun(1000u);
    SSF_ASSERT(_utSt.uc != NULL);
    status = _SSFHTTPDUTNextResp(_utSt.uc, &off, strncmp(request, "HEAD ", 5u) == 0, &_utSt.resp,
                                 &_utSt.h, &_utSt.body, &_utSt.bodyLen);
    /* Nothing follows it, not even a 304's or HEAD's body */
    SSF_ASSERT(off == _utSt.uc->txLen);
    return status;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if _utSt's response has a field name.                                            */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFHTTPDUTStaticHasField(SSFCStrIn_t name)
{
    return SSFHTTPHdrFieldCount(_utSt.h, &_utSt.resp, name) > 0;
}

/* --------------------------------------------------------------------------------------------- */
/* Checks _utSt's response is a 200 of file e, its body unless isHead, with its fields.          */
/* --------------------------------------------------------------------------------------------- */
static void _SSFHTTPDUTStaticIs(const SSFHTTPDStatic_t *e, bool isHead, bool isVary)
{
    SSF_ASSERT(_utSt.resp.status == 200u);
    SSF_ASSERT(_SSFHTTPDUTHas(_utSt.h, &_utSt.resp, "content-type", e->contentType));
    SSF_ASSERT(_utSt.bodyLen == e->dataLen);
    SSF_ASSERT(isHead || (e->dataLen == 0) || (memcmp(_utSt.body, e->data, e->dataLen) == 0));
    if (isHead) SSF_ASSERT((_utSt.body - _utSt.uc->tx) == (ptrdiff_t)_utSt.uc->txLen);
    SSF_ASSERT(e->isGzip ? _SSFHTTPDUTHas(_utSt.h, &_utSt.resp, "content-encoding", "gzip") :
               (_SSFHTTPDUTStaticHasField("content-encoding") == false));
    SSF_ASSERT((e->etagOpt == NULL) ? (_SSFHTTPDUTStaticHasField("etag") == false) :
               _SSFHTTPDUTHas(_utSt.h, &_utSt.resp, "etag", e->etagOpt));
    SSF_ASSERT((e->cacheControlOpt == NULL) ?
               (_SSFHTTPDUTStaticHasField("cache-control") == false) :
               _SSFHTTPDUTHas(_utSt.h, &_utSt.resp, "cache-control", e->cacheControlOpt));
    SSF_ASSERT(isVary ? _SSFHTTPDUTHas(_utSt.h, &_utSt.resp, "vary", "Accept-Encoding") :
               (_SSFHTTPDUTStaticHasField("vary") == false));
    /* The server answers it: no handler, no request id, no doneFn */
    SSF_ASSERT((_utDone.calls == 0) && (_utDone.doneCount == 0));
}

#define SSF_HTTPD_UT_A59 "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
#define SSF_HTTPD_UT_GET(path, fields) "GET " path " HTTP/1.1\r\nHost: h\r\n" fields "\r\n"
#define SSF_HTTPD_UT_AE(v) "Accept-Encoding: " v "\r\n"

/* --------------------------------------------------------------------------------------------- */
/* Tests static files: lookup, bodies, HEAD, gzip choice, 304, auth, methods and the contract.   */
/* --------------------------------------------------------------------------------------------- */
static void _SSFHTTPDUTStatic(void)
{
    typedef struct
    {
        const char *req;
        uint16_t status;
        int8_t file;                 /* _utStatic index served, or -1 */
        bool isVary;
    } SSFHTTPDUTStaticCase_t;
    static const SSFHTTPDUTStaticCase_t cases[] =
    {
        { SSF_HTTPD_UT_GET("/", ""), 200u, 0, false },
        { "GET / HTTP/1.0\r\n\r\n", 200u, 0, false },
        { SSF_HTTPD_UT_GET("/?v=3", ""), 200u, 0, false },
        { SSF_HTTPD_UT_GET("/a/../", ""), 200u, 0, false },
        { SSF_HTTPD_UT_GET("/./app.js", SSF_HTTPD_UT_AE("identity")), 200u, 2, true },
        { SSF_HTTPD_UT_GET("/q/./../s.css", ""), 200u, 3, true },
        /* The length limit is on the path as sent: 128 characters, then 129 */
        { SSF_HTTPD_UT_GET("/" SSF_HTTPD_UT_A59 SSF_HTTPD_UT_A59 "/../s.css", ""), 200u, 3, true },
        { SSF_HTTPD_UT_GET("/a" SSF_HTTPD_UT_A59 SSF_HTTPD_UT_A59 "/../s.css", ""), 404u, -1,
          false },
        { SSF_HTTPD_UT_GET("/empty", ""), 200u, 5, false },
        { SSF_HTTPD_UT_GET("/big", ""), 200u, 4, false },
        { SSF_HTTPD_UT_GET("/App.js", ""), 404u, -1, false },
        { SSF_HTTPD_UT_GET("/app.js/", ""), 404u, -1, false },
        { SSF_HTTPD_UT_GET("/app%2Ejs", ""), 404u, -1, false },
        /* gzip is chosen when taken (RFC 9110 12.5.3) */
        { SSF_HTTPD_UT_GET("/app.js", ""), 200u, 1, true },
        { SSF_HTTPD_UT_GET("/app.js", SSF_HTTPD_UT_AE("gzip, deflate, br")), 200u, 1, true },
        { SSF_HTTPD_UT_GET("/app.js", SSF_HTTPD_UT_AE("GZIP;Q=1")), 200u, 1, true },
        { SSF_HTTPD_UT_GET("/app.js", SSF_HTTPD_UT_AE("x-gzip")), 200u, 1, true },
        { SSF_HTTPD_UT_GET("/app.js", SSF_HTTPD_UT_AE("br, gzip;q=0.5")), 200u, 1, true },
        { SSF_HTTPD_UT_GET("/app.js", SSF_HTTPD_UT_AE("gzip;q=0.001")), 200u, 1, true },
        { SSF_HTTPD_UT_GET("/app.js", SSF_HTTPD_UT_AE("*")), 200u, 1, true },
        { SSF_HTTPD_UT_GET("/app.js", SSF_HTTPD_UT_AE(" , ,gzip ;  q=1 ,")), 200u, 1, true },
        { SSF_HTTPD_UT_GET("/app.js", SSF_HTTPD_UT_AE("br") SSF_HTTPD_UT_AE("gzip")), 200u, 1,
          true },
        { SSF_HTTPD_UT_GET("/app.js", SSF_HTTPD_UT_AE("gzip;level=9")), 200u, 1, true },
        { SSF_HTTPD_UT_GET("/app.js", SSF_HTTPD_UT_AE("gzip;q=0.9x")), 200u, 1, true },
        { SSF_HTTPD_UT_GET("/app.js", SSF_HTTPD_UT_AE("gzip;q")), 200u, 1, true },
        { SSF_HTTPD_UT_GET("/app.js", SSF_HTTPD_UT_AE("gzip;q=0x")), 200u, 1, true },
        { SSF_HTTPD_UT_GET("/app.js", SSF_HTTPD_UT_AE("gzip;q=0.0000")), 200u, 1, true },
        /* else plain */
        { SSF_HTTPD_UT_GET("/app.js", SSF_HTTPD_UT_AE("gzip;q=0")), 200u, 2, true },
        { SSF_HTTPD_UT_GET("/app.js", SSF_HTTPD_UT_AE("gzip;q=0.")), 200u, 2, true },
        { SSF_HTTPD_UT_GET("/app.js", SSF_HTTPD_UT_AE("gzip;q=0.000")), 200u, 2, true },
        { SSF_HTTPD_UT_GET("/app.js", SSF_HTTPD_UT_AE("gzip ; Q=0")), 200u, 2, true },
        { SSF_HTTPD_UT_GET("/app.js", SSF_HTTPD_UT_AE("gzip;level=1;q=0")), 200u, 2, true },
        { SSF_HTTPD_UT_GET("/app.js", SSF_HTTPD_UT_AE("*;q=0")), 200u, 2, true },
        { SSF_HTTPD_UT_GET("/app.js", SSF_HTTPD_UT_AE("*, gzip;q=0")), 200u, 2, true },
        { SSF_HTTPD_UT_GET("/app.js", SSF_HTTPD_UT_AE("gzip;q=0, *")), 200u, 2, true },
        { SSF_HTTPD_UT_GET("/app.js", SSF_HTTPD_UT_AE("")), 200u, 2, true },
        { SSF_HTTPD_UT_GET("/app.js", SSF_HTTPD_UT_AE("gzipx, gzi, xgzip, br")), 200u, 2, true },
        { SSF_HTTPD_UT_GET("/app.js", SSF_HTTPD_UT_AE("*x")), 200u, 2, true },
        { SSF_HTTPD_UT_GET("/app.js", SSF_HTTPD_UT_AE("deflate;q=0.5, gzip;q=0.0")), 200u, 2,
          true },
        /* gzip only: 406 when refused */
        { SSF_HTTPD_UT_GET("/s.css", SSF_HTTPD_UT_AE("gzip")), 200u, 3, true },
        { SSF_HTTPD_UT_GET("/s.css", SSF_HTTPD_UT_AE("identity")), 406u, -1, false },
        { SSF_HTTPD_UT_GET("/s.css", SSF_HTTPD_UT_AE("gzip;q=0")), 406u, -1, false },
        /* The client's copy is current: 304, weak comparison (RFC 9110 13.1.2) */
        { SSF_HTTPD_UT_GET("/", "If-None-Match: \"h1\"\r\n"), 304u, 0, false },
        { SSF_HTTPD_UT_GET("/", "If-None-Match: W/\"h1\"\r\n"), 304u, 0, false },
        { SSF_HTTPD_UT_GET("/", "If-None-Match: \"x\", \"h1\"\r\n"), 304u, 0, false },
        { SSF_HTTPD_UT_GET("/", "If-None-Match: \"x\"\r\nIf-None-Match: \"h1\"\r\n"), 304u, 0,
          false },
        { SSF_HTTPD_UT_GET("/", "If-None-Match: *\r\n"), 304u, 0, false },
        { SSF_HTTPD_UT_GET("/", "If-None-Match: \"H1\"\r\n"), 200u, 0, false },
        { SSF_HTTPD_UT_GET("/", "If-None-Match: \"h1\r\n"), 200u, 0, false },
        { SSF_HTTPD_UT_GET("/", "If-None-Match: h1, \"h1\"\r\n"), 200u, 0, false },
        { SSF_HTTPD_UT_GET("/", "If-None-Match: W/\r\n"), 200u, 0, false },
        { SSF_HTTPD_UT_GET("/", "If-None-Match: a\"b\", \"h1\"\r\n"), 200u, 0, false },
        { SSF_HTTPD_UT_GET("/", "If-None-Match: \"h\", \"1\"\r\n"), 200u, 0, false },
        { SSF_HTTPD_UT_GET("/app.js", "If-None-Match: \"js\"\r\n" SSF_HTTPD_UT_AE("identity")),
          304u, 2, true },
        { SSF_HTTPD_UT_GET("/app.js", "If-None-Match: \"js\"\r\n"), 200u, 1, true },
        { SSF_HTTPD_UT_GET("/big", "If-None-Match: \"q\", \"a,b\"\r\n"), 304u, 4, false },
        { SSF_HTTPD_UT_GET("/s.css", "If-None-Match: *\r\n"), 304u, 3, true },
        { SSF_HTTPD_UT_GET("/empty", "If-None-Match: \"\"\r\n"), 200u, 5, false },
        /* If-Match comes first: 412 unless a tag matches, strong comparison (RFC 9110 13.1.1) */
        { SSF_HTTPD_UT_GET("/", "If-Match: \"h1\"\r\n"), 200u, 0, false },
        { SSF_HTTPD_UT_GET("/", "If-Match: *\r\n"), 200u, 0, false },
        { SSF_HTTPD_UT_GET("/", "If-Match: \"x\", \"h1\"\r\n"), 200u, 0, false },
        { SSF_HTTPD_UT_GET("/", "If-Match: W/\"x\", \"h1\"\r\n"), 200u, 0, false },
        { SSF_HTTPD_UT_GET("/", "If-Match: \"x\"\r\n"
                                "If-Match: \"h1\"\r\n"), 200u, 0, false },
        { SSF_HTTPD_UT_GET("/", "If-Match: \"x\"\r\n"), 412u, -1, false },
        { SSF_HTTPD_UT_GET("/", "If-Match: W/\"h1\"\r\n"), 412u, -1, false },
        { SSF_HTTPD_UT_GET("/", "If-Match: \"H1\"\r\n"), 412u, -1, false },
        { SSF_HTTPD_UT_GET("/", "If-Match: h1\r\n"), 412u, -1, false },
        { SSF_HTTPD_UT_GET("/", "If-Match: \"h1\r\n"), 412u, -1, false },
        { SSF_HTTPD_UT_GET("/", "If-Match: \r\n"), 412u, -1, false },
        { SSF_HTTPD_UT_GET("/", "If-Match: \"x\"\r\n"
                                "If-None-Match: \"h1\"\r\n"), 412u, -1, false },
        { SSF_HTTPD_UT_GET("/", "If-None-Match: \"h1\"\r\n"
                                "If-Match: \"h1\"\r\n"), 304u, 0, false },
        { SSF_HTTPD_UT_GET("/big", "If-Match: \"q\", \"a,b\"\r\n"), 200u, 4, false },
        { SSF_HTTPD_UT_GET("/app.js", "If-Match: \"jsgz\"\r\n"), 200u, 1, true },
        { SSF_HTTPD_UT_GET("/app.js", "If-Match: \"jsgz\"\r\n"
                                SSF_HTTPD_UT_AE("identity")), 412u, -1, false },
        { SSF_HTTPD_UT_GET("/app.js", "If-Match: \"js\"\r\n"
                                SSF_HTTPD_UT_AE("identity")), 412u, -1, false },
        { SSF_HTTPD_UT_GET("/app.js", "If-Match: W/\"js\"\r\n"
                                SSF_HTTPD_UT_AE("identity")), 412u, -1, false },
        { SSF_HTTPD_UT_GET("/app.js", "If-Match: *\r\n"
                                SSF_HTTPD_UT_AE("identity")), 200u, 2, true },
        { SSF_HTTPD_UT_GET("/empty", "If-Match: \"x\"\r\n"), 412u, -1, false },
        { SSF_HTTPD_UT_GET("/empty", "If-Match: \"\"\r\n"), 412u, -1, false },
        { SSF_HTTPD_UT_GET("/empty", "If-Match: *\r\n"), 200u, 5, false },
        /* but not where the answer without it would not be 2xx (RFC 9110 13.2.1) */
        { SSF_HTTPD_UT_GET("/nope", "If-Match: \"x\"\r\n"), 404u, -1, false },
        { SSF_HTTPD_UT_GET("/s.css", "If-Match: \"x\"\r\n"
                                SSF_HTTPD_UT_AE("identity")), 406u, -1, false },
        { "PUT / HTTP/1.1\r\nHost: h\r\nIf-Match: \"x\"\r\n\r\n", 405u, -1, false },
        { SSF_HTTPD_UT_GET("/x", "If-Match: \"x\"\r\n"), 200u, -2, false },  /* A route's */
        /* Methods: a file is served to GET and HEAD only; a route comes first */
        { "POST / HTTP/1.1\r\nHost: h\r\n\r\n", 405u, -1, false },
        { "OPTIONS /app.js HTTP/1.1\r\nHost: h\r\n\r\n", 204u, -1, false },
        { SSF_HTTPD_UT_GET("/x", ""), 200u, -2, false },
        { SSF_HTTPD_UT_GET("/p", ""), 200u, 8, false },
        { "POST /p HTTP/1.1\r\nHost: h\r\n\r\n", 200u, -2, false },
        { "PUT /p HTTP/1.1\r\nHost: h\r\n\r\n", 405u, -1, false },
        { "PUT /r HTTP/1.1\r\nHost: h\r\n\r\n", 405u, -1, false },
        /* A file takes no body */
        { "GET / HTTP/1.1\r\nHost: h\r\nContent-Length: 2\r\n\r\nab", 413u, -1, false },
        { "GET / HTTP/1.1\r\nHost: h\r\nContent-Length: 0\r\n\r\n", 200u, 0, false }
    };
    static char longPath[SSF_HTTPD_STATIC_PATH_MAX_LEN + 64u];
    static SSFHTTPDStatic_t bad[2];
    static char longValue[SSF_HTTPD_STATIC_VALUE_MAX_LEN + 2u];
    static char etag65[SSF_HTTPD_STATIC_VALUE_MAX_LEN + 2u];   /* A tag one too long */
    static uint32_t i;               /* static: kept across the assertion longjmps */
    uint32_t j;

    for (i = 0; i < sizeof(_utStaticBig); i++) _utStaticBig[i] = (uint8_t)((i * 11u) + (i >> 8));

    for (i = 0; i < (sizeof(cases) / sizeof(cases[0])); i++)
    {
        bool isHead;

        for (j = 0; j < 2u; j++)
        {
            /* j 1: the same as HEAD, where it is GET */
            static char req[256];

            if ((j == 1u) && (strncmp(cases[i].req, "GET ", 4u) != 0)) continue;
            isHead = (j == 1u);
            SSF_ASSERT(strlen(cases[i].req) < (sizeof(req) - 1u));
            if (isHead) (void)snprintf(req, sizeof(req), "HEAD %s", &cases[i].req[4]);
            else (void)snprintf(req, sizeof(req), "%s", cases[i].req);
            _SSFHTTPDUTSetupStatic();
            SSF_ASSERT(_SSFHTTPDUTStaticReq(req) == cases[i].status);
            if (cases[i].status == 304u)
            {
                const SSFHTTPDStatic_t *e = &_utStatic[cases[i].file];

                /* Validator and cache fields only (RFC 9110 15.4.5) */
                SSF_ASSERT(_utSt.bodyLen == 0);
                SSF_ASSERT((e->etagOpt == NULL) ? (_SSFHTTPDUTStaticHasField("etag") == false) :
                           _SSFHTTPDUTHas(_utSt.h, &_utSt.resp, "etag", e->etagOpt));
                SSF_ASSERT((e->cacheControlOpt == NULL) ||
                           _SSFHTTPDUTHas(_utSt.h, &_utSt.resp, "cache-control",
                                          e->cacheControlOpt));
                SSF_ASSERT(_SSFHTTPDUTStaticHasField("content-type") == false);
                SSF_ASSERT(_SSFHTTPDUTStaticHasField("content-encoding") == false);
                SSF_ASSERT(cases[i].isVary ?
                           _SSFHTTPDUTHas(_utSt.h, &_utSt.resp, "vary", "Accept-Encoding") :
                           (_SSFHTTPDUTStaticHasField("vary") == false));
            }
            else if (cases[i].file >= 0) _SSFHTTPDUTStaticIs(&_utStatic[cases[i].file], isHead,
                                                             cases[i].isVary);
            else if (cases[i].file == -2) SSF_ASSERT(_utDone.calls == 1u);
            if ((cases[i].status == 405u) || (cases[i].status == 204u))
            {
                SSF_ASSERT(_SSFHTTPDUTHas(_utSt.h, &_utSt.resp, "allow",
                                          (strstr(cases[i].req, "/p ") != NULL) ?
                                          "GET, POST, HEAD, OPTIONS" :
                                          ((strstr(cases[i].req, "/r ") != NULL) ?
                                           "POST, OPTIONS" : "GET, HEAD, OPTIONS")));
            }
            SSF_ASSERT(_utSt.authCalls == 0);
            SSFHTTPDDeInit();
        }
    }

    /* The connection is kept, and a big file is sent whole in any piece size */
    for (j = 0; j < 3u; j++)
    {
        static const char two[] = SSF_HTTPD_UT_GET("/big", "") SSF_HTTPD_UT_GET("/", "");
        static uint8_t got[SSF_HTTPD_UT_STATIC_BIG];
        SSFHTTPDUTFrame_t f;
        size_t gotLen;
        size_t off = 0;

        _SSFHTTPDUTSetupStatic();
        _utScript.txChunk = (j == 0) ? 0 : ((j == 1u) ? 1u : 7u);
        _SSFHTTPDUTOpen(two, sizeof(two) - 1u);
        _utSt.uc = _SSFHTTPDUTRun(3000u);
        SSF_ASSERT(_SSFHTTPDUTOutResp(_utSt.uc, &off, false, &_utSt.resp, &f, got, sizeof(got),
                                      &gotLen) == 200u);
        SSF_ASSERT((f == SSF_HTTPD_UT_FRAME_LENGTH) && (gotLen == sizeof(_utStaticBig)));
        SSF_ASSERT(memcmp(got, _utStaticBig, gotLen) == 0);
        SSF_ASSERT(_SSFHTTPDUTOutResp(_utSt.uc, &off, false, &_utSt.resp, &f, got, sizeof(got),
                                      &gotLen) == 200u);
        SSF_ASSERT((gotLen == (sizeof(_SSFHTTPDUtStaticHtml) - 1u)) &&
                   (memcmp(got, _SSFHTTPDUtStaticHtml, gotLen) == 0));
        SSF_ASSERT(off == _utSt.uc->txLen);
        SSFHTTPDDeInit();
    }

    /* A guarded file asks staticAuthFnOpt first: 401 and WWW-Authenticate if refused */
    for (j = 0; j < 4u; j++)
    {
        _SSFHTTPDUTSetupStatic();
        _utSt.isAuthOk = ((j & 1u) == 1u);
        SSF_ASSERT(_SSFHTTPDUTStaticReq((j < 2u) ? SSF_HTTPD_UT_GET("/priv.html", "") :
                                        "HEAD /priv.html HTTP/1.1\r\nHost: h\r\n\r\n") ==
                   (_utSt.isAuthOk ? 200u : 401u));
        SSF_ASSERT((_utSt.authCalls == 1u) && _utSt.isAuthSawPath);
        if (_utSt.isAuthOk) _SSFHTTPDUTStaticIs(&_utStatic[6], j >= 2u, false);
        else SSF_ASSERT(_SSFHTTPDUTHas(_utSt.h, &_utSt.resp, "www-authenticate",
                                       SSF_HTTPD_UT_CHALLENGE));
        SSFHTTPDDeInit();
    }
    /* Before a body is refused, which then closes */
    _SSFHTTPDUTSetupStatic();
    _utSt.isAuthOk = false;
    SSF_ASSERT(_SSFHTTPDUTStaticReq("GET /priv.html HTTP/1.1\r\nHost: h\r\nContent-Length: 1\r\n"
                                    "\r\na") == 401u);
    SSF_ASSERT(_utSt.uc->isOpen == false);
    SSFHTTPDDeInit();

    /* Routes, then files, then the fallback, which also gets other methods at a file's path */
    for (j = 0; j < 4u; j++)
    {
        static const char *const reqs[] =
        {
            SSF_HTTPD_UT_GET("/", ""), SSF_HTTPD_UT_GET("/nope", ""),
            "POST / HTTP/1.1\r\nHost: h\r\n\r\n", SSF_HTTPD_UT_GET("/x", "")
        };
        static const uint16_t status[] = { 200u, 299u, 299u, 200u };

        _SSFHTTPDUTSetupStatic();
        _utOpts.fallbackFnOpt = _SSFHTTPDUTStaticFallback;
        SSF_ASSERT(_SSFHTTPDUTStaticReq(reqs[j]) == status[j]);
        SSF_ASSERT(_utSt.fallbackCalls == ((status[j] == 299u) ? 1u : 0));
        SSF_ASSERT(_utDone.calls == ((j == 3u) ? 1u : 0));
        SSFHTTPDDeInit();
    }

    /* A path longer than any file's is not looked up, even if dot segments would shorten */
    /* it: "/" then "./"s, one byte over the longest, then the longest                     */
    for (j = 0; j < 2u; j++)
    {
        size_t len = SSF_HTTPD_STATIC_PATH_MAX_LEN + 1u - j;
        size_t k;

        memset(longPath, 0, sizeof(longPath));
        memcpy(longPath, "GET /", 5u);
        for (k = 1u; k < len; k++) longPath[4u + k] = ((k & 1u) == 1u) ? '.' : '/';
        (void)snprintf(&longPath[4u + len], sizeof(longPath) - 4u - len,
                       " HTTP/1.1\r\nHost: h\r\n\r\n");
        _SSFHTTPDUTSetupStatic();
        SSF_ASSERT(_SSFHTTPDUTStaticReq(longPath) == ((j == 0) ? 404u : 200u));
        if (j == 1u) _SSFHTTPDUTStaticIs(&_utStatic[0], false, false);
        SSFHTTPDDeInit();
    }

    /* The largest head fits: every field at its longest, and CORS fields if built; the check */
    /* parses its 13 fields                                                                   */
    if (SSF_HTTP_CONFIG_MAX_FIELDS >= 13u)
    {
        static char server[SSF_HTTPD_SERVER_NAME_MAX_LEN + 1u];
        static char reqBig[256];
#if SSF_HTTPD_CONFIG_ENABLE_CORS == 1
        static char origin[SSF_HTTPD_ORIGIN_MAX_LEN + 1u];
        static char expose[SSF_HTTPD_CORS_LIST_MAX_LEN + 1u];
        static SSFCStrIn_t origins[1];
        static SSFHTTPDCORS_t cors;
#endif

        memset(server, 's', sizeof(server) - 1u);
        memset(longValue, 'v', SSF_HTTPD_STATIC_VALUE_MAX_LEN);
        longValue[0] = '"';
        longValue[SSF_HTTPD_STATIC_VALUE_MAX_LEN - 1u] = '"';
        longValue[SSF_HTTPD_STATIC_VALUE_MAX_LEN] = 0;
        memset(bad, 0, sizeof(bad));
        for (j = 0; j < 2u; j++)
        {
            bad[j].path = "/";
            bad[j].contentType = longValue;
            bad[j].data = _utStaticBig;
            bad[j].dataLen = sizeof(_utStaticBig);
            bad[j].isGzip = (j == 1u);
            bad[j].etagOpt = longValue;
            bad[j].cacheControlOpt = longValue;
        }
        _SSFHTTPDUTSetupStatic();
        _utOpts.staticOpt = bad;
        _utOpts.staticCount = 2u;
        _utOpts.serverNameOpt = server;
        _utOpts.unixNowFnOpt = _SSFHTTPDUTNow;
        _utNowOk = true;
        _utNow = SSF_TICKS_PER_SEC * 2000000000ull;
#if SSF_HTTPD_CONFIG_ENABLE_CORS == 1
        memset(origin, 'o', sizeof(origin) - 1u);
        memcpy(origin, "http://", 7u);
        memset(expose, 'e', sizeof(expose) - 1u);
        origins[0] = origin;
        memset(&cors, 0, sizeof(cors));
        cors.allowedOrigins = origins;
        cors.allowedOriginCount = 1u;
        cors.allowCredentials = true;
        cors.exposeHeadersOpt = expose;
        _utOpts.corsOpt = &cors;
        (void)snprintf(reqBig, sizeof(reqBig), "GET / HTTP/1.0\r\nOrigin: %s\r\n"
                       "Connection: keep-alive\r\n\r\n", origin);
#else
        (void)snprintf(reqBig, sizeof(reqBig), "GET / HTTP/1.0\r\n"
                       "Connection: keep-alive\r\n\r\n");
#endif
        SSF_ASSERT(_SSFHTTPDUTStaticReq(reqBig) == 200u);
        SSF_ASSERT(_SSFHTTPDUTHas(_utSt.h, &_utSt.resp, "content-encoding", "gzip"));
        SSF_ASSERT(_SSFHTTPDUTStaticHasField("date"));
#if SSF_HTTPD_CONFIG_ENABLE_CORS == 1
        SSF_ASSERT(_SSFHTTPDUTStaticHasField("access-control-expose-headers"));
#endif
        SSFHTTPDDeInit();
    }

    /* The contract: each file, a path's pair, and the auth they need */
    memset(longValue, 'v', sizeof(longValue) - 1u);
    longValue[sizeof(longValue) - 1u] = 0;
    memset(longPath, 'p', SSF_HTTPD_STATIC_PATH_MAX_LEN + 1u);
    longPath[0] = '/';
    longPath[SSF_HTTPD_STATIC_PATH_MAX_LEN + 1u] = 0;
    memset(etag65, 'v', sizeof(etag65) - 1u);
    etag65[0] = '"';
    etag65[sizeof(etag65) - 2u] = '"';
    for (i = 0; i < 33u; i++)
    {
        _SSFHTTPDUTSetupStatic();
        bad[0] = _utStatic[0];
        bad[1] = _utStatic[2];
        _utOpts.staticOpt = bad;
        _utOpts.staticCount = 1u;
        switch (i)
        {
        case 0: bad[0].path = NULL; break;
        case 1: bad[0].path = ""; break;
        case 2: bad[0].path = "a"; break;
        case 3: bad[0].path = "/a?b"; break;
        case 4: bad[0].path = "/a#b"; break;
        case 5: bad[0].path = "/a b"; break;
        case 6: bad[0].path = "/a/../b"; break;
        case 7: bad[0].path = "/./a"; break;
        case 8: bad[0].path = "/a/."; break;
        case 9: bad[0].path = longPath; break;
        case 10: bad[0].contentType = NULL; break;
        case 11: bad[0].contentType = ""; break;
        case 12: bad[0].contentType = longValue; break;
        case 13: bad[0].contentType = "text/html\r\nX: y"; break;
        case 14: bad[0].data = NULL; break;
        case 15: bad[0].etagOpt = "h1"; break;
        case 16: bad[0].etagOpt = "\"h1"; break;
        case 17: bad[0].etagOpt = "W/h1"; break;
        case 18: bad[0].etagOpt = "\"a\"b\""; break;
        case 19: bad[0].etagOpt = "\"a b\""; break;
        case 20: bad[0].etagOpt = longValue; break;
        case 21: bad[0].etagOpt = "w/\"a\""; break;
        case 22: bad[0].etagOpt = "\""; break;
        case 23: bad[0].cacheControlOpt = ""; break;
        case 24: bad[0].cacheControlOpt = longValue; break;
        case 25: _utOpts.staticCount = 2u; bad[1].path = "/"; bad[1].isGzip = false; break;
        case 26: _utOpts.staticCount = 2u; bad[1].path = "/"; bad[1].isGzip = true;
                 bad[1].isAuth = true; break;
        case 27: bad[0].isAuth = true; _utOpts.staticAuthFnOpt = NULL; break;
        case 28: bad[0].isAuth = true; _utOpts.authChallengeOpt = NULL; break;
        case 29: _utOpts.staticOpt = NULL; break;
        case 30: bad[0].etagOpt = "\"a\x7f\""; break;
        case 31: bad[0].etagOpt = "h1\""; break;
        case 32: bad[0].etagOpt = etag65; break;
        default: SSF_ERROR();
        }
        SSFHTTPDInit();
        _SSFHTTPDUTStartAsserts();
        SSFHTTPDDeInit();
    }
    /* The longest values, an empty tag and a weak one are taken; a pair may share a path */
    for (i = 0; i < 4u; i++)
    {
        _SSFHTTPDUTSetupStatic();
        bad[0] = _utStatic[0];
        bad[1] = _utStatic[2];
        bad[1].path = "/";
        bad[1].isGzip = true;
        _utOpts.staticOpt = bad;
        _utOpts.staticCount = 2u;
        memset(longPath, 'p', sizeof(longPath));
        longPath[0] = '/';
        longPath[SSF_HTTPD_STATIC_PATH_MAX_LEN] = 0;
        longValue[SSF_HTTPD_STATIC_VALUE_MAX_LEN] = 0;
        if (i == 0) { bad[0].path = longPath; bad[1].path = longPath; }
        if (i == 1u) { bad[0].contentType = longValue; bad[0].cacheControlOpt = longValue; }
        if (i == 2u) bad[0].etagOpt = "\"\"";
        if (i == 3u) bad[0].etagOpt = "W/\"!#~\"";
        _SSFHTTPDUTOpen("", 0);
        SSFHTTPDDeInit();
        longValue[SSF_HTTPD_STATIC_VALUE_MAX_LEN] = 'v';
    }
}
#endif /* SSF_HTTPD_CONFIG_ENABLE_STATIC */

/* --------------------------------------------------------------------------------------------- */
/* Runs every test once.                                                                         */
/* --------------------------------------------------------------------------------------------- */
static void _SSFHTTPDUTPass(void)
{
    _SSFHTTPDUTLifecycle();
#if SSF_HTTPD_CONFIG_ENABLE_HEAP == 1
    _SSFHTTPDUTHeap();
#endif
    _SSFHTTPDUTAdmission();
    /* The checks parse responses with ssfhttphdr, so it must hold their fields */
    if (SSF_HTTP_CONFIG_MAX_FIELDS >= 8u)
    {
        _SSFHTTPDUTHeads();
        _SSFHTTPDUTTimeouts();
        _SSFHTTPDUTRouting();
        _SSFHTTPDUTRespond();
        _SSFHTTPDUTEviction();
        _SSFHTTPDUTBodies();
        _SSFHTTPDUTExpect();
        _SSFHTTPDUTDone();
        _SSFHTTPDUTStreamed();
        _SSFHTTPDUTFullHead();
        _SSFHTTPDUTRespStream();
        _SSFHTTPDUTAuth();
        _SSFHTTPDUTHosts();
#if SSF_HTTPD_CONFIG_ENABLE_SSE == 1
        _SSFHTTPDUTSse();
#endif
#if SSF_HTTPD_CONFIG_ENABLE_STATIC == 1
        _SSFHTTPDUTStatic();
#endif
#if SSF_HTTPD_CONFIG_ENABLE_CORS == 1
        /* CORS heads have up to 12 fields */
        if (SSF_HTTP_CONFIG_MAX_FIELDS >= 12u) _SSFHTTPDUTCors();
#endif
    }
}
#endif /* SSF_CONFIG_HTTPD_UNIT_TEST */

/* --------------------------------------------------------------------------------------------- */
/* Performs the ssfhttpd unit test.                                                              */
/* --------------------------------------------------------------------------------------------- */
void SSFHTTPDUnitTest(void)
{
    /* Every test twice: as written, then with every byte in its own recv() and send() */
    for (_utIsStress = false; ; _utIsStress = true)
    {
        _SSFHTTPDUTPass();
        if (_utIsStress) break;
    }
}