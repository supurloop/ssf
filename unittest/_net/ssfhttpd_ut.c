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
    size_t txChunk;                  /* Most bytes per send(); 0 => no limit */
    bool isSendStall;                /* Every send() is WANT_WRITE */
    bool isSendAlternate;            /* Every other send() is WANT_WRITE */
    SSFPortTick_t sendGap;           /* send() is WANT_WRITE until this long after the last */
    SSFNetIOResult_t sendFailResult; /* If not SUCCESS, every send() returns it */
    uint32_t shutdownWaits;          /* WANT_WRITE results before shutdown() ends */
    SSFNetIOResult_t shutdownResult; /* shutdown()'s final result */
} SSFHTTPDUTScript_t;

#define SSF_HTTPD_UT_TX_CAP (4096u)

/* Mock child transport */
typedef struct
{
    SSFNetTransport_t transport;     /* Must be first */
    bool isOpen;
    uint32_t closeCount;
    SSFHTTPDUTScript_t script;
    SSFPortTick_t lastSend;
    size_t rxPos;
    uint32_t recvCount;
    uint32_t sendCount;
    uint32_t shutdownCount;
    uint8_t tx[SSF_HTTPD_UT_TX_CAP];  /* Bytes the server sent */
    size_t txLen;
} SSFHTTPDUTChild_t;

static SSFHTTPDUTScript_t _utScript;   /* Copied into each child accept() adopts into */

static SSFHTTPDUTListener_t _utListeners[SSF_HTTPD_CONFIG_MAX_LISTENERS + 1u];
static SSFHTTPDUTChild_t _utChildren[SSF_HTTPD_CONFIG_MAX_CONNS];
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
    SSFHTTPDUTChild_t *uc = (SSFHTTPDUTChild_t *)child;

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
    SSFHTTPDUTChild_t *uc = (SSFHTTPDUTChild_t *)t;
    size_t n;

    SSF_REQUIRE(t != NULL);
    SSF_REQUIRE(bufOut != NULL);
    SSF_REQUIRE(bufSize > 0);
    SSF_REQUIRE(gotOut != NULL);
    SSF_REQUIRE(uc->isOpen);

    uc->recvCount++;
    *gotOut = 0;
    n = uc->script.rxDataLen - uc->rxPos;
    if (n == 0) return uc->script.rxEndResult;
    if ((uc->script.rxChunk != 0) && (n > uc->script.rxChunk)) n = uc->script.rxChunk;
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
    SSFHTTPDUTChild_t *uc = (SSFHTTPDUTChild_t *)t;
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
    if (uc->script.isSendAlternate && ((uc->sendCount & 1u) == 1u)) return SSF_NET_IO_WANT_WRITE;
    if ((SSFPortGetTick64() - uc->lastSend) < uc->script.sendGap) return SSF_NET_IO_WANT_WRITE;
    uc->lastSend = SSFPortGetTick64();
    if ((uc->script.txChunk != 0) && (n > uc->script.txChunk)) n = uc->script.txChunk;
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
    SSFHTTPDUTChild_t *uc = (SSFHTTPDUTChild_t *)t;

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
    SSFHTTPDUTChild_t *uc = (SSFHTTPDUTChild_t *)t;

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
    { NULL, "/b/:id", _SSFHTTPDUTHandler, SSF_HTTPD_BODY_BUFFERED, 100u, NULL, NULL, NULL },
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
    for (i = 0; i < SSF_HTTPD_CONFIG_MAX_CONNS; i++)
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
    _utOpts.keepAliveIdle = SSF_TICKS_PER_SEC;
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

    for (i = 0; i < SSF_HTTPD_CONFIG_MAX_CONNS; i++) { if (_utChildren[i].isOpen) n++; }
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
    _SSFHTTPDUTSetup(1u); _utOpts.headTimeout = 0; _SSFHTTPDUTStartAsserts();
    _SSFHTTPDUTSetup(1u); _utOpts.bodyIdleTimeout = 0; _SSFHTTPDUTStartAsserts();
    _SSFHTTPDUTSetup(1u); _utOpts.sendIdleTimeout = 0; _SSFHTTPDUTStartAsserts();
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
    bad[0] = _utRoutes[0]; bad[0].bodyMode = SSF_HTTPD_BODY_MAX; _SSFHTTPDUTStartAsserts();
    bad[0] = _utRoutes[0]; bad[0].bodyMode = SSF_HTTPD_BODY_MIN; _SSFHTTPDUTStartAsserts();
    bad[0] = _utRoutes[2]; bad[0].bodyInFnOpt = NULL; _SSFHTTPDUTStartAsserts();
    bad[0] = _utRoutes[1]; bad[0].bodyInFnOpt = _SSFHTTPDUTBodyIn; _SSFHTTPDUTStartAsserts();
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
    for (i = 0; i < SSF_HTTPD_CONFIG_MAX_CONNS; i++)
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
    memset(&buf[n], 'a', targetLen); n += targetLen;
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
    _utOpts.sendIdleTimeout = t50;
    _utScript.txChunk = 16u;
    _utScript.sendGap = t50 / 2u;
    _SSFHTTPDUTOpen(ok, sizeof(ok) - 1u);
    start = SSFPortGetTick64();
    uc = _SSFHTTPDUTRun(5000u);
    SSF_ASSERT((SSFPortGetTick64() - start) > (t50 * 2u));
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
/* Performs the ssfhttpd unit test.                                                              */
/* --------------------------------------------------------------------------------------------- */
void SSFHTTPDUnitTest(void)
{
    _SSFHTTPDUTLifecycle();
    _SSFHTTPDUTAdmission();
    /* The checks parse responses with ssfhttphdr, so it must hold their fields */
    if (SSF_HTTP_CONFIG_MAX_FIELDS >= 8u)
    {
        _SSFHTTPDUTHeads();
        _SSFHTTPDUTTimeouts();
    }
}
#endif /* SSF_CONFIG_HTTPD_UNIT_TEST */
