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
#include <string.h>
#include "ssfport.h"
#include "ssf.h"
#include "ssfassert.h"
#include "ssfnet.h"
#include "ssfhttpd.h"

#if SSF_CONFIG_HTTPD_UNIT_TEST == 1

/* --------------------------------------------------------------------------------------------- */
/* Mock listener: records calls; listen() may be told to fail, and picks port 8000 + n for 0.    */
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
} SSFHTTPDUTListener_t;

/* Mock child transport */
typedef struct
{
    SSFNetTransport_t transport;     /* Must be first */
} SSFHTTPDUTChild_t;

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
/* Mock accept(): nothing is ever pending.                                                       */
/* --------------------------------------------------------------------------------------------- */
static SSFNetIOResult_t _SSFHTTPDUTAccept(SSFNetListener_t *l, SSFNetTransport_t *child,
                                          SSFNetAddr_t *peerOutOpt)
{
    SSF_REQUIRE(l != NULL);
    SSF_REQUIRE(child != NULL);

    (void)peerOutOpt;
    return (((SSFHTTPDUTListener_t *)l)->isListening) ? SSF_NET_IO_WANT_READ : SSF_NET_IO_ERROR;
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
    { _utOpts.children[i] = &_utChildren[i].transport; }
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
/* Performs the ssfhttpd unit test.                                                              */
/* --------------------------------------------------------------------------------------------- */
void SSFHTTPDUnitTest(void)
{
    _SSFHTTPDUTLifecycle();
}
#endif /* SSF_CONFIG_HTTPD_UNIT_TEST */
