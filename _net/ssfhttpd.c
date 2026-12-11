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

/* --------------------------------------------------------------------------------------------- */
/* Defines and typedefs                                                                          */
/* --------------------------------------------------------------------------------------------- */
/* One connection slot; its buffers are fixed in size and never allocated */
typedef struct
{
    SSFNetTransport_t *transport;    /* The child it accepts into, from the options */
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
    SSF_REQUIRE(_ssfhttpd.isInit);

    if (_ssfhttpd.isRunning == false) return;
    _SSFHTTPDCloseListeners(_ssfhttpd.opts.listenerCount);
    _ssfhttpd.isRunning = false;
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
