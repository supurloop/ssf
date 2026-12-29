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
#include "ssfhex.h"
#include "ssfmatch.h"
#include "ssfuri.h"
#include "ssfbase64.h"
#include "ssfcrypt.h"
#include "ssfstr.h"

/* --------------------------------------------------------------------------------------------- */
/* Defines and typedefs                                                                          */
/* --------------------------------------------------------------------------------------------- */
/* Connection slot states */
typedef enum
{
    SSF_HTTPD_CONN_FREE,             /* Child idle, ready to accept into */
    SSF_HTTPD_CONN_IDLE,             /* Kept alive, no request begun; keepAliveIdle's deadline */
    SSF_HTTPD_CONN_READ_HEAD,        /* Receiving a request head; deadline is headTimeout's */
    SSF_HTTPD_CONN_READ_BODY,        /* Receiving a request body; bodyIdleTimeout's deadline */
    SSF_HTTPD_CONN_HANDLER,          /* The app's handler is running */
    SSF_HTTPD_CONN_SEND,             /* Sending tx; deadline is sendIdleTimeout's */
    SSF_HTTPD_CONN_SHUTDOWN,         /* Ending the stream before close; sendIdleTimeout's */
    SSF_HTTPD_CONN_LINGER            /* Reading and discarding until the client closes */
} SSFHTTPDConnState_t;

#define SSF_HTTPD_REQ_MAGIC (0x48545251ul)
#define SSF_HTTPD_REQ_SLOT_BITS (8u)                 /* A request id is generation, slot */
#define SSF_HTTPD_REQ_GEN_MASK (0xFFFFFFul)
#define SSF_HTTPD_CORS_NONE (0xFFu)                  /* No allowed origin */
#define SSF_HTTPD_IP_LITERAL_MAX_LEN (64u)          /* Longest Host IP-literal; IPv6 is 47 */

/* How the request body is framed */
typedef enum
{
    SSF_HTTPD_FRAME_NONE,            /* No body */
    SSF_HTTPD_FRAME_LENGTH,          /* Content-Length bytes, more than 0 */
    SSF_HTTPD_FRAME_CHUNKED          /* Transfer-Encoding: chunked */
} SSFHTTPDFrame_t;

typedef struct SSFHTTPDConn SSFHTTPDConn_t;

/* The handle a handler gets; one per slot */
struct SSFHTTPDReq
{
    uint32_t magic;
    SSFHTTPDConn_t *conn;
};

/* One connection slot; its buffers are fixed in size */
struct SSFHTTPDConn
{
    SSFNetTransport_t *transport;    /* The child it accepts into, from the options */
    SSFHTTPDConnState_t state;
    uint8_t listenerIndex;           /* The listener that accepted it */
    SSFPortTick_t deadline;          /* When the current state times out */
    size_t rxLen;
    size_t txLen;
    size_t txOff;                    /* tx bytes already sent */
    SSFNetAddr_t peer;
    uint16_t requestCount;           /* Requests begun on this connection */
    bool isHead;                     /* The request is HEAD: no body is sent */
    bool isClose;                    /* Close after this response */
    bool isKeepAlive10;              /* An HTTP/1.0 request asked to be kept alive */
    uint8_t corsIdx;                 /* The request's allowed origin, or SSF_HTTPD_CORS_NONE */
    SSFHTTPHdrRequest_t head;        /* The parsed request head, in rx */
    SSFHTTPDFrame_t frame;
    uint64_t contentLength;          /* LENGTH: the body's length */
    size_t bodyLen;                  /* Body bytes in rx right after the head */
    uint64_t bodyCap;                /* Most body bytes the route takes */
    uint64_t bodyTotal;              /* CHUNKED: body bytes decoded so far */
    bool isChunkDone;                /* STREAMED CHUNKED: the last chunk is decoded */
    SSFHTTPDBodyInFn_t bodyInFn;     /* STREAMED: where the body goes; NULL => BUFFERED */
    size_t rawOff;                   /* CHUNKED: next undecoded byte in rx */
    size_t consumeLen;               /* rx bytes of this request, once its body is read */
    bool isExpect100;                /* The client waits for 100 Continue before its body */
    bool isInHandler;                /* The request's handler or authFnOpt is running */
    bool isInAuth;                   /* The route's authFnOpt is running */
    bool isReqLive;                  /* The app has the request and doneFn has not ended it */
    uint32_t reqGen;                 /* The request's generation, 1..SSF_HTTPD_REQ_GEN_MASK */
    SSFHTTPHdrChunked_t dec;
    SSFHTTPDBodyOutFn_t bodyOutFn;   /* Streamed response body still to come; NULL => all in tx */
    void *bodyOutCtx;
    uint64_t outLeft;                /* Streamed body bytes still due, or SSF_HTTPD_LEN_UNKNOWN */
    bool isOutChunked;               /* The streamed body is sent chunked */
    const uint8_t *outData;          /* Static file: the next bytes of the body to send */
    bool isSse;                      /* The response is an SSE stream for SSFHTTPDSSESend */
    bool isSseEnd;                   /* SSE: SSFHTTPDSSEEnd was called; done once tx is sent */
    bool isSseWant;                  /* SSE: a send found no room, so sseReadyFn is due */
    SSFPortTick_t sseKeepAt;         /* SSE: when a keep-alive is due; set by each send */
    SSFHTTPDSSEReadyFn_t sseReadyFn;
    void *sseCtx;
    SSFHTTPDHandlerFn_t handler;     /* Runs once the body is read */
    void *handlerCtx;
    SSFHTTPDReq_t req;
    const char *path;                /* NUL-terminated after the query; ends at '?' or '#' */
    size_t pathLen;
    const char *queryOpt;            /* After '?', NUL-terminated; NULL => no query */
    size_t queryLen;
    SSFMatchParam_t params[SSF_HTTPD_CONFIG_MAX_ROUTE_PARAMS];  /* Of the route run */
    uint32_t paramCount;
    uint8_t rx[SSF_HTTPD_CONFIG_RX_BUF_SIZE];
    uint8_t tx[SSF_HTTPD_CONFIG_TX_BUF_SIZE];
};

typedef struct
{
    bool isInit;
    bool isRunning;
    SSFHTTPDOpts_t opts;             /* Copy; locals hold the bound addresses */
#if SSF_HTTPD_CONFIG_ENABLE_HEAP == 1
    SSFHTTPDConn_t *conns;           /* MAX_CONNS slots; NULL until the first Start */
#else
    SSFHTTPDConn_t conns[SSF_HTTPD_CONFIG_MAX_CONNS];
#endif /* SSF_HTTPD_CONFIG_ENABLE_HEAP */
    SSFNetTransport_t *spare;        /* Idle child that lets a waiting connection evict one */
    uint8_t callbackDepth;           /* > 0 while a handler or doneFn runs */
} SSFHTTPDServer_t;

/* --------------------------------------------------------------------------------------------- */
/* Module variables                                                                              */
/* --------------------------------------------------------------------------------------------- */
static SSFHTTPDServer_t _ssfhttpd;

#if (SSF_HTTPD_CONFIG_ENABLE_HEAP == 1) && (SSF_CONFIG_HTTPD_UNIT_TEST == 1)
bool _ssfhttpdAllocFailForTest;
uint32_t _ssfhttpdAllocCountForTest;
uint32_t _ssfhttpdFreeCountForTest;
#endif

/* Methods the server knows without a route naming them (RFC 9110 9); CONNECT is refused */
static const char *const _ssfhttpdStdMethods[] =
{ "GET", "HEAD", "POST", "PUT", "DELETE", "PATCH", "OPTIONS" };

/* --------------------------------------------------------------------------------------------- */
/* Returns the length of the NUL-terminated str.                                                 */
/* --------------------------------------------------------------------------------------------- */
static size_t _SSFHTTPDStrLen(SSFCStrIn_t str)
{
    size_t len;

    SSF_REQUIRE(str != NULL);

    SSF_ASSERT(SSFStrLen(str, SIZE_MAX, &len));
    return len;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if the NUL-terminated str1 and str2 are equal.                                   */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFHTTPDStrEq(SSFCStrIn_t str1, SSFCStrIn_t str2)
{
    SSF_REQUIRE(str1 != NULL);
    SSF_REQUIRE(str2 != NULL);

    return SSFStrCmp(str1, SIZE_MAX, str2, SIZE_MAX);
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if str is a token (RFC 9110 5.6.2).                                              */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFHTTPDIsToken(SSFCStrIn_t str)
{
    SSF_REQUIRE(str != NULL);

    if (str[0] == 0) return false;
    for (; *str != 0; str++)
    {
        char c = *str;

        /* Is c a tchar? */
        if ((((c >= 'a') && (c <= 'z')) || ((c >= 'A') && (c <= 'Z')) ||
             ((c >= '0') && (c <= '9')) || (strchr("!#$%&'*+-.^_`|~", c) != NULL)) == false)
        {
            /* No, not a token */
            return false;
        }
    }
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if str is a field value: ' '..'~' and HTAB, no space or tab at either end.       */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFHTTPDIsFieldValue(SSFCStrIn_t str)
{
    size_t len;
    size_t i;

    SSF_REQUIRE(str != NULL);

    len = _SSFHTTPDStrLen(str);
    /* Does the value start or end with a space or tab? */
    if ((len > 0) && ((str[0] == ' ') || (str[0] == '\t') || (str[len - 1u] == ' ') ||
                      (str[len - 1u] == '\t')))
    {
        /* Yes, not a field value */
        return false;
    }
    for (i = 0; i < len; i++)
    {
        /* Is the character outside ' '..'~' and not HTAB? */
        if (((str[i] < ' ') || (str[i] > '~')) && (str[i] != '\t'))
        {
            /* Yes, not a field value */
            return false;
        }
    }
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Appends method to the comma list allowStrOut unless there; false if it does not fit.          */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFHTTPDAllowAdd(SSFCStrOut_t allowStrOut, size_t allowStrSize, SSFCStrIn_t method)
{
    size_t len;
    size_t mLen;
    const char *p = allowStrOut;

    SSF_REQUIRE(allowStrOut != NULL);
    SSF_REQUIRE(allowStrSize > 0);
    SSF_REQUIRE(method != NULL);
    SSF_REQUIRE(SSFStrLen(allowStrOut, allowStrSize, &len));

    mLen = _SSFHTTPDStrLen(method);

    /* Is method already in the list? */
    while (*p != 0)
    {
        const char *end = strchr(p, ',');
        size_t tLen = (end == NULL) ? _SSFHTTPDStrLen(p) : (size_t)(end - p);

        /* Is it this one? */
        if ((tLen == mLen) && (memcmp(p, method, mLen) == 0)) return true;
        p += tLen;
        if (*p == ',') p += 2u;
    }
    /* No, does it not fit? */
    if ((len + ((len == 0) ? 0 : 2u) + mLen + 1u) > allowStrSize)
    {
        /* Yes */
        return false;
    }
    /* No, append it, after a separator if the list has an entry */
    if (len != 0)
    {
        memcpy(&allowStrOut[len], ", ", 2u);
        len += 2u;
    }
    memcpy(&allowStrOut[len], method, mLen + 1u);
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Builds the Allow list for pathStrOpt (NULL => all paths); false if it does not fit.           */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFHTTPDBuildAllow(const SSFHTTPDOpts_t *opts, SSFCStrIn_t pathStrOpt,
                                SSFCStrIn_t staticPathOpt, SSFCStrOut_t allowStrOut,
                                size_t allowStrSize)
{
    uint32_t i;
    uint32_t n;
    bool isGet = false;

    SSF_REQUIRE(opts != NULL);
    SSF_REQUIRE(allowStrOut != NULL);
    SSF_REQUIRE(allowStrSize > 0);

    allowStrOut[0] = 0;
#if SSF_HTTPD_CONFIG_ENABLE_STATIC == 1
    /* A static file is served to GET and HEAD */
    for (i = 0; i < opts->staticCount; i++)
    {
        /* Is every path listed, or is a static file at staticPathOpt? */
        if ((pathStrOpt == NULL) ||
            ((staticPathOpt != NULL) && _SSFHTTPDStrEq(opts->staticOpt[i].path, staticPathOpt)))
        {
            /* Yes, GET */
            isGet = true;
            if (_SSFHTTPDAllowAdd(allowStrOut, allowStrSize, "GET") == false) return false;
            break;
        }
    }
#else
    (void)staticPathOpt;
#endif
    for (i = 0; i < opts->routeCount; i++)
    {
        const SSFHTTPDRoute_t *r = &opts->routesOpt[i];

        if (r->methodOpt == NULL) continue;
        /* Is the route for another path? */
        if ((pathStrOpt != NULL) && (SSFMatchPath(r->pattern, pathStrOpt, NULL, 0, &n) == false))
        {
            /* Yes, skip it */
            continue;
        }
        if (_SSFHTTPDStrEq(r->methodOpt, "GET")) isGet = true;
        if (_SSFHTTPDAllowAdd(allowStrOut, allowStrSize, r->methodOpt) == false) return false;
    }
    /* HEAD is answered by GET routes, and OPTIONS by the server; repeats are not added */
    if (isGet && (_SSFHTTPDAllowAdd(allowStrOut, allowStrSize, "HEAD") == false)) return false;
    return _SSFHTTPDAllowAdd(allowStrOut, allowStrSize, "OPTIONS");
}

/* --------------------------------------------------------------------------------------------- */
/* Asserts that route r meets its contract.                                                      */
/* --------------------------------------------------------------------------------------------- */
static void _SSFHTTPDCheckRoute(const SSFHTTPDRoute_t *r)
{
    const char *p;
    uint32_t braces = 0;

    SSF_REQUIRE(r != NULL);
    SSF_REQUIRE(r->handler != NULL);
    SSF_REQUIRE(r->pattern != NULL);
    SSF_REQUIRE(r->pattern[0] == '/');
    for (p = r->pattern; *p != 0; p++) { if (*p == '{') braces++; }
    SSF_REQUIRE(braces <= SSF_HTTPD_CONFIG_MAX_ROUTE_PARAMS);
    SSF_REQUIRE((r->methodOpt == NULL) || _SSFHTTPDIsToken(r->methodOpt));
    SSF_REQUIRE((r->methodOpt == NULL) || (_SSFHTTPDStrEq(r->methodOpt, "CONNECT") == false));
    SSF_REQUIRE((r->bodyMode > SSF_HTTPD_BODY_MIN) && (r->bodyMode < SSF_HTTPD_BODY_MAX));
    SSF_REQUIRE((r->bodyMode == SSF_HTTPD_BODY_STREAMED) == (r->bodyInFnOpt != NULL));
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if c may be in an allowedHostsOpt name.                                          */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFHTTPDIsHostChar(char c)
{
    SSF_REQUIRE(c != 0);

    return (((c >= 'a') && (c <= 'z')) || ((c >= 'A') && (c <= 'Z')) ||
            ((c >= '0') && (c <= '9')) || (c == '-') || (c == '.') || (c == '_'));
}

#if SSF_HTTPD_CONFIG_ENABLE_STATIC == 1
/* --------------------------------------------------------------------------------------------- */
/* Returns true if str is NULL or a field value of 1..SSF_HTTPD_STATIC_VALUE_MAX_LEN characters. */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFHTTPDIsStaticValue(SSFCStrIn_t strOpt)
{
    size_t len;

    if (strOpt == NULL) return true;
    /* Is it too long to be a value? */
    if (SSFStrLen(strOpt, SSF_HTTPD_STATIC_VALUE_MAX_LEN + 1u, &len) == false)
    {
        /* Yes */
        return false;
    }
    /* No, is it a field value of at least one character? */
    return (len >= 1u) && _SSFHTTPDIsFieldValue(strOpt);
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if str is an entity-tag: [W/] DQUOTE *etagc DQUOTE (RFC 9110 8.8.3).             */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFHTTPDIsETag(SSFCStrIn_t str)
{
    size_t len;
    size_t i;

    SSF_REQUIRE(str != NULL);

    /* Is it a weak tag, whose W/ comes before the quoted tag? */
    if ((str[0] == 'W') && (str[1] == '/')) str += 2;
    len = _SSFHTTPDStrLen(str);
    /* Is it not quoted? */
    if ((len < 2u) || (str[0] != '"') || (str[len - 1u] != '"')) return false;
    /* etagc is '!' or '#'..'~' (no more than a field value allows); obs-text is not taken */
    for (i = 1u; i < (len - 1u); i++)
    {
        if ((str[i] < '!') || (str[i] == '"')) return false;
    }
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Asserts that static file e meets its contract.                                                */
/* --------------------------------------------------------------------------------------------- */
static void _SSFHTTPDCheckStatic(const SSFHTTPDStatic_t *e)
{
    char path[SSF_HTTPD_STATIC_PATH_MAX_LEN + 1u];
    size_t len;
    size_t i;

    SSF_REQUIRE(e != NULL);
    SSF_REQUIRE(e->path != NULL);
    len = _SSFHTTPDStrLen(e->path);
    SSF_REQUIRE(len <= SSF_HTTPD_STATIC_PATH_MAX_LEN);
    SSF_REQUIRE(e->path[0] == '/');
    /* Visible characters, no query or fragment, and no dot segments to remove */
    for (i = 0; i < len; i++)
    {
        SSF_REQUIRE((e->path[i] > ' ') && (e->path[i] <= '~'));
        SSF_REQUIRE((e->path[i] != '?') && (e->path[i] != '#'));
    }
    /* Removing a dot segment always shortens a path */
    memcpy(path, e->path, len + 1u);
    SSF_REQUIRE(SSFURIRemoveDotSegments(path, sizeof(path)) == len);
    SSF_REQUIRE((e->contentType != NULL) && _SSFHTTPDIsStaticValue(e->contentType));
    SSF_REQUIRE((e->data != NULL) || (e->dataLen == 0));
    SSF_REQUIRE(_SSFHTTPDIsStaticValue(e->etagOpt));
    SSF_REQUIRE((e->etagOpt == NULL) || _SSFHTTPDIsETag(e->etagOpt));
    SSF_REQUIRE(_SSFHTTPDIsStaticValue(e->cacheControlOpt));
}
#endif /* SSF_HTTPD_CONFIG_ENABLE_STATIC */

/* --------------------------------------------------------------------------------------------- */
/* Asserts that opts names distinct, non-NULL listener and child sockets.                        */
/* --------------------------------------------------------------------------------------------- */
static void _SSFHTTPDCheckSockets(const SSFHTTPDOpts_t *opts)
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
    for (i = 0; i < (SSF_HTTPD_CONFIG_MAX_CONNS + 1u); i++)
    {
        SSF_REQUIRE(opts->children[i] != NULL);
        for (j = 0; j < i; j++) SSF_REQUIRE(opts->children[j] != opts->children[i]);
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Asserts that opts' static file table meets its contract.                                      */
/* --------------------------------------------------------------------------------------------- */
static void _SSFHTTPDCheckStatics(const SSFHTTPDOpts_t *opts)
{
#if SSF_HTTPD_CONFIG_ENABLE_STATIC == 1
    uint32_t i;
    uint32_t j;

    SSF_REQUIRE(opts != NULL);
    SSF_REQUIRE((opts->staticOpt != NULL) || (opts->staticCount == 0));
    for (i = 0; i < opts->staticCount; i++)
    {
        const SSFHTTPDStatic_t *e = &opts->staticOpt[i];

        _SSFHTTPDCheckStatic(e);
        SSF_REQUIRE((e->isAuth == false) ||
                    ((opts->staticAuthFnOpt != NULL) && (opts->authChallengeOpt != NULL)));
        /* A path has at most a plain and a gzip file, and one auth rule */
        for (j = 0; j < i; j++)
        {
            const SSFHTTPDStatic_t *f = &opts->staticOpt[j];

            SSF_REQUIRE((_SSFHTTPDStrEq(f->path, e->path) == false) ||
                        ((f->isGzip != e->isGzip) && (f->isAuth == e->isAuth)));
        }
    }
#else
    SSF_REQUIRE(opts != NULL);
    SSF_REQUIRE((opts->staticOpt == NULL) && (opts->staticCount == 0) &&
                (opts->staticAuthFnOpt == NULL));
#endif
}

/* --------------------------------------------------------------------------------------------- */
/* Asserts that every route checking credentials has a challenge, and that it is valid.          */
/* --------------------------------------------------------------------------------------------- */
static void _SSFHTTPDCheckAuth(const SSFHTTPDOpts_t *opts)
{
    uint32_t i;

    SSF_REQUIRE(opts != NULL);
    for (i = 0; i < opts->routeCount; i++)
    { SSF_REQUIRE((opts->routesOpt[i].authFnOpt == NULL) || (opts->authChallengeOpt != NULL)); }
    /* Is there a challenge? */
    if (opts->authChallengeOpt != NULL)
    {
        /* Yes, a non-empty field value */
        size_t len = _SSFHTTPDStrLen(opts->authChallengeOpt);

        SSF_REQUIRE((len >= 1u) && (len <= SSF_HTTPD_CHALLENGE_MAX_LEN));
        SSF_REQUIRE(_SSFHTTPDIsFieldValue(opts->authChallengeOpt));
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Asserts that opts' CORS policy, if any, meets its contract.                                   */
/* --------------------------------------------------------------------------------------------- */
static void _SSFHTTPDCheckCORS(const SSFHTTPDOpts_t *opts)
{
#if SSF_HTTPD_CONFIG_ENABLE_CORS == 1
    const SSFHTTPDCORS_t *c;
    uint32_t i;
    uint32_t j;

    SSF_REQUIRE(opts != NULL);
    /* Is there no CORS policy? */
    if (opts->corsOpt == NULL) return;
    /* No */
    c = opts->corsOpt;
    SSF_REQUIRE(c->allowedOrigins != NULL);
    SSF_REQUIRE((c->allowedOriginCount >= 1u) && (c->allowedOriginCount < SSF_HTTPD_CORS_NONE));
    for (i = 0; i < c->allowedOriginCount; i++)
    {
        SSFCStrIn_t o = c->allowedOrigins[i];
        size_t len;

        /* A serialized origin: visible characters, no path, not even "/" */
        SSF_REQUIRE(o != NULL);
        len = _SSFHTTPDStrLen(o);
        SSF_REQUIRE((len >= 1u) && (len <= SSF_HTTPD_ORIGIN_MAX_LEN));
        SSF_REQUIRE(o[len - 1u] != '/');
        /* "*" is no origin, and never allowed with credentials ([FETCH] 3.2.5) */
        SSF_REQUIRE(_SSFHTTPDStrEq(o, "*") == false);
        for (j = 0; j < len; j++) SSF_REQUIRE((o[j] > ' ') && (o[j] <= '~'));
    }
    SSF_REQUIRE((c->allowHeadersOpt == NULL) ||
                ((c->allowHeadersOpt[0] != 0) && _SSFHTTPDIsFieldValue(c->allowHeadersOpt) &&
                 (_SSFHTTPDStrLen(c->allowHeadersOpt) <= SSF_HTTPD_CORS_LIST_MAX_LEN)));
    SSF_REQUIRE((c->exposeHeadersOpt == NULL) ||
                ((c->exposeHeadersOpt[0] != 0) && _SSFHTTPDIsFieldValue(c->exposeHeadersOpt) &&
                 (_SSFHTTPDStrLen(c->exposeHeadersOpt) <= SSF_HTTPD_CORS_LIST_MAX_LEN)));
#else
    SSF_REQUIRE(opts != NULL);
    SSF_REQUIRE(opts->corsOpt == NULL);
#endif
}

/* --------------------------------------------------------------------------------------------- */
/* Asserts that opts' allowed hosts are names: letters, digits, '-', '.', '_'; no port.          */
/* --------------------------------------------------------------------------------------------- */
static void _SSFHTTPDCheckHosts(const SSFHTTPDOpts_t *opts)
{
    uint32_t i;
    uint32_t j;

    SSF_REQUIRE(opts != NULL);
    /* Is any host allowed? */
    if (opts->allowedHostsOpt == NULL)
    {
        /* Yes */
        SSF_REQUIRE(opts->allowedHostCount == 0);
        return;
    }
    /* No */
    SSF_REQUIRE(opts->allowedHostCount >= 1u);
    for (i = 0; i < opts->allowedHostCount; i++)
    {
        SSFCStrIn_t h = opts->allowedHostsOpt[i];
        size_t len;

        SSF_REQUIRE(h != NULL);
        len = _SSFHTTPDStrLen(h);
        SSF_REQUIRE((len >= 1u) && (len <= SSF_HTTPD_HOST_MAX_LEN));
        for (j = 0; j < len; j++) SSF_REQUIRE(_SSFHTTPDIsHostChar(h[j]));
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Asserts that opts' Server name, if any, is visible ASCII with no outer spaces.                */
/* --------------------------------------------------------------------------------------------- */
static void _SSFHTTPDCheckServerName(const SSFHTTPDOpts_t *opts)
{
    size_t len;
    size_t i;

    SSF_REQUIRE(opts != NULL);
    /* Is there no Server name? */
    if (opts->serverNameOpt == NULL) return;
    /* No */
    len = _SSFHTTPDStrLen(opts->serverNameOpt);
    SSF_REQUIRE((len >= 1u) && (len <= SSF_HTTPD_SERVER_NAME_MAX_LEN));
    SSF_REQUIRE((opts->serverNameOpt[0] != ' ') && (opts->serverNameOpt[len - 1u] != ' '));
    for (i = 0; i < len; i++)
    {
        SSF_REQUIRE((opts->serverNameOpt[i] >= ' ') && (opts->serverNameOpt[i] <= '~'));
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Asserts that opts meets its contract.                                                         */
/* --------------------------------------------------------------------------------------------- */
static void _SSFHTTPDCheckOpts(const SSFHTTPDOpts_t *opts)
{
    uint32_t i;
    char allow[SSF_HTTPD_ALLOW_MAX_LEN + 1u];

    SSF_REQUIRE(opts != NULL);
    _SSFHTTPDCheckSockets(opts);
    SSF_REQUIRE((opts->routesOpt != NULL) || (opts->routeCount == 0));
    for (i = 0; i < opts->routeCount; i++) _SSFHTTPDCheckRoute(&opts->routesOpt[i]);
    _SSFHTTPDCheckStatics(opts);
    SSF_REQUIRE(_SSFHTTPDBuildAllow(opts, NULL, NULL, allow, sizeof(allow)));
    _SSFHTTPDCheckAuth(opts);
    _SSFHTTPDCheckCORS(opts);
    _SSFHTTPDCheckHosts(opts);
    SSF_REQUIRE(opts->headTimeout > 0);
    SSF_REQUIRE(opts->bodyIdleTimeout > 0);
    SSF_REQUIRE(opts->sendIdleTimeout > 0);
#if SSF_HTTPD_CONFIG_ENABLE_SSE == 0
    SSF_REQUIRE(opts->sseKeepAlive == 0);
#endif
    _SSFHTTPDCheckServerName(opts);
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
    SSF_REQUIRE(conn->isReqLive == false);

    conn->transport->close(conn->transport);
    /* The request and response may hold credentials: none of them outlives the connection */
    SSFCryptSecureZero(conn->rx, sizeof(conn->rx));
    SSFCryptSecureZero(conn->tx, sizeof(conn->tx));
    conn->state = SSF_HTTPD_CONN_FREE;
    conn->bodyOutFn = NULL;
    conn->isSse = false;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns a free slot, or NULL if every slot is busy.                                           */
/* --------------------------------------------------------------------------------------------- */
static SSFHTTPDConn_t *_SSFHTTPDFreeConn(void)
{
    uint32_t i;

    SSF_REQUIRE(_ssfhttpd.isInit);

    for (i = 0; i < SSF_HTTPD_CONFIG_MAX_CONNS; i++)
    {
        if (_ssfhttpd.conns[i].state == SSF_HTTPD_CONN_FREE) return &_ssfhttpd.conns[i];
    }
    return NULL;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns the kept-alive slot idle longest, or NULL if no slot is idle.                         */
/* --------------------------------------------------------------------------------------------- */
static SSFHTTPDConn_t *_SSFHTTPDOldestIdle(void)
{
    SSFHTTPDConn_t *oldest = NULL;
    uint32_t i;

    SSF_REQUIRE(_ssfhttpd.isInit);

    for (i = 0; i < SSF_HTTPD_CONFIG_MAX_CONNS; i++)
    {
        SSFHTTPDConn_t *conn = &_ssfhttpd.conns[i];

        /* Every idle deadline is keepAliveIdle after going idle, so the earliest is the oldest */
        if ((conn->state == SSF_HTTPD_CONN_IDLE) &&
            ((oldest == NULL) || (conn->deadline < oldest->deadline))) oldest = conn;
    }
    return oldest;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if listener index adopted a pending connection into a slot.                      */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFHTTPDAccept(uint8_t index)
{
    SSFNetListener_t *l;
    SSFHTTPDConn_t *conn;
    SSFNetTransport_t *t;
    SSFNetAddr_t peer;

    SSF_REQUIRE(index < _ssfhttpd.opts.listenerCount);

    l = _ssfhttpd.opts.listeners[index];
    conn = _SSFHTTPDFreeConn();
    /* Is every slot busy? */
    if (conn == NULL)
    {
        /* Yes, is one only kept alive? */
        conn = _SSFHTTPDOldestIdle();
        if (conn == NULL)
        {
            /* No, leave new connections waiting in the listener's backlog */
            return false;
        }
        /* Yes, if a connection is waiting, it replaces the one idle longest */
        if (l->accept(l, _ssfhttpd.spare, &peer) != SSF_NET_IO_SUCCESS) return false;
        _SSFHTTPDConnClose(conn);
        t = conn->transport;
        conn->transport = _ssfhttpd.spare;
        _ssfhttpd.spare = t;
        conn->peer = peer;
    }
    /* No, adopt one if one is pending */
    else if (l->accept(l, conn->transport, &conn->peer) != SSF_NET_IO_SUCCESS) return false;
    conn->state = SSF_HTTPD_CONN_READ_HEAD;
    conn->listenerIndex = index;
    conn->deadline = SSFPortGetTick64() + _ssfhttpd.opts.headTimeout;
    conn->rxLen = 0;
    conn->requestCount = 0;
    conn->isClose = false;
    conn->isKeepAlive10 = false;
    conn->isHead = false;
    conn->corsIdx = SSF_HTTPD_CORS_NONE;
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Starts sending conn's tx.                                                                     */
/* --------------------------------------------------------------------------------------------- */
static void _SSFHTTPDSendStart(SSFHTTPDConn_t *conn, SSFPortTick_t now)
{
    SSF_REQUIRE(conn != NULL);
    SSF_REQUIRE(conn->txLen > 0);

    conn->txOff = 0;
    conn->state = SSF_HTTPD_CONN_SEND;
    conn->deadline = now + _ssfhttpd.opts.sendIdleTimeout;
}

/* --------------------------------------------------------------------------------------------- */
/* Appends nameStr: valueStr to conn's tx; false if it does not fit.                             */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFHTTPDTryAdd(SSFHTTPDConn_t *conn, SSFCStrIn_t nameStr, SSFCStrIn_t valueStr)
{
    SSF_REQUIRE(conn != NULL);
    SSF_REQUIRE(nameStr != NULL);
    SSF_REQUIRE(valueStr != NULL);

    return SSFHTTPHdrReqAddField(conn->tx, sizeof(conn->tx), &conn->txLen, nameStr, valueStr);
}

/* --------------------------------------------------------------------------------------------- */
/* Writes conn's status line, Date, Server and Connection to tx; false if they do not fit.       */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFHTTPDHeadBegin(SSFHTTPDConn_t *conn, uint16_t status)
{
    SSFPortTick_t unixSys;
    char date[SSF_HTTP_HDR_DATE_SIZE];

    SSF_REQUIRE(conn != NULL);

    if (SSFHTTPHdrRespBegin(conn->tx, sizeof(conn->tx), &conn->txLen, status, NULL) == false)
    { return false; }
    /* Does the server have a clock that is set (RFC 9110 6.6.1)? */
    if ((_ssfhttpd.opts.unixNowFnOpt != NULL) && _ssfhttpd.opts.unixNowFnOpt(&unixSys) &&
        SSFHTTPHdrDate(unixSys, date, sizeof(date)))
    {
        /* Yes */
        if (_SSFHTTPDTryAdd(conn, "Date", date) == false)
        { return false; }
    }
    /* Is there a server name that does not fit? */
    if ((_ssfhttpd.opts.serverNameOpt != NULL) &&
        (_SSFHTTPDTryAdd(conn, "Server", _ssfhttpd.opts.serverNameOpt) == false))
    {
        /* Yes */
        return false;
    }
#if SSF_HTTPD_CONFIG_ENABLE_CORS == 1
    /* Is there a CORS policy? */
    if (_ssfhttpd.opts.corsOpt != NULL)
    {
        const SSFHTTPDCORS_t *c = _ssfhttpd.opts.corsOpt;

        /* Yes, the fields depend on Origin, so caches must key on it ([FETCH] 3.3.6) */
        if (_SSFHTTPDTryAdd(conn, "Vary", "Origin") == false)
        { return false; }
        /* Is the origin allowed? */
        if (conn->corsIdx != SSF_HTTPD_CORS_NONE)
        {
            /* Yes, name it, never "*" ([FETCH] 3.3.3) */
            if (_SSFHTTPDTryAdd(conn, "Access-Control-Allow-Origin",
                                c->allowedOrigins[conn->corsIdx]) == false) return false;
            /* Are credentials allowed, and the field does not fit? */
            if (c->allowCredentials &&
                (_SSFHTTPDTryAdd(conn, "Access-Control-Allow-Credentials", "true") == false))
            {
                /* Yes */
                return false;
            }
            /* Are headers exposed, and the field does not fit? */
            if ((c->exposeHeadersOpt != NULL) &&
                (_SSFHTTPDTryAdd(conn, "Access-Control-Expose-Headers",
                                 c->exposeHeadersOpt) == false))
            {
                /* Yes */
                return false;
            }
        }
    }
#endif
    /* Does the connection close after this response? */
    if (conn->isClose)
    {
        /* Yes, say so */
        return _SSFHTTPDTryAdd(conn, "Connection", "close");
    }
    /* No, did an HTTP/1.0 request ask to be kept alive? */
    if (conn->isKeepAlive10)
    {
        /* Yes, say it is */
        return _SSFHTTPDTryAdd(conn, "Connection", "keep-alive");
    }
    /* No, HTTP/1.1 is kept alive by default */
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

    SSF_ASSERT(_SSFHTTPDTryAdd(conn, nameStr, valueStr));
}

/* --------------------------------------------------------------------------------------------- */
/* Queues a server-made response; 204 has no body, others the reason. isClose forces close.      */
/* --------------------------------------------------------------------------------------------- */
static void _SSFHTTPDRespondPlain(SSFHTTPDConn_t *conn, uint16_t status, SSFCStrIn_t allowStrOpt,
                                  bool isClose, SSFPortTick_t now)
{
    SSFCStrIn_t reason = SSFHTTPHdrReasonPhrase(status);
    size_t reasonLen = _SSFHTTPDStrLen(reason);
    char lenStr[8];

    SSF_REQUIRE(conn != NULL);
    SSF_REQUIRE((status == 204u) || ((status >= 400u) && (status <= 599u)));
    SSF_REQUIRE(reasonLen > 0);
    SSF_REQUIRE((allowStrOpt == NULL) ||
                (_SSFHTTPDStrLen(allowStrOpt) <= SSF_HTTPD_ALLOW_MAX_LEN));

    /* Head and body fit: TX_BUF_SIZE >= 512 (1024 with CORS), and every field is bounded */
    if (isClose) conn->isClose = true;
    SSF_ASSERT(_SSFHTTPDHeadBegin(conn, status));
    if (allowStrOpt != NULL) _SSFHTTPDAddField(conn, "Allow", allowStrOpt);
    /* A 401 says how to authenticate (RFC 9110 15.5.2) */
    if (status == 401u)
    { _SSFHTTPDAddField(conn, "WWW-Authenticate", _ssfhttpd.opts.authChallengeOpt); }
    /* Does the response carry a body? */
    if (status != 204u)
    {
        /* Yes, the reason phrase */
        _SSFHTTPDAddField(conn, "Content-Type", "text/plain; charset=utf-8");
        SSF_ASSERT(SSFDecUIntToStr((uint64_t)reasonLen + 1u, lenStr, sizeof(lenStr)) > 0);
        _SSFHTTPDAddField(conn, "Content-Length", lenStr);
    }
    SSF_ASSERT(SSFHTTPHdrReqEnd(conn->tx, sizeof(conn->tx), &conn->txLen));
    /* Does a body follow? HEAD gets the head only (RFC 9110 9.3.2) */
    if ((status != 204u) && (conn->isHead == false))
    {
        SSF_ASSERT((conn->txLen + reasonLen + 1u) <= sizeof(conn->tx));
        memcpy(&conn->tx[conn->txLen], reason, reasonLen);
        conn->txLen += reasonLen;
        conn->tx[conn->txLen++] = '\n';
    }
    _SSFHTTPDSendStart(conn, now);
}

#if SSF_HTTPD_CONFIG_ENABLE_CORS == 1
/* --------------------------------------------------------------------------------------------- */
/* Returns the index of conn's request's allowed origin, or SSF_HTTPD_CORS_NONE.                 */
/* --------------------------------------------------------------------------------------------- */
static uint8_t _SSFHTTPDCorsOrigin(const SSFHTTPDConn_t *conn)
{
    const SSFHTTPDCORS_t *c = _ssfhttpd.opts.corsOpt;
    const uint8_t *v;
    size_t vLen;
    uint16_t index = 0;
    uint8_t i;

    SSF_REQUIRE(conn != NULL);

    /* Is there no policy, or not exactly one Origin ([FETCH] 3.2)? */
    if ((c == NULL) || (SSFHTTPHdrReqFieldCount(conn->rx, &conn->head, "origin") != 1u))
    {
        /* Yes, no origin is allowed */
        return SSF_HTTPD_CORS_NONE;
    }
    /* No, it must match an allowed origin byte for byte */
    SSF_ASSERT(SSFHTTPHdrReqFindField(conn->rx, &conn->head, "origin", &index, &v, &vLen));
    for (i = 0; i < c->allowedOriginCount; i++)
    {
        /* Is it this allowed origin? */
        if ((_SSFHTTPDStrLen(c->allowedOrigins[i]) == vLen) &&
            (memcmp(c->allowedOrigins[i], v, vLen) == 0))
        {
            /* Yes */
            return i;
        }
    }
    return SSF_HTTPD_CORS_NONE;
}

/* --------------------------------------------------------------------------------------------- */
/* Answers conn's request if it is an allowed CORS preflight; true if it did ([FETCH] 3.3.2).    */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFHTTPDPreflight(SSFHTTPDConn_t *conn, SSFCStrIn_t method, bool isUnread,
                               SSFPortTick_t now)
{
    const SSFHTTPDCORS_t *c = _ssfhttpd.opts.corsOpt;
    char allow[SSF_HTTPD_ALLOW_MAX_LEN + 1u];
    char want[SSF_HTTPD_ALLOW_MAX_LEN + 1u];
    char ageStr[12];
    const uint8_t *v;
    size_t vLen;
    uint16_t index = 0;
    bool isPath = false;
    bool isAny = false;
    uint32_t n;
    uint32_t i;

    SSF_REQUIRE(conn != NULL);
    SSF_REQUIRE(method != NULL);

    /* Is it OPTIONS with Access-Control-Request-Method from an allowed origin? */
    if ((conn->corsIdx == SSF_HTTPD_CORS_NONE) || (_SSFHTTPDStrEq(method, "OPTIONS") == false) ||
        (SSFHTTPHdrReqFindField(conn->rx, &conn->head, "access-control-request-method", &index,
                                &v, &vLen) == false)) return false;
    /* Yes, does a route take the path? */
    for (i = 0; i < _ssfhttpd.opts.routeCount; i++)
    {
        const SSFHTTPDRoute_t *r = &_ssfhttpd.opts.routesOpt[i];

        if (SSFMatchPath(r->pattern, conn->path, NULL, 0, &n) == false) continue;
        isPath = true;
        if (r->methodOpt == NULL) isAny = true;
    }
    if (isPath == false)
    {
        /* No, not a preflight the server answers */
        return false;
    }
    /* Yes, the path's methods; a route for any method takes the one asked for, if a token */
    SSF_ASSERT(_SSFHTTPDBuildAllow(&_ssfhttpd.opts, conn->path, NULL, allow, sizeof(allow)));
    /* Does a route take any method, and is the one asked for short enough to list? */
    if (isAny && (vLen < sizeof(want)))
    {
        /* Yes, list it if it is a token */
        memcpy(want, v, vLen);
        want[vLen] = 0;
        if (_SSFHTTPDIsToken(want)) (void)_SSFHTTPDAllowAdd(allow, sizeof(allow), want);
    }
    if (isUnread) conn->isClose = true;
    SSF_ASSERT(_SSFHTTPDHeadBegin(conn, 204u));
    _SSFHTTPDAddField(conn, "Access-Control-Allow-Methods", allow);
    if (c->allowHeadersOpt != NULL)
    { _SSFHTTPDAddField(conn, "Access-Control-Allow-Headers", c->allowHeadersOpt); }
    if (c->maxAgeSec > 0)
    {
        SSF_ASSERT(SSFDecUIntToStr((uint64_t)c->maxAgeSec, ageStr, sizeof(ageStr)) > 0);
        _SSFHTTPDAddField(conn, "Access-Control-Max-Age", ageStr);
    }
    SSF_ASSERT(SSFHTTPHdrReqEnd(conn->tx, sizeof(conn->tx), &conn->txLen));
    _SSFHTTPDSendStart(conn, now);
    return true;
}
#endif /* SSF_HTTPD_CONFIG_ENABLE_CORS */

/* --------------------------------------------------------------------------------------------- */
/* Returns true if method is standard or named by a route.                                       */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFHTTPDIsKnownMethod(SSFCStrIn_t method)
{
    uint32_t i;

    SSF_REQUIRE(method != NULL);

    for (i = 0; i < (sizeof(_ssfhttpdStdMethods) / sizeof(_ssfhttpdStdMethods[0])); i++)
    { if (_SSFHTTPDStrEq(method, _ssfhttpdStdMethods[i])) return true; }
    for (i = 0; i < _ssfhttpd.opts.routeCount; i++)
    {
        SSFCStrIn_t m = _ssfhttpd.opts.routesOpt[i].methodOpt;

        /* Does the route name it? */
        if ((m != NULL) && _SSFHTTPDStrEq(method, m)) return true;
    }
    return false;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if the len bytes at s are an IPv4 address in dotted decimal.                     */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFHTTPDIsIPv4(const char *s, size_t len)
{
    size_t i = 0;
    uint8_t part;

    SSF_REQUIRE(s != NULL);

    for (part = 0; part < 4u; part++)
    {
        uint16_t val = 0;
        uint8_t digits = 0;

        /* Is it a part after the first? */
        if (part > 0)
        {
            /* Yes, a dot must come before it */
            if ((i >= len) || (s[i] != '.')) return false;
            i++;
        }
        /* 1..3 digits, 0..255 */
        while ((i < len) && (digits < 3u) && (s[i] >= '0') && (s[i] <= '9'))
        {
            val = (uint16_t)((val * 10u) + (uint16_t)(s[i] - '0'));
            i++;
            digits++;
        }
        /* Is it no digits, or too large? */
        if ((digits == 0) || (val > 255u)) return false;
    }
    return i == len;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if the len bytes at p are a port: *DIGIT (RFC 3986 3.2.3).                       */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFHTTPDIsPortOk(const uint8_t *p, size_t len)
{
    size_t i;

    SSF_REQUIRE((p != NULL) || (len == 0));

    for (i = 0; i < len; i++)
    {
        /* Is it other than a digit? */
        if ((p[i] < '0') || (p[i] > '9'))
        {
            /* Yes */
            return false;
        }
    }
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Points at the authority conn's request names: the absolute target's, else Host's.             */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFHTTPDHostAuthority(const SSFHTTPDConn_t *conn, const char *target,
                                   bool isAbsolute, const char **authOut, size_t *lenOut)
{
    const uint8_t *v;
    uint16_t index = 0;

    SSF_REQUIRE(conn != NULL);
    SSF_REQUIRE(target != NULL);
    SSF_REQUIRE(authOut != NULL);
    SSF_REQUIRE(lenOut != NULL);

    /* Is the target absolute-form, whose authority overrides Host (RFC 9112 3.2.2)? */
    if (isAbsolute)
    {
        /* Yes */
        *authOut = strchr(target, ':') + 3;
        *lenOut = strcspn(*authOut, "/?#");
        return true;
    }
    /* No, is there a Host field? */
    if (SSFHTTPHdrReqFindField(conn->rx, &conn->head, "host", &index, &v, lenOut))
    {
        /* Yes */
        *authOut = (const char *)v;
        return true;
    }
    /* No, an HTTP/1.0 request with no Host names no host */
    return false;
}

/* --------------------------------------------------------------------------------------------- */
/* Splits host [ ":" *DIGIT ] at auth (RFC 3986 3.2.2, 3.2.3); false if no host is named.        */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFHTTPDSplitHostPort(const char *auth, size_t len, size_t *hostLenOut)
{
    size_t hostLen = 0;

    SSF_REQUIRE((auth != NULL) || (len == 0));
    SSF_REQUIRE(hostLenOut != NULL);

    /* Is the host an IP-literal? */
    if ((len > 0) && (auth[0] == '['))
    {
        /* Yes, it runs to "]" */
        while ((hostLen < len) && (auth[hostLen] != ']')) hostLen++;
        if (hostLen == len) return false;
        hostLen++;
    }
    else
    {
        /* No, it runs to ":" */
        while ((hostLen < len) && (auth[hostLen] != ':')) hostLen++;
    }
    /* Is the host empty, or followed by something other than a port? */
    if ((hostLen == 0) || ((hostLen < len) && (auth[hostLen] != ':')))
    {
        /* Yes, no host is named */
        return false;
    }
    /* No, is there no port? */
    *hostLenOut = hostLen;
    if (hostLen == len) return true;
    /* No, it must be digits */
    return _SSFHTTPDIsPortOk((const uint8_t *)&auth[hostLen + 1u], len - hostLen - 1u);
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if the hostLen bytes at host are a name allowedHostsOpt lists, case ignored.     */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFHTTPDIsAllowedName(const char *host, size_t hostLen)
{
    uint8_t j;

    SSF_REQUIRE(host != NULL);
    SSF_REQUIRE(_ssfhttpd.opts.allowedHostsOpt != NULL);

    for (j = 0; j < _ssfhttpd.opts.allowedHostCount; j++)
    {
        SSFCStrIn_t name = _ssfhttpd.opts.allowedHostsOpt[j];

        /* Is it this name (RFC 3986 3.2.2)? */
        if ((_SSFHTTPDStrLen(name) == hostLen) && SSFMatchStrNI(host, name, (uint32_t)hostLen))
        {
            /* Yes */
            return true;
        }
    }
    return false;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if conn's request names a host allowedHostsOpt lets this server answer to.       */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFHTTPDIsHostOk(const SSFHTTPDConn_t *conn, const char *target, bool isAbsolute)
{
    const char *auth = NULL;
    size_t len = 0;
    size_t hostLen = 0;

    SSF_REQUIRE(conn != NULL);
    SSF_REQUIRE(target != NULL);

    /* Is any host allowed? */
    if (_ssfhttpd.opts.allowedHostsOpt == NULL) return true;
    /* No, is no host named? */
    if ((_SSFHTTPDHostAuthority(conn, target, isAbsolute, &auth, &len) == false) ||
        (_SSFHTTPDSplitHostPort(auth, len, &hostLen) == false))
    {
        /* Yes */
        return false;
    }
    /* No, is the host an address? */
    if ((auth[0] == '[') || _SSFHTTPDIsIPv4(auth, hostLen))
    {
        /* Yes, DNS cannot rebind an address the browser was given */
        return true;
    }
    /* No, it must be a listed name */
    return _SSFHTTPDIsAllowedName(auth, hostLen);
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true unless target is https:// and conn is not from a TLS listener (RFC 9110 7.4).    */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFHTTPDIsSchemeOk(const SSFHTTPDConn_t *conn, const char *target)
{
    SSF_REQUIRE(conn != NULL);
    SSF_REQUIRE(target != NULL);

    return (SSFMatchStrNI(target, "https://", 8u) == false) ||
           _ssfhttpd.opts.listeners[conn->listenerIndex]->isSecure;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if the len-byte target is http:// or https:// but not a usable absolute-URI.     */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFHTTPDIsAbsoluteBad(const char *target, size_t len, bool isAbsolute)
{
    SSFURIRef_t ref;

    SSF_REQUIRE(target != NULL);
    SSF_REQUIRE(target[len] == 0);

    /* Is the target not absolute-form? */
    if (isAbsolute == false)
    {
        /* Yes, it is no bad absolute-URI */
        return false;
    }
    /* No, absolute-URI has no fragment; an http URI has a host and should not have userinfo */
    return (SSFURIParse(target, len + 1u, false, &ref) == false) || ref.hasFragment ||
           ref.hasUserinfo || (ref.hostLen == 0);
}

/* --------------------------------------------------------------------------------------------- */
/* Sets conn's path and query from the NUL-terminated target; false if its form is not routable. */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFHTTPDSplitTarget(SSFHTTPDConn_t *conn, const char *target, bool isAbsolute)
{
    const char *end;

    SSF_REQUIRE(conn != NULL);
    SSF_REQUIRE(target != NULL);

    /* Is there a fragment, which no form has (RFC 9112 3.2)? */
    if (strchr(target, '#') != NULL)
    {
        /* Yes */
        return false;
    }
    /* No, is it absolute-form (RFC 9112 3.2.2)? */
    if (isAbsolute)
    {
        /* Yes, route its path; its authority was checked against allowedHostsOpt */
        target = strchr(target, ':') + 3;
        end = strpbrk(target, "/?");
        if (end == NULL) end = &target[_SSFHTTPDStrLen(target)];
        if (end == target) return false;
        target = end;
        /* Is the path empty? */
        if (*target != '/')
        {
            /* Yes, it is "/" (RFC 9110 4.2.3) */
            conn->path = "/";
            conn->pathLen = 1u;
            conn->queryOpt = (*target == '?') ? &target[1] : NULL;
            conn->queryLen = (conn->queryOpt == NULL) ? 0 : _SSFHTTPDStrLen(conn->queryOpt);
            return true;
        }
    }
    /* No, is it origin-form? */
    else if (target[0] != '/') return false;

    end = strchr(target, '?');
    conn->path = target;
    conn->pathLen = (end == NULL) ? _SSFHTTPDStrLen(target) : (size_t)(end - target);
    conn->queryOpt = (end == NULL) ? NULL : &end[1];
    conn->queryLen = (conn->queryOpt == NULL) ? 0 : _SSFHTTPDStrLen(conn->queryOpt);
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns conn's live request's id.                                                             */
/* --------------------------------------------------------------------------------------------- */
static SSFHTTPDReqId_t _SSFHTTPDReqIdOf(const SSFHTTPDConn_t *conn)
{
    SSF_REQUIRE(conn != NULL);
    SSF_REQUIRE((conn->reqGen > 0) && (conn->reqGen <= SSF_HTTPD_REQ_GEN_MASK));

    return (SSFHTTPDReqId_t)((conn->reqGen << SSF_HTTPD_REQ_SLOT_BITS) |
                             (uint32_t)(conn - _ssfhttpd.conns));
}

/* --------------------------------------------------------------------------------------------- */
/* Ends conn's live request, if any, with result: its id is retired, then doneFn is told.        */
/* --------------------------------------------------------------------------------------------- */
static void _SSFHTTPDReqEnd(SSFHTTPDConn_t *conn, SSFHTTPDDone_t result)
{
    SSFHTTPDReqId_t id;

    SSF_REQUIRE(conn != NULL);
    SSF_REQUIRE((result > SSF_HTTPD_DONE_MIN) && (result < SSF_HTTPD_DONE_MAX));

    if (conn->isReqLive == false) return;
    id = _SSFHTTPDReqIdOf(conn);
    conn->isReqLive = false;
    /* The next request on this slot gets a new id; 0 is never a generation */
    conn->reqGen = (conn->reqGen + 1u) & SSF_HTTPD_REQ_GEN_MASK;
    if (conn->reqGen == 0) conn->reqGen = 1u;
    if (_ssfhttpd.opts.doneFnOpt != NULL)
    {
        _ssfhttpd.callbackDepth++;
        _ssfhttpd.opts.doneFnOpt(_ssfhttpd.opts.doneCtxOpt, id, result);
        _ssfhttpd.callbackDepth--;
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Gives conn's request to the app: its accessors and Respond work until _SSFHTTPDLeaveApp().    */
/* --------------------------------------------------------------------------------------------- */
static void _SSFHTTPDEnterApp(SSFHTTPDConn_t *conn)
{
    SSF_REQUIRE(conn != NULL);

    conn->state = SSF_HTTPD_CONN_HANDLER;
    conn->isReqLive = true;
    conn->isInHandler = true;
    _ssfhttpd.callbackDepth++;
}

/* --------------------------------------------------------------------------------------------- */
/* Takes conn's request back from the app; returns true if the app responded.                    */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFHTTPDLeaveApp(SSFHTTPDConn_t *conn)
{
    SSF_REQUIRE(conn != NULL);
    SSF_REQUIRE(_ssfhttpd.callbackDepth > 0);

    _ssfhttpd.callbackDepth--;
    conn->isInHandler = false;
    return conn->state != SSF_HTTPD_CONN_HANDLER;
}

/* --------------------------------------------------------------------------------------------- */
/* Ends conn's request without an app response, if the app has it, then answers status, closing. */
/* --------------------------------------------------------------------------------------------- */
static void _SSFHTTPDAbort(SSFHTTPDConn_t *conn, uint16_t status, SSFPortTick_t now)
{
    SSF_REQUIRE(conn != NULL);

    _SSFHTTPDReqEnd(conn, SSF_HTTPD_DONE_ABORTED);
    _SSFHTTPDRespondPlain(conn, status, NULL, true, now);
}

/* --------------------------------------------------------------------------------------------- */
/* Runs handler for conn's request; 500 and close if it starts no response.                      */
/* --------------------------------------------------------------------------------------------- */
static void _SSFHTTPDCallHandler(SSFHTTPDConn_t *conn, SSFHTTPDHandlerFn_t handler, void *ctxOpt,
                                 SSFPortTick_t now)
{
    SSF_REQUIRE(conn != NULL);
    SSF_REQUIRE(handler != NULL);

    _SSFHTTPDEnterApp(conn);
    /* Is there a body? */
    if (conn->bodyLen > 0)
    {
        /* Yes, NUL-terminate it for the handler, then restore what may be the next request */
        size_t end = conn->head.headLen + conn->bodyLen;
        uint8_t save;

        SSF_ASSERT(end < sizeof(conn->rx));
        save = conn->rx[end];
        conn->rx[end] = 0;
        handler(ctxOpt, &conn->req);
        conn->rx[end] = save;
    }
    else handler(ctxOpt, &conn->req);
    /* Did the handler return without starting a response? */
    if (_SSFHTTPDLeaveApp(conn) == false)
    {
        /* Yes, the request ends here; the client gets 500 */
        _SSFHTTPDAbort(conn, 500u, now);
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Returns the most body bytes route rOpt (NULL => the fallback) takes for conn's request.       */
/* --------------------------------------------------------------------------------------------- */
static uint64_t _SSFHTTPDBodyCap(const SSFHTTPDConn_t *conn, const SSFHTTPDRoute_t *rOpt)
{
    size_t room;

    SSF_REQUIRE(conn != NULL);

    /* A buffered body must fit after the head with a byte to spare for its NUL */
    room = ((conn->head.headLen + 1u) < sizeof(conn->rx)) ?
           (sizeof(conn->rx) - conn->head.headLen - 1u) : 0;
    /* Is it the fallback? */
    if (rOpt == NULL)
    {
        /* Yes, it takes a buffered body that fits */
        return (uint64_t)room;
    }
    /* No, is the route's body streamed? */
    if (rOpt->bodyMode == SSF_HTTPD_BODY_STREAMED)
    {
        /* Yes, its limit, if any */
        return (rOpt->maxBodyLen == 0) ? UINT64_MAX : rOpt->maxBodyLen;
    }
    /* No, does the route take no body? */
    if (rOpt->bodyMode != SSF_HTTPD_BODY_BUFFERED) return 0;
    /* No, the smaller of its limit, if any, and what fits */
    if ((rOpt->maxBodyLen != 0) && (rOpt->maxBodyLen < (uint64_t)room)) return rOpt->maxBodyLen;
    return (uint64_t)room;
}

/* --------------------------------------------------------------------------------------------- */
/* Runs conn's handler once its body is in rx, ending at rx index end.                           */
/* --------------------------------------------------------------------------------------------- */
static void _SSFHTTPDBodyDone(SSFHTTPDConn_t *conn, size_t end, SSFPortTick_t now)
{
    SSF_REQUIRE(conn != NULL);
    SSF_REQUIRE(end <= conn->rxLen);

    conn->consumeLen = end;
    _SSFHTTPDCallHandler(conn, conn->handler, conn->handlerCtx, now);
}

/* --------------------------------------------------------------------------------------------- */
/* Takes what conn's rx holds of the body; runs the handler or answers an error when it can.     */
/* --------------------------------------------------------------------------------------------- */
static void _SSFHTTPDBodyProgress(SSFHTTPDConn_t *conn, SSFPortTick_t now)
{
    size_t headLen;

    SSF_REQUIRE(conn != NULL);
    SSF_REQUIRE(conn->state == SSF_HTTPD_CONN_READ_BODY);

    headLen = conn->head.headLen;
    /* A streamed body that is not chunked is offered as it is, as it comes */
    if ((conn->bodyInFn != NULL) && (conn->frame != SSF_HTTPD_FRAME_CHUNKED)) return;
    /* Is the length known? */
    if (conn->frame == SSF_HTTPD_FRAME_LENGTH)
    {
        /* Yes, the body is the next contentLength bytes */
        if ((conn->rxLen - headLen) < conn->contentLength) return;
        conn->bodyLen = (size_t)conn->contentLength;
        _SSFHTTPDBodyDone(conn, headLen + conn->bodyLen, now);
        return;
    }
    /* No, decode chunks, moving their data to right after the undelivered body */
    SSF_ASSERT(conn->frame == SSF_HTTPD_FRAME_CHUNKED);
    while (conn->rawOff < conn->rxLen)
    {
        SSFHTTPHdrChunk_t res;
        size_t used = 0;
        const uint8_t *data = NULL;
        size_t dataLen = 0;

        res = SSFHTTPHdrChunkedDecode(&conn->dec, &conn->rx[conn->rawOff],
                                      conn->rxLen - conn->rawOff, &used, &data, &dataLen);
        conn->rawOff += used;
        if (res == SSF_HTTP_HDR_CHUNK_MALFORMED)
        {
            _SSFHTTPDAbort(conn, 400u, now);
            return;
        }
        if (dataLen > 0)
        {
            /* Is the body larger than the route takes (RFC 9110 15.5.14)? */
            if ((uint64_t)dataLen > (conn->bodyCap - conn->bodyTotal))
            {
                /* Yes */
                _SSFHTTPDAbort(conn, 413u, now);
                return;
            }
            memmove(&conn->rx[headLen + conn->bodyLen], data, dataLen);
            conn->bodyLen += dataLen;
            conn->bodyTotal += dataLen;
        }
        if (res == SSF_HTTP_HDR_CHUNK_DONE)
        {
            /* The body ends; the next request starts at rawOff */
            if (conn->bodyInFn == NULL) _SSFHTTPDBodyDone(conn, conn->rawOff, now);
            else conn->isChunkDone = true;
            return;
        }
        SSF_ASSERT(used > 0);
    }
    /* Drop the framing consumed so the buffer has room for what comes next */
    SSF_ASSERT(conn->rawOff >= (headLen + conn->bodyLen));
    memmove(&conn->rx[headLen + conn->bodyLen], &conn->rx[conn->rawOff],
            conn->rxLen - conn->rawOff);
    conn->rxLen -= conn->rawOff - (headLen + conn->bodyLen);
    conn->rawOff = headLen + conn->bodyLen;
}

/* --------------------------------------------------------------------------------------------- */
/* Offers conn's streamed body to the app, or ends it; true if the app took bytes or it ended.   */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFHTTPDStreamStep(SSFHTTPDConn_t *conn, SSFPortTick_t now)
{
    size_t headLen;
    size_t pend;
    size_t taken = 0;
    bool isDone;
    bool isOk;
    bool isCloseDecided;

    SSF_REQUIRE(conn != NULL);
    SSF_REQUIRE(conn->bodyInFn != NULL);

    headLen = conn->head.headLen;
    /* How much undelivered body is in rx, and has all of it arrived? */
    if (conn->frame == SSF_HTTPD_FRAME_LENGTH)
    {
        pend = conn->rxLen - headLen;
        if ((uint64_t)pend > conn->contentLength) pend = (size_t)conn->contentLength;
        isDone = (conn->contentLength == 0);
    }
    else
    {
        pend = conn->bodyLen;
        isDone = (conn->frame == SSF_HTTPD_FRAME_NONE) || conn->isChunkDone;
    }
    /* Is there body to offer? */
    if (pend > 0)
    {
        /* Yes, a response now leaves the rest of the body unread, so it closes */
        isCloseDecided = conn->isClose;
        conn->isClose = true;
        _SSFHTTPDEnterApp(conn);
        isOk = conn->bodyInFn(conn->handlerCtx, &conn->req, &conn->rx[headLen], pend, &taken,
                              false);
        if (_SSFHTTPDLeaveApp(conn)) return true;
        SSF_ASSERT(taken <= pend);
        /* Did the app refuse the body without a response? */
        if (isOk == false)
        {
            /* Yes */
            _SSFHTTPDAbort(conn, 500u, now);
            return true;
        }
        /* No, drop what it took; the rest is offered again (back-pressure) */
        conn->isClose = isCloseDecided;
        conn->state = SSF_HTTPD_CONN_READ_BODY;
        memmove(&conn->rx[headLen], &conn->rx[headLen + taken], conn->rxLen - headLen - taken);
        conn->rxLen -= taken;
        if (conn->frame == SSF_HTTPD_FRAME_LENGTH) conn->contentLength -= taken;
        else
        {
            conn->bodyLen -= taken;
            conn->rawOff -= taken;
        }
        /* Time the app takes is not idle time */
        conn->deadline = now + _ssfhttpd.opts.bodyIdleTimeout;
        return taken > 0;
    }
    /* No, is more to come? */
    if (isDone == false) return false;
    /* No, the end call must respond */
    conn->consumeLen = (conn->frame == SSF_HTTPD_FRAME_CHUNKED) ? conn->rawOff : headLen;
    _SSFHTTPDEnterApp(conn);
    (void)conn->bodyInFn(conn->handlerCtx, &conn->req, (const uint8_t *)"", 0, &taken, true);
    if (_SSFHTTPDLeaveApp(conn) == false) _SSFHTTPDAbort(conn, 500u, now);
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Starts conn's body: read, then handler (bodyInFn NULL); or handler, then bodyInFn.            */
/* --------------------------------------------------------------------------------------------- */
static void _SSFHTTPDBeginBody(SSFHTTPDConn_t *conn, SSFHTTPDHandlerFn_t handler, void *ctxOpt,
                               SSFHTTPDBodyInFn_t bodyInFn, uint64_t bodyCap, SSFPortTick_t now)
{
    bool isCloseDecided;

    SSF_REQUIRE(conn != NULL);
    SSF_REQUIRE(handler != NULL);

    conn->handler = handler;
    conn->handlerCtx = ctxOpt;
    conn->bodyInFn = bodyInFn;
    conn->bodyCap = bodyCap;
    conn->bodyLen = 0;
    conn->bodyTotal = 0;
    conn->isChunkDone = false;
    switch (conn->frame)
    {
    case SSF_HTTPD_FRAME_NONE:
        if (bodyInFn == NULL)
        {
            _SSFHTTPDBodyDone(conn, conn->head.headLen, now);
            return;
        }
        break;
    case SSF_HTTPD_FRAME_LENGTH:
        /* Is the body larger than the route takes? */
        if (conn->contentLength > bodyCap)
        {
            /* Yes, refuse it unread */
            _SSFHTTPDRespondPlain(conn, 413u, NULL, true, now);
            return;
        }
        break;
    case SSF_HTTPD_FRAME_CHUNKED:
        SSFHTTPHdrChunkedInit(&conn->dec);
        conn->rawOff = conn->head.headLen;
        break;
    default:
        SSF_ERROR();
    }
    /* Is body still to be read, but rx full of head? */
    if ((conn->head.headLen == sizeof(conn->rx)) &&
        ((conn->frame == SSF_HTTPD_FRAME_CHUNKED) ||
         ((conn->frame == SSF_HTTPD_FRAME_LENGTH) && (conn->contentLength > 0))))
    {
        /* Yes, there is nowhere to read it into */
        _SSFHTTPDRespondPlain(conn, 431u, NULL, true, now);
        return;
    }
    /* Is the body streamed? */
    if (bodyInFn != NULL)
    {
        /* Yes, the handler sees the head first; a response refuses the body unread */
        isCloseDecided = conn->isClose;
        conn->isClose = isCloseDecided || (conn->frame != SSF_HTTPD_FRAME_NONE);
        _SSFHTTPDEnterApp(conn);
        handler(ctxOpt, &conn->req);
        if (_SSFHTTPDLeaveApp(conn)) return;
        conn->isClose = isCloseDecided;
    }
    conn->state = SSF_HTTPD_CONN_READ_BODY;
    conn->txLen = 0;
    conn->txOff = 0;
    /* Does the client wait to be told to send the body? */
    if (conn->isExpect100 && (conn->frame != SSF_HTTPD_FRAME_NONE))
    {
        /* Yes, send 100 Continue first; the body is read once it is sent */
        static const char cont[] = "HTTP/1.1 100 Continue\r\n\r\n";

        SSF_ASSERT(sizeof(cont) <= sizeof(conn->tx));
        memcpy(conn->tx, cont, sizeof(cont) - 1u);
        conn->txLen = sizeof(cont) - 1u;
        conn->deadline = now + _ssfhttpd.opts.sendIdleTimeout;
        return;
    }
    conn->deadline = now + _ssfhttpd.opts.bodyIdleTimeout;
    _SSFHTTPDBodyProgress(conn, now);
}

/* --------------------------------------------------------------------------------------------- */
/* Runs authFn with ctxOpt for conn's request; returns its verdict.                              */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFHTTPDCallAuth(SSFHTTPDConn_t *conn, SSFHTTPDAuthFn_t authFn, void *ctxOpt)
{
    bool isOk;

    SSF_REQUIRE(conn != NULL);
    SSF_REQUIRE(authFn != NULL);

    /* The accessors work, but the request has no id and may not be answered yet */
    conn->state = SSF_HTTPD_CONN_HANDLER;
    conn->isInHandler = true;
    conn->isInAuth = true;
    _ssfhttpd.callbackDepth++;
    isOk = authFn(ctxOpt, &conn->req);
    _ssfhttpd.callbackDepth--;
    conn->isInAuth = false;
    conn->isInHandler = false;
    return isOk;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if every member of conn's Expect fields is 100-continue, case ignored.           */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFHTTPDIsOnly100Continue(const SSFHTTPDConn_t *conn)
{
    static const char want[] = "100-continue";
    uint16_t index = 0;
    const uint8_t *v;
    size_t vLen;
    size_t i;
    size_t start;
    size_t end;
    size_t k;

    SSF_REQUIRE(conn != NULL);

    while (SSFHTTPHdrReqFindField(conn->rx, &conn->head, "expect", &index, &v, &vLen))
    {
        /* Check each comma-separated member; empty ones are ignored (RFC 9110 5.6.1) */
        i = 0;
        while (i < vLen)
        {
            start = i;
            while ((i < vLen) && (v[i] != ',')) i++;
            end = i;
            i++;
            while ((start < end) && ((v[start] == ' ') || (v[start] == '\t'))) start++;
            while ((end > start) && ((v[end - 1u] == ' ') || (v[end - 1u] == '\t'))) end--;
            if (start == end) continue;
            if ((end - start) != (sizeof(want) - 1u)) return false;
            for (k = 0; k < (sizeof(want) - 1u); k++)
            {
                /* Bit 5 folds letters; only controls, which the parser refused, fold to digits */
                if ((v[start + k] | 0x20u) != (uint8_t)want[k]) return false;
            }
        }
    }
    return true;
}

#if SSF_HTTPD_CONFIG_ENABLE_STATIC == 1
/* --------------------------------------------------------------------------------------------- */
/* Returns true if the len-byte weight value at w is 0: "0" or "0." and up to three zeros.       */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFHTTPDIsQZero(const uint8_t *w, size_t len)
{
    size_t i;

    SSF_REQUIRE(w != NULL);

    /* qvalue = ( "0" [ "." 0*3DIGIT ] ) / ( "1" [ "." 0*3("0") ] ) (RFC 9110 12.4.2) */
    if ((len == 0) || (w[0] != '0')) return false;
    if (len == 1u) return true;
    if ((w[1] != '.') || (len > 5u)) return false;
    for (i = 2u; i < len; i++) { if (w[i] != '0') return false; }
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Reads a coding's parameters up to the next ','; true if its weight is q=0.                    */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFHTTPDCodingParams(const uint8_t *v, size_t vLen, size_t *iInOut)
{
    size_t i;
    size_t w;
    bool isZero = false;

    SSF_REQUIRE((v != NULL) || (vLen == 0));
    SSF_REQUIRE(iInOut != NULL);
    SSF_REQUIRE(*iInOut <= vLen);

    /* Of the parameters, only the weight matters */
    i = *iInOut;
    while ((i < vLen) && (v[i] != ','))
    {
        /* Is it other than a parameter's start? */
        if (v[i] != ';')
        {
            /* Yes, skip it */
            i++;
            continue;
        }
        /* No, is the parameter other than the weight? */
        i++;
        while ((i < vLen) && ((v[i] == ' ') || (v[i] == '\t'))) i++;
        if (((i + 1u) >= vLen) || ((v[i] | 0x20u) != 'q') || (v[i + 1u] != '='))
        {
            /* Yes, skip it */
            continue;
        }
        /* No, read the weight */
        i += 2u;
        w = i;
        while ((i < vLen) && (v[i] != ',') && (v[i] != ';') && (v[i] != ' ') &&
               (v[i] != '\t')) i++;
        isZero = _SSFHTTPDIsQZero(&v[w], i - w);
    }
    *iInOut = i;
    return isZero;
}

/* --------------------------------------------------------------------------------------------- */
/* Reads the Accept-Encoding member at *iInOut; true if its weight is q=0.                       */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFHTTPDNextCoding(const uint8_t *v, size_t vLen, size_t *iInOut, size_t *startOut,
                                size_t *lenOut)
{
    size_t i;

    SSF_REQUIRE((v != NULL) || (vLen == 0));
    SSF_REQUIRE(iInOut != NULL);
    SSF_REQUIRE(*iInOut <= vLen);
    SSF_REQUIRE(startOut != NULL);
    SSF_REQUIRE(lenOut != NULL);

    /* Each member: coding *( OWS ";" OWS name "=" value ); empty ones are ignored */
    i = *iInOut;
    while ((i < vLen) && ((v[i] == ' ') || (v[i] == '\t') || (v[i] == ','))) i++;
    *startOut = i;
    while ((i < vLen) && (v[i] != ',') && (v[i] != ';') && (v[i] != ' ') &&
           (v[i] != '\t')) i++;
    *lenOut = i - *startOut;
    *iInOut = i;
    return _SSFHTTPDCodingParams(v, vLen, iInOut);
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if conn's request takes a gzip content coding (RFC 9110 12.5.3).                 */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFHTTPDAcceptsGzip(const SSFHTTPDConn_t *conn)
{
    uint16_t index = 0;
    const uint8_t *v;
    size_t vLen;
    int8_t gzip = -1;                /* -1 not named, 0 refused (q=0), 1 taken */
    int8_t any = -1;                 /* The same for "*" */
    bool isField = false;

    SSF_REQUIRE(conn != NULL);

    while (SSFHTTPHdrReqFindField(conn->rx, &conn->head, "accept-encoding", &index, &v, &vLen))
    {
        size_t i = 0;

        isField = true;
        while (i < vLen)
        {
            size_t start;
            size_t len;
            bool isZero = _SSFHTTPDNextCoding(v, vLen, &i, &start, &len);

            /* Is the coding gzip, or x-gzip, which is gzip (RFC 9110 8.4.1.3)? */
            if (((len == 4u) && SSFMatchStrNI((const char *)&v[start], "gzip", 4u)) ||
                ((len == 6u) && SSFMatchStrNI((const char *)&v[start], "x-gzip", 6u)))
            {
                /* Yes */
                gzip = isZero ? 0 : 1;
            }
            /* No, is it "*"? */
            else if ((len == 1u) && (v[start] == '*'))
            {
                /* Yes */
                any = isZero ? 0 : 1;
            }
        }
    }
    /* Is there no field, which takes any coding? */
    if (isField == false) return true;
    /* No, is gzip named? */
    if (gzip >= 0) return (gzip == 1);
    /* No, "*" decides */
    return (any == 1);
}

/* --------------------------------------------------------------------------------------------- */
/* Reads the tag list member at *iInOut: "*" or a tag at *startOut (no W/); false at the end.    */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFHTTPDNextETag(const uint8_t *v, size_t vLen, size_t *iInOut, size_t *startOut,
                              bool *isStarOut)
{
    size_t i;

    SSF_REQUIRE((v != NULL) || (vLen == 0));
    SSF_REQUIRE(iInOut != NULL);
    SSF_REQUIRE(*iInOut <= vLen);
    SSF_REQUIRE(startOut != NULL);
    SSF_REQUIRE(isStarOut != NULL);

    /* "*" / #entity-tag; a tag may hold commas, so each is read whole */
    i = *iInOut;
    *isStarOut = false;
    while ((i < vLen) && ((v[i] == ' ') || (v[i] == '\t') || (v[i] == ','))) i++;
    /* Is the list over? */
    if (i == vLen) return false;
    /* No, is it "*"? */
    if (v[i] == '*')
    {
        /* Yes */
        *isStarOut = true;
        return true;
    }
    /* No, a weak tag's W/ is ignored (RFC 9110 8.8.3.2) */
    if (((i + 1u) < vLen) && (v[i] == 'W') && (v[i + 1u] == '/')) i += 2u;
    /* Is it not a tag? */
    if ((i == vLen) || (v[i] != '"'))
    {
        /* Yes, a field that is not a list of tags matches nothing more */
        return false;
    }
    /* No, does it run to its closing quote? */
    *startOut = i;
    i++;
    while ((i < vLen) && (v[i] != '"')) i++;
    if (i == vLen) return false;
    /* Yes */
    *iInOut = i + 1u;
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if conn's field nameStr is "*" or lists etagOpt (RFC 9110 13.1.1, 13.1.2).       */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFHTTPDIsETagListed(const SSFHTTPDConn_t *conn, SSFCStrIn_t nameStr,
                                  SSFCStrIn_t etagOpt, bool isStrong)
{
    uint16_t index = 0;
    const uint8_t *v;
    size_t vLen;
    SSFCStrIn_t etag = (etagOpt != NULL) ? etagOpt : "";     /* "" is no tag, so only "*" hits */
    size_t tagLen;
    bool isWeak;

    SSF_REQUIRE(conn != NULL);
    SSF_REQUIRE(nameStr != NULL);

    /* Weak comparison ignores W/; strong takes no tag that has it (RFC 9110 8.8.3.2) */
    isWeak = ((etag[0] == 'W') && (etag[1] == '/'));
    if (isWeak) etag += 2;
    tagLen = _SSFHTTPDStrLen(etag);
    while (SSFHTTPHdrReqFindField(conn->rx, &conn->head, nameStr, &index, &v, &vLen))
    {
        size_t i = 0;
        size_t start = 0;
        bool isStar;

        while (_SSFHTTPDNextETag(v, vLen, &i, &start, &isStar))
        {
            /* Is it "*"? */
            if (isStar) return true;
            /* No, does a strong comparison refuse it? Only W/ puts '/' before a member's quote */
            if (isStrong && (isWeak || ((start > 0) && (v[start - 1u] == '/'))))
            {
                /* Yes, skip it */
                continue;
            }
            /* No, is it this tag? */
            if (((i - start) == tagLen) && (memcmp(&v[start], etag, tagLen) == 0))
            {
                /* Yes */
                return true;
            }
        }
    }
    return false;
}

/* --------------------------------------------------------------------------------------------- */
/* Gives the next bytes of conn's static file; bufSize never exceeds what is left.               */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFHTTPDStaticOut(void *ctx, SSFHTTPDReqId_t id, uint8_t *bufOut, size_t bufSize,
                               size_t *lenOut, bool *isEndOut)
{
    SSFHTTPDConn_t *conn = (SSFHTTPDConn_t *)ctx;

    SSF_REQUIRE(ctx != NULL);
    SSF_REQUIRE(bufOut != NULL);
    SSF_REQUIRE(lenOut != NULL);
    SSF_REQUIRE(isEndOut != NULL);
    SSF_REQUIRE((uint64_t)bufSize <= conn->outLeft);
    (void)id;

    /* The pull ends the body when the length is given */
    memcpy(bufOut, conn->outData, bufSize);
    conn->outData += bufSize;
    *lenOut = bufSize;
    *isEndOut = false;
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Puts conn's path, dot segments removed, in pathStrOut; NULL if it cannot be a file's.         */
/* --------------------------------------------------------------------------------------------- */
static SSFCStrIn_t _SSFHTTPDStaticPath(const SSFHTTPDConn_t *conn, SSFCStrOut_t pathStrOut,
                                       size_t pathStrSize)
{
    SSF_REQUIRE(conn != NULL);
    SSF_REQUIRE(pathStrOut != NULL);
    SSF_REQUIRE(pathStrSize > 0);

    /* Are there no files, or is the path as sent too long for the buffer? */
    if ((_ssfhttpd.opts.staticCount == 0) || (conn->pathLen >= pathStrSize))
    {
        /* Yes, none is found, even if removing dot segments would have made it fit */
        return NULL;
    }
    /* No */
    memcpy(pathStrOut, conn->path, conn->pathLen);
    pathStrOut[conn->pathLen] = 0;
    (void)SSFURIRemoveDotSegments(pathStrOut, pathStrSize);
    return pathStrOut;
}

/* --------------------------------------------------------------------------------------------- */
/* Finds the plain and gzip files at path; either may be NULL.                                   */
/* --------------------------------------------------------------------------------------------- */
static void _SSFHTTPDStaticFind(SSFCStrIn_t path, const SSFHTTPDStatic_t **plainOut,
                                const SSFHTTPDStatic_t **gzOut)
{
    uint16_t i;

    SSF_REQUIRE(path != NULL);
    SSF_REQUIRE(plainOut != NULL);
    SSF_REQUIRE(gzOut != NULL);

    *plainOut = NULL;
    *gzOut = NULL;
    for (i = 0; i < _ssfhttpd.opts.staticCount; i++)
    {
        const SSFHTTPDStatic_t *e = &_ssfhttpd.opts.staticOpt[i];

        /* Is the file at another path? */
        if (_SSFHTTPDStrEq(e->path, path) == false)
        {
            /* Yes, skip it */
            continue;
        }
        /* No */
        if (e->isGzip) *gzOut = e;
        else *plainOut = e;
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Sends static file e's head with status (200 or 304) and, for a 200 GET, its body.             */
/* --------------------------------------------------------------------------------------------- */
static void _SSFHTTPDStaticSend(SSFHTTPDConn_t *conn, const SSFHTTPDStatic_t *e, uint16_t status,
                                bool isVary, SSFPortTick_t now)
{
    char lenStr[24];

    SSF_REQUIRE(conn != NULL);
    SSF_REQUIRE(e != NULL);
    SSF_REQUIRE((status == 200u) || (status == 304u));

    /* Every field is bounded, so the head fits TX_BUF_SIZE (512; 1024 with CORS) */
    SSF_ASSERT(_SSFHTTPDHeadBegin(conn, status));
    /* A 304 has the validator and cache fields only (RFC 9110 15.4.5) */
    if (status == 200u)
    {
        _SSFHTTPDAddField(conn, "Content-Type", e->contentType);
        if (e->isGzip) _SSFHTTPDAddField(conn, "Content-Encoding", "gzip");
    }
    if (e->etagOpt != NULL) _SSFHTTPDAddField(conn, "ETag", e->etagOpt);
    if (e->cacheControlOpt != NULL) _SSFHTTPDAddField(conn, "Cache-Control", e->cacheControlOpt);
    /* Which file is sent depends on Accept-Encoding (RFC 9110 12.5.5) */
    if (isVary) _SSFHTTPDAddField(conn, "Vary", "Accept-Encoding");
    if (status == 200u)
    {
        SSF_ASSERT(SSFDecUIntToStr((uint64_t)e->dataLen, lenStr, sizeof(lenStr)) > 0);
        _SSFHTTPDAddField(conn, "Content-Length", lenStr);
    }
    SSF_ASSERT(SSFHTTPHdrReqEnd(conn->tx, sizeof(conn->tx), &conn->txLen));
    /* Does a body follow (RFC 9110 9.3.2)? */
    if ((status == 200u) && (conn->isHead == false) && (e->dataLen > 0))
    {
        /* Yes, sent from the table as tx has room */
        conn->bodyOutFn = _SSFHTTPDStaticOut;
        conn->bodyOutCtx = conn;
        conn->outLeft = (uint64_t)e->dataLen;
        conn->isOutChunked = false;
        conn->outData = e->data;
    }
    _SSFHTTPDSendStart(conn, now);
}

/* --------------------------------------------------------------------------------------------- */
/* Answers conn's GET or HEAD with the static file at path; false, doing nothing, if none.       */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFHTTPDServeStatic(SSFHTTPDConn_t *conn, SSFCStrIn_t path, bool isUnread,
                                 SSFPortTick_t now)
{
    const SSFHTTPDStatic_t *plain;
    const SSFHTTPDStatic_t *gz;
    const SSFHTTPDStatic_t *e;
    uint16_t status;

    SSF_REQUIRE(conn != NULL);
    SSF_REQUIRE(path != NULL);

    /* Is no file at path? */
    _SSFHTTPDStaticFind(path, &plain, &gz);
    if ((plain == NULL) && (gz == NULL))
    {
        /* Yes */
        return false;
    }
    /* No, does the path check credentials, and are they refused? */
    e = (plain != NULL) ? plain : gz;
    if (e->isAuth &&
        (_SSFHTTPDCallAuth(conn, _ssfhttpd.opts.staticAuthFnOpt,
                           _ssfhttpd.opts.staticAuthCtxOpt) == false))
    {
        /* Yes, first, as for a route; a path's files share the rule */
        _SSFHTTPDRespondPlain(conn, 401u, NULL, isUnread, now);
        return true;
    }
    /* No, does the request have a body? */
    if (isUnread)
    {
        /* Yes, a file takes none */
        _SSFHTTPDRespondPlain(conn, 413u, NULL, true, now);
        return true;
    }
    /* No, does the client take gzip (RFC 9110 12.5.3)? */
    if ((gz != NULL) && _SSFHTTPDAcceptsGzip(conn)) e = gz;
    /* No, is there a plain file, which any client takes? */
    else if (plain != NULL) e = plain;
    else
    {
        /* No, only gzip, which SSF cannot decode for the client */
        _SSFHTTPDRespondPlain(conn, 406u, NULL, false, now);
        return true;
    }
    /* Does the client want only another version (RFC 9110 13.1.1, first by 13.2.2)? */
    if ((SSFHTTPHdrReqFieldCount(conn->rx, &conn->head, "if-match") > 0) &&
        (_SSFHTTPDIsETagListed(conn, "if-match", e->etagOpt, true) == false))
    {
        /* Yes */
        _SSFHTTPDRespondPlain(conn, 412u, NULL, false, now);
        return true;
    }
    /* No, is the client's copy current (RFC 9110 13.1.2)? */
    status = _SSFHTTPDIsETagListed(conn, "if-none-match", e->etagOpt, false) ? 304u : 200u;
    _SSFHTTPDStaticSend(conn, e, status, (gz != NULL), now);
    return true;
}
#endif /* SSF_HTTPD_CONFIG_ENABLE_STATIC */

/* --------------------------------------------------------------------------------------------- */
/* Checks conn's expectation and target, ending method in place; 0 or the status to answer.      */
/* --------------------------------------------------------------------------------------------- */
static uint16_t _SSFHTTPDCheckRequest(SSFHTTPDConn_t *conn, char **methodOut)
{
    char *method;
    char *target;
    bool isAbsolute;

    SSF_REQUIRE(conn != NULL);
    SSF_REQUIRE(methodOut != NULL);

    *methodOut = NULL;
    /* Is there an expectation (RFC 9110 10.1.1)? */
    if (SSFHTTPHdrReqFieldCount(conn->rx, &conn->head, "expect") > 0)
    {
        /* Yes, is it other than 100-continue? */
        if (_SSFHTTPDIsOnly100Continue(conn) == false)
        {
            /* Yes, it cannot be met */
            return 417u;
        }
        /* No, an HTTP/1.0 client cannot expect it, so it is ignored */
        conn->isExpect100 = (conn->head.versionMinor >= 1u);
    }

    /* The method and target are each followed by SP: end them in place */
    method = (char *)&conn->rx[conn->head.methodOff];
    method[conn->head.methodLen] = 0;
    target = (char *)&conn->rx[conn->head.targetOff];
    target[conn->head.targetLen] = 0;
    *methodOut = method;
    conn->paramCount = 0;
    isAbsolute = (SSFMatchStrNI(target, "http://", 7u) || SSFMatchStrNI(target, "https://", 8u));

    /* Is the target absolute-form but not a usable http(s) URI (RFC 9112 3.2.2, RFC 9110 4.2)? */
    if (_SSFHTTPDIsAbsoluteBad(target, conn->head.targetLen, isAbsolute))
    {
        /* Yes */
        return 400u;
    }
    /* No, does it name a host this server does not answer to (DNS rebinding), or https in clear? */
    if ((_SSFHTTPDIsHostOk(conn, target, isAbsolute) == false) ||
        (_SSFHTTPDIsSchemeOk(conn, target) == false))
    {
        /* Yes, misdirected (RFC 9110 15.5.20) */
        return 421u;
    }
    /* No, is it CONNECT, which needs a tunnel (RFC 9110 9.3.6)? */
    if (_SSFHTTPDStrEq(method, "CONNECT"))
    {
        /* Yes, not implemented; what follows may be the tunnel's data, so close (RFC 9931 8) */
        conn->isClose = true;
        return 501u;
    }
    /* No, is it a server-wide OPTIONS (RFC 9110 9.3.7)? */
    if (_SSFHTTPDStrEq(target, "*"))
    {
        /* Yes, the only method asterisk-form allows */
        return _SSFHTTPDStrEq(method, "OPTIONS") ? 204u : 400u;
    }
    /* No, is the target's form not routable? */
    if (_SSFHTTPDSplitTarget(conn, target, isAbsolute) == false)
    {
        /* Yes */
        return 400u;
    }
    /* No */
    return 0;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns the first route for conn's path and method (for HEAD, else GET), or NULL.             */
/* --------------------------------------------------------------------------------------------- */
static const SSFHTTPDRoute_t *_SSFHTTPDFindRoute(SSFHTTPDConn_t *conn, SSFCStrIn_t method,
                                                bool *isPathMatchOut)
{
    uint32_t i;
    uint32_t pass;

    SSF_REQUIRE(conn != NULL);
    SSF_REQUIRE(method != NULL);
    SSF_REQUIRE(isPathMatchOut != NULL);

    *isPathMatchOut = false;
    for (pass = 0; pass < 2u; pass++)
    {
        SSFCStrIn_t want = (pass == 0) ? method : "GET";

        /* Is it the GET pass, for other than HEAD? */
        if ((pass == 1u) && (conn->isHead == false))
        {
            /* Yes, there is none */
            break;
        }
        /* No */
        for (i = 0; i < _ssfhttpd.opts.routeCount; i++)
        {
            const SSFHTTPDRoute_t *r = &_ssfhttpd.opts.routesOpt[i];

            /* Is the route for another path? */
            if (SSFMatchPath(r->pattern, conn->path, conn->params,
                             SSF_HTTPD_CONFIG_MAX_ROUTE_PARAMS, &conn->paramCount) == false)
            {
                /* Yes, skip it */
                continue;
            }
            /* No, does it take any method or the one wanted? */
            *isPathMatchOut = true;
            if ((r->methodOpt == NULL) || _SSFHTTPDStrEq(r->methodOpt, want))
            {
                /* Yes, it is selected */
                return r;
            }
        }
    }
    return NULL;
}

/* --------------------------------------------------------------------------------------------- */
/* Routes conn's checked request; 0 if answered, else the status for the server to answer.       */
/* --------------------------------------------------------------------------------------------- */
static uint16_t _SSFHTTPDRoute(SSFHTTPDConn_t *conn, SSFCStrIn_t method, bool isUnread,
                               SSFPortTick_t now)
{
    const SSFHTTPDRoute_t *sel;
    bool isPathMatch;
    SSFCStrIn_t staticPath = NULL;
#if SSF_HTTPD_CONFIG_ENABLE_STATIC == 1
    char staticBuf[SSF_HTTPD_STATIC_PATH_MAX_LEN + 1u];
    uint32_t i;
#endif

    SSF_REQUIRE(conn != NULL);
    SSF_REQUIRE(method != NULL);

#if SSF_HTTPD_CONFIG_ENABLE_CORS == 1
    /* A CORS preflight is answered by the server, before credentials are checked */
    if (_SSFHTTPDPreflight(conn, method, isUnread, now)) return 0;
#endif

    /* Does a route take the request? */
    sel = _SSFHTTPDFindRoute(conn, method, &isPathMatch);
    if (sel != NULL)
    {
        SSF_ASSERT(conn->paramCount <= SSF_HTTPD_CONFIG_MAX_ROUTE_PARAMS);
        /* Yes, does the route check credentials, and are they refused? */
        if ((sel->authFnOpt != NULL) &&
            (_SSFHTTPDCallAuth(conn, sel->authFnOpt, sel->ctxOpt) == false))
        {
            /* Yes, before any body is read */
            return 401u;
        }
        /* No, run it */
        _SSFHTTPDBeginBody(conn, sel->handler, sel->ctxOpt, sel->bodyInFnOpt,
                           _SSFHTTPDBodyCap(conn, sel), now);
        return 0;
    }
    conn->paramCount = 0;
#if SSF_HTTPD_CONFIG_ENABLE_STATIC == 1
    /* No route takes it; is a static file at the path? */
    staticPath = _SSFHTTPDStaticPath(conn, staticBuf, sizeof(staticBuf));
    if (staticPath != NULL)
    {
        /* Maybe, is it GET or HEAD, and is a file there to answer it? */
        if ((_SSFHTTPDStrEq(method, "GET") || conn->isHead) &&
            _SSFHTTPDServeStatic(conn, staticPath, isUnread, now))
        {
            /* Yes, answered */
            return 0;
        }
        /* Other methods are not allowed there, unless the fallback takes them */
        for (i = 0; i < _ssfhttpd.opts.staticCount; i++)
        {
            if (_SSFHTTPDStrEq(_ssfhttpd.opts.staticOpt[i].path, staticPath)) isPathMatch = true;
        }
    }
#endif
    /* Is the method neither standard nor named by a route (RFC 9110 9.1)? */
    if (_SSFHTTPDIsKnownMethod(method) == false)
    {
        /* Yes, only a route for any method could have taken it */
        return 501u;
    }
    /* No, is there a fallback? */
    if (_ssfhttpd.opts.fallbackFnOpt != NULL)
    {
        /* Yes, it takes the request */
        _SSFHTTPDBeginBody(conn, _ssfhttpd.opts.fallbackFnOpt, _ssfhttpd.opts.fallbackCtxOpt,
                           NULL, _SSFHTTPDBodyCap(conn, NULL), now);
        return 0;
    }
    /* No, is the path unknown? */
    if (isPathMatch == false)
    {
        /* Yes */
        return 404u;
    }
    /* No, the method is not allowed there; OPTIONS asks which are (RFC 9110 9.3.7, 15.5.6) */
    {
        char allow[SSF_HTTPD_ALLOW_MAX_LEN + 1u];

        SSF_ASSERT(_SSFHTTPDBuildAllow(&_ssfhttpd.opts, conn->path, staticPath, allow,
                                       sizeof(allow)));
        _SSFHTTPDRespondPlain(conn, _SSFHTTPDStrEq(method, "OPTIONS") ? 204u : 405u, allow,
                              isUnread, now);
    }
    return 0;
}

/* --------------------------------------------------------------------------------------------- */
/* Routes conn's checked request: a route, the fallback, or an automatic answer.                 */
/* --------------------------------------------------------------------------------------------- */
static void _SSFHTTPDDispatch(SSFHTTPDConn_t *conn, SSFPortTick_t now)
{
    char *method;
    bool isUnread;
    uint16_t status;

    SSF_REQUIRE(conn != NULL);

    /* An answer made without reading a body leaves the stream unknown, so it closes */
    isUnread = (conn->frame != SSF_HTTPD_FRAME_NONE);

    /* Is the request well formed and for this server? */
    status = _SSFHTTPDCheckRequest(conn, &method);
    if (status == 0u)
    {
        /* Yes, route it */
        status = _SSFHTTPDRoute(conn, method, isUnread, now);
        /* Was it answered? */
        if (status == 0u)
        {
            /* Yes */
            return;
        }
    }
    /* No, the server answers */
    _SSFHTTPDRespondPlain(conn, status, NULL, isUnread, now);
}

/* --------------------------------------------------------------------------------------------- */
/* Sets conn's body framing (RFC 9112 6); false if it answered a framing error.                  */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFHTTPDCheckFraming(SSFHTTPDConn_t *conn, SSFPortTick_t now)
{
    const SSFHTTPHdrRequest_t *h;
    SSFHTTPHdrTE_t te;
    SSFHTTPHdrCL_t cl;
    uint64_t len = 0;

    SSF_REQUIRE(conn != NULL);

    h = &conn->head;
    te = SSFHTTPHdrReqTransferEncoding(conn->rx, h);
    cl = SSFHTTPHdrReqContentLength(conn->rx, h, &len);
    /* Is there a Transfer-Encoding? */
    if (te != SSF_HTTP_HDR_TE_NONE)
    {
        /* Yes, is it HTTP/1.0, with Content-Length, or not ending in chunked (RFC 9112 6.3)? */
        if ((h->versionMinor == 0) || (cl != SSF_HTTP_HDR_CL_NONE) ||
            ((te != SSF_HTTP_HDR_TE_CHUNKED) && (te != SSF_HTTP_HDR_TE_CODED_CHUNKED)))
        {
            /* Yes, refused; with Content-Length it may be request smuggling */
            _SSFHTTPDRespondPlain(conn, 400u, NULL, true, now);
            return false;
        }
        /* No, is there a coding other than chunked? */
        if (te == SSF_HTTP_HDR_TE_CODED_CHUNKED)
        {
            /* Yes, not implemented (RFC 9112 6.1) */
            _SSFHTTPDRespondPlain(conn, 501u, NULL, true, now);
            return false;
        }
        /* No */
        conn->frame = SSF_HTTPD_FRAME_CHUNKED;
        return true;
    }
    /* No, is the Content-Length invalid or conflicting (RFC 9112 6.3 #5)? */
    if (cl == SSF_HTTP_HDR_CL_INVALID)
    {
        /* Yes */
        _SSFHTTPDRespondPlain(conn, 400u, NULL, true, now);
        return false;
    }
    /* No, is there a body of known length? */
    if ((cl == SSF_HTTP_HDR_CL_VALID) && (len > 0))
    {
        /* Yes */
        conn->frame = SSF_HTTPD_FRAME_LENGTH;
        conn->contentLength = len;
    }
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Scans the reg-name at v to ":" or the end (RFC 3986 3.2.2); false on a bad character.         */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFHTTPDScanRegName(const uint8_t *v, size_t len, size_t *endOut)
{
    size_t i = 0;

    SSF_REQUIRE((v != NULL) || (len == 0));
    SSF_REQUIRE(endOut != NULL);

    /* reg-name = *( unreserved / pct-encoded / sub-delims ), which IPv4address is too */
    while ((i < len) && (v[i] != ':'))
    {
        /* Is it pct-encoded? */
        if (v[i] == '%')
        {
            /* Yes, are two hex digits missing? */
            if (((i + 2u) >= len) || (SSFIsHex(v[i + 1u]) == false) ||
                (SSFIsHex(v[i + 2u]) == false))
            {
                /* Yes */
                return false;
            }
            /* No */
            i += 3u;
            continue;
        }
        /* No, is it other than a letter, digit, unreserved or sub-delim? */
        if ((((v[i] | 0x20u) < 'a') || ((v[i] | 0x20u) > 'z')) &&
            ((v[i] < '0') || (v[i] > '9')) &&
            ((v[i] == 0) || (strchr("-._~!$&'()*+,;=", v[i]) == NULL)))
        {
            /* Yes */
            return false;
        }
        /* No */
        i++;
    }
    *endOut = i;
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if the len bytes at v are a Host value: uri-host [ ":" port ] (RFC 9110 7.2).    */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFHTTPDIsHostValue(const uint8_t *v, size_t len)
{
    char lit[SSF_HTTPD_IP_LITERAL_MAX_LEN + 3u];   /* "//" IP-literal NUL */
    SSFURIRef_t ref;
    size_t i = 0;

    SSF_REQUIRE((v != NULL) || (len == 0));

    /* Is it an IP-literal = "[" ( IPv6address / IPvFuture ) "]" (RFC 3986 3.2.2)? */
    if ((len > 0) && (v[0] == '['))
    {
        /* Yes, parsed as the authority of "//[...]", which is then IPv6 or IPvFuture */
        while ((i < len) && (v[i] != ']')) i++;
        /* Is "]" missing, or the literal longer than any valid one? */
        if ((i == len) || ((i + 1u) > SSF_HTTPD_IP_LITERAL_MAX_LEN)) return false;
        i++;
        lit[0] = '/';
        lit[1] = '/';
        memcpy(&lit[2], v, i);
        lit[i + 2u] = 0;
        if (SSFURIParse(lit, sizeof(lit), true, &ref) == false) return false;
    }
    /* No, is it a bad reg-name? */
    else if (_SSFHTTPDScanRegName(v, len, &i) == false)
    {
        /* Yes */
        return false;
    }
    /* Is there no port? An empty value names no host, which is valid (RFC 9112 3.2) */
    if (i == len) return true;
    /* No, port = *DIGIT (RFC 3986 3.2.3); is the host before it empty (RFC 9110 4.2.1)? */
    if ((i == 0) || (v[i] != ':')) return false;
    return _SSFHTTPDIsPortOk(&v[i + 1u], len - i - 1u);
}

/* --------------------------------------------------------------------------------------------- */
/* Sets whether conn closes after answering its checked request (RFC 9112 9.3).                  */
/* --------------------------------------------------------------------------------------------- */
static void _SSFHTTPDDecidePersistence(SSFHTTPDConn_t *conn)
{
    const SSFHTTPHdrRequest_t *h;
    bool is11;

    SSF_REQUIRE(conn != NULL);

    h = &conn->head;
    is11 = (h->versionMinor >= 1u);
    conn->requestCount++;
    conn->isClose = (_ssfhttpd.opts.keepAliveIdle == 0) ||
                    SSFHTTPHdrReqFieldHasToken(conn->rx, h, "connection", "close") ||
                    ((is11 == false) &&
                     (SSFHTTPHdrReqFieldHasToken(conn->rx, h, "connection", "keep-alive") ==
                      false)) ||
                    ((_ssfhttpd.opts.maxRequestsPerConn != 0) &&
                     (conn->requestCount >= _ssfhttpd.opts.maxRequestsPerConn));
    conn->isKeepAlive10 = (is11 == false) && (conn->isClose == false);
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if conn's one Host field has a valid value (RFC 9112 3.2).                       */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFHTTPDIsHostFieldValid(const SSFHTTPDConn_t *conn)
{
    uint16_t index = 0;
    const uint8_t *v;
    size_t len;

    SSF_REQUIRE(conn != NULL);

    SSF_ASSERT(SSFHTTPHdrReqFindField(conn->rx, &conn->head, "host", &index, &v, &len));
    return _SSFHTTPDIsHostValue(v, len);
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
    conn->frame = SSF_HTTPD_FRAME_NONE;
    conn->consumeLen = h->headLen;
    conn->bodyLen = 0;
    conn->isExpect100 = false;
    /* Known before any answer, so none to HEAD has a body (RFC 9110 9.3.2) */
    conn->isHead = (h->methodLen == 4u) && (memcmp(&conn->rx[h->methodOff], "HEAD", 4u) == 0);
#if SSF_HTTPD_CONFIG_ENABLE_CORS == 1
    conn->corsIdx = _SSFHTTPDCorsOrigin(conn);
#endif
    /* Is the major version not 1? */
    if (h->versionMajor != 1u)
    {
        /* Yes, not supported */
        _SSFHTTPDRespondPlain(conn, 505u, NULL, true, now);
        return;
    }
    /* No, is Host repeated, invalid, or missing from HTTP/1.1 and later (RFC 9112 3.2)? */
    hostCount = SSFHTTPHdrReqFieldCount(conn->rx, h, "host");
    if ((hostCount > 1u) || ((h->versionMinor >= 1u) && (hostCount == 0)) ||
        ((hostCount == 1u) && (_SSFHTTPDIsHostFieldValid(conn) == false)))
    {
        /* Yes */
        _SSFHTTPDRespondPlain(conn, 400u, NULL, true, now);
        return;
    }
    /* No, is the body's framing refused? */
    if (_SSFHTTPDCheckFraming(conn, now) == false) return;
    /* No */
    _SSFHTTPDDecidePersistence(conn);
    _SSFHTTPDDispatch(conn, now);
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
            _SSFHTTPDRespondPlain(conn, (conn->head.lineLen == 0) ? 414u : 431u, NULL, true, now);
        }
        break;
    case SSF_HTTP_HDR_MALFORMED:
        switch (conn->head.error)
        {
        case SSF_HTTP_HDR_REQ_ERR_TOO_MANY_FIELDS:
            _SSFHTTPDRespondPlain(conn, 431u, NULL, true, now);
            break;
        case SSF_HTTP_HDR_REQ_ERR_TOO_LARGE:
            _SSFHTTPDRespondPlain(conn, (conn->head.lineLen == 0) ? 414u : 431u, NULL, true, now);
            break;
        default:
            _SSFHTTPDRespondPlain(conn, 400u, NULL, true, now);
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
    SSF_REQUIRE((conn->state == SSF_HTTPD_CONN_IDLE) || (conn->state == SSF_HTTPD_CONN_READ_HEAD));

    /* Has the connection been idle too long? */
    if ((conn->state == SSF_HTTPD_CONN_IDLE) && (now >= conn->deadline))
    {
        /* Yes, end it gracefully (RFC 9112 9.5) */
        conn->state = SSF_HTTPD_CONN_SHUTDOWN;
        conn->deadline = now + _ssfhttpd.opts.sendIdleTimeout;
        return true;
    }
    /* Has the head taken too long? Bytes arriving do not extend it. */
    if (now >= conn->deadline)
    {
        /* Yes, close at once if nothing came, else tell the client */
        if (conn->rxLen == 0) _SSFHTTPDConnClose(conn);
        else _SSFHTTPDRespondPlain(conn, 408u, NULL, true, now);
        return true;
    }
    res = conn->transport->recv(conn->transport, &conn->rx[conn->rxLen],
                                sizeof(conn->rx) - conn->rxLen, &got);
    /* Did the client go away? */
    if ((res == SSF_NET_IO_CLOSED) || (res == SSF_NET_IO_ERROR))
    {
        /* Yes */
        _SSFHTTPDConnClose(conn);
        return true;
    }
    /* No, did no bytes come? */
    if ((res != SSF_NET_IO_SUCCESS) || (got == 0)) return false;
    SSF_ASSERT(got <= (sizeof(conn->rx) - conn->rxLen));
    /* Is this the first byte of the next request? */
    if (conn->state == SSF_HTTPD_CONN_IDLE)
    {
        /* Yes, its head has headTimeout from now */
        conn->state = SSF_HTTPD_CONN_READ_HEAD;
        conn->deadline = now + _ssfhttpd.opts.headTimeout;
    }

    /* Parse only when a line may have ended or the buffer is full */
    hasLF = (memchr(&conn->rx[conn->rxLen], '\n', got) != NULL);
    conn->rxLen += got;
    _SSFHTTPDSkipEmptyLines(conn);
    if (hasLF || (conn->rxLen == sizeof(conn->rx))) _SSFHTTPDParseHead(conn, now);
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Sends conn's 100 Continue, then starts reading the body; true if it made progress.            */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFHTTPDPumpContinue(SSFHTTPDConn_t *conn, SSFPortTick_t now)
{
    SSFNetIOResult_t res;
    size_t sent = 0;

    SSF_REQUIRE(conn != NULL);
    SSF_REQUIRE(conn->txOff < conn->txLen);

    res = conn->transport->send(conn->transport, &conn->tx[conn->txOff],
                                conn->txLen - conn->txOff, &sent);
    /* Did bytes go? */
    if ((res == SSF_NET_IO_SUCCESS) && (sent > 0))
    {
        /* Yes */
        SSF_ASSERT(sent <= (conn->txLen - conn->txOff));
        conn->txOff += sent;
        conn->deadline = now + _ssfhttpd.opts.sendIdleTimeout;
        /* Is it sent? */
        if (conn->txOff == conn->txLen)
        {
            /* Yes, the body may come now, and may be here already */
            conn->deadline = now + _ssfhttpd.opts.bodyIdleTimeout;
            _SSFHTTPDBodyProgress(conn, now);
        }
        return true;
    }
    /* Did the client go away or stop taking bytes for too long? */
    if ((res == SSF_NET_IO_CLOSED) || (res == SSF_NET_IO_ERROR) || (now >= conn->deadline))
    {
        /* Yes */
        _SSFHTTPDReqEnd(conn, (now >= conn->deadline) ? SSF_HTTPD_DONE_TIMEOUT :
                                                         SSF_HTTPD_DONE_CLIENT_CLOSED);
        _SSFHTTPDConnClose(conn);
        return true;
    }
    return false;
}

/* --------------------------------------------------------------------------------------------- */
/* Receives conn's request body; true if it made progress.                                       */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFHTTPDPumpReadBody(SSFHTTPDConn_t *conn, SSFPortTick_t now)
{
    SSFNetIOResult_t res;
    size_t got = 0;

    SSF_REQUIRE(conn != NULL);

    /* Is 100 Continue still being sent? */
    if (conn->txOff < conn->txLen) return _SSFHTTPDPumpContinue(conn, now);
    /* No, does a streamed body have bytes for the app, or end? */
    if ((conn->bodyInFn != NULL) && _SSFHTTPDStreamStep(conn, now)) return true;
    /* No, does the app still have body bytes it has not taken? */
    if ((conn->bodyInFn != NULL) && (conn->rxLen > conn->head.headLen) &&
        ((conn->frame == SSF_HTTPD_FRAME_LENGTH) || (conn->bodyLen > 0)))
    {
        /* Yes, nothing more is read until it does (back-pressure) */
        return false;
    }
    SSF_ASSERT(conn->rxLen < sizeof(conn->rx));

    /* Has the client sent nothing for too long? */
    if (now >= conn->deadline)
    {
        /* Yes */
        _SSFHTTPDAbort(conn, 408u, now);
        return true;
    }
    res = conn->transport->recv(conn->transport, &conn->rx[conn->rxLen],
                                sizeof(conn->rx) - conn->rxLen, &got);
    /* Did the client go away? */
    if ((res == SSF_NET_IO_CLOSED) || (res == SSF_NET_IO_ERROR))
    {
        /* Yes */
        _SSFHTTPDReqEnd(conn, SSF_HTTPD_DONE_CLIENT_CLOSED);
        _SSFHTTPDConnClose(conn);
        return true;
    }
    /* No, did no bytes come? */
    if ((res != SSF_NET_IO_SUCCESS) || (got == 0)) return false;
    SSF_ASSERT(got <= (sizeof(conn->rx) - conn->rxLen));
    conn->rxLen += got;
    conn->deadline = now + _ssfhttpd.opts.bodyIdleTimeout;
    _SSFHTTPDBodyProgress(conn, now);
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Drops conn's answered request and starts on the next, which may have arrived already.         */
/* --------------------------------------------------------------------------------------------- */
static void _SSFHTTPDNextRequest(SSFHTTPDConn_t *conn, SSFPortTick_t now)
{
    SSF_REQUIRE(conn != NULL);
    SSF_REQUIRE(conn->consumeLen <= conn->rxLen);

    /* Keep pipelined bytes (RFC 9112 9.3.2) */
    conn->rxLen -= conn->consumeLen;
    memmove(conn->rx, &conn->rx[conn->consumeLen], conn->rxLen);
    conn->isClose = false;
    conn->isKeepAlive10 = false;
    conn->isHead = false;
    conn->corsIdx = SSF_HTTPD_CORS_NONE;
    _SSFHTTPDSkipEmptyLines(conn);
    /* Has the next request begun? */
    if (conn->rxLen == 0)
    {
        /* No, wait for it */
        conn->state = SSF_HTTPD_CONN_IDLE;
        conn->deadline = now + _ssfhttpd.opts.keepAliveIdle;
        return;
    }
    /* Yes */
    conn->state = SSF_HTTPD_CONN_READ_HEAD;
    conn->deadline = now + _ssfhttpd.opts.headTimeout;
    _SSFHTTPDParseHead(conn, now);
}

/* --------------------------------------------------------------------------------------------- */
/* Ends conn's request whose response is wholly sent, then closes or reuses the connection.      */
/* --------------------------------------------------------------------------------------------- */
static void _SSFHTTPDSendDone(SSFHTTPDConn_t *conn, SSFPortTick_t now)
{
    SSF_REQUIRE(conn != NULL);
    SSF_REQUIRE(conn->bodyOutFn == NULL);

    _SSFHTTPDReqEnd(conn, SSF_HTTPD_DONE_SENT);
    /* Does the connection close after this response? */
    if (conn->isClose)
    {
        /* Yes */
        conn->state = SSF_HTTPD_CONN_SHUTDOWN;
    }
    /* No, the next request may follow */
    else _SSFHTTPDNextRequest(conn, now);
}

/* --------------------------------------------------------------------------------------------- */
/* Ends conn's streamed response early: the request is ABORTED and the connection closed.        */
/* --------------------------------------------------------------------------------------------- */
static void _SSFHTTPDOutAbort(SSFHTTPDConn_t *conn)
{
    SSF_REQUIRE(conn != NULL);

    /* The head is out, so no error response can follow; a close shows the body is cut short */
    _SSFHTTPDReqEnd(conn, SSF_HTTPD_DONE_ABORTED);
    _SSFHTTPDConnClose(conn);
}

/* --------------------------------------------------------------------------------------------- */
/* Pulls streamed body bytes into tx's free room; false if it aborted conn. *isPulledOut: any?   */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFHTTPDBodyOutPull(SSFHTTPDConn_t *conn, SSFPortTick_t now, bool *isPulledOut)
{
    uint8_t line[SSF_HTTP_HDR_CHUNK_BEGIN_MAX_LEN];
    size_t lineLen = 0;
    size_t dataOff = 0;
    size_t overhead = 0;
    size_t room;
    size_t bufSize;
    size_t len = 0;
    size_t end;
    uint8_t *area;
    bool isEnd = false;
    bool isGiven;
    bool wasEmpty;

    SSF_REQUIRE(conn != NULL);
    SSF_REQUIRE(conn->bodyOutFn != NULL);
    SSF_REQUIRE(conn->outLeft > 0);
    SSF_REQUIRE(isPulledOut != NULL);

    *isPulledOut = false;
    /* Is everything in tx sent? */
    if (conn->txOff == conn->txLen)
    {
        /* Yes, start tx over */
        conn->txOff = 0;
        conn->txLen = 0;
    }
    wasEmpty = (conn->txLen == 0);
    area = &conn->tx[conn->txLen];
    room = sizeof(conn->tx) - conn->txLen;
    /* Is the body chunked, and is there room? */
    if (conn->isOutChunked && (room > 0))
    {
        /* Yes, a size line (none longer than room's), CRLF after, and the last chunk */
        SSF_ASSERT(SSFHTTPHdrChunkBegin(line, sizeof(line), &dataOff, room));
        overhead = dataOff + 2u + 5u;
    }
    /* Is there too little room for a piece? */
    if (room <= overhead)
    {
        /* Yes, wait until tx is sent; an empty tx always has room */
        SSF_ASSERT(wasEmpty == false);
        return true;
    }
    bufSize = room - overhead;
    if (bufSize > conn->outLeft) bufSize = (size_t)conn->outLeft;

    /* Does the app give a piece, nothing yet, or abort? */
    _ssfhttpd.callbackDepth++;
    isGiven = conn->bodyOutFn(conn->bodyOutCtx, _SSFHTTPDReqIdOf(conn), &area[dataOff], bufSize,
                              &len, &isEnd);
    _ssfhttpd.callbackDepth--;
    SSF_ASSERT(len <= bufSize);
    /* Did the app abort, or end a body of known length short? */
    if ((isGiven == false) ||
        (isEnd && (conn->outLeft != SSF_HTTPD_LEN_UNKNOWN) && (len < conn->outLeft)))
    {
        /* Yes */
        _SSFHTTPDOutAbort(conn);
        return false;
    }
    /* No, is the body's length known? */
    if (conn->outLeft != SSF_HTTPD_LEN_UNKNOWN)
    {
        /* Yes, the body ends once it is all given */
        conn->outLeft -= len;
        if (conn->outLeft == 0) isEnd = true;
    }

    /* Is the piece sent chunked (RFC 9112 7.1)? */
    end = len;
    if (conn->isOutChunked)
    {
        /* Yes, is there data? */
        if (len > 0)
        {
            /* Yes, its size line right before it, CRLF after it */
            SSF_ASSERT(SSFHTTPHdrChunkBegin(line, sizeof(line), &lineLen, len));
            memmove(&area[lineLen], &area[dataOff], len);
            memcpy(area, line, lineLen);
            end = lineLen + len;
            SSF_ASSERT(SSFHTTPHdrChunkEnd(area, room, &end));
        }
        if (isEnd) SSF_ASSERT(SSFHTTPHdrChunkLast(area, room, &end));
    }
    conn->txLen += end;
    if (isEnd) conn->bodyOutFn = NULL;
    *isPulledOut = (end > 0);
    /* Was tx empty, so the client was not waited on until now? */
    if (wasEmpty && (end > 0))
    {
        /* Yes, its time to take the bytes starts now */
        conn->deadline = now + _ssfhttpd.opts.sendIdleTimeout;
    }
    return true;
}

#if SSF_HTTPD_CONFIG_ENABLE_SSE == 1
/* --------------------------------------------------------------------------------------------- */
/* Appends srcLen bytes of src to bufOutOpt at *lenInOut; NULL bufOutOpt only counts.            */
/* --------------------------------------------------------------------------------------------- */
static void _SSFHTTPDSsePut(uint8_t *bufOutOpt, size_t *lenInOut, const void *src, size_t srcLen)
{
    SSF_REQUIRE(lenInOut != NULL);
    SSF_REQUIRE(src != NULL);

    if (bufOutOpt != NULL) memcpy(&bufOutOpt[*lenInOut], src, srcLen);
    *lenInOut += srcLen;
}

/* --------------------------------------------------------------------------------------------- */
/* Writes one event to bufOutOpt (NULL => only counts); returns its length ([SSE] 9.2.6).        */
/* --------------------------------------------------------------------------------------------- */
static size_t _SSFHTTPDSseEncode(uint8_t *bufOutOpt, SSFCStrIn_t eventOpt, SSFCStrIn_t idOpt,
                                 const uint8_t *dataOpt, size_t dataLen)
{
    size_t len = 0;
    size_t i;

    SSF_REQUIRE((dataOpt != NULL) || (dataLen == 0));

    /* Is there an event name? */
    if (eventOpt != NULL)
    {
        /* Yes, after a space, so the space the client drops is never the value's */
        _SSFHTTPDSsePut(bufOutOpt, &len, "event: ", 7u);
        _SSFHTTPDSsePut(bufOutOpt, &len, eventOpt, _SSFHTTPDStrLen(eventOpt));
        _SSFHTTPDSsePut(bufOutOpt, &len, "\n", 1u);
    }
    /* Is there an id? */
    if (idOpt != NULL)
    {
        /* Yes */
        _SSFHTTPDSsePut(bufOutOpt, &len, "id: ", 4u);
        _SSFHTTPDSsePut(bufOutOpt, &len, idOpt, _SSFHTTPDStrLen(idOpt));
        _SSFHTTPDSsePut(bufOutOpt, &len, "\n", 1u);
    }
    _SSFHTTPDSsePut(bufOutOpt, &len, "data: ", 6u);
    for (i = 0; i < dataLen; i++)
    {
        /* Does a line end here? */
        if ((dataOpt[i] == '\r') || (dataOpt[i] == '\n'))
        {
            /* Yes, CRLF is one line end */
            if ((dataOpt[i] == '\r') && ((i + 1u) < dataLen) && (dataOpt[i + 1u] == '\n')) i++;
            _SSFHTTPDSsePut(bufOutOpt, &len, "\ndata: ", 7u);
        }
        /* No */
        else _SSFHTTPDSsePut(bufOutOpt, &len, &dataOpt[i], 1u);
    }
    /* The blank line dispatches the event */
    _SSFHTTPDSsePut(bufOutOpt, &len, "\n\n", 2u);
    return len;
}

/* --------------------------------------------------------------------------------------------- */
/* Gives the tx bytes an SSE piece of len bytes needs on conn, and its chunk size line's length. */
/* --------------------------------------------------------------------------------------------- */
static void _SSFHTTPDSseNeed(const SSFHTTPDConn_t *conn, size_t len, size_t *needOut,
                             size_t *lineLenOut)
{
    uint8_t line[SSF_HTTP_HDR_CHUNK_BEGIN_MAX_LEN];

    SSF_REQUIRE(conn != NULL);
    SSF_REQUIRE(needOut != NULL);
    SSF_REQUIRE(lineLenOut != NULL);

    *lineLenOut = 0;
    *needOut = len;
    /* Is the stream chunked? */
    if (conn->isOutChunked)
    {
        /* Yes, a size line, the data and CRLF, with the last chunk's room kept for SSEEnd */
        SSF_ASSERT(SSFHTTPHdrChunkBegin(line, sizeof(line), lineLenOut, len));
        *needOut = *lineLenOut + len + 2u + 5u;
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Queues an event, or a keep-alive comment if isComment, whole on conn's tx; false if no room.  */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFHTTPDSseQueue(SSFHTTPDConn_t *conn, SSFCStrIn_t eventOpt, SSFCStrIn_t idOpt,
                              const uint8_t *dataOpt, size_t dataLen, bool isComment)
{
    size_t len;
    size_t lineLen;
    size_t need;
    bool wasEmpty;

    SSF_REQUIRE(conn != NULL);
    SSF_REQUIRE(conn->isSse);

    len = isComment ? 2u : _SSFHTTPDSseEncode(NULL, eventOpt, idOpt, dataOpt, dataLen);
    _SSFHTTPDSseNeed(conn, len, &need, &lineLen);
    /* Is everything in tx sent? */
    if (conn->txOff == conn->txLen)
    {
        /* Yes, start tx over */
        conn->txOff = 0;
        conn->txLen = 0;
    }
    /* Is there too little room after the unsent bytes? */
    if (need > (sizeof(conn->tx) - conn->txLen))
    {
        /* Yes, move them to the front */
        conn->txLen -= conn->txOff;
        memmove(conn->tx, &conn->tx[conn->txOff], conn->txLen);
        conn->txOff = 0;
        if (need > (sizeof(conn->tx) - conn->txLen)) return false;
    }
    wasEmpty = (conn->txLen == 0);
    /* Frame and write it */
    if (conn->isOutChunked)
    { SSF_ASSERT(SSFHTTPHdrChunkBegin(conn->tx, sizeof(conn->tx), &conn->txLen, len)); }
    /* Is it a keep-alive comment? */
    if (isComment)
    {
        /* Yes */
        memcpy(&conn->tx[conn->txLen], ":\n", 2u);
    }
    else
    {
        /* No, an event */
        SSF_ASSERT(_SSFHTTPDSseEncode(&conn->tx[conn->txLen], eventOpt, idOpt, dataOpt,
                                      dataLen) == len);
    }
    conn->txLen += len;
    if (conn->isOutChunked)
    { SSF_ASSERT(SSFHTTPHdrChunkEnd(conn->tx, sizeof(conn->tx), &conn->txLen)); }
    /* Was tx empty, so the client was not waited on until now? */
    if (wasEmpty)
    {
        /* Yes, its time to take the bytes starts now */
        conn->deadline = SSFPortGetTick64() + _ssfhttpd.opts.sendIdleTimeout;
    }
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Serves conn's SSE stream: sends, calls readyFn, keeps alive; true if it made progress.        */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFHTTPDPumpSse(SSFHTTPDConn_t *conn, SSFPortTick_t now)
{
    SSFNetIOResult_t res;
    size_t got = 0;
    size_t sent = 0;
    bool isProgress = false;

    SSF_REQUIRE(conn != NULL);
    SSF_REQUIRE(conn->isSse);

    /* Did the client close? What else it sends is dropped: the stream ends with a close */
    res = conn->transport->recv(conn->transport, conn->rx, sizeof(conn->rx), &got);
    if ((res == SSF_NET_IO_CLOSED) || (res == SSF_NET_IO_ERROR))
    {
        /* Yes */
        _SSFHTTPDReqEnd(conn, SSF_HTTPD_DONE_CLIENT_CLOSED);
        _SSFHTTPDConnClose(conn);
        return true;
    }
    /* No, did bytes come? */
    if ((res == SSF_NET_IO_SUCCESS) && (got > 0)) isProgress = true;

    /* No, is everything queued sent? */
    if (conn->txOff == conn->txLen)
    {
        /* Yes, has the app ended the stream? */
        if (conn->isSseEnd)
        {
            /* Yes, the request is done */
            _SSFHTTPDSendDone(conn, now);
            return true;
        }
        /* No, is the app waiting for room? */
        if (conn->isSseWant)
        {
            /* Yes, tell it once; what it queues is sent below */
            conn->isSseWant = false;
            if (conn->sseReadyFn != NULL)
            {
                _ssfhttpd.callbackDepth++;
                conn->sseReadyFn(conn->sseCtx, _SSFHTTPDReqIdOf(conn));
                _ssfhttpd.callbackDepth--;
            }
        }
    }
    /* Is there still nothing to send? */
    if (conn->txOff == conn->txLen)
    {
        /* Yes, are keep-alives off, or is one not yet due? */
        if ((_ssfhttpd.opts.sseKeepAlive == 0) || (now < conn->sseKeepAt)) return isProgress;
        /* No, send a comment, which the client ignores, so no proxy gives up ([SSE] 9.2.6) */
        SSF_ASSERT(_SSFHTTPDSseQueue(conn, NULL, NULL, NULL, 0, true));
    }

    res = conn->transport->send(conn->transport, &conn->tx[conn->txOff],
                                conn->txLen - conn->txOff, &sent);
    /* Did bytes go? */
    if ((res == SSF_NET_IO_SUCCESS) && (sent > 0))
    {
        /* Yes */
        SSF_ASSERT(sent <= (conn->txLen - conn->txOff));
        conn->txOff += sent;
        conn->deadline = now + _ssfhttpd.opts.sendIdleTimeout;
        conn->sseKeepAt = now + _ssfhttpd.opts.sseKeepAlive;
        return true;
    }
    /* Did the client go away? */
    if ((res == SSF_NET_IO_CLOSED) || (res == SSF_NET_IO_ERROR))
    {
        /* Yes */
        _SSFHTTPDReqEnd(conn, SSF_HTTPD_DONE_CLIENT_CLOSED);
        _SSFHTTPDConnClose(conn);
        return true;
    }
    /* No, has it taken nothing for too long? */
    if (now >= conn->deadline)
    {
        /* Yes */
        _SSFHTTPDReqEnd(conn, SSF_HTTPD_DONE_TIMEOUT);
        _SSFHTTPDConnClose(conn);
        return true;
    }
    return isProgress;
}
#endif /* SSF_HTTPD_CONFIG_ENABLE_SSE */

/* --------------------------------------------------------------------------------------------- */
/* Sends conn's tx, pulling any streamed body, then ends the stream; true if it made progress.   */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFHTTPDPumpSend(SSFHTTPDConn_t *conn, SSFPortTick_t now)
{
    SSFNetIOResult_t res;
    size_t sent = 0;
    bool isPulled = false;

    SSF_REQUIRE(conn != NULL);

#if SSF_HTTPD_CONFIG_ENABLE_SSE == 1
    /* Is the response an SSE stream? */
    if (conn->isSse) return _SSFHTTPDPumpSse(conn, now);
#endif
    /* No, is a streamed body still to come? */
    if (conn->bodyOutFn != NULL)
    {
        /* Yes, pull what fits */
        if (_SSFHTTPDBodyOutPull(conn, now, &isPulled) == false) return true;
        /* Is nothing waiting to be sent? */
        if (conn->txOff == conn->txLen)
        {
            /* Yes, has the body ended? */
            if (conn->bodyOutFn == NULL)
            {
                /* Yes, it ended with nothing more to send */
                _SSFHTTPDSendDone(conn, now);
                return true;
            }
            /* No, the app has nothing ready; its time is not the client's */
            return false;
        }
    }
    SSF_ASSERT(conn->txOff < conn->txLen);

    res = conn->transport->send(conn->transport, &conn->tx[conn->txOff],
                                conn->txLen - conn->txOff, &sent);
    /* Did bytes go? */
    if ((res == SSF_NET_IO_SUCCESS) && (sent > 0))
    {
        /* Yes */
        SSF_ASSERT(sent <= (conn->txLen - conn->txOff));
        conn->txOff += sent;
        conn->deadline = now + _ssfhttpd.opts.sendIdleTimeout;
        /* Is the response sent? */
        if ((conn->txOff == conn->txLen) && (conn->bodyOutFn == NULL))
        {
            /* Yes */
            _SSFHTTPDSendDone(conn, now);
        }
        return true;
    }
    /* Did the client go away? */
    if ((res == SSF_NET_IO_CLOSED) || (res == SSF_NET_IO_ERROR))
    {
        /* Yes, nothing more can be sent */
        _SSFHTTPDReqEnd(conn, SSF_HTTPD_DONE_CLIENT_CLOSED);
        _SSFHTTPDConnClose(conn);
        return true;
    }
    /* No, has it taken nothing for too long? */
    if (now >= conn->deadline)
    {
        /* Yes */
        _SSFHTTPDReqEnd(conn, SSF_HTTPD_DONE_TIMEOUT);
        _SSFHTTPDConnClose(conn);
        return true;
    }
    /* No, try again later; a pulled piece is progress */
    return isPulled;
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
    /* No, did it end? */
    if (res == SSF_NET_IO_SUCCESS)
    {
        /* Yes, read until the client closes so it sees all of the response (RFC 9112 9.6) */
        conn->state = SSF_HTTPD_CONN_LINGER;
        conn->deadline = now + SSF_HTTPD_CONFIG_LINGER_TICKS;
        return true;
    }
    /* No, it failed */
    _SSFHTTPDConnClose(conn);
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Discards what the client still sends until it closes or the linger ends; true if progress.    */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFHTTPDPumpLinger(SSFHTTPDConn_t *conn, SSFPortTick_t now)
{
    SSFNetIOResult_t res;
    size_t got = 0;

    SSF_REQUIRE(conn != NULL);

    /* Did the linger end, even if the client is still sending? */
    if (now >= conn->deadline)
    {
        /* Yes */
        _SSFHTTPDConnClose(conn);
        return true;
    }
    /* No, read and discard */
    res = conn->transport->recv(conn->transport, conn->rx, sizeof(conn->rx), &got);
    /* Did bytes come? */
    if ((res == SSF_NET_IO_SUCCESS) && (got > 0)) return true;
    /* Did the client close? */
    if ((res == SSF_NET_IO_CLOSED) || (res == SSF_NET_IO_ERROR))
    {
        /* Yes */
        _SSFHTTPDConnClose(conn);
        return true;
    }
    return false;
}

#if SSF_HTTPD_CONFIG_ENABLE_HEAP == 1
/* --------------------------------------------------------------------------------------------- */
/* Returns true if the connection slots are allocated, allocating them zeroed if need be.        */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFHTTPDAllocConns(void)
{
    const size_t connsSize = sizeof(SSFHTTPDConn_t) * SSF_HTTPD_CONFIG_MAX_CONNS;

    SSF_REQUIRE(_ssfhttpd.isInit);

    if (_ssfhttpd.conns != NULL) return true;
#if SSF_CONFIG_HTTPD_UNIT_TEST == 1
    /* Does the test make this allocation fail? */
    if (_ssfhttpdAllocFailForTest)
    {
        /* Yes, once */
        _ssfhttpdAllocFailForTest = false;
        return false;
    }
#endif /* SSF_CONFIG_HTTPD_UNIT_TEST */
    _ssfhttpd.conns = (SSFHTTPDConn_t *)SSF_MALLOC(connsSize);
    if (_ssfhttpd.conns == NULL) return false;
    memset(_ssfhttpd.conns, 0, connsSize);
#if SSF_CONFIG_HTTPD_UNIT_TEST == 1
    _ssfhttpdAllocCountForTest++;
#endif /* SSF_CONFIG_HTTPD_UNIT_TEST */
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Zeroes and frees the connection slots if they are allocated.                                  */
/* --------------------------------------------------------------------------------------------- */
static void _SSFHTTPDReleaseConns(void)
{
    SSF_REQUIRE(_ssfhttpd.isInit);
    SSF_REQUIRE(_ssfhttpd.isRunning == false);

    if (_ssfhttpd.conns == NULL) return;
    SSFCryptSecureZero(_ssfhttpd.conns, sizeof(SSFHTTPDConn_t) * SSF_HTTPD_CONFIG_MAX_CONNS);
    SSF_FREE(_ssfhttpd.conns);
    _ssfhttpd.conns = NULL;
#if SSF_CONFIG_HTTPD_UNIT_TEST == 1
    _ssfhttpdFreeCountForTest++;
#endif /* SSF_CONFIG_HTTPD_UNIT_TEST */
}
#endif /* SSF_HTTPD_CONFIG_ENABLE_HEAP */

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
#if SSF_HTTPD_CONFIG_ENABLE_HEAP == 1
    _SSFHTTPDReleaseConns();
#endif /* SSF_HTTPD_CONFIG_ENABLE_HEAP */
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
    SSF_REQUIRE(opts != NULL);
    _SSFHTTPDCheckOpts(opts);

#if SSF_HTTPD_CONFIG_ENABLE_HEAP == 1
    if (_SSFHTTPDAllocConns() == false) return false;
#endif /* SSF_HTTPD_CONFIG_ENABLE_HEAP */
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
    {
        _ssfhttpd.conns[i].transport = _ssfhttpd.opts.children[i];
        _ssfhttpd.conns[i].req.magic = SSF_HTTPD_REQ_MAGIC;
        _ssfhttpd.conns[i].req.conn = &_ssfhttpd.conns[i];
        /* Generations go on across Stop and Start, so old ids stay retired */
        if (_ssfhttpd.conns[i].reqGen == 0) _ssfhttpd.conns[i].reqGen = 1u;
    }
    _ssfhttpd.spare = _ssfhttpd.opts.children[SSF_HTTPD_CONFIG_MAX_CONNS];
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
    SSF_REQUIRE(_ssfhttpd.callbackDepth == 0);

    if (_ssfhttpd.isRunning == false) return;
    for (i = 0; i < SSF_HTTPD_CONFIG_MAX_CONNS; i++)
    {
        SSFHTTPDConn_t *conn = &_ssfhttpd.conns[i];

        _SSFHTTPDReqEnd(conn, SSF_HTTPD_DONE_STOPPED);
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
    SSF_REQUIRE(_ssfhttpd.callbackDepth == 0);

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
        case SSF_HTTPD_CONN_IDLE:
        case SSF_HTTPD_CONN_READ_HEAD:
            isProgress = _SSFHTTPDPumpReadHead(conn, now);
            break;
        case SSF_HTTPD_CONN_SEND:
            isProgress = _SSFHTTPDPumpSend(conn, now);
            break;
        case SSF_HTTPD_CONN_SHUTDOWN:
            isProgress = _SSFHTTPDPumpShutdown(conn, now);
            break;
        case SSF_HTTPD_CONN_LINGER:
            isProgress = _SSFHTTPDPumpLinger(conn, now);
            break;
        case SSF_HTTPD_CONN_READ_BODY:
            isProgress = _SSFHTTPDPumpReadBody(conn, now);
            break;
        case SSF_HTTPD_CONN_HANDLER:                /* Only while Task calls a handler */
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

#if SSF_HTTPD_CONFIG_ENABLE_HEAP == 1
    if (_ssfhttpd.conns == NULL) return 0;
#endif /* SSF_HTTPD_CONFIG_ENABLE_HEAP */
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

/* --------------------------------------------------------------------------------------------- */
/* Returns the connection of req, a handle whose handler is running.                             */
/* --------------------------------------------------------------------------------------------- */
static SSFHTTPDConn_t *_SSFHTTPDReqConnAny(const SSFHTTPDReq_t *req)
{
    uint32_t i;

    SSF_REQUIRE(_ssfhttpd.isInit);
    SSF_REQUIRE(req != NULL);
#if SSF_HTTPD_CONFIG_ENABLE_HEAP == 1
    SSF_REQUIRE(_ssfhttpd.conns != NULL);
#endif /* SSF_HTTPD_CONFIG_ENABLE_HEAP */

    for (i = 0; i < SSF_HTTPD_CONFIG_MAX_CONNS; i++)
    {
        SSFHTTPDConn_t *conn = &_ssfhttpd.conns[i];

        if (req != &conn->req) continue;
        SSF_REQUIRE(req->magic == SSF_HTTPD_REQ_MAGIC);
        SSF_REQUIRE(req->conn == conn);
        SSF_REQUIRE(conn->isInHandler);
        return conn;
    }
    SSF_ERROR();
    return NULL;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns req's connection; req must be a running handler's that has not responded.             */
/* --------------------------------------------------------------------------------------------- */
static SSFHTTPDConn_t *_SSFHTTPDReqConn(const SSFHTTPDReq_t *req)
{
    SSFHTTPDConn_t *conn;

    SSF_REQUIRE(req != NULL);

    conn = _SSFHTTPDReqConnAny(req);
    SSF_REQUIRE(conn->state == SSF_HTTPD_CONN_HANDLER);
    return conn;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns the request's id, also after the handler has responded.                               */
/* --------------------------------------------------------------------------------------------- */
SSFHTTPDReqId_t SSFHTTPDGetReqId(const SSFHTTPDReq_t *req)
{
    SSFHTTPDConn_t *conn;

    SSF_REQUIRE(req != NULL);

    conn = _SSFHTTPDReqConnAny(req);
    SSF_REQUIRE(conn->isInAuth == false);
    return _SSFHTTPDReqIdOf(conn);
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true from the id's handler call until doneFn reports how it ended.                    */
/* --------------------------------------------------------------------------------------------- */
bool SSFHTTPDIsReqLive(SSFHTTPDReqId_t id)
{
    uint32_t slot = id & ((1ul << SSF_HTTPD_REQ_SLOT_BITS) - 1u);
    const SSFHTTPDConn_t *conn;

    SSF_REQUIRE(_ssfhttpd.isInit);

    if (slot >= SSF_HTTPD_CONFIG_MAX_CONNS) return false;
#if SSF_HTTPD_CONFIG_ENABLE_HEAP == 1
    if (_ssfhttpd.conns == NULL) return false;
#endif /* SSF_HTTPD_CONFIG_ENABLE_HEAP */
    conn = &_ssfhttpd.conns[slot];
    return conn->isReqLive && (conn->reqGen == (id >> SSF_HTTPD_REQ_SLOT_BITS));
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if nameStr is a field the server writes itself.                                  */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFHTTPDIsServerField(SSFCStrIn_t nameStr)
{
    static const char *const names[] = { "content-length", "transfer-encoding", "connection",
                                         "keep-alive", "date", "server", "content-type",
                                         "upgrade" };
    static const char cors[] = "access-control-";
    uint32_t i;

    SSF_REQUIRE(nameStr != NULL);

    for (i = 0; i < (sizeof(names) / sizeof(names[0])); i++)
    {
        if (SSFMatchStrI(nameStr, names[i])) return true;
    }
    /* Is there no CORS policy, so the app may write Access-Control- fields? */
    if (_ssfhttpd.opts.corsOpt == NULL) return false;
    /* No, the server writes every one */
    for (i = 0; cors[i] != 0; i++)
    {
        /* Does the name end, or differ from the prefix, case ignored? */
        if ((nameStr[i] == 0) || (((uint8_t)nameStr[i] | 0x20u) != (uint8_t)cors[i]))
        {
            /* Yes, not an Access-Control- field */
            return false;
        }
    }
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Checks a response's arguments by DBC; returns req's connection.                               */
/* --------------------------------------------------------------------------------------------- */
static SSFHTTPDConn_t *_SSFHTTPDRespCheck(SSFHTTPDReq_t *req, uint16_t status,
                                          SSFCStrIn_t contentTypeOpt,
                                          const SSFHTTPHdrField_t *fieldsOpt, uint16_t fieldCount)
{
    SSFHTTPDConn_t *conn;
    uint16_t i;

    SSF_REQUIRE(req != NULL);

    conn = _SSFHTTPDReqConnAny(req);
    SSF_REQUIRE(conn->isInAuth == false);
    SSF_REQUIRE((status >= 200u) && (status <= 599u));
    /* 426 must name a protocol to upgrade to (RFC 9110 15.5.22), and there is none */
    SSF_REQUIRE(status != 426u);
    SSF_REQUIRE((fieldsOpt != NULL) || (fieldCount == 0));
    SSF_REQUIRE((contentTypeOpt == NULL) ||
                ((contentTypeOpt[0] != 0) && _SSFHTTPDIsFieldValue(contentTypeOpt)));
    for (i = 0; i < fieldCount; i++)
    {
        SSF_REQUIRE(fieldsOpt[i].name != NULL);
        SSF_REQUIRE(fieldsOpt[i].value != NULL);
        SSF_REQUIRE(_SSFHTTPDIsToken(fieldsOpt[i].name));
        SSF_REQUIRE(_SSFHTTPDIsServerField(fieldsOpt[i].name) == false);
        SSF_REQUIRE(_SSFHTTPDIsFieldValue(fieldsOpt[i].value));
    }
    return conn;
}

/* --------------------------------------------------------------------------------------------- */
/* Drops a response that did not fit from tx, so nothing of it is sent later; returns false.     */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFHTTPDRespNone(SSFHTTPDConn_t *conn)
{
    SSF_REQUIRE(conn != NULL);

    /* tx holds nothing else unsent: any 100 Continue went out before the body was read */
    conn->txLen = 0;
    conn->txOff = 0;
    return false;
}

/* --------------------------------------------------------------------------------------------- */
/* Writes conn's response head to tx, framed for bodyLen; false if it does not fit.              */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFHTTPDRespHead(SSFHTTPDConn_t *conn, uint16_t status, SSFCStrIn_t contentTypeOpt,
                              SSFCStrIn_t cacheControlOpt, const SSFHTTPHdrField_t *fieldsOpt,
                              uint16_t fieldCount, uint64_t bodyLen)
{
    char lenStr[24];
    uint16_t i;

    SSF_REQUIRE(conn != NULL);
    SSF_REQUIRE((fieldsOpt != NULL) || (fieldCount == 0));

    /* Status line, Date, Server, Connection, Content-Type, app fields, framing */
    if (_SSFHTTPDHeadBegin(conn, status) == false) return false;
    /* Is there a content type that does not fit? */
    if ((contentTypeOpt != NULL) &&
        (_SSFHTTPDTryAdd(conn, "Content-Type", contentTypeOpt) == false))
    {
        /* Yes */
        return false;
    }
    /* No, is there a cache directive that does not fit? */
    if ((cacheControlOpt != NULL) &&
        (_SSFHTTPDTryAdd(conn, "Cache-Control", cacheControlOpt) == false))
    {
        /* Yes */
        return false;
    }
    /* No, add the app's fields */
    for (i = 0; i < fieldCount; i++)
    {
        if (_SSFHTTPDTryAdd(conn, fieldsOpt[i].name, fieldsOpt[i].value) == false) return false;
    }
    /* Does the status forbid framing (RFC 9110 8.6)? */
    if ((status == 204u) || (status == 304u))
    {
        /* Yes, none */
    }
    /* No, is the length known? */
    else if (bodyLen != SSF_HTTPD_LEN_UNKNOWN)
    {
        /* Yes, the body's length, even for HEAD (RFC 9110 9.3.2) */
        SSF_ASSERT(SSFDecUIntToStr(bodyLen, lenStr, sizeof(lenStr)) > 0);
        if (_SSFHTTPDTryAdd(conn, "Content-Length", lenStr) == false) return false;
    }
    /* No, may the client get it chunked (RFC 9112 6.1)? */
    else if (conn->head.versionMinor >= 1u)
    {
        /* Yes */
        if (_SSFHTTPDTryAdd(conn, "Transfer-Encoding", "chunked") == false) return false;
    }
    else
    {
        /* No, the close ends the body (RFC 9112 6.3), so Connection: close went in above */
        SSF_ASSERT(conn->isClose || conn->isHead);
    }
    return SSFHTTPHdrReqEnd(conn->tx, sizeof(conn->tx), &conn->txLen);
}

/* --------------------------------------------------------------------------------------------- */
/* Sends a whole response with a copied body; false, with nothing sent, if it does not fit.      */
/* --------------------------------------------------------------------------------------------- */
bool SSFHTTPDRespond(SSFHTTPDReq_t *req, uint16_t status, SSFCStrIn_t contentTypeOpt,
                     const SSFHTTPHdrField_t *fieldsOpt, uint16_t fieldCount,
                     const uint8_t *bodyOpt, size_t bodyLen)
{
    SSFHTTPDConn_t *conn;

    SSF_REQUIRE(req != NULL);
    SSF_REQUIRE(((status != 204u) && (status != 205u) && (status != 304u)) || (bodyLen == 0));
    SSF_REQUIRE((bodyOpt != NULL) || (bodyLen == 0));
#if SIZE_MAX >= UINT64_MAX
    /* Only a 64-bit size_t can be SSF_HTTPD_LEN_UNKNOWN (elsewhere the test is always true) */
    SSF_REQUIRE((uint64_t)bodyLen != SSF_HTTPD_LEN_UNKNOWN);
#endif
    conn = _SSFHTTPDRespCheck(req, status, contentTypeOpt, fieldsOpt, fieldCount);

    /* Does the request have a response already? */
    if (conn->state != SSF_HTTPD_CONN_HANDLER) return false;

    if (_SSFHTTPDRespHead(conn, status, contentTypeOpt, NULL, fieldsOpt, fieldCount,
                          (uint64_t)bodyLen) == false) return _SSFHTTPDRespNone(conn);
    /* Does a body follow (RFC 9110 9.3.2)? */
    if (conn->isHead == false)
    {
        /* Yes, if it fits */
        if (bodyLen > (sizeof(conn->tx) - conn->txLen)) return _SSFHTTPDRespNone(conn);
        if (bodyLen > 0) memcpy(&conn->tx[conn->txLen], bodyOpt, bodyLen);
        conn->txLen += bodyLen;
    }
    _SSFHTTPDSendStart(conn, SSFPortGetTick64());
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Starts a response whose body bodyOutFn gives after the handler returns; false if no fit.      */
/* --------------------------------------------------------------------------------------------- */
bool SSFHTTPDRespondStream(SSFHTTPDReq_t *req, uint16_t status, SSFCStrIn_t contentTypeOpt,
                           const SSFHTTPHdrField_t *fieldsOpt, uint16_t fieldCount,
                           uint64_t bodyLen, SSFHTTPDBodyOutFn_t bodyOutFn, void *ctxOpt)
{
    SSFHTTPDConn_t *conn;
    bool isClose;
    bool isCloseDelimited;

    SSF_REQUIRE(req != NULL);
    SSF_REQUIRE((status != 204u) && (status != 205u) && (status != 304u));
    SSF_REQUIRE(bodyOutFn != NULL);

    conn = _SSFHTTPDRespCheck(req, status, contentTypeOpt, fieldsOpt, fieldCount);
    isClose = conn->isClose;

    /* Does the request have a response already? */
    if (conn->state != SSF_HTTPD_CONN_HANDLER) return false;

    /* Does only the close end a body for this HTTP/1.0 client (RFC 9112 6.3)? */
    isCloseDelimited = (bodyLen == SSF_HTTPD_LEN_UNKNOWN) && (conn->head.versionMinor == 0) &&
                       (conn->isHead == false);
    if (isCloseDelimited) conn->isClose = true;
    /* Does the head not fit? */
    if (_SSFHTTPDRespHead(conn, status, contentTypeOpt, NULL, fieldsOpt, fieldCount, bodyLen) ==
        false)
    {
        /* Yes, the request is as it was */
        conn->isClose = isClose;
        return _SSFHTTPDRespNone(conn);
    }
    /* Does a body follow? */
    if ((conn->isHead == false) && (bodyLen > 0))
    {
        /* Yes, the send pump pulls it */
        conn->bodyOutFn = bodyOutFn;
        conn->bodyOutCtx = ctxOpt;
        conn->outLeft = bodyLen;
        conn->isOutChunked = (bodyLen == SSF_HTTPD_LEN_UNKNOWN) && (isCloseDelimited == false);
    }
    _SSFHTTPDSendStart(conn, SSFPortGetTick64());
    return true;
}

#if SSF_HTTPD_CONFIG_ENABLE_SSE == 1
/* --------------------------------------------------------------------------------------------- */
/* Starts a Server-Sent Events stream; false, with nothing sent, if the head does not fit.       */
/* --------------------------------------------------------------------------------------------- */
bool SSFHTTPDSSEBegin(SSFHTTPDReq_t *req, const SSFHTTPHdrField_t *fieldsOpt,
                      uint16_t fieldCount, SSFHTTPDSSEReadyFn_t readyFnOpt, void *ctxOpt)
{
    SSFHTTPDConn_t *conn;
    bool isClose;
    uint16_t i;

    SSF_REQUIRE(req != NULL);
    SSF_REQUIRE((fieldsOpt != NULL) || (fieldCount == 0));
    /* The server says Cache-Control: no-cache ([SSE] 9.2.4) */
    for (i = 0; i < fieldCount; i++)
    {
        SSF_REQUIRE(SSFMatchStrI(fieldsOpt[i].name, "cache-control") == false);
    }

    conn = _SSFHTTPDRespCheck(req, 200u, NULL, fieldsOpt, fieldCount);
    isClose = conn->isClose;

    /* Does the request have a response already? */
    if (conn->state != SSF_HTTPD_CONN_HANDLER) return false;

    /* The stream ends with the connection, which is never reused after it (RFC 9112 6.3) */
    conn->isClose = true;
    /* Does the head not fit, or leave no room for the last chunk? */
    if ((_SSFHTTPDRespHead(conn, 200u, "text/event-stream", "no-cache", fieldsOpt, fieldCount,
                           SSF_HTTPD_LEN_UNKNOWN) == false) ||
        ((sizeof(conn->tx) - conn->txLen) < 5u))
    {
        /* Yes, the request is as it was */
        conn->isClose = isClose;
        return _SSFHTTPDRespNone(conn);
    }
    /* Does a body follow (RFC 9110 9.3.2)? */
    if (conn->isHead == false)
    {
        /* Yes, the stream stays open for SSFHTTPDSSESend() */
        conn->isSse = true;
        conn->isSseEnd = false;
        conn->isSseWant = false;
        conn->isOutChunked = (conn->head.versionMinor >= 1u);
        conn->sseReadyFn = readyFnOpt;
        conn->sseCtx = ctxOpt;
    }
    _SSFHTTPDSendStart(conn, SSFPortGetTick64());
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns the connection of id if it is an open SSE stream, else NULL.                          */
/* --------------------------------------------------------------------------------------------- */
static SSFHTTPDConn_t *_SSFHTTPDSseConn(SSFHTTPDReqId_t id)
{
    SSFHTTPDConn_t *conn;

    SSF_REQUIRE(_ssfhttpd.isInit);

    if (SSFHTTPDIsReqLive(id) == false) return NULL;
    conn = &_ssfhttpd.conns[id & ((1ul << SSF_HTTPD_REQ_SLOT_BITS) - 1u)];
    /* Is the request not a stream, or one already ended? */
    if ((conn->isSse == false) || conn->isSseEnd)
    {
        /* Yes */
        return NULL;
    }
    /* No */
    return conn;
}

/* --------------------------------------------------------------------------------------------- */
/* Queues one event whole on stream id; false, with nothing queued, if it cannot.                */
/* --------------------------------------------------------------------------------------------- */
bool SSFHTTPDSSESend(SSFHTTPDReqId_t id, SSFCStrIn_t eventOpt, SSFCStrIn_t idOpt,
                     const uint8_t *dataOpt, size_t dataLen)
{
    SSFHTTPDConn_t *conn;
    size_t lineLen;
    size_t need;

    SSF_REQUIRE(_ssfhttpd.isInit);
    SSF_REQUIRE((dataOpt != NULL) || (dataLen == 0));
    SSF_REQUIRE((eventOpt == NULL) || (strpbrk(eventOpt, "\r\n") == NULL));
    SSF_REQUIRE((idOpt == NULL) || (strpbrk(idOpt, "\r\n") == NULL));

    conn = _SSFHTTPDSseConn(id);
    if (conn == NULL) return false;
    /* Is the event queued? */
    if (_SSFHTTPDSseQueue(conn, eventOpt, idOpt, dataOpt, dataLen, false))
    {
        /* Yes */
        return true;
    }
    /* No, will it fit once tx is sent? */
    _SSFHTTPDSseNeed(conn, _SSFHTTPDSseEncode(NULL, eventOpt, idOpt, dataOpt, dataLen), &need,
                     &lineLen);
    if (need <= sizeof(conn->tx))
    {
        /* Yes, tell the app then */
        conn->isSseWant = true;
    }
    return false;
}

/* --------------------------------------------------------------------------------------------- */
/* Ends stream id once what is queued is sent; false if id is not an open stream.                */
/* --------------------------------------------------------------------------------------------- */
bool SSFHTTPDSSEEnd(SSFHTTPDReqId_t id)
{
    SSFHTTPDConn_t *conn;

    SSF_REQUIRE(_ssfhttpd.isInit);

    conn = _SSFHTTPDSseConn(id);
    if (conn == NULL) return false;
    conn->isSseEnd = true;
    /* Does the stream end with the last chunk (RFC 9112 7.1)? */
    if (conn->isOutChunked)
    {
        /* Yes, every queued piece left room for it; is tx newly waiting on the client? */
        if (conn->txOff == conn->txLen)
        {
            /* Yes, its time to take the bytes starts now */
            conn->deadline = SSFPortGetTick64() + _ssfhttpd.opts.sendIdleTimeout;
        }
        SSF_ASSERT(SSFHTTPHdrChunkLast(conn->tx, sizeof(conn->tx), &conn->txLen));
    }
    return true;
}
#endif /* SSF_HTTPD_CONFIG_ENABLE_SSE */

/* --------------------------------------------------------------------------------------------- */
/* Returns the request method, NUL-terminated.                                                   */
/* --------------------------------------------------------------------------------------------- */
SSFCStrIn_t SSFHTTPDGetMethod(const SSFHTTPDReq_t *req)
{
    SSFHTTPDConn_t *conn;

    SSF_REQUIRE(req != NULL);

    conn = _SSFHTTPDReqConn(req);
    return (SSFCStrIn_t)&conn->rx[conn->head.methodOff];
}

/* --------------------------------------------------------------------------------------------- */
/* Gives the raw path: up to '?' or '#', not decoded nor NUL-terminated.                         */
/* --------------------------------------------------------------------------------------------- */
void SSFHTTPDGetPath(const SSFHTTPDReq_t *req, const char **pathOut, size_t *pathLenOut)
{
    SSFHTTPDConn_t *conn;

    SSF_REQUIRE(req != NULL);
    SSF_REQUIRE(pathOut != NULL);
    SSF_REQUIRE(pathLenOut != NULL);

    conn = _SSFHTTPDReqConn(req);
    *pathOut = conn->path;
    *pathLenOut = conn->pathLen;
}

/* --------------------------------------------------------------------------------------------- */
/* Gives the raw query after '?'; false, with "" and 0, if the target has none.                  */
/* --------------------------------------------------------------------------------------------- */
bool SSFHTTPDGetQuery(const SSFHTTPDReq_t *req, const char **queryOut, size_t *queryLenOut)
{
    SSFHTTPDConn_t *conn;

    SSF_REQUIRE(req != NULL);
    SSF_REQUIRE(queryOut != NULL);
    SSF_REQUIRE(queryLenOut != NULL);

    conn = _SSFHTTPDReqConn(req);
    *queryOut = (conn->queryOpt == NULL) ? "" : conn->queryOpt;
    *queryLenOut = conn->queryLen;
    return conn->queryOpt != NULL;
}

/* --------------------------------------------------------------------------------------------- */
/* Ends valueStrOut at valueLen if it holds no NUL; else empties it. Returns true if kept.       */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFHTTPDEndValue(SSFCStrOut_t valueStrOut, size_t valueLen, size_t *valueLenOutOpt)
{
    SSF_REQUIRE(valueStrOut != NULL);

    /* Does the decoded value hold a NUL, so it cannot be a string? */
    if (memchr(valueStrOut, 0, valueLen) != NULL)
    {
        /* Yes */
        valueStrOut[0] = 0;
        if (valueLenOutOpt != NULL) *valueLenOutOpt = 0;
        return false;
    }
    /* No */
    valueStrOut[valueLen] = 0;
    if (valueLenOutOpt != NULL) *valueLenOutOpt = valueLen;
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Copies path parameter nameStr, percent-decoded and NUL-terminated; false if absent or bad.    */
/* --------------------------------------------------------------------------------------------- */
bool SSFHTTPDPathParam(const SSFHTTPDReq_t *req, SSFCStrIn_t nameStr, SSFCStrOut_t valueStrOut,
                       size_t valueStrSize, size_t *valueLenOutOpt)
{
    SSFHTTPDConn_t *conn;
    size_t nameLen;
    size_t len;
    uint32_t i;

    SSF_REQUIRE(req != NULL);
    SSF_REQUIRE(nameStr != NULL);
    SSF_REQUIRE(valueStrOut != NULL);
    SSF_REQUIRE(valueStrSize > 0);

    conn = _SSFHTTPDReqConn(req);
    valueStrOut[0] = 0;
    if (valueLenOutOpt != NULL) *valueLenOutOpt = 0;
    nameLen = _SSFHTTPDStrLen(nameStr);
    for (i = 0; i < conn->paramCount; i++)
    {
        const SSFMatchParam_t *p = &conn->params[i];

        /* Is it another parameter? */
        if ((p->nameLen != nameLen) || (memcmp(p->name, nameStr, nameLen) != 0))
        {
            /* Yes, skip it */
            continue;
        }
        /* No, does its value not decode into valueStrOut? */
        if (SSFURIPctDecode(p->value, p->valueLen, (uint8_t *)valueStrOut, valueStrSize - 1u,
                            &len) == false)
        {
            /* Yes */
            return false;
        }
        /* No */
        return _SSFHTTPDEndValue(valueStrOut, len, valueLenOutOpt);
    }
    return false;
}

/* --------------------------------------------------------------------------------------------- */
/* Decodes the form-urlencoded byte at src[*iInOut] ('+' => SP, %XX); false if a bad escape.     */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFHTTPDFormByte(const char *src, size_t srcLen, size_t *iInOut, uint8_t *byteOut)
{
    size_t i;

    SSF_REQUIRE(src != NULL);
    SSF_REQUIRE(iInOut != NULL);
    SSF_REQUIRE(byteOut != NULL);
    SSF_REQUIRE(*iInOut < srcLen);

    i = *iInOut;
    /* Is it an escape? */
    if (src[i] == '%')
    {
        /* Yes, is it cut short or not hex? */
        if (((i + 2u) >= srcLen) || (SSFHexByteToBin(&src[i + 1u], byteOut) == false))
        {
            /* Yes */
            return false;
        }
        /* No */
        *iInOut = i + 3u;
        return true;
    }
    /* No */
    *byteOut = (src[i] == '+') ? (uint8_t)' ' : (uint8_t)src[i];
    *iInOut = i + 1u;
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Copies query parameter nameStr, form-decoded, NUL-terminated; false if absent or bad.         */
/* --------------------------------------------------------------------------------------------- */
bool SSFHTTPDQueryParam(const SSFHTTPDReq_t *req, SSFCStrIn_t nameStr, SSFCStrOut_t valueStrOut,
                        size_t valueStrSize, size_t *valueLenOutOpt)
{
    SSFHTTPDConn_t *conn;
    const char *q;
    const char *frag;
    size_t qLen;
    size_t pos = 0;

    SSF_REQUIRE(req != NULL);
    SSF_REQUIRE(nameStr != NULL);
    SSF_REQUIRE(valueStrOut != NULL);
    SSF_REQUIRE(valueStrSize > 0);

    conn = _SSFHTTPDReqConn(req);
    valueStrOut[0] = 0;
    if (valueLenOutOpt != NULL) *valueLenOutOpt = 0;
    if (conn->queryOpt == NULL) return false;
    q = conn->queryOpt;
    frag = strchr(q, '#');
    qLen = (frag == NULL) ? conn->queryLen : (size_t)(frag - q);

    /* Each pair is name[=value], separated by '&' */
    while (pos < qLen)
    {
        const char *amp = memchr(&q[pos], '&', qLen - pos);
        size_t pairEnd = (amp == NULL) ? qLen : (size_t)(amp - q);
        const char *eq = memchr(&q[pos], '=', pairEnd - pos);
        size_t nameEnd = (eq == NULL) ? pairEnd : (size_t)(eq - q);
        size_t i = pos;
        size_t n = 0;
        uint8_t b;
        bool isMatch = true;

        /* Does the decoded name equal nameStr? */
        while (isMatch && (i < nameEnd))
        {
            /* A bad escape, or a byte nameStr lacks, is no match */
            isMatch = _SSFHTTPDFormByte(q, nameEnd, &i, &b) && (nameStr[n] != 0) &&
                      ((uint8_t)nameStr[n] == b);
            n++;
        }
        /* Is it a non-empty name that equals nameStr? */
        if (isMatch && (nameStr[n] == 0) && (nameEnd > pos))
        {
            /* Yes, decode the value */
            size_t w = 0;

            i = (eq == NULL) ? pairEnd : (nameEnd + 1u);
            while (i < pairEnd)
            {
                /* Is there no room, or a bad escape? */
                if (((w + 1u) >= valueStrSize) || (_SSFHTTPDFormByte(q, pairEnd, &i, &b) == false))
                {
                    /* Yes */
                    valueStrOut[0] = 0;
                    return false;
                }
                /* No */
                valueStrOut[w++] = (char)b;
            }
            return _SSFHTTPDEndValue(valueStrOut, w, valueLenOutOpt);
        }
        pos = pairEnd + 1u;
    }
    return false;
}

/* --------------------------------------------------------------------------------------------- */
/* Finds request field nameStr from *indexInOut on; see SSFHTTPHdrReqFindField().                */
/* --------------------------------------------------------------------------------------------- */
bool SSFHTTPDFindField(const SSFHTTPDReq_t *req, SSFCStrIn_t nameStr, uint16_t *indexInOut,
                       const uint8_t **valueOut, size_t *valueLenOut)
{
    SSFHTTPDConn_t *conn;

    SSF_REQUIRE(req != NULL);
    SSF_REQUIRE(nameStr != NULL);
    SSF_REQUIRE(indexInOut != NULL);
    SSF_REQUIRE(valueOut != NULL);
    SSF_REQUIRE(valueLenOut != NULL);

    conn = _SSFHTTPDReqConn(req);
    return SSFHTTPHdrReqFindField(conn->rx, &conn->head, nameStr, indexInOut, valueOut,
                                  valueLenOut);
}

/* --------------------------------------------------------------------------------------------- */
/* Gives the request body, NUL-terminated; "" and 0 if there is none.                            */
/* --------------------------------------------------------------------------------------------- */
void SSFHTTPDGetBody(const SSFHTTPDReq_t *req, const uint8_t **bodyOut, size_t *bodyLenOut)
{
    SSFHTTPDConn_t *conn;

    SSF_REQUIRE(req != NULL);
    SSF_REQUIRE(bodyOut != NULL);
    SSF_REQUIRE(bodyLenOut != NULL);

    conn = _SSFHTTPDReqConn(req);
    SSF_REQUIRE(conn->isInAuth == false);
    SSF_REQUIRE(conn->bodyInFn == NULL);
    *bodyOut = (conn->bodyLen == 0) ? (const uint8_t *)"" : &conn->rx[conn->head.headLen];
    *bodyLenOut = conn->bodyLen;
}

/* --------------------------------------------------------------------------------------------- */
/* Finds the one Authorization field of req with scheme schemeStr; true with its token68 view.   */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFHTTPDAuthToken(const SSFHTTPDReq_t *req, SSFCStrIn_t schemeStr,
                               const uint8_t **tokenOut, size_t *tokenLenOut)
{
    SSFHTTPDConn_t *conn;
    const uint8_t *v;
    size_t vLen;
    size_t schemeLen;
    size_t i;
    uint16_t index = 0;

    SSF_REQUIRE(req != NULL);
    SSF_REQUIRE(schemeStr != NULL);
    SSF_REQUIRE(tokenOut != NULL);
    SSF_REQUIRE(tokenLenOut != NULL);

    conn = _SSFHTTPDReqConn(req);
    schemeLen = _SSFHTTPDStrLen(schemeStr);
    /* credentials = auth-scheme 1*SP token68, the scheme's case ignored (RFC 9110 11.4) */
    if (SSFHTTPHdrReqFieldCount(conn->rx, &conn->head, "authorization") != 1u) return false;
    SSF_ASSERT(SSFHTTPHdrReqFindField(conn->rx, &conn->head, "authorization", &index, &v,
                                      &vLen));
    if (vLen <= schemeLen) return false;
    for (i = 0; i < schemeLen; i++)
    {
        if ((v[i] | 0x20u) != (uint8_t)schemeStr[i]) return false;
    }
    if (v[i] != ' ') return false;
    while ((i < vLen) && (v[i] == ' ')) i++;
    /* token68 = 1*( ALPHA / DIGIT / "-" / "." / "_" / "~" / "+" / "/" ) *"=" */
    *tokenOut = &v[i];
    *tokenLenOut = vLen - i;
    for (; (i < vLen) && (v[i] != '='); i++)
    {
        uint8_t c = v[i];

        /* Is c other than a letter, digit or "-._~+/"? */
        if (((c < 'a') || (c > 'z')) && ((c < 'A') || (c > 'Z')) && ((c < '0') || (c > '9')) &&
            (strchr("-._~+/", c) == NULL))
        {
            /* Yes, not token68 */
            return false;
        }
    }
    /* Is the token empty? */
    if (&v[i] == *tokenOut) return false;
    /* No, only '=' may follow */
    for (; i < vLen; i++)
    {
        if (v[i] != '=') return false;
    }
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Copies the Basic credentials of req's Authorization field; false, with "" in both, if not.    */
/* --------------------------------------------------------------------------------------------- */
bool SSFHTTPDBasicCredentials(const SSFHTTPDReq_t *req, SSFCStrOut_t userStrOut,
                              size_t userStrSize, SSFCStrOut_t passStrOut, size_t passStrSize)
{
    const uint8_t *tok;
    size_t tokLen;
    uint8_t bin[3];
    size_t binLen = 0;
    size_t userLen = 0;
    size_t passLen = 0;
    bool isPass = false;
    size_t i;
    size_t k;

    SSF_REQUIRE(req != NULL);
    SSF_REQUIRE(userStrOut != NULL);
    SSF_REQUIRE(userStrSize > 0);
    SSF_REQUIRE(passStrOut != NULL);
    SSF_REQUIRE(passStrSize > 0);

    if (_SSFHTTPDAuthToken(req, "basic", &tok, &tokLen) == false) goto fail;
    if ((tokLen & 3u) != 0) goto fail;
    /* user-id ":" password, no controls (RFC 7617 2); only token68's last block can be short */
    for (i = 0; i < tokLen; i += 4u)
    {
        if (SSFBase64Decode((SSFCStrIn_t)&tok[i], 4u, bin, sizeof(bin), &binLen) == false)
        { goto fail; }
        for (k = 0; k < binLen; k++)
        {
            uint8_t c = bin[k];

            /* Is it a control character? */
            if ((c < 0x20u) || (c == 0x7Fu)) goto fail;
            /* Is it the first ':', which ends user-id? */
            if ((isPass == false) && (c == ':'))
            {
                /* Yes */
                isPass = true;
                continue;
            }
            /* No, is it in the password? */
            if (isPass)
            {
                /* Yes */
                if ((passLen + 1u) >= passStrSize) goto fail;
                passStrOut[passLen++] = (char)c;
            }
            else
            {
                /* No, in user-id */
                if ((userLen + 1u) >= userStrSize) goto fail;
                userStrOut[userLen++] = (char)c;
            }
        }
    }
    if (isPass == false) goto fail;
    SSFCryptSecureZero(bin, sizeof(bin));
    userStrOut[userLen] = 0;
    passStrOut[passLen] = 0;
    return true;
fail:
    /* Leave no part of a secret behind */
    SSFCryptSecureZero(bin, sizeof(bin));
    SSFCryptSecureZero(userStrOut, userStrSize);
    SSFCryptSecureZero(passStrOut, passStrSize);
    return false;
}

/* --------------------------------------------------------------------------------------------- */
/* Copies the Bearer token of req's Authorization field; false, with "", if not.                 */
/* --------------------------------------------------------------------------------------------- */
bool SSFHTTPDBearerToken(const SSFHTTPDReq_t *req, SSFCStrOut_t tokenStrOut,
                         size_t tokenStrSize)
{
    const uint8_t *tok;
    size_t tokLen;

    SSF_REQUIRE(req != NULL);
    SSF_REQUIRE(tokenStrOut != NULL);
    SSF_REQUIRE(tokenStrSize > 0);

    tokenStrOut[0] = 0;
    /* Is there no Bearer token68 (RFC 6750 2.1), or no room for it? */
    if ((_SSFHTTPDAuthToken(req, "bearer", &tok, &tokLen) == false) || (tokLen >= tokenStrSize))
    {
        /* Yes */
        return false;
    }
    /* No */
    memcpy(tokenStrOut, tok, tokLen);
    tokenStrOut[tokLen] = 0;
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Gives the client's address.                                                                   */
/* --------------------------------------------------------------------------------------------- */
void SSFHTTPDGetPeer(const SSFHTTPDReq_t *req, SSFNetAddr_t *peerOut)
{
    SSFHTTPDConn_t *conn;

    SSF_REQUIRE(req != NULL);
    SSF_REQUIRE(peerOut != NULL);

    conn = _SSFHTTPDReqConn(req);
    *peerOut = conn->peer;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns the index of the listener that accepted the request's connection.                     */
/* --------------------------------------------------------------------------------------------- */
uint8_t SSFHTTPDGetListener(const SSFHTTPDReq_t *req)
{
    SSF_REQUIRE(req != NULL);

    return _SSFHTTPDReqConn(req)->listenerIndex;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns the child transport the request's connection was accepted into.                       */
/* --------------------------------------------------------------------------------------------- */
SSFNetTransport_t *SSFHTTPDGetTransport(const SSFHTTPDReq_t *req)
{
    SSF_REQUIRE(req != NULL);

    return _SSFHTTPDReqConn(req)->transport;
}
