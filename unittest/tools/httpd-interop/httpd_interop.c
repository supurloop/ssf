/* --------------------------------------------------------------------------------------------- */
/* Small System Framework                                                                        */
/*                                                                                               */
/* httpd_interop.c                                                                               */
/* HTTP/1.1 server (ssfhttpd) interop driver: serves the routes and files below on two real      */
/* loopback listeners until SIGTERM, and prints one line per request and per finished request    */
/* for interop.py to check. Linux; built by run.sh against the unit-test build's objects.        */
/*                                                                                               */
/*   httpd_interop --port P --port2 P2 [--head-ms N] [--body-ms N] [--send-ms N] [--keep-ms N]   */
/*                 [--max-req N] [--hold N] [--host NAME]... [--origin ORIGIN]...                */
/*                                                                                               */
/*   --port, --port2  the two listeners (127.0.0.1); port2 is the cross-origin one               */
/*   --head-ms        headTimeout (default 10000); --body-ms bodyIdleTimeout (default 10000);    */
/*   --send-ms        sendIdleTimeout (default 10000); --keep-ms keepAliveIdle (default 5000)    */
/*   --max-req N      maxRequestsPerConn (default 0: no limit)                                   */
/*   --hold N         PUT /upload takes at most N bytes per bodyInFn call (back-pressure)        */
/*   --host NAME      an allowed Host name (repeatable; none: any Host)                          */
/*   --origin ORIGIN  an allowed CORS origin (repeatable; none: no CORS)                         */
/*                                                                                               */
/* Routes (GET routes also answer HEAD):                                                         */
/*   GET  /hello            "hello\n"                                                            */
/*   GET  /bytes/{n}        n bytes (byte i is i % 251) with Content-Length, in tx-sized pieces  */
/*   GET  /chunks/{n}       the same, length unknown: chunked (HTTP/1.1) or close-delimited      */
/*   GET  /slow/{ms}        "slow\n" after ms milliseconds (a streamed response, held until then)*/
/*   POST /echo             BUFFERED: the body back                                              */
/*   PUT  /small            BUFFERED, at most 100 bytes: 204                                     */
/*   PUT  /upload           STREAMED, no limit: "len=N sha256=HEX\n"                             */
/*   GET  /events           SSE: events Last-Event-ID+1.. +3, 100 ms apart, each "id: k",        */
/*                          "event: tick", "data: k", then the stream ends                       */
/*   PUT  /api/value        BUFFERED: the body back as application/json (the CORS target)        */
/*   GET  /secret           Basic user:pass, else 401                                            */
/*   POST /result           BUFFERED: printed as "result <body>", 204 (the browser's report)     */
/*   static files           www/ through tools/statictable (run.sh): /, /app.js, /style.css      */
/*                                                                                               */
/* Lines: "listening port=P port2=P2", "req peer=PORT listener=L METHOD TARGET",                 */
/*        "done result=SENT" (SENT, CLIENT_CLOSED, TIMEOUT, ABORTED, STOPPED), "result ...",     */
/*        on SIGTERM "end conns=N peak=N sent=N closed=N timeout=N aborted=N stopped=N".         */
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
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include "ssfport.h"
#include "ssfnetsock.h"
#include "ssfhttpd.h"
#include "ssfsha2.h"
#include "www.h"

#define MAX_LIST (8u)
#define MS(ms) ((SSFPortTick_t)(ms) * SSF_TICKS_PER_SEC / 1000u)

/* One request's state, kept from its handler to its doneFn                                      */
typedef struct
{
    SSFHTTPDReqId_t id;
    uint64_t n;                          /* Body bytes due (bytes, chunks) */
    uint64_t pos;                        /* Body bytes given or taken */
    SSFPortTick_t due;                   /* slow: when the body is ready; events: next event */
    uint32_t next;                       /* events: the next event's id */
    uint32_t last;                       /* events: the last event's id */
    SSFSHA2_32Context_t sha;             /* upload */
} Req_t;

static const char *_dones[] = { "SENT", "CLIENT_CLOSED", "TIMEOUT", "ABORTED", "STOPPED" };
static Req_t _reqs[SSF_HTTPD_CONFIG_MAX_CONNS * 2u];
static uint32_t _counts[SSF_HTTPD_DONE_MAX];
static size_t _hold;
static volatile sig_atomic_t _isQuit;

static void _Quit(int sig) { (void)sig; _isQuit = 1; }

/* Returns a free request state for id, or NULL                                                  */
static Req_t *_ReqNew(SSFHTTPDReqId_t id)
{
    uint32_t i;

    for (i = 0; i < (sizeof(_reqs) / sizeof(_reqs[0])); i++)
    {
        if (_reqs[i].id == SSF_HTTPD_REQ_ID_NONE)
        {
            memset(&_reqs[i], 0, sizeof(_reqs[i]));
            _reqs[i].id = id;
            return &_reqs[i];
        }
    }
    return NULL;
}

/* Returns id's request state, or NULL                                                           */
static Req_t *_ReqOf(SSFHTTPDReqId_t id)
{
    uint32_t i;

    for (i = 0; i < (sizeof(_reqs) / sizeof(_reqs[0])); i++)
    {
        if (_reqs[i].id == id) return &_reqs[i];
    }
    return NULL;
}

static void _Done(void *ctx, SSFHTTPDReqId_t id, SSFHTTPDDone_t result)
{
    Req_t *r = _ReqOf(id);

    (void)ctx;
    if (r != NULL) r->id = SSF_HTTPD_REQ_ID_NONE;
    _counts[result]++;
    printf("done result=%s\n", _dones[result]);
    fflush(stdout);
}

/* Prints the request line the handler got                                                       */
static void _Log(SSFHTTPDReq_t *req)
{
    const char *path, *query;
    size_t pathLen, queryLen;
    SSFNetAddr_t peer;
    bool isQuery;

    SSFHTTPDGetPath(req, &path, &pathLen);
    isQuery = SSFHTTPDGetQuery(req, &query, &queryLen);
    SSFHTTPDGetPeer(req, &peer);
    printf("req peer=%u listener=%u %s %.*s%s%.*s\n", (unsigned)peer.port,
           (unsigned)SSFHTTPDGetListener(req), SSFHTTPDGetMethod(req), (int)pathLen, path,
           isQuery ? "?" : "", (int)queryLen, query);
    fflush(stdout);
}

/* Answers 500 when no request state is free                                                     */
static Req_t *_Start(SSFHTTPDReq_t *req)
{
    Req_t *r;

    _Log(req);
    r = _ReqNew(SSFHTTPDGetReqId(req));
    if (r == NULL) (void)SSFHTTPDRespond(req, 500u, NULL, NULL, 0, NULL, 0);
    return r;
}

static void _Hello(void *ctx, SSFHTTPDReq_t *req)
{
    (void)ctx;
    _Log(req);
    (void)SSFHTTPDRespond(req, 200u, "text/plain", NULL, 0, (const uint8_t *)"hello\n", 6u);
}

/* Body of /bytes and /chunks: byte i is i % 251                                                 */
static bool _BytesOut(void *ctx, SSFHTTPDReqId_t id, uint8_t *buf, size_t bufSize,
                      size_t *lenOut, bool *isEndOut)
{
    Req_t *r = _ReqOf(id);
    size_t len = 0;

    (void)ctx;
    if (r == NULL) return false;
    while ((len < bufSize) && (r->pos < r->n)) { buf[len++] = (uint8_t)(r->pos % 251u); r->pos++; }
    *lenOut = len;
    *isEndOut = (r->pos == r->n);
    return true;
}

/* GET /bytes/{n} (ctx NULL) and /chunks/{n} (ctx non-NULL)                                      */
static void _Bytes(void *ctx, SSFHTTPDReq_t *req)
{
    char nStr[21];
    Req_t *r = _Start(req);

    if (r == NULL) return;
    if ((SSFHTTPDPathParam(req, "n", nStr, sizeof(nStr), NULL) == false) ||
        (strspn(nStr, "0123456789") != strlen(nStr)))
    {
        (void)SSFHTTPDRespond(req, 400u, NULL, NULL, 0, NULL, 0);
        return;
    }
    r->n = strtoull(nStr, NULL, 10);
    (void)SSFHTTPDRespondStream(req, 200u, "application/octet-stream", NULL, 0,
                                (ctx == NULL) ? r->n : SSF_HTTPD_LEN_UNKNOWN, _BytesOut, NULL);
}

static bool _SlowOut(void *ctx, SSFHTTPDReqId_t id, uint8_t *buf, size_t bufSize,
                     size_t *lenOut, bool *isEndOut)
{
    Req_t *r = _ReqOf(id);

    (void)ctx;
    if ((r == NULL) || (bufSize < 5u)) return false;
    *lenOut = 0;
    *isEndOut = false;
    if (SSFPortGetTick64() < r->due) return true;
    memcpy(buf, "slow\n", 5u);
    *lenOut = 5u;
    *isEndOut = true;
    return true;
}

/* GET /slow/{ms}                                                                                */
static void _Slow(void *ctx, SSFHTTPDReq_t *req)
{
    char msStr[8];
    Req_t *r = _Start(req);

    (void)ctx;
    if (r == NULL) return;
    if (SSFHTTPDPathParam(req, "ms", msStr, sizeof(msStr), NULL) == false)
    {
        (void)SSFHTTPDRespond(req, 400u, NULL, NULL, 0, NULL, 0);
        return;
    }
    r->due = SSFPortGetTick64() + MS(strtoul(msStr, NULL, 10));
    (void)SSFHTTPDRespondStream(req, 200u, "text/plain", NULL, 0, 5u, _SlowOut, NULL);
}

/* POST /echo, PUT /api/value (ctx: the content type)                                            */
static void _Echo(void *ctx, SSFHTTPDReq_t *req)
{
    const uint8_t *body;
    size_t len;

    _Log(req);
    SSFHTTPDGetBody(req, &body, &len);
    (void)SSFHTTPDRespond(req, 200u, (const char *)ctx, NULL, 0, body, len);
}

/* PUT /small                                                                                    */
static void _Small(void *ctx, SSFHTTPDReq_t *req)
{
    (void)ctx;
    _Log(req);
    (void)SSFHTTPDRespond(req, 204u, NULL, NULL, 0, NULL, 0);
}

/* PUT /upload: the handler starts the hash, bodyInFn takes the body and answers                 */
static void _Upload(void *ctx, SSFHTTPDReq_t *req)
{
    Req_t *r = _Start(req);

    (void)ctx;
    if (r != NULL) SSFSHA256Begin(&r->sha);
}

static bool _UploadIn(void *ctx, SSFHTTPDReq_t *req, const uint8_t *data, size_t dataLen,
                      size_t *takenOut, bool isEnd)
{
    Req_t *r = _ReqOf(SSFHTTPDGetReqId(req));
    uint8_t hash[32];
    char out[128];
    int n;
    uint32_t i;

    (void)ctx;
    if (r == NULL) return false;
    if (isEnd)
    {
        SSFSHA256End(&r->sha, hash, sizeof(hash));
        n = snprintf(out, sizeof(out), "len=%llu sha256=", (unsigned long long)r->pos);
        for (i = 0; i < sizeof(hash); i++) n += snprintf(&out[n], sizeof(out) - (size_t)n,
                                                         "%02x", hash[i]);
        out[n++] = '\n';
        (void)SSFHTTPDRespond(req, 200u, "text/plain", NULL, 0, (const uint8_t *)out, (size_t)n);
        *takenOut = 0;
        return true;
    }
    if ((_hold > 0u) && (dataLen > _hold)) dataLen = _hold;
    SSFSHA256Update(&r->sha, data, (uint32_t)dataLen);
    r->pos += dataLen;
    *takenOut = dataLen;
    return true;
}

/* GET /events: three events after Last-Event-ID, sent from the loop                             */
static void _Events(void *ctx, SSFHTTPDReq_t *req)
{
    uint16_t idx = 0;
    const uint8_t *v;
    size_t vLen;
    char last[12];
    Req_t *r = _Start(req);

    (void)ctx;
    if (r == NULL) return;
    r->next = 1u;
    if (SSFHTTPDFindField(req, "last-event-id", &idx, &v, &vLen) && (vLen < sizeof(last)))
    {
        memcpy(last, v, vLen);
        last[vLen] = 0;
        r->next = (uint32_t)strtoul(last, NULL, 10) + 1u;
    }
    r->last = r->next + 2u;
    r->due = SSFPortGetTick64() + MS(100);
    if (SSFHTTPDSSEBegin(req, NULL, 0, NULL, NULL) == false) r->id = SSF_HTTPD_REQ_ID_NONE;
}

/* Sends the open SSE streams their next events                                                  */
static void _EventsPump(void)
{
    uint32_t i;
    char k[12];

    for (i = 0; i < (sizeof(_reqs) / sizeof(_reqs[0])); i++)
    {
        Req_t *r = &_reqs[i];

        if ((r->id == SSF_HTTPD_REQ_ID_NONE) || (r->last == 0) ||
            (SSFPortGetTick64() < r->due)) continue;
        if (r->next > r->last) { (void)SSFHTTPDSSEEnd(r->id); continue; }
        (void)snprintf(k, sizeof(k), "%u", (unsigned)r->next);
        if (SSFHTTPDSSESend(r->id, "tick", k, (const uint8_t *)k, strlen(k)))
        {
            r->next++;
            r->due = SSFPortGetTick64() + MS(100);
        }
    }
}

static bool _SecretAuth(void *ctx, SSFHTTPDReq_t *req)
{
    char user[16], pass[16];

    (void)ctx;
    return SSFHTTPDBasicCredentials(req, user, sizeof(user), pass, sizeof(pass)) &&
           (strcmp(user, "user") == 0) && (strcmp(pass, "pass") == 0);
}

/* POST /result                                                                                  */
static void _Result(void *ctx, SSFHTTPDReq_t *req)
{
    const uint8_t *body;
    size_t len;

    (void)ctx;
    _Log(req);
    SSFHTTPDGetBody(req, &body, &len);
    printf("result %.*s\n", (int)len, (const char *)body);
    fflush(stdout);
    (void)SSFHTTPDRespond(req, 204u, NULL, NULL, 0, NULL, 0);
}

static const SSFHTTPDRoute_t _routes[] =
{
    { "GET", "/hello", _Hello, SSF_HTTPD_BODY_NONE, 0, NULL, NULL, NULL },
    { "GET", "/bytes/{n}", _Bytes, SSF_HTTPD_BODY_NONE, 0, NULL, NULL, NULL },
    { "GET", "/chunks/{n}", _Bytes, SSF_HTTPD_BODY_NONE, 0, NULL, NULL, (void *)"chunked" },
    { "GET", "/slow/{ms}", _Slow, SSF_HTTPD_BODY_NONE, 0, NULL, NULL, NULL },
    { "POST", "/echo", _Echo, SSF_HTTPD_BODY_BUFFERED, 0, NULL, NULL,
      (void *)"application/octet-stream" },
    { "PUT", "/small", _Small, SSF_HTTPD_BODY_BUFFERED, 100u, NULL, NULL, NULL },
    { "PUT", "/upload", _Upload, SSF_HTTPD_BODY_STREAMED, 0, NULL, _UploadIn, NULL },
    { "GET", "/events", _Events, SSF_HTTPD_BODY_NONE, 0, NULL, NULL, NULL },
    { "PUT", "/api/value", _Echo, SSF_HTTPD_BODY_BUFFERED, 0, NULL, NULL,
      (void *)"application/json" },
    { "GET", "/secret", _Hello, SSF_HTTPD_BODY_NONE, 0, _SecretAuth, NULL, NULL },
    { "POST", "/result", _Result, SSF_HTTPD_BODY_BUFFERED, 0, NULL, NULL, NULL },
};

int main(int argc, char **argv)
{
    static SSFNetSockListener_t listeners[2];
    static SSFNetSock_t socks[SSF_HTTPD_CONFIG_MAX_CONNS + 1u];
    static SSFHTTPDOpts_t opts;
    static SSFHTTPDCORS_t cors;
    static const char *hosts[MAX_LIST], *origins[MAX_LIST];
    uint8_t hostCount = 0, originCount = 0, peak = 0, conns;
    unsigned headMs = 10000, bodyMs = 10000, sendMs = 10000, keepMs = 5000, maxReq = 0;
    SSFNetAddr_t a, b;
    int i;

    for (i = 1; i < argc; i++)
    {
        const char *k = argv[i], *v = (i + 1 < argc) ? argv[++i] : NULL;

        if (v == NULL) { printf("error usage:%s\n", k); return 3; }
        else if (strcmp(k, "--port") == 0) opts.locals[0].port = (uint16_t)atoi(v);
        else if (strcmp(k, "--port2") == 0) opts.locals[1].port = (uint16_t)atoi(v);
        else if (strcmp(k, "--head-ms") == 0) headMs = (unsigned)atoi(v);
        else if (strcmp(k, "--body-ms") == 0) bodyMs = (unsigned)atoi(v);
        else if (strcmp(k, "--send-ms") == 0) sendMs = (unsigned)atoi(v);
        else if (strcmp(k, "--keep-ms") == 0) keepMs = (unsigned)atoi(v);
        else if (strcmp(k, "--max-req") == 0) maxReq = (unsigned)atoi(v);
        else if (strcmp(k, "--hold") == 0) _hold = (size_t)atoi(v);
        else if ((strcmp(k, "--host") == 0) && (hostCount < MAX_LIST)) hosts[hostCount++] = v;
        else if ((strcmp(k, "--origin") == 0) && (originCount < MAX_LIST))
        { origins[originCount++] = v; }
        else { printf("error usage:%s\n", k); return 3; }
    }
    if ((opts.locals[0].port == 0) || (opts.locals[1].port == 0))
    { printf("error usage: --port and --port2\n"); return 3; }

    signal(SIGTERM, _Quit);
    signal(SIGINT, _Quit);
    signal(SIGPIPE, SIG_IGN);
    for (i = 0; i < 2; i++)
    {
        SSFNetSockListenerInit(&listeners[i]);
        opts.listeners[i] = &listeners[i].listener;
        opts.locals[i].ip[0] = 127u;
        opts.locals[i].ip[3] = 1u;
    }
    for (i = 0; i < (int)(SSF_HTTPD_CONFIG_MAX_CONNS + 1u); i++)
    {
        SSFNetSockInit(&socks[i], SSF_NETSOCK_TYPE_TCP);
        opts.children[i] = &socks[i].transport;
    }
    opts.listenerCount = 2u;
    opts.routesOpt = _routes;
    opts.routeCount = (uint16_t)(sizeof(_routes) / sizeof(_routes[0]));
    opts.staticOpt = www;
    opts.staticCount = wwwCount;
    opts.serverNameOpt = "ssfhttpd-interop";
    opts.authChallengeOpt = "Basic realm=\"interop\"";
    if (originCount > 0)
    {
        cors.allowedOrigins = origins;
        cors.allowedOriginCount = originCount;
        cors.allowHeadersOpt = "Content-Type";
        cors.maxAgeSec = 0;
        opts.corsOpt = &cors;
    }
    if (hostCount > 0) { opts.allowedHostsOpt = hosts; opts.allowedHostCount = hostCount; }
    opts.headTimeout = MS(headMs);
    opts.bodyIdleTimeout = MS(bodyMs);
    opts.sendIdleTimeout = MS(sendMs);
    opts.keepAliveIdle = MS(keepMs);
    opts.maxRequestsPerConn = (uint16_t)maxReq;
    opts.doneFnOpt = _Done;
    SSFHTTPDInit();
    if (SSFHTTPDStart(&opts) == false) { printf("error start\n"); return 1; }
    SSFHTTPDGetLocal(0, &a);
    SSFHTTPDGetLocal(1, &b);
    printf("listening port=%u port2=%u\n", (unsigned)a.port, (unsigned)b.port);
    fflush(stdout);

    while (_isQuit == 0)
    {
        SSFPortTick_t wait = MS(100);
        struct timespec ts;

        while (SSFHTTPDTask(&wait)) { _EventsPump(); }
        _EventsPump();
        if (SSFHTTPDConnCount() > peak) peak = SSFHTTPDConnCount();
        if (wait > MS(10)) wait = MS(10);
        ts.tv_sec = 0;
        ts.tv_nsec = (long)(wait * (1000000000ull / SSF_TICKS_PER_SEC));
        nanosleep(&ts, NULL);
    }
    conns = SSFHTTPDConnCount();
    SSFHTTPDStop();
    SSFHTTPDDeInit();
    printf("end conns=%u peak=%u sent=%u closed=%u timeout=%u aborted=%u stopped=%u\n",
           (unsigned)conns, (unsigned)peak, (unsigned)_counts[SSF_HTTPD_DONE_SENT],
           (unsigned)_counts[SSF_HTTPD_DONE_CLIENT_CLOSED],
           (unsigned)_counts[SSF_HTTPD_DONE_TIMEOUT], (unsigned)_counts[SSF_HTTPD_DONE_ABORTED],
           (unsigned)_counts[SSF_HTTPD_DONE_STOPPED]);
    return 0;
}
