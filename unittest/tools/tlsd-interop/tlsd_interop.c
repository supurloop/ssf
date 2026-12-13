/* --------------------------------------------------------------------------------------------- */
/* Small System Framework                                                                        */
/*                                                                                               */
/* tlsd_interop.c                                                                                */
/* TLS 1.3 server (ssftlsd) interop driver: ssfhttpd over an ssftlsd listener over a loopback    */
/* TCP listener (ssfnetsock), serving the routes below until SIGTERM, printing one line per      */
/* request and the server's TLS trace for interop.py to check. Linux; built by run.sh against    */
/* the unit-test build's objects.                                                                */
/*                                                                                               */
/*   tlsd_interop --port P --cert PEM --key PEM [--ca PEM] [--client-auth MODE] [--alpn LIST]    */
/*                                                                                               */
/*   --cert         the server chain, leaf first; --key its private key (PEM)                    */
/*   --ca           anchors for client certificates (PEM bundle)                                 */
/*   --client-auth  none (default), request or require; request and require need --ca           */
/*   --alpn         protocols in preference order, comma separated (default: none)              */
/*                                                                                               */
/* Routes:                                                                                       */
/*   GET  /hello        "hello\n"                                                                */
/*   GET  /bytes/{n}    n bytes (byte i is i % 251), up to 16 MB                                 */
/*   POST /echo         BUFFERED: the body back                                                  */
/*   GET  /who          the client certificate's SHA-256 in hex and "\n", or "none\n"            */
/*   GET  /alpn         the ALPN protocol chosen and "\n", or "none\n"                           */
/*                                                                                               */
/* Lines: "listening port=P", "req METHOD TARGET", "done result=SENT" (SENT, CLIENT_CLOSED,      */
/*        TIMEOUT, ABORTED, STOPPED), "trace MSG" for each server trace at INFO or above,        */
/*        "end" on SIGTERM.                                                                      */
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
#include "ssftlsd.h"
#include "ssfhttpd.h"
#include "ssfpkey.h"
#include "ssfrtc.h"

#define MS(ms) ((SSFPortTick_t)(ms) * SSF_TICKS_PER_SEC / 1000u)
#define NCHILD (SSF_HTTPD_CONFIG_MAX_CONNS + 1u)

static volatile sig_atomic_t _isQuit;
static void _Quit(int sig) { (void)sig; _isQuit = 1; }

static const char *const _doneStr[] = { "SENT", "CLIENT_CLOSED", "TIMEOUT", "ABORTED",
                                        "STOPPED" };

/* Prints the server's trace at INFO and above */
static void _Trace(SSFTLSTraceLevel_t level, SSFTLSTraceCategory_t cat, const char *msg,
                   void *ctx)
{
    (void)cat; (void)ctx;
    if (level <= SSF_TLS_TRACE_INFO) { printf("trace %s\n", msg); fflush(stdout); }
}

/* Prints the request line */
static void _Req(SSFHTTPDReq_t *req)
{
    const char *p;
    size_t n;

    SSFHTTPDGetPath(req, &p, &n);
    printf("req %.*s\n", (int)n, p);
    fflush(stdout);
}

static void _Hello(void *ctx, SSFHTTPDReq_t *req)
{
    (void)ctx;
    _Req(req);
    (void)SSFHTTPDRespond(req, 200u, "text/plain", NULL, 0, (const uint8_t *)"hello\n", 6u);
}

/* A streamed body: total bytes, off sent so far, for request id; one per connection */
typedef struct
{
    SSFHTTPDReqId_t id;
    bool isUsed;
    bool isEcho;                     /* The echo body, else /bytes/{n} (byte i is i % 251) */
    uint64_t total;
    uint64_t off;
    uint8_t echo[SSF_HTTPD_CONFIG_RX_BUF_SIZE];
} Body_t;
static Body_t _bodies[NCHILD];

/* Returns a free body slot for id, or NULL */
static Body_t *_BodyNew(SSFHTTPDReqId_t id)
{
    size_t i;

    for (i = 0; i < NCHILD; i++)
    {
        if (!_bodies[i].isUsed)
        {
            memset(&_bodies[i], 0, sizeof(_bodies[i]) - sizeof(_bodies[i].echo));
            _bodies[i].isUsed = true;
            _bodies[i].id = id;
            return &_bodies[i];
        }
    }
    return NULL;
}

/* Fills bufOut with the next body bytes; frees the slot at the end */
static bool _BodyOut(void *ctx, SSFHTTPDReqId_t id, uint8_t *bufOut, size_t bufSize,
                     size_t *lenOut, bool *isEndOut)
{
    Body_t *b = (Body_t *)ctx;
    uint64_t left = b->total - b->off;
    size_t i, n = (size_t)((left < bufSize) ? left : bufSize);

    (void)id;
    for (i = 0; i < n; i++)
    {
        bufOut[i] = b->isEcho ? b->echo[b->off + i] : (uint8_t)((b->off + i) % 251u);
    }
    b->off += n;
    *lenOut = n;
    *isEndOut = (b->off == b->total);
    if (*isEndOut) b->isUsed = false;
    return true;
}

/* Prints how each handled request ended; frees its body slot if it ended early */
static void _Done(void *ctx, SSFHTTPDReqId_t id, SSFHTTPDDone_t result)
{
    size_t i;

    (void)ctx;
    for (i = 0; i < NCHILD; i++)
    {
        if (_bodies[i].isUsed && (_bodies[i].id == id)) _bodies[i].isUsed = false;
    }
    printf("done result=%s\n", _doneStr[result]);
    fflush(stdout);
}

static void _Bytes(void *ctx, SSFHTTPDReq_t *req)
{
    const char *p;
    size_t n;
    Body_t *b = _BodyNew(SSFHTTPDGetReqId(req));

    (void)ctx;
    _Req(req);
    SSFHTTPDGetPath(req, &p, &n);
    if (b == NULL) { (void)SSFHTTPDRespond(req, 503u, NULL, NULL, 0, NULL, 0); return; }
    b->total = (uint64_t)strtoull(&p[7], NULL, 10);
    if (b->total > 16000000u)
    {
        b->isUsed = false;
        (void)SSFHTTPDRespond(req, 400u, NULL, NULL, 0, NULL, 0);
        return;
    }
    (void)SSFHTTPDRespondStream(req, 200u, "application/octet-stream", NULL, 0, b->total,
                                _BodyOut, b);
}

static void _Echo(void *ctx, SSFHTTPDReq_t *req)
{
    const uint8_t *body;
    size_t n;
    Body_t *b = _BodyNew(SSFHTTPDGetReqId(req));

    (void)ctx;
    _Req(req);
    SSFHTTPDGetBody(req, &body, &n);
    if ((b == NULL) || (n > sizeof(b->echo)))
    {
        if (b != NULL) b->isUsed = false;
        (void)SSFHTTPDRespond(req, 503u, NULL, NULL, 0, NULL, 0);
        return;
    }
    memcpy(b->echo, body, n);
    b->isEcho = true;
    b->total = n;
    (void)SSFHTTPDRespondStream(req, 200u, "application/octet-stream", NULL, 0, n, _BodyOut, b);
}

/* The client certificate's SHA-256, read from the TLS child the request came on */
static void _Who(void *ctx, SSFHTTPDReq_t *req)
{
    uint8_t h[SSF_TLSD_PEER_CERT_HASH_SIZE];
    char hex[2u * sizeof(h) + 2u];
    size_t i;

    (void)ctx;
    _Req(req);
    if (!SSFTLSDConnGetPeerCertHash(SSFHTTPDGetTransport(req), h, sizeof(h)))
    {
        (void)SSFHTTPDRespond(req, 200u, "text/plain", NULL, 0, (const uint8_t *)"none\n", 5u);
        return;
    }
    for (i = 0; i < sizeof(h); i++) snprintf(&hex[2u * i], 3u, "%02x", h[i]);
    hex[2u * sizeof(h)] = '\n';
    (void)SSFHTTPDRespond(req, 200u, "text/plain", NULL, 0, (const uint8_t *)hex,
                          2u * sizeof(h) + 1u);
}

/* The ALPN protocol the TLS child chose */
static void _Alpn(void *ctx, SSFHTTPDReq_t *req)
{
    const char *p = SSFTLSDConnGetALPN(SSFHTTPDGetTransport(req));
    char buf[264];
    int n;

    (void)ctx;
    _Req(req);
    n = snprintf(buf, sizeof(buf), "%s\n", (p != NULL) ? p : "none");
    (void)SSFHTTPDRespond(req, 200u, "text/plain", NULL, 0, (const uint8_t *)buf, (size_t)n);
}

static const SSFHTTPDRoute_t _routes[] = {
    { "GET", "/hello", _Hello, SSF_HTTPD_BODY_NONE, 0, NULL, NULL, NULL },
    { "GET", "/bytes/{n}", _Bytes, SSF_HTTPD_BODY_NONE, 0, NULL, NULL, NULL },
    { "POST", "/echo", _Echo, SSF_HTTPD_BODY_BUFFERED, 0, NULL, NULL, NULL },
    { "GET", "/who", _Who, SSF_HTTPD_BODY_NONE, 0, NULL, NULL, NULL },
    { "GET", "/alpn", _Alpn, SSF_HTTPD_BODY_NONE, 0, NULL, NULL, NULL },
};

/* Reads file path whole into a new buffer; NULL if it cannot */
static char *_Read(const char *path, size_t *lenOut)
{
    FILE *f = fopen(path, "rb");
    char *b;
    long n;

    if (f == NULL) return NULL;
    fseek(f, 0, SEEK_END); n = ftell(f); rewind(f);
    b = malloc((size_t)n + 1u);
    *lenOut = fread(b, 1, (size_t)n, f);
    fclose(f);
    return b;
}

int main(int argc, char **argv)
{
    static SSFNetSockListener_t tcp;
    static SSFNetSock_t socks[NCHILD];
    static SSFTLSDConn_t conns[NCHILD];
    static SSFTLSDListener_t ls;
    static SSFHTTPDOpts_t opts;
    static uint8_t chainPool[32768], caPool[32768], keyDer[8192];
    static const uint8_t *chainDers[4], *caDers[8];
    static uint32_t chainLens[4], caLens[8];
    static char alpnBuf[256];
    static const char *protos[8];
    static SSFPKey_t key;
    SSFTLSRecTrustStore_t chain, trust;
    const char *certPath = NULL, *keyPath = NULL, *caPath = NULL, *mode = "none";
    SSFTLSDClientAuth_t auth = SSF_TLSD_CLIENT_AUTH_NONE;
    uint8_t nProtos = 0, count = 0;
    size_t used, len;
    char *pem;
    SSFNetAddr_t a;
    int i;

    for (i = 1; i < argc; i++)
    {
        const char *k = argv[i], *v = (i + 1 < argc) ? argv[++i] : NULL;

        if (v == NULL) { printf("error usage:%s\n", k); return 3; }
        else if (strcmp(k, "--port") == 0) opts.locals[0].port = (uint16_t)atoi(v);
        else if (strcmp(k, "--cert") == 0) certPath = v;
        else if (strcmp(k, "--key") == 0) keyPath = v;
        else if (strcmp(k, "--ca") == 0) caPath = v;
        else if (strcmp(k, "--client-auth") == 0) mode = v;
        else if (strcmp(k, "--alpn") == 0)
        {
            char *p;

            snprintf(alpnBuf, sizeof(alpnBuf), "%s", v);
            for (p = strtok(alpnBuf, ","); (p != NULL) && (nProtos < 8u); p = strtok(NULL, ","))
            { protos[nProtos++] = p; }
        }
        else { printf("error usage:%s\n", k); return 3; }
    }
    if ((certPath == NULL) || (keyPath == NULL))
    { printf("error usage: --cert --key\n"); return 3; }
    if (strcmp(mode, "request") == 0) auth = SSF_TLSD_CLIENT_AUTH_REQUEST;
    else if (strcmp(mode, "require") == 0) auth = SSF_TLSD_CLIENT_AUTH_REQUIRE;
    else if (strcmp(mode, "none") != 0) { printf("error usage: --client-auth\n"); return 3; }

    signal(SIGTERM, _Quit);
    signal(SIGINT, _Quit);
    signal(SIGPIPE, SIG_IGN);
    SSFRTCInit();
    SSFRTCSet((uint64_t)time(NULL));

    /* TCP listener, then the TLS listener over it, with its certificate and options */
    SSFNetSockListenerInit(&tcp);
    SSFTLSDListenerInit(&ls, &tcp.listener, MS(10000));
    SSFTLSDListenerSetTrace(&ls, _Trace, NULL);
    pem = _Read(certPath, &len);
    if ((pem == NULL) || (SSFTLSRecTrustFromPEM(pem, len, chainPool, sizeof(chainPool), chainDers,
                                                chainLens, 4u, &chain, &used, &count) !=
                          SSF_TLSREC_TRUST_OK))
    { printf("error cert\n"); return 1; }
    free(pem);
    pem = _Read(keyPath, &len);
    if ((pem == NULL) || !SSFPKeyDecodePEM(pem, len, keyDer, sizeof(keyDer), &key))
    { printf("error key\n"); return 1; }
    free(pem);
    if (!SSFTLSDListenerSetCert(&ls, chainDers, chainLens, count, &key))
    { printf("error setcert\n"); return 1; }
    if ((nProtos > 0u) && !SSFTLSDListenerSetALPN(&ls, protos, nProtos))
    { printf("error alpn\n"); return 1; }
    if (auth != SSF_TLSD_CLIENT_AUTH_NONE)
    {
        pem = (caPath != NULL) ? _Read(caPath, &len) : NULL;
        if ((pem == NULL) || (SSFTLSRecTrustFromPEM(pem, len, caPool, sizeof(caPool), caDers,
                                                    caLens, 8u, &trust, &used, &count) !=
                              SSF_TLSREC_TRUST_OK))
        { printf("error ca\n"); return 1; }
        free(pem);
        if (!SSFTLSDListenerSetClientAuth(&ls, auth, &trust)) { printf("error auth\n"); return 1; }
    }

    /* ssfhttpd over it: each child a TLS child over a TCP socket */
    for (i = 0; i < (int)NCHILD; i++)
    {
        SSFNetSockInit(&socks[i], SSF_NETSOCK_TYPE_TCP);
        SSFTLSDConnInit(&conns[i], &socks[i].transport);
        opts.children[i] = &conns[i].transport;
    }
    opts.listeners[0] = &ls.listener;
    opts.locals[0].ip[0] = 127u;
    opts.locals[0].ip[3] = 1u;
    opts.listenerCount = 1u;
    opts.routesOpt = _routes;
    opts.routeCount = (uint16_t)(sizeof(_routes) / sizeof(_routes[0]));
    opts.serverNameOpt = "ssftlsd-interop";
    opts.headTimeout = MS(10000);
    opts.bodyIdleTimeout = MS(10000);
    opts.sendIdleTimeout = MS(10000);
    opts.keepAliveIdle = MS(5000);
    opts.doneFnOpt = _Done;
    SSFHTTPDInit();
    if (SSFHTTPDStart(&opts) == false) { printf("error start\n"); return 1; }
    SSFHTTPDGetLocal(0, &a);
    printf("listening port=%u\n", (unsigned)a.port);
    fflush(stdout);

    while (_isQuit == 0)
    {
        SSFPortTick_t wait = MS(10);
        struct timespec ts;

        while (SSFHTTPDTask(&wait)) { }
        if (wait > MS(10)) wait = MS(10);
        ts.tv_sec = 0;
        ts.tv_nsec = (long)(wait * (1000000000ull / SSF_TICKS_PER_SEC));
        nanosleep(&ts, NULL);
    }
    SSFHTTPDStop();
    SSFHTTPDDeInit();
    for (i = 0; i < (int)NCHILD; i++) SSFTLSDConnDeInit(&conns[i]);
    SSFTLSDListenerDeInit(&ls);
    printf("end\n");
    return 0;
}
