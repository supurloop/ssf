/* --------------------------------------------------------------------------------------------- */
/* Small System Framework                                                                        */
/*                                                                                               */
/* httpc_interop.c                                                                               */
/* HTTP/1.1 client (ssfhttpc) interop driver: opens K connections to real servers, makes N      */
/* requests on each, and prints one line per request and per connection event for interop.py   */
/* to check. Linux; built by run.sh against the unit-test build's objects.                       */
/*                                                                                               */
/*   httpc_interop --port P [--host H] [--tls --ca PEM [--cert PEM --key PEM]]                   */
/*                 [--method M] [--target T] [--field "Name: value"]...                          */
/*                 [--body STR | --upload N [--chunked]] [--requests N] [--keep S] [--gap-ms N]  */
/*                 [--linger-ms N] [--max-body N] [--retry] [--hold N] [--rx N] [--tx N]         */
/*                 [--resp-ms N] [--idle-ms N] [--total-ms N] [--conns K [--port2 P [--host2 H]]] */
/*                 [--basic USER:PASS] [--save PATH]                                             */
/*                                                                                               */
/*   --tls         https on --port; --ca the trust anchors (PEM bundle), --cert / --key the     */
/*                 client chain (PEM, leaf first) and key for mutual TLS                         */
/*   --field       an extra request field (repeatable)                                           */
/*   --body        an in-memory request body                                                     */
/*   --upload N    an N-byte streamed body (byte i is i % 251); --chunked: its length unknown   */
/*   --requests N  N requests on each connection, one after another (default 1)                */
/*   --keep S      keepAliveIdle in seconds (default 0: no reuse)                                */
/*   --gap-ms N    wait N ms between requests WITHOUT pumping (a close goes unnoticed)          */
/*   --linger-ms N pump for N ms after the last request before closing                          */
/*   --max-body N  the request's maxBodyLen                                                      */
/*   --retry       isRetryAllowed                                                                */
/*   --hold N      bodyInFn takes at most N bytes per call (back-pressure)                       */
/*   --rx / --tx   rxBufSize (default 2048) / txBufSize (default 1024)                           */
/*   --basic       an Authorization field made with SSFHTTPCBasicAuth()                         */
/*   --save PATH   write the last request's body to PATH                                       */
/*   --conns K     K connections at once; with --port2 the odd ones are https on --host2 (default */
/*                 --host):--port2                                                               */
/*                                                                                               */
/* Lines: "event CONNECTED reason=NONE conn=0",                                                 */
/*        "done result=OK status=200 framing=LENGTH len=1234 sha256=<hex> conn=0 req=0" (framing: */
/*        the body framing the client chose, conn->framing; NONE for no body or no head),        */
/*        "end connects=1 closes=1 ok=1" (connects: CONNECTED events of all connections).        */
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
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include "ssfport.h"
#include "ssfsm.h"
#include "ssfnetsock.h"
#include "ssfhttpc.h"
#include "ssfpkey.h"
#include "ssfrtc.h"
#include "ssfsha2.h"

#define MAX_FIELDS (8u)

static const char *_names[] = { "OK", "EARLY", "CONNECT_FAILED", "CONNECT_TIMEOUT",
    "TLS_FAILED", "TRANSPORT_ERROR", "PEER_CLOSED", "TRUNCATED", "RESPONSE_TIMEOUT",
    "IDLE_TIMEOUT", "TOTAL_TIMEOUT", "MALFORMED", "HEAD_TOO_LARGE", "BAD_FRAMING",
    "UNSUPPORTED_CODING", "BODY_TOO_LARGE", "ABORTED", "CANCELLED" };
static const char *_framings[] = { "NONE", "LENGTH", "CHUNKED", "CLOSE" };
static const char *_events[] = { "CONNECTED", "CONNECT_FAILED", "CLOSED" };
static const char *_reasons[] = { "NONE", "CONNECT_FAILED", "CONNECT_TIMEOUT", "TLS_FAILED",
    "KEEPALIVE_IDLE", "NOT_PERSISTENT", "PEER_CLOSED", "TRANSPORT_ERROR", "PROTOCOL", "CANCELLED",
    "APP_CLOSE", "TIMEOUT" };

/* One connection's run */
typedef struct
{
    SSFNetSock_t sock;
    SSFHTTPCConn_t *conn;
    SSFHTTPCTLSOpts_t tls;
    int idx;
    int reqNum;                          /* Requests made */
    int isDone;                          /* The current request's doneFn ran */
    uint64_t len;                        /* Body bytes taken */
    SSFSHA2_32Context_t sha;
    uint64_t upSent;                     /* Streamed upload bytes given */
} Run_t;

static Run_t _runs[SSF_HTTPC_CONFIG_MAX_CONNS];
static int _connects, _closes, _oks;
static size_t _hold;
static uint64_t _upload;
static FILE *_save;

static void _Event(void *ctx, SSFHTTPCConn_t *conn, SSFHTTPCEvent_t e, SSFHTTPCReason_t r)
{
    Run_t *run = (Run_t *)ctx;

    (void)conn;
    if (e == SSF_HTTPC_EVENT_CONNECTED) _connects++;
    if (e == SSF_HTTPC_EVENT_CLOSED) _closes++;
    printf("event %s reason=%s conn=%d\n", _events[e], _reasons[r], run->idx);
    fflush(stdout);
}

static bool _BodyIn(void *ctx, SSFHTTPCConn_t *conn, const uint8_t *data, size_t dataLen,
                    size_t *takenOut)
{
    Run_t *run = (Run_t *)ctx;

    (void)conn;
    if ((_hold > 0u) && (dataLen > _hold)) dataLen = _hold;
    if (_save != NULL) (void)fwrite(data, 1, dataLen, _save);
    SSFSHA256Update(&run->sha, data, (uint32_t)dataLen);
    run->len += dataLen;
    *takenOut = dataLen;
    return true;
}

static bool _BodyOut(void *ctx, SSFHTTPCConn_t *conn, uint8_t *buf, size_t bufSize,
                     size_t *lenOut, bool *isEndOut)
{
    Run_t *run = (Run_t *)ctx;
    size_t n = 0;

    (void)conn;
    while ((n < bufSize) && (run->upSent < _upload)) { buf[n++] = (uint8_t)(run->upSent % 251u); run->upSent++; }
    *lenOut = n;
    *isEndOut = (run->upSent == _upload);
    return true;
}

static void _Done(void *ctx, SSFHTTPCConn_t *conn, SSFHTTPCResult_t result, uint16_t status)
{
    Run_t *run = (Run_t *)ctx;
    uint8_t h[32];
    char hex[65];
    int i;

    SSFSHA256End(&run->sha, h, sizeof(h));
    for (i = 0; i < 32; i++) sprintf(&hex[i * 2], "%02x", h[i]);
    if (result == SSF_HTTPC_RESULT_OK) _oks++;
    if (_save != NULL) fflush(_save);
    printf("done result=%s status=%u framing=%s len=%llu sha256=%s conn=%d req=%d\n", _names[result],
           status, _framings[conn->framing], (unsigned long long)run->len, hex, run->idx, run->reqNum - 1);
    fflush(stdout);
    run->isDone = 1;
}

/* Appends file path's contents to *buf (grown with realloc), NUL terminated. */
static int _Append(char **buf, size_t *len, const char *path)
{
    FILE *f = fopen(path, "rb");
    long n;

    if (f == NULL) return 0;
    fseek(f, 0, SEEK_END); n = ftell(f); rewind(f);
    *buf = realloc(*buf, *len + (size_t)n + 1u);
    *len += fread(&(*buf)[*len], 1, (size_t)n, f);
    (*buf)[*len] = 0;
    fclose(f);
    return 1;
}

static void _Sleep(unsigned ms)
{
    struct timespec ts = { (time_t)(ms / 1000u), (long)(ms % 1000u) * 1000000L };
    nanosleep(&ts, NULL);
}

/* One pass of the app's main loop */
static void _Pump(void)
{
    SSFPortTick_t to = SSF_MAX_NEXT_TIMEOUT;

    (void)SSFSMTask(&to);
    if (SSFHTTPCTask(&to)) to = 0;
    if (to > 0u) _Sleep(1u);
}

int main(int argc, char **argv)
{
    const char *host = "localhost", *host2 = NULL, *method = "GET", *target = "/", *body = NULL;
    const char *caPath = NULL, *certPath = NULL, *keyPath = NULL, *basic = NULL, *savePath = NULL;
    uint16_t port = 0, port2 = 0;
    int isTls = 0, isChunked = 0, isRetry = 0, requests = 1, conns = 1, i, k;
    unsigned keepS = 0, gapMs = 0, lingerMs = 0, respMs = 10000, idleMs = 5000, totalMs = 0;
    uint32_t rx = 2048, tx = 1024;
    uint64_t maxBody = 0;
    static SSFHTTPHdrField_t fields[MAX_FIELDS];
    static char fieldBuf[MAX_FIELDS][512];
    uint32_t nFields = 0;
    static char *caPem;
    size_t caLen = 0, used;
    static uint8_t caPool[512 * 1024];         /* Room for a system CA bundle */
    static const uint8_t *caDers[255];
    static uint32_t caLens[255];
    static char auth[512];
    static SSFTLSRecTrustStore_t trust;
    static uint8_t certPool[16384];
    static const uint8_t *chainDers[4];
    static uint32_t chainLens[4];
    static SSFTLSRecTrustStore_t chain;
    static uint8_t keyDer[4096];
    static SSFPKey_t key;
    uint8_t count, chainCount = 0;
    SSFPortTick_t end;

    for (i = 1; i < argc; i++)
    {
        const char *a = argv[i], *v = (i + 1 < argc) ? argv[i + 1] : NULL;
        int isArg = 1;

        if (strcmp(a, "--tls") == 0) { isTls = 1; isArg = 0; }
        else if (strcmp(a, "--chunked") == 0) { isChunked = 1; isArg = 0; }
        else if (strcmp(a, "--retry") == 0) { isRetry = 1; isArg = 0; }
        else if (v == NULL) { printf("error usage:%s\n", a); return 3; }
        else if (strcmp(a, "--host") == 0) host = v;
        else if (strcmp(a, "--host2") == 0) host2 = v;
        else if (strcmp(a, "--port") == 0) port = (uint16_t)atoi(v);
        else if (strcmp(a, "--port2") == 0) port2 = (uint16_t)atoi(v);
        else if (strcmp(a, "--ca") == 0) caPath = v;
        else if (strcmp(a, "--cert") == 0) certPath = v;
        else if (strcmp(a, "--key") == 0) keyPath = v;
        else if (strcmp(a, "--method") == 0) method = v;
        else if (strcmp(a, "--target") == 0) target = v;
        else if (strcmp(a, "--body") == 0) body = v;
        else if (strcmp(a, "--upload") == 0) _upload = strtoull(v, NULL, 10);
        else if (strcmp(a, "--requests") == 0) requests = atoi(v);
        else if (strcmp(a, "--keep") == 0) keepS = (unsigned)atoi(v);
        else if (strcmp(a, "--gap-ms") == 0) gapMs = (unsigned)atoi(v);
        else if (strcmp(a, "--linger-ms") == 0) lingerMs = (unsigned)atoi(v);
        else if (strcmp(a, "--max-body") == 0) maxBody = strtoull(v, NULL, 10);
        else if (strcmp(a, "--hold") == 0) _hold = (size_t)atoi(v);
        else if (strcmp(a, "--rx") == 0) rx = (uint32_t)atoi(v);
        else if (strcmp(a, "--tx") == 0) tx = (uint32_t)atoi(v);
        else if (strcmp(a, "--resp-ms") == 0) respMs = (unsigned)atoi(v);
        else if (strcmp(a, "--idle-ms") == 0) idleMs = (unsigned)atoi(v);
        else if (strcmp(a, "--total-ms") == 0) totalMs = (unsigned)atoi(v);
        else if (strcmp(a, "--conns") == 0) conns = atoi(v);
        else if (strcmp(a, "--basic") == 0) basic = v;
        else if (strcmp(a, "--save") == 0) savePath = v;
        else if (strcmp(a, "--field") == 0)
        {
            char *colon;

            if (nFields >= MAX_FIELDS) { printf("error fields\n"); return 3; }
            snprintf(fieldBuf[nFields], sizeof(fieldBuf[0]), "%s", v);
            colon = strchr(fieldBuf[nFields], ':');
            if (colon == NULL) { printf("error field\n"); return 3; }
            *colon++ = 0;
            while (*colon == ' ') colon++;
            fields[nFields].name = fieldBuf[nFields];
            fields[nFields].value = colon;
            nFields++;
        }
        else { printf("error usage:%s\n", a); return 3; }
        i += isArg;
    }
    if ((conns < 1) || (conns > (int)SSF_HTTPC_CONFIG_MAX_CONNS)) { printf("error conns\n"); return 3; }
    if (basic != NULL)
    {
        static char user[256];
        char *colon;

        snprintf(user, sizeof(user), "%s", basic);
        colon = strchr(user, ':');
        if ((colon == NULL) || (nFields >= MAX_FIELDS)) { printf("error basic\n"); return 3; }
        *colon++ = 0;
        if (!SSFHTTPCBasicAuth(user, colon, auth, sizeof(auth))) { printf("error basic\n"); return 3; }
        fields[nFields].name = "Authorization";
        fields[nFields].value = auth;
        nFields++;
    }

    SSFRTCInit();
    SSFRTCSet((uint64_t)time(NULL));
    if (caPath != NULL)
    {
        if (!_Append(&caPem, &caLen, caPath)) { printf("error ca-unreadable\n"); return 3; }
        if (SSFTLSRecTrustFromPEM(caPem, caLen, caPool, sizeof(caPool), caDers, caLens, 255u,
                                  &trust, &used, &count) != SSF_TLSREC_TRUST_OK)
        { printf("error trust-load\n"); return 3; }
    }
    if (certPath != NULL)
    {
        static char *cp, *kp;
        size_t cl = 0, kl = 0;

        if (!_Append(&cp, &cl, certPath) || !_Append(&kp, &kl, keyPath)) { printf("error cert-unreadable\n"); return 3; }
        if (SSFTLSRecTrustFromPEM(cp, cl, certPool, sizeof(certPool), chainDers, chainLens, 4u,
                                  &chain, &used, &chainCount) != SSF_TLSREC_TRUST_OK)
        { printf("error cert-pem\n"); return 3; }
        if (!SSFPKeyDecodePEM(kp, kl, keyDer, sizeof(keyDer), &key)) { printf("error key-pem\n"); return 3; }
    }

    SSFSMInit(SSF_SM_MAX_ACTIVE_EVENTS, SSF_SM_MAX_ACTIVE_TIMERS);
    SSFHTTPCInit();
    for (k = 0; k < conns; k++)
    {
        Run_t *run = &_runs[k];
        SSFHTTPCConnOpts_t opts = { 0 };
        int isTlsConn = ((port2 != 0u) && ((k & 1) == 1)) ? 1 : isTls;

        run->idx = k;
        SSFNetSockInit(&run->sock, SSF_NETSOCK_TYPE_TCP);
        opts.host = (isTlsConn && (port2 != 0u) && (host2 != NULL)) ? host2 : host;
        opts.portOpt = ((port2 != 0u) && ((k & 1) == 1)) ? port2 : port;
        opts.tcp = &run->sock.transport;
        if (isTlsConn)
        {
            if (caPath == NULL) { printf("error tls-needs-ca\n"); return 3; }
            run->tls.trust = &trust;
            if (certPath != NULL)
            {
                run->tls.clientChainDerOpt = chainDers;
                run->tls.clientChainLensOpt = chainLens;
                run->tls.clientChainCount = chainCount;
                run->tls.clientKeyOpt = &key;
            }
            opts.tlsOpt = &run->tls;
        }
        opts.userAgentOpt = "ssf-httpc-interop";
        opts.txBufSize = tx;
        opts.rxBufSize = rx;
        opts.connectTimeout = 20u * SSF_TICKS_PER_SEC;
        opts.responseTimeout = (SSFPortTick_t)respMs * SSF_TICKS_PER_SEC / 1000u;
        opts.idleTimeout = (SSFPortTick_t)idleMs * SSF_TICKS_PER_SEC / 1000u;
        opts.keepAliveIdle = (SSFPortTick_t)keepS * SSF_TICKS_PER_SEC;
        opts.eventFnOpt = _Event;
        opts.eventCtxOpt = run;
        if (!SSFHTTPCOpen(&opts, &run->conn)) { printf("error open conn=%d\n", k); return 3; }
        run->isDone = 1;
    }

    /* Each connection: a request whenever the last is done, until all are made and done */
    end = SSFPortGetTick64() + 120u * SSF_TICKS_PER_SEC;
    for (;;)
    {
        int isAll = 1;

        for (k = 0; k < conns; k++)
        {
            Run_t *run = &_runs[k];

            if (!run->isDone) { isAll = 0; continue; }
            if (run->reqNum >= requests) continue;
            isAll = 0;
            if ((run->reqNum > 0) && (gapMs > 0u)) _Sleep(gapMs);   /* Not pumping meanwhile */
            {
                SSFHTTPCReq_t req = { 0 };

                req.method = method;
                req.target = target;
                req.fieldsOpt = (nFields > 0u) ? fields : NULL;
                req.fieldCount = nFields;
                if (body != NULL) { req.bodyOpt = (const uint8_t *)body; req.bodyLen = strlen(body); }
                else if ((_upload > 0u) || isChunked)
                {
                    req.bodyOutFnOpt = _BodyOut;
                    req.bodyStreamLen = isChunked ? SSF_HTTPC_LEN_UNKNOWN : _upload;
                }
                req.isRetryAllowed = (bool)isRetry;
                req.maxBodyLen = maxBody;
                req.totalTimeoutOpt = (SSFPortTick_t)totalMs * SSF_TICKS_PER_SEC / 1000u;
                req.bodyInFnOpt = _BodyIn;
                req.doneFn = _Done;
                req.ctxOpt = run;
                run->len = 0; run->upSent = 0; run->isDone = 0;
                SSFSHA256Begin(&run->sha);
                if (savePath != NULL)
                {
                    if (_save != NULL) fclose(_save);
                    _save = fopen(savePath, "wb");
                    if (_save == NULL) { printf("error save\n"); return 3; }
                }
                run->reqNum++;
                if (!SSFHTTPCRequest(run->conn, &req))
                { printf("refused conn=%d req=%d\n", k, run->reqNum - 1); run->isDone = 1; }
            }
        }
        if (isAll) break;
        if (SSFPortGetTick64() > end) { printf("error stuck\n"); return 1; }
        _Pump();
    }

    end = SSFPortGetTick64() + (SSFPortTick_t)lingerMs * SSF_TICKS_PER_SEC / 1000u;
    while (SSFPortGetTick64() < end) _Pump();

    /* Close all, then pump until every slot is free (a graceful close sends close_notify) */
    for (k = 0; k < conns; k++) SSFHTTPCClose(_runs[k].conn);
    end = SSFPortGetTick64() + 5u * SSF_TICKS_PER_SEC;
    for (;;)
    {
        uint32_t s, busy = 0;

        for (s = 0; s < SSF_HTTPC_CONFIG_MAX_CONNS; s++) busy += (_SSFHTTPCSlotForTest(s)->magic != 0u);
        if ((busy == 0u) || (SSFPortGetTick64() > end)) break;
        _Pump();
    }
    printf("end connects=%d closes=%d ok=%d\n", _connects, _closes, _oks);
    SSFHTTPCDeInit();
    for (k = 0; k < conns; k++) SSFNetSockDeInit(&_runs[k].sock);
    free(caPem);
    if (_save != NULL) fclose(_save);
    return 0;
}
