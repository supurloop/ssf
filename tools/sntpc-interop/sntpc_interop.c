/* --------------------------------------------------------------------------------------------- */
/* Small System Framework                                                                        */
/*                                                                                               */
/* sntpc_interop.c                                                                               */
/* SNTP client (ssfsntpc) interop driver: starts the client on real UDP sockets (ssfnetsock)     */
/* against 1..3 servers, runs it until a condition, stops it, and prints one line per callback   */
/* for interop.py to check. Linux; built by run.sh against the unit-test build's objects.        */
/*                                                                                               */
/*   sntpc_interop --server HOST:PORT [--server HOST:PORT [--server HOST:PORT]]                  */
/*                 [--reply-ms N] [--resolve-ms N] [--runs N] [--until COND] [--total-ms N]       */
/*                                                                                               */
/*   --server      a server, in order of preference (1..3)                                       */
/*   --reply-ms    replyTimeout (default 1000); --resolve-ms resolveTimeout (default 1000)       */
/*   --runs N      Start / run / Stop N times (default 1)                                        */
/*   --until COND  a run ends at the first: time (default), disabled (ALL_SERVERS_DISABLED),    */
/*                 failed (ALL_SERVERS_FAILED), or none (only --total-ms ends it)                */
/*   --total-ms N  a run's limit (default 3000); reaching it is not an error                     */
/*                                                                                               */
/* Lines: "time run=0 server=0 stratum=8 leap=0 refid=7f7f0101 delay_ms=0.4 unc_ms=1.2           */
/*         offset_ms=0.1 year=2026 ms=12" (offset: the client's UTC now minus CLOCK_REALTIME;    */
/*         ms: since the run's Start),                                                           */
/*        "event run=0 SERVER_NO_REPLY server=0 ms=1001",                                        */
/*        "end run=0 state=WAIT_POLL ms=12" (the state before Stop), then after all runs         */
/*        "done times=1 events=0".                                                               */
/*                                                                                               */
/* BSD-3-Clause License                                                                          */
/* Copyright 2026 Supurloop Software LLC                                                         */
/* --------------------------------------------------------------------------------------------- */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "ssfport.h"
#include "ssfsm.h"
#include "ssfnetsock.h"
#include "ssfsntpc.h"

#define UNTIL_TIME (0)
#define UNTIL_DISABLED (1)
#define UNTIL_FAILED (2)
#define UNTIL_NONE (3)

static const char *_eventNames[] =
{
    "SERVER_KOD_DENY", "SERVER_KOD_RSTR", "SERVER_KOD_RATE", "SERVER_NO_REPLY",
    "SERVER_BAD_REPLY", "ALL_SERVERS_FAILED", "ALL_SERVERS_DISABLED", "STOPPED"
};
static const char *_stateNames[] =
{
    "STOPPED", "WAIT_START", "OPENING", "AWAIT_REPLY", "WAIT_POLL", "WAIT_RETRY", "DISABLED"
};

static int _run;
static int _until = UNTIL_TIME;
static int _isDone;
static int _times;
static int _events;
static SSFPortTick_t _runStart;

/* Milliseconds since the run's Start */
static unsigned long _Ms(void)
{
    return (unsigned long)((SSFPortGetTick64() - _runStart) * 1000u / SSF_TICKS_PER_SEC);
}

static void _OnTime(void *ctx, const SSFSNTPCTime_t *t)
{
    struct timespec real;
    SSFPortTick_t now;
    double nowMs;
    double realMs;
    time_t sec;
    struct tm tm;

    (void)ctx;
    now = t->unixSys + (SSFPortGetTick64() - t->localTick);
    clock_gettime(CLOCK_REALTIME, &real);
    nowMs = (double)now * 1000.0 / SSF_TICKS_PER_SEC;
    realMs = ((double)real.tv_sec * 1000.0) + ((double)real.tv_nsec / 1e6);
    sec = (time_t)(t->unixSys / SSF_TICKS_PER_SEC);
    gmtime_r(&sec, &tm);
    printf("time run=%d server=%u stratum=%u leap=%u refid=%02x%02x%02x%02x delay_ms=%.3f "
           "unc_ms=%.3f offset_ms=%.3f year=%d ms=%lu\n", _run, t->serverIndex, t->stratum,
           t->leap, t->refId[0], t->refId[1], t->refId[2], t->refId[3],
           (double)t->delay * 1000.0 / SSF_TICKS_PER_SEC,
           (double)t->uncertainty * 1000.0 / SSF_TICKS_PER_SEC, nowMs - realMs,
           tm.tm_year + 1900, _Ms());
    _times++;
    if (_until == UNTIL_TIME) _isDone = 1;
}

static void _OnEvent(void *ctx, SSFSNTPCEvent_t event, uint8_t serverIndex)
{
    (void)ctx;
    printf("event run=%d %s server=%u ms=%lu\n", _run, _eventNames[event], serverIndex, _Ms());
    if (event != SSF_SNTPC_EVENT_STOPPED) _events++;
    if ((event == SSF_SNTPC_EVENT_ALL_SERVERS_DISABLED) && (_until == UNTIL_DISABLED)) _isDone = 1;
    if ((event == SSF_SNTPC_EVENT_ALL_SERVERS_FAILED) && (_until == UNTIL_FAILED)) _isDone = 1;
}

static void _Sleep(unsigned ms)
{
    struct timespec ts = { (time_t)(ms / 1000u), (long)(ms % 1000u) * 1000000L };
    nanosleep(&ts, NULL);
}

/* One pass of the app's main loop: as the ssfsntpc.md loop, sleeping at most 1 ms */
static void _Pump(void)
{
    SSFPortTick_t next = SSF_SM_MAX_TIMEOUT;

    (void)SSFSMTask(&next);
    if (SSFSNTPCTask(&next)) return;
    if (next > 0u) _Sleep(1u);
}

int main(int argc, char **argv)
{
    static SSFNetSock_t sock;
    static char hosts[SSF_SNTPC_CONFIG_MAX_SERVERS][SSF_SNTPC_CONFIG_MAX_HOST_SIZE];
    SSFSNTPCServer_t servers[SSF_SNTPC_CONFIG_MAX_SERVERS];
    SSFSNTPCOpts_t opts;
    unsigned replyMs = 1000, resolveMs = 1000, totalMs = 3000;
    int runs = 1, n = 0, i;
    SSFPortTick_t end;

    memset(&opts, 0, sizeof(opts));
    for (i = 1; i < argc; i++)
    {
        const char *a = argv[i], *v = (i + 1 < argc) ? argv[i + 1] : NULL;

        if (v == NULL) { printf("error usage\n"); return 2; }
        if (strcmp(a, "--server") == 0)
        {
            const char *colon = strrchr(v, ':');
            size_t len;

            if ((n >= (int)SSF_SNTPC_CONFIG_MAX_SERVERS) || (colon == NULL))
            { printf("error usage\n"); return 2; }
            len = (size_t)(colon - v);
            if (len >= sizeof(hosts[n])) { printf("error usage\n"); return 2; }
            memcpy(hosts[n], v, len);
            hosts[n][len] = 0;
            servers[n].host = hosts[n];
            servers[n].port = (uint16_t)atoi(colon + 1);
            n++;
        }
        else if (strcmp(a, "--reply-ms") == 0) replyMs = (unsigned)atoi(v);
        else if (strcmp(a, "--resolve-ms") == 0) resolveMs = (unsigned)atoi(v);
        else if (strcmp(a, "--runs") == 0) runs = atoi(v);
        else if (strcmp(a, "--total-ms") == 0) totalMs = (unsigned)atoi(v);
        else if (strcmp(a, "--until") == 0)
        {
            if (strcmp(v, "time") == 0) _until = UNTIL_TIME;
            else if (strcmp(v, "disabled") == 0) _until = UNTIL_DISABLED;
            else if (strcmp(v, "failed") == 0) _until = UNTIL_FAILED;
            else if (strcmp(v, "none") == 0) _until = UNTIL_NONE;
            else { printf("error usage\n"); return 2; }
        }
        else { printf("error usage %s\n", a); return 2; }
        i++;
    }
    if (n == 0) { printf("error usage\n"); return 2; }

    SSFSMInit(SSF_SM_MAX_ACTIVE_EVENTS, SSF_SM_MAX_ACTIVE_TIMERS);
    SSFNetSockInit(&sock, SSF_NETSOCK_TYPE_UDP);
    SSFSNTPCInit(&sock.transport, _OnTime, NULL, _OnEvent, NULL);
    opts.servers = servers;
    opts.serverCount = (uint8_t)n;
    opts.replyTimeout = (SSFPortTick_t)replyMs * SSF_TICKS_PER_SEC / 1000u;
    opts.resolveTimeout = (SSFPortTick_t)resolveMs * SSF_TICKS_PER_SEC / 1000u;
    opts.startJitterMax = 1u;

    for (_run = 0; _run < runs; _run++)
    {
        _isDone = 0;
        _runStart = SSFPortGetTick64();
        if (!SSFSNTPCStart(&opts)) { printf("error start refused\n"); return 1; }
        end = _runStart + (SSFPortTick_t)totalMs * SSF_TICKS_PER_SEC / 1000u;
        while ((_isDone == 0) && (SSFPortGetTick64() < end)) _Pump();
        printf("end run=%d state=%s ms=%lu\n", _run, _stateNames[SSFSNTPCGetState()], _Ms());
        SSFSNTPCStop();
        end = SSFPortGetTick64() + SSF_TICKS_PER_SEC;
        while ((SSFSNTPCGetState() != SSF_SNTPC_STATE_STOPPED) && (SSFPortGetTick64() < end))
        { _Pump(); }
        if (SSFSNTPCGetState() != SSF_SNTPC_STATE_STOPPED) { printf("error stuck\n"); return 1; }
    }
    printf("done times=%d events=%d\n", _times, _events);
    SSFSNTPCDeInit();
    SSFNetSockDeInit(&sock);
    SSFSMDeInit();
    return 0;
}
