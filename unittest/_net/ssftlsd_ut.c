/* --------------------------------------------------------------------------------------------- */
/* Small System Framework                                                                        */
/*                                                                                               */
/* ssftlsd_ut.c                                                                                  */
/* Unit tests for the ssftlsd TLS 1.3 server listener.                                           */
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
#include "ssftlsd.h"

#if SSF_CONFIG_TLSD_UNIT_TEST == 1

/* --------------------------------------------------------------------------------------------- */
/* Fake inner transport: bytes queued in rx are received; bytes sent land in tx                  */
/* --------------------------------------------------------------------------------------------- */
typedef struct
{
    SSFNetTransport_t transport;
    bool isOpen;
    bool isPeerClosed;               /* recv() returns CLOSED once rx is drained */
    uint32_t closeCount;
    uint8_t rx[512];
    size_t rxLen;
    size_t rxPos;
    uint8_t tx[64];
    size_t txLen;
} UTFakeSock_t;

static bool _UTSockOpen(SSFNetTransport_t *t, SSFCStrIn_t hostStr, size_t hostSize, uint16_t port)
{
    SSF_UNUSED_PTR(t);
    SSF_UNUSED_PTR(hostStr);
    SSF_UNUSED_INT(hostSize);
    SSF_UNUSED_INT(port);
    return false;
}

static SSFNetIOResult_t _UTSockPollOpen(SSFNetTransport_t *t)
{
    SSF_UNUSED_PTR(t);
    return SSF_NET_IO_ERROR;
}

static SSFNetIOResult_t _UTSockSend(SSFNetTransport_t *t, const uint8_t *buf, size_t bufLen,
                                    size_t *sentOut)
{
    UTFakeSock_t *s = (UTFakeSock_t *)(void *)t;
    size_t n = sizeof(s->tx) - s->txLen;

    SSF_ASSERT(s->isOpen);
    *sentOut = 0;
    if (n == 0) return SSF_NET_IO_WANT_WRITE;
    if (n > bufLen) n = bufLen;
    memcpy(&s->tx[s->txLen], buf, n);
    s->txLen += n;
    *sentOut = n;
    return SSF_NET_IO_SUCCESS;
}

static SSFNetIOResult_t _UTSockRecv(SSFNetTransport_t *t, uint8_t *bufOut, size_t bufSize,
                                    size_t *gotOut)
{
    UTFakeSock_t *s = (UTFakeSock_t *)(void *)t;
    size_t n = s->rxLen - s->rxPos;

    SSF_ASSERT(s->isOpen);
    *gotOut = 0;
    if (n == 0) return s->isPeerClosed ? SSF_NET_IO_CLOSED : SSF_NET_IO_WANT_READ;
    if (n > bufSize) n = bufSize;
    memcpy(bufOut, &s->rx[s->rxPos], n);
    s->rxPos += n;
    *gotOut = n;
    return SSF_NET_IO_SUCCESS;
}

static SSFNetIOResult_t _UTSockShutdown(SSFNetTransport_t *t)
{
    SSF_UNUSED_PTR(t);
    return SSF_NET_IO_SUCCESS;
}

static void _UTSockClose(SSFNetTransport_t *t)
{
    UTFakeSock_t *s = (UTFakeSock_t *)(void *)t;

    s->isOpen = false;
    s->closeCount++;
}

static void _UTSockInit(UTFakeSock_t *s)
{
    memset(s, 0, sizeof(*s));
    s->transport.open = _UTSockOpen;
    s->transport.pollOpen = _UTSockPollOpen;
    s->transport.send = _UTSockSend;
    s->transport.recv = _UTSockRecv;
    s->transport.shutdown = _UTSockShutdown;
    s->transport.close = _UTSockClose;
}

static void _UTSockQueue(UTFakeSock_t *s, const uint8_t *data, size_t len)
{
    SSF_ASSERT((s->rxLen + len) <= sizeof(s->rx));
    memcpy(&s->rx[s->rxLen], data, len);
    s->rxLen += len;
}

/* --------------------------------------------------------------------------------------------- */
/* Fake inner listener: pending connections are adopted one per accept()                         */
/* --------------------------------------------------------------------------------------------- */
typedef struct
{
    SSFNetListener_t listener;
    bool isListening;
    uint32_t pending;
    bool failNext;                   /* The next accept() returns ERROR */
    uint32_t closeCount;
} UTFakeListener_t;

static bool _UTLisListen(SSFNetListener_t *l, SSFNetAddr_t *localInOut, uint16_t backlog)
{
    UTFakeListener_t *fl = (UTFakeListener_t *)(void *)l;

    SSF_UNUSED_INT(backlog);
    if (fl->isListening) return false;
    if (localInOut->port == 0) localInOut->port = 4433u;
    fl->isListening = true;
    return true;
}

static SSFNetIOResult_t _UTLisAccept(SSFNetListener_t *l, SSFNetTransport_t *child,
                                     SSFNetAddr_t *peerOutOpt)
{
    UTFakeListener_t *fl = (UTFakeListener_t *)(void *)l;
    UTFakeSock_t *s = (UTFakeSock_t *)(void *)child;

    if (fl->failNext) { fl->failNext = false; return SSF_NET_IO_ERROR; }
    if (fl->pending == 0) return SSF_NET_IO_WANT_READ;
    SSF_ASSERT(s->isOpen == false);
    fl->pending--;
    s->isOpen = true;
    s->isPeerClosed = false;
    s->rxLen = 0;
    s->rxPos = 0;
    s->txLen = 0;
    if (peerOutOpt != NULL)
    {
        peerOutOpt->ip[0] = 10u; peerOutOpt->ip[1] = 0; peerOutOpt->ip[2] = 0;
        peerOutOpt->ip[3] = 7u;
        peerOutOpt->port = 50000u;
    }
    return SSF_NET_IO_SUCCESS;
}

static void _UTLisClose(SSFNetListener_t *l)
{
    UTFakeListener_t *fl = (UTFakeListener_t *)(void *)l;

    fl->isListening = false;
    fl->closeCount++;
}

static void _UTLisInit(UTFakeListener_t *fl)
{
    memset(fl, 0, sizeof(*fl));
    fl->listener.listen = _UTLisListen;
    fl->listener.accept = _UTLisAccept;
    fl->listener.close = _UTLisClose;
}

/* --------------------------------------------------------------------------------------------- */
/* Test state                                                                                    */
/* --------------------------------------------------------------------------------------------- */
#define UT_TLSD_CONNS (SSF_TLSD_CONFIG_MAX_HANDSHAKES + 2u)
#define UT_TLSD_LONG (60ull * SSF_TICKS_PER_SEC)

static UTFakeListener_t _utLis;
static UTFakeSock_t _utSock[UT_TLSD_CONNS];
static SSFTLSDListener_t _utLs;
static SSFTLSDConn_t _utConn[UT_TLSD_CONNS];

/* A plaintext alert record as sent before any keys */
static const uint8_t _utAlertUserCanceled[] = { 0x15u, 0x03u, 0x03u, 0x00u, 0x02u, 0x01u, 0x5au };
static const uint8_t _utAlertCloseNotify[] = { 0x15u, 0x03u, 0x03u, 0x00u, 0x02u, 0x01u, 0x00u };
static const uint8_t _utAlertInternal[] = { 0x15u, 0x03u, 0x03u, 0x00u, 0x02u, 0x02u, 0x50u };
static const uint8_t _utAlertUnexpected[] = { 0x15u, 0x03u, 0x03u, 0x00u, 0x02u, 0x02u, 0x0au };

/* A handshake record carrying one message of type hsType with a 4-byte body */
#define UT_TLSD_HS_REC_SIZE (13u)
static void _UTHandshakeRec(uint8_t *recOut, uint8_t hsType)
{
    static const uint8_t rec[UT_TLSD_HS_REC_SIZE] = { 0x16u, 0x03u, 0x01u, 0x00u, 0x08u, 0x00u,
                                                      0x00u, 0x00u, 0x04u, 0x03u, 0x03u, 0x00u,
                                                      0x00u };

    memcpy(recOut, rec, sizeof(rec));
    recOut[5] = hsType;
}

/* Queues a handshake record carrying one message of type hsType */
static void _UTQueueHandshake(UTFakeSock_t *s, uint8_t hsType)
{
    uint8_t rec[UT_TLSD_HS_REC_SIZE];

    _UTHandshakeRec(rec, hsType);
    _UTSockQueue(s, rec, sizeof(rec));
}

/* Returns the result of one recv() on the child */
static SSFNetIOResult_t _UTRecv(SSFTLSDConn_t *c)
{
    uint8_t buf[16];
    size_t got = 99u;
    SSFNetIOResult_t r;

    r = c->transport.recv(&c->transport, buf, sizeof(buf), &got);
    SSF_ASSERT(got == 0);
    return r;
}

/* Spins until the tick count has passed t */
static void _UTWaitPast(SSFPortTick_t t)
{
    while (SSFPortGetTick64() <= t) { }
}

/* Sets up the fakes, one listener over them and UT_TLSD_CONNS children */
static void _UTSetup(SSFPortTick_t hsTimeout)
{
    uint32_t i;
    SSFNetAddr_t local;

    _UTLisInit(&_utLis);
    memset(&_utLs, 0, sizeof(_utLs));
    SSFTLSDListenerInit(&_utLs, &_utLis.listener, hsTimeout);
    for (i = 0; i < UT_TLSD_CONNS; i++)
    {
        _UTSockInit(&_utSock[i]);
        memset(&_utConn[i], 0, sizeof(_utConn[i]));
        SSFTLSDConnInit(&_utConn[i], &_utSock[i].transport);
        SSF_ASSERT(SSFTLSDConnGetState(&_utConn[i]) == SSF_TLSD_CONN_IDLE);
    }
    memset(&local, 0, sizeof(local));
    SSF_ASSERT(_utLs.listener.listen(&_utLs.listener, &local, 4u));
    SSF_ASSERT(local.port == 4433u);
    SSF_ASSERT(_utLis.isListening);
}

/* Closes every child and releases the listener */
static void _UTTeardown(void)
{
    uint32_t i;

    for (i = 0; i < UT_TLSD_CONNS; i++) SSFTLSDConnDeInit(&_utConn[i]);
    SSFTLSDListenerDeInit(&_utLs);
    SSF_ASSERT(_utLis.isListening == false);
}

/* Accepts one pending connection into child i */
static void _UTAccept(uint32_t i)
{
    SSFNetAddr_t peer;

    _utLis.pending++;
    memset(&peer, 0, sizeof(peer));
    SSF_ASSERT(_utLs.listener.accept(&_utLs.listener, &_utConn[i].transport, &peer) ==
               SSF_NET_IO_SUCCESS);
    SSF_ASSERT((peer.ip[0] == 10u) && (peer.ip[3] == 7u) && (peer.port == 50000u));
    SSF_ASSERT(_utSock[i].isOpen);
    SSF_ASSERT(SSFTLSDConnGetState(&_utConn[i]) == SSF_TLSD_CONN_WAIT_PERMIT);
}

/* Returns true if the child's inner transport has sent exactly the given bytes */
static bool _UTSent(uint32_t i, const uint8_t *a, size_t aLen, const uint8_t *bOpt, size_t bLen)
{
    if (_utSock[i].txLen != (aLen + bLen)) return false;
    if (memcmp(_utSock[i].tx, a, aLen) != 0) return false;
    return (bOpt == NULL) || (memcmp(&_utSock[i].tx[aLen], bOpt, bLen) == 0);
}

/* --------------------------------------------------------------------------------------------- */
/* Interface checks: DBC, open, nothing pending, inner failure, listener close.                  */
/* --------------------------------------------------------------------------------------------- */
static void _SSFTLSDUnitTestInterface(void)
{
    SSFNetAddr_t local;
    uint8_t buf[4] = { 0 };
    size_t n = 99u;

    /* Init contracts */
    _UTLisInit(&_utLis);
    memset(&_utLs, 0, sizeof(_utLs));
    SSF_ASSERT_TEST(SSFTLSDListenerInit(NULL, &_utLis.listener, 1u));
    SSF_ASSERT_TEST(SSFTLSDListenerInit(&_utLs, NULL, 1u));
    SSF_ASSERT_TEST(SSFTLSDListenerInit(&_utLs, &_utLis.listener, 0u));
    _UTSockInit(&_utSock[0]);
    memset(&_utConn[0], 0, sizeof(_utConn[0]));
    SSF_ASSERT_TEST(SSFTLSDConnInit(NULL, &_utSock[0].transport));
    SSF_ASSERT_TEST(SSFTLSDConnInit(&_utConn[0], NULL));
    SSF_ASSERT_TEST(SSFTLSDConnGetState(&_utConn[0]));
    SSF_ASSERT_TEST(SSFTLSDListenerDeInit(&_utLs));

    _UTSetup(UT_TLSD_LONG);
    SSF_ASSERT_TEST(SSFTLSDListenerInit(&_utLs, &_utLis.listener, 1u));
    SSF_ASSERT_TEST(SSFTLSDConnInit(&_utConn[0], &_utSock[0].transport));
    SSFTLSDListenerSetTrace(&_utLs, NULL, NULL);

    /* Listening twice is refused by the inner listener */
    memset(&local, 0, sizeof(local));
    SSF_ASSERT(_utLs.listener.listen(&_utLs.listener, &local, 0) == false);

    /* A server child is never opened */
    SSF_ASSERT(_utConn[0].transport.open(&_utConn[0].transport, "h", 2u, 443u) == false);
    SSF_ASSERT(_utConn[0].transport.pollOpen(&_utConn[0].transport) == SSF_NET_IO_ERROR);

    /* An idle child does no I/O */
    SSF_ASSERT(_UTRecv(&_utConn[0]) == SSF_NET_IO_ERROR);
    SSF_ASSERT(_utConn[0].transport.send(&_utConn[0].transport, buf, sizeof(buf), &n) ==
               SSF_NET_IO_ERROR);
    SSF_ASSERT(n == 0);
    SSF_ASSERT(_utConn[0].transport.shutdown(&_utConn[0].transport) == SSF_NET_IO_ERROR);

    /* Nothing pending: WANT_READ, child unchanged */
    SSF_ASSERT(_utLs.listener.accept(&_utLs.listener, &_utConn[0].transport, NULL) ==
               SSF_NET_IO_WANT_READ);
    SSF_ASSERT(SSFTLSDConnGetState(&_utConn[0]) == SSF_TLSD_CONN_IDLE);
    SSF_ASSERT(_utLs.attached == 0);

    /* Inner failure: ERROR, child unchanged */
    _utLis.failNext = true;
    _utLis.pending = 1u;
    SSF_ASSERT(_utLs.listener.accept(&_utLs.listener, &_utConn[0].transport, NULL) ==
               SSF_NET_IO_ERROR);
    SSF_ASSERT(SSFTLSDConnGetState(&_utConn[0]) == SSF_TLSD_CONN_IDLE);
    SSF_ASSERT(_utLs.attached == 0);
    _utLis.pending = 0;

    /* Accepted: a child is accepted into only when idle, and the listener outlives it */
    _UTAccept(0);
    SSF_ASSERT(_utLs.attached == 1u);
    _utLis.pending = 1u;
    SSF_ASSERT_TEST(_utLs.listener.accept(&_utLs.listener, &_utConn[0].transport, NULL));
    _utLis.pending = 0;
    SSF_ASSERT_TEST(SSFTLSDListenerDeInit(&_utLs));

    /* listener close() stops the inner listener and leaves the child connected */
    _utLs.listener.close(&_utLs.listener);
    SSF_ASSERT(_utLis.isListening == false);
    SSF_ASSERT(_utLis.closeCount == 1u);
    SSF_ASSERT(_utSock[0].isOpen);
    SSF_ASSERT(SSFTLSDConnGetState(&_utConn[0]) == SSF_TLSD_CONN_WAIT_PERMIT);

    /* The child still has no application data path, and a waiting child sends no bytes */
    SSF_ASSERT(_utConn[0].transport.shutdown(&_utConn[0].transport) == SSF_NET_IO_ERROR);
    _UTTeardown();
    SSF_ASSERT(_utSock[0].closeCount == 1u);
}

/* --------------------------------------------------------------------------------------------- */
/* Permits: one per handshake, the rest wait; close mid-handshake gives the permit back.         */
/* --------------------------------------------------------------------------------------------- */
static void _SSFTLSDUnitTestPermits(void)
{
    uint32_t i;
    uint32_t w = SSF_TLSD_CONFIG_MAX_HANDSHAKES;
    uint8_t buf[4] = { 0 };
    size_t n = 99u;

    _UTSetup(UT_TLSD_LONG);
    for (i = 0; i < UT_TLSD_CONNS; i++) _UTAccept(i);
    SSF_ASSERT(_utLs.attached == UT_TLSD_CONNS);

    /* The first MAX_HANDSHAKES children take a permit and wait for their ClientHello */
    for (i = 0; i < w; i++)
    {
        SSF_ASSERT(_UTRecv(&_utConn[i]) == SSF_NET_IO_WANT_READ);
        SSF_ASSERT(SSFTLSDConnGetState(&_utConn[i]) == SSF_TLSD_CONN_HANDSHAKE);
    }

    /* The next waits without reading: its ClientHello stays in the inner transport */
    _UTQueueHandshake(&_utSock[w], SSF_TLS_HS_CLIENT_HELLO);
    SSF_ASSERT(_UTRecv(&_utConn[w]) == SSF_NET_IO_WANT_READ);
    SSF_ASSERT(SSFTLSDConnGetState(&_utConn[w]) == SSF_TLSD_CONN_WAIT_PERMIT);
    SSF_ASSERT(_utSock[w].rxPos == 0);
    SSF_ASSERT(_utConn[w].transport.send(&_utConn[w].transport, buf, sizeof(buf), &n) ==
               SSF_NET_IO_WANT_WRITE);
    SSF_ASSERT(n == 0);
    SSF_ASSERT(SSFTLSDConnGetState(&_utConn[w]) == SSF_TLSD_CONN_WAIT_PERMIT);

    /* A holder's send() drives its handshake too and takes no application bytes */
    n = 99u;
    SSF_ASSERT(_utConn[0].transport.send(&_utConn[0].transport, buf, sizeof(buf), &n) ==
               SSF_NET_IO_WANT_WRITE);
    SSF_ASSERT(n == 0);

    /* Closing a holder mid-handshake: user_canceled then close_notify, permit back */
    _utConn[0].transport.close(&_utConn[0].transport);
    SSF_ASSERT(SSFTLSDConnGetState(&_utConn[0]) == SSF_TLSD_CONN_IDLE);
    SSF_ASSERT(_utSock[0].isOpen == false);
    SSF_ASSERT(_UTSent(0, _utAlertUserCanceled, sizeof(_utAlertUserCanceled),
                       _utAlertCloseNotify, sizeof(_utAlertCloseNotify)));
    SSF_ASSERT(_utLs.attached == (UT_TLSD_CONNS - 1u));

    /* The waiting child now takes the free permit and reads its ClientHello */
    SSF_ASSERT(_UTRecv(&_utConn[w]) == SSF_NET_IO_ERROR);
    SSF_ASSERT(_utSock[w].rxPos == _utSock[w].rxLen);
    SSF_ASSERT(SSFTLSDConnGetState(&_utConn[w]) == SSF_TLSD_CONN_ERROR);

    /* The closed child may be accepted into again */
    _UTAccept(0);
    SSF_ASSERT(_UTRecv(&_utConn[0]) == SSF_NET_IO_WANT_READ);
    SSF_ASSERT(SSFTLSDConnGetState(&_utConn[0]) == SSF_TLSD_CONN_HANDSHAKE);
    _UTTeardown();
}

/* --------------------------------------------------------------------------------------------- */
/* Handshake timeout: noticed by the child's own call, and reaped by accept().                   */
/* --------------------------------------------------------------------------------------------- */
static void _SSFTLSDUnitTestTimeout(void)
{
    uint32_t w = SSF_TLSD_CONFIG_MAX_HANDSHAKES;
    SSFPortTick_t start;

    /* The child's own call */
    _UTSetup(1u);
    _UTAccept(0);
    start = SSFPortGetTick64();
    SSF_ASSERT(_UTRecv(&_utConn[0]) == SSF_NET_IO_WANT_READ);
    SSF_ASSERT(SSFTLSDConnGetState(&_utConn[0]) == SSF_TLSD_CONN_HANDSHAKE);
    _UTWaitPast(_utConn[0].hsDeadline);
    SSF_ASSERT(_utConn[0].hsDeadline > start);
    SSF_ASSERT(_UTRecv(&_utConn[0]) == SSF_NET_IO_ERROR);
    SSF_ASSERT(SSFTLSDConnGetState(&_utConn[0]) == SSF_TLSD_CONN_ERROR);
    SSF_ASSERT(_utSock[0].isOpen == false);
    SSF_ASSERT(_UTSent(0, _utAlertUserCanceled, sizeof(_utAlertUserCanceled),
                       _utAlertCloseNotify, sizeof(_utAlertCloseNotify)));
    SSF_ASSERT(_UTRecv(&_utConn[0]) == SSF_NET_IO_ERROR);
    _utConn[0].transport.close(&_utConn[0].transport);
    SSF_ASSERT(SSFTLSDConnGetState(&_utConn[0]) == SSF_TLSD_CONN_IDLE);
    SSF_ASSERT(_utSock[0].closeCount == 1u);
    SSF_ASSERT(_utLs.attached == 0);
    _UTTeardown();

    /* accept() reaps every expired holder, even one nobody polls, and frees its permit */
    _UTSetup(1u);
    w = SSF_TLSD_CONFIG_MAX_HANDSHAKES;
    for (start = 0; start <= w; start++) _UTAccept((uint32_t)start);
    for (start = 0; start < w; start++)
    {
        SSF_ASSERT(_UTRecv(&_utConn[start]) == SSF_NET_IO_WANT_READ);
    }
    SSF_ASSERT(_UTRecv(&_utConn[w]) == SSF_NET_IO_WANT_READ);
    SSF_ASSERT(SSFTLSDConnGetState(&_utConn[w]) == SSF_TLSD_CONN_WAIT_PERMIT);
    _UTWaitPast(_utConn[0].hsDeadline);
    SSF_ASSERT(_utLs.listener.accept(&_utLs.listener, &_utConn[w + 1u].transport, NULL) ==
               SSF_NET_IO_WANT_READ);
    for (start = 0; start < w; start++)
    {
        SSF_ASSERT(SSFTLSDConnGetState(&_utConn[start]) == SSF_TLSD_CONN_ERROR);
        SSF_ASSERT(_utSock[start].isOpen == false);
        SSF_ASSERT(_utLs.holder[start] == NULL);
    }
    /* A waiting child's time is the caller's to bound: it is not reaped */
    SSF_ASSERT(SSFTLSDConnGetState(&_utConn[w]) == SSF_TLSD_CONN_WAIT_PERMIT);
    SSF_ASSERT(_UTRecv(&_utConn[w]) == SSF_NET_IO_WANT_READ);
    SSF_ASSERT(SSFTLSDConnGetState(&_utConn[w]) == SSF_TLSD_CONN_HANDSHAKE);
    _UTTeardown();
}

/* --------------------------------------------------------------------------------------------- */
/* The first message: a ClientHello reaches the (not yet built) server flight; any other, or the */
/* peer closing, ends the handshake with its alert.                                              */
/* --------------------------------------------------------------------------------------------- */
static void _SSFTLSDUnitTestFirstMessage(void)
{
    uint8_t rec[UT_TLSD_HS_REC_SIZE];
    size_t i;

    /* ClientHello in pieces (part header, part message): WANT_READ until whole, then the */
    /* server flight, not built yet, fails with internal_error                             */
    _UTSetup(UT_TLSD_LONG);
    _UTAccept(0);
    _UTHandshakeRec(rec, SSF_TLS_HS_CLIENT_HELLO);
    for (i = 0; i < (sizeof(rec) - 1u); i += 4u)
    {
        _UTSockQueue(&_utSock[0], &rec[i], ((sizeof(rec) - 1u - i) < 4u) ?
                                           (sizeof(rec) - 1u - i) : 4u);
        SSF_ASSERT(_UTRecv(&_utConn[0]) == SSF_NET_IO_WANT_READ);
        SSF_ASSERT(_utSock[0].txLen == 0);
    }
    _UTSockQueue(&_utSock[0], &rec[sizeof(rec) - 1u], 1u);
    SSF_ASSERT(_UTRecv(&_utConn[0]) == SSF_NET_IO_ERROR);
    SSF_ASSERT(_UTSent(0, _utAlertInternal, sizeof(_utAlertInternal), NULL, 0));
    SSF_ASSERT(_utLs.holder[0] == NULL);
    _utConn[0].transport.close(&_utConn[0].transport);
    SSF_ASSERT(_utSock[0].closeCount == 1u);

    /* Another message first: unexpected_message */
    _UTAccept(0);
    _UTQueueHandshake(&_utSock[0], SSF_TLS_HS_SERVER_HELLO);
    SSF_ASSERT(_UTRecv(&_utConn[0]) == SSF_NET_IO_ERROR);
    SSF_ASSERT(_UTSent(0, _utAlertUnexpected, sizeof(_utAlertUnexpected), NULL, 0));
    _utConn[0].transport.close(&_utConn[0].transport);

    /* The peer closing mid-handshake: CLOSED, permit back */
    _UTAccept(0);
    _utSock[0].isPeerClosed = true;
    SSF_ASSERT(_UTRecv(&_utConn[0]) == SSF_NET_IO_CLOSED);
    SSF_ASSERT(SSFTLSDConnGetState(&_utConn[0]) == SSF_TLSD_CONN_ERROR);
    SSF_ASSERT(_utLs.holder[0] == NULL);
    _UTTeardown();
}

/* --------------------------------------------------------------------------------------------- */
/* Runs the ssftlsd unit tests.                                                                  */
/* --------------------------------------------------------------------------------------------- */
void SSFTLSDUnitTest(void)
{
    _SSFTLSDUnitTestInterface();
    _SSFTLSDUnitTestPermits();
    _SSFTLSDUnitTestTimeout();
    _SSFTLSDUnitTestFirstMessage();
}
#endif /* SSF_CONFIG_TLSD_UNIT_TEST */
