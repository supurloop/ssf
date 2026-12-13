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
#include "ssfpkey.h"

#if SSF_CONFIG_TLSD_UNIT_TEST == 1
#include "ssftlsc_ut_client.h"

/* --------------------------------------------------------------------------------------------- */
/* Fake inner transport: bytes queued in rx are received; bytes sent land in tx                  */
/* --------------------------------------------------------------------------------------------- */
typedef struct
{
    SSFNetTransport_t transport;
    bool isOpen;
    bool isPeerClosed;               /* recv() returns CLOSED once rx is drained */
    uint32_t closeCount;
    uint8_t rx[4096];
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
/* Wire values the module keeps private */
#define SSF_TLSD_UT_EXT_RSL (28u)
#define SSF_TLSD_UT_EXT_EARLY_DATA (42u)
#define SSF_TLSD_UT_ALERT_UNRECOGNIZED_NAME (112u)

#define UT_TLSD_CONNS (SSF_TLSD_CONFIG_MAX_HANDSHAKES + 2u)
#define UT_TLSD_LONG (60ull * SSF_TICKS_PER_SEC)

static SSFPKey_t _utKeyP256;
static const uint8_t *const _utChainP256[] = { _utClientP256Cert };
static const uint32_t _utChainP256Lens[] = { sizeof(_utClientP256Cert) };
static UTFakeListener_t _utLis;
static UTFakeSock_t _utSock[UT_TLSD_CONNS];
static SSFTLSDListener_t _utLs;
static SSFTLSDConn_t _utConn[UT_TLSD_CONNS];

/* A plaintext alert record as sent before any keys */
static const uint8_t _utAlertUserCanceled[] = { 0x15u, 0x03u, 0x03u, 0x00u, 0x02u, 0x01u, 0x5au };
static const uint8_t _utAlertCloseNotify[] = { 0x15u, 0x03u, 0x03u, 0x00u, 0x02u, 0x01u, 0x00u };
static const uint8_t _utAlertDecode[] = { 0x15u, 0x03u, 0x03u, 0x00u, 0x02u, 0x02u, 0x32u };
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
    SSF_ASSERT(SSFPKeyDecodeDER(_utClientP256Key, sizeof(_utClientP256Key), &_utKeyP256));
    SSF_ASSERT(SSFTLSDListenerSetCert(&_utLs, _utChainP256, _utChainP256Lens, 1u, &_utKeyP256));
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
/* The first message: a ClientHello is parsed once whole; any other, or the peer closing, ends   */
/* the handshake.                                                                                */
/* --------------------------------------------------------------------------------------------- */
static void _SSFTLSDUnitTestFirstMessage(void)
{
    uint8_t rec[UT_TLSD_HS_REC_SIZE];
    size_t i;

    /* ClientHello in pieces (part header, part message): WANT_READ until whole, then its */
    /* 4-byte body is too short: decode_error                                              */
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
    SSF_ASSERT(_UTSent(0, _utAlertDecode, sizeof(_utAlertDecode), NULL, 0));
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
/* ClientHello builder                                                                           */
/* --------------------------------------------------------------------------------------------- */
typedef struct
{
    uint8_t buf[2048];
    size_t len;
    size_t extStart;
} UTCH_t;

/* Leaves out the default extension named by each bit */
#define UT_CH_NO_VERSIONS (0x01u)
#define UT_CH_NO_GROUPS (0x02u)
#define UT_CH_NO_SHARE (0x04u)
#define UT_CH_NO_SIGS (0x08u)

static const uint8_t _utSuitesAll[] = { 0x13u, 0x02u, 0x13u, 0x01u, 0x13u, 0x03u, 0x13u, 0x04u };
static const uint8_t _utComp[] = { 0u };
static const uint8_t _utSid[32] = { 0x5au, 0x01u, 0x02u, 0x03u, 0x04u, 0x05u, 0x06u, 0x07u };

static void _UTW16(UTCH_t *ch, size_t v)
{
    SSF_ASSERT((ch->len + 2u) <= sizeof(ch->buf));
    ch->buf[ch->len++] = (uint8_t)(v >> 8);
    ch->buf[ch->len++] = (uint8_t)v;
}

static void _UTWBytes(UTCH_t *ch, const uint8_t *b, size_t n)
{
    SSF_ASSERT((ch->len + n) <= sizeof(ch->buf));
    if (n != 0u) memcpy(&ch->buf[ch->len], b, n);
    ch->len += n;
}

/* Starts a ClientHello up to its extensions */
static void _UTChStart(UTCH_t *ch, uint8_t sidLen, const uint8_t *suites, size_t suitesLen,
                       const uint8_t *comp, uint8_t compLen)
{
    static const uint8_t random[32] = { 0xaau };

    memset(ch, 0, sizeof(*ch));
    ch->buf[0] = SSF_TLS_HS_CLIENT_HELLO;
    ch->len = 4u;
    _UTW16(ch, 0x0303u);
    _UTWBytes(ch, random, sizeof(random));
    ch->buf[ch->len++] = sidLen;
    _UTWBytes(ch, _utSid, sidLen);
    _UTW16(ch, suitesLen);
    _UTWBytes(ch, suites, suitesLen);
    ch->buf[ch->len++] = compLen;
    _UTWBytes(ch, comp, compLen);
    _UTW16(ch, 0);
    ch->extStart = ch->len;
}

/* Appends one extension */
static void _UTChExt(UTCH_t *ch, uint16_t type, const uint8_t *data, size_t dataLen)
{
    _UTW16(ch, type);
    _UTW16(ch, dataLen);
    _UTWBytes(ch, data, dataLen);
}

/* Appends a list of 16-bit values as an extension (a vector with a 16-bit length) */
static void _UTChExtList(UTCH_t *ch, uint16_t type, const uint16_t *v, size_t count)
{
    size_t i;

    _UTW16(ch, type);
    _UTW16(ch, 2u + (2u * count));
    _UTW16(ch, 2u * count);
    for (i = 0; i < count; i++) _UTW16(ch, v[i]);
}

/* Appends a key_share of up to two shares; a share's bytes are its group's low byte */
static void _UTChShares(UTCH_t *ch, uint16_t g1, size_t len1, uint16_t g2, size_t len2)
{
    size_t total = ((g1 != 0u) ? (4u + len1) : 0u) + ((g2 != 0u) ? (4u + len2) : 0u);
    size_t i;

    _UTW16(ch, SSF_TLS_EXT_KEY_SHARE);
    _UTW16(ch, 2u + total);
    _UTW16(ch, total);
    if (g1 != 0u)
    {
        _UTW16(ch, g1);
        _UTW16(ch, len1);
        for (i = 0; i < len1; i++) ch->buf[ch->len++] = (uint8_t)g1;
    }
    if (g2 != 0u)
    {
        _UTW16(ch, g2);
        _UTW16(ch, len2);
        for (i = 0; i < len2; i++) ch->buf[ch->len++] = (uint8_t)g2;
    }
}

/* Starts the usual ClientHello: every suite, TLS 1.3, groups X25519MLKEM768, X25519 and      */
/* P-256, an X25519 share, ECDSA, RSA-PSS and Ed25519 schemes; omit leaves extensions out      */
static void _UTChDefault(UTCH_t *ch, uint8_t omit)
{
    static const uint16_t groups[] = { SSF_TLS_GROUP_X25519MLKEM768, SSF_TLS_GROUP_X25519,
                                       SSF_TLS_GROUP_SECP256R1 };
    static const uint16_t sigs[] = { SSF_TLS_SIG_ECDSA_SECP256R1_SHA256,
                                     SSF_TLS_SIG_ECDSA_SECP384R1_SHA384,
                                     SSF_TLS_SIG_RSA_PSS_RSAE_SHA256,
                                     SSF_TLS_SIG_RSA_PSS_RSAE_SHA384, SSF_TLS_SIG_ED25519 };
    static const uint8_t versions[] = { 4u, 0x03u, 0x04u, 0x03u, 0x03u };

    _UTChStart(ch, 32u, _utSuitesAll, sizeof(_utSuitesAll), _utComp, sizeof(_utComp));
    if ((omit & UT_CH_NO_VERSIONS) == 0u)
    {
        _UTChExt(ch, SSF_TLS_EXT_SUPPORTED_VERSIONS, versions, sizeof(versions));
    }
    if ((omit & UT_CH_NO_GROUPS) == 0u)
    {
        _UTChExtList(ch, SSF_TLS_EXT_SUPPORTED_GROUPS, groups, sizeof(groups) / sizeof(groups[0]));
    }
    if ((omit & UT_CH_NO_SHARE) == 0u) _UTChShares(ch, SSF_TLS_GROUP_X25519, 32u, 0, 0);
    if ((omit & UT_CH_NO_SIGS) == 0u)
    {
        _UTChExtList(ch, SSF_TLS_EXT_SIGNATURE_ALGS, sigs, sizeof(sigs) / sizeof(sigs[0]));
    }
}

/* Patches the lengths */
static void _UTChEnd(UTCH_t *ch)
{
    size_t extLen = ch->len - ch->extStart;
    size_t bodyLen = ch->len - 4u;

    ch->buf[ch->extStart - 2u] = (uint8_t)(extLen >> 8);
    ch->buf[ch->extStart - 1u] = (uint8_t)extLen;
    ch->buf[1] = (uint8_t)(bodyLen >> 16);
    ch->buf[2] = (uint8_t)(bodyLen >> 8);
    ch->buf[3] = (uint8_t)bodyLen;
}

/* Accepts child 0, sends it the ClientHello in one record with extraLen bytes after it, and    */
/* returns the fatal alert it answers with: internal_error once the ClientHello was accepted    */
static uint8_t _UTChRunExtra(UTCH_t *ch, size_t extraLen)
{
    uint8_t hdr[5] = { 0x16u, 0x03u, 0x01u, 0u, 0u };
    static const uint8_t extra[4] = { SSF_TLS_HS_FINISHED, 0u, 0u, 0u };

    SSF_ASSERT(extraLen <= sizeof(extra));
    _UTChEnd(ch);
    _UTAccept(0);
    hdr[3] = (uint8_t)((ch->len + extraLen) >> 8);
    hdr[4] = (uint8_t)(ch->len + extraLen);
    _UTSockQueue(&_utSock[0], hdr, sizeof(hdr));
    _UTSockQueue(&_utSock[0], ch->buf, ch->len);
    _UTSockQueue(&_utSock[0], extra, extraLen);
    SSF_ASSERT(_UTRecv(&_utConn[0]) == SSF_NET_IO_ERROR);
    SSF_ASSERT(SSFTLSDConnGetState(&_utConn[0]) == SSF_TLSD_CONN_ERROR);
    SSF_ASSERT(_utSock[0].txLen == 7u);
    SSF_ASSERT(_utSock[0].tx[5] == 2u);
    return _utSock[0].tx[6];
}

/* As _UTChRunExtra() with nothing after the ClientHello */
static uint8_t _UTChRun(UTCH_t *ch)
{
    return _UTChRunExtra(ch, 0);
}

/* Closes child 0 after a run */
static void _UTChDone(void)
{
    _utConn[0].transport.close(&_utConn[0].transport);
}

/* The SNI check: refuses "nope.example", records the name it saw */
static char _utSniSeen[256];
static uint32_t _utSniCalls;
static bool _UTSniCheck(const char *nameStr, void *ctxOpt)
{
    SSF_ASSERT(ctxOpt == &_utSniCalls);
    _utSniCalls++;
    SSF_ASSERT(strlen(nameStr) < sizeof(_utSniSeen));
    strcpy(_utSniSeen, nameStr);
    return (strcmp(nameStr, "nope.example") != 0);
}

/* Appends a server_name extension holding one host_name, or two if twice */
static void _UTChSni(UTCH_t *ch, const char *nameStr, bool isTwice)
{
    size_t n = strlen(nameStr);
    size_t one = 3u + n;
    size_t list = isTwice ? (2u * one) : one;
    uint8_t k;

    _UTW16(ch, SSF_TLS_EXT_SERVER_NAME);
    _UTW16(ch, 2u + list);
    _UTW16(ch, list);
    for (k = 0; k < (isTwice ? 2u : 1u); k++)
    {
        ch->buf[ch->len++] = 0u;
        _UTW16(ch, n);
        _UTWBytes(ch, (const uint8_t *)nameStr, n);
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Listener configuration: certificate and key, ALPN, server_name check.                         */
/* --------------------------------------------------------------------------------------------- */
static void _SSFTLSDUnitTestSetters(void)
{
    static const uint8_t *const otherChain[] = { _utClientOtherCert };
    static const uint32_t otherLens[] = { sizeof(_utClientOtherCert) };
    static const uint8_t *const nullChain[] = { NULL };
    static const uint32_t zeroLens[] = { 0 };
    static const uint8_t *const edChain[] = { _utClientEd25519Cert };
    static const uint32_t edLens[] = { sizeof(_utClientEd25519Cert) };
    static const uint8_t *const rsaChain[] = { _utClientRSA2048Cert };
    static const uint32_t rsaLens[] = { sizeof(_utClientRSA2048Cert) };
    static const char *const protos[] = { "http/1.1", "mqtt" };
    static const char *const emptyProto[] = { "" };
    static char longProto[257];
    const char *longProtos[1];
    SSFPKey_t kEd;
    SSFPKey_t kRsa;
    SSFNetAddr_t local;

    /* No certificate: listen() refuses */
    _UTLisInit(&_utLis);
    memset(&_utLs, 0, sizeof(_utLs));
    SSFTLSDListenerInit(&_utLs, &_utLis.listener, UT_TLSD_LONG);
    memset(&local, 0, sizeof(local));
    SSF_ASSERT(_utLs.listener.listen(&_utLs.listener, &local, 0) == false);
    SSF_ASSERT(_utLis.isListening == false);

    /* Certificate and key: each part present, the key signable here and the leaf's */
    SSF_ASSERT(SSFPKeyDecodeDER(_utClientP256Key, sizeof(_utClientP256Key), &_utKeyP256));
    SSF_ASSERT(SSFTLSDListenerSetCert(&_utLs, NULL, _utChainP256Lens, 1u, &_utKeyP256) == false);
    SSF_ASSERT(SSFTLSDListenerSetCert(&_utLs, _utChainP256, NULL, 1u, &_utKeyP256) == false);
    SSF_ASSERT(SSFTLSDListenerSetCert(&_utLs, _utChainP256, _utChainP256Lens, 0, &_utKeyP256) ==
               false);
    SSF_ASSERT(SSFTLSDListenerSetCert(&_utLs, _utChainP256, _utChainP256Lens, 1u, NULL) == false);
    SSF_ASSERT(SSFTLSDListenerSetCert(&_utLs, nullChain, _utChainP256Lens, 1u, &_utKeyP256) ==
               false);
    SSF_ASSERT(SSFTLSDListenerSetCert(&_utLs, _utChainP256, zeroLens, 1u, &_utKeyP256) == false);
    SSF_ASSERT(SSFTLSDListenerSetCert(&_utLs, otherChain, otherLens, 1u, &_utKeyP256) == false);
    SSF_ASSERT(SSFPKeyDecodeDER(_utClientEd25519Key, sizeof(_utClientEd25519Key), &kEd));
    SSF_ASSERT(SSFTLSDListenerSetCert(&_utLs, _utChainP256, _utChainP256Lens, 1u, &kEd) == false);
    SSF_ASSERT(SSFTLSDListenerSetCert(&_utLs, edChain, edLens, 1u, &kEd));
    SSF_ASSERT(SSFPKeyDecodeDER(_utClientRSA2048Key, sizeof(_utClientRSA2048Key), &kRsa));
    SSF_ASSERT(SSFTLSDListenerSetCert(&_utLs, rsaChain, rsaLens, 1u, &kRsa) ==
               ((SSF_RSA_CONFIG_ENABLE_PSS == 1) ? true : false));
    SSF_ASSERT(SSFTLSDListenerSetCert(&_utLs, NULL, NULL, 0, NULL));
    SSF_ASSERT(_utLs.listener.listen(&_utLs.listener, &local, 0) == false);
    SSF_ASSERT(SSFTLSDListenerSetCert(&_utLs, _utChainP256, _utChainP256Lens, 1u, &_utKeyP256));
    SSF_ASSERT(_utLs.listener.listen(&_utLs.listener, &local, 0));

    /* ALPN: one or more names of 1..255 bytes */
    SSF_ASSERT(SSFTLSDListenerSetALPN(&_utLs, NULL, 0));
    SSF_ASSERT(SSFTLSDListenerSetALPN(&_utLs, NULL, 1u) == false);
    SSF_ASSERT(SSFTLSDListenerSetALPN(&_utLs, protos, 0) == false);
    SSF_ASSERT(SSFTLSDListenerSetALPN(&_utLs, emptyProto, 1u) == false);
    memset(longProto, 'a', sizeof(longProto) - 1u);
    longProtos[0] = longProto;
    SSF_ASSERT(SSFTLSDListenerSetALPN(&_utLs, longProtos, 1u) == false);
    longProto[255] = '\0';
    SSF_ASSERT(SSFTLSDListenerSetALPN(&_utLs, longProtos, 1u));
    SSF_ASSERT(SSFTLSDListenerSetALPN(&_utLs, protos, 2u));
    SSFTLSDListenerSetSNICheck(&_utLs, _UTSniCheck, &_utSniCalls);
    SSFTLSDListenerSetSNICheck(&_utLs, NULL, NULL);

    /* No configuration changes while a handshake runs */
    _UTSockInit(&_utSock[0]);
    memset(&_utConn[0], 0, sizeof(_utConn[0]));
    SSFTLSDConnInit(&_utConn[0], &_utSock[0].transport);
    _UTAccept(0);
    SSF_ASSERT(_UTRecv(&_utConn[0]) == SSF_NET_IO_WANT_READ);
    SSF_ASSERT_TEST(SSFTLSDListenerSetCert(&_utLs, NULL, NULL, 0, NULL));
    SSF_ASSERT_TEST(SSFTLSDListenerSetALPN(&_utLs, NULL, 0));
    SSF_ASSERT_TEST(SSFTLSDListenerSetSNICheck(&_utLs, NULL, NULL));
    SSFTLSDConnDeInit(&_utConn[0]);
    SSF_ASSERT(SSFTLSDListenerSetALPN(&_utLs, NULL, 0));
    SSFTLSDListenerDeInit(&_utLs);
}

/* --------------------------------------------------------------------------------------------- */
/* ClientHello structure: each malformation and its alert.                                       */
/* --------------------------------------------------------------------------------------------- */
static void _SSFTLSDUnitTestCHStructure(void)
{
    static const uint8_t comp2[] = { 0u, 1u };
    static const uint8_t comp1[] = { 1u };
    static const uint8_t noVersion13[] = { 2u, 0x03u, 0x03u };
    static const uint8_t oddVersions[] = { 3u, 0x03u, 0x04u, 0x03u };
    static const uint8_t empty[] = { 0u };
    static const uint8_t pskModes[] = { 1u, 1u };
    static const uint8_t psk[] = { 0u, 0u };
    UTCH_t ch;
    uint8_t i;

    _UTSetup(UT_TLSD_LONG);

    /* The usual ClientHello is accepted; legacy_session_id kept for the echo */
    _UTChDefault(&ch, 0);
    SSF_ASSERT(_UTChRun(&ch) == SSF_TLS_ALERT_INTERNAL_ERROR);
    SSF_ASSERT(_utConn[0].sessionIdLen == 32u);
    SSF_ASSERT(memcmp(_utConn[0].sessionId, _utSid, 32u) == 0);
    SSF_ASSERT(_utConn[0].alpnIndex == SSF_TLSD_ALPN_NONE);
    SSF_ASSERT(_utConn[0].isEarlyData == false);
    _UTChDone();

    /* An empty legacy_session_id */
    _UTChStart(&ch, 0, _utSuitesAll, sizeof(_utSuitesAll), _utComp, sizeof(_utComp));
    ch.len = ch.extStart;
    {
        UTCH_t full;

        _UTChDefault(&full, 0);
        _UTWBytes(&ch, &full.buf[full.extStart], full.len - full.extStart);
    }
    SSF_ASSERT(_UTChRun(&ch) == SSF_TLS_ALERT_INTERNAL_ERROR);
    SSF_ASSERT(_utConn[0].sessionIdLen == 0);
    _UTChDone();

    /* A body cut anywhere before its end is a decode_error */
    _UTChDefault(&ch, 0);
    _UTChEnd(&ch);
    for (i = 4u; i < 80u; i += 7u)
    {
        UTCH_t cut = ch;

        cut.len = i;
        cut.extStart = (i >= ch.extStart) ? ch.extStart : 0;
        cut.buf[1] = 0;
        cut.buf[2] = 0;
        cut.buf[3] = (uint8_t)(i - 4u);
        {
            uint8_t hdr[5] = { 0x16u, 0x03u, 0x01u, 0u, 0u };

            _UTAccept(0);
            hdr[4] = (uint8_t)cut.len;
            _UTSockQueue(&_utSock[0], hdr, sizeof(hdr));
            _UTSockQueue(&_utSock[0], cut.buf, cut.len);
            SSF_ASSERT(_UTRecv(&_utConn[0]) == SSF_NET_IO_ERROR);
            SSF_ASSERT(_utSock[0].tx[6] == SSF_TLS_ALERT_DECODE_ERROR);
            _UTChDone();
        }
    }

    /* legacy_session_id longer than 32 */
    _UTChDefault(&ch, 0);
    ch.buf[4u + 2u + 32u] = 33u;
    SSF_ASSERT(_UTChRun(&ch) == SSF_TLS_ALERT_DECODE_ERROR);
    _UTChDone();

    /* Compression other than the one null method */
    _UTChStart(&ch, 0, _utSuitesAll, sizeof(_utSuitesAll), comp2, sizeof(comp2));
    SSF_ASSERT(_UTChRun(&ch) == SSF_TLS_ALERT_ILLEGAL_PARAMETER);
    _UTChDone();
    _UTChStart(&ch, 0, _utSuitesAll, sizeof(_utSuitesAll), comp1, sizeof(comp1));
    SSF_ASSERT(_UTChRun(&ch) == SSF_TLS_ALERT_ILLEGAL_PARAMETER);
    _UTChDone();

    /* No extensions at all: a TLS 1.2 or earlier client */
    _UTChStart(&ch, 0, _utSuitesAll, sizeof(_utSuitesAll), _utComp, sizeof(_utComp));
    ch.len -= 2u;
    ch.extStart = ch.len;
    ch.buf[1] = 0;
    ch.buf[2] = 0;
    ch.buf[3] = (uint8_t)(ch.len - 4u);
    {
        uint8_t hdr[5] = { 0x16u, 0x03u, 0x01u, 0u, 0u };

        _UTAccept(0);
        hdr[4] = (uint8_t)ch.len;
        _UTSockQueue(&_utSock[0], hdr, sizeof(hdr));
        _UTSockQueue(&_utSock[0], ch.buf, ch.len);
        SSF_ASSERT(_UTRecv(&_utConn[0]) == SSF_NET_IO_ERROR);
        SSF_ASSERT(_utSock[0].tx[6] == SSF_TLS_ALERT_PROTOCOL_VERSION);
        _UTChDone();
    }

    /* supported_versions: missing, without TLS 1.3, malformed */
    _UTChDefault(&ch, UT_CH_NO_VERSIONS);
    SSF_ASSERT(_UTChRun(&ch) == SSF_TLS_ALERT_PROTOCOL_VERSION);
    _UTChDone();
    _UTChDefault(&ch, UT_CH_NO_VERSIONS);
    _UTChExt(&ch, SSF_TLS_EXT_SUPPORTED_VERSIONS, noVersion13, sizeof(noVersion13));
    SSF_ASSERT(_UTChRun(&ch) == SSF_TLS_ALERT_PROTOCOL_VERSION);
    _UTChDone();
    _UTChDefault(&ch, UT_CH_NO_VERSIONS);
    _UTChExt(&ch, SSF_TLS_EXT_SUPPORTED_VERSIONS, oddVersions, sizeof(oddVersions));
    SSF_ASSERT(_UTChRun(&ch) == SSF_TLS_ALERT_DECODE_ERROR);
    _UTChDone();

    /* A duplicate extension; pre_shared_key not last; pre_shared_key last is ignored */
    _UTChDefault(&ch, 0);
    _UTChExt(&ch, SSF_TLSD_UT_EXT_EARLY_DATA, NULL, 0);
    _UTChExt(&ch, SSF_TLSD_UT_EXT_EARLY_DATA, NULL, 0);
    SSF_ASSERT(_UTChRun(&ch) == SSF_TLS_ALERT_ILLEGAL_PARAMETER);
    _UTChDone();
    _UTChDefault(&ch, 0);
    _UTChExt(&ch, SSF_TLS_EXT_PRE_SHARED_KEY, psk, sizeof(psk));
    _UTChExt(&ch, SSF_TLS_EXT_PSK_KEY_EXCHANGE, pskModes, sizeof(pskModes));
    SSF_ASSERT(_UTChRun(&ch) == SSF_TLS_ALERT_ILLEGAL_PARAMETER);
    _UTChDone();
    _UTChDefault(&ch, 0);
    _UTChExt(&ch, SSF_TLS_EXT_PSK_KEY_EXCHANGE, pskModes, sizeof(pskModes));
    _UTChExt(&ch, SSF_TLS_EXT_PRE_SHARED_KEY, psk, sizeof(psk));
    SSF_ASSERT(_UTChRun(&ch) == SSF_TLS_ALERT_INTERNAL_ERROR);
    _UTChDone();

    /* An unknown extension is ignored; early_data is noted */
    _UTChDefault(&ch, 0);
    _UTChExt(&ch, 0xfafau, empty, sizeof(empty));
    _UTChExt(&ch, SSF_TLSD_UT_EXT_EARLY_DATA, NULL, 0);
    SSF_ASSERT(_UTChRun(&ch) == SSF_TLS_ALERT_INTERNAL_ERROR);
    SSF_ASSERT(_utConn[0].isEarlyData);
    _UTChDone();
    _UTChDefault(&ch, 0);
    _UTChExt(&ch, SSF_TLSD_UT_EXT_EARLY_DATA, empty, sizeof(empty));
    SSF_ASSERT(_UTChRun(&ch) == SSF_TLS_ALERT_DECODE_ERROR);
    _UTChDone();

    /* An extension longer than the list */
    _UTChDefault(&ch, 0);
    _UTChExt(&ch, 0xfafau, empty, sizeof(empty));
    ch.buf[ch.len - 2u] = 9u;
    SSF_ASSERT(_UTChRun(&ch) == SSF_TLS_ALERT_DECODE_ERROR);
    _UTChDone();

    /* The ClientHello must end its record: the keys change after it */
    _UTChDefault(&ch, 0);
    SSF_ASSERT(_UTChRunExtra(&ch, 4u) == SSF_TLS_ALERT_UNEXPECTED_MSG);
    _UTChDone();

    /* record_size_limit: kept, capped at 2^14 + 1, never under 64, exactly 2 bytes */
    {
        uint8_t rsl[3] = { 0u, 100u, 0u };

        _UTChDefault(&ch, 0);
        _UTChExt(&ch, SSF_TLSD_UT_EXT_RSL, rsl, 2u);
        SSF_ASSERT(_UTChRun(&ch) == SSF_TLS_ALERT_INTERNAL_ERROR);
        SSF_ASSERT(_utConn[0].rec.peerRecordLimit == 100u);
        _UTChDone();
        rsl[0] = 0x80u;
        _UTChDefault(&ch, 0);
        _UTChExt(&ch, SSF_TLSD_UT_EXT_RSL, rsl, 2u);
        SSF_ASSERT(_UTChRun(&ch) == SSF_TLS_ALERT_INTERNAL_ERROR);
        SSF_ASSERT(_utConn[0].rec.peerRecordLimit == 16385u);
        _UTChDone();
        rsl[0] = 0;
        rsl[1] = 63u;
        _UTChDefault(&ch, 0);
        _UTChExt(&ch, SSF_TLSD_UT_EXT_RSL, rsl, 2u);
        SSF_ASSERT(_UTChRun(&ch) == SSF_TLS_ALERT_ILLEGAL_PARAMETER);
        _UTChDone();
        _UTChDefault(&ch, 0);
        _UTChExt(&ch, SSF_TLSD_UT_EXT_RSL, rsl, 3u);
        SSF_ASSERT(_UTChRun(&ch) == SSF_TLS_ALERT_DECODE_ERROR);
        _UTChDone();
    }
    _UTTeardown();
}

/* --------------------------------------------------------------------------------------------- */
/* ClientHello choices: suite, group and share, signature scheme; each refusal and its alert.    */
/* --------------------------------------------------------------------------------------------- */
static void _SSFTLSDUnitTestCHChoices(void)
{
    static const uint8_t suitesAes256Chacha[] = { 0x13u, 0x02u, 0x13u, 0x03u };
    static const uint8_t suitesAes256[] = { 0x13u, 0x02u };
    static const uint8_t suitesCcm8[] = { 0x13u, 0x05u };
    static const uint8_t suitesOdd[] = { 0x13u, 0x02u, 0x13u };
    static const uint16_t groupsX25519[] = { SSF_TLS_GROUP_X25519 };
    static const uint16_t groupsX25519P256[] = { SSF_TLS_GROUP_X25519, SSF_TLS_GROUP_SECP256R1 };
    static const uint16_t groups521[] = { 0x0019u };
    static const uint16_t sigsPkcs1[] = { SSF_TLS_SIG_RSA_PKCS1_SHA256 };
    static const uint16_t sigsEd[] = { SSF_TLS_SIG_ED25519 };
    static const uint16_t sigsPss384[] = { SSF_TLS_SIG_RSA_PSS_RSAE_SHA384 };
    static const uint8_t *const edChain[] = { _utClientEd25519Cert };
    static const uint32_t edLens[] = { sizeof(_utClientEd25519Cert) };
    static const uint8_t *const rsaChain[] = { _utClientRSA2048Cert };
    static const uint32_t rsaLens[] = { sizeof(_utClientRSA2048Cert) };
    SSFPKey_t kEd;
    SSFPKey_t kRsa;
    UTCH_t ch;

    _UTSetup(UT_TLSD_LONG);

    /* Suites: the server's order, not the client's; none in common; malformed */
    _UTChDefault(&ch, 0);
    SSF_ASSERT(_UTChRun(&ch) == SSF_TLS_ALERT_INTERNAL_ERROR);
    SSF_ASSERT(_utConn[0].rec.cipherSuite == SSF_TLS_CS_CHACHA20_POLY1305_SHA256);
    SSF_ASSERT(_utConn[0].scheme == SSF_TLS_SIG_ECDSA_SECP256R1_SHA256);
    _UTChDone();
    _UTChStart(&ch, 0, suitesAes256Chacha, sizeof(suitesAes256Chacha), _utComp, sizeof(_utComp));
    {
        UTCH_t full;

        _UTChDefault(&full, 0);
        _UTWBytes(&ch, &full.buf[full.extStart], full.len - full.extStart);
    }
    SSF_ASSERT(_UTChRun(&ch) == SSF_TLS_ALERT_INTERNAL_ERROR);
    SSF_ASSERT(_utConn[0].rec.cipherSuite == SSF_TLS_CS_CHACHA20_POLY1305_SHA256);
    _UTChDone();
    _UTChStart(&ch, 0, suitesAes256, sizeof(suitesAes256), _utComp, sizeof(_utComp));
    {
        UTCH_t full;

        _UTChDefault(&full, 0);
        _UTWBytes(&ch, &full.buf[full.extStart], full.len - full.extStart);
    }
    SSF_ASSERT(_UTChRun(&ch) == SSF_TLS_ALERT_INTERNAL_ERROR);
    SSF_ASSERT(_utConn[0].rec.cipherSuite == SSF_TLS_CS_AES_256_GCM_SHA384);
    _UTChDone();
    _UTChStart(&ch, 0, suitesCcm8, sizeof(suitesCcm8), _utComp, sizeof(_utComp));
    {
        UTCH_t full;

        _UTChDefault(&full, 0);
        _UTWBytes(&ch, &full.buf[full.extStart], full.len - full.extStart);
    }
    SSF_ASSERT(_UTChRun(&ch) == SSF_TLS_ALERT_HANDSHAKE_FAILURE);
    _UTChDone();
    _UTChStart(&ch, 0, suitesOdd, sizeof(suitesOdd), _utComp, sizeof(_utComp));
    SSF_ASSERT(_UTChRun(&ch) == SSF_TLS_ALERT_DECODE_ERROR);
    _UTChDone();

    /* Groups: a listed hybrid without a share asks for a retry when HRR_FOR_PQ is 1 */
    _UTChDefault(&ch, 0);
    SSF_ASSERT(_UTChRun(&ch) == SSF_TLS_ALERT_INTERNAL_ERROR);
#if (SSF_TLSD_CONFIG_HRR_FOR_PQ == 1) && (SSF_MLKEM_CONFIG_ENABLE_768 == 1)
    SSF_ASSERT(_utConn[0].group == SSF_TLS_GROUP_X25519MLKEM768);
    SSF_ASSERT(_utConn[0].isHrr);
#else
    SSF_ASSERT(_utConn[0].group == SSF_TLS_GROUP_X25519);
    SSF_ASSERT(_utConn[0].isHrr == false);
    SSF_ASSERT(_utConn[0].clientShareLen == 32u);
#endif
    _UTChDone();
#if SSF_MLKEM_CONFIG_ENABLE_768 == 1
    /* The hybrid share is used, with any classical share beside it */
    _UTChDefault(&ch, UT_CH_NO_SHARE);
    _UTChShares(&ch, SSF_TLS_GROUP_X25519MLKEM768, SSF_MLKEM_768_EK_SIZE + 32u,
                SSF_TLS_GROUP_X25519, 32u);
    SSF_ASSERT(_UTChRun(&ch) == SSF_TLS_ALERT_INTERNAL_ERROR);
    SSF_ASSERT(_utConn[0].group == SSF_TLS_GROUP_X25519MLKEM768);
    SSF_ASSERT(_utConn[0].isHrr == false);
    SSF_ASSERT(_utConn[0].clientShareLen == (SSF_MLKEM_768_EK_SIZE + 32u));
    SSF_ASSERT(_utConn[0].clientShare[0] == (uint8_t)SSF_TLS_GROUP_X25519MLKEM768);
    _UTChDone();
    /* A hybrid share of the wrong size */
    _UTChDefault(&ch, UT_CH_NO_SHARE);
    _UTChShares(&ch, SSF_TLS_GROUP_X25519MLKEM768, SSF_MLKEM_768_EK_SIZE + 31u, 0, 0);
    SSF_ASSERT(_UTChRun(&ch) == SSF_TLS_ALERT_ILLEGAL_PARAMETER);
    _UTChDone();
#endif
#if SSF_EC_CONFIG_ENABLE_P256 == 1
    /* A usable share beats the server's order: P-256 shared, X25519 listed without a share */
    _UTChDefault(&ch, UT_CH_NO_GROUPS | UT_CH_NO_SHARE);
    _UTChExtList(&ch, SSF_TLS_EXT_SUPPORTED_GROUPS, groupsX25519P256, 2u);
    _UTChShares(&ch, SSF_TLS_GROUP_SECP256R1, 65u, 0, 0);
    SSF_ASSERT(_UTChRun(&ch) == SSF_TLS_ALERT_INTERNAL_ERROR);
    SSF_ASSERT(_utConn[0].group == SSF_TLS_GROUP_SECP256R1);
    SSF_ASSERT(_utConn[0].isHrr == false);
    SSF_ASSERT(_utConn[0].clientShareLen == 65u);
    _UTChDone();
#endif
    /* No share at all: a retry for the server's first listed group */
    _UTChDefault(&ch, UT_CH_NO_GROUPS | UT_CH_NO_SHARE);
    _UTChExtList(&ch, SSF_TLS_EXT_SUPPORTED_GROUPS, groupsX25519, 1u);
    _UTChShares(&ch, 0, 0, 0, 0);
    SSF_ASSERT(_UTChRun(&ch) == SSF_TLS_ALERT_INTERNAL_ERROR);
    SSF_ASSERT(_utConn[0].group == SSF_TLS_GROUP_X25519);
    SSF_ASSERT(_utConn[0].isHrr);
    _UTChDone();
    /* No group in common */
    _UTChDefault(&ch, UT_CH_NO_GROUPS | UT_CH_NO_SHARE);
    _UTChExtList(&ch, SSF_TLS_EXT_SUPPORTED_GROUPS, groups521, 1u);
    _UTChShares(&ch, 0x0019u, 133u, 0, 0);
    SSF_ASSERT(_UTChRun(&ch) == SSF_TLS_ALERT_HANDSHAKE_FAILURE);
    _UTChDone();
    /* Shares: for an unlisted group, two for one group, wrong size, empty key */
    _UTChDefault(&ch, UT_CH_NO_GROUPS | UT_CH_NO_SHARE);
    _UTChExtList(&ch, SSF_TLS_EXT_SUPPORTED_GROUPS, groupsX25519, 1u);
    _UTChShares(&ch, SSF_TLS_GROUP_X25519, 32u, SSF_TLS_GROUP_SECP256R1, 65u);
    SSF_ASSERT(_UTChRun(&ch) == SSF_TLS_ALERT_ILLEGAL_PARAMETER);
    _UTChDone();
    _UTChDefault(&ch, UT_CH_NO_SHARE);
    _UTChShares(&ch, SSF_TLS_GROUP_X25519, 32u, SSF_TLS_GROUP_X25519, 32u);
    SSF_ASSERT(_UTChRun(&ch) == SSF_TLS_ALERT_ILLEGAL_PARAMETER);
    _UTChDone();
    _UTChDefault(&ch, UT_CH_NO_GROUPS | UT_CH_NO_SHARE);
    _UTChExtList(&ch, SSF_TLS_EXT_SUPPORTED_GROUPS, groupsX25519, 1u);
    _UTChShares(&ch, SSF_TLS_GROUP_X25519, 31u, 0, 0);
    SSF_ASSERT(_UTChRun(&ch) == SSF_TLS_ALERT_ILLEGAL_PARAMETER);
    _UTChDone();
    _UTChDefault(&ch, UT_CH_NO_SHARE);
    _UTChShares(&ch, SSF_TLS_GROUP_X25519, 0, 0, 0);
    SSF_ASSERT(_UTChRun(&ch) == SSF_TLS_ALERT_DECODE_ERROR);
    _UTChDone();
    /* supported_groups or key_share missing */
    _UTChDefault(&ch, UT_CH_NO_GROUPS);
    SSF_ASSERT(_UTChRun(&ch) == SSF_TLS_ALERT_MISSING_EXTENSION);
    _UTChDone();
    _UTChDefault(&ch, UT_CH_NO_SHARE);
    SSF_ASSERT(_UTChRun(&ch) == SSF_TLS_ALERT_MISSING_EXTENSION);
    _UTChDone();

    /* Schemes: missing, none for the key, then Ed25519 and RSA certificates */
    _UTChDefault(&ch, UT_CH_NO_SIGS);
    SSF_ASSERT(_UTChRun(&ch) == SSF_TLS_ALERT_MISSING_EXTENSION);
    _UTChDone();
    _UTChDefault(&ch, UT_CH_NO_SIGS);
    _UTChExtList(&ch, SSF_TLS_EXT_SIGNATURE_ALGS, sigsPkcs1, 1u);
    SSF_ASSERT(_UTChRun(&ch) == SSF_TLS_ALERT_HANDSHAKE_FAILURE);
    _UTChDone();
    SSF_ASSERT(SSFPKeyDecodeDER(_utClientEd25519Key, sizeof(_utClientEd25519Key), &kEd));
    SSF_ASSERT(SSFTLSDListenerSetCert(&_utLs, edChain, edLens, 1u, &kEd));
    _UTChDefault(&ch, 0);
    SSF_ASSERT(_UTChRun(&ch) == SSF_TLS_ALERT_INTERNAL_ERROR);
    SSF_ASSERT(_utConn[0].scheme == SSF_TLS_SIG_ED25519);
    _UTChDone();
    _UTChDefault(&ch, UT_CH_NO_SIGS);
    _UTChExtList(&ch, SSF_TLS_EXT_SIGNATURE_ALGS, sigsPkcs1, 1u);
    SSF_ASSERT(_UTChRun(&ch) == SSF_TLS_ALERT_HANDSHAKE_FAILURE);
    _UTChDone();
#if (SSF_RSA_ANY_ENABLED == 1) && (SSF_RSA_CONFIG_ENABLE_PSS == 1)
    SSF_ASSERT(SSFPKeyDecodeDER(_utClientRSA2048Key, sizeof(_utClientRSA2048Key), &kRsa));
    SSF_ASSERT(SSFTLSDListenerSetCert(&_utLs, rsaChain, rsaLens, 1u, &kRsa));
    _UTChDefault(&ch, 0);
    SSF_ASSERT(_UTChRun(&ch) == SSF_TLS_ALERT_INTERNAL_ERROR);
    SSF_ASSERT(_utConn[0].scheme == SSF_TLS_SIG_RSA_PSS_RSAE_SHA256);
    _UTChDone();
    _UTChDefault(&ch, UT_CH_NO_SIGS);
    _UTChExtList(&ch, SSF_TLS_EXT_SIGNATURE_ALGS, sigsPss384, 1u);
    SSF_ASSERT(_UTChRun(&ch) == SSF_TLS_ALERT_INTERNAL_ERROR);
    SSF_ASSERT(_utConn[0].scheme == SSF_TLS_SIG_RSA_PSS_RSAE_SHA384);
    _UTChDone();
    _UTChDefault(&ch, UT_CH_NO_SIGS);
    _UTChExtList(&ch, SSF_TLS_EXT_SIGNATURE_ALGS, sigsEd, 1u);
    SSF_ASSERT(_UTChRun(&ch) == SSF_TLS_ALERT_HANDSHAKE_FAILURE);
    _UTChDone();
#else
    (void)kRsa;
    (void)rsaChain;
    (void)rsaLens;
    (void)sigsPss384;
    (void)sigsEd;
#endif
    SSF_ASSERT(SSFTLSDListenerSetCert(&_utLs, _utChainP256, _utChainP256Lens, 1u, &_utKeyP256));
    _UTTeardown();
}

/* --------------------------------------------------------------------------------------------- */
/* ClientHello server_name and ALPN.                                                             */
/* --------------------------------------------------------------------------------------------- */
static void _SSFTLSDUnitTestCHNameAlpn(void)
{
    static const char *const protos[] = { "http/1.1", "mqtt" };
    static const uint8_t alpnMqttHttp[] = { 0u, 14u, 4u, 'm', 'q', 't', 't', 8u, 'h', 't', 't',
                                            'p', '/', '1', '.', '1' };
    static const uint8_t alpnX[] = { 0u, 2u, 1u, 'x' };
    static const uint8_t alpnEmptyName[] = { 0u, 3u, 1u, 'x', 0u };
    static const uint8_t sniOther[] = { 0u, 6u, 1u, 0u, 3u, 'a', 'b', 'c' };
    static const uint8_t sniCut[] = { 0u, 4u, 0u, 0u, 3u, 'a' };
    static const uint8_t sniEmptyList[] = { 0u, 0u };
    UTCH_t ch;

    _UTSetup(UT_TLSD_LONG);

    /* server_name: any name without a check; the check sees it and may refuse it */
    _UTChDefault(&ch, 0);
    _UTChSni(&ch, "dev.example", false);
    SSF_ASSERT(_UTChRun(&ch) == SSF_TLS_ALERT_INTERNAL_ERROR);
    _UTChDone();
    SSFTLSDListenerSetSNICheck(&_utLs, _UTSniCheck, &_utSniCalls);
    _utSniCalls = 0;
    _UTChDefault(&ch, 0);
    _UTChSni(&ch, "Dev-1_a.Example", false);
    SSF_ASSERT(_UTChRun(&ch) == SSF_TLS_ALERT_INTERNAL_ERROR);
    SSF_ASSERT(_utSniCalls == 1u);
    SSF_ASSERT(strcmp(_utSniSeen, "Dev-1_a.Example") == 0);
    _UTChDone();
    _UTChDefault(&ch, 0);
    _UTChSni(&ch, "nope.example", false);
    SSF_ASSERT(_UTChRun(&ch) == SSF_TLSD_UT_ALERT_UNRECOGNIZED_NAME);
    SSF_ASSERT(_utSniCalls == 2u);
    _UTChDone();
    /* No server_name: the check is not called */
    _UTChDefault(&ch, 0);
    SSF_ASSERT(_UTChRun(&ch) == SSF_TLS_ALERT_INTERNAL_ERROR);
    SSF_ASSERT(_utSniCalls == 2u);
    _UTChDone();
    /* Only another name type: as no server_name */
    _UTChDefault(&ch, 0);
    _UTChExt(&ch, SSF_TLS_EXT_SERVER_NAME, sniOther, sizeof(sniOther));
    SSF_ASSERT(_UTChRun(&ch) == SSF_TLS_ALERT_INTERNAL_ERROR);
    SSF_ASSERT(_utSniCalls == 2u);
    _UTChDone();
    /* Not a host name: IPv4 literal, trailing dot, other characters; two host_names */
    _UTChDefault(&ch, 0);
    _UTChSni(&ch, "192.168.1.10", false);
    SSF_ASSERT(_UTChRun(&ch) == SSF_TLS_ALERT_ILLEGAL_PARAMETER);
    _UTChDone();
    _UTChDefault(&ch, 0);
    _UTChSni(&ch, "dev.example.", false);
    SSF_ASSERT(_UTChRun(&ch) == SSF_TLS_ALERT_ILLEGAL_PARAMETER);
    _UTChDone();
    _UTChDefault(&ch, 0);
    _UTChSni(&ch, "dev example", false);
    SSF_ASSERT(_UTChRun(&ch) == SSF_TLS_ALERT_ILLEGAL_PARAMETER);
    _UTChDone();
    _UTChDefault(&ch, 0);
    _UTChSni(&ch, "dev.example", true);
    SSF_ASSERT(_UTChRun(&ch) == SSF_TLS_ALERT_ILLEGAL_PARAMETER);
    _UTChDone();
    SSF_ASSERT(_utSniCalls == 2u);
    /* Malformed lists */
    _UTChDefault(&ch, 0);
    _UTChExt(&ch, SSF_TLS_EXT_SERVER_NAME, sniCut, sizeof(sniCut));
    SSF_ASSERT(_UTChRun(&ch) == SSF_TLS_ALERT_DECODE_ERROR);
    _UTChDone();
    _UTChDefault(&ch, 0);
    _UTChExt(&ch, SSF_TLS_EXT_SERVER_NAME, sniEmptyList, sizeof(sniEmptyList));
    SSF_ASSERT(_UTChRun(&ch) == SSF_TLS_ALERT_DECODE_ERROR);
    _UTChDone();
    SSFTLSDListenerSetSNICheck(&_utLs, NULL, NULL);

    /* ALPN: ignored while the listener has none */
    _UTChDefault(&ch, 0);
    _UTChExt(&ch, SSF_TLS_EXT_ALPN, alpnX, sizeof(alpnX));
    SSF_ASSERT(_UTChRun(&ch) == SSF_TLS_ALERT_INTERNAL_ERROR);
    SSF_ASSERT(_utConn[0].alpnIndex == SSF_TLSD_ALPN_NONE);
    _UTChDone();
    SSF_ASSERT(SSFTLSDListenerSetALPN(&_utLs, protos, 2u));
    /* The server's first protocol the client lists */
    _UTChDefault(&ch, 0);
    _UTChExt(&ch, SSF_TLS_EXT_ALPN, alpnMqttHttp, sizeof(alpnMqttHttp));
    SSF_ASSERT(_UTChRun(&ch) == SSF_TLS_ALERT_INTERNAL_ERROR);
    SSF_ASSERT(_utConn[0].alpnIndex == 0u);
    _UTChDone();
    /* None in common; the client sends none; malformed */
    _UTChDefault(&ch, 0);
    _UTChExt(&ch, SSF_TLS_EXT_ALPN, alpnX, sizeof(alpnX));
    SSF_ASSERT(_UTChRun(&ch) == SSF_TLS_ALERT_NO_APPLICATION_PROTOCOL);
    _UTChDone();
    _UTChDefault(&ch, 0);
    SSF_ASSERT(_UTChRun(&ch) == SSF_TLS_ALERT_INTERNAL_ERROR);
    SSF_ASSERT(_utConn[0].alpnIndex == SSF_TLSD_ALPN_NONE);
    _UTChDone();
    _UTChDefault(&ch, 0);
    _UTChExt(&ch, SSF_TLS_EXT_ALPN, alpnEmptyName, sizeof(alpnEmptyName));
    SSF_ASSERT(_UTChRun(&ch) == SSF_TLS_ALERT_DECODE_ERROR);
    _UTChDone();
    SSF_ASSERT(SSFTLSDListenerSetALPN(&_utLs, NULL, 0));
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
    _SSFTLSDUnitTestSetters();
    _SSFTLSDUnitTestCHStructure();
    _SSFTLSDUnitTestCHChoices();
    _SSFTLSDUnitTestCHNameAlpn();
}
#endif /* SSF_CONFIG_TLSD_UNIT_TEST */
