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
#include <stdlib.h>
#include "ssfport.h"
#include "ssf.h"
#include "ssfassert.h"
#include "ssfnet.h"
#include "ssftlsd.h"
#include "ssfpkey.h"
#include "ssfx25519.h"
#include "ssfecdsa.h"
#include "ssfmlkem.h"
#include "ssfsha2.h"
#include "ssftlsc.h"
#include "ssfrtc.h"
#include "ssfrsa.h"
#include "ssfhttpd.h"

#if SSF_CONFIG_TLSD_UNIT_TEST == 1
#include "ssftlsc_ut_client.h"
#include "ssftlsc_ut_rfc8448.h"
#include "ssftlsd_ut_rfc8448.h"
#include "ssftlsd_ut_loop.h"

/* --------------------------------------------------------------------------------------------- */
/* Fake inner transport: bytes queued in rx are received; bytes sent land in tx                  */
/* --------------------------------------------------------------------------------------------- */
typedef struct
{
    SSFNetTransport_t transport;
    bool isOpen;
    bool isPeerClosed;               /* recv() returns CLOSED once rx is drained */
    uint32_t closeCount;
    uint8_t rxOwn[4096];
    uint8_t *rx;                     /* rxOwn, or _utRxBig for a large 0-RTT record */
    size_t rxCap;
    size_t rxLen;
    size_t rxPos;
    uint8_t tx[8192];
    size_t txLen;
    size_t txCap;                    /* Most bytes one send() takes, 0 = no limit */
    bool isTxReset;                  /* send() returns CLOSED, as after a TCP reset */
} UTFakeSock_t;

static UTFakeSock_t *_UTSockOf(SSFNetTransport_t *t);
static void _UTQueueValidCh(uint32_t i);
static bool _UTRecvBusy(uint32_t i);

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
    UTFakeSock_t *s = _UTSockOf(t);
    size_t n = sizeof(s->tx) - s->txLen;

    SSF_ASSERT(s->isOpen);
    *sentOut = 0;
    if (s->isTxReset) return SSF_NET_IO_CLOSED;
    if (n == 0) return SSF_NET_IO_WANT_WRITE;
    if (n > bufLen) n = bufLen;
    if ((s->txCap != 0u) && (n > s->txCap)) n = s->txCap;
    memcpy(&s->tx[s->txLen], buf, n);
    s->txLen += n;
    *sentOut = n;
    return SSF_NET_IO_SUCCESS;
}

static SSFNetIOResult_t _UTSockRecv(SSFNetTransport_t *t, uint8_t *bufOut, size_t bufSize,
                                    size_t *gotOut)
{
    UTFakeSock_t *s = _UTSockOf(t);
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
    return _UTSockOf(t)->isTxReset ? SSF_NET_IO_CLOSED : SSF_NET_IO_SUCCESS;
}

static void _UTSockClose(SSFNetTransport_t *t)
{
    UTFakeSock_t *s = _UTSockOf(t);

    s->isOpen = false;
    s->closeCount++;
}

static void _UTSockInit(UTFakeSock_t *s)
{
    memset(s, 0, sizeof(*s));
    s->rx = s->rxOwn;
    s->rxCap = sizeof(s->rxOwn);
    s->transport.open = _UTSockOpen;
    s->transport.pollOpen = _UTSockPollOpen;
    s->transport.send = _UTSockSend;
    s->transport.recv = _UTSockRecv;
    s->transport.shutdown = _UTSockShutdown;
    s->transport.close = _UTSockClose;
}

static void _UTSockQueue(UTFakeSock_t *s, const uint8_t *data, size_t len)
{
    SSF_ASSERT((s->rxLen + len) <= s->rxCap);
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
    UTFakeSock_t *s = _UTSockOf(child);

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
#define SSF_TLSD_UT_ALERT_ACCESS_DENIED (49u)

#define UT_TLSD_CONNS (SSF_TLSD_CONFIG_MAX_HANDSHAKES + 2u)
#define UT_TLSD_LONG (60ull * SSF_TICKS_PER_SEC)

/* The tests' server certificate: P-256 where ECDSA can sign, else Ed25519 */
#define UT_SRV_P256 ((SSF_EC_CONFIG_ENABLE_P256 == 1) && (SSF_ECDSA_CONFIG_ENABLE_SIGN == 1))
#if UT_SRV_P256
#define UT_SRV_CERT _utClientP256Cert
#define UT_SRV_KEY _utClientP256Key
#define UT_SRV_SCHEME SSF_TLS_SIG_ECDSA_SECP256R1_SHA256
#else
#define UT_SRV_CERT _utClientEd25519Cert
#define UT_SRV_KEY _utClientEd25519Key
#define UT_SRV_SCHEME SSF_TLS_SIG_ED25519
#endif
static SSFPKey_t _utKeySrv;
static const uint8_t *const _utChainSrv[] = { UT_SRV_CERT };
static const uint32_t _utChainSrvLens[] = { sizeof(UT_SRV_CERT) };
static UTFakeListener_t _utLis;
static UTFakeSock_t _utSock[UT_TLSD_CONNS];
static SSFTLSDListener_t _utLs;
static SSFTLSDConn_t _utConn[UT_TLSD_CONNS];
static UTFakeSock_t _utCliSock;     /* The loopback client's inner transport */

/* ssfhttpd's children over the TLS listener, for the https test */
#define UT_HS_CONNS (SSF_HTTPD_CONFIG_MAX_CONNS + 1u)
static UTFakeSock_t _utHsSock[UT_HS_CONNS];
static SSFTLSDConn_t _utHsConn[UT_HS_CONNS];

/* Returns the fake socket whose transport t is (found, not cast: t is only ever one of them) */
static UTFakeSock_t *_UTSockOf(SSFNetTransport_t *t)
{
    uint32_t i;

    if (t == &_utCliSock.transport) return &_utCliSock;
    for (i = 0; i < UT_TLSD_CONNS; i++)
    {
        if (t == &_utSock[i].transport) return &_utSock[i];
    }
    for (i = 0; i < UT_HS_CONNS; i++)
    {
        if (t == &_utHsSock[i].transport) return &_utHsSock[i];
    }
    SSF_ERROR();
    return NULL;
}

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
    SSF_ASSERT(SSFPKeyDecodeDER(UT_SRV_KEY, sizeof(UT_SRV_KEY), &_utKeySrv));
    SSF_ASSERT(SSFTLSDListenerSetCert(&_utLs, _utChainSrv, _utChainSrvLens, 1u, &_utKeySrv));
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
    SSF_ASSERT(_utLs.listener.isSecure);                   /* A server takes https targets */
    SSF_ASSERT(_utLis.listener.isSecure == false);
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

    /* A silent client takes no permit: none is taken before a ClientHello is parsed (T03) */
    for (i = 0; i <= w; i++)
    {
        SSF_ASSERT(_UTRecv(&_utConn[i]) == SSF_NET_IO_WANT_READ);
        SSF_ASSERT(SSFTLSDConnGetState(&_utConn[i]) == SSF_TLSD_CONN_WAIT_PERMIT);
    }
    for (i = 0; i < w; i++) SSF_ASSERT(_utLs.holder[i] == NULL);

    /* The first MAX_HANDSHAKES children with a ClientHello take a permit */
    for (i = 0; i < w; i++)
    {
        _UTQueueValidCh(i);
        SSF_ASSERT(_UTRecvBusy(i));
        SSF_ASSERT(SSFTLSDConnGetState(&_utConn[i]) == SSF_TLSD_CONN_HANDSHAKE);
    }

    /* The next reads and parses its ClientHello, then waits for a permit */
    _UTQueueValidCh(w);
    SSF_ASSERT(_UTRecv(&_utConn[w]) == SSF_NET_IO_WANT_READ);
    SSF_ASSERT(SSFTLSDConnGetState(&_utConn[w]) == SSF_TLSD_CONN_WAIT_PERMIT);
    SSF_ASSERT(_utSock[w].rxPos == _utSock[w].rxLen);
    SSF_ASSERT(_utConn[w].hsStep != 0u);
    SSF_ASSERT(_utSock[w].txLen == 0);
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
    _utSock[0].txLen = 0;
    _utConn[0].transport.close(&_utConn[0].transport);
    SSF_ASSERT(SSFTLSDConnGetState(&_utConn[0]) == SSF_TLSD_CONN_IDLE);
    SSF_ASSERT(_utSock[0].isOpen == false);
    SSF_ASSERT(_UTSent(0, _utAlertUserCanceled, sizeof(_utAlertUserCanceled),
                       _utAlertCloseNotify, sizeof(_utAlertCloseNotify)));
    SSF_ASSERT(_utLs.attached == (UT_TLSD_CONNS - 1u));

    /* The waiting child now takes the free permit and goes on */
    SSF_ASSERT(_UTRecvBusy(w));
    SSF_ASSERT(SSFTLSDConnGetState(&_utConn[w]) == SSF_TLSD_CONN_HANDSHAKE);
    SSF_ASSERT(_utSock[w].txLen > 0);

    /* The closed child may be accepted into again */
    _UTAccept(0);
    _UTQueueValidCh(0);
    SSF_ASSERT(_UTRecv(&_utConn[0]) == SSF_NET_IO_WANT_READ);
    SSF_ASSERT(SSFTLSDConnGetState(&_utConn[0]) == SSF_TLSD_CONN_WAIT_PERMIT);

    /* A setter while a parsed ClientHello waits makes it stale: refused once it has a permit */
    for (i = 1; i <= w; i++) _utConn[i].transport.close(&_utConn[i].transport);
    /* ...but not a setter that refuses its arguments and changes nothing (audit U10) */
    {
        static const uint8_t *const nullChain[] = { NULL };
        static const char *const nullProto[] = { NULL };
        uint32_t gen = _utLs.cfgGen;

        SSF_ASSERT(SSFTLSDListenerSetCert(&_utLs, nullChain, _utChainSrvLens, 1u, &_utKeySrv) ==
                   false);
        SSF_ASSERT(SSFTLSDListenerSetALPN(&_utLs, nullProto, 1u) == false);
        SSF_ASSERT(SSFTLSDListenerSetClientAuth(&_utLs, SSF_TLSD_CLIENT_AUTH_REQUIRE, NULL) ==
                   false);
        SSF_ASSERT(_utLs.cfgGen == gen);
    }
    /* Each change that succeeds does make it stale, clears included */
    {
        static const char *const protos[] = { "http/1.1" };
        static const uint8_t *anchorDer[] = { UT_SRV_CERT };
        static const SSFTLSRecTrustStore_t anchors = { anchorDer, _utChainSrvLens, 1u };
        uint32_t gen = _utLs.cfgGen;

        SSF_ASSERT(SSFTLSDListenerSetCert(&_utLs, _utChainSrv, _utChainSrvLens, 1u, &_utKeySrv));
        SSF_ASSERT(_utLs.cfgGen == ++gen);
        SSF_ASSERT(SSFTLSDListenerSetALPN(&_utLs, protos, 1u));
        SSF_ASSERT(_utLs.cfgGen == ++gen);
        SSF_ASSERT(SSFTLSDListenerSetALPN(&_utLs, NULL, 0));
        SSF_ASSERT(_utLs.cfgGen == ++gen);
        SSF_ASSERT(SSFTLSDListenerSetClientAuth(&_utLs, SSF_TLSD_CLIENT_AUTH_REQUEST, &anchors));
        SSF_ASSERT(_utLs.cfgGen == ++gen);
        SSF_ASSERT(SSFTLSDListenerSetClientAuth(&_utLs, SSF_TLSD_CLIENT_AUTH_NONE, NULL));
        SSF_ASSERT(_utLs.cfgGen == ++gen);
        SSF_ASSERT(SSFTLSDListenerSetCert(&_utLs, NULL, NULL, 0, NULL));
        SSF_ASSERT(_utLs.cfgGen == ++gen);
        SSF_ASSERT(SSFTLSDListenerSetSNICheck(&_utLs, NULL, NULL));
        SSF_ASSERT(_utLs.cfgGen == ++gen);
        SSF_ASSERT(SSFTLSDListenerSetClientCertCheck(&_utLs, NULL, NULL));
        SSF_ASSERT(_utLs.cfgGen == ++gen);
#if SSF_TLSD_CONFIG_ALLOW_VALIDITY_OPT_OUT == 1
        SSF_ASSERT(SSFTLSDListenerSetValidityPolicy(&_utLs, SSF_TLSD_VALIDITY_ALWAYS));
        SSF_ASSERT(_utLs.cfgGen == ++gen);
#endif
        SSF_ASSERT(SSFTLSDListenerSetCert(&_utLs, _utChainSrv, _utChainSrvLens, 1u, &_utKeySrv));
    }
    SSFTLSDListenerSetSNICheck(&_utLs, NULL, NULL);
    SSF_ASSERT(_UTRecv(&_utConn[0]) == SSF_NET_IO_ERROR);
    SSF_ASSERT(SSFTLSDConnGetState(&_utConn[0]) == SSF_TLSD_CONN_ERROR);
    SSF_ASSERT(_utConn[0].rec.pendingAlert == SSF_TLS_ALERT_INTERNAL_ERROR);
    SSF_ASSERT(_utLs.holder[0] == NULL);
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
    _UTQueueValidCh(0);
    SSF_ASSERT(_UTRecvBusy(0));
    SSF_ASSERT(SSFTLSDConnGetState(&_utConn[0]) == SSF_TLSD_CONN_HANDSHAKE);
    _utSock[0].txLen = 0;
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

    /* A setter reaps an expired holder nobody polls, frees its permit, and goes through */
    _UTSetup(1u);
    _UTAccept(0);
    _UTQueueValidCh(0);
    SSF_ASSERT(_UTRecvBusy(0));
    SSF_ASSERT(SSFTLSDConnGetState(&_utConn[0]) == SSF_TLSD_CONN_HANDSHAKE);
    _UTWaitPast(_utConn[0].hsDeadline);
    SSF_ASSERT(SSFTLSDListenerSetALPN(&_utLs, NULL, 0));
    SSF_ASSERT(SSFTLSDConnGetState(&_utConn[0]) == SSF_TLSD_CONN_ERROR);
    SSF_ASSERT(_utLs.holder[0] == NULL);
    _UTTeardown();

    /* accept() reaps every expired holder, even one nobody polls, and frees its permit */
    _UTSetup(1u);
    w = SSF_TLSD_CONFIG_MAX_HANDSHAKES;
    for (start = 0; start <= w; start++) _UTAccept((uint32_t)start);
    for (start = 0; start <= w; start++) _UTQueueValidCh((uint32_t)start);
    for (start = 0; start < w; start++)
    {
        SSF_ASSERT(_UTRecvBusy((uint32_t)start));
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
    SSF_ASSERT(_UTRecvBusy(w));
    SSF_ASSERT(SSFTLSDConnGetState(&_utConn[w]) == SSF_TLSD_CONN_HANDSHAKE);
    _UTTeardown();
}

/* --------------------------------------------------------------------------------------------- */
/* The first message: a ClientHello is parsed once whole; any other, or the peer closing, ends   */
/* the handshake.                                                                                */
/* --------------------------------------------------------------------------------------------- */
static void _SSFTLSDUnitTestFirstMessage(void)
{
    static const uint8_t ccs[6] = { 0x14u, 0x03u, 0x03u, 0x00u, 0x01u, 0x01u };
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

    /* A change_cipher_spec before the first ClientHello: unexpected_message (5, audit T09) */
    _UTAccept(0);
    _UTSockQueue(&_utSock[0], ccs, sizeof(ccs));
    _UTQueueValidCh(0);
    SSF_ASSERT(_UTRecv(&_utConn[0]) == SSF_NET_IO_ERROR);
    SSF_ASSERT(_UTSent(0, _utAlertUnexpected, sizeof(_utAlertUnexpected), NULL, 0));
    _utConn[0].transport.close(&_utConn[0].transport);

    /* The peer closing mid-handshake: ERROR, as the state says (audit T15); permit back */
    _UTAccept(0);
    _utSock[0].isPeerClosed = true;
    SSF_ASSERT(_UTRecv(&_utConn[0]) == SSF_NET_IO_ERROR);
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
static uint8_t _utChSidLen = 32u;    /* The session id length _UTChDefault() sends */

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

    _UTChStart(ch, _utChSidLen, _utSuitesAll, sizeof(_utSuitesAll), _utComp, sizeof(_utComp));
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

/* Queues the usual ClientHello with no key share to child i: once it has a permit, it sends a */
/* plaintext HelloRetryRequest in every build and waits for ClientHello2                        */
static void _UTQueueValidCh(uint32_t i)
{
    static const uint8_t noShares[2] = { 0u, 0u };
    UTCH_t ch;
    uint8_t hdr[5] = { 0x16u, 0x03u, 0x01u, 0u, 0u };

    _UTChDefault(&ch, UT_CH_NO_SHARE);
    _UTChExt(&ch, SSF_TLS_EXT_KEY_SHARE, noShares, sizeof(noShares));
    _UTChEnd(&ch);
    hdr[3] = (uint8_t)(ch.len >> 8);
    hdr[4] = (uint8_t)ch.len;
    _UTSockQueue(&_utSock[i], hdr, sizeof(hdr));
    _UTSockQueue(&_utSock[i], ch.buf, ch.len);
}

/* Queues to child i a 0-RTT record (outer type application_data) of fragment length len */
static void _UTQueueEarly(uint32_t i, uint16_t len)
{
    static uint8_t rec[5u + 16641u];
    static uint8_t rxBig[4096u + sizeof(rec)];   /* One child's rx, for a large record */
    UTFakeSock_t *s = &_utSock[i];

    SSF_ASSERT(len <= (sizeof(rec) - 5u));
    /* Does it not fit the child's own rx? It moves to the large one */
    if ((s->rxLen + 5u + len) > s->rxCap)
    {
        SSF_ASSERT(s->rx == s->rxOwn);
        memcpy(rxBig, s->rx, s->rxLen);
        s->rx = rxBig;
        s->rxCap = sizeof(rxBig);
    }
    memset(rec, 0xa5, sizeof(rec));
    rec[0] = SSF_TLS_CT_APPLICATION;
    rec[1] = 0x03u;
    rec[2] = 0x03u;
    rec[3] = (uint8_t)(len >> 8);
    rec[4] = (uint8_t)len;
    _UTSockQueue(&_utSock[i], rec, 5u + len);
}

/* Returns true if a recv() of child i is still in its handshake: WANT_READ or WANT_WRITE */
static bool _UTRecvBusy(uint32_t i)
{
    SSFNetIOResult_t r = _UTRecv(&_utConn[i]);

    return (r == SSF_NET_IO_WANT_READ) || (r == SSF_NET_IO_WANT_WRITE);
}

/* _UTChRun() result for a ClientHello the parse accepts (a retry included) */
#define UT_CH_ACCEPTED (0u)

/* Accepts child 0, sends it the ClientHello in one record with extraLen bytes after it, and    */
/* returns the fatal alert that refuses it, or UT_CH_ACCEPTED once the parse accepted it        */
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
    (void)_UTRecv(&_utConn[0]);
    /* Did the parse accept it, so the server went on? */
    if (_utConn[0].hsStep != 0u) return UT_CH_ACCEPTED;
    SSF_ASSERT(SSFTLSDConnGetState(&_utConn[0]) == SSF_TLSD_CONN_ERROR);
    SSF_ASSERT(_utSock[0].txLen == 7u);
    SSF_ASSERT(_utSock[0].tx[5] == 2u);
    return _utSock[0].tx[6];
}

/* The reason of the last "ClientHello refused" trace line */
static char _utRefuseWhy[48];

static void _UTRefuseTrace(SSFTLSTraceLevel_t level, SSFTLSTraceCategory_t category,
                           const char *msg, void *userCtx)
{
    static const char prefix[] = "ClientHello refused: ";
    const char *w = strstr(msg, prefix);

    SSF_UNUSED_INT(level);
    SSF_UNUSED_INT(category);
    SSF_UNUSED_PTR(userCtx);
    if (w == NULL) return;
    w += (sizeof(prefix) - 1u);
    SSF_ASSERT(strlen(w) < sizeof(_utRefuseWhy));
    memcpy(_utRefuseWhy, w, strlen(w) + 1u);
}

/* True if the last trace line gave why as the reason; tracing off leaves nothing to check */
static bool _UTIsRefuseWhy(const char *why)
{
    SSF_REQUIRE(why != NULL);

#if SSF_TLS_CONFIG_ENABLE_TRACE == 1
    return (strcmp(_utRefuseWhy, why) == 0);
#else
    return true;
#endif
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
/* A callback calling its child's transport (audit N5): 0 none, 1 close, 2 recv, 3 send, */
/* 4 shutdown; each must be refused as a programming error                                */
static uint8_t _utReenter;

/* Calls t's function _utReenter names, which must assert and change nothing */
static void _UTReenter(SSFNetTransport_t *t)
{
    uint8_t b[4] = { 0 };
    size_t n = 0;

    switch (_utReenter)
    {
    case 1u: SSF_ASSERT_TEST(t->close(t)); break;
    case 2u: SSF_ASSERT_TEST((void)t->recv(t, b, sizeof(b), &n)); break;
    case 3u: SSF_ASSERT_TEST((void)t->send(t, b, sizeof(b), &n)); break;
    case 4u: SSF_ASSERT_TEST((void)t->shutdown(t)); break;
    default: break;
    }
}

static bool _UTSniCheck(const char *nameStr, void *ctxOpt)
{
    SSF_ASSERT(ctxOpt == &_utSniCalls);
    _UTReenter(&_utConn[0].transport);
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
    static const uint32_t overLens[] = { 0x01000000u };
    static const uint8_t *const twoChain[] = { UT_SRV_CERT, UT_SRV_CERT };
    static const uint32_t twoOverLens[] = { 0x800000u, 0x800000u - 14u };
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
    SSF_ASSERT(SSFPKeyDecodeDER(UT_SRV_KEY, sizeof(UT_SRV_KEY), &_utKeySrv));
    SSF_ASSERT(SSFTLSDListenerSetCert(&_utLs, NULL, _utChainSrvLens, 1u, &_utKeySrv) == false);
    SSF_ASSERT(SSFTLSDListenerSetCert(&_utLs, _utChainSrv, NULL, 1u, &_utKeySrv) == false);
    SSF_ASSERT(SSFTLSDListenerSetCert(&_utLs, _utChainSrv, _utChainSrvLens, 0, &_utKeySrv) ==
               false);
    SSF_ASSERT(SSFTLSDListenerSetCert(&_utLs, _utChainSrv, _utChainSrvLens, 1u, NULL) == false);
    SSF_ASSERT(SSFTLSDListenerSetCert(&_utLs, nullChain, _utChainSrvLens, 1u, &_utKeySrv) ==
               false);
    SSF_ASSERT(SSFTLSDListenerSetCert(&_utLs, _utChainSrv, zeroLens, 1u, &_utKeySrv) == false);
    /* An entry over its 24-bit field; a list over 2^24 - 1 (audit U03) */
    SSF_ASSERT(SSFTLSDListenerSetCert(&_utLs, _utChainSrv, overLens, 1u, &_utKeySrv) == false);
    SSF_ASSERT(SSFTLSDListenerSetCert(&_utLs, twoChain, twoOverLens, 2u, &_utKeySrv) == false);
    SSF_ASSERT(SSFTLSDListenerSetCert(&_utLs, otherChain, otherLens, 1u, &_utKeySrv) == false);
    SSF_ASSERT(SSFPKeyDecodeDER(_utClientEd25519Key, sizeof(_utClientEd25519Key), &kEd));
#if UT_SRV_P256
    SSF_ASSERT(SSFTLSDListenerSetCert(&_utLs, _utChainSrv, _utChainSrvLens, 1u, &kEd) == false);
#endif
    SSF_ASSERT(SSFTLSDListenerSetCert(&_utLs, edChain, edLens, 1u, &kEd));
#if SSF_RSA_CONFIG_ENABLE_2048 == 1
    SSF_ASSERT(SSFPKeyDecodeDER(_utClientRSA2048Key, sizeof(_utClientRSA2048Key), &kRsa));
    SSF_ASSERT(SSFTLSDListenerSetCert(&_utLs, rsaChain, rsaLens, 1u, &kRsa) ==
               ((SSF_RSA_CONFIG_ENABLE_PSS == 1) ? true : false));
#else
    /* RSA-2048 is not built: the key itself is refused */
    SSF_ASSERT(SSFPKeyDecodeDER(_utClientRSA2048Key, sizeof(_utClientRSA2048Key), &kRsa) ==
               false);
#endif
    SSF_ASSERT(SSFTLSDListenerSetCert(&_utLs, NULL, NULL, 0, NULL));
    SSF_ASSERT(_utLs.listener.listen(&_utLs.listener, &local, 0) == false);
    SSF_ASSERT(SSFTLSDListenerSetCert(&_utLs, _utChainSrv, _utChainSrvLens, 1u, &_utKeySrv));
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
    SSF_ASSERT(SSFTLSDListenerSetALPN(&_utLs, emptyProto, 1u) == false);    /* Kept (T02) */
    SSF_ASSERT((_utLs.alpnProtos == protos) && (_utLs.alpnCount == 2u));
    SSFTLSDListenerSetSNICheck(&_utLs, _UTSniCheck, &_utSniCalls);
    SSFTLSDListenerSetSNICheck(&_utLs, NULL, NULL);

    /* No configuration changes while a handshake runs */
    _UTSockInit(&_utSock[0]);
    memset(&_utConn[0], 0, sizeof(_utConn[0]));
    SSFTLSDConnInit(&_utConn[0], &_utSock[0].transport);
    _UTAccept(0);
    _UTQueueValidCh(0);
    SSF_ASSERT(_UTRecvBusy(0));
    SSF_ASSERT(SSFTLSDConnGetState(&_utConn[0]) == SSF_TLSD_CONN_HANDSHAKE);
    /* Each setter refuses and changes nothing, not even what marks waiting children stale */
    {
        static SSFTLSDListener_t before;

        memcpy(&before, &_utLs, sizeof(before));
        SSF_ASSERT(SSFTLSDListenerSetCert(&_utLs, NULL, NULL, 0, NULL) == false);
        SSF_ASSERT(SSFTLSDListenerSetALPN(&_utLs, NULL, 0) == false);
        SSF_ASSERT(SSFTLSDListenerSetSNICheck(&_utLs, NULL, NULL) == false);
        SSF_ASSERT(SSFTLSDListenerSetClientAuth(&_utLs, SSF_TLSD_CLIENT_AUTH_NONE, NULL) ==
                   false);
        SSF_ASSERT(SSFTLSDListenerSetClientCertCheck(&_utLs, NULL, NULL) == false);
#if SSF_TLSD_CONFIG_ALLOW_VALIDITY_OPT_OUT == 1
        SSF_ASSERT(SSFTLSDListenerSetValidityPolicy(&_utLs, SSF_TLSD_VALIDITY_ALWAYS) == false);
#endif
        SSF_ASSERT(memcmp(&before, &_utLs, sizeof(before)) == 0);
    }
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
    static const uint8_t pskModesEmpty[] = { 0u };          /* ke_modes<1..255> empty */
    static const uint8_t pskModesLong[] = { 2u, 1u };       /* Length byte past the end */
    static const uint8_t psk[] = { 0u, 0u };
    UTCH_t ch;
    uint8_t i;

    _UTSetup(UT_TLSD_LONG);

    /* The usual ClientHello is accepted; legacy_session_id kept for the echo */
    _UTChDefault(&ch, 0);
    SSF_ASSERT(_UTChRun(&ch) == UT_CH_ACCEPTED);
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
    SSF_ASSERT(_UTChRun(&ch) == UT_CH_ACCEPTED);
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

    /* Compression other than the one null method, from a TLS 1.3 client */
    _UTChStart(&ch, 0, _utSuitesAll, sizeof(_utSuitesAll), comp2, sizeof(comp2));
    {
        UTCH_t full;

        _UTChDefault(&full, 0);
        _UTWBytes(&ch, &full.buf[full.extStart], full.len - full.extStart);
    }
    SSF_ASSERT(_UTChRun(&ch) == SSF_TLS_ALERT_ILLEGAL_PARAMETER);
    _UTChDone();
    _UTChStart(&ch, 0, _utSuitesAll, sizeof(_utSuitesAll), comp1, sizeof(comp1));
    {
        UTCH_t full;

        _UTChDefault(&full, 0);
        _UTWBytes(&ch, &full.buf[full.extStart], full.len - full.extStart);
    }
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

    /* legacy_version other than 0x0303, TLS 1.3 offered or not: protocol_version (RFC 9846 */
    /* 4.2.2), and that is the reason given even when the compression is wrong too          */
    {
        static const uint16_t versions[] = { 0x0000u, 0x0003u, 0x0203u, 0x0300u, 0x0301u, 0x0302u,
                                             0x0304u, 0x0305u, 0x0403u, 0x7f1cu, 0xffffu };
        UTCH_t full;
        uint8_t k;
        uint8_t m;

        SSFTLSDListenerSetTrace(&_utLs, _UTRefuseTrace, NULL);
        for (k = 0; k < (uint8_t)(sizeof(versions) / sizeof(versions[0])); k++)
        {
            for (m = 0; m < 3u; m++)
            {
                _UTChDefault(&full, (m == 1u) ? UT_CH_NO_VERSIONS : 0u);
                _UTChStart(&ch, 0, _utSuitesAll, sizeof(_utSuitesAll),
                           (m == 2u) ? comp2 : _utComp,
                           (uint8_t)((m == 2u) ? sizeof(comp2) : sizeof(_utComp)));
                _UTWBytes(&ch, &full.buf[full.extStart], full.len - full.extStart);
                ch.buf[4] = (uint8_t)(versions[k] >> 8);
                ch.buf[5] = (uint8_t)versions[k];
                _utRefuseWhy[0] = 0;
                SSF_ASSERT(_UTChRun(&ch) == SSF_TLS_ALERT_PROTOCOL_VERSION);
                SSF_ASSERT(_UTIsRefuseWhy("legacy_version is not 0x0303"));
                _UTChDone();
            }
        }
        SSFTLSDListenerSetTrace(&_utLs, NULL, NULL);
    }

    /* supported_versions: missing, without TLS 1.3, malformed */
    _UTChDefault(&ch, UT_CH_NO_VERSIONS);
    SSF_ASSERT(_UTChRun(&ch) == SSF_TLS_ALERT_PROTOCOL_VERSION);
    _UTChDone();
    /* An older client's compression is not judged: protocol_version first (4.1.2, T14) */
    _UTChStart(&ch, 0, _utSuitesAll, sizeof(_utSuitesAll), comp2, sizeof(comp2));
    {
        UTCH_t full;

        _UTChDefault(&full, UT_CH_NO_VERSIONS);
        _UTWBytes(&ch, &full.buf[full.extStart], full.len - full.extStart);
    }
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
    SSF_ASSERT(_UTChRun(&ch) == UT_CH_ACCEPTED);
    _UTChDone();
    /* pre_shared_key needs psk_key_exchange_modes (4.2.9, audit T10), whose ke_modes is a */
    /* non-empty vector with an exact length byte                                          */
    _UTChDefault(&ch, 0);
    _UTChExt(&ch, SSF_TLS_EXT_PRE_SHARED_KEY, psk, sizeof(psk));
    SSF_ASSERT(_UTChRun(&ch) == SSF_TLS_ALERT_MISSING_EXTENSION);
    _UTChDone();
    _UTChDefault(&ch, 0);
    _UTChExt(&ch, SSF_TLS_EXT_PSK_KEY_EXCHANGE, pskModesEmpty, sizeof(pskModesEmpty));
    SSF_ASSERT(_UTChRun(&ch) == SSF_TLS_ALERT_DECODE_ERROR);
    _UTChDone();
    _UTChDefault(&ch, 0);
    _UTChExt(&ch, SSF_TLS_EXT_PSK_KEY_EXCHANGE, pskModesLong, sizeof(pskModesLong));
    SSF_ASSERT(_UTChRun(&ch) == SSF_TLS_ALERT_DECODE_ERROR);
    _UTChDone();

    /* An unknown extension is ignored; early_data is noted */
    _UTChDefault(&ch, 0);
    _UTChExt(&ch, 0xfafau, empty, sizeof(empty));
    _UTChExt(&ch, SSF_TLSD_UT_EXT_EARLY_DATA, NULL, 0);
    SSF_ASSERT(_UTChRun(&ch) == UT_CH_ACCEPTED);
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
        SSF_ASSERT(_UTChRun(&ch) == UT_CH_ACCEPTED);
        SSF_ASSERT(_utConn[0].rec.peerRecordLimit == 100u);
        _UTChDone();
        rsl[0] = 0x80u;
        _UTChDefault(&ch, 0);
        _UTChExt(&ch, SSF_TLSD_UT_EXT_RSL, rsl, 2u);
        SSF_ASSERT(_UTChRun(&ch) == UT_CH_ACCEPTED);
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

    /* Lengths near 2^16 are refused: each check compares with what remains, so it cannot */
    /* wrap where size_t is 16 bits (audit U02)                                            */
    {
        static const uint8_t shareHuge[] = { 0u, 4u, 0x00u, 0x1du, 0xffu, 0xffu };
        static const uint8_t nameHuge[] = { 0u, 5u, 0u, 0xffu, 0xffu, 'a', 'b' };
        static const uint8_t lens[3][2] = { { 0xffu, 0xffu }, { 0xffu, 0xfcu }, { 0xffu, 0xfeu } };

        for (i = 0; i < 3u; i++)
        {
            /* cipher_suites (the odd 0xffff is also refused for its parity) */
            _UTChStart(&ch, 0, _utSuitesAll, sizeof(_utSuitesAll), _utComp, sizeof(_utComp));
            ch.buf[4u + 2u + 32u + 1u] = lens[i][0];
            ch.buf[4u + 2u + 32u + 2u] = lens[i][1];
            {
                UTCH_t full;

                _UTChDefault(&full, 0);
                _UTWBytes(&ch, &full.buf[full.extStart], full.len - full.extStart);
            }
            SSF_ASSERT(_UTChRun(&ch) == SSF_TLS_ALERT_DECODE_ERROR);
            _UTChDone();
            /* An extension's own length */
            _UTChDefault(&ch, 0);
            _UTChExt(&ch, 0xfafau, empty, sizeof(empty));
            ch.buf[ch.len - 3u] = lens[i][0];
            ch.buf[ch.len - 2u] = lens[i][1];
            SSF_ASSERT(_UTChRun(&ch) == SSF_TLS_ALERT_DECODE_ERROR);
            _UTChDone();
        }
        /* A key share's key_exchange and a server name's HostName */
        _UTChDefault(&ch, UT_CH_NO_SHARE);
        _UTChExt(&ch, SSF_TLS_EXT_KEY_SHARE, shareHuge, sizeof(shareHuge));
        SSF_ASSERT(_UTChRun(&ch) == SSF_TLS_ALERT_DECODE_ERROR);
        _UTChDone();
        _UTChDefault(&ch, 0);
        _UTChExt(&ch, SSF_TLS_EXT_SERVER_NAME, nameHuge, sizeof(nameHuge));
        SSF_ASSERT(_UTChRun(&ch) == SSF_TLS_ALERT_DECODE_ERROR);
        _UTChDone();
    }

    /* One byte more than remains is refused by the check for that length */
    {
        static const uint8_t shareOver[] = { 0u, 5u, 0x00u, 0x1du, 0u, 2u, 0xaau };
        static const uint8_t nameOver[] = { 0u, 5u, 0u, 0u, 3u, 'a', 'b' };
        uint8_t hdr[5] = { 0x16u, 0x03u, 0x01u, 0u, 0u };

        SSFTLSDListenerSetTrace(&_utLs, _UTRefuseTrace, NULL);
        /* cipher_suites ends the body: no room for legacy_compression_methods */
        _UTChStart(&ch, 0, _utSuitesAll, sizeof(_utSuitesAll), _utComp, sizeof(_utComp));
        ch.len = 4u + 2u + 32u + 1u + 2u + sizeof(_utSuitesAll);
        ch.buf[1] = 0;
        ch.buf[2] = 0;
        ch.buf[3] = (uint8_t)(ch.len - 4u);
        _UTAccept(0);
        hdr[4] = (uint8_t)ch.len;
        _UTSockQueue(&_utSock[0], hdr, sizeof(hdr));
        _UTSockQueue(&_utSock[0], ch.buf, ch.len);
        _utRefuseWhy[0] = 0;
        SSF_ASSERT(_UTRecv(&_utConn[0]) == SSF_NET_IO_ERROR);
        SSF_ASSERT(_utSock[0].tx[6] == SSF_TLS_ALERT_DECODE_ERROR);
        SSF_ASSERT(_UTIsRefuseWhy("cipher_suites"));
        _UTChDone();
        /* The last extension's length one past the list */
        _UTChDefault(&ch, 0);
        _UTChExt(&ch, 0xfafau, empty, sizeof(empty));
        ch.buf[ch.len - 2u] = 2u;
        _utRefuseWhy[0] = 0;
        SSF_ASSERT(_UTChRun(&ch) == SSF_TLS_ALERT_DECODE_ERROR);
        SSF_ASSERT(_UTIsRefuseWhy("extension length"));
        _UTChDone();
        /* key_exchange and HostName one past their extension */
        _UTChDefault(&ch, UT_CH_NO_SHARE);
        _UTChExt(&ch, SSF_TLS_EXT_KEY_SHARE, shareOver, sizeof(shareOver));
        _utRefuseWhy[0] = 0;
        SSF_ASSERT(_UTChRun(&ch) == SSF_TLS_ALERT_DECODE_ERROR);
        SSF_ASSERT(_UTIsRefuseWhy("malformed extension"));
        _UTChDone();
        _UTChDefault(&ch, 0);
        _UTChExt(&ch, SSF_TLS_EXT_SERVER_NAME, nameOver, sizeof(nameOver));
        _utRefuseWhy[0] = 0;
        SSF_ASSERT(_UTChRun(&ch) == SSF_TLS_ALERT_DECODE_ERROR);
        SSF_ASSERT(_UTIsRefuseWhy("malformed extension"));
        _UTChDone();
        SSFTLSDListenerSetTrace(&_utLs, NULL, NULL);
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
    SSF_ASSERT(_UTChRun(&ch) == UT_CH_ACCEPTED);
    SSF_ASSERT(_utConn[0].rec.cipherSuite == SSF_TLS_CS_CHACHA20_POLY1305_SHA256);
    SSF_ASSERT(_utConn[0].scheme == UT_SRV_SCHEME);
    _UTChDone();
    _UTChStart(&ch, 0, suitesAes256Chacha, sizeof(suitesAes256Chacha), _utComp, sizeof(_utComp));
    {
        UTCH_t full;

        _UTChDefault(&full, 0);
        _UTWBytes(&ch, &full.buf[full.extStart], full.len - full.extStart);
    }
    SSF_ASSERT(_UTChRun(&ch) == UT_CH_ACCEPTED);
    SSF_ASSERT(_utConn[0].rec.cipherSuite == SSF_TLS_CS_CHACHA20_POLY1305_SHA256);
    _UTChDone();
    _UTChStart(&ch, 0, suitesAes256, sizeof(suitesAes256), _utComp, sizeof(_utComp));
    {
        UTCH_t full;

        _UTChDefault(&full, 0);
        _UTWBytes(&ch, &full.buf[full.extStart], full.len - full.extStart);
    }
    SSF_ASSERT(_UTChRun(&ch) == UT_CH_ACCEPTED);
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
    SSF_ASSERT(_UTChRun(&ch) == UT_CH_ACCEPTED);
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
    SSF_ASSERT(_UTChRun(&ch) == UT_CH_ACCEPTED);
    SSF_ASSERT(_utConn[0].group == SSF_TLS_GROUP_X25519MLKEM768);
    SSF_ASSERT(_utConn[0].isHrr == false);
    SSF_ASSERT(_utConn[0].clientShareLen == (SSF_MLKEM_768_EK_SIZE + 32u));
    SSF_ASSERT(_utConn[0].clientShare[0] == (uint8_t)(SSF_TLS_GROUP_X25519MLKEM768 & 0xFFu));
    _UTChDone();
#if (SSF_EC_CONFIG_ENABLE_P256 == 1) && (SSF_TLSD_CONFIG_HRR_FOR_PQ == 1)
    /* A hybrid share is used though the server prefers another listed hybrid: no retry (T13) */
    {
        static const uint16_t hybrids[2] = { SSF_TLS_GROUP_SECP256R1MLKEM768,
                                             SSF_TLS_GROUP_X25519MLKEM768 };

        _UTChDefault(&ch, UT_CH_NO_GROUPS | UT_CH_NO_SHARE);
        _UTChExtList(&ch, SSF_TLS_EXT_SUPPORTED_GROUPS, hybrids, 2u);
        _UTChShares(&ch, SSF_TLS_GROUP_SECP256R1MLKEM768, 65u + SSF_MLKEM_768_EK_SIZE, 0, 0);
        SSF_ASSERT(_UTChRun(&ch) == UT_CH_ACCEPTED);
        SSF_ASSERT(_utConn[0].group == SSF_TLS_GROUP_SECP256R1MLKEM768);
        SSF_ASSERT(_utConn[0].isHrr == false);
        _UTChDone();
    }
#endif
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
    SSF_ASSERT(_UTChRun(&ch) == UT_CH_ACCEPTED);
    SSF_ASSERT(_utConn[0].group == SSF_TLS_GROUP_SECP256R1);
    SSF_ASSERT(_utConn[0].isHrr == false);
    SSF_ASSERT(_utConn[0].clientShareLen == 65u);
    _UTChDone();
#endif
    /* No share at all: a retry for the server's first listed group */
    _UTChDefault(&ch, UT_CH_NO_GROUPS | UT_CH_NO_SHARE);
    _UTChExtList(&ch, SSF_TLS_EXT_SUPPORTED_GROUPS, groupsX25519, 1u);
    _UTChShares(&ch, 0, 0, 0, 0);
    SSF_ASSERT(_UTChRun(&ch) == UT_CH_ACCEPTED);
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
    _UTChExtList(&ch, SSF_TLS_EXT_SUPPORTED_GROUPS, groups521, 1u);
    _UTChShares(&ch, SSF_TLS_GROUP_X25519, 32u, 0, 0);
    SSF_ASSERT(_UTChRun(&ch) == SSF_TLS_ALERT_ILLEGAL_PARAMETER);
    _UTChDone();
    /* Shares for groups the server does not compute are not checked (4.2.8 MAY, audit N1): */
    /* 250 of them, unlisted, two for one group, beside a listed X25519 share; linear cost  */
    _UTChDefault(&ch, UT_CH_NO_GROUPS | UT_CH_NO_SHARE);
    _UTChExtList(&ch, SSF_TLS_EXT_SUPPORTED_GROUPS, groupsX25519, 1u);
    {
        size_t i;

        _UTW16(&ch, SSF_TLS_EXT_KEY_SHARE);
        _UTW16(&ch, 2u + (250u * 5u) + (4u + 32u));
        _UTW16(&ch, (250u * 5u) + (4u + 32u));
        for (i = 0; i < 250u; i++)
        {
            _UTW16(&ch, 0x7a00u + ((i == 1u) ? 0u : i));     /* 0x7a00 twice, all unlisted */
            _UTW16(&ch, 1u);
            ch.buf[ch.len++] = 0x5au;
        }
        _UTW16(&ch, SSF_TLS_GROUP_X25519);
        _UTW16(&ch, 32u);
        for (i = 0; i < 32u; i++) ch.buf[ch.len++] = 0x09u;
    }
    SSF_ASSERT(_UTChRun(&ch) == UT_CH_ACCEPTED);
    SSF_ASSERT(_utConn[0].group == SSF_TLS_GROUP_X25519);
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
    SSF_ASSERT(_UTChRun(&ch) == UT_CH_ACCEPTED);
    SSF_ASSERT(_utConn[0].scheme == SSF_TLS_SIG_ED25519);
    _UTChDone();
    _UTChDefault(&ch, UT_CH_NO_SIGS);
    _UTChExtList(&ch, SSF_TLS_EXT_SIGNATURE_ALGS, sigsPkcs1, 1u);
    SSF_ASSERT(_UTChRun(&ch) == SSF_TLS_ALERT_HANDSHAKE_FAILURE);
    _UTChDone();
#if (SSF_RSA_CONFIG_ENABLE_2048 == 1) && (SSF_RSA_CONFIG_ENABLE_PSS == 1)
    SSF_ASSERT(SSFPKeyDecodeDER(_utClientRSA2048Key, sizeof(_utClientRSA2048Key), &kRsa));
    SSF_ASSERT(SSFTLSDListenerSetCert(&_utLs, rsaChain, rsaLens, 1u, &kRsa));
    _UTChDefault(&ch, 0);
    SSF_ASSERT(_UTChRun(&ch) == UT_CH_ACCEPTED);
    SSF_ASSERT(_utConn[0].scheme == SSF_TLS_SIG_RSA_PSS_RSAE_SHA256);
    _UTChDone();
    _UTChDefault(&ch, UT_CH_NO_SIGS);
    _UTChExtList(&ch, SSF_TLS_EXT_SIGNATURE_ALGS, sigsPss384, 1u);
    SSF_ASSERT(_UTChRun(&ch) == UT_CH_ACCEPTED);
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
    SSF_ASSERT(SSFTLSDListenerSetCert(&_utLs, _utChainSrv, _utChainSrvLens, 1u, &_utKeySrv));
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
    SSF_ASSERT(_UTChRun(&ch) == UT_CH_ACCEPTED);
    _UTChDone();
    SSFTLSDListenerSetSNICheck(&_utLs, _UTSniCheck, &_utSniCalls);
    _utSniCalls = 0;
    _UTChDefault(&ch, 0);
    _UTChSni(&ch, "Dev-1a.Example", false);
    SSF_ASSERT(_UTChRun(&ch) == UT_CH_ACCEPTED);
    SSF_ASSERT(_utSniCalls == 1u);
    SSF_ASSERT(strcmp(_utSniSeen, "Dev-1a.Example") == 0);
    _UTChDone();
    _UTChDefault(&ch, 0);
    _UTChSni(&ch, "nope.example", false);
    SSF_ASSERT(_UTChRun(&ch) == SSF_TLSD_UT_ALERT_UNRECOGNIZED_NAME);
    SSF_ASSERT(_utSniCalls == 2u);
    _UTChDone();
    /* No server_name: the check is not called */
    _UTChDefault(&ch, 0);
    SSF_ASSERT(_UTChRun(&ch) == UT_CH_ACCEPTED);
    SSF_ASSERT(_utSniCalls == 2u);
    _UTChDone();
    /* Only another name type: as no server_name */
    _UTChDefault(&ch, 0);
    _UTChExt(&ch, SSF_TLS_EXT_SERVER_NAME, sniOther, sizeof(sniOther));
    SSF_ASSERT(_UTChRun(&ch) == UT_CH_ACCEPTED);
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
    /* RFC 1123 labels (audit N3): 1..63 letters, digits, inner hyphens; none reaches the check */
    {
        static const char *bad[] = {
            "_dmarc.example", "dev_1.example", ".example", "dev..example", "-dev.example",
            "dev-.example", "dev.-example", "dev.example-",
            "a123456789b123456789c123456789d123456789e123456789f123456789abcd.example" };
        uint8_t k;

        for (k = 0; k < (uint8_t)(sizeof(bad) / sizeof(bad[0])); k++)
        {
            _UTChDefault(&ch, 0);
            _UTChSni(&ch, bad[k], false);
            SSF_ASSERT(_UTChRun(&ch) == SSF_TLS_ALERT_ILLEGAL_PARAMETER);
            _UTChDone();
        }
    }
    SSF_ASSERT(_utSniCalls == 2u);
    /* Taken: a 63-character label, a digit first, inner hyphens, one label */
    {
        static const char *good[] = {
            "a123456789b123456789c123456789d123456789e123456789f123456789abc.example",
            "1dev.example", "d-e--v.example", "localhost", "a.b" };
        uint8_t k;

        for (k = 0; k < (uint8_t)(sizeof(good) / sizeof(good[0])); k++)
        {
            _UTChDefault(&ch, 0);
            _UTChSni(&ch, good[k], false);
            SSF_ASSERT(_UTChRun(&ch) == UT_CH_ACCEPTED);
            SSF_ASSERT(strcmp(_utSniSeen, good[k]) == 0);
            _UTChDone();
        }
        SSF_ASSERT(_utSniCalls == (2u + (sizeof(good) / sizeof(good[0]))));
    }
    /* The check calling its child's transport: refused, the handshake goes on (audit N5) */
    for (_utReenter = 1u; _utReenter <= 4u; _utReenter++)
    {
        _UTChDefault(&ch, 0);
        _UTChSni(&ch, "dev.example", false);
        SSF_ASSERT(_UTChRun(&ch) == UT_CH_ACCEPTED);
        SSF_ASSERT(SSFTLSDConnGetState(&_utConn[0]) == SSF_TLSD_CONN_HANDSHAKE);
        _UTChDone();
    }
    _utReenter = 0;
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
    SSF_ASSERT(_UTChRun(&ch) == UT_CH_ACCEPTED);
    SSF_ASSERT(_utConn[0].alpnIndex == SSF_TLSD_ALPN_NONE);
    _UTChDone();
    SSF_ASSERT(SSFTLSDListenerSetALPN(&_utLs, protos, 2u));
    /* The server's first protocol the client lists */
    _UTChDefault(&ch, 0);
    _UTChExt(&ch, SSF_TLS_EXT_ALPN, alpnMqttHttp, sizeof(alpnMqttHttp));
    SSF_ASSERT(_UTChRun(&ch) == UT_CH_ACCEPTED);
    SSF_ASSERT(_utConn[0].alpnIndex == 0u);
    _UTChDone();
    /* None in common; the client sends none; malformed */
    _UTChDefault(&ch, 0);
    _UTChExt(&ch, SSF_TLS_EXT_ALPN, alpnX, sizeof(alpnX));
    SSF_ASSERT(_UTChRun(&ch) == SSF_TLS_ALERT_NO_APPLICATION_PROTOCOL);
    _UTChDone();
    _UTChDefault(&ch, 0);
    SSF_ASSERT(_UTChRun(&ch) == UT_CH_ACCEPTED);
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
/* Server flight helpers: records the child sent, and the RFC 8448 client side                   */
/* --------------------------------------------------------------------------------------------- */
/* The RFC 8448 server key is RSA, signing RSA-PSS */
#define UT_R8_PSS ((SSF_RSA_ANY_ENABLED == 1) && (SSF_RSA_CONFIG_ENABLE_PSS == 1))
static SSFPKey_t _utKeyR8;
static const uint8_t *const _utChainR8[] = { _utR8sCert };
static const uint32_t _utChainR8Lens[] = { sizeof(_utR8sCert) };

/* Calls recv() on child i until it returns other than WANT_WRITE; counts the calls */
static SSFNetIOResult_t _UTPump(uint32_t i, uint32_t *callsOut)
{
    SSFNetIOResult_t r;
    uint32_t calls = 0;

    do
    {
        r = _UTRecv(&_utConn[i]);
        calls++;
        SSF_ASSERT(calls < 10000u);
    } while (r == SSF_NET_IO_WANT_WRITE);
    if (callsOut != NULL) *callsOut = calls;
    return r;
}

/* Returns the length of the record at tx[off] (header included), checking its framing */
static size_t _UTRecordAt(uint32_t i, size_t off, uint8_t ct, size_t maxFrag)
{
    size_t fragLen;

    SSF_ASSERT((off + 5u) <= _utSock[i].txLen);
    SSF_ASSERT(_utSock[i].tx[off] == ct);
    SSF_ASSERT((_utSock[i].tx[off + 1u] == 0x03u) && (_utSock[i].tx[off + 2u] == 0x03u));
    fragLen = (((size_t)_utSock[i].tx[off + 3u]) << 8) | _utSock[i].tx[off + 4u];
    SSF_ASSERT((fragLen > 0u) && (fragLen <= maxFrag));
    SSF_ASSERT((off + 5u + fragLen) <= _utSock[i].txLen);
    return 5u + fragLen;
}

/* Sets up a record state from an RFC 8448 traffic secret (AES-128-GCM-SHA256) */
static void _UTR8State(SSFTLSRecordState_t *st, const uint8_t *secret)
{
    uint8_t key[16];
    uint8_t iv[SSF_TLS_IV_SIZE];

    SSFTLSDeriveTrafficKeys(SSF_HMAC_HASH_SHA256, secret, 32u, key, sizeof(key), iv, sizeof(iv));
    memset(st, 0, sizeof(*st));
    SSFTLSRecordStateInit(st, SSF_TLS_CS_AES_128_GCM_SHA256, key, sizeof(key), iv, sizeof(iv));
}

/* Opens the protected records at tx[off..txLen), all of type ct, into ptOut; returns its length */
static size_t _UTOpen(uint32_t i, size_t off, SSFTLSRecordState_t *st, uint8_t ct,
                      uint8_t *ptOut, size_t ptSize)
{
    size_t got = 0;

    while (off < _utSock[i].txLen)
    {
        size_t recLen = _UTRecordAt(i, off, SSF_TLS_CT_APPLICATION, 16384u + 256u);
        size_t n = 0;
        uint8_t type = 0;

        SSF_ASSERT(SSFTLSRecordDecrypt(st, &_utSock[i].tx[off], &_utSock[i].tx[off + 5u],
                                       recLen - 5u, &ptOut[got], ptSize - got, &n, &type));
        SSF_ASSERT(type == ct);
        got += n;
        off += recLen;
    }
    return got;
}

/* Sets RFC 8448's certificate, injects its random, X25519 key, suite; all: EE, signature too */
static void _UTR8Inject(bool isAll)
{
    /* ssfpkey refuses RSA-1024; the key never signs here and SetCert reads only n and e */
    SSF_ASSERT(!SSFPKeyDecodeDER(_utR8sRsaKey, sizeof(_utR8sRsaKey), &_utKeyR8));
    memset(&_utKeyR8, 0, sizeof(_utKeyR8));
    _utKeyR8.type = SSF_PKEY_TYPE_RSA;
    _utKeyR8.rsaDer = _utR8sRsaKey;
    _utKeyR8.rsaDerLen = sizeof(_utR8sRsaKey);
    SSF_ASSERT(SSFTLSDListenerSetCert(&_utLs, _utChainR8, _utChainR8Lens, 1u, &_utKeyR8));
    memset(&_ssftlsdUTInject, 0, sizeof(_ssftlsdUTInject));
    _ssftlsdUTInject.random = &_utR8ShRecord[11];
    _ssftlsdUTInject.x25519Priv = _utR8sX25519Priv;
    _ssftlsdUTInject.suite = SSF_TLS_CS_AES_128_GCM_SHA256;
    if (isAll)
    {
        _ssftlsdUTInject.ee = _utR8sEE;
        _ssftlsdUTInject.eeLen = (uint16_t)sizeof(_utR8sEE);
        _ssftlsdUTInject.sig = _utR8sCVSig;
        _ssftlsdUTInject.sigLen = (uint16_t)sizeof(_utR8sCVSig);
    }
}

/* Accepts child 0 and sends it RFC 8448's ClientHello record */
static void _UTR8Hello(void)
{
    static const uint8_t hdr[5] = { 0x16u, 0x03u, 0x01u, 0x00u, 0xc4u };

    SSF_ASSERT(sizeof(_utR8ClientHello) == 0xc4u);
    _UTAccept(0);
    _UTSockQueue(&_utSock[0], hdr, sizeof(hdr));
    _UTSockQueue(&_utSock[0], _utR8ClientHello, sizeof(_utR8ClientHello));
}

/* Queues msg to child 0 as one record under RFC 8448's client handshake keys */
static void _UTR8QueueClientHs(const uint8_t *msg, size_t msgLen)
{
    SSFTLSRecordState_t st;
    uint8_t rec[128];
    size_t recLen = 0;

    _UTR8State(&st, _utR8CHsTraffic);
    SSF_ASSERT(SSFTLSRecordEncrypt(&st, SSF_TLS_CT_HANDSHAKE, msg, msgLen, rec, sizeof(rec),
                                   &recLen));
    SSFTLSRecordStateDeInit(&st);
    _UTSockQueue(&_utSock[0], rec, recLen);
}

/* Returns the description of the one alert at tx[off] under RFC 8448's server app keys */
static uint8_t _UTR8Alert(size_t off)
{
    SSFTLSRecordState_t st;
    uint8_t pt[8];

    _UTR8State(&st, _utR8SApTraffic);
    SSF_ASSERT(_UTOpen(0, off, &st, SSF_TLS_CT_ALERT, pt, sizeof(pt)) == 2u);
    SSFTLSRecordStateDeInit(&st);
    SSF_ASSERT(pt[0] == 2u);
    return pt[1];
}

/* RFC 8448's client Finished message, opened from its protected record */
static void _UTR8ClientFinished(uint8_t finOut[4u + 32u])
{
    SSFTLSRecordState_t st;
    uint8_t pt[64];
    size_t n = 0;
    uint8_t type = 0;

    _UTR8State(&st, _utR8CHsTraffic);
    SSF_ASSERT(SSFTLSRecordDecrypt(&st, _utR8ClientFinRecord, &_utR8ClientFinRecord[5],
                                   sizeof(_utR8ClientFinRecord) - 5u, pt, sizeof(pt), &n, &type));
    SSFTLSRecordStateDeInit(&st);
    SSF_ASSERT((n == (4u + 32u)) && (type == SSF_TLS_CT_HANDSHAKE));
    SSF_ASSERT((pt[0] == SSF_TLS_HS_FINISHED) && (pt[3] == 32u));
    memcpy(finOut, pt, n);
}

#if UT_R8_PSS
/* --------------------------------------------------------------------------------------------- */
/* RFC 8448 3 server side, byte for byte (D11 layer 1, D11a), and the client Finished checks.    */
/* --------------------------------------------------------------------------------------------- */
static void _SSFTLSDUnitTestRfc8448(void)
{
    static const uint8_t ccs[6] = { 0x14u, 0x03u, 0x03u, 0x00u, 0x01u, 0x01u };
    uint8_t buf[64];
    uint8_t fin[4u + 32u];
    uint8_t pt[64];
    size_t n = 0;
    uint32_t calls = 0;
    SSFTLSRecordState_t st;
    SSFNetIOResult_t r;
    size_t flightEnd;
    uint32_t k;

    _UTSetup(UT_TLSD_LONG);
    _UTR8Inject(true);
    _UTR8Hello();
    /* Paced: the key exchange, then the signature, each ends its call (R2) */
    SSF_ASSERT(_UTRecv(&_utConn[0]) == SSF_NET_IO_WANT_WRITE);
    SSF_ASSERT(_utSock[0].txLen == 0u);
    SSF_ASSERT(_UTRecv(&_utConn[0]) == SSF_NET_IO_WANT_WRITE);
    SSF_ASSERT(_UTSent(0, _utR8ShRecord, sizeof(_utR8ShRecord), NULL, 0));
    SSF_ASSERT(_UTRecv(&_utConn[0]) == SSF_NET_IO_WANT_READ);
    SSF_ASSERT(_UTSent(0, _utR8ShRecord, sizeof(_utR8ShRecord), _utR8FlightRecord,
                       sizeof(_utR8FlightRecord)));
    SSF_ASSERT(_utLs.holder[0] == &_utConn[0]);
    /* The trace's client Finished completes it; the permit is returned */
    _UTSockQueue(&_utSock[0], _utR8ClientFinRecord, sizeof(_utR8ClientFinRecord));
    SSF_ASSERT(_UTRecv(&_utConn[0]) == SSF_NET_IO_WANT_READ);
    SSF_ASSERT(SSFTLSDConnGetState(&_utConn[0]) == SSF_TLSD_CONN_CONNECTED);
    SSF_ASSERT(_utLs.holder[0] == NULL);
    /* The trace's client application data, then the server's under its application secret */
    _UTSockQueue(&_utSock[0], _utR8ClientAppRecord, sizeof(_utR8ClientAppRecord));
    SSF_ASSERT(_utConn[0].transport.recv(&_utConn[0].transport, buf, sizeof(buf), &n) ==
               SSF_NET_IO_SUCCESS);
    SSF_ASSERT((n == sizeof(_utR8AppData)) && (memcmp(buf, _utR8AppData, n) == 0));
    flightEnd = _utSock[0].txLen;
    SSF_ASSERT(_utConn[0].transport.send(&_utConn[0].transport, _utR8AppData,
                                         sizeof(_utR8AppData), &n) == SSF_NET_IO_SUCCESS);
    SSF_ASSERT(n == sizeof(_utR8AppData));
    _UTR8State(&st, _utR8SApTraffic);
    SSF_ASSERT(_UTOpen(0, flightEnd, &st, SSF_TLS_CT_APPLICATION, pt, sizeof(pt)) ==
               sizeof(_utR8AppData));
    SSF_ASSERT(memcmp(pt, _utR8AppData, sizeof(_utR8AppData)) == 0);
    /* The trace's client close_notify is answered with one under the next record number */
    flightEnd = _utSock[0].txLen;
    _UTSockQueue(&_utSock[0], _utR8ClientAlertRecord, sizeof(_utR8ClientAlertRecord));
    SSF_ASSERT(_utConn[0].transport.recv(&_utConn[0].transport, buf, sizeof(buf), &n) ==
               SSF_NET_IO_CLOSED);
    SSF_ASSERT(_UTOpen(0, flightEnd, &st, SSF_TLS_CT_ALERT, pt, sizeof(pt)) == 2u);
    SSF_ASSERT((pt[0] == 1u) && (pt[1] == 0u));
    SSFTLSRecordStateDeInit(&st);
    _utConn[0].transport.close(&_utConn[0].transport);

    /* A close_notify in place of the client Finished aborts the handshake: not a close */
    _UTR8Hello();
    SSF_ASSERT(_UTPump(0, NULL) == SSF_NET_IO_WANT_READ);
    {
        static const uint8_t closeNotify[2] = { 1u, SSF_TLS_ALERT_CLOSE_NOTIFY };
        uint8_t rec[64];
        size_t recLen = 0;

        _UTR8State(&st, _utR8CHsTraffic);
        SSF_ASSERT(SSFTLSRecordEncrypt(&st, SSF_TLS_CT_ALERT, closeNotify, sizeof(closeNotify),
                                       rec, sizeof(rec), &recLen));
        SSFTLSRecordStateDeInit(&st);
        _UTSockQueue(&_utSock[0], rec, recLen);
    }
    SSF_ASSERT(_UTRecv(&_utConn[0]) == SSF_NET_IO_ERROR);
    SSF_ASSERT(SSFTLSDConnGetState(&_utConn[0]) == SSF_TLSD_CONN_ERROR);
    _utConn[0].transport.close(&_utConn[0].transport);

    /* A change_cipher_spec before the client Finished is skipped (RFC 8446 5) */
    _UTR8Hello();
    SSF_ASSERT(_UTPump(0, NULL) == SSF_NET_IO_WANT_READ);
    _UTSockQueue(&_utSock[0], ccs, sizeof(ccs));
    _UTSockQueue(&_utSock[0], _utR8ClientFinRecord, sizeof(_utR8ClientFinRecord));
    SSF_ASSERT(_UTRecv(&_utConn[0]) == SSF_NET_IO_WANT_READ);
    SSF_ASSERT(SSFTLSDConnGetState(&_utConn[0]) == SSF_TLSD_CONN_CONNECTED);
    _utConn[0].transport.close(&_utConn[0].transport);

    /* The inner transport takes 7 bytes per send(): the same bytes, sent in pieces */
    _utSock[0].txCap = 7u;
    _UTR8Hello();
    SSF_ASSERT(_UTPump(0, &calls) == SSF_NET_IO_WANT_READ);
    SSF_ASSERT(calls > 3u);
    SSF_ASSERT(_UTSent(0, _utR8ShRecord, sizeof(_utR8ShRecord), _utR8FlightRecord,
                       sizeof(_utR8FlightRecord)));
    _utSock[0].txCap = 0;
    _utConn[0].transport.close(&_utConn[0].transport);

    /* Client Finished: a wrong verify_data, a wrong length, another message, bytes after it */
    for (k = 0; k < 4u; k++)
    {
        static const uint8_t certMsg[4] = { SSF_TLS_HS_CERTIFICATE, 0u, 0u, 0u };
        static const uint8_t descs[4] = { SSF_TLS_ALERT_DECRYPT_ERROR, SSF_TLS_ALERT_DECODE_ERROR,
                                          SSF_TLS_ALERT_UNEXPECTED_MSG,
                                          SSF_TLS_ALERT_UNEXPECTED_MSG };
        size_t finLen = sizeof(fin);

        _UTR8ClientFinished(fin);
        _UTR8Hello();
        SSF_ASSERT(_UTPump(0, NULL) == SSF_NET_IO_WANT_READ);
        flightEnd = _utSock[0].txLen;
        if (k == 0u) fin[4 + 31] ^= 0x01u;
        if (k == 1u) { fin[3] = 31u; finLen = 4u + 31u; }
        if (k == 2u) { memcpy(fin, certMsg, sizeof(certMsg)); finLen = sizeof(certMsg); }
        if (k == 3u)
        {
            uint8_t two[sizeof(fin) + sizeof(certMsg)];

            memcpy(two, fin, sizeof(fin));
            memcpy(&two[sizeof(fin)], certMsg, sizeof(certMsg));
            _UTR8QueueClientHs(two, sizeof(two));
        }
        else _UTR8QueueClientHs(fin, finLen);
        r = _UTRecv(&_utConn[0]);
        SSF_ASSERT(r == SSF_NET_IO_ERROR);
        SSF_ASSERT(SSFTLSDConnGetState(&_utConn[0]) == SSF_TLSD_CONN_ERROR);
        SSF_ASSERT(_utLs.holder[0] == NULL);
        SSF_ASSERT(_UTR8Alert(flightEnd) == descs[k]);
        _utConn[0].transport.close(&_utConn[0].transport);
    }
    memset(&_ssftlsdUTInject, 0, sizeof(_ssftlsdUTInject));
    _UTTeardown();
}
#endif /* UT_R8_PSS */

#if UT_SRV_P256
/* --------------------------------------------------------------------------------------------- */
/* The server's own EE, Certificate, signature, Finished, opened with RFC 8448's keys.           */
/* --------------------------------------------------------------------------------------------- */
static void _SSFTLSDUnitTestFlight(void)
{
    /* Answers to the trace's server_name and record_size_limit (largest record + 1) */
    static const uint8_t eeExpected[] = { 0x08u, 0x00u, 0x00u, 0x0cu, 0x00u, 0x0au, 0x00u, 0x00u,
                                          0x00u, 0x00u, 0x00u, 0x1cu, 0x00u, 0x02u,
                                          (uint8_t)((SSF_TLSD_CONFIG_MAX_RECV_RECORD + 1u) >> 8),
                                          (uint8_t)((SSF_TLSD_CONFIG_MAX_RECV_RECORD + 1u) &
                                                    0xFFu) };
    static const char ctxStr[] = "TLS 1.3, server CertificateVerify";
    static uint8_t pt[4096];
    uint8_t content[64u + sizeof(ctxStr) + 32u];
    uint8_t h[32];
    uint8_t th[32];
    uint8_t vd[32];
    uint8_t fin[4u + 32u];
    SSFTLSTranscript_t t;
    SSFTLSRecordState_t st;
    size_t ptLen;
    size_t certLen;
    size_t off;
    size_t sigLen;

    _UTSetup(UT_TLSD_LONG);
    /* The trace's random, X25519 key and suite; the setup's P-256 certificate signs */
    memset(&_ssftlsdUTInject, 0, sizeof(_ssftlsdUTInject));
    _ssftlsdUTInject.random = &_utR8ShRecord[11];
    _ssftlsdUTInject.x25519Priv = _utR8sX25519Priv;
    _ssftlsdUTInject.suite = SSF_TLS_CS_AES_128_GCM_SHA256;
    _UTR8Hello();
    SSF_ASSERT(_UTPump(0, NULL) == SSF_NET_IO_WANT_READ);
    SSF_ASSERT(memcmp(_utSock[0].tx, _utR8ShRecord, sizeof(_utR8ShRecord)) == 0);
    _UTR8State(&st, _utR8SHsTraffic);
    ptLen = _UTOpen(0, sizeof(_utR8ShRecord), &st, SSF_TLS_CT_HANDSHAKE, pt, sizeof(pt));
    SSFTLSRecordStateDeInit(&st);

    /* EncryptedExtensions, then the Certificate */
    SSF_ASSERT(memcmp(pt, eeExpected, sizeof(eeExpected)) == 0);
    off = sizeof(eeExpected);
    certLen = 4u + 4u + 3u + sizeof(_utClientP256Cert) + 2u;
    SSF_ASSERT((pt[off] == SSF_TLS_HS_CERTIFICATE) && (pt[off + 4u] == 0u));
    SSF_ASSERT(memcmp(&pt[off + 11u], _utClientP256Cert, sizeof(_utClientP256Cert)) == 0);
    SSF_ASSERT((pt[off + certLen - 2u] == 0u) && (pt[off + certLen - 1u] == 0u));
    off += certLen;

    /* CertificateVerify verifies with the certificate's key over this transcript */
    SSFTLSTranscriptInit(&t, SSF_HMAC_HASH_SHA256);
    SSFTLSTranscriptUpdate(&t, _utR8ClientHello, sizeof(_utR8ClientHello));
    SSFTLSTranscriptUpdate(&t, &_utR8ShRecord[5], sizeof(_utR8ShRecord) - 5u);
    SSFTLSTranscriptUpdate(&t, pt, off);
    SSFTLSTranscriptHash(&t, th, sizeof(th));
    SSF_ASSERT(pt[off] == SSF_TLS_HS_CERTIFICATE_VERIFY);
    SSF_ASSERT((pt[off + 4u] == 0x04u) && (pt[off + 5u] == 0x03u));
    sigLen = (((size_t)pt[off + 6u]) << 8) | pt[off + 7u];
    memset(content, 0x20, 64);
    memcpy(&content[64], ctxStr, sizeof(ctxStr));
    memcpy(&content[64u + sizeof(ctxStr)], th, sizeof(th));
    SSFSHA256(content, sizeof(content), h, sizeof(h));
    SSF_ASSERT(SSFECDSAVerify(SSF_EC_CURVE_P256, _utKeySrv.pub, _utKeySrv.pubLen, h, sizeof(h),
                              &pt[off + 8u], sigLen));
    SSFTLSTranscriptUpdate(&t, &pt[off], 8u + sigLen);
    off += (8u + sigLen);

    /* Finished under the trace's server handshake secret, and nothing after it */
    SSFTLSTranscriptHash(&t, th, sizeof(th));
    SSFTLSComputeFinished(SSF_HMAC_HASH_SHA256, _utR8SHsTraffic, 32u, th, 32u, vd, 32u);
    SSF_ASSERT((pt[off] == SSF_TLS_HS_FINISHED) && (pt[off + 3u] == 32u));
    SSF_ASSERT(memcmp(&pt[off + 4u], vd, 32u) == 0);
    SSFTLSTranscriptUpdate(&t, &pt[off], 36u);
    SSF_ASSERT((off + 36u) == ptLen);

    /* A client Finished made here completes the handshake */
    SSFTLSTranscriptHash(&t, th, sizeof(th));
    SSFTLSTranscriptDeInit(&t);
    fin[0] = SSF_TLS_HS_FINISHED; fin[1] = 0u; fin[2] = 0u; fin[3] = 32u;
    SSFTLSComputeFinished(SSF_HMAC_HASH_SHA256, _utR8CHsTraffic, 32u, th, 32u, &fin[4], 32u);
    _UTR8QueueClientHs(fin, sizeof(fin));
    SSF_ASSERT(_UTRecv(&_utConn[0]) == SSF_NET_IO_WANT_READ);
    SSF_ASSERT(SSFTLSDConnGetState(&_utConn[0]) == SSF_TLSD_CONN_CONNECTED);
    memset(&_ssftlsdUTInject, 0, sizeof(_ssftlsdUTInject));
    _UTTeardown();
}
#endif /* UT_SRV_P256 */

/* Appends a key_share holding one share of the given bytes */
static void _UTChShareBytes(UTCH_t *ch, uint16_t group, const uint8_t *kx, size_t kxLen)
{
    _UTW16(ch, SSF_TLS_EXT_KEY_SHARE);
    _UTW16(ch, 6u + kxLen);
    _UTW16(ch, 4u + kxLen);
    _UTW16(ch, group);
    _UTW16(ch, kxLen);
    _UTWBytes(ch, kx, kxLen);
}

/* Starts a ClientHello like _UTChDefault() offering only group, with share kx */
static void _UTChGroup(UTCH_t *ch, uint16_t group, const uint8_t *kx, size_t kxLen)
{
    _UTChDefault(ch, UT_CH_NO_GROUPS | UT_CH_NO_SHARE);
    _UTChExtList(ch, SSF_TLS_EXT_SUPPORTED_GROUPS, &group, 1u);
    _UTChShareBytes(ch, group, kx, kxLen);
    _UTChEnd(ch);
}

/* Sends child 0 the ClientHello (one record) and pumps it; returns the result */
static SSFNetIOResult_t _UTChFlight(UTCH_t *ch)
{
    uint8_t hdr[5] = { 0x16u, 0x03u, 0x01u, 0u, 0u };

    _UTAccept(0);
    hdr[3] = (uint8_t)(ch->len >> 8);
    hdr[4] = (uint8_t)ch->len;
    _UTSockQueue(&_utSock[0], hdr, sizeof(hdr));
    _UTSockQueue(&_utSock[0], ch->buf, ch->len);
    return _UTPump(0, NULL);
}

/* A group under test: its share's parts and the server's share length */
typedef struct
{
    uint16_t group;
    uint16_t ecLen;                  /* The ECDHE part's length (X25519 32, else a point) */
    uint16_t ekLen;                  /* The ML-KEM key's length, 0 for none */
    uint16_t serverLen;              /* The server share's length */
    bool isEcFirst;                  /* The ECDHE part comes first */
} UTGroup_t;

/* Fills kx with a valid client share for u: a fresh key of each part */
static void _UTMakeShare(const UTGroup_t *u, uint8_t *kx)
{
    uint8_t *ec = u->isEcFirst ? kx : &kx[u->ekLen];
    uint8_t priv[48];
    size_t pubLen = 0;

    if (u->ecLen == 32u) SSF_ASSERT(SSFX25519KeyGen(priv, ec));
    else
    {
        SSF_ASSERT(SSFECDSAKeyGen((u->ecLen == 65u) ? SSF_EC_CURVE_P256 : SSF_EC_CURVE_P384, priv,
                                  sizeof(priv), ec, u->ecLen, &pubLen));
        SSF_ASSERT(pubLen == u->ecLen);
    }
#if SSF_MLKEM_ENABLE
    if (u->ekLen != 0u)
    {
        uint8_t seed[SSF_MLKEM_SEED_SIZE];

        SSF_ASSERT(SSFMLKEMKeyGen((u->ekLen == SSF_MLKEM_768_EK_SIZE) ? SSF_MLKEM_PARAM_768 :
                                  SSF_MLKEM_PARAM_1024, u->isEcFirst ? &kx[u->ecLen] : kx,
                                  u->ekLen, seed));
    }
#endif
}

/* --------------------------------------------------------------------------------------------- */
/* Each group with valid and invalid shares, compatibility CCS, record_size_limit honored.       */
/* --------------------------------------------------------------------------------------------- */
static void _SSFTLSDUnitTestKeyExchange(void)
{
    static const UTGroup_t groups[] = {
        { SSF_TLS_GROUP_X25519, 32u, 0u, 32u, true },
#if SSF_EC_CONFIG_ENABLE_P256 == 1
        { SSF_TLS_GROUP_SECP256R1, 65u, 0u, 65u, true },
#endif
#if SSF_EC_CONFIG_ENABLE_P384 == 1
        { SSF_TLS_GROUP_SECP384R1, 97u, 0u, 97u, true },
#endif
#if SSF_MLKEM_CONFIG_ENABLE_768 == 1
        { SSF_TLS_GROUP_X25519MLKEM768, 32u, SSF_MLKEM_768_EK_SIZE,
          SSF_MLKEM_768_CT_SIZE + 32u, false },
#if SSF_EC_CONFIG_ENABLE_P256 == 1
        { SSF_TLS_GROUP_SECP256R1MLKEM768, 65u, SSF_MLKEM_768_EK_SIZE,
          65u + SSF_MLKEM_768_CT_SIZE, true },
#endif
#endif
#if (SSF_MLKEM_CONFIG_ENABLE_1024 == 1) && (SSF_EC_CONFIG_ENABLE_P384 == 1)
        { SSF_TLS_GROUP_SECP384R1MLKEM1024, 97u, SSF_MLKEM_1024_EK_SIZE,
          97u + SSF_MLKEM_1024_CT_SIZE, true },
#endif
    };
    static uint8_t kx[SSF_TLSD_SHARE_SIZE];
    static const uint8_t rslExt[2] = { 0x00u, 64u };
    UTCH_t ch;
    size_t g;

    _UTSetup(UT_TLSD_LONG);
    for (g = 0; g < (sizeof(groups) / sizeof(groups[0])); g++)
    {
        const UTGroup_t *u = &groups[g];
        size_t kxLen = u->ecLen + u->ekLen;
        uint8_t *ec = u->isEcFirst ? kx : &kx[u->ekLen];
        uint8_t *ek = u->isEcFirst ? &kx[u->ecLen] : kx;
        static uint8_t sh[SSF_TLSD_SHARE_SIZE + 128u];
        size_t shLen;
        size_t shOff;
        size_t off;
        size_t recLen;
        uint8_t bad;

        _UTMakeShare(u, kx);
        _UTChGroup(&ch, u->group, kx, kxLen);
        SSF_ASSERT(_UTChFlight(&ch) == SSF_NET_IO_WANT_READ);
        SSF_ASSERT(SSFTLSDConnGetState(&_utConn[0]) == SSF_TLSD_CONN_HANDSHAKE);
        /* ServerHello, in records of the send limit: the group and a share of its size */
        shLen = 0;
        off = 0;
        while (_utSock[0].tx[off] == SSF_TLS_CT_HANDSHAKE)
        {
            recLen = _UTRecordAt(0, off, SSF_TLS_CT_HANDSHAKE, SSF_TLSD_CONFIG_MAX_SEND_RECORD);
            memcpy(&sh[shLen], &_utSock[0].tx[off + 5u], recLen - 5u);
            shLen += (recLen - 5u);
            off += recLen;
        }
        SSF_ASSERT((sh[0] == SSF_TLS_HS_SERVER_HELLO) && (sh[38] == 32u));
        SSF_ASSERT(memcmp(&sh[39], ch.buf + 39u, 32u) == 0);
        shOff = 4u + 2u + 32u + 1u + 32u + 2u + 1u + 2u;
        SSF_ASSERT((sh[shOff] == 0x00u) && (sh[shOff + 1u] == 0x33u));
        SSF_ASSERT((((size_t)sh[shOff + 4u] << 8) | sh[shOff + 5u]) == u->group);
        SSF_ASSERT((((size_t)sh[shOff + 6u] << 8) | sh[shOff + 7u]) == u->serverLen);
        SSF_ASSERT(shLen == (shOff + 8u + u->serverLen + 6u));
        /* Then the compatibility change_cipher_spec, then protected records */
        SSF_ASSERT(_UTRecordAt(0, off, SSF_TLS_CT_CHANGE_CIPHER, 1u) == 6u);
        off += 6u;
        while (off < _utSock[0].txLen)
        {
            off += _UTRecordAt(0, off, SSF_TLS_CT_APPLICATION, 16384u + 256u);
        }
        _utConn[0].transport.close(&_utConn[0].transport);

        /* Invalid: X25519 zeros, a point off the curve, an ML-KEM coefficient >= q (7.2) */
        for (bad = 0; bad < ((u->ekLen != 0u) ? 2u : 1u); bad++)
        {
            _UTMakeShare(u, kx);
            if (bad == 0u)
            {
                if (u->ecLen == 32u) memset(ec, 0, 32u);
                else ec[u->ecLen - 1u] ^= 0x01u;
            }
            else memset(ek, 0xFF, 3u);
            _UTChGroup(&ch, u->group, kx, kxLen);
            SSF_ASSERT(_UTChFlight(&ch) == SSF_NET_IO_ERROR);
            SSF_ASSERT((_utSock[0].txLen == 7u) &&
                       (_utSock[0].tx[6] == SSF_TLS_ALERT_ILLEGAL_PARAMETER));
            _utConn[0].transport.close(&_utConn[0].transport);
        }
    }

    /* close() with the flight part-sent in 63-byte records: nothing follows, so no record */
    /* comes between a message's fragments (RFC 8446 5.1, audit T21)                      */
    SSF_ASSERT(SSFX25519KeyGen(kx, &kx[32]));
    _UTChDefault(&ch, UT_CH_NO_GROUPS | UT_CH_NO_SHARE);
    {
        uint16_t gx = SSF_TLS_GROUP_X25519;
        size_t txAt;
        uint32_t k;

        _UTChExtList(&ch, SSF_TLS_EXT_SUPPORTED_GROUPS, &gx, 1u);
        _UTChShareBytes(&ch, SSF_TLS_GROUP_X25519, &kx[32], 32u);
        _UTChExt(&ch, SSF_TLSD_UT_EXT_RSL, rslExt, sizeof(rslExt));
        _UTChEnd(&ch);
        _utSock[0].txCap = 50u;
        _UTAccept(0);
        {
            uint8_t hdr[5] = { 0x16u, 0x03u, 0x01u, (uint8_t)(ch.len >> 8), (uint8_t)ch.len };

            _UTSockQueue(&_utSock[0], hdr, sizeof(hdr));
            _UTSockQueue(&_utSock[0], ch.buf, ch.len);
        }
        /* One recv() at a time: each short write stops the flight with WANT_WRITE */
        for (k = 0; (k < 2000u) && (!_utConn[0].rec.hsSendMid); k++) (void)_UTRecv(&_utConn[0]);
        SSF_ASSERT(_utConn[0].rec.hsSendMid);
        txAt = _utSock[0].txLen;
        _utConn[0].transport.close(&_utConn[0].transport);
        SSF_ASSERT(_utSock[0].txLen == txAt);
        _utSock[0].txCap = 0;

        /* A failure while a message is part-sent sends no alert either: the flag is set here */
        /* by hand, as only a local send error could fail there                              */
        {
            static const uint8_t forged[5u + 32u] = { 0x17u, 0x03u, 0x03u, 0x00u, 32u, 0xa5u };

            SSF_ASSERT(_UTChFlight(&ch) == SSF_NET_IO_WANT_READ);
            _utConn[0].rec.hsSendMid = true;
            txAt = _utSock[0].txLen;
            _UTSockQueue(&_utSock[0], forged, sizeof(forged));
            SSF_ASSERT(_UTRecv(&_utConn[0]) == SSF_NET_IO_ERROR);
            SSF_ASSERT(_utSock[0].txLen == txAt);
            _utConn[0].transport.close(&_utConn[0].transport);
        }
    }

    /* The last flight record, which holds the Finished, part-written when the connection is */
    /* given up: it is finished, but no alert follows, as the send key changes after it      */
    /* (audit TLS-1); k 0 by close(), k 1 by a failure                                       */
    {
        uint16_t gx = SSF_TLS_GROUP_X25519;
        size_t txAt;
        size_t rest;
        uint32_t k;
        uint32_t n;
        bool seenMid;

        for (k = 0; k < 2u; k++)
        {
            SSF_ASSERT(SSFX25519KeyGen(kx, &kx[32]));
            _UTChDefault(&ch, UT_CH_NO_GROUPS | UT_CH_NO_SHARE);
            _UTChExtList(&ch, SSF_TLS_EXT_SUPPORTED_GROUPS, &gx, 1u);
            _UTChShareBytes(&ch, SSF_TLS_GROUP_X25519, &kx[32], 32u);
            _UTChExt(&ch, SSF_TLSD_UT_EXT_RSL, rslExt, sizeof(rslExt));
            _UTChEnd(&ch);
            _utSock[0].txCap = 7u;
            _UTAccept(0);
            {
                uint8_t hdr[5] = { 0x16u, 0x03u, 0x01u, (uint8_t)(ch.len >> 8),
                                   (uint8_t)ch.len };

                _UTSockQueue(&_utSock[0], hdr, sizeof(hdr));
                _UTSockQueue(&_utSock[0], ch.buf, ch.len);
            }
            seenMid = false;
            for (n = 0; n < 20000u; n++)
            {
                (void)_UTRecv(&_utConn[0]);
                if (_utConn[0].rec.hsSendMid) seenMid = true;
                else if (seenMid && _utConn[0].rec.io.sendPending) break;
            }
            SSF_ASSERT(seenMid && _utConn[0].rec.io.sendPending &&
                       (_utConn[0].rec.io.sendPos > 0u) && (!_utConn[0].rec.connected));
            rest = _utConn[0].rec.io.sendTotal - _utConn[0].rec.io.sendPos;
            txAt = _utSock[0].txLen;
            _utSock[0].txCap = 0;
            if (k == 0u) _utConn[0].transport.close(&_utConn[0].transport);
            else
            {
                (void)SSFTLSRecFail(&_utConn[0].rec);
                _utConn[0].transport.close(&_utConn[0].transport);
            }
            SSF_ASSERT(_utSock[0].txLen == (txAt + rest));
        }
    }

    /* record_size_limit 64: every protected record carries at most 63 bytes; the plaintext */
    /* ServerHello is not subject to it and goes whole in one record (RFC 8449 4, T12)       */
    SSF_ASSERT(SSFX25519KeyGen(kx, &kx[32]));
    _UTChDefault(&ch, UT_CH_NO_GROUPS | UT_CH_NO_SHARE);
    {
        uint16_t gx = SSF_TLS_GROUP_X25519;

        _UTChExtList(&ch, SSF_TLS_EXT_SUPPORTED_GROUPS, &gx, 1u);
    }
    _UTChShareBytes(&ch, SSF_TLS_GROUP_X25519, &kx[32], 32u);
    _UTChExt(&ch, SSF_TLSD_UT_EXT_RSL, rslExt, sizeof(rslExt));
    _UTChEnd(&ch);
    SSF_ASSERT(_UTChFlight(&ch) == SSF_NET_IO_WANT_READ);
    {
        size_t off = 0;
        uint32_t records = 0;

        SSF_ASSERT(_utSock[0].tx[0] == SSF_TLS_CT_HANDSHAKE);
        SSF_ASSERT(_utSock[0].tx[5] == SSF_TLS_HS_SERVER_HELLO);
        SSF_ASSERT((((size_t)_utSock[0].tx[3] << 8) | _utSock[0].tx[4]) ==
                   (4u + (((size_t)_utSock[0].tx[7] << 8) | _utSock[0].tx[8])));
        SSF_ASSERT(_utSock[0].tx[6] == 0u);
        off = _UTRecordAt(0, 0, SSF_TLS_CT_HANDSHAKE, 16384u);
        SSF_ASSERT(off > (5u + 63u));
        while (off < _utSock[0].txLen)
        {
            uint8_t ct = _utSock[0].tx[off];

            off += _UTRecordAt(0, off, ct, (ct == SSF_TLS_CT_APPLICATION) ? (64u + 16u) : 63u);
            records++;
        }
        SSF_ASSERT(records > 8u);
    }
    _utConn[0].transport.close(&_utConn[0].transport);
    _UTTeardown();
}

#if (SSF_EC_CONFIG_ENABLE_P256 == 1) && UT_R8_PSS
/* --------------------------------------------------------------------------------------------- */
/* RFC 8448 5 server side, with its HelloRetryRequest, byte for byte (D11b).                     */
/* --------------------------------------------------------------------------------------------- */
static void _SSFTLSDUnitTestRfc8448Hrr(void)
{
    static const uint8_t hdr1[5] = { 0x16u, 0x03u, 0x01u, 0x00u, 0xb4u };
    static const uint8_t hdr2[5] = { 0x16u, 0x03u, 0x03u, 0x02u, 0x00u };
    uint8_t buf[16];
    size_t n = 0;
    size_t off;

    SSF_ASSERT(sizeof(_utR8s5ClientHello) == 0xb4u);
    SSF_ASSERT(sizeof(_utR8s5ClientHello2) == 0x200u);
    /* The trace's 114-byte cookie follows key_share in its HelloRetryRequest */
    SSF_ASSERT((_utR8s5HrrRecord[56] == 0x2cu) && (_utR8s5HrrRecord[60] == 114u));
    _UTSetup(UT_TLSD_LONG);
    _UTR8Inject(false);
    _ssftlsdUTInject.random = &_utR8s5ShRecord[11];
    _ssftlsdUTInject.x25519Priv = NULL;
    _ssftlsdUTInject.group = SSF_TLS_GROUP_SECP256R1;
    _ssftlsdUTInject.cookie = &_utR8s5HrrRecord[61];
    _ssftlsdUTInject.cookieLen = 114u;
    _ssftlsdUTInject.ecPriv = _utR8s5ServerP256Priv;
    _ssftlsdUTInject.ee = _utR8s5EE;
    _ssftlsdUTInject.eeLen = (uint16_t)sizeof(_utR8s5EE);
    _ssftlsdUTInject.sig = _utR8s5CVSig;
    _ssftlsdUTInject.sigLen = (uint16_t)sizeof(_utR8s5CVSig);
    _UTAccept(0);
    _UTSockQueue(&_utSock[0], hdr1, sizeof(hdr1));
    _UTSockQueue(&_utSock[0], _utR8s5ClientHello, sizeof(_utR8s5ClientHello));
    /* The HelloRetryRequest is no crypto step: sent at once, then ClientHello2 is awaited */
    SSF_ASSERT(_UTRecv(&_utConn[0]) == SSF_NET_IO_WANT_READ);
    SSF_ASSERT(_UTSent(0, _utR8s5HrrRecord, sizeof(_utR8s5HrrRecord), NULL, 0));
    SSF_ASSERT(_utLs.holder[0] == &_utConn[0]);
    _UTSockQueue(&_utSock[0], hdr2, sizeof(hdr2));
    _UTSockQueue(&_utSock[0], _utR8s5ClientHello2, sizeof(_utR8s5ClientHello2));
    SSF_ASSERT(_UTRecv(&_utConn[0]) == SSF_NET_IO_WANT_WRITE);
    SSF_ASSERT(_utSock[0].txLen == sizeof(_utR8s5HrrRecord));
    SSF_ASSERT(_UTRecv(&_utConn[0]) == SSF_NET_IO_WANT_WRITE);
    SSF_ASSERT(_UTRecv(&_utConn[0]) == SSF_NET_IO_WANT_READ);
    /* HelloRetryRequest, ServerHello (no change_cipher_spec: no session id), the flight */
    off = sizeof(_utR8s5HrrRecord);
    SSF_ASSERT(_utSock[0].txLen ==
               (off + sizeof(_utR8s5ShRecord) + sizeof(_utR8s5FlightRecord)));
    SSF_ASSERT(memcmp(&_utSock[0].tx[off], _utR8s5ShRecord, sizeof(_utR8s5ShRecord)) == 0);
    off += sizeof(_utR8s5ShRecord);
    SSF_ASSERT(memcmp(&_utSock[0].tx[off], _utR8s5FlightRecord,
                      sizeof(_utR8s5FlightRecord)) == 0);
    /* The trace's client Finished, over the message_hash transcript, completes it */
    _UTSockQueue(&_utSock[0], _utR8s5ClientFinRecord, sizeof(_utR8s5ClientFinRecord));
    SSF_ASSERT(_UTRecv(&_utConn[0]) == SSF_NET_IO_WANT_READ);
    SSF_ASSERT(SSFTLSDConnGetState(&_utConn[0]) == SSF_TLSD_CONN_CONNECTED);
    SSF_ASSERT(_utLs.holder[0] == NULL);
    /* Its close_notify is answered with the trace's, the server's first application record */
    off = _utSock[0].txLen;
    _UTSockQueue(&_utSock[0], _utR8s5ClientAlertRecord, sizeof(_utR8s5ClientAlertRecord));
    SSF_ASSERT(_utConn[0].transport.recv(&_utConn[0].transport, buf, sizeof(buf), &n) ==
               SSF_NET_IO_CLOSED);
    SSF_ASSERT(_utSock[0].txLen == (off + sizeof(_utR8s5ServerAlertRecord)));
    SSF_ASSERT(memcmp(&_utSock[0].tx[off], _utR8s5ServerAlertRecord,
                      sizeof(_utR8s5ServerAlertRecord)) == 0);
    _utConn[0].transport.close(&_utConn[0].transport);
    memset(&_ssftlsdUTInject, 0, sizeof(_ssftlsdUTInject));
    _UTTeardown();
}
#endif /* SSF_EC_CONFIG_ENABLE_P256 && UT_R8_PSS */

/* ClientHello2 variants: what each changes from a conforming one */
#define UT_CH2_OK (0u)
#define UT_CH2_NO_SHARE (1u)
#define UT_CH2_TWO_SHARES (2u)
#define UT_CH2_SESSION_ID (3u)
#define UT_CH2_SUITE (4u)
#define UT_CH2_EARLY_DATA (5u)
#define UT_CH2_NOT_HELLO (6u)
#define UT_CH2_RSL_ADDED (7u)        /* record_size_limit only in ClientHello2 (audit T11) */
#define UT_CH2_RSL_DROPPED (8u)      /* record_size_limit only in ClientHello1 */
#define UT_CH2_VERSION (9u)          /* legacy_version 0x0304 */
#define UT_CH2_COUNT (10u)

/* record_size_limit 2^14 + 1: the largest, so no record is cut by it */
static const uint8_t _utRslMax[2] = { 0x40u, 0x01u };

/* Builds ClientHello2 for a retry of X25519 (the suite chosen is suite) as variant v */
static void _UTHrrCh2(UTCH_t *ch, uint32_t v, uint16_t suite, const uint8_t *kx)
{
    static const uint16_t groups[] = { SSF_TLS_GROUP_X25519, SSF_TLS_GROUP_SECP256R1 };
    static const uint8_t p256[65] = { 0x04u };
    uint8_t other[2];

    _UTChDefault(ch, UT_CH_NO_GROUPS | UT_CH_NO_SHARE);
    _UTChExtList(ch, SSF_TLS_EXT_SUPPORTED_GROUPS, groups, 2u);
    /* Is the one share left out, or another put beside it? */
    if (v == UT_CH2_NO_SHARE) _UTChShares(ch, 0, 0, 0, 0);
    else if (v == UT_CH2_TWO_SHARES)
    {
        _UTW16(ch, SSF_TLS_EXT_KEY_SHARE);
        _UTW16(ch, 2u + (4u + 32u) + (4u + sizeof(p256)));
        _UTW16(ch, (4u + 32u) + (4u + sizeof(p256)));
        _UTW16(ch, SSF_TLS_GROUP_X25519);
        _UTW16(ch, 32u);
        _UTWBytes(ch, kx, 32u);
        _UTW16(ch, SSF_TLS_GROUP_SECP256R1);
        _UTW16(ch, sizeof(p256));
        _UTWBytes(ch, p256, sizeof(p256));
    }
    else _UTChShareBytes(ch, SSF_TLS_GROUP_X25519, kx, 32u);
    if (v == UT_CH2_EARLY_DATA) _UTChExt(ch, 42u, NULL, 0);
    if (v == UT_CH2_RSL_ADDED) _UTChExt(ch, SSF_TLSD_UT_EXT_RSL, _utRslMax, sizeof(_utRslMax));
    _UTChEnd(ch);
    /* Is the session id changed (its last byte), or the suite list cut to another suite? */
    if (v == UT_CH2_SESSION_ID) ch->buf[38u + _utChSidLen] ^= 0x01u;
    if (v == UT_CH2_SUITE)
    {
        /* The default list starts at the session id's end; a suite in it is not chosen */
        other[0] = 0x13u;
        other[1] = (suite == SSF_TLS_CS_AES_128_GCM_SHA256) ? 0x02u : 0x01u;
        SSF_ASSERT(ch->buf[39u + _utChSidLen + 1u] == sizeof(_utSuitesAll));
        memcpy(&ch->buf[39u + _utChSidLen + 2u], other, sizeof(other));
        memcpy(&ch->buf[39u + _utChSidLen + 4u], other, sizeof(other));
        memcpy(&ch->buf[39u + _utChSidLen + 6u], other, sizeof(other));
        memcpy(&ch->buf[39u + _utChSidLen + 8u], other, sizeof(other));
    }
    if (v == UT_CH2_NOT_HELLO) ch->buf[0] = SSF_TLS_HS_FINISHED;
    if (v == UT_CH2_VERSION) ch->buf[5] = 0x04u;
}

/* Queues ch to child 0 as one plaintext record of record version 0x0303 */
static void _UTQueueCh(const UTCH_t *ch)
{
    uint8_t hdr[5] = { 0x16u, 0x03u, 0x03u, 0u, 0u };

    hdr[3] = (uint8_t)(ch->len >> 8);
    hdr[4] = (uint8_t)ch->len;
    _UTSockQueue(&_utSock[0], hdr, sizeof(hdr));
    _UTSockQueue(&_utSock[0], ch->buf, ch->len);
}

/* --------------------------------------------------------------------------------------------- */
/* HelloRetryRequest with the server's own choices; ClientHello2 checks; compatibility CCS.      */
/* --------------------------------------------------------------------------------------------- */
static void _SSFTLSDUnitTestHrr(void)
{
    static const uint8_t hrrExt[12] = { 0x00u, 0x33u, 0x00u, 0x02u, 0x00u, 0x1du,
                                        0x00u, 0x2bu, 0x00u, 0x02u, 0x03u, 0x04u };
    static const uint8_t ccs[6] = { 0x14u, 0x03u, 0x03u, 0x00u, 0x01u, 0x01u };
    static const uint8_t early[5u + 40u] = { 0x17u, 0x03u, 0x03u, 0x00u, 40u, 0x5au };
    static const uint8_t descs[UT_CH2_COUNT] = { 0u, SSF_TLS_ALERT_ILLEGAL_PARAMETER,
                                                 SSF_TLS_ALERT_ILLEGAL_PARAMETER,
                                                 SSF_TLS_ALERT_ILLEGAL_PARAMETER,
                                                 SSF_TLS_ALERT_ILLEGAL_PARAMETER,
                                                 SSF_TLS_ALERT_ILLEGAL_PARAMETER,
                                                 SSF_TLS_ALERT_UNEXPECTED_MSG,
                                                 SSF_TLS_ALERT_ILLEGAL_PARAMETER,
                                                 SSF_TLS_ALERT_ILLEGAL_PARAMETER,
                                                 SSF_TLS_ALERT_PROTOCOL_VERSION };
    static const uint16_t groupX25519 = SSF_TLS_GROUP_X25519;
    uint8_t priv[32];
    uint8_t kx[32];
    UTCH_t ch;
    uint32_t v;
    uint32_t s;
    size_t hrrLen;
    size_t off;
    uint16_t suite;

    _UTSetup(UT_TLSD_LONG);
    SSF_ASSERT(SSFX25519KeyGen(priv, kx));
    /* With a session id (then the change_cipher_spec follows the retry) and without one */
    for (s = 0; s < 2u; s++)
    {
        _utChSidLen = (s == 0u) ? 32u : 0u;
        for (v = 0; v < UT_CH2_COUNT; v++)
        {
            /* An empty session id has no byte to change */
            if ((v == UT_CH2_SESSION_ID) && (_utChSidLen == 0u)) continue;
            /* ClientHello1 lists X25519 without a share: a retry asks for one */
            _UTChDefault(&ch, UT_CH_NO_GROUPS | UT_CH_NO_SHARE);
            _UTChExtList(&ch, SSF_TLS_EXT_SUPPORTED_GROUPS, &groupX25519, 1u);
            _UTChShares(&ch, 0, 0, 0, 0);
            /* With a session id it also sends early_data */
            if (s == 0u) _UTChExt(&ch, SSF_TLSD_UT_EXT_EARLY_DATA, NULL, 0);
            if (v == UT_CH2_RSL_DROPPED)
            {
                _UTChExt(&ch, SSF_TLSD_UT_EXT_RSL, _utRslMax, sizeof(_utRslMax));
            }
            _UTChEnd(&ch);
            SSF_ASSERT(_UTChFlight(&ch) == SSF_NET_IO_WANT_READ);
            SSF_ASSERT(_utConn[0].isHrr && (_utConn[0].hsStep != 0u));
            suite = _utConn[0].rec.cipherSuite;
            /* The HelloRetryRequest: retry random, session id echo, suite, the two extensions */
            hrrLen = _UTRecordAt(0, 0, SSF_TLS_CT_HANDSHAKE, SSF_TLSD_CONFIG_MAX_SEND_RECORD);
            SSF_ASSERT(hrrLen == (5u + 4u + 2u + 32u + 1u + _utChSidLen + 3u + 2u + 12u));
            SSF_ASSERT(_utSock[0].tx[5] == SSF_TLS_HS_SERVER_HELLO);
            SSF_ASSERT(memcmp(&_utSock[0].tx[11], SSFTLSRecHrrRandom, 32u) == 0);
            SSF_ASSERT(_utSock[0].tx[43] == _utChSidLen);
            SSF_ASSERT(memcmp(&_utSock[0].tx[44], _utSid, _utChSidLen) == 0);
            off = 44u + _utChSidLen;
            SSF_ASSERT((_utSock[0].tx[off] == (uint8_t)(suite >> 8)) &&
                       (_utSock[0].tx[off + 1u] == (uint8_t)suite));
            SSF_ASSERT(memcmp(&_utSock[0].tx[off + 5u], hrrExt, sizeof(hrrExt)) == 0);
            /* Then a change_cipher_spec only after a session id (D.4) */
            SSF_ASSERT(_UTSent(0, _utSock[0].tx, hrrLen, ccs, (s == 0u) ? sizeof(ccs) : 0u));
            off = _utSock[0].txLen;
            /* A client change_cipher_spec before ClientHello2 is dropped, and so is a 0-RTT */
            /* record after early_data, by its outer type (4.2.10)                          */
            _UTSockQueue(&_utSock[0], ccs, sizeof(ccs));
            if (s == 0u) _UTSockQueue(&_utSock[0], early, sizeof(early));
            /* Even one larger than any plaintext record, before keys (T04) */
            if (s == 0u) _UTQueueEarly(0, 16640u);
            _UTHrrCh2(&ch, v, suite, kx);
            _UTQueueCh(&ch);
            /* Is it a conforming ClientHello2? */
            if (v == UT_CH2_OK)
            {
                /* Yes, the ServerHello for X25519, with no second change_cipher_spec */
                SSF_ASSERT(_UTPump(0, NULL) == SSF_NET_IO_WANT_READ);
                SSF_ASSERT(SSFTLSDConnGetState(&_utConn[0]) == SSF_TLSD_CONN_HANDSHAKE);
                SSF_ASSERT(_utSock[0].tx[off] == SSF_TLS_CT_HANDSHAKE);
                SSF_ASSERT(_utSock[0].tx[off + 5u] == SSF_TLS_HS_SERVER_HELLO);
                SSF_ASSERT(memcmp(&_utSock[0].tx[off + 11u], SSFTLSRecHrrRandom, 32u) != 0);
                off += _UTRecordAt(0, off, SSF_TLS_CT_HANDSHAKE, SSF_TLSD_CONFIG_MAX_SEND_RECORD);
                SSF_ASSERT(_utConn[0].group == SSF_TLS_GROUP_X25519);
                SSF_ASSERT(_utSock[0].tx[off] == SSF_TLS_CT_APPLICATION);
                SSF_ASSERT(_utConn[0].rec.earlySkip == 0u);
            }
            else
            {
                /* No, one plaintext fatal alert */
                SSF_ASSERT(_UTRecv(&_utConn[0]) == SSF_NET_IO_ERROR);
                SSF_ASSERT(SSFTLSDConnGetState(&_utConn[0]) == SSF_TLSD_CONN_ERROR);
                SSF_ASSERT(_utSock[0].txLen == (off + 7u));
                SSF_ASSERT((_utSock[0].tx[off] == SSF_TLS_CT_ALERT) &&
                           (_utSock[0].tx[off + 5u] == 2u));
                SSF_ASSERT(_utSock[0].tx[off + 6u] == descs[v]);
                SSF_ASSERT(_utLs.holder[0] == NULL);
            }
            _UTChDone();
        }
    }
    _utChSidLen = 32u;

    /* server_name across a retry: ClientHello2 must repeat ClientHello1's, which alone is */
    /* given to the check; added, changed or dropped is illegal_parameter (4.1.2, N2)      */
    {
        static const struct { const char *name1; const char *name2; uint32_t calls; } sni[] = {
            { "a.example", "a.example", 1u }, { "a.example", "b.example", 1u },
            { "a.example", "A.example", 1u }, { NULL, "a.example", 0u },
            { "a.example", NULL, 1u } };

        SSFTLSDListenerSetSNICheck(&_utLs, _UTSniCheck, &_utSniCalls);
        for (s = 0; s < (sizeof(sni) / sizeof(sni[0])); s++)
        {
            _utSniCalls = 0;
            _UTChDefault(&ch, UT_CH_NO_GROUPS | UT_CH_NO_SHARE);
            _UTChExtList(&ch, SSF_TLS_EXT_SUPPORTED_GROUPS, &groupX25519, 1u);
            _UTChShares(&ch, 0, 0, 0, 0);
            if (sni[s].name1 != NULL) _UTChSni(&ch, sni[s].name1, false);
            _UTChEnd(&ch);
            SSF_ASSERT(_UTChFlight(&ch) == SSF_NET_IO_WANT_READ);
            SSF_ASSERT(_utConn[0].isHrr);
            _UTChDefault(&ch, UT_CH_NO_GROUPS | UT_CH_NO_SHARE);
            _UTChExtList(&ch, SSF_TLS_EXT_SUPPORTED_GROUPS, &groupX25519, 1u);
            _UTChShareBytes(&ch, SSF_TLS_GROUP_X25519, kx, 32u);
            if (sni[s].name2 != NULL) _UTChSni(&ch, sni[s].name2, false);
            _UTChEnd(&ch);
            _UTQueueCh(&ch);
            /* Is it the same name? */
            if (s == 0u)
            {
                /* Yes, the handshake goes on, the name checked once */
                SSF_ASSERT(_UTPump(0, NULL) == SSF_NET_IO_WANT_READ);
                SSF_ASSERT(SSFTLSDConnGetState(&_utConn[0]) == SSF_TLSD_CONN_HANDSHAKE);
            }
            else
            {
                /* No, a plaintext illegal_parameter */
                SSF_ASSERT(_UTPump(0, NULL) == SSF_NET_IO_ERROR);
                SSF_ASSERT((_utSock[0].tx[_utSock[0].txLen - 7u] == SSF_TLS_CT_ALERT) &&
                           (_utSock[0].tx[_utSock[0].txLen - 1u] ==
                            SSF_TLS_ALERT_ILLEGAL_PARAMETER));
            }
            SSF_ASSERT(_utSniCalls == sni[s].calls);
            _UTChDone();
        }
        SSFTLSDListenerSetSNICheck(&_utLs, NULL, NULL);
    }

#if (SSF_TLSD_CONFIG_HRR_FOR_PQ == 1) && (SSF_MLKEM_CONFIG_ENABLE_768 == 1)
    /* An X25519 share with X25519MLKEM768 listed: a retry upgrades to the hybrid (D05a) */
    {
        static const UTGroup_t xm = { SSF_TLS_GROUP_X25519MLKEM768, 32u, SSF_MLKEM_768_EK_SIZE,
                                      SSF_MLKEM_768_CT_SIZE + 32u, false };
        static uint8_t share[SSF_MLKEM_768_EK_SIZE + 32u];

        _UTChDefault(&ch, 0);
        _UTChEnd(&ch);
        SSF_ASSERT(_UTChFlight(&ch) == SSF_NET_IO_WANT_READ);
        SSF_ASSERT(_utConn[0].isHrr && (_utConn[0].group == SSF_TLS_GROUP_X25519MLKEM768));
        hrrLen = _UTRecordAt(0, 0, SSF_TLS_CT_HANDSHAKE, SSF_TLSD_CONFIG_MAX_SEND_RECORD);
        SSF_ASSERT((_utSock[0].tx[hrrLen - 8u] == 0x11u) &&
                   (_utSock[0].tx[hrrLen - 7u] == 0xecu));
        off = _utSock[0].txLen;
        _UTMakeShare(&xm, share);
        _UTChDefault(&ch, UT_CH_NO_SHARE);
        _UTChShareBytes(&ch, SSF_TLS_GROUP_X25519MLKEM768, share, sizeof(share));
        _UTChEnd(&ch);
        _UTQueueCh(&ch);
        SSF_ASSERT(_UTPump(0, NULL) == SSF_NET_IO_WANT_READ);
        SSF_ASSERT(SSFTLSDConnGetState(&_utConn[0]) == SSF_TLSD_CONN_HANDSHAKE);
        SSF_ASSERT(_utSock[0].tx[off] == SSF_TLS_CT_HANDSHAKE);
        SSF_ASSERT(_utConn[0].clientShareLen == sizeof(share));
        _UTChDone();
    }
#endif
    _UTTeardown();
}

/* --------------------------------------------------------------------------------------------- */
/* Loopback: ssftlsc against ssftlsd over a pair of fake sockets (D11 layer 2)                   */
/* --------------------------------------------------------------------------------------------- */
/* The key types the server signs with, as its build and the client's can */
#if !defined(SSF_ECDSA_CONFIG_ENABLE_SIGN) || !defined(SSF_RSA_ANY_ENABLED) || \
    !defined(SSF_RSA_CONFIG_ENABLE_PSS) || !defined(SSF_MLDSA_CONFIG_ENABLE_SIGN) || \
    !defined(SSF_TLSC_CONFIG_MLDSA) || !defined(SSF_RSA_CONFIG_ENABLE_PKCS1_V15)
#error The loopback key gates need their options defined (a missing include drops a key type).
#endif
#define UT_LOOP_ECDSA (SSF_ECDSA_CONFIG_ENABLE_SIGN == 1)
#define UT_LOOP_PSS ((SSF_RSA_ANY_ENABLED == 1) && (SSF_RSA_CONFIG_ENABLE_PSS == 1) && \
                     (SSF_RSA_CONFIG_ENABLE_2048 == 1))
#define UT_LOOP_PKCS1 ((SSF_RSA_ANY_ENABLED == 1) && (SSF_RSA_CONFIG_ENABLE_PKCS1_V15 == 1) && \
                       (SSF_RSA_CONFIG_ENABLE_2048 == 1))
#define UT_LOOP_MLDSA(n) ((SSF_MLDSA_CONFIG_ENABLE_##n == 1) && \
                          (SSF_MLDSA_CONFIG_ENABLE_SIGN == 1) && (SSF_TLSC_CONFIG_MLDSA != 0u))

/* A server certificate under test */
typedef struct
{
    const uint8_t *cert;
    uint32_t certLen;
    const uint8_t *key;
    size_t keyLen;
    uint16_t sigMax;                 /* The longest signature of its scheme */
    bool isClientOk;                 /* As a client's: the client signs it, the server verifies */
} UTLoopKey_t;

/* The server keeps a client's public key in sendRecordBuf: an ML-DSA set's key (1312, 1952 */
/* or 2592 bytes, FIPS 204) fits there or the set is not offered                            */
#define UT_SRV_STASH (SSF_TLS_RECORD_HEADER_SIZE + SSF_TLSD_CONFIG_MAX_SEND_RECORD + 1u + \
                      SSF_TLS_AEAD_TAG_SIZE)
#define UT_CLI_MLDSA(pkSize) ((SSF_TLSC_CONFIG_MLDSA == 2u) && ((pkSize) <= UT_SRV_STASH))

/* Whether hsBuf holds the largest EncryptedExtensions (server_name, a 255-byte ALPN name,   */
/* record_size_limit) and CertificateRequest (11 schemes), a CertificateVerify of sigMax and */
/* a SHA-384 Finished, as SetCert asks                                                        */
#define UT_LOOP_FITS(sigMax) \
    (((6u + 4u + (7u + 255u) + 6u) + (13u + 22u) + 8u + (sigMax) + (4u + 48u)) <= \
     SSF_TLSD_HSBUF_SIZE)

static const UTLoopKey_t _utLoopKeys[] = {
#if UT_LOOP_ECDSA && (SSF_EC_CONFIG_ENABLE_P256 == 1)
    { _utLoopP256Cert, sizeof(_utLoopP256Cert), _utLoopP256Key, sizeof(_utLoopP256Key), 72u,
      true },
#endif
#if UT_LOOP_ECDSA && (SSF_EC_CONFIG_ENABLE_P384 == 1)
    { _utLoopP384Cert, sizeof(_utLoopP384Cert), _utLoopP384Key, sizeof(_utLoopP384Key), 104u,
      true },
#endif
    { _utLoopEd25519Cert, sizeof(_utLoopEd25519Cert), _utLoopEd25519Key,
      sizeof(_utLoopEd25519Key), 64u, true },
#if UT_LOOP_PSS
    { _utLoopRsa2048Cert, sizeof(_utLoopRsa2048Cert), _utLoopRsa2048Key,
      sizeof(_utLoopRsa2048Key), 256u, true },
#endif
#if UT_LOOP_MLDSA(44)
    { _utLoopMldsa44Cert, sizeof(_utLoopMldsa44Cert), _utLoopMldsa44Key,
      sizeof(_utLoopMldsa44Key), 2420u, UT_CLI_MLDSA(1312u) },
#endif
#if UT_LOOP_MLDSA(65)
    { _utLoopMldsa65Cert, sizeof(_utLoopMldsa65Cert), _utLoopMldsa65Key,
      sizeof(_utLoopMldsa65Key), 3309u, UT_CLI_MLDSA(1952u) },
#endif
#if UT_LOOP_MLDSA(87)
    { _utLoopMldsa87Cert, sizeof(_utLoopMldsa87Cert), _utLoopMldsa87Key,
      sizeof(_utLoopMldsa87Key), 4627u, UT_CLI_MLDSA(2592u) },
#endif
};

/* The groups both sides build (the client lists every one it builds) */
static const uint16_t _utLoopGroups[] = {
    SSF_TLS_GROUP_X25519,
#if SSF_EC_CONFIG_ENABLE_P256 == 1
    SSF_TLS_GROUP_SECP256R1,
#endif
#if SSF_EC_CONFIG_ENABLE_P384 == 1
    SSF_TLS_GROUP_SECP384R1,
#endif
#if SSF_TLSC_CONFIG_GROUP_X25519MLKEM768 != 0u
    SSF_TLS_GROUP_X25519MLKEM768,
#endif
#if SSF_TLSC_CONFIG_GROUP_SECP256R1MLKEM768 != 0u
    SSF_TLS_GROUP_SECP256R1MLKEM768,
#endif
#if SSF_TLSC_CONFIG_GROUP_SECP384R1MLKEM1024 != 0u
    SSF_TLS_GROUP_SECP384R1MLKEM1024,
#endif
};

/* The hybrid group the client sends a share for (one at most), 0 for none */
#if SSF_TLSC_CONFIG_GROUP_X25519MLKEM768 == 2u
#define UT_LOOP_HYBRID_SHARE SSF_TLS_GROUP_X25519MLKEM768
#elif SSF_TLSC_CONFIG_GROUP_SECP256R1MLKEM768 == 2u
#define UT_LOOP_HYBRID_SHARE SSF_TLS_GROUP_SECP256R1MLKEM768
#elif SSF_TLSC_CONFIG_GROUP_SECP384R1MLKEM1024 == 2u
#define UT_LOOP_HYBRID_SHARE SSF_TLS_GROUP_SECP384R1MLKEM1024
#else
#define UT_LOOP_HYBRID_SHARE (0u)
#endif

static const uint16_t _utLoopSuites[] = {
    SSF_TLS_CS_CHACHA20_POLY1305_SHA256, SSF_TLS_CS_AES_128_GCM_SHA256,
    SSF_TLS_CS_AES_256_GCM_SHA384, SSF_TLS_CS_AES_128_CCM_SHA256
};

static const char _utLoopHost[] = "loop.example";
#define UT_LOOP_NOW (1798761600ull)  /* 2027-01-01: the client checks validity against it */
static const uint8_t *_utLoopCa[1] = { _utLoopCaCert };
static const uint32_t _utLoopCaLens[1] = { sizeof(_utLoopCaCert) };
static const SSFTLSRecTrustStore_t _utLoopTrust = { _utLoopCa, _utLoopCaLens, 1u };
static SSFTLSCSession_t _utCli;
static SSFPKey_t _utLoopKey;
static SSFPKey_t _utLoopCliKey;     /* The client's key, for client authentication */
static const UTLoopKey_t *_utLoopCliCert; /* The client's certificate; NULL for none */
static bool _utLoopCliNoDates;      /* The client does not check the server's dates */
static int16_t _utLoopAlertCli;      /* The alert the client last received, -1 for none */
static int16_t _utLoopAlertSrv;      /* The alert the server last received, -1 for none */

/* The client's inner open() succeeds at once */
static bool _UTCliOpen(SSFNetTransport_t *t, SSFCStrIn_t hostStr, size_t hostSize, uint16_t port)
{
    UTFakeSock_t *s = _UTSockOf(t);

    SSF_UNUSED_PTR(hostStr);
    SSF_UNUSED_INT(hostSize);
    SSF_UNUSED_INT(port);
    s->isOpen = true;
    s->isPeerClosed = false;
    return true;
}

/* The client's inner pollOpen() result: SUCCESS unless a test says it is still connecting */
static SSFNetIOResult_t _utCliConnect = SSF_NET_IO_SUCCESS;

static SSFNetIOResult_t _UTCliPollOpen(SSFNetTransport_t *t)
{
    SSF_UNUSED_PTR(t);
    return _utCliConnect;
}

/* Records the description of a received alert from its trace line */
static void _UTLoopTrace(SSFTLSTraceLevel_t level, SSFTLSTraceCategory_t category,
                         const char *msg, void *userCtx)
{
    const char *d = strstr(msg, "ALERT level=");

    SSF_UNUSED_INT(level);
    SSF_UNUSED_INT(category);
    if (d == NULL) return;
    d = strstr(d, "desc=");
    SSF_ASSERT(d != NULL);
    *(int16_t *)userCtx = (int16_t)strtoul(&d[5], NULL, 10);
}

/* Moves what from sent into to's receive queue, as much as fits; true if any moved */
static bool _UTLoopMove(UTFakeSock_t *from, UTFakeSock_t *to)
{
    size_t n;

    /* A closed sender is seen as closed once its bytes are delivered */
    if ((from->isOpen == false) && (from->txLen == 0u)) to->isPeerClosed = true;
    memmove(to->rx, &to->rx[to->rxPos], to->rxLen - to->rxPos);
    to->rxLen -= to->rxPos;
    to->rxPos = 0;
    n = SSF_MIN(from->txLen, to->rxCap - to->rxLen);
    if (n == 0u) return false;
    memcpy(&to->rx[to->rxLen], from->tx, n);
    to->rxLen += n;
    memmove(from->tx, &from->tx[n], from->txLen - n);
    from->txLen -= n;
    return true;
}

/* Starts a client toward loop.example (ALPN alpnOpt); its connection is not accepted yet */
static void _UTLoopCliStart(const SSFTLSRecTrustStore_t *trustOpt, const char *const *alpnOpt,
                         uint8_t alpnCount)
{
    _UTSockInit(&_utCliSock);
    _utCliSock.transport.open = _UTCliOpen;
    _utCliSock.transport.pollOpen = _UTCliPollOpen;
    SSFTLSCInit(&_utCli, &_utCliSock.transport, trustOpt);
    if (alpnOpt != NULL) SSF_ASSERT(SSFTLSCSetALPN(&_utCli, alpnOpt, alpnCount));
    _utLoopAlertCli = -1;
    _utLoopAlertSrv = -1;
    SSFTLSCSetTrace(&_utCli, _UTLoopTrace, &_utLoopAlertCli);
#if SSF_TLSC_CONFIG_ALLOW_VALIDITY_OPT_OUT == 1
    if (_utLoopCliNoDates) SSFTLSCSetValidityPolicy(&_utCli, SSF_TLSC_VALIDITY_NEVER);
#endif
    /* Does the client have a certificate for client authentication? */
    if (_utLoopCliCert != NULL)
    {
        /* Yes */
        SSF_ASSERT(SSFPKeyDecodeDER(_utLoopCliCert->key, _utLoopCliCert->keyLen,
                                    &_utLoopCliKey));
        SSF_ASSERT(SSFTLSCSetClientCert(&_utCli, &_utLoopCliCert->cert, &_utLoopCliCert->certLen,
                                        1u, &_utLoopCliKey));
    }
    SSF_ASSERT(_utCli.transport.open(&_utCli.transport, _utLoopHost, sizeof(_utLoopHost),
                                     443u));
}

/* Starts a client toward loop.example (ALPN alpnOpt) and accepts child 0 for it */
static void _UTLoopStart(const SSFTLSRecTrustStore_t *trustOpt, const char *const *alpnOpt,
                         uint8_t alpnCount)
{
    _UTLoopCliStart(trustOpt, alpnOpt, alpnCount);
    _UTAccept(0);
}

/* Holds one side back while the other still has work, so the other's whole flight arrives at */
/* once: the client's (Certificate, CertificateVerify, Finished) or the server's (ServerHello  */
/* through Finished)                                                                            */
static bool _utLoopCliFirst;
static bool _utLoopSrvFirst;

/* Runs the client's pollOpen() and child 0's recv() until neither moves; the client's result. */
/* A WANT_READ must leave nothing to do: called again at once, that side does not move (a      */
/* crypto step ends with WANT_WRITE, audit T06).                                               */
static SSFNetIOResult_t _UTLoopRun(void)
{
    SSFNetIOResult_t rc = SSF_NET_IO_WANT_READ;
    SSFNetIOResult_t rs = SSF_NET_IO_WANT_READ;
    uint32_t idle = 0;
    uint32_t k;

    for (k = 0; (k < 100000u) && (idle < 3u); k++)
    {
        bool isBusy = false;

        /* Is the client's turn not held back by a working server? */
        if (!(_utLoopSrvFirst && (rs == SSF_NET_IO_WANT_WRITE)))
        {
            /* Not held back */
            if (_utLoopSrvFirst) isBusy = _UTLoopMove(&_utSock[0], &_utCliSock);
            rc = _utCli.transport.pollOpen(&_utCli.transport);
            if (rc == SSF_NET_IO_WANT_READ)
            {
                SSFTLSCHandshakeState_t st = _utCli.hsState;

                SSF_ASSERT(_utCli.transport.pollOpen(&_utCli.transport) == SSF_NET_IO_WANT_READ);
                SSF_ASSERT(_utCli.hsState == st);
            }
        }
        /* Is the server's turn not held back by a working client? */
        if (!(_utLoopCliFirst && (rc == SSF_NET_IO_WANT_WRITE)))
        {
            /* Not held back */
            if (_utLoopCliFirst) isBusy = _UTLoopMove(&_utCliSock, &_utSock[0]) || isBusy;
            rs = _UTRecv(&_utConn[0]);
            if (rs == SSF_NET_IO_WANT_READ)
            {
                uint8_t step = _utConn[0].hsStep;
                SSFTLSDConnState_t state = SSFTLSDConnGetState(&_utConn[0]);

                SSF_ASSERT(_UTRecv(&_utConn[0]) == SSF_NET_IO_WANT_READ);
                SSF_ASSERT((_utConn[0].hsStep == step) &&
                           (SSFTLSDConnGetState(&_utConn[0]) == state));
            }
        }
        /* Bytes move unless the side that sent them is still working and held back */
        if (!(_utLoopCliFirst && (rc == SSF_NET_IO_WANT_WRITE)))
        {
            isBusy = _UTLoopMove(&_utCliSock, &_utSock[0]) || isBusy;
        }
        if (!(_utLoopSrvFirst && (rs == SSF_NET_IO_WANT_WRITE)))
        {
            isBusy = _UTLoopMove(&_utSock[0], &_utCliSock) || isBusy;
        }
        isBusy = isBusy || (rc == SSF_NET_IO_WANT_WRITE) || (rs == SSF_NET_IO_WANT_WRITE);
        idle = isBusy ? 0u : (idle + 1u);
    }
    SSF_ASSERT(idle == 3u);
    return rc;
}

/* Sends bufLen bytes one way over the connection and checks they arrive whole */
static void _UTLoopData(bool isFromClient, const uint8_t *buf, size_t bufLen)
{
    SSFNetTransport_t *tx = isFromClient ? &_utCli.transport : &_utConn[0].transport;
    SSFNetTransport_t *rx = isFromClient ? &_utConn[0].transport : &_utCli.transport;
    uint8_t got[64];
    size_t sent = 0;
    size_t n = 0;
    size_t total = 0;
    uint32_t k;

    SSF_ASSERT(bufLen <= sizeof(got));
    SSF_ASSERT(tx->send(tx, buf, bufLen, &sent) == SSF_NET_IO_SUCCESS);
    SSF_ASSERT(sent == bufLen);
    for (k = 0; (k < 100u) && (total < bufLen); k++)
    {
        (void)_UTLoopMove(&_utCliSock, &_utSock[0]);
        (void)_UTLoopMove(&_utSock[0], &_utCliSock);
        if (rx->recv(rx, &got[total], sizeof(got) - total, &n) == SSF_NET_IO_SUCCESS)
        {
            total += n;
        }
    }
    SSF_ASSERT((total == bufLen) && (memcmp(got, buf, bufLen) == 0));
}

/* Starts as _UTLoopStart() with a client that skips dates: the RTC is not trusted */
static void _UTLoopStartNoDates(void)
{
    _utLoopCliNoDates = true;
    _UTLoopStart(&_utLoopTrust, NULL, 0);
    _utLoopCliNoDates = false;
}

/* Closes both ends */
static void _UTLoopEnd(void)
{
    _utCli.transport.close(&_utCli.transport);
    SSFTLSCDeInit(&_utCli);
    _utConn[0].transport.close(&_utConn[0].transport);
}

/* Sets the listener's certificate to key type k; false if its signature does not fit */
static bool _UTLoopSetCert(const UTLoopKey_t *k)
{
    bool isSet;

    SSF_ASSERT(SSFPKeyDecodeDER(k->key, k->keyLen, &_utLoopKey));
    isSet = SSFTLSDListenerSetCert(&_utLs, &k->cert, &k->certLen, 1u, &_utLoopKey);
    SSF_ASSERT(isSet == UT_LOOP_FITS(k->sigMax));
    return isSet;
}

/* --------------------------------------------------------------------------------------------- */
/* Loopback: every key type with every group, suites in turn; ALPN; app data both ways.          */
/* --------------------------------------------------------------------------------------------- */
static void _SSFTLSDUnitTestLoopback(void)
{
    static const char *const cliAlpn[] = { "h2", "http/1.1" };
    static const char *const srvAlpn[] = { "http/1.1" };
    static const uint8_t ping[] = "ping from the client";
    static const uint8_t pong[] = "pong from the server";
    size_t nKeys = sizeof(_utLoopKeys) / sizeof(_utLoopKeys[0]);
    size_t nGroups = sizeof(_utLoopGroups) / sizeof(_utLoopGroups[0]);
    size_t nSuites = sizeof(_utLoopSuites) / sizeof(_utLoopSuites[0]);
    uint32_t hrrCount = 0;
    size_t k;
    size_t g;

    SSF_ASSERT(SSFRTCInit());
    SSF_ASSERT(SSFRTCSet(UT_LOOP_NOW));
    _UTSetup(UT_TLSD_LONG);
    SSFTLSDListenerSetTrace(&_utLs, _UTLoopTrace, &_utLoopAlertSrv);
    SSF_ASSERT(SSFTLSDListenerSetALPN(&_utLs, srvAlpn, 1u));
    /* Each suite meets each key type and each group: suite (k + g) mod 4 */
    for (k = 0; k < nKeys; k++)
    {
        /* Is its signature too long for this build's records (SetCert refuses it)? */
        if (!_UTLoopSetCert(&_utLoopKeys[k])) continue;
        for (g = 0; g < nGroups; g++)
        {
            memset(&_ssftlsdUTInject, 0, sizeof(_ssftlsdUTInject));
            _ssftlsdUTInject.group = _utLoopGroups[g];
            _ssftlsdUTInject.suite = _utLoopSuites[(k + g) % nSuites];
            _UTLoopStart(&_utLoopTrust, cliAlpn, 2u);
            /* While the inner transport connects, the client passes its wait on (T07) */
            _utCliConnect = SSF_NET_IO_WANT_WRITE;
            SSF_ASSERT(_utCli.transport.pollOpen(&_utCli.transport) == SSF_NET_IO_WANT_WRITE);
            _utCliConnect = SSF_NET_IO_WANT_READ;
            SSF_ASSERT(_utCli.transport.pollOpen(&_utCli.transport) == SSF_NET_IO_WANT_READ);
            _utCliConnect = SSF_NET_IO_SUCCESS;
            SSF_ASSERT(_UTLoopRun() == SSF_NET_IO_SUCCESS);
            SSF_ASSERT(SSFTLSDConnGetState(&_utConn[0]) == SSF_TLSD_CONN_CONNECTED);
            SSF_ASSERT(_utCli.rec.cipherSuite == _ssftlsdUTInject.suite);
            SSF_ASSERT(_utConn[0].rec.cipherSuite == _ssftlsdUTInject.suite);
            SSF_ASSERT(_utConn[0].group == _utLoopGroups[g]);
            SSF_ASSERT((SSFTLSCGetALPN(&_utCli) != NULL) &&
                       (strcmp(SSFTLSCGetALPN(&_utCli), "http/1.1") == 0));
            SSF_ASSERT(_utConn[0].alpnIndex == 0u);
            SSF_ASSERT((SSFTLSDConnGetALPN(&_utConn[0].transport) != NULL) &&
                       (strcmp(SSFTLSDConnGetALPN(&_utConn[0].transport), "http/1.1") == 0));
            /* Clearing the list after the handshake leaves the choice readable (T05) */
            SSF_ASSERT(SSFTLSDListenerSetALPN(&_utLs, NULL, 0));
            SSF_ASSERT(SSFTLSDConnGetALPN(&_utConn[0].transport) == srvAlpn[0]);
            SSF_ASSERT(SSFTLSDListenerSetALPN(&_utLs, srvAlpn, 1u));
            SSF_ASSERT((_utLoopAlertCli == -1) && (_utLoopAlertSrv == -1));
            if (_utConn[0].isHrr) hrrCount++;
            _UTLoopData(true, ping, sizeof(ping));
            _UTLoopData(false, pong, sizeof(pong));
            /* 2^23 records on one key: only AES-CCM updates its key (RFC 9147 4.5.3) */
            _utCli.rec.keyUpdateRecords = 16777216ul;
            _utConn[0].rec.keyUpdateRecords = 16777216ul;
            _utCli.rec.sendRecordsOnKey = 8388607ul;
            _utConn[0].rec.sendRecordsOnKey = 8388607ul;
            _UTLoopData(true, ping, sizeof(ping));
            _UTLoopData(false, pong, sizeof(pong));
            SSF_ASSERT(_utCli.rec.sendRecordsOnKey == 8388608ul);
            SSF_ASSERT(_utConn[0].rec.sendRecordsOnKey == 8388608ul);
            _UTLoopData(true, ping, sizeof(ping));
            _UTLoopData(false, pong, sizeof(pong));
            SSF_ASSERT(_utCli.rec.sendRecordsOnKey ==
                       ((_utCli.rec.cipherSuite == SSF_TLS_CS_AES_128_CCM_SHA256) ? 1u :
                        8388609ul));
            SSF_ASSERT(_utConn[0].rec.sendRecordsOnKey == _utCli.rec.sendRecordsOnKey);
            /* A lower limit set by the role stands for every suite */
            _utCli.rec.keyUpdateRecords = 1u;
            _utCli.rec.sendRecordsOnKey = 1u;
            _UTLoopData(true, ping, sizeof(ping));
            SSF_ASSERT(_utCli.rec.sendRecordsOnKey == 1u);
            _UTLoopEnd();
        }
    }
    memset(&_ssftlsdUTInject, 0, sizeof(_ssftlsdUTInject));
#if SSF_TLSC_CONFIG_GROUP_SECP256R1MLKEM768 == 1u
    /* A group the client lists without a share was reached by a HelloRetryRequest */
    SSF_ASSERT(hrrCount != 0u);
#endif
    SSF_UNUSED_INT(hrrCount);

    /* Nothing injected: the server's own choices, the client's hybrid share used */
    SSF_ASSERT(_UTLoopSetCert(&_utLoopKeys[0]));
    _UTLoopStart(&_utLoopTrust, NULL, 0);
    SSF_ASSERT(_UTLoopRun() == SSF_NET_IO_SUCCESS);
    SSF_ASSERT(_utConn[0].rec.cipherSuite == _utLoopSuites[0]);
#if UT_LOOP_HYBRID_SHARE != 0u
    /* The client's hybrid share is used at once */
    SSF_ASSERT(_utConn[0].group == UT_LOOP_HYBRID_SHARE);
    SSF_ASSERT(_utConn[0].isHrr == false);
#elif (SSF_TLSC_CONFIG_GROUP_X25519MLKEM768 == 1u) && (SSF_TLSC_CONFIG_PQ_ONLY == 0u)
    /* Listed without a share: HRR_FOR_PQ 1 retries for it (D05a), 0 takes X25519's share */
    SSF_ASSERT(_utConn[0].group == ((SSF_TLSD_CONFIG_HRR_FOR_PQ == 1u) ?
                                    SSF_TLS_GROUP_X25519MLKEM768 : SSF_TLS_GROUP_X25519));
    SSF_ASSERT(_utConn[0].isHrr == (SSF_TLSD_CONFIG_HRR_FOR_PQ == 1u));
#endif
    SSF_ASSERT(_utConn[0].alpnIndex == SSF_TLSD_ALPN_NONE);
    SSF_ASSERT(SSFTLSDConnGetALPN(&_utConn[0].transport) == NULL);
    _UTLoopData(true, ping, sizeof(ping));
    _UTLoopEnd();
    SSF_ASSERT(SSFTLSDConnGetALPN(&_utConn[0].transport) == NULL);
    _UTTeardown();
    SSFRTCDeInit();
}

/* The server_name check that serves no name */
static bool _UTLoopSniRefuse(const char *nameStr, void *ctxOpt)
{
    SSF_UNUSED_PTR(nameStr);
    SSF_UNUSED_PTR(ctxOpt);
    return false;
}

/* Runs a handshake that must fail; checks each side's alert reached the other */
static void _UTLoopFail(const SSFTLSRecTrustStore_t *trustOpt, const char *const *alpnOpt,
                        uint8_t alpnCount, bool isServerAlert, uint8_t desc)
{
    _UTLoopStart(trustOpt, alpnOpt, alpnCount);
    SSF_ASSERT(_UTLoopRun() == SSF_NET_IO_ERROR);
    SSF_ASSERT(SSFTLSDConnGetState(&_utConn[0]) == SSF_TLSD_CONN_ERROR);
    SSF_ASSERT(_utLs.holder[0] == NULL);
#if SSF_TLS_CONFIG_ENABLE_TRACE == 1
    /* Did the server raise it? The client saw it, else the server saw the client's */
    if (isServerAlert)
    {
        SSF_ASSERT(_utConn[0].rec.pendingAlert == desc);
        SSF_ASSERT(_utLoopAlertCli == (int16_t)desc);
    }
    else
    {
        SSF_ASSERT(_utCli.rec.pendingAlert == desc);
        SSF_ASSERT(_utLoopAlertSrv == (int16_t)desc);
    }
#else
    SSF_UNUSED_INT(isServerAlert);
    SSF_UNUSED_INT(desc);
#endif
    _UTLoopEnd();
}

/* --------------------------------------------------------------------------------------------- */
/* Loopback failures: each side's fatal alert reaches the other.                                 */
/* --------------------------------------------------------------------------------------------- */
static void _SSFTLSDUnitTestLoopFail(void)
{
    static const char *const cliAlpn[] = { "h2" };
    static const char *const srvAlpn[] = { "http/1.1" };
    static const uint8_t *otherCa[1] = { _utClientP256Cert };
    static const uint32_t otherCaLens[1] = { sizeof(_utClientP256Cert) };
    static const SSFTLSRecTrustStore_t otherTrust = { otherCa, otherCaLens, 1u };
    SSFPKey_t otherKey;

    SSF_ASSERT(SSFRTCInit());
    SSF_ASSERT(SSFRTCSet(UT_LOOP_NOW));
    _UTSetup(UT_TLSD_LONG);
    SSFTLSDListenerSetTrace(&_utLs, _UTLoopTrace, &_utLoopAlertSrv);
    SSF_ASSERT(_UTLoopSetCert(&_utLoopKeys[0]));
    /* The server's: no ALPN protocol in common, a server_name it does not serve */
    SSF_ASSERT(SSFTLSDListenerSetALPN(&_utLs, srvAlpn, 1u));
    _UTLoopFail(&_utLoopTrust, cliAlpn, 1u, true, SSF_TLS_ALERT_NO_APPLICATION_PROTOCOL);
    SSF_ASSERT(SSFTLSDListenerSetALPN(&_utLs, NULL, 0));
    SSFTLSDListenerSetSNICheck(&_utLs, _UTLoopSniRefuse, NULL);
    _UTLoopFail(&_utLoopTrust, NULL, 0, true, SSF_TLSD_UT_ALERT_UNRECOGNIZED_NAME);
    SSFTLSDListenerSetSNICheck(&_utLs, NULL, NULL);
    /* The client's: a certificate from a CA it does not trust */
    _UTLoopFail(&otherTrust, NULL, 0, false, SSF_TLS_ALERT_UNKNOWN_CA);
    /* A failed SetCert on a listening listener keeps the certificate set (audit T01) */
    SSF_ASSERT(SSFPKeyDecodeDER(UT_SRV_KEY, sizeof(UT_SRV_KEY), &otherKey));
    SSF_ASSERT(SSFTLSDListenerSetCert(&_utLs, &_utLoopKeys[0].cert, &_utLoopKeys[0].certLen, 1u,
                                      &otherKey) == false);
    _UTLoopStart(&_utLoopTrust, NULL, 0);
    SSF_ASSERT(_UTLoopRun() == SSF_NET_IO_SUCCESS);
    _UTLoopEnd();
    /* A cleared one refuses handshakes, internal_error, until a certificate is set again */
    SSF_ASSERT(SSFTLSDListenerSetCert(&_utLs, NULL, NULL, 0, NULL));
    _UTLoopFail(&_utLoopTrust, NULL, 0, true, SSF_TLS_ALERT_INTERNAL_ERROR);
    SSF_ASSERT(_UTLoopSetCert(&_utLoopKeys[0]));
    _UTLoopStart(&_utLoopTrust, NULL, 0);
    SSF_ASSERT(_UTLoopRun() == SSF_NET_IO_SUCCESS);
    _UTLoopEnd();
    _UTTeardown();
    SSFRTCDeInit();
}

/* The leaves for client authentication failures */
static const UTLoopKey_t _utLoopServerOnly = {
    _utLoopServerOnlyCert, sizeof(_utLoopServerOnlyCert), _utLoopServerOnlyKey,
    sizeof(_utLoopServerOnlyKey), 64u, true
};
static const UTLoopKey_t _utLoopExpired = {
    _utLoopExpiredCert, sizeof(_utLoopExpiredCert), _utLoopExpiredKey, sizeof(_utLoopExpiredKey),
    64u, true
};
static const UTLoopKey_t _utLoopUntrusted = {
    _utLoopUntrustedCert, sizeof(_utLoopUntrustedCert), _utLoopUntrustedKey,
    sizeof(_utLoopUntrustedKey), 64u, true
};
#if UT_LOOP_PSS
static const UTLoopKey_t _utLoopRsaKey = {
    _utLoopRsa2048Cert, sizeof(_utLoopRsa2048Cert), _utLoopRsa2048Key, sizeof(_utLoopRsa2048Key),
    256u, true
};
#endif
static const UTLoopKey_t _utLoopEd25519 = {
    _utLoopEd25519Cert, sizeof(_utLoopEd25519Cert), _utLoopEd25519Key, sizeof(_utLoopEd25519Key),
    64u, true
};
#if UT_LOOP_PKCS1
/* Client leaves signed by an RSA CA with PKCS#1 v1.5, and that CA */
static const UTLoopKey_t _utLoopRsaCaLeaves[] = {
    { _utLoopRsaCaSha256Cert, sizeof(_utLoopRsaCaSha256Cert), _utLoopRsaCaSha256Key,
      sizeof(_utLoopRsaCaSha256Key), 64u, true },
    { _utLoopRsaCaSha512Cert, sizeof(_utLoopRsaCaSha512Cert), _utLoopRsaCaSha512Key,
      sizeof(_utLoopRsaCaSha512Key), 64u, true },
};
static const uint8_t *_utLoopRsaCa[1] = { _utLoopRsaCaCert };
static const uint32_t _utLoopRsaCaLens[1] = { sizeof(_utLoopRsaCaCert) };
static const SSFTLSRecTrustStore_t _utLoopRsaTrust = { _utLoopRsaCa, _utLoopRsaCaLens, 1u };
#endif
static uint32_t _utCertFnCalls;      /* Calls of the client certificate check */
static bool _utCertFnAccept;         /* What it answers */
static uint8_t _utCertFnHash[SSF_TLSD_PEER_CERT_HASH_SIZE]; /* The SHA-256 of the leaf it saw */

/* The client certificate check: counts, hashes the leaf, answers _utCertFnAccept */
static bool _UTLoopCertCheck(SSFNetTransport_t *child, const uint8_t *leafDer, uint32_t leafLen,
                             void *ctxOpt)
{
    SSF_ASSERT(child == &_utConn[0].transport);
    SSF_ASSERT(ctxOpt == &_utCertFnCalls);
    SSF_ASSERT(SSFTLSDConnGetState(&_utConn[0]) == SSF_TLSD_CONN_HANDSHAKE);
    _UTReenter(child);
    /* A setter from inside the check is refused; its own expired permit is not reaped here, */
    /* nor by the listener's accept(), so leafDer stays as it was                            */
    {
        SSFPortTick_t deadline = _utConn[0].hsDeadline;
        uint8_t before[SSF_SHA2_256_BYTE_SIZE];
        uint8_t after[SSF_SHA2_256_BYTE_SIZE];

        SSFSHA256(leafDer, leafLen, before, sizeof(before));
        _utConn[0].hsDeadline = 0;
        SSF_ASSERT(SSFTLSDListenerSetALPN(&_utLs, NULL, 0) == false);
        SSF_ASSERT(SSFTLSDConnGetState(&_utConn[0]) == SSF_TLSD_CONN_HANDSHAKE);
        SSF_ASSERT(_utLs.listener.accept(&_utLs.listener, &_utConn[1].transport, NULL) ==
                   SSF_NET_IO_WANT_READ);
        SSF_ASSERT(SSFTLSDConnGetState(&_utConn[0]) == SSF_TLSD_CONN_HANDSHAKE);
        SSF_ASSERT(_utLs.holder[0] == &_utConn[0]);
        SSFSHA256(leafDer, leafLen, after, sizeof(after));
        SSF_ASSERT(memcmp(before, after, sizeof(before)) == 0);
        _utConn[0].hsDeadline = deadline;
    }
    _utCertFnCalls++;
    SSFSHA256(leafDer, leafLen, _utCertFnHash, sizeof(_utCertFnHash));
    return _utCertFnAccept;
}

/* Checks child 0 connected with the client certificate cert, or with none if cert is NULL */
static void _UTLoopPeerIs(const UTLoopKey_t *cert)
{
    uint8_t h[SSF_TLSD_PEER_CERT_HASH_SIZE];
    uint8_t want[SSF_TLSD_PEER_CERT_HASH_SIZE];

    SSF_ASSERT(SSFTLSDConnGetState(&_utConn[0]) == SSF_TLSD_CONN_CONNECTED);
    SSF_ASSERT((_utLoopAlertCli == -1) && (_utLoopAlertSrv == -1));
    SSF_ASSERT_TEST(SSFTLSDConnGetPeerCertHash(&_utConn[0].transport, h, sizeof(h) - 1u));
    /* Was a certificate sent? */
    if (cert == NULL)
    {
        /* No */
        memset(h, 0xA5, sizeof(h));
        SSF_ASSERT(SSFTLSDConnGetPeerCertHash(&_utConn[0].transport, h, sizeof(h)) == false);
        memset(want, 0, sizeof(want));
        SSF_ASSERT(memcmp(h, want, sizeof(h)) == 0);
        return;
    }
    /* Yes, the getter and the check saw its SHA-256 */
    SSFSHA256(cert->cert, cert->certLen, want, sizeof(want));
    SSF_ASSERT(SSFTLSDConnGetPeerCertHash(&_utConn[0].transport, h, sizeof(h)));
    SSF_ASSERT(memcmp(h, want, sizeof(h)) == 0);
    SSF_ASSERT((_utLs.certFn == NULL) || (memcmp(_utCertFnHash, want, sizeof(want)) == 0));
}

/* Runs a started handshake the server fails late with desc: the client, done once its Finished */
/* is out, gets the alert at its next recv()                                                     */
static void _UTLoopFailLate(uint8_t desc)
{
    uint8_t buf[8];
    size_t n = 0;
    uint32_t k;
    SSFNetIOResult_t r = SSF_NET_IO_WANT_READ;

    (void)_UTLoopRun();
    SSF_ASSERT(SSFTLSDConnGetState(&_utConn[0]) == SSF_TLSD_CONN_ERROR);
    SSF_ASSERT(_utLs.holder[0] == NULL);
    for (k = 0; (k < 10u) && (r == SSF_NET_IO_WANT_READ); k++)
    {
        (void)_UTLoopMove(&_utSock[0], &_utCliSock);
        r = _utCli.transport.recv(&_utCli.transport, buf, sizeof(buf), &n);
    }
    SSF_ASSERT(r == SSF_NET_IO_ERROR);
#if SSF_TLS_CONFIG_ENABLE_TRACE == 1
    SSF_ASSERT(_utConn[0].rec.pendingAlert == desc);
    SSF_ASSERT(_utLoopAlertCli == (int16_t)desc);
#else
    SSF_UNUSED_INT(desc);
#endif
    _UTLoopEnd();
}

/* Starts a connection the server fails after the client's handshake ends, with alert desc */
static void _UTLoopFailAuth(uint8_t desc)
{
    _UTLoopStart(&_utLoopTrust, NULL, 0);
    _UTLoopFailLate(desc);
}

/* Starts a connection whose ClientHello1 is taken as sending early_data (skip bound bound), */
/* then queues 0-RTT records of the fragment lengths in lens after it                         */
static void _UTLoopStartEarly(uint32_t bound, const uint16_t *lens, uint32_t count)
{
    uint32_t i;

    _ssftlsdUTInject.earlySkip = bound;
    _UTLoopStart(&_utLoopTrust, NULL, 0);
    SSF_ASSERT(_utCli.transport.pollOpen(&_utCli.transport) == SSF_NET_IO_WANT_READ);
    SSF_ASSERT(_UTLoopMove(&_utCliSock, &_utSock[0]));
    for (i = 0; i < count; i++) _UTQueueEarly(0, lens[i]);
}

/* --------------------------------------------------------------------------------------------- */
/* 0-RTT records after early_data: skipped up to the bound, then bad_record_mac (D09, 4.2.10).   */
/* --------------------------------------------------------------------------------------------- */
static void _SSFTLSDUnitTestEarlyData(void)
{
    static const uint8_t ping[4] = { 'p', 'i', 'n', 'g' };
    static const uint16_t fit[2] = { 100u, 100u };
    static const uint16_t over[2] = { 100u, 101u };
    static const uint16_t big[2] = { 16640u, 100u };     /* 2^14 + 256: too big to hold */
    static const uint16_t tooBig[1] = { 16641u };        /* Over any TLSCiphertext */

    SSF_ASSERT(SSFRTCInit());
    SSF_ASSERT(SSFRTCSet(UT_LOOP_NOW));
    _UTSetup(UT_TLSD_LONG);
    SSFTLSDListenerSetTrace(&_utLs, _UTLoopTrace, &_utLoopAlertSrv);
    SSF_ASSERT(_UTLoopSetCert(&_utLoopKeys[0]));
#if UT_LOOP_HYBRID_SHARE == 0u
    /* X25519's share is used: a retry for a hybrid would drop early_data (4.1.2) */
    _ssftlsdUTInject.group = SSF_TLS_GROUP_X25519;
#endif

    /* Records within the bound are skipped; the client's Finished ends the skipping */
    _UTLoopStartEarly(300u, fit, 2u);
    SSF_ASSERT(_UTLoopRun() == SSF_NET_IO_SUCCESS);
    SSF_ASSERT(SSFTLSDConnGetState(&_utConn[0]) == SSF_TLSD_CONN_CONNECTED);
    SSF_ASSERT(_utConn[0].isEarlyData && (_utConn[0].rec.earlySkip == 0u));
    _UTLoopData(true, ping, sizeof(ping));
    _UTLoopData(false, ping, sizeof(ping));
    _UTLoopEnd();

    /* Records that end exactly at the bound are skipped; one byte past it fails as the */
    /* undecryptable record it is                                                     */
    _UTLoopStartEarly(200u, fit, 2u);
    SSF_ASSERT(_UTLoopRun() == SSF_NET_IO_SUCCESS);
    SSF_ASSERT(SSFTLSDConnGetState(&_utConn[0]) == SSF_TLSD_CONN_CONNECTED);
    _UTLoopEnd();
    _UTLoopStartEarly(200u, over, 2u);
    _UTLoopFailLate(SSF_TLS_ALERT_BAD_RECORD_MAC);

    /* A record too large for the receive buffer is skipped unread, charged to the bound (T04) */
    _UTLoopStartEarly(16740u, big, 2u);
    SSF_ASSERT(_UTLoopRun() == SSF_NET_IO_SUCCESS);
    SSF_ASSERT(SSFTLSDConnGetState(&_utConn[0]) == SSF_TLSD_CONN_CONNECTED);
    _UTLoopData(true, ping, sizeof(ping));
    _UTLoopEnd();
    _UTLoopStartEarly(16739u, big, 2u);
    _UTLoopFailLate(SSF_TLS_ALERT_BAD_RECORD_MAC);
    /* One too large to hold and past the bound fails at its header, as undecryptable */
    _UTLoopStartEarly(16639u, big, 1u);
    _UTLoopFailLate(SSF_TLS_ALERT_BAD_RECORD_MAC);
    _UTLoopStartEarly(65536u, tooBig, 1u);
    _UTLoopFailLate(SSF_TLS_ALERT_RECORD_OVERFLOW);

    /* Without early_data no record is skipped */
    _UTLoopStartEarly(0, fit, 1u);
    _UTLoopFailLate(SSF_TLS_ALERT_BAD_RECORD_MAC);
    memset(&_ssftlsdUTInject, 0, sizeof(_ssftlsdUTInject));
    _UTTeardown();
    SSFRTCDeInit();
}

#if (SSF_TLSD_CONFIG_MAX_RECV_RECORD + 2u + SSF_TLS_AEAD_TAG_SIZE) <= 16384u
/* --------------------------------------------------------------------------------------------- */
/* Records over this build's receive size, within the RFC maximum (small receive builds): a     */
/* protected one is record_overflow only if the client sent record_size_limit, a plaintext one  */
/* only over 2^14; otherwise internal_error.                                                     */
/* --------------------------------------------------------------------------------------------- */
static void _SSFTLSDUnitTestRecordSize(void)
{
    const uint16_t over = (uint16_t)(SSF_TLSD_CONFIG_MAX_RECV_RECORD + 2u + SSF_TLS_AEAD_TAG_SIZE);
    uint8_t hdr[5];
    uint8_t k;

    SSF_ASSERT(SSFRTCInit());
    SSF_ASSERT(SSFRTCSet(UT_LOOP_NOW));
    _UTSetup(UT_TLSD_LONG);
    SSFTLSDListenerSetTrace(&_utLs, _UTLoopTrace, &_utLoopAlertSrv);
    SSF_ASSERT(_UTLoopSetCert(&_utLoopKeys[0]));

    /* Protected, after the handshake */
    for (k = 0; k < 2u; k++)
    {
        _UTLoopStart(&_utLoopTrust, NULL, 0);
        SSF_ASSERT(_UTLoopRun() == SSF_NET_IO_SUCCESS);
        SSF_ASSERT(SSFTLSDConnGetState(&_utConn[0]) == SSF_TLSD_CONN_CONNECTED);
        SSF_ASSERT(_utConn[0].rec.peerRecordLimit != 0u);
        if (k == 1u) _utConn[0].rec.peerRecordLimit = 0;
        hdr[0] = SSF_TLS_CT_APPLICATION; hdr[1] = 0x03u; hdr[2] = 0x03u;
        hdr[3] = (uint8_t)(over >> 8); hdr[4] = (uint8_t)over;
        _UTSockQueue(&_utSock[0], hdr, sizeof(hdr));
        SSF_ASSERT(_UTRecv(&_utConn[0]) == SSF_NET_IO_ERROR);
        SSF_ASSERT(_utConn[0].rec.pendingAlert == ((k == 0u) ? SSF_TLS_ALERT_RECORD_OVERFLOW :
                                                               SSF_TLS_ALERT_INTERNAL_ERROR));
        _UTLoopEnd();
    }

    /* Plaintext, before keys */
    for (k = 0; k < 2u; k++)
    {
        uint16_t len = (k == 0u) ? 16385u : over;

        _UTAccept(0);
        hdr[0] = SSF_TLS_CT_HANDSHAKE; hdr[1] = 0x03u; hdr[2] = 0x01u;
        hdr[3] = (uint8_t)(len >> 8); hdr[4] = (uint8_t)len;
        _UTSockQueue(&_utSock[0], hdr, sizeof(hdr));
        SSF_ASSERT(_UTRecv(&_utConn[0]) == SSF_NET_IO_ERROR);
        SSF_ASSERT(_utConn[0].rec.pendingAlert == ((k == 0u) ? SSF_TLS_ALERT_RECORD_OVERFLOW :
                                                               SSF_TLS_ALERT_INTERNAL_ERROR));
        _UTChDone();
    }
    _UTTeardown();
    SSFRTCDeInit();
}
#endif

/* Sends a KeyUpdate from the client asking for one back, then moves the client to its next key */
static void _UTLoopCliKeyUpdate1(void)
{
    static const uint8_t ku1[5] = { SSF_TLS_HS_KEY_UPDATE, 0u, 0u, 1u, 1u };
    SSFTLSRec_t *r = &_utCli.rec;
    uint8_t key[SSF_TLS_MAX_KEY_SIZE];
    uint8_t iv[SSF_TLS_IV_SIZE];

    SSF_ASSERT(SSFTLSRecSendEncOnce(r, SSF_TLS_CT_HANDSHAKE, ku1, sizeof(ku1)) ==
               SSF_TLS_IO_SUCCESS);
    SSFTLSRecNextTrafficSecret(r, r->clientAppTrafficSecret);
    SSFTLSDeriveTrafficKeys(r->hash, r->clientAppTrafficSecret, r->hashLen, key, r->keyLen, iv,
                            SSF_TLS_IV_SIZE);
    SSFTLSRecSetKeys(r, &r->sendState, &r->sendStateInited, key, iv);
}

/* Returns the most application bytes recv() on t gets while the loopback moves, up to bufSize */
static size_t _UTLoopRecvAll(SSFNetTransport_t *t, uint8_t *bufOut, size_t bufSize,
                             SSFNetIOResult_t *lastOut)
{
    size_t total = 0;
    size_t n = 0;
    uint32_t k;
    SSFNetIOResult_t r = SSF_NET_IO_WANT_READ;

    for (k = 0; (k < 100u) && (total < bufSize); k++)
    {
        (void)_UTLoopMove(&_utCliSock, &_utSock[0]);
        (void)_UTLoopMove(&_utSock[0], &_utCliSock);
        r = t->recv(t, &bufOut[total], bufSize - total, &n);
        if (r == SSF_NET_IO_SUCCESS) total += n;
        else if (r != SSF_NET_IO_WANT_READ) break;
    }
    *lastOut = r;
    return total;
}

/* --------------------------------------------------------------------------------------------- */
/* After the handshake: KeyUpdate both ways, record_size_limit, close_notify from either side.  */
/* --------------------------------------------------------------------------------------------- */
static void _SSFTLSDUnitTestAfterHandshake(void)
{
    static const uint8_t ping[4] = { 'p', 'i', 'n', 'g' };
    SSFNetTransport_t *srv = &_utConn[0].transport;
    SSFNetTransport_t *cli = &_utCli.transport;
    uint8_t big[60];
    uint8_t got[64];
    size_t n = 0;
    size_t off;
    uint32_t i;
    uint32_t k;
    SSFNetIOResult_t last;

    SSF_ASSERT(SSFRTCInit());
    SSF_ASSERT(SSFRTCSet(UT_LOOP_NOW));
    _UTSetup(UT_TLSD_LONG);
    SSFTLSDListenerSetTrace(&_utLs, _UTLoopTrace, &_utLoopAlertSrv);
    SSF_ASSERT(_UTLoopSetCert(&_utLoopKeys[0]));
    _UTLoopStart(&_utLoopTrust, NULL, 0);
    SSF_ASSERT(_UTLoopRun() == SSF_NET_IO_SUCCESS);

    /* The record limit on either side: the third record is preceded by a KeyUpdate (5.5) */
    _utConn[0].rec.keyUpdateRecords = 2u;
    _utCli.rec.keyUpdateRecords = 2u;
    for (i = 0; i < 3u; i++)
    {
        _UTLoopData(false, ping, sizeof(ping));
        _UTLoopData(true, ping, sizeof(ping));
    }
    SSF_ASSERT(_utConn[0].rec.sendRecordsOnKey == 1u);
    SSF_ASSERT(_utCli.rec.sendRecordsOnKey == 1u);
    _utConn[0].rec.keyUpdateRecords = SSF_TLSD_CONFIG_KEY_UPDATE_RECORDS;
    _utCli.rec.keyUpdateRecords = SSF_TLSC_CONFIG_KEY_UPDATE_RECORDS;

    /* A KeyUpdate asking for one back (4.6.3): answered before the server's next data */
    _UTLoopCliKeyUpdate1();
    _UTLoopData(true, ping, sizeof(ping));
    SSF_ASSERT(_utConn[0].rec.keyUpdateOwed);
    SSF_ASSERT(_utConn[0].rec.sendRecordsOnKey == 1u);
    _UTLoopData(false, ping, sizeof(ping));
    SSF_ASSERT(!_utConn[0].rec.keyUpdateOwed);
    SSF_ASSERT(_utConn[0].rec.sendRecordsOnKey == 1u);

    /* The client's record_size_limit (RFC 8449): no record carries more than limit - 1 bytes */
    _utConn[0].rec.peerRecordLimit = 41u;
    memset(big, 'b', sizeof(big));
    off = _utSock[0].txLen;
    SSF_ASSERT(srv->send(srv, big, sizeof(big), &n) == SSF_NET_IO_SUCCESS);
    SSF_ASSERT(n == 40u);
    SSF_ASSERT(srv->send(srv, &big[40], sizeof(big) - 40u, &n) == SSF_NET_IO_SUCCESS);
    SSF_ASSERT(n == 20u);
    off += _UTRecordAt(0, off, SSF_TLS_CT_APPLICATION, 41u + SSF_TLS_AEAD_TAG_SIZE);
    off += _UTRecordAt(0, off, SSF_TLS_CT_APPLICATION, 41u + SSF_TLS_AEAD_TAG_SIZE);
    SSF_ASSERT(off == _utSock[0].txLen);
    SSF_ASSERT(_UTLoopRecvAll(cli, got, sizeof(big), &last) == sizeof(big));
    SSF_ASSERT(memcmp(got, big, sizeof(big)) == 0);

    /* The server's close_notify: the client sees the end; the server sends no more (6.1) */
    SSF_ASSERT(srv->shutdown(srv) == SSF_NET_IO_SUCCESS);
    /* send() after shutdown() is a caller error: ERROR, the child still reads (audit U09) */
    SSF_ASSERT(srv->send(srv, ping, sizeof(ping), &n) == SSF_NET_IO_ERROR);
    SSF_ASSERT(SSFTLSDConnGetState(&_utConn[0]) == SSF_TLSD_CONN_CONNECTED);
    SSF_ASSERT(srv->recv(srv, got, sizeof(got), &n) == SSF_NET_IO_WANT_READ);
    SSF_ASSERT(_UTLoopRecvAll(cli, got, sizeof(got), &last) == 0u);
    SSF_ASSERT(last == SSF_NET_IO_CLOSED);
    /* ssftlsc answers with its own close_notify, which the server sees as the end */
    SSF_ASSERT(cli->send(cli, ping, sizeof(ping), &n) == SSF_NET_IO_ERROR);
    SSF_ASSERT(_UTLoopRecvAll(srv, got, sizeof(got), &last) == 0u);
    SSF_ASSERT(last == SSF_NET_IO_CLOSED);
    SSF_ASSERT(SSFTLSDConnGetState(&_utConn[0]) == SSF_TLSD_CONN_CLOSED);
    SSF_ASSERT(srv->recv(srv, got, sizeof(got), &n) == SSF_NET_IO_CLOSED);
    SSF_ASSERT(srv->send(srv, ping, sizeof(ping), &n) == SSF_NET_IO_CLOSED);
    SSF_ASSERT(srv->shutdown(srv) == SSF_NET_IO_CLOSED);
    _UTLoopEnd();

    /* The client closing first: the server answers with its own and ends, keys wiped */
    _UTLoopStart(&_utLoopTrust, NULL, 0);
    SSF_ASSERT(_UTLoopRun() == SSF_NET_IO_SUCCESS);
    SSF_ASSERT(cli->shutdown(cli) == SSF_NET_IO_SUCCESS);
    SSF_ASSERT(_UTLoopRecvAll(srv, got, sizeof(got), &last) == 0u);
    SSF_ASSERT(last == SSF_NET_IO_CLOSED);
    SSF_ASSERT(SSFTLSDConnGetState(&_utConn[0]) == SSF_TLSD_CONN_CLOSED);
    SSF_ASSERT(_utConn[0].rec.clientAppTrafficSecret[0] == 0u);
    SSF_ASSERT(srv->send(srv, ping, sizeof(ping), &n) == SSF_NET_IO_CLOSED);
    SSF_ASSERT(_UTLoopRecvAll(cli, got, sizeof(got), &last) == 0u);
    SSF_ASSERT(last == SSF_NET_IO_CLOSED);
    _UTLoopEnd();

    /* The client's TCP connection ending without close_notify is a truncation: ERROR (T15) */
    _UTLoopStart(&_utLoopTrust, NULL, 0);
    SSF_ASSERT(_UTLoopRun() == SSF_NET_IO_SUCCESS);
    _utSock[0].isPeerClosed = true;
    SSF_ASSERT(srv->recv(srv, got, sizeof(got), &n) == SSF_NET_IO_ERROR);
    SSF_ASSERT(SSFTLSDConnGetState(&_utConn[0]) == SSF_TLSD_CONN_ERROR);
    SSF_ASSERT(srv->recv(srv, got, sizeof(got), &n) == SSF_NET_IO_ERROR);
    _UTLoopEnd();

    /* The server's close_notify, then the client's bare TCP close: an orderly end */
    _UTLoopStart(&_utLoopTrust, NULL, 0);
    SSF_ASSERT(_UTLoopRun() == SSF_NET_IO_SUCCESS);
    SSF_ASSERT(srv->shutdown(srv) == SSF_NET_IO_SUCCESS);
    _utSock[0].isPeerClosed = true;
    SSF_ASSERT(srv->recv(srv, got, sizeof(got), &n) == SSF_NET_IO_CLOSED);
    SSF_ASSERT(SSFTLSDConnGetState(&_utConn[0]) == SSF_TLSD_CONN_CLOSED);
    _UTLoopEnd();

    /* The server's close_notify, then a forged record: a failure, not a close */
    _UTLoopStart(&_utLoopTrust, NULL, 0);
    SSF_ASSERT(_UTLoopRun() == SSF_NET_IO_SUCCESS);
    SSF_ASSERT(srv->shutdown(srv) == SSF_NET_IO_SUCCESS);
    {
        static const uint8_t forged[5u + 32u] = { 0x17u, 0x03u, 0x03u, 0x00u, 32u, 0xa5u };

        _UTSockQueue(&_utSock[0], forged, sizeof(forged));
    }
    SSF_ASSERT(srv->recv(srv, got, sizeof(got), &n) == SSF_NET_IO_ERROR);
    SSF_ASSERT(SSFTLSDConnGetState(&_utConn[0]) == SSF_TLSD_CONN_ERROR);
    _UTLoopEnd();

    /* The server's close_notify, then part of a record (header, then header and some body) */
    /* and a TCP close: truncated, not a close                                              */
    for (i = 0; i < 2u; i++)
    {
        static const uint8_t part[5u + 4u] = { 0x17u, 0x03u, 0x03u, 0x00u, 32u, 0xa5u };

        _UTLoopStart(&_utLoopTrust, NULL, 0);
        SSF_ASSERT(_UTLoopRun() == SSF_NET_IO_SUCCESS);
        SSF_ASSERT(srv->shutdown(srv) == SSF_NET_IO_SUCCESS);
        _UTSockQueue(&_utSock[0], part, (i == 0u) ? 3u : sizeof(part));
        SSF_ASSERT(srv->recv(srv, got, sizeof(got), &n) == SSF_NET_IO_WANT_READ);
        _utSock[0].isPeerClosed = true;
        SSF_ASSERT(srv->recv(srv, got, sizeof(got), &n) == SSF_NET_IO_ERROR);
        SSF_ASSERT(SSFTLSDConnGetState(&_utConn[0]) == SSF_TLSD_CONN_ERROR);
        _UTLoopEnd();
    }

    /* The server's close_notify, then the client's reset seen by send() (close_notify part-  */
    /* sent) or by the inner shutdown(): an orderly end between records, but truncation with */
    /* part of a client record read (audit U05). k bit 0: part read; bit 1: via shutdown()   */
    for (k = 0; k < 4u; k++)
    {
        static const uint8_t partHdr[3] = { 0x17u, 0x03u, 0x03u };
        bool isPart = ((k & 1u) != 0u);

        _UTLoopStart(&_utLoopTrust, NULL, 0);
        SSF_ASSERT(_UTLoopRun() == SSF_NET_IO_SUCCESS);
        _utSock[0].txCap = ((k & 2u) != 0u) ? 0u : 7u;
        SSF_ASSERT(srv->shutdown(srv) ==
                   (((k & 2u) != 0u) ? SSF_NET_IO_SUCCESS : SSF_NET_IO_WANT_WRITE));
        if (isPart) _UTSockQueue(&_utSock[0], partHdr, sizeof(partHdr));
        SSF_ASSERT(srv->recv(srv, got, sizeof(got), &n) ==
                   (((k & 2u) != 0u) ? SSF_NET_IO_WANT_READ : SSF_NET_IO_WANT_WRITE));
        _utSock[0].isTxReset = true;
        SSF_ASSERT(srv->shutdown(srv) == (isPart ? SSF_NET_IO_ERROR : SSF_NET_IO_CLOSED));
        SSF_ASSERT(SSFTLSDConnGetState(&_utConn[0]) ==
                   (isPart ? SSF_TLSD_CONN_ERROR : SSF_TLSD_CONN_CLOSED));
        _utSock[0].isTxReset = false;
        _utSock[0].txCap = 0;
        _UTLoopEnd();
    }

    /* The client's close_notify while a server record is part-sent (audit U04): the record, */
    /* then the answering close_notify, go out first (WANT_WRITE, no new data taken), then   */
    /* CLOSED; the client gets every byte send() took and an orderly end. Finished by recv(), */
    /* then by shutdown()                                                                     */
    for (k = 0; k < 2u; k++)
    {
        _UTLoopStart(&_utLoopTrust, NULL, 0);
        SSF_ASSERT(_UTLoopRun() == SSF_NET_IO_SUCCESS);
        _utSock[0].txCap = 7u;
        off = _utSock[0].txLen;
        SSF_ASSERT(srv->send(srv, ping, sizeof(ping), &n) == SSF_NET_IO_SUCCESS);
        SSF_ASSERT(n == sizeof(ping));
        SSF_ASSERT(_utSock[0].txLen == (off + 7u));
        SSF_ASSERT(cli->shutdown(cli) == SSF_NET_IO_SUCCESS);
        (void)_UTLoopMove(&_utCliSock, &_utSock[0]);
        SSF_ASSERT(srv->recv(srv, got, sizeof(got), &n) == SSF_NET_IO_WANT_WRITE);
        SSF_ASSERT(SSFTLSDConnGetState(&_utConn[0]) == SSF_TLSD_CONN_CONNECTED);
        SSF_ASSERT(srv->send(srv, ping, sizeof(ping), &n) == SSF_NET_IO_WANT_WRITE);
        SSF_ASSERT(n == 0u);
        SSF_ASSERT(srv->recv(srv, got, sizeof(got), &n) == SSF_NET_IO_WANT_WRITE);
        for (i = 0; i < 20u; i++)
        {
            last = (k == 0u) ? srv->recv(srv, got, sizeof(got), &n) : srv->shutdown(srv);
            if (last != SSF_NET_IO_WANT_WRITE) break;
        }
        SSF_ASSERT(last == SSF_NET_IO_CLOSED);
        SSF_ASSERT(SSFTLSDConnGetState(&_utConn[0]) == SSF_TLSD_CONN_CLOSED);
        SSF_ASSERT(_utConn[0].rec.clientAppTrafficSecret[0] == 0u);
        _utSock[0].txCap = 0;
        SSF_ASSERT(_UTLoopRecvAll(cli, got, sizeof(got), &last) == sizeof(ping));
        SSF_ASSERT(memcmp(got, ping, sizeof(ping)) == 0);
        SSF_ASSERT(last == SSF_NET_IO_CLOSED);
        _UTLoopEnd();
    }

    /* ...and the record's tail lost to a reset while it is pushed: ERROR, not CLOSED */
    _UTLoopStart(&_utLoopTrust, NULL, 0);
    SSF_ASSERT(_UTLoopRun() == SSF_NET_IO_SUCCESS);
    _utSock[0].txCap = 7u;
    SSF_ASSERT(srv->send(srv, ping, sizeof(ping), &n) == SSF_NET_IO_SUCCESS);
    SSF_ASSERT(cli->shutdown(cli) == SSF_NET_IO_SUCCESS);
    (void)_UTLoopMove(&_utCliSock, &_utSock[0]);
    SSF_ASSERT(srv->recv(srv, got, sizeof(got), &n) == SSF_NET_IO_WANT_WRITE);
    _utSock[0].isTxReset = true;
    SSF_ASSERT(srv->recv(srv, got, sizeof(got), &n) == SSF_NET_IO_ERROR);
    SSF_ASSERT(SSFTLSDConnGetState(&_utConn[0]) == SSF_TLSD_CONN_ERROR);
    _utSock[0].isTxReset = false;
    _utSock[0].txCap = 0;
    _UTLoopEnd();

    /* The same for the client: the server's close_notify while a client record is part-sent */
    for (k = 0; k < 2u; k++)
    {
        _UTLoopStart(&_utLoopTrust, NULL, 0);
        SSF_ASSERT(_UTLoopRun() == SSF_NET_IO_SUCCESS);
        _utCliSock.txCap = 7u;
        SSF_ASSERT(cli->send(cli, ping, sizeof(ping), &n) == SSF_NET_IO_SUCCESS);
        SSF_ASSERT(n == sizeof(ping));
        SSF_ASSERT(srv->shutdown(srv) == SSF_NET_IO_SUCCESS);
        (void)_UTLoopMove(&_utSock[0], &_utCliSock);
        SSF_ASSERT(cli->recv(cli, got, sizeof(got), &n) == SSF_NET_IO_WANT_WRITE);
        SSF_ASSERT(cli->send(cli, ping, sizeof(ping), &n) == SSF_NET_IO_WANT_WRITE);
        SSF_ASSERT(n == 0u);
        SSF_ASSERT(cli->recv(cli, got, sizeof(got), &n) == SSF_NET_IO_WANT_WRITE);
        for (i = 0; i < 20u; i++)
        {
            last = (k == 0u) ? cli->recv(cli, got, sizeof(got), &n) : cli->shutdown(cli);
            if (last != SSF_NET_IO_WANT_WRITE) break;
        }
        SSF_ASSERT(last == SSF_NET_IO_CLOSED);
        SSF_ASSERT(SSFTLSCIsPeerCloseNotify(&_utCli));
        SSF_ASSERT(cli->recv(cli, got, sizeof(got), &n) == SSF_NET_IO_ERROR);
        _utCliSock.txCap = 0;
        SSF_ASSERT(_UTLoopRecvAll(srv, got, sizeof(got), &last) == sizeof(ping));
        SSF_ASSERT(memcmp(got, ping, sizeof(ping)) == 0);
        SSF_ASSERT(last == SSF_NET_IO_CLOSED);
        SSF_ASSERT(SSFTLSDConnGetState(&_utConn[0]) == SSF_TLSD_CONN_CLOSED);
        _UTLoopEnd();
    }

    /* A reader with nothing to read while its own record is part-sent is told to wait for */
    /* writability, not readability; once the tail is out, readability again (audit U17)   */
    for (k = 0; k < 2u; k++)
    {
        SSFNetTransport_t *me;
        SSFNetTransport_t *peer;
        UTFakeSock_t *meSock;

        _UTLoopStart(&_utLoopTrust, NULL, 0);
        SSF_ASSERT(_UTLoopRun() == SSF_NET_IO_SUCCESS);
        me = (k == 0u) ? srv : cli;
        peer = (k == 0u) ? cli : srv;
        meSock = (k == 0u) ? &_utSock[0] : &_utCliSock;
        meSock->txCap = 7u;
        SSF_ASSERT(me->send(me, ping, sizeof(ping), &n) == SSF_NET_IO_SUCCESS);
        SSF_ASSERT(n == sizeof(ping));
        SSF_ASSERT(me->recv(me, got, sizeof(got), &n) == SSF_NET_IO_WANT_WRITE);
        SSF_ASSERT(n == 0u);
        /* The same when every record one recv() reads is for the TLS layer only (KeyUpdates, */
        /* one more than it reads)                                                             */
        if (k == 0u)
        {
            for (i = 0; i < 5u; i++) _UTLoopCliKeyUpdate1();
            (void)_UTLoopMove(&_utCliSock, &_utSock[0]);
            SSF_ASSERT(me->recv(me, got, sizeof(got), &n) == SSF_NET_IO_WANT_WRITE);
            SSF_ASSERT((n == 0u) && _utConn[0].rec.keyUpdateOwed);
            SSF_ASSERT(_utSock[0].rxLen > _utSock[0].rxPos);         /* Not all read: capped */
        }
        for (i = 0; i < 20u; i++)
        {
            last = me->recv(me, got, sizeof(got), &n);
            if (last != SSF_NET_IO_WANT_WRITE) break;
        }
        SSF_ASSERT(last == SSF_NET_IO_WANT_READ);
        SSF_ASSERT(me->recv(me, got, sizeof(got), &n) == SSF_NET_IO_WANT_READ);
        meSock->txCap = 0;
        SSF_ASSERT(_UTLoopRecvAll(peer, got, sizeof(got), &last) == sizeof(ping));
        SSF_ASSERT(memcmp(got, ping, sizeof(ping)) == 0);
        _UTLoopEnd();
    }

    /* ...and the client's tail lost to a reset: ERROR */
    _UTLoopStart(&_utLoopTrust, NULL, 0);
    SSF_ASSERT(_UTLoopRun() == SSF_NET_IO_SUCCESS);
    _utCliSock.txCap = 7u;
    SSF_ASSERT(cli->send(cli, ping, sizeof(ping), &n) == SSF_NET_IO_SUCCESS);
    SSF_ASSERT(srv->shutdown(srv) == SSF_NET_IO_SUCCESS);
    (void)_UTLoopMove(&_utSock[0], &_utCliSock);
    SSF_ASSERT(cli->recv(cli, got, sizeof(got), &n) == SSF_NET_IO_WANT_WRITE);
    _utCliSock.isTxReset = true;
    SSF_ASSERT(cli->recv(cli, got, sizeof(got), &n) == SSF_NET_IO_ERROR);
    _utCliSock.isTxReset = false;
    _utCliSock.txCap = 0;
    _UTLoopEnd();
    _UTTeardown();
    SSFRTCDeInit();
}

/* Answers with the SHA-256 of the client certificate of the TLS child the request came on */
static void _UTHttpsWho(void *ctx, SSFHTTPDReq_t *req)
{
    uint8_t hash[SSF_TLSD_PEER_CERT_HASH_SIZE];

    SSF_UNUSED_PTR(ctx);
    SSF_ASSERT(SSFTLSDConnGetPeerCertHash(SSFHTTPDGetTransport(req), hash, sizeof(hash)));
    SSF_ASSERT(SSFHTTPDRespond(req, 200u, "application/octet-stream", NULL, 0, hash,
                               sizeof(hash)));
}

/* Moves bytes between the client and the one open https child, and runs the server; the */
/* index of that child, or UT_HS_CONNS if none is open                                   */
static uint32_t _UTHttpsStep(void)
{
    uint32_t i;

    (void)SSFHTTPDTask(NULL);
    for (i = 0; i < UT_HS_CONNS; i++)
    {
        if (_utHsSock[i].isOpen) break;
    }
    if (i < UT_HS_CONNS)
    {
        (void)_UTLoopMove(&_utCliSock, &_utHsSock[i]);
        (void)_UTLoopMove(&_utHsSock[i], &_utCliSock);
    }
    return i;
}

/* --------------------------------------------------------------------------------------------- */
/* https: ssfhttpd over the TLS listener with client authentication, a real ssftlsc client.      */
/* --------------------------------------------------------------------------------------------- */
static void _SSFTLSDUnitTestHttps(void)
{
    static const char req[] = "GET /who HTTP/1.1\r\nHost: loop.example\r\n"
                              "Connection: close\r\n\r\n";
    static const SSFHTTPDRoute_t routes[1] = {
        { "GET", "/who", _UTHttpsWho, SSF_HTTPD_BODY_NONE, 0, NULL, NULL, NULL }
    };
    static SSFHTTPDOpts_t opts;
    SSFNetTransport_t *cli = &_utCli.transport;
    uint8_t hash[32];
    uint8_t resp[512];
    size_t respLen = 0;
    size_t n = 0;
    uint32_t i;
    uint32_t k;
    SSFNetIOResult_t r = SSF_NET_IO_WANT_READ;
    bool isSent = false;

    SSF_ASSERT(SSFRTCInit());
    SSF_ASSERT(SSFRTCSet(UT_LOOP_NOW));
    _UTLisInit(&_utLis);
    memset(&_utLs, 0, sizeof(_utLs));
    SSFTLSDListenerInit(&_utLs, &_utLis.listener, UT_TLSD_LONG);
    SSF_ASSERT(_UTLoopSetCert(&_utLoopKeys[0]));
    SSF_ASSERT(SSFTLSDListenerSetClientAuth(&_utLs, SSF_TLSD_CLIENT_AUTH_REQUIRE,
                                            &_utLoopTrust));
    memset(&opts, 0, sizeof(opts));
    for (i = 0; i < UT_HS_CONNS; i++)
    {
        _UTSockInit(&_utHsSock[i]);
        memset(&_utHsConn[i], 0, sizeof(_utHsConn[i]));
        SSFTLSDConnInit(&_utHsConn[i], &_utHsSock[i].transport);
        opts.children[i] = &_utHsConn[i].transport;
    }
    opts.listeners[0] = &_utLs.listener;
    opts.listenerCount = 1u;
    opts.routesOpt = routes;
    opts.routeCount = 1u;
    opts.headTimeout = UT_TLSD_LONG;
    opts.bodyIdleTimeout = UT_TLSD_LONG;
    opts.sendIdleTimeout = UT_TLSD_LONG;
    SSFHTTPDInit();
    SSF_ASSERT(SSFHTTPDStart(&opts));
    SSF_ASSERT(_utLis.isListening);

    /* The client connects with a certificate; the request goes once the handshake is done */
    _utLoopCliCert = &_utLoopEd25519;
    _UTLoopCliStart(&_utLoopTrust, NULL, 0);
    _utLis.pending = 1u;
    for (k = 0; (k < 2000u) && (r != SSF_NET_IO_CLOSED); k++)
    {
        (void)_UTHttpsStep();
        if (!isSent)
        {
            /* Is the handshake done? */
            if (cli->pollOpen(cli) == SSF_NET_IO_SUCCESS)
            {
                /* Yes */
                SSF_ASSERT(cli->send(cli, (const uint8_t *)req, sizeof(req) - 1u, &n) ==
                           SSF_NET_IO_SUCCESS);
                SSF_ASSERT(n == (sizeof(req) - 1u));
                isSent = true;
            }
            continue;
        }
        r = cli->recv(cli, &resp[respLen], sizeof(resp) - respLen, &n);
        if (r == SSF_NET_IO_SUCCESS) respLen += n;
        else SSF_ASSERT((r == SSF_NET_IO_WANT_READ) || (r == SSF_NET_IO_CLOSED));
    }
    SSF_ASSERT(r == SSF_NET_IO_CLOSED);

    /* 200, and the body is the hash of the certificate the client presented */
    SSF_ASSERT((respLen > 32u) && (memcmp(resp, "HTTP/1.1 200 ", 13u) == 0));
    SSFSHA256(_utLoopEd25519.cert, _utLoopEd25519.certLen, hash, sizeof(hash));
    SSF_ASSERT(memcmp(&resp[respLen - 32u], hash, sizeof(hash)) == 0);
    _utCli.transport.close(&_utCli.transport);
    SSFTLSCDeInit(&_utCli);
    _utLoopCliCert = NULL;

    SSFHTTPDStop();
    SSFHTTPDDeInit();
    SSF_ASSERT(_utLis.isListening == false);
    for (i = 0; i < UT_HS_CONNS; i++) SSFTLSDConnDeInit(&_utHsConn[i]);
    SSFTLSDListenerDeInit(&_utLs);
    SSFRTCDeInit();
}

/* --------------------------------------------------------------------------------------------- */
/* Client authentication: each client key type, REQUEST without one, the app's check (D06).      */
/* --------------------------------------------------------------------------------------------- */
static void _SSFTLSDUnitTestClientAuth(void)
{
    static const uint8_t ping[] = "ping from a known client";
    static const SSFTLSRecTrustStore_t noAnchors = { _utLoopCa, _utLoopCaLens, 0u };
    size_t nKeys = sizeof(_utLoopKeys) / sizeof(_utLoopKeys[0]);
    uint32_t calls;
    size_t k;

    SSF_ASSERT(SSFRTCInit());
    SSF_ASSERT(SSFRTCSet(UT_LOOP_NOW));
    _UTSetup(UT_TLSD_LONG);
    SSFTLSDListenerSetTrace(&_utLs, _UTLoopTrace, &_utLoopAlertSrv);
    SSF_ASSERT(_UTLoopSetCert(&_utLoopKeys[0]));

    /* Setters: anchors are needed unless NONE; a refused setting keeps the one before */
    SSF_ASSERT_TEST(SSFTLSDListenerSetClientAuth(NULL, SSF_TLSD_CLIENT_AUTH_NONE, NULL));
    SSF_ASSERT_TEST(SSFTLSDListenerSetClientAuth(&_utLs, SSF_TLSD_CLIENT_AUTH_MAX, NULL));
    SSF_ASSERT_TEST(SSFTLSDListenerSetClientAuth(&_utLs, SSF_TLSD_CLIENT_AUTH_MIN, NULL));
    SSF_ASSERT(SSFTLSDListenerSetClientAuth(&_utLs, SSF_TLSD_CLIENT_AUTH_REQUIRE, NULL) == false);
    SSF_ASSERT(SSFTLSDListenerSetClientAuth(&_utLs, SSF_TLSD_CLIENT_AUTH_REQUEST, &noAnchors) ==
               false);
    SSF_ASSERT(_utLs.clientAuth == SSF_TLSD_CLIENT_AUTH_NONE);
    SSF_ASSERT(SSFTLSDListenerSetClientAuth(&_utLs, SSF_TLSD_CLIENT_AUTH_NONE, NULL));
    SSF_ASSERT_TEST(SSFTLSDListenerSetClientCertCheck(NULL, NULL, NULL));
#if SSF_TLSD_CONFIG_ALLOW_VALIDITY_OPT_OUT == 1
    SSF_ASSERT_TEST(SSFTLSDListenerSetValidityPolicy(NULL, SSF_TLSD_VALIDITY_ALWAYS));
    SSF_ASSERT_TEST(SSFTLSDListenerSetValidityPolicy(&_utLs, SSF_TLSD_VALIDITY_MAX));
#endif

    /* Not asked: a client with a certificate sends none */
    _utLoopCliCert = &_utLoopKeys[0];
    _UTLoopStart(&_utLoopTrust, NULL, 0);
    SSF_ASSERT(_UTLoopRun() == SSF_NET_IO_SUCCESS);
    _UTLoopPeerIs(NULL);
    SSF_ASSERT(_utConn[0].isCertReq == false);
    _UTLoopEnd();

    /* Required: each key type the client signs with and the server verifies */
    SSF_ASSERT(SSFTLSDListenerSetClientAuth(&_utLs, SSF_TLSD_CLIENT_AUTH_REQUIRE,
                                            &_utLoopTrust));
    SSFTLSDListenerSetClientCertCheck(&_utLs, _UTLoopCertCheck, &_utCertFnCalls);
    _utCertFnAccept = true;
    for (k = 0; k < nKeys; k++)
    {
        _utLoopCliCert = &_utLoopKeys[k];
        calls = _utCertFnCalls;
#if SSF_TLSC_CONFIG_MLDSA == 1u
        /* Is it an ML-DSA key, which a client built to verify only refuses? */
        if (!_utLoopKeys[k].isClientOk)
        {
            /* Yes */
            SSFTLSCInit(&_utCli, &_utCliSock.transport, &_utLoopTrust);
            SSF_ASSERT(SSFPKeyDecodeDER(_utLoopKeys[k].key, _utLoopKeys[k].keyLen,
                                        &_utLoopCliKey));
            SSF_ASSERT(SSFTLSCSetClientCert(&_utCli, &_utLoopKeys[k].cert,
                                            &_utLoopKeys[k].certLen, 1u,
                                            &_utLoopCliKey) == false);
            SSFTLSCDeInit(&_utCli);
            continue;
        }
#endif
        /* Can it be used, or does the client find no scheme and send an empty Certificate? */
        if (_utLoopKeys[k].isClientOk)
        {
            /* It can */
            _UTLoopStart(&_utLoopTrust, NULL, 0);
            SSF_ASSERT(_UTLoopRun() == SSF_NET_IO_SUCCESS);
            _UTLoopPeerIs(&_utLoopKeys[k]);
            SSF_ASSERT(_utCertFnCalls == (calls + 1u));
            _UTLoopData(true, ping, sizeof(ping));
            _UTLoopEnd();
        }
        else
        {
            /* It cannot */
            _UTLoopFailAuth(SSF_TLS_ALERT_CERTIFICATE_REQUIRED);
            SSF_ASSERT(_utCertFnCalls == calls);
        }
    }

    /* A refused change keeps REQUIRE: a client without a certificate is still refused (T02) */
    SSF_ASSERT(SSFTLSDListenerSetClientAuth(&_utLs, SSF_TLSD_CLIENT_AUTH_REQUEST, &noAnchors) ==
               false);
    SSF_ASSERT(SSFTLSDListenerSetClientAuth(&_utLs, SSF_TLSD_CLIENT_AUTH_REQUIRE, NULL) == false);
    _utLoopCliCert = NULL;
    _UTLoopFailAuth(SSF_TLS_ALERT_CERTIFICATE_REQUIRED);

    /* The client's Certificate, CertificateVerify and Finished arrive together: each verify */
    /* step still ends its call with WANT_WRITE, as the next message is already there (T06)  */
    _utLoopCliCert = &_utLoopKeys[0];
    _utLoopCliFirst = true;
    _UTLoopStart(&_utLoopTrust, NULL, 0);
    SSF_ASSERT(_UTLoopRun() == SSF_NET_IO_SUCCESS);
    _UTLoopPeerIs(&_utLoopKeys[0]);
    _UTLoopEnd();
    _utLoopCliFirst = false;
    /* The server's flight arrives whole with its ServerHello: the client's steps likewise */
    _utLoopSrvFirst = true;
    _UTLoopStart(&_utLoopTrust, NULL, 0);
    SSF_ASSERT(_UTLoopRun() == SSF_NET_IO_SUCCESS);
    _UTLoopPeerIs(&_utLoopKeys[0]);
    _UTLoopEnd();
    _utLoopSrvFirst = false;
    /* The check calling its child's transport: refused, the handshake goes on (audit N5) */
    for (_utReenter = 1u; _utReenter <= 4u; _utReenter++)
    {
        calls = _utCertFnCalls;
        _UTLoopStart(&_utLoopTrust, NULL, 0);
        SSF_ASSERT(_UTLoopRun() == SSF_NET_IO_SUCCESS);
        _UTLoopPeerIs(&_utLoopKeys[0]);
        SSF_ASSERT(_utCertFnCalls == (calls + 1u));
        _UTLoopEnd();
    }
    _utReenter = 0;

    /* Requested: a client without a certificate connects, one with one proves it */
    SSF_ASSERT(SSFTLSDListenerSetClientAuth(&_utLs, SSF_TLSD_CLIENT_AUTH_REQUEST,
                                            &_utLoopTrust));
    _utLoopCliCert = NULL;
    calls = _utCertFnCalls;
    _UTLoopStart(&_utLoopTrust, NULL, 0);
    SSF_ASSERT(_UTLoopRun() == SSF_NET_IO_SUCCESS);
    _UTLoopPeerIs(NULL);
    SSF_ASSERT(_utCertFnCalls == calls);
    _UTLoopEnd();
    _utLoopCliCert = &_utLoopKeys[0];
    _UTLoopStart(&_utLoopTrust, NULL, 0);
    SSF_ASSERT(_UTLoopRun() == SSF_NET_IO_SUCCESS);
    _UTLoopPeerIs(&_utLoopKeys[0]);
    _UTLoopEnd();

    /* Without the check, any verified certificate is accepted */
    SSFTLSDListenerSetClientCertCheck(&_utLs, NULL, NULL);
    calls = _utCertFnCalls;
    _UTLoopStart(&_utLoopTrust, NULL, 0);
    SSF_ASSERT(_UTLoopRun() == SSF_NET_IO_SUCCESS);
    SSF_ASSERT(_utCertFnCalls == calls);
    _UTLoopEnd();

#if UT_LOOP_PKCS1
    /* Certificates an RSA CA signed with PKCS#1: the client sends one only if that is offered */
    SSF_ASSERT(SSFTLSDListenerSetClientAuth(&_utLs, SSF_TLSD_CLIENT_AUTH_REQUIRE,
                                            &_utLoopRsaTrust));
    for (k = 0; k < (sizeof(_utLoopRsaCaLeaves) / sizeof(_utLoopRsaCaLeaves[0])); k++)
    {
        _utLoopCliCert = &_utLoopRsaCaLeaves[k];
        _UTLoopStart(&_utLoopTrust, NULL, 0);
        SSF_ASSERT(_UTLoopRun() == SSF_NET_IO_SUCCESS);
        _UTLoopPeerIs(&_utLoopRsaCaLeaves[k]);
        _UTLoopEnd();
    }
#endif

    _utLoopCliCert = NULL;
    SSF_ASSERT(SSFTLSDListenerSetClientAuth(&_utLs, SSF_TLSD_CLIENT_AUTH_NONE, NULL));
    _UTTeardown();
    SSFRTCDeInit();
}

/* --------------------------------------------------------------------------------------------- */
/* Client authentication failures: the server's alert reaches the client.                        */
/* --------------------------------------------------------------------------------------------- */
static void _SSFTLSDUnitTestClientAuthFail(void)
{
    SSF_ASSERT(SSFRTCInit());
    SSF_ASSERT(SSFRTCSet(UT_LOOP_NOW));
    _UTSetup(UT_TLSD_LONG);
    SSFTLSDListenerSetTrace(&_utLs, _UTLoopTrace, &_utLoopAlertSrv);
    SSF_ASSERT(_UTLoopSetCert(&_utLoopKeys[0]));
    SSF_ASSERT(SSFTLSDListenerSetClientAuth(&_utLs, SSF_TLSD_CLIENT_AUTH_REQUIRE,
                                            &_utLoopTrust));

    /* No certificate; one from another CA; one not for clients; one expired */
    _utLoopCliCert = NULL;
    _UTLoopFailAuth(SSF_TLS_ALERT_CERTIFICATE_REQUIRED);
    _utLoopCliCert = &_utLoopUntrusted;
    _UTLoopFailAuth(SSF_TLS_ALERT_UNKNOWN_CA);
    _utLoopCliCert = &_utLoopServerOnly;
    _UTLoopFailAuth(SSF_TLS_ALERT_CERTIFICATE_UNKNOWN);
    _utLoopCliCert = &_utLoopExpired;
    _UTLoopFailAuth(SSF_TLS_ALERT_CERTIFICATE_EXPIRED);

    /* The app refuses the client */
    SSFTLSDListenerSetClientCertCheck(&_utLs, _UTLoopCertCheck, &_utCertFnCalls);
    _utCertFnAccept = false;
    _utLoopCliCert = &_utLoopKeys[0];
    _UTLoopFailAuth(SSF_TLSD_UT_ALERT_ACCESS_DENIED);
    _utCertFnAccept = true;
    SSFTLSDListenerSetClientCertCheck(&_utLs, NULL, NULL);

    /* A bad signature; a scheme not the key's; a scheme not offered (an Ed25519 client) */
    _utLoopCliCert = &_utLoopEd25519;
    _ssftlsdUTInject.isCvBad = true;
    _UTLoopFailAuth(SSF_TLS_ALERT_DECRYPT_ERROR);
    _ssftlsdUTInject.isCvBad = false;
    _ssftlsdUTInject.cvScheme = SSF_TLS_SIG_RSA_PSS_RSAE_SHA256;
    _UTLoopFailAuth(SSF_TLS_ALERT_ILLEGAL_PARAMETER);
    _ssftlsdUTInject.cvScheme = SSF_TLS_SIG_RSA_PKCS1_SHA256;
    _UTLoopFailAuth(SSF_TLS_ALERT_ILLEGAL_PARAMETER);
#if UT_LOOP_PSS
    /* PKCS#1 is offered for certificates only: not for a CertificateVerify, RSA key or not */
    _utLoopCliCert = &_utLoopRsaKey;
    _UTLoopFailAuth(SSF_TLS_ALERT_ILLEGAL_PARAMETER);
    _utLoopCliCert = &_utLoopEd25519;
#endif
    _ssftlsdUTInject.cvScheme = 0;

#if (SSF_TLSD_CONFIG_ALLOW_VALIDITY_OPT_OUT == 1) && (SSF_TLSC_CONFIG_ALLOW_VALIDITY_OPT_OUT == 1)
    /* Dates: not checked by NEVER; by IF_TIME_KNOWN only with a trusted time; ALWAYS needs it */
    _utLoopCliCert = &_utLoopExpired;
    SSFTLSDListenerSetValidityPolicy(&_utLs, SSF_TLSD_VALIDITY_NEVER);
    _UTLoopStart(&_utLoopTrust, NULL, 0);
    SSF_ASSERT(_UTLoopRun() == SSF_NET_IO_SUCCESS);
    _UTLoopPeerIs(&_utLoopExpired);
    _UTLoopEnd();
    SSFTLSDListenerSetValidityPolicy(&_utLs, SSF_TLSD_VALIDITY_IF_TIME_KNOWN);
    _UTLoopFailAuth(SSF_TLS_ALERT_CERTIFICATE_EXPIRED);
    SSF_ASSERT(SSFRTCSet(SSF_TLSD_CONFIG_MIN_TRUSTED_UNIX_SEC - 1u));
    _UTLoopStartNoDates();
    SSF_ASSERT(_UTLoopRun() == SSF_NET_IO_SUCCESS);
    _UTLoopPeerIs(&_utLoopExpired);
    _UTLoopEnd();
    SSFTLSDListenerSetValidityPolicy(&_utLs, SSF_TLSD_VALIDITY_ALWAYS);
    _utLoopCliCert = &_utLoopKeys[0];
    _utLoopCliNoDates = true;
    _UTLoopFailAuth(SSF_TLS_ALERT_CERTIFICATE_UNKNOWN);
    _utLoopCliNoDates = false;
    SSF_ASSERT(SSFRTCSet(UT_LOOP_NOW));
#endif

    _utLoopCliCert = NULL;
    SSF_ASSERT(SSFTLSDListenerSetClientAuth(&_utLs, SSF_TLSD_CLIENT_AUTH_NONE, NULL));
    _UTTeardown();
    SSFRTCDeInit();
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
#if UT_R8_PSS
    _SSFTLSDUnitTestRfc8448();
#endif
#if UT_SRV_P256
    _SSFTLSDUnitTestFlight();
#endif
    _SSFTLSDUnitTestKeyExchange();
#if (SSF_EC_CONFIG_ENABLE_P256 == 1) && UT_R8_PSS
    _SSFTLSDUnitTestRfc8448Hrr();
#endif
    _SSFTLSDUnitTestHrr();
    _SSFTLSDUnitTestLoopback();
    _SSFTLSDUnitTestLoopFail();
    _SSFTLSDUnitTestClientAuth();
    _SSFTLSDUnitTestClientAuthFail();
    _SSFTLSDUnitTestEarlyData();
#if (SSF_TLSD_CONFIG_MAX_RECV_RECORD + 2u + SSF_TLS_AEAD_TAG_SIZE) <= 16384u
    _SSFTLSDUnitTestRecordSize();
#endif
    _SSFTLSDUnitTestAfterHandshake();
    _SSFTLSDUnitTestHttps();
}
#endif /* SSF_CONFIG_TLSD_UNIT_TEST */
