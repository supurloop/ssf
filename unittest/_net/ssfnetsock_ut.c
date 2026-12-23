/* --------------------------------------------------------------------------------------------- */
/* Small System Framework                                                                        */
/*                                                                                               */
/* ssfnetsock_ut.c                                                                               */
/* Unit test for the plaintext TCP transport and its non-blocking name resolution.               */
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
#if defined(__linux__) && !defined(_GNU_SOURCE)
#define _GNU_SOURCE
#endif

#include <stdint.h>
#include <stdbool.h>
#include <stdio.h>
#include <string.h>

#ifdef _WIN32
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0602
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#else /* _WIN32 */
#include <unistd.h>
#include <sys/types.h>
#include <sys/socket.h>
#include <sys/select.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#if defined(__linux__) || defined(__APPLE__)
#include <sys/resource.h>
#define SSF_NETSOCK_UT_HIGH_FD       (1u)
#endif
#endif /* _WIN32 */

#ifndef SSF_NETSOCK_UT_HIGH_FD
#define SSF_NETSOCK_UT_HIGH_FD       (0u)
#endif

#ifndef __APPLE__
#undef htons                         /* ssfport.h defines its own; see ssfnetsock.c */
#undef ntohs
#undef htonl
#undef ntohl
#endif /* __APPLE__ */

#include "ssfport.h"
#include "ssf.h"
#include "ssfassert.h"
#include "ssfnet.h"
#include "ssfnetsock.h"

#if SSF_CONFIG_NETSOCK_UNIT_TEST == 1

/* --------------------------------------------------------------------------------------------- */
/* Test-side sockets. Everything runs over loopback, so no network access is needed.             */
/* --------------------------------------------------------------------------------------------- */
#ifdef _WIN32
typedef SOCKET SSFNetSockUTFd_t;
#define SSF_NETSOCK_UT_INVALID       INVALID_SOCKET
#define SSF_NETSOCK_UT_CLOSE(s)      closesocket(s)
#define SSF_NETSOCK_UT_NFDS(a, b)    (0)
#else
typedef int SSFNetSockUTFd_t;
#define SSF_NETSOCK_UT_INVALID       (-1)
#define SSF_NETSOCK_UT_CLOSE(s)      close(s)
#define SSF_NETSOCK_UT_NFDS(a, b)    ((((a) > (b)) ? (a) : (b)) + 1)
#endif

#define SSF_NETSOCK_UT_WAIT_TICKS    (SSF_TICKS_PER_SEC * 5u)
#define SSF_NETSOCK_UT_NXDOMAIN_TICKS (SSF_TICKS_PER_SEC * 30u)
#define SSF_NETSOCK_UT_INSTANCES     (SSF_NETSOCK_CONFIG_MAX_LOOKUPS + 1u)

typedef struct
{
    SSFNetSockUTFd_t v4;             /* 127.0.0.1:port */
    SSFNetSockUTFd_t v6;             /* [::1]:port, or invalid where IPv6 loopback is missing */
    uint16_t port;
} SSFNetSockUTListener_t;

static SSFNetSock_t _utSocks[SSF_NETSOCK_UT_INSTANCES];
extern bool _ssfNetSockUTNoCancel;   /* ssfnetsock.c test hook */
extern uint32_t _ssfNetSockUTInterrupts;   /* ssfnetsock.c test hook */

#if SSF_NETSOCK_UT_HIGH_FD == 1u
static SSFNetSockUTFd_t _utFds[FD_SETSIZE];
#endif

/* --------------------------------------------------------------------------------------------- */
/* Opens loopback listeners on one ephemeral port for IPv4 and, if available, IPv6.              */
/* --------------------------------------------------------------------------------------------- */
static void _SSFNetSockUTListen(SSFNetSockUTListener_t *l)
{
    struct sockaddr_in sin;
    struct sockaddr_in6 sin6;
    socklen_t len = (socklen_t)sizeof(sin);
    int on = 1;

    SSF_REQUIRE(l != NULL);

    l->v4 = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    SSF_ASSERT(l->v4 != SSF_NETSOCK_UT_INVALID);
    memset(&sin, 0, sizeof(sin));
    sin.sin_family = AF_INET;
    SSF_ASSERT(inet_pton(AF_INET, "127.0.0.1", &sin.sin_addr) == 1);
    SSF_ASSERT(bind(l->v4, (struct sockaddr *)&sin, (socklen_t)sizeof(sin)) == 0);
    SSF_ASSERT(listen(l->v4, 8) == 0);
    SSF_ASSERT(getsockname(l->v4, (struct sockaddr *)&sin, &len) == 0);
    l->port = (uint16_t)((((const uint8_t *)&sin.sin_port)[0] << 8) |
                         ((const uint8_t *)&sin.sin_port)[1]);

    l->v6 = socket(AF_INET6, SOCK_STREAM, IPPROTO_TCP);
    /* No IPv6 socket available? */
    if (l->v6 == SSF_NETSOCK_UT_INVALID) return;
    (void)setsockopt(l->v6, IPPROTO_IPV6, IPV6_V6ONLY, (const char *)&on, (socklen_t)sizeof(on));
    memset(&sin6, 0, sizeof(sin6));
    sin6.sin6_family = AF_INET6;
    sin6.sin6_port = sin.sin_port;
    SSF_ASSERT(inet_pton(AF_INET6, "::1", &sin6.sin6_addr) == 1);
    /* IPv6 loopback unusable? */
    if ((bind(l->v6, (struct sockaddr *)&sin6, (socklen_t)sizeof(sin6)) != 0) ||
        (listen(l->v6, 8) != 0))
    {
        /* Yes, run IPv4 only */
        (void)SSF_NETSOCK_UT_CLOSE(l->v6);
        l->v6 = SSF_NETSOCK_UT_INVALID;
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Closes the listeners.                                                                         */
/* --------------------------------------------------------------------------------------------- */
static void _SSFNetSockUTUnlisten(SSFNetSockUTListener_t *l)
{
    SSF_REQUIRE(l != NULL);

    (void)SSF_NETSOCK_UT_CLOSE(l->v4);
    if (l->v6 != SSF_NETSOCK_UT_INVALID) (void)SSF_NETSOCK_UT_CLOSE(l->v6);
}

/* --------------------------------------------------------------------------------------------- */
/* Returns the accepted peer of a connection that has reached either listener.                   */
/* --------------------------------------------------------------------------------------------- */
static SSFNetSockUTFd_t _SSFNetSockUTAccept(const SSFNetSockUTListener_t *l)
{
    fd_set rfds;
    struct timeval tv;
    SSFNetSockUTFd_t peer;
    int max6;

    SSF_REQUIRE(l != NULL);

    FD_ZERO(&rfds);
    FD_SET(l->v4, &rfds);
    if (l->v6 != SSF_NETSOCK_UT_INVALID) FD_SET(l->v6, &rfds);
    max6 = ((l->v6 != SSF_NETSOCK_UT_INVALID) ? ((int)l->v6) : 0);
    tv.tv_sec = 5;
    tv.tv_usec = 0;
    SSF_ASSERT(select(SSF_NETSOCK_UT_NFDS((int)l->v4, max6), &rfds, NULL, NULL, &tv) > 0);
    /* Connection arrived on the IPv4 listener? */
    if (FD_ISSET(l->v4, &rfds)) peer = accept(l->v4, NULL, NULL);
    else peer = accept(l->v6, NULL, NULL);
    SSF_ASSERT(peer != SSF_NETSOCK_UT_INVALID);
    return peer;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns the first pollOpen() result other than WANT_READ/WANT_WRITE, polling for up to ticks. */
/* --------------------------------------------------------------------------------------------- */
static SSFNetIOResult_t _SSFNetSockUTPollOpen(SSFNetSock_t *s, SSFPortTick_t ticks)
{
    SSFPortTick_t end;
    SSFNetIOResult_t r;

    SSF_REQUIRE(s != NULL);

    end = (SSFPortGetTick64() + ticks);
    do
    {
        r = s->transport.pollOpen(&s->transport);
        if ((r != SSF_NET_IO_WANT_READ) && (r != SSF_NET_IO_WANT_WRITE)) return r;
    } while (SSFPortGetTick64() < end);
    return r;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true once open() succeeds, retrying while abandoned lookups finish and are reaped.    */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFNetSockUTOpenRetry(SSFNetSock_t *s, const char *hostStr, uint16_t port)
{
    SSFPortTick_t end;

    SSF_REQUIRE(s != NULL);
    SSF_REQUIRE(hostStr != NULL);

    end = (SSFPortGetTick64() + SSF_NETSOCK_UT_WAIT_TICKS);
    do
    {
        if (s->transport.open(&s->transport, hostStr, (strlen(hostStr) + 1), port)) return true;
    } while (SSFPortGetTick64() < end);
    return false;
}

static bool _SSFNetSockUTReadable(SSFNetSockUTFd_t fd, uint32_t ms);
static SSFNetIOResult_t _SSFNetSockUTRecvWait(SSFNetSock_t *s, uint8_t *buf, size_t size,
                                              size_t *gotOut);

/* --------------------------------------------------------------------------------------------- */
/* Verifies that after s's shutdown() peer reads end of stream, and s still gets peer's bytes.   */
/* --------------------------------------------------------------------------------------------- */
static void _SSFNetSockUTHalfClosed(SSFNetSock_t *s, SSFNetSockUTFd_t peer)
{
    static const uint8_t late[] = { 'l', 'a', 't', 'e' };
    uint8_t buf[sizeof(late)];
    size_t got = 0;

    SSF_REQUIRE(s != NULL);

    /* Has the peer got end of stream (FIN), not just silence? */
    SSF_ASSERT(_SSFNetSockUTReadable(peer, 5000u));
    SSF_ASSERT(recv(peer, (char *)buf, (int)sizeof(buf), 0) == 0);
    /* Yes, and the other direction still carries bytes */
    SSF_ASSERT(send(peer, (const char *)late, (int)sizeof(late), 0) == (int)sizeof(late));
    while (got < sizeof(buf))
    {
        size_t n = 0;

        SSF_ASSERT(_SSFNetSockUTRecvWait(s, (buf + got), (sizeof(buf) - got), &n) ==
                   SSF_NET_IO_SUCCESS);
        got += n;
    }
    SSF_ASSERT(memcmp(buf, late, sizeof(late)) == 0);
}

/* --------------------------------------------------------------------------------------------- */
/* Verifies an open connection carries bytes both ways, then closes it.                          */
/* --------------------------------------------------------------------------------------------- */
static void _SSFNetSockUTEcho(SSFNetSock_t *s, const SSFNetSockUTListener_t *l)
{
    static const uint8_t ping[] = { 'p', 'i', 'n', 'g' };
    uint8_t buf[sizeof(ping)];
    SSFNetSockUTFd_t peer;
    size_t sent = 0;
    size_t got = 0;
    SSFPortTick_t end;
    SSFNetIOResult_t r;

    SSF_REQUIRE(s != NULL);
    SSF_REQUIRE(l != NULL);

    peer = _SSFNetSockUTAccept(l);
    SSF_ASSERT(s->transport.send(&s->transport, ping, sizeof(ping), &sent) == SSF_NET_IO_SUCCESS);
    SSF_ASSERT(sent == sizeof(ping));
    SSF_ASSERT(recv(peer, (char *)buf, (int)sizeof(buf), MSG_WAITALL) == (int)sizeof(buf));
    SSF_ASSERT(memcmp(buf, ping, sizeof(ping)) == 0);
    SSF_ASSERT(send(peer, (const char *)ping, (int)sizeof(ping), 0) == (int)sizeof(ping));

    memset(buf, 0, sizeof(buf));
    end = (SSFPortGetTick64() + SSF_NETSOCK_UT_WAIT_TICKS);
    do
    {
        size_t n = 0;

        r = s->transport.recv(&s->transport, (buf + got), (sizeof(buf) - got), &n);
        SSF_ASSERT((r == SSF_NET_IO_SUCCESS) || (r == SSF_NET_IO_WANT_READ));
        got += n;
    } while ((got < sizeof(buf)) && (SSFPortGetTick64() < end));
    SSF_ASSERT(got == sizeof(buf));
    SSF_ASSERT(memcmp(buf, ping, sizeof(ping)) == 0);

    /* shutdown() succeeds at once and on repeat, and recv() stays valid after it */
    SSF_ASSERT(s->transport.shutdown(&s->transport) == SSF_NET_IO_SUCCESS);
    SSF_ASSERT(s->transport.shutdown(&s->transport) == SSF_NET_IO_SUCCESS);
    _SSFNetSockUTHalfClosed(s, peer);

    /* Peer close is reported as CLOSED */
    (void)SSF_NETSOCK_UT_CLOSE(peer);
    end = (SSFPortGetTick64() + SSF_NETSOCK_UT_WAIT_TICKS);
    do
    {
        size_t n = 0;

        r = s->transport.recv(&s->transport, buf, sizeof(buf), &n);
    } while ((r == SSF_NET_IO_WANT_READ) && (SSFPortGetTick64() < end));
    SSF_ASSERT(r == SSF_NET_IO_CLOSED);

    s->transport.close(&s->transport);
    SSF_ASSERT(s->state == SSF_NETSOCK_STATE_CLOSED);
}

/* --------------------------------------------------------------------------------------------- */
/* Test-side UDP socket bound to 127.0.0.1 on an ephemeral port.                                 */
/* --------------------------------------------------------------------------------------------- */
typedef struct
{
    SSFNetSockUTFd_t fd;
    uint16_t port;                   /* Host byte order */
} SSFNetSockUTUdp_t;

/* --------------------------------------------------------------------------------------------- */
/* Returns the port, host byte order, of a network order sin_port.                               */
/* --------------------------------------------------------------------------------------------- */
static uint16_t _SSFNetSockUTPort(const struct sockaddr_in *sin)
{
    const uint8_t *p;

    SSF_REQUIRE(sin != NULL);

    p = (const uint8_t *)&sin->sin_port;
    return (uint16_t)((p[0] << 8) | p[1]);
}

/* --------------------------------------------------------------------------------------------- */
/* Opens a UDP socket bound to 127.0.0.1 on an ephemeral port.                                   */
/* --------------------------------------------------------------------------------------------- */
static void _SSFNetSockUTUdpOpen(SSFNetSockUTUdp_t *u)
{
    struct sockaddr_in sin;
    socklen_t len = (socklen_t)sizeof(sin);

    SSF_REQUIRE(u != NULL);

    u->fd = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    SSF_ASSERT(u->fd != SSF_NETSOCK_UT_INVALID);
    memset(&sin, 0, sizeof(sin));
    sin.sin_family = AF_INET;
    SSF_ASSERT(inet_pton(AF_INET, "127.0.0.1", &sin.sin_addr) == 1);
    SSF_ASSERT(bind(u->fd, (struct sockaddr *)&sin, (socklen_t)sizeof(sin)) == 0);
    SSF_ASSERT(getsockname(u->fd, (struct sockaddr *)&sin, &len) == 0);
    u->port = _SSFNetSockUTPort(&sin);
}

/* --------------------------------------------------------------------------------------------- */
/* Closes a test-side UDP socket.                                                                */
/* --------------------------------------------------------------------------------------------- */
static void _SSFNetSockUTUdpClose(SSFNetSockUTUdp_t *u)
{
    SSF_REQUIRE(u != NULL);

    (void)SSF_NETSOCK_UT_CLOSE(u->fd);
    u->fd = SSF_NETSOCK_UT_INVALID;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if fd becomes readable within ms milliseconds, else false.                       */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFNetSockUTReadable(SSFNetSockUTFd_t fd, uint32_t ms)
{
    fd_set rfds;
    struct timeval tv;

    FD_ZERO(&rfds);
    FD_SET(fd, &rfds);
    tv.tv_sec = (long)(ms / 1000u);
    tv.tv_usec = (long)((ms % 1000u) * 1000u);
    return (select(SSF_NETSOCK_UT_NFDS((int)fd, 0), &rfds, NULL, NULL, &tv) > 0);
}

/* --------------------------------------------------------------------------------------------- */
/* Sends a datagram of len bytes from u to 127.0.0.1:port.                                       */
/* --------------------------------------------------------------------------------------------- */
static void _SSFNetSockUTUdpSendTo(const SSFNetSockUTUdp_t *u, const uint8_t *buf, size_t len,
                                   uint16_t port)
{
    struct sockaddr_in sin;
    uint8_t *portBytes;

    SSF_REQUIRE(u != NULL);
    SSF_REQUIRE((buf != NULL) || (len == 0));

    memset(&sin, 0, sizeof(sin));
    sin.sin_family = AF_INET;
    SSF_ASSERT(inet_pton(AF_INET, "127.0.0.1", &sin.sin_addr) == 1);
    portBytes = (uint8_t *)&sin.sin_port;
    portBytes[0] = (uint8_t)(port >> 8);
    portBytes[1] = (uint8_t)(port & 0xffu);
    SSF_ASSERT(sendto(u->fd, (const char *)buf, (int)len, 0, (struct sockaddr *)&sin,
                      (socklen_t)sizeof(sin)) == (int)len);
}

/* --------------------------------------------------------------------------------------------- */
/* Returns the length of the next datagram u receives within 5 s, with its source port.          */
/* --------------------------------------------------------------------------------------------- */
static size_t _SSFNetSockUTUdpRecvFrom(const SSFNetSockUTUdp_t *u, uint8_t *buf, size_t size,
                                       uint16_t *fromPortOut)
{
    struct sockaddr_in sin;
    socklen_t len = (socklen_t)sizeof(sin);
    int rc;

    SSF_REQUIRE(u != NULL);
    SSF_REQUIRE(buf != NULL);
    SSF_REQUIRE(fromPortOut != NULL);

    SSF_ASSERT(_SSFNetSockUTReadable(u->fd, 5000u));
    rc = (int)recvfrom(u->fd, (char *)buf, (int)size, 0, (struct sockaddr *)&sin, &len);
    SSF_ASSERT(rc >= 0);
    *fromPortOut = _SSFNetSockUTPort(&sin);
    return (size_t)rc;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns the first recv() result other than WANT_READ, polling for up to 5 s.                  */
/* --------------------------------------------------------------------------------------------- */
static SSFNetIOResult_t _SSFNetSockUTRecvWait(SSFNetSock_t *s, uint8_t *buf, size_t size,
                                              size_t *gotOut)
{
    SSFPortTick_t end;
    SSFNetIOResult_t r;

    SSF_REQUIRE(s != NULL);
    SSF_REQUIRE(gotOut != NULL);

    end = (SSFPortGetTick64() + SSF_NETSOCK_UT_WAIT_TICKS);
    do
    {
        r = s->transport.recv(&s->transport, buf, size, gotOut);
        if (r != SSF_NET_IO_WANT_READ) return r;
        SSF_ASSERT(*gotOut == 0);
    } while (SSFPortGetTick64() < end);
    return r;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns the client's local port, host byte order.                                             */
/* --------------------------------------------------------------------------------------------- */
static uint16_t _SSFNetSockUTLocalPort(const SSFNetSock_t *s)
{
    struct sockaddr_in sin;
    socklen_t len = (socklen_t)sizeof(sin);

    SSF_REQUIRE(s != NULL);

    SSF_ASSERT(getsockname(s->sock, (struct sockaddr *)&sin, &len) == 0);
    return _SSFNetSockUTPort(&sin);
}

/* --------------------------------------------------------------------------------------------- */
/* Verifies an open UDP instance exchanges a datagram of len bytes with peer both ways.          */
/* --------------------------------------------------------------------------------------------- */
static void _SSFNetSockUTDgramEcho(SSFNetSock_t *u, const SSFNetSockUTUdp_t *peer, size_t len)
{
    static uint8_t out[512];
    static uint8_t in[512 + 1];
    size_t sent = 0;
    size_t got = 0;
    uint16_t fromPort = 0;
    size_t i;

    SSF_REQUIRE(u != NULL);
    SSF_REQUIRE(peer != NULL);
    SSF_REQUIRE((len > 0) && (len <= sizeof(out)));

    for (i = 0; i < len; i++) out[i] = (uint8_t)(i + len);
    SSF_ASSERT(u->transport.send(&u->transport, out, len, &sent) == SSF_NET_IO_SUCCESS);
    SSF_ASSERT(sent == len);
    SSF_ASSERT(_SSFNetSockUTUdpRecvFrom(peer, in, sizeof(in), &fromPort) == len);
    SSF_ASSERT(memcmp(in, out, len) == 0);
    SSF_ASSERT((fromPort != 0) && (fromPort != 123u));   /* Ephemeral source port (RFC 9109) */
    SSF_ASSERT(fromPort == _SSFNetSockUTLocalPort(u));

    out[0] ^= 0xffu;                                      /* The reply differs from the request */
    _SSFNetSockUTUdpSendTo(peer, out, len, fromPort);
    memset(in, 0, sizeof(in));
    SSF_ASSERT(_SSFNetSockUTRecvWait(u, in, sizeof(in), &got) == SSF_NET_IO_SUCCESS);
    SSF_ASSERT(got == len);
    SSF_ASSERT(memcmp(in, out, len) == 0);
}

/* --------------------------------------------------------------------------------------------- */
/* Performs the UDP (datagram) part of the unit test; Winsock is already started.                */
/* --------------------------------------------------------------------------------------------- */
static void _SSFNetSockUTDgram(void)
{
    SSFNetSock_t *u = &_utSocks[1];
    SSFNetTransport_t *t = &u->transport;
    SSFNetSockUTUdp_t peer;
    SSFNetSockUTUdp_t other;
    uint8_t buf[128];
    size_t got;
    uint16_t deadPort;
    uint32_t i;

    _SSFNetSockUTUdpOpen(&peer);

    /* T1 Init: type bounds, initial state, calls before open() */
    SSF_ASSERT_TEST(SSFNetSockInit(u, SSF_NETSOCK_TYPE_MIN));
    SSF_ASSERT_TEST(SSFNetSockInit(u, SSF_NETSOCK_TYPE_MAX));
    SSFNetSockInit(u, SSF_NETSOCK_TYPE_UDP);
    SSF_ASSERT(u->type == SSF_NETSOCK_TYPE_UDP);
    SSF_ASSERT(u->state == SSF_NETSOCK_STATE_CLOSED);
    SSF_ASSERT(u->lookup == SSF_NETSOCK_NO_LOOKUP);
    SSF_ASSERT(t->pollOpen(t) == SSF_NET_IO_ERROR);           /* Not opened */
    SSF_ASSERT(t->shutdown(t) == SSF_NET_IO_ERROR);           /* Not connected */
    SSF_ASSERT_TEST(SSFNetSockInit(u, SSF_NETSOCK_TYPE_UDP)); /* Already initialized */

    /* T2 Rejected arguments, as for TCP */
    SSF_ASSERT(t->open(t, "", 1, peer.port) == false);
    SSF_ASSERT(t->open(t, "127.0.0.1", sizeof("127.0.0.1"), 0) == false);
    SSF_ASSERT(t->open(t, "127.0.0.1", 4, peer.port) == false);
    SSF_ASSERT(t->open(t, "::1", sizeof("::1"), peer.port) == false);
    SSF_ASSERT(t->open(t, "2001:db8::1", sizeof("2001:db8::1"), peer.port) == false);
    SSF_ASSERT(u->state == SSF_NETSOCK_STATE_CLOSED);

    /* T3 Literal open: connected at once, no lookup */
    SSF_ASSERT(t->open(t, "127.0.0.1", sizeof("127.0.0.1"), peer.port));
    SSF_ASSERT(u->state == SSF_NETSOCK_STATE_CONNECTED);
    SSF_ASSERT(u->lookup == SSF_NETSOCK_NO_LOOKUP);
    SSF_ASSERT(t->pollOpen(t) == SSF_NET_IO_SUCCESS);
    SSF_ASSERT(t->pollOpen(t) == SSF_NET_IO_SUCCESS);
    SSF_ASSERT(t->shutdown(t) == SSF_NET_IO_SUCCESS);
    SSF_ASSERT(t->shutdown(t) == SSF_NET_IO_SUCCESS);

    /* T4 Exchange: one send is one datagram, one recv is one datagram */
    _SSFNetSockUTDgramEcho(u, &peer, 1);
    _SSFNetSockUTDgramEcho(u, &peer, 48);
    _SSFNetSockUTDgramEcho(u, &peer, 512);

    /* T5 Boundaries: empty queue, datagrams never merge, oversize truncated (D02.2) */
    got = 99;
    SSF_ASSERT(t->recv(t, buf, sizeof(buf), &got) == SSF_NET_IO_WANT_READ);
    SSF_ASSERT(got == 0);
    memset(buf, 0x5a, sizeof(buf));
    _SSFNetSockUTUdpSendTo(&peer, buf, 10, _SSFNetSockUTLocalPort(u));
    _SSFNetSockUTUdpSendTo(&peer, buf, 20, _SSFNetSockUTLocalPort(u));
    SSF_ASSERT(_SSFNetSockUTRecvWait(u, buf, sizeof(buf), &got) == SSF_NET_IO_SUCCESS);
    SSF_ASSERT(got == 10);
    SSF_ASSERT(_SSFNetSockUTRecvWait(u, buf, sizeof(buf), &got) == SSF_NET_IO_SUCCESS);
    SSF_ASSERT(got == 20);
    for (i = 0; i < 100u; i++) buf[i] = (uint8_t)i;
    _SSFNetSockUTUdpSendTo(&peer, buf, 100, _SSFNetSockUTLocalPort(u));
    memset(buf, 0, sizeof(buf));
    SSF_ASSERT(_SSFNetSockUTRecvWait(u, buf, 48, &got) == SSF_NET_IO_SUCCESS);
    SSF_ASSERT(got == 48);
    for (i = 0; i < 48u; i++) SSF_ASSERT(buf[i] == (uint8_t)i);
    SSF_ASSERT(buf[48] == 0);                                  /* Nothing past bufSize */
    SSF_ASSERT(t->recv(t, buf, sizeof(buf), &got) == SSF_NET_IO_WANT_READ);  /* Rest dropped */

    /* T6 Source filter (D02.1): a datagram from another port never reaches the client */
    _SSFNetSockUTUdpOpen(&other);
    buf[0] = 'X';
    _SSFNetSockUTUdpSendTo(&other, buf, 1, _SSFNetSockUTLocalPort(u));
    buf[0] = 'P';
    _SSFNetSockUTUdpSendTo(&peer, buf, 1, _SSFNetSockUTLocalPort(u));
    buf[0] = 0;
    SSF_ASSERT(_SSFNetSockUTRecvWait(u, buf, sizeof(buf), &got) == SSF_NET_IO_SUCCESS);
    SSF_ASSERT((got == 1) && (buf[0] == 'P'));
    SSF_ASSERT(t->recv(t, buf, sizeof(buf), &got) == SSF_NET_IO_WANT_READ);
    _SSFNetSockUTUdpClose(&other);

    /* T7 Empty datagram (U03): discarded as WANT_READ, never SUCCESS with 0 or CLOSED */
    _SSFNetSockUTUdpSendTo(&peer, NULL, 0, _SSFNetSockUTLocalPort(u));
    SSF_ASSERT(_SSFNetSockUTReadable(u->sock, 5000u));
    got = 99;
    SSF_ASSERT(t->recv(t, buf, sizeof(buf), &got) == SSF_NET_IO_WANT_READ);
    SSF_ASSERT(got == 0);
    SSF_ASSERT(u->state == SSF_NETSOCK_STATE_CONNECTED);
    _SSFNetSockUTUdpSendTo(&peer, NULL, 0, _SSFNetSockUTLocalPort(u));
    _SSFNetSockUTUdpSendTo(&peer, (const uint8_t *)"hello", 5, _SSFNetSockUTLocalPort(u));
    SSF_ASSERT(_SSFNetSockUTRecvWait(u, buf, sizeof(buf), &got) == SSF_NET_IO_SUCCESS);
    SSF_ASSERT((got == 5) && (memcmp(buf, "hello", 5) == 0));
    SSF_ASSERT(t->recv(t, buf, sizeof(buf), &got) == SSF_NET_IO_WANT_READ);

    /* T10 close() with datagrams queued returns at once; reopen works */
    _SSFNetSockUTUdpSendTo(&peer, buf, 8, _SSFNetSockUTLocalPort(u));
    _SSFNetSockUTUdpSendTo(&peer, buf, 8, _SSFNetSockUTLocalPort(u));
    SSF_ASSERT(_SSFNetSockUTReadable(u->sock, 5000u));
    t->close(t);
    SSF_ASSERT(u->state == SSF_NETSOCK_STATE_CLOSED);
    SSF_ASSERT(u->sock == (SSFNetSockHandle_t)SSF_NETSOCK_UT_INVALID);
    SSF_ASSERT(t->open(t, "127.0.0.1", sizeof("127.0.0.1"), peer.port));
    _SSFNetSockUTDgramEcho(u, &peer, 48);

    /* T8 ICMP port unreachable (D02.3): ERROR, never CLOSED */
    {
        SSFNetSockUTUdp_t dead;
        size_t sent = 0;
        SSFNetIOResult_t r;

        _SSFNetSockUTUdpOpen(&dead);
        deadPort = dead.port;
        _SSFNetSockUTUdpClose(&dead);
        t->close(t);
        SSF_ASSERT(t->open(t, "127.0.0.1", sizeof("127.0.0.1"), deadPort));
        SSF_ASSERT(t->send(t, buf, 48, &sent) == SSF_NET_IO_SUCCESS);
        r = _SSFNetSockUTRecvWait(u, buf, sizeof(buf), &got);
        SSF_ASSERT(r == SSF_NET_IO_ERROR);
        t->close(t);
    }

    /* T9 Host names: resolved as for TCP, lookup slots shared with TCP instances */
#if defined(_WIN32) || defined(__APPLE__) || defined(__GLIBC__)
    SSF_ASSERT(_SSFNetSockUTOpenRetry(u, "localhost", peer.port));
    SSF_ASSERT(u->state == SSF_NETSOCK_STATE_RESOLVING);
    SSF_ASSERT(u->lookup != SSF_NETSOCK_NO_LOOKUP);
    SSF_ASSERT(_SSFNetSockUTPollOpen(u, SSF_NETSOCK_UT_WAIT_TICKS) == SSF_NET_IO_SUCCESS);
    SSF_ASSERT(u->lookup == SSF_NETSOCK_NO_LOOKUP);
    _SSFNetSockUTDgramEcho(u, &peer, 48);
    t->close(t);

    /* close() mid-lookup leaks no lookup slot */
    for (i = 0; i < (SSF_NETSOCK_CONFIG_MAX_LOOKUPS * 4u); i++)
    {
        SSF_ASSERT(_SSFNetSockUTOpenRetry(u, "localhost", peer.port));
        t->close(t);
        SSF_ASSERT(u->state == SSF_NETSOCK_STATE_CLOSED);
        SSF_ASSERT(u->lookup == SSF_NETSOCK_NO_LOOKUP);
    }

    /* A TCP lookup holds one slot; UDP instances fill the rest; one more lookup is refused */
    {
        SSFNetSock_t *tcp = &_utSocks[0];
        SSFNetSock_t *last = &_utSocks[SSF_NETSOCK_UT_INSTANCES - 1u];

        for (i = 2; i < SSF_NETSOCK_UT_INSTANCES; i++)
        { SSFNetSockInit(&_utSocks[i], SSF_NETSOCK_TYPE_UDP); }
        SSF_ASSERT(_SSFNetSockUTOpenRetry(tcp, "localhost", peer.port));
        for (i = 1; i < SSF_NETSOCK_CONFIG_MAX_LOOKUPS; i++)
        { SSF_ASSERT(_SSFNetSockUTOpenRetry(&_utSocks[i], "localhost", peer.port)); }
        SSF_ASSERT(last->transport.open(&last->transport, "localhost", sizeof("localhost"),
                                        peer.port) == false);
        SSF_ASSERT(last->state == SSF_NETSOCK_STATE_CLOSED);
        tcp->transport.close(&tcp->transport);     /* Its slot is freed or reaped */
        SSF_ASSERT(_SSFNetSockUTOpenRetry(last, "localhost", peer.port));
        SSF_ASSERT(_SSFNetSockUTPollOpen(last, SSF_NETSOCK_UT_WAIT_TICKS) == SSF_NET_IO_SUCCESS);
        _SSFNetSockUTDgramEcho(last, &peer, 48);
        for (i = 1; i < SSF_NETSOCK_UT_INSTANCES; i++)
        { _utSocks[i].transport.close(&_utSocks[i].transport); }
        for (i = 2; i < SSF_NETSOCK_UT_INSTANCES; i++) SSFNetSockDeInit(&_utSocks[i]);
    }
#else
    /* No asynchronous resolver: host names are refused rather than resolved by blocking */
    SSF_ASSERT(t->open(t, "localhost", sizeof("localhost"), peer.port) == false);
#endif

    /* The type does not outlive the instance: DeInit then a TCP Init is TCP */
    SSFNetSockDeInit(u);
    SSFNetSockInit(u, SSF_NETSOCK_TYPE_TCP);
    SSF_ASSERT(u->type == SSF_NETSOCK_TYPE_TCP);
    SSFNetSockDeInit(u);
    _SSFNetSockUTUdpClose(&peer);
}

/* --------------------------------------------------------------------------------------------- */
/* Returns a test-side TCP socket connected to 127.0.0.1:port; *localPortOut is its port.        */
/* --------------------------------------------------------------------------------------------- */
static SSFNetSockUTFd_t _SSFNetSockUTConnect(uint16_t port, uint16_t *localPortOut)
{
    struct sockaddr_in sin;
    socklen_t len = (socklen_t)sizeof(sin);
    SSFNetSockUTFd_t fd;

    SSF_REQUIRE(localPortOut != NULL);

    fd = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    SSF_ASSERT(fd != SSF_NETSOCK_UT_INVALID);
    memset(&sin, 0, sizeof(sin));
    sin.sin_family = AF_INET;
    SSF_ASSERT(inet_pton(AF_INET, "127.0.0.1", &sin.sin_addr) == 1);
    ((uint8_t *)&sin.sin_port)[0] = (uint8_t)(port >> 8);
    ((uint8_t *)&sin.sin_port)[1] = (uint8_t)(port & 0xffu);
    SSF_ASSERT(connect(fd, (struct sockaddr *)&sin, (socklen_t)sizeof(sin)) == 0);
    SSF_ASSERT(getsockname(fd, (struct sockaddr *)&sin, &len) == 0);
    *localPortOut = _SSFNetSockUTPort(&sin);
    return fd;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns the first accept() result other than WANT_READ, polling for up to 5 s.                */
/* --------------------------------------------------------------------------------------------- */
static SSFNetIOResult_t _SSFNetSockUTAcceptWait(SSFNetSockListener_t *ls, SSFNetSock_t *child,
                                                SSFNetAddr_t *peerOutOpt)
{
    SSFPortTick_t end;
    SSFNetIOResult_t r;

    SSF_REQUIRE(ls != NULL);
    SSF_REQUIRE(child != NULL);

    end = (SSFPortGetTick64() + SSF_NETSOCK_UT_WAIT_TICKS);
    do
    {
        r = ls->listener.accept(&ls->listener, &child->transport, peerOutOpt);
        if (r != SSF_NET_IO_WANT_READ) return r;
        SSF_ASSERT(child->state == SSF_NETSOCK_STATE_CLOSED);
    } while (SSFPortGetTick64() < end);
    return r;
}

/* --------------------------------------------------------------------------------------------- */
/* Verifies an accepted child carries bytes both ways with fd, then reports fd's close.          */
/* --------------------------------------------------------------------------------------------- */
static void _SSFNetSockUTChildEcho(SSFNetSock_t *child, SSFNetSockUTFd_t fd)
{
    static const uint8_t ping[] = { 'p', 'o', 'n', 'g' };
    uint8_t buf[sizeof(ping)];
    size_t sent = 0;
    size_t got = 0;
    SSFNetTransport_t *t;

    SSF_REQUIRE(child != NULL);
    t = &child->transport;

    SSF_ASSERT(t->pollOpen(t) == SSF_NET_IO_SUCCESS);
    SSF_ASSERT(send(fd, (const char *)ping, (int)sizeof(ping), 0) == (int)sizeof(ping));
    while (got < sizeof(buf))
    {
        size_t n = 0;

        SSF_ASSERT(_SSFNetSockUTRecvWait(child, (buf + got), (sizeof(buf) - got), &n) ==
                   SSF_NET_IO_SUCCESS);
        got += n;
    }
    SSF_ASSERT(memcmp(buf, ping, sizeof(ping)) == 0);
    SSF_ASSERT(t->send(t, ping, sizeof(ping), &sent) == SSF_NET_IO_SUCCESS);
    SSF_ASSERT(sent == sizeof(ping));
    memset(buf, 0, sizeof(buf));
    SSF_ASSERT(recv(fd, (char *)buf, (int)sizeof(buf), MSG_WAITALL) == (int)sizeof(buf));
    SSF_ASSERT(memcmp(buf, ping, sizeof(ping)) == 0);
    SSF_ASSERT(t->shutdown(t) == SSF_NET_IO_SUCCESS);
    _SSFNetSockUTHalfClosed(child, fd);

    (void)SSF_NETSOCK_UT_CLOSE(fd);
    SSF_ASSERT(_SSFNetSockUTRecvWait(child, buf, sizeof(buf), &got) == SSF_NET_IO_CLOSED);
    t->close(t);
    SSF_ASSERT(child->state == SSF_NETSOCK_STATE_CLOSED);
}

/* --------------------------------------------------------------------------------------------- */
/* Tests the TCP listener.                                                                       */
/* --------------------------------------------------------------------------------------------- */
static void _SSFNetSockUTListener(void)
{
    static SSFNetSockListener_t ls;
    static SSFNetSockListener_t ls2;
    static SSFNetSock_t childSock;
    static SSFNetSock_t udpSock;
    SSFNetListener_t *l = &ls.listener;
    SSFNetSock_t *child = &childSock;
    SSFNetSock_t *udp = &udpSock;
    SSFNetAddr_t local;
    SSFNetAddr_t peer;
    SSFNetSockUTFd_t fd;
    SSFNetSockUTFd_t fd2;
    uint16_t clientPort;
    volatile uint16_t port;    /* Read after SSF_ASSERT_TEST's setjmp (-Wclobbered) */
    static const uint8_t loop[SSF_NET_IPV4_ADDR_SIZE] = { 127u, 0u, 0u, 1u };
    static const uint8_t anyIP[SSF_NET_IPV4_ADDR_SIZE] = { 0u, 0u, 0u, 0u };

    SSFNetSockListenerInit(&ls);
    SSF_ASSERT_TEST(SSFNetSockListenerInit(&ls));              /* Already initialized */
    SSF_ASSERT(l->isSecure == false);                          /* Plain TCP */
    SSFNetSockInit(child, SSF_NETSOCK_TYPE_TCP);
    SSFNetSockInit(udp, SSF_NETSOCK_TYPE_UDP);

    /* Not listening: accept() fails, close() is harmless */
    SSF_ASSERT(l->accept(l, &child->transport, NULL) == SSF_NET_IO_ERROR);
    l->close(l);
    SSF_ASSERT_TEST(l->listen(l, NULL, 0));

    /* Port 0 picks a port and writes it back */
    memcpy(local.ip, loop, sizeof(local.ip));
    local.port = 0;
    SSF_ASSERT(l->listen(l, &local, 4));
    SSF_ASSERT(local.port != 0);
    port = local.port;
    SSF_ASSERT(l->listen(l, &local, 4) == false);              /* Already listening */
    SSF_ASSERT(local.port == port);

    /* Nothing pending */
    SSF_ASSERT(l->accept(l, &child->transport, &peer) == SSF_NET_IO_WANT_READ);
    SSF_ASSERT(child->state == SSF_NETSOCK_STATE_CLOSED);

    /* A connection is adopted with its peer address, carries bytes both ways, then CLOSED */
    fd = _SSFNetSockUTConnect(port, &clientPort);
    memset(&peer, 0, sizeof(peer));
    SSF_ASSERT(_SSFNetSockUTAcceptWait(&ls, child, &peer) == SSF_NET_IO_SUCCESS);
    SSF_ASSERT(child->state == SSF_NETSOCK_STATE_CONNECTED);
    SSF_ASSERT(memcmp(peer.ip, loop, sizeof(loop)) == 0);
    SSF_ASSERT(peer.port == clientPort);
    SSF_ASSERT_TEST(l->accept(l, &child->transport, NULL));   /* Child not idle */
    SSF_ASSERT_TEST(l->accept(l, &udp->transport, NULL));     /* Child not TCP */
    SSF_ASSERT_TEST(l->accept(l, NULL, NULL));
    _SSFNetSockUTChildEcho(child, fd);

    /* The closed child is reused for the next connection; the peer output is optional */
    fd = _SSFNetSockUTConnect(port, &clientPort);
    SSF_ASSERT(_SSFNetSockUTAcceptWait(&ls, child, NULL) == SSF_NET_IO_SUCCESS);
    _SSFNetSockUTChildEcho(child, fd);

    /* A second listener cannot take a port in use */
    SSFNetSockListenerInit(&ls2);
    local.port = port;
    SSF_ASSERT(ls2.listener.listen(&ls2.listener, &local, 0) == false);
    SSF_ASSERT(local.port == port);

    /* Closing the listener leaves an accepted child connected */
    fd = _SSFNetSockUTConnect(port, &clientPort);
    SSF_ASSERT(_SSFNetSockUTAcceptWait(&ls, child, NULL) == SSF_NET_IO_SUCCESS);
    l->close(l);
    _SSFNetSockUTChildEcho(child, fd);
    SSF_ASSERT(l->accept(l, &child->transport, NULL) == SSF_NET_IO_ERROR);

    /* Listening again on every local address; 127.0.0.1 reaches it */
    memcpy(local.ip, anyIP, sizeof(local.ip));
    local.port = 0;
    SSF_ASSERT(l->listen(l, &local, 0));
    SSF_ASSERT(local.port != 0);
    fd = _SSFNetSockUTConnect(local.port, &clientPort);
    fd2 = _SSFNetSockUTConnect(local.port, &clientPort);       /* Waits in the backlog */
    SSF_ASSERT(_SSFNetSockUTAcceptWait(&ls, child, NULL) == SSF_NET_IO_SUCCESS);
    _SSFNetSockUTChildEcho(child, fd);
    SSF_ASSERT(_SSFNetSockUTAcceptWait(&ls, child, &peer) == SSF_NET_IO_SUCCESS);
    SSF_ASSERT(peer.port == clientPort);
    _SSFNetSockUTChildEcho(child, fd2);

    /* DeInit closes the listener; the port is free again */
    port = local.port;
    SSFNetSockListenerDeInit(&ls);
    SSF_ASSERT(ls.magic == 0);
    SSF_ASSERT_TEST(SSFNetSockListenerDeInit(&ls));            /* Not initialized */
    local.port = port;
    SSF_ASSERT(ls2.listener.listen(&ls2.listener, &local, 0));
    SSFNetSockListenerDeInit(&ls2);

    SSFNetSockDeInit(udp);
    SSFNetSockDeInit(child);
}

#if SSF_NETSOCK_UT_HIGH_FD == 1u
/* --------------------------------------------------------------------------------------------- */
/* Unit tests that a TCP open whose descriptor select() cannot take is refused, the highest it   */
/* can take connects, and UDP, which does not use select(), is not affected (repo audit NSK-1).  */
/* --------------------------------------------------------------------------------------------- */
static void _SSFNetSockUTHighFd(SSFNetSock_t *s, const SSFNetSockUTListener_t *l)
{
    SSFNetTransport_t *t = &s->transport;
    SSFNetSock_t *u = &_utSocks[1];
    SSFNetSockUTFd_t peer;
    SSFNetSockUTFd_t fd;
    struct rlimit was;
    struct rlimit lim;
    uint32_t n = 0;
    uint32_t i;

    SSF_REQUIRE(s != NULL);
    SSF_REQUIRE(l != NULL);

    /* Can this process have descriptors that high? */
    SSF_ASSERT(getrlimit(RLIMIT_NOFILE, &was) == 0);
    lim = was;
    if (lim.rlim_cur < (FD_SETSIZE + 16u)) lim.rlim_cur = FD_SETSIZE + 16u;
    if ((lim.rlim_cur > lim.rlim_max) || (setrlimit(RLIMIT_NOFILE, &lim) != 0))
    {
        /* No */
        printf("ssfnetsock: descriptor limit too low, high descriptor test skipped\n");
        return;
    }

    /* Yes, use up every descriptor below FD_SETSIZE */
    for (;;)
    {
        fd = dup(l->v4);
        SSF_ASSERT(fd >= 0);
        if (fd >= (int)FD_SETSIZE) break;
        _utFds[n] = fd;
        n++;
    }
    (void)SSF_NETSOCK_UT_CLOSE(fd);
    SSF_ASSERT(n > 0u);

    /* TCP is refused and leaves nothing open, so the same descriptor is still the next one */
    SSF_ASSERT(t->open(t, "127.0.0.1", sizeof("127.0.0.1"), l->port) == false);
    SSF_ASSERT(s->state == SSF_NETSOCK_STATE_CLOSED);
    SSF_ASSERT(dup(l->v4) == fd);
    (void)SSF_NETSOCK_UT_CLOSE(fd);

    /* UDP works */
    SSFNetSockInit(u, SSF_NETSOCK_TYPE_UDP);
    SSF_ASSERT(u->transport.open(&u->transport, "127.0.0.1", sizeof("127.0.0.1"), l->port));
    SSF_ASSERT((u->sock == fd) && (u->state == SSF_NETSOCK_STATE_CONNECTED));
    SSFNetSockDeInit(u);

    /* The highest descriptor below FD_SETSIZE connects */
    n--;
    (void)SSF_NETSOCK_UT_CLOSE(_utFds[n]);
    SSF_ASSERT(t->open(t, "127.0.0.1", sizeof("127.0.0.1"), l->port));
    SSF_ASSERT(s->sock == _utFds[n]);
    SSF_ASSERT(_SSFNetSockUTPollOpen(s, SSF_NETSOCK_UT_WAIT_TICKS) == SSF_NET_IO_SUCCESS);

    for (i = 0; i < n; i++) (void)SSF_NETSOCK_UT_CLOSE(_utFds[i]);
    SSF_ASSERT(setrlimit(RLIMIT_NOFILE, &was) == 0);
    peer = _SSFNetSockUTAccept(l);
    (void)SSF_NETSOCK_UT_CLOSE(peer);
    t->close(t);
}
#endif /* SSF_NETSOCK_UT_HIGH_FD */

/* --------------------------------------------------------------------------------------------- */
/* Performs the ssfnetsock unit test.                                                            */
/* --------------------------------------------------------------------------------------------- */
void SSFNetSockUnitTest(void)
{
    SSFNetSockUTListener_t l;
    SSFNetSock_t *s = &_utSocks[0];
    SSFNetTransport_t *t = &s->transport;
    char longHost[SSF_NETSOCK_CONFIG_MAX_HOST_SIZE + 1];
    uint16_t deadPort;
    uint32_t i;

    /* Init/DeInit; Init also starts Winsock, which the listeners below need */
    SSFNetSockInit(s, SSF_NETSOCK_TYPE_TCP);
    SSF_ASSERT(s->state == SSF_NETSOCK_STATE_CLOSED);
    SSF_ASSERT(s->lookup == SSF_NETSOCK_NO_LOOKUP);
    SSF_ASSERT(s->type == SSF_NETSOCK_TYPE_TCP);
    SSF_ASSERT(t->pollOpen(t) == SSF_NET_IO_ERROR);           /* Not opened */
    SSF_ASSERT(t->shutdown(t) == SSF_NET_IO_ERROR);           /* Not connected */
    SSF_ASSERT_TEST(SSFNetSockInit(s, SSF_NETSOCK_TYPE_TCP));  /* Already initialized */
    _SSFNetSockUTListen(&l);

    /* Rejected arguments */
    SSF_ASSERT(t->open(t, "", 1, l.port) == false);
    SSF_ASSERT(t->open(t, "127.0.0.1", sizeof("127.0.0.1"), 0) == false);
    SSF_ASSERT(t->open(t, "127.0.0.1", 4, l.port) == false);  /* Not terminated within size */
    memset(longHost, 'a', sizeof(longHost));
    longHost[sizeof(longHost) - 1] = 0;                        /* MAX_HOST_SIZE characters */
    SSF_ASSERT(t->open(t, longHost, sizeof(longHost), l.port) == false);
    SSF_ASSERT(s->state == SSF_NETSOCK_STATE_CLOSED);

    /* Literal IPv4 address: no lookup */
    SSF_ASSERT(t->open(t, "127.0.0.1", sizeof("127.0.0.1"), l.port));
    SSF_ASSERT(s->state != SSF_NETSOCK_STATE_RESOLVING);
    SSF_ASSERT(s->lookup == SSF_NETSOCK_NO_LOOKUP);
    SSF_ASSERT_TEST(t->open(t, "127.0.0.1", sizeof("127.0.0.1"), l.port));   /* Not closed */
    SSF_ASSERT(_SSFNetSockUTPollOpen(s, SSF_NETSOCK_UT_WAIT_TICKS) == SSF_NET_IO_SUCCESS);
    SSF_ASSERT(t->pollOpen(t) == SSF_NET_IO_SUCCESS);          /* Stays connected */
    _SSFNetSockUTEcho(s, &l);

    /* A signal that interrupts connect() or select() does not end the attempt (NSK-2) */
    _ssfNetSockUTInterrupts = 1u;                              /* connect() */
    SSF_ASSERT(t->open(t, "127.0.0.1", sizeof("127.0.0.1"), l.port));
    SSF_ASSERT(_ssfNetSockUTInterrupts == 0);
    SSF_ASSERT(s->state == SSF_NETSOCK_STATE_CONNECTING);
    _ssfNetSockUTInterrupts = 3u;                              /* select() */
    for (i = 0; i < 3u; i++)
    {
        SSF_ASSERT(t->pollOpen(t) == SSF_NET_IO_WANT_WRITE);
        SSF_ASSERT(s->state == SSF_NETSOCK_STATE_CONNECTING);
    }
    SSF_ASSERT(_ssfNetSockUTInterrupts == 0);
    SSF_ASSERT(_SSFNetSockUTPollOpen(s, SSF_NETSOCK_UT_WAIT_TICKS) == SSF_NET_IO_SUCCESS);
    _SSFNetSockUTEcho(s, &l);

    /* close() with received data unread ends with FIN, not RST, so the peer reads the last bytes */
    {
        static const uint8_t flight[64] = { 0 };
        SSFNetSockUTFd_t peer;
        uint8_t b[4];
        size_t sent = 0;
        int n;
        SSFPortTick_t end;

        SSF_ASSERT(t->open(t, "127.0.0.1", sizeof("127.0.0.1"), l.port));
        SSF_ASSERT(_SSFNetSockUTPollOpen(s, SSF_NETSOCK_UT_WAIT_TICKS) == SSF_NET_IO_SUCCESS);
        peer = _SSFNetSockUTAccept(&l);
        SSF_ASSERT(send(peer, (const char *)flight, (int)sizeof(flight), 0) == (int)sizeof(flight));
        end = (SSFPortGetTick64() + SSF_NETSOCK_UT_WAIT_TICKS); /* Flight reaches the client */
        while (SSFPortGetTick64() < end)
        {
            fd_set rfds;
            struct timeval tv = { 0, 0 };

            FD_ZERO(&rfds);
            FD_SET(s->sock, &rfds);
            if (select((int)s->sock + 1, &rfds, NULL, NULL, &tv) > 0) break;
        }
        SSF_ASSERT(t->send(t, (const uint8_t *)"X", 1, &sent) == SSF_NET_IO_SUCCESS);
        t->close(t);                                           /* Flight still unread */
        end = (SSFPortGetTick64() + (SSF_TICKS_PER_SEC / 5u)); /* FIN or RST reaches the peer */
        while (SSFPortGetTick64() < end) { }
        n = recv(peer, (char *)b, (int)sizeof(b), 0);
        SSF_ASSERT(n == 1);
        SSF_ASSERT(b[0] == 'X');
        n = recv(peer, (char *)b, (int)sizeof(b), 0);
        SSF_ASSERT(n == 0);                                    /* Orderly EOF, not ECONNRESET */
        (void)SSF_NETSOCK_UT_CLOSE(peer);
    }

    /* IPv4 only (ssfnet.h): an IPv6 literal is refused at open(), with nothing started */
    SSF_ASSERT(t->open(t, "::1", sizeof("::1"), l.port) == false);
    SSF_ASSERT(t->open(t, "2001:db8::1", sizeof("2001:db8::1"), l.port) == false);
    SSF_ASSERT(t->open(t, "::ffff:127.0.0.1", sizeof("::ffff:127.0.0.1"), l.port) == false);
    SSF_ASSERT(s->state == SSF_NETSOCK_STATE_CLOSED);
    SSF_ASSERT(s->lookup == SSF_NETSOCK_NO_LOOKUP);

#if SSF_NETSOCK_UT_HIGH_FD == 1u
    /* Before the first host name lookup: the resolver's thread opens descriptors of its own */
    _SSFNetSockUTHighFd(s, &l);
#endif

    /* A host name never connects over IPv6: with only [::1] listening "localhost" must fail */
    {
        SSFNetSockUTListener_t v6only;
        SSFNetIOResult_t r;

        _SSFNetSockUTListen(&v6only);
        /* IPv6 loopback available? */
        if (v6only.v6 != SSF_NETSOCK_UT_INVALID)
        {
            /* Yes, leave only [::1]:port listening */
            (void)SSF_NETSOCK_UT_CLOSE(v6only.v4);
            v6only.v4 = SSF_NETSOCK_UT_INVALID;
            SSF_ASSERT(_SSFNetSockUTOpenRetry(s, "localhost", v6only.port));
            r = _SSFNetSockUTPollOpen(s, SSF_NETSOCK_UT_WAIT_TICKS);
            SSF_ASSERT((r == SSF_NET_IO_ERROR) || (r == SSF_NET_IO_CLOSED));
            SSF_ASSERT(s->state == SSF_NETSOCK_STATE_CLOSED);
            (void)SSF_NETSOCK_UT_CLOSE(v6only.v6);
        }
        else
        {
            /* No, nothing to test */
            (void)SSF_NETSOCK_UT_CLOSE(v6only.v4);
        }
    }

    /* Refused connect to a port nobody listens on */
    {
        SSFNetSockUTListener_t dead;

        _SSFNetSockUTListen(&dead);
        deadPort = dead.port;
        _SSFNetSockUTUnlisten(&dead);
    }
    /* Refusal not already detected by open()? */
    if (t->open(t, "127.0.0.1", sizeof("127.0.0.1"), deadPort))
    {
        /* Yes, pollOpen() reports it */
        SSFNetIOResult_t r = _SSFNetSockUTPollOpen(s, SSF_NETSOCK_UT_WAIT_TICKS);
        SSF_ASSERT((r == SSF_NET_IO_ERROR) || (r == SSF_NET_IO_CLOSED));
    }
    SSF_ASSERT(s->state == SSF_NETSOCK_STATE_CLOSED);

    /* Host name: open() returns at once in RESOLVING, pollOpen() finishes the job */
#if defined(_WIN32) || defined(__APPLE__) || defined(__GLIBC__)
    SSF_ASSERT(_SSFNetSockUTOpenRetry(s, "localhost", l.port));
    SSF_ASSERT(s->state == SSF_NETSOCK_STATE_RESOLVING);
    SSF_ASSERT(s->lookup != SSF_NETSOCK_NO_LOOKUP);
    SSF_ASSERT(_SSFNetSockUTPollOpen(s, SSF_NETSOCK_UT_WAIT_TICKS) == SSF_NET_IO_SUCCESS);
    SSF_ASSERT(s->lookup == SSF_NETSOCK_NO_LOOKUP);
    _SSFNetSockUTEcho(s, &l);

    /* close() mid-lookup returns at once and leaks no lookup slot */
    for (i = 0; i < (SSF_NETSOCK_CONFIG_MAX_LOOKUPS * 4u); i++)
    {
        SSF_ASSERT(_SSFNetSockUTOpenRetry(s, "localhost", l.port));
        t->close(t);
        SSF_ASSERT(s->state == SSF_NETSOCK_STATE_CLOSED);
        SSF_ASSERT(s->lookup == SSF_NETSOCK_NO_LOOKUP);
    }
    SSF_ASSERT(_SSFNetSockUTOpenRetry(s, "localhost", l.port));
    SSF_ASSERT(_SSFNetSockUTPollOpen(s, SSF_NETSOCK_UT_WAIT_TICKS) == SSF_NET_IO_SUCCESS);
    _SSFNetSockUTEcho(s, &l);

    /* Uncancelable lookups abandoned by close() and DeInit() are reaped, so open() works again */
    _ssfNetSockUTNoCancel = true;
    for (i = 0; i < (SSF_NETSOCK_CONFIG_MAX_LOOKUPS * 4u); i++)
    {
        SSF_ASSERT(_SSFNetSockUTOpenRetry(s, "localhost", l.port));
        t->close(t);
        SSF_ASSERT(s->state == SSF_NETSOCK_STATE_CLOSED);
    }
    SSFNetSockInit(&_utSocks[1], SSF_NETSOCK_TYPE_TCP);
    SSF_ASSERT(_SSFNetSockUTOpenRetry(&_utSocks[1], "localhost", l.port));
    SSFNetSockDeInit(&_utSocks[1]);
    _ssfNetSockUTNoCancel = false;
    SSF_ASSERT(_SSFNetSockUTOpenRetry(s, "localhost", l.port));
    SSF_ASSERT(_SSFNetSockUTPollOpen(s, SSF_NETSOCK_UT_WAIT_TICKS) == SSF_NET_IO_SUCCESS);
    _SSFNetSockUTEcho(s, &l);

    /* Lookup slots are shared: one more lookup than slots is refused until one is released */
    for (i = 1; i < SSF_NETSOCK_UT_INSTANCES; i++)
    { SSFNetSockInit(&_utSocks[i], SSF_NETSOCK_TYPE_TCP); }
    for (i = 0; i < SSF_NETSOCK_CONFIG_MAX_LOOKUPS; i++)
    {
        SSF_ASSERT(_SSFNetSockUTOpenRetry(&_utSocks[i], "localhost", l.port));
    }
    i = (SSF_NETSOCK_UT_INSTANCES - 1u);
    SSF_ASSERT(_utSocks[i].transport.open(&_utSocks[i].transport, "localhost",
                                          sizeof("localhost"), l.port) == false);
    SSF_ASSERT(_utSocks[i].state == SSF_NETSOCK_STATE_CLOSED);
    SSF_ASSERT(_utSocks[i].transport.open(&_utSocks[i].transport, "127.0.0.1",
                                          sizeof("127.0.0.1"), l.port));   /* Literal: no slot */
    SSF_ASSERT(_SSFNetSockUTPollOpen(&_utSocks[i], SSF_NETSOCK_UT_WAIT_TICKS) ==
               SSF_NET_IO_SUCCESS);
    _SSFNetSockUTEcho(&_utSocks[i], &l);
    SSF_ASSERT(_SSFNetSockUTPollOpen(&_utSocks[0], SSF_NETSOCK_UT_WAIT_TICKS) ==
               SSF_NET_IO_SUCCESS);                            /* Frees its slot */
    _SSFNetSockUTEcho(&_utSocks[0], &l);       /* Before the next connect, so accept() matches */
    SSF_ASSERT(_SSFNetSockUTOpenRetry(&_utSocks[i], "localhost", l.port));
    SSF_ASSERT(_SSFNetSockUTPollOpen(&_utSocks[i], SSF_NETSOCK_UT_WAIT_TICKS) ==
               SSF_NET_IO_SUCCESS);
    _SSFNetSockUTEcho(&_utSocks[i], &l);

    /* DeInit mid-lookup returns at once; the instance can be initialized again */
    for (i = 1; i < SSF_NETSOCK_UT_INSTANCES; i++) SSFNetSockDeInit(&_utSocks[i]);
    for (i = 1; i < SSF_NETSOCK_UT_INSTANCES; i++)
    { SSFNetSockInit(&_utSocks[i], SSF_NETSOCK_TYPE_TCP); }
    for (i = 1; i < SSF_NETSOCK_UT_INSTANCES; i++) SSFNetSockDeInit(&_utSocks[i]);

    /* A name that cannot exist (RFC 6761) fails through pollOpen(), not open() */
    SSF_ASSERT(_SSFNetSockUTOpenRetry(s, "ssfnetsock-ut.invalid", l.port));
    SSF_ASSERT(s->state == SSF_NETSOCK_STATE_RESOLVING);
    SSF_ASSERT(_SSFNetSockUTPollOpen(s, SSF_NETSOCK_UT_NXDOMAIN_TICKS) == SSF_NET_IO_ERROR);
    SSF_ASSERT(s->state == SSF_NETSOCK_STATE_CLOSED);
    SSF_ASSERT(s->lookup == SSF_NETSOCK_NO_LOOKUP);
#else
    /* No asynchronous resolver: host names are refused rather than resolved by blocking */
    SSF_ASSERT(t->open(t, "localhost", sizeof("localhost"), l.port) == false);
    (void)i;
#endif

    /* UDP (datagram) instances */
    _SSFNetSockUTDgram();

    /* TCP listener */
    _SSFNetSockUTListener();

    _SSFNetSockUTUnlisten(&l);
    SSFNetSockDeInit(s);
    SSF_ASSERT(s->magic == 0);
    SSF_ASSERT_TEST(SSFNetSockDeInit(s));                      /* Not initialized */
}
#endif /* SSF_CONFIG_NETSOCK_UNIT_TEST */
