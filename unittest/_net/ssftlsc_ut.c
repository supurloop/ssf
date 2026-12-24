/* --------------------------------------------------------------------------------------------- */
/* Small System Framework                                                                        */
/*                                                                                               */
/* ssftlsc_ut.c                                                                                  */
/* Unit test for the TLS 1.3 client transport.                                                   */
/*                                                                                               */
/* BSD-3-Clause License                                                                          */
/* Copyright 2024 Supurloop Software LLC                                                         */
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
#include <stdlib.h>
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
#endif /* _WIN32 */

#ifndef __APPLE__
#undef htons                         /* ssfport.h defines its own; see ssfnetsock.c */
#undef ntohs
#undef htonl
#undef ntohl
#endif /* __APPLE__ */

#include "ssfport.h"
#include "ssfassert.h"
#include "ssfnet.h"
#include "ssfnetsock.h"
#include "ssftlsc.h"
#include "ssfpkey.h"
#include "ssfecdsa.h"
#include "ssfstr.h"
#include "ssfed25519.h"
#include "ssfx25519.h"
#include "ssfrsa.h"
#include "ssfsha2.h"
#include "ssfaesgcm.h"
#include "ssfhkdf.h"
#include "ssfbase64.h"
#include "ssftlsc_ut_client.h"
#include "ssftlsc_ut_rfc8448.h"
#include "ssftlsc_ut_r8flight.h"
#include "ssfmlkem.h"
#if SSF_TLSC_CONFIG_GROUP_X25519MLKEM768 == 2u
#include "ssftlsc_ut_x25519mlkem768.h"
#endif
#include "ssftlsc_ut_ecdhemlkem.h"
#include "ssfmldsa.h"
#include "ssfrtc.h"
#if SSF_TLSC_CONFIG_MLDSA != 0u
#include "ssftlsc_ut_mldsa.h"
#endif

#if SSF_CONFIG_TLSC_UNIT_TEST == 1

#if SSF_TLSC_CONFIG_ALLOW_UNAUTHENTICATED != 1
/* Its transport tests run without a trust store. */
#error The ssftlsc unit test needs SSF_TLSC_CONFIG_ALLOW_UNAUTHENTICATED 1.
#endif

/* 1 if the option is compiled out, else 0 (sizes the ClientHello for a reduced build) */
#define _UT_TLSC_NO(opt) (((opt) == 1) ? 0u : 1u)

/* Fixture needs: RFC 8448 traces need RSA-PSS, client-cert tests need P-256/P-384 keys */
#define _UT_TLSC_HAS_PSS ((SSF_RSA_ANY_ENABLED == 1) && (SSF_RSA_CONFIG_ENABLE_PSS == 1))
#define _UT_TLSC_HAS_PKCS1 ((SSF_RSA_ANY_ENABLED == 1) && (SSF_RSA_CONFIG_ENABLE_PKCS1_V15 == 1))
/* The RSA fixtures (trace server, client key) are RSA-2048 */
#define _UT_TLSC_RSA_CLIENT (_UT_TLSC_HAS_PSS && (SSF_RSA_CONFIG_ENABLE_2048 == 1))
/* Client keys the build cannot sign a CertificateVerify with */
#define _UT_TLSC_NOSIGN_EC ((SSF_EC_CONFIG_ENABLE_P256 == 1) && \
                            (SSF_ECDSA_CONFIG_ENABLE_SIGN != 1))
#define _UT_TLSC_NOSIGN_RSA ((SSF_RSA_CONFIG_ENABLE_2048 == 1) && !_UT_TLSC_HAS_PSS)
#define _UT_TLSC_TRACES (_UT_TLSC_RSA_CLIENT && (SSF_EC_CONFIG_ENABLE_P256 == 1) && \
                         (SSF_EC_CONFIG_ENABLE_P384 == 1))  /* Fixed ClientHellos offer both */
#define _UT_TLSC_P256_CLIENT ((SSF_EC_CONFIG_ENABLE_P256 == 1) && \
                              (SSF_ECDSA_CONFIG_ENABLE_SIGN == 1))
#define _UT_TLSC_EC_CLIENT (_UT_TLSC_P256_CLIENT && (SSF_EC_CONFIG_ENABLE_P384 == 1) && \
                            (SSF_RSA_CONFIG_ENABLE_2048 == 1))   /* Also loads the RSA key */
/* ServerHello / HRR harnesses select secp256r1 and secp384r1 groups */
#define _UT_TLSC_EC_GROUPS ((SSF_EC_CONFIG_ENABLE_P256 == 1) && (SSF_EC_CONFIG_ENABLE_P384 == 1))
/* ClientHello1 carries only the hybrid share; classical groups only after an HRR */
#define _UT_TLSC_PQ_ONLY (SSF_TLSC_CONFIG_PQ_ONLY == 1u)
/* Hybrid groups (RFC 10024) offered: 0 not offered, 1 listed, 2 with the ClientHello1 share */
#define _UT_TLSC_HYBRIDS ((SSF_TLSC_CONFIG_GROUP_X25519MLKEM768 != 0u) || \
                          (SSF_TLSC_CONFIG_GROUP_SECP256R1MLKEM768 != 0u) || \
                          (SSF_TLSC_CONFIG_GROUP_SECP384R1MLKEM1024 != 0u))
#if SSF_TLSC_CONFIG_GROUP_X25519MLKEM768 == 2u
#define _UT_TLSC_SHARE_GROUP SSF_TLS_GROUP_X25519MLKEM768
#elif SSF_TLSC_CONFIG_GROUP_SECP256R1MLKEM768 == 2u
#define _UT_TLSC_SHARE_GROUP SSF_TLS_GROUP_SECP256R1MLKEM768
#elif SSF_TLSC_CONFIG_GROUP_SECP384R1MLKEM1024 == 2u
#define _UT_TLSC_SHARE_GROUP SSF_TLS_GROUP_SECP384R1MLKEM1024
#else
#define _UT_TLSC_SHARE_GROUP (0u)
#endif

/* --------------------------------------------------------------------------------------------- */
/* Test-side loopback listener; real-server handshakes are covered by interop testing.           */
/* --------------------------------------------------------------------------------------------- */
#ifdef _WIN32
typedef SOCKET SSFTLSCUTFd_t;
#define SSF_TLSC_UT_INVALID          INVALID_SOCKET
#define SSF_TLSC_UT_CLOSE(s)         closesocket(s)
#define SSF_TLSC_UT_NFDS(s)          (0)
#else
typedef int SSFTLSCUTFd_t;
#define SSF_TLSC_UT_INVALID          (-1)
#define SSF_TLSC_UT_CLOSE(s)         close(s)
#define SSF_TLSC_UT_NFDS(s)          ((s) + 1)
#endif
#define SSF_TLSC_UT_WAIT_TICKS       (SSF_TICKS_PER_SEC * 5u)

/* SSF_TLSC_UT_RECORD_FITS(): ssftlsc_ut_rfc8448.h */

/* True if len bytes fit the reassembly buffer (hsBuf, SSF_TLSC_CONFIG_MAX_RECV_RECORD + 1). */
#define SSF_TLSC_UT_PLAIN_FITS(len) ((size_t)(len) <= ((size_t)SSF_TLSC_CONFIG_MAX_RECV_RECORD + 1u))

static SSFNetSock_t _utSock;
static SSFTLSCSession_t _utSession;
static SSFTLSCSession_t _utSession2;

/* --------------------------------------------------------------------------------------------- */
/* Returns a listener on 127.0.0.1 and its port.                                                 */
/* --------------------------------------------------------------------------------------------- */
static SSFTLSCUTFd_t _SSFTLSCUTListen(uint16_t *portOut)
{
    struct sockaddr_in sin;
    socklen_t len = (socklen_t)sizeof(sin);
    SSFTLSCUTFd_t l = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);

    SSF_REQUIRE(portOut != NULL);

    SSF_ASSERT(l != SSF_TLSC_UT_INVALID);
    memset(&sin, 0, sizeof(sin));
    sin.sin_family = AF_INET;
    SSF_ASSERT(inet_pton(AF_INET, "127.0.0.1", &sin.sin_addr) == 1);
    SSF_ASSERT(bind(l, (struct sockaddr *)&sin, (socklen_t)sizeof(sin)) == 0);
    SSF_ASSERT(listen(l, 4) == 0);
    SSF_ASSERT(getsockname(l, (struct sockaddr *)&sin, &len) == 0);
    *portOut = (uint16_t)(((uint16_t)(((const uint8_t *)&sin.sin_port)[0]) << 8) |
                          (((const uint8_t *)&sin.sin_port)[1]));
    return l;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if fd becomes readable within the wait.                                          */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFTLSCUTReadable(SSFTLSCUTFd_t fd)
{
    fd_set rfds;
    struct timeval tv;

    FD_ZERO(&rfds);
    FD_SET(fd, &rfds);
    tv.tv_sec = 0;
    tv.tv_usec = 0;
    return (select(SSF_TLSC_UT_NFDS((int)fd), &rfds, NULL, NULL, &tv) > 0);
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if len bytes at p are all zero.                                                  */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFTLSCUTIsZero(const void *p, size_t len)
{
    const uint8_t *b = (const uint8_t *)p;
    size_t i;

    SSF_REQUIRE(p != NULL);

    for (i = 0; i < len; i++) { if (b[i] != 0u) return false; }
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Reads one whole TLS record from fd into out. Returns its length, or 0 on EOF / timeout.       */
/* --------------------------------------------------------------------------------------------- */
static size_t _SSFTLSCUTRecvRecord(SSFTLSCUTFd_t fd, uint8_t *out, size_t outSize)
{
    SSFPortTick_t end = (SSFPortGetTick64() + SSF_TLSC_UT_WAIT_TICKS);
    size_t have = 0;
    size_t want = 5;

    SSF_REQUIRE(out != NULL);
    SSF_REQUIRE(outSize >= 5u);

    while ((have < want) && (SSFPortGetTick64() < end))
    {
        int n;

        if (!_SSFTLSCUTReadable(fd)) continue;
        n = recv(fd, (char *)&out[have], (int)(want - have), 0);
        if (n <= 0) return 0;
        have += (size_t)n;
        /* Record header just completed? */
        if ((have == 5u) && (want == 5u))
        {
            /* Yes, now want the whole record */
            want = (5u + (((size_t)out[3] << 8) | out[4]));
            SSF_ASSERT(want <= outSize);
        }
    }
    return ((have == want) ? have : 0);
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if a connection reaches listener l within about 200 ms.                          */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFTLSCUTConnectArrives(SSFTLSCUTFd_t l)
{
    SSFPortTick_t end = (SSFPortGetTick64() + (SSF_TICKS_PER_SEC / 5u));

    do { if (_SSFTLSCUTReadable(l)) return true; } while (SSFPortGetTick64() < end);
    return false;
}

/* --------------------------------------------------------------------------------------------- */
/* Polls the session, accepting on l; returns the first non-WANT result or the last one.         */
/* --------------------------------------------------------------------------------------------- */
static SSFNetIOResult_t _SSFTLSCUTPoll(SSFTLSCUTFd_t l, SSFTLSCUTFd_t *peerOut,
                                       SSFPortTick_t stopAfterTicks)
{
    SSFNetTransport_t *t = &_utSession.transport;
    SSFPortTick_t end = (SSFPortGetTick64() + stopAfterTicks);
    SSFNetIOResult_t r;

    SSF_REQUIRE(peerOut != NULL);

    do
    {
        r = t->pollOpen(t);
        if ((r != SSF_NET_IO_WANT_READ) && (r != SSF_NET_IO_WANT_WRITE)) return r;
        /* Connection waiting to be accepted? */
        if ((*peerOut == SSF_TLSC_UT_INVALID) && (l != SSF_TLSC_UT_INVALID) &&
            (_SSFTLSCUTReadable(l)))
        {
            /* Yes, accept it */
            *peerOut = accept(l, NULL, NULL);
        }
    } while (SSFPortGetTick64() < end);
    return r;
}

/* --------------------------------------------------------------------------------------------- */
/* Certificate message parsing (RFC 8446 4.4.2); bodies are exact size for ASan.                 */
/* --------------------------------------------------------------------------------------------- */
#define SSF_TLSC_UT_CERT_OK(body, count) do { \
    const uint8_t *_d[SSF_X509_CONFIG_MAX_CHAIN_DEPTH]; \
    uint32_t _l[SSF_X509_CONFIG_MAX_CHAIN_DEPTH]; \
    uint8_t _n = 0xffu; \
    SSF_ASSERT(_SSFTLSCParseCertificateForTest((body), sizeof(body), _d, _l, &_n)); \
    SSF_ASSERT(_n == (count)); } while (0)
#define SSF_TLSC_UT_CERT_BAD(body) do { \
    const uint8_t *_d[SSF_X509_CONFIG_MAX_CHAIN_DEPTH]; \
    uint32_t _l[SSF_X509_CONFIG_MAX_CHAIN_DEPTH]; \
    uint8_t _n = 0xffu; \
    SSF_ASSERT(_SSFTLSCParseCertificateForTest((body), sizeof(body), _d, _l, &_n) == false); \
    SSF_ASSERT(_n == 0u); } while (0)

/* ctx 0; certs "AAA" and "BB", no extensions */
static const uint8_t _utCertTwo[] = { 0x00, 0x00, 0x00, 0x0f,
    0x00, 0x00, 0x03, 'A', 'A', 'A', 0x00, 0x00,
    0x00, 0x00, 0x02, 'B', 'B', 0x00, 0x00 };
/* ctx 0; one cert carrying a status_request extension, which the client never requested */
static const uint8_t _utCertExt[] = { 0x00, 0x00, 0x00, 0x0b,
    0x00, 0x00, 0x02, 'A', 'A', 0x00, 0x04, 0x00, 0x05, 0x00, 0x00 };
/* Server certificate_request_context MUST be empty */
static const uint8_t _utCertCtx[] = { 0x01, 0xff, 0x00, 0x00, 0x08,
    0x00, 0x00, 0x03, 'A', 'A', 'A', 0x00, 0x00 };
/* Context length runs past the message: the list length is not inside the body */
static const uint8_t _utCertCtxOver[] = { 0x20, 0x00, 0x00, 0x00 };
/* Trailing byte after the certificate list */
static const uint8_t _utCertTrailing[] = { 0x00, 0x00, 0x00, 0x08,
    0x00, 0x00, 0x03, 'A', 'A', 'A', 0x00, 0x00, 0x00 };
/* List length runs past the message */
static const uint8_t _utCertListOver[] = { 0x00, 0x00, 0x00, 0x09,
    0x00, 0x00, 0x03, 'A', 'A', 'A', 0x00, 0x00 };
/* Empty cert_data (cert_data<1..2^24-1>) */
static const uint8_t _utCertEmptyCert[] = { 0x00, 0x00, 0x00, 0x05,
    0x00, 0x00, 0x00, 0x00, 0x00 };
/* Certificate extensions run past the list */
static const uint8_t _utCertExtOver[] = { 0x00, 0x00, 0x00, 0x08,
    0x00, 0x00, 0x03, 'A', 'A', 'A', 0x00, 0x05 };
/* Certificate entry ends before its extensions length */
static const uint8_t _utCertNoExtLen[] = { 0x00, 0x00, 0x00, 0x06,
    0x00, 0x00, 0x03, 'A', 'A', 'A' };
/* cert_data length runs past the list */
static const uint8_t _utCertDataOver[] = { 0x00, 0x00, 0x00, 0x08,
    0x00, 0x00, 0x09, 'A', 'A', 'A', 0x00, 0x00 };
/* Empty certificate list */
static const uint8_t _utCertEmptyList[] = { 0x00, 0x00, 0x00, 0x00 };
/* Shorter than the fixed fields */
static const uint8_t _utCertShort[] = { 0x00, 0x00, 0x00 };

/* --------------------------------------------------------------------------------------------- */
/* Builds a Certificate body of n one-byte certs, last extension length lastExtLen.              */
/* --------------------------------------------------------------------------------------------- */
static size_t _SSFTLSCUTCertN(uint8_t *buf, size_t bufSize, uint32_t n, uint16_t lastExtLen)
{
    size_t pos = 4;
    uint32_t i;

    SSF_REQUIRE(buf != NULL);
    SSF_REQUIRE(bufSize >= (4u + (n * 6u)));

    for (i = 0; i < n; i++)
    {
        uint16_t ext = ((i == (n - 1u)) ? lastExtLen : 0u);

        buf[pos++] = 0x00; buf[pos++] = 0x00; buf[pos++] = 0x01; buf[pos++] = (uint8_t)('A' + i);
        buf[pos++] = (uint8_t)(ext >> 8); buf[pos++] = (uint8_t)ext;
    }
    buf[0] = 0x00;
    buf[1] = (uint8_t)((pos - 4u) >> 16); buf[2] = (uint8_t)((pos - 4u) >> 8);
    buf[3] = (uint8_t)(pos - 4u);
    return pos;
}

/* --------------------------------------------------------------------------------------------- */
/* Certificate message parser: well-formed, truncated and over-limit bodies.                     */
/* --------------------------------------------------------------------------------------------- */
static void _SSFTLSCUTParseCertificate(void)
{
    const uint8_t *d[SSF_X509_CONFIG_MAX_CHAIN_DEPTH];
    uint32_t l[SSF_X509_CONFIG_MAX_CHAIN_DEPTH];
    uint8_t n;
    uint8_t many[4u + ((SSF_X509_CONFIG_MAX_CHAIN_DEPTH + 1u) * 6u)];
    size_t manyLen;

    /* Well formed */
    SSF_TLSC_UT_CERT_OK(_utCertTwo, 2u);
    SSF_ASSERT(_SSFTLSCParseCertificateForTest(_utCertTwo, sizeof(_utCertTwo), d, l, &n));
    SSF_ASSERT((d[0] == &_utCertTwo[7]) && (l[0] == 3u));
    SSF_ASSERT((d[1] == &_utCertTwo[15]) && (l[1] == 2u));

    /* Malformed or not allowed for a server Certificate */
    SSF_TLSC_UT_CERT_BAD(_utCertExt);         /* Unsolicited certificate extension (4.4.2) */
    SSF_TLSC_UT_CERT_BAD(_utCertCtx);
    SSF_TLSC_UT_CERT_BAD(_utCertCtxOver);
    SSF_TLSC_UT_CERT_BAD(_utCertTrailing);
    SSF_TLSC_UT_CERT_BAD(_utCertListOver);
    SSF_TLSC_UT_CERT_BAD(_utCertEmptyCert);
    SSF_TLSC_UT_CERT_BAD(_utCertExtOver);
    SSF_TLSC_UT_CERT_BAD(_utCertNoExtLen);
    SSF_TLSC_UT_CERT_BAD(_utCertDataOver);
    SSF_TLSC_UT_CERT_BAD(_utCertEmptyList);
    SSF_TLSC_UT_CERT_BAD(_utCertShort);

    /* Over SSF_X509_CONFIG_MAX_CHAIN_DEPTH certs: first ones kept, all validated, count reported */
    manyLen = _SSFTLSCUTCertN(many, sizeof(many), SSF_X509_CONFIG_MAX_CHAIN_DEPTH + 1u, 0u);
    SSF_ASSERT(_SSFTLSCParseCertificateForTest(many, manyLen, d, l, &n));
    SSF_ASSERT(n == SSF_X509_CONFIG_MAX_CHAIN_DEPTH);
    SSF_ASSERT((d[0] == &many[7]) && (l[0] == 1u));
    {
        uint8_t seen = 0;

        SSF_ASSERT(_SSFTLSCParseCertificateSeenForTest(many, manyLen, d, l, &n, &seen));
        SSF_ASSERT((n == SSF_X509_CONFIG_MAX_CHAIN_DEPTH) &&
                   (seen == (uint8_t)(SSF_X509_CONFIG_MAX_CHAIN_DEPTH + 1u)));
        SSF_ASSERT(_SSFTLSCParseCertificateSeenForTest(_utCertTwo, sizeof(_utCertTwo), d, l, &n,
                                                       &seen));
        SSF_ASSERT((n == 2u) && (seen == 2u));
    }
    manyLen = _SSFTLSCUTCertN(many, sizeof(many), SSF_X509_CONFIG_MAX_CHAIN_DEPTH + 1u, 1u);
    SSF_ASSERT(_SSFTLSCParseCertificateForTest(many, manyLen, d, l, &n) == false);

    /* R10-04: the alert for an entry's extensions (RFC 9846 4.3): offered by no one, recognized */
    /* but not for this message, and not a list                                                  */
    {
        static const struct { uint8_t ext[9]; uint8_t extLen; uint8_t alert; } exts[] = {
            { { 0x00, 0x05, 0x00, 0x00 }, 4u, SSF_TLS_ALERT_UNSUPPORTED_EXT },
            { { 0x00, 0x12, 0x00, 0x01, 0xAA }, 5u, SSF_TLS_ALERT_UNSUPPORTED_EXT },
            { { 0x00, 0x33, 0x00, 0x00 }, 4u, SSF_TLS_ALERT_ILLEGAL_PARAMETER },
            { { 0x00, 0x1C, 0x00, 0x02, 0x40, 0x00 }, 6u, SSF_TLS_ALERT_ILLEGAL_PARAMETER },
            { { 0x00, 0x32, 0x00, 0x00 }, 4u, SSF_TLS_ALERT_ILLEGAL_PARAMETER },
            { { 0x00 }, 1u, SSF_TLS_ALERT_DECODE_ERROR },
            { { 0x00, 0x05, 0x00 }, 3u, SSF_TLS_ALERT_DECODE_ERROR },
            { { 0x00, 0x05, 0x00, 0x01 }, 4u, SSF_TLS_ALERT_DECODE_ERROR },
            { { 0x00, 0x33, 0x00, 0x02, 0xAA }, 5u, SSF_TLS_ALERT_DECODE_ERROR }
        };
        uint8_t body[32];
        uint8_t seen;
        uint8_t alert;
        uint32_t k;

        for (k = 0; k < (sizeof(exts) / sizeof(exts[0])); k++)
        {
            memset(body, 0, sizeof(body));
            body[3] = (uint8_t)(3u + 1u + 2u + exts[k].extLen);
            body[6] = 1u;
            body[7] = 'A';
            body[9] = exts[k].extLen;
            memcpy(&body[10], exts[k].ext, exts[k].extLen);
            SSF_ASSERT(SSFTLSRecParseCertificate(body, 10u + exts[k].extLen, d, l, &n, &seen,
                                                 &alert) == false);
            SSF_ASSERT((alert == exts[k].alert) && (n == 0u));
        }
    }
}

/* --------------------------------------------------------------------------------------------- */
/* EncryptedExtensions validation (RFC 8446 4.3.1, 4.2). Exactly sized bodies; alert checked.    */
/* --------------------------------------------------------------------------------------------- */
#define SSF_TLSC_UT_EE(body, wantAlert) do { \
    uint8_t _a = 0xffu; \
    bool _ok = _SSFTLSCParseEncryptedExtensionsForTest((body), sizeof(body), true, &_a); \
    SSF_ASSERT(_ok == ((wantAlert) == 0u)); \
    SSF_ASSERT(_a == (wantAlert)); } while (0)

static const uint8_t _utEeEmpty[]    = { 0x00, 0x00 };
/* server_name acknowledgement: empty extension_data (RFC 6066 3) */
static const uint8_t _utEeSniAck[]   = { 0x00, 0x04, 0x00, 0x00, 0x00, 0x00 };
/* supported_groups: the server's preferences, x25519 + secp256r1 */
static const uint8_t _utEeGroups[]   = { 0x00, 0x0a, 0x00, 0x0a, 0x00, 0x06,
                                         0x00, 0x04, 0x00, 0x1d, 0x00, 0x17 };
static const uint8_t _utEeBoth[]     = { 0x00, 0x0e, 0x00, 0x00, 0x00, 0x00,
                                         0x00, 0x0a, 0x00, 0x06, 0x00, 0x04,
                                         0x00, 0x1d, 0x00, 0x17 };
/* Offered by the ClientHello but not allowed in EncryptedExtensions: illegal_parameter */
static const uint8_t _utEeKeyShare[] = { 0x00, 0x08, 0x00, 0x33, 0x00, 0x04,
                                         0x00, 0x1d, 0x00, 0x00 };
static const uint8_t _utEeVersions[] = { 0x00, 0x06, 0x00, 0x2b, 0x00, 0x02, 0x03, 0x04 };
static const uint8_t _utEeSigAlgs[]  = { 0x00, 0x08, 0x00, 0x0d, 0x00, 0x04,
                                         0x00, 0x02, 0x04, 0x03 };
static const uint8_t _utEePskModes[] = { 0x00, 0x06, 0x00, 0x2d, 0x00, 0x02, 0x01, 0x01 };
/* Recognized, not offered here, and not allowed in EncryptedExtensions: illegal_parameter */
/* (4.2, audit T17): cookie, signature_algorithms_cert                                      */
static const uint8_t _utEeCookie[]   = { 0x00, 0x07, 0x00, 0x2c, 0x00, 0x03, 0x00, 0x01, 0x5a };
static const uint8_t _utEeSigCert[]  = { 0x00, 0x08, 0x00, 0x32, 0x00, 0x04,
                                         0x00, 0x02, 0x04, 0x03 };
static const uint8_t _utEeDupSni[]   = { 0x00, 0x08, 0x00, 0x00, 0x00, 0x00,
                                         0x00, 0x00, 0x00, 0x00 };
/* Not offered by the ClientHello: unsupported_extension */
static const uint8_t _utEeAlpn[]     = { 0x00, 0x0b, 0x00, 0x10, 0x00, 0x07, 0x00, 0x05,
                                         0x04, 'm', 'q', 't', 't' };
static const uint8_t _utEeRsl[]      = { 0x00, 0x06, 0x00, 0x1c, 0x00, 0x02, 0x40, 0x00 };
static const uint8_t _utEePsk[]      = { 0x00, 0x06, 0x00, 0x29, 0x00, 0x02, 0x00, 0x00 };
static const uint8_t _utEeUnknown[]  = { 0x00, 0x04, 0xfa, 0xfa, 0x00, 0x00 };
/* Framing: decode_error */
static const uint8_t _utEeSniData[]  = { 0x00, 0x05, 0x00, 0x00, 0x00, 0x01, 0x00 };
static const uint8_t _utEeGroupsOdd[] = { 0x00, 0x07, 0x00, 0x0a, 0x00, 0x03, 0x00, 0x02, 0x00 };
static const uint8_t _utEeGroupsLen[] = { 0x00, 0x08, 0x00, 0x0a, 0x00, 0x04,
                                          0x00, 0x04, 0x00, 0x1d };
static const uint8_t _utEeGroupsNone[] = { 0x00, 0x06, 0x00, 0x0a, 0x00, 0x02, 0x00, 0x00 };
/* A list whose length is consistent but odd: no whole NamedGroup */
static const uint8_t _utEeGroupsOddList[] = { 0x00, 0x09, 0x00, 0x0a, 0x00, 0x05,
                                              0x00, 0x03, 0x00, 0x1d, 0x00 };
static const uint8_t _utEeTrailing[] = { 0x00, 0x00, 0x00 };
static const uint8_t _utEeListOver[] = { 0x00, 0x05, 0x00, 0x00, 0x00, 0x00 };
static const uint8_t _utEeExtOver[]  = { 0x00, 0x04, 0x00, 0x0a, 0x00, 0x05 };
static const uint8_t _utEeShort[]    = { 0x00 };

/* record_size_limit (RFC 8449): value is the peer's TLSInnerPlaintext limit, 64..2^14+1 */
#define SSF_TLSC_UT_EE_RSL(body, wantAlert, wantLimit) do { \
    uint8_t _a = 0xffu; \
    uint16_t _rl = 0xffffu; \
    bool _ok = _SSFTLSCParseEncryptedExtensionsRslForTest((body), sizeof(body), &_a, &_rl); \
    SSF_ASSERT(_ok == ((wantAlert) == 0u)); \
    SSF_ASSERT(_a == (wantAlert)); \
    if (_ok) { SSF_ASSERT(_rl == (wantLimit)); } } while (0)

static const uint8_t _utEeRslMax[]   = { 0x00, 0x06, 0x00, 0x1c, 0x00, 0x02, 0x40, 0x01 };
static const uint8_t _utEeRsl1024[]  = { 0x00, 0x06, 0x00, 0x1c, 0x00, 0x02, 0x04, 0x00 };
static const uint8_t _utEeRsl64[]    = { 0x00, 0x06, 0x00, 0x1c, 0x00, 0x02, 0x00, 0x40 };
static const uint8_t _utEeRsl63[]    = { 0x00, 0x06, 0x00, 0x1c, 0x00, 0x02, 0x00, 0x3f };
static const uint8_t _utEeRslOver[]  = { 0x00, 0x06, 0x00, 0x1c, 0x00, 0x02, 0xff, 0xff };
static const uint8_t _utEeRslLen3[]  = { 0x00, 0x07, 0x00, 0x1c, 0x00, 0x03, 0x04, 0x00, 0x00 };
static const uint8_t _utEeRslDup[]   = { 0x00, 0x0c, 0x00, 0x1c, 0x00, 0x02, 0x04, 0x00,
                                         0x00, 0x1c, 0x00, 0x02, 0x04, 0x00 };

/* --------------------------------------------------------------------------------------------- */
/* record_size_limit in EncryptedExtensions (RFC 8449).                                          */
/* --------------------------------------------------------------------------------------------- */
static void _SSFTLSCUTRecordSizeLimitEE(void)
{
    uint8_t a;
    uint16_t rl;

    SSF_TLSC_UT_EE_RSL(_utEeRslMax, 0u, 16385u);
    SSF_TLSC_UT_EE_RSL(_utEeRsl1024, 0u, 1024u);
    SSF_TLSC_UT_EE_RSL(_utEeRsl64, 0u, 64u);                    /* Smallest allowed */
    SSF_TLSC_UT_EE_RSL(_utEeRsl63, SSF_TLS_ALERT_ILLEGAL_PARAMETER, 0u);
    SSF_TLSC_UT_EE_RSL(_utEeRslOver, 0u, 16385u);               /* Capped at 2^14+1 (a MAY) */
    SSF_TLSC_UT_EE_RSL(_utEeRslLen3, SSF_TLS_ALERT_DECODE_ERROR, 0u);
    SSF_TLSC_UT_EE_RSL(_utEeRslDup, SSF_TLS_ALERT_ILLEGAL_PARAMETER, 0u);
    /* Absent: not negotiated */
    SSF_ASSERT(_SSFTLSCParseEncryptedExtensionsRslForTest(_utEeGroups, sizeof(_utEeGroups),
                                                          &a, &rl));
    SSF_ASSERT(rl == 0u);
}

/* --------------------------------------------------------------------------------------------- */
/* EncryptedExtensions parser: allowed, forbidden and malformed extensions.                      */
/* --------------------------------------------------------------------------------------------- */
static void _SSFTLSCUTParseEncryptedExtensions(void)
{
    SSF_TLSC_UT_EE(_utEeEmpty, 0u);
    SSF_TLSC_UT_EE(_utEeSniAck, 0u);
    SSF_TLSC_UT_EE(_utEeGroups, 0u);
    SSF_TLSC_UT_EE(_utEeBoth, 0u);
    /* TLS-04: server_name when no SNI was sent (an IP literal host): unsupported_extension */
    /* (RFC 8446 4.2); the other extensions are unaffected                                 */
    {
        uint8_t a = 0xFFu;

        SSF_ASSERT(_SSFTLSCParseEncryptedExtensionsForTest(_utEeSniAck, sizeof(_utEeSniAck),
                                                           false, &a) == false);
        SSF_ASSERT(a == SSF_TLS_ALERT_UNSUPPORTED_EXT);
        a = 0xFFu;
        SSF_ASSERT(_SSFTLSCParseEncryptedExtensionsForTest(_utEeBoth, sizeof(_utEeBoth), false,
                                                           &a) == false);
        SSF_ASSERT(a == SSF_TLS_ALERT_UNSUPPORTED_EXT);
        a = 0xFFu;
        SSF_ASSERT(_SSFTLSCParseEncryptedExtensionsForTest(_utEeGroups, sizeof(_utEeGroups),
                                                           false, &a) == true);
        SSF_ASSERT(a == 0u);
    }
    SSF_TLSC_UT_EE(_utEeKeyShare, SSF_TLS_ALERT_ILLEGAL_PARAMETER);
    SSF_TLSC_UT_EE(_utEeVersions, SSF_TLS_ALERT_ILLEGAL_PARAMETER);
    SSF_TLSC_UT_EE(_utEeSigAlgs, SSF_TLS_ALERT_ILLEGAL_PARAMETER);
    SSF_TLSC_UT_EE(_utEePskModes, SSF_TLS_ALERT_ILLEGAL_PARAMETER);
    SSF_TLSC_UT_EE(_utEeCookie, SSF_TLS_ALERT_ILLEGAL_PARAMETER);
    SSF_TLSC_UT_EE(_utEeSigCert, SSF_TLS_ALERT_ILLEGAL_PARAMETER);
    SSF_TLSC_UT_EE(_utEeDupSni, SSF_TLS_ALERT_ILLEGAL_PARAMETER);
    SSF_TLSC_UT_EE(_utEeAlpn, SSF_TLS_ALERT_UNSUPPORTED_EXT);
    SSF_TLSC_UT_EE(_utEeRsl, 0u);         /* record_size_limit is offered: see below */
    SSF_TLSC_UT_EE(_utEePsk, SSF_TLS_ALERT_UNSUPPORTED_EXT);
    SSF_TLSC_UT_EE(_utEeUnknown, SSF_TLS_ALERT_UNSUPPORTED_EXT);
    SSF_TLSC_UT_EE(_utEeSniData, SSF_TLS_ALERT_DECODE_ERROR);
    SSF_TLSC_UT_EE(_utEeGroupsOdd, SSF_TLS_ALERT_DECODE_ERROR);
    SSF_TLSC_UT_EE(_utEeGroupsLen, SSF_TLS_ALERT_DECODE_ERROR);
    SSF_TLSC_UT_EE(_utEeGroupsNone, SSF_TLS_ALERT_DECODE_ERROR);
    SSF_TLSC_UT_EE(_utEeGroupsOddList, SSF_TLS_ALERT_DECODE_ERROR);
    SSF_TLSC_UT_EE(_utEeTrailing, SSF_TLS_ALERT_DECODE_ERROR);
    SSF_TLSC_UT_EE(_utEeListOver, SSF_TLS_ALERT_DECODE_ERROR);
    SSF_TLSC_UT_EE(_utEeExtOver, SSF_TLS_ALERT_DECODE_ERROR);
    SSF_TLSC_UT_EE(_utEeShort, SSF_TLS_ALERT_DECODE_ERROR);
    _SSFTLSCUTRecordSizeLimitEE();
}

/* --------------------------------------------------------------------------------------------- */
/* CertificateRequest validation (RFC 8446 4.3.2, 4.2). Exactly sized bodies; alert checked.     */
/* --------------------------------------------------------------------------------------------- */
#define SSF_TLSC_UT_CR(body, wantAlert) do { \
    uint8_t _a = 0xffu; \
    bool _ok = _SSFTLSCParseCertificateRequestForTest((body), sizeof(body), &_a); \
    SSF_ASSERT(_ok == ((wantAlert) == 0u)); \
    SSF_ASSERT(_a == (wantAlert)); } while (0)

/* Empty context, signature_algorithms { ecdsa_secp256r1_sha256 } */
static const uint8_t _utCrMin[]       = { 0x00, 0x00, 0x08, 0x00, 0x0d, 0x00, 0x04,
                                          0x00, 0x02, 0x04, 0x03 };
/* As OpenSSL sends: signature_algorithms with several schemes, then certificate_authorities */
static const uint8_t _utCrWithCas[]   = { 0x00, 0x00, 0x14, 0x00, 0x0d, 0x00, 0x06,
                                          0x00, 0x04, 0x04, 0x03, 0x08, 0x04,
                                          0x00, 0x2f, 0x00, 0x06, 0x00, 0x04, 0x30, 0x02,
                                          0x31, 0x00 };
/* Allowed in CertificateRequest and ignored: status_request, SCT, oid_filters, sig_algs_cert */
static const uint8_t _utCrAllowed[]   = { 0x00, 0x00, 0x1e, 0x00, 0x05, 0x00, 0x00,
                                          0x00, 0x12, 0x00, 0x00,
                                          0x00, 0x30, 0x00, 0x02, 0x00, 0x00,
                                          0x00, 0x32, 0x00, 0x04, 0x00, 0x02, 0x04, 0x03,
                                          0x00, 0x0d, 0x00, 0x04, 0x00, 0x02, 0x08, 0x07 };
/* Unrecognized extension before signature_algorithms: ignored (4.3.2) */
static const uint8_t _utCrUnknown[]   = { 0x00, 0x00, 0x0d, 0xfa, 0xfa, 0x00, 0x01, 0x00,
                                          0x00, 0x0d, 0x00, 0x04, 0x00, 0x02, 0x04, 0x03 };
/* Non-empty context: only for post-handshake authentication, never offered */
static const uint8_t _utCrContext[]   = { 0x01, 0xaa, 0x00, 0x08, 0x00, 0x0d, 0x00, 0x04,
                                          0x00, 0x02, 0x04, 0x03 };
/* signature_algorithms missing */
static const uint8_t _utCrNoSigAlgs[] = { 0x00, 0x00, 0x06, 0x00, 0x2f, 0x00, 0x02, 0x00, 0x00 };
static const uint8_t _utCrOnlyUnk[]   = { 0x00, 0x00, 0x04, 0xfa, 0xfa, 0x00, 0x00 };
/* Extension list below its 2-byte minimum */
static const uint8_t _utCrNoExts[]    = { 0x00, 0x00, 0x00 };
/* Bad signature_algorithms bodies: empty list, odd list, list length mismatch */
static const uint8_t _utCrSigEmpty[]  = { 0x00, 0x00, 0x06, 0x00, 0x0d, 0x00, 0x02, 0x00, 0x00 };
static const uint8_t _utCrSigOdd[]    = { 0x00, 0x00, 0x09, 0x00, 0x0d, 0x00, 0x05,
                                          0x00, 0x03, 0x04, 0x03, 0x08 };
static const uint8_t _utCrSigMis[]    = { 0x00, 0x00, 0x08, 0x00, 0x0d, 0x00, 0x04,
                                          0x00, 0x04, 0x04, 0x03 };
static const uint8_t _utCrSigShort[]  = { 0x00, 0x00, 0x05, 0x00, 0x0d, 0x00, 0x01, 0x00 };
/* Duplicates: signature_algorithms twice, signature_algorithms_cert twice, and an unknown       */
/* extension twice, which is ignored like a single one (repo audit TLSC-1)                       */
static const uint8_t _utCrDupSig[]    = { 0x00, 0x00, 0x10, 0x00, 0x0d, 0x00, 0x04,
                                          0x00, 0x02, 0x04, 0x03,
                                          0x00, 0x0d, 0x00, 0x04, 0x00, 0x02, 0x08, 0x04 };
static const uint8_t _utCrDupCert[]   = { 0x00, 0x00, 0x18, 0x00, 0x32, 0x00, 0x04,
                                          0x00, 0x02, 0x04, 0x03,
                                          0x00, 0x0d, 0x00, 0x04, 0x00, 0x02, 0x04, 0x03,
                                          0x00, 0x32, 0x00, 0x04, 0x00, 0x02, 0x08, 0x04 };
static const uint8_t _utCrDupUnk[]    = { 0x00, 0x00, 0x10, 0xfa, 0xfa, 0x00, 0x00,
                                          0xfa, 0xfa, 0x00, 0x00,
                                          0x00, 0x0d, 0x00, 0x04, 0x00, 0x02, 0x04, 0x03 };
/* Extensions the client sends that are not allowed in CertificateRequest */
static const uint8_t _utCrKeyShare[]  = { 0x00, 0x00, 0x0c, 0x00, 0x33, 0x00, 0x00,
                                          0x00, 0x0d, 0x00, 0x04, 0x00, 0x02, 0x04, 0x03 };
/* cookie: recognized, not allowed in CertificateRequest (4.2, audit T17) */
static const uint8_t _utCrCookie[]    = { 0x00, 0x00, 0x0f, 0x00, 0x2c, 0x00, 0x03, 0x00, 0x01,
                                          0x5a,
                                          0x00, 0x0d, 0x00, 0x04, 0x00, 0x02, 0x04, 0x03 };
static const uint8_t _utCrSni[]       = { 0x00, 0x00, 0x0c, 0x00, 0x00, 0x00, 0x00,
                                          0x00, 0x0d, 0x00, 0x04, 0x00, 0x02, 0x04, 0x03 };
static const uint8_t _utCrGroups[]    = { 0x00, 0x00, 0x10, 0x00, 0x0a, 0x00, 0x04, 0x00, 0x02,
                                          0x00, 0x1d,
                                          0x00, 0x0d, 0x00, 0x04, 0x00, 0x02, 0x04, 0x03 };
static const uint8_t _utCrVersions[]  = { 0x00, 0x00, 0x0e, 0x00, 0x2b, 0x00, 0x02, 0x03, 0x04,
                                          0x00, 0x0d, 0x00, 0x04, 0x00, 0x02, 0x04, 0x03 };
static const uint8_t _utCrPskModes[]  = { 0x00, 0x00, 0x0d, 0x00, 0x2d, 0x00, 0x01, 0x01,
                                          0x00, 0x0d, 0x00, 0x04, 0x00, 0x02, 0x04, 0x03 };
/* ALPN is offered but not specified for CertificateRequest */
static const uint8_t _utCrAlpn[]      = { 0x00, 0x00, 0x13, 0x00, 0x10, 0x00, 0x07, 0x00, 0x05,
                                          0x04, 'm', 'q', 't', 't',
                                          0x00, 0x0d, 0x00, 0x04, 0x00, 0x02, 0x04, 0x03 };
static const uint8_t _utCrRsl[]       = { 0x00, 0x00, 0x0e, 0x00, 0x1c, 0x00, 0x02, 0x40, 0x00,
                                          0x00, 0x0d, 0x00, 0x04, 0x00, 0x02, 0x04, 0x03 };
/* Framing: list longer / shorter than the message, extension past the list, truncated */
static const uint8_t _utCrListOver[]  = { 0x00, 0x00, 0x09, 0x00, 0x0d, 0x00, 0x04,
                                          0x00, 0x02, 0x04, 0x03 };
static const uint8_t _utCrTrailing[]  = { 0x00, 0x00, 0x08, 0x00, 0x0d, 0x00, 0x04,
                                          0x00, 0x02, 0x04, 0x03, 0x00 };
static const uint8_t _utCrExtOver[]   = { 0x00, 0x00, 0x08, 0x00, 0x0d, 0x00, 0x05,
                                          0x00, 0x02, 0x04, 0x03 };
/* An ignored extension claiming more bytes than the message holds */
static const uint8_t _utCrUnkOver[]   = { 0x00, 0x00, 0x0c, 0x00, 0x0d, 0x00, 0x04,
                                          0x00, 0x02, 0x04, 0x03, 0xfa, 0xfa, 0x00, 0x02 };
static const uint8_t _utCrCtxOver[]   = { 0x05, 0x00 };
static const uint8_t _utCrShort[]     = { 0x00, 0x00 };
static const uint8_t _utCrHdrShort[]  = { 0x00, 0x00, 0x03, 0x00, 0x0d, 0x00 };

/* --------------------------------------------------------------------------------------------- */
/* CertificateRequest parser: context, extensions and signature_algorithms.                      */
/* --------------------------------------------------------------------------------------------- */
static void _SSFTLSCUTParseCertificateRequest(void)
{
    SSF_TLSC_UT_CR(_utCrMin, 0u);
    SSF_TLSC_UT_CR(_utCrWithCas, 0u);
    SSF_TLSC_UT_CR(_utCrAllowed, 0u);
    SSF_TLSC_UT_CR(_utCrUnknown, 0u);
    SSF_TLSC_UT_CR(_utCrContext, SSF_TLS_ALERT_ILLEGAL_PARAMETER);
    SSF_TLSC_UT_CR(_utCrNoSigAlgs, SSF_TLS_ALERT_MISSING_EXTENSION);
    SSF_TLSC_UT_CR(_utCrOnlyUnk, SSF_TLS_ALERT_MISSING_EXTENSION);
    SSF_TLSC_UT_CR(_utCrNoExts, SSF_TLS_ALERT_MISSING_EXTENSION);   /* R10-05 */
    SSF_TLSC_UT_CR(_utCrSigEmpty, SSF_TLS_ALERT_DECODE_ERROR);
    SSF_TLSC_UT_CR(_utCrSigOdd, SSF_TLS_ALERT_DECODE_ERROR);
    SSF_TLSC_UT_CR(_utCrSigMis, SSF_TLS_ALERT_DECODE_ERROR);
    SSF_TLSC_UT_CR(_utCrSigShort, SSF_TLS_ALERT_DECODE_ERROR);
    SSF_TLSC_UT_CR(_utCrDupSig, SSF_TLS_ALERT_ILLEGAL_PARAMETER);
    SSF_TLSC_UT_CR(_utCrDupCert, SSF_TLS_ALERT_ILLEGAL_PARAMETER);
    SSF_TLSC_UT_CR(_utCrDupUnk, 0u);
    SSF_TLSC_UT_CR(_utCrKeyShare, SSF_TLS_ALERT_ILLEGAL_PARAMETER);
    SSF_TLSC_UT_CR(_utCrSni, SSF_TLS_ALERT_ILLEGAL_PARAMETER);
    SSF_TLSC_UT_CR(_utCrCookie, SSF_TLS_ALERT_ILLEGAL_PARAMETER);
    SSF_TLSC_UT_CR(_utCrGroups, SSF_TLS_ALERT_ILLEGAL_PARAMETER);
    SSF_TLSC_UT_CR(_utCrVersions, SSF_TLS_ALERT_ILLEGAL_PARAMETER);
    SSF_TLSC_UT_CR(_utCrPskModes, SSF_TLS_ALERT_ILLEGAL_PARAMETER);
    SSF_TLSC_UT_CR(_utCrRsl, SSF_TLS_ALERT_ILLEGAL_PARAMETER);
    SSF_TLSC_UT_CR(_utCrAlpn, SSF_TLS_ALERT_ILLEGAL_PARAMETER);
    SSF_TLSC_UT_CR(_utCrListOver, SSF_TLS_ALERT_DECODE_ERROR);
    SSF_TLSC_UT_CR(_utCrTrailing, SSF_TLS_ALERT_DECODE_ERROR);
    SSF_TLSC_UT_CR(_utCrExtOver, SSF_TLS_ALERT_DECODE_ERROR);
    SSF_TLSC_UT_CR(_utCrUnkOver, SSF_TLS_ALERT_DECODE_ERROR);
    SSF_TLSC_UT_CR(_utCrCtxOver, SSF_TLS_ALERT_DECODE_ERROR);
    SSF_TLSC_UT_CR(_utCrShort, SSF_TLS_ALERT_DECODE_ERROR);
    SSF_TLSC_UT_CR(_utCrHdrShort, SSF_TLS_ALERT_DECODE_ERROR);
}

/* --------------------------------------------------------------------------------------------- */
/* CertificateVerify parsing (RFC 8446 4.4.3, 4.2.3). Exactly sized bodies, as above.            */
/* --------------------------------------------------------------------------------------------- */
#define SSF_TLSC_UT_CV(body, ok, wantScheme, wantLen) do { \
    uint16_t _s = 0xffffu; \
    uint16_t _l = 0xffffu; \
    SSF_ASSERT(_SSFTLSCParseCertificateVerifyForTest((body), sizeof(body), &_s, &_l) == (ok)); \
    SSF_ASSERT((_s == (wantScheme)) && (_l == (wantLen))); } while (0)

static const uint8_t _utCvEcdsa256[] = { 0x04, 0x03, 0x00, 0x03, 0xaa, 0xbb, 0xcc };
static const uint8_t _utCvEcdsa384[] = { 0x05, 0x03, 0x00, 0x02, 0xaa, 0xbb };
static const uint8_t _utCvPss256[]   = { 0x08, 0x04, 0x00, 0x02, 0xaa, 0xbb };
static const uint8_t _utCvPss384[]   = { 0x08, 0x05, 0x00, 0x02, 0xaa, 0xbb };
static const uint8_t _utCvEd25519[]  = { 0x08, 0x07, 0x00, 0x02, 0xaa, 0xbb };
/* rsa_pkcs1_* is for certificate signatures only, never a handshake signature (4.2.3) */
static const uint8_t _utCvPkcs1256[] = { 0x04, 0x01, 0x00, 0x02, 0xaa, 0xbb };
static const uint8_t _utCvPkcs1384[] = { 0x05, 0x01, 0x00, 0x02, 0xaa, 0xbb };
static const uint8_t _utCvPkcs1Sha1[] = { 0x02, 0x01, 0x00, 0x02, 0xaa, 0xbb };
/* Schemes the ClientHello did not offer */
static const uint8_t _utCvPssPss[]   = { 0x08, 0x09, 0x00, 0x02, 0xaa, 0xbb };
static const uint8_t _utCvPss512[]   = { 0x08, 0x06, 0x00, 0x02, 0xaa, 0xbb };
static const uint8_t _utCvEcdsa521[] = { 0x06, 0x03, 0x00, 0x02, 0xaa, 0xbb };
/* Framing */
static const uint8_t _utCvTrailing[] = { 0x04, 0x03, 0x00, 0x02, 0xaa, 0xbb, 0xcc };
static const uint8_t _utCvSigOver[]  = { 0x04, 0x03, 0x00, 0x05, 0xaa, 0xbb };
static const uint8_t _utCvEmptySig[] = { 0x04, 0x03, 0x00, 0x00 };
static const uint8_t _utCvShort[]    = { 0x04, 0x03, 0x00 };

/* --------------------------------------------------------------------------------------------- */
/* CertificateVerify parser: scheme and signature framing.                                       */
/* --------------------------------------------------------------------------------------------- */
static void _SSFTLSCUTParseCertificateVerify(void)
{
    SSF_TLSC_UT_CV(_utCvEcdsa256, true, SSF_TLS_SIG_ECDSA_SECP256R1_SHA256, 3u);
    SSF_TLSC_UT_CV(_utCvEcdsa384, true, SSF_TLS_SIG_ECDSA_SECP384R1_SHA384, 2u);
    SSF_TLSC_UT_CV(_utCvPss256, true, SSF_TLS_SIG_RSA_PSS_RSAE_SHA256, 2u);
    SSF_TLSC_UT_CV(_utCvPss384, true, SSF_TLS_SIG_RSA_PSS_RSAE_SHA384, 2u);
    SSF_TLSC_UT_CV(_utCvEd25519, true, SSF_TLS_SIG_ED25519, 2u);
    SSF_TLSC_UT_CV(_utCvPkcs1256, false, 0u, 0u);
    SSF_TLSC_UT_CV(_utCvPkcs1384, false, 0u, 0u);
    SSF_TLSC_UT_CV(_utCvPkcs1Sha1, false, 0u, 0u);
    SSF_TLSC_UT_CV(_utCvPssPss, false, 0u, 0u);
    SSF_TLSC_UT_CV(_utCvPss512, false, 0u, 0u);
    SSF_TLSC_UT_CV(_utCvEcdsa521, false, 0u, 0u);
    SSF_TLSC_UT_CV(_utCvTrailing, false, 0u, 0u);
    SSF_TLSC_UT_CV(_utCvSigOver, false, 0u, 0u);
    SSF_TLSC_UT_CV(_utCvEmptySig, false, 0u, 0u);
    SSF_TLSC_UT_CV(_utCvShort, false, 0u, 0u);
}

/* --------------------------------------------------------------------------------------------- */
/* Polls until the ClientHello reaches the accepted peer or the wait elapses.                    */
/* --------------------------------------------------------------------------------------------- */
static SSFNetIOResult_t _SSFTLSCUTPollUntilClientHello(SSFTLSCUTFd_t l, SSFTLSCUTFd_t *peerOut)
{
    SSFNetTransport_t *t = &_utSession.transport;
    SSFPortTick_t end = (SSFPortGetTick64() + SSF_TLSC_UT_WAIT_TICKS);
    SSFNetIOResult_t r;

    SSF_REQUIRE(peerOut != NULL);

    do
    {
        r = t->pollOpen(t);
        if ((r != SSF_NET_IO_WANT_READ) && (r != SSF_NET_IO_WANT_WRITE)) return r;
        /* Connection waiting to be accepted? */
        if ((*peerOut == SSF_TLSC_UT_INVALID) && (_SSFTLSCUTReadable(l)))
        {
            /* Yes, accept it */
            *peerOut = accept(l, NULL, NULL);
        }
        if ((*peerOut != SSF_TLSC_UT_INVALID) && (_SSFTLSCUTReadable(*peerOut))) return r;
    } while (SSFPortGetTick64() < end);
    return r;
}

/* --------------------------------------------------------------------------------------------- */
/* ClientHello fields, for comparing ClientHello1 with ClientHello2 (RFC 8446 4.1.2).            */
/* --------------------------------------------------------------------------------------------- */
#define SSF_TLSC_UT_MAX_EXTS (16u)
typedef struct
{
    const uint8_t *random;           /* 32 bytes */
    const uint8_t *sid;
    uint8_t sidLen;
    const uint8_t *suites;           /* cipher_suites vector including its length */
    size_t suitesLen;
    const uint8_t *comp;             /* legacy_compression_methods including its length */
    size_t compLen;
    uint16_t extType[SSF_TLSC_UT_MAX_EXTS];
    const uint8_t *extData[SSF_TLSC_UT_MAX_EXTS];
    uint16_t extLen[SSF_TLSC_UT_MAX_EXTS];
    uint8_t extCount;
} SSFTLSCUTClientHello_t;

/* --------------------------------------------------------------------------------------------- */
/* Parses a ClientHello record, asserting it is well formed.                                     */
/* --------------------------------------------------------------------------------------------- */
static void _SSFTLSCUTParseClientHello(const uint8_t *rec, size_t recLen,
                                       SSFTLSCUTClientHello_t *ch)
{
    const uint8_t *b = &rec[9];                   /* Body: after record and handshake headers */
    size_t len;
    size_t p;
    size_t end;

    SSF_REQUIRE(rec != NULL);
    SSF_REQUIRE(recLen > 9u);
    SSF_REQUIRE(ch != NULL);

    SSF_ASSERT((rec[0] == SSF_TLS_CT_HANDSHAKE) && (rec[5] == SSF_TLS_HS_CLIENT_HELLO));
    len = (((size_t)rec[6] << 16) | ((size_t)rec[7] << 8) | rec[8]);
    SSF_ASSERT((5u + (((size_t)rec[3] << 8) | rec[4])) == recLen);
    SSF_ASSERT((9u + len) == recLen);
    memset(ch, 0, sizeof(*ch));
    SSF_ASSERT((b[0] == 0x03u) && (b[1] == 0x03u));
    ch->random = &b[2];
    ch->sidLen = b[34];
    ch->sid = &b[35];
    p = (35u + ch->sidLen);
    ch->suites = &b[p];
    ch->suitesLen = (2u + (((size_t)b[p] << 8) | b[p + 1u]));
    p += ch->suitesLen;
    ch->comp = &b[p];
    ch->compLen = (1u + b[p]);
    p += ch->compLen;
    end = (p + 2u + (((size_t)b[p] << 8) | b[p + 1u]));
    SSF_ASSERT(end == len);
    p += 2u;
    while (p < end)
    {
        SSF_ASSERT(ch->extCount < SSF_TLSC_UT_MAX_EXTS);
        ch->extType[ch->extCount] = (uint16_t)(((uint16_t)b[p] << 8) | b[p + 1u]);
        ch->extLen[ch->extCount] = (uint16_t)(((uint16_t)b[p + 2u] << 8) | b[p + 3u]);
        ch->extData[ch->extCount] = &b[p + 4u];
        p += (4u + ch->extLen[ch->extCount]);
        SSF_ASSERT(p <= end);
        ch->extCount++;
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Builds a plaintext HRR record for ch1 with suite, group (0: none) and a cookieLen-byte cookie */
/* --------------------------------------------------------------------------------------------- */
static size_t _SSFTLSCUTBuildHrrGroup(uint8_t *out, size_t outSize,
                                      const SSFTLSCUTClientHello_t *ch1, uint16_t suite,
                                      size_t cookieLen, uint16_t group)
{
    static const uint8_t hrrRandom[32] = {
        0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11, 0xBE, 0x1D, 0x8C, 0x02, 0x1E, 0x65, 0xB8,
        0x91, 0xC2, 0xA2, 0x11, 0x16, 0x7A, 0xBB, 0x8C, 0x5E, 0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8,
        0x33, 0x9C };
    size_t p = 9;
    size_t extStart;
    size_t i;

    SSF_REQUIRE(out != NULL);
    SSF_REQUIRE(ch1 != NULL);
    SSF_REQUIRE(outSize >= (9u + 2u + 32u + 1u + ch1->sidLen + 3u + 2u + 6u + 6u + 6u + cookieLen));

    out[p++] = 0x03; out[p++] = 0x03;
    memcpy(&out[p], hrrRandom, 32); p += 32;
    out[p++] = ch1->sidLen; memcpy(&out[p], ch1->sid, ch1->sidLen); p += ch1->sidLen;
    out[p++] = (uint8_t)(suite >> 8); out[p++] = (uint8_t)suite;          /* cipher_suite */
    out[p++] = 0x00;                                         /* legacy_compression_method */
    extStart = p; p += 2;
    out[p++] = 0x00; out[p++] = 0x2b; out[p++] = 0x00; out[p++] = 0x02;   /* supported_versions */
    out[p++] = 0x03; out[p++] = 0x04;
    if (group != 0u)
    {
        out[p++] = 0x00; out[p++] = 0x33; out[p++] = 0x00; out[p++] = 0x02;   /* key_share */
        out[p++] = (uint8_t)(group >> 8); out[p++] = (uint8_t)group;
    }
    if (cookieLen > 0u)
    {
        out[p++] = 0x00; out[p++] = 0x2c;                                  /* cookie */
        out[p++] = (uint8_t)((cookieLen + 2u) >> 8); out[p++] = (uint8_t)(cookieLen + 2u);
        out[p++] = (uint8_t)(cookieLen >> 8); out[p++] = (uint8_t)cookieLen;
        for (i = 0; i < cookieLen; i++) out[p++] = (uint8_t)(0xc0u + i);
    }
    out[extStart] = (uint8_t)((p - extStart - 2u) >> 8);
    out[extStart + 1u] = (uint8_t)(p - extStart - 2u);
    out[0] = SSF_TLS_CT_HANDSHAKE; out[1] = 0x03; out[2] = 0x03;
    out[3] = (uint8_t)((p - 5u) >> 8); out[4] = (uint8_t)(p - 5u);
    out[5] = SSF_TLS_HS_SERVER_HELLO;
    out[6] = (uint8_t)((p - 9u) >> 16);
    out[7] = (uint8_t)((p - 9u) >> 8);
    out[8] = (uint8_t)(p - 9u);
    return p;
}

/* --------------------------------------------------------------------------------------------- */
/* Builds a plaintext HRR record for ch1 with suite, secp256r1 and a cookieLen-byte cookie.      */
/* --------------------------------------------------------------------------------------------- */
static size_t _SSFTLSCUTBuildHrr(uint8_t *out, size_t outSize, const SSFTLSCUTClientHello_t *ch1,
                                 uint16_t suite, size_t cookieLen)
{
    return _SSFTLSCUTBuildHrrGroup(out, outSize, ch1, suite, cookieLen, SSF_TLS_GROUP_SECP256R1);
}

/* --------------------------------------------------------------------------------------------- */
/* Returns the index of extension type in ch, or -1.                                             */
/* --------------------------------------------------------------------------------------------- */
static int _SSFTLSCUTFindExt(const SSFTLSCUTClientHello_t *ch, uint16_t type)
{
    uint8_t i;

    SSF_REQUIRE(ch != NULL);

    for (i = 0; i < ch->extCount; i++) { if (ch->extType[i] == type) return (int)i; }
    return -1;
}

/* --------------------------------------------------------------------------------------------- */
/* Opens the session to l, reads ClientHello1 and the CCS, and returns the accepted peer.        */
/* --------------------------------------------------------------------------------------------- */
static SSFTLSCUTFd_t _SSFTLSCUTRunToClientHello(SSFTLSCUTFd_t l, uint16_t port, uint8_t *ch1Rec,
                                                size_t ch1RecSize, SSFTLSCUTClientHello_t *ch1)
{
    SSFNetTransport_t *t = &_utSession.transport;
    SSFTLSCUTFd_t peer = SSF_TLSC_UT_INVALID;
    size_t n;
    uint8_t ccs[16];

    SSF_REQUIRE(ch1Rec != NULL);
    SSF_REQUIRE(ch1 != NULL);

    SSF_ASSERT(t->open(t, "localhost", sizeof("localhost"), port));
    (void)_SSFTLSCUTPollUntilClientHello(l, &peer);

    SSF_ASSERT(peer != SSF_TLSC_UT_INVALID);
    n = _SSFTLSCUTRecvRecord(peer, ch1Rec, ch1RecSize);
    _SSFTLSCUTParseClientHello(ch1Rec, n, ch1);
    SSF_ASSERT(_SSFTLSCUTRecvRecord(peer, ccs, sizeof(ccs)) == 6u);      /* Compatibility CCS */
    return peer;
}

/* --------------------------------------------------------------------------------------------- */
/* Runs to ClientHello1 on l, answers with an HRR, and returns the accepted peer.                */
/* --------------------------------------------------------------------------------------------- */
static SSFTLSCUTFd_t _SSFTLSCUTSendHrr(SSFTLSCUTFd_t l, uint16_t port, uint8_t *ch1Rec,
                                       size_t ch1RecSize, SSFTLSCUTClientHello_t *ch1,
                                       uint16_t suite, size_t cookieLen, uint8_t *hrrRec,
                                       size_t hrrRecSize, size_t *hrrRecLenOut)
{
    SSFNetTransport_t *t = &_utSession.transport;
    SSFTLSCUTFd_t peer = SSF_TLSC_UT_INVALID;
    size_t n;
    uint8_t ccs[16];

    SSF_REQUIRE(ch1Rec != NULL);
    SSF_REQUIRE(ch1 != NULL);
    SSF_REQUIRE(hrrRec != NULL);
    SSF_REQUIRE(hrrRecLenOut != NULL);

    (void)t;
    (void)n;
    (void)ccs;
    peer = _SSFTLSCUTRunToClientHello(l, port, ch1Rec, ch1RecSize, ch1);
    *hrrRecLenOut = _SSFTLSCUTBuildHrr(hrrRec, hrrRecSize, ch1, suite, cookieLen);
    SSF_ASSERT(send(peer, (const char *)hrrRec, (int)*hrrRecLenOut, 0) == (int)*hrrRecLenOut);
    return peer;
}

/* --------------------------------------------------------------------------------------------- */
/* TLS-06: records every platform entropy draw, in order.                                        */
/* --------------------------------------------------------------------------------------------- */
static uint8_t _utEntropyLog[4096];
static size_t _utEntropyLogLen;
static size_t _utEntropyDrawLens[16];
static uint8_t _utEntropyDraws;
static bool _UTEntropyRecord(const uint8_t *buf, size_t len)
{
    SSF_REQUIRE(buf != NULL);

    if (_utEntropyDraws < (uint8_t)(sizeof(_utEntropyDrawLens) / sizeof(_utEntropyDrawLens[0])))
    { _utEntropyDrawLens[_utEntropyDraws] = len; }
    _utEntropyDraws++;
    if ((_utEntropyLogLen + len) <= sizeof(_utEntropyLog))
    {
        memcpy(&_utEntropyLog[_utEntropyLogLen], buf, len);
        _utEntropyLogLen += len;
    }
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* TLS-07: fails every platform entropy draw.                                                    */
/* --------------------------------------------------------------------------------------------- */
static bool _UTEntropyFail(const uint8_t *buf, size_t len)
{
    SSF_REQUIRE(buf != NULL);
    (void)len;
    return false;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if any 8-byte window of pat appears in the recorded entropy, else false.         */
/* --------------------------------------------------------------------------------------------- */
static bool _UTEntropyLogHas(const uint8_t *pat, size_t patLen)
{
    size_t i;
    size_t j;

    SSF_REQUIRE(pat != NULL);
    SSF_REQUIRE(patLen >= 8u);

    for (j = 0; (j + 8u) <= patLen; j++)
    {
        for (i = 0; (i + 8u) <= _utEntropyLogLen; i++)
        {
            if (memcmp(&_utEntropyLog[i], &pat[j], 8u) == 0) return true;
        }
    }
    return false;
}

/* --------------------------------------------------------------------------------------------- */
/* ClientHello2 is ClientHello1 with key_share replaced and the cookie added (RFC 8446 4.1.2).   */
/* --------------------------------------------------------------------------------------------- */
static void _SSFTLSCUTClientHelloRetry(SSFTLSCUTFd_t l, uint16_t port)
{
    SSFNetTransport_t *t = &_utSession.transport;
    static uint8_t ch1Rec[SSF_TLS_RECORD_HEADER_SIZE + SSF_TLSC_CH_SIZE];
    static uint8_t ch2Rec[SSF_TLS_RECORD_HEADER_SIZE + SSF_TLSC_CH_SIZE];
    static uint8_t hrrRec[SSF_TLSC_CH_SIZE + 256u];
    SSFTLSCUTClientHello_t ch1;
    SSFTLSCUTClientHello_t ch2;
    SSFTLSCUTFd_t peer;
    size_t hrrLen;
    size_t n;
    uint8_t i;
    uint8_t j;
    int ks;
    int ck;
    static const char *const alpnBoth[] = { "x-amzn-mqtt-ca", "mqtt" };

    /* The HRRs below are plaintext records of at least 110 bytes (cookie of 16) */
    if (!SSF_TLSC_UT_PLAIN_FITS(110u)) return;

    /* ---- Small cookie: ClientHello2 matches ClientHello1 field for field, ALPN included ---- */
    SSF_ASSERT(SSFTLSCSetALPN(&_utSession, alpnBoth, 2u));
    _utEntropyLogLen = 0;
    _utEntropyDraws = 0;
    _ssftlscEntropyTestHook = _UTEntropyRecord;
    peer = _SSFTLSCUTSendHrr(l, port, ch1Rec, sizeof(ch1Rec), &ch1,
                             SSF_TLS_CS_AES_128_GCM_SHA256, 16u, hrrRec, sizeof(hrrRec), &hrrLen);
    _ssftlscEntropyTestHook = NULL;
    /* TLS-06: the public random and session id come from a PRNG seeded by the first draw, */
    /* so no platform entropy is published; the X25519 private key is the next draw        */
    SSF_ASSERT(_utEntropyDraws >= 2u);
    SSF_ASSERT(_utEntropyDrawLens[0] == SSF_PRNG_ENTROPY_SIZE);
    SSF_ASSERT(_utEntropyDrawLens[1] == 32u);
    SSF_ASSERT(_UTEntropyLogHas(ch1.random, 32u) == false);
    SSF_ASSERT(ch1.sidLen == 32u);
    SSF_ASSERT(_UTEntropyLogHas(ch1.sid, 32u) == false);
    /* Suite preference: ChaCha20-Poly1305, AES-128-GCM, AES-256-GCM, AES-128-CCM */
    {
        static const uint8_t wantSuites[] = { 0x00, 0x08, 0x13, 0x03, 0x13, 0x01,
                                              0x13, 0x02, 0x13, 0x04 };

        SSF_ASSERT(ch1.suitesLen == sizeof(wantSuites));
        SSF_ASSERT(memcmp(ch1.suites, wantSuites, sizeof(wantSuites)) == 0);
    }
    /* record_size_limit (RFC 8449), always offered: TLSInnerPlaintext limit = receive size + 1 */
    {
        int rsl = _SSFTLSCUTFindExt(&ch1, 28u);
        uint16_t v;

        SSF_ASSERT(rsl >= 0);
        SSF_ASSERT(ch1.extLen[rsl] == 2u);
        v = (uint16_t)(((uint16_t)ch1.extData[rsl][0] << 8) | ch1.extData[rsl][1]);
        SSF_ASSERT(v == (uint16_t)(SSF_TLSC_CONFIG_MAX_RECV_RECORD + 1u));
    }
    /* ALPN (RFC 7301 3.1): ProtocolNameList of the configured names, in order */
    {
        static const uint8_t wantAlpn[] = { 0x00, 0x14, 0x0e, 'x', '-', 'a', 'm', 'z', 'n', '-',
                                            'm', 'q', 't', 't', '-', 'c', 'a',
                                            0x04, 'm', 'q', 't', 't' };
        int alpn = _SSFTLSCUTFindExt(&ch1, SSF_TLS_EXT_ALPN);

        SSF_ASSERT(alpn >= 0);
        SSF_ASSERT(ch1.extLen[alpn] == sizeof(wantAlpn));
        SSF_ASSERT(memcmp(ch1.extData[alpn], wantAlpn, sizeof(wantAlpn)) == 0);
    }
    /* Client reads the HRR and sends ClientHello2 */
    {
        SSFPortTick_t end = (SSFPortGetTick64() + SSF_TLSC_UT_WAIT_TICKS);

        n = 0;
        while ((n == 0u) && (SSFPortGetTick64() < end))
        {
            (void)t->pollOpen(t);
            if (_SSFTLSCUTReadable(peer)) n = _SSFTLSCUTRecvRecord(peer, ch2Rec, sizeof(ch2Rec));
        }
    }
    SSF_ASSERT(n > 0u);
    SSF_ASSERT((ch2Rec[1] == 0x03u) && (ch2Rec[2] == 0x03u));   /* R9-03: 0x0301 is ch1's alone */
    _SSFTLSCUTParseClientHello(ch2Rec, n, &ch2);
    SSF_ASSERT(memcmp(ch2.random, ch1.random, 32) == 0);                  /* Same random */
    SSF_ASSERT((ch2.sidLen == ch1.sidLen) && (memcmp(ch2.sid, ch1.sid, ch1.sidLen) == 0));
    SSF_ASSERT((ch2.suitesLen == ch1.suitesLen) &&
               (memcmp(ch2.suites, ch1.suites, ch1.suitesLen) == 0));
    SSF_ASSERT((ch2.compLen == ch1.compLen) && (memcmp(ch2.comp, ch1.comp, ch1.compLen) == 0));
    /* Every ClientHello1 extension but key_share is unchanged, in order, plus the echoed cookie */
    j = 0;
    for (i = 0; i < ch1.extCount; i++)
    {
        while ((j < ch2.extCount) && (ch2.extType[j] == 44u)) j++;
        SSF_ASSERT(j < ch2.extCount);
        SSF_ASSERT(ch2.extType[j] == ch1.extType[i]);
        if (ch1.extType[i] != SSF_TLS_EXT_KEY_SHARE)
        {
            SSF_ASSERT((ch2.extLen[j] == ch1.extLen[i]) &&
                       (memcmp(ch2.extData[j], ch1.extData[i], ch1.extLen[i]) == 0));
        }
        j++;
    }
    ks = _SSFTLSCUTFindExt(&ch2, SSF_TLS_EXT_KEY_SHARE);
    SSF_ASSERT(ks >= 0);                    /* One share, for the group the HRR selected */
    SSF_ASSERT(ch2.extLen[ks] == (2u + 4u + 65u));
    SSF_ASSERT((ch2.extData[ks][2] == 0x00u) && (ch2.extData[ks][3] == 0x17u));
    ck = _SSFTLSCUTFindExt(&ch2, 44u);
    SSF_ASSERT(ck >= 0);
    SSF_ASSERT(ch2.extLen[ck] == (2u + 16u));
    SSF_ASSERT(memcmp(ch2.extData[ck], &hrrRec[hrrLen - (2u + 16u)], 2u + 16u) == 0);
    SSF_ASSERT(ch2.extCount == (ch1.extCount + 1u));
    t->close(t);
    (void)SSF_TLSC_UT_CLOSE(peer);
    SSF_ASSERT(SSFTLSCSetALPN(&_utSession, NULL, 0u));

    /* ---- Cookie too large to echo: internal_error, never ClientHello2 without it ---- */
    /* (SSF_TLSC_CH_SIZE has room for the largest hybrid share; ClientHello2 here has none) */
    peer = _SSFTLSCUTSendHrr(l, port, ch1Rec, sizeof(ch1Rec), &ch1,
                             SSF_TLS_CS_AES_128_GCM_SHA256,
                             (900u + (SSF_TLSC_CH_SIZE - 768u - SSF_TLSC_MLDSA_CH_EXTRA)), hrrRec,
                             sizeof(hrrRec), &hrrLen);
    {
        SSFPortTick_t end = (SSFPortGetTick64() + SSF_TLSC_UT_WAIT_TICKS);
        SSFNetIOResult_t r = SSF_NET_IO_WANT_READ;

        while (((r == SSF_NET_IO_WANT_READ) || (r == SSF_NET_IO_WANT_WRITE)) &&
               (SSFPortGetTick64() < end))
        { r = t->pollOpen(t); }
        SSF_ASSERT(r == SSF_NET_IO_ERROR);
    }
    n = _SSFTLSCUTRecvRecord(peer, ch2Rec, sizeof(ch2Rec));
    SSF_ASSERT(n == 7u);                                  /* No ClientHello2: the alert */
    SSF_ASSERT((ch2Rec[0] == SSF_TLS_CT_ALERT) && (ch2Rec[5] == 2u) &&
               (ch2Rec[6] == SSF_TLS_ALERT_INTERNAL_ERROR));
    t->close(t);
    (void)SSF_TLSC_UT_CLOSE(peer);

    /* ---- Cookie making ClientHello2 exactly SSF_TLSC_CH_SIZE: one record; one more aborts ---- */
    {
        uint8_t k;

        for (k = 0; k < 2u; k++)
        {
            SSFPortTick_t end;
            SSFNetIOResult_t r = SSF_NET_IO_WANT_READ;
            size_t ch1Len;
            size_t cookieLen;

            peer = _SSFTLSCUTRunToClientHello(l, port, ch1Rec, sizeof(ch1Rec), &ch1);
            /* ClientHello1 - its key shares + a secp256r1 share (69) + cookie extension (6) */
            ch1Len = (((size_t)ch1Rec[3] << 8) | ch1Rec[4]);
            ks = _SSFTLSCUTFindExt(&ch1, SSF_TLS_EXT_KEY_SHARE);
            SSF_ASSERT(ks >= 0);
            cookieLen = (((SSF_TLSC_CH_SIZE + (ch1.extLen[ks] - 2u)) - (69u + 6u)) - ch1Len + k);
            hrrLen = _SSFTLSCUTBuildHrr(hrrRec, sizeof(hrrRec), &ch1, SSF_TLS_CS_AES_128_GCM_SHA256,
                                        cookieLen);
            if ((hrrLen - 5u) > SSF_TLSC_CONFIG_MAX_RECV_RECORD)
            {
                /* A receive size this small cannot take a HelloRetryRequest with such a cookie */
                t->close(t);
                (void)SSF_TLSC_UT_CLOSE(peer);
                continue;
            }
            SSF_ASSERT(send(peer, (const char *)hrrRec, (int)hrrLen, 0) == (int)hrrLen);
            end = (SSFPortGetTick64() + SSF_TLSC_UT_WAIT_TICKS);
            n = 0;
            while ((n == 0u) && (r != SSF_NET_IO_ERROR) && (SSFPortGetTick64() < end))
            {
                r = t->pollOpen(t);
                if (_SSFTLSCUTReadable(peer)) n = _SSFTLSCUTRecvRecord(peer, ch2Rec, sizeof(ch2Rec));
            }
            if (n == 0u) n = _SSFTLSCUTRecvRecord(peer, ch2Rec, sizeof(ch2Rec));
            /* Cookie fits exactly? */
            if (k == 0u)
            {
                /* Yes, ClientHello2 is one whole record */
                SSF_ASSERT(n == (5u + SSF_TLSC_CH_SIZE));
                _SSFTLSCUTParseClientHello(ch2Rec, n, &ch2);
                ck = _SSFTLSCUTFindExt(&ch2, 44u);
                SSF_ASSERT((ck >= 0) && (ch2.extLen[ck] == (2u + cookieLen)));
            }
            else
            {
                /* No, one byte over aborts with internal_error */
                SSF_ASSERT((n == 7u) && (ch2Rec[0] == SSF_TLS_CT_ALERT) &&
                           (ch2Rec[6] == SSF_TLS_ALERT_INTERNAL_ERROR));
            }
            t->close(t);
            (void)SSF_TLSC_UT_CLOSE(peer);
        }
    }

    /* ---- Every offered suite selected by an HRR gets ClientHello2, not an alert ---- */
    {
        static const uint16_t offered[] = { SSF_TLS_CS_AES_256_GCM_SHA384,
                                            SSF_TLS_CS_CHACHA20_POLY1305_SHA256,
                                            SSF_TLS_CS_AES_128_GCM_SHA256,
                                            SSF_TLS_CS_AES_128_CCM_SHA256 };
        size_t k;

        for (k = 0; k < (sizeof(offered) / sizeof(offered[0])); k++)
        {
            SSFPortTick_t end;

            peer = _SSFTLSCUTSendHrr(l, port, ch1Rec, sizeof(ch1Rec), &ch1, offered[k], 0u,
                                     hrrRec, sizeof(hrrRec), &hrrLen);
            end = (SSFPortGetTick64() + SSF_TLSC_UT_WAIT_TICKS);
            n = 0;
            while ((n == 0u) && (SSFPortGetTick64() < end))
            {
                (void)t->pollOpen(t);
                if (_SSFTLSCUTReadable(peer))
                { n = _SSFTLSCUTRecvRecord(peer, ch2Rec, sizeof(ch2Rec)); }
            }
            SSF_ASSERT(n > 9u);
            SSF_ASSERT((ch2Rec[0] == SSF_TLS_CT_HANDSHAKE) &&
                       (ch2Rec[5] == SSF_TLS_HS_CLIENT_HELLO));
            t->close(t);
            (void)SSF_TLSC_UT_CLOSE(peer);
        }
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Sends msg as plaintext handshake records of frag[i] bytes, optionally CCS after the first.    */
/* --------------------------------------------------------------------------------------------- */
static void _SSFTLSCUTSendFragments(SSFTLSCUTFd_t peer, const uint8_t *msg, size_t msgLen,
                                    const size_t *frag, size_t nFrag, bool ccsAfterFirst)
{
    static const uint8_t ccs[] = { 0x14, 0x03, 0x03, 0x00, 0x01, 0x01 };
    size_t pos = 0;
    size_t i = 0;

    SSF_REQUIRE(msg != NULL);
    SSF_REQUIRE(frag != NULL);
    SSF_REQUIRE(nFrag > 0u);

    while (pos < msgLen)
    {
        uint8_t hdr[5];
        size_t n = frag[((i < nFrag) ? i : (nFrag - 1u))];

        if (n > (msgLen - pos)) n = (msgLen - pos);
        hdr[0] = SSF_TLS_CT_HANDSHAKE; hdr[1] = 0x03; hdr[2] = 0x03;
        hdr[3] = (uint8_t)(n >> 8); hdr[4] = (uint8_t)n;
        SSF_ASSERT(send(peer, (const char *)hdr, (int)sizeof(hdr), 0) == (int)sizeof(hdr));
        SSF_ASSERT(send(peer, (const char *)&msg[pos], (int)n, 0) == (int)n);
        pos += n;
        /* CCS wanted after the first record? */
        if ((i == 0u) && (ccsAfterFirst))
        {
            /* Yes, send it */
            SSF_ASSERT(send(peer, (const char *)ccs, (int)sizeof(ccs), 0) == (int)sizeof(ccs));
        }
        i++;
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Polls until the peer has a record or the handshake ends; returns the record length.           */
/* --------------------------------------------------------------------------------------------- */
static size_t _SSFTLSCUTPollForRecord(SSFTLSCUTFd_t peer, uint8_t *out, size_t outSize,
                                      SSFNetIOResult_t *rOut)
{
    SSFNetTransport_t *t = &_utSession.transport;
    SSFPortTick_t end = (SSFPortGetTick64() + SSF_TLSC_UT_WAIT_TICKS);
    SSFNetIOResult_t r = SSF_NET_IO_WANT_READ;

    SSF_REQUIRE(out != NULL);
    SSF_REQUIRE(rOut != NULL);

    while (SSFPortGetTick64() < end)
    {
        if ((r == SSF_NET_IO_WANT_READ) || (r == SSF_NET_IO_WANT_WRITE)) r = t->pollOpen(t);
        if (_SSFTLSCUTReadable(peer)) break;
    }
    *rOut = r;
    return ((_SSFTLSCUTReadable(peer)) ? _SSFTLSCUTRecvRecord(peer, out, outSize) : 0u);

}

/* --------------------------------------------------------------------------------------------- */
/* Item 3: handshake messages may span records but not interleave or span a key change.          */
/* --------------------------------------------------------------------------------------------- */
static void _SSFTLSCUTFragmentedHandshake(SSFTLSCUTFd_t l, uint16_t port)
{
    SSFNetTransport_t *t = &_utSession.transport;
    static uint8_t ch1Rec[SSF_TLS_RECORD_HEADER_SIZE + SSF_TLSC_CH_SIZE];
    static uint8_t hrrRec[SSF_TLSC_CH_SIZE + 256u];
    static uint8_t rec[2048];
    SSFTLSCUTClientHello_t ch1;
    SSFTLSCUTFd_t peer;
    SSFNetIOResult_t r;
    size_t hrrLen;
    size_t n;

    /* An HRR without cookie is 88 bytes; the fourth case adds a Certificate header: 92 bytes */
    if (SSF_TLSC_UT_PLAIN_FITS(92u))
    {
        /* ---- Header split across records, then the rest: ClientHello2 follows ---- */
        {
            static const size_t frag[] = { 2u, 65535u };

            peer = _SSFTLSCUTRunToClientHello(l, port, ch1Rec, sizeof(ch1Rec), &ch1);
            hrrLen = _SSFTLSCUTBuildHrr(hrrRec, sizeof(hrrRec), &ch1,
                                        SSF_TLS_CS_AES_128_GCM_SHA256, 0u);
            _SSFTLSCUTSendFragments(peer, &hrrRec[5], hrrLen - 5u, frag, 2u, false);
            n = _SSFTLSCUTPollForRecord(peer, rec, sizeof(rec), &r);
            SSF_ASSERT((n > 9u) && (rec[0] == SSF_TLS_CT_HANDSHAKE) &&
                       (rec[5] == SSF_TLS_HS_CLIENT_HELLO));
            t->close(t);
            (void)SSF_TLSC_UT_CLOSE(peer);
        }

        /* ---- One byte per record: ClientHello2 follows ---- */
        {
            static const size_t frag[] = { 1u };

            peer = _SSFTLSCUTRunToClientHello(l, port, ch1Rec, sizeof(ch1Rec), &ch1);
            hrrLen = _SSFTLSCUTBuildHrr(hrrRec, sizeof(hrrRec), &ch1,
                                        SSF_TLS_CS_AES_128_GCM_SHA256, 0u);
            _SSFTLSCUTSendFragments(peer, &hrrRec[5], hrrLen - 5u, frag, 1u, false);
            n = _SSFTLSCUTPollForRecord(peer, rec, sizeof(rec), &r);
            SSF_ASSERT((n > 9u) && (rec[0] == SSF_TLS_CT_HANDSHAKE) &&
                       (rec[5] == SSF_TLS_HS_CLIENT_HELLO));
            t->close(t);
            (void)SSF_TLSC_UT_CLOSE(peer);
        }

        /* ---- A ChangeCipherSpec between fragments: unexpected_message ---- */
        {
            static const size_t frag[] = { 10u, 65535u };

            peer = _SSFTLSCUTRunToClientHello(l, port, ch1Rec, sizeof(ch1Rec), &ch1);
            hrrLen = _SSFTLSCUTBuildHrr(hrrRec, sizeof(hrrRec), &ch1,
                                        SSF_TLS_CS_AES_128_GCM_SHA256, 0u);
            _SSFTLSCUTSendFragments(peer, &hrrRec[5], hrrLen - 5u, frag, 2u, true);
            n = _SSFTLSCUTPollForRecord(peer, rec, sizeof(rec), &r);
            SSF_ASSERT(r == SSF_NET_IO_ERROR);
            SSF_ASSERT((n == 7u) && (rec[0] == SSF_TLS_CT_ALERT) &&
                       (rec[6] == SSF_TLS_ALERT_UNEXPECTED_MSG));
            t->close(t);
            (void)SSF_TLSC_UT_CLOSE(peer);
        }

        /* ---- More bytes after the HRR in its record (key change span): unexpected_message ---- */
        {
            static const size_t frag[] = { 65535u };
            static uint8_t msgs[1200];

            peer = _SSFTLSCUTRunToClientHello(l, port, ch1Rec, sizeof(ch1Rec), &ch1);
            hrrLen = _SSFTLSCUTBuildHrr(hrrRec, sizeof(hrrRec), &ch1,
                                        SSF_TLS_CS_AES_128_GCM_SHA256, 0u);
            memcpy(msgs, &hrrRec[5], hrrLen - 5u);
            msgs[hrrLen - 5u] = 0x0b; msgs[hrrLen - 4u] = 0x00;         /* An empty Certificate */
            msgs[hrrLen - 3u] = 0x00; msgs[hrrLen - 2u] = 0x00;
            _SSFTLSCUTSendFragments(peer, msgs, hrrLen - 1u, frag, 1u, false);
            n = _SSFTLSCUTPollForRecord(peer, rec, sizeof(rec), &r);
            SSF_ASSERT(r == SSF_NET_IO_ERROR);
            SSF_ASSERT((n == 7u) && (rec[0] == SSF_TLS_CT_ALERT) &&
                       (rec[6] == SSF_TLS_ALERT_UNEXPECTED_MSG));
            t->close(t);
            (void)SSF_TLSC_UT_CLOSE(peer);
        }
    }

    /* ---- A message longer than this build can hold: internal_error, from its header ---- */
    {
        static const size_t frag[] = { 64u };
        static uint8_t big[64];

        peer = _SSFTLSCUTRunToClientHello(l, port, ch1Rec, sizeof(ch1Rec), &ch1);
        memset(big, 0, sizeof(big));
        /* A ServerHello whose body alone is as large as hsBuf: header + body cannot fit. */
        big[0] = SSF_TLS_HS_SERVER_HELLO;
        big[1] = (uint8_t)(SSF_TLSC_HSBUF_SIZE >> 16);
        big[2] = (uint8_t)(SSF_TLSC_HSBUF_SIZE >> 8);
        big[3] = (uint8_t)(SSF_TLSC_HSBUF_SIZE & 0xFFu);
        _SSFTLSCUTSendFragments(peer, big, sizeof(big), frag, 1u, false);
        n = _SSFTLSCUTPollForRecord(peer, rec, sizeof(rec), &r);
        SSF_ASSERT(r == SSF_NET_IO_ERROR);
        SSF_ASSERT((n == 7u) && (rec[0] == SSF_TLS_CT_ALERT) &&
                   (rec[6] == SSF_TLS_ALERT_INTERNAL_ERROR));
        t->close(t);
        (void)SSF_TLSC_UT_CLOSE(peer);
    }

    /* ---- Plaintext record over 2^14 bytes is record_overflow (RFC 8446 5.1) ---- */
    {
        static uint8_t over[5u + 16385u];

        peer = _SSFTLSCUTRunToClientHello(l, port, ch1Rec, sizeof(ch1Rec), &ch1);
        memset(over, 0, sizeof(over));
        over[0] = SSF_TLS_CT_HANDSHAKE; over[1] = 0x03; over[2] = 0x03;
        over[3] = (uint8_t)(16385u >> 8); over[4] = (uint8_t)(16385u & 0xFFu);
        over[5] = SSF_TLS_HS_SERVER_HELLO;
        SSF_ASSERT(send(peer, (const char *)over, (int)sizeof(over), 0) == (int)sizeof(over));
        n = _SSFTLSCUTPollForRecord(peer, rec, sizeof(rec), &r);
        SSF_ASSERT(r == SSF_NET_IO_ERROR);
        SSF_ASSERT((n == 7u) && (rec[0] == SSF_TLS_CT_ALERT) &&
                   (rec[6] == SSF_TLS_ALERT_RECORD_OVERFLOW));
        t->close(t);
        (void)SSF_TLSC_UT_CLOSE(peer);
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Item 6: literal IP addresses are not host names and get no SNI (RFC 6066 3).                  */
/* --------------------------------------------------------------------------------------------- */
static void _SSFTLSCUTIPLiteral(void)
{
    SSF_ASSERT(_SSFTLSCIsIPLiteralForTest("127.0.0.1"));
    SSF_ASSERT(_SSFTLSCIsIPLiteralForTest("192.168.100.200"));
    SSF_ASSERT(_SSFTLSCIsIPLiteralForTest("::1"));
    SSF_ASSERT(_SSFTLSCIsIPLiteralForTest("2001:db8::8a2e:370:7334"));
    SSF_ASSERT(_SSFTLSCIsIPLiteralForTest("fe80::1%eth0"));
    SSF_ASSERT(_SSFTLSCIsIPLiteralForTest("::ffff:10.0.0.1"));
    SSF_ASSERT(_SSFTLSCIsIPLiteralForTest("[::1]") == false);     /* Not a literal address */
    SSF_ASSERT(_SSFTLSCIsIPLiteralForTest("localhost") == false);
    SSF_ASSERT(_SSFTLSCIsIPLiteralForTest("test.mosquitto.org") == false);
    SSF_ASSERT(_SSFTLSCIsIPLiteralForTest("1example.com") == false);
    SSF_ASSERT(_SSFTLSCIsIPLiteralForTest("10.0.0.1.example") == false);
    SSF_ASSERT(_SSFTLSCIsIPLiteralForTest("256.1.1.1") == false); /* Not IPv4: a name */
    SSF_ASSERT(_SSFTLSCIsIPLiteralForTest("1.2.3") == false);
    SSF_ASSERT(_SSFTLSCIsIPLiteralForTest("1.2.3.4.5") == false);
}

/* --------------------------------------------------------------------------------------------- */
/* Item 7: a CertificateVerify scheme must fit the leaf certificate's key (RFC 8446 4.2.3).      */
/* --------------------------------------------------------------------------------------------- */
/* --------------------------------------------------------------------------------------------- */
/* Saving the leaf key: a P-256 leaf and an RSA-8192 leaf too large for the space kept.          */
/* --------------------------------------------------------------------------------------------- */
static const uint8_t _utLeafP256Der[] = {
    0x30, 0x82, 0x01, 0x73, 0x30, 0x82, 0x01, 0x1a, 0xa0, 0x03, 0x02, 0x01, 0x02, 0x02, 0x14, 0x55,
    0xd9, 0x91, 0xbb, 0x37, 0x5c, 0x41, 0x89, 0xa8, 0xfc, 0xb6, 0x9d, 0x52, 0x47, 0x57, 0x8e, 0xd4,
    0x5d, 0x8c, 0xd2, 0x30, 0x0a, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02, 0x30,
    0x16, 0x31, 0x14, 0x30, 0x12, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0c, 0x0b, 0x73, 0x73, 0x66, 0x2d,
    0x74, 0x65, 0x73, 0x74, 0x2d, 0x63, 0x61, 0x30, 0x1e, 0x17, 0x0d, 0x32, 0x36, 0x31, 0x31, 0x32,
    0x33, 0x32, 0x32, 0x33, 0x35, 0x32, 0x35, 0x5a, 0x17, 0x0d, 0x32, 0x36, 0x31, 0x32, 0x32, 0x33,
    0x32, 0x32, 0x33, 0x35, 0x32, 0x35, 0x5a, 0x30, 0x14, 0x31, 0x12, 0x30, 0x10, 0x06, 0x03, 0x55,
    0x04, 0x03, 0x0c, 0x09, 0x6c, 0x6f, 0x63, 0x61, 0x6c, 0x68, 0x6f, 0x73, 0x74, 0x30, 0x59, 0x30,
    0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce,
    0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00, 0x04, 0xb6, 0x8d, 0xc9, 0x55, 0x8a, 0x59, 0x60, 0x97,
    0xa2, 0x26, 0x44, 0xd2, 0xca, 0x71, 0x4e, 0x5e, 0xa7, 0xfb, 0xc9, 0x1b, 0xf2, 0x4b, 0xd6, 0xd5,
    0x08, 0xe0, 0x25, 0xd5, 0xaf, 0xc6, 0x89, 0xd8, 0x36, 0xe9, 0x64, 0xf0, 0x3f, 0x52, 0x70, 0x66,
    0x9d, 0x34, 0xf4, 0x81, 0xd2, 0x89, 0x2b, 0xf2, 0x5f, 0x99, 0x40, 0xa9, 0x61, 0x9f, 0x2c, 0x84,
    0x0c, 0x34, 0x93, 0x34, 0xd8, 0x2b, 0xff, 0x9b, 0xa3, 0x48, 0x30, 0x46, 0x30, 0x14, 0x06, 0x03,
    0x55, 0x1d, 0x11, 0x04, 0x0d, 0x30, 0x0b, 0x82, 0x09, 0x6c, 0x6f, 0x63, 0x61, 0x6c, 0x68, 0x6f,
    0x73, 0x74, 0x30, 0x09, 0x06, 0x03, 0x55, 0x1d, 0x13, 0x04, 0x02, 0x30, 0x00, 0x30, 0x0e, 0x06,
    0x03, 0x55, 0x1d, 0x0f, 0x01, 0x01, 0xff, 0x04, 0x04, 0x03, 0x02, 0x07, 0x80, 0x30, 0x13, 0x06,
    0x03, 0x55, 0x1d, 0x25, 0x04, 0x0c, 0x30, 0x0a, 0x06, 0x08, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07,
    0x03, 0x01, 0x30, 0x0a, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02, 0x03, 0x47,
    0x00, 0x30, 0x44, 0x02, 0x20, 0x03, 0x9e, 0x8a, 0xe6, 0xf2, 0xfd, 0x9c, 0x1a, 0x88, 0xf0, 0x2a,
    0x09, 0x43, 0xa2, 0xe2, 0xc9, 0xf5, 0x7a, 0x30, 0xba, 0x4e, 0x25, 0xa6, 0x74, 0x53, 0xee, 0x7a,
    0x5b, 0xe2, 0x70, 0x80, 0x79, 0x02, 0x20, 0x2c, 0x6a, 0x61, 0x7a, 0x7f, 0x26, 0xff, 0xd8, 0x73,
    0x5b, 0x10, 0xc3, 0xa5, 0x0c, 0x46, 0x2a, 0xc4, 0xce, 0xe2, 0x25, 0xa5, 0x85, 0x04, 0xeb, 0xe9,
    0x60, 0x63, 0x58, 0x51, 0x86, 0x16, 0xe5
};

/* _utLeafP256Der with its SubjectPublicKeyInfo replaced by rsaEncryption and an empty         */
/* subjectPublicKey BIT STRING (03 01 00), lengths re-encoded; the signature is left as it was.  */
static const uint8_t _utLeafRsaEmptyDer[] = {
    0x30, 0x82, 0x01, 0x2b, 0x30, 0x81, 0xd3, 0xa0, 0x03, 0x02, 0x01, 0x02, 0x02, 0x14, 0x55, 0xd9,
    0x91, 0xbb, 0x37, 0x5c, 0x41, 0x89, 0xa8, 0xfc, 0xb6, 0x9d, 0x52, 0x47, 0x57, 0x8e, 0xd4, 0x5d,
    0x8c, 0xd2, 0x30, 0x0a, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02, 0x30, 0x16,
    0x31, 0x14, 0x30, 0x12, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0c, 0x0b, 0x73, 0x73, 0x66, 0x2d, 0x74,
    0x65, 0x73, 0x74, 0x2d, 0x63, 0x61, 0x30, 0x1e, 0x17, 0x0d, 0x32, 0x36, 0x31, 0x31, 0x32, 0x33,
    0x32, 0x32, 0x33, 0x35, 0x32, 0x35, 0x5a, 0x17, 0x0d, 0x32, 0x36, 0x31, 0x32, 0x32, 0x33, 0x32,
    0x32, 0x33, 0x35, 0x32, 0x35, 0x5a, 0x30, 0x14, 0x31, 0x12, 0x30, 0x10, 0x06, 0x03, 0x55, 0x04,
    0x03, 0x0c, 0x09, 0x6c, 0x6f, 0x63, 0x61, 0x6c, 0x68, 0x6f, 0x73, 0x74, 0x30, 0x12, 0x30, 0x0d,
    0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01, 0x05, 0x00, 0x03, 0x01, 0x00,
    0xa3, 0x48, 0x30, 0x46, 0x30, 0x14, 0x06, 0x03, 0x55, 0x1d, 0x11, 0x04, 0x0d, 0x30, 0x0b, 0x82,
    0x09, 0x6c, 0x6f, 0x63, 0x61, 0x6c, 0x68, 0x6f, 0x73, 0x74, 0x30, 0x09, 0x06, 0x03, 0x55, 0x1d,
    0x13, 0x04, 0x02, 0x30, 0x00, 0x30, 0x0e, 0x06, 0x03, 0x55, 0x1d, 0x0f, 0x01, 0x01, 0xff, 0x04,
    0x04, 0x03, 0x02, 0x07, 0x80, 0x30, 0x13, 0x06, 0x03, 0x55, 0x1d, 0x25, 0x04, 0x0c, 0x30, 0x0a,
    0x06, 0x08, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01, 0x30, 0x0a, 0x06, 0x08, 0x2a, 0x86,
    0x48, 0xce, 0x3d, 0x04, 0x03, 0x02, 0x03, 0x47, 0x00, 0x30, 0x44, 0x02, 0x20, 0x03, 0x9e, 0x8a,
    0xe6, 0xf2, 0xfd, 0x9c, 0x1a, 0x88, 0xf0, 0x2a, 0x09, 0x43, 0xa2, 0xe2, 0xc9, 0xf5, 0x7a, 0x30,
    0xba, 0x4e, 0x25, 0xa6, 0x74, 0x53, 0xee, 0x7a, 0x5b, 0xe2, 0x70, 0x80, 0x79, 0x02, 0x20, 0x2c,
    0x6a, 0x61, 0x7a, 0x7f, 0x26, 0xff, 0xd8, 0x73, 0x5b, 0x10, 0xc3, 0xa5, 0x0c, 0x46, 0x2a, 0xc4,
    0xce, 0xe2, 0x25, 0xa5, 0x85, 0x04, 0xeb, 0xe9, 0x60, 0x63, 0x58, 0x51, 0x86, 0x16, 0xe5
};

static const uint8_t _utLeafRsa8192Der[] = {
    0x30, 0x82, 0x08, 0xdc, 0x30, 0x82, 0x04, 0xc4, 0xa0, 0x03, 0x02, 0x01, 0x02, 0x02, 0x14, 0x26,
    0x1c, 0xee, 0x6f, 0xeb, 0x08, 0x90, 0x4d, 0xe0, 0x93, 0xab, 0x46, 0x17, 0xd2, 0xba, 0x57, 0xcc,
    0x34, 0xb0, 0x04, 0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b,
    0x05, 0x00, 0x30, 0x0e, 0x31, 0x0c, 0x30, 0x0a, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0c, 0x03, 0x62,
    0x69, 0x67, 0x30, 0x1e, 0x17, 0x0d, 0x32, 0x36, 0x31, 0x31, 0x32, 0x34, 0x31, 0x34, 0x32, 0x32,
    0x33, 0x35, 0x5a, 0x17, 0x0d, 0x33, 0x36, 0x31, 0x31, 0x32, 0x31, 0x31, 0x34, 0x32, 0x32, 0x33,
    0x35, 0x5a, 0x30, 0x0e, 0x31, 0x0c, 0x30, 0x0a, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0c, 0x03, 0x62,
    0x69, 0x67, 0x30, 0x82, 0x04, 0x22, 0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d,
    0x01, 0x01, 0x01, 0x05, 0x00, 0x03, 0x82, 0x04, 0x0f, 0x00, 0x30, 0x82, 0x04, 0x0a, 0x02, 0x82,
    0x04, 0x01, 0x00, 0x96, 0xf3, 0xeb, 0x71, 0xbc, 0x2f, 0xa3, 0x46, 0x6d, 0x6a, 0x72, 0x29, 0x54,
    0xca, 0xbe, 0xbc, 0xc5, 0x58, 0x1f, 0xbd, 0x0d, 0x4b, 0x72, 0x7d, 0x00, 0x0d, 0x32, 0xf1, 0x39,
    0x68, 0x56, 0x83, 0x63, 0xae, 0x72, 0x0d, 0xbe, 0xc8, 0xa9, 0x64, 0xe8, 0x7b, 0x09, 0xa1, 0x2a,
    0xbc, 0x0c, 0xf0, 0x60, 0x84, 0x23, 0x09, 0x4c, 0x12, 0xdc, 0xc8, 0x6a, 0x03, 0xdb, 0xdf, 0xe2,
    0xe7, 0x0e, 0xd9, 0xda, 0xce, 0x25, 0x05, 0x5c, 0xbc, 0x8c, 0xc8, 0x8f, 0x10, 0xf7, 0x5c, 0x32,
    0xcd, 0x83, 0xac, 0xa7, 0x85, 0xcd, 0xa3, 0x3a, 0xde, 0x8b, 0xa6, 0x3e, 0x8b, 0x4a, 0xe8, 0x34,
    0xdb, 0x69, 0xb1, 0x98, 0x41, 0xfe, 0xa0, 0x82, 0x04, 0x9b, 0xfc, 0x76, 0x81, 0x11, 0x24, 0x53,
    0xf2, 0xa4, 0x44, 0x6e, 0xdd, 0xfa, 0x9c, 0xb3, 0x8b, 0x56, 0x6d, 0xb5, 0xf9, 0x5d, 0x7f, 0xe0,
    0x2a, 0x5f, 0x5b, 0x46, 0x8f, 0x3f, 0x72, 0x67, 0xb6, 0x60, 0x56, 0xa1, 0x58, 0x40, 0xd7, 0x25,
    0xa4, 0xed, 0xed, 0x5a, 0x36, 0x51, 0xcd, 0x57, 0x15, 0xeb, 0xa5, 0x94, 0x5a, 0x6b, 0x22, 0xf9,
    0xd9, 0xce, 0x77, 0x8d, 0xe1, 0x24, 0x76, 0x88, 0xa8, 0xec, 0xfd, 0xb1, 0xc7, 0x6a, 0x8d, 0xf9,
    0xd3, 0x43, 0xd5, 0x78, 0xbb, 0x35, 0x53, 0x23, 0xf3, 0x7d, 0xb3, 0x61, 0xba, 0x1f, 0x9e, 0x89,
    0xdb, 0x1c, 0x36, 0x46, 0x87, 0x9a, 0xc0, 0x24, 0xb3, 0x48, 0xc4, 0x1c, 0x6a, 0x5b, 0x74, 0x46,
    0x47, 0xa0, 0x36, 0xa0, 0x5d, 0x12, 0xb4, 0xcd, 0xce, 0x03, 0x26, 0x5e, 0x6a, 0x0f, 0xa5, 0xdd,
    0xa3, 0x3a, 0x20, 0x79, 0xb2, 0xca, 0x39, 0x88, 0xf5, 0x0f, 0x04, 0x1c, 0x70, 0xd6, 0x6e, 0x4e,
    0x2c, 0x7d, 0xba, 0x20, 0x48, 0xfc, 0x7b, 0x61, 0x35, 0xbf, 0xa9, 0x12, 0xcf, 0xb1, 0x51, 0x33,
    0x18, 0x14, 0x8a, 0x0b, 0x2d, 0xe7, 0x2f, 0x56, 0xd0, 0x51, 0xff, 0x55, 0x4f, 0x42, 0x23, 0x6c,
    0xcb, 0xaf, 0x1d, 0xf7, 0xdc, 0x03, 0x6a, 0x13, 0x4d, 0x4c, 0xfa, 0x63, 0xd1, 0x64, 0xcc, 0x69,
    0x95, 0x37, 0x1e, 0x6d, 0x03, 0x6e, 0x76, 0xdb, 0xcd, 0xd6, 0xed, 0x2d, 0xce, 0xb8, 0xba, 0xa5,
    0xe3, 0x40, 0xf1, 0x8b, 0xea, 0x21, 0xf4, 0x12, 0x09, 0x69, 0x34, 0x02, 0x91, 0x44, 0xae, 0x16,
    0xbc, 0x4b, 0xf1, 0xdd, 0x85, 0xf9, 0xaf, 0x15, 0x3d, 0xc9, 0x23, 0xe5, 0x20, 0x45, 0x66, 0x9c,
    0x57, 0x03, 0xab, 0xd0, 0x9f, 0x04, 0x9b, 0xf6, 0x8f, 0x06, 0x44, 0x2d, 0x3e, 0x35, 0xde, 0x46,
    0xc2, 0x1b, 0x5c, 0xc1, 0xd1, 0x30, 0x68, 0x05, 0xf7, 0xb6, 0x8b, 0xcb, 0x2f, 0xf1, 0x17, 0x7b,
    0x2f, 0xe0, 0x7e, 0x80, 0xf2, 0x1d, 0x0e, 0x0c, 0x21, 0xaf, 0xff, 0xfe, 0xe0, 0x3e, 0x03, 0xb5,
    0xf5, 0x8a, 0x2f, 0x3f, 0x67, 0xfa, 0x28, 0x7b, 0x21, 0x61, 0xd0, 0x24, 0x7c, 0xd8, 0xa0, 0xe1,
    0x04, 0x77, 0x02, 0x8b, 0x4e, 0xce, 0xf4, 0x7f, 0x3d, 0xc3, 0x9a, 0xfc, 0x09, 0x64, 0x77, 0xdb,
    0x7a, 0x5c, 0xdf, 0x57, 0xa8, 0x7b, 0x94, 0x15, 0xb0, 0x5f, 0xe6, 0xee, 0x4f, 0x5b, 0xb7, 0x22,
    0x4c, 0xed, 0x05, 0x31, 0x47, 0xe6, 0xcd, 0x09, 0xd7, 0xfa, 0xcb, 0x5d, 0x11, 0x84, 0x72, 0xed,
    0x3c, 0x99, 0xef, 0x4b, 0x1b, 0x53, 0xdf, 0x0d, 0xbf, 0x30, 0xea, 0x8f, 0x36, 0xb9, 0x26, 0x10,
    0x58, 0xe9, 0xa4, 0x62, 0xe5, 0xa6, 0xab, 0x80, 0x46, 0xfb, 0xfa, 0x84, 0x59, 0xa5, 0x2d, 0x7f,
    0xca, 0xe9, 0x83, 0x80, 0xf9, 0x51, 0x57, 0xad, 0xc4, 0x0e, 0x56, 0xe4, 0x1e, 0xfc, 0xcc, 0x00,
    0x81, 0x39, 0x97, 0x0c, 0x8a, 0x51, 0x49, 0xfc, 0x26, 0xbc, 0xa6, 0x00, 0xf9, 0x71, 0xfb, 0x70,
    0x42, 0xd5, 0x39, 0x86, 0x03, 0xb1, 0xa3, 0xcd, 0x0a, 0x65, 0x4f, 0x1d, 0x43, 0x79, 0xc2, 0x5f,
    0xe1, 0xd6, 0xb8, 0x9d, 0xa1, 0x84, 0x63, 0xeb, 0xa3, 0xd4, 0xc1, 0x84, 0x2e, 0x78, 0x46, 0x63,
    0x8b, 0x9f, 0x63, 0xdd, 0x9f, 0x86, 0xd8, 0xfc, 0xb7, 0x0f, 0x59, 0x0b, 0x88, 0x64, 0x58, 0xd5,
    0xd2, 0x15, 0x5b, 0x58, 0xe1, 0x9f, 0xb3, 0xf7, 0x6f, 0xf1, 0x0c, 0x16, 0x76, 0x58, 0x77, 0x20,
    0xfa, 0x68, 0x88, 0xc4, 0x43, 0xfb, 0x3f, 0x20, 0x35, 0x9d, 0x34, 0x66, 0x42, 0xf4, 0xaa, 0x03,
    0xe9, 0x17, 0x19, 0x12, 0x61, 0x10, 0x7c, 0x1d, 0xd0, 0x39, 0x4c, 0xbe, 0xde, 0xd6, 0x45, 0xa1,
    0x63, 0x88, 0x9e, 0x42, 0x97, 0xa8, 0x10, 0x98, 0xcd, 0x54, 0xc9, 0x85, 0x1f, 0xb6, 0xab, 0xa9,
    0x07, 0x1e, 0x4a, 0x98, 0xc9, 0xe2, 0x93, 0xc1, 0x6c, 0x4a, 0x64, 0x79, 0x56, 0x6c, 0x98, 0x81,
    0xbc, 0xe4, 0x19, 0xf3, 0x62, 0xa1, 0xf1, 0xfc, 0x30, 0x16, 0x3c, 0x77, 0x21, 0xbb, 0xca, 0xd4,
    0xd4, 0x66, 0x7c, 0x31, 0x7d, 0x93, 0x61, 0xba, 0x7f, 0x94, 0xa1, 0xa3, 0x67, 0x27, 0xf0, 0x8f,
    0x34, 0xe6, 0x40, 0x00, 0x87, 0x84, 0xd0, 0x3f, 0x1e, 0xb5, 0xe9, 0xfd, 0x92, 0xa8, 0x0c, 0xfb,
    0x75, 0x55, 0x54, 0xd3, 0x35, 0x13, 0x37, 0xb3, 0x2f, 0xcf, 0x06, 0x06, 0xc4, 0xa3, 0x82, 0x2b,
    0x9c, 0x3e, 0x26, 0xab, 0x0e, 0xa4, 0xce, 0x1f, 0x2c, 0x7a, 0x2a, 0x39, 0x9d, 0x6e, 0xb4, 0xfe,
    0xe7, 0x59, 0x6b, 0xc8, 0x35, 0x47, 0x63, 0xb9, 0xa3, 0xf0, 0x81, 0x5e, 0x84, 0x29, 0xd5, 0xc9,
    0x82, 0x6d, 0x72, 0xae, 0xf4, 0xe4, 0x66, 0xf5, 0x85, 0xe7, 0x8c, 0xf9, 0xcd, 0x3f, 0x18, 0x0c,
    0xe8, 0xce, 0x1a, 0x96, 0x50, 0xad, 0x79, 0x55, 0x96, 0x47, 0x40, 0xc3, 0xbb, 0xbc, 0xa0, 0x06,
    0x12, 0x9e, 0xa5, 0x88, 0x45, 0x65, 0xb8, 0x9c, 0x97, 0xc4, 0x6e, 0xa5, 0x3c, 0x99, 0xb0, 0x92,
    0x03, 0x4b, 0x1e, 0x52, 0xa9, 0xb6, 0xd4, 0x31, 0x40, 0x86, 0x0b, 0x21, 0x04, 0xf5, 0x2b, 0x46,
    0xb5, 0x54, 0xd8, 0x44, 0x0e, 0x8d, 0x60, 0x5f, 0xc0, 0x05, 0x8a, 0xd0, 0xfc, 0xfc, 0x7a, 0x0a,
    0xeb, 0xcf, 0xc8, 0x3b, 0xec, 0x24, 0xc0, 0x1d, 0xf2, 0x6c, 0x42, 0x49, 0x99, 0x43, 0xe8, 0xbb,
    0x02, 0x82, 0xe6, 0x85, 0xc4, 0x1e, 0x60, 0x1b, 0xfa, 0x08, 0x6c, 0xea, 0x5a, 0x89, 0x6d, 0x11,
    0xfc, 0x27, 0x14, 0x52, 0xfa, 0xda, 0x30, 0x81, 0xc7, 0x22, 0xb6, 0x4a, 0x2c, 0x62, 0x78, 0xb0,
    0x37, 0x59, 0xcc, 0x1f, 0x20, 0xaf, 0x57, 0x2a, 0x72, 0xc9, 0xe7, 0xb9, 0xf2, 0x02, 0x45, 0x7c,
    0x07, 0x57, 0x7d, 0xf0, 0xb4, 0x3c, 0x26, 0xcb, 0xd7, 0xe1, 0x4c, 0xac, 0xf0, 0x9d, 0x7c, 0x03,
    0x47, 0x19, 0x45, 0x2c, 0x0e, 0xe5, 0x56, 0x09, 0xd8, 0x54, 0x51, 0x56, 0x10, 0x13, 0x7f, 0x47,
    0xfd, 0xfe, 0xf2, 0xd7, 0xf9, 0x29, 0x84, 0xbd, 0xe7, 0x35, 0xf8, 0x31, 0xfd, 0xdf, 0x66, 0x28,
    0x86, 0xa7, 0xee, 0x2b, 0x06, 0x84, 0xf8, 0x6d, 0x3d, 0xc5, 0xe9, 0xf4, 0xc1, 0x04, 0x46, 0x6d,
    0x7f, 0xbb, 0x22, 0x61, 0x28, 0xd8, 0xd0, 0x23, 0xd3, 0x85, 0xfe, 0xc6, 0x77, 0xa5, 0x9c, 0x2e,
    0x53, 0x76, 0xa0, 0x1c, 0xc6, 0x3a, 0x5f, 0xf5, 0x59, 0x01, 0xd8, 0x77, 0xd5, 0x86, 0xd2, 0xf2,
    0xa6, 0x45, 0xfb, 0xe0, 0x80, 0x00, 0x2f, 0xda, 0xbf, 0xc2, 0x32, 0x1f, 0x32, 0xd2, 0xea, 0x00,
    0xe4, 0x73, 0xe3, 0x8b, 0x64, 0x30, 0xd5, 0xeb, 0x30, 0xf6, 0x86, 0x86, 0x36, 0xb1, 0xdd, 0x37,
    0xae, 0x85, 0xb0, 0x80, 0x85, 0xb3, 0xd9, 0x53, 0x2c, 0x18, 0xe0, 0x59, 0xb3, 0x76, 0xba, 0x2e,
    0x7c, 0x03, 0x29, 0x02, 0x03, 0x01, 0x00, 0x01, 0xa3, 0x32, 0x30, 0x30, 0x30, 0x1d, 0x06, 0x03,
    0x55, 0x1d, 0x0e, 0x04, 0x16, 0x04, 0x14, 0xd8, 0x9c, 0x38, 0xc9, 0xa2, 0x35, 0x59, 0x18, 0x46,
    0xe5, 0xbc, 0xfb, 0x0f, 0xc9, 0x7a, 0x8b, 0xe2, 0xf7, 0x38, 0x1c, 0x30, 0x0f, 0x06, 0x03, 0x55,
    0x1d, 0x13, 0x01, 0x01, 0xff, 0x04, 0x05, 0x30, 0x03, 0x01, 0x01, 0xff, 0x30, 0x0d, 0x06, 0x09,
    0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b, 0x05, 0x00, 0x03, 0x82, 0x04, 0x01, 0x00,
    0x26, 0x51, 0x1c, 0x5c, 0x7b, 0x3f, 0xe8, 0x7f, 0x6a, 0xfe, 0x9e, 0xdc, 0xfa, 0xbc, 0x0e, 0x25,
    0x99, 0x42, 0x62, 0x18, 0xc0, 0x31, 0x47, 0x39, 0xc3, 0xe8, 0x0a, 0x54, 0x37, 0x18, 0x6b, 0xb9,
    0x42, 0xa3, 0x4a, 0xbf, 0x8a, 0x9b, 0x57, 0xa7, 0x5f, 0xb3, 0x62, 0xb1, 0x7d, 0x6f, 0x29, 0xa2,
    0x25, 0xb3, 0x20, 0x83, 0x36, 0x6d, 0x36, 0x5f, 0x3a, 0x2f, 0x14, 0x71, 0xf6, 0xeb, 0xe3, 0xb9,
    0x6a, 0xab, 0xd4, 0xac, 0xed, 0x0d, 0xba, 0x87, 0x5e, 0xaf, 0xac, 0x01, 0x68, 0xa1, 0xac, 0x26,
    0xb9, 0x82, 0xc8, 0x38, 0x58, 0xa7, 0xf3, 0xcc, 0x30, 0x7a, 0x85, 0x4f, 0xe5, 0x25, 0xea, 0x03,
    0x0b, 0x9c, 0xb8, 0xde, 0x9e, 0xd4, 0x95, 0xd8, 0xc9, 0xf6, 0x56, 0x69, 0xb4, 0x58, 0x79, 0xd4,
    0xd1, 0xc8, 0x88, 0xd0, 0xe1, 0x0a, 0x3e, 0x82, 0xd0, 0xbf, 0x7c, 0x07, 0x28, 0x60, 0x36, 0xad,
    0x3d, 0x6c, 0x4e, 0xf9, 0xb5, 0xa8, 0x4e, 0x81, 0x27, 0xb8, 0x7d, 0xe7, 0x7a, 0xef, 0x02, 0x50,
    0x57, 0xf0, 0x71, 0xc8, 0x09, 0x40, 0xb9, 0xf9, 0x67, 0xb7, 0x53, 0x0d, 0xd3, 0x3a, 0x5d, 0xd0,
    0xa5, 0x7b, 0x34, 0x30, 0x05, 0x1c, 0xdd, 0xe3, 0x87, 0x86, 0x82, 0x05, 0x89, 0x1a, 0x38, 0xbb,
    0x99, 0xaf, 0x4a, 0x1e, 0x60, 0x4e, 0x01, 0xbb, 0xc4, 0x95, 0xb0, 0xff, 0x78, 0xa0, 0xc9, 0x4a,
    0x16, 0x19, 0xbe, 0x4c, 0xe7, 0x5d, 0xff, 0xf3, 0x14, 0xe8, 0x4c, 0x9d, 0x2a, 0x99, 0x72, 0xe4,
    0x53, 0x0d, 0x06, 0xc2, 0x05, 0xab, 0x87, 0xcc, 0xd2, 0xa6, 0x44, 0xb1, 0xd4, 0x75, 0xa6, 0x10,
    0x97, 0xba, 0xbd, 0x47, 0xd5, 0x60, 0x3f, 0xf7, 0x52, 0xcd, 0x7e, 0x5a, 0x57, 0x2c, 0x00, 0xf4,
    0x35, 0x65, 0xa2, 0x78, 0x31, 0xaa, 0x82, 0x63, 0xd0, 0xc4, 0x5f, 0xac, 0x5a, 0x60, 0x47, 0x76,
    0x2c, 0xd8, 0x8e, 0x70, 0x1b, 0xbe, 0x4d, 0x83, 0xe5, 0xb4, 0x27, 0x50, 0x70, 0x7e, 0x01, 0xed,
    0x86, 0x5e, 0x7e, 0x16, 0x93, 0xc0, 0x95, 0x5d, 0x93, 0x53, 0xa4, 0x8a, 0xe7, 0x50, 0x4b, 0xd0,
    0xcc, 0x2a, 0x31, 0x54, 0xc5, 0x1a, 0x3f, 0x45, 0x30, 0x30, 0x8c, 0x96, 0xfa, 0x93, 0xbd, 0x4e,
    0xf0, 0xdb, 0xf4, 0x12, 0x0e, 0x61, 0x57, 0xe1, 0x51, 0xa0, 0x5f, 0x99, 0x51, 0x7d, 0xcf, 0x5d,
    0x4f, 0xa5, 0x8a, 0x98, 0xca, 0xa2, 0xd5, 0x2f, 0xe2, 0x23, 0x4c, 0xe1, 0x5b, 0x3e, 0x97, 0x43,
    0xd5, 0x74, 0x70, 0xe6, 0x28, 0x8f, 0xd8, 0xf5, 0x5a, 0x35, 0xeb, 0x45, 0x8e, 0xec, 0x9a, 0xa2,
    0xaf, 0x18, 0x7b, 0x26, 0xa0, 0xc7, 0x8e, 0x43, 0x49, 0xcd, 0x1f, 0x14, 0x12, 0x5b, 0x51, 0x62,
    0x41, 0x51, 0xed, 0x8f, 0x29, 0x45, 0xab, 0xc0, 0x1d, 0xdf, 0x08, 0xb9, 0x8f, 0x83, 0x71, 0x6f,
    0xa2, 0x5b, 0xf7, 0x70, 0x34, 0xf6, 0xfb, 0x1d, 0xbe, 0xde, 0x8b, 0xa6, 0x8f, 0xa3, 0x76, 0x90,
    0x5a, 0x79, 0xea, 0x03, 0x4f, 0x81, 0xe6, 0x60, 0x8b, 0xd9, 0xc0, 0xe9, 0xc1, 0x31, 0xdf, 0xe7,
    0xe7, 0xc3, 0x9d, 0x70, 0x1a, 0x9f, 0x81, 0xe5, 0x36, 0x54, 0xe9, 0x73, 0xcd, 0x20, 0x6c, 0x50,
    0xac, 0x8c, 0xd9, 0x39, 0xcc, 0x49, 0x99, 0x43, 0x90, 0xbd, 0xf8, 0x57, 0x28, 0xf1, 0x38, 0x83,
    0x34, 0xaa, 0x36, 0xa4, 0x95, 0x28, 0x49, 0xc6, 0x08, 0x09, 0xec, 0x97, 0xca, 0xa0, 0x30, 0xae,
    0x94, 0x7e, 0x04, 0x23, 0x4c, 0xf3, 0xfc, 0x48, 0xef, 0x0c, 0x9b, 0xa9, 0xec, 0x74, 0xf3, 0xb4,
    0x2b, 0x0e, 0x59, 0xc6, 0xfc, 0x9f, 0xb0, 0xe6, 0x43, 0x6d, 0xfa, 0xde, 0xb2, 0xb9, 0x51, 0xfa,
    0x77, 0xd5, 0x1a, 0x54, 0x18, 0x66, 0x37, 0x2b, 0x09, 0x84, 0xb3, 0x53, 0x5b, 0x67, 0x9e, 0x84,
    0x1a, 0xb6, 0xb7, 0x47, 0x86, 0xb8, 0x15, 0x8d, 0xb5, 0xe1, 0x7f, 0x15, 0x71, 0x58, 0x4a, 0x8e,
    0x1d, 0xf0, 0x0e, 0x39, 0x97, 0x76, 0xa5, 0xda, 0x5c, 0x3d, 0x85, 0x42, 0x71, 0x62, 0x0b, 0x7a,
    0x0e, 0x6f, 0xdc, 0xf2, 0x6d, 0xda, 0x49, 0x7d, 0x8a, 0xc4, 0xda, 0x4a, 0x78, 0x47, 0x7f, 0xdb,
    0xbe, 0x7d, 0x2d, 0x19, 0x2b, 0x87, 0x57, 0x3a, 0xf1, 0x20, 0x9f, 0x03, 0xd2, 0x86, 0x8e, 0x83,
    0x2d, 0x36, 0xf8, 0x52, 0xc6, 0x62, 0x56, 0xb1, 0xb3, 0xe8, 0xd9, 0x4b, 0x7c, 0xd2, 0x2a, 0x08,
    0x3e, 0xa3, 0xeb, 0x6b, 0xa2, 0xd9, 0x36, 0x79, 0x1e, 0x50, 0x23, 0x19, 0x8d, 0x9e, 0xde, 0x82,
    0xfb, 0xe9, 0xfb, 0x9e, 0xc4, 0xdc, 0xb1, 0x45, 0x63, 0x1c, 0xb8, 0x64, 0xc6, 0xae, 0x46, 0xc6,
    0xf4, 0xc1, 0xdf, 0x05, 0x1b, 0xe0, 0x61, 0xf0, 0x8d, 0xef, 0x51, 0x3f, 0xd8, 0x4e, 0x74, 0xb8,
    0xca, 0x56, 0x16, 0x15, 0x62, 0x59, 0x16, 0xc0, 0xc2, 0x9b, 0xe2, 0x42, 0x84, 0x85, 0x39, 0x7a,
    0xf0, 0xce, 0x7b, 0x4b, 0x9f, 0xaa, 0x8c, 0x3e, 0xae, 0x0e, 0x73, 0x94, 0xcc, 0x5e, 0xab, 0x60,
    0xb2, 0xd6, 0x8c, 0xa3, 0x6f, 0xf7, 0x70, 0x1c, 0x00, 0x1c, 0x6c, 0xf7, 0x0f, 0xde, 0xbf, 0x21,
    0xd8, 0xeb, 0x79, 0x89, 0x74, 0x90, 0x4c, 0xa5, 0x29, 0x8a, 0xa2, 0xb6, 0xe7, 0xbd, 0x86, 0xe7,
    0xd2, 0xfe, 0x2b, 0x6d, 0x54, 0x47, 0xbf, 0xf0, 0xf6, 0x5a, 0xd6, 0x8d, 0x3f, 0x70, 0xe1, 0x1b,
    0xa3, 0x58, 0xf2, 0x2c, 0xb7, 0x31, 0x2c, 0xb4, 0xeb, 0x73, 0xa0, 0x66, 0x7b, 0xff, 0x67, 0xb0,
    0x00, 0xb5, 0xf5, 0xf9, 0x8f, 0x61, 0xa1, 0xbe, 0xd5, 0xae, 0x67, 0x52, 0x3b, 0x21, 0xaf, 0x2c,
    0x02, 0x58, 0x00, 0xaf, 0x5c, 0xf8, 0xfd, 0xce, 0xf2, 0xf0, 0xcb, 0x2a, 0xdf, 0x2f, 0x49, 0xb5,
    0x0a, 0x39, 0x45, 0xf4, 0x7b, 0x52, 0x26, 0x9e, 0xbb, 0x56, 0x87, 0x79, 0x04, 0x1d, 0xdb, 0x73,
    0x2b, 0xa4, 0x98, 0x26, 0xda, 0xf3, 0x2e, 0x1a, 0xdf, 0xf3, 0xe2, 0xbb, 0x0d, 0xc1, 0x54, 0xf2,
    0xd2, 0x5a, 0x13, 0xaa, 0xd3, 0x93, 0xc4, 0x23, 0x91, 0xd9, 0x6c, 0xd0, 0x42, 0xb6, 0x5c, 0x49,
    0x3d, 0xe2, 0x36, 0x2d, 0xcc, 0x34, 0xac, 0x99, 0x4d, 0x00, 0xfd, 0x93, 0x01, 0xac, 0xc5, 0xbe,
    0x80, 0x90, 0xb2, 0x81, 0xf7, 0x94, 0x33, 0xed, 0x03, 0x57, 0xb4, 0xc2, 0x02, 0xdb, 0x07, 0xdb,
    0xc5, 0xdf, 0xce, 0xd0, 0x15, 0xea, 0x6e, 0x43, 0x71, 0xe1, 0x3f, 0xc4, 0xf8, 0x3e, 0xad, 0xdb,
    0xc8, 0x4b, 0x8a, 0xd3, 0xc3, 0xb7, 0xde, 0x8a, 0xb0, 0x0d, 0xf4, 0x6e, 0x48, 0xba, 0xe9, 0x59,
    0xfa, 0x88, 0x72, 0x9e, 0x1d, 0x6d, 0x1a, 0x9f, 0xb5, 0x0a, 0xf3, 0x9f, 0x1d, 0xb3, 0x7a, 0x72,
    0x34, 0x09, 0xd8, 0xc2, 0x04, 0x99, 0x35, 0x03, 0x06, 0xdb, 0xd9, 0x5d, 0xb8, 0xbe, 0x09, 0xbf,
    0xcc, 0x3d, 0x79, 0xd9, 0x35, 0x9b, 0xb4, 0xae, 0xef, 0xb1, 0x1a, 0xa7, 0x6e, 0xcc, 0x62, 0x90,
    0xc7, 0x38, 0xb3, 0x51, 0xb2, 0x5d, 0x37, 0xd7, 0x0e, 0xa2, 0x52, 0x39, 0x3c, 0xd9, 0x2c, 0xf4,
    0x65, 0x1d, 0x07, 0x8e, 0x5f, 0x8e, 0xe7, 0x84, 0xc8, 0x05, 0x4f, 0x19, 0x12, 0xf3, 0x41, 0x59,
    0x0a, 0xe3, 0x3e, 0xd5, 0x48, 0x64, 0x64, 0x4b, 0x62, 0x14, 0x18, 0x5b, 0x63, 0x81, 0x9d, 0x7b,
    0x4d, 0xa7, 0xe6, 0xa4, 0xa2, 0xee, 0x22, 0x59, 0xfc, 0x92, 0xa6, 0xa3, 0x83, 0xe9, 0x7e, 0xd7,
    0xea, 0x30, 0x8b, 0x00, 0xdb, 0xfa, 0x04, 0x4b, 0x99, 0x2f, 0x67, 0xa3, 0x92, 0xd4, 0x5b, 0x36,
    0x97, 0x7d, 0x85, 0x72, 0x7a, 0x6a, 0xf1, 0x2c, 0x99, 0x6f, 0x0a, 0xdc, 0xc2, 0x27, 0xa4, 0x18
};

/* --------------------------------------------------------------------------------------------- */
/* Leaf key saving: a P-256 leaf and an RSA-8192 leaf too large to keep.                         */
/* --------------------------------------------------------------------------------------------- */
static void _SSFTLSCUTSaveLeafKey(void)
{
    static uint8_t bad[sizeof(_utLeafP256Der)];

    /* P-256: the SubjectPublicKey bit string (65-byte uncompressed point) and its type */
    memset(&_utSession2, 0, sizeof(_utSession2));
    SSF_ASSERT(_SSFTLSCSaveLeafKeyForTest(&_utSession2, _utLeafP256Der,
                                          (uint32_t)sizeof(_utLeafP256Der)));
    SSF_ASSERT(_utSession2.leafKeyType == SSF_TLSREC_LEAF_KEY_P256);
    SSF_ASSERT(_utSession2.hsScratchLen == 65u);
    SSF_ASSERT(_utSession2.hsScratch.leafPubKey[0] == 0x04u);

    /* A key larger than hsScratch.leafPubKey is refused, not truncated; the scratch of an */
    /* X25519MLKEM768 or ML-DSA build holds an RSA-8192 key (1,038 bytes) whole              */
    memset(&_utSession2, 0, sizeof(_utSession2));
    SSF_ASSERT(_SSFTLSCSaveLeafKeyForTest(&_utSession2, _utLeafRsa8192Der,
                                          (uint32_t)sizeof(_utLeafRsa8192Der)) ==
               (sizeof(_utSession2.hsScratch.leafPubKey) >= 1038u));
    SSF_ASSERT((_utSession2.hsScratchLen == 0u) ||
               ((_utSession2.hsScratchLen > 768u) &&
                (_utSession2.hsScratchLen <= sizeof(_utSession2.hsScratch.leafPubKey))));

    /* An RSA leaf whose key is empty is refused: nothing could verify with it */
    memset(&_utSession2, 0, sizeof(_utSession2));
    SSF_ASSERT(_SSFTLSCSaveLeafKeyForTest(&_utSession2, _utLeafRsaEmptyDer,
                                          (uint32_t)sizeof(_utLeafRsaEmptyDer)) == false);
    SSF_ASSERT(_utSession2.hsScratchLen == 0u);

    /* Not a certificate: truncated, and with its outer tag damaged */
    memset(&_utSession2, 0, sizeof(_utSession2));
    SSF_ASSERT(_SSFTLSCSaveLeafKeyForTest(&_utSession2, _utLeafP256Der,
                                          (uint32_t)sizeof(_utLeafP256Der) - 1u) == false);
    memcpy(bad, _utLeafP256Der, sizeof(bad));
    bad[0] = 0x31u;
    SSF_ASSERT(_SSFTLSCSaveLeafKeyForTest(&_utSession2, bad, (uint32_t)sizeof(bad)) == false);
    SSF_ASSERT(_utSession2.hsScratchLen == 0u);
    memset(&_utSession2, 0, sizeof(_utSession2));
}

/* --------------------------------------------------------------------------------------------- */
/* Client certificate (RFC 8446 4.4.2 / 4.4.3): setting, scheme choice, message, signature.      */
/* --------------------------------------------------------------------------------------------- */

/* --------------------------------------------------------------------------------------------- */
/* Finds needle in hay; returns its offset or SIZE_MAX.                                          */
/* --------------------------------------------------------------------------------------------- */
static size_t _SSFTLSCUTFind(const uint8_t *hay, size_t hayLen, const uint8_t *needle, size_t n)
{
    size_t i;

    SSF_REQUIRE(hay != NULL);
    SSF_REQUIRE(needle != NULL);

    for (i = 0; (i + n) <= hayLen; i++) { if (memcmp(&hay[i], needle, n) == 0) return i; }
    return (size_t)-1;
}

/* --------------------------------------------------------------------------------------------- */
/* Sets a one-certificate chain.                                                                 */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFTLSCUTSetOne(SSFTLSCSession_t *s, const uint8_t *cert, size_t certLen,
                             const SSFPKey_t *key)
{
    static const uint8_t *chain[1];
    static uint32_t lens[1];

    SSF_REQUIRE(s != NULL);
    SSF_REQUIRE(cert != NULL);

    chain[0] = cert;
    lens[0] = (uint32_t)certLen;
    return SSFTLSCSetClientCert(s, chain, lens, 1u, key);
}

/* --------------------------------------------------------------------------------------------- */
/* Checks a CertificateVerify message signed by key over the client context and hash.            */
/* --------------------------------------------------------------------------------------------- */
static void _SSFTLSCUTCheckClientCV(const uint8_t *msg, size_t msgLen, uint16_t scheme,
                                    const uint8_t *th, size_t thLen, const uint8_t *leaf,
                                    size_t leafLen, const SSFPKey_t *key)
{
    uint8_t content[64 + 34 + 48];
    uint8_t h[48];
    size_t contentLen = (64u + 34u + thLen);
    const uint8_t *sig;
    size_t sigLen;
    int pass;

    SSF_REQUIRE(msg != NULL);
    SSF_REQUIRE(msgLen >= 8u);
    SSF_REQUIRE(th != NULL);
    SSF_REQUIRE(thLen <= 48u);
    SSF_REQUIRE(leaf != NULL);
    SSF_REQUIRE(key != NULL);

    SSF_ASSERT((msg[0] == 15u) && ((((size_t)msg[1] << 16) | ((size_t)msg[2] << 8) | msg[3]) ==
                                   (msgLen - 4u)));
    SSF_ASSERT((((uint16_t)msg[4] << 8) | msg[5]) == scheme);
    sigLen = (((size_t)msg[6] << 8) | msg[7]);
    SSF_ASSERT((8u + sigLen) == msgLen);
    sig = &msg[8];

    /* The signature verifies over the client context string, and not over the server one */
    for (pass = 0; pass < 2; pass++)
    {
        bool ok;

        memset(content, 0x20, 64);
        memcpy(&content[64], ((pass == 0) ? "TLS 1.3, client CertificateVerify" :
                                            "TLS 1.3, server CertificateVerify"), 33);
        content[97] = 0;
        memcpy(&content[98], th, thLen);
        /* Ed25519 signature? */
        if (scheme == SSF_TLS_SIG_ED25519)
        {
            /* Yes, verify over the content itself */
            ok = ((sigLen == SSF_ED25519_SIG_SIZE) &&
                  (SSFEd25519Verify(key->pub, content, contentLen, sig)));
        }
        /* ECDSA signature? */
        else if ((scheme == SSF_TLS_SIG_ECDSA_SECP256R1_SHA256) ||
                 (scheme == SSF_TLS_SIG_ECDSA_SECP384R1_SHA384))
        {
            bool p256 = (scheme == SSF_TLS_SIG_ECDSA_SECP256R1_SHA256);

            /* Yes, verify over the curve's hash of the content */
            if (p256) SSFSHA256(content, (uint32_t)contentLen, h, sizeof(h));
            else SSFSHA384(content, (uint32_t)contentLen, h, sizeof(h));
            ok = SSFECDSAVerify(((p256) ? SSF_EC_CURVE_P256 : SSF_EC_CURVE_P384), key->pub,
                                key->pubLen, h, ((p256) ? 32u : 48u), sig, sigLen);
        }
#if _UT_TLSC_HAS_PSS
        else
        {
            static SSFX509Cert_t c;
            bool s256 = (scheme == SSF_TLS_SIG_RSA_PSS_RSAE_SHA256);

            /* No, RSA-PSS with the leaf certificate's key */
            SSF_ASSERT(SSFX509Parse(leaf, (uint32_t)leafLen, &c));
            if (s256) SSFSHA256(content, (uint32_t)contentLen, h, sizeof(h));
            else SSFSHA384(content, (uint32_t)contentLen, h, sizeof(h));
            ok = SSFRSAVerifyPSS(c.pubKey, c.pubKeyLen,
                                 ((s256) ? SSF_RSA_HASH_SHA256 : SSF_RSA_HASH_SHA384), h,
                                 ((s256) ? 32u : 48u), ((s256) ? 32u : 48u), sig, sigLen);
        }
#else
        else
        {
            /* No, the client never signs PSS in this build */
            ok = false;
        }
#endif /* _UT_TLSC_HAS_PSS */
        SSF_ASSERT(ok == (pass == 0));
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Post-handshake messages (RFC 8446 4.6): NewSessionTicket, KeyUpdate, others rejected.         */
/* --------------------------------------------------------------------------------------------- */
#define SSF_TLSC_UT_NOKU (0xffu)

/* --------------------------------------------------------------------------------------------- */
/* Feeds one record's plaintext; checks the result, alert and KeyUpdate request.                 */
/* --------------------------------------------------------------------------------------------- */
static void _SSFTLSCUTPh(SSFTLSCSession_t *s, const uint8_t *rec, size_t len, bool wantOk,
                         uint8_t wantAlert, uint8_t wantKu)
{
    uint8_t alert = 0xeeu;
    uint8_t ku = 0xeeu;

    SSF_REQUIRE(s != NULL);
    SSF_REQUIRE(rec != NULL);

    SSF_ASSERT(_SSFTLSCPostHandshakeFeedForTest(s, rec, len, &alert, &ku) == wantOk);
    SSF_ASSERT(alert == wantAlert);
    if (wantOk) { SSF_ASSERT(ku == wantKu); }
}

/* --------------------------------------------------------------------------------------------- */
/* Post-handshake messages: NewSessionTicket, KeyUpdate, others, split records.                  */
/* --------------------------------------------------------------------------------------------- */
static void _SSFTLSCUTPostHandshake(void)
{
    /* NewSessionTicket: lifetime, age_add, nonce<0..255>, ticket<1..>, extensions<0..> */
    static const uint8_t nst[] = { 0x04, 0x00, 0x00, 0x10,
                                   0x00, 0x00, 0x1c, 0x20, 0x01, 0x02, 0x03, 0x04,
                                   0x01, 0xaa, 0x00, 0x02, 0xbb, 0xcc, 0x00, 0x00 };
    static const uint8_t ku0[] = { 0x18, 0x00, 0x00, 0x01, 0x00 };
    static const uint8_t ku1[] = { 0x18, 0x00, 0x00, 0x01, 0x01 };
    static const uint8_t kuBadVal[] = { 0x18, 0x00, 0x00, 0x01, 0x02 };
    static const uint8_t kuBadLen[] = { 0x18, 0x00, 0x00, 0x02, 0x00, 0x00 };
    static const uint8_t kuThenMore[] = { 0x18, 0x00, 0x00, 0x01, 0x00, 0x04 };
    static const uint8_t certReq[] = { 0x0d, 0x00, 0x00, 0x02, 0x00, 0x00 };
    static const uint8_t finished[] = { 0x14, 0x00, 0x00, 0x01, 0x00 };
    static const uint8_t unknownType[] = { 0x63, 0x00, 0x00, 0x01, 0x00 };
    static const uint8_t nstShort[] = { 0x04, 0x00, 0x00, 0x05, 0x00, 0x00, 0x00, 0x00, 0x00 };
    /* The smallest ticket: 4 + 4 + nonce<0> 1 + ticket<1> 2 + 1 + extensions<0> 2 = 14 bytes */
    static const uint8_t nstMin[] = { 0x04, 0x00, 0x00, 0x0e, 0x00, 0x00, 0x00, 0x3c,
                                      0x01, 0x02, 0x03, 0x04, 0x00, 0x00, 0x01, 0xaa, 0x00, 0x00 };
    /* 13 bytes: the ticket field empty */
    static const uint8_t nst13[] = { 0x04, 0x00, 0x00, 0x0d, 0x00, 0x00, 0x00, 0x3c,
                                     0x01, 0x02, 0x03, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00 };
    /* The largest body, 131337 bytes (4.6.1), and one more: only the header is fed */
    static const uint8_t nstMaxHdr[] = { 0x04, 0x02, 0x01, 0x09 };
    static const uint8_t nstOverHdr[] = { 0x04, 0x02, 0x01, 0x0a };
    static uint8_t both[sizeof(nst) + sizeof(ku0)];
    SSFTLSCSession_t *s = &_utSession2;
    size_t i;

#define SSF_TLSC_UT_PH_RESET() memset(s, 0, sizeof(*s))
    /* A ticket, whole and then one byte per record */
    SSF_TLSC_UT_PH_RESET();
    _SSFTLSCUTPh(s, nst, sizeof(nst), true, 0u, SSF_TLSC_UT_NOKU);
    for (i = 0; i < sizeof(nst); i++) _SSFTLSCUTPh(s, &nst[i], 1u, true, 0u, SSF_TLSC_UT_NOKU);
    SSF_ASSERT((s->rec.phHdrLen == 0u) && (s->rec.phRemain == 0u));        /* Between messages */
    /* A ticket's length bounds: the largest is taken, one more is decode_error (audit T22) */
    _SSFTLSCUTPh(s, nstMaxHdr, sizeof(nstMaxHdr), true, 0u, SSF_TLSC_UT_NOKU);
    SSF_ASSERT(s->rec.phRemain == 131337u);
    SSF_TLSC_UT_PH_RESET();
    _SSFTLSCUTPh(s, nstOverHdr, sizeof(nstOverHdr), false, SSF_TLS_ALERT_DECODE_ERROR, 0u);
    SSF_TLSC_UT_PH_RESET();
    /* KeyUpdate, each request value; after a ticket in the same record */
    _SSFTLSCUTPh(s, ku0, sizeof(ku0), true, 0u, 0u);
    _SSFTLSCUTPh(s, ku1, sizeof(ku1), true, 0u, 1u);
    memcpy(both, nst, sizeof(nst));
    memcpy(&both[sizeof(nst)], ku1, sizeof(ku1));
    _SSFTLSCUTPh(s, both, sizeof(both), true, 0u, 1u);
    /* A KeyUpdate whose header ends one record and body is the next */
    _SSFTLSCUTPh(s, ku1, 4u, true, 0u, SSF_TLSC_UT_NOKU);
    _SSFTLSCUTPh(s, &ku1[4], 1u, true, 0u, 1u);
    _SSFTLSCUTPh(s, ku0, 2u, true, 0u, SSF_TLSC_UT_NOKU);
    _SSFTLSCUTPh(s, &ku0[2], 3u, true, 0u, 0u);
    /* Refused */
    SSF_TLSC_UT_PH_RESET();
    _SSFTLSCUTPh(s, kuBadVal, sizeof(kuBadVal), false, SSF_TLS_ALERT_ILLEGAL_PARAMETER, 0u);
    SSF_TLSC_UT_PH_RESET();
    _SSFTLSCUTPh(s, kuBadLen, sizeof(kuBadLen), false, SSF_TLS_ALERT_DECODE_ERROR, 0u);
    SSF_TLSC_UT_PH_RESET();                 /* A key change must end its record (5.1) */
    _SSFTLSCUTPh(s, kuThenMore, sizeof(kuThenMore), false, SSF_TLS_ALERT_UNEXPECTED_MSG, 0u);
    SSF_TLSC_UT_PH_RESET();                 /* post_handshake_auth was never offered */
    _SSFTLSCUTPh(s, certReq, sizeof(certReq), false, SSF_TLS_ALERT_UNEXPECTED_MSG, 0u);
    SSF_TLSC_UT_PH_RESET();
    _SSFTLSCUTPh(s, finished, sizeof(finished), false, SSF_TLS_ALERT_UNEXPECTED_MSG, 0u);
    SSF_TLSC_UT_PH_RESET();
    _SSFTLSCUTPh(s, unknownType, sizeof(unknownType), false, SSF_TLS_ALERT_UNEXPECTED_MSG, 0u);
    SSF_TLSC_UT_PH_RESET();
    _SSFTLSCUTPh(s, nstShort, sizeof(nstShort), false, SSF_TLS_ALERT_DECODE_ERROR, 0u);
    SSF_TLSC_UT_PH_RESET();
    _SSFTLSCUTPh(s, nstMin, sizeof(nstMin), true, 0u, SSF_TLSC_UT_NOKU);
    _SSFTLSCUTPh(s, nst13, sizeof(nst13), false, SSF_TLS_ALERT_DECODE_ERROR, 0u);
    /* Records of another type may not come between the pieces of a handshake message (5.1) */
    SSF_TLSC_UT_PH_RESET();
    SSF_ASSERT(_SSFTLSCRecordTypeAllowedForTest(s, SSF_TLS_CT_APPLICATION));
    _SSFTLSCUTPh(s, nst, 2u, true, 0u, SSF_TLSC_UT_NOKU);              /* Inside the header */
    SSF_ASSERT(!_SSFTLSCRecordTypeAllowedForTest(s, SSF_TLS_CT_APPLICATION));
    SSF_ASSERT(_SSFTLSCRecordTypeAllowedForTest(s, SSF_TLS_CT_HANDSHAKE));
    _SSFTLSCUTPh(s, &nst[2], 8u, true, 0u, SSF_TLSC_UT_NOKU);          /* Inside the body */
    SSF_ASSERT(!_SSFTLSCRecordTypeAllowedForTest(s, SSF_TLS_CT_APPLICATION));
    _SSFTLSCUTPh(s, &nst[10], sizeof(nst) - 10u, true, 0u, SSF_TLSC_UT_NOKU);
    SSF_ASSERT(_SSFTLSCRecordTypeAllowedForTest(s, SSF_TLS_CT_APPLICATION));   /* Complete */
    _SSFTLSCUTPh(s, ku1, 4u, true, 0u, SSF_TLSC_UT_NOKU);               /* KeyUpdate header */
    SSF_ASSERT(!_SSFTLSCRecordTypeAllowedForTest(s, SSF_TLS_CT_APPLICATION));
    _SSFTLSCUTPh(s, &ku1[4], 1u, true, 0u, 1u);
    SSF_ASSERT(_SSFTLSCRecordTypeAllowedForTest(s, SSF_TLS_CT_APPLICATION));
    SSF_TLSC_UT_PH_RESET();                 /* A refused type is refused from its header alone */
    _SSFTLSCUTPh(s, certReq, 4u, false, SSF_TLS_ALERT_UNEXPECTED_MSG, 0u);
#undef SSF_TLSC_UT_PH_RESET

    /* "traffic upd" (RFC 8446 7.2): expected values computed independently (Python hmac) */
    {
        static const uint8_t n1[32] = {
            0x2c, 0xec, 0xd0, 0xa1, 0x75, 0x06, 0xef, 0x5f, 0xa7, 0x3e, 0xdc, 0x06, 0x2d, 0x6e,
            0x7b, 0x53, 0x97, 0xcf, 0x07, 0x4e, 0xc1, 0xb4, 0xd8, 0xf9, 0x9a, 0x12, 0x07, 0x72,
            0x93, 0x2f, 0x0b, 0x45 };
        static const uint8_t n2[32] = {
            0x2d, 0x3f, 0xb1, 0xfe, 0x26, 0x7c, 0x2e, 0x01, 0x26, 0x35, 0x1c, 0xc1, 0x69, 0xaf,
            0xb7, 0xca, 0x25, 0xc0, 0xd8, 0x86, 0x71, 0x67, 0xc5, 0x5c, 0x55, 0x33, 0xe3, 0x71,
            0x55, 0x58, 0xa6, 0xb9 };
        static const uint8_t m1[48] = {
            0x40, 0x13, 0x31, 0xb6, 0x3e, 0x9d, 0x59, 0xf2, 0x02, 0xe8, 0xf0, 0x41, 0x04, 0x2d,
            0x95, 0x16, 0xf4, 0xcd, 0x7f, 0xa2, 0xe2, 0xee, 0x14, 0x63, 0x1d, 0x3b, 0x49, 0xfc,
            0x34, 0x0d, 0x7a, 0xf3, 0x7f, 0xc2, 0xc0, 0xc9, 0xf2, 0x52, 0xd8, 0x03, 0x6f, 0x81,
            0xec, 0x5b, 0x85, 0xcb, 0xe5, 0xdb };
        uint8_t secret[48];

        memset(s, 0, sizeof(*s));
        s->rec.hash = SSF_HMAC_HASH_SHA256;
        s->rec.hashLen = 32u;
        for (i = 0; i < 32u; i++) secret[i] = (uint8_t)i;
        _SSFTLSCNextTrafficSecretForTest(s, secret);
        SSF_ASSERT(memcmp(secret, n1, 32u) == 0);
        _SSFTLSCNextTrafficSecretForTest(s, secret);              /* Generation 2 */
        SSF_ASSERT(memcmp(secret, n2, 32u) == 0);
        s->rec.hash = SSF_HMAC_HASH_SHA384;
        s->rec.hashLen = 48u;
        for (i = 0; i < 48u; i++) secret[i] = (uint8_t)i;
        _SSFTLSCNextTrafficSecretForTest(s, secret);
        SSF_ASSERT(memcmp(secret, m1, 48u) == 0);
        memset(s, 0, sizeof(*s));
    }
}

/* --------------------------------------------------------------------------------------------- */
/* recv() / send() after the handshake over a fake inner transport, with KeyUpdate.              */
/* --------------------------------------------------------------------------------------------- */
/* Room for a ServerHello and a 2^14 + 18 byte record, or the longest ML-DSA trace */
static uint8_t _utFakeIn[16640u + 12000u + SSF_TLSC_CONFIG_MAX_HANDSHAKE_MSG];
static size_t _utFakeInLen;
static size_t _utFakeInPos;
static char _utFakeOpenHost[SSF_TLSC_MAX_HOST_SIZE + 1u];
static uint8_t _utFakeOut[20000];             /* Room for an ML-DSA client flight */
static size_t _utFakeOutLen;

/* When set: open() refuses, pollOpen() fails to connect, send() fails */
static bool _utFakeOpenFail;
static bool _utFakeConnectFail;
static bool _utFakeSendFail;

/* --------------------------------------------------------------------------------------------- */
/* Fake inner open(): succeeds unless _utFakeOpenFail.                                           */
/* --------------------------------------------------------------------------------------------- */
static bool _UTFakeOpen(SSFNetTransport_t *t, SSFCStrIn_t hStr, size_t hStrSize, uint16_t p)
{
    SSF_REQUIRE(t != NULL);
    SSF_REQUIRE(hStr != NULL);

    /* The host the connection is made to, as given */
    SSF_ASSERT(SSFStrCpy(_utFakeOpenHost, sizeof(_utFakeOpenHost), NULL, hStr, hStrSize));
    (void)p;
    return (_utFakeOpenFail == false);
}

/* --------------------------------------------------------------------------------------------- */
/* Fake inner pollOpen(): connected unless _utFakeConnectFail.                                   */
/* --------------------------------------------------------------------------------------------- */
static SSFNetIOResult_t _UTFakePollOpen(SSFNetTransport_t *t)
{
    SSF_REQUIRE(t != NULL);

    return _utFakeConnectFail ? SSF_NET_IO_ERROR : SSF_NET_IO_SUCCESS;
}

/* When set, send() takes at most this many bytes, and every other call wants to write again */
static size_t _utFakeSendCap;
static bool _utFakeSendStall;

/* --------------------------------------------------------------------------------------------- */
/* Fake inner send(): appends to _utFakeOut, optionally short and stalling.                      */
/* --------------------------------------------------------------------------------------------- */
static SSFNetIOResult_t _UTFakeSend(SSFNetTransport_t *t, const uint8_t *b, size_t n, size_t *sent)
{
    SSF_REQUIRE(t != NULL);
    SSF_REQUIRE(b != NULL);
    SSF_REQUIRE(sent != NULL);

    *sent = 0;
    if (_utFakeSendFail) return SSF_NET_IO_ERROR;
    /* Short, stalling writes? */
    if (_utFakeSendCap != 0u)
    {
        /* Yes, alternate stalls and capped writes */
        _utFakeSendStall = !_utFakeSendStall;
        if (_utFakeSendStall) return SSF_NET_IO_WANT_WRITE;
        if (n > _utFakeSendCap) n = _utFakeSendCap;
    }
    SSF_ASSERT((_utFakeOutLen + n) <= sizeof(_utFakeOut));
    memcpy(&_utFakeOut[_utFakeOutLen], b, n);
    _utFakeOutLen += n;
    *sent = n;
    return SSF_NET_IO_SUCCESS;
}

/* When set, recv() reports the peer closed once the queued bytes are read */
static bool _utFakeRecvClosed;
/* When set, recv() gives at most this many bytes, and every other call has nothing to read */
static size_t _utFakeRecvCap;
static bool _utFakeRecvStall;

/* --------------------------------------------------------------------------------------------- */
/* Fake inner recv(): reads from _utFakeIn, optionally short and stalling.                       */
/* --------------------------------------------------------------------------------------------- */
static SSFNetIOResult_t _UTFakeRecv(SSFNetTransport_t *t, uint8_t *b, size_t n, size_t *got)
{
    SSF_REQUIRE(t != NULL);
    SSF_REQUIRE(b != NULL);
    SSF_REQUIRE(got != NULL);

    *got = 0;
    /* Drained: the peer closed (an incomplete close for TLS), or nothing yet */
    if (_utFakeInPos >= _utFakeInLen)
    {
        return _utFakeRecvClosed ? SSF_NET_IO_CLOSED : SSF_NET_IO_WANT_READ;
    }
    /* Short, stalling reads? */
    if (_utFakeRecvCap != 0u)
    {
        /* Yes, alternate stalls and capped reads */
        _utFakeRecvStall = !_utFakeRecvStall;
        if (_utFakeRecvStall) return SSF_NET_IO_WANT_READ;
        if (n > _utFakeRecvCap) n = _utFakeRecvCap;
    }
    if (n > (_utFakeInLen - _utFakeInPos)) n = (_utFakeInLen - _utFakeInPos);
    memcpy(b, &_utFakeIn[_utFakeInPos], n);
    _utFakeInPos += n;
    *got = n;
    return SSF_NET_IO_SUCCESS;
}

/* --------------------------------------------------------------------------------------------- */
/* Fake inner shutdown(): always succeeds.                                                       */
/* --------------------------------------------------------------------------------------------- */
static SSFNetIOResult_t _UTFakeShutdown(SSFNetTransport_t *t)
{
    SSF_REQUIRE(t != NULL);

    return SSF_NET_IO_SUCCESS;
}

/* --------------------------------------------------------------------------------------------- */
/* Fake inner close(): does nothing.                                                             */
/* --------------------------------------------------------------------------------------------- */
static void _UTFakeClose(SSFNetTransport_t *t)
{
    SSF_REQUIRE(t != NULL);
}

static SSFNetTransport_t _utFake = { _UTFakeOpen, _UTFakePollOpen, _UTFakeSend, _UTFakeRecv,
                                     _UTFakeShutdown, _UTFakeClose };

/* The test's view of the server: both send states and both secrets, one generation at a time */
static SSFTLSRecordState_t _utSrvSend;
static SSFTLSRecordState_t _utSrvRecv;
static uint8_t _utSrvSecret[32];
static uint8_t _utCliSecret[32];

/* --------------------------------------------------------------------------------------------- */
/* Initializes record state st from a SHA-256 traffic secret.                                    */
/* --------------------------------------------------------------------------------------------- */
static void _UTStateFrom(SSFTLSRecordState_t *st, const uint8_t *secret)
{
    uint8_t key[16];
    uint8_t iv[SSF_TLS_IV_SIZE];

    SSF_REQUIRE(st != NULL);
    SSF_REQUIRE(secret != NULL);

    SSFTLSDeriveTrafficKeys(SSF_HMAC_HASH_SHA256, secret, 32u, key, sizeof(key), iv, sizeof(iv));
    SSFTLSRecordStateInit(st, SSF_TLS_CS_AES_128_GCM_SHA256, key, sizeof(key), iv, sizeof(iv));
}

/* --------------------------------------------------------------------------------------------- */
/* A connected session (TLS_AES_128_GCM_SHA256) over the fake transport, generation 0 keys.      */
/* --------------------------------------------------------------------------------------------- */
static void _UTAppSession(SSFTLSCSession_t *s)
{
    uint8_t key[16];
    uint8_t iv[SSF_TLS_IV_SIZE];

    SSF_REQUIRE(s != NULL);

    memset(_utSrvSecret, 0x11, sizeof(_utSrvSecret));
    memset(_utCliSecret, 0x22, sizeof(_utCliSecret));
    SSFTLSCInit(s, &_utFake, NULL);
    s->rec.cipherSuite = SSF_TLS_CS_AES_128_GCM_SHA256;
    s->rec.hash = SSF_HMAC_HASH_SHA256;
    s->rec.hashLen = 32u;
    s->rec.keyLen = 16u;
    memcpy(s->rec.serverAppTrafficSecret, _utSrvSecret, 32u);
    memcpy(s->rec.clientAppTrafficSecret, _utCliSecret, 32u);
    SSFTLSDeriveTrafficKeys(s->rec.hash, _utSrvSecret, 32u, key, sizeof(key), iv, sizeof(iv));
    SSFTLSRecordStateInit(&s->rec.recvState, s->rec.cipherSuite, key, sizeof(key), iv, sizeof(iv));
    SSFTLSDeriveTrafficKeys(s->rec.hash, _utCliSecret, 32u, key, sizeof(key), iv, sizeof(iv));
    SSFTLSRecordStateInit(&s->rec.sendState, s->rec.cipherSuite, key, sizeof(key), iv, sizeof(iv));
    s->rec.recvStateInited = true;
    s->rec.sendStateInited = true;
    s->rec.recvEncrypted = true;
    s->rec.sendEncrypted = true;
    s->rec.connected = true;
    s->rec.innerOpen = true;
    s->hsState = SSF_TLSC_HS_COMPLETE;
    memset(&_utSrvSend, 0, sizeof(_utSrvSend));          /* Test keys only: start them fresh */
    memset(&_utSrvRecv, 0, sizeof(_utSrvRecv));
    _UTStateFrom(&_utSrvSend, _utSrvSecret);
    _UTStateFrom(&_utSrvRecv, _utCliSecret);
    _utFakeInLen = 0;
    _utFakeInPos = 0;
    _utFakeOutLen = 0;
    _utFakeRecvClosed = false;
}

/* --------------------------------------------------------------------------------------------- */
/* Queues one server record.                                                                     */
/* --------------------------------------------------------------------------------------------- */
static void _UTSrvRecord(uint8_t ct, const uint8_t *pt, size_t len)
{
    size_t n;

    SSF_REQUIRE((pt != NULL) || (len == 0u));

    SSF_ASSERT(SSFTLSRecordEncrypt(&_utSrvSend, ct, pt, len, &_utFakeIn[_utFakeInLen],
                                   (sizeof(_utFakeIn) - _utFakeInLen), &n));
    _utFakeInLen += n;
}

/* --------------------------------------------------------------------------------------------- */
/* Decrypts the next client record at *off; returns its type and plaintext.                      */
/* --------------------------------------------------------------------------------------------- */
static uint8_t _UTCliRecord(size_t *off, uint8_t *pt, size_t ptSize, size_t *ptLen)
{
    uint8_t ct = 0;
    size_t recLen;

    SSF_REQUIRE(off != NULL);
    SSF_REQUIRE(pt != NULL);
    SSF_REQUIRE(ptLen != NULL);

    SSF_ASSERT((*off + 5u) <= _utFakeOutLen);
    recLen = (5u + (((size_t)_utFakeOut[*off + 3u] << 8) | _utFakeOut[*off + 4u]));
    SSF_ASSERT(SSFTLSRecordDecrypt(&_utSrvRecv, &_utFakeOut[*off], &_utFakeOut[*off + 5u],
                                   (recLen - 5u), pt, ptSize, ptLen, &ct));
    *off += recLen;
    return ct;
}

/* --------------------------------------------------------------------------------------------- */
/* SSFTLSCIsPeerCloseNotify(): an orderly closure, an incomplete close, alerts, and resets.      */
/* --------------------------------------------------------------------------------------------- */
static void _SSFTLSCUTPeerCloseNotify(void)
{
    static const uint8_t closeNotify[] = { 1u, SSF_TLS_ALERT_CLOSE_NOTIFY };
    static const uint8_t alerts[][2] =
    {
        { 2u, SSF_TLS_ALERT_HANDSHAKE_FAILURE }, { 2u, SSF_TLS_ALERT_INTERNAL_ERROR }
    };
    static const uint8_t userCanceled[] = { 1u, SSF_TLS_ALERT_USER_CANCELED };
    SSFTLSCSession_t *s = &_utSession2;
    SSFNetTransport_t *t = &s->transport;
    uint8_t buf[16];
    uint8_t pt[16];
    size_t n;
    size_t ptLen;
    size_t off = 0;
    size_t k;
    uint32_t i;
    SSFNetIOResult_t r = SSF_NET_IO_WANT_READ;

    /* Data, then close_notify: the data first, then CLOSED as an orderly closure */
    _UTAppSession(s);
    SSF_ASSERT(SSFTLSCIsPeerCloseNotify(s) == false);
    _UTSrvRecord(SSF_TLS_CT_APPLICATION, (const uint8_t *)"abc", 3u);
    _UTSrvRecord(SSF_TLS_CT_ALERT, closeNotify, sizeof(closeNotify));
    SSF_ASSERT((t->recv(t, buf, sizeof(buf), &n) == SSF_NET_IO_SUCCESS) && (n == 3u) &&
               (memcmp(buf, "abc", 3u) == 0));
    SSF_ASSERT(SSFTLSCIsPeerCloseNotify(s) == false);
    SSF_ASSERT((t->recv(t, buf, sizeof(buf), &n) == SSF_NET_IO_CLOSED) && (n == 0u));
    SSF_ASSERT(SSFTLSCIsPeerCloseNotify(s));
    /* It was answered with close_notify (RFC 8446 6.1) */
    SSF_ASSERT(_UTCliRecord(&off, pt, sizeof(pt), &ptLen) == SSF_TLS_CT_ALERT);
    SSF_ASSERT((ptLen == 2u) && (pt[1] == SSF_TLS_ALERT_CLOSE_NOTIFY));
    /* close() resets it with the rest of the connection; so does a new open() */
    t->close(t);
    SSF_ASSERT(SSFTLSCIsPeerCloseNotify(s) == false);
    SSFTLSCSetUnauthenticated(s, true);
    SSF_ASSERT(t->open(t, "localhost", sizeof("localhost"), 443u));
    SSF_ASSERT(SSFTLSCIsPeerCloseNotify(s) == false);
    t->close(t);
    SSFTLSCDeInit(s);
    SSFTLSRecordStateDeInit(&_utSrvSend);
    SSFTLSRecordStateDeInit(&_utSrvRecv);

    /* Data, then the transport closes without close_notify: an incomplete close */
    _UTAppSession(s);
    _UTSrvRecord(SSF_TLS_CT_APPLICATION, (const uint8_t *)"abc", 3u);
    _utFakeRecvClosed = true;
    SSF_ASSERT((t->recv(t, buf, sizeof(buf), &n) == SSF_NET_IO_SUCCESS) && (n == 3u));
    for (k = 0; k < 4u; k++)
    {
        r = t->recv(t, buf, sizeof(buf), &n);
        if (r != SSF_NET_IO_WANT_READ) break;
    }
    SSF_ASSERT((r == SSF_NET_IO_CLOSED) && (n == 0u));
    SSF_ASSERT(SSFTLSCIsPeerCloseNotify(s) == false);
    t->close(t);
    SSFTLSCDeInit(s);
    SSFTLSRecordStateDeInit(&_utSrvSend);
    SSFTLSRecordStateDeInit(&_utSrvRecv);
    _utFakeRecvClosed = false;

    /* R10-02: user_canceled is ignored, reading goes on until close_notify (RFC 9846 6.1) */
    _UTAppSession(s);
    off = 0;
    for (i = 0; i < 6u; i++)
    { _UTSrvRecord(SSF_TLS_CT_ALERT, userCanceled, sizeof(userCanceled)); }
    _UTSrvRecord(SSF_TLS_CT_APPLICATION, (const uint8_t *)"abc", 3u);
    _UTSrvRecord(SSF_TLS_CT_ALERT, userCanceled, sizeof(userCanceled));
    _UTSrvRecord(SSF_TLS_CT_ALERT, closeNotify, sizeof(closeNotify));
    SSF_ASSERT(t->recv(t, buf, sizeof(buf), &n) == SSF_NET_IO_WANT_READ);   /* 4 at most a call */
    SSF_ASSERT((t->recv(t, buf, sizeof(buf), &n) == SSF_NET_IO_SUCCESS) && (n == 3u));
    SSF_ASSERT(SSFTLSCIsPeerCloseNotify(s) == false);
    SSF_ASSERT((t->recv(t, buf, sizeof(buf), &n) == SSF_NET_IO_CLOSED) && (n == 0u));
    SSF_ASSERT(SSFTLSCIsPeerCloseNotify(s));
    SSF_ASSERT(_UTCliRecord(&off, pt, sizeof(pt), &ptLen) == SSF_TLS_CT_ALERT);
    SSF_ASSERT((ptLen == 2u) && (pt[1] == SSF_TLS_ALERT_CLOSE_NOTIFY));
    t->close(t);
    SSFTLSCDeInit(s);
    SSFTLSRecordStateDeInit(&_utSrvSend);
    SSFTLSRecordStateDeInit(&_utSrvRecv);

    /* R9-01: an empty protected handshake or alert record is unexpected_message (RFC 9846 5.4) */
    for (i = 0; i < 2u; i++)
    {
        _UTAppSession(s);
        s->rec.helloSent = true;
        off = 0;
        _UTSrvRecord((i == 0u) ? SSF_TLS_CT_ALERT : SSF_TLS_CT_HANDSHAKE, closeNotify, 0u);
        SSF_ASSERT(t->recv(t, buf, sizeof(buf), &n) == SSF_NET_IO_ERROR);
        SSF_ASSERT(_UTCliRecord(&off, pt, sizeof(pt), &ptLen) == SSF_TLS_CT_ALERT);
        SSF_ASSERT((ptLen == 2u) && (pt[1] == SSF_TLS_ALERT_UNEXPECTED_MSG));
        t->close(t);
        SSFTLSCDeInit(s);
        SSFTLSRecordStateDeInit(&_utSrvSend);
        SSFTLSRecordStateDeInit(&_utSrvRecv);
    }

    /* A fatal alert is not close_notify */
    for (i = 0; i < (sizeof(alerts) / sizeof(alerts[0])); i++)
    {
        _UTAppSession(s);
        _UTSrvRecord(SSF_TLS_CT_ALERT, alerts[i], 2u);
        SSF_ASSERT(t->recv(t, buf, sizeof(buf), &n) == SSF_NET_IO_ERROR);
        SSF_ASSERT(SSFTLSCIsPeerCloseNotify(s) == false);
        t->close(t);
        SSFTLSCDeInit(s);
        SSFTLSRecordStateDeInit(&_utSrvSend);
        SSFTLSRecordStateDeInit(&_utSrvRecv);
    }
}

static void _UTPlainRecord(uint8_t ct, const uint8_t *data, size_t len);

/* --------------------------------------------------------------------------------------------- */
/* SSFTLSCIsClientHelloSent(): set once the ClientHello is fully out, kept after a failure and   */
/* after close(), cleared by the next open() (HTTPC-G08).                                        */
/* --------------------------------------------------------------------------------------------- */
static void _SSFTLSCUTClientHelloSent(void)
{
    static const char banner[] = "SSH-2.0-OpenSSH_9.6\r\n";   /* A server that speaks first */
    SSFTLSCSession_t *s = &_utSession2;
    SSFNetTransport_t *t = &s->transport;
    SSFNetIOResult_t r = SSF_NET_IO_WANT_READ;
    size_t outLen;
    uint16_t k;

    _utFakeInLen = 0;
    _utFakeInPos = 0;
    _utFakeOutLen = 0;
    SSFTLSCInit(s, &_utFake, NULL);
    SSFTLSCSetUnauthenticated(s, true);
    SSF_ASSERT(SSFTLSCIsClientHelloSent(s) == false);
    SSF_ASSERT(t->open(t, "server", sizeof("server"), 443u));
    SSF_ASSERT(SSFTLSCIsClientHelloSent(s) == false);

    /* ---- The banner is read in the poll that sends the ClientHello: true after the failure ---- */
    memcpy(_utFakeIn, banner, sizeof(banner) - 1u);
    _utFakeInLen = sizeof(banner) - 1u;
    r = t->pollOpen(t);
    SSF_ASSERT((r == SSF_NET_IO_ERROR) && (_utFakeOutLen > 0u));
    SSF_ASSERT(SSFTLSCGetHandshakeState(s) == SSF_TLSC_HS_ERROR);
    SSF_ASSERT(SSFTLSCIsClientHelloSent(s));

    /* ---- The setters work on the failed session before close(); open() still asserts ---- */
    /* ---- (audit U16)                                                                  ---- */
    {
        static const char *const protos[] = { "h2" };

        SSFTLSCSetUnauthenticated(s, true);
#if SSF_TLSC_CONFIG_ALLOW_NO_SERVER_NAME == 1
        SSFTLSCSetNoServerName(s, true);
        SSF_ASSERT(s->allowNoServerName);
        SSFTLSCSetNoServerName(s, false);
#endif
#if SSF_TLSC_CONFIG_ALLOW_VALIDITY_OPT_OUT == 1
        SSFTLSCSetValidityPolicy(s, SSF_TLSC_VALIDITY_NEVER);
        SSF_ASSERT(s->validityPolicy == SSF_TLSC_VALIDITY_NEVER);
        SSFTLSCSetValidityPolicy(s, SSF_TLSC_VALIDITY_ALWAYS);
#endif
        SSF_ASSERT(SSFTLSCSetALPN(s, protos, 1u));
        SSF_ASSERT(s->alpnCount == 1u);
        SSF_ASSERT(SSFTLSCSetALPN(s, NULL, 0u));
        SSF_ASSERT(SSFTLSCSetClientCert(s, NULL, NULL, 0u, NULL));
        SSF_ASSERT_TEST(t->open(t, "server", sizeof("server"), 443u));
        SSF_ASSERT(SSFTLSCGetHandshakeState(s) == SSF_TLSC_HS_ERROR);
    }

    /* ---- Kept by close(); a second close() sends nothing ---- */
    t->close(t);
    SSF_ASSERT(SSFTLSCIsClientHelloSent(s));
    outLen = _utFakeOutLen;
    t->close(t);
    SSF_ASSERT((_utFakeOutLen == outLen) && SSFTLSCIsClientHelloSent(s));

    /* ---- Cleared by the next open(); set again once that ClientHello is out ---- */
    _utFakeInLen = 0;
    _utFakeInPos = 0;
    _utFakeOutLen = 0;
    SSF_ASSERT(t->open(t, "server", sizeof("server"), 443u));
    SSF_ASSERT(SSFTLSCIsClientHelloSent(s) == false);
    SSF_ASSERT(t->pollOpen(t) == SSF_NET_IO_WANT_READ);
    SSF_ASSERT(SSFTLSCIsClientHelloSent(s));

    /* ---- R9-03: the first ClientHello's record says 0x0301, its CCS 0x0303 (RFC 9846 5.1) ---- */
    {
        size_t chLen = (((size_t)_utFakeOut[3]) << 8) + _utFakeOut[4];

        SSF_ASSERT((_utFakeOut[0] == SSF_TLS_CT_HANDSHAKE) && (_utFakeOut[1] == 0x03u) &&
                   (_utFakeOut[2] == 0x01u));
        SSF_ASSERT((_utFakeOut[5u + chLen] == SSF_TLS_CT_CHANGE_CIPHER) &&
                   (_utFakeOut[7u + chLen] == 0x03u));
    }

    /* ---- R10-02: user_canceled does not end a handshake; what follows it does ---- */
    {
        static const uint8_t canceled[] = { 1u, SSF_TLS_ALERT_USER_CANCELED };
        static const uint8_t closeNotify[] = { 1u, SSF_TLS_ALERT_CLOSE_NOTIFY };

        _UTPlainRecord(SSF_TLS_CT_ALERT, canceled, sizeof(canceled));
        SSF_ASSERT(t->pollOpen(t) == SSF_NET_IO_WANT_READ);
        _UTPlainRecord(SSF_TLS_CT_ALERT, closeNotify, sizeof(closeNotify));
        r = t->pollOpen(t);
        SSF_ASSERT((r == SSF_NET_IO_ERROR) || (r == SSF_NET_IO_CLOSED));
    }
    t->close(t);                                    /* Abandoned once the server has seen it */
    SSF_ASSERT(SSFTLSCIsClientHelloSent(s));

    /* ---- Cleared by an open() that refuses its arguments too (audit U12) ---- */
    SSF_ASSERT(t->open(t, "server", sizeof("server"), 0u) == false);
    SSF_ASSERT(SSFTLSCIsClientHelloSent(s) == false);
    SSF_ASSERT(t->open(t, "server", sizeof("server"), 443u));
    SSF_ASSERT(t->pollOpen(t) == SSF_NET_IO_WANT_READ);
    t->close(t);
    SSF_ASSERT(SSFTLSCIsClientHelloSent(s));
    SSF_ASSERT(t->open(t, "a..", sizeof("a.."), 443u) == false);
    SSF_ASSERT(SSFTLSCIsClientHelloSent(s) == false);

    /* ---- TLS-08: a plaintext close_notify before handshake keys fails the handshake, and ---- */
    /* ---- is not reported as the peer's orderly close                                    ---- */
    {
        static const uint8_t closeNotify[] = { 0x01u, 0x00u };

        _utFakeInLen = 0;
        _utFakeInPos = 0;
        _utFakeOutLen = 0;
        SSF_ASSERT(t->open(t, "server", sizeof("server"), 443u));
        SSF_ASSERT(t->pollOpen(t) == SSF_NET_IO_WANT_READ);
        SSF_ASSERT(SSFTLSCIsClientHelloSent(s));
        _utFakeOutLen = 0;
        _UTPlainRecord(SSF_TLS_CT_ALERT, closeNotify, sizeof(closeNotify));
        r = t->pollOpen(t);
        SSF_ASSERT(r == SSF_NET_IO_CLOSED);
        SSF_ASSERT(SSFTLSCGetHandshakeState(s) == SSF_TLSC_HS_ERROR);
        /* No alert answers the server's */
        SSF_ASSERT(_utFakeOutLen == 0u);
        SSF_ASSERT(SSFTLSCIsPeerCloseNotify(s) == false);
        t->close(t);
        SSF_ASSERT(SSFTLSCIsPeerCloseNotify(s) == false);
    }

    /* ---- TLS-07: entropy fails before the ClientHello: error, and nothing at all is sent ---- */
    _utFakeInLen = 0;
    _utFakeInPos = 0;
    _utFakeOutLen = 0;
    SSF_ASSERT(t->open(t, "server", sizeof("server"), 443u));
    _ssftlscEntropyTestHook = _UTEntropyFail;
    r = t->pollOpen(t);
    _ssftlscEntropyTestHook = NULL;
    SSF_ASSERT((r == SSF_NET_IO_ERROR) && (_utFakeOutLen == 0u));
    SSF_ASSERT(SSFTLSCIsClientHelloSent(s) == false);
    t->close(t);
    SSF_ASSERT(_utFakeOutLen == 0u);

    /* ---- The inner open() refuses: false ---- */
    _utFakeOpenFail = true;
    SSF_ASSERT(t->open(t, "server", sizeof("server"), 443u) == false);
    _utFakeOpenFail = false;
    SSF_ASSERT(SSFTLSCIsClientHelloSent(s) == false);
    t->close(t);

    /* ---- The inner connect fails: false ---- */
    SSF_ASSERT(t->open(t, "server", sizeof("server"), 443u));
    _utFakeConnectFail = true;
    SSF_ASSERT(t->pollOpen(t) == SSF_NET_IO_ERROR);
    _utFakeConnectFail = false;
    SSF_ASSERT(SSFTLSCIsClientHelloSent(s) == false);
    t->close(t);
    SSF_ASSERT(SSFTLSCIsClientHelloSent(s) == false);

    /* ---- The ClientHello partly written, then the send fails: false ---- */
    _utFakeOutLen = 0;
    _utFakeSendCap = 16u;
    _utFakeSendStall = false;
    SSF_ASSERT(t->open(t, "server", sizeof("server"), 443u));
    r = SSF_NET_IO_WANT_READ;
    for (k = 0; (k < 4u) && (r == SSF_NET_IO_WANT_WRITE || r == SSF_NET_IO_WANT_READ); k++)
    { r = t->pollOpen(t); }
    SSF_ASSERT((r == SSF_NET_IO_WANT_WRITE) && (_utFakeOutLen > 0u) &&
               (_utFakeOutLen < (5u + s->hsScratchLen)));
    _utFakeSendFail = true;
    SSF_ASSERT(t->pollOpen(t) == SSF_NET_IO_ERROR);
    _utFakeSendFail = false;
    _utFakeSendCap = 0;
    _utFakeSendStall = false;
    SSF_ASSERT(SSFTLSCIsClientHelloSent(s) == false);
    t->close(t);

    /* ---- DeInit wipes it ---- */
    SSF_ASSERT(t->open(t, "server", sizeof("server"), 443u));
    SSF_ASSERT(t->pollOpen(t) == SSF_NET_IO_WANT_READ);
    SSF_ASSERT(SSFTLSCIsClientHelloSent(s));
    SSFTLSCDeInit(s);
    SSF_ASSERT(s->rec.helloSent == false);

    /* ---- DBC ---- */
    {
        static SSFTLSCSession_t blank;

        SSF_ASSERT_TEST((void)SSFTLSCIsClientHelloSent(NULL));
        SSF_ASSERT_TEST((void)SSFTLSCIsClientHelloSent(&blank));
    }
}

/* --------------------------------------------------------------------------------------------- */
/* recv() / send() on a connected session, KeyUpdate in both directions.                         */
/* --------------------------------------------------------------------------------------------- */
static void _SSFTLSCUTAppData(void)
{
    static const uint8_t nst[] = { 0x04, 0x00, 0x00, 0x10,
                                   0x00, 0x00, 0x1c, 0x20, 0x01, 0x02, 0x03, 0x04,
                                   0x01, 0xaa, 0x00, 0x02, 0xbb, 0xcc, 0x00, 0x00 };
    static const uint8_t ku1[] = { 0x18, 0x00, 0x00, 0x01, 0x01 };
    static const uint8_t ku0[] = { 0x18, 0x00, 0x00, 0x01, 0x00 };
    SSFTLSCSession_t *s = &_utSession2;
    SSFNetTransport_t *t = &s->transport;
    uint8_t buf[64];
    size_t n;
    size_t off;
    uint8_t ct;

    /* A ticket, then data: fine */
    _UTAppSession(s);
    _UTSrvRecord(SSF_TLS_CT_HANDSHAKE, nst, sizeof(nst));
    _UTSrvRecord(SSF_TLS_CT_APPLICATION, (const uint8_t *)"abc", 3u);
    SSF_ASSERT((t->recv(t, buf, sizeof(buf), &n) == SSF_NET_IO_SUCCESS) && (n == 3u) &&
               (memcmp(buf, "abc", 3u) == 0));
    SSFTLSCDeInit(s);

    /* Application data between the pieces of a split ticket: unexpected_message (5.1) */
    _UTAppSession(s);
    _UTSrvRecord(SSF_TLS_CT_HANDSHAKE, nst, 6u);
    _UTSrvRecord(SSF_TLS_CT_APPLICATION, (const uint8_t *)"abc", 3u);
    SSF_ASSERT(t->recv(t, buf, sizeof(buf), &n) == SSF_NET_IO_ERROR);
    SSF_ASSERT(s->rec.pendingAlert == SSF_TLS_ALERT_UNEXPECTED_MSG);
    SSFTLSCDeInit(s);

    /* Requested server KeyUpdate: client sends its KeyUpdate under the old key, then data */
    _UTAppSession(s);
    _UTSrvRecord(SSF_TLS_CT_HANDSHAKE, ku1, sizeof(ku1));
    SSFTLSRecordStateDeInit(&_utSrvSend);
    _SSFTLSCNextTrafficSecretForTest(s, _utSrvSecret);
    _UTStateFrom(&_utSrvSend, _utSrvSecret);
    _UTSrvRecord(SSF_TLS_CT_APPLICATION, (const uint8_t *)"abc", 3u);
    SSF_ASSERT((t->recv(t, buf, sizeof(buf), &n) == SSF_NET_IO_SUCCESS) && (n == 3u) &&
               (memcmp(buf, "abc", 3u) == 0));
    SSF_ASSERT(s->rec.keyUpdateOwed);
    SSF_ASSERT((t->send(t, (const uint8_t *)"xyz", 3u, &n) == SSF_NET_IO_SUCCESS) && (n == 3u));
    off = 0;
    ct = _UTCliRecord(&off, buf, sizeof(buf), &n);
    SSF_ASSERT((ct == SSF_TLS_CT_HANDSHAKE) && (n == sizeof(ku0)) &&
               (memcmp(buf, ku0, sizeof(ku0)) == 0));                /* update_not_requested */
    SSFTLSRecordStateDeInit(&_utSrvRecv);
    _SSFTLSCNextTrafficSecretForTest(s, _utCliSecret);
    _UTStateFrom(&_utSrvRecv, _utCliSecret);
    ct = _UTCliRecord(&off, buf, sizeof(buf), &n);
    SSF_ASSERT((ct == SSF_TLS_CT_APPLICATION) && (n == 3u) && (memcmp(buf, "xyz", 3u) == 0));
    SSF_ASSERT(off == _utFakeOutLen);
    SSF_ASSERT(!s->rec.keyUpdateOwed);
    /* No further KeyUpdate on the next send */
    _utFakeOutLen = 0;
    SSF_ASSERT(t->send(t, (const uint8_t *)"q", 1u, &n) == SSF_NET_IO_SUCCESS);
    off = 0;
    SSF_ASSERT(_UTCliRecord(&off, buf, sizeof(buf), &n) == SSF_TLS_CT_APPLICATION);
    SSF_ASSERT(off == _utFakeOutLen);
    SSFTLSCDeInit(s);

    /* The record limit: once reached, the next send() updates the client key first */
    _UTAppSession(s);
    s->rec.sendRecordsOnKey = SSF_TLSC_CONFIG_KEY_UPDATE_RECORDS;
    SSF_ASSERT(t->send(t, (const uint8_t *)"xyz", 3u, &n) == SSF_NET_IO_SUCCESS);
    off = 0;
    SSF_ASSERT(_UTCliRecord(&off, buf, sizeof(buf), &n) == SSF_TLS_CT_HANDSHAKE);
    SSF_ASSERT((n == sizeof(ku0)) && (memcmp(buf, ku0, sizeof(ku0)) == 0));
    SSFTLSRecordStateDeInit(&_utSrvRecv);
    _SSFTLSCNextTrafficSecretForTest(s, _utCliSecret);
    _UTStateFrom(&_utSrvRecv, _utCliSecret);
    SSF_ASSERT(_UTCliRecord(&off, buf, sizeof(buf), &n) == SSF_TLS_CT_APPLICATION);
    SSF_ASSERT(s->rec.sendRecordsOnKey == 1u);
    SSFTLSCDeInit(s);
    SSFTLSRecordStateDeInit(&_utSrvSend);
    SSFTLSRecordStateDeInit(&_utSrvRecv);
}

/* Trace capture for the client certificate warnings */
static char _utWarn[1024];

/* --------------------------------------------------------------------------------------------- */
/* Trace hook: appends each warning to _utWarn.                                                  */
/* --------------------------------------------------------------------------------------------- */
static void _SSFTLSCUTWarnTrace(SSFTLSTraceLevel_t level, SSFTLSTraceCategory_t cat,
                                const char *msg, void *ctx)
{
    SSF_REQUIRE(msg != NULL);

    (void)cat;
    (void)ctx;
    /* A warning that fits? */
    if ((level <= SSF_TLS_TRACE_WARN) && ((strlen(_utWarn) + strlen(msg) + 2u) < sizeof(_utWarn)))
    {
        /* Yes, append it */
        strcat(_utWarn, msg);
        strcat(_utWarn, "|");
    }
}

/* --------------------------------------------------------------------------------------------- */
/* True if a warning holding str was traced; tracing off leaves nothing to check.                */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFTLSCUTIsWarned(const char *str)
{
    SSF_REQUIRE(str != NULL);

#if SSF_TLS_CONFIG_ENABLE_TRACE == 1
    return (strstr(_utWarn, str) != NULL);
#else
    return true;
#endif
}

/* --------------------------------------------------------------------------------------------- */
/* Chooses the scheme for body with the session's certificate; returns it (0 = empty cert).      */
/* --------------------------------------------------------------------------------------------- */
static uint16_t _SSFTLSCUTChoose(SSFTLSCSession_t *s, const uint8_t *body, size_t len,
                                 bool nowValid, uint64_t now)
{
    uint16_t scheme = 0xffffu;
    uint8_t alert = 0xffu;

    SSF_REQUIRE(s != NULL);
    SSF_REQUIRE(body != NULL);

    _utWarn[0] = 0;
    SSF_ASSERT(_SSFTLSCChooseClientSchemeChainForTest(s, body, len, nowValid, now, &scheme,
                                                      &alert));
    SSF_ASSERT(alert == 0u);
    return scheme;
}

/* --------------------------------------------------------------------------------------------- */
/* Chain signatures must be in signature_algorithms(_cert) (RFC 8446 4.4.2.3)                    */
/* --------------------------------------------------------------------------------------------- */
static void _SSFTLSCUTClientChain(void)
{
    static SSFPKey_t kP256;
    static SSFPKey_t kEd;
    static SSFPKey_t kRsa;
    static SSFPKey_t kNoKU;
    static SSFPKey_t kNoEKU;
    static SSFPKey_t kExp;
    static const uint8_t *ch[2];
    static uint32_t ln[2];
    static const uint8_t junk[10] = { 0x30, 0x08, 0x02, 0x01, 0x00, 0x02, 0x01, 0x00, 0x05, 0x00 };
    /* signature_algorithms lists, and with signature_algorithms_cert */
    static const uint8_t cr0403[] = { 0x00, 0x00, 0x08, 0x00, 0x0d, 0x00, 0x04,
                                      0x00, 0x02, 0x04, 0x03 };
    static const uint8_t cr0807[] = { 0x00, 0x00, 0x08, 0x00, 0x0d, 0x00, 0x04,
                                      0x00, 0x02, 0x08, 0x07 };
    static const uint8_t cr0807c0403[] = { 0x00, 0x00, 0x10, 0x00, 0x0d, 0x00, 0x04,
                                           0x00, 0x02, 0x08, 0x07,
                                           0x00, 0x32, 0x00, 0x04, 0x00, 0x02, 0x04, 0x03 };
    static const uint8_t cr0403c0807[] = { 0x00, 0x00, 0x10, 0x00, 0x0d, 0x00, 0x04,
                                           0x00, 0x02, 0x04, 0x03,
                                           0x00, 0x32, 0x00, 0x04, 0x00, 0x02, 0x08, 0x07 };
    static const uint8_t cr0804[] = { 0x00, 0x00, 0x08, 0x00, 0x0d, 0x00, 0x04,
                                      0x00, 0x02, 0x08, 0x04 };
    static const uint8_t cr0804o0403[] = { 0x00, 0x00, 0x0a, 0x00, 0x0d, 0x00, 0x06,
                                           0x00, 0x04, 0x08, 0x04, 0x04, 0x03 };
    static const uint8_t cr0403o0401[] = { 0x00, 0x00, 0x0a, 0x00, 0x0d, 0x00, 0x06,
                                           0x00, 0x04, 0x04, 0x03, 0x04, 0x01 };
    static const uint8_t crCertOdd[] = { 0x00, 0x00, 0x11, 0x00, 0x0d, 0x00, 0x04,
                                         0x00, 0x02, 0x04, 0x03,
                                         0x00, 0x32, 0x00, 0x05, 0x00, 0x03, 0x04, 0x03, 0x08 };
    SSFTLSCSession_t *s = &_utSession2;
    uint16_t scheme;
    uint8_t alert;

    SSF_ASSERT(SSFPKeyDecodeDER(_utClientP256Key, sizeof(_utClientP256Key), &kP256));
    SSF_ASSERT(SSFPKeyDecodeDER(_utClientEd25519Key, sizeof(_utClientEd25519Key), &kEd));
    SSF_ASSERT(SSFPKeyDecodeDER(_utClientRSA2048Key, sizeof(_utClientRSA2048Key), &kRsa));
    SSF_ASSERT(SSFPKeyDecodeDER(_utClientNoKUKey, sizeof(_utClientNoKUKey), &kNoKU));
    SSF_ASSERT(SSFPKeyDecodeDER(_utClientNoEKUKey, sizeof(_utClientNoEKUKey), &kNoEKU));
    SSF_ASSERT(SSFPKeyDecodeDER(_utClientExpiredKey, sizeof(_utClientExpiredKey), &kExp));
    SSFTLSCInit(s, &_utSock.transport, NULL);
    SSFTLSCSetTrace(s, _SSFTLSCUTWarnTrace, NULL);

    /* All the fixture leaves are signed ecdsa-with-SHA256 (ecdsa_secp256r1_sha256) */
    SSF_ASSERT(_SSFTLSCUTSetOne(s, _utClientP256Cert, sizeof(_utClientP256Cert), &kP256));
    SSF_ASSERT(_SSFTLSCUTChoose(s, cr0403, sizeof(cr0403), false, 0) ==
               SSF_TLS_SIG_ECDSA_SECP256R1_SHA256);
    SSF_ASSERT(_utWarn[0] == 0);                                     /* A good leaf: silent */
    SSF_ASSERT(_SSFTLSCUTChoose(s, cr0403c0807, sizeof(cr0403c0807), false, 0) == 0u);
    SSF_ASSERT(_SSFTLSCUTSetOne(s, _utClientEd25519Cert, sizeof(_utClientEd25519Cert), &kEd));
    SSF_ASSERT(_SSFTLSCUTChoose(s, cr0807, sizeof(cr0807), false, 0) == 0u);   /* chain no */
    SSF_ASSERT(_SSFTLSCUTIsWarned("server does not accept"));
    SSF_ASSERT(_SSFTLSCUTChoose(s, cr0807c0403, sizeof(cr0807c0403), false, 0) ==
               SSF_TLS_SIG_ED25519);                         /* certificate list governs */
    SSF_ASSERT(_SSFTLSCUTSetOne(s, _utClientRSA2048Cert, sizeof(_utClientRSA2048Cert), &kRsa));
    SSF_ASSERT(_SSFTLSCUTChoose(s, cr0804, sizeof(cr0804), false, 0) == 0u);
    SSF_ASSERT(_SSFTLSCUTChoose(s, cr0804o0403, sizeof(cr0804o0403), false, 0) ==
               SSF_TLS_SIG_RSA_PSS_RSAE_SHA256);

    /* Chains: an intermediate is checked; a self-signed root is exempt, other RSA is not */
    ch[0] = _utClientP256Cert;
    ln[0] = (uint32_t)sizeof(_utClientP256Cert);
#define SSF_TLSC_UT_CHAIN2(second, body, want) do { \
    ch[1] = (second); ln[1] = (uint32_t)sizeof(second); \
    SSF_ASSERT(SSFTLSCSetClientCert(s, ch, ln, 2u, &kP256)); \
    SSF_ASSERT(_SSFTLSCUTChoose(s, (body), sizeof(body), false, 0) == (want)); } while (0)
    SSF_TLSC_UT_CHAIN2(_utClientIntCert, cr0403, SSF_TLS_SIG_ECDSA_SECP256R1_SHA256);
    SSF_TLSC_UT_CHAIN2(_utClientRsaRootCert, cr0403, SSF_TLS_SIG_ECDSA_SECP256R1_SHA256);
    SSF_TLSC_UT_CHAIN2(_utClientRsaSignedCert, cr0403, 0u);
    SSF_TLSC_UT_CHAIN2(_utClientRsaSignedCert, cr0403o0401, SSF_TLS_SIG_ECDSA_SECP256R1_SHA256);
    SSF_TLSC_UT_CHAIN2(junk, cr0403, 0u);                     /* An intermediate that is no cert */
#undef SSF_TLSC_UT_CHAIN2

    /* A malformed signature_algorithms_cert is refused */
    scheme = 0xffffu;
    SSF_ASSERT(_SSFTLSCChooseClientSchemeChainForTest(s, crCertOdd, sizeof(crCertOdd), false, 0,
                                                      &scheme, &alert) == false);
    SSF_ASSERT((scheme == 0u) && (alert == SSF_TLS_ALERT_DECODE_ERROR));
    {
        /* An empty signature_algorithms_cert list (SignatureSchemeList<2..2^16-2>) */
        static const uint8_t crCertEmpty[] = { 0x00, 0x00, 0x0e, 0x00, 0x0d, 0x00, 0x04,
                                               0x00, 0x02, 0x04, 0x03,
                                               0x00, 0x32, 0x00, 0x02, 0x00, 0x00 };
        scheme = 0xffffu;
        SSF_ASSERT(_SSFTLSCChooseClientSchemeChainForTest(s, crCertEmpty, sizeof(crCertEmpty),
                                                          false, 0, &scheme, &alert) == false);
        SSF_ASSERT((scheme == 0u) && (alert == SSF_TLS_ALERT_DECODE_ERROR));
    }

    /* Leaf warnings: traced, the certificate is still sent */
    SSF_ASSERT(_SSFTLSCUTSetOne(s, _utClientNoKUCert, sizeof(_utClientNoKUCert), &kNoKU));
    SSF_ASSERT(_SSFTLSCUTChoose(s, cr0403, sizeof(cr0403), false, 0) != 0u);
    SSF_ASSERT(_SSFTLSCUTIsWarned("digitalSignature") &&
               (strstr(_utWarn, "clientAuth") == NULL));
    SSF_ASSERT(_SSFTLSCUTSetOne(s, _utClientNoEKUCert, sizeof(_utClientNoEKUCert), &kNoEKU));
    SSF_ASSERT(_SSFTLSCUTChoose(s, cr0403, sizeof(cr0403), false, 0) != 0u);
    SSF_ASSERT(_SSFTLSCUTIsWarned("clientAuth") &&
               (strstr(_utWarn, "digitalSignature") == NULL));
    SSF_ASSERT(_SSFTLSCUTSetOne(s, _utClientExpiredCert, sizeof(_utClientExpiredCert), &kExp));
    SSF_ASSERT(_SSFTLSCUTChoose(s, cr0403, sizeof(cr0403), true, 1780000000ull) != 0u);
    SSF_ASSERT(_SSFTLSCUTIsWarned("not valid at"));
    SSF_ASSERT(_SSFTLSCUTChoose(s, cr0403, sizeof(cr0403), true, 1609000000ull) != 0u);
    SSF_ASSERT(_utWarn[0] == 0);                                  /* 2020-12-26: valid */
    SSF_ASSERT(_SSFTLSCUTChoose(s, cr0403, sizeof(cr0403), false, 1780000000ull) != 0u);
    SSF_ASSERT(_utWarn[0] == 0);                                  /* No trusted time */

    SSFTLSCDeInit(s);
    SSFPKeyWipe(&kP256);
    SSFPKeyWipe(&kEd);
    SSFPKeyWipe(&kRsa);
    SSFPKeyWipe(&kNoKU);
    SSFPKeyWipe(&kNoEKU);
    SSFPKeyWipe(&kExp);
}

/* --------------------------------------------------------------------------------------------- */
/* Client certificate: setting the chain, scheme choice, message and CertificateVerify.          */
/* --------------------------------------------------------------------------------------------- */
static void _SSFTLSCUTClientCert(void)
{
    static SSFPKey_t kP256;
    static SSFPKey_t kP384;
    static SSFPKey_t kEd;
    static SSFPKey_t kRsa;
    static SSFPKey_t kNone;
    static SSFPKey_t kRaw256;
    static SSFPKey_t kRaw384;
    static uint8_t bad[sizeof(_utClientRSA2048Cert)];
    static uint8_t msg[1024];
    static uint8_t want[1024];
    static const uint8_t *chain2[2];
    static uint32_t lens2[2];
    SSFTLSCSession_t *s = &_utSession2;
    uint8_t th[48];
    size_t i;
    size_t len;
    size_t off;
    uint16_t scheme;
    uint8_t alert;

    SSF_ASSERT(SSFPKeyDecodeDER(_utClientP256Key, sizeof(_utClientP256Key), &kP256));
    SSF_ASSERT(SSFPKeyDecodeDER(_utClientP384Key, sizeof(_utClientP384Key), &kP384));
    SSF_ASSERT(SSFPKeyDecodeDER(_utClientEd25519Key, sizeof(_utClientEd25519Key), &kEd));
    SSF_ASSERT(SSFPKeyDecodeDER(_utClientRSA2048Key, sizeof(_utClientRSA2048Key), &kRsa));
    memset(&kNone, 0, sizeof(kNone));
    SSFTLSCInit(s, &_utSock.transport, NULL);

    /* ---- SSFTLSCSetClientCert: matching certificate and key, each key type ---- */
    SSF_ASSERT(s->clientChainCount == 0u);
    SSF_ASSERT(_SSFTLSCUTSetOne(s, _utClientP256Cert, sizeof(_utClientP256Cert), &kP256));
    SSF_ASSERT((s->clientChainCount == 1u) && (s->clientKey == &kP256));
    SSF_ASSERT(_SSFTLSCUTSetOne(s, _utClientP384Cert, sizeof(_utClientP384Cert), &kP384));
    SSF_ASSERT(_SSFTLSCUTSetOne(s, _utClientEd25519Cert, sizeof(_utClientEd25519Cert), &kEd));
#if _UT_TLSC_HAS_PSS
    SSF_ASSERT(_SSFTLSCUTSetOne(s, _utClientRSA2048Cert, sizeof(_utClientRSA2048Cert), &kRsa));
#else
    SSF_ASSERT(_SSFTLSCUTSetOne(s, _utClientRSA2048Cert, sizeof(_utClientRSA2048Cert), &kRsa) ==
               false);                                      /* No RSA-PSS signing to use it */
#endif
    chain2[0] = _utClientP256Cert;
    lens2[0] = (uint32_t)sizeof(_utClientP256Cert);
    chain2[1] = _utClientIntCert;
    lens2[1] = (uint32_t)sizeof(_utClientIntCert);
    SSF_ASSERT(SSFTLSCSetClientCert(s, chain2, lens2, 2u, &kP256));
    SSF_ASSERT(s->clientChainCount == 2u);
    SSF_ASSERT(SSFTLSCSetClientCert(s, NULL, NULL, 0u, NULL));                /* Clear */
    SSF_ASSERT((s->clientChainCount == 0u) && (s->clientKey == NULL));

    /* ---- SSFTLSCSetClientCert: keys rebuilt from their raw scalars (SSFPKeyFromECPriv) ---- */
    SSF_ASSERT(SSFPKeyFromECPriv(SSF_PKEY_TYPE_P256, kP256.priv, kP256.privLen, &kRaw256));
    SSF_ASSERT(SSFPKeyFromECPriv(SSF_PKEY_TYPE_P384, kP384.priv, kP384.privLen, &kRaw384));
    SSF_ASSERT(_SSFTLSCUTSetOne(s, _utClientP256Cert, sizeof(_utClientP256Cert), &kRaw256));
    SSF_ASSERT((s->clientChainCount == 1u) && (s->clientKey == &kRaw256));
    SSF_ASSERT(_SSFTLSCUTSetOne(s, _utClientOtherCert, sizeof(_utClientOtherCert), &kRaw256) ==
               false);
    SSF_ASSERT((s->clientChainCount == 0u) && (s->clientKey == NULL));
    SSF_ASSERT(_SSFTLSCUTSetOne(s, _utClientP384Cert, sizeof(_utClientP384Cert), &kRaw384));
    SSF_ASSERT((s->clientChainCount == 1u) && (s->clientKey == &kRaw384));
    SSF_ASSERT(_SSFTLSCUTSetOne(s, _utClientOtherCert, sizeof(_utClientOtherCert), &kRaw384) ==
               false);
    SSF_ASSERT((s->clientChainCount == 0u) && (s->clientKey == NULL));

    /* ---- Refused, leaving no certificate set ---- */
#define SSF_TLSC_UT_CC_BAD(expr) do { \
    SSF_ASSERT(_SSFTLSCUTSetOne(s, _utClientP256Cert, sizeof(_utClientP256Cert), &kP256)); \
    SSF_ASSERT((expr) == false); \
    SSF_ASSERT((s->clientChainCount == 0u) && (s->clientKey == NULL)); } while (0)
    /* Another device's certificate, and certificates of another key type */
    SSF_TLSC_UT_CC_BAD(_SSFTLSCUTSetOne(s, _utClientOtherCert, sizeof(_utClientOtherCert),
                                        &kP256));
    SSF_TLSC_UT_CC_BAD(_SSFTLSCUTSetOne(s, _utClientEd25519Cert, sizeof(_utClientEd25519Cert),
                                        &kP256));
    SSF_TLSC_UT_CC_BAD(_SSFTLSCUTSetOne(s, _utClientP256Cert, sizeof(_utClientP256Cert), &kRsa));
    SSF_TLSC_UT_CC_BAD(_SSFTLSCUTSetOne(s, _utClientRSA2048Cert, sizeof(_utClientRSA2048Cert),
                                        &kP384));
    SSF_TLSC_UT_CC_BAD(_SSFTLSCUTSetOne(s, _utClientP384Cert, sizeof(_utClientP384Cert),
                                        &kP256));
    /* The leaf's public key one byte off: EC point, RSA modulus */
    memcpy(bad, _utClientP256Cert, sizeof(_utClientP256Cert));
    off = _SSFTLSCUTFind(bad, sizeof(_utClientP256Cert), kP256.pub, kP256.pubLen);
    SSF_ASSERT(off != (size_t)-1);
    bad[off + kP256.pubLen - 1u] ^= 0x01u;
    SSF_TLSC_UT_CC_BAD(_SSFTLSCUTSetOne(s, bad, sizeof(_utClientP256Cert), &kP256));
    memcpy(bad, _utClientRSA2048Cert, sizeof(_utClientRSA2048Cert));
    off = _SSFTLSCUTFind(bad, sizeof(bad), &kRsa.rsaDer[20], 32u);    /* Inside the modulus */
    SSF_ASSERT(off != (size_t)-1);
    bad[off + 16u] ^= 0x01u;
    SSF_TLSC_UT_CC_BAD(_SSFTLSCUTSetOne(s, bad, sizeof(bad), &kRsa));
    /* Not a certificate, an empty entry, no key, a key that is no key, no chain */
    SSF_TLSC_UT_CC_BAD(_SSFTLSCUTSetOne(s, _utClientP256Cert, sizeof(_utClientP256Cert) - 1u,
                                        &kP256));
    SSF_TLSC_UT_CC_BAD(_SSFTLSCUTSetOne(s, _utClientP256Cert, 0u, &kP256));
    SSF_TLSC_UT_CC_BAD(_SSFTLSCUTSetOne(s, _utClientP256Cert, sizeof(_utClientP256Cert), NULL));
    SSF_TLSC_UT_CC_BAD(_SSFTLSCUTSetOne(s, _utClientP256Cert, sizeof(_utClientP256Cert), &kNone));
    SSF_TLSC_UT_CC_BAD(SSFTLSCSetClientCert(s, chain2, lens2, 0u, &kP256));
    SSF_TLSC_UT_CC_BAD(SSFTLSCSetClientCert(s, NULL, lens2, 1u, &kP256));
    lens2[1] = 0u;                                          /* Empty intermediate entry */
    SSF_TLSC_UT_CC_BAD(SSFTLSCSetClientCert(s, chain2, lens2, 2u, &kP256));
    lens2[1] = 0x01000000u;                                 /* Over the 24-bit field */
    SSF_TLSC_UT_CC_BAD(SSFTLSCSetClientCert(s, chain2, lens2, 2u, &kP256));
    lens2[1] = (uint32_t)sizeof(_utClientIntCert);
#undef SSF_TLSC_UT_CC_BAD

    /* ---- SSFTLSRecCertChainFits: the rule both roles' setters apply (audit U03) ---- */
    {
        const uint8_t *der2[2];
        uint32_t len2[2];

        der2[0] = _utClientP256Cert;
        der2[1] = _utClientIntCert;
        len2[0] = 1u;
        len2[1] = 1u;
        SSF_ASSERT(SSFTLSRecCertChainFits(NULL, NULL, 0u));
        SSF_ASSERT(SSFTLSRecCertChainFits(der2, len2, 2u));
        /* An entry empty, missing or over its 24-bit field */
        len2[1] = 0u;
        SSF_ASSERT(SSFTLSRecCertChainFits(der2, len2, 2u) == false);
        len2[1] = 1u;
        der2[1] = NULL;
        SSF_ASSERT(SSFTLSRecCertChainFits(der2, len2, 2u) == false);
        der2[1] = _utClientIntCert;
        len2[1] = 0x01000000u;
        SSF_ASSERT(SSFTLSRecCertChainFits(der2, len2, 2u) == false);
        len2[1] = 0xFFFFFFFBu;                             /* 3 + it + 2 wraps uint32 to 0 */
        SSF_ASSERT(SSFTLSRecCertChainFits(der2, len2, 2u) == false);
        len2[1] = 1u;
        /* The body is at most 2^24 - 1: context 1, list length 3, then 3 + DER + 2 an entry */
        len2[0] = 0xFFFFFFu - 9u;
        SSF_ASSERT(SSFTLSRecCertChainFits(der2, len2, 1u) == (SIZE_MAX >= (0xFFFFFFu + 4u)));
        len2[0] = 0xFFFFFFu - 8u;
        SSF_ASSERT(SSFTLSRecCertChainFits(der2, len2, 1u) == false);
        len2[0] = 0x800000u;
        len2[1] = 0x800000u - 15u;
        SSF_ASSERT(SSFTLSRecCertChainFits(der2, len2, 2u) == (SIZE_MAX >= (0xFFFFFFu + 4u)));
        len2[1]++;
        SSF_ASSERT(SSFTLSRecCertChainFits(der2, len2, 2u) == false);
    }

    /* ---- Scheme choice: the server's first listed scheme the key can sign ---- */
    {
#define SSF_TLSC_UT_CS(body, key, wantScheme) do { \
    scheme = 0xffffu; alert = 0xffu; \
    SSF_ASSERT(_SSFTLSCChooseClientSchemeForTest((body), sizeof(body), (key), &scheme, &alert)); \
    SSF_ASSERT((scheme == (wantScheme)) && (alert == 0u)); } while (0)
        static const uint8_t crEcdsa256[] = { 0x00, 0x00, 0x08, 0x00, 0x0d, 0x00, 0x04,
                                              0x00, 0x02, 0x04, 0x03 };
        static const uint8_t crEdThen256[] = { 0x00, 0x00, 0x0a, 0x00, 0x0d, 0x00, 0x06,
                                               0x00, 0x04, 0x08, 0x07, 0x04, 0x03 };
        static const uint8_t crPss384First[] = { 0x00, 0x00, 0x0c, 0x00, 0x0d, 0x00, 0x08,
                                                 0x00, 0x06, 0x05, 0x03, 0x08, 0x05, 0x08, 0x04 };
        static const uint8_t crRsaUnusable[] = { 0x00, 0x00, 0x0c, 0x00, 0x0d, 0x00, 0x08,
                                                 0x00, 0x06, 0x04, 0x01, 0x05, 0x01, 0x08, 0x09 };
        static const uint8_t crBad[] = { 0x00, 0x00, 0x01 };

        SSF_TLSC_UT_CS(crEcdsa256, SSF_PKEY_TYPE_P256, SSF_TLS_SIG_ECDSA_SECP256R1_SHA256);
        SSF_TLSC_UT_CS(crEcdsa256, SSF_PKEY_TYPE_P384, 0u);           /* P-384 key: no match */
        SSF_TLSC_UT_CS(crEcdsa256, SSF_PKEY_TYPE_ED25519, 0u);
        SSF_TLSC_UT_CS(crEcdsa256, SSF_PKEY_TYPE_RSA, 0u);
        SSF_TLSC_UT_CS(crEcdsa256, SSF_PKEY_TYPE_NONE, 0u);           /* No certificate */
        SSF_TLSC_UT_CS(crEdThen256, SSF_PKEY_TYPE_ED25519, SSF_TLS_SIG_ED25519);
        SSF_TLSC_UT_CS(crEdThen256, SSF_PKEY_TYPE_P256, SSF_TLS_SIG_ECDSA_SECP256R1_SHA256);
        SSF_TLSC_UT_CS(crPss384First, SSF_PKEY_TYPE_P384, SSF_TLS_SIG_ECDSA_SECP384R1_SHA384);
        SSF_TLSC_UT_CS(crPss384First, SSF_PKEY_TYPE_RSA,                /* Needs RSA-PSS */
                       (_UT_TLSC_NO(_UT_TLSC_HAS_PSS) == 0u) ?
                       SSF_TLS_SIG_RSA_PSS_RSAE_SHA384 : 0u);
        SSF_TLSC_UT_CS(crPss384First, SSF_PKEY_TYPE_P256, 0u);
        /* PKCS#1 never signs a handshake, rsa_pss_pss needs a PSS-OID key (4.2.3) */
        SSF_TLSC_UT_CS(crRsaUnusable, SSF_PKEY_TYPE_RSA, 0u);
        /* A request refused after signature_algorithms chose a scheme reports no scheme */
        {
            static const uint8_t crLateBad[] = { 0x00, 0x00, 0x0c, 0x00, 0x0d, 0x00, 0x04,
                                                 0x00, 0x02, 0x04, 0x03, 0x00, 0x33, 0x00, 0x00 };
            static const uint8_t crLateDup[] = { 0x00, 0x00, 0x10, 0x00, 0x0d, 0x00, 0x04,
                                                 0x00, 0x02, 0x04, 0x03,
                                                 0x00, 0x0d, 0x00, 0x04, 0x00, 0x02, 0x04, 0x03 };
            scheme = 0xffffu;
            SSF_ASSERT(_SSFTLSCChooseClientSchemeForTest(crLateBad, sizeof(crLateBad),
                                                         SSF_PKEY_TYPE_P256, &scheme,
                                                         &alert) == false);
            SSF_ASSERT((scheme == 0u) && (alert == SSF_TLS_ALERT_ILLEGAL_PARAMETER));
            scheme = 0xffffu;
            SSF_ASSERT(_SSFTLSCChooseClientSchemeForTest(crLateDup, sizeof(crLateDup),
                                                         SSF_PKEY_TYPE_P256, &scheme,
                                                         &alert) == false);
            SSF_ASSERT((scheme == 0u) && (alert == SSF_TLS_ALERT_ILLEGAL_PARAMETER));
        }
        /* A malformed request is still refused with its alert */
        SSF_ASSERT(_SSFTLSCChooseClientSchemeForTest(crBad, sizeof(crBad), SSF_PKEY_TYPE_P256,
                                                     &scheme, &alert) == false);
        SSF_ASSERT(alert == SSF_TLS_ALERT_DECODE_ERROR);
#undef SSF_TLSC_UT_CS
    }

    /* ---- The client Certificate message, streamed in pieces ---- */
    SSF_ASSERT(SSFTLSCSetClientCert(s, chain2, lens2, 2u, &kP256));
    len = 0;
    want[len++] = 11u;                                                     /* certificate */
    {
        size_t body = (1u + 3u + (3u + sizeof(_utClientP256Cert) + 2u) +
                       (3u + sizeof(_utClientIntCert) + 2u));
        size_t list = (body - 4u);

        want[len++] = (uint8_t)(body >> 16); want[len++] = (uint8_t)(body >> 8);
        want[len++] = (uint8_t)body;
        want[len++] = 0u;                                                  /* empty context */
        want[len++] = (uint8_t)(list >> 16); want[len++] = (uint8_t)(list >> 8);
        want[len++] = (uint8_t)list;
    }
    want[len++] = 0u; want[len++] = (uint8_t)(sizeof(_utClientP256Cert) >> 8);
    want[len++] = (uint8_t)(sizeof(_utClientP256Cert) & 0xFFu);
    memcpy(&want[len], _utClientP256Cert, sizeof(_utClientP256Cert));
    len += sizeof(_utClientP256Cert);
    want[len++] = 0u; want[len++] = 0u;                                    /* no extensions */
    want[len++] = 0u; want[len++] = (uint8_t)(sizeof(_utClientIntCert) >> 8);
    want[len++] = (uint8_t)(sizeof(_utClientIntCert) & 0xFFu);
    memcpy(&want[len], _utClientIntCert, sizeof(_utClientIntCert));
    len += sizeof(_utClientIntCert);
    want[len++] = 0u; want[len++] = 0u;
    SSF_ASSERT(_SSFTLSCClientCertMsgLenForTest(s) == len);
    {
        static const size_t steps[] = { 1u, 3u, 7u, 64u, 437u, 1024u };
        size_t k;

        for (k = 0; k < (sizeof(steps) / sizeof(steps[0])); k++)
        {
            memset(msg, 0xAA, sizeof(msg));
            for (off = 0; off < len; off += i)
            {
                i = (((len - off) < steps[k]) ? (len - off) : steps[k]);

                _SSFTLSCClientCertMsgCopyForTest(s, off, &msg[off], i);
            }
            SSF_ASSERT(memcmp(msg, want, len) == 0);
        }
    }

    /* ---- CertificateVerify: signed over the client context, verifiable by the leaf key ---- */
    for (i = 0; i < sizeof(th); i++) th[i] = (uint8_t)(0xA0u + i);
#define SSF_TLSC_UT_CV_SIGN(cert, key, scheme, thLen) do { \
    SSF_ASSERT(_SSFTLSCUTSetOne(s, (cert), sizeof(cert), (key))); \
    SSF_ASSERT(_SSFTLSCSignClientCVForTest(s, (scheme), th, (thLen), msg, sizeof(msg), &len)); \
    _SSFTLSCUTCheckClientCV(msg, len, (scheme), th, (thLen), (cert), sizeof(cert), (key)); \
    } while (0)
    SSF_TLSC_UT_CV_SIGN(_utClientP256Cert, &kP256, SSF_TLS_SIG_ECDSA_SECP256R1_SHA256, 32u);
    SSF_TLSC_UT_CV_SIGN(_utClientP256Cert, &kP256, SSF_TLS_SIG_ECDSA_SECP256R1_SHA256, 48u);
    SSF_TLSC_UT_CV_SIGN(_utClientP384Cert, &kP384, SSF_TLS_SIG_ECDSA_SECP384R1_SHA384, 32u);
    SSF_TLSC_UT_CV_SIGN(_utClientP256Cert, &kRaw256, SSF_TLS_SIG_ECDSA_SECP256R1_SHA256, 32u);
    SSF_TLSC_UT_CV_SIGN(_utClientP384Cert, &kRaw384, SSF_TLS_SIG_ECDSA_SECP384R1_SHA384, 48u);
    SSF_TLSC_UT_CV_SIGN(_utClientEd25519Cert, &kEd, SSF_TLS_SIG_ED25519, 32u);
    SSF_TLSC_UT_CV_SIGN(_utClientEd25519Cert, &kEd, SSF_TLS_SIG_ED25519, 48u);
#if _UT_TLSC_HAS_PSS
    SSF_TLSC_UT_CV_SIGN(_utClientRSA2048Cert, &kRsa, SSF_TLS_SIG_RSA_PSS_RSAE_SHA256, 32u);
    SSF_TLSC_UT_CV_SIGN(_utClientRSA2048Cert, &kRsa, SSF_TLS_SIG_RSA_PSS_RSAE_SHA384, 48u);
#endif /* _UT_TLSC_HAS_PSS */
#undef SSF_TLSC_UT_CV_SIGN
    /* A scheme the key cannot make, and an output too small, are refused */
    SSF_ASSERT(_SSFTLSCUTSetOne(s, _utClientP256Cert, sizeof(_utClientP256Cert), &kP256));
    SSF_ASSERT(_SSFTLSCSignClientCVForTest(s, SSF_TLS_SIG_ED25519, th, 32u, msg, sizeof(msg),
                                           &len) == false);
    SSF_ASSERT(_SSFTLSCSignClientCVForTest(s, SSF_TLS_SIG_ECDSA_SECP256R1_SHA256, th, 32u, msg,
                                           16u, &len) == false);

    SSFTLSCDeInit(s);
    SSFPKeyWipe(&kRaw256);
    SSFPKeyWipe(&kRaw384);
    SSFPKeyWipe(&kP256);
    SSFPKeyWipe(&kP384);
    SSFPKeyWipe(&kEd);
    SSFPKeyWipe(&kRsa);
}

#if _UT_TLSC_NOSIGN_EC || _UT_TLSC_NOSIGN_RSA
/* --------------------------------------------------------------------------------------------- */
/* Client certificate: a key the build cannot sign a CertificateVerify with is refused.          */
/* --------------------------------------------------------------------------------------------- */
static void _SSFTLSCUTClientCertNoSign(void)
{
    static SSFPKey_t kEd;
    static SSFPKey_t k;
    SSFTLSCSession_t *s = &_utSession2;

    SSF_ASSERT(SSFPKeyDecodeDER(_utClientEd25519Key, sizeof(_utClientEd25519Key), &kEd));
    SSFTLSCInit(s, &_utSock.transport, NULL);

    /* Refused, and what was set before is cleared, as for any refusal */
#define SSF_TLSC_UT_NOSIGN(cert, keyDer) do { \
    SSF_ASSERT(SSFPKeyDecodeDER((keyDer), sizeof(keyDer), &k)); \
    SSF_ASSERT(_SSFTLSCUTSetOne(s, _utClientEd25519Cert, sizeof(_utClientEd25519Cert), &kEd)); \
    SSF_ASSERT(_SSFTLSCUTSetOne(s, (cert), sizeof(cert), &k) == false); \
    SSF_ASSERT((s->clientChainCount == 0u) && (s->clientKey == NULL)); \
    SSFPKeyWipe(&k); } while (0)
#if _UT_TLSC_NOSIGN_EC
    SSF_TLSC_UT_NOSIGN(_utClientP256Cert, _utClientP256Key);       /* No ECDSA signing */
#if SSF_EC_CONFIG_ENABLE_P384 == 1
    SSF_TLSC_UT_NOSIGN(_utClientP384Cert, _utClientP384Key);
#endif
#endif
#if _UT_TLSC_NOSIGN_RSA
    SSF_TLSC_UT_NOSIGN(_utClientRSA2048Cert, _utClientRSA2048Key); /* No RSA-PSS signing */
#endif
#undef SSF_TLSC_UT_NOSIGN

    SSFTLSCDeInit(s);
    SSFPKeyWipe(&kEd);
}
#endif /* _UT_TLSC_NOSIGN_EC || _UT_TLSC_NOSIGN_RSA */

/* --------------------------------------------------------------------------------------------- */
/* Item D: each chain verification failure gets its RFC 8446 6.2 alert.                          */
/* --------------------------------------------------------------------------------------------- */
static void _SSFTLSCUTChainAlert(void)
{
    static const struct
    {
        SSFX509VerifyCode_t code;
        uint8_t alert;
    } map[] =
    {
        { SSF_X509_VERIFY_ERR_PARSE,            42u },  /* bad_certificate */
        { SSF_X509_VERIFY_ERR_SIG_ALG_MISMATCH, 42u },
        { SSF_X509_VERIFY_ERR_SIGNATURE,        42u },
        { SSF_X509_VERIFY_ERR_KEY_ID_MISMATCH,  42u },
        { SSF_X509_VERIFY_ERR_HOSTNAME,         42u },  /* As OpenSSL and GnuTLS send */
        { SSF_X509_VERIFY_ERR_VERSION,          43u },  /* unsupported_certificate */
        { SSF_X509_VERIFY_ERR_CRITICAL_EXT,     43u },
        { SSF_X509_VERIFY_ERR_LEAF_KEY,         43u },
        { SSF_X509_VERIFY_ERR_NOT_YET_VALID,    45u },  /* certificate_expired */
        { SSF_X509_VERIFY_ERR_EXPIRED,          45u },
        { SSF_X509_VERIFY_ERR_NOT_CA,           46u },  /* certificate_unknown */
        { SSF_X509_VERIFY_ERR_CA_KEY_USAGE,     46u },
        { SSF_X509_VERIFY_ERR_PATH_LEN,         46u },
        { SSF_X509_VERIFY_ERR_NAME_CONSTRAINTS, 46u },
        { SSF_X509_VERIFY_ERR_EKU,              46u },
        { SSF_X509_VERIFY_ERR_LEAF_KEY_USAGE,   46u },
        { SSF_X509_VERIFY_ERR_UNKNOWN_CA,       48u },  /* unknown_ca */
    };
    size_t i;

    /* Every failure code is listed once */
    SSF_ASSERT((sizeof(map) / sizeof(map[0])) == (size_t)(SSF_X509_VERIFY_MAX - 1));
    for (i = 0; i < (sizeof(map) / sizeof(map[0])); i++)
    {
        SSF_ASSERT(_SSFTLSCChainAlertForTest(map[i].code) == map[i].alert);
    }
    /* A code that is not a failure is a caller error, not an alert */
    SSF_ASSERT_TEST(_SSFTLSCChainAlertForTest(SSF_X509_VERIFY_OK));
}

/* --------------------------------------------------------------------------------------------- */
/* CertificateVerify scheme to leaf key matching, and chain alerts.                              */
/* --------------------------------------------------------------------------------------------- */
static void _SSFTLSCUTSchemeMatchesKey(void)
{
    /* A scheme whose primitive is compiled out matches no key */
    static const struct
    {
        uint16_t scheme;
        SSFTLSRecLeafKey_t key;
    } ok[] = {
#if SSF_EC_CONFIG_ENABLE_P256 == 1
        { SSF_TLS_SIG_ECDSA_SECP256R1_SHA256, SSF_TLSREC_LEAF_KEY_P256 },
#endif
#if SSF_EC_CONFIG_ENABLE_P384 == 1
        { SSF_TLS_SIG_ECDSA_SECP384R1_SHA384, SSF_TLSREC_LEAF_KEY_P384 },
#endif
#if _UT_TLSC_HAS_PSS
        { SSF_TLS_SIG_RSA_PSS_RSAE_SHA256, SSF_TLSREC_LEAF_KEY_RSA },
        { SSF_TLS_SIG_RSA_PSS_RSAE_SHA384, SSF_TLSREC_LEAF_KEY_RSA },
#endif
#if (SSF_TLSC_CONFIG_MLDSA != 0u) && (SSF_MLDSA_CONFIG_ENABLE_44 == 1)
        { SSF_TLS_SIG_MLDSA44, SSF_TLSREC_LEAF_KEY_MLDSA44 },
#endif
#if (SSF_TLSC_CONFIG_MLDSA != 0u) && (SSF_MLDSA_CONFIG_ENABLE_65 == 1)
        { SSF_TLS_SIG_MLDSA65, SSF_TLSREC_LEAF_KEY_MLDSA65 },
#endif
#if (SSF_TLSC_CONFIG_MLDSA != 0u) && (SSF_MLDSA_CONFIG_ENABLE_87 == 1)
        { SSF_TLS_SIG_MLDSA87, SSF_TLSREC_LEAF_KEY_MLDSA87 },
#endif
        { SSF_TLS_SIG_ED25519, SSF_TLSREC_LEAF_KEY_ED25519 } };
    static const uint16_t schemes[] = { SSF_TLS_SIG_ECDSA_SECP256R1_SHA256,
        SSF_TLS_SIG_ECDSA_SECP384R1_SHA384, SSF_TLS_SIG_RSA_PSS_RSAE_SHA256,
        SSF_TLS_SIG_RSA_PSS_RSAE_SHA384, SSF_TLS_SIG_ED25519, SSF_TLS_SIG_MLDSA44,
        SSF_TLS_SIG_MLDSA65, SSF_TLS_SIG_MLDSA87, 0x0907u };
    static const SSFTLSRecLeafKey_t keys[] = { SSF_TLSREC_LEAF_KEY_UNKNOWN,
        SSF_TLSREC_LEAF_KEY_P256, SSF_TLSREC_LEAF_KEY_P384, SSF_TLSREC_LEAF_KEY_RSA,
        SSF_TLSREC_LEAF_KEY_ED25519, SSF_TLSREC_LEAF_KEY_MLDSA44, SSF_TLSREC_LEAF_KEY_MLDSA65,
        SSF_TLSREC_LEAF_KEY_MLDSA87 };
    size_t i;
    size_t j;
    size_t k;

    /* Exactly the listed pairs match; every other scheme x key pair is refused */
    for (i = 0; i < (sizeof(schemes) / sizeof(schemes[0])); i++)
    {
        for (j = 0; j < (sizeof(keys) / sizeof(keys[0])); j++)
        {
            bool want = false;

            for (k = 0; k < (sizeof(ok) / sizeof(ok[0])); k++)
            { if ((ok[k].scheme == schemes[i]) && (ok[k].key == keys[j])) want = true; }
            SSF_ASSERT(_SSFTLSCSchemeMatchesKeyForTest(schemes[i], keys[j]) == want);
        }
    }
}

/* --------------------------------------------------------------------------------------------- */
/* ALPN (RFC 7301): SSFTLSCSetALPN() validation, EncryptedExtensions and SSFTLSCGetALPN().       */
/* --------------------------------------------------------------------------------------------- */
#define SSF_TLSC_UT_EE_ALPN(s, body, wantAlert, wantProto) do { \
    uint8_t _a = 0xffu; \
    bool _ok = _SSFTLSCParseEncryptedExtensionsAlpnForTest((s), (body), sizeof(body), &_a); \
    SSF_ASSERT(_ok == ((wantAlert) == 0u)); \
    SSF_ASSERT(_a == (wantAlert)); \
    SSF_ASSERT(SSFTLSCGetALPN(s) == NULL);    /* Not before the handshake completes */ \
    (s)->hsState = SSF_TLSC_HS_COMPLETE; \
    SSF_ASSERT(SSFTLSCGetALPN(s) == (_ok ? (wantProto) : NULL)); \
    (s)->hsState = SSF_TLSC_HS_IDLE; } while (0)

/* ALPN answers, each in an EncryptedExtensions body */
static const uint8_t _utEeAlpnAws[]   = { 0x00, 0x15, 0x00, 0x10, 0x00, 0x11, 0x00, 0x0f, 0x0e,
                                          'x', '-', 'a', 'm', 'z', 'n', '-', 'm', 'q', 't', 't',
                                          '-', 'c', 'a' };
static const uint8_t _utEeAlpnMqtt[]  = { 0x00, 0x0f, 0x00, 0x00, 0x00, 0x00,     /* SNI ack too */
                                          0x00, 0x10, 0x00, 0x07, 0x00, 0x05, 0x04,
                                          'm', 'q', 't', 't' };
/* Not one the client offered: a prefix, a longer name, a different one */
static const uint8_t _utEeAlpnPrefix[] = { 0x00, 0x0a, 0x00, 0x10, 0x00, 0x06, 0x00, 0x04, 0x03,
                                           'm', 'q', 't' };
static const uint8_t _utEeAlpnLonger[] = { 0x00, 0x0c, 0x00, 0x10, 0x00, 0x08, 0x00, 0x06, 0x05,
                                           'm', 'q', 't', 't', 's' };
static const uint8_t _utEeAlpnSameLen[] = { 0x00, 0x0b, 0x00, 0x10, 0x00, 0x07, 0x00, 0x05, 0x04,
                                            'm', 'q', 't', 'z' };
static const uint8_t _utEeAlpnH2[]    = { 0x00, 0x09, 0x00, 0x10, 0x00, 0x05, 0x00, 0x03, 0x02,
                                          'h', '2' };
static const uint8_t _utEeAlpnDup[]   = { 0x00, 0x16, 0x00, 0x10, 0x00, 0x07, 0x00, 0x05, 0x04,
                                          'm', 'q', 't', 't',
                                          0x00, 0x10, 0x00, 0x07, 0x00, 0x05, 0x04,
                                          'm', 'q', 't', 't' };
/* Framing: not exactly one non-empty ProtocolName filling the extension */
static const uint8_t _utEeAlpnTwo[]   = { 0x00, 0x0e, 0x00, 0x10, 0x00, 0x0a, 0x00, 0x08,
                                          0x04, 'm', 'q', 't', 't', 0x02, 'h', '2' };
static const uint8_t _utEeAlpnEmptyName[] = { 0x00, 0x07, 0x00, 0x10, 0x00, 0x03, 0x00, 0x01,
                                              0x00 };
static const uint8_t _utEeAlpnEmptyList[] = { 0x00, 0x06, 0x00, 0x10, 0x00, 0x02, 0x00, 0x00 };
static const uint8_t _utEeAlpnNoList[] = { 0x00, 0x04, 0x00, 0x10, 0x00, 0x00 };
static const uint8_t _utEeAlpnListLen[] = { 0x00, 0x0b, 0x00, 0x10, 0x00, 0x07, 0x00, 0x06,
                                            0x04, 'm', 'q', 't', 't' };
static const uint8_t _utEeAlpnNameLen[] = { 0x00, 0x0b, 0x00, 0x10, 0x00, 0x07, 0x00, 0x05,
                                            0x05, 'm', 'q', 't', 't' };
static const uint8_t _utEeAlpnShortNm[] = { 0x00, 0x0b, 0x00, 0x10, 0x00, 0x07, 0x00, 0x05,
                                            0x03, 'm', 'q', 't', 't' };

/* --------------------------------------------------------------------------------------------- */
/* ALPN: SSFTLSCSetALPN() validation, EncryptedExtensions answer, SSFTLSCGetALPN().              */
/* --------------------------------------------------------------------------------------------- */
static void _SSFTLSCUTAlpn(void)
{
    static const char *const both[] = { "x-amzn-mqtt-ca", "mqtt" };
    static const char *const one[] = { "mqtt" };
    static const char *const withNull[] = { "mqtt", NULL };
    static const char *const withEmpty[] = { "mqtt", "" };
    /* 255 bytes is the longest ProtocolName; 256 is too long */
    static char n255[256];
    static char n256[257];
    static const char *list255[1];
    static const char *list256[1];
    /* Names filling SSF_TLS_CONFIG_MAX_ALPN_LEN exactly, and one byte over */
    static char fill[SSF_TLS_CONFIG_MAX_ALPN_LEN];
    static char over[SSF_TLS_CONFIG_MAX_ALPN_LEN + 1u];
    static const char *listFill[1];
    static const char *listOver[1];
    SSFTLSCSession_t *s = &_utSession2;

    memset(n255, 'a', 255); n255[255] = 0;
    memset(n256, 'a', 256); n256[256] = 0;
    list255[0] = n255;
    list256[0] = n256;
    memset(fill, 'f', sizeof(fill) - 1u); fill[sizeof(fill) - 1u] = 0;
    memset(over, 'o', sizeof(over) - 1u); over[sizeof(over) - 1u] = 0;
    listFill[0] = fill;
    listOver[0] = over;
    SSFTLSCInit(s, &_utSock.transport, NULL);

    /* ---- SSFTLSCSetALPN validation; a rejected list leaves none set ---- */
    SSF_ASSERT((s->alpnCount == 0u) && (SSFTLSCGetALPN(s) == NULL));
    SSF_ASSERT(SSFTLSCSetALPN(s, both, 2u));
    SSF_ASSERT((s->alpnProtos == both) && (s->alpnCount == 2u));
    SSF_ASSERT(SSFTLSCSetALPN(s, NULL, 0u));                          /* Cleared */
    SSF_ASSERT((s->alpnProtos == NULL) && (s->alpnCount == 0u));
    SSF_ASSERT(SSFTLSCSetALPN(s, one, 1u));
    SSF_ASSERT(SSFTLSCSetALPN(s, both, 0u) == false);                 /* Mismatched clear */
    SSF_ASSERT(s->alpnCount == 0u);
    SSF_ASSERT(SSFTLSCSetALPN(s, one, 1u));
    SSF_ASSERT(SSFTLSCSetALPN(s, NULL, 1u) == false);
    SSF_ASSERT(s->alpnCount == 0u);
    SSF_ASSERT(SSFTLSCSetALPN(s, withNull, 2u) == false);
    SSF_ASSERT(SSFTLSCSetALPN(s, withEmpty, 2u) == false);
    SSF_ASSERT(SSFTLSCSetALPN(s, list256, 1u) == false);
    SSF_ASSERT(s->alpnCount == 0u);
    SSF_ASSERT(SSFTLSCSetALPN(s, listOver, 1u) == false);
    SSF_ASSERT(SSFTLSCSetALPN(s, listFill, 1u));
#if SSF_TLS_CONFIG_MAX_ALPN_LEN >= 256u
    SSF_ASSERT(SSFTLSCSetALPN(s, list255, 1u));
#else
    SSF_ASSERT(SSFTLSCSetALPN(s, list255, 1u) == false);
#endif

    /* ---- EncryptedExtensions: exactly one offered name; GetALPN returns the caller's string -- */
    SSF_ASSERT(SSFTLSCSetALPN(s, both, 2u));
    SSF_TLSC_UT_EE_ALPN(s, _utEeAlpnAws, 0u, both[0]);
    SSF_TLSC_UT_EE_ALPN(s, _utEeAlpnMqtt, 0u, both[1]);
    SSF_TLSC_UT_EE_ALPN(s, _utEeEmpty, 0u, NULL);                    /* Server chose none */
    SSF_TLSC_UT_EE_ALPN(s, _utEeAlpnPrefix, SSF_TLS_ALERT_ILLEGAL_PARAMETER, NULL);
    SSF_TLSC_UT_EE_ALPN(s, _utEeAlpnLonger, SSF_TLS_ALERT_ILLEGAL_PARAMETER, NULL);
    SSF_TLSC_UT_EE_ALPN(s, _utEeAlpnH2, SSF_TLS_ALERT_ILLEGAL_PARAMETER, NULL);
    SSF_TLSC_UT_EE_ALPN(s, _utEeAlpnSameLen, SSF_TLS_ALERT_ILLEGAL_PARAMETER, NULL);
    SSF_TLSC_UT_EE_ALPN(s, _utEeAlpnDup, SSF_TLS_ALERT_ILLEGAL_PARAMETER, NULL);
    SSF_TLSC_UT_EE_ALPN(s, _utEeAlpnTwo, SSF_TLS_ALERT_DECODE_ERROR, NULL);
    SSF_TLSC_UT_EE_ALPN(s, _utEeAlpnEmptyName, SSF_TLS_ALERT_DECODE_ERROR, NULL);
    SSF_TLSC_UT_EE_ALPN(s, _utEeAlpnEmptyList, SSF_TLS_ALERT_DECODE_ERROR, NULL);
    SSF_TLSC_UT_EE_ALPN(s, _utEeAlpnNoList, SSF_TLS_ALERT_DECODE_ERROR, NULL);
    SSF_TLSC_UT_EE_ALPN(s, _utEeAlpnListLen, SSF_TLS_ALERT_DECODE_ERROR, NULL);
    SSF_TLSC_UT_EE_ALPN(s, _utEeAlpnNameLen, SSF_TLS_ALERT_DECODE_ERROR, NULL);
    SSF_TLSC_UT_EE_ALPN(s, _utEeAlpnShortNm, SSF_TLS_ALERT_DECODE_ERROR, NULL);
    /* A failed parse leaves no choice behind */
    SSF_TLSC_UT_EE_ALPN(s, _utEeAlpnMqtt, 0u, both[1]);
    SSF_TLSC_UT_EE_ALPN(s, _utEeAlpnH2, SSF_TLS_ALERT_ILLEGAL_PARAMETER, NULL);
    /* A choice made, then the handshake fails: none reported */
    SSF_TLSC_UT_EE_ALPN(s, _utEeAlpnMqtt, 0u, both[1]);
    s->hsState = SSF_TLSC_HS_ERROR;
    SSF_ASSERT(SSFTLSCGetALPN(s) == NULL);
    s->hsState = SSF_TLSC_HS_IDLE;
    /* Only the second name offered */
    SSF_ASSERT(SSFTLSCSetALPN(s, one, 1u));
    SSF_TLSC_UT_EE_ALPN(s, _utEeAlpnMqtt, 0u, one[0]);
    SSF_TLSC_UT_EE_ALPN(s, _utEeAlpnAws, SSF_TLS_ALERT_ILLEGAL_PARAMETER, NULL);
    /* Setting a new list forgets the last connection's choice */
    SSF_TLSC_UT_EE_ALPN(s, _utEeAlpnMqtt, 0u, one[0]);
    SSF_ASSERT(SSFTLSCSetALPN(s, both, 2u));
    SSF_ASSERT(SSFTLSCGetALPN(s) == NULL);
    /* None offered: an ALPN answer is unsupported_extension */
    SSF_ASSERT(SSFTLSCSetALPN(s, NULL, 0u));
    SSF_TLSC_UT_EE_ALPN(s, _utEeAlpnMqtt, SSF_TLS_ALERT_UNSUPPORTED_EXT, NULL);
    SSF_TLSC_UT_EE_ALPN(s, _utEeSniAck, 0u, NULL);

    /* ---- The list survives a connection reset; the choice does not ---- */
    SSF_ASSERT(SSFTLSCSetALPN(s, both, 2u));
    SSF_TLSC_UT_EE_ALPN(s, _utEeAlpnMqtt, 0u, both[1]);
    s->transport.close(&s->transport);
    SSF_ASSERT((s->alpnProtos == both) && (s->alpnCount == 2u));
    SSF_ASSERT(s->alpnChosen == 0u);

    /* ---- Called while open: a programming error ---- */
    s->hsState = SSF_TLSC_HS_COMPLETE;
    SSF_ASSERT_TEST(SSFTLSCSetALPN(s, one, 1u));
    SSF_ASSERT_TEST(SSFTLSCSetClientCert(s, NULL, NULL, 0u, NULL));
    SSF_ASSERT_TEST(SSFTLSCSetUnauthenticated(s, true));
    s->hsState = SSF_TLSC_HS_IDLE;
    SSFTLSCDeInit(s);

    /* ---- The largest ClientHello1: 255-byte host name and full ALPN list ---- */
    {
        static char host[SSF_TLSC_MAX_HOST_SIZE];
        SSFNetIOResult_t r = SSF_NET_IO_WANT_READ;
        uint8_t k;

        memset(host, 'h', sizeof(host) - 1u); host[sizeof(host) - 1u] = 0;
        SSFTLSCInit(s, &_utFake, NULL);
        SSFTLSCSetUnauthenticated(s, true);
        SSF_ASSERT(SSFTLSCSetALPN(s, listFill, 1u));
        _utFakeInLen = 0;
        _utFakeInPos = 0;
        _utFakeOutLen = 0;
        SSF_ASSERT(s->transport.open(&s->transport, host, sizeof(host), 443u));
        for (k = 0; (k < 20u) && (_utFakeOutLen == 0u) && (r != SSF_NET_IO_ERROR); k++)
        { r = s->transport.pollOpen(&s->transport); }
        SSF_ASSERT(_utFakeOutLen > 0u);
        /* One plaintext record holds it: header, then the whole message */
        SSF_ASSERT((_utFakeOut[0] == SSF_TLS_CT_HANDSHAKE) &&
                   ((((size_t)_utFakeOut[3] << 8) | _utFakeOut[4]) == s->hsScratchLen) &&
                   (_utFakeOutLen >= (5u + s->hsScratchLen)));
        SSF_ASSERT(sizeof(s->hsScratch.clientHello) == SSF_TLSC_CH_SIZE);
        /* Exact for a full build; each compiled-out group or scheme drops 2 bytes, and each */
        /* share not sent its entry (P-384: 101; with only the hybrid share, X25519: 36)      */
        SSF_ASSERT(s->hsScratchLen ==
                   (SSF_TLSC_CH1_MAX_NO_ALPN + 6u + SSF_TLS_CONFIG_MAX_ALPN_LEN -
                    (2u * (_UT_TLSC_NO(SSF_EC_CONFIG_ENABLE_P256) +
                           _UT_TLSC_NO(SSF_EC_CONFIG_ENABLE_P384))) -
                    (2u * (_UT_TLSC_NO(SSF_EC_CONFIG_ENABLE_P256) +
                           _UT_TLSC_NO(SSF_EC_CONFIG_ENABLE_P384) +
                           (2u * _UT_TLSC_NO(_UT_TLSC_HAS_PSS)) +
                           (3u * _UT_TLSC_NO(_UT_TLSC_HAS_PKCS1)))) -
                    (101u * (((SSF_EC_CONFIG_ENABLE_P384 != 1) || _UT_TLSC_PQ_ONLY) ? 1u : 0u)) -
                    (36u * (_UT_TLSC_PQ_ONLY ? 1u : 0u))));
#if (SSF_TLSC_CONFIG_MAX_HRR_COOKIE != 0u) && \
    ((SSF_TLSC_CONFIG_GROUP_SECP384R1MLKEM1024 == 1u) || \
     (SSF_TLSC_CONFIG_GROUP_SECP256R1MLKEM768 == 1u) || \
     (SSF_TLSC_CONFIG_GROUP_X25519MLKEM768 == 1u) || (SSF_EC_CONFIG_ENABLE_P256 == 1))
        /* An HRR to the longest group it may ask for, with the promised cookie: ClientHello2 */
        /* goes out whole (audit T19)                                                         */
        {
            static uint8_t hrr[512u + SSF_TLSC_CONFIG_MAX_HRR_COOKIE];
            SSFTLSCUTClientHello_t ch1;
            size_t hrrLen;
            size_t at = _utFakeOutLen;
            uint16_t group;

            /* The largest ClientHello1 with the promised cookie added fits too */
            SSF_ASSERT((s->hsScratchLen + 6u + SSF_TLSC_CONFIG_MAX_HRR_COOKIE) <=
                       SSF_TLSC_CH_SIZE);
            group = (SSF_TLSC_CONFIG_GROUP_SECP384R1MLKEM1024 == 1u) ?
                    SSF_TLS_GROUP_SECP384R1MLKEM1024 :
                    (SSF_TLSC_CONFIG_GROUP_SECP256R1MLKEM768 == 1u) ?
                    SSF_TLS_GROUP_SECP256R1MLKEM768 :
                    (SSF_TLSC_CONFIG_GROUP_X25519MLKEM768 == 1u) ?
                    SSF_TLS_GROUP_X25519MLKEM768 : SSF_TLS_GROUP_SECP256R1;
            _SSFTLSCUTParseClientHello(_utFakeOut, 5u + s->hsScratchLen, &ch1);
            hrrLen = _SSFTLSCUTBuildHrrGroup(hrr, sizeof(hrr), &ch1,
                                             SSF_TLS_CS_AES_128_GCM_SHA256,
                                             SSF_TLSC_CONFIG_MAX_HRR_COOKIE, group);
            memcpy(_utFakeIn, hrr, hrrLen);
            _utFakeInLen = hrrLen;
            for (k = 0; (k < 40u) && (_utFakeInPos < _utFakeInLen) && (r != SSF_NET_IO_ERROR);
                 k++)
            { r = s->transport.pollOpen(&s->transport); }
            for (k = 0; (k < 40u) && (r != SSF_NET_IO_ERROR) &&
                        ((at >= _utFakeOutLen) || (_utFakeOut[at] != SSF_TLS_CT_HANDSHAKE));
                 k++)
            {
                /* Skip a compatibility change_cipher_spec sent after the HRR */
                if ((at < _utFakeOutLen) && (_utFakeOut[at] == SSF_TLS_CT_CHANGE_CIPHER))
                { at += 6u; }
                else { r = s->transport.pollOpen(&s->transport); }
            }
            SSF_ASSERT(r != SSF_NET_IO_ERROR);
            SSF_ASSERT((at < _utFakeOutLen) && (_utFakeOut[at] == SSF_TLS_CT_HANDSHAKE) &&
                       (_utFakeOut[at + 5u] == SSF_TLS_HS_CLIENT_HELLO));
            SSF_ASSERT(s->hsScratchLen <= SSF_TLSC_CH_SIZE);
        }
#endif
        s->transport.close(&s->transport);
        SSFTLSCDeInit(s);
    }

    /* ---- A host's trailing dot: the connection gets it, SNI and names do not (audit T20) ---- */
    {
        static const struct { const char *host; const char *tlsHost; bool isSni; } dots[] = {
            { "example.com.", "example.com", true },
            { "1.2.3.4.", "1.2.3.4", false },
            { "example.com", "example.com", true } };
        SSFTLSCUTClientHello_t ch1;
        SSFNetIOResult_t r;
        uint8_t i;
        uint8_t k;
        int e;

        for (i = 0; i < (uint8_t)(sizeof(dots) / sizeof(dots[0])); i++)
        {
            SSFTLSCInit(s, &_utFake, NULL);
            SSFTLSCSetUnauthenticated(s, true);
            _utFakeInLen = 0;
            _utFakeInPos = 0;
            _utFakeOutLen = 0;
            r = SSF_NET_IO_WANT_READ;
            SSF_ASSERT(s->transport.open(&s->transport, dots[i].host,
                                         strlen(dots[i].host) + 1u, 443u));
            SSF_ASSERT(strcmp(_utFakeOpenHost, dots[i].host) == 0);
            SSF_ASSERT(strcmp(s->host, dots[i].tlsHost) == 0);
            for (k = 0; (k < 20u) && (_utFakeOutLen == 0u) && (r != SSF_NET_IO_ERROR); k++)
            { r = s->transport.pollOpen(&s->transport); }
            SSF_ASSERT(_utFakeOutLen > 0u);
            _SSFTLSCUTParseClientHello(_utFakeOut, 5u + s->hsScratchLen, &ch1);
            e = _SSFTLSCUTFindExt(&ch1, SSF_TLS_EXT_SERVER_NAME);
            SSF_ASSERT((e >= 0) == dots[i].isSni);
            /* server_name: list length, type host_name, name length, the name without a dot */
            if (dots[i].isSni)
            {
                SSF_ASSERT(ch1.extLen[e] == (5u + strlen(dots[i].tlsHost)));
                SSF_ASSERT(memcmp(&ch1.extData[e][5], dots[i].tlsHost,
                                  strlen(dots[i].tlsHost)) == 0);
            }
            s->transport.close(&s->transport);
            SSFTLSCDeInit(s);
        }
        /* Only one root dot: "." and a trailing empty label are refused */
        SSFTLSCInit(s, &_utFake, NULL);
        SSFTLSCSetUnauthenticated(s, true);
        SSF_ASSERT(!s->transport.open(&s->transport, ".", sizeof("."), 443u));
        SSF_ASSERT(!s->transport.open(&s->transport, "example.com..", sizeof("example.com.."),
                                      443u));
        SSFTLSCDeInit(s);
    }

    /* ---- no_application_protocol is traced; the text holds whether or not ALPN was offered */
    {
        static const uint8_t alert[] = { 2u, SSF_TLS_ALERT_NO_APPLICATION_PROTOCOL };
        uint8_t buf[16];
        size_t n;

        _UTAppSession(s);
        SSFTLSCSetTrace(s, _SSFTLSCUTWarnTrace, NULL);
        _utWarn[0] = 0;
        _UTSrvRecord(SSF_TLS_CT_ALERT, alert, sizeof(alert));
        SSF_ASSERT(s->transport.recv(&s->transport, buf, sizeof(buf), &n) == SSF_NET_IO_ERROR);
        SSF_ASSERT(_SSFTLSCUTIsWarned("Server requires an ALPN protocol the client did not offer "
                                      "(no_application_protocol)"));
        SSFTLSCDeInit(s);
        SSFTLSRecordStateDeInit(&_utSrvSend);
        SSFTLSRecordStateDeInit(&_utSrvRecv);
    }
    SSFTLSCInit(s, &_utSock.transport, NULL);
    s->hsState = SSF_TLSC_HS_IDLE;
    SSFTLSCDeInit(s);
    SSF_ASSERT_TEST(SSFTLSCGetALPN(s));
}

/* --------------------------------------------------------------------------------------------- */
/* Plaintext record length (RFC 8446 5.1): over 2^14 record_overflow, over buffer internal.      */
/* --------------------------------------------------------------------------------------------- */
static bool _utPreKeyTrace;                /* Capture the session's trace into _utWarn */

/* --------------------------------------------------------------------------------------------- */
/* Returns the pre-key alert for a record of type ct and len zero bytes.                         */
/* --------------------------------------------------------------------------------------------- */
static uint8_t _UTPreKeyRecordAlert(uint8_t ct, size_t len)
{
    SSFTLSCSession_t *s = &_utSession2;
    SSFNetTransport_t *t = &s->transport;
    SSFNetIOResult_t r = SSF_NET_IO_WANT_READ;
    uint16_t k;
    uint8_t alert;

    SSF_REQUIRE((5u + len) <= sizeof(_utFakeIn));

    SSFTLSCInit(s, &_utFake, NULL);
    if (_utPreKeyTrace) SSFTLSCSetTrace(s, _SSFTLSCUTWarnTrace, NULL);
    SSFTLSCSetUnauthenticated(s, true);
    _utFakeInLen = 0;
    _utFakeInPos = 0;
    _utFakeOutLen = 0;
    SSF_ASSERT(t->open(t, "localhost", sizeof("localhost"), 443u));
    for (k = 0; (k < 20u) && (_utFakeOutLen == 0u); k++) (void)t->pollOpen(t);
    SSF_ASSERT(_utFakeOutLen > 0u);                            /* ClientHello sent */
    memset(_utFakeIn, 0, 5u + len);
    _utFakeIn[0] = ct; _utFakeIn[1] = 0x03; _utFakeIn[2] = 0x03;
    _utFakeIn[3] = (uint8_t)(len >> 8); _utFakeIn[4] = (uint8_t)len;
    if (ct == SSF_TLS_CT_HANDSHAKE) _utFakeIn[5] = SSF_TLS_HS_SERVER_HELLO;
    _utFakeInLen = (5u + len);
    for (k = 0; (k < 100u) && ((r == SSF_NET_IO_WANT_READ) || (r == SSF_NET_IO_WANT_WRITE)); k++)
    {
        _utFakeOutLen = 0;
        r = t->pollOpen(t);
    }
    SSF_ASSERT(r == SSF_NET_IO_ERROR);
    /* The fatal alert, in plaintext: no keys yet */
    SSF_ASSERT((_utFakeOutLen == 7u) && (_utFakeOut[0] == SSF_TLS_CT_ALERT) &&
               (_utFakeOut[5] == 2u));
    alert = _utFakeOut[6];
    t->close(t);
    SSFTLSCDeInit(s);
    return alert;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns the alert the client sends for a plaintext handshake record of len bytes.             */
/* --------------------------------------------------------------------------------------------- */
static uint8_t _UTPlainRecordAlert(size_t len)
{
    return _UTPreKeyRecordAlert(SSF_TLS_CT_HANDSHAKE, len);
}

/* --------------------------------------------------------------------------------------------- */
/* Returns the alert recv() sets on a connected session for a record of type ct, len bytes.      */
/* --------------------------------------------------------------------------------------------- */
static uint8_t _UTAppRecordAlert(uint8_t ct, size_t len)
{
    SSFTLSCSession_t *s = &_utSession2;
    uint8_t buf[16];
    size_t n;
    uint8_t alert;

    SSF_REQUIRE((5u + len) <= sizeof(_utFakeIn));

    _UTAppSession(s);
    if (_utPreKeyTrace) SSFTLSCSetTrace(s, _SSFTLSCUTWarnTrace, NULL);
    memset(_utFakeIn, 0, 5u + len);
    _utFakeIn[0] = ct; _utFakeIn[1] = 0x03; _utFakeIn[2] = 0x03;
    _utFakeIn[3] = (uint8_t)(len >> 8); _utFakeIn[4] = (uint8_t)len;
    if ((ct == SSF_TLS_CT_CHANGE_CIPHER) && (len > 0u)) _utFakeIn[5] = 0x01u;
    _utFakeInLen = (5u + len);
    SSF_ASSERT(s->transport.recv(&s->transport, buf, sizeof(buf), &n) == SSF_NET_IO_ERROR);
    alert = s->rec.pendingAlert;
    SSFTLSCDeInit(s);
    SSFTLSRecordStateDeInit(&_utSrvSend);
    SSFTLSRecordStateDeInit(&_utSrvRecv);
    return alert;
}

/* --------------------------------------------------------------------------------------------- */
/* A wrong-type record is unexpected_message at the header, whatever its length.                 */
/* --------------------------------------------------------------------------------------------- */
static void _SSFTLSCUTRecordTypeFirst(void)
{
    size_t lens[4];
    uint8_t nLens = 3u;
    uint8_t i;

    lens[0] = 2u;
    lens[1] = 100u;
    lens[2] = (16384u + 2u + SSF_TLS_AEAD_TAG_SIZE);                 /* Over every maximum */
    if ((SSF_TLSC_CONFIG_MAX_RECV_RECORD + 2u + SSF_TLS_AEAD_TAG_SIZE) <
        (16384u + 2u + SSF_TLS_AEAD_TAG_SIZE))
    {
        lens[nLens++] = (SSF_TLSC_CONFIG_MAX_RECV_RECORD + 2u + SSF_TLS_AEAD_TAG_SIZE);
    }
    for (i = 0; i < nLens; i++)
    {
        /* No keys yet: application_data cannot be decrypted; change_cipher_spec is 1 byte */
        SSF_ASSERT(_UTPreKeyRecordAlert(SSF_TLS_CT_APPLICATION, lens[i]) ==
                   SSF_TLS_ALERT_UNEXPECTED_MSG);
        SSF_ASSERT(_UTPreKeyRecordAlert(SSF_TLS_CT_CHANGE_CIPHER, lens[i]) ==
                   SSF_TLS_ALERT_UNEXPECTED_MSG);
        /* Keys active: every record is protected; after the handshake no change_cipher_spec */
        SSF_ASSERT(_UTAppRecordAlert(SSF_TLS_CT_HANDSHAKE, lens[i]) ==
                   SSF_TLS_ALERT_UNEXPECTED_MSG);
        SSF_ASSERT(_UTAppRecordAlert(SSF_TLS_CT_ALERT, lens[i]) == SSF_TLS_ALERT_UNEXPECTED_MSG);
        SSF_ASSERT(_UTAppRecordAlert(SSF_TLS_CT_CHANGE_CIPHER, lens[i]) ==
                   SSF_TLS_ALERT_UNEXPECTED_MSG);
    }
    SSF_ASSERT(_UTAppRecordAlert(SSF_TLS_CT_CHANGE_CIPHER, 1u) == SSF_TLS_ALERT_UNEXPECTED_MSG);
    /* A one-byte change_cipher_spec during the handshake must be 0x01 */
    SSF_ASSERT(_UTPreKeyRecordAlert(SSF_TLS_CT_CHANGE_CIPHER, 1u) ==
               SSF_TLS_ALERT_UNEXPECTED_MSG);
#if SSF_TLS_CONFIG_ENABLE_TRACE == 1
    /* An unknown type, below change_cipher_spec or above application_data, is refused as */
    /* unknown before and after keys                                                      */
    {
        static const uint8_t unknown[4] = { 0u, 19u, 24u, 255u };

        _utPreKeyTrace = true;
        for (i = 0; i < sizeof(unknown); i++)
        {
            _utWarn[0] = 0;
            SSF_ASSERT(_UTPreKeyRecordAlert(unknown[i], 2u) == SSF_TLS_ALERT_UNEXPECTED_MSG);
            SSF_ASSERT(strstr(_utWarn, "unknown record type") != NULL);
            _utWarn[0] = 0;
            SSF_ASSERT(_UTAppRecordAlert(unknown[i], 2u) == SSF_TLS_ALERT_UNEXPECTED_MSG);
            SSF_ASSERT(strstr(_utWarn, "unknown record type") != NULL);
        }
        /* After the handshake a well-formed change_cipher_spec is refused at its header */
        _utWarn[0] = 0;
        SSF_ASSERT(_UTAppRecordAlert(SSF_TLS_CT_CHANGE_CIPHER, 1u) ==
                   SSF_TLS_ALERT_UNEXPECTED_MSG);
        SSF_ASSERT(strstr(_utWarn, "record type 20 unexpected here") != NULL);
        _utPreKeyTrace = false;
    }
#endif
}

/* --------------------------------------------------------------------------------------------- */
/* RFC 8448 3 Simple 1-RTT Handshake replayed over the fake transport, byte for byte.            */
/* --------------------------------------------------------------------------------------------- */
/* RFC 8448 3 vectors: ssftlsc_ut_rfc8448.h */

/* --------------------------------------------------------------------------------------------- */
/* Returns the length of the record starting at _utFakeOut[off] (header included).               */
/* --------------------------------------------------------------------------------------------- */
static size_t _UTOutRecordLen(size_t off)
{
    SSF_REQUIRE((off + 5u) <= _utFakeOutLen);

    return (5u + (((size_t)_utFakeOut[off + 3u] << 8) | _utFakeOut[off + 4u]));
}

/* --------------------------------------------------------------------------------------------- */
/* Appends rec to the fake transport's input.                                                    */
/* --------------------------------------------------------------------------------------------- */
static void _UTQueueRecord(const uint8_t *rec, size_t len)
{
    SSF_REQUIRE(rec != NULL);
    SSF_REQUIRE((_utFakeInLen + len) <= sizeof(_utFakeIn));

    memcpy(&_utFakeIn[_utFakeInLen], rec, len);
    _utFakeInLen += len;
}

/* exporter_master_secret (RFC 8448 3: {server} derive secret "tls13 exp master") */
static const uint8_t _utR8ExpMaster[32] = {
    0xfe, 0x22, 0xf8, 0x81, 0x17, 0x6e, 0xda, 0x18, 0xeb, 0x8f, 0x44, 0x52,
    0x9e, 0x67, 0x92, 0xc5, 0x0c, 0x9a, 0x3f, 0x89, 0x45, 0x2f, 0x68, 0xd8,
    0xae, 0x31, 0x1b, 0x43, 0x09, 0xd3, 0xcf, 0x50
};
/* TLS-Exporter (RFC 8446 7.5) over _utR8ExpMaster, from Python hmac and OpenSSL TLS13-KDF: */
/* RFC 9190 2.3 Key_Material, label "EXPORTER_EAP_TLS_Key_Material", context 0x0D, 128 bytes */
static const uint8_t _utR8ExpKeyMaterial[128] = {
    0x6a, 0x98, 0x20, 0x17, 0x51, 0x68, 0x8a, 0x24, 0x15, 0xeb, 0xec, 0x9d,
    0x52, 0x3b, 0xd8, 0x0b, 0x89, 0xbd, 0xc3, 0x3b, 0x3c, 0xf1, 0x0b, 0xf4,
    0xaa, 0x68, 0xaa, 0xe6, 0x52, 0xc8, 0x84, 0xaa, 0x67, 0xbc, 0xd2, 0xf3,
    0xdc, 0x94, 0x44, 0x56, 0x6a, 0xa0, 0x29, 0x10, 0x43, 0x8f, 0x74, 0xe9,
    0x6b, 0xf3, 0x69, 0x37, 0xfe, 0xd6, 0x50, 0x18, 0xf4, 0xdc, 0xf6, 0xe9,
    0x14, 0x34, 0x45, 0x8c, 0x23, 0xdf, 0xee, 0x32, 0xa6, 0x0f, 0x86, 0xca,
    0xda, 0xb4, 0x4a, 0x6a, 0x1c, 0xdf, 0x4b, 0xe3, 0x18, 0xc2, 0x75, 0x2e,
    0x13, 0xe2, 0x2c, 0x1c, 0x50, 0xfc, 0xa5, 0x95, 0xb6, 0x0d, 0x74, 0x56,
    0x0c, 0x56, 0x6a, 0xf3, 0xd4, 0x2d, 0xb0, 0xac, 0x42, 0x8a, 0x81, 0x5c,
    0x50, 0x41, 0xbc, 0x5e, 0x12, 0x92, 0xdd, 0x13, 0xdf, 0x7b, 0xe3, 0x0a,
    0xa0, 0x81, 0x9e, 0x7f, 0x41, 0x55, 0xe2, 0x26
};
/* RFC 9190 2.3 Method-Id, label "EXPORTER_EAP_TLS_Method-Id", context 0x0D, 64 bytes */
static const uint8_t _utR8ExpMethodId[64] = {
    0x81, 0x78, 0x41, 0x6b, 0x81, 0xbb, 0x7d, 0x9a, 0xcb, 0x01, 0x15, 0x75,
    0xac, 0xdd, 0xe7, 0x05, 0xb2, 0x9b, 0x91, 0x3d, 0xf0, 0x42, 0x99, 0xf3,
    0x4a, 0x06, 0x67, 0x58, 0x00, 0x30, 0x2f, 0x60, 0x6a, 0xe6, 0x9e, 0xc1,
    0xe9, 0x95, 0xf4, 0x0e, 0xd6, 0x3f, 0xae, 0xd8, 0x4f, 0x9f, 0xa7, 0x75,
    0xd2, 0x45, 0x31, 0xe5, 0xcd, 0x8a, 0x96, 0xe2, 0xc1, 0xeb, 0x11, 0x92,
    0x7f, 0x9f, 0xf8, 0xbf
};
/* Label "test label", no context, 32 bytes */
static const uint8_t _utR8ExpNoContext[32] = {
    0xa7, 0x6e, 0x55, 0x27, 0xed, 0x02, 0xa1, 0x41, 0x4c, 0x9c, 0xa9, 0xb7,
    0x9c, 0x31, 0x8e, 0x17, 0xd2, 0xe7, 0xc6, 0xf3, 0x61, 0x9e, 0x41, 0x16,
    0xbc, 0xf4, 0xd2, 0xb8, 0xb6, 0x41, 0xfd, 0x88
};

/* RFC 8448's RSA server key is 1024 bits: those traces complete only when the RSA verify floor */
/* allows it; otherwise each replay checks up to CertificateVerify and that it is refused.     */
#define _UT_R8_FULL (SSF_RSA_CONFIG_VERIFY_MIN_BITS <= 1024u)

/* --------------------------------------------------------------------------------------------- */
/* RFC 8448 3 Simple 1-RTT Handshake replay.                                                     */
/* --------------------------------------------------------------------------------------------- */
static void _SSFTLSCUTRfc8448Simple(void)
{
    static const uint8_t eapType[1] = { 0x0Du };   /* EAP-TLS Type-Code (RFC 9190 2.3) */
    static uint8_t exp[128];
    SSFTLSCSession_t *s = &_utSession2;
    SSFNetTransport_t *t = &s->transport;
    SSFNetIOResult_t r = SSF_NET_IO_WANT_READ;
#if _UT_R8_FULL == 1
    uint8_t buf[64];
    size_t off;
    size_t n;
#endif /* _UT_R8_FULL */
    uint16_t k;
    bool hsChecked = false;

    if (!SSF_TLSC_UT_RECORD_FITS(sizeof(_utR8FlightRecord))) return;  /* The trace's flight */

    SSFTLSCInit(s, &_utFake, NULL);
    SSFTLSCSetUnauthenticated(s, true);
    _SSFTLSCInjectClientHelloForTest(_utR8ClientHello, sizeof(_utR8ClientHello), _utR8ClientPriv);
    _utFakeInLen = 0;
    _utFakeInPos = 0;
    _utFakeOutLen = 0;
    SSF_ASSERT(t->open(t, "server", sizeof("server"), 443u));
    for (k = 0; (k < 20u) && (_utFakeOutLen == 0u); k++) (void)t->pollOpen(t);
    _SSFTLSCInjectClientHelloForTest(NULL, 0u, NULL);

    /* ---- The ClientHello goes out as given (record version 0x0303; the RFC's is 0x0301) ---- */
    SSF_ASSERT(_UTOutRecordLen(0u) == (5u + sizeof(_utR8ClientHello)));
    SSF_ASSERT(_utFakeOut[0] == SSF_TLS_CT_HANDSHAKE);
    SSF_ASSERT(memcmp(&_utFakeOut[5], _utR8ClientHello, sizeof(_utR8ClientHello)) == 0);
    SSF_ASSERT(SSFTLSCGetHandshakeState(s) == SSF_TLSC_HS_RECV_SH);
    SSF_ASSERT(SSFTLSCIsClientHelloSent(s));
    SSF_ASSERT(SSFTLSCExportKeyingMaterial(s, "test label", NULL, 0, exp, 32u) == false);

    /* ---- ServerHello, then the protected flight: handshake secrets, then completion ---- */
    _UTQueueRecord(_utR8ShRecord, sizeof(_utR8ShRecord));
    _UTQueueRecord(_utR8FlightRecord, sizeof(_utR8FlightRecord));
    for (k = 0; (k < 50u) && ((r == SSF_NET_IO_WANT_READ) || (r == SSF_NET_IO_WANT_WRITE)); k++)
    {
        r = t->pollOpen(t);
        if ((!hsChecked) && (s->hsState == SSF_TLSC_HS_RECV_EE_CERT))
        {
            /* Derived and not yet wiped */
            SSF_ASSERT(memcmp(s->clientHsTrafficSecret, _utR8CHsTraffic, 32u) == 0);
            SSF_ASSERT(memcmp(s->serverHsTrafficSecret, _utR8SHsTraffic, 32u) == 0);
            hsChecked = true;
        }
    }
    SSF_ASSERT(hsChecked);
#if _UT_R8_FULL == 0
    /* The trace's server key is 1024-bit RSA, below the verify floor: CertificateVerify fails */
    SSF_ASSERT(r == SSF_NET_IO_ERROR);
    SSF_ASSERT(SSFTLSCGetHandshakeState(s) != SSF_TLSC_HS_COMPLETE);
    t->close(t);
    SSFTLSCDeInit(s);
#else
    SSF_ASSERT(r == SSF_NET_IO_SUCCESS);
    SSF_ASSERT(SSFTLSCGetHandshakeState(s) == SSF_TLSC_HS_COMPLETE);
    SSF_ASSERT((s->rec.cipherSuite == SSF_TLS_CS_AES_128_GCM_SHA256) && (s->rec.hashLen == 32u));
    SSF_ASSERT(memcmp(s->rec.clientAppTrafficSecret, _utR8CApTraffic, 32u) == 0);
    SSF_ASSERT(memcmp(s->rec.serverAppTrafficSecret, _utR8SApTraffic, 32u) == 0);

    /* ---- Exporter (RFC 8446 7.5): the trace's exporter secret, EAP-TLS key material ---- */
    SSF_ASSERT(memcmp(s->rec.exporterMasterSecret, _utR8ExpMaster, 32u) == 0);
    SSF_ASSERT(SSFTLSCExportKeyingMaterial(s, "EXPORTER_EAP_TLS_Key_Material", eapType,
                                           sizeof(eapType), exp, 128u));
    SSF_ASSERT(memcmp(exp, _utR8ExpKeyMaterial, 128u) == 0);
    SSF_ASSERT(SSFTLSCExportKeyingMaterial(s, "EXPORTER_EAP_TLS_Method-Id", eapType,
                                           sizeof(eapType), exp, 64u));
    SSF_ASSERT(memcmp(exp, _utR8ExpMethodId, 64u) == 0);
    SSF_ASSERT(SSFTLSCExportKeyingMaterial(s, "test label", NULL, 0, exp, 32u));
    SSF_ASSERT(memcmp(exp, _utR8ExpNoContext, 32u) == 0);
    SSF_ASSERT(SSFTLSCExportKeyingMaterial(s, "test label", eapType, 0, exp, 32u));
    SSF_ASSERT(memcmp(exp, _utR8ExpNoContext, 32u) == 0);  /* Empty context same as absent */
    SSF_ASSERT(SSFTLSCExportKeyingMaterial(s, "EXPORTER_EAP_TLS_Key_Material", eapType,
                                           sizeof(eapType), exp, 64u));
    SSF_ASSERT(memcmp(exp, _utR8ExpKeyMaterial, 64u) != 0);   /* The length is an input */

    /* ---- The client's Finished record, after the ClientHello and compatibility CCS ---- */
    off = _UTOutRecordLen(0u);
    SSF_ASSERT((_UTOutRecordLen(off) == 6u) && (_utFakeOut[off] == SSF_TLS_CT_CHANGE_CIPHER));
    off += 6u;
    SSF_ASSERT(_UTOutRecordLen(off) == sizeof(_utR8ClientFinRecord));
    SSF_ASSERT(memcmp(&_utFakeOut[off], _utR8ClientFinRecord, sizeof(_utR8ClientFinRecord)) == 0);
    SSF_ASSERT((off + sizeof(_utR8ClientFinRecord)) == _utFakeOutLen);

    /* ---- Application data: the ticket is skipped, the server's data decrypts ---- */
    _UTQueueRecord(_utR8NstRecord, sizeof(_utR8NstRecord));
    _UTQueueRecord(_utR8ServerAppRecord, sizeof(_utR8ServerAppRecord));
    n = 0;
    for (k = 0; (k < 10u) && (n == 0u); k++)
    {
        r = t->recv(t, buf, sizeof(buf), &n);
        SSF_ASSERT((r == SSF_NET_IO_SUCCESS) || (r == SSF_NET_IO_WANT_READ));
    }
    SSF_ASSERT((n == sizeof(_utR8AppData)) && (memcmp(buf, _utR8AppData, n) == 0));

    /* ---- The client's own data and close_notify are the RFC's records ---- */
    _utFakeOutLen = 0;
    SSF_ASSERT(t->send(t, _utR8AppData, sizeof(_utR8AppData), &n) == SSF_NET_IO_SUCCESS);
    SSF_ASSERT((n == sizeof(_utR8AppData)) && (_utFakeOutLen == sizeof(_utR8ClientAppRecord)));
    SSF_ASSERT(memcmp(_utFakeOut, _utR8ClientAppRecord, sizeof(_utR8ClientAppRecord)) == 0);
    _utFakeOutLen = 0;
    SSF_ASSERT(t->shutdown(t) == SSF_NET_IO_SUCCESS);
    SSF_ASSERT(_utFakeOutLen == sizeof(_utR8ClientAlertRecord));
    SSF_ASSERT(memcmp(_utFakeOut, _utR8ClientAlertRecord, sizeof(_utR8ClientAlertRecord)) == 0);

    /* ---- The server's close_notify ends the connection, an orderly TLS closure ---- */
    SSF_ASSERT(SSFTLSCIsPeerCloseNotify(s) == false);
    _UTQueueRecord(_utR8ServerAlertRecord, sizeof(_utR8ServerAlertRecord));
    r = t->recv(t, buf, sizeof(buf), &n);
    SSF_ASSERT((r == SSF_NET_IO_CLOSED) && (n == 0u));
    SSF_ASSERT(SSFTLSCIsPeerCloseNotify(s));
    /* The connection is over: the exporter secret is wiped with the others */
    SSF_ASSERT(_SSFTLSCUTIsZero(s->rec.exporterMasterSecret, sizeof(s->rec.exporterMasterSecret)));
    SSF_ASSERT(SSFTLSCExportKeyingMaterial(s, "test label", NULL, 0, exp, 32u) == false);
    t->close(t);
    SSF_ASSERT(SSFTLSCIsPeerCloseNotify(s) == false);
    SSFTLSCDeInit(s);

    /* ---- DBC ---- */
    {
        static SSFTLSCSession_t blank;

        SSF_ASSERT_TEST((void)SSFTLSCIsPeerCloseNotify(NULL));
        SSF_ASSERT_TEST((void)SSFTLSCIsPeerCloseNotify(&blank));
    }
#endif /* _UT_R8_FULL */
}

/* --------------------------------------------------------------------------------------------- */
/* RFC 8448 5 (HRR), 6 (Client Authentication) and 7 (Compatibility Mode) replays.               */
/* --------------------------------------------------------------------------------------------- */
/* RFC 8448 5 vectors: ssftlsc_ut_rfc8448.h */
/* RFC 8448 6: extracted by script, checked with pyca/cryptography before use */
static const uint8_t _utR8s6ClientPriv[32] = {
    0xc0, 0x40, 0xb2, 0xbb, 0x8f, 0x3a, 0xdd, 0xd2, 0x0f, 0xd4, 0x05, 0x8c,
    0x54, 0x70, 0x03, 0xa3, 0xc6, 0xf9, 0xc1, 0xcd, 0x91, 0x5d, 0x5e, 0x53,
    0x5c, 0x87, 0xd8, 0xd1, 0x91, 0xaa, 0xf0, 0x71
};
static const uint8_t _utR8s6ClientHello[192] = {
    0x01, 0x00, 0x00, 0xbc, 0x03, 0x03, 0x6a, 0x47, 0x22, 0x36, 0x32, 0x8b,
    0x83, 0xaf, 0x40, 0x38, 0x6d, 0x3a, 0x3e, 0x1f, 0x1c, 0xe6, 0x24, 0xfa,
    0x4e, 0xd8, 0x9a, 0xb8, 0x65, 0xa4, 0xff, 0x0f, 0x41, 0x44, 0xce, 0x3a,
    0xe2, 0x33, 0x00, 0x00, 0x06, 0x13, 0x01, 0x13, 0x03, 0x13, 0x02, 0x01,
    0x00, 0x00, 0x8d, 0x00, 0x00, 0x00, 0x0b, 0x00, 0x09, 0x00, 0x00, 0x06,
    0x73, 0x65, 0x72, 0x76, 0x65, 0x72, 0xff, 0x01, 0x00, 0x01, 0x00, 0x00,
    0x0a, 0x00, 0x14, 0x00, 0x12, 0x00, 0x1d, 0x00, 0x17, 0x00, 0x18, 0x00,
    0x19, 0x01, 0x00, 0x01, 0x01, 0x01, 0x02, 0x01, 0x03, 0x01, 0x04, 0x00,
    0x33, 0x00, 0x26, 0x00, 0x24, 0x00, 0x1d, 0x00, 0x20, 0x08, 0x9c, 0xc2,
    0x67, 0x1f, 0x73, 0x8d, 0x9a, 0x67, 0x1e, 0x5b, 0x2e, 0x46, 0x49, 0x81,
    0xd0, 0x5b, 0x76, 0xe3, 0x61, 0xaa, 0x22, 0xae, 0xa9, 0x1f, 0x1d, 0x49,
    0xca, 0x10, 0xa7, 0xa3, 0x62, 0x00, 0x2b, 0x00, 0x03, 0x02, 0x03, 0x04,
    0x00, 0x0d, 0x00, 0x20, 0x00, 0x1e, 0x04, 0x03, 0x05, 0x03, 0x06, 0x03,
    0x02, 0x03, 0x08, 0x04, 0x08, 0x05, 0x08, 0x06, 0x04, 0x01, 0x05, 0x01,
    0x06, 0x01, 0x02, 0x01, 0x04, 0x02, 0x05, 0x02, 0x06, 0x02, 0x02, 0x02,
    0x00, 0x2d, 0x00, 0x02, 0x01, 0x01, 0x00, 0x1c, 0x00, 0x02, 0x40, 0x01
};
static const uint8_t _utR8s6ShRecord[95] = {
    0x16, 0x03, 0x03, 0x00, 0x5a, 0x02, 0x00, 0x00, 0x56, 0x03, 0x03, 0x3b,
    0x50, 0xfd, 0xf1, 0xc3, 0xd5, 0x72, 0xe4, 0x0e, 0x68, 0x95, 0x3e, 0x7f,
    0xff, 0x4e, 0x27, 0x58, 0x45, 0x9c, 0x59, 0xaf, 0xa0, 0x58, 0x2c, 0x0e,
    0xa0, 0x32, 0x87, 0x42, 0x55, 0xfe, 0x6e, 0x00, 0x13, 0x01, 0x00, 0x00,
    0x2e, 0x00, 0x33, 0x00, 0x24, 0x00, 0x1d, 0x00, 0x20, 0x6c, 0x2e, 0x50,
    0xe8, 0x65, 0x91, 0x9a, 0x6b, 0x5a, 0x12, 0xdf, 0xaf, 0x91, 0x8f, 0x92,
    0xb4, 0x42, 0x56, 0x7b, 0x0f, 0x89, 0xbc, 0x54, 0x47, 0x8c, 0x69, 0x21,
    0x36, 0x66, 0x58, 0xf0, 0x62, 0x00, 0x2b, 0x00, 0x02, 0x03, 0x04
};
static const uint8_t _utR8s6FlightRecord[539] = {
    0x17, 0x03, 0x03, 0x02, 0x16, 0x6d, 0x0a, 0x7a, 0xc0, 0x79, 0xb3, 0x2a,
    0x94, 0xaa, 0x68, 0xc4, 0xe2, 0x89, 0x3e, 0x8b, 0xd0, 0xd3, 0xc1, 0x85,
    0xf5, 0x49, 0xc2, 0x36, 0xfb, 0xbc, 0xe3, 0xd6, 0x47, 0xf0, 0x8f, 0x3c,
    0x94, 0xa2, 0xbf, 0x42, 0x4d, 0x87, 0x08, 0x88, 0x36, 0x05, 0xad, 0x89,
    0x55, 0xf9, 0x77, 0x18, 0xb0, 0x21, 0x3d, 0xea, 0xd1, 0x3d, 0xfb, 0x23,
    0xeb, 0xb8, 0x38, 0x1d, 0xa5, 0x82, 0x75, 0x66, 0x12, 0xbc, 0xb5, 0xa5,
    0xd4, 0x08, 0x47, 0x71, 0x9f, 0xbe, 0x9f, 0x17, 0x9b, 0xfa, 0xe6, 0x56,
    0xf3, 0xec, 0xfd, 0x59, 0xa4, 0xc0, 0xd3, 0x51, 0x32, 0xce, 0x41, 0x8a,
    0x7e, 0x46, 0xf6, 0xb6, 0xa6, 0x06, 0x22, 0xf8, 0xa6, 0xc0, 0x6b, 0x28,
    0xd8, 0x33, 0x60, 0x16, 0x35, 0x63, 0xbe, 0x9c, 0x37, 0xf9, 0x7e, 0xb9,
    0x02, 0x32, 0x69, 0x24, 0xa7, 0x2b, 0x3e, 0xd8, 0xc8, 0x38, 0x12, 0x77,
    0xd1, 0x58, 0x1c, 0xab, 0x9c, 0x37, 0x15, 0xac, 0x24, 0x01, 0x39, 0x84,
    0x67, 0xad, 0x7e, 0xbf, 0xab, 0x3d, 0x0c, 0x34, 0x19, 0xe7, 0x50, 0x10,
    0x4f, 0x7d, 0x62, 0xc5, 0x02, 0x79, 0x01, 0xf2, 0xe4, 0xcd, 0x4c, 0xa5,
    0xb8, 0x07, 0x1e, 0xb0, 0x3d, 0x3c, 0x73, 0x2d, 0x83, 0x21, 0x50, 0x66,
    0xdf, 0xc4, 0xd2, 0x91, 0xd4, 0xc1, 0xff, 0x3b, 0x8d, 0x7e, 0x42, 0x98,
    0xf6, 0x77, 0xd4, 0xd5, 0x1d, 0xea, 0x11, 0x68, 0xd8, 0xf1, 0x6c, 0xb2,
    0x7b, 0xa4, 0x02, 0x66, 0x31, 0x3a, 0x1f, 0xed, 0xf9, 0xe2, 0x3c, 0xc7,
    0x7f, 0x76, 0x54, 0x50, 0xf9, 0xe9, 0x6f, 0x05, 0xd0, 0x8f, 0x3d, 0xa2,
    0x45, 0xb1, 0x4d, 0x49, 0x46, 0xf0, 0x7e, 0xc8, 0x1e, 0xed, 0x6d, 0x56,
    0xf2, 0x6b, 0xd5, 0x74, 0xf0, 0xb7, 0xf7, 0xc7, 0x04, 0x70, 0x37, 0xc1,
    0x6f, 0xce, 0x3b, 0x23, 0x75, 0x4e, 0x66, 0x2f, 0xad, 0x73, 0xe2, 0xb7,
    0x21, 0x3f, 0x6a, 0xf2, 0x96, 0x76, 0x9c, 0x99, 0xa1, 0xd3, 0x8e, 0x62,
    0x32, 0xe0, 0xec, 0x8d, 0xc4, 0xf8, 0x4d, 0x6a, 0xa6, 0xf7, 0xde, 0x38,
    0x87, 0xbe, 0x00, 0x57, 0x86, 0x2f, 0x90, 0x18, 0xe0, 0xab, 0x39, 0x67,
    0x05, 0xaa, 0x40, 0x90, 0xab, 0x5f, 0x2d, 0xff, 0x63, 0x25, 0xa5, 0x57,
    0xe7, 0x32, 0x0d, 0x4e, 0xff, 0xd4, 0x6b, 0xb4, 0xf9, 0x97, 0xd1, 0x63,
    0x20, 0x7c, 0xce, 0x66, 0x65, 0x29, 0x4a, 0xa4, 0x46, 0x55, 0x41, 0xe3,
    0xfe, 0x37, 0xee, 0x73, 0x50, 0x65, 0x9e, 0xa5, 0x50, 0xd6, 0xdc, 0xb6,
    0xaf, 0x3c, 0x51, 0x88, 0x52, 0xc7, 0xa1, 0x4c, 0x3c, 0xc1, 0x5b, 0xc3,
    0x2b, 0x32, 0x73, 0xbd, 0xf1, 0x75, 0x1d, 0xa1, 0x84, 0x20, 0x31, 0x35,
    0xb1, 0x17, 0xd3, 0x00, 0x20, 0x4f, 0xb1, 0x2d, 0x58, 0xca, 0x9a, 0xc3,
    0x4b, 0x68, 0xec, 0xa2, 0x70, 0x30, 0x83, 0x2f, 0x7a, 0x4b, 0x46, 0xd2,
    0xa5, 0x57, 0x57, 0xf6, 0x3f, 0xe8, 0xf6, 0xe8, 0x5a, 0xc4, 0x74, 0x69,
    0xe6, 0x19, 0x8d, 0xa8, 0x8a, 0x64, 0x58, 0x6b, 0xf2, 0x3c, 0x69, 0x59,
    0x0d, 0xe8, 0x22, 0x26, 0x3b, 0xe7, 0x5f, 0xd8, 0x36, 0x84, 0x72, 0x40,
    0xc4, 0x8f, 0x8c, 0x14, 0x5c, 0xd6, 0xbd, 0x69, 0x89, 0x62, 0xe7, 0xed,
    0xc2, 0x34, 0xeb, 0xe5, 0x92, 0x31, 0x35, 0x1e, 0xef, 0x8d, 0x76, 0x52,
    0xcf, 0x3b, 0x08, 0xab, 0x3a, 0xf6, 0xe5, 0xec, 0x74, 0xc5, 0x8a, 0x8d,
    0xa3, 0x4b, 0x39, 0xf9, 0xb0, 0xd6, 0xc4, 0x27, 0x9a, 0x9a, 0x1f, 0x82,
    0x07, 0x17, 0x29, 0xe7, 0x05, 0x9d, 0xd7, 0xf7, 0xb9, 0x5b, 0x94, 0x33,
    0xc4, 0x68, 0x4c, 0xe1, 0x89, 0x1a, 0x6d, 0x33, 0x43, 0x2d, 0x52, 0xed,
    0xdb, 0x0b, 0x8c, 0xee, 0x91, 0x81, 0xd4, 0x03, 0xec, 0xcc, 0x12, 0x99,
    0x1f, 0x1a, 0xd4, 0xaa, 0x62, 0xc3, 0x60, 0x49, 0x71, 0x3a, 0x7b, 0xb1,
    0x35, 0xfd, 0xda, 0x66, 0x61, 0xa0, 0x5a, 0x93, 0xf8, 0xc1, 0x6f
};
static const uint8_t _utR8s6ServerFlight[517] = {
    0x08, 0x00, 0x00, 0x24, 0x00, 0x22, 0x00, 0x0a, 0x00, 0x14, 0x00, 0x12,
    0x00, 0x1d, 0x00, 0x17, 0x00, 0x18, 0x00, 0x19, 0x01, 0x00, 0x01, 0x01,
    0x01, 0x02, 0x01, 0x03, 0x01, 0x04, 0x00, 0x1c, 0x00, 0x02, 0x40, 0x01,
    0x00, 0x00, 0x00, 0x00, 0x0d, 0x00, 0x00, 0x27, 0x00, 0x00, 0x24, 0x00,
    0x0d, 0x00, 0x20, 0x00, 0x1e, 0x04, 0x03, 0x05, 0x03, 0x06, 0x03, 0x02,
    0x03, 0x08, 0x04, 0x08, 0x05, 0x08, 0x06, 0x04, 0x01, 0x05, 0x01, 0x06,
    0x01, 0x02, 0x01, 0x04, 0x02, 0x05, 0x02, 0x06, 0x02, 0x02, 0x02, 0x0b,
    0x00, 0x01, 0x3b, 0x00, 0x00, 0x01, 0x37, 0x00, 0x01, 0x32, 0x30, 0x82,
    0x01, 0x2e, 0x30, 0x81, 0xd5, 0xa0, 0x03, 0x02, 0x01, 0x02, 0x02, 0x01,
    0x07, 0x30, 0x0a, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03,
    0x02, 0x30, 0x13, 0x31, 0x11, 0x30, 0x0f, 0x06, 0x03, 0x55, 0x04, 0x03,
    0x13, 0x08, 0x65, 0x63, 0x64, 0x73, 0x61, 0x32, 0x35, 0x36, 0x30, 0x1e,
    0x17, 0x0d, 0x31, 0x36, 0x30, 0x37, 0x33, 0x30, 0x30, 0x31, 0x32, 0x34,
    0x30, 0x30, 0x5a, 0x17, 0x0d, 0x32, 0x36, 0x30, 0x37, 0x33, 0x30, 0x30,
    0x31, 0x32, 0x34, 0x30, 0x30, 0x5a, 0x30, 0x13, 0x31, 0x11, 0x30, 0x0f,
    0x06, 0x03, 0x55, 0x04, 0x03, 0x13, 0x08, 0x65, 0x63, 0x64, 0x73, 0x61,
    0x32, 0x35, 0x36, 0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48,
    0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03,
    0x01, 0x07, 0x03, 0x42, 0x00, 0x04, 0x08, 0xd5, 0x30, 0x16, 0x15, 0x75,
    0xf4, 0xcf, 0xe7, 0xf1, 0x54, 0xee, 0x34, 0x48, 0x18, 0x00, 0x86, 0x00,
    0x1e, 0x88, 0x43, 0x1a, 0x79, 0xee, 0x62, 0xee, 0x6e, 0x2f, 0x83, 0xef,
    0x38, 0xba, 0x61, 0xe9, 0xfb, 0x37, 0xf3, 0x4e, 0x00, 0x7a, 0x7d, 0xf4,
    0xd2, 0xf5, 0xb5, 0x6d, 0x1f, 0x04, 0xec, 0xe4, 0x5d, 0x62, 0x1f, 0x46,
    0x84, 0x06, 0xf5, 0xc3, 0xa1, 0x51, 0x58, 0x94, 0x8d, 0xd0, 0xa3, 0x1a,
    0x30, 0x18, 0x30, 0x09, 0x06, 0x03, 0x55, 0x1d, 0x13, 0x04, 0x02, 0x30,
    0x00, 0x30, 0x0b, 0x06, 0x03, 0x55, 0x1d, 0x0f, 0x04, 0x04, 0x03, 0x02,
    0x07, 0x80, 0x30, 0x0a, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04,
    0x03, 0x02, 0x03, 0x48, 0x00, 0x30, 0x45, 0x02, 0x21, 0x00, 0xdf, 0x30,
    0xfd, 0x45, 0x07, 0xf5, 0xed, 0xd2, 0x2c, 0x1a, 0x6f, 0xf8, 0x6d, 0xb4,
    0x79, 0xca, 0x69, 0x3f, 0xee, 0xca, 0x3b, 0x71, 0xb3, 0xf9, 0xef, 0x55,
    0x6b, 0x29, 0x37, 0xc0, 0x59, 0x4d, 0x02, 0x20, 0x62, 0xe2, 0xa4, 0x72,
    0x50, 0xd3, 0x20, 0xfe, 0xa8, 0x3c, 0x7e, 0x2d, 0xcb, 0x5b, 0x76, 0xa5,
    0x0e, 0x02, 0x00, 0xc0, 0x9a, 0xdb, 0xd1, 0x3f, 0xee, 0x94, 0x6e, 0x51,
    0x3e, 0x01, 0x1d, 0x11, 0x00, 0x00, 0x0f, 0x00, 0x00, 0x4b, 0x04, 0x03,
    0x00, 0x47, 0x30, 0x45, 0x02, 0x21, 0x00, 0xd7, 0xa4, 0xd3, 0x4b, 0xd5,
    0x4f, 0x55, 0xfe, 0xe1, 0xa8, 0x96, 0x25, 0x67, 0x8c, 0x3d, 0xd5, 0xe5,
    0xf6, 0x0d, 0xac, 0x73, 0xec, 0x94, 0x0c, 0x5c, 0x7b, 0x93, 0x04, 0xa0,
    0x20, 0x84, 0xa9, 0x02, 0x20, 0x28, 0x9f, 0x59, 0x5e, 0xd4, 0x88, 0xb9,
    0xac, 0x68, 0x9a, 0x3d, 0x19, 0x2b, 0x1a, 0x8b, 0xb3, 0x8f, 0x34, 0xaf,
    0x78, 0x74, 0xc0, 0x59, 0xc9, 0x80, 0x6a, 0x1f, 0x38, 0x26, 0x93, 0x53,
    0xe8, 0x14, 0x00, 0x00, 0x20, 0x93, 0xb7, 0x0c, 0xdf, 0x47, 0x81, 0x98,
    0x5b, 0x96, 0x34, 0x5c, 0xaa, 0xc7, 0x01, 0xb4, 0xe7, 0x50, 0xd3, 0x04,
    0x2d, 0xf1, 0xa6, 0x89, 0xd8, 0xfa, 0xca, 0x81, 0x22, 0x51, 0x11, 0x3c,
    0x11
};
static const uint8_t _utR8s6ClientAlertRecord[24] = {
    0x17, 0x03, 0x03, 0x00, 0x13, 0xe4, 0xad, 0x7d, 0x44, 0xc2, 0x92, 0x45,
    0x33, 0x9d, 0x35, 0x59, 0x62, 0xc7, 0x79, 0xb8, 0x9e, 0xf4, 0x4c, 0x58
};
static const uint8_t _utR8s6ServerAlertRecord[24] = {
    0x17, 0x03, 0x03, 0x00, 0x13, 0x1d, 0xec, 0xc5, 0xd6, 0xe6, 0x4b, 0xba,
    0x8a, 0x6f, 0x21, 0xb4, 0xfd, 0x07, 0x74, 0x97, 0xda, 0x2a, 0x90, 0xcb
};
static const uint8_t _utR8s6CHs[32] = {
    0xce, 0xc7, 0xa3, 0x0c, 0x68, 0x72, 0x07, 0x0f, 0x22, 0xa7, 0xee, 0xb0,
    0x65, 0x76, 0x8d, 0xb6, 0x7c, 0x45, 0xe2, 0x95, 0x33, 0xdb, 0x87, 0x99,
    0x08, 0xce, 0x6d, 0xc6, 0x6f, 0x59, 0x11, 0xde
};
static const uint8_t _utR8s6SHs[32] = {
    0x8b, 0x02, 0xd3, 0xc0, 0x04, 0x42, 0xa2, 0x72, 0x2c, 0x40, 0x98, 0xeb,
    0xe8, 0x67, 0x5b, 0x23, 0xe8, 0x01, 0x51, 0x0f, 0x0d, 0x7e, 0xd7, 0x78,
    0xd8, 0xeb, 0x0b, 0x8f, 0x42, 0xa1, 0x9a, 0x5e
};
static const uint8_t _utR8s6CAp[32] = {
    0x73, 0xc2, 0xe8, 0x90, 0xfa, 0x8d, 0x06, 0x72, 0x58, 0xd6, 0xd5, 0x0f,
    0xa9, 0x2f, 0xe4, 0x56, 0xb0, 0x98, 0xcf, 0x00, 0xd9, 0x72, 0x7e, 0xed,
    0x91, 0xe8, 0x89, 0x2e, 0xf4, 0xe6, 0xf8, 0x60
};
static const uint8_t _utR8s6SAp[32] = {
    0xc4, 0x9a, 0x91, 0xfa, 0xf5, 0x7f, 0x8c, 0x54, 0x5d, 0x50, 0x48, 0xa0,
    0x15, 0xbf, 0x84, 0x9f, 0xf6, 0x39, 0x42, 0xe4, 0xa7, 0xed, 0xcd, 0x31,
    0x9f, 0x8b, 0x43, 0x8a, 0x97, 0xc5, 0x2e, 0x21
};
/* RFC 8448 7: extracted by script, checked with pyca/cryptography before use */
static const uint8_t _utR8s7ClientPriv[32] = {
    0xde, 0xa0, 0x0b, 0x45, 0x69, 0x5d, 0xc7, 0x81, 0xf1, 0x9d, 0x34, 0xa6,
    0x2c, 0x1a, 0xfd, 0x31, 0xab, 0x43, 0x69, 0xaf, 0x1e, 0x85, 0x5a, 0x3b,
    0xbb, 0x25, 0x8d, 0x84, 0x42, 0xcd, 0xe6, 0xd7
};
static const uint8_t _utR8s7ClientHello[224] = {
    0x01, 0x00, 0x00, 0xdc, 0x03, 0x03, 0x4e, 0x64, 0x0a, 0x3f, 0x2c, 0x27,
    0x38, 0xf0, 0x9c, 0x94, 0x18, 0xbd, 0x78, 0xed, 0xcc, 0xd7, 0x55, 0x9d,
    0x05, 0x31, 0x19, 0x92, 0x76, 0xd4, 0xd9, 0x2a, 0x0e, 0x9e, 0xe9, 0xd7,
    0x7d, 0x09, 0x20, 0xa8, 0x0c, 0x16, 0x55, 0x81, 0xa8, 0xe0, 0xd0, 0x6c,
    0x00, 0x18, 0xd5, 0x4d, 0x3a, 0x06, 0xdd, 0x32, 0xcf, 0xd4, 0x05, 0x1e,
    0xb0, 0x26, 0xfa, 0xd3, 0xfd, 0x0b, 0xa9, 0x92, 0x69, 0xe6, 0xef, 0x00,
    0x06, 0x13, 0x01, 0x13, 0x03, 0x13, 0x02, 0x01, 0x00, 0x00, 0x8d, 0x00,
    0x00, 0x00, 0x0b, 0x00, 0x09, 0x00, 0x00, 0x06, 0x73, 0x65, 0x72, 0x76,
    0x65, 0x72, 0xff, 0x01, 0x00, 0x01, 0x00, 0x00, 0x0a, 0x00, 0x14, 0x00,
    0x12, 0x00, 0x1d, 0x00, 0x17, 0x00, 0x18, 0x00, 0x19, 0x01, 0x00, 0x01,
    0x01, 0x01, 0x02, 0x01, 0x03, 0x01, 0x04, 0x00, 0x33, 0x00, 0x26, 0x00,
    0x24, 0x00, 0x1d, 0x00, 0x20, 0x8e, 0x72, 0x92, 0xcf, 0x30, 0x56, 0xdb,
    0xb0, 0xd2, 0x5f, 0xcb, 0xe5, 0x5c, 0x10, 0x7d, 0xc9, 0xbb, 0xf8, 0x3d,
    0xd9, 0x70, 0x8f, 0x39, 0x20, 0x3b, 0xa3, 0x41, 0x24, 0x9a, 0x7d, 0x9b,
    0x63, 0x00, 0x2b, 0x00, 0x03, 0x02, 0x03, 0x04, 0x00, 0x0d, 0x00, 0x20,
    0x00, 0x1e, 0x04, 0x03, 0x05, 0x03, 0x06, 0x03, 0x02, 0x03, 0x08, 0x04,
    0x08, 0x05, 0x08, 0x06, 0x04, 0x01, 0x05, 0x01, 0x06, 0x01, 0x02, 0x01,
    0x04, 0x02, 0x05, 0x02, 0x06, 0x02, 0x02, 0x02, 0x00, 0x2d, 0x00, 0x02,
    0x01, 0x01, 0x00, 0x1c, 0x00, 0x02, 0x40, 0x01
};
static const uint8_t _utR8s7ShRecord[127] = {
    0x16, 0x03, 0x03, 0x00, 0x7a, 0x02, 0x00, 0x00, 0x76, 0x03, 0x03, 0xe5,
    0xdd, 0x59, 0x48, 0xc4, 0x35, 0xf7, 0xa3, 0x8f, 0x0f, 0x01, 0x30, 0x70,
    0x8d, 0xc3, 0x22, 0xd9, 0xdf, 0x09, 0xab, 0xd4, 0x83, 0x81, 0x17, 0xc1,
    0x83, 0xa7, 0xbb, 0x6d, 0x99, 0x4f, 0x2c, 0x20, 0xa8, 0x0c, 0x16, 0x55,
    0x81, 0xa8, 0xe0, 0xd0, 0x6c, 0x00, 0x18, 0xd5, 0x4d, 0x3a, 0x06, 0xdd,
    0x32, 0xcf, 0xd4, 0x05, 0x1e, 0xb0, 0x26, 0xfa, 0xd3, 0xfd, 0x0b, 0xa9,
    0x92, 0x69, 0xe6, 0xef, 0x13, 0x01, 0x00, 0x00, 0x2e, 0x00, 0x33, 0x00,
    0x24, 0x00, 0x1d, 0x00, 0x20, 0x3e, 0x30, 0xf0, 0xf4, 0xba, 0x55, 0x1a,
    0xfd, 0x62, 0x76, 0x83, 0x41, 0x17, 0x5f, 0x52, 0x65, 0xe4, 0xda, 0xf0,
    0xc8, 0x84, 0x16, 0x17, 0xaa, 0x4f, 0xaf, 0xdd, 0x21, 0x42, 0x32, 0x0c,
    0x22, 0x00, 0x2b, 0x00, 0x02, 0x03, 0x04
};
static const uint8_t _utR8s7CcsRecord[6] = {
    0x14, 0x03, 0x03, 0x00, 0x01, 0x01
};
static const uint8_t _utR8s7FlightRecord[679] = {
    0x17, 0x03, 0x03, 0x02, 0xa2, 0x48, 0xde, 0x89, 0x1d, 0x9c, 0x36, 0x24,
    0xa6, 0x7a, 0x6c, 0x6f, 0x06, 0x01, 0xab, 0x7a, 0xc2, 0x0c, 0x1f, 0x6a,
    0x9e, 0x14, 0xd2, 0xe6, 0x00, 0x7e, 0x99, 0x9e, 0x13, 0x03, 0x67, 0xa8,
    0xaf, 0x1b, 0xcf, 0xea, 0x94, 0x98, 0xfb, 0xce, 0x19, 0xdf, 0x45, 0x05,
    0xee, 0xce, 0x3a, 0x25, 0xda, 0x52, 0x3c, 0xbe, 0x55, 0xea, 0x1b, 0x3b,
    0xda, 0x4e, 0x91, 0x99, 0x5e, 0x45, 0x5d, 0x50, 0x0a, 0x4f, 0xaa, 0x62,
    0x27, 0xb7, 0x11, 0x1e, 0x1c, 0x85, 0x47, 0xe2, 0xd7, 0xc1, 0x79, 0xdb,
    0x21, 0x53, 0x03, 0xd2, 0x58, 0x27, 0xf3, 0xcd, 0x18, 0xf4, 0x8f, 0x64,
    0x91, 0x32, 0x8c, 0xf5, 0xc0, 0xf8, 0x14, 0xd3, 0x88, 0x15, 0x0b, 0xd9,
    0xe9, 0x26, 0x4a, 0xae, 0x49, 0x1d, 0xb6, 0x99, 0x50, 0x69, 0xbe, 0xa1,
    0x76, 0x65, 0xd5, 0xe0, 0xc8, 0x17, 0x28, 0x4d, 0x4a, 0xc2, 0x18, 0x80,
    0x05, 0x4c, 0x36, 0x57, 0x33, 0x1e, 0x23, 0xa9, 0x30, 0x4d, 0xc8, 0x8a,
    0x15, 0xc0, 0x4e, 0xc8, 0x0b, 0xd3, 0x85, 0x2b, 0xf7, 0xf9, 0xd3, 0xc6,
    0x61, 0x5b, 0x15, 0xfa, 0xc8, 0x3b, 0xbc, 0xa0, 0x31, 0xc6, 0xd2, 0x31,
    0x0d, 0x9f, 0x5d, 0x7a, 0x4b, 0x02, 0x0a, 0x4f, 0x7c, 0x19, 0x06, 0x2b,
    0x65, 0xc0, 0x5a, 0x1d, 0x32, 0x64, 0xb5, 0x57, 0xec, 0x9d, 0x8e, 0x0f,
    0x7c, 0xee, 0x27, 0xe3, 0x6f, 0x79, 0x30, 0x39, 0xde, 0x8d, 0xd9, 0x6e,
    0xdf, 0xca, 0x90, 0x09, 0xe0, 0x65, 0x10, 0x34, 0xbf, 0xf3, 0x1d, 0x7f,
    0x34, 0x9e, 0xec, 0xe0, 0x1d, 0x99, 0xfc, 0xb5, 0xfc, 0xab, 0x84, 0x0d,
    0x77, 0x07, 0xc7, 0x22, 0x99, 0xc3, 0xb5, 0xd0, 0x45, 0x64, 0xe8, 0x80,
    0xa3, 0x3c, 0x5e, 0x84, 0x6c, 0x76, 0x2e, 0x3d, 0x92, 0x2b, 0xb5, 0x53,
    0x03, 0xd1, 0xd8, 0x7c, 0xc0, 0xf0, 0x65, 0x73, 0xf1, 0x7d, 0xcb, 0x9b,
    0x8f, 0xfd, 0x35, 0xbb, 0xd8, 0x83, 0xc1, 0xcb, 0x3a, 0xa2, 0x4f, 0xcc,
    0x32, 0x50, 0x05, 0xf7, 0x68, 0xce, 0x2f, 0xb6, 0x24, 0xca, 0x97, 0xb6,
    0xc4, 0xd9, 0x8e, 0x17, 0xf3, 0x5b, 0xc2, 0xc7, 0x94, 0x0a, 0x06, 0x10,
    0x0c, 0x2d, 0x44, 0x8d, 0xb7, 0x18, 0x0b, 0x2d, 0x86, 0x21, 0x64, 0x43,
    0x5c, 0x9c, 0x21, 0x0e, 0x98, 0x60, 0x39, 0x4e, 0x05, 0xaa, 0xb2, 0x3f,
    0xf1, 0xb0, 0x20, 0x3f, 0x66, 0x2c, 0x58, 0x8d, 0xa5, 0xbc, 0x44, 0x11,
    0x47, 0x7a, 0x30, 0xb4, 0x11, 0x36, 0xc4, 0x88, 0xa0, 0xa6, 0x3f, 0xca,
    0xb5, 0xc1, 0x5a, 0xc6, 0x13, 0x22, 0x6d, 0xae, 0x82, 0x7a, 0x1d, 0x1f,
    0xe9, 0x5e, 0xce, 0x6b, 0x30, 0xbc, 0xee, 0x15, 0x60, 0xa8, 0xd4, 0x08,
    0xd2, 0x64, 0x55, 0x5e, 0x76, 0x0f, 0x9b, 0xfc, 0x62, 0x4c, 0x2c, 0x87,
    0xfd, 0x04, 0x56, 0xc9, 0xbf, 0xb4, 0x1b, 0xcd, 0x1a, 0x7b, 0x21, 0x27,
    0x86, 0xd2, 0xb6, 0x7f, 0xd5, 0x78, 0x04, 0xfa, 0xcf, 0xa1, 0xee, 0xf7,
    0xcf, 0x29, 0x19, 0xd8, 0xb9, 0x98, 0xc9, 0x78, 0x9f, 0x76, 0x3b, 0x4d,
    0x9c, 0xaa, 0x09, 0x3a, 0x9d, 0xed, 0x43, 0x17, 0x5d, 0x46, 0xa7, 0x6b,
    0x4d, 0x54, 0xf0, 0xce, 0x0c, 0x5d, 0x22, 0x59, 0xb6, 0x07, 0xe3, 0x0a,
    0x9d, 0x24, 0x12, 0x63, 0x87, 0x4f, 0xa5, 0x9d, 0x6f, 0x57, 0x0d, 0xc4,
    0x0d, 0x83, 0xa2, 0xd8, 0x3b, 0xf9, 0xe9, 0x85, 0x0d, 0x45, 0x4c, 0x57,
    0x80, 0x65, 0x35, 0xa8, 0x99, 0x8a, 0xe0, 0x35, 0x7d, 0xf9, 0x2f, 0x00,
    0xb9, 0x66, 0x73, 0x44, 0xc2, 0x41, 0x14, 0xcc, 0xc9, 0xef, 0x53, 0x91,
    0x24, 0xb2, 0x04, 0xe7, 0xe6, 0xe7, 0x48, 0xc3, 0x0a, 0x28, 0xa3, 0xd1,
    0xd1, 0x83, 0x99, 0x72, 0x43, 0xea, 0xcc, 0xbb, 0xd3, 0x3b, 0x0c, 0x11,
    0x15, 0xa0, 0x32, 0x71, 0x06, 0xa1, 0xe6, 0xa7, 0x52, 0x71, 0xd4, 0x98,
    0x30, 0x86, 0xf6, 0x32, 0xff, 0x0e, 0xb8, 0xb4, 0xc6, 0x31, 0x02, 0xcb,
    0xce, 0xf5, 0xbb, 0x72, 0xda, 0xe1, 0x27, 0x9d, 0x5d, 0xe8, 0xeb, 0x19,
    0x09, 0x6d, 0x8c, 0xdb, 0x07, 0xfa, 0x8e, 0xa9, 0x89, 0x78, 0x8f, 0xac,
    0x23, 0xe6, 0x6e, 0x04, 0x88, 0xc1, 0x93, 0xf3, 0xf3, 0xfe, 0xa8, 0xc8,
    0x83, 0x88, 0x96, 0xbf, 0x3a, 0xe4, 0xb6, 0x84, 0x8d, 0x42, 0xce, 0xd4,
    0xbd, 0xf4, 0x1a, 0xbe, 0x6f, 0xc3, 0x31, 0xb4, 0x42, 0x25, 0xe7, 0xa1,
    0xf7, 0xd3, 0x56, 0x41, 0x47, 0xd5, 0x45, 0x8e, 0x71, 0xaa, 0x90, 0x9c,
    0xb0, 0x2b, 0xe9, 0x58, 0xbb, 0xc4, 0x2e, 0x3a, 0xa5, 0xa2, 0x7c, 0xc6,
    0xea, 0xf4, 0xb6, 0xfe, 0x51, 0xae, 0x44, 0x95, 0x69, 0x4d, 0x8a, 0xb6,
    0x32, 0x0a, 0xab, 0x92, 0x01, 0x83, 0xfd, 0x5b, 0x31, 0xa3, 0x59, 0x04,
    0x2f, 0xbd, 0x67, 0x39, 0x1e, 0xc5, 0xe4, 0xd1, 0x89, 0x2a, 0x2e, 0x52,
    0x10, 0x14, 0x1a, 0x49, 0x4e, 0x93, 0x01, 0xb2, 0x4a, 0x11, 0x3c, 0x47,
    0x4c, 0x7f, 0x2a, 0x73, 0x45, 0x78, 0x47
};
static const uint8_t _utR8s7ClientFinRecord[58] = {
    0x17, 0x03, 0x03, 0x00, 0x35, 0x32, 0xd0, 0x30, 0xe2, 0x73, 0x77, 0x3a,
    0x86, 0x96, 0xc7, 0x99, 0x98, 0x1a, 0xf6, 0xce, 0xd0, 0x7f, 0x87, 0x48,
    0x2e, 0x81, 0x56, 0x5e, 0x39, 0x4e, 0x87, 0xc8, 0x67, 0xf3, 0x3d, 0xf3,
    0xd6, 0x5b, 0x75, 0x06, 0xf1, 0xa6, 0x26, 0xaf, 0x91, 0xd4, 0x82, 0x1d,
    0x5f, 0x7a, 0x1f, 0x21, 0x0e, 0xf8, 0xdd, 0x3c, 0x6d, 0x16
};
static const uint8_t _utR8s7ClientAlertRecord[24] = {
    0x17, 0x03, 0x03, 0x00, 0x13, 0x0f, 0x62, 0x91, 0x55, 0x38, 0x2d, 0xba,
    0x23, 0xc4, 0xe2, 0xc5, 0xf7, 0xf8, 0x4e, 0x6f, 0x2e, 0xd3, 0x08, 0x3d
};
static const uint8_t _utR8s7ServerAlertRecord[24] = {
    0x17, 0x03, 0x03, 0x00, 0x13, 0xb7, 0x25, 0x7b, 0x0f, 0xec, 0xaf, 0x69,
    0xd4, 0xf0, 0x9e, 0x3f, 0x89, 0x1e, 0x2a, 0x25, 0xd1, 0xe2, 0x88, 0x45
};
static const uint8_t _utR8s7CHs[32] = {
    0x2c, 0x3c, 0xb2, 0x4a, 0x10, 0x81, 0xed, 0xb5, 0x95, 0x18, 0xee, 0x68,
    0x61, 0xe8, 0x9a, 0x6b, 0x72, 0xb3, 0x80, 0x1a, 0xfe, 0x77, 0x13, 0xe4,
    0xcb, 0xbc, 0x21, 0xc0, 0x79, 0x5b, 0xf8, 0x31
};
static const uint8_t _utR8s7SHs[32] = {
    0xca, 0xce, 0x3d, 0x55, 0x5c, 0xc1, 0xc5, 0x77, 0xcf, 0x97, 0x0c, 0xff,
    0x28, 0xcf, 0x97, 0x8d, 0x6a, 0x98, 0x00, 0x08, 0x54, 0x42, 0xe1, 0x8d,
    0x69, 0x5b, 0x50, 0xf3, 0x15, 0x1d, 0x18, 0xc8
};
static const uint8_t _utR8s7CAp[32] = {
    0x74, 0x3e, 0x4c, 0x6b, 0x56, 0xcf, 0x39, 0x09, 0xd1, 0xb0, 0x6d, 0x01,
    0x95, 0x6c, 0xcd, 0x2c, 0x4b, 0x37, 0x75, 0x84, 0x49, 0xae, 0xc4, 0x1d,
    0x98, 0xda, 0xe4, 0x49, 0x24, 0xea, 0xa2, 0x99
};
static const uint8_t _utR8s7SAp[32] = {
    0xb6, 0xb8, 0x14, 0x4a, 0xa3, 0x35, 0xed, 0x30, 0x59, 0xc0, 0xc9, 0xc8,
    0xf0, 0xec, 0xab, 0xf7, 0xaf, 0xc9, 0x4a, 0xf6, 0x64, 0x3b, 0xde, 0xcd,
    0xfd, 0x92, 0x10, 0x18, 0x8f, 0xab, 0x74, 0x51
};

/* --------------------------------------------------------------------------------------------- */
/* Starts a replay: injects ClientHello(s), opens, and polls until ClientHello1 is out.          */
/* --------------------------------------------------------------------------------------------- */
static void _UTR8Start(SSFTLSCSession_t *s, const uint8_t *ch1, size_t ch1Len,
                       const uint8_t *x25519Priv, const uint8_t *ch2Opt, size_t ch2Len,
                       const uint8_t *p256PrivOpt)
{
    SSFNetTransport_t *t = &s->transport;
    uint16_t k;

    SSF_REQUIRE(s != NULL);
    SSF_REQUIRE(ch1 != NULL);
    SSF_REQUIRE(x25519Priv != NULL);

    SSFTLSCInit(s, &_utFake, NULL);
    SSFTLSCSetUnauthenticated(s, true);
    _SSFTLSCInjectClientHelloForTest(ch1, ch1Len, x25519Priv);
    _SSFTLSCInjectClientHello2ForTest(ch2Opt, ch2Len, p256PrivOpt);
    _utFakeInLen = 0;
    _utFakeInPos = 0;
    _utFakeOutLen = 0;
    SSF_ASSERT(t->open(t, "server", sizeof("server"), 443u));
    for (k = 0; (k < 20u) && (_utFakeOutLen == 0u); k++) (void)t->pollOpen(t);
    _SSFTLSCInjectClientHelloForTest(NULL, 0u, NULL);
    SSF_ASSERT(_UTOutRecordLen(0u) == (5u + ch1Len));
    SSF_ASSERT(_utFakeOut[0] == SSF_TLS_CT_HANDSHAKE);
    SSF_ASSERT(memcmp(&_utFakeOut[5], ch1, ch1Len) == 0);
}

/* --------------------------------------------------------------------------------------------- */
/* Polls to handshake end, checking handshake and then application traffic secrets. Returns     */
/* false, the session ended, when rsa1024 (the trace's server key is RFC 8448's 1024-bit RSA)   */
/* and the RSA verify floor is above it: the handshake secrets still match the trace and        */
/* CertificateVerify is refused.                                                                */
/* --------------------------------------------------------------------------------------------- */
static bool _UTR8Finish(SSFTLSCSession_t *s, const uint8_t *cHs, const uint8_t *sHs,
                        const uint8_t *cAp, const uint8_t *sAp, bool rsa1024)
{
    SSFNetIOResult_t r = SSF_NET_IO_WANT_READ;
    bool hsChecked = false;
    uint16_t k;

    SSF_REQUIRE(s != NULL);
    SSF_REQUIRE(cHs != NULL);
    SSF_REQUIRE(sHs != NULL);
    SSF_REQUIRE(cAp != NULL);
    SSF_REQUIRE(sAp != NULL);

    for (k = 0; (k < 60u) && ((r == SSF_NET_IO_WANT_READ) || (r == SSF_NET_IO_WANT_WRITE)); k++)
    {
        r = s->transport.pollOpen(&s->transport);
        /* Handshake keys in place and not yet checked? */
        if ((!hsChecked) && (s->hsState == SSF_TLSC_HS_RECV_EE_CERT))
        {
            /* Yes, check them against the trace */
            SSF_ASSERT(memcmp(s->clientHsTrafficSecret, cHs, 32u) == 0);
            SSF_ASSERT(memcmp(s->serverHsTrafficSecret, sHs, 32u) == 0);
            hsChecked = true;
        }
    }
    _SSFTLSCInjectClientHello2ForTest(NULL, 0u, NULL);
    /* Is the trace's server key below the RSA verify floor? */
    if (rsa1024 && (!_UT_R8_FULL))
    {
        /* Yes, CertificateVerify is refused and the session ends */
        SSF_ASSERT((hsChecked) && (r == SSF_NET_IO_ERROR));
        SSF_ASSERT(SSFTLSCGetHandshakeState(s) != SSF_TLSC_HS_COMPLETE);
        s->transport.close(&s->transport);
        SSFTLSCDeInit(s);
        return false;
    }
    /* No */
    SSF_ASSERT((hsChecked) && (r == SSF_NET_IO_SUCCESS));
    SSF_ASSERT(SSFTLSCGetHandshakeState(s) == SSF_TLSC_HS_COMPLETE);
    SSF_ASSERT(memcmp(s->rec.clientAppTrafficSecret, cAp, 32u) == 0);
    SSF_ASSERT(memcmp(s->rec.serverAppTrafficSecret, sAp, 32u) == 0);
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns the offset of the next non-CCS client record at or after *off, advancing it.          */
/* --------------------------------------------------------------------------------------------- */
static size_t _UTR8NextOut(size_t *off)
{
    size_t at;

    SSF_REQUIRE(off != NULL);

    while ((*off < _utFakeOutLen) && (_utFakeOut[*off] == SSF_TLS_CT_CHANGE_CIPHER))
    {
        SSF_ASSERT(_UTOutRecordLen(*off) == 6u);
        *off += 6u;
    }
    at = *off;
    *off += _UTOutRecordLen(at);
    SSF_ASSERT(*off <= _utFakeOutLen);
    return at;
}

/* --------------------------------------------------------------------------------------------- */
/* Ends a replay: the client's close_notify is the trace's record; the server's closes.          */
/* --------------------------------------------------------------------------------------------- */
static void _UTR8Close(SSFTLSCSession_t *s, const uint8_t *cAlert, const uint8_t *sAlert)
{
    SSFNetTransport_t *t = &s->transport;
    uint8_t buf[16];
    size_t n;

    SSF_REQUIRE(s != NULL);
    SSF_REQUIRE(cAlert != NULL);
    SSF_REQUIRE(sAlert != NULL);

    _utFakeOutLen = 0;
    SSF_ASSERT(t->shutdown(t) == SSF_NET_IO_SUCCESS);

    SSF_ASSERT((_utFakeOutLen == 24u) && (memcmp(_utFakeOut, cAlert, 24u) == 0));
    SSF_ASSERT(SSFTLSCIsPeerCloseNotify(s) == false);
    _UTQueueRecord(sAlert, 24u);
    SSF_ASSERT((t->recv(t, buf, sizeof(buf), &n) == SSF_NET_IO_CLOSED) && (n == 0u));
    SSF_ASSERT(SSFTLSCIsPeerCloseNotify(s));
    t->close(t);
    SSF_ASSERT(SSFTLSCIsPeerCloseNotify(s) == false);
    SSFTLSCDeInit(s);
}

/* --------------------------------------------------------------------------------------------- */
/* RFC 8448 7: compatibility mode, 32-byte session id and a server change_cipher_spec.           */
/* --------------------------------------------------------------------------------------------- */
static void _SSFTLSCUTRfc8448Compat(void)
{
    SSFTLSCSession_t *s = &_utSession2;
    size_t off = 0;
    size_t at;

    if (!SSF_TLSC_UT_RECORD_FITS(sizeof(_utR8s7FlightRecord))) return;  /* The trace's flight */

    _UTR8Start(s, _utR8s7ClientHello, sizeof(_utR8s7ClientHello), _utR8s7ClientPriv, NULL, 0u,
               NULL);
    _UTQueueRecord(_utR8s7ShRecord, sizeof(_utR8s7ShRecord));
    _UTQueueRecord(_utR8s7CcsRecord, sizeof(_utR8s7CcsRecord));
    _UTQueueRecord(_utR8s7FlightRecord, sizeof(_utR8s7FlightRecord));
    if (!_UTR8Finish(s, _utR8s7CHs, _utR8s7SHs, _utR8s7CAp, _utR8s7SAp, true)) return;
    (void)_UTR8NextOut(&off);                                     /* ClientHello */
    at = _UTR8NextOut(&off);
    SSF_ASSERT(_UTOutRecordLen(at) == sizeof(_utR8s7ClientFinRecord));
    SSF_ASSERT(memcmp(&_utFakeOut[at], _utR8s7ClientFinRecord, sizeof(_utR8s7ClientFinRecord)) == 0);
    SSF_ASSERT(off == _utFakeOutLen);
    _UTR8Close(s, _utR8s7ClientAlertRecord, _utR8s7ServerAlertRecord);
}

/* --------------------------------------------------------------------------------------------- */
/* RFC 8448 5: x25519-only ClientHello1, HRR to secp256r1 with cookie, message_hash.             */
/* --------------------------------------------------------------------------------------------- */
static void _SSFTLSCUTRfc8448Hrr(void)
{
    SSFTLSCSession_t *s = &_utSession2;
    size_t off = 0;
    size_t at;

    if (!SSF_TLSC_UT_RECORD_FITS(sizeof(_utR8s5FlightRecord))) return;  /* The trace's flight */

    _UTR8Start(s, _utR8s5ClientHello, sizeof(_utR8s5ClientHello), _utR8s5ClientPriv,
               _utR8s5ClientHello2, sizeof(_utR8s5ClientHello2), _utR8s5P256Priv);
    _UTQueueRecord(_utR8s5HrrRecord, sizeof(_utR8s5HrrRecord));
    _UTQueueRecord(_utR8s5ShRecord, sizeof(_utR8s5ShRecord));
    _UTQueueRecord(_utR8s5FlightRecord, sizeof(_utR8s5FlightRecord));
    if (!_UTR8Finish(s, _utR8s5CHs, _utR8s5SHs, _utR8s5CAp, _utR8s5SAp, true)) return;
    (void)_UTR8NextOut(&off);                                     /* ClientHello1 */
    at = _UTR8NextOut(&off);                                      /* ClientHello2, as given */
    SSF_ASSERT(_UTOutRecordLen(at) == (5u + sizeof(_utR8s5ClientHello2)));
    SSF_ASSERT(memcmp(&_utFakeOut[at + 5u], _utR8s5ClientHello2, sizeof(_utR8s5ClientHello2)) == 0);
    at = _UTR8NextOut(&off);
    SSF_ASSERT(_UTOutRecordLen(at) == sizeof(_utR8s5ClientFinRecord));
    SSF_ASSERT(memcmp(&_utFakeOut[at], _utR8s5ClientFinRecord, sizeof(_utR8s5ClientFinRecord)) == 0);
    SSF_ASSERT(off == _utFakeOutLen);
    _UTR8Close(s, _utR8s5ClientAlertRecord, _utR8s5ServerAlertRecord);
}

#if _UT_TLSC_TRACES
/* --------------------------------------------------------------------------------------------- */
/* RFC 8448 6: client authentication, answered with the client's own RSA-2048 certificate.       */
/* --------------------------------------------------------------------------------------------- */
static void _SSFTLSCUTRfc8448ClientAuth(void)
{
    static SSFPKey_t key;
    static uint8_t flight[1024];
    static uint8_t th[2048];
    SSFTLSCSession_t *s = &_utSession2;
    SSFTLSRecordState_t cliHs;
    SSFX509Cert_t cert;
    const size_t certLen = sizeof(_utClientRSA2048Cert);
    size_t flightLen = 0;
    size_t thLen = 0;
    size_t off = 0;
    size_t at;
    size_t n;
    uint8_t ct;
    uint8_t h[32];
    uint8_t vd[32];
    uint16_t sigLen;
    static const char ctx[] = "TLS 1.3, client CertificateVerify";
    static uint8_t content[64 + sizeof(ctx) + 32];

    if (!SSF_TLSC_UT_RECORD_FITS(sizeof(_utR8s6FlightRecord))) return;  /* The trace's flight */

    SSF_ASSERT(SSFPKeyDecodeDER(_utClientRSA2048Key, sizeof(_utClientRSA2048Key), &key));
    _UTR8Start(s, _utR8s6ClientHello, sizeof(_utR8s6ClientHello), _utR8s6ClientPriv, NULL, 0u,
               NULL);
    s->hsState = SSF_TLSC_HS_IDLE;                                /* Set while not open */
    SSF_ASSERT(_SSFTLSCUTSetOne(s, _utClientRSA2048Cert, certLen, &key));
    s->hsState = SSF_TLSC_HS_RECV_SH;
    _UTQueueRecord(_utR8s6ShRecord, sizeof(_utR8s6ShRecord));
    _UTQueueRecord(_utR8s6FlightRecord, sizeof(_utR8s6FlightRecord));
    if (!_UTR8Finish(s, _utR8s6CHs, _utR8s6SHs, _utR8s6CAp, _utR8s6SAp, false)) return;
    SSF_ASSERT(s->clientScheme == SSF_TLS_SIG_RSA_PSS_RSAE_SHA256);

    /* The client's protected flight under the trace's client handshake key, joined */
    memset(&cliHs, 0, sizeof(cliHs));
    _UTStateFrom(&cliHs, _utR8s6CHs);
    (void)_UTR8NextOut(&off);                                     /* ClientHello */
    while (off < _utFakeOutLen)
    {
        at = _UTR8NextOut(&off);
        SSF_ASSERT(SSFTLSRecordDecrypt(&cliHs, &_utFakeOut[at], &_utFakeOut[at + 5u],
                                       _UTOutRecordLen(at) - 5u, &flight[flightLen],
                                       sizeof(flight) - flightLen, &n, &ct));
        SSF_ASSERT(ct == SSF_TLS_CT_HANDSHAKE);
        flightLen += n;
    }
    SSFTLSRecordStateDeInit(&cliHs);

    /* Certificate: context empty, one entry, no extensions */
    SSF_ASSERT(flightLen > (13u + certLen));
    SSF_ASSERT((flight[0] == SSF_TLS_HS_CERTIFICATE) && (flight[4] == 0u));
    SSF_ASSERT(memcmp(&flight[11], _utClientRSA2048Cert, certLen) == 0);
    SSF_ASSERT((flight[11u + certLen] == 0u) && (flight[12u + certLen] == 0u));
    /* Transcript: the trace's ClientHello, ServerHello and server flight, then this flight */
    memcpy(&th[thLen], _utR8s6ClientHello, sizeof(_utR8s6ClientHello));
    thLen += sizeof(_utR8s6ClientHello);
    memcpy(&th[thLen], &_utR8s6ShRecord[5], sizeof(_utR8s6ShRecord) - 5u);
    thLen += (sizeof(_utR8s6ShRecord) - 5u);
    memcpy(&th[thLen], _utR8s6ServerFlight, sizeof(_utR8s6ServerFlight));
    thLen += sizeof(_utR8s6ServerFlight);
    memcpy(&th[thLen], flight, 13u + certLen);
    thLen += (13u + certLen);
    /* CertificateVerify: rsa_pss_rsae_sha256 over the client context, verified with the leaf */
    at = (13u + certLen);
    SSF_ASSERT((flight[at] == SSF_TLS_HS_CERTIFICATE_VERIFY) && (flight[at + 4u] == 0x08u) &&
               (flight[at + 5u] == 0x04u));
    sigLen = (uint16_t)(((uint16_t)flight[at + 6u] << 8) | flight[at + 7u]);
    SSFSHA256(th, (uint32_t)thLen, h, sizeof(h));
    memset(content, 0x20, 64);
    memcpy(&content[64], ctx, sizeof(ctx));
    memcpy(&content[64u + sizeof(ctx)], h, sizeof(h));
    SSFSHA256(content, (uint32_t)sizeof(content), h, sizeof(h));
    SSF_ASSERT(SSFX509Parse(_utClientRSA2048Cert, (uint32_t)certLen, &cert));
    SSF_ASSERT(SSFRSAVerifyPSS(cert.pubKey, cert.pubKeyLen, SSF_RSA_HASH_SHA256, h, 32u, 32u,
                               &flight[at + 8u], sigLen));
    memcpy(&th[thLen], &flight[at], 8u + (size_t)sigLen);
    thLen += (8u + (size_t)sigLen);
    /* Finished over all of it, keyed from the trace's client handshake secret */
    at += (8u + (size_t)sigLen);
    SSF_ASSERT((flightLen == (at + 36u)) && (flight[at] == SSF_TLS_HS_FINISHED));
    SSFSHA256(th, (uint32_t)thLen, h, sizeof(h));
    SSFTLSComputeFinished(SSF_HMAC_HASH_SHA256, _utR8s6CHs, 32u, h, 32u, vd, sizeof(vd));
    SSF_ASSERT(memcmp(&flight[at + 4u], vd, 32u) == 0);

    /* The application keys match the trace, so its close_notify records do too */
    _UTR8Close(s, _utR8s6ClientAlertRecord, _utR8s6ServerAlertRecord);
}
#endif /* _UT_TLSC_HAS_PSS */

/* --------------------------------------------------------------------------------------------- */
/* Negative tests on the RFC 8448 3 server flight, re-signed (ssftlsc_ut_r8flight.h): modified, */
/* re-encrypted, alert checked.                                                                  */
/* --------------------------------------------------------------------------------------------- */
/* Scrub hook: counts the wipes reported by name and checks each buffer is zero when reported. */
#define SSF_TLSC_UT_MAX_SCRUBS (64u)
static const char *_utScrubWhat[SSF_TLSC_UT_MAX_SCRUBS];
static uint8_t _utScrubCount;

/* --------------------------------------------------------------------------------------------- */
/* Scrub hook: records the name of each wiped buffer and checks it is zero.                      */
/* --------------------------------------------------------------------------------------------- */
static void _UTScrubRecord(void *ctx, const char *what, const void *buf, size_t len)
{
    size_t i;

    SSF_REQUIRE(what != NULL);
    SSF_REQUIRE((buf != NULL) || (len == 0u));

    (void)ctx;
    for (i = 0; i < len; i++) SSF_ASSERT(((const uint8_t *)buf)[i] == 0u);
    if (_utScrubCount < SSF_TLSC_UT_MAX_SCRUBS) _utScrubWhat[_utScrubCount++] = what;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if the scrub hook saw a wipe named what.                                         */
/* --------------------------------------------------------------------------------------------- */
static bool _UTScrubbed(const char *what)
{
    uint8_t i;

    SSF_REQUIRE(what != NULL);

    for (i = 0; i < _utScrubCount; i++) { if (strcmp(_utScrubWhat[i], what) == 0) return true; }
    return false;
}

/* --------------------------------------------------------------------------------------------- */
/* Secret wipes: SSFTLSRecScrubBuf zeroes exactly bufLen bytes; SSFTLSRecScrub also reports.     */
/* --------------------------------------------------------------------------------------------- */
static void _SSFTLSCUTScrub(void)
{
    uint8_t b[41];
    size_t i;

    /* Odd length at an odd offset: every byte in range zeroed, the neighbors untouched */
    memset(b, 0xA5, sizeof(b));
    SSFTLSRecScrubBuf(&b[1], 37u);
    SSF_ASSERT(b[0] == 0xA5u);
    for (i = 1u; i <= 37u; i++) SSF_ASSERT(b[i] == 0u);
    for (i = 38u; i < sizeof(b); i++) SSF_ASSERT(b[i] == 0xA5u);

    /* A NULL buffer is allowed only with a zero length */
    SSFTLSRecScrubBuf(NULL, 0u);
    SSF_ASSERT_TEST(SSFTLSRecScrubBuf(NULL, 1u));

    /* The named form zeroes the same way and reports the name to the hook */
    memset(b, 0x5A, sizeof(b));
    _utScrubCount = 0;
    _ssftlsrecScrubTestHook = _UTScrubRecord;
    SSFTLSRecScrub("utScrubName", b, sizeof(b));
    _ssftlsrecScrubTestHook = NULL;
    for (i = 0u; i < sizeof(b); i++) SSF_ASSERT(b[i] == 0u);
    SSF_ASSERT(_UTScrubbed("utScrubName"));
    SSFTLSRecScrub("utScrubEmpty", NULL, 0u);
    SSF_ASSERT_TEST(SSFTLSRecScrub(NULL, b, 1u));
    SSF_ASSERT_TEST(SSFTLSRecScrub("utScrubBad", NULL, 1u));
    _utScrubCount = 0;
}

/* --------------------------------------------------------------------------------------------- */
/* True if buf[0..len) is all zero.                                                              */
/* --------------------------------------------------------------------------------------------- */
static bool _UTZero(const void *buf, size_t len)
{
    size_t i;

    SSF_REQUIRE(buf != NULL);

    for (i = 0; i < len; i++) { if (((const uint8_t *)buf)[i] != 0u) return false; }
    return true;
}

#if _UT_TLSC_EC_GROUPS
/* --------------------------------------------------------------------------------------------- */
/* HRR to secp256r1: key wipes, ClientHello2's share from the kept key, a second HRR refused.    */
/* --------------------------------------------------------------------------------------------- */
static void _SSFTLSCUTHrrKeys(SSFTLSCUTFd_t l, uint16_t port)
{
    SSFNetTransport_t *t = &_utSession.transport;
    static uint8_t ch1Rec[SSF_TLS_RECORD_HEADER_SIZE + SSF_TLSC_CH_SIZE];
    static uint8_t ch2Rec[SSF_TLS_RECORD_HEADER_SIZE + SSF_TLSC_CH_SIZE];
    static uint8_t hrrRec[SSF_TLSC_CH_SIZE + 256u];
    SSFTLSCUTClientHello_t ch1;
    SSFTLSCUTClientHello_t ch2;
    SSFTLSCUTFd_t peer;
    SSFPortTick_t end;
    SSFNetIOResult_t r = SSF_NET_IO_WANT_READ;
    uint8_t pub[SSF_ECDSA_MAX_PUB_KEY_SIZE];
    size_t pubLen;
    size_t hrrLen;
    size_t n = 0;
    int ks;

    /* The HRR below is a plaintext record of at least 110 bytes */
    if (!SSF_TLSC_UT_PLAIN_FITS(110u)) return;

    /* ---- ClientHello1, then an HRR to secp256r1 ---- */
    _utScrubCount = 0;
    _ssftlsrecScrubTestHook = _UTScrubRecord;
    peer = _SSFTLSCUTSendHrr(l, port, ch1Rec, sizeof(ch1Rec), &ch1,
                             SSF_TLS_CS_AES_128_GCM_SHA256, 0u, hrrRec, sizeof(hrrRec), &hrrLen);
#if (SSF_EC_CONFIG_ENABLE_P384 == 1) && (SSF_TLSC_CONFIG_PQ_ONLY == 0u)
    /* ClientHello1's secp384r1 key: its stack copy wiped once kept */
    SSF_ASSERT(_UTScrubbed("ecPriv"));
#endif

    /* ---- ClientHello2: its key's stack copy wiped too ---- */
    _utScrubCount = 0;
    end = (SSFPortGetTick64() + SSF_TLSC_UT_WAIT_TICKS);
    while ((n == 0u) && (SSFPortGetTick64() < end))
    {
        (void)t->pollOpen(t);
        if (_SSFTLSCUTReadable(peer)) n = _SSFTLSCUTRecvRecord(peer, ch2Rec, sizeof(ch2Rec));
    }
    _ssftlsrecScrubTestHook = NULL;
    SSF_ASSERT(n > 0u);
    SSF_ASSERT(_UTScrubbed("ecPriv"));

    /* ---- Its one share is the public key of the key kept for the ServerHello ---- */
    _SSFTLSCUTParseClientHello(ch2Rec, n, &ch2);
    ks = _SSFTLSCUTFindExt(&ch2, SSF_TLS_EXT_KEY_SHARE);
    SSF_ASSERT((ks >= 0) && (ch2.extLen[ks] == (2u + 4u + 65u)));
    SSF_ASSERT(SSFECDSAPubKeyFromPrivKey(SSF_EC_CURVE_P256, _utSession.ephemeralPrivKey, 32u,
                                         pub, sizeof(pub), &pubLen));
    SSF_ASSERT((pubLen == 65u) && (memcmp(pub, &ch2.extData[ks][6], 65u) == 0));

    /* ---- A second HRR: unexpected_message (RFC 8446 4.1.4) ---- */
    SSF_ASSERT(send(peer, (const char *)hrrRec, (int)hrrLen, 0) == (int)hrrLen);
    end = (SSFPortGetTick64() + SSF_TLSC_UT_WAIT_TICKS);
    while (((r == SSF_NET_IO_WANT_READ) || (r == SSF_NET_IO_WANT_WRITE)) &&
           (SSFPortGetTick64() < end))
    { r = t->pollOpen(t); }
    SSF_ASSERT(r == SSF_NET_IO_ERROR);
    n = _SSFTLSCUTRecvRecord(peer, ch2Rec, sizeof(ch2Rec));
    SSF_ASSERT(n == 7u);
    SSF_ASSERT((ch2Rec[0] == SSF_TLS_CT_ALERT) && (ch2Rec[5] == 2u) &&
               (ch2Rec[6] == SSF_TLS_ALERT_UNEXPECTED_MSG));
    t->close(t);
    (void)SSF_TLSC_UT_CLOSE(peer);
}
#endif /* _UT_TLSC_EC_GROUPS */

/* --------------------------------------------------------------------------------------------- */
/* Every secret, key and plaintext buffer of a session is zero (after a failure or a close).     */
/* --------------------------------------------------------------------------------------------- */
static void _UTSessionWiped(const SSFTLSCSession_t *s)
{
    SSF_REQUIRE(s != NULL);

    SSF_ASSERT(_UTZero(s->ephemeralPrivKey, sizeof(s->ephemeralPrivKey)));
    SSF_ASSERT(_UTZero(s->savedHandshakeSecret, sizeof(s->savedHandshakeSecret)));
    SSF_ASSERT(_UTZero(s->clientHsTrafficSecret, sizeof(s->clientHsTrafficSecret)));
    SSF_ASSERT(_UTZero(s->serverHsTrafficSecret, sizeof(s->serverHsTrafficSecret)));
    SSF_ASSERT(_UTZero(s->rec.clientAppTrafficSecret, sizeof(s->rec.clientAppTrafficSecret)));
    SSF_ASSERT(_UTZero(s->rec.serverAppTrafficSecret, sizeof(s->rec.serverAppTrafficSecret)));
    SSF_ASSERT(_UTZero(s->rec.exporterMasterSecret, sizeof(s->rec.exporterMasterSecret)));
    SSF_ASSERT(_UTZero(s->hsBuf, sizeof(s->hsBuf)));
    SSF_ASSERT((!s->rec.sendStateInited) && (!s->rec.recvStateInited));
}

/* --------------------------------------------------------------------------------------------- */
/* Replays RFC 8448 3 with a cut, optionally corrupt, server flight; returns the alert. A NULL   */
/* flight sends one record whose inner plaintext is len zero bytes, with no content type.        */
/* --------------------------------------------------------------------------------------------- */
static uint8_t _UTR8FlightAlertEx(const uint8_t *flight, size_t len, const size_t *cuts,
                                  uint8_t nCuts, uint8_t corrupt, size_t recvCap)
{
    SSFTLSCSession_t *s = &_utSession2;
    SSFNetIOResult_t r = SSF_NET_IO_WANT_READ;
    SSFTLSRecordState_t st;
    uint8_t pt[16];
    size_t n;
    size_t off = 0;
    size_t at;
    uint8_t ct;
    uint8_t alert;
    uint8_t i;
    uint32_t k;

    SSF_REQUIRE((flight != NULL) || ((nCuts == 0u) && (len > 0u) && (len <= 64u)));
    SSF_REQUIRE((cuts != NULL) || (nCuts == 0u));

    _UTR8Start(s, _utR8ClientHello, sizeof(_utR8ClientHello), _utR8ClientPriv, NULL, 0u, NULL);
    _UTQueueRecord(_utR8ShRecord, sizeof(_utR8ShRecord));
    memset(&st, 0, sizeof(st));
    _UTStateFrom(&st, _utR8SHsTraffic);
    /* All-zero inner plaintext? */
    if (flight == NULL)
    {
        /* Yes, sealed by hand (RecordEncrypt always adds a type): sequence 0, nonce = IV */
        static const uint8_t zeros[64] = { 0 };
        uint8_t *rec = &_utFakeIn[_utFakeInLen];

        SSF_ASSERT(st.cipherSuite == SSF_TLS_CS_AES_128_GCM_SHA256);
        SSF_ASSERT((sizeof(_utFakeIn) - _utFakeInLen) >= (5u + len + 16u));
        rec[0] = SSF_TLS_CT_APPLICATION; rec[1] = 0x03u; rec[2] = 0x03u;
        rec[3] = (uint8_t)((len + 16u) >> 8); rec[4] = (uint8_t)(len + 16u);
        SSFAESGCMEncrypt(zeros, len, st.iv, sizeof(st.iv), rec, 5u, st.key, st.keyLen,
                         &rec[5u + len], 16u, &rec[5], len);
        _utFakeInLen += 5u + len + 16u;
    }
    for (i = 0; (flight != NULL) && (i <= nCuts); i++)
    {
        size_t from = ((i == 0u) ? 0u : cuts[i - 1u]);
        size_t to = ((i == nCuts) ? len : cuts[i]);

        SSF_ASSERT(from < to);
        SSF_ASSERT(SSFTLSRecordEncrypt(&st, SSF_TLS_CT_HANDSHAKE, &flight[from], (to - from),
                                       &_utFakeIn[_utFakeInLen], (sizeof(_utFakeIn) - _utFakeInLen),
                                       &n));
        /* Record to corrupt? */
        if (i == corrupt)
        {
            /* Yes, flip ciphertext byte 10, or byte 0 if shorter */
            _utFakeIn[_utFakeInLen + 5u + (((n - 5u) > (10u + 16u)) ? 10u : 0u)] ^= 0x01u;
        }
        _utFakeInLen += n;
    }
    SSFTLSRecordStateDeInit(&st);
    _utFakeRecvCap = recvCap;
    _utFakeRecvStall = false;
    for (k = 0; (k < 200000u) && ((r == SSF_NET_IO_WANT_READ) || (r == SSF_NET_IO_WANT_WRITE));
         k++)
    {
        r = s->transport.pollOpen(&s->transport);
    }
    _utFakeRecvCap = 0;
    /* Handshake completed? */
    if (r == SSF_NET_IO_SUCCESS)
    {
        /* Yes, no alert */
        s->transport.close(&s->transport);
        SSFTLSCDeInit(s);
        return 0u;
    }
    SSF_ASSERT(r == SSF_NET_IO_ERROR);
    /* The failure wiped the session at once, before close() */
    _UTSessionWiped(s);
    /* After ClientHello (and the CCS): one alert, protected with the client handshake key */
    (void)_UTR8NextOut(&off);
    at = _UTR8NextOut(&off);
    SSF_ASSERT(off == _utFakeOutLen);
    memset(&st, 0, sizeof(st));
    _UTStateFrom(&st, _utR8CHsTraffic);
    SSF_ASSERT(SSFTLSRecordDecrypt(&st, &_utFakeOut[at], &_utFakeOut[at + 5u],
                                   (_UTOutRecordLen(at) - 5u), pt, sizeof(pt), &n, &ct));
    SSFTLSRecordStateDeInit(&st);
    SSF_ASSERT((ct == SSF_TLS_CT_ALERT) && (n == 2u) && (pt[0] == 2u));
    alert = pt[1];
    s->transport.close(&s->transport);
    SSFTLSCDeInit(s);
    return alert;
}

/* --------------------------------------------------------------------------------------------- */
/* Replays RFC 8448 3 with the flight as one record; returns the alert sent, 0 if none.          */
/* --------------------------------------------------------------------------------------------- */
static uint8_t _UTR8FlightAlert(const uint8_t *flight, size_t len, bool corruptRecord)
{
    SSF_REQUIRE(flight != NULL);

    return _UTR8FlightAlertEx(flight, len, NULL, 0u, ((corruptRecord) ? 0u : 0xFFu), 0u);
}


#if SSF_TLSC_CONFIG_MAX_HANDSHAKE_MSG == 0u
/* --------------------------------------------------------------------------------------------- */
/* Returns the pre-key alert for an n-byte record after 4 buffered ServerHello bytes.            */
/* --------------------------------------------------------------------------------------------- */
static uint8_t _UTPreKeySplitAlert(size_t n)
{
    SSFTLSCSession_t *s = &_utSession2;
    SSFNetTransport_t *t = &s->transport;
    SSFNetIOResult_t r = SSF_NET_IO_WANT_READ;
    const size_t msgLen = (SSF_TLSC_HSBUF_SIZE - 4u);
    uint16_t k;
    uint8_t alert;

    SSF_REQUIRE((9u + 5u + n) <= sizeof(_utFakeIn));

    SSFTLSCInit(s, &_utFake, NULL);

    SSFTLSCSetUnauthenticated(s, true);
    _utFakeInLen = 0;
    _utFakeInPos = 0;
    _utFakeOutLen = 0;
    SSF_ASSERT(t->open(t, "localhost", sizeof("localhost"), 443u));
    for (k = 0; (k < 20u) && (_utFakeOutLen == 0u); k++) (void)t->pollOpen(t);
    SSF_ASSERT(_utFakeOutLen > 0u);                            /* ClientHello sent */
    memset(_utFakeIn, 0, 9u + 5u + n);
    _utFakeIn[0] = SSF_TLS_CT_HANDSHAKE; _utFakeIn[1] = 0x03; _utFakeIn[2] = 0x03;
    _utFakeIn[3] = 0x00; _utFakeIn[4] = 0x04;
    _utFakeIn[5] = SSF_TLS_HS_SERVER_HELLO; _utFakeIn[6] = (uint8_t)(msgLen >> 16);
    _utFakeIn[7] = (uint8_t)(msgLen >> 8); _utFakeIn[8] = (uint8_t)msgLen;
    _utFakeIn[9] = SSF_TLS_CT_HANDSHAKE; _utFakeIn[10] = 0x03; _utFakeIn[11] = 0x03;
    _utFakeIn[12] = (uint8_t)(n >> 8); _utFakeIn[13] = (uint8_t)n;
    _utFakeInLen = (9u + 5u + n);
    for (k = 0; (k < 100u) && ((r == SSF_NET_IO_WANT_READ) || (r == SSF_NET_IO_WANT_WRITE)); k++)
    {
        _utFakeOutLen = 0;
        r = t->pollOpen(t);
    }
    SSF_ASSERT(r == SSF_NET_IO_ERROR);
    SSF_ASSERT((_utFakeOutLen == 7u) && (_utFakeOut[0] == SSF_TLS_CT_ALERT) &&
               (_utFakeOut[5] == 2u));
    alert = _utFakeOut[6];
    t->close(t);
    SSFTLSCDeInit(s);
    return alert;
}
#endif /* SSF_TLSC_CONFIG_MAX_HANDSHAKE_MSG */

#if _UT_TLSC_TRACES && !_UT_TLSC_PQ_ONLY
/* --------------------------------------------------------------------------------------------- */
/* One receive buffer: fragments decrypt in hsBuf and never overwrite buffered bytes.            */
/* --------------------------------------------------------------------------------------------- */
static void _SSFTLSCUTOneRecvBuffer(void)
{
    const size_t L = SSF_TLSC_UT_R8_FLIGHT_LEN;

    /* Beyond hsBuf, the send record and the handshake scratch, nothing record-sized */
#if SSF_TLSC_CONFIG_MAX_RECV_RECORD >= 2048u
    SSF_ASSERT((sizeof(SSFTLSCSession_t) - sizeof(_utSession.hsBuf) -
                sizeof(_utSession.sendRecordBuf) - sizeof(_utSession.hsScratch)) <
               SSF_TLSC_CONFIG_MAX_RECV_RECORD);
#endif

    if (SSF_TLSC_UT_RECORD_FITS(SSF_TLSC_UT_R8_FLIGHT_RECORD_LEN))
    {
        /* Cut inside EE's header, the certificate, and before the Finished */
        const size_t cuts[3] = { 3u, SSF_TLSC_UT_R8_CERT_AT + 100u, SSF_TLSC_UT_R8_FIN_AT };

        _UTR8BuildFlight();
        SSF_ASSERT(_UTR8FlightAlertEx(_utR8Flight, L, cuts, 3u, 0xFFu, 0u) == 0u);
        /* The same, a byte per read with a stall between reads */
        SSF_ASSERT(_UTR8FlightAlertEx(_utR8Flight, L, cuts, 3u, 0xFFu, 1u) == 0u);
        /* A bad ciphertext byte in a later piece: bad_record_mac, also a byte at a time */
        SSF_ASSERT(_UTR8FlightAlertEx(_utR8Flight, L, cuts, 3u, 1u, 0u) ==
                   SSF_TLS_ALERT_BAD_RECORD_MAC);
        SSF_ASSERT(_UTR8FlightAlertEx(_utR8Flight, L, cuts, 3u, 2u, 1u) ==
                   SSF_TLS_ALERT_BAD_RECORD_MAC);
    }

#if SSF_TLSC_CONFIG_MAX_HANDSHAKE_MSG != 0u
    /* SSF_TLSC_CONFIG_MAX_HANDSHAKE_MSG (wip/mldsa_plan.txt X02): a message of that size is  */
    /* taken however it is cut, here all but its last byte buffered when a full record brings */
    /* the last byte and as much of the next message as a record holds; one byte more is      */
    /* refused at its header                                                                  */
#if (SSF_TLSC_CONFIG_MAX_HANDSHAKE_MSG / SSF_TLSC_CONFIG_MAX_RECV_RECORD) <= 16u
    if (SSF_TLSC_UT_PLAIN_FITS(sizeof(_utR8ShRecord) - 5u))
    {
        static uint8_t f[SSF_TLSC_CONFIG_MAX_HANDSHAKE_MSG + SSF_TLSC_CONFIG_MAX_RECV_RECORD];
        const size_t max = SSF_TLSC_CONFIG_MAX_HANDSHAKE_MSG;
        const size_t rec = SSF_TLSC_CONFIG_MAX_RECV_RECORD;
        size_t cuts[18];
        uint8_t nCuts = 0;
        size_t at;
        uint8_t a;

        memset(f, 0, sizeof(f));
        f[0] = SSF_TLS_HS_ENCRYPTED_EXTENSIONS; f[1] = (uint8_t)((max - 4u) >> 16);
        f[2] = (uint8_t)((max - 4u) >> 8); f[3] = (uint8_t)(max - 4u);
        f[max] = SSF_TLS_HS_ENCRYPTED_EXTENSIONS;         /* The next message, cut short */
        f[max + 2u] = (uint8_t)((rec - 5u) >> 8); f[max + 3u] = (uint8_t)(rec - 5u);
        for (at = rec; at < (max - 1u); at += rec) cuts[nCuts++] = at;
        cuts[nCuts++] = (max - 1u);
        a = _UTR8FlightAlertEx(f, (max - 1u) + rec, cuts, nCuts, 0xFFu, 0u);
        SSF_ASSERT((a != 0u) && (a != SSF_TLS_ALERT_INTERNAL_ERROR) &&
                   (a != SSF_TLS_ALERT_BAD_RECORD_MAC));
        f[1] = (uint8_t)((max - 3u) >> 16); f[2] = (uint8_t)((max - 3u) >> 8);
        f[3] = (uint8_t)(max - 3u);
        SSF_ASSERT(_UTR8FlightAlertEx(f, 4u, NULL, 0u, 0xFFu, 0u) ==
                   SSF_TLS_ALERT_INTERNAL_ERROR);
    }
#endif
#else /* SSF_TLSC_CONFIG_MAX_HANDSHAKE_MSG */
    /* 4 bytes buffered: a record filling hsBuf is taken, one byte more is the build's limit */
    {
        static uint8_t f[SSF_TLSC_HSBUF_SIZE + 1u];
        const size_t room = (SSF_TLSC_HSBUF_SIZE - 4u);
        const size_t cut[1] = { 4u };
        uint8_t a;

        a = _UTPreKeySplitAlert(room);
        SSF_ASSERT((a != SSF_TLS_ALERT_INTERNAL_ERROR) && (a != SSF_TLS_ALERT_RECORD_OVERFLOW));
        SSF_ASSERT(_UTPreKeySplitAlert(room + 1u) == SSF_TLS_ALERT_INTERNAL_ERROR);
        if ((room + 16u) <= 16384u)                       /* Else over 2^14: record_overflow */
        {
            SSF_ASSERT(_UTPreKeySplitAlert(room + 16u) == SSF_TLS_ALERT_INTERNAL_ERROR);
        }

        /* Protected: the inner content type takes a byte, so the filling piece is room - 1 */
        if (SSF_TLSC_UT_PLAIN_FITS(sizeof(_utR8ShRecord) - 5u))
        {
            memset(f, 0, sizeof(f));
            f[0] = SSF_TLS_HS_ENCRYPTED_EXTENSIONS; f[1] = (uint8_t)((room - 1u) >> 16);
            f[2] = (uint8_t)((room - 1u) >> 8); f[3] = (uint8_t)(room - 1u);
            a = _UTR8FlightAlertEx(f, 4u + (room - 1u), cut, 1u, 0xFFu, 0u);
            SSF_ASSERT((a != 0u) && (a != SSF_TLS_ALERT_INTERNAL_ERROR) &&
                       (a != SSF_TLS_ALERT_BAD_RECORD_MAC));
            SSF_ASSERT(_UTR8FlightAlertEx(f, 4u + room, cut, 1u, 0xFFu, 0u) ==
                       SSF_TLS_ALERT_INTERNAL_ERROR);

            /* So a protected message of SSF_TLSC_HSBUF_SIZE bytes is refused at its header */
            f[1] = (uint8_t)(room >> 16); f[2] = (uint8_t)(room >> 8); f[3] = (uint8_t)room;
            SSF_ASSERT(_UTR8FlightAlertEx(f, 4u, NULL, 0u, 0xFFu, 0u) ==
                       SSF_TLS_ALERT_INTERNAL_ERROR);
        }
    }
#endif /* SSF_TLSC_CONFIG_MAX_HANDSHAKE_MSG */

    /* A plaintext record over 2^14 is traced as the server's error, not a buffer limit */
#if (SSF_TLS_CONFIG_ENABLE_TRACE == 1) && \
    ((SSF_TLSC_CONFIG_MAX_RECV_RECORD + 1u + SSF_TLS_AEAD_TAG_SIZE) >= 16385u)
    _utWarn[0] = 0;
    _utPreKeyTrace = true;
    SSF_ASSERT(_UTPlainRecordAlert(16385u) == SSF_TLS_ALERT_RECORD_OVERFLOW);
    _utPreKeyTrace = false;
    SSF_ASSERT(strstr(_utWarn, "plaintext record of 16385 bytes") != NULL);
    SSF_ASSERT(strstr(_utWarn, "do not fit") == NULL);
#endif

    /* Protected plaintext exactly filling hsBuf is received; one byte more is internal_error */
    {
        SSFTLSCSession_t *s = &_utSession2;
        static uint8_t big[SSF_TLSC_CONFIG_MAX_RECV_RECORD + 1u];
        uint8_t buf[16];
        size_t n;
        size_t i;

        for (i = 0; i < sizeof(big); i++) big[i] = (uint8_t)(i * 7u);
        _UTAppSession(s);
        _UTSrvRecord(SSF_TLS_CT_APPLICATION, big, SSF_TLSC_CONFIG_MAX_RECV_RECORD);
        SSF_ASSERT((s->transport.recv(&s->transport, buf, sizeof(buf), &n) ==
                    SSF_NET_IO_SUCCESS) && (n == sizeof(buf)) &&
                   (memcmp(buf, big, sizeof(buf)) == 0));
        SSFTLSCDeInit(s);
        SSFTLSRecordStateDeInit(&_utSrvSend);
        SSFTLSRecordStateDeInit(&_utSrvRecv);
#if SSF_TLSC_CONFIG_MAX_RECV_RECORD < 16384u
        _UTAppSession(s);
        _UTSrvRecord(SSF_TLS_CT_APPLICATION, big, SSF_TLSC_CONFIG_MAX_RECV_RECORD + 1u);
        SSF_ASSERT(s->transport.recv(&s->transport, buf, sizeof(buf), &n) == SSF_NET_IO_ERROR);
        SSF_ASSERT(s->rec.pendingAlert == SSF_TLS_ALERT_INTERNAL_ERROR);
        SSFTLSCDeInit(s);
        SSFTLSRecordStateDeInit(&_utSrvSend);
        SSFTLSRecordStateDeInit(&_utSrvRecv);
#endif
    }
}
#endif /* _UT_TLSC_TRACES */

#if _UT_TLSC_TRACES && !_UT_TLSC_PQ_ONLY
/* --------------------------------------------------------------------------------------------- */
/* Negative tests on the RFC 8448 3 server flight.                                               */
/* --------------------------------------------------------------------------------------------- */
static void _SSFTLSCUTServerFlightNegative(void)
{
    static uint8_t f[SSF_TLSC_UT_R8_FLIGHT_LEN + 16u];
    const size_t L = SSF_TLSC_UT_R8_FLIGHT_LEN;
    const size_t cv = SSF_TLSC_UT_R8_CV_AT;
    const size_t fin = SSF_TLSC_UT_R8_FIN_AT;
    const size_t cert = SSF_TLSC_UT_R8_CERT_AT;

    /* The trace's flight, re-encrypted, a few bytes longer in some cases */
    if (!SSF_TLSC_UT_RECORD_FITS(SSF_TLSC_UT_R8_FLIGHT_RECORD_LEN + 16u)) return;
    _UTR8BuildFlight();

    /* ---- Control: the flight unchanged completes, with the trace's secrets wiped as used ---- */
    _utScrubCount = 0;
    _ssftlsrecScrubTestHook = _UTScrubRecord;
    SSF_ASSERT(_UTR8FlightAlert(_utR8Flight, L, false) == 0u);
    _ssftlsrecScrubTestHook = NULL;
    SSF_ASSERT((_UTScrubbed("ephemeralPrivKey")) && (_UTScrubbed("sharedSecret")) &&
               (_UTScrubbed("ecdhSecret")) && (_UTScrubbed("earlySecret")) &&
               (_UTScrubbed("derivedSecret")) && (_UTScrubbed("handshakeSecret")) &&
               (_UTScrubbed("masterSecret")) && (_UTScrubbed("savedHandshakeSecret")) &&
               (_UTScrubbed("clientHsTrafficSecret")) && (_UTScrubbed("serverHsTrafficSecret")) &&
               (_UTScrubbed("key")) && (_UTScrubbed("iv")));

    /* ---- Finished: one bit of verify_data; one byte too long ---- */
    memcpy(f, _utR8Flight, L); f[fin + 4u + 7u] ^= 0x01u;
    SSF_ASSERT(_UTR8FlightAlert(f, L, false) == SSF_TLS_ALERT_DECRYPT_ERROR);
    memcpy(f, _utR8Flight, L); f[fin + 3u] = 0x21u; f[L] = 0x00u;
    SSF_ASSERT(_UTR8FlightAlert(f, L + 1u, false) == SSF_TLS_ALERT_DECODE_ERROR);

    /* ---- CertificateVerify: bad signature bit; PKCS#1; ECDSA with the RSA certificate ---- */
    memcpy(f, _utR8Flight, L);
    _UTR8FixFinished(f, fin);                                     /* Unchanged: still valid */
    SSF_ASSERT(memcmp(f, _utR8Flight, L) == 0);
    f[cv + 8u + 20u] ^= 0x01u;
    _UTR8FixFinished(f, fin);                  /* A Finished that agrees: only the signature is bad */
    SSF_ASSERT(_UTR8FlightAlert(f, L, false) == SSF_TLS_ALERT_DECRYPT_ERROR);
    memcpy(f, _utR8Flight, L); f[cv + 4u] = 0x04u; f[cv + 5u] = 0x01u;
    SSF_ASSERT(_UTR8FlightAlert(f, L, false) == SSF_TLS_ALERT_ILLEGAL_PARAMETER);
    memcpy(f, _utR8Flight, L); f[cv + 4u] = 0x04u; f[cv + 5u] = 0x03u;
    SSF_ASSERT(_UTR8FlightAlert(f, L, false) == SSF_TLS_ALERT_ILLEGAL_PARAMETER);

    /* ---- Certificate: DER that does not parse; an empty list (RFC 8446 4.4.2.4) ---- */
    memcpy(f, _utR8Flight, L); f[cert + 11u] = 0x31u;      /* Not a SEQUENCE */
    SSF_ASSERT(_UTR8FlightAlert(f, L, false) == SSF_TLS_ALERT_BAD_CERTIFICATE);
    {
        static const uint8_t empty[] = { SSF_TLS_HS_CERTIFICATE, 0x00, 0x00, 0x04,
                                         0x00, 0x00, 0x00, 0x00 };
        size_t n = 0;

        memcpy(&f[n], _utR8Flight, cert); n += cert;
        memcpy(&f[n], empty, sizeof(empty)); n += sizeof(empty);
        memcpy(&f[n], &_utR8Flight[cv], L - cv); n += L - cv;
        SSF_ASSERT(_UTR8FlightAlert(f, n, false) == SSF_TLS_ALERT_DECODE_ERROR);
    }

    /* ---- EncryptedExtensions with an extension the client did not offer ---- */
    {
        size_t n = 0;

        f[n++] = SSF_TLS_HS_ENCRYPTED_EXTENSIONS; f[n++] = 0x00;
        f[n++] = _utR8Flight[2]; f[n++] = (uint8_t)(_utR8Flight[3] + 4u);
        f[n++] = _utR8Flight[4]; f[n++] = (uint8_t)(_utR8Flight[5] + 4u);
        f[n++] = 0xfa; f[n++] = 0xfa; f[n++] = 0x00; f[n++] = 0x00;
        memcpy(&f[n], &_utR8Flight[6], L - 6u); n += L - 6u;
        SSF_ASSERT(_UTR8FlightAlert(f, n, false) == SSF_TLS_ALERT_UNSUPPORTED_EXT);
    }

    /* ---- Order: CV before Certificate; a message after the Finished (RFC 8446 5.1) ---- */
    {
        size_t n = 0;

        memcpy(&f[n], _utR8Flight, cert); n += cert;
        memcpy(&f[n], &_utR8Flight[cv], SSF_TLSC_UT_R8_CV_LEN); n += SSF_TLSC_UT_R8_CV_LEN;
        memcpy(&f[n], &_utR8Flight[cert], SSF_TLSC_UT_R8_CERT_LEN);
        n += SSF_TLSC_UT_R8_CERT_LEN;
        memcpy(&f[n], &_utR8Flight[fin], L - fin); n += L - fin;
        SSF_ASSERT(_UTR8FlightAlert(f, n, false) == SSF_TLS_ALERT_UNEXPECTED_MSG);
    }
    memcpy(f, _utR8Flight, L);
    f[L] = 0x04u; f[L + 1u] = 0x00u; f[L + 2u] = 0x00u; f[L + 3u] = 0x00u;
    SSF_ASSERT(_UTR8FlightAlert(f, L + 4u, false) == SSF_TLS_ALERT_UNEXPECTED_MSG);

    /* ---- The record itself: one bit of the ciphertext ---- */
    SSF_ASSERT(_UTR8FlightAlert(_utR8Flight, L, true) == SSF_TLS_ALERT_BAD_RECORD_MAC);
    /* TLS-03: a record that authenticates but is all padding: unexpected_message (RFC 8446 */
    /* 5.4), not bad_record_mac                                                               */
    SSF_ASSERT(_UTR8FlightAlertEx(NULL, 1u, NULL, 0u, 0xFFu, 0u) == SSF_TLS_ALERT_UNEXPECTED_MSG);
    SSF_ASSERT(_UTR8FlightAlertEx(NULL, 32u, NULL, 0u, 0xFFu, 0u) ==
               SSF_TLS_ALERT_UNEXPECTED_MSG);

    /* ---- After a completed handshake and close(), nothing of the session remains ---- */
    {
        SSFTLSCSession_t *s = &_utSession2;
        SSFNetIOResult_t r = SSF_NET_IO_WANT_READ;
        uint16_t k;

        _UTR8Start(s, _utR8ClientHello, sizeof(_utR8ClientHello), _utR8ClientPriv, NULL, 0u,
                   NULL);
        _UTQueueRecord(_utR8ShRecord, sizeof(_utR8ShRecord));
        _utFakeInLen += _UTR8FlightRecord(&_utFakeIn[_utFakeInLen],
                                          (sizeof(_utFakeIn) - _utFakeInLen));
        for (k = 0; (k < 60u) && ((r == SSF_NET_IO_WANT_READ) || (r == SSF_NET_IO_WANT_WRITE)); k++)
        {
            r = s->transport.pollOpen(&s->transport);
        }
        SSF_ASSERT(r == SSF_NET_IO_SUCCESS);
        /* Handshake secrets are gone already; the application ones stay for KeyUpdate */
        SSF_ASSERT(_UTZero(s->clientHsTrafficSecret, sizeof(s->clientHsTrafficSecret)));
        SSF_ASSERT(_UTZero(s->serverHsTrafficSecret, sizeof(s->serverHsTrafficSecret)));
        SSF_ASSERT(_UTZero(s->savedHandshakeSecret, sizeof(s->savedHandshakeSecret)));
        SSF_ASSERT(_UTZero(s->ephemeralPrivKey, sizeof(s->ephemeralPrivKey)));
        SSF_ASSERT(!_UTZero(s->rec.clientAppTrafficSecret, sizeof(s->rec.clientAppTrafficSecret)));
        s->transport.close(&s->transport);
        _UTSessionWiped(s);
        SSFTLSCDeInit(s);
    }
}
#endif /* _UT_TLSC_TRACES */

#if _UT_TLSC_TRACES && !_UT_TLSC_PQ_ONLY
/* --------------------------------------------------------------------------------------------- */
/* Returns the alert the client sent after its ClientHello (and CCS), plaintext or protected.    */
/* --------------------------------------------------------------------------------------------- */
static uint8_t _UTR8SentAlert(bool isProtected)
{
    SSFTLSRecordState_t st;
    uint8_t pt[16];
    size_t off = 0;
    size_t at;
    size_t n = 0;
    uint8_t ct = 0;

    (void)_UTR8NextOut(&off);
    at = _UTR8NextOut(&off);
    SSF_ASSERT(off == _utFakeOutLen);
    /* Was the alert sent under the client handshake key? */
    if (isProtected)
    {
        /* Yes */
        memset(&st, 0, sizeof(st));
        _UTStateFrom(&st, _utR8CHsTraffic);
        SSF_ASSERT(SSFTLSRecordDecrypt(&st, &_utFakeOut[at], &_utFakeOut[at + 5u],
                                       (_UTOutRecordLen(at) - 5u), pt, sizeof(pt), &n, &ct));
        SSFTLSRecordStateDeInit(&st);
    }
    else
    {
        /* No, in the clear */
        ct = _utFakeOut[at];
        n = _UTOutRecordLen(at) - 5u;
        SSF_ASSERT(n <= sizeof(pt));
        memcpy(pt, &_utFakeOut[at + 5u], n);
    }
    SSF_ASSERT((ct == SSF_TLS_CT_ALERT) && (n == 2u) && (pt[0] == 2u));
    return pt[1];
}

/* --------------------------------------------------------------------------------------------- */
/* TLS-01: change_cipher_spec records are dropped without limit but at most                     */
/* SSF_TLSC_RECV_MAX_RECORDS per pollOpen() call; a handshake record with no content fails.      */
/* --------------------------------------------------------------------------------------------- */
static void _SSFTLSCUTEmptyRecordFlood(void)
{
    static const uint8_t ccs[6] = { 0x14u, 0x03u, 0x03u, 0x00u, 0x01u, 0x01u };
    static const uint8_t emptyHs[5] = { 0x16u, 0x03u, 0x03u, 0x00u, 0x00u };
    SSFTLSCSession_t *s = &_utSession2;
    SSFNetIOResult_t r = SSF_NET_IO_WANT_READ;
    SSFTLSRecordState_t st;
    uint8_t none = 0;
    size_t before;
    size_t n = 0;
    uint32_t k;
    uint16_t i;

    if (!SSF_TLSC_UT_RECORD_FITS(SSF_TLSC_UT_R8_FLIGHT_RECORD_LEN)) return;

    /* ---- 1000 CCS records before the ServerHello: 4 per call at most, none fatal ---- */
    _UTR8Start(s, _utR8ClientHello, sizeof(_utR8ClientHello), _utR8ClientPriv, NULL, 0u, NULL);
    for (i = 0; i < 1000u; i++) _UTQueueRecord(ccs, sizeof(ccs));
    for (k = 0; _utFakeInPos < _utFakeInLen; k++)
    {
        SSF_ASSERT(k < 1000u);
        before = _utFakeInPos;
        r = s->transport.pollOpen(&s->transport);
        SSF_ASSERT(r == SSF_NET_IO_WANT_READ);
        SSF_ASSERT((_utFakeInPos - before) <= (4u * sizeof(ccs)));
    }
    SSF_ASSERT(SSFTLSCGetHandshakeState(s) == SSF_TLSC_HS_RECV_SH);
    /* ... and the handshake then completes */
    _UTQueueRecord(_utR8ShRecord, sizeof(_utR8ShRecord));
    _utFakeInLen += _UTR8FlightRecord(&_utFakeIn[_utFakeInLen], sizeof(_utFakeIn) - _utFakeInLen);
    for (k = 0; (k < 60u) && ((r == SSF_NET_IO_WANT_READ) || (r == SSF_NET_IO_WANT_WRITE)); k++)
    {
        r = s->transport.pollOpen(&s->transport);
    }
    SSF_ASSERT((r == SSF_NET_IO_SUCCESS) &&
               (SSFTLSCGetHandshakeState(s) == SSF_TLSC_HS_COMPLETE));
    s->transport.close(&s->transport);
    SSFTLSCDeInit(s);

    /* ---- A zero-length plaintext handshake record (RFC 8446 5.1): decode_error ---- */
    _UTR8Start(s, _utR8ClientHello, sizeof(_utR8ClientHello), _utR8ClientPriv, NULL, 0u, NULL);
    _UTQueueRecord(emptyHs, sizeof(emptyHs));
    _UTQueueRecord(_utR8ShRecord, sizeof(_utR8ShRecord));
    r = SSF_NET_IO_WANT_READ;
    for (k = 0; (k < 60u) && ((r == SSF_NET_IO_WANT_READ) || (r == SSF_NET_IO_WANT_WRITE)); k++)
    {
        r = s->transport.pollOpen(&s->transport);
    }
    SSF_ASSERT(r == SSF_NET_IO_ERROR);
    SSF_ASSERT(_UTR8SentAlert(false) == SSF_TLS_ALERT_DECODE_ERROR);
    s->transport.close(&s->transport);
    SSFTLSCDeInit(s);

    /* ---- A protected handshake record with no content (RFC 9846 5.4): unexpected_message */
    _UTR8Start(s, _utR8ClientHello, sizeof(_utR8ClientHello), _utR8ClientPriv, NULL, 0u, NULL);
    _UTQueueRecord(_utR8ShRecord, sizeof(_utR8ShRecord));
    memset(&st, 0, sizeof(st));
    _UTStateFrom(&st, _utR8SHsTraffic);
    SSF_ASSERT(SSFTLSRecordEncrypt(&st, SSF_TLS_CT_HANDSHAKE, &none, 0u, &_utFakeIn[_utFakeInLen],
                                   sizeof(_utFakeIn) - _utFakeInLen, &n));
    SSFTLSRecordStateDeInit(&st);
    _utFakeInLen += n;
    _utFakeInLen += _UTR8FlightRecord(&_utFakeIn[_utFakeInLen], sizeof(_utFakeIn) - _utFakeInLen);
    r = SSF_NET_IO_WANT_READ;
    for (k = 0; (k < 60u) && ((r == SSF_NET_IO_WANT_READ) || (r == SSF_NET_IO_WANT_WRITE)); k++)
    {
        r = s->transport.pollOpen(&s->transport);
    }
    SSF_ASSERT(r == SSF_NET_IO_ERROR);
    SSF_ASSERT(_UTR8SentAlert(true) == SSF_TLS_ALERT_UNEXPECTED_MSG);
    s->transport.close(&s->transport);
    SSFTLSCDeInit(s);
}
#endif /* _UT_TLSC_TRACES */

/* --------------------------------------------------------------------------------------------- */
/* Sets up a session mid-handshake: handshake keys active, waiting for EncryptedExtensions.      */
/* --------------------------------------------------------------------------------------------- */
static void _UTMidHandshakeSession(SSFTLSCSession_t *s)
{
    SSF_REQUIRE(s != NULL);

    _UTAppSession(s);
    s->rec.connected = false;
    s->hsState = SSF_TLSC_HS_RECV_EE_CERT;
    s->helperStep = 0;
    SSFTLSTranscriptInit(&s->rec.transcript, SSF_HMAC_HASH_SHA256);
}

/* --------------------------------------------------------------------------------------------- */
/* Polls once the queued records are in; returns the pollOpen() result.                          */
/* --------------------------------------------------------------------------------------------- */
static SSFNetIOResult_t _UTMidPoll(SSFTLSCSession_t *s)
{
    SSFNetIOResult_t r = SSF_NET_IO_WANT_READ;
    uint8_t k;

    SSF_REQUIRE(s != NULL);

    for (k = 0; (k < 8u) && ((r == SSF_NET_IO_WANT_READ) || (r == SSF_NET_IO_WANT_WRITE)) &&
                (_utFakeInPos < _utFakeInLen); k++)
    {
        r = s->transport.pollOpen(&s->transport);
    }
    return r;
}

/* --------------------------------------------------------------------------------------------- */
/* Queues a plaintext record of type ct.                                                         */
/* --------------------------------------------------------------------------------------------- */
static void _UTPlainRecord(uint8_t ct, const uint8_t *data, size_t len)
{
    SSF_REQUIRE((data != NULL) || (len == 0u));
    SSF_REQUIRE((_utFakeInLen + 5u + len) <= sizeof(_utFakeIn));

    _utFakeIn[_utFakeInLen++] = ct;
    _utFakeIn[_utFakeInLen++] = 0x03; _utFakeIn[_utFakeInLen++] = 0x03;
    _utFakeIn[_utFakeInLen++] = (uint8_t)(len >> 8); _utFakeIn[_utFakeInLen++] = (uint8_t)len;
    memcpy(&_utFakeIn[_utFakeInLen], data, len);
    _utFakeInLen += len;
}

/* --------------------------------------------------------------------------------------------- */
/* Mid-handshake plaintext handshake/alert records are rejected; the compat CCS is dropped.      */
/* --------------------------------------------------------------------------------------------- */
static void _SSFTLSCUTMidHandshakeRecords(void)
{
    static const uint8_t ee[] = { SSF_TLS_HS_ENCRYPTED_EXTENSIONS, 0x00, 0x00, 0x02, 0x00, 0x00 };
    static const uint8_t closeNotify[] = { 0x01, 0x00 };
    static const uint8_t ccs1[] = { 0x01 };
    static const uint8_t ccs2[] = { 0x01, 0x01 };
    static const uint8_t ccsBad[] = { 0x02 };
    SSFTLSCSession_t *s = &_utSession2;
    uint8_t k;

    /* ---- Injected plaintext: an EncryptedExtensions, a close_notify ---- */
    for (k = 0; k < 2u; k++)
    {
        _UTMidHandshakeSession(s);
        if (k == 0u) _UTPlainRecord(SSF_TLS_CT_HANDSHAKE, ee, sizeof(ee));
        else _UTPlainRecord(SSF_TLS_CT_ALERT, closeNotify, sizeof(closeNotify));
        SSF_ASSERT(_UTMidPoll(s) == SSF_NET_IO_ERROR);
        SSF_ASSERT(s->rec.pendingAlert == SSF_TLS_ALERT_UNEXPECTED_MSG);
        SSFTLSCDeInit(s);
        SSFTLSRecordStateDeInit(&_utSrvSend);
        SSFTLSRecordStateDeInit(&_utSrvRecv);
    }

    /* ---- The compatibility change_cipher_spec, then the real (protected) EE: accepted ---- */
    _UTMidHandshakeSession(s);
    _UTPlainRecord(SSF_TLS_CT_CHANGE_CIPHER, ccs1, sizeof(ccs1));
    _UTSrvRecord(SSF_TLS_CT_HANDSHAKE, ee, sizeof(ee));
    SSF_ASSERT(_UTMidPoll(s) == SSF_NET_IO_WANT_READ);
    SSF_ASSERT((s->rec.pendingAlert == 0u) && (s->hsState == SSF_TLSC_HS_RECV_EE_CERT) &&
               (s->helperStep == 2u));                            /* Now waiting for Certificate */
    SSFTLSCDeInit(s);
    SSFTLSRecordStateDeInit(&_utSrvSend);
    SSFTLSRecordStateDeInit(&_utSrvRecv);

    /* ---- A change_cipher_spec of two bytes, or of another value ---- */
    for (k = 0; k < 2u; k++)
    {
        _UTMidHandshakeSession(s);
        if (k == 0u) _UTPlainRecord(SSF_TLS_CT_CHANGE_CIPHER, ccs2, sizeof(ccs2));
        else _UTPlainRecord(SSF_TLS_CT_CHANGE_CIPHER, ccsBad, sizeof(ccsBad));
        SSF_ASSERT(_UTMidPoll(s) == SSF_NET_IO_ERROR);
        SSF_ASSERT(s->rec.pendingAlert == SSF_TLS_ALERT_UNEXPECTED_MSG);
        SSFTLSCDeInit(s);
        SSFTLSRecordStateDeInit(&_utSrvSend);
        SSFTLSRecordStateDeInit(&_utSrvRecv);
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Protected records: an inner change_cipher_spec or unknown type, an alert record of other than */
/* two bytes, and the server's own alert, which is not answered.                                 */
/* --------------------------------------------------------------------------------------------- */
static void _SSFTLSCUTRecordContent(void)
{
    static const uint8_t ccs1[] = { 0x01 };
    static const uint8_t inner[2] = { SSF_TLS_CT_CHANGE_CIPHER, 24u };
    static const uint8_t alert3[] = { 2u, SSF_TLS_ALERT_HANDSHAKE_FAILURE, 0u };
    static const uint8_t fatal[] = { 2u, SSF_TLS_ALERT_HANDSHAKE_FAILURE };
    SSFTLSCSession_t *s = &_utSession2;
    uint8_t buf[16];
    uint8_t pt[16];
    size_t n;
    size_t ptLen;
    size_t off;
    uint8_t k;

    /* ---- An inner change_cipher_spec or unknown type: unexpected_message, during the ---- */
    /* ---- handshake (where a dropped change_cipher_spec would wait for more) and after ---- */
    for (k = 0; k < sizeof(inner); k++)
    {
        _UTMidHandshakeSession(s);
        _UTSrvRecord(inner[k], ccs1, sizeof(ccs1));
        SSF_ASSERT(_UTMidPoll(s) == SSF_NET_IO_ERROR);
        SSF_ASSERT(s->rec.pendingAlert == SSF_TLS_ALERT_UNEXPECTED_MSG);
        SSFTLSCDeInit(s);
        SSFTLSRecordStateDeInit(&_utSrvSend);
        SSFTLSRecordStateDeInit(&_utSrvRecv);

        _UTAppSession(s);
        _UTSrvRecord(inner[k], ccs1, sizeof(ccs1));
        SSF_ASSERT(s->transport.recv(&s->transport, buf, sizeof(buf), &n) == SSF_NET_IO_ERROR);
        SSF_ASSERT(s->rec.pendingAlert == SSF_TLS_ALERT_UNEXPECTED_MSG);
        SSFTLSCDeInit(s);
        SSFTLSRecordStateDeInit(&_utSrvSend);
        SSFTLSRecordStateDeInit(&_utSrvRecv);
    }

    /* ---- An alert record of one or three bytes: decode_error, sent to the server ---- */
    for (k = 1u; k <= 3u; k += 2u)
    {
        _UTAppSession(s);
        s->rec.helloSent = true;                  /* As on a real connection: alerts go out */
        _utFakeOutLen = 0;
        _UTSrvRecord(SSF_TLS_CT_ALERT, alert3, k);
        SSF_ASSERT(s->transport.recv(&s->transport, buf, sizeof(buf), &n) == SSF_NET_IO_ERROR);
        SSF_ASSERT(s->rec.pendingAlert == SSF_TLS_ALERT_DECODE_ERROR);
        off = 0;
        SSF_ASSERT(_UTCliRecord(&off, pt, sizeof(pt), &ptLen) == SSF_TLS_CT_ALERT);
        SSF_ASSERT((ptLen == 2u) && (pt[1] == SSF_TLS_ALERT_DECODE_ERROR));
        SSFTLSCDeInit(s);
        SSFTLSRecordStateDeInit(&_utSrvSend);
        SSFTLSRecordStateDeInit(&_utSrvRecv);
    }

    /* ---- A protected close_notify during the handshake: CLOSED, answered with close_notify ---- */
    {
        static const uint8_t closeNotify[] = { 1u, SSF_TLS_ALERT_CLOSE_NOTIFY };

        _UTMidHandshakeSession(s);
        s->rec.helloSent = true;
        _utFakeOutLen = 0;
        _UTSrvRecord(SSF_TLS_CT_ALERT, closeNotify, sizeof(closeNotify));
        SSF_ASSERT(_UTMidPoll(s) == SSF_NET_IO_CLOSED);
        off = 0;
        SSF_ASSERT(_UTCliRecord(&off, pt, sizeof(pt), &ptLen) == SSF_TLS_CT_ALERT);
        SSF_ASSERT((ptLen == 2u) && (pt[1] == SSF_TLS_ALERT_CLOSE_NOTIFY));
        SSFTLSCDeInit(s);
        SSFTLSRecordStateDeInit(&_utSrvSend);
        SSFTLSRecordStateDeInit(&_utSrvRecv);
    }

    /* ---- The server's fatal alert ends the connection with nothing sent back (RFC 8446 6) ---- */
    _UTAppSession(s);
    s->rec.helloSent = true;
    _utFakeOutLen = 0;
    _UTSrvRecord(SSF_TLS_CT_ALERT, fatal, sizeof(fatal));
    SSF_ASSERT(s->transport.recv(&s->transport, buf, sizeof(buf), &n) == SSF_NET_IO_ERROR);
    SSF_ASSERT(_utFakeOutLen == 0u);
    SSFTLSCDeInit(s);
    SSFTLSRecordStateDeInit(&_utSrvSend);
    SSFTLSRecordStateDeInit(&_utSrvRecv);

#if SSF_TLS_CONFIG_ENABLE_TRACE == 1
    /* ---- certificate_required is traced as the missing client certificate ---- */
    {
        static const uint8_t certReq[] = { 2u, SSF_TLS_ALERT_CERTIFICATE_REQUIRED };

        _UTAppSession(s);
        SSFTLSCSetTrace(s, _SSFTLSCUTWarnTrace, NULL);
        _utWarn[0] = 0;
        _UTSrvRecord(SSF_TLS_CT_ALERT, certReq, sizeof(certReq));
        SSF_ASSERT(s->transport.recv(&s->transport, buf, sizeof(buf), &n) == SSF_NET_IO_ERROR);
        SSF_ASSERT(strstr(_utWarn, "Server requires a client certificate (certificate_required)")
                   != NULL);
        SSFTLSCDeInit(s);
        SSFTLSRecordStateDeInit(&_utSrvSend);
        SSFTLSRecordStateDeInit(&_utSrvRecv);
    }
#endif
}

/* --------------------------------------------------------------------------------------------- */
/* Plaintext and protected record length limits before and during the handshake.                 */
/* --------------------------------------------------------------------------------------------- */
static void _SSFTLSCUTPlainOverflow(void)
{
    /* Over 2^14: the server's error, whatever this build's receive size */
    SSF_ASSERT(_UTPlainRecordAlert(16385u) == SSF_TLS_ALERT_RECORD_OVERFLOW);
    SSF_ASSERT(_UTPlainRecordAlert(16384u + 1u + SSF_TLS_AEAD_TAG_SIZE) ==
               SSF_TLS_ALERT_RECORD_OVERFLOW);
    SSF_ASSERT(_UTPlainRecordAlert(16384u + 2u + SSF_TLS_AEAD_TAG_SIZE) ==
               SSF_TLS_ALERT_RECORD_OVERFLOW);
    /* Up to 2^14 is legal; within hsBuf it is parsed, beyond it internal_error */
    {
        size_t fits = (SSF_TLSC_CONFIG_MAX_RECV_RECORD + 1u);
        uint8_t a;

        if (fits > 16384u) fits = 16384u;
        a = _UTPlainRecordAlert(fits);
        SSF_ASSERT((a != SSF_TLS_ALERT_RECORD_OVERFLOW) && (a != SSF_TLS_ALERT_INTERNAL_ERROR));
    }
#if (SSF_TLSC_CONFIG_MAX_RECV_RECORD + 2u) <= 16384u
    SSF_ASSERT(_UTPlainRecordAlert(SSF_TLSC_CONFIG_MAX_RECV_RECORD + 2u) ==
               SSF_TLS_ALERT_INTERNAL_ERROR);
    SSF_ASSERT(_UTPlainRecordAlert(16384u) == SSF_TLS_ALERT_INTERNAL_ERROR);
#endif
#if (SSF_TLSC_CONFIG_MAX_RECV_RECORD + 1u + SSF_TLS_AEAD_TAG_SIZE + 1u) <= 16384u
    SSF_ASSERT(_UTPlainRecordAlert(SSF_TLSC_CONFIG_MAX_RECV_RECORD + 1u +
                                   SSF_TLS_AEAD_TAG_SIZE + 1u) == SSF_TLS_ALERT_INTERNAL_ERROR);
#endif

    /* Protected records over 2^14 + 1 + tag, or the buffer (with RFC 8449 limit): overflow */
    {
        SSFTLSCSession_t *s = &_utSession2;
        uint8_t buf[16];
        size_t n;
        uint8_t k;

        for (k = 0; k < 4u; k++)
        {
            size_t len = ((k < 2u) ? (16384u + 2u + SSF_TLS_AEAD_TAG_SIZE) :
                                     (SSF_TLSC_CONFIG_MAX_RECV_RECORD + 2u + SSF_TLS_AEAD_TAG_SIZE));
            uint8_t want = SSF_TLS_ALERT_RECORD_OVERFLOW;

            /* Over this build's buffer yet within the RFC maximum: small receive builds only */
            if ((k >= 2u) && (len > (16384u + 1u + SSF_TLS_AEAD_TAG_SIZE))) continue;
            if (k == 2u) want = SSF_TLS_ALERT_INTERNAL_ERROR;
            _UTAppSession(s);
            s->rec.peerRecordLimit = (((k & 1u) != 0u) ? 1024u : 0u);
            _utFakeIn[0] = SSF_TLS_CT_APPLICATION; _utFakeIn[1] = 0x03; _utFakeIn[2] = 0x03;
            _utFakeIn[3] = (uint8_t)(len >> 8); _utFakeIn[4] = (uint8_t)len;
            _utFakeInLen = 5u;
            SSF_ASSERT(s->transport.recv(&s->transport, buf, sizeof(buf), &n) == SSF_NET_IO_ERROR);
            SSF_ASSERT(s->rec.pendingAlert == want);
            SSFTLSCDeInit(s);
            SSFTLSRecordStateDeInit(&_utSrvSend);
            SSFTLSRecordStateDeInit(&_utSrvRecv);
        }
    }
}

/* --------------------------------------------------------------------------------------------- */
/* ServerHello / HRR extensions (RFC 8446 4.2) against the hook's ClientHello1.                  */
/* --------------------------------------------------------------------------------------------- */

/* --------------------------------------------------------------------------------------------- */
/* Builds a ServerHello body with supported_versions, key_share and extra; returns length.       */
/* --------------------------------------------------------------------------------------------- */
static size_t _UTShBody(uint8_t *out, bool isHrr, const uint8_t *extra, size_t extraLen)
{
    size_t p = 0;
    size_t extStart;

    SSF_REQUIRE(out != NULL);
    SSF_REQUIRE((extra != NULL) || (extraLen == 0u));

    out[p++] = 0x03; out[p++] = 0x03;
    memset(&out[p], ((isHrr) ? 0xcfu : 0x5au), 32u); p += 32u;         /* random: not checked */
    out[p++] = 32u; memset(&out[p], 0x22, 32u); p += 32u;               /* session id echo */
    out[p++] = 0x13; out[p++] = 0x01;                                    /* cipher_suite */
    out[p++] = 0x00;                                                     /* compression */
    extStart = p; p += 2u;
    out[p++] = 0x00; out[p++] = 0x2b; out[p++] = 0x00; out[p++] = 0x02;  /* supported_versions */
    out[p++] = 0x03; out[p++] = 0x04;
    out[p++] = 0x00; out[p++] = 0x33;                                    /* key_share */
    /* HelloRetryRequest? */
    if (isHrr)
    {
        /* Yes, the selected group only */
        out[p++] = 0x00; out[p++] = 0x02; out[p++] = 0x00; out[p++] = 0x17;
    }
    else
    {
        /* No, an x25519 share */
        out[p++] = 0x00; out[p++] = 0x24; out[p++] = 0x00; out[p++] = 0x1d;
        out[p++] = 0x00; out[p++] = 0x20; memset(&out[p], 0x09, 32u); p += 32u;
    }
    memcpy(&out[p], extra, extraLen); p += extraLen;
    out[extStart] = (uint8_t)((p - extStart - 2u) >> 8);
    out[extStart + 1u] = (uint8_t)(p - extStart - 2u);
    return p;
}

#define SSF_TLSC_UT_SH(isHrr, extra, wantAlert) do { \
    uint8_t _a = 0xffu; \
    size_t _n = _UTShBody(sh, (isHrr), (extra), sizeof(extra)); \
    bool _ok = _SSFTLSCParseServerHelloForTest(&_utSession2, sh, _n, (isHrr), &_a); \
    SSF_ASSERT(_ok == ((wantAlert) == 0u)); \
    SSF_ASSERT(_a == (wantAlert)); } while (0)

/* Extensions the client sends but not specified for ServerHello: illegal_parameter (4.2) */
static const uint8_t _utShSni[]      = { 0x00, 0x00, 0x00, 0x00 };
static const uint8_t _utShGroups[]   = { 0x00, 0x0a, 0x00, 0x04, 0x00, 0x02, 0x00, 0x1d };
static const uint8_t _utShSigAlgs[]  = { 0x00, 0x0d, 0x00, 0x04, 0x00, 0x02, 0x04, 0x03 };
static const uint8_t _utShPskModes[] = { 0x00, 0x2d, 0x00, 0x02, 0x01, 0x01 };
static const uint8_t _utShRsl[]      = { 0x00, 0x1c, 0x00, 0x02, 0x40, 0x00 };
static const uint8_t _utShAlpn[]     = { 0x00, 0x10, 0x00, 0x07, 0x00, 0x05, 0x04,
                                         'm', 'q', 't', 't' };
static const uint8_t _utShCookie[]   = { 0x00, 0x2c, 0x00, 0x03, 0x00, 0x01, 0xaa };
/* Not sent by the client: unsupported_extension (4.2) */
static const uint8_t _utShPsk[]      = { 0x00, 0x29, 0x00, 0x02, 0x00, 0x00 };
/* Recognized, but never in the ClientHello, so unsolicited too */
static const uint8_t _utShSigCert[]  = { 0x00, 0x32, 0x00, 0x04, 0x00, 0x02, 0x04, 0x03 };
static const uint8_t _utShEarly[]    = { 0x00, 0x2a, 0x00, 0x00 };
static const uint8_t _utShStatus[]   = { 0x00, 0x05, 0x00, 0x00 };
static const uint8_t _utShUnknown[]  = { 0xfa, 0xfa, 0x00, 0x00 };
static const uint8_t _utShNone[]     = { 0x00 };                 /* sizeof 1: trimmed below */
/* Duplicates of the allowed ones: illegal_parameter */
static const uint8_t _utShDupVer[]   = { 0x00, 0x2b, 0x00, 0x02, 0x03, 0x04 };
static const uint8_t _utShDupCookie[] = { 0x00, 0x2c, 0x00, 0x03, 0x00, 0x01, 0xaa,
                                          0x00, 0x2c, 0x00, 0x03, 0x00, 0x01, 0xbb };

/* --------------------------------------------------------------------------------------------- */
/* ServerHello / HRR parser checks (RFC 8446 4.1.3, 4.1.4, 4.2.1, 4.2.8, 4.2.2).                 */
/* --------------------------------------------------------------------------------------------- */

/* --------------------------------------------------------------------------------------------- */
/* Builds a ServerHello body: session id, suite, compression, then extensions ext.               */
/* --------------------------------------------------------------------------------------------- */
static size_t _UTShRaw(uint8_t *out, uint8_t sidLen, uint8_t sidByte, uint16_t suite,
                       uint8_t comp, bool withExts, const uint8_t *ext, size_t extLen)
{
    size_t p = 0;

    SSF_REQUIRE(out != NULL);
    SSF_REQUIRE((ext != NULL) || (extLen == 0u));

    out[p++] = 0x03; out[p++] = 0x03;
    memset(&out[p], 0x5a, 32u); p += 32u;
    out[p++] = sidLen; memset(&out[p], sidByte, sidLen); p += sidLen;
    out[p++] = (uint8_t)(suite >> 8); out[p++] = (uint8_t)suite;
    out[p++] = comp;
    /* Extension block wanted? */
    if (withExts)
    {
        /* Yes, its length then its bytes */
        out[p++] = (uint8_t)(extLen >> 8); out[p++] = (uint8_t)extLen;
        if (extLen > 0u) { memcpy(&out[p], ext, extLen); p += extLen; }
    }
    return p;
}

/* --------------------------------------------------------------------------------------------- */
/* Appends an extension of type, its data (len bytes of fill, or data) to ext / *extLen.         */
/* --------------------------------------------------------------------------------------------- */
static void _UTExt(uint8_t *ext, size_t *extLen, uint16_t type, const uint8_t *data, size_t len)
{
    SSF_REQUIRE(ext != NULL);
    SSF_REQUIRE(extLen != NULL);
    SSF_REQUIRE((data != NULL) || (len == 0u));

    ext[(*extLen)++] = (uint8_t)(type >> 8); ext[(*extLen)++] = (uint8_t)type;
    ext[(*extLen)++] = (uint8_t)(len >> 8); ext[(*extLen)++] = (uint8_t)len;
    if (len > 0u) { memcpy(&ext[*extLen], data, len); *extLen += len; }
}

/* --------------------------------------------------------------------------------------------- */
/* Builds supported_versions TLS 1.3 then a ServerHello or HRR key_share for group.              */
/* --------------------------------------------------------------------------------------------- */
static size_t _UTShExts(uint8_t *ext, uint16_t group, uint16_t kLen, uint16_t kLenField)
{
    static const uint8_t v13[] = { 0x03, 0x04 };
    static uint8_t ks[4 + 1666];
    size_t n = 0;

    SSF_REQUIRE(ext != NULL);
    SSF_REQUIRE(kLen <= 1666u);

    _UTExt(ext, &n, SSF_TLS_EXT_SUPPORTED_VERSIONS, v13, sizeof(v13));
    ks[0] = (uint8_t)(group >> 8); ks[1] = (uint8_t)group;
    if (kLen == 0u) { _UTExt(ext, &n, SSF_TLS_EXT_KEY_SHARE, ks, 2u); return n; }
    ks[2] = (uint8_t)(kLenField >> 8); ks[3] = (uint8_t)kLenField;
    memset(&ks[4], 0x09, kLen);
    if (group != SSF_TLS_GROUP_X25519) ks[4] = 0x04u;                  /* Uncompressed point */
    _UTExt(ext, &n, SSF_TLS_EXT_KEY_SHARE, ks, (4u + kLen));

    return n;
}

typedef struct
{
    uint8_t alert;
    uint16_t group;
    uint8_t pub[1666];
    size_t pubLen;
    const uint8_t *cookie;
    size_t cookieOff;                /* cookie's offset in the body (it points into the copy) */
    uint16_t cookieLen;
} SSFTLSCUTShOut_t;

/* --------------------------------------------------------------------------------------------- */
/* Parses an exact-size heap copy of body as a ServerHello or HRR, after an HRR to hrrGroup if  */
/* not 0; returns the result.                                                                    */
/* --------------------------------------------------------------------------------------------- */
static bool _UTShG(const uint8_t *body, size_t len, bool isHrr, uint16_t hrrGroup,
                   SSFTLSCUTShOut_t *o)
{
    uint8_t *copy = (uint8_t *)malloc(((len > 0u) ? len : 1u));
    bool ok;

    SSF_REQUIRE((body != NULL) || (len == 0u));
    SSF_REQUIRE(o != NULL);

    SSF_ASSERT(copy != NULL);
    if (len > 0u) memcpy(copy, body, len);
    memset(o, 0xa5, sizeof(*o));
    ok = _SSFTLSCParseServerHelloExForTest(&_utSession2, copy, len, isHrr, hrrGroup,
                                           ((hrrGroup != 0u) ?
                                            SSF_TLS_CS_AES_128_GCM_SHA256 : 0u),
                                           &o->alert, &o->group, o->pub, &o->pubLen,
                                           &o->cookie, &o->cookieLen);
    o->cookieOff = (((ok) && (o->cookie != NULL)) ? (size_t)(o->cookie - copy) : 0u);
    free(copy);
    return ok;
}

/* --------------------------------------------------------------------------------------------- */
/* As _UTShG(), after an HRR to secp256r1 when afterHrr.                                        */
/* --------------------------------------------------------------------------------------------- */
static bool _UTSh(const uint8_t *body, size_t len, bool isHrr, bool afterHrr,
                  SSFTLSCUTShOut_t *o)
{
    return _UTShG(body, len, isHrr, ((afterHrr) ? SSF_TLS_GROUP_SECP256R1 : 0u), o);
}

#define SSF_TLSC_UT_SHR(body, len, isHrr, afterHrr, want) do { \
    SSFTLSCUTShOut_t _o; \
    SSF_ASSERT(!_UTSh((body), (len), (isHrr), (afterHrr), &_o)); \
    SSF_ASSERT(_o.alert == (want)); } while (0)

/* --------------------------------------------------------------------------------------------- */
/* ServerHello / HRR parser checks against the hook's ClientHello1.                              */
/* --------------------------------------------------------------------------------------------- */
static void _SSFTLSCUTServerHelloChecks(void)
{
    static const uint16_t suites[] = { SSF_TLS_CS_AES_128_GCM_SHA256, SSF_TLS_CS_AES_256_GCM_SHA384,
                                       SSF_TLS_CS_CHACHA20_POLY1305_SHA256,
                                       SSF_TLS_CS_AES_128_CCM_SHA256 };
    static const uint8_t wantHashLen[] = { 32u, 48u, 32u, 32u };
    static const uint8_t wantKeyLen[] = { 16u, 32u, 32u, 16u };
    static const uint8_t cookie[] = { 0x00, 0x03, 0xc1, 0xc2, 0xc3 };
    static uint8_t ext[512];
    static uint8_t sh[640];
    SSFTLSCSession_t *s = &_utSession2;
    SSFTLSCUTShOut_t o;
    size_t e;
    size_t n;
    uint8_t i;

    SSFTLSCInit(s, &_utSock.transport, NULL);

    /* ---- Accepted ServerHellos: key, group, and each suite's hash and key length ---- */
    for (i = 0; i < 4u; i++)
    {
        e = _UTShExts(ext, SSF_TLS_GROUP_X25519, 32u, 32u);
        n = _UTShRaw(sh, 32u, 0x22, suites[i], 0u, true, ext, e);
        SSF_ASSERT((_UTSh(sh, n, false, false, &o)) && (o.alert == 0u));
        SSF_ASSERT((o.group == SSF_TLS_GROUP_X25519) && (o.pubLen == 32u) && (o.pub[1] == 0x09u));
        SSF_ASSERT((s->rec.cipherSuite == suites[i]) && (s->rec.hashLen == wantHashLen[i]) &&
                   (s->rec.keyLen == wantKeyLen[i]));
        SSF_ASSERT(s->rec.hash == ((i == 1u) ? SSF_HMAC_HASH_SHA384 : SSF_HMAC_HASH_SHA256));
    }
    e = _UTShExts(ext, SSF_TLS_GROUP_SECP384R1, 97u, 97u);
    n = _UTShRaw(sh, 32u, 0x22, SSF_TLS_CS_AES_256_GCM_SHA384, 0u, true, ext, e);
    SSF_ASSERT((_UTSh(sh, n, false, false, &o)) && (o.group == SSF_TLS_GROUP_SECP384R1) &&
               (o.pubLen == 97u) && (o.pub[0] == 0x04u));
    /* Extension order does not matter: key_share first */
    {
        static uint8_t rev[128];
        size_t r = 0;
        static const uint8_t v13[] = { 0x03, 0x04 };

        e = _UTShExts(ext, SSF_TLS_GROUP_X25519, 32u, 32u);
        memcpy(rev, &ext[6], e - 6u); r = e - 6u;                     /* key_share */
        _UTExt(rev, &r, SSF_TLS_EXT_SUPPORTED_VERSIONS, v13, sizeof(v13));
        n = _UTShRaw(sh, 32u, 0x22, SSF_TLS_CS_AES_128_GCM_SHA256, 0u, true, rev, r);
        SSF_ASSERT((_UTSh(sh, n, false, false, &o)) && (o.group == SSF_TLS_GROUP_X25519));
    }

    /* ---- Framing: decode_error ---- */
    e = _UTShExts(ext, SSF_TLS_GROUP_X25519, 32u, 32u);
    n = _UTShRaw(sh, 32u, 0x22, SSF_TLS_CS_AES_128_GCM_SHA256, 0u, true, ext, e);
    SSF_TLSC_UT_SHR(sh, 34u, false, false, SSF_TLS_ALERT_DECODE_ERROR);       /* Too short */
    SSF_TLSC_UT_SHR(sh, 34u + 1u + 32u + 1u, false, false, SSF_TLS_ALERT_DECODE_ERROR);
    n = _UTShRaw(sh, 33u, 0x22, SSF_TLS_CS_AES_128_GCM_SHA256, 0u, true, ext, e);
    SSF_TLSC_UT_SHR(sh, n, false, false, SSF_TLS_ALERT_DECODE_ERROR);         /* sid over 32 */
    n = _UTShRaw(sh, 32u, 0x22, SSF_TLS_CS_AES_128_GCM_SHA256, 0u, true, ext, e);
    SSF_TLSC_UT_SHR(sh, 34u + 1u + 20u, false, false, SSF_TLS_ALERT_DECODE_ERROR); /* Into sid */
    SSF_TLSC_UT_SHR(sh, n - 1u, false, false, SSF_TLS_ALERT_DECODE_ERROR);     /* Block short */
    sh[n] = 0u;
    SSF_TLSC_UT_SHR(sh, n + 1u, false, false, SSF_TLS_ALERT_DECODE_ERROR);     /* Trailing */
    {
        size_t k = (6u + 2u);                                           /* key_share length */
        e = _UTShExts(ext, SSF_TLS_GROUP_X25519, 32u, 32u);
        ext[k] = 0x00; ext[k + 1u] = 0x60;                            /* Past the block */
        n = _UTShRaw(sh, 32u, 0x22, SSF_TLS_CS_AES_128_GCM_SHA256, 0u, true, ext, e);
        SSF_TLSC_UT_SHR(sh, n, false, false, SSF_TLS_ALERT_DECODE_ERROR);
        e = _UTShExts(ext, SSF_TLS_GROUP_X25519, 32u, 32u);
        ext[e++] = 0xfa; ext[e++] = 0xfa; ext[e++] = 0x00;            /* Half a header */
        n = _UTShRaw(sh, 32u, 0x22, SSF_TLS_CS_AES_128_GCM_SHA256, 0u, true, ext, e);
        SSF_TLSC_UT_SHR(sh, n, false, false, SSF_TLS_ALERT_DECODE_ERROR);
        /* Last extension's data cut off by the message end: supported_versions, then key_share */
        e = _UTShExts(ext, SSF_TLS_GROUP_X25519, 32u, 32u);
        memmove(ext, &ext[6], e - 6u); e -= 6u;                       /* key_share first */
        ext[e++] = 0x00; ext[e++] = 0x2b; ext[e++] = 0x00; ext[e++] = 0x02;
        n = _UTShRaw(sh, 32u, 0x22, SSF_TLS_CS_AES_128_GCM_SHA256, 0u, true, ext, e);
        SSF_TLSC_UT_SHR(sh, n, false, false, SSF_TLS_ALERT_DECODE_ERROR);
        e = (_UTShExts(ext, SSF_TLS_GROUP_X25519, 32u, 32u) - 20u);     /* 20 key bytes missing */
        n = _UTShRaw(sh, 32u, 0x22, SSF_TLS_CS_AES_128_GCM_SHA256, 0u, true, ext, e);
        SSF_TLSC_UT_SHR(sh, n, false, false, SSF_TLS_ALERT_DECODE_ERROR);
    }

    /* ---- Session id, cipher suite, compression: illegal_parameter ---- */
    e = _UTShExts(ext, SSF_TLS_GROUP_X25519, 32u, 32u);
    n = _UTShRaw(sh, 31u, 0x22, SSF_TLS_CS_AES_128_GCM_SHA256, 0u, true, ext, e);
    SSF_TLSC_UT_SHR(sh, n, false, false, SSF_TLS_ALERT_ILLEGAL_PARAMETER);    /* Echo length */
    n = _UTShRaw(sh, 0u, 0x22, SSF_TLS_CS_AES_128_GCM_SHA256, 0u, true, ext, e);
    SSF_TLSC_UT_SHR(sh, n, false, false, SSF_TLS_ALERT_ILLEGAL_PARAMETER);
    n = _UTShRaw(sh, 32u, 0x23, SSF_TLS_CS_AES_128_GCM_SHA256, 0u, true, ext, e);
    SSF_TLSC_UT_SHR(sh, n, false, false, SSF_TLS_ALERT_ILLEGAL_PARAMETER);    /* Echo bytes */
    n = _UTShRaw(sh, 32u, 0x22, 0x1305u, 0u, true, ext, e);                  /* CCM_8: not offered */
    SSF_TLSC_UT_SHR(sh, n, false, false, SSF_TLS_ALERT_ILLEGAL_PARAMETER);
    n = _UTShRaw(sh, 32u, 0x22, 0xc02fu, 0u, true, ext, e);                  /* A TLS 1.2 suite */
    SSF_TLSC_UT_SHR(sh, n, false, false, SSF_TLS_ALERT_ILLEGAL_PARAMETER);
    n = _UTShRaw(sh, 32u, 0x22, SSF_TLS_CS_AES_128_GCM_SHA256, 1u, true, ext, e);
    SSF_TLSC_UT_SHR(sh, n, false, false, SSF_TLS_ALERT_ILLEGAL_PARAMETER);    /* Compression */

    /* ---- key_share in a ServerHello ---- */
    {
        static const uint8_t v13[] = { 0x03, 0x04 };

        e = 0;
        _UTExt(ext, &e, SSF_TLS_EXT_SUPPORTED_VERSIONS, v13, sizeof(v13));
        n = _UTShRaw(sh, 32u, 0x22, SSF_TLS_CS_AES_128_GCM_SHA256, 0u, true, ext, e);
        SSF_TLSC_UT_SHR(sh, n, false, false, SSF_TLS_ALERT_MISSING_EXTENSION); /* None */
        e = _UTShExts(ext, SSF_TLS_GROUP_X25519, 32u, 32u);
        memcpy(&ext[e], &ext[6], 4u + 36u); e += 4u + 36u;             /* A second key_share */
        n = _UTShRaw(sh, 32u, 0x22, SSF_TLS_CS_AES_128_GCM_SHA256, 0u, true, ext, e);
        SSF_TLSC_UT_SHR(sh, n, false, false, SSF_TLS_ALERT_ILLEGAL_PARAMETER);
    }
    e = _UTShExts(ext, SSF_TLS_GROUP_X25519, 0u, 0u);                     /* Group only */
    n = _UTShRaw(sh, 32u, 0x22, SSF_TLS_CS_AES_128_GCM_SHA256, 0u, true, ext, e);
    SSF_TLSC_UT_SHR(sh, n, false, false, SSF_TLS_ALERT_DECODE_ERROR);
    /* key_share of 0 or 1 bytes, last in the message: ServerHello and HelloRetryRequest */
    for (i = 0; i < 4u; i++)
    {
        static const uint8_t v13[] = { 0x03, 0x04 };
        static const uint8_t g[] = { 0x00 };

        e = 0;
        _UTExt(ext, &e, SSF_TLS_EXT_SUPPORTED_VERSIONS, v13, sizeof(v13));
        _UTExt(ext, &e, SSF_TLS_EXT_KEY_SHARE, g, (size_t)(i & 1u));
        n = _UTShRaw(sh, 32u, 0x22, SSF_TLS_CS_AES_128_GCM_SHA256, 0u, true, ext, e);
        SSF_TLSC_UT_SHR(sh, n, (i >= 2u), false, SSF_TLS_ALERT_DECODE_ERROR);
    }
    e = _UTShExts(ext, SSF_TLS_GROUP_X25519, 32u, 31u);                   /* Length field off */
    n = _UTShRaw(sh, 32u, 0x22, SSF_TLS_CS_AES_128_GCM_SHA256, 0u, true, ext, e);
    SSF_TLSC_UT_SHR(sh, n, false, false, SSF_TLS_ALERT_DECODE_ERROR);
    e = _UTShExts(ext, SSF_TLS_GROUP_X25519, 31u, 31u);                   /* Wrong size */
    n = _UTShRaw(sh, 32u, 0x22, SSF_TLS_CS_AES_128_GCM_SHA256, 0u, true, ext, e);
    SSF_TLSC_UT_SHR(sh, n, false, false, SSF_TLS_ALERT_ILLEGAL_PARAMETER);
    e = _UTShExts(ext, SSF_TLS_GROUP_SECP384R1, 65u, 65u);
    n = _UTShRaw(sh, 32u, 0x22, SSF_TLS_CS_AES_128_GCM_SHA256, 0u, true, ext, e);
    SSF_TLSC_UT_SHR(sh, n, false, false, SSF_TLS_ALERT_ILLEGAL_PARAMETER);
    e = _UTShExts(ext, SSF_TLS_GROUP_SECP256R1, 65u, 65u);                /* No share sent */
    n = _UTShRaw(sh, 32u, 0x22, SSF_TLS_CS_AES_128_GCM_SHA256, 0u, true, ext, e);
    SSF_TLSC_UT_SHR(sh, n, false, false, SSF_TLS_ALERT_ILLEGAL_PARAMETER);
    e = _UTShExts(ext, 0x001eu, 56u, 56u);                                /* x448: not offered */
    n = _UTShRaw(sh, 32u, 0x22, SSF_TLS_CS_AES_128_GCM_SHA256, 0u, true, ext, e);
    SSF_TLSC_UT_SHR(sh, n, false, false, SSF_TLS_ALERT_ILLEGAL_PARAMETER);

    /* ---- HelloRetryRequest: selected_group, cookie ---- */
    e = _UTShExts(ext, SSF_TLS_GROUP_SECP256R1, 0u, 0u);
    n = _UTShRaw(sh, 32u, 0x22, SSF_TLS_CS_AES_128_GCM_SHA256, 0u, true, ext, e);
    SSF_ASSERT((_UTSh(sh, n, true, false, &o)) && (o.group == SSF_TLS_GROUP_SECP256R1) &&
               (o.cookie == NULL) && (o.cookieLen == 0u));
    e = _UTShExts(ext, SSF_TLS_GROUP_SECP256R1, 0u, 0u);
    _UTExt(ext, &e, 44u, cookie, sizeof(cookie));
    n = _UTShRaw(sh, 32u, 0x22, SSF_TLS_CS_AES_128_GCM_SHA256, 0u, true, ext, e);
    SSF_ASSERT((_UTSh(sh, n, true, false, &o)) && (o.cookieLen == sizeof(cookie)) &&
               (o.cookieOff == (n - sizeof(cookie))));                /* Whole extension_data */
    e = _UTShExts(ext, SSF_TLS_GROUP_X25519, 0u, 0u);                     /* Share already sent */
    n = _UTShRaw(sh, 32u, 0x22, SSF_TLS_CS_AES_128_GCM_SHA256, 0u, true, ext, e);
    SSF_TLSC_UT_SHR(sh, n, true, false, SSF_TLS_ALERT_ILLEGAL_PARAMETER);
    e = _UTShExts(ext, 0x001eu, 0u, 0u);                                  /* Not supported */
    n = _UTShRaw(sh, 32u, 0x22, SSF_TLS_CS_AES_128_GCM_SHA256, 0u, true, ext, e);
    SSF_TLSC_UT_SHR(sh, n, true, false, SSF_TLS_ALERT_ILLEGAL_PARAMETER);
    e = _UTShExts(ext, SSF_TLS_GROUP_SECP256R1, 65u, 65u);                /* A share, not a group */
    n = _UTShRaw(sh, 32u, 0x22, SSF_TLS_CS_AES_128_GCM_SHA256, 0u, true, ext, e);
    SSF_TLSC_UT_SHR(sh, n, true, false, SSF_TLS_ALERT_DECODE_ERROR);
    {
        static const uint8_t ckEmpty[] = { 0x00, 0x00 };
        static const uint8_t ckShort[] = { 0x00 };
        static const uint8_t ckLen[] = { 0x00, 0x04, 0xc1, 0xc2, 0xc3 };
        const uint8_t *bad[3] = { ckEmpty, ckShort, ckLen };
        const size_t badLen[3] = { sizeof(ckEmpty), sizeof(ckShort), sizeof(ckLen) };

        for (i = 0; i < 3u; i++)
        {
            e = _UTShExts(ext, SSF_TLS_GROUP_SECP256R1, 0u, 0u);
            _UTExt(ext, &e, 44u, bad[i], badLen[i]);
            n = _UTShRaw(sh, 32u, 0x22, SSF_TLS_CS_AES_128_GCM_SHA256, 0u, true, ext, e);
            SSF_TLSC_UT_SHR(sh, n, true, false, SSF_TLS_ALERT_DECODE_ERROR);
        }
    }

    /* ---- An HRR changing nothing is illegal_parameter; with only a cookie, accepted ---- */
    {
        static const uint8_t v13[] = { 0x03, 0x04 };

        e = 0;
        _UTExt(ext, &e, SSF_TLS_EXT_SUPPORTED_VERSIONS, v13, sizeof(v13));
        n = _UTShRaw(sh, 32u, 0x22, SSF_TLS_CS_AES_128_GCM_SHA256, 0u, true, ext, e);
        SSF_TLSC_UT_SHR(sh, n, true, false, SSF_TLS_ALERT_ILLEGAL_PARAMETER);
        _UTExt(ext, &e, 44u, cookie, sizeof(cookie));
        n = _UTShRaw(sh, 32u, 0x22, SSF_TLS_CS_AES_128_GCM_SHA256, 0u, true, ext, e);
        SSF_ASSERT((_UTSh(sh, n, true, false, &o)) && (o.group == 0u) &&
                   (o.cookieLen == sizeof(cookie)) && (o.cookieOff == (n - sizeof(cookie))));
    }

    /* ---- The ServerHello after a HelloRetryRequest (secp256r1, AES-128-GCM) ---- */
    e = _UTShExts(ext, SSF_TLS_GROUP_SECP256R1, 65u, 65u);
    n = _UTShRaw(sh, 32u, 0x22, SSF_TLS_CS_AES_128_GCM_SHA256, 0u, true, ext, e);
    SSF_ASSERT((_UTSh(sh, n, false, true, &o)) && (o.group == SSF_TLS_GROUP_SECP256R1) &&
               (o.pubLen == 65u));
    n = _UTShRaw(sh, 32u, 0x22, SSF_TLS_CS_AES_256_GCM_SHA384, 0u, true, ext, e);
    SSF_TLSC_UT_SHR(sh, n, false, true, SSF_TLS_ALERT_ILLEGAL_PARAMETER);     /* Suite changed */
    e = _UTShExts(ext, SSF_TLS_GROUP_X25519, 32u, 32u);                   /* Not the HRR's group */
    n = _UTShRaw(sh, 32u, 0x22, SSF_TLS_CS_AES_128_GCM_SHA256, 0u, true, ext, e);
    SSF_TLSC_UT_SHR(sh, n, false, true, SSF_TLS_ALERT_ILLEGAL_PARAMETER);
    SSFTLSCDeInit(s);
}

/* --------------------------------------------------------------------------------------------- */
/* Builds a TLS 1.2 ServerHello body with an sidLen-byte session id; returns the length.         */
/* --------------------------------------------------------------------------------------------- */
static size_t _UTSh12Body(uint8_t *out, uint8_t sidLen, bool withExts, const uint8_t *ext,
                          size_t extLen)
{
    size_t p = 0;

    out[p++] = 0x03; out[p++] = 0x03;
    memset(&out[p], 0x44, 32u); p += 32u;
    out[p++] = sidLen; memset(&out[p], 0x77, sidLen); p += sidLen;
    out[p++] = 0xc0; out[p++] = 0x2f;
    out[p++] = 0x00;
    if (withExts)
    {
        out[p++] = (uint8_t)(extLen >> 8); out[p++] = (uint8_t)extLen;
        if (extLen > 0u) { memcpy(&out[p], ext, extLen); p += extLen; }
    }
    return p;
}

/* --------------------------------------------------------------------------------------------- */
/* A ServerHello not negotiating TLS 1.3 is protocol_version, checked before all else.           */
/* --------------------------------------------------------------------------------------------- */
static void _SSFTLSCUTServerHelloVersion(void)
{
    /* renegotiation_info, extended_master_secret, SNI acknowledgement, ec_point_formats */
    static const uint8_t ext12[] = { 0xff, 0x01, 0x00, 0x01, 0x00, 0x00, 0x17, 0x00, 0x00,
                                     0x00, 0x00, 0x00, 0x00, 0x00, 0x0b, 0x00, 0x02, 0x01,
                                     0x00 };
    /* key_share only: shaped like TLS 1.3 but without supported_versions */
    static const uint8_t ksOnly[] = { 0x00, 0x33, 0x00, 0x24, 0x00, 0x1d, 0x00, 0x20,
                                      0x09, 0x09, 0x09, 0x09, 0x09, 0x09, 0x09, 0x09,
                                      0x09, 0x09, 0x09, 0x09, 0x09, 0x09, 0x09, 0x09,
                                      0x09, 0x09, 0x09, 0x09, 0x09, 0x09, 0x09, 0x09,
                                      0x09, 0x09, 0x09, 0x09, 0x09, 0x09, 0x09, 0x09 };
    static uint8_t sh[256];
    uint8_t a = 0xffu;
    size_t n;
    uint8_t sidLen;
    uint8_t last;

    SSFTLSCInit(&_utSession2, &_utSock.transport, NULL);
    for (sidLen = 0; sidLen <= 32u; sidLen = (uint8_t)(sidLen + 16u))
    {
        /* Typical TLS 1.2 extensions, none at all, an empty block */
        n = _UTSh12Body(sh, sidLen, true, ext12, sizeof(ext12));
        SSF_ASSERT(!_SSFTLSCParseServerHelloForTest(&_utSession2, sh, n, false, &a));
        SSF_ASSERT(a == SSF_TLS_ALERT_PROTOCOL_VERSION);
        n = _UTSh12Body(sh, sidLen, false, NULL, 0u);
        SSF_ASSERT(!_SSFTLSCParseServerHelloForTest(&_utSession2, sh, n, false, &a));
        SSF_ASSERT(a == SSF_TLS_ALERT_PROTOCOL_VERSION);
        n = _UTSh12Body(sh, sidLen, true, NULL, 0u);
        SSF_ASSERT(!_SSFTLSCParseServerHelloForTest(&_utSession2, sh, n, false, &a));
        SSF_ASSERT(a == SSF_TLS_ALERT_PROTOCOL_VERSION);
    }
    /* A TLS 1.2 ServerHello whose random ends with a downgrade sentinel: illegal_parameter */
    /* for "DOWNGRD" then 1 or 0, protocol_version for any other last byte (4.1.3, T16)      */
    for (last = 0; last < 3u; last++)
    {
        n = _UTSh12Body(sh, 0u, true, ext12, sizeof(ext12));
        memcpy(&sh[2u + 24u], "DOWNGRD", 7u);
        sh[2u + 31u] = last;
        SSF_ASSERT(!_SSFTLSCParseServerHelloForTest(&_utSession2, sh, n, false, &a));
        SSF_ASSERT(a == ((last <= 1u) ? SSF_TLS_ALERT_ILLEGAL_PARAMETER :
                                          SSF_TLS_ALERT_PROTOCOL_VERSION));
    }
    /* One byte of "DOWNGRD" changed: not a sentinel */
    n = _UTSh12Body(sh, 0u, true, ext12, sizeof(ext12));
    memcpy(&sh[2u + 24u], "DOWNGRE", 7u);
    sh[2u + 31u] = 1u;
    SSF_ASSERT(!_SSFTLSCParseServerHelloForTest(&_utSession2, sh, n, false, &a));
    SSF_ASSERT(a == SSF_TLS_ALERT_PROTOCOL_VERSION);
    /* TLS 1.3 shaped, supported_versions missing: ServerHello and HRR */
    {
        static uint8_t body[256];
        size_t p = 0;

        body[p++] = 0x03; body[p++] = 0x03; memset(&body[p], 0x5a, 32u); p += 32u;
        body[p++] = 32u; memset(&body[p], 0x22, 32u); p += 32u;
        body[p++] = 0x13; body[p++] = 0x01; body[p++] = 0x00;
        body[p++] = 0x00; body[p++] = (uint8_t)sizeof(ksOnly);
        memcpy(&body[p], ksOnly, sizeof(ksOnly)); p += sizeof(ksOnly);
        SSF_ASSERT(!_SSFTLSCParseServerHelloForTest(&_utSession2, body, p, false, &a));
        SSF_ASSERT(a == SSF_TLS_ALERT_PROTOCOL_VERSION);
        SSF_ASSERT(!_SSFTLSCParseServerHelloForTest(&_utSession2, body, p, true, &a));
        SSF_ASSERT(a == SSF_TLS_ALERT_PROTOCOL_VERSION);
        /* Framing errors stay decode_error: trailing bytes, overrun extension or block, short */
        body[p] = 0x00; body[p + 1u] = 0x00;
        body[p - sizeof(ksOnly) - 1u] = (uint8_t)(sizeof(ksOnly) + 2u);
        SSF_ASSERT(!_SSFTLSCParseServerHelloForTest(&_utSession2, body, p + 2u, false, &a));
        SSF_ASSERT(a == SSF_TLS_ALERT_DECODE_ERROR);
        body[p - sizeof(ksOnly) - 1u] = (uint8_t)sizeof(ksOnly);
        body[p - sizeof(ksOnly) + 3u] = 0x30;                     /* key_share length 0x0030 */
        SSF_ASSERT(!_SSFTLSCParseServerHelloForTest(&_utSession2, body, p, false, &a));
        SSF_ASSERT(a == SSF_TLS_ALERT_DECODE_ERROR);
        body[p - sizeof(ksOnly) + 3u] = 0x24;
        body[p - sizeof(ksOnly) - 1u] = (uint8_t)(sizeof(ksOnly) + 1u);
        SSF_ASSERT(!_SSFTLSCParseServerHelloForTest(&_utSession2, body, p, false, &a));
        SSF_ASSERT(a == SSF_TLS_ALERT_DECODE_ERROR);
        SSF_ASSERT(!_SSFTLSCParseServerHelloForTest(&_utSession2, body, 2u + 32u + 1u + 32u + 1u,
                                                    false, &a));
        SSF_ASSERT(a == SSF_TLS_ALERT_DECODE_ERROR);
    }
    /* supported_versions present but not TLS 1.3 stays illegal_parameter (4.2.1) */
    {
        static const uint8_t v12[] = { 0x00, 0x2b, 0x00, 0x02, 0x03, 0x03 };
        static const uint8_t v1[] = { 0x00, 0x2b, 0x00, 0x01, 0x03 };
        static const uint8_t v3[] = { 0x00, 0x2b, 0x00, 0x03, 0x03, 0x04, 0x00 };

        n = _UTSh12Body(sh, 32u, true, v12, sizeof(v12));
        memset(&sh[35], 0x22, 32u);                               /* Echo the session id */
        sh[67] = 0x13; sh[68] = 0x01;                             /* A TLS 1.3 suite */
        SSF_ASSERT(!_SSFTLSCParseServerHelloForTest(&_utSession2, sh, n, false, &a));
        SSF_ASSERT(a == SSF_TLS_ALERT_ILLEGAL_PARAMETER);
        /* R10-03: a wrong length is decode_error (RFC 9846 6.2) */
        n = _UTSh12Body(sh, 32u, true, v1, sizeof(v1));
        memset(&sh[35], 0x22, 32u);
        sh[67] = 0x13; sh[68] = 0x01;
        SSF_ASSERT(!_SSFTLSCParseServerHelloForTest(&_utSession2, sh, n, false, &a));
        SSF_ASSERT(a == SSF_TLS_ALERT_DECODE_ERROR);
        n = _UTSh12Body(sh, 32u, true, v3, sizeof(v3));
        memset(&sh[35], 0x22, 32u);
        sh[67] = 0x13; sh[68] = 0x01;
        SSF_ASSERT(!_SSFTLSCParseServerHelloForTest(&_utSession2, sh, n, false, &a));
        SSF_ASSERT(a == SSF_TLS_ALERT_DECODE_ERROR);
    }
    SSFTLSCDeInit(&_utSession2);
}

/* --------------------------------------------------------------------------------------------- */
/* ServerHello / HRR extensions the client did not offer or must not see.                        */
/* --------------------------------------------------------------------------------------------- */
static void _SSFTLSCUTServerHelloExts(void)
{
    static uint8_t sh[256];
    uint8_t a = 0xffu;
    size_t n;

    SSFTLSCInit(&_utSession2, &_utSock.transport, NULL);

    /* ---- The harness: a plain ServerHello and HRR are accepted; a wrong echo is not ---- */
    n = _UTShBody(sh, false, _utShNone, 0u);
    SSF_ASSERT((_SSFTLSCParseServerHelloForTest(&_utSession2, sh, n, false, &a)) && (a == 0u));
    n = _UTShBody(sh, true, _utShNone, 0u);
    SSF_ASSERT((_SSFTLSCParseServerHelloForTest(&_utSession2, sh, n, true, &a)) && (a == 0u));
    n = _UTShBody(sh, false, _utShNone, 0u);
    sh[35] ^= 0x01u;                                              /* First session id byte */
    SSF_ASSERT(!_SSFTLSCParseServerHelloForTest(&_utSession2, sh, n, false, &a));
    SSF_ASSERT(a == SSF_TLS_ALERT_ILLEGAL_PARAMETER);

    /* ---- TLS-09: legacy_version must be 0x0303 (RFC 8446 4.1.3), even with supported_versions */
    n = _UTShBody(sh, false, _utShNone, 0u);
    SSF_ASSERT(_SSFTLSCParseServerHelloForTest(&_utSession2, sh, n, false, &a));
    sh[1] = 0x04u;                                                        /* 0x0304 */
    SSF_ASSERT(!_SSFTLSCParseServerHelloForTest(&_utSession2, sh, n, false, &a));
    SSF_ASSERT(a == SSF_TLS_ALERT_PROTOCOL_VERSION);
    sh[1] = 0x01u;                                                        /* 0x0301 */
    SSF_ASSERT(!_SSFTLSCParseServerHelloForTest(&_utSession2, sh, n, false, &a));
    SSF_ASSERT(a == SSF_TLS_ALERT_PROTOCOL_VERSION);
    n = _UTShBody(sh, true, _utShNone, 0u);
    sh[0] = 0x02u;                                                        /* HRR 0x0203 */
    SSF_ASSERT(!_SSFTLSCParseServerHelloForTest(&_utSession2, sh, n, true, &a));
    SSF_ASSERT(a == SSF_TLS_ALERT_PROTOCOL_VERSION);

    /* ---- ServerHello ---- */
    SSF_TLSC_UT_SH(false, _utShSni, SSF_TLS_ALERT_ILLEGAL_PARAMETER);
    SSF_TLSC_UT_SH(false, _utShGroups, SSF_TLS_ALERT_ILLEGAL_PARAMETER);
    SSF_TLSC_UT_SH(false, _utShSigAlgs, SSF_TLS_ALERT_ILLEGAL_PARAMETER);
    SSF_TLSC_UT_SH(false, _utShPskModes, SSF_TLS_ALERT_ILLEGAL_PARAMETER);
    SSF_TLSC_UT_SH(false, _utShRsl, SSF_TLS_ALERT_ILLEGAL_PARAMETER);
    SSF_TLSC_UT_SH(false, _utShAlpn, SSF_TLS_ALERT_ILLEGAL_PARAMETER);
    SSF_TLSC_UT_SH(false, _utShCookie, SSF_TLS_ALERT_ILLEGAL_PARAMETER);   /* HRR only */
    SSF_TLSC_UT_SH(false, _utShPsk, SSF_TLS_ALERT_UNSUPPORTED_EXT);
    SSF_TLSC_UT_SH(false, _utShSigCert, SSF_TLS_ALERT_UNSUPPORTED_EXT);
    SSF_TLSC_UT_SH(false, _utShEarly, SSF_TLS_ALERT_UNSUPPORTED_EXT);
    SSF_TLSC_UT_SH(false, _utShStatus, SSF_TLS_ALERT_UNSUPPORTED_EXT);
    SSF_TLSC_UT_SH(false, _utShUnknown, SSF_TLS_ALERT_UNSUPPORTED_EXT);
    SSF_TLSC_UT_SH(false, _utShDupVer, SSF_TLS_ALERT_ILLEGAL_PARAMETER);

    /* ---- Extension lengths at the end of the block (audit U11) ---- */
    {
        static const uint8_t fit[] = { 0xfa, 0xfa, 0x00, 0x01, 0x00 };
        static const uint8_t over[] = { 0xfa, 0xfa, 0x00, 0x02, 0x00 };
        static const uint8_t maxLen[] = { 0xfa, 0xfa, 0xff, 0xff, 0x00 };
        static const uint8_t shortHdr[] = { 0xfa, 0xfa, 0x00 };

        SSF_TLSC_UT_SH(false, fit, SSF_TLS_ALERT_UNSUPPORTED_EXT);
        SSF_TLSC_UT_SH(false, over, SSF_TLS_ALERT_DECODE_ERROR);
        SSF_TLSC_UT_SH(false, maxLen, SSF_TLS_ALERT_DECODE_ERROR);
        SSF_TLSC_UT_SH(false, shortHdr, SSF_TLS_ALERT_DECODE_ERROR);
        /* Without supported_versions: a block that parses is TLS 1.2; one that does not is */
        /* malformed, decode_error from the full parse                                        */
        n = _UTShRaw(sh, 32u, 0x22, SSF_TLS_CS_AES_128_GCM_SHA256, 0u, true, fit, sizeof(fit));
        SSF_ASSERT(!_SSFTLSCParseServerHelloForTest(&_utSession2, sh, n, false, &a));
        SSF_ASSERT(a == SSF_TLS_ALERT_PROTOCOL_VERSION);
        n = _UTShRaw(sh, 32u, 0x22, SSF_TLS_CS_AES_128_GCM_SHA256, 0u, true, over, sizeof(over));
        SSF_ASSERT(!_SSFTLSCParseServerHelloForTest(&_utSession2, sh, n, false, &a));
        SSF_ASSERT(a == SSF_TLS_ALERT_DECODE_ERROR);
        n = _UTShRaw(sh, 32u, 0x22, SSF_TLS_CS_AES_128_GCM_SHA256, 0u, true, maxLen,
                     sizeof(maxLen));
        SSF_ASSERT(!_SSFTLSCParseServerHelloForTest(&_utSession2, sh, n, false, &a));
        SSF_ASSERT(a == SSF_TLS_ALERT_DECODE_ERROR);
        n = _UTShRaw(sh, 32u, 0x22, SSF_TLS_CS_AES_128_GCM_SHA256, 0u, true, shortHdr,
                     sizeof(shortHdr));
        SSF_ASSERT(!_SSFTLSCParseServerHelloForTest(&_utSession2, sh, n, false, &a));
        SSF_ASSERT(a == SSF_TLS_ALERT_DECODE_ERROR);
    }

    /* ---- HelloRetryRequest: cookie allowed (once); the rest as for ServerHello ---- */
    SSF_TLSC_UT_SH(true, _utShCookie, 0u);
    SSF_TLSC_UT_SH(true, _utShDupCookie, SSF_TLS_ALERT_ILLEGAL_PARAMETER);
    SSF_TLSC_UT_SH(true, _utShSni, SSF_TLS_ALERT_ILLEGAL_PARAMETER);
    SSF_TLSC_UT_SH(true, _utShGroups, SSF_TLS_ALERT_ILLEGAL_PARAMETER);
    SSF_TLSC_UT_SH(true, _utShSigAlgs, SSF_TLS_ALERT_ILLEGAL_PARAMETER);
    SSF_TLSC_UT_SH(true, _utShPskModes, SSF_TLS_ALERT_ILLEGAL_PARAMETER);
    SSF_TLSC_UT_SH(true, _utShRsl, SSF_TLS_ALERT_ILLEGAL_PARAMETER);
    SSF_TLSC_UT_SH(true, _utShAlpn, SSF_TLS_ALERT_ILLEGAL_PARAMETER);
    SSF_TLSC_UT_SH(true, _utShPsk, SSF_TLS_ALERT_UNSUPPORTED_EXT);
    SSF_TLSC_UT_SH(true, _utShEarly, SSF_TLS_ALERT_UNSUPPORTED_EXT);
    SSF_TLSC_UT_SH(true, _utShUnknown, SSF_TLS_ALERT_UNSUPPORTED_EXT);
    SSFTLSCDeInit(&_utSession2);
}

/* --------------------------------------------------------------------------------------------- */
/* Client flight split into records (_SSFTLSCSendHandshakeOnce) within record_size_limit.        */
/* --------------------------------------------------------------------------------------------- */

/* --------------------------------------------------------------------------------------------- */
/* Returns the most content one client flight record carries (RFC 8449 4).                       */
/* --------------------------------------------------------------------------------------------- */
static size_t _UTFlightCap(const SSFTLSCSession_t *s)
{
    size_t cap = SSF_TLSC_CONFIG_MAX_SEND_RECORD;

    SSF_REQUIRE(s != NULL);

    /* Server record_size_limit tighter than the send size? */
    if ((s->rec.peerRecordLimit != 0u) && ((size_t)(s->rec.peerRecordLimit - 1u) < cap))
    {
        /* Yes, less the content type byte */
        cap = (size_t)(s->rec.peerRecordLimit - 1u);
    }
    if (SSF_TLSC_HSBUF_SIZE < cap) cap = SSF_TLSC_HSBUF_SIZE;
    return cap;
}

/* --------------------------------------------------------------------------------------------- */
/* Sends msg (NULL: client Certificate) over short writes; returns the record count.             */
/* --------------------------------------------------------------------------------------------- */
static size_t _UTSendFlight(SSFTLSCSession_t *s, const uint8_t *msg, size_t total,
                            uint8_t *joined, size_t joinedSize, size_t *joinedLen)
{
    static uint8_t pt[SSF_TLSC_CONFIG_MAX_SEND_RECORD + 1u];
    size_t off = 0;
    size_t records = 0;
    size_t n;
    uint16_t tries;
    SSFTLSIOResult_t r = SSF_TLS_IO_WANT_WRITE;

    SSF_REQUIRE(s != NULL);
    SSF_REQUIRE(joined != NULL);
    SSF_REQUIRE(joinedLen != NULL);

    _utFakeOutLen = 0;
    s->certSendOff = 0;
    for (tries = 0; (tries < 2000u) && (r == SSF_TLS_IO_WANT_WRITE); tries++)
    {
        r = _SSFTLSCSendHandshakeForTest(s, msg, total);
    }
    SSF_ASSERT(r == SSF_TLS_IO_SUCCESS);
    *joinedLen = 0;
    while (off < _utFakeOutLen)
    {
        SSF_ASSERT(_UTCliRecord(&off, pt, sizeof(pt), &n) == SSF_TLS_CT_HANDSHAKE);
        SSF_ASSERT(n <= _UTFlightCap(s));
        SSF_ASSERT((*joinedLen + n) <= joinedSize);
        memcpy(&joined[*joinedLen], pt, n);
        *joinedLen += n;
        records++;
    }
    return records;
}

/* --------------------------------------------------------------------------------------------- */
/* Client flight split into records within the server's record_size_limit.                       */
/* --------------------------------------------------------------------------------------------- */
static void _SSFTLSCUTSendFlight(void)
{
    static SSFPKey_t key;
    static uint8_t msg[520];                        /* An RSA-4096 CertificateVerify's size */
    static uint8_t joined[2048];
    static uint8_t want[2048];
    SSFTLSCSession_t *s = &_utSession2;
    const size_t certLen = sizeof(_utClientP256Cert);
    uint8_t th[32];
    uint8_t wantTh[32];
    size_t len;
    size_t i;

    for (i = 0; i < sizeof(msg); i++) msg[i] = (uint8_t)(i * 7u + 1u);
    SSF_ASSERT(SSFPKeyDecodeDER(_utClientP256Key, sizeof(_utClientP256Key), &key));

    /* ---- The RFC 8449 minimum, 64: 63 content bytes a record, 9 records for 520 bytes ---- */
    _UTAppSession(s);
    s->rec.peerRecordLimit = 64u;
    _utFakeSendCap = 7u;
    SSF_ASSERT(_UTFlightCap(s) == 63u);
    SSF_ASSERT(_UTSendFlight(s, msg, sizeof(msg), joined, sizeof(joined), &len) == 9u);
    SSF_ASSERT((len == sizeof(msg)) && (memcmp(joined, msg, sizeof(msg)) == 0));
    /* ---- A limit of 512 (GnuTLS's smallest): 511 + 9 ---- */
    s->rec.peerRecordLimit = 512u;
    SSF_ASSERT(_UTSendFlight(s, msg, sizeof(msg), joined, sizeof(joined), &len) ==
               ((sizeof(msg) + _UTFlightCap(s) - 1u) / _UTFlightCap(s)));
    SSF_ASSERT((len == sizeof(msg)) && (memcmp(joined, msg, sizeof(msg)) == 0));
    /* ---- No limit from the server: the build's send size, or hsBuf if smaller ---- */
    s->rec.peerRecordLimit = 0u;
    _utFakeSendCap = 0u;
    SSF_ASSERT(_UTSendFlight(s, msg, sizeof(msg), joined, sizeof(joined), &len) ==
               ((sizeof(msg) + _UTFlightCap(s) - 1u) / _UTFlightCap(s)));
    SSF_ASSERT((len == sizeof(msg)) && (memcmp(joined, msg, sizeof(msg)) == 0));

    /* ---- The client Certificate, streamed from the chain into records and transcript ---- */
    s->hsState = SSF_TLSC_HS_IDLE;
    SSF_ASSERT(_SSFTLSCUTSetOne(s, _utClientP256Cert, certLen, &key));
    s->hsState = SSF_TLSC_HS_COMPLETE;
    want[0] = SSF_TLS_HS_CERTIFICATE;
    want[1] = 0u; want[2] = (uint8_t)((certLen + 9u) >> 8); want[3] = (uint8_t)(certLen + 9u);
    want[4] = 0u;
    want[5] = 0u; want[6] = (uint8_t)((certLen + 5u) >> 8); want[7] = (uint8_t)(certLen + 5u);
    want[8] = 0u; want[9] = (uint8_t)(certLen >> 8); want[10] = (uint8_t)certLen;
    memcpy(&want[11], _utClientP256Cert, certLen);
    want[11u + certLen] = 0u; want[12u + certLen] = 0u;
    s->rec.peerRecordLimit = 64u;
    _utFakeSendCap = 5u;
    SSFTLSTranscriptInit(&s->rec.transcript, SSF_HMAC_HASH_SHA256);
    SSF_ASSERT(_UTSendFlight(s, NULL, certLen + 13u, joined, sizeof(joined), &len) ==
               ((certLen + 13u + 62u) / 63u));
    SSF_ASSERT((len == (certLen + 13u)) && (memcmp(joined, want, len) == 0));
    SSFTLSTranscriptHash(&s->rec.transcript, th, sizeof(th));
    SSFSHA256(want, (uint32_t)len, wantTh, sizeof(wantTh));
    SSF_ASSERT(memcmp(th, wantTh, sizeof(th)) == 0);          /* Each byte hashed exactly once */

    /* ---- close() with the Certificate part-sent: nothing between its fragments (5.1, T21) ---- */
    {
        static uint8_t pt[SSF_TLSC_CONFIG_MAX_SEND_RECORD + 1u];
        size_t off = 0;
        size_t n;
        size_t records = 0;

        _utFakeOutLen = 0;
        s->certSendOff = 0;
        _utFakeSendCap = 4096u;
        _utFakeSendStall = false;
        /* A stall, then the first record and a stall on the second: part-sent */
        SSF_ASSERT(_SSFTLSCSendHandshakeForTest(s, NULL, certLen + 13u) == SSF_TLS_IO_WANT_WRITE);
        SSF_ASSERT(_SSFTLSCSendHandshakeForTest(s, NULL, certLen + 13u) == SSF_TLS_IO_WANT_WRITE);
        SSF_ASSERT(s->rec.hsSendMid && (s->certSendOff < (certLen + 13u)));
        SSFTLSRecClose(&s->rec, true);
        /* Only Certificate fragments went out: no alert, no close_notify */
        while (off < _utFakeOutLen)
        {
            SSF_ASSERT(_UTCliRecord(&off, pt, sizeof(pt), &n) == SSF_TLS_CT_HANDSHAKE);
            records++;
        }
        SSF_ASSERT(records == 1u);
    }

    /* ---- close() mid-handshake with a whole message's record part-written (TLS-1) ---- */
    /* It is finished, but no alert follows: it may hold the Finished, after which the send key */
    /* changes                                                                                   */
    {
        static const uint8_t tiny[20] = { SSF_TLS_HS_FINISHED, 0u, 0u, 16u };
        static uint8_t pt[SSF_TLSC_CONFIG_MAX_SEND_RECORD + 1u];
        size_t off = 0;
        size_t n;
        size_t records = 0;

        _utFakeOutLen = 0;
        s->certSendOff = 0;
        s->rec.hsSendMid = false;
        s->rec.connected = false;
        s->rec.helloSent = true;
        s->rec.innerOpen = true;
        _utFakeSendCap = 5u;
        _utFakeSendStall = true;
        /* One capped write, then a stall: the one record is part-written */
        SSF_ASSERT(_SSFTLSCSendHandshakeForTest(s, tiny, sizeof(tiny)) == SSF_TLS_IO_WANT_WRITE);
        SSF_ASSERT(_SSFTLSCSendHandshakeForTest(s, tiny, sizeof(tiny)) == SSF_TLS_IO_WANT_WRITE);
        SSF_ASSERT((!s->rec.hsSendMid) && s->rec.io.sendPending && (_utFakeOutLen == 5u));
        _utFakeSendCap = 0u;
        SSFTLSRecClose(&s->rec, true);
        /* Only the handshake record went out: no user_canceled, no close_notify */
        while (off < _utFakeOutLen)
        {
            SSF_ASSERT(_UTCliRecord(&off, pt, sizeof(pt), &n) == SSF_TLS_CT_HANDSHAKE);
            records++;
        }
        SSF_ASSERT(records == 1u);
    }
    _utFakeSendCap = 0u;
    _utFakeSendStall = false;
    SSFTLSCDeInit(s);
    SSFTLSRecordStateDeInit(&_utSrvSend);
    SSFTLSRecordStateDeInit(&_utSrvRecv);
}

/* --------------------------------------------------------------------------------------------- */
/* Trust store loading: SSFTLSRecTrustFromPEM() over PEM bundles built from the DER fixtures.    */
/* --------------------------------------------------------------------------------------------- */

/* --------------------------------------------------------------------------------------------- */
/* Appends text to buf.                                                                          */
/* --------------------------------------------------------------------------------------------- */
static void _UTPemText(char *buf, size_t bufSize, size_t *len, const char *textStr)
{
    size_t n;

    SSF_REQUIRE(buf != NULL);
    SSF_REQUIRE(len != NULL);
    SSF_REQUIRE(textStr != NULL);

    n = strlen(textStr);
    SSF_ASSERT((*len + n) < bufSize);
    memcpy(&buf[*len], textStr, n);
    *len += n;
    buf[*len] = 0;
}

/* --------------------------------------------------------------------------------------------- */
/* Appends a PEM block: label, der in 64-column Base64 lines, each line ended with eol.          */
/* --------------------------------------------------------------------------------------------- */
static void _UTPemAdd(char *buf, size_t bufSize, size_t *len, const char *labelStr,
                      const uint8_t *der, size_t derLen, const char *eolStr)
{
    static char b64[4096];
    char line[80];
    size_t b64Len;
    size_t i;

    SSF_REQUIRE(buf != NULL);
    SSF_REQUIRE(len != NULL);
    SSF_REQUIRE(labelStr != NULL);
    SSF_REQUIRE(der != NULL);
    SSF_REQUIRE(eolStr != NULL);

    SSF_ASSERT(SSFBase64Encode(der, derLen, b64, sizeof(b64), &b64Len));
    _UTPemText(buf, bufSize, len, "-----BEGIN ");
    _UTPemText(buf, bufSize, len, labelStr);
    _UTPemText(buf, bufSize, len, "-----");
    _UTPemText(buf, bufSize, len, eolStr);
    for (i = 0; i < b64Len; i += 64u)
    {
        size_t k = (((b64Len - i) < 64u) ? (b64Len - i) : 64u);

        memcpy(line, &b64[i], k); line[k] = 0;
        _UTPemText(buf, bufSize, len, line);
        _UTPemText(buf, bufSize, len, eolStr);
    }
    _UTPemText(buf, bufSize, len, "-----END ");
    _UTPemText(buf, bufSize, len, labelStr);
    _UTPemText(buf, bufSize, len, "-----");
    _UTPemText(buf, bufSize, len, eolStr);
}

/* Test trust store */
static uint8_t _utTrustPool[4096];
static const uint8_t *_utTrustDers[4];
static uint32_t _utTrustLens[4];
static SSFTLSRecTrustStore_t _utTrustStore;

/* --------------------------------------------------------------------------------------------- */
/* Loads pem into the test's trust store and checks the result, count and pool use.              */
/* --------------------------------------------------------------------------------------------- */
static void _UTTrust(const char *pem, size_t pemLen, size_t poolSize, uint8_t maxCount,
                     SSFTLSRecTrustResult_t want, uint8_t wantCount, size_t wantUsed)
{
    size_t used = 0xffffu;
    uint8_t count = 0xffu;
    SSFTLSRecTrustResult_t r;

    SSF_REQUIRE((pem != NULL) || (pemLen == 0u));

    _utTrustStore.caDer = (const uint8_t **)(uintptr_t)1u;       /* Stale contents: replaced */
    _utTrustStore.caDerLen = (const uint32_t *)(uintptr_t)1u;
    _utTrustStore.count = 99u;
    r = SSFTLSRecTrustFromPEM(pem, pemLen, _utTrustPool, poolSize, _utTrustDers, _utTrustLens,
                              maxCount, &_utTrustStore, &used, &count);
    SSF_ASSERT(r == want);
    SSF_ASSERT(count == wantCount);
    /* Loaded? */
    if (r == SSF_TLSREC_TRUST_OK)
    {
        /* Yes, the store points at the test arrays */
        SSF_ASSERT(used == wantUsed);
        SSF_ASSERT((_utTrustStore.caDer == _utTrustDers) &&
                   (_utTrustStore.caDerLen == _utTrustLens) &&
                   (_utTrustStore.count == wantCount));
    }
    else
    {
        /* No, the store is left empty */
        SSF_ASSERT(used == 0u);
        SSF_ASSERT((_utTrustStore.caDer == NULL)
 && (_utTrustStore.caDerLen == NULL) &&
                   (_utTrustStore.count == 0u));
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Builds a P-256 then Ed25519 PEM with its BEGIN line replaced; returns the length.             */
/* --------------------------------------------------------------------------------------------- */
static size_t _UTPemDamagedBegin(char *pem, size_t pemSize, const char *beginLineStrOpt)
{
    static char tmp[2048];
    size_t len = 0;
    size_t tmpLen = 0;
    const char *body;

    SSF_REQUIRE(pem != NULL);

    _UTPemAdd(pem, pemSize, &len, "CERTIFICATE", _utClientP256Cert, sizeof(_utClientP256Cert), "\n");
    _UTPemAdd(tmp, sizeof(tmp), &tmpLen, "CERTIFICATE", _utClientEd25519Cert,
              sizeof(_utClientEd25519Cert), "\n");
    body = (strchr(tmp, '\n') + 1);                               /* After the BEGIN line */
    if (beginLineStrOpt != NULL) _UTPemText(pem, pemSize, &len, beginLineStrOpt);
    _UTPemText(pem, pemSize, &len, body);
    return len;
}

/* --------------------------------------------------------------------------------------------- */
/* Trust store loading: SSFTLSRecTrustFromPEM() over valid and damaged bundles.                  */
/* --------------------------------------------------------------------------------------------- */
static void _SSFTLSCUTTrustFromPEM(void)
{
    static char pem[8192];
    static char big[160000];
    static uint8_t bad[sizeof(_utClientP256Cert) + 1u];
    static const uint8_t junk[] = { 0x30, 0x03, 0x02, 0x01, 0x05 };
    const size_t l1 = sizeof(_utClientP256Cert);
    const size_t l2 = sizeof(_utClientEd25519Cert);
    const size_t l3 = sizeof(_utClientRSA2048Cert);
    size_t len;
    size_t used;
    size_t i;
    uint8_t count;
    char *p;

    /* ---- One certificate ---- */
    len = 0;
    _UTPemAdd(pem, sizeof(pem), &len, "CERTIFICATE", _utClientP256Cert, l1, "\n");
    _UTTrust(pem, len, sizeof(_utTrustPool), 4u, SSF_TLSREC_TRUST_OK, 1u, l1);
    SSF_ASSERT((_utTrustDers[0] == _utTrustPool) && (_utTrustLens[0] == l1));
    SSF_ASSERT(memcmp(_utTrustDers[0], _utClientP256Cert, l1) == 0);

    /* ---- A bundle: CRLF, text before, between and after the blocks (RFC 7468 5.2) ---- */
    len = 0;
    _UTPemText(pem, sizeof(pem), &len, "# Bundle\r\nIssuer: test\r\n");
    _UTPemAdd(pem, sizeof(pem), &len, "CERTIFICATE", _utClientP256Cert, l1, "\r\n");
    _UTPemText(pem, sizeof(pem), &len, "\r\n# Second\r\n");
    _UTPemAdd(pem, sizeof(pem), &len, "CERTIFICATE", _utClientEd25519Cert, l2, "\r\n");
    _UTPemAdd(pem, sizeof(pem), &len, "CERTIFICATE", _utClientRSA2048Cert, l3, "\r\n");
    _UTPemText(pem, sizeof(pem), &len, "trailing text\r\n");
    _UTTrust(pem, len, sizeof(_utTrustPool), 4u, SSF_TLSREC_TRUST_OK, 3u, l1 + l2 + l3);
    SSF_ASSERT((_utTrustLens[0] == l1) && (_utTrustLens[1] == l2) && (_utTrustLens[2] == l3));
    SSF_ASSERT(memcmp(_utTrustDers[0], _utClientP256Cert, l1) == 0);
    SSF_ASSERT(memcmp(_utTrustDers[1], _utClientEd25519Cert, l2) == 0);
    SSF_ASSERT(memcmp(_utTrustDers[2], _utClientRSA2048Cert, l3) == 0);
    SSF_ASSERT((_utTrustDers[1] == &_utTrustPool[l1]) &&
               (_utTrustDers[2] == &_utTrustPool[l1 + l2]));
    /* The store is one Init() accepts */
    SSFTLSCInit(&_utSession2, &_utSock.transport, &_utTrustStore);
    SSF_ASSERT(_utSession2.trust.count == 3u);
    SSFTLSCDeInit(&_utSession2);

    /* ---- Files that each start with a UTF-8 byte order mark, joined ---- */
    {
        static char bom[8192];
        size_t bomLen = 0;

        _UTPemText(bom, sizeof(bom), &bomLen, "\xEF\xBB\xBF");
        _UTPemAdd(bom, sizeof(bom), &bomLen, "CERTIFICATE", _utClientP256Cert, l1, "\r\n");
        _UTPemText(bom, sizeof(bom), &bomLen, "\xEF\xBB\xBF");
        _UTPemAdd(bom, sizeof(bom), &bomLen, "CERTIFICATE", _utClientEd25519Cert, l2, "\r\n");
        _UTTrust(bom, bomLen, sizeof(_utTrustPool), 4u, SSF_TLSREC_TRUST_OK, 2u, l1 + l2);
    }

    /* ---- Measuring: no pool or arrays; sizes reported ---- */
    used = 0; count = 0;
    SSF_ASSERT(SSFTLSRecTrustFromPEM(pem, len, NULL, 0u, NULL, NULL, 0u, NULL, &used, &count) ==
               SSF_TLSREC_TRUST_OK);
    SSF_ASSERT((used == (l1 + l2 + l3)) && (count == 3u));

    /* ---- Pool exactly full, then one byte short: the third block does not fit ---- */
    _UTTrust(pem, len, l1 + l2 + l3, 4u, SSF_TLSREC_TRUST_OK, 3u, l1 + l2 + l3);
    _UTTrust(pem, len, l1 + l2 + l3 - 1u, 4u, SSF_TLSREC_TRUST_ERR_SIZE, 2u, 0u);
    /* ---- More certificates than maxCount: the failing one's index ---- */
    _UTTrust(pem, len, sizeof(_utTrustPool), 2u, SSF_TLSREC_TRUST_ERR_COUNT, 2u, 0u);
    _UTTrust(pem, len, sizeof(_utTrustPool), 0u, SSF_TLSREC_TRUST_ERR_COUNT, 0u, 0u);
    _UTTrust(pem, len, sizeof(_utTrustPool), 3u, SSF_TLSREC_TRUST_OK, 3u, l1 + l2 + l3);

    /* ---- Any block other than CERTIFICATE rejects the bundle ---- */
    {
        static const char *const labels[] = { "PRIVATE KEY", "TRUSTED CERTIFICATE",
                                              "X509 CERTIFICATE", "CERTIFICATE REQUEST",
                                              "certificate" };
        size_t k;

        for (k = 0; k < (sizeof(labels) / sizeof(labels[0])); k++)
        {
            len = 0;
            _UTPemAdd(pem, sizeof(pem), &len, "CERTIFICATE", _utClientP256Cert, l1, "\n");
            _UTPemAdd(pem, sizeof(pem), &len, labels[k], _utClientEd25519Cert, l2, "\n");
            _UTTrust(pem, len, sizeof(_utTrustPool), 4u, SSF_TLSREC_TRUST_ERR_LABEL, 1u, 0u);
            /* Measuring checks labels too */
            SSF_ASSERT(SSFTLSRecTrustFromPEM(pem, len, NULL, 0u, NULL, NULL, 0u, NULL, &used,
                                             &count) == SSF_TLSREC_TRUST_ERR_LABEL);
            SSF_ASSERT((used == 0u) && (count == 1u));
        }
    }

    /* ---- Malformed PEM: bad Base64, a BEGIN with no END ---- */
    len = 0;
    _UTPemAdd(pem, sizeof(pem), &len, "CERTIFICATE", _utClientP256Cert, l1, "\n");
    _UTPemAdd(pem, sizeof(pem), &len, "CERTIFICATE", _utClientEd25519Cert, l2, "\n");
    p = strstr(&pem[1], "-----BEGIN");
    SSF_ASSERT(p != NULL);
    p[40] = '!';
    _UTTrust(pem, len, sizeof(_utTrustPool), 4u, SSF_TLSREC_TRUST_ERR_PEM, 1u, 0u);
    len = 0;
    _UTPemAdd(pem, sizeof(pem), &len, "CERTIFICATE", _utClientP256Cert, l1, "\n");
    _UTPemText(pem, sizeof(pem), &len, "-----BEGIN CERTIFICATE-----\nMIIB\n");
    _UTTrust(pem, len, sizeof(_utTrustPool), 4u, SSF_TLSREC_TRUST_ERR_PEM, 1u, 0u);

    /* ---- A damaged BEGIN line: its END line left in the text rejects the bundle ---- */
    {
        static const char *const begins[] = { "----BEGIN CERTIFICATE-----\n",
                                              " -----BEGIN CERTIFICATE-----\n",
                                              "-----begin CERTIFICATE-----\n",
                                              "-----BEGINCERTIFICATE-----\n",
                                              "BEGIN CERTIFICATE\n", NULL };
        size_t k;

        for (k = 0; k < (sizeof(begins) / sizeof(begins[0])); k++)
        {
            len = _UTPemDamagedBegin(pem, sizeof(pem), begins[k]);
            _UTTrust(pem, len, sizeof(_utTrustPool), 4u, SSF_TLSREC_TRUST_ERR_PEM, 1u, 0u);
            SSF_ASSERT(SSFTLSRecTrustFromPEM(pem, len, NULL, 0u, NULL, NULL, 0u, NULL, &used,
                                             &count) == SSF_TLSREC_TRUST_ERR_PEM);
            SSF_ASSERT((used == 0u) && (count == 1u));
        }
        /* A stray marker in text before, between or after the blocks */
        {
            static const char *const strays[] = { "-----BEGIN", "-----END", "x------END x" };
            size_t w;

            for (k = 0; k < (sizeof(strays) / sizeof(strays[0])); k++)
            {
                for (w = 0; w < 3u; w++)
                {
                    len = 0;
                    if (w == 0u) { _UTPemText(pem, sizeof(pem), &len, strays[k]); }
                    _UTPemText(pem, sizeof(pem), &len, "\n");
                    _UTPemAdd(pem, sizeof(pem), &len, "CERTIFICATE", _utClientP256Cert, l1, "\n");
                    if (w == 1u) { _UTPemText(pem, sizeof(pem), &len, strays[k]); }
                    _UTPemText(pem, sizeof(pem), &len, "\n");
                    _UTPemAdd(pem, sizeof(pem), &len, "CERTIFICATE", _utClientEd25519Cert, l2,
                              "\n");
                    if (w == 2u) { _UTPemText(pem, sizeof(pem), &len, strays[k]); }
                    _UTTrust(pem, len, sizeof(_utTrustPool), 4u, SSF_TLSREC_TRUST_ERR_PEM,
                             (uint8_t)((w == 2u) ? 2u : w), 0u);
                }
            }
        }
        /* Dashes that are not a marker are text */
        len = 0;
        _UTPemText(pem, sizeof(pem), &len, "---- END ----\n------\n-----BEGINS here\n");
        _UTPemAdd(pem, sizeof(pem), &len, "CERTIFICATE", _utClientP256Cert, l1, "\n");
        _UTTrust(pem, len, sizeof(_utTrustPool), 4u, SSF_TLSREC_TRUST_ERR_PEM, 0u, 0u);
        len = 0;
        _UTPemText(pem, sizeof(pem), &len, "---- END ----\n------\n- ---BEGIN here\n");
        _UTPemAdd(pem, sizeof(pem), &len, "CERTIFICATE", _utClientP256Cert, l1, "\n");
        _UTTrust(pem, len, sizeof(_utTrustPool), 4u, SSF_TLSREC_TRUST_OK, 1u, l1);
    }

    /* ---- A CERTIFICATE that is not one X.509 certificate: trailing byte, other DER ---- */
    memcpy(bad, _utClientP256Cert, l1);
    bad[l1] = 0;
    len = 0;
    _UTPemAdd(pem, sizeof(pem), &len, "CERTIFICATE", bad, sizeof(bad), "\n");
    _UTTrust(pem, len, sizeof(_utTrustPool), 4u, SSF_TLSREC_TRUST_ERR_CERT, 0u, 0u);
    len = 0;
    _UTPemAdd(pem, sizeof(pem), &len, "CERTIFICATE", _utClientP256Cert, l1, "\n");
    _UTPemAdd(pem, sizeof(pem), &len, "CERTIFICATE", junk, sizeof(junk), "\n");
    _UTTrust(pem, len, sizeof(_utTrustPool), 4u, SSF_TLSREC_TRUST_ERR_CERT, 1u, 0u);
    /* Measuring has no DER to parse: it checks the PEM and labels only */
    SSF_ASSERT(SSFTLSRecTrustFromPEM(pem, len, NULL, 0u, NULL, NULL, 0u, NULL, &used, &count) ==
               SSF_TLSREC_TRUST_OK);
    SSF_ASSERT((used == (l1 + sizeof(junk))) && (count == 2u));

    /* ---- No certificate at all: fails closed ---- */
    _UTTrust(pem, 0u, sizeof(_utTrustPool), 4u, SSF_TLSREC_TRUST_ERR_EMPTY, 0u, 0u);
    len = 0;
    _UTPemText(pem, sizeof(pem), &len, "# nothing here\n");
    _UTTrust(pem, len, sizeof(_utTrustPool), 4u, SSF_TLSREC_TRUST_ERR_EMPTY, 0u, 0u);
    SSF_ASSERT(SSFTLSRecTrustFromPEM(pem, len, NULL, 0u, NULL, NULL, 0u, NULL, &used, &count) ==
               SSF_TLSREC_TRUST_ERR_EMPTY);
    SSF_ASSERT((used == 0u) && (count == 0u));

    /* ---- 255 certificates is the most a store holds; 256 is ERR_COUNT, measuring included -- */
    len = 0;
    for (i = 0; i < 256u; i++)
    {
        _UTPemAdd(big, sizeof(big), &len, "CERTIFICATE", _utClientEd25519Cert, l2, "\n");
        /* 255 certificates in the bundle? */
        if (i == 254u)
        {
            /* Yes, the most a store holds */

            SSF_ASSERT(SSFTLSRecTrustFromPEM(big, len, NULL, 0u, NULL, NULL, 0u, NULL, &used,
                                             &count) == SSF_TLSREC_TRUST_OK);
            SSF_ASSERT((count == 255u) && (used == (255u * l2)));
        }
    }
    SSF_ASSERT(SSFTLSRecTrustFromPEM(big, len, NULL, 0u, NULL, NULL, 0u, NULL, &used, &count) ==
               SSF_TLSREC_TRUST_ERR_COUNT);
    SSF_ASSERT((used == 0u) && (count == 255u));

    /* ---- The pool may sit right after or before the PEM text, but not overlap it ---- */
    {
        static char area[4096];
        size_t pemAt;

        len = 0;
        _UTPemAdd(area, sizeof(area), &len, "CERTIFICATE", _utClientP256Cert, l1, "\n");
        SSF_ASSERT((len + l1) < sizeof(area));
        SSF_ASSERT(SSFTLSRecTrustFromPEM(area, len, (uint8_t *)&area[len], sizeof(area) - len,
                                         _utTrustDers, _utTrustLens, 4u, &_utTrustStore, &used,
                                         &count) == SSF_TLSREC_TRUST_OK);
        SSF_ASSERT(memcmp(_utTrustDers[0], _utClientP256Cert, l1) == 0);
        pemAt = (sizeof(area) - len);                                /* PEM at the end */
        len = 0;
        _UTPemAdd(pem, sizeof(pem), &len, "CERTIFICATE", _utClientP256Cert, l1, "\n");
        memmove(&area[pemAt], pem, len);
        SSF_ASSERT(SSFTLSRecTrustFromPEM(&area[pemAt], len, (uint8_t *)area, pemAt, _utTrustDers,
                                         _utTrustLens, 4u, &_utTrustStore, &used, &count) ==
                   SSF_TLSREC_TRUST_OK);
        SSF_ASSERT(memcmp(_utTrustDers[0], _utClientP256Cert, l1) == 0);
        /* Overlapping: in place, pool starting inside the text, pool ending inside it */
        SSF_ASSERT_TEST(SSFTLSRecTrustFromPEM(&area[pemAt], len, (uint8_t *)&area[pemAt], len,
                                              _utTrustDers, _utTrustLens, 4u, &_utTrustStore,
                                              &used, &count));
        SSF_ASSERT_TEST(SSFTLSRecTrustFromPEM(&area[pemAt], len, (uint8_t *)&area[pemAt + 1u],
                                              len - 1u, _utTrustDers, _utTrustLens, 4u,
                                              &_utTrustStore, &used, &count));
        SSF_ASSERT_TEST(SSFTLSRecTrustFromPEM(&area[pemAt], len, (uint8_t *)&area[pemAt - 8u],
                                              9u, _utTrustDers, _utTrustLens, 4u,
                                              &_utTrustStore, &used, &count));
    }

    /* ---- Programming errors ---- */
    SSF_ASSERT_TEST(SSFTLSRecTrustFromPEM(NULL, 0u, NULL, 0u, NULL, NULL, 0u, NULL, &used,
                                          &count));
    SSF_ASSERT_TEST(SSFTLSRecTrustFromPEM(pem, len, NULL, 0u, NULL, NULL, 0u, NULL, NULL, &count));
    SSF_ASSERT_TEST(SSFTLSRecTrustFromPEM(pem, len, NULL, 0u, NULL, NULL, 0u, NULL, &used, NULL));
    SSF_ASSERT_TEST(SSFTLSRecTrustFromPEM(pem, len, _utTrustPool, sizeof(_utTrustPool), NULL,
                                          _utTrustLens, 4u, &_utTrustStore, &used, &count));
    SSF_ASSERT_TEST(SSFTLSRecTrustFromPEM(pem, len, _utTrustPool, sizeof(_utTrustPool),
                                          _utTrustDers, NULL, 4u, &_utTrustStore, &used, &count));
    SSF_ASSERT_TEST(SSFTLSRecTrustFromPEM(pem, len, _utTrustPool, sizeof(_utTrustPool),
                                          _utTrustDers, _utTrustLens, 4u, NULL, &used, &count));
}

/* --------------------------------------------------------------------------------------------- */
/* Item 6 on the wire: a ClientHello to a literal IP address carries no server_name.            */
/* --------------------------------------------------------------------------------------------- */
static void _SSFTLSCUTNoSniForIP(SSFTLSCUTFd_t l, uint16_t port)
{
    SSFNetTransport_t *t = &_utSession.transport;
    static uint8_t chRec[SSF_TLS_RECORD_HEADER_SIZE + SSF_TLSC_CH_SIZE];
    SSFTLSCUTClientHello_t ch;
    SSFTLSCUTFd_t peer = SSF_TLSC_UT_INVALID;
    size_t n;

    SSF_ASSERT(t->open(t, "127.0.0.1", sizeof("127.0.0.1"), port));
    (void)_SSFTLSCUTPollUntilClientHello(l, &peer);
    SSF_ASSERT(peer != SSF_TLSC_UT_INVALID);
    n = _SSFTLSCUTRecvRecord(peer, chRec, sizeof(chRec));
    _SSFTLSCUTParseClientHello(chRec, n, &ch);
    SSF_ASSERT(_SSFTLSCUTFindExt(&ch, SSF_TLS_EXT_SERVER_NAME) < 0);
    SSF_ASSERT(_SSFTLSCUTFindExt(&ch, SSF_TLS_EXT_ALPN) < 0);        /* None set: not offered */
    SSF_ASSERT(_SSFTLSCUTFindExt(&ch, SSF_TLS_EXT_KEY_SHARE) >= 0);   /* Otherwise intact */
    t->close(t);
    (void)SSF_TLSC_UT_CLOSE(peer);
}

#define _UT_GET16(b) ((uint16_t)(((uint16_t)(b)[0] << 8) | (b)[1]))

typedef struct
{
    uint8_t count;
    uint16_t group[4];
    const uint8_t *kx[4];
    uint16_t kxLen[4];
} SSFTLSCUTShares_t;

/* --------------------------------------------------------------------------------------------- */
/* Splits a parsed ClientHello's key_share extension into its entries.                           */
/* --------------------------------------------------------------------------------------------- */
static void _UTPqShares(const SSFTLSCUTClientHello_t *ch, SSFTLSCUTShares_t *out)
{
    int ks;
    const uint8_t *d;
    size_t p;

    SSF_REQUIRE(ch != NULL);
    SSF_REQUIRE(out != NULL);

    memset(out, 0, sizeof(*out));
    ks = _SSFTLSCUTFindExt(ch, SSF_TLS_EXT_KEY_SHARE);
    SSF_ASSERT(ks >= 0);
    d = ch->extData[ks];
    SSF_ASSERT((2u + _UT_GET16(d)) == ch->extLen[ks]);
    for (p = 2u; p < ch->extLen[ks]; out->count++)
    {
        SSF_ASSERT(out->count < 4u);
        out->group[out->count] = _UT_GET16(&d[p]);
        out->kxLen[out->count] = _UT_GET16(&d[p + 2u]);
        out->kx[out->count] = &d[p + 4u];
        p += (4u + out->kxLen[out->count]);
    }
    SSF_ASSERT(p == ch->extLen[ks]);
}

/* Hybrid groups (RFC 10024) in supported_groups order after the share's group, with sizes */
typedef struct
{
    uint16_t group;
    uint8_t option;              /* SSF_TLSC_CONFIG_GROUP_*: 0, 1 or 2 */
    uint16_t chLen;              /* Client key_exchange: ek || X25519, else point || ek */
    uint16_t shLen;              /* Server key_exchange: c || X25519, else point || c */
    uint8_t ecSize;              /* ECDH private key; 0 for X25519MLKEM768, ML-KEM first */
    SSFMLKEMParam_t kem;
    uint16_t ekSize;
} SSFTLSCUTHybrid_t;

static const SSFTLSCUTHybrid_t _utHybrids[3] = {
    { SSF_TLS_GROUP_X25519MLKEM768, SSF_TLSC_CONFIG_GROUP_X25519MLKEM768, 1216u, 1120u, 0u,
      SSF_MLKEM_PARAM_768, SSF_MLKEM_768_EK_SIZE },
    { SSF_TLS_GROUP_SECP256R1MLKEM768, SSF_TLSC_CONFIG_GROUP_SECP256R1MLKEM768, 1249u, 1153u,
      32u, SSF_MLKEM_PARAM_768, SSF_MLKEM_768_EK_SIZE },
    { SSF_TLS_GROUP_SECP384R1MLKEM1024, SSF_TLSC_CONFIG_GROUP_SECP384R1MLKEM1024, 1665u, 1665u,
      48u, SSF_MLKEM_PARAM_1024, SSF_MLKEM_1024_EK_SIZE } };

#define SSF_TLSC_UT_SHRG(body, len, isHrr, hrrGroup, want) do { \
    SSFTLSCUTShOut_t _o; \
    SSF_ASSERT(!_UTShG((body), (len), (isHrr), (hrrGroup), &_o)); \
    SSF_ASSERT(_o.alert == (want)); } while (0)

#if _UT_TLSC_HYBRIDS
/* --------------------------------------------------------------------------------------------- */
/* Writes h's client key_exchange from its ECDH key (X25519 for X25519MLKEM768) and seed.       */
/* --------------------------------------------------------------------------------------------- */
static void _UTHyClientShare(const SSFTLSCUTHybrid_t *h, const uint8_t *ecPriv,
                             const uint8_t *seed, uint8_t *out)
{
    static uint8_t dk[SSF_MLKEM_1024_DK_SIZE];

    SSF_REQUIRE(h != NULL);
    SSF_REQUIRE(ecPriv != NULL);
    SSF_REQUIRE(seed != NULL);
    SSF_REQUIRE(out != NULL);

    /* X25519MLKEM768? */
    if (h->ecSize == 0u)
    {
        /* Yes, ek then the X25519 public key (RFC 10024 4.1) */
        SSFMLKEMExpandKey(h->kem, seed, out, h->ekSize, dk, sizeof(dk));
        SSFX25519PubKeyFromPrivKey(ecPriv, &out[h->ekSize]);
    }
    else
    {
        /* No, the uncompressed point then ek */
        SSFECCurve_t curve = (h->ecSize == 32u) ? SSF_EC_CURVE_P256 : SSF_EC_CURVE_P384;
        size_t pl = (2u * h->ecSize) + 1u;
        size_t pubLen = 0;

        SSF_ASSERT(SSFECDSAPubKeyFromPrivKey(curve, ecPriv, h->ecSize, out, pl, &pubLen));
        SSF_ASSERT((pubLen == pl) && (out[0] == 0x04u));
        SSFMLKEMExpandKey(h->kem, seed, &out[pl], h->ekSize, dk, sizeof(dk));
    }
    memset(dk, 0, sizeof(dk));
}
#endif /* _UT_TLSC_HYBRIDS */

/* --------------------------------------------------------------------------------------------- */
/* ClientHello1 per the group options: supported_groups, then the shares and their keys.         */
/* --------------------------------------------------------------------------------------------- */
static void _SSFTLSCUTHybridClientHello(void)
{
    SSFTLSCSession_t *s = &_utSession2;
    SSFNetTransport_t *t = &s->transport;
    static uint8_t want[1665];
    SSFTLSCUTClientHello_t ch;
    SSFTLSCUTShares_t sh;
    uint16_t groups[8];
    uint8_t w = 0;
    uint8_t xPub[32];
    uint8_t first = 0;
    uint8_t i;
    uint16_t k;
    int gi;

    SSFTLSCInit(s, &_utFake, NULL);
    SSFTLSCSetUnauthenticated(s, true);
    _utFakeInLen = 0;
    _utFakeInPos = 0;
    _utFakeOutLen = 0;
    SSF_ASSERT(t->open(t, "server", sizeof("server"), 443u));
    for (k = 0; (k < 20u) && (_utFakeOutLen == 0u); k++) (void)t->pollOpen(t);
    SSF_ASSERT(_utFakeOutLen > 0u);
    _SSFTLSCUTParseClientHello(_utFakeOut, _UTOutRecordLen(0u), &ch);
    SSF_ASSERT(sizeof(s->ephemeralPrivKey) == SSF_TLSC_EPH_SIZE);

    /* ---- supported_groups: the share's hybrid, the other hybrids, then the classical ---- */
    for (i = 0; i < 3u; i++) { if (_utHybrids[i].option == 2u) groups[w++] = _utHybrids[i].group; }
    for (i = 0; i < 3u; i++) { if (_utHybrids[i].option == 1u) groups[w++] = _utHybrids[i].group; }
    groups[w++] = SSF_TLS_GROUP_X25519;
#if SSF_EC_CONFIG_ENABLE_P256 == 1
    groups[w++] = SSF_TLS_GROUP_SECP256R1;
#endif
#if SSF_EC_CONFIG_ENABLE_P384 == 1
    groups[w++] = SSF_TLS_GROUP_SECP384R1;
#endif
    gi = _SSFTLSCUTFindExt(&ch, SSF_TLS_EXT_SUPPORTED_GROUPS);
    SSF_ASSERT(gi >= 0);
    SSF_ASSERT((ch.extLen[gi] == (2u + (2u * w))) && (_UT_GET16(ch.extData[gi]) == (2u * w)));
    for (i = 0; i < w; i++) SSF_ASSERT(_UT_GET16(&ch.extData[gi][2u + (2u * i)]) == groups[i]);

    /* ---- The hybrid share first: its own ECDH key at [80], the seed after it ---- */
    _UTPqShares(&ch, &sh);
#if _UT_TLSC_HYBRIDS
    for (i = 0; i < 3u; i++)
    {
        const SSFTLSCUTHybrid_t *h = &_utHybrids[i];

        if (h->option != 2u) continue;
        SSF_ASSERT((sh.group[0] == h->group) && (sh.kxLen[0] == h->chLen) &&
                   (SSF_TLSC_PQ_SHARE_LEN == h->chLen));
        SSF_ASSERT(SSF_TLSC_PQ_SEED_AT == (80u + h->ecSize));
        SSF_ASSERT(!_UTZero(&s->ephemeralPrivKey[SSF_TLSC_PQ_SEED_AT], SSF_MLKEM_SEED_SIZE));
        _UTHyClientShare(h, ((h->ecSize == 0u) ? s->ephemeralPrivKey : &s->ephemeralPrivKey[80]),
                         &s->ephemeralPrivKey[SSF_TLSC_PQ_SEED_AT], want);
        SSF_ASSERT(memcmp(sh.kx[0], want, h->chLen) == 0);
        /* Not the secp384r1 share's key (U36) */
        SSF_ASSERT((h->ecSize == 0u) ||
                   (memcmp(&s->ephemeralPrivKey[80], &s->ephemeralPrivKey[32], h->ecSize) != 0));
        first = 1u;
    }
#endif
    SSF_ASSERT((first == 1u) == (_UT_TLSC_SHARE_GROUP != 0u));
#if _UT_TLSC_PQ_ONLY
    /* ---- Only the hybrid share: the classical groups are reached through an HRR ---- */
    SSF_ASSERT(sh.count == 1u);
#else
    /* ---- Then X25519 (X25519MLKEM768's key, RFC 9954 3.2) and, when built, secp384r1 ---- */
    SSFX25519PubKeyFromPrivKey(s->ephemeralPrivKey, xPub);
    SSF_ASSERT((sh.group[first] == SSF_TLS_GROUP_X25519) && (sh.kxLen[first] == 32u) &&
               (memcmp(sh.kx[first], xPub, sizeof(xPub)) == 0));
    SSF_ASSERT(sh.count == (first + ((SSF_EC_CONFIG_ENABLE_P384 == 1) ? 2u : 1u)));
#if SSF_EC_CONFIG_ENABLE_P384 == 1
    {
        size_t pubLen = 0;

        SSF_ASSERT((sh.group[first + 1u] == SSF_TLS_GROUP_SECP384R1) &&
                   (sh.kxLen[first + 1u] == 97u));
        SSF_ASSERT(SSFECDSAPubKeyFromPrivKey(SSF_EC_CURVE_P384, &s->ephemeralPrivKey[32], 48u,
                                             want, 97u, &pubLen) && (pubLen == 97u));
        SSF_ASSERT(memcmp(sh.kx[first + 1u], want, 97u) == 0);
    }
#endif
#endif
    (void)xPub;
    t->close(t);
    SSFTLSCDeInit(s);
    SSF_ASSERT(_UTZero(s->ephemeralPrivKey, sizeof(s->ephemeralPrivKey)));
}

/* --------------------------------------------------------------------------------------------- */
/* Hybrid ServerHello and HRR key shares per the group options (RFC 10024 4.2, RFC 8446 4.2.8).  */
/* --------------------------------------------------------------------------------------------- */
static void _SSFTLSCUTHybridServerHello(void)
{
    static const uint8_t v13[] = { 0x03, 0x04 };
    static uint8_t ext[1800];
    static uint8_t sh[1900];
    static SSFTLSCUTShOut_t o;
    SSFTLSCSession_t *s = &_utSession2;
    size_t e;
    size_t n;
    uint8_t i;

    SSFTLSCInit(s, &_utSock.transport, NULL);
    for (i = 0; i < 3u; i++)
    {
        const SSFTLSCUTHybrid_t *h = &_utHybrids[i];
        const uint16_t g = h->group;
        const uint16_t len = h->shLen;
        uint16_t hrrGroup = 0;
        uint8_t empty[4];

        /* Its share in ClientHello1? */
        if (h->option == 2u)
        {
            /* Yes, the exact length accepted and kept whole */
            e = _UTShExts(ext, g, len, len);
            n = _UTShRaw(sh, 32u, 0x22, SSF_TLS_CS_AES_128_GCM_SHA256, 0u, true, ext, e);
            SSF_ASSERT((_UTSh(sh, n, false, false, &o)) && (o.alert == 0u));
            SSF_ASSERT((o.group == g) && (o.pubLen == len) && (o.pub[1] == 0x09u) &&
                       (o.pub[len - 1u] == 0x09u));
            /* An HRR may not select it, its share already sent */
            e = _UTShExts(ext, g, 0u, 0u);
            n = _UTShRaw(sh, 32u, 0x22, SSF_TLS_CS_AES_128_GCM_SHA256, 0u, true, ext, e);
            SSF_TLSC_UT_SHR(sh, n, true, false, SSF_TLS_ALERT_ILLEGAL_PARAMETER);
#if SSF_EC_CONFIG_ENABLE_P256 == 1
            /* After an HRR to secp256r1 its share is gone from ClientHello2 */
            e = _UTShExts(ext, g, len, len);
            n = _UTShRaw(sh, 32u, 0x22, SSF_TLS_CS_AES_128_GCM_SHA256, 0u, true, ext, e);
            SSF_TLSC_UT_SHR(sh, n, false, true, SSF_TLS_ALERT_ILLEGAL_PARAMETER);
#endif
        }
        else if (h->option == 1u)
        {
            /* No, listed: a ServerHello for it refused, an HRR to it accepted */
            e = _UTShExts(ext, g, len, len);
            n = _UTShRaw(sh, 32u, 0x22, SSF_TLS_CS_AES_128_GCM_SHA256, 0u, true, ext, e);
            SSF_TLSC_UT_SHR(sh, n, false, false, SSF_TLS_ALERT_ILLEGAL_PARAMETER);
            e = _UTShExts(ext, g, 0u, 0u);
            n = _UTShRaw(sh, 32u, 0x22, SSF_TLS_CS_AES_128_GCM_SHA256, 0u, true, ext, e);
            SSF_ASSERT((_UTSh(sh, n, true, false, &o)) && (o.group == g));
            /* After that HRR, the exact length accepted */
            hrrGroup = g;
            e = _UTShExts(ext, g, len, len);
            n = _UTShRaw(sh, 32u, 0x22, SSF_TLS_CS_AES_128_GCM_SHA256, 0u, true, ext, e);
            SSF_ASSERT((_UTShG(sh, n, false, hrrGroup, &o)) && (o.alert == 0u));
            SSF_ASSERT((o.group == g) && (o.pubLen == len));
        }
        else
        {
            /* No, not offered: refused either way */
            e = _UTShExts(ext, g, len, len);
            n = _UTShRaw(sh, 32u, 0x22, SSF_TLS_CS_AES_128_GCM_SHA256, 0u, true, ext, e);
            SSF_TLSC_UT_SHR(sh, n, false, false, SSF_TLS_ALERT_ILLEGAL_PARAMETER);
            e = _UTShExts(ext, g, 0u, 0u);
            n = _UTShRaw(sh, 32u, 0x22, SSF_TLS_CS_AES_128_GCM_SHA256, 0u, true, ext, e);
            SSF_TLSC_UT_SHR(sh, n, true, false, SSF_TLS_ALERT_ILLEGAL_PARAMETER);
            continue;
        }

        /* ---- One short, one long and empty: illegal_parameter (RFC 10024 4.2) ---- */
        e = _UTShExts(ext, g, (uint16_t)(len - 1u), (uint16_t)(len - 1u));
        n = _UTShRaw(sh, 32u, 0x22, SSF_TLS_CS_AES_128_GCM_SHA256, 0u, true, ext, e);
        SSF_TLSC_UT_SHRG(sh, n, false, hrrGroup, SSF_TLS_ALERT_ILLEGAL_PARAMETER);
        e = _UTShExts(ext, g, (uint16_t)(len + 1u), (uint16_t)(len + 1u));
        n = _UTShRaw(sh, 32u, 0x22, SSF_TLS_CS_AES_128_GCM_SHA256, 0u, true, ext, e);
        SSF_TLSC_UT_SHRG(sh, n, false, hrrGroup, SSF_TLS_ALERT_ILLEGAL_PARAMETER);
        empty[0] = (uint8_t)(g >> 8); empty[1] = (uint8_t)g; empty[2] = 0u; empty[3] = 0u;
        e = 0;
        _UTExt(ext, &e, SSF_TLS_EXT_SUPPORTED_VERSIONS, v13, sizeof(v13));
        _UTExt(ext, &e, SSF_TLS_EXT_KEY_SHARE, empty, sizeof(empty));
        n = _UTShRaw(sh, 32u, 0x22, SSF_TLS_CS_AES_128_GCM_SHA256, 0u, true, ext, e);
        SSF_TLSC_UT_SHRG(sh, n, false, hrrGroup, SSF_TLS_ALERT_ILLEGAL_PARAMETER);
        /* The length field disagreeing with the extension: decode_error */
        e = _UTShExts(ext, g, len, (uint16_t)(len - 1u));
        n = _UTShRaw(sh, 32u, 0x22, SSF_TLS_CS_AES_128_GCM_SHA256, 0u, true, ext, e);
        SSF_TLSC_UT_SHRG(sh, n, false, hrrGroup, SSF_TLS_ALERT_DECODE_ERROR);
    }

#if _UT_TLSC_PQ_ONLY
    /* ---- Hybrid share only: a classical ServerHello is refused, an HRR to one accepted ---- */
    e = _UTShExts(ext, SSF_TLS_GROUP_X25519, 32u, 32u);
    n = _UTShRaw(sh, 32u, 0x22, SSF_TLS_CS_AES_128_GCM_SHA256, 0u, true, ext, e);
    SSF_TLSC_UT_SHR(sh, n, false, false, SSF_TLS_ALERT_ILLEGAL_PARAMETER);
    e = _UTShExts(ext, SSF_TLS_GROUP_X25519, 0u, 0u);
    n = _UTShRaw(sh, 32u, 0x22, SSF_TLS_CS_AES_128_GCM_SHA256, 0u, true, ext, e);
    SSF_ASSERT((_UTSh(sh, n, true, false, &o)) && (o.group == SSF_TLS_GROUP_X25519));
#if SSF_EC_CONFIG_ENABLE_P384 == 1
    e = _UTShExts(ext, SSF_TLS_GROUP_SECP384R1, 97u, 97u);
    n = _UTShRaw(sh, 32u, 0x22, SSF_TLS_CS_AES_256_GCM_SHA384, 0u, true, ext, e);
    SSF_TLSC_UT_SHR(sh, n, false, false, SSF_TLS_ALERT_ILLEGAL_PARAMETER);
    e = _UTShExts(ext, SSF_TLS_GROUP_SECP384R1, 0u, 0u);
    n = _UTShRaw(sh, 32u, 0x22, SSF_TLS_CS_AES_256_GCM_SHA384, 0u, true, ext, e);
    SSF_ASSERT((_UTSh(sh, n, true, false, &o)) && (o.group == SSF_TLS_GROUP_SECP384R1));
#endif
#endif
    SSFTLSCDeInit(s);
}

/* --------------------------------------------------------------------------------------------- */
/* Writes a plaintext ServerHello record for ch1 selecting group with share; returns its size.   */
/* --------------------------------------------------------------------------------------------- */
static size_t _UTHyShRecord(uint8_t *rec, const SSFTLSCUTClientHello_t *ch1, uint16_t suite,
                            uint16_t group, const uint8_t *share, size_t shareLen)
{
    size_t p = 9u;
    size_t ext;

    SSF_REQUIRE(rec != NULL);
    SSF_REQUIRE(ch1 != NULL);
    SSF_REQUIRE(share != NULL);

    rec[p++] = 0x03; rec[p++] = 0x03;
    memset(&rec[p], 0x5a, 32u); p += 32u;
    rec[p++] = ch1->sidLen; memcpy(&rec[p], ch1->sid, ch1->sidLen); p += ch1->sidLen;
    rec[p++] = (uint8_t)(suite >> 8); rec[p++] = (uint8_t)suite; rec[p++] = 0x00;
    ext = p; p += 2u;
    rec[p++] = 0x00; rec[p++] = 0x2b; rec[p++] = 0x00; rec[p++] = 0x02;   /* supported_versions */
    rec[p++] = 0x03; rec[p++] = 0x04;
    rec[p++] = 0x00; rec[p++] = 0x33;                                     /* key_share */
    rec[p++] = (uint8_t)((4u + shareLen) >> 8); rec[p++] = (uint8_t)(4u + shareLen);
    rec[p++] = (uint8_t)(group >> 8); rec[p++] = (uint8_t)group;
    rec[p++] = (uint8_t)(shareLen >> 8); rec[p++] = (uint8_t)shareLen;
    memcpy(&rec[p], share, shareLen); p += shareLen;
    rec[ext] = (uint8_t)((p - ext - 2u) >> 8); rec[ext + 1u] = (uint8_t)(p - ext - 2u);
    rec[0] = SSF_TLS_CT_HANDSHAKE; rec[1] = 0x03; rec[2] = 0x03;
    rec[3] = (uint8_t)((p - 5u) >> 8); rec[4] = (uint8_t)(p - 5u);
    rec[5] = SSF_TLS_HS_SERVER_HELLO;
    rec[6] = 0x00; rec[7] = (uint8_t)((p - 9u) >> 8); rec[8] = (uint8_t)(p - 9u);
    return p;
}

/* --------------------------------------------------------------------------------------------- */
/* Makes the server's share for the client's key kx in group; returns the shared secret's size.  */
/* --------------------------------------------------------------------------------------------- */
static size_t _UTServerShare(uint16_t group, const uint8_t *kx, size_t kxLen, uint8_t *share,
                             size_t shareSize, size_t *shareLenOut, uint8_t secret[80])
{
    uint8_t priv[48];
    size_t secretLen = 32u;
#if _UT_TLSC_HYBRIDS
    uint8_t i;
#endif

    SSF_REQUIRE(kx != NULL);
    SSF_REQUIRE(share != NULL);
    SSF_REQUIRE(shareSize >= 1665u);
    SSF_REQUIRE(shareLenOut != NULL);
    SSF_REQUIRE(secret != NULL);

    if (group == SSF_TLS_GROUP_X25519)
    {
        SSF_ASSERT(kxLen == 32u);
        SSF_ASSERT(SSFX25519KeyGen(priv, share));
        SSF_ASSERT(SSFX25519ComputeSecret(priv, kx, secret));
        *shareLenOut = 32u;
        return secretLen;
    }
#if _UT_TLSC_HYBRIDS
    for (i = 0; i < 3u; i++)
    {
        const SSFTLSCUTHybrid_t *h = &_utHybrids[i];
        SSFECCurve_t curve = (h->ecSize == 32u) ? SSF_EC_CURVE_P256 : SSF_EC_CURVE_P384;
        size_t pl = (2u * h->ecSize) + 1u;
        size_t n;

        if (h->group != group) continue;
        SSF_ASSERT(kxLen == h->chLen);
        *shareLenOut = h->shLen;
        /* X25519MLKEM768: c || X25519, secret K || X25519 (RFC 10024 4.2, 4.3)? */
        if (h->ecSize == 0u)
        {
            /* Yes */
            SSF_ASSERT(SSFMLKEMEncaps(h->kem, kx, h->ekSize, share, h->shLen - 32u, secret));
            SSF_ASSERT(SSFX25519KeyGen(priv, &share[h->shLen - 32u]));
            SSF_ASSERT(SSFX25519ComputeSecret(priv, &kx[h->ekSize], &secret[32]));
            return 64u;
        }
        /* No, the point and its secret first */
        SSF_ASSERT(SSFECDSAKeyGen(curve, priv, sizeof(priv), share, pl, &n));
        SSF_ASSERT(SSFECDHComputeSecret(curve, priv, h->ecSize, kx, pl, secret, 48u, &secretLen));
        SSF_ASSERT(SSFMLKEMEncaps(h->kem, &kx[pl], h->ekSize, &share[pl], h->shLen - pl,
                                  &secret[secretLen]));
        return secretLen + 32u;
    }
#endif
    SSF_ASSERT(group == SSF_TLS_GROUP_SECP384R1);
    SSF_ASSERT(SSFECDSAKeyGen(SSF_EC_CURVE_P384, priv, sizeof(priv), share, 97u, shareLenOut));
    SSF_ASSERT(SSFECDHComputeSecret(SSF_EC_CURVE_P384, priv, 48u, kx, kxLen, secret, 48u,
                                    &secretLen));
    return secretLen;
}

/* --------------------------------------------------------------------------------------------- */
/* Opens s on the fake, copies ClientHello1 to ch1Rec, answers it with an HRR that has only a    */
/* cookie, and polls. Returns the offset in _utFakeOut of what the client sent next.             */
/* --------------------------------------------------------------------------------------------- */
static size_t _UTCookieOnly(SSFTLSCSession_t *s, uint8_t *ch1Rec, size_t ch1RecSize,
                            SSFTLSCUTClientHello_t *ch1, uint16_t suite, size_t cookieLen,
                            uint8_t *hrrRec, size_t hrrRecSize, size_t *hrrRecLenOut)
{
    SSFNetTransport_t *t = &s->transport;
    size_t off = 0;
    size_t n;
    uint8_t k;

    SSF_REQUIRE(ch1Rec != NULL);
    SSF_REQUIRE(hrrRecLenOut != NULL);

    SSFTLSCInit(s, &_utFake, NULL);
    SSFTLSCSetUnauthenticated(s, true);
    _utFakeInLen = 0;
    _utFakeInPos = 0;
    _utFakeOutLen = 0;
    SSF_ASSERT(t->open(t, "server", sizeof("server"), 443u));
    for (k = 0; (k < 20u) && (_utFakeOutLen == 0u); k++) (void)t->pollOpen(t);
    n = _UTOutRecordLen(0u);
    SSF_ASSERT(n <= ch1RecSize);
    memcpy(ch1Rec, _utFakeOut, n);
    _SSFTLSCUTParseClientHello(ch1Rec, n, ch1);
    /* cookieLen from SIZE_MAX / 2 up: that much over what fills the ClientHello buffer */
    if (cookieLen >= (SIZE_MAX / 2u))
    { cookieLen = (SSF_TLSC_CH_SIZE - (n - 5u) - 6u) + (cookieLen - (SIZE_MAX / 2u)); }
    *hrrRecLenOut = _SSFTLSCUTBuildHrrGroup(hrrRec, hrrRecSize, ch1, suite, cookieLen, 0u);
    _UTQueueRecord(hrrRec, *hrrRecLenOut);
    for (k = 0; k < 20u; k++) (void)t->pollOpen(t);
    (void)_UTR8NextOut(&off);                                     /* ClientHello1 */
    n = _UTR8NextOut(&off);
    SSF_ASSERT(off == _utFakeOutLen);
    return n;
}

/* --------------------------------------------------------------------------------------------- */
/* An HRR with only a cookie: ClientHello2 is ClientHello1 with the cookie added, on the same    */
/* keys (RFC 9846 4.2.2, 4.2.4).                                                                 */
/* --------------------------------------------------------------------------------------------- */
static void _SSFTLSCUTCookieOnlyHrr(void)
{
    static const uint16_t suites[] = { SSF_TLS_CS_AES_128_GCM_SHA256,
                                       SSF_TLS_CS_AES_256_GCM_SHA384 };
    SSFTLSCSession_t *s = &_utSession2;
    SSFNetTransport_t *t = &s->transport;
    static uint8_t ch1Rec[SSF_TLS_RECORD_HEADER_SIZE + SSF_TLSC_CH_SIZE];
    static uint8_t ch2Rec[SSF_TLS_RECORD_HEADER_SIZE + SSF_TLSC_CH_SIZE];
    static uint8_t hrrRec[SSF_TLSC_CH_SIZE + 256u];
    static uint8_t shRec[1800];
    static uint8_t share[1665];
    SSFTLSCUTClientHello_t ch1;
    SSFTLSCUTClientHello_t ch2;
    SSFTLSCUTShares_t sh;
    size_t hrrLen;
    size_t at;
    size_t n;
    size_t n1;
    size_t shareLen;
    uint8_t secret[80];
    uint8_t g;
    uint8_t m;
    uint8_t k;

    /* ---- Each group with a share in ClientHello1, with a SHA-256 and a SHA-384 suite ---- */
    for (g = 0; g < 4u; g++)
    {
        for (m = 0; m < 2u; m++)
        {
            const SSFHMACHash_t hash = (m == 0u) ? SSF_HMAC_HASH_SHA256 : SSF_HMAC_HASH_SHA384;
            const uint16_t hLen = (m == 0u) ? 32u : 48u;
            static const uint8_t zeros[48] = { 0 };
            SSFTLSTranscript_t tr;
            uint8_t synth[4u + 48u];
            uint8_t emptyHash[48];
            uint8_t early[48];
            uint8_t derived[48];
            uint8_t hs[48];
            uint8_t th[48];
            uint8_t traffic[48];
            size_t secretLen;
            int gi;

            at = _UTCookieOnly(s, ch1Rec, sizeof(ch1Rec), &ch1, suites[m], 16u, hrrRec,
                               sizeof(hrrRec), &hrrLen);
            n1 = _UTOutRecordLen(0u);
            n = _UTOutRecordLen(at);
            SSF_ASSERT(n <= sizeof(ch2Rec));
            memcpy(ch2Rec, &_utFakeOut[at], n);
            _SSFTLSCUTParseClientHello(ch2Rec, n, &ch2);

            /* The same up to the extensions, the same extensions, then the cookie, whole */
            SSF_ASSERT(n == (n1 + 4u + 2u + 16u));
            SSF_ASSERT(memcmp(&ch2Rec[9], &ch1Rec[9],
                              (size_t)(ch1.extData[0] - ch1Rec) - (9u + 6u)) == 0);
            SSF_ASSERT(ch2.extCount == (ch1.extCount + 1u));
            SSF_ASSERT(memcmp(ch2.extData[0] - 4, ch1.extData[0] - 4,
                              n1 - ((size_t)(ch1.extData[0] - ch1Rec) - 4u)) == 0);
            SSF_ASSERT((ch2.extType[ch1.extCount] == 44u) &&
                       (ch2.extLen[ch1.extCount] == (2u + 16u)));
            SSF_ASSERT(memcmp(ch2.extData[ch1.extCount], &hrrRec[hrrLen - (2u + 16u)],
                              2u + 16u) == 0);

            _UTPqShares(&ch2, &sh);
            /* No such share in this build? */
            if (g >= sh.count) { t->close(t); SSFTLSCDeInit(s); continue; }

            /* A ServerHello for it: the kept key gives the handshake secret (RFC 8446 7.1) */
            secretLen = _UTServerShare(sh.group[g], sh.kx[g], sh.kxLen[g], share, sizeof(share),
                                       &shareLen, secret);
            n1 = _UTHyShRecord(shRec, &ch1, suites[m], sh.group[g], share, shareLen);
            _UTQueueRecord(shRec, n1);
            for (k = 0; (k < 20u) && (s->hsState != SSF_TLSC_HS_RECV_EE_CERT); k++)
            { (void)t->pollOpen(t); }
            SSF_ASSERT(s->hsState == SSF_TLSC_HS_RECV_EE_CERT);
            SSF_ASSERT(_UTZero(s->ephemeralPrivKey, sizeof(s->ephemeralPrivKey)));
            SSF_ASSERT(SSFHKDFExtract(hash, zeros, hLen, zeros, hLen, early, sizeof(early)));
            memset(&tr, 0, sizeof(tr));
            SSFTLSTranscriptInit(&tr, hash);
            SSFTLSTranscriptHash(&tr, emptyHash, sizeof(emptyHash));
            SSFTLSDeriveSecret(hash, early, hLen, "derived", emptyHash, hLen, derived, hLen);
            SSF_ASSERT(SSFHKDFExtract(hash, derived, hLen, secret, secretLen, hs, sizeof(hs)));
            SSF_ASSERT(memcmp(s->savedHandshakeSecret, hs, hLen) == 0);

            /* message_hash(ClientHello1), HRR, ClientHello2, ServerHello (RFC 8446 4.4.1) */
            SSFTLSTranscriptUpdate(&tr, &ch1Rec[5], _UTOutRecordLen(0u) - 5u);
            synth[0] = 254u; synth[1] = 0; synth[2] = 0; synth[3] = (uint8_t)hLen;
            SSFTLSTranscriptHash(&tr, &synth[4], 48u);
            SSFTLSTranscriptDeInit(&tr);
            SSFTLSTranscriptInit(&tr, hash);
            SSFTLSTranscriptUpdate(&tr, synth, 4u + hLen);
            SSFTLSTranscriptUpdate(&tr, &hrrRec[5], hrrLen - 5u);
            SSFTLSTranscriptUpdate(&tr, &ch2Rec[5], n - 5u);
            SSFTLSTranscriptUpdate(&tr, &shRec[5], n1 - 5u);
            SSFTLSTranscriptHash(&tr, th, sizeof(th));
            SSFTLSTranscriptDeInit(&tr);
            SSFTLSDeriveSecret(hash, hs, hLen, "s hs traffic", th, hLen, traffic, hLen);
            SSF_ASSERT(memcmp(s->serverHsTrafficSecret, traffic, hLen) == 0);
            t->close(t);
            SSFTLSCDeInit(s);
        }
    }

    /* ---- A cookie filling the ClientHello buffer is sent; one byte more, internal_error ---- */
    for (k = 0; k < 2u; k++)
    {
        at = _UTCookieOnly(s, ch1Rec, sizeof(ch1Rec), &ch1, suites[0], (SIZE_MAX / 2u) + k, hrrRec,
                           sizeof(hrrRec), &hrrLen);
        n = _UTOutRecordLen(at);
        if (k == 0u)
        {
            SSF_ASSERT(n == (5u + SSF_TLSC_CH_SIZE));
            _SSFTLSCUTParseClientHello(&_utFakeOut[at], n, &ch2);
            SSF_ASSERT(ch2.extCount == (ch1.extCount + 1u));
        }
        else
        {
            SSF_ASSERT((n == 7u) && (_utFakeOut[at] == SSF_TLS_CT_ALERT) &&
                       (_utFakeOut[at + 6u] == SSF_TLS_ALERT_INTERNAL_ERROR));
            SSF_ASSERT(s->hsState == SSF_TLSC_HS_ERROR);
        }
        t->close(t);
        SSFTLSCDeInit(s);
    }

    /* ---- After it: a second HRR, a changed suite, and a group with no share are refused ---- */
    for (k = 0; k < 3u; k++)
    {
        static const uint8_t alerts[] = { SSF_TLS_ALERT_UNEXPECTED_MSG,
                                          SSF_TLS_ALERT_ILLEGAL_PARAMETER,
                                          SSF_TLS_ALERT_ILLEGAL_PARAMETER };
        size_t off;
        uint8_t i;

        (void)_UTCookieOnly(s, ch1Rec, sizeof(ch1Rec), &ch1, suites[0], 16u, hrrRec,
                            sizeof(hrrRec), &hrrLen);
        off = _utFakeOutLen;
        _UTPqShares(&ch1, &sh);
        if (k == 0u) _UTQueueRecord(hrrRec, hrrLen);
        else
        {
            (void)_UTServerShare(sh.group[0], sh.kx[0], sh.kxLen[0], share, sizeof(share),
                                 &shareLen, secret);
            /* secp256r1 is never in ClientHello1 alone; its share's size is right */
            if (k == 2u) { share[0] = 0x04u; shareLen = 65u; }
            n = _UTHyShRecord(shRec, &ch1, suites[(k == 1u) ? 1u : 0u],
                              (k == 2u) ? (uint16_t)SSF_TLS_GROUP_SECP256R1 : sh.group[0], share,
                              shareLen);
            _UTQueueRecord(shRec, n);
        }
        for (i = 0; i < 20u; i++) (void)t->pollOpen(t);
        SSF_ASSERT(s->hsState == SSF_TLSC_HS_ERROR);
        SSF_ASSERT((_utFakeOutLen == (off + 7u)) && (_utFakeOut[off] == SSF_TLS_CT_ALERT) &&
                   (_utFakeOut[off + 6u] == alerts[k]));
        t->close(t);
        SSFTLSCDeInit(s);
    }
}

#if _UT_TLSC_HYBRIDS
/* --------------------------------------------------------------------------------------------- */
/* An HRR to each listed hybrid: ClientHello2 carries that one share from new keys, and the      */
/* ServerHello after it gives the handshake secret of RFC 10024 4.3's order.                     */
/* --------------------------------------------------------------------------------------------- */
static void _SSFTLSCUTHybridHrr(void)
{
    SSFTLSCSession_t *s = &_utSession2;
    SSFNetTransport_t *t = &s->transport;
    static uint8_t ch1Rec[SSF_TLS_RECORD_HEADER_SIZE + SSF_TLSC_CH_SIZE];
    static uint8_t hrrRec[256];
    static uint8_t want[1665];
    static uint8_t share[1665];
    static uint8_t shRec[1800];
    SSFTLSCUTClientHello_t ch1;
    SSFTLSCUTClientHello_t ch2;
    SSFTLSCUTShares_t sh;
    uint8_t i;

    for (i = 0; i < 3u; i++)
    {
        const SSFTLSCUTHybrid_t *h = &_utHybrids[i];
        uint8_t sPriv[48];
        uint8_t secret[80];
        uint8_t k32[32];
        uint8_t zeros[32];
        uint8_t emptyHash[32];
        uint8_t early[32];
        uint8_t derived[32];
        uint8_t hs[32];
        size_t zLen = 32u;
        size_t off = 0;
        size_t at;
        size_t n;
        uint16_t k;
        int g1;
        int g2;

        if (h->option != 1u) continue;
        SSFTLSCInit(s, &_utFake, NULL);
        SSFTLSCSetUnauthenticated(s, true);
        _utFakeInLen = 0;
        _utFakeInPos = 0;
        _utFakeOutLen = 0;
        SSF_ASSERT(t->open(t, "server", sizeof("server"), 443u));
        for (k = 0; (k < 20u) && (_utFakeOutLen == 0u); k++) (void)t->pollOpen(t);
        n = _UTOutRecordLen(0u);
        SSF_ASSERT(n <= sizeof(ch1Rec));
        memcpy(ch1Rec, _utFakeOut, n);
        _SSFTLSCUTParseClientHello(ch1Rec, n, &ch1);

        /* ---- HRR to it: ClientHello2 with its one share, the same groups (RFC 8446 4.1.2) */
        n = _SSFTLSCUTBuildHrrGroup(hrrRec, sizeof(hrrRec), &ch1, SSF_TLS_CS_AES_128_GCM_SHA256,
                                    0u, h->group);
        _UTQueueRecord(hrrRec, n);
        for (k = 0; k < 20u; k++) (void)t->pollOpen(t);
        (void)_UTR8NextOut(&off);                                 /* ClientHello1 */
        at = _UTR8NextOut(&off);                                  /* ClientHello2 */
        SSF_ASSERT(off == _utFakeOutLen);
        _SSFTLSCUTParseClientHello(&_utFakeOut[at], _UTOutRecordLen(at), &ch2);
        g1 = _SSFTLSCUTFindExt(&ch1, SSF_TLS_EXT_SUPPORTED_GROUPS);
        g2 = _SSFTLSCUTFindExt(&ch2, SSF_TLS_EXT_SUPPORTED_GROUPS);
        SSF_ASSERT((g1 >= 0) && (g2 >= 0) && (ch1.extLen[g1] == ch2.extLen[g2]));
        SSF_ASSERT(memcmp(ch1.extData[g1], ch2.extData[g2], ch1.extLen[g1]) == 0);
        _UTPqShares(&ch2, &sh);
        SSF_ASSERT((sh.count == 1u) && (sh.group[0] == h->group) && (sh.kxLen[0] == h->chLen));
        /* New keys: the ECDH key at [0], the seed at [48]; ClientHello1's gone */
        SSF_ASSERT(!_UTZero(&s->ephemeralPrivKey[SSF_TLSC_PQ_HRR_SEED_AT], SSF_MLKEM_SEED_SIZE));
        _UTHyClientShare(h, s->ephemeralPrivKey, &s->ephemeralPrivKey[SSF_TLSC_PQ_HRR_SEED_AT],
                         want);
        SSF_ASSERT(memcmp(sh.kx[0], want, h->chLen) == 0);
        SSF_ASSERT(_UTZero(&s->ephemeralPrivKey[SSF_TLSC_PQ_HRR_SEED_AT + SSF_MLKEM_SEED_SIZE],
                           sizeof(s->ephemeralPrivKey) -
                           (SSF_TLSC_PQ_HRR_SEED_AT + SSF_MLKEM_SEED_SIZE)));

        /* ---- The server's share and the shared secret in RFC 10024 4.2 / 4.3's order ---- */
        if (h->ecSize == 0u)
        {
            /* X25519MLKEM768: c || X25519; secret K || X25519 */
            SSF_ASSERT(SSFMLKEMEncaps(h->kem, want, h->ekSize, share, h->shLen - 32u, k32));
            SSF_ASSERT(SSFX25519KeyGen(sPriv, &share[h->shLen - 32u]));
            SSF_ASSERT(SSFX25519ComputeSecret(sPriv, &want[h->ekSize], &secret[32]));
            memcpy(secret, k32, 32u);
        }
        else
        {
            /* ECDHE first: point || c; secret x || K */
            SSFECCurve_t curve = (h->ecSize == 32u) ? SSF_EC_CURVE_P256 : SSF_EC_CURVE_P384;
            size_t pl = (2u * h->ecSize) + 1u;
            size_t pubLen = 0;

            SSF_ASSERT(SSFECDSAKeyGen(curve, sPriv, sizeof(sPriv), share, pl, &pubLen));
            SSF_ASSERT(pubLen == pl);
            SSF_ASSERT(SSFMLKEMEncaps(h->kem, &want[pl], h->ekSize, &share[pl], h->shLen - pl,
                                      k32));
            SSF_ASSERT(SSFECDHComputeSecret(curve, sPriv, h->ecSize, want, pl, secret, 48u,
                                            &zLen));
            SSF_ASSERT(zLen == h->ecSize);
            memcpy(&secret[zLen], k32, 32u);
        }
        n = _UTHyShRecord(shRec, &ch1, SSF_TLS_CS_AES_128_GCM_SHA256, h->group, share, h->shLen);
        _UTQueueRecord(shRec, n);
        for (k = 0; (k < 20u) && (s->hsState != SSF_TLSC_HS_RECV_EE_CERT); k++)
        { (void)t->pollOpen(t); }
        SSF_ASSERT(s->hsState == SSF_TLSC_HS_RECV_EE_CERT);
        SSF_ASSERT(_UTZero(s->ephemeralPrivKey, sizeof(s->ephemeralPrivKey)));
        /* HKDF-Extract(Derive-Secret(early, "derived", ""), secret) (RFC 8446 7.1) */
        memset(zeros, 0, sizeof(zeros));
        SSFSHA256(zeros, 0u, emptyHash, sizeof(emptyHash));
        SSF_ASSERT(SSFHKDFExtract(SSF_HMAC_HASH_SHA256, zeros, sizeof(zeros), zeros,
                                  sizeof(zeros), early, sizeof(early)));
        SSFTLSDeriveSecret(SSF_HMAC_HASH_SHA256, early, sizeof(early), "derived", emptyHash,
                           sizeof(emptyHash), derived, sizeof(derived));
        SSF_ASSERT(SSFHKDFExtract(SSF_HMAC_HASH_SHA256, derived, sizeof(derived), secret,
                                  zLen + 32u, hs, sizeof(hs)));
        SSF_ASSERT(memcmp(s->savedHandshakeSecret, hs, sizeof(hs)) == 0);
        memset(sPriv, 0, sizeof(sPriv));
        t->close(t);
        SSFTLSCDeInit(s);
    }
}
#endif /* _UT_TLSC_HYBRIDS */

#if _UT_TLSC_PQ_ONLY
/* --------------------------------------------------------------------------------------------- */
/* Sends a ServerHello for ch1 with a fresh server key for group; returns the ECDH secret.       */
/* --------------------------------------------------------------------------------------------- */
static size_t _UTPqSendSh(SSFTLSCUTFd_t peer, const SSFTLSCUTClientHello_t *ch1, uint16_t group,
                          const uint8_t *clientPub, size_t clientPubLen, uint8_t *secret)
{
    static uint8_t rec[256];
    uint8_t priv[SSF_ECDSA_MAX_PRIV_KEY_SIZE];
    uint8_t pub[SSF_ECDSA_MAX_PUB_KEY_SIZE];
    size_t pubLen = 32u;
    size_t secretLen = 32u;
    size_t p = 9u;
    size_t ext;

    SSF_REQUIRE(ch1 != NULL);
    SSF_REQUIRE(clientPub != NULL);
    SSF_REQUIRE(secret != NULL);

    /* X25519? */
    if (group == SSF_TLS_GROUP_X25519)
    {
        /* Yes */
        SSF_ASSERT(SSFX25519KeyGen(priv, pub));
        SSF_ASSERT(SSFX25519ComputeSecret(priv, clientPub, secret));
    }
    else
    {
        /* No, secp256r1 or secp384r1 */
        SSFECCurve_t curve = (group == SSF_TLS_GROUP_SECP256R1) ? SSF_EC_CURVE_P256 :
                                                                    SSF_EC_CURVE_P384;

        SSF_ASSERT(SSFECDSAKeyGen(curve, priv, sizeof(priv), pub, sizeof(pub), &pubLen));
        SSF_ASSERT(SSFECDHComputeSecret(curve, priv, SSFECGetCurveParams(curve)->bytes,
                                        clientPub, clientPubLen, secret, 48u, &secretLen));
    }
    rec[p++] = 0x03; rec[p++] = 0x03;
    memset(&rec[p], 0x5a, 32u); p += 32u;
    rec[p++] = ch1->sidLen; memcpy(&rec[p], ch1->sid, ch1->sidLen); p += ch1->sidLen;
    rec[p++] = 0x13; rec[p++] = 0x01; rec[p++] = 0x00;          /* AES-128-GCM, no compression */
    ext = p; p += 2u;
    rec[p++] = 0x00; rec[p++] = 0x2b; rec[p++] = 0x00; rec[p++] = 0x02;   /* supported_versions */
    rec[p++] = 0x03; rec[p++] = 0x04;
    rec[p++] = 0x00; rec[p++] = 0x33;                                     /* key_share */
    rec[p++] = (uint8_t)((4u + pubLen) >> 8); rec[p++] = (uint8_t)(4u + pubLen);
    rec[p++] = (uint8_t)(group >> 8); rec[p++] = (uint8_t)group;
    rec[p++] = (uint8_t)(pubLen >> 8); rec[p++] = (uint8_t)pubLen;
    memcpy(&rec[p], pub, pubLen); p += pubLen;
    rec[ext] = (uint8_t)((p - ext - 2u) >> 8); rec[ext + 1u] = (uint8_t)(p - ext - 2u);
    rec[0] = SSF_TLS_CT_HANDSHAKE; rec[1] = 0x03; rec[2] = 0x03;
    rec[3] = (uint8_t)((p - 5u) >> 8); rec[4] = (uint8_t)(p - 5u);
    rec[5] = SSF_TLS_HS_SERVER_HELLO;
    rec[6] = 0x00; rec[7] = (uint8_t)((p - 9u) >> 8); rec[8] = (uint8_t)(p - 9u);
    SSF_ASSERT(send(peer, (const char *)rec, (int)p, 0) == (int)p);
    memset(priv, 0, sizeof(priv));
    return secretLen;
}

/* --------------------------------------------------------------------------------------------- */
/* Hybrid share only: an HRR to each classical group gets a ClientHello2 with that one share,    */
/* and the ServerHello after it a handshake secret from that share's key.                        */
/* --------------------------------------------------------------------------------------------- */
static void _SSFTLSCUTPqHrr(SSFTLSCUTFd_t l, uint16_t port)
{
    SSFNetTransport_t *t = &_utSession.transport;
    static uint8_t ch1Rec[SSF_TLS_RECORD_HEADER_SIZE + SSF_TLSC_CH_SIZE];
    static uint8_t ch2Rec[SSF_TLS_RECORD_HEADER_SIZE + SSF_TLSC_CH_SIZE];
    static uint8_t hrrRec[256];
    static const uint16_t groups[] = { SSF_TLS_GROUP_X25519, SSF_TLS_GROUP_SECP256R1,
                                       SSF_TLS_GROUP_SECP384R1 };
    static const uint16_t lens[] = { 32u, 65u, 97u };
    SSFTLSCUTClientHello_t ch1;
    SSFTLSCUTClientHello_t ch2;
    SSFTLSCUTShares_t sh;
    SSFTLSCUTFd_t peer;
    uint8_t xPub[32];
    size_t hrrLen;
    size_t n;
    uint8_t i;

    if (!SSF_TLSC_UT_PLAIN_FITS(100u)) return;
    for (i = 0; i < 3u; i++)
    {
        SSFPortTick_t end;

        /* Group in this build? */
        if (((i == 1u) && (SSF_EC_CONFIG_ENABLE_P256 != 1)) ||
            ((i == 2u) && (SSF_EC_CONFIG_ENABLE_P384 != 1)))
        { continue; }
        peer = _SSFTLSCUTRunToClientHello(l, port, ch1Rec, sizeof(ch1Rec), &ch1);
        _UTPqShares(&ch1, &sh);
        SSF_ASSERT((sh.count == 1u) && (sh.group[0] == _UT_TLSC_SHARE_GROUP));
        hrrLen = _SSFTLSCUTBuildHrrGroup(hrrRec, sizeof(hrrRec), &ch1,
                                         SSF_TLS_CS_AES_128_GCM_SHA256, 0u, groups[i]);
        SSF_ASSERT(send(peer, (const char *)hrrRec, (int)hrrLen, 0) == (int)hrrLen);
        end = (SSFPortGetTick64() + SSF_TLSC_UT_WAIT_TICKS);
        n = 0;
        while ((n == 0u) && (SSFPortGetTick64() < end))
        {
            (void)t->pollOpen(t);
            if (_SSFTLSCUTReadable(peer)) n = _SSFTLSCUTRecvRecord(peer, ch2Rec, sizeof(ch2Rec));
        }
        SSF_ASSERT(n > 0u);
        _SSFTLSCUTParseClientHello(ch2Rec, n, &ch2);
        _UTPqShares(&ch2, &sh);
        SSF_ASSERT((sh.count == 1u) && (sh.group[0] == groups[i]) && (sh.kxLen[0] == lens[i]));
        /* X25519? */
        if (i == 0u)
        {
            /* Yes, its key replaced ClientHello1's at [0] */
            SSFX25519PubKeyFromPrivKey(_utSession.ephemeralPrivKey, xPub);
            SSF_ASSERT(memcmp(sh.kx[0], xPub, sizeof(xPub)) == 0);
        }
        /* The seed is no longer needed once ClientHello2 is built */
        SSF_ASSERT(_UTZero(&_utSession.ephemeralPrivKey[SSF_TLSC_PQ_SEED_AT],
                           SSF_MLKEM_SEED_SIZE));

        /* ServerHello: HKDF-Extract(Derive-Secret(early, "derived", ""), ECDH) (RFC 8446 7.1) */
        {
            uint8_t zeros[32];
            uint8_t emptyHash[32];
            uint8_t early[32];
            uint8_t derived[32];
            uint8_t ecdh[48];
            uint8_t want[32];
            size_t ecdhLen;

            ecdhLen = _UTPqSendSh(peer, &ch1, groups[i], sh.kx[0], sh.kxLen[0], ecdh);
            end = (SSFPortGetTick64() + SSF_TLSC_UT_WAIT_TICKS);
            while ((_utSession.hsState != SSF_TLSC_HS_RECV_EE_CERT) &&
                   (SSFPortGetTick64() < end))
            { (void)t->pollOpen(t); }
            SSF_ASSERT(_utSession.hsState == SSF_TLSC_HS_RECV_EE_CERT);
            memset(zeros, 0, sizeof(zeros));
            SSFSHA256(zeros, 0u, emptyHash, sizeof(emptyHash));
            SSF_ASSERT(SSFHKDFExtract(SSF_HMAC_HASH_SHA256, zeros, sizeof(zeros), zeros,
                                      sizeof(zeros), early, sizeof(early)));
            SSFTLSDeriveSecret(SSF_HMAC_HASH_SHA256, early, sizeof(early), "derived", emptyHash,
                               sizeof(emptyHash), derived, sizeof(derived));
            SSF_ASSERT(SSFHKDFExtract(SSF_HMAC_HASH_SHA256, derived, sizeof(derived), ecdh,
                                      ecdhLen, want, sizeof(want)));
            SSF_ASSERT(memcmp(_utSession.savedHandshakeSecret, want, sizeof(want)) == 0);
        }
        t->close(t);
        (void)SSF_TLSC_UT_CLOSE(peer);
    }
}
#endif /* _UT_TLSC_PQ_ONLY */

#if SSF_TLSC_CONFIG_GROUP_X25519MLKEM768 == 2u
typedef struct
{
    const uint8_t *sh;
    size_t shLen;
    const uint8_t *flight;
    size_t flightLen;
    const uint8_t *fin;
    size_t finLen;
    const uint8_t *cHs;
    const uint8_t *sHs;
    const uint8_t *cAp;
    const uint8_t *sAp;
    uint8_t hashLen;
    uint16_t suite;
} SSFTLSCUTPqTrace_t;

#define SSF_TLSC_UT_PQ_INTACT (0u)
#define SSF_TLSC_UT_PQ_ZERO_X25519 (1u)        /* The server's X25519 part: the zero point */
#define SSF_TLSC_UT_PQ_FLIP_C (2u)             /* One ciphertext bit flipped */

/* --------------------------------------------------------------------------------------------- */
/* Replays an X25519MLKEM768 trace, changed per mode; returns the alert, 0 if it completed.     */
/* --------------------------------------------------------------------------------------------- */
static uint8_t _UTPqReplay(const SSFTLSCUTPqTrace_t *tr, uint8_t mode)
{
    SSFTLSCSession_t *s = &_utSession2;
    SSFNetTransport_t *t = &s->transport;
    static uint8_t shRec[1215];
    SSFNetIOResult_t r = SSF_NET_IO_WANT_READ;
    bool hsChecked = false;
    uint8_t alert;
    size_t off;
    uint16_t k;

    SSF_REQUIRE(tr != NULL);
    SSF_REQUIRE(tr->shLen == sizeof(shRec));

    SSFTLSCInit(s, &_utFake, NULL);
    SSFTLSCSetUnauthenticated(s, true);
    _SSFTLSCInjectClientHelloForTest(_utPqClientHello, sizeof(_utPqClientHello),
                                     _utPqClientX25519);
    _SSFTLSCInjectMlkemSeedForTest(_utPqMlkemSeed);
    _utFakeInLen = 0;
    _utFakeInPos = 0;
    _utFakeOutLen = 0;
    SSF_ASSERT(t->open(t, "server", sizeof("server"), 443u));
    for (k = 0; (k < 20u) && (_utFakeOutLen == 0u); k++) (void)t->pollOpen(t);
    _SSFTLSCInjectClientHelloForTest(NULL, 0u, NULL);
    _SSFTLSCInjectMlkemSeedForTest(NULL);
    SSF_ASSERT(_UTOutRecordLen(0u) == (5u + sizeof(_utPqClientHello)));
    SSF_ASSERT(memcmp(&_utFakeOut[5], _utPqClientHello, sizeof(_utPqClientHello)) == 0);
    SSF_ASSERT(memcmp(&s->ephemeralPrivKey[80], _utPqMlkemSeed, SSF_MLKEM_SEED_SIZE) == 0);

    memcpy(shRec, tr->sh, tr->shLen);
    if (mode == SSF_TLSC_UT_PQ_ZERO_X25519) memset(&shRec[tr->shLen - 32u], 0, 32u);
    if (mode == SSF_TLSC_UT_PQ_FLIP_C) shRec[(tr->shLen - 32u) - 1000u] ^= 0x01u;
    _UTQueueRecord(shRec, tr->shLen);
    _UTQueueRecord(tr->flight, tr->flightLen);
    for (k = 0; (k < 50u) && ((r == SSF_NET_IO_WANT_READ) || (r == SSF_NET_IO_WANT_WRITE)); k++)
    {
        r = t->pollOpen(t);
        if ((!hsChecked) && (s->hsState == SSF_TLSC_HS_RECV_EE_CERT))
        {
            /* Derived and not yet wiped (another K after FLIP_C); the seed and X25519 key gone */
            SSF_ASSERT((memcmp(s->clientHsTrafficSecret, tr->cHs, tr->hashLen) == 0) ==
                       (mode == SSF_TLSC_UT_PQ_INTACT));
            SSF_ASSERT((memcmp(s->serverHsTrafficSecret, tr->sHs, tr->hashLen) == 0) ==
                       (mode == SSF_TLSC_UT_PQ_INTACT));
            SSF_ASSERT(_UTZero(s->ephemeralPrivKey, sizeof(s->ephemeralPrivKey)));
            hsChecked = true;
        }
    }
    alert = s->rec.pendingAlert;
    /* Changed trace? */
    if (mode != SSF_TLSC_UT_PQ_INTACT)
    {
        /* Yes, the handshake failed and wiped its secrets at once */
        SSF_ASSERT(r == SSF_NET_IO_ERROR);
        SSF_ASSERT(hsChecked == (mode == SSF_TLSC_UT_PQ_FLIP_C));    /* Key exchange succeeded */
        _UTSessionWiped(s);
        t->close(t);
        SSFTLSCDeInit(s);
        return alert;
    }
    SSF_ASSERT((hsChecked) && (r == SSF_NET_IO_SUCCESS) && (alert == 0u));
    SSF_ASSERT(SSFTLSCGetHandshakeState(s) == SSF_TLSC_HS_COMPLETE);
    SSF_ASSERT((s->rec.cipherSuite == tr->suite) && (s->rec.hashLen == tr->hashLen));
    SSF_ASSERT(memcmp(s->rec.clientAppTrafficSecret, tr->cAp, tr->hashLen) == 0);
    SSF_ASSERT(memcmp(s->rec.serverAppTrafficSecret, tr->sAp, tr->hashLen) == 0);
    /* The client's Finished record, after the ClientHello and compatibility CCS */
    off = _UTOutRecordLen(0u);
    SSF_ASSERT((_UTOutRecordLen(off) == 6u) && (_utFakeOut[off] == SSF_TLS_CT_CHANGE_CIPHER));
    off += 6u;
    SSF_ASSERT(_UTOutRecordLen(off) == tr->finLen);
    SSF_ASSERT(memcmp(&_utFakeOut[off], tr->fin, tr->finLen) == 0);
    SSF_ASSERT((off + tr->finLen) == _utFakeOutLen);
    t->close(t);
    SSFTLSCDeInit(s);
    return 0;
}

/* --------------------------------------------------------------------------------------------- */
/* X25519MLKEM768 handshakes replayed from generated traces, then the RFC 10024 failures.        */
/* --------------------------------------------------------------------------------------------- */
static void _SSFTLSCUTPqTrace(void)
{
    static const SSFTLSCUTPqTrace_t traces[] = {
        { _utPqAes128ShRecord, sizeof(_utPqAes128ShRecord),
          _utPqAes128FlightRecord, sizeof(_utPqAes128FlightRecord),
          _utPqAes128ClientFinRecord, sizeof(_utPqAes128ClientFinRecord),
          _utPqAes128CHsTraffic, _utPqAes128SHsTraffic, _utPqAes128CApTraffic,
          _utPqAes128SApTraffic, 32u, SSF_TLS_CS_AES_128_GCM_SHA256 },
        { _utPqAes256ShRecord, sizeof(_utPqAes256ShRecord),
          _utPqAes256FlightRecord, sizeof(_utPqAes256FlightRecord),
          _utPqAes256ClientFinRecord, sizeof(_utPqAes256ClientFinRecord),
          _utPqAes256CHsTraffic, _utPqAes256SHsTraffic, _utPqAes256CApTraffic,
          _utPqAes256SApTraffic, 48u, SSF_TLS_CS_AES_256_GCM_SHA384 } };
    uint8_t i;

    for (i = 0; i < 2u; i++)
    {
        /* ---- Intact: the 64-byte secret K || X25519 gives the trace's secrets ---- */
        _utScrubCount = 0;
        _ssftlsrecScrubTestHook = _UTScrubRecord;
        SSF_ASSERT(_UTPqReplay(&traces[i], SSF_TLSC_UT_PQ_INTACT) == 0u);
        _ssftlsrecScrubTestHook = NULL;
        SSF_ASSERT((_UTScrubbed("ephemeralPrivKey")) && (_UTScrubbed("sharedSecret")) &&
                   (_UTScrubbed("handshakeSecret")));
    }
    /* ---- X25519 zero point, an all-zero secret: illegal_parameter (RFC 10024 4.3) ---- */
    SSF_ASSERT(_UTPqReplay(&traces[0], SSF_TLSC_UT_PQ_ZERO_X25519) ==
               SSF_TLS_ALERT_ILLEGAL_PARAMETER);
    /* ---- A changed ciphertext decapsulates to another key: the flight does not decrypt ---- */
    SSF_ASSERT(_UTPqReplay(&traces[0], SSF_TLSC_UT_PQ_FLIP_C) == SSF_TLS_ALERT_BAD_RECORD_MAC);
    /* ---- Decapsulation failing for any other reason: internal_error (RFC 10024 4.3) ---- */
    {
        SSFTLSCSession_t *s = &_utSession2;
        static uint8_t share[1120];

        memcpy(share, &_utPqAes128ShRecord[sizeof(_utPqAes128ShRecord) - sizeof(share)],
               sizeof(share));
        SSFTLSCInit(s, &_utFake, NULL);
        memcpy(s->ephemeralPrivKey, _utPqClientX25519, 32u);
        memcpy(&s->ephemeralPrivKey[80], _utPqMlkemSeed, SSF_MLKEM_SEED_SIZE);
        /* The parser admits only 1120 bytes; one short here makes decapsulation fail */
        SSF_ASSERT(_SSFTLSCDeriveHandshakeKeysForTest(s, share, sizeof(share) - 1u,
                                                      SSF_TLS_GROUP_X25519MLKEM768) == false);
        SSF_ASSERT(s->rec.pendingAlert == SSF_TLS_ALERT_INTERNAL_ERROR);
        SSF_ASSERT(_UTZero(s->ephemeralPrivKey, sizeof(s->ephemeralPrivKey)));
        SSFTLSCDeInit(s);
    }
}
#endif /* SSF_TLSC_CONFIG_GROUP_X25519MLKEM768 == 2u */

#if (SSF_TLSC_CONFIG_GROUP_SECP256R1MLKEM768 != 0u) || \
    (SSF_TLSC_CONFIG_GROUP_SECP384R1MLKEM1024 != 0u)
typedef struct
{
    uint16_t group;
    uint8_t ecSize;
    const uint8_t *ecPriv;
    const uint8_t *seed;
    const uint8_t *ch1;
    size_t ch1Len;
    const uint8_t *hrr;              /* NULL: the hybrid's share is in ClientHello1 */
    size_t hrrLen;
    const uint8_t *ch2;
    size_t ch2Len;
    const uint8_t *sh;
    size_t shLen;
    uint16_t shareLen;               /* The server's point || c, at the end of sh */
    const uint8_t *flight;
    size_t flightLen;
    const uint8_t *fin;
    size_t finLen;
    const uint8_t *cHs;
    const uint8_t *sHs;
    const uint8_t *cAp;
    const uint8_t *sAp;
    uint8_t hashLen;
    uint16_t suite;
} SSFTLSCUTHyTrace_t;

/* A generated trace with the hybrid's share in ClientHello1, or in ClientHello2 after an HRR */
#define _UT_HY_DIRECT(p, g, ec, shareLen, hashLen, suite) \
    { (g), (ec), p##EcPriv, p##Seed, p##ClientHello, sizeof(p##ClientHello), NULL, 0u, NULL, 0u, \
      p##ShRecord, sizeof(p##ShRecord), (shareLen), p##FlightRecord, sizeof(p##FlightRecord), \
      p##ClientFinRecord, sizeof(p##ClientFinRecord), p##CHsTraffic, p##SHsTraffic, \
      p##CApTraffic, p##SApTraffic, (hashLen), (suite) }
#define _UT_HY_HRR(p, g, ec, shareLen, hashLen, suite) \
    { (g), (ec), p##EcPriv, p##Seed, p##HrrClientHello, sizeof(p##HrrClientHello), \
      p##HrrRecord, sizeof(p##HrrRecord), p##HrrClientHello2, sizeof(p##HrrClientHello2), \
      p##HrrShRecord, sizeof(p##HrrShRecord), (shareLen), p##HrrFlightRecord, \
      sizeof(p##HrrFlightRecord), p##HrrClientFinRecord, sizeof(p##HrrClientFinRecord), \
      p##HrrCHsTraffic, p##HrrSHsTraffic, p##HrrCApTraffic, p##HrrSApTraffic, (hashLen), \
      (suite) }

#define SSF_TLSC_UT_HY_INTACT (0u)
#define SSF_TLSC_UT_HY_BAD_POINT (1u)          /* The server's point moved off the curve */
#define SSF_TLSC_UT_HY_FLIP_C (2u)             /* One ciphertext bit flipped */

/* --------------------------------------------------------------------------------------------- */
/* Replays a SecP256r1MLKEM768 or SecP384r1MLKEM1024 trace, changed per mode; returns the alert, */
/* 0 if it completed.                                                                            */
/* --------------------------------------------------------------------------------------------- */
static uint8_t _UTHyReplay(const SSFTLSCUTHyTrace_t *tr, uint8_t mode)
{
    SSFTLSCSession_t *s = &_utSession2;
    SSFNetTransport_t *t = &s->transport;
    static uint8_t shRec[1800];
    SSFNetIOResult_t r = SSF_NET_IO_WANT_READ;
    size_t share;
    bool hsChecked = false;
    uint8_t alert;
    size_t off = 0;
    size_t at;
    uint16_t k;

    SSF_REQUIRE(tr != NULL);
    SSF_REQUIRE(tr->shLen <= sizeof(shRec));

    share = tr->shLen - tr->shareLen;
    SSFTLSCInit(s, &_utFake, NULL);
    SSFTLSCSetUnauthenticated(s, true);
    _SSFTLSCInjectClientHelloForTest(tr->ch1, tr->ch1Len, _utHyClientX25519);
    _SSFTLSCInjectMlkemSeedForTest(tr->seed);
    if (tr->hrr == NULL) _SSFTLSCInjectHybridEcForTest(tr->ecPriv);
    else _SSFTLSCInjectClientHello2ForTest(tr->ch2, tr->ch2Len, tr->ecPriv);
    _utFakeInLen = 0;
    _utFakeInPos = 0;
    _utFakeOutLen = 0;
    SSF_ASSERT(t->open(t, "server", sizeof("server"), 443u));
    for (k = 0; (k < 20u) && (_utFakeOutLen == 0u); k++) (void)t->pollOpen(t);
    _SSFTLSCInjectClientHelloForTest(NULL, 0u, NULL);
    SSF_ASSERT(_UTOutRecordLen(0u) == (5u + tr->ch1Len));
    SSF_ASSERT(memcmp(&_utFakeOut[5], tr->ch1, tr->ch1Len) == 0);
    /* Its share in ClientHello1? */
    if (tr->hrr == NULL)
    {
        /* Yes, its ECDH key at [80], the seed after it */
        SSF_ASSERT(memcmp(&s->ephemeralPrivKey[80], tr->ecPriv, tr->ecSize) == 0);
        SSF_ASSERT(memcmp(&s->ephemeralPrivKey[80u + tr->ecSize], tr->seed,
                          SSF_MLKEM_SEED_SIZE) == 0);
    }
    else
    {
        /* No, the HRR first */
        _UTQueueRecord(tr->hrr, tr->hrrLen);
    }

    memcpy(shRec, tr->sh, tr->shLen);
    if (mode == SSF_TLSC_UT_HY_BAD_POINT) shRec[share + 1u] ^= 0x01u;
    if (mode == SSF_TLSC_UT_HY_FLIP_C) shRec[tr->shLen - 100u] ^= 0x01u;
    _UTQueueRecord(shRec, tr->shLen);
    _UTQueueRecord(tr->flight, tr->flightLen);
    for (k = 0; (k < 60u) && ((r == SSF_NET_IO_WANT_READ) || (r == SSF_NET_IO_WANT_WRITE)); k++)
    {
        r = t->pollOpen(t);
        if ((!hsChecked) && (s->hsState == SSF_TLSC_HS_RECV_EE_CERT))
        {
            /* Derived (another K after FLIP_C); the ECDH key and seed gone */
            SSF_ASSERT((memcmp(s->clientHsTrafficSecret, tr->cHs, tr->hashLen) == 0) ==
                       (mode == SSF_TLSC_UT_HY_INTACT));
            SSF_ASSERT((memcmp(s->serverHsTrafficSecret, tr->sHs, tr->hashLen) == 0) ==
                       (mode == SSF_TLSC_UT_HY_INTACT));
            SSF_ASSERT(_UTZero(s->ephemeralPrivKey, sizeof(s->ephemeralPrivKey)));
            hsChecked = true;
        }
    }
    _SSFTLSCInjectMlkemSeedForTest(NULL);
    _SSFTLSCInjectHybridEcForTest(NULL);
    _SSFTLSCInjectClientHello2ForTest(NULL, 0u, NULL);
    alert = s->rec.pendingAlert;
    /* Changed trace? */
    if (mode != SSF_TLSC_UT_HY_INTACT)
    {
        /* Yes, the handshake failed and wiped its secrets at once */
        SSF_ASSERT(r == SSF_NET_IO_ERROR);
        SSF_ASSERT(hsChecked == (mode == SSF_TLSC_UT_HY_FLIP_C));    /* Key exchange succeeded */
        _UTSessionWiped(s);
        t->close(t);
        SSFTLSCDeInit(s);
        return alert;
    }
    SSF_ASSERT((hsChecked) && (r == SSF_NET_IO_SUCCESS) && (alert == 0u));
    SSF_ASSERT(SSFTLSCGetHandshakeState(s) == SSF_TLSC_HS_COMPLETE);
    SSF_ASSERT((s->rec.cipherSuite == tr->suite) && (s->rec.hashLen == tr->hashLen));
    SSF_ASSERT(memcmp(s->rec.clientAppTrafficSecret, tr->cAp, tr->hashLen) == 0);
    SSF_ASSERT(memcmp(s->rec.serverAppTrafficSecret, tr->sAp, tr->hashLen) == 0);
    /* The client's records: ClientHello1, (ClientHello2,) Finished, around the CCS */
    (void)_UTR8NextOut(&off);
    if (tr->hrr != NULL)
    {
        at = _UTR8NextOut(&off);
        SSF_ASSERT(_UTOutRecordLen(at) == (5u + tr->ch2Len));
        SSF_ASSERT(memcmp(&_utFakeOut[at + 5u], tr->ch2, tr->ch2Len) == 0);
    }
    at = _UTR8NextOut(&off);
    SSF_ASSERT(_UTOutRecordLen(at) == tr->finLen);
    SSF_ASSERT(memcmp(&_utFakeOut[at], tr->fin, tr->finLen) == 0);
    SSF_ASSERT(off == _utFakeOutLen);
    t->close(t);
    SSFTLSCDeInit(s);
    return 0;
}

/* --------------------------------------------------------------------------------------------- */
/* SecP256r1MLKEM768 and SecP384r1MLKEM1024 handshakes replayed from generated traces, the      */
/* share in ClientHello1 at option 2 and after an HRR at 1, then RFC 10024's failures.           */
/* --------------------------------------------------------------------------------------------- */
static void _SSFTLSCUTHybridTrace(void)
{
    static const SSFTLSCUTHyTrace_t traces[] = {
#if SSF_TLSC_CONFIG_GROUP_SECP256R1MLKEM768 == 2u
        _UT_HY_DIRECT(_utHy256, SSF_TLS_GROUP_SECP256R1MLKEM768, 32u, 1153u, 32u,
                      SSF_TLS_CS_AES_128_GCM_SHA256),
#elif SSF_TLSC_CONFIG_GROUP_SECP256R1MLKEM768 == 1u
        _UT_HY_HRR(_utHy256, SSF_TLS_GROUP_SECP256R1MLKEM768, 32u, 1153u, 32u,
                   SSF_TLS_CS_AES_128_GCM_SHA256),
#endif
#if SSF_TLSC_CONFIG_GROUP_SECP384R1MLKEM1024 == 2u
        _UT_HY_DIRECT(_utHy384, SSF_TLS_GROUP_SECP384R1MLKEM1024, 48u, 1665u, 48u,
                      SSF_TLS_CS_AES_256_GCM_SHA384),
#elif SSF_TLSC_CONFIG_GROUP_SECP384R1MLKEM1024 == 1u
        _UT_HY_HRR(_utHy384, SSF_TLS_GROUP_SECP384R1MLKEM1024, 48u, 1665u, 48u,
                   SSF_TLS_CS_AES_256_GCM_SHA384),
#endif
    };
    uint8_t i;

    for (i = 0; i < (sizeof(traces) / sizeof(traces[0])); i++)
    {
        const SSFTLSCUTHyTrace_t *tr = &traces[i];
        SSFTLSCSession_t *s = &_utSession2;

        if (!SSF_TLSC_UT_RECORD_FITS(tr->flightLen)) continue;
        /* ---- Intact: ECDHE secret || K gives the trace's secrets, then all are wiped ---- */
        _utScrubCount = 0;
        _ssftlsrecScrubTestHook = _UTScrubRecord;
        SSF_ASSERT(_UTHyReplay(tr, SSF_TLSC_UT_HY_INTACT) == 0u);
        _ssftlsrecScrubTestHook = NULL;
        SSF_ASSERT((_UTScrubbed("ephemeralPrivKey")) && (_UTScrubbed("sharedSecret")) &&
                   (_UTScrubbed("handshakeSecret")));
        /* ---- The server's point not on the curve: illegal_parameter (RFC 10024 4.3) ---- */
        SSF_ASSERT(_UTHyReplay(tr, SSF_TLSC_UT_HY_BAD_POINT) == SSF_TLS_ALERT_ILLEGAL_PARAMETER);
        /* ---- A changed ciphertext decapsulates to another key: the flight does not decrypt -- */
        SSF_ASSERT(_UTHyReplay(tr, SSF_TLSC_UT_HY_FLIP_C) == SSF_TLS_ALERT_BAD_RECORD_MAC);

        /* ---- Decapsulation failing for any other reason: internal_error (RFC 10024 4.3) ---- */
        SSFTLSCInit(s, &_utFake, NULL);
        if (tr->hrr == NULL)
        {
            memcpy(&s->ephemeralPrivKey[80], tr->ecPriv, tr->ecSize);
            memcpy(&s->ephemeralPrivKey[SSF_TLSC_PQ_SEED_AT], tr->seed, SSF_MLKEM_SEED_SIZE);
        }
        else
        {
            s->hrrGroup = tr->group;
            memcpy(s->ephemeralPrivKey, tr->ecPriv, tr->ecSize);
            memcpy(&s->ephemeralPrivKey[SSF_TLSC_PQ_HRR_SEED_AT], tr->seed, SSF_MLKEM_SEED_SIZE);
        }
        /* The parser admits only the exact length; one short here makes decapsulation fail */
        SSF_ASSERT(_SSFTLSCDeriveHandshakeKeysForTest(s, &tr->sh[tr->shLen - tr->shareLen],
                                                      tr->shareLen - 1u, tr->group) == false);
        SSF_ASSERT(s->rec.pendingAlert == SSF_TLS_ALERT_INTERNAL_ERROR);
        SSF_ASSERT(_UTZero(s->ephemeralPrivKey, sizeof(s->ephemeralPrivKey)));
        SSFTLSCDeInit(s);
    }
}
#endif /* NIST-curve hybrids */

#if SSF_TLSC_CONFIG_MLDSA != 0u
/* --------------------------------------------------------------------------------------------- */
/* ML-DSA authentication (wip/mldsa_plan.txt 15.5): generated traces replayed over the fake      */
/* transport, the server chain verified against the trace's root at a set clock.                 */
/* --------------------------------------------------------------------------------------------- */
typedef struct
{
    SSFMLDSAParam_t p;
    SSFPKeyType_t keyType;
    uint16_t scheme;
    uint16_t suite;
    uint8_t hashLen;
    size_t sigSize;
    size_t skSize;
    const uint8_t *sh;
    size_t shLen;
    const uint8_t *recs;
    size_t recsLen;
    const uint8_t *cHs;
    const uint8_t *sHs;
    const uint8_t *cAp;
    const uint8_t *sAp;
    const uint8_t *root;
    size_t rootLen;
    const uint8_t *cliCert;
    size_t cliCertLen;
    const uint8_t *cliSeed;
} SSFTLSCUTMldsaTrace_t;

#define SSF_TLSC_UT_MLDSA_TRACE(n, name, suiteId, hLen) { SSF_MLDSA_PARAM_##n, \
    SSF_PKEY_TYPE_MLDSA##n, SSF_TLS_SIG_MLDSA##n, (suiteId), (hLen), SSF_MLDSA_##n##_SIG_SIZE, \
    SSF_MLDSA_##n##_SK_SIZE, _utMldsa##name##ShRecord, sizeof(_utMldsa##name##ShRecord), \
    _utMldsa##name##FlightRecords, sizeof(_utMldsa##name##FlightRecords), _utMldsa##name##CHs, \
    _utMldsa##name##SHs, _utMldsa##name##CAp, _utMldsa##name##SAp, _utMldsa##n##Root, \
    sizeof(_utMldsa##n##Root), _utMldsa##n##ClientCert, sizeof(_utMldsa##n##ClientCert), \
    _utMldsa##n##ClientSeed }

/* Called with the handshake state before each pollOpen() of a replay: the cost measurement of */
/* unittest/tools/tlsc-interop/mldsa-cost.sh defines it to mark the handshake's steps          */
#ifndef SSF_TLSC_UT_MLDSA_POLL_HOOK
#define SSF_TLSC_UT_MLDSA_POLL_HOOK(state)
#endif

/* What a replay changes in the server's flight, and the client key it sets */
#define SSF_TLSC_UT_ML_INTACT (0u)
#define SSF_TLSC_UT_ML_SIG_BIT (1u)       /* One CertificateVerify signature bit */
#define SSF_TLSC_UT_ML_SIG_SHORT (2u)     /* The signature one byte short */
#define SSF_TLSC_UT_ML_SIG_LONG (3u)      /* The signature one byte long */
#define SSF_TLSC_UT_ML_CONTENT (4u)       /* A transcript bit before CertificateVerify */
#define SSF_TLSC_UT_ML_SCHEME (5u)        /* CertificateVerify under the scheme given */
#define SSF_TLSC_UT_ML_CHAIN_SIG (6u)     /* One bit of the leaf certificate's signature */
#define SSF_TLSC_UT_ML_ANCHOR (7u)        /* A trust anchor that did not issue the chain */
#define SSF_TLSC_UT_ML_NO_KEY (0u)
#define SSF_TLSC_UT_ML_SEED (1u)
#define SSF_TLSC_UT_ML_EXPANDED (2u)
#define SSF_TLSC_UT_ML_NOW (1798761600ull)        /* 2027-01-01, inside every validity */
#define SSF_TLSC_UT_ML_FLIGHT_SIZE (28000u)

/* The traces answer an X25519 share, which a hybrid-only ClientHello1 does not carry */
#if !_UT_TLSC_PQ_ONLY
static uint8_t _utMlFlight[SSF_TLSC_UT_ML_FLIGHT_SIZE];
static uint8_t _utMlEdit[SSF_TLSC_UT_ML_FLIGHT_SIZE];
static uint8_t _utMlTh[SSF_TLSC_UT_ML_FLIGHT_SIZE + 16000u];
static uint8_t _utMlCli[14000];
static uint8_t _utMlRec[16384u + 64u];
static bool _utMlSigAccepted;          /* The last replay got past the server CertificateVerify */

/* Record keys of a trace's cipher suite from a traffic secret */
static void _UTMlState(SSFTLSRecordState_t *st, const SSFTLSCUTMldsaTrace_t *tr,
                       const uint8_t *secret)
{
    uint8_t key[32];
    uint8_t iv[SSF_TLS_IV_SIZE];
    size_t keyLen = (tr->suite == SSF_TLS_CS_AES_256_GCM_SHA384) ? 32u : 16u;

    memset(st, 0, sizeof(*st));
    SSFTLSDeriveTrafficKeys((tr->hashLen == 48u) ? SSF_HMAC_HASH_SHA384 : SSF_HMAC_HASH_SHA256,
                            secret, tr->hashLen, key, keyLen, iv, sizeof(iv));
    SSFTLSRecordStateInit(st, tr->suite, key, keyLen, iv, sizeof(iv));
}

/* The trace's transcript hash of data */
static void _UTMlHash(const SSFTLSCUTMldsaTrace_t *tr, const uint8_t *data, size_t len,
                      uint8_t out[48])
{
    if (tr->hashLen == 48u) SSFSHA384(data, (uint32_t)len, out, 48u);
    else SSFSHA256(data, (uint32_t)len, out, 48u);
}

/* Returns the offset of the first handshake message of type in flight[0..len) */
static size_t _UTMlFind(const uint8_t *flight, size_t len, uint8_t type)
{
    size_t at = 0;

    while ((at + 4u) <= len)
    {
        if (flight[at] == type) return at;
        at += 4u + (((size_t)flight[at + 1u] << 16) | ((size_t)flight[at + 2u] << 8) |
                    flight[at + 3u]);
    }
    SSF_ASSERT(false);
    return 0;
}

/* --------------------------------------------------------------------------------------------- */
/* Replays a trace, changed per mode, with the client key form given and, when not 0, the        */
/* server's record limit forced to limit; returns the alert, 0 if the handshake completed and    */
/* the client's flight checked out.                                                              */
/* --------------------------------------------------------------------------------------------- */
static uint8_t _UTMlReplay(const SSFTLSCUTMldsaTrace_t *tr, uint8_t mode, uint16_t schemeArg,
                           uint8_t keyForm, uint16_t limit)
{
    static const uint8_t *ca[1];
    static uint32_t caLen[1];
    static SSFTLSRecTrustStore_t trust;
    static SSFPKey_t key;
#if SSF_TLSC_CONFIG_MLDSA == 2u
    static uint8_t sk[SSF_MLDSA_MAX_SK_SIZE];
#endif
    static const char ctx[] = "TLS 1.3, client CertificateVerify";
    SSFTLSCSession_t *s = &_utSession2;
    SSFNetTransport_t *t = &s->transport;
    SSFNetIOResult_t r = SSF_NET_IO_WANT_READ;
    SSFTLSRecordState_t st;
    SSFX509Cert_t cert;
    uint8_t content[64u + sizeof(ctx) + 48u];
    uint8_t h[48];
    uint8_t vd[48];
    uint8_t ct;
    uint8_t alert;
    bool hsChecked = false;
    size_t flightLen = 0;
    size_t editLen;
    size_t cliLen = 0;
    size_t thLen = 0;
    size_t cvAt;
    size_t certAt;
    size_t sigLen;
    size_t off;
    size_t at;
    size_t n;
    uint16_t k;

    SSF_REQUIRE(tr != NULL);

    /* The server's flight in the clear */
    _UTMlState(&st, tr, tr->sHs);
    for (at = 0; at < tr->recsLen; at += n)
    {
        n = 5u + (((size_t)tr->recs[at + 3u] << 8) | tr->recs[at + 4u]);
        SSF_ASSERT(SSFTLSRecordDecrypt(&st, &tr->recs[at], &tr->recs[at + 5u], n - 5u,
                                       &_utMlFlight[flightLen], sizeof(_utMlFlight) - flightLen,
                                       &off, &ct));
        SSF_ASSERT(ct == SSF_TLS_CT_HANDSHAKE);
        flightLen += off;
    }
    SSFTLSRecordStateDeInit(&st);
    certAt = _UTMlFind(_utMlFlight, flightLen, SSF_TLS_HS_CERTIFICATE);
    cvAt = _UTMlFind(_utMlFlight, flightLen, SSF_TLS_HS_CERTIFICATE_VERIFY);
    sigLen = _UT_GET16(&_utMlFlight[cvAt + 6u]);
    SSF_ASSERT((_UT_GET16(&_utMlFlight[cvAt + 4u]) == tr->scheme) && (sigLen == tr->sigSize));

    /* The flight to send */
    memcpy(_utMlEdit, _utMlFlight, flightLen);
    editLen = flightLen;
    if (mode == SSF_TLSC_UT_ML_SIG_BIT) _utMlEdit[cvAt + 8u + (sigLen / 2u)] ^= 0x04u;
    if ((mode == SSF_TLSC_UT_ML_SIG_SHORT) || (mode == SSF_TLSC_UT_ML_SIG_LONG))
    {
        size_t end = (cvAt + 8u + sigLen);
        size_t newSig = (mode == SSF_TLSC_UT_ML_SIG_SHORT) ? (sigLen - 1u) : (sigLen + 1u);

        _utMlEdit[cvAt + 2u] = (uint8_t)((4u + newSig) >> 8);
        _utMlEdit[cvAt + 3u] = (uint8_t)(4u + newSig);
        _utMlEdit[cvAt + 6u] = (uint8_t)(newSig >> 8);
        _utMlEdit[cvAt + 7u] = (uint8_t)newSig;
        _utMlEdit[cvAt + 8u + sigLen] = 0u;
        memcpy(&_utMlEdit[cvAt + 8u + newSig], &_utMlFlight[end], flightLen - end);
        editLen = (flightLen + newSig) - sigLen;
    }
    if (mode == SSF_TLSC_UT_ML_CONTENT)
    {
        /* The CertificateRequest's last scheme, ecdsa_secp256r1_sha256, becomes secp384r1 */
        SSF_ASSERT((_utMlEdit[certAt - 2u] == 0x04u) && (_utMlEdit[certAt - 1u] == 0x03u));
        _utMlEdit[certAt - 2u] = 0x05u;
    }
    if (mode == SSF_TLSC_UT_ML_SCHEME)
    {
        _utMlEdit[cvAt + 4u] = (uint8_t)(schemeArg >> 8);
        _utMlEdit[cvAt + 5u] = (uint8_t)schemeArg;
    }
    if (mode == SSF_TLSC_UT_ML_CHAIN_SIG)
    {
        /* The leaf is the first entry: its last byte is its signature's */
        size_t leafLen = (((size_t)_utMlEdit[certAt + 8u] << 16) |
                          ((size_t)_utMlEdit[certAt + 9u] << 8) | _utMlEdit[certAt + 10u]);

        _utMlEdit[certAt + 11u + leafLen - 1u] ^= 0x01u;
    }

    ca[0] = (mode == SSF_TLSC_UT_ML_ANCHOR) ? tr->cliCert : tr->root;
    caLen[0] = (uint32_t)((mode == SSF_TLSC_UT_ML_ANCHOR) ? tr->cliCertLen : tr->rootLen);
    trust.caDer = ca;
    trust.caDerLen = caLen;
    trust.count = 1u;
    SSFTLSCInit(s, &_utFake, &trust);
    /* Is a client key asked for? */
    if (keyForm != SSF_TLSC_UT_ML_NO_KEY)
    {
        /* Yes, as its seed or as the expanded key in caller memory */
#if SSF_TLSC_CONFIG_MLDSA == 2u
        if (keyForm == SSF_TLSC_UT_ML_SEED)
        {
            SSF_ASSERT(SSFPKeyFromMLDSA(tr->keyType, tr->cliSeed, SSF_MLDSA_SEED_SIZE, &key));
        }
        else
        {
            SSFMLDSAExpandKey(tr->p, tr->cliSeed, NULL, 0, sk, sizeof(sk));
            SSF_ASSERT(SSFPKeyFromMLDSA(tr->keyType, sk, tr->skSize, &key));
        }
        SSF_ASSERT(_SSFTLSCUTSetOne(s, tr->cliCert, tr->cliCertLen, &key));
#else
        SSF_ASSERT(false);
#endif
    }
    _SSFTLSCInjectClientHelloForTest(_utMldsaClientHello, sizeof(_utMldsaClientHello),
                                     _utMldsaClientX25519);
    _utFakeInLen = 0;
    _utFakeInPos = 0;
    _utFakeOutLen = 0;
    SSF_ASSERT(t->open(t, "server", sizeof("server"), 443u));
    for (k = 0; (k < 20u) && (_utFakeOutLen == 0u); k++) (void)t->pollOpen(t);
    _SSFTLSCInjectClientHelloForTest(NULL, 0u, NULL);
    SSF_ASSERT(_UTOutRecordLen(0u) == (5u + sizeof(_utMldsaClientHello)));

    _utMlSigAccepted = false;
    _UTQueueRecord(tr->sh, tr->shLen);
    /* Is the flight the trace's own? */
    if (mode == SSF_TLSC_UT_ML_INTACT) _UTQueueRecord(tr->recs, tr->recsLen);
    else
    {
        /* No, protect the changed flight again, in records of 2^14 bytes */
        _UTMlState(&st, tr, tr->sHs);
        for (at = 0; at < editLen; at += n)
        {
            n = (editLen - at);
            if (n > 16384u) n = 16384u;
            SSF_ASSERT(SSFTLSRecordEncrypt(&st, SSF_TLS_CT_HANDSHAKE, &_utMlEdit[at], n,
                                           _utMlRec, sizeof(_utMlRec), &off));
            _UTQueueRecord(_utMlRec, off);
        }
        SSFTLSRecordStateDeInit(&st);
    }
    for (k = 0; (k < 80u) && ((r == SSF_NET_IO_WANT_READ) || (r == SSF_NET_IO_WANT_WRITE)); k++)
    {
        SSF_TLSC_UT_MLDSA_POLL_HOOK(s->hsState);
        r = t->pollOpen(t);
        if ((!hsChecked) && (s->hsState == SSF_TLSC_HS_RECV_EE_CERT))
        {
            SSF_ASSERT(memcmp(s->clientHsTrafficSecret, tr->cHs, tr->hashLen) == 0);
            SSF_ASSERT(memcmp(s->serverHsTrafficSecret, tr->sHs, tr->hashLen) == 0);
            hsChecked = true;
        }
        if (s->hsState == SSF_TLSC_HS_RECV_FIN_SEND_FIN) _utMlSigAccepted = true;
        /* The server's record limit, set once its EncryptedExtensions is past */
        if ((limit != 0u) && ((s->hsState == SSF_TLSC_HS_VERIFY_CHAIN) ||
                              (s->hsState == SSF_TLSC_HS_RECV_CV) ||
                              (s->hsState == SSF_TLSC_HS_VERIFY_SIG) ||
                              (s->hsState == SSF_TLSC_HS_RECV_FIN_SEND_FIN)))
        {
            s->rec.peerRecordLimit = limit;
        }
    }
    alert = s->rec.pendingAlert;
    SSF_ASSERT(hsChecked);
    /* Did the handshake fail? */
    if (r != SSF_NET_IO_SUCCESS)
    {
        /* Yes, with an alert and every secret wiped */
        SSF_ASSERT((r == SSF_NET_IO_ERROR) && (alert != 0u));
        _UTSessionWiped(s);
        t->close(t);
        SSFTLSCDeInit(s);
        return alert;
    }
    SSF_ASSERT((alert == 0u) && (SSFTLSCGetHandshakeState(s) == SSF_TLSC_HS_COMPLETE));
    SSF_ASSERT(_utMlSigAccepted);
    SSF_ASSERT((s->rec.cipherSuite == tr->suite) && (s->rec.hashLen == tr->hashLen));
    SSF_ASSERT(memcmp(s->rec.clientAppTrafficSecret, tr->cAp, tr->hashLen) == 0);
    SSF_ASSERT(memcmp(s->rec.serverAppTrafficSecret, tr->sAp, tr->hashLen) == 0);

    /* The client's protected flight under the trace's client handshake key, joined */
    _UTMlState(&st, tr, tr->cHs);
    off = 0;
    (void)_UTR8NextOut(&off);                                     /* ClientHello */
    while (off < _utFakeOutLen)
    {
        at = _UTR8NextOut(&off);
        SSF_ASSERT((limit == 0u) || ((_UTOutRecordLen(at) - 5u) <= ((size_t)limit + 16u)));
        SSF_ASSERT(SSFTLSRecordDecrypt(&st, &_utFakeOut[at], &_utFakeOut[at + 5u],
                                       _UTOutRecordLen(at) - 5u, &_utMlCli[cliLen],
                                       sizeof(_utMlCli) - cliLen, &n, &ct));
        SSF_ASSERT(ct == SSF_TLS_CT_HANDSHAKE);
        cliLen += n;
    }
    SSFTLSRecordStateDeInit(&st);

    /* Transcript: ClientHello, ServerHello, the server's flight, then the client's messages */
    memcpy(_utMlTh, _utMldsaClientHello, sizeof(_utMldsaClientHello));
    thLen = sizeof(_utMldsaClientHello);
    memcpy(&_utMlTh[thLen], &tr->sh[5], tr->shLen - 5u);
    thLen += (tr->shLen - 5u);
    memcpy(&_utMlTh[thLen], _utMlFlight, flightLen);
    thLen += flightLen;
    SSF_ASSERT(_utMlCli[0] == SSF_TLS_HS_CERTIFICATE);
    /* Was a client key set? */
    if (keyForm == SSF_TLSC_UT_ML_NO_KEY)
    {
        /* No, the request is answered with an empty Certificate */
        at = 8u;
        SSF_ASSERT((_utMlCli[3] == 4u) && _UTZero(&_utMlCli[4], 4u));
    }
    else
    {
        /* Yes, the Certificate carries the client leaf alone */
        at = (13u + tr->cliCertLen);
        SSF_ASSERT(cliLen > at);
        SSF_ASSERT(memcmp(&_utMlCli[11], tr->cliCert, tr->cliCertLen) == 0);
        SSF_ASSERT((_utMlCli[at - 2u] == 0u) && (_utMlCli[at - 1u] == 0u));
        memcpy(&_utMlTh[thLen], _utMlCli, at);
        thLen += at;
        /* CertificateVerify: the set's scheme over the client context, pure ML-DSA with the */
        /* empty context (draft-ietf-tls-mldsa-06 3.2), verified with the leaf's key         */
        SSF_ASSERT((_utMlCli[at] == SSF_TLS_HS_CERTIFICATE_VERIFY) &&
                   (_UT_GET16(&_utMlCli[at + 4u]) == tr->scheme) &&
                   (_UT_GET16(&_utMlCli[at + 6u]) == tr->sigSize));
        _UTMlHash(tr, _utMlTh, thLen, h);
        memset(content, 0x20, 64);
        memcpy(&content[64], ctx, sizeof(ctx));
        memcpy(&content[64u + sizeof(ctx)], h, tr->hashLen);
        n = (64u + sizeof(ctx) + tr->hashLen);
        SSF_ASSERT(SSFX509Parse(tr->cliCert, (uint32_t)tr->cliCertLen, &cert));
        SSF_ASSERT(SSFMLDSAVerify(tr->p, cert.pubKey, cert.pubKeyLen, content, n, NULL, 0,
                                  &_utMlCli[at + 8u], tr->sigSize));
        SSF_ASSERT(SSFMLDSAVerify(tr->p, cert.pubKey, cert.pubKeyLen, content, n,
                                  (const uint8_t *)"c", 1u, &_utMlCli[at + 8u],
                                  tr->sigSize) == false);
        SSF_ASSERT(SSFMLDSAVerify(tr->p, cert.pubKey, cert.pubKeyLen, content, n - 1u, NULL, 0,
                                  &_utMlCli[at + 8u], tr->sigSize) == false);
        memcpy(&_utMlTh[thLen], &_utMlCli[at], 8u + tr->sigSize);
        thLen += (8u + tr->sigSize);
        at += (8u + tr->sigSize);
        /* The flight was built in hsBuf and is wiped from it */
        SSF_ASSERT(_UTZero(s->hsBuf, SSF_TLSC_HSBUF_SIZE));
    }
    if (keyForm == SSF_TLSC_UT_ML_NO_KEY)
    {
        memcpy(&_utMlTh[thLen], _utMlCli, at);
        thLen += at;
    }
    /* Finished over all of it, keyed from the trace's client handshake secret */
    SSF_ASSERT((cliLen == (at + 4u + tr->hashLen)) && (_utMlCli[at] == SSF_TLS_HS_FINISHED));
    _UTMlHash(tr, _utMlTh, thLen, h);
    SSFTLSComputeFinished((tr->hashLen == 48u) ? SSF_HMAC_HASH_SHA384 : SSF_HMAC_HASH_SHA256,
                          tr->cHs, tr->hashLen, h, tr->hashLen, vd, tr->hashLen);
    SSF_ASSERT(memcmp(&_utMlCli[at + 4u], vd, tr->hashLen) == 0);
    t->close(t);
    SSFTLSCDeInit(s);
    SSFPKeyWipe(&key);
    return 0;
}

#endif /* !_UT_TLSC_PQ_ONLY */

/* --------------------------------------------------------------------------------------------- */
/* Builds a CertificateRequest body listing schemes; returns its length.                         */
/* --------------------------------------------------------------------------------------------- */
static size_t _UTMlCertReq(uint8_t *out, const uint16_t *schemes, size_t count)
{
    size_t i;

    out[0] = 0u;
    out[1] = 0u; out[2] = (uint8_t)(6u + (2u * count));
    out[3] = 0u; out[4] = SSF_TLS_EXT_SIGNATURE_ALGS;
    out[5] = 0u; out[6] = (uint8_t)(2u + (2u * count));
    out[7] = 0u; out[8] = (uint8_t)(2u * count);
    for (i = 0; i < count; i++)
    {
        out[9u + (2u * i)] = (uint8_t)(schemes[i] >> 8);
        out[10u + (2u * i)] = (uint8_t)schemes[i];
    }
    return (9u + (2u * count));
}

/* --------------------------------------------------------------------------------------------- */
/* ML-DSA server and client authentication.                                                      */
/* --------------------------------------------------------------------------------------------- */
static void _SSFTLSCUTMldsa(void)
{
    static const SSFTLSCUTMldsaTrace_t traces[] = {
#if SSF_MLDSA_CONFIG_ENABLE_44 == 1
        SSF_TLSC_UT_MLDSA_TRACE(44, 44, SSF_TLS_CS_AES_128_GCM_SHA256, 32u),
#endif
#if SSF_MLDSA_CONFIG_ENABLE_65 == 1
        SSF_TLSC_UT_MLDSA_TRACE(65, 65, SSF_TLS_CS_AES_256_GCM_SHA384, 48u),
#endif
#if SSF_MLDSA_CONFIG_ENABLE_87 == 1
        SSF_TLSC_UT_MLDSA_TRACE(87, 87, SSF_TLS_CS_AES_128_GCM_SHA256, 32u),
#if SSF_TLSC_CONFIG_MAX_HANDSHAKE_MSG >= SSF_TLSC_UT_MLDSA87_LONG_MSG
        SSF_TLSC_UT_MLDSA_TRACE(87, 87Long, SSF_TLS_CS_AES_128_GCM_SHA256, 32u),
#endif
#endif
    };
    static const uint16_t all[] = { SSF_TLS_SIG_MLDSA44, SSF_TLS_SIG_MLDSA65,
                                    SSF_TLS_SIG_MLDSA87 };
    SSFTLSCSession_t *s = &_utSession2;
    SSFNetTransport_t *t = &s->transport;
    SSFTLSCUTClientHello_t ch;
    uint8_t body[32];
    uint16_t list[4];
    uint16_t scheme;
    uint8_t alert;
    size_t n;
    size_t i;
    size_t j;
    uint16_t k;
    int si;

    /* ---- L1: signature_algorithms leads with the ML-DSA schemes of the sets built ---- */
    SSFTLSCInit(s, &_utFake, NULL);
    SSFTLSCSetUnauthenticated(s, true);
    _utFakeInLen = 0;
    _utFakeInPos = 0;
    _utFakeOutLen = 0;
    SSF_ASSERT(t->open(t, "server", sizeof("server"), 443u));
    for (k = 0; (k < 20u) && (_utFakeOutLen == 0u); k++) (void)t->pollOpen(t);
    SSF_ASSERT(_utFakeOutLen > 0u);
    _SSFTLSCUTParseClientHello(_utFakeOut, _UTOutRecordLen(0u), &ch);
    si = _SSFTLSCUTFindExt(&ch, SSF_TLS_EXT_SIGNATURE_ALGS);
    SSF_ASSERT(si >= 0);
    n = _UT_GET16(ch.extData[si]);
    SSF_ASSERT((ch.extLen[si] == (2u + n)) && ((n % 2u) == 0u));
    j = 0;
#if SSF_MLDSA_CONFIG_ENABLE_44 == 1
    list[j++] = SSF_TLS_SIG_MLDSA44;
#endif
#if SSF_MLDSA_CONFIG_ENABLE_65 == 1
    list[j++] = SSF_TLS_SIG_MLDSA65;
#endif
#if SSF_MLDSA_CONFIG_ENABLE_87 == 1
    list[j++] = SSF_TLS_SIG_MLDSA87;
#endif
    SSF_ASSERT((j == (SSF_TLSC_MLDSA_CH_EXTRA / 2u)) && (n > (2u * j)));
    for (i = 0; i < (n / 2u); i++)
    {
        scheme = _UT_GET16(&ch.extData[si][2u + (2u * i)]);
        if (i < j) SSF_ASSERT(scheme == list[i]);
        else SSF_ASSERT((scheme & 0xFF00u) != 0x0900u);
    }
    t->close(t);
    SSFTLSCDeInit(s);

    SSF_ASSERT(SSFRTCInit());
    SSF_ASSERT(SSFRTCSet(SSF_TLSC_UT_ML_NOW));
    for (i = 0; i < (sizeof(traces) / sizeof(traces[0])); i++)
    {
        const SSFTLSCUTMldsaTrace_t *tr = &traces[i];

#if !_UT_TLSC_PQ_ONLY
        /* ---- L2: the handshake completes; a request with no client key gets an empty ---- */
        /* ---- Certificate                                                              ---- */
        SSF_ASSERT(_UTMlReplay(tr, SSF_TLSC_UT_ML_INTACT, 0u, SSF_TLSC_UT_ML_NO_KEY, 0u) == 0u);
        SSF_ASSERT(!_UTZero(tr->cliSeed, SSF_MLDSA_SEED_SIZE));
        /* ---- A clock one second before SSF_TLSC_CONFIG_MIN_TRUSTED_UNIX_SEC is no trusted ---- */
        /* ---- time: the handshake stops. At it, the clock is trusted: not yet valid        ---- */
        SSF_ASSERT(SSFRTCSet(SSF_TLSC_CONFIG_MIN_TRUSTED_UNIX_SEC - 1u));
        SSF_ASSERT(_UTMlReplay(tr, SSF_TLSC_UT_ML_INTACT, 0u, SSF_TLSC_UT_ML_NO_KEY, 0u) ==
                   SSF_TLS_ALERT_INTERNAL_ERROR);
        SSF_ASSERT(SSFRTCSet(SSF_TLSC_CONFIG_MIN_TRUSTED_UNIX_SEC));
        SSF_ASSERT(_UTMlReplay(tr, SSF_TLSC_UT_ML_INTACT, 0u, SSF_TLSC_UT_ML_NO_KEY, 0u) ==
                   SSFTLSRecChainAlert(SSF_X509_VERIFY_ERR_NOT_YET_VALID));
        SSF_ASSERT(SSFRTCSet(SSF_TLSC_UT_ML_NOW));
#if SSF_TLSC_CONFIG_MLDSA == 2u
        /* ---- L6: mutual TLS with the key as its seed, and as its expanded key with the ---- */
        /* ---- flight cut to a small record limit                                        ---- */
        SSF_ASSERT(_UTMlReplay(tr, SSF_TLSC_UT_ML_INTACT, 0u, SSF_TLSC_UT_ML_SEED, 0u) == 0u);
        SSF_ASSERT(_UTMlReplay(tr, SSF_TLSC_UT_ML_INTACT, 0u, SSF_TLSC_UT_ML_EXPANDED, 601u) ==
                   0u);
#endif
        /* ---- L4: changed flights, each refused at the signature it breaks (the server ---- */
        /* ---- Finished, never reached, would fail with the same alert)                ---- */
        SSF_ASSERT(_UTMlReplay(tr, SSF_TLSC_UT_ML_SIG_BIT, 0u, SSF_TLSC_UT_ML_NO_KEY, 0u) ==
                   SSF_TLS_ALERT_DECRYPT_ERROR);
        SSF_ASSERT(!_utMlSigAccepted);
        SSF_ASSERT(_UTMlReplay(tr, SSF_TLSC_UT_ML_SIG_SHORT, 0u, SSF_TLSC_UT_ML_NO_KEY, 0u) ==
                   SSF_TLS_ALERT_DECRYPT_ERROR);
        SSF_ASSERT(!_utMlSigAccepted);
        SSF_ASSERT(_UTMlReplay(tr, SSF_TLSC_UT_ML_SIG_LONG, 0u, SSF_TLSC_UT_ML_NO_KEY, 0u) ==
                   SSF_TLS_ALERT_DECRYPT_ERROR);
        SSF_ASSERT(!_utMlSigAccepted);
        SSF_ASSERT(_UTMlReplay(tr, SSF_TLSC_UT_ML_CONTENT, 0u, SSF_TLSC_UT_ML_NO_KEY, 0u) ==
                   SSF_TLS_ALERT_DECRYPT_ERROR);
        SSF_ASSERT(!_utMlSigAccepted);
        SSF_ASSERT(_UTMlReplay(tr, SSF_TLSC_UT_ML_CHAIN_SIG, 0u, SSF_TLSC_UT_ML_NO_KEY, 0u) ==
                   SSF_TLS_ALERT_BAD_CERTIFICATE);
        SSF_ASSERT(!_utMlSigAccepted);
        SSF_ASSERT(_UTMlReplay(tr, SSF_TLSC_UT_ML_ANCHOR, 0u, SSF_TLSC_UT_ML_NO_KEY, 0u) ==
                   SSF_TLS_ALERT_UNKNOWN_CA);
        SSF_ASSERT(!_utMlSigAccepted);
        /* Another set's scheme (built or not), a classical one, or one past the three */
        for (j = 0; j < (sizeof(all) / sizeof(all[0])); j++)
        {
            if (all[j] == tr->scheme) continue;
            SSF_ASSERT(_UTMlReplay(tr, SSF_TLSC_UT_ML_SCHEME, all[j], SSF_TLSC_UT_ML_NO_KEY,
                                   0u) == SSF_TLS_ALERT_ILLEGAL_PARAMETER);
        }
        SSF_ASSERT(_UTMlReplay(tr, SSF_TLSC_UT_ML_SCHEME, SSF_TLS_SIG_ED25519,
                               SSF_TLSC_UT_ML_NO_KEY, 0u) == SSF_TLS_ALERT_ILLEGAL_PARAMETER);
        SSF_ASSERT(_UTMlReplay(tr, SSF_TLSC_UT_ML_SCHEME, 0x0907u, SSF_TLSC_UT_ML_NO_KEY, 0u) ==
                   SSF_TLS_ALERT_ILLEGAL_PARAMETER);

#endif /* !_UT_TLSC_PQ_ONLY */
        /* ---- L6: the scheme for a CertificateRequest is the key's own set's, if listed ---- */
        list[0] = SSF_TLS_SIG_ECDSA_SECP256R1_SHA256;
        list[1] = tr->scheme;
        n = _UTMlCertReq(body, list, 2u);
        SSF_ASSERT(_SSFTLSCChooseClientSchemeForTest(body, n, tr->keyType, &scheme, &alert));
        SSF_ASSERT(scheme == ((SSF_TLSC_CONFIG_MLDSA == 2u) ? tr->scheme : 0u));
        k = 0;
        for (j = 0; j < (sizeof(all) / sizeof(all[0])); j++)
        {
            if (all[j] != tr->scheme) list[k++] = all[j];
        }
        list[k++] = SSF_TLS_SIG_ED25519;
        n = _UTMlCertReq(body, list, k);
        SSF_ASSERT(_SSFTLSCChooseClientSchemeForTest(body, n, tr->keyType, &scheme, &alert));
        SSF_ASSERT(scheme == 0u);
    }
    SSFRTCDeInit();

#if SSF_TLSC_CONFIG_MLDSA == 2u
    /* ---- L6: SSFTLSCSetClientCert refuses a key that is not the certificate's ---- */
    {
        static SSFPKey_t key;
        static uint8_t seed[SSF_MLDSA_SEED_SIZE];
        const SSFTLSCUTMldsaTrace_t *tr = &traces[0];

        SSFTLSCInit(s, &_utFake, NULL);
        SSF_ASSERT(SSFPKeyFromMLDSA(tr->keyType, tr->cliSeed, sizeof(seed), &key));
        SSF_ASSERT(_SSFTLSCUTSetOne(s, tr->cliCert, tr->cliCertLen, &key));
        SSF_ASSERT(_SSFTLSCUTSetOne(s, tr->root, tr->rootLen, &key) == false);
        SSF_ASSERT(_SSFTLSCUTSetOne(s, _utClientEd25519Cert, sizeof(_utClientEd25519Cert),
                                    &key) == false);
        memcpy(seed, tr->cliSeed, sizeof(seed));
        seed[0] ^= 0x01u;                                    /* Another key of the same set */
        SSF_ASSERT(SSFPKeyFromMLDSA(tr->keyType, seed, sizeof(seed), &key));
        SSF_ASSERT(_SSFTLSCUTSetOne(s, tr->cliCert, tr->cliCertLen, &key) == false);
        SSF_ASSERT(SSFPKeyDecodeDER(_utClientEd25519Key, sizeof(_utClientEd25519Key), &key));
        SSF_ASSERT(_SSFTLSCUTSetOne(s, tr->cliCert, tr->cliCertLen, &key) == false);
        /* Two sets built? */
        if ((sizeof(traces) / sizeof(traces[0])) > 1u)
        {
            /* Yes, a certificate's own seed under the other set's type is another key */
            const SSFTLSCUTMldsaTrace_t *other = &traces[1];

            if (other->keyType != tr->keyType)
            {
                SSF_ASSERT(SSFPKeyFromMLDSA(other->keyType, tr->cliSeed, sizeof(seed), &key));
                SSF_ASSERT(_SSFTLSCUTSetOne(s, tr->cliCert, tr->cliCertLen, &key) == false);
            }
        }
        /* The chain's own signature scheme must be one the server accepts for certificates: */
        /* signature_algorithms_cert when sent, else signature_algorithms (RFC 8446 4.2.3)  */
        for (i = 0; i < (sizeof(traces) / sizeof(traces[0])); i++)
        {
            tr = &traces[i];
            SSF_ASSERT(SSFPKeyFromMLDSA(tr->keyType, tr->cliSeed, sizeof(seed), &key));
            SSF_ASSERT(_SSFTLSCUTSetOne(s, tr->cliCert, tr->cliCertLen, &key));
            list[0] = tr->scheme;
            n = _UTMlCertReq(body, list, 1u);
            SSF_ASSERT(_SSFTLSCChooseClientSchemeChainForTest(s, body, n, false, 0u, &scheme,
                                                              &alert));
            SSF_ASSERT(scheme == tr->scheme);
            /* signature_algorithms_cert with every ML-DSA scheme but the chain's */
            k = 0;
            for (j = 0; j < (sizeof(all) / sizeof(all[0])); j++)
            {
                if (all[j] != tr->scheme) list[k++] = all[j];
            }
            list[k++] = SSF_TLS_SIG_ED25519;
            body[n] = 0u; body[n + 1u] = 50u;
            body[n + 2u] = 0u; body[n + 3u] = (uint8_t)(2u + (2u * k));
            body[n + 4u] = 0u; body[n + 5u] = (uint8_t)(2u * k);
            for (j = 0; j < k; j++)
            {
                body[n + 6u + (2u * j)] = (uint8_t)(list[j] >> 8);
                body[n + 7u + (2u * j)] = (uint8_t)list[j];
            }
            body[2] = (uint8_t)(body[2] + 6u + (2u * k));
            n += (6u + (2u * k));
            SSF_ASSERT(_SSFTLSCChooseClientSchemeChainForTest(s, body, n, false, 0u, &scheme,
                                                              &alert));
            SSF_ASSERT(scheme == 0u);
        }
        SSFPKeyWipe(&key);
        SSFTLSCDeInit(s);
    }
#endif
}
#else /* SSF_TLSC_CONFIG_MLDSA */
/* --------------------------------------------------------------------------------------------- */
/* SSF_TLSC_CONFIG_MLDSA 0: no ML-DSA scheme is offered or matches any key.                      */
/* --------------------------------------------------------------------------------------------- */
static void _SSFTLSCUTMldsa(void)
{
    SSFTLSCSession_t *s = &_utSession2;
    SSFNetTransport_t *t = &s->transport;
    SSFTLSCUTClientHello_t ch;
    size_t n;
    size_t i;
    uint16_t k;
    int si;

    SSFTLSCInit(s, &_utFake, NULL);
    SSFTLSCSetUnauthenticated(s, true);
    _utFakeInLen = 0;
    _utFakeInPos = 0;
    _utFakeOutLen = 0;
    SSF_ASSERT(t->open(t, "server", sizeof("server"), 443u));
    for (k = 0; (k < 20u) && (_utFakeOutLen == 0u); k++) (void)t->pollOpen(t);
    SSF_ASSERT(_utFakeOutLen > 0u);
    _SSFTLSCUTParseClientHello(_utFakeOut, _UTOutRecordLen(0u), &ch);
    si = _SSFTLSCUTFindExt(&ch, SSF_TLS_EXT_SIGNATURE_ALGS);
    SSF_ASSERT(si >= 0);
    n = _UT_GET16(ch.extData[si]);
    for (i = 0; i < (n / 2u); i++)
    {
        SSF_ASSERT((_UT_GET16(&ch.extData[si][2u + (2u * i)]) & 0xFF00u) != 0x0900u);
    }
    t->close(t);
    SSFTLSCDeInit(s);
    SSF_ASSERT(SSF_TLSC_MLDSA_CH_EXTRA == 0u);
}
#endif /* SSF_TLSC_CONFIG_MLDSA */

/* --------------------------------------------------------------------------------------------- */
/* Exporter with SHA-384, at the largest length, and its preconditions.                          */
/* --------------------------------------------------------------------------------------------- */
static void _SSFTLSCUTExporter(void)
{
    /* TLS-Exporter (RFC 8446 7.5) over secret bytes 0x00..0x2F with SHA-384, from Python hmac */
    static const uint8_t keyMaterial384[128] = {
        0xbc, 0xd8, 0x4f, 0x94, 0x8e, 0xc2, 0x76, 0x4f, 0x1e, 0x60, 0xfb, 0x85,
        0x11, 0xcc, 0x3b, 0xfc, 0xaa, 0x2b, 0xdd, 0x5b, 0x3f, 0x90, 0x58, 0x5d,
        0x3c, 0xfa, 0xce, 0xb8, 0x3c, 0x4a, 0x61, 0x68, 0xb7, 0xc0, 0x15, 0x1e,
        0x32, 0x71, 0x80, 0xec, 0x42, 0x8e, 0x6d, 0xba, 0x90, 0x0a, 0x16, 0x4a,
        0xea, 0x86, 0x94, 0xd2, 0xfd, 0x23, 0xf5, 0x9f, 0x1b, 0xc9, 0x75, 0xcf,
        0x4e, 0xff, 0x60, 0x10, 0x8d, 0x9e, 0xc6, 0xcc, 0x2e, 0xd5, 0x23, 0x5d,
        0x32, 0x5f, 0xa0, 0x66, 0x44, 0xa2, 0xfe, 0xcc, 0x07, 0x30, 0x70, 0xbe,
        0xf3, 0x33, 0x3e, 0xf8, 0x82, 0x60, 0x41, 0x40, 0xb6, 0x5f, 0x9f, 0xce,
        0x38, 0x24, 0xa2, 0xb4, 0x72, 0x42, 0xf9, 0xae, 0x22, 0xc3, 0xfd, 0x66,
        0xbc, 0x27, 0xb9, 0xc6, 0xf5, 0x49, 0x5e, 0x2f, 0xc0, 0xc3, 0x0a, 0xee,
        0x9e, 0x4f, 0xa2, 0x7b, 0x84, 0x97, 0x56, 0x42
    };
    /* The last 16 of 255 bytes for label "x", no context */
    static const uint8_t maxTail384[16] = {
        0x23, 0xaf, 0x0c, 0x9d, 0x78, 0xdc, 0xac, 0xe4, 0x41, 0xb5, 0xff, 0xf5,
        0x5c, 0xc7, 0x05, 0x6a
    };
    static const uint8_t eapType[1] = { 0x0Du };
    static char longLabel[251];
    static uint8_t exp[256];
    SSFTLSCSession_t *s = &_utSession2;
    SSFNetTransport_t *t = &s->transport;
    uint8_t i;

    _UTAppSession(s);
    s->rec.hash = SSF_HMAC_HASH_SHA384;
    s->rec.hashLen = 48u;
    for (i = 0; i < 48u; i++) s->rec.exporterMasterSecret[i] = i;

    /* ---- SHA-384 key material, and the largest output ---- */
    SSF_ASSERT(SSFTLSCExportKeyingMaterial(s, "EXPORTER_EAP_TLS_Key_Material", eapType,
                                           sizeof(eapType), exp, 128u));
    SSF_ASSERT(memcmp(exp, keyMaterial384, sizeof(keyMaterial384)) == 0);
    memset(exp, 0xA5, sizeof(exp));
    SSF_ASSERT(SSFTLSCExportKeyingMaterial(s, "x", NULL, 0, exp, 255u));
    SSF_ASSERT(memcmp(&exp[255u - 16u], maxTail384, sizeof(maxTail384)) == 0);
    SSF_ASSERT(exp[255] == 0xA5u);                                     /* Nothing past outLen */

    /* ---- A label of 249 characters is the longest ---- */
    memset(longLabel, 'a', sizeof(longLabel));
    longLabel[249] = '\0';
    SSF_ASSERT(SSFTLSCExportKeyingMaterial(s, longLabel, NULL, 0, exp, 32u));

    /* ---- DBC ---- */
    longLabel[249] = 'a';
    longLabel[250] = '\0';
    SSF_ASSERT_TEST(SSFTLSCExportKeyingMaterial(s, longLabel, NULL, 0, exp, 32u));
    SSF_ASSERT_TEST(SSFTLSCExportKeyingMaterial(NULL, "x", NULL, 0, exp, 32u));
    SSF_ASSERT_TEST(SSFTLSCExportKeyingMaterial(s, NULL, NULL, 0, exp, 32u));
    SSF_ASSERT_TEST(SSFTLSCExportKeyingMaterial(s, "", NULL, 0, exp, 32u));   /* R9-02 */
    SSF_ASSERT_TEST(SSFTLSCExportKeyingMaterial(s, "x", NULL, 1u, exp, 32u));
    SSF_ASSERT_TEST(SSFTLSCExportKeyingMaterial(s, "x", NULL, 0, NULL, 32u));
    SSF_ASSERT_TEST(SSFTLSCExportKeyingMaterial(s, "x", NULL, 0, exp, 0u));
    SSF_ASSERT_TEST(SSFTLSCExportKeyingMaterial(s, "x", NULL, 0, exp, 256u));
    {
        static SSFTLSCSession_t blank;

        SSF_ASSERT_TEST(SSFTLSCExportKeyingMaterial(&blank, "x", NULL, 0, exp, 32u));
    }
    t->close(t);
    SSFTLSCDeInit(s);
}

#if _UT_TLSC_P256_CLIENT && (SSF_TLSC_CONFIG_ALLOW_NO_SERVER_NAME == 1)
/* --------------------------------------------------------------------------------------------- */
/* Writes a self-signed P-256 serverAuth certificate naming sanStr to out; returns its length.   */
/* --------------------------------------------------------------------------------------------- */
static uint32_t _SSFTLSCUTSelfSigned(const char *sanStr, uint8_t *out, uint32_t outSize)
{
    static const uint8_t sigAlg[] = { 0x2Au, 0x86u, 0x48u, 0xCEu, 0x3Du, 0x04u, 0x03u, 0x02u };
    static const uint8_t keyAlg[] = { 0x2Au, 0x86u, 0x48u, 0xCEu, 0x3Du, 0x02u, 0x01u };
    static const uint8_t curve[] = { 0x2Au, 0x86u, 0x48u, 0xCEu, 0x3Du, 0x03u, 0x01u, 0x07u };
    static const uint8_t serial[] = { 0x01u };
    static uint8_t tbs[SSF_X509_CONFIG_MAX_CERT_SIZE];
    static SSFX509GenParams_t p;
    const char *san[2];
    uint8_t priv[SSF_ECDSA_MAX_PRIV_KEY_SIZE];
    uint8_t pub[SSF_ECDSA_MAX_PUB_KEY_SIZE];
    size_t pubLen;
    uint8_t hash[32];
    uint8_t sig[SSF_ECDSA_MAX_SIG_SIZE];
    size_t sigLen;
    uint32_t tbsLen;
    uint32_t certLen;

    SSF_REQUIRE(sanStr != NULL);
    SSF_REQUIRE(out != NULL);

    SSF_ASSERT(SSFECDSAKeyGen(SSF_EC_CURVE_P256, priv, sizeof(priv), pub, sizeof(pub), &pubLen));
    san[0] = sanStr;
    san[1] = NULL;
    memset(&p, 0, sizeof(p));
    p.version = 2u;
    p.serial = serial;
    p.serialLen = sizeof(serial);
    p.sigAlgOidRaw = sigAlg;
    p.sigAlgOidRawLen = sizeof(sigAlg);
    p.issuer.cn = "radius";
    p.subject.cn = "radius";
    p.notBefore = 1700000000ull;
    p.notAfter = 2000000000ull;
    p.pubKeyAlgOidRaw = keyAlg;
    p.pubKeyAlgOidRawLen = sizeof(keyAlg);
    p.ecCurveOidRaw = curve;
    p.ecCurveOidRawLen = sizeof(curve);
    p.pubKey = pub;
    p.pubKeyLen = (uint32_t)pubLen;
    p.pathLenConstraint = -1;
    p.addExtKeyUsage = true;
    p.ekuServerAuth = true;
    p.sanDNSNames = san;
    SSF_ASSERT(SSFX509EncodeTBS(tbs, sizeof(tbs), &p, &tbsLen));
    SSFSHA256(tbs, tbsLen, hash, sizeof(hash));
    SSF_ASSERT(SSFECDSASign(SSF_EC_CURVE_P256, priv, 32u, hash, sizeof(hash), sig,
                            sizeof(sig), &sigLen));
    SSF_ASSERT(SSFX509EncodeCert(out, outSize, &p, sig, (uint32_t)sigLen, &certLen));
    return certLen;
}

/* --------------------------------------------------------------------------------------------- */
/* Opens s to hostStr over the fake transport; returns true once its ClientHello is out.         */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFTLSCUTNoNameOpen(SSFTLSCSession_t *s, const char *hostStr, size_t hostSize)
{
    SSFNetTransport_t *t = &s->transport;
    uint16_t k;

    SSF_REQUIRE(s != NULL);
    SSF_REQUIRE(hostStr != NULL);

    _utFakeInLen = 0;
    _utFakeInPos = 0;
    _utFakeOutLen = 0;
    if (!t->open(t, hostStr, hostSize, 443u)) return false;
    for (k = 0; (k < 20u) && (_utFakeOutLen == 0u); k++) (void)t->pollOpen(t);
    return (_utFakeOutLen != 0u);
}

/* --------------------------------------------------------------------------------------------- */
/* No server name: opt-in only, no SNI, the chain verified and the name not matched.             */
/* --------------------------------------------------------------------------------------------- */
static void _SSFTLSCUTNoServerName(void)
{
    static SSFTLSCSession_t sess;
    static uint8_t cert[SSF_X509_CONFIG_MAX_CERT_SIZE];
    SSFTLSCSession_t *s = &sess;
    SSFNetTransport_t *t = &s->transport;
    SSFTLSRecTrustStore_t trust;
    const uint8_t *chain[1];
    uint32_t chainLen[1];
    SSFTLSCUTClientHello_t ch;
    SSFX509VerifyErr_t err;
    const uint64_t now = 1800000000ull;

    chainLen[0] = _SSFTLSCUTSelfSigned("radius.example", cert, sizeof(cert));
    chain[0] = cert;
    trust.caDer = chain;
    trust.caDerLen = chainLen;
    trust.count = 1u;
    SSFTLSCInit(s, &_utFake, &trust);

    /* ---- Without the opt-in an empty server name is refused ---- */
    SSF_ASSERT(t->open(t, "", sizeof(""), 443u) == false);
    SSF_ASSERT(SSFTLSCGetHandshakeState(s) == SSF_TLSC_HS_IDLE);

    /* ---- With it the session opens, and the ClientHello carries no server_name ---- */
    SSFTLSCSetNoServerName(s, true);
    SSF_ASSERT(_SSFTLSCUTNoNameOpen(s, "", sizeof("")));
    _SSFTLSCUTParseClientHello(_utFakeOut, _UTOutRecordLen(0u), &ch);
    SSF_ASSERT(_SSFTLSCUTFindExt(&ch, SSF_TLS_EXT_SERVER_NAME) < 0);
    SSF_ASSERT(_SSFTLSCUTFindExt(&ch, SSF_TLS_EXT_KEY_SHARE) >= 0);
    SSF_ASSERT_TEST(SSFTLSCSetNoServerName(s, false));                 /* Only when idle */

    /* ---- The chain is verified without a name match; expiry still fails it ---- */
    SSF_ASSERT(_SSFTLSCVerifyChainForTest(s, chain, chainLen, 1u, true, now, &err));
    SSF_ASSERT(err.code == SSF_X509_VERIFY_OK);
    SSF_ASSERT(_SSFTLSCVerifyChainForTest(s, chain, chainLen, 1u, true, 2000000001ull, &err) == false);
    SSF_ASSERT(err.code == SSF_X509_VERIFY_ERR_EXPIRED);
    t->close(t);

    /* ---- A server name, when given, is still matched with the opt-in set ---- */
    SSF_ASSERT(_SSFTLSCUTNoNameOpen(s, "other.example", sizeof("other.example")));
    SSF_ASSERT(_SSFTLSCVerifyChainForTest(s, chain, chainLen, 1u, true, now, &err) == false);
    SSF_ASSERT(err.code == SSF_X509_VERIFY_ERR_HOSTNAME);
    t->close(t);
    SSF_ASSERT(_SSFTLSCUTNoNameOpen(s, "radius.example", sizeof("radius.example")));
    _SSFTLSCUTParseClientHello(_utFakeOut, _UTOutRecordLen(0u), &ch);
    SSF_ASSERT(_SSFTLSCUTFindExt(&ch, SSF_TLS_EXT_SERVER_NAME) >= 0);
    SSF_ASSERT(_SSFTLSCVerifyChainForTest(s, chain, chainLen, 1u, true, now, &err));
    SSF_ASSERT(err.code == SSF_X509_VERIFY_OK);
    t->close(t);

    /* ---- Opting back out refuses an empty server name again ---- */
    SSFTLSCSetNoServerName(s, false);
    SSF_ASSERT(t->open(t, "", sizeof(""), 443u) == false);
    SSF_ASSERT(SSFTLSCGetHandshakeState(s) == SSF_TLSC_HS_IDLE);

    /* ---- DBC ---- */
    {
        static SSFTLSCSession_t blank;

        SSF_ASSERT_TEST(SSFTLSCSetNoServerName(NULL, true));
        SSF_ASSERT_TEST(SSFTLSCSetNoServerName(&blank, true));
    }
    SSFTLSCDeInit(s);
}

#if SSF_TLSC_CONFIG_ALLOW_VALIDITY_OPT_OUT == 1
/* --------------------------------------------------------------------------------------------- */
/* Verifies chain with the session's policy; returns 1 ok, 0 chain failed, -1 refused (no time). */
/* --------------------------------------------------------------------------------------------- */
static int _SSFTLSCUTPolicyVerify(SSFTLSCSession_t *s, const uint8_t **chain,
                                  const uint32_t *chainLen, bool nowValid, uint64_t now,
                                  SSFX509VerifyCode_t *codeOut)
{
    SSFX509VerifyErr_t err;
    bool ok;

    SSF_REQUIRE(codeOut != NULL);

    _utWarn[0] = 0;
    err.code = SSF_X509_VERIFY_ERR_PARSE;
    ok = _SSFTLSCVerifyChainForTest(s, chain, chainLen, 1u, nowValid, now, &err);
    *codeOut = err.code;
    if (ok) return 1;
    return (err.code == SSF_X509_VERIFY_OK) ? -1 : 0;
}

/* --------------------------------------------------------------------------------------------- */
/* Validity policy: ALWAYS (default), IF_TIME_KNOWN and NEVER, with and without a trusted time.  */
/* --------------------------------------------------------------------------------------------- */
static void _SSFTLSCUTValidityPolicy(void)
{
    static SSFTLSCSession_t sess;
    static uint8_t cert[SSF_X509_CONFIG_MAX_CERT_SIZE];
    SSFTLSCSession_t *s = &sess;
    SSFNetTransport_t *t = &s->transport;
    SSFTLSRecTrustStore_t trust;
    const uint8_t *chain[1];
    uint32_t chainLen[1];
    SSFX509VerifyCode_t code;
    const uint64_t now = 1800000000ull;          /* Inside 1700000000..2000000000 */
    const uint64_t late = 2000000001ull;         /* Expired */
    const uint64_t early = 1690000000ull;        /* Not yet valid */

    chainLen[0] = _SSFTLSCUTSelfSigned("radius.example", cert, sizeof(cert));
    chain[0] = cert;
    trust.caDer = chain;
    trust.caDerLen = chainLen;
    trust.count = 1u;
    SSFTLSCInit(s, &_utFake, &trust);
    SSFTLSCSetTrace(s, _SSFTLSCUTWarnTrace, NULL);
    SSF_ASSERT(_SSFTLSCUTNoNameOpen(s, "radius.example", sizeof("radius.example")));

    /* ---- Default ALWAYS: no trusted time refuses, dates are checked ---- */
    SSF_ASSERT(_SSFTLSCUTPolicyVerify(s, chain, chainLen, false, 0, &code) == -1);
    SSF_ASSERT(_SSFTLSCUTIsWarned("No trusted time"));
    SSF_ASSERT(_SSFTLSCUTPolicyVerify(s, chain, chainLen, true, now, &code) == 1);
    SSF_ASSERT(_utWarn[0] == 0);
    SSF_ASSERT(_SSFTLSCUTPolicyVerify(s, chain, chainLen, true, late, &code) == 0);
    SSF_ASSERT(code == SSF_X509_VERIFY_ERR_EXPIRED);
    SSF_ASSERT(_SSFTLSCUTPolicyVerify(s, chain, chainLen, true, early, &code) == 0);
    SSF_ASSERT(code == SSF_X509_VERIFY_ERR_NOT_YET_VALID);

    /* ---- Set only when idle ---- */
    SSF_ASSERT_TEST(SSFTLSCSetValidityPolicy(s, SSF_TLSC_VALIDITY_NEVER));
    t->close(t);

    /* ---- IF_TIME_KNOWN: no time skips the dates with a warning, a known time checks them ---- */
    SSFTLSCSetValidityPolicy(s, SSF_TLSC_VALIDITY_IF_TIME_KNOWN);
    SSF_ASSERT(_SSFTLSCUTNoNameOpen(s, "radius.example", sizeof("radius.example")));
    SSF_ASSERT(_SSFTLSCUTPolicyVerify(s, chain, chainLen, false, 0, &code) == 1);
    SSF_ASSERT(_SSFTLSCUTIsWarned("NOT checked"));
    SSF_ASSERT(_SSFTLSCUTPolicyVerify(s, chain, chainLen, false, late, &code) == 1);
    SSF_ASSERT(_SSFTLSCUTPolicyVerify(s, chain, chainLen, true, now, &code) == 1);
    SSF_ASSERT(_utWarn[0] == 0);
    SSF_ASSERT(_SSFTLSCUTPolicyVerify(s, chain, chainLen, true, late, &code) == 0);
    SSF_ASSERT(code == SSF_X509_VERIFY_ERR_EXPIRED);
    SSF_ASSERT(_SSFTLSCUTPolicyVerify(s, chain, chainLen, true, early, &code) == 0);
    SSF_ASSERT(code == SSF_X509_VERIFY_ERR_NOT_YET_VALID);
    t->close(t);

    /* ---- NEVER: dates are never checked, with a warning; kept across connections ---- */
    SSFTLSCSetValidityPolicy(s, SSF_TLSC_VALIDITY_NEVER);
    SSF_ASSERT(_SSFTLSCUTNoNameOpen(s, "radius.example", sizeof("radius.example")));
    SSF_ASSERT(_SSFTLSCUTPolicyVerify(s, chain, chainLen, false, 0, &code) == 1);
    SSF_ASSERT(_SSFTLSCUTIsWarned("NOT checked"));
    SSF_ASSERT(_SSFTLSCUTPolicyVerify(s, chain, chainLen, true, late, &code) == 1);
    SSF_ASSERT(_SSFTLSCUTIsWarned("NOT checked"));
    SSF_ASSERT(_SSFTLSCUTPolicyVerify(s, chain, chainLen, true, early, &code) == 1);
    SSF_ASSERT(_SSFTLSCUTPolicyVerify(s, chain, chainLen, true, now, &code) == 1);
    t->close(t);
    SSF_ASSERT(_SSFTLSCUTNoNameOpen(s, "radius.example", sizeof("radius.example")));
    SSF_ASSERT(_SSFTLSCUTPolicyVerify(s, chain, chainLen, true, late, &code) == 1);
    t->close(t);

    /* ---- NEVER still checks everything else: the server name ---- */
    SSF_ASSERT(_SSFTLSCUTNoNameOpen(s, "other.example", sizeof("other.example")));
    SSF_ASSERT(_SSFTLSCUTPolicyVerify(s, chain, chainLen, false, 0, &code) == 0);
    SSF_ASSERT(code == SSF_X509_VERIFY_ERR_HOSTNAME);
    t->close(t);

    /* ---- NEVER still checks everything else: an unknown issuer ---- */
    {
        static uint8_t other[SSF_X509_CONFIG_MAX_CERT_SIZE];
        const uint8_t *otherChain[1];
        uint32_t otherLen[1];

        otherLen[0] = _SSFTLSCUTSelfSigned("radius.example", other, sizeof(other));
        otherChain[0] = other;
        SSF_ASSERT(_SSFTLSCUTNoNameOpen(s, "radius.example", sizeof("radius.example")));
        SSF_ASSERT(_SSFTLSCUTPolicyVerify(s, otherChain, otherLen, true, late, &code) == 0);
        SSF_ASSERT(code == SSF_X509_VERIFY_ERR_UNKNOWN_CA);
        t->close(t);
    }

    /* ---- Back to ALWAYS ---- */
    SSFTLSCSetValidityPolicy(s, SSF_TLSC_VALIDITY_ALWAYS);
    SSF_ASSERT(_SSFTLSCUTNoNameOpen(s, "radius.example", sizeof("radius.example")));
    SSF_ASSERT(_SSFTLSCUTPolicyVerify(s, chain, chainLen, false, 0, &code) == -1);
    SSF_ASSERT(_SSFTLSCUTPolicyVerify(s, chain, chainLen, true, late, &code) == 0);
    t->close(t);

    /* ---- DBC ---- */
    {
        static SSFTLSCSession_t blank;

        SSF_ASSERT_TEST(SSFTLSCSetValidityPolicy(NULL, SSF_TLSC_VALIDITY_NEVER));
        SSF_ASSERT_TEST(SSFTLSCSetValidityPolicy(&blank, SSF_TLSC_VALIDITY_NEVER));
        SSF_ASSERT_TEST(SSFTLSCSetValidityPolicy(s, SSF_TLSC_VALIDITY_MAX));
    }
    SSFTLSCDeInit(s);
}
#endif /* SSF_TLSC_CONFIG_ALLOW_VALIDITY_OPT_OUT */
#endif /* _UT_TLSC_P256_CLIENT && SSF_TLSC_CONFIG_ALLOW_NO_SERVER_NAME */

/* --------------------------------------------------------------------------------------------- */
/* Performs the ssftlsc unit test.                                                               */
/* --------------------------------------------------------------------------------------------- */
void SSFTLSCUnitTest(void)
{
    SSFNetTransport_t *t = &_utSession.transport;
    static SSFTLSCUTFd_t l;           /* static: survives SSF_ASSERT_TEST's longjmp */
    static SSFTLSCUTFd_t peer;
    uint16_t port;
    uint16_t deadPort;
    static uint8_t buf[SSF_TLS_RECORD_HEADER_SIZE + SSF_TLSC_CH_SIZE];   /* Holds a ClientHello */
    size_t n;
    SSFNetIOResult_t r;

    _SSFTLSCUTScrub();
    _SSFTLSCUTParseCertificate();
    _SSFTLSCUTParseCertificateVerify();
    _SSFTLSCUTParseEncryptedExtensions();
    _SSFTLSCUTParseCertificateRequest();
    _SSFTLSCUTPostHandshake();
    _SSFTLSCUTAppData();
    _SSFTLSCUTPeerCloseNotify();
    _SSFTLSCUTClientHelloSent();
    _SSFTLSCUTIPLiteral();
    _SSFTLSCUTSchemeMatchesKey();
    _SSFTLSCUTSaveLeafKey();
    _SSFTLSCUTChainAlert();
    _SSFTLSCUTExporter();
#if _UT_TLSC_P256_CLIENT && (SSF_TLSC_CONFIG_ALLOW_NO_SERVER_NAME == 1)
    _SSFTLSCUTNoServerName();
#if SSF_TLSC_CONFIG_ALLOW_VALIDITY_OPT_OUT == 1
    _SSFTLSCUTValidityPolicy();
#endif
#endif

    /* ---- Init: the session is a transport over ssfnetsock ---- */
    SSFNetSockInit(&_utSock, SSF_NETSOCK_TYPE_TCP);                 /* Also starts Winsock for the listener below */
    SSFTLSCInit(&_utSession, &_utSock.transport, NULL);
    SSF_ASSERT((void *)t == (void *)&_utSession);
    SSF_ASSERT(SSFTLSCGetHandshakeState(&_utSession) == SSF_TLSC_HS_IDLE);
    SSF_ASSERT(t->pollOpen(t) == SSF_NET_IO_ERROR);           /* Not opened */
    SSF_ASSERT(t->send(t, buf, 1, &n) == SSF_NET_IO_ERROR);   /* Not connected */
    SSF_ASSERT(t->recv(t, buf, sizeof(buf), &n) == SSF_NET_IO_ERROR);
    SSF_ASSERT(t->shutdown(t) == SSF_NET_IO_ERROR);           /* Not connected */
    t->close(t);                                              /* Close when idle is harmless */
    SSF_ASSERT(SSFTLSCGetHandshakeState(&_utSession) == SSF_TLSC_HS_IDLE);
    SSF_ASSERT_TEST(SSFTLSCInit(&_utSession, &_utSock.transport, NULL)); /* Already inited */
    {
        SSFNetTransport_t noShutdown = _utSock.transport;     /* shutdown() is passed through */

        noShutdown.shutdown = NULL;
        SSF_ASSERT_TEST(SSFTLSCInit(&_utSession2, &noShutdown, NULL));
    }

    /* ---- Rejected arguments ---- */
    l = _SSFTLSCUTListen(&port);
    SSF_ASSERT(t->open(t, "", 1, port) == false);
    SSF_ASSERT(t->open(t, "127.0.0.1", sizeof("127.0.0.1"), 0) == false);
    SSF_ASSERT(t->open(t, "127.0.0.1", 4, port) == false);    /* Not terminated within size */
    SSF_ASSERT(SSFTLSCGetHandshakeState(&_utSession) == SSF_TLSC_HS_IDLE);

    /* ---- Fail closed: with no trust anchors open() refuses and sends nothing ---- */
    SSF_ASSERT(t->open(t, "localhost", sizeof("localhost"), port) == false);
    SSF_ASSERT(SSFTLSCGetHandshakeState(&_utSession) == SSF_TLSC_HS_IDLE);
    SSF_ASSERT(_SSFTLSCUTConnectArrives(l) == false);
    t->close(t);
    {
        SSFTLSRecTrustStore_t empty = { NULL, NULL, 0 };         /* Non-NULL store, no anchors */
        SSFNetTransport_t *t2 = &_utSession2.transport;

        SSFTLSCInit(&_utSession2, &_utSock.transport, &empty);
        SSF_ASSERT(t2->open(t2, "localhost", sizeof("localhost"), port) == false);
        SSF_ASSERT(_SSFTLSCUTConnectArrives(l) == false);
        SSFTLSCDeInit(&_utSession2);
    }
#if _UT_TLSC_EC_CLIENT
    _SSFTLSCUTClientCert();
#endif
#if _UT_TLSC_NOSIGN_EC || _UT_TLSC_NOSIGN_RSA
    _SSFTLSCUTClientCertNoSign();
#endif
#if _UT_TLSC_P256_CLIENT
    _SSFTLSCUTSendFlight();
#endif
#if _UT_TLSC_EC_GROUPS && !_UT_TLSC_PQ_ONLY      /* ServerHellos for ClientHello1's X25519 share */
    _SSFTLSCUTServerHelloExts();
#endif
#if !_UT_TLSC_PQ_ONLY
    _SSFTLSCUTServerHelloVersion();
#endif
    _SSFTLSCUTHybridClientHello();
    _SSFTLSCUTHybridServerHello();
    _SSFTLSCUTCookieOnlyHrr();
#if _UT_TLSC_HYBRIDS
    _SSFTLSCUTHybridHrr();
#endif
#if SSF_TLSC_CONFIG_GROUP_X25519MLKEM768 == 2u
    _SSFTLSCUTPqTrace();
#endif
#if (SSF_TLSC_CONFIG_GROUP_SECP256R1MLKEM768 != 0u) || \
    (SSF_TLSC_CONFIG_GROUP_SECP384R1MLKEM1024 != 0u)
    _SSFTLSCUTHybridTrace();
#endif
    _SSFTLSCUTMldsa();
#if _UT_TLSC_EC_GROUPS && !_UT_TLSC_PQ_ONLY
    _SSFTLSCUTServerHelloChecks();
#endif
    _SSFTLSCUTPlainOverflow();
    _SSFTLSCUTRecordTypeFirst();
    _SSFTLSCUTMidHandshakeRecords();
    _SSFTLSCUTRecordContent();
#if _UT_TLSC_TRACES && !_UT_TLSC_PQ_ONLY        /* Their ClientHellos offer X25519 shares */
    _SSFTLSCUTRfc8448Simple();
    _SSFTLSCUTRfc8448Compat();
    _SSFTLSCUTRfc8448Hrr();
    _SSFTLSCUTRfc8448ClientAuth();
    _SSFTLSCUTServerFlightNegative();
    _SSFTLSCUTOneRecvBuffer();
    _SSFTLSCUTEmptyRecordFlood();
#endif /* _UT_TLSC_TRACES */
#if _UT_TLSC_P256_CLIENT && _UT_TLSC_RSA_CLIENT
    _SSFTLSCUTClientChain();                           /* Also chooses RSA-PSS for an RSA key */
#endif
    _SSFTLSCUTAlpn();
#if _UT_TLSC_P256_CLIENT && (SSF_RSA_CONFIG_ENABLE_2048 == 1)
    _SSFTLSCUTTrustFromPEM();
#endif

    /* ---- Explicit opt-in to an unauthenticated connection, and back out ---- */
    SSFTLSCSetUnauthenticated(&_utSession, true);
    SSFTLSCSetUnauthenticated(&_utSession, false);
    SSF_ASSERT(t->open(t, "localhost", sizeof("localhost"), port) == false);
    SSF_ASSERT(_SSFTLSCUTConnectArrives(l) == false);
    SSFTLSCSetUnauthenticated(&_utSession, true);              /* For the transport tests below */

    /* ---- IPv4 only (ssfnet.h): an IPv6 literal is refused before any connection is made ---- */
    SSF_ASSERT(t->open(t, "::1", sizeof("::1"), port) == false);
    SSF_ASSERT(t->open(t, "fe80::1%eth0", sizeof("fe80::1%eth0"), port) == false);
    SSF_ASSERT(SSFTLSCGetHandshakeState(&_utSession) == SSF_TLSC_HS_IDLE);
    SSF_ASSERT(_SSFTLSCUTConnectArrives(l) == false);

    /* ---- Refused TCP connect ends in ERROR or CLOSED, and the session reopens ---- */
    deadPort = 0;
    {
        SSFTLSCUTFd_t d = _SSFTLSCUTListen(&deadPort);
        (void)SSF_TLSC_UT_CLOSE(d);
    }
    peer = SSF_TLSC_UT_INVALID;
    /* Connect started rather than refused at once? */
    if (t->open(t, "127.0.0.1", sizeof("127.0.0.1"), deadPort))
    {
        /* Yes, the poll reports the refusal */
        r = _SSFTLSCUTPoll(SSF_TLSC_UT_INVALID, &peer, SSF_TLSC_UT_WAIT_TICKS);
        SSF_ASSERT((r == SSF_NET_IO_ERROR) || (r == SSF_NET_IO_CLOSED));
        SSF_ASSERT(SSFTLSCGetHandshakeState(&_utSession) == SSF_TLSC_HS_ERROR);
        SSF_ASSERT_TEST(t->open(t, "127.0.0.1", sizeof("127.0.0.1"), port)); /* Not closed */
        SSFTLSCSetUnauthenticated(&_utSession, _utSession.allowUnauthenticated); /* Allowed */
        t->close(t);
    }
    SSF_ASSERT(SSFTLSCGetHandshakeState(&_utSession) == SSF_TLSC_HS_IDLE);

    /* ---- The handshake starts with a ClientHello with SNI; a hang-up ends it with CLOSED ---- */
    SSF_ASSERT(t->open(t, "localhost", sizeof("localhost"), port));
    SSF_ASSERT(SSFTLSCGetHandshakeState(&_utSession) == SSF_TLSC_HS_SEND_CH);
    peer = SSF_TLSC_UT_INVALID;
    r = _SSFTLSCUTPollUntilClientHello(l, &peer);
    SSF_ASSERT((r == SSF_NET_IO_WANT_READ) || (r == SSF_NET_IO_WANT_WRITE));
    SSF_ASSERT(SSFTLSCGetHandshakeState(&_utSession) == SSF_TLSC_HS_RECV_SH);
    SSF_ASSERT(peer != SSF_TLSC_UT_INVALID);
    {
        static uint8_t chRec[SSF_TLS_RECORD_HEADER_SIZE + SSF_TLSC_CH_SIZE];
        int got = (int)_SSFTLSCUTRecvRecord(peer, chRec, sizeof(chRec));   /* One whole record */
        const uint8_t *rec = chRec;
        size_t i;
        bool hasSni = false;

        SSF_ASSERT(got >= 9);
        SSF_ASSERT(rec[0] == SSF_TLS_CT_HANDSHAKE);           /* Record: handshake */
        SSF_ASSERT((rec[1] == 0x03u) && (rec[2] == 0x01u));   /* First record (RFC 9846 5.1) */
        SSF_ASSERT(rec[5] == SSF_TLS_HS_CLIENT_HELLO);
        for (i = 0; (i + sizeof("localhost") - 1u) <= (size_t)got; i++)
        { if (memcmp(&rec[i], "localhost", sizeof("localhost") - 1u) == 0) hasSni = true; }
        SSF_ASSERT(hasSni);

        /* SAFE-07: both ClientHello1 private keys are in ephemeralPrivKey and match key_share */
        {
            SSFTLSCUTClientHello_t ch;
            const uint8_t *ksd;
            int ks;
            size_t p;
            uint8_t pub[SSF_ECDSA_MAX_PUB_KEY_SIZE];
            size_t pubLen;
            bool gotX = false;
            bool gotP = false;

            SSF_ASSERT(sizeof(_utSession.ephemeralPrivKey) >= (32u + 48u));
            _SSFTLSCUTParseClientHello(rec, (size_t)got, &ch);
            ks = _SSFTLSCUTFindExt(&ch, SSF_TLS_EXT_KEY_SHARE);
            SSF_ASSERT(ks >= 0);
            ksd = ch.extData[ks];
            SSF_ASSERT((2u + (((size_t)ksd[0] << 8) | ksd[1])) == ch.extLen[ks]);
            for (p = 2u; p < ch.extLen[ks]; )
            {
                uint16_t g = (uint16_t)(((uint16_t)ksd[p] << 8) | ksd[p + 1u]);
                size_t kl = (((size_t)ksd[p + 2u] << 8) | ksd[p + 3u]);

                /* X25519 share? */
                if (g == SSF_TLS_GROUP_X25519)
                {
                    /* Yes, its private key is at [0] */
                    SSF_ASSERT(kl == 32u);
                    SSFX25519PubKeyFromPrivKey(_utSession.ephemeralPrivKey, pub);
                    SSF_ASSERT(memcmp(pub, &ksd[p + 4u], 32u) == 0);
                    gotX = true;
                }
                /* P-384 share? */
                else if (g == SSF_TLS_GROUP_SECP384R1)
                {
                    /* Yes, its private key is at [32] */
                    SSF_ASSERT(SSFECDSAPubKeyFromPrivKey(SSF_EC_CURVE_P384,
                                                         &_utSession.ephemeralPrivKey[32], 48u,
                                                         pub, sizeof(pub), &pubLen));
                    SSF_ASSERT((pubLen == kl) && (memcmp(pub, &ksd[p + 4u], kl) == 0));
                    gotP = true;
                }
                p += (4u + kl);
            }
            /* P-384 if built; neither with the hybrid share only (checked by its own test) */
            SSF_ASSERT(gotX == (!_UT_TLSC_PQ_ONLY));
            SSF_ASSERT(gotP == ((SSF_EC_CONFIG_ENABLE_P384 == 1) && (!_UT_TLSC_PQ_ONLY)));
        }
    }
    (void)SSF_TLSC_UT_CLOSE(peer);
    peer = SSF_TLSC_UT_INVALID;
    r = _SSFTLSCUTPoll(SSF_TLSC_UT_INVALID, &peer, SSF_TLSC_UT_WAIT_TICKS);
    SSF_ASSERT(r == SSF_NET_IO_CLOSED);
    SSF_ASSERT(SSFTLSCGetHandshakeState(&_utSession) == SSF_TLSC_HS_ERROR);
    /* A failed connection wipes its secrets at once, here the ephemeral ClientHello keys */
    SSF_ASSERT(_SSFTLSCUTIsZero(_utSession.ephemeralPrivKey, sizeof(_utSession.ephemeralPrivKey)));
    SSF_ASSERT(_utSession.rec.sendStateInited == false);
    SSF_ASSERT(_utSession.rec.recvStateInited == false);
    SSF_ASSERT(t->send(t, buf, 1, &n) == SSF_NET_IO_ERROR);
    t->close(t);

    /* ---- close() mid-handshake sends user_canceled then close_notify (RFC 8446 6.1) ---- */
    SSF_ASSERT(t->open(t, "localhost", sizeof("localhost"), port));
    peer = SSF_TLSC_UT_INVALID;
    r = _SSFTLSCUTPollUntilClientHello(l, &peer);
    SSF_ASSERT((r == SSF_NET_IO_WANT_READ) || (r == SSF_NET_IO_WANT_WRITE));
    SSF_ASSERT(peer != SSF_TLSC_UT_INVALID);
    SSF_ASSERT(_SSFTLSCUTRecvRecord(peer, buf, sizeof(buf)) > 5u);
    SSF_ASSERT(buf[0] == SSF_TLS_CT_HANDSHAKE);
    SSF_ASSERT(_SSFTLSCUTRecvRecord(peer, buf, sizeof(buf)) == 6u);
    SSF_ASSERT(buf[0] == SSF_TLS_CT_CHANGE_CIPHER);
    t->close(t);
    {
        static const uint8_t canceled[] = { 0x15, 0x03, 0x03, 0x00, 0x02, 0x01, 0x5a };
        static const uint8_t closeNotify[] = { 0x15, 0x03, 0x03, 0x00, 0x02, 0x01, 0x00 };

        SSF_ASSERT(_SSFTLSCUTRecvRecord(peer, buf, sizeof(buf)) == sizeof(canceled));
        SSF_ASSERT(memcmp(buf, canceled, sizeof(canceled)) == 0);
        SSF_ASSERT(_SSFTLSCUTRecvRecord(peer, buf, sizeof(buf)) == sizeof(closeNotify));
        SSF_ASSERT(memcmp(buf, closeNotify, sizeof(closeNotify)) == 0);
        SSF_ASSERT(_SSFTLSCUTRecvRecord(peer, buf, sizeof(buf)) == 0u);   /* Then EOF */
    }
    (void)SSF_TLSC_UT_CLOSE(peer);

    /* ---- HelloRetryRequest: ClientHello2 rules ---- */
#if _UT_TLSC_EC_GROUPS                            /* HRR selects secp256r1, full lists */
    _SSFTLSCUTClientHelloRetry(l, port);
    _SSFTLSCUTHrrKeys(l, port);
#if _UT_TLSC_PQ_ONLY
    _SSFTLSCUTPqHrr(l, port);
#endif
#endif

    /* ---- No SNI for a literal IP address ---- */
    _SSFTLSCUTNoSniForIP(l, port);

    /* ---- Handshake messages spanning records ---- */
#if SSF_EC_CONFIG_ENABLE_P256 == 1                /* Its HelloRetryRequest selects secp256r1 */
    _SSFTLSCUTFragmentedHandshake(l, port);
#endif

    /* ---- A peer that answers with something other than TLS ends the handshake with ERROR ---- */
    SSF_ASSERT(t->open(t, "localhost", sizeof("localhost"), port));
    peer = SSF_TLSC_UT_INVALID;
    r = _SSFTLSCUTPollUntilClientHello(l, &peer);
    SSF_ASSERT((r == SSF_NET_IO_WANT_READ) || (r == SSF_NET_IO_WANT_WRITE));
    SSF_ASSERT(peer != SSF_TLSC_UT_INVALID);
    /* ClientHello, then its CCS, read as records: one recv() may not hold both (macOS) */
    SSF_ASSERT(_SSFTLSCUTRecvRecord(peer, buf, sizeof(buf)) > 5u);
    SSF_ASSERT(buf[0] == SSF_TLS_CT_HANDSHAKE);
    SSF_ASSERT(_SSFTLSCUTRecvRecord(peer, buf, sizeof(buf)) == 6u);
    {
        static const char http[] = "HTTP/1.1 400 Bad Request\r\n\r\n";
        SSF_ASSERT(send(peer, http, (int)(sizeof(http) - 1u), 0) == (int)(sizeof(http) - 1u));
    }
    r = _SSFTLSCUTPoll(SSF_TLSC_UT_INVALID, &peer, SSF_TLSC_UT_WAIT_TICKS);
    SSF_ASSERT(r == SSF_NET_IO_ERROR);
    SSF_ASSERT(SSFTLSCGetHandshakeState(&_utSession) == SSF_TLSC_HS_ERROR);
    /* RFC 8446 6: the abort is a plaintext fatal unexpected_message alert */
    {
        static const uint8_t alert[] = { 0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x0a };
        uint8_t got[sizeof(alert)];
        size_t have = 0;
        SSFPortTick_t end = (SSFPortGetTick64() + SSF_TLSC_UT_WAIT_TICKS);

        while ((have < sizeof(alert)) && (SSFPortGetTick64() < end))
        {
            int rn;

            if (!_SSFTLSCUTReadable(peer)) continue;
            rn = recv(peer, (char *)&got[have], (int)(sizeof(got) - have), 0);
            if (rn <= 0) break;
            have += (size_t)rn;
        }
        SSF_ASSERT(have == sizeof(alert));
        SSF_ASSERT(memcmp(got, alert, sizeof(alert)) == 0);
    }
    t->close(t);
    (void)SSF_TLSC_UT_CLOSE(peer);

    /* ---- DeInit ---- */
    (void)SSF_TLSC_UT_CLOSE(l);
    SSFTLSCDeInit(&_utSession);
    SSF_ASSERT(_utSession.magic == 0);
    SSF_ASSERT_TEST(SSFTLSCDeInit(&_utSession));              /* Not initialized */
    SSFNetSockDeInit(&_utSock);
}
#endif /* SSF_CONFIG_TLSC_UNIT_TEST */
