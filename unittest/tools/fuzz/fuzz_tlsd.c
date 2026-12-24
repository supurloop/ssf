/* --------------------------------------------------------------------------------------------- */
/* fuzz_tlsd.c                                                                                   */
/* libFuzzer harness for the ssftlsd TLS 1.3 server, driven by a hostile client.                 */
/*                                                                                               */
/* One input is a 1-byte control header followed by the client's bytes (its first flight, as     */
/* records), delivered to one accepted child:                                                    */
/*   byte 0  0x01 the listener has an ALPN list; 0x02 a server_name check that refuses names    */
/*           starting with 'x'; 0x04 an Ed25519 certificate (else P-256); 0xF0 recv() piece      */
/*           pattern (each piece 1..16 bytes, or all at once when 0)                             */
/*                                                                                               */
/* Checked (any failure aborts):                                                                 */
/*   - no SSF assertion (SSFPortAssert exits, which libFuzzer reports);                          */
/*   - the server sends nothing; or exactly one plaintext fatal alert (2-byte body, level 2)    */
/*     with a description it may send before its ServerHello; or a whole ServerHello (key_share */
/*     then supported_versions) in plaintext records, a change_cipher_spec iff the client sent  */
/*     a legacy_session_id, then only protected records; or first a HelloRetryRequest (only     */
/*     selected_group and supported_versions) with that change_cipher_spec, then nothing, one  */
/*     plaintext alert, or the ServerHello with the same session id and no second one;          */
/*   - recv() returns WANT_WRITE after each crypto step, WANT_READ while waiting, ERROR/CLOSED  */
/*     once failed; the child ends in HANDSHAKE (waiting) or ERROR, never CONNECTED (no client   */
/*     Finished can be forged), and close() gives the permit back and leaves the child idle.     */
/*                                                                                               */
/* Run:                                                                                          */
/*   ./fuzz_tlsd -max_total_time=600 corpus_dir tools/fuzz/seed_tlsd                             */
/* --------------------------------------------------------------------------------------------- */
#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>
#include <stdlib.h>
#include <string.h>
#include <stdio.h>

#include "ssfport.h"
#include "ssfassert.h"
#include "ssftlsd.h"
#include "ssfpkey.h"
#include "ssftlsc_ut_client.h"

#define FUZZ_TD_HDR_LEN (1u)
#define FUZZ_TD_TX_CAP (16384u)
#define FUZZ_TD_CALLS (100000u)

#define FUZZ_TD_CHECK(c) do { if (!(c)) { \
    fprintf(stderr, "fuzz_tlsd check failed: %s (line %d)\n", #c, __LINE__); abort(); } \
    } while (0)

/* The mock connection: the client's bytes in, the server's bytes out */
typedef struct
{
    SSFNetTransport_t transport;                 /* Must be first */
    bool isOpen;
    const uint8_t *data;
    size_t dataLen;
    size_t pos;
    uint8_t piece;
    uint32_t recvCalls;
    uint8_t tx[FUZZ_TD_TX_CAP];
    size_t txLen;
} FuzzTDConn_t;

/* The mock listener: one pending connection */
typedef struct
{
    SSFNetListener_t listener;                   /* Must be first */
    bool isPending;
} FuzzTDListener_t;

static FuzzTDConn_t _sock;
static FuzzTDListener_t _lis;
static SSFTLSDListener_t _ls;
static SSFTLSDConn_t _conn;

static bool _FuzzOpen(SSFNetTransport_t *t, SSFCStrIn_t h, size_t hs, uint16_t p)
{
    (void)t; (void)h; (void)hs; (void)p;
    return false;
}

static SSFNetIOResult_t _FuzzPollOpen(SSFNetTransport_t *t)
{
    (void)t;
    return SSF_NET_IO_ERROR;
}

static SSFNetIOResult_t _FuzzSend(SSFNetTransport_t *t, const uint8_t *buf, size_t bufLen,
                                  size_t *sentOut)
{
    FuzzTDConn_t *c = (FuzzTDConn_t *)(void *)t;

    FUZZ_TD_CHECK(c->isOpen);
    FUZZ_TD_CHECK((c->txLen + bufLen) <= sizeof(c->tx));
    memcpy(&c->tx[c->txLen], buf, bufLen);
    c->txLen += bufLen;
    *sentOut = bufLen;
    return SSF_NET_IO_SUCCESS;
}

static SSFNetIOResult_t _FuzzRecv(SSFNetTransport_t *t, uint8_t *bufOut, size_t bufSize,
                                  size_t *gotOut)
{
    FuzzTDConn_t *c = (FuzzTDConn_t *)(void *)t;
    size_t n = c->dataLen - c->pos;

    FUZZ_TD_CHECK(c->isOpen);
    *gotOut = 0;
    if (n == 0) return SSF_NET_IO_WANT_READ;
    /* Pieces of 1..16 bytes from the pattern, or all that fits */
    if (c->piece != 0)
    {
        size_t cut = (size_t)(((c->piece * (c->recvCalls + 1u)) % 16u) + 1u);

        if (n > cut) n = cut;
    }
    c->recvCalls++;
    if (n > bufSize) n = bufSize;
    memcpy(bufOut, &c->data[c->pos], n);
    c->pos += n;
    *gotOut = n;
    return SSF_NET_IO_SUCCESS;
}

static SSFNetIOResult_t _FuzzShutdown(SSFNetTransport_t *t)
{
    (void)t;
    return SSF_NET_IO_SUCCESS;
}

static void _FuzzClose(SSFNetTransport_t *t)
{
    ((FuzzTDConn_t *)(void *)t)->isOpen = false;
}

static bool _FuzzListen(SSFNetListener_t *l, SSFNetAddr_t *localInOut, uint16_t backlog)
{
    (void)l; (void)localInOut; (void)backlog;
    return true;
}

static SSFNetIOResult_t _FuzzAccept(SSFNetListener_t *l, SSFNetTransport_t *child,
                                    SSFNetAddr_t *peerOutOpt)
{
    FuzzTDListener_t *fl = (FuzzTDListener_t *)(void *)l;

    (void)peerOutOpt;
    if (!fl->isPending) return SSF_NET_IO_WANT_READ;
    fl->isPending = false;
    ((FuzzTDConn_t *)(void *)child)->isOpen = true;
    return SSF_NET_IO_SUCCESS;
}

static void _FuzzListenerClose(SSFNetListener_t *l)
{
    (void)l;
}

static bool _FuzzSni(const char *nameStr, void *ctxOpt)
{
    (void)ctxOpt;
    FUZZ_TD_CHECK(strlen(nameStr) <= 255u);
    return (nameStr[0] != 'x');
}

/* Returns true if desc is a fatal alert ssftlsd may send in plaintext, before its ServerHello */
static bool _FuzzKnownAlert(uint8_t desc)
{
    switch (desc)
    {
    case SSF_TLS_ALERT_UNEXPECTED_MSG:
    case SSF_TLS_ALERT_RECORD_OVERFLOW:
    case SSF_TLS_ALERT_HANDSHAKE_FAILURE:
    case SSF_TLS_ALERT_ILLEGAL_PARAMETER:
    case SSF_TLS_ALERT_DECODE_ERROR:
    case SSF_TLS_ALERT_PROTOCOL_VERSION:
    case SSF_TLS_ALERT_INTERNAL_ERROR:
    case SSF_TLS_ALERT_MISSING_EXTENSION:
    case SSF_TLS_ALERT_NO_APPLICATION_PROTOCOL:
    case 112u:                                   /* unrecognized_name */
        return true;
    default:
        return false;
    }
}

/* Returns the length of the record at tx[off], checking its framing */
static size_t _FuzzRecord(size_t off)
{
    size_t fragLen;

    FUZZ_TD_CHECK((off + 5u) <= _sock.txLen);
    FUZZ_TD_CHECK((_sock.tx[off] >= SSF_TLS_CT_CHANGE_CIPHER) &&
                  (_sock.tx[off] <= SSF_TLS_CT_APPLICATION));
    FUZZ_TD_CHECK((_sock.tx[off + 1u] == 0x03u) && (_sock.tx[off + 2u] == 0x03u));
    fragLen = (((size_t)_sock.tx[off + 3u]) << 8) | _sock.tx[off + 4u];
    FUZZ_TD_CHECK((fragLen > 0u) && (fragLen <= (16384u + 256u)));
    FUZZ_TD_CHECK((off + 5u + fragLen) <= _sock.txLen);
    return 5u + fragLen;
}

/* Reads one ServerHello or HelloRetryRequest at tx[*offInOut], whole, and checks its form */
static void _FuzzHello(size_t *offInOut, size_t *sidLenOut, bool *isHrrOut)
{
    static uint8_t sh[FUZZ_TD_TX_CAP];
    size_t shLen = 0;
    size_t off = *offInOut;
    size_t sidLen;
    size_t extEnd;

    /* Its records, plaintext handshake ones, until the message is whole */
    do
    {
        size_t n;

        FUZZ_TD_CHECK((off < _sock.txLen) && (_sock.tx[off] == SSF_TLS_CT_HANDSHAKE));
        n = _FuzzRecord(off);
        memcpy(&sh[shLen], &_sock.tx[off + 5u], n - 5u);
        shLen += (n - 5u);
        off += n;
    } while ((shLen < 4u) ||
             (shLen < (4u + ((((size_t)sh[1]) << 16) | (((size_t)sh[2]) << 8) | sh[3]))));
    FUZZ_TD_CHECK(sh[0] == SSF_TLS_HS_SERVER_HELLO);
    FUZZ_TD_CHECK(((((size_t)sh[1]) << 16) | (((size_t)sh[2]) << 8) | sh[3]) == (shLen - 4u));
    FUZZ_TD_CHECK(shLen >= (4u + 2u + 32u + 1u));
    FUZZ_TD_CHECK((sh[4] == 0x03u) && (sh[5] == 0x03u));
    sidLen = sh[38];
    FUZZ_TD_CHECK((sidLen <= 32u) && (shLen >= (39u + sidLen + 5u + 6u + 6u)));
    FUZZ_TD_CHECK(sh[39u + sidLen + 2u] == 0u);
    extEnd = 39u + sidLen + 5u + ((((size_t)sh[39u + sidLen + 3u]) << 8) |
                                  sh[39u + sidLen + 4u]);
    FUZZ_TD_CHECK(extEnd == shLen);
    /* key_share first, supported_versions last (RFC 8446 4.1.3, 4.1.4) */
    FUZZ_TD_CHECK((sh[39u + sidLen + 5u] == 0x00u) && (sh[39u + sidLen + 6u] == 0x33u));
    FUZZ_TD_CHECK(memcmp(&sh[shLen - 6u], "\x00\x2b\x00\x02\x03\x04", 6u) == 0);
    *isHrrOut = (memcmp(&sh[6], SSFTLSRecHrrRandom, 32u) == 0);
    /* A HelloRetryRequest holds just selected_group and supported_versions */
    if (*isHrrOut) FUZZ_TD_CHECK(shLen == (39u + sidLen + 5u + 6u + 6u));
    *sidLenOut = sidLen;
    *offInOut = off;
}

/* Checks the one plaintext fatal alert at tx[off], the last record */
static void _FuzzPlainAlert(size_t off)
{
    FUZZ_TD_CHECK(_sock.txLen == (off + 7u));
    FUZZ_TD_CHECK((_sock.tx[off + 3u] == 0u) && (_sock.tx[off + 4u] == 2u) &&
                  (_sock.tx[off + 5u] == 2u));
    FUZZ_TD_CHECK(_FuzzKnownAlert(_sock.tx[off + 6u]));
}

/* Returns true if a change_cipher_spec is at tx[off], checking it */
static bool _FuzzCcs(size_t off)
{
    if ((off >= _sock.txLen) || (_sock.tx[off] != SSF_TLS_CT_CHANGE_CIPHER)) return false;
    FUZZ_TD_CHECK((_FuzzRecord(off) == 6u) && (_sock.tx[off + 5u] == 1u));
    return true;
}

/* Checks the output: an alert, or [HelloRetryRequest [CCS] [alert]], ServerHello, [CCS], ... */
static void _FuzzCheckOutput(void)
{
    size_t off = 0;
    size_t sidLen;
    size_t sidLen2;
    bool isHrr;
    bool isHrr2;

    if (_sock.txLen == 0u) return;
    /* An alert first is the only record */
    if (_sock.tx[0] == SSF_TLS_CT_ALERT)
    {
        _FuzzPlainAlert(0);
        return;
    }
    _FuzzHello(&off, &sidLen, &isHrr);
    /* A change_cipher_spec follows the first message iff a legacy_session_id came (D.4) */
    FUZZ_TD_CHECK(_FuzzCcs(off) == (sidLen != 0u));
    if (sidLen != 0u) off += 6u;
    /* Was it a HelloRetryRequest? */
    if (isHrr)
    {
        /* Yes: then nothing (waiting), the alert refusing ClientHello2, or a ServerHello */
        if (off == _sock.txLen) return;
        if (_sock.tx[off] == SSF_TLS_CT_ALERT)
        {
            _FuzzPlainAlert(off);
            return;
        }
        _FuzzHello(&off, &sidLen2, &isHrr2);
        FUZZ_TD_CHECK((isHrr2 == false) && (sidLen2 == sidLen));
        FUZZ_TD_CHECK(_FuzzCcs(off) == false);
    }
    /* Everything after is protected */
    while (off < _sock.txLen)
    {
        FUZZ_TD_CHECK(_sock.tx[off] == SSF_TLS_CT_APPLICATION);
        off += _FuzzRecord(off);
    }
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    static const char *const protos[] = { "h2", "http/1.1", "mqtt" };
    static const uint8_t *const p256Chain[] = { _utClientP256Cert };
    static const uint32_t p256Lens[] = { sizeof(_utClientP256Cert) };
    static const uint8_t *const edChain[] = { _utClientEd25519Cert };
    static const uint32_t edLens[] = { sizeof(_utClientEd25519Cert) };
    static SSFPKey_t kP256;
    static SSFPKey_t kEd;
    static bool isKeyed;
    SSFNetAddr_t local;
    SSFNetIOResult_t r = SSF_NET_IO_WANT_READ;
    uint8_t ctl;
    uint32_t calls;

    if (size < FUZZ_TD_HDR_LEN) return 0;
    ctl = data[0];
    if (!isKeyed)
    {
        FUZZ_TD_CHECK(SSFPKeyDecodeDER(_utClientP256Key, sizeof(_utClientP256Key), &kP256));
        FUZZ_TD_CHECK(SSFPKeyDecodeDER(_utClientEd25519Key, sizeof(_utClientEd25519Key), &kEd));
        isKeyed = true;
    }

    memset(&_sock, 0, sizeof(_sock));
    _sock.transport.open = _FuzzOpen;
    _sock.transport.pollOpen = _FuzzPollOpen;
    _sock.transport.send = _FuzzSend;
    _sock.transport.recv = _FuzzRecv;
    _sock.transport.shutdown = _FuzzShutdown;
    _sock.transport.close = _FuzzClose;
    _sock.data = &data[FUZZ_TD_HDR_LEN];
    _sock.dataLen = size - FUZZ_TD_HDR_LEN;
    _sock.piece = (uint8_t)(ctl >> 4);
    memset(&_lis, 0, sizeof(_lis));
    _lis.listener.listen = _FuzzListen;
    _lis.listener.accept = _FuzzAccept;
    _lis.listener.close = _FuzzListenerClose;
    _lis.isPending = true;

    memset(&_ls, 0, sizeof(_ls));
    SSFTLSDListenerInit(&_ls, &_lis.listener, 3600000ull);
    if ((ctl & 0x04u) != 0) FUZZ_TD_CHECK(SSFTLSDListenerSetCert(&_ls, edChain, edLens, 1u, &kEd));
    else FUZZ_TD_CHECK(SSFTLSDListenerSetCert(&_ls, p256Chain, p256Lens, 1u, &kP256));
    if ((ctl & 0x01u) != 0) FUZZ_TD_CHECK(SSFTLSDListenerSetALPN(&_ls, protos, 3u));
    if ((ctl & 0x02u) != 0) SSFTLSDListenerSetSNICheck(&_ls, _FuzzSni, NULL);
    memset(&local, 0, sizeof(local));
    FUZZ_TD_CHECK(_ls.listener.listen(&_ls.listener, &local, 0));
    memset(&_conn, 0, sizeof(_conn));
    SSFTLSDConnInit(&_conn, &_sock.transport);
    FUZZ_TD_CHECK(_ls.listener.accept(&_ls.listener, &_conn.transport, NULL) ==
                  SSF_NET_IO_SUCCESS);

    /* Drive recv() until it fails or waits with the bytes used up (WANT_WRITE: a step) */
    for (calls = 0; calls < FUZZ_TD_CALLS; calls++)
    {
        uint8_t buf[64];
        size_t got = 1u;

        r = _conn.transport.recv(&_conn.transport, buf, sizeof(buf), &got);
        FUZZ_TD_CHECK(got == 0);
        FUZZ_TD_CHECK((r == SSF_NET_IO_WANT_READ) || (r == SSF_NET_IO_WANT_WRITE) ||
                      (r == SSF_NET_IO_ERROR) || (r == SSF_NET_IO_CLOSED));
        if (r == SSF_NET_IO_WANT_WRITE) continue;
        if (r != SSF_NET_IO_WANT_READ) break;
        if (_sock.pos == _sock.dataLen) break;
    }
    FUZZ_TD_CHECK(calls < FUZZ_TD_CALLS);

    /* Where the child ended: no client Finished can be forged, so never connected */
    if (r == SSF_NET_IO_WANT_READ)
    {
        /* Without a whole ClientHello the child has no permit yet, and has sent nothing */
        FUZZ_TD_CHECK((SSFTLSDConnGetState(&_conn) == SSF_TLSD_CONN_HANDSHAKE) ||
                      ((SSFTLSDConnGetState(&_conn) == SSF_TLSD_CONN_WAIT_PERMIT) &&
                       (_sock.txLen == 0)));
        FUZZ_TD_CHECK(_sock.isOpen);
    }
    else
    {
        FUZZ_TD_CHECK(SSFTLSDConnGetState(&_conn) == SSF_TLSD_CONN_ERROR);
        FUZZ_TD_CHECK(_sock.isOpen == false);
        FUZZ_TD_CHECK(_ls.holder[0] == NULL);
    }
    _FuzzCheckOutput();
    _conn.transport.close(&_conn.transport);
    FUZZ_TD_CHECK(SSFTLSDConnGetState(&_conn) == SSF_TLSD_CONN_IDLE);
    FUZZ_TD_CHECK(_ls.holder[0] == NULL);
    FUZZ_TD_CHECK(_ls.attached == 0);
    SSFTLSDConnDeInit(&_conn);
    SSFTLSDListenerDeInit(&_ls);
    return 0;
}
