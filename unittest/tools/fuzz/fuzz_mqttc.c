/* --------------------------------------------------------------------------------------------- */
/* fuzz_mqttc.c                                                                                  */
/* libFuzzer harness for the ssfmqttc MQTT 3.1.1 client, driven by a hostile broker.            */
/*                                                                                               */
/* One input is a 5-byte control header followed by the broker's byte stream:                  */
/*   byte 0  recv() piece pattern (each piece 1..room bytes)                                     */
/*   byte 1  flags: bits 0..1 the subscription set (0 none, 1 "a/b" QoS 1, 2 three filters,      */
/*           3 "+/x" QoS 0), 0x04 the app publishes QoS 1 once READY, 0x08 it publishes QoS 0,   */
/*           0x10 Stop() is called once the first connection is READY (else when the stream is   */
/*           used up), 0x20 connections end in ERROR (else CLOSED), 0x40 send() takes 1 byte     */
/*           per call                                                                            */
/*   byte 2  rxBlockSize = 48 + 4 * byte 2                                                       */
/*   byte 3  txBlocks = 2 + (byte 3 & 3); 0x04 a will, 0x08 will QoS 1, 0x10 will retain,       */
/*           0x20 a user name, 0x40 a password (with a user name)                                */
/*   byte 4  bits 0..1 Stop() also when first CONNECTING with the transport open (1), when first  */
/*           SUBSCRIBING (2), or in the first RECONNECT_WAIT with segments left (3); bits 2..3    */
/*           the first open attempt: open() refuses (1), pollOpen() asks to wait 3 times (2),     */
/*           pollOpen() fails (3), neither of the failed ones using a segment; bits 4..5          */
/*           shutdown(): asks to wait twice (1), fails (2), reports CLOSED (3), else succeeds     */
/* The stream is cut into one segment per connection at each FF FE FD (removed), up to          */
/* FUZZ_MC_MAX_CONNS. A connection gets no bytes until its CONNECT is sent, as from a broker;    */
/* then its segment, then CLOSED (or ERROR). A wait in RECONNECT_WAIT is ended by posting its    */
/* timer event, so no run sleeps; every other timeout is long and never fires (the unit tests    */
/* cover them). Inbound PUBLISHes are always consumed (deferral is unit tested).                 */
/*                                                                                               */
/* Checked (any failure aborts):                                                                 */
/*   - no SSF assertion: SSFPortAssert exits, which libFuzzer reports;                           */
/*   - events in range, with the reasons the docs give each; per connection CONNECTED, READY,    */
/*     SUBSCRIPTION_CHANGED only after READY, CONNECT_FAILED only before READY and DISCONNECTED  */
/*     only after it; STOPPED exactly once, last;                                                */
/*   - each delivered PUBLISH is, in order, a later valid PUBLISH of its connection's segment    */
/*     (framed and decoded by a reference written from 2.2 and 3.3) that the client has read:    */
/*     same topic, payload, QoS (0 or 1), retain and DUP; topic shorter than MAX_TOPIC_SIZE;     */
/*   - what the client sends frames cleanly: CONNECT first, then only PUBLISH, PUBACK,           */
/*     SUBSCRIBE, PINGREQ or DISCONNECT, DISCONNECT only after Stop() and last; each PUBACK      */
/*     names a QoS 1 PUBLISH of the segment that the client has read, each at most once (in any  */
/*     order: a drop's PUBACK may overtake queued ones, ssfmqttc.md Known Trade-offs, IOP-07);   */
/*   - each accepted TxPublish completes exactly once; a QoS 1 one completes true only if its    */
/*     connection's segment holds a PUBACK for the id it was sent with;                          */
/*   - the CONNECT sent carries exactly the client id, keep-alive, will, user name and password  */
/*     the options give (3.1); a refused open() or failed pollOpen() ends the attempt in         */
/*     CONNECT_FAILED / TRANSPORT_ERROR, one that asks to wait does not end it;                  */
/*   - DISCONNECT only once a session is up (CONNECTED reported on that connection); shutdown()  */
/*     only once DISCONNECT is sent whole, and the transport is not closed while shutdown()'s    */
/*     last answer was to wait, unless the link ended;                                           */
/*   - GetSubResult() is false outside CONNECTED; at READY and while CONNECTED it gives, per     */
/*     filter, what the segment's first SUBACK granted (refused, downgraded to 0, or as asked),  */
/*     and READY's reason agrees; TxPublish() is refused when not ready, and when ready for an   */
/*     invalid topic or a packet larger than a tx block;                                         */
/*   - the client makes progress (bounded pump rounds), and DeInit() finds every block returned. */
/*                                                                                               */
/* Build with -DFUZZ_MQTTC_TRACE to print what each input reached (for checking seeds).          */
/*                                                                                               */
/* Run:                                                                                          */
/*   ./fuzz_mqttc -max_total_time=600 corpus_dir tools/fuzz/seed_mqttc                           */
/* --------------------------------------------------------------------------------------------- */
#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>
#include <stdlib.h>
#include <string.h>
#include <stdio.h>

#include "ssfport.h"
#include "ssfassert.h"
#include "ssfsm.h"
#include "ssfutf8.h"
#include "ssfmqttc.h"

#ifdef FUZZ_MQTTC_TRACE
#define FUZZ_TRACE(...) fprintf(stderr, __VA_ARGS__)
#else
#define FUZZ_TRACE(...) do { } while (0)
#endif

#define FUZZ_MC_CHECK(c) do { if (!(c)) { \
    fprintf(stderr, "fuzz_mqttc check failed: %s (line %d)\n", #c, __LINE__); abort(); } \
    } while (0)

#define FUZZ_MC_HDR_LEN (5u)
#define FUZZ_MC_MAX_CONNS (8u)
#define FUZZ_MC_MAX_TX (4096u)           /* Client bytes recorded per connection */
#define FUZZ_MC_MAX_APP (2u * FUZZ_MC_MAX_CONNS)
#define FUZZ_MC_F_SUBS (0x03u)
#define FUZZ_MC_F_PUB1 (0x04u)
#define FUZZ_MC_F_PUB0 (0x08u)
#define FUZZ_MC_F_STOP_EARLY (0x10u)
#define FUZZ_MC_F_END_ERROR (0x20u)
#define FUZZ_MC_F_SLOW_SEND (0x40u)
#define FUZZ_MC_F3_WILL (0x04u)
#define FUZZ_MC_F3_WILL_QOS1 (0x08u)
#define FUZZ_MC_F3_WILL_RETAIN (0x10u)
#define FUZZ_MC_F3_USER (0x20u)
#define FUZZ_MC_F3_PASS (0x40u)
#define FUZZ_MC_STOP_AT(h4) ((h4) & 3u)        /* 1 CONNECTING, 2 SUBSCRIBING, 3 RECONNECT_WAIT */
#define FUZZ_MC_OPEN_FAULT(h4) (((h4) >> 2) & 3u)   /* 1 refuse, 2 wait, 3 fail */
#define FUZZ_MC_SHUT_FAULT(h4) (((h4) >> 4) & 3u)   /* 1 wait, 2 ERROR, 3 CLOSED */
#define FUZZ_MC_LONG (600u * SSF_TICKS_PER_SEC)

/* A valid PUBLISH or PUBACK the reference found in a segment */
typedef struct
{
    size_t end;                         /* Segment offset just past the packet */
    uint8_t type;                       /* 3 PUBLISH, 4 PUBACK, 9 SUBACK (codes at payOff) */
    uint8_t qos;
    bool retain;
    bool dup;
    bool isAcked;                       /* A PUBACK the client sent named it */
    uint16_t id;
    size_t topicOff;
    size_t topicLen;
    size_t payOff;
    size_t payLen;
} FuzzMCPkt_t;

/* One connection: its segment, the reference packets in it and what the client did */
typedef struct
{
    const uint8_t *seg;
    size_t segLen;
    FuzzMCPkt_t *pkts;                  /* One per 2 segment bytes: room for every packet */
    uint32_t pktCount;
    uint32_t deliverAt;                 /* Next reference packet a delivery may match */
    uint8_t tx[FUZZ_MC_MAX_TX];
    size_t txLen;
    size_t txFramed;                    /* Client bytes checked so far */
    bool isConnectSent;
    bool isDisconnectSent;
    bool isReady;
    bool isSessionUp;                   /* CONNECTED reported on this connection */
    bool isCounted;                     /* Ended: CONNECT_FAILED / DISCONNECTED / STOPPED seen */
} FuzzMCConn_t;

/* One app publish */
typedef struct
{
    uint32_t conn;
    SSFMQTTCQoS_t qos;
    uint16_t id;                        /* From the PUBLISH the client sent; 0 until seen */
    uint32_t dones;
    bool isPublished;
} FuzzMCApp_t;

static struct
{
    uint8_t splitSeed;
    uint8_t flags;
    FuzzMCConn_t conns[FUZZ_MC_MAX_CONNS];
    uint32_t connCount;                 /* Segments */
    uint32_t opens;                     /* open() calls; the current connection is opens - 1 */
    bool isOpen;
    bool isEnded;                       /* This connection's segment is used up */
    size_t pos;                         /* Bytes of the current segment handed to recv() */
    uint32_t calls;
    bool isStopCalled;
    uint32_t stopped;
    bool isLinkUp;                      /* CONNECTED seen and the attempt not ended */
    bool isReadyNow;                    /* READY seen on the current attempt */
    FuzzMCApp_t apps[FUZZ_MC_MAX_APP];
    uint32_t appCount;
    uint32_t appSentAt;                 /* Next app publish whose PUBLISH the client sends */
    uint8_t hdr3;
    uint8_t hdr4;
    const SSFMQTTCOpts_t *opts;
    bool isOpenFaultDone;               /* The first open attempt's fault has been applied */
    bool isFaultOpen;                   /* Open for a pollOpen() failure; no segment used */
    uint32_t pollWaits;                 /* pollOpen() waits left on this attempt */
    bool isFailExpected;                /* The next attempt must end in CONNECT_FAILED ... */
    SSFMQTTCReason_t expectFail;        /* ... with this reason */
    bool isPollWaiting;                 /* pollOpen() has asked to wait; no failure may follow */
    uint32_t shutdownCalls;
    bool isShutdownWaiting;             /* shutdown()'s last answer was to wait */
    bool isStopAtDone;
    bool isSubExpected;                 /* subExpected[] holds the READY results */
    uint8_t subExpected[SSF_MQTTC_CONFIG_MAX_SUBSCRIPTIONS];
} _fz;

static const uint8_t _fzWillPay[] = { 'b', 'y', 'e' };
static const uint8_t _fzPass[] = { 0x00u, 0xFFu, 0x10u };
static uint8_t _fzBig[300];

/* --------------------------------------------------------------------------------------------- */
/* Reference framer (2.2): 0 malformed, 1 incomplete, 2 complete.                                */
/* --------------------------------------------------------------------------------------------- */
static int _FuzzMCRefFrame(const uint8_t *b, size_t n, size_t *hdr, size_t *rem)
{
    uint64_t r = 0;
    uint64_t m = 1;
    size_t i;

    *hdr = 0;
    *rem = 0;
    if (n == 0u) return 1;
    if (((b[0] >> 4) == 0u) || ((b[0] >> 4) == 15u)) return 0;
    for (i = 1; i <= 4u; i++)
    {
        if (i >= n) return 1;
        r += (uint64_t)(b[i] & 0x7Fu) * m;
        if ((b[i] & 0x80u) == 0u) break;
        m *= 128u;
    }
    if ((i > 4u) || ((i > 1u) && (b[i] == 0u))) return 0;
    *hdr = i + 1u;
    *rem = (size_t)r;
    return ((*hdr + r) <= n) ? 2 : 1;
}

/* --------------------------------------------------------------------------------------------- */
/* Records the valid PUBLISH and PUBACK packets of a segment, framing from its start.            */
/* --------------------------------------------------------------------------------------------- */
static void _FuzzMCScan(FuzzMCConn_t *c)
{
    size_t off = 0;

    while (off < c->segLen)
    {
        const uint8_t *p = &c->seg[off];
        size_t hdr;
        size_t rem;
        uint8_t t;
        uint8_t fl;
        const uint8_t *body;
        FuzzMCPkt_t *k = &c->pkts[c->pktCount];

        if (_FuzzMCRefFrame(p, c->segLen - off, &hdr, &rem) != 2) break;
        t = (uint8_t)(p[0] >> 4);
        fl = (uint8_t)(p[0] & 0x0Fu);
        body = &p[hdr];
        memset(k, 0, sizeof(*k));
        k->end = off + hdr + rem;
        if ((t == 4u) && (fl == 0u) && (rem == 2u) && ((body[0] | body[1]) != 0u))
        {
            k->type = 4u;
            k->id = (uint16_t)((body[0] << 8) | body[1]);
            c->pktCount++;
        }
        else if ((t == 9u) && (fl == 0u) && (rem >= 3u) && ((body[0] | body[1]) != 0u))
        {
            size_t i;
            bool ok = true;

            for (i = 2u; i < rem; i++)
            {
                if ((body[i] > 2u) && (body[i] != 0x80u)) ok = false;
            }
            if (ok)
            {
                k->type = 9u;
                k->id = (uint16_t)((body[0] << 8) | body[1]);
                k->payOff = off + hdr + 2u;
                k->payLen = rem - 2u;
                c->pktCount++;
            }
        }
        else if (t == 3u)
        {
            unsigned q = (fl >> 1) & 3u;
            size_t tl;
            size_t i;
            bool ok = (q != 3u) && !((q == 0u) && ((fl & 8u) != 0u)) && (rem >= 2u);

            tl = ok ? (((size_t)body[0] << 8) | body[1]) : 0u;
            ok = ok && (tl >= 1u) && ((2u + tl) <= rem);
            for (i = 0; ok && (i < tl); i++)
            {
                uint8_t ch = body[2u + i];

                if ((ch == 0u) || (ch == '+') || (ch == '#')) ok = false;
            }
            ok = ok && SSFUTF8IsValid(&body[2], tl, false);
            if (ok && (q > 0u))
            {
                ok = ((2u + tl + 2u) <= rem) && ((body[2u + tl] | body[3u + tl]) != 0u);
                if (ok) k->id = (uint16_t)((body[2u + tl] << 8) | body[3u + tl]);
            }
            if (ok)
            {
                k->type = 3u;
                k->qos = (uint8_t)q;
                k->retain = ((fl & 1u) != 0u);
                k->dup = ((fl & 8u) != 0u);
                k->topicOff = off + hdr + 2u;
                k->topicLen = tl;
                k->payOff = k->topicOff + tl + ((q > 0u) ? 2u : 0u);
                k->payLen = k->end - k->payOff;
                c->pktCount++;
            }
        }
        off = k->end;
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Checks a length-prefixed field of a CONNECT body at *at against want (3.1.3).                 */
/* --------------------------------------------------------------------------------------------- */
static void _FuzzMCConnField(const uint8_t *b, size_t n, size_t *at, const void *want,
                             size_t wantLen)
{
    size_t len;

    FUZZ_MC_CHECK((*at + 2u) <= n);
    len = ((size_t)b[*at] << 8) | b[*at + 1u];
    FUZZ_MC_CHECK((len == wantLen) && ((*at + 2u + len) <= n));
    FUZZ_MC_CHECK((len == 0u) || (memcmp(&b[*at + 2u], want, len) == 0));
    *at += 2u + len;
}

/* --------------------------------------------------------------------------------------------- */
/* Checks a CONNECT body against the options Start() was given (3.1.2, 3.1.3).                   */
/* --------------------------------------------------------------------------------------------- */
static void _FuzzMCCheckConnect(const uint8_t *b, size_t n)
{
    static const uint8_t vh[] = { 0x00u, 0x04u, 'M', 'Q', 'T', 'T', 0x04u };
    const SSFMQTTCOpts_t *o = _fz.opts;
    uint8_t flags = 0x02u;
    size_t at = sizeof(vh) + 3u;

    if (o->willOpt != NULL)
    {
        flags |= (uint8_t)(0x04u | ((uint8_t)o->willOpt->qos << 3) |
                           (o->willOpt->retain ? 0x20u : 0u));
    }
    if (o->usernameOpt != NULL) flags |= 0x80u;
    if (o->passwordOpt != NULL) flags |= 0x40u;
    FUZZ_MC_CHECK((n >= at) && (memcmp(b, vh, sizeof(vh)) == 0));
    FUZZ_MC_CHECK(b[sizeof(vh)] == flags);
    FUZZ_MC_CHECK((((uint16_t)b[sizeof(vh) + 1u] << 8) | b[sizeof(vh) + 2u]) == o->keepAliveSec);
    _FuzzMCConnField(b, n, &at, o->clientId, strlen(o->clientId));
    if (o->willOpt != NULL)
    {
        _FuzzMCConnField(b, n, &at, o->willOpt->topic, strlen(o->willOpt->topic));
        _FuzzMCConnField(b, n, &at, o->willOpt->payloadOpt, o->willOpt->payloadLen);
    }
    if (o->usernameOpt != NULL) _FuzzMCConnField(b, n, &at, o->usernameOpt, strlen(o->usernameOpt));
    if (o->passwordOpt != NULL) _FuzzMCConnField(b, n, &at, o->passwordOpt, o->passwordLen);
    FUZZ_MC_CHECK(at == n);
}

/* --------------------------------------------------------------------------------------------- */
/* Checks the client bytes of the current connection that now frame as whole packets.            */
/* --------------------------------------------------------------------------------------------- */
static void _FuzzMCCheckTx(FuzzMCConn_t *c)
{
    for (;;)
    {
        const uint8_t *p = &c->tx[c->txFramed];
        size_t n = c->txLen - c->txFramed;
        size_t hdr;
        size_t rem;
        int rf;
        uint8_t t;

        if (n == 0u) return;
        rf = _FuzzMCRefFrame(p, n, &hdr, &rem);
        FUZZ_MC_CHECK(rf != 0);
        if (rf != 2) return;
        t = (uint8_t)(p[0] >> 4);
        FUZZ_MC_CHECK(c->isDisconnectSent == false);
        if (c->isConnectSent == false)
        {
            FUZZ_MC_CHECK(p[0] == 0x10u);
            _FuzzMCCheckConnect(&p[hdr], rem);
            c->isConnectSent = true;
        }
        else if (t == 3u)
        {
            /* An app publish, sent in the order queued: note the packet id it was given */
            uint8_t q = (uint8_t)((p[0] >> 1) & 3u);
            size_t tl = ((size_t)p[hdr] << 8) | p[hdr + 1u];

            FUZZ_MC_CHECK(q <= 1u);
            while ((_fz.appSentAt < _fz.appCount) &&
                   (_fz.apps[_fz.appSentAt].conn != (_fz.opens - 1u))) _fz.appSentAt++;
            FUZZ_MC_CHECK(_fz.appSentAt < _fz.appCount);
            FUZZ_MC_CHECK((uint8_t)_fz.apps[_fz.appSentAt].qos == q);
            if (q == 1u)
            {
                _fz.apps[_fz.appSentAt].id = (uint16_t)((p[hdr + 2u + tl] << 8) |
                                                        p[hdr + 3u + tl]);
                FUZZ_MC_CHECK(_fz.apps[_fz.appSentAt].id != 0u);
            }
            _fz.appSentAt++;
        }
        else if (t == 4u)
        {
            /* A PUBACK: an unacknowledged QoS 1 PUBLISH of the segment the client has read */
            uint16_t id;
            uint32_t j;

            FUZZ_MC_CHECK((p[0] == 0x40u) && (rem == 2u));
            id = (uint16_t)((p[hdr] << 8) | p[hdr + 1u]);
            for (j = 0; j < c->pktCount; j++)
            {
                FuzzMCPkt_t *k = &c->pkts[j];

                if ((k->type == 3u) && (k->qos == 1u) && (k->id == id) && !k->isAcked &&
                    (k->end <= _fz.pos)) break;
            }
            FUZZ_MC_CHECK(j < c->pktCount);
            c->pkts[j].isAcked = true;
        }
        else if (t == 8u) FUZZ_MC_CHECK(p[0] == 0x82u);
        else if (t == 12u) FUZZ_MC_CHECK((p[0] == 0xC0u) && (rem == 0u));
        else
        {
            FUZZ_MC_CHECK((p[0] == 0xE0u) && (rem == 0u) && _fz.isStopCalled && c->isSessionUp);
            c->isDisconnectSent = true;
        }
        c->txFramed += hdr + rem;
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Mock transport.                                                                               */
/* --------------------------------------------------------------------------------------------- */
static FuzzMCConn_t *_FuzzMCCur(void)
{
    FUZZ_MC_CHECK((_fz.opens > 0u) && (_fz.opens <= _fz.connCount));
    return &_fz.conns[_fz.opens - 1u];
}

static bool _FuzzMCOpen(SSFNetTransport_t *t, SSFCStrIn_t hostStr, size_t hostSize, uint16_t port)
{
    (void)t; (void)hostSize;
    FUZZ_MC_CHECK((strcmp(hostStr, "broker.fuzz") == 0) && (port == 1883u));
    FUZZ_MC_CHECK(_fz.isOpen == false);
    FUZZ_MC_CHECK(_fz.isStopCalled == false);
    if (_fz.opens >= _fz.connCount) return false;          /* No segment left: refuse */
    /* The first attempt's fault, if any: a refusal or a failed pollOpen() uses no segment */
    if (_fz.isOpenFaultDone == false)
    {
        _fz.isOpenFaultDone = true;
        switch (FUZZ_MC_OPEN_FAULT(_fz.hdr4))
        {
        case 1:
            _fz.isFailExpected = true;
            _fz.expectFail = SSF_MQTTC_REASON_TRANSPORT_ERROR;
            return false;
        case 2:
            _fz.pollWaits = 3u;
            _fz.isPollWaiting = true;
            break;
        case 3:
            _fz.isFailExpected = true;
            _fz.expectFail = SSF_MQTTC_REASON_TRANSPORT_ERROR;
            _fz.isFaultOpen = true;
            _fz.isOpen = true;
            return true;
        default:
            break;
        }
    }
    _fz.opens++;
    _fz.isOpen = true;
    _fz.isEnded = false;
    _fz.pos = 0;
    return true;
}

static SSFNetIOResult_t _FuzzMCPollOpen(SSFNetTransport_t *t)
{
    (void)t;
    FUZZ_MC_CHECK(_fz.isOpen);
    if (_fz.isFaultOpen) return SSF_NET_IO_ERROR;
    /* Asked to wait: alternate the two ways of asking */
    if (_fz.pollWaits > 0u)
    {
        _fz.pollWaits--;
        return ((_fz.pollWaits & 1u) != 0u) ? SSF_NET_IO_WANT_READ : SSF_NET_IO_WANT_WRITE;
    }
    _fz.isPollWaiting = false;
    return SSF_NET_IO_SUCCESS;
}

static SSFNetIOResult_t _FuzzMCEnd(void)
{
    _fz.isEnded = true;
    return ((_fz.flags & FUZZ_MC_F_END_ERROR) != 0u) ? SSF_NET_IO_ERROR : SSF_NET_IO_CLOSED;
}

static SSFNetIOResult_t _FuzzMCSend(SSFNetTransport_t *t, const uint8_t *buf, size_t bufLen,
                                    size_t *sentOut)
{
    FuzzMCConn_t *c = _FuzzMCCur();
    size_t n;

    (void)t;
    FUZZ_MC_CHECK(_fz.isOpen && (buf != NULL) && (bufLen > 0u) && (sentOut != NULL));
    FUZZ_MC_CHECK((_fz.isFaultOpen == false) && (_fz.pollWaits == 0u));
    *sentOut = 0;
    if (_fz.isEnded) return _FuzzMCEnd();
    n = ((_fz.flags & FUZZ_MC_F_SLOW_SEND) != 0u) ? 1u : bufLen;
    if (n > (FUZZ_MC_MAX_TX - c->txLen)) return _FuzzMCEnd();   /* A very chatty client */
    memcpy(&c->tx[c->txLen], buf, n);
    c->txLen += n;
    *sentOut = n;
    _FuzzMCCheckTx(c);
    return SSF_NET_IO_SUCCESS;
}

static SSFNetIOResult_t _FuzzMCRecv(SSFNetTransport_t *t, uint8_t *buf, size_t bufSize,
                                    size_t *gotOut)
{
    FuzzMCConn_t *c = _FuzzMCCur();
    size_t n;
    uint32_t r;

    (void)t;
    FUZZ_MC_CHECK(_fz.isOpen && (buf != NULL) && (bufSize > 0u) && (gotOut != NULL));
    FUZZ_MC_CHECK((_fz.isFaultOpen == false) && (_fz.pollWaits == 0u));
    *gotOut = 0;
    if (_fz.isEnded) return _FuzzMCEnd();
    if (c->isConnectSent == false) return SSF_NET_IO_WANT_READ;  /* A broker answers a CONNECT */
    if (_fz.pos >= c->segLen) return _FuzzMCEnd();

    r = (uint32_t)_fz.splitSeed * 2654435761u + (_fz.calls++ * 40503u);
    r ^= r >> 13;
    switch (r & 3u)
    {
    case 0: n = 1u; break;
    case 1: n = 1u + ((r >> 4) % 16u); break;
    case 2: n = 1u + ((r >> 4) % 300u); break;
    default: n = bufSize; break;
    }
    if (n > bufSize) n = bufSize;
    if (n > (c->segLen - _fz.pos)) n = c->segLen - _fz.pos;
    memcpy(buf, &c->seg[_fz.pos], n);
    _fz.pos += n;
    *gotOut = n;
    return SSF_NET_IO_SUCCESS;
}

static SSFNetIOResult_t _FuzzMCShutdown(SSFNetTransport_t *t)
{
    (void)t;
    FUZZ_MC_CHECK(_fz.isOpen && (_fz.isFaultOpen == false));
    FUZZ_MC_CHECK(_FuzzMCCur()->isDisconnectSent);     /* Sent whole before shutdown() */
    _fz.shutdownCalls++;
    _fz.isShutdownWaiting = false;
    FUZZ_TRACE("shutdown %u\n", (unsigned)_fz.shutdownCalls);
    switch (FUZZ_MC_SHUT_FAULT(_fz.hdr4))
    {
    case 1:
        if (_fz.shutdownCalls > 2u) return SSF_NET_IO_SUCCESS;
        _fz.isShutdownWaiting = true;
        return SSF_NET_IO_WANT_WRITE;
    case 2:
        return SSF_NET_IO_ERROR;
    case 3:
        return SSF_NET_IO_CLOSED;
    default:
        return SSF_NET_IO_SUCCESS;
    }
}

static void _FuzzMCClose(SSFNetTransport_t *t)
{
    (void)t;
    FUZZ_MC_CHECK(_fz.isOpen);
    /* Not while shutdown() is still delivering, unless the link ended */
    FUZZ_MC_CHECK((_fz.isShutdownWaiting == false) || _fz.isEnded);
    _fz.isOpen = false;
    _fz.isFaultOpen = false;
    _fz.pollWaits = 0;
    _fz.isShutdownWaiting = false;
}

static SSFNetTransport_t _fzTransport =
{
    _FuzzMCOpen, _FuzzMCPollOpen, _FuzzMCSend, _FuzzMCRecv, _FuzzMCShutdown, _FuzzMCClose
};

/* --------------------------------------------------------------------------------------------- */
/* Sets subExpected[] from the current segment's first SUBACK; returns READY's reason for it.    */
/* --------------------------------------------------------------------------------------------- */
static SSFMQTTCReason_t _FuzzMCSubExpect(void)
{
    const FuzzMCConn_t *c = _FuzzMCCur();
    const SSFMQTTCOpts_t *o = _fz.opts;
    bool isRefused = false;
    bool isDowngraded = false;
    uint32_t j;
    uint32_t i;

    for (j = 0; (j < c->pktCount) && (c->pkts[j].type != 9u); j++) { }
    FUZZ_MC_CHECK((j < c->pktCount) && (c->pkts[j].end <= _fz.pos));
    FUZZ_MC_CHECK(c->pkts[j].payLen >= o->subCount);
    for (i = 0; i < o->subCount; i++)
    {
        uint8_t code = c->seg[c->pkts[j].payOff + i];

        FUZZ_MC_CHECK((code == 0x80u) || (code <= (uint8_t)o->subsOpt[i].qos));
        if (code == 0x80u) isRefused = true;
        else if (code < (uint8_t)o->subsOpt[i].qos) isDowngraded = true;
        _fz.subExpected[i] = code;
    }
    _fz.isSubExpected = true;
    if (isRefused) return SSF_MQTTC_REASON_SUBSCRIBE_REFUSED;
    return isDowngraded ? SSF_MQTTC_REASON_SUBSCRIBE_DOWNGRADED : SSF_MQTTC_REASON_NONE;
}

/* --------------------------------------------------------------------------------------------- */
/* Checks GetSubResult() against the state and subExpected[].                                    */
/* --------------------------------------------------------------------------------------------- */
static void _FuzzMCCheckSubResults(void)
{
    uint8_t res = 0x55u;
    uint32_t i;

    if (SSFMQTTCGetState() != SSF_MQTTC_STATE_CONNECTED)
    {
        FUZZ_MC_CHECK(SSFMQTTCGetSubResult(0, &res) == false);
        FUZZ_MC_CHECK(res == 0x55u);
        return;
    }
    if (_fz.isSubExpected == false) return;
    for (i = 0; i < _fz.opts->subCount; i++)
    {
        FUZZ_MC_CHECK(SSFMQTTCGetSubResult(i, &res));
        FUZZ_MC_CHECK(res == _fz.subExpected[i]);
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Checks TxPublish() refusals: when not ready, and when ready for what cannot be sent.          */
/* --------------------------------------------------------------------------------------------- */
static void _FuzzMCCheckTxRefusals(void)
{
    if (SSFMQTTCIsReady() == false)
    {
        FUZZ_MC_CHECK(SSFMQTTCTxPublish("d/e", NULL, 0, SSF_MQTTC_QOS_0, false, NULL, NULL) ==
                      false);
        return;
    }
    FUZZ_MC_CHECK(SSFMQTTCTxPublish("d/+", NULL, 0, SSF_MQTTC_QOS_0, false, NULL, NULL) == false);
    FUZZ_MC_CHECK(SSFMQTTCTxPublish("d/e", _fzBig, sizeof(_fzBig), SSF_MQTTC_QOS_1, false, NULL,
                                    NULL) == false);
}

/* --------------------------------------------------------------------------------------------- */
/* Callbacks.                                                                                    */
/* --------------------------------------------------------------------------------------------- */
static bool _FuzzMCRx(void *ctx, const SSFMQTTCRxPublish_t *rx)
{
    FuzzMCConn_t *c = _FuzzMCCur();
    bool isMatch = false;

    (void)ctx;
    FUZZ_MC_CHECK((rx != NULL) && (rx->topic != NULL) && (rx->payload != NULL));
    FUZZ_MC_CHECK((rx->topicLen >= 1u) && (rx->topicLen < SSF_MQTTC_CONFIG_MAX_TOPIC_SIZE));
    FUZZ_MC_CHECK((rx->topic[rx->topicLen] == 0) && (strlen(rx->topic) == rx->topicLen));
    FUZZ_MC_CHECK((rx->qos == SSF_MQTTC_QOS_0) || (rx->qos == SSF_MQTTC_QOS_1));
    FUZZ_MC_CHECK(rx->offerCount == 1u);
    FUZZ_MC_CHECK(_fz.isLinkUp);

    /* In order, a later valid PUBLISH of this connection's segment that the client has read */
    while (c->deliverAt < c->pktCount)
    {
        const FuzzMCPkt_t *k = &c->pkts[c->deliverAt++];

        if ((k->type == 3u) && (k->topicLen == rx->topicLen) && (k->payLen == rx->payloadLen) &&
            (k->qos == (uint8_t)rx->qos) && (k->retain == rx->retain) && (k->dup == rx->dup) &&
            (memcmp(&c->seg[k->topicOff], rx->topic, k->topicLen) == 0) &&
            ((k->payLen == 0u) || (memcmp(&c->seg[k->payOff], rx->payload, k->payLen) == 0)))
        {
            FUZZ_MC_CHECK(k->end <= _fz.pos);
            isMatch = true;
            break;
        }
    }
    FUZZ_MC_CHECK(isMatch);
    FUZZ_TRACE("rx %.*s len %zu qos %d\n", (int)rx->topicLen, rx->topic, rx->payloadLen,
               (int)rx->qos);
    return true;
}

static void _FuzzMCEvent(void *ctx, SSFMQTTCEvent_t event, SSFMQTTCReason_t reason)
{
    (void)ctx;
    FUZZ_MC_CHECK((event > SSF_MQTTC_EVENT_MIN) && (event < SSF_MQTTC_EVENT_MAX));
    FUZZ_MC_CHECK((reason > SSF_MQTTC_REASON_MIN) && (reason < SSF_MQTTC_REASON_MAX));
    FUZZ_MC_CHECK(_fz.stopped == 0u);
    FUZZ_TRACE("event %d reason %d (conn %u)\n", (int)event, (int)reason, (unsigned)_fz.opens);
    switch (event)
    {
    case SSF_MQTTC_EVENT_CONNECTED:
        FUZZ_MC_CHECK((reason == SSF_MQTTC_REASON_NONE) && (_fz.isLinkUp == false));
        FUZZ_MC_CHECK((_fz.isFailExpected == false) && (_fz.isPollWaiting == false));
        _fz.isLinkUp = true;
        _FuzzMCCur()->isSessionUp = true;
        _fz.isReadyNow = false;
        break;
    case SSF_MQTTC_EVENT_READY:
        FUZZ_MC_CHECK((reason == SSF_MQTTC_REASON_NONE) ||
                      (reason == SSF_MQTTC_REASON_SUBSCRIBE_DOWNGRADED) ||
                      (reason == SSF_MQTTC_REASON_SUBSCRIBE_REFUSED));
        FUZZ_MC_CHECK(_fz.isLinkUp && (_fz.isReadyNow == false));
        _fz.isReadyNow = true;
        _FuzzMCCur()->isReady = true;
        if (_fz.opts->subCount > 0u) FUZZ_MC_CHECK(reason == _FuzzMCSubExpect());
        else FUZZ_MC_CHECK(reason == SSF_MQTTC_REASON_NONE);
        _FuzzMCCheckSubResults();
        break;
    case SSF_MQTTC_EVENT_SUBSCRIPTION_CHANGED:
        FUZZ_MC_CHECK((reason == SSF_MQTTC_REASON_NONE) ||
                      (reason == SSF_MQTTC_REASON_SUBSCRIBE_REFUSED));
        FUZZ_MC_CHECK(_fz.isReadyNow);
        _fz.isSubExpected = false;      /* A retry's SUBACK changed the results */
        break;
    case SSF_MQTTC_EVENT_CONNECT_FAILED:
    case SSF_MQTTC_EVENT_DISCONNECTED:
        FUZZ_MC_CHECK(reason != SSF_MQTTC_REASON_NONE);
        FUZZ_MC_CHECK((reason < SSF_MQTTC_REASON_RX_PUBLISH_TIMEOUT) ||
                      (reason > SSF_MQTTC_REASON_RX_PUBLISH_TOPIC_TOO_LONG));
        FUZZ_MC_CHECK(reason != SSF_MQTTC_REASON_RX_PUBLISH_HOLD_TIMEOUT);
        FUZZ_MC_CHECK(_fz.isReadyNow == (event == SSF_MQTTC_EVENT_DISCONNECTED));
        FUZZ_MC_CHECK(_fz.isPollWaiting == false);
        if (_fz.isFailExpected)
        {
            FUZZ_MC_CHECK((event == SSF_MQTTC_EVENT_CONNECT_FAILED) && (reason == _fz.expectFail));
            _fz.isFailExpected = false;
        }
        _fz.isSubExpected = false;
        _fz.isLinkUp = false;
        _fz.isReadyNow = false;
        break;
    case SSF_MQTTC_EVENT_STOPPED:
        FUZZ_MC_CHECK((reason == SSF_MQTTC_REASON_NONE) && _fz.isStopCalled);
        _fz.stopped++;
        _fz.isLinkUp = false;
        _fz.isReadyNow = false;
        break;
    default:
        FUZZ_MC_CHECK(event == SSF_MQTTC_EVENT_RX_PUBLISH_DROPPED);
        FUZZ_MC_CHECK((reason == SSF_MQTTC_REASON_RX_PUBLISH_TIMEOUT) ||
                      (reason == SSF_MQTTC_REASON_RX_PUBLISH_HOLD_TIMEOUT) ||
                      (reason == SSF_MQTTC_REASON_RX_PUBLISH_QUEUE_FULL) ||
                      (reason == SSF_MQTTC_REASON_RX_PUBLISH_TOO_LARGE) ||
                      (reason == SSF_MQTTC_REASON_RX_PUBLISH_TOPIC_TOO_LONG));
        FUZZ_MC_CHECK(SSFMQTTCGetState() != SSF_MQTTC_STATE_STOPPING);
        break;
    }
}

static void _FuzzMCTxDone(void *ctx, bool isPublished)
{
    FuzzMCApp_t *a = (FuzzMCApp_t *)ctx;

    FUZZ_MC_CHECK((a >= _fz.apps) && (a < &_fz.apps[_fz.appCount]));
    a->dones++;
    a->isPublished = isPublished;
    FUZZ_TRACE("txdone %u %d\n", (unsigned)(a - _fz.apps), (int)isPublished);
}

/* --------------------------------------------------------------------------------------------- */
/* Pumps both tasks once.                                                                        */
/* --------------------------------------------------------------------------------------------- */
static void _FuzzMCPump(void)
{
    (void)SSFMQTTCTask(NULL);
    (void)SSFSMTask(NULL);
}

/* --------------------------------------------------------------------------------------------- */
/* libFuzzer entry point.                                                                        */
/* --------------------------------------------------------------------------------------------- */
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    static const SSFMQTTCSub_t subsOne[] = { { "a/b", SSF_MQTTC_QOS_1 } };
    static const SSFMQTTCSub_t subsThree[] =
    { { "a/b", SSF_MQTTC_QOS_1 }, { "c", SSF_MQTTC_QOS_0 }, { "d/#", SSF_MQTTC_QOS_1 } };
    static const SSFMQTTCSub_t subsWild[] = { { "+/x", SSF_MQTTC_QOS_0 } };
    static SSFMQTTCOpts_t opts;
    static SSFMQTTCWill_t will;
    uint8_t *stream;
    size_t streamLen;
    size_t start;
    size_t i;
    uint64_t rounds;
    uint64_t maxRounds;
    uint32_t pubConn = UINT32_MAX;
    uint32_t k;

    if (size < FUZZ_MC_HDR_LEN) return 0;
    memset(&_fz, 0, sizeof(_fz));
    _fz.splitSeed = data[0];
    _fz.flags = data[1];
    _fz.hdr3 = data[3];
    _fz.hdr4 = data[4];
    _fz.opts = &opts;

    /* The stream in a heap block of exactly its length, cut into segments at FF FE FD */
    streamLen = size - FUZZ_MC_HDR_LEN;
    stream = (uint8_t *)malloc((streamLen > 0u) ? streamLen : 1u);
    FUZZ_MC_CHECK(stream != NULL);
    if (streamLen > 0u) memcpy(stream, &data[FUZZ_MC_HDR_LEN], streamLen);
    start = 0;
    for (i = 0; (i <= streamLen) && (_fz.connCount < FUZZ_MC_MAX_CONNS); i++)
    {
        bool isCut = ((i + 3u) <= streamLen) && (memcmp(&stream[i], "\xFF\xFE\xFD", 3u) == 0);

        if (isCut || (i == streamLen) || ((_fz.connCount + 1u) == FUZZ_MC_MAX_CONNS))
        {
            size_t end = ((_fz.connCount + 1u) == FUZZ_MC_MAX_CONNS) ? streamLen : i;

            _fz.conns[_fz.connCount].seg = &stream[start];
            _fz.conns[_fz.connCount].segLen = end - start;
            _fz.conns[_fz.connCount].pkts =
                (FuzzMCPkt_t *)malloc((((end - start) / 2u) + 1u) * sizeof(FuzzMCPkt_t));
            FUZZ_MC_CHECK(_fz.conns[_fz.connCount].pkts != NULL);
            _FuzzMCScan(&_fz.conns[_fz.connCount]);
            _fz.connCount++;
            if (end == streamLen) break;
            start = i + 3u;
            i += 2u;
        }
    }

    SSFSMInit(SSF_SM_MAX_ACTIVE_EVENTS, SSF_SM_MAX_ACTIVE_TIMERS);
    SSFMQTTCInit(&_fzTransport, 2u + (data[3] & 3u), 256u, 48u + (4u * (uint32_t)data[2]),
                 _FuzzMCRx, NULL, _FuzzMCEvent, NULL);
    memset(&opts, 0, sizeof(opts));
    opts.host = "broker.fuzz";
    opts.port = 1883u;
    opts.clientId = "fuzz-0001";
    opts.keepAliveSec = 600u;
    opts.connectTimeout = FUZZ_MC_LONG;
    opts.subscribeTimeout = FUZZ_MC_LONG;
    opts.txPublishTimeout = FUZZ_MC_LONG;
    opts.reconnectMinWait = FUZZ_MC_LONG;
    opts.reconnectMaxWait = FUZZ_MC_LONG;
    switch (_fz.flags & FUZZ_MC_F_SUBS)
    {
    case 1: opts.subsOpt = subsOne; opts.subCount = 1u; break;
    case 2: opts.subsOpt = subsThree; opts.subCount = 3u; break;
    case 3: opts.subsOpt = subsWild; opts.subCount = 1u; break;
    default: break;
    }
    if ((_fz.hdr3 & FUZZ_MC_F3_WILL) != 0u)
    {
        will.topic = "w/t";
        will.payloadOpt = _fzWillPay;
        will.payloadLen = (uint16_t)sizeof(_fzWillPay);
        will.qos = ((_fz.hdr3 & FUZZ_MC_F3_WILL_QOS1) != 0u) ? SSF_MQTTC_QOS_1 : SSF_MQTTC_QOS_0;
        will.retain = ((_fz.hdr3 & FUZZ_MC_F3_WILL_RETAIN) != 0u);
        opts.willOpt = &will;
    }
    if ((_fz.hdr3 & FUZZ_MC_F3_USER) != 0u)
    {
        opts.usernameOpt = "user";
        if ((_fz.hdr3 & FUZZ_MC_F3_PASS) != 0u)
        {
            opts.passwordOpt = _fzPass;
            opts.passwordLen = (uint16_t)sizeof(_fzPass);
        }
    }
    _FuzzMCCheckSubResults();
    SSFMQTTCStart(&opts);

    /* Every round moves at least a byte or a step along: a stall is a finding */
    maxRounds = 2000u + (16u * (uint64_t)streamLen);
    for (rounds = 0; rounds < maxRounds; rounds++)
    {
        SSFMQTTCState_t state;

        _FuzzMCPump();
        state = SSFMQTTCGetState();
        _FuzzMCCheckSubResults();
        _FuzzMCCheckTxRefusals();
        if (_fz.isStopCalled)
        {
            if (state == SSF_MQTTC_STATE_STOPPED) break;
            continue;
        }

        /* READY: the app publishes once per connection, and may stop */
        if (SSFMQTTCIsReady() && (pubConn != _fz.opens))
        {
            pubConn = _fz.opens;
            for (k = 0; k < 2u; k++)
            {
                uint8_t f = (k == 0u) ? FUZZ_MC_F_PUB1 : FUZZ_MC_F_PUB0;
                FuzzMCApp_t *a = &_fz.apps[_fz.appCount];

                if ((_fz.flags & f) == 0u) continue;
                a->conn = _fz.opens - 1u;
                a->qos = (k == 0u) ? SSF_MQTTC_QOS_1 : SSF_MQTTC_QOS_0;
                if (SSFMQTTCTxPublish("d/e", (const uint8_t *)"p", 1u, a->qos, false,
                                      _FuzzMCTxDone, a)) { _fz.appCount++; }
            }
            if ((_fz.flags & FUZZ_MC_F_STOP_EARLY) != 0u)
            {
                _fz.isStopCalled = true;
                SSFMQTTCStop();
            }
        }

        /* Stop() at the moment byte 4 picks, the first time it comes */
        if ((_fz.isStopAtDone == false) &&
            (((FUZZ_MC_STOP_AT(_fz.hdr4) == 1u) && (state == SSF_MQTTC_STATE_CONNECTING) &&
              _fz.isOpen) ||
             ((FUZZ_MC_STOP_AT(_fz.hdr4) == 2u) && (state == SSF_MQTTC_STATE_SUBSCRIBING)) ||
             ((FUZZ_MC_STOP_AT(_fz.hdr4) == 3u) && (state == SSF_MQTTC_STATE_RECONNECT_WAIT))))
        {
            _fz.isStopAtDone = true;
            _fz.isStopCalled = true;
            SSFMQTTCStop();
            continue;
        }

        /* A wait between connections ends now; with no segment left the app stops */
        if (state == SSF_MQTTC_STATE_RECONNECT_WAIT)
        {
            if (_fz.opens >= _fz.connCount)
            {
                _fz.isStopCalled = true;
                SSFMQTTCStop();
            }
            else SSFSMPutEvent(SSF_SM_MQTTC, SSF_SM_EVENT_MQTTC_TO_RECONNECT);
        }
    }
    FUZZ_MC_CHECK(rounds < maxRounds);
    FUZZ_MC_CHECK((_fz.stopped == 1u) && (SSFMQTTCGetState() == SSF_MQTTC_STATE_STOPPED));
    FUZZ_MC_CHECK(_fz.isOpen == false);
    for (k = 0; k < 4u; k++) _FuzzMCPump();
    FUZZ_MC_CHECK(_fz.stopped == 1u);

    /* Each app publish completed once; true for QoS 1 only with a PUBACK for its id */
    for (k = 0; k < _fz.appCount; k++)
    {
        const FuzzMCApp_t *a = &_fz.apps[k];

        FUZZ_MC_CHECK(a->dones == 1u);
        if (a->isPublished && (a->qos == SSF_MQTTC_QOS_1))
        {
            const FuzzMCConn_t *c = &_fz.conns[a->conn];
            uint32_t j;
            bool isAcked = false;

            FUZZ_MC_CHECK(a->id != 0u);
            for (j = 0; j < c->pktCount; j++)
            {
                if ((c->pkts[j].type == 4u) && (c->pkts[j].id == a->id)) isAcked = true;
            }
            FUZZ_MC_CHECK(isAcked);
        }
    }
    FUZZ_TRACE("conns %u/%u apps %u rounds %llu\n", (unsigned)_fz.opens, (unsigned)_fz.connCount,
               (unsigned)_fz.appCount, (unsigned long long)rounds);

    SSFMQTTCDeInit();                   /* Asserts unless every block was returned */
    SSFSMDeInit();
    for (k = 0; k < _fz.connCount; k++) free(_fz.conns[k].pkts);
    free(stream);
    return 0;
}
