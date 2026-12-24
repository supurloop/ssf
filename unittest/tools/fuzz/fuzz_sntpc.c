/* --------------------------------------------------------------------------------------------- */
/* fuzz_sntpc.c                                                                                  */
/* libFuzzer harness for the ssfsntpc SNTP client, driven by hostile servers (SNTPC-M06).        */
/*                                                                                               */
/* Byte 0 bit 0 picks the mode; the rest of the input is that mode's.                            */
/*                                                                                               */
/* Mode P (bit 0 clear): the reply parser against an exact reference written from RFC 5905.     */
/*   bytes 1..8   t1, big endian, masked to 62 bits (local tick the request was sent)            */
/*   bytes 9..12  t4 - t1, big endian, in ticks                                                  */
/*   byte 13      flags: 0x01 the nonce is bytes 14..21, else the packet's Origin Timestamp      */
/*   bytes 14..21 the nonce (with flag 0x01)                                                     */
/*   bytes 22..   the datagram, in a heap block of exactly its length                            */
/* Checked (any failure aborts):                                                                 */
/*   - the verdict is the reference's: exactly for the length, header, origin, KoD, synchronized */
/*     and timestamp checks; for the delay and distance checks too, except within 2 ticks of     */
/*     either limit, where the parser's rounding to ticks may pick either side (U28); so too for */
/*     a time half an era past the pivot;                                                        */
/*   - a refused reply leaves *timeOut as it was;                                                */
/*   - an OK reply: localTick is t4; stratum, leap and refId are the packet's; delay is within   */
/*     1 tick of the exact max(0, (T4 - T1) - (T3 - T2)); uncertainty is within -1..+3 ticks of  */
/*     the exact root distance and within the limit; unixSys is within 2 ticks of the exact T3  */
/*     + delay / 2 mapped into the era window, and inside the window's first half.               */
/*                                                                                               */
/* Mode C (bit 0 set): the client, started on three servers over a mock datagram transport.     */
/* Byte 0 bits 1..2 pick rateFloorSec: 0 (the default), 60, 3600 or 7200.                        */
/* Each query's open() takes the next record from the input:                                    */
/*   record byte  bits 0..1 action: 0 the query is answered, 1 open() refuses, 2 pollOpen() is   */
/*                ERROR, 3 send() is ERROR; bits 2..4 datagram count (0..7, at most 4 are read   */
/*                before the client must come back, so more test the read limit); bit 5 writes   */
/*                the request's nonce into each datagram's Origin Timestamp                      */
/*   then per datagram: a length byte and that many bytes (cut short at the input's end)        */
/* After a query's datagrams recv() is ERROR (a failed query, no timeout). A wait is ended by    */
/* posting the wait timer's event, so no run sleeps. Past the input, open() refuses. The run     */
/* ends after FUZZ_SNTPC_MAX_QUERIES queries, in DISABLED, or once the input is used up; then    */
/* Stop, SSFSMTask, DeInit.                                                                      */
/* Checked: no SSF assertion; each time delivered is what the parser alone returns for the last  */
/* datagram served, with the query's nonce, t1 and the time's localTick; at most one time per    */
/* query; events in range with serverIndex < 3; each KoD event matches the reply the client      */
/* parsed; after RATE the server's pollSec doubled (capped); a server that sent RATE is not      */
/* failed over to within the floor, and a retry wait ends past its server's floor (kept here     */
/* from the opens, apart from the client's own record); a server disabled by DENY or RSTR        */
/* is never opened again, and nothing is opened after ALL_SERVERS_DISABLED; one open at a time   */
/* and every one closed; no callback but STOPPED after Stop, and STOPPED exactly once.           */
/*                                                                                               */
/* Build with -DFUZZ_SNTPC_TRACE to print what each input reached (for checking seeds).          */
/*                                                                                               */
/* Run:                                                                                          */
/*   ./fuzz_sntpc -max_total_time=600 corpus_dir tools/fuzz/seed_sntpc                           */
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
#include "ssfsntpc.h"

#ifdef FUZZ_SNTPC_TRACE
#define FUZZ_TRACE(...) fprintf(stderr, __VA_ARGS__)
#else
#define FUZZ_TRACE(...)
#endif

#define FUZZ_SNTPC_CHECK(c) do { if (!(c)) { \
    fprintf(stderr, "fuzz_sntpc check failed: %s (line %d)\n", #c, __LINE__); abort(); } \
    } while (0)

#define FUZZ_SNTPC_P_HDR_LEN (22u)
#define FUZZ_SNTPC_MAX_QUERIES (24u)
#define FUZZ_SNTPC_MAX_ROUNDS (4000u)
#define FUZZ_SNTPC_SERVERS (3u)

typedef unsigned __int128 u128_t;
typedef __int128 s128_t;

/* One tick in the reference's units: 2^-64 s / SSF_TICKS_PER_SEC, i.e. ticks scaled by 2^64 */
#define FUZZ_SNTPC_TICK ((s128_t)1 << 64)

static const char *_hosts[FUZZ_SNTPC_SERVERS] = { "s0.example", "s1.example", "192.0.2.2" };

/* --------------------------------------------------------------------------------------------- */
/* Big-endian reads.                                                                             */
/* --------------------------------------------------------------------------------------------- */
static uint64_t _Get64(const uint8_t *b)
{
    uint64_t v = 0;
    uint32_t i;

    for (i = 0; i < 8u; i++) v = (v << 8) | b[i];
    return v;
}

static uint32_t _Get32(const uint8_t *b)
{
    return ((uint32_t)b[0] << 24) | ((uint32_t)b[1] << 16) | ((uint32_t)b[2] << 8) | b[3];
}

static void _Put64(uint8_t *b, uint64_t v)
{
    uint32_t i;

    for (i = 0; i < 8u; i++) b[i] = (uint8_t)(v >> (56u - (8u * i)));
}

/* --------------------------------------------------------------------------------------------- */
/* The reference (RFC 5905 sections 6, 7.3, 7.4, 8 and 14), in exact arithmetic.               */
/* --------------------------------------------------------------------------------------------- */
#define REF_BIT(r) (1u << (uint32_t)(r))

typedef struct
{
    SSFSNTPCReply_t reply;   /* The verdict by the exact values */
    uint32_t allowed;        /* REF_BIT of every verdict accepted: more than one within 2 ticks */
                             /* of the delay or distance limit, where rounding may go either way */
    s128_t delay;            /* max(0, exact delay), tick units scaled by 2^64 */
    s128_t uncertainty;      /* Exact root distance, same units */
    s128_t unixSys;          /* Exact time at T4, same units */
} _Ref_t;

/* Returns the NTP 32.32 timestamp ntp as Unix time in the reference's units, era-mapped */
static s128_t _RefUnix(uint64_t ntp)
{
    s128_t sec = (s128_t)(ntp >> 32) - 2208988800;

    if (sec < (s128_t)SSF_SNTPC_CONFIG_ERA_PIVOT_UNIX) sec += (s128_t)1 << 32;
    return (sec * SSF_TICKS_PER_SEC * FUZZ_SNTPC_TICK) +
           ((s128_t)(uint32_t)ntp * SSF_TICKS_PER_SEC * ((s128_t)1 << 32));
}

/* Sets ref->reply (and ref->allowed near a limit) and, as far as it gets, the exact values */
static void _RefVerdict(const uint8_t *buf, size_t len, uint64_t nonce, SSFPortTick_t t1,
                        SSFPortTick_t t4, _Ref_t *ref)
{
    const s128_t slack = 2 * FUZZ_SNTPC_TICK;
    uint8_t li;
    uint8_t vn;
    uint8_t mode;
    uint64_t t2;
    uint64_t t3;
    int8_t precision;
    s128_t rtt;
    s128_t srv;
    s128_t delay;
    s128_t tol;
    s128_t limit;
    s128_t end;

    if (len < 48u) { ref->reply = SSF_SNTPC_REPLY_BAD_LENGTH; return; }
    li = buf[0] >> 6;
    vn = (buf[0] >> 3) & 7u;
    mode = buf[0] & 7u;
    if ((mode != 4u) || ((vn != 3u) && (vn != 4u)))
    { ref->reply = SSF_SNTPC_REPLY_BAD_HEADER; return; }
    if (_Get64(&buf[24]) != nonce) { ref->reply = SSF_SNTPC_REPLY_BAD_ORIGIN; return; }
    if (buf[1] == 0)
    {
        if (memcmp(&buf[12], "DENY", 4) == 0) ref->reply = SSF_SNTPC_REPLY_KOD_DENY;
        else if (memcmp(&buf[12], "RSTR", 4) == 0) ref->reply = SSF_SNTPC_REPLY_KOD_RSTR;
        else if (memcmp(&buf[12], "RATE", 4) == 0) ref->reply = SSF_SNTPC_REPLY_KOD_RATE;
        else ref->reply = SSF_SNTPC_REPLY_KOD_OTHER;
        return;
    }
    if ((buf[1] >= 16u) || (li == 3u)) { ref->reply = SSF_SNTPC_REPLY_BAD_UNSYNC; return; }
    t2 = _Get64(&buf[32]);
    t3 = _Get64(&buf[40]);
    /* T3 before T2 (a difference of 2^63 units or more counts as before) is refused */
    if ((t2 == 0) || (t3 == 0) || ((int64_t)(t3 - t2) < 0))
    { ref->reply = SSF_SNTPC_REPLY_BAD_TIMESTAMP; return; }

    /* delay = (T4 - T1) - (T3 - T2), exactly; below -tolerance it is refused */
    rtt = (s128_t)(t4 - t1) * FUZZ_SNTPC_TICK;
    srv = (s128_t)(t3 - t2) * SSF_TICKS_PER_SEC * ((s128_t)1 << 32);
    delay = rtt - srv;
    precision = (int8_t)buf[3];
    if (precision > 0) precision = 0;
    tol = FUZZ_SNTPC_TICK;
    if (precision > -64) tol += (s128_t)SSF_TICKS_PER_SEC * ((s128_t)1 << (64 + precision));
    if (delay < (-tol - slack)) { ref->reply = SSF_SNTPC_REPLY_BAD_DELAY; return; }
    if (delay <= (-tol + slack)) ref->allowed |= REF_BIT(SSF_SNTPC_REPLY_BAD_DELAY);
    if (delay < 0) delay = 0;
    ref->delay = delay;

    /* Root distance: delay / 2 + root delay / 2 + root dispersion (16.16 seconds, unsigned) */
    ref->uncertainty = (delay / 2) +
                       ((s128_t)_Get32(&buf[4]) * SSF_TICKS_PER_SEC * ((s128_t)1 << 47)) +
                       ((s128_t)_Get32(&buf[8]) * SSF_TICKS_PER_SEC * ((s128_t)1 << 48));
    limit = (s128_t)SSF_SNTPC_CONFIG_MAX_ROOT_DIST_MS * SSF_TICKS_PER_SEC * FUZZ_SNTPC_TICK / 1000;
    if (ref->uncertainty > (limit + slack)) { ref->reply = SSF_SNTPC_REPLY_BAD_DISTANCE; return; }
    if (ref->uncertainty >= (limit - slack)) ref->allowed |= REF_BIT(SSF_SNTPC_REPLY_BAD_DISTANCE);

    /* Half an era or more past the pivot is refused, as a clock before the pivot reads so */
    ref->unixSys = _RefUnix(t3);
    end = ((s128_t)SSF_SNTPC_CONFIG_ERA_PIVOT_UNIX + ((s128_t)1 << 31)) * SSF_TICKS_PER_SEC *
          FUZZ_SNTPC_TICK;
    if (ref->unixSys >= (end + slack)) { ref->reply = SSF_SNTPC_REPLY_BAD_TIMESTAMP; return; }
    if (ref->unixSys >= (end - slack)) ref->allowed |= REF_BIT(SSF_SNTPC_REPLY_BAD_TIMESTAMP);
    ref->reply = SSF_SNTPC_REPLY_OK;
    ref->unixSys += (delay / 2);
}

/* Fills *ref with the verdicts accepted for buf / len and, as far as it gets, the exact values */
static void _RefParse(const uint8_t *buf, size_t len, uint64_t nonce, SSFPortTick_t t1,
                      SSFPortTick_t t4, _Ref_t *ref)
{
    memset(ref, 0, sizeof(*ref));
    _RefVerdict(buf, len, nonce, t1, t4, ref);
    ref->allowed |= REF_BIT(ref->reply);
}

/* Returns true if a and b differ by at most lo below and hi above, in ticks */
static bool _Near(s128_t a, s128_t exact, int32_t lo, int32_t hi)
{
    return (a >= (exact - (lo * FUZZ_SNTPC_TICK))) && (a <= (exact + (hi * FUZZ_SNTPC_TICK)));
}

/* Checks the parser's result for buf / len against the reference; returns the parser's verdict */
static SSFSNTPCReply_t _CheckParse(const uint8_t *buf, size_t len, uint64_t nonce,
                                   SSFPortTick_t t1, SSFPortTick_t t4, SSFSNTPCTime_t *out)
{
    static const uint8_t pattern = 0xA5u;
    SSFSNTPCTime_t before;
    SSFSNTPCReply_t r;
    _Ref_t ref;
    s128_t limit;
    s128_t lo;
    s128_t hi;

    memset(out, pattern, sizeof(*out));
    memcpy(&before, out, sizeof(before));
    r = _SSFSNTPCParseReplyForTest(buf, len, nonce, t1, t4, out);
    _RefParse(buf, len, nonce, t1, t4, &ref);
    FUZZ_SNTPC_CHECK((r > SSF_SNTPC_REPLY_MIN) && (r < SSF_SNTPC_REPLY_MAX));
    FUZZ_SNTPC_CHECK((ref.allowed & REF_BIT(r)) != 0);

    if (r != SSF_SNTPC_REPLY_OK)
    {
        FUZZ_SNTPC_CHECK(memcmp(&before, out, sizeof(before)) == 0);
        return r;
    }
    /* OK: the reference computed the exact values (it may have refused at a limit's edge, */
    /* where the values are still computed up to that check)                                 */
    FUZZ_SNTPC_CHECK(out->localTick == t4);
    FUZZ_SNTPC_CHECK((out->stratum == buf[1]) && (out->stratum >= 1u) && (out->stratum <= 15u));
    FUZZ_SNTPC_CHECK((out->leap == (buf[0] >> 6)) && (out->leap <= 2u));
    FUZZ_SNTPC_CHECK(memcmp(out->refId, &buf[12], 4) == 0);
    FUZZ_SNTPC_CHECK(out->serverIndex == 0);
    FUZZ_SNTPC_CHECK(_Near((s128_t)out->delay * FUZZ_SNTPC_TICK, ref.delay, 1, 1));
    FUZZ_SNTPC_CHECK(_Near((s128_t)out->uncertainty * FUZZ_SNTPC_TICK, ref.uncertainty, 1, 3));
    limit = (s128_t)SSF_SNTPC_CONFIG_MAX_ROOT_DIST_MS * SSF_TICKS_PER_SEC / 1000;
    FUZZ_SNTPC_CHECK((s128_t)out->uncertainty <= limit);
    FUZZ_SNTPC_CHECK(_Near((s128_t)out->unixSys * FUZZ_SNTPC_TICK, ref.unixSys, 2, 2));
    /* Inside the first half of the era window, plus at most half the largest delay the limit */
    /* on distance allows                                                                     */
    lo = (s128_t)SSF_SNTPC_CONFIG_ERA_PIVOT_UNIX * SSF_TICKS_PER_SEC;
    hi = ((s128_t)SSF_SNTPC_CONFIG_ERA_PIVOT_UNIX + ((s128_t)1 << 31)) * SSF_TICKS_PER_SEC + limit;
    FUZZ_SNTPC_CHECK(((s128_t)out->unixSys >= lo) && ((s128_t)out->unixSys <= hi));
    return r;
}

/* --------------------------------------------------------------------------------------------- */
/* Mode P.                                                                                       */
/* --------------------------------------------------------------------------------------------- */
static void _FuzzParser(const uint8_t *data, size_t size)
{
    SSFSNTPCTime_t out;
    SSFPortTick_t t1;
    SSFPortTick_t t4;
    uint64_t nonce;
    uint8_t *pkt;
    size_t len;
    SSFSNTPCReply_t r;

    if (size < FUZZ_SNTPC_P_HDR_LEN) return;
    t1 = _Get64(&data[1]) & 0x3FFFFFFFFFFFFFFFull;
    t4 = t1 + _Get32(&data[9]);
    len = size - FUZZ_SNTPC_P_HDR_LEN;
    pkt = (uint8_t *)malloc(len + 1u);
    FUZZ_SNTPC_CHECK(pkt != NULL);
    memcpy(pkt, &data[FUZZ_SNTPC_P_HDR_LEN], len);
    if ((data[13] & 0x01u) != 0) nonce = _Get64(&data[14]);
    else nonce = (len >= 32u) ? _Get64(&pkt[24]) : 0;

    r = _CheckParse(pkt, len, nonce, t1, t4, &out);
    FUZZ_TRACE("P reply %d\n", (int)r);
    (void)r;
    free(pkt);
}

/* --------------------------------------------------------------------------------------------- */
/* Mode C: the mock datagram transport and its records.                                          */
/* --------------------------------------------------------------------------------------------- */
static struct
{
    const uint8_t *in;
    size_t inLen;
    size_t pos;                         /* Next unread input byte */
    bool isOpen;
    uint8_t server;                     /* The server the open named */
    uint8_t action;
    uint8_t dgramsLeft;
    bool isPatchNonce;
    uint64_t nonce;                     /* The request's, from send() */
    uint8_t last[256];                  /* The last datagram served, before truncation */
    size_t lastLen;
    bool hasLast;
    uint32_t opens;
    uint32_t closes;
    uint32_t timesThisQuery;
    bool isDisabled[FUZZ_SNTPC_SERVERS];
    bool isRated[FUZZ_SNTPC_SERVERS];   /* Sent RATE */
    SSFPortTick_t opened[FUZZ_SNTPC_SERVERS];  /* Tick of the last open */
    SSFPortTick_t floor;                /* rateFloorSec in ticks */
    bool isWaitEnded;                   /* The next open follows a wait ended early */
    bool isAllDisabled;
    bool isStopCalled;
    uint32_t stoppedEvents;
    uint32_t times;
    uint32_t events;
} _fc;

static bool _FuzzOpen(SSFNetTransport_t *t, SSFCStrIn_t hostStr, size_t hostSize, uint16_t port)
{
    uint8_t rec;

    (void)t; (void)hostSize;
    FUZZ_SNTPC_CHECK(_fc.isOpen == false);
    FUZZ_SNTPC_CHECK(_fc.isAllDisabled == false);
    FUZZ_SNTPC_CHECK(_fc.isStopCalled == false);
    FUZZ_SNTPC_CHECK(port == SSF_SNTPC_PORT_DEFAULT);
    for (_fc.server = 0; _fc.server < FUZZ_SNTPC_SERVERS; _fc.server++)
    {
        if (strcmp(hostStr, _hosts[_fc.server]) == 0) break;
    }
    FUZZ_SNTPC_CHECK(_fc.server < FUZZ_SNTPC_SERVERS);
    FUZZ_SNTPC_CHECK(_fc.isDisabled[_fc.server] == false);
    /* A failover open: not a server still inside its floor */
    FUZZ_SNTPC_CHECK(_fc.isWaitEnded || (_fc.isRated[_fc.server] == false) ||
                     ((SSFPortGetTick64() - _fc.opened[_fc.server]) >= _fc.floor));
    _fc.isWaitEnded = false;
    _fc.opened[_fc.server] = SSFPortGetTick64();
    _fc.opens++;
    _fc.timesThisQuery = 0;
    _fc.hasLast = false;
    _fc.nonce = 0;

    /* Past the input every open() refuses */
    if (_fc.pos >= _fc.inLen) { _fc.action = 1u; _fc.dgramsLeft = 0; }
    else
    {
        rec = _fc.in[_fc.pos++];
        _fc.action = rec & 3u;
        _fc.dgramsLeft = (rec >> 2) & 7u;
        _fc.isPatchNonce = ((rec & 0x20u) != 0);
    }
    FUZZ_TRACE("C open %u action %u dgrams %u\n", _fc.server, _fc.action, _fc.dgramsLeft);
    if (_fc.action == 1u) return false;
    _fc.isOpen = true;
    return true;
}

static SSFNetIOResult_t _FuzzPollOpen(SSFNetTransport_t *t)
{
    (void)t;
    FUZZ_SNTPC_CHECK(_fc.isOpen);
    return (_fc.action == 2u) ? SSF_NET_IO_ERROR : SSF_NET_IO_SUCCESS;
}

static SSFNetIOResult_t _FuzzSend(SSFNetTransport_t *t, const uint8_t *buf, size_t bufLen,
                                  size_t *sentOut)
{
    (void)t;
    FUZZ_SNTPC_CHECK(_fc.isOpen && (buf != NULL) && (bufLen == SSF_SNTPC_PKT_SIZE));
    FUZZ_SNTPC_CHECK((sentOut != NULL) && (buf[0] == 0x23u));
    if (_fc.action == 3u) return SSF_NET_IO_ERROR;
    _fc.nonce = _Get64(&buf[40]);
    FUZZ_SNTPC_CHECK(_fc.nonce != 0);
    *sentOut = bufLen;
    return SSF_NET_IO_SUCCESS;
}

static SSFNetIOResult_t _FuzzRecv(SSFNetTransport_t *t, uint8_t *buf, size_t bufSize,
                                  size_t *gotOut)
{
    size_t len;

    (void)t;
    FUZZ_SNTPC_CHECK(_fc.isOpen && (buf != NULL) && (bufSize > 0) && (gotOut != NULL));
    FUZZ_SNTPC_CHECK(_fc.nonce != 0);
    if ((_fc.dgramsLeft == 0) || (_fc.pos >= _fc.inLen)) return SSF_NET_IO_ERROR;
    _fc.dgramsLeft--;
    len = _fc.in[_fc.pos++];
    if (len > (_fc.inLen - _fc.pos)) len = _fc.inLen - _fc.pos;
    memcpy(_fc.last, &_fc.in[_fc.pos], len);
    _fc.pos += len;
    if (_fc.isPatchNonce && (len >= 32u)) _Put64(&_fc.last[24], _fc.nonce);
    _fc.lastLen = len;
    _fc.hasLast = true;
    /* A datagram longer than the buffer is cut to it (_net/README.md, datagram transports) */
    if (len > bufSize) len = bufSize;
    memcpy(buf, _fc.last, len);
    *gotOut = len;
    return SSF_NET_IO_SUCCESS;
}

static SSFNetIOResult_t _FuzzShutdown(SSFNetTransport_t *t)
{
    (void)t;
    return SSF_NET_IO_SUCCESS;
}

static void _FuzzClose(SSFNetTransport_t *t)
{
    (void)t;
    FUZZ_SNTPC_CHECK(_fc.isOpen);
    _fc.isOpen = false;
    _fc.closes++;
}

static SSFNetTransport_t _fzTransport =
{
    _FuzzOpen, _FuzzPollOpen, _FuzzSend, _FuzzRecv, _FuzzShutdown, _FuzzClose
};

/* --------------------------------------------------------------------------------------------- */
/* Mode C: callbacks.                                                                            */
/* --------------------------------------------------------------------------------------------- */
static void _FuzzTime(void *ctx, const SSFSNTPCTime_t *t)
{
    SSFSNTPCTime_t again;
    SSFSNTPCReply_t r;
    size_t len;

    (void)ctx;
    FUZZ_SNTPC_CHECK(t != NULL);
    FUZZ_SNTPC_CHECK(_fc.isStopCalled == false);
    FUZZ_SNTPC_CHECK(_fc.timesThisQuery == 0);
    FUZZ_SNTPC_CHECK(_fc.hasLast && (t->serverIndex == _fc.server));
    _fc.timesThisQuery++;
    _fc.times++;

    /* The parser alone, on the datagram as the client got it, gives the same time */
    len = (_fc.lastLen > SSF_SNTPC_PKT_SIZE) ? SSF_SNTPC_PKT_SIZE : _fc.lastLen;
    r = _CheckParse(_fc.last, len, _SSFSNTPCUTView->nonce, _SSFSNTPCUTView->t1, t->localTick, &again);
    FUZZ_SNTPC_CHECK(r == SSF_SNTPC_REPLY_OK);
    again.serverIndex = t->serverIndex;
    FUZZ_SNTPC_CHECK(memcmp(&again, t, sizeof(again)) == 0);
    FUZZ_TRACE("C time from %u\n", t->serverIndex);
}

static void _FuzzEvent(void *ctx, SSFSNTPCEvent_t event, uint8_t serverIndex)
{
    uint32_t prev;

    (void)ctx;
    FUZZ_SNTPC_CHECK((event > SSF_SNTPC_EVENT_MIN) && (event < SSF_SNTPC_EVENT_MAX));
    FUZZ_SNTPC_CHECK(serverIndex < FUZZ_SNTPC_SERVERS);
    FUZZ_TRACE("C event %d server %u\n", (int)event, serverIndex);
    _fc.events++;
    if (event == SSF_SNTPC_EVENT_STOPPED) { _fc.stoppedEvents++; return; }
    FUZZ_SNTPC_CHECK(_fc.isStopCalled == false);

    switch (event)
    {
    case SSF_SNTPC_EVENT_SERVER_KOD_DENY:
        FUZZ_SNTPC_CHECK(_SSFSNTPCUTView->reply == SSF_SNTPC_REPLY_KOD_DENY);
        _fc.isDisabled[serverIndex] = true;
        break;
    case SSF_SNTPC_EVENT_SERVER_KOD_RSTR:
        FUZZ_SNTPC_CHECK(_SSFSNTPCUTView->reply == SSF_SNTPC_REPLY_KOD_RSTR);
        _fc.isDisabled[serverIndex] = true;
        break;
    case SSF_SNTPC_EVENT_SERVER_KOD_RATE:
        FUZZ_SNTPC_CHECK(_SSFSNTPCUTView->reply == SSF_SNTPC_REPLY_KOD_RATE);
        _fc.isRated[serverIndex] = true;
        /* Reported after the doubling */
        prev = _SSFSNTPCUTView->servers[serverIndex].pollSec;
        FUZZ_SNTPC_CHECK((prev == SSF_SNTPC_POLL_SEC_MAX) ||
                         ((prev >= (2u * SSF_SNTPC_POLL_SEC_MIN)) && ((prev % 2u) == 0)));
        break;
    case SSF_SNTPC_EVENT_SERVER_BAD_REPLY:
        FUZZ_SNTPC_CHECK((_SSFSNTPCUTView->reply != SSF_SNTPC_REPLY_OK) &&
                         (_SSFSNTPCUTView->reply != SSF_SNTPC_REPLY_KOD_DENY) &&
                         (_SSFSNTPCUTView->reply != SSF_SNTPC_REPLY_KOD_RSTR) &&
                         (_SSFSNTPCUTView->reply != SSF_SNTPC_REPLY_KOD_RATE));
        break;
    case SSF_SNTPC_EVENT_ALL_SERVERS_DISABLED:
        FUZZ_SNTPC_CHECK(_fc.isDisabled[0] && _fc.isDisabled[1] && _fc.isDisabled[2]);
        _fc.isAllDisabled = true;
        break;
    default:
        break;
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Mode C.                                                                                       */
/* --------------------------------------------------------------------------------------------- */
static void _FuzzClient(const uint8_t *data, size_t size)
{
    static const uint32_t floors[] = { 0, 60u, 3600u, 7200u };
    SSFSNTPCServer_t servers[FUZZ_SNTPC_SERVERS];
    SSFSNTPCOpts_t opts;
    SSFSNTPCState_t state;
    uint32_t pollPrev[FUZZ_SNTPC_SERVERS];
    uint32_t opens;
    uint32_t i;
    uint32_t k;

    memset(&_fc, 0, sizeof(_fc));
    _fc.in = &data[1];
    _fc.inLen = size - 1u;

    SSFSMInit(SSF_SM_MAX_ACTIVE_EVENTS, SSF_SM_MAX_ACTIVE_TIMERS);
    SSFSNTPCInit(&_fzTransport, _FuzzTime, NULL, _FuzzEvent, NULL);
    memset(&opts, 0, sizeof(opts));
    for (i = 0; i < FUZZ_SNTPC_SERVERS; i++) { servers[i].host = _hosts[i]; servers[i].port = 0; }
    opts.servers = servers;
    opts.serverCount = FUZZ_SNTPC_SERVERS;
    opts.pollSec = SSF_SNTPC_POLL_SEC_MIN;
    opts.startJitterMax = 1u;
    opts.rateFloorSec = floors[(data[0] >> 1) & 3u];
    _fc.floor = (SSFPortTick_t)((opts.rateFloorSec == 0) ? 7200u : opts.rateFloorSec) *
                SSF_TICKS_PER_SEC;
    _fc.isWaitEnded = true;
    FUZZ_SNTPC_CHECK(SSFSNTPCStart(&opts));

    for (i = 0; i < FUZZ_SNTPC_MAX_ROUNDS; i++)
    {
        for (k = 0; k < FUZZ_SNTPC_SERVERS; k++) pollPrev[k] = _SSFSNTPCUTView->servers[k].pollSec;
        (void)SSFSMTask(NULL);
        (void)SSFSNTPCTask(NULL);
        /* pollSec only ever doubles (RATE), capped */
        for (k = 0; k < FUZZ_SNTPC_SERVERS; k++)
        {
            uint32_t p = _SSFSNTPCUTView->servers[k].pollSec;

            FUZZ_SNTPC_CHECK(p <= SSF_SNTPC_POLL_SEC_MAX);
            FUZZ_SNTPC_CHECK((p == pollPrev[k]) || (p == (2u * pollPrev[k])) ||
                             ((p == SSF_SNTPC_POLL_SEC_MAX) && (pollPrev[k] < p)));
        }
        state = SSFSNTPCGetState();
        if (state == SSF_SNTPC_STATE_DISABLED) break;
        if ((state == SSF_SNTPC_STATE_WAIT_START) || (state == SSF_SNTPC_STATE_WAIT_POLL) ||
            (state == SSF_SNTPC_STATE_WAIT_RETRY))
        {
            /* A retry wait ends once the server picked for it may be asked */
            if (state == SSF_SNTPC_STATE_WAIT_RETRY)
            {
                k = _SSFSNTPCUTView->serverIndex;
                FUZZ_SNTPC_CHECK((_fc.isRated[k] == false) ||
                                 ((SSFPortGetTick64() + _ssfsntpcUTLastWait) >=
                                  (_fc.opened[k] + _fc.floor)));
            }
            /* Used up? Else end the wait now */
            if ((_fc.pos >= _fc.inLen) || (_fc.opens >= FUZZ_SNTPC_MAX_QUERIES)) break;
            FUZZ_TRACE("C wait %d ends\n", (int)state);
            /* The wait ends in a new query; one that fails at once may return to this state */
            opens = _fc.opens;
            _fc.isWaitEnded = true;
            SSFSMPutEvent(SSF_SM_SNTPC, SSF_SM_EVENT_SNTPC_TO_WAIT);
            for (k = 0; (k < 8u) && (_fc.opens == opens); k++) (void)SSFSMTask(NULL);
            FUZZ_SNTPC_CHECK(_fc.opens > opens);
        }
    }
    /* The client always makes progress: a query ends within a few rounds */
    FUZZ_SNTPC_CHECK(i < FUZZ_SNTPC_MAX_ROUNDS);

    _fc.isStopCalled = true;
    SSFSNTPCStop();
    for (k = 0; (k < 8u) && (SSFSNTPCGetState() != SSF_SNTPC_STATE_STOPPED); k++)
    { (void)SSFSMTask(NULL); }
    FUZZ_SNTPC_CHECK(SSFSNTPCGetState() == SSF_SNTPC_STATE_STOPPED);
    FUZZ_SNTPC_CHECK(_fc.stoppedEvents == 1u);
    FUZZ_SNTPC_CHECK((_fc.isOpen == false) && (_fc.closes <= _fc.opens));
    FUZZ_TRACE("C end: %u opens, %u times, %u events\n", _fc.opens, _fc.times, _fc.events);
    SSFSNTPCDeInit();
    SSFSMDeInit();
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 1u) return 0;
    if ((data[0] & 1u) == 0) _FuzzParser(data, size);
    else _FuzzClient(data, size);
    return 0;
}
