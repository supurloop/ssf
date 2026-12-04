/* --------------------------------------------------------------------------------------------- */
/* fuzz_mqttpkt.c                                                                                */
/* libFuzzer harness for the ssfmqttpkt MQTT 3.1.1 codec, against references written from the   */
/* specification in this file.                                                                   */
/*                                                                                               */
/* Byte 0 bits 0..1 pick the mode; the rest of the input is that mode's.                         */
/*                                                                                               */
/* Mode 0, framing and decoders: the input is a broker's byte stream. SSFMQTTPktFrame() is run   */
/*   on what is left of it, in a heap block of exactly that length, and must give the verdict    */
/*   and length of a reference framer (2.2: type 0 and 15 reserved, 1..4 length bytes in their   */
/*   shortest form). Each complete packet, in a block of exactly its length, then goes to every  */
/*   decoder, whose verdict must equal a reference's for that packet type (3.2 CONNACK, 3.4      */
/*   PUBACK, 3.9 SUBACK, 3.13 PINGRESP, 3.3 PUBLISH with its topic rules 1.5.3, 3.3.2.1, 4.7.3);  */
/*   accepted packets must decode to the packet's own fields. Framing stops at the first packet  */
/*   that is not complete.                                                                       */
/* Mode 1, strings: the input (up to 299 bytes, cut at a NUL) as a topic name and as a filter.   */
/*   SSFMQTTPktIsValidTopic / IsValidFilter must equal the reference rules (1.5.3 text, no       */
/*   controls or noncharacters, 4.7.1 wildcards). A valid topic is encoded as a PUBLISH (QoS,    */
/*   retain and a payload of 0..3 bytes from byte 0) into a block of exactly PublishLen() bytes; */
/*   the bytes must equal the reference encoding and frame and decode back to the same fields.   */
/* Mode 2, CONNECT: byte 1 flags (0x01 will, 0x02 will QoS 1, 0x04 will retain, 0x08 username,   */
/*   0x10 password), bytes 2..3 keep-alive, then length-prefixed fields: client id, will topic,  */
/*   will message, username, password (each a length byte, cut short at the input's end). Only   */
/*   arguments the encoder's contract allows are passed (else the input is skipped). The         */
/*   encoding, into a block of exactly ConnectLen() bytes, must equal the reference's (3.1).     */
/* Mode 3, SUBSCRIBE: byte 1 count 1..4 and QoS bits, bytes 2..3 the packet id (0 is skipped),   */
/*   then length-prefixed filters; invalid filters skip the input. The encoding must equal the   */
/*   reference's (3.8). PUBACK, PINGREQ and DISCONNECT are checked against their fixed bytes.    */
/*                                                                                               */
/* Any disagreement aborts; ASan and UBSan catch memory errors and undefined behaviour, and a    */
/* failed SSF_REQUIRE exits (only contract-legal arguments are passed, so that is a finding too). */
/*                                                                                               */
/* Run:                                                                                          */
/*   ./fuzz_mqttpkt -max_total_time=600 corpus_dir tools/fuzz/seed_mqttpkt                       */
/* --------------------------------------------------------------------------------------------- */
#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>
#include <stdlib.h>
#include <string.h>
#include <stdio.h>

#include "ssfport.h"
#include "ssfutf8.h"
#include "ssfmqttpkt.h"

#define FUZZ_MP_CHECK(c) do { if (!(c)) { \
    fprintf(stderr, "fuzz_mqttpkt check failed: %s (line %d)\n", #c, __LINE__); abort(); } \
    } while (0)

#define FUZZ_MP_MAX_STR (299u)
#define FUZZ_MP_MAX_SUBS (4u)

/* Reference framer verdicts */
#define FUZZ_MP_MALFORMED (0)
#define FUZZ_MP_INCOMPLETE (1)
#define FUZZ_MP_COMPLETE (2)

/* A growable byte string for the reference encoders */
typedef struct
{
    uint8_t b[1024];
    size_t n;
} FuzzMPBuf_t;

/* --------------------------------------------------------------------------------------------- */
/* Returns a copy of n bytes in a heap block of exactly n bytes (1 if n is 0).                   */
/* --------------------------------------------------------------------------------------------- */
static uint8_t *_FuzzMPDup(const uint8_t *p, size_t n)
{
    uint8_t *c = (uint8_t *)malloc((n > 0u) ? n : 1u);

    FUZZ_MP_CHECK(c != NULL);
    if (n > 0u) memcpy(c, p, n);
    return c;
}

/* --------------------------------------------------------------------------------------------- */
/* Reference fixed header (2.2): sets *hdr and *rem when the length is complete.                 */
/* --------------------------------------------------------------------------------------------- */
static int _FuzzMPRefFrame(const uint8_t *b, size_t n, size_t *hdr, uint64_t *rem)
{
    uint64_t r = 0;
    uint64_t m = 1;
    size_t i;

    *hdr = 0;
    *rem = 0;
    if (n == 0u) return FUZZ_MP_INCOMPLETE;
    if (((b[0] >> 4) == 0u) || ((b[0] >> 4) == 15u)) return FUZZ_MP_MALFORMED;
    for (i = 1; i <= 4u; i++)
    {
        if (i >= n) return FUZZ_MP_INCOMPLETE;
        r += (uint64_t)(b[i] & 0x7Fu) * m;
        if ((b[i] & 0x80u) == 0u) break;
        m *= 128u;
    }
    if (i > 4u) return FUZZ_MP_MALFORMED;
    /* The shortest form: a length of more than one byte never ends in a zero byte */
    if ((i > 1u) && (b[i] == 0u)) return FUZZ_MP_MALFORMED;
    *hdr = i + 1u;
    *rem = r;
    return ((*hdr + r) <= n) ? FUZZ_MP_COMPLETE : FUZZ_MP_INCOMPLETE;
}

/* --------------------------------------------------------------------------------------------- */
/* Reference text rule for strings the client sends: 1.5.3 plus the code points a broker may    */
/* close on (controls, DEL, noncharacters).                                                      */
/* --------------------------------------------------------------------------------------------- */
static bool _FuzzMPRefText(const uint8_t *s, size_t n)
{
    size_t p = 0;
    uint32_t cp;
    size_t k;

    if (SSFUTF8IsValid(s, n, false) == false) return false;
    while (p < n)
    {
        FUZZ_MP_CHECK(SSFUTF8DecodeNext(&s[p], n - p, &cp, &k));
        if ((cp < 0x20u) || ((cp >= 0x7Fu) && (cp <= 0x9Fu))) return false;
        if (((cp >= 0xFDD0u) && (cp <= 0xFDEFu)) || ((cp & 0xFFFEu) == 0xFFFEu)) return false;
        p += k;
    }
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Reference outbound topic name: 1..65535 bytes of text, no wildcard (4.7.3, 3.3.2.1).          */
/* --------------------------------------------------------------------------------------------- */
static bool _FuzzMPRefTopic(const uint8_t *s, size_t n)
{
    size_t i;

    if ((n < 1u) || (n > 65535u)) return false;
    for (i = 0; i < n; i++) if ((s[i] == '+') || (s[i] == '#')) return false;
    return _FuzzMPRefText(s, n);
}

/* --------------------------------------------------------------------------------------------- */
/* Reference filter: 1..65535 bytes of text; '#' alone in the last level, '+' alone in a level.  */
/* --------------------------------------------------------------------------------------------- */
static bool _FuzzMPRefFilter(const uint8_t *s, size_t n)
{
    size_t i;

    if ((n < 1u) || (n > 65535u)) return false;
    for (i = 0; i < n; i++)
    {
        bool isLevelStart = (i == 0u) || (s[i - 1u] == '/');
        bool isLevelEnd = ((i + 1u) == n) || (s[i + 1u] == '/');

        if ((s[i] == '#') && !(isLevelStart && ((i + 1u) == n))) return false;
        if ((s[i] == '+') && !(isLevelStart && isLevelEnd)) return false;
    }
    return _FuzzMPRefText(s, n);
}

/* --------------------------------------------------------------------------------------------- */
/* Reference inbound topic: 1..65535 bytes, well-formed UTF-8, no U+0000 or wildcard.            */
/* --------------------------------------------------------------------------------------------- */
static bool _FuzzMPRefInTopic(const uint8_t *t, size_t n)
{
    size_t i;

    if ((n < 1u) || (n > 65535u)) return false;
    for (i = 0; i < n; i++) if ((t[i] == 0u) || (t[i] == '+') || (t[i] == '#')) return false;
    return SSFUTF8IsValid(t, n, false);
}

/* --------------------------------------------------------------------------------------------- */
/* Reference encoder helpers.                                                                    */
/* --------------------------------------------------------------------------------------------- */
static void _FuzzMPPut(FuzzMPBuf_t *w, const uint8_t *p, size_t n)
{
    FUZZ_MP_CHECK((w->n + n) <= sizeof(w->b));
    if (n > 0u) memcpy(&w->b[w->n], p, n);
    w->n += n;
}

static void _FuzzMPPutU8(FuzzMPBuf_t *w, uint8_t v)
{
    _FuzzMPPut(w, &v, 1u);
}

static void _FuzzMPPutU16(FuzzMPBuf_t *w, uint16_t v)
{
    _FuzzMPPutU8(w, (uint8_t)(v >> 8));
    _FuzzMPPutU8(w, (uint8_t)v);
}

static void _FuzzMPPutField(FuzzMPBuf_t *w, const uint8_t *p, size_t n)
{
    _FuzzMPPutU16(w, (uint16_t)n);
    _FuzzMPPut(w, p, n);
}

/* Writes the fixed header for type byte t and the variable part in body to out */
static void _FuzzMPPacket(FuzzMPBuf_t *out, uint8_t t, const FuzzMPBuf_t *body)
{
    size_t r = body->n;

    out->n = 0;
    _FuzzMPPutU8(out, t);
    do
    {
        uint8_t d = (uint8_t)(r % 128u);

        r /= 128u;
        if (r > 0u) d |= 0x80u;
        _FuzzMPPutU8(out, d);
    } while (r > 0u);
    _FuzzMPPut(out, body->b, body->n);
}

/* --------------------------------------------------------------------------------------------- */
/* Mode 0: runs every decoder on one complete packet p of n bytes and checks each verdict.       */
/* --------------------------------------------------------------------------------------------- */
static void _FuzzMPDecodeAll(const uint8_t *p, size_t n)
{
    uint8_t *c = _FuzzMPDup(p, n);
    size_t hdr;
    uint64_t rem;
    uint8_t t;
    uint8_t fl;
    const uint8_t *body;
    bool sp;
    uint8_t code;
    uint16_t pid;
    uint8_t codes[8];
    uint32_t cnt;
    SSFMQTTPktPublish_t pub;
    bool r;
    bool ref;

    FUZZ_MP_CHECK(_FuzzMPRefFrame(c, n, &hdr, &rem) == FUZZ_MP_COMPLETE);
    FUZZ_MP_CHECK((hdr + rem) == n);
    t = (uint8_t)(c[0] >> 4);
    fl = (uint8_t)(c[0] & 0x0Fu);
    body = &c[hdr];

    /* CONNACK (3.2): flags 0, length 2, reserved acknowledge flags 0 */
    r = SSFMQTTPktDecodeConnAck(c, n, &sp, &code);
    ref = (t == 2u) && (fl == 0u) && (rem == 2u) && ((body[0] & 0xFEu) == 0u);
    FUZZ_MP_CHECK(r == ref);
    if (r) FUZZ_MP_CHECK((sp == ((body[0] & 1u) != 0u)) && (code == body[1]));

    /* PUBACK (3.4): flags 0, length 2, packet id not 0 */
    r = SSFMQTTPktDecodePubAck(c, n, &pid);
    ref = (t == 4u) && (fl == 0u) && (rem == 2u) && ((body[0] | body[1]) != 0u);
    FUZZ_MP_CHECK(r == ref);
    if (r) FUZZ_MP_CHECK(pid == (uint16_t)((body[0] << 8) | body[1]));

    /* PINGRESP (3.13): flags 0, length 0 */
    r = SSFMQTTPktDecodePingResp(c, n);
    ref = (t == 13u) && (fl == 0u) && (rem == 0u);
    FUZZ_MP_CHECK(r == ref);

    /* SUBACK (3.9): flags 0, id not 0, 1..codesSize return codes, each 0, 1, 2 or 0x80 */
    r = SSFMQTTPktDecodeSubAck(c, n, &pid, codes, sizeof(codes), &cnt);
    ref = (t == 9u) && (fl == 0u) && (rem >= 3u) && ((rem - 2u) <= sizeof(codes)) &&
          ((body[0] | body[1]) != 0u);
    if (ref)
    {
        uint64_t k;

        for (k = 0; k < (rem - 2u); k++)
        {
            uint8_t v = body[2u + k];

            if (!((v <= 2u) || (v == 0x80u))) ref = false;
        }
    }
    FUZZ_MP_CHECK(r == ref);
    if (r)
    {
        FUZZ_MP_CHECK(pid == (uint16_t)((body[0] << 8) | body[1]));
        FUZZ_MP_CHECK((cnt == (rem - 2u)) && (memcmp(codes, &body[2], cnt) == 0));
    }

    /* PUBLISH (3.3): QoS 3 and DUP with QoS 0 refused; topic; id not 0 when QoS > 0 */
    r = SSFMQTTPktDecodePublish(c, n, &pub);
    {
        unsigned q = (fl >> 1) & 3u;

        ref = (t == 3u) && (q != 3u) && !((q == 0u) && ((fl & 8u) != 0u));
        if (ref)
        {
            size_t tl;

            if (rem < 2u) ref = false;
            else
            {
                tl = ((size_t)body[0] << 8) | body[1];
                if ((2u + tl) > rem) ref = false;
                else if (_FuzzMPRefInTopic(&body[2], tl) == false) ref = false;
                else if ((q > 0u) && (((2u + tl + 2u) > rem) ||
                                      ((body[2u + tl] | body[3u + tl]) == 0u))) ref = false;
            }
        }
        FUZZ_MP_CHECK(r == ref);
        if (r)
        {
            size_t idLen = (q > 0u) ? 2u : 0u;

            FUZZ_MP_CHECK(pub.topic == &body[2]);
            FUZZ_MP_CHECK(((size_t)pub.topicLen + 2u + idLen + pub.payloadLen) == rem);
            FUZZ_MP_CHECK((unsigned)pub.qos == q);
            FUZZ_MP_CHECK(pub.retain == ((fl & 1u) != 0u));
            FUZZ_MP_CHECK(pub.dup == ((fl & 8u) != 0u));
            if (q > 0u)
            {
                FUZZ_MP_CHECK(pub.packetId == (uint16_t)((body[2u + pub.topicLen] << 8) |
                                                         body[3u + pub.topicLen]));
            }
            else FUZZ_MP_CHECK(pub.packetId == 0u);
            FUZZ_MP_CHECK((pub.payloadLen == 0u) == (pub.payload == NULL));
            if (pub.payloadLen > 0u) FUZZ_MP_CHECK((pub.payload + pub.payloadLen) == (c + n));
        }
    }
    free(c);
}

/* --------------------------------------------------------------------------------------------- */
/* Mode 0: frames the stream packet by packet.                                                   */
/* --------------------------------------------------------------------------------------------- */
static void _FuzzMPFrame(const uint8_t *data, size_t size)
{
    size_t off = 0;

    while (off < size)
    {
        size_t len = size - off;
        uint8_t *c = _FuzzMPDup(&data[off], len);
        size_t pktLen = 12345u;
        size_t hdr;
        uint64_t rem;
        SSFMQTTPktFrame_t fr = SSFMQTTPktFrame(c, len, &pktLen);
        int rf = _FuzzMPRefFrame(c, len, &hdr, &rem);

        free(c);
        if (rf == FUZZ_MP_MALFORMED)
        {
            FUZZ_MP_CHECK((fr == SSF_MQTT_PKT_FRAME_MALFORMED) && (pktLen == 0u));
            break;
        }
        if (rf == FUZZ_MP_INCOMPLETE)
        {
            FUZZ_MP_CHECK(fr == SSF_MQTT_PKT_FRAME_INCOMPLETE);
            /* The total length once the header is complete, else 0 */
            FUZZ_MP_CHECK(pktLen == ((hdr > 0u) ? (size_t)(hdr + rem) : 0u));
            break;
        }
        FUZZ_MP_CHECK((fr == SSF_MQTT_PKT_FRAME_COMPLETE) && (pktLen == (hdr + rem)));
        _FuzzMPDecodeAll(&data[off], pktLen);
        off += pktLen;
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Mode 1: topic and filter validation, and a PUBLISH encode / frame / decode round trip.        */
/* --------------------------------------------------------------------------------------------- */
static void _FuzzMPStrings(uint8_t sel, const uint8_t *data, size_t size)
{
    static const uint8_t pay[3] = { 0x00, 0xFFu, 0x30u };
    char s[FUZZ_MP_MAX_STR + 1u];
    size_t len = (size < FUZZ_MP_MAX_STR) ? size : FUZZ_MP_MAX_STR;
    size_t sl;
    bool vt;
    bool vf;

    memcpy(s, data, len);
    s[len] = 0;
    sl = strlen(s);
    vt = SSFMQTTPktIsValidTopic(s, sizeof(s));
    vf = SSFMQTTPktIsValidFilter(s, sizeof(s));
    FUZZ_MP_CHECK(vt == _FuzzMPRefTopic((const uint8_t *)s, sl));
    FUZZ_MP_CHECK(vf == _FuzzMPRefFilter((const uint8_t *)s, sl));
    /* A size that cuts the string short makes it not terminated within the size: invalid */
    if (sl > 0u) FUZZ_MP_CHECK(SSFMQTTPktIsValidTopic(s, sl) == false);

    if (vt)
    {
        SSFMQTTCQoS_t q = ((sel & 0x04u) != 0u) ? SSF_MQTTC_QOS_1 : SSF_MQTTC_QOS_0;
        bool retain = ((sel & 0x08u) != 0u);
        size_t payLen = (sel >> 4) & 3u;
        uint16_t id = (q == SSF_MQTTC_QOS_1) ? (uint16_t)(0x0101u * ((sel | 1u) & 0xFFu)) : 0u;
        size_t plen = SSFMQTTPktPublishLen(sl, payLen, q);
        uint8_t *buf;
        size_t elen = 0;
        size_t fl = 0;
        SSFMQTTPktPublish_t pub;
        FuzzMPBuf_t body;
        FuzzMPBuf_t ref;

        /* Reference (3.3): topic field, id for QoS 1, payload */
        body.n = 0;
        _FuzzMPPutField(&body, (const uint8_t *)s, sl);
        if (q == SSF_MQTTC_QOS_1) _FuzzMPPutU16(&body, id);
        _FuzzMPPut(&body, pay, payLen);
        _FuzzMPPacket(&ref, (uint8_t)(0x30u | ((uint8_t)q << 1) | (retain ? 1u : 0u)), &body);
        FUZZ_MP_CHECK(plen == ref.n);

        buf = (uint8_t *)malloc(plen);
        FUZZ_MP_CHECK(buf != NULL);
        SSFMQTTPktEncodePublish(buf, plen, &elen, s, sizeof(s), (payLen > 0u) ? pay : NULL,
                                payLen, q, retain, id);
        FUZZ_MP_CHECK((elen == ref.n) && (memcmp(buf, ref.b, elen) == 0));
        FUZZ_MP_CHECK((SSFMQTTPktFrame(buf, elen, &fl) == SSF_MQTT_PKT_FRAME_COMPLETE) &&
                      (fl == elen));
        FUZZ_MP_CHECK(SSFMQTTPktDecodePublish(buf, elen, &pub));
        FUZZ_MP_CHECK((pub.topicLen == sl) && (memcmp(pub.topic, s, sl) == 0));
        FUZZ_MP_CHECK((pub.payloadLen == payLen) && (pub.qos == q) && (pub.retain == retain));
        FUZZ_MP_CHECK((pub.packetId == id) && (pub.dup == false));
        if (payLen > 0u) FUZZ_MP_CHECK(memcmp(pub.payload, pay, payLen) == 0);
        free(buf);
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Takes a length-prefixed field from the input into out (NUL terminated); returns its length.  */
/* --------------------------------------------------------------------------------------------- */
static size_t _FuzzMPField(const uint8_t **data, size_t *size, char *out, size_t outSize)
{
    size_t n;

    if (*size == 0u) { out[0] = 0; return 0; }
    n = **data;
    (*data)++;
    (*size)--;
    if (n > *size) n = *size;
    if (n >= outSize) n = outSize - 1u;
    memcpy(out, *data, n);
    out[n] = 0;
    *data += n;
    *size -= n;
    return n;
}

/* --------------------------------------------------------------------------------------------- */
/* Mode 2: CONNECT against the reference encoding (3.1).                                         */
/* --------------------------------------------------------------------------------------------- */
static void _FuzzMPConnect(const uint8_t *data, size_t size)
{
    char clientId[256];
    char willTopic[256];
    char willMsg[256];
    char user[256];
    char pass[256];
    size_t idLen;
    size_t wtLen;
    size_t wmLen;
    size_t uLen;
    size_t pLen;
    uint8_t f;
    uint16_t keepAlive;
    SSFMQTTPktWill_t will;
    bool isWill;
    bool isUser;
    bool isPass;
    uint8_t flags = 0x02u;               /* Clean session */
    FuzzMPBuf_t body;
    FuzzMPBuf_t ref;
    size_t clen;
    size_t elen = 0;
    uint8_t *buf;

    if (size < 3u) return;
    f = data[0];
    keepAlive = (uint16_t)((data[1] << 8) | data[2]);
    data += 3;
    size -= 3u;
    idLen = _FuzzMPField(&data, &size, clientId, sizeof(clientId));
    wtLen = _FuzzMPField(&data, &size, willTopic, sizeof(willTopic));
    wmLen = _FuzzMPField(&data, &size, willMsg, sizeof(willMsg));
    uLen = _FuzzMPField(&data, &size, user, sizeof(user));
    pLen = _FuzzMPField(&data, &size, pass, sizeof(pass));
    isWill = ((f & 0x01u) != 0u);
    isUser = ((f & 0x08u) != 0u);
    isPass = ((f & 0x10u) != 0u) && isUser;

    /* Only contract-legal arguments: strings cut at a NUL are passed by their NUL */
    idLen = strlen(clientId);
    wtLen = strlen(willTopic);
    uLen = strlen(user);
    if (_FuzzMPRefText((const uint8_t *)clientId, idLen) == false) return;
    if (isWill && (_FuzzMPRefTopic((const uint8_t *)willTopic, wtLen) == false)) return;
    if (isUser && (_FuzzMPRefText((const uint8_t *)user, uLen) == false)) return;

    memset(&will, 0, sizeof(will));
    will.topic = willTopic;
    will.payloadOpt = (wmLen > 0u) ? (const uint8_t *)willMsg : NULL;
    will.payloadLen = (uint16_t)wmLen;
    will.qos = ((f & 0x02u) != 0u) ? SSF_MQTTC_QOS_1 : SSF_MQTTC_QOS_0;
    will.retain = ((f & 0x04u) != 0u);

    /* Reference: protocol name, level 4, flags, keep-alive, then the payload fields in order */
    if (isWill)
    {
        flags |= 0x04u;
        flags |= (uint8_t)((uint8_t)will.qos << 3);
        if (will.retain) flags |= 0x20u;
    }
    if (isUser) flags |= 0x80u;
    if (isPass) flags |= 0x40u;
    body.n = 0;
    _FuzzMPPutField(&body, (const uint8_t *)"MQTT", 4u);
    _FuzzMPPutU8(&body, 4u);
    _FuzzMPPutU8(&body, flags);
    _FuzzMPPutU16(&body, keepAlive);
    _FuzzMPPutField(&body, (const uint8_t *)clientId, idLen);
    if (isWill)
    {
        _FuzzMPPutField(&body, (const uint8_t *)willTopic, wtLen);
        _FuzzMPPutField(&body, (const uint8_t *)willMsg, wmLen);
    }
    if (isUser) _FuzzMPPutField(&body, (const uint8_t *)user, uLen);
    if (isPass) _FuzzMPPutField(&body, (const uint8_t *)pass, pLen);
    _FuzzMPPacket(&ref, 0x10u, &body);

    clen = SSFMQTTPktConnectLen(clientId, sizeof(clientId), isWill ? &will : NULL,
                                sizeof(willTopic), isUser ? user : NULL, sizeof(user),
                                isPass ? (const uint8_t *)pass : NULL, isPass ? pLen : 0u);
    FUZZ_MP_CHECK(clen == ref.n);
    buf = (uint8_t *)malloc(clen);
    FUZZ_MP_CHECK(buf != NULL);
    SSFMQTTPktEncodeConnect(buf, clen, &elen, clientId, sizeof(clientId), isWill ? &will : NULL,
                            sizeof(willTopic), isUser ? user : NULL, sizeof(user),
                            isPass ? (const uint8_t *)pass : NULL, isPass ? pLen : 0u, keepAlive);
    FUZZ_MP_CHECK((elen == ref.n) && (memcmp(buf, ref.b, elen) == 0));
    free(buf);
}

/* --------------------------------------------------------------------------------------------- */
/* Mode 3: SUBSCRIBE against the reference encoding (3.8); the fixed-form packets.               */
/* --------------------------------------------------------------------------------------------- */
static void _FuzzMPSubscribe(const uint8_t *data, size_t size)
{
    static const uint8_t pingReq[] = { 0xC0u, 0x00 };
    static const uint8_t disconnect[] = { 0xE0u, 0x00 };
    char filters[FUZZ_MP_MAX_SUBS][256];
    SSFMQTTPktSub_t subs[FUZZ_MP_MAX_SUBS];
    uint32_t count;
    uint8_t qosBits;
    uint16_t id;
    uint32_t i;
    FuzzMPBuf_t body;
    FuzzMPBuf_t ref;
    uint8_t fixed[8];
    size_t elen = 0;
    uint8_t *buf;

    if (size < 3u) return;
    count = 1u + (data[0] & 3u);
    qosBits = (uint8_t)(data[0] >> 4);
    id = (uint16_t)((data[1] << 8) | data[2]);
    data += 3;
    size -= 3u;
    if (id == 0u) return;

    /* The fixed-form packets */
    SSFMQTTPktEncodePubAck(fixed, 4u, &elen, id);
    FUZZ_MP_CHECK((elen == 4u) && (fixed[0] == 0x40u) && (fixed[1] == 2u));
    FUZZ_MP_CHECK((fixed[2] == (uint8_t)(id >> 8)) && (fixed[3] == (uint8_t)id));
    SSFMQTTPktEncodePingReq(fixed, 2u, &elen);
    FUZZ_MP_CHECK((elen == 2u) && (memcmp(fixed, pingReq, 2u) == 0));
    SSFMQTTPktEncodeDisconnect(fixed, 2u, &elen);
    FUZZ_MP_CHECK((elen == 2u) && (memcmp(fixed, disconnect, 2u) == 0));

    body.n = 0;
    _FuzzMPPutU16(&body, id);
    for (i = 0; i < count; i++)
    {
        size_t fl;

        (void)_FuzzMPField(&data, &size, filters[i], sizeof(filters[i]));
        fl = strlen(filters[i]);
        if (_FuzzMPRefFilter((const uint8_t *)filters[i], fl) == false) return;
        subs[i].filter = filters[i];
        subs[i].qos = (((qosBits >> i) & 1u) != 0u) ? SSF_MQTTC_QOS_1 : SSF_MQTTC_QOS_0;
        _FuzzMPPutField(&body, (const uint8_t *)filters[i], fl);
        _FuzzMPPutU8(&body, (uint8_t)subs[i].qos);
    }
    _FuzzMPPacket(&ref, 0x82u, &body);

    buf = (uint8_t *)malloc(ref.n);
    FUZZ_MP_CHECK(buf != NULL);
    SSFMQTTPktEncodeSubscribe(buf, ref.n, &elen, id, subs, count, sizeof(filters[0]));
    FUZZ_MP_CHECK((elen == ref.n) && (memcmp(buf, ref.b, elen) == 0));
    free(buf);
}

/* --------------------------------------------------------------------------------------------- */
/* libFuzzer entry point.                                                                        */
/* --------------------------------------------------------------------------------------------- */
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    uint8_t sel;

    if (size == 0u) return 0;
    sel = data[0];
    data++;
    size--;
    switch (sel & 3u)
    {
    case 0: _FuzzMPFrame(data, size); break;
    case 1: _FuzzMPStrings(sel, data, size); break;
    case 2: _FuzzMPConnect(data, size); break;
    default: _FuzzMPSubscribe(data, size); break;
    }
    return 0;
}
