/* --------------------------------------------------------------------------------------------- */
/* fsrimage: crafted ssffsr volumes, mounted and used. Arguments: SEED COUNT MODE; MODE 0 with   */
/* the right key and CRCs, 1 forged without the key, 2 no counter block is used twice through    */
/* cuts, failures and Mounts, 3 as 2 with rollbacks of the flash, 4 a forged header in the spare.*/
/* --------------------------------------------------------------------------------------------- */
#include <stdint.h>
#include <stddef.h>
#include "ssfaesctr.h"
#include "ssfprng.h"
static void HBegin(SSFAESCTRContext_t *, const uint8_t *, size_t, const uint8_t *);
static void HCrypt(SSFAESCTRContext_t *, const uint8_t *, uint8_t *, size_t, const char *);
static void HRand(SSFPRNGContext_t *, uint8_t *, size_t);
#define SSFAESCTRBegin(c, k, l, iv) HBegin(c, k, l, iv)
#define SSFAESCTRCrypt(c, s, d, n)  HCrypt(c, s, d, n, __func__)
#ifdef NONCE_ZERO
#define SSFPRNGGetRandom(c, b, n) HRand(c, b, n)
#endif
#include MODULE
#undef SSFAESCTRBegin
#undef SSFAESCTRCrypt
#undef SSFPRNGGetRandom
#include "ssfsha2.h"
#include "image.h"
static void HRand(SSFPRNGContext_t *c, uint8_t *b, size_t n)
{
    (void)c;
    memset(b, 0, n);
}
/* ---- every counter block used to encrypt ---- */
#define TB (1u << 22)
typedef struct
{
    uint64_t hi, lo;
    uint32_t ks;
    uint8_t used;
    uint32_t rec;
} Blk;
static Blk *tb;
static uint32_t tbUsed, recNo;
static uint64_t cBlk, cRec, cRepeat;
static int trackOn;
static uint8_t ivNow[16];
static uint64_t offNow;
static uint32_t keyId;
static uint64_t be64(const uint8_t *p)
{
    uint64_t v = 0;
    int i;
    for (i = 0; i < 8; i++) v = v << 8 | p[i];
    return v;
}
static void HBegin(SSFAESCTRContext_t *c, const uint8_t *k, size_t l, const uint8_t *iv)
{
    memcpy(ivNow, iv, 16);
    offNow = 0;
    SSFAESCTRBegin(c, k, l, iv);
}
static char repWhat[200];
static void HCrypt(SSFAESCTRContext_t *c, const uint8_t *s, uint8_t *d, size_t n, const char *fn)
{
    if (trackOn && !strcmp(fn, "_SSFFSRPutEncrypted"))
    {
        uint64_t b;
        if (offNow == 0)
        {
            recNo++;
            cRec++;
        }
        for (b = offNow / 16; b <= (offNow + n - 1) / 16; b++)
        {
            uint64_t lo = be64(ivNow + 8) + b, hi = be64(ivNow) + (lo < b);
            uint32_t h =
                (uint32_t)((hi * 0x9E3779B97F4A7C15ull ^ lo * 0xC2B2AE3D27D4EB4Full ^ keyId * 77) >>
                           30) &
                (TB - 1);
            for (; tb[h].used; h = (h + 1) & (TB - 1))
                if (tb[h].hi == hi && tb[h].lo == lo && tb[h].ks == keyId) break;
            if (tb[h].used)
            {
                if (tb[h].rec != recNo)
                {
                    if (!cRepeat++)
                        snprintf(repWhat, 200,
                                 "counter block %016llx%016llx used by records %u and %u",
                                 (unsigned long long)hi, (unsigned long long)lo, tb[h].rec, recNo);
                }
            }
            else
            {
                tb[h].used = 1;
                tb[h].hi = hi;
                tb[h].lo = lo;
                tb[h].ks = keyId;
                tb[h].rec = recNo;
                cBlk++;
                if (++tbUsed > TB / 2)
                {
                    memset(tb, 0, sizeof(Blk) * TB);
                    tbUsed = 0;
                }
            }
        }
    }
    offNow += n;
    SSFAESCTRCrypt(c, s, d, n);
}
static uint8_t key[32], salt[16], seed[SSF_FSR_SEED_SIZE], ek[32], mk[32], hk[32], kcv[8];
static bool keyed;
static uint16_t S;
static SSFFSRVol_t *vol;
static SSFFSRReader_t rd;
static uint64_t cMounts, cOK, cOutc[16], cReads, cAppend, cNear, cNearT, cMis, cSkipNext, cNewer;
static void putRec(uint16_t i, uint32_t seq, uint64_t hn, uint64_t start, uint32_t *pos,
                   uint8_t type, uint8_t cons, const uint8_t *pl, uint16_t len, int bad)
{
    uint8_t b[SSF_FSR_SECTOR_SIZE];
    uint32_t cs = keyed ? SSF_FSR_ENC_CHECK_SIZE : 4, sz = SSF_FSR_RECORD_SIZE((uint32_t)len, cs);
    if (*pos + sz > SSF_FSR_SECTOR_SIZE && !(bad && P(40))) return;
    memset(b, 0, sizeof b);
    _SSFFSRPutU16(b, len);
    b[2] = type;
    b[3] = cons;
    if (bad && P(20)) b[R(4)] = rnd();
    SSF_PUTU32LE(b + 4, SSFCRC32(b, 4, SSF_CRC32_INITIAL));
    if (8u + len + cs <= sizeof b)
    {
        memcpy(b + 8, pl, len);
        if (keyed)
        {
            SSFFSRVol_t *v = calloc(1, sizeof *v);
            SSFAESCTRContext_t c;
            SSFAESCMACContext_t m;
            uint64_t n = ((uint64_t)rnd() << 32) | rnd();
            if (P(20)) n = ~(uint64_t)R(3);
            memcpy(v->encKey, ek, 32);
            memcpy(v->macKey, mk, 32);
            _SSFFSRCtrBegin(v, &c, seq, n, *pos);
            SSFAESCTRCrypt(&c, b + 8, b + 8, len);
            SSFAESCTRDeInit(&c);
            _SSFFSRTagBegin(v, &m, seq, hn, start + (*pos - SSF_FSR_RECORD_AREA), n, b);
            SSFAESCMACUpdate(&m, b + 8, len);
            SSFAESCMACEnd(&m, b + 8 + len, 16);
            _SSFFSRPutU64(b + 24 + len, n);
            free(v);
        }
        else
            SSF_PUTU32LE(b + 8 + len, SSFCRC32(b, 8 + len, SSF_CRC32_INITIAL));
        if (bad && P(20)) b[R(8 + len + cs)] ^= 1 << R(8);
    }
    {
        uint32_t w = sz;
        if (*pos + w > SSF_FSR_SECTOR_SIZE) w = SSF_FSR_SECTOR_SIZE - *pos;
        if (w > sizeof b) w = sizeof b;
        memcpy(dev.mem + i * dev.sec + *pos, b, w);
        *pos += w;
    }
}
static void sealH(SSFFSRHeader_t *h, uint16_t i, int raw)
{
    uint8_t b[SSF_FSR_RECORD_AREA];
    _SSFFSRHeaderEncode(h, b, sizeof b);
    if (keyed && raw < 2) _SSFFSRHeaderSetTag(hk, b);
    if (raw && P(60))
    {
        int n = 1 + R(2);
        while (n--) b[P(50) ? 4 + R(24) : R(SSF_FSR_HEADER_SIZE)] ^= 1 << R(8);
        if (P(30) && keyed && raw < 2)
            _SSFFSRHeaderSetTag(hk, b);
        else if (P(50))
            SSF_PUTU32LE(b + SSF_FSR_HEADER_CRC_AT, _SSFFSRHeaderCRC(b));
    }
    memcpy(dev.mem + i * dev.sec, b, sizeof b);
}
static void craft(void)
{
    uint16_t head = R(S), w, back, i;
    uint32_t seq;
    uint64_t start, ss;
    SSFFSRHeader_t h;
    int c;
    uint32_t used;
    uint64_t cur[4];
    memset(dev.mem, 0xff, dev.size);
    w = 1 + R(S);
    seq = P(4) ? 0xffffffffu - R(4) : S + R(300);
    start = P(4) ? ~0ull - R(3 * SSF_FSR_SECTOR_SIZE)
                 : (P(20) ? 0 : R(1000000) * (uint64_t)(P(20) ? 100000 : 1));
    if (start < w * (uint64_t)SSF_FSR_SECTOR_SIZE && P(60))
        start += w * (uint64_t)SSF_FSR_SECTOR_SIZE;
    ss = start > R(5000) ? start - R(5000) : 0;
    for (c = 0; c < 4; c++)
        cur[c] = P(80) ? (start > 4000 ? start - R(4000) : 0) : ((uint64_t)rnd() << 33 | rnd());
    /* the window, from the head back */
    i = head;
    for (back = 0; back < w; back++)
    {
        uint32_t pos = SSF_FSR_RECORD_AREA;
        int n = R(20);
        uint8_t pl[2000];
        memset(&h, 0, sizeof h);
        h.version = 1;
        h.flags = keyed;
        h.programUnit = SSF_FSR_PROGRAM_UNIT;
        h.sectorSize = SSF_FSR_SECTOR_SIZE;
        h.sectorCount = S;
        h.sectorIndex = i;
        h.sequence = seq;
        h.sectorStart = start;
        h.streamStart = ss;
        memcpy(h.cursor, cur, sizeof cur);
        if (keyed)
        {
            memcpy(h.kcv, kcv, 8);
            memcpy(h.salt, salt, 16);
            h.nonce = ((uint64_t)rnd() << 32) | rnd();
        }
        if (P(15)) h.passed = P(70) ? R(3) : rnd();
        if (P(10)) h.flags |= 2;
        if (P(8)) switch (R(9))
            {
            case 0:
                h.sectorStart = ((uint64_t)rnd() << 32) | rnd();
                break;
            case 1:
                h.streamStart = ((uint64_t)rnd() << 32) | rnd();
                break;
            case 2:
                h.sectorIndex = rnd();
                break;
            case 3:
                h.sectorCount = rnd();
                break;
            case 4:
                h.sequence += R(5) - 2;
                break;
            case 5:
                h.version = rnd();
                break;
            case 6:
                h.sectorSize = rnd();
                break;
            case 7:
                h.flags = rnd();
                break;
            default:
                h.programUnit = rnd();
            }
        sealH(&h, i, P(6) ? 1 : 0);
        while (n-- && pos + 40 < SSF_FSR_SECTOR_SIZE)
        {
            uint32_t l = 1 + R(P(10) ? 1500 : 60);
            rbytes(pl, l);
            if (P(70))
                putRec(i, h.sequence, h.nonce, h.sectorStart, &pos, 0xa5, 0, pl, l, P(8));
            else
            {
                uint64_t t = P(80) ? h.sectorStart + R(SSF_FSR_SECTOR_SIZE)
                                   : ((uint64_t)rnd() << 32) | rnd();
                _SSFFSRPutU64(pl, t);
                putRec(i, h.sequence, h.nonce, h.sectorStart, &pos, 0x5c, R(5), pl, 8, P(8));
            }
        }
        if (P(10))
        {
            rbytes(pl, 64);
            if (pos + 64 <= SSF_FSR_SECTOR_SIZE) memcpy(dev.mem + i * dev.sec + pos, pl, R(64));
        }
        if (P(5))
        {
            uint8_t b[8];
            _SSFFSRPutU16(b, rnd());
            b[2] = 0xa5;
            b[3] = 0;
            SSF_PUTU32LE(b + 4, SSFCRC32(b, 4, SSF_CRC32_INITIAL));
            if (pos + 8 <= SSF_FSR_SECTOR_SIZE) memcpy(dev.mem + i * dev.sec + pos, b, 8);
        }
        used = pos - SSF_FSR_RECORD_AREA;
        {
            int k = 1 + (P(80) ? (h.passed % S) : 0) + 0;
            i = (uint16_t)((i + S * 8 - k) % S);
            seq -= 1 + h.passed + ((h.flags >> 1) & 1);
            start -= P(85) ? (P(70) ? used : SSF_FSR_SECTOR_SIZE - SSF_FSR_RECORD_AREA) : R(9000);
        }
    }
    /* what lies past the head: _SSFFSRIsNearNext, _SSFFSRMayBeNext, _SSFFSRMountIsMisread */
    if (P(60))
    {
        int n = 1 + R(S);
        while (n--)
        {
            uint16_t b2 = 1 + R(S - 1);
            uint16_t j = (head + b2) % S;
            uint32_t hs;
            uint8_t *hp = dev.mem + head * dev.sec;
            if (SSF_GETU32LE(hp) != SSF_FSR_HEADER_MAGIC) break;
            hs = SSF_GETU32LE(hp + 16);
            if (P(30))
            {
                memset(dev.mem + j * dev.sec, 0xff, dev.sec);
                continue;
            }
            memset(&h, 0, sizeof h);
            h.version = 1;
            h.flags = keyed | (P(20) ? 2 : 0);
            h.programUnit = SSF_FSR_PROGRAM_UNIT;
            h.passed = P(70) ? b2 - 1 : rnd();
            h.sectorSize = SSF_FSR_SECTOR_SIZE;
            h.sectorCount = S;
            h.sectorIndex = j;
            h.sequence = hs + b2 + (P(30) ? 1 : 0) + (P(10) ? R(5) : 0);
            h.sectorStart = _SSFFSRGetU64(hp + 20) + R(SSF_FSR_SECTOR_SIZE);
            h.streamStart = _SSFFSRGetU64(hp + 28);
            if (keyed)
            {
                memcpy(h.kcv, kcv, 8);
                memcpy(h.salt, salt, 16);
                h.nonce = rnd();
            }
            sealH(&h, j, 1 + R(2));
            if (P(30))
            {
                uint8_t *q = dev.mem + j * dev.sec;
                uint32_t z;
                for (z = R(SSF_FSR_HEADER_SIZE); z < SSF_FSR_HEADER_SIZE; z++) q[z] = 0xff;
            }
        }
    }
    if (P(20))
    {
        int n = R(10);
        while (n--) dev.mem[R(dev.size)] ^= 1 << R(8);
    }
}
static int mountIt(const uint8_t *k)
{
    SSFFSROutcome_t oc = 99;
    bool ok = false;
    uint32_t id = vol->mountId;
    cMounts++;
    if (!CALL(ok = SSFFSRMount(vol, &dev, S, k, k ? 32 : 0, k ? seed : NULL, &oc)))
    {
        memset(vol, 0, sizeof *vol);
        return 0;
    }
    if (!ok)
    {
        size_t z;
        uint8_t *p = (uint8_t *)vol;
        SSFFSRVol_t t = *vol;
        (void)id;
        t.mountId = 0;
        p = (uint8_t *)&t;
        for (z = 0; z < sizeof t; z++)
            if (p[z])
            {
                if (z >= offsetof(SSFFSRVol_t, encKey) || 1) die("failed Mount left bytes");
            }
        return 0;
    }
    cOK++;
    if (vol->isSkipNext) cSkipNext++;
    if (vol->isNewerAfter) cNewer++;
    return 1;
}
static uint8_t out[70000];
static size_t outLen;
static uint64_t outAt;
static int readOne(size_t bs)
{
    uint8_t *b = malloc(bs ? bs : 1);
    size_t l = 0x7777, z;
    SSFFSROutcome_t oc = 99;
    bool ok = false;
    memset(b, 0xEE, bs);
    outAt = SSFFSRTell(&rd);
    cReads++;
    if (!CALL(ok = SSFFSRReadRecord(vol, &rd, bs ? b : NULL, bs, &l, &oc)))
    {
        free(b);
        return -1;
    }
    cOutc[oc & 15]++;
    if (ok)
    {
        if (oc) die("true, not OK");
        if (l > bs) die("length above the buffer");
        for (z = l; z < bs; z++)
            if (b[z] != 0xEE) die("bytes past the record written");
        memcpy(out, b, l);
        outLen = l;
    }
    else
    {
        if (oc != SSF_FSR_OUTCOME_BUF_TOO_SMALL && l != 0) die("length on a failure");
        for (z = 0; z < bs; z++)
            if (b[z] && b[z] != 0xEE) die("failed read left bytes in the buffer");
        if (oc == SSF_FSR_OUTCOME_BUF_TOO_SMALL && l <= bs) die("too small, but fits");
    }
    free(b);
    return oc;
}
static uint64_t bnd[64];
static int nb;
static int readAll(void)
{
    int n = 0, r;
    for (;;)
    {
        size_t bs = P(70) ? SSF_FSR_MAX_RECORD : R(200);
        r = readOne(bs);
        if (r == -1) return -1;
        if (r == SSF_FSR_OUTCOME_END || (r == SSF_FSR_OUTCOME_DEVICE && off_)) return n;
        if (r == SSF_FSR_OUTCOME_BUF_TOO_SMALL)
        {
            r = readOne(65535);
            if (r == -1) return -1;
            if (r == SSF_FSR_OUTCOME_BUF_TOO_SMALL) die("65535 is too small");
        }
        if (r == 0 && nb < 64) bnd[nb++] = SSFFSRTell(&rd);
        if (++n > 200000) die("reader does not end");
    }
}
static void drive(void)
{
    int n = 3 + R(20);
    SSFFSROutcome_t oc;
    bool ok, more;
    uint8_t d[SSF_FSR_MAX_RECORD];
    SSFFSRStat_t st;
    uint8_t cn = R(SSF_FSR_MAX_CONSUMERS);
    nb = 0;
    if (!CALL(SSFFSRReaderInit(vol, &rd, R(4), cn))) goto o;
    while (n--) switch (R(9))
        {
        case 0:
        case 1:
            if (readAll() == -1) goto o;
            break;
        case 2:
        case 3:
        {
            uint32_t l = 1 + R(P(20) ? SSF_FSR_MAX_RECORD : 100);
            rbytes(d, l);
            cAppend++;
            if (!CALL(ok = SSFFSRAppend(vol, d, l, &oc))) goto o;
        }
        break;
        case 4:
            if (!CALL(ok = SSFFSRTask(vol, &more, &oc))) goto o;
            break;
        case 5:
            if (!CALL(SSFFSRStat(vol, &st))) goto o;
            if (st.startOffset > st.endOffset || st.endOffset - st.startOffset > dev.size ||
                st.freeLen > dev.size)
                die("Stat out of range");
            break;
        case 6:
        {
            uint64_t t = nb ? bnd[R(nb)] : 0;
            if (!CALL(t = P(50) && nb ? t : SSFFSRServiceTell(vol, cn))) goto o;
            if (!CALL(ok = SSFFSRService(vol, cn, t, &oc))) goto o;
        }
        break;
        case 7:
            if (P(20))
            {
                if (!CALL(ok = SSFFSRReset(vol, &oc))) goto o;
            }
            else if (!CALL(SSFFSRReaderInit(vol, &rd, R(4), cn)))
                goto o;
            break;
        default:
            if (P(30))
            {
                int z = 1 + R(3);
                while (z--) dev.mem[R(dev.size)] ^= 1 << R(8);
            }
            else if (P(40))
            {
                if (!CALL(SSFFSRUnmount(vol))) goto o;
                off_ = 0;
                if (!mountIt(keyed ? key : NULL)) return;
                nb = 0;
                if (!CALL(SSFFSRReaderInit(vol, &rd, 0, 0))) goto o;
            }
        }
    CALL(SSFFSRUnmount(vol));
    {
        SSFFSRVol_t t = *vol;
        size_t z;
        t.mountId = 0;
        for (z = 0; z < sizeof t; z++)
            if (((uint8_t *)&t)[z]) die("Unmount left bytes");
    }
o:
    memset(vol, 0, sizeof *vol);
}
/* ---- without the key ---- */
#define HN 4096
static struct
{
    uint64_t at;
    uint32_t len;
    uint8_t h[32];
} hist[HN];
static int hn;
static uint64_t svc[256];
static int ns;
static void app(int track, uint32_t mx)
{
    uint8_t d[SSF_FSR_MAX_RECORD];
    uint32_t l = 1 + R(mx);
    SSFFSROutcome_t oc;
    bool ok = false;
    SSFFSRStat_t st;
    rbytes(d, l);
    if (!CALL(ok = SSFFSRAppend(vol, d, l, &oc))) die("trap on honest flash");
    if (ok && track && hn < HN)
    {
        CALL(SSFFSRStat(vol, &st));
        hist[hn].at = st.endOffset - SSF_FSR_RECORD_SIZE(l, SSF_FSR_ENC_CHECK_SIZE);
        hist[hn].len = l;
        SSFSHA256(d, l, hist[hn].h, 32);
        hn++;
    }
}
static void forgeOne(void)
{
    static uint8_t *snap[4];
    int j, q;
    SSFFSROutcome_t oc;
    bool ok;
    uint8_t s2[16];
    int r;
    if (!snap[0])
        for (j = 0; j < 4; j++) snap[j] = malloc(8 * dev.sec);
    hn = ns = 0;
    svc[ns++] = 0;
    keyed = true;
    S = 3 + R(5);
    dev.size = S * dev.sec;
    rbytes(key, 32);
    rbytes(salt, 16);
    rbytes(s2, 16);
    rbytes(seed, sizeof seed);
    for (q = 0; q < 2; q++)
    {
        memset(dev.mem, 0xff, dev.size);
        if (!CALL(ok = SSFFSRFormat(&dev, S, key, 32, q ? salt : s2, &oc)) || !ok) die("format");
        if (!mountIt(key)) die("mount");
        if (!q)
        {
            for (j = R(60); j > 0; j--) app(0, 200);
            CALL(SSFFSRUnmount(vol));
            memcpy(snap[3], dev.mem, dev.size);
            rbytes(seed, sizeof seed);
        }
    }
    for (q = 0; q < 3; q++)
    {
        for (j = R(60); j > 0; j--)
        {
            app(1, 200);
            if (P(10))
            {
                if (ns < 256 && hn)
                {
                    uint64_t t;
                    SSFFSRStat_t st;
                    CALL(SSFFSRStat(vol, &st));
                    t = st.endOffset;
                    CALL(ok = SSFFSRService(vol, 0, t, &oc));
                    if (ok) svc[ns++] = t;
                }
            }
        }
        memcpy(snap[q], dev.mem, dev.size);
    }
    for (j = R(30); j > 0; j--) app(1, 200);
    CALL(SSFFSRUnmount(vol));
    for (q = 1 + R(6); q > 0; q--)
    {
        uint16_t i = R(S), i2 = R(S);
        uint8_t *s = dev.mem + i * dev.sec, *src = (P(40) ? dev.mem : snap[R(4)]) + i2 * dev.sec;
        uint32_t p = SSF_FSR_RECORD_AREA, k = R(30);
        switch (R(8))
        {
        case 0:
            s[R(SSF_FSR_HEADER_SIZE - 20)] ^= 1 << R(8);
            SSF_PUTU32LE(s + 100, _SSFFSRHeaderCRC(s));
            break;
        case 1:
            SSF_PUTU32LE(s + 16, SSF_GETU32LE(s + 16) + 1 + R(9));
            SSF_PUTU32LE(s + 100, _SSFFSRHeaderCRC(s));
            break;
        case 2:
            _SSFFSRPutU64(s + (P(50) ? 36 : 20 + 8 * R(2)), R(100000));
            SSF_PUTU32LE(s + 100, _SSFFSRHeaderCRC(s));
            break;
        case 3:
        case 4:
        {
            SSFFSRRecHdr_t rh;
            while (k-- && p + 8 < dev.sec && _SSFFSRRecHdrDecode(s + p, 8, &rh))
                p += SSF_FSR_RECORD_SIZE((uint32_t)rh.length, 24);
            if (p + 40 < dev.sec)
            {
                uint32_t l = dev.sec - p;
                if (P(40))
                {
                    if (l > 300) l = R(300);
                    memmove(s + p, src + p, l);
                }
                else if (P(50))
                {
                    uint32_t p2 = SSF_FSR_RECORD_AREA + R(300);
                    if (l > 200) l = 200;
                    memmove(s + p, src + p2, l);
                }
                else
                {
                    uint8_t b[8];
                    _SSFFSRPutU16(b, 1 + R(200));
                    b[2] = P(70) ? 0xa5 : 0x5c;
                    b[3] = 0;
                    if (b[2] == 0x5c) _SSFFSRPutU16(b, 8);
                    SSF_PUTU32LE(b + 4, SSFCRC32(b, 4, SSF_CRC32_INITIAL));
                    memcpy(s + p, b, 8);
                    if (P(50)) s[p + 8 + R(20)] ^= rnd();
                }
            }
        }
        break;
        case 5:
            memcpy(s, snap[R(3)] + i * dev.sec, dev.sec);
            break;
        case 6:
            memmove(s, src, dev.sec);
            break;
        default:
            memmove(s, src, SSF_FSR_HEADER_SIZE);
        }
    }
    rbytes(seed, sizeof seed);
    if (!mountIt(key)) return;
    if (memcmp(vol->salt, salt, 16))
    {
        CALL(SSFFSRUnmount(vol));
        memset(vol, 0, sizeof *vol);
        return;
    }
    {
        uint64_t t = 0;
        int z;
        CALL(t = SSFFSRServiceTell(vol, 0));
        for (z = 0; z < ns; z++)
            if (svc[z] == t) break;
        if (z == ns)
        {
            SSFFSRStat_t st;
            CALL(SSFFSRStat(vol, &st));
            if (t != st.startOffset && t != st.endOffset)
            {
                uint16_t a;
                int b, okk = 0;
                for (b = 0; b < 5; b++)
                    for (a = 0; a < S; a++)
                    {
                        uint8_t *q = (b < 4 ? snap[b] : dev.mem) + a * dev.sec;
                        SSFFSRHeader_t hh;
                        if (_SSFFSRHeaderDecode(q, SSF_FSR_HEADER_SIZE, &hh) &&
                            _SSFFSRIsHeaderAuthentic(vol, q) && hh.sectorStart == t)
                            okk = 1;
                    }
                if (!okk)
                    /* One lowered to a boundary (documented) is never above all recorded */
                    die("FORGERY: a cursor that is no recorded one, no sector start and no end");
                uint64_t mx = 0;
                for (z = 0; z < ns; z++)
                    if (svc[z] > mx) mx = svc[z];
                if (t > mx && t > st.startOffset) die("FORGERY: cursor above every one recorded");
            }
        }
    }
    for (q = 0; q < 2; q++)
    {
        int n = 0;
        if (!CALL(SSFFSRReaderInit(vol, &rd, 0, 0))) goto o;
        while ((r = readOne(SSF_FSR_MAX_RECORD)) != SSF_FSR_OUTCOME_END)
        {
            if (r == -1) goto o;
            if (++n > 100000) die("reader does not end");
            if (r == 0)
            {
                uint8_t h[32];
                int z;
                SSFSHA256(out, outLen, h, 32);
                for (z = 0; z < hn; z++)
                    if (hist[z].len == outLen && !memcmp(h, hist[z].h, 32) &&
                        hist[z].at == SSFFSRTell(&rd) - SSF_FSR_RECORD_SIZE((uint32_t)outLen, 24))
                        break;
                if (z == hn) die("FORGERY: a record never appended at that offset");
            }
        }
        if (!q)
            for (j = 0; j < 10; j++) app(1, 100);
    }
o:
    CALL(SSFFSRUnmount(vol));
    memset(vol, 0, sizeof *vol);
}
/* ---- mode 4: a forged header in the spare sector changes nothing, or Mount fails ---- */
static uint64_t cForgedHdr, cHdrRefused;
static int digest(uint8_t *h)
{
    static uint8_t acc[32 + 40];
    int r, n = 0;
    memset(acc, 0, sizeof acc);
    if (!CALL(SSFFSRReaderInit(vol, &rd, 0, 0))) return 0;
    while ((r = readOne(SSF_FSR_MAX_RECORD)) != SSF_FSR_OUTCOME_END)
    {
        uint8_t t[32];
        if (r == -1) return 0;
        memset(acc + 32, 0, 40);
        acc[32] = (uint8_t)r;
        {
            uint64_t o = SSFFSRTell(&rd);
            memcpy(acc + 33, &o, 8);
        }
        if (r == 0)
        {
            SSFSHA256(out, outLen, t, 32);
            memcpy(acc + 41, t, 31);
        }
        {
            uint8_t z[72];
            memcpy(z, acc, 72);
            SSFSHA256(z, 72, acc, 32);
        }
        if (++n > 100000) die("reader does not end");
    }
    {
        SSFFSRStat_t st;
        uint64_t t = 0;
        uint8_t z[80];
        CALL(SSFFSRStat(vol, &st));
        CALL(t = SSFFSRServiceTell(vol, 0));
        memset(z, 0, 80);
        memcpy(z, acc, 32);
        memcpy(z + 32, &st.startOffset, 8);
        memcpy(z + 40, &st.endOffset, 8);
        memcpy(z + 48, &t, 8);
        SSFSHA256(z, 80, h, 32);
    }
    return 1;
}
static void forgeHdr(void)
{
    int j;
    SSFFSROutcome_t oc;
    bool ok;
    uint8_t a[32], b[32];
    uint16_t sp;
    hn = ns = 0;
    keyed = true;
    S = 3 + R(5);
    dev.size = S * dev.sec;
    rbytes(key, 32);
    rbytes(salt, 16);
    rbytes(seed, sizeof seed);
    memset(dev.mem, 0xff, dev.size);
    if (!CALL(ok = SSFFSRFormat(&dev, S, key, 32, salt, &oc)) || !ok) die("format");
    if (!mountIt(key)) die("mount");
    for (j = 5 + R(80); j > 0; j--)
    {
        app(0, 200);
        if (P(10))
        {
            SSFFSRStat_t st;
            CALL(SSFFSRStat(vol, &st));
            CALL(ok = SSFFSRService(vol, 0, st.endOffset, &oc));
        }
    }
    sp = (vol->head + 1) % S;
    if (!digest(a)) die("digest");
    {
        uint8_t *h = dev.mem + vol->head * dev.sec, *q = dev.mem + sp * dev.sec;
        uint8_t t[SSF_FSR_HEADER_SIZE];
        CALL(SSFFSRUnmount(vol));
        memcpy(t, h, sizeof t);
        _SSFFSRPutU16(t + 14, sp);
        SSF_PUTU32LE(t + 16, SSF_GETU32LE(t + 16) + (P(80) ? 1 : R(9)));
        _SSFFSRPutU64(t + 20,
                      _SSFFSRGetU64(t + 20) + R(2) * (SSF_FSR_SECTOR_SIZE - SSF_FSR_RECORD_AREA));
        if (P(50)) _SSFFSRPutU64(t + 36, R(5000));
        if (P(20)) t[5] ^= 2;
        if (P(20)) t[7] = R(3);
        if (P(20)) rbytes(t + 104, 16);
        SSF_PUTU32LE(t + 100, _SSFFSRHeaderCRC(t));
        memset(q, 0xff, dev.sec);
        memcpy(q, t, sizeof t);
        cForgedHdr++;
    }
    if (!mountIt(key))
    {
        cHdrRefused++;
        return;
    }
    if (!digest(b)) return;
    if (memcmp(a, b, 32)) die("FORGERY: a forged header changed a result");
    CALL(SSFFSRUnmount(vol));
    memset(vol, 0, sizeof *vol);
}
/* ---- counter blocks ---- */
static void ctrOne(int roll)
{
    int e, j;
    SSFFSROutcome_t oc;
    bool ok, more;
    static uint8_t *snap;
    uint64_t rep0 = cRepeat;
    if (!snap) snap = malloc(8 * dev.sec);
    keyed = true;
    S = 3 + R(4);
    dev.size = S * dev.sec;
    rbytes(key, 32);
    rbytes(salt, 16);
    keyId++;
    memset(tb, 0, 0);
    trackOn = 1;
    memset(dev.mem, 0xff, dev.size);
    if (!CALL(ok = SSFFSRFormat(&dev, S, key, 32, salt, &oc)) || !ok) die("format");
    memcpy(snap, dev.mem, dev.size);
    for (e = 0; e < 25; e++)
    {
        off_ = 0;
        cutAt = -1;
        pProgFail = pEraseFail = 0;
        rbytes(seed, sizeof seed);
        if (!mountIt(key))
        {
            off_ = 0;
            continue;
        }
        if (P(50)) cutAt = R(40);
        if (P(30))
        {
            pProgFail = R(1500);
            pEraseFail = R(5000);
        }
        for (j = R(40); j > 0; j--)
        {
            uint8_t d[SSF_FSR_MAX_RECORD];
            uint32_t l = 1 + R(P(20) ? SSF_FSR_MAX_RECORD : 80);
            rbytes(d, l);
            switch (R(12))
            {
            case 0:
                CALL(ok = SSFFSRTask(vol, &more, &oc));
                break;
            case 1:
                CALL(ok = SSFFSRReset(vol, &oc));
                break;
            case 2:
            {
                SSFFSRStat_t st;
                CALL(SSFFSRStat(vol, &st));
                CALL(ok = SSFFSRService(vol, 0, st.endOffset, &oc));
            }
            break;
            default:
                CALL(ok = SSFFSRAppend(vol, d, l, &oc));
            }
            if (lastJ) die("trap on honest flash");
        }
        if (P(8))
        {
            CALL(SSFFSRUnmount(vol));
            off_ = 0;
            cutAt = P(30) ? (int)R(6) : -1;
            if (P(50))
                CALL(ok = SSFFSRFormat(&dev, S, key, 32, salt, &oc));
            else
                CALL(ok = SSFFSRFormat(&dev, S, key, 32, salt, &oc));
            if (ok)
                cHdrRefused++;
            else
                cForgedHdr++;
            off_ = 0;
            cutAt = -1;
        }
        else if (P(50))
        {
            CALL(SSFFSRUnmount(vol));
        }
        else
        {
            uint32_t id = vol->mountId;
            memset(vol, 0, sizeof *vol);
            vol->mountId = id;
        }
        off_ = 0;
        if (roll && P(30))
            memcpy(P(50) ? dev.mem : snap, P(50) ? snap : dev.mem, 0),
                (P(50) ? memcpy(dev.mem, snap, dev.size) : memcpy(snap, dev.mem, dev.size));
    }
    if (cRepeat > rep0)
    {
        static int said;
        if (said++ < 3) printf("REPEAT seed %llu: %s\n", (unsigned long long)curSeed, repWhat);
    }
    trackOn = 0;
    memset(vol, 0, sizeof *vol);
    cutAt = -1;
    pProgFail = pEraseFail = 0;
}
int main(int c, char **v)
{
    uint64_t s0 = strtoull(v[1], 0, 0), n = strtoull(v[2], 0, 0), i;
    int mode = atoi(v[3]), j;
    (void)c;
    dev.sec = SSF_FSR_SECTOR_SIZE;
    dev.pu = SSF_FSR_PROGRAM_UNIT;
    vol = calloc(1, sizeof *vol);
    tb = calloc(TB, sizeof(Blk));
    timerSetup();
    for (i = 0; i < n; i++)
    {
        curSeed = s0 + i;
        rs = (curSeed + 1) * 0x9E3779B97F4A7C15ull;
        rnd();
        rnd();
        alarm(20);
        nIt++;
        off_ = 0;
        cutAt = -1;
        busyMax = 0;
        busyLeft = 0;
        pReadFail = pReadFlip = pProgFail = pEraseFail = 0;
        dev.mem = malloc(8 * dev.sec);
        if (mode == 1)
            forgeOne();
        else if (mode == 4)
            forgeHdr();
        else if (mode >= 2)
            ctrOne(mode == 3);
        else
        {
            S = 3 + R(5);
            free(dev.mem);
            dev.size = S * dev.sec;
            dev.mem = malloc(dev.size);
            keyed = P(50);
            rbytes(key, 32);
            rbytes(salt, 16);
            rbytes(seed, sizeof seed);
            if (keyed) _SSFFSRDeriveKeys(key, salt, ek, mk, hk, kcv);
            craft();
            if (P(25))
            {
                pReadFail = R(60);
                pReadFlip = R(60);
                pProgFail = R(300);
                pEraseFail = R(1000);
            }
            if (P(15)) cutAt = R(20);
            if (P(20)) busyMax = R(4);
            if (mountIt(keyed ? key : (P(2) ? key : NULL)))
                drive();
            else if (P(20))
            {
                SSFFSROutcome_t oc;
                bool ok;
                off_ = 0;
                rbytes(salt, 16);
                if (CALL(ok = SSFFSRFormat(&dev, S, keyed ? key : NULL, keyed ? 32 : 0,
                                           keyed ? salt : NULL, &oc)) &&
                    ok && mountIt(keyed ? key : NULL))
                    drive();
            }
        }
        free(dev.mem);
    }
    report();
    printf("mounts %llu ok %llu (skipNext %llu newerAfter %llu) reads %llu appends %llu outcomes",
           (unsigned long long)cMounts, (unsigned long long)cOK, (unsigned long long)cSkipNext,
           (unsigned long long)cNewer, (unsigned long long)cReads, (unsigned long long)cAppend);
    for (j = 0; j < 11; j++) printf(" %llu", (unsigned long long)cOutc[j]);
    printf("; forged headers %llu refused %llu", (unsigned long long)cForgedHdr,
           (unsigned long long)cHdrRefused);
    printf("; encrypted records %llu blocks %llu repeats %llu\n", (unsigned long long)cRec,
           (unsigned long long)cBlk, (unsigned long long)cRepeat);
    return 0;
}
