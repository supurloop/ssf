/* --------------------------------------------------------------------------------------------- */
/* fsimage: crafted ssffs volumes, mounted and used. From the security review of audit 12. Fails */
/* on a sanitizer report, a port access out of range, a hang or a file that must not be read; an */
/* assert is counted, as crafted flash may trap (ssffs.md). Arguments: SEED COUNT MODE; MODE 0   */
/* with the right key and CRCs, 1 forged without the key, 2 removed files must stay removed,     */
/* 3 slots added without a right tag. Built and run by tools/fsfuzz/run.sh.                      */
/* --------------------------------------------------------------------------------------------- */
#include MODULE
#include "ssfaessiv.h"
#include "image.h"
#define NMAX 12
static const char *nm[NMAX] = {"a", "b",  "cfg", "d",   "e2", "f.txt",
                               "g", "hh", "i-9", "jj_", "k",  "zzzzzzzzzzzzzzz"};
static uint8_t key[32], salt[16], siv[64], rec[32], kcv[8];
static bool keyed;
static uint32_t gen;
static uint16_t S;
static uint32_t bot[64];
static uint16_t cnt[64];
static uint64_t cFit, cFitOK, cMountOK, cMounts, cRead, cAuth, cCorrupt, cOlder, cTooMany, cFull,
    cWr, cRm, cScenario, cBufSmall, cForgedHit;
static uint8_t *vb;
static SSFFSVol_t *vol;
static void sealHdr(uint16_t i, uint8_t *b)
{
    uint8_t t[16];
    (void)i;
    if (keyed && P(97))
    {
        _SSFFSHeaderTag(rec, b, t);
        memcpy(b + SSF_FS_HEADER_TAG_AT, t, 16);
    }
    _SSFFSSetCRC(b, SSF_FS_HEADER_SIZE);
}
static void putHdr(uint16_t i, int hostile)
{
    SSFFSHeader_t h;
    uint8_t b[SSF_FS_HEADER_PROG_SIZE];
    int c;
    memset(&h, 0, sizeof h);
    h.version = 1;
    h.flags = keyed;
    h.programUnit = SSF_FS_PROGRAM_UNIT;
    h.nameMaxLen = 15;
    h.sectorSize = SSF_FS_SECTOR_SIZE;
    h.sectorCount = S;
    h.sectorIndex = i;
    h.generation = gen;
    h.eraseCount = R(50);
    if (keyed)
    {
        memcpy(h.kcv, kcv, 8);
        memcpy(h.salt, salt, 16);
    }
    h.maxFileSize = SSF_FS_MAX_FILE_SIZE;
    if (hostile && P(12)) switch (R(11))
        {
        case 0:
            h.generation += R(3) - 1;
            break;
        case 1:
            h.eraseCount = 0xffffffffu - R(2);
            break;
        case 2:
            h.sectorIndex = rnd();
            break;
        case 3:
            h.sectorCount = rnd();
            break;
        case 4:
            h.maxFileSize = rnd();
            break;
        case 5:
            h.version = rnd();
            break;
        case 6:
            h.flags = rnd();
            break;
        case 7:
            h.generation = 0xffffffffu;
            break;
        case 8:
            h.programUnit = rnd();
            break;
        case 9:
            h.sectorSize = rnd();
            break;
        default:
            h.maxFileSize = 0;
        }
    _SSFFSHeaderEncode(&h, b, sizeof b);
    sealHdr(i, b);
    for (c = 0; c < 2; c++)
    {
        if (hostile && P(8)) continue;
        memcpy(dev.mem + SSF_FS_SECTOR_OFFSET(i) + SSF_FS_HEADER_COPY_OFFSET(c), b, sizeof b);
    }
}
static uint8_t *slotAt(uint16_t i, uint16_t k)
{
    return dev.mem + SSF_FS_SLOT_OFFSET(i, k);
}
/* raw slot: no validity test, the module must judge it */
static int putSlotRaw(uint16_t i, const char *name, uint8_t fl, uint8_t xi, uint8_t xc,
                      uint64_t seq, uint16_t off, uint16_t len, uint32_t xcrc, uint32_t fcrc)
{
    uint16_t k = cnt[i];
    uint32_t pos = SSF_FS_SLOT_OFFSET(i, k) - SSF_FS_SECTOR_OFFSET(i);
    uint8_t b[SSF_FS_SLOT_PROG_SIZE], t[16];
    if (pos + SSF_FS_SLOT_REGION > SSF_FS_SECTOR_SIZE) return 0;
    memset(b, 0, sizeof b);
    b[0] = SSF_FS_SLOT_MAGIC;
    b[1] = fl;
    b[2] = xi;
    b[3] = xc;
    SSF_PUTU64LE(&b[4], seq);
    _SSFFSPutU16(&b[12], off);
    _SSFFSPutU16(&b[14], len);
    SSF_PUTU32LE(&b[16], xcrc);
    SSF_PUTU32LE(&b[20], fcrc);
    memcpy(&b[24], name, strlen(name));
    if (P(1)) b[24 + R(15)] = rnd();
    if (keyed)
    {
        _SSFFSSlotTag(rec, i, k, b, t);
        memcpy(b + SSF_FS_SLOT_TAG_AT, t, 16);
    }
    _SSFFSSetCRC(b, SSF_FS_SLOT_SIZE);
    memcpy(slotAt(i, k), b, sizeof b);
    cnt[i]++;
    return 1;
}
static int room(uint16_t i, uint32_t need)
{
    uint32_t top = SSF_FS_SLOT_OFFSET(i, cnt[i] + 1) - SSF_FS_SECTOR_OFFSET(i);
    return top + SSF_FS_ROUND_UP_PU(need) <= bot[i];
}
static void tomb(uint16_t i, const char *n, uint64_t seq, uint8_t g)
{
    if (room(i, 0)) putSlotRaw(i, n, 1 | (g << 1), 0, 1, seq, 0, 0, 0, 0);
}
static uint8_t cont[SSF_FS_MAX_FILE_SIZE + 16];
/* a whole version, split where it fits */
static int version(const char *n, uint64_t seq, uint32_t len, int hostile, int only)
{
    uint32_t st = len + (keyed ? 16 : 0), done = 0;
    uint32_t fcrc;
    uint8_t parts[40];
    uint16_t sec[40];
    uint32_t pl[40];
    int x = 0, j;
    static uint8_t pt[SSF_FS_MAX_FILE_SIZE];
    rbytes(pt, len);
    if (keyed)
    {
        SSFAESSIVAD_t ad;
        memset(&ad, 0, sizeof ad);
        ad.data = (const uint8_t *)n;
        ad.dataLen = strlen(n);
        SSFAESSIVEncrypt(siv, 64, &ad, 1, pt, len, cont, cont + 16, sizeof cont - 16);
        if (hostile && P(10)) cont[R(st)] ^= 1;
    }
    else
        memcpy(cont, pt, len);
    fcrc = SSFCRC32(cont, st, SSF_CRC32_INITIAL);
    (void)parts;
    do
    {
        uint16_t i = only >= 0 ? only : R(S);
        uint32_t c = st - done;
        uint32_t top;
        int t;
        for (t = 0; t < 30; t++, i = only >= 0 ? only : R(S))
        {
            top = SSF_FS_SLOT_OFFSET(i, cnt[i] + 3) - SSF_FS_SECTOR_OFFSET(i);
            if (bot[i] > top + (st ? SSF_FS_PROGRAM_UNIT * 2 : 0)) break;
        }
        if (t == 30 || x >= 32) return 0;
        if (P(20) && c > 40) c = 20 + R(c - 20);
        if (c > ((bot[i] - top) / SSF_FS_PROGRAM_UNIT) * SSF_FS_PROGRAM_UNIT)
            c = ((bot[i] - top) / SSF_FS_PROGRAM_UNIT) * SSF_FS_PROGRAM_UNIT;
        sec[x] = i;
        pl[x] = c;
        bot[i] -= SSF_FS_ROUND_UP_PU(c);
        {
            uint32_t at = SSF_FS_SECTOR_OFFSET(i) + bot[i];
            memset(dev.mem + at, 0, SSF_FS_ROUND_UP_PU(c));
            memcpy(dev.mem + at, cont + done, c);
        }
        putSlotRaw(i, n, 0, 0, 0, seq, (uint16_t)bot[i], (uint16_t)c,
                   SSFCRC32(cont + done, c, SSF_CRC32_INITIAL), fcrc);
        done += c;
        x++;
    } while (done < st);
    /* patch index and count now known */
    {
        int seen[64];
        memset(seen, 0, sizeof seen);
        for (j = x - 1; j >= 0; j--)
        {
            uint16_t i = sec[j];
            uint16_t k = cnt[i] - 1 - seen[i]++;
            uint8_t *b = slotAt(i, k), t[16];
            b[2] = j;
            b[3] = x;
            if (hostile && P(3)) b[2] = rnd();
            if (hostile && P(3)) b[3] = rnd();
            if (hostile && P(3)) _SSFFSPutU16(&b[12], rnd());
            if (hostile && P(3)) _SSFFSPutU16(&b[14], rnd());
            if (hostile && P(2)) SSF_PUTU64LE(&b[4], 0xffffffffffffffffull - R(3));
            if (keyed)
            {
                _SSFFSSlotTag(rec, i, k, b, t);
                memcpy(b + SSF_FS_SLOT_TAG_AT, t, 16);
            }
            _SSFFSSetCRC(b, SSF_FS_SLOT_SIZE);
        }
    }
    return 1;
}
static void statusNoise(void)
{
    uint16_t i, k;
    for (i = 0; i < S; i++)
        for (k = 0; k < cnt[i]; k++)
        {
            uint8_t *s = dev.mem + SSF_FS_STATUS_OFFSET(i, k);
            int r = R(100);
            if (r < 12)
                memset(s, 0, SSF_FS_PROGRAM_UNIT);
            else if (r < 15)
                s[R(SSF_FS_PROGRAM_UNIT)] &= ~(1 << R(8));
            else if (r < 17)
                s[0] &= rnd();
            else if (r < 19)
                slotAt(i, k)[R(SSF_FS_SLOT_SIZE)] ^= 1 << R(8);
        }
}
static void obs(uint16_t i, int how)
{
    uint8_t *o = dev.mem + SSF_FS_SECTOR_OFFSET(i) + SSF_FS_OBSOLETE_OFFSET(0);
    if (how == 0)
        memset(o, 0, 2 * SSF_FS_PROGRAM_UNIT);
    else if (how == 1)
        memset(o, 0, SSF_FS_PROGRAM_UNIT);
    else if (how == 2)
        memset(o + SSF_FS_PROGRAM_UNIT, 0, SSF_FS_PROGRAM_UNIT);
    else
        o[R(2 * SSF_FS_PROGRAM_UNIT)] &= rnd();
}
static char tombed[NMAX];
static int scen;
static uint8_t liveCRC;
static void craft(int hostile)
{
    uint16_t i;
    int n;
    memset(dev.mem, 0xff, dev.size);
    for (i = 0; i < S; i++)
    {
        cnt[i] = 0;
        bot[i] = SSF_FS_SECTOR_SIZE;
    }
    scen = P(40);
    memset(tombed, 0, sizeof tombed);
    if (scen && S >= 3)
    { /* retired sectors that hold old records of names whose deletion records fill the index */
        int nr = 1 + R(S - 2), t = 1 + R(SSF_FS_MAX_FILES + 2), l = R(SSF_FS_MAX_FILES + 1), x;
        if (t > NMAX) t = NMAX;
        if (l > NMAX - t) l = NMAX - t;
        cScenario++;
        for (i = 0; i < S; i++)
            if (P(92) || !hostile) putHdr(i, hostile);
        for (x = 0; x < t; x++)
        {
            int c, rep = 1 + R(2);
            tombed[x] = 1;
            for (c = 0; c < rep; c++) version(nm[x], 1 + R(20), R(60), 0, R(nr));
            for (c = 0; c < 2; c++) tomb(nr + R(S - nr), nm[x], 30 + x, 0);
        }
        for (x = 0; x < l; x++)
            if (version(nm[t + x], 40 + x, R(200), hostile && P(10),
                        P(80) ? (int)(nr + R(S - nr)) : -1))
            {
            }
        for (i = 0; i < nr; i++) obs(i, hostile ? R(4) : 0);
        if (hostile && P(50)) statusNoise();
        if (hostile && P(20))
        {
            for (x = 0; x < (int)R(6); x++) dev.mem[R(dev.size)] ^= 1 << R(8);
        }
        return;
    }
    for (i = 0; i < S; i++)
        if (P(90)) putHdr(i, 1);
    n = R(P(20) ? 200 : 30);
    while (n--)
    {
        const char *m = nm[R(P(50) ? 4 : NMAX)];
        int r = R(100);
        uint64_t q = P(3) ? 0xffffffffffffffffull - R(4) : 1 + R(25);
        i = R(S);
        if (r < 55)
            version(m, q, P(10) ? R(SSF_FS_MAX_FILE_SIZE + 1) : R(120), 1, -1);
        else if (r < 80)
            tomb(i, m, q, R(4));
        else if (r < 90)
        {
            if (room(i, 0))
                putSlotRaw(i, m, rnd() & (P(80) ? 6 : 255), R(4), 1 + R(5), q,
                           (uint16_t)(P(50) ? bot[i] : rnd()), (uint16_t)(P(50) ? R(300) : rnd()),
                           rnd(), rnd());
        }
        else if (r < 93)
        {
            while (room(i, 0) && n > 0)
            {
                tomb(i, m, q, R(4));
                n--;
            }
        }
        else if (r < 96)
        { /* torn */
            if (room(i, 0))
            {
                rbytes(slotAt(i, cnt[i]), R(SSF_FS_SLOT_PROG_SIZE));
                cnt[i]++;
            }
        }
        else if (cnt[i])
        { /* copy with the next generation in another sector */
            uint8_t b[SSF_FS_SLOT_PROG_SIZE];
            uint16_t d = R(S), k = R(cnt[i]);
            memcpy(b, slotAt(i, k), sizeof b);
            {
                char z[16];
                uint32_t len = _SSFFSGetU16(b + 14), o = _SSFFSGetU16(b + 12);
                memcpy(z, b + 24, 15);
                z[15] = 0;
                if (o + len <= SSF_FS_SECTOR_SIZE && room(d, len))
                {
                    bot[d] -= SSF_FS_ROUND_UP_PU(len);
                    memmove(dev.mem + SSF_FS_SECTOR_OFFSET(d) + bot[d],
                            dev.mem + SSF_FS_SECTOR_OFFSET(i) + o, len);
                    putSlotRaw(d, z, b[1] + 2 * R(4), b[2], b[3], _SSFFSGetU64(b + 4),
                               (uint16_t)bot[d], len, SSF_GETU32LE(b + 16), SSF_GETU32LE(b + 20));
                }
            }
        }
    }
    for (i = 0; i < S; i++)
        if (P(20)) obs(i, R(4));
    if (P(60)) statusNoise();
    if (P(30))
        for (n = R(8); n > 0; n--) dev.mem[R(dev.size)] ^= 1 << R(8);
    if (P(4)) rbytes(dev.mem + R(dev.size / 2), R(dev.size / 4));
}
static int tmChk, rnd4;
static uint8_t *out;
static int liveMut;
static int lvk = -1;
#define LV (lvk < 0 ? R(5) : lvk)
static int mountIt(const uint8_t *k)
{
    SSFFSOutcome_t oc = 99;
    bool ok = false;
    memset(vol, 0, sizeof *vol);
    cMounts++;
    if (!CALL(ok = SSFFSMount(vol, &dev, S, k, k ? 32 : 0, &oc)))
    {
        memset(vol, 0, sizeof *vol);
        return 0;
    }
    if (oc == SSF_FS_OUTCOME_TOO_MANY_FILES)
    {
        cTooMany++;
        if (tmChk)
        {
            SSFFSOutcome_t o2 = 99, o3 = 99;
            uint32_t a = pReadFlip, b = pReadFail;
            int cu = cutAt;
            pReadFlip = pReadFail = 0;
            cutAt = -1;
            memset(vol, 0, sizeof *vol);
            CALL(ok = SSFFSMount(vol, &dev, S, k, k ? 32 : 0, &o2));
            if (ok)
            {
                SSFFSUnmount(vol);
            }
            memset(vol, 0, sizeof *vol);
            pReadFlip = a;
            pReadFail = b;
            cutAt = cu;
            (void)o3;
            printf("TOOMANY seed %llu round %d: clean Mount after it gives outcome %d\n",
                   (unsigned long long)curSeed, rnd4, o2);
            ok = false;
        }
    }
    if (!ok)
    {
        size_t z;
        for (z = 0; z < sizeof *vol; z++)
            if (((uint8_t *)vol)[z]) die("failed Mount left bytes in the volume (keys?)");
        return 0;
    }
    cMountOK++;
    {
        uint16_t i;
        int f = 0;
        for (i = 0; i < S; i++)
            if (vol->sector[i].marks & SSF_FS_MARK_LEFTOVER &&
                vol->sector[i].state == SSF_FS_SECTOR_NEEDS_ERASE)
                f = 1;
        if (f) cFit++;
    }
    return 1;
}
/* reads name; returns outcome, checks what every return owes */
static int readIt(const char *n, size_t bs, size_t *lenOut)
{
    uint8_t *b = malloc(bs + 1) /*exact below*/;
    SSFFSOutcome_t oc = 99;
    bool ok = false;
    size_t l = 0x7777, z;
    free(b);
    b = malloc(bs ? bs : 1);
    memset(b, 0xEE, bs);
    cRead++;
    if (!CALL(ok = SSFFSReadFile(vol, n, b, bs, &l, &oc)))
    {
        free(b);
        return -1;
    }
    if (ok)
    {
        if (l > bs) die("read length above the buffer");
        if (oc != SSF_FS_OUTCOME_OK && oc != SSF_FS_OUTCOME_OLDER_VERSION)
            die("true with another outcome");
        memcpy(out, b, l);
        *lenOut = l;
        if (oc == SSF_FS_OUTCOME_OLDER_VERSION) cOlder++;
    }
    else
    {
        if (oc == SSF_FS_OUTCOME_CORRUPT || oc == SSF_FS_OUTCOME_AUTH_FAIL ||
            oc == SSF_FS_OUTCOME_DEVICE)
        {
            for (z = 0; z < bs; z++)
                if (b[z]) die("failed read left bytes in the buffer");
            if (l != 0x7777) die("length written on failure");
        }
        if (oc == SSF_FS_OUTCOME_BUF_TOO_SMALL)
        {
            cBufSmall++;
            for (z = 0; z < bs; z++)
                if (b[z] && b[z] != 0xEE) die("BUF_TOO_SMALL left content");
        }
        if (oc == SSF_FS_OUTCOME_AUTH_FAIL) cAuth++;
        if (oc == SSF_FS_OUTCOME_CORRUPT) cCorrupt++;
    }
    free(b);
    return ok ? (oc == SSF_FS_OUTCOME_OLDER_VERSION ? 100 : 0) : (int)oc;
}
static void drive(int hostile)
{
    int n = 4 + R(25);
    size_t l;
    uint8_t *d;
    SSFFSOutcome_t oc;
    bool ok, more;
    SSFFSStat_t st;
    while (n--)
    {
        const char *m = nm[R(NMAX)];
        int r = R(100);
        if (hostile && liveMut && P(15))
        {
            int z = 1 + R(3);
            while (z--) switch (LV)
                {
                case 0:
                    dev.mem[R(dev.size)] ^= 1 << R(8);
                    break;
                case 1:
                    memset(dev.mem + R(dev.size - 64), P(50) ? 0 : 255, R(64));
                    break;
                case 2:
                    memmove(dev.mem + R(S) * dev.sec, dev.mem + R(S) * dev.sec, dev.sec);
                    break;
                case 3:
                {
                    uint16_t i = R(S);
                    uint32_t k = R(6);
                    if (SSF_FS_SLOT_OFFSET(0, k) + SSF_FS_SLOT_REGION <= SSF_FS_SECTOR_SIZE)
                    {
                        uint8_t *b = slotAt(i, k);
                        if (b[0] == 0x5a)
                        {
                            b[1 + R(38)] = rnd();
                            _SSFFSSetCRC(b, SSF_FS_SLOT_SIZE);
                        }
                    }
                }
                break;
                default:
                {
                    uint32_t a = R(dev.size - 200), b = R(dev.size - 200);
                    memmove(dev.mem + a, dev.mem + b, R(200));
                }
                }
        }
        if (r < 20)
        {
            if (readIt(m, P(60) ? SSF_FS_MAX_FILE_SIZE : R(300), &l) == -1) goto out;
        }
        else if (r < 50)
        {
            size_t q = P(10) ? R(SSF_FS_MAX_FILE_SIZE + 1) : R(200);
            d = malloc(q ? q : 1);
            rbytes(d, q);
            oc = 99;
            ok = false;
            cWr++;
            if (!CALL(ok = SSFFSWriteFile(vol, m, d, q, &oc)))
            {
                free(d);
                goto out;
            }
            if (ok != (oc == 0 || oc == SSF_FS_OUTCOME_UNCHANGED)) die("write result and outcome");
            if (oc == SSF_FS_OUTCOME_FULL) cFull++;
            if (ok && !hostile)
            {
                if (readIt(m, SSF_FS_MAX_FILE_SIZE, &l) != 0 || l != q || memcmp(out, d, q))
                    die("written content does not read back");
                tombed[0] = tombed[0];
                {
                    int x;
                    for (x = 0; x < NMAX; x++)
                        if (nm[x] == m) tombed[x] = 0;
                }
            }
            free(d);
        }
        else if (r < 65)
        {
            cRm++;
            if (!CALL(ok = SSFFSRemove(vol, m, &oc))) goto out;
        }
        else if (r < 80)
        {
            if (!CALL(ok = SSFFSReclaim(vol, &more, &oc))) goto out;
        }
        else if (r < 88)
        {
            if (!CALL(SSFFSStat(vol, &st))) goto out;
            if (st.freeBytes > st.totalBytes || st.fileCount > st.maxFiles ||
                st.totalBytes > dev.size)
                die("Stat out of range");
        }
        else if (r < 95)
        {
            char x[16] = "";
            int g = 0;
            for (;;)
            {
                size_t fl;
                bool y = false;
                if (!CALL(y = SSFFSListNext(vol, x, sizeof x, &fl, &oc))) goto out;
                if (!y) break;
                if (++g > SSF_FS_MAX_FILES) die("list does not end");
                if (fl > SSF_FS_MAX_FILE_SIZE) die("list length");
            }
        }
        else if (r < 97)
        {
            if (!CALL(ok = SSFFSSize(vol, m, &l, &oc))) goto out;
        }
        else
        {
            if (!CALL(SSFFSUnmount(vol))) goto out;
            off_ = 0;
            if (!mountIt(keyed ? key : NULL)) return;
        }
        if (!hostile)
        {
            int x;
            for (x = 0; x < NMAX; x++)
                if (tombed[x] &&
                    readIt(nm[x], SSF_FS_MAX_FILE_SIZE, &l) != SSF_FS_OUTCOME_NOT_FOUND)
                    die("a deleted file came back");
        }
    }
    CALL(SSFFSUnmount(vol));
    {
        size_t z;
        for (z = 0; z < sizeof *vol; z++)
            if (((uint8_t *)vol)[z]) die("Unmount left bytes");
    }
out:
    memset(vol, 0, sizeof *vol);
}
/* ---- mode 1: forge without the key ---- */
#define HN 400
static struct
{
    int name;
    uint32_t len;
    uint8_t h[32];
} hist[HN];
static int hn;
#include "ssfsha2.h"
static void addHist(int m, const uint8_t *d, size_t l)
{
    if (hn < HN)
    {
        hist[hn].name = m;
        hist[hn].len = l;
        SSFSHA256(d, l, hist[hn].h, 32);
        hn++;
    }
}
static int inHist(int m, const uint8_t *d, size_t l)
{
    uint8_t h[32];
    int i;
    SSFSHA256(d, l, h, 32);
    for (i = 0; i < hn; i++)
        if (hist[i].name == m && hist[i].len == l && !memcmp(h, hist[i].h, 32)) return 1;
    return 0;
}
static uint8_t *snap[4];
static void genuine(int steps, int isMain)
{
    int n = steps;
    SSFFSOutcome_t oc;
    bool ok, more;
    uint8_t *d;
    while (n--)
    {
        int m = R(5);
        if (P(70))
        {
            size_t q = P(15) ? R(SSF_FS_MAX_FILE_SIZE + 1) : R(300);
            d = malloc(q + 1);
            rbytes(d, q);
            if (isMain) addHist(m, d, q);
            CALL(ok = SSFFSWriteFile(vol, nm[m], d, q, &oc));
            free(d);
        }
        else if (P(50))
            CALL(ok = SSFFSRemove(vol, nm[m], &oc));
        else
            CALL(ok = SSFFSReclaim(vol, &more, &oc));
    }
}
static void fixSlotCRC(uint8_t *b)
{
    _SSFFSSetCRC(b, SSF_FS_SLOT_SIZE);
}
static uint32_t slotsOf(const uint8_t *img, uint16_t i)
{
    uint32_t k = 0;
    while (SSF_FS_SLOT_OFFSET(0, k) + SSF_FS_SLOT_REGION <= SSF_FS_SECTOR_SIZE &&
           img[SSF_FS_SLOT_OFFSET(i, k)] == SSF_FS_SLOT_MAGIC)
        k++;
    return k;
}
static void forgeOne(void)
{
    int q = 2 + R(6);
    SSFFSOutcome_t oc;
    bool ok;
    uint8_t s2[16];
    int j;
    size_t l;
    hn = 0;
    keyed = true;
    S = 2 + R(5);
    dev.size = S * dev.sec;
    rbytes(key, 32);
    rbytes(salt, 16);
    rbytes(s2, 16);
    memset(dev.mem, 0xff, dev.size);
    /* another volume under the same key: snapshot 3 */
    if (!CALL(ok = SSFFSFormat(&dev, S, key, 32, s2, &oc)) || !ok) die("format");
    if (!mountIt(key)) die("mount");
    genuine(8, 0);
    CALL(SSFFSUnmount(vol));
    memcpy(snap[3], dev.mem, dev.size);
    memset(dev.mem, 0xff, dev.size);
    if (!CALL(ok = SSFFSFormat(&dev, S, key, 32, salt, &oc)) || !ok) die("format");
    if (!mountIt(key)) die("mount");
    for (j = 0; j < 3; j++)
    {
        genuine(3 + R(10), 1);
        memcpy(snap[j], dev.mem, dev.size);
    }
    genuine(R(8), 1);
    CALL(SSFFSUnmount(vol));
    while (q--)
    {
        uint16_t i = R(S), i2 = R(S);
        uint8_t *src = P(30) ? dev.mem : snap[R(4)];
        uint32_t n = slotsOf(src, i2), nd = slotsOf(dev.mem, i);
        int r = R(12);
        uint32_t k = nd ? R(nd + 1) : 0;
        if (SSF_FS_SLOT_OFFSET(0, k) + SSF_FS_SLOT_REGION > SSF_FS_SECTOR_SIZE) k = 0;
        uint8_t *d = slotAt(i, k);
        switch (r)
        {
        case 0:
        case 1:
            if (n)
            {
                uint8_t t[SSF_FS_SLOT_PROG_SIZE];
                memcpy(t, src + SSF_FS_SLOT_OFFSET(i2, R(n)), sizeof t);
                memcpy(d, t, sizeof t);
            }
            break; /* slot copied */
        case 2:
            d[1 + R(38)] = rnd();
            fixSlotCRC(d);
            break; /* field altered, CRC right */
        case 3:
            SSF_PUTU64LE(d + 4, _SSFFSGetU64(d + 4) + 1 + R(100));
            fixSlotCRC(d);
            break; /* newer */
        case 4:
            memset(d + 24, 0, 15);
            strcpy((char *)d + 24, nm[R(5)]);
            fixSlotCRC(d);
            break; /* renamed */
        case 5:
            memset(dev.mem + SSF_FS_STATUS_OFFSET(i, k), P(50) ? 0 : 0xff, SSF_FS_PROGRAM_UNIT);
            break;
        case 6:
        {
            uint32_t o = _SSFFSGetU16(d + 12), le = _SSFFSGetU16(d + 14);
            if (le && o + le <= SSF_FS_SECTOR_SIZE)
            {
                uint8_t *p = dev.mem + SSF_FS_SECTOR_OFFSET(i) + o;
                p[R(le)] ^= 1 << R(8);
                if (P(50))
                {
                    SSF_PUTU32LE(d + 16, SSFCRC32(p, le, SSF_CRC32_INITIAL));
                    if (d[3] == 1) memcpy(d + 20, d + 16, 4);
                    fixSlotCRC(d);
                }
            }
        }
        break;
        case 7:
        {
            uint32_t o = _SSFFSGetU16(d + 12), le = _SSFFSGetU16(d + 14);
            if (le > 3 && o + le <= SSF_FS_SECTOR_SIZE && d[3] == 1)
            { /* data altered so that both CRCs stay right */
                uint8_t *p = dev.mem + SSF_FS_SECTOR_OFFSET(i) + o;
                static const uint8_t poly[5] = {0x41, 0x11, 0x9d, 0x6d, 0x07};
                uint32_t f = R(le - 4);
                (void)poly;
                if (le > 8)
                {
                    uint32_t want = SSF_GETU32LE(d + 16), c;
                    int b, z;
                    uint8_t sv[4];
                    memcpy(sv, p + f, 4);
                    p[f] ^= 1 + R(255); /* solve the 4 bytes at the end by linearity */
                    uint32_t base, ef[32];
                    uint8_t *e = p + le - 4;
                    memset(e, 0, 4);
                    base = SSFCRC32(p, le, SSF_CRC32_INITIAL);
                    for (b = 0; b < 32; b++)
                    {
                        e[b / 8] = 1 << (b % 8);
                        ef[b] = SSFCRC32(p, le, SSF_CRC32_INITIAL) ^ base;
                        e[b / 8] = 0;
                    }
                    c = want ^ base;
                    {
                        uint32_t m[32], v[32];
                        uint32_t sol = 0;
                        int piv = 0;
                        for (z = 0; z < 32; z++)
                        {
                            m[z] = ef[z];
                            v[z] = 1u << z;
                        }
                        for (b = 0; b < 32; b++)
                        {
                            int x;
                            for (x = piv; x < 32 && !((m[x] >> b) & 1); x++);
                            if (x == 32) continue;
                            {
                                uint32_t t = m[x];
                                m[x] = m[piv];
                                m[piv] = t;
                                t = v[x];
                                v[x] = v[piv];
                                v[piv] = t;
                            }
                            for (x = 0; x < 32; x++)
                                if (x != piv && ((m[x] >> b) & 1))
                                {
                                    m[x] ^= m[piv];
                                    v[x] ^= v[piv];
                                }
                            piv++;
                        }
                        for (b = 0; b < 32; b++)
                            if ((c >> b) & 1) sol ^= v[b];
                        for (b = 0; b < 4; b++) e[b] = (uint8_t)(sol >> (8 * b));
                    }
                    if (SSFCRC32(p, le, SSF_CRC32_INITIAL) == want) cForgedHit++;
                }
            }
        }
        break;
        case 8:
            memcpy(dev.mem + i * dev.sec, snap[R(3)] + i * dev.sec, dev.sec);
            break; /* a whole older sector */
        case 9:
            memcpy(dev.mem + i * dev.sec, src + i2 * dev.sec, dev.sec);
            break;
        case 10:
        {
            uint32_t o = SSF_FS_HEADER_REGION + R(SSF_FS_SECTOR_SIZE - SSF_FS_HEADER_REGION),
                     le = R(SSF_FS_SECTOR_SIZE - o + 1);
            memcpy(dev.mem + i * dev.sec + o, snap[R(4)] + i2 * dev.sec + o, le);
        }
        break;
        default:
        {
            uint8_t *h = dev.mem + i * dev.sec;
            h[4 + R(48)] ^= 1 << R(8);
            _SSFFSSetCRC(h, SSF_FS_HEADER_SIZE);
            if (P(70)) memcpy(h + SSF_FS_HEADER_PROG_SIZE, h, SSF_FS_HEADER_SIZE);
        }
        }
    }
    if (!mountIt(key)) return;
    if (memcmp(vol->salt, salt, 16))
    {
        CALL(SSFFSUnmount(vol));
        memset(vol, 0, sizeof *vol);
        return;
    } /* header of the other volume: declared */
    for (j = 0; j < 5; j++)
    {
        int r = readIt(nm[j], P(70) ? SSF_FS_MAX_FILE_SIZE : R(300), &l);
        if ((r == 0 || r == 100) && !inHist(j, out, l))
            die("FORGERY: content never written under this name was returned");
        if (r == -1) goto o;
    }
    /* what is written now must read back, here and after a mount */
    {
        uint8_t d[64];
        rbytes(d, 64);
        ok = false;
        if (!CALL(ok = SSFFSWriteFile(vol, "new", d, 64, &oc))) goto o;
        if (ok)
        {
            if (readIt("new", 64, &l) != 0 || l != 64 || memcmp(out, d, 64))
                die("after a forgery a write does not read back");
            CALL(SSFFSUnmount(vol));
            if (!mountIt(key))
            {
                printf("NOTE seed %llu no mount after a write on a forged image\n",
                       (unsigned long long)curSeed);
                return;
            }
            if (readIt("new", 64, &l) != 0 || l != 64 || memcmp(out, d, 64))
                printf("NOTE seed %llu write lost after a mount of a forged image\n",
                       (unsigned long long)curSeed);
        }
    }
    for (j = 0; j < 5; j++)
    {
        int r = readIt(nm[j], SSF_FS_MAX_FILE_SIZE, &l);
        if ((r == 0 || r == 100) && !inHist(j, out, l)) die("FORGERY after a write");
        if (r == -1) goto o;
    }
o:
    CALL(SSFFSUnmount(vol));
    memset(vol, 0, sizeof *vol);
}
/* ---- mode 3: forged slots added after the genuine ones must change no result ---- */
typedef struct
{
    int n;
    char name[SSF_FS_MAX_FILES][16];
    size_t len[SSF_FS_MAX_FILES];
    int rc[SSF_FS_MAX_FILES];
    uint8_t h[SSF_FS_MAX_FILES][32];
} View;
static int view(View *w)
{
    SSFFSOutcome_t oc;
    char x[16] = "";
    size_t fl;
    bool y;
    memset(w, 0, sizeof *w);
    for (;;)
    {
        y = false;
        if (!CALL(y = SSFFSListNext(vol, x, 16, &fl, &oc))) return 0;
        if (!y) return 1;
        strcpy(w->name[w->n], x);
        {
            size_t l = 0;
            w->rc[w->n] = readIt(x, SSF_FS_MAX_FILE_SIZE, &l);
            w->len[w->n] = fl;
            if (w->rc[w->n] == 0 || w->rc[w->n] == 100) SSFSHA256(out, l, w->h[w->n], 32);
        }
        w->n++;
    }
}
static uint64_t cAdded;
static void forgeAdd(void)
{
    SSFFSOutcome_t oc;
    bool ok;
    uint8_t s2[16];
    static View a, b;
    int q = 1 + R(8);
    hn = 0;
    keyed = true;
    S = 2 + R(5);
    dev.size = S * dev.sec;
    rbytes(key, 32);
    rbytes(salt, 16);
    rbytes(s2, 16);
    memset(dev.mem, 0xff, dev.size);
    if (!CALL(ok = SSFFSFormat(&dev, S, key, 32, s2, &oc)) || !ok) die("format");
    if (!mountIt(key)) die("mount");
    genuine(8, 0);
    CALL(SSFFSUnmount(vol));
    memcpy(snap[3], dev.mem, dev.size);
    memset(dev.mem, 0xff, dev.size);
    if (!CALL(ok = SSFFSFormat(&dev, S, key, 32, salt, &oc)) || !ok) die("format");
    if (!mountIt(key)) die("mount");
    genuine(5 + R(15), 1);
    CALL(SSFFSUnmount(vol));
    if (!mountIt(key)) die("mount genuine");
    if (!view(&a)) die("view");
    CALL(SSFFSUnmount(vol));
    while (q--)
    {
        uint16_t i = R(S), i2 = R(S), i0;
        uint32_t nd = slotsOf(dev.mem, i), n;
        uint8_t *d, *src = P(50) ? dev.mem : snap[3];
        uint8_t t[SSF_FS_SLOT_PROG_SIZE];
        if (SSF_FS_SLOT_OFFSET(0, nd) + SSF_FS_SLOT_REGION > SSF_FS_SECTOR_SIZE) continue;
        d = slotAt(i, nd);
        i0 = i;
        (void)i0;
        {
            uint32_t z;
            int bl = 1;
            for (z = 0; z < SSF_FS_SLOT_REGION; z++)
                if (d[z] != 0xff) bl = 0;
            if (!bl) continue;
        }
        n = slotsOf(src, i2);
        if (n && P(70))
        {
            memcpy(t, src + SSF_FS_SLOT_OFFSET(i2, R(n)), sizeof t);
            if (P(60))
            {
                if (P(60)) SSF_PUTU64LE(t + 4, _SSFFSGetU64(t + 4) + 1 + R(1000));
                if (P(30))
                {
                    memset(t + 24, 0, 15);
                    strcpy((char *)t + 24, nm[R(NMAX)]);
                }
                if (P(20)) t[1] ^= 1 << R(3);
                _SSFFSSetCRC(t, SSF_FS_SLOT_SIZE);
            }
        }
        else
        {
            memset(t, 0, sizeof t);
            t[0] = 0x5a;
            t[1] = 1;
            t[3] = 1;
            SSF_PUTU64LE(t + 4, 1000 + R(100));
            strcpy((char *)t + 24, nm[R(5)]);
            rbytes(t + 39, 16);
            _SSFFSSetCRC(t, SSF_FS_SLOT_SIZE);
        }
        memcpy(d, t, sizeof t);
        cAdded++;
    }
    if (!mountIt(key)) die("a forged added slot made Mount fail");
    if (!view(&b)) return;
    if (memcmp(&a, &b, sizeof a)) die("FORGERY: added slots without a right tag changed a result");
    CALL(SSFFSUnmount(vol));
}
/* ---- mode 4: a volume only the module wrote, with one fault class (lvk: 0 decay, 1 port failures,
 * 2 bad reads, 3 all) and cuts: C03, no trap ---- */
static uint64_t cCuts;
static void legit(int cls)
{
    SSFFSOutcome_t oc;
    bool ok;
    int r, x;
    S = 2 + R(5);
    dev.size = S * dev.sec;
    dev.mem = malloc(dev.size);
    memset(dev.mem, 0xff, dev.size);
    keyed = P(50);
    rbytes(key, 32);
    rbytes(salt, 16);
    if (!CALL(ok = SSFFSFormat(&dev, S, keyed ? key : NULL, keyed ? 32 : 0, keyed ? salt : NULL,
                               &oc)) ||
        !ok)
        die("format");
    tmChk = 1;
    for (r = 0; r < 6; r++)
    {
        rnd4 = r;
        off_ = 0;
        cutAt = -1;
        pReadFail = pReadFlip = pProgFail = pEraseFail = 0;
        liveMut = 0;
        if (r)
        {
            if (cls == 0 || cls == 3)
            {
                liveMut = P(60);
                lvk = P(80) ? 0 : 1;
                for (x = R(4); x > 0; x--) dev.mem[R(dev.size)] ^= 1 << R(8);
                if (P(20)) memset(dev.mem + R(dev.size - 16), P(50) ? 0 : 255, R(17));
            }
            if (cls == 1 || cls == 3)
            {
                pProgFail = R(600);
                pEraseFail = R(1500);
                pReadFail = P(50) ? R(80) : 0;
            }
            if (cls == 2 || cls == 3) pReadFlip = R(120);
            if (P(60))
            {
                cutAt = R(40);
                cCuts++;
            }
        }
        if (mountIt(keyed ? key : NULL)) drive(1);
    }
    free(dev.mem);
}
int main(int c, char **v)
{
    uint64_t s0 = strtoull(v[1], 0, 0), n = strtoull(v[2], 0, 0), i;
    int mode = atoi(v[3]), j;
    if (c > 4) lvk = atoi(v[4]);
    (void)c;
    dev.sec = SSF_FS_SECTOR_SIZE;
    dev.pu = SSF_FS_PROGRAM_UNIT;
    vol = calloc(1, sizeof *vol);
    out = malloc(SSF_FS_MAX_FILE_SIZE + 64);
    timerSetup();
    for (j = 0; j < 4; j++) snap[j] = malloc(7 * dev.sec);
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
        pReadFail = pReadFlip = pProgFail = pEraseFail = 0;
        if (mode == 4)
        {
            legit(atoi(v[4]));
            continue;
        }
        if (mode == 1 || mode == 3)
        {
            dev.mem = malloc(7 * dev.sec);
            if (mode == 3)
                forgeAdd();
            else
                forgeOne();
            free(dev.mem);
            continue;
        }
        keyed = SSF_FS_ENABLE_ENCRYPTION && P(50);
        S = 2 + R(5);
        dev.size = S * dev.sec;
        dev.mem = malloc(dev.size);
        rbytes(key, 32);
        rbytes(salt, 16);
        gen = P(3) ? 0xfffffffeu + R(2) : 1 + R(9);
        if (keyed) _SSFFSDeriveKeys(key, salt, siv, rec, kcv);
        int hostile = mode == 0;
        craft(hostile);
        liveMut = P(40);
        busyMax = P(20) ? R(4) : 0;
        busyLeft = 0;
        if (hostile && P(25))
        {
            pReadFail = R(60);
            pReadFlip = R(60);
            pProgFail = R(300);
            pEraseFail = R(1000);
        }
        if (hostile && P(15)) cutAt = R(20);
        if (mountIt(keyed ? key : (P(2) ? key : NULL)))
        {
            if (!hostile && scen)
                drive(0);
            else
                drive(1);
        }
        else if (hostile && P(20))
        {
            SSFFSOutcome_t oc;
            bool ok;
            off_ = 0;
            if (CALL(ok = SSFFSFormat(&dev, S, keyed ? key : NULL, keyed ? 32 : 0,
                                      keyed ? salt : NULL, &oc)) &&
                ok)
                if (mountIt(keyed ? key : NULL)) drive(1);
        }
        free(dev.mem);
    }
    report();
    printf("mounts %llu ok %llu toomany %llu; IndexFit second pass ok %llu; scenario %llu; reads "
           "%llu auth %llu corrupt %llu older %llu small %llu; writes %llu full %llu; rm %llu; "
           "crc-collisions %llu added %llu\n",
           (unsigned long long)cMounts, (unsigned long long)cMountOK, (unsigned long long)cTooMany,
           (unsigned long long)cFit, (unsigned long long)cScenario, (unsigned long long)cRead,
           (unsigned long long)cAuth, (unsigned long long)cCorrupt, (unsigned long long)cOlder,
           (unsigned long long)cBufSmall, (unsigned long long)cWr, (unsigned long long)cFull,
           (unsigned long long)cRm, (unsigned long long)cForgedHit, (unsigned long long)cAdded);
    return 0;
}
