/* --------------------------------------------------------------------------------------------- */
/* fsraudit: random histories of ssffsr calls on a flash model of its own, written without       */
/* fsrfuzz.c in audit 12 (wip/fs_audit_12.txt), where it found N2-01 to N2-04. Reflowed, else as */
/* it was. The model knows the documented API, the flash layout of ssffsr.md (header bytes 0, 7  */
/* and 16) and vol.head, to place an erase. Built and run by tools/fsfuzz/run.sh.                */
/* Arguments: PROFILE SEED COUNT [SECTORS, 0 draws them [v, every step]]. PROFILE is a sum of the */
/* P_ values below.                                                                              */
/* --------------------------------------------------------------------------------------------- */

#ifndef MODC
#define MODC "ssffsr.c"
#endif
#include MODC
#include <stdio.h>
#include <stdlib.h>
#include <setjmp.h>
#define SS        SSF_FSR_SECTOR_SIZE
#define PU        SSF_FSR_PROGRAM_UNIT
#define MAXN      12
#define MAXR      6000
#define P_CUT     1
#define P_WSTEP   2   /* weak bits read erased until T, then programmed; >=1 solid bit */
#define P_WFLICK  4   /* weak bits any way */
#define P_ONCE    8   /* single program/erase failures */
#define P_OUTPE   16  /* program/erase outage */
#define P_OUTRD   32  /* read outage */
#define P_BADRD   64  /* single failed or wrong read */
#define P_BAD1    128 /* one lasting bad sector (may change) */
#define P_BADN    256 /* up to n-2 */
#define P_UNR     512 /* cut units unreadable (forever or until T) */
#define P_NORESET 1024
#define P_LANDBAD 2048 /* bad sector kinds include landed-but-reported */
#define P_FOCUS   8192
#define P_NOFMT   16384
#define P_DEDGE   4096 /* erase in flight cuts more often */
static uint64_t S;
static uint32_t R32(void)
{
    S ^= S << 13;
    S ^= S >> 7;
    S ^= S << 17;
    return (uint32_t)(S >> 16);
}
static uint32_t rn(uint32_t n)
{
    return R32() % n;
}
static bool pc(uint32_t p)
{
    return rn(1000) < p;
}
static uint8_t mem[MAXN * SS], weak[MAXN * SS], wg[MAXN * SS], oldS[SS], oldW[SS], oldG[SS];
static uint8_t prg[MAXN * SS];
static uint64_t unr[MAXN * SS / PU];
static uint64_t oldU[SS / PU];
static struct
{
    int mode;
    uint64_t T;
} grp[256];
static int ng;
static uint64_t rd, ep;
static int prof, n;
static SSFFSRVol_t vol;
static jmp_buf jb;
static bool on;
static int pend = -1, pendB, nonblk;
static long cutAt = -1;
static uint64_t ops, hdrProgs;
static int outPE;
static int outRD, outRDin = -1;
static int onceAt = -1;
static int badrdAt = -1;
static int bE[MAXN], bP[MAXN];
static int adv, reach, fails;
static bool quiet, trace;
static uint64_t callrd;
static char viol[256];
static int left;
static int curSec = -1, fmtHead = -1;
static uint64_t seed;
static bool dead;
static int maxE;
static void V(const char *f, ...)
{
    va_list a;
    if (viol[0]) return;
    va_start(a, f);
    vsnprintf(viol, sizeof viol, f, a);
    va_end(a);
}
#define T(...)                                                                                     \
    do                                                                                             \
    {                                                                                              \
        if (trace) printf(__VA_ARGS__);                                                            \
    } while (0)
void SSFPortAssert(const char *f, unsigned int l)
{
    V("TRAP %s:%u", f, l);
    longjmp(jb, 2);
}
static uint8_t eff(uint32_t a)
{
    uint8_t w = weak[a], v = mem[a];
    if (!w) return v;
    int m = grp[wg[a]].mode;
    uint64_t t = grp[wg[a]].T;
    uint8_t r;
    if (m == 0)
        r = (uint8_t)R32();
    else if (m == 1)
        r = rd < t ? 0xff : 0;
    else if (m == 2)
        r = rd < t ? 0 : 0xff;
    else if (m == 4)
        r = ep < t ? 0xff : 0;
    else if (m == 5)
        r = ep < t ? 0 : 0xff;
    else
        r = (uint8_t)((a * 37u + t * 13u + (rd / (200 + t % 5000))) * 0x9du >> 3);
    return (uint8_t)((v & ~w) | (r & w));
}
static int newgrp(void)
{
    ng = (ng + 1) & 255;
    int g = ng;
    if (prof & P_WSTEP)
    {
        grp[g].mode = 1;
    }
    else
        grp[g].mode = rn(4);
    static const int sp[] = {5, 40, 300, 3000, 30000};
    grp[g].T = rd + rn(sp[rn(5)]) + 1;
    if (pc(600))
    {
        grp[g].mode = ((prof & P_WSTEP) || pc(700)) ? 4 : 5;
        grp[g].T = ep + 1 + rn(7);
    }
    return g;
}
static void eraseEff(int s, uint32_t a0, uint32_t a1)
{
    memset(mem + s * SS + a0, 0xff, a1 - a0);
    memset(weak + s * SS + a0, 0, a1 - a0);
    memset(prg + s * SS + a0, 0, a1 - a0);
    for (uint32_t u = a0 / PU; u < a1 / PU; u++) unr[s * SS / PU + u] = 0;
}
static bool pweak(void)
{
    return (prof & (P_WSTEP | P_WFLICK)) && pc(600);
}
static void partErase(int s)
{ /* from state in mem */
    int k = rn(6);
    int g = newgrp();
    T("   parterase s%d k%d\n", s, k);
    for (uint32_t i = 0; i < SS; i++)
        if (prg[s * SS + i]) prg[s * SS + i] = 2;
    if (k == 0) return;
    if (k == 1)
    {
        eraseEff(s, 0, SS);
        return;
    }
    if (k == 2)
    {
        uint32_t p = rn(SS / PU) * PU;
        if (pc(500))
            eraseEff(s, 0, p);
        else
            eraseEff(s, p, SS);
        return;
    }
    uint32_t dens = k == 3 ? 100 : (k == 4 ? 500 : 990);
    bool w = pweak();
    for (uint32_t i = 0; i < SS; i++)
        for (int b = 0; b < 8; b++)
        {
            uint8_t m = (uint8_t)(1 << b), *p = &mem[s * SS + i];
            if (!(*p & m) && !(weak[s * SS + i] & m) && pc(dens))
            {
                *p |= m;
                if (w && !(prof & P_WSTEP) && pc(300))
                {
                    weak[s * SS + i] |= m;
                    wg[s * SS + i] = (uint8_t)g;
                }
            }
        }
    for (uint32_t i = 0; i < SS; i++) prg[s * SS + i] = 2;
    if ((prof & P_UNR) && pc(300))
    {
        unr[(s * SS + rn(SS)) / PU] = pc(500) ? ~0ull : rd + rn(3000);
    }
}
static void partProg(uint32_t o, const uint8_t *d, size_t l, bool cut)
{
    int k = rn(6);
    int g = newgrp();
    bool w = cut && pweak();
    T("   partprog o%u l%zu k%d w%d\n", o, l, k, w);
    if (k == 0) return;
    uint32_t end = (uint32_t)l;
    uint32_t dens = 1000;
    if ((prof & P_FOCUS) && w && l >= 120 && pc(700)) k = rn(2) ? 1 : 5;
    if (k == 2 || k == 3) end = rn((uint32_t)l + 1);
    if (k == 4) dens = rn(1000);
    if (k == 5) dens = 990;
    int nw = 0;
    bool solid = false;
    for (uint32_t i = 0; i < end; i++)
        for (int b = 0; b < 8; b++)
        {
            uint8_t m = (uint8_t)(1 << b);
            uint32_t a = o + i;
            if (d[i] & m) continue;
            if (k == 5 ? pc(999) : pc(dens))
            {
                if (w && (k == 1 ? (i + 2 >= end && pc(200)) : pc(k == 5 ? 10 : 300)) &&
                    (solid || !(prof & P_WSTEP)))
                {
                    if (mem[a] & m && !(weak[a] & m))
                    {
                        weak[a] |= m;
                        wg[a] = (uint8_t)g;
                        nw++;
                    }
                }
                else
                {
                    mem[a] &= (uint8_t)~m;
                    weak[a] &= (uint8_t)~m;
                    solid = true;
                }
            }
        }
    for (uint32_t i = 0; i < l; i++) prg[o + i] = 2;
    if (cut && (prof & P_UNR) && pc(250))
        unr[(o + rn((uint32_t)l)) / PU] = pc(500) ? ~0ull : rd + rn(3000);
    T("   weak bits %d\n", nw);
}
static void finish(void)
{
    pend = -1;
}
static void idleCut(void)
{
    if (pend >= 0)
    {
        int s = pend;
        memcpy(mem + s * SS, oldS, SS);
        memcpy(weak + s * SS, oldW, SS);
        memcpy(wg + s * SS, oldG, SS);
        memcpy(unr + s * SS / PU, oldU, sizeof oldU);
        partErase(s);
    }
    pend = -1;
}
static bool cutNow(void)
{
    if (on && cutAt >= 0 && cutAt-- == 0) return true;
    return false;
}
static int failKind(int s, bool er)
{ /* 0 ok,1 noeff rep,2 part rep,3 land rep,4 noeff silent,5 part silent */
    int k = er ? bE[s] : bP[s];
    if (k) return k;
    if (!on) return 0;
    if (outPE > 0)
    {
        outPE--;
        return 1 + rn(3);
    }
    if (onceAt >= 0 && onceAt-- == 0) return 1 + rn(5);
    return 0;
}
bool PRead(void *c, uint32_t o, uint8_t *b, size_t l)
{
    (void)c;
    if (pend >= 0) finish();
    rd++;
    if (++callrd > 3000000)
    {
        V("HANG");
        longjmp(jb, 2);
    }
    if (o + l > (uint32_t)n * SS)
    {
        V("OOB read");
        return false;
    }
    bool f = false;
    if (on)
    {
        if (outRDin >= 0 && outRDin-- == 0) outRD = 1 + rn(pc(500) ? 6 : 200);
        if (outRD > 0)
        {
            outRD--;
            f = true;
        }
    }
    for (uint32_t u = o / PU; u <= (o + l - 1) / PU; u++)
        if (unr[u] > rd) f = true;
    if (f)
    {
        memset(b, (int)(rd % 3 == 0 ? 0xff : rd % 3 == 1 ? 0 : 0x5a), l);
        return false;
    }
    for (size_t i = 0; i < l; i++) b[i] = eff(o + (uint32_t)i);
    if (on && badrdAt >= 0 && badrdAt-- == 0)
    {
        if (pc(300))
        {
            memset(b, (int)(rd % 3 ? 0xff : 0), l);
            return false;
        }
        b[rn((uint32_t)l)] ^= (uint8_t)(1 << rn(8));
    }
    return true;
}
bool PProg(void *c, uint32_t o, const uint8_t *d, size_t l)
{
    (void)c;
    if (pend >= 0) finish();
    ops++;
    int s = (int)(o / SS);
    if (quiet)
    {
        V("WRITE in Mount");
        return false;
    }
    if (o + l > (uint32_t)n * SS || o % PU || l % PU || !l || s != (int)((o + l - 1) / SS))
    {
        V("BAD prog");
        return false;
    }
    curSec = s;
    if (o % SS == 0)
    {
        hdrProgs++;
        adv += 1 + d[7];
        T("  hdr s%d seq%u passed%u flags%u (head s%u)\n", s, (unsigned)SSF_GETU32LE(d + 16), d[7],
          d[5], vol.head);
    }
    for (size_t i = 0; i < l; i++)
        if (prg[o + i] == 1)
        {
            V("C08 reprogram s%d+%u", s, (unsigned)(o % SS));
            break;
        }
    if (cutNow())
    {
        partProg(o, d, l, true);
        idleCut();
        T("  CUT prog\n");
        longjmp(jb, 1);
    }
    int k = failKind(s, false);
    if (k)
    {
        fails++;
        T("  prog fail k%d s%d+%u\n", k, s, o % SS);
        if (k == 2 || k == 5)
            partProg(o, d, l, false);
        else if (k == 3)
            goto land;
        return k >= 4;
    }
land:
    for (size_t i = 0; i < l; i++)
    {
        mem[o + i] &= d[i];
        weak[o + i] &= d[i];
        prg[o + i] = 1;
    }
    return k != 3;
}
bool PErase(void *c, uint32_t o)
{
    (void)c;
    if (pend >= 0) finish();
    ops++;
    int s = (int)(o / SS);
    if (quiet)
    {
        V("WRITE in Mount");
        return false;
    }
    if (o % SS || s >= n)
    {
        V("BAD erase");
        return false;
    }
    int hh = fmtHead >= 0 ? fmtHead : vol.head;
    int d = ((s - hh) % n + n) % n;
    T("  erase s%d d%d\n", s, d);
    if (d == 0 && !dead) V("ERASED HEAD");
    if (d > 1 && fails && adv + d > reach) reach = adv + d;
    if (cutNow())
    {
        partErase(s);
        T("  CUT erase\n");
        longjmp(jb, 1);
    }
    int k = failKind(s, true);
    if (k)
    {
        fails++;
        T("  erase fail k%d s%d\n", k, s);
        if (k == 2 || k == 5)
            partErase(s);
        else if (k == 3)
            eraseEff(s, 0, SS);
        else
            for (uint32_t i = 0; i < SS; i++)
                if (prg[s * SS + i]) prg[s * SS + i] = 2;
        return k >= 4;
    }
    if (nonblk)
    {
        memcpy(oldS, mem + s * SS, SS);
        memcpy(oldW, weak + s * SS, SS);
        memcpy(oldG, wg + s * SS, SS);
        memcpy(oldU, unr + s * SS / PU, sizeof oldU);
        pend = s;
        pendB = 1 + rn(4);
    }
    eraseEff(s, 0, SS);
    return true;
}
bool PBusy(void *c)
{
    (void)c;
    if (pend >= 0 && pendB-- > 0) return true;
    pend = -1;
    return false;
}
/* model */
typedef struct
{
    uint16_t len;
    uint8_t st;
    uint8_t frag;
    int adv;
    int sec;
    uint64_t off;
    bool gone;
} Rec; /* st 0 unsure 1 acked 2 cleared by an acked Reset */
static Rec rec[MAXR];
static uint32_t nr;
static uint32_t maybeReset;
static uint32_t mr[64];
static int nmr;
static uint64_t ackCur[2], maxCur[2];
static bool curF[2], anyFrag;
static bool enc;
static uint8_t key[32], seedb[SSF_FSR_SEED_SIZE], salt[16];
static void fill(uint32_t id, uint8_t *b)
{
    uint32_t l = rec[id].len;
    SSF_PUTU32LE(b, id ^ 0x5a00a5u);
    uint32_t x = id * 2654435761u;
    for (uint32_t i = 4; i < l; i++)
    {
        x = x * 1103515245u + 12345u;
        b[i] = id % 7 == 0 ? 0xff : (id % 7 == 1 ? 0 : (uint8_t)(x >> 16));
    }
}
static int curId = -1;
static bool secWeak(int s)
{
    for (uint32_t i = 0; i < SS; i++)
        if (weak[s * SS + i]) return true;
    for (uint32_t u = 0; u < SS / PU; u++)
        if (unr[s * SS / PU + u] > rd) return true;
    return false;
}
static bool hdrWeak(int s);
static bool hdrWeak(int s)
{
    for (uint32_t i = 0; i < SSF_FSR_HEADER_SIZE; i++)
        if (weak[s * SS + i]) return true;
    for (uint32_t u = 0; u <= (SSF_FSR_HEADER_SIZE - 1) / PU; u++)
        if (unr[s * SS / PU + u] > rd) return true;
    return false;
}
static uint32_t reqd, reqSkip;
static SSFFSROutcome_t oc;
static uint32_t vis[MAXR], nv;
static uint64_t voff[MAXR];
static void readAll(SSFFSRFrom_t from, uint8_t c, uint32_t *v, uint32_t *cnt, uint64_t *of,
                    bool *lost, bool *bad)
{
    static uint8_t b[SSF_FSR_MAX_RECORD], e[SSF_FSR_MAX_RECORD];
    SSFFSRReader_t r;
    size_t l;
    int it = 0;
    uint64_t last;
    *cnt = 0;
    *lost = false;
    *bad = false;
    callrd = 0;
    SSFFSRReaderInit(&vol, &r, from, c);
    last = SSFFSRTell(&r);
    for (;;)
    {
        if (++it > 5000)
        {
            V("READER STUCK");
            return;
        }
        bool ok = SSFFSRReadRecord(&vol, &r, b, sizeof b, &l, &oc);
        if (ok != (oc == 0)) V("C01");
        uint64_t t = SSFFSRTell(&r);
        if (t < last) V("reader back");
        if (ok)
        {
            uint32_t id = l >= 4 ? SSF_GETU32LE(b) ^ 0x5a00a5u : ~0u;
            if (id >= nr || rec[id].len != l)
            {
                V("BYTES never appended len %zu", l);
                return;
            }
            fill(id, e);
            if (memcmp(b, e, l))
            {
                V("BYTES differ id %u", id);
                return;
            }
            v[*cnt] = id;
            if (of) of[*cnt] = t - SSF_FSR_ROUND_UP_PU(8u + l + (enc ? 24u : 4u));
            (*cnt)++;
            if (*cnt >= MAXR) return;
        }
        else if (oc == SSF_FSR_OUTCOME_END)
            return;
        else if (oc == SSF_FSR_OUTCOME_LOST)
            *lost = true;
        else if (oc != SSF_FSR_OUTCOME_DEVICE)
            *bad = true;
        last = t;
    }
}
static uint32_t v2[MAXR], n2;
static void verify(void)
{
    if (curId >= 0)
    {
        rec[curId].sec = curSec;
        curId = -1;
    }
    bool sv = on;
    on = false;
    bool lost, bad;
    readAll(SSF_FSR_FROM_OLDEST, 0, vis, &nv, voff, &lost, &bad);
    if (lost) V("LOST from oldest");
    T(" visible %u: %u..%u ackd newest", nv, nv ? vis[0] : 0, nv ? vis[nv - 1] : 0);
    uint32_t top = ~0u;
    for (uint32_t i = 0; i < nr; i++)
        if (rec[i].st == 1) top = i;
    T(" %d head s%u end %llu\n", (int)top, vol.head, (unsigned long long)vol.endOffset);
    for (uint32_t i = 0; i < nv; i++)
    {
        uint32_t id = vis[i];
        if (i && vis[i - 1] >= id) V("ORDER %u after %u", id, vis[i - 1]);
        if (rec[id].st == 2 && !anyFrag) V("RESET UNDONE id %u", id);
        if (rec[id].gone && !anyFrag) V("OLD RECORD BACK id %u", id);
        if (rec[id].st == 1 && rec[id].off != voff[i]) V("OFFSET of id %u changed", id);
        if (rec[id].st == 0)
        {
            rec[id].off = voff[i];
        }
    }
    for (uint32_t i = 0; i < nv; i++)
        for (uint32_t j = 0; j < nr; j++)
            if (j != vis[i] && rec[j].st == 1 && !rec[j].frag && rec[j].off == voff[i] && !anyFrag)
                V("OFFSET reused %u %u", j, vis[i]);
    uint32_t reachNow = adv > reach ? (uint32_t)adv : (uint32_t)reach;
    maybeReset = 0;
    for (int i = 0; i < nmr; i++)
        if ((nv == 0 || vis[0] >= mr[i]) && mr[i] > maybeReset) maybeReset = mr[i];
    bool cleared = maybeReset != 0;
    if (cleared)
    {
        for (uint32_t i = 0; i < maybeReset; i++)
            if (rec[i].st == 1)
            {
                rec[i].st = 0;
                rec[i].gone = true;
            }
        int q = 0;
        for (int i = 0; i < nmr; i++)
            if (mr[i] > maybeReset) mr[q++] = mr[i];
        nmr = q;
    }
    /* every acked, solid record recent enough must be there, unless in the oldest sector left */
    int oldSec = nv ? rec[vis[0]].sec : -1;
    uint32_t k = 0;
    bool anyseen = false;
    bool sameOld = true;
    for (uint32_t id = 0; id < nr; id++)
    {
        while (k < nv && vis[k] < id) k++;
        bool is = k < nv && vis[k] == id;
        if (is)
        {
            anyseen = true;
            if (rec[id].st == 1 && rec[id].sec != oldSec) sameOld = false;
        }
        if (rec[id].st != 1) continue;
        if (id == top)
        {
            if (rec[id].frag)
                reqSkip++;
            else
                reqd++;
        }
        if (!is && !(cleared && id < maybeReset))
        {
            bool req = !rec[id].frag && (reachNow - (uint32_t)rec[id].adv <= (uint32_t)(n - 2));
            if (req && (id == top || !anyFrag))
                V("LOST ACKED id %u (newest %u) sec %d adv %d now %u n %d", id, top, rec[id].sec,
                  rec[id].adv, reachNow, n);
            if (!(prof & (P_OUTPE | P_BADN)) && anyseen && !anyFrag &&
                !(sameOld && rec[id].sec == oldSec))
                V("HOLE id %u sec %d oldest sec %d", id, rec[id].sec, oldSec);
            rec[id].gone = true;
        }
        else if (!is)
            rec[id].gone = true;
    }
    for (int c = 0; c < 2; c++)
    {
        uint64_t cur = SSFFSRServiceTell(&vol, (uint8_t)c);
        if (cur > maxCur[c] && !anyFrag) V("CURSOR %d ahead", c);
        if (cur < ackCur[c] && !curF[c] && !anyFrag)
            V("CURSOR %d back %llu<%llu", c, (unsigned long long)cur,
              (unsigned long long)ackCur[c]);
        if (!(prof & P_WFLICK) && !(prof & P_WSTEP) && !(prof & P_UNR))
        {
            readAll(SSF_FSR_FROM_SERVICE, (uint8_t)c, v2, &n2, NULL, &lost, &bad);
            uint32_t f = 0;
            while (f < nv && voff[f] < cur) f++;
            if (n2 != nv - f || (n2 && memcmp(v2, vis + f, n2 * 4)))
                V("SERVICE reader differs %u %u", n2, nv - f);
            if (cur < vol.startOffset && !lost) V("no LOST");
        }
    }
    if (!(prof & (P_WFLICK | P_WSTEP | P_UNR)))
    {
        readAll(SSF_FSR_FROM_LAST, 0, v2, &n2, NULL, &lost, &bad);
        if (!(prof & (P_OUTPE | P_BADN)) && (nv && (n2 == 0 || v2[0] != vis[nv - 1])) && !bad &&
            !(prof & P_BADRD))
            V("LAST %d not %u", n2 ? (int)v2[0] : -1, vis[nv - 1]);
    }
    on = sv;
}
static bool setBadOk(void)
{
    int g = 0;
    for (int i = 0; i < n; i++)
        if (!bE[i] && !bP[i]) g++;
    return g >= 2;
}
static int badKind(bool er)
{
    if (prof & P_LANDBAD) return 1 + rn(5);
    static const int a[] = {1, 1, 2, 4, 5};
    (void)er;
    return a[rn(5)];
}
static void chgBad(void)
{
    int m = (prof & P_BADN) ? n - 2 : ((prof & P_BAD1) ? 1 : 0);
    if (!m) return;
    if (m > n - 2) m = n - 2;
    memset(bE, 0, sizeof bE);
    memset(bP, 0, sizeof bP);
    int q = (int)rn((uint32_t)m + 1);
    for (int i = 0; i < q; i++)
    {
        int s = (int)rn((uint32_t)n);
        int w = (int)rn(3);
        if (w != 1) bE[s] = badKind(true);
        if (w != 0) bP[s] = badKind(false);
    }
    (void)setBadOk();
    T("bad:");
    for (int i = 0; i < n; i++) T(" %d/%d", bE[i], bP[i]);
    T("\n");
}
static bool domount(bool faults)
{
    fmtHead = -1;
    bool ok;
    int tries = 0;
    for (;;)
    {
        callrd = 0;
        ep++;
        int j;
        bool so = on;
        memset(&vol, 0, sizeof vol);
        on = faults;
        quiet = true;
        for (size_t i = 0; i < sizeof seedb; i++) seedb[i] = (uint8_t)R32();
        if ((j = setjmp(jb)) != 0)
        {
            quiet = false;
            return false;
        }
        dead = true;
        ok = SSFFSRMount(&vol, NULL, (uint16_t)n, enc ? key : NULL, enc ? 32 : 0,
                         enc ? seedb : NULL, &oc);
        dead = false;
        quiet = false;
        on = so;
        T("MOUNT %d oc%d head s%u closed%d newer%d skip%d wc%u\n", ok, oc, vol.head,
          vol.isHeadClosed, vol.isNewerAfter, vol.isSkipNext, vol.windowCount);
        if (ok)
        {
            if (hdrWeak(vol.head))
            {
                anyFrag = true;
                for (uint32_t i = 0; i < nr; i++)
                    if (rec[i].st == 1) rec[i].frag = 1;
                T(" weak head header\n");
            }
            return true;
        }
        if (oc != SSF_FSR_OUTCOME_DEVICE || !faults)
        {
            if (oc == SSF_FSR_OUTCOME_NOT_FORMATTED && anyFrag)
            {
                strcpy(viol, "");
                dead = true;
                return false;
            }
            if (!viol[0]) V("MOUNT failed oc %d", oc);
            return false;
        }
        if (++tries > 300)
        {
            V("MOUNT DEVICE forever");
            return false;
        }
    }
}
static int lastCut;
static void arm(void)
{
    cutAt = -1;
    onceAt = -1;
    badrdAt = -1;
    outRDin = -1;
    outRD = 0;
    outPE = 0;
    if ((prof & P_CUT) && pc(700))
        cutAt = (long)rn((prof & P_FOCUS) ? (pc(700) ? 6 : 14) : (pc(600) ? 12 : 80));
    if ((prof & P_ONCE) && pc(600)) onceAt = (int)rn(pc(500) ? 6 : 30);
    if ((prof & P_BADRD) && pc(700)) badrdAt = (int)rn(pc(500) ? 60 : 600);
    if ((prof & P_OUTRD) && pc(600))
        outRDin = (int)rn(pc(500) ? 60 : ((prof & P_FOCUS) ? 200 : 800));
}
static int leftover(void)
{
    uint32_t hs = SSF_GETU32LE(&mem[vol.head * SS + 16]);
    for (int j = 0; j < n; j++)
        if (j != vol.head)
        {
            uint8_t b[24];
            for (int i = 0; i < 24; i++) b[i] = (uint8_t)(mem[j * SS + i] & ~weak[j * SS + i]);
            if (SSF_GETU32LE(b) == 0x52534653u && SSF_GETU32LE(b + 16) >= hs &&
                SSF_GETU32LE(b + 16) < hs + 20)
                return j;
        }
    return -1;
}
static void ackRec(uint32_t id)
{
    {
        int lo = leftover();
        if (lo >= 0 && !left) left = 1 + (bE[lo] != 0);
    }
    rec[id].st = 1;
    rec[id].adv = adv;
    rec[id].sec = vol.head;
    rec[id].off = vol.lastOffset;
    rec[id].frag = secWeak(vol.head);
    if (rec[id].frag) anyFrag = true;
}
static uint32_t lenMode;
static bool append1(uint32_t len)
{
    uint32_t id = nr;
    static uint8_t b[SSF_FSR_MAX_RECORD];
    if (nr >= MAXR - 2) return true;
    memset(&rec[id], 0, sizeof(Rec));
    rec[id].len = (uint16_t)len;
    rec[id].off = ~0ull;
    nr++;
    rec[id].sec = -1;
    fill(id, b);
    callrd = 0;
    if (vol.head < MAXN)
    {
    }
    curId = (int)id;
    bool ok = SSFFSRAppend(&vol, b, len, &oc);
    curId = -1;
    if (ok != (oc == 0)) V("C01");
    if (!ok && oc != SSF_FSR_OUTCOME_DEVICE) V("Append oc %d", oc);
    T(" append id%u len%u -> %d oc%d head s%u pos%u\n", id, len, ok, oc, vol.head, vol.headPos);
    if (ok)
    {
        ackRec(id);
        fails = 0;
    }
    else
        rec[id].sec = curSec;
    return ok;
}
static bool hdrWeak(int);
static uint32_t rlen(void)
{
    if ((prof & P_FOCUS) && on) return pc(500) ? SSF_FSR_MAX_RECORD : 4 + rn(14);
    uint32_t m = lenMode;
    if (m == 0) return 4 + rn(20);
    if (m == 1) return 60 + rn(41);
    if (m == 2) return 4 + rn(SSF_FSR_MAX_RECORD - 3);
    return SSF_FSR_MAX_RECORD;
}
static void call1(void)
{
    ep++;
    uint32_t r = rn(100);
    if ((prof & P_FOCUS) && pc(60)) r = 95 + rn(2);
    if (r < 70 || (r >= 95 && (prof & P_NORESET)))
    {
        append1(rlen());
    }
    else if (r < 82)
    {
        uint8_t c = (uint8_t)rn(2);
        SSFFSRReader_t rr;
        static uint8_t b[SSF_FSR_MAX_RECORD];
        size_t l;
        uint32_t k = 1 + rn(6);
        callrd = 0;
        SSFFSRReaderInit(&vol, &rr, SSF_FSR_FROM_SERVICE, c);
        while (k--)
        {
            if (!SSFFSRReadRecord(&vol, &rr, b, sizeof b, &l, &oc) && oc == SSF_FSR_OUTCOME_END)
                break;
        }
        uint64_t t = SSFFSRTell(&rr);
        if (t > maxCur[c]) maxCur[c] = t;
        bool ok = SSFFSRService(&vol, c, t, &oc);
        T(" service c%u %llu -> %d oc%d\n", c, (unsigned long long)t, ok, oc);
        if (ok && oc == 0)
        {
            if (t > ackCur[c]) ackCur[c] = t;
            curF[c] = secWeak(vol.head);
        }
    }
    else if (r < 95)
    {
        bool more;
        int k = (int)rn(4);
        if (pc(300) && k == 0) k = 10;
        while (k-- > 0 && SSFFSRTask(&vol, &more, &oc) && more);
    }
    else if (r == 96 && !(prof & P_NOFMT))
    {
        uint32_t b = nr;
        maybeReset = nr;
        if (nmr < 64) mr[nmr++] = nr;
        uint64_t e = vol.endOffset + 3 * SS;
        for (int c = 0; c < 2; c++)
            if (e > maxCur[c]) maxCur[c] = e;
        fmtHead = vol.head;
        SSFFSRUnmount(&vol);
        dead = true;
        callrd = 0;
        for (int i = 0; i < 16; i++) salt[i] = (uint8_t)R32();
        bool ok =
            SSFFSRFormat(NULL, (uint16_t)n, enc ? key : NULL, enc ? 32 : 0, enc ? salt : NULL, &oc);
        fmtHead = -1;
        T(" format -> %d oc%d\n", ok, oc);
        if (!ok && oc != SSF_FSR_OUTCOME_DEVICE) V("Format oc %d", oc);
        if (ok)
        {
            for (uint32_t i = 0; i < b; i++) rec[i].st = 2;
            maybeReset = 0;
            nmr = 0;
            fails = 0;
        }
        bool so = on;
        on = false;
        memset(&vol, 0, sizeof vol);
        if (prof & P_UNR && !ok)
        {
        }
        quiet = true;
        if (!SSFFSRMount(&vol, NULL, (uint16_t)n, enc ? key : NULL, enc ? 32 : 0,
                         enc ? seedb : NULL, &oc))
            V("Mount after Format oc %d", oc);
        quiet = false;
        dead = false;
        on = so;
        T("MOUNT after format head s%u closed%d\n", vol.head, vol.isHeadClosed);
        if (ok && !viol[0])
        {
            if (hdrWeak(vol.head) || vol.startOffset != vol.endOffset) T(" odd\n");
            if (vol.startOffset != vol.endOffset && !anyFrag) V("Format OK, log not empty");
            for (int c = 0; c < 2; c++)
            {
                ackCur[c] = SSFFSRServiceTell(&vol, (uint8_t)c);
                curF[c] = hdrWeak(vol.head);
            }
            if (curF[0]) anyFrag = true;
        }
    }
    else if (r < 97)
    {
        uint32_t b = nr;
        maybeReset = nr;
        if (nmr < 64) mr[nmr++] = nr;
        uint64_t e = vol.endOffset + SS;
        for (int c = 0; c < 2; c++)
            if (e > maxCur[c]) maxCur[c] = e;
        callrd = 0;
        bool ok = SSFFSRReset(&vol, &oc);
        T(" reset -> %d oc%d\n", ok, oc);
        if (ok)
        {
            for (uint32_t i = 0; i < b; i++) rec[i].st = 2;
            maybeReset = 0;
            nmr = 0;
            for (int c = 0; c < 2; c++) ackCur[c] = SSFFSRServiceTell(&vol, (uint8_t)c);
            curF[0] = curF[1] = secWeak(vol.head);
            if (curF[0]) anyFrag = true;
            fails = 0;
        }
    }
    else
        verify();
}
static uint64_t cnt[16];
static uint32_t openMax;
static int run(uint64_t sd, int fixn)
{
    seed = sd;
    S = sd * 0x9E3779B97F4A7C15ull + 77;
    for (int i = 0; i < 5; i++) R32();
    viol[0] = 0;
    static const int ns[] = {3, 3, 4, 4, 5, 5, 6, 8};
    n = fixn ? fixn : ns[rn(8)];
    memset(mem, 0xff, sizeof mem);
    memset(weak, 0, sizeof weak);
    memset(prg, 0, sizeof prg);
    memset(unr, 0, sizeof unr);
    memset(bE, 0, sizeof bE);
    memset(bP, 0, sizeof bP);
    rd = 0;
    ep = 0;
    left = 0;
    nmr = 0;
    ng = 0;
    pend = -1;
    nonblk = pc(600);
    adv = reach = fails = 0;
    nr = 0;
    maybeReset = 0;
    nmr = 0;
    anyFrag = false;
    curF[0] = curF[1] = false;
    memset(ackCur, 0, sizeof ackCur);
    memset(maxCur, 0, sizeof maxCur);
    lenMode = rn(4);
    cutAt = onceAt = badrdAt = outRDin = -1;
    outPE = outRD = 0;
    on = false;
    dead = true;
    enc = SSF_FSR_ENABLE_ENCRYPTION && pc(500);
    for (int i = 0; i < 32; i++) key[i] = (uint8_t)R32();
    for (int i = 0; i < 16; i++) salt[i] = (uint8_t)R32();
    T("n %d enc %d nonblk %d len %u\n", n, enc, nonblk, lenMode);
    if (setjmp(jb))
    {
        V("format");
        return 1;
    }
    if (!SSFFSRFormat(NULL, (uint16_t)n, enc ? key : NULL, enc ? 32 : 0, enc ? salt : NULL, &oc))
    {
        V("format");
        return 1;
    }
    pend = -1;
    if (!domount(false)) return 1;
    if (pc(700))
    {
        int f = (int)rn((uint32_t)n * 5u);
        if (setjmp(jb))
        {
            V("trap");
            return 1;
        }
        while (f--) append1(rlen());
    }
    int boots = 4 + (int)rn(12);
    if (prof & P_FOCUS)
    {
        boots = 3 + (int)rn(5);
        lenMode = 3;
        if (setjmp(jb))
        {
            V("trap");
            return 1;
        }
        int g = (int)rn((uint32_t)n + 3) * 3;
        while (g-- > 0 ||
               (vol.headPos + SSF_FSR_ROUND_UP_PU(8 + SSF_FSR_MAX_RECORD + (enc ? 24 : 4)) <= SS &&
                !vol.isHeadClosed))
            append1(SSF_FSR_MAX_RECORD);
    }
    for (int bt = 0; bt < boots && !viol[0]; bt++)
    {
        if (pc((prof & P_FOCUS) ? 600 : 300)) chgBad();
        volatile int calls = 1 + (int)rn((prof & P_FOCUS) ? 4 : (pc(500) ? 4 : 20));
        on = true;
        arm();
        int j = setjmp(jb);
        if (j == 2) break;
        if (j == 0)
        {
            while (calls-- > 0 && !viol[0])
            {
                if ((prof & P_OUTPE) && pc(100) && !outPE) outPE = 1 + (int)rn(pc(500) ? 6 : 20);
                if (pc(80)) arm();
                if ((prof & (P_BAD1 | P_BADN)) && pc(40)) chgBad();
                if (!(prof & P_FOCUS) && pc(50)) lenMode = rn(4);
                call1();
                cnt[0]++;
            }
            if (!viol[0] && pc(300) && !anyFrag)
            {
                int q = setjmp(jb);
                if (!q) verify();
            }
            if (pc(500))
            {
                cutAt = -1;
                if (prof & P_CUT) idleCut();
            }
            else if (!viol[0] && vol.magic == SSF_FSR_INIT_MAGIC && !setjmp(jb))
                SSFFSRUnmount(&vol);
        }
        on = false;
        cnt[1] += j == 1;
        if (viol[0]) break;
        cutAt = -1;
        if ((prof & P_CUT) == 0 && pend >= 0) pend = -1;
        {
            bool so;
            arm();
            cutAt = -1;
            onceAt = -1;
            so = domount((prof & (P_OUTRD | P_BADRD)) != 0);
            if (!so) return viol[0] != 0;
        }
        int q = setjmp(jb);
        if (q) break;
        fails = 0;
        verify();
    }
    if (viol[0]) return 1;
    /* liveness: transient faults over, bad sectors stay; each boot appends one, all must hold */
    on = false;
    cutAt = onceAt = badrdAt = outRDin = -1;
    outPE = outRD = 0;
    if (setjmp(jb)) return 1;
    {
        int nb = 0;
        for (int i = 0; i < n; i++) nb += (bE[i] || bP[i]);
        uint64_t h0 = 0;
        int B = 4 * n + 4;
        uint32_t L = 8;
        for (int bt = 0; bt < B && !viol[0]; bt++)
        {
            int t = 0;
            if (bt == 2) h0 = hdrProgs;
            fails = 0;
            while (!append1(L))
            {
                if (++t > n + 2 + ((prof & (P_BAD1 | P_BADN)) ? 60 : 0))
                {
                    V("DEVICE forever nb %d n %d", nb, n);
                    return 1;
                }
            }
            if (!nb && t && !((prof & (P_WFLICK | P_WSTEP | P_UNR)) && t < 2))
                V("DEVICE with no bad sector");
            if (pc(500))
            {
                bool m = true;
                while (m && SSFFSRTask(&vol, &m, &oc) && m);
            }
            SSFFSRUnmount(&vol);
            pend = -1;
            if (!domount(false)) return viol[0] != 0;
            if (setjmp(jb)) return 1;
            verify();
        }
        uint32_t op = (uint32_t)(hdrProgs - h0);
        uint32_t rs = SSF_FSR_ROUND_UP_PU(8 + L + (enc ? 24 : 4));
        uint32_t cap = (SS - SSF_FSR_RECORD_AREA) / rs;
        uint32_t lim = (uint32_t)B / cap + 2;
        if (!anyFrag || 1)
        {
            if (nb == 0 && op > lim + (prof & (P_WFLICK | P_UNR | P_WSTEP) ? 2 : 0))
                V("OPENS %u lim %u no bad", op, lim);
            else if (n >= 4 && nb == 1 && op > lim * 2 + 4)
                V("OPENS %u lim %u one bad", op, lim);
            if (op > openMax) openMax = op;
        }
    }
    return viol[0] != 0;
}
int main(int ac, char **av)
{
    prof = (int)strtol(av[1], 0, 0);
    uint64_t a = strtoull(av[2], 0, 0), c = strtoull(av[3], 0, 0);
    int fn = ac > 4 ? atoi(av[4]) : 0;
    trace = ac > 5;
    int bad = 0;
    for (uint64_t s = a; s < a + c; s++)
    {
        if (run(s, fn))
        {
            if (++bad <= (ac > 5 ? 1 : 4000))
                printf("seed %llu n%d: %s%s\n", (unsigned long long)s, n, viol,
                       left == 2 ? " [LEFT newer header, sector does not erase]"
                       : left    ? " [LEFT newer header]"
                                 : "");
        }
        cnt[2] += nr;
        cnt[3] += hdrProgs;
        hdrProgs = 0;
    }
    if (trace)
        for (int j = 0; j < n; j++)
        {
            printf("sector %d:", j);
            for (int i = 0; i < 44; i++) printf("%s%02x", i % 4 ? "" : " ", mem[j * SS + i]);
            printf(" weak:");
            for (int i = 0; i < 124; i++)
                if (weak[j * SS + i]) printf(" %d:%02x", i, weak[j * SS + i]);
            puts("");
        }
    printf("prof %#x n%d seeds %llu+%llu: %d violations; calls %llu cuts %llu recs %llu opens %llu "
           "openMax %u newestChecked %u skipped %u\n",
           prof, fn, (unsigned long long)a, (unsigned long long)c, bad, (unsigned long long)cnt[0],
           (unsigned long long)cnt[1], (unsigned long long)cnt[2], (unsigned long long)cnt[3],
           openMax, reqd, reqSkip);
    return bad != 0;
}
