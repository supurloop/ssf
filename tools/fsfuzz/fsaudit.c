/* --------------------------------------------------------------------------------------------- */
/* fsaudit: random histories of ssffs calls on a flash model and a file model of its own, written */
/* without fsfuzz.c in audit 12 (wip/fs_audit_12.txt), where it found N1-01 to N1-03. Reflowed,  */
/* else as it was, but for the limit in isLimit(). Built and run by tools/fsfuzz/run.sh.         */
/* Options: -S SEED -n COUNT -m MODE -o OPS -s SECTORS, -k keyed, -v every step. MODE is a sum:  */
/* 1 cuts, 2 a marginal bit, 4 failed programs and erases, 8 a bad unit, 16 a bad sector, 32 a   */
/* read outage, 64 a wrong read, 128 one decay event, 256 more cut erases that lift only marks,  */
/* 512 units a cut leaves unreadable.                                                            */
/* --------------------------------------------------------------------------------------------- */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <setjmp.h>
#include <unistd.h>
#include "ssffs.h"
#include "ssfcrc32.h"
#define SS   SSF_FS_SECTOR_SIZE
#define PU   SSF_FS_PROGRAM_UNIT
#define MAXN 8
#define MEM  (MAXN * SS)
enum
{
    M_CUT = 1,
    M_WEAK = 2,
    M_FAIL = 4,
    M_BADU = 8,
    M_BADS = 16,
    M_OUT = 32,
    M_FLIP = 64,
    M_DECAY = 128,
    M_LIFT = 256,
    M_UNR = 512
};
static int mode, verbose, keyed;
static unsigned long long seed0;
static uint64_t rs;
static uint32_t R(void)
{
    uint64_t z = (rs += 0x9e3779b97f4a7c15ull);
    z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ull;
    z = (z ^ (z >> 27)) * 0x94d049bb133111ebull;
    return (uint32_t)(z >> 32);
}
static uint32_t U(uint32_t n)
{
    return n ? R() % n : 0;
}
static uint8_t m[MEM];
static uint8_t unr[MEM / PU], prog[MEM / PU];
static int NS;
static int flying = -1, busyLeft;
static long cutAt = -1;
static jmp_buf jb;
static int inMount;
static long nProg, nErase, nBusyCall, opBudget;
static int tag_lift, tag_lvoid, tag_weak;
static struct
{
    uint32_t a;
    uint8_t mask;
    int hold;
    int val;
} wk;
static int wkOn;
static long outFrom = -1, outLen, rdN;
static int outAll;
static long flipAt = -1;
static int flipKind;
static int fltHit;
static int badU = -1, badS = -1, badKind;
static int failP, failE, decayed;
static int stepNo;
static int sawFail;
static char last[256];
#define V(...)                                                                                     \
    do                                                                                             \
    {                                                                                              \
        if (verbose)                                                                               \
        {                                                                                          \
            printf(__VA_ARGS__);                                                                   \
            printf("\n");                                                                          \
        }                                                                                          \
    } while (0)
static int failed, limited;
/* The limit of AR11 and C10: a failed write or remove made a Remove void records in place, or one */
/* left a copy that was voided, and an erase that failed or was cut then lifted that mark. That of */
/* AR14: a remove gives FULL while a unit that a cut left unreadable is a record's status unit     */
static int isLimit(const char *k)
{
    if ((mode & M_UNR) && !strcmp(k, "STUCKRM")) return 1;
    return (mode & M_FAIL) && tag_lvoid &&
           (!strcmp(k, "BACK") || !strcmp(k, "OLD") || !strcmp(k, "MOUNT"));
}
static void viol(const char *k, const char *fmt, ...)
{
    va_list a;
    if (!failed) limited = isLimit(k);
    __builtin_va_start(a, fmt);
    if (!failed)
    {
        printf("%s %s seed %llu mode %d ns %d step %d lift %d lvoid %d weak %d: ",
               limited ? "LIMIT" : "VIOL", k, seed0, mode, NS, stepNo, tag_lift, tag_lvoid, tag_weak);
        vprintf(fmt, a);
        printf(" [%s]\n", last);
    }
    __builtin_va_end(a);
    failed = 1;
}
static jmp_buf jfail;
static long nTomb;
void SSFPortAssert(const char *f, unsigned l)
{
    viol("ASSERT", "%s:%u", f, l);
    longjmp(jfail, 1);
}
static uint32_t bits(uint32_t x)
{
    return __builtin_popcount(x);
}
static void rng(uint32_t o, size_t l)
{
    if ((uint64_t)o + l > (uint64_t)NS * SS)
    {
        viol("RANGE", "%u+%zu", o, l);
        longjmp(jfail, 1);
    }
}
static void budget(void)
{
    if (--opBudget < 0)
    {
        viol("LOOP", "op budget");
        longjmp(jfail, 1);
    }
}
static void markTags(uint32_t s, const uint8_t *old)
{ /* what a torn erase of sector s lifted */
    const uint8_t *o = old, *n = m + s * SS;
    uint32_t H = SSF_FS_HEADER_SIZE, ho = 2 * SSF_FS_HEADER_PROG_SIZE;
    int hd = 0, c, j, was = 1, now = 0;
    for (c = 0; c < 2; c++)
        if (!memcmp(o + c * SSF_FS_HEADER_PROG_SIZE, n + c * SSF_FS_HEADER_PROG_SIZE, H) &&
            o[c * SSF_FS_HEADER_PROG_SIZE] == 0x53)
            hd = 1;
    for (c = 0; c < 2; c++)
    {
        int w = 0, x = 0;
        for (j = 0; j < (int)PU; j++)
        {
            if (o[ho + c * PU + j] != 0xff) w = 1;
            if (n[ho + c * PU + j] != 0xff) x = 1;
        }
        if (!w) was = 0;
        if (x) now = 1;
    }
    if (hd && was && !now)
    {
        tag_lift = 1;
        V("   (retirement marks lifted, header whole)");
    }
    for (uint32_t p = SSF_FS_HEADER_REGION; p + SSF_FS_SLOT_REGION <= SS; p += SSF_FS_SLOT_REGION)
    {
        int w = 0, x = 0;
        for (j = 0; j < (int)PU; j++)
        {
            w += bits(0xff & ~o[p + SSF_FS_SLOT_PROG_SIZE + j]);
            x += bits(0xff & ~n[p + SSF_FS_SLOT_PROG_SIZE + j]);
        }
        if (o[p] == 0x5a && !memcmp(o + p, n + p, SSF_FS_SLOT_SIZE) && w >= 2 && x < 2)
        {
            tag_lvoid = 1;
            V("   (void mark lifted slot @%u)", p);
        }
    }
}
static void afterErase(uint32_t s, int full)
{
    uint32_t u, j;
    for (u = s * SS / PU; u < (s + 1) * SS / PU; u++)
    {
        int e = 1;
        if (full) unr[u] = 0;
        for (j = 0; j < PU; j++)
            if (m[u * PU + j] != 0xff) e = 0;
        if (e && !unr[u]) prog[u] = 0;
    }
    if (full && wkOn && wk.a / SS == s) wkOn = 0;
}
static void eraseShape(uint32_t s, int shape)
{
    uint8_t *p = m + s * SS;
    static uint8_t old[SS];
    uint32_t i;
    memcpy(old, p, SS);
    if (wkOn && wk.a / SS == s) wkOn = 0;
    switch (shape)
    {
    case 0:
        break;
    case 1:
        memset(p, 0xff, SS);
        break;
    case 2:
        i = U(SS);
        memset(p, 0xff, i);
        break;
    case 3:
        i = U(SS);
        memset(p + i, 0xff, SS - i);
        break;
    case 4:
        for (i = 0; i < SS; i++) p[i] |= R() & R();
        break;
    case 5:
        for (i = 0; i < SS; i++) p[i] |= R();
        break;
    case 6:
        for (i = 0; i < SS; i++) p[i] |= (R() | R() | R() | R() | R());
        break;
    case 7:
    {
        int k = 1 + U(6);
        memset(p, 0xff, SS);
        while (k--)
        {
            i = U(SS);
            p[i] = old[i];
        }
        break;
    }
    case 8:
    {
        int k = 1 + U(8);
        while (k--)
        {
            i = U(SS / PU);
            memset(p + i * PU, 0xff, PU);
        }
        break;
    }
    case 9:
    { /* lifts whole units of header marks and status units, all else stays */
        uint32_t c;
        for (c = 0; c < 2; c++)
            if ((mode & M_LIFT) ? U(4) : U(2)) memset(p + SSF_FS_OBSOLETE_OFFSET(c), 0xff, PU);
        for (c = SSF_FS_HEADER_REGION; c + SSF_FS_SLOT_REGION <= SS; c += SSF_FS_SLOT_REGION)
            if (old[c] == 0x5a && U(4)) memset(p + c + SSF_FS_SLOT_PROG_SIZE, 0xff, PU);
        break;
    }
    }
    if (shape != 1 && (mode & M_UNR) && U(3) == 0)
    {
        int k = 1 + U(3);
        while (k--) unr[s * SS / PU + U(SS / PU)] = 1;
    }
    markTags(s, old);
    afterErase(s, shape == 1);
}
static void setWeak(uint32_t a, uint8_t mask)
{
    wk.a = a;
    wk.mask = mask;
    wk.hold = U(2);
    wk.val = U(2);
    wkOn = 1;
    tag_weak = 1;
    V("   weak bit at %u mask %02x hold %d", a, mask, wk.hold);
}
static void weakErase(uint32_t s)
{
    uint8_t *p = m + s * SS;
    uint32_t i, t;
    uint8_t old;
    for (t = 0; t < 200; t++)
    {
        i = U(2) ? U(SSF_FS_HEADER_REGION + 3 * SSF_FS_SLOT_REGION) : U(SS);
        if (p[i] != 0xff) break;
    }
    if (t == 200) return;
    old = (uint8_t)~p[i];
    old &= (uint8_t)-old;
    if (U(2) == 0)
    {
        memset(p, 0xff, SS); /* everything else erased but a random keep */
        if (U(2))
        {
            uint32_t k = i - i % PU;
            (void)k;
        }
        p[i] = (uint8_t)~old;
    }
    afterErase(s, 0);
    setWeak(i + s * SS, old);
    p[i] |= old;
}
static void progShape(uint32_t o, const uint8_t *d, size_t l, int shape)
{
    size_t i, k;
    switch (shape)
    {
    case 0:
        break;
    case 1:
        for (i = 0; i < l; i++) m[o + i] &= d[i];
        break;
    case 2:
        k = U(l + 1);
        for (i = 0; i < k; i++) m[o + i] &= d[i];
        break;
    case 3:
        for (i = 0; i < l; i++) m[o + i] &= d[i] | (uint8_t)R();
        break;
    case 4:
        for (i = 0; i < l; i++) m[o + i] &= d[i];
        for (k = 0; k < 1 + U(3); k++)
        {
            i = U(l);
            m[o + i] |= (uint8_t)(1u << U(8));
        }
        break;
    case 5:
        k = U(l + 1);
        for (i = k; i < l; i++) m[o + i] &= d[i];
        break;
    case 6:
        for (i = 0; i < l; i++) m[o + i] &= d[i];
        for (k = 0; k < 50; k++)
        {
            i = U(l);
            uint8_t z = (uint8_t)~d[i];
            if (z)
            {
                z &= (uint8_t)-z;
                setWeak(o + i, z);
                m[o + i] |= z;
                break;
            }
        }
        break;
    }
    if (shape != 1 && (mode & M_UNR) && U(4) == 0) unr[(o + U(l)) / PU] = 1;
    for (i = o / PU; i < (o + l) / PU; i++)
    {
        int e = 1;
        for (k = 0; k < PU; k++)
            if (m[i * PU + k] != 0xff) e = 0;
        prog[i] = !e;
        if (wkOn && wk.a / PU == i) prog[i] = 1;
        if (unr[i]) prog[i] = 1;
    }
}
static void powerCut(void)
{ /* erase in flight is torn */
    if (flying >= 0)
    {
        int s = flying;
        flying = -1;
        if ((mode & M_WEAK) && U(2))
            weakErase(s);
        else
            eraseShape(s, (mode & M_LIFT) && U(2) ? 9 : U(10));
        V("   cut erase of %d", s);
    }
}
static void freezeWeak(void)
{
    if (wkOn)
    {
        if (U(2))
            m[wk.a] &= (uint8_t)~wk.mask;
        else
            m[wk.a] |= wk.mask;
        wkOn = 0;
        V("   weak bit settles");
    }
}
static void settle(void)
{
    if (flying >= 0)
    {
        int s = flying;
        flying = -1;
        memset(m + s * SS, 0xff, SS);
        afterErase(s, 1);
    }
}
static int cutNow(void)
{
    if (cutAt > 0 && --cutAt == 0)
    {
        cutAt = -1;
        return 1;
    }
    return 0;
}
bool PRead(void *c, uint32_t o, uint8_t *b, size_t l)
{
    (void)c;
    rng(o, l);
    budget();
    settle();
    rdN++;
    if (outFrom >= 0 && rdN >= outFrom && rdN < outFrom + outLen)
    {
        fltHit = 1;
        memset(b, U(2) ? 0xff : 0, l);
        return false;
    }
    for (uint32_t u = o / PU; u <= (o + l - 1) / PU && l; u++)
        if (unr[u])
        {
            memset(b, (int)U(256), l);
            return false;
        }
    memcpy(b, m + o, l);
    if (wkOn && wk.a >= o && wk.a < o + l)
    {
        int v = wk.hold ? wk.val : (int)U(2);
        if (v)
            b[wk.a - o] &= (uint8_t)~wk.mask;
        else
            b[wk.a - o] |= wk.mask;
    }
    if (flipAt >= 0 && rdN == flipAt && l)
    {
        fltHit = 1;
        if (flipKind)
        {
            memset(b, (int)U(256), l);
            return false;
        }
        b[U(l)] ^= (uint8_t)(1u << U(8));
    }
    return true;
}
static int silent(void)
{
    return outAll && outFrom >= 0 && rdN >= outFrom && rdN < outFrom + outLen;
}
bool PProg(void *c, uint32_t o, const uint8_t *d, size_t l)
{
    (void)c;
    rng(o, l);
    budget();
    if (inMount) viol("MOUNTW", "program");
    settle();
    nProg++;
    if (o % PU || l % PU || !l) viol("ALIGN", "prog %u %zu", o, l);
    if (silent())
    {
        sawFail = 1;
        return false;
    }
    for (uint32_t u = o / PU; u < (o + l) / PU; u++)
        if (prog[u])
        {
            viol("C08", "unit %u twice (sector %u off %u)", u, u * PU / SS, u * PU % SS);
        }
    V("   prog s%u+%u len %zu", o / SS, o % SS, l);
    if (l == SSF_FS_SLOT_PROG_SIZE && d[0] == 0x5a && (d[1] & 1)) nTomb++;
    if (cutNow())
    {
        freezeWeak();
        int sh = (mode & M_WEAK) && U(3) ? 6 : U(6);
        progShape(o, d, l, sh);
        V("   CUT prog shape %d", sh);
        longjmp(jb, 1);
    }
    if (badU >= 0 && (uint32_t)badU >= o / PU && (uint32_t)badU < (o + l) / PU)
    {
        sawFail = 1;
        uint8_t sv[PU];
        memcpy(sv, m + badU * PU, PU);
        progShape(o, d, l, 1);
        memcpy(m + badU * PU, sv, PU);
        prog[badU] = 0;
        for (uint32_t k = 0; k < PU; k++)
            if (sv[k] != 0xff) prog[badU] = 1;
        V("   bad unit");
        return badKind == 0;
    }
    if (failP && U(failP) == 0)
    {
        sawFail = 1;
        int k = U(4);
        V("   FAIL prog kind %d", k);
        if (k == 0)
        {
            progShape(o, d, l, 0);
            return false;
        }
        if (k == 1)
        {
            progShape(o, d, l, 1);
            return false;
        }
        if (k == 2)
        {
            progShape(o, d, l, U(6));
            return false;
        }
        progShape(o, d, l, 0);
        return true;
    }
    progShape(o, d, l, 1);
    return true;
}
bool PErase(void *c, uint32_t o)
{
    (void)c;
    rng(o, SS);
    budget();
    if (inMount) viol("MOUNTW", "erase");
    settle();
    nErase++;
    if (o % SS) viol("ALIGN", "erase %u", o);
    if (silent())
    {
        sawFail = 1;
        return false;
    }
    int s = o / SS;
    V("   erase s%d", s);
    if (cutNow())
    {
        freezeWeak();
        flying = s;
        powerCut();
        V("   CUT erase");
        longjmp(jb, 1);
    }
    if (s == badS)
    {
        sawFail = 1;
        V("   bad sector");
        return badKind == 0;
    }
    if (failE && U(failE) == 0)
    {
        sawFail = 1;
        int k = U(4);
        V("   FAIL erase kind %d", k);
        if (k == 0) return false;
        if (k == 1)
        {
            eraseShape(s, 1);
            return false;
        }
        if (k == 2)
        {
            eraseShape(s, U(10));
            return false;
        }
        eraseShape(s, U(10));
        return true;
    }
    if (U(3) == 0)
    {
        memset(m + o, 0xff, SS);
        afterErase(s, 1);
        return true;
    }
    flying = s;
    busyLeft = U(6);
    return true;
}
bool PBusy(void *c)
{
    (void)c;
    budget();
    nBusyCall++;
    if (flying < 0) return false;
    if (busyLeft-- > 0) return true;
    settle();
    return false;
}
/* ---- model ---- */
#define NN (SSF_FS_MAX_FILES + 3 > 12 ? 12 : SSF_FS_MAX_FILES + 3)
#define NV 600
static struct
{
    int name;
    uint32_t len, seed;
} ver[NV];
static int nv;
static struct
{
    int set[NV + 1];
    int n;
    int everRemoved;
} f[16];
static uint8_t ex[SSF_FS_MAX_FILE_SIZE + 1], rb[SSF_FS_MAX_FILE_SIZE + 64];
static void content(int id)
{
    for (uint32_t i = 0; i < ver[id].len; i++)
    {
        uint32_t z = (ver[id].seed + i) * 2654435761u;
        ex[i] = (uint8_t)(z >> 23);
        if ((ver[id].seed & 7) == 0) ex[i] = 0xff;
    }
}
static const char *nm(int i)
{
    static char b[4][12];
    static int k;
    k = (k + 1) & 3;
    snprintf(b[k], 12, "%c%d", "qbxamzcd"[i & 7], i);
    return b[k];
}
static int has(int n, int id)
{
    for (int i = 0; i < f[n].n; i++)
        if (f[n].set[i] == id) return 1;
    return 0;
}
static void add(int n, int id)
{
    if (!has(n, id)) f[n].set[f[n].n++] = id;
}
static void only(int n, int id)
{
    f[n].n = 1;
    f[n].set[0] = id;
}
static SSFFSVol_t vol;
static uint8_t key[32], salt[16];
static const char *on(int o)
{
    static const char *t[] = {"OK",      "UNCH", "OLDER",  "NOTF", "FULL", "TOOMANY", "SMALL",
                              "CORRUPT", "AUTH", "DEVICE", "NFMT", "MISM", "KEY",     "TOOL"};
    return o >= 0 && o < 14 ? t[o] : "?";
}
static bool mnt(SSFFSOutcome_t *o)
{
    memset(&vol, 0, sizeof vol);
    inMount = 1;
    bool r = SSFFSMount(&vol, NULL, NS, keyed ? key : NULL, keyed ? 32 : 0, o);
    inMount = 0;
    if (!r)
    {
        for (size_t i = 0; i < sizeof vol; i++)
            if (((uint8_t *)&vol)[i])
            {
                viol("DIRTY", "failed mount");
                break;
            }
    }
    return r;
}
static int decName = -1;
static int voidRm[16];
static int failSince;
static int allowAnyOld;
/* returns id read (0 absent), -1 unreadable, -2 unknown bytes */
static int rd(int n, SSFFSOutcome_t *o)
{
    size_t l = 0;
    bool r = SSFFSReadFile(&vol, nm(n), rb, sizeof rb, &l, o);
    if (!r)
    {
        if (*o == SSF_FS_OUTCOME_NOT_FOUND) return 0;
        return -1;
    }
    for (int i = 0; i < f[n].n; i++)
    {
        int id = f[n].set[i];
        if (id && ver[id].len == l)
        {
            content(id);
            if (!memcmp(ex, rb, l)) return id;
        }
    }
    for (int id = nv; id > 0; id--)
        if (ver[id].name == n && ver[id].len == l)
        {
            content(id);
            if (!memcmp(ex, rb, l)) return id;
        }
    return -2;
}
static void checkAll(const char *w)
{
    SSFFSOutcome_t o, o2;
    int cnt = 0;
    for (int n = 0; n < (int)NN && !failed; n++)
    {
        int id = rd(n, &o);
        int ok = (id >= 0) && has(n, id);
        if (id > 0) cnt++;
        if (!ok && (mode & M_WEAK) && f[n].n > 1 && id != -2) ok = 1;
        if (!ok && (mode & M_DECAY) && decayed)
        {
            if (id == -2) viol("GARBAGE", "%s after %s", nm(n), w);
            if (f[n].n == 1 && f[n].set[0] == 0)
            {
                viol("DBACK", "%s = v%d back after %s", nm(n), id, w);
                return;
            }
            if (decName >= 0 && decName != n)
            {
                viol("DTWO", "%s and %s hurt by one decay (%d %s) after %s", nm(decName), nm(n), id,
                     on(o), w);
                return;
            }
            decName = n;
            ok = 1;
        }
        if (!ok && id > 0 && voidRm[n] && tag_lvoid)
        {
            V("   accepted: %s back, removed by void", nm(n));
            ok = 1;
            only(n, id);
            voidRm[n] = 0;
            cnt += 0;
        }
        if (!ok)
        {
            viol(id > 0 ? (f[n].n == 1 && f[n].set[0] == 0 ? "BACK" : "OLD")
                        : (id == 0 ? "LOST" : "READ"),
                 "%s reads v%d %s want v%d.. (%d) after %s", nm(n), id, on(o), f[n].set[f[n].n - 1],
                 f[n].n, w);
            return;
        }
        if (!(mode & M_WEAK) && n != decName && id >= 0 && !(mode & (M_OUT | M_FLIP))) only(n, id);
        size_t l;
        bool s = SSFFSSize(&vol, nm(n), &l, &o2);
        if (s != (id > 0) && id != -1) viol("SIZE", "%s", nm(n));
        if (s && id > 0 && l != ver[id].len) viol("SIZE", "%s len", nm(n));
        if (mode == 0 && id > 0 && o != SSF_FS_OUTCOME_OK) viol("OLDER", "%s", nm(n));
    }
    if (failed) return;
    SSFFSStat_t st;
    SSFFSStat(&vol, &st);
    char b[16] = "", pv[16] = "";
    size_t l;
    int c = 0;
    while (SSFFSListNext(&vol, b, sizeof b, &l, &o))
    {
        if (strcmp(b, pv) <= 0) viol("LIST", "order");
        strcpy(pv, b);
        if (++c > 40) break;
    }
    if (c != st.fileCount) viol("LIST", "count %d %d", c, st.fileCount);
    if (c != cnt && !(mode & (M_DECAY | M_WEAK))) viol("LIST", "read %d list %d", cnt, c);
    if ((int)st.excludedSectors > NS) viol("STAT", "x");
}
static void clearFaults(void)
{
    outFrom = -1;
    flipAt = -1;
    outAll = 0;
    fltHit = 0;
    rdN = 0;
}
static void armRead(void)
{
    rdN = 0;
    fltHit = 0;
    if ((mode & M_OUT) && U(6) == 0)
    {
        outFrom = 1 + U(U(2) ? 30 : 400);
        outLen = 1 + (U(3) ? U(12) : U(600));
        outAll = U(2);
    }
    if ((mode & M_FLIP) && U(3) == 0)
    {
        flipAt = 1 + U(U(2) ? 40 : 500);
        flipKind = U(2);
    }
}
static void doDecay(void)
{
    uint32_t a;
    int t;
    for (t = 0; t < 300; t++)
    {
        a = U(NS * SS);
        if (m[a] != 0xff || U(20) == 0) break;
    }
    decayed = 1;
    if (U(2))
    {
        unr[a / PU] = 1;
    }
    else
        m[a] ^= (uint8_t)(1u << U(8));
    V("DECAY s%u+%u %s", a / SS, a % SS, unr[a / PU] ? "unreadable" : "flip");
}
static uint32_t live(void)
{
    uint32_t t = 0;
    for (int n = 0; n < (int)NN; n++)
    {
        uint32_t b = 0;
        for (int i = 0; i < f[n].n; i++)
            if (f[n].set[i])
            {
                uint32_t x = ver[f[n].set[i]].len + 16 + PU + SSF_FS_SLOT_REGION;
                if (x > b) b = x;
            }
        t += b;
    }
    return t;
}
static void dump(void)
{
    for (int i = 0; i < NS; i++)
    {
        printf("  [st %d mk %x]", vol.sector[i].state, vol.sector[i].marks);
        uint8_t *p = m + i * SS;
        uint32_t ho = 2 * SSF_FS_HEADER_PROG_SIZE;
        printf("  s%d hdr %02x %02x marks %02x %02x\n", i, p[0], p[SSF_FS_HEADER_PROG_SIZE], p[ho],
               p[ho + PU]);
        for (uint32_t a = SSF_FS_HEADER_REGION; a + SSF_FS_SLOT_REGION <= SS;
             a += SSF_FS_SLOT_REGION)
        {
            uint8_t *q = p + a;
            if (q[0] == 0xff) break;
            uint8_t t[SSF_FS_SLOT_SIZE];
            memcpy(t, q, sizeof t);
            uint32_t cr = SSFCRC32(t, SSF_FS_SLOT_SIZE - 4, SSF_CRC32_INITIAL),
                     st = t[55] | t[56] << 8 | t[57] << 16 | (uint32_t)t[58] << 24;
            uint32_t off = q[12] | q[13] << 8, ln = q[14] | q[15] << 8;
            uint32_t ec = q[16] | q[17] << 8 | q[18] << 16 | (uint32_t)q[19] << 24;
            int dg = (off + ln <= SS) && SSFCRC32(p + off, ln, SSF_CRC32_INITIAL) == ec;
            printf("    @%u %s gen%d seq %llu ext %d/%d %.15s off %u len %u slot %s status %02x "
                   "data %s%s\n",
                   a, (q[1] & 1) ? "TOMB" : "file", (q[1] >> 1) & 3,
                   (unsigned long long)q[4] | (unsigned long long)q[5] << 8, q[2], q[3],
                   (char *)q + 24, off, ln, cr == st ? "good" : "BAD", q[SSF_FS_SLOT_PROG_SIZE],
                   dg ? "good" : "BAD", unr[(i * SS + a) / PU] ? " unr" : "");
        }
    }
}
static bool remount(void)
{
    failSince = 0;
    SSFFSOutcome_t o;
    int t;
    for (t = 0; t < 4; t++)
    {
        if (mode & M_OUT && t == 0) armRead();
        bool r = mnt(&o);
        int h = fltHit;
        clearFaults();
        if (r) return true;
        if (o == SSF_FS_OUTCOME_DEVICE && (h || (mode & M_WEAK))) continue;
        break;
    }
    if (verbose) dump();
    viol("MOUNT", "%s", on(o));
    return false;
}
static unsigned long stN[16];
static unsigned long nH, nCut, nEnd, nStuck, nLimit;
static void history(int ops)
{
    SSFFSOutcome_t o;
    int n;
    rs = seed0 * 0x1234567ull + 77;
    memset(m, 0xff, sizeof m);
    memset(unr, 0, sizeof unr);
    memset(prog, 0, sizeof prog);
    memset(f, 0, sizeof f);
    memset(voidRm, 0, sizeof voidRm);
    failSince = 0;
    nv = 0;
    failed = limited = 0;
    flying = -1;
    cutAt = -1;
    wkOn = 0;
    badU = badS = -1;
    failP = failE = 0;
    decayed = 0;
    decName = -1;
    tag_lift = tag_lvoid = tag_weak = 0;
    clearFaults();
    stepNo = 0;
    strcpy(last, "start");
    opBudget = 20000000;
    for (n = 0; n < 16; n++)
    {
        f[n].n = 1;
        f[n].set[0] = 0;
    }
    static int fixedNS;
    (void)fixedNS;
    extern int optNS;
    NS = optNS ? optNS : 2 + (int)U(5);
    if (setjmp(jfail)) return;
    for (n = 0; n < 32; n++) key[n] = (uint8_t)R();
    for (n = 0; n < 16; n++) salt[n] = (uint8_t)R();
    if (!SSFFSFormat(NULL, NS, keyed ? key : NULL, keyed ? 32 : 0, keyed ? salt : NULL, &o))
    {
        viol("FORMAT", "%s", on(o));
        return;
    }
    if (!mnt(&o))
    {
        viol("MOUNT", "first %s", on(o));
        return;
    }
    uint32_t cap = (uint32_t)(NS - 1) * (SS - SSF_FS_HEADER_REGION) * (20 + U(50)) / 100;
    int small = U(3);
    int rmP = 10 + U(30);
    int decAt = (mode & M_DECAY) ? (int)U(ops) : -1;
    int cutP = (mode & M_CUT) ? 6 + U(20) : 0;
    int nnames = 1 + U(NN);
    int badAt = U(ops / 2 + 1);
    if (mode & M_FAIL)
    {
        failP = 8 + U(60);
        failE = 4 + U(30);
    }
    volatile int step, pend = -1, pid = 0;
    volatile int isCut = 0;
    for (step = 0; step < ops && !failed; step++)
    {
        stepNo = step;
        opBudget = 20000000;
        if (step == badAt)
        {
            if ((mode & M_BADU) && U(2))
            {
                badU = U(3)
                           ? (int)((U(NS) * SS + U(SSF_FS_HEADER_REGION + 4 * SSF_FS_SLOT_REGION)) /
                                   PU)
                           : (int)U(NS * SS / PU);
                badKind = U(2);
                V("BAD unit %d", badU);
            }
            if ((mode & M_BADS) && U(2))
            {
                badS = U(NS);
                badKind = U(2);
                V("BAD sector %d", badS);
            }
        }
        if (step == decAt)
        {
            V("--- decay");
            settle();
            doDecay();
            SSFFSUnmount(&vol);
            if (!remount()) return;
            checkAll("decay mount");
            if (failed) return;
        }
        pend = -1;
        isCut = 0;
        if (cutP && U(100) < (uint32_t)cutP) cutAt = 1 + U(U(2) ? 4 : 14);
        if (setjmp(jb))
        {
            isCut = 1;
            nCut++;
            clearFaults();
            cutAt = -1;
            powerCut();
            if (wkOn) wk.val = U(2);
            if (pend >= 0) add(pend, pid);
            V("%d: %s -- CUT", step, last);
            if (!remount()) return;
            checkAll("cut");
            continue;
        }
        uint32_t w = U(100);
        failSince |= sawFail;
        sawFail = 0;
        if (w < 50)
        {
            n = U(nnames);
            uint32_t len;
            if (small == 0)
                len = U(60);
            else
                len = U(4) ? U(200) : U(SSF_FS_MAX_FILE_SIZE + 1);
            if (U(12) == 0 && f[n].n == 1 && f[n].set[0])
            {
                pid = f[n].set[0];
            }
            else
            {
                if (live() + len > cap) len = U(30);
                if (nv + 1 >= NV) break;
                nv++;
                ver[nv].name = n;
                ver[nv].len = len;
                ver[nv].seed = R();
                pid = nv;
                {
                    static uint8_t t[SSF_FS_MAX_FILE_SIZE + 1];
                    content(nv);
                    memcpy(t, ex, len);
                    for (int i = 1; i < nv; i++)
                        if (ver[i].name == n && ver[i].len == len)
                        {
                            content(i);
                            if (!memcmp(t, ex, len))
                            {
                                pid = i;
                                nv--;
                                break;
                            }
                        }
                }
            }
            content(pid);
            pend = n;
            snprintf(last, sizeof last, "write %s v%d len %u", nm(n), pid, ver[pid].len);
            V("%d: %s", step, last);
            SSFFSStat_t st;
            SSFFSStat(&vol, &st);
            int ex0 = has(n, 0) && f[n].n == 1;
            long p0 = nProg, e0 = nErase;
            int cutArmed = cutAt > 0;
            (void)cutArmed;
            armRead();
            bool r = SSFFSWriteFile(&vol, nm(n), ex, ver[pid].len, &o);
            int h = fltHit;
            clearFaults();
            V("     -> %d %s", r, on(o));
            if (r != (o == 0 || o == 1) || (!r && o != 4 && o != 5 && o != 9))
                viol("OUTC", "write %d %s", r, on(o));
            if (r && o == 1)
            {
                if (!has(n, pid)) viol("UNCH", "not stored");
                if (!(mode & M_WEAK)) only(n, pid);
                if (mode == 0 && (nProg != p0 || nErase != e0)) viol("UNCHW", "flash activity");
            }
            else if (r)
            {
                only(n, pid);
                voidRm[n] = 0;
            }
            else
            {
                if (o == 9 && (h || wkOn)) add(n, pid);
                failSince |= sawFail;
                if (o == 9 && !h && !failSince && !(mode & (M_WEAK | M_DECAY | M_UNR | M_CUT)))
                    viol("DEVICE", "write without a fault");
                if (o == 4 && mode == 0 && !ex0 && ver[pid].len <= st.maxWriteBytes && rmP == 0)
                    viol("FULLMW", "len %u max %zu", ver[pid].len, st.maxWriteBytes);
            }
            if (o < 14) stN[o]++;
        }
        else if (w < 50 + (uint32_t)rmP * 50 / 100)
        {
            n = U(nnames);
            pend = n;
            pid = 0;
            nTomb = 0;
            snprintf(last, sizeof last, "remove %s", nm(n));
            V("%d: %s", step, last);
            armRead();
            bool r = SSFFSRemove(&vol, nm(n), &o);
            int h = fltHit;
            clearFaults();
            V("     -> %d %s", r, on(o));
            if (r != (o == 0 || o == 3) || (!r && o != 4 && o != 9))
                viol("OUTC", "remove %d %s", r, on(o));
            if (r && o == 0)
            {
                only(n, 0);
                voidRm[n] = (nTomb == 0);
            }
            else if (r)
            {
                if (!has(n, 0) && !(mode & M_WEAK && f[n].n > 1) && n != decName)
                    viol("RMNF", "%s removed says not found", nm(n));
                if (mode & M_WEAK)
                    add(n, 0);
                else
                    only(n, 0);
                if (n == decName) only(n, 0), decName = -2;
            }
            else if (o == 9 && (h || wkOn))
                add(n, 0);
            if (!r && o == 4 && mode == 0) viol("RMFULL", "%s", nm(n));
        }
        else if (w < 85)
        {
            int k = U(3) ? 1 : 12;
            snprintf(last, sizeof last, "reclaim x%d", k);
            V("%d: %s", step, last);
            bool more = true;
            while (k-- && more)
            {
                armRead();
                bool r = SSFFSReclaim(&vol, &more, &o);
                clearFaults();
                V("     -> %d %s more %d", r, on(o), more);
                if (r != (o == 0 || o == 1) || (!r && o != 9))
                    viol("OUTC", "reclaim %d %s", r, on(o));
                if (!r && more) viol("MORE", "more on false");
                if (!r && mode == 0) viol("DEVICE", "reclaim");
            }
        }
        else if (w < 95)
        {
            snprintf(last, sizeof last, "remount");
            V("%d: %s", step, last);
            cutAt = -1;
            if (cutP && U(2))
            {
                freezeWeak();
                powerCut();
            }
            else
                settle();
            if (wkOn) wk.val = U(2);
            if (U(2)) SSFFSUnmount(&vol);
            if (!remount()) return;
            checkAll("mount");
            continue;
        }
        else if (w < 97 && (mode & (M_CUT | M_FAIL)) == 0 && mode == 0)
        { /* nothing */
        }
        else
        {
            snprintf(last, sizeof last, "read");
        }
        if (isCut) continue;
        cutAt = -1;
        if (U(2)) checkAll("call");
    }
    cutAt = -1;
    if (failed) return;
    if (setjmp(jb))
    {
        viol("JMP", "?");
        return;
    }
    /* the end: no more faults but what is bad for good; the volume must work */
    settle();
    freezeWeak();
    failP = failE = 0;
    stepNo = 9999;
    V("END");
    strcpy(last, "end");
    int md = mode;
    mode &= ~(M_OUT | M_FLIP | M_CUT | M_FAIL);
    SSFFSUnmount(&vol);
    if (!remount())
    {
        mode = md;
        return;
    }
    mode = md | 0;
    checkAll("end mount");
    if (failed) return;
    bool more = true;
    int k;
    for (k = 0; k < 300 && more; k++)
    {
        if (!SSFFSReclaim(&vol, &more, &o) && badU < 0 && badS < 0 &&
            !(mode & (M_WEAK | M_DECAY | M_UNR)))
        {
            static int c;
            (void)c;
            viol("ENDREC", "%s", on(o));
            return;
        }
    }
    if (more && k >= 300)
    {
        viol("ENDLESS", "reclaim");
        return;
    }
    checkAll("end reclaim");
    if (failed) return;
    /* every file goes, one stays */
    int bad = 0;
    for (n = 0; n < (int)NN; n++)
    {
        bool r = false;
        for (k = 0; k < 3 && !r; k++)
        {
            r = SSFFSRemove(&vol, nm(n), &o);
            if (!r)
            {
                for (int q = 0; q < 30; q++)
                {
                    SSFFSReclaim(&vol, &more, NULL);
                    if (!more) break;
                }
                SSFFSUnmount(&vol);
                if (!remount()) return;
            }
        }
        if (r)
        {
            only(n, 0);
            if (decName == n) decName = -2;
        }
        else
        {
            bad++;
            V("end remove %s %s", nm(n), on(o));
        }
    }
    if (bad)
    {
        nStuck++;
        if ((badU < 0 && badS < 0) && NS >= 3)
            viol("STUCKRM", "%d files not removed: %s", bad, on(o));
    }
    for (k = 0; k < 30 && !failed; k++)
    {
        n = k % 2;
        if (nv + 1 >= NV) nv = NV - 2;
        nv++;
        ver[nv].name = n;
        ver[nv].len = 10;
        ver[nv].seed = R();
        content(nv);
        bool r = false;
        int t;
        if (!r && n == 1 && SSF_FS_MAX_FILES < 2) continue;
        for (t = 0; t < 4 && !r; t++)
        {
            r = SSFFSWriteFile(&vol, nm(n), ex, 10, &o);
            if (!r)
            {
                for (int q = 0; q < 60; q++)
                {
                    SSFFSReclaim(&vol, &more, NULL);
                    if (!more) break;
                }
                if (t == 2)
                {
                    SSFFSUnmount(&vol);
                    if (!remount()) return;
                }
            }
        }
        if (!r)
        {
            nStuck++;
            if ((badU < 0 && badS < 0) && NS >= 3) viol("STUCK", "write %d: %s", k, on(o));
            V("STUCK %s", on(o));
            break;
        }
        only(n, nv);
        if (!has(n, nv)) break;
    }
    if (!failed) checkAll("end writes");
    if (!failed)
    {
        SSFFSUnmount(&vol);
        if (remount()) checkAll("last mount");
    }
    nEnd++;
}
int optNS;
int main(int c, char **v)
{
    int o;
    unsigned long long s = 1, n = 1000;
    int ops = 80;
    while ((o = getopt(c, v, "S:n:m:o:s:kv")) != -1)
    {
        if (o == 'S') s = strtoull(optarg, 0, 0);
        if (o == 'n') n = strtoull(optarg, 0, 0);
        if (o == 'm') mode = atoi(optarg);
        if (o == 'o') ops = atoi(optarg);
        if (o == 's') optNS = atoi(optarg);
        if (o == 'k') keyed = 1;
        if (o == 'v') verbose = 1;
    }
    unsigned long bad = 0;
    int md = mode;
    setvbuf(stdout, NULL, _IOLBF, 0);
    for (seed0 = s; seed0 < s + n; seed0++)
    {
        mode = md;
        history(ops);
        nH++;
        if (failed && limited)
            nLimit++;
        else if (failed)
            bad++;
    }
    printf("DONE mode %d: %lu histories, %lu viol, %lu at the limit, %lu cuts, %lu ended, %lu stuck; writes ok %lu "
           "unch %lu full %lu many %lu dev %lu\n",
           md, nH, bad, nLimit, nCut, nEnd, nStuck, stN[0], stN[1], stN[4], stN[5], stN[9]);
    return bad != 0;
}
