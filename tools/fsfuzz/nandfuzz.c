/* --------------------------------------------------------------------------------------------- */
/* nandfuzz: random histories of ssfnand calls on a device model of its own, each result checked */
/* against a model of what each virtual sector may hold. Built and run by tools/fsfuzz/run.sh,   */
/* which lists the modes and the known limits. ssfnand is unmodified; nandport.h joins it to the */
/* device below, which is not ssfnandsim: a page that a cut hit is read differently from one     */
/* power cycle, or one read, to the next, and the device traps every use a NAND part forbids.    */
/* --------------------------------------------------------------------------------------------- */
#include <stdio.h>
#include <stdlib.h>
#include <stdarg.h>
#include <string.h>
#include <setjmp.h>
#include "ssfport.h"
#include "ssfnand.h"

/* Mode bits, added up */
#define M_CUT      1     /* power cuts */
#define M_FAIL     2     /* program and erase failures of five kinds */
#define M_OUTAGE   4     /* reads that return false, 1 to 5 in a row */
#define M_ECC      8     /* corrected bits, and single reads that do not correct */
#define M_HIDE     16    /* a cut page reads erased at some power cycles */
#define M_FADE     32    /* a cut page that reads good stops reading within a mount */
#define M_DECAY    64    /* pages that no longer correct */
#define M_SEQEND   128   /* the page sequence near its end */
#define M_GENEND   256   /* the sector generations near their end, as only crafted flash has them */
#define M_REDRAW   512   /* a cut page may change at any read */
#define M_BAD      1024  /* a factory bad block and a worn one */
#define M_TIGHT    2048  /* as few blocks as Format accepts, or a few more */

#define PAGE   SSF_NAND_MAX_PAGE_SIZE
#define SPARE  SSF_NAND_MAX_SPARE_SIZE
#define MAXB   SSF_NAND_MAX_BLOCKS
#define MAXP   SSF_NAND_MAX_PAGES_PER_BLOCK
#define MAXS   SSF_NAND_MAX_SECTORS
#define PAYL   (PAGE - 48u)          /* A page's payload: the page less its two header copies */
#define SECMAX ((MAXP - 2u) * PAGE)  /* No sector of a history is larger */
#define MAXC   32                    /* Images a sector may hold at most */
#define ECCB   4                     /* Bits a codeword corrects */

/* What the device holds in a page, and how a page that a cut hit reads for now */
enum { ST_ERASED, ST_GOOD, ST_CUT };
enum { LK_CLEAN, LK_BLANKC, LK_UNC, LK_GOOD, LK_GOODC, LK_PART };

typedef struct
{
    uint8_t d[PAGE];
    uint8_t st;
    uint8_t look;
    uint8_t nerr;                    /* Corrected bits a read reports */
    uint8_t unc;                     /* Does not correct */
    uint8_t hidden;                  /* Times it was drawn erased: at most 2 */
    uint8_t missed;                  /* Mounts that left a commit since it read erased */
    uint32_t seed;                   /* Of the bytes it reads when it does not correct */
} Pg_t;

/* ------------------------------------------------------------------------------------------ */
/* Globals                                                                                     */
static Pg_t pg[MAXB][MAXP];
static int hi[MAXB];                 /* Highest programmed page, -1 none */
static uint8_t weak[MAXB];           /* Its erase was cut or failed: no program before another */
static uint8_t fbad[MAXB], worn[MAXB];
static int B, P, CW, isBits;
static long opCount, readCount, cutAt, failAt, outAt, eccAt;
static int failKind, failBudget, outLen;
static unsigned long outHits;
static jmp_buf cutJmp;
static int inCall;
static int isCommitted;              /* This mount has programmed a commit */

static SSFNAND_t nand;
static SSFNANDGeometry_t geo;
static SSFNANDPartConfig_t parts[2];
static int nparts, NS;
static uint32_t ssize[MAXS];
static int spart[MAXS], sidx[MAXS];
static uint8_t view[MAXS][SECMAX];   /* What the sector read at the mount, with the writes since */
static uint8_t viewKnown[MAXS];
static uint8_t cand[MAXS][MAXC][SECMAX]; /* Every image the next mount may show */
static uint8_t candNew[MAXS][MAXC];  /* Added since the mount: an acknowledged write keeps it */
static int ncand[MAXS];
static uint8_t ambOld[MAXS];         /* More than one image at the mount */
static uint8_t failOK[MAXS];         /* A read may fail until a write is acknowledged */
static uint8_t mayFail[MAXS];        /* Decayed: reads and writes may fail until erased */
static uint8_t limit[MAXS];          /* Under a known limit: may fail, and keeps every image */
static int isAcked;                  /* A write of this mount was acknowledged */
static int unackedCuts;              /* Cuts since the last acknowledged write */

static uint32_t rs, seed0;
static int mode, isStrict, verbose;
static long step;
static int isDone, isEnd;
static uint8_t rbuf[SECMAX * 3u], data[SECMAX], after[SECMAX];
static unsigned long sOps, sCuts, sMounts, sRemounts, sLimits, sEnded, sPrograms, sErases, sReads;

static uint32_t rnd(void) { rs ^= rs << 13; rs ^= rs >> 17; rs ^= rs << 5; return rs; }
static uint32_t rn(uint32_t n) { return rnd() % n; }

/* ------------------------------------------------------------------------------------------ */
/* Trace and failure                                                                           */
#define TR_N 400
static char tr[TR_N][200];
static unsigned long trn;
static void T(const char *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt); vsnprintf(tr[trn % TR_N], sizeof(tr[0]), fmt, ap); va_end(ap);
    if (verbose) printf("%s\n", tr[trn % TR_N]);
    trn++;
}
static void Die(const char *fmt, ...)
{
    va_list ap;
    unsigned long i;
    for (i = (trn > TR_N) ? trn - TR_N : 0; !verbose && (i < trn); i++)
    { printf("  %s\n", tr[i % TR_N]); }
    printf("FAIL: "); va_start(ap, fmt); vprintf(fmt, ap); va_end(ap);
    printf("\nconfig: seed=%u mode=%d step=%ld B=%d P=%d CW=%d parts=%d sectors=%d scrub=%u\n",
           seed0, mode, step, B, P, CW, nparts, NS, geo.scrubBits);
    isDone = 1;
    exit(2);
}
static void AtExit(void)
{ if (!isDone) Die("exit without completion (library assert above?)"); }

/* ------------------------------------------------------------------------------------------ */
/* Device model                                                                                */
static uint32_t Nx(uint32_t *s) { *s ^= *s << 13; *s ^= *s >> 17; *s ^= *s << 5; return *s; }

/* The bytes of a cut page that does not correct: the program landed in part, in five ways */
static void TornData(const Pg_t *p, uint8_t *out)
{
    uint32_t s = p->seed | 1u, i, n, last = PAGE - (PAGE / (uint32_t)CW);
    memset(out, 0xff, PAGE);
    switch (p->seed % 5u)
    {
    case 0: n = Nx(&s) % PAGE; memcpy(out, p->d, n); break;
    case 1: for (i = 0; i < PAGE; i++) out[i] = (uint8_t)(p->d[i] | Nx(&s)); break;
    case 2:
        memcpy(out, p->d, PAGE);
        for (i = 0; i < 6u; i++) { n = Nx(&s) % PAGE; out[n] |= (uint8_t)(1u << (Nx(&s) % 8u)); }
        break;
    case 3: n = 24u + (Nx(&s) % 40u); memcpy(out, p->d, n); break;      /* Header copy A only */
    default:                                                            /* Header copy B only */
        n = 24u + (Nx(&s) % 8u);
        if (CW == 1) memcpy(&out[PAGE - 24u], &p->d[PAGE - 24u], 24);
        else memcpy(&out[last], &p->d[last], n);
        break;
    }
}
/* The bytes of a decayed page: some bits wrong, one header copy left, or nothing */
static void DecayData(const Pg_t *p, uint8_t *out)
{
    uint32_t s = (p->seed * 2654435761u) | 1u, i, n;
    memcpy(out, p->d, PAGE);
    if ((p->seed & 3u) == 0)
    { for (i = 0; i < 10u; i++) { n = Nx(&s) % PAGE; out[n] ^= (uint8_t)(1u << (Nx(&s) % 8u)); } }
    else if ((p->seed & 3u) == 1u)
    {
        for (i = 24; i < (PAGE - (PAGE / (uint32_t)CW)); i++) out[i] ^= (uint8_t)Nx(&s);
        if (CW == 1) { for (i = 0; i < 6u; i++) out[30u + (Nx(&s) % 400u)] ^= 1; }
    }
    else { for (i = 0; i < PAGE; i++) out[i] ^= (uint8_t)Nx(&s); }
}
/* Draws how a cut page reads from now on. Known limit, unless -x: one that has read erased is   */
/* erased for good after 4 mounts that left a commit, as a commit carries the floors of 4       */
/* (ssfnand.md, "Not covered"); its block may still be there if an erase of it failed           */
static void DrawLook(Pg_t *p)
{
    uint32_t r = rn(100);
    if (!isStrict && (p->missed >= 4u)) { p->look = LK_CLEAN; return; }
    if ((mode & M_HIDE) && (p->hidden < 2u) && (r < 35u))
    { p->look = (r < 25u) ? LK_CLEAN : LK_BLANKC; p->hidden++; return; }
    r = rn(100);
    p->look = (r < 45u) ? LK_UNC : (r < 80u) ? LK_GOOD : (r < 95u) ? LK_GOODC : LK_PART;
}
static void CutPage(Pg_t *p, const uint8_t *src)
{
    if (src != NULL) memcpy(p->d, src, PAGE);
    p->st = ST_CUT; p->seed = rnd(); p->nerr = 0; p->unc = 0; p->hidden = 0;
    p->missed = 0;
    DrawLook(p);
}
/* Does the op or the read counted now reach the one armed? */
static int Fires(long *at, long now)
{
    if ((*at < 0) || (now < *at)) return 0;
    *at = -1;
    return 1;
}

bool DevRead(void *ctx, uint16_t b, uint16_t page, uint8_t *dataOut, uint8_t *spareOut,
             SSFNANDEcc_t *eccOut, uint8_t *bitsOut)
{
    Pg_t *p;
    uint32_t i;
    int bits = 0;        /* Corrected; -1: does not correct */

    (void)ctx;
    if ((b >= B) || (page >= P)) Die("read out of range %u/%u", b, page);
    readCount++;
    p = &pg[b][page];
    if ((outAt >= 0) && (readCount >= outAt))
    {
        if (readCount < (outAt + outLen))
        {
            /* A failed read leaves other bytes in the buffers, and a good result (T03) */
            outHits++;
            memset(dataOut, (outHits & 1u) ? 0xff : 0x00, PAGE);
            memset(spareOut, 0xff, SPARE);
            *eccOut = SSF_NAND_ECC_OK;
            if (bitsOut != NULL) *bitsOut = 0;
            return false;
        }
        outAt = -1;
    }
    memset(spareOut, fbad[b] ? 0 : 0xff, SPARE);
    if (fbad[b]) memset(dataOut, 0, PAGE);
    else if (Fires(&eccAt, readCount))
    {
        for (i = 0; i < PAGE; i++) dataOut[i] = (uint8_t)rnd();
        if (rn(2)) memcpy(dataOut, p->d, 100);
        bits = -1;
    }
    else if (p->st == ST_CUT)
    {
        if ((mode & M_REDRAW) && inCall && (rn(8) == 0)) DrawLook(p);
        if ((mode & M_FADE) && inCall && ((p->look == LK_GOOD) || (p->look == LK_GOODC)) &&
            (rn(40) == 0)) p->look = LK_UNC;
        if (p->look <= LK_BLANKC)
        { memset(dataOut, 0xff, PAGE); bits = (p->look == LK_BLANKC) ? 1 : 0; }
        else if ((p->look == LK_UNC) || (p->look == LK_PART))
        {
            TornData(p, dataOut);
            bits = (p->look == LK_UNC) ? -1 : (p->seed & 64u) ? 0 : 2;
        }
        else
        {
            memcpy(dataOut, p->d, PAGE);
            bits = (p->look == LK_GOODC) ? (int)(1u + (p->seed % ECCB)) : 0;
        }
    }
    else if (p->st == ST_ERASED) { memset(dataOut, 0xff, PAGE); bits = p->nerr; }
    else if (p->unc) { DecayData(p, dataOut); bits = -1; }
    else { memcpy(dataOut, p->d, PAGE); bits = p->nerr; }

    *eccOut = (bits < 0) ? SSF_NAND_ECC_UNCORRECTABLE :
              (bits > 0) ? SSF_NAND_ECC_CORRECTED : SSF_NAND_ECC_OK;
    if (bitsOut != NULL)
    { *bitsOut = ((bits < 0) || ((bits > 0) && !isBits)) ? 0xff : (uint8_t)bits; }
    if (verbose > 1) printf("    R %u/%u st%u look%u bits %d\n", b, page, p->st, p->look, bits);
    return true;
}

bool DevProgram(void *ctx, uint16_t b, uint16_t page, const uint8_t *src, const uint8_t *spare)
{
    Pg_t *p;
    int kind;

    (void)ctx;
    if ((b >= B) || (page >= P)) Die("program out of range %u/%u", b, page);
    if (spare != NULL) Die("DR08: spare programmed");
    if (fbad[b]) Die("DR08: program of factory bad block %u", b);
    p = &pg[b][page];
    if (p->st != ST_ERASED) Die("DR01: program of used page %u/%u", b, page);
    if ((int)page <= hi[b]) Die("DR02: program of %u/%u, highest used is %d", b, page, hi[b]);
    if (weak[b]) Die("plan 8.4: program into block %u, whose erase was cut", b);
    opCount++; sPrograms++;
    hi[b] = page;
    if (Fires(&cutAt, opCount))
    {
        if (rn(8) != 0) CutPage(p, src);   /* else no effect at all */
        T("    P %u/%u CUT st%u look%u kind %c sector %u", b, page, p->st, p->look, src[0], src[2]);
        longjmp(cutJmp, 1);
    }
    if (worn[b] || Fires(&failAt, opCount))
    {
        kind = worn[b] ? 0 : failKind;
        T("    P %u/%u FAIL kind %d", b, page, kind);
        /* 0 torn, 1 late, 2 no error but bad, 3 no error and no effect, 4 no effect */
        if (kind == 0) CutPage(p, src);
        if (kind > 2) return kind == 3;
        memcpy(p->d, src, PAGE);
        p->st = ST_GOOD; p->nerr = 0; p->unc = (kind != 1);
        if (kind == 2) p->seed = rnd();
        return kind == 2;
    }
    memcpy(p->d, src, PAGE);
    p->st = ST_GOOD; p->nerr = 0; p->unc = 0; p->seed = rnd();
    if (src[0] == 'H') isCommitted = 1;
    if (verbose) printf("    P %u/%u kind %c sector %u\n", b, page, src[0], src[2]);
    return true;
}

/* An erase that was cut or failed: each page kept, erased or torn */
static void PartErase(uint16_t b)
{
    uint32_t r;
    int i;
    for (i = 0; i < P; i++)
    {
        r = rn(3);
        if (r == 1u) { pg[b][i].st = ST_ERASED; pg[b][i].nerr = 0; pg[b][i].unc = 0; }
        else if ((r == 2u) && (pg[b][i].st != ST_ERASED)) CutPage(&pg[b][i], NULL);
    }
    weak[b] = 1;
}
bool DevErase(void *ctx, uint16_t b)
{
    int i;

    (void)ctx;
    if (b >= B) Die("erase out of range %u", b);
    if (fbad[b]) Die("DR08: erase of factory bad block %u", b);
    opCount++; sErases++;
    if (Fires(&cutAt, opCount))
    {
        if (rn(6) != 0) PartErase(b);
        T("    E %u CUT", b);
        longjmp(cutJmp, 1);
    }
    if (worn[b] || Fires(&failAt, opCount))
    {
        T("    E %u FAIL", b);
        if (rn(2)) PartErase(b);
        return false;
    }
    for (i = 0; i < P; i++) { pg[b][i].st = ST_ERASED; pg[b][i].nerr = 0; pg[b][i].unc = 0; }
    hi[b] = -1; weak[b] = 0;
    if (verbose) printf("    E %u\n", b);
    return true;
}

/* ------------------------------------------------------------------------------------------ */
/* Model                                                                                       */
static int FindCand(int s, const uint8_t *img)
{
    int i;
    for (i = 0; i < ncand[s]; i++) { if (memcmp(cand[s][i], img, ssize[s]) == 0) return i; }
    return -1;
}
static void AddCand(int s, const uint8_t *img)
{
    int i = FindCand(s, img);
    if (i < 0)
    {
        if (ncand[s] >= MAXC) Die("MODEL: sector %d may hold more than %d images", s, MAXC);
        i = ncand[s]++;
        memcpy(cand[s][i], img, ssize[s]);
    }
    candNew[s][i] = 1;
}
static void SetCand(int s, const uint8_t *img)
{ memcpy(cand[s][0], img, ssize[s]); ncand[s] = 1; candNew[s][0] = 0; }

static bool Read(int s, uint32_t off, uint8_t *out, uint32_t len)
{
    bool r;
    inCall = 1;
    r = SSFNANDRead(SSFNANDGetPart(&nand, (uint8_t)spart[s]), ((uint32_t)sidx[s] * ssize[s]) + off,
                    out, len);
    inCall = 0;
    return r;
}
/* May a read of sector s fail, with outHits outages before it? */
static int MayFail(int s, unsigned long before)
{ return failOK[s] || limit[s] || mayFail[s] || (outHits != before) || nand.isPortDown; }

static void CheckSector(int s)
{
    unsigned long before = outHits;
    uint32_t i;
    if (Read(s, 0, rbuf, ssize[s]) == false)
    { if (!MayFail(s, before)) Die("READ: sector %d does not read", s); return; }
    if (!viewKnown[s])
    {
        if (FindCand(s, rbuf) < 0) Die("DATA: sector %d is none of its %d images", s, ncand[s]);
        return;
    }
    for (i = 0; i < ssize[s]; i++)
    {
        if (rbuf[i] != view[s][i])
        { Die("DATA: sector %d byte %u is %02x, not %02x", s, i, rbuf[i], view[s][i]); }
    }
}

static void Mount(void)
{
    long ops = opCount;
    unsigned long before;
    int s, i, tries = 0;

    for (;;)
    {
        memset(&nand, 0, sizeof(nand));
        inCall = 1;
        i = SSFNANDMount(&nand, NULL, &geo, parts, (uint8_t)nparts);
        inCall = 0;
        if (opCount != ops) Die("DR03: Mount wrote");
        if (i) break;
        if ((outAt < 0) && (outHits == 0)) Die("MOUNT: false with no read failure");
        if (++tries > 3) outAt = -1;
        if (tries > 6) Die("MOUNT: false after the read failures ended");
        outHits = 0;
        T("  mount failed (outage)");
    }
    sMounts++;
    isAcked = 0;
    if ((mode & M_SEQEND) && (nand.sequence < 0xffffffe0u))
    {
        nand.sequence = 0xffffffe0u + rn(8);
        nand.floors[0] = nand.seen[0] = nand.sequence;
    }
    for (s = 0; (mode & M_GENEND) && (s < NS); s++)
    {
        if (nand.sector[s].nextGeneration < 0xfffffff0u)
        { nand.sector[s].nextGeneration = 0xfffffff4u + rn(6); }
    }
    for (s = 0; s < NS; s++)
    {
        before = outHits;
        ambOld[s] = (ncand[s] > 1);
        memset(candNew[s], 0, sizeof(candNew[s]));
        if (Read(s, 0, rbuf, ssize[s]) == false)
        {
            if (!MayFail(s, before)) Die("READ: sector %d does not read after a mount", s);
            viewKnown[s] = (ncand[s] == 1);
            if (viewKnown[s]) memcpy(view[s], cand[s][0], ssize[s]);
            T("  mounted: sector %d does not read", s);
            continue;
        }
        i = FindCand(s, rbuf);
        if (i < 0) Die("DATA: sector %d is none of its %d images after a mount", s, ncand[s]);
        memcpy(view[s], rbuf, ssize[s]);
        viewKnown[s] = 1;
        if (ncand[s] > 1) T("  mounted: sector %d is image %d of %d", s, i, ncand[s]);
    }
}
/* The mount ends */
static void EndMount(void)
{
    int i;
    for (i = 0; isCommitted && (i < (B * P)); i++)
    {
        Pg_t *p = &pg[i / P][i % P];
        if ((p->st == ST_CUT) && (p->hidden > 0) && (p->missed < 255u)) p->missed++;
    }
    isCommitted = 0;
}
static void Unmount(void) { inCall = 1; SSFNANDUnmount(&nand); inCall = 0; EndMount(); }

static void PowerCycle(void)
{
    int b, p;
    EndMount();
    for (b = 0; b < B; b++)
    { for (p = 0; p < P; p++) { if (pg[b][p].st == ST_CUT) DrawLook(&pg[b][p]); } }
    cutAt = -1;
    T(" power cycle");
    if (!isEnd) Mount();
}
/* A cut hit the call. Known limits, unless -x: a cut after the page sequence has run out ends  */
/* the history; and from the third cut since the last acknowledged write on, a sector with more */
/* than one image may show any of them at each mount, or not read, until it is written          */
/* (ssfnand.md, "Not covered")                                                                  */
static void Cut(void)
{
    int s;
    inCall = 0;
    sCuts++;
    unackedCuts++;
    if (!isStrict && (nand.sequence == 0xffffffffu)) { isEnd = 1; sEnded++; }
    if (unackedCuts < 3) return;
    for (s = 0; !isStrict && (s < NS); s++)
    { if ((ncand[s] > 1) && !limit[s]) { limit[s] = 1; sLimits++; } }
}
/* A write was acknowledged: what the sectors read at this mount stands from now on */
static void Acked(void)
{
    int s, i, n;
    unackedCuts = 0;
    if (isAcked) return;
    isAcked = 1;
    for (s = 0; s < NS; s++)
    {
        if (ambOld[s] && viewKnown[s] && !limit[s])
        {
            for (i = 0, n = 0; i < ncand[s]; i++)
            {
                if (!candNew[s][i] && (memcmp(cand[s][i], view[s], ssize[s]) != 0)) continue;
                if (n != i) memcpy(cand[s][n], cand[s][i], ssize[s]);
                candNew[s][n] = candNew[s][i];
                n++;
            }
            ncand[s] = n;
        }
        ambOld[s] = 0;
        if (!(mode & M_FADE)) failOK[s] = 0;
    }
}
static int FreeBlocks(void)
{
    int b, n = 0;
    uint8_t st;
    /* 1 holds a sector, 4 is bad, 5 has failed */
    for (b = 0; b < B; b++)
    { st = nand.blockState[b]; if ((st != 1u) && (st != 4u) && (st != 5u)) n++; }
    return n;
}

/* ------------------------------------------------------------------------------------------ */
/* Operations                                                                                  */
/* Programs len bytes of data at off of sector s, or erases it if len is 0 */
static void Write(int s, uint32_t off, uint32_t len)
{
    unsigned long before = outHits;
    volatile long ops = opCount;
    volatile bool r = false;
    SSFNANDPart_t *part = SSFNANDGetPart(&nand, (uint8_t)spart[s]);

    memcpy(after, view[s], ssize[s]);
    if (len > 0) memcpy(&after[off], data, len);
    else memset(after, 0xff, ssize[s]);
    T(" %ld: %s s%d off %u len %u", step, (len > 0) ? "PROGRAM" : "ERASE", s, off, len);
    if (setjmp(cutJmp) != 0)
    {
        Cut();
        AddCand(s, after);
        if (mode & (M_FADE | M_REDRAW)) failOK[s] = 1;
        PowerCycle();
        return;
    }
    inCall = 1;
    if (len > 0) r = SSFNANDProgram(part, ((uint32_t)sidx[s] * ssize[s]) + off, data, len);
    else r = SSFNANDEraseStart(part, (uint32_t)sidx[s] * ssize[s]);
    inCall = 0;
    if (r)
    {
        sOps++;
        if (opCount != ops) Acked();
        SetCand(s, after);
        memcpy(view[s], after, ssize[s]);
        viewKnown[s] = 1;
        limit[s] = 0;
        failOK[s] = 0;
        if (len == 0) mayFail[s] = 0;
        return;
    }
    T("  failed");
    AddCand(s, after);
    if ((outHits == before) && !nand.isPortDown && !nand.isRemountNeeded)
    {
        /* Out of blocks: the device is worn out, and the history ends */
        if (FreeBlocks() < 1) { T("  no block left"); isEnd = 1; sEnded++; return; }
        if (!mayFail[s] && (nand.sector[s].nextGeneration != 0xffffffffu))
        { Die("WRITE: fails with %d blocks free and no reason", FreeBlocks()); }
    }
    if (nand.isRemountNeeded)
    {
        sRemounts++;
        if (!(mode & (M_FADE | M_REDRAW | M_DECAY | M_ECC)))
        { Die("REMOUNT: needed, but no page changed since the mount"); }
        T(" remount (needed)");
        Unmount();
        Mount();
    }
}
static void Task(uint32_t calls)
{
    volatile uint32_t n = calls;
    if (setjmp(cutJmp) != 0) { Cut(); T(" cut in the task"); PowerCycle(); return; }
    inCall = 1;
    while (n-- > 0) (void)SSFNANDTask(&nand);
    inCall = 0;
}
/* Programs a place that reads erased, as an upper module does; erases the sector if it finds   */
/* none                                                                                         */
static void OpProgram(void)
{
    unsigned long before = outHits;
    uint32_t off = 0, len, tries, i;
    int s = (int)rn((uint32_t)NS);

    if (!viewKnown[s]) return;
    len = (rn(3) == 0) ? 1u + rn(2u * PAYL) : 1u + rn(60);
    if (len > ssize[s]) len = ssize[s];
    for (tries = 0; tries < 6u; tries++)
    {
        off = rn(ssize[s] - len + 1u);
        for (i = 0; (i < len) && (view[s][off + i] == 0xffu); i++) { }
        if (i == len) break;
        if (len > 8u) len /= 2u;
    }
    if (tries == 6u) { if (rn(3) == 0) Write(s, 0, 0); return; }
    if (Read(s, off, rbuf, len) == false)
    { if (!MayFail(s, before)) Die("READ: s%d off %u len %u does not read", s, off, len); return; }
    for (i = 0; i < len; i++)
    {
        if (rbuf[i] != 0xffu) Die("DATA: s%d off %u does not read erased", s, off + i);
        data[i] = (uint8_t)(rnd() % 255u);
    }
    Write(s, off, len);
}
/* Reads a range that may span the sectors of a partition */
static void OpSpan(void)
{
    unsigned long before = outHits;
    uint32_t size, off, len, i;
    int pi = (int)rn((uint32_t)nparts), first = 0, k, isUnsure = 0;
    bool r;

    while (spart[first] != pi) first++;
    size = parts[pi].sectorSize * parts[pi].sectorCount;
    off = rn(size); len = 1u + rn(size - off);
    if (len > sizeof(rbuf)) len = sizeof(rbuf);
    r = Read(first, off, rbuf, len);
    for (k = first; k < (first + parts[pi].sectorCount); k++)
    { if (failOK[k] || limit[k] || mayFail[k] || !viewKnown[k]) isUnsure = 1; }
    if (isUnsure) return;
    if (!r)
    { if ((outHits == before) && !nand.isPortDown) Die("READ: span does not read"); return; }
    for (i = off; i < (off + len); i++)
    {
        k = first + (int)(i / parts[pi].sectorSize);
        if (rbuf[i - off] != view[k][i % parts[pi].sectorSize])
        { Die("DATA: span differs at %u", i); }
    }
}
/* Gives a page corrected bits, or arms one read that does not correct */
static void OpEcc(void)
{
    int tries, b, p, st;
    if (rn(3) == 0) { if (eccAt < 0) eccAt = readCount + 1 + (long)rn(40); return; }
    st = rn(4) ? ST_GOOD : ST_ERASED;
    for (tries = 0; tries < 200; tries++)
    {
        b = (int)rn((uint32_t)B); p = (int)rn((uint32_t)P);
        if (fbad[b] || (pg[b][p].st != st)) continue;
        if (!pg[b][p].unc)
        { pg[b][p].nerr = (uint8_t)(1u + rn(ECCB)); T(" %u bits at %d/%d", pg[b][p].nerr, b, p); }
        return;
    }
}
/* A page of a sector stops correcting: not its commit nor its last, which cost more */
static void OpDecay(void)
{
    int s = (int)rn((uint32_t)NS), b = nand.sector[s].block, p;
    if ((b == 0xffff) || (nand.sector[s].nextPage < 2u)) return;
    p = (int)rn((uint32_t)nand.sector[s].nextPage - 1u);
    if ((p == nand.sector[s].commitPage) || (pg[b][p].st != ST_GOOD) || (ncand[s] != 1)) return;
    pg[b][p].unc = 1; pg[b][p].seed = rnd(); mayFail[s] = 1;
    T(" decay at %d/%d (sector %d)", b, p, s);
}

/* ------------------------------------------------------------------------------------------ */
/* One history                                                                                 */
static void Setup(void)
{
    static const int pages[] = { 4, 6, 8, 8, 16, 3, MAXP };
    static const uint32_t sizes[] = { 1u, 200u, PAYL, PAYL + 1u, 2u * PAYL, 1000u, 3u * PAYL,
                                      1900u, (9u * PAYL) + 7u, (MAXP - 2u) * PAYL };
    int i, s, k;

    rs = (seed0 * 2654435761u) + 12345u;
    if (rs == 0) rs = 1;
    for (i = 0; i < 10; i++) (void)rnd();
    memset(pg, 0, sizeof(pg)); memset(weak, 0, sizeof(weak));
    memset(fbad, 0, sizeof(fbad)); memset(worn, 0, sizeof(worn));
    memset(failOK, 0, sizeof(failOK)); memset(mayFail, 0, sizeof(mayFail));
    memset(limit, 0, sizeof(limit)); memset(ambOld, 0, sizeof(ambOld));
    opCount = readCount = 0; cutAt = failAt = outAt = eccAt = -1;
    outHits = 0; isCommitted = 0; unackedCuts = 0; isEnd = 0; trn = 0;

    P = pages[rn(7)];
    CW = 1 << rn(5);
    isBits = (int)rn(2);
    nparts = 1 + (int)rn(2);
    for (i = 0, NS = 0; i < nparts; i++)
    {
        do { parts[i].sectorSize = sizes[rn(10)]; }
        while ((((parts[i].sectorSize + PAYL - 1u) / PAYL) > ((uint32_t)P - 2u)) ||
               (parts[i].sectorSize > SECMAX));
        parts[i].sectorCount = (uint16_t)(1u + rn(3));
        for (k = 0; k < parts[i].sectorCount; k++, NS++)
        { ssize[NS] = parts[i].sectorSize; spart[NS] = i; sidx[NS] = k; }
    }
    /* Most modes need room to keep failing blocks; TIGHT starts from the fewest */
    B = NS + (int)SSF_NAND_SPARE_BLOCKS + (int)rn(7);
    if (!(mode & M_TIGHT)) B = (NS * 2) + (int)SSF_NAND_SPARE_BLOCKS + 1 + (int)rn(4);
    if (B > (int)MAXB) B = MAXB;
    geo.blockCount = (uint16_t)B; geo.pagesPerBlock = (uint16_t)P; geo.pageSize = PAGE;
    geo.spareSize = SPARE; geo.codewords = (uint8_t)CW; geo.bbmOffset = (uint8_t)rn(SPARE);
    geo.scrubBits = (uint8_t)rn(4);
    for (i = 0; i < B; i++) hi[i] = -1;
    if (mode & M_BAD)
    {
        if (B > (NS + 5)) fbad[rn((uint32_t)B)] = 1;
        if (B > (NS + 6)) { i = (int)rn((uint32_t)B); if (!fbad[i]) worn[i] = 1; }
    }
    failBudget = B - NS - 4 - ((mode & M_TIGHT) ? 0 : NS + 1) - ((mode & M_BAD) ? 2 : 0);
    T("seed %u mode %d: B %d P %d CW %d parts %d sectors %d sizes %u %u scrub %u bits %d", seed0,
      mode, B, P, CW, nparts, NS, parts[0].sectorSize, (nparts > 1) ? parts[1].sectorSize : 0,
      geo.scrubBits, isBits);

    memset(&nand, 0, sizeof(nand));
    if (!SSFNANDFormat(&nand, NULL, &geo, parts, (uint8_t)nparts)) Die("FORMAT: false");
    for (s = 0; s < NS; s++)
    { memset(view[s], 0xff, ssize[s]); SetCand(s, view[s]); viewKnown[s] = 1; }
}

static void History(long steps)
{
    uint32_t r;
    int s;

    Setup();
    Mount();
    for (step = 0; step < steps; step++)
    {
        r = rn(1000);
        if (r < 480u) OpProgram();
        else if (r < 580u) Write((int)rn((uint32_t)NS), 0, 0);
        else if (r < 720u) Task(1u + rn(8));
        else if (r < 750u) { Unmount(); if (r < 735u) PowerCycle(); else Mount(); }
        else if (r < 800u)
        { if ((mode & M_CUT) && (cutAt < 0)) cutAt = opCount + 1 + (long)rn(10); }
        else if (r < 830u)
        {
            if ((mode & M_FAIL) && (failAt < 0) && (failBudget > 0) && (rn(4) == 0))
            { failBudget--; failAt = opCount + 1 + (long)rn(10); failKind = (int)rn(5); }
        }
        else if (r < 850u)
        {
            if ((mode & M_OUTAGE) && (outAt < 0))
            { outAt = readCount + 1 + (long)rn(60); outLen = 1 + (int)rn(5); }
        }
        else if (r < 880u) { if (mode & M_ECC) OpEcc(); }
        else if (r < 900u) { if (mode & M_DECAY) OpDecay(); }
        else OpSpan();
        if (isEnd) return;
        if (rn(3) == 0) { for (s = 0; s < NS; s++) CheckSector(s); }
        else CheckSector((int)rn((uint32_t)NS));
    }
    Unmount();
    PowerCycle();
}

int main(int argc, char **argv)
{
    long steps = 3000, count = 1, i;
    int a;

    seed0 = 1;
    for (a = 1; a < argc; a++)
    {
        if (!strcmp(argv[a], "-v")) verbose++;
        else if (!strcmp(argv[a], "-x")) isStrict = 1;
        else if ((a + 1) == argc) break;
        else if (!strcmp(argv[a], "-S")) seed0 = (uint32_t)strtoul(argv[++a], NULL, 0);
        else if (!strcmp(argv[a], "-n")) count = atol(argv[++a]);
        else if (!strcmp(argv[a], "-o")) steps = atol(argv[++a]);
        else if (!strcmp(argv[a], "-m")) mode = atoi(argv[++a]);
        else break;
    }
    if (a < argc) { printf("usage: -S SEED -n COUNT -o STEPS -m MODE [-x] [-v]\n"); return 3; }
    atexit(AtExit);
    for (i = 0; i < count; i++, seed0++) { History(steps); sReads += (unsigned long)readCount; }
    isDone = 1;
    printf("PASS page=%u mode=%d seeds=%u..%u ops=%lu cuts=%lu mounts=%lu remounts=%lu limits=%lu "
           "ended=%lu programs=%lu erases=%lu reads=%lu\n", (unsigned)PAGE, mode,
           seed0 - (uint32_t)count, seed0 - 1u, sOps, sCuts, sMounts, sRemounts, sLimits, sEnded,
           sPrograms, sErases, sReads);
    return 0;
}
