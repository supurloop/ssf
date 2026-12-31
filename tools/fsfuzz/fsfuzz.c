/* --------------------------------------------------------------------------------------------- */
/* fsfuzz: random histories of ssffs calls on ssffssim, each result checked against a model of   */
/* what the volume may hold. Built and run by tools/fsfuzz/run.sh, which lists the options. The  */
/* library is unmodified; the linker wraps SSFFSSimProgram() and SSFFSSimEraseStart() so the     */
/* weak-bit mode knows which program a cut tore.                                                 */
/* --------------------------------------------------------------------------------------------- */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdbool.h>
#include <unistd.h>
#include <sys/wait.h>
#include "ssfport.h"
#include "ssfcrc32.h"
#include "ssffs.h"
#include "ssffssim.h"
#define FSC_WRAP_FS
#include "../../unittest/_storage/fs_contract.h"   /* Every call checked against its doc row (C01) */

#ifndef CFG_NAME
#define CFG_NAME "?"
#endif
#define MAXSEC 8u
#define SS SSF_FS_SECTOR_SIZE
#define NPOOL_MAX 40
#define CUT_ANY ((int)SSF_FS_SIM_CUT_MAX)   /* -k: each cut draws its kind */
#define HIST_MAX 400
#define BUFSZ (SSF_FS_MAX_FILE_SIZE + 64u)

typedef enum { M_CUT, M_FAIL, M_WEAK, M_DECAY1, M_DECAYN, M_RDFAULT, M_NONE, M_FORGE,
               M_TAIL, M_TURN, M_OUTAGE } Mode_t;
static const char *modeNames[] = { "cut", "fail", "weak", "decay1", "decayN", "rdfault", "none",
                                   "forge", "tail", "turn", "outage" };

typedef struct { bool exists; uint32_t len; uint32_t seed; } Cont;
typedef struct
{
    char name[SSF_FS_NAME_MAX_LEN + 1];
    Cont cur;            /* Acknowledged state */
    bool hasAlt;         /* An interrupted op may have left alt instead */
    bool altOlderOk;     /* One try of it may have left alt whole, and the next a part of it */
    Cont alt;
    bool olderOk;        /* OLDER_VERSION is a legitimate outcome */
    bool lenient;        /* Decay: this name deviated */
    Cont hist[HIST_MAX]; /* Every content ever attempted */
    int nhist;
} Name;

typedef struct { uint64_t ops, cuts, fails, flips, devs, warns, mounts, erases, programs; } Stats;

/* ---- globals ---- */
static uint8_t gMem[MAXSEC * SS];
static uint8_t gUnits[((MAXSEC * SS) / SSF_FS_PROGRAM_UNIT + 7u) / 8u];   /* C08, per unit */
static uint32_t gEC[MAXSEC];
static SSFFSSim_t gSim;
static SSFFSVol_t gVol;
static bool gMounted;
static Name gN[NPOOL_MAX];
static int gNPool;
static uint8_t gData[BUFSZ], gBuf[BUFSZ], gPat[BUFSZ];
static uint64_t gRng;
static Mode_t gMode = M_CUT;
static int gNSec = 4, gEnc = 0, gCutKind = CUT_ANY, gVerbose = 0, gNOps = 400;
static uint64_t gSeed;
static const char *gIgnore = "";
static const char *gOutDir = ".";
static Stats gSt;
static bool gRunning;
static char *gTrace; static size_t gTraceLen, gTraceCap;
static bool gCredit;       /* A device failure fired and no DEVICE outcome consumed it yet */
static uint8_t gHdrHits[256];   /* Bit c: decay hit header copy c of the sector since its last erase */
static bool gInjected;     /* Decay/weak/read-fault injected: lenient rules from here */
static int gDeviant = -1;
static bool gRemoved;      /* A remove was done since format: maxWriteBytes is only a lower bound */
static bool gPumped;
static bool gFormatPending;
static bool gFormatResolving;
static int gFlavour;
static uint32_t gOp;
static bool gBadSector;        /* A sector never erases, or a unit never programs, again in this history */
static void dumpVol(const char *why);
static const uint8_t *keyOpt(void);
static size_t keyLen(void);
static int gDevOutcomes;
static SSFFSOutcome_t gWriteOutcome;     /* Of the last WriteFile */
static uint8_t gKey[SSF_FS_KEY_SIZE], gWrongKey[SSF_FS_KEY_SIZE];
/* weak mode */
static uint8_t gPre[SS];
static bool gTornValid; static uint32_t gTornOff, gTornLen;
static bool gRevertScheduled, gRevertDone; static uint32_t gRevertAt, gRevertEC, gRevertN;
static uint32_t gRevertOff[64]; static uint8_t gRevertBit[64];
/* The slots programmed since each sector's last erase, from the bytes meant and the documented   */
/* layout; of each name the highest sequence, that when its content last was settled, and the     */
/* highest of a record in or over the program whose bits are weak (or in its sector, if that was  */
/* a header)                                                                                     */
typedef struct { uint64_t seq; uint32_t at, data, len; int n; } SlotProg;
static SlotProg gSlots[MAXSEC][SS / SSF_FS_SLOT_REGION + 1u]; static uint32_t gSlotCount[MAXSEC];
static bool gWeakOn; static uint32_t gWeakOff, gWeakLen;
static uint64_t gNewSeq[NPOOL_MAX], gSetSeq[NPOOL_MAX], gWeakSeq[NPOOL_MAX];
static bool gWeakHit[NPOOL_MAX];
/* tail mode: one cut leaves the last bytes of a slot reading erased; they read whole later, and */
/* erased again after that, any number of times                                                  */
static bool gTailSet, gTailDone, gTailErased; static uint32_t gTailAt, gTailChanges;
/* turn mode: as tail, but the weak end turns between two reads of a call, from the cut on. The   */
/* change it was cut in may show or not, any number of times, until its name is changed again     */
static int gTurnName = -1, gOpName = -1; static Cont gTurnOld, gTurnNew, gOpNew;
static uint32_t gTurnReads;     /* Reads until the next turn, 0 if none is due */
static uint32_t gRevertReads;   /* weak mode: reads until the torn bits read erased, 0 if none */
static bool gIsOut;             /* outage mode: the call under way has an outage armed */
static bool gHidden;       /* A name was hidden in the index before the call, or could become so in it */
static bool gWasFull;      /* Every entry was in use before the call: files, removed or hidden names */
static uint32_t gChanges;  /* Write and Remove calls that ran to their end */
static int gForceFlipAt = -1, gForceClass = -1, gForceBusy = -1, gForceFlavour = -1;

static const char *ocName(int oc)
{
    static const char *n[] = { "OK", "UNCHANGED", "OLDER_VERSION", "NOT_FOUND", "FULL",
        "TOO_MANY_FILES", "BUF_TOO_SMALL", "CORRUPT", "AUTH_FAIL", "DEVICE", "NOT_FORMATTED",
        "MISMATCH", "KEY", "TOO_LARGE" };
    if (oc < 0 || oc > 13) return "?";
    return n[oc];
}

static uint64_t rnd64(void)
{
    uint64_t z = (gRng += 0x9e3779b97f4a7c15ull);
    z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ull;
    z = (z ^ (z >> 27)) * 0x94d049bb133111ebull;
    return z ^ (z >> 31);
}
static uint32_t rnd(uint32_t n) { return n ? (uint32_t)(rnd64() % n) : 0; }

static void tr(const char *fmt, ...)
{
    char line[400];
    va_list ap;
    int n;
    va_start(ap, fmt);
    n = vsnprintf(line, sizeof(line) - 2, fmt, ap);
    va_end(ap);
    if (n < 0) return;
    if ((size_t)n > sizeof(line) - 2) n = sizeof(line) - 2;
    line[n++] = '\n'; line[n] = 0;
    if (gVerbose) { fputs(line, stdout); fflush(stdout); }
    if (gTraceLen + (size_t)n + 1 > gTraceCap)
    {
        gTraceCap = (gTraceCap + (size_t)n) * 2 + 4096;
        gTrace = realloc(gTrace, gTraceCap);
    }
    memcpy(gTrace + gTraceLen, line, (size_t)n + 1);
    gTraceLen += (size_t)n;
}

static void dumpTrace(const char *code, const char *msg)
{
    char path[512];
    FILE *f;
    snprintf(path, sizeof(path), "%s/fail_%s_%s_s%d_e%d_k%d_%llu.txt", gOutDir, CFG_NAME,
             modeNames[gMode], gNSec, gEnc, gCutKind, (unsigned long long)gSeed);
    f = fopen(path, "w");
    if (f == NULL) return;
    fprintf(f, "FAIL %s: %s\ncfg=%s mode=%s nsec=%d enc=%d cutkind=%d seed=%llu nops=%d op=%u\n",
            code, msg, CFG_NAME, modeNames[gMode], gNSec, gEnc, gCutKind,
            (unsigned long long)gSeed, gNOps, gOp);
    if (gTrace) fputs(gTrace, f);
    fclose(f);
}

/* True if code is one of the codes in -i, whole: TMF is not in TMFBUSY                          */
static bool isListed(const char *code)
{
    size_t n = strlen(code);
    const char *p = gIgnore;
    while ((p = strstr(p, code)) != NULL)
    {
        if ((p == gIgnore || p[-1] == ',') && (p[n] == 0 || p[n] == ',')) return true;
        p += n;
    }
    return false;
}

/* Reports a failure. Codes listed in -i are counted and the history goes on.                    */
static void fail(const char *code, const char *fmt, ...)
{
    char msg[400];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(msg, sizeof(msg), fmt, ap);
    va_end(ap);
    if (isListed(code))
    {
        gSt.warns++;
        tr("  WARN(%s) %s", code, msg);
        return;
    }
    tr("  FAIL(%s) %s", code, msg);
    printf("FAIL %-9s cfg=%s mode=%s nsec=%d enc=%d k=%d seed=%llu op=%u: %s\n", code, CFG_NAME,
           modeNames[gMode], gNSec, gEnc, gCutKind, (unsigned long long)gSeed, gOp, msg);
    fflush(stdout);
    dumpTrace(code, msg);
    gRunning = false;
    exit(2);
}

/* An outcome outside the call's doc row, or one that disagrees with the result (C01) */
static void FSContractFail(const char *call, bool result, int outcome)
{
    fail("CONTRACT", "%s returned %s with outcome %d, not in its doc row", call,
         result ? "true" : "false", outcome);
}

static void onExit(void)
{
    if (gRunning)
    {
        /* exit(1) from SSFPortAssert: a library or simulator assert */
        printf("FAIL ASSERT    cfg=%s mode=%s nsec=%d enc=%d k=%d seed=%llu op=%u: assert (see line above)\n",
               CFG_NAME, modeNames[gMode], gNSec, gEnc, gCutKind, (unsigned long long)gSeed, gOp);
        fflush(stdout);
        dumpTrace("ASSERT", "library/simulator assert; rerun the seed to see file:line");
    }
}

/* ---- weak mode: which files' records are on the weak bits ---- */
static bool isOver(uint32_t aOff, uint32_t aLen, uint32_t bOff, uint32_t bLen)
{
    return aOff < bOff + bLen && bOff < aOff + aLen;
}
static void weakCheck(uint32_t sec, const SlotProg *p)
{
    uint32_t base = sec * SS;
    if (!gWeakOn || gWeakOff / SS != sec) return;
    /* A header, not the retirement marks after its two copies */
    if (gWeakOff - base >= SSF_FS_HEADER_REGION - 2u * SSF_FS_PROGRAM_UNIT &&
        !isOver(gWeakOff, gWeakLen, p->at, SSF_FS_SLOT_REGION) &&
        !isOver(gWeakOff, gWeakLen, p->data, p->len)) return;
    if (!gWeakHit[p->n] || p->seq > gWeakSeq[p->n]) gWeakSeq[p->n] = p->seq;
    gWeakHit[p->n] = true;
}
static void slotNote(uint32_t offset, const uint8_t *data, size_t len)
{
    uint32_t sec = offset / SS, at = offset % SS, d, i;
    char name[SSF_FS_NAME_MAX_LEN + 1];
    SlotProg *p;
    if (len != SSF_FS_SLOT_PROG_SIZE || at < SSF_FS_HEADER_REGION || data[0] != 0x5a ||
        (at - SSF_FS_HEADER_REGION) % SSF_FS_SLOT_REGION != 0) return;
    if (gSlotCount[sec] >= sizeof(gSlots[0]) / sizeof(gSlots[0][0])) return;
    memcpy(name, &data[24], SSF_FS_NAME_MAX_LEN);
    name[SSF_FS_NAME_MAX_LEN] = 0;
    p = &gSlots[sec][gSlotCount[sec]];
    for (p->n = 0; p->n < gNPool && strcmp(gN[p->n].name, name) != 0; p->n++) { }
    if (p->n == gNPool) return;
    for (i = 0, p->seq = 0; i < 8; i++) p->seq |= (uint64_t)data[4 + i] << (8 * i);
    d = data[12] | ((uint32_t)data[13] << 8);
    p->at = offset;
    p->data = sec * SS + ((d == 0) ? 65536u : d);
    p->len = (data[14] | ((uint32_t)data[15] << 8)) + SSF_FS_PROGRAM_UNIT - 1u;
    p->len -= p->len % SSF_FS_PROGRAM_UNIT;
    gSlotCount[sec]++;
    if (p->seq > gNewSeq[p->n]) gNewSeq[p->n] = p->seq;
    weakCheck(sec, p);
}
/* The torn program has weak bits from now on: until its sector is erased */
static void weakStart(void)
{
    uint32_t sec = gTornOff / SS, i;
    gWeakOn = true;
    gWeakOff = gTornOff;
    gWeakLen = gTornLen;
    for (i = 0; i < gSlotCount[sec]; i++) weakCheck(sec, &gSlots[sec][i]);
}

/* ---- program wrapper: remembers the program a cut tore ---- */
bool __real_SSFFSSimProgram(void *ctx, uint32_t offset, const uint8_t *data, size_t len);
bool __wrap_SSFFSSimProgram(void *ctx, uint32_t offset, const uint8_t *data, size_t len)
{
    bool wasOff = gSim.isPoweredOff;
    bool r;
    bool saved = false;
    if (!wasOff && len <= sizeof(gPre) && (size_t)offset + len <= sizeof(gMem))
    { memcpy(gPre, &gMem[offset], len); saved = true; }
    if (!wasOff) slotNote(offset, data, len);
    r = __real_SSFFSSimProgram(ctx, offset, data, len);
    if (gVerbose > 1) tr("      prog sec %u +%u len %zu -> %d%s", offset / SS, offset % SS, len, r, gSim.isPoweredOff ? " (off)" : "");
    if (!wasOff && gSim.isPoweredOff && saved)
    { gTornValid = true; gTornOff = offset; gTornLen = (uint32_t)len; }
    if ((gMode == M_TAIL || gMode == M_TURN) && !gTailSet && !wasOff && gSim.isPoweredOff && len == SSF_FS_SLOT_PROG_SIZE &&
        (offset % SS) >= SSF_FS_HEADER_REGION &&
        (((offset % SS) - SSF_FS_HEADER_REGION) % SSF_FS_SLOT_REGION) == 0 && data[0] == 0x5a)
    {
        /* All of the slot landed, but its end is weak: the CRC, the last unit, or any more */
        uint32_t from = SSF_FS_SLOT_SIZE - 4u;
        uint32_t how = rnd(3);
        if (how == 0) from = 1u + rnd(SSF_FS_SLOT_SIZE - 4u);
        else if (how == 1) from = SSF_FS_SLOT_PROG_SIZE - SSF_FS_PROGRAM_UNIT;
        memcpy(&gMem[offset], data, len);
        SSFFSSimSetWeak(&gSim, offset + from, len - from);
        gTailSet = true;
        gTailErased = true;
        gTailAt = gOp + 1u + rnd(40);
        gTailChanges = gChanges;
        if (gMode == M_TURN)
        {
            char name[SSF_FS_NAME_MAX_LEN + 1];
            memcpy(name, &data[24], SSF_FS_NAME_MAX_LEN);
            name[SSF_FS_NAME_MAX_LEN] = 0;
            for (gTurnName = 0; gTurnName < gNPool && strcmp(gN[gTurnName].name, name) != 0; gTurnName++) { }
            if (gTurnName == gNPool) gTurnName = -1;
            else
            {
                gTurnOld = gN[gTurnName].cur;
                gTurnNew = (gTurnName == gOpName) ? gOpNew : gTurnOld;
                gTurnReads = 1u + rnd(300);
                gInjected = true;
            }
        }
        tr("TAIL: slot at %u+%u landed but for bytes from %u", offset / SS, offset % SS, from);
    }
    return r;
}

/* ---- read wrapper: weak bits that turn between two reads of one call ---- */
static void applyRevert(void);
bool __real_SSFFSSimRead(void *ctx, uint32_t offset, uint8_t *dataOut, size_t len);
bool __wrap_SSFFSSimRead(void *ctx, uint32_t offset, uint8_t *dataOut, size_t len)
{
    if (!gSim.isPoweredOff && !gSim.isErasing)
    {
        if (gTurnReads > 0 && --gTurnReads == 0)
        {
            gTailErased = !gTailErased;
            if (SSFFSSimSetWeakErased(&gSim, gTailErased))
            {
                tr("TURN: reads %s", gTailErased ? "erased" : "whole");
                gSt.flips++;
                gTurnReads = 1u + ((rnd(2) == 0) ? rnd(30) : rnd(1500));
            }
            else tr("TURN: gone");
        }
        if (gRevertReads > 0 && --gRevertReads == 0 && gRevertScheduled)
        {
            if (gEC[gRevertOff[0] / SS] == gRevertEC) applyRevert();
            else gRevertScheduled = false;
        }
    }
    return __real_SSFFSSimRead(ctx, offset, dataOut, len);
}

bool __real_SSFFSSimEraseStart(void *ctx, uint32_t offset);
bool __wrap_SSFFSSimEraseStart(void *ctx, uint32_t offset)
{
    bool r = __real_SSFFSSimEraseStart(ctx, offset);
    if (r)
    {
        gHdrHits[offset / SS] = 0;
        gSlotCount[offset / SS] = 0;
        if (gWeakOff / SS == offset / SS) gWeakOn = false;
    }
    if (gVerbose > 1) tr("      erase sec %u -> %d%s", offset / SS, r, gSim.isPoweredOff ? " (off)" : "");
    return r;
}

/* ---- content ---- */
static void pattern(uint8_t *out, uint32_t len, uint32_t seed)
{
    uint32_t kind = seed & 7u;
    uint32_t x = seed * 2654435761u + 1u;
    uint32_t i;
    if (kind == 0) { memset(out, 0xff, len); return; }
    if (kind == 1) { memset(out, 0x00, len); return; }
    for (i = 0; i < len; i++)
    {
        x ^= x << 13; x ^= x >> 17; x ^= x << 5;
        out[i] = (uint8_t)(x >> 8);
    }
    if (kind == 2) memset(out, 0xff, len < 40u ? len : 40u);
    /* Mostly 0xFF, in runs: much of the data then leaves its units as erased ones are */
    if (kind == 3) { for (i = 0; i < len; i++) { if (((x >> ((i / 48u) % 32u)) & 1u) || (i % 48u) > 2u) out[i] = 0xff; } }
}
static bool matches(const Cont *c, const uint8_t *buf, size_t len)
{
    if (!c->exists || c->len != len) return false;
    pattern(gPat, c->len, c->seed);
    return memcmp(gPat, buf, len) == 0;
}
static bool contEq(const Cont *a, const Cont *b)
{
    static uint8_t t[BUFSZ];
    if (a->exists != b->exists) return false;
    if (!a->exists) return true;
    if (a->len != b->len) return false;
    pattern(t, a->len, a->seed);
    return matches(b, t, a->len);
}
static void histAdd(Name *nm, uint32_t len, uint32_t seed)
{
    if (nm->nhist == HIST_MAX) { memmove(&nm->hist[0], &nm->hist[1], sizeof(Cont) * (HIST_MAX - 1)); nm->nhist--; }
    nm->hist[nm->nhist].exists = true;
    nm->hist[nm->nhist].len = len;
    nm->hist[nm->nhist].seed = seed;
    nm->nhist++;
}
static int findHist(const Name *nm, const uint8_t *buf, size_t len)
{
    int i;
    for (i = nm->nhist - 1; i >= 0; i--) { if (matches(&nm->hist[i], buf, len)) return i; }
    return -1;
}

static bool isStrict(void)
{
    /* With a sector that never erases, room and outcome estimates do not hold: content checks only */
    if (gBadSector) return false;
    if (gMode == M_CUT || gMode == M_FAIL || gMode == M_NONE || gMode == M_FORGE ||
        gMode == M_TAIL) return true;
    return !gInjected;
}
/* Contents hold strictly, also with a bad sector, a turning slot or after an outage (I6-04) */
static bool isContentStrict(void)
{
    return isStrict() || gMode == M_FAIL || gMode == M_TURN || gMode == M_OUTAGE;
}
static bool isSingleDeviant(void) { return gMode == M_DECAY1; }

static void deviate(int n, const char *what)
{
    gSt.devs++;
    tr("  DEVIATION %s: %s", gN[n].name, what);
    /* Weak bits excuse only a file whose newest record is on them (limits of AR01, AR05) */
    if (gMode == M_WEAK && !(gWeakHit[n] && gWeakSeq[n] >= gSetSeq[n]))
    { fail("WEAKOTHER", "%s (%s): its newest record is not on weak bits", gN[n].name, what); }
    if (isSingleDeviant())
    {
        if (gDeviant < 0) gDeviant = n;
        else if (gDeviant != n)
        { fail("MULTI", "second file damaged: %s (%s); first was %s", gN[n].name, what, gN[gDeviant].name); }
    }
    gN[n].lenient = true;
}

/* ---- verification ---- */
static void verifyName(int n)
{
    Name *nm = &gN[n];
    size_t len = 0xdeadbeef;
    size_t sl = 0;
    SSFFSOutcome_t oc = (SSFFSOutcome_t)99, oc2 = (SSFFSOutcome_t)99;
    bool r, r2;
    size_t i;
    int h;

    memset(gBuf, 0xA5, sizeof(gBuf));
    r = SSFFSReadFile(&gVol, nm->name, gBuf, BUFSZ, &len, &oc);
    if (n == gTurnName)
    {
        /* The weak slot may have turned since: either content is right, and no third one */
        if (r && matches(&gTurnOld, gBuf, len)) nm->cur = gTurnOld;
        else if (r && matches(&gTurnNew, gBuf, len)) nm->cur = gTurnNew;
        else if (!r && oc == SSF_FS_OUTCOME_NOT_FOUND && (!gTurnOld.exists || !gTurnNew.exists)) nm->cur.exists = false;
        /* A slot that read whole and is lost later may take the file with it (limits of AR05) */
        else if (!r && (oc == SSF_FS_OUTCOME_NOT_FOUND || oc == SSF_FS_OUTCOME_CORRUPT || oc == SSF_FS_OUTCOME_AUTH_FAIL)) { tr("  TURN: %s lost", nm->name); nm->cur.exists = false; }
        /* Reclaim may have erased what the change covered while it read whole: an older version is */
        /* left, OK or OLDER_VERSION (decision 23 of the standard)                                 */
        else if (r && (h = findHist(nm, gBuf, len)) >= 0) { tr("  TURN: %s older", nm->name); nm->cur = nm->hist[h]; }
        else fail("TURN", "%s reads %d %s, neither what it held nor the change cut", nm->name, r, ocName(oc));
        nm->hasAlt = false;
        return;
    }
    if (r)
    {
        if (oc != SSF_FS_OUTCOME_OK && oc != SSF_FS_OUTCOME_OLDER_VERSION)
        { fail("API", "read %s true with %s", nm->name, ocName(oc)); }
        if (len > SSF_FS_MAX_FILE_SIZE) { fail("WRONG", "read %s len %zu", nm->name, len); return; }
        for (i = len; i < BUFSZ; i++) { if (gBuf[i] != 0xA5 && gBuf[i] != 0) { /* zeros: the wiped bad newer version (ssffs.md) */ fail(isContentStrict() ? "OVERRUN" : "RESIDUE", "read %s %s len %zu left other bytes in the buffer past len", nm->name, ocName(oc), len); break; } }
        if (matches(&nm->cur, gBuf, len))
        {
            if (oc == SSF_FS_OUTCOME_OLDER_VERSION && !nm->olderOk && isContentStrict() && n != gTurnName)
            { fail("OLDER", "%s reads current content but OLDER_VERSION with no interrupted write", nm->name); nm->olderOk = true; }
        }
        else if (nm->hasAlt && matches(&nm->alt, gBuf, len))
        {
            tr("  resolve %s -> new (len %u)", nm->name, nm->alt.len);
            nm->cur = nm->alt; nm->hasAlt = false; gSetSeq[n] = gNewSeq[n];
            /* With decay an older version, empty too, cannot be told from an empty new one */
            for (i = 0, h = 0; (len == 0) && !isContentStrict() && (i < (size_t)nm->nhist); i++) { if (nm->hist[i].len == 0) h++; }
            nm->olderOk = (oc == SSF_FS_OUTCOME_OLDER_VERSION) && (h > 1);
            if ((oc == SSF_FS_OUTCOME_OLDER_VERSION) && nm->altOlderOk) nm->olderOk = true;
            if ((oc == SSF_FS_OUTCOME_OLDER_VERSION) && (nm->olderOk == false))
            { fail("OLDER", "%s: interrupted new content read as OLDER_VERSION", nm->name); }
        }
        else
        {
            h = findHist(nm, gBuf, len);
            if (h < 0)
            {
                fail("WRONG", "read %s returned %s len %zu with content never written to it (model: %s len %u)",
                     nm->name, ocName(oc), len, nm->cur.exists ? "exists" : "absent", nm->cur.len);
                return;
            }
            if (isContentStrict())
            {
                fail(gFormatResolving ? "FMTMIX" : (nm->cur.exists ? "STALE" : "RESURRECT"), "read %s returned %s with old content len %u seed %u (hist %d of %d; model %s len %u seed %u)",
                     nm->name, ocName(oc), nm->hist[h].len, nm->hist[h].seed, h, nm->nhist,
                     nm->cur.exists ? "exists" : "absent", nm->cur.len, nm->cur.seed);
                nm->cur = nm->hist[h];
                /* A cut Format took the newer version: it stays an older one until it is rewritten */
                if (gFormatResolving && (oc == SSF_FS_OUTCOME_OLDER_VERSION)) nm->olderOk = true;
            }
            else
            {
                if (!nm->cur.exists && !nm->lenient && isSingleDeviant())
                { fail("RESURRECT1", "removed file %s is back (%s, len %u) after one decay event", nm->name, ocName(oc), nm->hist[h].len); }
                deviate(n, nm->cur.exists ? "older content" : "removed file back");
            }
        }
    }
    else
    {
        if (oc == SSF_FS_OUTCOME_NOT_FOUND)
        {
            if (!nm->cur.exists) { /* ok */ }
            else if (nm->hasAlt && !nm->alt.exists)
            {
                tr("  resolve %s -> removed", nm->name);
                nm->cur = nm->alt; nm->hasAlt = false;
                gSetSeq[n] = gNewSeq[n];
            }
            else if (isContentStrict()) { if (!gFormatResolving) dumpVol("LOST"); fail(gFormatResolving ? "FMTMIX" : "LOST", "%s NOT_FOUND, model has len %u seed %u", nm->name, nm->cur.len, nm->cur.seed); nm->cur.exists = false; }
            else deviate(n, "NOT_FOUND");
        }
        else if (oc == SSF_FS_OUTCOME_CORRUPT || oc == SSF_FS_OUTCOME_AUTH_FAIL)
        {
            for (i = 0; i < BUFSZ; i++)
            { if (gBuf[i] != 0xA5 && gBuf[i] != 0) { fail("LEAK", "%s %s but buffer holds data", nm->name, ocName(oc)); break; } }
            if (isContentStrict()) { fail(gFormatResolving ? "FMTMIX" : "CORRUPT", "%s reads %s, model %s len %u", nm->name, ocName(oc), nm->cur.exists ? "exists" : "absent", nm->cur.len); nm->lenient = true; }
            else deviate(n, ocName(oc));
        }
        else fail("API", "read %s false with %s", nm->name, ocName(oc));
    }
    r2 = SSFFSSize(&gVol, nm->name, &sl, &oc2);
    if (r)
    {
        if (!r2 || sl != len || oc2 != oc) fail("SIZE", "%s: Size %d/%zu/%s vs Read %zu/%s", nm->name, r2, sl, ocName(oc2), len, ocName(oc));
        if (len > 0 && rnd(4) == 0)
        {
            size_t small = rnd((uint32_t)len);
            size_t l2 = 0xdeadbeef;
            memset(gBuf, 0xA5, len);
            r2 = SSFFSReadFile(&gVol, nm->name, gBuf, small, &l2, &oc2);
            if (r2 || oc2 != SSF_FS_OUTCOME_BUF_TOO_SMALL || l2 != len)
            { fail("SHORT", "%s short read buf %zu: %d %s len %zu (file %zu)", nm->name, small, r2, ocName(oc2), l2, len); }
            for (i = 0; i < len; i++) { if (gBuf[i] != 0xA5) { fail("SHORT", "%s short read copied data", nm->name); break; } }
        }
    }
    else if (oc == SSF_FS_OUTCOME_NOT_FOUND && r2) fail("SIZE", "%s: Read NOT_FOUND but Size true", nm->name);
}

static void checkList(void)
{
    char name[SSF_FS_NAME_MAX_LEN + 1] = "";
    char prev[SSF_FS_NAME_MAX_LEN + 1] = "";
    bool seen[NPOOL_MAX];
    size_t flen, sl;
    SSFFSOutcome_t oc = (SSFFSOutcome_t)99;
    SSFFSStat_t st;
    int count = 0, model = 0, i;

    memset(seen, 0, sizeof(seen));
    while (SSFFSListNext(&gVol, name, sizeof(name), &flen, &oc))
    {
        if (strcmp(name, prev) <= 0) { fail("LIST", "list not ascending: %s after %s", name, prev); break; }
        strcpy(prev, name);
        for (i = 0; i < gNPool; i++) { if (strcmp(gN[i].name, name) == 0) break; }
        if (i == gNPool) { fail("LIST", "list returned unknown name '%s'", name); break; }
        seen[i] = true;
        if (!SSFFSSize(&gVol, name, &sl, NULL) || sl != flen) fail("LIST", "list len of %s differs from Size", name);
        if (++count > (int)SSF_FS_MAX_FILES) { fail("LIST", "list returns more than MAX_FILES"); break; }
    }
    if (oc != SSF_FS_OUTCOME_NOT_FOUND) fail("LIST", "list ended with %s", ocName(oc));
    for (i = 0; i < gNPool; i++)
    {
        bool ex = SSFFSSize(&gVol, gN[i].name, &sl, NULL);
        if (ex != seen[i]) fail("LIST", "%s: Size says %d, list says %d", gN[i].name, ex, seen[i]);
        if (gN[i].cur.exists) model++;
    }
    SSFFSStat(&gVol, &st);
    if (st.fileCount != count) fail("STAT", "fileCount %u, list %d", st.fileCount, count);
    if (st.maxFiles != SSF_FS_MAX_FILES || st.encrypted != (gEnc != 0)) fail("STAT", "maxFiles/encrypted");
    if (st.freeBytes > st.totalBytes || st.maxWriteBytes > SSF_FS_MAX_FILE_SIZE) fail("STAT", "free %zu total %zu maxw %zu", st.freeBytes, st.totalBytes, st.maxWriteBytes);
    if (isContentStrict() && gTurnName < 0 && count != model) fail("COUNT", "volume has %d files, model %d", count, model);
}

static void verifyAll(bool afterMount)
{
    int i;
    SSFFSStat_t st;

    if (afterMount && gFormatPending)
    {
        /* A cut Format: the old volume or the new empty one */
        SSFFSStat(&gVol, &st);
        if (st.fileCount == 0)
        {
            tr("  format resolved: empty");
            for (i = 0; i < gNPool; i++) { gN[i].cur.exists = false; gN[i].hasAlt = false; gN[i].olderOk = false; }
            /* gRemoved kept: an empty result can be the old volume, its removes awaiting release */
        }
        else { tr("  format resolved: old volume (%u files)", st.fileCount); gFormatResolving = true; }
        gFormatPending = false;
    }
    for (i = 0; i < gNPool; i++) verifyName(i);
    gFormatResolving = false;
    if (afterMount) { for (i = 0; i < gNPool; i++) gN[i].hasAlt = false; }
    checkList();
    /* The test hook wants both header copies equal: a torn erase legitimately breaks that */
    if ((gMode == M_NONE || (gMode == M_CUT && gCutKind == 0)) && !gSim.isErasing)
    {
        if (_SSFFSCheckForTest(&gVol) == false) fail("CHECK", "_SSFFSCheckForTest false");
    }
}

static const uint8_t *keyOpt(void) { return gEnc ? gKey : NULL; }
static size_t keyLen(void) { return gEnc ? SSF_FS_KEY_SIZE : 0; }

/* True if many-decay damage past what ssffs promises to survive explains NOT_FORMATTED (DEVICE  */
/* if no copy reads either): no header copy on flash decodes, and one sector's two copies are    */
/* both written. Seen on 2 sectors, when the other one is blank after an erase. On more sectors  */
/* decay must have hit both copies of that sector since its last erase.                          */
static bool isHeaderDecayed(void)
{
    SSFFSHeader_t hdr;
    const uint8_t *p;
    bool isBothBad = false;
    uint32_t i, c, k, written;

    if (gMode != M_DECAYN || gSt.flips < 2u) return false;
    for (i = 0; i < (uint32_t)gNSec; i++)
    {
        written = 0;
        for (c = 0; c < 2u; c++)
        {
            p = &gMem[i * SS + SSF_FS_HEADER_COPY_OFFSET(c)];
            /* A copy that decodes counts as bad only if a unit of it does not read */
            if (_SSFFSHeaderDecodeForTest(p, SSF_FS_HEADER_PROG_SIZE, &hdr))
            {
                for (k = 0; k < gSim.unreadableCount; k++)
                {
                    if (gSim.unreadable[k] >= (uint32_t)(p - gMem) &&
                        gSim.unreadable[k] < (uint32_t)(p - gMem) + SSF_FS_HEADER_PROG_SIZE) break;
                }
                if (k == gSim.unreadableCount) return false;
            }
            for (k = 0; k < SSF_FS_HEADER_PROG_SIZE && p[k] == 0xffu; k++) { }
            if (k < SSF_FS_HEADER_PROG_SIZE) written++;
        }
        if (written == 2u && (gNSec == 2 || gHdrHits[i] == 3u)) isBothBad = true;
    }
    return isBothBad;
}

static void mountChecked(void)
{
    SSFFSOutcome_t oc = (SSFFSOutcome_t)99;
    memset(&gVol, 0, sizeof(gVol));
    if (SSFFSMount(&gVol, &gSim, (uint16_t)gNSec, keyOpt(), keyLen(), &oc) == false)
    {
        tr("MOUNT -> false %s", ocName(oc));
        if ((oc == SSF_FS_OUTCOME_NOT_FORMATTED || oc == SSF_FS_OUTCOME_DEVICE) &&
            isHeaderDecayed())
        {
            /* The history ends here, as a pass; its counts are not in the summary */
            gRunning = false;
            _exit(0);
        }
        gIgnore = "";   /* Never ignorable: the history cannot go on */
        fail(isContentStrict() ? "MOUNT" : "MOUNTD", "Mount failed: %s", ocName(oc));
    }
    gMounted = true;
    gSt.mounts++;
    gCredit = false;
    gPumped = false;
}

static void applyRevert(void)
{
    uint32_t i, done = 0;
    for (i = 0; i < gRevertN; i++)
    {
        if ((gMem[gRevertOff[i]] & (1u << gRevertBit[i])) == 0)
        { SSFFSSimFlipBit(&gSim, gRevertOff[i], gRevertBit[i]); done++; }
    }
    tr("WEAK: %u torn bit(s) read 1 again at offset %u (sector %u +%u)", done, gRevertOff[0], gRevertOff[0] / SS, gRevertOff[0] % SS);
    gRevertScheduled = false;
    gRevertDone = true;
    if (done) { gInjected = true; gSt.flips += done; }
}

/* After a cut: weak mode may let torn bits read erased again, now or later, or either way. */
static void weakAfterCut(void)
{
    uint32_t cand[4096]; uint8_t cbit[4096];
    uint32_t nc = 0, i, b, variant;

    if (gMode != M_WEAK || gRevertDone || gRevertScheduled || !gTornValid) return;
    for (i = 0; i < gTornLen && nc < 4090; i++)
    {
        uint8_t cleared = (uint8_t)(gPre[i] & (uint8_t)~gMem[gTornOff + i]);
        for (b = 0; b < 8; b++) { if (cleared & (1u << b)) { cand[nc] = gTornOff + i; cbit[nc] = (uint8_t)b; nc++; } }
    }
    if (nc == 0) return;
    weakStart();
    variant = rnd(10);
    gRevertN = 0;
    if (variant < 6)
    { i = rnd(nc); gRevertOff[0] = cand[i]; gRevertBit[0] = cbit[i]; gRevertN = 1; }      /* one bit */
    else
    { for (i = 0; i < nc && gRevertN < 64; i++) { gRevertOff[gRevertN] = cand[i]; gRevertBit[gRevertN] = cbit[i]; gRevertN++; } } /* all (up to 64) */
    gRevertEC = gEC[gRevertOff[0] / SS];
    /* A third of the time they are marginal instead: each read returns them either way (F07) */
    if (rnd(3) == 0)
    {
        uint32_t set = 0;
        for (i = 0; i < gRevertN; i++) { if (SSFFSSimSetMarginal(&gSim, gRevertOff[i], gRevertBit[i])) set++; }
        tr("WEAK: torn program at %u len %u cleared %u bits; %u marginal", gTornOff, gTornLen, nc, set);
        gRevertDone = true;
        if (set) { gInjected = true; gSt.flips += set; }
        return;
    }
    tr("WEAK: torn program at %u len %u cleared %u bits; %u will revert", gTornOff, gTornLen, nc, gRevertN);
    if (rnd(4) == 0) applyRevert();
    else
    {
        /* Between two calls, or half the time between two reads of one */
        gRevertScheduled = true;
        gRevertAt = gOp + 1 + rnd(40);
        if (rnd(2) == 0) { gRevertAt = 0xffffffffu; gRevertReads = 1u + rnd(600); }
    }
}

/* tail mode: the weak end reads whole once a change after the cut voided the slot (before that   */
/* the change it holds may still take effect, AR02); a while later it reads erased again, and so on */
static void tailStep(void)
{
    if (gMode != M_TAIL || !gTailSet || gTailDone || gSim.isErasing) return;
    if (gOp < gTailAt || gChanges == gTailChanges) return;
    gTailErased = !gTailErased;
    gTailDone = !SSFFSSimSetWeakErased(&gSim, gTailErased);
    tr("TAIL: %s", gTailDone ? "gone" : (gTailErased ? "reads erased" : "reads whole"));
    if (!gTailDone) gSt.flips++;
    gTailAt = gOp + 1u + rnd(20);
}

static void recover(void)
{
    gSt.cuts++;
    gSim.readOutageCount = 0;
    tr("  -- power cut; PowerOn + Mount");
    weakAfterCut();
    gTornValid = false;
    SSFFSSimPowerOn(&gSim);
    if (gMounted) { SSFFSUnmount(&gVol); gMounted = false; }
    mountChecked();
    verifyAll(true);
}

/* An excluded sector stays unused until the next Mount: DEVICE may repeat until then */
static bool isExcluded(void)
{
    SSFFSStat_t st;

    if (!gMounted) return false;
    SSFFSStat(&gVol, &st);
    return st.excludedSectors > 0;
}

static bool devOK(void)
{
    SSFFSStat_t st;

    if (gSim.isPoweredOff || gCredit || gBadSector) return true;
    /* An excluded sector stays unused until the next Mount: DEVICE may repeat until then */
    if (gMounted) { SSFFSStat(&gVol, &st); if (st.excludedSectors > 0) return true; }
    if (gMode == M_WEAK || gMode == M_DECAY1 || gMode == M_DECAYN || gMode == M_RDFAULT ||
        gMode == M_TURN || gMode == M_OUTAGE) return gInjected;
    return false;
}

static void dumpVol(const char *why)
{
    int q; SSFFSStat_t st;
    static const char *sn[] = { "?", "DATA", "ERASED", "NEEDS_ERASE", "EXCLUDED", "ERASING" };
    SSFFSStat(&gVol, &st);
    tr("  VOL(%s): active=%u files=%u free=%zu maxw=%zu reclaimable=%zu needsErase=%u excluded=%u simErasing=%d", why, gVol.activeSector,
       st.fileCount, st.freeBytes, st.maxWriteBytes, st.reclaimableBytes, st.needsEraseSectors, st.excludedSectors, gSim.isErasing);
    for (q = 0; q < gNSec; q++)
    { tr("    sector %d: %s slots=%u bottom=%u live=%u erases=%u", q, sn[gVol.sector[q].state <= 5 ? gVol.sector[q].state : 0],
         gVol.sector[q].slotCount, gVol.sector[q].dataBottom, gVol.sector[q].liveBytes, gVol.sector[q].eraseCount); }
    for (q = 0; q < (int)SSF_FS_MAX_FILES; q++)
    { if (gVol.entry[q].flags) tr("    entry %d: '%s' flags=0x%02x curSeq=%llu tombSeq=%llu", q, gVol.entry[q].name, gVol.entry[q].flags, (unsigned long long)gVol.entry[q].current.sequence, (unsigned long long)gVol.entry[q].tombSequence); }
    for (q = 0; q < gNSec; q++)
    {
        uint32_t k, base = (uint32_t)q * SS; SSFFSSlot_t sl;
        tr("    flash sector %d: obsolete units %02x %02x", q, gMem[base + SSF_FS_OBSOLETE_OFFSET(0)], gMem[base + SSF_FS_OBSOLETE_OFFSET(1)]);
        for (k = 0; SSF_FS_HEADER_REGION + (k + 1u) * SSF_FS_SLOT_REGION <= SS && k < 24u; k++)
        {
            const uint8_t *p = &gMem[base + SSF_FS_HEADER_REGION + k * SSF_FS_SLOT_REGION];
            uint32_t z, allff = 1;
            for (z = 0; z < SSF_FS_SLOT_SIZE; z++) { if (p[z] != 0xff) allff = 0; }
            if (allff) continue;
            if (_SSFFSSlotDecodeForTest(p, SSF_FS_SLOT_SIZE, &sl))
                tr("      slot %u: '%s' seq=%llu flags=0x%02x ext %u/%u off=%u len=%u", k, sl.name, (unsigned long long)sl.sequence, sl.flags, sl.extIndex, sl.extCount, sl.offset, sl.length);
            else tr("      slot %u: invalid", k);
        }
    }
}

/* TOO_MANY_FILES conditions ssffs.md states, checked on the index and the flash image (A5-06).  */
/* Held: a name hidden at Mount keeps its entry while a record of it has a status unit that is   */
/* not erased or does not read, so it cannot be voided (FS-44), until reclaim erases that sector.                 */
static bool tmfHeld(void)
{
    int q, e;
    for (e = 0; e < (int)SSF_FS_MAX_FILES; e++)
    {
        if ((gVol.entry[e].flags & SSF_FS_ENTRY_SUSPECT) == 0) continue;
        for (q = 0; q < gNSec; q++)
        {
            uint32_t k, z, base = (uint32_t)q * SS; SSFFSSlot_t sl;
            for (k = 0; SSF_FS_HEADER_REGION + (k + 1u) * SSF_FS_SLOT_REGION <= SS; k++)
            {
                const uint8_t *p = &gMem[base + SSF_FS_HEADER_REGION + k * SSF_FS_SLOT_REGION];
                if (!_SSFFSSlotDecodeForTest(p, SSF_FS_SLOT_SIZE, &sl) || (sl.flags & SSF_FS_SLOT_FLAG_TOMBSTONE) ||
                    strcmp(sl.name, gVol.entry[e].name) != 0) continue;
                for (z = 0; z < SSF_FS_PROGRAM_UNIT; z++) { if (p[SSF_FS_SLOT_PROG_SIZE + z] != 0xff) return true; }
                for (z = 0; z < gSim.unreadableCount; z++)
                {
                    if (gSim.unreadable[z] >= (uint32_t)(p - gMem) + SSF_FS_SLOT_PROG_SIZE &&
                        gSim.unreadable[z] < (uint32_t)(p - gMem) + SSF_FS_SLOT_REGION) return true;
                }
            }
        }
    }
    return false;
}
/* No room: every sector holds data and an entry is held by a deletion record alone, so no       */
/* reclaim can release it until a file is removed (a reclaim whose last program failed).         */
static bool tmfNoRoom(void)
{
    int q, e; bool held = false;
    for (q = 0; q < gNSec; q++) { if (gVol.sector[q].state != SSF_FS_SECTOR_DATA) return false; }
    for (e = 0; e < (int)SSF_FS_MAX_FILES; e++)
    { if ((gVol.entry[e].flags & (SSF_FS_ENTRY_TOMB_NEEDED | SSF_FS_ENTRY_HAS_CURRENT)) == SSF_FS_ENTRY_TOMB_NEEDED) held = true; }
    return held;
}
static const char *tmfClass(const char *other)
{
    /* A sector whose erase keeps failing holds entries through Mount and Reclaim */
    if (gBadSector) return "TMFBADSEC";
    return tmfHeld() ? "TMFHELD" : (tmfNoRoom() ? "TMFNOROOM" : other);
}

/* Flash image: number of sectors holding a valid header, not counting one whose erase is in flight */
static int headersOnFlash(void)
{
    SSFFSHeader_t h; int q, c, n = 0;
    for (q = 0; q < gNSec; q++)
    {
        if (gSim.isErasing && gSim.busyOffset == (uint32_t)q * SS) continue;
        for (c = 0; c < 2; c++)
        { if (_SSFFSHeaderDecodeForTest(&gMem[(uint32_t)q * SS + SSF_FS_HEADER_COPY_OFFSET(c)], SSF_FS_HEADER_SIZE, &h)) { n++; break; } }
    }
    return n;
}

/* After a call that returned with power on: would a power cut right now leave no header? */
static void checkHeaders(const char *after)
{
    if (!isContentStrict() || gSim.isPoweredOff) return;
    if (headersOnFlash() == 0)
    {
        SSFFSOutcome_t oc = (SSFFSOutcome_t)99;
        bool r;
        dumpVol("no header on flash");
        SSFFSSimCutNow(&gSim, SSF_FS_SIM_CUT_TORN);
        SSFFSSimPowerOn(&gSim);
        SSFFSUnmount(&gVol); gMounted = false;
        memset(&gVol, 0, sizeof(gVol));
        r = SSFFSMount(&gVol, &gSim, (uint16_t)gNSec, keyOpt(), keyLen(), &oc);
        gIgnore = "";
        fail("NOHDR", "after %s no sector but the one being erased holds a header (cuts so far %llu, fails fired %llu); torn power cut now and Mount -> %d %s", after,
             (unsigned long long)gSt.cuts, (unsigned long long)gSt.fails, r, ocName(oc));
    }
}

/* ---- ops ---- */
static void opPump(void);
static void settled(int n)
{
    if (n == gTurnName) { tr("TURN: %s settled", gN[n].name); gTurnName = -1; }
}
static bool noteFail(bool wasFailArmed)
{
    if (wasFailArmed && !gSim.isFailArmed) { gCredit = true; gSt.fails++; return true; }
    return false;
}

static void opWrite(int n, uint32_t len, uint32_t seed)
{
    Name *nm = &gN[n];
    SSFFSStat_t st;
    SSFFSOutcome_t oc = (SSFFSOutcome_t)99;
    size_t dummy;
    bool existed, wasFail, r, cut, failFired, clean;
    uint64_t erases0;
    Cont nw;
    int i;

    pattern(gData, len, seed);
    if (getenv("FZDUMP")) dumpVol("pre-write");
    SSFFSStat(&gVol, &st);
    existed = SSFFSSize(&gVol, nm->name, &dummy, NULL);
    wasFail = gSim.isFailArmed;
    erases0 = gSim.counters.erases;
    for (i = 0, gHidden = false, gWasFull = true; i < (int)SSF_FS_MAX_FILES; i++)
    {
        uint8_t fl = gVol.entry[i].flags;
        if (fl == 0) gWasFull = false;
        /* Hidden, or a removed name that becomes so when the call releases its deletion record */
        if ((fl & SSF_FS_ENTRY_SUSPECT) || ((fl & SSF_FS_ENTRY_TOMB_NEEDED) && (fl & SSF_FS_ENTRY_OLDER_VERSION) &&
            ((fl & SSF_FS_ENTRY_HAS_CURRENT) == 0))) gHidden = true;
    }
    gOpName = n; gOpNew.exists = true; gOpNew.len = len; gOpNew.seed = seed;
    histAdd(nm, len, seed);
    r = SSFFSWriteFile(&gVol, nm->name, gData, len, &oc);
    gWriteOutcome = oc;
    gOpName = -1;
    cut = gSim.isPoweredOff;
    if (!cut) gChanges++;
    failFired = noteFail(wasFail);
    clean = !cut && !failFired;
    tr("W %s len=%u seed=%u -> %d %s%s%s  [free=%zu maxw=%zu files=%u]", nm->name, len, seed, r, ocName(oc),
       cut ? " CUT" : "", failFired ? " FAILFIRED" : "", st.freeBytes, st.maxWriteBytes, st.fileCount);
    nw.exists = true; nw.len = len; nw.seed = seed;
    if (r)
    {
        if (oc == SSF_FS_OUTCOME_UNCHANGED)
        {
            if (!nm->lenient && !contEq(&nm->cur, &nw) && !(n == gTurnName && (contEq(&gTurnOld, &nw) || contEq(&gTurnNew, &nw))) && !(nm->hasAlt && contEq(&nm->alt, &nw)))
            { fail("UNCHANGED", "write %s UNCHANGED but model differs", nm->name); }
        }
        else if (oc != SSF_FS_OUTCOME_OK) fail("API", "write true with %s", ocName(oc));
        else
        {
            nm->lenient = false;
            gSetSeq[nm - gN] = gNewSeq[nm - gN];
            nm->olderOk = false;
            if (clean && isStrict() && !gRemoved && len > st.maxWriteBytes)
            { fail("MAXW", "write %s len %u OK but maxWriteBytes was %zu (no removes)", nm->name, len, st.maxWriteBytes); }
            /* A new name with every entry in use may first erase to free one (AR14) */
            if (clean && isStrict() && gPumped && !(gWasFull && !existed) && gSt.fails == 0 && len <= st.freeBytes && st.freeBytes > 0 && gSim.counters.erases != erases0)
            { fail("TIMING", "pumped volume, write %s len %u <= freeBytes %zu started %llu erase(s)", nm->name, len, st.freeBytes,
                   (unsigned long long)(gSim.counters.erases - erases0)); }
        }
        if (n == gTurnName && oc == SSF_FS_OUTCOME_UNCHANGED) { nm->cur = nw; return; }
        settled(n);
        nm->cur = nw; nm->hasAlt = false;
    }
    else
    {
        switch (oc)
        {
        case SSF_FS_OUTCOME_FULL:
            if (clean && isStrict() && !gCredit && !(len > st.maxWriteBytes || (len == 0 && st.maxWriteBytes == 0)))
            {
                /* AR17: a sector whose erase this very call found bad leaves a small volume no reserve; */
                /* on any volume, one left out as programs in it failed before and after its last erase   */
                SSFFSStat_t after;
                bool isFenced = false;
                for (i = 0; i < gNSec; i++)
                {
                    if (gVol.sector[i].state == SSF_FS_SECTOR_EXCLUDED && (gVol.sector[i].marks & SSF_FS_MARK_FAILED) &&
                        (gVol.sector[i].marks & SSF_FS_MARK_FAILED_BEFORE)) isFenced = true;
                }
                SSFFSStat(&gVol, &after);
                /* AR14: a new name with every index entry in use reclaims for an entry first */
                fail(((after.excludedSectors > st.excludedSectors) && (gNSec <= 4 || isFenced)) ? "FULLEXCL" :
                     ((gWasFull && !nm->cur.exists) ? "FULLNAME" :
                      /* AR14: a write of just maxWriteBytes, in whole program units (F5-06) */
                      ((((len + SSF_FS_PROGRAM_UNIT - 1u) / SSF_FS_PROGRAM_UNIT) ==
                        ((st.maxWriteBytes + SSF_FS_PROGRAM_UNIT - 1u) / SSF_FS_PROGRAM_UNIT)) ? "FULLJUST" : "FULL")),
                     "write %s len %u FULL but maxWriteBytes %zu (excluded %u, then %u)", nm->name, len, st.maxWriteBytes,
                     st.excludedSectors, after.excludedSectors);
            }
            break;
        case SSF_FS_OUTCOME_TOO_MANY_FILES:
        {
            /* The index is full, before the call or since a file hidden at Mount read good in it. */
            /* A call that was cut has no outcome to judge                                         */
            SSFFSStat_t s3;
            SSFFSStat(&gVol, &s3);
            if (!cut && !((st.fileCount == SSF_FS_MAX_FILES || s3.fileCount == SSF_FS_MAX_FILES) && !existed))
            {
                static int depth;
                {
                    int q; bool erasing = gSim.isErasing; const char *cl;
                    /* The call itself may have excluded a sector */
                    if (s3.excludedSectors > st.excludedSectors) st.excludedSectors = s3.excludedSectors;
                    for (q = 0; q < gNSec; q++) { if (gVol.sector[q].state == SSF_FS_SECTOR_ERASING) erasing = true; }
                    /* The classes ssffs.md states, each with its condition: an erase in flight, a sector */
                    /* excluded (until the next Mount), a hidden name held, no room to reclaim. Any other */
                    /* is a failure (A5-06), but in the call whose program to void a hidden name failed   */
                    cl = erasing ? "TMFBUSY" : ((st.excludedSectors > 0) ? "TMFEXCL" : tmfClass("TMF"));
                    if (failFired && gHidden && strcmp(cl, "TMF") == 0) cl = "TMFVOID";
                    if (gIsOut && gWasFull && strcmp(cl, "TMF") == 0) cl = "TMFOUT";
                    fail(cl, "write %s TOO_MANY_FILES with %u files (existed %d, erase in flight %d, excluded %u)", nm->name, st.fileCount, existed, erasing, st.excludedSectors);
                }
                if (clean && depth == 0 && isStrict())
                {
                    /* Diagnose: does a full pump cure it? a remount? */
                    SSFFSStat_t s2;
                    depth = 1;
                    opPump();
                    r = SSFFSWriteFile(&gVol, nm->name, gData, len, &oc);
                    SSFFSStat(&gVol, &s2);
                    tr("  TMF retry after pump -> %d %s [files=%u needsErase=%u free=%zu maxw=%zu]", r, ocName(oc), s2.fileCount, s2.needsEraseSectors, s2.freeBytes, s2.maxWriteBytes);
                    if (!r && oc == SSF_FS_OUTCOME_TOO_MANY_FILES && !gSim.isPoweredOff)
                    {
                        dumpVol("TOO_MANY_FILES after pump");
                        fail((s2.excludedSectors > 0) ? "TMFPUMPX" : tmfClass("TMFPUMP"), "write %s still TOO_MANY_FILES with %u files after pumping Reclaim dry (cuts so far %llu, fails fired %llu)", nm->name, s2.fileCount, (unsigned long long)gSt.cuts, (unsigned long long)gSt.fails);
                        /* A failure still armed could exclude a sector again: disarm it, so */
                        /* what fails now is not cured by Mount                              */
                        gSim.isFailArmed = false;
                        SSFFSUnmount(&gVol); gMounted = false; mountChecked();
                        dumpVol("right after remount");
                        r = SSFFSWriteFile(&gVol, nm->name, gData, len, &oc);
                        tr("  TMF retry after remount -> %d %s", r, ocName(oc));
                        if (!r && oc == SSF_FS_OUTCOME_TOO_MANY_FILES) { dumpVol("TOO_MANY_FILES after remount"); fail(tmfClass("TMFMOUNT"), "write %s still TOO_MANY_FILES after remount", nm->name); }
                    }
                    if (r) { nm->cur = nw; nm->hasAlt = false; nm->olderOk = false; }
                    else if (gSim.isPoweredOff) { nm->alt = nw; nm->hasAlt = true; nm->olderOk = true; depth = 0; recover(); return; }
                    depth = 0;
                    return;
                }
            }
            break;
        }
        case SSF_FS_OUTCOME_DEVICE:
            if (!devOK()) fail("DEVICE", "write %s DEVICE with no injected fault", nm->name);
            gCredit = false;
            if (!cut && gInjected && !isExcluded()) gDevOutcomes++;
            nm->olderOk = true;
            break;
        default:
            fail("API", "write false with %s", ocName(oc));
        }
        if (cut || (oc == SSF_FS_OUTCOME_DEVICE && gIsOut)) { nm->alt = nw; nm->hasAlt = true; nm->olderOk = true; nm->altOlderOk = gIsOut; }
        /* A try that failed may leave a part of its record, and the next find no room (J1-04) */
        if (failFired || gBadSector || gIsOut) nm->olderOk = true;
        /* So may one that found no room, where a fault left less of it (ssffs.md, FULL) */
        if ((oc == SSF_FS_OUTCOME_FULL) && (gInjected || (gSt.fails > 0))) nm->olderOk = true;
    }
    gPumped = false;
    if (cut) recover(); else checkHeaders("WriteFile");
}

/* Returns true if a record of name holds a status unit that a cut left half programmed: some   */
/* bit cleared but fewer than the 2 that mark it void, or unreadable (FS-44). Remove cannot void */
/* it again (a unit is programmed once between erases), so it is FULL until reclaim moves the    */
/* record (FS-36 limit).                                                                         */
static bool isHalfVoid(const char *name)
{
    int q;
    for (q = 0; q < gNSec; q++)
    {
        uint32_t k, base = (uint32_t)q * SS;
        uint8_t state = gVol.sector[q].state;
        if ((state != SSF_FS_SECTOR_DATA) && (state != SSF_FS_SECTOR_NEEDS_ERASE)) continue;
        for (k = 0; k < gVol.sector[q].slotCount; k++)
        {
            const uint8_t *p = &gMem[base + SSF_FS_HEADER_REGION + k * SSF_FS_SLOT_REGION];
            uint32_t j, cleared = 0;
            SSFFSSlot_t sl;
            uint8_t b;
            if (!_SSFFSSlotDecodeForTest(p, SSF_FS_SLOT_SIZE, &sl) || (sl.flags & SSF_FS_SLOT_FLAG_TOMBSTONE) ||
                (strcmp(sl.name, name) != 0)) continue;
            for (j = 0; j < SSF_FS_PROGRAM_UNIT; j++)
            { for (b = (uint8_t)~p[SSF_FS_SLOT_PROG_SIZE + j]; b != 0; b &= (uint8_t)(b - 1u)) cleared++; }
            if (cleared == 1u) return true;
            for (j = 0; j < gSim.unreadableCount; j++)
            {
                uint32_t at = base + SSF_FS_HEADER_REGION + k * SSF_FS_SLOT_REGION + SSF_FS_SLOT_PROG_SIZE;
                if ((gSim.unreadable[j] >= at) && (gSim.unreadable[j] < at + SSF_FS_PROGRAM_UNIT)) return true;
            }
        }
    }
    return false;
}

static void opRemove(int n)
{
    Name *nm = &gN[n];
    SSFFSStat_t st;
    SSFFSOutcome_t oc = (SSFFSOutcome_t)99;
    bool wasFail, r, cut, failFired;

    wasFail = gSim.isFailArmed;
    gOpName = n; gOpNew.exists = false;
    r = SSFFSRemove(&gVol, nm->name, &oc);
    gOpName = -1;
    cut = gSim.isPoweredOff;
    if (!cut) gChanges++;
    failFired = noteFail(wasFail);
    tr("RM %s -> %d %s%s%s", nm->name, r, ocName(oc), cut ? " CUT" : "", failFired ? " FAILFIRED" : "");
    if (r)
    {
        if (oc == SSF_FS_OUTCOME_NOT_FOUND)
        { if (isContentStrict() && nm->cur.exists && !nm->hasAlt && n != gTurnName) fail("RMNF", "remove %s NOT_FOUND but model has it", nm->name); }
        else if (oc == SSF_FS_OUTCOME_OK)
        { if (isContentStrict() && !nm->cur.exists && !nm->hasAlt && n != gTurnName) fail("RMOK", "remove %s OK but model has no such file", nm->name); gRemoved = true; }
        else fail("API", "remove true with %s", ocName(oc));
        /* NOT_FOUND wrote nothing: the weak slot may still turn */
        if (oc == SSF_FS_OUTCOME_OK) settled(n);
        nm->cur.exists = false; nm->hasAlt = false; nm->olderOk = false; nm->lenient = false;
        gSetSeq[nm - gN] = gNewSeq[nm - gN];
    }
    else
    {
        SSFFSStat(&gVol, &st);
        if (oc == SSF_FS_OUTCOME_FULL)
        {
            if (!cut && isStrict() && st.excludedSectors == 0)
            {
                dumpVol("remove FULL");
                fail((isHalfVoid(nm->name) || gSt.fails > 0) ? "RMFULL" : "RMFULLSOUND", "remove %s FULL with no excluded sector (cuts so far %llu, fails fired %llu)", nm->name, (unsigned long long)gSt.cuts, (unsigned long long)gSt.fails);
                opPump();
                if (!gSim.isPoweredOff && gMounted)
                {
                    r = SSFFSRemove(&gVol, nm->name, &oc);
                    tr("  RM retry after pump -> %d %s", r, ocName(oc));
                    if (!r && oc == SSF_FS_OUTCOME_FULL)
                    {
                        dumpVol("remove FULL after pump");
                        if (isHalfVoid(nm->name)) fail("RMHALFVOID", "remove %s still FULL after pumping Reclaim dry: a record's status unit is half programmed", nm->name);
                        else fail("RMFULLPUMP", "remove %s still FULL after pumping Reclaim dry", nm->name);
                        SSFFSUnmount(&gVol); gMounted = false; mountChecked();
                        r = SSFFSRemove(&gVol, nm->name, &oc);
                        tr("  RM retry after remount -> %d %s", r, ocName(oc));
                        if (!r && oc == SSF_FS_OUTCOME_FULL)
                        {
                            dumpVol("remove FULL after remount");
                            if (isHalfVoid(nm->name)) fail("RMHALFVOID", "remove %s still FULL after remount: a record's status unit is half programmed", nm->name);
                            else fail("RMFULLMOUNT", "remove %s still FULL after remount", nm->name);
                        }
                    }
                    if (r) { nm->cur.exists = false; nm->hasAlt = false; nm->olderOk = false; gRemoved = true; }
                    cut = gSim.isPoweredOff;
                }
            }
        }
        else if (oc == SSF_FS_OUTCOME_DEVICE)
        { if (!devOK()) fail("DEVICE", "remove %s DEVICE with no injected fault", nm->name); gCredit = false; if (!cut && gInjected && !isExcluded()) gDevOutcomes++; }
        else fail("API", "remove false with %s", ocName(oc));
        if (cut || (oc == SSF_FS_OUTCOME_DEVICE && gIsOut)) { nm->alt.exists = false; nm->hasAlt = true; }
    }
    gPumped = false;
    if (cut) recover(); else checkHeaders("Remove");
}

/* One Reclaim call; returns moreWork (false on error or cut). */
static bool opReclaim(bool quiet)
{
    SSFFSOutcome_t oc = (SSFFSOutcome_t)99;
    bool more = false, wasFail, r, cut, failFired;
    uint64_t rf0 = gSim.counters.readFaults;

    wasFail = gSim.isFailArmed;
    r = SSFFSReclaim(&gVol, &more, &oc);
    cut = gSim.isPoweredOff;
    failFired = noteFail(wasFail);
    if (!quiet || cut || failFired || !r) tr("RECLAIM -> %d %s more=%d%s%s", r, ocName(oc), more, cut ? " CUT" : "", failFired ? " FAILFIRED" : "");
    if (r) { if (oc != SSF_FS_OUTCOME_OK && oc != SSF_FS_OUTCOME_UNCHANGED) fail("API", "reclaim true with %s", ocName(oc)); }
    else
    {
        if (oc != SSF_FS_OUTCOME_DEVICE) fail("API", "reclaim false with %s", ocName(oc));
        else if (!devOK()) fail("DEVICE", "reclaim DEVICE with no injected fault");
        gCredit = false;
        if (!cut && gInjected && !isExcluded()) gDevOutcomes++;
        if (more) fail("API", "reclaim false but moreWork true");
        more = false;
    }
    /* A read fault in the call can hide the work its moreWork check then finds: ssffs.md */
    if (oc == SSF_FS_OUTCOME_UNCHANGED && more && (gSim.counters.readFaults == rf0))
        fail("API", "reclaim UNCHANGED but moreWork true");
    gPumped = false;
    if (cut) { recover(); return false; }
    checkHeaders("Reclaim");
    return r && more;
}

static void opPump(void)
{
    uint32_t i;
    bool more = true;
    uint32_t mounts = (uint32_t)gSt.mounts;
    int dev0 = gDevOutcomes;
    tr("PUMP");
    for (i = 0; more && i < 5000u; i++) more = opReclaim(true);
    if (more) { fail("PUMP", "Reclaim still reports moreWork after 5000 calls"); return; }
    if (mounts == gSt.mounts && dev0 == gDevOutcomes) gPumped = true;
}

static void newSalt(uint8_t *salt) { int i; for (i = 0; i < (int)SSF_FS_SALT_SIZE; i++) salt[i] = (uint8_t)rnd(256); }

static void opFormat(bool initial)
{
    uint8_t salt[SSF_FS_SALT_SIZE];
    SSFFSOutcome_t oc = (SSFFSOutcome_t)99;
    bool r = false, cut = false, wasFail;
    int tries, i;

    if (gMounted) { SSFFSUnmount(&gVol); gMounted = false; }
    for (tries = 0; tries < 8; tries++)
    {
        if (tries >= 3 || initial) { gSim.isCutArmed = false; gSim.isFailArmed = false; }
        newSalt(salt);
        wasFail = gSim.isFailArmed;
        r = SSFFSFormat(&gSim, (uint16_t)gNSec, keyOpt(), keyLen(), gEnc ? salt : NULL, &oc);
        cut = gSim.isPoweredOff;
        noteFail(wasFail);
        tr("FORMAT -> %d %s%s", r, ocName(oc), cut ? " CUT" : "");
        if (r) break;
        if (cut) break;
        if (oc != SSF_FS_OUTCOME_DEVICE) fail("API", "format false with %s", ocName(oc));
        else if (!gCredit) fail("DEVICE", "format DEVICE with no injected fault");
        gCredit = false;
    }
    if (r)
    {
        for (i = 0; i < gNPool; i++) { gN[i].cur.exists = false; gN[i].hasAlt = false; gN[i].olderOk = false; gN[i].lenient = false; }
        memset(gNewSeq, 0, sizeof(gNewSeq));
        memset(gSetSeq, 0, sizeof(gSetSeq));
        memset(gWeakHit, 0, sizeof(gWeakHit));
        gRemoved = false;
        gFormatPending = false;
        if (cut) { gSt.cuts++; SSFFSSimPowerOn(&gSim); }
        mountChecked();
        verifyAll(true);
    }
    else if (cut)
    {
        gFormatPending = (tries == 0);
        if (tries > 0) { for (i = 0; i < gNPool; i++) { gN[i].alt.exists = false; gN[i].hasAlt = true; } }
        gSt.cuts++;
        tr("  -- power cut in Format; PowerOn + Mount");
        SSFFSSimPowerOn(&gSim);
        gTornValid = false;
        if (tries > 0)
        {
            /* A failed Format followed by a cut one: the doc only says format again */
            newSalt(salt);
            gSim.isCutArmed = false; gSim.isFailArmed = false;
            r = SSFFSFormat(&gSim, (uint16_t)gNSec, keyOpt(), keyLen(), gEnc ? salt : NULL, &oc);
            tr("FORMAT(again) -> %d %s", r, ocName(oc));
            if (!r) fail("FORMAT", "format with no fault failed: %s", ocName(oc));
            for (i = 0; i < gNPool; i++) { gN[i].cur.exists = false; gN[i].hasAlt = false; gN[i].olderOk = false; }
            gRemoved = false;
            gFormatPending = false;
        }
        mountChecked();
        verifyAll(true);
    }
    else fail("FORMAT", "format failed 8 times");
}

static void fixCRC(uint8_t *rec, uint32_t size)
{
    uint32_t crc = SSFCRC32(rec, size - 4u, SSF_CRC32_INITIAL);
    int b;
    for (b = 0; b < 4; b++) rec[size - 4u + (uint32_t)b] = (uint8_t)(crc >> (8 * b));
}

/* What someone who writes the flash without the key can add to an unmounted volume. None of it may */
/* show: sector i held k slots and data down to bottom, and another data sector is left untouched.  */
static void forge(uint32_t i, uint32_t k, uint32_t bottom)
{
    uint8_t *sec = &gMem[i * SS];
    uint32_t pos = SSF_FS_HEADER_REGION + k * SSF_FS_SLOT_REGION;
    uint32_t j, c, at;
    SSFFSSlot_t sl;
    uint8_t enc[SSF_FS_SLOT_PROG_SIZE];

    /* An empty sector's header: any field but the version, in both copies */
    if (k == 0 && rnd(2) == 0)
    {
        at = 5u + rnd(SSF_FS_HEADER_SIZE - 4u - 5u);
        for (c = 0; c < 2u; c++)
        {
            sec[SSF_FS_HEADER_COPY_OFFSET(c) + at] ^= (uint8_t)(1u << (at & 7u));
            fixCRC(&sec[SSF_FS_HEADER_COPY_OFFSET(c)], SSF_FS_HEADER_SIZE);
        }
        tr("FORGE header sector %u byte %u", i, at);
        return;
    }
    if (pos + 2u * SSF_FS_SLOT_REGION > bottom) return;
    /* A genuine record in another place */
    if (rnd(3) == 0)
    {
        j = rnd((uint32_t)gNSec);
        c = rnd(1u + rnd(6));
        if (j == i && c == k) return;
        memmove(&sec[pos], &gMem[j * SS + SSF_FS_HEADER_REGION + c * SSF_FS_SLOT_REGION], SSF_FS_SLOT_PROG_SIZE);
        tr("FORGE sector %u slot %u is a copy of sector %u slot %u", i, k, j, c);
        return;
    }
    /* A new deletion record, or version with its data, of a name in use or not */
    memset(&sl, 0, sizeof(sl));
    memcpy(sl.name, gN[rnd((uint32_t)gNPool)].name, sizeof(sl.name));
    sl.sequence = (rnd(4) == 0) ? 0xfffffffffffffffeull : 1u + rnd(5000);
    sl.extCount = 1;
    if (rnd(2) == 0) sl.flags = SSF_FS_SLOT_FLAG_TOMBSTONE;
    else
    {
        sl.length = (uint16_t)(1u + rnd(bottom - pos - SSF_FS_SLOT_REGION - SSF_FS_PROGRAM_UNIT));
        sl.offset = (bottom - sl.length) / SSF_FS_PROGRAM_UNIT * SSF_FS_PROGRAM_UNIT;
        for (j = 0; j < sl.length; j++) sec[sl.offset + j] = (uint8_t)rnd(256);
        sl.extCRC = SSFCRC32(&sec[sl.offset], sl.length, SSF_CRC32_INITIAL);
        sl.fileCRC = sl.extCRC;
    }
    _SSFFSSlotEncodeForTest(&sl, enc, sizeof(enc));
    if (rnd(2) == 0) { for (j = 0; j < SSF_FS_TAG_SIZE; j++) enc[SSF_FS_SLOT_TAG_AT + j] = (uint8_t)rnd(256); fixCRC(enc, SSF_FS_SLOT_SIZE); }
    memcpy(&sec[pos], enc, sizeof(enc));
    if (sl.flags && rnd(2) == 0) memcpy(&sec[pos + SSF_FS_SLOT_REGION], enc, sizeof(enc));
    tr("FORGE sector %u slot %u name %s flags %u seq %llu len %u", i, k, sl.name, sl.flags, (unsigned long long)sl.sequence, sl.length);
}

static void opRemount(void)
{
    SSFFSOutcome_t oc = (SSFFSOutcome_t)99;
    uint32_t i = 0, j, k = 0, bottom = 0;
    bool isForge = false;
    tr("REMOUNT");
    if (gMode == M_FORGE)
    {
        i = rnd((uint32_t)gNSec);
        for (j = 0; j < (uint32_t)gNSec; j++)
        { if (j != i && gVol.sector[j].state == SSF_FS_SECTOR_DATA) isForge = (gVol.sector[i].state == SSF_FS_SECTOR_DATA); }
        k = gVol.sector[i].slotCount;
        bottom = gVol.sector[i].dataBottom;
    }
    SSFFSUnmount(&gVol); gMounted = false;
    if (isForge) forge(i, k, bottom);
    if (isStrict() && rnd(6) == 0)
    {
        /* Wrong key / missing key / key on a plain volume */
        memset(&gVol, 0, sizeof(gVol));
        if (gEnc)
        {
            if (SSFFSMount(&gVol, &gSim, (uint16_t)gNSec, gWrongKey, SSF_FS_KEY_SIZE, &oc) || oc != SSF_FS_OUTCOME_KEY)
            { gIgnore = ""; fail("KEY", "mount with wrong key: %s", ocName(oc)); }
            /* With no key a forged header cannot be told from a genuine one, so it may not fit */
            if (SSFFSMount(&gVol, &gSim, (uint16_t)gNSec, NULL, 0, &oc) ||
                (oc != SSF_FS_OUTCOME_KEY && !(gMode == M_FORGE && oc == SSF_FS_OUTCOME_MISMATCH)))
            { gIgnore = ""; fail("KEY", "mount with no key: %s", ocName(oc)); }
        }
#if SSF_FS_ENABLE_ENCRYPTION == 1
        else
        {
            if (SSFFSMount(&gVol, &gSim, (uint16_t)gNSec, gKey, SSF_FS_KEY_SIZE, &oc) || oc != SSF_FS_OUTCOME_KEY)
            { gIgnore = ""; fail("KEY", "mount of plain volume with key: %s", ocName(oc)); }
        }
#endif
    }
    mountChecked();
    verifyAll(true);
}

static uint32_t clipLen(int64_t v)
{
    if (v < 0) v = 0;
    if (v > (int64_t)SSF_FS_MAX_FILE_SIZE) v = SSF_FS_MAX_FILE_SIZE;
    return (uint32_t)v;
}

static uint32_t pickLen(void)
{
    uint32_t M = SSF_FS_MAX_FILE_SIZE;
    uint32_t r = rnd(100);
    SSFFSStat_t st;
    int64_t tag = gEnc ? 16 : 0;

    if (gFlavour == 0) { if (r < 80) return rnd(48); if (r < 90) return clipLen(rnd(300)); }
    else if (gFlavour == 1) { if (r < 40) return clipLen(rnd(300)); if (r < 70) return rnd(M / 4u + 1u); if (r < 85) return rnd(M + 1u); }
    else { if (r < 45) return rnd(M + 1u); if (r < 70) return clipLen(rnd(1000)); if (r < 80) return rnd(M / 2u + 1u); }
    SSFFSStat(&gVol, &st);
    switch (rnd(22))
    {
    case 0: return 0;
    case 1: return 1;
    case 2: return clipLen((int64_t)SSF_FS_PROGRAM_UNIT - 1);
    case 3: return clipLen(SSF_FS_PROGRAM_UNIT);
    case 4: return clipLen(SSF_FS_PROGRAM_UNIT + 1);
    case 5: return clipLen((int64_t)SSF_FS_MIN_EXTENT - 1 - tag);
    case 6: return clipLen((int64_t)SSF_FS_MIN_EXTENT - tag);
    case 7: return clipLen((int64_t)SSF_FS_MIN_EXTENT + 1 - tag);
    case 8: return clipLen((int64_t)SSF_FS_EXTENT_MAX_LEN - 1 - tag);
    case 9: return clipLen((int64_t)SSF_FS_EXTENT_MAX_LEN - tag);
    case 10: return clipLen((int64_t)SSF_FS_EXTENT_MAX_LEN + 1 - tag);
    case 11: return M - 1u;
    case 12: return M;
    case 13: case 14: return clipLen((int64_t)st.maxWriteBytes);
    case 15: return clipLen((int64_t)st.maxWriteBytes + 1);
    case 16: return clipLen((int64_t)st.maxWriteBytes - 1);
    case 17: case 18: return clipLen((int64_t)st.freeBytes);
    case 19: return clipLen((int64_t)st.freeBytes + 1);
    case 20: return clipLen((int64_t)st.freeBytes - 1);
    default: return clipLen(2 * (int64_t)SSF_FS_EXTENT_MAX_LEN - tag);
    }
}

static int pickName(bool wantExisting, bool wantMissing)
{
    int tries, n = (int)rnd((uint32_t)gNPool);
    for (tries = 0; tries < 12; tries++)
    {
        n = (int)rnd((uint32_t)gNPool);
        if (wantExisting && !gN[n].cur.exists) continue;
        if (wantMissing && gN[n].cur.exists) continue;
        break;
    }
    return n;
}

/* Picks a flash offset by class: 0 header region, 1 slots in use, 2 next slot positions, 3 gap, 4 data, 5 anywhere */
static uint32_t pickOffset(int cls, int *clsOut)
{
    uint32_t i = rnd((uint32_t)gNSec);
    uint32_t base = i * SS;
    const SSFFSSector_t *sec = &gVol.sector[i];
    uint32_t slotsEnd = SSF_FS_HEADER_REGION + (uint32_t)sec->slotCount * SSF_FS_SLOT_REGION;
    uint32_t bottom = sec->dataBottom;
    bool isData = (sec->state == SSF_FS_SECTOR_DATA) && (slotsEnd <= SS) && (bottom <= SS) && (bottom >= slotsEnd);

    *clsOut = cls;
    if (cls == 0) return base + rnd(SSF_FS_HEADER_REGION);
    if (isData)
    {
        if (cls == 1 && sec->slotCount > 0) return base + SSF_FS_HEADER_REGION + rnd((uint32_t)sec->slotCount * SSF_FS_SLOT_REGION);
        if (cls == 2 && slotsEnd + 2u * SSF_FS_SLOT_REGION <= bottom) return base + slotsEnd + rnd(2u * SSF_FS_SLOT_REGION);
        if (cls == 3 && bottom > slotsEnd) return base + slotsEnd + rnd(bottom - slotsEnd);
        if (cls == 4 && bottom < SS) return base + bottom + rnd(SS - bottom);
    }
    *clsOut = 5;
    return base + rnd(SS);
}

/* Notes decay that lands in a header copy, for isHeaderDecayed() */
static void noteHeaderHit(uint32_t off)
{
    uint32_t c = (off % SS) / SSF_FS_HEADER_PROG_SIZE;
    if (c < 2u) gHdrHits[off / SS] |= (uint8_t)(1u << c);
}

static void injectFlip(int cls)
{
    int c;
    uint32_t off = pickOffset(cls, &c);
    uint8_t bit = (uint8_t)rnd(8);
    bool to0 = (gMem[off] & (1u << bit)) != 0;
    if (to0 && gSim.decayedCount >= SSF_FS_SIM_MAX_DECAYED) return;
    SSFFSSimFlipBit(&gSim, off, bit);
    noteHeaderHit(off);
    gInjected = true; gSt.flips++;
    tr("FLIP sector %u +%u bit %u (%s, class %d; slots %u bottom %u state %u)", off / SS, off % SS, bit, to0 ? "1->0" : "0->1", c,
       gVol.sector[off / SS].slotCount, gVol.sector[off / SS].dataBottom, gVol.sector[off / SS].state);
}

static void injectUnreadable(int cls)
{
    int c;
    uint32_t off = pickOffset(cls, &c);
    if (SSFFSSimSetUnreadable(&gSim, off))
    { noteHeaderHit(off); gInjected = true; gSt.flips++; tr("UNREADABLE sector %u +%u (class %d)", off / SS, off % SS, c); }
}

static void inject(void)
{
    uint32_t k;
    int kind;

    tailStep();
    if (gRevertScheduled && gOp >= gRevertAt)
    {
        if (gEC[gRevertOff[0] / SS] == gRevertEC && !gSim.isErasing) applyRevert();
        else { gRevertScheduled = false; tr("WEAK: revert dropped (sector erased)"); }
    }
    if (gMode == M_CUT || gMode == M_FAIL || gMode == M_WEAK || gMode == M_DECAYN || gMode == M_FORGE ||
        ((gMode == M_TAIL || gMode == M_TURN) && !gTailSet) || gMode == M_OUTAGE)
    {
        uint32_t period = (gMode == M_CUT || gMode == M_WEAK || gMode == M_FORGE || gMode == M_TAIL || gMode == M_TURN || gMode == M_OUTAGE) ? 12u : (gMode == M_FAIL ? 30u : 60u);
        if (!gSim.isCutArmed && rnd(period) == 0)
        {
            k = (rnd(4) == 0) ? rnd(60) : rnd(7);
            kind = (gCutKind == CUT_ANY) ? (int)rnd((uint32_t)CUT_ANY) : gCutKind;
            if (gMode == M_WEAK && !gRevertDone && !gRevertScheduled) kind = (int)SSF_FS_SIM_CUT_TORN + (int)rnd(2);
            SSFFSSimCutAt(&gSim, k, (SSFFSSimCut_t)kind);
            tr("ARM cut at +%u kind %d", k, kind);
        }
    }
    /* One fail history in four has a sector that from some step on never erases (A5-06); drawn */
    /* from the seed alone, so the other histories keep their steps                             */
    if (gMode == M_FAIL && (gSeed % 4u) == 3u && gOp == 40u + (uint32_t)(gSeed % 97u) && !gBadSector)
    {
        uint32_t bs = (uint32_t)((gSeed / 4u) % (uint64_t)gNSec);
        (void)SSFFSSimSetBadErase(&gSim, bs * SS);
        gBadSector = true;
        tr("sector %u never erases again", bs);
    }
    /* Another one in four has a program unit whose programs always fail from some step on */
    /* (A1-02); the same oracle as with the sector                                         */
    if (gMode == M_FAIL && (gSeed % 4u) == 1u && gOp == 40u + (uint32_t)(gSeed % 97u) && !gBadSector)
    {
        bool isDead;
        uint32_t bu = (uint32_t)((gSeed * 2654435761ull) % ((uint64_t)gNSec * SS));
        /* Half of them hit a header or the start of a slot, where the volume could stop for good */
        if ((gSeed / 8u) % 2u == 0)
        {
            uint32_t at = bu % SS;
            bu -= at;
            if ((gSeed / 16u) % 2u == 0) bu += at % SSF_FS_HEADER_REGION;
            else bu += SSF_FS_HEADER_REGION + ((at % 4u) * SSF_FS_SLOT_REGION);
        }
        bu -= bu % SSF_FS_PROGRAM_UNIT;
        /* Half fail torn, half with nothing landing (J1-02, J1-03) */
        isDead = ((gSeed / 4u) % 2u != 0);
        (void)SSFFSSimSetBadProgramKind(&gSim, bu, isDead ? SSF_FS_SIM_FAIL_CLEAN : SSF_FS_SIM_FAIL_TORN);
        gBadSector = true;
        tr("the unit at %u never programs again%s", bu, isDead ? ", nothing lands" : "");
    }
    if (gMode == M_FAIL)
    {
        if (!gSim.isFailArmed && rnd(10) == 0)
        {
            k = (rnd(4) == 0) ? rnd(60) : rnd(7);
            kind = (int)rnd((uint32_t)SSF_FS_SIM_FAIL_MAX);
            SSFFSSimFailKindAt(&gSim, k, (SSFFSSimFail_t)kind);
            tr("ARM fail at +%u kind %d", k, kind);
        }
    }
    if (gMode == M_DECAY1 && (int)gOp == gForceFlipAt)
    {
        if (gForceClass >= 10) injectUnreadable(gForceClass - 10);
        else injectFlip(gForceClass);
    }
    if (gMode == M_DECAYN)
    {
        if (rnd(25) == 0) injectFlip((int)rnd(6));
        if (rnd(120) == 0) injectUnreadable((int)rnd(6));
    }
    if (gMode == M_RDFAULT && !gSim.isReadFaultArmed && rnd(8) == 0)
    {
        int c;
        uint32_t off = pickOffset((int)rnd(6), &c);
        k = rnd(4);
        kind = (int)rnd(2);
        gSim.isReadFaultArmed = false;
        (void)SSFFSSimReadFaultAdd(&gSim, off, k, (SSFFSSimReadFault_t)kind, (uint8_t)rnd(8));
        /* A third of the time one or two more, each in a place of its own */
        if (rnd(3) == 0)
        {
            uint32_t more;
            for (more = 1u + rnd(2); more > 0; more--)
            {
                int c2;
                uint32_t off2 = pickOffset((int)rnd(6), &c2);
                (void)SSFFSSimReadFaultAdd(&gSim, off2, rnd(4), (SSFFSSimReadFault_t)rnd(2), (uint8_t)rnd(8));
                tr("ARM another readfault sector %u +%u", off2 / SS, off2 % SS);
            }
        }
        gInjected = true; gSt.flips++;
        tr("ARM readfault sector %u +%u read +%u kind %s (class %d)", off / SS, off % SS, k, kind ? "FLIP" : "FAIL", c);
    }
}

/* outage mode: one call with reads that fail for a while, from some read on. Nothing may be lost  */
/* by it (AR19, AR20): a change may give DEVICE and show or not, after that contents are strict   */
static void opOutage(void)
{
    uint32_t start = (rnd(2) == 0) ? rnd(30) : rnd(400);
    uint32_t len = (rnd(2) == 0) ? 1u + rnd(6) : 1u + rnd(300);
    uint32_t what = rnd(4), seed, i;
    int n = pickName(rnd(2) == 0, false);
    SSFFSOutcome_t oc = (SSFFSOutcome_t)99;
    bool isLeft;

    tr("OUTAGE at read +%u for %u, op %u", start, len, what);
    gInjected = true; gSt.flips++;
    gIsOut = true;
    if (what == 3u)
    {
        SSFFSUnmount(&gVol); gMounted = false;
        memset(&gVol, 0, sizeof(gVol));
        SSFFSSimReadOutageAt(&gSim, start, len);
        gMounted = SSFFSMount(&gVol, &gSim, (uint16_t)gNSec, keyOpt(), keyLen(), &oc);
        gSim.readOutageCount = 0;
        tr("MOUNT in an outage -> %d %s", gMounted, ocName(oc));
        if (!gMounted && oc != SSF_FS_OUTCOME_DEVICE) fail("OUTMOUNT", "Mount in an outage: %s", ocName(oc));
        gIsOut = false;
        if (gMounted)
        {
            gSt.mounts++;
            for (i = rnd(3); i > 0; i--) opWrite(pickName(false, false), pickLen(), (uint32_t)rnd64());
        }
        else mountChecked();
    }
    else
    {
        seed = (uint32_t)rnd64();
        i = pickLen();
        SSFFSSimReadOutageAt(&gSim, start, len);
        if (what == 0u) opWrite(n, i, seed);
        else if (what == 1u) opRemove(n);
        else (void)opReclaim(false);
        gSim.readOutageCount = 0;
        gIsOut = false;
    }
    for (isLeft = false, i = 0; i < (uint32_t)gNPool; i++) { if (gN[i].hasAlt) isLeft = true; }
    if (isLeft || rnd(2) == 0) opRemount();
    else verifyAll(false);
}

/* One bad sector or unit does not stop a volume of 4 sectors or more: small writes may fail at    */
/* first, or find it full, but not give DEVICE for ever (AR17; J1-01 and J1-02), in half of the    */
/* histories with a Mount before each (J1-04). Nor FULL (K1-01, K5-03), with files that need no    */
/* more than half of the sectors but two: STUCK on 8 sectors of 4 KB, where it was never seen;     */
/* elsewhere it is a rare limit (ssffs.md, AR17; M1-03): STUCKFULL. In half of the histories of    */
/* few files they all stay, as on a device in use (M5-07)                                          */
static void checkGoesOn(void)
{
    int n = 0, i, dev = 0, full = 0;
    uint32_t live = 0;
    const uint32_t most = (uint32_t)(gNSec - 2) * (SSF_FS_SECTOR_SIZE / 2u);
    if (!gBadSector || gNSec < 4) return;
    while (n < gNPool - 1 && !gN[n].cur.exists) n++;
    if (!gN[n].cur.exists) n = 0;
    tr("GOES ON");
    /* A full volume whose reserve is the bad sector has nowhere to reclaim to: make room first */
    for (i = 0; i < gNPool; i++)
    { if (gN[i].cur.exists) live += gN[i].cur.len + (2u * SSF_FS_SLOT_REGION); }
    for (i = 0; ((live > most) || ((gSeed / 8u) % 2u == 0)) && (i < 6 * gNPool); i++)
    {
        if ((i % gNPool) == n || !gN[i % gNPool].cur.exists) continue;
        opRemove(i % gNPool);
        (void)opReclaim(false);
    }
    for (live = 0, i = 0; i < gNPool; i++)
    { if (gN[i].cur.exists) live += gN[i].cur.len + (2u * SSF_FS_SLOT_REGION); }
    for (i = 0; i < 40; i++)
    {
        if ((gSeed / 4u) % 2u == 0) opRemount();
        opWrite(n, 8u + (uint32_t)(i & 1), (uint32_t)rnd64());
        dev = (gWriteOutcome == SSF_FS_OUTCOME_DEVICE) ? dev + 1 : 0;
        full = ((gWriteOutcome == SSF_FS_OUTCOME_FULL) && (live <= most)) ? full + 1 : 0;
        (void)opReclaim(false);
    }
    if (dev >= 20) { dumpVol("stuck"); fail("STUCK", "the last %d of 40 small writes gave DEVICE (live %u)", dev, live); }
    if (full >= 20)
    {
        dumpVol("stuck");
        fail(((gNSec >= 8) && (SSF_FS_SECTOR_SIZE >= 4096u)) ? "STUCK" : "STUCKFULL",
             "the last %d of 40 small writes gave FULL (live %u)", full, live);
    }
}

static void makeNames(void)
{
    int i;
    gNPool = (int)SSF_FS_MAX_FILES + 3;
    if (gNPool > NPOOL_MAX) gNPool = NPOOL_MAX;
    memset(gN, 0, sizeof(gN));
    for (i = 0; i < gNPool; i++)
    {
        if (i % 5 == 0) snprintf(gN[i].name, sizeof(gN[i].name), "%c", "abcdefghijklmnop"[i / 5]);
        else if (i % 5 == 1) snprintf(gN[i].name, sizeof(gN[i].name), "n%02d-ABCDEFGHIJK", i);
        else if (i % 5 == 2) snprintf(gN[i].name, sizeof(gN[i].name), "Z_%d.cfg", i);
        else snprintf(gN[i].name, sizeof(gN[i].name), "f%02d", i);
    }
}

static void history(void)
{
    uint8_t simSeed[SSF_PRNG_ENTROPY_SIZE];
    uint32_t busy, r, i;
    int n, modelCount;

    /* Hashed: rnd64() adds the same constant, so seed s + 1 would be seed s, one draw on */
    gRng = gSeed * 0x9e3779b97f4a7c15ull + 0x1234567ull + (uint64_t)gMode * 1000003ull;
    gRng = rnd64();
    for (i = 0; i < SSF_FS_KEY_SIZE; i++) { gKey[i] = (uint8_t)(i * 7 + 1); gWrongKey[i] = (uint8_t)(i * 7 + 2); }
    makeNames();
    memset(&gSim, 0, sizeof(gSim));
    SSFFSSimInit(&gSim, gMem, sizeof(gMem), (uint16_t)gNSec, SS, SSF_FS_PROGRAM_UNIT, gEC);
    SSFFSSimTrackUnits(&gSim, gUnits, sizeof(gUnits));
    gBadSector = false;
    memset(simSeed, 0, sizeof(simSeed));
    memcpy(simSeed, &gSeed, sizeof(gSeed));
    SSFFSSimSetSeed(&gSim, simSeed, sizeof(simSeed));
    /* Every other seed a marginal bit holds one value for a power cycle (A1-06) */
    SSFFSSimSetMarginalHold(&gSim, (gSeed & 1u) == 0);
    busy = (rnd(3) == 0) ? 1u + rnd(4) : 0u;
    gFlavour = (int)rnd(3);
    if (gForceBusy >= 0) busy = (uint32_t)gForceBusy;
    if (gForceFlavour >= 0) gFlavour = gForceFlavour;
    if (gForceFlipAt < 0) gForceFlipAt = (int)(10u + rnd((uint32_t)(gNOps > 20 ? gNOps - 10 : 10)));
    if (gForceClass < 0) { gForceClass = (int)rnd(6); if (rnd(6) == 0) gForceClass += 10; }
    tr("HISTORY cfg=%s mode=%s nsec=%d enc=%d cutkind=%d seed=%llu nops=%d busy=%u flavour=%d PU=%u SS=%u MAXFILES=%u MAXFILE=%u",
       CFG_NAME, modeNames[gMode], gNSec, gEnc, gCutKind, (unsigned long long)gSeed, gNOps, busy, gFlavour,
       (unsigned)SSF_FS_PROGRAM_UNIT, (unsigned)SS, (unsigned)SSF_FS_MAX_FILES, (unsigned)SSF_FS_MAX_FILE_SIZE);
    SSFFSSimSetEraseBusy(&gSim, busy);
    opFormat(true);

    for (gOp = 0; gOp < (uint32_t)gNOps; gOp++)
    {
        gSt.ops++;
        inject();
        if (gMode == M_OUTAGE && rnd(8) == 0) opOutage();
        modelCount = 0;
        for (n = 0; n < gNPool; n++) { if (gN[n].cur.exists) modelCount++; }
        r = rnd(1000);
        if (r < 520)
        {
            uint32_t len, seed;
            uint32_t pick = rnd(100);
            /* Full table: prefer a new name (TOO_MANY_FILES, or a swap after a remove) */
            if (modelCount >= (int)SSF_FS_MAX_FILES) n = pickName(pick < 50, pick >= 50 && pick < 80);
            else n = pickName(pick < 35, pick >= 35 && pick < 80);
            if (gN[n].cur.exists && rnd(8) == 0) { len = gN[n].cur.len; seed = gN[n].cur.seed; }
            else { len = pickLen(); seed = (uint32_t)rnd64(); }
            opWrite(n, len, seed);
        }
        else if (r < 650)
        {
            n = pickName(rnd(10) < 8, false);
            opRemove(n);
            /* Name swap at a full table (FS-4): remove one, create another, sometimes remount */
            if (gMounted && modelCount >= (int)SSF_FS_MAX_FILES && rnd(2) == 0)
            {
                n = pickName(false, true);
                opWrite(n, rnd(40), (uint32_t)rnd64());
                if (rnd(2) == 0) opRemount();
            }
        }
        else if (r < 730) { n = pickName(true, false); tr("READ %s", gN[n].name); verifyName(n); }
        else if (r < 810) (void)opReclaim(false);
        else if (r < 860) opPump();
        else if (r < 920) opRemount();
        else if (r < 960) { tr("VERIFY"); verifyAll(false); }
        else if (r < 975 && (gMode == M_CUT || gMode == M_FAIL || gMode == M_WEAK || gMode == M_DECAYN ||
                              gMode == M_FORGE || ((gMode == M_TAIL || gMode == M_TURN) && !gTailSet) || gMode == M_OUTAGE))
        {
            int kind = (gCutKind == CUT_ANY) ? (int)rnd((uint32_t)CUT_ANY) : gCutKind;
            tr("CUTNOW kind %d (erasing=%d)", kind, gSim.isErasing);
            SSFFSSimCutNow(&gSim, (SSFFSSimCut_t)kind);
            recover();
        }
        else if (r < 980 && (gMode == M_CUT || gMode == M_FAIL) && !gBadSector) opFormat(false);
        else { tr("CHECKLIST"); checkList(); }
        if ((gOp % 37u) == 36u) { tr("VERIFY(periodic)"); verifyAll(false); }
    }
    /* Final: no more injections; remount, verify, pump dry, verify */
    gSim.isCutArmed = false; gSim.isFailArmed = false; gSim.isReadFaultArmed = false;
    gTurnReads = 0; gRevertReads = 0;
    gOp = (uint32_t)gNOps;
    tr("FINAL");
    SSFFSUnmount(&gVol); gMounted = false;
    mountChecked();
    verifyAll(true);
    opPump();
    verifyAll(false);
    checkGoesOn();
    SSFFSUnmount(&gVol); gMounted = false;
    mountChecked();
    verifyAll(true);
    if (isSingleDeviant() && gInjected && gDevOutcomes > 6) fail("DEVSTORM", "%d DEVICE outcomes after one decay event", gDevOutcomes);
    /* A cut that found the simulator's table of unreadable units full was weaker than asked */
    if (gSim.counters.unreadableDropped != 0)
    {
        fail("DROPPED", "%llu unreadable marks of cuts dropped",
             (unsigned long long)gSim.counters.unreadableDropped);
    }
    gSt.erases = gSim.counters.erases;
    gSt.programs = gSim.counters.programs;
}

int main(int argc, char **argv)
{
    uint64_t seedStart = 1, count = 1, s;
    Stats tot;
    int c, i, failures = 0, asserts = 0, crashes = 0;

    while ((c = getopt(argc, argv, "m:s:e:k:S:n:o:vi:d:F:C:B:L:")) != -1)
    {
        switch (c)
        {
        case 'm': for (i = 0; i < 11; i++) { if (strcmp(optarg, modeNames[i]) == 0) gMode = (Mode_t)i; } break;
        case 's': gNSec = atoi(optarg); break;
        case 'e': gEnc = atoi(optarg); break;
        case 'k': gCutKind = atoi(optarg); break;
        case 'S': seedStart = strtoull(optarg, NULL, 10); break;
        case 'n': count = strtoull(optarg, NULL, 10); break;
        case 'o': gNOps = atoi(optarg); break;
        case 'v': gVerbose++; break;
        case 'i': gIgnore = optarg; break;
        case 'd': gOutDir = optarg; break;
        case 'F': gForceFlipAt = atoi(optarg); break;
        case 'C': gForceClass = atoi(optarg); break;
        case 'B': gForceBusy = atoi(optarg); break;
        case 'L': gForceFlavour = atoi(optarg); break;
        default: return 3;
        }
    }
    if (gCutKind < 0 || gCutKind > CUT_ANY) { fprintf(stderr, "bad cut kind\n"); return 3; }
    if (gNSec < 2 || gNSec > (int)MAXSEC || gNSec > (int)SSF_FS_MAX_SECTORS) { fprintf(stderr, "bad sector count\n"); return 3; }
#if SSF_FS_ENABLE_ENCRYPTION == 0
    if (gEnc) { fprintf(stderr, "encryption not compiled in\n"); return 3; }
#endif
    memset(&tot, 0, sizeof(tot));
    for (s = seedStart; s < seedStart + count; s++)
    {
        int fd[2];
        pid_t pid;
        int status;
        Stats st;

        if (pipe(fd) != 0) return 3;
        fflush(stdout);
        pid = fork();
        if (pid == 0)
        {
            close(fd[0]);
            gSeed = s;
            atexit(onExit);
            gRunning = true;
            history();
            gRunning = false;
            if (write(fd[1], &gSt, sizeof(gSt)) != (ssize_t)sizeof(gSt)) _exit(4);
            fflush(stdout);
            _exit(0);
        }
        close(fd[1]);
        memset(&st, 0, sizeof(st));
        if (read(fd[0], &st, sizeof(st)) == (ssize_t)sizeof(st))
        {
            tot.ops += st.ops; tot.cuts += st.cuts; tot.fails += st.fails; tot.flips += st.flips;
            tot.devs += st.devs; tot.warns += st.warns; tot.mounts += st.mounts;
            tot.erases += st.erases; tot.programs += st.programs;
        }
        close(fd[0]);
        waitpid(pid, &status, 0);
        if (WIFEXITED(status) && WEXITSTATUS(status) == 0) continue;
        if (WIFEXITED(status) && WEXITSTATUS(status) == 2) failures++;
        else if (WIFEXITED(status) && WEXITSTATUS(status) == 1) asserts++;
        else
        {
            crashes++;
            printf("FAIL CRASH     cfg=%s mode=%s nsec=%d enc=%d k=%d seed=%llu: status 0x%x (sanitizer or signal)\n",
                   CFG_NAME, modeNames[gMode], gNSec, gEnc, gCutKind, (unsigned long long)s, status);
        }
    }
    printf("SUMMARY cfg=%s mode=%s nsec=%d enc=%d k=%d seeds=%llu..%llu nops=%d hist=%llu okops=%llu cuts=%llu failsfired=%llu decays=%llu deviations=%llu warns=%llu mounts=%llu erases=%llu programs=%llu FAILURES=%d ASSERTS=%d CRASHES=%d\n",
           CFG_NAME, modeNames[gMode], gNSec, gEnc, gCutKind, (unsigned long long)seedStart,
           (unsigned long long)(seedStart + count - 1), gNOps, (unsigned long long)count,
           (unsigned long long)tot.ops, (unsigned long long)tot.cuts, (unsigned long long)tot.fails,
           (unsigned long long)tot.flips, (unsigned long long)tot.devs, (unsigned long long)tot.warns,
           (unsigned long long)tot.mounts, (unsigned long long)tot.erases, (unsigned long long)tot.programs,
           failures, asserts, crashes);
    return (failures || asserts || crashes) ? 1 : 0;
}
