/* --------------------------------------------------------------------------------------------- */
/* fsrfuzz: random histories of ssffsr calls on ssffssim, each result checked against a model of */
/* what the log may hold. Built and run by tools/fsfuzz/run.sh, which lists the options. The     */
/* library is unmodified; the linker wraps SSFAESCTRBegin() to check that no (key, counter       */
/* block) is used twice, and the simulator's program and erase to see which op a cut hit.        */
/* --------------------------------------------------------------------------------------------- */
#include <stdio.h>
#include <stdlib.h>
#include <stdarg.h>
#include <string.h>
#include <stdint.h>
#include <stdbool.h>
#include <time.h>
#include "ssfport.h"
#include "ssffsr.h"
#include "ssffssim.h"
#include "ssfaesctr.h"
#define FSC_WRAP_FSR
#include "../../unittest/_storage/fs_contract.h"   /* Every call checked against its doc row (C01) */

#define RA   ((uint32_t)SSF_FSR_RECORD_AREA)
#define SS   ((uint32_t)SSF_FSR_SECTOR_SIZE)
#define PU   ((uint32_t)SSF_FSR_PROGRAM_UNIT)
#define MAXREC ((uint32_t)SSF_FSR_MAX_RECORD)
#define NCONS ((int)SSF_FSR_MAX_CONSUMERS)
#define MAXSECT 6
#define ENC_BUILD (SSF_FSR_ENABLE_ENCRYPTION == 1)

/* Modes */
#define M_CLEAN 1   /* cuts only */
#define M_FAIL  2   /* cuts + program/erase failures */
#define M_EXACT 3   /* cuts + single decay events judged by blast radius */
#define M_CHAOS 4   /* everything, safety checks only */

/* ------------------------------------------------------------------------------------------ */
static uint64_t g_seed; static int g_mode = M_CLEAN; static bool g_verbose; static long g_opNo;
static uint64_t g_rng;
static uint8_t *g_mem; static uint8_t *g_units; static SSFFSSim_t g_sim; static SSFFSRVol_t g_vol; static bool g_mounted;
static uint16_t g_n;
static bool g_done; static bool g_failed; static bool g_inDecay; static bool g_everUnenc; static bool g_lastLenient = true; static bool g_strictCur; static bool g_strictDD;

/* stats */
static uint64_t s_hist, s_ops, s_cuts, s_failsFired, s_mounts, s_appOk, s_appFail, s_opens, s_enc,
                s_decay, s_verifies, s_resets, s_formats, s_svc, s_recsRead, s_pendLanded,
                s_mountFailNF, s_mountFailKey, s_mountFailDev, s_doubleDev, s_wrongKeyChk,
                s_corrupt, s_authfail, s_lost, s_movedNoRec, s_lastNotEnd, s_keySingle, s_corruptNoMove, s_resetLanded, s_fmtLanded, s_blastLost, s_softCur,
                s_badSect;

#define TR_N 400
static char g_tr[TR_N][200]; static long g_trc;
static void T(const char *fmt, ...)
{
    va_list ap; char *p = g_tr[g_trc % TR_N];
    int k = snprintf(p, 200, "%ld: ", g_opNo);
    va_start(ap, fmt); vsnprintf(p + k, 200 - (size_t)k, fmt, ap); va_end(ap);
    if (g_verbose) { printf("%s\n", p); fflush(stdout); }
    g_trc++;
}
static void DumpTrace(void)
{
    long i, from = (g_trc > TR_N) ? g_trc - TR_N : 0;
    if (g_verbose) return;
    printf("--- last %ld trace lines ---\n", g_trc - from);
    for (i = from; i < g_trc; i++) printf("%s\n", g_tr[i % TR_N]);
}
static void Config(void)
{
    printf("config: PU=%u SS=%u MAXREC=%u CONS=%d ENC=%d WORK=%u n=%u mode=%d seed=%llu op=%ld\n",
           PU, SS, MAXREC, NCONS, (int)ENC_BUILD, (unsigned)SSF_FSR_WORK_BUF_SIZE, g_n, g_mode,
           (unsigned long long)g_seed, g_opNo);
}
#define FAIL(...) do { g_failed = true; printf("FAIL: "); printf(__VA_ARGS__); printf("\n"); \
    Config(); DumpTrace(); fflush(stdout); exit(2); } while (0)
#define CHECK(c, ...) do { if (!(c)) FAIL(__VA_ARGS__); } while (0)

/* An outcome outside the call's doc row, or one that disagrees with the result (C01) */
static void FSContractFail(const char *call, bool result, int outcome)
{
    FAIL("CONTRACT %s returned %s with outcome %d, not in its doc row", call,
         result ? "true" : "false", outcome);
}
static void AtExit(void)
{
    if (g_done || g_failed) return;
    printf("FAIL: exit without completion (library or simulator assert above?)\n");
    Config(); DumpTrace(); fflush(stdout);
}

static uint64_t R64(void)
{
    g_rng ^= g_rng >> 12; g_rng ^= g_rng << 25; g_rng ^= g_rng >> 27;
    return g_rng * 2685821657736338717ull;
}
static uint32_t rnd(uint32_t n) { return n ? (uint32_t)((R64() >> 20) % n) : 0; }
static uint64_t Mix(uint64_t x)
{ x ^= x >> 33; x *= 0xff51afd7ed558ccdull; x ^= x >> 33; x *= 0xc4ceb9fe1a85ec53ull; x ^= x >> 33;
  return x; }

/* ------------------------------------------------------------------------------------------ */
/* Payloads: a function of serial and length                                                  */
static void Gen(uint32_t serial, uint16_t len, uint8_t *out)
{
    uint64_t s = Mix(g_seed * 0x9E3779B97F4A7C15ull + serial) | 1u; uint16_t i;
    for (i = 0; i < len; i++) { s ^= s << 13; s ^= s >> 7; s ^= s << 17; out[i] = (uint8_t)(s >> 24); }
}
static bool Match(uint32_t serial, uint16_t len, const uint8_t *buf, size_t blen)
{
    static uint8_t tmp[65536];
    if (blen != len) return false;
    Gen(serial, len, tmp);
    return memcmp(tmp, buf, len) == 0;
}
static uint32_t FSize(uint32_t len, bool enc)
{ uint32_t c = enc ? 24u : 4u; return ((8u + len + c + PU - 1u) / PU) * PU; }

/* ------------------------------------------------------------------------------------------ */
/* Model                                                                                      */
typedef struct { uint64_t off; uint32_t serial; uint32_t fsize; long openIdx; uint32_t pos;
                 uint16_t len; uint16_t sector; bool lost; bool seen; } Rec;
#define MAXRECS 200000
static Rec *g_recs; static long g_first, g_nrec;
static uint32_t g_serial;
static uint64_t g_cur[4];                 /* model cursors */
static long g_openCount; static uint16_t g_prevHead; static long g_sectOpen[MAXSECT];
static uint64_t g_prevStart, g_prevEnd, g_maxEnd;
/* A failed Append or Service moved the end past its record, and no record was written since: */
/* the next Mount may end the log before that record, at g_backFloor or above (LR04's limit)   */
static bool g_backOk; static uint64_t g_backFloor;
static void BackNote(uint64_t endBefore)
{
    SSFFSRStat_t st;
    SSFFSRStat(&g_vol, &st);
    if ((st.endOffset > endBefore) && !g_backOk) { g_backOk = true; g_backFloor = endBefore; }
}

typedef struct { uint32_t serial; uint16_t len; } PApp;
static PApp g_pApp[4096]; static int g_npApp;          /* since last mount */
static PApp *g_everP; static int g_nEverP, g_capEverP;  /* all history (modes 3,4) */
typedef struct { int c; uint64_t through; } PSvc;
static PSvc g_pSvc[4096]; static int g_npSvc;
static bool g_pReset; static uint64_t g_pResetFloor;
typedef struct { bool active; int key; uint64_t threshold; } PFmt;
static PFmt g_pf;
static int g_silentOut;
static bool g_isBad;                      /* Sector g_badSect never erases again (F7-03) */
static uint16_t g_badSect;
static bool g_fmtHurt;                    /* A Format that failed may have passed one over */

/* keys */
static uint8_t g_keys[3][32]; static int g_key = -1;     /* -1 = unencrypted */
static uint8_t g_lastSalt[16]; static bool g_keyHistoryMixed; static int g_prevKey = -2;
static uint32_t g_mountCtr;

/* ever acked: offset -> (serial, len), multimap */
typedef struct { uint64_t off; uint32_t serial; uint16_t len; bool used; } EA;
#define EA_CAP (1u << 17)
static EA *g_ea;
static void EAAdd(uint64_t off, uint32_t serial, uint16_t len)
{
    uint32_t h = (uint32_t)Mix(off) & (EA_CAP - 1u);
    while (g_ea[h].used) h = (h + 1u) & (EA_CAP - 1u);
    g_ea[h].used = true; g_ea[h].off = off; g_ea[h].serial = serial; g_ea[h].len = len;
}
static bool EAMatch(uint64_t off, const uint8_t *buf, size_t len)
{
    uint32_t h = (uint32_t)Mix(off) & (EA_CAP - 1u);
    for (; g_ea[h].used; h = (h + 1u) & (EA_CAP - 1u))
    { if ((g_ea[h].off == off) && Match(g_ea[h].serial, g_ea[h].len, buf, len)) return true; }
    return false;
}
static void EverPAdd(uint32_t serial, uint16_t len)
{
    if (g_nEverP == g_capEverP)
    { g_capEverP = g_capEverP ? g_capEverP * 2 : 1024;
      g_everP = realloc(g_everP, (size_t)g_capEverP * sizeof(PApp)); }
    g_everP[g_nEverP].serial = serial; g_everP[g_nEverP].len = len; g_nEverP++;
}
static bool EverPMatch(const uint8_t *buf, size_t len)
{
    int i;
    for (i = g_nEverP - 1; i >= 0; i--)
    { if ((g_everP[i].len == len) && Match(g_everP[i].serial, g_everP[i].len, buf, len)) return true; }
    return false;
}
/* cursor history (modes 3,4) */
static uint64_t *g_ch[4]; static int g_nch[4], g_capch[4];
static void CHAdd(int c, uint64_t v)
{
    if (g_nch[c] == g_capch[c])
    { g_capch[c] = g_capch[c] ? g_capch[c] * 2 : 256;
      g_ch[c] = realloc(g_ch[c], (size_t)g_capch[c] * sizeof(uint64_t)); }
    g_ch[c][g_nch[c]++] = v;
}
static bool CHHas(int c, uint64_t v)
{ int i; for (i = g_nch[c] - 1; i >= 0; i--) { if (g_ch[c][i] == v) return true; } return false; }

static long LowerBound(uint64_t off)
{
    long lo = g_first, hi = g_nrec;
    while (lo < hi) { long mid = (lo + hi) / 2; if (g_recs[mid].off < off) lo = mid + 1; else hi = mid; }
    return lo;
}
static bool Strict(void) { return (g_mode == M_CLEAN) || (g_mode == M_FAIL); }

/* ------------------------------------------------------------------------------------------ */
/* Nonce recorder: every (key, counter block) the library starts a CTR stream with in a write */
static bool g_inWrite;
typedef struct { uint8_t key[32]; uint8_t iv[16]; bool used; } NE;
#define NE_CAP (1u << 16)
static NE *g_ne; static uint32_t g_nne;
void __real_SSFAESCTRBegin(SSFAESCTRContext_t *ctx, const uint8_t *key, size_t keyLen,
                           const uint8_t *iv);
void __wrap_SSFAESCTRBegin(SSFAESCTRContext_t *ctx, const uint8_t *key, size_t keyLen,
                           const uint8_t *iv)
{
    if (g_inWrite)
    {
        uint64_t hh = 1469598103934665603ull; uint32_t h; int i; uint64_t a = 0, b;
        uint64_t w = (MAXREC + 15u) / 16u + 1u;
        CHECK(keyLen == 32, "CTR key length %zu", keyLen);
        for (i = 0; i < 32; i++) hh = (hh ^ key[i]) * 1099511628211ull;
        for (i = 0; i < 8; i++) hh = (hh ^ iv[i]) * 1099511628211ull;
        for (i = 8; i < 16; i++) a = (a << 8) | iv[i];
        h = (uint32_t)Mix(hh) & (NE_CAP - 1u);
        for (; g_ne[h].used; h = (h + 1u) & (NE_CAP - 1u))
        {
            if ((memcmp(g_ne[h].key, key, 32) != 0) || (memcmp(g_ne[h].iv, iv, 8) != 0)) continue;
            b = 0; for (i = 8; i < 16; i++) b = (b << 8) | g_ne[h].iv[i];
            CHECK(((a - b) >= w) && ((b - a) >= w),
                  "NONCE REUSE: counter block seq/pos %02x%02x%02x%02x/%02x%02x%02x%02x nonce "
                  "%016llx vs %016llx under one key", iv[0], iv[1], iv[2], iv[3], iv[4], iv[5],
                  iv[6], iv[7], (unsigned long long)a, (unsigned long long)b);
        }
        CHECK(g_nne < NE_CAP / 2u, "nonce table full");
        g_ne[h].used = true; memcpy(g_ne[h].key, key, 32); memcpy(g_ne[h].iv, iv, 16); g_nne++;
        s_enc++;
    }
    __real_SSFAESCTRBegin(ctx, key, keyLen, iv);
}

/* ------------------------------------------------------------------------------------------ */
static const char *OC(SSFFSROutcome_t o)
{
    static const char *n[] = { "OK", "UNCHANGED", "END", "BUF_TOO_SMALL", "LOST", "CORRUPT",
                               "AUTH_FAIL", "DEVICE", "NOT_FORMATTED", "MISMATCH", "KEY" };
    return ((int)o >= 0 && (int)o < 11) ? n[o] : "?";
}
static bool Off(void) { return g_sim.isPoweredOff; }

/* The program or erase the last cut hit with some effect; length 0 if none */
static uint32_t g_cutOff, g_cutLen;
bool __real_SSFFSSimProgram(void *ctx, uint32_t offset, const uint8_t *data, size_t len);
bool __wrap_SSFFSSimProgram(void *ctx, uint32_t offset, const uint8_t *data, size_t len);
bool __wrap_SSFFSSimProgram(void *ctx, uint32_t offset, const uint8_t *data, size_t len)
{
    bool wasOff = Off(), ok = __real_SSFFSSimProgram(ctx, offset, data, len);
    if (!wasOff && Off() && (g_sim.cutKind != SSF_FS_SIM_CUT_CLEAN))
    { g_cutOff = offset; g_cutLen = (uint32_t)len; }
    return ok;
}
bool __real_SSFFSSimEraseStart(void *ctx, uint32_t offset);
bool __wrap_SSFFSSimEraseStart(void *ctx, uint32_t offset);
bool __wrap_SSFFSSimEraseStart(void *ctx, uint32_t offset)
{
    bool wasOff = Off(), ok = __real_SSFFSSimEraseStart(ctx, offset);
    if (!wasOff && Off() && (g_sim.cutKind != SSF_FS_SIM_CUT_CLEAN)) { g_cutOff = offset; g_cutLen = SS; }
    return ok;
}
static bool Enc(void) { return g_vol.encrypted; }

/* Reader context with model position */
typedef struct { SSFFSRReader_t r; uint64_t known; int devRun; bool valid; bool gap; } RC;

/* Sector opens a record outlives: a bad sector next to open costs one more, the one after it */
static long MaxAge(void)
{ return (long)(g_n - 2) - ((g_isBad && (g_badSect == ((g_vol.head + 1u) % g_n))) ? 1 : 0); }

/* Past a bad sector an open erases the oldest one while its records still show; cut there, they  */
/* may be damaged. From idx, the first model record that is not one of those                     */
static bool Aged(long i) { return (g_openCount - g_recs[i].openIdx) > MaxAge(); }
static long SkipAged(const RC *rc, long idx)
{ while (rc->gap && (idx < g_nrec) && Aged(idx)) idx++; return idx; }
typedef struct { uint64_t off; long midx; uint16_t len; uint32_t pserial; } Got;
static Got *g_got; static long g_ngot;
static uint8_t g_buf[65536]; static SSFFSRReader_t g_rb;

static void RCInit(RC *rc, SSFFSRFrom_t from, uint8_t c)
{
    SSFFSRReaderInit(&g_vol, &rc->r, from, c);
    rc->known = SSFFSRTell(&rc->r); rc->devRun = 0; rc->valid = true; rc->gap = false;
}

/* One ReadRecord with checks. atMount: an unknown trailing record may be a pending append.  */
static SSFFSROutcome_t StepRead(RC *rc, Got *g, bool atMount)
{
    SSFFSRStat_t st; SSFFSROutcome_t oc; size_t len; uint64_t t0, t1; bool ok;
    size_t expectLen = 0; size_t bs; uint8_t *b; long idx; int guard = 0;

    for (;;)
    {
        CHECK(++guard < 20, "reader makes no progress (BUF_TOO_SMALL/DEVICE loop)");
        t0 = SSFFSRTell(&rc->r); g_rb = rc->r;
        bs = (expectLen || rnd(4)) ? MAXREC : (rnd(3) ? rnd(MAXREC) : 0);
        b = bs ? malloc(bs) : NULL;
        if (bs) memset(b, 0xA5, bs);
        len = 0xdeadu; oc = SSF_FSR_OUTCOME_MAX;
        ok = SSFFSRReadRecord(&g_vol, &rc->r, b, bs, &len, &oc);
        t1 = SSFFSRTell(&rc->r);
        CHECK(ok == (oc == SSF_FSR_OUTCOME_OK), "ReadRecord ret %d outcome %s", ok, OC(oc));
        if (oc == SSF_FSR_OUTCOME_BUF_TOO_SMALL)
        {
            size_t i;
            CHECK((len > bs) && (len <= MAXREC) && (t1 >= t0), "BUF_TOO_SMALL len %zu bs %zu", len, bs);
            if (t1 != t0) s_movedNoRec++;
            for (i = 0; i < bs; i++) CHECK(b[i] == 0xA5, "BUF_TOO_SMALL touched the buffer");
            CHECK(expectLen == 0, "BUF_TOO_SMALL with a full-size buffer");
            expectLen = len; free(b);
            continue;
        }
        if (oc == SSF_FSR_OUTCOME_DEVICE)
        {
            free(b);
            CHECK(!Strict() || (g_sim.unreadableCount > 0), "ReadRecord DEVICE without any read fault");
            CHECK((t1 >= t0) && (len == 0), "DEVICE moved the reader back or gave a length");
            if (t1 != t0) s_movedNoRec++;
            rc->devRun++;
            if (rc->devRun == 2) { s_doubleDev++; T("  DOUBLE DEVICE from one reader at tell %llu", (unsigned long long)t1);
                                   CHECK(!g_strictDD, "two DEVICE in a row from one reader"); }
            CHECK(rc->devRun < 6, "ReadRecord DEVICE %d times in a row", rc->devRun);
            continue;
        }
        rc->devRun = 0;
        break;
    }
    SSFFSRStat(&g_vol, &st);
    if (oc == SSF_FSR_OUTCOME_OK)
    {
        uint32_t fs = FSize((uint32_t)len, Enc());
        CHECK((len >= 1) && (len <= bs), "OK with len %zu bufSize %zu", len, bs);
        CHECK(t1 >= t0 + fs, "OK moved the reader by %llu < record size %u",
              (unsigned long long)(t1 - t0), fs);
        if (expectLen && (g_mode != M_CHAOS))
        { CHECK(len == expectLen, "length query said %zu, read gave %zu", expectLen, len); }
        g->off = t1 - fs; g->len = (uint16_t)len; g->midx = -1; g->pserial = 0;
        s_recsRead++;
        if (Strict())
        {
            idx = LowerBound(rc->known);
            while (rc->gap && (idx < g_nrec) && (g_recs[idx].off < g->off) && Aged(idx)) idx++;
            if ((idx < g_nrec) && (g_recs[idx].off == g->off))
            {
                CHECK(Match(g_recs[idx].serial, g_recs[idx].len, b, len),
                      "WRONG BYTES: record at offset %llu (serial %u len %u) read back len %zu "
                      "different", (unsigned long long)g->off, g_recs[idx].serial,
                      g_recs[idx].len, len);
                g->midx = idx;
            }
            else
            {
                int i; bool isP = false;
                /* not the next model record: skipped one, or unknown */
                CHECK(idx == g_nrec, "SKIP/REORDER: reader at known %llu returned offset %llu, "
                      "model's next is offset %llu serial %u", (unsigned long long)rc->known,
                      (unsigned long long)g->off, (unsigned long long)g_recs[idx].off,
                      g_recs[idx].serial);
                for (i = 0; i < g_npApp; i++)
                { if (Match(g_pApp[i].serial, g_pApp[i].len, b, len))
                  { isP = true; g->pserial = g_pApp[i].serial; } }
                CHECK(atMount && isP, "UNKNOWN RECORD: offset %llu len %zu after the model's last "
                      "record (atMount %d, pending match %d)", (unsigned long long)g->off, len,
                      atMount, isP);
            }
        }
        else
        {
            CHECK(EAMatch(g->off, b, len) || EverPMatch(b, len),
                  "WRONG BYTES (decay): offset %llu len %zu matches no record ever appended there",
                  (unsigned long long)g->off, len);
            idx = LowerBound(g->off);
            if ((idx < g_nrec) && (g_recs[idx].off == g->off) &&
                Match(g_recs[idx].serial, g_recs[idx].len, b, len)) g->midx = idx;
        }
        rc->known = t1;
    }
    else if (oc == SSF_FSR_OUTCOME_END)
    {
        CHECK((t1 >= t0) && (len == 0), "END moved the reader back");
        if (t1 != t0) s_movedNoRec++;
        CHECK(t1 >= st.endOffset, "END before the end: tell %llu end %llu",
              (unsigned long long)t1, (unsigned long long)st.endOffset);
        if (Strict())
        { CHECK(SkipAged(rc, LowerBound(rc->known)) == g_nrec, "MISSING: END but model has record at offset "
                "%llu serial %u not returned (reader known %llu)",
                (unsigned long long)g_recs[LowerBound(rc->known)].off,
                g_recs[LowerBound(rc->known)].serial, (unsigned long long)rc->known); }
    }
    else if (oc == SSF_FSR_OUTCOME_LOST)
    {
        s_lost++;
        CHECK((t1 > t0) && (t1 == st.startOffset) && (len == 0), "LOST: tell %llu -> %llu start %llu",
              (unsigned long long)t0, (unsigned long long)t1, (unsigned long long)st.startOffset);
        rc->known = t1;
    }
    else if ((oc == SSF_FSR_OUTCOME_CORRUPT) || (oc == SSF_FSR_OUTCOME_AUTH_FAIL))
    {
        if (oc == SSF_FSR_OUTCOME_CORRUPT) s_corrupt++; else s_authfail++;
        rc->gap = true;
        CHECK(len == 0, "%s with len %zu", OC(oc), len);
        if (t1 == t0) s_corruptNoMove++;
        CHECK((t1 > t0) || (g_rb.sector != rc->r.sector) || (g_rb.pos != rc->r.pos), "%s did not move the reader (tell %llu): before: sector %u pos %u seq %u "
              "posValid %d sectorEnd %llu readFailed %d failAt %u; after: sector %u pos %u posValid %d; "
              "vol head %u headStart %llu headPos %u start %llu end %llu oldestSeq %u win %u",
              OC(oc), (unsigned long long)t0, g_rb.sector, g_rb.pos, g_rb.sequence, g_rb.isPosValid,
              (unsigned long long)g_rb.sectorEnd, g_rb.isReadFailed, g_rb.readFailAt, rc->r.sector,
              rc->r.pos, rc->r.isPosValid, g_vol.head, (unsigned long long)g_vol.headStart,
              g_vol.headPos, (unsigned long long)g_vol.startOffset,
              (unsigned long long)g_vol.endOffset, g_vol.oldestSequence, g_vol.windowCount);
        CHECK(t1 <= st.endOffset, "%s moved past the end", OC(oc));
        CHECK((oc == SSF_FSR_OUTCOME_CORRUPT) || Enc(), "AUTH_FAIL on an unencrypted volume");
        /* strict modes: known not advanced, so a skipped model record is caught at next OK/END */
    }
    else FAIL("ReadRecord outcome %s", OC(oc));
    free(b);
    return oc;
}

/* Reads from a fresh reader to END into g_got */
static void ReadAll(SSFFSRFrom_t from, uint8_t c, bool atMount)
{
    RC rc; Got g; SSFFSROutcome_t oc; long guard = 0; long i;
    long maxIter = (long)g_n * (long)(SS / PU) + 64;

    for (i = g_first; i < g_nrec; i++) g_recs[i].seen = false;
    RCInit(&rc, from, c);
    g_ngot = 0;
    for (;;)
    {
        CHECK(++guard < maxIter, "reader never reaches END (%ld reads)", guard);
        oc = StepRead(&rc, &g, atMount);
        if (oc == SSF_FSR_OUTCOME_END) break;
        if (oc == SSF_FSR_OUTCOME_OK)
        {
            if (g_ngot > 0) CHECK(g.off > g_got[g_ngot - 1].off, "offsets not increasing");
            if (g.midx >= 0) g_recs[g.midx].seen = true;
            g_got[g_ngot++] = g;
        }
    }
}

static void TrackHead(void)
{
    uint16_t d = (uint16_t)((g_vol.head + g_n - g_prevHead) % g_n);
    if (d) { g_openCount += d; s_opens += d; g_sectOpen[g_vol.head] = g_openCount; if (g_silentOut == 1) g_silentOut = 0; }
    g_prevHead = g_vol.head;
}

static void CheckCursorsEqualModel(const char *why)
{
    int c;
    for (c = 0; c < NCONS; c++)
    { CHECK(SSFFSRServiceTell(&g_vol, (uint8_t)c) == g_cur[c], "%s: cursor %d is %llu, model %llu",
            why, c, (unsigned long long)SSFFSRServiceTell(&g_vol, (uint8_t)c),
            (unsigned long long)g_cur[c]); }
}

static void ClearModelToEmpty(uint64_t start)
{
    int c;
    g_first = g_nrec;
    for (c = 0; c < 4; c++) { g_cur[c] = start; CHAdd(c, start); }
}

/* Full check of the mounted volume against the model. */
static void Verify(bool atMount)
{
    SSFFSRStat_t st; long k, i, m; int c; RC rc; Got g; SSFFSROutcome_t oc;

    s_verifies++;
    SSFFSRStat(&g_vol, &st);
    CHECK(st.startOffset <= st.endOffset, "start %llu > end %llu", (unsigned long long)st.startOffset,
          (unsigned long long)st.endOffset);
    CHECK(st.sectorCount == g_n, "stat sector count");
    CHECK(st.encrypted == (g_key >= 0), "stat encrypted %d key %d", st.encrypted, g_key);

    if (Strict())
    {
        CHECK(st.endOffset >= ((atMount && g_backOk) ? g_backFloor : g_prevEnd),
              "end went backwards: %llu < %llu", (unsigned long long)st.endOffset,
              (unsigned long long)g_prevEnd);
        CHECK(st.startOffset >= g_prevStart, "start went backwards");
        ReadAll(SSF_FSR_FROM_OLDEST, 0, atMount);
        /* exactness: every model record at or after start, in order; at most one pending extra */
        k = m = LowerBound(st.startOffset);
        for (i = 0; i < g_ngot; i++)
        {
            if (g_got[i].midx < 0) break;
            while ((g_got[i].midx > m + i) && Aged(m + i)) m++;
            CHECK(g_got[i].midx == m + i, "model index %ld expected %ld", g_got[i].midx, m + i);
        }
        while ((m + i < g_nrec) && Aged(m + i)) m++;
        CHECK(m + i == g_nrec, "MISSING: %ld model records from offset %llu not returned",
              g_nrec - (m + i), (unsigned long long)g_recs[m + i].off);
        if (i < g_ngot)
        {
            CHECK(i == g_ngot - 1, "%ld unknown trailing records", g_ngot - i);
            CHECK(g_nrec < MAXRECS, "model full");
            /* a pending append landed: it is the last record in the head */
            g_recs[g_nrec].off = g_got[i].off; g_recs[g_nrec].serial = g_got[i].pserial;
            g_recs[g_nrec].len = g_got[i].len; g_recs[g_nrec].fsize = FSize(g_got[i].len, Enc());
            g_recs[g_nrec].openIdx = g_openCount; g_recs[g_nrec].sector = g_vol.head;
            g_recs[g_nrec].pos = g_vol.headPos - g_recs[g_nrec].fsize; g_recs[g_nrec].lost = false;
            CHECK(g_got[i].off + g_recs[g_nrec].fsize == st.endOffset, "landed record not at the end");
            EAAdd(g_got[i].off, g_got[i].pserial, g_got[i].len);
            g_nrec++; s_pendLanded++;
            T("  pending append serial %u landed at %llu", g_got[i].pserial,
              (unsigned long long)g_got[i].off);
        }
        /* retention: records in the newest n-1 sectors must not have been dropped */
        for (i = g_first; i < k; i++)
        { CHECK(g_fmtHurt || ((g_openCount - g_recs[i].openIdx) > MaxAge()),
                "DROPPED EARLY: record offset %llu serial %u, %ld sector opens old, n %u, start %llu",
                (unsigned long long)g_recs[i].off, g_recs[i].serial,
                g_openCount - g_recs[i].openIdx, g_n, (unsigned long long)st.startOffset); }
        g_first = k;
        /* cursors */
        for (c = 0; c < NCONS; c++)
        {
            uint64_t v = SSFFSRServiceTell(&g_vol, (uint8_t)c); bool okc = (v == g_cur[c]);
            if (atMount) { int j; for (j = 0; j < g_npSvc; j++)
                           { if ((g_pSvc[j].c == c) && (g_pSvc[j].through == v) && (v > g_cur[c]))
                               okc = true; } }
            CHECK(okc, "CURSOR: consumer %d at %llu, model %llu (atMount %d, %d pending services)",
                  c, (unsigned long long)v, (unsigned long long)g_cur[c], atMount, g_npSvc);
            g_cur[c] = v;
            CHECK(v <= st.endOffset, "cursor past the end");
        }
        /* FROM_LAST: the newest record, else END. One that a cut erase past a bad sector damaged, */
        /* which ReadAll() did not get either, may be passed over for the newest that reads        */
        m = g_nrec - 1;
        while ((m >= g_first) && Aged(m) && (g_recs[m].seen == false)) m--;
        RCInit(&rc, SSF_FSR_FROM_LAST, 0);
        rc.known = (m >= g_first) ? g_recs[m].off : st.endOffset;
        rc.gap = (m != (g_nrec - 1));
        oc = StepRead(&rc, &g, false);
        if (m != (g_nrec - 1))
        { CHECK(((oc == SSF_FSR_OUTCOME_OK) && (g.midx == m)) || (oc == SSF_FSR_OUTCOME_CORRUPT) ||
                (oc == SSF_FSR_OUTCOME_AUTH_FAIL) || ((oc == SSF_FSR_OUTCOME_END) && (m < g_first)),
                "FROM_LAST past a damaged record gave %s", OC(oc)); }
        else if (g_nrec > g_first)
        { CHECK((oc == SSF_FSR_OUTCOME_OK) && (g.midx == g_nrec - 1),
                "FROM_LAST gave %s, model's newest is offset %llu", OC(oc),
                (unsigned long long)g_recs[g_nrec - 1].off); }
        else
        {
            if ((oc != SSF_FSR_OUTCOME_END) && g_lastLenient)
            {   /* finding F1: counted, tolerated so the run goes on */
                CHECK((oc == SSF_FSR_OUTCOME_CORRUPT) || (oc == SSF_FSR_OUTCOME_AUTH_FAIL), "FROM_LAST empty: %s", OC(oc));
                s_lastNotEnd++; T("  F1: FROM_LAST on a log with no data record gave %s", OC(oc));
                oc = StepRead(&rc, &g, false);
            }
            CHECK(oc == SSF_FSR_OUTCOME_END, "FROM_LAST on an empty log gave %s", OC(oc));
        }
        /* FROM_SERVICE: first record at or after max(cursor, start) */
        for (c = 0; c < NCONS; c++)
        {
            int guard = 0;
            RCInit(&rc, SSF_FSR_FROM_SERVICE, (uint8_t)c);
            CHECK(rc.known == g_cur[c], "FROM_SERVICE reader not at the cursor");
            do { oc = StepRead(&rc, &g, false); CHECK(++guard < 64, "service reader stuck"); }
            while ((oc != SSF_FSR_OUTCOME_OK) && (oc != SSF_FSR_OUTCOME_END));
        }
    }
    else
    {
        ReadAll(SSF_FSR_FROM_OLDEST, 0, atMount);
        if ((g_mode == M_EXACT) && !g_inDecay)
        {
            /* between decay events: nothing the model holds may go missing */
            k = LowerBound(st.startOffset);
            for (i = g_first; i < k; i++)
            { CHECK(g_fmtHurt || ((g_openCount - g_recs[i].openIdx) > MaxAge()),
                    "DROPPED EARLY (exact): record offset %llu serial %u, %ld opens old, n %u",
                    (unsigned long long)g_recs[i].off, g_recs[i].serial,
                    g_openCount - g_recs[i].openIdx, g_n); }
            g_first = k;
            for (i = g_first; i < g_nrec; i++)
            { CHECK(g_recs[i].seen || Aged(i), "MISSING (exact): record offset %llu serial %u len %u sector %u "
                    "pos %u not returned", (unsigned long long)g_recs[i].off, g_recs[i].serial,
                    g_recs[i].len, g_recs[i].sector, g_recs[i].pos); }
        }
        for (c = 0; c < NCONS; c++)
        {
            uint64_t v = SSFFSRServiceTell(&g_vol, (uint8_t)c);
            CHECK(v <= st.endOffset, "cursor %d past the end", c);
            if (!CHHas(c, v) && (v != st.endOffset)) { s_softCur++; T("  soft: cursor %d at %llu not in history", c, (unsigned long long)v);
              CHECK(!g_strictCur, "cursor %d at %llu was never requested (end %llu start %llu)", c, (unsigned long long)v, (unsigned long long)st.endOffset, (unsigned long long)st.startOffset); }
            g_cur[c] = v;
        }
        ReadAll(SSF_FSR_FROM_OLDEST, 0, atMount);   /* twice: a second pass must be as safe */
    }
    if (atMount) { g_npApp = 0; g_npSvc = 0; g_pReset = false; g_backOk = false; }
    g_prevStart = st.startOffset; g_prevEnd = st.endOffset;
    if (st.endOffset > g_maxEnd) g_maxEnd = st.endOffset;
}

/* mode 3: every model record not in the blast set must have been returned by the last ReadAll */
static void CheckPresentExceptBlast(const char *when)
{
    long i;
    for (i = g_first; i < g_nrec; i++)
    {
        CHECK(g_recs[i].seen || g_recs[i].lost || Aged(i),
              "DECAY BLAST: %s: record offset %llu serial %u len %u (sector %u pos %u) lost but "
              "outside the damage's documented reach", when, (unsigned long long)g_recs[i].off,
              g_recs[i].serial, g_recs[i].len, g_recs[i].sector, g_recs[i].pos);
    }
}

/* ------------------------------------------------------------------------------------------ */
static void Seed(uint8_t *seed)
{
    uint64_t a = Mix(g_seed ^ (0xabcdef12345ull * (++g_mountCtr))), b = Mix(a + 77u); size_t i;
    for (i = 0; i < SSF_FSR_SEED_SIZE; i++) seed[i] = (uint8_t)(((i < 8) ? a : b) >> (8u * (i & 7u)));
}
/* true if g_vol is zero but for its mount count, which outlives Unmount */
static bool VolCleared(void)
{
    SSFFSRVol_t v = g_vol; size_t i;
    v.mountId = 0;
    for (i = 0; i < sizeof(v); i++) { if (((const uint8_t *)&v)[i] != 0) return false; }
    return true;
}
static uint32_t g_outAt, g_outLen;   /* Reads failing in the next Mount: the first, how many */
static bool MountKey(int key, SSFFSROutcome_t *oc)
{
    uint8_t seed[SSF_FSR_SEED_SIZE]; bool ok; uint32_t id = g_vol.mountId;
    Seed(seed);
    if (g_outLen > 0) SSFFSSimReadOutageAt(&g_sim, g_outAt, g_outLen);
    ok = SSFFSRMount(&g_vol, &g_sim, g_n, (key >= 0) ? g_keys[key] : NULL, (key >= 0) ? 32u : 0u,
                     (key >= 0) ? seed : NULL, oc);
    if (g_outLen > 0)
    {
        /* Reads failed for a while in Mount: DEVICE, or a volume with nothing lost (LR13) */
        g_sim.readOutageCount = 0; g_outLen = 0;
        T("  mount with reads failing from +%u: %s", g_outAt, OC(*oc));
        CHECK(ok || (g_mode == M_CHAOS) || (*oc == SSF_FSR_OUTCOME_DEVICE) ||
              (*oc == SSF_FSR_OUTCOME_KEY),
              "Mount in an outage gave %s", OC(*oc));
        if (!ok && (*oc == SSF_FSR_OUTCOME_DEVICE)) return MountKey(key, oc);
    }
    CHECK(ok == (*oc == SSF_FSR_OUTCOME_OK), "Mount ret %d outcome %s", ok, OC(*oc));
    CHECK(g_vol.mountId == (id + (ok ? 1u : 0u)), "Mount count %u, was %u", g_vol.mountId, id);
    if (!ok) { CHECK(VolCleared(), "failed Mount left vol not zeroed"); }
    s_mounts++;
    return ok;
}
static void Unmount(void)
{
    if (!g_mounted) return;
    SSFFSRUnmount(&g_vol);
    CHECK(VolCleared(), "Unmount left vol not zeroed");
    g_mounted = false;
}
static void InitDevice(void)
{
    memset(&g_sim, 0, sizeof(g_sim)); g_isBad = false;
    SSFFSSimInit(&g_sim, g_mem, (size_t)MAXSECT * SS, g_n, SS, PU, NULL);
    SSFFSSimTrackUnits(&g_sim, g_units, ((size_t)MAXSECT * SS / PU + 7u) / 8u);   /* C08, per unit */
    { uint8_t sd[SSF_PRNG_ENTROPY_SIZE]; uint64_t a = Mix(g_seed + 5u); size_t i;
      for (i = 0; i < sizeof(sd); i++) sd[i] = (uint8_t)(a >> (8u * (i & 7u)));
      SSFFSSimSetSeed(&g_sim, sd, sizeof(sd)); }
    /* Every other seed a marginal bit holds one value for a power cycle (A1-06) */
    SSFFSSimSetMarginalHold(&g_sim, (g_seed & 1u) == 0);
}
static bool FormatKey(int key, bool reuseSalt, SSFFSROutcome_t *oc)
{
    uint8_t salt[16]; int i; bool ok;
    if (!reuseSalt) { for (i = 0; i < 16; i++) g_lastSalt[i] = (uint8_t)R64(); }
    memcpy(salt, g_lastSalt, 16);
    ok = SSFFSRFormat(&g_sim, g_n, (key >= 0) ? g_keys[key] : NULL, (key >= 0) ? 32u : 0u,
                      (key >= 0) ? salt : NULL, oc);
    CHECK(ok == (*oc == SSF_FSR_OUTCOME_OK), "Format ret %d outcome %s", ok, OC(*oc));
    s_formats++;
    return ok;
}

static void FreshVolume(const char *why);

/* wrong-key probes on the unmounted volume; read only */
static void WrongKeyProbe(void)
{
    SSFFSROutcome_t oc; int other;
    if (!ENC_BUILD || Off()) return;
    s_wrongKeyChk++;
    other = (g_key == 2) ? 1 : 2;       /* key 2 / 1 never formats unless it is g_key */
    if (other == g_key) other = 0;
    if (MountKey(other, &oc)) FAIL("WRONG KEY mounted (volume key %d, tried %d)", g_key, other);
    if (Strict()) CHECK(oc == SSF_FSR_OUTCOME_KEY, "wrong key gave %s", OC(oc));
    if (g_key >= 0)
    {
        if (MountKey(-1, &oc))
        {   /* under decay an older unencrypted generation may become the newest header */
            if (Strict() || !g_everUnenc) FAIL("encrypted volume mounted without a key");
            SSFFSRUnmount(&g_vol);
        }
        if (Strict()) CHECK(oc == SSF_FSR_OUTCOME_KEY, "no key gave %s", OC(oc));
    }
    if ((g_prevKey != -2) && (g_prevKey != g_key) && Strict())
    {
        if (MountKey(g_prevKey, &oc)) FAIL("OLD KEY mounted after reformat (old %d new %d)", g_prevKey, g_key);
        CHECK(oc == SSF_FSR_OUTCOME_KEY, "old key gave %s", OC(oc));
    }
}

static RC g_tail;
/* Mounts (after PowerOn if cut), resolves pendings, verifies. */
static void MountAndVerify(void)
{
    SSFFSROutcome_t oc; SSFFSRStat_t st; bool ok; int c; bool landed = false;

    if (Off()) SSFFSSimPowerOn(&g_sim);
    memset(&g_vol, 0, sizeof(g_vol)); g_mounted = false; g_tail.valid = false;
    if (!g_pf.active && (rnd(8) == 0)) WrongKeyProbe();
    ok = MountKey(g_key, &oc);
    if (!ok && g_pf.active && (g_pf.key != g_key) && (oc == SSF_FSR_OUTCOME_KEY))
    {
        ok = MountKey(g_pf.key, &oc);
        if (ok) { g_prevKey = g_key; g_key = g_pf.key; landed = true; g_keyHistoryMixed = true; }
    }
    if (!ok)
    {
        if (Strict()) FAIL("MOUNT FAILED: %s (key %d, pending format %d key %d)", OC(oc), g_key,
                           g_pf.active, g_pf.key);
        if (oc == SSF_FSR_OUTCOME_NOT_FORMATTED) s_mountFailNF++;
        else if (oc == SSF_FSR_OUTCOME_KEY)
        { s_mountFailKey++;
          if (!(g_keyHistoryMixed || g_pf.active)) s_keySingle++;
          CHECK(g_keyHistoryMixed || g_pf.active || (g_key >= 0), "KEY from an unkeyed Mount, no keyed volume ever formatted"); }
        else if (oc == SSF_FSR_OUTCOME_DEVICE) s_mountFailDev++;
        else FAIL("Mount gave %s under decay", OC(oc));
        T("  mount failed %s: fresh volume", OC(oc));
        g_pf.active = false;
        FreshVolume("mount failed under decay");
        return;
    }
    g_mounted = true;
    SSFFSRStat(&g_vol, &st);
    T("  mounted: head %u seq %u start %llu end %llu closed %d torn %d skip %d win %u", g_vol.head,
      g_vol.headSequence, (unsigned long long)st.startOffset, (unsigned long long)st.endOffset,
      g_vol.isHeadClosed, g_vol.isHeadTorn, g_vol.isSkipNext, g_vol.windowCount);
    if (g_pf.active)
    {
        if (!landed) landed = (st.startOffset >= g_pf.threshold);
        if (landed && (g_key != g_pf.key)) FAIL("format landed but old key %d mounts", g_key);
        g_pf.active = false;
    }
    if (landed)
    {
        s_fmtLanded++;
        T("  format landed");
        CHECK(st.startOffset == st.endOffset, "new volume not empty");
        if (Strict()) CHECK(st.startOffset >= g_maxEnd, "FORMAT: offsets restarted below old end");
        ClearModelToEmpty(st.startOffset);
        g_prevHead = g_vol.head; g_openCount++; g_sectOpen[g_vol.head] = g_openCount;
        g_npApp = g_npSvc = 0; g_pReset = false;
        g_prevStart = st.startOffset; g_prevEnd = st.endOffset;
        for (c = 0; c < NCONS; c++)
        { CHECK(SSFFSRServiceTell(&g_vol, (uint8_t)c) == st.startOffset, "new volume cursor"); }
    }
    else if (g_mode != M_CHAOS)
    {
        TrackHead();
        if (g_pReset && (st.startOffset == st.endOffset) && (st.startOffset >= g_pResetFloor) &&
            (LowerBound(st.startOffset) == g_nrec))
        {
            bool all = true;
            for (c = 0; c < NCONS; c++)
            { if (SSFFSRServiceTell(&g_vol, (uint8_t)c) != st.startOffset) all = false; }
            if (all) { T("  pending reset landed"); s_resetLanded++; ClearModelToEmpty(st.startOffset); }
        }
    }
    else { g_prevHead = g_vol.head; }
    Verify(true);
}

static void FreshVolume(const char *why)
{
    SSFFSROutcome_t oc; int tries;
    T("fresh volume (%s)", why);
    Unmount();
    for (tries = 0; tries < 3; tries++)
    {
        if (Off()) SSFFSSimPowerOn(&g_sim);
        if (tries == 2) { InitDevice(); T("  device re-initialised"); }
        if (FormatKey(g_key, false, &oc)) break;
        CHECK(!Strict(), "Format failed %s", OC(oc));
    }
    CHECK(tries < 3, "Format fails on a new device: %s", OC(oc));
    memset(&g_vol, 0, sizeof(g_vol));
    CHECK(MountKey(g_key, &oc), "Mount after Format: %s", OC(oc));
    g_mounted = true;
    {
        SSFFSRStat_t st; SSFFSRStat(&g_vol, &st);
        CHECK(st.startOffset == st.endOffset, "new volume not empty");
        ClearModelToEmpty(st.startOffset);
        g_prevHead = g_vol.head; g_openCount++; g_sectOpen[g_vol.head] = g_openCount;
        g_npApp = g_npSvc = 0; g_pReset = false; g_pf.active = false;
        g_prevStart = st.startOffset; g_prevEnd = st.endOffset;
        if (st.endOffset > g_maxEnd) g_maxEnd = st.endOffset;
    }
    Verify(true);
}

/* ------------------------------------------------------------------------------------------ */
/* Op bookkeeping                                                                             */
static bool g_failArmedBefore;
static void OpBegin(void) { g_failArmedBefore = g_sim.isFailArmed; if (g_silentOut == 2) g_silentOut = 1; }
static bool FailFired(void)
{
    bool f = g_failArmedBefore && !g_sim.isFailArmed;
    if (f) { s_failsFired++; if (g_sim.failKind == SSF_FS_SIM_FAIL_SILENT) g_silentOut = 2; }
    return f;
}
/* May this op have failed without a power cut? */
static void CheckFailAllowed(const char *op, bool fired, SSFFSROutcome_t oc, bool isTask)
{
    if (Off()) return;
    if (isTask && g_isBad && (oc == SSF_FSR_OUTCOME_DEVICE)) return;   /* Its erase-ahead */
    if (g_mode == M_CLEAN) FAIL("%s failed (%s) with no fault injected", op, OC(oc));
    if (g_mode == M_FAIL)
    { CHECK(fired || (isTask && g_silentOut), "%s failed (%s) though no injected failure fired", op,
            OC(oc)); }
    CHECK(oc == SSF_FSR_OUTCOME_DEVICE, "%s failed with %s", op, OC(oc));
}
static void AfterCut(void)
{
    s_cuts++;
    T("  POWER CUT (kind %d)", (int)g_sim.cutKind);
    if ((g_mode == M_CHAOS) && (g_cutLen > 0) && rnd(2))
    {
        /* F07: bits of the op that was cut read either way at random until rewritten */
        uint32_t n = 1 + rnd(8), at;
        for (; n > 0; n--)
        {
            at = g_cutOff + rnd(g_cutLen);
            if (SSFFSSimSetMarginal(&g_sim, at, (uint8_t)rnd(8)))
            { T("CHAOS marginal bit (each read) at %u", at); s_decay++; }
        }
    }
    g_cutLen = 0;
    MountAndVerify();
}

static uint16_t PickLen(void)
{
    uint32_t r = rnd(100), l;
    if (r < 8) l = 1;
    else if (r < 16) l = MAXREC;
    else if (r < 21) l = MAXREC - 1u;
    else if (r < 27) l = 1u + rnd(PU + 2u);
    else if (r < 60) l = 1u + rnd(48);
    else if (r < 75) l = (SS - RA) / 2u - 40u + rnd(48);
    else l = 1u + rnd(MAXREC);
    if (l < 1) l = 1;
    if (l > MAXREC) l = MAXREC;
    return (uint16_t)l;
}

static void OpAppend(bool light)
{
    static uint8_t data[65536]; uint16_t len = PickLen(); uint32_t serial = ++g_serial;
    SSFFSROutcome_t oc = SSF_FSR_OUTCOME_MAX; SSFFSRStat_t st; bool ok, fired; uint32_t fs;
    uint64_t endBefore;

    Gen(serial, len, data);
    SSFFSRStat(&g_vol, &st); endBefore = st.endOffset;
    OpBegin();
    g_inWrite = true;
    ok = SSFFSRAppend(&g_vol, data, len, &oc);
    g_inWrite = false;
    fired = FailFired();
    T("Append serial %u len %u -> %s%s", serial, len, OC(oc), Off() ? " [off]" : "");
    CHECK(ok == (oc == SSF_FSR_OUTCOME_OK), "Append ret %d outcome %s", ok, OC(oc));
    fs = FSize(len, Enc());
    if (ok)
    {
        s_appOk++;
        SSFFSRStat(&g_vol, &st);
        TrackHead();
        CHECK(g_nrec < MAXRECS, "model full");
        g_recs[g_nrec].off = st.endOffset - fs; g_recs[g_nrec].serial = serial;
        g_recs[g_nrec].len = len; g_recs[g_nrec].fsize = fs; g_recs[g_nrec].openIdx = g_openCount;
        g_recs[g_nrec].sector = g_vol.head; g_recs[g_nrec].pos = g_vol.headPos - fs;
        g_recs[g_nrec].lost = false;
        if (Strict() || (g_mode == M_EXACT))
        { CHECK((g_nrec == g_first) || (g_recs[g_nrec].off > g_recs[g_nrec - 1].off),
                "append offset not above the last record"); }
        if (Strict()) CHECK(g_recs[g_nrec].off >= g_prevEnd, "append below the previous end");
        EAAdd(g_recs[g_nrec].off, serial, len);
        g_nrec++;
        g_prevEnd = st.endOffset; if (st.endOffset > g_maxEnd) g_maxEnd = st.endOffset;
        g_backOk = false;
        /* confidentiality: the plaintext must not be on flash */
        if (Enc() && (len >= 16) && (rnd(4) == 0))
        {
            size_t i, lim = (size_t)g_n * SS - 16u;
            for (i = 0; i <= lim; i++)
            { if ((g_mem[i] == data[0]) && (memcmp(&g_mem[i], data, 16) == 0))
                FAIL("PLAINTEXT ON FLASH at %zu (serial %u)", i, serial); }
        }
    }
    else
    {
        s_appFail++;
        CheckFailAllowed("Append", fired, oc, false);
        CHECK(g_npApp < 4096, "pending full");
        g_pApp[g_npApp].serial = serial; g_pApp[g_npApp].len = len; g_npApp++;
        EverPAdd(serial, len);
        if (!Off()) { TrackHead(); BackNote(endBefore); }
    }
    if (Off()) { AfterCut(); return; }
    if (!light && Strict()) CheckCursorsEqualModel("after Append");
}

static void OpService(void)
{
    RC rc; Got g; SSFFSROutcome_t oc = SSF_FSR_OUTCOME_MAX; uint8_t c = (uint8_t)rnd((uint32_t)NCONS);
    uint64_t through, endBefore; uint32_t k, how = rnd(10); bool ok, fired; SSFFSRStat_t st;

    if (how < 6) { RCInit(&rc, SSF_FSR_FROM_SERVICE, c);
                   for (k = rnd(6); k > 0; k--) { if (StepRead(&rc, &g, false) == SSF_FSR_OUTCOME_END) break; } }
    else if (how < 8) RCInit(&rc, SSF_FSR_FROM_END, 0);
    else if (how < 9) { RCInit(&rc, SSF_FSR_FROM_OLDEST, 0);
                        for (k = rnd(12); k > 0; k--) { if (StepRead(&rc, &g, false) == SSF_FSR_OUTCOME_END) break; } }
    else RCInit(&rc, SSF_FSR_FROM_LAST, 0);
    through = SSFFSRTell(&rc.r);
    CHAdd(c, through);
    SSFFSRStat(&g_vol, &st); endBefore = st.endOffset;
    OpBegin();
    g_inWrite = true;
    ok = SSFFSRService(&g_vol, c, through, &oc);
    g_inWrite = false;
    fired = FailFired();
    s_svc++;
    T("Service c%u through %llu (cursor %llu) -> %s%s", c, (unsigned long long)through,
      (unsigned long long)g_cur[c], OC(oc), Off() ? " [off]" : "");
    if (ok)
    {
        CHECK((oc == SSF_FSR_OUTCOME_OK) || (oc == SSF_FSR_OUTCOME_UNCHANGED), "Service true %s", OC(oc));
        if (Strict() || (g_mode == M_EXACT))
        {
            CHECK((oc == SSF_FSR_OUTCOME_OK) == (through > g_cur[c]), "Service %s: through %llu model "
                  "cursor %llu", OC(oc), (unsigned long long)through, (unsigned long long)g_cur[c]);
        }
        if (oc == SSF_FSR_OUTCOME_OK)
        { CHECK(SSFFSRServiceTell(&g_vol, c) == through, "ServiceTell after Service"); g_cur[c] = through;
          g_backOk = false; }
        TrackHead();
        SSFFSRStat(&g_vol, &st); g_prevEnd = st.endOffset; if (st.endOffset > g_maxEnd) g_maxEnd = st.endOffset;
    }
    else
    {
        CheckFailAllowed("Service", fired, oc, false);
        CHECK(g_npSvc < 4096, "pending full");
        g_pSvc[g_npSvc].c = c; g_pSvc[g_npSvc].through = through; g_npSvc++;
        if (!Off()) { TrackHead(); CHECK(SSFFSRServiceTell(&g_vol, c) == g_cur[c] || !Strict(),
                                         "failed Service moved the cursor"); BackNote(endBefore); }
    }
    if (Off()) { AfterCut(); return; }
    if (Strict()) CheckCursorsEqualModel("after Service");
}

static void OpReset(void)
{
    SSFFSROutcome_t oc = SSF_FSR_OUTCOME_MAX; SSFFSRStat_t st; bool ok, fired; int c;
    bool wasEmpty, wasClosed = g_vol.isHeadClosed; uint64_t floor;

    SSFFSRStat(&g_vol, &st);
    floor = st.endOffset;
    wasEmpty = (st.startOffset == st.endOffset);
    for (c = 0; c < 4; c++) { if (g_vol.serviceCursor[c] != st.endOffset) wasEmpty = false; }
    for (c = 0; c < 4; c++) { CHAdd(c, st.endOffset); CHAdd(c, g_vol.headStart + (SS - RA)); }
    OpBegin();
    g_inWrite = true;
    ok = SSFFSRReset(&g_vol, &oc);
    g_inWrite = false;
    fired = FailFired();
    s_resets++;
    T("Reset -> %s%s", OC(oc), Off() ? " [off]" : "");
    if (ok)
    {
        SSFFSRStat(&g_vol, &st);
        CHECK((oc == SSF_FSR_OUTCOME_OK) || (oc == SSF_FSR_OUTCOME_UNCHANGED), "Reset true %s", OC(oc));
        CHECK((oc == SSF_FSR_OUTCOME_UNCHANGED) ? wasEmpty : (!wasEmpty || wasClosed),
              "Reset %s but wasEmpty %d wasClosed %d", OC(oc), wasEmpty, wasClosed);
        /* no failed append from before it may be read after it (F7-01) */
        if (Strict()) g_npApp = 0;
        CHECK(st.startOffset == st.endOffset, "Reset left records");
        CHECK(st.endOffset >= floor, "Reset moved the end back");
        TrackHead();
        if (oc == SSF_FSR_OUTCOME_OK)
        {
            g_backOk = false;
            ClearModelToEmpty(st.startOffset);
            for (c = 0; c < NCONS; c++)
            { CHECK(SSFFSRServiceTell(&g_vol, (uint8_t)c) == st.endOffset, "Reset cursor %d", c); }
        }
        g_prevStart = st.startOffset; g_prevEnd = st.endOffset;
        if (st.endOffset > g_maxEnd) g_maxEnd = st.endOffset;
    }
    else
    {
        CheckFailAllowed("Reset", fired, oc, false);
        g_pReset = true; g_pResetFloor = floor;
        if (!Off()) TrackHead();
    }
    if (Off()) { AfterCut(); return; }
    if (Strict()) CheckCursorsEqualModel("after Reset");
}

static void OpTask(void)
{
    SSFFSROutcome_t oc = SSF_FSR_OUTCOME_MAX; bool more = true, ok = true, fired; int guard = 0;
    bool loop = (rnd(2) == 0);
    OpBegin();
    do {
        ok = SSFFSRTask(&g_vol, &more, &oc);
        CHECK(++guard < 100, "Task never finishes");
        if (ok) CHECK((oc == SSF_FSR_OUTCOME_OK) || (oc == SSF_FSR_OUTCOME_UNCHANGED), "Task true %s", OC(oc));
        else CHECK(!more, "Task false with moreWork");
        if (more) CHECK(oc == SSF_FSR_OUTCOME_OK, "Task moreWork with %s", OC(oc));
    } while (loop && ok && more);
    fired = FailFired();
    T("Task%s -> %s more %d", loop ? " loop" : "", OC(oc), more);
    if (!ok) { CheckFailAllowed("Task", fired, oc, true); g_silentOut = 0; }
    if (Off()) AfterCut();
}

static void OpTailRead(void)
{
    Got g; uint32_t k; SSFFSROutcome_t oc = SSF_FSR_OUTCOME_MAX;
    if (!g_tail.valid) RCInit(&g_tail, (SSFFSRFrom_t)rnd(4), (uint8_t)rnd((uint32_t)NCONS));
    for (k = 1 + rnd(8); k > 0; k--)
    { oc = StepRead(&g_tail, &g, false); if (oc == SSF_FSR_OUTCOME_END) break; }
    T("TailRead -> %s tell %llu", OC(oc), (unsigned long long)SSFFSRTell(&g_tail.r));
    if (rnd(40) == 0) g_tail.valid = false;
}

static void OpRemount(void)
{
    T("Unmount+Mount");
    Unmount();
    if ((g_mode != M_CLEAN) && (rnd(3) == 0))
    { g_outAt = rnd(2) ? rnd(12) : rnd(120); g_outLen = 1u + (rnd(2) ? rnd(6) : rnd(200)); }
    g_tail.valid = false;
    MountAndVerify();
}

static void OpFormat(void)
{
    SSFFSROutcome_t oc; int key; bool reuse = false, ok, fired; uint64_t hs;

    /* a fresh read-only Mount gives the flash's true head start for the landed test */
    Unmount(); g_tail.valid = false;
    MountAndVerify();
    if (!g_mounted) return;
    hs = g_vol.headStart;
    Unmount();
    key = ENC_BUILD ? ((int)rnd(3) - 1) : -1;      /* -1, 0, 1 */
    if (ENC_BUILD && (key == g_key) && (key >= 0) && (rnd(3) == 0)) reuse = true;
    g_pf.active = true; g_pf.key = key; g_pf.threshold = hs + SS;
    if (key < 0) g_everUnenc = true;
    { int c; for (c = 0; c < 4; c++) CHAdd(c, hs + SS); }
    if (key != g_key) g_keyHistoryMixed = true;
    OpBegin();
    ok = FormatKey(key, reuse, &oc);
    fired = FailFired();
    T("Format key %d%s -> %s%s", key, reuse ? " (same salt)" : "", OC(oc), Off() ? " [off]" : "");
    if (!ok) CheckFailAllowed("Format", fired, oc, false);
    if (Off()) s_cuts++;
    /* Past a bad sector it erases older sectors before its header lands */
    g_fmtHurt = g_isBad && !ok;
    MountAndVerify();
    g_fmtHurt = false;
    if (ok && g_mounted && Strict())
    {
        SSFFSRStat_t st; SSFFSRStat(&g_vol, &st);
        CHECK((g_first == g_nrec) && (st.startOffset == st.endOffset) && (g_key == key),
              "Format returned true but the old volume mounts");
    }
}

/* ------------------------------------------------------------------------------------------ */
/* Decay                                                                                      */
static void Blast(uint32_t a, uint32_t b)   /* damaged flash bytes [a, b) */
{
    uint16_t s = (uint16_t)(a / SS); uint32_t pa = a % SS, pb = pa + (b - a); long i;
    long dist = g_openCount - g_sectOpen[s]; bool inRing = (dist >= 0) && (dist <= (long)(g_n - 2));
    bool killLater = false; bool inData = false;

    if (s >= g_n) return;
    if (pa < RA)
    {
        if (!inRing) return;
        /* sector header: the head loses its records; a window sector loses itself and older */
        for (i = g_first; i < g_nrec; i++)
        {
            if (s == g_vol.head) { if (g_recs[i].openIdx == g_sectOpen[s]) g_recs[i].lost = true; }
            else if (g_recs[i].openIdx <= g_sectOpen[s]) g_recs[i].lost = true;
        }
        if (pb <= RA) return;
        pa = RA;
    }
    for (i = g_first; i < g_nrec; i++)
    {
        Rec *r = &g_recs[i];
        if ((r->sector != s) || (r->openIdx != g_sectOpen[s])) continue;
        if ((pa < r->pos + r->fsize) && (pb > r->pos))
        {
            r->lost = true; inData = true;
            if (pa < r->pos + 8u) killLater = true;              /* its record header */
            if (pb > r->pos + r->fsize) killLater = true;        /* runs into what follows */
        }
    }
    if (!inData) killLater = true;       /* service record, gap or tail: unknown structure */
    if (killLater)
    {
        for (i = g_first; i < g_nrec; i++)
        { Rec *r = &g_recs[i];
          if ((r->sector == s) && (r->openIdx == g_sectOpen[s]) && (r->pos + r->fsize > pa)) r->lost = true; }
    }
}

static uint32_t PickDecayAddr(void)
{
    uint16_t s; uint32_t p, r = rnd(100);
    if (r < 40) s = g_vol.head;
    else if (r < 80) s = (uint16_t)((g_vol.head + g_n - 1u - rnd(g_n - 1u)) % g_n);
    else s = (uint16_t)rnd(g_n);
    r = rnd(100);
    if (r < 25) p = rnd(RA);
    else if ((r < 60) && (g_nrec > g_first))
    {   /* inside a model record */
        Rec *rec = &g_recs[g_first + (long)rnd((uint32_t)(g_nrec - g_first))];
        s = rec->sector; p = rec->pos + rnd(rec->fsize);
    }
    else if ((r < 80) && (s == g_vol.head)) p = RA + rnd(g_vol.headPos - RA + 16u);
    else p = rnd(SS);
    if (p >= SS) p = SS - 1u;
    return (uint32_t)s * SS + p;
}

static void OpDecayExact(void)
{
    SSFFSROutcome_t oc; bool more = true; int guard = 0; uint32_t addr; long i; uint8_t bit;
    bool unread = (rnd(100) < 30); long lostN = 0;

    /* quiescent: RAM as flash (a failed sector open may have landed), no erase in flight */
    Unmount(); MountAndVerify();
    if (!g_mounted) return;
    while (more && SSFFSRTask(&g_vol, &more, &oc)) { CHECK(++guard < 100, "Task never finishes"); }
    SSFFSSimIsBusy(&g_sim);
    if (g_sim.isErasing) return;
    Verify(false);
    addr = PickDecayAddr(); bit = (uint8_t)rnd(8);
    for (i = g_first; i < g_nrec; i++) g_recs[i].lost = false;
    if (unread)
    {
        uint32_t u = addr - (addr % PU);
        if (SSFFSSimSetUnreadable(&g_sim, addr) == false) return;
        Blast(u, u + PU);
        T("DECAY unreadable unit at %u (sector %u pos %u) head %u", u, u / SS, u % SS, g_vol.head);
    }
    else
    {
        if (g_sim.decayedCount >= SSF_FS_SIM_MAX_DECAYED) return;
        SSFFSSimFlipBit(&g_sim, addr, bit);
        Blast(addr, addr + 1u);
        T("DECAY flip bit %u at %u (sector %u pos %u) head %u headPos %u", bit, addr, addr / SS,
          addr % SS, g_vol.head, g_vol.headPos);
    }
    s_decay++;
    g_tail.valid = false;
    /* in this mount */
    ReadAll(SSF_FSR_FROM_OLDEST, 0, false);
    CheckPresentExceptBlast("same mount");
    /* after a remount */
    Unmount();
    g_inDecay = true;
    MountAndVerify();     /* may end in a fresh volume: then the model is empty */
    g_inDecay = false;
    if (!g_mounted) return;
    ReadAll(SSF_FSR_FROM_OLDEST, 0, false);
    CheckPresentExceptBlast("after remount");
    /* resync: survivors only, ring distances from the mounted head */
    {
        long w = g_first;
        for (i = g_first; i < g_nrec; i++)
        {
            if (!g_recs[i].seen) { lostN++; continue; }
            g_recs[w] = g_recs[i]; w++;
        }
        g_nrec = w; s_blastLost += (uint64_t)lostN;
        g_openCount += 100;
        for (i = 0; i < g_n; i++) g_sectOpen[i] = g_openCount - (long)((g_vol.head + g_n - (uint16_t)i) % g_n);
        for (i = g_first; i < g_nrec; i++) g_recs[i].openIdx = g_sectOpen[g_recs[i].sector];
        g_prevHead = g_vol.head;
        T("  decay: %ld model records lost, %ld remain", lostN, g_nrec - g_first);
    }
}

/* marginal bits: a flip that reads back as it was some ops later */
typedef struct { uint32_t addr; uint8_t bit; long due; bool on; } Marg;
static Marg g_marg[8];
static void MarginalTick(void)
{
    int i;
    for (i = 0; i < 8; i++)
    {
        if (g_marg[i].on && (g_opNo >= g_marg[i].due))
        {
            g_marg[i].on = false;
            if (g_sim.decayedCount < SSF_FS_SIM_MAX_DECAYED)
            { SSFFSSimFlipBit(&g_sim, g_marg[i].addr, g_marg[i].bit);
              T("CHAOS marginal bit at %u flips back", g_marg[i].addr); }
        }
    }
}
static void OpDecayChaos(void)
{
    uint32_t addr = PickDecayAddr(), r = rnd(100);
    if (r < 20)
    {
        int i; uint8_t bit = (uint8_t)rnd(8);
        if (rnd(2)) addr = (addr / SS) * SS + rnd(RA);        /* half of them in a sector header */
        for (i = 0; i < 8; i++) { if (!g_marg[i].on) break; }
        if ((i < 8) && (g_sim.decayedCount < SSF_FS_SIM_MAX_DECAYED))
        { SSFFSSimFlipBit(&g_sim, addr, bit); g_marg[i].on = true; g_marg[i].addr = addr;
          g_marg[i].bit = bit; g_marg[i].due = g_opNo + 1 + (long)rnd(12);
          T("CHAOS marginal flip at %u (sector %u pos %u) until op %ld", addr, addr / SS, addr % SS, g_marg[i].due); s_decay++; }
    }
    else if (r < 45)
    { if (g_sim.decayedCount < SSF_FS_SIM_MAX_DECAYED)
      { SSFFSSimFlipBit(&g_sim, addr, (uint8_t)rnd(8)); T("CHAOS flip at %u", addr); s_decay++; } }
    else if (r < 60) { if (SSFFSSimSetUnreadable(&g_sim, addr)) { T("CHAOS unreadable at %u", addr); s_decay++; } }
    else if ((r < 85) || getenv("NOFLIP")) { SSFFSSimReadFaultAt(&g_sim, addr, rnd(3), SSF_FS_SIM_READ_FAULT_FAIL);
                       T("CHAOS read fault FAIL at %u", addr); s_decay++; }
    else { (void)SSFFSSimReadFaultAdd(&g_sim, addr, rnd(3), SSF_FS_SIM_READ_FAULT_FLIP, (uint8_t)rnd(8));
           T("CHAOS read fault FLIP at %u", addr); s_decay++; }
}

/* exact mode: a transient read failure must lose nothing */
static void OpReadFaultExact(void)
{
    uint32_t addr = PickDecayAddr();
    SSFFSSimReadFaultAt(&g_sim, addr, rnd(2), SSF_FS_SIM_READ_FAULT_FAIL);
    T("READ FAULT (transient FAIL) at %u (sector %u pos %u)", addr, addr / SS, addr % SS);
    s_decay++;
}

/* ------------------------------------------------------------------------------------------ */
/* A unit that never programs, or with 4 sectors or more a sector that never erases, does not stop */
/* the log, also with a Mount before each Append (LR15; J1-05, J1-06). The model is done with: only the outcomes count                                 */
static void GoesOn(void)
{
    static uint8_t d[40];
    SSFFSROutcome_t oc; uint32_t at, i, run = 0; bool isDead = (rnd(2) == 0), isBoots = (rnd(3) != 0);

    if (!g_mounted || (g_mode == M_CHAOS)) return;
    SSFFSSimDisarm(&g_sim);
    /* The next record's place, or one of the first in any sector */
    if (rnd(2) && (g_vol.headPos < SS)) at = ((uint32_t)g_vol.head * SS) + g_vol.headPos;
    else at = (rnd(g_n) * SS) + SSF_FSR_RECORD_AREA + rnd(64);
    at -= at % SSF_FSR_PROGRAM_UNIT;
    if ((g_n >= 4u) && !g_isBad && (rnd(3) == 0))
    {
        at -= at % SS;
        if (!SSFFSSimSetBadErase(&g_sim, at)) return;
        T("GOES ON: the sector at %u never erases again", at);
    }
    else if (!SSFFSSimSetBadProgramKind(&g_sim, at, isDead ? SSF_FS_SIM_FAIL_CLEAN : SSF_FS_SIM_FAIL_TORN)) return;
    T("GOES ON: the unit at %u never programs again%s%s", at, isDead ? ", nothing lands" : "",
      isBoots ? ", a Mount before each Append" : "");
    for (i = 0; i < 60; i++)
    {
        if (isBoots)
        {
            Unmount();
            g_mounted = MountKey(g_key, &oc);
            CHECK(g_mounted, "GOES ON: Mount gave %s", OC(oc));
        }
        (void)SSFFSRAppend(&g_vol, d, (SSF_FSR_MAX_RECORD < sizeof(d)) ? SSF_FSR_MAX_RECORD : sizeof(d), &oc);
        run = (oc == SSF_FSR_OUTCOME_OK) ? 0 : (run + 1u);
        CHECK(run <= 4u, "STUCK: %u Appends in a row gave %s", run, OC(oc));
    }
}

static void History(uint64_t seed, long nops)
{
    long i; int c; uint32_t r; bool cuts = true;
    /* One history in four loses a sector for good; drawn apart, so the others keep their runs */
    uint64_t badDraw = Mix(seed + 0xbadul); long badAt = -1;

    g_seed = seed; g_rng = Mix(seed) | 1u; g_opNo = 0; g_trc = 0;
    R64(); R64();
    g_n = (uint16_t)((rnd(10) < 5) ? 3 : (3 + rnd(MAXSECT - 2)));
    memset(g_ea, 0, sizeof(EA) * EA_CAP); memset(g_ne, 0, sizeof(NE) * NE_CAP); g_nne = 0;
    g_nrec = g_first = 0; g_serial = 0; g_npApp = g_npSvc = 0; g_nEverP = 0; g_pReset = false;
    g_pf.active = false; g_silentOut = 0; g_openCount = 0; g_maxEnd = 0; g_mountCtr = 0;
    g_prevStart = g_prevEnd = 0; g_backOk = false; g_keyHistoryMixed = false; g_prevKey = -2; g_tail.valid = false;
    for (c = 0; c < 4; c++) g_nch[c] = 0;
    for (c = 0; c < MAXSECT; c++) g_sectOpen[c] = -1000000;
    for (c = 0; c < 3; c++) { for (i = 0; i < 32; i++) g_keys[c][i] = (uint8_t)R64(); }
    g_key = ENC_BUILD ? ((int)rnd(3) - 1) : -1;
    if (g_key > 1) g_key = 1;
    g_mounted = false; g_cutLen = 0; memset(g_marg, 0, sizeof(g_marg));
    InitDevice();
    g_everUnenc = (g_key < 0);
    if ((badDraw & 3u) == 0) badAt = (long)((badDraw >> 8) % (uint64_t)((nops / 2) + 1));
    T("history seed %llu n %u key %d", (unsigned long long)seed, g_n, g_key);
    FreshVolume("start");

    for (i = 0; i < nops; i++)
    {
        g_opNo = i + 1; s_ops++;
        if (i == badAt)
        {
            uint32_t s = (uint32_t)((badDraw >> 40) % g_n);
            (void)SSFFSSimSetBadErase(&g_sim, s * SS); g_isBad = true; s_badSect++;
            g_badSect = (uint16_t)s;
            T("sector %u never erases again", s);
        }
        if (g_mode == M_CHAOS) MarginalTick();
        if (!g_mounted) { FreshVolume("not mounted"); continue; }
        r = rnd(1000);
        if (r < 430) OpAppend(false);
        else if (r < 470) { uint32_t k = 5 + rnd(60); T("burst %u", k);
                            while (k-- && g_mounted) { OpAppend(true); } }
        else if (r < 570) OpTailRead();
        else if (r < 690) OpService();
        else if (r < 705) OpReset();
        else if (r < 765) OpTask();
        else if (r < 800) OpRemount();
        else if (r < 810) OpFormat();
        else if (r < 830) { uint32_t p = rnd(4); SSFFSSimSetEraseBusy(&g_sim, p); T("EraseBusy %u", p); }
        else if (r < 880)
        {
            if (cuts)
            { uint32_t k = rnd(3) ? rnd(8) : rnd(40); SSFFSSimCut_t kind = (SSFFSSimCut_t)rnd((uint32_t)SSF_FS_SIM_CUT_MAX);
              SSFFSSimCutAt(&g_sim, k, kind); T("arm cut at %u kind %d", k, (int)kind); }
        }
        else if (r < 895)
        {
            SSFFSSimCut_t kind = (SSFFSSimCut_t)rnd((uint32_t)SSF_FS_SIM_CUT_MAX);
            T("CutNow kind %d (erasing %d)", (int)kind, g_sim.isErasing);
            if (g_sim.isErasing && (kind != SSF_FS_SIM_CUT_CLEAN)) { g_cutOff = g_sim.busyOffset; g_cutLen = SS; }
            SSFFSSimCutNow(&g_sim, kind); g_tail.valid = false; AfterCut();
        }
        else if (r < 940)
        {
            if ((g_mode == M_FAIL) || (g_mode == M_CHAOS))
            { uint32_t k = rnd(3) ? rnd(8) : rnd(30); SSFFSSimFail_t kind = (SSFFSSimFail_t)rnd((uint32_t)SSF_FS_SIM_FAIL_MAX);
              (void)FailFired; SSFFSSimFailKindAt(&g_sim, k, kind); T("arm fail at %u kind %d", k, (int)kind); }
            else if (g_mode == M_EXACT) { if (rnd(3) == 0) OpReadFaultExact(); }
        }
        else if (r < 975)
        {
            if (g_mode == M_EXACT) OpDecayExact();
            else if (g_mode == M_CHAOS) OpDecayChaos();
            else Verify(false);
        }
        else { if ((g_mode == M_CHAOS) && rnd(2)) OpDecayChaos(); Verify(false); }
        if (!g_mounted) continue;
        if (Off()) { g_tail.valid = false; AfterCut(); }
    }
    g_opNo = nops + 1;
    if (g_mounted) { Verify(false); Unmount(); }
    MountAndVerify();
    GoesOn();
    Unmount();
    /* A cut that found the simulator's table of unreadable units full was weaker than asked */
    CHECK(g_sim.counters.unreadableDropped == 0, "DROPPED: %llu unreadable marks of cuts dropped",
          (unsigned long long)g_sim.counters.unreadableDropped);
    s_hist++;
}

int main(int argc, char **argv)
{
    uint64_t seed = 1; long count = 1, nops = 600; int i; double secs = 0; time_t t0 = time(NULL);
    long done = 0;

    for (i = 1; i < argc; i++)
    {
        if (!strcmp(argv[i], "--seed")) seed = strtoull(argv[++i], NULL, 0);
        else if (!strcmp(argv[i], "--count")) count = atol(argv[++i]);
        else if (!strcmp(argv[i], "--ops")) nops = atol(argv[++i]);
        else if (!strcmp(argv[i], "--mode")) g_mode = atoi(argv[++i]);
        else if (!strcmp(argv[i], "--secs")) secs = atof(argv[++i]);
        else if (!strcmp(argv[i], "-v")) g_verbose = true;
        else if (!strcmp(argv[i], "--strict-last")) g_lastLenient = false;
        else if (!strcmp(argv[i], "--strict-dd")) g_strictDD = true;
        else if (!strcmp(argv[i], "--strict-cur")) g_strictCur = true;
        else { printf("usage: --seed S --count N --ops K --mode 1..4 --secs T -v\n"); return 3; }
    }
    atexit(AtExit);
    g_mem = malloc((size_t)MAXSECT * SS);
    g_units = malloc(((size_t)MAXSECT * SS / PU + 7u) / 8u);
    g_recs = malloc(sizeof(Rec) * MAXRECS); g_got = malloc(sizeof(Got) * MAXRECS);
    g_ea = malloc(sizeof(EA) * EA_CAP); g_ne = malloc(sizeof(NE) * NE_CAP);
    for (done = 0; done < count; done++)
    {
        if ((secs > 0) && (difftime(time(NULL), t0) >= secs)) break;
        /* ops per history vary with the seed */
        History(seed + (uint64_t)done, nops / 2 + (long)(Mix(seed + (uint64_t)done) % (uint64_t)(nops + 1)));
    }
    g_done = true;
    printf("PASS PU=%u SS=%u MAXREC=%u CONS=%d ENC=%d WORK=%u mode=%d seeds=%llu..%llu histories=%llu "
           "ops=%llu cuts=%llu failsFired=%llu mounts=%llu appendOk=%llu appendFail=%llu opens=%llu "
           "svc=%llu resets=%llu formats=%llu verifies=%llu recsRead=%llu pendLanded=%llu "
           "resetLanded=%llu fmtLanded=%llu encStreams=%llu decay=%llu blastLost=%llu "
           "mountFail(NF/KEY/DEV)=%llu/%llu/%llu doubleDEVICE=%llu softCur=%llu wrongKeyProbes=%llu "
           "gaps(CORRUPT/AUTH/LOST)=%llu/%llu/%llu END/BUF_TOO_SMALL-moved=%llu F1-lastNotEnd=%llu KEY-with-one-key=%llu CORRUPT-tell-unchanged=%llu badSectors=%llu\n",
           PU, SS, MAXREC, NCONS, (int)ENC_BUILD, (unsigned)SSF_FSR_WORK_BUF_SIZE, g_mode,
           (unsigned long long)seed, (unsigned long long)(seed + (uint64_t)done - 1u),
           (unsigned long long)s_hist, (unsigned long long)s_ops, (unsigned long long)s_cuts,
           (unsigned long long)s_failsFired, (unsigned long long)s_mounts,
           (unsigned long long)s_appOk, (unsigned long long)s_appFail, (unsigned long long)s_opens,
           (unsigned long long)s_svc, (unsigned long long)s_resets, (unsigned long long)s_formats,
           (unsigned long long)s_verifies, (unsigned long long)s_recsRead,
           (unsigned long long)s_pendLanded, (unsigned long long)s_resetLanded,
           (unsigned long long)s_fmtLanded, (unsigned long long)s_enc, (unsigned long long)s_decay,
           (unsigned long long)s_blastLost, (unsigned long long)s_mountFailNF,
           (unsigned long long)s_mountFailKey, (unsigned long long)s_mountFailDev,
           (unsigned long long)s_doubleDev, (unsigned long long)s_softCur,
           (unsigned long long)s_wrongKeyChk, (unsigned long long)s_corrupt,
           (unsigned long long)s_authfail, (unsigned long long)s_lost, (unsigned long long)s_movedNoRec, (unsigned long long)s_lastNotEnd, (unsigned long long)s_keySingle, (unsigned long long)s_corruptNoMove,
           (unsigned long long)s_badSect);
    return 0;
}
