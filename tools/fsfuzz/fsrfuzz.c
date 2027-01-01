/* --------------------------------------------------------------------------------------------- */
/* fsrfuzz: random histories of ssffsr calls on ssffssim, each result checked against a model of */
/* what the log may hold (wip/ssffsr_standard.txt). Built and run by tools/fsfuzz/run.sh, which  */
/* lists the options. The module is unmodified; the linker wraps the simulator's program and     */
/* erase so that the model sees which sector an erase was tried on and where a cut op was.       */
/*                                                                                               */
/* Modes:                                                                                        */
/*   1  cuts of every shape, none with weak bits (RF01)                                          */
/*   2  cuts, and programs and erases that fail and say so (RF04); one history in four has a     */
/*      sector or a unit that is bad for good from some step on (RN08)                           */
/*   3  cuts and decay: a flipped bit or a unit that no longer reads (RF05). Records of a sector */
/*      that was hit may be lost; no other record may be (RA03)                                  */
/*   4  all of these at any time, bits of a cut op that read either way, reads that fail or      */
/*      return a wrong bit. Safety only: nothing returned that was not appended, no cursor that  */
/*      Service never got, no trap, no bad access                                                */
/* In modes 1 and 2 every acknowledged record that the ring has not given up is read, in order,  */
/* each cursor is the last acknowledged one or one of a failed Service after it (RN05), and a    */
/* Mount succeeds. In modes 1 to 3 no program unit is programmed twice between erases.           */
/* --------------------------------------------------------------------------------------------- */
#include <stdio.h>
#include <stdlib.h>
#include <stdarg.h>
#include <string.h>
#include <stdint.h>
#include <stdbool.h>
#include "ssfport.h"
#include "ssffsr.h"
#include "ssffssim.h"
#include "ssfprng.h"
#define FSC_WRAP_FSR
#include "../../unittest/_storage/fs_contract.h"   /* Every call checked against its doc row */

#define SS ((uint32_t)SSF_FSR_SECTOR_SIZE)
#define PU ((uint32_t)SSF_FSR_PROGRAM_UNIT)
#define MAXREC ((uint32_t)SSF_FSR_MAX_RECORD)
#define NCONS ((uint8_t)SSF_FSR_MAX_CONSUMERS)
#define MAXSECT (6u)
#define ENC_BUILD (SSF_FSR_ENABLE_ENCRYPTION == 1)
#define MAXRECS (100000u)
#define MAXVALS (20000u)

#define M_CUTS (1)
#define M_FAILS (2)
#define M_DECAY (3)
#define M_ALL (4)

#define R_ACKED (1u)                   /* Append returned true */
#define R_MAYBE (2u)                   /* Append failed or was cut: read, or one CORRUPT */
#define R_DEAD (3u)                    /* Before the last Format: never read again (RA09) */

typedef struct
{
    uint64_t off;                      /* Its offset if acknowledged */
    uint16_t len;
    uint8_t state;
    bool isFree;                       /* Not owed: its sector was given up, erased or hit */
} Rec_t;

static uint64_t g_seed;
static uint64_t g_rng;
static int g_mode = M_CUTS;
static bool g_verbose;
static long g_op;
static long g_ops = 400;
static uint8_t g_mem[MAXSECT * SSF_FSR_SECTOR_SIZE];
static uint8_t g_units[((MAXSECT * SSF_FSR_SECTOR_SIZE) / SSF_FSR_PROGRAM_UNIT / 8u) + 1u];
static SSFFSSim_t g_sim;
static SSFFSRVol_t g_vol;
static bool g_isMounted;
static uint16_t g_n;                   /* Sectors */
static bool g_isKeyed;
static uint8_t g_key[SSF_FSR_KEY_SIZE];
static uint8_t g_salt[SSF_FSR_SALT_SIZE];
static bool g_isDone;
static bool g_isOver;                  /* No volume can be made: the history ends */

/* The model */
static Rec_t *g_rec;
static uint32_t g_recCount;
static uint32_t g_recLive;             /* The first record of this Format */
static uint64_t g_cur[SSF_FSR_CURSOR_SLOTS];       /* The last cursor seen or acknowledged */
static uint64_t *g_val[SSF_FSR_CURSOR_SLOTS];      /* Every offset given to Service */
static uint32_t g_valCount[SSF_FSR_CURSOR_SLOTS];
static uint32_t g_valAcked[SSF_FSR_CURSOR_SLOTS];  /* Index in g_val of the last acknowledged */
static uint32_t g_events;              /* Cuts and failed calls of this Format: bad records */
static bool g_isHit[MAXSECT];          /* Decay in this sector since its last erase */
static bool g_isHeader[MAXSECT];       /* A header written and not erased since */
static bool g_isBad;                   /* A sector or unit is bad for good */
static bool g_isFlaky;                 /* Weak bits or read faults were used: mode 4 */
static SSFFSRReader_t g_reader[SSF_FSR_CURSOR_SLOTS];
static uint64_t g_start;               /* The last startOffset of this mount */
static uint64_t g_end;
static uint32_t g_cutOff;              /* The last program or erase: where */
static uint32_t g_cutLen;
static uint8_t g_data[SSF_FSR_MAX_RECORD];
static uint8_t g_buf[SSF_FSR_MAX_RECORD];
static uint8_t *g_seen;

static uint64_t s_hist, s_appends, s_appendFails, s_cuts, s_fails, s_mounts, s_reads, s_services;
static uint64_t s_corrupt, s_lost, s_decays, s_formats, s_opens, s_maybeRead, s_mountFails;

/* --------------------------------------------------------------------------------------------- */
/* Trace and failure                                                                             */
/* --------------------------------------------------------------------------------------------- */
#define TR_N (300)
static char g_tr[TR_N][160];
static long g_trCount;

static void T(const char *fmt, ...)
{
    va_list ap;
    char *p = g_tr[g_trCount % TR_N];
    int k = snprintf(p, 160, "%ld: ", g_op);

    va_start(ap, fmt);
    vsnprintf(p + k, 160u - (size_t)k, fmt, ap);
    va_end(ap);
    if (g_verbose) { printf("%s\n", p); fflush(stdout); }
    g_trCount++;
}

static void Fail(const char *fmt, ...)
{
    va_list ap;
    long i;

    printf("FAIL: ");
    va_start(ap, fmt);
    vprintf(fmt, ap);
    va_end(ap);
    printf("\nseed %llu mode %d op %ld: PU=%u SS=%u MAXREC=%u CONS=%u ENC=%d WORK=%u n=%u "
           "keyed=%d\n",
           (unsigned long long)g_seed, g_mode, g_op, PU, SS, MAXREC, (unsigned)NCONS,
           (int)ENC_BUILD, (unsigned)SSF_FSR_WORK_BUF_SIZE, (unsigned)g_n, (int)g_isKeyed);
    for (i = (g_trCount > TR_N) ? (g_trCount - TR_N) : 0; (g_verbose == false) && (i < g_trCount);
         i++) printf("%s\n", g_tr[i % TR_N]);
    fflush(stdout);
    g_isDone = true;
    exit(2);
}
#define CHECK(c, ...) do { if (!(c)) Fail(__VA_ARGS__); } while (0)

static void FSContractFail(const char *call, bool result, int outcome)
{
    Fail("CONTRACT %s returned %s with outcome %d, not in its doc row", call,
         result ? "true" : "false", outcome);
}

static void AtExit(void)
{
    if (g_isDone) return;
    printf("FAIL: exit without completion (an assert of the module or the simulator?)\n");
    printf("seed %llu mode %d op %ld\n", (unsigned long long)g_seed, g_mode, g_op);
    fflush(stdout);
}

static uint64_t R64(void)
{
    g_rng += 0x9e3779b97f4a7c15ull;
    {
        uint64_t z = g_rng;
        z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ull;
        z = (z ^ (z >> 27)) * 0x94d049bb133111ebull;
        return z ^ (z >> 31);
    }
}
static uint32_t Rnd(uint32_t n) { return (n != 0) ? (uint32_t)((R64() >> 20) % n) : 0; }

/* Record id's payload: the id, then bytes that depend on the id and the place */
static void Gen(uint32_t id, uint16_t len, uint8_t *out)
{
    uint32_t x = (id * 2654435761u) + 0x1234567u;
    uint16_t i;

    for (i = 0; i < len; i++)
    {
        x = (x * 1103515245u) + 12345u;
        out[i] = (i < 4u) ? (uint8_t)(id >> (8u * i)) : (uint8_t)(x >> 16);
    }
}

static uint32_t Phys(uint64_t off) { return (uint32_t)((off / SS) % g_n); }

/* --------------------------------------------------------------------------------------------- */
/* The simulator's program and erase, wrapped: where the last op was, and what an erase frees.   */
/* --------------------------------------------------------------------------------------------- */
bool __real_SSFFSSimProgram(void *ctx, uint32_t offset, const uint8_t *data, size_t len);
bool __wrap_SSFFSSimProgram(void *ctx, uint32_t offset, const uint8_t *data, size_t len);
bool __wrap_SSFFSSimProgram(void *ctx, uint32_t offset, const uint8_t *data, size_t len)
{
    g_cutOff = offset;
    g_cutLen = (uint32_t)len;
    return __real_SSFFSSimProgram(ctx, offset, data, len);
}

bool __real_SSFFSSimEraseStart(void *ctx, uint32_t offset);
bool __wrap_SSFFSSimEraseStart(void *ctx, uint32_t offset);
bool __wrap_SSFFSSimEraseStart(void *ctx, uint32_t offset)
{
    uint32_t p = offset / SS;
    uint32_t i;
    bool isErased;

    /* Whatever becomes of it, the records of this sector are no longer owed */
    for (i = g_recLive; i < g_recCount; i++)
    {
        if ((g_rec[i].state != R_DEAD) && (Phys(g_rec[i].off) == p)) g_rec[i].isFree = true;
    }
    g_isHeader[p] = false;
    g_cutOff = offset;
    g_cutLen = SS;
    isErased = __real_SSFFSSimEraseStart(ctx, offset);
    if (isErased) g_isHit[p] = false;
    return isErased;
}

/* --------------------------------------------------------------------------------------------- */
/* Checks                                                                                        */
/* --------------------------------------------------------------------------------------------- */
static bool IsStrict(void) { return (g_mode == M_CUTS) || (g_mode == M_FAILS); }

/* Reads a record with reader; returns its id, or UINT32_MAX with the outcome if none was read */
static uint32_t ReadOne(SSFFSRReader_t *reader, SSFFSROutcome_t *outcome)
{
    size_t len = 0;
    uint32_t id;

    memset(g_buf, 0x77, sizeof(g_buf));
    if (SSFFSRReadRecord(&g_vol, reader, g_buf, sizeof(g_buf), &len, outcome) == false)
    {
        /* With a key no damage of flash gives AUTH_FAIL: the CRC is checked first */
        CHECK(*outcome != SSF_FSR_OUTCOME_AUTH_FAIL, "AUTH_FAIL, and nothing was forged");
        CHECK(*outcome != SSF_FSR_OUTCOME_BUF_TOO_SMALL, "BUF_TOO_SMALL with a full buffer");
        if (*outcome == SSF_FSR_OUTCOME_CORRUPT) s_corrupt++;
        if (*outcome == SSF_FSR_OUTCOME_LOST) s_lost++;
        return UINT32_MAX;
    }
    s_reads++;
    CHECK(len >= 4u, "a record of %u bytes, none was appended", (unsigned)len);
    id = (uint32_t)g_buf[0] | ((uint32_t)g_buf[1] << 8) | ((uint32_t)g_buf[2] << 16) |
         ((uint32_t)g_buf[3] << 24);
    CHECK((id >= g_recLive) && (id < g_recCount) && (g_rec[id].state != R_DEAD),
          "record %u read, which is not of this log", (unsigned)id);
    CHECK(len == g_rec[id].len, "record %u read with %u bytes, appended with %u", (unsigned)id,
          (unsigned)len, (unsigned)g_rec[id].len);
    Gen(id, g_rec[id].len, g_data);
    CHECK(memcmp(g_buf, g_data, len) == 0, "record %u read with other content", (unsigned)id);
    if (g_rec[id].state == R_MAYBE) s_maybeRead++;
    return id;
}

/* Reads the whole log and checks it against the model, and the cursors */
static void Verify(const char *when)
{
    SSFFSRReader_t reader;
    SSFFSRStat_t stat;
    SSFFSROutcome_t outcome;
    uint64_t cursor;
    uint64_t owedFrom = UINT64_MAX;
    uint32_t last = UINT32_MAX;
    uint32_t corrupt = 0;
    uint32_t guard;
    uint32_t id;
    uint32_t i;
    uint8_t c;

    SSFFSRStat(&g_vol, &stat);
    CHECK((stat.startOffset <= stat.endOffset) && (stat.sectorCount == g_n) &&
          (stat.encrypted == g_isKeyed) &&
          ((stat.endOffset - stat.startOffset) <= ((uint64_t)g_n * SS)), "%s: Stat %llu to %llu",
          when, (unsigned long long)stat.startOffset, (unsigned long long)stat.endOffset);
    memset(g_seen, 0, g_recCount);
    for (i = g_recLive; i < g_recCount; i++)
    {
        if ((g_rec[i].state == R_ACKED) && (g_rec[i].isFree == false) &&
            (g_rec[i].off >= stat.startOffset) && (g_rec[i].off < owedFrom))
        { owedFrom = g_rec[i].off; }
    }
    SSFFSRReaderInit(&g_vol, &reader, SSF_FSR_FROM_OLDEST, 0);
    CHECK(SSFFSRTell(&reader) == stat.startOffset, "%s: a reader from the oldest not at the start",
          when);
    for (guard = 0; guard < (MAXRECS + 100u); guard++)
    {
        id = ReadOne(&reader, &outcome);
        if (id == UINT32_MAX)
        {
            if (outcome == SSF_FSR_OUTCOME_END) break;
            /* Bad records of a sector that was being given up do not count */
            if ((outcome == SSF_FSR_OUTCOME_CORRUPT) && (SSFFSRTell(&reader) > owedFrom))
            { corrupt++; }
            CHECK((outcome != SSF_FSR_OUTCOME_LOST) || (IsStrict() == false),
                  "%s: LOST for a reader from the oldest", when);
            continue;
        }
        /* Order, and none twice (RA05). A bad read at Mount can break the order (RN11) */
        CHECK(g_seen[id] == 0, "%s: record %u read twice", when, (unsigned)id);
        CHECK(g_isFlaky || (last == UINT32_MAX) || (id > last), "%s: record %u read after %u",
              when, (unsigned)id, (unsigned)last);
        g_seen[id] = 1u;
        last = id;
    }
    CHECK(guard < (MAXRECS + 100u), "%s: the log does not end", when);
    CHECK(SSFFSRTell(&reader) == stat.endOffset, "%s: a reader at END not at the end", when);

    /* Nothing acknowledged is missing but what its sector's erase or a hit excuses (RA01, RA03) */
    for (i = g_recLive; (g_mode != M_ALL) && (i < g_recCount); i++)
    {
        if ((g_rec[i].state != R_ACKED) || g_rec[i].isFree || (g_seen[i] != 0)) continue;
        if (g_rec[i].off < stat.startOffset) continue;
        Fail("%s: record %u at %llu, acknowledged, is not read (start %llu end %llu)", when,
             (unsigned)i, (unsigned long long)g_rec[i].off, (unsigned long long)stat.startOffset,
             (unsigned long long)stat.endOffset);
    }
    /* Each cut or failed call leaves one bad record at most (RN02) */
    CHECK((IsStrict() == false) || (corrupt <= g_events),
          "%s: %u CORRUPT after %u cuts and failures", when, (unsigned)corrupt,
          (unsigned)g_events);

    /* Cursors (RA07) */
    for (c = 0; c < NCONS; c++)
    {
        cursor = SSFFSRServiceTell(&g_vol, c);
        if (cursor == g_cur[c]) continue;
        for (i = IsStrict() ? (g_valAcked[c] + 1u) : 0; i < g_valCount[c]; i++)
        {
            if (g_val[c][i] == cursor) break;
        }
        CHECK((i < g_valCount[c]) || ((IsStrict() == false) && (cursor == 0)),
              "%s: client %u cursor %llu, the model has %llu", when, (unsigned)c,
              (unsigned long long)cursor, (unsigned long long)g_cur[c]);
        CHECK((IsStrict() == false) || (cursor > g_cur[c]), "%s: client %u cursor went back", when,
              (unsigned)c);
        T("cursor %u is %llu (was %llu)", (unsigned)c, (unsigned long long)cursor,
          (unsigned long long)g_cur[c]);
        g_cur[c] = cursor;
        if (i < g_valCount[c]) g_valAcked[c] = i;
    }
}

/* After a call that returned: the ends of the log never go back within a mount */
static void Ends(void)
{
    SSFFSRStat_t stat;

    SSFFSRStat(&g_vol, &stat);
    CHECK((stat.startOffset >= g_start) && (stat.endOffset >= g_end),
          "the log went back: %llu to %llu",
          (unsigned long long)stat.startOffset, (unsigned long long)stat.endOffset);
    g_start = stat.startOffset;
    g_end = stat.endOffset;
}

/* --------------------------------------------------------------------------------------------- */
/* Format, Mount                                                                                 */
/* --------------------------------------------------------------------------------------------- */
static void Forget(void)
{
    uint32_t i;
    uint8_t c;

    for (i = g_recLive; i < g_recCount; i++) g_rec[i].state = R_DEAD;
    g_recLive = g_recCount;
    for (c = 0; c < SSF_FSR_CURSOR_SLOTS; c++)
    {
        g_cur[c] = 0;
        g_valCount[c] = 0;
        g_valAcked[c] = 0;
        g_val[c][g_valCount[c]++] = 0;
    }
    g_events = 0;
}

/* Formats until it returns true, with no fault; from then on nothing of the old log is found. */
/* With a sector bad for good it may never: the history ends there                              */
static void FormatFresh(const char *why)
{
    SSFFSROutcome_t outcome;
    uint32_t tries;

    SSFFSSimPowerOn(&g_sim);
    SSFFSSimDisarm(&g_sim);
    for (tries = 0; tries < 3u; tries++)
    {
        if (SSFFSRFormat(&g_sim, g_n, g_isKeyed ? g_key : NULL, g_isKeyed ? sizeof(g_key) : 0,
                         g_isKeyed ? g_salt : NULL, &outcome)) break;
        CHECK(g_isBad, "%s: Format failed with no fault", why);
    }
    s_formats++;
    T("format (%s)%s", why, (tries < 3u) ? "" : " failed");
    Forget();
    memset(g_isHeader, 0, sizeof(g_isHeader));
    g_isHeader[0] = true;
    g_isOver = (tries == 3u);
}

static void Unmount(void)
{
    if (g_isMounted) SSFFSRUnmount(&g_vol);
    g_isMounted = false;
}

/* Mounts; returns false if there is no volume to go on with */
static bool Mount(void)
{
    static const SSFFSRVol_t zero;
    SSFFSROutcome_t outcome = SSF_FSR_OUTCOME_OK;
    const uint8_t *key = g_isKeyed ? g_key : NULL;
    size_t keyLen = g_isKeyed ? sizeof(g_key) : 0;
    uint32_t p;
    uint8_t c;
    bool isAny = false;

    Unmount();
    SSFFSSimPowerOn(&g_sim);
    if ((g_mode == M_ALL) && (Rnd(6u) == 0))
    {
        SSFFSSimReadOutageAt(&g_sim, Rnd(2u * g_n), 1u + Rnd(3u));
        g_isFlaky = true;
    }
    s_mounts++;
    if (SSFFSRMount(&g_vol, &g_sim, g_n, key, keyLen, &outcome) == false)
    {
        SSFFSSimDisarm(&g_sim);
        s_mountFails++;
        T("mount failed, outcome %d", (int)outcome);
        CHECK(memcmp(&g_vol, &zero, sizeof(zero)) == 0,
              "a failed Mount left the volume object set");
        CHECK((outcome == SSF_FSR_OUTCOME_NOT_FORMATTED) || (outcome == SSF_FSR_OUTCOME_DEVICE),
              "Mount with the right key and build: outcome %d", (int)outcome);
        /* No header that was written and not erased or hit since may be left (RA04) */
        for (p = 0; p < g_n; p++) isAny = isAny || (g_isHeader[p] && (g_isHit[p] == false));
        CHECK((IsStrict() == false) || g_isBad, "Mount failed after cuts and failures alone");
        CHECK((g_mode != M_DECAY) || (isAny == false), "Mount failed with a whole header left");
        if (g_mode == M_ALL)
        {
            /* Once more, with every read answering */
            if (SSFFSRMount(&g_vol, &g_sim, g_n, key, keyLen, &outcome)) goto mounted;
        }
        return false;
    }
mounted:
    SSFFSSimDisarm(&g_sim);
    g_isMounted = true;
    g_start = 0;
    g_end = 0;
    Ends();
    for (c = 0; c < NCONS; c++) SSFFSRReaderInit(&g_vol, &g_reader[c], SSF_FSR_FROM_SERVICE, c);
    Verify("after Mount");
    for (c = 0; c < NCONS; c++)
    {
        CHECK(SSFFSRTell(&g_reader[c]) >= g_cur[c], "a reader from the cursor of %u is below it",
              (unsigned)c);
    }
    return true;
}

static void MountOrFormat(void)
{
    if (g_isOver || Mount()) return;
    FormatFresh("no volume");
    if (g_isOver) return;
    if (Mount() == false)
    {
        CHECK(g_isBad, "Mount failed after a Format");
        g_isOver = true;
    }
}

/* Another key is refused, and so is none, or one where none was given (RA16) */
static void WrongKey(void)
{
    SSFFSROutcome_t outcome = SSF_FSR_OUTCOME_OK;
    uint8_t key[SSF_FSR_KEY_SIZE];
    bool isNone = g_isKeyed && (Rnd(2u) == 0);

    if ((ENC_BUILD == 0) || (IsStrict() == false) || g_isBad) return;
    Unmount();
    memcpy(key, g_key, sizeof(key));
    key[Rnd(sizeof(key))] ^= (uint8_t)(1u << Rnd(8u));
    CHECK((SSFFSRMount(&g_vol, &g_sim, g_n, isNone ? NULL : key, isNone ? 0 : sizeof(key),
                       &outcome) == false) && (outcome == SSF_FSR_OUTCOME_KEY),
          "Mount with another key: outcome %d", (int)outcome);
    T("another key refused");
}

/* --------------------------------------------------------------------------------------------- */
/* Faults                                                                                        */
/* --------------------------------------------------------------------------------------------- */
static bool g_wasFailArmed;

/* Before a call that writes: perhaps a cut or a failure in one of its next ops */
static void Arm(void)
{
    g_wasFailArmed = false;
    if (Rnd(100u) < 10u)
    {
        SSFFSSimCutAt(&g_sim, Rnd(6u), (SSFFSSimCut_t)Rnd((uint32_t)SSF_FS_SIM_CUT_MAX));
    }
    else if ((g_mode != M_CUTS) && (g_mode != M_DECAY) && (Rnd(100u) < 8u))
    {
        /* Not SILENT: the simulator cannot run an erase that did nothing and says it did */
        static const SSFFSSimFail_t kinds[3] =
        { SSF_FS_SIM_FAIL_CLEAN, SSF_FS_SIM_FAIL_LATE, SSF_FS_SIM_FAIL_TORN };
        SSFFSSimFailKindAt(&g_sim, Rnd(6u), kinds[Rnd(3u)]);
        g_wasFailArmed = true;
    }
}

/* After it: returns true if a cut took the power, with the device on again */
static bool WasCut(void)
{
    uint32_t i;

    if (g_sim.isPoweredOff == false)
    {
        if (g_wasFailArmed && (g_sim.isFailArmed == false)) s_fails++;
        return false;
    }
    s_cuts++;
    g_events++;
    SSFFSSimPowerOn(&g_sim);
    SSFFSSimDisarm(&g_sim);
    T("cut at %u + %u", (unsigned)g_cutOff, (unsigned)g_cutLen);
    if ((g_mode == M_ALL) && (Rnd(2u) == 0) && (g_cutLen > 0))
    {
        /* Bits of the cut op that read either way (RN04) */
        g_isFlaky = true;
        for (i = 0; i < (1u + Rnd(3u)); i++)
        { (void)SSFFSSimSetMarginal(&g_sim, g_cutOff + Rnd(g_cutLen), (uint8_t)Rnd(8u)); }
    }
    return true;
}

/* Was a failure of the call just made one that a fault explains? */
static void Explained(const char *call)
{
    g_events++;
    CHECK(g_isBad || (g_wasFailArmed && (g_sim.isFailArmed == false)),
          "%s returned DEVICE with no fault", call);
    SSFFSSimDisarm(&g_sim);
}

/* --------------------------------------------------------------------------------------------- */
/* Ops                                                                                           */
/* --------------------------------------------------------------------------------------------- */
static void OpAppend(void)
{
    SSFFSROutcome_t outcome;
    Rec_t *rec = &g_rec[g_recCount];
    uint64_t newest = g_vol.newest;
    uint32_t len = (Rnd(4u) == 0) ? (MAXREC - Rnd(SSF_MIN(MAXREC - 3u, 8u))) :
                   (4u + Rnd(SSF_MIN(MAXREC - 3u, 120u)));
    bool isAdded;

    if (g_recCount >= MAXRECS) return;
    Gen(g_recCount, (uint16_t)len, g_data);
    memset(rec, 0, sizeof(*rec));
    rec->len = (uint16_t)len;
    rec->state = R_MAYBE;
    rec->off = ((g_vol.newest + 1u) * (uint64_t)SS);   /* Unknown yet; not in a sector that is */
    rec->isFree = true;
    g_recCount++;
    Arm();
    isAdded = SSFFSRAppend(&g_vol, g_data, len, &outcome);
    if (WasCut())
    {
        s_appendFails++;
        T("append %u len %u: cut", (unsigned)(g_recCount - 1u), (unsigned)len);
        MountOrFormat();
        return;
    }
    if (isAdded == false)
    {
        s_appendFails++;
        T("append %u len %u: DEVICE", (unsigned)(g_recCount - 1u), (unsigned)len);
        Explained("Append");
        Ends();
        return;
    }
    SSFFSSimDisarm(&g_sim);
    s_appends++;
    Ends();
    rec->state = R_ACKED;
    rec->off = g_end - SSF_FSR_RECORD_SIZE(len, g_isKeyed ? SSF_FSR_ENC_TAIL_SIZE :
                                                            SSF_FSR_PLAIN_TAIL_SIZE);
    /* In a sector that decay has hit the record is not owed (RN04, RN06) */
    rec->isFree = g_isHit[Phys(rec->off)];
    CHECK((rec->off / SS) == g_vol.newest, "the record is not in the newest sector");
    if (g_vol.newest != newest) { s_opens++; g_isHeader[Phys(rec->off)] = true; }
    T("append %u len %u at %llu", (unsigned)(g_recCount - 1u), (unsigned)len,
      (unsigned long long)rec->off);
}

/* A client reads some records and perhaps releases them */
static void OpClient(void)
{
    SSFFSROutcome_t outcome;
    uint64_t newest = g_vol.newest;
    uint64_t through;
    uint64_t programs;
    uint32_t n = 1u + Rnd(6u);
    uint8_t c = (uint8_t)Rnd(NCONS);
    bool isDone;

    while (n-- != 0)
    {
        if ((ReadOne(&g_reader[c], &outcome) == UINT32_MAX) && (outcome == SSF_FSR_OUTCOME_END))
        { break; }
    }
    if (Rnd(3u) != 0) return;
    through = SSFFSRTell(&g_reader[c]);
    if (g_valCount[c] >= MAXVALS) return;
    g_val[c][g_valCount[c]++] = through;
    Arm();
    programs = g_sim.counters.programs;
    isDone = SSFFSRService(&g_vol, c, through, &outcome);
    if (WasCut())
    {
        T("service %u through %llu: cut", (unsigned)c, (unsigned long long)through);
        MountOrFormat();
        return;
    }
    if (isDone == false)
    {
        T("service %u through %llu: DEVICE", (unsigned)c, (unsigned long long)through);
        Explained("Service");
        CHECK(SSFFSRServiceTell(&g_vol, c) == g_cur[c], "a failed Service moved the cursor");
        Ends();
        return;
    }
    SSFFSSimDisarm(&g_sim);
    s_services++;
    /* Unchanged costs nothing (RA10) */
    CHECK((outcome != SSF_FSR_OUTCOME_UNCHANGED) || (g_sim.counters.programs == programs),
          "a Service that changed nothing wrote");
    CHECK((outcome == SSF_FSR_OUTCOME_UNCHANGED) == (through <= g_cur[c]),
          "Service through %llu over %llu: outcome %d", (unsigned long long)through,
          (unsigned long long)g_cur[c], (int)outcome);
    if (through > g_cur[c])
    {
        g_cur[c] = through;
        g_valAcked[c] = g_valCount[c] - 1u;
    }
    CHECK(SSFFSRServiceTell(&g_vol, c) == g_cur[c], "ServiceTell is not what Service took");
    Ends();
    if (g_vol.newest != newest) { s_opens++; g_isHeader[g_vol.newest % g_n] = true; }
    T("service %u through %llu", (unsigned)c, (unsigned long long)through);
}

/* A bit flips, or a unit no longer reads (RF05): the sector's records are no longer owed */
static void OpDecay(void)
{
    uint32_t at = Rnd((uint32_t)g_n * SS);
    uint32_t p = at / SS;
    uint32_t i;

    /* Mostly where something is: headers, and the sectors of the log */
    if (Rnd(3u) == 0) at = (p * SS) + Rnd(SSF_FSR_HEADER_SIZE + 64u);
    for (i = g_recLive; i < g_recCount; i++)
    {
        if ((g_rec[i].state != R_DEAD) && (Phys(g_rec[i].off) == p)) g_rec[i].isFree = true;
    }
    g_isHit[p] = true;
    s_decays++;
    /* The simulator keeps count of few erased bytes with a flipped bit */
    if ((Rnd(4u) == 0) ||
        ((g_mem[at] == 0xffu) && (g_sim.decayedCount >= SSF_FS_SIM_MAX_DECAYED)))
    {
        (void)SSFFSSimSetUnreadable(&g_sim, at - (at % PU));
        T("decay: unit at %u unreadable", (unsigned)at);
    }
    else
    {
        SSFFSSimFlipBit(&g_sim, at, (uint8_t)Rnd(8u));
        T("decay: bit at %u", (unsigned)at);
    }
}

/* From some step on a sector never erases, or a unit never programs (RN08) */
static void OpBad(void)
{
    uint32_t p = Rnd(g_n);

    g_isBad = true;
    if (Rnd(2u) == 0) (void)SSFFSSimSetBadErase(&g_sim, p * SS);
    else (void)SSFFSSimSetBadProgram(&g_sim, (p * SS) + ((Rnd(SS / PU)) * PU));
    T("sector %u bad", (unsigned)p);
}

static void OpFormat(void)
{
    SSFFSROutcome_t outcome;
    bool isFormatted;

    Unmount();
    Arm();
    isFormatted = SSFFSRFormat(&g_sim, g_n, g_isKeyed ? g_key : NULL,
                               g_isKeyed ? sizeof(g_key) : 0, g_isKeyed ? g_salt : NULL, &outcome);
    if (WasCut() || (isFormatted == false))
    {
        /* A part of the old log, or nothing (RN07): formatted again */
        T("format: cut or failed");
        if (isFormatted == false) SSFFSSimDisarm(&g_sim);
        FormatFresh("after a Format that did not end");
    }
    else
    {
        SSFFSSimDisarm(&g_sim);
        s_formats++;
        Forget();
        memset(g_isHeader, 0, sizeof(g_isHeader));
        g_isHeader[0] = true;
        T("format");
    }
    MountOrFormat();
}

static void History(void)
{
    uint8_t simSeed[SSF_PRNG_ENTROPY_SIZE];
    uint32_t r;
    uint8_t c;
    long badAt = -1;

    memset(g_mem, 0xff, sizeof(g_mem));
    g_n = (uint16_t)(SSF_FSR_MIN_SECTORS + Rnd(MAXSECT - SSF_FSR_MIN_SECTORS + 1u));
    g_isKeyed = ENC_BUILD && (Rnd(3u) != 0);
    for (r = 0; r < sizeof(g_key); r++) g_key[r] = (uint8_t)R64();
    for (r = 0; r < sizeof(g_salt); r++) g_salt[r] = (uint8_t)R64();
    SSFFSSimInit(&g_sim, g_mem, (size_t)g_n * SS, g_n, SS, PU, NULL);
    for (r = 0; r < sizeof(simSeed); r++) simSeed[r] = (uint8_t)R64();
    SSFFSSimSetSeed(&g_sim, simSeed, sizeof(simSeed));
    if (g_mode != M_ALL) SSFFSSimTrackUnits(&g_sim, g_units, sizeof(g_units));
    memset(&g_vol, 0, sizeof(g_vol));
    g_isMounted = false;
    g_isBad = false;
    g_isOver = false;
    g_isFlaky = false;
    memset(g_isHit, 0, sizeof(g_isHit));
    g_recCount = 0;
    g_recLive = 0;
    for (c = 0; c < SSF_FSR_CURSOR_SLOTS; c++) g_valCount[c] = 0;
    FormatFresh("new");
    CHECK((g_isOver == false) && Mount(), "Mount of a new volume failed");
    if (((g_mode == M_FAILS) || (g_mode == M_ALL)) && (Rnd(4u) == 0)) badAt = (long)Rnd(g_ops);

    for (g_op = 0; g_op < g_ops; g_op++)
    {
        if (g_op == badAt) OpBad();
        if (g_isMounted == false) MountOrFormat();
        if (g_isOver || (g_isMounted == false)) break;
        r = Rnd(100u);
        if (r < 60u) OpAppend();
        else if (r < 82u) OpClient();
        else if (r < 88u) Verify("in RAM");
        else if (r < 94u) { T("remount"); MountOrFormat(); }
        else if (r < 95u) { WrongKey(); if (g_isMounted == false) MountOrFormat(); }
        else if (r < 96u) OpFormat();
        else if ((g_mode == M_DECAY) || (g_mode == M_ALL)) OpDecay();
    }
    if (g_isMounted) Verify("at the end");
    Unmount();
    CHECK((g_sim.counters.unreadableDropped == 0), "DROPPED: a cut marked fewer units than drawn");
    SSFFSSimDeInit(&g_sim);
    s_hist++;
}

int main(int argc, char **argv)
{
    uint64_t seed = 1;
    uint64_t count = 100;
    uint64_t h;
    int i;
    uint8_t c;

    for (i = 1; i < argc; i++)
    {
        if ((strcmp(argv[i], "--seed") == 0) && ((i + 1) < argc))
        { seed = strtoull(argv[++i], NULL, 0); }
        else if ((strcmp(argv[i], "--count") == 0) && ((i + 1) < argc))
        { count = strtoull(argv[++i], NULL, 0); }
        else if ((strcmp(argv[i], "--ops") == 0) && ((i + 1) < argc)) g_ops = atol(argv[++i]);
        else if ((strcmp(argv[i], "--mode") == 0) && ((i + 1) < argc)) g_mode = atoi(argv[++i]);
        else if (strcmp(argv[i], "-v") == 0) g_verbose = true;
        else { fprintf(stderr, "usage: %s [--seed S] [--count N] [--ops OPS] [--mode 1..4] [-v]\n",
                       argv[0]); return 2; }
    }
    if ((g_mode < M_CUTS) || (g_mode > M_ALL) || (g_ops < 1)) return 2;
    g_rec = calloc(MAXRECS, sizeof(Rec_t));
    g_seen = calloc(MAXRECS, 1u);
    for (c = 0; c < SSF_FSR_CURSOR_SLOTS; c++) g_val[c] = calloc(MAXVALS, sizeof(uint64_t));
    if ((g_rec == NULL) || (g_seen == NULL)) return 2;
    atexit(AtExit);
    for (h = 0; h < count; h++)
    {
        g_seed = seed + h;
        g_rng = (g_seed * 0x2545f4914f6cdd1dull) ^ ((uint64_t)g_mode << 56);
        g_trCount = 0;
        History();
    }
    g_isDone = true;
    printf("pass: mode %d, %llu histories from seed %llu: %llu appends (%llu failed or cut), %llu "
           "opens, %llu cuts, %llu failures, %llu mounts (%llu failed), %llu formats, %llu reads, "
           "%llu services, %llu CORRUPT, %llu LOST, %llu decays, %llu unacknowledged records "
           "read\n",
           g_mode, (unsigned long long)s_hist, (unsigned long long)seed,
           (unsigned long long)s_appends, (unsigned long long)s_appendFails,
           (unsigned long long)s_opens, (unsigned long long)s_cuts, (unsigned long long)s_fails,
           (unsigned long long)s_mounts, (unsigned long long)s_mountFails,
           (unsigned long long)s_formats, (unsigned long long)s_reads,
           (unsigned long long)s_services, (unsigned long long)s_corrupt,
           (unsigned long long)s_lost, (unsigned long long)s_decays,
           (unsigned long long)s_maybeRead);
    return 0;
}
