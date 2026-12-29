/* nandcheck: runs every history of an unmodified ssfnand.c on a tiny device, up to a number of   */
/* upper writes, and checks each against the assurance standard (wip/fs_nand_assurance_spec.txt,  */
/* NT01); or random histories of any length. run.sh says how it is used and what it found.        */
/*                                                                                                */
/* A history is a list of actions: mount, read every byte, program one slot or erase a sector,    */
/* reboot, and faults of the device inside them. Where the device may do more than one thing (a   */
/* cut at this operation or not, a doubtful page that reads one way or another) it asks Choose(). */
/* A step runs an action once for every answer to every question, so no case is left out. States  */
/* are stored whole and compared by a hash of what can matter from then on: Hash() says what is   */
/* left out. A state found twice is run once.                                                     */
/*                                                                                                */
/* The rules come from the standard, not from the layer: the device (states of a page, what a cut */
/* leaves) and what each sector may hold. Of ssfnand.c it knows the fields of SSFNAND_t, to save  */
/* them, and the places in a page header of what Hash() ranks.                                    */
/*                                                                                                */
/* Only the two checksums of ssfnand.c are replaced, by faster ones of the same width.            */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stddef.h>
#include <setjmp.h>
#include <unistd.h>
#include <signal.h>
#include <time.h>
#include <pthread.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include "ssfport.h"
#include "ssfnand.h"

#define PAGES     SSF_NAND_MAX_PAGES_PER_BLOCK
#define BLOCKS    SSF_NAND_MAX_BLOCKS  /* At most; -b sets how many the device has */
#define PAGE_SIZE SSF_NAND_MAX_PAGE_SIZE
#define SECTORS   2
#ifndef BYTES
#define BYTES     3                    /* Slots of a sector: each is programmed alone */
#endif
#ifndef RUN
#define RUN       1                    /* Bytes of a slot, all with one value. More than a page */
#endif                                 /* holds, and a log record and an image have several     */
#define SECTOR_SIZE (BYTES * RUN)
#define MAX_SETS  24                   /* Contents a sector may have at once */
#define MAX_FAILS 12                   /* Of those, by failed calls of one session */
#ifndef TRAIL
#define TRAIL     6000                 /* Bytes of a history kept, to repeat it */
#endif
#define MAX_OPS   100000               /* Of the device in one step: more, and a call never ends */
#define UNKNOWN   0xEEu                /* A byte not read yet at this mount */

/* Of a page as ssfnand.c lays it out: its header, and what Hash() must rank in it */
#define HDR        30                  /* Bytes of one header copy, at both ends of the page here */
#define KEPT       60                  /* Bytes of a page that hold anything, but for the copy */
#define AT_SECTOR  2
#define AT_EPOCH   4
#define AT_LEN     10
#define AT_FLOOR   12                  /* Of a map page: an epoch; of a data page: an offset */
#define AT_SEQ     16
#define AT_WEAR    20
#define AT_DATA    34                  /* A sector's bytes, after each sector's page count */
#define PAYLOAD    (PAGE_SIZE - (2 * HDR) - (2 * SECTORS)) /* Most of them in a page */

/* What a page is */
enum
{
    PG_ERASED, PG_FIRM,
    PG_DOUBT,                          /* A cut hit its program: any reading, at any read (NF03) */
    PG_DOUBT_BLANK,                    /* As that, of an erase, on a page with nothing in it */
    PG_BAD, PG_BAD_HDR,                /* Does not correct; with the first header copy that reads */
    PG_TRIED,                          /* A program failed with no effect: reads erased */
    PG_BAD_HDR2                        /* As that, with the second copy that reads */
};
/* What one read of it gives */
enum { RD_GOOD, RD_ERASED, RD_BAD_HDR, RD_BAD, RD_ERASED_BITS, RD_BAD_HDR2 };

/* The power is off; or mounted and the sectors not read yet; or all read */
enum { OFF, UNREAD, READY };

enum { ACT_MOUNT, ACT_PROBE, ACT_READ, ACT_P0, ACT_P1, ACT_E0, ACT_E1, ACT_BOOT, ACT_DECAY };
static const char *actName[] = { "mount", "probe", "readall", "program s0", "program s1",
                                 "erase s0", "erase s1", "reboot", "decay" };

/* Fault classes of -m */
#define F_FAIL   1                     /* A program or an erase fails, in every way of NF04 */
#define F_READ   2                     /* The port fails one read */
#define F_DECAY  4                     /* A firm page decays, at a reboot (NF07) */
#define F_OUTAGE 8                     /* From a program or an erase on nothing answers, till the */
                                       /* call returns (NF06)                                    */
#define F_SILENT 16                    /* An erase says it worked, and erased part or nothing    */
#define F_ONCE   32                    /* A firm page does not correct at one read (NF05)        */

enum { V_WRONG, V_FLIP, V_FALSE, V_TWICE, V_ORDER, V_CUTBLOCK, V_WROTE, V_MOUNT, V_TRAP, V_STUCK,
       V_RETIRED, V_ENDLESS, V_ASKED, V_GIVEN, V_BLANK, V_COUNT };
static const char *vioName[] =
{
    "WRONG (NA01 NA02 NA03 NA05: bytes that no history allows)",
    "FLIP (NA03 NA04: bytes changed within a session)",
    "FALSE (NA01: acknowledged bytes do not read)",
    "TWICE (NA12: a page programmed twice)",
    "ORDER (NA12: a page programmed after a later one)",
    "CUTBLOCK (NA12: a program in a block whose erase was cut or failed)",
    "WROTE (NA13: a read or a mount wrote)",
    "MOUNT (NA09: Mount returned false)",
    "TRAP (NA16)",
    "STUCK (NA07: no write works over two mounts, though pages read steadily)",
    "RETIRED (NA14: a block that failed was used again)",
    "ENDLESS (NA15: a call that does not end)",
    "ASKED (NA08: a new mount asked for that is not needed, or does not help)",
    "GIVEN (NA11: a decay made bytes read false that it did not hit)",
    "blank (not a fault: erased bytes read false until the next write)"
};

typedef struct
{
    uint8_t d[KEPT];                   /* Of a data page from AT_DATA on: a byte for a piece */
    uint8_t state;
    uint8_t reading;                   /* Of a doubtful page: what the first of two tries gave */
    uint8_t spare[2];
} Page_t;

/* SSFNAND_t without its two page buffers: writeBuf holds nothing between calls, and readBuf the */
/* page readBlock and readPage name                                                              */
#define RAM_1 offsetof(SSFNAND_t, writeBuf)
#define RAM_2 offsetof(SSFNAND_t, readBlock)
#define RAM   (RAM_1 + sizeof(SSFNAND_t) - RAM_2)

typedef struct
{
    uint8_t phase, events;             /* Events: faults so far, but for cuts */
    uint8_t isAcked;                   /* A write was acknowledged at this mount */
    uint8_t isDecayed;                 /* A page decayed */
    uint16_t lost[SECTORS];            /* Bit per piece: a decay may make it read false */
    uint16_t lostMoved[SECTORS];       /* And once the sector has moved to a new block */
    uint8_t setCount[SECTORS], failCount[SECTORS];
    uint8_t isBlankOpen[SECTORS];      /* An erase of it was cut or failed, and is not settled */
    uint16_t depth, cuts;
    uint16_t row, maxRow;              /* Cuts and outages since a write was acknowledged */
    uint16_t sessions;
    uint8_t set[SECTORS][MAX_SETS][BYTES];     /* What the sector may hold */
    uint8_t failed[SECTORS][MAX_FAILS][BYTES]; /* And may from the next mount on */
    uint8_t shown[SECTORS][BYTES];     /* What it read at this mount */
    uint8_t isCutErase[BLOCKS];
    uint8_t isOutHit[BLOCKS];          /* An outage left doubtful pages in it */
    uint8_t isSilent[BLOCKS];          /* Its erase said it worked, and did not in full */
    uint8_t isDecayHit[BLOCKS];        /* A page of it decayed */
    uint8_t openSectors, isAgain;      /* Not erased since the last event; events started again */
    uint8_t bad[BLOCKS];               /* 1 failed; 2 and a map on NAND may say so */
    uint32_t ackSeq;                   /* The newest page when a write was last acknowledged */
    uint32_t firmEpoch;                /* Of the newest map whose first four copies were firm */
    Page_t pg[BLOCKS][PAGES];
    uint8_t ram[RAM];
    uint16_t trailLen;
    uint8_t trail[TRAIL];
} State_t;

/* Options */
static int blocks = 8, maxEvents, faults, workers = 8, maxDepth = 2, isProbe = 1, isOneReading;
static int isAgainOn;                  /* -a */
static int isBitsRead, maxCuts = 999, opMask = 15, isWalk, burst, isLeft;
static int maxTasks;                   /* -T */
static uint64_t taskCalls, taskWork;   /* SSFNANDTask() calls not added up yet; that did work */
static double maxTime = 60;
static const char *dir = ".";
static uint64_t seed = 1;

static SSFNAND_t nand;
static State_t g;                      /* The state being run */
static SSFNANDGeometry_t geo;
static const SSFNANDPartConfig_t part = { SECTORS, SECTOR_SIZE };
static int isVerbose;

/* The pieces of a sector: each is inside one slot, one image page and one page of a log record,  */
/* and read alone (NA11). With slots of one byte each is a slot                                   */
#define MAX_PIECES 16
static int pieceCount, pieceAt[MAX_PIECES + 1];

/* --------------------------------------------------------------------------------------------- */
/* Choices                                                                                       */
/* --------------------------------------------------------------------------------------------- */
/* In a search script[] holds the answers of this run of the step; NextScript() makes the next.   */
/* In a walk each answer is drawn, with these leanings                                            */
static uint8_t script[256], ways[256];
static int scriptLen, scriptPos;
static uint64_t rndState;
static int cutPct;                     /* Of the operations that are cut */
static int hidePctNow;                 /* Of the doubtful pages that read erased at this mount */
static int isShowing;                  /* At this mount they read good */
static int isCutNow;                   /* The next operation is cut */
static int cutMapAt = -1;              /* The next program of this page of a map is cut */
static int isCutMaps;                  /* So is that of nearly every map's first page */
static int aimAt;                      /* A page to decay: the newest map's first that is sound */
static int isBareOnly;                 /* No header copy of a decayed page reads in this walk */

static uint32_t Rnd(void)
{
    rndState ^= rndState << 13;
    rndState ^= rndState >> 7;
    rndState ^= rndState << 17;
    return (uint32_t)(rndState >> 16);
}

enum { ASK_ANY, ASK_FAULT, ASK_READING, ASK_READING_BLANK, ASK_DECAY,
       ASK_PAGE };

static int Draw(int n, int what)
{
    if (isCutNow) { isCutNow = 0; return 1; }
    if ((what == ASK_READING) || (what == ASK_READING_BLANK))
    {
        if (isShowing) return 0;
        if ((int)(Rnd() % 100u) < hidePctNow) return (what == ASK_READING) ? 1 : 0;
    }
    if ((what == ASK_DECAY) && isBareOnly) return 0;
    if ((what == ASK_PAGE) && (aimAt < n) && (Rnd() % 2u)) return aimAt;
    if ((what == ASK_FAULT) && ((int)(Rnd() % 100u) >= cutPct)) return 0;
    return (int)(Rnd() % (uint32_t)n);
}

/* Returns 0 to n - 1 */
static int Choose(int n, int what)
{
    int k;

    if (n <= 1) return 0;
    if ((isWalk || isVerbose) && (scriptPos >= 250)) return 0;
    if (scriptPos >= 256) { fprintf(stderr, "too many choices in a step\n"); abort(); }
    if (isWalk)
    {
        k = Draw(n, what);
        script[scriptPos] = (uint8_t)k;
        scriptLen = scriptPos + 1;
    }
    else if (scriptPos >= scriptLen) { script[scriptPos] = 0; scriptLen = scriptPos + 1; }
    ways[scriptPos] = (uint8_t)n;
    return script[scriptPos++];
}

/* Returns 0 if every script has run */
static int NextScript(void)
{
    scriptLen = scriptPos;
    for (; scriptLen > 0; scriptLen--)
    { if (++script[scriptLen - 1] < ways[scriptLen - 1]) return 1; }
    return 0;
}

/* --------------------------------------------------------------------------------------------- */
/* The device                                                                                    */
/* --------------------------------------------------------------------------------------------- */
static jmp_buf stepJmp;
enum { JMP_CUT = 1, JMP_VIOLATION, JMP_TRAP };
static int violation, trapLine;
static int isWriteCall;                /* Inside a program or an erase of an upper volume */
static int isSteady;                   /* No fault, and each doubtful page reads one way */
static int isOut;                      /* An outage, till the call returns */
static int isEventSeen;                /* This step had a fault that excuses a false */
static int isMapDone;                  /* It put a map page on NAND */
static int wrote;                      /* Its device writes */
static int devOps;                     /* And all its device operations */
static int firstReading[BLOCKS][PAGES];
static int againBlock = -1, againPage;

static void Violate(int v) { violation = v; longjmp(stepJmp, JMP_VIOLATION); }
static void CountOp(void) { if (++devOps > MAX_OPS) Violate(V_ENDLESS); }
void SSFPortAssert(const char *file, unsigned int line)
{ (void)file; trapLine = (int)line; longjmp(stepJmp, JMP_TRAP); }

uint32_t SSFCRC32(const uint8_t *in, uint32_t len, uint32_t crc)
{
    uint64_t h = (crc * 0x9E3779B97F4A7C15ull) + len, w;
    uint32_t i = 0;

    for (; (i + 8u) <= len; i += 8u)
    {
        memcpy(&w, in + i, 8);
        w = ~w;
        if (w != 0) { h ^= w + i; h *= 0xff51afd7ed558ccdull; h ^= h >> 32; }
    }
    for (; i < len; i++) h = (h ^ in[i]) * 0x100000001b3ull;
    h ^= h >> 29;
    h *= 0xbf58476d1ce4e5b9ull;
    return (uint32_t)(h >> 32);
}
uint16_t SSFCRC16(const uint8_t *in, uint16_t len, uint16_t crc)
{
    uint32_t c = SSFCRC32(in, len, crc + 77u);

    return (uint16_t)(c ^ (c >> 16));
}

static uint32_t Get32(const uint8_t *in) { uint32_t v; memcpy(&v, in, 4); return v; }

static uint32_t Get16(const uint8_t *in) { return in[0] | ((uint32_t)in[1] << 8); }

/* The first piece a data page holds; *countOut: how many. None ends inside a page */
static int PagePieces(const Page_t *p, int *countOut)
{
    uint32_t at = Get32(p->d + AT_FLOOR), end = at + Get16(p->d + AT_LEN);
    int k, n;

    for (k = 0; (k < pieceCount) && ((uint32_t)pieceAt[k] < at); k++) { }
    for (n = 0; ((k + n) < pieceCount) && ((uint32_t)pieceAt[k + n + 1] <= end); n++) { }
    *countOut = n;
    return k;
}
static void PageBuild(const Page_t *p, uint8_t *out)
{
    int i, k, n, at = AT_DATA;

    memset(out, 0xff, PAGE_SIZE);
    memcpy(out, p->d, (p->d[0] == 'M') ? KEPT : AT_DATA);
    if (p->d[0] != 'M')
    {
        k = PagePieces(p, &n);
        for (i = 0; i < n; i++, k++)
        {
            memset(out + at, p->d[AT_DATA + i], (size_t)(pieceAt[k + 1] - pieceAt[k]));
            at += pieceAt[k + 1] - pieceAt[k];
        }
    }
    memcpy(out + PAGE_SIZE - HDR, p->d, HDR);
}
static void PageSet(Page_t *p, const uint8_t *data, int state)
{
    static uint8_t built[PAGE_SIZE];
    int i, k, n;

    memset(p, 0, sizeof(*p));
    memcpy(p->d, data, KEPT);
    p->state = (uint8_t)state;
    if (data[0] != 'M')
    {
        memset(p->d + AT_DATA, 0xff, KEPT - AT_DATA);
        k = PagePieces(p, &n);
        for (i = 0; i < n; i++)
        { p->d[AT_DATA + i] = data[AT_DATA + pieceAt[k + i] - pieceAt[k]]; }
    }
    PageBuild(p, built);
    if (memcmp(built, data, PAGE_SIZE) != 0)
    { fprintf(stderr, "a page is not laid out as nandcheck.c has it\n"); abort(); }
}

/* An outage in a write leaves blocks unsettled as a cut does (NP13) */
static void RowAdd(void) { g.row++; if (g.row > g.maxRow) g.maxRow = g.row; }

/* A fault other than a cut. It is over once every sector was erased since (D4, -a) */
static void EventAdd(void)
{
    g.events++;
    g.openSectors = (1u << SECTORS) - 1u;
}

/* What a doubtful page gives at this read */
static int Reading(uint16_t b, uint16_t p, Page_t *pg)
{
    static const int blank[3] = { RD_ERASED, RD_BAD, RD_ERASED_BITS };
    int k;

    if ((isSteady || isOneReading) && (firstReading[b][p] >= 0)) return firstReading[b][p];

    /* A page that does not correct is read twice in a row. The last try counts, and it could    */
    /* have been anything: so the second is as the first, which leaves out no result             */
    if ((againBlock == b) && (againPage == p)) { againBlock = -1; return pg->reading; }
    if (pg->state == PG_DOUBT) k = Choose(4 + isBitsRead, ASK_READING);
    else k = blank[Choose(2 + isBitsRead, ASK_READING_BLANK)];
    if (isSteady || isOneReading) firstReading[b][p] = k;
    else if ((k == RD_BAD_HDR) || (k == RD_BAD))
    { againBlock = b; againPage = p; pg->reading = (uint8_t)k; }
    return k;
}

bool DevRead(uint16_t b, uint16_t p, uint8_t *dataOut, uint8_t *spareOut, SSFNANDEcc_t *eccOut,
             uint8_t *bitsOut)
{
    static const char *name[] = { "good", "erased", "uncorrectable, header reads",
                                  "uncorrectable", "erased, bits corrected",
                                  "uncorrectable, second header reads" };
    bool isNow = false;
    Page_t *pg;
    int k;

    if ((b >= blocks) || (p >= PAGES)) abort();
    CountOp();
    pg = &g.pg[b][p];
    memset(spareOut, 0xff, SSF_NAND_MAX_SPARE_SIZE);
    memset(dataOut, 0xff, PAGE_SIZE);
    *eccOut = SSF_NAND_ECC_OK;
    if (bitsOut != NULL) *bitsOut = 0;
    if ((isOut == 0) && (isSteady == 0) && ((faults & F_READ) != 0) && (g.events < maxEvents))
    { isNow = (Choose(2, ASK_FAULT) != 0); }
    if (isOut || isNow)
    {
        if (isNow) EventAdd();
        isEventSeen = 1;
        if (isVerbose && isNow) printf("      read  %u/%u OUTAGE\n", b, p);
        return false;
    }
    switch (pg->state)
    {
    case PG_ERASED: case PG_TRIED: k = RD_ERASED; break;
    case PG_FIRM:
        k = RD_GOOD;
        if (((faults & F_ONCE) == 0) || isSteady || (g.events >= maxEvents)) break;

        /* The next read is good, so this excuses nothing: isEventSeen is not set */
        if (Choose(2, ASK_FAULT) != 0) { k = RD_BAD; EventAdd(); }
        break;
    case PG_BAD: k = RD_BAD; break;
    case PG_BAD_HDR: k = RD_BAD_HDR; break;
    case PG_BAD_HDR2: k = RD_BAD_HDR2; break;
    default: k = Reading(b, p, pg); break;
    }
    if (isVerbose)
    {
        printf("      read  %u/%u %s%s\n", b, p, ((pg->state == PG_DOUBT) ||
               (pg->state == PG_DOUBT_BLANK)) ? "(doubtful) " : "", name[k]);
    }
    if (k == RD_GOOD) PageBuild(pg, dataOut);
    if (k == RD_ERASED_BITS) { *eccOut = SSF_NAND_ECC_CORRECTED; if (bitsOut) *bitsOut = 1; }
    if ((k == RD_BAD) || (k == RD_BAD_HDR) || (k == RD_BAD_HDR2))
    {
        /* D12: the spare of such a page may show up to 3 clear bits; the worst is taken */
        *eccOut = SSF_NAND_ECC_UNCORRECTABLE;
        memset(dataOut, 0x5a, PAGE_SIZE);
        memset(spareOut, 0xf8, SSF_NAND_MAX_SPARE_SIZE);
        if (k == RD_BAD_HDR) memcpy(dataOut, pg->d, HDR);
        if (k == RD_BAD_HDR2) memcpy(dataOut + PAGE_SIZE - HDR, pg->d, HDR);
    }
    return true;
}

/* What a program or an erase does: 0 it works, 1 a power cut, 2 and up one of fails failures or */
/* 2 + fails and up one of outs outages                                                          */
static int Fate(int fails, int outs)
{
    int isCut = (g.cuts < maxCuts);
    int k;

    if (isSteady) return 0;
    if (((faults & F_FAIL) == 0) || (g.events >= maxEvents)) fails = 0;
    if (((faults & F_OUTAGE) == 0) || (g.events >= maxEvents)) outs = 0;
    if (isCut == 0) isCutNow = 0;
    k = Choose(1 + isCut + fails + outs, ASK_FAULT);
    if ((k != 0) && (isCut == 0)) k++;
    return k;
}

/* Ways a program ends: done, cut, five failures (NF04) and five outages. An erase: done, cut,    */
/* three failures and three outages: nothing, all, or part erased, that as a cut leaves it (NF06) */
#define PROGRAM_FAILS 5
#define PROGRAM_OUTS  5
#define ERASE_FAILS   3
#define ERASE_OUTS    3

static int MayReadErased(const Page_t *p)
{ return (p->state == PG_DOUBT) || (p->state == PG_DOUBT_BLANK) || (p->state == PG_TRIED); }

bool DevProgram(uint16_t b, uint16_t p, const uint8_t *data)
{
    static const int outState[PROGRAM_OUTS] = { PG_TRIED, PG_FIRM, PG_BAD, PG_BAD_HDR, PG_DOUBT };
    static const int failState[4] = { PG_TRIED, PG_FIRM, PG_BAD, PG_BAD_HDR };
    int isMap = (data[0] == 'M');
    Page_t *pg;
    int k, i;

    if ((b >= blocks) || (p >= PAGES)) abort();
    CountOp();
    pg = &g.pg[b][p];
    againBlock = -1;
    if (isWriteCall == 0) Violate(V_WROTE);
    if (g.isCutErase[b]) Violate(V_CUTBLOCK);
    if (g.bad[b]) Violate(V_RETIRED);
    /* What a silent erase left is programmed if it read erased, as a doubtful page can (NA12) */
    if ((pg->state != PG_ERASED) && ((g.isSilent[b] == 0) || (MayReadErased(pg) == 0)))
    { Violate(V_TWICE); }
    for (i = p + 1; i < PAGES; i++)
    {
        if ((g.pg[b][i].state != PG_ERASED) &&
            ((g.isSilent[b] == 0) || (MayReadErased(&g.pg[b][i]) == 0))) Violate(V_ORDER);
    }
    if (isOut)
    {
        pg->state = PG_TRIED;
        if (isVerbose) printf("      PROGRAM %u/%u fails in the outage\n", b, p);
        return false;
    }
    wrote++;
    firstReading[b][p] = -1;
    if (data[0] == 'I') g.lost[data[AT_SECTOR]] |= g.lostMoved[data[AT_SECTOR]];
    if (isWalk && isMap && ((p == cutMapAt) || (isCutMaps && (p == 0) && ((Rnd() % 8u) != 0))))
    { isCutNow = 1; }
    k = Fate(PROGRAM_FAILS, PROGRAM_OUTS);
    if ((k > 1) && ((faults & F_FAIL) == 0)) k += PROGRAM_FAILS;
    if (isVerbose)
    {
        printf("      PROGRAM %u/%u %c s%u epoch %u offset %u seq %u%s\n", b, p, data[0],
               data[AT_SECTOR], Get32(data + AT_EPOCH), Get32(data + AT_FLOOR),
               Get32(data + AT_SEQ), (k == 0) ? "" : (k == 1) ? "   <== POWER CUT" :
               (k < 7) ? "   <== FAILS" : "   <== OUTAGE");
    }
    if (k == 0)
    {
        PageSet(pg, data, PG_FIRM);
        if (isMap) isMapDone = 1;
        for (i = 0; (i < 4) && (g.pg[b][i].state == PG_FIRM) && (g.pg[b][i].d[0] == 'M'); i++) { }
        if (i == 4) g.firmEpoch = SSF_MAX(g.firmEpoch, Get32(data + AT_EPOCH));
        return true;
    }
    if (k == 1) { PageSet(pg, data, PG_DOUBT); longjmp(stepJmp, JMP_CUT); }
    EventAdd();
    isEventSeen = 1;
    if (k < 7)
    {
        /* The last way: the device says it worked, and nothing was programmed */
        g.bad[b] = 1;
        if ((k == 6) || (failState[k - 2] == PG_TRIED)) pg->state = PG_TRIED;
        else PageSet(pg, data, failState[k - 2]);
        return k == 6;
    }
    isOut = 1;
    RowAdd();
    if (outState[k - 7] == PG_DOUBT) g.isOutHit[b] = 1;
    if (outState[k - 7] == PG_TRIED) pg->state = PG_TRIED;
    else PageSet(pg, data, outState[k - 7]);
    return false;
}

/* An erase that says it worked: pages below or from page n on are erased, the others as before */
static int IsSilentErase(uint16_t b)
{
    int n, p, isBelow;

    if (((faults & F_SILENT) == 0) || isSteady || (g.events >= maxEvents) ||
        (Choose(2, ASK_FAULT) == 0)) return 0;
    n = Choose(PAGES, ASK_ANY);
    isBelow = Choose(2, ASK_ANY);
    for (p = 0; p < PAGES; p++)
    {
        if ((p < n) != isBelow) continue;
        memset(&g.pg[b][p], 0, sizeof(Page_t));
        firstReading[b][p] = -1;
    }
    if (isVerbose)
    { printf("      ERASE %u says done: pages %s %d are\n", b, isBelow ? "below" : "from", n); }
    g.isSilent[b] = 1;
    g.isCutErase[b] = 0;
    EventAdd();
    isEventSeen = 1;
    return 1;
}

bool DevErase(uint16_t b)
{
    enum { DONE, CUT, FAIL_NONE, FAIL_ALL, FAIL_PART, OUT_NONE, OUT_ALL, OUT_PART };
    int k, p;

    if (b >= blocks) abort();
    CountOp();
    againBlock = -1;
    if (isWriteCall == 0) Violate(V_WROTE);
    if (g.bad[b]) Violate(V_RETIRED);
    if (isOut) { if (isVerbose) printf("      ERASE %u fails in the outage\n", b); return false; }
    wrote++;
    k = Fate(ERASE_FAILS, ERASE_OUTS);
    if ((k > CUT) && ((faults & F_FAIL) == 0)) k += ERASE_FAILS;
    if ((k == DONE) && IsSilentErase(b)) return true;
    if (isVerbose)
    {
        printf("      ERASE %u%s\n", b, (k == DONE) ? "" : (k == CUT) ? "   <== POWER CUT" :
               (k < OUT_NONE) ? "   <== FAILS" : "   <== OUTAGE");
    }
    if ((k == CUT) || (k == FAIL_PART) || (k == OUT_PART))
    {
        for (p = 0; p < PAGES; p++)
        {
            Page_t *pg = &g.pg[b][p];
            if (pg->state == PG_FIRM) pg->state = PG_DOUBT;
            else if ((pg->state == PG_ERASED) || (pg->state == PG_TRIED))
            { pg->state = PG_DOUBT_BLANK; }
            firstReading[b][p] = -1;
        }
        g.isCutErase[b] = 1;
        if (k == CUT) longjmp(stepJmp, JMP_CUT);
    }
    if ((k == DONE) || (k == FAIL_ALL) || (k == OUT_ALL))
    {
        for (p = 0; p < PAGES; p++)
        { memset(&g.pg[b][p], 0, sizeof(Page_t)); firstReading[b][p] = -1; }
        g.isOutHit[b] = g.isSilent[b] = g.isDecayHit[b] = 0;
    }
    if (k == OUT_PART) g.isOutHit[b] = 1;
    if (k >= OUT_NONE) { isOut = 1; RowAdd(); } /* An outage says nothing of the block (NA07) */
    else if (k > CUT) g.bad[b] = 1;
    g.isCutErase[b] = (k != DONE);
    if (k != DONE) { EventAdd(); isEventSeen = 1; }
    return k == DONE;
}

/* --------------------------------------------------------------------------------------------- */
/* The layer's RAM                                                                               */
/* --------------------------------------------------------------------------------------------- */
#define KIND_GOOD 3                    /* ssfnand.c's SSF_NAND_PAGE_GOOD */

static void RamSave(void)
{
    static uint8_t buf[PAGE_SIZE];

    memcpy(g.ram, &nand, RAM_1);
    memcpy(g.ram + RAM_1, (uint8_t *)&nand + RAM_2, sizeof(nand) - RAM_2);
    if (nand.isReadValid == false) return;
    memset(buf, 0xff, PAGE_SIZE);
    if (nand.readKind == KIND_GOOD) PageBuild(&g.pg[nand.readBlock][nand.readPage], buf);
    if (memcmp(buf, nand.readBuf, PAGE_SIZE) != 0)
    { fprintf(stderr, "the read cache is not the page it names\n"); abort(); }
}
static void RamLoad(void)
{
    memcpy(&nand, g.ram, RAM_1);
    memcpy((uint8_t *)&nand + RAM_2, g.ram + RAM_1, sizeof(nand) - RAM_2);
    memset(nand.writeBuf, 0, sizeof(nand.writeBuf));
    memset(nand.readBuf, 0xff, sizeof(nand.readBuf));
    if (nand.isReadValid && (nand.readKind == KIND_GOOD))
    { PageBuild(&g.pg[nand.readBlock][nand.readPage], nand.readBuf); }
}

/* --------------------------------------------------------------------------------------------- */
/* What the sectors may hold                                                                     */
/* --------------------------------------------------------------------------------------------- */
/* set[s] has every content s may show. A write that was cut adds to it at once, one that failed  */
/* at the next mount. Bytes shown at a mount stand for its session, and from the first            */
/* acknowledged write on for good: then the contents they rule out go (NA03)                      */

static int IsShown(int s, const uint8_t *image)
{
    int i;

    for (i = 0; i < BYTES; i++)
    { if ((g.shown[s][i] != UNKNOWN) && (g.shown[s][i] != image[i])) return 0; }
    return 1;
}
static int SetAdd(int s, const uint8_t *image)
{
    int i;

    for (i = 0; i < g.setCount[s]; i++) { if (memcmp(g.set[s][i], image, BYTES) == 0) return 1; }
    if (g.setCount[s] >= MAX_SETS) return 0;
    memcpy(g.set[s][g.setCount[s]++], image, BYTES);
    return 1;
}
static void SetSettle(int s)
{
    int i, n = 0;

    for (i = 0; i < g.setCount[s]; i++)
    { if (IsShown(s, g.set[s][i])) memmove(g.set[s][n++], g.set[s][i], BYTES); }
    memset(g.set[s][n], 0, (size_t)(MAX_SETS - n) * BYTES);
    g.setCount[s] = (uint8_t)n;
}
/* image as a write of s makes it: value at byte slot, or erased if slot is -1 */
static void Written(uint8_t *image, int slot, uint8_t value)
{
    if (slot >= 0) image[slot] = value;
    else memset(image, 0xff, BYTES);
}

/* Reads every byte and checks it */
static int isBlankFalse;

/* A doubtful page may still read another way: until a write is acknowledged that can hide bytes  */
static int IsDoubt(void)
{
    int i;

    for (i = 0; i < (blocks * PAGES); i++)
    {
        const Page_t *pg = &g.pg[i / PAGES][i % PAGES];
        if ((pg->state == PG_DOUBT) || (pg->state == PG_DOUBT_BLANK)) return 1;
    }
    return 0;
}

static void ReadAll(void)
{
    static uint8_t buf[RUN];
    void *ctx = SSFNANDGetPart(&nand, 0);
    int s, i, j, k, len, isOK, isOpen;
    uint8_t v;

    for (s = 0; s < SECTORS; s++) for (k = 0; k < pieceCount; k++)
    {
        isEventSeen = 0;
        i = pieceAt[k] / RUN;
        len = pieceAt[k + 1] - pieceAt[k];
        buf[0] = 0;
        isOK = SSFNANDRead(ctx, (uint32_t)((s * SECTOR_SIZE) + pieceAt[k]), buf, (size_t)len);
        v = buf[0];
        if (isVerbose)
        {
            printf("    read s%d[%d] +%d = %s %02x\n", s, i, pieceAt[k] % RUN,
                   isOK ? "true" : "FALSE", v);
        }
        if (isOK && (memcmp(buf, buf + (len > 1), (size_t)(len - 1)) != 0)) Violate(V_WRONG);
        if (isOK)
        {
            if ((g.shown[s][i] != UNKNOWN) && (g.shown[s][i] != v)) Violate(V_FLIP);
            g.shown[s][i] = v;
            for (j = 0; j < g.setCount[s]; j++) { if (IsShown(s, g.set[s][j])) break; }
            if (j == g.setCount[s]) Violate(V_WRONG);
        }
        else if ((isEventSeen == 0) && ((g.lost[s] & (1u << k)) == 0))
        {
            /* Before the first write of a session a byte that a cut write may have changed can  */
            /* read false; any other is counted, as V_BLANK, if a doubtful page may hide it      */
            isOpen = g.isBlankOpen[s];
            for (j = 1; j < g.setCount[s]; j++)
            { if (g.set[s][j][i] != g.set[s][0][i]) isOpen = 1; }
            if (g.isAcked || ((isOpen == 0) && (IsDoubt() == 0)))
            { Violate(g.isDecayed ? V_GIVEN : V_FALSE); }
            if (isOpen == 0) isBlankFalse = 1;
        }
    }
    for (s = 0; g.isAcked && (s < SECTORS); s++) { SetSettle(s); g.isBlankOpen[s] = 0; }
}

/* A value that no page and no content has: so older data shows as WRONG */
static uint8_t NewValue(void)
{
    uint8_t isUsed[256] = { 0 };
    int s, i, j, b, p, v;

    for (s = 0; s < SECTORS; s++) for (i = 0; i < BYTES; i++)
    {
        for (j = 0; j < g.setCount[s]; j++) isUsed[g.set[s][j][i]] = 1;
        for (j = 0; j < g.failCount[s]; j++) isUsed[g.failed[s][j][i]] = 1;
    }
    for (b = 0; b < blocks; b++) for (p = 0; p < PAGES; p++)
    {
        if ((g.pg[b][p].state == PG_ERASED) || (g.pg[b][p].d[0] == 'M')) continue;
        for (i = 0; i < MAX_PIECES; i++) isUsed[g.pg[b][p].d[AT_DATA + i]] = 1;
    }
    for (v = 1; isUsed[v] || (v == UNKNOWN); v++) { }
    return (uint8_t)v;
}

/* --------------------------------------------------------------------------------------------- */
/* One step                                                                                      */
/* --------------------------------------------------------------------------------------------- */
enum { STEP_NONE, STEP_NEXT, STEP_VIOLATION };
static int isCapped;                   /* A table was full: the search leaves this history */

static void TrailAdd(int act)
{
    if ((g.trailLen + 2 + scriptPos) > TRAIL) { isCapped = 1; return; }
    g.trail[g.trailLen++] = (uint8_t)act;
    g.trail[g.trailLen++] = (uint8_t)scriptPos;
    memcpy(g.trail + g.trailLen, script, (size_t)scriptPos);
    g.trailLen = (uint16_t)(g.trailLen + scriptPos);
}

/* The power goes. A failed block no map on NAND has is found again */
static void PowerOff(void)
{
    int b;

    for (b = 0; b < BLOCKS; b++) { if (g.bad[b] == 1) g.bad[b] = 0; }
    memset(g.ram, 0, sizeof(g.ram));
    memset(g.shown, UNKNOWN, sizeof(g.shown));
    g.phase = OFF;
}

/* The write in s was cut: s may show what the call would have made, or anything it might before */
static int AfterCut(int s, int slot, uint8_t value)
{
    uint8_t image[BYTES];
    int i, n = g.setCount[s];

    for (i = 0; i < n; i++)
    {
        if (IsShown(s, g.set[s][i]) == 0) continue;
        memcpy(image, g.set[s][i], BYTES);
        Written(image, slot, value);
        if (SetAdd(s, image) == 0) { isCapped = 1; return STEP_NONE; }
    }
    if (slot < 0) g.isBlankOpen[s] = 1;
    PowerOff();
    g.cuts++;
    RowAdd();
    g.isAcked = 0;
    return STEP_NEXT;
}

/* The write in s was acknowledged: s holds that, and the others what they showed */
static void AfterAck(int s, int slot, uint8_t value)
{
    uint32_t seq;
    int i, n, b, p;

    /* Also by an erase that wrote nothing: an earlier write of the session settled all (NA03) */
    for (i = 0; i < SECTORS; i++) SetSettle(i);
    for (i = 0, n = 0; i < g.setCount[s]; i++)
    {
        Written(g.set[s][i], slot, value);
        if ((n == 0) || (memcmp(g.set[s][i], g.set[s][0], BYTES) != 0))
        { memmove(g.set[s][n++], g.set[s][i], BYTES); }
    }
    if (n > 0) memset(g.set[s][n], 0, (size_t)(MAX_SETS - n) * BYTES);
    g.setCount[s] = (uint8_t)n;
    if (slot >= 0) g.shown[s][slot] = value;
    else memset(g.shown[s], 0xff, BYTES);
    for (i = 0; i < pieceCount; i++)
    {
        if ((slot >= 0) && ((pieceAt[i] / RUN) != slot)) continue;
        g.lost[s] &= (uint16_t)~(1u << i);
        g.lostMoved[s] &= (uint16_t)~(1u << i);
    }
    g.isBlankOpen[s] = 0;
    g.failCount[s] = 0;
    memset(g.failed[s], 0, sizeof(g.failed[s]));
    if (wrote == 0) return;
    if (slot < 0) g.openSectors &= (uint8_t)~(1u << s);
    if (isAgainOn && (g.openSectors == 0) && (g.events != 0)) { g.events = 0; g.isAgain = 1; }
    g.isAcked = 1;
    g.row = 0;
    for (b = 0; b < blocks; b++)
    {
        if (isMapDone && g.bad[b]) g.bad[b] = 2;
        for (p = 0; p < PAGES; p++)
        {
            if (g.pg[b][p].state != PG_FIRM) continue;
            seq = Get32(g.pg[b][p].d + AT_SEQ);
            if (seq > g.ackSeq) g.ackSeq = seq;
        }
    }
}

/* The write in s returned false: it may show, whole, from the next mount on (NA04) */
static int AfterFalse(int s, int slot, uint8_t value)
{
    uint8_t image[BYTES];
    int i, j;

    if (slot < 0) g.isBlankOpen[s] = 1;
    for (i = 0; i < g.setCount[s]; i++)
    {
        if (IsShown(s, g.set[s][i]) == 0) continue;
        memcpy(image, g.set[s][i], BYTES);
        Written(image, slot, value);
        for (j = 0; j < g.failCount[s]; j++) { if (!memcmp(g.failed[s][j], image, BYTES)) break; }
        if (j < g.failCount[s]) continue;
        if (j == MAX_FAILS) { isCapped = 1; return STEP_NONE; }
        memcpy(g.failed[s][g.failCount[s]++], image, BYTES);
    }
    return STEP_NEXT;
}

static int StepMount(void)
{
    int s, i;

    for (s = 0; s < SECTORS; s++)
    {
        for (i = 0; i < g.failCount[s]; i++)
        { if (SetAdd(s, g.failed[s][i]) == 0) { isCapped = 1; return STEP_NONE; } }
        g.failCount[s] = 0;
    }
    memset(g.failed, 0, sizeof(g.failed));
    memset(&nand, 0, sizeof(nand));
    if (SSFNANDMount(&nand, NULL, &geo, &part, 1) == false)
    {
        if (isEventSeen == 0) Violate(V_MOUNT);
        return STEP_NEXT;
    }
    if (SSFNANDIsRemountNeeded(&nand)) Violate(V_ASKED);
    g.phase = UNREAD;
    g.isAcked = 0;
    memset(g.shown, UNKNOWN, sizeof(g.shown));
    RamSave();
    return STEP_NEXT;
}

/* NA07: with no more faults, and each doubtful page read one way throughout, an erase and a     */
/* program work by the second mount. NA08: none of them asks for a new mount, as no page reads    */
/* two ways. Leads to no new state                                                                */
static void StepProbe(void)
{
    static uint8_t buf[RUN];
    bool isOK = false;
    int i, s;

    memset(buf, 1, sizeof(buf));
    memset(firstReading, 0xff, sizeof(firstReading));
    isSteady = 1;
    s = Choose(SECTORS, ASK_ANY);
    for (i = 0; (i < 2) && (isOK == false); i++)
    {
        memset(&nand, 0, sizeof(nand));
        isWriteCall = 0;
        if (SSFNANDMount(&nand, NULL, &geo, &part, 1) == false) Violate(V_MOUNT);
        isWriteCall = 1;
        isOK = SSFNANDEraseStart(SSFNANDGetPart(&nand, 0), (uint32_t)(s * SECTOR_SIZE)) &&
               SSFNANDProgram(SSFNANDGetPart(&nand, 0), (uint32_t)(s * SECTOR_SIZE), buf, RUN);
        if (SSFNANDIsRemountNeeded(&nand)) Violate(V_ASKED);
        if (isVerbose) printf("    probe, mount %d, s%d: %s\n", i + 1, s, isOK ? "true" : "FALSE");
    }
    if (isOK == false) Violate(V_STUCK);
}

/* What the decay of data page p of block b may hide (NA11): the bytes it holds, but those that a */
/* later log page of the block has too. Of the bytes beside them that read erased: those of an    */
/* image page it hits, once the sector has moved, as a hole; and all of the sector, if the page   */
/* is a log page that shows no header, as nothing then tells what it held. All, while the sector  */
/* may hold more than one content                                                                 */
static void LostAdd(int b, int p)
{
    const Page_t *pg = &g.pg[b][p];
    uint32_t at = Get32(pg->d + AT_FLOOR), end = at + Get16(pg->d + AT_LEN);
    int s = pg->d[AT_SECTOR], isAll = (g.setCount[s] != 1u) || (g.failCount[s] != 0);
    int k, q, isHit;
    uint16_t hit = 0, blank = 0, beside = 0;
    uint8_t v;

    for (k = 0; k < pieceCount; k++)
    {
        v = g.set[s][0][pieceAt[k] / RUN];
        if ((g.phase != OFF) && (g.shown[s][pieceAt[k] / RUN] != UNKNOWN))
        { v = g.shown[s][pieceAt[k] / RUN]; }
        if (v == 0xffu) blank |= (uint16_t)(1u << k);
        isHit = ((uint32_t)pieceAt[k] < end) && ((uint32_t)pieceAt[k + 1] > at);
        for (q = p + 1; isHit && (q < PAGES); q++)
        {
            const Page_t *l = &g.pg[b][q];
            if ((l->state != PG_FIRM) || (l->d[0] != 'L') || (l->d[AT_SECTOR] != s)) continue;
            if ((Get32(l->d + AT_FLOOR) <= (uint32_t)pieceAt[k]) &&
                ((Get32(l->d + AT_FLOOR) + Get16(l->d + AT_LEN)) >= (uint32_t)pieceAt[k + 1]))
            { isHit = 0; }
        }
        if (isHit) hit |= (uint16_t)(1u << k);
        if (((uint32_t)(pieceAt[k] / PAYLOAD) >= (at / PAYLOAD)) &&
            ((uint32_t)(pieceAt[k] / PAYLOAD) <= ((end - 1u) / PAYLOAD)))
        { beside |= (uint16_t)(1u << k); }
    }
    if (isAll) hit = (uint16_t)((1u << pieceCount) - 1u);
    if ((pg->d[0] == 'L') && (pg->state == PG_BAD)) hit |= blank;
    g.lost[s] |= hit;
    g.lostMoved[s] |= (uint16_t)(hit | (beside & blank));
}

/* One firm page decays, any but the newest when a write was last acknowledged (D5) */
static int StepDecay(void)
{
    uint32_t newest = 0, epoch = 0;
    int b, p, i, k, kind, isMapOnly, n = 0, keep = -1;

    /* Several in one map take aim: a random page is seldom one of its few */
    isMapOnly = isAgainOn ? Choose(2, ASK_ANY) : 0;
    for (i = 0; i < (blocks * PAGES); i++)
    {
        Page_t *pg = &g.pg[i / PAGES][i % PAGES];
        if (pg->state != PG_FIRM) continue;
        n += ((isMapOnly == 0) || (pg->d[0] == 'M'));
        if ((Get32(pg->d + AT_SEQ) <= newest) || (Get32(pg->d + AT_SEQ) > g.ackSeq)) continue;
        newest = Get32(pg->d + AT_SEQ);
        keep = i;
    }
    if (keep < 0) return STEP_NONE;
    n -= ((isMapOnly == 0) || (g.pg[keep / PAGES][keep % PAGES].d[0] == 'M'));
    if (n < 1) return STEP_NONE;
    for (i = 0, k = 0, aimAt = n; isMapOnly && (i < (blocks * PAGES)); i++)
    {
        const Page_t *pg = &g.pg[i / PAGES][i % PAGES];
        if ((pg->state != PG_FIRM) || (pg->d[0] != 'M') || (i == keep)) continue;
        if (Get32(pg->d + AT_EPOCH) > epoch) { epoch = Get32(pg->d + AT_EPOCH); aimAt = k; }
        k++;
    }
    n = Choose(n, ASK_PAGE);
    kind = Choose(3, ASK_DECAY);
    for (b = 0; b < blocks; b++) for (p = 0; p < PAGES; p++)
    {
        Page_t *pg = &g.pg[b][p];
        if ((pg->state != PG_FIRM) || (((b * PAGES) + p) == keep) ||
            (isMapOnly && (pg->d[0] != 'M')) || (n-- != 0)) continue;
        pg->state = (kind == 0) ? PG_BAD : (kind == 1) ? PG_BAD_HDR : PG_BAD_HDR2;
        g.isDecayed = 1;
        if (pg->d[0] != 'M') LostAdd(b, p);
        g.isDecayHit[b] = 1;
        EventAdd();
        if (isVerbose)
        { printf("    page %d/%d decays%s\n", b, p, kind ? ", a header copy reads" : ""); }
    }
    return STEP_NEXT;
}

/* Runs act on g by the script. The state after it is in g */
static int Step(int act)
{
    volatile int s = 0, slot = -1;
    volatile uint8_t value = 0xff;
    static uint8_t buf[RUN];
    int i, jump, isOK, wasAsked, r = STEP_NEXT;

    if (isOneReading) memset(firstReading, 0xff, sizeof(firstReading));
    scriptPos = 0;
    violation = againBlock = -1;
    isOut = isMapDone = isEventSeen = isSteady = isWriteCall = isCapped = 0;
    isBlankFalse = wrote = devOps = 0;

    jump = setjmp(stepJmp);
    if (jump == JMP_TRAP) violation = V_TRAP;
    if ((jump == JMP_TRAP) || (jump == JMP_VIOLATION)) { TrailAdd(act); return STEP_VIOLATION; }
    if (jump == JMP_CUT)
    {
        r = AfterCut(s, slot, value);
        TrailAdd(act);
        return isCapped ? STEP_NONE : r;
    }
    switch (act)
    {
    case ACT_MOUNT: r = StepMount(); break;
    case ACT_PROBE: StepProbe(); return STEP_NONE;
    case ACT_DECAY: r = StepDecay(); break;
    case ACT_READ:
        RamLoad();
        ReadAll();
        g.phase = READY;
        RamSave();
        break;
    case ACT_BOOT:
        PowerOff();
        if (g.isAcked) g.sessions++;
        g.isAcked = 0;
        break;
    default:
        RamLoad();
        s = ((act == ACT_P1) || (act == ACT_E1));
        if (act <= ACT_P1)
        {
            for (i = 0; (i < BYTES) && (g.shown[s][i] != 0xffu); i++) { }
            if (i == BYTES) return STEP_NONE;
            slot = i;
            value = NewValue();
        }
        g.depth++;
        isWriteCall = 1;
        memset(buf, value, sizeof(buf));
        wasAsked = SSFNANDIsRemountNeeded(&nand);
        /* Before the write, the task: not at all, or 3, 6, ... calls of it. It may write too */
        for (i = Choose(maxTasks + 1, ASK_ANY) * 3; i > 0; i--)
        {
            taskCalls++;
            if (SSFNANDTask(&nand)) taskWork++;
        }
        if (isVerbose && (slot >= 0)) printf("    s%d[%d] := %02x\n", s, slot, value);
        if (slot >= 0)
        {
            isOK = SSFNANDProgram(SSFNANDGetPart(&nand, 0),
                                  (uint32_t)((s * SECTOR_SIZE) + (slot * RUN)), buf, RUN);
        }
        else isOK = SSFNANDEraseStart(SSFNANDGetPart(&nand, 0), (uint32_t)(s * SECTOR_SIZE));
        isWriteCall = 0;

        /* A request stands till a new mount, and no write works before it (NA08) */
        if (wasAsked && (isOK || (SSFNANDIsRemountNeeded(&nand) == false))) Violate(V_ASKED);
        if (isVerbose)
        {
            printf("    -> %s%s\n", isOK ? "true" : "FALSE",
                   nand.isRemountNeeded ? " (a new mount is needed)" : "");
        }
        if (isOK) AfterAck(s, slot, value);
        else r = AfterFalse(s, slot, value);
        g.phase = UNREAD;
        RamSave();
        break;
    }
    if (r == STEP_NEXT) TrailAdd(act);
    return isCapped ? STEP_NONE : r;
}

/* Has the device blocks enough for writes to come back (NP13)? 4 good ones beyond the sectors,   */
/* and 2 more for another fault and for each block a cut left unsure: not one whose doubtful      */
/* pages are all older than the newest firm map, which must do no harm. Cuts from before the last */
/* acknowledged write count too: their pages may have read erased during it, and be newer         */
static int IsRoom(void)
{
    const Page_t *pg;
    int b, p, isUnsure, good = 0, left = g.events;

    for (b = 0; b < blocks; b++)
    {
        good += (g.bad[b] == 0);
        for (p = isUnsure = 0; p < PAGES; p++)
        {
            pg = &g.pg[b][p];
            if ((pg->state == PG_DOUBT_BLANK) ||
                ((pg->state == PG_DOUBT) && (Get32(pg->d + AT_EPOCH) >= g.firmEpoch))) isUnsure = 1;
        }
        /* An outage is one of the events. So is a decay, till events start again */
        left += (isUnsure && (g.isAgain || (g.isOutHit[b] == 0)));
        left += (g.isAgain && g.isDecayHit[b]);
    }
    return good >= (SECTORS + 4 + (2 * left));
}

/* --------------------------------------------------------------------------------------------- */
/* Hash of a state                                                                               */
/* --------------------------------------------------------------------------------------------- */
/* Two states with one hash are taken for one. Left out, as nothing can tell from it later:      */
/*   - which values the bytes have: only which are equal (Value())                               */
/*   - sequences, epochs and erase counts themselves. The layer only compares them, and goes on  */
/*     from the highest. So one is hashed as its rank, or as its distance past the highest that  */
/*     every mount reads, a firm page 0's: those above it may or may not be seen                 */
/*   - pages of which nothing can be read, and the history                                       */
static uint64_t hash;
static uint8_t valueName[256];
static int valueCount;

static inline void HashAdd(uint64_t v)
{
    hash ^= v + 0x9e3779b97f4a7c15ull + (hash << 6) + (hash >> 2);
    hash *= 0xff51afd7ed558ccdull;
    hash ^= hash >> 33;
}
static uint8_t Value(uint8_t v)
{
    if ((v == 0xffu) || (v == UNKNOWN)) return v;
    if (valueName[v] == 0) valueName[v] = (uint8_t)++valueCount;
    return valueName[v];
}

typedef struct { uint32_t v[2048]; int n; uint32_t sure; } Ranks_t;
static Ranks_t seqs, epochs, wears;

static void RankAdd(Ranks_t *r, uint32_t v)
{
    int i;

    if ((v == 0) || (v == UINT32_MAX)) return;
    for (i = 0; i < r->n; i++) { if (r->v[i] == v) return; }
    if (r->n >= 2048) { fprintf(stderr, "too many ranks\n"); abort(); }
    r->v[r->n++] = v;
}
static int RankOrder(const void *a, const void *b)
{
    uint32_t x = *(const uint32_t *)a, y = *(const uint32_t *)b;

    return (x > y) - (x < y);
}
static uint32_t Rank(const Ranks_t *r, uint32_t v)
{
    uint32_t i;

    if ((v == 0) || (v == UINT32_MAX)) return v;
    for (i = 0; ((int)i < r->n) && (r->v[i] <= r->sure) && (r->v[i] < v); i++) { }
    return i + 1u + ((v > r->sure) ? (v - r->sure) : 0);
}
static int IsUnread(const Page_t *p)
{
    return (p->state == PG_ERASED) || (p->state == PG_DOUBT_BLANK) || (p->state == PG_TRIED) ||
           (p->state == PG_BAD);
}

static void HashPages(void)
{
    const Page_t *p;
    int b, i, j, n;

    for (b = 0; b < blocks; b++)
    {
        HashAdd((uint64_t)g.isCutErase[b] | ((uint64_t)g.bad[b] << 1) |
                ((uint64_t)g.isOutHit[b] << 3) | ((uint64_t)g.isSilent[b] << 4) |
                ((uint64_t)g.isDecayHit[b] << 5));
        for (i = 0; i < PAGES; i++)
        {
            p = &g.pg[b][i];
            HashAdd(p->state);
            if (IsUnread(p)) continue;
            HashAdd(((uint64_t)Rank(&epochs, Get32(p->d + AT_EPOCH)) << 32) | Get32(p->d));
            HashAdd(((uint64_t)Rank(&seqs, Get32(p->d + AT_SEQ)) << 32) | Get32(p->d + 8));
            HashAdd(((uint64_t)Rank(&wears, Get32(p->d + AT_WEAR)) << 32) |
                    ((p->d[0] == 'M') ? Rank(&epochs, Get32(p->d + AT_FLOOR)) :
                     Get32(p->d + AT_FLOOR)));
            HashAdd(Get32(p->d + HDR));
            if (p->d[0] == 'M') { for (j = AT_DATA; j < KEPT; j++) HashAdd(p->d[j]); }
            else
            {
                (void)PagePieces(p, &n);
                for (j = 0; j < n; j++) HashAdd(Value(p->d[AT_DATA + j]));
            }
        }
    }
}

/* A set in any order: the sum of its contents' hashes, their values named before in one order */
static uint64_t HashSets(const uint8_t sets[][BYTES], int n, uint64_t start)
{
    uint64_t saved = hash, sum = 0;
    int i, j;

    for (i = 0; i < n; i++)
    {
        hash = start;
        for (j = 0; j < BYTES; j++) HashAdd(Value(sets[i][j]));
        sum += hash;
    }
    hash = saved;
    return sum;
}

static void HashRam(void)
{
    const SSFNAND_t *n = &nand;
    int b, s, p;

    HashAdd(Rank(&seqs, n->sequence));
    HashAdd(Rank(&epochs, n->floor));
    HashAdd(((uint64_t)Rank(&epochs, n->maxEpoch) << 32) | Rank(&epochs, n->epoch));
    for (b = 0; b < blocks; b++)
    { HashAdd(((uint64_t)Rank(&wears, n->eraseCount[b]) << 32) | n->blockState[b]); }
    for (s = 0; s < SECTORS; s++)
    {
        const SSFNANDSector_t *c = &n->sector[s];
        HashAdd((uint64_t)c->block | ((uint64_t)c->ext << 16) | ((uint64_t)c->flags << 32));
        for (p = 0; p < c->ext; p++)
        { HashAdd(((uint64_t)n->logOffset[s][p] << 16) | n->logLen[s][p]); }
    }
    HashAdd((uint64_t)n->mapBlock | ((uint64_t)n->mapCommit << 16) |
            ((uint64_t)n->weakSector << 32) | ((uint64_t)n->isSettled << 48) |
            ((uint64_t)n->isMapScrub << 49));
    /* Where the task goes on */
    if (maxTasks > 0)
    {
        HashAdd((uint64_t)n->patrolSector | ((uint64_t)n->patrolPage << 16) |
                ((uint64_t)n->isMapScrubbed << 32) |
                ((uint64_t)(n->isReadValid ? n->readEcc : 0) << 40));
    }
    HashAdd((uint64_t)n->isReadValid | ((uint64_t)n->isPortFailed << 1) |
            ((uint64_t)n->isRemountNeeded << 2) | ((uint64_t)n->isPortDown << 3));
    if (n->isReadValid || n->isPortDown)
    { HashAdd(((uint64_t)n->readBlock << 16) | ((uint64_t)n->readPage << 8) | n->readKind); }
}

static uint64_t Hash(void)
{
    const Page_t *p;
    int b, i, j, s;

    seqs.n = epochs.n = wears.n = 0;
    seqs.sure = epochs.sure = 0;
    wears.sure = UINT32_MAX - 1u;      /* Erase counts: always ranked */
    if (g.phase != OFF) RamLoad();
    for (b = 0; b < blocks; b++) for (i = 0; i < PAGES; i++)
    {
        p = &g.pg[b][i];
        if (IsUnread(p)) continue;
        RankAdd(&seqs, Get32(p->d + AT_SEQ));
        RankAdd(&epochs, Get32(p->d + AT_EPOCH));
        if (p->d[0] == 'M') RankAdd(&epochs, Get32(p->d + AT_FLOOR));
        RankAdd(&wears, Get32(p->d + AT_WEAR));
        if ((p->state != PG_FIRM) || (i != 0)) continue;
        seqs.sure = SSF_MAX(seqs.sure, Get32(p->d + AT_SEQ));
        epochs.sure = SSF_MAX(epochs.sure, Get32(p->d + AT_EPOCH));
    }
    if ((faults & F_DECAY) != 0) RankAdd(&seqs, g.ackSeq);
    RankAdd(&epochs, g.firmEpoch);
    if (g.phase != OFF)
    {
        RankAdd(&seqs, nand.sequence);
        RankAdd(&epochs, nand.epoch);
        RankAdd(&epochs, nand.maxEpoch);
        RankAdd(&epochs, nand.floor);
        for (b = 0; b < blocks; b++) RankAdd(&wears, nand.eraseCount[b]);
    }
    qsort(seqs.v, (size_t)seqs.n, 4, RankOrder);
    qsort(epochs.v, (size_t)epochs.n, 4, RankOrder);
    qsort(wears.v, (size_t)wears.n, 4, RankOrder);

    hash = 1469598103934665603ull;
    memset(valueName, 0, sizeof(valueName));
    valueCount = 0;
    if ((faults & F_DECAY) != 0) HashAdd(Rank(&seqs, g.ackSeq));
    HashAdd(isAgainOn ? ((uint64_t)g.openSectors | ((uint64_t)g.isAgain << 8)) : 0);
    HashAdd(Rank(&epochs, g.firmEpoch));
    HashAdd((uint64_t)g.phase | ((uint64_t)g.events << 8) | ((uint64_t)g.isAcked << 16) |
            ((uint64_t)g.isDecayed << 24) | ((uint64_t)g.isBlankOpen[0] << 32) |
            ((uint64_t)g.isBlankOpen[1] << 40) | ((uint64_t)((maxCuts < 999) ? g.cuts : 0) << 48));
    HashPages();
    for (s = 0; s < SECTORS; s++)
    {
        for (i = 0; i < g.setCount[s]; i++)
        { for (j = 0; j < BYTES; j++) (void)Value(g.set[s][i][j]); }
        HashAdd(HashSets(g.set[s], g.setCount[s], 77) + HashSets(g.failed[s], g.failCount[s], 99));
        for (j = 0; j < BYTES; j++) HashAdd(Value(g.shown[s][j]));
        HashAdd(((uint64_t)g.lostMoved[s] << 16) | g.lost[s]);
    }
    if (g.phase != OFF) HashRam();
    return (hash != 0) ? hash : 1u;
}

/* --------------------------------------------------------------------------------------------- */
/* The search: breadth first by upper writes, in processes that each own the states whose hash    */
/* falls to them. A new state is written to a file for its owner, which drops those it has seen   */
/* --------------------------------------------------------------------------------------------- */
#define MAX_WORKERS 60

typedef struct
{
    pthread_barrier_t bar;
    volatile int isStop;
    volatile uint64_t part[MAX_WORKERS];
    volatile uint64_t states, runs, capped, steps, cuts, acked, refused, probes, tasks, taskWork;
    volatile uint64_t found[V_COUNT];
    volatile int minDepth[V_COUNT], minRow[V_COUNT];
} Shared_t;
static Shared_t *sh;
static int me;
static double startTime;
static FILE *out[2][MAX_WORKERS];      /* States of this depth and of the next, by owner */
static FILE *vioFile;
static uint64_t *seen, seenCap, seenCount;
static uint8_t *record;

#define ADD(x, n) ((void)__sync_fetch_and_add(&(x), (uint64_t)(n)))

static double Now(void)
{
    struct timespec t;

    clock_gettime(CLOCK_MONOTONIC, &t);
    return (double)t.tv_sec + (1e-9 * (double)t.tv_nsec);
}

/* A state in a file: its length, its hash, the state up to its pages, which pages are not        */
/* erased, those, the layer's RAM if it is mounted, and the history                               */
#define HEAD       offsetof(State_t, pg)
#define USED_BYTES (((BLOCKS * PAGES) + 7) / 8)
#define RECORD_MAX (12 + HEAD + USED_BYTES + (BLOCKS * PAGES * sizeof(Page_t)) + RAM + 2 + TRAIL)

static size_t Pack(uint8_t *o, uint64_t h)
{
    size_t n = 12, usedAt;
    uint32_t len;
    int i;

    memcpy(o + 4, &h, 8);
    memcpy(o + n, &g, HEAD);
    n += HEAD;
    usedAt = n;
    memset(o + n, 0, USED_BYTES);
    n += USED_BYTES;
    for (i = 0; i < (blocks * PAGES); i++)
    {
        const Page_t *p = &g.pg[i / PAGES][i % PAGES];
        if (p->state == PG_ERASED) continue;
        o[usedAt + ((size_t)i / 8u)] |= (uint8_t)(1u << (i % 8));
        memcpy(o + n, p, sizeof(*p));
        n += sizeof(*p);
    }
    if (g.phase != OFF) { memcpy(o + n, g.ram, RAM); n += RAM; }
    memcpy(o + n, &g.trailLen, 2);
    n += 2;
    memcpy(o + n, g.trail, g.trailLen);
    n += g.trailLen;
    len = (uint32_t)n;
    memcpy(o, &len, 4);
    return n;
}
static void Unpack(const uint8_t *o)
{
    size_t n = 12, usedAt;
    int i;

    memset(&g, 0, offsetof(State_t, trail));
    memcpy(&g, o + n, HEAD);
    n += HEAD;
    usedAt = n;
    n += USED_BYTES;
    for (i = 0; i < (blocks * PAGES); i++)
    {
        if ((o[usedAt + ((size_t)i / 8u)] & (1u << (i % 8))) == 0) continue;
        memcpy(&g.pg[i / PAGES][i % PAGES], o + n, sizeof(Page_t));
        n += sizeof(Page_t);
    }
    if (g.phase != OFF) { memcpy(g.ram, o + n, RAM); n += RAM; }
    memcpy(&g.trailLen, o + n, 2);
    n += 2;
    memcpy(g.trail, o + n, g.trailLen);
}

static void *Alloc(size_t count, size_t size)
{
    void *p = calloc(count, size);

    if (p == NULL) { fprintf(stderr, "out of memory\n"); abort(); }
    return p;
}
static uint64_t SeenAt(const uint64_t *table, uint64_t cap, uint64_t h)
{
    uint64_t i = (h >> 6) & (cap - 1u);

    while ((table[i] != 0) && (table[i] != h)) i = (i + 1u) & (cap - 1u);
    return i;
}
static int IsNew(uint64_t h)
{
    uint64_t *old = seen, oldCap = seenCap, i;

    if ((seenCount * 10u) > (seenCap * 7u))
    {
        seenCap *= 2u;
        seen = Alloc(seenCap, 8);
        for (i = 0; i < oldCap; i++) { if (old[i]) seen[SeenAt(seen, seenCap, old[i])] = old[i]; }
        free(old);
    }
    i = SeenAt(seen, seenCap, h);
    if (seen[i] == h) return 0;
    seen[i] = h;
    seenCount++;
    return 1;
}

static FILE *Open(const char *kind, int a, int b, const char *how)
{
    char name[512];
    FILE *f;

    snprintf(name, sizeof(name), "%s/%s_%d_%d", dir, kind, a, b);
    f = fopen(name, how);
    if (f == NULL) { perror(name); abort(); }
    return f;
}
static void OutOpen(int q)
{
    int i;

    for (i = 0; i < workers; i++)
    {
        out[q][i] = Open(q ? "next" : "same", me, i, "w");
        setvbuf(out[q][i], NULL, _IOFBF, 1 << 15);
    }
}
static void OutClose(int q)
{
    int i;

    for (i = 0; i < workers; i++) { if (fclose(out[q][i]) != 0) { perror("write"); abort(); } }
}
static void Emit(int isNext)
{
    static uint64_t last[1 << 16];     /* Most states found twice are found twice in a row */
    uint64_t h = Hash();
    size_t n;

    if (last[(h >> 20) & 0xffffu] == h) return;
    last[(h >> 20) & 0xffffu] = h;
    n = Pack(record, h);
    if (fwrite(record, 1, n, out[isNext][h % (uint64_t)workers]) != n) { perror("write"); abort(); }
}
static int RecordRead(FILE *f)
{
    uint32_t n;

    if (fread(record, 1, 4, f) != 4u) return 0;
    memcpy(&n, record, 4);
    if (fread(record + 4, 1, n - 4u, f) != (n - 4u)) { fprintf(stderr, "short file\n"); abort(); }
    return 1;
}
/* Puts my new states of queue q in my file "in"; returns how many every worker has */
static uint64_t Gather(int q)
{
    uint64_t h, n = 0, total = 0;
    FILE *in = Open("in", me, 0, "w");
    char name[512];
    uint32_t len;
    FILE *f;
    int i;

    for (i = 0; i < workers; i++)
    {
        f = Open(q ? "next" : "same", i, me, "r");
        while (RecordRead(f))
        {
            memcpy(&len, record, 4);
            memcpy(&h, record + 4, 8);
            if (IsNew(h) == 0) continue;
            n++;
            if (fwrite(record, 1, len, in) != len) { perror("write"); abort(); }
        }
        fclose(f);
        snprintf(name, sizeof(name), "%s/%s_%d_%d", dir, q ? "next" : "same", i, me);
        unlink(name);
    }
    if (fclose(in) != 0) { perror("write"); abort(); }
    sh->part[me] = n;
    pthread_barrier_wait(&sh->bar);
    for (i = 0; i < workers; i++) total += sh->part[i];
    pthread_barrier_wait(&sh->bar);
    return total;
}

/* Counts what Step() found and writes its history to a file, the first of each kind */
static void Report(void)
{
    static int count[V_COUNT];
    int i, v = violation;

    ADD(sh->found[v], 1);
    if (g.depth < sh->minDepth[v]) { sh->minDepth[v] = g.depth; sh->minRow[v] = g.maxRow; }
    if ((v == V_BLANK) || (count[v]++ > 20)) return;
    fprintf(vioFile, "%s | cuts %d, in a row %d, sessions %d, trap line %d | ", vioName[v], g.cuts,
            g.maxRow, g.sessions, trapLine);
    for (i = 0; i < g.trailLen; i++) fprintf(vioFile, "%02x", g.trail[i]);
    fprintf(vioFile, "\n");
    fflush(vioFile);
}

/* Runs act from state from for every script */
static void ExpandAct(const State_t *from, int act)
{
    static uint64_t runs;
    int r;

    scriptLen = 0;
    do
    {
        memcpy(&g, from, offsetof(State_t, trail) + from->trailLen);
        r = Step(act);
        ADD(sh->runs, 1);
        ADD(sh->tasks, taskCalls);
        ADD(sh->taskWork, taskWork);
        taskCalls = taskWork = 0;
        if (isCapped) ADD(sh->capped, 1);
        if (((++runs & 1023u) == 0) && ((Now() - startTime) > maxTime)) sh->isStop = 1;
        if (sh->isStop) return;
        if (r == STEP_VIOLATION) Report();
        if (r != STEP_NEXT) continue;
        if (isBlankFalse) { violation = V_BLANK; Report(); }
        Emit(g.depth > from->depth);
    } while (NextScript());
}
static void Expand(void)
{
    static State_t from;
    int act;

    memcpy(&from, &g, offsetof(State_t, trail) + g.trailLen);
    if (from.phase == OFF)
    {
        ExpandAct(&from, ACT_MOUNT);
        if (isProbe && IsRoom()) ExpandAct(&from, ACT_PROBE);
        if (((faults & F_DECAY) != 0) && (from.events < maxEvents)) ExpandAct(&from, ACT_DECAY);
        return;
    }
    if (from.phase == UNREAD) { ExpandAct(&from, ACT_READ); return; }
    for (act = ACT_P0; act <= ACT_BOOT; act++)
    {
        if ((act != ACT_BOOT) && (from.depth >= maxDepth)) continue;

        /* -o: after the first cut only these writes */
        if ((act != ACT_BOOT) && from.cuts && ((opMask & (1 << (act - ACT_P0))) == 0)) continue;
        ExpandAct(&from, act);
        if (sh->isStop) return;
    }
}

static void Search(void)
{
    uint64_t h = Hash(), todo;
    size_t n;
    FILE *in;
    int d;

    seenCap = 1u << 16;
    seen = Alloc(seenCap, 8);
    OutOpen(1);
    if ((int)(h % (uint64_t)workers) == me)
    { n = Pack(record, h); if (fwrite(record, 1, n, out[1][me]) != n) abort(); }
    OutClose(1);
    pthread_barrier_wait(&sh->bar);
    todo = Gather(1);
    for (d = 0; todo > 0; d++)
    {
        OutOpen(1);
        while (todo > 0)
        {
            OutOpen(0);
            in = Open("in", me, 0, "r");
            while ((sh->isStop == 0) && RecordRead(in)) { Unpack(record); Expand(); }
            fclose(in);
            OutClose(0);
            pthread_barrier_wait(&sh->bar);
            todo = Gather(0);
            if (sh->isStop) todo = 0;
        }
        OutClose(1);
        pthread_barrier_wait(&sh->bar);
        if (sh->isStop || (d >= maxDepth)) break;
        todo = Gather(1);
    }
    ADD(sh->states, seenCount);
}

/* --------------------------------------------------------------------------------------------- */
/* Random histories, of any length                                                               */
/* --------------------------------------------------------------------------------------------- */
/* Runs one step; returns 0 if the history is at its end */
static int WalkStep(int act)
{
    uint16_t cuts = g.cuts;
    int isWrite = (act >= ACT_P0) && (act <= ACT_E1);
    int r;

    scriptLen = 0;
    r = Step(act);
    ADD(sh->steps, 1);
    ADD(sh->tasks, taskCalls);
    ADD(sh->taskWork, taskWork);
    taskCalls = taskWork = 0;
    ADD(sh->cuts, g.cuts - cuts);
    if (isWrite && (r == STEP_NEXT) && (g.cuts == cuts))
    { if (g.isAcked) ADD(sh->acked, 1); else ADD(sh->refused, 1); }
    if (r == STEP_VIOLATION) Report();
    return (r != STEP_VIOLATION) && (isCapped == 0);
}

/* NA07 from here, on a copy. Returns 0 if it fails */
static int WalkProbe(void)
{
    static State_t saved;

    if ((isProbe == 0) || (IsRoom() == 0)) return 1;
    memcpy(&saved, &g, sizeof(g));
    scriptLen = 0;
    ADD(sh->probes, 1);
    if (Step(ACT_PROBE) == STEP_VIOLATION) { Report(); return 0; }
    memcpy(&g, &saved, sizeof(g));
    return 1;
}

/* A mount and a read of all for each way the doubtful pages may read, each one way throughout,   */
/* up to limit ways, on a copy. Returns 0 if one fails                                            */
static int WalkMounts(int limit)
{
    static State_t saved;
    uint8_t mountScript[256];
    int wasOneReading = isOneReading, isMore, len, r;

    memcpy(&saved, &g, sizeof(g));
    isWalk = 0;
    isOneReading = 1;
    scriptLen = 0;
    do
    {
        memcpy(&g, &saved, sizeof(g));
        r = Step(ACT_MOUNT);
        isMore = NextScript();
        memcpy(mountScript, script, sizeof(script));
        len = scriptLen;
        if ((r == STEP_NEXT) && (g.phase == UNREAD) && (isCapped == 0))
        { scriptLen = 0; r = Step(ACT_READ); }
        memcpy(script, mountScript, sizeof(script));
        scriptLen = len;
    } while ((r != STEP_VIOLATION) && isMore && (--limit > 0));
    isWalk = 1;
    isOneReading = wasOneReading;
    if (r == STEP_VIOLATION) { Report(); return 0; }
    memcpy(&g, &saved, sizeof(g));
    return 1;
}

static int WalkWrite(void) { return ACT_P0 + (int)(Rnd() % 4u); }

/* Any action, with as many cuts as this walk was given. With burst sessions come in three        */
/* stretches now and then: each new map cut at its first page, some sessions long; then writes    */
/* with no cut, the pages the cuts left hidden; then every way they may read                      */
static void WalkAny(int cutPctOfWalk, int hidePct)
{
    enum { ANY, BURST, QUIET };
    int stretch = ANY, left = 0, k, act;

    for (k = 0; k < maxDepth; k++)
    {
        if (g.phase == OFF)
        {
            if (burst && (stretch == ANY) && ((Rnd() % 6u) == 0))
            { stretch = BURST; left = 2 + (int)(Rnd() % 4u); }
            else if ((stretch == BURST) && (--left <= 0))
            { stretch = QUIET; left = 3 + (int)(Rnd() % 14u); }
            else if (stretch == QUIET)
            { stretch = ANY; if (WalkMounts(burst) == 0) return; }
            if (((Rnd() % 4u) == 0) && (WalkProbe() == 0)) return;
            isCutMaps = (stretch == BURST);
            hidePctNow = (stretch == QUIET) ? 100 :
                         ((int)(Rnd() % 100u) < ((stretch == BURST) ? 50 : hidePct)) ? 95 : 0;
            cutPct = (stretch != ANY) ? 0 : (hidePct && (Rnd() % 3u)) ? 60 : cutPctOfWalk;
            act = ACT_MOUNT;
            if (((faults & F_DECAY) != 0) && (g.events < maxEvents) && (g.sessions > 1u) &&
                ((Rnd() % (isAgainOn ? 12u : 40u)) == 0)) act = ACT_DECAY;
        }
        else if (g.phase == UNREAD) act = ACT_READ;
        /* Within a session too: a map takes many decays only if the session is long */
        else if (isAgainOn && ((faults & F_DECAY) != 0) && (g.events < maxEvents) && g.isAcked &&
                 ((Rnd() % 2u) == 0)) act = ACT_DECAY;
        else if (stretch == QUIET) act = (left-- <= 0) ? ACT_BOOT : WalkWrite();
        else if ((stretch == ANY) && ((Rnd() % (isAgainOn ? 40u : 8u)) == 0)) act = ACT_BOOT;
        else act = WalkWrite();
        if (WalkStep(act) == 0) return;
    }
}

/* What cuts leave over many sessions, in rounds of: some sessions cut in a later copy of their   */
/* new map; one not cut; one cut at the last copy; one in which that reads good, cut too; and one */
/* where no doubtful page reads. Do writes come back there?                                       */
static void WalkLeft(void)
{
    enum { CUT_LATER, WHOLE, CUT_LAST, SHOWS, HIDDEN };
    int stage = CUT_LATER, left = 4 + (int)(Rnd() % 6u), k, act;
    int isFirst = 1;

    cutPct = 0;
    for (k = 0; k < maxDepth; k++)
    {
        if (g.phase == UNREAD) act = ACT_READ;
        else if (g.phase == READY) act = g.isAcked ? ACT_BOOT : WalkWrite();
        else
        {
            if (isFirst) isFirst = 0;
            else if (stage == CUT_LATER) stage = (--left <= 0) ? WHOLE : CUT_LATER;
            else if (stage == HIDDEN) { stage = CUT_LATER; left = 4 + (int)(Rnd() % 6u); }
            else stage++;
            isShowing = (stage == SHOWS);
            hidePctNow = ((stage == HIDDEN) || ((stage == CUT_LATER) && (Rnd() % 2u))) ? 100 : 0;
            cutMapAt = (stage == CUT_LATER) ? (1 + (int)(Rnd() % 3u)) : (stage == CUT_LAST) ? 3 :
                       (stage == SHOWS) ? (int)(Rnd() % 3u) : -1;
            if ((stage == HIDDEN) && (WalkProbe() == 0)) return;
            act = ACT_MOUNT;
        }
        if (WalkStep(act) == 0) return;
    }
}

static void Walk(void)
{
    static State_t start;

    memcpy(&start, &g, sizeof(g));
    rndState = 0x9E3779B97F4A7C15ull * ((seed * 1000u) + (uint64_t)me + 1u);
    while ((Now() - startTime) < maxTime)
    {
        memcpy(&g, &start, sizeof(g));
        isCutNow = hidePctNow = isShowing = isCutMaps = 0;
        cutMapAt = -1;
        isBareOnly = (int)(Rnd() % 2u);
        ADD(sh->states, 1);
        if (isLeft) WalkLeft();
        else WalkAny(2 + (int)(Rnd() % 40u), (Rnd() % 2u) ? (30 + (int)(Rnd() % 65u)) : 0);
    }
}

/* --------------------------------------------------------------------------------------------- */
/* The command line                                                                              */
/* --------------------------------------------------------------------------------------------- */
static const char usage[] =
"usage: nandcheck [options]\n"
"  -b N     blocks of the device (8)\n"
"  -i ACTS  writes before the search, with no fault: p P program sector 0, 1; e E erase it;\n"
"           b reboot\n"
"  -d N     search: upper writes after those (2); with -R: steps of a history\n"
"  -c N     at most N power cuts (default any number)\n"
"  -o MASK  after the first cut only these writes: 1 2 program sector 0, 1; 4 8 erase it (15)\n"
"  -e N     at most N other faults (0), of the classes -m MASK: 1 a program or an erase fails,\n"
"           2 the port fails a read, 4 a page decays, 8 the port stops answering for a\n"
"           call, 16 an erase says it worked, and erased part or nothing, 32 a page does\n"
"           not correct at one read\n"
"  -a       -e counts again from 0 once every sector was erased since the last fault (D4)\n"
"  -k       a doubtful page may also read erased with bits corrected\n"
"  -T N     before each write up to N times 3 calls of SSFNANDTask(); a page with a corrected\n"
"           bit is then due for scrubbing (0: the task never runs)\n"
"  -S       a doubtful page reads one way within a call (far fewer states)\n"
"  -P       do not check that writes come back (NA07)\n"
"  -R       random histories, -d steps each, until the time is up\n"
"  -X N     with -R: bursts of cut maps, then up to N ways the doubtful pages may read\n"
"  -Y       with -R: rounds of what cuts leave behind\n"
"  -z SEED  of the random histories (1)\n"
"  -w N     processes (8)   -t SECS  time limit (60)   -q DIR  for its files (.)\n"
"  -r HEX   repeat a history, as DIR/found_* has it, with the same -b -e -m -c -k -S -T,\n"
"           and print it\n";

static int Repeat(const char *hex)
{
    static uint8_t trail[TRAIL];
    size_t n, k;
    unsigned int v;
    int r = STEP_NEXT;

    for (n = 0; (n < TRAIL) && (sscanf(hex + (2u * n), "%2x", &v) == 1); n++) trail[n] = (uint8_t)v;
    isVerbose = 1;
    for (k = 0; (k < n) && (r == STEP_NEXT); k += 2u + trail[k + 1u])
    {
        printf("%s\n", actName[trail[k]]);
        scriptLen = trail[k + 1u];
        memcpy(script, trail + k + 2u, (size_t)scriptLen);
        r = Step(trail[k]);
    }
    if (r == STEP_VIOLATION) printf("FOUND: %s\n", vioName[violation]);
    return (r == STEP_VIOLATION) ? 1 : 0;
}

static void Start(int act)
{
    scriptLen = 0;
    if (Step(act) == STEP_NEXT) return;
    fprintf(stderr, "the writes of -i do not work: %s\n", actName[act]);
    exit(2);
}
static void Init(const char *acts)
{
    for (; *acts != 0; acts++)
    {
        if (g.phase == OFF) { Start(ACT_MOUNT); Start(ACT_READ); }
        if (*acts == 'b') { Start(ACT_BOOT); continue; }
        Start((*acts == 'p') ? ACT_P0 : (*acts == 'P') ? ACT_P1 : (*acts == 'e') ? ACT_E0 : ACT_E1);
        Start(ACT_READ);
    }
    g.depth = 0;
    g.sessions = 0;
}

static int Run(void)
{
    pthread_barrierattr_t attr;
    int isRandom = isWalk, i, status, isDead = 0, isFound = 0;

    sh = mmap(NULL, sizeof(*sh), PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    if (sh == MAP_FAILED) { perror("mmap"); return 3; }
    pthread_barrierattr_init(&attr);
    pthread_barrierattr_setpshared(&attr, PTHREAD_PROCESS_SHARED);
    pthread_barrier_init(&sh->bar, &attr, (unsigned)workers);
    for (i = 0; i < V_COUNT; i++) sh->minDepth[i] = 9999;
    fflush(stdout);
    setpgid(0, 0);
    for (i = 0; i < workers; i++)
    {
        if (fork() != 0) continue;
        me = i;
        vioFile = Open("found", me, 0, "w");
        if (isRandom) Walk(); else Search();
        exit(0);
    }
    while (wait(&status) > 0)
    {
        if ((status == 0) || isDead) continue;
        fprintf(stderr, "a process died: status %x\n", status);
        isDead = 1;
        signal(SIGTERM, SIG_IGN);
        kill(0, SIGTERM);
    }
    if (isDead) return 3;
    if (maxTasks > 0)
    {
        printf("%llu calls of the task, %llu did something\n", (unsigned long long)sh->tasks,
               (unsigned long long)sh->taskWork);
    }
    if (isRandom)
    {
        printf("WALKED %llu histories, %llu steps, %llu cuts, %llu writes acknowledged and %llu "
               "refused, %llu probes, %.0f s\n", (unsigned long long)sh->states,
               (unsigned long long)sh->steps, (unsigned long long)sh->cuts,
               (unsigned long long)sh->acked, (unsigned long long)sh->refused,
               (unsigned long long)sh->probes, Now() - startTime);
    }
    else
    {
        printf("%s %d writes deep: %llu states, %llu runs, %llu left out as a table was full, "
               "%.0f s\n", (sh->isStop || (sh->capped != 0)) ? "NOT COMPLETE" : "COMPLETE",
               maxDepth,
               (unsigned long long)sh->states, (unsigned long long)sh->runs,
               (unsigned long long)sh->capped, Now() - startTime);
    }
    for (i = 0; i < V_COUNT; i++)
    {
        if (sh->found[i] == 0) continue;
        if (i != V_BLANK) isFound = 1;
        printf("  %llu x %s, first %d writes deep with %d cuts in a row\n",
               (unsigned long long)sh->found[i], vioName[i], sh->minDepth[i], sh->minRow[i]);
    }
    /* A history left out was not checked: the search is not complete */
    return isFound ? 1 : ((isRandom == 0) && (sh->isStop || (sh->capped != 0))) ? 2 : 0;
}

int main(int argc, char **argv)
{
    const char *init = "", *repeat = NULL;
    int i, o;

    while ((o = getopt(argc, argv, "ab:i:d:c:o:e:m:kSPRT:X:Yz:w:t:q:r:")) != -1)
    {
        switch (o)
        {
        case 'a': isAgainOn = 1; break;
        case 'b': blocks = atoi(optarg); break;
        case 'i': init = optarg; break;
        case 'd': maxDepth = atoi(optarg); break;
        case 'c': maxCuts = atoi(optarg); break;
        case 'o': opMask = atoi(optarg); break;
        case 'e': maxEvents = atoi(optarg); break;
        case 'm': faults = atoi(optarg); break;
        case 'k': isBitsRead = 1; break;
        case 'S': isOneReading = 1; break;
        case 'P': isProbe = 0; break;
        case 'R': isWalk = 1; break;
        case 'T': maxTasks = atoi(optarg); break;
        case 'X': burst = atoi(optarg); break;
        case 'Y': isLeft = 1; break;
        case 'z': seed = strtoull(optarg, NULL, 0); break;
        case 'w': workers = atoi(optarg); break;
        case 't': maxTime = atof(optarg); break;
        case 'q': dir = optarg; break;
        case 'r': repeat = optarg; break;
        default: fputs(usage, stderr); return 2;
        }
    }
    if ((optind < argc) || (blocks < 2) || (blocks > BLOCKS) || (workers < 1) ||
        (maxTasks < 0) || (maxTasks > 200) ||
        (workers > MAX_WORKERS)) { fputs(usage, stderr); return 2; }
    startTime = Now();
    geo.blockCount = (uint16_t)blocks;
    geo.pagesPerBlock = PAGES;
    geo.pageSize = PAGE_SIZE;
    geo.spareSize = SSF_NAND_MAX_SPARE_SIZE;
    geo.codewords = 1;
    geo.scrubBits = (maxTasks > 0) ? 1u : 0;
    for (i = 1, pieceCount = 1; i < SECTOR_SIZE; i++)
    {
        if (((i % RUN) % PAYLOAD) && (i % PAYLOAD)) continue;
        if (pieceCount >= MAX_PIECES) { fprintf(stderr, "too many pieces\n"); return 2; }
        pieceAt[pieceCount++] = i;
    }
    pieceAt[pieceCount] = SECTOR_SIZE;
    g.phase = OFF;
    memset(g.shown, UNKNOWN, sizeof(g.shown));
    for (i = 0; i < SECTORS; i++) { g.setCount[i] = 1; memset(g.set[i][0], 0xff, BYTES); }
    record = Alloc(RECORD_MAX, 1);
    if (repeat != NULL) return Repeat(repeat);

    /* The writes of -i run with no choice made: a walk draws from here on */
    o = isWalk;
    isWalk = 0;
    Init(init);
    isWalk = o;
    return Run();
}
