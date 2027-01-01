/* nandcheck: runs every history of an unmodified ssfnand.c on a tiny device, up to a number of    */
/* upper writes, and checks each against wip/ssfnand_standard.txt (NT01). run.sh builds it.       */
/*                                                                                                */
/* A history is a list of actions: mount, read every slot, program a slot, erase a sector, reboot */
/* and decay, with the faults of the device inside them. Where the device may do more than one    */
/* thing it asks Choose(); an action runs once for every answer to every question. A state that   */
/* was reached before with as many writes left is not run again.                                  */
/*                                                                                                */
/* The device and what each byte may read come from the standard, not from the layer. Of the      */
/* layer this file knows the fields of SSFNAND_t, to hash them, and the header of a page.         */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdbool.h>
#include <unistd.h>
#include <sys/mman.h>
#include <sys/wait.h>

#ifndef PAGES
#define PAGES 6
#endif
#ifndef BLOCKS
#define BLOCKS 5
#endif
#ifndef PAYLOAD
#define PAYLOAD 2
#endif
#ifndef SLOTS
#define SLOTS 3
#endif
#ifndef RUN
#define RUN 1
#endif
#define SECTORS 2
#define PAGE_SIZE (32 + PAYLOAD)
#define SECTOR_SIZE (SLOTS * RUN)
#define SPARE 4

#if (SSF_NAND_MAX_BLOCKS != BLOCKS) || (SSF_NAND_MAX_PAGES_PER_BLOCK != PAGES) || \
    (SSF_NAND_MAX_SECTORS != SECTORS) || (SSF_NAND_MAX_SPARE_SIZE != SPARE) || \
    (SSF_NAND_MAX_PAGE_SIZE < PAGE_SIZE) || (SSF_NAND_MAX_PARTS != 1)
#error Build with the limits of the layer at the sizes of this device: see run.sh.
#endif
#ifndef LOADED
#define LOADED SSF_NAND_LOADED_SECTORS
#endif
#define SSF_NAND_NONE (0xffffu)        /* As in ssfnand.c */

static jmp_buf jb;
enum { HOW_DONE, HOW_CUT, HOW_TRAP, HOW_VIO };
static int trapLine;

/* A trap of the layer ends the action */
void SSFPortAssert(const char *fileStr, unsigned int line)
{
    (void)fileStr;
    trapLine = (int)line;
    longjmp(jb, HOW_TRAP);
}

/* ---------------------------------------------------------------------------------------------- */
/* State                                                                                          */
/* ---------------------------------------------------------------------------------------------- */
enum { PG_ERASED, PG_FIRM, PG_WEAK, PG_BAD, PG_TRIED,
       PG_TRIED_NOW,                   /* As PG_TRIED, in this session: the layer knows of it */
       PG_OVER };                      /* Programmed over a weak page: reads good or bad */
typedef struct
{
    uint8_t st;
    uint8_t data[PAGE_SIZE];
} Page;
typedef struct
{
    Page pg[BLOCKS][PAGES];
    uint8_t dirty[BLOCKS];             /* Its last erase was cut or failed */
    int8_t hi[BLOCKS];                 /* Highest page programmed since its erase */
} Dev;
typedef struct
{
    uint8_t allow[SECTORS][SECTOR_SIZE];    /* Values a byte may read: bit 0 is 0xFF, bit v is v */
    uint8_t mayFalse[SECTORS][SECTOR_SIZE]; /* A read of it may return false */
    uint8_t prog[SECTORS][SLOTS];           /* Acknowledged since the last erase */
    uint8_t used[SECTORS];                  /* Pages of the budget used, at most */
    uint8_t sess[SECTORS];                  /* Programmed or erased in this session */
    uint8_t stuck[SECTORS];                 /* A program returned false in this session */
    uint8_t loose[SECTORS];                 /* Budget not claimed until the next erase */
    uint8_t weakErase[SECTORS];        /* Its last erase was cut in the first start page, weak */
    uint8_t sessFalse;                      /* A bad read: reads may return false this session */
} Orc;
typedef struct
{
    Dev dev;
    Orc orc;
    SSFNAND_t nand;
    uint8_t mounted;
    uint8_t usedFail, usedRead, usedOutage, usedDecay, usedOnce;
} State;
static State G;

/* Options */
#define F_CUT 1
#define F_WEAK 2
#define F_FAIL 4
#define F_READ 8
#define F_OUTAGE 16
#define F_DECAY 32
#define F_ONCE 64
static int optFaults = F_CUT;
static int optDepth = 3;
static int optMarked = -1;             /* Block with a factory mark */
static int optDead = -1;               /* Block that stops working */
static int optDeadKind = 1;            /* 1: erases fail; 2: erases work, programs fail */
static int optTrace = 0;
static int optTableBits = 24;
static int optParts = 1, optSplit = 3; /* Processes; the level below which they share the work */
static unsigned long subtrees;
#define MAX_SUBTREES (1u << 22)
static uint8_t *taken;                 /* Shared: the subtrees some process has begun */
static uint64_t *totals;               /* Shared: states and actions of all processes */

enum { V_NONE, V_WRONG, V_FALSE, V_REFUSED, V_TWICE, V_ORDER, V_DIRTY, V_MARKED, V_WROTE, V_MOUNT,
       V_TRAP, V_ENDLESS, V_ERASE };
static const char *vioName[] = { "", "WRONG (NA01 NA02 NA04: bytes that no history allows)",
    "FALSE (NA01: a read returned false with no reason)",
    "REFUSED (NA06 NL02: a program returned false within the budget)",
    "TWICE (NA09: a page programmed twice)", "ORDER (NA09: a page programmed below a later one)",
    "DIRTY (NA09: a program in a block whose erase was cut or failed)",
    "MARKED (NA09: a block with a factory mark programmed or erased)",
    "WROTE (NA07: a mount or a read wrote)",
    "MOUNT (NA07: Mount returned false with reads answered)",
    "TRAP (NA13)", "ENDLESS (NA12: a call that does not end)",
    "ERASE (NA06 NA10: an erase returned false with a good free block)" };
static int vio;
static char vioText[200];

/* Within one call */
static int ops, writes, faultInCall, outageNow, outageFails, weakStartCut, overWeak;
#define MAX_OPS 2000

/* ---------------------------------------------------------------------------------------------- */
/* Choices                                                                                        */
/* ---------------------------------------------------------------------------------------------- */
#define MAX_CHOICES 256
#define MAX_LEVELS 400
static uint8_t choice[MAX_LEVELS][MAX_CHOICES], limitOf[MAX_LEVELS][MAX_CHOICES];
static int nChoice[MAX_LEVELS], posChoice, level;

/* A walk: a fixed row of numbers for each history */
static int optWalk = -1, optHistories = 100, optSteps = 300;
static unsigned walkRng;
static unsigned WalkRand(void)
{
    walkRng = (walkRng * 1103515245u) + 12345u;
    return walkRng >> 8;
}

static int Choose(int n)
{
    if (n <= 1) return 0;
    /* In a walk most questions get the first answer, which is the plain one */
    if (optWalk >= 0) return ((WalkRand() % 8u) != 0) ? 0 : (int)(WalkRand() % (unsigned)n);
    if (posChoice < nChoice[level]) return choice[level][posChoice++];
    if (posChoice >= MAX_CHOICES) { fprintf(stderr, "too many choices\n"); exit(3); }
    choice[level][posChoice] = 0;
    limitOf[level][posChoice] = (uint8_t)n;
    nChoice[level] = ++posChoice;
    return 0;
}
static bool NextChoice(void)
{
    while (nChoice[level] > 0)
    {
        int i = nChoice[level] - 1;
        if (choice[level][i] + 1 < limitOf[level][i]) { choice[level][i]++; return true; }
        nChoice[level]--;
    }
    return false;
}

static void Violate(int v, const char *text)
{
    vio = v;
    snprintf(vioText, sizeof(vioText), "%s", text);
    longjmp(jb, HOW_VIO);
}

/* ---------------------------------------------------------------------------------------------- */
/* Device                                                                                         */
/* ---------------------------------------------------------------------------------------------- */
static void Trace(const char *what, int block, int page, const char *result)
{
    if (optTrace) printf("        %s b%d p%d: %s\n", what, block, page, result);
}

static void CountOp(void)
{
    char text[40] = "";
    if (++ops > MAX_OPS) Violate(V_ENDLESS, text);
}

/* Starts an outage here, or not */
static void MayStartOutage(void)
{
    int c;
    if (((optFaults & F_OUTAGE) == 0) || G.usedOutage || outageNow) return;
    c = Choose(4);
    if (c == 0) return;
    G.usedOutage = 1;
    outageNow = 1;
    outageFails = c;                   /* 1: writes do nothing; 2: work; 3: work, report failure */
    faultInCall = 1;
    if (optTrace) printf("        outage begins, writes %s\n", (c == 1) ? "do nothing" : (c == 2) ?
                         "work" : "work and report failure");
}

bool DevRead(uint16_t block, uint16_t page, uint8_t *dataOut, uint8_t *spareOut,
                    SSFNANDEcc_t *eccOut)
{
    Page *pg = &G.dev.pg[block][page];
    int c;

    CountOp();
    if ((block >= BLOCKS) || (page >= PAGES)) Violate(V_TRAP, "read outside the device");
    MayStartOutage();
    if (outageNow) { Trace("read", block, page, "no answer"); return false; }
    if ((optFaults & F_READ) && (G.usedRead == 0) && Choose(2))
    {
        G.usedRead = 1;
        faultInCall = 1;
        Trace("read", block, page, "no answer, once");
        return false;
    }
    memset(spareOut, 0xff, SPARE);
    if (block == optMarked)
    {
        memset(dataOut, 0xff, PAGE_SIZE);
        spareOut[0] = 0;
        *eccOut = SSF_NAND_ECC_OK;
        Trace("read", block, page, "marked");
        return true;
    }
    *eccOut = ((block + page) & 1) ? SSF_NAND_ECC_CORRECTED : SSF_NAND_ECC_OK;
    switch (pg->st)
    {
    case PG_ERASED: case PG_TRIED: case PG_TRIED_NOW: case PG_FIRM:
        if (pg->st == PG_FIRM) memcpy(dataOut, pg->data, PAGE_SIZE);
        else memset(dataOut, 0xff, PAGE_SIZE);
        if ((optFaults & F_ONCE) && (G.usedOnce == 0) && Choose(2))
        {
            G.usedOnce = 1;
            faultInCall = 1;
            G.orc.sessFalse = 1;
            memset(G.orc.loose, 1, sizeof(G.orc.loose));
            *eccOut = SSF_NAND_ECC_UNCORRECTABLE;
            Trace("read", block, page, "does not correct, once");
            return true;
        }
        Trace("read", block, page, (pg->st == PG_FIRM) ? "good" : "blank");
        break;
    case PG_BAD:
        for (c = 0; c < PAGE_SIZE; c++) dataOut[c] = (uint8_t)(pg->data[c] ^ 0x5au);
        *eccOut = SSF_NAND_ECC_UNCORRECTABLE;
        Trace("read", block, page, "bad");
        break;
    case PG_OVER:
        c = Choose(2);
        memcpy(dataOut, pg->data, PAGE_SIZE);
        if (c == 1) *eccOut = SSF_NAND_ECC_UNCORRECTABLE;
        Trace("read", block, page, (c == 0) ? "over: good" : "over: bad");
        break;
    default: /* PG_WEAK: any reading, at each read */
        c = Choose(4);
        memcpy(dataOut, pg->data, PAGE_SIZE);
        if ((c == 1) || (c == 2)) memset(dataOut, 0xff, PAGE_SIZE);
        if (c == 2) *eccOut = SSF_NAND_ECC_UNCORRECTABLE;
        /* Part of it programmed, and no ECC error: a run of other bytes, or another sector */
        if ((c == 3) && (pg->data[5] == 0xa5u)) memset(&dataOut[32], 0xee, PAYLOAD);
        if ((c == 3) && (pg->data[5] != 0xa5u)) dataOut[6] |= 1u;
        Trace("read", block, page, (c == 0) ? "weak: good" : (c == 1) ? "weak: blank" :
                                   (c == 2) ? "weak: bad" : "weak: part");
        break;
    }
    return true;
}

static void Cut(void)
{
    if (optTrace) printf("        power cut\n");
    longjmp(jb, HOW_CUT);
}

bool DevProgram(uint16_t block, uint16_t page, const uint8_t *data)
{
    Page *pg = &G.dev.pg[block][page];
    bool isOver;
    int c;

    CountOp();
    writes++;
    if ((block >= BLOCKS) || (page >= PAGES)) Violate(V_TRAP, "program outside the device");
    if (block == optMarked) Violate(V_MARKED, "");
    MayStartOutage();
    if (outageNow && (outageFails == 1))
    {
        Trace("program", block, page, "no answer");
        return false;
    }
    /* A sector programmed after an erase of it was cut in a weak start page: the limit */
    if (G.dev.dirty[block] && ((data[6] >= SECTORS) || (G.orc.weakErase[data[6]] == 0)))
    {
        Violate(V_DIRTY, "");
    }
    /* Over a page that a cut or a failed program left, and that can read blank: the limit */
    isOver = (pg->st == PG_WEAK) || (pg->st == PG_TRIED);
    if ((pg->st != PG_ERASED) && (isOver == false)) Violate(V_TWICE, "");
    if ((isOver == false) && (page <= G.dev.hi[block])) Violate(V_ORDER, "");
    for (c = page + 1; isOver && (c < PAGES); c++)
    {
        if ((G.dev.pg[block][c].st != PG_ERASED) && (G.dev.pg[block][c].st != PG_WEAK) &&
            (G.dev.pg[block][c].st != PG_TRIED)) Violate(V_ORDER, "");
    }
    if (isOver) overWeak = 1;
    if ((block == optDead) && (optDeadKind == 2))
    {
        pg->st = PG_TRIED_NOW;
        G.dev.hi[block] = (int8_t)page;
        Trace("program", block, page, "fails, dead block");
        return false;
    }
    if ((optFaults & F_CUT) && Choose(2))
    {
        /* Nothing; or a page that reads any way at each read; or, without those, one way */
        if (isOver) c = PG_WEAK;
        else if (optFaults & F_WEAK) c = Choose(2) ? PG_WEAK : PG_ERASED;
        else { c = Choose(3); c = (c == 0) ? PG_ERASED : (c == 1) ? PG_FIRM : PG_BAD; }
        if (c != PG_ERASED)
        {
            pg->st = (uint8_t)c;
            memcpy(pg->data, data, PAGE_SIZE);
            if (page > G.dev.hi[block]) G.dev.hi[block] = (int8_t)page;
            if ((c == PG_WEAK) && (page == 1)) weakStartCut = 1;
        }
        Trace("program", block, page, (c == PG_ERASED) ? "cut: nothing" : (c == PG_FIRM) ?
              "cut: good" : (c == PG_BAD) ? "cut: bad" : "cut: weak");
        Cut();
    }
    if (page > G.dev.hi[block]) G.dev.hi[block] = (int8_t)page;
    memcpy(pg->data, data, PAGE_SIZE);
    if ((optFaults & F_FAIL) && (G.usedFail == 0) && ((c = Choose(4)) != 0))
    {
        G.usedFail = 1;
        faultInCall = 1;
        pg->st = (c == 1) ? PG_TRIED_NOW : (c == 2) ? PG_BAD : isOver ? PG_OVER : PG_FIRM;
        Trace("program", block, page, (c == 1) ? "fails: nothing" : (c == 2) ? "fails: bad" :
                                      "fails: good");
        return false;
    }
    pg->st = isOver ? PG_OVER : PG_FIRM;
    Trace("program", block, page, "done");
    return (outageNow == 0) || (outageFails != 3);
}

static void EraseAll(int block)
{
    int p;
    for (p = 0; p < PAGES; p++) G.dev.pg[block][p].st = PG_ERASED;
}

bool DevErase(uint16_t block)
{
    int c, k, p;

    CountOp();
    writes++;
    if (block >= BLOCKS) Violate(V_TRAP, "erase outside the device");
    if (block == optMarked) Violate(V_MARKED, "");
    MayStartOutage();
    if (outageNow && (outageFails == 1)) { Trace("erase", block, 0, "no answer"); return false; }
    if ((block == optDead) && (optDeadKind == 1))
    {
        G.dev.dirty[block] = 1;
        Trace("erase", block, 0, "fails, dead block");
        return false;
    }
    if ((optFaults & F_CUT) && Choose(2))
    {
        /* Pages below k are erased; page k is as before, bad or weak; the rest is as before */
        k = Choose(PAGES + 1);
        for (p = 0; p < k; p++) G.dev.pg[block][p].st = PG_ERASED;
        if ((k < PAGES) && ((G.dev.pg[block][k].st == PG_FIRM) ||
                            (G.dev.pg[block][k].st == PG_WEAK) ||
                            (G.dev.pg[block][k].st == PG_OVER)))
        {
            c = Choose((optFaults & F_WEAK) ? 3 : 2);
            if (c == 1) G.dev.pg[block][k].st = PG_BAD;
            if (c == 2) G.dev.pg[block][k].st = PG_WEAK;
        }
        G.dev.dirty[block] = 1;
        if (optTrace) printf("        erase b%d: cut, %d pages erased\n", block, k);
        Cut();
    }
    if ((optFaults & F_FAIL) && (G.usedFail == 0) && ((c = Choose(4)) != 0))
    {
        G.usedFail = 1;
        faultInCall = 1;
        if (c == 2) G.dev.pg[block][0].st = PG_ERASED;
        if (c == 3) EraseAll(block);
        G.dev.dirty[block] = 1;
        Trace("erase", block, 0, (c == 1) ? "fails: nothing" : (c == 2) ? "fails: part" :
                                 "fails: all");
        return false;
    }
    EraseAll(block);
    G.dev.dirty[block] = (outageNow && (outageFails == 3));
    G.dev.hi[block] = -1;
    Trace("erase", block, 0, "done");
    return (outageNow == 0) || (outageFails != 3);
}

/* ---------------------------------------------------------------------------------------------- */
/* Actions                                                                                        */
/* ---------------------------------------------------------------------------------------------- */
enum { ACT_MOUNT, ACT_READ, ACT_REBOOT, ACT_DECAY, ACT_ERASE0, ACT_ERASE1, ACT_PROGRAM };
#define ACT_COUNT (ACT_PROGRAM + (SECTORS * SLOTS))

static const char *ActName(int a)
{
    static char text[40];
    static const char *names[] = { "mount", "read all", "reboot", "decay", "erase s0", "erase s1" };
    if (a < ACT_PROGRAM) return names[a];
    snprintf(text, sizeof(text), "program s%d slot %d", (a - ACT_PROGRAM) / SLOTS,
             (a - ACT_PROGRAM) % SLOTS);
    return text;
}

static int ActCost(int a) { return (a >= ACT_ERASE0) ? 1 : 0; }

/* The value a program of the slot writes: the lowest that none of its bytes may read now */
static int NewValue(int s, int k)
{
    uint8_t all = 0;
    int i, v;
    for (i = 0; i < RUN; i++) all |= G.orc.allow[s][(k * RUN) + i];
    for (v = 1; v < 8; v++) if ((all & (1u << v)) == 0) return v;
    return 0;
}

static bool Applicable(int a)
{
    if (a == ACT_MOUNT) return G.mounted == 0;
    if (G.mounted == 0) return false;
    if (a == ACT_DECAY) return (optFaults & F_DECAY) && (G.usedDecay == 0);
    if (a >= ACT_PROGRAM)
    {
        int s = (a - ACT_PROGRAM) / SLOTS, k = (a - ACT_PROGRAM) % SLOTS;
        return (G.orc.prog[s][k] == 0) && (NewValue(s, k) != 0);
    }
    return true;
}

static void Reboot(void)
{
    int b, p;
    for (b = 0; b < BLOCKS; b++) for (p = 0; p < PAGES; p++)
    {
        if (G.dev.pg[b][p].st == PG_TRIED_NOW) G.dev.pg[b][p].st = PG_TRIED;
    }
    G.mounted = 0;
    memset(&G.nand, 0, sizeof(G.nand));
    memset(G.orc.sess, 0, sizeof(G.orc.sess));
    memset(G.orc.stuck, 0, sizeof(G.orc.stuck));
    G.orc.sessFalse = 0;
}

/* A program of the slot that was cut or returned false: its bytes, and the blank ones */
static void ProgramFailed(int s, int k, int v)
{
    int i, j;
    for (i = 0; i < RUN; i++)
    {
        G.orc.allow[s][(k * RUN) + i] |= (uint8_t)(1u << v);
        G.orc.mayFalse[s][(k * RUN) + i] = 1;
    }
    for (j = 0; j < SLOTS; j++)
    {
        if (G.orc.prog[s][j]) continue;
        for (i = 0; i < RUN; i++) G.orc.mayFalse[s][(j * RUN) + i] = 1;
    }
    if (weakStartCut) G.orc.weakErase[s] = 1;
}

static void EraseFailed(int s)
{
    int i;
    for (i = 0; i < SECTOR_SIZE; i++)
    {
        G.orc.allow[s][i] |= 1u;
        G.orc.mayFalse[s][i] = 1;
    }
    memset(G.orc.prog[s], 0, SLOTS);
    if (G.orc.used[s] < 2) G.orc.used[s] = 2;
    if (weakStartCut) G.orc.weakErase[s] = 1;
}

static void Decay(void)
{
    int b, p, n = 0, c, i, s;
    uint32_t off;
    uint16_t len;
    Page *pg = NULL;

    for (b = 0; b < BLOCKS; b++) for (p = 0; p < PAGES; p++) n += (G.dev.pg[b][p].st == PG_FIRM);
    G.usedDecay = 1;
    if (n == 0) return;
    c = Choose(n);
    for (b = 0; (b < BLOCKS) && (pg == NULL); b++) for (p = 0; p < PAGES; p++)
    {
        if ((G.dev.pg[b][p].st == PG_FIRM) && (c-- == 0)) { pg = &G.dev.pg[b][p]; break; }
    }
    pg->st = PG_BAD;
    if (optTrace) printf("        decay of b%d p%d\n", b - 1, p);
    /* A data page: its bytes and the blank bytes of its sector may read false (NA05) */
    if (pg->data[5] != 0xa5u) return;
    s = pg->data[6];
    off = pg->data[16];
    len = pg->data[20];
    for (i = 0; i < SECTOR_SIZE; i++)
    {
        if (((i >= (int)off) && (i < (int)(off + len))) || (G.orc.prog[s][i / RUN] == 0))
        {
            G.orc.mayFalse[s][i] = 1;
        }
    }
}

static void Run(int a)
{
    static const SSFNANDGeometry_t geo = { BLOCKS, PAGES, PAGE_SIZE, SPARE, 0 };
    static const SSFNANDPartConfig_t parts[1] = { { SECTORS, SECTOR_SIZE } };
    volatile int s = 0, k = 0, v = 0, need = 0, mustOK = 0;
    volatile bool isOK = false;
    uint8_t buf[RUN];
    int how, i;
    char text[80];

    ops = 0; writes = 0; faultInCall = 0; outageNow = 0; weakStartCut = 0; overWeak = 0;
    vio = V_NONE;
    posChoice = 0;
    if (optTrace) printf("    %s\n", ActName(a));
    if (a == ACT_REBOOT) { Reboot(); return; }
    if (a >= ACT_PROGRAM)
    {
        s = (a - ACT_PROGRAM) / SLOTS;
        k = (a - ACT_PROGRAM) % SLOTS;
        v = NewValue(s, k);
        need = (RUN + PAYLOAD - 1) / PAYLOAD;
        mustOK = (G.orc.stuck[s] == 0) && (G.orc.loose[s] == 0) && ((G.orc.used[s] + need) <= PAGES);
    }
    if ((a == ACT_ERASE0) || (a == ACT_ERASE1)) s = a - ACT_ERASE0;
    how = setjmp(jb);
    if (how == HOW_DONE)
    {
        if (a == ACT_DECAY) Decay();
        else if (a == ACT_MOUNT)
        {
            isOK = SSFNANDMount(&G.nand, NULL, &geo, parts, 1);
            if (writes) Violate(V_WROTE, "mount");
            if ((isOK == false) && (faultInCall == 0)) Violate(V_MOUNT, "");
            if (isOK) G.mounted = 1;
            else memset(&G.nand, 0, sizeof(G.nand));
            if (optTrace) printf("        mount: %s\n", isOK ? "true" : "false");
        }
        else if (a == ACT_READ)
        {
            for (s = 0; s < SECTORS; s++) for (k = 0; k < SLOTS; k++)
            {
                faultInCall = 0;
                outageNow = 0;
                isOK = SSFNANDRead(SSFNANDGetPart(&G.nand, 0), (uint32_t)((s * SECTOR_SIZE) +
                                   (k * RUN)), buf, RUN);
                if (optTrace) printf("        read s%d slot %d: %s %02x\n", s, k,
                                     isOK ? "true" : "false", isOK ? buf[0] : 0);
                if (writes) Violate(V_WROTE, "read");
                snprintf(text, sizeof(text), "s%d slot %d", s, k);
                for (i = 0; i < RUN; i++)
                {
                    int at = (k * RUN) + i;
                    if (isOK)
                    {
                        int bit = (buf[i] == 0xffu) ? 0 :
                                  ((buf[i] >= 1) && (buf[i] < 8)) ? buf[i] : 8;
                        if ((bit == 8) || ((G.orc.allow[s][at] & (1u << bit)) == 0))
                        {
                            snprintf(text, sizeof(text),
                                     "s%d slot %d byte %d reads %02x, allowed %02x", s, k, i,
                                     buf[i], G.orc.allow[s][at]);
                            Violate(V_WRONG, text);
                        }
                    }
                    else if (G.orc.mayFalse[s][at] || G.orc.sessFalse || faultInCall) break;
                }
                if ((isOK == false) && (i == RUN)) Violate(V_FALSE, text);
            }
        }
        else if (a >= ACT_PROGRAM)
        {
            memset(buf, v, RUN);
            isOK = SSFNANDProgram(SSFNANDGetPart(&G.nand, 0), (uint32_t)((s * SECTOR_SIZE) +
                                  (k * RUN)), buf, RUN);
            if (optTrace) printf("        program: %s\n", isOK ? "true" : "false");
            if (isOK)
            {
                for (i = 0; i < RUN; i++)
                {
                    /* After an erase cut in its start page, weak, a program is not durable */
                    if (G.orc.weakErase[s] || overWeak)
                    { G.orc.allow[s][(k * RUN) + i] |= (uint8_t)(1u << v); }
                    else
                    {
                        G.orc.allow[s][(k * RUN) + i] = (uint8_t)(1u << v);
                        G.orc.mayFalse[s][(k * RUN) + i] = 0;
                    }
                }
                G.orc.prog[s][k] = 1;
                /* Over a weak page: its bytes are the new ones or do not read, as the blank ones */
                if (overWeak) ProgramFailed(s, k, v);
            }
            else
            {
                snprintf(text, sizeof(text), "s%d slot %d, %d pages used at most", s, k,
                         G.orc.used[s]);
                if (mustOK && (faultInCall == 0)) Violate(V_REFUSED, text);
                ProgramFailed(s, k, v);
                G.orc.stuck[s] = 1;
            }
            G.orc.used[s] = (uint8_t)(((G.orc.used[s] + need) > PAGES) ? PAGES :
                                      (G.orc.used[s] + need));
            G.orc.sess[s] = 1;
        }
        else
        {
            isOK = SSFNANDErase(SSFNANDGetPart(&G.nand, 0), (uint32_t)(s * SECTOR_SIZE));
            if (optTrace) printf("        erase: %s\n", isOK ? "true" : "false");
            if (isOK)
            {
                memset(G.orc.allow[s], 1, SECTOR_SIZE);
                memset(G.orc.mayFalse[s], 0, SECTOR_SIZE);
                memset(G.orc.prog[s], 0, SLOTS);
                G.orc.used[s] = 2;
                G.orc.sess[s] = 1;
                G.orc.stuck[s] = 0;
                G.orc.loose[s] = 0;
                G.orc.weakErase[s] = 0;
            }
            else
            {
                if (outageNow == 0) Violate(V_ERASE, "");
                EraseFailed(s);
                G.orc.stuck[s] = 1;
            }
        }
    }
    else if (how == HOW_CUT)
    {
        if (a >= ACT_PROGRAM)
        {
            ProgramFailed(s, k, v);
            G.orc.used[s] = (uint8_t)(((G.orc.used[s] + need) > PAGES) ? PAGES :
                                      (G.orc.used[s] + need));
        }
        else if ((a == ACT_ERASE0) || (a == ACT_ERASE1)) EraseFailed(s);
        else { vio = V_WROTE; snprintf(vioText, sizeof(vioText), "a cut outside a write"); }
        Reboot();
    }
    else if (how == HOW_TRAP)
    {
        vio = V_TRAP;
        snprintf(vioText, sizeof(vioText), "SSF_REQUIRE at line %d of the layer", trapLine);
    }
}

/* ---------------------------------------------------------------------------------------------- */
/* Seen states                                                                                    */
/* ---------------------------------------------------------------------------------------------- */
/* Two tables: one of this process alone for the levels above the split, so that every process   */
/* counts the same subtrees there; one shared by all for the levels below. An entry of the shared */
/* one is claimed by its first word; a reader that meets it half written takes it for another     */
/* state and may run a state twice, never too few.                                                */
typedef struct { uint64_t a; uint32_t b; int8_t depth; } Seen_t;
static Seen_t *table, *own;
static uint64_t tableSize, ownSize = 1u << 20, statesRun, actionsRun;

static uint64_t Mix(uint64_t h, const void *data, size_t len, uint64_t mul)
{
    const uint8_t *p = (const uint8_t *)data;
    while (len--) { h = (h ^ *p++) * mul; h ^= h >> 29; }
    return h;
}

static uint8_t canon[8192];
static size_t canonLen;
static void Put(const void *data, size_t len)
{
    if ((canonLen + len) > sizeof(canon)) { fprintf(stderr, "canon too small\n"); exit(3); }
    memcpy(&canon[canonLen], data, len);
    canonLen += len;
}

static uint64_t PageSeq(const Page *pg)
{
    uint64_t q = 0;
    int i;
    for (i = 0; i < 8; i++) q |= ((uint64_t)pg->data[8 + i]) << (8 * i);
    return q;
}

/* What can matter from here on: sequences count from the lowest one there is */
static void Canon(void)
{
    uint64_t low = UINT64_MAX, q;
    uint8_t page[PAGE_SIZE], ageRank;
    int b, p, i, j;

    canonLen = 0;
    for (b = 0; b < BLOCKS; b++) for (p = 0; p < PAGES; p++)
    {
        const Page *pg = &G.dev.pg[b][p];
        if (((pg->st == PG_FIRM) || (pg->st == PG_WEAK) || (pg->st == PG_OVER)) &&
            (pg->data[5] == 0x5au) &&
            (PageSeq(pg) < low)) low = PageSeq(pg);
    }
    if (G.mounted && (G.nand.sequence < low)) low = G.nand.sequence;
    if (low == UINT64_MAX) low = 0;
    for (b = 0; b < BLOCKS; b++) for (p = 0; p < PAGES; p++)
    {
        const Page *pg = &G.dev.pg[b][p];
        Put(&pg->st, 1);
        if ((pg->st != PG_FIRM) && (pg->st != PG_WEAK) && (pg->st != PG_OVER)) continue;
        memcpy(page, pg->data, PAGE_SIZE);
        if (page[5] == 0x5au)
        {
            q = PageSeq(pg) - low;
            for (i = 0; i < 8; i++) page[8 + i] = (uint8_t)(q >> (8 * i));
        }
        memset(&page[28], 0, 4);
        Put(page, PAGE_SIZE);
    }
    Put(G.dev.dirty, sizeof(G.dev.dirty));
    Put(G.dev.hi, sizeof(G.dev.hi));
    Put(&G.orc, sizeof(G.orc));
    Put(&G.mounted, 1);
    Put(&G.usedFail, 1); Put(&G.usedRead, 1); Put(&G.usedOutage, 1); Put(&G.usedDecay, 1);
    Put(&G.usedOnce, 1);
    if (G.mounted == 0) return;
    Put(G.nand.block, sizeof(G.nand.block));
    Put(G.nand.next, sizeof(G.nand.next));
    Put(G.nand.blockState, sizeof(G.nand.blockState));
    Put(&G.nand.lastBlock, sizeof(G.nand.lastBlock));
    q = G.nand.sequence - low;
    Put(&q, sizeof(q));
    for (i = 0; i < LOADED; i++)
    {
        const SSFNANDLoaded_t *slot = &G.nand.loaded[i];
        Put(&slot->sector, sizeof(slot->sector));
        if (slot->sector == SSF_NAND_NONE) continue;
        ageRank = 0;
        for (j = 0; j < LOADED; j++)
        {
            if ((G.nand.loaded[j].sector != SSF_NAND_NONE) &&
                (G.nand.loaded[j].age < slot->age)) ageRank++;
        }
        Put(&ageRank, 1);
        Put(&slot->hasBad, 1);
        for (p = 0; p < PAGES; p++)
        {
            Put(&slot->len[p], sizeof(slot->len[p]));
            if (slot->len[p] != 0) Put(&slot->offset[p], sizeof(slot->offset[p]));
        }
    }
}

/* Has this state been run with at least depth writes left? If not, it is noted as run now. */
static bool Seen(int depth, bool isShared)
{
    Seen_t *t = isShared ? table : own;
    uint64_t size = isShared ? tableSize : ownSize;
    uint64_t a, at, was, probes = 0;
    uint32_t b;

    Canon();
    a = Mix(0x9e3779b97f4a7c15ull, canon, canonLen, 0x100000001b3ull) | 1u;
    b = (uint32_t)(Mix(0xc2b2ae3d27d4eb4full, canon, canonLen, 0x9e3779b97f4a7c15ull | 1u) >> 17);
    b |= 1u;
    for (at = (a >> 1) & (size - 1); ; at = (at + 1) & (size - 1))
    {
        was = __atomic_load_n(&t[at].a, __ATOMIC_ACQUIRE);
        if (was == 0)
        {
            if (__atomic_compare_exchange_n(&t[at].a, &was, a, false, __ATOMIC_ACQ_REL,
                                            __ATOMIC_ACQUIRE))
            {
                t[at].depth = (int8_t)depth;
                __atomic_store_n(&t[at].b, b, __ATOMIC_RELEASE);
                return false;
            }
        }
        if ((was == a) && (__atomic_load_n(&t[at].b, __ATOMIC_ACQUIRE) == b))
        {
            if (t[at].depth >= depth) return true;
            t[at].depth = (int8_t)depth;
            return false;
        }
        if (++probes > (size / 2))
        {
            printf("NOT COMPLETE: the table of states is full (-t %d)\n", optTableBits);
            exit(1);
        }
    }
}

/* ---------------------------------------------------------------------------------------------- */
/* Search                                                                                         */
/* ---------------------------------------------------------------------------------------------- */
static int pathAct[MAX_LEVELS];
static State root;

static void Report(void)
{
    int l, i, saved = level;

    printf("FOUND: %s %s\n", vioName[vio], vioText);
    printf("history:");
    for (l = 0; l <= saved; l++)
    {
        printf(" %d", pathAct[l]);
        for (i = 0; i < nChoice[l]; i++) printf("%c%d", (i == 0) ? ':' : ',', choice[l][i]);
    }
    printf("\n");
    /* Once more, and step by step */
    optTrace = 1;
    G = root;
    for (l = 0; l <= saved; l++) { level = l; Run(pathAct[l]); }
    printf("FOUND: %s %s\n", vioName[vio], vioText);
    exit(1);
}

static void Search(int depth)
{
    State *saved = (State *)malloc(sizeof(State));
    int a, left;

    if (saved == NULL) exit(3);
    *saved = G;
    statesRun++;
    for (a = 0; a < ACT_COUNT; a++)
    {
        G = *saved;
        if (Applicable(a) == false) continue;
        left = depth - ActCost(a);
        if (left < 0) continue;
        nChoice[level] = 0;
        pathAct[level] = a;
        do
        {
            G = *saved;
            Run(a);
            actionsRun++;
            if (vio != V_NONE) Report();
            if (Seen(left, level > optSplit) == false)
            {
                /* At the level of the split: has another process begun this subtree? */
                if (level == optSplit)
                {
                    if (subtrees >= MAX_SUBTREES)
                    {
                        fprintf(stderr, "too many subtrees\n");
                        exit(3);
                    }
                    if (__atomic_exchange_n(&taken[subtrees++], 1, __ATOMIC_ACQ_REL)) continue;
                }
                if (level + 1 >= MAX_LEVELS) { fprintf(stderr, "too deep\n"); exit(3); }
                level++;
                Search(left);
                level--;
            }
        } while (NextChoice());
    }
    G = *saved;
    free(saved);
}

/* Random histories, each from a blank device: longer than a search reaches, on a larger device */
static int Walk(void)
{
    int h, i, a, r;

    for (h = 0; h < optHistories; h++)
    {
        walkRng = ((unsigned)(optWalk + h) * 2654435761u) + 1u;
        G = root;
        for (i = 0; i < optSteps; i++)
        {
            r = (int)(WalkRand() % 100u);
            if (G.mounted == 0) a = ACT_MOUNT;
            else if (r < 25) a = ACT_READ;
            else if (r < 33) a = ACT_REBOOT;
            else if (r < 36) a = ACT_DECAY;
            else if (r < 46) a = ACT_ERASE0 + (int)(WalkRand() % SECTORS);
            else a = ACT_PROGRAM + (int)(WalkRand() % (SECTORS * SLOTS));
            if (Applicable(a) == false) continue;
            level = 0;
            nChoice[0] = 0;
            Run(a);
            actionsRun++;
            if (vio != V_NONE)
            {
                printf("FOUND: %s %s\n", vioName[vio], vioText);
                printf("walk %d, step %d; step by step: -w %d -n 1 -o %d -v, with the other "
                       "options as they were\n", optWalk + h, i, optWalk + h, i + 1);
                return 1;
            }
        }
    }
    printf("WALKED: %d histories of %d steps from %d, faults %d, %d blocks of %d pages, payload "
           "%d, %d slots of %d, marked %d, dead %d/%d; %llu actions\n", optHistories, optSteps,
           optWalk, optFaults, BLOCKS, PAGES, PAYLOAD, SLOTS, RUN, optMarked, optDead, optDeadKind,
           (unsigned long long)actionsRun);
    return 0;
}

int main(int argc, char **argv)
{
    int i, b;

    for (i = 1; i < argc; i++)
    {
        if ((strcmp(argv[i], "-d") == 0) && (i + 1 < argc)) optDepth = atoi(argv[++i]);
        else if ((strcmp(argv[i], "-m") == 0) && (i + 1 < argc)) optFaults = atoi(argv[++i]);
        else if ((strcmp(argv[i], "-f") == 0) && (i + 1 < argc)) optMarked = atoi(argv[++i]);
        else if ((strcmp(argv[i], "-x") == 0) && (i + 1 < argc)) optDead = atoi(argv[++i]);
        else if ((strcmp(argv[i], "-k") == 0) && (i + 1 < argc)) optDeadKind = atoi(argv[++i]);
        else if ((strcmp(argv[i], "-t") == 0) && (i + 1 < argc)) optTableBits = atoi(argv[++i]);
        else if ((strcmp(argv[i], "-j") == 0) && (i + 1 < argc)) optParts = atoi(argv[++i]);
        else if ((strcmp(argv[i], "-s") == 0) && (i + 1 < argc)) optSplit = atoi(argv[++i]);
        else if ((strcmp(argv[i], "-w") == 0) && (i + 1 < argc)) optWalk = atoi(argv[++i]);
        else if ((strcmp(argv[i], "-n") == 0) && (i + 1 < argc)) optHistories = atoi(argv[++i]);
        else if ((strcmp(argv[i], "-o") == 0) && (i + 1 < argc)) optSteps = atoi(argv[++i]);
        else if (strcmp(argv[i], "-v") == 0) optTrace = 1;
        else { fprintf(stderr, "usage: %s [-d writes] [-m faults] [-f marked] [-x dead] [-k 1|2] "
                       "[-t bits] [-j processes] [-w seed [-n histories] [-o steps]] [-v]\n",
                       argv[0]); return 2; }
    }
    tableSize = 1ull << optTableBits;
    table = (Seen_t *)mmap(NULL, tableSize * sizeof(Seen_t), PROT_READ | PROT_WRITE,
                           MAP_SHARED | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0);
    taken = (uint8_t *)mmap(NULL, MAX_SUBTREES, PROT_READ | PROT_WRITE,
                            MAP_SHARED | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0);
    totals = (uint64_t *)mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    own = (Seen_t *)calloc(ownSize, sizeof(Seen_t));
    if ((table == MAP_FAILED) || (taken == MAP_FAILED) || (totals == MAP_FAILED) || (own == NULL))
    {
        fprintf(stderr, "no memory\n");
        return 3;
    }
    memset(&G, 0, sizeof(G));
    for (b = 0; b < BLOCKS; b++) G.dev.hi[b] = -1;
    memset(G.orc.allow, 1, sizeof(G.orc.allow));
    memset(G.orc.used, 2, sizeof(G.orc.used));
    root = G;
    if (optWalk >= 0) return Walk();
    fflush(stdout);
    for (i = 0; i < optParts; i++)
    {
        pid_t pid = fork();
        if (pid < 0) { fprintf(stderr, "no fork\n"); return 3; }
        if (pid == 0)
        {
            Seen(optDepth, false);
            Search(optDepth);
            __atomic_add_fetch(&totals[0], statesRun, __ATOMIC_ACQ_REL);
            __atomic_add_fetch(&totals[1], actionsRun, __ATOMIC_ACQ_REL);
            fflush(stdout);
            _exit(0);
        }
    }
    b = 0;
    for (i = 0; i < optParts; i++)
    {
        int status = 0;
        if ((wait(&status) < 0) || (WIFEXITED(status) == 0) || (WEXITSTATUS(status) != 0)) b = 1;
    }
    if (b) { printf("NOT CLEAN: a process found something or stopped\n"); return 1; }
    printf("COMPLETE: %d writes, faults %d, %d blocks of %d pages, payload %d, %d slots of %d, "
           "marked %d, dead %d/%d; %llu states, %llu actions\n", optDepth, optFaults, BLOCKS, PAGES,
           PAYLOAD, SLOTS, RUN, optMarked, optDead, optDeadKind, (unsigned long long)totals[0],
           (unsigned long long)totals[1]);
    return 0;
}
