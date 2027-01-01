/* nandfuzz: random histories of an unmodified ssfnand.c at full geometry, on a NAND model of its  */
/* own, against what wip/ssfnand_standard.txt lets each byte read (NT08). run.sh builds it.        */
/*                                                                                                */
/* Two partitions; programs of any length, across sectors too; one class of fault in a history    */
/* (-m): 0 none, 1 power cuts, 2 a program or erase that reports failure, 4 port outages, 8 a     */
/* read that does not correct, once, 16 a page that decays. Two blocks have a factory mark, and   */
/* in half of the histories one block stops working at some time. As an upper volume does, the    */
/* history erases a sector that a fault touched before it programs it again, and a new fault      */
/* other than a cut waits for that.                                                               */
/*                                                                                                */
/* Of the layer this file knows the header of a page and the field SSFNAND_t.block.               */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdbool.h>

#ifndef PAGE
#define PAGE 2048
#endif
#ifndef PAGES
#define PAGES 64
#endif
#define BLOCKS 48
#define SPARE 64
#define BBM 5
#define PAYLOAD (PAGE - 32)
#define S0 6
#define S1 5
#define SECTORS (S0 + S1)
#if PAGE >= 2048
#define SIZE0 65536u
#define SIZE1 4096u
#else
#define SIZE0 8192u
#define SIZE1 1024u
#endif
#define BYTES ((S0 * SIZE0) + (S1 * SIZE1))
#if (SSF_NAND_MAX_BLOCKS != BLOCKS) || (SSF_NAND_MAX_PAGES_PER_BLOCK != PAGES) || \
    (SSF_NAND_MAX_PAGE_SIZE != PAGE) || (SSF_NAND_MAX_SPARE_SIZE != SPARE) || \
    (SSF_NAND_MAX_SECTORS < SECTORS) || (SSF_NAND_MAX_PARTS < 2)
#error Build with the limits of the layer at the sizes of this device: see run.sh.
#endif

enum { M_CUT = 1, M_FAIL = 2, M_OUTAGE = 4, M_ONCE = 8, M_DECAY = 16 };
enum { ST_ERASED, ST_GOOD, ST_BAD, ST_WEAK, ST_WEAK_BLANK };

/* The device */
static uint8_t flash[BLOCKS][PAGES][PAGE];
static uint8_t state[BLOCKS][PAGES];
static uint8_t isDirty[BLOCKS];        /* Its last erase was cut or failed */
static uint8_t isMarked[BLOCKS];
static int deadBlock, deadKind;        /* -1: none. 1: erases fail; 2: programs fail */
static unsigned long reads, writes;

/* Faults armed for the call that runs now */
static int cutAt, failAt, onceAt;      /* Port write or read of the call to strike; -1: none */
static int outageAt;                   /* Port op of the call from which nothing answers; -1: none */
static int callOps, callWrites, callReads;
static bool isFaulted;                 /* A write of this call was cut, failed or not answered */
static bool isLoose;                   /* A read did not correct: reads may fail until a mount */
static jmp_buf cutJmp;

/* What each byte may read */
static uint8_t now[BYTES], other[BYTES];
static uint8_t hasOther[BYTES], mayFF[BYTES], mayFail[BYTES], isWritten[BYTES];
static int used[SECTORS];              /* Pages of the sector's block in use; 0: no block yet */
static uint8_t isTouched[SECTORS];     /* A fault touched it: erase before a program */
static uint8_t buf[200000];
static uint8_t back[200000];

static SSFNAND_t nand;
static const SSFNANDGeometry_t geo = { BLOCKS, PAGES, PAGE, SPARE, BBM };
static const SSFNANDPartConfig_t parts[2] = { { S0, SIZE0 }, { S1, SIZE1 } };
static int optMode, optTrace;
static unsigned rng;
static long history, step;

static unsigned Rand(void)
{
    rng = (rng * 1103515245u) + 12345u;
    return rng >> 8;
}

__attribute__((noreturn)) static void Fail(const char *what)
{
    printf("FOUND: %s; history %ld, step %ld. Step by step: -m %d -S %ld -n 1 -o %ld -v\n", what,
           history, step, optMode, history, step + 1);
    exit(1);
}

void SSFPortAssert(const char *fileStr, unsigned int line)
{
    printf("trap at %s:%u\n", fileStr, line);
    Fail("TRAP (NA13)");
}

static void Garbage(int b, int p)
{
    int i;
    for (i = 0; i < PAGE; i++) flash[b][p][i] = (uint8_t)Rand();
    flash[b][p][0] &= 0x7fu;
}

/* ---------------------------------------------------------------------------------------------- */
/* The port                                                                                       */
/* ---------------------------------------------------------------------------------------------- */
bool DevRead(uint16_t b, uint16_t p, uint8_t *dataOut, uint8_t *spareOut, SSFNANDEcc_t *eccOut)
{
    int st = state[b][p];
    bool isGood;

    if ((b >= BLOCKS) || (p >= PAGES)) Fail("a read outside the device (NA13)");
    reads++;
    /* In an outage a call may fail for a read alone */
    if ((outageAt >= 0) && (callOps++ >= outageAt)) { isFaulted = true; return false; }
    memset(spareOut, 0xff, SPARE);
    *eccOut = ((Rand() % 5u) == 0) ? SSF_NAND_ECC_CORRECTED : SSF_NAND_ECC_OK;
    if (isMarked[b])
    {
        memset(dataOut, 0xff, PAGE);
        spareOut[BBM] = 0;
        return true;
    }
    isGood = (st == ST_GOOD) || (((st == ST_WEAK) || (st == ST_WEAK_BLANK)) && (Rand() % 2u));
    /* Is this the read that does not correct, once? */
    if ((onceAt >= 0) && (callReads++ == onceAt) && (st == ST_GOOD))
    {
        isGood = false;
        isLoose = true;
        onceAt = -1;
    }
    if (st == ST_ERASED) memset(dataOut, 0xff, PAGE);
    else if (isGood && (st == ST_WEAK_BLANK)) memset(dataOut, 0xff, PAGE);
    else if (isGood) memcpy(dataOut, flash[b][p], PAGE);
    else
    {
        memcpy(dataOut, flash[b][p], PAGE);
        dataOut[Rand() % PAGE] ^= (uint8_t)(1u << (Rand() % 8u));
        dataOut[0] &= 0x7fu;
        *eccOut = SSF_NAND_ECC_UNCORRECTABLE;
    }
    if (optTrace > 1) printf("        read b%d p%d: %d\n", b, p, (int)*eccOut);
    return true;
}

static void CheckProgram(int b, int p)
{
    int q;

    if ((b >= BLOCKS) || (p >= PAGES)) Fail("a program outside the device (NA13)");
    if (isMarked[b]) Fail("MARKED (NA09: a block with a factory mark programmed)");
    if (state[b][p] != ST_ERASED) Fail("TWICE (NA09: a page programmed twice)");
    for (q = p + 1; q < PAGES; q++)
    { if (state[b][q] != ST_ERASED) Fail("ORDER (NA09: a page programmed below a later one)"); }
    if (isDirty[b]) Fail("DIRTY (NA09: a program in a block whose erase was cut or failed)");
}

bool DevProgram(uint16_t b, uint16_t p, const uint8_t *data)
{
    unsigned r = Rand() % 6u;

    writes++;
    if ((outageAt >= 0) && (callOps++ >= outageAt)) { isFaulted = true; return false; }
    CheckProgram(b, p);
    if (optTrace) printf("        program b%d p%d\n", b, p);
    memcpy(flash[b][p], data, PAGE);
    /* A cut or a failure leaves nothing, all of it, or a page that reads bad; a cut also one that */
    /* reads now this now that, or one with a wrong bit                                            */
    if ((callWrites == cutAt) || (callWrites == failAt) || ((b == deadBlock) && (deadKind == 2)))
    {
        isFaulted = true;
        if ((callWrites != cutAt) && (r > 2u)) r = 2u;
        if (r == 1u) state[b][p] = ST_GOOD;
        else if (r == 2u) { state[b][p] = ST_BAD; Garbage(b, p); }
        else if (r == 3u) state[b][p] = ST_WEAK;
        else if (r == 4u) state[b][p] = ST_WEAK_BLANK;
        /* Or one that the ECC passes with a wrong bit: only the CRC tells */
        else if (r == 5u)
        {
            state[b][p] = ST_GOOD;
            flash[b][p][Rand() % PAGE] ^= (uint8_t)(1u << (Rand() % 8u));
        }
        if (optTrace)
        { printf("        ... %s, left as %u\n", (callWrites == cutAt) ? "cut" : "failed", r); }
        if (callWrites++ == cutAt) longjmp(cutJmp, 1);
        return false;
    }
    callWrites++;
    state[b][p] = ST_GOOD;
    return true;
}

bool DevErase(uint16_t b)
{
    unsigned r;
    int p;
    bool isCut = callWrites == cutAt;

    writes++;
    if ((outageAt >= 0) && (callOps++ >= outageAt)) { isFaulted = true; return false; }
    if (b >= BLOCKS) Fail("an erase outside the device (NA13)");
    if (isMarked[b]) Fail("MARKED (NA09: a block with a factory mark erased)");
    if (optTrace) printf("        erase b%d\n", b);
    if (isCut || (callWrites == failAt) || ((b == deadBlock) && (deadKind == 1)))
    {
        isFaulted = true;
        /* Each page as before, erased or bad */
        for (p = 0; p < PAGES; p++)
        {
            r = Rand() % 3u;
            if (r == 1u) state[b][p] = ST_ERASED;
            else if ((r == 2u) && (state[b][p] != ST_ERASED))
            {
                state[b][p] = ST_BAD;
                Garbage(b, p);
            }
        }
        isDirty[b] = 1;
        if (optTrace) printf("        ... %s\n", isCut ? "cut" : "failed");
        callWrites++;
        if (isCut) longjmp(cutJmp, 1);
        return false;
    }
    callWrites++;
    memset(state[b], ST_ERASED, PAGES);
    isDirty[b] = 0;
    return true;
}

/* ---------------------------------------------------------------------------------------------- */
/* What the bytes may read                                                                        */
/* ---------------------------------------------------------------------------------------------- */
static uint32_t SectorSize(int s) { return (s < S0) ? SIZE0 : SIZE1; }
static uint32_t SectorAt(int s)
{
    return (s < S0) ? ((uint32_t)s * SIZE0) : ((S0 * SIZE0) + ((uint32_t)(s - S0) * SIZE1));
}

/* A fault touched the sector: what it never programmed may not read, and it is erased next */
static void Touch(int s)
{
    uint32_t i, at = SectorAt(s);

    for (i = 0; i < SectorSize(s); i++) { if (isWritten[at + i] == 0) mayFail[at + i] = 1; }
    isTouched[s] = 1;
}

/* A program of len bytes at at, of sector s, that was cut or returned false */
static void ProgramFailed(int s, uint32_t at, const uint8_t *data, uint32_t len)
{
    memcpy(&other[at], data, len);
    memset(&hasOther[at], 1, len);
    memset(&mayFail[at], 1, len);
    Touch(s);
}

static void EraseFailed(int s)
{
    memset(&mayFF[SectorAt(s)], 1, SectorSize(s));
    memset(&mayFail[SectorAt(s)], 1, SectorSize(s));
    isTouched[s] = 1;
}

static void Erased(int s)
{
    uint32_t at = SectorAt(s), size = SectorSize(s);

    memset(&now[at], 0xff, size);
    memset(&hasOther[at], 0, size);
    memset(&mayFF[at], 0, size);
    memset(&mayFail[at], 0, size);
    memset(&isWritten[at], 0, size);
    used[s] = 2;
    isTouched[s] = 0;
}

static bool IsAnyTouched(void)
{
    int s;
    for (s = 0; s < SECTORS; s++) { if (isTouched[s]) return true; }
    return false;
}

/* One good page of a sector's block stops correcting: its bytes may not read */
static void Decay(void)
{
    int s = (int)(Rand() % SECTORS), p, tries;
    uint32_t off, len;
    uint16_t b = nand.block[s];
    const uint8_t *h;

    if (b == 0xffffu) return;
    for (tries = 0; tries < 8; tries++)
    {
        p = (int)(Rand() % PAGES);
        if (state[b][p] != ST_GOOD) continue;
        h = flash[b][p];
        state[b][p] = ST_BAD;
        if (optTrace) printf("    decay of b%d p%d, sector %d\n", b, p, s);
        if (p >= 2)
        {
            off = h[16] | ((uint32_t)h[17] << 8) | ((uint32_t)h[18] << 16) | ((uint32_t)h[19] << 24);
            len = h[20] | ((uint32_t)h[21] << 8);
            memset(&mayFail[SectorAt(s) + off], 1, len);
            Touch(s);
        }
        /* One start page of two: nothing shows; no second fault until the sector is erased */
        else isTouched[s] = 1;
        h = NULL;
        Garbage(b, p);
        return;
    }
}

/* ---------------------------------------------------------------------------------------------- */
/* The calls                                                                                      */
/* ---------------------------------------------------------------------------------------------- */
static void Mount(void)
{
    unsigned long before = writes;
    bool isOK = SSFNANDMount(&nand, NULL, &geo, parts, 2);

    if (writes != before) Fail("WROTE (NA07: a mount wrote)");
    if (isOK == false)
    {
        if (outageAt < 0) Fail("MOUNT (NA07: Mount returned false with reads answered)");
        outageAt = -1;
        if (SSFNANDMount(&nand, NULL, &geo, parts, 2) == false) Fail("MOUNT after an outage (NA08)");
    }
    isLoose = false;
}

static void Reboot(void)
{
    memset(&nand, 0, sizeof(nand));
    cutAt = failAt = onceAt = outageAt = -1;
    Mount();
}

/* Pages the program takes in each sector; returns false if one has none left */
static bool Fits(int part, uint32_t off, uint32_t len)
{
    uint32_t size = part ? SIZE1 : SIZE0, at, n;
    int s, have;

    for (at = off; at < (off + len); at += n)
    {
        s = (int)(at / size) + (part ? S0 : 0);
        n = size - (at % size);
        if (n > ((off + len) - at)) n = (off + len) - at;
        have = (used[s] == 0) ? 2 : used[s];
        if ((have + (int)((n + PAYLOAD - 1) / PAYLOAD)) > PAGES) return false;
    }
    return true;
}

/* Programs up to len bytes at off of a partition: those not programmed since their erase */
static void ProgramAt(int part, uint32_t off, uint32_t len)
{
    int s, first = part ? S0 : 0;
    uint32_t size = part ? SIZE1 : SIZE0, total = size * (uint32_t)(part ? S1 : S0);
    uint32_t base = part ? (S0 * SIZE0) : 0, j, at, n, fit;
    bool isOK, isFit;

    if (len > (total - off)) len = total - off;
    /* Bytes not programmed since their erase, in sectors no fault touched */
    for (j = 0; (j < len) && (isWritten[base + off + j] == 0) &&
         (isTouched[first + ((off + j) / size)] == 0); j++);
    len = j;
    if (len == 0) return;
    for (j = 0; j < len; j++) buf[j] = (uint8_t)Rand();
    isFit = Fits(part, off, len);
    if (optTrace)
    {
        printf("    program part %d, %u bytes at %u%s\n", part, len, off,
               isFit ? "" : ", too many");
    }
    if (setjmp(cutJmp) != 0) isOK = false;
    else isOK = SSFNANDProgram(SSFNANDGetPart(&nand, (uint8_t)part), off, buf, len);
    if (isOK && (isFit == false)) Fail("a program past the budget returned true (NL02)");
    if ((isOK == false) && isFit && (isFaulted == false))
    { Fail("REFUSED (NA06 NL02: a program returned false within the budget)"); }
    for (at = off; at < (off + len); at += n)
    {
        s = first + (int)(at / size);
        n = size - (at % size);
        if (n > ((off + len) - at)) n = (off + len) - at;
        if (used[s] == 0) used[s] = 2;
        /* After a fault any sector of the call may hold its part, or not */
        if ((isOK == false) && isFaulted)
        {
            ProgramFailed(s, base + at, &buf[at - off], n);
            continue;
        }
        fit = n;
        /* Refused for the budget: the sectors before the full one are written, and what fitted */
        if ((used[s] + (int)((n + PAYLOAD - 1) / PAYLOAD)) > PAGES)
        {
            fit = (uint32_t)(PAGES - used[s]) * PAYLOAD;
            used[s] = PAGES;
        }
        else used[s] += (int)((n + PAYLOAD - 1) / PAYLOAD);
        memcpy(&now[base + at], &buf[at - off], fit);
        memset(&hasOther[base + at], 0, fit);
        memset(&mayFail[base + at], 0, fit);
        memset(&isWritten[base + at], 1, fit);
        if (fit != n) break;
    }
}

static void Program(void)
{
    int part = (int)(Rand() % 2u);
    uint32_t total = part ? (S1 * SIZE1) : (S0 * SIZE0);
    uint32_t len = 1u + (Rand() % ((Rand() % 4u) ? 5000u : 150000u));

    /* One in three is short */
    if ((Rand() % 3u) == 0) len = 1u + (Rand() % 40u);
    ProgramAt(part, Rand() % total, len);
}

/* Single bytes into one sector until its pages are used up, and once more */
static void Burst(void)
{
    int s = (int)(Rand() % SECTORS), part = (s < S0) ? 0 : 1, k;
    uint32_t at = SectorAt(s), j;

    if (optTrace) printf("    burst into sector %d\n", s);
    for (k = 0; (k < PAGES) && (isTouched[s] == 0); k++)
    {
        for (j = 0; (j < SectorSize(s)) && isWritten[at + j]; j++);
        if ((j >= SectorSize(s)) || ((cutAt >= 0) && (callWrites > cutAt))) return;
        ProgramAt(part, (at + j) - (part ? (S0 * SIZE0) : 0), 1u);
    }
}

static void Erase(void)
{
    int s = (int)(Rand() % SECTORS), t;
    bool isOK;

    /* A sector that a fault touched goes first */
    for (t = 0; t < SECTORS; t++)
    {
        if (isTouched[(s + t) % SECTORS] == 0) continue;
        s = (s + t) % SECTORS;
        break;
    }
    if (optTrace) printf("    erase sector %d\n", s);
    if (setjmp(cutJmp) == 0)
    {
        isOK = SSFNANDErase(SSFNANDGetPart(&nand, (uint8_t)((s < S0) ? 0 : 1)),
                            (uint32_t)((s < S0) ? s : (s - S0)) * SectorSize(s));
    }
    else isOK = false;
    if (isOK) { Erased(s); return; }
    /* One block that fails is passed over: only a cut or an outage stops an erase */
    if ((cutAt < 0) && (outageAt < 0)) Fail("ERASE (NA06 NA10: an erase returned false)");
    EraseFailed(s);
}

static void Read(void)
{
    int part = (int)(Rand() % 2u);
    uint32_t size = part ? SIZE1 : SIZE0, total = size * (uint32_t)(part ? S1 : S0);
    uint32_t base = part ? (S0 * SIZE0) : 0, off, len, j;
    unsigned long before = writes;
    bool isOK, mayNot;

    off = Rand() % total;
    len = 1u + (Rand() % ((Rand() % 4u) ? 3000u : 190000u));
    if (len > (total - off)) len = total - off;
    if (optTrace) printf("    read part %d, %u bytes at %u\n", part, len, off);
    isOK = SSFNANDRead(SSFNANDGetPart(&nand, (uint8_t)part), off, back, len);
    if (writes != before) Fail("WROTE (NA07: a read wrote)");
    if (isOK == false)
    {
        mayNot = isLoose || (outageAt >= 0);
        for (j = 0; (j < len) && (mayNot == false); j++) mayNot = mayFail[base + off + j] != 0;
        if (mayNot == false) Fail("FALSE (NA01: a read returned false with no reason)");
        return;
    }
    for (j = 0; j < len; j++)
    {
        if ((back[j] == now[base + off + j]) ||
            (hasOther[base + off + j] && (back[j] == other[base + off + j])) ||
            (mayFF[base + off + j] && (back[j] == 0xffu))) continue;
        printf("byte %u of part %d reads %02x\n", off + j, part, back[j]);
        Fail("WRONG (NA01 NA02 NA04: bytes that no history allows)");
    }
}

static void History(long steps)
{
    int b;
    unsigned r;
    bool isCut;

    memset(state, ST_ERASED, sizeof(state));
    memset(isDirty, 0, sizeof(isDirty));
    memset(isMarked, 0, sizeof(isMarked));
    isMarked[Rand() % BLOCKS] = 1;
    isMarked[Rand() % BLOCKS] = 1;
    deadBlock = -1;
    memset(now, 0xff, sizeof(now));
    memset(hasOther, 0, sizeof(hasOther));
    memset(mayFF, 0, sizeof(mayFF));
    memset(mayFail, 0, sizeof(mayFail));
    memset(isWritten, 0, sizeof(isWritten));
    memset(used, 0, sizeof(used));
    memset(isTouched, 0, sizeof(isTouched));
    memset(&nand, 0, sizeof(nand));
    cutAt = failAt = onceAt = outageAt = -1;
    if (SSFNANDFormat(&nand, NULL, &geo, parts, 2) == false) Fail("Format returned false");
    for (b = 0; b < BLOCKS; b++) { if (isMarked[b] && isDirty[b]) Fail("MARKED by Format"); }
    Mount();
    for (step = 0; step < steps; step++)
    {
        /* A block stops working, in half of the histories */
        if ((deadBlock < 0) && ((history % 2) == 1) && ((Rand() % 200u) == 0))
        {
            do deadBlock = (int)(Rand() % BLOCKS); while (isMarked[deadBlock]);
            deadKind = 1 + (int)(Rand() % 2u);
            if (optTrace) printf("    block %d stops working, kind %d\n", deadBlock, deadKind);
        }
        cutAt = failAt = onceAt = outageAt = -1;
        callOps = callWrites = callReads = 0;
        isFaulted = false;
        r = Rand() % 40u;
        if ((optMode & M_CUT) && (r == 0)) cutAt = (int)(Rand() % 6u);
        else if (IsAnyTouched() == false)
        {
            if ((optMode & M_FAIL) && (r == 1u)) failAt = (int)(Rand() % 6u);
            if ((optMode & M_OUTAGE) && (r == 2u)) outageAt = (int)(Rand() % 12u);
            if ((optMode & M_ONCE) && (r == 3u)) onceAt = (int)(Rand() % 40u);
            if ((optMode & M_DECAY) && (r == 4u)) Decay();
        }
        isCut = false;
        r = Rand() % 100u;
        if ((r < 10u) || (IsAnyTouched() && (r < 50u))) Erase();
        else if (r < 16u)
        {
            if (optTrace) printf("    mount\n");
            SSFNANDUnmount(&nand);
            Mount();
        }
        else if (r < 18u) Burst();
        else if (r < 60u) Program();
        else Read();
        /* Was the call cut? Then the power comes back */
        isCut = (cutAt >= 0) && (callWrites > cutAt);
        if (isCut)
        {
            if (optTrace) printf("    power cut; mount\n");
            Reboot();
        }
    }
}

int main(int argc, char **argv)
{
    long seed = 1, count = 1, steps = 3000, i;

    for (i = 1; i < argc; i++)
    {
        if ((strcmp(argv[i], "-m") == 0) && (i + 1 < argc)) optMode = atoi(argv[++i]);
        else if ((strcmp(argv[i], "-S") == 0) && (i + 1 < argc)) seed = atol(argv[++i]);
        else if ((strcmp(argv[i], "-n") == 0) && (i + 1 < argc)) count = atol(argv[++i]);
        else if ((strcmp(argv[i], "-o") == 0) && (i + 1 < argc)) steps = atol(argv[++i]);
        else if (strcmp(argv[i], "-v") == 0) optTrace++;
        else
        {
            fprintf(stderr, "usage: %s [-m mode] [-S seed] [-n histories] [-o steps] [-v [-v]]\n",
                    argv[0]);
            return 2;
        }
    }
    for (history = seed; history < (seed + count); history++)
    {
        rng = ((unsigned)history * 2654435761u) + 12345u;
        History(steps);
    }
    printf("nandfuzz: %ld histories of %ld steps from %ld, mode %d, pages of %d x %d: PASS; "
           "%lu reads, %lu programs and erases\n", count, steps, seed, optMode, PAGE, PAGES, reads,
           writes);
    return 0;
}
