/* --------------------------------------------------------------------------------------------- */
/* Small System Framework                                                                        */
/*                                                                                               */
/* ssfnandsim.c                                                                                  */
/* Provides a strict SLC NAND flash simulator with ECC and fault injection for ssfnand.          */
/*                                                                                               */
/* BSD-3-Clause License                                                                          */
/* Copyright 2026 Supurloop Software LLC                                                         */
/*                                                                                               */
/* Redistribution and use in source and binary forms, with or without modification, are          */
/* permitted provided that the following conditions are met:                                     */
/*                                                                                               */
/* 1. Redistributions of source code must retain the above copyright notice, this list of        */
/* conditions and the following disclaimer.                                                      */
/* 2. Redistributions in binary form must reproduce the above copyright notice, this list of     */
/* conditions and the following disclaimer in the documentation and/or other materials provided  */
/* with the distribution.                                                                        */
/* 3. Neither the name of the copyright holder nor the names of its contributors may be used to  */
/* endorse or promote products derived from this software without specific prior written         */
/* permission.                                                                                   */
/*                                                                                               */
/* THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS" AND ANY EXPRESS   */
/* OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF               */
/* MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE    */
/* COPYRIGHT HOLDER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL      */
/* EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE */
/* GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED    */
/* AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING     */
/* NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED  */
/* OF THE POSSIBILITY OF SUCH DAMAGE.                                                            */
/* --------------------------------------------------------------------------------------------- */
#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>
#include <string.h>
#include "ssfport.h"
#include "ssf.h"
#include "ssfassert.h"
#include "ssfprng.h"
#include "ssfnandsim.h"

/* --------------------------------------------------------------------------------------------- */
/* Defines                                                                                       */
/* --------------------------------------------------------------------------------------------- */
#define SSF_NAND_SIM_MAGIC (0x4e414e44ul)  /* 'NAND' */

/* Page state flags */
#define SSF_NAND_SIM_PAGE_USED     (0x01u) /* Programmed or cut: no program until erased */
#define SSF_NAND_SIM_PAGE_TORN     (0x02u) /* Reads uncorrectable */
#define SSF_NAND_SIM_PAGE_NEARLY   (0x04u) /* Reads erased, 1 bit corrected */
#define SSF_NAND_SIM_PAGE_MARGINAL (0x08u) /* Reads good until SSFNANDSimAge() */
#define SSF_NAND_SIM_PAGE_SEEN     (0x10u) /* Not used, and a read showed its bit errors */

/* Block state flags */
#define SSF_NAND_SIM_BLOCK_FACTORY_BAD (0x01u) /* Never programmed or erased (DR08) */
#define SSF_NAND_SIM_BLOCK_WORN        (0x02u) /* Every program and erase fails */
#define SSF_NAND_SIM_BLOCK_INCOMPLETE  (0x04u) /* Last erase cut or failed: no program  */
#define SSF_NAND_SIM_BLOCK_WEAK        (0x08u) /* Silently failed erase: programs land torn */

typedef enum
{
    SSF_NAND_SIM_OP_NORMAL,
    SSF_NAND_SIM_OP_CUT,
    SSF_NAND_SIM_OP_FAIL,
    SSF_NAND_SIM_OP_FAIL_LATE,
    SSF_NAND_SIM_OP_FAIL_SILENT,
    SSF_NAND_SIM_OP_FAIL_PART,
    SSF_NAND_SIM_OP_OFF
} SSFNANDSimOp_t;

/* --------------------------------------------------------------------------------------------- */
/* Returns the validated simulator behind a port context.                                        */
/* --------------------------------------------------------------------------------------------- */
static SSFNANDSim_t *_SSFNANDSimFromCtx(void *ctx)
{
    SSFNANDSim_t *sim = (SSFNANDSim_t *)ctx;

    SSF_REQUIRE(sim != NULL);
    SSF_REQUIRE(sim->magic == SSF_NAND_SIM_MAGIC);
    return sim;
}

/* --------------------------------------------------------------------------------------------- */
/* Asserts that geo is a valid geometry; returns the bytes of memory it needs.                   */
/* --------------------------------------------------------------------------------------------- */
static size_t _SSFNANDSimCheckGeo(const SSFNANDSimGeometry_t *geo)
{
    size_t pages;
    size_t perPage;

    SSF_REQUIRE(geo != NULL);
    SSF_REQUIRE(geo->blockCount > 0);
    SSF_REQUIRE(geo->pagesPerBlock > 0);
    SSF_REQUIRE((geo->codewords > 0) && (geo->codewords <= SSF_NAND_SIM_MAX_CODEWORDS));
    SSF_REQUIRE((geo->pageSize >= 512u) && (geo->pageSize <= 16384u) &&
                ((geo->pageSize % geo->codewords) == 0));
    SSF_REQUIRE((geo->spareSize >= geo->codewords) && ((geo->spareSize % geo->codewords) == 0));
    SSF_REQUIRE(geo->eccBits > 0);
    SSF_REQUIRE(geo->bbmOffset < geo->spareSize);

    /* Data, spare and state per page, then next page (2 bytes) and state per block */
    pages = (size_t)geo->blockCount * geo->pagesPerBlock;
    perPage = (size_t)geo->pageSize + geo->spareSize + 1u;
    SSF_REQUIRE(pages <= ((SIZE_MAX - ((size_t)geo->blockCount * 3u)) / perPage));
    return (pages * perPage) + ((size_t)geo->blockCount * 3u);
}

/* --------------------------------------------------------------------------------------------- */
/* Asserts block and page are in range; returns the page's index in the device.                 */
/* --------------------------------------------------------------------------------------------- */
static uint32_t _SSFNANDSimIndex(const SSFNANDSim_t *sim, uint16_t block, uint16_t page)
{
    SSF_REQUIRE(block < sim->geo.blockCount);
    SSF_REQUIRE(page < sim->geo.pagesPerBlock);
    return ((uint32_t)block * sim->geo.pagesPerBlock) + page;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns the data + spare bytes of the page at index.                                          */
/* --------------------------------------------------------------------------------------------- */
static uint8_t *_SSFNANDSimRaw(const SSFNANDSim_t *sim, uint32_t index)
{
    SSF_REQUIRE((sim != NULL) &&
                (index < ((uint32_t)sim->geo.blockCount * sim->geo.pagesPerBlock)));

    return &sim->pages[(size_t)index * ((size_t)sim->geo.pageSize + sim->geo.spareSize)];
}

/* --------------------------------------------------------------------------------------------- */
/* Returns or sets the lowest programmable page of block.                                        */
/* --------------------------------------------------------------------------------------------- */
static uint16_t _SSFNANDSimGetNext(const SSFNANDSim_t *sim, uint16_t block)
{
    SSF_REQUIRE((sim != NULL) && (block < sim->geo.blockCount));

    return (uint16_t)(sim->nextPage[block * 2u] |
                      ((uint16_t)sim->nextPage[(block * 2u) + 1u] << 8));
}

static void _SSFNANDSimSetNext(SSFNANDSim_t *sim, uint16_t block, uint16_t page)
{
    SSF_REQUIRE((sim != NULL) && (block < sim->geo.blockCount));

    sim->nextPage[block * 2u] = (uint8_t)page;
    sim->nextPage[(block * 2u) + 1u] = (uint8_t)(page >> 8);
}

/* --------------------------------------------------------------------------------------------- */
/* Advances the fault countdowns for one program/erase op and returns how the op behaves.        */
/* --------------------------------------------------------------------------------------------- */
static SSFNANDSimOp_t _SSFNANDSimNextOp(SSFNANDSim_t *sim)
{
    SSFNANDSimOp_t op = SSF_NAND_SIM_OP_NORMAL;

    SSF_REQUIRE(sim != NULL);

    /* Ops while powered off have no effect and do not advance the countdowns */
    if (sim->isPoweredOff) return SSF_NAND_SIM_OP_OFF;

    /* Is a device failure armed? */
    if (sim->isFailArmed)
    {
        /* Yes, does it fire on this op? */
        if (sim->failRemaining == 0)
        {
            sim->isFailArmed = false;
            if (sim->failKind == SSF_NAND_SIM_FAIL_LATE) op = SSF_NAND_SIM_OP_FAIL_LATE;
            else if (sim->failKind == SSF_NAND_SIM_FAIL_SILENT) op = SSF_NAND_SIM_OP_FAIL_SILENT;
            else if (sim->failKind == SSF_NAND_SIM_FAIL_PART) op = SSF_NAND_SIM_OP_FAIL_PART;
            else op = SSF_NAND_SIM_OP_FAIL;
        }
        else sim->failRemaining--;
    }

    /* Is a power cut armed? */
    if (sim->isCutArmed)
    {
        /* Yes, does it fire on this op? A cut overrides a failure on the same op */
        if (sim->cutRemaining == 0) { sim->isCutArmed = false; op = SSF_NAND_SIM_OP_CUT; }
        else sim->cutRemaining--;
    }
    return op;
}

/* --------------------------------------------------------------------------------------------- */
/* Fills maskOut with len seeded random bytes.                                                   */
/* --------------------------------------------------------------------------------------------- */
static void _SSFNANDSimRandom(SSFNANDSim_t *sim, uint8_t *maskOut, size_t len)
{
    size_t chunk;

    SSF_REQUIRE((sim != NULL) && (maskOut != NULL));

    while (len > 0)
    {
        chunk = (len < SSF_PRNG_RANDOM_MAX_SIZE) ? len : SSF_PRNG_RANDOM_MAX_SIZE;
        SSFPRNGGetRandom(&sim->prng, maskOut, chunk);
        maskOut += chunk;
        len -= chunk;
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Forgets the injected bit errors of count pages from index first, and that a read showed them. */
/* --------------------------------------------------------------------------------------------- */
static void _SSFNANDSimForgetErrors(SSFNANDSim_t *sim, uint32_t first, uint32_t count)
{
    uint32_t k;
    uint16_t i;
    uint16_t j;

    SSF_REQUIRE(sim != NULL);
    SSF_REQUIRE(((uint64_t)first + count) <=
                ((uint32_t)sim->geo.blockCount * sim->geo.pagesPerBlock));

    for (k = 0; k < count; k++)
    { sim->pageState[first + k] &= (uint8_t)((~SSF_NAND_SIM_PAGE_SEEN) & 0xFFu); }

    for (i = 0, j = 0; i < sim->errorCount; i++)
    {
        if ((sim->errors[i].page < first) || ((sim->errors[i].page - first) >= count))
        { sim->errors[j] = sim->errors[i]; j++; }
    }
    sim->errorCount = j;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if the page at index has an injected bit error.                                  */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFNANDSimHasErrors(const SSFNANDSim_t *sim, uint32_t index)
{
    uint16_t i;

    SSF_REQUIRE((sim != NULL) &&
                (index < ((uint32_t)sim->geo.blockCount * sim->geo.pagesPerBlock)));

    for (i = 0; i < sim->errorCount; i++) { if (sim->errors[i].page == index) return true; }
    return false;
}

/* --------------------------------------------------------------------------------------------- */
/* Sets a seeded part of the page at index back to 1 bits (a partial program or erase).          */
/* --------------------------------------------------------------------------------------------- */
static void _SSFNANDSimTear(SSFNANDSim_t *sim, uint32_t index)
{
    uint8_t mask[SSF_PRNG_RANDOM_MAX_SIZE];
    uint8_t *raw;
    size_t len;
    size_t k;

    SSF_REQUIRE((sim != NULL) &&
                (index < ((uint32_t)sim->geo.blockCount * sim->geo.pagesPerBlock)));

    raw = _SSFNANDSimRaw(sim, index);
    len = (size_t)sim->geo.pageSize + sim->geo.spareSize;

    for (k = 0; k < len; k++)
    {
        if ((k % sizeof(mask)) == 0) _SSFNANDSimRandom(sim, mask, sizeof(mask));
        raw[k] |= mask[k % sizeof(mask)];
    }
    sim->pageState[index] = SSF_NAND_SIM_PAGE_USED | SSF_NAND_SIM_PAGE_TORN;
}

/* --------------------------------------------------------------------------------------------- */
/* Programs the page at index whole, or torn when isTorn; spare NULL programs 0xFF.             */
/* --------------------------------------------------------------------------------------------- */
static void _SSFNANDSimProgramApply(SSFNANDSim_t *sim, uint32_t index, const uint8_t *data,
                                    const uint8_t *spare, bool isTorn)
{
    uint8_t *raw;

    SSF_REQUIRE((sim != NULL) && (data != NULL) &&
                (index < ((uint32_t)sim->geo.blockCount * sim->geo.pagesPerBlock)));

    raw = _SSFNANDSimRaw(sim, index);

    memcpy(raw, data, sim->geo.pageSize);
    if (spare != NULL) memcpy(&raw[sim->geo.pageSize], spare, sim->geo.spareSize);
    else memset(&raw[sim->geo.pageSize], 0xff, sim->geo.spareSize);
    sim->pageState[index] = SSF_NAND_SIM_PAGE_USED;
    sim->counters.programs++;
    if (isTorn) _SSFNANDSimTear(sim, index);
}

/* --------------------------------------------------------------------------------------------- */
/* Erases block whole: all pages 0xFF, unused, no bit errors, programmable from page 0.          */
/* --------------------------------------------------------------------------------------------- */
static void _SSFNANDSimEraseApply(SSFNANDSim_t *sim, uint16_t block)
{
    uint32_t first;

    SSF_REQUIRE((sim != NULL) && (block < sim->geo.blockCount));

    first = (uint32_t)block * sim->geo.pagesPerBlock;

    memset(_SSFNANDSimRaw(sim, first), 0xff,
           (size_t)sim->geo.pagesPerBlock * ((size_t)sim->geo.pageSize + sim->geo.spareSize));
    memset(&sim->pageState[first], 0, sim->geo.pagesPerBlock);
    _SSFNANDSimForgetErrors(sim, first, sim->geo.pagesPerBlock);
    _SSFNANDSimSetNext(sim, block, 0);
    sim->blockState[block] &=
        (uint8_t)((~(SSF_NAND_SIM_BLOCK_INCOMPLETE | SSF_NAND_SIM_BLOCK_WEAK)) & 0xFFu);
    if (sim->eraseCounts != NULL) sim->eraseCounts[block]++;
    sim->counters.erases++;
}

/* --------------------------------------------------------------------------------------------- */
/* Erases page 0 of block and no other, and counts it as an erase.                               */
/* --------------------------------------------------------------------------------------------- */
static void _SSFNANDSimErasePart(SSFNANDSim_t *sim, uint16_t block)
{
    uint32_t first;

    SSF_REQUIRE((sim != NULL) && (block < sim->geo.blockCount));

    first = (uint32_t)block * sim->geo.pagesPerBlock;

    memset(_SSFNANDSimRaw(sim, first), 0xff, (size_t)sim->geo.pageSize + sim->geo.spareSize);
    sim->pageState[first] = 0;
    _SSFNANDSimForgetErrors(sim, first, 1);
    _SSFNANDSimSetNext(sim, block, 0);
    sim->blockState[block] &=
        (uint8_t)((~(SSF_NAND_SIM_BLOCK_INCOMPLETE | SSF_NAND_SIM_BLOCK_WEAK)) & 0xFFu);
    if (sim->eraseCounts != NULL) sim->eraseCounts[block]++;
    sim->counters.erases++;
}

/* --------------------------------------------------------------------------------------------- */
/* An erase that did not finish: isNearly, every page reads erased with 1 corrected bit; else    */
/* each used page is seeded kept, erased or torn. The block needs another erase.                 */
/* --------------------------------------------------------------------------------------------- */
static void _SSFNANDSimEraseIncomplete(SSFNANDSim_t *sim, uint16_t block, bool isNearly)
{
    uint32_t first;
    uint32_t i;
    uint8_t r;

    SSF_REQUIRE((sim != NULL) && (block < sim->geo.blockCount));

    first = (uint32_t)block * sim->geo.pagesPerBlock;

    if (isNearly)
    {
        _SSFNANDSimEraseApply(sim, block);
        memset(&sim->pageState[first], SSF_NAND_SIM_PAGE_NEARLY, sim->geo.pagesPerBlock);
    }
    else
    {
        for (i = first; i < (first + sim->geo.pagesPerBlock); i++)
        {
            if ((sim->pageState[i] & SSF_NAND_SIM_PAGE_USED) == 0) continue;
            _SSFNANDSimRandom(sim, &r, 1);
            if ((r % 3u) == 1u)
            {
                memset(_SSFNANDSimRaw(sim, i), 0xff,
                       (size_t)sim->geo.pageSize + sim->geo.spareSize);
                sim->pageState[i] = 0;
                _SSFNANDSimForgetErrors(sim, i, 1);
            }
            else if ((r % 3u) == 2u) _SSFNANDSimTear(sim, i);
        }
        if (sim->eraseCounts != NULL) sim->eraseCounts[block]++;
        sim->counters.erases++;
    }
    sim->blockState[block] |= SSF_NAND_SIM_BLOCK_INCOMPLETE;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns the bytes of memory a device of geometry geo needs.                                   */
/* --------------------------------------------------------------------------------------------- */
size_t SSFNANDSimMemSize(const SSFNANDSimGeometry_t *geo)
{
    SSF_REQUIRE(geo != NULL);

    return _SSFNANDSimCheckGeo(geo);
}

/* --------------------------------------------------------------------------------------------- */
/* Initializes a simulated NAND device of geometry geo over mem and erases it.                  */
/* --------------------------------------------------------------------------------------------- */
void SSFNANDSimInit(SSFNANDSim_t *sim, uint8_t *mem, size_t memSize,
                    const SSFNANDSimGeometry_t *geo, uint32_t *eraseCountsOpt)
{
    uint8_t seed[SSF_PRNG_ENTROPY_SIZE];
    size_t pages;

    SSF_REQUIRE(sim != NULL);
    SSF_REQUIRE(sim->magic != SSF_NAND_SIM_MAGIC);
    SSF_REQUIRE(mem != NULL);
    SSF_REQUIRE(memSize >= _SSFNANDSimCheckGeo(geo));

    memset(sim, 0, sizeof(SSFNANDSim_t));
    sim->geo = *geo;
    pages = (size_t)geo->blockCount * geo->pagesPerBlock;
    sim->pages = mem;
    sim->pageState = &mem[pages * ((size_t)geo->pageSize + geo->spareSize)];
    sim->nextPage = &sim->pageState[pages];
    sim->blockState = &sim->nextPage[(size_t)geo->blockCount * 2u];
    memset(sim->pages, 0xff, pages * ((size_t)geo->pageSize + geo->spareSize));
    memset(sim->pageState, 0, pages + ((size_t)geo->blockCount * 3u));
    sim->eraseCounts = eraseCountsOpt;
    memset(seed, 0, sizeof(seed));
    SSFPRNGInitContext(&sim->prng, seed, sizeof(seed));
    sim->magic = SSF_NAND_SIM_MAGIC;
}

/* --------------------------------------------------------------------------------------------- */
/* Deinitializes the simulator; the memory is left as is.                                        */
/* --------------------------------------------------------------------------------------------- */
void SSFNANDSimDeInit(SSFNANDSim_t *sim)
{
    SSF_REQUIRE(sim != NULL);
    SSF_REQUIRE(sim->magic == SSF_NAND_SIM_MAGIC);

    SSFPRNGDeInitContext(&sim->prng);
    memset(sim, 0, sizeof(SSFNANDSim_t));
}

/* --------------------------------------------------------------------------------------------- */
/* Fills the buffers given for a read that fails, as a real port may leave other bytes in them:  */
/* in turn a pattern, erased bytes and zeros, with a good ECC result. Returns false, the         */
/* read's result.                                                                                */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFNANDSimBadRead(SSFNANDSim_t *sim, uint8_t *dataOut, uint8_t *spareOut,
                               SSFNANDEcc_t *eccOut, uint8_t *bitsOut)
{
    uint8_t *out[2];
    size_t len[2];
    size_t i;
    uint8_t k;

    SSF_REQUIRE((sim != NULL) && (eccOut != NULL));

    out[0] = dataOut;
    len[0] = sim->geo.pageSize;
    out[1] = spareOut;
    len[1] = sim->geo.spareSize;
    for (k = 0; k < 2u; k++)
    {
        if (out[k] == NULL) continue;
        if (sim->badReadFill == 0)
        { for (i = 0; i < len[k]; i++) out[k][i] = (uint8_t)(0x5au ^ (uint8_t)i); }
        else memset(out[k], (sim->badReadFill == 1u) ? 0xff : 0x00, len[k]);
    }
    sim->badReadFill = (uint8_t)((sim->badReadFill + 1u) % 3u);
    *eccOut = SSF_NAND_ECC_OK;
    if (bitsOut != NULL) *bitsOut = 0;
    return false;
}

/* --------------------------------------------------------------------------------------------- */
/* Port read of a whole page: copies its data to dataOut and spare to spareOut (either may be    */
/* NULL) and sets *eccOut and *bitsOut (the worst codeword's corrected bits; optional). Returns  */
/* false while powered off or in a read outage: the outputs then hold a fill, not page data.     */
/* --------------------------------------------------------------------------------------------- */
bool SSFNANDSimPageRead(void *ctx, uint16_t block, uint16_t page, uint8_t *dataOut,
                        uint8_t *spareOut, SSFNANDEcc_t *eccOut, uint8_t *bitsOut)
{
    SSFNANDSim_t *sim = _SSFNANDSimFromCtx(ctx);
    uint16_t cw[SSF_NAND_SIM_MAX_CODEWORDS];   /* SSF_NAND_SIM_MAX_ERRORS is at most 65535 */
    uint32_t index;
    const uint8_t *raw;
    uint16_t i;
    uint16_t off;
    uint16_t worst = 0;
    uint8_t state;
    bool isUncorrectable;
    bool isTransient;
    bool isFaulted;
    bool isErased;

    index = _SSFNANDSimIndex(sim, block, page);
    SSF_REQUIRE((dataOut != NULL) || (spareOut != NULL));
    SSF_REQUIRE(eccOut != NULL);

    if (sim->isPoweredOff) return _SSFNANDSimBadRead(sim, dataOut, spareOut, eccOut, bitsOut);
    /* Is a read outage armed? */
    if (sim->readFailCount > 0)
    {
        /* Yes, has it begun? */
        if (sim->readFailStart == 0)
        {
            /* Yes, this read fails */
            sim->readFailCount--;
            return _SSFNANDSimBadRead(sim, dataOut, spareOut, eccOut, bitsOut);
        }
        sim->readFailStart--;
    }
    sim->counters.reads++;

    /* Count the bit errors in each codeword */
    memset(cw, 0, sizeof(cw));
    state = sim->pageState[index];
    if ((state & SSF_NAND_SIM_PAGE_NEARLY) != 0) cw[0]++;
    for (i = 0; i < sim->errorCount; i++)
    {
        if (sim->errors[i].page != index) continue;
        off = sim->errors[i].offset;
        if (off < sim->geo.pageSize) cw[off / (sim->geo.pageSize / sim->geo.codewords)]++;
        else cw[(off - sim->geo.pageSize) / (sim->geo.spareSize / sim->geo.codewords)]++;
    }
    for (i = 0; i < sim->geo.codewords; i++) { if (cw[i] > worst) worst = cw[i]; }
    isUncorrectable = ((state & SSF_NAND_SIM_PAGE_TORN) != 0) || (worst > sim->geo.eccBits);

    /* Is a run of reads that do not correct armed? */
    isTransient = false;
    if (sim->readEccCount > 0)
    {
        /* Yes, has it begun? */
        if (sim->readEccStart == 0)
        {
            /* Yes, this read reports UNCORRECTABLE; the page keeps what it holds */
            sim->readEccCount--;
            isTransient = true;
            isUncorrectable = true;
        }
        else sim->readEccStart--;
    }

    /* Is a read fault armed on this page? */
    isFaulted = false;
    isErased = false;
    if ((sim->readFaultCount > 0) && (sim->readFaultPage == index))
    {
        /* Yes, this read is one of them; the page keeps what it holds */
        sim->readFaultCount--;
        isFaulted = true;
        if (sim->readFaultKind == SSF_NAND_SIM_READ_FAULT_ERASED) isErased = true;
        else isUncorrectable = true;
    }

    /* Copy the page out; uncorrectable data comes back with its bit errors */
    raw = _SSFNANDSimRaw(sim, index);
    if (dataOut != NULL) memcpy(dataOut, raw, sim->geo.pageSize);
    if (spareOut != NULL) memcpy(spareOut, &raw[sim->geo.pageSize], sim->geo.spareSize);
    if (isErased)
    {
        /* The read finds a clean erased page, whatever else is armed */
        if (dataOut != NULL) memset(dataOut, 0xff, sim->geo.pageSize);
        if (spareOut != NULL) memset(spareOut, 0xff, sim->geo.spareSize);
        *eccOut = SSF_NAND_ECC_OK;
        worst = 0;
    }
    else if (isUncorrectable)
    {
        for (i = 0; i < sim->errorCount; i++)
        {
            if (sim->errors[i].page != index) continue;
            off = sim->errors[i].offset;
            if ((off < sim->geo.pageSize) && (dataOut != NULL))
            { dataOut[off] ^= (uint8_t)(1u << sim->errors[i].bit); }
            else if ((off >= sim->geo.pageSize) && (spareOut != NULL))
            { spareOut[off - sim->geo.pageSize] ^= (uint8_t)(1u << sim->errors[i].bit); }
        }
        /* A read that did not correct returns wrong bits where none are stored, too */
        if (isTransient)
        {
            if (dataOut != NULL)
            {
                dataOut[0] ^= 0x01u;
                dataOut[sim->geo.pageSize / 2u] ^= 0x10u;
                dataOut[sim->geo.pageSize - 1u] ^= 0x80u;
            }
            if (spareOut != NULL) spareOut[0] ^= 0x04u;
        }
        sim->counters.uncorrectable++;
        *eccOut = SSF_NAND_ECC_UNCORRECTABLE;
        worst = SSF_NAND_ECC_BITS_UNKNOWN;
    }
    else if (worst > 0)
    {
        sim->counters.corrected++;
        *eccOut = SSF_NAND_ECC_CORRECTED;
        if (sim->geo.isBitCountReported == false) worst = SSF_NAND_ECC_BITS_UNKNOWN;
    }
    else *eccOut = SSF_NAND_ECC_OK;
    if (bitsOut != NULL) *bitsOut = worst;

    /* A free page whose bit errors this read showed is not clean erased to the layer above: */
    /* a program of it traps (DR01)                                                          */
    if ((isErased == false) && ((state & SSF_NAND_SIM_PAGE_USED) == 0) &&
        _SSFNANDSimHasErrors(sim, index)) sim->pageState[index] |= SSF_NAND_SIM_PAGE_SEEN;

    /* The last read of a read fault: the page's bit errors end with it */
    if (isFaulted && (sim->readFaultCount == 0)) _SSFNANDSimForgetErrors(sim, index, 1);
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Port program of a whole page: data is pageSize bytes, spare spareSize bytes or NULL (0xFF).   */
/* Asserts on a page already used or below one used in its block (DR01, DR02), on a page that a  */
/* read showed with bit errors, so not clean erased (DR01), on a block whose last erase did not  */
/* finish or that is factory bad, and on a spare that sets the bad-block byte (DR08). Bit errors */
/* no read showed stay in the programmed page, as stuck bits. Returns true if the device         */
/* reported success.                                                                             */
/* --------------------------------------------------------------------------------------------- */
bool SSFNANDSimPageProgram(void *ctx, uint16_t block, uint16_t page, const uint8_t *data,
                           const uint8_t *spare)
{
    SSFNANDSim_t *sim = _SSFNANDSimFromCtx(ctx);
    uint32_t index;
    SSFNANDSimOp_t op;
    SSFNANDSimCut_t kind;

    index = _SSFNANDSimIndex(sim, block, page);
    SSF_REQUIRE(data != NULL);
    SSF_REQUIRE((spare == NULL) || (spare[sim->geo.bbmOffset] == 0xffu));
    SSF_REQUIRE((sim->blockState[block] &
                 (SSF_NAND_SIM_BLOCK_FACTORY_BAD | SSF_NAND_SIM_BLOCK_INCOMPLETE)) == 0);
    SSF_REQUIRE(page >= _SSFNANDSimGetNext(sim, block));
    /* Above, but not erased: an erase that failed PART left it */
    SSF_REQUIRE((sim->pageState[index] & SSF_NAND_SIM_PAGE_USED) == 0);
    /* A page a read showed with bit errors read CORRECTED or UNCORRECTABLE, not clean erased. */
    /* The rules above already cover a page that reads nearly erased: it is a used page or in  */
    /* a block whose erase did not finish                                                      */
    SSF_REQUIRE((sim->pageState[index] & SSF_NAND_SIM_PAGE_SEEN) == 0);
    /* Counted for every call, also one cut clean or made while off: the layer gives none */
    if (spare != NULL) sim->counters.sparePrograms++;

    op = _SSFNANDSimNextOp(sim);
    if (op == SSF_NAND_SIM_OP_OFF) return false;
    if (op == SSF_NAND_SIM_OP_CUT)
    {
        sim->isPoweredOff = true;
        kind = sim->cutKind;
        if (kind == SSF_NAND_SIM_CUT_CLEAN) return false;
        if (kind == SSF_NAND_SIM_CUT_NEARLY_ERASED)
        {
            sim->pageState[index] = SSF_NAND_SIM_PAGE_USED | SSF_NAND_SIM_PAGE_NEARLY;
            sim->counters.programs++;
        }
        else
        {
            _SSFNANDSimProgramApply(sim, index, data, spare, kind == SSF_NAND_SIM_CUT_TORN);
            if (kind == SSF_NAND_SIM_CUT_MARGINAL)
            { sim->pageState[index] |= SSF_NAND_SIM_PAGE_MARGINAL; }
        }
        _SSFNANDSimSetNext(sim, block, (uint16_t)(page + 1u));
        return false;
    }

    /* The page is used whatever the outcome. A worn block tears the program; a failure armed */
    /* for this op wins                                                                       */
    _SSFNANDSimSetNext(sim, block, (uint16_t)(page + 1u));
    if (((sim->blockState[block] & SSF_NAND_SIM_BLOCK_WORN) != 0) && (op == SSF_NAND_SIM_OP_NORMAL))
    {
        _SSFNANDSimProgramApply(sim, index, data, spare, true);
        return false;
    }
    switch (op)
    {
    case SSF_NAND_SIM_OP_FAIL:
        _SSFNANDSimProgramApply(sim, index, data, spare, true);
        return false;
    case SSF_NAND_SIM_OP_FAIL_LATE:
        _SSFNANDSimProgramApply(sim, index, data, spare, false);
        return false;
    case SSF_NAND_SIM_OP_FAIL_SILENT:
        _SSFNANDSimProgramApply(sim, index, data, spare, true);
        return true;
    case SSF_NAND_SIM_OP_FAIL_PART:
        return true;
    default:
        _SSFNANDSimProgramApply(sim, index, data, spare,
                                (sim->blockState[block] & SSF_NAND_SIM_BLOCK_WEAK) != 0);
        return true;
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Port erase of a block; asserts on a factory bad block (DR08). Returns true if the device      */
/* reported success.                                                                             */
/* --------------------------------------------------------------------------------------------- */
bool SSFNANDSimBlockErase(void *ctx, uint16_t block)
{
    SSFNANDSim_t *sim = _SSFNANDSimFromCtx(ctx);
    SSFNANDSimOp_t op;

    SSF_REQUIRE(block < sim->geo.blockCount);
    SSF_REQUIRE((sim->blockState[block] & SSF_NAND_SIM_BLOCK_FACTORY_BAD) == 0);

    op = _SSFNANDSimNextOp(sim);
    if (op == SSF_NAND_SIM_OP_OFF) return false;
    if (op == SSF_NAND_SIM_OP_CUT)
    {
        sim->isPoweredOff = true;
        if (sim->cutKind != SSF_NAND_SIM_CUT_CLEAN)
        { _SSFNANDSimEraseIncomplete(sim, block, sim->cutKind != SSF_NAND_SIM_CUT_TORN); }
        return false;
    }
    /* A worn block leaves the erase incomplete; a failure armed for this op wins */
    if ((((sim->blockState[block] & SSF_NAND_SIM_BLOCK_WORN) != 0) &&
         (op == SSF_NAND_SIM_OP_NORMAL)) || (op == SSF_NAND_SIM_OP_FAIL))
    {
        _SSFNANDSimEraseIncomplete(sim, block, false);
        return false;
    }
    if (op == SSF_NAND_SIM_OP_FAIL_PART)
    {
        _SSFNANDSimErasePart(sim, block);
        return true;
    }
    _SSFNANDSimEraseApply(sim, block);
    if (op == SSF_NAND_SIM_OP_FAIL_LATE)
    {
        /* Erased, but reported as failed: no program may trust it */
        sim->blockState[block] |= SSF_NAND_SIM_BLOCK_INCOMPLETE;
        return false;
    }
    if (op == SSF_NAND_SIM_OP_FAIL_SILENT) sim->blockState[block] |= SSF_NAND_SIM_BLOCK_WEAK;
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Seeds the generator behind torn content and incomplete erases.                                */
/* --------------------------------------------------------------------------------------------- */
void SSFNANDSimSetSeed(SSFNANDSim_t *sim, const uint8_t *seed, size_t seedLen)
{
    SSF_REQUIRE(sim != NULL);
    SSF_REQUIRE(sim->magic == SSF_NAND_SIM_MAGIC);
    SSF_REQUIRE(seed != NULL);
    SSF_REQUIRE(seedLen == SSF_PRNG_ENTROPY_SIZE);

    SSFPRNGDeInitContext(&sim->prng);
    SSFPRNGInitContext(&sim->prng, seed, seedLen);
}

/* --------------------------------------------------------------------------------------------- */
/* Arms a power cut of kind at the opIndex-th program/erase op from now (0 = next op).           */
/* --------------------------------------------------------------------------------------------- */
void SSFNANDSimCutAt(SSFNANDSim_t *sim, uint32_t opIndex, SSFNANDSimCut_t kind)
{
    SSF_REQUIRE(sim != NULL);
    SSF_REQUIRE(sim->magic == SSF_NAND_SIM_MAGIC);
    SSF_REQUIRE((kind > SSF_NAND_SIM_CUT_MIN) && (kind < SSF_NAND_SIM_CUT_MAX));

    sim->cutRemaining = opIndex;
    sim->cutKind = kind;
    sim->isCutArmed = true;
}

/* --------------------------------------------------------------------------------------------- */
/* Arms a device failure of kind at the opIndex-th program/erase op from now (0 = next op).      */
/* --------------------------------------------------------------------------------------------- */
void SSFNANDSimFailAt(SSFNANDSim_t *sim, uint32_t opIndex, SSFNANDSimFail_t kind)
{
    SSF_REQUIRE(sim != NULL);
    SSF_REQUIRE(sim->magic == SSF_NAND_SIM_MAGIC);
    SSF_REQUIRE((kind > SSF_NAND_SIM_FAIL_MIN) && (kind < SSF_NAND_SIM_FAIL_MAX));

    sim->failRemaining = opIndex;
    sim->failKind = kind;
    sim->isFailArmed = true;
}

/* --------------------------------------------------------------------------------------------- */
/* Makes count page reads fail at the port (they return false), after readIndex more. A count of */
/* 0 ends an outage; any replaces the one armed.                                                 */
/* --------------------------------------------------------------------------------------------- */
void SSFNANDSimReadFailAt(SSFNANDSim_t *sim, uint32_t readIndex, uint32_t count)
{
    SSF_REQUIRE(sim != NULL);
    SSF_REQUIRE(sim->magic == SSF_NAND_SIM_MAGIC);

    sim->readFailStart = readIndex;
    sim->readFailCount = count;
}

/* --------------------------------------------------------------------------------------------- */
/* Makes count page reads report UNCORRECTABLE with wrong bits, after readIndex more, though the */
/* pages are sound and read as before afterwards. A count of 0 ends the run; any replaces the    */
/* one armed.                                                                                    */
/* --------------------------------------------------------------------------------------------- */
void SSFNANDSimReadEccFailAt(SSFNANDSim_t *sim, uint32_t readIndex, uint32_t count)
{
    SSF_REQUIRE(sim != NULL);
    SSF_REQUIRE(sim->magic == SSF_NAND_SIM_MAGIC);

    sim->readEccStart = readIndex;
    sim->readEccCount = count;
}

/* --------------------------------------------------------------------------------------------- */
/* Arms a read fault on block/page: its next count reads are of kind, whatever is programmed or  */
/* erased meanwhile. After the last of them the page's injected bit errors are forgotten, so it  */
/* reads what it holds. A count of 0 ends the fault at once, the same way. So does arming while  */
/* a fault is armed: one page at a time.                                                         */
/* --------------------------------------------------------------------------------------------- */
void SSFNANDSimReadFaultAt(SSFNANDSim_t *sim, uint16_t block, uint16_t page,
                           SSFNANDSimReadFault_t kind, uint32_t count)
{
    uint32_t index;

    SSF_REQUIRE(sim != NULL);
    SSF_REQUIRE(sim->magic == SSF_NAND_SIM_MAGIC);
    index = _SSFNANDSimIndex(sim, block, page);
    SSF_REQUIRE((kind > SSF_NAND_SIM_READ_FAULT_MIN) && (kind < SSF_NAND_SIM_READ_FAULT_MAX));

    if (sim->readFaultCount > 0) _SSFNANDSimForgetErrors(sim, sim->readFaultPage, 1);
    if (count == 0) _SSFNANDSimForgetErrors(sim, index, 1);
    sim->readFaultPage = index;
    sim->readFaultKind = kind;
    sim->readFaultCount = count;
}

/* --------------------------------------------------------------------------------------------- */
/* Ends every armed cut, failure, read failure and read fault: none of them fires. The device's  */
/* contents, power state, bad and worn blocks, and the pages' bit errors stay, but those of the  */
/* page a read fault was armed on, as when that fault ends by itself.                            */
/* --------------------------------------------------------------------------------------------- */
void SSFNANDSimDisarm(SSFNANDSim_t *sim)
{
    SSF_REQUIRE(sim != NULL);
    SSF_REQUIRE(sim->magic == SSF_NAND_SIM_MAGIC);

    sim->isCutArmed = false;
    sim->isFailArmed = false;
    sim->readFailCount = 0;
    sim->readEccCount = 0;
    if (sim->readFaultCount > 0) _SSFNANDSimForgetErrors(sim, sim->readFaultPage, 1);
    sim->readFaultCount = 0;
}

/* --------------------------------------------------------------------------------------------- */
/* Restores power after a cut.                                                                   */
/* --------------------------------------------------------------------------------------------- */
void SSFNANDSimPowerOn(SSFNANDSim_t *sim)
{
    SSF_REQUIRE(sim != NULL);
    SSF_REQUIRE(sim->magic == SSF_NAND_SIM_MAGIC);

    sim->isPoweredOff = false;
}

/* --------------------------------------------------------------------------------------------- */
/* Adds a bit error at byte offset (data, then spare) of block/page; it lasts, through a program */
/* of the page, until its block is erased or a read fault on the page ends. Returns false if the */
/* error list is full.                                                                           */
/* --------------------------------------------------------------------------------------------- */
bool SSFNANDSimFlipBit(SSFNANDSim_t *sim, uint16_t block, uint16_t page, uint16_t offset,
                       uint8_t bit)
{
    uint32_t index;
    uint16_t i;

    SSF_REQUIRE(sim != NULL);
    SSF_REQUIRE(sim->magic == SSF_NAND_SIM_MAGIC);
    index = _SSFNANDSimIndex(sim, block, page);
    SSF_REQUIRE(offset < ((uint32_t)sim->geo.pageSize + sim->geo.spareSize));
    SSF_REQUIRE(bit < 8u);

    for (i = 0; i < sim->errorCount; i++)
    {
        if ((sim->errors[i].page == index) && (sim->errors[i].offset == offset) &&
            (sim->errors[i].bit == bit)) return true;
    }
    if (sim->errorCount >= SSF_NAND_SIM_MAX_ERRORS) return false;
    sim->errors[sim->errorCount].page = index;
    sim->errors[sim->errorCount].offset = offset;
    sim->errors[sim->errorCount].bit = bit;
    sim->errorCount++;
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Ages the device: every marginal page is torn (a seeded part of its bits back to 1) and reads  */
/* uncorrectable.                                                                                */
/* --------------------------------------------------------------------------------------------- */
void SSFNANDSimAge(SSFNANDSim_t *sim)
{
    uint32_t i;
    uint32_t pages;

    SSF_REQUIRE(sim != NULL);
    SSF_REQUIRE(sim->magic == SSF_NAND_SIM_MAGIC);

    pages = (uint32_t)sim->geo.blockCount * sim->geo.pagesPerBlock;
    for (i = 0; i < pages; i++)
    {
        if ((sim->pageState[i] & SSF_NAND_SIM_PAGE_MARGINAL) != 0)
        { _SSFNANDSimTear(sim, i); }
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Marks block factory bad: its mark (0x00 at bbmOffset of page 0's spare) reads back, and any   */
/* program or erase of it asserts (DR08).                                                        */
/* --------------------------------------------------------------------------------------------- */
void SSFNANDSimSetFactoryBad(SSFNANDSim_t *sim, uint16_t block)
{
    uint32_t index;

    SSF_REQUIRE(sim != NULL);
    SSF_REQUIRE(sim->magic == SSF_NAND_SIM_MAGIC);
    index = _SSFNANDSimIndex(sim, block, 0);

    _SSFNANDSimRaw(sim, index)[sim->geo.pageSize + sim->geo.bbmOffset] = 0x00;
    sim->pageState[index] |= SSF_NAND_SIM_PAGE_USED;
    sim->blockState[block] |= SSF_NAND_SIM_BLOCK_FACTORY_BAD;
}

/* --------------------------------------------------------------------------------------------- */
/* Wears block out: from now on every program lands torn and every erase is incomplete, and both */
/* return false, but on an op a failure is armed for. After its first such erase a program of    */
/* the block asserts, as after any erase that did not finish.                                    */
/* --------------------------------------------------------------------------------------------- */
void SSFNANDSimSetWorn(SSFNANDSim_t *sim, uint16_t block)
{
    SSF_REQUIRE(sim != NULL);
    SSF_REQUIRE(sim->magic == SSF_NAND_SIM_MAGIC);
    SSF_REQUIRE(block < sim->geo.blockCount);

    sim->blockState[block] |= SSF_NAND_SIM_BLOCK_WORN;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns the device geometry in *geoOut.                                                       */
/* --------------------------------------------------------------------------------------------- */
void SSFNANDSimGetGeometry(const SSFNANDSim_t *sim, SSFNANDSimGeometry_t *geoOut)
{
    SSF_REQUIRE(sim != NULL);
    SSF_REQUIRE(sim->magic == SSF_NAND_SIM_MAGIC);
    SSF_REQUIRE(geoOut != NULL);

    *geoOut = sim->geo;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns the op counters in *countersOut.                                                      */
/* --------------------------------------------------------------------------------------------- */
void SSFNANDSimGetCounters(const SSFNANDSim_t *sim, SSFNANDSimCounters_t *countersOut)
{
    SSF_REQUIRE(sim != NULL);
    SSF_REQUIRE(sim->magic == SSF_NAND_SIM_MAGIC);
    SSF_REQUIRE(countersOut != NULL);

    *countersOut = sim->counters;
}
