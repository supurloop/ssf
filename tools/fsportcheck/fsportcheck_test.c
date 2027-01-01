/* --------------------------------------------------------------------------------------------- */
/* Small System Framework                                                                        */
/*                                                                                               */
/* fsportcheck_test.c                                                                            */
/* Host test of the port check: it passes on ssffssim (erases at once and in flight) and, with   */
/* FSPC_TEST_NAND 1, on ssfnand over ssfnandsim; each control, a port wrapper around ssffssim    */
/* with one fault, fails it. Built and run by tools/fsportcheck/run.sh.                          */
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
/* COPYRIGHT HOLDER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL,     */
/* EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE */
/* GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED    */
/* AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING     */
/* NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED  */
/* OF THE POSSIBILITY OF SUCH DAMAGE.                                                            */
/* --------------------------------------------------------------------------------------------- */
#include <stdio.h>
#include <string.h>
#include "ssfport.h"

#ifndef FSPC_TEST_NAND
#define FSPC_TEST_NAND (0u)
#endif
#if (FSPC_TEST_NAND == 1) && defined(SSF_FSPC_FOR_FSR) && (SSF_FSPC_FOR_FSR == 1)
#error The NAND test checks the SSF_FS_PORT_ macros only.
#endif

#if FSPC_TEST_NAND == 1
/* The port is ssfnand, as for ssffs on SLC NAND                                                 */
#include "ssfnand.h"
#include "ssfnandsim.h"
#define SSF_FS_PORT_READ(ctx, offset, buf, len) SSFNANDRead(ctx, offset, buf, len)
#define SSF_FS_PORT_PROGRAM(ctx, offset, data, len) SSFNANDProgram(ctx, offset, data, len)
#define SSF_FS_PORT_ERASE(ctx, offset) SSFNANDEraseStart(ctx, offset)
#else
/* The port is a wrapper around ssffssim that can add one fault                                  */
#include "ssffssim.h"
static bool _FSPCTRead(void *ctx, uint32_t offset, uint8_t *buf, size_t len);
static bool _FSPCTProgram(void *ctx, uint32_t offset, const uint8_t *data, size_t len);
static bool _FSPCTEraseStart(void *ctx, uint32_t offset);
#if defined(SSF_FSPC_FOR_FSR) && (SSF_FSPC_FOR_FSR == 1)
static bool _FSPCTIsBusy(void *ctx);
#endif
#define SSF_FS_PORT_READ(ctx, offset, buf, len) _FSPCTRead(ctx, offset, buf, len)
#define SSF_FS_PORT_PROGRAM(ctx, offset, data, len) _FSPCTProgram(ctx, offset, data, len)
#define SSF_FS_PORT_ERASE(ctx, offset) _FSPCTEraseStart(ctx, offset)
#define SSF_FSR_PORT_READ(ctx, offset, buf, len) _FSPCTRead(ctx, offset, buf, len)
#define SSF_FSR_PORT_PROGRAM(ctx, offset, data, len) _FSPCTProgram(ctx, offset, data, len)
#define SSF_FSR_PORT_ERASE_START(ctx, offset) _FSPCTEraseStart(ctx, offset)
#define SSF_FSR_PORT_IS_BUSY(ctx) _FSPCTIsBusy(ctx)
#endif

#include "fsportcheck.c"

#define FSPC_TEST_POLLS (100u)
#define FSPC_TEST_PAGE (256u)

/* What two faulty reads fail. The check polls an ssffsr erase; an ssffs one must be done when it */
/* returns, so the check's first reads after one already meet the fault                          */
#if SSF_FSPC_FOR_FSR == 1
#define FSPC_TEST_EARLY_READ SSF_FSPC_READ_NO_WAIT
#define FSPC_TEST_IDLE_BUS SSF_FSPC_READ_NO_WAIT
#else
#define FSPC_TEST_EARLY_READ SSF_FSPC_NOT_BLANK
#define FSPC_TEST_IDLE_BUS SSF_FSPC_DISTURBED
#endif

static uint32_t _fspctFailures;

/* --------------------------------------------------------------------------------------------- */
/* Counts and reports a run whose result is not the one expected.                                */
/* --------------------------------------------------------------------------------------------- */
static void _FSPCTExpect(const char *what, bool isOK, const SSFFSPortCheckResult_t *r,
                         SSFFSPortCheckFail_t expect)
{
    bool isRight = (expect == SSF_FSPC_OK) ? isOK : ((isOK == false) && (r->fail == expect));

    if (isOK != (r->fail == SSF_FSPC_OK)) isRight = false;
    printf("%-36s %s (fail %d at 0x%lx)\n", what, isRight ? "as expected" : "WRONG", (int)r->fail,
           (unsigned long)r->offset);
    if (isRight == false) _fspctFailures++;
}

#if FSPC_TEST_NAND == 1
/* --------------------------------------------------------------------------------------------- */
/* NAND: ssfnand over ssfnandsim, one partition of 5 sectors; the check on sectors 1 to 3.       */
/* --------------------------------------------------------------------------------------------- */
#define FSPC_NAND_PAGE (2048u)
#define FSPC_NAND_SPARE (64u)
#define FSPC_NAND_PPB (64u)
#define FSPC_NAND_CODEWORDS (4u)
#define FSPC_NAND_BLOCKS (5u + SSF_NAND_SPARE_BLOCKS + 3u)

static SSFNANDSim_t _fspctNandSim;
static SSFNAND_t _fspctNand;
/* Sim memory: data and spare, one state byte per page, three per block                          */
static uint8_t _fspctNandMem[(FSPC_NAND_BLOCKS * FSPC_NAND_PPB *
                              (FSPC_NAND_PAGE + FSPC_NAND_SPARE + 1u)) + (FSPC_NAND_BLOCKS * 3u)];
static const SSFNANDPartConfig_t _fspctParts[1] = { { 5u, SSF_FS_SECTOR_SIZE } };

static void _FSPCTRunAll(void)
{
    SSFNANDSimGeometry_t simGeo;
    SSFNANDGeometry_t geo;
    SSFFSPortCheckResult_t r;
    bool isOK;

    memset(&simGeo, 0, sizeof(simGeo));
    simGeo.blockCount = FSPC_NAND_BLOCKS;
    simGeo.pagesPerBlock = FSPC_NAND_PPB;
    simGeo.pageSize = FSPC_NAND_PAGE;
    simGeo.spareSize = FSPC_NAND_SPARE;
    simGeo.codewords = FSPC_NAND_CODEWORDS;
    simGeo.eccBits = 4;
    simGeo.isBitCountReported = true;
    SSF_ASSERT(SSFNANDSimMemSize(&simGeo) == sizeof(_fspctNandMem));
    SSFNANDSimInit(&_fspctNandSim, _fspctNandMem, sizeof(_fspctNandMem), &simGeo, NULL);
    memset(&geo, 0, sizeof(geo));
    geo.blockCount = FSPC_NAND_BLOCKS;
    geo.pagesPerBlock = FSPC_NAND_PPB;
    geo.pageSize = FSPC_NAND_PAGE;
    geo.spareSize = FSPC_NAND_SPARE;
    geo.codewords = FSPC_NAND_CODEWORDS;
    geo.scrubBits = 2;
    SSF_ASSERT(SSFNANDFormat(&_fspctNand, &_fspctNandSim, &geo, _fspctParts, 1));
    SSF_ASSERT(SSFNANDMount(&_fspctNand, &_fspctNandSim, &geo, _fspctParts, 1));
    isOK = SSFFSPortCheck(SSFNANDGetPart(&_fspctNand, 0), 1u, 0, FSPC_TEST_POLLS, &r);
    _FSPCTExpect("nand, no pages", isOK, &r, SSF_FSPC_OK);
    isOK = SSFFSPortCheck(SSFNANDGetPart(&_fspctNand, 0), 1u, FSPC_TEST_PAGE, FSPC_TEST_POLLS,
                          &r);
    _FSPCTExpect("nand, pages", isOK, &r, SSF_FSPC_OK);
    SSFNANDUnmount(&_fspctNand);
    SSFNANDSimDeInit(&_fspctNandSim);
}
#else
/* --------------------------------------------------------------------------------------------- */
/* NOR: ssffssim with 4 sectors, the check on sectors 1 to 3, through a wrapper with one fault.  */
/* --------------------------------------------------------------------------------------------- */
typedef enum
{
    FSPCT_NONE = 0,
    FSPCT_READ_NO_WAIT,                /* READ during an erase returns the bytes before it */
    FSPCT_PROGRAM_NO_WAIT,             /* PROGRAM during an erase lands before it finishes */
    FSPCT_PAGE_WRAP,                   /* PROGRAM wraps to the page start at a boundary */
    FSPCT_PROGRAM_EXTRA,               /* PROGRAM also clears a bit of the byte after the range */
    FSPCT_ERASE_NEXT,                  /* ERASE_START also erases the next sector */
    FSPCT_BUSY_STUCK,                  /* IS_BUSY always true */
    FSPCT_READ_BLANK,                  /* READ returns 0xFF for one programmed byte */
    FSPCT_READ_IDLE_BUS,               /* READ during an erase returns 0xFF */
    FSPCT_READ_WAIT_SAME,              /* So does one of any sector but the one being erased */
    FSPCT_READ_ROUND,                  /* READ rounds its offset down to 4 */
    FSPCT_READ_SHORT,                  /* READ gives 256 bytes at most */
    FSPCT_READ_OVER,                   /* READ rounds its length up to 4 */
    FSPCT_SPLIT_ONCE,                  /* PROGRAM splits at the first page boundary only */
    FSPCT_DEVICE_UNIT,                 /* The device programs units of 32 bytes, once */
    FSPCT_ERASE_ABORT,                 /* PROGRAM during an erase leaves half of it undone */
    FSPCT_PROGRAM_WAIT_SAME,           /* PROGRAM during an erase of another sector is lost */
    FSPCT_MAX
} FSPCTMode_t;

#define FSPC_TEST_SECTORS (4u)

static SSFFSSim_t _fspctSim;
static uint8_t _fspctMem[FSPC_TEST_SECTORS * SSF_FSPC_SECTOR_SIZE];
static FSPCTMode_t _fspctMode;
static uint8_t _fspctUsed[sizeof(_fspctMem) / 32u];    /* Units of 32 bytes programmed */

/* Finishes an erase in flight, as a port's wait does                                            */
static void _FSPCTWait(void)
{
    while (SSFFSSimIsBusy(&_fspctSim)) {}
}

static bool _FSPCTRead(void *ctx, uint32_t offset, uint8_t *buf, size_t len)
{
    uint32_t at = SSF_FSPC_SECTOR_SIZE + 2u;   /* Port offset the READ_BLANK control spoils */
    bool isSame = ((offset / SSF_FSPC_SECTOR_SIZE) ==
                   (_fspctSim.busyOffset / SSF_FSPC_SECTOR_SIZE));

    if (_fspctSim.isErasing && ((_fspctMode == FSPCT_READ_IDLE_BUS) ||
                                ((_fspctMode == FSPCT_READ_WAIT_SAME) && (isSame == false))))
    {
        memset(buf, 0xff, len);
        return true;
    }
    if (_fspctMode == FSPCT_READ_ROUND) offset -= offset % 4u;
    if (_fspctMode == FSPCT_READ_SHORT) len = SSF_MIN(len, 256u);
    if (_fspctMode == FSPCT_READ_OVER)
    { len = SSF_MIN((len + 3u) & ~(size_t)3u, sizeof(_fspctMem) - offset); }
    if ((_fspctMode == FSPCT_READ_NO_WAIT) && _fspctSim.isErasing)
    {
        memcpy(buf, &_fspctSim.mem[offset], len);
        return true;
    }
    if (SSFFSSimRead(ctx, offset, buf, len) == false) return false;
    if ((_fspctMode == FSPCT_READ_BLANK) && (at >= offset) && ((at - offset) < len) &&
        (buf[at - offset] != 0xffu)) buf[at - offset] = 0xffu;
    return true;
}

static bool _FSPCTProgram(void *ctx, uint32_t offset, const uint8_t *data, size_t len)
{
    size_t first = (offset / FSPC_TEST_PAGE) * FSPC_TEST_PAGE;
    size_t page;
    size_t j;
    uint32_t erasing = _fspctSim.busyOffset;

    if (_fspctMode == FSPCT_NONE) return SSFFSSimProgram(ctx, offset, data, len);
    if (_fspctSim.isErasing && (_fspctMode == FSPCT_PROGRAM_WAIT_SAME) &&
        ((offset / SSF_FSPC_SECTOR_SIZE) != (_fspctSim.busyOffset / SSF_FSPC_SECTOR_SIZE)))
    { return true; }
    if (_fspctSim.isErasing && (_fspctMode == FSPCT_ERASE_ABORT))
    {
        _FSPCTWait();
        memset(&_fspctSim.mem[erasing + (SSF_FSPC_SECTOR_SIZE / 2u)], 0,
               SSF_FSPC_SECTOR_SIZE / 2u);
    }
    if (_fspctMode == FSPCT_DEVICE_UNIT)
    {
        for (j = offset / 32u; j <= ((offset + len - 1u) / 32u); j++)
        {
            if (_fspctUsed[j] != 0) return false;
            _fspctUsed[j] = 1u;
        }
    }
    /* A faulty port writes the memory itself, past the simulator's checks */
    if ((_fspctMode != FSPCT_PROGRAM_NO_WAIT) || (_fspctSim.isErasing == false)) _FSPCTWait();
    for (j = 0; j < len; j++)
    {
        /* A wrapping port puts bytes past the first page boundary back at that page's start */
        page = ((offset + j) / FSPC_TEST_PAGE) * FSPC_TEST_PAGE;
        if ((_fspctMode == FSPCT_PAGE_WRAP) && (page > first))
        { _fspctSim.mem[first + ((offset + j) - page)] &= data[j]; }
        /* One that splits once wraps at the second */
        else if ((_fspctMode == FSPCT_SPLIT_ONCE) && (page > (first + FSPC_TEST_PAGE)))
        { _fspctSim.mem[first + FSPC_TEST_PAGE + ((offset + j) - page)] &= data[j]; }
        else _fspctSim.mem[offset + j] &= data[j];
    }
    if ((_fspctMode == FSPCT_PROGRAM_EXTRA) && ((offset + len) < sizeof(_fspctMem)))
    { _fspctSim.mem[offset + len] &= 0x7fu; }
    return true;
}

static bool _FSPCTEraseStart(void *ctx, uint32_t offset)
{
    if (SSFFSSimEraseStart(ctx, offset) == false) return false;
    memset(&_fspctUsed[offset / 32u], 0, SSF_FSPC_SECTOR_SIZE / 32u);
    if ((_fspctMode == FSPCT_ERASE_NEXT) && ((offset + SSF_FSPC_SECTOR_SIZE) < sizeof(_fspctMem)))
    { memset(&_fspctSim.mem[offset + SSF_FSPC_SECTOR_SIZE], 0xff, SSF_FSPC_SECTOR_SIZE); }
    return true;
}

#if SSF_FSPC_FOR_FSR == 1
static bool _FSPCTIsBusy(void *ctx)
{
    if (_fspctMode == FSPCT_BUSY_STUCK) return true;
    return SSFFSSimIsBusy(ctx);
}
#endif

/* --------------------------------------------------------------------------------------------- */
/* Runs the check once on a fresh simulator: mode, busy polls per erase, page size.              */
/* --------------------------------------------------------------------------------------------- */
static void _FSPCTRun(const char *what, FSPCTMode_t mode, uint32_t busy, uint32_t page,
                      SSFFSPortCheckFail_t expect)
{
    SSFFSPortCheckResult_t r;
    bool isOK;

    SSFFSSimInit(&_fspctSim, _fspctMem, sizeof(_fspctMem), FSPC_TEST_SECTORS, SSF_FSPC_SECTOR_SIZE,
                 SSF_FSPC_PROGRAM_UNIT, NULL);
    SSFFSSimSetEraseBusy(&_fspctSim, busy);
    memset(_fspctUsed, 0, sizeof(_fspctUsed));
    _fspctMode = mode;
    isOK = SSFFSPortCheck(&_fspctSim, 1u, page, FSPC_TEST_POLLS, &r);
    _fspctMode = FSPCT_NONE;
    _FSPCTExpect(what, isOK, &r, expect);
    _FSPCTWait();
    SSFFSSimDeInit(&_fspctSim);
}

static void _FSPCTRunAll(void)
{
    /* Passes: erases at once and in flight, with and without pages */
    _FSPCTRun("sim, at once, no pages", FSPCT_NONE, 0, 0, SSF_FSPC_OK);
    _FSPCTRun("sim, at once, pages", FSPCT_NONE, 0, FSPC_TEST_PAGE, SSF_FSPC_OK);
    _FSPCTRun("sim, in flight, no pages", FSPCT_NONE, 5u, 0, SSF_FSPC_OK);
    _FSPCTRun("sim, in flight, pages", FSPCT_NONE, 5u, FSPC_TEST_PAGE, SSF_FSPC_OK);

    /* Controls: each fault fails its check */
    _FSPCTRun("control: read does not wait", FSPCT_READ_NO_WAIT, 5u, FSPC_TEST_PAGE,
              FSPC_TEST_EARLY_READ);
    _FSPCTRun("control: program does not wait", FSPCT_PROGRAM_NO_WAIT, 5u, FSPC_TEST_PAGE,
              SSF_FSPC_PROGRAM_NO_WAIT);
    _FSPCTRun("control: page wrap", FSPCT_PAGE_WRAP, 5u, FSPC_TEST_PAGE, SSF_FSPC_MISMATCH);
    _FSPCTRun("control: program past range", FSPCT_PROGRAM_EXTRA, 5u, FSPC_TEST_PAGE,
              SSF_FSPC_MISMATCH);
    _FSPCTRun("control: erase of the next sector", FSPCT_ERASE_NEXT, 5u, FSPC_TEST_PAGE,
              SSF_FSPC_DISTURBED);
#if SSF_FSPC_FOR_FSR == 1
    _FSPCTRun("control: busy stuck", FSPCT_BUSY_STUCK, 5u, FSPC_TEST_PAGE, SSF_FSPC_IDLE_BUSY);
#endif
    _FSPCTRun("control: one byte read blank", FSPCT_READ_BLANK, 5u, FSPC_TEST_PAGE,
              SSF_FSPC_MISMATCH);
    _FSPCTRun("control: read of an idle bus", FSPCT_READ_IDLE_BUS, 5u, FSPC_TEST_PAGE,
              FSPC_TEST_IDLE_BUS);
    _FSPCTRun("control: read waits for one sector", FSPCT_READ_WAIT_SAME, 5u, FSPC_TEST_PAGE,
              SSF_FSPC_READ_NO_WAIT);
    _FSPCTRun("control: read rounds its offset", FSPCT_READ_ROUND, 5u, FSPC_TEST_PAGE,
              SSF_FSPC_MISMATCH);
    _FSPCTRun("control: read past its buffer", FSPCT_READ_OVER, 5u, FSPC_TEST_PAGE,
              SSF_FSPC_READ_OVERRUN);
    /* Seen only by a call longer than 256 bytes, or over two pages */
    if (SSF_FSPC_BUF_SIZE > (2u * FSPC_TEST_PAGE))
    {
        _FSPCTRun("control: long read cut short", FSPCT_READ_SHORT, 5u, FSPC_TEST_PAGE,
                  SSF_FSPC_NOT_BLANK);
        _FSPCTRun("control: program split once", FSPCT_SPLIT_ONCE, 5u, FSPC_TEST_PAGE,
                  SSF_FSPC_MISMATCH);
    }
    _FSPCTRun("control: larger device unit", FSPCT_DEVICE_UNIT, 5u, FSPC_TEST_PAGE,
              SSF_FSPC_PROGRAM);
    _FSPCTRun("control: program aborts the erase", FSPCT_ERASE_ABORT, 5u, FSPC_TEST_PAGE,
              SSF_FSPC_NOT_BLANK);
    _FSPCTRun("control: program waits for one", FSPCT_PROGRAM_WAIT_SAME, 5u, FSPC_TEST_PAGE,
              SSF_FSPC_PROGRAM_NO_WAIT);
}
#endif /* FSPC_TEST_NAND */

int main(void)
{
    _FSPCTRunAll();
    printf("fsportcheck, %s, %s macros, sector %lu, unit %lu: %s\n",
           FSPC_TEST_NAND ? "nand" : "nor", SSF_FSPC_FOR_FSR ? "SSF_FSR_PORT_" : "SSF_FS_PORT_",
           (unsigned long)SSF_FSPC_SECTOR_SIZE, (unsigned long)SSF_FSPC_PROGRAM_UNIT,
           (_fspctFailures == 0) ? "PASS" : "FAIL");
    return (_fspctFailures == 0) ? 0 : 1;
}
