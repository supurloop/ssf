/* --------------------------------------------------------------------------------------------- */
/* Small System Framework                                                                        */
/*                                                                                               */
/* fsportcheck.c                                                                                 */
/* Checks an ssffs or ssffsr port on real flash (spec T14). Build it as the module is built,     */
/* with the same options and port macros; with SSF_FSPC_FOR_FSR 1 it checks the SSF_FSR_PORT_    */
/* macros at ssffsr's geometry, else the SSF_FS_PORT_ macros at ssffs's, whose erase returns     */
/* when it is done: no IS_BUSY, and what follows an erase needs no wait.                         */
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
#include <string.h>
#include "ssfport.h"
#include "fsportcheck.h"

/* --------------------------------------------------------------------------------------------- */
/* Module defines                                                                                */
/* --------------------------------------------------------------------------------------------- */
#ifndef SSF_FSPC_FOR_FSR
#define SSF_FSPC_FOR_FSR (0u)
#endif

#if SSF_FSPC_FOR_FSR == 1
#define SSF_FSPC_SECTOR_SIZE ((uint32_t)SSF_FSR_SECTOR_SIZE)
#define SSF_FSPC_PROGRAM_UNIT ((uint32_t)SSF_FSR_PROGRAM_UNIT)
#if !defined(SSF_FSR_PORT_READ) || !defined(SSF_FSR_PORT_PROGRAM) || \
    !defined(SSF_FSR_PORT_ERASE_START) || !defined(SSF_FSR_PORT_IS_BUSY)
#error Define the four SSF_FSR_PORT_ macros, as for ssffsr on the target.
#endif
#define SSF_FSPC_READ(ctx, offset, buf, len) SSF_FSR_PORT_READ(ctx, offset, buf, len)
#define SSF_FSPC_PROGRAM(ctx, offset, data, len) SSF_FSR_PORT_PROGRAM(ctx, offset, data, len)
#define SSF_FSPC_ERASE_START(ctx, offset) SSF_FSR_PORT_ERASE_START(ctx, offset)
#define SSF_FSPC_IS_BUSY(ctx) SSF_FSR_PORT_IS_BUSY(ctx)
#else
#define SSF_FSPC_SECTOR_SIZE ((uint32_t)SSF_FS_SECTOR_SIZE)
#define SSF_FSPC_PROGRAM_UNIT ((uint32_t)SSF_FS_PROGRAM_UNIT)
#if !defined(SSF_FS_PORT_READ) || !defined(SSF_FS_PORT_PROGRAM) || \
    !defined(SSF_FS_PORT_ERASE)
#error Define the three SSF_FS_PORT_ macros, as for ssffs on the target.
#endif
#define SSF_FSPC_READ(ctx, offset, buf, len) SSF_FS_PORT_READ(ctx, offset, buf, len)
#define SSF_FSPC_PROGRAM(ctx, offset, data, len) SSF_FS_PORT_PROGRAM(ctx, offset, data, len)
#define SSF_FSPC_ERASE_START(ctx, offset) SSF_FS_PORT_ERASE(ctx, offset)
#define SSF_FSPC_IS_BUSY(ctx) ((void)(ctx), false)
#endif

/* Most bytes read or programmed per port call; a multiple of the program unit that divides the  */
/* sector. More than two device pages, or a program split wrongly at the second is not seen      */
#ifndef SSF_FSPC_BUF_SIZE
#if ((SSF_FSPC_FOR_FSR == 1) && (SSF_FSR_SECTOR_SIZE < 1024)) || \
    ((SSF_FSPC_FOR_FSR == 0) && (SSF_FS_SECTOR_SIZE < 1024))
#define SSF_FSPC_BUF_SIZE (256u)
#else
#define SSF_FSPC_BUF_SIZE (1024u)
#endif
#endif
#if ((SSF_FSPC_BUF_SIZE % 16u) != 0) || (SSF_FSPC_BUF_SIZE < 32u)
#error SSF_FSPC_BUF_SIZE must be a multiple of 16, at least 32.
#endif

#define SSF_FSPC_SECTORS (3u)          /* Scratch sectors: a middle one and its neighbours */
#define SSF_FSPC_SENTINEL (1u)         /* Pattern pass of the neighbour sectors */

/* Patterns of the middle sector, one per step                                                   */
#define SSF_FSPC_RUNS (2u)
#define SSF_FSPC_FILL_READ (3u)
#define SSF_FSPC_FILL_PROGRAM (4u)
#define SSF_FSPC_LATE (5u)

#define SSF_FSPC_GUARD (8u)            /* Bytes on each side of the read buffer no READ may write */
#define SSF_FSPC_GUARD_BYTE (0xa7u)

typedef struct
{
    void *ctx;
    uint32_t base;                     /* Port offset of the first scratch sector */
    uint32_t pageSize;                 /* 0: no page boundaries checked */
    uint32_t run;                      /* Length of a run across a page boundary */
    uint32_t pollMax;
    SSFFSPortCheckResult_t *result;
    uint8_t raw[SSF_FSPC_BUF_SIZE + (2u * SSF_FSPC_GUARD)];
    uint8_t *buf;                      /* In raw, after the guard */
    uint8_t data[SSF_FSPC_BUF_SIZE];
} SSFFSPortCheck_t;

/* --------------------------------------------------------------------------------------------- */
/* Returns the pattern byte of pass at port offset offset; never the same at two passes.         */
/* --------------------------------------------------------------------------------------------- */
static uint8_t _SSFFSPortCheckPattern(uint8_t pass, uint32_t offset)
{
    return (uint8_t)((offset * 151u) + ((offset >> 8) * 7u) + (pass * 61u) + 0x5au);
}

/* --------------------------------------------------------------------------------------------- */
/* Records the first failure; returns false.                                                     */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFFSPortCheckFail(SSFFSPortCheck_t *pc, SSFFSPortCheckFail_t fail, uint32_t offset)
{
    SSF_REQUIRE(pc != NULL);

    pc->result->fail = fail;
    pc->result->offset = offset;
    return false;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns the port offset of byte at of scratch sector k.                                       */
/* --------------------------------------------------------------------------------------------- */
static uint32_t _SSFFSPortCheckAt(const SSFFSPortCheck_t *pc, uint8_t k, uint32_t at)
{
    return pc->base + ((uint32_t)k * SSF_FSPC_SECTOR_SIZE) + at;
}

/* --------------------------------------------------------------------------------------------- */
/* Polls IS_BUSY until false, at most pollMax times. Returns false on a timeout.                 */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFFSPortCheckWait(SSFFSPortCheck_t *pc, uint32_t offset)
{
    uint32_t polls;

    SSF_REQUIRE(pc != NULL);

    for (polls = 0; SSF_FSPC_IS_BUSY(pc->ctx); polls++)
    {
        if (polls >= pc->pollMax)
        { return _SSFFSPortCheckFail(pc, SSF_FSPC_ERASE_TIMEOUT, offset); }
    }
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Starts the erase of scratch sector k; waits for it if isWait. Returns false on a failure.     */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFFSPortCheckErase(SSFFSPortCheck_t *pc, uint8_t k, bool isWait)
{
    uint32_t offset = _SSFFSPortCheckAt(pc, k, 0);

    SSF_REQUIRE(pc != NULL);

    if (SSF_FSPC_ERASE_START(pc->ctx, offset) == false)
    { return _SSFFSPortCheckFail(pc, SSF_FSPC_ERASE_START, offset); }
    return (isWait == false) || _SSFFSPortCheckWait(pc, offset);
}

/* --------------------------------------------------------------------------------------------- */
/* Programs len bytes of pattern pass at port offset offset. Returns false on a failure.         */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFFSPortCheckProgram(SSFFSPortCheck_t *pc, uint8_t pass, uint32_t offset,
                                   uint32_t len)
{
    uint32_t n;
    uint32_t j;

    SSF_REQUIRE(pc != NULL);
    SSF_REQUIRE(((offset % SSF_FSPC_PROGRAM_UNIT) == 0) && ((len % SSF_FSPC_PROGRAM_UNIT) == 0));

    while (len > 0)
    {
        n = SSF_MIN(len, (uint32_t)SSF_FSPC_BUF_SIZE);
        for (j = 0; j < n; j++) pc->data[j] = _SSFFSPortCheckPattern(pass, offset + j);
        if (SSF_FSPC_PROGRAM(pc->ctx, offset, pc->data, n) == false)
        { return _SSFFSPortCheckFail(pc, SSF_FSPC_PROGRAM, offset); }
        offset += n;
        len -= n;
    }
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if byte at of the middle sector is in a program of the runs step.                */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFFSPortCheckIsRun(const SSFFSPortCheck_t *pc, uint32_t at)
{
    uint32_t start;

    SSF_REQUIRE(pc != NULL);

    /* The first and last program units */
    if ((at < SSF_FSPC_PROGRAM_UNIT) || (at >= (SSF_FSPC_SECTOR_SIZE - SSF_FSPC_PROGRAM_UNIT)))
    { return true; }
    /* No pages: one run in the middle */
    if (pc->pageSize == 0)
    {
        start = (SSF_FSPC_SECTOR_SIZE / 2u) - (pc->run / 2u);
        start -= start % SSF_FSPC_PROGRAM_UNIT;
        return (at >= start) && (at < (start + pc->run));
    }
    /* A run across each page boundary, half on each side */
    start = ((at + (pc->run / 2u)) / pc->pageSize) * pc->pageSize;
    if ((start == 0) || (start >= SSF_FSPC_SECTOR_SIZE)) return false;
    start -= pc->run / 2u;
    return (at >= start) && (at < (start + pc->run));
}

/* --------------------------------------------------------------------------------------------- */
/* Programs the runs step in the middle sector: the first and last program units, and a run      */
/* across each page boundary (or one in the middle). Returns false on a failure.                 */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFFSPortCheckRuns(SSFFSPortCheck_t *pc)
{
    uint32_t start;
    uint32_t b;

    SSF_REQUIRE(pc != NULL);

    if ((_SSFFSPortCheckProgram(pc, SSF_FSPC_RUNS, _SSFFSPortCheckAt(pc, 1u, 0),
                                SSF_FSPC_PROGRAM_UNIT) == false) ||
        (_SSFFSPortCheckProgram(pc, SSF_FSPC_RUNS,
                                _SSFFSPortCheckAt(pc, 1u, SSF_FSPC_SECTOR_SIZE -
                                                          SSF_FSPC_PROGRAM_UNIT),
                                SSF_FSPC_PROGRAM_UNIT) == false)) return false;
    if (pc->pageSize == 0)
    {
        start = (SSF_FSPC_SECTOR_SIZE / 2u) - (pc->run / 2u);
        start -= start % SSF_FSPC_PROGRAM_UNIT;
        return _SSFFSPortCheckProgram(pc, SSF_FSPC_RUNS, _SSFFSPortCheckAt(pc, 1u, start), pc->run);
    }
    for (b = pc->pageSize; b < SSF_FSPC_SECTOR_SIZE; b += pc->pageSize)
    {
        if (_SSFFSPortCheckProgram(pc, SSF_FSPC_RUNS, _SSFFSPortCheckAt(pc, 1u, b - (pc->run / 2u)),
                                   pc->run) == false) return false;
    }
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Reads len bytes at byte at of scratch sector k and checks each against what it should hold:   */
/* blank (pass 0), the pattern of pass, or (isRuns) the runs step. fail is the outcome for a     */
/* wrong byte that should be programmed; one that should be blank gives notBlank. A byte READ    */
/* leaves alone, or one it writes outside buf, fails too. Returns false on a failure.            */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFFSPortCheckRead(SSFFSPortCheck_t *pc, uint8_t k, uint8_t pass, bool isRuns,
                                uint32_t at, uint32_t len, SSFFSPortCheckFail_t fail,
                                SSFFSPortCheckFail_t notBlank)
{
    uint32_t offset;
    uint32_t j;
    uint8_t want;
    bool isSet;

    SSF_REQUIRE(pc != NULL);
    SSF_REQUIRE(len <= SSF_FSPC_BUF_SIZE);

    offset = _SSFFSPortCheckAt(pc, k, at);
    memset(pc->raw, SSF_FSPC_GUARD_BYTE, sizeof(pc->raw));
    /* Bytes READ does not write are wrong, whatever is wanted */
    for (j = 0; j < len; j++)
    { pc->buf[j] = (uint8_t)~((pass != 0) ? _SSFFSPortCheckPattern(pass, offset + j) : 0xffu); }
    if (SSF_FSPC_READ(pc->ctx, offset, pc->buf, len) == false)
    { return _SSFFSPortCheckFail(pc, SSF_FSPC_READ, offset); }
    for (j = 0; j < len; j++)
    {
        isSet = (pass != 0) && ((isRuns == false) || _SSFFSPortCheckIsRun(pc, at + j));
        want = isSet ? _SSFFSPortCheckPattern(pass, offset + j) : 0xffu;
        if (pc->buf[j] != want)
        { return _SSFFSPortCheckFail(pc, isSet ? fail : notBlank, offset + j); }
    }
    for (j = 0; j < SSF_FSPC_GUARD; j++)
    {
        if ((pc->raw[j] != SSF_FSPC_GUARD_BYTE) || (pc->buf[len + j] != SSF_FSPC_GUARD_BYTE))
        { return _SSFFSPortCheckFail(pc, SSF_FSPC_READ_OVERRUN, offset); }
    }
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Checks scratch sector k from byte at to its end, as _SSFFSPortCheckRead does; its first       */
/* SSF_FSPC_BUF_SIZE bytes only if isHead. Returns false on a failure.                           */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFFSPortCheckVerify(SSFFSPortCheck_t *pc, uint8_t k, uint8_t pass, bool isRuns,
                                  bool isHead, SSFFSPortCheckFail_t fail,
                                  SSFFSPortCheckFail_t notBlank)
{
    uint32_t end = isHead ? (uint32_t)SSF_FSPC_BUF_SIZE : SSF_FSPC_SECTOR_SIZE;
    uint32_t at;

    SSF_REQUIRE(pc != NULL);

    for (at = 0; at < end; at += SSF_FSPC_BUF_SIZE)
    {
        if (_SSFFSPortCheckRead(pc, k, pass, isRuns, at, SSF_FSPC_BUF_SIZE, fail, notBlank) ==
            false) return false;
    }
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Checks scratch sector k holds what a program of its first SSF_FSPC_BUF_SIZE bytes during an   */
/* erase of the middle sector leaves, and is blank after them. Returns false on a failure.       */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFFSPortCheckLate(SSFFSPortCheck_t *pc, uint8_t k)
{
    uint32_t at;

    SSF_REQUIRE(pc != NULL);

    if (_SSFFSPortCheckVerify(pc, k, SSF_FSPC_LATE, false, true, SSF_FSPC_PROGRAM_NO_WAIT,
                              SSF_FSPC_PROGRAM_NO_WAIT) == false) return false;
    for (at = SSF_FSPC_BUF_SIZE; at < SSF_FSPC_SECTOR_SIZE; at += SSF_FSPC_BUF_SIZE)
    {
        if (_SSFFSPortCheckRead(pc, k, 0, false, at, SSF_FSPC_BUF_SIZE, SSF_FSPC_NOT_BLANK,
                                SSF_FSPC_NOT_BLANK) == false) return false;
    }
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Fills the blank middle sector with pattern pass: its first two program units in a call each,  */
/* as two records side by side are written, then the rest. Returns false on a failure.           */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFFSPortCheckFill(SSFFSPortCheck_t *pc, uint8_t pass)
{
    uint32_t offset = _SSFFSPortCheckAt(pc, 1u, 0);

    return _SSFFSPortCheckProgram(pc, pass, offset, SSF_FSPC_PROGRAM_UNIT) &&
           _SSFFSPortCheckProgram(pc, pass, offset + SSF_FSPC_PROGRAM_UNIT,
                                  SSF_FSPC_PROGRAM_UNIT) &&
           _SSFFSPortCheckProgram(pc, pass, offset + (2u * SSF_FSPC_PROGRAM_UNIT),
                                  SSF_FSPC_SECTOR_SIZE - (2u * SSF_FSPC_PROGRAM_UNIT)) &&
           _SSFFSPortCheckVerify(pc, 1u, pass, false, false, SSF_FSPC_MISMATCH,
                                 SSF_FSPC_MISMATCH);
}

/* --------------------------------------------------------------------------------------------- */
/* Checks the neighbour sectors still hold the sentinel. Returns false on a failure.             */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFFSPortCheckNeighbours(SSFFSPortCheck_t *pc)
{
    return _SSFFSPortCheckVerify(pc, 0, SSF_FSPC_SENTINEL, false, false, SSF_FSPC_DISTURBED,
                                 SSF_FSPC_DISTURBED) &&
           _SSFFSPortCheckVerify(pc, 2u, SSF_FSPC_SENTINEL, false, false, SSF_FSPC_DISTURBED,
                                 SSF_FSPC_DISTURBED);
}

/* --------------------------------------------------------------------------------------------- */
/* Reads small and odd pieces of scratch sector 0, blank (pass 0) or holding pattern pass.       */
/* Returns false on a failure.                                                                   */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFFSPortCheckOddReads(SSFFSPortCheck_t *pc, uint8_t pass)
{
    static const uint32_t ats[] = { 1u, 5u, (SSF_FSPC_SECTOR_SIZE / 2u) + 3u,
                                    SSF_FSPC_SECTOR_SIZE - 7u, SSF_FSPC_SECTOR_SIZE - 1u };
    static const uint8_t lens[] = { 1u, 7u, 13u, 7u, 1u };
    SSFFSPortCheckFail_t fail = (pass == 0) ? SSF_FSPC_NOT_BLANK : SSF_FSPC_MISMATCH;
    uint8_t i;

    SSF_REQUIRE(pc != NULL);

    for (i = 0; i < (uint8_t)(sizeof(lens) / sizeof(lens[0])); i++)
    {
        if (_SSFFSPortCheckRead(pc, 0, pass, false, ats[i], lens[i], fail, fail) == false)
        { return false; }
    }
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Checks the port on scratch sectors firstSector to firstSector + 2 of ctx, which it erases and */
/* programs. pageSize is the device's program page (a run crosses each boundary); 0 if none.     */
/* pollMax bounds the IS_BUSY polls of one erase. Returns true if every check passed; the first  */
/* failure, if any, is in *resultOut.                                                            */
/* --------------------------------------------------------------------------------------------- */
bool SSFFSPortCheck(void *ctx, uint16_t firstSector, uint32_t pageSize, uint32_t pollMax,
                    SSFFSPortCheckResult_t *resultOut)
{
    static SSFFSPortCheck_t pc;
    uint8_t k;

    SSF_REQUIRE(resultOut != NULL);
    SSF_REQUIRE((pageSize == 0) || (((pageSize % SSF_FSPC_PROGRAM_UNIT) == 0) &&
                                    (pageSize >= (2u * SSF_FSPC_PROGRAM_UNIT)) &&
                                    (pageSize <= SSF_FSPC_SECTOR_SIZE)));
    SSF_REQUIRE((SSF_FSPC_SECTOR_SIZE % SSF_FSPC_BUF_SIZE) == 0);

    memset(&pc, 0, sizeof(pc));
    pc.ctx = ctx;
    pc.buf = &pc.raw[SSF_FSPC_GUARD];
    pc.base = (uint32_t)firstSector * SSF_FSPC_SECTOR_SIZE;
    pc.pageSize = pageSize;
    pc.run = (pageSize == 0) ? (uint32_t)SSF_FSPC_BUF_SIZE :
             SSF_MIN(pageSize, (uint32_t)SSF_FSPC_BUF_SIZE);
    pc.run -= pc.run % (2u * SSF_FSPC_PROGRAM_UNIT);
    pc.pollMax = pollMax;
    pc.result = resultOut;
    resultOut->fail = SSF_FSPC_OK;
    resultOut->offset = 0;

    /* Idle: no erase in flight */
    if (SSF_FSPC_IS_BUSY(ctx)) return _SSFFSPortCheckFail(&pc, SSF_FSPC_IDLE_BUSY, pc.base);

    /* K1: each sector erased reads blank, whole and in small odd pieces */
    for (k = 0; k < SSF_FSPC_SECTORS; k++)
    {
        if ((_SSFFSPortCheckErase(&pc, k, true) == false) ||
            (_SSFFSPortCheckVerify(&pc, k, 0, false, false, SSF_FSPC_NOT_BLANK,
                                   SSF_FSPC_NOT_BLANK) == false)) return false;
    }
    if (_SSFFSPortCheckOddReads(&pc, 0) == false) return false;

    /* K3: the neighbours hold a sentinel from here on */
    for (k = 0; k < SSF_FSPC_SECTORS; k += 2u)
    {
        if ((_SSFFSPortCheckProgram(&pc, SSF_FSPC_SENTINEL, _SSFFSPortCheckAt(&pc, k, 0),
                                    SSF_FSPC_SECTOR_SIZE) == false) ||
            (_SSFFSPortCheckVerify(&pc, k, SSF_FSPC_SENTINEL, false, false, SSF_FSPC_MISMATCH,
                                   SSF_FSPC_MISMATCH) == false)) return false;
    }

    /* Small odd pieces of programmed bytes too: a READ that rounds its offset shows only there */
    if (_SSFFSPortCheckOddReads(&pc, SSF_FSPC_SENTINEL) == false) return false;

    /* K2: program units and runs across page boundaries read back, nothing else changed */
    if ((_SSFFSPortCheckRuns(&pc) == false) ||
        (_SSFFSPortCheckVerify(&pc, 1u, SSF_FSPC_RUNS, true, false, SSF_FSPC_MISMATCH,
                               SSF_FSPC_DISTURBED) == false) ||
        (_SSFFSPortCheckNeighbours(&pc) == false)) return false;

    /* K3: an erase of the middle sector leaves its neighbours */
    if ((_SSFFSPortCheckErase(&pc, 1u, true) == false) ||
        (_SSFFSPortCheckVerify(&pc, 1u, 0, false, false, SSF_FSPC_NOT_BLANK,
                               SSF_FSPC_NOT_BLANK) == false) ||
        (_SSFFSPortCheckNeighbours(&pc) == false)) return false;

    /* K4: a read at once after ERASE_START waits for the erase: of the sector being erased, then */
    /* of another, as most reads of the module are                                               */
    for (k = 0; k < 2u; k++)
    {
        if ((_SSFFSPortCheckFill(&pc, SSF_FSPC_FILL_READ) == false) ||
            (_SSFFSPortCheckErase(&pc, 1u, false) == false) ||
            (_SSFFSPortCheckVerify(&pc, (k == 0) ? 1u : 0u, (k == 0) ? 0u : SSF_FSPC_SENTINEL,
                                   false, true, SSF_FSPC_READ_NO_WAIT,
                                   SSF_FSPC_READ_NO_WAIT) == false) ||
            (_SSFFSPortCheckWait(&pc, _SSFFSPortCheckAt(&pc, 1u, 0)) == false) ||
            (_SSFFSPortCheckVerify(&pc, 1u, 0, false, false, SSF_FSPC_NOT_BLANK,
                                   SSF_FSPC_NOT_BLANK) == false)) return false;
    }

    /* K4: a program at once after ERASE_START waits for the erase, survives it, leaves it whole */
    if ((_SSFFSPortCheckFill(&pc, SSF_FSPC_FILL_PROGRAM) == false) ||
        (_SSFFSPortCheckErase(&pc, 1u, false) == false) ||
        (_SSFFSPortCheckProgram(&pc, SSF_FSPC_LATE, _SSFFSPortCheckAt(&pc, 1u, 0),
                                SSF_FSPC_BUF_SIZE) == false) ||
        (_SSFFSPortCheckWait(&pc, _SSFFSPortCheckAt(&pc, 1u, 0)) == false) ||
        (_SSFFSPortCheckLate(&pc, 1u) == false) ||
        (_SSFFSPortCheckNeighbours(&pc) == false)) return false;

    /* K4: so does a program of another sector */
    if ((_SSFFSPortCheckErase(&pc, 2u, true) == false) ||
        (_SSFFSPortCheckErase(&pc, 1u, true) == false) ||
        (_SSFFSPortCheckFill(&pc, SSF_FSPC_FILL_PROGRAM) == false) ||
        (_SSFFSPortCheckErase(&pc, 1u, false) == false) ||
        (_SSFFSPortCheckProgram(&pc, SSF_FSPC_LATE, _SSFFSPortCheckAt(&pc, 2u, 0),
                                SSF_FSPC_BUF_SIZE) == false) ||
        (_SSFFSPortCheckWait(&pc, _SSFFSPortCheckAt(&pc, 1u, 0)) == false) ||
        (_SSFFSPortCheckLate(&pc, 2u) == false) ||
        (_SSFFSPortCheckVerify(&pc, 1u, 0, false, false, SSF_FSPC_NOT_BLANK,
                               SSF_FSPC_NOT_BLANK) == false)) return false;

    /* Left erased; no erase in flight */
    for (k = 0; k < SSF_FSPC_SECTORS; k++)
    { if (_SSFFSPortCheckErase(&pc, k, true) == false) return false; }
    if (SSF_FSPC_IS_BUSY(ctx)) return _SSFFSPortCheckFail(&pc, SSF_FSPC_IDLE_BUSY, pc.base);
    return true;
}
