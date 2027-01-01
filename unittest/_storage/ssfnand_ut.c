/* --------------------------------------------------------------------------------------------- */
/* Small System Framework                                                                        */
/*                                                                                               */
/* ssfnand_ut.c                                                                                  */
/* Provides unit tests for the NAND-to-NOR layer.                                                */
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
#include "ssfnand.h"
#include "ssfcrc32.h"
#include "ssfnandsim.h"

#if SSF_CONFIG_NAND_UNIT_TEST == 1

/* --------------------------------------------------------------------------------------------- */
/* Defines                                                                                       */
/* --------------------------------------------------------------------------------------------- */
#define SSF_NAND_UT_BLOCKS   (16u)
#define SSF_NAND_UT_PPB      (8u)
#define SSF_NAND_UT_PAGE     (512u)
#define SSF_NAND_UT_SPARE    (16u)
#define SSF_NAND_UT_PAYLOAD  (SSF_NAND_UT_PAGE - SSF_NAND_HEADER_SIZE)
#define SSF_NAND_UT_RUNS     (SSF_NAND_UT_PPB - SSF_NAND_START_PAGES) /* Programs a sector takes */
#define SSF_NAND_UT_MEM_SIZE ((SSF_NAND_UT_BLOCKS * SSF_NAND_UT_PPB * \
                               (SSF_NAND_UT_PAGE + SSF_NAND_UT_SPARE + 1u)) + \
                              (SSF_NAND_UT_BLOCKS * 3u))

#if (SSF_NAND_MAX_BLOCKS < 16u) || (SSF_NAND_MAX_PAGES_PER_BLOCK < 8u) || \
    (SSF_NAND_MAX_PAGE_SIZE < 512u) || (SSF_NAND_MAX_SPARE_SIZE < 16u) || \
    (SSF_NAND_MAX_SECTORS < 6u) || (SSF_NAND_MAX_PARTS < 2u)
#error The ssfnand unit test needs 16 blocks of 8 pages of 512 + 16 bytes, 6 sectors, 2 partitions.
#endif

/* Partition 0: 4 sectors of 1 KB; partition 1: 2 sectors of 480 B */
#define SSF_NAND_UT_P0_SECTORS (4u)
#define SSF_NAND_UT_P0_SIZE    (1024u)
#define SSF_NAND_UT_P1_SECTORS (2u)
#define SSF_NAND_UT_P1_SIZE    (480u)
#define SSF_NAND_UT_SECTORS    (SSF_NAND_UT_P0_SECTORS + SSF_NAND_UT_P1_SECTORS)
#define SSF_NAND_UT_P0_BYTES   (SSF_NAND_UT_P0_SECTORS * SSF_NAND_UT_P0_SIZE)
#define SSF_NAND_UT_BYTES      (SSF_NAND_UT_P0_BYTES + \
                                (SSF_NAND_UT_P1_SECTORS * SSF_NAND_UT_P1_SIZE))
#define SSF_NAND_UT_NONE       (0xffffu)
#define SSF_NAND_UT_PIECE      (24u)           /* Bytes of one read of a check */
#define SSF_NAND_UT_HOSTILE    (1000u)         /* Crafted devices tried */

/* Byte offsets of the fields of a page header */
#define SSF_NAND_UT_AT_KIND    (5u)
#define SSF_NAND_UT_AT_SECTOR  (6u)
#define SSF_NAND_UT_AT_SEQ     (8u)
#define SSF_NAND_UT_AT_OFFSET  (16u)
#define SSF_NAND_UT_AT_LEN     (20u)
#define SSF_NAND_UT_AT_CRC     (28u)
#define SSF_NAND_UT_KIND_START (0x5au)
#define SSF_NAND_UT_KIND_DATA  (0xa5u)

/* --------------------------------------------------------------------------------------------- */
/* Unit test data                                                                                */
/* --------------------------------------------------------------------------------------------- */
static SSFNANDSim_t _ssfNANDUTSim;
static uint8_t _ssfNANDUTSimMem[SSF_NAND_UT_MEM_SIZE];
static SSFNANDSim_t _ssfNANDUTSimKept;
static uint8_t _ssfNANDUTSimMemKept[SSF_NAND_UT_MEM_SIZE];
static uint32_t _ssfNANDUTEraseCounts[SSF_NAND_UT_BLOCKS];
static SSFNAND_t _ssfNANDUT;
static const SSFNANDGeometry_t _ssfNANDUTGeo = { SSF_NAND_UT_BLOCKS, SSF_NAND_UT_PPB,
                                                 SSF_NAND_UT_PAGE, SSF_NAND_UT_SPARE, 5u };
static const SSFNANDPartConfig_t _ssfNANDUTParts[2] =
{
    { SSF_NAND_UT_P0_SECTORS, SSF_NAND_UT_P0_SIZE },
    { SSF_NAND_UT_P1_SECTORS, SSF_NAND_UT_P1_SIZE }
};

/* What each byte of the two partitions may read: its value, another one, or no answer */
static uint8_t _ssfNANDUTNow[SSF_NAND_UT_BYTES];
static uint8_t _ssfNANDUTOther[SSF_NAND_UT_BYTES];
static bool _ssfNANDUTHasOther[SSF_NAND_UT_BYTES];
static bool _ssfNANDUTMayFail[SSF_NAND_UT_BYTES];
static bool _ssfNANDUTIsWritten[SSF_NAND_UT_BYTES];
static bool _ssfNANDUTIsLoose;         /* Reads of this session may fail anywhere */
static uint8_t _ssfNANDUTBuf[SSF_NAND_UT_P0_BYTES];
static uint8_t _ssfNANDUTPage[SSF_NAND_UT_PAGE];
static uint8_t _ssfNANDUTSpare[SSF_NAND_UT_SPARE];
static uint32_t _ssfNANDUTRand = 1u;
static bool _ssfNANDUTIsPutWrong;      /* The next crafted page gets a CRC that does not hold */

/* --------------------------------------------------------------------------------------------- */
/* Returns the next of a fixed row of numbers.                                                   */
/* --------------------------------------------------------------------------------------------- */
static uint32_t _SSFNANDUTNext(void)
{
    _ssfNANDUTRand = (_ssfNANDUTRand * 1664525ul) + 1013904223ul;
    return _ssfNANDUTRand >> 8;
}

/* --------------------------------------------------------------------------------------------- */
/* Starts the simulator on a blank device; factory bad blocks and faults are set after it.       */
/* --------------------------------------------------------------------------------------------- */
static void _SSFNANDUTSimInit(void)
{
    SSFNANDSimGeometry_t geo;

    memset(&geo, 0, sizeof(geo));
    geo.blockCount = SSF_NAND_UT_BLOCKS;
    geo.pagesPerBlock = SSF_NAND_UT_PPB;
    geo.pageSize = SSF_NAND_UT_PAGE;
    geo.spareSize = SSF_NAND_UT_SPARE;
    geo.codewords = 1u;
    geo.eccBits = 1u;
    geo.bbmOffset = 5u;
    geo.isBitCountReported = true;
    if (_ssfNANDUTSim.magic != 0) SSFNANDSimDeInit(&_ssfNANDUTSim);
    memset(&_ssfNANDUTSim, 0, sizeof(_ssfNANDUTSim));
    memset(_ssfNANDUTEraseCounts, 0, sizeof(_ssfNANDUTEraseCounts));
    SSFNANDSimInit(&_ssfNANDUTSim, _ssfNANDUTSimMem, sizeof(_ssfNANDUTSimMem), &geo,
                   _ssfNANDUTEraseCounts);
}

/* --------------------------------------------------------------------------------------------- */
/* Keeps the simulator's device, and puts it back.                                               */
/* --------------------------------------------------------------------------------------------- */
static void _SSFNANDUTKeep(bool isBack)
{
    if (isBack)
    {
        memcpy(&_ssfNANDUTSim, &_ssfNANDUTSimKept, sizeof(_ssfNANDUTSim));
        memcpy(_ssfNANDUTSimMem, _ssfNANDUTSimMemKept, sizeof(_ssfNANDUTSimMem));
    }
    else
    {
        memcpy(&_ssfNANDUTSimKept, &_ssfNANDUTSim, sizeof(_ssfNANDUTSim));
        memcpy(_ssfNANDUTSimMemKept, _ssfNANDUTSimMem, sizeof(_ssfNANDUTSimMem));
    }
}

static bool _SSFNANDUTMount(void)
{
    return SSFNANDMount(&_ssfNANDUT, &_ssfNANDUTSim, &_ssfNANDUTGeo, _ssfNANDUTParts, 2);
}

/* --------------------------------------------------------------------------------------------- */
/* Unmounts if mounted, as a reboot does, and mounts again; the session's looseness ends.        */
/* --------------------------------------------------------------------------------------------- */
static void _SSFNANDUTRemount(void)
{
    if (_ssfNANDUT.magic != 0) SSFNANDUnmount(&_ssfNANDUT);
    memset(&_ssfNANDUT, 0, sizeof(_ssfNANDUT));
    SSFNANDSimDisarm(&_ssfNANDUTSim);
    SSFNANDSimPowerOn(&_ssfNANDUTSim);
    SSF_ASSERT(_SSFNANDUTMount());
    _ssfNANDUTIsLoose = false;
}

/* --------------------------------------------------------------------------------------------- */
/* A blank device, formatted and mounted, and a model with every byte erased.                    */
/* --------------------------------------------------------------------------------------------- */
static void _SSFNANDUTFresh(void)
{
    _SSFNANDUTSimInit();
    if (_ssfNANDUT.magic != 0) SSFNANDUnmount(&_ssfNANDUT);
    memset(&_ssfNANDUT, 0, sizeof(_ssfNANDUT));
    SSF_ASSERT(SSFNANDFormat(&_ssfNANDUT, &_ssfNANDUTSim, &_ssfNANDUTGeo, _ssfNANDUTParts, 2));
    SSF_ASSERT(_ssfNANDUT.magic == 0);
    SSF_ASSERT(_SSFNANDUTMount());
    memset(_ssfNANDUTNow, 0xff, sizeof(_ssfNANDUTNow));
    memset(_ssfNANDUTHasOther, 0, sizeof(_ssfNANDUTHasOther));
    memset(_ssfNANDUTMayFail, 0, sizeof(_ssfNANDUTMayFail));
    memset(_ssfNANDUTIsWritten, 0, sizeof(_ssfNANDUTIsWritten));
    _ssfNANDUTIsLoose = false;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns sector s's partition; its offset there, its place in the model and its size.          */
/* --------------------------------------------------------------------------------------------- */
static SSFNANDPart_t *_SSFNANDUTPart(uint16_t s, uint32_t *offsetOut, uint32_t *atOut,
                                     uint32_t *sizeOut)
{
    SSF_ASSERT(s < SSF_NAND_UT_SECTORS);
    if (s < SSF_NAND_UT_P0_SECTORS)
    {
        *offsetOut = (uint32_t)s * SSF_NAND_UT_P0_SIZE;
        *atOut = *offsetOut;
        *sizeOut = SSF_NAND_UT_P0_SIZE;
        return SSFNANDGetPart(&_ssfNANDUT, 0);
    }
    *offsetOut = (uint32_t)(s - SSF_NAND_UT_P0_SECTORS) * SSF_NAND_UT_P1_SIZE;
    *atOut = SSF_NAND_UT_P0_BYTES + *offsetOut;
    *sizeOut = SSF_NAND_UT_P1_SIZE;
    return SSFNANDGetPart(&_ssfNANDUT, 1);
}

/* --------------------------------------------------------------------------------------------- */
/* Reads every byte, in pieces, and holds each against the model.                                */
/* --------------------------------------------------------------------------------------------- */
static void _SSFNANDUTCheck(void)
{
    SSFNANDPart_t *part;
    uint8_t piece[SSF_NAND_UT_PIECE];
    uint32_t offset;
    uint32_t at;
    uint32_t size;
    uint32_t pos;
    uint32_t n;
    uint32_t i;
    uint16_t s;
    bool mayFail;

    for (s = 0; s < SSF_NAND_UT_SECTORS; s++)
    {
        part = _SSFNANDUTPart(s, &offset, &at, &size);
        for (pos = 0; pos < size; pos += n)
        {
            n = SSF_MIN(size - pos, SSF_NAND_UT_PIECE);
            mayFail = _ssfNANDUTIsLoose;
            for (i = 0; i < n; i++) mayFail = mayFail || _ssfNANDUTMayFail[at + pos + i];
            if (SSFNANDRead(part, offset + pos, piece, n) == false)
            {
                SSF_ASSERT(mayFail);
                continue;
            }
            for (i = 0; i < n; i++)
            {
                SSF_ASSERT((piece[i] == _ssfNANDUTNow[at + pos + i]) ||
                           (_ssfNANDUTHasOther[at + pos + i] &&
                            (piece[i] == _ssfNANDUTOther[at + pos + i])));
            }
        }
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Notes in the model a program or an erase of sector s that was cut or returned false.          */
/* --------------------------------------------------------------------------------------------- */
static void _SSFNANDUTNoteFailed(uint16_t s, uint32_t within, uint32_t len, const uint8_t *dataOpt)
{
    uint32_t offset;
    uint32_t at;
    uint32_t size;
    uint32_t i;

    (void)_SSFNANDUTPart(s, &offset, &at, &size);
    for (i = 0; i < size; i++)
    {
        /* An erase: old or erased, or no answer. A program: as that, for its own bytes */
        if ((dataOpt == NULL) || ((i >= within) && (i < (within + len))))
        {
            _ssfNANDUTOther[at + i] = (dataOpt == NULL) ? 0xffu : dataOpt[i - within];
            _ssfNANDUTHasOther[at + i] = true;
            _ssfNANDUTMayFail[at + i] = true;
        }
        /* Bytes never programmed may not answer while a page of the block does not read */
        if (_ssfNANDUTIsWritten[at + i] == false) _ssfNANDUTMayFail[at + i] = true;
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Programs len bytes of a fixed row at within of sector s; the model follows the result.        */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFNANDUTProgram(uint16_t s, uint32_t within, uint32_t len)
{
    SSFNANDPart_t *part;
    uint32_t offset;
    uint32_t at;
    uint32_t size;
    uint32_t i;

    part = _SSFNANDUTPart(s, &offset, &at, &size);
    SSF_ASSERT((within + len) <= size);
    for (i = 0; i < len; i++) _ssfNANDUTBuf[i] = (uint8_t)(_SSFNANDUTNext() % 251u);
    if (SSFNANDProgram(part, offset + within, _ssfNANDUTBuf, len) == false)
    {
        _SSFNANDUTNoteFailed(s, within, len, _ssfNANDUTBuf);
        return false;
    }
    memcpy(&_ssfNANDUTNow[at + within], _ssfNANDUTBuf, len);
    memset(&_ssfNANDUTHasOther[at + within], 0, len);
    memset(&_ssfNANDUTMayFail[at + within], 0, len);
    memset(&_ssfNANDUTIsWritten[at + within], 1, len);
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Erases sector s; the model follows the result.                                                */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFNANDUTErase(uint16_t s)
{
    SSFNANDPart_t *part;
    uint32_t offset;
    uint32_t at;
    uint32_t size;

    part = _SSFNANDUTPart(s, &offset, &at, &size);
    if (SSFNANDErase(part, offset) == false)
    {
        _SSFNANDUTNoteFailed(s, 0, 0, NULL);
        return false;
    }
    memset(&_ssfNANDUTNow[at], 0xff, size);
    memset(&_ssfNANDUTHasOther[at], 0, size);
    memset(&_ssfNANDUTMayFail[at], 0, size);
    memset(&_ssfNANDUTIsWritten[at], 0, size);
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns the program and erase calls the port has had.                                         */
/* --------------------------------------------------------------------------------------------- */
static uint32_t _SSFNANDUTWrites(void)
{
    SSFNANDSimCounters_t counters;

    SSFNANDSimGetCounters(&_ssfNANDUTSim, &counters);
    SSF_ASSERT(counters.sparePrograms == 0);
    return (uint32_t)(counters.programs + counters.erases);
}

static uint32_t _SSFNANDUTReads(void)
{
    SSFNANDSimCounters_t counters;

    SSFNANDSimGetCounters(&_ssfNANDUTSim, &counters);
    return (uint32_t)counters.reads;
}

/* --------------------------------------------------------------------------------------------- */
/* Misuse traps, before any flash change.                                                        */
/* --------------------------------------------------------------------------------------------- */
static void _SSFNANDUTDBC(void)
{
    SSFNAND_t *nand = &_ssfNANDUT;
    SSFNANDGeometry_t geo = _ssfNANDUTGeo;
    SSFNANDPartConfig_t parts[2];
    SSFNANDPart_t *part;
    SSFNANDPart_t copy;
    uint8_t byte = 0;
    uint32_t writes;

    _SSFNANDUTFresh();
    writes = _SSFNANDUTWrites();
    part = SSFNANDGetPart(nand, 0);
    memcpy(parts, _ssfNANDUTParts, sizeof(parts));
    SSF_ASSERT_TEST(SSFNANDMount(nand, &_ssfNANDUTSim, &geo, parts, 2));
    SSF_ASSERT_TEST(SSFNANDFormat(nand, &_ssfNANDUTSim, &geo, parts, 2));
    SSF_ASSERT_TEST(SSFNANDGetPart(NULL, 0));
    SSF_ASSERT_TEST(SSFNANDGetPart(nand, 2));
    SSF_ASSERT_TEST(SSFNANDRead(NULL, 0, &byte, 1));
    SSF_ASSERT_TEST(SSFNANDRead(part, 0, NULL, 1));
    SSF_ASSERT_TEST(SSFNANDRead(part, 0, &byte, 0));
    SSF_ASSERT_TEST(SSFNANDRead(part, SSF_NAND_UT_P0_BYTES, &byte, 1));
    SSF_ASSERT_TEST(SSFNANDRead(part, SSF_NAND_UT_P0_BYTES - 1u, _ssfNANDUTBuf, 2));
    SSF_ASSERT_TEST(SSFNANDProgram(NULL, 0, &byte, 1));
    SSF_ASSERT_TEST(SSFNANDProgram(part, 0, NULL, 1));
    SSF_ASSERT_TEST(SSFNANDProgram(part, 0, &byte, 0));
    SSF_ASSERT_TEST(SSFNANDProgram(part, SSF_NAND_UT_P0_BYTES, &byte, 1));
    SSF_ASSERT_TEST(SSFNANDErase(NULL, 0));
    SSF_ASSERT_TEST(SSFNANDErase(part, 1));
    SSF_ASSERT_TEST(SSFNANDErase(part, SSF_NAND_UT_P0_BYTES));
    memcpy(&copy, part, sizeof(copy));
    copy.magic = 0;
    SSF_ASSERT_TEST(SSFNANDRead(&copy, 0, &byte, 1));
    SSFNANDUnmount(nand);
    SSF_ASSERT_TEST(SSFNANDUnmount(nand));
    SSF_ASSERT_TEST(SSFNANDUnmount(NULL));
    SSF_ASSERT_TEST(SSFNANDGetPart(nand, 0));
    SSF_ASSERT_TEST(SSFNANDRead(part, 0, &byte, 1));
    SSF_ASSERT_TEST(SSFNANDMount(NULL, &_ssfNANDUTSim, &geo, parts, 2));
    SSF_ASSERT_TEST(SSFNANDMount(nand, &_ssfNANDUTSim, NULL, parts, 2));
    SSF_ASSERT_TEST(SSFNANDMount(nand, &_ssfNANDUTSim, &geo, NULL, 2));
    SSF_ASSERT_TEST(SSFNANDMount(nand, &_ssfNANDUTSim, &geo, parts, 0));
    /* At SSF_NAND_MAX_PARTS 255 one more is a count of 0, which traps too */
    SSF_ASSERT_TEST(SSFNANDMount(nand, &_ssfNANDUTSim, &geo, parts,
                                 (uint8_t)((SSF_NAND_MAX_PARTS + 1u) & 0xffu)));
    SSF_ASSERT_TEST(SSFNANDFormat(NULL, &_ssfNANDUTSim, &geo, parts, 2));
    geo.pagesPerBlock = SSF_NAND_START_PAGES;
    SSF_ASSERT_TEST(SSFNANDMount(nand, &_ssfNANDUTSim, &geo, parts, 2));
    geo = _ssfNANDUTGeo;
    geo.pageSize = SSF_NAND_HEADER_SIZE;
    SSF_ASSERT_TEST(SSFNANDMount(nand, &_ssfNANDUTSim, &geo, parts, 2));
    geo = _ssfNANDUTGeo;
    geo.bbmOffset = SSF_NAND_UT_SPARE;
    SSF_ASSERT_TEST(SSFNANDMount(nand, &_ssfNANDUTSim, &geo, parts, 2));
    geo = _ssfNANDUTGeo;
    geo.blockCount = SSF_NAND_UT_SECTORS + 1u;
    SSF_ASSERT_TEST(SSFNANDMount(nand, &_ssfNANDUTSim, &geo, parts, 2));
    geo = _ssfNANDUTGeo;
    parts[0].sectorCount = 0;
    SSF_ASSERT_TEST(SSFNANDMount(nand, &_ssfNANDUTSim, &geo, parts, 2));
    parts[0].sectorCount = SSF_NAND_UT_P0_SECTORS;
    parts[1].sectorSize = (SSF_NAND_UT_PAYLOAD * SSF_NAND_UT_RUNS) + 1u;
    SSF_ASSERT_TEST(SSFNANDMount(nand, &_ssfNANDUTSim, &geo, parts, 2));
    parts[1].sectorSize = SSF_NAND_UT_PAYLOAD * SSF_NAND_UT_RUNS;
    SSF_ASSERT(SSFNANDMount(nand, &_ssfNANDUTSim, &geo, parts, 2));
    SSFNANDUnmount(nand);
    SSF_ASSERT(_SSFNANDUTWrites() == writes);
}

/* --------------------------------------------------------------------------------------------- */
/* Reads, programs, erases, partitions, the budget, and what a mount keeps.                      */
/* --------------------------------------------------------------------------------------------- */
static void _SSFNANDUTBasic(void)
{
    SSFNANDSimCounters_t counters;
    uint32_t writes;
    uint32_t reads;
    uint16_t s;
    uint16_t i;

    /* A blank device mounts with every sector erased, and a mount and reads write nothing */
    _SSFNANDUTFresh();
    writes = _SSFNANDUTWrites();
    reads = _SSFNANDUTReads();
    _SSFNANDUTCheck();
    _SSFNANDUTRemount();
    SSF_ASSERT((_SSFNANDUTReads() - reads) == SSF_NAND_UT_BLOCKS);
    SSF_ASSERT(_SSFNANDUTWrites() == writes);

    /* A program to a sector with no block takes one: an erase and two start pages */
    SSF_ASSERT(_SSFNANDUTProgram(0, 10u, 100u));
    SSF_ASSERT((_SSFNANDUTWrites() - writes) == 4u);
    _SSFNANDUTCheck();
    /* More than a page holds, then to the end of the sector, then below what is there */
    SSF_ASSERT(_SSFNANDUTProgram(0, 110u, SSF_NAND_UT_PAYLOAD + 7u));
    SSF_ASSERT(_SSFNANDUTProgram(0, 1000u, 24u));
    SSF_ASSERT(_SSFNANDUTProgram(0, 0, 10u));
    _SSFNANDUTCheck();
    _SSFNANDUTRemount();
    _SSFNANDUTCheck();

    /* Across three sectors in one call, and the other partition */
    SSF_ASSERT(_SSFNANDUTErase(1));
    SSF_ASSERT(_SSFNANDUTErase(2));
    SSF_ASSERT(_SSFNANDUTErase(3));
    SSF_ASSERT(SSFNANDProgram(SSFNANDGetPart(&_ssfNANDUT, 0), 2000u, _ssfNANDUTBuf, 1100u));
    memcpy(&_ssfNANDUTNow[2000u], _ssfNANDUTBuf, 1100u);
    memset(&_ssfNANDUTIsWritten[2000u], 1, 1100u);
    SSF_ASSERT(SSFNANDRead(SSFNANDGetPart(&_ssfNANDUT, 0), 1024u, _ssfNANDUTBuf, 3072u));
    SSF_ASSERT(memcmp(_ssfNANDUTBuf, &_ssfNANDUTNow[1024u], 3072u) == 0);
    SSF_ASSERT(_SSFNANDUTProgram(4, 0, SSF_NAND_UT_P1_SIZE));
    SSF_ASSERT(_SSFNANDUTProgram(5, 470u, 10u));
    _SSFNANDUTCheck();
    /* A mount reads one page of each block, and a second of the six that are in use */
    reads = _SSFNANDUTReads();
    _SSFNANDUTRemount();
    SSF_ASSERT((_SSFNANDUTReads() - reads) == (SSF_NAND_UT_BLOCKS + SSF_NAND_UT_SECTORS));
    _SSFNANDUTCheck();

    /* An erase of one sector leaves the others; it erases a new block and the old one */
    writes = _SSFNANDUTWrites();
    SSF_ASSERT(_SSFNANDUTErase(0));
    SSF_ASSERT((_SSFNANDUTWrites() - writes) == 4u);
    _SSFNANDUTCheck();
    _SSFNANDUTRemount();
    _SSFNANDUTCheck();

    /* The budget: a sector takes one page a run; then programs are refused until an erase */
    for (i = 0; i < SSF_NAND_UT_RUNS; i++) SSF_ASSERT(_SSFNANDUTProgram(0, i * 3u, 3u));
    writes = _SSFNANDUTWrites();
    SSF_ASSERT(SSFNANDProgram(SSFNANDGetPart(&_ssfNANDUT, 0), 100u, _ssfNANDUTBuf, 1u) == false);
    SSF_ASSERT(_SSFNANDUTWrites() == writes);
    _SSFNANDUTCheck();
    _SSFNANDUTRemount();
    SSF_ASSERT(SSFNANDProgram(SSFNANDGetPart(&_ssfNANDUT, 0), 100u, _ssfNANDUTBuf, 1u) == false);
    _SSFNANDUTCheck();
    SSF_ASSERT(_SSFNANDUTErase(0));
    SSF_ASSERT(_SSFNANDUTProgram(0, 0, SSF_NAND_UT_P0_SIZE));
    _SSFNANDUTCheck();

    /* A byte programmed twice: the later program counts, also after a mount */
    SSF_ASSERT(_SSFNANDUTErase(5));
    SSF_ASSERT(_SSFNANDUTProgram(5, 0, 50u));
    SSF_ASSERT(_SSFNANDUTProgram(5, 20u, 50u));
    _SSFNANDUTCheck();
    _SSFNANDUTRemount();
    _SSFNANDUTCheck();

    /* More sectors in use than are kept in RAM, each in turn */
    for (i = 0; i < 40u; i++)
    {
        s = (uint16_t)(_SSFNANDUTNext() % SSF_NAND_UT_SECTORS);
        if ((i % 7u) == 0) SSF_ASSERT(_SSFNANDUTErase(s));
        _SSFNANDUTCheck();
    }
    SSFNANDSimGetCounters(&_ssfNANDUTSim, &counters);
    SSF_ASSERT(counters.uncorrectable == 0);
}

/* --------------------------------------------------------------------------------------------- */
/* One history of writes; runs its step n and returns false if the layer refused it.             */
/* --------------------------------------------------------------------------------------------- */
#define SSF_NAND_UT_STEPS (14u)
static bool _SSFNANDUTStep(uint8_t n)
{
    switch (n)
    {
    case 0: return _SSFNANDUTErase(0);
    case 1: return _SSFNANDUTProgram(0, 0, 100u);
    case 2: return _SSFNANDUTProgram(0, 100u, 700u);
    case 3: return _SSFNANDUTErase(4);
    case 4: return _SSFNANDUTProgram(4, 0, 480u);
    case 5: return _SSFNANDUTProgram(1, 5u, 20u);
    case 6: return _SSFNANDUTErase(0);
    case 7: return _SSFNANDUTProgram(0, 900u, 124u);
    case 8: return _SSFNANDUTProgram(2, 1000u, 24u);
    case 9: return _SSFNANDUTErase(1);
    case 10: return _SSFNANDUTProgram(1, 0, 1024u);
    case 11: return _SSFNANDUTErase(4);
    case 12: return _SSFNANDUTProgram(0, 0, 30u);
    default: return _SSFNANDUTErase(2);
    }
}

/* --------------------------------------------------------------------------------------------- */
/* After faults: every sector erases, takes its programs, and reads as programmed.               */
/* --------------------------------------------------------------------------------------------- */
static void _SSFNANDUTRecovers(void)
{
    uint16_t s;

    for (s = 0; s < SSF_NAND_UT_SECTORS; s++)
    {
        SSF_ASSERT(_SSFNANDUTErase(s));
        SSF_ASSERT(_SSFNANDUTProgram(s, 3u, 200u));
        SSF_ASSERT(_SSFNANDUTProgram(s, 203u, 1u));
    }
    _SSFNANDUTCheck();
    _SSFNANDUTRemount();
    _SSFNANDUTCheck();
}

/* --------------------------------------------------------------------------------------------- */
/* A power cut of kind at every program and erase of the history.                                */
/* --------------------------------------------------------------------------------------------- */
static void _SSFNANDUTCuts(SSFNANDSimCut_t kind)
{
    uint32_t total;
    uint32_t at;
    uint32_t seed;
    uint8_t n;

    _SSFNANDUTFresh();
    seed = _ssfNANDUTRand;
    total = _SSFNANDUTWrites();
    for (n = 0; n < SSF_NAND_UT_STEPS; n++) SSF_ASSERT(_SSFNANDUTStep(n));
    total = _SSFNANDUTWrites() - total;
    for (at = 0; at < total; at++)
    {
        _SSFNANDUTFresh();
        _ssfNANDUTRand = seed;
        SSFNANDSimCutAt(&_ssfNANDUTSim, at, kind);
        /* A cut in the erase of an old block, the last thing an erase does, fails no call */
        for (n = 0; (n < SSF_NAND_UT_STEPS) && _SSFNANDUTStep(n); n++);
        /* What the cut left reads old, new or not at all; a second mount finds the same */
        _SSFNANDUTRemount();
        _SSFNANDUTCheck();
        _SSFNANDUTRemount();
        _SSFNANDUTCheck();
        /* A page that was good until now goes bad: the same holds */
        SSFNANDSimAge(&_ssfNANDUTSim);
        _SSFNANDUTCheck();
        _SSFNANDUTRemount();
        _SSFNANDUTCheck();
        _SSFNANDUTRecovers();
    }
}

/* --------------------------------------------------------------------------------------------- */
/* A program or erase that fails, as kind, at every one of the history.                          */
/* --------------------------------------------------------------------------------------------- */
static void _SSFNANDUTFailures(SSFNANDSimFail_t kind)
{
    SSFNANDPart_t *part;
    uint32_t total;
    uint32_t at;
    uint32_t seed;
    uint32_t writes;
    uint32_t offset;
    uint32_t place;
    uint32_t size;
    uint16_t s;
    uint8_t n;
    uint8_t byte = 0;
    static const uint16_t sectorOf[SSF_NAND_UT_STEPS] = { 0, 0, 0, 4, 4, 1, 0, 0, 2, 1, 1, 4, 0, 2 };

    _SSFNANDUTFresh();
    seed = _ssfNANDUTRand;
    total = _SSFNANDUTWrites();
    for (n = 0; n < SSF_NAND_UT_STEPS; n++) SSF_ASSERT(_SSFNANDUTStep(n));
    total = _SSFNANDUTWrites() - total;
    for (at = 0; at < total; at++)
    {
        _SSFNANDUTFresh();
        _ssfNANDUTRand = seed;
        SSFNANDSimFailAt(&_ssfNANDUTSim, at, kind);
        for (n = 0; n < SSF_NAND_UT_STEPS; n++)
        {
            if (_SSFNANDUTStep(n)) continue;
            /* Only a program is refused: an erase passes a failed block over */
            s = sectorOf[n];
            SSF_ASSERT((n != 0) && (n != 3) && (n != 6) && (n != 9) && (n != 11) && (n != 13));
            /* The sector then takes no program, and no page is tried, until it is erased */
            writes = _SSFNANDUTWrites();
            part = _SSFNANDUTPart(s, &offset, &place, &size);
            SSF_ASSERT(SSFNANDProgram(part, offset + size - 1u, &byte, 1) == false);
            SSF_ASSERT(_SSFNANDUTWrites() == writes);
            _SSFNANDUTCheck();
            SSF_ASSERT(_SSFNANDUTErase(s));
        }
        _SSFNANDUTCheck();
        _SSFNANDUTRemount();
        _SSFNANDUTCheck();
        _SSFNANDUTRecovers();
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Reads a page of the device as it is stored; returns false if it does not correct.             */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFNANDUTPageGet(uint16_t block, uint16_t page)
{
    SSFNANDEcc_t ecc;
    uint8_t bits;

    SSF_ASSERT(SSFNANDSimPageRead(&_ssfNANDUTSim, block, page, _ssfNANDUTPage, _ssfNANDUTSpare,
                                  &ecc, &bits));
    return ecc != SSF_NAND_ECC_UNCORRECTABLE;
}

/* --------------------------------------------------------------------------------------------- */
/* Fills the sectors, some in part, for the tests of pages that are lost.                        */
/* --------------------------------------------------------------------------------------------- */
static void _SSFNANDUTFilled(void)
{
    uint8_t n;

    _SSFNANDUTFresh();
    for (n = 0; n < SSF_NAND_UT_STEPS; n++) SSF_ASSERT(_SSFNANDUTStep(n));
    SSF_ASSERT(_SSFNANDUTErase(3));
    SSF_ASSERT(_SSFNANDUTErase(5));
    SSF_ASSERT(_SSFNANDUTProgram(5, 100u, 50u));
    SSFNANDUnmount(&_ssfNANDUT);
}

/* --------------------------------------------------------------------------------------------- */
/* Every page in turn is lost: mounted or not when it happens, the rest reads as before.         */
/* --------------------------------------------------------------------------------------------- */
static void _SSFNANDUTDecay(void)
{
    uint32_t offset;
    uint32_t at;
    uint32_t size;
    uint32_t i;
    uint32_t run;
    uint32_t len;
    uint16_t b;
    uint16_t p;
    uint16_t s;
    uint8_t mode;

    _SSFNANDUTFilled();
    _SSFNANDUTKeep(false);
    for (b = 0; b < SSF_NAND_UT_BLOCKS; b++) for (p = 0; p < SSF_NAND_UT_PPB; p++)
    {
        for (mode = 0; mode < 2u; mode++)
        {
            _SSFNANDUTKeep(true);
            memset(_ssfNANDUTMayFail, 0, sizeof(_ssfNANDUTMayFail));
            SSF_ASSERT(_SSFNANDUTPageGet(b, p));
            /* A page that was never programmed holds nothing to lose */
            if (_ssfNANDUTPage[0] == 0xffu) continue;
            _SSFNANDUTRemount();
            /* Lost while mounted and known, or before the mount */
            if (mode == 0) _SSFNANDUTCheck();
            SSF_ASSERT(SSFNANDSimFlipBit(&_ssfNANDUTSim, b, p, 40u, 0));
            SSF_ASSERT(SSFNANDSimFlipBit(&_ssfNANDUTSim, b, p, 41u, 1u));
            if (mode != 0) _SSFNANDUTRemount();
            /* A run of a sector's block: its bytes and the sector's blank ones may not read */
            s = (uint16_t)(_ssfNANDUTPage[SSF_NAND_UT_AT_SECTOR]);
            if ((_ssfNANDUTPage[SSF_NAND_UT_AT_KIND] == SSF_NAND_UT_KIND_DATA) &&
                (_ssfNANDUT.block[s] == b))
            {
                (void)_SSFNANDUTPart(s, &offset, &at, &size);
                run = _ssfNANDUTPage[SSF_NAND_UT_AT_OFFSET] |
                      ((uint32_t)_ssfNANDUTPage[SSF_NAND_UT_AT_OFFSET + 1u] << 8);
                len = _ssfNANDUTPage[SSF_NAND_UT_AT_LEN] |
                      ((uint32_t)_ssfNANDUTPage[SSF_NAND_UT_AT_LEN + 1u] << 8);
                for (i = 0; i < size; i++)
                {
                    _ssfNANDUTMayFail[at + i] = ((i >= run) && (i < (run + len))) ||
                                                (_ssfNANDUTIsWritten[at + i] == false);
                }
            }
            _SSFNANDUTCheck();
            _SSFNANDUTRemount();
            _SSFNANDUTCheck();
            SSFNANDUnmount(&_ssfNANDUT);
        }
    }
    /* Both start pages of an empty sector's block lost: it reads erased, as it was */
    _SSFNANDUTKeep(true);
    memset(_ssfNANDUTMayFail, 0, sizeof(_ssfNANDUTMayFail));
    _SSFNANDUTRemount();
    b = _ssfNANDUT.block[3];
    SSF_ASSERT(b != SSF_NAND_UT_NONE);
    for (p = 0; p < 2u; p++)
    {
        SSF_ASSERT(SSFNANDSimFlipBit(&_ssfNANDUTSim, b, p, 40u, 0));
        SSF_ASSERT(SSFNANDSimFlipBit(&_ssfNANDUTSim, b, p, 41u, 1u));
    }
    _SSFNANDUTRemount();
    SSF_ASSERT(_ssfNANDUT.block[3] == SSF_NAND_UT_NONE);
    _SSFNANDUTCheck();
    _SSFNANDUTRecovers();
}

/* --------------------------------------------------------------------------------------------- */
/* A read that fails, and one that does not correct, at every read of a mount and of reads.      */
/* --------------------------------------------------------------------------------------------- */
static void _SSFNANDUTBadReads(void)
{
    uint32_t reads;
    uint32_t i;
    uint32_t writes;
    uint8_t mode;

    _SSFNANDUTFilled();
    _SSFNANDUTRemount();
    writes = _SSFNANDUTWrites();
    reads = _SSFNANDUTReads();
    _SSFNANDUTRemount();
    reads = _SSFNANDUTReads() - reads;
    for (i = 0; i < reads; i++)
    {
        /* The port does not answer: no mount, and nothing is concluded from it */
        SSFNANDUnmount(&_ssfNANDUT);
        SSFNANDSimReadFailAt(&_ssfNANDUTSim, i, 1u);
        SSF_ASSERT(_SSFNANDUTMount() == false);
        SSF_ASSERT(_ssfNANDUT.magic == 0);
        SSF_ASSERT_TEST(SSFNANDGetPart(&_ssfNANDUT, 0));
        _SSFNANDUTRemount();
        _SSFNANDUTCheck();
        /* A page does not correct once: the mount holds, and the next one is as before */
        SSFNANDUnmount(&_ssfNANDUT);
        SSFNANDSimReadEccFailAt(&_ssfNANDUTSim, i, 1u);
        SSF_ASSERT(_SSFNANDUTMount());
        _ssfNANDUTIsLoose = true;
        _SSFNANDUTCheck();
        _SSFNANDUTRemount();
        _SSFNANDUTCheck();
    }
    /* The same at each read of a full check after a mount */
    reads = _SSFNANDUTReads();
    _SSFNANDUTRemount();
    _SSFNANDUTCheck();
    reads = _SSFNANDUTReads() - reads - SSF_NAND_UT_BLOCKS;
    for (i = 0; i < reads; i += 3u)
    {
        for (mode = 0; mode < 2u; mode++)
        {
            _SSFNANDUTRemount();
            if (mode == 0) SSFNANDSimReadFailAt(&_ssfNANDUTSim, i, 1u);
            else SSFNANDSimReadEccFailAt(&_ssfNANDUTSim, i, 1u);
            _ssfNANDUTIsLoose = true;
            _SSFNANDUTCheck();
            _SSFNANDUTRemount();
            _SSFNANDUTCheck();
        }
    }
    /* An outage: every read fails, and a program that needs one; after it all is as before */
    _SSFNANDUTRemount();
    SSFNANDSimReadFailAt(&_ssfNANDUTSim, 0, 100000ul);
    _ssfNANDUTIsLoose = true;
    _SSFNANDUTCheck();
    SSF_ASSERT(SSFNANDRead(SSFNANDGetPart(&_ssfNANDUT, 0), 0, _ssfNANDUTBuf, 10u) == false);
    SSF_ASSERT(SSFNANDProgram(SSFNANDGetPart(&_ssfNANDUT, 1), 0, _ssfNANDUTBuf, 1u) == false);
    SSFNANDSimDisarm(&_ssfNANDUTSim);
    _ssfNANDUTIsLoose = false;
    _SSFNANDUTCheck();
    SSF_ASSERT(_SSFNANDUTWrites() == writes);
    _SSFNANDUTRecovers();
}

/* --------------------------------------------------------------------------------------------- */
/* Factory bad blocks are never touched; blocks that stop working are passed over.               */
/* --------------------------------------------------------------------------------------------- */
static void _SSFNANDUTBadBlocks(void)
{
    uint32_t writes;
    uint16_t b;
    uint16_t i;
    uint16_t s;

    /* Marked blocks: the simulator traps a program or an erase of one */
    _SSFNANDUTSimInit();
    SSFNANDSimSetFactoryBad(&_ssfNANDUTSim, 0);
    SSFNANDSimSetFactoryBad(&_ssfNANDUTSim, 7u);
    SSFNANDSimSetFactoryBad(&_ssfNANDUTSim, SSF_NAND_UT_BLOCKS - 1u);
    if (_ssfNANDUT.magic != 0) SSFNANDUnmount(&_ssfNANDUT);
    SSF_ASSERT(SSFNANDFormat(&_ssfNANDUT, &_ssfNANDUTSim, &_ssfNANDUTGeo, _ssfNANDUTParts, 2));
    SSF_ASSERT(_SSFNANDUTMount());
    memset(_ssfNANDUTNow, 0xff, sizeof(_ssfNANDUTNow));
    memset(_ssfNANDUTHasOther, 0, sizeof(_ssfNANDUTHasOther));
    memset(_ssfNANDUTMayFail, 0, sizeof(_ssfNANDUTMayFail));
    memset(_ssfNANDUTIsWritten, 0, sizeof(_ssfNANDUTIsWritten));
    for (i = 0; i < 60u; i++)
    {
        s = (uint16_t)(i % SSF_NAND_UT_SECTORS);
        SSF_ASSERT(_SSFNANDUTErase(s));
        SSF_ASSERT(_SSFNANDUTProgram(s, i, 40u));
        if ((i % 9u) == 0) _SSFNANDUTRemount();
    }
    _SSFNANDUTCheck();
    SSF_ASSERT(_ssfNANDUTEraseCounts[0] == 0);
    SSF_ASSERT(_ssfNANDUTEraseCounts[7] == 0);
    SSF_ASSERT(_ssfNANDUTEraseCounts[SSF_NAND_UT_BLOCKS - 1u] == 0);

    /* Wear: the blocks that come free are erased evenly */
    for (b = 1u; b < (SSF_NAND_UT_BLOCKS - 1u); b++)
    {
        if (b == 7u) continue;
        SSF_ASSERT((_ssfNANDUTEraseCounts[b] >= 8u) && (_ssfNANDUTEraseCounts[b] <= 12u));
    }

    /* Blocks wear out one after another: each call still succeeds while one is good and free */
    for (b = 1u; b < 7u; b++)
    {
        SSFNANDSimSetWorn(&_ssfNANDUTSim, b);
        for (i = 0; i < 30u; i++)
        {
            s = (uint16_t)(i % SSF_NAND_UT_SECTORS);
            /* A worn block that holds a sector fails its programs: the erase moves it */
            if (_SSFNANDUTProgram(s, 300u + i, 2u) == false) SSF_ASSERT(_SSFNANDUTErase(s));
            if ((i % 5u) == 0) SSF_ASSERT(_SSFNANDUTErase(s));
        }
        _SSFNANDUTCheck();
        _SSFNANDUTRemount();
        _SSFNANDUTCheck();
    }
    /* With no good free block an erase returns false, and what is there still reads */
    for (b = 8u; b < (SSF_NAND_UT_BLOCKS - 1u); b++) SSFNANDSimSetWorn(&_ssfNANDUTSim, b);
    for (s = 0; s < SSF_NAND_UT_SECTORS; s++)
    {
        while (_SSFNANDUTErase(s));
        /* A sector whose erase failed takes no program, and no page is tried for it */
        writes = _SSFNANDUTWrites();
        SSF_ASSERT(_SSFNANDUTProgram(s, 400u, 1u) == false);
        SSF_ASSERT(_SSFNANDUTWrites() == writes);
    }
    memset(_ssfNANDUTMayFail, 1, sizeof(_ssfNANDUTMayFail));
    _SSFNANDUTCheck();
    _SSFNANDUTRemount();
    _SSFNANDUTCheck();
}

/* --------------------------------------------------------------------------------------------- */
/* Puts a page with a good CRC on the device as it is, by the port.                              */
/* --------------------------------------------------------------------------------------------- */
static void _SSFNANDUTPut(uint16_t block, uint16_t page, uint8_t kind, uint16_t sector,
                          uint32_t sequence, uint32_t offset, uint16_t len, uint8_t fill)
{
    uint8_t *buf = _ssfNANDUTPage;
    uint32_t crc;
    uint8_t i;

    memset(buf, 0xff, SSF_NAND_UT_PAGE);
    memcpy(buf, "SNA2", 4u);
    buf[4] = 1u;
    buf[SSF_NAND_UT_AT_KIND] = kind;
    buf[SSF_NAND_UT_AT_SECTOR] = (uint8_t)(sector & 0xffu);
    buf[SSF_NAND_UT_AT_SECTOR + 1u] = (uint8_t)(sector >> 8);
    memset(&buf[SSF_NAND_UT_AT_SEQ], (sequence == 0xfffffffful) ? 0xffu : 0, 8u);
    for (i = 0; i < 4u; i++)
    {
        if (sequence != 0xfffffffful) buf[SSF_NAND_UT_AT_SEQ + i] = (uint8_t)(sequence >> (8u * i));
        buf[SSF_NAND_UT_AT_OFFSET + i] = (uint8_t)(offset >> (8u * i));
    }
    buf[SSF_NAND_UT_AT_LEN] = (uint8_t)(len & 0xffu);
    buf[SSF_NAND_UT_AT_LEN + 1u] = (uint8_t)(len >> 8);
    memset(&buf[22], 0, 6u);
    memset(&buf[SSF_NAND_HEADER_SIZE], fill, SSF_NAND_UT_PAYLOAD);
    crc = SSFCRC32(buf, SSF_NAND_UT_AT_CRC, SSF_CRC32_INITIAL);
    crc = SSFCRC32(&buf[SSF_NAND_HEADER_SIZE], SSF_MIN(len, SSF_NAND_UT_PAYLOAD), crc);
    /* A length past the payload: the CRC is right for a reader that goes on into the spare */
    for (i = 0; (i < SSF_NAND_UT_SPARE) && (((uint32_t)SSF_NAND_UT_PAYLOAD + i) < len); i++)
    { crc = SSFCRC32((const uint8_t *)"\xff", 1u, crc); }
    if (_ssfNANDUTIsPutWrong) crc ^= 0x00010000ul;
    _ssfNANDUTIsPutWrong = false;
    for (i = 0; i < 4u; i++) buf[SSF_NAND_UT_AT_CRC + i] = (uint8_t)(crc >> (8u * i));
    SSF_ASSERT(SSFNANDSimPageProgram(&_ssfNANDUTSim, block, page, buf, NULL));
}

/* --------------------------------------------------------------------------------------------- */
/* What a take and a program put on the device, byte by byte.                                    */
/* --------------------------------------------------------------------------------------------- */
static void _SSFNANDUTOnFlash(void)
{
    static const uint8_t run[3] = { 0x31u, 0x32u, 0x33u };
    uint8_t want[SSF_NAND_HEADER_SIZE];
    uint32_t crc;
    uint16_t b;
    uint16_t p;
    uint8_t i;

    _SSFNANDUTFresh();
    SSF_ASSERT(SSFNANDErase(SSFNANDGetPart(&_ssfNANDUT, 0), 0));
    SSF_ASSERT(SSFNANDProgram(SSFNANDGetPart(&_ssfNANDUT, 1), 480u + 261u, run, sizeof(run)));
    b = _ssfNANDUT.block[5];
    SSF_ASSERT((_ssfNANDUT.block[0] == 0) && (b == 1u));
    for (p = 0; p < 4u; p++)
    {
        SSF_ASSERT(_SSFNANDUTPageGet(b, p));
        for (i = 0; i < SSF_NAND_UT_SPARE; i++) SSF_ASSERT(_ssfNANDUTSpare[i] == 0xffu);
        if (p == 3u)
        {
            for (crc = 0; crc < SSF_NAND_UT_PAGE; crc++) SSF_ASSERT(_ssfNANDUTPage[crc] == 0xffu);
            continue;
        }
        /* "SNA2", version 1, kind, sector 5, sequence 2 in start pages, offset, length, zeros */
        memset(want, 0, sizeof(want));
        memcpy(want, "SNA2", 4u);
        want[4] = 1u;
        want[SSF_NAND_UT_AT_KIND] = (p < 2u) ? SSF_NAND_UT_KIND_START : SSF_NAND_UT_KIND_DATA;
        want[SSF_NAND_UT_AT_SECTOR] = 5u;
        want[SSF_NAND_UT_AT_SEQ] = (p < 2u) ? 2u : 0;
        want[SSF_NAND_UT_AT_OFFSET] = (p < 2u) ? 0 : 5u;
        want[SSF_NAND_UT_AT_OFFSET + 1u] = (p < 2u) ? 0 : 1u;
        want[SSF_NAND_UT_AT_LEN] = (p < 2u) ? 0 : 3u;
        crc = SSFCRC32(want, SSF_NAND_UT_AT_CRC, SSF_CRC32_INITIAL);
        if (p == 2u) crc = SSFCRC32(run, sizeof(run), crc);
        for (i = 0; i < 4u; i++) want[SSF_NAND_UT_AT_CRC + i] = (uint8_t)(crc >> (8u * i));
        SSF_ASSERT(memcmp(_ssfNANDUTPage, want, sizeof(want)) == 0);
        /* After the run, or after the header of a start page, the page is left erased */
        if (p == 2u) SSF_ASSERT(memcmp(&_ssfNANDUTPage[SSF_NAND_HEADER_SIZE], run, 3u) == 0);
        for (crc = SSF_NAND_HEADER_SIZE + ((p == 2u) ? 3u : 0); crc < SSF_NAND_UT_PAGE; crc++)
        { SSF_ASSERT(_ssfNANDUTPage[crc] == 0xffu); }
    }
    SSFNANDUnmount(&_ssfNANDUT);
}

/* --------------------------------------------------------------------------------------------- */
/* Start pages: which block is a sector's, by the two pages and the sequence.                    */
/* --------------------------------------------------------------------------------------------- */
static void _SSFNANDUTStarts(void)
{
    uint8_t byte;

    _SSFNANDUTSimInit();
    if (_ssfNANDUT.magic != 0) SSFNANDUnmount(&_ssfNANDUT);
    memset(&_ssfNANDUT, 0, sizeof(_ssfNANDUT));
    /* Block 1: sector 0, both start pages, and a run. Block 2: sector 0, a later take, empty */
    _SSFNANDUTPut(1u, 0, SSF_NAND_UT_KIND_START, 0, 5u, 0, 0, 0);
    _SSFNANDUTPut(1u, 1u, SSF_NAND_UT_KIND_START, 0, 5u, 0, 0, 0);
    _SSFNANDUTPut(1u, 2u, SSF_NAND_UT_KIND_DATA, 0, 0, 0, 4u, 0x11u);
    _SSFNANDUTPut(2u, 0, SSF_NAND_UT_KIND_START, 0, 6u, 0, 0, 0);
    _SSFNANDUTPut(2u, 1u, SSF_NAND_UT_KIND_START, 0, 6u, 0, 0, 0);
    _SSFNANDUTPut(2u, 2u, SSF_NAND_UT_KIND_DATA, 0, 0, 100u, 4u, 0x12u);
    /* A run whose CRC does not hold is no run, whatever the port says of the page */
    _ssfNANDUTIsPutWrong = true;
    _SSFNANDUTPut(2u, 3u, SSF_NAND_UT_KIND_DATA, 0, 0, 200u, 4u, 0x13u);
    /* Nor is one longer than a page holds */
    _SSFNANDUTPut(2u, 4u, SSF_NAND_UT_KIND_DATA, 0, 0, 300u, SSF_NAND_UT_PAYLOAD + 1u, 0x14u);
    /* Block 3: sector 1, a take that did not end, with a run below: it is not the sector's */
    _SSFNANDUTPut(3u, 0, SSF_NAND_UT_KIND_START, 1u, 9u, 0, 0, 0);
    _SSFNANDUTPut(3u, 2u, SSF_NAND_UT_KIND_DATA, 1u, 0, 0, 4u, 0x22u);
    /* Block 4: sector 2, the first start page lost, a run of another sector and one of its */
    _SSFNANDUTPut(4u, 0, SSF_NAND_UT_KIND_START, 2u, 3u, 0, 0, 0);
    SSF_ASSERT(SSFNANDSimFlipBit(&_ssfNANDUTSim, 4u, 0, 40u, 0));
    SSF_ASSERT(SSFNANDSimFlipBit(&_ssfNANDUTSim, 4u, 0, 41u, 1u));
    _SSFNANDUTPut(4u, 1u, SSF_NAND_UT_KIND_START, 2u, 3u, 0, 0, 0);
    _SSFNANDUTPut(4u, 2u, SSF_NAND_UT_KIND_DATA, 3u, 0, 0, 4u, 0x33u);
    _SSFNANDUTPut(4u, 3u, SSF_NAND_UT_KIND_DATA, 2u, 0, 8u, 4u, 0x44u);
    /* Blocks 5 and 6: sector 3 at one sequence: the lower block is the sector's */
    _SSFNANDUTPut(5u, 0, SSF_NAND_UT_KIND_START, 3u, 4u, 0, 0, 0);
    _SSFNANDUTPut(5u, 1u, SSF_NAND_UT_KIND_START, 3u, 4u, 0, 0, 0);
    _SSFNANDUTPut(5u, 2u, SSF_NAND_UT_KIND_DATA, 3u, 0, 0, 1u, 0x55u);
    _SSFNANDUTPut(6u, 0, SSF_NAND_UT_KIND_START, 3u, 4u, 0, 0, 0);
    _SSFNANDUTPut(6u, 1u, SSF_NAND_UT_KIND_START, 3u, 4u, 0, 0, 0);
    _SSFNANDUTPut(6u, 2u, SSF_NAND_UT_KIND_DATA, 3u, 0, 0, 1u, 0x66u);
    /* Block 9: sector 5, the first start page never programmed: free */
    _SSFNANDUTPut(9u, 1u, SSF_NAND_UT_KIND_START, 5u, 2u, 0, 0, 0);
    /* Block 10: sector 4, with a run that ends past the end of the sector: no run */
    _SSFNANDUTPut(10u, 0, SSF_NAND_UT_KIND_START, 4u, 1u, 0, 0, 0);
    _SSFNANDUTPut(10u, 1u, SSF_NAND_UT_KIND_START, 4u, 1u, 0, 0, 0);
    _SSFNANDUTPut(10u, 2u, SSF_NAND_UT_KIND_DATA, 4u, 0, 0, 4u, 0x88u);
    _SSFNANDUTPut(10u, 3u, SSF_NAND_UT_KIND_DATA, 4u, 0, 470u, 11u, 0x99u);
    /* Block 8: a data page where a start page belongs */
    _SSFNANDUTPut(8u, 0, SSF_NAND_UT_KIND_DATA, 4u, 0, 0, 4u, 0x77u);
    _SSFNANDUTPut(8u, 1u, SSF_NAND_UT_KIND_DATA, 4u, 0, 0, 4u, 0x77u);
    SSF_ASSERT(_SSFNANDUTMount());
    SSF_ASSERT(_ssfNANDUT.block[0] == 2u);
    SSF_ASSERT(_ssfNANDUT.block[1] == SSF_NAND_UT_NONE);
    SSF_ASSERT(_ssfNANDUT.block[2] == 4u);
    SSF_ASSERT(_ssfNANDUT.block[3] == 5u);
    SSF_ASSERT(_ssfNANDUT.block[4] == 10u);
    SSF_ASSERT(_ssfNANDUT.block[5] == SSF_NAND_UT_NONE);
    SSF_ASSERT(_ssfNANDUT.sequence == 9u);
    SSF_ASSERT(_ssfNANDUT.lastBlock == 3u);
    SSF_ASSERT(SSFNANDRead(SSFNANDGetPart(&_ssfNANDUT, 0), 100u, &byte, 1) && (byte == 0x12u));
    SSF_ASSERT(SSFNANDRead(SSFNANDGetPart(&_ssfNANDUT, 0), 200u, &byte, 1) == false);
    SSF_ASSERT(SSFNANDRead(SSFNANDGetPart(&_ssfNANDUT, 0), 300u, &byte, 1) == false);
    SSF_ASSERT(SSFNANDRead(SSFNANDGetPart(&_ssfNANDUT, 1), 0, &byte, 1) && (byte == 0x88u));
    SSF_ASSERT(SSFNANDRead(SSFNANDGetPart(&_ssfNANDUT, 1), 475u, &byte, 1) == false);
    SSF_ASSERT(SSFNANDRead(SSFNANDGetPart(&_ssfNANDUT, 0), 1024u, &byte, 1) && (byte == 0xffu));
    SSF_ASSERT(SSFNANDRead(SSFNANDGetPart(&_ssfNANDUT, 0), 2056u, &byte, 1) && (byte == 0x44u));
    SSF_ASSERT(SSFNANDRead(SSFNANDGetPart(&_ssfNANDUT, 0), 2548u, &byte, 1) == false);
    /* A page that is not the sector's run may have held any of its bytes */
    SSF_ASSERT(SSFNANDRead(SSFNANDGetPart(&_ssfNANDUT, 0), 2048u, &byte, 1) == false);
    SSF_ASSERT(SSFNANDRead(SSFNANDGetPart(&_ssfNANDUT, 0), 3072u, &byte, 1) && (byte == 0x55u));
    /* The next take is the block after the highest sequence, and its sequence one more */
    SSF_ASSERT(SSFNANDErase(SSFNANDGetPart(&_ssfNANDUT, 0), 1024u));
    SSF_ASSERT(_ssfNANDUT.block[1] == 6u);
    SSF_ASSERT(_ssfNANDUT.sequence == 10u);
    SSFNANDUnmount(&_ssfNANDUT);
}

/* --------------------------------------------------------------------------------------------- */
/* Crafted devices: pages with good CRCs and any fields; no trap, no access outside.             */
/* --------------------------------------------------------------------------------------------- */
static void _SSFNANDUTHostile(void)
{
    SSFNANDPart_t *part;
    uint32_t offset;
    uint32_t at;
    uint32_t size;
    uint32_t r;
    uint16_t n;
    uint16_t b;
    uint16_t p;
    uint16_t s;
    uint16_t sector;
    uint16_t len;
    uint8_t kind;
    static const uint32_t edge[8] = { 0, 1u, 479u, 480u, 1023u, 1024u, 0xfffffffful, 0x80000000ul };
    static const uint16_t edgeLen[8] = { 0, 1u, 479u, 480u, 481u, 512u, 0xffffu, 2u };

    for (n = 0; n < SSF_NAND_UT_HOSTILE; n++)
    {
        _SSFNANDUTSimInit();
        if (_ssfNANDUT.magic != 0) SSFNANDUnmount(&_ssfNANDUT);
        memset(&_ssfNANDUT, 0, sizeof(_ssfNANDUT));
        for (b = 0; b < SSF_NAND_UT_BLOCKS; b++) for (p = 0; p < SSF_NAND_UT_PPB; p++)
        {
            r = _SSFNANDUTNext();
            if ((r % 3u) == 0) continue;
            kind = ((r % 5u) < 2u) ? SSF_NAND_UT_KIND_START : SSF_NAND_UT_KIND_DATA;
            if ((r % 29u) == 0) kind = (uint8_t)(r >> 8);
            sector = (uint16_t)((r >> 4) % (SSF_NAND_UT_SECTORS + 1u));
            if ((r % 31u) == 0) sector = 0xffffu;
            len = ((r % 7u) == 0) ? edgeLen[(r >> 9) & 7u] : (uint16_t)((r >> 9) % 481u);
            if ((kind == SSF_NAND_UT_KIND_START) && ((r % 11u) != 0)) len = 0;
            _SSFNANDUTPut(b, p, kind, sector, ((r % 13u) == 0) ? 0xfffffffful : ((r >> 6) % 6u),
                          ((r % 4u) == 0) ? edge[(r >> 12) & 7u] : ((r >> 12) % 1024u), len,
                          (uint8_t)(r >> 3));
        }
        SSF_ASSERT(_SSFNANDUTMount());
        for (s = 0; s < SSF_NAND_UT_SECTORS; s++)
        {
            part = _SSFNANDUTPart(s, &offset, &at, &size);
            memset(_ssfNANDUTBuf, 0xa5, size + 1u);
            (void)SSFNANDRead(part, offset, _ssfNANDUTBuf, size);
            SSF_ASSERT(_ssfNANDUTBuf[size] == 0xa5u);
            (void)SSFNANDProgram(part, offset + (size / 2u), _ssfNANDUTBuf, 9u);
            (void)SSFNANDRead(part, offset + 1u, _ssfNANDUTBuf, size - 1u);
        }
        /* An erase always gives a sector that works */
        memset(_ssfNANDUTNow, 0xff, sizeof(_ssfNANDUTNow));
        memset(_ssfNANDUTHasOther, 0, sizeof(_ssfNANDUTHasOther));
        memset(_ssfNANDUTMayFail, 0, sizeof(_ssfNANDUTMayFail));
        memset(_ssfNANDUTIsWritten, 0, sizeof(_ssfNANDUTIsWritten));
        _SSFNANDUTRecovers();
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Format: erases everything, is run again after a cut, and needs every page 0 read.             */
/* --------------------------------------------------------------------------------------------- */
static void _SSFNANDUTFormat(void)
{
    uint32_t writes;
    uint32_t at;

    _SSFNANDUTFilled();
    writes = _SSFNANDUTWrites();
    SSF_ASSERT(SSFNANDFormat(&_ssfNANDUT, &_ssfNANDUTSim, &_ssfNANDUTGeo, _ssfNANDUTParts, 2));
    SSF_ASSERT((_SSFNANDUTWrites() - writes) == SSF_NAND_UT_BLOCKS);
    memset(_ssfNANDUTNow, 0xff, sizeof(_ssfNANDUTNow));
    memset(_ssfNANDUTIsWritten, 0, sizeof(_ssfNANDUTIsWritten));
    _SSFNANDUTRemount();
    _SSFNANDUTCheck();
    SSFNANDUnmount(&_ssfNANDUT);

    /* A page 0 that the port cannot read: false, and no block after it is erased */
    _SSFNANDUTFilled();
    writes = _SSFNANDUTWrites();
    SSFNANDSimReadFailAt(&_ssfNANDUTSim, 2u, 1u);
    SSF_ASSERT(SSFNANDFormat(&_ssfNANDUT, &_ssfNANDUTSim, &_ssfNANDUTGeo, _ssfNANDUTParts, 2) ==
               false);
    SSF_ASSERT((_SSFNANDUTWrites() - writes) == 2u);
    SSF_ASSERT(_ssfNANDUT.magic == 0);

    /* Cut at each erase, then run again: a blank device */
    for (at = 0; at < SSF_NAND_UT_BLOCKS; at += 5u)
    {
        _SSFNANDUTFilled();
        SSFNANDSimCutAt(&_ssfNANDUTSim, at, SSF_NAND_SIM_CUT_TORN);
        (void)SSFNANDFormat(&_ssfNANDUT, &_ssfNANDUTSim, &_ssfNANDUTGeo, _ssfNANDUTParts, 2);
        SSFNANDSimPowerOn(&_ssfNANDUTSim);
        SSF_ASSERT(SSFNANDFormat(&_ssfNANDUT, &_ssfNANDUTSim, &_ssfNANDUTGeo, _ssfNANDUTParts,
                                 2));
        memset(_ssfNANDUTNow, 0xff, sizeof(_ssfNANDUTNow));
        memset(_ssfNANDUTIsWritten, 0, sizeof(_ssfNANDUTIsWritten));
        _SSFNANDUTRemount();
        _SSFNANDUTCheck();
        _SSFNANDUTRecovers();
        SSFNANDUnmount(&_ssfNANDUT);
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Random histories with a cut now and then, of every kind.                                      */
/* --------------------------------------------------------------------------------------------- */
static void _SSFNANDUTWalk(uint16_t steps)
{
    uint32_t offset;
    uint32_t at;
    uint32_t size;
    uint32_t within;
    uint32_t len;
    uint32_t r;
    uint16_t i;
    uint16_t s;
    bool isOK;

    _SSFNANDUTFresh();
    for (i = 0; i < steps; i++)
    {
        r = _SSFNANDUTNext();
        s = (uint16_t)(r % SSF_NAND_UT_SECTORS);
        (void)_SSFNANDUTPart(s, &offset, &at, &size);
        if ((r % 17u) == 0)
        {
            SSFNANDSimCutAt(&_ssfNANDUTSim, (r >> 5) % 5u, (SSFNANDSimCut_t)((r >> 9) % 4u));
        }
        if ((r % 5u) == 0) isOK = _SSFNANDUTErase(s);
        else
        {
            /* Bytes not programmed since the sector's erase, and not after a cut program */
            within = (r >> 5) % size;
            for (len = 0; (len < (1u + ((r >> 14) % 600u))) && ((within + len) < size) &&
                 (_ssfNANDUTIsWritten[at + within + len] == false) &&
                 (_ssfNANDUTHasOther[at + within + len] == false); len++);
            if (len == 0) continue;
            isOK = _SSFNANDUTProgram(s, within, len);
        }
        /* Refused or cut: after the mount the sector is erased before it is programmed */
        if (isOK == false)
        {
            _SSFNANDUTRemount();
            _SSFNANDUTCheck();
            if ((r % 2u) == 0) SSFNANDSimAge(&_ssfNANDUTSim);
            SSF_ASSERT(_SSFNANDUTErase(s));
        }
        /* A cut in the erase of an old block fails no call: the power is off all the same */
        if (((r % 23u) == 0) || _ssfNANDUTSim.isPoweredOff) _SSFNANDUTRemount();
        if ((r % 3u) == 0) _SSFNANDUTCheck();
    }
    _SSFNANDUTCheck();
    SSFNANDUnmount(&_ssfNANDUT);
}

/* --------------------------------------------------------------------------------------------- */
/* ssfnand unit test entry point.                                                                */
/* --------------------------------------------------------------------------------------------- */
void SSFNANDUnitTest(void)
{
    SSFNANDSimCut_t cut;

    _SSFNANDUTDBC();
    _SSFNANDUTBasic();
    _SSFNANDUTOnFlash();
    /* It loses pages with two bit errors each, two pages at once */
    if (SSF_NAND_SIM_MAX_ERRORS >= 4u) _SSFNANDUTStarts();
    for (cut = SSF_NAND_SIM_CUT_CLEAN; cut < SSF_NAND_SIM_CUT_MAX; cut = (SSFNANDSimCut_t)(cut + 1))
    { _SSFNANDUTCuts(cut); }
    _SSFNANDUTFailures(SSF_NAND_SIM_FAIL_STATUS);
    _SSFNANDUTFailures(SSF_NAND_SIM_FAIL_LATE);
    /* It loses pages with two bit errors each, two pages at once */
    if (SSF_NAND_SIM_MAX_ERRORS >= 4u) _SSFNANDUTDecay();
    _SSFNANDUTBadReads();
    _SSFNANDUTBadBlocks();
    _SSFNANDUTFormat();
    _SSFNANDUTHostile();
    _SSFNANDUTWalk(20000u);
    if (_ssfNANDUT.magic != 0) SSFNANDUnmount(&_ssfNANDUT);
    SSFNANDSimDeInit(&_ssfNANDUTSim);
    memset(&_ssfNANDUTSim, 0, sizeof(_ssfNANDUTSim));
}
#endif /* SSF_CONFIG_NAND_UNIT_TEST */
