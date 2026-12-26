/* --------------------------------------------------------------------------------------------- */
/* Small System Framework                                                                        */
/*                                                                                               */
/* ssfnandsim_ut.c                                                                               */
/* Provides unit tests for the SLC NAND flash simulator.                                         */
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

#if SSF_CONFIG_NANDSIM_UNIT_TEST == 1

/* --------------------------------------------------------------------------------------------- */
/* Defines                                                                                       */
/* --------------------------------------------------------------------------------------------- */
#define SSF_NAND_SIM_UT_BLOCKS  (4u)
#define SSF_NAND_SIM_UT_PPB     (4u)
#define SSF_NAND_SIM_UT_PAGE    (512u)
#define SSF_NAND_SIM_UT_SPARE   (16u)
#define SSF_NAND_SIM_UT_PAGES   (SSF_NAND_SIM_UT_BLOCKS * SSF_NAND_SIM_UT_PPB)
#define SSF_NAND_SIM_UT_MEM_SIZE ((SSF_NAND_SIM_UT_PAGES * \
                                   (SSF_NAND_SIM_UT_PAGE + SSF_NAND_SIM_UT_SPARE + 1u)) + \
                                  (SSF_NAND_SIM_UT_BLOCKS * 3u))

/* --------------------------------------------------------------------------------------------- */
/* Unit test data                                                                                */
/* --------------------------------------------------------------------------------------------- */
static uint8_t _ssfNANDSimUTMem[SSF_NAND_SIM_UT_MEM_SIZE];
static uint32_t _ssfNANDSimUTEraseCounts[SSF_NAND_SIM_UT_BLOCKS];
static uint8_t _ssfNANDSimUTData[SSF_NAND_SIM_UT_PAGE];
static uint8_t _ssfNANDSimUTSpare[SSF_NAND_SIM_UT_SPARE];
static uint8_t _ssfNANDSimUTDataOut[SSF_NAND_SIM_UT_PAGE];
static uint8_t _ssfNANDSimUTSpareOut[SSF_NAND_SIM_UT_SPARE];

/* --------------------------------------------------------------------------------------------- */
/* Sets geoOut to the unit test geometry: 2 codewords of 256 + 8 bytes, 2 bits corrected each.  */
/* --------------------------------------------------------------------------------------------- */
static void _SSFNANDSimUTGeo(SSFNANDSimGeometry_t *geoOut)
{
    memset(geoOut, 0, sizeof(SSFNANDSimGeometry_t));
    geoOut->blockCount = SSF_NAND_SIM_UT_BLOCKS;
    geoOut->pagesPerBlock = SSF_NAND_SIM_UT_PPB;
    geoOut->pageSize = SSF_NAND_SIM_UT_PAGE;
    geoOut->spareSize = SSF_NAND_SIM_UT_SPARE;
    geoOut->codewords = 2;
    geoOut->eccBits = 2;
    geoOut->bbmOffset = 0;
    geoOut->isBitCountReported = true;
}

/* --------------------------------------------------------------------------------------------- */
/* Initializes sim with the unit test geometry, isBitCountReported as given.                    */
/* --------------------------------------------------------------------------------------------- */
static void _SSFNANDSimUTInit(SSFNANDSim_t *sim, bool isBitCountReported)
{
    SSFNANDSimGeometry_t geo;

    _SSFNANDSimUTGeo(&geo);
    geo.isBitCountReported = isBitCountReported;
    memset(sim, 0, sizeof(SSFNANDSim_t));
    memset(_ssfNANDSimUTMem, 0x5a, sizeof(_ssfNANDSimUTMem));
    memset(_ssfNANDSimUTEraseCounts, 0, sizeof(_ssfNANDSimUTEraseCounts));
    SSFNANDSimInit(sim, _ssfNANDSimUTMem, sizeof(_ssfNANDSimUTMem), &geo,
                   _ssfNANDSimUTEraseCounts);
}

/* --------------------------------------------------------------------------------------------- */
/* Fills the page and spare buffers with a pattern made from tag; the bad-block byte stays 0xFF. */
/* --------------------------------------------------------------------------------------------- */
static void _SSFNANDSimUTFill(uint8_t tag)
{
    size_t i;

    for (i = 0; i < sizeof(_ssfNANDSimUTData); i++)
    { _ssfNANDSimUTData[i] = (uint8_t)((i * 7u) + tag); }
    for (i = 0; i < sizeof(_ssfNANDSimUTSpare); i++)
    { _ssfNANDSimUTSpare[i] = (uint8_t)((i * 13u) + tag); }
    _ssfNANDSimUTSpare[0] = 0xff;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if len bytes at buf all equal val.                                               */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFNANDSimUTAllEqual(const uint8_t *buf, size_t len, uint8_t val)
{
    size_t i;

    for (i = 0; i < len; i++) { if (buf[i] != val) return false; }
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Reads block/page into the out buffers; returns the ECC result, bitsOut set when not NULL.    */
/* --------------------------------------------------------------------------------------------- */
static SSFNANDEcc_t _SSFNANDSimUTRead(SSFNANDSim_t *sim, uint16_t block, uint16_t page,
                                      uint8_t *bitsOut)
{
    SSFNANDEcc_t ecc = SSF_NAND_ECC_MAX;
    uint8_t bits = 0x5a;

    memset(_ssfNANDSimUTDataOut, 0x5a, sizeof(_ssfNANDSimUTDataOut));
    memset(_ssfNANDSimUTSpareOut, 0x5a, sizeof(_ssfNANDSimUTSpareOut));
    SSF_ASSERT(SSFNANDSimPageRead(sim, block, page, _ssfNANDSimUTDataOut, _ssfNANDSimUTSpareOut,
                                  &ecc, &bits));
    if (bitsOut != NULL) *bitsOut = bits;
    return ecc;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if the out buffers hold the pattern in the page and spare buffers.               */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFNANDSimUTOutIsFill(void)
{
    return (memcmp(_ssfNANDSimUTDataOut, _ssfNANDSimUTData, sizeof(_ssfNANDSimUTData)) == 0) &&
           (memcmp(_ssfNANDSimUTSpareOut, _ssfNANDSimUTSpare, sizeof(_ssfNANDSimUTSpare)) == 0);
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if the out buffers read as an erased page.                                       */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFNANDSimUTOutIsErased(void)
{
    return _SSFNANDSimUTAllEqual(_ssfNANDSimUTDataOut, sizeof(_ssfNANDSimUTDataOut), 0xff) &&
           _SSFNANDSimUTAllEqual(_ssfNANDSimUTSpareOut, sizeof(_ssfNANDSimUTSpareOut), 0xff);
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests the argument contracts of Init, DeInit and MemSize.                                */
/* --------------------------------------------------------------------------------------------- */
static void _SSFNANDSimUTInitDBC(void)
{
    SSFNANDSim_t sim;
    SSFNANDSimGeometry_t geo;
    SSFNANDSimGeometry_t g;
    SSFNANDSimCounters_t counters;
    size_t memSize;

    _SSFNANDSimUTGeo(&geo);
    memSize = SSFNANDSimMemSize(&geo);
    SSF_ASSERT(memSize == SSF_NAND_SIM_UT_MEM_SIZE);
    SSF_ASSERT_TEST(SSFNANDSimMemSize(NULL));

    memset(&sim, 0, sizeof(sim));
    SSF_ASSERT_TEST(SSFNANDSimInit(NULL, _ssfNANDSimUTMem, memSize, &geo, NULL));
    SSF_ASSERT_TEST(SSFNANDSimInit(&sim, NULL, memSize, &geo, NULL));
    SSF_ASSERT_TEST(SSFNANDSimInit(&sim, _ssfNANDSimUTMem, memSize - 1u, &geo, NULL));
    SSF_ASSERT_TEST(SSFNANDSimInit(&sim, _ssfNANDSimUTMem, memSize, NULL, NULL));

    /* Each geometry field out of range asserts, in MemSize and in Init */
#define SSF_NAND_SIM_UT_BAD_GEO(field, val) do { \
        g = geo; g.field = (val); \
        SSF_ASSERT_TEST(SSFNANDSimMemSize(&g)); \
        SSF_ASSERT_TEST(SSFNANDSimInit(&sim, _ssfNANDSimUTMem, memSize, &g, NULL)); \
    } while (0)
    SSF_NAND_SIM_UT_BAD_GEO(blockCount, 0);
    SSF_NAND_SIM_UT_BAD_GEO(pagesPerBlock, 0);
    SSF_NAND_SIM_UT_BAD_GEO(pageSize, 511);
    SSF_NAND_SIM_UT_BAD_GEO(pageSize, 16385);
    SSF_NAND_SIM_UT_BAD_GEO(pageSize, 513);
    SSF_NAND_SIM_UT_BAD_GEO(spareSize, 0);
    SSF_NAND_SIM_UT_BAD_GEO(spareSize, 17);
    SSF_NAND_SIM_UT_BAD_GEO(codewords, 0);
    SSF_NAND_SIM_UT_BAD_GEO(codewords, SSF_NAND_SIM_MAX_CODEWORDS + 1u);
    SSF_NAND_SIM_UT_BAD_GEO(eccBits, 0);
    SSF_NAND_SIM_UT_BAD_GEO(bbmOffset, SSF_NAND_SIM_UT_SPARE);
#undef SSF_NAND_SIM_UT_BAD_GEO

    /* Init erases the device and clears counters; double init asserts; DeInit allows reinit */
    _SSFNANDSimUTInit(&sim, true);
    SSFNANDSimGetGeometry(&sim, &g);
    SSF_ASSERT(memcmp(&g, &geo, sizeof(g)) == 0);
    SSFNANDSimGetCounters(&sim, &counters);
    SSF_ASSERT((counters.reads == 0) && (counters.programs == 0) && (counters.erases == 0) &&
               (counters.corrected == 0) && (counters.uncorrectable == 0));
    SSF_ASSERT(_SSFNANDSimUTRead(&sim, SSF_NAND_SIM_UT_BLOCKS - 1u, SSF_NAND_SIM_UT_PPB - 1u,
                                 NULL) == SSF_NAND_ECC_OK);
    SSF_ASSERT(_SSFNANDSimUTOutIsErased());
    SSF_ASSERT_TEST(SSFNANDSimInit(&sim, _ssfNANDSimUTMem, memSize, &geo, NULL));
    SSFNANDSimDeInit(&sim);
    SSF_ASSERT_TEST(SSFNANDSimDeInit(&sim));
    SSF_ASSERT_TEST(SSFNANDSimDeInit(NULL));
    SSF_ASSERT_TEST(SSFNANDSimPageRead(&sim, 0, 0, _ssfNANDSimUTDataOut, NULL, NULL, NULL));
    SSFNANDSimInit(&sim, _ssfNANDSimUTMem, memSize, &geo, NULL);
    SSFNANDSimDeInit(&sim);
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests the argument contracts of the port and control functions.                          */
/* --------------------------------------------------------------------------------------------- */
static void _SSFNANDSimUTArgsDBC(void)
{
    SSFNANDSim_t sim;
    SSFNANDSimGeometry_t g;
    SSFNANDSimCounters_t c;
    SSFNANDEcc_t ecc;
    uint8_t seed[SSF_PRNG_ENTROPY_SIZE];

    _SSFNANDSimUTInit(&sim, true);
    _SSFNANDSimUTFill(1);
    memset(seed, 1, sizeof(seed));

    SSF_ASSERT_TEST(SSFNANDSimPageRead(NULL, 0, 0, _ssfNANDSimUTDataOut, NULL, &ecc, NULL));
    SSF_ASSERT_TEST(SSFNANDSimPageRead(&sim, SSF_NAND_SIM_UT_BLOCKS, 0, _ssfNANDSimUTDataOut,
                                       NULL, &ecc, NULL));
    SSF_ASSERT_TEST(SSFNANDSimPageRead(&sim, 0, SSF_NAND_SIM_UT_PPB, _ssfNANDSimUTDataOut,
                                       NULL, &ecc, NULL));
    SSF_ASSERT_TEST(SSFNANDSimPageRead(&sim, 0, 0, NULL, NULL, &ecc, NULL));
    SSF_ASSERT_TEST(SSFNANDSimPageRead(&sim, 0, 0, _ssfNANDSimUTDataOut, NULL, NULL, NULL));

    SSF_ASSERT_TEST(SSFNANDSimPageProgram(NULL, 0, 0, _ssfNANDSimUTData, NULL));
    SSF_ASSERT_TEST(SSFNANDSimPageProgram(&sim, SSF_NAND_SIM_UT_BLOCKS, 0, _ssfNANDSimUTData,
                                          NULL));
    SSF_ASSERT_TEST(SSFNANDSimPageProgram(&sim, 0, SSF_NAND_SIM_UT_PPB, _ssfNANDSimUTData, NULL));
    SSF_ASSERT_TEST(SSFNANDSimPageProgram(&sim, 0, 0, NULL, _ssfNANDSimUTSpare));

    SSF_ASSERT_TEST(SSFNANDSimBlockErase(NULL, 0));
    SSF_ASSERT_TEST(SSFNANDSimBlockErase(&sim, SSF_NAND_SIM_UT_BLOCKS));

    SSF_ASSERT_TEST(SSFNANDSimSetSeed(NULL, seed, sizeof(seed)));
    SSF_ASSERT_TEST(SSFNANDSimSetSeed(&sim, NULL, sizeof(seed)));
    SSF_ASSERT_TEST(SSFNANDSimSetSeed(&sim, seed, sizeof(seed) - 1u));
    SSF_ASSERT_TEST(SSFNANDSimCutAt(NULL, 0, SSF_NAND_SIM_CUT_CLEAN));
    SSF_ASSERT_TEST(SSFNANDSimCutAt(&sim, 0, SSF_NAND_SIM_CUT_MIN));
    SSF_ASSERT_TEST(SSFNANDSimCutAt(&sim, 0, SSF_NAND_SIM_CUT_MAX));
    SSF_ASSERT_TEST(SSFNANDSimFailAt(NULL, 0, SSF_NAND_SIM_FAIL_STATUS));
    SSF_ASSERT_TEST(SSFNANDSimFailAt(&sim, 0, SSF_NAND_SIM_FAIL_MIN));
    SSF_ASSERT_TEST(SSFNANDSimFailAt(&sim, 0, SSF_NAND_SIM_FAIL_MAX));
    SSF_ASSERT_TEST(SSFNANDSimReadFailAt(NULL, 0, 1));
    SSF_ASSERT_TEST(SSFNANDSimReadEccFailAt(NULL, 0, 1));
    SSF_ASSERT_TEST(SSFNANDSimReadFaultAt(NULL, 0, 0, SSF_NAND_SIM_READ_FAULT_ECC, 1));
    SSF_ASSERT_TEST(SSFNANDSimReadFaultAt(&sim, SSF_NAND_SIM_UT_BLOCKS, 0,
                                          SSF_NAND_SIM_READ_FAULT_ECC, 1));
    SSF_ASSERT_TEST(SSFNANDSimReadFaultAt(&sim, 0, SSF_NAND_SIM_UT_PPB,
                                          SSF_NAND_SIM_READ_FAULT_ECC, 1));
    SSF_ASSERT_TEST(SSFNANDSimReadFaultAt(&sim, 0, 0, SSF_NAND_SIM_READ_FAULT_MIN, 1));
    SSF_ASSERT_TEST(SSFNANDSimReadFaultAt(&sim, 0, 0, SSF_NAND_SIM_READ_FAULT_MAX, 1));
    SSF_ASSERT_TEST(SSFNANDSimPowerOn(NULL));
    SSF_ASSERT_TEST(SSFNANDSimFlipBit(NULL, 0, 0, 0, 0));
    SSF_ASSERT_TEST(SSFNANDSimFlipBit(&sim, SSF_NAND_SIM_UT_BLOCKS, 0, 0, 0));
    SSF_ASSERT_TEST(SSFNANDSimFlipBit(&sim, 0, SSF_NAND_SIM_UT_PPB, 0, 0));
    SSF_ASSERT_TEST(SSFNANDSimFlipBit(&sim, 0, 0, SSF_NAND_SIM_UT_PAGE + SSF_NAND_SIM_UT_SPARE,
                                      0));
    SSF_ASSERT_TEST(SSFNANDSimFlipBit(&sim, 0, 0, 0, 8));
    SSF_ASSERT_TEST(SSFNANDSimAge(NULL));
    SSF_ASSERT_TEST(SSFNANDSimSetFactoryBad(NULL, 0));
    SSF_ASSERT_TEST(SSFNANDSimSetFactoryBad(&sim, SSF_NAND_SIM_UT_BLOCKS));
    SSF_ASSERT_TEST(SSFNANDSimSetWorn(NULL, 0));
    SSF_ASSERT_TEST(SSFNANDSimSetWorn(&sim, SSF_NAND_SIM_UT_BLOCKS));
    SSF_ASSERT_TEST(SSFNANDSimGetGeometry(NULL, &g));
    SSF_ASSERT_TEST(SSFNANDSimGetGeometry(&sim, NULL));
    SSF_ASSERT_TEST(SSFNANDSimGetCounters(NULL, &c));
    SSF_ASSERT_TEST(SSFNANDSimGetCounters(&sim, NULL));
    SSFNANDSimDeInit(&sim);
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests a read outage.                                                                     */
/* --------------------------------------------------------------------------------------------- */
static void _SSFNANDSimUTReadFail(void)
{
    SSFNANDSim_t sim;
    SSFNANDSimCounters_t c;
    SSFNANDEcc_t ecc;

    _SSFNANDSimUTInit(&sim, true);
    _SSFNANDSimUTFill(1);
    SSF_ASSERT(SSFNANDSimPageProgram(&sim, 0, 1, _ssfNANDSimUTData, NULL));

    /* A read outage lets reads through, fails its count, and ends; the data stands */
    SSFNANDSimReadFailAt(&sim, 1u, 2u);
    SSF_ASSERT(SSFNANDSimPageRead(&sim, 0, 1, _ssfNANDSimUTDataOut, NULL, &ecc, NULL));
    SSF_ASSERT(SSFNANDSimPageRead(&sim, 0, 1, _ssfNANDSimUTDataOut, NULL, &ecc, NULL) == false);
    SSF_ASSERT(SSFNANDSimPageRead(&sim, 0, 1, _ssfNANDSimUTDataOut, NULL, &ecc, NULL) == false);
    SSF_ASSERT(_SSFNANDSimUTRead(&sim, 0, 1, NULL) == SSF_NAND_ECC_OK);
    SSF_ASSERT(memcmp(_ssfNANDSimUTDataOut, _ssfNANDSimUTData, sizeof(_ssfNANDSimUTData)) == 0);
    SSFNANDSimReadFailAt(&sim, 0, 1u);
    SSFNANDSimReadFailAt(&sim, 0, 0);
    SSF_ASSERT(_SSFNANDSimUTRead(&sim, 0, 1, NULL) == SSF_NAND_ECC_OK);
    /* A read that fails is not counted */
    SSFNANDSimGetCounters(&sim, &c);
    SSF_ASSERT(c.reads == 3u);

    /* A run of reads that do not correct lets reads through, then reports UNCORRECTABLE with */
    /* wrong bits for its count, and ends; the page keeps its data and the reads are counted  */
    SSFNANDSimReadEccFailAt(&sim, 1u, 2u);
    SSF_ASSERT(_SSFNANDSimUTRead(&sim, 0, 1, NULL) == SSF_NAND_ECC_OK);
    SSF_ASSERT(_SSFNANDSimUTRead(&sim, 0, 1, NULL) == SSF_NAND_ECC_UNCORRECTABLE);
    SSF_ASSERT(memcmp(_ssfNANDSimUTDataOut, _ssfNANDSimUTData, sizeof(_ssfNANDSimUTData)) != 0);
    SSF_ASSERT(_SSFNANDSimUTRead(&sim, 0, 1, NULL) == SSF_NAND_ECC_UNCORRECTABLE);
    SSF_ASSERT(_SSFNANDSimUTRead(&sim, 0, 1, NULL) == SSF_NAND_ECC_OK);
    SSF_ASSERT(memcmp(_ssfNANDSimUTDataOut, _ssfNANDSimUTData, sizeof(_ssfNANDSimUTData)) == 0);
    SSFNANDSimReadEccFailAt(&sim, 0, 1u);
    SSFNANDSimReadEccFailAt(&sim, 0, 0);
    SSF_ASSERT(_SSFNANDSimUTRead(&sim, 0, 1, NULL) == SSF_NAND_ECC_OK);
    SSFNANDSimGetCounters(&sim, &c);
    SSF_ASSERT(c.reads == 8u);
    SSF_ASSERT(c.uncorrectable == 2u);
    SSFNANDSimDeInit(&sim);
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests a read fault on one page (A1-04): its next reads report UNCORRECTABLE or read      */
/* erased, the count given, then the page reads what it holds with its bit errors forgotten.     */
/* --------------------------------------------------------------------------------------------- */
static void _SSFNANDSimUTReadFault(void)
{
    SSFNANDSim_t sim;
    SSFNANDSimCounters_t c;
    SSFNANDSimCounters_t d;
    SSFNANDEcc_t ecc;
    uint8_t bits;

    _SSFNANDSimUTInit(&sim, true);
    _SSFNANDSimUTFill(7);
    SSF_ASSERT(SSFNANDSimPageProgram(&sim, 0, 0, _ssfNANDSimUTData, _ssfNANDSimUTSpare));
    SSF_ASSERT(SSFNANDSimPageProgram(&sim, 0, 1, _ssfNANDSimUTData, _ssfNANDSimUTSpare));

    /* No bit errors: the page's reads, the count given, report UNCORRECTABLE with no bit count */
    /* and the data as programmed; reads of other pages are good and do not count               */
    SSFNANDSimReadFaultAt(&sim, 0, 1, SSF_NAND_SIM_READ_FAULT_ECC, 2u);
    SSF_ASSERT(_SSFNANDSimUTRead(&sim, 0, 0, NULL) == SSF_NAND_ECC_OK);
    SSF_ASSERT(_SSFNANDSimUTRead(&sim, 0, 1, &bits) == SSF_NAND_ECC_UNCORRECTABLE);
    SSF_ASSERT(bits == SSF_NAND_ECC_BITS_UNKNOWN);
    SSF_ASSERT(_SSFNANDSimUTOutIsFill());
    SSF_ASSERT(_SSFNANDSimUTRead(&sim, 0, 1, NULL) == SSF_NAND_ECC_UNCORRECTABLE);
    SSF_ASSERT(_SSFNANDSimUTRead(&sim, 0, 1, &bits) == SSF_NAND_ECC_OK);
    SSF_ASSERT((bits == 0) && _SSFNANDSimUTOutIsFill());
    SSFNANDSimGetCounters(&sim, &c);
    SSF_ASSERT((c.reads == 4u) && (c.uncorrectable == 2u));

    /* A bit error ECC would correct comes back with the data; after the last read it is gone */
    SSF_ASSERT(SSFNANDSimFlipBit(&sim, 0, 1, 5, 3));
    SSFNANDSimReadFaultAt(&sim, 0, 1, SSF_NAND_SIM_READ_FAULT_ECC, 1u);
    SSF_ASSERT(_SSFNANDSimUTRead(&sim, 0, 1, NULL) == SSF_NAND_ECC_UNCORRECTABLE);
    SSF_ASSERT(_ssfNANDSimUTDataOut[5] == (uint8_t)(_ssfNANDSimUTData[5] ^ 0x08u));
    SSF_ASSERT(_SSFNANDSimUTRead(&sim, 0, 1, NULL) == SSF_NAND_ECC_OK);
    SSF_ASSERT(_SSFNANDSimUTOutIsFill());

    /* A count of 0 ends the fault at once, the same way; another page keeps its bit errors */
    SSF_ASSERT(SSFNANDSimFlipBit(&sim, 0, 1, 5, 3));
    SSF_ASSERT(SSFNANDSimFlipBit(&sim, 0, 0, 6, 0));
    SSFNANDSimReadFaultAt(&sim, 0, 1, SSF_NAND_SIM_READ_FAULT_ECC, UINT32_MAX);
    SSF_ASSERT(_SSFNANDSimUTRead(&sim, 0, 1, NULL) == SSF_NAND_ECC_UNCORRECTABLE);
    SSF_ASSERT(_SSFNANDSimUTRead(&sim, 0, 1, NULL) == SSF_NAND_ECC_UNCORRECTABLE);
    SSFNANDSimReadFaultAt(&sim, 0, 1, SSF_NAND_SIM_READ_FAULT_ECC, 0);
    SSF_ASSERT(_SSFNANDSimUTRead(&sim, 0, 1, NULL) == SSF_NAND_ECC_OK);
    SSF_ASSERT(_SSFNANDSimUTRead(&sim, 0, 0, NULL) == SSF_NAND_ECC_CORRECTED);
    SSF_ASSERT(SSFNANDSimFlipBit(&sim, 0, 1, 5, 3));
    SSFNANDSimReadFaultAt(&sim, 0, 1, SSF_NAND_SIM_READ_FAULT_ECC, 0);   /* With none armed too */
    SSF_ASSERT(_SSFNANDSimUTRead(&sim, 0, 1, NULL) == SSF_NAND_ECC_OK);
    SSF_ASSERT(_SSFNANDSimUTRead(&sim, 0, 0, NULL) == SSF_NAND_ECC_CORRECTED);

    /* ERASED: the reads find a clean erased page, whatever it holds and whatever else is armed; */
    /* they count as reads only. The page stays used                                             */
    SSFNANDSimGetCounters(&sim, &c);
    SSF_ASSERT(SSFNANDSimFlipBit(&sim, 0, 1, 5, 3));
    SSFNANDSimReadFaultAt(&sim, 0, 1, SSF_NAND_SIM_READ_FAULT_ERASED, 2u);
    SSFNANDSimReadEccFailAt(&sim, 0, 1u);
    SSF_ASSERT(_SSFNANDSimUTRead(&sim, 0, 1, &bits) == SSF_NAND_ECC_OK);
    SSF_ASSERT((bits == 0) && _SSFNANDSimUTOutIsErased());
    SSF_ASSERT(_SSFNANDSimUTRead(&sim, 0, 0, NULL) == SSF_NAND_ECC_CORRECTED);
    SSF_ASSERT(_SSFNANDSimUTRead(&sim, 0, 1, NULL) == SSF_NAND_ECC_OK);
    SSF_ASSERT(_SSFNANDSimUTOutIsErased());
    SSF_ASSERT(_SSFNANDSimUTRead(&sim, 0, 1, NULL) == SSF_NAND_ECC_OK);
    SSF_ASSERT(_SSFNANDSimUTOutIsFill());
    SSFNANDSimGetCounters(&sim, &d);
    SSF_ASSERT((d.reads == (c.reads + 4u)) && (d.corrected == (c.corrected + 1u)) &&
               (d.uncorrectable == c.uncorrectable));
    SSF_ASSERT_TEST(SSFNANDSimPageProgram(&sim, 0, 1, _ssfNANDSimUTData, NULL));

    /* One page at a time: arming ends the fault armed, its page's bit errors forgotten */
    SSF_ASSERT(SSFNANDSimFlipBit(&sim, 0, 1, 5, 3));
    SSFNANDSimReadFaultAt(&sim, 0, 1, SSF_NAND_SIM_READ_FAULT_ECC, UINT32_MAX);
    SSFNANDSimReadFaultAt(&sim, 0, 0, SSF_NAND_SIM_READ_FAULT_ECC, 1u);
    SSF_ASSERT(_SSFNANDSimUTRead(&sim, 0, 1, NULL) == SSF_NAND_ECC_OK);
    SSF_ASSERT(_SSFNANDSimUTRead(&sim, 0, 0, NULL) == SSF_NAND_ECC_UNCORRECTABLE);
    SSF_ASSERT(_ssfNANDSimUTDataOut[6] == (uint8_t)(_ssfNANDSimUTData[6] ^ 0x01u));
    SSF_ASSERT(_SSFNANDSimUTRead(&sim, 0, 0, NULL) == SSF_NAND_ECC_OK);

    /* A read that fails at the port, or while off, is not one of the count */
    SSFNANDSimReadFaultAt(&sim, 0, 0, SSF_NAND_SIM_READ_FAULT_ECC, 1u);
    SSFNANDSimReadFailAt(&sim, 0, 1u);
    SSF_ASSERT(SSFNANDSimPageRead(&sim, 0, 0, _ssfNANDSimUTDataOut, NULL, &ecc, NULL) == false);
    SSFNANDSimCutAt(&sim, 0, SSF_NAND_SIM_CUT_CLEAN);
    SSF_ASSERT(SSFNANDSimPageProgram(&sim, 0, 2, _ssfNANDSimUTData, NULL) == false);
    SSF_ASSERT(SSFNANDSimPageRead(&sim, 0, 0, _ssfNANDSimUTDataOut, NULL, &ecc, NULL) == false);
    SSFNANDSimPowerOn(&sim);
    SSF_ASSERT(_SSFNANDSimUTRead(&sim, 0, 0, NULL) == SSF_NAND_ECC_UNCORRECTABLE);
    SSF_ASSERT(_SSFNANDSimUTRead(&sim, 0, 0, NULL) == SSF_NAND_ECC_OK);

    /* A program of the page or an erase of its block does not end the fault: it counts reads */
    SSFNANDSimReadFaultAt(&sim, 0, 2, SSF_NAND_SIM_READ_FAULT_ECC, 3u);
    SSF_ASSERT(_SSFNANDSimUTRead(&sim, 0, 2, NULL) == SSF_NAND_ECC_UNCORRECTABLE);
    SSF_ASSERT(_SSFNANDSimUTOutIsErased());
    SSF_ASSERT(SSFNANDSimPageProgram(&sim, 0, 2, _ssfNANDSimUTData, _ssfNANDSimUTSpare));
    SSF_ASSERT(_SSFNANDSimUTRead(&sim, 0, 2, NULL) == SSF_NAND_ECC_UNCORRECTABLE);
    SSF_ASSERT(_SSFNANDSimUTOutIsFill());
    SSF_ASSERT(SSFNANDSimBlockErase(&sim, 0));
    SSF_ASSERT(_SSFNANDSimUTRead(&sim, 0, 2, NULL) == SSF_NAND_ECC_UNCORRECTABLE);
    SSF_ASSERT(_SSFNANDSimUTOutIsErased());
    SSF_ASSERT(_SSFNANDSimUTRead(&sim, 0, 2, NULL) == SSF_NAND_ECC_OK);
    SSFNANDSimDeInit(&sim);
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests whole-page programs, the page order rules (DR01, DR02), the bad-block byte rule    */
/* (DR08), erase, erase counts and counters.                                                     */
/* --------------------------------------------------------------------------------------------- */
static void _SSFNANDSimUTRules(void)
{
    SSFNANDSim_t sim;
    SSFNANDSimCounters_t c;
    SSFNANDEcc_t ecc;
    uint8_t bits;

    _SSFNANDSimUTInit(&sim, true);

    /* A program lands whole; spare NULL programs an all-0xFF spare */
    _SSFNANDSimUTFill(1);
    SSF_ASSERT(SSFNANDSimPageProgram(&sim, 0, 0, _ssfNANDSimUTData, _ssfNANDSimUTSpare));
    SSF_ASSERT(_SSFNANDSimUTRead(&sim, 0, 0, &bits) == SSF_NAND_ECC_OK);
    SSF_ASSERT(bits == 0);
    SSF_ASSERT(_SSFNANDSimUTOutIsFill());
    SSF_ASSERT(SSFNANDSimPageProgram(&sim, 0, 1, _ssfNANDSimUTData, NULL));
    SSF_ASSERT(_SSFNANDSimUTRead(&sim, 0, 1, NULL) == SSF_NAND_ECC_OK);
    SSF_ASSERT(memcmp(_ssfNANDSimUTDataOut, _ssfNANDSimUTData, sizeof(_ssfNANDSimUTData)) == 0);
    SSF_ASSERT(_SSFNANDSimUTAllEqual(_ssfNANDSimUTSpareOut, sizeof(_ssfNANDSimUTSpareOut), 0xff));

    /* Either out buffer may be NULL; bitsOut may be NULL */
    memset(_ssfNANDSimUTSpareOut, 0, sizeof(_ssfNANDSimUTSpareOut));
    SSF_ASSERT(SSFNANDSimPageRead(&sim, 0, 0, NULL, _ssfNANDSimUTSpareOut, &ecc, NULL));
    SSF_ASSERT(ecc == SSF_NAND_ECC_OK);
    SSF_ASSERT(memcmp(_ssfNANDSimUTSpareOut, _ssfNANDSimUTSpare, sizeof(_ssfNANDSimUTSpare)) == 0);
    memset(_ssfNANDSimUTDataOut, 0, sizeof(_ssfNANDSimUTDataOut));
    SSF_ASSERT(SSFNANDSimPageRead(&sim, 0, 0, _ssfNANDSimUTDataOut, NULL, &ecc, NULL));
    SSF_ASSERT(ecc == SSF_NAND_ECC_OK);
    SSF_ASSERT(memcmp(_ssfNANDSimUTDataOut, _ssfNANDSimUTData, sizeof(_ssfNANDSimUTData)) == 0);

    /* A page is programmed once; pages go in ascending order, skipping allowed */
    SSF_ASSERT_TEST(SSFNANDSimPageProgram(&sim, 0, 1, _ssfNANDSimUTData, NULL));
    SSF_ASSERT_TEST(SSFNANDSimPageProgram(&sim, 0, 0, _ssfNANDSimUTData, NULL));
    SSF_ASSERT(SSFNANDSimPageProgram(&sim, 0, 3, _ssfNANDSimUTData, NULL));
    SSF_ASSERT_TEST(SSFNANDSimPageProgram(&sim, 0, 2, _ssfNANDSimUTData, NULL));
    SSF_ASSERT(_SSFNANDSimUTRead(&sim, 0, 2, NULL) == SSF_NAND_ECC_OK);
    SSF_ASSERT(_SSFNANDSimUTOutIsErased());

    /* Blocks are independent */
    SSF_ASSERT(SSFNANDSimPageProgram(&sim, 1, 2, _ssfNANDSimUTData, NULL));
    SSF_ASSERT(SSFNANDSimPageProgram(&sim, 2, 0, _ssfNANDSimUTData, NULL));

    /* A program may not touch the bad-block byte (DR08) */
    _ssfNANDSimUTSpare[0] = 0xfe;
    SSF_ASSERT_TEST(SSFNANDSimPageProgram(&sim, 3, 0, _ssfNANDSimUTData, _ssfNANDSimUTSpare));
    _ssfNANDSimUTSpare[0] = 0xff;

    /* Erase returns every page to 0xFF and the block to page 0; other blocks keep their data */
    SSF_ASSERT(SSFNANDSimBlockErase(&sim, 0));
    SSF_ASSERT((_ssfNANDSimUTEraseCounts[0] == 1) && (_ssfNANDSimUTEraseCounts[1] == 0));
    SSF_ASSERT(_SSFNANDSimUTRead(&sim, 0, 0, NULL) == SSF_NAND_ECC_OK);
    SSF_ASSERT(_SSFNANDSimUTOutIsErased());
    SSF_ASSERT(_SSFNANDSimUTRead(&sim, 0, 3, NULL) == SSF_NAND_ECC_OK);
    SSF_ASSERT(_SSFNANDSimUTOutIsErased());
    SSF_ASSERT(_SSFNANDSimUTRead(&sim, 2, 0, NULL) == SSF_NAND_ECC_OK);
    SSF_ASSERT(memcmp(_ssfNANDSimUTDataOut, _ssfNANDSimUTData, sizeof(_ssfNANDSimUTData)) == 0);
    _SSFNANDSimUTFill(2);
    SSF_ASSERT(SSFNANDSimPageProgram(&sim, 0, 0, _ssfNANDSimUTData, _ssfNANDSimUTSpare));
    SSF_ASSERT(_SSFNANDSimUTRead(&sim, 0, 0, NULL) == SSF_NAND_ECC_OK);
    SSF_ASSERT(_SSFNANDSimUTOutIsFill());

    SSFNANDSimGetCounters(&sim, &c);
    SSF_ASSERT((c.reads == 9) && (c.programs == 6) && (c.erases == 1) && (c.corrected == 0) &&
               (c.uncorrectable == 0));
    SSFNANDSimDeInit(&sim);
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests ECC: bit errors per codeword up to eccBits correct, beyond fail; erase and program */
/* clear them; the corrected count is the worst codeword's or unknown.                           */
/* --------------------------------------------------------------------------------------------- */
static void _SSFNANDSimUTEcc(bool isBitCountReported)
{
    SSFNANDSim_t sim;
    SSFNANDSimCounters_t c;
    uint8_t bits;
    uint8_t unknownOr;
    uint16_t i;

    _SSFNANDSimUTInit(&sim, isBitCountReported);
    _SSFNANDSimUTFill(3);
    SSF_ASSERT(SSFNANDSimPageProgram(&sim, 1, 0, _ssfNANDSimUTData, _ssfNANDSimUTSpare));

    /* One flip in codeword 0 (data byte 5): corrected, 1 bit */
    SSF_ASSERT(SSFNANDSimFlipBit(&sim, 1, 0, 5, 3));
    SSF_ASSERT(_SSFNANDSimUTRead(&sim, 1, 0, &bits) == SSF_NAND_ECC_CORRECTED);
    SSF_ASSERT(_SSFNANDSimUTOutIsFill());
    unknownOr = isBitCountReported ? 1u : SSF_NAND_ECC_BITS_UNKNOWN;
    SSF_ASSERT(bits == unknownOr);

    /* A flip in codeword 1's spare chunk (spare byte 8 = codeword 1) and one in its data:      */
    /* 2 bits in codeword 1, still corrected; the count is the worst codeword                    */
    SSF_ASSERT(SSFNANDSimFlipBit(&sim, 1, 0, SSF_NAND_SIM_UT_PAGE + 8u, 0));
    SSF_ASSERT(SSFNANDSimFlipBit(&sim, 1, 0, 300, 7));
    SSF_ASSERT(_SSFNANDSimUTRead(&sim, 1, 0, &bits) == SSF_NAND_ECC_CORRECTED);
    SSF_ASSERT(_SSFNANDSimUTOutIsFill());
    unknownOr = isBitCountReported ? 2u : SSF_NAND_ECC_BITS_UNKNOWN;
    SSF_ASSERT(bits == unknownOr);

    /* Flipping the same bit twice is two errors on one cell: it stays one error */
    SSF_ASSERT(SSFNANDSimFlipBit(&sim, 1, 0, 300, 7));
    SSF_ASSERT(_SSFNANDSimUTRead(&sim, 1, 0, &bits) == SSF_NAND_ECC_CORRECTED);

    /* A third bit in codeword 1: uncorrectable; the data comes back with the flips */
    SSF_ASSERT(SSFNANDSimFlipBit(&sim, 1, 0, SSF_NAND_SIM_UT_PAGE + 15u, 1));
    SSF_ASSERT(_SSFNANDSimUTRead(&sim, 1, 0, &bits) == SSF_NAND_ECC_UNCORRECTABLE);
    SSF_ASSERT(bits == SSF_NAND_ECC_BITS_UNKNOWN);     /* No count with UNCORRECTABLE (A1-08) */
    SSF_ASSERT(_ssfNANDSimUTDataOut[5] == (uint8_t)(_ssfNANDSimUTData[5] ^ 0x08u));
    SSF_ASSERT(_ssfNANDSimUTDataOut[300] == (uint8_t)(_ssfNANDSimUTData[300] ^ 0x80u));
    SSF_ASSERT(_ssfNANDSimUTSpareOut[8] == (uint8_t)(_ssfNANDSimUTSpare[8] ^ 0x01u));
    SSF_ASSERT(_ssfNANDSimUTSpareOut[15] == (uint8_t)(_ssfNANDSimUTSpare[15] ^ 0x02u));

    /* Other pages are untouched */
    SSF_ASSERT(_SSFNANDSimUTRead(&sim, 1, 1, NULL) == SSF_NAND_ECC_OK);

    /* An erased page with a flip reads erased, corrected */
    SSF_ASSERT(SSFNANDSimFlipBit(&sim, 1, 2, 0, 0));
    SSF_ASSERT(_SSFNANDSimUTRead(&sim, 1, 2, NULL) == SSF_NAND_ECC_CORRECTED);
    SSF_ASSERT(_SSFNANDSimUTOutIsErased());

    /* A read showed it not clean erased, so a program of it traps and changes nothing (DR01, */
    /* C1-03): with one flip, or with more than the ECC corrects                              */
    SSF_ASSERT_TEST(SSFNANDSimPageProgram(&sim, 1, 2, _ssfNANDSimUTData, _ssfNANDSimUTSpare));
    SSF_ASSERT(_SSFNANDSimUTRead(&sim, 1, 2, NULL) == SSF_NAND_ECC_CORRECTED);
    SSF_ASSERT(_SSFNANDSimUTOutIsErased());
    SSF_ASSERT(SSFNANDSimFlipBit(&sim, 1, 2, 1, 0));
    SSF_ASSERT(SSFNANDSimFlipBit(&sim, 1, 2, 2, 0));
    SSF_ASSERT(_SSFNANDSimUTRead(&sim, 1, 2, NULL) == SSF_NAND_ECC_UNCORRECTABLE);
    SSF_ASSERT_TEST(SSFNANDSimPageProgram(&sim, 1, 2, _ssfNANDSimUTData, _ssfNANDSimUTSpare));

    /* The erased page beside it, with no flip, programs */
    SSF_ASSERT(SSFNANDSimPageProgram(&sim, 1, 1, _ssfNANDSimUTData, _ssfNANDSimUTSpare));
    SSF_ASSERT(_SSFNANDSimUTRead(&sim, 1, 1, NULL) == SSF_NAND_ECC_OK);
    SSF_ASSERT(_SSFNANDSimUTOutIsFill());

    SSFNANDSimGetCounters(&sim, &c);
    SSF_ASSERT((c.corrected == 5) && (c.uncorrectable == 2));

    /* A page whose flips no read showed programs, and keeps them as stuck bits: one in the */
    /* spare reads corrected with the data as programmed                                    */
    SSF_ASSERT(SSFNANDSimFlipBit(&sim, 2, 0, SSF_NAND_SIM_UT_PAGE + 9u, 4));
    SSF_ASSERT(SSFNANDSimPageProgram(&sim, 2, 0, _ssfNANDSimUTData, _ssfNANDSimUTSpare));
    SSF_ASSERT(_SSFNANDSimUTRead(&sim, 2, 0, &bits) == SSF_NAND_ECC_CORRECTED);
    SSF_ASSERT(_SSFNANDSimUTOutIsFill());
    unknownOr = isBitCountReported ? 1u : SSF_NAND_ECC_BITS_UNKNOWN;
    SSF_ASSERT(bits == unknownOr);

    /* More than the ECC corrects: reported programmed, reads uncorrectable with the flips */
    SSF_ASSERT(SSFNANDSimFlipBit(&sim, 2, 1, 7, 0));
    SSF_ASSERT(SSFNANDSimFlipBit(&sim, 2, 1, 8, 1));
    SSF_ASSERT(SSFNANDSimFlipBit(&sim, 2, 1, 9, 2));
    SSF_ASSERT(SSFNANDSimPageProgram(&sim, 2, 1, _ssfNANDSimUTData, _ssfNANDSimUTSpare));
    SSF_ASSERT(_SSFNANDSimUTRead(&sim, 2, 1, NULL) == SSF_NAND_ECC_UNCORRECTABLE);
    SSF_ASSERT(_ssfNANDSimUTDataOut[7] == (uint8_t)(_ssfNANDSimUTData[7] ^ 0x01u));
    SSF_ASSERT(_ssfNANDSimUTDataOut[8] == (uint8_t)(_ssfNANDSimUTData[8] ^ 0x02u));
    SSF_ASSERT(_ssfNANDSimUTDataOut[9] == (uint8_t)(_ssfNANDSimUTData[9] ^ 0x04u));

    /* A page read not clean whose flips then end with a read fault is clean again: it programs */
    SSF_ASSERT(SSFNANDSimFlipBit(&sim, 2, 2, 5, 5));
    SSF_ASSERT(_SSFNANDSimUTRead(&sim, 2, 2, NULL) == SSF_NAND_ECC_CORRECTED);
    SSFNANDSimReadFaultAt(&sim, 2, 2, SSF_NAND_SIM_READ_FAULT_ECC, 1);
    SSF_ASSERT(_SSFNANDSimUTRead(&sim, 2, 2, NULL) == SSF_NAND_ECC_UNCORRECTABLE);
    SSF_ASSERT(_SSFNANDSimUTRead(&sim, 2, 2, NULL) == SSF_NAND_ECC_OK);
    SSF_ASSERT(SSFNANDSimPageProgram(&sim, 2, 2, _ssfNANDSimUTData, _ssfNANDSimUTSpare));
    SSF_ASSERT(_SSFNANDSimUTRead(&sim, 2, 2, NULL) == SSF_NAND_ECC_OK);
    SSF_ASSERT(_SSFNANDSimUTOutIsFill());

    /* A read fault that shows a page with a flip clean erased does not show the flip: the */
    /* page programs                                                                       */
    SSF_ASSERT(SSFNANDSimFlipBit(&sim, 2, 3, 5, 5));
    SSFNANDSimReadFaultAt(&sim, 2, 3, SSF_NAND_SIM_READ_FAULT_ERASED, 2);
    SSF_ASSERT(_SSFNANDSimUTRead(&sim, 2, 3, NULL) == SSF_NAND_ECC_OK);
    SSF_ASSERT(_SSFNANDSimUTOutIsErased());
    SSF_ASSERT(SSFNANDSimPageProgram(&sim, 2, 3, _ssfNANDSimUTData, _ssfNANDSimUTSpare));
    SSFNANDSimReadFaultAt(&sim, 2, 3, SSF_NAND_SIM_READ_FAULT_ERASED, 0);
    SSF_ASSERT(SSFNANDSimBlockErase(&sim, 2));

    /* Erase clears the block's flips and that a read showed them: its pages read clean erased */
    /* and program again                                                                        */
    SSF_ASSERT(SSFNANDSimBlockErase(&sim, 1));
    SSF_ASSERT(_SSFNANDSimUTRead(&sim, 1, 0, NULL) == SSF_NAND_ECC_OK);
    SSF_ASSERT(_SSFNANDSimUTOutIsErased());
    SSF_ASSERT(SSFNANDSimPageProgram(&sim, 1, 2, _ssfNANDSimUTData, _ssfNANDSimUTSpare));
    SSF_ASSERT(_SSFNANDSimUTRead(&sim, 1, 2, NULL) == SSF_NAND_ECC_OK);
    SSF_ASSERT(_SSFNANDSimUTOutIsFill());
    SSF_ASSERT(SSFNANDSimBlockErase(&sim, 1));

    /* Spare errors count in the codeword of their spare chunk (A1-08): 2 in codeword 0's data */
    /* and 2 in codeword 1's spare still correct; 1 more in codeword 0's spare does not         */
    SSF_ASSERT(SSFNANDSimPageProgram(&sim, 3, 0, _ssfNANDSimUTData, _ssfNANDSimUTSpare));
    SSF_ASSERT(SSFNANDSimFlipBit(&sim, 3, 0, 1, 0));
    SSF_ASSERT(SSFNANDSimFlipBit(&sim, 3, 0, 2, 0));
    SSF_ASSERT(SSFNANDSimFlipBit(&sim, 3, 0, SSF_NAND_SIM_UT_PAGE + 8u, 0));
    SSF_ASSERT(SSFNANDSimFlipBit(&sim, 3, 0, SSF_NAND_SIM_UT_PAGE + 9u, 0));
    SSF_ASSERT(_SSFNANDSimUTRead(&sim, 3, 0, &bits) == SSF_NAND_ECC_CORRECTED);
    SSF_ASSERT(_SSFNANDSimUTOutIsFill());
    unknownOr = isBitCountReported ? 2u : SSF_NAND_ECC_BITS_UNKNOWN;
    SSF_ASSERT(bits == unknownOr);
    SSF_ASSERT(SSFNANDSimFlipBit(&sim, 3, 0, SSF_NAND_SIM_UT_PAGE + 7u, 0));
    SSF_ASSERT(_SSFNANDSimUTRead(&sim, 3, 0, NULL) == SSF_NAND_ECC_UNCORRECTABLE);
    SSF_ASSERT(SSFNANDSimBlockErase(&sim, 3));

#if SSF_NAND_SIM_MAX_ERRORS >= 256
    /* 256 and 257 errors in one codeword are uncorrectable: the count does not wrap (A1-05) */
    for (i = 0; i < 257u; i++)
    {
        SSF_ASSERT(SSFNANDSimFlipBit(&sim, 1, 0, (uint16_t)(i / 8u), (uint8_t)(i % 8u)));
        if (i >= 255u)
        { SSF_ASSERT(_SSFNANDSimUTRead(&sim, 1, 0, NULL) == SSF_NAND_ECC_UNCORRECTABLE); }
    }
    SSF_ASSERT(SSFNANDSimBlockErase(&sim, 1));
#endif

    /* The error list is bounded: FlipBit returns false when full */
    for (i = 0; i < SSF_NAND_SIM_MAX_ERRORS; i++)
    { SSF_ASSERT(SSFNANDSimFlipBit(&sim, 2, 0, (uint16_t)i, 0)); }
    SSF_ASSERT(SSFNANDSimFlipBit(&sim, 2, 0, SSF_NAND_SIM_MAX_ERRORS, 0) == false);
    SSF_ASSERT(SSFNANDSimBlockErase(&sim, 2));
    SSF_ASSERT(SSFNANDSimFlipBit(&sim, 2, 0, SSF_NAND_SIM_MAX_ERRORS, 0));
    SSFNANDSimDeInit(&sim);
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests power cuts during programs.                                                        */
/* --------------------------------------------------------------------------------------------- */
static void _SSFNANDSimUTCutProgram(void)
{
    SSFNANDSim_t sim;
    SSFNANDSimCounters_t c;
    SSFNANDEcc_t ecc;
    uint8_t bits;

    _SSFNANDSimUTInit(&sim, true);
    _SSFNANDSimUTFill(4);

    /* The cut fires on the opIndex-th program/erase op; reads do not count */
    SSFNANDSimCutAt(&sim, 1, SSF_NAND_SIM_CUT_CLEAN);
    SSF_ASSERT(SSFNANDSimPageProgram(&sim, 0, 0, _ssfNANDSimUTData, _ssfNANDSimUTSpare));
    (void)_SSFNANDSimUTRead(&sim, 0, 0, NULL);
    SSF_ASSERT(SSFNANDSimPageProgram(&sim, 0, 1, _ssfNANDSimUTData, _ssfNANDSimUTSpare) == false);

    /* Powered off: every op returns false with no effect, and the countdowns do not advance */
    SSF_ASSERT(SSFNANDSimPageRead(&sim, 0, 0, _ssfNANDSimUTDataOut, NULL, &ecc, NULL) == false);
    SSF_ASSERT(SSFNANDSimPageProgram(&sim, 0, 2, _ssfNANDSimUTData, NULL) == false);
    SSF_ASSERT(SSFNANDSimBlockErase(&sim, 0) == false);
    SSFNANDSimPowerOn(&sim);
    SSF_ASSERT(_SSFNANDSimUTRead(&sim, 0, 0, NULL) == SSF_NAND_ECC_OK);
    SSF_ASSERT(_SSFNANDSimUTOutIsFill());
    SSF_ASSERT(_SSFNANDSimUTRead(&sim, 0, 2, NULL) == SSF_NAND_ECC_OK);
    SSF_ASSERT(_SSFNANDSimUTOutIsErased());

    /* CLEAN: page 1 was not touched, so it may be programmed now */
    SSF_ASSERT(_SSFNANDSimUTRead(&sim, 0, 1, NULL) == SSF_NAND_ECC_OK);
    SSF_ASSERT(_SSFNANDSimUTOutIsErased());
    SSF_ASSERT(SSFNANDSimPageProgram(&sim, 0, 1, _ssfNANDSimUTData, _ssfNANDSimUTSpare));

    /* TORN: the page is used and reads uncorrectable */
    SSFNANDSimCutAt(&sim, 0, SSF_NAND_SIM_CUT_TORN);
    SSF_ASSERT(SSFNANDSimPageProgram(&sim, 0, 2, _ssfNANDSimUTData, _ssfNANDSimUTSpare) == false);
    SSFNANDSimPowerOn(&sim);
    SSF_ASSERT(_SSFNANDSimUTRead(&sim, 0, 2, NULL) == SSF_NAND_ECC_UNCORRECTABLE);
    SSF_ASSERT(_SSFNANDSimUTOutIsFill() == false);
    SSF_ASSERT_TEST(SSFNANDSimPageProgram(&sim, 0, 2, _ssfNANDSimUTData, NULL));

    /* NEARLY_ERASED: reads erased with 1 corrected bit, yet may not be programmed */
    SSFNANDSimCutAt(&sim, 0, SSF_NAND_SIM_CUT_NEARLY_ERASED);
    SSF_ASSERT(SSFNANDSimPageProgram(&sim, 1, 0, _ssfNANDSimUTData, _ssfNANDSimUTSpare) == false);
    SSFNANDSimPowerOn(&sim);
    SSF_ASSERT(_SSFNANDSimUTRead(&sim, 1, 0, &bits) == SSF_NAND_ECC_CORRECTED);
    SSF_ASSERT(bits == 1);
    SSF_ASSERT(_SSFNANDSimUTOutIsErased());
    SSF_ASSERT_TEST(SSFNANDSimPageProgram(&sim, 1, 0, _ssfNANDSimUTData, NULL));
    SSF_ASSERT(SSFNANDSimPageProgram(&sim, 1, 1, _ssfNANDSimUTData, _ssfNANDSimUTSpare));

    /* MARGINAL: reads good until the device ages, then uncorrectable */
    SSFNANDSimCutAt(&sim, 0, SSF_NAND_SIM_CUT_MARGINAL);
    SSF_ASSERT(SSFNANDSimPageProgram(&sim, 1, 2, _ssfNANDSimUTData, _ssfNANDSimUTSpare) == false);
    SSFNANDSimPowerOn(&sim);
    SSF_ASSERT(_SSFNANDSimUTRead(&sim, 1, 2, NULL) == SSF_NAND_ECC_OK);
    SSF_ASSERT(_SSFNANDSimUTOutIsFill());
    SSF_ASSERT_TEST(SSFNANDSimPageProgram(&sim, 1, 2, _ssfNANDSimUTData, NULL));
    SSFNANDSimAge(&sim);
    SSF_ASSERT(_SSFNANDSimUTRead(&sim, 1, 2, NULL) == SSF_NAND_ECC_UNCORRECTABLE);
    SSF_ASSERT(_SSFNANDSimUTOutIsFill() == false);     /* Its data is torn too (A1-04) */
    SSF_ASSERT_TEST(SSFNANDSimPageProgram(&sim, 1, 2, _ssfNANDSimUTData, NULL));
    SSF_ASSERT(_SSFNANDSimUTRead(&sim, 1, 1, NULL) == SSF_NAND_ECC_OK);
    SSF_ASSERT(_SSFNANDSimUTOutIsFill());

    /* Erase clears every cut effect */
    SSF_ASSERT(SSFNANDSimBlockErase(&sim, 1));
    SSF_ASSERT(_SSFNANDSimUTRead(&sim, 1, 0, NULL) == SSF_NAND_ECC_OK);
    SSF_ASSERT(_SSFNANDSimUTOutIsErased());
    SSF_ASSERT(_SSFNANDSimUTRead(&sim, 1, 2, NULL) == SSF_NAND_ECC_OK);
    SSF_ASSERT(_SSFNANDSimUTOutIsErased());
    SSF_ASSERT(SSFNANDSimPageProgram(&sim, 1, 0, _ssfNANDSimUTData, _ssfNANDSimUTSpare));

    /* Cut ops count as programs only when they take effect */
    SSFNANDSimGetCounters(&sim, &c);
    SSF_ASSERT((c.programs == 7) && (c.erases == 1));
    SSFNANDSimDeInit(&sim);
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests an erase cut of kind NEARLY_ERASED or MARGINAL: every page reads erased with 1     */
/* corrected bit, and the block still needs an erase before a program.                           */
/* --------------------------------------------------------------------------------------------- */
static void _SSFNANDSimUTCutEraseNearly(SSFNANDSimCut_t kind)
{
    SSFNANDSim_t sim;
    uint16_t p;
    uint8_t bits;

    _SSFNANDSimUTInit(&sim, true);
    SSF_ASSERT(SSFNANDSimPageProgram(&sim, 3, 0, _ssfNANDSimUTData, _ssfNANDSimUTSpare));
    SSFNANDSimCutAt(&sim, 0, kind);
    SSF_ASSERT(SSFNANDSimBlockErase(&sim, 3) == false);
    SSFNANDSimPowerOn(&sim);
    for (p = 0; p < SSF_NAND_SIM_UT_PPB; p++)
    {
        SSF_ASSERT(_SSFNANDSimUTRead(&sim, 3, p, &bits) == SSF_NAND_ECC_CORRECTED);
        SSF_ASSERT((bits == 1) && _SSFNANDSimUTOutIsErased());
    }
    SSF_ASSERT_TEST(SSFNANDSimPageProgram(&sim, 3, 1, _ssfNANDSimUTData, NULL));
    SSF_ASSERT(SSFNANDSimBlockErase(&sim, 3));
    SSF_ASSERT(_SSFNANDSimUTRead(&sim, 3, 0, NULL) == SSF_NAND_ECC_OK);
    SSF_ASSERT(SSFNANDSimPageProgram(&sim, 3, 0, _ssfNANDSimUTData, _ssfNANDSimUTSpare));
    SSFNANDSimDeInit(&sim);
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests power cuts during erases: an incomplete erase must be erased again before use.    */
/* --------------------------------------------------------------------------------------------- */
static void _SSFNANDSimUTCutErase(void)
{
    SSFNANDSim_t sim;
    uint16_t p;
    uint16_t kept;
    uint16_t erased;
    uint16_t torn;
    SSFNANDEcc_t ecc;

    /* CLEAN: no effect, the block keeps its data and may be appended to */
    _SSFNANDSimUTInit(&sim, true);
    _SSFNANDSimUTFill(5);
    SSF_ASSERT(SSFNANDSimPageProgram(&sim, 0, 0, _ssfNANDSimUTData, _ssfNANDSimUTSpare));
    SSFNANDSimCutAt(&sim, 0, SSF_NAND_SIM_CUT_CLEAN);
    SSF_ASSERT(SSFNANDSimBlockErase(&sim, 0) == false);
    /* An erase cut leaves the power off (A1-08): reads and ops fail until PowerOn */
    SSF_ASSERT(SSFNANDSimPageRead(&sim, 0, 0, _ssfNANDSimUTDataOut, NULL, &ecc, NULL) == false);
    SSF_ASSERT(SSFNANDSimPageProgram(&sim, 0, 1, _ssfNANDSimUTData, NULL) == false);
    SSFNANDSimPowerOn(&sim);
    SSF_ASSERT(_ssfNANDSimUTEraseCounts[0] == 0);
    SSF_ASSERT(_SSFNANDSimUTRead(&sim, 0, 0, NULL) == SSF_NAND_ECC_OK);
    SSF_ASSERT(_SSFNANDSimUTOutIsFill());
    SSF_ASSERT(SSFNANDSimPageProgram(&sim, 0, 1, _ssfNANDSimUTData, _ssfNANDSimUTSpare));
    SSFNANDSimDeInit(&sim);

    /* TORN: each page is kept, erased or torn; over the seeds all three occur */
    kept = 0; erased = 0; torn = 0;
    _SSFNANDSimUTInit(&sim, true);
    for (p = 0; p < 8u; p++)
    {
        uint16_t pg;

        SSF_ASSERT(SSFNANDSimBlockErase(&sim, 2));
        for (pg = 0; pg < SSF_NAND_SIM_UT_PPB; pg++)
        { SSF_ASSERT(SSFNANDSimPageProgram(&sim, 2, pg, _ssfNANDSimUTData, _ssfNANDSimUTSpare)); }
        SSFNANDSimCutAt(&sim, 0, SSF_NAND_SIM_CUT_TORN);
        SSF_ASSERT(SSFNANDSimBlockErase(&sim, 2) == false);
        SSF_ASSERT(SSFNANDSimPageRead(&sim, 2, 0, _ssfNANDSimUTDataOut, NULL, &ecc, NULL) ==
                   false);
        SSFNANDSimPowerOn(&sim);
        for (pg = 0; pg < SSF_NAND_SIM_UT_PPB; pg++)
        {
            ecc = _SSFNANDSimUTRead(&sim, 2, pg, NULL);
            if (ecc == SSF_NAND_ECC_UNCORRECTABLE) torn++;
            else if (_SSFNANDSimUTOutIsFill()) kept++;
            else { SSF_ASSERT(_SSFNANDSimUTOutIsErased()); erased++; }
        }

        /* No page of the block may be programmed until it is erased again */
        SSF_ASSERT_TEST(SSFNANDSimPageProgram(&sim, 2, SSF_NAND_SIM_UT_PPB - 1u,
                                              _ssfNANDSimUTData, NULL));
    }
    SSF_ASSERT((kept > 0) && (erased > 0) && (torn > 0));
    SSF_ASSERT(SSFNANDSimBlockErase(&sim, 2));
    SSF_ASSERT(SSFNANDSimPageProgram(&sim, 2, 0, _ssfNANDSimUTData, _ssfNANDSimUTSpare));

    /* A torn page is a used page: over the seeds a cut erase leaves it erased too */
    erased = 0;
    for (p = 0; (p < 32u) && (erased == 0); p++)
    {
        SSF_ASSERT(SSFNANDSimBlockErase(&sim, 2));
        SSFNANDSimFailAt(&sim, 0, SSF_NAND_SIM_FAIL_STATUS);
        SSF_ASSERT(SSFNANDSimPageProgram(&sim, 2, 0, _ssfNANDSimUTData, NULL) == false);
        SSFNANDSimCutAt(&sim, 0, SSF_NAND_SIM_CUT_TORN);
        SSF_ASSERT(SSFNANDSimBlockErase(&sim, 2) == false);
        SSFNANDSimPowerOn(&sim);
        if (_SSFNANDSimUTRead(&sim, 2, 0, NULL) == SSF_NAND_ECC_OK)
        {
            SSF_ASSERT(_SSFNANDSimUTOutIsErased());
            erased++;
        }
    }
    SSF_ASSERT(erased > 0);
    SSFNANDSimDeInit(&sim);

    _SSFNANDSimUTCutEraseNearly(SSF_NAND_SIM_CUT_NEARLY_ERASED);
    _SSFNANDSimUTCutEraseNearly(SSF_NAND_SIM_CUT_MARGINAL);
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests device failures: STATUS, LATE and SILENT on programs and erases; a cut on the same */
/* op wins over a failure.                                                                       */
/* --------------------------------------------------------------------------------------------- */
static void _SSFNANDSimUTFail(void)
{
    SSFNANDSim_t sim;
    uint16_t pg;

    _SSFNANDSimUTInit(&sim, true);
    _SSFNANDSimUTFill(6);

    /* Program STATUS: false, page used and uncorrectable; the device stays powered */
    SSFNANDSimFailAt(&sim, 0, SSF_NAND_SIM_FAIL_STATUS);
    SSF_ASSERT(SSFNANDSimPageProgram(&sim, 0, 0, _ssfNANDSimUTData, _ssfNANDSimUTSpare) == false);
    SSF_ASSERT(_SSFNANDSimUTRead(&sim, 0, 0, NULL) == SSF_NAND_ECC_UNCORRECTABLE);
    SSF_ASSERT_TEST(SSFNANDSimPageProgram(&sim, 0, 0, _ssfNANDSimUTData, NULL));

    /* Program LATE: false, but the page landed */
    SSFNANDSimFailAt(&sim, 0, SSF_NAND_SIM_FAIL_LATE);
    SSF_ASSERT(SSFNANDSimPageProgram(&sim, 0, 1, _ssfNANDSimUTData, _ssfNANDSimUTSpare) == false);
    SSF_ASSERT(_SSFNANDSimUTRead(&sim, 0, 1, NULL) == SSF_NAND_ECC_OK);
    SSF_ASSERT(_SSFNANDSimUTOutIsFill());

    /* Program SILENT: true, but the page reads uncorrectable */
    SSFNANDSimFailAt(&sim, 0, SSF_NAND_SIM_FAIL_SILENT);
    SSF_ASSERT(SSFNANDSimPageProgram(&sim, 0, 2, _ssfNANDSimUTData, _ssfNANDSimUTSpare));
    SSF_ASSERT(_SSFNANDSimUTRead(&sim, 0, 2, NULL) == SSF_NAND_ECC_UNCORRECTABLE);

    /* The failure fires on the opIndex-th op */
    SSFNANDSimFailAt(&sim, 1, SSF_NAND_SIM_FAIL_STATUS);
    SSF_ASSERT(SSFNANDSimPageProgram(&sim, 0, 3, _ssfNANDSimUTData, _ssfNANDSimUTSpare));
    SSF_ASSERT(SSFNANDSimBlockErase(&sim, 0) == false);

    /* Erase STATUS: false; the erase is incomplete: needs another erase before a program */
    SSF_ASSERT_TEST(SSFNANDSimPageProgram(&sim, 0, 3, _ssfNANDSimUTData, NULL));
    SSF_ASSERT(_ssfNANDSimUTEraseCounts[0] == 1);
    SSF_ASSERT(SSFNANDSimBlockErase(&sim, 0));
    SSF_ASSERT(_ssfNANDSimUTEraseCounts[0] == 2);
    for (pg = 0; pg < SSF_NAND_SIM_UT_PPB; pg++)
    {
        SSF_ASSERT(_SSFNANDSimUTRead(&sim, 0, pg, NULL) == SSF_NAND_ECC_OK);
        SSF_ASSERT(_SSFNANDSimUTOutIsErased());
    }

    /* Erase LATE: false, but the block is erased and usable */
    SSF_ASSERT(SSFNANDSimPageProgram(&sim, 0, 0, _ssfNANDSimUTData, _ssfNANDSimUTSpare));
    SSFNANDSimFailAt(&sim, 0, SSF_NAND_SIM_FAIL_LATE);
    SSF_ASSERT(SSFNANDSimBlockErase(&sim, 0) == false);
    SSF_ASSERT(_SSFNANDSimUTRead(&sim, 0, 0, NULL) == SSF_NAND_ECC_OK);
    SSF_ASSERT(_SSFNANDSimUTOutIsErased());
    SSF_ASSERT(SSFNANDSimPageProgram(&sim, 0, 0, _ssfNANDSimUTData, _ssfNANDSimUTSpare));
    SSF_ASSERT(_SSFNANDSimUTRead(&sim, 0, 0, NULL) == SSF_NAND_ECC_OK);

    /* Erase SILENT: true, block erased, but programs into it land torn until it is erased again */
    SSFNANDSimFailAt(&sim, 0, SSF_NAND_SIM_FAIL_SILENT);
    SSF_ASSERT(SSFNANDSimBlockErase(&sim, 0));
    SSF_ASSERT(_SSFNANDSimUTRead(&sim, 0, 0, NULL) == SSF_NAND_ECC_OK);
    SSF_ASSERT(_SSFNANDSimUTOutIsErased());
    SSF_ASSERT(SSFNANDSimPageProgram(&sim, 0, 0, _ssfNANDSimUTData, _ssfNANDSimUTSpare));
    SSF_ASSERT(_SSFNANDSimUTRead(&sim, 0, 0, NULL) == SSF_NAND_ECC_UNCORRECTABLE);
    SSF_ASSERT(SSFNANDSimPageProgram(&sim, 0, 1, _ssfNANDSimUTData, _ssfNANDSimUTSpare));
    SSF_ASSERT(_SSFNANDSimUTRead(&sim, 0, 1, NULL) == SSF_NAND_ECC_UNCORRECTABLE);
    SSF_ASSERT(SSFNANDSimBlockErase(&sim, 0));
    SSF_ASSERT(SSFNANDSimPageProgram(&sim, 0, 0, _ssfNANDSimUTData, _ssfNANDSimUTSpare));
    SSF_ASSERT(_SSFNANDSimUTRead(&sim, 0, 0, NULL) == SSF_NAND_ECC_OK);

    /* A cut and a failure on the same op: the cut wins and the failure is spent */
    SSFNANDSimFailAt(&sim, 0, SSF_NAND_SIM_FAIL_LATE);
    SSFNANDSimCutAt(&sim, 0, SSF_NAND_SIM_CUT_CLEAN);
    SSF_ASSERT(SSFNANDSimPageProgram(&sim, 0, 1, _ssfNANDSimUTData, _ssfNANDSimUTSpare) == false);
    SSFNANDSimPowerOn(&sim);
    SSF_ASSERT(_SSFNANDSimUTRead(&sim, 0, 1, NULL) == SSF_NAND_ECC_OK);
    SSF_ASSERT(_SSFNANDSimUTOutIsErased());
    SSF_ASSERT(SSFNANDSimPageProgram(&sim, 0, 1, _ssfNANDSimUTData, _ssfNANDSimUTSpare));
    SSFNANDSimDeInit(&sim);
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests factory bad blocks (DR08) and worn blocks (DR07).                                  */
/* --------------------------------------------------------------------------------------------- */
static void _SSFNANDSimUTBadBlocks(void)
{
    SSFNANDSim_t sim;
    SSFNANDEcc_t ecc;
    uint16_t pg;

    _SSFNANDSimUTInit(&sim, true);
    _SSFNANDSimUTFill(7);

    /* A factory bad block shows its mark in page 0's spare; programs and erases assert */
    SSFNANDSimSetFactoryBad(&sim, 2);
    SSF_ASSERT(SSFNANDSimPageRead(&sim, 2, 0, NULL, _ssfNANDSimUTSpareOut, &ecc, NULL));
    SSF_ASSERT(_ssfNANDSimUTSpareOut[0] != 0xff);
    SSF_ASSERT(_SSFNANDSimUTRead(&sim, 1, 0, NULL) == SSF_NAND_ECC_OK);
    SSF_ASSERT(_ssfNANDSimUTSpareOut[0] == 0xff);
    SSF_ASSERT_TEST(SSFNANDSimPageProgram(&sim, 2, 1, _ssfNANDSimUTData, NULL));
    SSF_ASSERT_TEST(SSFNANDSimBlockErase(&sim, 2));

    /* A worn block: a failure armed for the op wins over the wear, each kind with its own */
    /* effect (C1-06)                                                                       */
    SSFNANDSimSetWorn(&sim, 3);
    SSFNANDSimFailAt(&sim, 0, SSF_NAND_SIM_FAIL_SILENT);
    SSF_ASSERT(SSFNANDSimPageProgram(&sim, 3, 0, _ssfNANDSimUTData, _ssfNANDSimUTSpare));
    SSF_ASSERT(_SSFNANDSimUTRead(&sim, 3, 0, NULL) == SSF_NAND_ECC_UNCORRECTABLE);
    SSFNANDSimFailAt(&sim, 0, SSF_NAND_SIM_FAIL_LATE);
    SSF_ASSERT(SSFNANDSimPageProgram(&sim, 3, 1, _ssfNANDSimUTData, _ssfNANDSimUTSpare) == false);
    SSF_ASSERT(_SSFNANDSimUTRead(&sim, 3, 1, NULL) == SSF_NAND_ECC_OK);
    SSF_ASSERT(_SSFNANDSimUTOutIsFill());
    SSFNANDSimFailAt(&sim, 0, SSF_NAND_SIM_FAIL_STATUS);
    SSF_ASSERT(SSFNANDSimPageProgram(&sim, 3, 2, _ssfNANDSimUTData, _ssfNANDSimUTSpare) == false);
    SSF_ASSERT(_SSFNANDSimUTRead(&sim, 3, 2, NULL) == SSF_NAND_ECC_UNCORRECTABLE);

    /* An erase armed LATE completes: the block takes a program, which fails as worn. One armed */
    /* SILENT completes and leaves the block weak                                              */
    SSFNANDSimFailAt(&sim, 0, SSF_NAND_SIM_FAIL_LATE);
    SSF_ASSERT(SSFNANDSimBlockErase(&sim, 3) == false);
    for (pg = 0; pg < SSF_NAND_SIM_UT_PPB; pg++)
    {
        SSF_ASSERT(_SSFNANDSimUTRead(&sim, 3, pg, NULL) == SSF_NAND_ECC_OK);
        SSF_ASSERT(_SSFNANDSimUTOutIsErased());
    }
    SSF_ASSERT(SSFNANDSimPageProgram(&sim, 3, 0, _ssfNANDSimUTData, _ssfNANDSimUTSpare) == false);
    SSFNANDSimFailAt(&sim, 0, SSF_NAND_SIM_FAIL_SILENT);
    SSF_ASSERT(SSFNANDSimBlockErase(&sim, 3));
    SSF_ASSERT(_SSFNANDSimUTRead(&sim, 3, 0, NULL) == SSF_NAND_ECC_OK);
    SSF_ASSERT(_SSFNANDSimUTOutIsErased());
    SSFNANDSimFailAt(&sim, 0, SSF_NAND_SIM_FAIL_LATE);
    SSF_ASSERT(SSFNANDSimPageProgram(&sim, 3, 0, _ssfNANDSimUTData, _ssfNANDSimUTSpare) == false);
    SSF_ASSERT(_SSFNANDSimUTRead(&sim, 3, 0, NULL) == SSF_NAND_ECC_OK);
    SSF_ASSERT(_SSFNANDSimUTOutIsFill());
    SSFNANDSimFailAt(&sim, 0, SSF_NAND_SIM_FAIL_LATE);
    SSF_ASSERT(SSFNANDSimBlockErase(&sim, 3) == false);

    /* With nothing armed every program lands torn and fails, every erase is incomplete and */
    /* fails                                                                                */
    SSF_ASSERT(SSFNANDSimPageProgram(&sim, 3, 0, _ssfNANDSimUTData, _ssfNANDSimUTSpare) == false);
    SSF_ASSERT(_SSFNANDSimUTRead(&sim, 3, 0, NULL) == SSF_NAND_ECC_UNCORRECTABLE);
    for (pg = 0; pg < 3u; pg++) { SSF_ASSERT(SSFNANDSimBlockErase(&sim, 3) == false); }
    SSF_ASSERT_TEST(SSFNANDSimPageProgram(&sim, 3, 1, _ssfNANDSimUTData, NULL));

    /* Other blocks are unaffected */
    SSF_ASSERT(SSFNANDSimPageProgram(&sim, 1, 0, _ssfNANDSimUTData, _ssfNANDSimUTSpare));
    SSF_ASSERT(_SSFNANDSimUTRead(&sim, 1, 0, NULL) == SSF_NAND_ECC_OK);
    SSF_ASSERT(_SSFNANDSimUTOutIsFill());
    SSFNANDSimDeInit(&sim);
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests that the seed alone decides torn content.                                          */
/* --------------------------------------------------------------------------------------------- */
static void _SSFNANDSimUTSeed(void)
{
    SSFNANDSim_t sim;
    uint8_t seed[SSF_PRNG_ENTROPY_SIZE];
    uint8_t first[SSF_NAND_SIM_UT_PAGE];
    uint8_t run;

    _SSFNANDSimUTFill(8);
    memset(seed, 0x33, sizeof(seed));
    for (run = 0; run < 3u; run++)
    {
        _SSFNANDSimUTInit(&sim, true);
        if (run < 2u) SSFNANDSimSetSeed(&sim, seed, sizeof(seed));
        SSFNANDSimCutAt(&sim, 0, SSF_NAND_SIM_CUT_TORN);
        SSF_ASSERT(SSFNANDSimPageProgram(&sim, 0, 0, _ssfNANDSimUTData, NULL) == false);
        SSFNANDSimPowerOn(&sim);
        SSF_ASSERT(_SSFNANDSimUTRead(&sim, 0, 0, NULL) == SSF_NAND_ECC_UNCORRECTABLE);
        if (run == 0) memcpy(first, _ssfNANDSimUTDataOut, sizeof(first));
        else if (run == 1) SSF_ASSERT(memcmp(first, _ssfNANDSimUTDataOut, sizeof(first)) == 0);
        else SSF_ASSERT(memcmp(first, _ssfNANDSimUTDataOut, sizeof(first)) != 0);
        SSFNANDSimDeInit(&sim);
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests SSFNANDSimDisarm(): an armed cut, failure, read failure and read fault never fire; */
/* the device's contents and bad blocks stay; a fault armed afterwards fires. Then the count of  */
/* programs that gave spare bytes.                                                               */
/* --------------------------------------------------------------------------------------------- */
static void _SSFNANDSimUTDisarm(void)
{
    SSFNANDSim_t sim;
    SSFNANDSimCounters_t counters;
    SSFNANDEcc_t ecc;
    uint64_t programs;
    uint16_t pg;
    uint8_t bits;

    _SSFNANDSimUTInit(&sim, true);
    _SSFNANDSimUTFill(6);
    SSF_ASSERT_TEST(SSFNANDSimDisarm(NULL));
    SSFNANDSimDisarm(&sim);                                 /* Nothing armed: no effect */
    SSF_ASSERT(SSFNANDSimPageProgram(&sim, 0, 0, _ssfNANDSimUTData, _ssfNANDSimUTSpare));
    SSFNANDSimSetWorn(&sim, 2);

    SSFNANDSimCutAt(&sim, 1, SSF_NAND_SIM_CUT_TORN);
    SSFNANDSimFailAt(&sim, 2, SSF_NAND_SIM_FAIL_STATUS);
    SSFNANDSimReadFailAt(&sim, 1, 3);
    SSFNANDSimReadEccFailAt(&sim, 5, 3);
    SSFNANDSimReadFaultAt(&sim, 0, 0, SSF_NAND_SIM_READ_FAULT_ERASED, 4);
    SSFNANDSimDisarm(&sim);
    for (pg = 1; pg < SSF_NAND_SIM_UT_PPB; pg++)
    {
        SSF_ASSERT(_SSFNANDSimUTRead(&sim, 0, 0, NULL) == SSF_NAND_ECC_OK);
        SSF_ASSERT(_SSFNANDSimUTOutIsFill());
        SSF_ASSERT(SSFNANDSimPageProgram(&sim, 0, pg, _ssfNANDSimUTData, NULL));
        SSF_ASSERT(SSFNANDSimBlockErase(&sim, 1));
    }
    SSFNANDSimReadEccFailAt(&sim, 0, 3);
    SSFNANDSimDisarm(&sim);
    SSF_ASSERT(_SSFNANDSimUTRead(&sim, 0, 0, NULL) == SSF_NAND_ECC_OK);
    SSFNANDSimGetCounters(&sim, &counters);
    SSF_ASSERT(counters.uncorrectable == 0);

    /* The page a read fault was armed on loses its bit errors, as when the fault ends */
    SSF_ASSERT(SSFNANDSimFlipBit(&sim, 0, 0, 9, 2));
    SSF_ASSERT(_SSFNANDSimUTRead(&sim, 0, 0, NULL) == SSF_NAND_ECC_CORRECTED);
    SSFNANDSimReadFaultAt(&sim, 0, 0, SSF_NAND_SIM_READ_FAULT_ECC, 4);
    SSFNANDSimDisarm(&sim);
    SSF_ASSERT(_SSFNANDSimUTRead(&sim, 0, 0, NULL) == SSF_NAND_ECC_OK);
    SSF_ASSERT(_SSFNANDSimUTOutIsFill());

    /* The device is as it was: a worn block fails its program */
    SSF_ASSERT(SSFNANDSimPageProgram(&sim, 2, 0, _ssfNANDSimUTData, NULL) == false);

    /* Each kind armed again fires */
    SSFNANDSimReadFailAt(&sim, 0, 1);
    SSF_ASSERT(SSFNANDSimPageRead(&sim, 0, 0, _ssfNANDSimUTDataOut, _ssfNANDSimUTSpareOut,
                                  &ecc, &bits) == false);
    SSFNANDSimReadEccFailAt(&sim, 0, 1);
    SSF_ASSERT(_SSFNANDSimUTRead(&sim, 0, 0, NULL) == SSF_NAND_ECC_UNCORRECTABLE);
    SSFNANDSimReadFaultAt(&sim, 0, 0, SSF_NAND_SIM_READ_FAULT_ERASED, 1);
    SSF_ASSERT(_SSFNANDSimUTRead(&sim, 0, 0, NULL) == SSF_NAND_ECC_OK);
    SSF_ASSERT(_SSFNANDSimUTOutIsErased());
    SSFNANDSimFailAt(&sim, 0, SSF_NAND_SIM_FAIL_STATUS);
    SSF_ASSERT(SSFNANDSimBlockErase(&sim, 1) == false);
    SSF_ASSERT(SSFNANDSimBlockErase(&sim, 1));
    SSFNANDSimCutAt(&sim, 0, SSF_NAND_SIM_CUT_CLEAN);
    SSF_ASSERT(SSFNANDSimBlockErase(&sim, 1) == false);

    /* It does not power the device on */
    SSFNANDSimDisarm(&sim);
    SSF_ASSERT(SSFNANDSimBlockErase(&sim, 1) == false);
    SSFNANDSimPowerOn(&sim);
    SSF_ASSERT(SSFNANDSimBlockErase(&sim, 1));

    /* Programs that gave spare bytes are counted: the NAND layer gives none */
    SSFNANDSimGetCounters(&sim, &counters);
    SSF_ASSERT(counters.sparePrograms == 1u);
    SSF_ASSERT(SSFNANDSimPageProgram(&sim, 1, 0, _ssfNANDSimUTData, _ssfNANDSimUTSpare));
    SSF_ASSERT(SSFNANDSimPageProgram(&sim, 1, 1, _ssfNANDSimUTData, NULL));
    SSFNANDSimFailAt(&sim, 0, SSF_NAND_SIM_FAIL_STATUS);
    SSF_ASSERT(SSFNANDSimPageProgram(&sim, 1, 2, _ssfNANDSimUTData, _ssfNANDSimUTSpare) == false);
    SSFNANDSimGetCounters(&sim, &counters);
    SSF_ASSERT(counters.sparePrograms == 3u);
    programs = counters.programs;

    /* So is one cut clean and one made while off, though neither is a program (C1-06) */
    SSFNANDSimCutAt(&sim, 0, SSF_NAND_SIM_CUT_CLEAN);
    SSF_ASSERT(SSFNANDSimPageProgram(&sim, 1, 3, _ssfNANDSimUTData, _ssfNANDSimUTSpare) == false);
    SSF_ASSERT(SSFNANDSimPageProgram(&sim, 1, 3, _ssfNANDSimUTData, _ssfNANDSimUTSpare) == false);
    SSF_ASSERT(SSFNANDSimPageProgram(&sim, 1, 3, _ssfNANDSimUTData, NULL) == false);
    SSFNANDSimPowerOn(&sim);
    SSFNANDSimGetCounters(&sim, &counters);
    SSF_ASSERT((counters.sparePrograms == 5u) && (counters.programs == programs));
    SSFNANDSimDeInit(&sim);
    SSF_ASSERT_TEST(SSFNANDSimDisarm(&sim));
}

/* --------------------------------------------------------------------------------------------- */
/* Performs unit tests for ssfnandsim's external interface.                                      */
/* --------------------------------------------------------------------------------------------- */
void SSFNANDSimUnitTest(void)
{
    _SSFNANDSimUTInitDBC();
    _SSFNANDSimUTArgsDBC();
    _SSFNANDSimUTReadFail();
    _SSFNANDSimUTReadFault();
    _SSFNANDSimUTRules();
    _SSFNANDSimUTEcc(true);
    _SSFNANDSimUTEcc(false);
    _SSFNANDSimUTCutProgram();
    _SSFNANDSimUTCutErase();
    _SSFNANDSimUTFail();
    _SSFNANDSimUTBadBlocks();
    _SSFNANDSimUTSeed();
    _SSFNANDSimUTDisarm();
}
#endif /* SSF_CONFIG_NANDSIM_UNIT_TEST */
