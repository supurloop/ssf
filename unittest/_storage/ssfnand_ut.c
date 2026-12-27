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
#include "ssfcrc16.h"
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
#define SSF_NAND_UT_PAYLOAD  (SSF_NAND_UT_PAGE - 48u)
#define SSF_NAND_UT_CW       SSF_MIN(SSF_NAND_SIM_MAX_CODEWORDS, 2u) /* 2, if the simulator can */
#define SSF_NAND_UT_MEM_SIZE ((SSF_NAND_UT_BLOCKS * SSF_NAND_UT_PPB * \
                               (SSF_NAND_UT_PAGE + SSF_NAND_UT_SPARE + 1u)) + \
                              (SSF_NAND_UT_BLOCKS * 3u))

/* Partition 0: 4 sectors of 1 KB; partition 1: 2 sectors of 512 B */
#define SSF_NAND_UT_P0_SECTORS (4u)
#define SSF_NAND_UT_P0_SIZE    (1024u)
#define SSF_NAND_UT_P1_SECTORS (2u)
#define SSF_NAND_UT_P1_SIZE    (512u)
#define SSF_NAND_UT_SECTORS    (SSF_NAND_UT_P0_SECTORS + SSF_NAND_UT_P1_SECTORS)
#define SSF_NAND_UT_MODEL_SIZE ((SSF_NAND_UT_P0_SECTORS * SSF_NAND_UT_P0_SIZE) + \
                                (SSF_NAND_UT_P1_SECTORS * SSF_NAND_UT_P1_SIZE))

/* The largest SSF_NAND_SPARE_BLOCKS the device holds beside its sectors and the two bad blocks */
/* the tests make                                                                               */
#define SSF_NAND_UT_MAX_SPARE  (SSF_NAND_UT_BLOCKS - SSF_NAND_UT_SECTORS - 2u)

/* Blocks SSFNANDTask() can erase ahead on the device, and steps in which it surely comes to a */
/* scrub that is due                                                                           */
#define SSF_NAND_UT_AHEAD      SSF_MIN(SSF_NAND_PRE_ERASED, SSF_NAND_UT_BLOCKS)
#define SSF_NAND_UT_STEPS      (8u + SSF_NAND_UT_AHEAD)

/* A virtual sector's log room: every page after the commit at page 0 */
#define SSF_NAND_UT_LOG_PAGES  (SSF_NAND_UT_PPB - 1u)

/* Image pages of a compacted sector: ceil(size / payload) */
#define SSF_NAND_UT_P0_IMAGE   (3u)
#define SSF_NAND_UT_P1_IMAGE   (2u)

/* ssfnand.c's SSF_NAND_BLOCK_BAD and SSF_NAND_BLOCK_FAILED */
#define SSF_NAND_UT_STATE_BAD    (4u)
#define SSF_NAND_UT_STATE_FAILED (5u)
#define SSF_NAND_UT_STATE_GARBAGE (3u)
#define SSF_NAND_UT_STATE_FREE   (0u)
#define SSF_NAND_UT_STATE_ERASED (6u)
#define SSF_NAND_UT_STATE_LANDED (7u)
#define SSF_NAND_UT_STATE_ACTIVE (1u)
#define SSF_NAND_UT_STATE_STALE  (2u)
#define SSF_NAND_UT_STATE_CUT    (8u)
#define SSF_NAND_UT_NONE         (0xffffu)

/* Bit errors the simulator must hold for the tests that inject them; the others run at any count */
#define SSF_NAND_UT_ERRORS       (14u)

/* Crafted devices tried */
#define SSF_NAND_UT_HOSTILE      (1500u)

/* ssfnand.c's SSF_NAND_SECTOR_SUSPECT, LOST, SCRUB and DECAYED */
#define SSF_NAND_UT_SECTOR_SUSPECT (0x02u)
#define SSF_NAND_UT_SECTOR_LOST    (0x01u)
#define SSF_NAND_UT_SECTOR_SCRUB   (0x04u)
#define SSF_NAND_UT_SECTOR_DECAYED (0x08u)
#define SSF_NAND_UT_SECTOR_WEAK    (0x10u)
#define SSF_NAND_UT_SECTOR_NEWEST  (0x20u)
#define SSF_NAND_UT_SECTOR_LASTBAD (0x40u)

/* ssfnand.c's SSF_NAND_READ_TRIES */
#define SSF_NAND_UT_READ_TRIES     (2u)

/* Byte offsets of the fields of a page header copy (ssfnand.c's _SSFNANDEncodeHdr) */
#define SSF_NAND_UT_HDR_KIND   (0u)
#define SSF_NAND_UT_HDR_FLAGS  (1u)
#define SSF_NAND_UT_HDR_SECTOR (2u)
#define SSF_NAND_UT_HDR_GEN    (4u)
#define SSF_NAND_UT_HDR_OFFSET (8u)
#define SSF_NAND_UT_HDR_LEN    (12u)
#define SSF_NAND_UT_HDR_CRC    (14u)
#define SSF_NAND_UT_HDR_SEQ    (18u)
#define SSF_NAND_UT_HDR_SIZE   (24u)
#define SSF_NAND_UT_FLOORS     (4u)        /* Session floors a commit carries (A8-12) */

/* --------------------------------------------------------------------------------------------- */
/* Unit test data                                                                                */
/* --------------------------------------------------------------------------------------------- */
static SSFNANDSim_t _ssfNANDUTSim;
static uint8_t _ssfNANDUTSimMem[SSF_NAND_UT_MEM_SIZE];
static uint32_t _ssfNANDUTEraseCounts[SSF_NAND_UT_BLOCKS];
static SSFNAND_t _ssfNANDUTNand;
static uint8_t _ssfNANDUTModel[SSF_NAND_UT_MODEL_SIZE];
static uint8_t _ssfNANDUTOld[SSF_NAND_UT_MODEL_SIZE];
static uint8_t _ssfNANDUTNew[SSF_NAND_UT_MODEL_SIZE];
static uint8_t _ssfNANDUTBuf[SSF_NAND_UT_P0_SIZE * 2u];
static uint8_t _ssfNANDUTData[SSF_NAND_UT_P0_SIZE];
static uint16_t _ssfNANDUTCursor[SSF_NAND_UT_SECTORS];   /* Next erased byte per sector */
static uint8_t _ssfNANDUTCodewords = SSF_NAND_UT_CW;     /* Of the unit test device */
static bool _ssfNANDUTIsBitCount = true;                 /* The device reports corrected bits */
static uint8_t _ssfNANDUTCraft[SSF_NAND_UT_PPB][SSF_NAND_UT_PAGE + SSF_NAND_UT_SPARE];
static bool _ssfNANDUTCraftUsed[SSF_NAND_UT_PPB];
static const SSFNANDPartConfig_t _ssfNANDUTParts[2] =
{
    { SSF_NAND_UT_P0_SECTORS, SSF_NAND_UT_P0_SIZE },
    { SSF_NAND_UT_P1_SECTORS, SSF_NAND_UT_P1_SIZE }
};

/* --------------------------------------------------------------------------------------------- */
/* Sets geoOut and simGeoOut to the unit test device: 2 codewords of 256 + 8 bytes, 2 bits each, */
/* or the codewords and the bit count reporting a test has set (1 codeword of the whole page if  */
/* the simulator is built for no more).                                                          */
/* --------------------------------------------------------------------------------------------- */
static void _SSFNANDUTGeo(SSFNANDGeometry_t *geoOut, SSFNANDSimGeometry_t *simGeoOut)
{
    if (geoOut != NULL)
    {
        memset(geoOut, 0, sizeof(SSFNANDGeometry_t));
        geoOut->blockCount = SSF_NAND_UT_BLOCKS;
        geoOut->pagesPerBlock = SSF_NAND_UT_PPB;
        geoOut->pageSize = SSF_NAND_UT_PAGE;
        geoOut->spareSize = SSF_NAND_UT_SPARE;
        geoOut->codewords = _ssfNANDUTCodewords;
        geoOut->bbmOffset = 0;
        geoOut->scrubBits = 2;
    }
    if (simGeoOut != NULL)
    {
        memset(simGeoOut, 0, sizeof(SSFNANDSimGeometry_t));
        simGeoOut->blockCount = SSF_NAND_UT_BLOCKS;
        simGeoOut->pagesPerBlock = SSF_NAND_UT_PPB;
        simGeoOut->pageSize = SSF_NAND_UT_PAGE;
        simGeoOut->spareSize = SSF_NAND_UT_SPARE;
        simGeoOut->codewords = _ssfNANDUTCodewords;
        simGeoOut->eccBits = 2;
        simGeoOut->bbmOffset = 0;
        simGeoOut->isBitCountReported = _ssfNANDUTIsBitCount;
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Returns the offset of header copy B in a page: at the start of the last codeword, or at the   */
/* page end with one.                                                                            */
/* --------------------------------------------------------------------------------------------- */
static uint16_t _SSFNANDUTCopyB(void)
{
    if (_ssfNANDUTCodewords == 1u) return SSF_NAND_UT_PAGE - SSF_NAND_UT_HDR_SIZE;
    return (uint16_t)(SSF_NAND_UT_PAGE - (SSF_NAND_UT_PAGE / _ssfNANDUTCodewords));
}

/* --------------------------------------------------------------------------------------------- */
/* Creates an erased simulated device and clears the model.                                      */
/* --------------------------------------------------------------------------------------------- */
static void _SSFNANDUTSimInit(void)
{
    SSFNANDSimGeometry_t simGeo;

    _SSFNANDUTGeo(NULL, &simGeo);
    if (_ssfNANDUTSim.magic != 0) SSFNANDSimDeInit(&_ssfNANDUTSim);
    memset(&_ssfNANDUTSim, 0, sizeof(_ssfNANDUTSim));
    memset(_ssfNANDUTEraseCounts, 0, sizeof(_ssfNANDUTEraseCounts));
    SSFNANDSimInit(&_ssfNANDUTSim, _ssfNANDUTSimMem, sizeof(_ssfNANDUTSimMem), &simGeo,
                   _ssfNANDUTEraseCounts);
    memset(_ssfNANDUTModel, 0xff, sizeof(_ssfNANDUTModel));
    memset(_ssfNANDUTCursor, 0, sizeof(_ssfNANDUTCursor));
}

/* --------------------------------------------------------------------------------------------- */
/* Unmounts the layer if mounted, then mounts it; returns Mount's result.                        */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFNANDUTMount(void)
{
    SSFNANDGeometry_t geo;
    const uint8_t *p = (const uint8_t *)&_ssfNANDUTNand;
    size_t i;

    _SSFNANDUTGeo(&geo, NULL);
    if (_ssfNANDUTNand.magic != 0) SSFNANDUnmount(&_ssfNANDUTNand);
    if (SSFNANDMount(&_ssfNANDUTNand, &_ssfNANDUTSim, &geo, _ssfNANDUTParts, 2)) return true;

    /* A failed Mount leaves the instance zeroed, for the next try */
    for (i = 0; i < sizeof(_ssfNANDUTNand); i++) SSF_ASSERT(p[i] == 0);
    return false;
}

/* --------------------------------------------------------------------------------------------- */
/* Fresh device, formatted and mounted. The layer is told it has committed since the mount, so   */
/* that the first commit of a test is as any later one: an erase's is alone in its block. The    */
/* first commit after a mount, which follows an image, has tests of its own (C3-01).             */
/* --------------------------------------------------------------------------------------------- */
static void _SSFNANDUTFresh(void)
{
    SSFNANDGeometry_t geo;

    _SSFNANDUTGeo(&geo, NULL);
    if (_ssfNANDUTNand.magic != 0) SSFNANDUnmount(&_ssfNANDUTNand);
    _SSFNANDUTSimInit();
    SSF_ASSERT(SSFNANDFormat(&_ssfNANDUTNand, &_ssfNANDUTSim, &geo, _ssfNANDUTParts, 2));
    SSF_ASSERT(_SSFNANDUTMount());
    SSF_ASSERT(_ssfNANDUTNand.isCommitted == false);
    _ssfNANDUTNand.isCommitted = true;
}

/* --------------------------------------------------------------------------------------------- */
/* Reads page page of block from the simulator into out, data then spare. Returns false if the   */
/* read did not correct.                                                                         */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFNANDUTPageGet(uint16_t block, uint16_t page, uint8_t *out)
{
    SSFNANDEcc_t ecc = SSF_NAND_ECC_UNCORRECTABLE;

    SSF_ASSERT(SSFNANDSimPageRead(&_ssfNANDUTSim, block, page, out, &out[SSF_NAND_UT_PAGE], &ecc,
                                  NULL));
    return ecc != SSF_NAND_ECC_UNCORRECTABLE;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if page page of block reads from the simulator as saved, data then spare.        */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFNANDUTPageIs(uint16_t block, uint16_t page, const uint8_t *saved)
{
    uint8_t now[SSF_NAND_UT_PAGE + SSF_NAND_UT_SPARE];

    return _SSFNANDUTPageGet(block, page, now) && (memcmp(now, saved, sizeof(now)) == 0);
}

/* --------------------------------------------------------------------------------------------- */
/* Returns the partition of device-wide sector s, its sector size and the model base of s.       */
/* --------------------------------------------------------------------------------------------- */
static SSFNANDPart_t *_SSFNANDUTPart(uint16_t s, uint32_t *offsetOut, uint32_t *sizeOut,
                                     uint32_t *modelOut)
{
    if (s < SSF_NAND_UT_P0_SECTORS)
    {
        *offsetOut = (uint32_t)s * SSF_NAND_UT_P0_SIZE;
        *sizeOut = SSF_NAND_UT_P0_SIZE;
        *modelOut = *offsetOut;
        return SSFNANDGetPart(&_ssfNANDUTNand, 0);
    }
    *offsetOut = (uint32_t)(s - SSF_NAND_UT_P0_SECTORS) * SSF_NAND_UT_P1_SIZE;
    *sizeOut = SSF_NAND_UT_P1_SIZE;
    *modelOut = (SSF_NAND_UT_P0_SECTORS * SSF_NAND_UT_P0_SIZE) + *offsetOut;
    return SSFNANDGetPart(&_ssfNANDUTNand, 1);
}

/* --------------------------------------------------------------------------------------------- */
/* Fills the data buffer with a pattern made from tag.                                           */
/* --------------------------------------------------------------------------------------------- */
static void _SSFNANDUTFill(uint8_t tag)
{
    size_t i;

    for (i = 0; i < sizeof(_ssfNANDUTData); i++)
    { _ssfNANDUTData[i] = (uint8_t)((i * 31u) + (tag * 7u) + (i >> 8)); }
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if sector s reads back equal to img (a model-sized image).                       */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFNANDUTSectorIs(uint16_t s, const uint8_t *img)
{
    SSFNANDPart_t *part;
    uint32_t off;
    uint32_t size;
    uint32_t base;

    part = _SSFNANDUTPart(s, &off, &size, &base);
    memset(_ssfNANDUTBuf, 0x5a, size);
    if (SSFNANDRead(part, off, _ssfNANDUTBuf, size) == false) return false;
    return memcmp(_ssfNANDUTBuf, &img[base], size) == 0;
}

/* --------------------------------------------------------------------------------------------- */
/* Asserts the page the layer holds in its read buffer is not of a block erased since.           */
/* --------------------------------------------------------------------------------------------- */
static void _SSFNANDUTCacheCheck(void)
{
    SSF_ASSERT((_ssfNANDUTNand.isReadValid == false) ||
               (_ssfNANDUTNand.blockState[_ssfNANDUTNand.readBlock] != SSF_NAND_UT_STATE_ERASED));
}

/* --------------------------------------------------------------------------------------------- */
/* Asserts every sector reads as the model, now and after a remount, and that no program gave    */
/* spare bytes.                                                                                  */
/* --------------------------------------------------------------------------------------------- */
static void _SSFNANDUTCheck(void)
{
    SSFNANDSimCounters_t counters;
    uint16_t s;

    /* The layer gives no spare bytes: a port may ignore them (ssfnand.md, porting) */
    SSFNANDSimGetCounters(&_ssfNANDUTSim, &counters);
    SSF_ASSERT(counters.sparePrograms == 0);
    _SSFNANDUTCacheCheck();
    for (s = 0; s < SSF_NAND_UT_SECTORS; s++) SSF_ASSERT(_SSFNANDUTSectorIs(s, _ssfNANDUTModel));
    SSF_ASSERT(_SSFNANDUTMount());
    for (s = 0; s < SSF_NAND_UT_SECTORS; s++) SSF_ASSERT(_SSFNANDUTSectorIs(s, _ssfNANDUTModel));
}

/* --------------------------------------------------------------------------------------------- */
/* Programs len bytes of pattern tag at sector s, byte within; returns the layer's result and    */
/* applies it to the model when true.                                                            */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFNANDUTProgram(uint16_t s, uint32_t within, size_t len, uint8_t tag)
{
    SSFNANDPart_t *part;
    uint32_t off;
    uint32_t size;
    uint32_t base;

    part = _SSFNANDUTPart(s, &off, &size, &base);
    SSF_ASSERT((within + len) <= size);
    _SSFNANDUTFill(tag);
    if (SSFNANDProgram(part, off + within, _ssfNANDUTData, len) == false) return false;
    memcpy(&_ssfNANDUTModel[base + within], _ssfNANDUTData, len);
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Erases sector s; returns the layer's result and applies it to the model when true.            */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFNANDUTErase(uint16_t s)
{
    SSFNANDPart_t *part;
    uint32_t off;
    uint32_t size;
    uint32_t base;

    part = _SSFNANDUTPart(s, &off, &size, &base);
    if (SSFNANDEraseStart(part, off) == false) return false;
    SSF_ASSERT(SSFNANDIsBusy(part) == false);
    memset(&_ssfNANDUTModel[base], 0xff, size);
    _ssfNANDUTCursor[s] = 0;
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Appends len bytes at sector s's cursor, erasing the sector first when its bytes run out; a    */
/* full log is compacted by the layer (N03). Asserts success.                                    */
/* --------------------------------------------------------------------------------------------- */
static void _SSFNANDUTAppend(uint16_t s, size_t len, uint8_t tag)
{
    uint32_t off;
    uint32_t size;
    uint32_t base;

    (void)_SSFNANDUTPart(s, &off, &size, &base);
    if (len > size) len = size;
    if ((_ssfNANDUTCursor[s] + len) > size) SSF_ASSERT(_SSFNANDUTErase(s));
    SSF_ASSERT(_SSFNANDUTProgram(s, _ssfNANDUTCursor[s], len, tag));
    _ssfNANDUTCursor[s] = (uint16_t)(_ssfNANDUTCursor[s] + len);
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests the argument contracts.                                                            */
/* --------------------------------------------------------------------------------------------- */
static void _SSFNANDUTDBC(void)
{
    SSFNANDGeometry_t geo;
    SSFNANDGeometry_t g;
    SSFNANDPartConfig_t pc[SSF_NAND_MAX_PARTS + 1u];
    uint16_t n;
    SSFNANDPart_t *part;
    SSFNAND_t *nand = &_ssfNANDUTNand;

    _SSFNANDUTGeo(&geo, NULL);
    _SSFNANDUTSimInit();
    memset(nand, 0, sizeof(SSFNAND_t));

    SSF_ASSERT_TEST(SSFNANDMount(NULL, &_ssfNANDUTSim, &geo, _ssfNANDUTParts, 2));
    SSF_ASSERT_TEST(SSFNANDMount(nand, &_ssfNANDUTSim, NULL, _ssfNANDUTParts, 2));
    SSF_ASSERT_TEST(SSFNANDMount(nand, &_ssfNANDUTSim, &geo, NULL, 2));
    SSF_ASSERT_TEST(SSFNANDMount(nand, &_ssfNANDUTSim, &geo, _ssfNANDUTParts, 0));
    SSF_ASSERT_TEST(SSFNANDFormat(NULL, &_ssfNANDUTSim, &geo, _ssfNANDUTParts, 2));
    SSF_ASSERT_TEST(SSFNANDFormat(nand, &_ssfNANDUTSim, NULL, _ssfNANDUTParts, 2));
    SSF_ASSERT_TEST(SSFNANDFormat(nand, &_ssfNANDUTSim, &geo, NULL, 2));
    SSF_ASSERT_TEST(SSFNANDFormat(nand, &_ssfNANDUTSim, &geo, _ssfNANDUTParts, 0));
    for (n = 0; n <= SSF_NAND_MAX_PARTS; n++) { pc[n].sectorCount = 1; pc[n].sectorSize = 512; }
    /* At SSF_NAND_MAX_PARTS 255 one more is a count of 0, which traps too */
    SSF_ASSERT_TEST(SSFNANDMount(nand, &_ssfNANDUTSim, &geo, pc,
                                 (uint8_t)((SSF_NAND_MAX_PARTS + 1u) & 0xffu)));

    /* Each geometry field out of range asserts, in Mount and in Format */
#define SSF_NAND_UT_BAD_GEO(field, val) do { \
        g = geo; g.field = (val); \
        SSF_ASSERT_TEST(SSFNANDMount(nand, &_ssfNANDUTSim, &g, _ssfNANDUTParts, 2)); \
        SSF_ASSERT_TEST(SSFNANDFormat(nand, &_ssfNANDUTSim, &g, _ssfNANDUTParts, 2)); \
    } while (0)
    SSF_NAND_UT_BAD_GEO(blockCount, 1);
    SSF_NAND_UT_BAD_GEO(blockCount, SSF_NAND_MAX_BLOCKS + 1u);
    SSF_NAND_UT_BAD_GEO(blockCount, (uint16_t)(SSF_NAND_UT_SECTORS + SSF_NAND_SPARE_BLOCKS - 1u));
    SSF_NAND_UT_BAD_GEO(pagesPerBlock, 2);
    SSF_NAND_UT_BAD_GEO(pagesPerBlock, SSF_NAND_MAX_PAGES_PER_BLOCK + 1u);
    SSF_NAND_UT_BAD_GEO(pageSize, 511);
    SSF_NAND_UT_BAD_GEO(pageSize, SSF_NAND_MAX_PAGE_SIZE + 2u);
    geo.codewords = 2u;
    SSF_NAND_UT_BAD_GEO(pageSize, 513);
    geo.codewords = _ssfNANDUTCodewords;
    SSF_NAND_UT_BAD_GEO(spareSize, 0);
    SSF_NAND_UT_BAD_GEO(spareSize, SSF_NAND_MAX_SPARE_SIZE + 1u);
    SSF_NAND_UT_BAD_GEO(codewords, 0);
    SSF_NAND_UT_BAD_GEO(codewords, 32);
    SSF_NAND_UT_BAD_GEO(bbmOffset, SSF_NAND_UT_SPARE);
#undef SSF_NAND_UT_BAD_GEO

    /* Partitions: no empty one, sectors that fit a block with a log page, not too many */
#define SSF_NAND_UT_BAD_PART(count, size) do { \
        pc[0] = _ssfNANDUTParts[0]; pc[1].sectorCount = (count); pc[1].sectorSize = (size); \
        SSF_ASSERT_TEST(SSFNANDMount(nand, &_ssfNANDUTSim, &geo, pc, 2)); \
        SSF_ASSERT_TEST(SSFNANDFormat(nand, &_ssfNANDUTSim, &geo, pc, 2)); \
    } while (0)
    SSF_NAND_UT_BAD_PART(0, 512);
    SSF_NAND_UT_BAD_PART(1, 0);
    SSF_NAND_UT_BAD_PART(1, (SSF_NAND_UT_PPB - 2u) * SSF_NAND_UT_PAYLOAD + 1u);
    SSF_NAND_UT_BAD_PART(SSF_NAND_MAX_SECTORS, 512);
#undef SSF_NAND_UT_BAD_PART

    /* The largest sector that leaves one log page mounts */
    pc[0] = _ssfNANDUTParts[0];
    pc[1].sectorCount = 1;
    pc[1].sectorSize = (SSF_NAND_UT_PPB - 2u) * SSF_NAND_UT_PAYLOAD;
    SSF_ASSERT(SSFNANDMount(nand, &_ssfNANDUTSim, &geo, pc, 2));
    SSF_ASSERT_TEST(SSFNANDMount(nand, &_ssfNANDUTSim, &geo, pc, 2));
    SSF_ASSERT_TEST(SSFNANDFormat(nand, &_ssfNANDUTSim, &geo, pc, 2));
    SSF_ASSERT_TEST(SSFNANDGetPart(nand, 2));
    SSF_ASSERT_TEST(SSFNANDGetPart(NULL, 0));
    SSFNANDUnmount(nand);
    SSF_ASSERT_TEST(SSFNANDUnmount(nand));
    SSF_ASSERT_TEST(SSFNANDUnmount(NULL));
    SSF_ASSERT_TEST(SSFNANDGetPart(nand, 0));

    /* Port functions: valid ctx, ranges inside the partition, programs inside one sector,    */
    /* erases of whole sectors, no program over programmed bytes (U2)                         */
    _SSFNANDUTFresh();
    part = SSFNANDGetPart(nand, 1);
    _SSFNANDUTFill(1);
    SSF_ASSERT_TEST(SSFNANDRead(NULL, 0, _ssfNANDUTBuf, 1));
    SSF_ASSERT_TEST(SSFNANDRead(part, 0, NULL, 1));
    SSF_ASSERT_TEST(SSFNANDRead(part, 0, _ssfNANDUTBuf, 0));
    SSF_ASSERT_TEST(SSFNANDRead(part, 2u * SSF_NAND_UT_P1_SIZE, _ssfNANDUTBuf, 1));
    SSF_ASSERT_TEST(SSFNANDRead(part, (2u * SSF_NAND_UT_P1_SIZE) - 1u, _ssfNANDUTBuf, 2));
    SSF_ASSERT_TEST(SSFNANDProgram(NULL, 0, _ssfNANDUTData, 1));
    SSF_ASSERT_TEST(SSFNANDProgram(part, 0, NULL, 1));
    SSF_ASSERT_TEST(SSFNANDProgram(part, 0, _ssfNANDUTData, 0));
    SSF_ASSERT_TEST(SSFNANDProgram(part, SSF_NAND_UT_P1_SIZE - 1u, _ssfNANDUTData, 2));
    SSF_ASSERT_TEST(SSFNANDProgram(part, 2u * SSF_NAND_UT_P1_SIZE, _ssfNANDUTData, 1));
    SSF_ASSERT_TEST(SSFNANDEraseStart(NULL, 0));
    SSF_ASSERT_TEST(SSFNANDEraseStart(part, 1));
    SSF_ASSERT_TEST(SSFNANDEraseStart(part, 2u * SSF_NAND_UT_P1_SIZE));
    SSF_ASSERT_TEST(SSFNANDIsBusy(NULL));
    SSF_ASSERT_TEST(SSFNANDTask(NULL));
    SSF_ASSERT_TEST(SSFNANDIsRemountNeeded(NULL));
    SSF_ASSERT(SSFNANDProgram(part, 10, _ssfNANDUTData, 20));
    SSF_ASSERT_TEST(SSFNANDProgram(part, 29, _ssfNANDUTData, 1));
    SSF_ASSERT_TEST(SSFNANDProgram(part, 0, _ssfNANDUTData, 11));
    SSF_ASSERT(SSFNANDProgram(part, 30, _ssfNANDUTData, 1));
    SSF_ASSERT(SSFNANDProgram(part, 0, _ssfNANDUTData, 10));
    SSFNANDUnmount(nand);
    SSF_ASSERT_TEST(SSFNANDRead(part, 0, _ssfNANDUTBuf, 1));
    SSF_ASSERT_TEST(SSFNANDProgram(part, 100, _ssfNANDUTData, 1));
    SSF_ASSERT_TEST(SSFNANDEraseStart(part, 0));
    SSF_ASSERT_TEST(SSFNANDIsBusy(part));
    SSF_ASSERT_TEST(SSFNANDTask(nand));
    SSF_ASSERT_TEST(SSFNANDIsRemountNeeded(nand));
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests a blank device, Format, and Format's reserve check (plan ND10, ND14).              */
/* --------------------------------------------------------------------------------------------- */
static void _SSFNANDUTFormat(void)
{
    SSFNANDGeometry_t geo;
    SSFNANDSimCounters_t c0;
    SSFNANDSimCounters_t c1;
    uint16_t b;
    uint16_t s;

    _SSFNANDUTGeo(&geo, NULL);

    /* A blank device mounts without Format and reads erased */
    _SSFNANDUTSimInit();
    SSF_ASSERT(_SSFNANDUTMount());
    _SSFNANDUTCheck();

    /* Format erases written blocks, skips factory bad ones (the sim asserts if erased) */
    _SSFNANDUTAppend(0, 100, 1);
    _SSFNANDUTAppend(5, 600, 2);
    SSFNANDSimSetFactoryBad(&_ssfNANDUTSim, 3);
    SSFNANDSimSetFactoryBad(&_ssfNANDUTSim, 9);
    SSFNANDUnmount(&_ssfNANDUTNand);
    SSF_ASSERT(SSFNANDFormat(&_ssfNANDUTNand, &_ssfNANDUTSim, &geo, _ssfNANDUTParts, 2));
    SSF_ASSERT(_ssfNANDUTNand.magic == 0);
    memset(_ssfNANDUTModel, 0xff, sizeof(_ssfNANDUTModel));
    memset(_ssfNANDUTCursor, 0, sizeof(_ssfNANDUTCursor));
    SSF_ASSERT(_SSFNANDUTMount());
    _SSFNANDUTCheck();

    /* Bad blocks are never allocated: fill every sector, erase each a few times */
    for (b = 0; b < 4u; b++)
    {
        for (s = 0; s < SSF_NAND_UT_SECTORS; s++)
        {
            _SSFNANDUTAppend(s, 50, (uint8_t)(b + s));
            SSF_ASSERT(_SSFNANDUTErase(s));
            _SSFNANDUTAppend(s, 60, (uint8_t)(b + s + 1u));
        }
    }
    _SSFNANDUTCheck();

    /* Format does not erase a marked block, though it holds a commit (the simulator traps); it */
    /* fails if that leaves too few                                                             */
    SSF_ASSERT(_SSFNANDUTErase(0));
    SSF_ASSERT(_SSFNANDUTProgram(0, 0, 10, 1));
    b = _ssfNANDUTNand.sector[0].block;
    SSFNANDUnmount(&_ssfNANDUTNand);
    SSFNANDSimSetFactoryBad(&_ssfNANDUTSim, b);
    SSF_ASSERT(SSFNANDFormat(&_ssfNANDUTNand, &_ssfNANDUTSim, &geo, _ssfNANDUTParts, 2) ==
               (SSF_NAND_SPARE_BLOCKS < SSF_NAND_UT_MAX_SPARE));

    /* Format takes a device whose good blocks just cover every sector plus the reserve... */
    _SSFNANDUTSimInit();
    for (b = 0; (b + SSF_NAND_SPARE_BLOCKS) < (SSF_NAND_UT_MAX_SPARE + 2u); b++)
    { SSFNANDSimSetFactoryBad(&_ssfNANDUTSim, b); }
    SSF_ASSERT(SSFNANDFormat(&_ssfNANDUTNand, &_ssfNANDUTSim, &geo, _ssfNANDUTParts, 2));

    /* ...not if one of them does not erase... */
    SSFNANDSimFailAt(&_ssfNANDUTSim, 0, SSF_NAND_SIM_FAIL_STATUS);
    SSF_ASSERT(SSFNANDFormat(&_ssfNANDUTNand, &_ssfNANDUTSim, &geo, _ssfNANDUTParts, 2) ==
               false);

    /* ...and fails with one good block less */
    SSFNANDSimSetFactoryBad(&_ssfNANDUTSim, b);
    SSFNANDSimGetCounters(&_ssfNANDUTSim, &c0);
    SSF_ASSERT(SSFNANDFormat(&_ssfNANDUTNand, &_ssfNANDUTSim, &geo, _ssfNANDUTParts, 2) ==
               false);

    /* It is found before any erase: no block is erased (A3-10) */
    SSFNANDSimGetCounters(&_ssfNANDUTSim, &c1);
    SSF_ASSERT(c1.erases == c0.erases);

    /* Format fails when the port fails */
    _SSFNANDUTSimInit();
    SSFNANDSimCutAt(&_ssfNANDUTSim, 0, SSF_NAND_SIM_CUT_CLEAN);
    SSF_ASSERT(SSFNANDFormat(&_ssfNANDUTNand, &_ssfNANDUTSim, &geo, _ssfNANDUTParts, 2) ==
               false);
    SSF_ASSERT(_SSFNANDUTMount() == false);
    SSFNANDSimPowerOn(&_ssfNANDUTSim);
    SSF_ASSERT(_ssfNANDUTNand.magic == 0);
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests reads, programs (single and multi-page records) and erases against the model.      */
/* --------------------------------------------------------------------------------------------- */
static void _SSFNANDUTBasic(void)
{
    SSFNANDPart_t *part;
    uint16_t s;

    _SSFNANDUTFresh();

    /* Small programs at odd offsets, in both partitions */
    SSF_ASSERT(_SSFNANDUTProgram(0, 1, 3, 1));
    SSF_ASSERT(_SSFNANDUTProgram(0, 100, 17, 2));
    SSF_ASSERT(_SSFNANDUTProgram(4, 511, 1, 3));
    SSF_ASSERT(_SSFNANDUTProgram(5, 0, 1, 4));
    _SSFNANDUTCheck();

    /* A record of exactly one payload, then one over two pages, then one over three */
    SSF_ASSERT(_SSFNANDUTProgram(1, 0, SSF_NAND_UT_PAYLOAD, 5));
    SSF_ASSERT(_SSFNANDUTProgram(1, SSF_NAND_UT_PAYLOAD, SSF_NAND_UT_PAYLOAD + 1u, 6));
    SSF_ASSERT(_SSFNANDUTProgram(2, 0, SSF_NAND_UT_P0_SIZE, 7));
    _SSFNANDUTCheck();

    /* Partial reads: inside one record, across records, across sectors and partitions' ends */
    part = SSFNANDGetPart(&_ssfNANDUTNand, 0);
    SSF_ASSERT(SSFNANDRead(part, SSF_NAND_UT_PAYLOAD - 5u, _ssfNANDUTBuf, 10));
    SSF_ASSERT(memcmp(_ssfNANDUTBuf, &_ssfNANDUTModel[SSF_NAND_UT_PAYLOAD - 5u], 10) == 0);
    SSF_ASSERT(SSFNANDRead(part, SSF_NAND_UT_P0_SIZE - 7u, _ssfNANDUTBuf,
                           SSF_NAND_UT_P0_SIZE + 9u));
    SSF_ASSERT(memcmp(_ssfNANDUTBuf, &_ssfNANDUTModel[SSF_NAND_UT_P0_SIZE - 7u],
                      SSF_NAND_UT_P0_SIZE + 9u) == 0);
    part = SSFNANDGetPart(&_ssfNANDUTNand, 1);
    SSF_ASSERT(SSFNANDRead(part, SSF_NAND_UT_P1_SIZE - 1u, _ssfNANDUTBuf, 2));
    SSF_ASSERT(memcmp(_ssfNANDUTBuf,
                      &_ssfNANDUTModel[(SSF_NAND_UT_P0_SECTORS * SSF_NAND_UT_P0_SIZE) +
                                       SSF_NAND_UT_P1_SIZE - 1u], 2) == 0);

    /* Erase: reads erased at once and after a remount; programs work again */
    SSF_ASSERT(_SSFNANDUTErase(1));
    SSF_ASSERT(_SSFNANDUTErase(4));
    _SSFNANDUTCheck();
    SSF_ASSERT(_SSFNANDUTProgram(1, 0, 5, 8));
    SSF_ASSERT(_SSFNANDUTProgram(4, 511, 1, 9));
    _SSFNANDUTCheck();

    /* Erasing an unwritten (3) or empty (4, once erased) sector costs nothing. The first commit */
    /* after a mount follows the image of an erased sector (C3-01), which an erase replaces: an  */
    /* image page may not read                                                                   */
    SSF_ASSERT(_SSFNANDUTErase(4));
    SSF_ASSERT(_ssfNANDUTNand.sector[4].commitPage == SSF_NAND_UT_P1_IMAGE);
    SSF_ASSERT(_SSFNANDUTErase(4));
    SSF_ASSERT(_ssfNANDUTNand.sector[4].commitPage == 0u);
    SSFNANDSimCutAt(&_ssfNANDUTSim, 0, SSF_NAND_SIM_CUT_CLEAN);
    SSF_ASSERT(_SSFNANDUTErase(3));
    SSF_ASSERT(_SSFNANDUTErase(4));
    SSF_ASSERT(_SSFNANDUTErase(4));
    SSFNANDSimCutAt(&_ssfNANDUTSim, UINT32_MAX, SSF_NAND_SIM_CUT_CLEAN);
    _SSFNANDUTCheck();

    /* The log fills: the next program compacts the sector into a block whose image holds  */
    /* it (plan 9.2); the image block's log (pages after the commit at page I) fills and     */
    /* compacts again; P1's smaller image too                                               */
    SSF_ASSERT(_SSFNANDUTErase(0));
    for (s = 0; s < SSF_NAND_UT_LOG_PAGES; s++)
    { SSF_ASSERT(_SSFNANDUTProgram(0, (uint32_t)s * 10u, 10, (uint8_t)s)); }
    SSF_ASSERT(_SSFNANDUTProgram(0, 900, 10, 1));
    SSF_ASSERT(_ssfNANDUTNand.sector[0].commitPage == SSF_NAND_UT_P0_IMAGE);
    _SSFNANDUTCheck();
    for (s = 0; s < (SSF_NAND_UT_PPB - SSF_NAND_UT_P0_IMAGE - 1u); s++)
    { SSF_ASSERT(_SSFNANDUTProgram(0, 100u + ((uint32_t)s * 10u), 10, (uint8_t)(s + 20u))); }
    SSF_ASSERT(_SSFNANDUTProgram(0, 400, SSF_NAND_UT_PAYLOAD + 1u, 30));
    SSF_ASSERT(_ssfNANDUTNand.sector[0].commitPage == SSF_NAND_UT_P0_IMAGE);
    _SSFNANDUTCheck();
    for (s = 0; s < SSF_NAND_UT_LOG_PAGES; s++)
    { SSF_ASSERT(_SSFNANDUTProgram(4, (uint32_t)s * 3u, 3, (uint8_t)s)); }
    SSF_ASSERT(_SSFNANDUTProgram(4, 300, 200, 31));
    SSF_ASSERT(_ssfNANDUTNand.sector[4].commitPage == SSF_NAND_UT_P1_IMAGE);
    _SSFNANDUTCheck();
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests a long workload of appends and erases over every sector, checking the model and    */
/* remounting as it goes; blocks are reused by erase-before-use allocation.                      */
/* --------------------------------------------------------------------------------------------- */
static void _SSFNANDUTCycles(void)
{
    uint32_t step;
    uint32_t r = 12345u;
    uint16_t s;
    size_t len;
    uint16_t b;
    uint32_t minCount = UINT32_MAX;
    uint32_t maxCount = 0;

    _SSFNANDUTFresh();
    for (step = 0; step < 600u; step++)
    {
        r = (r * 1103515245u) + 12345u;
        s = (uint16_t)((r >> 16) % SSF_NAND_UT_SECTORS);
        len = 1u + ((r >> 4) % 700u);
        if (((r >> 8) % 13u) == 0) SSF_ASSERT(_SSFNANDUTErase(s));
        else _SSFNANDUTAppend(s, len, (uint8_t)step);
        if ((step % 7u) == 0) (void)SSFNANDTask(&_ssfNANDUTNand);
        if ((step % 50u) == 49u) _SSFNANDUTCheck();
    }
    _SSFNANDUTCheck();

    /* Dynamic leveling (ND15): the erases spread over every block */
    for (b = 0; b < SSF_NAND_UT_BLOCKS; b++)
    {
        if (_ssfNANDUTEraseCounts[b] < minCount) minCount = _ssfNANDUTEraseCounts[b];
        if (_ssfNANDUTEraseCounts[b] > maxCount) maxCount = _ssfNANDUTEraseCounts[b];
    }
    SSF_ASSERT(minCount > 0);
    SSF_ASSERT((maxCount - minCount) <= ((maxCount / 2u) + 2u));
}

/* Scenario ops (_SSFNANDUTScenario): each programs sector 2 at within for len bytes with tag 9, */
/* or erases it (len 0)                                                                          */
#define SSF_NAND_UT_SCENARIOS (7u)
static const uint16_t _ssfNANDUTScenarioWithin[SSF_NAND_UT_SCENARIOS] =
{ 300, 10, 0, 0, 100, 500, 300 };
static const uint16_t _ssfNANDUTScenarioLen[SSF_NAND_UT_SCENARIOS] =
{ 100, 1000, 0, 0, 300, 50, 50 };

/* --------------------------------------------------------------------------------------------- */
/* Fills sector s's log to its last page with 10-byte records at at, at + 10, ...                */
/* --------------------------------------------------------------------------------------------- */
static void _SSFNANDUTFillLog(uint16_t s, uint32_t at, uint8_t tag)
{
    while (_ssfNANDUTNand.sector[s].nextPage < SSF_NAND_UT_PPB)
    {
        SSF_ASSERT(_SSFNANDUTProgram(s, at, 10, tag));
        at += 10u;
        tag++;
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Sets up scenario n's device, model and pending op; returns the op's sector.                   */
/* --------------------------------------------------------------------------------------------- */
static uint16_t _SSFNANDUTScenario(uint8_t n)
{
    _SSFNANDUTFresh();
    switch (n)
    {
    case 0: /* Program into an unmapped sector: allocate, commit, one log page */
        return 2;
    case 1: /* Program a three-page record into a mapped sector */
        SSF_ASSERT(_SSFNANDUTProgram(2, 0, 10, 1));
        return 2;
    case 2: /* Erase a mapped sector holding data */
        SSF_ASSERT(_SSFNANDUTProgram(2, 0, 10, 1));
        SSF_ASSERT(_SSFNANDUTProgram(2, 500, 300, 2));
        return 2;
    case 3: /* Erase a sector after its block was reused: stale blocks of other sectors */
        SSF_ASSERT(_SSFNANDUTProgram(2, 0, 10, 1));
        SSF_ASSERT(_SSFNANDUTErase(2));
        SSF_ASSERT(_SSFNANDUTProgram(2, 20, 10, 2));
        SSF_ASSERT(_SSFNANDUTProgram(4, 20, 10, 3));
        SSF_ASSERT(_SSFNANDUTErase(4));
        SSF_ASSERT(_SSFNANDUTProgram(4, 40, 10, 4));
        return 2;
    case 4: /* Program into a full log of an empty-commit block: compaction (plan 9.2) */
        _SSFNANDUTFillLog(2, 0, 1);
        return 2;
    case 5: /* Program into a full log of an image block: compaction of an image */
        _SSFNANDUTFillLog(2, 0, 1);
        SSF_ASSERT(_SSFNANDUTProgram(2, 100, 300, 8));
        _SSFNANDUTFillLog(2, 400, 20);
        return 2;
    default: /* Program into a sector suspect after a mount: compaction first (ND04 b) */
        SSF_ASSERT(_SSFNANDUTProgram(2, 0, 10, 1));
        SSF_ASSERT(_SSFNANDUTProgram(2, 100, 10, 2));
        SSF_ASSERT(_SSFNANDUTMount());
        return 2;
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Runs scenario n's op; returns its result (the model is updated when true).                    */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFNANDUTScenarioOp(uint8_t n)
{
    if (_ssfNANDUTScenarioLen[n] == 0) return _SSFNANDUTErase(2);
    return _SSFNANDUTProgram(2, _ssfNANDUTScenarioWithin[n], _ssfNANDUTScenarioLen[n], 9);
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests a power cut of kind at every NAND op of every scenario: after a remount the        */
/* op's sector reads as before or after the op (U4, ND06), every other sector as before, and     */
/* the layer keeps working.                                                                      */
/* --------------------------------------------------------------------------------------------- */
static void _SSFNANDUTCuts(SSFNANDSimCut_t kind)
{
    uint8_t n;
    uint32_t op;
    uint16_t s;
    uint16_t t;
    bool isDone;

    for (n = 0; n < SSF_NAND_UT_SCENARIOS; n++)
    {
        isDone = false;
        for (op = 0; isDone == false; op++)
        {
            SSF_ASSERT(op < 64u);
            s = _SSFNANDUTScenario(n);

            /* The two outcomes the op may leave; no remount here, which would make sector 2 */
            /* suspect and turn every program into a compaction (scenario 6 does that)        */
            memcpy(_ssfNANDUTOld, _ssfNANDUTModel, sizeof(_ssfNANDUTOld));
            SSFNANDSimCutAt(&_ssfNANDUTSim, op, kind);
            isDone = _SSFNANDUTScenarioOp(n);
            memcpy(_ssfNANDUTNew, _ssfNANDUTModel, sizeof(_ssfNANDUTNew));
            if (isDone)
            {
                /* The cut was not reached: disarm it */
                SSF_ASSERT(_ssfNANDUTSim.isPoweredOff == false);
                SSFNANDSimCutAt(&_ssfNANDUTSim, UINT32_MAX, SSF_NAND_SIM_CUT_CLEAN);
                _SSFNANDUTCheck();
                continue;
            }
            SSF_ASSERT(_ssfNANDUTSim.isPoweredOff);
            SSFNANDSimPowerOn(&_ssfNANDUTSim);
            SSF_ASSERT(_SSFNANDUTMount());

            /* Before or after; the redo of a not-done program computes the after image */
            memcpy(_ssfNANDUTNew, _ssfNANDUTOld, sizeof(_ssfNANDUTNew));
            if (_ssfNANDUTScenarioLen[n] != 0)
            {
                _SSFNANDUTFill(9);
                memcpy(&_ssfNANDUTNew[(2u * SSF_NAND_UT_P0_SIZE) + _ssfNANDUTScenarioWithin[n]],
                       _ssfNANDUTData, _ssfNANDUTScenarioLen[n]);
            }
            else memset(&_ssfNANDUTNew[2u * SSF_NAND_UT_P0_SIZE], 0xff, SSF_NAND_UT_P0_SIZE);
            for (t = 0; t < SSF_NAND_UT_SECTORS; t++)
            {
                if (t == s) continue;
                SSF_ASSERT(_SSFNANDUTSectorIs(t, _ssfNANDUTOld));
            }
            if (_SSFNANDUTSectorIs(s, _ssfNANDUTNew))
            { memcpy(_ssfNANDUTModel, _ssfNANDUTNew, sizeof(_ssfNANDUTModel)); }
            else
            {
                SSF_ASSERT(_SSFNANDUTSectorIs(s, _ssfNANDUTOld));
                memcpy(_ssfNANDUTModel, _ssfNANDUTOld, sizeof(_ssfNANDUTModel));
            }

            /* The layer keeps working: erase, program, remount */
            SSF_ASSERT(_SSFNANDUTErase(s));
            SSF_ASSERT(_SSFNANDUTProgram(s, 0, 200, 10));
            SSF_ASSERT(_SSFNANDUTProgram(4, 300, 20, 11));
            _SSFNANDUTCheck();
        }
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests a device failure of kind at every NAND op of every scenario: the op still succeeds */
/* (verify and retry, ND08; another block, DR07) or fails cleanly; data read is never wrong, and */
/* after a remount a programmed byte never reads erased.                                         */
/* --------------------------------------------------------------------------------------------- */
static void _SSFNANDUTFailures(SSFNANDSimFail_t kind)
{
    uint8_t n;
    uint32_t op;
    uint16_t s;
    bool isOk;
    SSFNANDPart_t *part;
    uint32_t off;
    uint32_t size;
    uint32_t base;
    uint32_t within;
    uint32_t len;
    uint32_t i;

    for (n = 0; n < SSF_NAND_UT_SCENARIOS; n++)
    {
        if (n == 3u) continue;                 /* As scenario 2 for failures */
        for (op = 0; op < 8u; op++)
        {
            s = _SSFNANDUTScenario(n);
            memcpy(_ssfNANDUTOld, _ssfNANDUTModel, sizeof(_ssfNANDUTOld));
            SSFNANDSimFailAt(&_ssfNANDUTSim, op, kind);
            isOk = _SSFNANDUTScenarioOp(n);
            SSFNANDSimFailAt(&_ssfNANDUTSim, UINT32_MAX, SSF_NAND_SIM_FAIL_STATUS);
            SSF_ASSERT(isOk);
            SSF_ASSERT(_SSFNANDUTSectorIs(s, _ssfNANDUTModel));

            /* After a remount: the sector reads as the model, or fails; bytes the op wrote  */
            /* read back exactly                                                             */
            SSF_ASSERT(_SSFNANDUTMount());
            part = _SSFNANDUTPart(s, &off, &size, &base);
            if (SSFNANDRead(part, off, _ssfNANDUTBuf, size))
            { SSF_ASSERT(memcmp(_ssfNANDUTBuf, &_ssfNANDUTModel[base], size) == 0); }
            within = _ssfNANDUTScenarioWithin[n];
            len = _ssfNANDUTScenarioLen[n];
            if (len != 0)
            {
                SSF_ASSERT(SSFNANDRead(part, off + within, _ssfNANDUTBuf, len));
                SSF_ASSERT(memcmp(_ssfNANDUTBuf, &_ssfNANDUTModel[base + within], len) == 0);
            }
            else
            {
                SSF_ASSERT(SSFNANDRead(part, off, _ssfNANDUTBuf, size));
                for (i = 0; i < size; i++) SSF_ASSERT(_ssfNANDUTBuf[i] == 0xffu);
            }

            /* Other sectors are untouched; an erase clears any doubt in s */
            SSF_ASSERT(_SSFNANDUTErase(s));
            _SSFNANDUTCheck();
        }
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests bit errors: corrected ones are invisible; an uncorrectable page fails reads of     */
/* its bytes only while a header copy survives (ND07); with both copies lost, bytes not covered  */
/* by a readable record fail (U6).                                                               */
/* --------------------------------------------------------------------------------------------- */
static void _SSFNANDUTEcc(void)
{
    SSFNANDPart_t *part;
    uint16_t block;
    uint32_t off;
    uint32_t size;
    uint32_t base;

    _SSFNANDUTFresh();
    SSF_ASSERT(_SSFNANDUTProgram(0, 0, 100, 1));      /* Page 1 */
    SSF_ASSERT(_SSFNANDUTProgram(0, 100, 100, 2));    /* Page 2 */
    SSF_ASSERT(_SSFNANDUTProgram(0, 200, 100, 3));    /* Page 3 */
    block = _ssfNANDUTNand.sector[0].block;
    part = _SSFNANDUTPart(0, &off, &size, &base);

    /* Two bits in a codeword: corrected */
    SSF_ASSERT(SSFNANDSimFlipBit(&_ssfNANDUTSim, block, 1, 30, 1));
    SSF_ASSERT(SSFNANDSimFlipBit(&_ssfNANDUTSim, block, 1, 31, 2));
    _SSFNANDUTCheck();

    /* A third: page 1 uncorrectable; its bytes fail, the others read; after a remount too, */
    /* since header copy B (last codeword) still decodes                                    */
    SSF_ASSERT(SSFNANDSimFlipBit(&_ssfNANDUTSim, block, 1, 32, 3));
    SSF_ASSERT(SSFNANDRead(part, off + 50u, _ssfNANDUTBuf, 1) == false);
    SSF_ASSERT(SSFNANDRead(part, off + 100u, _ssfNANDUTBuf, 200));
    SSF_ASSERT(memcmp(_ssfNANDUTBuf, &_ssfNANDUTModel[100], 200) == 0);
    SSF_ASSERT(SSFNANDRead(part, off + 300u, _ssfNANDUTBuf, 700));
    SSF_ASSERT(_ssfNANDUTBuf[0] == 0xffu);
    SSF_ASSERT(_SSFNANDUTMount());
    SSF_ASSERT(SSFNANDRead(part, off + 99u, _ssfNANDUTBuf, 1) == false);
    SSF_ASSERT(SSFNANDRead(part, off + 100u, _ssfNANDUTBuf, 200));
    SSF_ASSERT(memcmp(_ssfNANDUTBuf, &_ssfNANDUTModel[100], 200) == 0);
    SSF_ASSERT(SSFNANDRead(part, off + 300u, _ssfNANDUTBuf, 700));

    /* Page 2: both header copies broken in an uncorrectable page; not the last page, so the */
    /* sector is LOST after a remount: unwritten bytes fail, page 3's record still reads     */
    SSF_ASSERT(SSFNANDSimFlipBit(&_ssfNANDUTSim, block, 2, 5, 0));
    SSF_ASSERT(SSFNANDSimFlipBit(&_ssfNANDUTSim, block, 2, 6, 0));
    SSF_ASSERT(SSFNANDSimFlipBit(&_ssfNANDUTSim, block, 2, 7, 0));
    SSF_ASSERT(SSFNANDSimFlipBit(&_ssfNANDUTSim, block, 2, (uint16_t)(_SSFNANDUTCopyB() + 5u),
                                 0));
    SSF_ASSERT(_SSFNANDUTMount());
    SSF_ASSERT(SSFNANDRead(part, off + 150u, _ssfNANDUTBuf, 1) == false);
    SSF_ASSERT(SSFNANDRead(part, off + 300u, _ssfNANDUTBuf, 1) == false);
    SSF_ASSERT(SSFNANDRead(part, off + 200u, _ssfNANDUTBuf, 100));
    SSF_ASSERT(memcmp(_ssfNANDUTBuf, &_ssfNANDUTModel[200], 100) == 0);

    /* Other sectors are unaffected; an erase of the sector clears it */
    SSF_ASSERT(_SSFNANDUTSectorIs(1, _ssfNANDUTModel));
    SSF_ASSERT(_SSFNANDUTErase(0));
    _SSFNANDUTCheck();
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests erased pages that read with corrected bits (F2-02): they hold no record, so they   */
/* never make a sector LOST, whether alone, below a torn page or between records.                */
/* --------------------------------------------------------------------------------------------- */
static void _SSFNANDUTErasedBits(void)
{
    uint16_t s;
    uint16_t block;
    uint16_t p;
    uint16_t step;
    bool isSuspect;

    for (step = 0; step < 4u; step++)
    {
        _SSFNANDUTFresh();
        for (s = 0; s < SSF_NAND_UT_SECTORS; s++)
        {
            SSF_ASSERT(_SSFNANDUTProgram(s, 0, 100, (uint8_t)(s + 1u)));
            SSF_ASSERT(_SSFNANDUTProgram(s, 100, 100, (uint8_t)(s + 9u)));
            block = _ssfNANDUTNand.sector[s].block;

            /* Step 0: the last two pages; 1: two bits in one page, one in its spare; 2: only  */
            /* the last page; 3: the page after the log, then a record above it                */
            p = (step == 1u) ? 4u : ((step == 3u) ? 3u : (SSF_NAND_UT_PPB - 1u));
            SSF_ASSERT(SSFNANDSimFlipBit(&_ssfNANDUTSim, block, p, 9, 3));
            if (step == 0)
            { SSF_ASSERT(SSFNANDSimFlipBit(&_ssfNANDUTSim, block, (uint16_t)(p - 1u), 300, 7)); }
            if (step == 1u)
            { SSF_ASSERT(SSFNANDSimFlipBit(&_ssfNANDUTSim, block, p, SSF_NAND_UT_PAGE + 1u, 5)); }
            if (step == 3u)
            {
                _ssfNANDUTNand.sector[s].nextPage++;
                SSF_ASSERT(_SSFNANDUTProgram(s, 200, 100, (uint8_t)(s + 17u)));
            }
        }
        _SSFNANDUTCheck();

        /* A torn page below them is still the last one used: the old data stands */
        if (step == 2u)
        {
            SSF_ASSERT(_ssfNANDUTNand.sector[1].nextPage == 3u);
            _ssfNANDUTNand.sector[1].flags = 0;
            SSFNANDSimCutAt(&_ssfNANDUTSim, 0, SSF_NAND_SIM_CUT_TORN);
            SSF_ASSERT(_SSFNANDUTProgram(1, 300, 50, 30) == false);
            SSFNANDSimPowerOn(&_ssfNANDUTSim);
            SSF_ASSERT(_SSFNANDUTMount());
            _SSFNANDUTCheck();
        }

        /* The next program compacts with no image page marked, and programs no blank page */
        for (s = 0; s < SSF_NAND_UT_SECTORS; s++)
        {
            block = _ssfNANDUTNand.sector[s].block;
            isSuspect = (_ssfNANDUTNand.sector[s].flags & SSF_NAND_UT_SECTOR_SUSPECT) != 0;
            SSF_ASSERT(_SSFNANDUTProgram(s, 400, 10, (uint8_t)(s + 40u)));
            SSF_ASSERT(isSuspect == (_ssfNANDUTNand.sector[s].block != block));
            for (p = 0; p < sizeof(_ssfNANDUTNand.sector[s].imageBad); p++)
            { SSF_ASSERT(_ssfNANDUTNand.sector[s].imageBad[p] == 0); }
        }
        _SSFNANDUTCheck();
    }

    /* A commit alone with such a page above it is still one a cut may have left marginal: the */
    /* block before it is kept (NAND-6)                                                          */
    _SSFNANDUTFresh();
    SSF_ASSERT(_SSFNANDUTProgram(0, 0, 100, 1));
    SSF_ASSERT(_SSFNANDUTMount());
    SSF_ASSERT(_SSFNANDUTProgram(0, 100, 100, 2));    /* Compacts */
    block = _ssfNANDUTNand.sector[0].block;
    SSF_ASSERT(SSFNANDSimFlipBit(&_ssfNANDUTSim, block, SSF_NAND_UT_PPB - 1u, 9, 3));
    SSF_ASSERT(_SSFNANDUTMount());
    SSF_ASSERT(_ssfNANDUTNand.sector[0].olderBlock != 0xffffu);
    SSF_ASSERT(_ssfNANDUTNand.sector[0].nextPage == (_ssfNANDUTNand.sector[0].commitPage + 1u));
    _SSFNANDUTCheck();
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests a program of a free page that has stuck bits no read showed (C1-03): the layer     */
/* reads no page before it programs it, and its read-back (ND08) finds them. The data is never   */
/* reported programmed and then read wrong.                                                      */
/* --------------------------------------------------------------------------------------------- */
static void _SSFNANDUTStuckBits(void)
{
    SSFNANDSimCounters_t before;
    SSFNANDSimCounters_t after;
    uint16_t block;
    uint16_t p;
    uint16_t step;

    /* Step 0: one stuck bit, which the ECC corrects; 1: one in the spare; 2: three in one */
    /* codeword, which the ECC does not correct                                            */
    for (step = 0; step < 3u; step++)
    {
        _SSFNANDUTFresh();
        SSF_ASSERT(_SSFNANDUTProgram(1, 0, 100, 1));
        block = _ssfNANDUTNand.sector[1].block;
        p = _ssfNANDUTNand.sector[1].nextPage;
        SSF_ASSERT((p > 0) && (p < SSF_NAND_UT_PPB));
        if (step == 1u)
        { SSF_ASSERT(SSFNANDSimFlipBit(&_ssfNANDUTSim, block, p, SSF_NAND_UT_PAGE + 3u, 6)); }
        else SSF_ASSERT(SSFNANDSimFlipBit(&_ssfNANDUTSim, block, p, 7, 0));
        if (step == 2u)
        {
            SSF_ASSERT(SSFNANDSimFlipBit(&_ssfNANDUTSim, block, p, 8, 1));
            SSF_ASSERT(SSFNANDSimFlipBit(&_ssfNANDUTSim, block, p, 9, 2));
        }
        SSFNANDSimGetCounters(&_ssfNANDUTSim, &before);
        SSF_ASSERT(_SSFNANDUTProgram(1, 100, 100, 2));
        SSFNANDSimGetCounters(&_ssfNANDUTSim, &after);
        if (step == 2u)
        {
            /* The read-back did not correct: the block is given up and the sector moved (DR07) */
            SSF_ASSERT(after.uncorrectable > before.uncorrectable);
            SSF_ASSERT(_ssfNANDUTNand.sector[1].block != block);
            SSF_ASSERT(_ssfNANDUTNand.blockState[block] == SSF_NAND_UT_STATE_FAILED);
        }
        else
        {
            /* The read-back corrected to what was written: the page stands */
            SSF_ASSERT(after.corrected == (before.corrected + 1u));
            SSF_ASSERT(after.uncorrectable == before.uncorrectable);
            SSF_ASSERT(_ssfNANDUTNand.sector[1].block == block);
            SSF_ASSERT(_ssfNANDUTNand.sector[1].nextPage == (p + 1u));
        }
        _SSFNANDUTCheck();
        SSF_ASSERT(_SSFNANDUTProgram(1, 200, 100, 3));
        _SSFNANDUTCheck();
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if bytes [within, within + len) of sector s read; asserts they equal the model.  */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFNANDUTReads(uint16_t s, uint32_t within, uint32_t len)
{
    SSFNANDPart_t *part;
    uint32_t off;
    uint32_t size;
    uint32_t base;

    part = _SSFNANDUTPart(s, &off, &size, &base);
    if (SSFNANDRead(part, off + within, _ssfNANDUTBuf, len) == false) return false;
    SSF_ASSERT(memcmp(_ssfNANDUTBuf, &_ssfNANDUTModel[base + within], len) == 0);
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests compaction over bytes that do not read (ND17): the image page holding them is      */
/* marked and fails reads of its range; then a LOST sector over an image; then an image page     */
/* that decays.                                                                                  */
/* --------------------------------------------------------------------------------------------- */
static void _SSFNANDUTCompactBad(void)
{
    uint16_t block;
    uint32_t i;
    uint8_t k;

    for (k = 0; k < 2u; k++)
    {
        /* Page 2 of sector 0's log uncorrectable, then a compaction */
        _SSFNANDUTFresh();
        SSF_ASSERT(_SSFNANDUTProgram(0, 0, 100, 1));        /* Page 1 */
        SSF_ASSERT(_SSFNANDUTProgram(0, 100, 100, 2));      /* Page 2 */
        SSF_ASSERT(_SSFNANDUTProgram(0, 600, 100, 3));      /* Page 3 */
        block = _ssfNANDUTNand.sector[0].block;
        SSF_ASSERT(SSFNANDSimFlipBit(&_ssfNANDUTSim, block, 2, 30, 0));
        SSF_ASSERT(SSFNANDSimFlipBit(&_ssfNANDUTSim, block, 2, 31, 0));
        SSF_ASSERT(SSFNANDSimFlipBit(&_ssfNANDUTSim, block, 2, 32, 0));
        if (k == 1u) SSF_ASSERT(_SSFNANDUTMount());          /* Same from a mounted index */
        _SSFNANDUTFillLog(0, 800, 10);
        SSF_ASSERT(_SSFNANDUTProgram(0, 900, 10, 11));
        SSF_ASSERT(_ssfNANDUTNand.sector[0].commitPage == SSF_NAND_UT_P0_IMAGE);

        /* Image page 0 ([0, 464)) is marked: all its bytes fail; the rest reads */
        for (i = 0; i < 2u; i++)
        {
            SSF_ASSERT(_SSFNANDUTReads(0, 0, 1) == false);
            SSF_ASSERT(_SSFNANDUTReads(0, SSF_NAND_UT_PAYLOAD - 1u, 1) == false);
            SSF_ASSERT(_SSFNANDUTReads(0, SSF_NAND_UT_PAYLOAD,
                                       SSF_NAND_UT_P0_SIZE - SSF_NAND_UT_PAYLOAD));
            SSF_ASSERT(_SSFNANDUTSectorIs(1, _ssfNANDUTModel));
            SSF_ASSERT(_SSFNANDUTMount());
        }
    }

    /* Log records after the image (the first program compacts the suspect sector, 10.1); */
    /* record 930's page, not the last, loses both header copies: LOST after a mount.     */
    /* Bytes from the image or a readable record read; erased bytes no record covers fail */
    SSF_ASSERT(_SSFNANDUTProgram(0, 910, 10, 12));
    SSF_ASSERT(_SSFNANDUTProgram(0, 920, 10, 13));
    SSF_ASSERT(_SSFNANDUTProgram(0, 930, 10, 14));
    SSF_ASSERT(_SSFNANDUTProgram(0, 940, 4, 15));
    block = _ssfNANDUTNand.sector[0].block;
    for (k = 0; (_ssfNANDUTNand.logLen[0][k] == 0) || (_ssfNANDUTNand.logOffset[0][k] != 930u);
         k++) { SSF_ASSERT(k < (SSF_NAND_UT_PPB - 1u)); }
    SSF_ASSERT(SSFNANDSimFlipBit(&_ssfNANDUTSim, block, k, 5, 0));
    SSF_ASSERT(SSFNANDSimFlipBit(&_ssfNANDUTSim, block, k, 6, 0));
    SSF_ASSERT(SSFNANDSimFlipBit(&_ssfNANDUTSim, block, k, 7, 0));
    SSF_ASSERT(SSFNANDSimFlipBit(&_ssfNANDUTSim, block, k, (uint16_t)(_SSFNANDUTCopyB() + 5u),
                                 0));
    SSF_ASSERT(_SSFNANDUTMount());
    SSF_ASSERT(_SSFNANDUTReads(0, 920, 10));
    SSF_ASSERT(_SSFNANDUTReads(0, 940, 4));
    SSF_ASSERT(_SSFNANDUTReads(0, 930, 1) == false);
    SSF_ASSERT(_SSFNANDUTReads(0, 1000, 1) == false);
    for (i = SSF_NAND_UT_PAYLOAD; _ssfNANDUTModel[i] == 0xffu; i++) { }
    SSF_ASSERT(_SSFNANDUTReads(0, i, 1));

    /* Image page 1 decays: its range fails; the log still reads */
    SSF_ASSERT(SSFNANDSimFlipBit(&_ssfNANDUTSim, block, 1, 40, 0));
    SSF_ASSERT(SSFNANDSimFlipBit(&_ssfNANDUTSim, block, 1, 41, 0));
    SSF_ASSERT(SSFNANDSimFlipBit(&_ssfNANDUTSim, block, 1, 42, 0));
    SSF_ASSERT(_SSFNANDUTMount());
    SSF_ASSERT(_SSFNANDUTReads(0, i, 1) == false);
    SSF_ASSERT(_SSFNANDUTReads(0, 940, 4));

    /* Other sectors are unaffected; an erase clears it */
    SSF_ASSERT(_SSFNANDUTSectorIs(1, _ssfNANDUTModel));
    SSF_ASSERT(_SSFNANDUTErase(0));
    _SSFNANDUTCheck();
}

static uint16_t _SSFNANDUTFailedBlocks(void);

/* --------------------------------------------------------------------------------------------- */
/* Unit tests that a sector that lost a log page keeps the data that still reads (A3-04): a      */
/* compaction would write blank every image page with a byte the lost page may have held, so a   */
/* program to the sector returns false and no program elsewhere, task step or mount rewrites it, */
/* until an erase clears it.                                                                     */
/* --------------------------------------------------------------------------------------------- */
static void _SSFNANDUTLostKept(void)
{
    uint32_t good;
    uint32_t i;
    uint16_t block;
    uint8_t k;
    uint8_t n;

    _SSFNANDUTFresh();
    SSF_ASSERT(_SSFNANDUTProgram(0, 0, 100, 1));
    SSF_ASSERT(_SSFNANDUTMount());
    SSF_ASSERT(_SSFNANDUTProgram(0, 200, 100, 2));      /* Compacts: both are in the image */
    SSF_ASSERT(_SSFNANDUTProgram(0, 400, 10, 3));
    SSF_ASSERT(_SSFNANDUTProgram(0, 500, 10, 4));
    SSF_ASSERT(_SSFNANDUTProgram(0, 600, 10, 5));
    SSF_ASSERT(_SSFNANDUTProgram(1, 0, 10, 6));

    /* The page of record 500, not the last, loses both header copies */
    block = _ssfNANDUTNand.sector[0].block;
    for (k = 0; (_ssfNANDUTNand.logLen[0][k] == 0) || (_ssfNANDUTNand.logOffset[0][k] != 500u);
         k++) { SSF_ASSERT(k < (SSF_NAND_UT_PPB - 1u)); }
    SSF_ASSERT(SSFNANDSimFlipBit(&_ssfNANDUTSim, block, k, 5, 0));
    SSF_ASSERT(SSFNANDSimFlipBit(&_ssfNANDUTSim, block, k, 6, 0));
    SSF_ASSERT(SSFNANDSimFlipBit(&_ssfNANDUTSim, block, k, 7, 0));
    SSF_ASSERT(SSFNANDSimFlipBit(&_ssfNANDUTSim, block, k, (uint16_t)(_SSFNANDUTCopyB() + 5u),
                                 0));
    SSF_ASSERT(_SSFNANDUTMount());

    for (n = 0; n < 5u; n++)
    {
        /* What the image and the other records hold reads; what the lost page may hold fails */
        /* (an image byte that is 0xFF looks erased: it fails too)                            */
        good = 0;
        for (i = 0; i < 300u; i++)
        {
            if (_ssfNANDUTModel[i] == 0xffu) continue;
            SSF_ASSERT(_SSFNANDUTReads(0, i, 1));
            good++;
        }
        SSF_ASSERT(good > 150u);
        SSF_ASSERT(_SSFNANDUTReads(0, 400, 10));
        SSF_ASSERT(_SSFNANDUTReads(0, 600, 10));
        SSF_ASSERT(_SSFNANDUTReads(0, 500, 1) == false);
        SSF_ASSERT(_SSFNANDUTReads(0, 150, 1) == false);
        SSF_ASSERT(_ssfNANDUTNand.sector[0].block == block);
        if (n == 0u)
        {
            /* Over bytes that look erased, and over image bytes that read */
            SSF_ASSERT(_SSFNANDUTProgram(0, 700, 10, 7) == false);
            for (i = 0; _ssfNANDUTModel[i] == 0xffu; i++) { }
            SSF_ASSERT(i < 100u);
            SSF_ASSERT(_SSFNANDUTProgram(0, i, 1, 7) == false);
        }
        if (n == 1u) SSF_ASSERT(_SSFNANDUTProgram(1, 100, 10, 8));
        if (n == 2u) { for (k = 0; k < 50u; k++) (void)SSFNANDTask(&_ssfNANDUTNand); }
        if (n == 3u) SSF_ASSERT(_SSFNANDUTMount());
    }
    SSF_ASSERT(_SSFNANDUTFailedBlocks() == 0);

    /* An erase clears it */
    SSF_ASSERT(_SSFNANDUTErase(0));
    SSF_ASSERT(_SSFNANDUTProgram(0, 700, 10, 7));
    _SSFNANDUTCheck();
}

/* --------------------------------------------------------------------------------------------- */
/* Runs rounds of appends, erases, task steps and remounts over every sector.                    */
/* --------------------------------------------------------------------------------------------- */
static void _SSFNANDUTWorkload(uint16_t rounds)
{
    uint16_t round;
    uint16_t s;

    for (round = 0; round < rounds; round++)
    {
        for (s = 0; s < SSF_NAND_UT_SECTORS; s++)
        {
            _SSFNANDUTAppend(s, 300, (uint8_t)(round + s));
            if (((round + s) % 3u) == 0) SSF_ASSERT(_SSFNANDUTErase(s));
            while (SSFNANDTask(&_ssfNANDUTNand)) { _SSFNANDUTCacheCheck(); }
        }
        _SSFNANDUTCheck();
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests grown bad blocks (DR07, ND16): a block whose erase fails is never tried again,     */
/* across remounts too; Format skips a block it cannot erase while the reserve holds.            */
/* --------------------------------------------------------------------------------------------- */
static void _SSFNANDUTGrownBad(void)
{
    SSFNANDGeometry_t geo;
    uint32_t count;

    /* Block 0 is the first allocated: its erase fails, the next block is used */
    _SSFNANDUTFresh();
    SSFNANDSimSetWorn(&_ssfNANDUTSim, 0);
    _SSFNANDUTAppend(0, 10, 1);
    SSF_ASSERT(_ssfNANDUTNand.sector[0].block != 0);
    count = _ssfNANDUTEraseCounts[0];
    _SSFNANDUTWorkload(12);
    SSF_ASSERT(_ssfNANDUTEraseCounts[0] == count);

    /* Format cannot erase it either: it succeeds without it, the block is retired again */
    _SSFNANDUTGeo(&geo, NULL);
    SSFNANDUnmount(&_ssfNANDUTNand);
    SSF_ASSERT(SSFNANDFormat(&_ssfNANDUTNand, &_ssfNANDUTSim, &geo, _ssfNANDUTParts, 2));
    memset(_ssfNANDUTModel, 0xff, sizeof(_ssfNANDUTModel));
    memset(_ssfNANDUTCursor, 0, sizeof(_ssfNANDUTCursor));
    SSF_ASSERT(_SSFNANDUTMount());
    count = _ssfNANDUTEraseCounts[0];
    _SSFNANDUTWorkload(12);
    SSF_ASSERT(_ssfNANDUTEraseCounts[0] <= (count + 1u));
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests SSFNANDTask (ND11, plan 9.3, 9.4): it pre-erases up to SSF_NAND_PRE_ERASED blocks, */
/* or every free one, which allocation then uses without an erase; a remount forgets them.       */
/* --------------------------------------------------------------------------------------------- */
static void _SSFNANDUTTask(void)
{
    SSFNANDSimCounters_t c0;
    SSFNANDSimCounters_t c1;
    uint32_t steps = 0;

    _SSFNANDUTFresh();
    SSFNANDSimGetCounters(&_ssfNANDUTSim, &c0);
    while (SSFNANDTask(&_ssfNANDUTNand)) steps++;
    SSF_ASSERT(steps == SSF_NAND_UT_AHEAD);
    SSF_ASSERT(SSFNANDTask(&_ssfNANDUTNand) == false);
    SSFNANDSimGetCounters(&_ssfNANDUTSim, &c1);
    SSF_ASSERT(c1.erases == (c0.erases + steps));

    /* An allocation and a virtual erase take pre-erased blocks: no erase while there are some */
    SSF_ASSERT(_SSFNANDUTProgram(1, 0, 10, 1));
    SSF_ASSERT(_SSFNANDUTErase(1));
    SSFNANDSimGetCounters(&_ssfNANDUTSim, &c0);
    SSF_ASSERT(c0.erases == (c1.erases + 2u - SSF_MIN(SSF_NAND_PRE_ERASED, 2u)));
    SSF_ASSERT(c0.programs == (c1.programs + 3u));
    _SSFNANDUTCheck();

    /* After the remount none is trusted: the rewrite of the last page's sector (F2-11) and the */
    /* next allocation each erase first                                                          */
    SSF_ASSERT(_SSFNANDUTProgram(2, 0, 10, 2));
    SSFNANDSimGetCounters(&_ssfNANDUTSim, &c1);
    SSF_ASSERT(c1.erases == (c0.erases + 2u));
    steps = 0;
    while (SSFNANDTask(&_ssfNANDUTNand)) steps++;
    SSF_ASSERT(steps == SSF_MIN(SSF_NAND_PRE_ERASED, SSF_NAND_UT_BLOCKS - 2u));
    _SSFNANDUTCheck();
}

/* --------------------------------------------------------------------------------------------- */
/* Pumps SSFNANDTask up to max times or until sector s's block changes; returns true if it did.  */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFNANDUTTaskMoves(uint16_t s, uint32_t max)
{
    uint16_t block = _ssfNANDUTNand.sector[s].block;
    uint32_t i;

    for (i = 0; i < max; i++)
    {
        (void)SSFNANDTask(&_ssfNANDUTNand);
        if (_ssfNANDUTNand.sector[s].block != block) return true;
    }
    return false;
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests suspect sectors (ND04 b, plan 10.1): a page left by a cut is never relied on past  */
/* the first write after the mount.                                                              */
/* --------------------------------------------------------------------------------------------- */
static void _SSFNANDUTSuspect(void)
{
    SSFNANDSimCounters_t c0;
    SSFNANDSimCounters_t c1;

    /* A marginal page (a cut that landed) is compacted away by the first write; aged, it */
    /* no longer matters                                                                   */
    _SSFNANDUTFresh();
    SSF_ASSERT(_SSFNANDUTProgram(2, 0, 10, 1));
    SSFNANDSimCutAt(&_ssfNANDUTSim, 0, SSF_NAND_SIM_CUT_MARGINAL);
    SSF_ASSERT(_SSFNANDUTProgram(2, 100, 50, 2) == false);
    SSFNANDSimPowerOn(&_ssfNANDUTSim);
    SSF_ASSERT(_SSFNANDUTMount());
    _SSFNANDUTFill(2);
    memcpy(&_ssfNANDUTModel[(2u * SSF_NAND_UT_P0_SIZE) + 100u], _ssfNANDUTData, 50);
    SSF_ASSERT(_SSFNANDUTSectorIs(2, _ssfNANDUTModel));
    SSF_ASSERT(_SSFNANDUTProgram(2, 300, 10, 3));
    SSF_ASSERT(_ssfNANDUTNand.sector[2].commitPage == SSF_NAND_UT_P0_IMAGE);
    SSFNANDSimAge(&_ssfNANDUTSim);
    _SSFNANDUTCheck();

    /* A torn last page is ignored at mount; the first write compacts, so it never lies   */
    /* below a later record (no LOST at the next mount)                                     */
    _SSFNANDUTFresh();
    SSF_ASSERT(_SSFNANDUTProgram(2, 0, 10, 1));
    SSFNANDSimCutAt(&_ssfNANDUTSim, 0, SSF_NAND_SIM_CUT_TORN);
    SSF_ASSERT(_SSFNANDUTProgram(2, 100, 50, 2) == false);
    SSFNANDSimPowerOn(&_ssfNANDUTSim);
    SSF_ASSERT(_SSFNANDUTMount());
    SSF_ASSERT(_SSFNANDUTProgram(2, 300, 10, 3));
    SSF_ASSERT(_SSFNANDUTProgram(2, 400, 10, 4));
    _SSFNANDUTCheck();

    /* A virtual erase of a suspect empty sector commits a fresh block, after the image of */
    /* an erased sector as it is the first commit of the mount (C3-01). The next erase     */
    /* leaves a commit alone; once done, the next erase costs nothing                      */
    _SSFNANDUTFresh();
    SSF_ASSERT(_SSFNANDUTProgram(3, 0, 1, 1));
    SSF_ASSERT(_SSFNANDUTErase(3));
    SSF_ASSERT(_SSFNANDUTMount());
    SSFNANDSimGetCounters(&_ssfNANDUTSim, &c0);
    SSF_ASSERT(_SSFNANDUTErase(3));
    SSFNANDSimGetCounters(&_ssfNANDUTSim, &c1);
    SSF_ASSERT(c1.programs == (c0.programs + SSF_NAND_UT_P0_IMAGE + 1u));
    SSF_ASSERT(_SSFNANDUTErase(3));
    SSFNANDSimGetCounters(&_ssfNANDUTSim, &c0);
    SSF_ASSERT(c0.programs == (c1.programs + 1u));
    SSFNANDSimGetCounters(&_ssfNANDUTSim, &c1);
    SSF_ASSERT(_SSFNANDUTErase(3));
    SSFNANDSimGetCounters(&_ssfNANDUTSim, &c0);
    SSF_ASSERT((c0.programs == c1.programs) && (c0.erases == c1.erases));
    _SSFNANDUTCheck();
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests a cut log page that a mount does not see (A8-12): it reads clean erased at the     */
/* mounts of sessions sessions, in which other sectors take writes, and good after. The cut      */
/* program then stays undone, as those mounts showed it, also once its sector is written and     */
/* the device has aged. A cut page the first mount did see stays (isSeen). With isChurn each     */
/* session uses every block, so that no commit of the session before is left: the floors reach   */
/* the last mount only as later commits carry them.                                              */
/* --------------------------------------------------------------------------------------------- */
static void _SSFNANDUTHiddenRun(uint8_t sessions, bool isSeen, bool isChurn)
{
    uint16_t block;
    uint16_t page;
    uint16_t i;
    uint8_t n;

    _SSFNANDUTFresh();
    SSF_ASSERT(_SSFNANDUTProgram(2, 0, 10, 1));
    SSF_ASSERT(_SSFNANDUTProgram(4, 0, 10, 1));
    block = _ssfNANDUTNand.sector[2].block;
    page = _ssfNANDUTNand.sector[2].nextPage;
    SSFNANDSimCutAt(&_ssfNANDUTSim, 0, SSF_NAND_SIM_CUT_MARGINAL);
    SSF_ASSERT(_SSFNANDUTProgram(2, 100, 50, 2) == false);
    SSFNANDSimPowerOn(&_ssfNANDUTSim);
    if (isSeen)
    {
        _SSFNANDUTFill(2);
        memcpy(&_ssfNANDUTModel[(2u * SSF_NAND_UT_P0_SIZE) + 100u], _ssfNANDUTData, 50);
    }
    else
    {
        SSFNANDSimReadFaultAt(&_ssfNANDUTSim, block, page, SSF_NAND_SIM_READ_FAULT_ERASED,
                              UINT32_MAX);
    }

    /* Each session: sector 2 reads as the mount found it and is not written; another one is */
    for (n = 0; n < sessions; n++)
    {
        SSF_ASSERT(_SSFNANDUTMount());
        SSF_ASSERT(_SSFNANDUTSectorIs(2, _ssfNANDUTModel));
        SSF_ASSERT(_SSFNANDUTProgram(4, 100u + (n * 20u), 10, (uint8_t)(3u + n)));
        SSF_ASSERT(_ssfNANDUTNand.sector[4].floor == _ssfNANDUTNand.floors[0]);
        for (i = 0; isChurn && (i < (2u * SSF_NAND_UT_BLOCKS)); i++)
        {
            SSF_ASSERT(_SSFNANDUTErase(0));
            SSF_ASSERT(_SSFNANDUTProgram(0, 0, 10, (uint8_t)i));
            SSF_ASSERT(_SSFNANDUTErase(4 + (i % 2u)));
            while (SSFNANDTask(&_ssfNANDUTNand)) { _SSFNANDUTCacheCheck(); }
        }
        /* A page the mount saw is the newest: its sector is rewritten (F2-11) */
        SSF_ASSERT(isSeen || ((_ssfNANDUTNand.sector[2].block == block) &&
                              (_ssfNANDUTNand.sector[2].nextPage == page)));
        SSF_ASSERT((isSeen == false) || (_ssfNANDUTNand.sector[2].block != block));
    }

    /* The page reads from now on: used, and not part of the sector */
    SSFNANDSimReadFaultAt(&_ssfNANDUTSim, block, page, SSF_NAND_SIM_READ_FAULT_ERASED, 0);
    _SSFNANDUTCheck();
    SSF_ASSERT(isSeen || ((_ssfNANDUTNand.sector[2].block == block) &&
                          (_ssfNANDUTNand.sector[2].nextPage == (page + 1u))));

    /* The first write of the session moves the sector off the page, for good */
    SSF_ASSERT(_SSFNANDUTProgram(4, 300, 10, 9));
    SSF_ASSERT(_ssfNANDUTNand.sector[2].block != block);
    SSF_ASSERT(_SSFNANDUTProgram(2, 300, 10, 10));
    _SSFNANDUTCheck();
    SSFNANDSimAge(&_ssfNANDUTSim);
    _SSFNANDUTCheck();
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests that the newest page a mount saw stays (A8-12): sector 2 ends in a torn page and   */
/* sector 3 holds the newest page that reads, at the session's floor. The first write rewrites   */
/* sector 2 first, with a commit that carries that floor; a cut at any NAND op of that write     */
/* leaves sector 3 as it was at the mount after it.                                              */
/* --------------------------------------------------------------------------------------------- */
static void _SSFNANDUTSeenKept(void)
{
    uint32_t cutAt;
    uint32_t moved = 0;
    uint16_t block;
    bool isDone = false;

    for (cutAt = 0; isDone == false; cutAt++)
    {
        _SSFNANDUTFresh();
        SSF_ASSERT(_SSFNANDUTProgram(2, 0, 10, 1));
        SSF_ASSERT(_SSFNANDUTProgram(3, 0, 10, 2));
        SSFNANDSimCutAt(&_ssfNANDUTSim, 0, SSF_NAND_SIM_CUT_TORN);
        SSF_ASSERT(_SSFNANDUTProgram(2, 100, 50, 3) == false);
        SSFNANDSimPowerOn(&_ssfNANDUTSim);
        SSF_ASSERT(_SSFNANDUTMount());
        block = _ssfNANDUTNand.sector[2].block;

        SSFNANDSimCutAt(&_ssfNANDUTSim, cutAt, SSF_NAND_SIM_CUT_CLEAN);
        isDone = _SSFNANDUTProgram(4, 0, 10, 4);
        if (isDone) SSFNANDSimDisarm(&_ssfNANDUTSim);
        else SSFNANDSimPowerOn(&_ssfNANDUTSim);
        SSF_ASSERT(_SSFNANDUTMount());

        /* Was sector 2 rewritten, and sector 3 not yet? Its page is at a floor on NAND */
        if ((_ssfNANDUTNand.sector[2].block != block) &&
            (_ssfNANDUTNand.sector[3].nextPage > 1u)) moved++;
        _SSFNANDUTCheck();
    }
    SSF_ASSERT(moved > 0);
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests that a page no mount saw is not taken for the newest page (A8-12). Sector 2 is     */
/* erased last, so its empty commit is the newest page the first mount sees; the cut page, in    */
/* sector 3, reads erased. That session's one program rewrites sector 2's commit, with the       */
/* sequence number the cut page has. At the next mount the cut page reads: sector 2 still holds  */
/* the newest page and is rewritten, with sector 3, before the next program.                     */
/* --------------------------------------------------------------------------------------------- */
static void _SSFNANDUTHiddenTie(void)
{
    uint16_t block;
    uint16_t page;
    uint16_t newest;

    _SSFNANDUTFresh();
    SSF_ASSERT(_SSFNANDUTProgram(3, 0, 10, 1));
    SSF_ASSERT(_SSFNANDUTProgram(2, 0, 10, 1));
    SSF_ASSERT(_SSFNANDUTErase(2));
    block = _ssfNANDUTNand.sector[3].block;
    page = _ssfNANDUTNand.sector[3].nextPage;
    SSFNANDSimCutAt(&_ssfNANDUTSim, 0, SSF_NAND_SIM_CUT_MARGINAL);
    SSF_ASSERT(_SSFNANDUTProgram(3, 100, 50, 2) == false);
    SSFNANDSimPowerOn(&_ssfNANDUTSim);
    SSFNANDSimReadFaultAt(&_ssfNANDUTSim, block, page, SSF_NAND_SIM_READ_FAULT_ERASED,
                          UINT32_MAX);
    SSF_ASSERT(_SSFNANDUTMount());

    /* One program, after its block's erase: the newest sector's commit is written again; */
    /* the next op is cut. The layer is told it has committed: the first commit of a mount */
    /* follows an image (C3-01), whose pages take the lower numbers, so that this tie no   */
    /* longer comes about; the check in Mount is kept                                      */
    newest = _ssfNANDUTNand.sector[2].block;
    _ssfNANDUTNand.isCommitted = true;
    SSFNANDSimCutAt(&_ssfNANDUTSim, 2, SSF_NAND_SIM_CUT_CLEAN);
    SSF_ASSERT(_SSFNANDUTProgram(4, 0, 10, 3) == false);
    SSFNANDSimPowerOn(&_ssfNANDUTSim);
    SSFNANDSimReadFaultAt(&_ssfNANDUTSim, block, page, SSF_NAND_SIM_READ_FAULT_ERASED, 0);
    SSF_ASSERT(_SSFNANDUTMount());
    SSF_ASSERT((_ssfNANDUTNand.sector[2].block != newest) &&
               (_ssfNANDUTNand.sector[2].nextPage == 1u));
    newest = _ssfNANDUTNand.sector[2].block;
    SSF_ASSERT(_ssfNANDUTNand.sector[3].block == block);

    /* Both sectors move at the first program */
    SSF_ASSERT(_SSFNANDUTProgram(4, 0, 10, 3));
    SSF_ASSERT((_ssfNANDUTNand.sector[2].block != newest) &&
               (_ssfNANDUTNand.sector[3].block != block));
    _SSFNANDUTCheck();
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests a cut log page that a mount does not see, when the first write of that session is  */
/* cut too, at each of its NAND ops in turn and with each look of the cut page (C3-03). No       */
/* commit then carries where that mount began, and the pages the cut write left are above the    */
/* hidden page. sessions such sessions follow each other, each of which may land a commit: with */
/* the one after them no more than a commit carries floors. With isSeenBetween a mount that      */
/* writes nothing reads the page after them. Then the page reads erased once more, in a session  */
/* whose writes are acknowledged, and reads for good after it: the cut program stays undone, as  */
/* that session showed it.                                                                       */
/* --------------------------------------------------------------------------------------------- */
static void _SSFNANDUTHiddenCutFirst(uint8_t sessions, bool isSeenBetween)
{
    static const SSFNANDSimCut_t kinds[3] =
    { SSF_NAND_SIM_CUT_CLEAN, SSF_NAND_SIM_CUT_TORN, SSF_NAND_SIM_CUT_MARGINAL };
    uint32_t cutAt;
    uint32_t below = 0;
    uint32_t taken = 0;
    uint16_t block;
    uint16_t page;
    uint8_t k;
    uint8_t n;
    bool isDone;

    for (k = 0; k < 3u; k++)
    {
        isDone = false;
        for (cutAt = 0; isDone == false; cutAt++)
        {
            _SSFNANDUTFresh();
            SSF_ASSERT(_SSFNANDUTProgram(2, 0, 10, 1));
            SSF_ASSERT(_SSFNANDUTProgram(4, 0, 10, 1));
            block = _ssfNANDUTNand.sector[2].block;
            page = _ssfNANDUTNand.sector[2].nextPage;
            SSFNANDSimCutAt(&_ssfNANDUTSim, 0, SSF_NAND_SIM_CUT_MARGINAL);
            SSF_ASSERT(_SSFNANDUTProgram(2, 100, 50, 2) == false);
            SSFNANDSimPowerOn(&_ssfNANDUTSim);
            SSFNANDSimReadFaultAt(&_ssfNANDUTSim, block, page, SSF_NAND_SIM_READ_FAULT_ERASED,
                                  UINT32_MAX);

            /* Sessions that do not see the page; the first write of each is cut */
            for (n = 0; (n < sessions) && (isDone == false); n++)
            {
                SSF_ASSERT(_SSFNANDUTMount());
                SSF_ASSERT(_SSFNANDUTSectorIs(2, _ssfNANDUTModel));
                SSFNANDSimCutAt(&_ssfNANDUTSim, cutAt, kinds[k]);
                isDone = _SSFNANDUTProgram(3, 0, 10, 3);
                if (isDone)
                {
                    /* Not cut: nothing is armed from here, but the page's look */
                    SSFNANDSimDisarm(&_ssfNANDUTSim);
                    SSFNANDSimReadFaultAt(&_ssfNANDUTSim, block, page,
                                          SSF_NAND_SIM_READ_FAULT_ERASED, UINT32_MAX);
                }
                else SSFNANDSimPowerOn(&_ssfNANDUTSim);
            }

            /* A mount that reads the page, and writes nothing: it takes the page, unless a */
            /* commit of the cut write landed, which says that its session did not see it   */
            if (isSeenBetween && (isDone == false))
            {
                SSFNANDSimReadFaultAt(&_ssfNANDUTSim, block, page,
                                      SSF_NAND_SIM_READ_FAULT_ERASED, 0);
                SSF_ASSERT(_SSFNANDUTMount());
                SSF_ASSERT(_ssfNANDUTNand.sector[2].nextPage == (page + 1u));
                if (_ssfNANDUTNand.logLen[2][page] != 0) taken++;
                SSFNANDSimReadFaultAt(&_ssfNANDUTSim, block, page,
                                      SSF_NAND_SIM_READ_FAULT_ERASED, UINT32_MAX);
            }

            /* The session whose writes are acknowledged: it placed no page of a cut write, */
            /* so what it saw is below where it began whenever one left a page               */
            SSF_ASSERT(_SSFNANDUTMount());
            SSF_ASSERT(_ssfNANDUTNand.seen[0] <= _ssfNANDUTNand.floors[0]);
            if (_ssfNANDUTNand.seen[0] < _ssfNANDUTNand.floors[0]) below++;
            SSF_ASSERT(_SSFNANDUTSectorIs(2, _ssfNANDUTModel));

            /* A cut in the last page of sector 3's program may leave it done */
            if ((isDone == false) && (_SSFNANDUTSectorIs(3, _ssfNANDUTModel) == false))
            {
                _SSFNANDUTFill(3);
                memcpy(&_ssfNANDUTModel[3u * SSF_NAND_UT_P0_SIZE], _ssfNANDUTData, 10);
            }
            SSF_ASSERT(_SSFNANDUTSectorIs(3, _ssfNANDUTModel));
            SSF_ASSERT(_SSFNANDUTProgram(4, 100, 10, 4));
            SSF_ASSERT(_SSFNANDUTProgram(5, 0, 10, 5));
            SSF_ASSERT((_ssfNANDUTNand.sector[2].block == block) &&
                       (_ssfNANDUTNand.sector[2].nextPage == page));

            /* The page reads from now on: used, and not part of the sector */
            SSFNANDSimReadFaultAt(&_ssfNANDUTSim, block, page, SSF_NAND_SIM_READ_FAULT_ERASED,
                                  0);
            _SSFNANDUTCheck();
            SSF_ASSERT((_ssfNANDUTNand.sector[2].block == block) &&
                       (_ssfNANDUTNand.sector[2].nextPage == (page + 1u)) &&
                       (_ssfNANDUTNand.logLen[2][page] == 0));
            SSF_ASSERT(_SSFNANDUTProgram(2, 100, 50, 6));
            _SSFNANDUTCheck();
        }
    }
    SSF_ASSERT(below > 0);
    SSF_ASSERT((taken > 0) == isSeenBetween);
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests that a mount places the log pages below a sector's last page (C3-03). Sector 1     */
/* ends in a cut page that one session did not see, sector 2 in a torn page above the newest     */
/* record of the device, which was acknowledged. The first write of the next session rewrites    */
/* sector 1, with a commit that carries what its mount placed, and is cut at each NAND op in     */
/* turn; then the torn page reads erased. Where sector 2 was not yet rewritten its last page is  */
/* that record: the mount before saw it, and it stays.                                           */
/* --------------------------------------------------------------------------------------------- */
static void _SSFNANDUTPlacedBelow(void)
{
    uint32_t cutAt;
    uint32_t stays = 0;
    uint16_t block[2];
    uint16_t page[2];
    uint16_t moved;
    bool isDone = false;

    for (cutAt = 0; isDone == false; cutAt++)
    {
        _SSFNANDUTFresh();
        SSF_ASSERT(_SSFNANDUTProgram(1, 0, 10, 1));
        SSF_ASSERT(_SSFNANDUTProgram(2, 0, 10, 1));
        block[0] = _ssfNANDUTNand.sector[1].block;
        page[0] = _ssfNANDUTNand.sector[1].nextPage;
        SSFNANDSimCutAt(&_ssfNANDUTSim, 0, SSF_NAND_SIM_CUT_MARGINAL);
        SSF_ASSERT(_SSFNANDUTProgram(1, 100, 50, 2) == false);
        SSFNANDSimPowerOn(&_ssfNANDUTSim);

        /* The session that does not see sector 1's cut page writes sector 2; a cut tears the */
        /* page after its last record                                                         */
        SSFNANDSimReadFaultAt(&_ssfNANDUTSim, block[0], page[0], SSF_NAND_SIM_READ_FAULT_ERASED,
                              UINT32_MAX);
        SSF_ASSERT(_SSFNANDUTMount());
        SSF_ASSERT(_SSFNANDUTProgram(2, 100, 10, 3));
        SSF_ASSERT(_SSFNANDUTProgram(2, 200, 10, 4));
        block[1] = _ssfNANDUTNand.sector[2].block;
        page[1] = _ssfNANDUTNand.sector[2].nextPage;
        SSFNANDSimCutAt(&_ssfNANDUTSim, 0, SSF_NAND_SIM_CUT_TORN);
        SSF_ASSERT(_SSFNANDUTProgram(2, 300, 50, 5) == false);
        SSFNANDSimPowerOn(&_ssfNANDUTSim);

        /* Both sectors end in a cut program's page: the highest page placed is below one, */
        /* and the torn page has no header, so the mount begins there                      */
        SSFNANDSimReadFaultAt(&_ssfNANDUTSim, block[0], page[0], SSF_NAND_SIM_READ_FAULT_ERASED,
                              0);
        SSF_ASSERT(_SSFNANDUTMount());
        SSF_ASSERT((_ssfNANDUTNand.sector[1].nextPage == (page[0] + 1u)) &&
                   (_ssfNANDUTNand.logLen[1][page[0]] == 0));
        SSF_ASSERT((_ssfNANDUTNand.sector[2].nextPage == (page[1] + 1u)) &&
                   (_ssfNANDUTNand.logLen[2][page[1]] == 0) &&
                   (_ssfNANDUTNand.logLen[2][page[1] - 1u] != 0));
        SSF_ASSERT(_ssfNANDUTNand.seen[0] == _ssfNANDUTNand.floors[0]);
        moved = _ssfNANDUTNand.sector[1].block;
        SSFNANDSimCutAt(&_ssfNANDUTSim, cutAt, SSF_NAND_SIM_CUT_CLEAN);
        isDone = _SSFNANDUTProgram(4, 0, 10, 6);
        if (isDone) SSFNANDSimDisarm(&_ssfNANDUTSim);
        else SSFNANDSimPowerOn(&_ssfNANDUTSim);

        /* The torn page reads erased from now on */
        SSFNANDSimReadFaultAt(&_ssfNANDUTSim, block[1], page[1], SSF_NAND_SIM_READ_FAULT_ERASED,
                              UINT32_MAX);
        SSF_ASSERT(_SSFNANDUTMount());
        if ((_ssfNANDUTNand.sector[1].block != moved) &&
            (_ssfNANDUTNand.sector[2].block == block[1]))
        {
            SSF_ASSERT((_ssfNANDUTNand.sector[2].nextPage == page[1]) &&
                       (_ssfNANDUTNand.logLen[2][page[1] - 1u] != 0));
            stays++;
        }
        _SSFNANDUTCheck();
        SSF_ASSERT(_SSFNANDUTProgram(2, 300, 50, 7));
        _SSFNANDUTCheck();
    }
    SSF_ASSERT(stays > 0);
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests the erase that a cut leaves in a page no mount sees (C3-01). Sector 2 holds data   */
/* and its erase is cut at each of its NAND ops in turn; the cut page lands, and reads clean     */
/* erased at the mounts of sessions sessions, in which sector 4 takes a write, and good after.   */
/* The erase then stays undone, as those mounts showed it, also after the next write and once    */
/* the device has aged. With isFirst the erase is the first write after a mount, so that no page */
/* of its session but the cut one is left: its block then starts with the image of an erased     */
/* sector, which the mounts see. The cut page's block is the most worn: no write takes it for    */
/* its wear.                                                                                     */
/* --------------------------------------------------------------------------------------------- */
static void _SSFNANDUTHiddenCommitRun(uint8_t sessions, bool isFirst)
{
    SSFNANDSimCounters_t before;
    SSFNANDSimCounters_t after;
    uint32_t cutAt;
    uint32_t commits = 0;
    uint16_t block;
    uint16_t page;
    uint8_t n;
    bool isDone = false;

    for (cutAt = 0; isDone == false; cutAt++)
    {
        _SSFNANDUTFresh();
        SSF_ASSERT(_SSFNANDUTProgram(4, 0, 10, 1));
        SSF_ASSERT(_SSFNANDUTProgram(2, 0, 10, 1));
        if (isFirst) SSF_ASSERT(_SSFNANDUTMount());
        SSFNANDSimGetCounters(&_ssfNANDUTSim, &before);
        SSFNANDSimCutAt(&_ssfNANDUTSim, cutAt, SSF_NAND_SIM_CUT_MARGINAL);
        isDone = _SSFNANDUTErase(2);
        SSFNANDSimGetCounters(&_ssfNANDUTSim, &after);
        if (isDone)
        {
            /* The first commit of a session follows an image, any other is alone in its block */
            SSFNANDSimDisarm(&_ssfNANDUTSim);
            SSF_ASSERT(_ssfNANDUTNand.sector[2].commitPage ==
                       (isFirst ? SSF_NAND_UT_P0_IMAGE : 0u));
            SSF_ASSERT(_SSFNANDUTProgram(2, 0, 10, 2));
            SSF_ASSERT(_SSFNANDUTErase(2));
            SSF_ASSERT(_ssfNANDUTNand.sector[2].commitPage == 0u);
            _SSFNANDUTCheck();
            continue;
        }
        SSFNANDSimPowerOn(&_ssfNANDUTSim);

        /* Did the cut meet a program? Its page is the one the layer read last */
        if (after.programs == before.programs) continue;
        block = _ssfNANDUTNand.readBlock;
        page = _ssfNANDUTNand.readPage;
        SSF_ASSERT(page == (after.programs - before.programs - 1u));
        if (page == (isFirst ? SSF_NAND_UT_P0_IMAGE : 0u)) commits++;
        SSFNANDSimReadFaultAt(&_ssfNANDUTSim, block, page, SSF_NAND_SIM_READ_FAULT_ERASED,
                              UINT32_MAX);

        /* Each session: sector 2 reads as before the erase and is not written; sector 4 is */
        for (n = 0; n < sessions; n++)
        {
            SSF_ASSERT(_SSFNANDUTMount());
            SSF_ASSERT(_SSFNANDUTSectorIs(2, _ssfNANDUTModel));
            _ssfNANDUTNand.eraseCount[block] += 100u;
            SSF_ASSERT(_SSFNANDUTProgram(4, 100u + (n * 20u), 10, (uint8_t)(3u + n)));
        }

        /* The page reads from now on: a commit no mount saw is not its sector's, and its */
        /* block is erased before the first program                                        */
        SSFNANDSimReadFaultAt(&_ssfNANDUTSim, block, page, SSF_NAND_SIM_READ_FAULT_ERASED, 0);
        _SSFNANDUTCheck();
        if (page == 0u)
        {
            SSF_ASSERT(_ssfNANDUTNand.blockState[block] ==
                       (isFirst ? SSF_NAND_UT_STATE_GARBAGE : SSF_NAND_UT_STATE_CUT));
        }
        SSF_ASSERT(_SSFNANDUTProgram(4, 300, 10, 9));
        SSF_ASSERT(_ssfNANDUTNand.blockState[block] != SSF_NAND_UT_STATE_CUT);
        SSF_ASSERT(_SSFNANDUTProgram(2, 300, 10, 10));
        _SSFNANDUTCheck();
        SSFNANDSimAge(&_ssfNANDUTSim);
        _SSFNANDUTCheck();
    }
    SSF_ASSERT(commits == 1u);
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests the erase commit no mount saw whose block does not erase (C3-01): the block is     */
/* retired with the commit in it, and its sector is rewritten above it before the first program. */
/* The commit is then not the sector's, also once no commit carries the floor of the mount that  */
/* did not see it. A failed erase leaves the page or not, by the simulator's seed.               */
/* --------------------------------------------------------------------------------------------- */
static void _SSFNANDUTHiddenCommitStays(void)
{
    uint8_t now[SSF_NAND_UT_PAGE + SSF_NAND_UT_SPARE];
    uint8_t seed[SSF_PRNG_ENTROPY_SIZE];
    uint16_t block;
    uint16_t old;
    uint8_t n;
    uint8_t stays = 0;

    memset(seed, 0, sizeof(seed));
    for (seed[0] = 0; seed[0] < 8u; seed[0]++)
    {
        _SSFNANDUTFresh();
        SSFNANDSimSetSeed(&_ssfNANDUTSim, seed, sizeof(seed));
        SSF_ASSERT(_SSFNANDUTProgram(4, 0, 10, 1));
        SSF_ASSERT(_SSFNANDUTProgram(2, 0, 10, 1));

        /* The erase's ops: its block's erase, then its commit */
        SSFNANDSimCutAt(&_ssfNANDUTSim, 1, SSF_NAND_SIM_CUT_MARGINAL);
        SSF_ASSERT(_SSFNANDUTErase(2) == false);
        SSFNANDSimPowerOn(&_ssfNANDUTSim);
        block = _ssfNANDUTNand.readBlock;
        SSF_ASSERT(_ssfNANDUTNand.readPage == 0u);
        SSFNANDSimReadFaultAt(&_ssfNANDUTSim, block, 0, SSF_NAND_SIM_READ_FAULT_ERASED,
                              UINT32_MAX);
        SSF_ASSERT(_SSFNANDUTMount());
        _ssfNANDUTNand.eraseCount[block] += 100u;
        SSF_ASSERT(_SSFNANDUTProgram(4, 100, 10, 3));
        SSFNANDSimReadFaultAt(&_ssfNANDUTSim, block, 0, SSF_NAND_SIM_READ_FAULT_ERASED, 0);
        SSF_ASSERT(_SSFNANDUTMount());
        SSF_ASSERT(_ssfNANDUTNand.blockState[block] == SSF_NAND_UT_STATE_CUT);
        SSF_ASSERT(_ssfNANDUTNand.sector[2].flags == SSF_NAND_UT_SECTOR_SUSPECT);
        old = _ssfNANDUTNand.sector[2].block;

        /* The first op of the next program is the block's erase: it fails */
        SSFNANDSimFailAt(&_ssfNANDUTSim, 0, SSF_NAND_SIM_FAIL_STATUS);
        SSF_ASSERT(_SSFNANDUTProgram(4, 300, 10, 9));
        SSF_ASSERT(_ssfNANDUTNand.blockState[block] == SSF_NAND_UT_STATE_FAILED);
        SSF_ASSERT(_ssfNANDUTNand.sector[2].block != old);
        _SSFNANDUTCheck();
        if ((_SSFNANDUTPageGet(block, 0, now) == false) || (now[SSF_NAND_UT_HDR_KIND] != 'H') ||
            (now[SSF_NAND_UT_HDR_SECTOR] != 2u)) continue;
        stays++;

        /* Mounts that write, until none of their commits carries the floor */
        for (n = 0; n <= SSF_NAND_UT_FLOORS; n++)
        {
            SSF_ASSERT(_SSFNANDUTErase(5));
            SSF_ASSERT(_SSFNANDUTProgram(5, 0, 10, n));
            _SSFNANDUTCheck();
            SSF_ASSERT(_ssfNANDUTNand.blockState[block] == SSF_NAND_UT_STATE_FAILED);
        }
    }
    SSF_ASSERT(stays > 0);

    /* The commit is of a sector with no block, cut in its first program: none is given to it */
    _SSFNANDUTFresh();
    SSF_ASSERT(_SSFNANDUTProgram(4, 0, 10, 1));
    SSFNANDSimCutAt(&_ssfNANDUTSim, 1, SSF_NAND_SIM_CUT_MARGINAL);
    SSF_ASSERT(_SSFNANDUTProgram(3, 0, 10, 2) == false);
    SSFNANDSimPowerOn(&_ssfNANDUTSim);
    block = _ssfNANDUTNand.readBlock;
    SSF_ASSERT(_ssfNANDUTNand.readPage == 0u);
    SSFNANDSimReadFaultAt(&_ssfNANDUTSim, block, 0, SSF_NAND_SIM_READ_FAULT_ERASED, UINT32_MAX);
    SSF_ASSERT(_SSFNANDUTMount());
    _ssfNANDUTNand.eraseCount[block] += 100u;
    SSF_ASSERT(_SSFNANDUTProgram(4, 100, 10, 3));
    SSFNANDSimReadFaultAt(&_ssfNANDUTSim, block, 0, SSF_NAND_SIM_READ_FAULT_ERASED, 0);
    SSF_ASSERT(_SSFNANDUTMount());
    SSF_ASSERT(_ssfNANDUTNand.blockState[block] == SSF_NAND_UT_STATE_CUT);
    SSF_ASSERT(_ssfNANDUTNand.sector[3].block == SSF_NAND_UT_NONE);
    SSFNANDSimFailAt(&_ssfNANDUTSim, 0, SSF_NAND_SIM_FAIL_STATUS);
    SSF_ASSERT(_SSFNANDUTProgram(4, 300, 10, 9));
    SSF_ASSERT(_ssfNANDUTNand.blockState[block] == SSF_NAND_UT_STATE_FAILED);
    SSF_ASSERT(_ssfNANDUTNand.sector[3].block == SSF_NAND_UT_NONE);
    _SSFNANDUTCheck();
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests two erase commits of one sector that no mount saw (C3-01): the second erase is cut */
/* in a session that did not see the first, so both have the same generation. When both read,    */
/* the sector goes back to the block before them, with the one before that as its older block;   */
/* both blocks are erased before the first program. Mount fails if any of its reads fails at the */
/* port. The simulator faults the reads of one page only: the first commit is taken off the      */
/* device, its block erased, and put back when it is to read.                                    */
/* --------------------------------------------------------------------------------------------- */
static void _SSFNANDUTHiddenCommitTwice(void)
{
    uint8_t first[SSF_NAND_UT_PAGE + SSF_NAND_UT_SPARE];
    SSFNANDSimCounters_t c0;
    SSFNANDSimCounters_t c1;
    uint32_t at;
    uint16_t cut[2];
    uint16_t older;
    uint16_t block;
    uint8_t n;

    /* Sector 2's block is below its older one: Mount meets it first. It takes the block that */
    /* sector 5 leaves, made the least worn                                                    */
    _SSFNANDUTFresh();
    SSF_ASSERT(_SSFNANDUTProgram(4, 0, 10, 1));
    SSF_ASSERT(_SSFNANDUTProgram(5, 0, 10, 1));
    block = _ssfNANDUTNand.sector[5].block;
    SSF_ASSERT(_SSFNANDUTProgram(2, 0, 10, 1));
    older = _ssfNANDUTNand.sector[2].block;
    SSF_ASSERT(_SSFNANDUTErase(5));
    _ssfNANDUTNand.eraseCount[block] = 0;
    SSF_ASSERT(_SSFNANDUTErase(2));
    SSF_ASSERT(_SSFNANDUTProgram(2, 0, 10, 2));
    SSF_ASSERT((_ssfNANDUTNand.sector[2].block == block) && (block < older));

    /* Sector 4 holds the newest page the mounts see: no write moves sector 2 */
    SSF_ASSERT(_SSFNANDUTProgram(4, 50, 10, 2));
    for (n = 0; n < 2u; n++)
    {
        /* The erase's ops: its block's erase, then its commit */
        SSFNANDSimCutAt(&_ssfNANDUTSim, 1, SSF_NAND_SIM_CUT_MARGINAL);
        SSF_ASSERT(_SSFNANDUTErase(2) == false);
        SSFNANDSimPowerOn(&_ssfNANDUTSim);
        cut[n] = _ssfNANDUTNand.readBlock;
        SSF_ASSERT(_ssfNANDUTNand.readPage == 0u);
        if (n == 0u)
        {
            SSF_ASSERT(_SSFNANDUTPageGet(cut[0], 0, first));
            SSF_ASSERT(SSFNANDSimBlockErase(&_ssfNANDUTSim, cut[0]));
        }
        else
        {
            SSFNANDSimReadFaultAt(&_ssfNANDUTSim, cut[1], 0, SSF_NAND_SIM_READ_FAULT_ERASED,
                                  UINT32_MAX);
        }
        SSF_ASSERT(_SSFNANDUTMount());
        SSF_ASSERT(_SSFNANDUTSectorIs(2, _ssfNANDUTModel));

        /* No write takes the three blocks for their wear */
        _ssfNANDUTNand.eraseCount[older] += 100u;
        _ssfNANDUTNand.eraseCount[cut[0]] += 100u;
        _ssfNANDUTNand.eraseCount[cut[n]] += 100u;
        SSF_ASSERT(_SSFNANDUTProgram(4, 100u + (n * 20u), 10, (uint8_t)(3u + n)));
        SSF_ASSERT(_ssfNANDUTNand.sector[2].block == block);
    }
    SSF_ASSERT(cut[0] != cut[1]);
    SSF_ASSERT(_ssfNANDUTNand.blockState[cut[0]] == SSF_NAND_UT_STATE_FREE);
    SSF_ASSERT(SSFNANDSimBlockErase(&_ssfNANDUTSim, cut[0]));
    SSF_ASSERT(SSFNANDSimPageProgram(&_ssfNANDUTSim, cut[0], 0, first, NULL));
    SSFNANDSimReadFaultAt(&_ssfNANDUTSim, cut[1], 0, SSF_NAND_SIM_READ_FAULT_ERASED, 0);
    SSFNANDSimGetCounters(&_ssfNANDUTSim, &c0);
    SSF_ASSERT(_SSFNANDUTMount());
    SSFNANDSimGetCounters(&_ssfNANDUTSim, &c1);
    SSF_ASSERT(_ssfNANDUTNand.sector[2].block == block);
    SSF_ASSERT(_ssfNANDUTNand.sector[2].olderBlock == older);
    SSF_ASSERT(_ssfNANDUTNand.blockState[older] == SSF_NAND_UT_STATE_STALE);
    SSF_ASSERT(_ssfNANDUTNand.blockState[cut[0]] == SSF_NAND_UT_STATE_CUT);
    SSF_ASSERT(_ssfNANDUTNand.blockState[cut[1]] == SSF_NAND_UT_STATE_CUT);

    /* Each read of that mount, failed at the port */
    for (at = 0; at < (c1.reads - c0.reads); at++)
    {
        SSFNANDSimReadFailAt(&_ssfNANDUTSim, at, 1);
        SSF_ASSERT(_SSFNANDUTMount() == false);
        SSFNANDSimReadFailAt(&_ssfNANDUTSim, 0, 0);
    }
    SSF_ASSERT(at > SSF_NAND_UT_BLOCKS);
    SSF_ASSERT(_SSFNANDUTMount());
    _SSFNANDUTCheck();
    SSF_ASSERT(_SSFNANDUTProgram(4, 300, 10, 9));
    SSF_ASSERT(_ssfNANDUTNand.blockState[cut[0]] != SSF_NAND_UT_STATE_CUT);
    SSF_ASSERT(_ssfNANDUTNand.blockState[cut[1]] != SSF_NAND_UT_STATE_CUT);
    SSF_ASSERT(_SSFNANDUTProgram(2, 300, 10, 10));
    _SSFNANDUTCheck();
    SSFNANDSimAge(&_ssfNANDUTSim);
    _SSFNANDUTCheck();
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests the first commit after a mount (C3-01): on a device never written the first        */
/* program's block starts with the image of an erased sector, with the record after its commit;  */
/* the next sector's commit is alone. A program that had been made there before is still found.  */
/* --------------------------------------------------------------------------------------------- */
static void _SSFNANDUTFirstCommit(void)
{
    SSFNANDGeometry_t geo;
    SSFNANDSimCounters_t c0;
    SSFNANDSimCounters_t c1;
    uint32_t off;
    uint32_t size;
    uint32_t base;

    _SSFNANDUTGeo(&geo, NULL);
    if (_ssfNANDUTNand.magic != 0) SSFNANDUnmount(&_ssfNANDUTNand);
    _SSFNANDUTSimInit();
    SSF_ASSERT(SSFNANDFormat(&_ssfNANDUTNand, &_ssfNANDUTSim, &geo, _ssfNANDUTParts, 2));
    SSF_ASSERT(_SSFNANDUTMount());
    SSFNANDSimGetCounters(&_ssfNANDUTSim, &c0);
    SSF_ASSERT(_SSFNANDUTProgram(0, 10, 20, 1));
    SSFNANDSimGetCounters(&_ssfNANDUTSim, &c1);
    SSF_ASSERT(c1.programs == (c0.programs + SSF_NAND_UT_P0_IMAGE + 2u));
    SSF_ASSERT(_ssfNANDUTNand.sector[0].commitPage == SSF_NAND_UT_P0_IMAGE);
    SSF_ASSERT(_ssfNANDUTNand.sector[0].nextPage == (SSF_NAND_UT_P0_IMAGE + 2u));
    SSF_ASSERT(_SSFNANDUTProgram(5, 0, 1, 2));
    SSF_ASSERT(_ssfNANDUTNand.sector[5].commitPage == 0u);
    SSF_ASSERT_TEST(SSFNANDProgram(_SSFNANDUTPart(0, &off, &size, &base), 29, _ssfNANDUTData, 1));
    _SSFNANDUTCheck();
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests that an erase forgets the page held in the read buffer: a compaction cut before    */
/* its commit leaves a block that is kept until its sector is rewritten, by the first write      */
/* (C3-20), and is garbage then. At the next mount it is the last block Mount reads; the task    */
/* then erases it.                                                                               */
/* --------------------------------------------------------------------------------------------- */
static void _SSFNANDUTEraseForgets(void)
{
    uint16_t b;
    uint16_t held;

    _SSFNANDUTFresh();
    SSF_ASSERT(_SSFNANDUTProgram(2, 0, 10, 1));
    SSF_ASSERT(_SSFNANDUTMount());

    /* The sector is suspect: the program compacts it. Cut after the erase and one image page */
    SSFNANDSimCutAt(&_ssfNANDUTSim, 2, SSF_NAND_SIM_CUT_CLEAN);
    SSF_ASSERT(_SSFNANDUTProgram(2, 100, 10, 2) == false);
    SSFNANDSimPowerOn(&_ssfNANDUTSim);
    SSF_ASSERT(_SSFNANDUTMount());
    SSF_ASSERT(_ssfNANDUTNand.isReadValid);
    held = _ssfNANDUTNand.readBlock;
    SSF_ASSERT(_ssfNANDUTNand.blockState[held] == SSF_NAND_UT_STATE_LANDED);
    SSF_ASSERT((_ssfNANDUTNand.sector[2].flags & SSF_NAND_UT_SECTOR_WEAK) != 0);
    b = _ssfNANDUTNand.sector[2].block;
    SSF_ASSERT(_SSFNANDUTProgram(4, 0, 10, 3));
    SSF_ASSERT(_ssfNANDUTNand.sector[2].block != b);
    SSF_ASSERT(_ssfNANDUTNand.blockState[held] == SSF_NAND_UT_STATE_GARBAGE);
    SSF_ASSERT(_SSFNANDUTMount());
    SSF_ASSERT(_ssfNANDUTNand.isReadValid && (_ssfNANDUTNand.readBlock == held));
    SSF_ASSERT(_ssfNANDUTNand.blockState[held] == SSF_NAND_UT_STATE_GARBAGE);
    while (SSFNANDTask(&_ssfNANDUTNand)) { _SSFNANDUTCacheCheck(); }
    if (SSF_NAND_PRE_ERASED != 0)
    {
        SSF_ASSERT(_ssfNANDUTNand.blockState[held] == SSF_NAND_UT_STATE_ERASED);
        for (b = 0; b < SSF_NAND_UT_BLOCKS; b++)
        { SSF_ASSERT(_ssfNANDUTNand.blockState[b] != SSF_NAND_UT_STATE_GARBAGE); }
    }
    _SSFNANDUTCheck();
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests the page a mount did not see, hidden for one session and for as many as a commit   */
/* carries floors, and the page it did see.                                                      */
/* --------------------------------------------------------------------------------------------- */
static void _SSFNANDUTHidden(void)
{
    _SSFNANDUTHiddenRun(1, false, false);
    _SSFNANDUTHiddenRun(2, false, false);
    _SSFNANDUTHiddenRun(SSF_NAND_UT_FLOORS, false, false);
    _SSFNANDUTHiddenRun(1, false, true);
    _SSFNANDUTHiddenRun(SSF_NAND_UT_FLOORS, false, true);
    _SSFNANDUTHiddenRun(1, true, false);
    _SSFNANDUTHiddenRun(SSF_NAND_UT_FLOORS, true, true);
    _SSFNANDUTSeenKept();
    _SSFNANDUTHiddenTie();
    _SSFNANDUTHiddenCutFirst(1, false);
    _SSFNANDUTHiddenCutFirst(1, true);
    _SSFNANDUTHiddenCutFirst(SSF_NAND_UT_FLOORS - 1u, false);
    _SSFNANDUTPlacedBelow();
    _SSFNANDUTHiddenCommitRun(1, false);
    _SSFNANDUTHiddenCommitRun(SSF_NAND_UT_FLOORS, false);
    _SSFNANDUTHiddenCommitRun(1, true);
    _SSFNANDUTHiddenCommitRun(SSF_NAND_UT_FLOORS, true);
    _SSFNANDUTHiddenCommitStays();
    _SSFNANDUTHiddenCommitTwice();
    _SSFNANDUTFirstCommit();
    _SSFNANDUTEraseForgets();
}

/* --------------------------------------------------------------------------------------------- */
/* Fresh device with 3 records in sector 2, bytes [0, 300), and over an image if isImage; then a */
/* cut in the last page of a record of len bytes at 300, good at the mount after it. The model   */
/* holds the acknowledged data only.                                                             */
/* --------------------------------------------------------------------------------------------- */
static void _SSFNANDUTLastCutSetup(bool isImage, uint32_t len)
{
    uint8_t i;

    _SSFNANDUTFresh();
    for (i = 0; i < 3u; i++)
    {
        if (isImage && (i == 2u)) SSF_ASSERT(_SSFNANDUTMount());
        SSF_ASSERT(_SSFNANDUTProgram(2, (uint32_t)i * 100u, 100, (uint8_t)(i + 1u)));
    }
    if (isImage)
    {
        SSF_ASSERT(_ssfNANDUTNand.sector[2].commitPage == SSF_NAND_UT_P0_IMAGE);
        SSF_ASSERT(_SSFNANDUTProgram(2, 900, 10, 9));
    }
    SSFNANDSimCutAt(&_ssfNANDUTSim, (len - 1u) / SSF_NAND_UT_PAYLOAD,
                    SSF_NAND_SIM_CUT_MARGINAL);
    SSF_ASSERT(_SSFNANDUTProgram(2, 300, len, 4) == false);
    SSFNANDSimPowerOn(&_ssfNANDUTSim);
    SSF_ASSERT(_SSFNANDUTMount());
    SSF_ASSERT(SSFNANDRead(SSFNANDGetPart(&_ssfNANDUTNand, 0),
                           (2u * SSF_NAND_UT_P0_SIZE) + 300u, _ssfNANDUTBuf, len));
    _SSFNANDUTFill(4);
    SSF_ASSERT(memcmp(_ssfNANDUTBuf, _ssfNANDUTData, len) == 0);
}

/* --------------------------------------------------------------------------------------------- */
/* As _SSFNANDUTLastCutSetup(), and the cut page is gone: the device has aged.                   */
/* --------------------------------------------------------------------------------------------- */
static void _SSFNANDUTLastGoneSetup(bool isImage, uint32_t len)
{
    _SSFNANDUTLastCutSetup(isImage, len);
    SSFNANDSimAge(&_ssfNANDUTSim);
}

/* --------------------------------------------------------------------------------------------- */
/* Asserts that the layer refuses programs and erases but still reads, then mounts it again      */
/* and asserts that it holds the model and takes programs.                                       */
/* --------------------------------------------------------------------------------------------- */
static void _SSFNANDUTRefuses(void)
{
    SSFNANDSimCounters_t c0;
    SSFNANDSimCounters_t c1;

    SSF_ASSERT(SSFNANDIsRemountNeeded(&_ssfNANDUTNand));
    SSFNANDSimGetCounters(&_ssfNANDUTSim, &c0);
    SSF_ASSERT(_SSFNANDUTProgram(0, 0, 10, 7) == false);
    SSF_ASSERT(_SSFNANDUTProgram(2, 850, 10, 7) == false);
    SSF_ASSERT(_SSFNANDUTErase(2) == false);
    SSFNANDSimGetCounters(&_ssfNANDUTSim, &c1);
    SSF_ASSERT((c0.programs == c1.programs) && (c0.erases == c1.erases));
    SSF_ASSERT(_SSFNANDUTReads(2, 0, 300));
    SSF_ASSERT(_SSFNANDUTMount());
    SSF_ASSERT(SSFNANDIsRemountNeeded(&_ssfNANDUTNand) == false);
    _SSFNANDUTCheck();
    SSF_ASSERT(_SSFNANDUTProgram(0, 0, 10, 7));
    SSF_ASSERT(_SSFNANDUTProgram(2, 850, 10, 5));
    SSF_ASSERT(_SSFNANDUTProgram(2, 300, 50, 6));
    _SSFNANDUTCheck();
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests a record a cut left marginal that reads at the mount and no longer at the first    */
/* program or erase, in its sector or another (F2-01, F2-11): the layer writes nothing until a   */
/* new mount, and the data from before the cut stands.                                           */
/* --------------------------------------------------------------------------------------------- */
static void _SSFNANDUTLastGone(void)
{
    uint16_t block;
    uint16_t i;
    uint8_t k;

    /* A record of one page and of two, without and with an image below; found by a program of */
    /* its sector or another, or by an erase of its sector or another                            */
    for (k = 0; k < 16u; k++)
    {
        _SSFNANDUTLastGoneSetup((k & 1u) != 0, ((k & 2u) != 0) ? 500u : 50u);
        SSF_ASSERT(SSFNANDIsRemountNeeded(&_ssfNANDUTNand) == false);
        SSF_ASSERT(_SSFNANDUTReads(2, 0, 300));
        switch (k >> 2)
        {
        case 0: SSF_ASSERT(_SSFNANDUTProgram(2, 850, 10, 5) == false); break;
        case 1: SSF_ASSERT(_SSFNANDUTProgram(0, 0, 10, 5) == false); break;
        case 2: SSF_ASSERT(_SSFNANDUTErase(2) == false); break;
        default:
            /* An erase that has nothing to do is not refused; a program then is */
            SSF_ASSERT(_SSFNANDUTErase(1));
            SSF_ASSERT(_SSFNANDUTProgram(1, 0, 10, 5) == false);
            break;
        }
        _SSFNANDUTRefuses();
    }
    /* The task finds it before it compacts any sector for a scrub */
    _SSFNANDUTLastGoneSetup(false, 50);
    block = _ssfNANDUTNand.sector[2].block;
    SSF_ASSERT(SSFNANDSimFlipBit(&_ssfNANDUTSim, block, 1, 30, 1));
    SSF_ASSERT(SSFNANDSimFlipBit(&_ssfNANDUTSim, block, 1, 31, 2));
    SSF_ASSERT(_SSFNANDUTReads(2, 0, 100));
    for (i = 0; i < 100u; i++) (void)SSFNANDTask(&_ssfNANDUTNand);
    SSF_ASSERT(_ssfNANDUTNand.sector[2].block == block);
    _SSFNANDUTRefuses();

    /* A record programmed since the mount was acknowledged: its loss is marked, though a */
    /* failed write has made the sector suspect                                            */
    _SSFNANDUTFresh();
    SSF_ASSERT(_SSFNANDUTProgram(2, 0, 100, 1));
    SSF_ASSERT(_SSFNANDUTProgram(2, 100, 100, 2));
    _ssfNANDUTNand.sector[2].flags |= SSF_NAND_UT_SECTOR_SUSPECT;
    block = _ssfNANDUTNand.sector[2].block;
    for (i = 30; i < 33u; i++) SSF_ASSERT(SSFNANDSimFlipBit(&_ssfNANDUTSim, block, 2, i, 1));
    SSF_ASSERT(_SSFNANDUTProgram(2, 850, 10, 5));
    SSF_ASSERT(_SSFNANDUTReads(2, 100, 1) == false);
    SSF_ASSERT((_ssfNANDUTNand.sector[2].imageBad[0] & 1u) != 0);
    SSF_ASSERT(SSFNANDIsRemountNeeded(&_ssfNANDUTNand) == false);
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests a record a cut left marginal that reads at the mount, fails one read of a rewrite  */
/* of its sector, both tries, and reads again after (C3-04): the failed read decides. The layer  */
/* writes nothing until a new mount, and no image page is given up for it.                       */
/* --------------------------------------------------------------------------------------------- */
static void _SSFNANDUTLastFlicker(void)
{
    SSFNANDSimCounters_t c0;
    SSFNANDSimCounters_t c1;
    uint32_t len;
    uint16_t block;
    uint16_t i;
    uint8_t k;

    /* A record of one page and of two, without and with an image below; found by a program of */
    /* its sector, in another image page or the record's own, of another sector, or after an   */
    /* erase of another that has nothing to do                                                  */
    for (k = 0; k < 16u; k++)
    {
        len = ((k & 2u) != 0) ? 500u : 50u;
        _SSFNANDUTLastCutSetup((k & 1u) != 0, len);
        block = _ssfNANDUTNand.sector[2].block;
        SSFNANDSimReadFaultAt(&_ssfNANDUTSim, block,
                              (uint16_t)(_ssfNANDUTNand.sector[2].nextPage - 1u),
                              SSF_NAND_SIM_READ_FAULT_ECC, SSF_NAND_UT_READ_TRIES);
        SSFNANDSimGetCounters(&_ssfNANDUTSim, &c0);
        switch (k >> 2)
        {
        case 0: SSF_ASSERT(_SSFNANDUTProgram(2, 850, 10, 5) == false); break;
        case 1:
            SSF_ASSERT(_SSFNANDUTProgram(2, (len == 50u) ? 400u : 1000u, 10, 5) == false);
            break;
        case 2: SSF_ASSERT(_SSFNANDUTProgram(0, 0, 10, 5) == false); break;
        default:
            SSF_ASSERT(_SSFNANDUTErase(1));
            SSF_ASSERT(_SSFNANDUTProgram(1, 0, 10, 5) == false);
            break;
        }
        SSF_ASSERT(SSFNANDIsRemountNeeded(&_ssfNANDUTNand));

        /* No commit was written, and nothing is until the mount: the sector is where it was */
        SSF_ASSERT(_SSFNANDUTProgram(0, 20, 10, 7) == false);
        SSF_ASSERT(_SSFNANDUTErase(2) == false);
        SSFNANDSimGetCounters(&_ssfNANDUTSim, &c1);
        SSF_ASSERT(c1.programs <= (c0.programs + SSF_NAND_UT_P0_IMAGE));
        SSF_ASSERT(_ssfNANDUTNand.sector[2].block == block);
        SSF_ASSERT(_SSFNANDUTReads(2, 0, 300));

        /* The page reads again: after the mount the record is there, over the data from before */
        _SSFNANDUTFill(4);
        memcpy(&_ssfNANDUTModel[(2u * SSF_NAND_UT_P0_SIZE) + 300u], _ssfNANDUTData, len);
        SSF_ASSERT(_SSFNANDUTMount());
        SSF_ASSERT(SSFNANDIsRemountNeeded(&_ssfNANDUTNand) == false);
        _SSFNANDUTCheck();
        SSF_ASSERT(_SSFNANDUTProgram(0, 0, 10, 7));
        SSF_ASSERT(_SSFNANDUTProgram(2, 850, 10, 5));
        SSF_ASSERT(_ssfNANDUTNand.sector[2].block != block);
        SSF_ASSERT(_ssfNANDUTNand.sector[2].imageBad[0] == 0);
        _SSFNANDUTCheck();
    }

    /* An upper read of the page that fails is a read that fails, no more; and what it found is */
    /* not kept for a rewrite. There an older record does not read and the last page does: the  */
    /* older record's loss is marked, and the layer goes on                                      */
    _SSFNANDUTLastCutSetup(false, 50);
    block = _ssfNANDUTNand.sector[2].block;
    _SSFNANDUTFill(4);
    memcpy(&_ssfNANDUTModel[(2u * SSF_NAND_UT_P0_SIZE) + 300u], _ssfNANDUTData, 50);
    SSF_ASSERT(_SSFNANDUTReads(2, 0, 300));
    SSFNANDSimReadFaultAt(&_ssfNANDUTSim, block, 4, SSF_NAND_SIM_READ_FAULT_ECC,
                          SSF_NAND_UT_READ_TRIES);
    SSF_ASSERT(_SSFNANDUTReads(2, 300, 50) == false);
    SSF_ASSERT(_SSFNANDUTReads(2, 300, 50));
    SSF_ASSERT(SSFNANDIsRemountNeeded(&_ssfNANDUTNand) == false);
    for (i = 30; i < 33u; i++) SSF_ASSERT(SSFNANDSimFlipBit(&_ssfNANDUTSim, block, 1, i, 1));
    SSF_ASSERT(_SSFNANDUTProgram(0, 0, 10, 7));
    SSF_ASSERT(SSFNANDIsRemountNeeded(&_ssfNANDUTNand) == false);
    SSF_ASSERT(_ssfNANDUTNand.sector[2].block != block);
    SSF_ASSERT((_ssfNANDUTNand.sector[2].imageBad[0] & 1u) != 0);
    SSF_ASSERT(_SSFNANDUTReads(2, 0, 1) == false);

    /* An older record does not read, and the last page, not reached, is gone too: a new mount */
    _SSFNANDUTLastGoneSetup(false, 50);
    block = _ssfNANDUTNand.sector[2].block;
    for (i = 30; i < 33u; i++) SSF_ASSERT(SSFNANDSimFlipBit(&_ssfNANDUTSim, block, 1, i, 1));
    SSF_ASSERT(_SSFNANDUTProgram(0, 0, 10, 7) == false);
    SSF_ASSERT(SSFNANDIsRemountNeeded(&_ssfNANDUTNand));
    SSF_ASSERT(_ssfNANDUTNand.sector[2].block == block);
    SSF_ASSERT(_SSFNANDUTReads(2, 100, 200));

    /* The last page is a cut program's that Mount left out, and the record at offset 0 does  */
    /* not read: no index entry of the page is taken for a copy of it, and its loss is marked */
    _SSFNANDUTFresh();
    for (i = 0; i < 3u; i++) SSF_ASSERT(_SSFNANDUTProgram(2, i * 100u, 100, (uint8_t)(i + 1u)));
    SSFNANDSimCutAt(&_ssfNANDUTSim, 0, SSF_NAND_SIM_CUT_TORN);
    SSF_ASSERT(_SSFNANDUTProgram(2, 300, 50, 4) == false);
    SSFNANDSimPowerOn(&_ssfNANDUTSim);
    SSF_ASSERT(_SSFNANDUTMount());
    block = _ssfNANDUTNand.sector[2].block;
    SSF_ASSERT((_ssfNANDUTNand.sector[2].nextPage == 5u) && (_ssfNANDUTNand.logLen[2][4] == 0));
    for (i = 30; i < 33u; i++) SSF_ASSERT(SSFNANDSimFlipBit(&_ssfNANDUTSim, block, 1, i, 1));
    SSF_ASSERT(_SSFNANDUTProgram(0, 0, 10, 7));
    SSF_ASSERT(SSFNANDIsRemountNeeded(&_ssfNANDUTNand) == false);
    SSF_ASSERT((_ssfNANDUTNand.sector[2].imageBad[0] & 1u) != 0);
    SSF_ASSERT(_SSFNANDUTReads(2, 0, 1) == false);
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests the rewrite of the last page before the mount (F2-11): the first program or erase, */
/* of any sector, or the task's compaction makes it firm, and it alone; also through cuts.       */
/* --------------------------------------------------------------------------------------------- */
static void _SSFNANDUTFirm(void)
{
    uint16_t blocks[SSF_NAND_UT_SECTORS];
    uint16_t s;
    uint8_t how;
    uint32_t cut;
    bool isOK;
    SSFNANDSimCut_t kind;

    /* The marginal record in sector 2 is counted on by the time a program returns true */
    for (how = 0; how < 4u; how++)
    {
        _SSFNANDUTFresh();
        for (s = 0; s < SSF_NAND_UT_SECTORS; s++) SSF_ASSERT(_SSFNANDUTProgram(s, 0, 100, 1));
        SSFNANDSimCutAt(&_ssfNANDUTSim, 0, SSF_NAND_SIM_CUT_MARGINAL);
        SSF_ASSERT(_SSFNANDUTProgram(2, 100, 50, 2) == false);
        SSFNANDSimPowerOn(&_ssfNANDUTSim);
        memcpy(&_ssfNANDUTModel[(2u * SSF_NAND_UT_P0_SIZE) + 100u], _ssfNANDUTData, 50);

        /* Once the sequence has run out, every sector counts */
        SSF_ASSERT(_SSFNANDUTMount());
        if (how == 3u) _ssfNANDUTNand.sequence = 0xfffffffeul;
        for (s = 0; s < SSF_NAND_UT_SECTORS; s++) blocks[s] = _ssfNANDUTNand.sector[s].block;
        if (how == 0) SSF_ASSERT(_SSFNANDUTProgram(0, 200, 10, 3));
        if (how == 1u) SSF_ASSERT(_SSFNANDUTErase(0));
        if (how == 2u)
        {
            SSF_ASSERT(SSFNANDSimFlipBit(&_ssfNANDUTSim, blocks[0], 1, 30, 1));
            SSF_ASSERT(SSFNANDSimFlipBit(&_ssfNANDUTSim, blocks[0], 1, 31, 2));
            SSF_ASSERT(_SSFNANDUTReads(0, 0, 100));
            for (s = 0; s < SSF_NAND_UT_STEPS; s++) (void)SSFNANDTask(&_ssfNANDUTNand);
        }
        if (how == 3u)
        {
            SSF_ASSERT(_SSFNANDUTProgram(0, 200, 10, 3));
            SSF_ASSERT(_ssfNANDUTNand.sequence == 0xfffffffful);
            SSF_ASSERT(_SSFNANDUTMount());
            for (s = 0; s < SSF_NAND_UT_SECTORS; s++) blocks[s] = _ssfNANDUTNand.sector[s].block;
            SSF_ASSERT(_SSFNANDUTProgram(0, 210, 10, 4));
        }
        for (s = 0; s < SSF_NAND_UT_SECTORS; s++)
        {
            SSF_ASSERT((_ssfNANDUTNand.sector[s].block != blocks[s]) ==
                       ((s == 0) || (s == 2u) || (how == 3u)));
        }
        SSFNANDSimAge(&_ssfNANDUTSim);
        _SSFNANDUTCheck();
    }

    /* An erase whose commit a cut left marginal, read as erased at the mount, stays erased */
    _SSFNANDUTFresh();
    SSF_ASSERT(_SSFNANDUTProgram(0, 0, 100, 1));
    SSF_ASSERT(_SSFNANDUTProgram(2, 0, 100, 1));
    SSFNANDSimCutAt(&_ssfNANDUTSim, 1, SSF_NAND_SIM_CUT_MARGINAL);
    SSF_ASSERT(_SSFNANDUTErase(2) == false);
    SSFNANDSimPowerOn(&_ssfNANDUTSim);
    SSF_ASSERT(_SSFNANDUTMount());
    memset(&_ssfNANDUTModel[2u * SSF_NAND_UT_P0_SIZE], 0xff, SSF_NAND_UT_P0_SIZE);
    SSF_ASSERT(_SSFNANDUTSectorIs(2, _ssfNANDUTModel));
    SSF_ASSERT(_SSFNANDUTProgram(0, 200, 10, 3));
    SSFNANDSimAge(&_ssfNANDUTSim);
    _SSFNANDUTCheck();

    /* A sector whose last page does not read is rewritten too: the page might read one day */
    _SSFNANDUTFresh();
    for (s = 0; s < SSF_NAND_UT_SECTORS; s++) SSF_ASSERT(_SSFNANDUTProgram(s, 0, 100, 1));
    SSFNANDSimCutAt(&_ssfNANDUTSim, 0, SSF_NAND_SIM_CUT_TORN);
    SSF_ASSERT(_SSFNANDUTProgram(2, 100, 50, 2) == false);
    SSFNANDSimPowerOn(&_ssfNANDUTSim);
    SSF_ASSERT(_SSFNANDUTMount());
    blocks[2] = _ssfNANDUTNand.sector[2].block;
    SSF_ASSERT(_SSFNANDUTProgram(0, 200, 10, 3));
    SSF_ASSERT(_ssfNANDUTNand.sector[2].block != blocks[2]);
    _SSFNANDUTCheck();

    /* A second cut at each step of the rewrite: once a program is through, the record is firm */
    for (kind = SSF_NAND_SIM_CUT_CLEAN; kind < SSF_NAND_SIM_CUT_MAX;
         kind = (SSFNANDSimCut_t)(kind + 1))
    {
        for (cut = 0, isOK = false; isOK == false; cut++)
        {
            SSF_ASSERT(cut < 20u);
            _SSFNANDUTFresh();
            SSF_ASSERT(_SSFNANDUTProgram(0, 0, 100, 1));
            SSF_ASSERT(_SSFNANDUTProgram(2, 0, 100, 1));
            SSFNANDSimCutAt(&_ssfNANDUTSim, 0, SSF_NAND_SIM_CUT_MARGINAL);
            SSF_ASSERT(_SSFNANDUTProgram(2, 100, 50, 2) == false);
            SSFNANDSimPowerOn(&_ssfNANDUTSim);
            memcpy(&_ssfNANDUTModel[(2u * SSF_NAND_UT_P0_SIZE) + 100u], _ssfNANDUTData, 50);
            SSF_ASSERT(_SSFNANDUTMount());
            SSFNANDSimCutAt(&_ssfNANDUTSim, cut, kind);
            isOK = _SSFNANDUTProgram(0, 200, 10, 3);
            if (isOK) SSFNANDSimCutAt(&_ssfNANDUTSim, 0, SSF_NAND_SIM_CUT_CLEAN);
            if (isOK) (void)SSFNANDEraseStart(SSFNANDGetPart(&_ssfNANDUTNand, 0), 0);
            SSFNANDSimPowerOn(&_ssfNANDUTSim);
            SSF_ASSERT(_SSFNANDUTMount());
            SSF_ASSERT(_SSFNANDUTSectorIs(2, _ssfNANDUTModel));
            SSF_ASSERT(_SSFNANDUTProgram(0, 300, 10, 4));
            SSFNANDSimAge(&_ssfNANDUTSim);
            SSF_ASSERT(_SSFNANDUTMount());
            SSF_ASSERT(_SSFNANDUTSectorIs(2, _ssfNANDUTModel));
        }
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests scrubbing (ND12, ND18, plan 10.2..10.4): corrected bits at the threshold mark the  */
/* sector, the task or the next program rewrites it; the patrol finds pages no one reads; a      */
/* suspect page scrubs at any correction.                                                        */
/* --------------------------------------------------------------------------------------------- */
static void _SSFNANDUTScrub(void)
{
    uint16_t block;
    uint16_t other;

    /* Two corrected bits (the threshold) in a read: the task compacts the sector */
    _SSFNANDUTFresh();
    SSF_ASSERT(_SSFNANDUTProgram(0, 0, 100, 1));
    SSF_ASSERT(_SSFNANDUTProgram(1, 0, 100, 2));
    block = _ssfNANDUTNand.sector[0].block;
    other = _ssfNANDUTNand.sector[1].block;
    SSF_ASSERT(SSFNANDSimFlipBit(&_ssfNANDUTSim, block, 1, 30, 1));
    SSF_ASSERT(SSFNANDSimFlipBit(&_ssfNANDUTSim, other, 1, 30, 1));
    SSF_ASSERT(SSFNANDSimFlipBit(&_ssfNANDUTSim, block, 1, 31, 2));
    SSF_ASSERT(_SSFNANDUTSectorIs(0, _ssfNANDUTModel));
    SSF_ASSERT(_SSFNANDUTSectorIs(1, _ssfNANDUTModel));
    while (SSFNANDTask(&_ssfNANDUTNand)) { _SSFNANDUTCacheCheck(); }
    SSF_ASSERT(_ssfNANDUTNand.sector[0].block != block);
    SSF_ASSERT(_ssfNANDUTNand.sector[1].block == other);   /* One bit: below the threshold */
    _SSFNANDUTCheck();

    /* Without the task, the next program compacts the marked sector first */
    _SSFNANDUTFresh();
    SSF_ASSERT(_SSFNANDUTProgram(0, 0, 100, 1));
    SSF_ASSERT(_SSFNANDUTProgram(1, 0, 10, 3));               /* Page cache: off sector 0 */
    block = _ssfNANDUTNand.sector[0].block;
    SSF_ASSERT(SSFNANDSimFlipBit(&_ssfNANDUTSim, block, 1, 30, 1));
    SSF_ASSERT(SSFNANDSimFlipBit(&_ssfNANDUTSim, block, 1, 31, 2));
    SSF_ASSERT(_SSFNANDUTSectorIs(0, _ssfNANDUTModel));
    SSF_ASSERT(_SSFNANDUTProgram(0, 200, 10, 2));
    SSF_ASSERT(_ssfNANDUTNand.sector[0].commitPage == SSF_NAND_UT_P0_IMAGE);
    _SSFNANDUTCheck();

    /* The patrol finds two corrected bits in a page no read touches: the commit page     */
    _SSFNANDUTFresh();
    SSF_ASSERT(_SSFNANDUTProgram(4, 0, 100, 1));
    SSF_ASSERT(_SSFNANDUTProgram(4, 100, 100, 2));
    block = _ssfNANDUTNand.sector[4].block;
    SSF_ASSERT(SSFNANDSimFlipBit(&_ssfNANDUTSim, block, 0, 30, 1));    /* The commit page */
    SSF_ASSERT(SSFNANDSimFlipBit(&_ssfNANDUTSim, block, 0, 31, 2));
    SSF_ASSERT(_SSFNANDUTTaskMoves(4, 200u));
    _SSFNANDUTCheck();

    /* A suspect page scrubs at one corrected bit (ND18); the same bit on a page that is  */
    /* not suspect does not                                                                */
    _SSFNANDUTFresh();
    SSF_ASSERT(_SSFNANDUTProgram(4, 0, 10, 2));               /* Page 1 */
    SSF_ASSERT(_SSFNANDUTProgram(4, 100, 10, 3));             /* Page 2, the last */
    SSF_ASSERT(_SSFNANDUTProgram(5, 0, 10, 1));               /* Page 1, the last of all */
    SSF_ASSERT(SSFNANDSimFlipBit(&_ssfNANDUTSim, _ssfNANDUTNand.sector[5].block, 1, 30, 1));
    SSF_ASSERT(SSFNANDSimFlipBit(&_ssfNANDUTSim, _ssfNANDUTNand.sector[4].block, 1, 30, 1));
    SSF_ASSERT(_SSFNANDUTMount());
    block = _ssfNANDUTNand.sector[4].block;
    SSF_ASSERT(_SSFNANDUTTaskMoves(5, 200u));
    SSF_ASSERT(_SSFNANDUTTaskMoves(4, 200u) == false);
    SSF_ASSERT(_ssfNANDUTNand.sector[4].block == block);
    _SSFNANDUTCheck();
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests that the task does not rewrite a sector for a scrub twice in one round of the      */
/* patrol (C3-07): on a part whose reads correct bits at the threshold in every page, the pages  */
/* of the rewrite are marked again by the patrol's own reads. The task then goes round the       */
/* device first, returns false for its plain reads, and rewrites the sector once it is back.     */
/* --------------------------------------------------------------------------------------------- */
static void _SSFNANDUTScrubRate(void)
{
    uint32_t lap = 0;
    uint32_t idle = 0;
    uint32_t n;
    uint16_t block;
    uint16_t s;
    uint8_t round;

    _SSFNANDUTFresh();
    for (s = 0; s < SSF_NAND_UT_SECTORS; s++) SSF_ASSERT(_SSFNANDUTProgram(s, 0, 10, (uint8_t)s));
    while (SSFNANDTask(&_ssfNANDUTNand)) { _SSFNANDUTCacheCheck(); }
    for (s = 1; s < SSF_NAND_UT_SECTORS; s++) lap += _ssfNANDUTNand.sector[s].nextPage;

    /* A read of sector 0 corrects two bits: the task rewrites it */
    block = _ssfNANDUTNand.sector[0].block;
    SSF_ASSERT(SSFNANDSimFlipBit(&_ssfNANDUTSim, block, 1, 30, 1));
    SSF_ASSERT(SSFNANDSimFlipBit(&_ssfNANDUTSim, block, 1, 31, 2));
    SSF_ASSERT(_SSFNANDUTSectorIs(0, _ssfNANDUTModel));
    SSF_ASSERT(SSFNANDTask(&_ssfNANDUTNand));
    SSF_ASSERT(_ssfNANDUTNand.sector[0].block != block);

    for (round = 0; round < 3u; round++)
    {
        /* The first and the last page of the new block correct two bits as well */
        block = _ssfNANDUTNand.sector[0].block;
        for (s = 0; s < _ssfNANDUTNand.sector[0].nextPage;
             s = (uint16_t)(s + _ssfNANDUTNand.sector[0].nextPage - 1u))
        {
            SSF_ASSERT(SSFNANDSimFlipBit(&_ssfNANDUTSim, block, s, 30, 1));
            SSF_ASSERT(SSFNANDSimFlipBit(&_ssfNANDUTSim, block, s, 31, 2));
        }

        /* Not rewritten while the patrol reads the other sectors' pages, one a call */
        for (n = 0; n < lap; n++)
        {
            if (SSFNANDTask(&_ssfNANDUTNand) == false) idle++;
            _SSFNANDUTCacheCheck();
            SSF_ASSERT(_ssfNANDUTNand.sector[0].block == block);
        }
        SSF_ASSERT(idle >= (lap / 2u));
        idle = 0;

        /* Back at the sector, the task rewrites it: its pages wait one round at most */
        SSF_ASSERT(_SSFNANDUTTaskMoves(0, 16u));
        SSF_ASSERT(_SSFNANDUTSectorIs(0, _ssfNANDUTModel));
    }
    _SSFNANDUTCheck();

    /* A rewrite that fails is no rewrite: marked again, the sector does not wait a round */
    _SSFNANDUTFresh();
    for (s = 0; s < SSF_NAND_UT_SECTORS; s++) SSF_ASSERT(_SSFNANDUTProgram(s, 0, 10, (uint8_t)s));
    while (SSFNANDTask(&_ssfNANDUTNand)) { _SSFNANDUTCacheCheck(); }
    block = _ssfNANDUTNand.sector[1].block;
    SSF_ASSERT(SSFNANDSimFlipBit(&_ssfNANDUTSim, block, 1, 30, 1));
    SSF_ASSERT(SSFNANDSimFlipBit(&_ssfNANDUTSim, block, 1, 31, 2));
    SSF_ASSERT(_SSFNANDUTSectorIs(1, _ssfNANDUTModel));
    SSFNANDSimReadFailAt(&_ssfNANDUTSim, 0, 1);
    SSF_ASSERT(SSFNANDTask(&_ssfNANDUTNand));
    SSFNANDSimReadFailAt(&_ssfNANDUTSim, 0, 0);
    SSF_ASSERT(_ssfNANDUTNand.sector[1].block == block);
    SSF_ASSERT(_SSFNANDUTSectorIs(1, _ssfNANDUTModel));
    SSF_ASSERT(_SSFNANDUTTaskMoves(1, 2u));
    SSF_ASSERT(_SSFNANDUTSectorIs(1, _ssfNANDUTModel));
    _SSFNANDUTCheck();
}

/* --------------------------------------------------------------------------------------------- */
/* Leaves the layer count blocks to take, as if the rest had failed; saved gets the states for   */
/* _SSFNANDUTGiveBlocks().                                                                       */
/* --------------------------------------------------------------------------------------------- */
static void _SSFNANDUTHoldBlocks(uint16_t count, uint8_t *saved)
{
    uint16_t b;
    uint16_t s;

    memcpy(saved, _ssfNANDUTNand.blockState, SSF_NAND_UT_BLOCKS);
    for (b = 0; b < SSF_NAND_UT_BLOCKS; b++)
    {
        for (s = 0; (s < SSF_NAND_UT_SECTORS) && (_ssfNANDUTNand.sector[s].block != b); s++) { }
        if (s < SSF_NAND_UT_SECTORS) continue;
        if (count > 0) count--;
        else _ssfNANDUTNand.blockState[b] = SSF_NAND_UT_STATE_FAILED;
    }
    SSF_ASSERT(count == 0);
}

/* --------------------------------------------------------------------------------------------- */
/* Gives back the blocks _SSFNANDUTHoldBlocks() held, except those used since.                   */
/* --------------------------------------------------------------------------------------------- */
static void _SSFNANDUTGiveBlocks(uint16_t count, const uint8_t *saved)
{
    uint16_t b;
    uint16_t s;

    for (b = 0; b < SSF_NAND_UT_BLOCKS; b++)
    {
        for (s = 0; (s < SSF_NAND_UT_SECTORS) && (_ssfNANDUTNand.sector[s].block != b); s++) { }
        if (s < SSF_NAND_UT_SECTORS) continue;
        if (count > 0) count--;
        else _ssfNANDUTNand.blockState[b] = saved[b];
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests programs after a failed one, scrub or erase (NAND-1): the failure may have left    */
/* pages on NAND that the next mount puts above the sector's old block, or a page it cannot      */
/* read. What is programmed once blocks are to be had again must outlive a remount.              */
/* --------------------------------------------------------------------------------------------- */
static void _SSFNANDUTAfterFailure(void)
{
    uint8_t saved[SSF_NAND_UT_BLOCKS];
    uint16_t block;
    uint16_t page;
    uint8_t how;
    uint8_t n;

    /* A scrub's commit lands but is reported failed, and no other block is left */
    _SSFNANDUTFresh();
    SSF_ASSERT(_SSFNANDUTProgram(0, 0, 100, 1));
    SSF_ASSERT(_SSFNANDUTProgram(1, 0, 10, 2));               /* Page cache: off sector 0 */
    block = _ssfNANDUTNand.sector[0].block;
    SSF_ASSERT(SSFNANDSimFlipBit(&_ssfNANDUTSim, block, 1, 30, 1));
    SSF_ASSERT(SSFNANDSimFlipBit(&_ssfNANDUTSim, block, 1, 31, 2));
    SSF_ASSERT(_SSFNANDUTSectorIs(0, _ssfNANDUTModel));
    _SSFNANDUTHoldBlocks(1u, saved);

    /* The task erases the block ahead, or the scrub does */
    if (SSF_NAND_PRE_ERASED != 0) SSF_ASSERT(SSFNANDTask(&_ssfNANDUTNand));
    SSFNANDSimFailAt(&_ssfNANDUTSim, SSF_NAND_UT_P0_IMAGE + ((SSF_NAND_PRE_ERASED != 0) ? 0 : 1u),
                     SSF_NAND_SIM_FAIL_LATE);
    SSF_ASSERT(SSFNANDTask(&_ssfNANDUTNand));

    /* The scrub failed; a read of sector 0 here would mark it for another */
    SSF_ASSERT(_ssfNANDUTNand.sector[0].block == block);
    SSF_ASSERT(_SSFNANDUTProgram(0, 200, 100, 3) == false);
    _SSFNANDUTGiveBlocks(1u, saved);
    SSF_ASSERT(_SSFNANDUTProgram(0, 200, 100, 3));
    SSF_ASSERT(_SSFNANDUTProgram(0, 300, 100, 4));
    _SSFNANDUTCheck();

    /* An erase's commit, likewise: the old data stands, and later programs with it */
    _SSFNANDUTFresh();
    SSF_ASSERT(_SSFNANDUTProgram(0, 0, 100, 1));
    _SSFNANDUTHoldBlocks(1u, saved);
    SSFNANDSimFailAt(&_ssfNANDUTSim, 1u, SSF_NAND_SIM_FAIL_LATE);
    SSF_ASSERT(_SSFNANDUTErase(0) == false);
    _SSFNANDUTGiveBlocks(1u, saved);
    SSF_ASSERT(_SSFNANDUTProgram(0, 200, 100, 3));
    _SSFNANDUTCheck();

    /* A log page lands but is reported failed, and no block is left: the old data stands, */
    /* and the bytes can be programmed again, with other data                              */
    _SSFNANDUTFresh();
    SSF_ASSERT(_SSFNANDUTProgram(0, 0, 100, 1));
    _SSFNANDUTHoldBlocks(0, saved);
    SSFNANDSimFailAt(&_ssfNANDUTSim, 0, SSF_NAND_SIM_FAIL_LATE);
    SSF_ASSERT(_SSFNANDUTProgram(0, 200, 100, 3) == false);
    SSF_ASSERT(_SSFNANDUTSectorIs(0, _ssfNANDUTModel));
    _SSFNANDUTGiveBlocks(0, saved);
    SSF_ASSERT(_SSFNANDUTProgram(0, 200, 100, 4));
    _SSFNANDUTCheck();

    /* A three-page record fails so on its last page */
    _SSFNANDUTFresh();
    SSF_ASSERT(_SSFNANDUTProgram(0, 0, 10, 1));
    _SSFNANDUTHoldBlocks(0, saved);
    SSFNANDSimFailAt(&_ssfNANDUTSim, 2u, SSF_NAND_SIM_FAIL_LATE);
    SSF_ASSERT(_SSFNANDUTProgram(0, 10, 1000, 3) == false);
    SSF_ASSERT(_SSFNANDUTSectorIs(0, _ssfNANDUTModel));
    _SSFNANDUTGiveBlocks(0, saved);
    SSF_ASSERT(_SSFNANDUTProgram(0, 10, 1000, 4));
    _SSFNANDUTCheck();

    /* A log page is torn, and no block is left: no later page may go above it */
    _SSFNANDUTFresh();
    SSF_ASSERT(_SSFNANDUTProgram(0, 0, 100, 1));
    _SSFNANDUTHoldBlocks(0, saved);
    SSFNANDSimFailAt(&_ssfNANDUTSim, 0, SSF_NAND_SIM_FAIL_STATUS);
    SSF_ASSERT(_SSFNANDUTProgram(0, 200, 100, 3) == false);
    _SSFNANDUTGiveBlocks(0, saved);
    SSF_ASSERT(_SSFNANDUTProgram(0, 400, 100, 4));
    _SSFNANDUTCheck();

    /* The block of a page that failed is retired though the compaction after it failed too */
    /* (A8-13), for want of a block or by a port outage: once the sector has left it, it is  */
    /* not used again, in this mount or the next. A program moves the sector, or the task    */
    /* after a read that corrected bits: the block's data is still scrubbed                  */
    for (how = 0; how < 3u; how++)
    {
        _SSFNANDUTFresh();
        SSF_ASSERT(_SSFNANDUTProgram(0, 0, 100, 1));
        block = _ssfNANDUTNand.sector[0].block;
        if (how != 1u) _SSFNANDUTHoldBlocks(0, saved);
        SSFNANDSimFailAt(&_ssfNANDUTSim, 0, SSF_NAND_SIM_FAIL_STATUS);
        if (how == 1u) SSFNANDSimReadFailAt(&_ssfNANDUTSim, 3, 1000);
        SSF_ASSERT(_SSFNANDUTProgram(0, 200, 100, 3) == false);
        SSFNANDSimReadFailAt(&_ssfNANDUTSim, 0, 0);
        if (how != 1u) _SSFNANDUTGiveBlocks(0, saved);
        SSF_ASSERT(_ssfNANDUTNand.sector[0].block == block);
        SSF_ASSERT(_SSFNANDUTSectorIs(0, _ssfNANDUTModel));
        if (how < 2u) SSF_ASSERT(_SSFNANDUTProgram(0, 400, 100, 4));
        else
        {
            _SSFNANDUTAppend(1, 10, 2);                       /* Page cache: off sector 0 */
            SSF_ASSERT(SSFNANDSimFlipBit(&_ssfNANDUTSim, block, 1, 30, 1));
            SSF_ASSERT(SSFNANDSimFlipBit(&_ssfNANDUTSim, block, 1, 31, 2));
            SSF_ASSERT(_SSFNANDUTSectorIs(0, _ssfNANDUTModel));
            for (n = 0; (n < SSF_NAND_UT_STEPS) && (_ssfNANDUTNand.sector[0].block == block); n++)
            { (void)SSFNANDTask(&_ssfNANDUTNand); }
        }
        SSF_ASSERT(_ssfNANDUTNand.sector[0].block != block);
        for (n = 0; n < 2u; n++)
        {
            _SSFNANDUTWorkload(4);
            SSF_ASSERT(_ssfNANDUTNand.blockState[block] == SSF_NAND_UT_STATE_FAILED);
            SSF_ASSERT(_SSFNANDUTFailedBlocks() == 1u);
            _SSFNANDUTCheck();
        }
    }

    /* A page that a port outage kept the sector from leaving is dealt with before another     */
    /* sector takes a newer one: a mount would take a page whose header reads and whose data   */
    /* does not for a decayed record, and its bytes, never acknowledged, would not read (C9-19) */
    _SSFNANDUTFresh();
    SSF_ASSERT(_SSFNANDUTProgram(0, 0, 100, 1));
    block = _ssfNANDUTNand.sector[0].block;
    page = _ssfNANDUTNand.sector[0].nextPage;
    SSFNANDSimFailAt(&_ssfNANDUTSim, 0, SSF_NAND_SIM_FAIL_LATE);
    SSFNANDSimReadFailAt(&_ssfNANDUTSim, 3, 1000);
    SSF_ASSERT(_SSFNANDUTProgram(0, 200, 100, 3) == false);
    SSFNANDSimReadFailAt(&_ssfNANDUTSim, 0, 0);
    SSF_ASSERT((_ssfNANDUTNand.sector[0].block == block) &&
               (_ssfNANDUTNand.sector[0].nextPage == (page + 1u)));
    for (n = 0; n < 5u; n++)
    { SSF_ASSERT(SSFNANDSimFlipBit(&_ssfNANDUTSim, block, page, (uint16_t)(30u + n), 1)); }
    SSF_ASSERT(_SSFNANDUTProgram(1, 0, 10, 2));
    SSF_ASSERT(_ssfNANDUTNand.sector[0].block != block);
    _SSFNANDUTCheck();

    /* With no block to move it to, the other sectors go on, though the page's own read-back was */
    /* what the outage met (ND27)                                                                */
    _SSFNANDUTFresh();
    SSF_ASSERT(_SSFNANDUTProgram(0, 0, 100, 1));
    SSF_ASSERT(_SSFNANDUTProgram(1, 0, 100, 2));
    _SSFNANDUTHoldBlocks(0, saved);
    SSFNANDSimReadFailAt(&_ssfNANDUTSim, 0, 1);
    SSF_ASSERT(_SSFNANDUTProgram(0, 200, 100, 3) == false);
    SSF_ASSERT(_SSFNANDUTProgram(1, 200, 10, 4));
    _SSFNANDUTGiveBlocks(0, saved);
    SSF_ASSERT(_SSFNANDUTProgram(0, 200, 100, 3));
    _SSFNANDUTCheck();
}

/* --------------------------------------------------------------------------------------------- */
/* Returns the number of blocks marked failed.                                                   */
/* --------------------------------------------------------------------------------------------- */
static uint16_t _SSFNANDUTFailedBlocks(void)
{
    uint16_t b;
    uint16_t count = 0;

    for (b = 0; b < SSF_NAND_UT_BLOCKS; b++)
    { if (_ssfNANDUTNand.blockState[b] == SSF_NAND_UT_STATE_FAILED) count++; }
    return count;
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests an outage in which the port cannot read (NAND-5): an erase or a program that needs */
/* a new block fails, retires no block for it, and works once the port does.                     */
/* --------------------------------------------------------------------------------------------- */
static void _SSFNANDUTOutage(void)
{
    uint32_t at;
    uint32_t n;
    uint16_t op;
    bool isOK;

    /* An erase: the cut is at its commit, after the taken block's erase */
    _SSFNANDUTFresh();
    SSF_ASSERT(_SSFNANDUTProgram(0, 0, 100, 1));
    SSFNANDSimCutAt(&_ssfNANDUTSim, 1u, SSF_NAND_SIM_CUT_CLEAN);
    SSF_ASSERT(_SSFNANDUTErase(0) == false);
    SSF_ASSERT(_SSFNANDUTFailedBlocks() == 0);
    SSFNANDSimPowerOn(&_ssfNANDUTSim);
    SSF_ASSERT(_SSFNANDUTSectorIs(0, _ssfNANDUTModel));
    SSF_ASSERT(_SSFNANDUTProgram(0, 200, 100, 2));
    SSF_ASSERT(_SSFNANDUTErase(0));
    SSF_ASSERT(_SSFNANDUTProgram(0, 0, 100, 3));
    _SSFNANDUTCheck();
    SSF_ASSERT(_SSFNANDUTFailedBlocks() == 0);

    /* A compaction with no old data to read, as the sector is erased; a suspect sector is */
    /* compacted by its next program. The cut is at each image page, then at the commit    */
    for (op = 1u; op <= (SSF_NAND_UT_P0_IMAGE + 1u); op++)
    {
        _SSFNANDUTFresh();
        SSF_ASSERT(_SSFNANDUTProgram(0, 0, 100, 1));
        SSF_ASSERT(_SSFNANDUTErase(0));
        _ssfNANDUTNand.sector[0].flags |= SSF_NAND_UT_SECTOR_SUSPECT;
        SSFNANDSimCutAt(&_ssfNANDUTSim, op, SSF_NAND_SIM_CUT_CLEAN);
        SSF_ASSERT(_SSFNANDUTProgram(0, 0, SSF_NAND_UT_P0_SIZE, 2) == false);
        SSF_ASSERT(_SSFNANDUTFailedBlocks() == 0);
        SSFNANDSimPowerOn(&_ssfNANDUTSim);
        SSF_ASSERT(_SSFNANDUTSectorIs(0, _ssfNANDUTModel));
        SSF_ASSERT(_SSFNANDUTProgram(0, 0, SSF_NAND_UT_P0_SIZE, 3));
        _SSFNANDUTCheck();
        SSF_ASSERT(_SSFNANDUTFailedBlocks() == 0);
    }

    /* Reads fail at the port, the device else in order: a log page not read back retires no  */
    /* block (F2-04), now or at a later mount. A short outage is ridden out; else a retry works */
    for (n = 1u; n <= 40u; n += (n < 4u) ? 1u : 12u)
    {
        for (at = 0; at < 6u; at++)
        {
            _SSFNANDUTFresh();
            SSF_ASSERT(_SSFNANDUTProgram(0, 0, 100, 1));
            SSFNANDSimReadFailAt(&_ssfNANDUTSim, at, n);
            isOK = _SSFNANDUTProgram(0, 100, 100, 2);
            if ((at == 0) && (n == 1u)) SSF_ASSERT(isOK);
            if ((at == 0) && (n == 40u)) SSF_ASSERT(isOK == false);
            SSFNANDSimReadFailAt(&_ssfNANDUTSim, 0, 0);
            SSF_ASSERT(_SSFNANDUTFailedBlocks() == 0);
            if (isOK == false) SSF_ASSERT(_SSFNANDUTProgram(0, 100, 100, 2));
            SSF_ASSERT(_SSFNANDUTProgram(0, 300, 100, 3));
            _SSFNANDUTCheck();
            SSF_ASSERT(_SSFNANDUTFailedBlocks() == 0);
        }
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests one read that reports UNCORRECTABLE though its page is sound (A3-01, A3-02), at    */
/* every read of a mount, an op, a read of every sector and the task, in every scenario: it is   */
/* read again, so no call fails, every sector reads as the model, and nothing is lost later.     */
/* --------------------------------------------------------------------------------------------- */
static void _SSFNANDUTTransient(void)
{
    uint32_t at;
    uint16_t s;
    uint8_t n;
    bool isUsed;

    for (n = 0; n < SSF_NAND_UT_SCENARIOS; n++)
    {
        for (at = 0, isUsed = true; isUsed; at++)
        {
            (void)_SSFNANDUTScenario(n);
            SSFNANDSimReadEccFailAt(&_ssfNANDUTSim, at, 1u);
            SSF_ASSERT(_SSFNANDUTMount());
            SSF_ASSERT(_SSFNANDUTScenarioOp(n));
            for (s = 0; s < SSF_NAND_UT_SECTORS; s++)
            { SSF_ASSERT(_SSFNANDUTSectorIs(s, _ssfNANDUTModel)); }
            while (SSFNANDTask(&_ssfNANDUTNand)) { _SSFNANDUTCacheCheck(); }
            isUsed = (_ssfNANDUTSim.readEccCount == 0);
            SSFNANDSimReadEccFailAt(&_ssfNANDUTSim, 0, 0);
            SSF_ASSERT(_SSFNANDUTFailedBlocks() == 0);
            _SSFNANDUTCheck();
            SSF_ASSERT(_SSFNANDUTProgram(3, 0, 10, 7));
            _SSFNANDUTCheck();
        }
        SSF_ASSERT(at > 4u);
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Returns the block a failed compaction of sector 0 took: the one neither free nor in use.      */
/* --------------------------------------------------------------------------------------------- */
static uint16_t _SSFNANDUTTakenBlock(void)
{
    uint16_t b;
    uint16_t taken = SSF_NAND_UT_BLOCKS;

    for (b = 0; b < SSF_NAND_UT_BLOCKS; b++)
    {
        if ((_ssfNANDUTNand.blockState[b] == SSF_NAND_UT_STATE_FREE) ||
            (b == _ssfNANDUTNand.sector[0].block)) continue;
        SSF_ASSERT(taken == SSF_NAND_UT_BLOCKS);
        taken = b;
    }
    SSF_ASSERT(taken < SSF_NAND_UT_BLOCKS);
    return taken;
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests a compaction whose commit lands but whose read-back fails at the port (NAND-8):    */
/* its block is not erased while the sector's old block is in use, so a cut in the retry's erase */
/* cannot leave that commit over unreadable image pages; a verified newer commit frees it.       */
/* --------------------------------------------------------------------------------------------- */
static void _SSFNANDUTCommitOutage(void)
{
    static uint8_t landed[sizeof(_ssfNANDUTModel)];
    uint8_t seed[SSF_PRNG_ENTROPY_SIZE];
    uint16_t taken;
    uint16_t b;
    uint8_t n;

    memset(seed, 0, sizeof(seed));
    for (n = 0; n < 16u; n++)
    {
        _SSFNANDUTFresh();
        seed[0] = n;
        SSFNANDSimSetSeed(&_ssfNANDUTSim, seed, sizeof(seed));
        SSF_ASSERT(_SSFNANDUTProgram(0, 0, 500, 1));
        _ssfNANDUTNand.sector[0].flags |= SSF_NAND_UT_SECTOR_SUSPECT;

        /* The commit lands; the port is off for its read-back. A mount may take that block, */
        /* so the sector reads either as before or with the failed program in it            */
        SSFNANDSimCutAt(&_ssfNANDUTSim, SSF_NAND_UT_P0_IMAGE + 1u, SSF_NAND_SIM_CUT_MARGINAL);
        SSF_ASSERT(_SSFNANDUTProgram(0, 500, 100, 2) == false);
        SSFNANDSimPowerOn(&_ssfNANDUTSim);
        memcpy(landed, _ssfNANDUTModel, sizeof(landed));
        memcpy(&landed[500], _ssfNANDUTData, 100);
        taken = _SSFNANDUTTakenBlock();

        /* Every other block more worn, so wear alone would pick it; the retry's erase is cut */
        for (b = 0; b < SSF_NAND_UT_BLOCKS; b++)
        { if (b != taken) _ssfNANDUTNand.eraseCount[b] += 100u; }
        SSFNANDSimCutAt(&_ssfNANDUTSim, 0, SSF_NAND_SIM_CUT_TORN);
        SSF_ASSERT(_SSFNANDUTProgram(0, 500, 100, 2) == false);
        SSFNANDSimPowerOn(&_ssfNANDUTSim);
        SSF_ASSERT(_SSFNANDUTMount());
        SSF_ASSERT(_SSFNANDUTSectorIs(0, _ssfNANDUTModel) || _SSFNANDUTSectorIs(0, landed));
    }

    /* Without a cut the retry compacts elsewhere; its verified commit frees the block */
    _SSFNANDUTFresh();
    SSF_ASSERT(_SSFNANDUTProgram(0, 0, 500, 1));
    _ssfNANDUTNand.sector[0].flags |= SSF_NAND_UT_SECTOR_SUSPECT;
    SSFNANDSimCutAt(&_ssfNANDUTSim, SSF_NAND_UT_P0_IMAGE + 1u, SSF_NAND_SIM_CUT_MARGINAL);
    SSF_ASSERT(_SSFNANDUTProgram(0, 500, 100, 2) == false);
    SSFNANDSimPowerOn(&_ssfNANDUTSim);
    taken = _SSFNANDUTTakenBlock();
    SSF_ASSERT(_SSFNANDUTProgram(0, 500, 100, 3));
    SSF_ASSERT(_ssfNANDUTNand.sector[0].block != taken);
    SSF_ASSERT(_ssfNANDUTNand.blockState[taken] == SSF_NAND_UT_STATE_GARBAGE);
    _SSFNANDUTCheck();
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests an upper erase whose commit lands but whose read-back fails at the port (A3-07):   */
/* its block is not erased while the sector's old block is in use, so a cut in the retry's erase */
/* cannot leave that commit over pages the cut left unreadable; the sector reads as before or    */
/* erased, and a verified newer commit frees the block.                                          */
/* --------------------------------------------------------------------------------------------- */
static void _SSFNANDUTEraseOutage(void)
{
    static uint8_t erased[sizeof(_ssfNANDUTModel)];
    uint8_t seed[SSF_PRNG_ENTROPY_SIZE];
    uint16_t taken;
    uint16_t b;
    uint8_t n;

    memset(seed, 0, sizeof(seed));
    for (n = 0; n < 16u; n++)
    {
        _SSFNANDUTFresh();
        seed[0] = n;
        SSFNANDSimSetSeed(&_ssfNANDUTSim, seed, sizeof(seed));
        SSF_ASSERT(_SSFNANDUTProgram(0, 0, 500, 1));
        memcpy(erased, _ssfNANDUTModel, sizeof(erased));
        memset(erased, 0xff, SSF_NAND_UT_P0_SIZE);

        /* The commit lands; the port is off for its read-back */
        SSFNANDSimCutAt(&_ssfNANDUTSim, 1, SSF_NAND_SIM_CUT_MARGINAL);
        SSF_ASSERT(_SSFNANDUTErase(0) == false);
        SSFNANDSimPowerOn(&_ssfNANDUTSim);
        taken = _SSFNANDUTTakenBlock();
        SSF_ASSERT(_ssfNANDUTNand.blockState[taken] == SSF_NAND_UT_STATE_LANDED);

        /* Every other block more worn, so wear alone would pick it; the retry's erase is cut */
        for (b = 0; b < SSF_NAND_UT_BLOCKS; b++)
        { if (b != taken) _ssfNANDUTNand.eraseCount[b] += 100u; }
        SSFNANDSimCutAt(&_ssfNANDUTSim, 0, SSF_NAND_SIM_CUT_TORN);
        SSF_ASSERT(_SSFNANDUTErase(0) == false);
        SSFNANDSimPowerOn(&_ssfNANDUTSim);
        SSF_ASSERT(_SSFNANDUTMount());
        SSF_ASSERT(_SSFNANDUTSectorIs(0, _ssfNANDUTModel) || _SSFNANDUTSectorIs(0, erased));
    }

    /* Without a cut the retry commits elsewhere; its verified commit frees the block */
    _SSFNANDUTFresh();
    SSF_ASSERT(_SSFNANDUTProgram(0, 0, 500, 1));
    SSFNANDSimCutAt(&_ssfNANDUTSim, 1, SSF_NAND_SIM_CUT_MARGINAL);
    SSF_ASSERT(_SSFNANDUTErase(0) == false);
    SSFNANDSimPowerOn(&_ssfNANDUTSim);
    taken = _SSFNANDUTTakenBlock();
    SSF_ASSERT(_SSFNANDUTErase(0));
    SSF_ASSERT(_ssfNANDUTNand.sector[0].block != taken);
    SSF_ASSERT(_ssfNANDUTNand.blockState[taken] == SSF_NAND_UT_STATE_GARBAGE);
    _SSFNANDUTCheck();
}

/* --------------------------------------------------------------------------------------------- */
/* Makes page page of block uncorrectable; isHdrLost breaks both header copies too.              */
/* --------------------------------------------------------------------------------------------- */
static void _SSFNANDUTDecay(uint16_t block, uint16_t page, bool isHdrLost)
{
    uint16_t at = isHdrLost ? 5u : 30u;
    uint16_t i;

    for (i = 0; i < 3u; i++)
    { SSF_ASSERT(SSFNANDSimFlipBit(&_ssfNANDUTSim, block, page, (uint16_t)(at + i), 0)); }
    if (isHdrLost)
    {
        SSF_ASSERT(SSFNANDSimFlipBit(&_ssfNANDUTSim, block, page,
                                     (uint16_t)(_SSFNANDUTCopyB() + 5u), 0));
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Makes the next reads reads of page 0 of block not correct, with no header copy left and a bad */
/* mark byte that is not 0xFF; after them the page reads what it holds.                          */
/* --------------------------------------------------------------------------------------------- */
static void _SSFNANDUTBadReads(uint16_t block, uint32_t reads)
{
    _SSFNANDUTDecay(block, 0, true);
    SSF_ASSERT(SSFNANDSimFlipBit(&_ssfNANDUTSim, block, 0, SSF_NAND_UT_PAGE, 0));
    SSFNANDSimReadFaultAt(&_ssfNANDUTSim, block, 0, SSF_NAND_SIM_READ_FAULT_ECC, reads);
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests two reads of a block's page 0 that do not correct, in one Mount or one Format,     */
/* with a bad mark byte that is not 0xFF (C3-21): a block with a header in page 1 is the         */
/* layer's, not a marked one. Mount does not hide its sector: the sector reads as it is, or      */
/* false where its commit was the page, never the data before it. Format erases the block. The   */
/* declared limit: a block that holds only the commit of an erased sector is left out of that    */
/* mount.                                                                                        */
/* --------------------------------------------------------------------------------------------- */
static void _SSFNANDUTMarkUnread(void)
{
    SSFNANDSimCounters_t c0;
    SSFNANDSimCounters_t c1;
    SSFNANDGeometry_t geo;
    uint32_t total;
    uint32_t at;
    uint16_t block;
    uint16_t s;
    uint8_t how;
    bool isOK;

    for (how = 0; how < 4u; how++)
    {
        /* Sector 2 on a block with an image (how 1, 3), or with its commit in page 0 */
        _SSFNANDUTFresh();
        SSF_ASSERT(_SSFNANDUTProgram(2, 0, 10, 1));
        SSF_ASSERT(_SSFNANDUTProgram(4, 0, 10, 2));
        if ((how & 1u) != 0)
        {
            SSF_ASSERT(_SSFNANDUTMount());
            SSF_ASSERT(_SSFNANDUTProgram(2, 100, 10, 3));
            SSF_ASSERT(_ssfNANDUTNand.sector[2].commitPage == SSF_NAND_UT_P0_IMAGE);
        }
        SSF_ASSERT(_SSFNANDUTProgram(4, 100, 10, 4));
        block = _ssfNANDUTNand.sector[2].block;
        _SSFNANDUTBadReads(block, SSF_NAND_UT_READ_TRIES);
        if (how >= 2u)
        {
            /* Format: the block is erased with the rest, and no sector holds data after it */
            _SSFNANDUTGeo(&geo, NULL);
            SSFNANDUnmount(&_ssfNANDUTNand);
            SSF_ASSERT(SSFNANDFormat(&_ssfNANDUTNand, &_ssfNANDUTSim, &geo, _ssfNANDUTParts, 2));
            memset(_ssfNANDUTModel, 0xff, sizeof(_ssfNANDUTModel));
            SSF_ASSERT(_SSFNANDUTMount());
            _SSFNANDUTCheck();
            for (s = 0; s < SSF_NAND_UT_SECTORS; s++)
            { SSF_ASSERT(_ssfNANDUTNand.sector[s].block == SSF_NAND_UT_NONE); }
            continue;
        }
        SSF_ASSERT(_SSFNANDUTMount());
        SSF_ASSERT(_ssfNANDUTNand.blockState[block] == SSF_NAND_UT_STATE_ACTIVE);
        SSF_ASSERT(_ssfNANDUTNand.sector[2].block == block);
        if (how == 0)
        {
            /* The commit was the page: the sector reads false, and writes elsewhere go on */
            SSF_ASSERT(_SSFNANDUTReads(2, 0, 10) == false);
            SSF_ASSERT(_SSFNANDUTProgram(4, 200, 10, 5));
            SSF_ASSERT(_SSFNANDUTMount());
        }
        _SSFNANDUTCheck();
        SSF_ASSERT(_SSFNANDUTProgram(2, 300, 10, 6));
        _SSFNANDUTCheck();
    }

    /* A port read that fails, at each read of such a Mount and Format in turn: both fail, */
    /* and the Format erases nothing                                                       */
    for (how = 0; how < 2u; how++)
    {
        total = UINT32_MAX;
        for (at = UINT32_MAX; (at == UINT32_MAX) || (at < total); at++)
        {
            _SSFNANDUTFresh();
            SSF_ASSERT(_SSFNANDUTProgram(2, 0, 10, 1));
            _SSFNANDUTBadReads(_ssfNANDUTNand.sector[2].block, SSF_NAND_UT_READ_TRIES);
            SSFNANDSimGetCounters(&_ssfNANDUTSim, &c0);
            if (at != UINT32_MAX) SSFNANDSimReadFailAt(&_ssfNANDUTSim, at, 1);
            if (how == 0) isOK = _SSFNANDUTMount();
            else
            {
                _SSFNANDUTGeo(&geo, NULL);
                SSFNANDUnmount(&_ssfNANDUTNand);
                isOK = SSFNANDFormat(&_ssfNANDUTNand, &_ssfNANDUTSim, &geo, _ssfNANDUTParts, 2);
            }
            SSFNANDSimGetCounters(&_ssfNANDUTSim, &c1);
            SSFNANDSimReadFailAt(&_ssfNANDUTSim, 0, 0);

            /* The first run fails no read, and counts them */
            SSF_ASSERT(isOK == (at == UINT32_MAX));
            if (isOK) total = (uint32_t)(c1.reads - c0.reads);
            else SSF_ASSERT(c1.erases == c0.erases);
        }
        SSF_ASSERT(total > (SSF_NAND_UT_BLOCKS + SSF_NAND_UT_READ_TRIES));
    }

    /* The limit: the commit of an erased sector, alone in its block */
    _SSFNANDUTFresh();
    SSF_ASSERT(_SSFNANDUTProgram(2, 0, 10, 1));
    SSF_ASSERT(_SSFNANDUTErase(2));
    SSF_ASSERT(_SSFNANDUTProgram(4, 0, 10, 2));
    block = _ssfNANDUTNand.sector[2].block;
    _SSFNANDUTBadReads(block, SSF_NAND_UT_READ_TRIES);
    SSF_ASSERT(_SSFNANDUTMount());
    SSF_ASSERT(_ssfNANDUTNand.blockState[block] == SSF_NAND_UT_STATE_BAD);
    SSF_ASSERT(_SSFNANDUTMount());
    SSF_ASSERT(_ssfNANDUTNand.sector[2].block == block);
    _SSFNANDUTCheck();
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests a sector's last log page that decayed past ECC with its header whole (A3-03). With */
/* a newer page in another sector it is no cut program: its bytes read false, now, after the     */
/* sector is rewritten and after a mount, until the sector is erased; the rest reads and the     */
/* layer goes on writing. As the newest page of all it cannot be told from a cut and is dropped. */
/* --------------------------------------------------------------------------------------------- */
static void _SSFNANDUTLastDecay(void)
{
    static const uint16_t lens[2] = { 10u, 300u };
    uint32_t end;
    uint16_t b;
    uint16_t pg;
    uint8_t i;
    uint8_t isNewest;

    for (i = 0; i < 2u; i++)
    {
        for (isNewest = 0; isNewest < 2u; isNewest++)
        {
            _SSFNANDUTFresh();
            end = 100u + lens[i];
            SSF_ASSERT(_SSFNANDUTProgram(2, 0, 10, 1));
            SSF_ASSERT(_SSFNANDUTProgram(2, 100, lens[i], 2));
            b = _ssfNANDUTNand.sector[2].block;
            pg = (uint16_t)(_ssfNANDUTNand.sector[2].nextPage - 1u);
            if (isNewest == 0) SSF_ASSERT(_SSFNANDUTProgram(4, 0, 10, 3));
            _SSFNANDUTDecay(b, pg, false);
            SSF_ASSERT(_SSFNANDUTMount());
            SSF_ASSERT(_SSFNANDUTReads(2, 0, 10));
            SSF_ASSERT(_SSFNANDUTSectorIs(4, _ssfNANDUTModel));
            if (isNewest != 0)
            {
                /* The declared limit: the record is dropped whole, as a cut program is */
                memset(&_ssfNANDUTModel[(2u * SSF_NAND_UT_P0_SIZE) + 100u], 0xff, lens[i]);
                _SSFNANDUTCheck();
                continue;
            }
            SSF_ASSERT(_SSFNANDUTReads(2, end - 1u, 1) == false);
            SSF_ASSERT(SSFNANDIsRemountNeeded(&_ssfNANDUTNand) == false);

            /* Other sectors are written, then this one: its rewrite keeps the bytes unreadable, */
            /* with the rest of their image page (ND17)                                          */
            SSF_ASSERT(_SSFNANDUTProgram(4, 20, 10, 4));
            SSF_ASSERT(_SSFNANDUTReads(2, end - 1u, 1) == false);
            SSF_ASSERT(_SSFNANDUTReads(2, 0, 10));
            SSF_ASSERT(_SSFNANDUTProgram(2, 500, 10, 5));
            SSF_ASSERT(_SSFNANDUTReads(2, end - 1u, 1) == false);
            SSF_ASSERT(_SSFNANDUTReads(2, 500, 10));
            SSF_ASSERT(_SSFNANDUTMount());
            SSF_ASSERT(_SSFNANDUTReads(2, end - 1u, 1) == false);
            SSF_ASSERT(_SSFNANDUTReads(2, 500, 10));
            SSF_ASSERT(_SSFNANDUTFailedBlocks() == 0);

            /* An erase clears it */
            SSF_ASSERT(_SSFNANDUTErase(2));
            SSF_ASSERT(_SSFNANDUTProgram(2, 100, lens[i], 6));
            _SSFNANDUTCheck();
        }
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests a second cut, at every op of the first program after a cut tore sector 2's last    */
/* page: the sector with the torn page is rewritten before any other takes a newer page, so the  */
/* next mount still takes the page for a cut program and the sector reads as before it (A3-03).  */
/* The second cut tears its op, or lets it land weak: only then may sector 4 read new (C9-16).   */
/* --------------------------------------------------------------------------------------------- */
static void _SSFNANDUTCutTwice(SSFNANDSimCut_t kind)
{
    uint32_t op;
    uint32_t landed = 0;
    uint16_t b;
    uint16_t pg;
    bool isDone = false;

    for (op = 0; isDone == false; op++)
    {
        SSF_ASSERT(op < 64u);
        _SSFNANDUTFresh();
        SSF_ASSERT(_SSFNANDUTProgram(2, 0, 10, 1));
        SSF_ASSERT(_SSFNANDUTProgram(0, 0, 10, 2));
        memcpy(_ssfNANDUTOld, _ssfNANDUTModel, sizeof(_ssfNANDUTOld));

        /* The cut page: its header landed whole, its payload did not */
        b = _ssfNANDUTNand.sector[2].block;
        pg = _ssfNANDUTNand.sector[2].nextPage;
        SSFNANDSimCutAt(&_ssfNANDUTSim, 0, SSF_NAND_SIM_CUT_MARGINAL);
        SSF_ASSERT(_SSFNANDUTProgram(2, 100, 10, 3) == false);
        memcpy(_ssfNANDUTModel, _ssfNANDUTOld, sizeof(_ssfNANDUTModel));
        SSFNANDSimPowerOn(&_ssfNANDUTSim);
        _SSFNANDUTDecay(b, pg, false);
        SSF_ASSERT(_SSFNANDUTMount());
        SSF_ASSERT(_SSFNANDUTSectorIs(2, _ssfNANDUTModel));

        SSFNANDSimCutAt(&_ssfNANDUTSim, op, kind);
        isDone = _SSFNANDUTProgram(4, 0, 10, 4);
        if (isDone)
        {
            SSF_ASSERT(_ssfNANDUTSim.isPoweredOff == false);
            SSFNANDSimCutAt(&_ssfNANDUTSim, UINT32_MAX, SSF_NAND_SIM_CUT_CLEAN);
            _SSFNANDUTCheck();
            continue;
        }
        SSFNANDSimPowerOn(&_ssfNANDUTSim);
        SSF_ASSERT(_SSFNANDUTMount());
        SSF_ASSERT(_SSFNANDUTSectorIs(0, _ssfNANDUTModel));
        SSF_ASSERT(_SSFNANDUTSectorIs(2, _ssfNANDUTModel));
        if (_SSFNANDUTSectorIs(4, _ssfNANDUTModel) == false)
        {
            _SSFNANDUTFill(4);
            memcpy(&_ssfNANDUTModel[SSF_NAND_UT_P0_SECTORS * SSF_NAND_UT_P0_SIZE],
                   _ssfNANDUTData, 10);
            landed++;
        }
        _SSFNANDUTCheck();
        SSF_ASSERT(_SSFNANDUTProgram(2, 100, 10, 5));
        _SSFNANDUTCheck();
    }
    SSF_ASSERT(op > 4u);
    SSF_ASSERT((landed > 0) == (kind == SSF_NAND_SIM_CUT_MARGINAL));
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests a cut log page that reads good at a mount, where the newest page is its own, and a */
/* second cut in the first write after it (C3-09). Sector 1's commit does not read once at that  */
/* mount, so sector 1 is rewritten before sector 2, and the second cut can leave sector 1's new  */
/* commit as the newest page while sector 2 still ends in the cut page. That page then reads     */
/* uncorrectable with its header whole (isGone) or good: the mount takes it for a cut program's  */
/* or rewrites its sector before the next write; it is never a page that decayed, whose bytes    */
/* would read false, nor one that is left to fail later.                                         */
/* --------------------------------------------------------------------------------------------- */
static void _SSFNANDUTNewestDue(bool isGone)
{
    SSFNANDSimCounters_t c0;
    SSFNANDSimCounters_t c1;
    uint32_t reads;
    uint32_t at;
    uint32_t cutAt;
    uint16_t block;
    uint16_t page;
    uint16_t runs = 0;
    uint16_t dues = 0;
    bool isDone;

    /* The reads of the first mount, for the one that makes sector 1 weak */
    _SSFNANDUTFresh();
    SSF_ASSERT(_SSFNANDUTProgram(1, 0, 10, 1));
    SSF_ASSERT(_SSFNANDUTProgram(2, 0, 10, 2));
    SSFNANDSimGetCounters(&_ssfNANDUTSim, &c0);
    SSF_ASSERT(_SSFNANDUTMount());
    SSFNANDSimGetCounters(&_ssfNANDUTSim, &c1);
    reads = (uint32_t)(c1.reads - c0.reads) + 4u;
    for (at = 0; at < reads; at++)
    {
        isDone = false;
        for (cutAt = 0; isDone == false; cutAt++)
        {
            SSF_ASSERT(cutAt < 64u);
            _SSFNANDUTFresh();
            SSF_ASSERT(_SSFNANDUTProgram(1, 0, 10, 1));
            SSF_ASSERT(_SSFNANDUTErase(1));
            SSF_ASSERT(_SSFNANDUTProgram(2, 0, 10, 2));
            SSF_ASSERT(_SSFNANDUTProgram(4, 0, 10, 3));
            SSF_ASSERT(_SSFNANDUTProgram(2, 50, 10, 4));
            memcpy(_ssfNANDUTOld, _ssfNANDUTModel, sizeof(_ssfNANDUTOld));

            /* The first cut: the page lands and reads good */
            block = _ssfNANDUTNand.sector[2].block;
            page = _ssfNANDUTNand.sector[2].nextPage;
            SSFNANDSimCutAt(&_ssfNANDUTSim, 0, SSF_NAND_SIM_CUT_MARGINAL);
            SSF_ASSERT(_SSFNANDUTProgram(2, 100, 10, 5) == false);
            SSFNANDSimPowerOn(&_ssfNANDUTSim);
            _SSFNANDUTFill(5);
            memcpy(_ssfNANDUTNew, _ssfNANDUTOld, sizeof(_ssfNANDUTNew));
            memcpy(&_ssfNANDUTNew[(2u * SSF_NAND_UT_P0_SIZE) + 100u], _ssfNANDUTData, 10);

            /* One read of the mount does not correct: is it the one of sector 1's commit that */
            /* makes sector 1 weak, with the newest page in sector 2?                          */
            SSFNANDSimReadEccFailAt(&_ssfNANDUTSim, at, SSF_NAND_UT_READ_TRIES);
            SSF_ASSERT(_SSFNANDUTMount());
            SSFNANDSimDisarm(&_ssfNANDUTSim);
            if (((_ssfNANDUTNand.sector[1].flags &
                  (SSF_NAND_UT_SECTOR_WEAK | SSF_NAND_UT_SECTOR_NEWEST)) !=
                 SSF_NAND_UT_SECTOR_WEAK) ||
                ((_ssfNANDUTNand.sector[2].flags & SSF_NAND_UT_SECTOR_NEWEST) == 0) ||
                (_ssfNANDUTNand.sector[2].block != block) ||
                (_SSFNANDUTSectorIs(2, _ssfNANDUTNew) == false)) break;

            /* The second cut, at each op of the first write, and the page reads bad or good */
            SSFNANDSimCutAt(&_ssfNANDUTSim, cutAt, SSF_NAND_SIM_CUT_TORN);
            isDone = _SSFNANDUTProgram(4, 100, 10, 6);
            if (isDone)
            {
                SSFNANDSimCutAt(&_ssfNANDUTSim, UINT32_MAX, SSF_NAND_SIM_CUT_CLEAN);
                continue;
            }
            SSFNANDSimPowerOn(&_ssfNANDUTSim);
            runs++;
            if (isGone && (_ssfNANDUTNand.sector[2].block == block))
            { _SSFNANDUTDecay(block, page, false); }
            SSF_ASSERT(_SSFNANDUTMount());

            /* The cut program is there or not, whole; a sector still on the page is due */
            SSF_ASSERT(_SSFNANDUTSectorIs(2, _ssfNANDUTOld) ||
                       _SSFNANDUTSectorIs(2, _ssfNANDUTNew));
            if (_SSFNANDUTSectorIs(2, _ssfNANDUTNew))
            { memcpy(_ssfNANDUTModel, _ssfNANDUTNew, sizeof(_ssfNANDUTModel)); }
            if (_ssfNANDUTNand.sector[2].block == block)
            {
                dues++;
                SSF_ASSERT((_ssfNANDUTNand.sector[2].flags & SSF_NAND_UT_SECTOR_WEAK) != 0);
            }
            SSF_ASSERT(_SSFNANDUTSectorIs(1, _ssfNANDUTModel));
            SSF_ASSERT(_SSFNANDUTSectorIs(4, _ssfNANDUTModel));
            SSF_ASSERT(_SSFNANDUTProgram(4, 200, 10, 7));
            SSF_ASSERT(_ssfNANDUTNand.sector[2].flags == 0);
            _SSFNANDUTCheck();
            SSFNANDSimAge(&_ssfNANDUTSim);
            _SSFNANDUTCheck();
        }
    }
    SSF_ASSERT((runs > 4u) && (dues > 1u));
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests a cut log page that a mount reads erased and a later one reads uncorrectable with  */
/* its header whole (C3-02): it is a cut program's still, not a page that decayed. Its bytes     */
/* read erased, as the mount that did not see it showed them, its sector is rewritten before the */
/* next write, and every sector takes writes and erases.                                         */
/* --------------------------------------------------------------------------------------------- */
static void _SSFNANDUTHiddenTorn(void)
{
    uint16_t block;
    uint16_t page;

    _SSFNANDUTFresh();
    SSF_ASSERT(_SSFNANDUTProgram(2, 0, 10, 1));
    SSF_ASSERT(_SSFNANDUTProgram(4, 0, 10, 1));
    block = _ssfNANDUTNand.sector[2].block;
    page = _ssfNANDUTNand.sector[2].nextPage;
    SSFNANDSimCutAt(&_ssfNANDUTSim, 0, SSF_NAND_SIM_CUT_MARGINAL);
    SSF_ASSERT(_SSFNANDUTProgram(2, 100, 50, 2) == false);
    SSFNANDSimPowerOn(&_ssfNANDUTSim);

    /* The session that does not see the page writes to another sector */
    SSFNANDSimReadFaultAt(&_ssfNANDUTSim, block, page, SSF_NAND_SIM_READ_FAULT_ERASED,
                          UINT32_MAX);
    SSF_ASSERT(_SSFNANDUTMount());
    SSF_ASSERT(_SSFNANDUTSectorIs(2, _ssfNANDUTModel));
    SSF_ASSERT(_SSFNANDUTProgram(4, 100, 10, 3));
    SSF_ASSERT((_ssfNANDUTNand.sector[2].block == block) &&
               (_ssfNANDUTNand.sector[2].nextPage == page));

    /* From now on the page reads uncorrectable, a header copy whole, below the newest page */
    SSFNANDSimReadFaultAt(&_ssfNANDUTSim, block, page, SSF_NAND_SIM_READ_FAULT_ERASED, 0);
    _SSFNANDUTDecay(block, page, false);
    SSF_ASSERT(_SSFNANDUTMount());
    SSF_ASSERT((_ssfNANDUTNand.sector[2].block == block) &&
               (_ssfNANDUTNand.sector[2].nextPage == (page + 1u)) &&
               (_ssfNANDUTNand.logLen[2][page] == 0));
    SSF_ASSERT(_SSFNANDUTSectorIs(2, _ssfNANDUTModel));

    /* The first write moves the sector off the page; nothing asks for a new mount */
    SSF_ASSERT(_SSFNANDUTProgram(4, 300, 10, 9));
    SSF_ASSERT(SSFNANDIsRemountNeeded(&_ssfNANDUTNand) == false);
    SSF_ASSERT(_ssfNANDUTNand.sector[2].block != block);
    SSF_ASSERT(_SSFNANDUTProgram(2, 100, 50, 10));
    SSF_ASSERT(_SSFNANDUTErase(3));
    _SSFNANDUTCheck();
    SSF_ASSERT(_SSFNANDUTErase(2));
    _SSFNANDUTCheck();
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests a sector whose last log page decayed with its header whole, and whose rewrite a    */
/* cut then stops, at each NAND op in turn (C3-05). A cut at the commit leaves the sector to be  */
/* rewritten before the next write, with a record that does not read: it is rewritten as any     */
/* sector that lost a log page is, the bytes stay unreadable, and no new mount is asked for.     */
/* Every sector takes writes after, and an erase clears the lost bytes.                          */
/* --------------------------------------------------------------------------------------------- */
static void _SSFNANDUTLastDecayCut(void)
{
    uint32_t op;
    uint16_t b;
    uint16_t pg;
    uint16_t kept = 0;
    bool isDone = false;
    bool isWeak;

    for (op = 0; isDone == false; op++)
    {
        SSF_ASSERT(op < 64u);
        _SSFNANDUTFresh();
        SSF_ASSERT(_SSFNANDUTProgram(2, 0, 10, 1));
        SSF_ASSERT(_SSFNANDUTProgram(2, 100, 20, 2));
        b = _ssfNANDUTNand.sector[2].block;
        pg = (uint16_t)(_ssfNANDUTNand.sector[2].nextPage - 1u);
        SSF_ASSERT(_SSFNANDUTProgram(4, 0, 10, 3));
        _SSFNANDUTDecay(b, pg, false);
        SSF_ASSERT(_SSFNANDUTMount());
        SSF_ASSERT(_SSFNANDUTReads(2, 0, 10));
        SSF_ASSERT(_SSFNANDUTReads(2, 100, 20) == false);
        SSF_ASSERT(_SSFNANDUTProgram(4, 20, 10, 4));

        /* The sector's own program rewrites it: cut */
        SSFNANDSimCutAt(&_ssfNANDUTSim, op, SSF_NAND_SIM_CUT_TORN);
        isDone = _SSFNANDUTProgram(2, 500, 10, 5);
        if (isDone) SSFNANDSimDisarm(&_ssfNANDUTSim);
        else SSFNANDSimPowerOn(&_ssfNANDUTSim);
        SSF_ASSERT(_SSFNANDUTMount());
        isWeak = (_ssfNANDUTNand.sector[2].block == b) &&
                 ((_ssfNANDUTNand.sector[2].flags & SSF_NAND_UT_SECTOR_WEAK) != 0);
        if (isWeak) kept++;
        SSF_ASSERT(_SSFNANDUTReads(2, 100, 20) == false);

        /* Writes go on, in other sectors and, once erased, in this one */
        SSF_ASSERT(_SSFNANDUTProgram(4, 40, 10, 6));
        SSF_ASSERT(_SSFNANDUTProgram(0, 0, 10, 7));
        SSF_ASSERT(SSFNANDIsRemountNeeded(&_ssfNANDUTNand) == false);
        SSF_ASSERT((isWeak == false) || (_ssfNANDUTNand.sector[2].block != b));
        SSF_ASSERT(_SSFNANDUTReads(2, 100, 20) == false);
        SSF_ASSERT(_SSFNANDUTSectorIs(4, _ssfNANDUTModel));
        SSF_ASSERT(_SSFNANDUTMount());
        SSF_ASSERT(_SSFNANDUTReads(2, 100, 20) == false);
        SSF_ASSERT(_SSFNANDUTErase(2));
        SSF_ASSERT(_SSFNANDUTProgram(2, 100, 20, 8));
        _SSFNANDUTCheck();
    }
    SSF_ASSERT(kept > 0);
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests a cut log page that changes between the reads of one mount (C3-20): it reads       */
/* uncorrectable for the first reads reads of the mount, then good. Mount decides once what the  */
/* page is. What the mount shows of its sector stands: after a write to another sector that was  */
/* acknowledged, a new mount and an aged device show the same.                                   */
/* --------------------------------------------------------------------------------------------- */
static void _SSFNANDUTMountFlickerRun(uint32_t reads)
{
    uint16_t block;
    uint16_t page;
    bool isThere;

    _SSFNANDUTFresh();
    SSF_ASSERT(_SSFNANDUTProgram(2, 0, 10, 1));
    SSF_ASSERT(_SSFNANDUTProgram(4, 0, 10, 1));
    block = _ssfNANDUTNand.sector[2].block;
    page = _ssfNANDUTNand.sector[2].nextPage;
    SSFNANDSimCutAt(&_ssfNANDUTSim, 0, SSF_NAND_SIM_CUT_MARGINAL);
    SSF_ASSERT(_SSFNANDUTProgram(2, 100, 50, 2) == false);
    SSFNANDSimPowerOn(&_ssfNANDUTSim);
    SSFNANDSimReadFaultAt(&_ssfNANDUTSim, block, page, SSF_NAND_SIM_READ_FAULT_ECC, reads);
    SSF_ASSERT(_SSFNANDUTMount());

    /* The cut program is there, or it is not */
    isThere = (_SSFNANDUTSectorIs(2, _ssfNANDUTModel) == false);
    if (isThere)
    {
        _SSFNANDUTFill(2);
        memcpy(&_ssfNANDUTModel[(2u * SSF_NAND_UT_P0_SIZE) + 100u], _ssfNANDUTData, 50);
        SSF_ASSERT(_SSFNANDUTSectorIs(2, _ssfNANDUTModel));
    }
    SSFNANDSimDisarm(&_ssfNANDUTSim);

    /* The first write moves the sector off the page, whichever it was */
    SSF_ASSERT(_SSFNANDUTProgram(4, 100, 10, 3));
    SSF_ASSERT(_ssfNANDUTNand.sector[2].block != block);
    _SSFNANDUTCheck();
    SSFNANDSimAge(&_ssfNANDUTSim);
    _SSFNANDUTCheck();
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests a cut log page that reads good at a mount but for one read of it, both tries, at   */
/* each page read of the mount in turn (C3-20): whatever the mount made of the page, its sector  */
/* is rewritten before the next write.                                                           */
/* --------------------------------------------------------------------------------------------- */
static void _SSFNANDUTMountFlicker(void)
{
    SSFNANDSimCounters_t c0;
    SSFNANDSimCounters_t c1;
    uint32_t reads;
    uint32_t at;
    uint16_t block;
    uint16_t runs = 0;
    uint16_t s;

    for (reads = 1; reads <= 12u; reads++) _SSFNANDUTMountFlickerRun(reads);

    _SSFNANDUTLastCutSetup(false, 50);
    SSFNANDSimGetCounters(&_ssfNANDUTSim, &c0);
    SSF_ASSERT(_SSFNANDUTMount());
    SSFNANDSimGetCounters(&_ssfNANDUTSim, &c1);
    for (at = 0; at < (c1.reads - c0.reads); at++)
    {
        /* The model holds the data from before the cut: is the cut program there too? */
        _SSFNANDUTLastCutSetup(false, 50);
        block = _ssfNANDUTNand.sector[2].block;
        SSFNANDSimReadEccFailAt(&_ssfNANDUTSim, at, SSF_NAND_UT_READ_TRIES);
        SSF_ASSERT(_SSFNANDUTMount());
        SSFNANDSimDisarm(&_ssfNANDUTSim);

        /* A read that lost a commit for the mount, as two bad reads of its page do (the */
        /* sector then reads false, or from the block before), or that lost a log page   */
        /* below the last, is not of the cut page                                        */
        for (s = 0; s < SSF_NAND_UT_SECTORS; s++)
        { if ((s != 2u) && (_SSFNANDUTSectorIs(s, _ssfNANDUTModel) == false)) break; }
        if ((s < SSF_NAND_UT_SECTORS) || (_ssfNANDUTNand.sector[2].block != block) ||
            ((_ssfNANDUTNand.sector[2].flags &
              (SSF_NAND_UT_SECTOR_LOST | SSF_NAND_UT_SECTOR_DECAYED)) != 0)) continue;
        runs++;
        if (_SSFNANDUTSectorIs(2, _ssfNANDUTModel) == false)
        {
            _SSFNANDUTFill(4);
            memcpy(&_ssfNANDUTModel[(2u * SSF_NAND_UT_P0_SIZE) + 300u], _ssfNANDUTData, 50);
            SSF_ASSERT(_SSFNANDUTSectorIs(2, _ssfNANDUTModel));
        }
        SSF_ASSERT(_SSFNANDUTProgram(0, 0, 10, 7));
        SSF_ASSERT(_ssfNANDUTNand.sector[2].block != block);
        _SSFNANDUTCheck();
        SSFNANDSimAge(&_ssfNANDUTSim);
        _SSFNANDUTCheck();
    }
    SSF_ASSERT(runs > 4u);
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests reads while the port does not answer (A8-03): once a read has failed at the port,  */
/* a sector with no block and one just erased, which need no page, read false too, so an upper   */
/* volume does not take the device for answering. When it answers again every sector reads.      */
/* --------------------------------------------------------------------------------------------- */
static void _SSFNANDUTPortDown(void)
{
    _SSFNANDUTFresh();
    SSF_ASSERT(_SSFNANDUTProgram(0, 0, 10, 1));
    SSF_ASSERT(_SSFNANDUTProgram(1, 0, 10, 2));
    SSF_ASSERT(_SSFNANDUTErase(1));
    SSF_ASSERT(_SSFNANDUTMount());
    SSF_ASSERT(_SSFNANDUTReads(3, 0, 10));
    SSF_ASSERT(_SSFNANDUTReads(1, 0, 10));

    SSFNANDSimReadFailAt(&_ssfNANDUTSim, 0, UINT32_MAX);
    SSF_ASSERT(_SSFNANDUTReads(0, 0, 10) == false);
    SSF_ASSERT(_SSFNANDUTReads(3, 0, 10) == false);
    SSF_ASSERT(_SSFNANDUTReads(1, 0, 10) == false);
    SSF_ASSERT(_SSFNANDUTReads(5, 0, 10) == false);
    SSF_ASSERT(_SSFNANDUTReads(0, 0, 10) == false);

    SSFNANDSimReadFailAt(&_ssfNANDUTSim, 0, 0);
    SSF_ASSERT(_SSFNANDUTReads(3, 0, 10));
    SSF_ASSERT(_ssfNANDUTNand.isPortDown == false);
    SSF_ASSERT(_SSFNANDUTReads(1, 0, 10));
    SSF_ASSERT(_SSFNANDUTReads(0, 0, 10));
    SSF_ASSERT(_SSFNANDUTFailedBlocks() == 0);
    _SSFNANDUTCheck();
    SSF_ASSERT(_SSFNANDUTProgram(3, 0, 10, 3));
    _SSFNANDUTCheck();
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests the wear spread over reboots with the task pumped (A3-05): a block erased ahead    */
/* and not yet used has no count at the next mount; it is not taken as the least worn block,     */
/* so the same few blocks are not erased at every boot. It takes the lowest count read, so the   */
/* spread depends on SSF_NAND_PRE_ERASED, and 3 is the most uneven: over runs of 4,000 to 40,000 */
/* steps the most worn block settles at 1.4 times the mean at 2, at 1.49 at 3 and at 1.42 at 4   */
/* (1.7, 1.75 and 1.6 with a count of 0). Fewer than 12,000 steps have not settled (C9-05).      */
/* --------------------------------------------------------------------------------------------- */
static void _SSFNANDUTRebootWear(void)
{
    uint32_t step;
    uint32_t r = 4321u;
    uint32_t maxCount = 0;
    uint64_t total = 0;
    uint16_t s;
    uint16_t b;

    _SSFNANDUTFresh();
    for (step = 0; step < 12000u; step++)
    {
        r = (r * 1103515245u) + 12345u;
        s = (uint16_t)((r >> 16) % SSF_NAND_UT_SECTORS);
        _SSFNANDUTAppend(s, 20u + ((r >> 4) % 40u), (uint8_t)step);
        (void)SSFNANDTask(&_ssfNANDUTNand);
        if ((step % 20u) == 19u) SSF_ASSERT(_SSFNANDUTMount());
    }
    _SSFNANDUTCheck();
    for (b = 0; b < SSF_NAND_UT_BLOCKS; b++)
    {
        total += _ssfNANDUTEraseCounts[b];
        if (_ssfNANDUTEraseCounts[b] > maxCount) maxCount = _ssfNANDUTEraseCounts[b];
    }
    /* The most worn block is within half again of the mean */
    SSF_ASSERT(((uint64_t)maxCount * SSF_NAND_UT_BLOCKS * 2u) <= (total * 3u));
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests a compaction's commit, cut, that reads bad at one mount and good at the next       */
/* (F2-03): its block is not erased before the sector has a newer commit, as a cut in that erase */
/* could leave the commit over image pages that are gone, and it never beats a newer program.    */
/* --------------------------------------------------------------------------------------------- */
static void _SSFNANDUTCommitReturns(void)
{
    static uint8_t landed[SSF_NAND_UT_MODEL_SIZE];
    uint8_t seed[SSF_PRNG_ENTROPY_SIZE];
    uint32_t cutAt;
    uint16_t taken;
    uint16_t b;
    uint8_t n;
    uint8_t s;
    bool isDone;

    memset(seed, 0, sizeof(seed));
    for (s = 0; s < 2u; s++)
    {
        /* Cut each operation of the next program, to the sector itself or to another */
        isDone = false;
        for (cutAt = 0; isDone == false; cutAt++)
        {
            for (n = 0; n < 32u; n++)
            {
                _SSFNANDUTFresh();
                seed[0] = n;
                SSFNANDSimSetSeed(&_ssfNANDUTSim, seed, sizeof(seed));
                SSF_ASSERT(_SSFNANDUTProgram(0, 0, 500, 1));
                SSF_ASSERT(_SSFNANDUTProgram(1, 0, 500, 4));
                SSF_ASSERT(_SSFNANDUTMount());

                /* Sector 1 is rewritten by its program, then sector 0 compacts and is cut */
                SSF_ASSERT(_SSFNANDUTProgram(1, 500, 10, 5));
                SSFNANDSimCutAt(&_ssfNANDUTSim, SSF_NAND_UT_P0_IMAGE + 1u,
                                SSF_NAND_SIM_CUT_MARGINAL);
                SSF_ASSERT(_SSFNANDUTProgram(0, 500, 100, 2) == false);
                SSFNANDSimPowerOn(&_ssfNANDUTSim);
                memcpy(landed, _ssfNANDUTModel, sizeof(landed));
                memcpy(&landed[500], _ssfNANDUTData, 100);
                for (taken = 0; taken < SSF_NAND_UT_BLOCKS; taken++)
                {
                    if ((_ssfNANDUTNand.blockState[taken] == SSF_NAND_UT_STATE_LANDED) &&
                        (_ssfNANDUTNand.blockSector[taken] == 0)) break;
                }
                SSF_ASSERT(taken < SSF_NAND_UT_BLOCKS);

                /* The commit reads bad, or as erased, at this mount only */
                if ((n & 1u) == 0) _SSFNANDUTDecay(taken, SSF_NAND_UT_P0_IMAGE, true);
                SSFNANDSimReadFaultAt(&_ssfNANDUTSim, taken, SSF_NAND_UT_P0_IMAGE,
                                      ((n & 1u) == 0) ? SSF_NAND_SIM_READ_FAULT_ECC :
                                      SSF_NAND_SIM_READ_FAULT_ERASED, UINT32_MAX);
                SSF_ASSERT(_SSFNANDUTMount());
                SSF_ASSERT(_SSFNANDUTSectorIs(0, _ssfNANDUTModel));
                SSFNANDSimReadFaultAt(&_ssfNANDUTSim, taken, SSF_NAND_UT_P0_IMAGE,
                                      SSF_NAND_SIM_READ_FAULT_ECC, 0);

                /* Every other block more worn, so wear alone would pick it */
                for (b = 0; b < SSF_NAND_UT_BLOCKS; b++)
                { if (b != taken) _ssfNANDUTNand.eraseCount[b] += 100u; }
                SSFNANDSimCutAt(&_ssfNANDUTSim, cutAt, SSF_NAND_SIM_CUT_TORN);
                if (_SSFNANDUTProgram(s, 700, 50, 3))
                {
                    /* Done: a commit that reads again is older than what was written since */
                    isDone = true;
                    SSF_ASSERT(_SSFNANDUTMount());
                    if (s == 0) _SSFNANDUTCheck();
                }
                SSFNANDSimPowerOn(&_ssfNANDUTSim);
                SSF_ASSERT(_SSFNANDUTMount());

                /* Cut, the sector is as before the lost program or, if it returned, with it */
                SSF_ASSERT(_SSFNANDUTSectorIs(0, _ssfNANDUTModel) ||
                           ((isDone == false) && _SSFNANDUTSectorIs(0, landed)));
                SSF_ASSERT(_SSFNANDUTSectorIs(1, _ssfNANDUTModel));
            }
        }
        SSF_ASSERT(cutAt > (SSF_NAND_UT_P0_IMAGE + 2u));
    }

    /* A block whose compaction was cut before its commit is kept too, and its sector is */
    /* rewritten by the first write: the compaction may have been the rewrite of a page  */
    /* that a cut left, and that reads erased now (C3-20)                                */
    _SSFNANDUTFresh();
    SSF_ASSERT(_SSFNANDUTProgram(0, 0, 500, 1));
    SSF_ASSERT(_SSFNANDUTMount());
    SSFNANDSimCutAt(&_ssfNANDUTSim, SSF_NAND_UT_P0_IMAGE - 1u, SSF_NAND_SIM_CUT_MARGINAL);
    SSF_ASSERT(_SSFNANDUTProgram(0, 500, 100, 2) == false);
    SSFNANDSimPowerOn(&_ssfNANDUTSim);
    SSF_ASSERT(_SSFNANDUTMount());
    for (taken = 0; _ssfNANDUTNand.blockState[taken] != SSF_NAND_UT_STATE_LANDED; taken++)
    { SSF_ASSERT(taken < (SSF_NAND_UT_BLOCKS - 1u)); }
    SSF_ASSERT(_ssfNANDUTNand.blockSector[taken] == 0);
    SSF_ASSERT((_ssfNANDUTNand.sector[0].flags & SSF_NAND_UT_SECTOR_WEAK) != 0);
    _SSFNANDUTCheck();
    b = _ssfNANDUTNand.sector[0].block;
    SSF_ASSERT(_SSFNANDUTProgram(1, 0, 10, 3));
    SSF_ASSERT(_ssfNANDUTNand.sector[0].block != b);
    for (b = 0; b < SSF_NAND_UT_BLOCKS; b++)
    { SSF_ASSERT(_ssfNANDUTNand.blockState[b] != SSF_NAND_UT_STATE_LANDED); }
    _SSFNANDUTCheck();

    /* So is one with a bad commit once its sector has a newer one */
    _SSFNANDUTFresh();
    SSF_ASSERT(_SSFNANDUTProgram(0, 0, 500, 1));
    SSF_ASSERT(_SSFNANDUTMount());
    SSFNANDSimCutAt(&_ssfNANDUTSim, SSF_NAND_UT_P0_IMAGE + 1u, SSF_NAND_SIM_CUT_TORN);
    SSF_ASSERT(_SSFNANDUTProgram(0, 500, 100, 2) == false);
    SSFNANDSimPowerOn(&_ssfNANDUTSim);
    SSF_ASSERT(_SSFNANDUTMount());
    for (taken = 0; _ssfNANDUTNand.blockState[taken] != SSF_NAND_UT_STATE_LANDED; taken++)
    { SSF_ASSERT(taken < (SSF_NAND_UT_BLOCKS - 1u)); }
    _ssfNANDUTNand.eraseCount[taken] += 100u;     /* So that nothing takes it once it is free */
    SSF_ASSERT(_SSFNANDUTProgram(1, 0, 10, 3));   /* Any write rewrites sector 0 first */
    SSF_ASSERT(_ssfNANDUTNand.blockState[taken] == SSF_NAND_UT_STATE_GARBAGE);
    SSF_ASSERT(_SSFNANDUTMount());
    SSF_ASSERT(_ssfNANDUTNand.blockState[taken] == SSF_NAND_UT_STATE_GARBAGE);
    _SSFNANDUTCheck();
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests a compaction's cut commit of sector 1 that reads bad at one mount, good at the     */
/* next and bad again, with the newest readable page in sector 0, and a second cut at each op of */
/* the first write between (A3-06): what a mount showed of sector 1, with a write acknowledged   */
/* after it, stays. The sector with the cut commit is rewritten before the one with the newest   */
/* page, so a second cut leaves it still marked for its rewrite.                                 */
/* --------------------------------------------------------------------------------------------- */
static void _SSFNANDUTFirmOrder(void)
{
    static uint8_t landed[SSF_NAND_UT_MODEL_SIZE];
    static uint8_t shown[SSF_NAND_UT_MODEL_SIZE];
    uint8_t saved[SSF_NAND_UT_PAGE + SSF_NAND_UT_SPARE];
    uint32_t cutAt;
    uint16_t taken;
    uint8_t s;
    bool isDone;

    for (s = 0; s < 2u; s++)
    {
        isDone = false;
        for (cutAt = 0; isDone == false; cutAt++)
        {
            _SSFNANDUTFresh();
            SSF_ASSERT(_SSFNANDUTProgram(1, 0, 500, 4));
            SSF_ASSERT(_SSFNANDUTProgram(0, 0, 500, 1));
            SSF_ASSERT(_SSFNANDUTMount());

            /* Sector 0 is rewritten by its program, then sector 1 compacts and is cut */
            SSF_ASSERT(_SSFNANDUTProgram(0, 500, 10, 5));
            SSFNANDSimCutAt(&_ssfNANDUTSim, SSF_NAND_UT_P0_IMAGE + 1u, SSF_NAND_SIM_CUT_MARGINAL);
            SSF_ASSERT(_SSFNANDUTProgram(1, 500, 100, 2) == false);
            SSFNANDSimPowerOn(&_ssfNANDUTSim);
            memcpy(landed, _ssfNANDUTModel, sizeof(landed));
            memcpy(&landed[SSF_NAND_UT_P0_SIZE + 500u], _ssfNANDUTData, 100);
            for (taken = 0; taken < SSF_NAND_UT_BLOCKS; taken++)
            {
                if ((_ssfNANDUTNand.blockState[taken] == SSF_NAND_UT_STATE_LANDED) &&
                    (_ssfNANDUTNand.blockSector[taken] == 1u)) break;
            }
            SSF_ASSERT(taken < SSF_NAND_UT_BLOCKS);

            /* The commit reads bad at this mount */
            SSF_ASSERT(_SSFNANDUTPageGet(taken, SSF_NAND_UT_P0_IMAGE, saved));
            _SSFNANDUTDecay(taken, SSF_NAND_UT_P0_IMAGE, true);
            SSF_ASSERT(_SSFNANDUTMount());
            SSF_ASSERT(_SSFNANDUTSectorIs(1, _ssfNANDUTModel));

            /* The first write is cut, and the commit reads good at the mount after it */
            SSFNANDSimCutAt(&_ssfNANDUTSim, cutAt, SSF_NAND_SIM_CUT_TORN);
            if (_SSFNANDUTProgram(s, 700, 50, 3)) { isDone = true; continue; }
            SSFNANDSimPowerOn(&_ssfNANDUTSim);
            SSFNANDSimReadFaultAt(&_ssfNANDUTSim, taken, SSF_NAND_UT_P0_IMAGE,
                                  SSF_NAND_SIM_READ_FAULT_ECC, 0);
            SSF_ASSERT(_SSFNANDUTMount());
            memcpy(shown, _ssfNANDUTModel, sizeof(shown));
            if (_SSFNANDUTSectorIs(1, landed)) memcpy(shown, landed, sizeof(shown));
            if (s == 1u) memcpy(&shown[SSF_NAND_UT_P0_SIZE + 700u],
                                &_ssfNANDUTModel[SSF_NAND_UT_P0_SIZE + 700u], 50);
            if (_SSFNANDUTSectorIs(1, shown) == false) continue;   /* The cut write's own bytes */

            /* A write is acknowledged, the commit reads bad again: sector 1 is as shown */
            SSF_ASSERT(_SSFNANDUTProgram(0, 800, 20, 6));
            if (_SSFNANDUTPageIs(taken, SSF_NAND_UT_P0_IMAGE, saved))   /* Not erased since */
            { _SSFNANDUTDecay(taken, SSF_NAND_UT_P0_IMAGE, true); }
            SSF_ASSERT(_SSFNANDUTMount());
            SSF_ASSERT(_SSFNANDUTSectorIs(1, shown));
        }
        SSF_ASSERT(cutAt > (SSF_NAND_UT_P0_IMAGE + 2u));
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests the commit of an upper erase, cut, that reads bad at one mount and good at a later */
/* one (A3-07), with its header lost (how 0: the sector is not known) or whole (how 1): once a   */
/* write to another sector has returned, the sector never reads erased. A cut in that write may  */
/* leave it erased, as the erase was begun.                                                      */
/* --------------------------------------------------------------------------------------------- */
static void _SSFNANDUTEraseCommitReturns(void)
{
    static uint8_t before[SSF_NAND_UT_MODEL_SIZE];
    static uint8_t erased[SSF_NAND_UT_MODEL_SIZE];
    uint32_t cutAt;
    uint16_t taken;
    uint16_t b;
    uint8_t how;
    bool isDone;

    for (how = 0; how < 2u; how++)
    {
        isDone = false;
        for (cutAt = 0; isDone == false; cutAt++)
        {
            _SSFNANDUTFresh();
            SSF_ASSERT(_SSFNANDUTProgram(0, 0, 500, 1));
            SSF_ASSERT(_SSFNANDUTProgram(1, 0, 500, 4));
            SSF_ASSERT(_SSFNANDUTMount());
            SSF_ASSERT(_SSFNANDUTProgram(1, 500, 10, 5));
            memcpy(before, _ssfNANDUTModel, sizeof(before));

            /* The erase's commit lands in block taken, and reads bad at the next mount: the */
            /* sector is as before the erase                                                 */
            SSF_ASSERT(_SSFNANDUTErase(0));
            memcpy(erased, _ssfNANDUTModel, sizeof(erased));
            memcpy(_ssfNANDUTModel, before, sizeof(before));
            taken = _ssfNANDUTNand.sector[0].block;
            _SSFNANDUTDecay(taken, 0, (how == 0u));
            SSF_ASSERT(_SSFNANDUTMount());
            SSF_ASSERT(_SSFNANDUTSectorIs(0, before));
            SSF_ASSERT(_ssfNANDUTNand.sector[0].block != taken);
            /* From here on it reads good */
            SSFNANDSimReadFaultAt(&_ssfNANDUTSim, taken, 0, SSF_NAND_SIM_READ_FAULT_ECC, 0);

            /* Its block is the most worn, so wear alone would leave it */
            _ssfNANDUTNand.eraseCount[taken] += 100u;
            SSFNANDSimCutAt(&_ssfNANDUTSim, cutAt, SSF_NAND_SIM_CUT_TORN);
            if (_SSFNANDUTProgram(1, 700, 50, 3))
            {
                isDone = true;
                SSF_ASSERT(_SSFNANDUTMount());
                _SSFNANDUTCheck();
            }
            SSFNANDSimPowerOn(&_ssfNANDUTSim);
            SSF_ASSERT(_SSFNANDUTMount());
            SSF_ASSERT(_SSFNANDUTSectorIs(0, before) ||
                       ((isDone == false) && _SSFNANDUTSectorIs(0, erased)));
            SSF_ASSERT(_SSFNANDUTSectorIs(1, _ssfNANDUTModel));
            for (b = 0; b < SSF_NAND_UT_BLOCKS; b++)
            { SSF_ASSERT(_ssfNANDUTNand.blockState[b] != SSF_NAND_UT_STATE_FAILED); }
        }
        SSF_ASSERT(cutAt > 2u);
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests the block of a cut erase commit with no header (A3-07) whose erase fails before    */
/* the first program (C3-08): it is retired and the program goes on, also when an upper read met */
/* a port outage since the mount (C3-10: a failed erase is the device's, whatever a read did     */
/* before it). When the commit left in the retired block reads again, at a later mount, it is    */
/* not its sector's: no mount saw it. A failed erase leaves the page or not, by the simulator's  */
/* seed.                                                                                         */
/* --------------------------------------------------------------------------------------------- */
static void _SSFNANDUTCutEraseFails(void)
{
    uint8_t now[SSF_NAND_UT_PAGE + SSF_NAND_UT_SPARE];
    uint8_t seed[SSF_PRNG_ENTROPY_SIZE];
    uint16_t block;
    uint8_t n;
    uint8_t stays = 0;

    memset(seed, 0, sizeof(seed));
    for (seed[0] = 0; seed[0] < 8u; seed[0]++)
    {
        _SSFNANDUTFresh();
        SSFNANDSimSetSeed(&_ssfNANDUTSim, seed, sizeof(seed));
        SSF_ASSERT(_SSFNANDUTProgram(4, 0, 10, 1));
        SSF_ASSERT(_SSFNANDUTProgram(2, 0, 10, 1));

        /* The erase's ops: its block's erase, then its commit, which loses its header */
        SSFNANDSimCutAt(&_ssfNANDUTSim, 1, SSF_NAND_SIM_CUT_MARGINAL);
        SSF_ASSERT(_SSFNANDUTErase(2) == false);
        SSFNANDSimPowerOn(&_ssfNANDUTSim);
        block = _ssfNANDUTNand.readBlock;
        SSF_ASSERT(_ssfNANDUTNand.readPage == 0u);
        _SSFNANDUTDecay(block, 0, true);
        SSF_ASSERT(_SSFNANDUTMount());
        SSF_ASSERT(_ssfNANDUTNand.blockState[block] == SSF_NAND_UT_STATE_CUT);
        SSF_ASSERT(_ssfNANDUTNand.blockSector[block] == SSF_NAND_UT_NONE);

        /* An upper read meets a port outage, and the port answers again */
        SSFNANDSimReadFailAt(&_ssfNANDUTSim, 0, 1);
        SSF_ASSERT(_SSFNANDUTSectorIs(4, _ssfNANDUTModel) == false);
        SSFNANDSimReadFailAt(&_ssfNANDUTSim, 0, 0);
        SSF_ASSERT(_SSFNANDUTSectorIs(4, _ssfNANDUTModel));

        /* The first op of the next program is the block's erase: it fails, the program does */
        /* not                                                                               */
        SSFNANDSimFailAt(&_ssfNANDUTSim, 0, SSF_NAND_SIM_FAIL_STATUS);
        SSF_ASSERT(_SSFNANDUTProgram(4, 300, 10, 9));
        SSF_ASSERT(_ssfNANDUTNand.blockState[block] == SSF_NAND_UT_STATE_FAILED);

        /* From here on the page reads what the failed erase left of it */
        SSFNANDSimReadFaultAt(&_ssfNANDUTSim, block, 0, SSF_NAND_SIM_READ_FAULT_ECC, 0);
        _SSFNANDUTCheck();
        SSF_ASSERT(_ssfNANDUTNand.blockState[block] == SSF_NAND_UT_STATE_FAILED);
        if ((_SSFNANDUTPageGet(block, 0, now) == false) || (now[SSF_NAND_UT_HDR_KIND] != 'H') ||
            (now[SSF_NAND_UT_HDR_SECTOR] != 2u)) continue;
        stays++;

        /* Mounts that write, while a commit carries the floor of the one that did not see it */
        for (n = 0; (n + 1u) < SSF_NAND_UT_FLOORS; n++)
        {
            SSF_ASSERT(_SSFNANDUTErase(5));
            SSF_ASSERT(_SSFNANDUTProgram(5, 0, 10, n));
            _SSFNANDUTCheck();
            SSF_ASSERT(_ssfNANDUTNand.blockState[block] == SSF_NAND_UT_STATE_FAILED);
        }
    }
    SSF_ASSERT(stays > 0);
}

/* --------------------------------------------------------------------------------------------- */
/* Makes sector 0 one whose next program compacts it and meets an image page that does not read: */
/* page 0, [0, 464). Page 1 is erased.                                                           */
/* --------------------------------------------------------------------------------------------- */
static void _SSFNANDUTBadPage(void)
{
    _SSFNANDUTFresh();
    SSF_ASSERT(_SSFNANDUTProgram(0, 0, 100, 1));            /* Page 1 */
    SSF_ASSERT(_SSFNANDUTProgram(0, 100, 100, 2));          /* Page 2 */
    SSF_ASSERT(_SSFNANDUTProgram(0, 950, 50, 3));           /* Page 3 */
    _SSFNANDUTDecay(_ssfNANDUTNand.sector[0].block, 2, false);
    SSF_ASSERT(_SSFNANDUTMount());
}

/* --------------------------------------------------------------------------------------------- */
/* Asserts that programs with a byte in sector 0's image page 0 are refused and write nothing,   */
/* that its other bytes read as the model, and that sector 1 does.                               */
/* --------------------------------------------------------------------------------------------- */
static void _SSFNANDUTPageRefuses(void)
{
    SSFNANDSimCounters_t c0;
    SSFNANDSimCounters_t c1;

    SSFNANDSimGetCounters(&_ssfNANDUTSim, &c0);
    SSF_ASSERT(_SSFNANDUTProgram(0, 200, 50, 4) == false);
    SSF_ASSERT(_SSFNANDUTProgram(0, SSF_NAND_UT_PAYLOAD - 1u, 1, 4) == false);
    SSF_ASSERT(_SSFNANDUTProgram(0, 400, 200, 4) == false);
    SSFNANDSimGetCounters(&_ssfNANDUTSim, &c1);
    SSF_ASSERT((c0.programs == c1.programs) && (c0.erases == c1.erases));
    SSF_ASSERT(_SSFNANDUTReads(0, 200, 1) == false);
    SSF_ASSERT(_SSFNANDUTReads(0, SSF_NAND_UT_PAYLOAD, SSF_NAND_UT_P0_SIZE - SSF_NAND_UT_PAYLOAD));
    SSF_ASSERT(_SSFNANDUTSectorIs(1, _ssfNANDUTModel));
    SSF_ASSERT(SSFNANDIsRemountNeeded(&_ssfNANDUTNand) == false);
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests programs over an image page that does not read (A8-11): they return false and      */
/* write nothing, as logged bytes would read back and then be given up with the page when the    */
/* sector is next compacted. The rest of the sector takes programs, with a cut or a failure at   */
/* each op, and an erase clears the page.                                                        */
/* --------------------------------------------------------------------------------------------- */
static void _SSFNANDUTProgramBad(void)
{
    uint32_t op;
    uint32_t refused;
    uint16_t block;
    uint8_t kind;
    uint8_t bad;
    uint8_t i;
    bool isDone;

    /* A page that is marked: refused now, after programs beside it that fill the log and */
    /* compact the sector, and after a mount                                              */
    _SSFNANDUTBadPage();
    SSF_ASSERT(_SSFNANDUTProgram(0, 200, 50, 4) == false);  /* The mounted sector is rewritten */
    for (i = 0; i < 3u; i++)
    {
        _SSFNANDUTPageRefuses();
        if (i == 0u)
        {
            block = _ssfNANDUTNand.sector[0].block;
            _SSFNANDUTFillLog(0, SSF_NAND_UT_PAYLOAD + 20u, 6);
            SSF_ASSERT(_SSFNANDUTProgram(0, 800, 10, 30));
            SSF_ASSERT(_ssfNANDUTNand.sector[0].block != block);
        }
        if (i == 1u) SSF_ASSERT(_SSFNANDUTMount());
    }
    SSF_ASSERT(_SSFNANDUTErase(0));
    SSF_ASSERT(_SSFNANDUTProgram(0, 200, 50, 7));
    _SSFNANDUTCheck();

    /* A page that stopped reading and is not marked yet: the sector has an image, read in */
    /* full at the mount, and room in its log                                               */
    _SSFNANDUTFresh();
    SSF_ASSERT(_SSFNANDUTProgram(0, 0, 100, 1));
    SSF_ASSERT(_SSFNANDUTMount());
    SSF_ASSERT(_SSFNANDUTProgram(0, 950, 50, 3));           /* Rewritten: an image, one record */
    SSF_ASSERT(_ssfNANDUTNand.sector[0].commitPage == SSF_NAND_UT_P0_IMAGE);
    SSF_ASSERT(_SSFNANDUTProgram(0, 600, 10, 5));
    _SSFNANDUTDecay(_ssfNANDUTNand.sector[0].block, 0, false);
    for (i = 0; i < 3u; i++)
    {
        _SSFNANDUTPageRefuses();
        if (i == 0u)
        {
            /* The compaction marks the page: none of its bytes read, as before (ND17) */
            _SSFNANDUTFillLog(0, 610, 6);
            SSF_ASSERT(_SSFNANDUTProgram(0, 800, 10, 30));
            SSF_ASSERT((_ssfNANDUTNand.sector[0].imageBad[0] & 1u) != 0);
        }
        if (i == 1u) SSF_ASSERT(_SSFNANDUTMount());
    }

    /* A program that starts on a page that reads and ends on one that does not */
    _SSFNANDUTFresh();
    SSF_ASSERT(_SSFNANDUTProgram(0, 0, 100, 1));
    SSF_ASSERT(_SSFNANDUTMount());
    SSF_ASSERT(_SSFNANDUTProgram(0, 950, 50, 3));
    SSF_ASSERT(_SSFNANDUTProgram(0, 300, 10, 5));
    _SSFNANDUTDecay(_ssfNANDUTNand.sector[0].block, 1, false);
    SSF_ASSERT(_SSFNANDUTProgram(0, 400, 200, 4) == false);
    SSF_ASSERT(_SSFNANDUTProgram(0, 400, 50, 4));
    SSF_ASSERT(_SSFNANDUTReads(0, 0, SSF_NAND_UT_PAYLOAD));
    SSF_ASSERT(_SSFNANDUTReads(0, SSF_NAND_UT_PAYLOAD, 1) == false);

    /* Beside the page, with a cut at each op: all of the program or none of it */
    for (kind = SSF_NAND_SIM_CUT_CLEAN; kind <= SSF_NAND_SIM_CUT_TORN; kind++)
    {
        isDone = false;
        for (op = 0; isDone == false; op++)
        {
            SSF_ASSERT(op < 20u);
            _SSFNANDUTBadPage();
            SSFNANDSimCutAt(&_ssfNANDUTSim, op, (SSFNANDSimCut_t)kind);
            isDone = _SSFNANDUTProgram(0, 470, 400, 5);
            if (isDone == false)
            {
                SSFNANDSimPowerOn(&_ssfNANDUTSim);
                SSF_ASSERT(_SSFNANDUTMount());
                SSF_ASSERT(_SSFNANDUTReads(0, SSF_NAND_UT_PAYLOAD,
                                           SSF_NAND_UT_P0_SIZE - SSF_NAND_UT_PAYLOAD));
                SSF_ASSERT(_SSFNANDUTProgram(0, 470, 400, 5));
            }
            SSF_ASSERT(_SSFNANDUTReads(0, SSF_NAND_UT_PAYLOAD,
                                       SSF_NAND_UT_P0_SIZE - SSF_NAND_UT_PAYLOAD));
            SSF_ASSERT(_SSFNANDUTReads(0, 200, 1) == false);
        }
        SSF_ASSERT(op > 4u);                                /* An erase, 3 pages, a commit */
    }

    /* With a failure at each op: another block takes it */
    for (kind = SSF_NAND_SIM_FAIL_STATUS; kind <= SSF_NAND_SIM_FAIL_SILENT; kind++)
    {
        for (op = 0; op < 10u; op++)
        {
            _SSFNANDUTBadPage();
            SSFNANDSimFailAt(&_ssfNANDUTSim, op, (SSFNANDSimFail_t)kind);
            SSF_ASSERT(_SSFNANDUTProgram(0, 470, 400, 5));
            for (i = 0; i < 2u; i++)
            {
                SSF_ASSERT(_SSFNANDUTReads(0, SSF_NAND_UT_PAYLOAD,
                                           SSF_NAND_UT_P0_SIZE - SSF_NAND_UT_PAYLOAD));
                SSF_ASSERT(_SSFNANDUTReads(0, 200, 1) == false);
                SSF_ASSERT(_SSFNANDUTMount());
            }
        }
    }

    /* A page that does not read for a while, from each read on. Its own: the program is */
    /* refused and not there, when it is checked or when the sector is compacted for it, */
    /* and taken once the page reads again. Another's: that page is marked (ND17) and    */
    /* the program is whole                                                               */
    /* The same when the log has room and the record's page fails, which compacts too  */
    refused = 0;
    for (op = 0; op < 24u; op++)
    {
        _SSFNANDUTFresh();
        SSF_ASSERT(_SSFNANDUTProgram(0, 0, 100, 1));
        SSF_ASSERT(_SSFNANDUTMount());
        SSF_ASSERT(_SSFNANDUTProgram(0, 950, 50, 3));
        if (op < 12u) _SSFNANDUTFillLog(0, 600, 6);
        else SSFNANDSimFailAt(&_ssfNANDUTSim, 0, SSF_NAND_SIM_FAIL_STATUS);
        SSFNANDSimReadEccFailAt(&_ssfNANDUTSim, op % 12u, SSF_NAND_UT_READ_TRIES);
        isDone = _SSFNANDUTProgram(0, 500, 50, 5);
        SSFNANDSimReadEccFailAt(&_ssfNANDUTSim, 0, 0);
        bad = _ssfNANDUTNand.sector[0].imageBad[0];
        SSF_ASSERT((bad & 0xfau) == 0);
        if (isDone == false)
        {
            SSF_ASSERT(bad == 0);
            refused++;
        }
        for (i = 0; i < 3u; i++)
        {
            SSF_ASSERT(_SSFNANDUTReads(0, 0, 100) == ((bad & 1u) == 0));
            SSF_ASSERT(_SSFNANDUTReads(0, 500, 50));
            SSF_ASSERT(_SSFNANDUTReads(0, 950, 50) == ((bad & 4u) == 0));
            SSF_ASSERT(_SSFNANDUTSectorIs(1, _ssfNANDUTModel));
            if ((i == 0u) && (isDone == false)) SSF_ASSERT(_SSFNANDUTProgram(0, 500, 50, 5));
            if (i == 1u) SSF_ASSERT(_SSFNANDUTMount());
        }
    }
    SSF_ASSERT(refused >= 4u);
}

/* --------------------------------------------------------------------------------------------- */
/* Asserts no byte of sector s reads or can be programmed, and that every other sector reads as  */
/* the model.                                                                                    */
/* --------------------------------------------------------------------------------------------- */
static void _SSFNANDUTIsUnreadable(uint16_t s)
{
    SSFNANDPart_t *part;
    uint32_t off;
    uint32_t size;
    uint32_t base;
    uint32_t i;
    uint16_t t;

    part = _SSFNANDUTPart(s, &off, &size, &base);
    for (i = 0; i < size; i += 50u)
    { SSF_ASSERT(SSFNANDRead(part, off + i, _ssfNANDUTBuf, 1) == false); }
    _SSFNANDUTFill(99);
    SSF_ASSERT(SSFNANDProgram(part, (off + size) - 10u, _ssfNANDUTData, 10) == false);
    for (t = 0; t < SSF_NAND_UT_SECTORS; t++)
    { if (t != s) SSF_ASSERT(_SSFNANDUTSectorIs(t, _ssfNANDUTModel)); }
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests a commit page that decays (NAND-4): the sector fails until it is erased, and never */
/* reads as its older block or as erased. A log page after the commit proves that it landed;     */
/* without one it reads as a cut commit, whose older block stands.                               */
/* --------------------------------------------------------------------------------------------- */
static void _SSFNANDUTCommitDecay(void)
{
    uint16_t block;
    uint16_t old;
    uint16_t i;
    uint8_t k;

    /* k bit 0: an image block, else an empty commit; bit 1: both header copies lost too;    */
    /* bit 2: the older block is erased before the decay                                       */
    for (k = 0; k < 8u; k++)
    {
        _SSFNANDUTFresh();
        SSF_ASSERT(_SSFNANDUTProgram(1, 0, 100, 20));
        SSF_ASSERT(_SSFNANDUTProgram(4, 0, 100, 21));
        SSF_ASSERT(_SSFNANDUTProgram(0, 0, 100, 1));
        old = _ssfNANDUTNand.sector[0].block;
        if ((k & 1u) == 0)
        {
            SSF_ASSERT(_SSFNANDUTErase(0));
            SSF_ASSERT(_SSFNANDUTProgram(0, 0, 100, 2));
        }
        else
        {
            SSF_ASSERT(_SSFNANDUTMount());
            SSF_ASSERT(_SSFNANDUTProgram(0, 100, 100, 3));
            SSF_ASSERT(_ssfNANDUTNand.sector[0].commitPage == SSF_NAND_UT_P0_IMAGE);
        }
        SSF_ASSERT(_SSFNANDUTProgram(0, 200, 100, 4));
        block = _ssfNANDUTNand.sector[0].block;
        SSF_ASSERT(block != old);
        if ((k & 4u) != 0) SSF_ASSERT(SSFNANDSimBlockErase(&_ssfNANDUTSim, old));
        _SSFNANDUTDecay(block, _ssfNANDUTNand.sector[0].commitPage, (k & 2u) != 0);

        /* It stays so while the task erases and patrols, over mounts and the others' writes */
        for (i = 0; i < 3u; i++)
        {
            SSF_ASSERT(_SSFNANDUTMount());
            _SSFNANDUTIsUnreadable(0);
            while (SSFNANDTask(&_ssfNANDUTNand)) { _SSFNANDUTCacheCheck(); }
            (void)_SSFNANDUTTaskMoves(0, 50u);
            _SSFNANDUTAppend(2, 200, (uint8_t)(30u + i));
            SSF_ASSERT(_SSFNANDUTErase(3));
            _SSFNANDUTIsUnreadable(0);
        }

        /* An erase clears it */
        SSF_ASSERT(_SSFNANDUTErase(0));
        _SSFNANDUTCheck();
        SSF_ASSERT(_SSFNANDUTProgram(0, 0, 300, 5));
        _SSFNANDUTCheck();
        while (SSFNANDTask(&_ssfNANDUTNand)) { _SSFNANDUTCacheCheck(); }
        _SSFNANDUTCheck();
    }

    /* A cut tears a compaction's commit: its older block stands */
    _SSFNANDUTFresh();
    SSF_ASSERT(_SSFNANDUTProgram(0, 0, 100, 1));
    SSF_ASSERT(_SSFNANDUTMount());
    SSFNANDSimCutAt(&_ssfNANDUTSim, 1u + SSF_NAND_UT_P0_IMAGE, SSF_NAND_SIM_CUT_TORN);
    SSF_ASSERT(_SSFNANDUTProgram(0, 100, 100, 2) == false);
    SSFNANDSimPowerOn(&_ssfNANDUTSim);
    _SSFNANDUTCheck();

    /* The same seen as decay: the commit's headers read, its payload does not */
    _SSFNANDUTFresh();
    SSF_ASSERT(_SSFNANDUTProgram(0, 0, 100, 1));
    SSF_ASSERT(_SSFNANDUTMount());
    memcpy(_ssfNANDUTOld, _ssfNANDUTModel, sizeof(_ssfNANDUTOld));
    SSF_ASSERT(_SSFNANDUTProgram(0, 100, 100, 2));
    _SSFNANDUTDecay(_ssfNANDUTNand.sector[0].block, SSF_NAND_UT_P0_IMAGE, false);
    SSF_ASSERT(_SSFNANDUTMount());
    SSF_ASSERT(_SSFNANDUTSectorIs(0, _ssfNANDUTOld));
    memcpy(_ssfNANDUTModel, _ssfNANDUTOld, sizeof(_ssfNANDUTModel));
    SSF_ASSERT(_SSFNANDUTProgram(0, 200, 100, 3));
    _SSFNANDUTCheck();
}

/* --------------------------------------------------------------------------------------------- */
/* Flips bit bit of block's bad mark, as if the ECC did not cover that spare byte.               */
/* --------------------------------------------------------------------------------------------- */
static void _SSFNANDUTFlipMark(uint16_t block, uint8_t bit)
{
    SSFNANDGeometry_t geo;

    _SSFNANDUTGeo(&geo, NULL);
    _ssfNANDUTSimMem[((size_t)block * SSF_NAND_UT_PPB *
                      (SSF_NAND_UT_PAGE + SSF_NAND_UT_SPARE)) +
                     SSF_NAND_UT_PAGE + geo.bbmOffset] ^= (uint8_t)(1u << bit);
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests a flipped bit in a bad mark (NAND-3): a block holding a commit, or a log page of a */
/* decayed one, is the layer's whatever its mark says, for Mount and Format; another is bad.     */
/* --------------------------------------------------------------------------------------------- */
static void _SSFNANDUTMarkFlip(void)
{
    SSFNANDGeometry_t geo;
    uint32_t count;
    uint16_t block;
    uint16_t old;
    uint16_t b;
    uint8_t k;

    _SSFNANDUTGeo(&geo, NULL);
    for (k = 0; k < 16u; k++)
    {
        /* k bit 0: an image block, else an empty commit; the rest: the bit that flips */
        _SSFNANDUTFresh();
        SSF_ASSERT(_SSFNANDUTProgram(1, 0, 100, 20));
        SSF_ASSERT(_SSFNANDUTProgram(0, 0, 100, 1));
        old = _ssfNANDUTNand.sector[0].block;
        if ((k & 1u) != 0) SSF_ASSERT(_SSFNANDUTMount());
        else SSF_ASSERT(_SSFNANDUTErase(0));
        SSF_ASSERT(_SSFNANDUTProgram(0, 100, 100, 2));
        SSF_ASSERT(_SSFNANDUTProgram(0, 200, 100, 3));
        block = _ssfNANDUTNand.sector[0].block;
        SSF_ASSERT(block != old);
        _SSFNANDUTFlipMark(block, (uint8_t)(k >> 1));
        SSF_ASSERT(_SSFNANDUTMount());
        _SSFNANDUTCheck();
        SSF_ASSERT(_ssfNANDUTNand.sector[0].block == block);

        /* Its commit decays too: the sector fails, it does not roll back (NAND-4) */
        if (k < 2u)
        {
            _SSFNANDUTDecay(block, _ssfNANDUTNand.sector[0].commitPage, false);
            SSF_ASSERT(_SSFNANDUTMount());
            _SSFNANDUTIsUnreadable(0);
            SSF_ASSERT(_SSFNANDUTErase(0));
        }

        /* Superseded, the block is used again: its erase restores the mark */
        else SSF_ASSERT(_SSFNANDUTProgram(0, 400, 100, 4));
        SSF_ASSERT(_ssfNANDUTNand.sector[0].block != block);
        count = _ssfNANDUTEraseCounts[block];
        for (b = 0; (b < 100u) && (_ssfNANDUTEraseCounts[block] == count); b++)
        {
            SSF_ASSERT(_SSFNANDUTProgram(3, 0, 10, (uint8_t)b));
            SSF_ASSERT(_SSFNANDUTErase(3));
        }
        SSF_ASSERT(_ssfNANDUTEraseCounts[block] > count);
        _SSFNANDUTCheck();
    }

    /* Format erases such a block: its data does not come back */
    _SSFNANDUTFresh();
    SSF_ASSERT(_SSFNANDUTProgram(0, 0, 100, 1));
    block = _ssfNANDUTNand.sector[0].block;
    _SSFNANDUTFlipMark(block, 3);
    SSFNANDUnmount(&_ssfNANDUTNand);
    SSF_ASSERT(SSFNANDFormat(&_ssfNANDUTNand, &_ssfNANDUTSim, &geo, _ssfNANDUTParts, 2));
    memset(_ssfNANDUTModel, 0xff, sizeof(_ssfNANDUTModel));
    memset(_ssfNANDUTCursor, 0, sizeof(_ssfNANDUTCursor));
    SSF_ASSERT(_SSFNANDUTMount());
    _SSFNANDUTCheck();
    SSF_ASSERT(_ssfNANDUTNand.blockState[block] != SSF_NAND_UT_STATE_BAD);

    /* A mark made on purpose stands, whatever the block holds */
    SSF_ASSERT(_SSFNANDUTProgram(1, 0, 100, 1));
    old = _ssfNANDUTNand.sector[1].block;
    for (k = 0; k < 8u; k++) _SSFNANDUTFlipMark(old, k);
    SSF_ASSERT(_SSFNANDUTMount());
    SSF_ASSERT(_ssfNANDUTNand.blockState[old] == SSF_NAND_UT_STATE_BAD);
    for (k = 0; k < 8u; k++) _SSFNANDUTFlipMark(old, k);
    SSF_ASSERT(_SSFNANDUTMount());
    _SSFNANDUTCheck();

    /* A marked block without the layer's pages may be factory bad, even with one bit clear: */
    /* it is never erased (DR08)                                                               */
    _SSFNANDUTFresh();
    _SSFNANDUTFlipMark(block, 3);
    count = _ssfNANDUTEraseCounts[block];
    SSF_ASSERT(_SSFNANDUTMount());
    SSF_ASSERT(_ssfNANDUTNand.blockState[block] == SSF_NAND_UT_STATE_BAD);
    _SSFNANDUTWorkload(12);
    SSFNANDUnmount(&_ssfNANDUTNand);
    SSF_ASSERT(SSFNANDFormat(&_ssfNANDUTNand, &_ssfNANDUTSim, &geo, _ssfNANDUTParts, 2));
    SSF_ASSERT(_ssfNANDUTEraseCounts[block] == count);
    memset(_ssfNANDUTModel, 0xff, sizeof(_ssfNANDUTModel));
    memset(_ssfNANDUTCursor, 0, sizeof(_ssfNANDUTCursor));
    SSF_ASSERT(_SSFNANDUTMount());
    _SSFNANDUTCheck();
}

/* --------------------------------------------------------------------------------------------- */
/* Refinement suite (plan N05): a seeded stream of virtual programs, erases, task steps and      */
/* remounts, replayed with one fault at NAND op at; the RAM model is the NOR reference.          */
/* --------------------------------------------------------------------------------------------- */
#define SSF_NAND_UT_REFINE_OPS (160u)
#define SSF_NAND_UT_REFINE_CUT (0)
#define SSF_NAND_UT_REFINE_FAIL (1)

typedef struct
{
    uint8_t kind;                      /* 0 program, 1 erase, 2 task step, 3 remount */
    uint16_t s;
    uint32_t within;
    uint32_t len;
} SSFNANDUTOp_t;

static uint32_t _ssfNANDUTRng;

/* --------------------------------------------------------------------------------------------- */
/* Returns the next pseudo-random number of the stream.                                          */
/* --------------------------------------------------------------------------------------------- */
static uint32_t _SSFNANDUTRand(void)
{
    _ssfNANDUTRng = (_ssfNANDUTRng * 1103515245u) + 12345u;
    return _ssfNANDUTRng >> 8;
}

/* --------------------------------------------------------------------------------------------- */
/* Sets *opOut to stream op i, chosen from the model: programs land on erased bytes (U2).        */
/* --------------------------------------------------------------------------------------------- */
static void _SSFNANDUTNextOp(uint32_t i, SSFNANDUTOp_t *opOut)
{
    uint32_t off;
    uint32_t size;
    uint32_t base;
    uint32_t r = _SSFNANDUTRand();

    memset(opOut, 0, sizeof(SSFNANDUTOp_t));
    opOut->s = (uint16_t)((r >> 4) % SSF_NAND_UT_SECTORS);
    (void)_SSFNANDUTPart(opOut->s, &off, &size, &base);
    opOut->within = _ssfNANDUTCursor[opOut->s] + ((r >> 10) % 40u);
    if ((i % 25u) == 24u) opOut->kind = 3;
    else if ((r % 16u) < 2u) opOut->kind = 2;
    else if (((r % 16u) == 2u) || (opOut->within >= size)) opOut->kind = 1;
    else
    {
        /* Half small (logs fill and compact), half up to two pages */
        opOut->len = 1u + (_SSFNANDUTRand() % SSF_MIN(size - opOut->within,
                                                      ((r & 0x100u) != 0) ? 40u : 600u));
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Runs op with tag; returns its result. Programs and erases update the model and cursor.        */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFNANDUTRunOp(const SSFNANDUTOp_t *op, uint8_t tag)
{
    switch (op->kind)
    {
    case 0:
        if (_SSFNANDUTProgram(op->s, op->within, op->len, tag) == false) return false;
        _ssfNANDUTCursor[op->s] = (uint16_t)(op->within + op->len);
        return true;
    case 1: return _SSFNANDUTErase(op->s);
    case 2: (void)SSFNANDTask(&_ssfNANDUTNand); return true;
    default: return _SSFNANDUTMount();
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Checks the device after a cut during op (model and cursors as before it): after a remount     */
/* every other sector reads as before, op's sector as before or after (U4, ND06; U6); then the   */
/* layer redoes the op and keeps working.                                                        */
/* --------------------------------------------------------------------------------------------- */
static void _SSFNANDUTRefineCut(const SSFNANDUTOp_t *op, uint8_t tag)
{
    uint32_t off;
    uint32_t size;
    uint32_t base;
    uint16_t t;
    bool isNew;

    SSFNANDSimPowerOn(&_ssfNANDUTSim);
    SSF_ASSERT(_SSFNANDUTMount());
    memcpy(_ssfNANDUTNew, _ssfNANDUTModel, sizeof(_ssfNANDUTNew));
    (void)_SSFNANDUTPart(op->s, &off, &size, &base);
    if (op->kind == 0)
    {
        _SSFNANDUTFill(tag);
        memcpy(&_ssfNANDUTNew[base + op->within], _ssfNANDUTData, op->len);
    }
    else if (op->kind == 1) memset(&_ssfNANDUTNew[base], 0xff, size);
    for (t = 0; t < SSF_NAND_UT_SECTORS; t++)
    { if (t != op->s) SSF_ASSERT(_SSFNANDUTSectorIs(t, _ssfNANDUTModel)); }
    isNew = _SSFNANDUTSectorIs(op->s, _ssfNANDUTNew);
    SSF_ASSERT(isNew || _SSFNANDUTSectorIs(op->s, _ssfNANDUTModel));

    /* Redo what did not happen */
    if (isNew && (op->kind == 0))
    {
        memcpy(_ssfNANDUTModel, _ssfNANDUTNew, sizeof(_ssfNANDUTModel));
        _ssfNANDUTCursor[op->s] = (uint16_t)(op->within + op->len);
    }
    else SSF_ASSERT(_SSFNANDUTRunOp(op, tag));
    _SSFNANDUTCheck();
}

/* --------------------------------------------------------------------------------------------- */
/* Runs the stream on a fresh device (one factory bad, one worn block) with a fault of mode and  */
/* kind armed at NAND op at; checks the fault's op as above. Returns true if the fault fired.    */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFNANDUTRefineRun(uint8_t mode, uint32_t at, uint8_t kind)
{
    SSFNANDGeometry_t geo;
    SSFNANDUTOp_t op;
    uint32_t i;
    uint8_t tag;
    bool isOK;

    _SSFNANDUTGeo(&geo, NULL);
    if (_ssfNANDUTNand.magic != 0) SSFNANDUnmount(&_ssfNANDUTNand);
    _SSFNANDUTSimInit();
    SSFNANDSimSetFactoryBad(&_ssfNANDUTSim, 5);
    SSFNANDSimSetWorn(&_ssfNANDUTSim, 9);
    SSF_ASSERT(SSFNANDFormat(&_ssfNANDUTNand, &_ssfNANDUTSim, &geo, _ssfNANDUTParts, 2));
    SSF_ASSERT(_SSFNANDUTMount());
    if (mode == SSF_NAND_UT_REFINE_CUT) SSFNANDSimCutAt(&_ssfNANDUTSim, at, (SSFNANDSimCut_t)kind);
    else SSFNANDSimFailAt(&_ssfNANDUTSim, at, (SSFNANDSimFail_t)kind);

    _ssfNANDUTRng = 2026u;
    for (i = 0; i < SSF_NAND_UT_REFINE_OPS; i++)
    {
        _SSFNANDUTNextOp(i, &op);
        tag = (uint8_t)i;
        isOK = _SSFNANDUTRunOp(&op, tag);
        if ((mode == SSF_NAND_UT_REFINE_CUT) && _ssfNANDUTSim.isPoweredOff)
        {
            SSF_ASSERT((isOK == false) || (op.kind == 2u));  /* A task step has no result */
            _SSFNANDUTRefineCut(&op, tag);
            return true;
        }
        SSF_ASSERT(isOK);
        /* After a failure the op succeeded (ND08, DR07) and every sector reads as the model, */
        /* also after a remount: a failed page never leaves a sector LOST                     */
        if ((mode == SSF_NAND_UT_REFINE_FAIL) && (_ssfNANDUTSim.isFailArmed == false))
        {
            _SSFNANDUTCheck();
            return true;
        }
    }

    /* The fault was not reached: the stream ran whole */
    SSFNANDSimCutAt(&_ssfNANDUTSim, UINT32_MAX, SSF_NAND_SIM_CUT_CLEAN);
    SSFNANDSimFailAt(&_ssfNANDUTSim, UINT32_MAX, SSF_NAND_SIM_FAIL_STATUS);
    _SSFNANDUTCheck();
    return false;
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests refinement (plan N05): a cut of every kind and a failure of every kind at every    */
/* NAND op of the stream, kinds taken in turn.                                                   */
/* --------------------------------------------------------------------------------------------- */
static void _SSFNANDUTRefine(void)
{
    uint32_t at;

    for (at = 0; _SSFNANDUTRefineRun(SSF_NAND_UT_REFINE_CUT, at,
                                     (uint8_t)(at % (uint32_t)SSF_NAND_SIM_CUT_MAX)); at++) { }
    SSF_ASSERT(at > 100u);
    for (at = 0; _SSFNANDUTRefineRun(SSF_NAND_UT_REFINE_FAIL, at,
                                     (uint8_t)(at % (uint32_t)SSF_NAND_SIM_FAIL_MAX)); at++) { }
    SSF_ASSERT(at > 100u);
}

/* --------------------------------------------------------------------------------------------- */
/* Crafts flash, first step: reads every page of block from the simulator into the craft buffer  */
/* and notes which are used. The block must read without an uncorrectable page.                  */
/* --------------------------------------------------------------------------------------------- */
static void _SSFNANDUTCraftGet(uint16_t block)
{
    size_t i;
    uint16_t p;

    for (p = 0; p < SSF_NAND_UT_PPB; p++)
    {
        SSF_ASSERT(_SSFNANDUTPageGet(block, p, _ssfNANDUTCraft[p]));
        for (i = 0; (i < sizeof(_ssfNANDUTCraft[p])) && (_ssfNANDUTCraft[p][i] == 0xffu); i++) { }
        _ssfNANDUTCraftUsed[p] = (i < sizeof(_ssfNANDUTCraft[p]));
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Crafts flash, last step: erases block and programs the used pages of the craft buffer, as any */
/* writer of the device could.                                                                   */
/* --------------------------------------------------------------------------------------------- */
static void _SSFNANDUTCraftPut(uint16_t block)
{
    uint16_t p;

    SSF_ASSERT(SSFNANDSimBlockErase(&_ssfNANDUTSim, block));
    for (p = 0; p < SSF_NAND_UT_PPB; p++)
    {
        if (_ssfNANDUTCraftUsed[p] == false) continue;
        SSF_ASSERT(SSFNANDSimPageProgram(&_ssfNANDUTSim, block, p, _ssfNANDUTCraft[p], NULL));
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Sets the width bytes at byte at of both header copies of craft buffer page page to value,     */
/* least significant byte first, with a valid header CRC.                                        */
/* --------------------------------------------------------------------------------------------- */
static void _SSFNANDUTCraftHdr(uint16_t page, uint8_t at, uint8_t width, uint32_t value)
{
    uint8_t *hdr;
    uint16_t crc;
    uint8_t i;
    uint8_t k;

    for (i = 0; i < 2u; i++)
    {
        /* Copy A at the page start, then copy B */
        hdr = &_ssfNANDUTCraft[page][(i == 0) ? 0 : _SSFNANDUTCopyB()];
        for (k = 0; k < width; k++) hdr[at + k] = (uint8_t)(value >> (8u * k));
        crc = SSFCRC16(hdr, SSF_NAND_UT_HDR_SIZE - 2u, SSF_CRC16_INITIAL);
        hdr[SSF_NAND_UT_HDR_SIZE - 2u] = (uint8_t)crc;
        hdr[SSF_NAND_UT_HDR_SIZE - 1u] = (uint8_t)(crc >> 8);
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Crafts flash: rewrites the generation in every header copy of block, with a valid header CRC. */
/* --------------------------------------------------------------------------------------------- */
static void _SSFNANDUTSetGen(uint16_t block, uint32_t generation)
{
    uint16_t p;

    _SSFNANDUTCraftGet(block);
    for (p = 0; p < SSF_NAND_UT_PPB; p++)
    {
        if (_ssfNANDUTCraftUsed[p])
        { _SSFNANDUTCraftHdr(p, SSF_NAND_UT_HDR_GEN, 4u, generation); }
    }
    _SSFNANDUTCraftPut(block);
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests that the generation never wraps, which would lose every later write at the next    */
/* mount (repo audit NAND-7): the last one refuses writes and keeps the data, and a block with   */
/* one past it is garbage.                                                                       */
/* --------------------------------------------------------------------------------------------- */
static void _SSFNANDUTLastGen(void)
{
    uint8_t i;

    /* 0xFFFFFFFF is never written: the block is garbage, and the sector works on without it */
    _SSFNANDUTFresh();
    SSF_ASSERT(_SSFNANDUTProgram(1, 0, 100, 1));
    SSF_ASSERT(_SSFNANDUTProgram(0, 0, 100, 2));
    _SSFNANDUTSetGen(_ssfNANDUTNand.sector[0].block, 0xffffffffu);
    SSF_ASSERT(_SSFNANDUTMount());
    memset(_ssfNANDUTModel, 0xff, SSF_NAND_UT_P0_SIZE);
    _SSFNANDUTCheck();
    for (i = 0; i < 3u; i++)
    {
        SSF_ASSERT(_SSFNANDUTProgram(0, (uint32_t)i * 100u, 100, (uint8_t)(3u + i)));
        _SSFNANDUTCheck();
        while (SSFNANDTask(&_ssfNANDUTNand)) { _SSFNANDUTCacheCheck(); }
    }

    /* From 0xFFFFFFFD one more compaction fits, then writes fail and the data stays */
    _SSFNANDUTFresh();
    SSF_ASSERT(_SSFNANDUTProgram(1, 0, 100, 1));
    SSF_ASSERT(_SSFNANDUTProgram(0, 0, 100, 2));
    _SSFNANDUTSetGen(_ssfNANDUTNand.sector[0].block, 0xfffffffdu);
    SSF_ASSERT(_SSFNANDUTMount());
    _SSFNANDUTCheck();
    SSF_ASSERT(_SSFNANDUTProgram(0, 100, 100, 3));
    SSF_ASSERT(_ssfNANDUTNand.sector[0].generation == 0xfffffffeu);
    _SSFNANDUTCheck();
    for (i = 0; i < 2u; i++)
    {
        SSF_ASSERT(_SSFNANDUTProgram(0, 200, 100, 4) == false);
        SSF_ASSERT(_SSFNANDUTErase(0) == false);
        while (SSFNANDTask(&_ssfNANDUTNand)) { _SSFNANDUTCacheCheck(); }
        SSF_ASSERT(_SSFNANDUTProgram(1, 100u + ((uint32_t)i * 100u), 100, (uint8_t)(5u + i)));
        SSF_ASSERT(_SSFNANDUTFailedBlocks() == 0);
        _SSFNANDUTCheck();
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Leaves sector 2 mounted with device operation cutAt of its last compaction cut (marginal),    */
/* after three older ones; old gets the model before the program that compacted it. isFirst: the */
/* newest block is the first the mount scans, and the others follow oldest first.                */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFNANDUTCutCompact(uint32_t cutAt, bool isFirst, uint8_t *old)
{
    uint16_t b;
    uint8_t r;

    _SSFNANDUTFresh();
    for (r = 0; r < 3u; r++)
    {
        /* Wear steers which block is taken; a mount forgets that of free blocks */
        for (b = 0; isFirst && (b < (SSF_NAND_UT_BLOCKS / 2u)); b++)
        { _ssfNANDUTNand.eraseCount[b] = 10u; }
        SSF_ASSERT(_SSFNANDUTProgram(2, (uint32_t)r * 100u, 50, (uint8_t)(r + 1u)));
        SSF_ASSERT(_SSFNANDUTMount());
    }
    memcpy(old, _ssfNANDUTModel, sizeof(_ssfNANDUTModel));
    /* A block without a count has the lowest one read (A3-05): block 0 must not tie and win */
    if (isFirst == false) _ssfNANDUTNand.eraseCount[0] += 10u;
    SSFNANDSimCutAt(&_ssfNANDUTSim, cutAt, SSF_NAND_SIM_CUT_MARGINAL);
    if (_SSFNANDUTProgram(2, 300, 50, 9)) return false;
    SSFNANDSimPowerOn(&_ssfNANDUTSim);
    SSF_ASSERT(_SSFNANDUTMount());
    if (_SSFNANDUTSectorIs(2, old) == false)
    {
        /* The commit landed, and the program with it */
        _SSFNANDUTFill(9);
        memcpy(&_ssfNANDUTModel[(2u * SSF_NAND_UT_P0_SIZE) + 300u], _ssfNANDUTData, 50);
        SSF_ASSERT(_SSFNANDUTSectorIs(2, _ssfNANDUTModel));
    }
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Uses up count blocks on sector 0, with the task pumped.                                       */
/* --------------------------------------------------------------------------------------------- */
static void _SSFNANDUTChurn(uint16_t count)
{
    uint16_t i;

    for (i = 0; i < count; i++)
    {
        SSF_ASSERT(_SSFNANDUTErase(0));
        SSF_ASSERT(_SSFNANDUTProgram(0, 0, 10, (uint8_t)i));
        while (SSFNANDTask(&_ssfNANDUTNand)) { _SSFNANDUTCacheCheck(); }
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Has the task erase blocks ahead count times over, with no program and no upper erase.         */
/* --------------------------------------------------------------------------------------------- */
static void _SSFNANDUTTaskChurn(uint16_t count)
{
    uint16_t i;
    uint16_t b;

    for (i = 0; i < count; i++)
    {
        for (b = 0; b < SSF_NAND_UT_BLOCKS; b++)
        {
            if (_ssfNANDUTNand.blockState[b] == SSF_NAND_UT_STATE_ERASED)
            { _ssfNANDUTNand.blockState[b] = SSF_NAND_UT_STATE_GARBAGE; }
        }
        while (SSFNANDTask(&_ssfNANDUTNand)) { _SSFNANDUTCacheCheck(); }
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests a commit that a power cut may have left marginal and that then fails. If only the  */
/* task has run since the mount (isTaskOnly), the block before it is kept and only the cut       */
/* program is lost (repo audit NAND-6); once another sector is written nothing is (F2-11).       */
/* --------------------------------------------------------------------------------------------- */
static void _SSFNANDUTMarginalCommit(bool isTaskOnly)
{
    static uint8_t old[SSF_NAND_UT_MODEL_SIZE];
    uint32_t cutAt;
    uint32_t fellBack = 0;
    bool isFirst = false;

    for (cutAt = 0; ; cutAt++)
    {
        if (_SSFNANDUTCutCompact(cutAt, isFirst, old) == false)
        {
            /* Every operation was cut, and only the commit's failure goes back */
            SSF_ASSERT(fellBack == (isTaskOnly ? 1u : 0u));
            if (isFirst) break;
            isFirst = true;
            fellBack = 0;
            cutAt = 0;
            SSF_ASSERT(_SSFNANDUTCutCompact(cutAt, isFirst, old));
        }
        SSF_ASSERT((_ssfNANDUTNand.sector[2].block == 0) ==
                   (isFirst && (_SSFNANDUTSectorIs(2, old) == false)));
        if (isTaskOnly) _SSFNANDUTTaskChurn(3u * SSF_NAND_UT_BLOCKS);
        else _SSFNANDUTChurn(3u * SSF_NAND_UT_BLOCKS);
        SSF_ASSERT(_SSFNANDUTSectorIs(2, _ssfNANDUTModel));
        SSFNANDSimAge(&_ssfNANDUTSim);
        SSF_ASSERT(_SSFNANDUTMount());
        if (_SSFNANDUTSectorIs(2, _ssfNANDUTModel) == false)
        {
            /* The commit failed: the sector is as before the cut program, and works on */
            SSF_ASSERT(_SSFNANDUTSectorIs(2, old));
            memcpy(&_ssfNANDUTModel[2u * SSF_NAND_UT_P0_SIZE], &old[2u * SSF_NAND_UT_P0_SIZE],
                   SSF_NAND_UT_P0_SIZE);
            fellBack++;
        }
        SSF_ASSERT(_SSFNANDUTProgram(2, 400, 50, 10));
        _SSFNANDUTCheck();
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests when the block before a suspect commit is given up (repo audit NAND-6): when no    */
/* other block is left, when the others are far more worn, once the sector is rewritten, and if  */
/* its last used page is not the commit.                                                         */
/* --------------------------------------------------------------------------------------------- */
static void _SSFNANDUTKeptGivenUp(void)
{
    static uint8_t old[SSF_NAND_UT_MODEL_SIZE];
    uint8_t saved[SSF_NAND_UT_BLOCKS];
    uint32_t cutAt;
    uint32_t wear;
    uint16_t kept;
    uint16_t b;
    uint8_t c;

    /* The commit is the last operation of the cut program */
    for (cutAt = 0; _SSFNANDUTCutCompact(cutAt, false, old); cutAt++) { }
    SSF_ASSERT(cutAt > 0);
    cutAt--;

    for (c = 0; c < 4u; c++)
    {
        SSF_ASSERT(_SSFNANDUTCutCompact(cutAt, false, old));
        kept = _ssfNANDUTNand.sector[2].olderBlock;
        SSF_ASSERT((kept < SSF_NAND_UT_BLOCKS) && (_ssfNANDUTNand.blockSector[kept] == 2u));
        if (c == 1u)
        {
            /* Without the sector's blocks before it, which are kept too and go first (C3-06) */
            for (b = 0; b < SSF_NAND_UT_BLOCKS; b++)
            {
                if ((b != kept) && (_ssfNANDUTNand.blockSector[b] == 2u) &&
                    (_ssfNANDUTNand.blockState[b] == SSF_NAND_UT_STATE_STALE))
                { _ssfNANDUTNand.blockState[b] = SSF_NAND_UT_STATE_FAILED; }
            }
            for (b = 0; b < SSF_NAND_UT_BLOCKS; b++)
            { if (b != kept) _ssfNANDUTNand.eraseCount[b] += 900u; }
            wear = _ssfNANDUTNand.eraseCount[kept];
            _SSFNANDUTTaskChurn(SSF_NAND_UT_BLOCKS / 2u);
            SSF_ASSERT(_ssfNANDUTNand.eraseCount[kept] == wear);
            for (b = 0; b < SSF_NAND_UT_BLOCKS; b++)
            { if (b != kept) _ssfNANDUTNand.eraseCount[b] += 200u; }
            _SSFNANDUTTaskChurn(SSF_NAND_UT_BLOCKS);
            SSF_ASSERT((_ssfNANDUTNand.eraseCount[kept] > wear) == (SSF_NAND_PRE_ERASED != 0));
            _SSFNANDUTCheck();
            continue;
        }
        if (c == 2u)
        {
            SSF_ASSERT(_SSFNANDUTProgram(2, 500, 50, 11));
            SSF_ASSERT(_ssfNANDUTNand.sector[2].olderBlock == 0xffffu);
        }
        if (c == 3u)
        {
            SSF_ASSERT(_SSFNANDUTProgram(2, 500, 50, 11));
            SSF_ASSERT(_SSFNANDUTProgram(2, 600, 50, 12));
            SSF_ASSERT(_SSFNANDUTMount());
            kept = _ssfNANDUTNand.sector[2].olderBlock;
            SSF_ASSERT(kept < SSF_NAND_UT_BLOCKS);
        }

        /* Only it is left: the task, if it erases ahead, erases it unless it is kept, and a */
        /* program takes it                                                                   */
        memcpy(saved, _ssfNANDUTNand.blockState, sizeof(saved));
        for (b = 0; b < SSF_NAND_UT_BLOCKS; b++)
        {
            if ((b != kept) && (saved[b] != 1u))
            { _ssfNANDUTNand.blockState[b] = SSF_NAND_UT_STATE_FAILED; }
        }
        while (SSFNANDTask(&_ssfNANDUTNand)) { _SSFNANDUTCacheCheck(); }
        SSF_ASSERT((_ssfNANDUTNand.blockState[kept] == saved[kept]) ==
                   ((c == 0) || (SSF_NAND_PRE_ERASED == 0)));
        SSF_ASSERT(_SSFNANDUTProgram(0, 0, 10, 13));
        /* Sector 2's rewrite takes it if its last page is suspect (F2-11), else sector 0 does */
        SSF_ASSERT(_ssfNANDUTNand.sector[((c == 0) || (c == 3u)) ? 2u : 0].block == kept);
        SSF_ASSERT(_SSFNANDUTSectorIs(0, _ssfNANDUTModel));
        SSF_ASSERT(_SSFNANDUTSectorIs(2, _ssfNANDUTModel));
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests which kept block is given up first when only kept blocks are left (C3-06): the one */
/* of a sector that does not hold the newest page, though it is the more worn. The commit a cut  */
/* may have left marginal is the newest page: the block before it goes last.                     */
/* --------------------------------------------------------------------------------------------- */
static void _SSFNANDUTKeptOrder(void)
{
    uint16_t deep[2];
    uint16_t old2;
    uint16_t old4;
    uint16_t b;

    /* Sectors 2 and 4 each end in a commit, sector 4's the newest page; each has the block */
    /* before it                                                                             */
    _SSFNANDUTFresh();
    SSF_ASSERT(_SSFNANDUTProgram(4, 0, 10, 1));
    SSF_ASSERT(_SSFNANDUTProgram(2, 0, 10, 2));
    SSF_ASSERT(_SSFNANDUTMount());

    /* Wear steers which block is taken: not the ones the two sectors leave */
    _ssfNANDUTNand.eraseCount[_ssfNANDUTNand.sector[2].block] += 10u;
    _ssfNANDUTNand.eraseCount[_ssfNANDUTNand.sector[4].block] += 10u;
    SSF_ASSERT(_SSFNANDUTProgram(4, 100, 10, 3));
    SSF_ASSERT(_SSFNANDUTMount());
    old2 = _ssfNANDUTNand.sector[2].olderBlock;
    old4 = _ssfNANDUTNand.sector[4].olderBlock;
    SSF_ASSERT((old2 < SSF_NAND_UT_BLOCKS) && (old4 < SSF_NAND_UT_BLOCKS));
    SSF_ASSERT((_ssfNANDUTNand.sector[4].flags & SSF_NAND_UT_SECTOR_NEWEST) != 0);
    SSF_ASSERT((_ssfNANDUTNand.sector[2].flags & SSF_NAND_UT_SECTOR_NEWEST) == 0);

    /* No other block is left, and sector 2's is the more worn: the task erases neither */
    for (b = 0; b < SSF_NAND_UT_BLOCKS; b++)
    {
        if ((b != old2) && (b != old4) &&
            (_ssfNANDUTNand.blockState[b] != SSF_NAND_UT_STATE_ACTIVE))
        { _ssfNANDUTNand.blockState[b] = SSF_NAND_UT_STATE_FAILED; }
    }
    _ssfNANDUTNand.eraseCount[old2] = _ssfNANDUTNand.eraseCount[old4] + 5u;
    while (SSFNANDTask(&_ssfNANDUTNand)) { _SSFNANDUTCacheCheck(); }
    SSF_ASSERT(_ssfNANDUTNand.blockState[old2] == SSF_NAND_UT_STATE_STALE);
    SSF_ASSERT(_ssfNANDUTNand.blockState[old4] == SSF_NAND_UT_STATE_STALE);

    /* The rewrite of sector 4 takes sector 2's kept block, not its own */
    SSF_ASSERT(_SSFNANDUTProgram(4, 200, 10, 4));
    SSF_ASSERT(_ssfNANDUTNand.sector[4].block == old2);
    SSF_ASSERT(_ssfNANDUTNand.blockState[old4] == SSF_NAND_UT_STATE_STALE);
    SSF_ASSERT(_SSFNANDUTSectorIs(2, _ssfNANDUTModel));
    SSF_ASSERT(_SSFNANDUTSectorIs(4, _ssfNANDUTModel));

    /* The sector with the newest page has three older blocks: all are kept, as the commit */
    /* before its own may be one a cut left too. The block right before the newest commit  */
    /* is given up last, though the least worn; of the others the less worn goes first     */
    _SSFNANDUTFresh();
    SSF_ASSERT(_SSFNANDUTProgram(2, 0, 10, 1));
    for (b = 0; b < 3u; b++)
    {
        SSF_ASSERT(_SSFNANDUTMount());
        if (b != 0) deep[b - 1u] = _ssfNANDUTNand.sector[2].olderBlock;

        /* By wear, the second block taken is the highest, the others are low ones */
        for (old2 = 0; old2 < SSF_NAND_UT_BLOCKS; old2++)
        {
            _ssfNANDUTNand.eraseCount[old2] = (b == 1u) ? (500u - (10u * (uint32_t)old2)) :
                                                          (500u + (10u * (uint32_t)old2));
        }
        old4 = _ssfNANDUTNand.sector[2].block;
        SSF_ASSERT(_SSFNANDUTProgram(2, 100u + (b * 100u), 10, 2));
    }
    SSF_ASSERT(_SSFNANDUTMount());

    /* Mount finds the block right before the commit, which here lies after the newest */
    /* block and after the older ones                                                   */
    old2 = _ssfNANDUTNand.sector[2].olderBlock;
    SSF_ASSERT(old2 == old4);
    SSF_ASSERT((_ssfNANDUTNand.sector[2].block < old2) && (deep[0] < old2) && (deep[1] < old2));
    SSF_ASSERT((old2 < SSF_NAND_UT_BLOCKS) && (old2 != deep[0]) && (old2 != deep[1]) &&
               (deep[0] != deep[1]));
    SSF_ASSERT((_ssfNANDUTNand.sector[2].flags & SSF_NAND_UT_SECTOR_NEWEST) != 0);
    for (b = 0; b < SSF_NAND_UT_BLOCKS; b++)
    {
        if ((b != old2) && (b != deep[0]) && (b != deep[1]) &&
            (_ssfNANDUTNand.blockState[b] != SSF_NAND_UT_STATE_ACTIVE))
        { _ssfNANDUTNand.blockState[b] = SSF_NAND_UT_STATE_FAILED; }
    }
    for (b = 0; b < 2u; b++)
    {
        SSF_ASSERT(_ssfNANDUTNand.blockState[deep[b]] == SSF_NAND_UT_STATE_STALE);
        SSF_ASSERT(_ssfNANDUTNand.blockSector[deep[b]] == 2u);
    }
    _ssfNANDUTNand.eraseCount[deep[1]] = _ssfNANDUTNand.eraseCount[old2] + 5u;
    _ssfNANDUTNand.eraseCount[deep[0]] = _ssfNANDUTNand.eraseCount[old2] + 9u;
    while (SSFNANDTask(&_ssfNANDUTNand)) { _SSFNANDUTCacheCheck(); }
    SSF_ASSERT(_ssfNANDUTNand.blockState[old2] == SSF_NAND_UT_STATE_STALE);
    SSF_ASSERT(_ssfNANDUTNand.blockState[deep[0]] == SSF_NAND_UT_STATE_STALE);
    SSF_ASSERT(_ssfNANDUTNand.blockState[deep[1]] == SSF_NAND_UT_STATE_STALE);
    SSF_ASSERT(_SSFNANDUTProgram(2, 400, 10, 3));
    SSF_ASSERT(_ssfNANDUTNand.sector[2].block == deep[1]);
    SSF_ASSERT(_SSFNANDUTSectorIs(2, _ssfNANDUTModel));
}

/* --------------------------------------------------------------------------------------------- */
/* Leaves sector 0 with three one-page log records below an empty commit, in pages 1 to 3 of the */
/* block returned.                                                                               */
/* --------------------------------------------------------------------------------------------- */
static uint16_t _SSFNANDUTThreeRecords(void)
{
    _SSFNANDUTFresh();
    SSF_ASSERT(_SSFNANDUTProgram(0, 0, 10, 1));
    SSF_ASSERT(_SSFNANDUTProgram(0, 10, 10, 2));
    SSF_ASSERT(_SSFNANDUTProgram(0, 20, 10, 3));
    SSF_ASSERT(_ssfNANDUTNand.sector[0].commitPage == 0);
    SSF_ASSERT(_ssfNANDUTNand.sector[0].nextPage == 4u);
    return _ssfNANDUTNand.sector[0].block;
}

/* --------------------------------------------------------------------------------------------- */
/* Leaves sector 0 compacted once: an image of bytes [0, 200) and its commit in the block        */
/* returned, above the block *oldOut that holds bytes [0, 100) alone.                            */
/* --------------------------------------------------------------------------------------------- */
static uint16_t _SSFNANDUTCompacted(uint16_t *oldOut)
{
    _SSFNANDUTFresh();
    SSF_ASSERT(_SSFNANDUTProgram(0, 0, 100, 1));
    *oldOut = _ssfNANDUTNand.sector[0].block;
    SSF_ASSERT(_SSFNANDUTMount());
    SSF_ASSERT(_SSFNANDUTProgram(0, 100, 100, 2));
    SSF_ASSERT(_ssfNANDUTNand.sector[0].block != *oldOut);
    SSF_ASSERT(_ssfNANDUTNand.sector[0].commitPage == SSF_NAND_UT_P0_IMAGE);
    SSF_ASSERT(_ssfNANDUTNand.sector[0].nextPage == (SSF_NAND_UT_P0_IMAGE + 1u));
    return _ssfNANDUTNand.sector[0].block;
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests what Mount makes of a sector's last used page, from one read of it (C3-20). Two    */
/* last pages that do not read, with no page that reads newer than either: both are dropped as   */
/* cut programs, the declared limit. At the end of the page sequence a last page that does not   */
/* read is dropped too. A last page with the header of another generation is no page of the      */
/* sector: left out as a cut program's, and no log page is taken for lost. A commit that is its  */
/* sector's last used page and fails its read in the scan: the sector is weak, and its page is   */
/* not the newest.                                                                               */
/* --------------------------------------------------------------------------------------------- */
static void _SSFNANDUTLastPageRules(void)
{
    SSFNANDSimCounters_t c0;
    SSFNANDSimCounters_t c1;
    uint32_t at;
    uint16_t b;
    uint16_t pg;
    uint16_t s;
    uint16_t weak;
    uint8_t flags;
    uint8_t i;

    /* Two that do not read, at any sequence and at its end */
    for (i = 0; i < 2u; i++)
    {
        _SSFNANDUTFresh();
        SSF_ASSERT(_SSFNANDUTProgram(3, 0, 10, 1));
        SSF_ASSERT(_SSFNANDUTProgram(2, 0, 10, 1));
        SSF_ASSERT(_SSFNANDUTProgram(2, 100, 10, 2));
        _SSFNANDUTDecay(_ssfNANDUTNand.sector[2].block,
                        (uint16_t)(_ssfNANDUTNand.sector[2].nextPage - 1u), false);
        SSF_ASSERT(_SSFNANDUTProgram(4, 0, 10, 1));
        if (i != 0) _ssfNANDUTNand.sequence = 0xfffffffeul;
        SSF_ASSERT(_SSFNANDUTProgram(4, 100, 10, 2));
        if (i == 0)
        {
            _SSFNANDUTDecay(_ssfNANDUTNand.sector[4].block,
                            (uint16_t)(_ssfNANDUTNand.sector[4].nextPage - 1u), false);
            memset(&_ssfNANDUTModel[(SSF_NAND_UT_P0_SECTORS * SSF_NAND_UT_P0_SIZE) + 100u], 0xff,
                   10);
        }
        else SSF_ASSERT(_ssfNANDUTNand.sequence == 0xfffffffful);
        memset(&_ssfNANDUTModel[(2u * SSF_NAND_UT_P0_SIZE) + 100u], 0xff, 10);
        SSF_ASSERT(_SSFNANDUTMount());
        SSF_ASSERT((_ssfNANDUTNand.sector[2].flags &
                    (SSF_NAND_UT_SECTOR_WEAK | SSF_NAND_UT_SECTOR_LASTBAD)) ==
                   SSF_NAND_UT_SECTOR_WEAK);
        SSF_ASSERT((i == 0) || ((_ssfNANDUTNand.sector[4].flags & SSF_NAND_UT_SECTOR_NEWEST) == 0));
        _SSFNANDUTCheck();
        SSF_ASSERT(_SSFNANDUTProgram(3, 100, 10, 3));
        SSF_ASSERT(_SSFNANDUTProgram(2, 100, 10, 4));
        _SSFNANDUTCheck();
    }

    /* The header of another generation */
    _SSFNANDUTFresh();
    SSF_ASSERT(_SSFNANDUTProgram(2, 0, 10, 1));
    SSF_ASSERT(_SSFNANDUTProgram(2, 100, 10, 2));
    b = _ssfNANDUTNand.sector[2].block;
    pg = (uint16_t)(_ssfNANDUTNand.sector[2].nextPage - 1u);
    SSF_ASSERT(_SSFNANDUTProgram(4, 0, 10, 3));
    SSFNANDUnmount(&_ssfNANDUTNand);
    _SSFNANDUTCraftGet(b);
    _SSFNANDUTCraftHdr(pg, SSF_NAND_UT_HDR_GEN, 4u, 77u);
    _SSFNANDUTCraftPut(b);
    memset(&_ssfNANDUTModel[(2u * SSF_NAND_UT_P0_SIZE) + 100u], 0xff, 10);
    SSF_ASSERT(_SSFNANDUTMount());
    SSF_ASSERT((_ssfNANDUTNand.sector[2].flags &
                (SSF_NAND_UT_SECTOR_WEAK | SSF_NAND_UT_SECTOR_LOST)) == SSF_NAND_UT_SECTOR_WEAK);
    SSF_ASSERT(_ssfNANDUTNand.sector[2].nextPage == (pg + 1u));
    _SSFNANDUTCheck();
    SSF_ASSERT(_SSFNANDUTProgram(3, 0, 10, 4));
    SSF_ASSERT(_ssfNANDUTNand.sector[2].block != b);
    _SSFNANDUTCheck();

    /* A commit alone, the newest page (i 0) or not, one read of it bad, at each page read of */
    /* the mount in turn: the sector is weak and not the newest                               */
    SSFNANDSimGetCounters(&_ssfNANDUTSim, &c0);
    SSF_ASSERT(_SSFNANDUTMount());
    SSFNANDSimGetCounters(&_ssfNANDUTSim, &c1);
    for (i = 0; i < 2u; i++)
    {
        weak = 0;
        for (at = 0; at < (c1.reads - c0.reads); at++)
        {
            _SSFNANDUTFresh();
            SSF_ASSERT(_SSFNANDUTProgram(3, 0, 10, 1));
            SSF_ASSERT(_SSFNANDUTProgram(2, 0, 10, 1));
            if (i == 0) SSF_ASSERT(_SSFNANDUTProgram(4, 0, 10, 2));
            SSF_ASSERT(_SSFNANDUTErase(2));
            if (i != 0) SSF_ASSERT(_SSFNANDUTProgram(4, 0, 10, 2));
            b = _ssfNANDUTNand.sector[2].block;
            SSFNANDSimReadEccFailAt(&_ssfNANDUTSim, at, SSF_NAND_UT_READ_TRIES);
            SSF_ASSERT(_SSFNANDUTMount());
            SSFNANDSimDisarm(&_ssfNANDUTSim);

            /* A read that hid a block from the mount, or the commit from its first scan, is */
            /* not this test's; nor is one of a blank page after the commit                  */
            for (s = 0; s < SSF_NAND_UT_SECTORS; s++)
            { if (_SSFNANDUTSectorIs(s, _ssfNANDUTModel) == false) break; }
            if ((s < SSF_NAND_UT_SECTORS) || (_ssfNANDUTNand.sector[2].block != b)) continue;
            flags = _ssfNANDUTNand.sector[2].flags;
            if (((flags & (SSF_NAND_UT_SECTOR_WEAK | SSF_NAND_UT_SECTOR_NEWEST |
                           SSF_NAND_UT_SECTOR_DECAYED)) == SSF_NAND_UT_SECTOR_WEAK) &&
                (_ssfNANDUTNand.sector[2].nextPage ==
                 (_ssfNANDUTNand.sector[2].commitPage + 1u))) weak++;
            SSF_ASSERT(_SSFNANDUTProgram(0, 0, 10, 7));
            _SSFNANDUTCheck();
        }
        SSF_ASSERT(weak > 0);
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests the header checks of Mount against crafted flash (A3-10). Each page has valid      */
/* CRCs: a log page that names another sector or generation, or a length of 0 or past the        */
/* payload, is a page with no header; a record continues only on the next page at the next       */
/* offset; a payload that fails its CRC does not read; an image page of another generation does  */
/* not read; a commit counts only with its partition's image length; a log page past a clean     */
/* page proves no commit; of two commits with one generation the first block is the sector's.    */
/* --------------------------------------------------------------------------------------------- */
static void _SSFNANDUTCrafted(void)
{
    static const uint8_t at[4] =
    { SSF_NAND_UT_HDR_SECTOR, SSF_NAND_UT_HDR_GEN, SSF_NAND_UT_HDR_LEN, SSF_NAND_UT_HDR_LEN };
    static const uint8_t width[4] = { 2u, 4u, 2u, 2u };
    uint32_t value[4];
    uint32_t g;
    uint16_t block;
    uint16_t old;
    uint8_t n;

    /* The middle one of three records is no log page of the sector: its page is a lost one */
    for (n = 0; n < 4u; n++)
    {
        block = _SSFNANDUTThreeRecords();
        value[0] = 1u;
        value[1] = _ssfNANDUTNand.sector[0].generation + 1u;
        value[2] = 0;
        value[3] = SSF_NAND_UT_PAYLOAD + 1u;
        _SSFNANDUTCraftGet(block);
        _SSFNANDUTCraftHdr(2, at[n], width[n], value[n]);
        _SSFNANDUTCraftPut(block);
        SSF_ASSERT(_SSFNANDUTMount());
        SSF_ASSERT(_ssfNANDUTNand.sector[0].block == block);
        SSF_ASSERT((_ssfNANDUTNand.sector[0].flags & SSF_NAND_UT_SECTOR_LOST) != 0);
        SSF_ASSERT(_SSFNANDUTReads(0, 0, 10));
        SSF_ASSERT(_SSFNANDUTReads(0, 10, 1) == false);
        SSF_ASSERT(_SSFNANDUTReads(0, 20, 10));
    }

    /* A payload byte of the last page differs, under an ECC result of OK: the page is dropped */
    /* as a cut program is                                                                     */
    block = _SSFNANDUTThreeRecords();
    _SSFNANDUTCraftGet(block);
    _ssfNANDUTCraft[3][24u + 2u] ^= 0x01u;
    _SSFNANDUTCraftPut(block);
    SSF_ASSERT(_SSFNANDUTMount());
    memset(&_ssfNANDUTModel[20], 0xff, 10);
    SSF_ASSERT(_SSFNANDUTSectorIs(0, _ssfNANDUTModel));

    /* The second page of a record names an offset other than the next byte: no record */
    _SSFNANDUTFresh();
    SSF_ASSERT(_SSFNANDUTProgram(0, 0, 600, 1));
    block = _ssfNANDUTNand.sector[0].block;
    SSF_ASSERT(_ssfNANDUTNand.sector[0].nextPage == 3u);
    _SSFNANDUTCraftGet(block);
    _SSFNANDUTCraftHdr(2, SSF_NAND_UT_HDR_OFFSET, 4u, SSF_NAND_UT_PAYLOAD + 6u);
    _SSFNANDUTCraftPut(block);
    SSF_ASSERT(_SSFNANDUTMount());
    memset(_ssfNANDUTModel, 0xff, 600);
    SSF_ASSERT(_SSFNANDUTSectorIs(0, _ssfNANDUTModel));

    /* The second page of a record is not the page after the first: no record */
    _SSFNANDUTFresh();
    SSF_ASSERT(_SSFNANDUTProgram(0, 0, 600, 1));
    block = _ssfNANDUTNand.sector[0].block;
    _SSFNANDUTCraftGet(block);
    memcpy(_ssfNANDUTCraft[3], _ssfNANDUTCraft[2], sizeof(_ssfNANDUTCraft[3]));
    _ssfNANDUTCraftUsed[3] = true;
    _ssfNANDUTCraftUsed[2] = false;
    _SSFNANDUTCraftPut(block);
    SSF_ASSERT(_SSFNANDUTMount());
    memset(_ssfNANDUTModel, 0xff, 600);
    SSF_ASSERT(_SSFNANDUTSectorIs(0, _ssfNANDUTModel));

    /* An image page of another generation does not read; the next one does */
    block = _SSFNANDUTCompacted(&old);
    g = _ssfNANDUTNand.sector[0].generation;
    _SSFNANDUTCraftGet(block);
    _SSFNANDUTCraftHdr(0, SSF_NAND_UT_HDR_GEN, 4u, g - 1u);
    _SSFNANDUTCraftPut(block);
    SSF_ASSERT(_SSFNANDUTMount());
    SSF_ASSERT(_ssfNANDUTNand.sector[0].block == block);
    SSF_ASSERT(_SSFNANDUTReads(0, 0, 10) == false);
    SSF_ASSERT(_SSFNANDUTReads(0, SSF_NAND_UT_PAYLOAD, 10));

    /* A commit whose length is not its partition's image pages is none: the older block stands */
    block = _SSFNANDUTCompacted(&old);
    _SSFNANDUTCraftGet(block);
    _SSFNANDUTCraftHdr(SSF_NAND_UT_P0_IMAGE, SSF_NAND_UT_HDR_LEN, 2u, SSF_NAND_UT_P0_IMAGE - 1u);
    _SSFNANDUTCraftPut(block);
    SSF_ASSERT(_SSFNANDUTMount());
    SSF_ASSERT(_ssfNANDUTNand.sector[0].block == old);

    /* Nor is one that names a sector of the other partition, whose image is shorter */
    block = _SSFNANDUTCompacted(&old);
    _SSFNANDUTCraftGet(block);
    _SSFNANDUTCraftHdr(SSF_NAND_UT_P0_IMAGE, SSF_NAND_UT_HDR_SECTOR, 2u, SSF_NAND_UT_P0_SECTORS);
    _SSFNANDUTCraftPut(block);
    SSF_ASSERT(_SSFNANDUTMount());
    SSF_ASSERT(_ssfNANDUTNand.sector[0].block == old);
    SSF_ASSERT(_ssfNANDUTNand.sector[SSF_NAND_UT_P0_SECTORS].block == SSF_NAND_UT_NONE);

    /* No commit, and a log page past a clean page: the layer logs in page order, so the block */
    /* held no commit that decayed. It is garbage and the sector reads erased                  */
    block = _SSFNANDUTThreeRecords();
    _SSFNANDUTCraftGet(block);
    _SSFNANDUTCraftHdr(0, SSF_NAND_UT_HDR_KIND, 1u, (uint8_t)'X');
    _ssfNANDUTCraftUsed[1] = false;
    _SSFNANDUTCraftPut(block);
    SSF_ASSERT(_SSFNANDUTMount());
    SSF_ASSERT(_ssfNANDUTNand.sector[0].block == SSF_NAND_UT_NONE);
    memset(_ssfNANDUTModel, 0xff, 30);
    SSF_ASSERT(_SSFNANDUTSectorIs(0, _ssfNANDUTModel));

    /* Two commits of a sector with one generation: the block Mount reads first is the sector's */
    block = _SSFNANDUTCompacted(&old);
    g = _ssfNANDUTNand.sector[0].generation;
    _SSFNANDUTSetGen(block, g - 1u);
    SSF_ASSERT(_SSFNANDUTMount());
    SSF_ASSERT(_ssfNANDUTNand.sector[0].generation == (g - 1u));
    SSF_ASSERT(_ssfNANDUTNand.sector[0].block == SSF_MIN(block, old));
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests the bad-mark rule (A3-10): a mark with at most 3 bits clear over the layer's data  */
/* is taken for flipped bits, one with 4 is a mark; a mark over a page 0 that reads and has no   */
/* header, or over a block with neither commit nor log, is a bad block's however few bits are    */
/* clear. A mark read with a page 0 that does not correct is told by page 1 (C3-21).             */
/* --------------------------------------------------------------------------------------------- */
static void _SSFNANDUTMarkBits(void)
{
    SSFNANDGeometry_t geo;
    uint8_t now[SSF_NAND_UT_PAGE + SSF_NAND_UT_SPARE];
    uint16_t block;
    uint16_t old;
    uint8_t k;

    _SSFNANDUTFresh();
    SSF_ASSERT(_SSFNANDUTProgram(0, 0, 100, 1));
    block = _ssfNANDUTNand.sector[0].block;
    for (k = 0; k < 3u; k++) _SSFNANDUTFlipMark(block, k);
    SSF_ASSERT(_SSFNANDUTMount());
    SSF_ASSERT(_ssfNANDUTNand.blockState[block] != SSF_NAND_UT_STATE_BAD);
    _SSFNANDUTCheck();
    _SSFNANDUTFlipMark(block, 3);
    SSF_ASSERT(_SSFNANDUTMount());
    SSF_ASSERT(_ssfNANDUTNand.blockState[block] == SSF_NAND_UT_STATE_BAD);
    SSF_ASSERT(_ssfNANDUTNand.sector[0].block == SSF_NAND_UT_NONE);

    /* Page 0 reads and has no header: bad, though a commit follows */
    block = _SSFNANDUTCompacted(&old);
    _SSFNANDUTCraftGet(block);
    _ssfNANDUTCraft[0][0] ^= 0xffu;
    _ssfNANDUTCraft[0][_SSFNANDUTCopyB()] ^= 0xffu;
    _SSFNANDUTCraftPut(block);
    _SSFNANDUTFlipMark(block, 3);
    SSF_ASSERT(_SSFNANDUTMount());
    SSF_ASSERT(_ssfNANDUTNand.blockState[block] == SSF_NAND_UT_STATE_BAD);
    SSF_ASSERT(_ssfNANDUTNand.sector[0].block == old);

    /* Page 0 does not read: its mark is no more the block's than its lost header, and with a */
    /* header in page 1 the block is the layer's, however many bits of the mark are clear     */
    /* (C3-21); with none it is bad                                                           */
    block = _SSFNANDUTCompacted(&old);
    _SSFNANDUTDecay(block, 0, true);
    for (k = 0; k < 8u; k++) _SSFNANDUTFlipMark(block, k);
    SSF_ASSERT(_SSFNANDUTMount());
    SSF_ASSERT(_ssfNANDUTNand.blockState[block] == SSF_NAND_UT_STATE_ACTIVE);
    SSF_ASSERT(_ssfNANDUTNand.sector[0].block == block);
    SSF_ASSERT(_SSFNANDUTReads(0, 0, 10) == false);
    SSF_ASSERT(_SSFNANDUTReads(0, SSF_NAND_UT_PAYLOAD, 10));
    _SSFNANDUTFresh();
    SSF_ASSERT(_SSFNANDUTProgram(0, 0, 100, 1));
    SSF_ASSERT(_SSFNANDUTErase(0));
    block = _ssfNANDUTNand.sector[0].block;
    _SSFNANDUTDecay(block, 0, true);
    _SSFNANDUTFlipMark(block, 3);
    SSF_ASSERT(_SSFNANDUTMount());
    SSF_ASSERT(_ssfNANDUTNand.blockState[block] == SSF_NAND_UT_STATE_BAD);

    /* Page 1 tells: used, with no header either, the block is bad though a commit follows */
    block = _SSFNANDUTCompacted(&old);
    _SSFNANDUTDecay(block, 0, true);
    _SSFNANDUTDecay(block, 1, true);
    _SSFNANDUTFlipMark(block, 3);
    SSF_ASSERT(_SSFNANDUTMount());
    SSF_ASSERT(_ssfNANDUTNand.blockState[block] == SSF_NAND_UT_STATE_BAD);
    SSF_ASSERT(_ssfNANDUTNand.sector[0].block == old);

    /* The image of a compaction cut at its commit, which was not begun: no commit, no log */
    _SSFNANDUTFresh();
    SSF_ASSERT(_SSFNANDUTProgram(0, 0, 500, 1));
    SSF_ASSERT(_SSFNANDUTMount());
    SSFNANDSimCutAt(&_ssfNANDUTSim, SSF_NAND_UT_P0_IMAGE + 1u, SSF_NAND_SIM_CUT_CLEAN);
    SSF_ASSERT(_SSFNANDUTProgram(0, 500, 100, 2) == false);
    SSFNANDSimPowerOn(&_ssfNANDUTSim);
    SSF_ASSERT(_SSFNANDUTMount());
    block = _SSFNANDUTTakenBlock();
    SSF_ASSERT(_ssfNANDUTNand.blockState[block] != SSF_NAND_UT_STATE_BAD);
    _SSFNANDUTFlipMark(block, 3);
    SSF_ASSERT(_SSFNANDUTMount());
    SSF_ASSERT(_ssfNANDUTNand.blockState[block] == SSF_NAND_UT_STATE_BAD);
    _SSFNANDUTCheck();

    /* Format takes it for marked as well: the block is not erased */
    _SSFNANDUTGeo(&geo, NULL);
    SSFNANDUnmount(&_ssfNANDUTNand);
    SSF_ASSERT(SSFNANDFormat(&_ssfNANDUTNand, &_ssfNANDUTSim, &geo, _ssfNANDUTParts, 2));
    SSF_ASSERT(_SSFNANDUTPageGet(block, 0, now));
    SSF_ASSERT(now[SSF_NAND_UT_HDR_KIND] == (uint8_t)'I');
    SSF_ASSERT(_SSFNANDUTMount());
    SSF_ASSERT(_ssfNANDUTNand.blockState[block] == SSF_NAND_UT_STATE_BAD);
}

/* --------------------------------------------------------------------------------------------- */
/* Leaves sector 0 decayed: its newest block, returned, has a commit that does not read below a  */
/* log page, over the older block *oldOut.                                                       */
/* --------------------------------------------------------------------------------------------- */
static uint16_t _SSFNANDUTDecayed(uint16_t *oldOut)
{
    uint16_t block;

    block = _SSFNANDUTCompacted(oldOut);
    SSF_ASSERT(_SSFNANDUTProgram(0, 200, 100, 3));
    _SSFNANDUTDecay(block, SSF_NAND_UT_P0_IMAGE, false);
    SSF_ASSERT(_SSFNANDUTMount());
    SSF_ASSERT(_ssfNANDUTNand.sector[0].block == block);
    SSF_ASSERT((_ssfNANDUTNand.sector[0].flags & SSF_NAND_UT_SECTOR_DECAYED) != 0);
    SSF_ASSERT(_ssfNANDUTNand.blockState[*oldOut] == SSF_NAND_UT_STATE_STALE);
    return block;
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests that a block whose commit decayed is not taken for one no mount saw (C3-01): what  */
/* is read in the commit's place is an image page of an earlier session, below later floors. The */
/* sector stays on the block and its reads fail (the mount does not go back to older data).      */
/* --------------------------------------------------------------------------------------------- */
static void _SSFNANDUTDecayedStays(void)
{
    uint16_t block;
    uint16_t old;

    block = _SSFNANDUTCompacted(&old);
    SSF_ASSERT(_SSFNANDUTProgram(0, 200, 100, 3));
    SSF_ASSERT(_SSFNANDUTProgram(1, 0, 10, 4));
    SSF_ASSERT(_ssfNANDUTNand.floors[0] != 0u);
    SSF_ASSERT(_ssfNANDUTNand.sector[1].floor == _ssfNANDUTNand.floors[0]);
    _SSFNANDUTDecay(block, SSF_NAND_UT_P0_IMAGE, false);
    SSF_ASSERT(_SSFNANDUTMount());
    SSF_ASSERT(_ssfNANDUTNand.sector[0].block == block);
    SSF_ASSERT((_ssfNANDUTNand.sector[0].flags & SSF_NAND_UT_SECTOR_DECAYED) != 0);
    _SSFNANDUTIsUnreadable(0);
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests that the log page which tells a decayed commit is placed (C3-03): it is the newest */
/* page of the device, so the mount saw every page up to where it began.                         */
/* --------------------------------------------------------------------------------------------- */
static void _SSFNANDUTPlacedDecayed(void)
{
    uint16_t block;
    uint16_t old;

    block = _SSFNANDUTCompacted(&old);
    SSF_ASSERT(_SSFNANDUTProgram(1, 0, 10, 4));
    SSF_ASSERT(_SSFNANDUTProgram(0, 200, 100, 3));
    SSF_ASSERT(_ssfNANDUTNand.sequence > _ssfNANDUTNand.floors[0]);
    _SSFNANDUTDecay(block, SSF_NAND_UT_P0_IMAGE, false);
    SSF_ASSERT(_SSFNANDUTMount());
    SSF_ASSERT((_ssfNANDUTNand.sector[0].flags & SSF_NAND_UT_SECTOR_DECAYED) != 0);
    SSF_ASSERT(_ssfNANDUTNand.floors[0] == _ssfNANDUTNand.sequence);
    SSF_ASSERT(_ssfNANDUTNand.seen[0] == _ssfNANDUTNand.floors[0]);
}

/* --------------------------------------------------------------------------------------------- */
/* Fails, in RAM, every block that is not a sector's nor one of the two given, so that the layer */
/* has those alone to take.                                                                      */
/* --------------------------------------------------------------------------------------------- */
static void _SSFNANDUTLeave(uint16_t b0, uint16_t b1)
{
    uint16_t b;
    uint16_t s;

    for (b = 0; b < SSF_NAND_UT_BLOCKS; b++)
    {
        for (s = 0; (s < SSF_NAND_UT_SECTORS) && (_ssfNANDUTNand.sector[s].block != b); s++) { }
        if ((s < SSF_NAND_UT_SECTORS) || (b == b0) || (b == b1)) continue;
        _ssfNANDUTNand.blockState[b] = SSF_NAND_UT_STATE_FAILED;
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Returns the one landed block.                                                                 */
/* --------------------------------------------------------------------------------------------- */
static uint16_t _SSFNANDUTLandedBlock(void)
{
    uint16_t b;
    uint16_t landed = SSF_NAND_UT_BLOCKS;

    for (b = 0; b < SSF_NAND_UT_BLOCKS; b++)
    {
        if (_ssfNANDUTNand.blockState[b] != SSF_NAND_UT_STATE_LANDED) continue;
        SSF_ASSERT(landed == SSF_NAND_UT_BLOCKS);
        landed = b;
    }
    SSF_ASSERT(landed < SSF_NAND_UT_BLOCKS);
    return landed;
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests which block is taken and what becomes of a block (A3-10): a block whose log page   */
/* failed is retired; a superseded block is stale; a failed erase by the task or of a cut block  */
/* retires the block; the block under a decayed commit is not kept back; a landed block is used  */
/* when no other is left, after a kept one; an active block named in a grown-bad map stays       */
/* active; a weak sector with an empty commit alone gets a new empty commit.                     */
/* --------------------------------------------------------------------------------------------- */
static void _SSFNANDUTBlockUse(void)
{
    SSFNANDSimCounters_t c0;
    SSFNANDSimCounters_t c1;
    uint16_t block;
    uint16_t old;
    uint16_t landed;
    uint16_t b;
    uint8_t i;

    /* A log page's program fails: the block is retired, and stays so over a mount */
    _SSFNANDUTFresh();
    SSF_ASSERT(_SSFNANDUTProgram(0, 0, 10, 1));
    block = _ssfNANDUTNand.sector[0].block;
    SSFNANDSimFailAt(&_ssfNANDUTSim, 0, SSF_NAND_SIM_FAIL_STATUS);
    SSF_ASSERT(_SSFNANDUTProgram(0, 10, 10, 2));
    SSF_ASSERT(_ssfNANDUTNand.sector[0].block != block);
    SSF_ASSERT(_ssfNANDUTNand.blockState[block] == SSF_NAND_UT_STATE_FAILED);
    SSF_ASSERT(_SSFNANDUTMount());
    SSF_ASSERT(_ssfNANDUTNand.blockState[block] == SSF_NAND_UT_STATE_FAILED);
    _SSFNANDUTCheck();

    /* So is one whose log page reads back as written but does not correct */
    _SSFNANDUTFresh();
    SSF_ASSERT(_SSFNANDUTProgram(0, 0, 10, 1));
    block = _ssfNANDUTNand.sector[0].block;
    SSFNANDSimReadFaultAt(&_ssfNANDUTSim, block, _ssfNANDUTNand.sector[0].nextPage,
                          SSF_NAND_SIM_READ_FAULT_ECC, 2u);
    SSF_ASSERT(_SSFNANDUTProgram(0, 10, 10, 2));
    SSF_ASSERT(_ssfNANDUTNand.blockState[block] == SSF_NAND_UT_STATE_FAILED);
    _SSFNANDUTCheck();

    /* A block a compaction supersedes is stale */
    block = _SSFNANDUTCompacted(&old);
    SSF_ASSERT(_ssfNANDUTNand.blockState[old] == SSF_NAND_UT_STATE_STALE);

    /* The task's erase ahead fails, or a program's: the block is failed, not erased */
    _SSFNANDUTFresh();
    SSFNANDSimFailAt(&_ssfNANDUTSim, 0, SSF_NAND_SIM_FAIL_STATUS);
    if (SSF_NAND_PRE_ERASED != 0) SSF_ASSERT(SSFNANDTask(&_ssfNANDUTNand));
    else SSF_ASSERT(_SSFNANDUTProgram(1, 0, 10, 1));
    SSF_ASSERT(_SSFNANDUTFailedBlocks() == 1u);
    for (b = 0; b < SSF_NAND_UT_BLOCKS; b++)
    { SSF_ASSERT(_ssfNANDUTNand.blockState[b] != SSF_NAND_UT_STATE_ERASED); }
    while (SSFNANDTask(&_ssfNANDUTNand)) { _SSFNANDUTCacheCheck(); }
    SSF_ASSERT(_SSFNANDUTProgram(0, 0, 10, 1));
    _SSFNANDUTCheck();

    /* An upper erase's commit, cut, reads erased with a corrected bit: its block may hold a */
    /* commit and is erased before the next write; that erase fails and the block is failed  */
    _SSFNANDUTFresh();
    SSF_ASSERT(_SSFNANDUTProgram(0, 0, 10, 1));
    SSFNANDSimCutAt(&_ssfNANDUTSim, 1u, SSF_NAND_SIM_CUT_NEARLY_ERASED);
    SSF_ASSERT(_SSFNANDUTErase(0) == false);
    SSFNANDSimPowerOn(&_ssfNANDUTSim);
    SSF_ASSERT(_SSFNANDUTMount());
    for (block = 0; _ssfNANDUTNand.blockState[block] != SSF_NAND_UT_STATE_CUT; block++)
    { SSF_ASSERT(block < (SSF_NAND_UT_BLOCKS - 1u)); }
    SSFNANDSimFailAt(&_ssfNANDUTSim, 0, SSF_NAND_SIM_FAIL_STATUS);
    SSF_ASSERT(_SSFNANDUTProgram(1, 0, 10, 2));
    SSF_ASSERT(_ssfNANDUTNand.blockState[block] == SSF_NAND_UT_STATE_FAILED);
    _SSFNANDUTCheck();

    /* The block under a decayed commit is not kept back: Mount does not go back to it. It is */
    /* the least worn, and the next block taken                                                */
    block = _SSFNANDUTDecayed(&old);
    for (b = 0; b < SSF_NAND_UT_BLOCKS; b++)
    { if (b != old) _ssfNANDUTNand.eraseCount[b] += 100u; }
    SSF_ASSERT(_SSFNANDUTProgram(3, 0, 10, 4));
    SSF_ASSERT(_ssfNANDUTNand.sector[3].block == old);
    SSF_ASSERT(_ssfNANDUTNand.sector[0].block == block);

    /* A landed block is used when no other block is left */
    _SSFNANDUTFresh();
    SSF_ASSERT(_SSFNANDUTProgram(0, 0, 500, 1));
    SSF_ASSERT(_SSFNANDUTMount());
    SSFNANDSimCutAt(&_ssfNANDUTSim, SSF_NAND_UT_P0_IMAGE + 1u, SSF_NAND_SIM_CUT_TORN);
    SSF_ASSERT(_SSFNANDUTProgram(0, 500, 100, 2) == false);
    SSFNANDSimPowerOn(&_ssfNANDUTSim);
    SSF_ASSERT(_SSFNANDUTMount());
    landed = _SSFNANDUTLandedBlock();
    _SSFNANDUTLeave(landed, landed);
    SSF_ASSERT(_SSFNANDUTProgram(0, 500, 100, 2));
    SSF_ASSERT(_ssfNANDUTNand.sector[0].block == landed);
    _SSFNANDUTCheck();

    /* With a kept block (the one before sector 1's commit, the newest page) and a landed one */
    /* (of sector 0's cut compaction) left, the kept one is taken first                        */
    _SSFNANDUTFresh();
    SSF_ASSERT(_SSFNANDUTProgram(0, 0, 500, 1));
    SSF_ASSERT(_SSFNANDUTProgram(1, 0, 100, 4));
    old = _ssfNANDUTNand.sector[1].block;
    SSF_ASSERT(_SSFNANDUTMount());
    SSF_ASSERT(_SSFNANDUTProgram(1, 100, 10, 5));
    SSF_ASSERT(_ssfNANDUTNand.sector[1].block != old);
    _ssfNANDUTNand.eraseCount[old] += 2u;         /* So that the cut compaction leaves it */
    SSFNANDSimCutAt(&_ssfNANDUTSim, SSF_NAND_UT_P0_IMAGE + 1u, SSF_NAND_SIM_CUT_TORN);
    SSF_ASSERT(_SSFNANDUTProgram(0, 500, 100, 2) == false);
    SSFNANDSimPowerOn(&_ssfNANDUTSim);
    SSF_ASSERT(_SSFNANDUTMount());
    landed = _SSFNANDUTLandedBlock();
    SSF_ASSERT(_ssfNANDUTNand.blockSector[landed] == 0);
    SSF_ASSERT(_ssfNANDUTNand.blockState[old] == SSF_NAND_UT_STATE_STALE);
    SSF_ASSERT(_ssfNANDUTNand.sector[1].olderBlock == old);
    SSF_ASSERT(_ssfNANDUTNand.sector[1].nextPage == (_ssfNANDUTNand.sector[1].commitPage + 1u));
    _SSFNANDUTLeave(landed, old);
    SSF_ASSERT(_SSFNANDUTProgram(0, 500, 100, 2));
    SSF_ASSERT(_ssfNANDUTNand.sector[0].block == old);
    _SSFNANDUTCheck();

    /* A block whose log page failed is in the grown-bad map of later commits. The block that */
    /* took its data is lost, and Mount goes back to it: it stays active and keeps its data   */
    _SSFNANDUTFresh();
    SSF_ASSERT(_SSFNANDUTProgram(0, 0, 10, 1));
    old = _ssfNANDUTNand.sector[0].block;
    SSFNANDSimFailAt(&_ssfNANDUTSim, 0, SSF_NAND_SIM_FAIL_STATUS);
    SSF_ASSERT(_SSFNANDUTProgram(0, 10, 10, 2));
    block = _ssfNANDUTNand.sector[0].block;
    SSF_ASSERT(_ssfNANDUTNand.sector[0].commitPage == SSF_NAND_UT_P0_IMAGE);
    SSF_ASSERT(_SSFNANDUTProgram(1, 0, 10, 3));
    _SSFNANDUTDecay(block, SSF_NAND_UT_P0_IMAGE, true);
    SSF_ASSERT(_SSFNANDUTMount());
    SSF_ASSERT(_ssfNANDUTNand.sector[0].block == old);
    SSF_ASSERT(_ssfNANDUTNand.blockState[old] == SSF_NAND_UT_STATE_ACTIVE);
    memset(&_ssfNANDUTModel[10], 0xff, 10);
    SSF_ASSERT(_SSFNANDUTSectorIs(0, _ssfNANDUTModel));
    SSF_ASSERT(_SSFNANDUTSectorIs(1, _ssfNANDUTModel));

    /* A sector with an empty commit alone holds the newest page: the first write to another */
    /* sector gives it a new empty commit, not its image. As the first commit after a mount  */
    /* it follows the image of an erased sector (C3-01), which an erase replaces             */
    for (i = 0; i < 2u; i++)
    {
        _SSFNANDUTFresh();
        SSF_ASSERT(_SSFNANDUTProgram(0, 0, 10, 1));
        SSF_ASSERT(_SSFNANDUTErase(0));
        SSF_ASSERT(_SSFNANDUTMount());
        block = _ssfNANDUTNand.sector[0].block;
        if (i == 1u) _ssfNANDUTNand.isCommitted = true;
        SSFNANDSimGetCounters(&_ssfNANDUTSim, &c0);
        SSF_ASSERT(_SSFNANDUTProgram(1, 0, 10, 2));
        SSFNANDSimGetCounters(&_ssfNANDUTSim, &c1);
        SSF_ASSERT(_ssfNANDUTNand.sector[0].block != block);
        SSF_ASSERT(_ssfNANDUTNand.sector[0].commitPage == ((i == 0u) ? SSF_NAND_UT_P0_IMAGE : 0u));
        SSF_ASSERT(c1.programs == (c0.programs + ((i == 0u) ? SSF_NAND_UT_P0_IMAGE : 0u) + 3u));
        SSF_ASSERT(_SSFNANDUTErase(0));
        SSFNANDSimGetCounters(&_ssfNANDUTSim, &c0);
        SSF_ASSERT(c0.programs == (c1.programs + ((i == 0u) ? 1u : 0u)));
        SSF_ASSERT(_ssfNANDUTNand.sector[0].commitPage == 0u);
        _SSFNANDUTCheck();
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if page 0 of block reads from the simulator erased with bits corrected.          */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFNANDUTIsBlank(uint16_t block)
{
    uint8_t now[SSF_NAND_UT_PAGE + SSF_NAND_UT_SPARE];
    SSFNANDEcc_t ecc = SSF_NAND_ECC_UNCORRECTABLE;
    size_t i;

    SSF_ASSERT(SSFNANDSimPageRead(&_ssfNANDUTSim, block, 0, now, &now[SSF_NAND_UT_PAGE], &ecc,
                                  NULL));
    for (i = 0; (i < sizeof(now)) && (now[i] == 0xffu); i++) { }
    return (i == sizeof(now)) && (ecc == SSF_NAND_ECC_CORRECTED);
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests reads that must reach the device, and scrub marks (A3-10): the check of a cut      */
/* record before an erase and the patrol are not answered from the page cache; a count that is   */
/* not reported scrubs at any correction; a scrub that fails drops its mark; the task leaves a   */
/* decayed sector alone; a page 0 that reads erased with a corrected bit is not a clean one.     */
/* --------------------------------------------------------------------------------------------- */
static void _SSFNANDUTDeviceReads(void)
{
    uint8_t saved[SSF_NAND_UT_BLOCKS];
    uint32_t cutAt;
    uint16_t block;
    uint16_t old;
    uint16_t b;
    uint16_t seen = 0;
    uint8_t i;

    /* A cut record reads at the mount and is read by the upper volume: the page cache holds  */
    /* it. It decays: an erase of its sector reads the device and asks for a new mount        */
    _SSFNANDUTFresh();
    SSF_ASSERT(_SSFNANDUTProgram(0, 0, 10, 1));
    SSFNANDSimCutAt(&_ssfNANDUTSim, 0, SSF_NAND_SIM_CUT_MARGINAL);
    SSF_ASSERT(_SSFNANDUTProgram(0, 10, 10, 2) == false);
    SSFNANDSimPowerOn(&_ssfNANDUTSim);
    SSF_ASSERT(_SSFNANDUTMount());
    memcpy(&_ssfNANDUTModel[10], _ssfNANDUTData, 10);
    SSF_ASSERT(_SSFNANDUTSectorIs(0, _ssfNANDUTModel));
    SSFNANDSimAge(&_ssfNANDUTSim);
    SSF_ASSERT(SSFNANDIsRemountNeeded(&_ssfNANDUTNand) == false);
    SSF_ASSERT(_SSFNANDUTErase(0) == false);
    SSF_ASSERT(SSFNANDIsRemountNeeded(&_ssfNANDUTNand));
    memset(&_ssfNANDUTModel[10], 0xff, 10);
    SSF_ASSERT(_SSFNANDUTMount());
    _SSFNANDUTCheck();

    /* The patrol reads a page the cache holds from the device: it finds the bits that came */
    _SSFNANDUTFresh();
    SSF_ASSERT(_SSFNANDUTProgram(0, 0, 10, 1));
    block = _ssfNANDUTNand.sector[0].block;
    while (SSFNANDTask(&_ssfNANDUTNand)) { _SSFNANDUTCacheCheck(); }
    _ssfNANDUTNand.patrolSector = 0;
    _ssfNANDUTNand.patrolPage = 1u;
    SSF_ASSERT(_SSFNANDUTSectorIs(0, _ssfNANDUTModel));
    SSF_ASSERT(SSFNANDSimFlipBit(&_ssfNANDUTSim, block, 1, 30, 1));
    SSF_ASSERT(SSFNANDSimFlipBit(&_ssfNANDUTSim, block, 1, 31, 2));
    SSF_ASSERT(SSFNANDTask(&_ssfNANDUTNand));
    SSF_ASSERT(_SSFNANDUTTaskMoves(0, 10u));
    _SSFNANDUTCheck();

    /* A device that does not report its corrected bits: one corrected bit marks the sector */
    _ssfNANDUTIsBitCount = false;
    _SSFNANDUTFresh();
    SSF_ASSERT(_SSFNANDUTProgram(0, 0, 100, 1));
    SSF_ASSERT(_SSFNANDUTProgram(1, 0, 10, 2));               /* Page cache: off sector 0 */
    block = _ssfNANDUTNand.sector[0].block;
    SSF_ASSERT(SSFNANDSimFlipBit(&_ssfNANDUTSim, block, 1, 30, 1));
    SSF_ASSERT(_SSFNANDUTSectorIs(0, _ssfNANDUTModel));
    SSF_ASSERT((_ssfNANDUTNand.sector[0].flags & SSF_NAND_UT_SECTOR_SCRUB) != 0);
    SSF_ASSERT(_SSFNANDUTTaskMoves(0, 50u));
    _SSFNANDUTCheck();
    _ssfNANDUTIsBitCount = true;

    /* A scrub that finds no block drops its mark: the task does not try at every step */
    _SSFNANDUTFresh();
    SSF_ASSERT(_SSFNANDUTProgram(0, 0, 100, 1));
    SSF_ASSERT(_SSFNANDUTProgram(1, 0, 10, 2));               /* Page cache: off sector 0 */
    block = _ssfNANDUTNand.sector[0].block;
    SSF_ASSERT(SSFNANDSimFlipBit(&_ssfNANDUTSim, block, 1, 30, 1));
    SSF_ASSERT(SSFNANDSimFlipBit(&_ssfNANDUTSim, block, 1, 31, 2));
    SSF_ASSERT(_SSFNANDUTSectorIs(0, _ssfNANDUTModel));
    SSF_ASSERT((_ssfNANDUTNand.sector[0].flags & SSF_NAND_UT_SECTOR_SCRUB) != 0);
    _SSFNANDUTHoldBlocks(0, saved);
    SSF_ASSERT(SSFNANDTask(&_ssfNANDUTNand));
    SSF_ASSERT((_ssfNANDUTNand.sector[0].flags & SSF_NAND_UT_SECTOR_SCRUB) == 0);
    SSF_ASSERT(_ssfNANDUTNand.sector[0].block == block);
    _SSFNANDUTGiveBlocks(0, saved);
    _SSFNANDUTCheck();

    /* A decayed sector's block has two corrected bits in page 0: the patrol marks the sector, */
    /* and the task does not compact it, which would write its image blank                     */
    block = _SSFNANDUTDecayed(&old);
    SSF_ASSERT(SSFNANDSimFlipBit(&_ssfNANDUTSim, block, 0, 300, 1));
    SSF_ASSERT(SSFNANDSimFlipBit(&_ssfNANDUTSim, block, 0, 301, 2));
    for (i = 0; i < 60u; i++) (void)SSFNANDTask(&_ssfNANDUTNand);
    SSF_ASSERT((_ssfNANDUTNand.sector[0].flags & SSF_NAND_UT_SECTOR_SCRUB) != 0);
    SSF_ASSERT((_ssfNANDUTNand.sector[0].flags & SSF_NAND_UT_SECTOR_DECAYED) != 0);
    SSF_ASSERT(_ssfNANDUTNand.sector[0].block == block);

    /* An upper erase is cut at each of its operations, and what the cut touched reads erased */
    /* with a corrected bit: a block with such a page 0 is not a free one, as it may hold a   */
    /* commit that reads later. It is erased before the next write (A3-07)                    */
    for (cutAt = 0; ; cutAt++)
    {
        _SSFNANDUTFresh();
        SSF_ASSERT(_SSFNANDUTProgram(0, 0, 10, 1));
        SSFNANDSimCutAt(&_ssfNANDUTSim, cutAt, SSF_NAND_SIM_CUT_NEARLY_ERASED);
        if (_SSFNANDUTErase(0)) break;
        SSFNANDSimPowerOn(&_ssfNANDUTSim);
        SSF_ASSERT(_SSFNANDUTMount());
        for (b = 0; b < SSF_NAND_UT_BLOCKS; b++)
        {
            if (_SSFNANDUTIsBlank(b) == false) continue;
            SSF_ASSERT(_ssfNANDUTNand.blockState[b] == SSF_NAND_UT_STATE_CUT);
            seen++;
        }
        _SSFNANDUTCheck();
    }
    SSF_ASSERT((cutAt == 2u) && (seen == 2u));
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests a device with one codeword a page (A3-10): header copy B is then the last 24 bytes */
/* of the page, not the start of a last codeword.                                                */
/* --------------------------------------------------------------------------------------------- */
static void _SSFNANDUTOneCodeword(void)
{
    uint16_t block;
    uint16_t i;

    _ssfNANDUTCodewords = 1u;
    _SSFNANDUTBasic();
    _SSFNANDUTCycles();
    _SSFNANDUTCuts(SSF_NAND_SIM_CUT_TORN);
    _SSFNANDUTFailures(SSF_NAND_SIM_FAIL_STATUS);
    _SSFNANDUTTask();
    if (SSF_NAND_SIM_MAX_ERRORS < SSF_NAND_UT_ERRORS)
    {
        _ssfNANDUTCodewords = SSF_NAND_UT_CW;
        return;
    }

    /* A page that lost copy A and does not correct keeps its header in copy B: the last log */
    /* page of a sector with a newer page elsewhere is a decayed one, and its bytes fail      */
    _SSFNANDUTFresh();
    SSF_ASSERT(_SSFNANDUTProgram(0, 0, 10, 1));
    SSF_ASSERT(_SSFNANDUTProgram(0, 10, 10, 2));
    SSF_ASSERT(_SSFNANDUTProgram(1, 0, 10, 3));
    block = _ssfNANDUTNand.sector[0].block;
    for (i = 5u; i < 8u; i++)
    { SSF_ASSERT(SSFNANDSimFlipBit(&_ssfNANDUTSim, block, 2, i, 0)); }
    SSF_ASSERT(_SSFNANDUTMount());
    SSF_ASSERT(_SSFNANDUTReads(0, 0, 10));
    SSF_ASSERT(_SSFNANDUTReads(0, 10, 10) == false);
    SSF_ASSERT(_SSFNANDUTSectorIs(1, _ssfNANDUTModel));
    _ssfNANDUTCodewords = SSF_NAND_UT_CW;
}

/* --------------------------------------------------------------------------------------------- */
/* Geometries (C3-12): each at an end of a bound the configuration check has, as far as the      */
/* options reach. A block count holds the sectors, the reserve or 4 blocks, and a bad block. A   */
/* reserve above 64 is held by the row with the most blocks alone, for the memory of the others. */
/* --------------------------------------------------------------------------------------------- */
#define SSF_NAND_UT_GEO_SPARE  (((SSF_NAND_SPARE_BLOCKS <= 4u) ? 4u : \
                                 SSF_MIN(SSF_NAND_SPARE_BLOCKS, 64u)) + 1u)
/* The most blocks whose map, with the floors and 3 pages' marks, fills the payload of 512 bytes */
#define SSF_NAND_UT_GEO_BLOCKS SSF_MIN(SSF_NAND_MAX_BLOCKS, 3448u)
#define SSF_NAND_UT_GEO_PPB    SSF_MIN(SSF_NAND_MAX_PAGES_PER_BLOCK, 512u)
#define SSF_NAND_UT_GEO_PAGE   (SSF_NAND_MAX_PAGE_SIZE - (SSF_NAND_MAX_PAGE_SIZE % 16u))
#define SSF_NAND_UT_GEO_CW     (((SSF_NAND_SIM_MAX_CODEWORDS < 16u) || \
                                 (SSF_NAND_MAX_SPARE_SIZE < 16u)) ? 1u : 16u)
#define SSF_NAND_UT_GEO_SPARE_SIZE (SSF_NAND_MAX_SPARE_SIZE - \
                                    (SSF_NAND_MAX_SPARE_SIZE % SSF_NAND_UT_GEO_CW))
#define SSF_NAND_UT_GEO_SECTORS SSF_MIN(SSF_NAND_MAX_SECTORS, 64u)
#define SSF_NAND_UT_GEO_MEM(blocks, ppb, page, spare) \
    ((((size_t)(blocks)) * (ppb) * ((size_t)(page) + (spare) + 1u)) + ((size_t)(blocks) * 3u))

typedef struct
{
    uint16_t blockCount;
    uint16_t pagesPerBlock;
    uint16_t pageSize;
    uint16_t spareSize;
    uint8_t codewords;
    uint8_t bbmOffset;
    uint8_t partCount;
    SSFNANDPartConfig_t parts[2];
} SSFNANDUTGeo_t;

static const SSFNANDUTGeo_t _ssfNANDUTGeos[] =
{
    /* The most blocks, the fewest pages a block, and a sector that fills its one image page */
    { SSF_NAND_UT_GEO_BLOCKS, 3u, 512u, 16u, 1u, 15u, 1u, { { 2u, 464u }, { 0, 0 } } },
    /* The most pages a block, all but two in an image; sectors of one byte */
    { 4u + SSF_NAND_UT_GEO_SPARE, SSF_NAND_UT_GEO_PPB, 512u, 16u, 2u, 8u, 2u,
      { { 1u, (SSF_NAND_UT_GEO_PPB - 2u) * 464u }, { 3u, 1u } } },
    /* The largest page and spare, the most codewords, the last bad mark byte */
    { 3u + SSF_NAND_UT_GEO_SPARE, 5u, SSF_NAND_UT_GEO_PAGE, SSF_NAND_UT_GEO_SPARE_SIZE,
      SSF_NAND_UT_GEO_CW, (uint8_t)(SSF_MIN(SSF_NAND_UT_GEO_SPARE_SIZE, 256u) - 1u), 2u,
      { { 2u, ((SSF_NAND_UT_GEO_PAGE - 48u) * 2u) + 1u }, { 1u, 100u } } },
    /* The most sectors, the smallest spare */
    { SSF_NAND_UT_GEO_SECTORS + SSF_NAND_UT_GEO_SPARE, 4u, 512u, 1u, 1u, 0, 1u,
      { { SSF_NAND_UT_GEO_SECTORS, 465u }, { 0, 0 } } },
    /* A page and codewords of odd size */
    { 3u + SSF_NAND_UT_GEO_SPARE, 6u, 771u, 9u, 3u, 4u, 2u, { { 2u, 1000u }, { 1u, 723u } } },
    /* The fewest blocks: only with a reserve of at most one */
    { 2u, 8u, 512u, 16u, 2u, 0, 1u, { { 1u, 1024u }, { 0, 0 } } }
};

static union
{
    uint8_t blocks[SSF_NAND_UT_GEO_MEM(SSF_NAND_UT_GEO_BLOCKS, 3u, 512u, 16u)];
    uint8_t pages[SSF_NAND_UT_GEO_MEM(4u + SSF_NAND_UT_GEO_SPARE, SSF_NAND_UT_GEO_PPB, 512u, 16u)];
    uint8_t page[SSF_NAND_UT_GEO_MEM(3u + SSF_NAND_UT_GEO_SPARE, 5u, SSF_NAND_UT_GEO_PAGE,
                                     SSF_NAND_UT_GEO_SPARE_SIZE)];
    uint8_t sectors[SSF_NAND_UT_GEO_MEM(SSF_NAND_UT_GEO_SECTORS + SSF_NAND_UT_GEO_SPARE, 4u, 512u,
                                        1u)];
    uint8_t odd[SSF_NAND_UT_GEO_MEM(3u + SSF_NAND_UT_GEO_SPARE, 6u, 771u, 9u)];
    uint8_t few[SSF_NAND_UT_GEO_MEM(2u, 8u, 512u, 16u)];
} _ssfNANDUTGeoMem;

/* What a sector holds: its first used bytes are the pattern of tag, the others are erased */
typedef struct
{
    uint32_t used;
    uint8_t tag;
} SSFNANDUTGeoSector_t;

static SSFNANDUTGeoSector_t _ssfNANDUTGeoSectors[SSF_NAND_MAX_SECTORS];
static uint8_t _ssfNANDUTGeoBuf[SSF_NAND_MAX_PAGE_SIZE * 2u];

/* --------------------------------------------------------------------------------------------- */
/* Returns byte i of the pattern of tag.                                                         */
/* --------------------------------------------------------------------------------------------- */
static uint8_t _SSFNANDUTGeoByte(uint8_t tag, uint32_t i)
{
    return (uint8_t)((i * 31u) + ((i >> 8) * 7u) + (tag * 13u));
}

/* --------------------------------------------------------------------------------------------- */
/* Mounts the layer with geo and row's partitions, unmounting it first if it is mounted.         */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFNANDUTGeoMount(const SSFNANDUTGeo_t *row, const SSFNANDGeometry_t *geo)
{
    if (_ssfNANDUTNand.magic != 0) SSFNANDUnmount(&_ssfNANDUTNand);
    return SSFNANDMount(&_ssfNANDUTNand, &_ssfNANDUTSim, geo, row->parts, row->partCount);
}

/* --------------------------------------------------------------------------------------------- */
/* Asserts sector s, sector i of partition p, reads as its model.                                */
/* --------------------------------------------------------------------------------------------- */
static void _SSFNANDUTGeoIs(const SSFNANDUTGeo_t *row, uint8_t p, uint16_t i, uint16_t s)
{
    SSFNANDPart_t *part = SSFNANDGetPart(&_ssfNANDUTNand, p);
    uint32_t size = row->parts[p].sectorSize;
    uint32_t at;
    uint32_t n;
    uint32_t k;
    uint8_t want;

    for (at = 0; at < size; at += n)
    {
        n = SSF_MIN(size - at, (uint32_t)sizeof(_ssfNANDUTGeoBuf));
        SSF_ASSERT(SSFNANDRead(part, (i * size) + at, _ssfNANDUTGeoBuf, n));
        for (k = 0; k < n; k++)
        {
            want = 0xffu;
            if ((at + k) < _ssfNANDUTGeoSectors[s].used)
            { want = _SSFNANDUTGeoByte(_ssfNANDUTGeoSectors[s].tag, at + k); }
            SSF_ASSERT(_ssfNANDUTGeoBuf[k] == want);
        }
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Asserts every sector of row reads as its model.                                               */
/* --------------------------------------------------------------------------------------------- */
static void _SSFNANDUTGeoCheck(const SSFNANDUTGeo_t *row)
{
    uint16_t s = 0;
    uint16_t i;
    uint8_t p;

    for (p = 0; p < row->partCount; p++)
    { for (i = 0; i < row->parts[p].sectorCount; i++) _SSFNANDUTGeoIs(row, p, i, s++); }
}

/* --------------------------------------------------------------------------------------------- */
/* Appends len bytes, at most the rest of the sector, to sector s, sector i of partition p; a    */
/* full sector is erased first.                                                                  */
/* --------------------------------------------------------------------------------------------- */
static void _SSFNANDUTGeoAppend(const SSFNANDUTGeo_t *row, uint8_t p, uint16_t i, uint16_t s,
                                uint32_t len)
{
    SSFNANDUTGeoSector_t *model = &_ssfNANDUTGeoSectors[s];
    SSFNANDPart_t *part = SSFNANDGetPart(&_ssfNANDUTNand, p);
    uint32_t size = row->parts[p].sectorSize;
    uint32_t k;

    if (model->used == size)
    {
        SSF_ASSERT(SSFNANDEraseStart(part, i * size));
        model->used = 0;
        model->tag++;
    }
    len = SSF_MIN(SSF_MIN(len, size - model->used), (uint32_t)sizeof(_ssfNANDUTGeoBuf));
    for (k = 0; k < len; k++)
    { _ssfNANDUTGeoBuf[k] = _SSFNANDUTGeoByte(model->tag, model->used + k); }
    SSF_ASSERT(SSFNANDProgram(part, (i * size) + model->used, _ssfNANDUTGeoBuf, len));
    model->used += len;
}

/* --------------------------------------------------------------------------------------------- */
/* Has the task rewrite sector 0, as for a scrub.                                                */
/* --------------------------------------------------------------------------------------------- */
static void _SSFNANDUTGeoScrub(void)
{
    uint16_t block = _ssfNANDUTNand.sector[0].block;
    uint32_t i;

    _ssfNANDUTNand.sector[0].flags = SSF_NAND_UT_SECTOR_SCRUB;
    for (i = 0; _ssfNANDUTNand.sector[0].block == block; i++)
    {
        SSF_ASSERT(i <= _ssfNANDUTNand.geo.blockCount);
        (void)SSFNANDTask(&_ssfNANDUTNand);
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests the device of row: factory bad mark, appends of every page fill, erases, task      */
/* steps and mounts against a model; the fewest blocks Mount takes; the last block's bit of the  */
/* grown-bad map; the mark of the last image page (ND17), which is written blank.                */
/* --------------------------------------------------------------------------------------------- */
static void _SSFNANDUTGeometry(const SSFNANDUTGeo_t *row)
{
    SSFNANDGeometry_t geo;
    SSFNANDSimGeometry_t simGeo;
    SSFNANDEcc_t ecc;
    uint32_t payload = (uint32_t)row->pageSize - 48u;
    uint32_t lens[6];
    uint32_t len;
    uint16_t total = 0;
    uint16_t last = (uint16_t)(row->blockCount - 1u);
    uint16_t image;
    uint16_t block;
    uint16_t round;
    uint16_t s;
    uint16_t i;
    uint8_t p;

    /* Do the options hold the row? */
    for (p = 0; p < row->partCount; p++) total = (uint16_t)(total + row->parts[p].sectorCount);
    if ((row->blockCount > SSF_NAND_MAX_BLOCKS) || (row->pageSize > SSF_NAND_MAX_PAGE_SIZE) ||
        (row->pagesPerBlock > SSF_NAND_MAX_PAGES_PER_BLOCK) || (total > SSF_NAND_MAX_SECTORS) ||
        (row->spareSize > SSF_NAND_MAX_SPARE_SIZE) ||
        (((uint32_t)row->partCount - 1u) >= SSF_NAND_MAX_PARTS) ||
        (row->codewords > SSF_NAND_SIM_MAX_CODEWORDS) ||
        (((uint32_t)total + SSF_NAND_SPARE_BLOCKS) > row->blockCount)) return;

    memset(&geo, 0, sizeof(geo));
    geo.blockCount = row->blockCount;
    geo.pagesPerBlock = row->pagesPerBlock;
    geo.pageSize = row->pageSize;
    geo.spareSize = row->spareSize;
    geo.codewords = row->codewords;
    geo.bbmOffset = row->bbmOffset;
    geo.scrubBits = 2u;
    memset(&simGeo, 0, sizeof(simGeo));
    simGeo.blockCount = row->blockCount;
    simGeo.pagesPerBlock = row->pagesPerBlock;
    simGeo.pageSize = row->pageSize;
    simGeo.spareSize = row->spareSize;
    simGeo.codewords = row->codewords;
    simGeo.eccBits = 2u;
    simGeo.bbmOffset = row->bbmOffset;
    simGeo.isBitCountReported = true;
    if (_ssfNANDUTNand.magic != 0) SSFNANDUnmount(&_ssfNANDUTNand);
    if (_ssfNANDUTSim.magic != 0) SSFNANDSimDeInit(&_ssfNANDUTSim);
    SSFNANDSimInit(&_ssfNANDUTSim, (uint8_t *)&_ssfNANDUTGeoMem, sizeof(_ssfNANDUTGeoMem), &simGeo,
                   NULL);
    memset(_ssfNANDUTGeoSectors, 0, sizeof(_ssfNANDUTGeoSectors));

    /* The simulator traps an erase or a program of the factory bad block */
    if (row->blockCount > (total + SSF_NAND_SPARE_BLOCKS + 1u))
    { SSFNANDSimSetFactoryBad(&_ssfNANDUTSim, 0); }
    SSF_ASSERT(SSFNANDFormat(&_ssfNANDUTNand, &_ssfNANDUTSim, &geo, row->parts, row->partCount));
    SSF_ASSERT(_SSFNANDUTGeoMount(row, &geo));
    _SSFNANDUTGeoCheck(row);

    lens[0] = payload + 1u;
    lens[1] = 1u;
    lens[2] = payload;
    lens[3] = payload * 2u;
    lens[4] = payload - 1u;
    lens[5] = 7u;
    for (round = 0; round < 18u; round++)
    {
        for (p = 0, s = 0; p < row->partCount; p++)
        {
            for (i = 0; i < row->parts[p].sectorCount; i++, s++)
            {
                _SSFNANDUTGeoAppend(row, p, i, s, lens[(round + s) % 6u]);
                (void)SSFNANDTask(&_ssfNANDUTNand);
            }
        }
        _SSFNANDUTGeoCheck(row);
        if ((round % 3u) != 2u) continue;
        SSF_ASSERT(_SSFNANDUTGeoMount(row, &geo));
        _SSFNANDUTGeoCheck(row);
    }

    /* A sector whose last image page does not read is rewritten: the page is written blank and */
    /* marked, and the mark outlives a mount                                                    */
    while (_ssfNANDUTGeoSectors[0].used < row->parts[0].sectorSize)
    { _SSFNANDUTGeoAppend(row, 0, 0, 0, payload); }
    _SSFNANDUTGeoScrub();
    image = _ssfNANDUTNand.sector[0].commitPage;
    SSF_ASSERT(image == ((row->parts[0].sectorSize + payload - 1u) / payload));
    SSFNANDSimReadFaultAt(&_ssfNANDUTSim, _ssfNANDUTNand.sector[0].block, (uint16_t)(image - 1u),
                          SSF_NAND_SIM_READ_FAULT_ECC, UINT32_MAX);
    _SSFNANDUTGeoScrub();
    SSFNANDSimDisarm(&_ssfNANDUTSim);
    SSF_ASSERT(SSFNANDSimPageRead(&_ssfNANDUTSim, _ssfNANDUTNand.sector[0].block,
                                  (uint16_t)(image - 1u), _ssfNANDUTGeoBuf, NULL, &ecc, NULL));
    SSF_ASSERT((ecc == SSF_NAND_ECC_OK) && (_ssfNANDUTGeoBuf[SSF_NAND_UT_HDR_SIZE] == 0xffu));
    for (i = 0; i < 2u; i++)
    {
        len = (image - 1u) * payload;
        SSF_ASSERT(SSFNANDRead(SSFNANDGetPart(&_ssfNANDUTNand, 0), len, _ssfNANDUTGeoBuf, 1u) ==
                   false);
        if (len != 0)
        {
            SSF_ASSERT(SSFNANDRead(SSFNANDGetPart(&_ssfNANDUTNand, 0), len - 1u, _ssfNANDUTGeoBuf,
                                   1u));
            SSF_ASSERT(_ssfNANDUTGeoBuf[0] == _SSFNANDUTGeoByte(_ssfNANDUTGeoSectors[0].tag,
                                                                len - 1u));
        }
        SSF_ASSERT(_SSFNANDUTGeoMount(row, &geo));
    }
    _SSFNANDUTGeoAppend(row, 0, 0, 0, 1u);
    _SSFNANDUTGeoCheck(row);

    /* The last block does not erase: it is retired, and the next mounts know it */
    if (row->blockCount > (total + 2u))
    {
        SSFNANDSimSetWorn(&_ssfNANDUTSim, last);
        while (_ssfNANDUTNand.blockState[last] != SSF_NAND_UT_STATE_FAILED)
        {
            for (block = 0; block < last; block++) _ssfNANDUTNand.eraseCount[block] += 2000u;
            s = 0;
            if (_ssfNANDUTNand.blockState[last] == SSF_NAND_UT_STATE_ACTIVE)
            { s = _ssfNANDUTNand.blockSector[last]; }
            for (p = 0, i = s; i >= row->parts[p].sectorCount; p++)
            { i = (uint16_t)(i - row->parts[p].sectorCount); }
            _SSFNANDUTGeoAppend(row, p, i, s, 1u);
            SSF_ASSERT(SSFNANDEraseStart(SSFNANDGetPart(&_ssfNANDUTNand, p),
                                         i * row->parts[p].sectorSize));
            _ssfNANDUTGeoSectors[s].used = 0;
        }
        _SSFNANDUTGeoCheck(row);
        SSF_ASSERT(_SSFNANDUTGeoMount(row, &geo));
        SSF_ASSERT(_ssfNANDUTNand.blockState[last] == SSF_NAND_UT_STATE_FAILED);
        _SSFNANDUTGeoCheck(row);
    }

    /* The fewest blocks for the sectors and the reserve mount; one less traps. So does one more */
    /* than the options or the commit page hold, at the most                                     */
    SSFNANDUnmount(&_ssfNANDUTNand);
    geo.blockCount = (uint16_t)(total + SSF_NAND_SPARE_BLOCKS);
    if (geo.blockCount < 2u) geo.blockCount = 2u;
    SSF_ASSERT(_SSFNANDUTGeoMount(row, &geo));
    SSFNANDUnmount(&_ssfNANDUTNand);
    geo.blockCount--;
    SSF_ASSERT_TEST(_SSFNANDUTGeoMount(row, &geo));
    if (row->blockCount == SSF_NAND_UT_GEO_BLOCKS)
    {
        geo.blockCount = (uint16_t)(row->blockCount + 1u);
        SSF_ASSERT_TEST(_SSFNANDUTGeoMount(row, &geo));
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests the layer on each geometry of the table the options hold.                          */
/* --------------------------------------------------------------------------------------------- */
static void _SSFNANDUTGeometries(void)
{
    uint8_t i;

    for (i = 0; i < (sizeof(_ssfNANDUTGeos) / sizeof(_ssfNANDUTGeos[0])); i++)
    { _SSFNANDUTGeometry(&_ssfNANDUTGeos[i]); }

    /* The next test starts on the unit test device */
    if (_ssfNANDUTNand.magic != 0) SSFNANDUnmount(&_ssfNANDUTNand);
    SSFNANDSimDeInit(&_ssfNANDUTSim);
    memset(&_ssfNANDUTSim, 0, sizeof(_ssfNANDUTSim));
}

/* --------------------------------------------------------------------------------------------- */
/* Leaves the device with what Mount and Format read page by page: a compacted sector, and how 0 */
/* a bad mark with one bit clear; 1 a compaction cut at its commit; 2 a last log page, of a cut  */
/* program, that does not read; 3 a commit that decayed, with its log; 4 a page 0 that does not  */
/* read, under a bad mark.                                                                       */
/* --------------------------------------------------------------------------------------------- */
static void _SSFNANDUTPortSetup(uint8_t how)
{
    uint16_t block;
    uint16_t old;

    block = _SSFNANDUTCompacted(&old);
    SSF_ASSERT(_SSFNANDUTProgram(4, 0, 100, 3));
    if (how == 0) _SSFNANDUTFlipMark(block, 0);
    else if (how == 1u)
    {
        SSF_ASSERT(_SSFNANDUTMount());
        SSFNANDSimCutAt(&_ssfNANDUTSim, SSF_NAND_UT_P1_IMAGE + 1u, SSF_NAND_SIM_CUT_TORN);
        SSF_ASSERT(_SSFNANDUTProgram(4, 100, 100, 4) == false);
        SSFNANDSimPowerOn(&_ssfNANDUTSim);
    }
    else if (how == 2u)
    {
        SSF_ASSERT(_SSFNANDUTProgram(0, 200, 100, 4));
        SSF_ASSERT(_SSFNANDUTProgram(0, 300, 100, 5));
        SSFNANDSimReadFaultAt(&_ssfNANDUTSim, block, SSF_NAND_UT_P0_IMAGE + 2u,
                              SSF_NAND_SIM_READ_FAULT_ECC, UINT32_MAX);
    }
    else if (how == 3u)
    {
        SSF_ASSERT(_SSFNANDUTProgram(0, 200, 100, 4));
        SSFNANDSimReadFaultAt(&_ssfNANDUTSim, block, SSF_NAND_UT_P0_IMAGE,
                              SSF_NAND_SIM_READ_FAULT_ECC, UINT32_MAX);
    }
    else
    {
        _SSFNANDUTFlipMark(block, 0);
        SSFNANDSimReadFaultAt(&_ssfNANDUTSim, block, 0, SSF_NAND_SIM_READ_FAULT_ECC, UINT32_MAX);
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests a read that fails at the port, at each read of a Mount and of a Format (C3-13):    */
/* the call returns false, Mount leaves the instance unmounted, Format erases nothing, and the   */
/* next Mount finds what it would have.                                                          */
/* --------------------------------------------------------------------------------------------- */
static void _SSFNANDUTMountPort(void)
{
    static uint8_t state[SSF_NAND_UT_BLOCKS];
    SSFNANDSector_t sector[SSF_NAND_UT_SECTORS];
    SSFNANDGeometry_t geo;
    SSFNANDSimCounters_t c0;
    SSFNANDSimCounters_t c1;
    uint32_t reads;
    uint32_t n;
    uint8_t how;

    _SSFNANDUTGeo(&geo, NULL);
    for (how = 0; how < 5u; how++)
    {
        _SSFNANDUTPortSetup(how);
        SSFNANDUnmount(&_ssfNANDUTNand);
        SSFNANDSimGetCounters(&_ssfNANDUTSim, &c0);
        SSF_ASSERT(_SSFNANDUTMount());
        SSFNANDSimGetCounters(&_ssfNANDUTSim, &c1);
        reads = (uint32_t)(c1.reads - c0.reads);
        SSF_ASSERT(reads >= SSF_NAND_UT_BLOCKS);
        memcpy(state, _ssfNANDUTNand.blockState, sizeof(state));
        memcpy(sector, _ssfNANDUTNand.sector, sizeof(sector));
        for (n = 0; n < reads; n++)
        {
            SSFNANDSimReadFailAt(&_ssfNANDUTSim, n, 1u);
            SSF_ASSERT(_SSFNANDUTMount() == false);
            SSF_ASSERT(_SSFNANDUTMount());
            SSF_ASSERT(memcmp(state, _ssfNANDUTNand.blockState, sizeof(state)) == 0);
            SSF_ASSERT(memcmp(sector, _ssfNANDUTNand.sector, sizeof(sector)) == 0);
        }
        SSFNANDUnmount(&_ssfNANDUTNand);
        for (n = 0; ; n++)
        {
            SSFNANDSimReadFailAt(&_ssfNANDUTSim, n, 1u);
            SSFNANDSimGetCounters(&_ssfNANDUTSim, &c0);
            if (SSFNANDFormat(&_ssfNANDUTNand, &_ssfNANDUTSim, &geo, _ssfNANDUTParts, 2)) break;
            SSFNANDSimGetCounters(&_ssfNANDUTSim, &c1);
            SSF_ASSERT(c0.erases == c1.erases);
        }
        SSF_ASSERT(n >= SSF_NAND_UT_BLOCKS);
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests what a port read failure does, and does not, to the calls after it (C3-13): a      */
/* page whose program fails later still retires its block; an image page that does not read is   */
/* still marked, not taken for a device that does not answer; the check of a cut record before   */
/* an erase, and the patrol, report the failure.                                                 */
/* --------------------------------------------------------------------------------------------- */
static void _SSFNANDUTAfterOutage(void)
{
    uint16_t block;
    uint16_t old;
    uint8_t flags;

    _SSFNANDUTFresh();
    SSF_ASSERT(_SSFNANDUTProgram(0, 0, 10, 1));
    SSF_ASSERT(_SSFNANDUTProgram(1, 0, 10, 2));               /* Page cache: off sector 0 */
    block = _ssfNANDUTNand.sector[0].block;
    SSFNANDSimReadFailAt(&_ssfNANDUTSim, 0, 1u);
    SSF_ASSERT(_SSFNANDUTReads(0, 0, 10) == false);
    SSFNANDSimFailAt(&_ssfNANDUTSim, 0, SSF_NAND_SIM_FAIL_STATUS);
    SSF_ASSERT(_SSFNANDUTProgram(0, 10, 10, 3));
    SSF_ASSERT(_ssfNANDUTNand.blockState[block] == SSF_NAND_UT_STATE_FAILED);
    _SSFNANDUTCheck();

    block = _SSFNANDUTCompacted(&old);
    SSF_ASSERT(_SSFNANDUTProgram(1, 0, 10, 2));               /* Page cache: off sector 0 */
    SSFNANDSimReadFailAt(&_ssfNANDUTSim, 0, 1u);
    SSF_ASSERT(_SSFNANDUTReads(0, 0, 10) == false);
    SSFNANDSimReadFaultAt(&_ssfNANDUTSim, block, 0, SSF_NAND_SIM_READ_FAULT_ECC, UINT32_MAX);
    _ssfNANDUTNand.sector[0].flags |= SSF_NAND_UT_SECTOR_SCRUB;
    SSF_ASSERT(_SSFNANDUTTaskMoves(0, SSF_NAND_PRE_ERASED + 1u));
    SSF_ASSERT((_ssfNANDUTNand.sector[0].imageBad[0] & 1u) != 0);
    SSF_ASSERT(_SSFNANDUTReads(0, 0, 10) == false);

    /* A cut record that a mount read */
    _SSFNANDUTFresh();
    SSF_ASSERT(_SSFNANDUTProgram(0, 0, 10, 1));
    SSFNANDSimCutAt(&_ssfNANDUTSim, 0, SSF_NAND_SIM_CUT_MARGINAL);
    SSF_ASSERT(_SSFNANDUTProgram(0, 10, 10, 2) == false);
    SSFNANDSimPowerOn(&_ssfNANDUTSim);
    SSF_ASSERT(_SSFNANDUTMount());
    SSFNANDSimReadFailAt(&_ssfNANDUTSim, 0, 1u);
    SSF_ASSERT(_SSFNANDUTErase(0) == false);
    SSF_ASSERT(SSFNANDIsRemountNeeded(&_ssfNANDUTNand) == false);
    SSF_ASSERT(_SSFNANDUTErase(0));
    _SSFNANDUTCheck();

    _SSFNANDUTFresh();
    SSF_ASSERT(_SSFNANDUTProgram(0, 0, 10, 1));
    while (SSFNANDTask(&_ssfNANDUTNand)) { _SSFNANDUTCacheCheck(); }
    _ssfNANDUTNand.patrolSector = 0;
    _ssfNANDUTNand.patrolPage = 1u;
    flags = _ssfNANDUTNand.sector[0].flags;
    SSFNANDSimReadFailAt(&_ssfNANDUTSim, 0, 1u);
    SSF_ASSERT(SSFNANDTask(&_ssfNANDUTNand) == false);
    SSF_ASSERT(_ssfNANDUTNand.sector[0].flags == flags);
    _SSFNANDUTCheck();
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests which block wear picks (C3-14): a kept block goes before the others only if they   */
/* are over 1000 erases more worn; of two landed blocks the less worn goes first; an upper       */
/* erase's commit carries its block's erase count over a mount.                                  */
/* --------------------------------------------------------------------------------------------- */
static void _SSFNANDUTKeepWear(void)
{
    uint32_t count;
    uint16_t block;
    uint16_t old;
    uint16_t b;
    uint8_t i;

    for (i = 0; i < 2u; i++)
    {
        /* Sector 4 ends in a commit, the newest page: the block before it is kept */
        _SSFNANDUTFresh();
        SSF_ASSERT(_SSFNANDUTProgram(4, 0, 10, 1));
        SSF_ASSERT(_SSFNANDUTMount());
        SSF_ASSERT(_SSFNANDUTProgram(4, 100, 10, 2));
        SSF_ASSERT(_SSFNANDUTMount());
        old = _ssfNANDUTNand.sector[4].olderBlock;
        SSF_ASSERT(old < SSF_NAND_UT_BLOCKS);
        for (b = 0; b < SSF_NAND_UT_BLOCKS; b++) _ssfNANDUTNand.eraseCount[b] = 1005u + i;
        _ssfNANDUTNand.eraseCount[old] = 5u;
        SSF_ASSERT(_SSFNANDUTProgram(4, 200, 10, 3));
        SSF_ASSERT((_ssfNANDUTNand.sector[4].block == old) == (i == 1u));
        _SSFNANDUTCheck();
    }

    _SSFNANDUTFresh();
    for (b = 3u; b < 5u; b++)
    {
        _ssfNANDUTNand.blockState[b] = SSF_NAND_UT_STATE_LANDED;
        _ssfNANDUTNand.blockSector[b] = 3u;
        _ssfNANDUTNand.eraseCount[b] = 12u - b;
    }
    _SSFNANDUTLeave(3u, 4u);
    SSF_ASSERT(_SSFNANDUTProgram(0, 0, 10, 1));
    SSF_ASSERT(_ssfNANDUTNand.sector[0].block == 4u);

    _SSFNANDUTFresh();
    for (b = 0; b < SSF_NAND_UT_BLOCKS; b++) _ssfNANDUTNand.eraseCount[b] = 500u + (10u * b);
    SSF_ASSERT(_SSFNANDUTProgram(0, 0, 10, 1));
    _ssfNANDUTNand.eraseCount[_ssfNANDUTNand.sector[0].block] += 5u;
    SSF_ASSERT(_SSFNANDUTErase(0));
    block = _ssfNANDUTNand.sector[0].block;
    count = _ssfNANDUTNand.eraseCount[block];
    SSF_ASSERT(count == (501u + (10u * block)));
    SSF_ASSERT(_SSFNANDUTMount());
    SSF_ASSERT(_ssfNANDUTNand.sector[0].block == block);
    SSF_ASSERT(_ssfNANDUTNand.eraseCount[block] == count);
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests the order of the rewrites before the first write (C3-14): the sector that ends in  */
/* a cut program goes before one that a landed block makes weak, though its index is higher.     */
/* The landed block's image read erased at one mount and reads at the next, with a log page of   */
/* the other sector cut in between; a third sector has the newest page. The sector's generations */
/* go above the landed one.                                                                      */
/* --------------------------------------------------------------------------------------------- */
static void _SSFNANDUTPassOrder(void)
{
    uint32_t g;
    uint16_t b0;
    uint16_t b1;
    uint16_t landed;

    _SSFNANDUTFresh();
    SSF_ASSERT(_SSFNANDUTProgram(0, 0, 100, 1));
    SSF_ASSERT(_SSFNANDUTProgram(1, 0, 100, 2));
    SSF_ASSERT(_SSFNANDUTMount());

    /* The rewrite of sector 1, the newest, then sector 0's compaction, cut at its commit */
    SSFNANDSimCutAt(&_ssfNANDUTSim, (2u * (SSF_NAND_UT_P0_IMAGE + 2u)) - 1u,
                    SSF_NAND_SIM_CUT_TORN);
    SSF_ASSERT(_SSFNANDUTProgram(0, 100, 100, 3) == false);
    SSFNANDSimPowerOn(&_ssfNANDUTSim);
    SSF_ASSERT(_SSFNANDUTMount());
    landed = _SSFNANDUTLandedBlock();
    SSF_ASSERT(_ssfNANDUTNand.blockSector[landed] == 0);
    g = _ssfNANDUTNand.sector[0].generation;
    SSF_ASSERT(_ssfNANDUTNand.sector[0].nextGeneration == (g + 2u));

    /* This mount reads the image's first page as erased, and takes other blocks */
    SSFNANDSimReadFaultAt(&_ssfNANDUTSim, landed, 0, SSF_NAND_SIM_READ_FAULT_ERASED, UINT32_MAX);
    SSF_ASSERT(_SSFNANDUTMount());
    SSF_ASSERT(_ssfNANDUTNand.blockState[landed] == SSF_NAND_UT_STATE_FREE);
    _ssfNANDUTNand.eraseCount[landed] += 100u;
    SSF_ASSERT(_SSFNANDUTProgram(1, 100, 100, 4));
    SSF_ASSERT(_SSFNANDUTProgram(2, 0, 10, 6));
    SSFNANDSimCutAt(&_ssfNANDUTSim, 0, SSF_NAND_SIM_CUT_TORN);
    SSF_ASSERT(_SSFNANDUTProgram(1, 200, 100, 5) == false);
    SSFNANDSimPowerOn(&_ssfNANDUTSim);
    SSFNANDSimDisarm(&_ssfNANDUTSim);
    SSF_ASSERT(_SSFNANDUTMount());
    SSF_ASSERT(_SSFNANDUTLandedBlock() == landed);
    SSF_ASSERT(_ssfNANDUTNand.sector[0].generation == g);
    SSF_ASSERT((_ssfNANDUTNand.sector[0].flags & SSF_NAND_UT_SECTOR_WEAK) != 0);
    SSF_ASSERT((_ssfNANDUTNand.sector[1].flags & SSF_NAND_UT_SECTOR_WEAK) != 0);
    SSF_ASSERT((_ssfNANDUTNand.sector[2].flags & SSF_NAND_UT_SECTOR_NEWEST) != 0);

    /* The first write is cut after one rewrite: it was the cut sector's */
    b0 = _ssfNANDUTNand.sector[0].block;
    b1 = _ssfNANDUTNand.sector[1].block;
    SSFNANDSimCutAt(&_ssfNANDUTSim, SSF_NAND_UT_P0_IMAGE + 2u, SSF_NAND_SIM_CUT_CLEAN);
    SSF_ASSERT(_SSFNANDUTProgram(3, 0, 10, 7) == false);
    SSF_ASSERT(_ssfNANDUTNand.sector[0].block == b0);
    SSF_ASSERT(_ssfNANDUTNand.sector[1].block != b1);
    SSFNANDSimPowerOn(&_ssfNANDUTSim);
    SSF_ASSERT(_SSFNANDUTMount());
    _SSFNANDUTCheck();
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests that Mount finds a sector's newest block and the one before it, whatever order it  */
/* reads its three blocks in (C3-14).                                                            */
/* --------------------------------------------------------------------------------------------- */
static void _SSFNANDUTOlderChoice(void)
{
    static const uint8_t order[6][3] =
    { { 0, 1u, 2u }, { 0, 2u, 1u }, { 1u, 0, 2u }, { 1u, 2u, 0 }, { 2u, 0, 1u }, { 2u, 1u, 0 } };
    uint16_t block[3];
    uint16_t b;
    uint8_t i;
    uint8_t k;

    for (i = 0; i < 6u; i++)
    {
        _SSFNANDUTFresh();
        for (k = 0; k < 3u; k++)
        {
            SSF_ASSERT(_SSFNANDUTProgram(2, k * 100u, 10, k));
            SSF_ASSERT(_SSFNANDUTMount());
        }
        for (b = 0, k = 0; b < SSF_NAND_UT_BLOCKS; b++)
        { if (_ssfNANDUTNand.blockSector[b] == 2u) { SSF_ASSERT(k < 3u); block[k++] = b; } }
        SSF_ASSERT(k == 3u);
        for (k = 0; k < 3u; k++) _SSFNANDUTSetGen(block[k], 50u + order[i][k]);
        SSF_ASSERT(_SSFNANDUTMount());
        for (k = 0; k < 3u; k++)
        {
            if (order[i][k] == 2u) SSF_ASSERT(_ssfNANDUTNand.sector[2].block == block[k]);
            if (order[i][k] == 1u) SSF_ASSERT(_ssfNANDUTNand.sector[2].olderBlock == block[k]);
        }
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Breaks one payload byte of craft buffer page page: its header reads, its payload does not.    */
/* --------------------------------------------------------------------------------------------- */
static void _SSFNANDUTCraftBad(uint16_t page)
{
    _ssfNANDUTCraft[page][SSF_NAND_UT_HDR_SIZE + 2u] ^= 0x01u;
}

/* --------------------------------------------------------------------------------------------- */
/* Fills the stack below the caller, so that a call after it finds no header left there by the   */
/* call before.                                                                                  */
/* --------------------------------------------------------------------------------------------- */
static void _SSFNANDUTStackFill(void)
{
    volatile uint8_t fill[2048];
    uint16_t i;

    for (i = 0; i < sizeof(fill); i++) fill[i] = 0xa5u;
}

/* --------------------------------------------------------------------------------------------- */
/* Asserts the layer wrote no state of a sector the device does not have.                        */
/* --------------------------------------------------------------------------------------------- */
static void _SSFNANDUTNoneBeyond(void)
{
    const uint8_t *p = (const uint8_t *)_ssfNANDUTNand.sector;
    size_t i;

    for (i = SSF_NAND_UT_SECTORS * sizeof(SSFNANDSector_t); i < sizeof(_ssfNANDUTNand.sector); i++)
    { SSF_ASSERT(p[i] == 0); }
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests crafted sector numbers (C7-02): Mount uses the number to index its tables, so a    */
/* page that names the sector after the last, or the highest, names none, whichever page tells   */
/* Mount the block's sector: a commit at page 0, one after an image, the log of a commit that    */
/* does not read, the image of a compaction with no commit.                                      */
/* --------------------------------------------------------------------------------------------- */
static void _SSFNANDUTCraftedSector(void)
{
    static const uint16_t sector[2] = { SSF_NAND_UT_SECTORS, 0xffffu };
    uint16_t block;
    uint16_t old;
    uint16_t p;
    uint8_t i;
    uint8_t how;

    for (i = 0; i < 2u; i++)
    {
        for (how = 0; how < 4u; how++)
        {
            old = SSF_NAND_UT_NONE;
            if ((how & 1u) == 0) block = _SSFNANDUTThreeRecords();
            else block = _SSFNANDUTCompacted(&old);
            _SSFNANDUTCraftGet(block);
            for (p = 0; p < SSF_NAND_UT_PPB; p++)
            {
                if (_ssfNANDUTCraftUsed[p] == false) continue;
                _SSFNANDUTCraftHdr(p, SSF_NAND_UT_HDR_SECTOR, 2u, sector[i]);
            }
            if (how == 0) for (p = 1u; p < 4u; p++) _ssfNANDUTCraftUsed[p] = false;
            if (how == 2u) _SSFNANDUTCraftHdr(0, SSF_NAND_UT_HDR_KIND, 1u, (uint8_t)'X');
            if (how == 3u) _ssfNANDUTCraftUsed[SSF_NAND_UT_P0_IMAGE] = false;
            _SSFNANDUTCraftPut(block);
            SSF_ASSERT(_SSFNANDUTMount());
            SSF_ASSERT(_ssfNANDUTNand.blockState[block] == SSF_NAND_UT_STATE_GARBAGE);
            SSF_ASSERT(_ssfNANDUTNand.sector[0].block == old);
            _SSFNANDUTNoneBeyond();
        }
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests other crafted pages (C3-15): what makes page 0 a commit, a landed block or         */
/* neither; a log page that does not read still tells a commit that decayed; both bytes of a     */
/* header's CRC count; header copy B serves a page kept in the page cache; one used byte at the  */
/* end of a page makes it used; the sequence of a page that does not read counts.                */
/* --------------------------------------------------------------------------------------------- */
static void _SSFNANDUTCraftedFields(void)
{
    uint8_t want[10];
    uint32_t g;
    uint16_t block;
    uint16_t old;
    uint16_t p;
    uint8_t i;

    _SSFNANDUTCraftedSector();

    /* A page 0 of commit kind that is not flagged empty, or has a length, is no commit */
    for (i = 0; i < 2u; i++)
    {
        block = _SSFNANDUTThreeRecords();
        _SSFNANDUTCraftGet(block);
        if (i == 0) _SSFNANDUTCraftHdr(0, SSF_NAND_UT_HDR_FLAGS, 1u, 0);
        else _SSFNANDUTCraftHdr(0, SSF_NAND_UT_HDR_LEN, 2u, 1u);
        for (p = 1u; p < 4u; p++) _ssfNANDUTCraftUsed[p] = false;
        _SSFNANDUTCraftPut(block);
        SSF_ASSERT(_SSFNANDUTMount());
        SSF_ASSERT(_ssfNANDUTNand.sector[0].block == SSF_NAND_UT_NONE);
    }

    /* An upper erase's commit whose header alone reads is landed: new generations go above it. */
    /* The same page of log kind is garbage, and tells nothing of the sector                    */
    for (i = 0; i < 2u; i++)
    {
        _SSFNANDUTFresh();
        SSF_ASSERT(_SSFNANDUTProgram(0, 0, 10, 1));
        old = _ssfNANDUTNand.sector[0].block;
        SSF_ASSERT(_SSFNANDUTErase(0));
        block = _ssfNANDUTNand.sector[0].block;
        g = _ssfNANDUTNand.sector[0].generation;
        _SSFNANDUTCraftGet(block);
        if (i == 0)
        {
            g += 5u;
            _SSFNANDUTCraftHdr(0, SSF_NAND_UT_HDR_GEN, 4u, g);
            _SSFNANDUTCraftBad(0);
        }
        else _SSFNANDUTCraftHdr(0, SSF_NAND_UT_HDR_KIND, 1u, (uint8_t)'L');
        _SSFNANDUTCraftPut(block);
        SSF_ASSERT(_SSFNANDUTMount());
        SSF_ASSERT(_ssfNANDUTNand.sector[0].block == old);
        SSF_ASSERT(_ssfNANDUTNand.blockState[block] == ((i == 0) ? SSF_NAND_UT_STATE_LANDED :
                                                                   SSF_NAND_UT_STATE_GARBAGE));
        SSF_ASSERT(_ssfNANDUTNand.sector[0].nextGeneration == ((i == 0) ? (g + 1u) : g));
    }

    /* No commit, and a log page whose header alone reads: the commit decayed */
    block = _SSFNANDUTThreeRecords();
    _SSFNANDUTCraftGet(block);
    _SSFNANDUTCraftHdr(0, SSF_NAND_UT_HDR_KIND, 1u, (uint8_t)'X');
    for (p = 1u; p < 4u; p++) _SSFNANDUTCraftBad(p);
    _SSFNANDUTCraftPut(block);
    SSF_ASSERT(_SSFNANDUTMount());
    SSF_ASSERT(_ssfNANDUTNand.sector[0].block == block);
    SSF_ASSERT((_ssfNANDUTNand.sector[0].flags & SSF_NAND_UT_SECTOR_DECAYED) != 0);

    /* One byte of the header CRC wrong, the other right: the page has no header */
    for (i = 0; i < 2u; i++)
    {
        block = _SSFNANDUTThreeRecords();
        _SSFNANDUTCraftGet(block);
        _ssfNANDUTCraft[2][SSF_NAND_UT_HDR_SIZE - 2u + i] ^= 0x01u;
        _ssfNANDUTCraft[2][_SSFNANDUTCopyB() + SSF_NAND_UT_HDR_SIZE - 2u + i] ^= 0x01u;
        _SSFNANDUTCraftPut(block);
        SSF_ASSERT(_SSFNANDUTMount());
        SSF_ASSERT((_ssfNANDUTNand.sector[0].flags & SSF_NAND_UT_SECTOR_LOST) != 0);
    }

    /* Header copy A lost in a page that reads: copy B serves it, from the device and then from */
    /* the page cache (ND07)                                                                    */
    block = _SSFNANDUTThreeRecords();
    _SSFNANDUTCraftGet(block);
    _ssfNANDUTCraft[2][SSF_NAND_UT_HDR_OFFSET] ^= 0x01u;
    _SSFNANDUTCraftPut(block);
    SSF_ASSERT(_SSFNANDUTMount());
    memcpy(want, &_ssfNANDUTModel[10], sizeof(want));
    for (i = 0; i < 3u; i++)
    {
        _SSFNANDUTStackFill();
        SSF_ASSERT(_SSFNANDUTReads(0, 10, sizeof(want)));
        SSF_ASSERT(memcmp(_ssfNANDUTBuf, want, sizeof(want)) == 0);
        SSF_ASSERT((i == 0) || (_ssfNANDUTNand.isReadValid && (_ssfNANDUTNand.readPage == 2u)));
    }

    /* A page used in its last data byte alone, or its last spare byte, is not a clean one */
    for (i = 0; i < 2u; i++)
    {
        block = _SSFNANDUTThreeRecords();
        memset(_ssfNANDUTCraft[4], 0xff, sizeof(_ssfNANDUTCraft[4]));
        _ssfNANDUTCraft[4][SSF_NAND_UT_PAGE - 1u + (i * SSF_NAND_UT_SPARE)] = 0x7fu;
        SSF_ASSERT(SSFNANDSimPageProgram(&_ssfNANDUTSim, block, 4u, _ssfNANDUTCraft[4],
                                         &_ssfNANDUTCraft[4][SSF_NAND_UT_PAGE]));
        SSF_ASSERT(_SSFNANDUTMount());
        SSF_ASSERT(_ssfNANDUTNand.sector[0].nextPage == 5u);
        for (p = 0; p < 3u; p++) SSF_ASSERT(_SSFNANDUTReads(0, p * 10u, 10));
    }

    /* The highest page sequence is in a page whose header alone reads: new pages go above it */
    block = _SSFNANDUTThreeRecords();
    _SSFNANDUTCraftGet(block);
    _SSFNANDUTCraftHdr(2, SSF_NAND_UT_HDR_SEQ, 4u, 5000u);
    _SSFNANDUTCraftBad(2);
    _SSFNANDUTCraftPut(block);
    SSF_ASSERT(_SSFNANDUTMount());
    SSF_ASSERT(_ssfNANDUTNand.sequence == 5000u);

    /* A mark with a bit clear over a page 0 whose header alone reads: the block is the layer's */
    block = _SSFNANDUTCompacted(&old);
    _SSFNANDUTCraftGet(block);
    _SSFNANDUTCraftBad(0);
    _SSFNANDUTCraftPut(block);
    _SSFNANDUTFlipMark(block, 3);
    SSF_ASSERT(_SSFNANDUTMount());
    SSF_ASSERT(_ssfNANDUTNand.sector[0].block == block);
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests which log pages are indexed (C3-15): not those of a record that another follows    */
/* before its last page, nor those of one whose last page a cut left; of two copies of a record  */
/* the one that reads serves; a page that names another generation is lost, whether or not its   */
/* payload reads; a last page older than another sector's decayed.                               */
/* --------------------------------------------------------------------------------------------- */
static void _SSFNANDUTCraftedLog(void)
{
    uint16_t block;
    uint16_t i;

    /* Page 1 says that more follows, and page 2 starts a record */
    block = _SSFNANDUTThreeRecords();
    _SSFNANDUTCraftGet(block);
    _SSFNANDUTCraftHdr(1, SSF_NAND_UT_HDR_FLAGS, 1u, 5u);
    _SSFNANDUTCraftPut(block);
    SSF_ASSERT(_SSFNANDUTMount());
    memset(_ssfNANDUTModel, 0xff, 10u);
    SSF_ASSERT(_SSFNANDUTReads(0, 0, 30));

    /* The last page of a record of two pages does not read, and is the newest page */
    _SSFNANDUTFresh();
    SSF_ASSERT(_SSFNANDUTProgram(0, 0, SSF_NAND_UT_PAYLOAD + 10u, 1));
    block = _ssfNANDUTNand.sector[0].block;
    SSFNANDSimReadFaultAt(&_ssfNANDUTSim, block, _ssfNANDUTNand.sector[0].nextPage - 1u,
                          SSF_NAND_SIM_READ_FAULT_ECC, UINT32_MAX);
    SSF_ASSERT(_SSFNANDUTMount());
    memset(_ssfNANDUTModel, 0xff, SSF_NAND_UT_PAYLOAD + 10u);
    SSF_ASSERT(_SSFNANDUTReads(0, 0, SSF_NAND_UT_PAYLOAD + 10u));

    /* Page 2 is a copy of page 1; one of the two does not read */
    for (i = 1u; i < 3u; i++)
    {
        block = _SSFNANDUTThreeRecords();
        _SSFNANDUTCraftGet(block);
        memcpy(_ssfNANDUTCraft[2], _ssfNANDUTCraft[1], sizeof(_ssfNANDUTCraft[2]));
        _SSFNANDUTCraftBad(i);
        _SSFNANDUTCraftPut(block);
        SSF_ASSERT(_SSFNANDUTMount());
        SSF_ASSERT(_SSFNANDUTReads(0, 0, 10));
    }

    /* Page 2 is of another generation */
    for (i = 0; i < 2u; i++)
    {
        block = _SSFNANDUTThreeRecords();
        _SSFNANDUTCraftGet(block);
        _SSFNANDUTCraftHdr(2, SSF_NAND_UT_HDR_GEN, 4u, 77u);
        if (i != 0) _SSFNANDUTCraftBad(2);
        _SSFNANDUTCraftPut(block);
        SSF_ASSERT(_SSFNANDUTMount());
        SSF_ASSERT((_ssfNANDUTNand.sector[0].flags & SSF_NAND_UT_SECTOR_LOST) != 0);
        SSF_ASSERT(_SSFNANDUTReads(0, 100, 10) == false);
    }

    /* The last page's payload is bad, with no ECC event, and another sector has a newer page */
    block = _SSFNANDUTThreeRecords();
    SSF_ASSERT(_SSFNANDUTProgram(1, 0, 10, 4));
    _SSFNANDUTCraftGet(block);
    _SSFNANDUTCraftBad(3);
    _SSFNANDUTCraftPut(block);
    _SSFNANDUTStackFill();
    SSF_ASSERT(_SSFNANDUTMount());
    SSF_ASSERT(_SSFNANDUTReads(0, 20, 10) == false);
    SSF_ASSERT(_SSFNANDUTReads(0, 0, 20));
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests the ends of the ranges a log record covers (C3-15): a record whose first byte is   */
/* 0xFF, in a sector that lost another page, reads; over an image page that does not read, a     */
/* record's bytes read, and not one before or after them.                                        */
/* --------------------------------------------------------------------------------------------- */
static void _SSFNANDUTRecordEnds(void)
{
    uint16_t block;
    uint16_t old;

    _SSFNANDUTFresh();
    SSF_ASSERT(_SSFNANDUTProgram(0, 0, 10, 1));
    SSF_ASSERT(_SSFNANDUTProgram(0, 10, 10, 2));
    SSF_ASSERT(_SSFNANDUTProgram(0, 20, 10, 73));
    SSF_ASSERT(_ssfNANDUTModel[20] == 0xffu);
    block = _ssfNANDUTNand.sector[0].block;
    _SSFNANDUTCraftGet(block);
    _SSFNANDUTCraftHdr(2, SSF_NAND_UT_HDR_KIND, 1u, (uint8_t)'X');
    _SSFNANDUTCraftPut(block);
    SSF_ASSERT(_SSFNANDUTMount());
    SSF_ASSERT((_ssfNANDUTNand.sector[0].flags & SSF_NAND_UT_SECTOR_LOST) != 0);
    SSF_ASSERT(_SSFNANDUTReads(0, 20, 10));
    SSF_ASSERT(_SSFNANDUTReads(0, 30, 1) == false);

    block = _SSFNANDUTCompacted(&old);
    SSF_ASSERT(_SSFNANDUTProgram(0, 300, 10, 3));
    SSFNANDSimReadFaultAt(&_ssfNANDUTSim, block, 0, SSF_NAND_SIM_READ_FAULT_ECC, UINT32_MAX);
    SSF_ASSERT(_SSFNANDUTReads(0, 300, 10));
    SSF_ASSERT(_SSFNANDUTReads(0, 300, 11) == false);
    SSF_ASSERT(_SSFNANDUTReads(0, 299, 11) == false);
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests Format and Mount on an instance that holds anything but a mounted one (C3-15):     */
/* what it held changes nothing, and Format leaves it zeroed.                                    */
/* --------------------------------------------------------------------------------------------- */
static void _SSFNANDUTDirty(void)
{
    SSFNANDGeometry_t geo;
    const uint8_t *p = (const uint8_t *)&_ssfNANDUTNand;
    size_t i;
    uint16_t s;

    _SSFNANDUTGeo(&geo, NULL);
    _SSFNANDUTFresh();
    SSF_ASSERT(_SSFNANDUTProgram(0, 0, 100, 1));
    SSFNANDUnmount(&_ssfNANDUTNand);
    memset(&_ssfNANDUTNand, 0xa5, sizeof(_ssfNANDUTNand));
    SSF_ASSERT(SSFNANDMount(&_ssfNANDUTNand, &_ssfNANDUTSim, &geo, _ssfNANDUTParts, 2));
    for (s = 0; s < SSF_NAND_UT_SECTORS; s++)
    { SSF_ASSERT(_ssfNANDUTNand.sector[s].olderBlock == SSF_NAND_UT_NONE); }
    _SSFNANDUTNoneBeyond();
    _SSFNANDUTCheck();
    SSF_ASSERT(_SSFNANDUTProgram(0, 100, 100, 2));
    _SSFNANDUTCheck();

    SSFNANDUnmount(&_ssfNANDUTNand);
    memset(&_ssfNANDUTNand, 0xa5, sizeof(_ssfNANDUTNand));
    SSF_ASSERT(SSFNANDFormat(&_ssfNANDUTNand, &_ssfNANDUTSim, &geo, _ssfNANDUTParts, 2));
    for (i = 0; i < sizeof(_ssfNANDUTNand); i++) SSF_ASSERT(p[i] == 0);
}

/* --------------------------------------------------------------------------------------------- */
/* Crafts page page of block: a page as the layer writes it, with good CRCs, and any of its      */
/* fields hostile one time in odds.                                                              */
/* --------------------------------------------------------------------------------------------- */
static void _SSFNANDUTHostilePage(uint16_t block, uint16_t page, uint8_t kind, uint16_t sector,
                                  uint32_t gen, uint32_t odds)
{
    static const uint32_t wild[8] =
    { 0, 1u, 0xffu, SSF_NAND_UT_PAYLOAD + 1u, 0xffffu, 0x7fffffffu, 0xfffffffeu, 0xffffffffu };
    uint8_t *data = _ssfNANDUTCraft[0];
    uint32_t value[7];
    uint32_t image = (sector < SSF_NAND_UT_P0_SECTORS) ? SSF_NAND_UT_P0_IMAGE :
                                                         SSF_NAND_UT_P1_IMAGE;
    uint32_t size = (sector < SSF_NAND_UT_P0_SECTORS) ? SSF_NAND_UT_P0_SIZE : SSF_NAND_UT_P1_SIZE;
    uint32_t crc;
    uint32_t i;
    uint16_t copyB;

    /* The bytes of the payload are never 0xFF: a byte that reads 0xFF is in no record. That of */
    /* a commit is mostly a map, floors and marks of 0                                          */
    for (i = 0; i < SSF_NAND_UT_PAGE; i++) data[i] = (uint8_t)(_SSFNANDUTRand() % 255u);
    if ((kind == (uint8_t)'H') && ((_SSFNANDUTRand() % odds) != 0)) memset(data, 0, 64u);

    value[0] = kind;
    value[1] = _SSFNANDUTRand() % 8u;
    if (kind == (uint8_t)'H') value[1] = (page == 0) ? 2u : 0;
    value[2] = sector;
    value[3] = gen;
    value[4] = (page * SSF_NAND_UT_PAYLOAD) % size;
    value[5] = SSF_MIN(size - value[4], SSF_NAND_UT_PAYLOAD);
    if (kind == (uint8_t)'L') value[5] = 1u + (_SSFNANDUTRand() % value[5]);
    if (kind == (uint8_t)'H') value[5] = (page == 0) ? 0 : image;
    value[6] = 1u + (block * SSF_NAND_UT_PPB) + page;
    for (i = 0; i < 7u; i++)
    {
        if ((_SSFNANDUTRand() % odds) != 0) continue;
        value[i] = wild[_SSFNANDUTRand() % 8u];
        if ((_SSFNANDUTRand() % 2u) == 0) value[i] = _SSFNANDUTRand();
    }
    copyB = _SSFNANDUTCopyB();
    crc = SSFCRC32(&data[SSF_NAND_UT_HDR_SIZE], copyB - SSF_NAND_UT_HDR_SIZE, SSF_CRC32_INITIAL);
    if (_ssfNANDUTCodewords > 1u)
    {
        crc = SSFCRC32(&data[copyB + SSF_NAND_UT_HDR_SIZE],
                       (SSF_NAND_UT_PAGE - copyB) - SSF_NAND_UT_HDR_SIZE, crc);
    }
    _SSFNANDUTCraftHdr(0, SSF_NAND_UT_HDR_KIND, 1u, value[0]);
    _SSFNANDUTCraftHdr(0, SSF_NAND_UT_HDR_FLAGS, 1u, value[1]);
    _SSFNANDUTCraftHdr(0, SSF_NAND_UT_HDR_SECTOR, 2u, value[2]);
    _SSFNANDUTCraftHdr(0, SSF_NAND_UT_HDR_GEN, 4u, value[3]);
    _SSFNANDUTCraftHdr(0, SSF_NAND_UT_HDR_OFFSET, 4u, value[4]);
    _SSFNANDUTCraftHdr(0, SSF_NAND_UT_HDR_LEN, 2u, value[5]);
    _SSFNANDUTCraftHdr(0, SSF_NAND_UT_HDR_CRC, 4u, crc);
    _SSFNANDUTCraftHdr(0, SSF_NAND_UT_HDR_SEQ, 4u, value[6]);
    if ((_SSFNANDUTRand() % (odds * 4u)) == 0) data[_SSFNANDUTRand() % SSF_NAND_UT_PAGE] ^= 0x01u;
    SSF_ASSERT(SSFNANDSimPageProgram(&_ssfNANDUTSim, block, page, data, NULL));
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests crafted devices (C7-02): blocks as the layer leaves them, with good CRCs, and any  */
/* field of their pages hostile. Every one mounts, nothing traps, no table is written past the   */
/* device's sectors, and a program that returned true reads back. Built with AddressSanitizer    */
/* and UBSan, as the storage tests are in tools/fsfuzz, any bad access fails it too.             */
/* --------------------------------------------------------------------------------------------- */
static void _SSFNANDUTHostile(void)
{
    SSFNANDPart_t *part;
    uint32_t off;
    uint32_t size;
    uint32_t base;
    uint32_t at;
    uint32_t len;
    uint32_t gen;
    uint32_t i;
    uint32_t k;
    uint32_t programs = 0;
    uint16_t image;
    uint16_t block;
    uint16_t sector;
    uint16_t page;
    uint16_t n;

    _ssfNANDUTRng = 0x5eed1234u;
    for (n = 0; n < SSF_NAND_UT_HOSTILE; n++)
    {
        if (_ssfNANDUTNand.magic != 0) SSFNANDUnmount(&_ssfNANDUTNand);
        _SSFNANDUTSimInit();
        for (block = 0; block < SSF_NAND_UT_BLOCKS; block++)
        {
            sector = (uint16_t)(_SSFNANDUTRand() % SSF_NAND_UT_SECTORS);
            gen = 1u + (_SSFNANDUTRand() % 4u);
            image = (sector < SSF_NAND_UT_P0_SECTORS) ? SSF_NAND_UT_P0_IMAGE : SSF_NAND_UT_P1_IMAGE;
            page = 0;
            switch (_SSFNANDUTRand() % 4u)
            {
            case 0: continue;
            case 1u: image = 0; break;
            default: break;
            }
            for (; page < SSF_NAND_UT_PPB; page++)
            {
                if ((page > image) && ((_SSFNANDUTRand() % 4u) == 0)) break;
                if ((_SSFNANDUTRand() % 16u) == 0) continue;
                _SSFNANDUTHostilePage(block, page, (uint8_t)((page < image) ? 'I' :
                                                             ((page == image) ? 'H' : 'L')),
                                      sector, gen, 24u);
            }
        }
        for (i = 0; i < 60u; i++)
        {
            if ((i % 30u) == 0)
            {
                SSF_ASSERT(_SSFNANDUTMount());
                _SSFNANDUTNoneBeyond();
            }
            sector = (uint16_t)(_SSFNANDUTRand() % SSF_NAND_UT_SECTORS);
            part = _SSFNANDUTPart(sector, &off, &size, &base);
            at = _SSFNANDUTRand() % size;
            len = 1u + (_SSFNANDUTRand() % (size - at));
            switch (_SSFNANDUTRand() % 6u)
            {
            case 0:
                (void)SSFNANDEraseStart(part, off);
                break;
            case 1u:
                (void)SSFNANDTask(&_ssfNANDUTNand);
                break;
            case 2u:
                (void)SSFNANDRead(part, off, _ssfNANDUTBuf, size);
                break;
            default:
                /* Program what reads erased, as an upper volume does (U2) */
                if (SSFNANDRead(part, off + at, _ssfNANDUTBuf, len) == false) break;
                for (k = 0; (k < len) && (_ssfNANDUTBuf[k] == 0xffu); k++) { }
                if (k != len) break;
                for (k = 0; k < len; k++) _ssfNANDUTData[k] = (uint8_t)((k + i) % 255u);
                if (SSFNANDProgram(part, off + at, _ssfNANDUTData, len) == false) break;
                SSF_ASSERT(SSFNANDRead(part, off + at, _ssfNANDUTBuf, len));
                SSF_ASSERT(memcmp(_ssfNANDUTBuf, _ssfNANDUTData, len) == 0);
                programs++;
                break;
            }
        }
    }
    SSF_ASSERT(programs > SSF_NAND_UT_HOSTILE);
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests a device with fewer blocks than its sectors and the reserve: Mount and Format trap */
/* it. With a reserve the unit test device does not hold, or holds with no block to go bad, its  */
/* tests cannot run: this and the geometries do.                                                 */
/* --------------------------------------------------------------------------------------------- */
static void _SSFNANDUTReserve(void)
{
    SSFNANDGeometry_t geo;

    _SSFNANDUTGeo(&geo, NULL);
    if ((SSF_NAND_UT_SECTORS + SSF_NAND_SPARE_BLOCKS) <= SSF_NAND_UT_BLOCKS)
    { geo.blockCount = (uint16_t)((SSF_NAND_UT_SECTORS + SSF_NAND_SPARE_BLOCKS - 1u) & 0xffffu); }
    _SSFNANDUTSimInit();
    SSF_ASSERT_TEST(SSFNANDMount(&_ssfNANDUTNand, &_ssfNANDUTSim, &geo, _ssfNANDUTParts, 2));
    SSF_ASSERT_TEST(SSFNANDFormat(&_ssfNANDUTNand, &_ssfNANDUTSim, &geo, _ssfNANDUTParts, 2));
    _SSFNANDUTGeometries();
}

/* --------------------------------------------------------------------------------------------- */
/* Performs unit tests for ssfnand's external interface.                                         */
/* --------------------------------------------------------------------------------------------- */
void SSFNANDUnitTest(void)
{
    SSFNANDSimCut_t cut;
    SSFNANDSimFail_t fail;

    if (SSF_NAND_SPARE_BLOCKS > SSF_NAND_UT_MAX_SPARE)
    {
        _SSFNANDUTReserve();
        return;
    }
    _SSFNANDUTDBC();
    _SSFNANDUTFormat();
    _SSFNANDUTBasic();
    _SSFNANDUTCycles();
    for (cut = SSF_NAND_SIM_CUT_CLEAN; cut < SSF_NAND_SIM_CUT_MAX;
         cut = (SSFNANDSimCut_t)(cut + 1)) _SSFNANDUTCuts(cut);
    for (fail = SSF_NAND_SIM_FAIL_STATUS; fail < SSF_NAND_SIM_FAIL_MAX;
         fail = (SSFNANDSimFail_t)(fail + 1)) _SSFNANDUTFailures(fail);
    _SSFNANDUTGrownBad();
    _SSFNANDUTTask();
    _SSFNANDUTSuspect();
    _SSFNANDUTHidden();
    _SSFNANDUTOutage();
    _SSFNANDUTCommitOutage();
    _SSFNANDUTEraseOutage();
    _SSFNANDUTTransient();
    _SSFNANDUTMountFlicker();
    _SSFNANDUTPortDown();
    _SSFNANDUTRebootWear();
    _SSFNANDUTMarginalCommit(false);
    _SSFNANDUTMarginalCommit(true);
    _SSFNANDUTKeptGivenUp();
    _SSFNANDUTKeptOrder();
    _SSFNANDUTLastGen();
    _SSFNANDUTCrafted();
    _SSFNANDUTOneCodeword();
    _SSFNANDUTRefine();
    _SSFNANDUTGeometries();
    _SSFNANDUTMountPort();
    _SSFNANDUTAfterOutage();
    _SSFNANDUTKeepWear();
    _SSFNANDUTPassOrder();
    _SSFNANDUTOlderChoice();
    _SSFNANDUTCraftedFields();
    _SSFNANDUTCraftedLog();
    _SSFNANDUTRecordEnds();
    _SSFNANDUTDirty();
    _SSFNANDUTHostile();

    /* The tests that inject bit errors, if the simulator can hold them all */
    if (SSF_NAND_SIM_MAX_ERRORS >= SSF_NAND_UT_ERRORS)
    {
        _SSFNANDUTEcc();
        _SSFNANDUTErasedBits();
        _SSFNANDUTStuckBits();
        _SSFNANDUTCompactBad();
        _SSFNANDUTLastGone();
        _SSFNANDUTLastFlicker();
        _SSFNANDUTFirm();
        _SSFNANDUTScrub();
        _SSFNANDUTScrubRate();
        _SSFNANDUTAfterFailure();
        _SSFNANDUTLastDecay();
        _SSFNANDUTCutTwice(SSF_NAND_SIM_CUT_TORN);
        _SSFNANDUTCutTwice(SSF_NAND_SIM_CUT_MARGINAL);
        _SSFNANDUTNewestDue(false);
        _SSFNANDUTNewestDue(true);
        _SSFNANDUTHiddenTorn();
        _SSFNANDUTLastDecayCut();
        _SSFNANDUTLostKept();
        _SSFNANDUTCommitReturns();
        _SSFNANDUTFirmOrder();
        _SSFNANDUTEraseCommitReturns();
        _SSFNANDUTCutEraseFails();
        _SSFNANDUTProgramBad();
        _SSFNANDUTCommitDecay();
        _SSFNANDUTMarkFlip();
        _SSFNANDUTMarkUnread();
        _SSFNANDUTLastPageRules();
        _SSFNANDUTMarkBits();
        _SSFNANDUTBlockUse();
        _SSFNANDUTDecayedStays();
        _SSFNANDUTPlacedDecayed();
        _SSFNANDUTDeviceReads();
    }
    if (_ssfNANDUTNand.magic != 0) SSFNANDUnmount(&_ssfNANDUTNand);
    SSFNANDSimDeInit(&_ssfNANDUTSim);
}
#endif /* SSF_CONFIG_NAND_UNIT_TEST */
