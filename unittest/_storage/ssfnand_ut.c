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
#define SSF_NAND_UT_BLOCKS   (40u)
#define SSF_NAND_UT_PPB      (8u)
#define SSF_NAND_UT_PAGE     (512u)
#define SSF_NAND_UT_SPARE    (16u)
#define SSF_NAND_UT_PAYLOAD  (SSF_NAND_UT_PAGE - (2u * SSF_NAND_UT_HDR_SIZE) - \
                              (2u * SSF_NAND_UT_SECTORS))
#define SSF_NAND_UT_CW       SSF_MIN(SSF_NAND_SIM_MAX_CODEWORDS, 2u) /* 2, if the simulator can */
#define SSF_NAND_UT_MEM_SIZE ((SSF_NAND_UT_BLOCKS * SSF_NAND_UT_PPB * \
                               (SSF_NAND_UT_PAGE + SSF_NAND_UT_SPARE + 1u)) + \
                              (SSF_NAND_UT_BLOCKS * 3u))

#if (SSF_NAND_MAX_BLOCKS < 40u) || (SSF_NAND_MAX_PAGES_PER_BLOCK < 8u) || \
    (SSF_NAND_MAX_SPARE_SIZE < 16u) || (SSF_NAND_MAX_SECTORS < 6u) || (SSF_NAND_MAX_PARTS < 2u)
#error The ssfnand unit test needs 40 blocks of 8 pages, 16 spare bytes, 6 sectors, 2 partitions.
#endif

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

/* A virtual sector's log room before its first compaction: every page */
#define SSF_NAND_UT_LOG_PAGES  (SSF_NAND_UT_PPB)

/* Image pages of a compacted sector: ceil(size / payload) */
#define SSF_NAND_UT_P0_IMAGE   (3u)
#define SSF_NAND_UT_P1_IMAGE   (2u)

/* ssfnand.c's block states */
#define SSF_NAND_UT_STATE_BAD    (6u)
#define SSF_NAND_UT_STATE_FAILED (5u)
#define SSF_NAND_UT_STATE_FREE   (0u)
#define SSF_NAND_UT_STATE_HELD   (4u)
#define SSF_NAND_UT_STATE_ERASED (1u)
#define SSF_NAND_UT_STATE_ACTIVE (2u)
#define SSF_NAND_UT_NONE         (0xffffu)

/* Bit errors the simulator must hold for the tests that inject them; the others run at any count */
#define SSF_NAND_UT_ERRORS       (14u)

/* Crafted devices tried */
#define SSF_NAND_UT_HOSTILE      (1500u)

/* One field in this many of them is hostile */
#define SSF_NAND_UT_ODDS         (48u)

/* ssfnand.c's sector flags */
#define SSF_NAND_UT_SECTOR_LOST    (0x04u)
#define SSF_NAND_UT_SECTOR_SCRUB   (0x08u)

#define SSF_NAND_UT_SECTOR_OPEN    (0x01u)
#define SSF_NAND_UT_SECTOR_FAILED  (0x20u)
#define SSF_NAND_UT_SECTOR_NOIMAGE (0x02u)

/* ssfnand.c's SSF_NAND_COUNT_MAX */
#define SSF_NAND_UT_COUNT_MAX      (0xfff00000ul)
#define SSF_NAND_UT_MAP_START      (4u)             /* First copies of a map, as ssfnand.c */

/* ssfnand.c's SSF_NAND_READ_TRIES */
#define SSF_NAND_UT_READ_TRIES     (2u)

/* Byte offsets of the fields of a page header copy (ssfnand.c's _SSFNANDEncodeHdr) */
#define SSF_NAND_UT_HDR_KIND   (0u)
#define SSF_NAND_UT_HDR_FLAGS  (1u)
#define SSF_NAND_UT_HDR_SECTOR (2u)
#define SSF_NAND_UT_HDR_EPOCH  (4u)
#define SSF_NAND_UT_HDR_COMMIT (8u)
#define SSF_NAND_UT_HDR_OFFSET (12u)
#define SSF_NAND_UT_HDR_LEN    (10u)
#define SSF_NAND_UT_HDR_CRC    (24u)
#define SSF_NAND_UT_HDR_SEQ    (16u)
#define SSF_NAND_UT_HDR_ERASES (20u)
#define SSF_NAND_UT_HDR_SIZE   (30u)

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
static uint8_t _ssfNANDUTData[SSF_NAND_UT_P0_SIZE * 2u];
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
/* Fresh device, formatted and mounted. The first write puts a map of its own on NAND.           */
/* --------------------------------------------------------------------------------------------- */
static void _SSFNANDUTFresh(void)
{
    SSFNANDGeometry_t geo;

    _SSFNANDUTGeo(&geo, NULL);
    if (_ssfNANDUTNand.magic != 0) SSFNANDUnmount(&_ssfNANDUTNand);
    _SSFNANDUTSimInit();
    SSF_ASSERT(SSFNANDFormat(&_ssfNANDUTNand, &_ssfNANDUTSim, &geo, _ssfNANDUTParts, 2));
    SSF_ASSERT(_SSFNANDUTMount());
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
    SSF_NAND_UT_BAD_PART(1, ((SSF_NAND_UT_PPB - 1u) * (SSF_NAND_UT_PAYLOAD + 2u)) + 1u);
    SSF_NAND_UT_BAD_PART(SSF_NAND_MAX_SECTORS, 512);
#undef SSF_NAND_UT_BAD_PART

    /* The largest sector that leaves one log page mounts */
    pc[0] = _ssfNANDUTParts[0];
    pc[1].sectorCount = 1;
    pc[1].sectorSize = (SSF_NAND_UT_PPB - 1u) * (SSF_NAND_UT_PAYLOAD + 2u);
    SSF_ASSERT(SSFNANDMount(nand, &_ssfNANDUTSim, &geo, pc, 2));
    SSF_ASSERT_TEST(SSFNANDMount(nand, &_ssfNANDUTSim, &geo, pc, 2));
    SSF_ASSERT_TEST(SSFNANDFormat(nand, &_ssfNANDUTSim, &geo, pc, 2));
    SSF_ASSERT_TEST(SSFNANDGetPart(nand, 2));
    SSF_ASSERT_TEST(SSFNANDGetPart(NULL, 0));
    SSFNANDUnmount(nand);
    SSF_ASSERT_TEST(SSFNANDUnmount(nand));
    SSF_ASSERT_TEST(SSFNANDUnmount(NULL));
    SSF_ASSERT_TEST(SSFNANDGetPart(nand, 0));

    /* Port functions: valid ctx, ranges inside the partition, ranges also for programs,     */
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
    SSF_ASSERT_TEST(SSFNANDProgram(part, (2u * SSF_NAND_UT_P1_SIZE) - 1u, _ssfNANDUTData, 2));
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
    size_t i;
    uint16_t b;
    uint16_t s;

    _SSFNANDUTGeo(&geo, NULL);

    /* A blank device mounts without Format and reads erased, whatever the instance held */
    _SSFNANDUTSimInit();
    if (_ssfNANDUTNand.magic != 0) SSFNANDUnmount(&_ssfNANDUTNand);
    memset(&_ssfNANDUTNand, 0xa5, sizeof(_ssfNANDUTNand));
    SSF_ASSERT(SSFNANDMount(&_ssfNANDUTNand, &_ssfNANDUTSim, &geo, _ssfNANDUTParts, 2));
    _SSFNANDUTCheck();
    SSF_ASSERT(_SSFNANDUTMount());
    _SSFNANDUTCheck();

    /* Format erases written blocks, skips factory bad ones (the sim asserts if erased) */
    _SSFNANDUTAppend(0, 100, 1);
    _SSFNANDUTAppend(5, 600, 2);
    SSFNANDSimSetFactoryBad(&_ssfNANDUTSim, 3);
    SSFNANDSimSetFactoryBad(&_ssfNANDUTSim, 9);
    SSFNANDUnmount(&_ssfNANDUTNand);
    SSF_ASSERT(SSFNANDFormat(&_ssfNANDUTNand, &_ssfNANDUTSim, &geo, _ssfNANDUTParts, 2));
    for (i = 0; i < sizeof(_ssfNANDUTNand); i++) SSF_ASSERT(((uint8_t *)&_ssfNANDUTNand)[i] == 0);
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
    SSF_ASSERT((_ssfNANDUTNand.sector[4].flags & SSF_NAND_UT_SECTOR_NOIMAGE) == 0);
    SSF_ASSERT(_SSFNANDUTErase(4));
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
    _SSFNANDUTCheck();
    for (s = 0; s < (SSF_NAND_UT_PPB - SSF_NAND_UT_P0_IMAGE - 1u); s++)
    { SSF_ASSERT(_SSFNANDUTProgram(0, 100u + ((uint32_t)s * 10u), 10, (uint8_t)(s + 20u))); }
    SSF_ASSERT(_SSFNANDUTProgram(0, 400, SSF_NAND_UT_PAYLOAD + 1u, 30));
    SSF_ASSERT((_ssfNANDUTNand.sector[0].flags & SSF_NAND_UT_SECTOR_NOIMAGE) == 0);
    _SSFNANDUTCheck();
    for (s = 0; s < SSF_NAND_UT_LOG_PAGES; s++)
    { SSF_ASSERT(_SSFNANDUTProgram(4, (uint32_t)s * 3u, 3, (uint8_t)s)); }
    SSF_ASSERT(_SSFNANDUTProgram(4, 300, 200, 31));
    _SSFNANDUTCheck();
}

#define SSF_NAND_UT_ACROSS_OPS (80u)

/* --------------------------------------------------------------------------------------------- */
/* Unit tests programs across sectors (D16): one program for each sector, in order.              */
/* --------------------------------------------------------------------------------------------- */
static void _SSFNANDUTAcross(void)
{
    /* The end of sector 0, all of sector 1 and the start of sector 2 */
    const uint32_t at = SSF_NAND_UT_P0_SIZE - 5u;
    const size_t len = SSF_NAND_UT_P0_SIZE + 12u;
    const uint32_t ends[] = { 5u, SSF_NAND_UT_P0_SIZE + 5u, SSF_NAND_UT_P0_SIZE + 12u };
    SSFNANDSimCounters_t c0;
    SSFNANDSimCounters_t c1;
    SSFNANDPart_t *part;
    uint32_t op;
    uint32_t seen;
    uint32_t at0;
    uint32_t i;
    bool isOK;

    /* All of it lands, in written and unwritten sectors, and up to the partition's end */
    _SSFNANDUTFresh();
    SSF_ASSERT(_SSFNANDUTProgram(1, 0, 1, 1));
    SSF_ASSERT(_SSFNANDUTErase(1));
    part = SSFNANDGetPart(&_ssfNANDUTNand, 0);
    _SSFNANDUTFill(2);
    SSF_ASSERT(SSFNANDProgram(part, at, _ssfNANDUTData, len));
    memcpy(&_ssfNANDUTModel[at], _ssfNANDUTData, len);
    i = (SSF_NAND_UT_P0_SECTORS * SSF_NAND_UT_P0_SIZE) - (SSF_NAND_UT_P0_SIZE + 7u);
    SSF_ASSERT(SSFNANDProgram(part, i, _ssfNANDUTData, SSF_NAND_UT_P0_SIZE + 7u));
    memcpy(&_ssfNANDUTModel[i], _ssfNANDUTData, SSF_NAND_UT_P0_SIZE + 7u);
    _SSFNANDUTCheck();

    /* A byte in the last sector's log is programmed twice: it traps before anything is written */
    _SSFNANDUTFresh();
    SSF_ASSERT(_SSFNANDUTProgram(2, 6, 1, 3));
    part = SSFNANDGetPart(&_ssfNANDUTNand, 0);
    SSFNANDSimGetCounters(&_ssfNANDUTSim, &c0);
    SSF_ASSERT_TEST(SSFNANDProgram(part, at, _ssfNANDUTData, len));
    SSFNANDSimGetCounters(&_ssfNANDUTSim, &c1);
    SSF_ASSERT(memcmp(&c0.programs, &c1.programs, sizeof(c0.programs)) == 0);
    _SSFNANDUTCheck();

    /* A cut at each operation, then one failed read at each: the first sectors are new, the     */
    /* others old, none is mixed; true only if all are new                                       */
    seen = 0;
    for (op = 0; op < (2u * SSF_NAND_UT_ACROSS_OPS); op++)
    {
        at0 = op % SSF_NAND_UT_ACROSS_OPS;
        _SSFNANDUTFresh();
        part = SSFNANDGetPart(&_ssfNANDUTNand, 0);
        _SSFNANDUTFill(4);
        if (op < SSF_NAND_UT_ACROSS_OPS)
        { SSFNANDSimCutAt(&_ssfNANDUTSim, at0, SSF_NAND_SIM_CUT_CLEAN); }
        else SSFNANDSimReadFailAt(&_ssfNANDUTSim, at0, 1);
        isOK = SSFNANDProgram(part, at, _ssfNANDUTData, len);
        SSFNANDSimCutAt(&_ssfNANDUTSim, UINT32_MAX, SSF_NAND_SIM_CUT_CLEAN);
        SSFNANDSimReadFailAt(&_ssfNANDUTSim, 0, 0);
        if ((op < SSF_NAND_UT_ACROSS_OPS) && (isOK == false)) SSFNANDSimPowerOn(&_ssfNANDUTSim);
        SSF_ASSERT(_SSFNANDUTMount());
        part = SSFNANDGetPart(&_ssfNANDUTNand, 0);
        SSF_ASSERT(SSFNANDRead(part, at, _ssfNANDUTBuf, len));
        for (i = 0; (i < 3u) && (memcmp(_ssfNANDUTBuf, _ssfNANDUTData, ends[i]) == 0); i++) { }
        SSF_ASSERT((i == 3u) || (isOK == false));
        seen |= (1u << i);
        if (i > 0) memcpy(&_ssfNANDUTModel[at], _ssfNANDUTData, ends[i - 1u]);
        _SSFNANDUTCheck();
        /* The last ones come after the program's end */
        SSF_ASSERT(isOK || (at0 < (SSF_NAND_UT_ACROSS_OPS - 1u)));
    }
    SSF_ASSERT(seen == 0x0fu);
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
    while (_ssfNANDUTNand.sector[s].ext < SSF_NAND_UT_PPB)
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
    default: /* First program into a sector after a mount: compaction first */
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
            /* closed and turn every program into a compaction (scenario 6 does that)         */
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
    SSF_ASSERT(SSFNANDSimFlipBit(&_ssfNANDUTSim, block, 0, 30, 1));
    SSF_ASSERT(SSFNANDSimFlipBit(&_ssfNANDUTSim, block, 0, 31, 2));
    _SSFNANDUTCheck();

    /* A third: page 1 uncorrectable; its bytes fail, the others read; after a remount too, */
    /* since header copy B (last codeword) still decodes                                    */
    SSF_ASSERT(SSFNANDSimFlipBit(&_ssfNANDUTSim, block, 0, 32, 3));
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
    SSF_ASSERT(SSFNANDSimFlipBit(&_ssfNANDUTSim, block, 1, 5, 0));
    SSF_ASSERT(SSFNANDSimFlipBit(&_ssfNANDUTSim, block, 1, 6, 0));
    SSF_ASSERT(SSFNANDSimFlipBit(&_ssfNANDUTSim, block, 1, 7, 0));
    SSF_ASSERT(SSFNANDSimFlipBit(&_ssfNANDUTSim, block, 1, (uint16_t)(_SSFNANDUTCopyB() + 5u),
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

    for (step = 0; step < 3u; step++)
    {
        _SSFNANDUTFresh();
        for (s = 0; s < SSF_NAND_UT_SECTORS; s++)
        {
            SSF_ASSERT(_SSFNANDUTProgram(s, 0, 100, (uint8_t)(s + 1u)));
            SSF_ASSERT(_SSFNANDUTProgram(s, 100, 100, (uint8_t)(s + 9u)));
            block = _ssfNANDUTNand.sector[s].block;

            /* Step 0: the last two pages; 1: two bits in one page, one in its spare; 2: only  */
            /* the last page                                                                  */
            p = (step == 1u) ? 4u : (SSF_NAND_UT_PPB - 1u);
            SSF_ASSERT(SSFNANDSimFlipBit(&_ssfNANDUTSim, block, p, 9, 3));
            if (step == 0)
            { SSF_ASSERT(SSFNANDSimFlipBit(&_ssfNANDUTSim, block, (uint16_t)(p - 1u), 300, 7)); }
            if (step == 1u)
            { SSF_ASSERT(SSFNANDSimFlipBit(&_ssfNANDUTSim, block, p, SSF_NAND_UT_PAGE + 1u, 5)); }
        }
        _SSFNANDUTCheck();

        /* The first program after the mount moves each sector off such a block, with its data */
        for (s = 0; s < SSF_NAND_UT_SECTORS; s++)
        {
            block = _ssfNANDUTNand.sector[s].block;
            SSF_ASSERT(_SSFNANDUTProgram(s, 400, 10, (uint8_t)(s + 40u)));
        }
        _SSFNANDUTCheck();
    }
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
        p = _ssfNANDUTNand.sector[1].ext;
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
            SSF_ASSERT(_ssfNANDUTNand.sector[1].ext == (p + 1u));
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
    uint32_t k2;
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
        SSF_ASSERT(SSFNANDSimFlipBit(&_ssfNANDUTSim, block, 1, 30, 0));
        SSF_ASSERT(SSFNANDSimFlipBit(&_ssfNANDUTSim, block, 1, 31, 0));
        SSF_ASSERT(SSFNANDSimFlipBit(&_ssfNANDUTSim, block, 1, 32, 0));
        if (k == 1u) SSF_ASSERT(_SSFNANDUTMount());          /* Same from a mounted index */
        _SSFNANDUTFillLog(0, 800, 10);
        SSF_ASSERT(_SSFNANDUTProgram(0, 900, 10, 11));
        SSF_ASSERT((_ssfNANDUTNand.sector[0].flags & SSF_NAND_UT_SECTOR_NOIMAGE) == 0);

        /* The lost record's bytes and those that look erased in its image page fail; what other */
        /* records gave the page, and the rest of the sector, read                              */
        for (i = 0; i < 2u; i++)
        {
            SSF_ASSERT(_SSFNANDUTReads(0, 100, 1) == false);
            SSF_ASSERT(_SSFNANDUTReads(0, 199, 1) == false);
            SSF_ASSERT(_SSFNANDUTReads(0, SSF_NAND_UT_PAYLOAD - 1u, 1) == false);
            for (k2 = 0; _ssfNANDUTModel[k2] == 0xffu; k2++) { }
            SSF_ASSERT((k2 < 100u) && _SSFNANDUTReads(0, k2, 1));
            SSF_ASSERT(_SSFNANDUTReads(0, SSF_NAND_UT_PAYLOAD,
                                       SSF_NAND_UT_P0_SIZE - SSF_NAND_UT_PAYLOAD));
            SSF_ASSERT(_SSFNANDUTSectorIs(1, _ssfNANDUTModel));
            SSF_ASSERT(_SSFNANDUTMount());
        }
    }

    /* Log records after the image (the first program after the mount moves the sector);   */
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
/* Unit tests that a sector that lost a log page keeps the data that still reads (A3-04), over a */
/* write elsewhere, task steps and a mount; that a byte the lost page may have held fails, and a */
/* program over it too; and that an erase clears it.                                             */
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
            /* Over bytes that look erased */
            SSF_ASSERT(_SSFNANDUTProgram(0, 700, 10, 7) == false);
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
/* Unit tests the first write after a mount (NA03): a page left by a cut is never relied on past */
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
    SSF_ASSERT((_ssfNANDUTNand.sector[2].flags & SSF_NAND_UT_SECTOR_NOIMAGE) == 0);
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

    /* An erase of an erased sector writes this session's map (4 copies); the next costs nothing */
    _SSFNANDUTFresh();
    SSF_ASSERT(_SSFNANDUTProgram(3, 0, 1, 1));
    SSF_ASSERT(_SSFNANDUTErase(3));
    SSF_ASSERT(_SSFNANDUTMount());
    SSFNANDSimGetCounters(&_ssfNANDUTSim, &c0);
    SSF_ASSERT(_SSFNANDUTErase(3));
    SSFNANDSimGetCounters(&_ssfNANDUTSim, &c1);
    SSF_ASSERT(c1.programs == (c0.programs + 4u));
    SSF_ASSERT(_SSFNANDUTErase(3));
    SSFNANDSimGetCounters(&_ssfNANDUTSim, &c0);
    SSFNANDSimGetCounters(&_ssfNANDUTSim, &c1);
    SSF_ASSERT(_SSFNANDUTErase(3));
    SSFNANDSimGetCounters(&_ssfNANDUTSim, &c0);
    SSF_ASSERT((c0.programs == c1.programs) && (c0.erases == c1.erases));
    _SSFNANDUTCheck();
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
        SSF_ASSERT((_ssfNANDUTNand.sector[2].flags & SSF_NAND_UT_SECTOR_NOIMAGE) == 0);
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
    for (how = 0; how < 3u; how++)
    {
        _SSFNANDUTFresh();
        for (s = 0; s < SSF_NAND_UT_SECTORS; s++) SSF_ASSERT(_SSFNANDUTProgram(s, 0, 100, 1));
        SSFNANDSimCutAt(&_ssfNANDUTSim, 0, SSF_NAND_SIM_CUT_MARGINAL);
        SSF_ASSERT(_SSFNANDUTProgram(2, 100, 50, 2) == false);
        SSFNANDSimPowerOn(&_ssfNANDUTSim);
        memcpy(&_ssfNANDUTModel[(2u * SSF_NAND_UT_P0_SIZE) + 100u], _ssfNANDUTData, 50);

        SSF_ASSERT(_SSFNANDUTMount());
        for (s = 0; s < SSF_NAND_UT_SECTORS; s++) blocks[s] = _ssfNANDUTNand.sector[s].block;
        if (how == 0) SSF_ASSERT(_SSFNANDUTProgram(0, 200, 10, 3));
        if (how == 1u) SSF_ASSERT(_SSFNANDUTErase(0));
        if (how == 2u)
        {
            SSF_ASSERT(SSFNANDSimFlipBit(&_ssfNANDUTSim, blocks[0], 0, 30, 1));
            SSF_ASSERT(SSFNANDSimFlipBit(&_ssfNANDUTSim, blocks[0], 0, 31, 2));
            SSF_ASSERT(_SSFNANDUTReads(0, 0, 100));
            for (s = 0; s < SSF_NAND_UT_STEPS; s++) (void)SSFNANDTask(&_ssfNANDUTNand);
        }
        for (s = 0; s < SSF_NAND_UT_SECTORS; s++)
        {
            SSF_ASSERT((_ssfNANDUTNand.sector[s].block != blocks[s]) ==
                       ((s == 0) || (s == 2u)));
        }
        SSFNANDSimAge(&_ssfNANDUTSim);
        _SSFNANDUTCheck();
    }

    /* An erase whose commit a cut left marginal, read as erased at the mount, stays erased */
    _SSFNANDUTFresh();
    SSF_ASSERT(_SSFNANDUTProgram(0, 0, 100, 1));
    SSF_ASSERT(_SSFNANDUTProgram(2, 0, 100, 1));
    SSFNANDSimCutAt(&_ssfNANDUTSim, 2, SSF_NAND_SIM_CUT_MARGINAL);
    SSF_ASSERT(_SSFNANDUTErase(2) == false);
    SSFNANDSimPowerOn(&_ssfNANDUTSim);
    SSF_ASSERT(_SSFNANDUTMount());
    memset(&_ssfNANDUTModel[2u * SSF_NAND_UT_P0_SIZE], 0xff, SSF_NAND_UT_P0_SIZE);
    SSF_ASSERT(_SSFNANDUTSectorIs(2, _ssfNANDUTModel));
    SSF_ASSERT(_SSFNANDUTProgram(0, 200, 10, 3));
    SSFNANDSimAge(&_ssfNANDUTSim);
    _SSFNANDUTCheck();

    /* A cut page that does not read at a mount but does later: once a program is through, on */
    /* any sector, its record stays out                                                        */
    _SSFNANDUTFresh();
    for (s = 0; s < SSF_NAND_UT_SECTORS; s++) SSF_ASSERT(_SSFNANDUTProgram(s, 0, 100, 1));
    blocks[2] = _ssfNANDUTNand.sector[2].block;
    SSFNANDSimCutAt(&_ssfNANDUTSim, 0, SSF_NAND_SIM_CUT_MARGINAL);
    SSF_ASSERT(_SSFNANDUTProgram(2, 100, 50, 2) == false);
    SSFNANDSimPowerOn(&_ssfNANDUTSim);
    SSFNANDSimReadFaultAt(&_ssfNANDUTSim, blocks[2], 1, SSF_NAND_SIM_READ_FAULT_ECC, UINT32_MAX);
    SSF_ASSERT(_SSFNANDUTMount());
    SSF_ASSERT(_SSFNANDUTSectorIs(2, _ssfNANDUTModel));
    SSF_ASSERT(_SSFNANDUTProgram(0, 200, 10, 3));
    SSFNANDSimReadFaultAt(&_ssfNANDUTSim, blocks[2], 1, SSF_NAND_SIM_READ_FAULT_ECC, 0);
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
/* newest page before the mount does so at any correction.                                       */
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
    SSF_ASSERT(SSFNANDSimFlipBit(&_ssfNANDUTSim, block, 0, 30, 1));
    SSF_ASSERT(SSFNANDSimFlipBit(&_ssfNANDUTSim, other, 0, 30, 1));
    SSF_ASSERT(SSFNANDSimFlipBit(&_ssfNANDUTSim, block, 0, 31, 2));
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
    SSF_ASSERT(SSFNANDSimFlipBit(&_ssfNANDUTSim, block, 0, 30, 1));
    SSF_ASSERT(SSFNANDSimFlipBit(&_ssfNANDUTSim, block, 0, 31, 2));
    SSF_ASSERT(_SSFNANDUTSectorIs(0, _ssfNANDUTModel));
    SSF_ASSERT(_SSFNANDUTProgram(0, 200, 10, 2));
    SSF_ASSERT((_ssfNANDUTNand.sector[0].flags & SSF_NAND_UT_SECTOR_NOIMAGE) == 0);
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

    /* The newest log page before the mount, which a cut may have left, scrubs at one      */
    /* corrected bit (ND18); the same bit on another page does not                         */
    _SSFNANDUTFresh();
    SSF_ASSERT(_SSFNANDUTProgram(4, 0, 10, 2));               /* Page 1 */
    SSF_ASSERT(_SSFNANDUTProgram(4, 100, 10, 3));             /* Page 2, the last */
    SSF_ASSERT(_SSFNANDUTProgram(5, 0, 10, 1));
    SSF_ASSERT(_SSFNANDUTProgram(5, 100, 10, 1));             /* The last log page of all */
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
    for (s = 1; s < SSF_NAND_UT_SECTORS; s++) lap += _ssfNANDUTNand.sector[s].ext;

    /* A read of sector 0 corrects two bits: the task rewrites it */
    block = _ssfNANDUTNand.sector[0].block;
    SSF_ASSERT(SSFNANDSimFlipBit(&_ssfNANDUTSim, block, 0, 30, 1));
    SSF_ASSERT(SSFNANDSimFlipBit(&_ssfNANDUTSim, block, 0, 31, 2));
    SSF_ASSERT(_SSFNANDUTReads(1, 0, 1));                     /* Page cache: off sector 0 */
    SSF_ASSERT(_SSFNANDUTSectorIs(0, _ssfNANDUTModel));
    SSF_ASSERT(SSFNANDTask(&_ssfNANDUTNand));
    SSF_ASSERT(_ssfNANDUTNand.sector[0].block != block);

    for (round = 0; round < 3u; round++)
    {
        /* The first and the last page of the new block correct two bits as well */
        block = _ssfNANDUTNand.sector[0].block;
        for (s = 0; s < _ssfNANDUTNand.sector[0].ext;
             s = (uint16_t)(s + _ssfNANDUTNand.sector[0].ext - 1u))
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

    /* Nor is it again when a program moves the sector in between: at most once in a round */
    _SSFNANDUTFresh();
    for (s = 0; s < SSF_NAND_UT_SECTORS; s++) SSF_ASSERT(_SSFNANDUTProgram(s, 0, 10, (uint8_t)s));
    while (SSFNANDTask(&_ssfNANDUTNand)) { _SSFNANDUTCacheCheck(); }
    _ssfNANDUTNand.patrolSector = 1;
    _ssfNANDUTNand.patrolPage = 0;
    for (round = 0, idle = 0; round < 5u; round++)
    {
        block = _ssfNANDUTNand.sector[0].block;
        SSF_ASSERT(SSFNANDSimFlipBit(&_ssfNANDUTSim, block, 0, 30, 1));
        SSF_ASSERT(SSFNANDSimFlipBit(&_ssfNANDUTSim, block, 0, 31, 2));
        SSF_ASSERT(_SSFNANDUTReads(1, 0, 1));
        SSF_ASSERT(_SSFNANDUTSectorIs(0, _ssfNANDUTModel));
        SSF_ASSERT((_ssfNANDUTNand.sector[0].flags & SSF_NAND_UT_SECTOR_SCRUB) != 0);
        while (SSFNANDTask(&_ssfNANDUTNand)) { }
        if (_ssfNANDUTNand.sector[0].block != block) idle++;
        SSF_ASSERT(_SSFNANDUTProgram(0, 10u + (10u * round), 10, round));
    }
    SSF_ASSERT(idle == 1u);
    _SSFNANDUTCheck();

    /* A rewrite that fails drops the mark: the patrol is to find the sector again */
    _SSFNANDUTFresh();
    for (s = 0; s < SSF_NAND_UT_SECTORS; s++) SSF_ASSERT(_SSFNANDUTProgram(s, 0, 10, (uint8_t)s));
    while (SSFNANDTask(&_ssfNANDUTNand)) { _SSFNANDUTCacheCheck(); }
    block = _ssfNANDUTNand.sector[1].block;
    SSF_ASSERT(SSFNANDSimFlipBit(&_ssfNANDUTSim, block, 0, 30, 1));
    SSF_ASSERT(SSFNANDSimFlipBit(&_ssfNANDUTSim, block, 0, 31, 2));
    SSF_ASSERT(_SSFNANDUTSectorIs(1, _ssfNANDUTModel));
    SSFNANDSimReadFailAt(&_ssfNANDUTSim, 0, 1);
    SSF_ASSERT(SSFNANDTask(&_ssfNANDUTNand));
    SSFNANDSimReadFailAt(&_ssfNANDUTSim, 0, 0);
    SSF_ASSERT(_ssfNANDUTNand.sector[1].block == block);
    SSF_ASSERT(_SSFNANDUTSectorIs(1, _ssfNANDUTModel));
    SSF_ASSERT(_SSFNANDUTTaskMoves(1, 100u));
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

    /* A program into an erased sector: the cut is at each page, then at the commit. Its map */
    /* block is full, so the last cut is at the erase for a new one: as the device does not   */
    /* answer, that says nothing of the block, nor of the next one tried (NA07)              */
    for (op = 1u; op <= (SSF_NAND_UT_P0_IMAGE + 1u); op++)
    {
        _SSFNANDUTFresh();
        SSF_ASSERT(_SSFNANDUTProgram(0, 0, 100, 1));
        SSF_ASSERT(_SSFNANDUTErase(0));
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
    /* block (F2-04), now or at a later mount. The call fails, and a retry works                */
    for (n = 1u; n <= 40u; n += (n < 4u) ? 1u : 12u)
    {
        for (at = 0; at < 6u; at++)
        {
            _SSFNANDUTFresh();
            SSF_ASSERT(_SSFNANDUTProgram(0, 0, 100, 1));
            SSFNANDSimReadFailAt(&_ssfNANDUTSim, at, n);
            isOK = _SSFNANDUTProgram(0, 100, 100, 2);
            if (at == 0) SSF_ASSERT(isOK == false);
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
            pg = (uint16_t)(_ssfNANDUTNand.sector[2].ext - 1u);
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
        pg = _ssfNANDUTNand.sector[2].ext;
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
    SSF_ASSERT(landed > 0);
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
    page = _ssfNANDUTNand.sector[2].ext;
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
               (_ssfNANDUTNand.sector[2].ext == page));

    /* From now on the page reads uncorrectable, a header copy whole, below the newest page */
    SSFNANDSimReadFaultAt(&_ssfNANDUTSim, block, page, SSF_NAND_SIM_READ_FAULT_ERASED, 0);
    _SSFNANDUTDecay(block, page, false);
    SSF_ASSERT(_SSFNANDUTMount());
    SSF_ASSERT(_SSFNANDUTSectorIs(2, _ssfNANDUTModel));

    /* The first write moves the sector off the page; nothing asks for a new mount */
    SSF_ASSERT(_SSFNANDUTProgram(4, 300, 10, 9));
    SSF_ASSERT(SSFNANDIsRemountNeeded(&_ssfNANDUTNand) == false);
    SSF_ASSERT(_SSFNANDUTProgram(2, 100, 50, 10));
    SSF_ASSERT(_SSFNANDUTErase(3));
    _SSFNANDUTCheck();
    SSF_ASSERT(_SSFNANDUTErase(2));
    _SSFNANDUTCheck();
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
    page = _ssfNANDUTNand.sector[2].ext;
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
              SSF_NAND_UT_SECTOR_LOST) != 0)) continue;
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
/* so the same few blocks are not erased at every boot. The most worn block has 1.01 times the   */
/* mean with SSF_NAND_PRE_ERASED 0 and up to 1.08 with more. With isInTurn the sectors are       */
/* written in turn and a boot comes every 2 programs (H3-02 of wip/fs_audit_7.txt): 1.02, and    */
/* 3.9 when the lowest block number won among equals. Each block in use keeps its count over a   */
/* mount, and the least worn block is taken wherever it stands.                                  */
/* --------------------------------------------------------------------------------------------- */
static void _SSFNANDUTRebootWear(bool isInTurn)
{
    uint32_t step;
    uint32_t r = 4321u;
    uint32_t maxCount = 0;
    uint64_t total = 0;
    uint16_t s;
    uint16_t b;
    uint16_t best;

    _SSFNANDUTFresh();
    for (step = 0; step < 12000u; step++)
    {
        r = (r * 1103515245u) + 12345u;
        s = (uint16_t)((isInTurn ? step : (r >> 16)) % SSF_NAND_UT_SECTORS);
        _SSFNANDUTAppend(s, 20u + ((r >> 4) % 40u), (uint8_t)step);
        (void)SSFNANDTask(&_ssfNANDUTNand);
        if ((step % (isInTurn ? 2u : 20u)) == 1u) SSF_ASSERT(_SSFNANDUTMount());
    }
    _SSFNANDUTCheck();
    for (b = 0; b < SSF_NAND_UT_BLOCKS; b++)
    {
        total += _ssfNANDUTEraseCounts[b];
        if (_ssfNANDUTEraseCounts[b] > maxCount) maxCount = _ssfNANDUTEraseCounts[b];
    }
    /* The most worn block is within a quarter of the mean */
    SSF_ASSERT(((uint64_t)maxCount * SSF_NAND_UT_BLOCKS * 4u) <= (total * 5u));

    /* The count of a block in use is on its pages */
    SSF_ASSERT(_SSFNANDUTMount());
    for (s = 0; s < SSF_NAND_UT_SECTORS; s++)
    {
        b = _ssfNANDUTNand.sector[s].block;
        SSF_ASSERT((_ssfNANDUTNand.eraseCount[b] * 2u) >= _ssfNANDUTEraseCounts[b]);
    }

    /* Of all free blocks, the last in the order they are looked at is the least worn */
    _SSFNANDUTFresh();
    SSF_ASSERT(_SSFNANDUTProgram(0, 0, 10, 1));
    best = SSF_NAND_UT_NONE;
    for (step = 1; step < SSF_NAND_UT_BLOCKS; step++)
    {
        b = (uint16_t)((_ssfNANDUTNand.mapBlock + step) % SSF_NAND_UT_BLOCKS);
        if (_ssfNANDUTNand.blockState[b] != SSF_NAND_UT_STATE_FREE) continue;
        _ssfNANDUTNand.eraseCount[b] = 100u;
        best = b;
    }
    SSF_ASSERT(best != SSF_NAND_UT_NONE);
    _ssfNANDUTNand.eraseCount[best] = 50u;
    maxCount = _ssfNANDUTEraseCounts[best];
    SSF_ASSERT(_SSFNANDUTProgram(1, 0, 10, 2));
    SSF_ASSERT(_ssfNANDUTEraseCounts[best] == (maxCount + 1u));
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
    SSF_ASSERT((_ssfNANDUTNand.sector[0].flags & SSF_NAND_UT_SECTOR_NOIMAGE) == 0);
    return _ssfNANDUTNand.sector[0].block;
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
    uint16_t block;

    /* The patrol reads a page the cache holds from the device: it finds the bits that came */
    _SSFNANDUTFresh();
    SSF_ASSERT(_SSFNANDUTProgram(0, 0, 10, 1));
    block = _ssfNANDUTNand.sector[0].block;
    while (SSFNANDTask(&_ssfNANDUTNand)) { _SSFNANDUTCacheCheck(); }
    _ssfNANDUTNand.patrolSector = 0;
    _ssfNANDUTNand.patrolPage = 0;
    SSF_ASSERT(_SSFNANDUTSectorIs(0, _ssfNANDUTModel));
    SSF_ASSERT(SSFNANDSimFlipBit(&_ssfNANDUTSim, block, 0, 30, 1));
    SSF_ASSERT(SSFNANDSimFlipBit(&_ssfNANDUTSim, block, 0, 31, 2));
    SSF_ASSERT(SSFNANDTask(&_ssfNANDUTNand));
    SSF_ASSERT(_SSFNANDUTTaskMoves(0, 10u));
    _SSFNANDUTCheck();

    /* A device that does not report its corrected bits: one corrected bit marks the sector */
    _ssfNANDUTIsBitCount = false;
    _SSFNANDUTFresh();
    SSF_ASSERT(_SSFNANDUTProgram(0, 0, 100, 1));
    SSF_ASSERT(_SSFNANDUTProgram(1, 0, 10, 2));               /* Page cache: off sector 0 */
    block = _ssfNANDUTNand.sector[0].block;
    SSF_ASSERT(SSFNANDSimFlipBit(&_ssfNANDUTSim, block, 0, 30, 1));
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
    SSF_ASSERT(SSFNANDSimFlipBit(&_ssfNANDUTSim, block, 0, 30, 1));
    SSF_ASSERT(SSFNANDSimFlipBit(&_ssfNANDUTSim, block, 0, 31, 2));
    SSF_ASSERT(_SSFNANDUTSectorIs(0, _ssfNANDUTModel));
    SSF_ASSERT((_ssfNANDUTNand.sector[0].flags & SSF_NAND_UT_SECTOR_SCRUB) != 0);
    _SSFNANDUTHoldBlocks(0, saved);
    SSF_ASSERT(SSFNANDTask(&_ssfNANDUTNand));
    SSF_ASSERT((_ssfNANDUTNand.sector[0].flags & SSF_NAND_UT_SECTOR_SCRUB) == 0);
    SSF_ASSERT(_ssfNANDUTNand.sector[0].block == block);
    _SSFNANDUTGiveBlocks(0, saved);
    _SSFNANDUTCheck();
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
    _SSFNANDUTAcross();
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
    { SSF_ASSERT(SSFNANDSimFlipBit(&_ssfNANDUTSim, block, 1, i, 0)); }
    SSF_ASSERT(_SSFNANDUTMount());
    SSF_ASSERT(_SSFNANDUTReads(0, 0, 10));
    SSF_ASSERT(_SSFNANDUTReads(0, 10, 10) == false);
    SSF_ASSERT(_SSFNANDUTSectorIs(1, _ssfNANDUTModel));
    _ssfNANDUTCodewords = SSF_NAND_UT_CW;
}

/* --------------------------------------------------------------------------------------------- */
/* Geometries (C3-12): each at an end of a bound the configuration check has, as far as the      */
/* options reach. A block count holds the sectors, the reserve or 6 blocks, and a bad block. A   */
/* reserve above 64 is held by the row with the most blocks alone, for the memory of the others. */
/* --------------------------------------------------------------------------------------------- */
#define SSF_NAND_UT_GEO_SPARE  (((SSF_NAND_SPARE_BLOCKS <= 6u) ? 6u : \
                                 SSF_MIN(SSF_NAND_SPARE_BLOCKS, 64u)) + 1u)
/* The most blocks whose map, with two sectors, fills the payload of a page of 512 bytes */
#define SSF_NAND_UT_GEO_BLOCKS SSF_MIN(SSF_NAND_MAX_BLOCKS, 3536u)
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
    { SSF_NAND_UT_GEO_BLOCKS, 4u, 512u, 16u, 1u, 15u, 1u, { { 2u, 448u }, { 0, 0 } } },
    /* The most pages a block, all but one in an image; sectors of one byte */
    { 4u + SSF_NAND_UT_GEO_SPARE, SSF_NAND_UT_GEO_PPB, 512u, 16u, 2u, 8u, 2u,
      { { 1u, (SSF_NAND_UT_GEO_PPB - 1u) * 444u }, { 3u, 1u } } },
    /* The largest page and spare, the most codewords, the last bad mark byte */
    { 3u + SSF_NAND_UT_GEO_SPARE, 5u, SSF_NAND_UT_GEO_PAGE, SSF_NAND_UT_GEO_SPARE_SIZE,
      SSF_NAND_UT_GEO_CW, (uint8_t)(SSF_MIN(SSF_NAND_UT_GEO_SPARE_SIZE, 256u) - 1u), 2u,
      { { 2u, ((SSF_NAND_UT_GEO_PAGE - 66u) * 2u) + 1u }, { 1u, 100u } } },
    /* The most sectors, the smallest spare */
    { SSF_NAND_UT_GEO_SECTORS + SSF_NAND_UT_GEO_SPARE, 4u, 512u, 1u, 1u, 0, 1u,
      { { SSF_NAND_UT_GEO_SECTORS, 325u }, { 0, 0 } } },
    /* A page and codewords of odd size */
    { 3u + SSF_NAND_UT_GEO_SPARE, 6u, 771u, 9u, 3u, 4u, 2u, { { 2u, 1000u }, { 1u, 706u } } },
    /* The fewest blocks that take writes: only with a reserve of at most 4 */
    { 5u, 8u, 512u, 16u, 2u, 0, 1u, { { 1u, 1024u }, { 0, 0 } } }
};

static union
{
    uint8_t blocks[SSF_NAND_UT_GEO_MEM(SSF_NAND_UT_GEO_BLOCKS, 4u, 512u, 16u)];
    uint8_t pages[SSF_NAND_UT_GEO_MEM(4u + SSF_NAND_UT_GEO_SPARE, SSF_NAND_UT_GEO_PPB, 512u, 16u)];
    uint8_t page[SSF_NAND_UT_GEO_MEM(3u + SSF_NAND_UT_GEO_SPARE, 5u, SSF_NAND_UT_GEO_PAGE,
                                     SSF_NAND_UT_GEO_SPARE_SIZE)];
    uint8_t sectors[SSF_NAND_UT_GEO_MEM(SSF_NAND_UT_GEO_SECTORS + SSF_NAND_UT_GEO_SPARE, 4u, 512u,
                                        1u)];
    uint8_t odd[SSF_NAND_UT_GEO_MEM(3u + SSF_NAND_UT_GEO_SPARE, 6u, 771u, 9u)];
    uint8_t few[SSF_NAND_UT_GEO_MEM(5u, 8u, 512u, 16u)];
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
    uint32_t payload = (uint32_t)row->pageSize - (2u * SSF_NAND_UT_HDR_SIZE);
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
    payload -= 2u * (uint32_t)total;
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

    /* The simulator traps an erase or a program of the factory bad block. Without it the sectors */
    /* need 4 blocks more, or writes are refused                                                  */
    if (row->blockCount > (total + SSF_MAX(SSF_NAND_SPARE_BLOCKS, 4u) + 1u))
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

        /* With no cut a mount holds the map and what the commit before the last names besides */
        for (block = 0, i = 0; block < row->blockCount; block++)
        {
            if ((_ssfNANDUTNand.blockState[block] == SSF_NAND_UT_STATE_HELD) &&
                (block != _ssfNANDUTNand.mapBlock)) i++;
        }
        SSF_ASSERT(i <= 1u);
        _SSFNANDUTGeoCheck(row);
    }

    /* A sector whose last image page does not read is rewritten: the page is written blank and */
    /* marked, and the mark outlives a mount                                                    */
    while (_ssfNANDUTGeoSectors[0].used < row->parts[0].sectorSize)
    { _SSFNANDUTGeoAppend(row, 0, 0, 0, payload); }
    _SSFNANDUTGeoScrub();
    image = _ssfNANDUTNand.part[0].imagePages;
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
    if (row->blockCount > (total + 6u))
    {
        SSFNANDSimSetWorn(&_ssfNANDUTSim, last);
        while (_ssfNANDUTNand.blockState[last] != SSF_NAND_UT_STATE_FAILED)
        {
            for (block = 0; block < last; block++) _ssfNANDUTNand.eraseCount[block] += 2000u;
            for (s = 0; (s < total) && (_ssfNANDUTNand.sector[s].block != last); s++) { }
            if (s == total) s = 0;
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
    else if (how == 4u)
    {
        _SSFNANDUTFlipMark(block, 0);
        SSFNANDSimReadFaultAt(&_ssfNANDUTSim, block, 0, SSF_NAND_SIM_READ_FAULT_ECC, UINT32_MAX);
    }
    else
    {
        /* Data for a commit that a cut took: the mount looks at the block and holds it */
        SSF_ASSERT(_SSFNANDUTMount());
        SSF_ASSERT(_SSFNANDUTErase(3));
        SSFNANDSimCutAt(&_ssfNANDUTSim, 2u, SSF_NAND_SIM_CUT_CLEAN);
        SSF_ASSERT(_SSFNANDUTProgram(1, 0, 10, 4) == false);
        SSFNANDSimPowerOn(&_ssfNANDUTSim);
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
    for (how = 0; how < 6u; how++)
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
    _SSFNANDUTCraftHdr(1, SSF_NAND_UT_HDR_KIND, 1u, (uint8_t)'X');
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
/* Puts len bytes of in at position pos of the payload in craft buffer page 0, around copy B.    */
/* --------------------------------------------------------------------------------------------- */
static void _SSFNANDUTHostilePut(uint32_t pos, const uint8_t *in, uint32_t len)
{
    uint32_t copyB = _SSFNANDUTCopyB();
    uint32_t at;

    for (; len > 0; len--, pos++, in++)
    {
        at = SSF_NAND_UT_HDR_SIZE + pos;
        if (at >= copyB) at += SSF_NAND_UT_HDR_SIZE;
        _ssfNANDUTCraft[0][at] = *in;
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Returns value, or a hostile one one time in SSF_NAND_UT_ODDS.                                 */
/* --------------------------------------------------------------------------------------------- */
static uint32_t _SSFNANDUTWild(uint32_t value)
{
    static const uint32_t wild[12] =
    { 0, 1u, 0xffu, SSF_NAND_UT_PAYLOAD + 1u, 0xffffu, 0x7fffffffu, 0xfffffffeu, 0xffffffffu,
      SSF_NAND_UT_SECTORS, SSF_NAND_UT_BLOCKS, SSF_NAND_UT_PPB, SSF_NAND_UT_PPB + 1u };

    if ((_SSFNANDUTRand() % SSF_NAND_UT_ODDS) != 0) return value;
    if ((_SSFNANDUTRand() % 3u) == 0) return _SSFNANDUTRand();
    return wild[_SSFNANDUTRand() % 12u];
}

/* --------------------------------------------------------------------------------------------- */
/* Programs craft buffer page 0, its payload in place, to page of block with a header of kind    */
/* and good CRCs, any field hostile now and then.                                                */
/* --------------------------------------------------------------------------------------------- */
static void _SSFNANDUTHostilePage(uint16_t block, uint16_t page, uint8_t kind, uint8_t flags,
                                  uint16_t sector, uint32_t epoch, uint32_t offset, uint32_t len)
{
    uint8_t *data = _ssfNANDUTCraft[0];
    uint32_t crc;
    uint16_t copyB = _SSFNANDUTCopyB();

    crc = SSFCRC32(&data[SSF_NAND_UT_HDR_SIZE], copyB - SSF_NAND_UT_HDR_SIZE, SSF_CRC32_INITIAL);
    if (_ssfNANDUTCodewords > 1u)
    {
        crc = SSFCRC32(&data[copyB + SSF_NAND_UT_HDR_SIZE],
                       (SSF_NAND_UT_PAGE - copyB) - SSF_NAND_UT_HDR_SIZE, crc);
    }
    _SSFNANDUTCraftHdr(0, SSF_NAND_UT_HDR_KIND, 1u, _SSFNANDUTWild(kind));
    _SSFNANDUTCraftHdr(0, SSF_NAND_UT_HDR_FLAGS, 1u, _SSFNANDUTWild(flags));
    _SSFNANDUTCraftHdr(0, SSF_NAND_UT_HDR_SECTOR, 2u, _SSFNANDUTWild(sector));
    _SSFNANDUTCraftHdr(0, SSF_NAND_UT_HDR_EPOCH, 4u, _SSFNANDUTWild(epoch));
    _SSFNANDUTCraftHdr(0, SSF_NAND_UT_HDR_COMMIT, 2u, _SSFNANDUTRand() % 3u);
    _SSFNANDUTCraftHdr(0, SSF_NAND_UT_HDR_LEN, 2u, _SSFNANDUTWild(len));
    _SSFNANDUTCraftHdr(0, SSF_NAND_UT_HDR_OFFSET, 4u, _SSFNANDUTWild(offset));
    _SSFNANDUTCraftHdr(0, SSF_NAND_UT_HDR_SEQ, 4u,
                       _SSFNANDUTWild(1u + (_SSFNANDUTRand() % 1000u)));
    _SSFNANDUTCraftHdr(0, SSF_NAND_UT_HDR_ERASES, 4u, _SSFNANDUTWild(3u));
    _SSFNANDUTCraftHdr(0, SSF_NAND_UT_HDR_CRC, 4u, crc);
    if ((_SSFNANDUTRand() % (4u * SSF_NAND_UT_ODDS)) == 0)
    { data[_SSFNANDUTRand() % SSF_NAND_UT_PAGE] ^= 0x01u; }
    SSF_ASSERT(SSFNANDSimPageProgram(&_ssfNANDUTSim, block, page, data, NULL));
}

/* --------------------------------------------------------------------------------------------- */
/* Crafts block as one of sector: an image or none, then log pages. Returns its pages used.      */
/* --------------------------------------------------------------------------------------------- */
static uint16_t _SSFNANDUTHostileData(uint16_t block, uint16_t sector, bool isImage)
{
    bool isP0 = sector < SSF_NAND_UT_P0_SECTORS;
    uint32_t size = isP0 ? SSF_NAND_UT_P0_SIZE : SSF_NAND_UT_P1_SIZE;
    uint32_t offset;
    uint32_t len;
    uint32_t i;
    uint16_t image = isImage ? (uint16_t)(isP0 ? SSF_NAND_UT_P0_IMAGE : SSF_NAND_UT_P1_IMAGE) : 0;
    uint16_t pages = (uint16_t)(image + (_SSFNANDUTRand() % (SSF_NAND_UT_PPB - image)));
    uint16_t page;
    uint8_t entry[2];

    for (page = 0; page < pages; page++)
    {
        if ((_SSFNANDUTRand() % SSF_NAND_UT_ODDS) == 0) continue;

        /* No byte is 0xFF: one that reads 0xFF is in no record */
        for (i = 0; i < SSF_NAND_UT_PAGE; i++)
        { _ssfNANDUTCraft[0][i] = (uint8_t)(_SSFNANDUTRand() % 255u); }
        for (i = 0; (page >= image) && (i < SSF_NAND_UT_SECTORS); i++)
        {
            len = _SSFNANDUTWild((i == sector) ? (page + 1u) :
                                                 (_SSFNANDUTRand() % (SSF_NAND_UT_PPB + 1u)));
            entry[0] = (uint8_t)len;
            entry[1] = (uint8_t)(len >> 8);
            _SSFNANDUTHostilePut(2u * i, entry, sizeof(entry));
        }
        offset = (page < image) ? ((uint32_t)page * SSF_NAND_UT_PAYLOAD) :
                                  (_SSFNANDUTRand() % size);
        len = SSF_MIN(size - offset, SSF_NAND_UT_PAYLOAD);
        if (page >= image) len = 1u + (_SSFNANDUTRand() % len);
        _SSFNANDUTHostilePage(block, page, (uint8_t)((page < image) ? 'I' : 'L'),
                              (uint8_t)((page < image) ? 0 : 2u), sector,
                              1u + (_SSFNANDUTRand() % 4u), offset, len);
    }
    return pages;
}

/* --------------------------------------------------------------------------------------------- */
/* Crafts block as a map of epoch, with commits more commits. Each names for each sector the     */
/* block and the pages in blocks and pages, any of them hostile now and then.                    */
/* --------------------------------------------------------------------------------------------- */
static void _SSFNANDUTHostileMap(uint16_t block, uint32_t epoch, uint16_t commits,
                                 const uint16_t *blocks, const uint16_t *pages,
                                 const bool *isImages)
{
    uint8_t map[((SSF_NAND_UT_BLOCKS + 7u) / 8u) + (5u * SSF_NAND_UT_SECTORS)];
    uint8_t *entry;
    uint32_t value;
    uint16_t page;
    uint16_t s;

    for (page = 0; page < (4u + (2u * (uint32_t)commits)); page++)
    {
        memset(map, 0, sizeof(map));
        for (s = 0; s < ((SSF_NAND_UT_BLOCKS + 7u) / 8u); s++) map[s] = (uint8_t)_SSFNANDUTWild(0);
        for (s = 0; s < SSF_NAND_UT_SECTORS; s++)
        {
            entry = &map[((SSF_NAND_UT_BLOCKS + 7u) / 8u) + (5u * (uint32_t)s)];
            value = _SSFNANDUTWild(blocks[s]);
            entry[0] = (uint8_t)value;
            entry[1] = (uint8_t)(value >> 8);
            value = _SSFNANDUTWild(pages[s]);
            entry[2] = (uint8_t)value;
            entry[3] = (uint8_t)(value >> 8);
            entry[4] = (uint8_t)_SSFNANDUTWild((_SSFNANDUTRand() % 2u) | (isImages[s] ? 0 : 2u));
        }
        memset(_ssfNANDUTCraft[0], 0xff, SSF_NAND_UT_PAGE);
        _SSFNANDUTHostilePut(0, map, sizeof(map));
        _SSFNANDUTHostilePage(block, page, (uint8_t)'M', 0,
                              (uint16_t)((page < 4u) ? 0 : (((page - 4u) / 2u) + 1u)), epoch,
                              _SSFNANDUTRand() % (epoch + 1u), sizeof(map));
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Crafts a device: blocks of data, and maps that name them.                                     */
/* --------------------------------------------------------------------------------------------- */
static void _SSFNANDUTHostileDevice(void)
{
    uint16_t blocks[SSF_NAND_UT_SECTORS];
    uint16_t pages[SSF_NAND_UT_SECTORS];
    bool isImages[SSF_NAND_UT_SECTORS];
    uint16_t block;
    uint16_t used;
    uint16_t commits;
    uint16_t s;
    bool isImage;

    _SSFNANDUTSimInit();
    for (s = 0; s < SSF_NAND_UT_SECTORS; s++)
    {
        blocks[s] = SSF_NAND_UT_NONE;
        pages[s] = 0;
        isImages[s] = false;
    }
    for (block = 0; block < SSF_NAND_UT_BLOCKS; block++)
    {
        s = (uint16_t)(_SSFNANDUTRand() % SSF_NAND_UT_SECTORS);
        switch (_SSFNANDUTRand() % 4u)
        {
        case 0: break;
        case 1u:
            commits = (uint16_t)(_SSFNANDUTRand() % (((SSF_NAND_UT_PPB - 4u) / 2u) + 1u));
            _SSFNANDUTHostileMap(block, 1u + (_SSFNANDUTRand() % 8u), commits, blocks, pages,
                                 isImages);
            break;
        default:
            isImage = (_SSFNANDUTRand() % 2u) != 0;
            used = _SSFNANDUTHostileData(block, s, isImage);
            blocks[s] = block;
            pages[s] = used;
            isImages[s] = isImage;
            break;
        }
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests crafted devices (NA16, C7-02): blocks and maps as the layer leaves them, with good */
/* CRCs, and any field of a header, map or log page hostile. Every one mounts, nothing traps, no */
/* table is written past the device's sectors, and a program that returned true reads back.      */
/* Built with AddressSanitizer and UBSan, as the storage tests are in tools/fsfuzz, any bad      */
/* access fails it too.                                                                          */
/* --------------------------------------------------------------------------------------------- */
static void _SSFNANDUTHostile(void)
{
    SSFNANDPart_t *part;
    uint32_t off;
    uint32_t size;
    uint32_t base;
    uint32_t at;
    uint32_t len;
    uint32_t i;
    uint32_t k;
    uint32_t programs = 0;
    uint32_t reads = 0;
    uint16_t sector;
    uint16_t n;

    _ssfNANDUTRng = 0x5eed1234u;
    for (n = 0; n < SSF_NAND_UT_HOSTILE; n++)
    {
        if (_ssfNANDUTNand.magic != 0) SSFNANDUnmount(&_ssfNANDUTNand);
        _SSFNANDUTHostileDevice();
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
                if ((_ssfNANDUTNand.sector[sector].block != SSF_NAND_UT_NONE) &&
                    SSFNANDRead(part, off + at, _ssfNANDUTBuf, 1u) && (i < 30u) &&
                    (_ssfNANDUTNand.isSettled == false)) reads++;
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

    /* The devices did what they are for: crafted data was read, before the layer wrote any */
    SSF_ASSERT(reads > (SSF_NAND_UT_HOSTILE / 10u));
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
/* Unit tests a cut record that reads at the mount and no more after (F2-11): once the page      */
/* cache has let it go, the first write finds it gone and asks for a new mount, which shows the  */
/* sector without it and takes writes again.                                                     */
/* --------------------------------------------------------------------------------------------- */
static void _SSFNANDUTGoneAfterMount(void)
{
    uint16_t block;

    _SSFNANDUTFresh();
    SSF_ASSERT(_SSFNANDUTProgram(0, 0, 10, 1));
    SSF_ASSERT(_SSFNANDUTProgram(1, 0, 10, 1));
    SSFNANDSimCutAt(&_ssfNANDUTSim, 0, SSF_NAND_SIM_CUT_MARGINAL);
    SSF_ASSERT(_SSFNANDUTProgram(0, 10, 10, 2) == false);
    SSFNANDSimPowerOn(&_ssfNANDUTSim);
    SSF_ASSERT(_SSFNANDUTMount());
    memcpy(&_ssfNANDUTModel[10], _ssfNANDUTData, 10);
    SSF_ASSERT(_SSFNANDUTReads(0, 10, 10));
    SSF_ASSERT(_SSFNANDUTReads(1, 0, 10));                    /* Page cache: off sector 0 */
    block = _ssfNANDUTNand.sector[0].block;
    SSFNANDSimReadFaultAt(&_ssfNANDUTSim, block, 1, SSF_NAND_SIM_READ_FAULT_ERASED, UINT32_MAX);
    SSF_ASSERT(SSFNANDIsRemountNeeded(&_ssfNANDUTNand) == false);
    SSF_ASSERT(_SSFNANDUTProgram(1, 100, 10, 3) == false);
    SSF_ASSERT(SSFNANDIsRemountNeeded(&_ssfNANDUTNand));

    /* Nothing is written until a mount, though the page reads again */
    SSFNANDSimReadFaultAt(&_ssfNANDUTSim, block, 1, SSF_NAND_SIM_READ_FAULT_ERASED, 0);
    SSF_ASSERT(_SSFNANDUTErase(1) == false);
    SSF_ASSERT(_SSFNANDUTProgram(1, 100, 10, 3) == false);
    SSFNANDSimAge(&_ssfNANDUTSim);
    memset(&_ssfNANDUTModel[10], 0xff, 10);
    SSF_ASSERT(_SSFNANDUTMount());
    SSF_ASSERT(SSFNANDIsRemountNeeded(&_ssfNANDUTNand) == false);
    SSF_ASSERT(_SSFNANDUTProgram(1, 100, 10, 3));
    _SSFNANDUTCheck();
}

/* --------------------------------------------------------------------------------------------- */
/* Clears bits bits of block's bad mark.                                                         */
/* --------------------------------------------------------------------------------------------- */
static void _SSFNANDUTClearMark(uint16_t block, uint8_t bits)
{
    while (bits > 0) { bits--; _SSFNANDUTFlipMark(block, bits); }
}

/* --------------------------------------------------------------------------------------------- */
/* Writes sector 1 over and over, more often than the device has blocks, and asserts block is    */
/* never taken, being failed or marked bad.                                                      */
/* --------------------------------------------------------------------------------------------- */
static void _SSFNANDUTNotTaken(uint16_t block)
{
    uint8_t i;

    for (i = 0; i < (SSF_NAND_UT_BLOCKS + 8u); i++)
    {
        SSF_ASSERT(_SSFNANDUTErase(1));
        SSF_ASSERT(_SSFNANDUTProgram(1, 0, 10, i));
        SSF_ASSERT((_ssfNANDUTNand.blockState[block] == SSF_NAND_UT_STATE_FAILED) ||
                   (_ssfNANDUTNand.blockState[block] == SSF_NAND_UT_STATE_BAD));
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests bits that clear in a block's bad mark. Up to 3 are flips, on every block: one with */
/* nothing on it or a page 0 without a header is used, and Format takes it. With more, a block   */
/* the layer wrote still reads, its data moves off at the first write and it is not used again;  */
/* any other is bad.                                                                             */
/* --------------------------------------------------------------------------------------------- */
static void _SSFNANDUTMarks(void)
{
    uint16_t block;
    uint8_t isPage;
    uint8_t bits;
    uint8_t i;

    _SSFNANDUTFresh();
    SSF_ASSERT(_SSFNANDUTProgram(0, 0, 100, 1));
    block = _ssfNANDUTNand.sector[0].block;
    _SSFNANDUTClearMark(block, 3);
    SSF_ASSERT(_SSFNANDUTMount());
    SSF_ASSERT((_ssfNANDUTNand.sector[0].block == block) &&
               (_ssfNANDUTNand.blockState[block] == SSF_NAND_UT_STATE_ACTIVE) &&
               ((_ssfNANDUTNand.sector[0].flags & SSF_NAND_UT_SECTOR_FAILED) == 0));
    SSF_ASSERT(_SSFNANDUTSectorIs(0, _ssfNANDUTModel));

    _SSFNANDUTFlipMark(block, 3);
    SSF_ASSERT(_SSFNANDUTMount());
    SSF_ASSERT(_SSFNANDUTSectorIs(0, _ssfNANDUTModel));
    SSF_ASSERT(_SSFNANDUTProgram(0, 200, 10, 2));
    SSF_ASSERT(_ssfNANDUTNand.sector[0].block != block);
    _SSFNANDUTNotTaken(block);
    SSF_ASSERT(_SSFNANDUTMount());
    _SSFNANDUTNotTaken(block);
    _SSFNANDUTCheck();

    /* The map block */
    _SSFNANDUTFresh();
    SSF_ASSERT(_SSFNANDUTProgram(0, 0, 100, 1));
    block = _ssfNANDUTNand.mapBlock;
    _SSFNANDUTClearMark(block, 3);
    SSF_ASSERT(_SSFNANDUTMount());
    SSF_ASSERT(_ssfNANDUTNand.mapBlock == block);
    _SSFNANDUTCheck();

    /* A blank block, and one with a page 0 that shows no header */
    for (isPage = 0; isPage < 2u; isPage++)
    {
        for (bits = 1; bits <= 4u; bits++)
        {
            _SSFNANDUTFresh();
            for (block = 0; _ssfNANDUTNand.blockState[block] != SSF_NAND_UT_STATE_FREE; block++) { }
            if (isPage != 0)
            {
                _SSFNANDUTCraftGet(block);
                memset(_ssfNANDUTCraft[0], 0x5a, SSF_NAND_UT_PAGE);
                _ssfNANDUTCraftUsed[0] = true;
                _SSFNANDUTCraftPut(block);
            }
            _SSFNANDUTClearMark(block, bits);
            SSF_ASSERT(_SSFNANDUTMount());
            SSF_ASSERT((_ssfNANDUTNand.blockState[block] == SSF_NAND_UT_STATE_BAD) == (bits > 3u));
            if (bits > 3u)
            {
                _SSFNANDUTNotTaken(block);
                _SSFNANDUTCheck();
                continue;
            }
            for (i = 0; (i < (2u * SSF_NAND_UT_BLOCKS)) &&
                        (_ssfNANDUTNand.blockState[block] == SSF_NAND_UT_STATE_FREE); i++)
            {
                SSF_ASSERT(_SSFNANDUTErase(1));
                SSF_ASSERT(_SSFNANDUTProgram(1, 0, 10, i));
            }
            SSF_ASSERT((_ssfNANDUTNand.blockState[block] != SSF_NAND_UT_STATE_FREE) &&
                       (_ssfNANDUTNand.blockState[block] != SSF_NAND_UT_STATE_FAILED) &&
                       (_ssfNANDUTNand.blockState[block] != SSF_NAND_UT_STATE_BAD));
            _SSFNANDUTCheck();
        }
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests a block retired as a page of it failed, a log page or a map's: the write is done   */
/* elsewhere, and the block is not used again, now or after mounts.                              */
/* --------------------------------------------------------------------------------------------- */
static void _SSFNANDUTRetired(void)
{
    uint16_t block;
    uint8_t i;

    for (i = 0; i < 2u; i++)
    {
        _SSFNANDUTFresh();
        SSF_ASSERT(_SSFNANDUTProgram(0, 0, 100, 1));
        block = (i == 0) ? _ssfNANDUTNand.sector[0].block : _ssfNANDUTNand.mapBlock;
        SSFNANDSimFailAt(&_ssfNANDUTSim, 0, SSF_NAND_SIM_FAIL_STATUS);
        if (i == 0) SSF_ASSERT(_SSFNANDUTProgram(0, 200, 10, 2));
        else SSF_ASSERT(_SSFNANDUTErase(0));
        SSF_ASSERT((_ssfNANDUTNand.sector[0].block != block) &&
                   (_ssfNANDUTNand.mapBlock != block));
        SSF_ASSERT(_SSFNANDUTMount());
        _SSFNANDUTNotTaken(block);
        SSF_ASSERT(_SSFNANDUTMount());
        _SSFNANDUTNotTaken(block);
        _SSFNANDUTCheck();
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests writes that are refused with nothing programmed or erased: over bytes that do not  */
/* read, until the sector is erased; and at the end of the page sequence or the map epoch.       */
/* --------------------------------------------------------------------------------------------- */
static void _SSFNANDUTRefused(void)
{
    SSFNANDSimCounters_t c0;
    SSFNANDSimCounters_t c1;
    uint8_t i;

    _SSFNANDUTFresh();
    SSF_ASSERT(_SSFNANDUTProgram(0, 0, 100, 1));
    SSF_ASSERT(_SSFNANDUTMount());
    SSF_ASSERT(_SSFNANDUTProgram(0, 200, 100, 2));
    SSF_ASSERT(_SSFNANDUTProgram(1, 0, 10, 2));               /* Page cache: off sector 0 */
    _SSFNANDUTDecay(_ssfNANDUTNand.sector[0].block, 0, false);
    SSFNANDSimGetCounters(&_ssfNANDUTSim, &c0);
    SSF_ASSERT(_SSFNANDUTProgram(0, 350, 10, 3) == false);
    SSFNANDSimGetCounters(&_ssfNANDUTSim, &c1);
    SSF_ASSERT((c0.programs == c1.programs) && (c0.erases == c1.erases));
    SSF_ASSERT(_SSFNANDUTErase(0));
    SSF_ASSERT(_SSFNANDUTProgram(0, 350, 10, 3));
    _SSFNANDUTCheck();

    for (i = 0; i < 2u; i++)
    {
        _SSFNANDUTFresh();
        SSF_ASSERT(_SSFNANDUTProgram(0, 0, 100, 1));
        if (i == 0) _ssfNANDUTNand.sequence = SSF_NAND_UT_COUNT_MAX;
        else _ssfNANDUTNand.maxEpoch = SSF_NAND_UT_COUNT_MAX;
        SSFNANDSimGetCounters(&_ssfNANDUTSim, &c0);
        SSF_ASSERT(_SSFNANDUTProgram(0, 300, 4, 2) == false);
        SSF_ASSERT(_SSFNANDUTErase(0) == false);
        SSFNANDSimGetCounters(&_ssfNANDUTSim, &c1);
        SSF_ASSERT((c0.programs == c1.programs) && (c0.erases == c1.erases));
        SSF_ASSERT(_SSFNANDUTSectorIs(0, _ssfNANDUTModel));
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests what cuts leave behind (NA07): 12 sessions cut in their new map leave 12 maps. A   */
/* session writes; the next is cut at its map's last copy, which reads good at one more mount,   */
/* so that session takes the block of the map before; then the copy reads no more. The old maps  */
/* are not held again for that: writes find blocks.                                              */
/* --------------------------------------------------------------------------------------------- */
static void _SSFNANDUTLeftMaps(void)
{
    uint16_t held = 0;
    uint16_t old;
    uint16_t b;
    uint8_t i;

    _SSFNANDUTFresh();
    SSF_ASSERT(_SSFNANDUTProgram(0, 0, 10, 1));
    for (i = 0; i < 12u; i++)
    {
        SSF_ASSERT(_SSFNANDUTMount());
        SSFNANDSimCutAt(&_ssfNANDUTSim, 3u, SSF_NAND_SIM_CUT_MARGINAL);
        SSF_ASSERT(_SSFNANDUTErase(1) == false);
        SSFNANDSimPowerOn(&_ssfNANDUTSim);
    }
    SSF_ASSERT(_SSFNANDUTMount());
    SSF_ASSERT(_SSFNANDUTProgram(1, 0, 10, 2));
    old = _ssfNANDUTNand.mapBlock;

    SSF_ASSERT(_SSFNANDUTMount());
    SSFNANDSimCutAt(&_ssfNANDUTSim, 4u, SSF_NAND_SIM_CUT_MARGINAL);
    SSF_ASSERT(_SSFNANDUTErase(2) == false);
    SSFNANDSimPowerOn(&_ssfNANDUTSim);

    SSF_ASSERT(_SSFNANDUTMount());
    SSF_ASSERT(_ssfNANDUTNand.blockState[old] == SSF_NAND_UT_STATE_FREE);
    for (b = 0; b < SSF_NAND_UT_BLOCKS; b++) _ssfNANDUTNand.eraseCount[b] += (b != old) ? 100u : 0;
    SSFNANDSimCutAt(&_ssfNANDUTSim, 1u, SSF_NAND_SIM_CUT_MARGINAL);
    SSF_ASSERT(_SSFNANDUTErase(2) == false);
    SSFNANDSimPowerOn(&_ssfNANDUTSim);

    SSFNANDSimAge(&_ssfNANDUTSim);
    SSF_ASSERT(_SSFNANDUTMount());
    for (b = 0; b < SSF_NAND_UT_BLOCKS; b++)
    { if (_ssfNANDUTNand.blockState[b] == SSF_NAND_UT_STATE_HELD) held++; }
    SSF_ASSERT(held <= 4u);
    _SSFNANDUTCheck();
    SSF_ASSERT(_SSFNANDUTProgram(3, 0, 10, 3));
    _SSFNANDUTCheck();
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests which older maps a mount holds (NA07). A map whose last first copy decayed was     */
/* written whole: the map before it is not held. One whose last first copy reads erased, as a    */
/* cut page can, may be a cut one: the map before it is held, and if that one has lost copies    */
/* too, still none from before the epoch the newest names, which a mount once saw whole.         */
/* --------------------------------------------------------------------------------------------- */
static void _SSFNANDUTSureMaps(void)
{
    uint16_t m0;
    uint16_t m1;
    uint16_t m2;
    uint16_t pg;
    uint8_t i;

    for (i = 0; i < 3u; i++)
    {
        _SSFNANDUTFresh();
        SSF_ASSERT(_SSFNANDUTProgram(0, 0, 10, 1));
        m0 = _ssfNANDUTNand.mapBlock;
        SSF_ASSERT(_SSFNANDUTMount());
        SSF_ASSERT(_SSFNANDUTErase(1));
        m1 = _ssfNANDUTNand.mapBlock;
        SSF_ASSERT(_SSFNANDUTMount());
        _ssfNANDUTNand.eraseCount[m0] += 100u;
        SSF_ASSERT(_SSFNANDUTErase(1));
        m2 = _ssfNANDUTNand.mapBlock;
        SSF_ASSERT((m0 != m1) && (m0 != m2) && (m1 != m2));
        if (i == 0)
        {
            /* The newest map's last first copy decays, header and all */
            _SSFNANDUTDecay(m2, SSF_NAND_UT_MAP_START - 1u, true);
        }
        else if (i == 2u)
        {
            /* It decays and the copy before it reads erased: what an erase that did not take */
            /* and a cut copy can leave too, with the copies before that not all verified     */
            _SSFNANDUTDecay(m2, SSF_NAND_UT_MAP_START - 1u, true);
            SSFNANDSimReadFaultAt(&_ssfNANDUTSim, m2, SSF_NAND_UT_MAP_START - 2u,
                                  SSF_NAND_SIM_READ_FAULT_ERASED, UINT32_MAX);
        }
        else
        {
            /* It reads erased, and the map before has only its last first copy left */
            for (pg = 0; pg < (SSF_NAND_UT_MAP_START - 1u); pg++) _SSFNANDUTDecay(m1, pg, true);
            SSFNANDSimReadFaultAt(&_ssfNANDUTSim, m2, SSF_NAND_UT_MAP_START - 1u,
                                  SSF_NAND_SIM_READ_FAULT_ERASED, UINT32_MAX);
        }
        SSF_ASSERT(_SSFNANDUTMount());
        SSFNANDSimDisarm(&_ssfNANDUTSim);
        SSF_ASSERT(_ssfNANDUTNand.mapBlock == m2);
        SSF_ASSERT(_ssfNANDUTNand.blockState[m1] ==
                   ((i == 0) ? SSF_NAND_UT_STATE_FREE : SSF_NAND_UT_STATE_HELD));
        SSF_ASSERT(_ssfNANDUTNand.blockState[m0] == SSF_NAND_UT_STATE_FREE);
        _SSFNANDUTCheck();
        SSF_ASSERT(_SSFNANDUTProgram(3, 0, 10, 3));
        _SSFNANDUTCheck();
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests a map cut at its second copy whose first then decays (NA01): one mount sees none   */
/* of it, and a write is acknowledged; then the second copy reads good. Alone it is no map, or   */
/* what the write did would be undone.                                                           */
/* --------------------------------------------------------------------------------------------- */
static void _SSFNANDUTLoneCopy(void)
{
    uint16_t block;

    _SSFNANDUTFresh();
    SSF_ASSERT(_SSFNANDUTProgram(1, 0, 10, 1));
    SSF_ASSERT(_SSFNANDUTMount());
    SSFNANDSimCutAt(&_ssfNANDUTSim, 2u, SSF_NAND_SIM_CUT_MARGINAL);
    SSF_ASSERT(_SSFNANDUTErase(0) == false);
    SSFNANDSimPowerOn(&_ssfNANDUTSim);
    SSF_ASSERT(_SSFNANDUTMount());
    block = _ssfNANDUTNand.mapBlock;                          /* Its two copies read */
    _SSFNANDUTDecay(block, 0, true);

    SSFNANDSimReadFaultAt(&_ssfNANDUTSim, block, 1, SSF_NAND_SIM_READ_FAULT_ERASED, UINT32_MAX);
    SSF_ASSERT(_SSFNANDUTMount());
    SSF_ASSERT(_ssfNANDUTNand.mapBlock != block);
    _ssfNANDUTNand.eraseCount[block] += 100u;
    SSF_ASSERT(_SSFNANDUTErase(1));
    SSFNANDSimReadFaultAt(&_ssfNANDUTSim, block, 1, SSF_NAND_SIM_READ_FAULT_ERASED, 0);
    _SSFNANDUTCheck();
    SSF_ASSERT(_SSFNANDUTProgram(1, 0, 10, 3));
    _SSFNANDUTCheck();
}

/* --------------------------------------------------------------------------------------------- */
/* Mounts, with page page of block unseen if block is not SSF_NAND_UT_NONE. Asserts the mount    */
/* holds block keep, then makes that the block the layer would like best, and cuts the next      */
/* write, an erase of a sector with no data, after its first block erase.                        */
/* --------------------------------------------------------------------------------------------- */
static void _SSFNANDUTTempt(uint16_t block, uint16_t page, uint16_t keep, uint16_t blank)
{
    uint16_t b;

    if (block != SSF_NAND_UT_NONE)
    {
        SSFNANDSimReadFaultAt(&_ssfNANDUTSim, block, page, SSF_NAND_SIM_READ_FAULT_ERASED,
                              UINT32_MAX);
    }
    SSF_ASSERT(_SSFNANDUTMount());
    SSF_ASSERT(_ssfNANDUTNand.blockState[keep] == SSF_NAND_UT_STATE_HELD);
    for (b = 0; b < SSF_NAND_UT_BLOCKS; b++)
    { if (b != keep) _ssfNANDUTNand.eraseCount[b] += 100u; }
    SSFNANDSimCutAt(&_ssfNANDUTSim, 1u, SSF_NAND_SIM_CUT_CLEAN);
    SSF_ASSERT(_SSFNANDUTErase(blank) == false);
    SSFNANDSimPowerOn(&_ssfNANDUTSim);
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests that a write takes no block that a map may need which a later mount sees and this  */
/* one did not, or the other way round (NA01): a commit cut at its first copy.                   */
/* --------------------------------------------------------------------------------------------- */
static void _SSFNANDUTHeldBlocks(void)
{
    uint16_t map;
    uint16_t block;
    uint16_t page;
    uint16_t b;
    uint16_t s;
    uint8_t i;

    /* The commit, an erase, is seen, then not: the one before it names the sector's block. The   */
    /* second and the first after a new map, of the first and of the last sector                  */
    for (i = 0; i < 4u; i++)
    {
        s = ((i & 1u) != 0) ? (SSF_NAND_UT_SECTORS - 1u) : 0;
        _SSFNANDUTFresh();
        SSF_ASSERT(_SSFNANDUTProgram(s, 0, 10, 1));
        if (i >= 2u)
        {
            SSF_ASSERT(_SSFNANDUTMount());
            SSF_ASSERT(_SSFNANDUTErase(3));
        }
        map = _ssfNANDUTNand.mapBlock;
        page = (uint16_t)(4u + (2u * _ssfNANDUTNand.mapCommit));
        block = _ssfNANDUTNand.sector[s].block;
        SSFNANDSimCutAt(&_ssfNANDUTSim, 0, SSF_NAND_SIM_CUT_MARGINAL);
        SSF_ASSERT(_SSFNANDUTErase(s) == false);
        SSFNANDSimPowerOn(&_ssfNANDUTSim);
        _SSFNANDUTTempt(SSF_NAND_UT_NONE, 0, block, 1);
        SSFNANDSimReadFaultAt(&_ssfNANDUTSim, map, page, SSF_NAND_SIM_READ_FAULT_ERASED,
                              UINT32_MAX);
        SSF_ASSERT(_SSFNANDUTMount());
        SSF_ASSERT(_ssfNANDUTNand.mapBlock == map);
        _SSFNANDUTCheck();
    }

    /* A new map has one copy, then two: the first says which block a sector moved to */
    _SSFNANDUTFresh();
    SSF_ASSERT(_SSFNANDUTProgram(0, 0, 10, 1));
    SSF_ASSERT(_SSFNANDUTProgram(0, 10, 10, 1));              /* The newest page: it moves */
    SSF_ASSERT(_SSFNANDUTMount());
    SSFNANDSimCutAt(&_ssfNANDUTSim, SSF_NAND_UT_P0_IMAGE + 3u, SSF_NAND_SIM_CUT_MARGINAL);
    SSF_ASSERT(_SSFNANDUTProgram(1, 0, 10, 2) == false);
    SSFNANDSimPowerOn(&_ssfNANDUTSim);
    SSF_ASSERT(_SSFNANDUTMount());
    map = _ssfNANDUTNand.mapBlock;
    block = _ssfNANDUTNand.sector[0].block;
    _SSFNANDUTTempt(map, 1, block, 2);
    SSFNANDSimReadFaultAt(&_ssfNANDUTSim, map, 1, SSF_NAND_SIM_READ_FAULT_ERASED, 0);
    SSF_ASSERT(_SSFNANDUTMount());
    SSF_ASSERT((_ssfNANDUTNand.mapBlock == map) && (_ssfNANDUTNand.sector[0].block == block));
    _SSFNANDUTCheck();

    /* The commit, a sector's first block, is not seen, then is */
    _SSFNANDUTFresh();
    SSF_ASSERT(_SSFNANDUTProgram(0, 0, 10, 1));
    map = _ssfNANDUTNand.mapBlock;
    SSFNANDSimCutAt(&_ssfNANDUTSim, 2u, SSF_NAND_SIM_CUT_MARGINAL);
    SSF_ASSERT(_SSFNANDUTProgram(1, 0, 10, 2) == false);
    SSFNANDSimPowerOn(&_ssfNANDUTSim);
    for (block = 0; (block < SSF_NAND_UT_BLOCKS) &&
         (_ssfNANDUTNand.blockState[block] != SSF_NAND_UT_STATE_HELD); block++) { }
    SSF_ASSERT(block < SSF_NAND_UT_BLOCKS);
    _SSFNANDUTTempt(map, 6, block, 2);
    SSFNANDSimReadFaultAt(&_ssfNANDUTSim, map, 6, SSF_NAND_SIM_READ_FAULT_ERASED, 0);
    SSF_ASSERT(_SSFNANDUTMount());
    SSF_ASSERT(_ssfNANDUTNand.sector[1].block == block);
    memcpy(&_ssfNANDUTModel[SSF_NAND_UT_P0_SIZE], _ssfNANDUTData, 10);
    _SSFNANDUTCheck();

    /* A new map with two copies is whole, then is not: the map before it is the newest */
    _SSFNANDUTFresh();
    SSF_ASSERT(_SSFNANDUTProgram(0, 0, 10, 1));
    map = _ssfNANDUTNand.mapBlock;
    SSF_ASSERT(_SSFNANDUTMount());
    SSFNANDSimCutAt(&_ssfNANDUTSim, 2u, SSF_NAND_SIM_CUT_MARGINAL);
    SSF_ASSERT(_SSFNANDUTErase(1) == false);
    SSFNANDSimPowerOn(&_ssfNANDUTSim);
    SSF_ASSERT(_SSFNANDUTMount());
    block = _ssfNANDUTNand.mapBlock;
    SSF_ASSERT(block != map);
    _SSFNANDUTTempt(SSF_NAND_UT_NONE, 0, map, 2);
    SSFNANDSimReadFaultAt(&_ssfNANDUTSim, block, 1, SSF_NAND_SIM_READ_FAULT_ERASED, UINT32_MAX);
    SSF_ASSERT(_SSFNANDUTMount());
    SSF_ASSERT(_ssfNANDUTNand.mapBlock == map);
    _SSFNANDUTCheck();

    /* An outage hides from the session that its commit is on NAND: the block it names is held */
    _SSFNANDUTFresh();
    SSF_ASSERT(_SSFNANDUTProgram(0, 0, 10, 1));
    map = _ssfNANDUTNand.mapBlock;
    /* The erase's reads and the log page's, then the commit's */
    SSFNANDSimReadFailAt(&_ssfNANDUTSim, SSF_NAND_UT_PPB + 1u, UINT32_MAX);
    SSF_ASSERT(_SSFNANDUTProgram(1, 0, 10, 2) == false);
    SSFNANDSimReadFailAt(&_ssfNANDUTSim, 0, 0);
    for (block = 0; (block < SSF_NAND_UT_BLOCKS) &&
         (_ssfNANDUTNand.blockState[block] != SSF_NAND_UT_STATE_HELD); block++) { }
    SSF_ASSERT(block < SSF_NAND_UT_BLOCKS);
    for (b = 0; b < SSF_NAND_UT_BLOCKS; b++)
    { if (b != block) _ssfNANDUTNand.eraseCount[b] += 100u; }
    SSFNANDSimCutAt(&_ssfNANDUTSim, 1u, SSF_NAND_SIM_CUT_CLEAN);
    SSF_ASSERT(_SSFNANDUTErase(2) == false);
    SSFNANDSimPowerOn(&_ssfNANDUTSim);
    SSF_ASSERT(_SSFNANDUTMount());
    SSF_ASSERT((_ssfNANDUTNand.mapBlock == map) && (_ssfNANDUTNand.sector[1].block == block));
    memcpy(&_ssfNANDUTModel[SSF_NAND_UT_P0_SIZE], _ssfNANDUTData, 10);
    _SSFNANDUTCheck();
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests an erase that says it worked but left pages (NA01, NA12): the block is retired; a  */
/* log page that read erased then and reads now is not taken for one of the block's new use; and */
/* copies of an older map behind the first copy of a newer one do not hide it.                   */
/* --------------------------------------------------------------------------------------------- */
static void _SSFNANDUTPartErase(void)
{
    uint8_t first[SSF_NAND_UT_PAGE + SSF_NAND_UT_SPARE];
    uint16_t block;
    uint16_t old;
    uint16_t b;
    uint8_t isHidden;

    for (isHidden = 0; isHidden < 2u; isHidden++)
    {
        _SSFNANDUTFresh();
        SSF_ASSERT(_SSFNANDUTProgram(0, 0, 10, 1));
        SSF_ASSERT(_SSFNANDUTProgram(0, 10, 10, 2));
        block = _ssfNANDUTNand.sector[0].block;
        SSF_ASSERT(_ssfNANDUTNand.sector[0].ext == 2u);
        SSF_ASSERT(_SSFNANDUTErase(0));
        for (b = 0; b < SSF_NAND_UT_BLOCKS; b++)
        { if (b != block) _ssfNANDUTNand.eraseCount[b] += 100u; }
        SSFNANDSimFailAt(&_ssfNANDUTSim, 0, SSF_NAND_SIM_FAIL_PART);
        if (isHidden != 0)
        { SSFNANDSimReadFaultAt(&_ssfNANDUTSim, block, 1, SSF_NAND_SIM_READ_FAULT_ERASED, 1); }
        SSF_ASSERT(_SSFNANDUTProgram(0, 0, 10, 3));
        SSF_ASSERT((_ssfNANDUTNand.sector[0].block == block) == (isHidden != 0));
        SSF_ASSERT(_SSFNANDUTFailedBlocks() == ((isHidden != 0) ? 0 : 1u));
        _SSFNANDUTCheck();
    }

    /* Three sessions with a map each, the last cut after its first copy */
    _SSFNANDUTFresh();
    SSF_ASSERT(_SSFNANDUTProgram(0, 0, 10, 1));
    old = _ssfNANDUTNand.mapBlock;
    _SSFNANDUTCraftGet(old);
    SSF_ASSERT(_SSFNANDUTMount());
    SSF_ASSERT(_SSFNANDUTProgram(1, 0, 10, 2));
    SSF_ASSERT(_ssfNANDUTNand.mapBlock != old);
    SSF_ASSERT(_SSFNANDUTMount());
    SSFNANDSimCutAt(&_ssfNANDUTSim, 2u, SSF_NAND_SIM_CUT_CLEAN);
    SSF_ASSERT(_SSFNANDUTErase(3) == false);
    SSFNANDSimPowerOn(&_ssfNANDUTSim);
    SSF_ASSERT(_SSFNANDUTMount());
    for (block = 0; block < SSF_NAND_UT_BLOCKS; block++)
    {
        if (_ssfNANDUTNand.blockState[block] != SSF_NAND_UT_STATE_HELD) continue;
        if (_SSFNANDUTPageGet(block, 0, first) && (first[0] == (uint8_t)'M') &&
            (block != _ssfNANDUTNand.mapBlock)) break;
    }
    SSF_ASSERT(block < SSF_NAND_UT_BLOCKS);
    memcpy(_ssfNANDUTCraft[0], first, sizeof(first));
    for (b = 4u; b < SSF_NAND_UT_PPB; b++) _ssfNANDUTCraftUsed[b] = false;
    _SSFNANDUTCraftPut(block);
    SSF_ASSERT(_SSFNANDUTMount());
    SSF_ASSERT(_ssfNANDUTNand.blockState[block] == SSF_NAND_UT_STATE_HELD);
    _SSFNANDUTCheck();
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests a map that lost copies one by one (NA01, NF07): with all first copies gone, or all */
/* of a commit in the middle, the mount still takes the last commit; the patrol finds a copy     */
/* that is gone and writes a new map.                                                            */
/* --------------------------------------------------------------------------------------------- */
static void _SSFNANDUTMapGone(void)
{
    uint16_t from;
    uint16_t p;
    uint16_t block;

    for (from = 0; from <= 4u; from = (uint16_t)(from + 4u))
    {
        _SSFNANDUTFresh();
        SSF_ASSERT(_SSFNANDUTProgram(0, 0, 10, 1));
        SSF_ASSERT(_SSFNANDUTProgram(1, 0, 10, 2));
        block = _ssfNANDUTNand.mapBlock;
        SSF_ASSERT(_ssfNANDUTNand.mapCommit == 2u);
        _SSFNANDUTCraftGet(block);
        for (p = from; p < ((from == 0) ? 4u : 6u); p++)
        { memset(_ssfNANDUTCraft[p], 0x5a, sizeof(_ssfNANDUTCraft[p])); }
        _SSFNANDUTCraftPut(block);
        SSF_ASSERT(_SSFNANDUTMount());
        SSF_ASSERT((_ssfNANDUTNand.mapBlock == block) && (_ssfNANDUTNand.mapCommit == 2u));
        _SSFNANDUTCheck();

        /* One of the pages is gone in the session that wrote it as after a mount */
        for (p = 0; (p < 64u) && (_ssfNANDUTNand.mapBlock == block); p++)
        { (void)SSFNANDTask(&_ssfNANDUTNand); }
        SSF_ASSERT(_ssfNANDUTNand.mapBlock != block);
        _SSFNANDUTCheck();
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests that outages in one write after another, each during its data and each ended       */
/* before the next, leave a mount blocks to write (NA07): of a sector that moves (isMove) and of */
/* one that takes its first block.                                                               */
/* --------------------------------------------------------------------------------------------- */
static void _SSFNANDUTFailedMoves(bool isMove)
{
    uint32_t at;
    uint16_t i;

    _SSFNANDUTFresh();
    SSF_ASSERT(_SSFNANDUTProgram(0, 0, 10, 1));
    if (isMove) _SSFNANDUTFillLog(0, 10, 2);
    for (i = 0; i < (2u * SSF_NAND_UT_BLOCKS); i++)
    {
        /* Past the reads that verify a new map and its erase, if this write needs one first, and */
        /* past those of the erase and of the log pages that move: so a page of the new block is  */
        /* on NAND                                                                                */
        at = SSF_NAND_UT_PPB + (_ssfNANDUTNand.isSettled ? 0 : (SSF_NAND_UT_PPB + 4u));
        if (isMove) at += SSF_NAND_UT_PPB;
        SSFNANDSimReadFailAt(&_ssfNANDUTSim, at, UINT32_MAX);
        SSF_ASSERT(_SSFNANDUTProgram(isMove ? 0 : 1u, 500, 10, 3) == false);
        SSFNANDSimReadFailAt(&_ssfNANDUTSim, 0, 0);
    }
    SSF_ASSERT(_SSFNANDUTFailedBlocks() == 0);
    SSF_ASSERT(_SSFNANDUTMount());
    SSF_ASSERT(_SSFNANDUTProgram(2, 0, 10, 4));
    _SSFNANDUTCheck();
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests a map block due for a scrub: the next commit is in a new one, and those after it   */
/* there too, with no block erased for each.                                                     */
/* --------------------------------------------------------------------------------------------- */
static void _SSFNANDUTMapScrub(void)
{
    uint16_t block;

    _SSFNANDUTFresh();
    SSF_ASSERT(_SSFNANDUTProgram(0, 0, 10, 1));
    block = _ssfNANDUTNand.mapBlock;
    _ssfNANDUTNand.isMapScrub = true;
    SSF_ASSERT(_SSFNANDUTErase(0));
    SSF_ASSERT(_ssfNANDUTNand.mapBlock != block);
    block = _ssfNANDUTNand.mapBlock;
    SSF_ASSERT(_SSFNANDUTProgram(0, 0, 10, 2));
    SSF_ASSERT(_ssfNANDUTNand.mapBlock == block);
    _SSFNANDUTCheck();
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests a page that the ECC takes for good and is not: a payload byte other than the one   */
/* the page's CRC was made of (NA05). And a page whose first header copy is gone with its bytes: */
/* the second tells which bytes those are, so the sector's others read (NA11).                   */
/* --------------------------------------------------------------------------------------------- */
static void _SSFNANDUTPageChecks(void)
{
    uint16_t block;

    _SSFNANDUTFresh();
    SSF_ASSERT(_SSFNANDUTProgram(0, 0, 10, 1));
    SSF_ASSERT(_SSFNANDUTProgram(0, 10, 10, 2));
    SSF_ASSERT(_SSFNANDUTProgram(1, 0, 10, 3));               /* The newest page */
    block = _ssfNANDUTNand.sector[0].block;
    _SSFNANDUTCraftGet(block);
    _ssfNANDUTCraft[0][SSF_NAND_UT_HDR_SIZE + (2u * SSF_NAND_UT_SECTORS)] ^= 0x01u;
    _SSFNANDUTCraftPut(block);
    SSF_ASSERT(_SSFNANDUTMount());
    SSF_ASSERT(_SSFNANDUTReads(0, 0, 10) == false);
    SSF_ASSERT(_SSFNANDUTReads(0, 10, 10));
    SSF_ASSERT(_SSFNANDUTReads(0, 20, 100));

    if (_ssfNANDUTCodewords < 2u) return;
    _SSFNANDUTFresh();
    SSF_ASSERT(_SSFNANDUTProgram(0, 0, 10, 1));
    SSF_ASSERT(_SSFNANDUTProgram(0, 10, 10, 2));
    SSF_ASSERT(_SSFNANDUTProgram(1, 0, 10, 3));
    _SSFNANDUTDecay(_ssfNANDUTNand.sector[0].block, 0, false);
    SSF_ASSERT(SSFNANDSimFlipBit(&_ssfNANDUTSim, _ssfNANDUTNand.sector[0].block, 0, 5, 0));
    SSF_ASSERT(_SSFNANDUTMount());
    SSF_ASSERT(_SSFNANDUTReads(0, 0, 10) == false);
    SSF_ASSERT(_SSFNANDUTReads(0, 10, 10));
    SSF_ASSERT(_SSFNANDUTReads(0, 20, 100));
}

/* --------------------------------------------------------------------------------------------- */
/* Asserts the failed blocks are block alone, now and after a mount.                             */
/* --------------------------------------------------------------------------------------------- */
static void _SSFNANDUTOneFailed(uint16_t block)
{
    uint16_t b;
    uint8_t i;

    for (i = 0; i < 2u; i++)
    {
        for (b = 0; b < SSF_NAND_UT_BLOCKS; b++)
        {
            SSF_ASSERT((_ssfNANDUTNand.blockState[b] == SSF_NAND_UT_STATE_FAILED) ==
                       (b == block));
        }
        SSF_ASSERT(_SSFNANDUTMount());
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests that a block is retired when the first page written to it fails, and no other is   */
/* (NA14): a sector's first block, one it moves to, and a new map's. And that a read that the    */
/* port failed before does not make such a failure one of the port's.                            */
/* --------------------------------------------------------------------------------------------- */
static void _SSFNANDUTRetiredNew(void)
{
    uint16_t block;
    uint8_t i;

    for (i = 0; i < 5u; i++)
    {
        _SSFNANDUTFresh();
        SSF_ASSERT(_SSFNANDUTProgram(0, 0, 10, 1));
        if (i == 1u) _SSFNANDUTFillLog(0, 10, 2);
        if (i == 2u) SSF_ASSERT(_SSFNANDUTProgram(1, 0, 10, 2));       /* The map block is full */
        for (block = 0; _ssfNANDUTNand.blockState[block] != SSF_NAND_UT_STATE_FREE; block++) { }
        if (i >= 3u)
        {
            SSFNANDSimReadFailAt(&_ssfNANDUTSim, 0, UINT32_MAX);
            SSF_ASSERT(_SSFNANDUTReads(0, 0, 10) == false);
            SSFNANDSimReadFailAt(&_ssfNANDUTSim, 0, 0);
        }
        if (i == 3u) block = _ssfNANDUTNand.sector[0].block;

        /* The erase of the block works, but for the last, and the program after it does not. The */
        /* log page is in a block erased before                                                   */
        SSFNANDSimFailAt(&_ssfNANDUTSim, (i < 3u) ? 1u : 0, SSF_NAND_SIM_FAIL_STATUS);
        if (i == 0) SSF_ASSERT(_SSFNANDUTProgram(1, 0, 10, 3));
        if (i == 1u) SSF_ASSERT(_SSFNANDUTProgram(0, 500, 10, 3));
        if (i == 2u) SSF_ASSERT(_SSFNANDUTErase(1));
        if (i == 3u) SSF_ASSERT(_SSFNANDUTProgram(0, 500, 10, 3));
        if (i == 4u) SSF_ASSERT(_SSFNANDUTProgram(1, 0, 10, 3));
        _SSFNANDUTOneFailed(block);
        _SSFNANDUTCheck();
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests reads and programs that cover more than one page: a port that fails the read of an */
/* image page fails the call (NA10), and so does a program that reaches a byte that is lost      */
/* (NA06). A page read twice in a row is read from the device once.                              */
/* --------------------------------------------------------------------------------------------- */
static void _SSFNANDUTImagePages(void)
{
    SSFNANDSimCounters_t c0;
    SSFNANDSimCounters_t c1;

    _SSFNANDUTFresh();
    SSF_ASSERT(_SSFNANDUTProgram(0, 0, 10, 1));
    _SSFNANDUTFillLog(0, 10, 2);
    SSF_ASSERT(_SSFNANDUTProgram(0, 200, 10, 3));                      /* Moves the sector */
    SSF_ASSERT(_SSFNANDUTProgram(1, 0, 10, 4));                        /* Page cache: off it */
    SSFNANDSimReadFailAt(&_ssfNANDUTSim, 0, 1u);
    SSF_ASSERT(_SSFNANDUTReads(0, 0, 10) == false);
    SSF_ASSERT(_SSFNANDUTReads(0, 0, 10));
    SSFNANDSimGetCounters(&_ssfNANDUTSim, &c0);
    SSF_ASSERT(_SSFNANDUTReads(0, 0, 10));
    SSFNANDSimGetCounters(&_ssfNANDUTSim, &c1);
    SSF_ASSERT(c0.reads == c1.reads);

    _SSFNANDUTDecay(_ssfNANDUTNand.sector[0].block, 1, false);
    SSF_ASSERT(_SSFNANDUTProgram(0, SSF_NAND_UT_PAYLOAD - 10u, 20, 5) == false);
    SSF_ASSERT(_SSFNANDUTProgram(0, SSF_NAND_UT_PAYLOAD - 10u, 10, 5));
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests a log page that the mount does not see, in a sector the session does not write: it */
/* is not there when a later mount sees it, though the session wrote no log page (NA03).         */
/* --------------------------------------------------------------------------------------------- */
static void _SSFNANDUTUnseenLog(void)
{
    uint16_t block;
    uint16_t i;

    _SSFNANDUTFresh();
    SSF_ASSERT(_SSFNANDUTProgram(0, 0, 10, 1));
    for (i = 0; i < (SSF_NAND_UT_P0_IMAGE + 2u); i++)                 /* More than its image */
    { SSF_ASSERT(_SSFNANDUTProgram(1, 10u * (uint32_t)i, 10, 2)); }
    block = _ssfNANDUTNand.sector[0].block;
    SSFNANDSimCutAt(&_ssfNANDUTSim, 0, SSF_NAND_SIM_CUT_MARGINAL);
    SSF_ASSERT(_SSFNANDUTProgram(0, 10, 10, 3) == false);
    SSFNANDSimPowerOn(&_ssfNANDUTSim);
    SSFNANDSimReadFaultAt(&_ssfNANDUTSim, block, 1, SSF_NAND_SIM_READ_FAULT_ERASED, UINT32_MAX);
    SSF_ASSERT(_SSFNANDUTMount());
    SSF_ASSERT(_SSFNANDUTSectorIs(0, _ssfNANDUTModel));
    SSF_ASSERT(_SSFNANDUTErase(3));
    SSF_ASSERT(_ssfNANDUTNand.sector[0].block == block);
    SSFNANDSimReadFaultAt(&_ssfNANDUTSim, block, 1, SSF_NAND_SIM_READ_FAULT_ERASED, 0);

    /* Sector 1 has moved and has fewer pages now than the page that is seen again says */
    SSF_ASSERT(_ssfNANDUTNand.sector[1].ext == SSF_NAND_UT_P0_IMAGE);
    SSF_ASSERT(_SSFNANDUTMount());
    SSF_ASSERT(_ssfNANDUTNand.sector[1].ext == SSF_NAND_UT_P0_IMAGE);
    _SSFNANDUTCheck();
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests a page of the map that decays so that its headers read and its content does not    */
/* (NA05): the mount takes the next copy, and no block is taken for a failed one.                */
/* --------------------------------------------------------------------------------------------- */
static void _SSFNANDUTMapDecay(void)
{
    uint16_t page;

    for (page = 0; page < 8u; page++)
    {
        _SSFNANDUTFresh();
        SSF_ASSERT(_SSFNANDUTProgram(0, 0, 10, 1));
        SSF_ASSERT(_SSFNANDUTProgram(1, 0, 10, 2));
        if (page < 4u) SSF_ASSERT(_SSFNANDUTMount() && _SSFNANDUTErase(3));
        SSF_ASSERT(_ssfNANDUTNand.mapCommit == ((page < 4u) ? 0 : 2u));
        _SSFNANDUTDecay(_ssfNANDUTNand.mapBlock, page, false);
        SSF_ASSERT(_SSFNANDUTMount());
        SSF_ASSERT(_SSFNANDUTFailedBlocks() == 0);
        _SSFNANDUTCheck();
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests the patrol of the map (NA14): bits that came to any page of it move it, in the     */
/* session that wrote it and after a mount, and then no more. If no block takes it the task      */
/* does not try at every step.                                                                   */
/* --------------------------------------------------------------------------------------------- */
static void _SSFNANDUTMapPatrol(void)
{
    uint8_t saved[SSF_NAND_UT_BLOCKS];
    uint16_t block;
    uint16_t i;
    uint16_t page;
    bool isFound = false;
    bool isWork;

    for (page = 0; page < (2u * SSF_NAND_UT_PPB); page++)
    {
        _SSFNANDUTFresh();
        SSF_ASSERT(_SSFNANDUTProgram(0, 0, 10, 1));
        SSF_ASSERT(_SSFNANDUTProgram(1, 0, 10, 2));
        if (page >= SSF_NAND_UT_PPB) SSF_ASSERT(_SSFNANDUTMount());
        block = _ssfNANDUTNand.mapBlock;
        SSF_ASSERT(_ssfNANDUTNand.mapCommit == 2u);
        SSF_ASSERT(SSFNANDSimFlipBit(&_ssfNANDUTSim, block, page % SSF_NAND_UT_PPB, 40, 1));
        SSF_ASSERT(SSFNANDSimFlipBit(&_ssfNANDUTSim, block, page % SSF_NAND_UT_PPB, 41, 2));
        for (i = 0; (i < (64u + SSF_NAND_UT_AHEAD)) && (_ssfNANDUTNand.mapBlock == block); i++)
        {
            /* The patrol tells that it found it */
            isFound = _ssfNANDUTNand.isMapScrub;
            isWork = SSFNANDTask(&_ssfNANDUTNand);
            SSF_ASSERT(isWork || (_ssfNANDUTNand.isMapScrub == isFound));
        }
        SSF_ASSERT(_ssfNANDUTNand.mapBlock != block);
        block = _ssfNANDUTNand.mapBlock;
        for (i = 0; i < (64u + SSF_NAND_UT_AHEAD); i++) (void)SSFNANDTask(&_ssfNANDUTNand);
        SSF_ASSERT(_ssfNANDUTNand.mapBlock == block);
        _SSFNANDUTCheck();
    }

    _SSFNANDUTFresh();
    SSF_ASSERT(_SSFNANDUTProgram(0, 0, 10, 1));
    SSF_ASSERT(_SSFNANDUTProgram(1, 0, 10, 2));
    _SSFNANDUTHoldBlocks(0, saved);
    _ssfNANDUTNand.isMapScrub = true;
    block = _ssfNANDUTNand.mapBlock;
    SSF_ASSERT(SSFNANDTask(&_ssfNANDUTNand));
    SSF_ASSERT(_ssfNANDUTNand.mapBlock == block);
    SSF_ASSERT(_ssfNANDUTNand.isMapScrub == false);
    _SSFNANDUTGiveBlocks(0, saved);

    /* Marked again it waits until the patrol is back at the map's first page (C3-07) */
    _ssfNANDUTNand.patrolSector = 0;
    _ssfNANDUTNand.patrolPage = 0;
    _ssfNANDUTNand.isMapScrub = true;
    for (i = 0; i < (64u + SSF_NAND_UT_AHEAD); i++)
    {
        isFound = (_ssfNANDUTNand.patrolSector == SSF_NAND_UT_SECTORS) &&
                  (_ssfNANDUTNand.patrolPage != 0);
        (void)SSFNANDTask(&_ssfNANDUTNand);
        if (_ssfNANDUTNand.mapBlock != block) break;
    }
    SSF_ASSERT(isFound && (_ssfNANDUTNand.mapBlock != block));
    _SSFNANDUTCheck();
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests what the task returns when the device does not answer (NA10), and that it then     */
/* retires no block; and when a block does not erase, which is work done.                        */
/* --------------------------------------------------------------------------------------------- */
static void _SSFNANDUTTaskOutage(void)
{
    uint16_t block;
    uint16_t ahead;
    uint16_t i;

    /* An erase ahead */
    _SSFNANDUTFresh();
    SSF_ASSERT(_SSFNANDUTProgram(0, 0, 10, 1));
    if (SSF_NAND_PRE_ERASED > 0)
    {
        SSFNANDSimCutAt(&_ssfNANDUTSim, 0, SSF_NAND_SIM_CUT_CLEAN);
        for (i = 0; i < 20u; i++) SSF_ASSERT(SSFNANDTask(&_ssfNANDUTNand) == false);
        SSFNANDSimPowerOn(&_ssfNANDUTSim);
        SSF_ASSERT(_SSFNANDUTFailedBlocks() == 0);
        for (block = 0; _ssfNANDUTNand.blockState[block] != SSF_NAND_UT_STATE_FREE; block++) { }
        SSFNANDSimFailAt(&_ssfNANDUTSim, 0, SSF_NAND_SIM_FAIL_STATUS);
        SSF_ASSERT(SSFNANDTask(&_ssfNANDUTNand));
        SSF_ASSERT(_SSFNANDUTFailedBlocks() == 1u);
    }

    /* Writes in a read outage take no block erased ahead: each would keep a page (NA07, NP13) */
    _SSFNANDUTFresh();
    SSF_ASSERT(_SSFNANDUTProgram(0, 0, 10, 1));
    while (SSFNANDTask(&_ssfNANDUTNand)) { }
    ahead = 0;
    for (block = 0; block < SSF_NAND_UT_BLOCKS; block++)
    { if (_ssfNANDUTNand.blockState[block] == SSF_NAND_UT_STATE_ERASED) ahead++; }
    /* All but the map block and the sector's, if that many are asked for */
    SSF_ASSERT(ahead == SSF_MIN(SSF_NAND_PRE_ERASED, SSF_NAND_UT_BLOCKS - 2u));
    SSFNANDSimReadFailAt(&_ssfNANDUTSim, 0, UINT32_MAX);
    for (i = 0; i < 6u; i++) SSF_ASSERT(_SSFNANDUTErase(0) == false);
    SSFNANDSimReadFailAt(&_ssfNANDUTSim, 0, 0);
    for (block = 0; block < SSF_NAND_UT_BLOCKS; block++)
    { if (_ssfNANDUTNand.blockState[block] == SSF_NAND_UT_STATE_ERASED) ahead--; }
    SSF_ASSERT(ahead == 0);
    SSF_ASSERT(_SSFNANDUTMount());
    SSF_ASSERT(_SSFNANDUTErase(0));
    _SSFNANDUTCheck();

    /* The patrol */
    while (SSFNANDTask(&_ssfNANDUTNand)) { }
    SSFNANDSimReadFailAt(&_ssfNANDUTSim, 0, UINT32_MAX);
    for (i = 0; i < 20u; i++) SSF_ASSERT(SSFNANDTask(&_ssfNANDUTNand) == false);
    SSFNANDSimReadFailAt(&_ssfNANDUTSim, 0, 0);
    _SSFNANDUTCheck();
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests a block erased ahead whose first page no longer reads (H3-01 of                    */
/* wip/fs_audit_7.txt): it is erased again before it is used; the simulator traps a program of a */
/* page that does not read erased.                                                               */
/* --------------------------------------------------------------------------------------------- */
static void _SSFNANDUTAheadDecay(void)
{
    uint32_t erases;
    uint16_t b;
    uint16_t i;

    if (SSF_NAND_UT_AHEAD == 0u) return;
    _SSFNANDUTFresh();
    _SSFNANDUTAppend(0, 10u, 1u);
    while (SSFNANDTask(&_ssfNANDUTNand)) { }
    /* The next block taken: the only one erased ahead that is left */
    for (b = 0; _ssfNANDUTNand.blockState[b] != SSF_NAND_UT_STATE_ERASED; b++) { }
    for (i = (uint16_t)(b + 1u); i < SSF_NAND_UT_BLOCKS; i++)
    {
        if (_ssfNANDUTNand.blockState[i] == SSF_NAND_UT_STATE_ERASED)
        { _ssfNANDUTNand.blockState[i] = SSF_NAND_UT_STATE_FREE; }
    }
    for (i = 0; i < 3u; i++)
    { SSF_ASSERT(SSFNANDSimFlipBit(&_ssfNANDUTSim, b, 0, (uint16_t)(40u + i), 1)); }
    erases = _ssfNANDUTEraseCounts[b];
    for (i = 0; (i < 200u) && (_ssfNANDUTEraseCounts[b] == erases); i++)
    { _SSFNANDUTAppend((uint16_t)(i % SSF_NAND_UT_SECTORS), 100u, (uint8_t)i); }
    SSF_ASSERT(_ssfNANDUTEraseCounts[b] > erases);
    SSF_ASSERT(_SSFNANDUTFailedBlocks() == 0);
    _SSFNANDUTCheck();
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
    _SSFNANDUTAcross();
    _SSFNANDUTCycles();
    for (cut = SSF_NAND_SIM_CUT_CLEAN; cut < SSF_NAND_SIM_CUT_MAX;
         cut = (SSFNANDSimCut_t)(cut + 1)) _SSFNANDUTCuts(cut);
    for (fail = SSF_NAND_SIM_FAIL_STATUS; fail < SSF_NAND_SIM_FAIL_MAX;
         fail = (SSFNANDSimFail_t)(fail + 1)) _SSFNANDUTFailures(fail);
    _SSFNANDUTGrownBad();
    _SSFNANDUTTask();
    _SSFNANDUTSuspect();
    _SSFNANDUTOutage();
    _SSFNANDUTEraseOutage();
    _SSFNANDUTTransient();
    _SSFNANDUTMountFlicker();
    _SSFNANDUTPortDown();
    _SSFNANDUTRebootWear(false);
    _SSFNANDUTRebootWear(true);
    _SSFNANDUTOneCodeword();
    _SSFNANDUTRefine();
    _SSFNANDUTGeometries();
    _SSFNANDUTMountPort();
    _SSFNANDUTRecordEnds();
    _SSFNANDUTHostile();
    _SSFNANDUTMarks();
    _SSFNANDUTRetired();
    _SSFNANDUTLeftMaps();
    _SSFNANDUTHeldBlocks();
    _SSFNANDUTFailedMoves(true);
    _SSFNANDUTFailedMoves(false);
    _SSFNANDUTPartErase();
    _SSFNANDUTMapGone();
    _SSFNANDUTMapScrub();
    _SSFNANDUTRetiredNew();
    _SSFNANDUTUnseenLog();
    _SSFNANDUTTaskOutage();

    /* The tests that inject bit errors, if the simulator can hold them all */
    if (SSF_NAND_SIM_MAX_ERRORS >= SSF_NAND_UT_ERRORS)
    {
        _SSFNANDUTEcc();
        _SSFNANDUTErasedBits();
        _SSFNANDUTAheadDecay();
        _SSFNANDUTSureMaps();
        _SSFNANDUTStuckBits();
        _SSFNANDUTCompactBad();
        _SSFNANDUTFirm();
        _SSFNANDUTScrub();
        _SSFNANDUTScrubRate();
        _SSFNANDUTLastDecay();
        _SSFNANDUTCutTwice(SSF_NAND_SIM_CUT_TORN);
        _SSFNANDUTCutTwice(SSF_NAND_SIM_CUT_MARGINAL);
        _SSFNANDUTHiddenTorn();
        _SSFNANDUTLostKept();
        _SSFNANDUTDeviceReads();
        _SSFNANDUTGoneAfterMount();
        _SSFNANDUTLoneCopy();
        _SSFNANDUTPageChecks();
        _SSFNANDUTImagePages();
        _SSFNANDUTMapPatrol();
        _SSFNANDUTMapDecay();
        _SSFNANDUTRefused();
    }
    if (_ssfNANDUTNand.magic != 0) SSFNANDUnmount(&_ssfNANDUTNand);
    SSFNANDSimDeInit(&_ssfNANDUTSim);
}
#endif /* SSF_CONFIG_NAND_UNIT_TEST */
