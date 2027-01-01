/* --------------------------------------------------------------------------------------------- */
/* Small System Framework                                                                        */
/*                                                                                               */
/* ssfnand.c                                                                                     */
/* Provides a NAND-to-NOR layer: ssffs and ssffsr run on SLC NAND through it, unchanged.         */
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
#include "ssfcrc32.h"
#include "ssfnand.h"

#if SSF_NAND_ENABLE_STORAGE_SIM == 1
#include "ssfnandsim.h"
#define SSF_NAND_PORT_READ(ctx, block, page, dataOut, spareOut, eccOut) \
    _SSFNANDSimRead(ctx, block, page, dataOut, spareOut, eccOut)
#define SSF_NAND_PORT_PROGRAM(ctx, block, page, data) \
    SSFNANDSimPageProgram(ctx, block, page, data, NULL)
#define SSF_NAND_PORT_ERASE(ctx, block) SSFNANDSimBlockErase(ctx, block)
#else
#if !defined(SSF_NAND_PORT_READ) || !defined(SSF_NAND_PORT_PROGRAM) || \
    !defined(SSF_NAND_PORT_ERASE)
#error SSF_NAND_ENABLE_STORAGE_SIM is 0: define the three SSF_NAND_PORT_ macros.
#endif
#endif /* SSF_NAND_ENABLE_STORAGE_SIM */

/* --------------------------------------------------------------------------------------------- */
/* Defines                                                                                       */
/* --------------------------------------------------------------------------------------------- */
#define SSF_NAND_MAGIC         (0x4e414e32ul)  /* 'NAN2' */
#define SSF_NAND_PART_MAGIC    (0x4e415054ul)  /* 'NAPT' */
#define SSF_NAND_NONE          (0xffffu)       /* No block, no page, no sector */
#define SSF_NAND_VERSION       (1u)
#define SSF_NAND_KIND_START    (0x5au)
#define SSF_NAND_KIND_DATA     (0xa5u)
#define SSF_NAND_MARK_BITS     (4u)            /* Bits clear in a bad block mark, at least */

/* Byte offsets of the fields of a page header */
#define SSF_NAND_AT_VERSION    (4u)
#define SSF_NAND_AT_KIND       (5u)
#define SSF_NAND_AT_SECTOR     (6u)
#define SSF_NAND_AT_SEQUENCE   (8u)
#define SSF_NAND_AT_OFFSET     (16u)
#define SSF_NAND_AT_LEN        (20u)
#define SSF_NAND_AT_ZERO       (22u)
#define SSF_NAND_AT_CRC        (28u)

/* What a block is */
#define SSF_NAND_BLOCK_FREE    (0u)
#define SSF_NAND_BLOCK_USED    (1u)            /* A sector's */
#define SSF_NAND_BLOCK_MARKED  (2u)            /* Bad from the factory: never used */

/* What a page read holds */
#define SSF_NAND_PAGE_BLANK    (0u)
#define SSF_NAND_PAGE_BAD      (1u)            /* Neither blank nor good */
#define SSF_NAND_PAGE_START    (2u)
#define SSF_NAND_PAGE_DATA     (3u)

/* --------------------------------------------------------------------------------------------- */
/* Typedefs                                                                                      */
/* --------------------------------------------------------------------------------------------- */

/* The header of a good page */
typedef struct
{
    uint64_t sequence;
    uint32_t offset;
    uint16_t sector;
    uint16_t len;
} SSFNANDHdr_t;

/* --------------------------------------------------------------------------------------------- */
/* Module data                                                                                   */
/* --------------------------------------------------------------------------------------------- */
static const uint8_t _SSFNANDPageMagic[SSF_NAND_AT_VERSION] = { 0x53u, 0x4eu, 0x41u, 0x32u };

#if SSF_NAND_ENABLE_STORAGE_SIM == 1
/* --------------------------------------------------------------------------------------------- */
/* Reads a page of the simulator, which also reports a count of corrected bits.                  */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFNANDSimRead(void *ctx, uint16_t block, uint16_t page, uint8_t *dataOut,
                            uint8_t *spareOut, SSFNANDEcc_t *eccOut)
{
    uint8_t bits;

    SSF_REQUIRE((dataOut != NULL) && (spareOut != NULL) && (eccOut != NULL));

    return SSFNANDSimPageRead(ctx, block, page, dataOut, spareOut, eccOut, &bits);
}
#endif /* SSF_NAND_ENABLE_STORAGE_SIM */

/* --------------------------------------------------------------------------------------------- */
/* Returns the size of sector, which is one of a partition's.                                    */
/* --------------------------------------------------------------------------------------------- */
static uint32_t _SSFNANDSectorSize(const SSFNAND_t *nand, uint16_t sector)
{
    uint8_t i;

    SSF_REQUIRE((nand != NULL) && (sector < nand->sectorCount));

    for (i = 0; i < nand->partCount; i++)
    {
        /* Is sector one of this partition's? */
        if ((sector >= nand->part[i].firstSector) &&
            ((sector - nand->part[i].firstSector) < nand->part[i].sectorCount))
        { return nand->part[i].sectorSize; }
    }
    SSF_ERROR();
    return 0;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns the CRC of a page in buf: of its header before the CRC, and of its run of len.        */
/* --------------------------------------------------------------------------------------------- */
static uint32_t _SSFNANDPageCRC(const uint8_t *buf, uint16_t len)
{
    uint32_t crc;

    SSF_REQUIRE(buf != NULL);

    crc = SSFCRC32(buf, SSF_NAND_AT_CRC, SSF_CRC32_INITIAL);
    return SSFCRC32(&buf[SSF_NAND_HEADER_SIZE], len, crc);
}

/* --------------------------------------------------------------------------------------------- */
/* Returns what the page in buf holds, read with ecc; a good page's header is in hdrOut.         */
/* --------------------------------------------------------------------------------------------- */
static uint8_t _SSFNANDClassify(const SSFNAND_t *nand, SSFNANDEcc_t ecc, SSFNANDHdr_t *hdrOut)
{
    const uint8_t *buf;
    uint32_t crc;
    uint32_t stored = 0;
    uint16_t i;

    SSF_REQUIRE((nand != NULL) && (hdrOut != NULL));
    SSF_REQUIRE((ecc > SSF_NAND_ECC_MIN) && (ecc < SSF_NAND_ECC_MAX));

    buf = nand->buf;
    if (ecc == SSF_NAND_ECC_UNCORRECTABLE) return SSF_NAND_PAGE_BAD;
    for (i = 0; (i < nand->geo.pageSize) && (buf[i] == 0xffu); i++);
    if (i == nand->geo.pageSize) return SSF_NAND_PAGE_BLANK;
    if (memcmp(buf, _SSFNANDPageMagic, sizeof(_SSFNANDPageMagic)) != 0) return SSF_NAND_PAGE_BAD;
    if (buf[SSF_NAND_AT_VERSION] != SSF_NAND_VERSION) return SSF_NAND_PAGE_BAD;
    for (i = SSF_NAND_AT_ZERO; i < SSF_NAND_AT_CRC; i++)
    { if (buf[i] != 0) return SSF_NAND_PAGE_BAD; }
    hdrOut->sector = (uint16_t)(buf[SSF_NAND_AT_SECTOR] |
                                ((uint16_t)buf[SSF_NAND_AT_SECTOR + 1u] << 8));
    hdrOut->len = (uint16_t)(buf[SSF_NAND_AT_LEN] | ((uint16_t)buf[SSF_NAND_AT_LEN + 1u] << 8));
    hdrOut->sequence = 0;
    for (i = 0; i < sizeof(uint64_t); i++)
    { hdrOut->sequence |= ((uint64_t)buf[SSF_NAND_AT_SEQUENCE + i]) << (8u * i); }
    hdrOut->offset = 0;
    for (i = 0; i < sizeof(uint32_t); i++)
    {
        hdrOut->offset |= ((uint32_t)buf[SSF_NAND_AT_OFFSET + i]) << (8u * i);
        stored |= ((uint32_t)buf[SSF_NAND_AT_CRC + i]) << (8u * i);
    }
    /* Does the header name a sector and a run that a page can hold? */
    if ((hdrOut->sector >= nand->sectorCount) || (hdrOut->len > nand->payloadSize))
    {
        /* No, it is not a page of this layout */
        return SSF_NAND_PAGE_BAD;
    }
    crc = _SSFNANDPageCRC(buf, hdrOut->len);
    if (crc != stored) return SSF_NAND_PAGE_BAD;
    /* Is it a start page? */
    if (buf[SSF_NAND_AT_KIND] == SSF_NAND_KIND_START)
    {
        /* Yes, and it holds no run */
        if ((hdrOut->len != 0) || (hdrOut->offset != 0)) return SSF_NAND_PAGE_BAD;
        return SSF_NAND_PAGE_START;
    }
    if ((buf[SSF_NAND_AT_KIND] != SSF_NAND_KIND_DATA) || (hdrOut->len == 0))
    { return SSF_NAND_PAGE_BAD; }
    /* Does the run lie in its sector? */
    if (((uint64_t)hdrOut->offset + hdrOut->len) > _SSFNANDSectorSize(nand, hdrOut->sector))
    {
        /* No, a data page never holds such a run */
        return SSF_NAND_PAGE_BAD;
    }
    return SSF_NAND_PAGE_DATA;
}

/* --------------------------------------------------------------------------------------------- */
/* Reads a page to buf and says what it holds; returns false if the port could not read.         */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFNANDReadPage(SSFNAND_t *nand, uint16_t block, uint16_t page, uint8_t *kindOut,
                             SSFNANDHdr_t *hdrOut, bool *isMarkedOutOpt)
{
    SSFNANDEcc_t ecc = SSF_NAND_ECC_UNCORRECTABLE;
    uint8_t *spare;
    uint8_t bits;
    uint8_t clear = 0;

    SSF_REQUIRE((nand != NULL) && (kindOut != NULL) && (hdrOut != NULL));
    SSF_REQUIRE((block < nand->geo.blockCount) && (page < nand->geo.pagesPerBlock));

    spare = &nand->buf[nand->geo.pageSize];
    if (SSF_NAND_PORT_READ(nand->portCtx, block, page, nand->buf, spare, &ecc) == false)
    { return false; }
    SSF_ENSURE((ecc > SSF_NAND_ECC_MIN) && (ecc < SSF_NAND_ECC_MAX));
    /* Is the bad block mark asked for? */
    if (isMarkedOutOpt != NULL)
    {
        /* Yes, it is set if enough of its bits are clear: fewer are bit flips */
        for (bits = (uint8_t)(~spare[nand->geo.bbmOffset]); bits != 0; bits >>= 1)
        { clear += (uint8_t)(bits & 1u); }
        *isMarkedOutOpt = (clear >= SSF_NAND_MARK_BITS);
    }
    *kindOut = _SSFNANDClassify(nand, ecc, hdrOut);
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Programs a page of kind for sector: its header, then len bytes of dataOpt at offset.          */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFNANDWritePage(SSFNAND_t *nand, uint16_t block, uint16_t page, uint8_t kind,
                              uint16_t sector, uint32_t offset, const uint8_t *dataOpt,
                              uint16_t len)
{
    uint8_t *buf;
    uint64_t sequence;
    uint32_t crc;
    uint8_t i;

    SSF_REQUIRE(nand != NULL);
    SSF_REQUIRE((block < nand->geo.blockCount) && (page < nand->geo.pagesPerBlock));
    SSF_REQUIRE((kind == SSF_NAND_KIND_START) || (kind == SSF_NAND_KIND_DATA));
    SSF_REQUIRE((sector < nand->sectorCount) && (len <= nand->payloadSize));
    SSF_REQUIRE((dataOpt != NULL) || (len == 0));

    buf = nand->buf;
    sequence = (kind == SSF_NAND_KIND_START) ? nand->sequence : 0;
    memset(buf, 0xff, nand->geo.pageSize);
    memcpy(buf, _SSFNANDPageMagic, sizeof(_SSFNANDPageMagic));
    buf[SSF_NAND_AT_VERSION] = SSF_NAND_VERSION;
    buf[SSF_NAND_AT_KIND] = kind;
    buf[SSF_NAND_AT_SECTOR] = (uint8_t)(sector & 0xffu);
    buf[SSF_NAND_AT_SECTOR + 1u] = (uint8_t)(sector >> 8);
    for (i = 0; i < sizeof(uint64_t); i++)
    { buf[SSF_NAND_AT_SEQUENCE + i] = (uint8_t)((sequence >> (8u * i)) & 0xffu); }
    for (i = 0; i < sizeof(uint32_t); i++)
    { buf[SSF_NAND_AT_OFFSET + i] = (uint8_t)((offset >> (8u * i)) & 0xffu); }
    buf[SSF_NAND_AT_LEN] = (uint8_t)(len & 0xffu);
    buf[SSF_NAND_AT_LEN + 1u] = (uint8_t)(len >> 8);
    memset(&buf[SSF_NAND_AT_ZERO], 0, SSF_NAND_AT_CRC - SSF_NAND_AT_ZERO);
    if (len != 0) memcpy(&buf[SSF_NAND_HEADER_SIZE], dataOpt, len);
    crc = _SSFNANDPageCRC(buf, len);
    for (i = 0; i < sizeof(uint32_t); i++)
    { buf[SSF_NAND_AT_CRC + i] = (uint8_t)((crc >> (8u * i)) & 0xffu); }
    return SSF_NAND_PORT_PROGRAM(nand->portCtx, block, page, buf);
}

/* --------------------------------------------------------------------------------------------- */
/* Checks a geometry and partition list; returns the number of sectors over all partitions.      */
/* --------------------------------------------------------------------------------------------- */
static uint16_t _SSFNANDCheckConfig(const SSFNANDGeometry_t *geo, const SSFNANDPartConfig_t *parts,
                                    uint8_t partCount)
{
    uint32_t total = 0;
    uint32_t most;
    uint8_t i;

    SSF_REQUIRE(geo != NULL);
    SSF_REQUIRE(parts != NULL);
    SSF_REQUIRE(geo->blockCount <= SSF_NAND_MAX_BLOCKS);
    SSF_REQUIRE((geo->pagesPerBlock > SSF_NAND_START_PAGES) &&
                (geo->pagesPerBlock <= SSF_NAND_MAX_PAGES_PER_BLOCK));
    SSF_REQUIRE((geo->pageSize > SSF_NAND_HEADER_SIZE) &&
                (geo->pageSize <= SSF_NAND_MAX_PAGE_SIZE));
    SSF_REQUIRE((geo->spareSize >= 1u) && (geo->spareSize <= SSF_NAND_MAX_SPARE_SIZE));
    SSF_REQUIRE(geo->bbmOffset < geo->spareSize);
    /* 1..SSF_NAND_MAX_PARTS, as one test: no compare that a type's range decides */
    SSF_REQUIRE(((uint32_t)partCount - 1u) < SSF_NAND_MAX_PARTS);

    most = ((uint32_t)geo->pageSize - SSF_NAND_HEADER_SIZE) *
           ((uint32_t)geo->pagesPerBlock - SSF_NAND_START_PAGES);
    for (i = 0; i < partCount; i++)
    {
        SSF_REQUIRE(parts[i].sectorCount >= 1u);
        SSF_REQUIRE((parts[i].sectorSize >= 1u) && (parts[i].sectorSize <= most));
        total += parts[i].sectorCount;
    }
    SSF_REQUIRE(total <= SSF_NAND_MAX_SECTORS);
    SSF_REQUIRE((total + 2u) <= geo->blockCount);
    return (uint16_t)total;
}

/* --------------------------------------------------------------------------------------------- */
/* Sets up an instance that is not mounted: its geometry, partitions and empty tables.           */
/* --------------------------------------------------------------------------------------------- */
static void _SSFNANDSetup(SSFNAND_t *nand, void *portCtx, const SSFNANDGeometry_t *geo,
                          const SSFNANDPartConfig_t *parts, uint8_t partCount, uint16_t total)
{
    uint16_t first = 0;
    uint16_t s;
    uint8_t i;

    SSF_REQUIRE((nand != NULL) && (geo != NULL) && (parts != NULL));
    /* 1..SSF_NAND_MAX_PARTS, as one test: no compare that a type's range decides */
    SSF_REQUIRE(((uint32_t)partCount - 1u) < SSF_NAND_MAX_PARTS);
    SSF_REQUIRE(total <= SSF_NAND_MAX_SECTORS);

    memset(nand, 0, sizeof(SSFNAND_t));
    nand->portCtx = portCtx;
    nand->geo = *geo;
    nand->payloadSize = (uint16_t)(geo->pageSize - SSF_NAND_HEADER_SIZE);
    nand->sectorCount = total;
    nand->partCount = partCount;
    for (i = 0; i < partCount; i++)
    {
        nand->part[i].nand = nand;
        nand->part[i].sectorSize = parts[i].sectorSize;
        nand->part[i].firstSector = first;
        nand->part[i].sectorCount = parts[i].sectorCount;
        first = (uint16_t)(first + parts[i].sectorCount);
    }
    for (s = 0; s < total; s++) nand->block[s] = SSF_NAND_NONE;
    for (i = 0; i < SSF_NAND_LOADED_SECTORS; i++) nand->loaded[i].sector = SSF_NAND_NONE;
    nand->lastBlock = (uint16_t)(geo->blockCount - 1u);
}

/* --------------------------------------------------------------------------------------------- */
/* Erases all blocks but the factory-marked; false if a page could not be read.                  */
/* --------------------------------------------------------------------------------------------- */
bool SSFNANDFormat(SSFNAND_t *nand, void *portCtx, const SSFNANDGeometry_t *geo,
                   const SSFNANDPartConfig_t *parts, uint8_t partCount)
{
    SSFNANDHdr_t hdr;
    uint16_t total;
    uint16_t b;
    uint8_t kind;
    bool isMarked;
    bool isOK = true;

    SSF_REQUIRE(nand != NULL);
    SSF_REQUIRE(nand->magic != SSF_NAND_MAGIC);
    total = _SSFNANDCheckConfig(geo, parts, partCount);

    _SSFNANDSetup(nand, portCtx, geo, parts, partCount, total);
    for (b = 0; isOK && (b < geo->blockCount); b++)
    {
        isOK = _SSFNANDReadPage(nand, b, 0, &kind, &hdr, &isMarked);
        /* Is the block good from the factory? Then it is erased; one that fails is left */
        if (isOK && (isMarked == false)) (void)SSF_NAND_PORT_ERASE(portCtx, b);
    }
    memset(nand, 0, sizeof(SSFNAND_t));
    return isOK;
}

/* --------------------------------------------------------------------------------------------- */
/* Finds the block of each sector from the start pages; false if a page could not be read.       */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFNANDMountBlocks(SSFNAND_t *nand)
{
    uint64_t best[SSF_NAND_MAX_SECTORS];
    SSFNANDHdr_t hdr;
    SSFNANDHdr_t hdr1;
    uint64_t top = 0;
    uint16_t b;
    uint8_t kind;
    uint8_t kind1;
    bool isMarked;
    bool isAny = false;

    SSF_REQUIRE(nand != NULL);

    for (b = 0; b < nand->geo.blockCount; b++)
    {
        if (_SSFNANDReadPage(nand, b, 0, &kind, &hdr, &isMarked) == false) return false;
        nand->blockState[b] = isMarked ? SSF_NAND_BLOCK_MARKED : SSF_NAND_BLOCK_FREE;
        if (isMarked || (kind == SSF_NAND_PAGE_BLANK)) continue;
        if (_SSFNANDReadPage(nand, b, 1, &kind1, &hdr1, NULL) == false) return false;
        /* Is the first start page lost? */
        if (kind != SSF_NAND_PAGE_START)
        {
            /* Yes, the second says the same, if it is good */
            if (kind1 != SSF_NAND_PAGE_START) continue;
            hdr = hdr1;
        }
        /* Is this the highest sequence so far? Then takes go on after this block */
        if ((isAny == false) || (hdr.sequence > top))
        {
            top = hdr.sequence;
            nand->lastBlock = b;
            isAny = true;
        }
        /* Was the second start page never programmed? Then the take did not end: free */
        if (kind1 == SSF_NAND_PAGE_BLANK) continue;
        /* Has the sector a block of a later take, or of the same one? Then that one stays */
        if ((nand->block[hdr.sector] != SSF_NAND_NONE) && (hdr.sequence <= best[hdr.sector]))
        { continue; }
        if (nand->block[hdr.sector] != SSF_NAND_NONE)
        { nand->blockState[nand->block[hdr.sector]] = SSF_NAND_BLOCK_FREE; }
        nand->block[hdr.sector] = b;
        best[hdr.sector] = hdr.sequence;
        nand->blockState[b] = SSF_NAND_BLOCK_USED;
    }
    nand->sequence = top;
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Mounts the layer from flash, writing nothing; false, and unmounted, if a port read failed.    */
/* --------------------------------------------------------------------------------------------- */
bool SSFNANDMount(SSFNAND_t *nand, void *portCtx, const SSFNANDGeometry_t *geo,
                  const SSFNANDPartConfig_t *parts, uint8_t partCount)
{
    uint16_t total;
    uint8_t i;

    SSF_REQUIRE(nand != NULL);
    SSF_REQUIRE(nand->magic != SSF_NAND_MAGIC);
    total = _SSFNANDCheckConfig(geo, parts, partCount);

    _SSFNANDSetup(nand, portCtx, geo, parts, partCount, total);
    if (_SSFNANDMountBlocks(nand) == false)
    {
        memset(nand, 0, sizeof(SSFNAND_t));
        return false;
    }
    for (i = 0; i < partCount; i++) nand->part[i].magic = SSF_NAND_PART_MAGIC;
    SSF_NAND_THREAD_SYNC_INIT(nand);
    nand->magic = SSF_NAND_MAGIC;
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Unmounts the layer; its partition handles become invalid.                                     */
/* --------------------------------------------------------------------------------------------- */
void SSFNANDUnmount(SSFNAND_t *nand)
{
    SSF_REQUIRE(nand != NULL);
    SSF_REQUIRE(nand->magic == SSF_NAND_MAGIC);

    SSF_NAND_THREAD_SYNC_DEINIT(nand);
    memset(nand, 0, sizeof(SSFNAND_t));
}

/* --------------------------------------------------------------------------------------------- */
/* Returns partition index's handle, the ctx that its upper volume's port passes to the layer.   */
/* --------------------------------------------------------------------------------------------- */
SSFNANDPart_t *SSFNANDGetPart(SSFNAND_t *nand, uint8_t index)
{
    SSF_REQUIRE(nand != NULL);
    SSF_REQUIRE(nand->magic == SSF_NAND_MAGIC);
    SSF_REQUIRE(index < nand->partCount);

    return &nand->part[index];
}

/* --------------------------------------------------------------------------------------------- */
/* Returns the partition handle a port ctx is, after checking it and its mounted layer.          */
/* --------------------------------------------------------------------------------------------- */
static SSFNANDPart_t *_SSFNANDPartFromCtx(void *ctx)
{
    SSFNANDPart_t *part = (SSFNANDPart_t *)ctx;

    SSF_REQUIRE(part != NULL);
    SSF_REQUIRE(part->magic == SSF_NAND_PART_MAGIC);
    SSF_REQUIRE(part->nand != NULL);
    SSF_REQUIRE(part->nand->magic == SSF_NAND_MAGIC);

    return part;
}

/* --------------------------------------------------------------------------------------------- */
/* Erases the next free block that works and programs its start pages; false if none is left.    */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFNANDTake(SSFNAND_t *nand, uint16_t sector, uint16_t *blockOut)
{
    uint16_t tries;
    uint16_t b;

    SSF_REQUIRE((nand != NULL) && (blockOut != NULL) && (sector < nand->sectorCount));

    for (tries = 0; tries < nand->geo.blockCount; tries++)
    {
        b = (uint16_t)((nand->lastBlock + 1u) % nand->geo.blockCount);
        nand->lastBlock = b;
        if (nand->blockState[b] != SSF_NAND_BLOCK_FREE) continue;
        if (SSF_NAND_PORT_ERASE(nand->portCtx, b) == false) continue;
        nand->sequence++;
        /* Did both start pages program? If not the block is passed over */
        if (_SSFNANDWritePage(nand, b, 0, SSF_NAND_KIND_START, sector, 0, NULL, 0) &&
            _SSFNANDWritePage(nand, b, 1, SSF_NAND_KIND_START, sector, 0, NULL, 0))
        {
            nand->blockState[b] = SSF_NAND_BLOCK_USED;
            *blockOut = b;
            return true;
        }
    }
    return false;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns the place for sector's runs: its own, or the one used longest ago, then emptied.      */
/* --------------------------------------------------------------------------------------------- */
static SSFNANDLoaded_t *_SSFNANDSlot(SSFNAND_t *nand, uint16_t sector, bool *isLoadedOut)
{
    SSFNANDLoaded_t *slot;
    uint8_t i;

    SSF_REQUIRE((nand != NULL) && (isLoadedOut != NULL) && (sector < nand->sectorCount));

    slot = &nand->loaded[0];
    *isLoadedOut = false;
    for (i = 0; i < SSF_NAND_LOADED_SECTORS; i++)
    {
        /* Is it the sector's own? */
        if (nand->loaded[i].sector == sector)
        {
            /* Yes, and no other is looked for */
            slot = &nand->loaded[i];
            *isLoadedOut = true;
            break;
        }
        /* Is it unused, or used longer ago than the best so far, which is in use? */
        if ((nand->loaded[i].sector == SSF_NAND_NONE) ||
            ((slot->sector != SSF_NAND_NONE) && (nand->loaded[i].age < slot->age)))
        { slot = &nand->loaded[i]; }
    }
    /* Would the age wrap? Then the ages start again; their order is lost this once */
    if (nand->age == 0xffffu)
    {
        for (i = 0; i < SSF_NAND_LOADED_SECTORS; i++) nand->loaded[i].age = 0;
        nand->age = 0;
    }
    nand->age++;
    slot->age = nand->age;
    if (*isLoadedOut == false)
    {
        slot->sector = sector;
        slot->hasBad = false;
        memset(slot->len, 0, sizeof(slot->len));
    }
    return slot;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns where sector's runs lie, reading its block if not known; NULL if a read failed.       */
/* --------------------------------------------------------------------------------------------- */
static SSFNANDLoaded_t *_SSFNANDLoad(SSFNAND_t *nand, uint16_t sector)
{
    SSFNANDLoaded_t *slot;
    SSFNANDHdr_t hdr;
    uint16_t last = SSF_NAND_START_PAGES - 1u;
    uint16_t p;
    uint8_t kind;
    bool isLoaded;

    SSF_REQUIRE((nand != NULL) && (sector < nand->sectorCount));
    SSF_REQUIRE(nand->block[sector] < nand->geo.blockCount);

    slot = _SSFNANDSlot(nand, sector, &isLoaded);
    if (isLoaded) return slot;
    for (p = SSF_NAND_START_PAGES; p < nand->geo.pagesPerBlock; p++)
    {
        /* Could the port not read? */
        if (_SSFNANDReadPage(nand, nand->block[sector], p, &kind, &hdr, NULL) == false)
        {
            /* Yes, nothing is known of the sector */
            slot->sector = SSF_NAND_NONE;
            return NULL;
        }
        if (kind == SSF_NAND_PAGE_BLANK) continue;
        last = p;
        /* Is it a run of this sector? */
        if ((kind == SSF_NAND_PAGE_DATA) && (hdr.sector == sector))
        {
            /* Yes, its place is kept */
            slot->offset[p] = hdr.offset;
            slot->len[p] = hdr.len;
        }
        else
        {
            /* No, it may have held any bytes of the sector */
            slot->hasBad = true;
        }
    }
    /* Is this the first look at the sector since Mount? Then programs go on after its pages */
    if (nand->next[sector] == 0) nand->next[sector] = (uint16_t)(last + 1u);
    return slot;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns the sector of a partition that holds offset, and where in it, in withinOut.           */
/* --------------------------------------------------------------------------------------------- */
static uint16_t _SSFNANDSplit(const SSFNANDPart_t *part, uint32_t offset, uint32_t *withinOut)
{
    SSF_REQUIRE((part != NULL) && (withinOut != NULL));

    *withinOut = offset % part->sectorSize;
    return (uint16_t)(part->firstSector + (offset / part->sectorSize));
}

/* --------------------------------------------------------------------------------------------- */
/* Copies bytes pos to end of a sector with a block to dataOut; false if one cannot be read.     */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFNANDReadSector(SSFNAND_t *nand, uint16_t sector, uint32_t pos, uint32_t end,
                               uint8_t *dataOut)
{
    SSFNANDLoaded_t *slot;
    SSFNANDHdr_t hdr;
    uint32_t lim;
    uint16_t p;
    uint16_t hit;
    uint8_t kind;

    SSF_REQUIRE((nand != NULL) && (dataOut != NULL) && (sector < nand->sectorCount));
    SSF_REQUIRE((pos < end) && (end <= _SSFNANDSectorSize(nand, sector)));

    slot = _SSFNANDLoad(nand, sector);
    if (slot == NULL) return false;
    while (pos < end)
    {
        /* The last page that holds the byte at pos, and where the bytes of another begin */
        hit = SSF_NAND_NONE;
        lim = end;
        for (p = SSF_NAND_START_PAGES; p < nand->geo.pagesPerBlock; p++)
        {
            if (slot->len[p] == 0) continue;
            /* Does this page hold the byte at pos? */
            if ((slot->offset[p] <= pos) && ((pos - slot->offset[p]) < slot->len[p]))
            {
                /* Yes, it counts over an earlier one, to the end of its run */
                hit = p;
                lim = SSF_MIN(end, slot->offset[p] + slot->len[p]);
            }
            else if ((slot->offset[p] > pos) && (slot->offset[p] < lim))
            {
                /* No, its run begins before the limit so far, which ends there */
                lim = slot->offset[p];
            }
        }
        /* Does no page hold the byte? */
        if (hit == SSF_NAND_NONE)
        {
            /* Yes, it is erased, unless a page that does not read may have held it */
            if (slot->hasBad) return false;
            memset(dataOut, 0xff, lim - pos);
        }
        else
        {
            if (_SSFNANDReadPage(nand, nand->block[sector], hit, &kind, &hdr, NULL) == false)
            { return false; }
            /* Is the page still the run that was found? */
            if ((kind != SSF_NAND_PAGE_DATA) || (hdr.sector != sector) ||
                (hdr.offset != slot->offset[hit]) || (hdr.len != slot->len[hit]))
            {
                /* No, it is lost from now on, and the byte is looked for again */
                slot->len[hit] = 0;
                slot->hasBad = true;
                continue;
            }
            memcpy(dataOut, &nand->buf[SSF_NAND_HEADER_SIZE + (pos - hdr.offset)], lim - pos);
        }
        dataOut += lim - pos;
        pos = lim;
    }
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Port read: copies len bytes at offset to dataOut; returns false if a byte cannot be read.     */
/* --------------------------------------------------------------------------------------------- */
bool SSFNANDRead(void *ctx, uint32_t offset, uint8_t *dataOut, size_t len)
{
    SSFNANDPart_t *part = _SSFNANDPartFromCtx(ctx);
    SSFNAND_t *nand = part->nand;
    uint32_t pos;
    uint32_t n;
    uint16_t sector;
    bool isOK = true;

    SSF_REQUIRE(dataOut != NULL);
    SSF_REQUIRE(len > 0);
    SSF_REQUIRE(((uint64_t)offset + len) <= ((uint64_t)part->sectorCount * part->sectorSize));

    SSF_NAND_THREAD_SYNC_ACQUIRE(nand);
    while (isOK && (len > 0))
    {
        sector = _SSFNANDSplit(part, offset, &pos);
        n = (uint32_t)SSF_MIN(len, (size_t)(part->sectorSize - pos));
        /* Has the sector no block? Then it is erased */
        if (nand->block[sector] == SSF_NAND_NONE) memset(dataOut, 0xff, n);
        else isOK = _SSFNANDReadSector(nand, sector, pos, pos + n, dataOut);
        offset += n;
        dataOut += n;
        len -= n;
    }
    SSF_NAND_THREAD_SYNC_RELEASE(nand);
    return isOK;
}

/* --------------------------------------------------------------------------------------------- */
/* Programs n bytes of data at pos of sector as one page; false if it has no page or it fails.   */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFNANDProgramRun(SSFNAND_t *nand, uint16_t sector, uint32_t pos,
                               const uint8_t *data, uint16_t n)
{
    SSFNANDLoaded_t *slot;
    uint16_t p;
    bool isLoaded;

    SSF_REQUIRE((nand != NULL) && (data != NULL) && (sector < nand->sectorCount));
    SSF_REQUIRE((n >= 1u) && (n <= nand->payloadSize));

    /* Has the sector no block? */
    if (nand->block[sector] == SSF_NAND_NONE)
    {
        /* Yes, it takes one, which holds no run yet */
        if (_SSFNANDTake(nand, sector, &p) == false) return false;
        nand->block[sector] = p;
        nand->next[sector] = SSF_NAND_START_PAGES;
        (void)_SSFNANDSlot(nand, sector, &isLoaded);
    }
    slot = _SSFNANDLoad(nand, sector);
    if (slot == NULL) return false;
    p = nand->next[sector];
    if (p >= nand->geo.pagesPerBlock) return false;
    nand->next[sector]++;
    /* Did the page fail? */
    if (_SSFNANDWritePage(nand, nand->block[sector], p, SSF_NAND_KIND_DATA, sector, pos, data,
                          n) == false)
    {
        /* Yes, it may hold anything: no more programs until the sector is erased */
        nand->next[sector] = nand->geo.pagesPerBlock;
        return false;
    }
    slot->offset[p] = pos;
    slot->len[p] = n;
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Port program: writes len bytes of data at offset, a page at a time; false if one fails.       */
/* --------------------------------------------------------------------------------------------- */
bool SSFNANDProgram(void *ctx, uint32_t offset, const uint8_t *data, size_t len)
{
    SSFNANDPart_t *part = _SSFNANDPartFromCtx(ctx);
    SSFNAND_t *nand = part->nand;
    uint32_t pos;
    uint32_t n;
    uint16_t sector;
    bool isOK = true;

    SSF_REQUIRE(data != NULL);
    SSF_REQUIRE(len > 0);
    SSF_REQUIRE(((uint64_t)offset + len) <= ((uint64_t)part->sectorCount * part->sectorSize));

    SSF_NAND_THREAD_SYNC_ACQUIRE(nand);
    while (isOK && (len > 0))
    {
        sector = _SSFNANDSplit(part, offset, &pos);
        n = SSF_MIN(part->sectorSize - pos, (uint32_t)nand->payloadSize);
        n = (uint32_t)SSF_MIN(len, (size_t)n);
        isOK = _SSFNANDProgramRun(nand, sector, pos, data, (uint16_t)n);
        offset += n;
        data += n;
        len -= n;
    }
    SSF_NAND_THREAD_SYNC_RELEASE(nand);
    return isOK;
}

/* --------------------------------------------------------------------------------------------- */
/* Port erase: gives the sector at offset a new erased block; returns when it is done.           */
/* --------------------------------------------------------------------------------------------- */
bool SSFNANDErase(void *ctx, uint32_t offset)
{
    SSFNANDPart_t *part = _SSFNANDPartFromCtx(ctx);
    SSFNAND_t *nand = part->nand;
    SSFNANDLoaded_t *slot;
    uint32_t pos;
    uint16_t sector;
    uint16_t old;
    uint16_t b = SSF_NAND_NONE;
    bool isLoaded;
    bool isOK;

    SSF_REQUIRE((offset % part->sectorSize) == 0);
    SSF_REQUIRE((offset / part->sectorSize) < part->sectorCount);

    SSF_NAND_THREAD_SYNC_ACQUIRE(nand);
    sector = _SSFNANDSplit(part, offset, &pos);
    isOK = _SSFNANDTake(nand, sector, &b);
    /* Was a block taken? */
    if (isOK)
    {
        /* Yes, the sector is in it, with no run, and its old block is erased and free */
        old = nand->block[sector];
        nand->block[sector] = b;
        nand->next[sector] = SSF_NAND_START_PAGES;
        slot = _SSFNANDSlot(nand, sector, &isLoaded);
        slot->hasBad = false;
        memset(slot->len, 0, sizeof(slot->len));
        if (old != SSF_NAND_NONE)
        {
            (void)SSF_NAND_PORT_ERASE(nand->portCtx, old);
            nand->blockState[old] = SSF_NAND_BLOCK_FREE;
        }
    }
    else
    {
        /* No, a block passed over may name the sector: no programs until it is erased */
        nand->next[sector] = nand->geo.pagesPerBlock;
    }
    SSF_NAND_THREAD_SYNC_RELEASE(nand);
    return isOK;
}
