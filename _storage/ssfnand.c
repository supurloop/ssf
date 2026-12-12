/* --------------------------------------------------------------------------------------------- */
/* Small System Framework                                                                        */
/*                                                                                               */
/* ssfnand.c                                                                                     */
/* Provides a NAND-to-NOR layer: ssffs and ssffsr run on SLC NAND through it, unchanged.       */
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
#include "ssfcrc16.h"
#include "ssfcrc32.h"
#include "ssfnand.h"

#if SSF_NAND_ENABLE_STORAGE_SIM == 1
#include "ssfnandsim.h"
#define SSF_NAND_PORT_READ(ctx, block, page, dataOut, spareOut, eccOut, bitsOut) \
    SSFNANDSimPageRead(ctx, block, page, dataOut, spareOut, eccOut, bitsOut)
#define SSF_NAND_PORT_PROGRAM(ctx, block, page, data, spare) \
    SSFNANDSimPageProgram(ctx, block, page, data, spare)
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
#define SSF_NAND_MAGIC         (0x4e414e4cul)  /* 'NANL' */
#define SSF_NAND_PART_MAGIC    (0x4e415054ul)  /* 'NAPT' */
#define SSF_NAND_NONE          (0xffffu)       /* No block, no page */
#define SSF_NAND_HDR_SIZE      (20u)           /* One page header copy (plan 8.1) */
#define SSF_NAND_MAX_CODEWORDS (16u)

/* Page header kinds and flags (plan 8.1) */
#define SSF_NAND_KIND_COMMIT ((uint8_t)'H')
#define SSF_NAND_KIND_LOG    ((uint8_t)'L')
#define SSF_NAND_FLAG_MORE   (0x01u)       /* The log record continues on the next page */
#define SSF_NAND_FLAG_EMPTY  (0x02u)       /* Commit of an erased sector: no image */
#define SSF_NAND_FLAG_FIRST  (0x04u)       /* First page of a log record */

/* Block states */
#define SSF_NAND_BLOCK_FREE    (0u)        /* Page 0 reads clean erased */
#define SSF_NAND_BLOCK_ACTIVE  (1u)        /* A virtual sector's authoritative block */
#define SSF_NAND_BLOCK_STALE   (2u)        /* Committed, superseded by a higher generation */
#define SSF_NAND_BLOCK_GARBAGE (3u)        /* Anything else: erased before use */
#define SSF_NAND_BLOCK_BAD     (4u)        /* Factory bad mark (DR08): never erased */
#define SSF_NAND_BLOCK_FAILED  (5u)        /* An erase or commit failed this mount (DR07) */

/* Sector flags */
#define SSF_NAND_SECTOR_LOST (0x01u)       /* A used page lost both header copies (ND07) */

/* What a page read holds (readKind) */
#define SSF_NAND_PAGE_CLEAN (0u)           /* Clean erased: all 0xFF, no ECC event */
#define SSF_NAND_PAGE_NOHDR (1u)           /* Used, no header copy decodes */
#define SSF_NAND_PAGE_HDR   (2u)           /* A header decodes; the payload does not read */
#define SSF_NAND_PAGE_GOOD  (3u)           /* A header decodes; the payload reads and checks */

/* --------------------------------------------------------------------------------------------- */
/* Local typedefs                                                                                */
/* --------------------------------------------------------------------------------------------- */

/* A decoded page header */
typedef struct
{
    uint8_t kind;
    uint8_t flags;
    uint16_t sector;
    uint32_t generation;
    uint32_t offset;                   /* Virtual offset (log) or block erase count (commit) */
    uint16_t len;                      /* Payload length (log); 0 (commit) */
    uint32_t crc;                      /* Payload CRC-32 */
} SSFNANDHdr_t;

/* A log record being assembled from its pages, in a mount scan or a program */
typedef struct
{
    uint16_t first;
    uint16_t last;
    uint32_t next;                     /* Virtual offset the next page must continue at */
    bool isPending;
} SSFNANDRec_t;

/* One used page of a mount scan, held until the next used page shows whether it is the last */
typedef struct
{
    SSFNANDHdr_t hdr;
    uint16_t page;
    uint8_t kind;
    bool isHeld;
} SSFNANDHeld_t;

/* --------------------------------------------------------------------------------------------- */
/* Asserts geo and parts describe a layer this build can hold; returns the partitions' total     */
/* sector count.                                                                                 */
/* --------------------------------------------------------------------------------------------- */
static uint16_t _SSFNANDCheckConfig(const SSFNANDGeometry_t *geo,
                                    const SSFNANDPartConfig_t *parts, uint8_t partCount)
{
    uint32_t total = 0;
    uint32_t payload;
    uint32_t image;
    uint8_t i;

    SSF_REQUIRE(geo != NULL);
    SSF_REQUIRE(parts != NULL);
    SSF_REQUIRE((partCount >= 1u) && (partCount <= SSF_NAND_MAX_PARTS));
    SSF_REQUIRE((geo->blockCount >= 2u) && (geo->blockCount <= SSF_NAND_MAX_BLOCKS));
    SSF_REQUIRE((geo->pagesPerBlock >= 3u) &&
                (geo->pagesPerBlock <= SSF_NAND_MAX_PAGES_PER_BLOCK));
    SSF_REQUIRE((geo->codewords >= 1u) && (geo->codewords <= SSF_NAND_MAX_CODEWORDS));
    SSF_REQUIRE((geo->pageSize >= 512u) && (geo->pageSize <= SSF_NAND_MAX_PAGE_SIZE) &&
                ((geo->pageSize % geo->codewords) == 0));
    SSF_REQUIRE((geo->spareSize >= 1u) && (geo->spareSize <= SSF_NAND_MAX_SPARE_SIZE));
    SSF_REQUIRE(geo->bbmOffset < geo->spareSize);

    /* Each sector's image (N03) plus a commit page and at least one log page fit a block */
    payload = (uint32_t)geo->pageSize - (2u * SSF_NAND_HDR_SIZE);
    for (i = 0; i < partCount; i++)
    {
        SSF_REQUIRE(parts[i].sectorCount >= 1u);
        SSF_REQUIRE(parts[i].sectorSize >= 1u);
        SSF_REQUIRE(((uint64_t)parts[i].sectorCount * parts[i].sectorSize) <= UINT32_MAX);
        image = (parts[i].sectorSize / payload) +
                (((parts[i].sectorSize % payload) != 0) ? 1u : 0);
        SSF_REQUIRE(image <= ((uint32_t)geo->pagesPerBlock - 2u));
        total += parts[i].sectorCount;
    }
    SSF_REQUIRE(total <= SSF_NAND_MAX_SECTORS);
    SSF_REQUIRE((total + SSF_NAND_SPARE_BLOCKS) <= geo->blockCount);
    return (uint16_t)total;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns the validated partition behind a port context.                                        */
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
/* Returns the data offset of header copy B: the start of the last codeword (plan 8.1).          */
/* --------------------------------------------------------------------------------------------- */
static uint32_t _SSFNANDCopyB(const SSFNAND_t *nand)
{
    if (nand->geo.codewords == 1u) return (uint32_t)nand->geo.pageSize - SSF_NAND_HDR_SIZE;
    return (uint32_t)nand->geo.pageSize - (nand->geo.pageSize / nand->geo.codewords);
}

/* --------------------------------------------------------------------------------------------- */
/* Returns the data offset of payload byte pos and in *runOut the contiguous bytes from there.   */
/* --------------------------------------------------------------------------------------------- */
static uint32_t _SSFNANDPayloadAt(const SSFNAND_t *nand, uint32_t pos, uint32_t *runOut)
{
    uint32_t b = _SSFNANDCopyB(nand);
    uint32_t r1 = b - SSF_NAND_HDR_SIZE;

    if (pos < r1) { *runOut = r1 - pos; return SSF_NAND_HDR_SIZE + pos; }
    *runOut = nand->payloadSize - pos;
    return b + SSF_NAND_HDR_SIZE + (pos - r1);
}

/* --------------------------------------------------------------------------------------------- */
/* Returns the CRC-32 of the payload of the page in buf.                                         */
/* --------------------------------------------------------------------------------------------- */
static uint32_t _SSFNANDPayloadCRC(const SSFNAND_t *nand, const uint8_t *buf)
{
    uint32_t b = _SSFNANDCopyB(nand);
    uint32_t crc;

    crc = SSFCRC32(&buf[SSF_NAND_HDR_SIZE], b - SSF_NAND_HDR_SIZE, SSF_CRC32_INITIAL);
    return SSFCRC32(&buf[b + SSF_NAND_HDR_SIZE],
                    (uint32_t)nand->geo.pageSize - b - SSF_NAND_HDR_SIZE, crc);
}

/* --------------------------------------------------------------------------------------------- */
/* Writes hdr as a 20-byte header copy to out (LE, CRC-16 over bytes 0..17).                     */
/* --------------------------------------------------------------------------------------------- */
static void _SSFNANDEncodeHdr(const SSFNANDHdr_t *hdr, uint8_t *out)
{
    uint16_t crc;

    out[0] = hdr->kind;
    out[1] = hdr->flags;
    out[2] = (uint8_t)hdr->sector;
    out[3] = (uint8_t)(hdr->sector >> 8);
    out[4] = (uint8_t)hdr->generation;
    out[5] = (uint8_t)(hdr->generation >> 8);
    out[6] = (uint8_t)(hdr->generation >> 16);
    out[7] = (uint8_t)(hdr->generation >> 24);
    out[8] = (uint8_t)hdr->offset;
    out[9] = (uint8_t)(hdr->offset >> 8);
    out[10] = (uint8_t)(hdr->offset >> 16);
    out[11] = (uint8_t)(hdr->offset >> 24);
    out[12] = (uint8_t)hdr->len;
    out[13] = (uint8_t)(hdr->len >> 8);
    out[14] = (uint8_t)hdr->crc;
    out[15] = (uint8_t)(hdr->crc >> 8);
    out[16] = (uint8_t)(hdr->crc >> 16);
    out[17] = (uint8_t)(hdr->crc >> 24);
    crc = SSFCRC16(out, SSF_NAND_HDR_SIZE - 2u, SSF_CRC16_INITIAL);
    out[18] = (uint8_t)crc;
    out[19] = (uint8_t)(crc >> 8);
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if in holds a header copy whose CRC-16 passes, decoded into *hdrOut.             */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFNANDDecodeHdr(const uint8_t *in, SSFNANDHdr_t *hdrOut)
{
    uint16_t crc = SSFCRC16(in, SSF_NAND_HDR_SIZE - 2u, SSF_CRC16_INITIAL);

    if ((in[18] != (uint8_t)crc) || (in[19] != (uint8_t)(crc >> 8))) return false;
    hdrOut->kind = in[0];
    hdrOut->flags = in[1];
    hdrOut->sector = (uint16_t)(in[2] | ((uint16_t)in[3] << 8));
    hdrOut->generation = (uint32_t)in[4] | ((uint32_t)in[5] << 8) | ((uint32_t)in[6] << 16) |
                         ((uint32_t)in[7] << 24);
    hdrOut->offset = (uint32_t)in[8] | ((uint32_t)in[9] << 8) | ((uint32_t)in[10] << 16) |
                     ((uint32_t)in[11] << 24);
    hdrOut->len = (uint16_t)(in[12] | ((uint16_t)in[13] << 8));
    hdrOut->crc = (uint32_t)in[14] | ((uint32_t)in[15] << 8) | ((uint32_t)in[16] << 16) |
                  ((uint32_t)in[17] << 24);
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns what the page in readBuf holds given its ECC result; sets *hdrOut when a header       */
/* copy decodes (ND07: a copy is good on an uncorrectable page too).                             */
/* --------------------------------------------------------------------------------------------- */
static uint8_t _SSFNANDClassify(const SSFNAND_t *nand, SSFNANDEcc_t ecc, SSFNANDHdr_t *hdrOut)
{
    const uint8_t *buf = nand->readBuf;
    uint32_t i;
    uint32_t size = (uint32_t)nand->geo.pageSize + nand->geo.spareSize;

    /* Clean erased only with no ECC event (DR01) */
    if (ecc == SSF_NAND_ECC_OK)
    {
        for (i = 0; (i < size) && (buf[i] == 0xffu); i++) { }
        if (i == size) return SSF_NAND_PAGE_CLEAN;
    }
    if ((_SSFNANDDecodeHdr(buf, hdrOut) == false) &&
        (_SSFNANDDecodeHdr(&buf[_SSFNANDCopyB(nand)], hdrOut) == false))
    { return SSF_NAND_PAGE_NOHDR; }
    if (hdrOut->len > nand->payloadSize) return SSF_NAND_PAGE_NOHDR;
    if (ecc == SSF_NAND_ECC_UNCORRECTABLE) return SSF_NAND_PAGE_HDR;
    if (_SSFNANDPayloadCRC(nand, buf) != hdrOut->crc) return SSF_NAND_PAGE_HDR;
    return SSF_NAND_PAGE_GOOD;
}

/* --------------------------------------------------------------------------------------------- */
/* Reads block/page (data and spare) into readBuf, or finds it there (ND09). Returns false if    */
/* the port read failed, else true with *kindOut and, when a header decodes, *hdrOut.            */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFNANDReadPage(SSFNAND_t *nand, uint16_t block, uint16_t page, uint8_t *kindOut,
                             SSFNANDHdr_t *hdrOut)
{
    SSFNANDEcc_t ecc = SSF_NAND_ECC_UNCORRECTABLE;

    if (nand->isReadValid && (nand->readBlock == block) && (nand->readPage == page))
    {
        *kindOut = nand->readKind;
        if (*kindOut >= SSF_NAND_PAGE_HDR)
        {
            if (_SSFNANDDecodeHdr(nand->readBuf, hdrOut) == false)
            { (void)_SSFNANDDecodeHdr(&nand->readBuf[_SSFNANDCopyB(nand)], hdrOut); }
        }
        return true;
    }
    nand->isReadValid = false;
    if (SSF_NAND_PORT_READ(nand->portCtx, block, page, nand->readBuf,
                           &nand->readBuf[nand->geo.pageSize], &ecc, NULL) == false)
    { return false; }
    SSF_ENSURE((ecc > SSF_NAND_ECC_MIN) && (ecc < SSF_NAND_ECC_MAX));
    *kindOut = _SSFNANDClassify(nand, ecc, hdrOut);
    nand->readBlock = block;
    nand->readPage = page;
    nand->readKind = *kindOut;
    nand->isReadValid = true;
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Builds a page in writeBuf: hdr (its payload CRC set here) in both copies, len bytes of data   */
/* as the payload, the rest 0xFF.                                                                */
/* --------------------------------------------------------------------------------------------- */
static void _SSFNANDBuildPage(SSFNAND_t *nand, SSFNANDHdr_t *hdr, const uint8_t *data,
                              uint32_t len)
{
    uint32_t pos = 0;
    uint32_t at;
    uint32_t run;

    memset(nand->writeBuf, 0xff, nand->geo.pageSize);
    while (pos < len)
    {
        at = _SSFNANDPayloadAt(nand, pos, &run);
        run = SSF_MIN(run, len - pos);
        memcpy(&nand->writeBuf[at], &data[pos], run);
        pos += run;
    }
    hdr->crc = _SSFNANDPayloadCRC(nand, nand->writeBuf);
    _SSFNANDEncodeHdr(hdr, nand->writeBuf);
    _SSFNANDEncodeHdr(hdr, &nand->writeBuf[_SSFNANDCopyB(nand)]);
}

/* --------------------------------------------------------------------------------------------- */
/* Programs writeBuf to block/page whole (spare left 0xFF, DR01, DR08) and reads it back (ND08). */
/* Returns true if the program reported success and the page reads back exactly; *kindOut and   */
/* *hdrOut describe what the page holds either way.                                              */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFNANDWritePage(SSFNAND_t *nand, uint16_t block, uint16_t page, uint8_t *kindOut,
                              SSFNANDHdr_t *hdrOut)
{
    bool isOK;

    nand->isReadValid = false;
    isOK = SSF_NAND_PORT_PROGRAM(nand->portCtx, block, page, nand->writeBuf, NULL);
    if (_SSFNANDReadPage(nand, block, page, kindOut, hdrOut) == false)
    {
        *kindOut = SSF_NAND_PAGE_NOHDR;
        return false;
    }
    return isOK && (*kindOut == SSF_NAND_PAGE_GOOD) &&
           (memcmp(nand->readBuf, nand->writeBuf, nand->geo.pageSize) == 0);
}

/* --------------------------------------------------------------------------------------------- */
/* Returns the sector size of device-wide virtual sector s.                                      */
/* --------------------------------------------------------------------------------------------- */
static uint32_t _SSFNANDSectorSize(const SSFNAND_t *nand, uint16_t s)
{
    uint8_t i;

    for (i = 0; i < nand->partCount; i++)
    {
        if ((s >= nand->part[i].firstSector) &&
            ((s - nand->part[i].firstSector) < nand->part[i].sectorCount))
        { return nand->part[i].sectorSize; }
    }
    SSF_ERROR();
    return 0;
}

/* --------------------------------------------------------------------------------------------- */
/* Forgets the pages of the record being assembled in sector s: they are not indexed (ND06).     */
/* --------------------------------------------------------------------------------------------- */
static void _SSFNANDRecDrop(SSFNAND_t *nand, uint16_t s, SSFNANDRec_t *rec)
{
    uint16_t p;

    if (rec->isPending == false) return;
    for (p = rec->first; p <= rec->last; p++) nand->logLen[s][p] = 0;
    rec->isPending = false;
}

/* --------------------------------------------------------------------------------------------- */
/* Feeds used page page of sector s's active block to the record being assembled. kind and hdr  */
/* say what it holds. At mount (isMount) a last page that is not good is the program a cut       */
/* interrupted and is ignored (U4), and any other page with no header makes the sector LOST      */
/* (ND07); in a program, a page with no header is a failed attempt and is ignored. A record is   */
/* indexed once its last page is fed; pages of a record never finished stay unindexed (ND06).    */
/* --------------------------------------------------------------------------------------------- */
static void _SSFNANDScanPage(SSFNAND_t *nand, uint16_t s, SSFNANDRec_t *rec, uint16_t page,
                             uint8_t kind, const SSFNANDHdr_t *hdr, bool isLast, bool isMount)
{
    SSFNANDSector_t *sec = &nand->sector[s];

    /* A header that is not a log page of this sector and generation counts as none */
    if ((kind >= SSF_NAND_PAGE_HDR) &&
        ((hdr->kind != SSF_NAND_KIND_LOG) || (hdr->sector != s) ||
         (hdr->generation != sec->generation) || (hdr->len == 0) ||
         (((uint64_t)hdr->offset + hdr->len) > _SSFNANDSectorSize(nand, s))))
    { kind = SSF_NAND_PAGE_NOHDR; }

    if (isMount && isLast && (kind != SSF_NAND_PAGE_GOOD))
    {
        _SSFNANDRecDrop(nand, s, rec);
        return;
    }
    if (kind < SSF_NAND_PAGE_HDR)
    {
        if (isMount) sec->flags |= SSF_NAND_SECTOR_LOST;
        _SSFNANDRecDrop(nand, s, rec);
        return;
    }

    /* A first page starts a record; any other page must continue the pending one in place */
    if ((hdr->flags & SSF_NAND_FLAG_FIRST) != 0)
    {
        _SSFNANDRecDrop(nand, s, rec);
        rec->first = page;
        rec->isPending = true;
    }
    else if ((rec->isPending == false) || (page != (rec->last + 1u)) ||
             (hdr->offset != rec->next))
    {
        _SSFNANDRecDrop(nand, s, rec);
        return;
    }
    rec->last = page;
    rec->next = hdr->offset + hdr->len;
    nand->logOffset[s][page] = hdr->offset;
    nand->logLen[s][page] = hdr->len;
    if ((hdr->flags & SSF_NAND_FLAG_MORE) == 0) rec->isPending = false;
}

/* --------------------------------------------------------------------------------------------- */
/* Gives sector s a freshly erased block committed empty with a new generation (plan 8.4):      */
/* the least-erased block that is not active or bad. A block whose erase or commit fails is      */
/* marked failed and the next is tried. Returns false when no block is left.                     */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFNANDAlloc(SSFNAND_t *nand, uint16_t s)
{
    SSFNANDSector_t *sec = &nand->sector[s];
    SSFNANDHdr_t hdr;
    SSFNANDHdr_t rhdr;
    uint16_t b;
    uint16_t best;
    uint8_t kind;

    for (;;)
    {
        best = SSF_NAND_NONE;
        for (b = 0; b < nand->geo.blockCount; b++)
        {
            if ((nand->blockState[b] != SSF_NAND_BLOCK_FREE) &&
                (nand->blockState[b] != SSF_NAND_BLOCK_STALE) &&
                (nand->blockState[b] != SSF_NAND_BLOCK_GARBAGE)) continue;
            if ((best == SSF_NAND_NONE) || (nand->eraseCount[b] < nand->eraseCount[best]))
            { best = b; }
        }
        if (best == SSF_NAND_NONE) return false;

        /* Erase before use: a block whose last erase was cut may read erased (plan 8.4) */
        if (nand->readBlock == best) nand->isReadValid = false;
        if (SSF_NAND_PORT_ERASE(nand->portCtx, best) == false)
        {
            nand->blockState[best] = SSF_NAND_BLOCK_FAILED;
            continue;
        }
        nand->eraseCount[best]++;
        nand->blockState[best] = SSF_NAND_BLOCK_GARBAGE;

        /* Commit: from this page on s reads erased; a new generation per attempt, so a      */
        /* failed commit that landed anyway stays below the one that succeeds (DR05)         */
        memset(&hdr, 0, sizeof(hdr));
        hdr.kind = SSF_NAND_KIND_COMMIT;
        hdr.flags = SSF_NAND_FLAG_EMPTY;
        hdr.sector = s;
        hdr.generation = sec->nextGeneration;
        hdr.offset = nand->eraseCount[best];
        sec->nextGeneration++;
        _SSFNANDBuildPage(nand, &hdr, NULL, 0);
        if (_SSFNANDWritePage(nand, best, 0, &kind, &rhdr) == false)
        {
            nand->blockState[best] = SSF_NAND_BLOCK_FAILED;
            continue;
        }

        /* The new block is authoritative: the old one is stale */
        if (sec->block != SSF_NAND_NONE) nand->blockState[sec->block] = SSF_NAND_BLOCK_STALE;
        nand->blockState[best] = SSF_NAND_BLOCK_ACTIVE;
        nand->blockSector[best] = s;
        sec->block = best;
        sec->generation = hdr.generation;
        sec->commitPage = 0;
        sec->nextPage = 1;
        sec->flags = 0;
        memset(nand->logLen[s], 0, sizeof(nand->logLen[s]));
        return true;
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Reads sector s's active block's log into the RAM index (ND05, plan 8.3). Returns false if a   */
/* port read failed.                                                                             */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFNANDScanLog(SSFNAND_t *nand, uint16_t s)
{
    SSFNANDSector_t *sec = &nand->sector[s];
    SSFNANDRec_t rec;
    SSFNANDHeld_t held;
    SSFNANDHdr_t hdr;
    uint16_t p;
    uint8_t kind;

    memset(&rec, 0, sizeof(rec));
    memset(&held, 0, sizeof(held));
    for (p = (uint16_t)(sec->commitPage + 1u); p < nand->geo.pagesPerBlock; p++)
    {
        if (_SSFNANDReadPage(nand, sec->block, p, &kind, &hdr) == false) return false;
        if (kind == SSF_NAND_PAGE_CLEAN) continue;
        if (held.isHeld)
        { _SSFNANDScanPage(nand, s, &rec, held.page, held.kind, &held.hdr, false, true); }
        held.hdr = hdr;
        held.page = p;
        held.kind = kind;
        held.isHeld = true;
    }

    /* The next free page is the one after the highest used page (DR02) */
    if (held.isHeld)
    {
        _SSFNANDScanPage(nand, s, &rec, held.page, held.kind, &held.hdr, true, true);
        sec->nextPage = (uint16_t)(held.page + 1u);
    }
    else sec->nextPage = (uint16_t)(sec->commitPage + 1u);
    _SSFNANDRecDrop(nand, s, &rec);
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Copies bytes [a, e) of the record on page page of sector s (virtual offset off) to dst.       */
/* Returns false if the page does not read good now.                                             */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFNANDCopyOut(SSFNAND_t *nand, uint16_t s, uint16_t page, uint32_t off,
                            uint32_t a, uint32_t e, uint8_t *dst)
{
    SSFNANDHdr_t hdr;
    uint32_t pos = a - off;
    uint32_t at;
    uint32_t run;
    uint8_t kind;

    if (_SSFNANDReadPage(nand, nand->sector[s].block, page, &kind, &hdr) == false) return false;
    if ((kind != SSF_NAND_PAGE_GOOD) || (hdr.offset != off) ||
        (hdr.len != nand->logLen[s][page])) return false;
    while (a < e)
    {
        at = _SSFNANDPayloadAt(nand, pos, &run);
        run = SSF_MIN(run, e - a);
        memcpy(dst, &nand->readBuf[at], run);
        dst += run;
        pos += run;
        a += run;
    }
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Reads bytes [w0, w0 + n) of sector s into out: each from the record covering it, else 0xFF. A */
/* record page that does not read is replaced by an identical copy (an ND08 retry). Returns      */
/* false if a covered byte cannot be read, or the sector is LOST and a byte is not covered.      */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFNANDReadSector(SSFNAND_t *nand, uint16_t s, uint32_t w0, uint8_t *out, uint32_t n)
{
    SSFNANDSector_t *sec = &nand->sector[s];
    uint32_t covered = 0;
    uint32_t off;
    uint32_t a;
    uint32_t e;
    uint16_t len;
    uint16_t p;
    uint16_t q;

    memset(out, 0xff, n);
    if (sec->block == SSF_NAND_NONE) return true;
    for (p = (uint16_t)(sec->commitPage + 1u); p < sec->nextPage; p++)
    {
        len = nand->logLen[s][p];
        off = nand->logOffset[s][p];
        if ((len == 0) || (off >= (w0 + n)) || ((off + len) <= w0)) continue;

        /* An earlier copy of the same record already served these bytes */
        for (q = (uint16_t)(sec->commitPage + 1u); q < p; q++)
        { if ((nand->logLen[s][q] == len) && (nand->logOffset[s][q] == off)) break; }
        if (q < p) continue;

        a = SSF_MAX(off, w0);
        e = SSF_MIN(off + len, w0 + n);
        for (q = p; q < sec->nextPage; q++)
        {
            if ((nand->logLen[s][q] == len) && (nand->logOffset[s][q] == off) &&
                _SSFNANDCopyOut(nand, s, q, off, a, e, &out[a - w0])) break;
        }
        if (q >= sec->nextPage) return false;
        covered += e - a;
    }
    return ((sec->flags & SSF_NAND_SECTOR_LOST) == 0) || (covered == n);
}

/* --------------------------------------------------------------------------------------------- */
/* Writes len bytes of data at byte within of sector s as one log record (plan 8.5). Returns    */
/* true once every page of one copy is programmed and verified (U1, ND08).                       */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFNANDProgramBody(SSFNAND_t *nand, uint16_t s, uint32_t within, const uint8_t *data,
                                uint32_t len)
{
    SSFNANDSector_t *sec = &nand->sector[s];
    SSFNANDRec_t rec;
    SSFNANDHdr_t hdr;
    SSFNANDHdr_t rhdr;
    uint32_t pages = (len + nand->payloadSize - 1u) / nand->payloadSize;
    uint32_t seg = 0;
    uint32_t at;
    uint16_t page;
    uint8_t kind;
    bool isOK;

    if ((sec->block == SSF_NAND_NONE) && (_SSFNANDAlloc(nand, s) == false)) return false;

    /* A failed page stays used; the record restarts at the next page (ND08, DR07) */
    memset(&rec, 0, sizeof(rec));
    page = sec->nextPage;
    while (seg < pages)
    {
        /* N03 compacts when the log is full; until then the program fails */
        if ((seg == 0) && (((uint32_t)page + pages) > nand->geo.pagesPerBlock)) break;
        at = seg * nand->payloadSize;
        memset(&hdr, 0, sizeof(hdr));
        hdr.kind = SSF_NAND_KIND_LOG;
        hdr.flags = (uint8_t)(((seg == 0) ? SSF_NAND_FLAG_FIRST : 0) |
                              (((seg + 1u) < pages) ? SSF_NAND_FLAG_MORE : 0));
        hdr.sector = s;
        hdr.generation = sec->generation;
        hdr.offset = within + at;
        hdr.len = (uint16_t)SSF_MIN((uint32_t)nand->payloadSize, len - at);
        _SSFNANDBuildPage(nand, &hdr, &data[at], hdr.len);
        isOK = _SSFNANDWritePage(nand, sec->block, page, &kind, &rhdr);

        /* Index what the page holds as the next mount would see it */
        _SSFNANDScanPage(nand, s, &rec, page, kind, &rhdr, false, false);
        page++;
        sec->nextPage = page;
        seg = isOK ? (seg + 1u) : 0;
    }
    _SSFNANDRecDrop(nand, s, &rec);
    return seg == pages;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if bytes [within, within + len) of sector s overlap no indexed record.           */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFNANDIsUnwritten(const SSFNAND_t *nand, uint16_t s, uint32_t within, uint32_t len)
{
    const SSFNANDSector_t *sec = &nand->sector[s];
    uint16_t p;

    if (sec->block == SSF_NAND_NONE) return true;
    for (p = (uint16_t)(sec->commitPage + 1u); p < sec->nextPage; p++)
    {
        if ((nand->logLen[s][p] != 0) && (nand->logOffset[s][p] < (within + len)) &&
            ((nand->logOffset[s][p] + nand->logLen[s][p]) > within)) return false;
    }
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Sets up nand's geometry and partitions; nand must be zeroed.                                  */
/* --------------------------------------------------------------------------------------------- */
static void _SSFNANDSetup(SSFNAND_t *nand, void *portCtx, const SSFNANDGeometry_t *geo,
                          const SSFNANDPartConfig_t *parts, uint8_t partCount, uint16_t total)
{
    uint16_t first = 0;
    uint8_t i;

    nand->portCtx = portCtx;
    nand->geo = *geo;
    nand->payloadSize = (uint16_t)(geo->pageSize - (2u * SSF_NAND_HDR_SIZE));
    nand->sectorCount = total;
    nand->partCount = partCount;
    for (i = 0; i < partCount; i++)
    {
        nand->part[i].nand = nand;
        nand->part[i].sectorSize = parts[i].sectorSize;
        nand->part[i].firstSector = first;
        nand->part[i].sectorCount = parts[i].sectorCount;
        nand->part[i].imagePages = (uint16_t)((parts[i].sectorSize / nand->payloadSize) +
                                              (((parts[i].sectorSize % nand->payloadSize) != 0) ?
                                               1u : 0));
        first = (uint16_t)(first + parts[i].sectorCount);
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Erases every block of the device except factory bad ones (ND14); nand must not be mounted    */
/* and is left unmounted. Returns false if the good blocks do not hold every virtual sector     */
/* plus SSF_NAND_SPARE_BLOCKS (ND10), or a port read or erase failed.                            */
/* --------------------------------------------------------------------------------------------- */
bool SSFNANDFormat(SSFNAND_t *nand, void *portCtx, const SSFNANDGeometry_t *geo,
                   const SSFNANDPartConfig_t *parts, uint8_t partCount)
{
    SSFNANDEcc_t ecc;
    uint16_t total;
    uint16_t good = 0;
    uint16_t b;
    bool isOK = true;

    SSF_REQUIRE(nand != NULL);
    SSF_REQUIRE(nand->magic != SSF_NAND_MAGIC);
    total = _SSFNANDCheckConfig(geo, parts, partCount);

    memset(nand, 0, sizeof(SSFNAND_t));
    _SSFNANDSetup(nand, portCtx, geo, parts, partCount, total);

    /* Find the factory bad blocks (DR08) and check the reserve before erasing anything */
    for (b = 0; isOK && (b < geo->blockCount); b++)
    {
        isOK = SSF_NAND_PORT_READ(portCtx, b, 0, nand->readBuf, &nand->readBuf[geo->pageSize],
                                  &ecc, NULL);
        if (isOK && (nand->readBuf[geo->pageSize + geo->bbmOffset] == 0xffu))
        {
            nand->blockState[b] = SSF_NAND_BLOCK_FREE;
            good++;
        }
        else nand->blockState[b] = SSF_NAND_BLOCK_BAD;
    }
    if (isOK && (good < ((uint32_t)total + SSF_NAND_SPARE_BLOCKS))) isOK = false;
    for (b = 0; isOK && (b < geo->blockCount); b++)
    {
        if (nand->blockState[b] == SSF_NAND_BLOCK_BAD) continue;
        isOK = SSF_NAND_PORT_ERASE(portCtx, b);
    }
    memset(nand, 0, sizeof(SSFNAND_t));
    return isOK;
}

/* --------------------------------------------------------------------------------------------- */
/* Mounts the layer on the device behind portCtx: reads page 0 of every block and the log of     */
/* each active block, writes nothing (DR03, plan 8.3). Returns false if a port read failed,      */
/* leaving nand unmounted.                                                                       */
/* --------------------------------------------------------------------------------------------- */
bool SSFNANDMount(SSFNAND_t *nand, void *portCtx, const SSFNANDGeometry_t *geo,
                  const SSFNANDPartConfig_t *parts, uint8_t partCount)
{
    SSFNANDSector_t *sec;
    SSFNANDHdr_t hdr;
    uint16_t total;
    uint16_t b;
    uint16_t s;
    uint8_t kind;
    uint8_t i;

    SSF_REQUIRE(nand != NULL);
    SSF_REQUIRE(nand->magic != SSF_NAND_MAGIC);
    total = _SSFNANDCheckConfig(geo, parts, partCount);

    memset(nand, 0, sizeof(SSFNAND_t));
    _SSFNANDSetup(nand, portCtx, geo, parts, partCount, total);
    for (s = 0; s < total; s++)
    {
        nand->sector[s].block = SSF_NAND_NONE;
        nand->sector[s].nextGeneration = 1u;
    }

    /* Page 0 of each block: bad, free, a committed empty sector, or garbage */
    for (b = 0; b < geo->blockCount; b++)
    {
        nand->blockSector[b] = SSF_NAND_NONE;
        if (_SSFNANDReadPage(nand, b, 0, &kind, &hdr) == false)
        {
            memset(nand, 0, sizeof(SSFNAND_t));
            return false;
        }
        if (nand->readBuf[geo->pageSize + geo->bbmOffset] != 0xffu)
        { nand->blockState[b] = SSF_NAND_BLOCK_BAD; continue; }
        if (kind == SSF_NAND_PAGE_CLEAN) { nand->blockState[b] = SSF_NAND_BLOCK_FREE; continue; }
        if ((kind != SSF_NAND_PAGE_GOOD) || (hdr.kind != SSF_NAND_KIND_COMMIT) ||
            ((hdr.flags & SSF_NAND_FLAG_EMPTY) == 0) || (hdr.sector >= total) || (hdr.len != 0))
        { nand->blockState[b] = SSF_NAND_BLOCK_GARBAGE; continue; }

        /* A commit: the highest generation per sector is active, the rest stale (DR05) */
        nand->eraseCount[b] = hdr.offset;
        nand->blockSector[b] = hdr.sector;
        nand->blockState[b] = SSF_NAND_BLOCK_STALE;
        sec = &nand->sector[hdr.sector];
        if (hdr.generation >= sec->nextGeneration) sec->nextGeneration = hdr.generation + 1u;
        if ((sec->block == SSF_NAND_NONE) || (hdr.generation > sec->generation))
        {
            if (sec->block != SSF_NAND_NONE) nand->blockState[sec->block] = SSF_NAND_BLOCK_STALE;
            nand->blockState[b] = SSF_NAND_BLOCK_ACTIVE;
            sec->block = b;
            sec->generation = hdr.generation;
            sec->commitPage = 0;
        }
    }

    /* Each active block's log */
    for (s = 0; s < total; s++)
    {
        if (nand->sector[s].block == SSF_NAND_NONE) continue;
        if (_SSFNANDScanLog(nand, s) == false)
        {
            memset(nand, 0, sizeof(SSFNAND_t));
            return false;
        }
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
/* Returns partition index's handle: the ctx its upper volume's port passes to SSFNANDRead,      */
/* SSFNANDProgram, SSFNANDEraseStart and SSFNANDIsBusy.                                          */
/* --------------------------------------------------------------------------------------------- */
SSFNANDPart_t *SSFNANDGetPart(SSFNAND_t *nand, uint8_t index)
{
    SSF_REQUIRE(nand != NULL);
    SSF_REQUIRE(nand->magic == SSF_NAND_MAGIC);
    SSF_REQUIRE(index < nand->partCount);

    return &nand->part[index];
}

/* --------------------------------------------------------------------------------------------- */
/* Port read: copies len bytes at partition offset offset to dataOut. Returns false if a byte    */
/* cannot be read (U5).                                                                          */
/* --------------------------------------------------------------------------------------------- */
bool SSFNANDRead(void *ctx, uint32_t offset, uint8_t *dataOut, size_t len)
{
    SSFNANDPart_t *part = _SSFNANDPartFromCtx(ctx);
    SSFNAND_t *nand = part->nand;
    uint32_t within;
    uint32_t n;
    bool isOK = true;

    SSF_REQUIRE(dataOut != NULL);
    SSF_REQUIRE(len > 0);
    SSF_REQUIRE(((uint64_t)offset + len) <= ((uint64_t)part->sectorCount * part->sectorSize));

    SSF_NAND_THREAD_SYNC_ACQUIRE(nand);
    while (isOK && (len > 0))
    {
        within = offset % part->sectorSize;
        n = (uint32_t)SSF_MIN(len, (size_t)(part->sectorSize - within));
        isOK = _SSFNANDReadSector(nand,
                                  (uint16_t)(part->firstSector + (offset / part->sectorSize)),
                                  within, dataOut, n);
        offset += n;
        dataOut += n;
        len -= n;
    }
    SSF_NAND_THREAD_SYNC_RELEASE(nand);
    return isOK;
}

/* --------------------------------------------------------------------------------------------- */
/* Port program: writes len bytes of data at partition offset offset, inside one sector, over   */
/* bytes not programmed since its last erase (U2). Returns true once on NAND and verified (U1).  */
/* --------------------------------------------------------------------------------------------- */
bool SSFNANDProgram(void *ctx, uint32_t offset, const uint8_t *data, size_t len)
{
    SSFNANDPart_t *part = _SSFNANDPartFromCtx(ctx);
    SSFNAND_t *nand = part->nand;
    uint16_t s;
    uint32_t within;
    bool isOK;

    SSF_REQUIRE(data != NULL);
    SSF_REQUIRE(len > 0);
    SSF_REQUIRE(((uint64_t)offset + len) <= ((uint64_t)part->sectorCount * part->sectorSize));
    within = offset % part->sectorSize;
    SSF_REQUIRE(((uint64_t)within + len) <= part->sectorSize);
    s = (uint16_t)(part->firstSector + (offset / part->sectorSize));

    /* Checked unlocked: only this partition's volume, under its own lock, changes sector s */
    SSF_REQUIRE(_SSFNANDIsUnwritten(nand, s, within, (uint32_t)len));

    SSF_NAND_THREAD_SYNC_ACQUIRE(nand);
    isOK = _SSFNANDProgramBody(nand, s, within, data, (uint32_t)len);
    SSF_NAND_THREAD_SYNC_RELEASE(nand);
    return isOK;
}

/* --------------------------------------------------------------------------------------------- */
/* Port erase start: erases the sector at partition offset offset (a sector start) by giving it  */
/* a fresh block committed empty (plan 8.5); done on return. A sector with no block, or none    */
/* but its commit page used, costs nothing. Returns false if no block could be committed.        */
/* --------------------------------------------------------------------------------------------- */
bool SSFNANDEraseStart(void *ctx, uint32_t offset)
{
    SSFNANDPart_t *part = _SSFNANDPartFromCtx(ctx);
    SSFNAND_t *nand = part->nand;
    SSFNANDSector_t *sec;
    uint16_t s;
    bool isOK = true;

    SSF_REQUIRE((offset % part->sectorSize) == 0);
    SSF_REQUIRE((offset / part->sectorSize) < part->sectorCount);
    s = (uint16_t)(part->firstSector + (offset / part->sectorSize));
    sec = &nand->sector[s];

    /* Only a block with no used log page is skipped: a page ignored at mount (a cut) must    */
    /* not end up below later records, where the next mount would make the sector LOST       */
    SSF_NAND_THREAD_SYNC_ACQUIRE(nand);
    if ((sec->block != SSF_NAND_NONE) &&
        ((sec->nextPage > (sec->commitPage + 1u)) ||
         ((sec->flags & SSF_NAND_SECTOR_LOST) != 0)))
    { isOK = _SSFNANDAlloc(nand, s); }
    SSF_NAND_THREAD_SYNC_RELEASE(nand);
    return isOK;
}

/* --------------------------------------------------------------------------------------------- */
/* Port busy check: always false, as SSFNANDEraseStart completes the erase (plan 8.5).           */
/* --------------------------------------------------------------------------------------------- */
bool SSFNANDIsBusy(void *ctx)
{
    (void)_SSFNANDPartFromCtx(ctx);
    return false;
}
