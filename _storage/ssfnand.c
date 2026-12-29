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
#define SSF_NAND_MAGIC         (0x4e414e4dul)  /* 'NANM' */
#define SSF_NAND_PART_MAGIC    (0x4e415054ul)  /* 'NAPT' */
#define SSF_NAND_NONE          (0xffffu)       /* No block, no page, no sector */
#define SSF_NAND_READ_TRIES    (2u)            /* Reads of a page before it is uncorrectable */
#define SSF_NAND_HDR_SIZE      (30u)           /* One page header copy */
#define SSF_NAND_MAX_CODEWORDS (16u)

/* A map block: SSF_NAND_MAP_START copies of commit 0, then SSF_NAND_MAP_NEXT of each later one. */
/* Each copy is verified before the next is written. A map with two copies that read is whole:   */
/* one alone may be a page that a cut left, whose firm copy before it decayed. With its last     */
/* seen, at least three are sound: neither a cut nor a page lost to decay takes it back          */
#define SSF_NAND_MAP_START     (4u)
#define SSF_NAND_MAP_NEXT      (2u)
#define SSF_NAND_MAP_ENTRY     (5u)            /* Bytes a map has for each sector */
#define SSF_NAND_VEC_ENTRY     (2u)            /* Bytes a log page has for each sector */
#define SSF_NAND_MARK_FLIPS    (3u)            /* Most bits clear in a mark that are flips */
#define SSF_NAND_COUNT_MAX     (0xfff00000ul)  /* No write from here: no epoch or sequence wraps */

/* Page header kinds and flags */
#define SSF_NAND_KIND_MAP      ((uint8_t)'M')
#define SSF_NAND_KIND_IMAGE    ((uint8_t)'I')
#define SSF_NAND_KIND_LOG      ((uint8_t)'L')
#define SSF_NAND_FLAG_HOLES    (0x01u)         /* Image page: its 0xFF bytes may be lost data */
#define SSF_NAND_FLAG_LAST     (0x02u)         /* Last page of a log record */

/* Block states; the first two are free to use */
#define SSF_NAND_BLOCK_FREE    (0u)            /* Nothing needs it: erased before use */
#define SSF_NAND_BLOCK_ERASED  (1u)            /* Erased this mount, not yet used */
#define SSF_NAND_BLOCK_ACTIVE  (2u)            /* A virtual sector's block */
#define SSF_NAND_BLOCK_MAP     (3u)            /* The map block */
#define SSF_NAND_BLOCK_HELD    (4u)            /* A map this mount saw may need it: kept until */
                                               /* this session's own map is on NAND            */
#define SSF_NAND_BLOCK_FAILED  (5u)            /* An erase or program failed */
#define SSF_NAND_BLOCK_BAD     (6u)            /* Factory bad mark: never erased */
#define SSF_NAND_BLOCK_OTHER   (7u)            /* In Mount: it starts with a map not looked at */
#define SSF_NAND_BLOCK_GONE      (8u)          /* Mount: as OTHER, and failed */

/* Sector flags; the map holds the first two */
#define SSF_NAND_SECTOR_OPEN     (0x01u)       /* Written this session: takes log pages */
#define SSF_NAND_SECTOR_NOIMAGE  (0x02u)       /* Its block has no image: the log is at page 0 */
#define SSF_NAND_SECTOR_LOST     (0x04u)       /* A log page lost both header copies */
#define SSF_NAND_SECTOR_SCRUB    (0x08u)       /* A read corrected bits at the threshold */
#define SSF_NAND_SECTOR_FAILED   (0x20u)       /* A page of its block failed: the block is    */
                                               /* retired when the sector moves               */
#define SSF_NAND_SECTOR_SCRUBBED (0x10u)       /* The task rewrote it for a scrub: not again    */
                                               /* until the patrol next begins on it            */

/* What a page read holds (readKind) */
#define SSF_NAND_PAGE_CLEAN (0u)               /* Erased: all 0xFF, corrected or not */
#define SSF_NAND_PAGE_NOHDR (1u)               /* Used, no header copy decodes */
#define SSF_NAND_PAGE_HDR   (2u)               /* A header decodes; the payload does not read */
#define SSF_NAND_PAGE_GOOD  (3u)               /* A header decodes; the payload checks */

/* --------------------------------------------------------------------------------------------- */
/* Local typedefs                                                                                */
/* --------------------------------------------------------------------------------------------- */

/* A decoded page header */
typedef struct
{
    uint8_t kind;
    uint8_t flags;
    uint16_t sector;                   /* Map: commit number, 0 the first of its block */
    uint32_t epoch;                    /* Map: its own. Data: of the map to name its block first */
    uint16_t commit;                   /* Data: the commit of that map to do so */
    uint16_t len;                      /* Payload bytes used */
    uint32_t offset;                   /* Data: offset in the sector. Map: no older one than of  */
                                       /* this epoch counts any more                             */
    uint32_t sequence;                 /* Of the page's program, over the whole device */
    uint32_t eraseCount;               /* Of the page's block */
    uint32_t crc;                      /* Payload CRC-32 */
} SSFNANDHdr_t;

/* A change to one sector's map entry */
typedef struct
{
    uint16_t sector;                   /* SSF_NAND_NONE: no change */
    uint16_t block;
    uint16_t ext;
    uint8_t flags;
} SSFNANDChange_t;

/* What the first pages of a block show */
typedef struct
{
    SSFNANDHdr_t hdr;                  /* Of the last map page that has one, or of page 0 */
    bool isMap;
    bool isData;
    bool isWhole;                      /* A map with two copies that read */
    bool isSure;                       /* A map with its last copy: no older one counts */
    bool isMarked;                     /* More bits clear in its bad mark than flips */
} SSFNANDLook_t;

/* --------------------------------------------------------------------------------------------- */
/* Returns the payload bytes a map takes.                                                        */
/* --------------------------------------------------------------------------------------------- */
static uint32_t _SSFNANDMapSize(uint32_t blockCount, uint32_t sectorCount)
{
    return ((blockCount + 7u) / 8u) + (SSF_NAND_MAP_ENTRY * sectorCount);
}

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
    /* 1..SSF_NAND_MAX_PARTS, as one test: no compare that a type's range decides */
    SSF_REQUIRE(((uint32_t)partCount - 1u) < SSF_NAND_MAX_PARTS);
    SSF_REQUIRE((geo->blockCount >= 2u) && (geo->blockCount <= SSF_NAND_MAX_BLOCKS));
    SSF_REQUIRE((geo->pagesPerBlock >= SSF_NAND_MAP_START) &&
                (geo->pagesPerBlock <= SSF_NAND_MAX_PAGES_PER_BLOCK));
    SSF_REQUIRE((geo->codewords >= 1u) && (geo->codewords <= SSF_NAND_MAX_CODEWORDS));
    SSF_REQUIRE((geo->pageSize >= 512u) && (geo->pageSize <= SSF_NAND_MAX_PAGE_SIZE) &&
                ((geo->pageSize % geo->codewords) == 0));
    SSF_REQUIRE((geo->spareSize >= 1u) && (geo->spareSize <= SSF_NAND_MAX_SPARE_SIZE));
    SSF_REQUIRE(geo->bbmOffset < geo->spareSize);
    for (i = 0; i < partCount; i++)
    {
        SSF_REQUIRE(parts[i].sectorCount >= 1u);
        total += parts[i].sectorCount;
    }
    SSF_REQUIRE(total <= SSF_NAND_MAX_SECTORS);
    SSF_REQUIRE((total + SSF_NAND_SPARE_BLOCKS) <= geo->blockCount);

    /* The map fits a page, and a log page has room beside every sector's page count */
    payload = (uint32_t)geo->pageSize - (2u * SSF_NAND_HDR_SIZE);
    SSF_REQUIRE(_SSFNANDMapSize(geo->blockCount, total) <= payload);
    SSF_REQUIRE((SSF_NAND_VEC_ENTRY * total) < payload);
    payload -= SSF_NAND_VEC_ENTRY * total;

    /* Each sector's image plus at least one log page fit a block */
    for (i = 0; i < partCount; i++)
    {
        SSF_REQUIRE(parts[i].sectorSize >= 1u);
        SSF_REQUIRE(((uint64_t)parts[i].sectorCount * parts[i].sectorSize) <= UINT32_MAX);
        image = (parts[i].sectorSize / payload) +
                (((parts[i].sectorSize % payload) != 0) ? 1u : 0);
        SSF_REQUIRE(image <= ((uint32_t)geo->pagesPerBlock - 1u));
    }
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
/* Returns the partition holding device-wide virtual sector s.                                   */
/* --------------------------------------------------------------------------------------------- */
static const SSFNANDPart_t *_SSFNANDPartOf(const SSFNAND_t *nand, uint16_t s)
{
    uint8_t i;

    SSF_REQUIRE((nand != NULL) && (s < nand->sectorCount));

    for (i = 0; i < nand->partCount; i++)
    {
        if ((s >= nand->part[i].firstSector) &&
            ((s - nand->part[i].firstSector) < nand->part[i].sectorCount))
        { return &nand->part[i]; }
    }
    SSF_ERROR();
    return NULL;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns the data offset of header copy B: the start of the last codeword.                     */
/* --------------------------------------------------------------------------------------------- */
static uint32_t _SSFNANDCopyB(const SSFNAND_t *nand)
{
    SSF_REQUIRE(nand != NULL);

    if (nand->geo.codewords == 1u) return (uint32_t)nand->geo.pageSize - SSF_NAND_HDR_SIZE;
    return (uint32_t)nand->geo.pageSize - (nand->geo.pageSize / nand->geo.codewords);
}

/* --------------------------------------------------------------------------------------------- */
/* Returns the first log page of sector s's block.                                               */
/* --------------------------------------------------------------------------------------------- */
static uint16_t _SSFNANDLogStart(const SSFNAND_t *nand, uint16_t s)
{
    SSF_REQUIRE((nand != NULL) && (s < nand->sectorCount));

    if ((nand->sector[s].flags & SSF_NAND_SECTOR_NOIMAGE) != 0) return 0;
    return _SSFNANDPartOf(nand, s)->imagePages;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns the offset in a page of payload byte pos and in *runOut the contiguous bytes from     */
/* there. The payload is the page less its two header copies.                                    */
/* --------------------------------------------------------------------------------------------- */
static uint32_t _SSFNANDPayloadAt(const SSFNAND_t *nand, uint32_t pos, uint32_t *runOut)
{
    uint32_t b;
    uint32_t r1;

    SSF_REQUIRE((nand != NULL) && (runOut != NULL));
    SSF_REQUIRE(pos < ((uint32_t)nand->geo.pageSize - (2u * SSF_NAND_HDR_SIZE)));

    b = _SSFNANDCopyB(nand);
    r1 = b - SSF_NAND_HDR_SIZE;

    if (pos < r1) { *runOut = r1 - pos; return SSF_NAND_HDR_SIZE + pos; }
    *runOut = nand->geo.pageSize - (SSF_NAND_HDR_SIZE + SSF_NAND_HDR_SIZE + pos);
    return SSF_NAND_HDR_SIZE + SSF_NAND_HDR_SIZE + pos;
}

/* --------------------------------------------------------------------------------------------- */
/* Copies len payload bytes at pos of the page in buf to out.                                    */
/* --------------------------------------------------------------------------------------------- */
static void _SSFNANDPayloadGet(const SSFNAND_t *nand, const uint8_t *buf, uint32_t pos,
                               uint8_t *out, uint32_t len)
{
    uint32_t run;
    uint32_t at;

    SSF_REQUIRE((nand != NULL) && (buf != NULL) && (out != NULL));
    SSF_REQUIRE((pos + len) <= ((uint32_t)nand->geo.pageSize - (2u * SSF_NAND_HDR_SIZE)));

    while (len > 0)
    {
        at = _SSFNANDPayloadAt(nand, pos, &run);
        run = SSF_MIN(run, len);
        memcpy(out, &buf[at], run);
        out += run;
        pos += run;
        len -= run;
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Copies len bytes of in to payload byte pos of the page in writeBuf.                           */
/* --------------------------------------------------------------------------------------------- */
static void _SSFNANDPayloadPut(SSFNAND_t *nand, uint32_t pos, const uint8_t *in, uint32_t len)
{
    uint32_t run;
    uint32_t at;

    SSF_REQUIRE((nand != NULL) && (in != NULL));
    SSF_REQUIRE((pos + len) <= ((uint32_t)nand->geo.pageSize - (2u * SSF_NAND_HDR_SIZE)));

    while (len > 0)
    {
        at = _SSFNANDPayloadAt(nand, pos, &run);
        run = SSF_MIN(run, len);
        memcpy(&nand->writeBuf[at], in, run);
        in += run;
        pos += run;
        len -= run;
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Moves the n sector bytes at the start of writeBuf to their place in the page, the rest 0xFF.  */
/* --------------------------------------------------------------------------------------------- */
static void _SSFNANDPayloadSpread(SSFNAND_t *nand, uint32_t n)
{
    uint32_t vec;
    uint32_t b;
    uint32_t r1;
    uint32_t run;
    uint32_t end;

    SSF_REQUIRE((nand != NULL) && (n <= nand->payloadSize));

    vec = SSF_NAND_VEC_ENTRY * nand->sectorCount;
    b = _SSFNANDCopyB(nand);
    r1 = b - (SSF_NAND_HDR_SIZE + vec);
    run = SSF_MIN(n, r1);
    end = b + SSF_NAND_HDR_SIZE + (n - run);

    /* The later run first: it moves up over nothing still to be moved */
    memmove(&nand->writeBuf[b + SSF_NAND_HDR_SIZE], &nand->writeBuf[run], n - run);
    memmove(&nand->writeBuf[SSF_NAND_HDR_SIZE + vec], nand->writeBuf, run);
    memset(nand->writeBuf, 0xff, SSF_NAND_HDR_SIZE + vec);
    memset(&nand->writeBuf[SSF_NAND_HDR_SIZE + vec + run], 0xff,
           (b + SSF_NAND_HDR_SIZE) - (SSF_NAND_HDR_SIZE + vec + run));
    memset(&nand->writeBuf[end], 0xff, nand->geo.pageSize - end);
}

/* --------------------------------------------------------------------------------------------- */
/* Returns the CRC-32 of the payload of the page in buf.                                         */
/* --------------------------------------------------------------------------------------------- */
static uint32_t _SSFNANDPayloadCRC(const SSFNAND_t *nand, const uint8_t *buf)
{
    uint32_t b;
    uint32_t crc;

    SSF_REQUIRE((nand != NULL) && (buf != NULL));

    b = _SSFNANDCopyB(nand);
    crc = SSFCRC32(&buf[SSF_NAND_HDR_SIZE], b - SSF_NAND_HDR_SIZE, SSF_CRC32_INITIAL);
    return SSFCRC32(&buf[b + SSF_NAND_HDR_SIZE],
                    (uint32_t)nand->geo.pageSize - b - SSF_NAND_HDR_SIZE, crc);
}

/* --------------------------------------------------------------------------------------------- */
/* Returns the 16-bit value (LE) at in.                                                          */
/* --------------------------------------------------------------------------------------------- */
static uint16_t _SSFNANDGet16(const uint8_t *in)
{
    return (uint16_t)(in[0] | ((uint16_t)in[1] << 8));
}

/* --------------------------------------------------------------------------------------------- */
/* Returns the 32-bit value (LE) at in.                                                          */
/* --------------------------------------------------------------------------------------------- */
static uint32_t _SSFNANDGet32(const uint8_t *in)
{
    return (uint32_t)_SSFNANDGet16(in) | ((uint32_t)_SSFNANDGet16(&in[2]) << 16);
}

/* --------------------------------------------------------------------------------------------- */
/* Writes value to out (LE).                                                                     */
/* --------------------------------------------------------------------------------------------- */
static void _SSFNANDPut16(uint8_t *out, uint16_t value)
{
    out[0] = (uint8_t)value;
    out[1] = (uint8_t)(value >> 8);
}

/* --------------------------------------------------------------------------------------------- */
/* Writes value to out (LE).                                                                     */
/* --------------------------------------------------------------------------------------------- */
static void _SSFNANDPut32(uint8_t *out, uint32_t value)
{
    _SSFNANDPut16(out, (uint16_t)value);
    _SSFNANDPut16(&out[2], (uint16_t)(value >> 16));
}

/* --------------------------------------------------------------------------------------------- */
/* Writes hdr as a 30-byte header copy to out (LE, CRC-16 over bytes 0..27).                     */
/* --------------------------------------------------------------------------------------------- */
static void _SSFNANDEncodeHdr(const SSFNANDHdr_t *hdr, uint8_t *out)
{
    SSF_REQUIRE((hdr != NULL) && (out != NULL));

    out[0] = hdr->kind;
    out[1] = hdr->flags;
    _SSFNANDPut16(&out[2], hdr->sector);
    _SSFNANDPut32(&out[4], hdr->epoch);
    _SSFNANDPut16(&out[8], hdr->commit);
    _SSFNANDPut16(&out[10], hdr->len);
    _SSFNANDPut32(&out[12], hdr->offset);
    _SSFNANDPut32(&out[16], hdr->sequence);
    _SSFNANDPut32(&out[20], hdr->eraseCount);
    _SSFNANDPut32(&out[24], hdr->crc);
    _SSFNANDPut16(&out[28], SSFCRC16(out, SSF_NAND_HDR_SIZE - 2u, SSF_CRC16_INITIAL));
}

/* --------------------------------------------------------------------------------------------- */
/* Decodes the header copy at in to hdrOut. Returns false if its CRC-16 fails, or if it is not   */
/* one this device's geometry and partitions can have.                                           */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFNANDDecodeHdr(const SSFNAND_t *nand, const uint8_t *in, SSFNANDHdr_t *hdrOut)
{
    SSF_REQUIRE((nand != NULL) && (in != NULL) && (hdrOut != NULL));

    if (_SSFNANDGet16(&in[28]) != SSFCRC16(in, SSF_NAND_HDR_SIZE - 2u, SSF_CRC16_INITIAL))
    { return false; }
    hdrOut->kind = in[0];
    hdrOut->flags = in[1];
    hdrOut->sector = _SSFNANDGet16(&in[2]);
    hdrOut->epoch = _SSFNANDGet32(&in[4]);
    hdrOut->commit = _SSFNANDGet16(&in[8]);
    hdrOut->len = _SSFNANDGet16(&in[10]);
    hdrOut->offset = _SSFNANDGet32(&in[12]);
    hdrOut->sequence = _SSFNANDGet32(&in[16]);
    hdrOut->eraseCount = _SSFNANDGet32(&in[20]);
    hdrOut->crc = _SSFNANDGet32(&in[24]);
    if (hdrOut->kind == SSF_NAND_KIND_MAP)
    { return hdrOut->len == _SSFNANDMapSize(nand->geo.blockCount, nand->sectorCount); }
    if ((hdrOut->kind != SSF_NAND_KIND_IMAGE) && (hdrOut->kind != SSF_NAND_KIND_LOG)) return false;
    if (hdrOut->sector >= nand->sectorCount) return false;
    if ((hdrOut->len == 0) || (hdrOut->len > nand->payloadSize)) return false;
    return ((uint64_t)hdrOut->offset + hdrOut->len) <=
           _SSFNANDPartOf(nand, hdrOut->sector)->sectorSize;
}

/* --------------------------------------------------------------------------------------------- */
/* Decodes either header copy of the page in readBuf to hdrOut. Returns false if neither         */
/* decodes.                                                                                      */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFNANDDecodePage(const SSFNAND_t *nand, SSFNANDHdr_t *hdrOut)
{
    SSF_REQUIRE((nand != NULL) && (hdrOut != NULL));

    return _SSFNANDDecodeHdr(nand, nand->readBuf, hdrOut) ||
           _SSFNANDDecodeHdr(nand, &nand->readBuf[_SSFNANDCopyB(nand)], hdrOut);
}

/* --------------------------------------------------------------------------------------------- */
/* Returns what the page in readBuf holds, SSF_NAND_PAGE_, and its header in hdrOut if it has    */
/* one.                                                                                          */
/* --------------------------------------------------------------------------------------------- */
static uint8_t _SSFNANDClassify(const SSFNAND_t *nand, SSFNANDEcc_t ecc, SSFNANDHdr_t *hdrOut)
{
    uint32_t size;
    uint32_t i;

    SSF_REQUIRE((nand != NULL) && (hdrOut != NULL));
    SSF_REQUIRE((ecc > SSF_NAND_ECC_MIN) && (ecc < SSF_NAND_ECC_MAX));

    size = (uint32_t)nand->geo.pageSize + nand->geo.spareSize;

    if (ecc != SSF_NAND_ECC_UNCORRECTABLE)
    {
        for (i = 0; (i < size) && (nand->readBuf[i] == 0xffu); i++) { }
        if (i == size) return SSF_NAND_PAGE_CLEAN;
    }
    if (_SSFNANDDecodePage(nand, hdrOut) == false) return SSF_NAND_PAGE_NOHDR;
    if (ecc == SSF_NAND_ECC_UNCORRECTABLE) return SSF_NAND_PAGE_HDR;
    if (_SSFNANDPayloadCRC(nand, nand->readBuf) != hdrOut->crc) return SSF_NAND_PAGE_HDR;
    return SSF_NAND_PAGE_GOOD;
}

/* --------------------------------------------------------------------------------------------- */
/* Marks what lies in block for a scrub.                                                         */
/* --------------------------------------------------------------------------------------------- */
static void _SSFNANDMarkScrub(SSFNAND_t *nand, uint16_t block)
{
    uint16_t s;

    SSF_REQUIRE((nand != NULL) && (block < nand->geo.blockCount));

    if (block == nand->mapBlock) nand->isMapScrub = true;
    for (s = 0; s < nand->sectorCount; s++)
    { if (nand->sector[s].block == block) nand->sector[s].flags |= SSF_NAND_SECTOR_SCRUB; }
}

/* --------------------------------------------------------------------------------------------- */
/* Reads a page to readBuf, again if it does not correct, and returns what it holds in *kindOut  */
/* and its header in hdrOut. A page that corrected stays in readBuf and is not read again.       */
/* Returns false if the port could not read.                                                     */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFNANDReadPage(SSFNAND_t *nand, uint16_t block, uint16_t page, uint8_t *kindOut,
                             SSFNANDHdr_t *hdrOut)
{
    SSFNANDEcc_t ecc = SSF_NAND_ECC_UNCORRECTABLE;
    uint8_t bits = SSF_NAND_ECC_BITS_UNKNOWN;
    uint8_t i;

    SSF_REQUIRE((nand != NULL) && (kindOut != NULL) && (hdrOut != NULL));
    SSF_REQUIRE((block < nand->geo.blockCount) && (page < nand->geo.pagesPerBlock));

    if (nand->isReadValid && (nand->readBlock == block) && (nand->readPage == page))
    {
        *kindOut = nand->readKind;
        if (*kindOut >= SSF_NAND_PAGE_HDR) (void)_SSFNANDDecodePage(nand, hdrOut);
        return true;
    }
    nand->isReadValid = false;
    nand->readBlock = block;
    nand->readPage = page;
    for (i = 0; i < SSF_NAND_READ_TRIES; i++)
    {
        ecc = SSF_NAND_ECC_UNCORRECTABLE;
        bits = SSF_NAND_ECC_BITS_UNKNOWN;
        if (SSF_NAND_PORT_READ(nand->portCtx, block, page, nand->readBuf,
                               &nand->readBuf[nand->geo.pageSize], &ecc, &bits) == false)
        {
            nand->isPortFailed = true;
            nand->isPortDown = true;
            return false;
        }
        nand->isPortDown = false;
        SSF_ENSURE((ecc > SSF_NAND_ECC_MIN) && (ecc < SSF_NAND_ECC_MAX));
        if (ecc != SSF_NAND_ECC_UNCORRECTABLE) break;
    }
    nand->readEcc = ecc;
    *kindOut = _SSFNANDClassify(nand, ecc, hdrOut);
    if ((*kindOut >= SSF_NAND_PAGE_HDR) && (hdrOut->sequence > nand->sequence))
    { nand->sequence = hdrOut->sequence; }
    if (ecc == SSF_NAND_ECC_UNCORRECTABLE) return true;
    if ((ecc == SSF_NAND_ECC_CORRECTED) && (nand->geo.scrubBits != 0) &&
        ((bits == SSF_NAND_ECC_BITS_UNKNOWN) || (bits >= nand->geo.scrubBits)))
    { _SSFNANDMarkScrub(nand, block); }
    nand->readKind = *kindOut;
    nand->isReadValid = true;
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Programs the page in writeBuf, its payload in place, with hdr in both header copies, and      */
/* reads it back. Returns false if it is not on NAND as written; isPortFailed then tells an      */
/* outage, in which it may be, from a page that failed.                                          */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFNANDWritePage(SSFNAND_t *nand, uint16_t block, uint16_t page, SSFNANDHdr_t *hdr)
{
    SSFNANDHdr_t readHdr;
    uint8_t kind;
    bool isOK;

    SSF_REQUIRE((nand != NULL) && (hdr != NULL));
    SSF_REQUIRE((block < nand->geo.blockCount) && (page < nand->geo.pagesPerBlock));

    nand->sequence++;
    hdr->sequence = nand->sequence;
    hdr->eraseCount = nand->eraseCount[block];
    hdr->crc = _SSFNANDPayloadCRC(nand, nand->writeBuf);
    _SSFNANDEncodeHdr(hdr, nand->writeBuf);
    memcpy(&nand->writeBuf[_SSFNANDCopyB(nand)], nand->writeBuf, SSF_NAND_HDR_SIZE);

    if (nand->readBlock == block) nand->isReadValid = false;
    nand->isPortFailed = false;
    isOK = SSF_NAND_PORT_PROGRAM(nand->portCtx, block, page, nand->writeBuf, NULL);
    if (_SSFNANDReadPage(nand, block, page, &kind, &readHdr) == false) return false;
    return isOK && (kind == SSF_NAND_PAGE_GOOD) &&
           (memcmp(nand->readBuf, nand->writeBuf, nand->geo.pageSize) == 0);
}

/* --------------------------------------------------------------------------------------------- */
/* Erases block, reads every page of it back, and counts it; it is then SSF_NAND_BLOCK_ERASED.   */
/* Returns false if the port could not or a page does not read erased: a page of its last use    */
/* could be taken for one of the next. The block is SSF_NAND_BLOCK_FAILED if the device then     */
/* answers a read of it. If not, it is an outage (isPortFailed), which says nothing of the       */
/* block: it stays as it was.                                                                    */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFNANDErase(SSFNAND_t *nand, uint16_t block)
{
    SSFNANDHdr_t hdr;
    uint16_t p;
    uint8_t kind;

    SSF_REQUIRE((nand != NULL) && (block < nand->geo.blockCount));

    if (nand->readBlock == block) nand->isReadValid = false;
    nand->isPortFailed = false;
    if (SSF_NAND_PORT_ERASE(nand->portCtx, block) == false)
    {
        if (_SSFNANDReadPage(nand, block, 0, &kind, &hdr))
        { nand->blockState[block] = SSF_NAND_BLOCK_FAILED; }
        return false;
    }
    for (p = 0; p < nand->geo.pagesPerBlock; p++)
    {
        if (_SSFNANDReadPage(nand, block, p, &kind, &hdr) == false) return false;
        if (kind == SSF_NAND_PAGE_CLEAN) continue;
        nand->blockState[block] = SSF_NAND_BLOCK_FAILED;
        return false;
    }
    nand->isReadValid = false;
    nand->eraseCount[block]++;
    nand->blockState[block] = SSF_NAND_BLOCK_ERASED;
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns the least-worn block in state, or SSF_NAND_NONE.                                      */
/* --------------------------------------------------------------------------------------------- */
static uint16_t _SSFNANDLeastWorn(const SSFNAND_t *nand, uint8_t state)
{
    uint16_t best = SSF_NAND_NONE;
    uint16_t b;

    SSF_REQUIRE(nand != NULL);
    SSF_REQUIRE((state == SSF_NAND_BLOCK_FREE) || (state == SSF_NAND_BLOCK_ERASED));

    for (b = 0; b < nand->geo.blockCount; b++)
    {
        if (nand->blockState[b] != state) continue;
        if ((best == SSF_NAND_NONE) || (nand->eraseCount[b] < nand->eraseCount[best])) best = b;
    }
    return best;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns an erased block to write, in state SSF_NAND_BLOCK_FREE, or SSF_NAND_NONE if every     */
/* block is needed or failed, or the port is not answering. Before the session's own map is on   */
/* NAND the held ones are needed.                                                                */
/* --------------------------------------------------------------------------------------------- */
static uint16_t _SSFNANDTake(SSFNAND_t *nand)
{
    uint16_t b;

    SSF_REQUIRE(nand != NULL);

    b = _SSFNANDLeastWorn(nand, SSF_NAND_BLOCK_ERASED);

    while (b == SSF_NAND_NONE)
    {
        b = _SSFNANDLeastWorn(nand, SSF_NAND_BLOCK_FREE);
        if (b == SSF_NAND_NONE) return SSF_NAND_NONE;
        if (_SSFNANDErase(nand, b)) break;
        if (nand->isPortFailed) return SSF_NAND_NONE;
        b = SSF_NAND_NONE;
    }
    nand->blockState[b] = SSF_NAND_BLOCK_FREE;
    return b;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if log page p of sector s holds a byte of [within, within + len).                */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFNANDIsInPage(const SSFNAND_t *nand, uint16_t s, uint16_t p, uint32_t within,
                             uint32_t len)
{
    uint32_t offset = nand->logOffset[s][p];

    return (nand->logLen[s][p] != 0) && (offset < (within + len)) &&
           (within < (offset + nand->logLen[s][p]));
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if a log page of sector s holds a byte of [within, within + len).                */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFNANDIsLogged(const SSFNAND_t *nand, uint16_t s, uint32_t within, uint32_t len)
{
    uint16_t p;

    SSF_REQUIRE((nand != NULL) && (s < nand->sectorCount));

    for (p = _SSFNANDLogStart(nand, s); p < nand->sector[s].ext; p++)
    { if (_SSFNANDIsInPage(nand, s, p, within, len)) return true; }
    return false;
}

/* --------------------------------------------------------------------------------------------- */
/* Copies bytes [within, within + n) of sector s, inside one image page, from its image to out,  */
/* 0xFF where it has none. Sets *isHoleOut if a byte that is 0xFF there may be lost data.        */
/* Returns false if the port could not read.                                                     */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFNANDReadImage(SSFNAND_t *nand, uint16_t s, uint32_t within, uint32_t n,
                              uint8_t *out, bool *isHoleOut)
{
    const SSFNANDSector_t *sec;
    SSFNANDHdr_t hdr;
    uint32_t start;
    uint8_t kind;

    SSF_REQUIRE((nand != NULL) && (out != NULL) && (isHoleOut != NULL));
    SSF_REQUIRE((s < nand->sectorCount) &&
                (((within % nand->payloadSize) + n) <= nand->payloadSize));

    sec = &nand->sector[s];
    start = within - (within % nand->payloadSize);

    memset(out, 0xff, n);
    *isHoleOut = (sec->flags & SSF_NAND_SECTOR_LOST) != 0;
    if ((sec->flags & SSF_NAND_SECTOR_NOIMAGE) != 0) return true;
    if (_SSFNANDReadPage(nand, sec->block, (uint16_t)(within / nand->payloadSize), &kind,
                         &hdr) == false) return false;
    if ((kind != SSF_NAND_PAGE_GOOD) || (hdr.kind != SSF_NAND_KIND_IMAGE) || (hdr.sector != s) ||
        (hdr.offset != start) || (((within - start) + n) > hdr.len))
    {
        *isHoleOut = true;
        return true;
    }
    _SSFNANDPayloadGet(nand, nand->readBuf,
                       (SSF_NAND_VEC_ENTRY * nand->sectorCount) + (within - start), out, n);
    if ((hdr.flags & SSF_NAND_FLAG_HOLES) != 0) *isHoleOut = true;
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Copies bytes [within, within + n) of sector s, inside one image page, to out. A byte that     */
/* cannot be read is lost: with isLostOut NULL false is returned; else *isLostOut is set, and    */
/* out has 0xFF there or older data that was not lost. False is then only for a port that could  */
/* not read, or for the last page before the mount if it reads no more: a cut may have left it,  */
/* so only a new mount can tell what the sector holds (isRemountNeeded).                         */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFNANDReadBytes(SSFNAND_t *nand, uint16_t s, uint32_t within, uint32_t n,
                              uint8_t *out, bool *isLostOut)
{
    const SSFNANDSector_t *sec;
    SSFNANDHdr_t hdr;
    uint32_t from;
    uint32_t to;
    uint32_t i;
    uint16_t p;
    uint8_t kind;
    bool isHole;

    SSF_REQUIRE((nand != NULL) && (out != NULL) && (s < nand->sectorCount));

    sec = &nand->sector[s];

    if (sec->block == SSF_NAND_NONE) { memset(out, 0xff, n); return true; }
    if (_SSFNANDReadImage(nand, s, within, n, out, &isHole) == false) return false;
    for (i = 0; isHole && (i < n); i++)
    {
        if ((out[i] != 0xffu) || _SSFNANDIsLogged(nand, s, within + i, 1u)) continue;
        if (isLostOut == NULL) return false;
        *isLostOut = true;
        break;
    }
    for (p = _SSFNANDLogStart(nand, s); p < sec->ext; p++)
    {
        if (_SSFNANDIsInPage(nand, s, p, within, n) == false) continue;
        if (_SSFNANDReadPage(nand, sec->block, p, &kind, &hdr) == false) return false;
        if (kind != SSF_NAND_PAGE_GOOD)
        {
            if (isLostOut == NULL) return false;
            if ((s == nand->weakSector) && (p == (sec->ext - 1u)))
            {
                nand->isRemountNeeded = true;
                return false;
            }
            *isLostOut = true;
            continue;
        }
        from = SSF_MAX(nand->logOffset[s][p], within);
        to = SSF_MIN(nand->logOffset[s][p] + nand->logLen[s][p], within + n);
        _SSFNANDPayloadGet(nand, nand->readBuf, (SSF_NAND_VEC_ENTRY * nand->sectorCount) +
                           (from - nand->logOffset[s][p]), &out[from - within], to - from);
    }
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Puts the map, with change made, in writeBuf: a bit for each failed block, then each sector's  */
/* block, acknowledged pages and flags.                                                          */
/* --------------------------------------------------------------------------------------------- */
static void _SSFNANDBuildMap(SSFNAND_t *nand, const SSFNANDChange_t *change)
{
    uint8_t entry[SSF_NAND_MAP_ENTRY];
    uint32_t pos;
    uint16_t retire = SSF_NAND_NONE;
    uint16_t b;
    uint16_t s;
    uint8_t bits = 0;

    SSF_REQUIRE((nand != NULL) && (change != NULL));
    SSF_REQUIRE(((change->sector == SSF_NAND_NONE) || (change->sector < nand->sectorCount)) &&
                ((change->block == SSF_NAND_NONE) || (change->block < nand->geo.blockCount)));

    pos = ((uint32_t)nand->geo.blockCount + 7u) / 8u;

    if ((change->sector != SSF_NAND_NONE) &&
        ((nand->sector[change->sector].flags & SSF_NAND_SECTOR_FAILED) != 0))
    { retire = nand->sector[change->sector].block; }
    memset(nand->writeBuf, 0xff, nand->geo.pageSize);
    for (b = 0; b < nand->geo.blockCount; b++)
    {
        if ((nand->blockState[b] == SSF_NAND_BLOCK_FAILED) || (b == retire))
        { bits |= (uint8_t)(1u << (b % 8u)); }
        if (((b % 8u) != 7u) && (b != (nand->geo.blockCount - 1u))) continue;
        _SSFNANDPayloadPut(nand, b / 8u, &bits, 1u);
        bits = 0;
    }
    for (s = 0; s < nand->sectorCount; s++)
    {
        const SSFNANDSector_t *sec = &nand->sector[s];
        bool isChange = (s == change->sector);

        _SSFNANDPut16(entry, isChange ? change->block : sec->block);
        _SSFNANDPut16(&entry[2], isChange ? change->ext : sec->ext);
        entry[4] = (uint8_t)((isChange ? change->flags : sec->flags) &
                             (SSF_NAND_SECTOR_OPEN | SSF_NAND_SECTOR_NOIMAGE));
        _SSFNANDPayloadPut(nand, pos, entry, sizeof(entry));
        pos += sizeof(entry);
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Writes the map in writeBuf copies times from page on in block, as commit of epoch, each copy  */
/* verified before the next. Returns false if one is not on NAND.                                */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFNANDWriteMap(SSFNAND_t *nand, uint16_t block, uint32_t page, uint32_t copies,
                             uint32_t epoch, uint16_t commit)
{
    SSFNANDHdr_t hdr;

    SSF_REQUIRE((nand != NULL) && (block < nand->geo.blockCount));
    SSF_REQUIRE((page + copies) <= nand->geo.pagesPerBlock);

    memset(&hdr, 0, sizeof(hdr));
    hdr.kind = SSF_NAND_KIND_MAP;
    hdr.sector = commit;
    hdr.epoch = epoch;
    hdr.offset = nand->floor;
    hdr.len = (uint16_t)_SSFNANDMapSize(nand->geo.blockCount, nand->sectorCount);
    for (; copies > 0; copies--, page++)
    { if (_SSFNANDWritePage(nand, block, (uint16_t)page, &hdr) == false) return false; }
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Writes the map with change to a new block, which then holds the newest map; from then on no   */
/* block an older map names is held. Returns false if it could not. A block it wrote to is held  */
/* then, as a mount may take it for the newest map.                                              */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFNANDNewMap(SSFNAND_t *nand, const SSFNANDChange_t *change)
{
    uint16_t block;
    uint16_t b;

    SSF_REQUIRE((nand != NULL) && (change != NULL));

    for (;;)
    {
        block = _SSFNANDTake(nand);
        if (block == SSF_NAND_NONE) return false;
        _SSFNANDBuildMap(nand, change);
        nand->maxEpoch++;
        if (_SSFNANDWriteMap(nand, block, 0, SSF_NAND_MAP_START, nand->maxEpoch, 0)) break;
        if (nand->isPortFailed)
        {
            nand->blockState[block] = SSF_NAND_BLOCK_HELD;
            return false;
        }
        nand->blockState[block] = SSF_NAND_BLOCK_FAILED;
    }
    for (b = 0; b < nand->geo.blockCount; b++)
    {
        if ((nand->blockState[b] == SSF_NAND_BLOCK_HELD) ||
            (nand->blockState[b] == SSF_NAND_BLOCK_MAP))
        { nand->blockState[b] = SSF_NAND_BLOCK_FREE; }
    }
    nand->blockState[block] = SSF_NAND_BLOCK_MAP;
    nand->mapBlock = block;
    nand->mapCommit = 0;
    nand->epoch = nand->maxEpoch;
    nand->floor = nand->epoch;
    nand->isSettled = true;
    nand->isMapScrub = false;
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Makes change part of the newest map on NAND, then of the state in RAM. Returns false if it    */
/* could not. The change may be on NAND then, so the session is not settled: its next write puts */
/* a new map over it first, and until then the block it names is held.                           */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFNANDCommit(SSFNAND_t *nand, const SSFNANDChange_t *change)
{
    SSFNANDSector_t *sec;
    uint32_t page;
    bool isDone = false;

    SSF_REQUIRE((nand != NULL) && (change != NULL));
    SSF_REQUIRE(((change->sector == SSF_NAND_NONE) || (change->sector < nand->sectorCount)) &&
                ((change->block == SSF_NAND_NONE) || (change->block < nand->geo.blockCount)));

    page = SSF_NAND_MAP_START + (SSF_NAND_MAP_NEXT * (uint32_t)nand->mapCommit);

    nand->isPortFailed = false;

    /* After the last commit, if this session made the map block and it has room */
    if (nand->isSettled && (nand->isMapScrub == false) &&
        ((page + SSF_NAND_MAP_NEXT) <= nand->geo.pagesPerBlock))
    {
        _SSFNANDBuildMap(nand, change);
        isDone = _SSFNANDWriteMap(nand, nand->mapBlock, page, SSF_NAND_MAP_NEXT, nand->epoch,
                                  (uint16_t)(nand->mapCommit + 1u));
        if (isDone) nand->mapCommit++;
        /* A page of it failed: it is retired, in the next map too, though it has the newest one */
        else if (nand->isPortFailed == false)
        { nand->blockState[nand->mapBlock] = SSF_NAND_BLOCK_FAILED; }
    }
    /* Else in a new block; with the port gone that waits for the next write */
    if ((isDone == false) && (nand->isPortFailed == false)) isDone = _SSFNANDNewMap(nand, change);
    if (isDone == false)
    {
        nand->isSettled = false;
        if (change->block != SSF_NAND_NONE) nand->blockState[change->block] = SSF_NAND_BLOCK_HELD;
        return false;
    }
    if (change->sector == SSF_NAND_NONE) return true;

    sec = &nand->sector[change->sector];
    if ((sec->block != SSF_NAND_NONE) && (sec->block != change->block))
    {
        nand->blockState[sec->block] = ((sec->flags & SSF_NAND_SECTOR_FAILED) != 0) ?
                                       SSF_NAND_BLOCK_FAILED : SSF_NAND_BLOCK_FREE;
    }
    if (change->block != SSF_NAND_NONE) nand->blockState[change->block] = SSF_NAND_BLOCK_ACTIVE;
    if (nand->weakSector == change->sector) nand->weakSector = SSF_NAND_NONE;
    sec->block = change->block;
    sec->ext = change->ext;
    sec->flags = (uint8_t)(change->flags | (sec->flags & SSF_NAND_SECTOR_SCRUBBED));
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Sets hdr to a data page of sector s: len bytes at offset, in a block that the next commit is  */
/* to name first.                                                                                */
/* --------------------------------------------------------------------------------------------- */
static void _SSFNANDDataHdr(const SSFNAND_t *nand, SSFNANDHdr_t *hdr, uint8_t kind, uint16_t s,
                            uint32_t offset, uint32_t len)
{
    SSF_REQUIRE((nand != NULL) && (hdr != NULL));
    SSF_REQUIRE((s < nand->sectorCount) && (len <= nand->payloadSize));

    memset(hdr, 0, sizeof(*hdr));
    hdr->kind = kind;
    hdr->sector = s;
    hdr->offset = offset;
    hdr->len = (uint16_t)len;
    hdr->epoch = nand->isSettled ? nand->epoch : (nand->maxEpoch + 1u);
    hdr->commit = nand->isSettled ? (uint16_t)(nand->mapCommit + 1u) : 0;
}

/* --------------------------------------------------------------------------------------------- */
/* Writes image page p of sector s, with the len bytes of data at within in it, to page p of     */
/* block. Bytes that cannot be read are given up, and the page is marked so. Returns false if it */
/* is not on NAND; *isReadOut then tells if the sector was read.                                 */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFNANDCompactPage(SSFNAND_t *nand, uint16_t s, uint16_t p, uint16_t block,
                                uint32_t within, const uint8_t *data, uint32_t len,
                                bool *isReadOut)
{
    SSFNANDHdr_t hdr;
    uint32_t start;
    uint32_t end;
    uint32_t from;
    uint32_t to;
    bool isLost = false;

    SSF_REQUIRE((nand != NULL) && (isReadOut != NULL));
    SSF_REQUIRE((s < nand->sectorCount) && (block < nand->geo.blockCount));
    SSF_REQUIRE((data != NULL) || (len == 0));

    start = (uint32_t)p * nand->payloadSize;
    end = SSF_MIN(_SSFNANDPartOf(nand, s)->sectorSize, start + nand->payloadSize);
    from = SSF_MAX(start, within);
    to = SSF_MIN(end, within + len);

    *isReadOut = _SSFNANDReadBytes(nand, s, start, end - start, nand->writeBuf, &isLost);
    if (*isReadOut == false) return false;
    if (from < to) memcpy(&nand->writeBuf[from - start], &data[from - within], to - from);
    _SSFNANDPayloadSpread(nand, end - start);
    _SSFNANDDataHdr(nand, &hdr, SSF_NAND_KIND_IMAGE, s, start, end - start);
    if (isLost) hdr.flags = SSF_NAND_FLAG_HOLES;
    return _SSFNANDWritePage(nand, block, p, &hdr);
}

/* --------------------------------------------------------------------------------------------- */
/* Moves sector s, with the len bytes of data at within in it, to a new block and commits it.    */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFNANDCompact(SSFNAND_t *nand, uint16_t s, uint32_t within, const uint8_t *data,
                            uint32_t len)
{
    SSFNANDChange_t change;
    uint16_t pages;
    uint16_t block;
    uint16_t p;
    bool isRead = true;

    SSF_REQUIRE((nand != NULL) && (s < nand->sectorCount));
    SSF_REQUIRE((data != NULL) || (len == 0));

    pages = _SSFNANDPartOf(nand, s)->imagePages;

    for (;;)
    {
        block = _SSFNANDTake(nand);
        if (block == SSF_NAND_NONE) return false;
        for (p = 0; p < pages; p++)
        {
            if (_SSFNANDCompactPage(nand, s, p, block, within, data, len, &isRead) == false)
            { break; }
        }
        if (p == pages) break;
        if ((isRead == false) || nand->isPortFailed)
        {
            /* A mount holds the blocks written for the commit after the last: with a new map */
            /* next, those that failed attempts leave are not among them                       */
            nand->isSettled = false;
            return false;
        }
        nand->blockState[block] = SSF_NAND_BLOCK_FAILED;
    }
    nand->blockState[block] = SSF_NAND_BLOCK_ACTIVE;   /* The map is not to take it */
    change.sector = s;
    change.block = block;
    change.ext = pages;
    change.flags = SSF_NAND_SECTOR_OPEN;
    return _SSFNANDCommit(nand, &change);
}

/* --------------------------------------------------------------------------------------------- */
/* Commits sector s as erased; SSF_NAND_NONE commits the map as it is.                           */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFNANDCommitErased(SSFNAND_t *nand, uint16_t s)
{
    SSFNANDChange_t change;

    SSF_REQUIRE((nand != NULL) && ((s == SSF_NAND_NONE) || (s < nand->sectorCount)));

    change.sector = s;
    change.block = SSF_NAND_NONE;
    change.ext = 0;
    change.flags = 0;
    return _SSFNANDCommit(nand, &change);
}

/* --------------------------------------------------------------------------------------------- */
/* Before the first write of a session puts what its mount saw on NAND in a map of its own: from */
/* then on no page or map the mount did not see counts. The sector with the newest log page,     */
/* which a cut may have left doubtful, moves to a new block first. An erase of sector erased, or */
/* SSF_NAND_NONE, is made part of the map. Returns false if nothing may be written.              */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFNANDSettle(SSFNAND_t *nand, uint16_t erased)
{
    SSF_REQUIRE((nand != NULL) && ((erased == SSF_NAND_NONE) || (erased < nand->sectorCount)));

    if (nand->isRemountNeeded) return false;
    if ((nand->sequence >= SSF_NAND_COUNT_MAX) || (nand->maxEpoch >= SSF_NAND_COUNT_MAX))
    { return false; }
    if (nand->isSettled) return true;
    if ((nand->weakSector != SSF_NAND_NONE) && (nand->weakSector != erased))
    { return _SSFNANDCompact(nand, nand->weakSector, 0, NULL, 0); }
    return _SSFNANDCommitErased(nand, erased);
}

/* --------------------------------------------------------------------------------------------- */
/* Writes len bytes of data at within of sector s as one log record from page on in block. Each  */
/* page also has every sector's acknowledged pages, with this record's among them: so the newest */
/* log page shows a mount what each sector holds. Returns false if a page is not on NAND.        */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFNANDWriteLog(SSFNAND_t *nand, uint16_t s, uint16_t block, uint16_t page,
                             uint32_t within, const uint8_t *data, uint32_t len)
{
    SSFNANDHdr_t hdr;
    uint8_t entry[SSF_NAND_VEC_ENTRY];
    uint32_t pages;
    uint32_t n;
    uint32_t k;
    uint16_t i;

    SSF_REQUIRE((nand != NULL) && (data != NULL));
    SSF_REQUIRE((s < nand->sectorCount) && (block < nand->geo.blockCount) && (len > 0));

    pages = (len + nand->payloadSize - 1u) / nand->payloadSize;

    for (k = 0; k < pages; k++)
    {
        n = SSF_MIN((uint32_t)nand->payloadSize, len);
        memset(nand->writeBuf, 0xff, nand->geo.pageSize);
        for (i = 0; i < nand->sectorCount; i++)
        {
            _SSFNANDPut16(entry, (i == s) ? (uint16_t)(page + pages) : nand->sector[i].ext);
            _SSFNANDPayloadPut(nand, SSF_NAND_VEC_ENTRY * (uint32_t)i, entry, sizeof(entry));
        }
        _SSFNANDPayloadPut(nand, SSF_NAND_VEC_ENTRY * (uint32_t)nand->sectorCount, data, n);
        _SSFNANDDataHdr(nand, &hdr, SSF_NAND_KIND_LOG, s, within, n);
        if ((k + 1u) == pages) hdr.flags = SSF_NAND_FLAG_LAST;
        if (_SSFNANDWritePage(nand, block, (uint16_t)(page + k), &hdr) == false) return false;
        within += n;
        data += n;
        len -= n;
    }
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Indexes the log record of len bytes at within that begins at page of sector s's block, and    */
/* counts its pages as acknowledged.                                                             */
/* --------------------------------------------------------------------------------------------- */
static void _SSFNANDIndexLog(SSFNAND_t *nand, uint16_t s, uint16_t page, uint32_t within,
                             uint32_t len)
{
    uint32_t n;

    SSF_REQUIRE((nand != NULL) && (s < nand->sectorCount));
    SSF_REQUIRE((len > 0) && (nand->sector[s].block != SSF_NAND_NONE));

    for (; len > 0; page++)
    {
        n = SSF_MIN((uint32_t)nand->payloadSize, len);
        nand->logOffset[s][page] = within;
        nand->logLen[s][page] = (uint16_t)n;
        within += n;
        len -= n;
    }
    nand->sector[s].ext = page;
}

/* --------------------------------------------------------------------------------------------- */
/* Programs sector s, which has no block: a log record in a new one, with no image.              */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFNANDProgramFirst(SSFNAND_t *nand, uint16_t s, uint32_t within,
                                 const uint8_t *data, uint32_t len)
{
    SSFNANDChange_t change;

    SSF_REQUIRE((nand != NULL) && (data != NULL));
    SSF_REQUIRE((s < nand->sectorCount) && (len > 0) && (nand->sector[s].block == SSF_NAND_NONE));

    for (;;)
    {
        change.block = _SSFNANDTake(nand);
        if (change.block == SSF_NAND_NONE) return false;
        if (_SSFNANDWriteLog(nand, s, change.block, 0, within, data, len)) break;
        if (nand->isPortFailed)
        {
            nand->isSettled = false;                   /* As in _SSFNANDCompact */
            return false;
        }
        nand->blockState[change.block] = SSF_NAND_BLOCK_FAILED;
    }
    nand->blockState[change.block] = SSF_NAND_BLOCK_ACTIVE;    /* The map is not to take it */
    change.sector = s;
    change.ext = (uint16_t)((len + nand->payloadSize - 1u) / nand->payloadSize);
    change.flags = SSF_NAND_SECTOR_OPEN | SSF_NAND_SECTOR_NOIMAGE;
    if (_SSFNANDCommit(nand, &change) == false) return false;
    _SSFNANDIndexLog(nand, s, 0, within, len);
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if bytes [within, within + len) of sector s read.                                */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFNANDIsReadable(SSFNAND_t *nand, uint16_t s, uint32_t within, uint32_t len)
{
    uint32_t n;

    SSF_REQUIRE((nand != NULL) && (s < nand->sectorCount));

    for (; len > 0; len -= n)
    {
        n = SSF_MIN(len, nand->payloadSize - (within % nand->payloadSize));
        if (_SSFNANDReadBytes(nand, s, within, n, nand->writeBuf, NULL) == false) return false;
        within += n;
    }
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Programs len bytes of data at within of sector s: a log record in its block if that takes one */
/* and has room, else the sector moves to a new block with the data in it. Returns false, and    */
/* writes nothing there, if a byte to be programmed does not read: data over it would be given   */
/* up later.                                                                                     */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFNANDProgramBody(SSFNAND_t *nand, uint16_t s, uint32_t within,
                                const uint8_t *data, uint32_t len)
{
    SSFNANDSector_t *sec;
    uint32_t pages;

    SSF_REQUIRE((nand != NULL) && (data != NULL));
    SSF_REQUIRE((s < nand->sectorCount) && (len > 0));

    sec = &nand->sector[s];
    pages = (len + nand->payloadSize - 1u) / nand->payloadSize;

    if (_SSFNANDSettle(nand, SSF_NAND_NONE) == false) return false;
    if (_SSFNANDIsReadable(nand, s, within, len) == false) return false;
    if ((sec->block == SSF_NAND_NONE) && (pages < nand->geo.pagesPerBlock))
    { return _SSFNANDProgramFirst(nand, s, within, data, len); }

    if (((sec->flags & SSF_NAND_SECTOR_OPEN) != 0) &&
        ((sec->flags & SSF_NAND_SECTOR_SCRUB) == 0) &&
        ((sec->ext + pages) <= nand->geo.pagesPerBlock))
    {
        if (_SSFNANDWriteLog(nand, s, sec->block, sec->ext, within, data, len))
        {
            _SSFNANDIndexLog(nand, s, sec->ext, within, len);
            return true;
        }

        /* The record may be on NAND, and the newest at the next mount. Till a map leaves it out  */
        /* nothing else may be written: the sector moves now, or a new map is the next write's    */
        sec->flags &= (uint8_t)((~SSF_NAND_SECTOR_OPEN) & 0xFFu);
        nand->isSettled = false;
        if (nand->isPortFailed) return false;
        sec->flags |= SSF_NAND_SECTOR_FAILED;
    }
    return _SSFNANDCompact(nand, s, within, data, len);
}

/* --------------------------------------------------------------------------------------------- */
/* Zeroes nand and sets its geometry, partitions and derived sizes; no sector has a block.       */
/* --------------------------------------------------------------------------------------------- */
static void _SSFNANDSetup(SSFNAND_t *nand, void *portCtx, const SSFNANDGeometry_t *geo,
                          const SSFNANDPartConfig_t *parts, uint8_t partCount, uint16_t total)
{
    uint16_t first = 0;
    uint16_t s;
    uint8_t i;

    SSF_REQUIRE((nand != NULL) && (geo != NULL) && (parts != NULL));
    SSF_REQUIRE((partCount > 0) && (total > 0));

    memset(nand, 0, sizeof(SSFNAND_t));
    nand->portCtx = portCtx;
    nand->geo = *geo;
    nand->sectorCount = total;
    nand->partCount = partCount;
    nand->payloadSize = (uint16_t)(geo->pageSize - (2u * SSF_NAND_HDR_SIZE) -
                                   (SSF_NAND_VEC_ENTRY * total));
    nand->mapBlock = SSF_NAND_NONE;
    nand->weakSector = SSF_NAND_NONE;
    for (i = 0; i < partCount; i++)
    {
        nand->part[i].nand = nand;
        nand->part[i].sectorSize = parts[i].sectorSize;
        nand->part[i].firstSector = first;
        nand->part[i].sectorCount = parts[i].sectorCount;
        nand->part[i].imagePages = (uint16_t)((parts[i].sectorSize / nand->payloadSize) +
                                   (((parts[i].sectorSize % nand->payloadSize) != 0) ? 1u : 0));
        first = (uint16_t)(first + parts[i].sectorCount);
    }
    for (s = 0; s < total; s++) nand->sector[s].block = SSF_NAND_NONE;
}

/* --------------------------------------------------------------------------------------------- */
/* Reads the first pages of block to lookOut, and more while they are written but show no        */
/* header: a map's first copies may all be gone. isMarked: it has a factory bad mark. A few      */
/* clear bits are flips: a page 0 that a cut or decay left unreadable may show them, on any      */
/* block. Returns false if the port could not read.                                              */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFNANDLook(SSFNAND_t *nand, uint16_t block, SSFNANDLook_t *lookOut)
{
    SSFNANDHdr_t hdr;
    uint16_t p;
    uint8_t kind = SSF_NAND_PAGE_NOHDR;
    uint8_t mark;
    uint8_t clear = 0;
    uint8_t copies = 0;
    uint8_t i;

    SSF_REQUIRE((nand != NULL) && (lookOut != NULL));
    SSF_REQUIRE(block < nand->geo.blockCount);

    memset(lookOut, 0, sizeof(*lookOut));
    for (p = 0; p < nand->geo.pagesPerBlock; p++)
    {
        if ((p >= SSF_NAND_MAP_START) &&
            (lookOut->isMap || lookOut->isMarked || (kind == SSF_NAND_PAGE_CLEAN))) break;
        if (_SSFNANDReadPage(nand, block, p, &kind, &hdr) == false) return false;
        if (p == 0)
        {
            if (kind == SSF_NAND_PAGE_CLEAN) return true;
            mark = nand->readBuf[(uint32_t)nand->geo.pageSize + nand->geo.bbmOffset];
            for (i = 0; i < 8u; i++) { if (((mark >> i) & 1u) == 0) clear++; }
            lookOut->isMarked = (clear > SSF_NAND_MARK_FLIPS);
        }
        if (kind < SSF_NAND_PAGE_HDR) continue;
        if (hdr.kind != SSF_NAND_KIND_MAP)
        {
            if (lookOut->isMap) return true;
            lookOut->isData = true;
            lookOut->hdr = hdr;
            return true;
        }
        if (p >= SSF_NAND_MAP_START)
        {
            /* A later commit: all first copies were verified before it */
            lookOut->isMap = true;
            lookOut->isWhole = true;
            lookOut->isSure = true;
            lookOut->hdr = hdr;
            return true;
        }
        if (hdr.sector != 0) return true;

        /* An erase that did not take can leave copies of an older map */
        if (lookOut->isMap && (hdr.epoch < lookOut->hdr.epoch)) continue;
        if (lookOut->isMap && (hdr.epoch > lookOut->hdr.epoch)) copies = 0;
        lookOut->isMap = true;
        lookOut->hdr = hdr;
        if (kind == SSF_NAND_PAGE_GOOD) copies++;
        lookOut->isWhole = (copies >= 2u);
        lookOut->isSure = lookOut->isWhole && (p == (SSF_NAND_MAP_START - 1u));
    }
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Copies the page of commit commit of the map in block to writeBuf, if a copy of it reads;      */
/* returns that in *isFoundOut. Each copy is read once: one a cut left may read otherwise the    */
/* next time. Returns false if the port could not read.                                          */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFNANDFindCommit(SSFNAND_t *nand, uint16_t block, uint32_t epoch, uint16_t commit,
                               bool *isFoundOut)
{
    SSFNANDHdr_t hdr;
    uint32_t page = 0;
    uint32_t end = SSF_NAND_MAP_START;
    uint8_t kind;

    SSF_REQUIRE((nand != NULL) && (isFoundOut != NULL));
    SSF_REQUIRE(block < nand->geo.blockCount);

    if (commit != 0)
    {
        page = SSF_NAND_MAP_START + (SSF_NAND_MAP_NEXT * ((uint32_t)commit - 1u));
        end = page + SSF_NAND_MAP_NEXT;
    }
    *isFoundOut = false;
    for (; (page < end) && (end <= nand->geo.pagesPerBlock); page++)
    {
        if (_SSFNANDReadPage(nand, block, (uint16_t)page, &kind, &hdr) == false) return false;
        if ((kind != SSF_NAND_PAGE_GOOD) || (hdr.kind != SSF_NAND_KIND_MAP) ||
            (hdr.epoch != epoch) || (hdr.sector != commit)) continue;
        memcpy(nand->writeBuf, nand->readBuf, nand->geo.pageSize);
        *isFoundOut = true;
        break;
    }
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Copies the newest commit that reads of the map in block to writeBuf, and returns it in        */
/* *lastOut and if there is one in *isFoundOut. Commits before it may read no more: each was     */
/* verified before the next was begun. Returns false if the port could not read.                 */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFNANDFindLast(SSFNAND_t *nand, uint16_t block, uint32_t epoch, uint16_t *lastOut,
                             bool *isFoundOut)
{
    SSFNANDHdr_t hdr;
    uint32_t end = SSF_NAND_MAP_START;
    uint16_t commit;
    uint8_t kind;
    bool isFound;

    SSF_REQUIRE((nand != NULL) && (lastOut != NULL) && (isFoundOut != NULL));
    SSF_REQUIRE(block < nand->geo.blockCount);

    *lastOut = 0;
    *isFoundOut = false;
    for (commit = 0; end <= nand->geo.pagesPerBlock; commit++, end += SSF_NAND_MAP_NEXT)
    {
        if (_SSFNANDFindCommit(nand, block, epoch, commit, &isFound) == false) return false;
        if (isFound)
        {
            *lastOut = commit;
            *isFoundOut = true;
            continue;
        }

        /* Nothing follows a commit whose last copy was not written */
        if (_SSFNANDReadPage(nand, block, (uint16_t)(end - 1u), &kind, &hdr) == false) return false;
        if (kind == SSF_NAND_PAGE_CLEAN) break;
    }
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Holds every block the map in writeBuf names.                                                  */
/* --------------------------------------------------------------------------------------------- */
static void _SSFNANDHoldNamed(SSFNAND_t *nand)
{
    uint8_t entry[SSF_NAND_MAP_ENTRY];
    uint32_t pos;
    uint16_t block;
    uint16_t s;

    SSF_REQUIRE(nand != NULL);

    pos = ((uint32_t)nand->geo.blockCount + 7u) / 8u;

    for (s = 0; s < nand->sectorCount; s++)
    {
        _SSFNANDPayloadGet(nand, nand->writeBuf, pos, entry, sizeof(entry));
        pos += sizeof(entry);
        block = _SSFNANDGet16(entry);
        if (block >= nand->geo.blockCount) continue;

        /* One that starts with a map has no data of this map's, as a block is erased whole       */
        /* before it takes any; and it may be the newest map: a map cut at its first copy and     */
        /* seen again only now can name it and have the higher epoch                              */
        if (nand->blockState[block] == SSF_NAND_BLOCK_FREE)
        { nand->blockState[block] = SSF_NAND_BLOCK_HELD; }
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Makes the map in writeBuf the state of the sectors and of the failed blocks.                  */
/* --------------------------------------------------------------------------------------------- */
static void _SSFNANDUseMap(SSFNAND_t *nand)
{
    uint8_t entry[SSF_NAND_MAP_ENTRY];
    uint32_t pos;
    uint16_t block;
    uint16_t b;
    uint16_t s;
    uint8_t bits = 0;

    SSF_REQUIRE(nand != NULL);

    pos = ((uint32_t)nand->geo.blockCount + 7u) / 8u;

    for (b = 0; b < nand->geo.blockCount; b++)
    {
        if ((b % 8u) == 0) _SSFNANDPayloadGet(nand, nand->writeBuf, b / 8u, &bits, 1u);
        if (((bits >> (b % 8u)) & 1u) == 0) continue;

        /* Failed keeps a block as held does, and for good. One with a map is yet to be looked at */
        if (nand->blockState[b] == SSF_NAND_BLOCK_OTHER) nand->blockState[b] = SSF_NAND_BLOCK_GONE;
        if ((nand->blockState[b] == SSF_NAND_BLOCK_FREE) ||
            (nand->blockState[b] == SSF_NAND_BLOCK_HELD))
        { nand->blockState[b] = SSF_NAND_BLOCK_FAILED; }
    }
    for (s = 0; s < nand->sectorCount; s++)
    {
        _SSFNANDPayloadGet(nand, nand->writeBuf, pos, entry, sizeof(entry));
        pos += sizeof(entry);
        block = _SSFNANDGet16(entry);
        if (block >= nand->geo.blockCount) continue;
        nand->sector[s].block = block;
        nand->sector[s].ext = SSF_MIN(_SSFNANDGet16(&entry[2]), nand->geo.pagesPerBlock);
        nand->sector[s].flags = entry[4] & (SSF_NAND_SECTOR_OPEN | SSF_NAND_SECTOR_NOIMAGE);
        /* Its data reads whatever its mark or the map says; it is not used again */
        if ((nand->blockState[block] == SSF_NAND_BLOCK_BAD) ||
            (nand->blockState[block] == SSF_NAND_BLOCK_FAILED) ||
            (nand->blockState[block] == SSF_NAND_BLOCK_GONE))
        { nand->sector[s].flags |= SSF_NAND_SECTOR_FAILED; }
        nand->blockState[block] = SSF_NAND_BLOCK_ACTIVE;
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Looks at every block once: bad, or a map (SSF_NAND_BLOCK_OTHER), else free until a map names  */
/* it. Takes the erase counts and the highest epoch. Returns false if the port could not read.   */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFNANDMountBlocks(SSFNAND_t *nand)
{
    SSFNANDLook_t look;
    uint32_t least = 0;
    uint16_t b;

    SSF_REQUIRE(nand != NULL);

    for (b = 0; b < nand->geo.blockCount; b++)
    {
        if (_SSFNANDLook(nand, b, &look) == false) return false;
        if (look.isMarked) nand->blockState[b] = SSF_NAND_BLOCK_BAD;
        if ((look.isMap == false) && (look.isData == false)) continue;
        if (look.isMap) nand->blockState[b] = SSF_NAND_BLOCK_OTHER;
        nand->blockStamp[b] = (uint16_t)look.hdr.epoch;
        nand->eraseCount[b] = look.hdr.eraseCount;
        if (look.hdr.epoch > nand->maxEpoch) nand->maxEpoch = look.hdr.epoch;
        if ((least == 0) || (look.hdr.eraseCount < least)) least = look.hdr.eraseCount;
    }

    /* A block with no count of its own takes the lowest */
    for (b = 0; b < nand->geo.blockCount; b++)
    { if (nand->eraseCount[b] == 0) nand->eraseCount[b] = least; }
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Finds the map with the highest epoch among those not looked at yet: its block, SSF_NAND_NONE  */
/* if there is none, and what it shows. Returns false if the port could not read.                */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFNANDNextMap(SSFNAND_t *nand, uint16_t *blockOut, SSFNANDLook_t *lookOut)
{
    SSFNANDLook_t look;
    uint16_t b;

    SSF_REQUIRE((nand != NULL) && (blockOut != NULL) && (lookOut != NULL));

    *blockOut = SSF_NAND_NONE;
    for (b = 0; b < nand->geo.blockCount; b++)
    {
        if ((nand->blockState[b] != SSF_NAND_BLOCK_OTHER) &&
            (nand->blockState[b] != SSF_NAND_BLOCK_GONE)) continue;
        if (_SSFNANDLook(nand, b, &look) == false) return false;
        if (look.isMap == false) continue;
        if ((*blockOut != SSF_NAND_NONE) && (look.hdr.epoch <= lookOut->hdr.epoch)) continue;
        *blockOut = b;
        *lookOut = look;
    }
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Holds every free block written for a commit after last of the map with epoch: a cut may have  */
/* left that commit so that it reads at a later mount only. Returns false if the port could not  */
/* read.                                                                                         */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFNANDHoldWritten(SSFNAND_t *nand, uint32_t epoch, uint16_t last)
{
    SSFNANDLook_t look;
    uint16_t b;

    SSF_REQUIRE(nand != NULL);

    for (b = 0; b < nand->geo.blockCount; b++)
    {
        if ((nand->blockState[b] != SSF_NAND_BLOCK_FREE) ||
            (nand->blockStamp[b] != (uint16_t)epoch)) continue;
        if (_SSFNANDLook(nand, b, &look) == false) return false;
        if (look.isData && (look.hdr.epoch == epoch) && (look.hdr.commit > last))
        { nand->blockState[b] = SSF_NAND_BLOCK_HELD; }
    }
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Goes through the maps from the newest. The last commit of the first whole one is the device's */
/* state. It, and each other that a later mount may take for the newest, is held with the blocks */
/* it names, down to one that is sure. A cut may have left the last commit so that a later mount */
/* does not see it: so the blocks the one before that reads names are held too, no others: each  */
/* commit was verified before the next was begun. A map once seen sure stays whole though the    */
/* copy that made it so may read no more: so each map says from which epoch on maps count, and   */
/* what older cuts left is not held again. Returns false if the port could not read.             */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFNANDMountMaps(SSFNAND_t *nand)
{
    SSFNANDLook_t look;
    uint16_t block;
    uint16_t last;
    uint16_t prev;
    uint16_t b;
    bool isFound;
    bool isSure = false;

    SSF_REQUIRE(nand != NULL);

    while (isSure == false)
    {
        if (_SSFNANDNextMap(nand, &block, &look) == false) return false;
        if ((block == SSF_NAND_NONE) || (look.hdr.epoch < nand->floor)) break;
        nand->floor = SSF_MAX(nand->floor, look.hdr.offset);
        nand->blockState[block] = (nand->blockState[block] == SSF_NAND_BLOCK_GONE) ?
                                  SSF_NAND_BLOCK_FAILED : SSF_NAND_BLOCK_HELD;
        if (_SSFNANDFindLast(nand, block, look.hdr.epoch, &last, &isFound) == false) return false;
        if (isFound == false) continue;

        /* All first copies were verified before a later commit was begun */
        if (last != 0) look.isWhole = true;
        isSure = look.isSure || (last != 0);
        if (isSure) nand->floor = look.hdr.epoch;
        _SSFNANDHoldNamed(nand);
        if (look.isWhole && (nand->mapBlock == SSF_NAND_NONE))
        {
            _SSFNANDUseMap(nand);
            nand->mapBlock = block;
            nand->mapCommit = last;
        }
        for (isFound = false, prev = last; (prev != 0) && (isFound == false); )
        {
            prev--;
            if (_SSFNANDFindCommit(nand, block, look.hdr.epoch, prev, &isFound) == false)
            { return false; }
            if (isFound) _SSFNANDHoldNamed(nand);
        }
        if (_SSFNANDHoldWritten(nand, look.hdr.epoch, last) == false) return false;
    }
    for (b = 0; b < nand->geo.blockCount; b++)
    {
        if (nand->blockState[b] == SSF_NAND_BLOCK_OTHER) nand->blockState[b] = SSF_NAND_BLOCK_FREE;
        if (nand->blockState[b] == SSF_NAND_BLOCK_GONE) nand->blockState[b] = SSF_NAND_BLOCK_FAILED;
    }
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Reads each log page of sector s once, those the map counts and, if the sector took log pages  */
/* after it, those that follow, and indexes them. Leaves the newest whole record's page in       */
/* writeBuf, its sector in weakSector and its sequence in *newestOut. Returns false if the port  */
/* could not read.                                                                               */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFNANDMountLog(SSFNAND_t *nand, uint16_t s, uint32_t *newestOut)
{
    SSFNANDSector_t *sec;
    SSFNANDHdr_t hdr;
    uint32_t epoch = 0;
    uint16_t commit = 0;
    uint16_t end;
    uint16_t p;
    uint8_t kind;

    SSF_REQUIRE((nand != NULL) && (newestOut != NULL));
    SSF_REQUIRE((s < nand->sectorCount) && (nand->sector[s].block != SSF_NAND_NONE));

    sec = &nand->sector[s];
    end = sec->ext;

    /* A page older than the block's first is one that an erase left there */
    if (_SSFNANDReadPage(nand, sec->block, 0, &kind, &hdr) == false) return false;
    if (kind >= SSF_NAND_PAGE_HDR)
    {
        epoch = hdr.epoch;
        commit = hdr.commit;
    }
    if ((sec->flags & SSF_NAND_SECTOR_OPEN) != 0) end = nand->geo.pagesPerBlock;
    for (p = _SSFNANDLogStart(nand, s); p < end; p++)
    {
        if (_SSFNANDReadPage(nand, sec->block, p, &kind, &hdr) == false) return false;
        if ((kind == SSF_NAND_PAGE_CLEAN) && (p >= sec->ext)) break;
        if (kind < SSF_NAND_PAGE_HDR) continue;
        if ((hdr.kind != SSF_NAND_KIND_LOG) || (hdr.sector != s)) continue;
        if ((hdr.epoch < epoch) || ((hdr.epoch == epoch) && (hdr.commit < commit))) continue;
        nand->logOffset[s][p] = hdr.offset;
        nand->logLen[s][p] = hdr.len;
        if ((kind != SSF_NAND_PAGE_GOOD) || (p < sec->ext) ||
            ((hdr.flags & SSF_NAND_FLAG_LAST) == 0) || (hdr.sequence < *newestOut)) continue;
        *newestOut = hdr.sequence;
        nand->weakSector = s;
        memcpy(nand->writeBuf, nand->readBuf, nand->geo.pageSize);
    }
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Indexes every sector's log and settles which pages count: those the map does, and those the   */
/* newest log page does. No sector takes a log page before it is moved, as its block may have a  */
/* page that this mount did not see. Returns false if the port could not read.                   */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFNANDMountLogs(SSFNAND_t *nand)
{
    SSFNANDSector_t *sec;
    uint8_t entry[SSF_NAND_VEC_ENTRY];
    uint32_t newest = 0;
    uint16_t ext;
    uint16_t s;
    uint16_t p;

    SSF_REQUIRE(nand != NULL);

    for (s = 0; s < nand->sectorCount; s++)
    {
        if (nand->sector[s].block == SSF_NAND_NONE) continue;
        if (_SSFNANDMountLog(nand, s, &newest) == false) return false;
    }
    for (s = 0; s < nand->sectorCount; s++)
    {
        sec = &nand->sector[s];
        if (sec->block == SSF_NAND_NONE) continue;
        if ((nand->weakSector != SSF_NAND_NONE) && ((sec->flags & SSF_NAND_SECTOR_OPEN) != 0))
        {
            _SSFNANDPayloadGet(nand, nand->writeBuf, SSF_NAND_VEC_ENTRY * (uint32_t)s, entry,
                               sizeof(entry));
            ext = SSF_MIN(_SSFNANDGet16(entry), nand->geo.pagesPerBlock);
            sec->ext = SSF_MAX(sec->ext, ext);
        }
        sec->flags &= (uint8_t)((~SSF_NAND_SECTOR_OPEN) & 0xFFu);
        for (p = _SSFNANDLogStart(nand, s); p < sec->ext; p++)
        { if (nand->logLen[s][p] == 0) sec->flags |= SSF_NAND_SECTOR_LOST; }
    }
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Erases every block of the device behind portCtx but the factory-marked ones. nand is scratch, */
/* and not mounted on return. Returns false with nothing erased if a page read failed at the     */
/* port in the look for marks, or too few blocks are unmarked; and if fewer blocks than the      */
/* partitions' sectors and SSF_NAND_SPARE_BLOCKS erased. A block whose check after its erase     */
/* fails at the port is one that did not erase.                                                  */
/* --------------------------------------------------------------------------------------------- */
bool SSFNANDFormat(SSFNAND_t *nand, void *portCtx, const SSFNANDGeometry_t *geo,
                   const SSFNANDPartConfig_t *parts, uint8_t partCount)
{
    SSFNANDLook_t look;
    uint32_t needed;
    uint32_t good = 0;
    uint16_t total;
    uint16_t b;
    bool isOK = true;

    SSF_REQUIRE(nand != NULL);
    SSF_REQUIRE(nand->magic != SSF_NAND_MAGIC);
    total = _SSFNANDCheckConfig(geo, parts, partCount);
    needed = (uint32_t)total + SSF_NAND_SPARE_BLOCKS;

    _SSFNANDSetup(nand, portCtx, geo, parts, partCount, total);
    for (b = 0; isOK && (b < geo->blockCount); b++)
    {
        isOK = _SSFNANDLook(nand, b, &look);
        if (look.isMarked) nand->blockState[b] = SSF_NAND_BLOCK_BAD;
        else good++;
    }
    isOK = isOK && (good >= needed);
    good = 0;
    for (b = 0; isOK && (b < geo->blockCount); b++)
    { if ((nand->blockState[b] != SSF_NAND_BLOCK_BAD) && _SSFNANDErase(nand, b)) good++; }
    memset(nand, 0, sizeof(SSFNAND_t));
    return isOK && (good >= needed);
}

/* --------------------------------------------------------------------------------------------- */
/* Mounts the layer on the device behind portCtx: reads the first page of every block, the maps  */
/* and each sector's log; writes nothing. Returns false if a port read failed, leaving nand      */
/* unmounted.                                                                                    */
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
    if ((_SSFNANDMountBlocks(nand) == false) || (_SSFNANDMountMaps(nand) == false) ||
        (_SSFNANDMountLogs(nand) == false))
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
/* cannot be read.                                                                               */
/* --------------------------------------------------------------------------------------------- */
bool SSFNANDRead(void *ctx, uint32_t offset, uint8_t *dataOut, size_t len)
{
    SSFNANDPart_t *part = _SSFNANDPartFromCtx(ctx);
    SSFNAND_t *nand = part->nand;
    SSFNANDHdr_t hdr;
    uint32_t within;
    uint32_t n;
    uint8_t kind;
    bool isOK = true;

    SSF_REQUIRE(dataOut != NULL);
    SSF_REQUIRE(len > 0);
    SSF_REQUIRE(((uint64_t)offset + len) <= ((uint64_t)part->sectorCount * part->sectorSize));

    SSF_NAND_THREAD_SYNC_ACQUIRE(nand);

    /* Did the last port read fail? Then the device must answer first: a sector with no block */
    /* or no page for these bytes reads with none, and the upper volume would take a device   */
    /* that is not answering for one whose other sectors are damaged                          */
    if (nand->isPortDown)
    { isOK = _SSFNANDReadPage(nand, nand->readBlock, nand->readPage, &kind, &hdr); }
    while (isOK && (len > 0))
    {
        within = offset % part->sectorSize;
        n = SSF_MIN(part->sectorSize - within, nand->payloadSize - (within % nand->payloadSize));
        n = (uint32_t)SSF_MIN(len, (size_t)n);
        isOK = _SSFNANDReadBytes(nand,
                                 (uint16_t)(part->firstSector + (offset / part->sectorSize)),
                                 within, n, dataOut, NULL);
        offset += n;
        dataOut += n;
        len -= n;
    }
    SSF_NAND_THREAD_SYNC_RELEASE(nand);
    return isOK;
}

/* --------------------------------------------------------------------------------------------- */
/* Port program: writes len bytes of data at partition offset offset, inside one sector, over    */
/* bytes not programmed since its last erase. Returns true once on NAND and verified.            */
/* --------------------------------------------------------------------------------------------- */
bool SSFNANDProgram(void *ctx, uint32_t offset, const uint8_t *data, size_t len)
{
    SSFNANDPart_t *part = _SSFNANDPartFromCtx(ctx);
    SSFNAND_t *nand = part->nand;
    uint16_t s;
    uint32_t within;
    bool isOK = false;
    bool isUnwritten;

    SSF_REQUIRE(data != NULL);
    SSF_REQUIRE(len > 0);
    SSF_REQUIRE(((uint64_t)offset + len) <= ((uint64_t)part->sectorCount * part->sectorSize));
    within = offset % part->sectorSize;
    SSF_REQUIRE(((uint64_t)within + len) <= part->sectorSize);
    s = (uint16_t)(part->firstSector + (offset / part->sectorSize));

    /* Checked under the lock: the task or another partition's write may compact sector s and */
    /* rewrite its index entries at any time. Asserted after the release                      */
    SSF_NAND_THREAD_SYNC_ACQUIRE(nand);
    isUnwritten = (nand->sector[s].block == SSF_NAND_NONE) ||
                  (_SSFNANDIsLogged(nand, s, within, (uint32_t)len) == false);
    if (isUnwritten) isOK = _SSFNANDProgramBody(nand, s, within, data, (uint32_t)len);
    SSF_NAND_THREAD_SYNC_RELEASE(nand);
    SSF_REQUIRE(isUnwritten);
    return isOK;
}

/* --------------------------------------------------------------------------------------------- */
/* Port erase start: erases the sector at partition offset offset (a sector start) by committing */
/* a map that gives it no block; done on return. A sector with no block costs nothing, but for   */
/* the first write after a mount. Returns false if the map could not be committed.               */
/* --------------------------------------------------------------------------------------------- */
bool SSFNANDEraseStart(void *ctx, uint32_t offset)
{
    SSFNANDPart_t *part = _SSFNANDPartFromCtx(ctx);
    SSFNAND_t *nand = part->nand;
    uint16_t s;
    bool isOK;

    SSF_REQUIRE((offset % part->sectorSize) == 0);
    SSF_REQUIRE((offset / part->sectorSize) < part->sectorCount);
    s = (uint16_t)(part->firstSector + (offset / part->sectorSize));

    SSF_NAND_THREAD_SYNC_ACQUIRE(nand);
    isOK = _SSFNANDSettle(nand, s);
    if (isOK && (nand->sector[s].block != SSF_NAND_NONE)) isOK = _SSFNANDCommitErased(nand, s);
    SSF_NAND_THREAD_SYNC_RELEASE(nand);
    return isOK;
}

/* --------------------------------------------------------------------------------------------- */
/* Port busy check: always false, as SSFNANDEraseStart completes the erase.                      */
/* --------------------------------------------------------------------------------------------- */
bool SSFNANDIsBusy(void *ctx)
{
    SSF_REQUIRE(ctx != NULL);

    (void)_SSFNANDPartFromCtx(ctx);
    return false;
}

/* --------------------------------------------------------------------------------------------- */
/* Reads the next used page of the map or of a sector's block, round robin, past the page cache. */
/* Returns true if it marked one for a scrub.                                                    */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFNANDPatrol(SSFNAND_t *nand)
{
    SSFNANDSector_t *sec = NULL;
    SSFNANDHdr_t hdr;
    uint32_t tries;
    uint32_t end;
    uint16_t block;
    uint16_t page;
    uint8_t kind;
    bool isBefore;

    SSF_REQUIRE(nand != NULL);

    for (tries = 0; tries <= ((uint32_t)nand->sectorCount + 1u); tries++)
    {
        if (nand->patrolSector > nand->sectorCount) nand->patrolSector = 0;
        sec = NULL;
        if (nand->patrolSector < nand->sectorCount)
        {
            sec = &nand->sector[nand->patrolSector];
            block = sec->block;
            end = sec->ext;
        }
        else
        {
            block = nand->mapBlock;
            end = SSF_NAND_MAP_START + (SSF_NAND_MAP_NEXT * (uint32_t)nand->mapCommit);
        }
        if ((block == SSF_NAND_NONE) || (nand->patrolPage >= end))
        {
            nand->patrolSector++;
            nand->patrolPage = 0;
            continue;
        }
        page = nand->patrolPage;
        nand->patrolPage++;

        /* The patrol is back at it: the task may scrub it again */
        if (page == 0)
        {
            if (sec == NULL) nand->isMapScrubbed = false;
            else sec->flags &= (uint8_t)((~SSF_NAND_SECTOR_SCRUBBED) & 0xFFu);
        }
        isBefore = (sec == NULL) ? nand->isMapScrub :
                   ((sec->flags & SSF_NAND_SECTOR_SCRUB) != 0);
        if (nand->readBlock == block) nand->isReadValid = false;
        if (_SSFNANDReadPage(nand, block, page, &kind, &hdr) == false) return false;
        if (sec == NULL)
        {
            /* A copy of the map that is gone is made up for before the others go */
            if (kind != SSF_NAND_PAGE_GOOD) nand->isMapScrub = true;
            return (isBefore == false) && nand->isMapScrub;
        }

        /* The last page before the mount may be marginal: it scrubs at any correction */
        if ((nand->patrolSector == nand->weakSector) && (page == (sec->ext - 1u)) &&
            (nand->readEcc == SSF_NAND_ECC_CORRECTED)) sec->flags |= SSF_NAND_SECTOR_SCRUB;
        return (isBefore == false) && ((sec->flags & SSF_NAND_SECTOR_SCRUB) != 0);
    }
    return false;
}

/* --------------------------------------------------------------------------------------------- */
/* Moves the map or one sector marked for a scrub to a new block, each once in a round of the    */
/* patrol. Returns true if there was one.                                                        */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFNANDScrub(SSFNAND_t *nand)
{
    SSFNANDSector_t *sec;
    uint16_t s;

    SSF_REQUIRE(nand != NULL);

    if (nand->isMapScrub && (nand->isMapScrubbed == false))
    {
        /* The session's first map is a new one: then it is done. On failure the mark goes: a */
        /* later read finds the map again                                                     */
        if (_SSFNANDSettle(nand, SSF_NAND_NONE) && nand->isMapScrub)
        { (void)_SSFNANDCommitErased(nand, SSF_NAND_NONE); }
        nand->isMapScrub = false;
        nand->isMapScrubbed = true;
        return true;
    }
    for (s = 0; s < nand->sectorCount; s++)
    {
        sec = &nand->sector[s];
        if ((sec->block == SSF_NAND_NONE) || ((sec->flags & SSF_NAND_SECTOR_SCRUB) == 0) ||
            ((sec->flags & SSF_NAND_SECTOR_SCRUBBED) != 0)) continue;
        if (_SSFNANDSettle(nand, SSF_NAND_NONE) && ((sec->flags & SSF_NAND_SECTOR_SCRUB) != 0))
        { (void)_SSFNANDCompact(nand, s, 0, NULL, 0); }
        sec->flags &= (uint8_t)((~SSF_NAND_SECTOR_SCRUB) & 0xFFu);
        sec->flags |= SSF_NAND_SECTOR_SCRUBBED;
        return true;
    }
    return false;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if programs and erases fail until the volumes and nand are mounted again: a page */
/* a power cut left marginal read at Mount and no longer does.                                   */
/* --------------------------------------------------------------------------------------------- */
bool SSFNANDIsRemountNeeded(SSFNAND_t *nand)
{
    bool isNeeded;

    SSF_REQUIRE(nand != NULL);
    SSF_REQUIRE(nand->magic == SSF_NAND_MAGIC);

    SSF_NAND_THREAD_SYNC_ACQUIRE(nand);
    isNeeded = nand->isRemountNeeded;
    SSF_NAND_THREAD_SYNC_RELEASE(nand);
    return isNeeded;
}

/* --------------------------------------------------------------------------------------------- */
/* Background step for the app to pump, one of, in order: erases the least-worn free             */
/* block while fewer than SSF_NAND_PRE_ERASED are erased ahead; moves the map or a sector marked */
/* for a scrub; reads one page on patrol. Returns true if it erased or programmed, or the patrol */
/* marked something; false after a plain patrol read.                                            */
/* --------------------------------------------------------------------------------------------- */
bool SSFNANDTask(SSFNAND_t *nand)
{
    uint32_t erased = 0;
    uint16_t b;
    bool isWork = false;

    SSF_REQUIRE(nand != NULL);
    SSF_REQUIRE(nand->magic == SSF_NAND_MAGIC);

    SSF_NAND_THREAD_SYNC_ACQUIRE(nand);
    for (b = 0; b < nand->geo.blockCount; b++)
    { if (nand->blockState[b] == SSF_NAND_BLOCK_ERASED) erased++; }
    /* Fewer than SSF_NAND_PRE_ERASED, written so that no type's range decides it at 0 */
    if ((erased + 1u) <= SSF_NAND_PRE_ERASED)
    {
        b = _SSFNANDLeastWorn(nand, SSF_NAND_BLOCK_FREE);
        if (b != SSF_NAND_NONE)
        {
            /* An outage is no work done: a caller that loops while there is some must end */
            isWork = _SSFNANDErase(nand, b) || (nand->isPortFailed == false);
        }
    }
    if (isWork == false) isWork = _SSFNANDScrub(nand);
    if (isWork == false) isWork = _SSFNANDPatrol(nand);
    SSF_NAND_THREAD_SYNC_RELEASE(nand);
    return isWork;
}
