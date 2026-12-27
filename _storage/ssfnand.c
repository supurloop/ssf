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
#define SSF_NAND_MAGIC         (0x4e414e4cul)  /* 'NANL' */
#define SSF_NAND_PART_MAGIC    (0x4e415054ul)  /* 'NAPT' */
#define SSF_NAND_NONE          (0xffffu)       /* No block, no page */
#define SSF_NAND_READ_TRIES    (2u)            /* Reads of a page before it is uncorrectable */
#define SSF_NAND_HDR_SIZE      (24u)           /* One page header copy (plan 8.1) */
#define SSF_NAND_MAX_CODEWORDS (16u)
#define SSF_NAND_MAP_SIZE      ((SSF_NAND_MAX_BLOCKS + 7u) / 8u)
#define SSF_NAND_IMAGE_MAP_SIZE ((SSF_NAND_MAX_PAGES_PER_BLOCK + 7u) / 8u)

/* Page header kinds and flags (plan 8.1, 9.1) */
#define SSF_NAND_KIND_COMMIT ((uint8_t)'H')
#define SSF_NAND_KIND_IMAGE  ((uint8_t)'I')
#define SSF_NAND_KIND_LOG    ((uint8_t)'L')
#define SSF_NAND_FLAG_MORE   (0x01u)       /* The log record continues on the next page */
#define SSF_NAND_FLAG_EMPTY  (0x02u)       /* Commit of an erased sector: no image */
#define SSF_NAND_FLAG_FIRST  (0x04u)       /* First page of a log record */

#define SSF_NAND_GEN_MAX       (0xfffffffeul)   /* Last generation, so that the next never wraps */
#define SSF_NAND_SEQ_MAX       (0xfffffffful)   /* The page sequence stops here */
#define SSF_NAND_FLOORS_SIZE   (SSF_NAND_FLOORS * 8u) /* Of the floors in a commit's payload */
#define SSF_NAND_KEEP_WEAR     (1000u)     /* A kept block is used if this much less worn */

/* Block states */
#define SSF_NAND_BLOCK_FREE    (0u)        /* Page 0 reads clean erased: erased before use */
#define SSF_NAND_BLOCK_ACTIVE  (1u)        /* A virtual sector's authoritative block */
#define SSF_NAND_BLOCK_STALE   (2u)        /* Committed, superseded by a higher generation */
#define SSF_NAND_BLOCK_GARBAGE (3u)        /* Anything else: erased before use */
#define SSF_NAND_BLOCK_BAD     (4u)        /* Factory bad mark (DR08): never erased */
#define SSF_NAND_BLOCK_FAILED  (5u)        /* An erase or program failed (DR07, ND16) */
#define SSF_NAND_BLOCK_ERASED  (6u)        /* Erased this mount, not yet used (plan 9.3) */
#define SSF_NAND_BLOCK_CUT     (8u)        /* Mount found its page 0 used with no header: it  */
                                           /* may be a cut commit, of an upper erase, that     */
                                           /* reads later (A3-07). Or its commit is one no     */
                                           /* mount saw (C3-01). Erased before any program     */
#define SSF_NAND_BLOCK_LANDED  (7u)        /* Its commit's read-back failed at the port, or   */
                                           /* Mount found it bad (F2-03), so it may be its      */
                                           /* sector's newest: erased only if no other block is */
                                           /* left, until a newer commit of that sector is      */
                                           /* verified (repo audit NAND-8)                      */

/* Sector flags */
#define SSF_NAND_SECTOR_LOST    (0x01u)    /* A used log page lost both header copies (ND07): */
                                           /* programs fail until it is erased                */
#define SSF_NAND_SECTOR_SUSPECT (0x02u)    /* Mounted: its last used page may be marginal; or a */
                                           /* write failed: NAND may hold more than RAM knows   */
#define SSF_NAND_SECTOR_SCRUB   (0x04u)    /* A read corrected bits at the threshold (ND12) */
#define SSF_NAND_SECTOR_DECAYED (0x08u)    /* Newest block's commit is gone: fails until erased */
#define SSF_NAND_SECTOR_WEAK    (0x10u)    /* Mounted: it holds the last page written, which a */
                                           /* cut may have left marginal, or has a landed block */
                                           /* (F2-03); or it ends in a page that failed and a   */
                                           /* port outage kept it there (C9-19): rewritten      */
                                           /* before any other program or erase (F2-11)         */
#define SSF_NAND_SECTOR_NEWEST  (0x20u)    /* Mounted, weak: it holds the newest page that    */
                                           /* reads; rewritten after the other weak ones       */
                                           /* (A3-06)                                          */
#define SSF_NAND_SECTOR_LASTBAD (0x40u)    /* Mounted: its last log page is indexed and did   */
                                           /* not read at the mount: it decayed, and is lost   */
                                           /* as any log page is (C3-05)                       */
#define SSF_NAND_SECTOR_SCRUBBED (0x80u)   /* The task rewrote it for a scrub: not again until */
                                           /* the patrol next begins on it (C3-07)             */
#define SSF_NAND_SECTOR_REWRITE (SSF_NAND_SECTOR_SUSPECT | SSF_NAND_SECTOR_SCRUB)

/* What a page read holds (readKind) */
#define SSF_NAND_PAGE_CLEAN (0u)           /* Clean erased: all 0xFF, no ECC event */
#define SSF_NAND_PAGE_BLANK (1u)           /* All 0xFF, bits corrected: no data, not clean */
#define SSF_NAND_PAGE_NOHDR (2u)           /* Used, no header copy decodes */
#define SSF_NAND_PAGE_HDR   (3u)           /* A header decodes; the payload does not read */
#define SSF_NAND_PAGE_GOOD  (4u)           /* A header decodes; the payload reads and checks */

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
    uint32_t offset;                   /* Virtual offset (log, image); erase count (commit) */
    uint16_t len;                      /* Payload length (log, image); image pages (commit) */
    uint32_t crc;                      /* Payload CRC-32 */
    uint32_t sequence;                 /* Of the page's program, over the whole device */
} SSFNANDHdr_t;

/* A log record being assembled from its pages, in a mount scan or a program */
typedef struct
{
    uint16_t first;
    uint16_t last;
    uint32_t next;                     /* Virtual offset the next page must continue at */
    bool isPending;
} SSFNANDRec_t;

/* One used page of a mount scan, held until the next used page shows whether it is the last     */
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
    /* 1..SSF_NAND_MAX_PARTS, as one test: no compare that a type's range decides (C3-18) */
    SSF_REQUIRE(((uint32_t)partCount - 1u) < SSF_NAND_MAX_PARTS);
    SSF_REQUIRE((geo->blockCount >= 2u) && (geo->blockCount <= SSF_NAND_MAX_BLOCKS));
    SSF_REQUIRE((geo->pagesPerBlock >= 3u) &&
                (geo->pagesPerBlock <= SSF_NAND_MAX_PAGES_PER_BLOCK));
    SSF_REQUIRE((geo->codewords >= 1u) && (geo->codewords <= SSF_NAND_MAX_CODEWORDS));
    SSF_REQUIRE((geo->pageSize >= 512u) && (geo->pageSize <= SSF_NAND_MAX_PAGE_SIZE) &&
                ((geo->pageSize % geo->codewords) == 0));
    SSF_REQUIRE((geo->spareSize >= 1u) && (geo->spareSize <= SSF_NAND_MAX_SPARE_SIZE));
    SSF_REQUIRE(geo->bbmOffset < geo->spareSize);

    /* A commit's payload holds the grown-bad map, the session floors and the marked image */
    /* pages (ND16, A8-12, ND17)                                                            */
    payload = (uint32_t)geo->pageSize - (2u * SSF_NAND_HDR_SIZE);
    SSF_REQUIRE((((geo->blockCount + 7u) / 8u) + SSF_NAND_FLOORS_SIZE +
                 ((geo->pagesPerBlock + 7u) / 8u)) <= payload);

    /* Each sector's image plus a commit page and at least one log page fit a block */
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
/* Returns the partition holding device-wide virtual sector s.                                   */
/* --------------------------------------------------------------------------------------------- */
static const SSFNANDPart_t *_SSFNANDPartOf(const SSFNAND_t *nand, uint16_t s)
{
    uint8_t i;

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
/* Returns payload byte pos of the page in buf.                                                  */
/* --------------------------------------------------------------------------------------------- */
static uint8_t _SSFNANDPayloadByte(const SSFNAND_t *nand, const uint8_t *buf, uint32_t pos)
{
    uint32_t run;

    return buf[_SSFNANDPayloadAt(nand, pos, &run)];
}

/* --------------------------------------------------------------------------------------------- */
/* Returns the 32-bit value (LE) at payload byte pos of the page in buf.                         */
/* --------------------------------------------------------------------------------------------- */
static uint32_t _SSFNANDPayloadU32(const SSFNAND_t *nand, const uint8_t *buf, uint32_t pos)
{
    return (uint32_t)_SSFNANDPayloadByte(nand, buf, pos) |
           ((uint32_t)_SSFNANDPayloadByte(nand, buf, pos + 1u) << 8) |
           ((uint32_t)_SSFNANDPayloadByte(nand, buf, pos + 2u) << 16) |
           ((uint32_t)_SSFNANDPayloadByte(nand, buf, pos + 3u) << 24);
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
/* Writes hdr as a 24-byte header copy to out (LE, CRC-16 over bytes 0..21).                     */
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
    out[18] = (uint8_t)hdr->sequence;
    out[19] = (uint8_t)(hdr->sequence >> 8);
    out[20] = (uint8_t)(hdr->sequence >> 16);
    out[21] = (uint8_t)(hdr->sequence >> 24);
    crc = SSFCRC16(out, SSF_NAND_HDR_SIZE - 2u, SSF_CRC16_INITIAL);
    out[22] = (uint8_t)crc;
    out[23] = (uint8_t)(crc >> 8);
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if in holds a header copy whose CRC-16 passes and whose generation the layer     */
/* could have written, decoded into *hdrOut.                                                     */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFNANDDecodeHdr(const uint8_t *in, SSFNANDHdr_t *hdrOut)
{
    uint16_t crc = SSFCRC16(in, SSF_NAND_HDR_SIZE - 2u, SSF_CRC16_INITIAL);

    if ((in[22] != (uint8_t)crc) || (in[23] != (uint8_t)(crc >> 8))) return false;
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
    hdrOut->sequence = (uint32_t)in[18] | ((uint32_t)in[19] << 8) | ((uint32_t)in[20] << 16) |
                       ((uint32_t)in[21] << 24);
    return hdrOut->generation <= SSF_NAND_GEN_MAX;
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

    /* Clean erased only with no ECC event (DR01); erased, with nothing lost, if corrected */
    if (ecc != SSF_NAND_ECC_UNCORRECTABLE)
    {
        for (i = 0; (i < size) && (buf[i] == 0xffu); i++) { }
        if (i == size)
        { return (ecc == SSF_NAND_ECC_OK) ? SSF_NAND_PAGE_CLEAN : SSF_NAND_PAGE_BLANK; }
    }
    if ((_SSFNANDDecodeHdr(buf, hdrOut) == false) &&
        (_SSFNANDDecodeHdr(&buf[_SSFNANDCopyB(nand)], hdrOut) == false))
    { return SSF_NAND_PAGE_NOHDR; }
    if ((hdrOut->kind != SSF_NAND_KIND_COMMIT) && (hdrOut->len > nand->payloadSize))
    { return SSF_NAND_PAGE_NOHDR; }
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
    uint8_t bits = SSF_NAND_ECC_BITS_UNKNOWN;
    uint8_t tries;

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

    /* A read that does not correct is made again: one such read is not the page's (A3-01) */
    for (tries = 0; tries < SSF_NAND_READ_TRIES; tries++)
    {
        ecc = SSF_NAND_ECC_UNCORRECTABLE;
        bits = SSF_NAND_ECC_BITS_UNKNOWN;
        if (SSF_NAND_PORT_READ(nand->portCtx, block, page, nand->readBuf,
                               &nand->readBuf[nand->geo.pageSize], &ecc, &bits) == false)
        {
            /* Kept as the page to try again before a read is answered without one (A8-03) */
            nand->isPortFailed = true;
            nand->isPortDown = true;
            nand->readBlock = block;
            nand->readPage = page;
            return false;
        }
        nand->isPortDown = false;
        SSF_ENSURE((ecc > SSF_NAND_ECC_MIN) && (ecc < SSF_NAND_ECC_MAX));
        if (ecc != SSF_NAND_ECC_UNCORRECTABLE) break;
    }
    nand->readEcc = ecc;

    /* Corrected bits at the threshold: the active sector holding the page is rewritten by */
    /* the task or its next program (ND12 a); a read never writes. So is one still on a    */
    /* block that a failed page retires (A8-13)                                            */
    if ((ecc == SSF_NAND_ECC_CORRECTED) && (nand->geo.scrubBits != 0) &&
        ((bits == SSF_NAND_ECC_BITS_UNKNOWN) || (bits >= nand->geo.scrubBits)) &&
        ((nand->blockState[block] == SSF_NAND_BLOCK_ACTIVE) ||
         ((nand->blockState[block] == SSF_NAND_BLOCK_FAILED) &&
          (nand->blockSector[block] != SSF_NAND_NONE) &&
          (nand->sector[nand->blockSector[block]].block == block))))
    { nand->sector[nand->blockSector[block]].flags |= SSF_NAND_SECTOR_SCRUB; }
    *kindOut = _SSFNANDClassify(nand, ecc, hdrOut);
    if ((*kindOut >= SSF_NAND_PAGE_HDR) && (hdrOut->sequence > nand->sequence))
    { nand->sequence = hdrOut->sequence; }

    /* A page that did not correct is not kept: the next call for it reads the device again */
    if (ecc == SSF_NAND_ECC_UNCORRECTABLE) return true;
    nand->readBlock = block;
    nand->readPage = page;
    nand->readKind = *kindOut;
    nand->isReadValid = true;
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Finishes the page in writeBuf, whose first payloadSize bytes hold its payload: moves the      */
/* payload into place around the header copies, sets hdr's payload CRC and page sequence, and    */
/* writes both copies.                                                                           */
/* --------------------------------------------------------------------------------------------- */
static void _SSFNANDFinishPage(SSFNAND_t *nand, SSFNANDHdr_t *hdr)
{
    uint8_t *buf = nand->writeBuf;
    uint32_t b = _SSFNANDCopyB(nand);
    uint32_t r1 = b - SSF_NAND_HDR_SIZE;

    /* Second run first: its target is above the first run's source */
    memmove(&buf[b + SSF_NAND_HDR_SIZE], &buf[r1], nand->payloadSize - r1);
    memmove(&buf[SSF_NAND_HDR_SIZE], buf, r1);
    hdr->crc = _SSFNANDPayloadCRC(nand, buf);
    if (nand->sequence < SSF_NAND_SEQ_MAX) nand->sequence++;
    hdr->sequence = nand->sequence;
    _SSFNANDEncodeHdr(hdr, buf);
    _SSFNANDEncodeHdr(hdr, &buf[b]);
}

/* --------------------------------------------------------------------------------------------- */
/* Adds session floor f, of a mount that placed pages up to page sequence seen, to nand's        */
/* floors: the highest ones, each once, highest first. A place not yet used holds 0, the floor   */
/* of the first mount after Format.                                                              */
/* --------------------------------------------------------------------------------------------- */
static void _SSFNANDFloorAdd(SSFNAND_t *nand, uint32_t f, uint32_t seen)
{
    uint32_t t;
    uint8_t i;

    for (i = 0; i < SSF_NAND_FLOORS; i++)
    {
        if (nand->floors[i] == f) return;
        if (f > nand->floors[i])
        {
            t = nand->floors[i];
            nand->floors[i] = f;
            f = t;
            t = nand->seen[i];
            nand->seen[i] = seen;
            seen = t;
        }
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Notes that Mount placed a page with page sequence sequence: a commit, a log page below its    */
/* sector's last, or a last page that reads and that a mount saw. The highest is what this       */
/* session saw (C3-03).                                                                          */
/* --------------------------------------------------------------------------------------------- */
static void _SSFNANDPlaced(SSFNAND_t *nand, uint32_t sequence)
{
    if (sequence > nand->placed) nand->placed = sequence;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if a mount that wrote did not see a page of sector s's active block with page    */
/* sequence sequence, its commit or a log page: a mount that began after the one that committed  */
/* the block placed no page that high. Such a page is one a power cut left that read erased      */
/* then, or was left out as a cut program's (A8-12, C3-01): what it holds was never              */
/* acknowledged, and writes acknowledged since count on the sector without it. A log page is     */
/* written in the session that committed its block, as the first program of a sector after a     */
/* mount moves it to a new one: so a page that was seen is at or below what every later mount    */
/* placed. Which mount is later is told by where it began, the highest sequence of any page it   */
/* read: that never goes down, while what a mount placed does when a page it saw reads erased at */
/* the next. What it placed leaves out the pages of a write that was cut before its commit:      */
/* they would put a mount that did not see the page above it (C3-03).                            */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFNANDIsUnseen(const SSFNAND_t *nand, uint16_t s, uint32_t sequence)
{
    uint32_t own = nand->sector[s].floor;
    uint8_t i;

    for (i = 0; i < SSF_NAND_FLOORS; i++)
    {
        if ((nand->floors[i] > own) && (nand->seen[i] < sequence)) return true;
    }
    return false;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if a sector whose last page has page sequence sequence is still due the rewrite  */
/* of the last mount that left a commit: that mount placed no page above this one, so the page   */
/* was the newest of the device and its sector was to be rewritten before a write of that mount  */
/* was acknowledged. The sector is still on the page: that mount was cut, or failed, after it    */
/* rewrote another sector and before this one, and acknowledged nothing. The page a cut may have */
/* left marginal is still this one, though another sector now holds a newer page (C3-09). A page */
/* written by the mount itself is above all it placed.                                           */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFNANDIsDue(const SSFNAND_t *nand, uint32_t sequence)
{
    return nand->seen[0] == sequence;
}

/* --------------------------------------------------------------------------------------------- */
/* Builds a commit page for a block of image pages imagePages (0: empty) whose marked pages are  */
/* bits of imageBad (ND17); the payload also carries the grown-bad map (ND16) and the session    */
/* floors, this mount's first, each with what its mount placed (A8-12, C3-03).                   */
/* --------------------------------------------------------------------------------------------- */
static void _SSFNANDBuildCommit(SSFNAND_t *nand, SSFNANDHdr_t *hdr, uint16_t imagePages,
                                const uint8_t *imageBad)
{
    uint32_t mapSize = ((uint32_t)nand->geo.blockCount + 7u) / 8u;
    uint32_t v;
    uint16_t b;
    uint8_t i;

    memset(nand->writeBuf, 0xff, nand->geo.pageSize);
    memset(nand->writeBuf, 0, mapSize);
    for (b = 0; b < nand->geo.blockCount; b++)
    {
        if (nand->blockState[b] == SSF_NAND_BLOCK_FAILED)
        { nand->writeBuf[b / 8u] |= (uint8_t)(1u << (b % 8u)); }
    }
    for (i = 0; i < (2u * SSF_NAND_FLOORS); i++)
    {
        v = ((i & 1u) == 0) ? nand->floors[i / 2u] : nand->seen[i / 2u];
        nand->writeBuf[mapSize + (4u * i)] = (uint8_t)v;
        nand->writeBuf[mapSize + (4u * i) + 1u] = (uint8_t)(v >> 8);
        nand->writeBuf[mapSize + (4u * i) + 2u] = (uint8_t)(v >> 16);
        nand->writeBuf[mapSize + (4u * i) + 3u] = (uint8_t)(v >> 24);
    }
    memcpy(&nand->writeBuf[mapSize + SSF_NAND_FLOORS_SIZE], imageBad, (imagePages + 7u) / 8u);
    hdr->kind = SSF_NAND_KIND_COMMIT;
    hdr->flags = (imagePages == 0) ? SSF_NAND_FLAG_EMPTY : 0;
    hdr->len = imagePages;
    _SSFNANDFinishPage(nand, hdr);
}

/* --------------------------------------------------------------------------------------------- */
/* Programs writeBuf to block/page whole (spare left 0xFF, DR01, DR08) and reads it back (ND08). */
/* Returns true if the program reported success and the page reads back exactly; *kindOut and    */
/* *hdrOut describe what the page holds either way.                                              */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFNANDWritePage(SSFNAND_t *nand, uint16_t block, uint16_t page, uint8_t *kindOut,
                              SSFNANDHdr_t *hdrOut)
{
    bool isOK;

    nand->isReadValid = false;
    nand->isPortFailed = false;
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
/* Returns true if hdr, of a page of kind, is a log page's of sector s's current generation.     */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFNANDIsLogHdr(const SSFNAND_t *nand, uint16_t s, uint8_t kind,
                             const SSFNANDHdr_t *hdr)
{
    return (kind >= SSF_NAND_PAGE_HDR) && (hdr->kind == SSF_NAND_KIND_LOG) &&
           (hdr->sector == s) && (hdr->generation == nand->sector[s].generation) &&
           (hdr->len != 0) &&
           (((uint64_t)hdr->offset + hdr->len) <= _SSFNANDPartOf(nand, s)->sectorSize);
}

/* --------------------------------------------------------------------------------------------- */
/* Feeds used page page of sector s's active block to the record being assembled. kind and hdr   */
/* say what it holds. At mount (isMount) a page with no header makes the sector LOST (ND07): the */
/* caller does not feed the last used page if a cut left it (U4). In a program, a page with no   */
/* header is a failed attempt and is ignored. A record is indexed once its last page is fed;     */
/* pages of a record never finished stay unindexed (ND06).                                       */
/* --------------------------------------------------------------------------------------------- */
static void _SSFNANDScanPage(SSFNAND_t *nand, uint16_t s, SSFNANDRec_t *rec, uint16_t page,
                             uint8_t kind, const SSFNANDHdr_t *hdr, bool isMount)
{
    SSFNANDSector_t *sec = &nand->sector[s];

    /* A header that is not a log page of this sector and generation counts as none */
    if ((kind >= SSF_NAND_PAGE_HDR) && (_SSFNANDIsLogHdr(nand, s, kind, hdr) == false))
    { kind = SSF_NAND_PAGE_NOHDR; }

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
/* Returns 0 if block b is not kept, else how much it is needed, most last. A kept block is one  */
/* before a commit that a power cut may have left marginal: if that commit fails later, the next */
/* mount goes back to b (repo audit NAND-6). A commit with a log page after it did not end in a  */
/* cut, and the mount does not go back from a decayed one. The commit a cut left is the newest   */
/* page: the block before it is needed most (3), and the sector's blocks before that one next    */
/* (2), as the commit between may be one an earlier cut left, of a write that was not            */
/* acknowledged either. The block before another sector's commit is needed least (1) (C3-06).    */
/* --------------------------------------------------------------------------------------------- */
static uint8_t _SSFNANDKept(const SSFNAND_t *nand, uint16_t b)
{
    const SSFNANDSector_t *sec;

    if (nand->blockState[b] != SSF_NAND_BLOCK_STALE) return 0;
    sec = &nand->sector[nand->blockSector[b]];
    if (((sec->flags & SSF_NAND_SECTOR_SUSPECT) == 0) ||
        ((sec->flags & SSF_NAND_SECTOR_DECAYED) != 0) ||
        (sec->nextPage != (sec->commitPage + 1u))) return 0;
    if ((sec->flags & SSF_NAND_SECTOR_NEWEST) != 0) return (sec->olderBlock == b) ? 3u : 2u;
    return (sec->olderBlock == b) ? 1u : 0;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns the least-erased block that is erased ahead (isErased), or else that can be erased,   */
/* or SSF_NAND_NONE. A kept block is returned only if isKeptOK and no other is left, or if the   */
/* others are far more worn, so that keeping blocks does not defeat the wear leveling; of the    */
/* kept blocks the one needed least (C3-06). A landed block (NAND-8) only if isKeptOK and no     */
/* other, kept ones included, is left.                                                           */
/* --------------------------------------------------------------------------------------------- */
static uint16_t _SSFNANDLeastWorn(const SSFNAND_t *nand, bool isErased, bool isKeptOK)
{
    uint16_t b;
    uint16_t best = SSF_NAND_NONE;
    uint16_t kept = SSF_NAND_NONE;
    uint16_t landed = SSF_NAND_NONE;
    uint8_t st;
    uint8_t need;
    uint8_t keptNeed = 0;

    for (b = 0; b < nand->geo.blockCount; b++)
    {
        st = nand->blockState[b];
        if (isErased != (st == SSF_NAND_BLOCK_ERASED)) continue;
        if (st == SSF_NAND_BLOCK_LANDED)
        {
            if ((landed == SSF_NAND_NONE) || (nand->eraseCount[b] < nand->eraseCount[landed]))
            { landed = b; }
            continue;
        }
        if ((st != SSF_NAND_BLOCK_ERASED) && (st != SSF_NAND_BLOCK_FREE) &&
            (st != SSF_NAND_BLOCK_STALE) && (st != SSF_NAND_BLOCK_GARBAGE)) continue;
        need = _SSFNANDKept(nand, b);
        if (need != 0)
        {
            /* Among kept blocks the one needed least goes first, then the least worn (C3-06) */
            if ((kept == SSF_NAND_NONE) || (need < keptNeed) ||
                ((need == keptNeed) && (nand->eraseCount[b] < nand->eraseCount[kept])))
            {
                kept = b;
                keptNeed = need;
            }
        }
        else if ((best == SSF_NAND_NONE) || (nand->eraseCount[b] < nand->eraseCount[best]))
        { best = b; }
    }
    if (best == SSF_NAND_NONE)
    {
        if (isKeptOK == false) return SSF_NAND_NONE;
        return (kept != SSF_NAND_NONE) ? kept : landed;
    }
    if ((kept != SSF_NAND_NONE) && (nand->eraseCount[best] > nand->eraseCount[kept]) &&
        ((nand->eraseCount[best] - nand->eraseCount[kept]) > SSF_NAND_KEEP_WEAR)) return kept;
    return best;
}

/* --------------------------------------------------------------------------------------------- */
/* Erases block b; returns true on success, else marks it failed (DR07).                         */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFNANDErase(SSFNAND_t *nand, uint16_t b)
{
    if (nand->readBlock == b) nand->isReadValid = false;
    if (SSF_NAND_PORT_ERASE(nand->portCtx, b) == false)
    {
        nand->blockState[b] = SSF_NAND_BLOCK_FAILED;
        return false;
    }
    nand->eraseCount[b]++;
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns an erased block to write a new sector block into: a pre-erased one, else the least    */
/* worn free, stale or garbage block erased now (erase before use, plan 8.4, 9.3; ND15). Returns */
/* SSF_NAND_NONE when none is left.                                                              */
/* --------------------------------------------------------------------------------------------- */
static uint16_t _SSFNANDTakeBlock(SSFNAND_t *nand)
{
    uint16_t b;

    b = _SSFNANDLeastWorn(nand, true, false);
    while (b == SSF_NAND_NONE)
    {
        b = _SSFNANDLeastWorn(nand, false, true);
        if (b == SSF_NAND_NONE) return SSF_NAND_NONE;
        if (_SSFNANDErase(nand, b) == false) b = SSF_NAND_NONE;
    }

    /* Taken: garbage until its commit lands */
    nand->blockState[b] = SSF_NAND_BLOCK_GARBAGE;
    return b;
}

/* --------------------------------------------------------------------------------------------- */
/* Makes block b, committed at page imagePages with generation g, sector s's active block.       */
/* --------------------------------------------------------------------------------------------- */
static void _SSFNANDAssign(SSFNAND_t *nand, uint16_t s, uint16_t b, uint32_t g,
                           uint16_t imagePages, const uint8_t *imageBad)
{
    SSFNANDSector_t *sec = &nand->sector[s];
    uint16_t x;

    if ((sec->block != SSF_NAND_NONE) && (nand->blockState[sec->block] != SSF_NAND_BLOCK_FAILED))
    { nand->blockState[sec->block] = SSF_NAND_BLOCK_STALE; }
    /* A block whose commit may have landed is older than this verified one: it may go now */
    for (x = 0; x < nand->geo.blockCount; x++)
    {
        if ((nand->blockState[x] == SSF_NAND_BLOCK_LANDED) && (nand->blockSector[x] == s))
        { nand->blockState[x] = SSF_NAND_BLOCK_GARBAGE; }
    }
    nand->blockState[b] = SSF_NAND_BLOCK_ACTIVE;
    nand->blockSector[b] = s;
    sec->olderBlock = SSF_NAND_NONE;
    sec->block = b;
    sec->generation = g;
    sec->commitPage = imagePages;
    sec->nextPage = (uint16_t)(imagePages + 1u);
    sec->floor = nand->floors[0];
    sec->flags = 0;
    memcpy(sec->imageBad, imageBad, sizeof(sec->imageBad));
    memset(nand->logLen[s], 0, sizeof(nand->logLen[s]));
    nand->isCommitted = true;
}

/* --------------------------------------------------------------------------------------------- */
/* Gives sector s a fresh block committed empty with a new generation (plan 8.4). A block whose  */
/* commit fails is marked failed and another taken. Returns false when no block is left or a     */
/* port read fails (the taken block is then landed). Not for the first commit after a mount      */
/* (nand->isCommitted false), which is never alone in its block: a cut may leave a commit that   */
/* reads erased at the next mount and good later, and the session floors tell it only if that    */
/* mount began above this one. So that mount must find a page of this session: the caller        */
/* compacts instead, and the block's first image page is that page. It also has the block kept,  */
/* and the sector rewritten, as for any compaction cut at its commit (C3-01, F2-03).             */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFNANDAlloc(SSFNAND_t *nand, uint16_t s)
{
    SSFNANDSector_t *sec = &nand->sector[s];
    uint8_t none[SSF_NAND_IMAGE_MAP_SIZE];
    SSFNANDHdr_t hdr;
    SSFNANDHdr_t rhdr;
    uint16_t b;
    uint8_t kind;

    memset(none, 0, sizeof(none));
    for (;;)
    {
        if (sec->nextGeneration > SSF_NAND_GEN_MAX) return false;
        b = _SSFNANDTakeBlock(nand);
        if (b == SSF_NAND_NONE) return false;

        /* From this page on s reads erased; a new generation per attempt, so a failed commit */
        /* that landed anyway stays below the one that succeeds (DR05)                        */
        memset(&hdr, 0, sizeof(hdr));
        hdr.sector = s;
        hdr.generation = sec->nextGeneration;
        hdr.offset = nand->eraseCount[b];
        sec->nextGeneration++;
        _SSFNANDBuildCommit(nand, &hdr, 0, none);
        if (_SSFNANDWritePage(nand, b, 0, &kind, &rhdr))
        {
            _SSFNANDAssign(nand, s, b, hdr.generation, 0, none);
            return true;
        }

        /* The commit may have landed: log no more below it if this returns false */
        sec->flags |= SSF_NAND_SECTOR_SUSPECT;

        /* A port failure is not the block's: give up rather than try, and fail, every block. */
        /* The commit may be the newest on NAND: an erase cut later could leave it over pages */
        /* that do not read, so the block waits for a verified newer commit (A3-07)           */
        if (nand->isPortFailed)
        {
            nand->blockState[b] = SSF_NAND_BLOCK_LANDED;
            nand->blockSector[b] = s;
            return false;
        }
        nand->blockState[b] = SSF_NAND_BLOCK_FAILED;
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Reads sector s's active block's log into the RAM index (ND05, plan 8.3), each page once. With */
/* cut SSF_NAND_NONE it decides what the last used page is, from that one read (C3-20): a cut    */
/* program's, which is left out and makes the sector WEAK; a page with a header that did not     */
/* read, indexed with LASTBAD set until _SSFNANDMountWeak() tells cut from decayed; or one that  */
/* reads, whose page sequence is then *seqOut (else 0). Else cut is the last used page, known    */
/* for a cut program's: the pages below it are indexed and it is not read. Returns false if a    */
/* port read failed.                                                                             */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFNANDScanLog(SSFNAND_t *nand, uint16_t s, uint16_t cut, uint32_t *seqOut)
{
    SSFNANDSector_t *sec = &nand->sector[s];
    SSFNANDRec_t rec;
    SSFNANDHeld_t held;
    SSFNANDHdr_t hdr;
    uint16_t end = (cut == SSF_NAND_NONE) ? nand->geo.pagesPerBlock : cut;
    uint16_t p;
    uint8_t kind;

    *seqOut = 0;
    memset(&rec, 0, sizeof(rec));
    memset(&held, 0, sizeof(held));
    for (p = (uint16_t)(sec->commitPage + 1u); p < end; p++)
    {
        if (_SSFNANDReadPage(nand, sec->block, p, &kind, &hdr) == false) return false;
        /* A blank page held no record. It is not programmed either: the sector is suspect,  */
        /* so its next program goes to a new block                                            */
        if ((kind == SSF_NAND_PAGE_CLEAN) || (kind == SSF_NAND_PAGE_BLANK)) continue;
        if (held.isHeld)
        {
            _SSFNANDScanPage(nand, s, &rec, held.page, held.kind, &held.hdr, true);
            if (_SSFNANDIsLogHdr(nand, s, held.kind, &held.hdr))
            { _SSFNANDPlaced(nand, held.hdr.sequence); }
        }
        held.hdr = hdr;
        held.page = p;
        held.kind = kind;
        held.isHeld = true;
    }

    /* Is the last used page known? Then every page found is one below it */
    if (cut != SSF_NAND_NONE)
    {
        if (held.isHeld)
        { _SSFNANDScanPage(nand, s, &rec, held.page, held.kind, &held.hdr, true); }
    }
    else if (held.isHeld == false)
    {
        /* No log page: the commit is the last used page. One that does not read now is */
        /* marginal, and one no mount saw is not the newest page (C3-01)                */
        sec->nextPage = (uint16_t)(sec->commitPage + 1u);
        if (_SSFNANDReadPage(nand, sec->block, sec->commitPage, &kind, &hdr) == false)
        { return false; }
        if ((kind == SSF_NAND_PAGE_GOOD) && (_SSFNANDIsUnseen(nand, s, hdr.sequence) == false))
        { *seqOut = hdr.sequence; }
        else sec->flags |= SSF_NAND_SECTOR_WEAK;
    }
    else
    {
        /* The next free page is the one after the highest used page (DR02) */
        sec->nextPage = (uint16_t)(held.page + 1u);

        /* Is it a log page of the sector that a mount can have seen? One that none can */
        /* have is a cut program's, though it reads (A8-12, C3-02); so is one with no   */
        /* header (U4)                                                                  */
        if (_SSFNANDIsLogHdr(nand, s, held.kind, &held.hdr) &&
            (_SSFNANDIsUnseen(nand, s, held.hdr.sequence) == false))
        {
            /* Yes: one that reads shows how new the sector is. One that does not is */
            /* indexed, as a page that decayed is, until every sector's last page is */
            /* known (A3-03)                                                         */
            _SSFNANDScanPage(nand, s, &rec, held.page, held.kind, &held.hdr, true);
            if (held.kind == SSF_NAND_PAGE_GOOD) *seqOut = held.hdr.sequence;
        }
        _SSFNANDRecDrop(nand, s, &rec);

        /* A last page that is not indexed is a cut program's, or the record it is of was */
        /* not finished: the sector is rewritten before any other program                 */
        if (nand->logLen[s][held.page] == 0) sec->flags |= SSF_NAND_SECTOR_WEAK;
        else if (held.kind != SSF_NAND_PAGE_GOOD) sec->flags |= SSF_NAND_SECTOR_LASTBAD;
        return true;
    }
    _SSFNANDRecDrop(nand, s, &rec);
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Copies payload bytes [pos, pos + len) of the page in readBuf to dst.                          */
/* --------------------------------------------------------------------------------------------- */
static void _SSFNANDPayloadOut(const SSFNAND_t *nand, uint32_t pos, uint32_t len, uint8_t *dst)
{
    uint32_t at;
    uint32_t run;

    while (len > 0)
    {
        at = _SSFNANDPayloadAt(nand, pos, &run);
        run = SSF_MIN(run, len);
        memcpy(dst, &nand->readBuf[at], run);
        dst += run;
        pos += run;
        len -= run;
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Copies bytes [a, e) of the record on log page page of sector s (virtual offset off) to dst.   */
/* Returns false if the page does not read good now.                                             */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFNANDCopyOut(SSFNAND_t *nand, uint16_t s, uint16_t page, uint32_t off,
                            uint32_t a, uint32_t e, uint8_t *dst)
{
    SSFNANDHdr_t hdr;
    uint8_t kind;

    if (_SSFNANDReadPage(nand, nand->sector[s].block, page, &kind, &hdr) == false) return false;
    if ((kind != SSF_NAND_PAGE_GOOD) || (hdr.offset != off) ||
        (hdr.len != nand->logLen[s][page])) return false;
    _SSFNANDPayloadOut(nand, a - off, e - a, dst);
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if an indexed log record of sector s covers byte pos.                            */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFNANDIsLogged(const SSFNAND_t *nand, uint16_t s, uint32_t pos)
{
    const SSFNANDSector_t *sec = &nand->sector[s];
    uint16_t p;

    for (p = (uint16_t)(sec->commitPage + 1u); p < sec->nextPage; p++)
    {
        if ((nand->logLen[s][p] != 0) && (nand->logOffset[s][p] <= pos) &&
            ((nand->logOffset[s][p] + nand->logLen[s][p]) > pos)) return true;
    }
    return false;
}

/* --------------------------------------------------------------------------------------------- */
/* Reads bytes [w0, w0 + n) of sector s's image into out (plan 9.1). Returns false if a byte no  */
/* log record covers is on a marked image page (ND17) or one that does not read.                 */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFNANDReadImage(SSFNAND_t *nand, uint16_t s, uint32_t w0, uint8_t *out,
                              uint32_t n)
{
    SSFNANDSector_t *sec = &nand->sector[s];
    SSFNANDHdr_t hdr;
    uint32_t size = _SSFNANDPartOf(nand, s)->sectorSize;
    uint32_t ps;
    uint32_t pe;
    uint32_t a;
    uint32_t e;
    uint16_t k;
    uint8_t kind;

    for (k = (uint16_t)(w0 / nand->payloadSize);
         (k < sec->commitPage) && (((uint32_t)k * nand->payloadSize) < (w0 + n)); k++)
    {
        ps = (uint32_t)k * nand->payloadSize;
        pe = SSF_MIN(size, ps + nand->payloadSize);
        a = SSF_MAX(ps, w0);
        e = SSF_MIN(pe, w0 + n);
        if (((sec->imageBad[k / 8u] & (1u << (k % 8u))) == 0) &&
            _SSFNANDReadPage(nand, sec->block, k, &kind, &hdr) &&
            (kind == SSF_NAND_PAGE_GOOD) && (hdr.kind == SSF_NAND_KIND_IMAGE) &&
            (hdr.sector == s) && (hdr.generation == sec->generation) && (hdr.offset == ps) &&
            (hdr.len == (pe - ps)))
        {
            _SSFNANDPayloadOut(nand, a - ps, e - a, &out[a - w0]);
            continue;
        }

        /* The page does not read: only bytes a log record covers (erased in the image, U2) */
        for (; a < e; a++) { if (_SSFNANDIsLogged(nand, s, a) == false) return false; }
    }
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Reads bytes [w0, w0 + n) of sector s into out: each from the log record covering it, else the */
/* image, else 0xFF. A record page that does not read is replaced by an identical copy (an ND08  */
/* retry). Returns false if a byte cannot be read, or the sector is LOST and an erased-looking   */
/* byte is not covered by a record (it may be one the lost page held, U6); isLastFailed is set   */
/* if what did not read is the last log page of a weak sector, which read at the mount (C3-04).  */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFNANDReadSector(SSFNAND_t *nand, uint16_t s, uint32_t w0, uint8_t *out, uint32_t n)
{
    SSFNANDSector_t *sec = &nand->sector[s];
    uint32_t off;
    uint32_t a;
    uint32_t e;
    uint32_t i;
    uint16_t len;
    uint16_t p;
    uint16_t q;

    memset(out, 0xff, n);
    if (sec->block == SSF_NAND_NONE) return true;
    if ((sec->flags & SSF_NAND_SECTOR_DECAYED) != 0) return false;
    if (_SSFNANDReadImage(nand, s, w0, out, n) == false) return false;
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
        if (q >= sec->nextPage)
        {
            /* Is the sector's last page, which a cut may have left marginal, a copy of the */
            /* record? Then it was read, and failed: the caller is told, as a later read of */
            /* a marginal page may pass (C3-04). Not of a page that Mount found decayed: it */
            /* is lost as any log page is (C3-05)                                           */
            q--;
            if (((sec->flags & (SSF_NAND_SECTOR_WEAK | SSF_NAND_SECTOR_LASTBAD)) ==
                 SSF_NAND_SECTOR_WEAK) && (nand->logLen[s][q] == len) &&
                (nand->logOffset[s][q] == off)) nand->isLastFailed = true;
            return false;
        }
    }
    if ((sec->flags & SSF_NAND_SECTOR_LOST) != 0)
    {
        for (i = 0; i < n; i++)
        { if ((out[i] == 0xffu) && (_SSFNANDIsLogged(nand, s, w0 + i) == false)) return false; }
    }
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns the log pages a program of len bytes takes.                                           */
/* --------------------------------------------------------------------------------------------- */
static uint32_t _SSFNANDLogPages(const SSFNAND_t *nand, uint32_t len)
{
    return (len + nand->payloadSize - 1u) / nand->payloadSize;
}

/* --------------------------------------------------------------------------------------------- */
/* Looks again at the last log record of sector s, if a cut before the mount may have left it    */
/* marginal. Returns false if a port read failed, or if the record read at the mount and its     */
/* last page no longer does: the upper volume counts on it, so nothing more is written until a   */
/* new mount drops it, with the data from before the cut still in place (F2-01, F2-11). A record */
/* that did not read at the mount is not looked at: the next mount would find it the same, and   */
/* no write would ever be taken (C3-05).                                                         */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFNANDCheckLast(SSFNAND_t *nand, uint16_t s)
{
    const SSFNANDSector_t *sec = &nand->sector[s];
    SSFNANDHdr_t hdr;
    uint16_t p = (uint16_t)(sec->nextPage - 1u);
    uint8_t kind;

    if (((sec->flags & (SSF_NAND_SECTOR_WEAK | SSF_NAND_SECTOR_LASTBAD)) !=
         SSF_NAND_SECTOR_WEAK) || (p <= sec->commitPage) || (nand->logLen[s][p] == 0)) return true;
    nand->isReadValid = false;
    if (_SSFNANDReadPage(nand, sec->block, p, &kind, &hdr) == false) return false;
    if (kind != SSF_NAND_PAGE_GOOD) nand->isRemountNeeded = true;
    return kind == SSF_NAND_PAGE_GOOD;
}

/* --------------------------------------------------------------------------------------------- */
/* Compacts sector s into a fresh block whose image is its current bytes, or erased ones if      */
/* isErase, overlaid with len bytes of data at within (plan 9.2): the program or erase is done   */
/* when the commit lands. An image page whose bytes do not all read is written blank and marked  */
/* in the commit (ND17). A block whose program fails is marked failed and another taken. Returns */
/* false when no block is left, a port read fails, or a weak sector's last record did not read   */
/* and a new mount is needed (the taken block stays garbage). A program with bytes in such an    */
/* image page is left out whole and *isMergedOut is false: the caller refuses it (A8-11).        */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFNANDCompact(SSFNAND_t *nand, uint16_t s, uint32_t within, const uint8_t *data,
                            uint32_t len, bool isErase, bool *isMergedOut)
{
    SSFNANDSector_t *sec = &nand->sector[s];
    const SSFNANDPart_t *part = _SSFNANDPartOf(nand, s);
    uint8_t bad[SSF_NAND_IMAGE_MAP_SIZE];
    SSFNANDHdr_t hdr;
    SSFNANDHdr_t rhdr;
    uint32_t g;
    uint32_t ps;
    uint32_t pe;
    uint32_t a;
    uint32_t e;
    uint16_t b;
    uint16_t k;
    uint8_t kind;
    bool isOK;
    bool isRestart;

    *isMergedOut = true;
    for (;;)
    {
        if (sec->nextGeneration > SSF_NAND_GEN_MAX) return false;
        b = _SSFNANDTakeBlock(nand);
        if (b == SSF_NAND_NONE) return false;
        g = sec->nextGeneration;
        sec->nextGeneration++;
        memset(bad, 0, sizeof(bad));

        /* Image pages: the old block stays authoritative while they are written (DR05) */
        isOK = true;
        isRestart = false;
        for (k = 0; isOK && (k < part->imagePages); k++)
        {
            ps = (uint32_t)k * nand->payloadSize;
            pe = SSF_MIN(part->sectorSize, ps + nand->payloadSize);
            a = SSF_MAX(ps, within);
            e = SSF_MIN(pe, within + len);
            memset(nand->writeBuf, 0xff, nand->geo.pageSize);
            nand->isPortFailed = false;
            nand->isLastFailed = false;
            if ((isErase == false) &&
                (_SSFNANDReadSector(nand, s, ps, nand->writeBuf, pe - ps) == false))
            {
                /* A port failure is not the data's: give up rather than mark the page */
                if (nand->isPortFailed) return false;

                /* Nor is a record that a cut left marginal, good at the mount and gone now. */
                /* Did the read fail at its page? Then that decides: the page may read when  */
                /* looked at again, and the image page would be marked for it (C3-04)        */
                if (nand->isLastFailed)
                {
                    nand->isRemountNeeded = true;
                    return false;
                }

                /* Something else did not read, before the record's turn: is it still good? */
                if (_SSFNANDCheckLast(nand, s) == false) return false;

                /* Does the program have bytes in the page? */
                if (a < e)
                {
                    /* Yes, they would not read: start over without any of the program, as */
                    /* a cut must not leave part of it. Logged after, it would be given up */
                    /* with the page at the next compaction, so it is refused (A8-11)      */
                    len = 0;
                    *isMergedOut = false;
                    isRestart = true;
                    break;
                }
                bad[k / 8u] |= (uint8_t)(1u << (k % 8u));
                memset(nand->writeBuf, 0xff, pe - ps);
            }
            if (a < e) memcpy(&nand->writeBuf[a - ps], &data[a - within], e - a);
            memset(&hdr, 0, sizeof(hdr));
            hdr.kind = SSF_NAND_KIND_IMAGE;
            hdr.sector = s;
            hdr.generation = g;
            hdr.offset = ps;
            hdr.len = (uint16_t)(pe - ps);
            _SSFNANDFinishPage(nand, &hdr);
            isOK = _SSFNANDWritePage(nand, b, k, &kind, &rhdr);
        }

        if (isRestart) continue;

        /* The commit after the image makes it authoritative */
        if (isOK)
        {
            memset(&hdr, 0, sizeof(hdr));
            hdr.sector = s;
            hdr.generation = g;
            hdr.offset = nand->eraseCount[b];
            _SSFNANDBuildCommit(nand, &hdr, part->imagePages, bad);
            isOK = _SSFNANDWritePage(nand, b, part->imagePages, &kind, &rhdr);

            /* A failed commit may have landed: log no more below it if this returns false */
            if (isOK == false)
            {
                sec->flags |= SSF_NAND_SECTOR_SUSPECT;
                /* Did its read-back fail at the port? Then it may be the newest on NAND, over */
                /* good image pages: an erase cut later could leave the commit over bad ones   */
                if (nand->isPortFailed)
                {
                    nand->blockState[b] = SSF_NAND_BLOCK_LANDED;
                    nand->blockSector[b] = s;
                }
            }
        }
        if (isOK)
        {
            _SSFNANDAssign(nand, s, b, g, part->imagePages, bad);
            return true;
        }

        /* A port failure is not the block's: give up rather than try, and fail, every block */
        if (nand->isPortFailed) return false;
        nand->blockState[b] = SSF_NAND_BLOCK_FAILED;
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Before the first program or erase after a mount: rewrites each sector whose last page a cut   */
/* may have left marginal, as the upper volumes count on it and may, for one, erase what it      */
/* replaces (F2-11). Leaves sector but to the caller, which gives it a new block, unless it ends */
/* in a cut program. Returns false if not all could be, or a new mount is needed.                */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFNANDFirm(SSFNAND_t *nand, uint16_t but)
{
    SSFNANDSector_t *sec;
    uint16_t b;
    uint16_t s;
    uint8_t pass;
    bool isCut;
    bool isMerged;
    bool isOK = true;

    if (nand->isRemountNeeded) return false;

    /* First of all the blocks that may hold a cut commit with no header, or hold one no mount */
    /* saw: erased, they hold none (A3-07, C3-01). One whose erase fails is failed, and is not  */
    /* erased again: a commit no mount saw then stays, and its sector is rewritten, above it.   */
    /* An erase reads nothing: its failure is the block's, whatever a read met before (C3-10)   */
    for (b = 0; b < nand->geo.blockCount; b++)
    {
        if (nand->blockState[b] != SSF_NAND_BLOCK_CUT) continue;
        if (_SSFNANDErase(nand, b)) nand->blockState[b] = SSF_NAND_BLOCK_ERASED;
        else if (nand->blockSector[b] != SSF_NAND_NONE)
        {
            sec = &nand->sector[nand->blockSector[b]];
            if ((sec->block != SSF_NAND_NONE) && ((sec->flags & SSF_NAND_SECTOR_DECAYED) == 0))
            { sec->flags |= SSF_NAND_SECTOR_WEAK; }
        }
    }

    /* Then the sectors that end in a cut program, but too: while one is left no other sector */
    /* takes a newer page, which is how a mount tells a cut last page from a decayed one. Then */
    /* those whose last page does not read or that have a landed block, but too; last the one  */
    /* with the newest page that reads. A page that does not read may read at the next mount:  */
    /* its sector is then the one with the newest page, and still rewritten, unless another    */
    /* sector took a newer page before a second cut (A3-06)                                    */
    for (pass = 0; isOK && (pass < 3u); pass++)
    {
        for (s = 0; isOK && (s < nand->sectorCount); s++)
        {
            /* A sector out of generations takes no more blocks: left as it is. So is one */
            /* that lost a log page, until it is erased (A3-04)                            */
            sec = &nand->sector[s];
            if (((sec->flags & SSF_NAND_SECTOR_WEAK) == 0) ||
                ((sec->flags & SSF_NAND_SECTOR_LOST) != 0) ||
                (sec->nextGeneration > SSF_NAND_GEN_MAX)) continue;
            isCut = (sec->nextPage > (sec->commitPage + 1u)) &&
                    (nand->logLen[s][sec->nextPage - 1u] == 0);
            if (isCut != (pass == 0)) continue;
            if ((pass != 0) && (((sec->flags & SSF_NAND_SECTOR_NEWEST) != 0) != (pass == 2u)))
            { continue; }
            if ((pass == 2u) && (s == but)) continue;

            /* An empty commit alone: a new one does, unless it would be the first commit */
            /* after the mount (C3-01); else the sector is compacted                       */
            if ((sec->commitPage == 0) && (sec->nextPage == 1u) && nand->isCommitted)
            { isOK = _SSFNANDAlloc(nand, s); }
            else isOK = _SSFNANDCompact(nand, s, 0, NULL, 0, false, &isMerged);
        }
    }
    return isOK;
}

/* --------------------------------------------------------------------------------------------- */
/* Logs len bytes of data at within to sector s's active block, which has room. Returns false at */
/* the first page that fails (ND08), with none of the record indexed, though its pages may be    */
/* good.                                                                                         */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFNANDLog(SSFNAND_t *nand, uint16_t s, uint32_t within, const uint8_t *data,
                        uint32_t len)
{
    SSFNANDSector_t *sec = &nand->sector[s];
    SSFNANDRec_t rec;
    SSFNANDHdr_t hdr;
    SSFNANDHdr_t rhdr;
    uint32_t pages = _SSFNANDLogPages(nand, len);
    uint32_t seg;
    uint32_t at;
    uint16_t page;
    uint8_t kind;
    bool isOK;

    memset(&rec, 0, sizeof(rec));
    for (seg = 0; seg < pages; seg++)
    {
        page = sec->nextPage;
        at = seg * nand->payloadSize;
        memset(&hdr, 0, sizeof(hdr));
        hdr.kind = SSF_NAND_KIND_LOG;
        hdr.flags = (uint8_t)(((seg == 0) ? SSF_NAND_FLAG_FIRST : 0) |
                              (((seg + 1u) < pages) ? SSF_NAND_FLAG_MORE : 0));
        hdr.sector = s;
        hdr.generation = sec->generation;
        hdr.offset = within + at;
        hdr.len = (uint16_t)SSF_MIN((uint32_t)nand->payloadSize, len - at);
        memset(nand->writeBuf, 0xff, nand->geo.pageSize);
        memcpy(nand->writeBuf, &data[at], hdr.len);
        _SSFNANDFinishPage(nand, &hdr);
        isOK = _SSFNANDWritePage(nand, sec->block, page, &kind, &rhdr);

        /* Index what the page holds as the next mount would see it */
        _SSFNANDScanPage(nand, s, &rec, page, kind, &rhdr, false);
        sec->nextPage++;
        if (isOK == false)
        {
            for (at = 0; at <= seg; at++) nand->logLen[s][page - at] = 0;
            return false;
        }
    }
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Writes len bytes of data at byte within of sector s as one log record, or by compaction when  */
/* the log has no room, the sector is to be rewritten or a page fails (plan 8.5, 9.2; DR07).     */
/* Returns true once on NAND and verified (U1, ND08); false, with nothing written, over bytes    */
/* that do not read (A8-11).                                                                     */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFNANDProgramBody(SSFNAND_t *nand, uint16_t s, uint32_t within, const uint8_t *data,
                                uint32_t len)
{
    SSFNANDSector_t *sec = &nand->sector[s];
    uint32_t pages = _SSFNANDLogPages(nand, len);
    uint32_t a;
    uint32_t e;
    uint16_t old;
    bool isCompact = false;
    bool isMerged;

    if (_SSFNANDFirm(nand, s) == false) return false;

    /* A program is taken only where the sector reads: over an image page that does not, its   */
    /* bytes would be logged, read back, and then be given up with the page when the sector is */
    /* next compacted (A8-11). The upper module is told now, and writes elsewhere              */
    for (a = within; (sec->block != SSF_NAND_NONE) && (a < (within + len)); a = e)
    {
        e = SSF_MIN(within + len, ((a / nand->payloadSize) + 1u) * nand->payloadSize);
        if (_SSFNANDReadSector(nand, s, a, nand->writeBuf, e - a) == false) return false;
    }
    if (sec->block == SSF_NAND_NONE)
    {
        /* The first commit after a mount follows an image, here of the erased sector (C3-01) */
        if (pages >= nand->geo.pagesPerBlock) isCompact = true;
        else if (nand->isCommitted == false)
        { if (_SSFNANDCompact(nand, s, 0, NULL, 0, false, &isMerged) == false) return false; }
        else if (_SSFNANDAlloc(nand, s) == false) return false;
    }

    /* A sector that lost a log page is not compacted: every image page with a byte that page */
    /* may have held would be written blank, with the data on it that still reads (A3-04). A  */
    /* decayed sector reads nowhere, and was refused above                                    */
    else if ((sec->flags & SSF_NAND_SECTOR_LOST) != 0) return false;

    /* A suspect or scrub-marked sector is rewritten first, the program merged (plan 10.1) */
    else if ((sec->flags & SSF_NAND_SECTOR_REWRITE) != 0) isCompact = true;

    if (isCompact || (((uint32_t)sec->nextPage + pages) > nand->geo.pagesPerBlock))
    {
        return _SSFNANDCompact(nand, s, within, data, len, false, &isMerged) && isMerged;
    }

    if (_SSFNANDLog(nand, s, within, data, len)) return true;

    /* A failed page (ND08) retires its block (DR07), in the new commit's grown-bad map (ND16): */
    /* the sector is compacted with the program merged, so the failed page is never below a     */
    /* later record, where the next mount would make the sector LOST. A port failure is not the */
    /* block's: it is compacted too, but not retired (F2-04)                                    */
    old = sec->block;
    if (nand->isPortFailed == false) nand->blockState[old] = SSF_NAND_BLOCK_FAILED;
    nand->isPortFailed = false;           /* The compaction's from here on, if it has a block */
    if (_SSFNANDCompact(nand, s, within, data, len, false, &isMerged)) return isMerged;

    /* The old data stands. The next program compacts, as one logged after the failed record's */
    /* pages could be lost at a mount. The block stays marked: it is retired once the sector   */
    /* leaves it (A8-13)                                                                        */
    sec->flags |= SSF_NAND_SECTOR_SUSPECT;

    /* Did the port fail in it? Then the sector goes before any other program or erase, as     */
    /* one that ends in a cut program does: once another sector holds a newer page, a mount     */
    /* takes a failed page whose header reads for a decayed record. Its bytes do not read then, */
    /* and the next compaction gives up the image page they lie in, good data included (C9-19)  */
    if (nand->isPortFailed) sec->flags |= SSF_NAND_SECTOR_WEAK;
    return false;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if bytes [within, within + len) of sector s overlap no indexed log record (the   */
/* image is not read for this check).                                                            */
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
/* Reads the commit of block b, at page 0 (empty) or page I (after an image of I pages, for each */
/* partition's I). Returns false if a port read failed, else true with *pageOut the commit page  */
/* (SSF_NAND_NONE if none), *hdrOut its header and the page left in readBuf.                     */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFNANDFindCommit(SSFNAND_t *nand, uint16_t b, uint8_t kind0,
                               const SSFNANDHdr_t *hdr0, uint16_t *pageOut,
                               SSFNANDHdr_t *hdrOut)
{
    uint16_t img;
    uint8_t kind;
    uint8_t i;

    *pageOut = SSF_NAND_NONE;
    if ((kind0 == SSF_NAND_PAGE_GOOD) && (hdr0->kind == SSF_NAND_KIND_COMMIT))
    {
        if (((hdr0->flags & SSF_NAND_FLAG_EMPTY) != 0) && (hdr0->len == 0) &&
            (hdr0->sector < nand->sectorCount))
        { *hdrOut = *hdr0; *pageOut = 0; }
        return true;
    }
    for (i = 0; i < nand->partCount; i++)
    {
        img = nand->part[i].imagePages;
        if (_SSFNANDReadPage(nand, b, img, &kind, hdrOut) == false) return false;
        if ((kind == SSF_NAND_PAGE_GOOD) && (hdrOut->kind == SSF_NAND_KIND_COMMIT) &&
            ((hdrOut->flags & SSF_NAND_FLAG_EMPTY) == 0) && (hdrOut->len == img) &&
            (hdrOut->sector < nand->sectorCount) &&
            (_SSFNANDPartOf(nand, hdrOut->sector)->imagePages == img))
        {
            *pageOut = img;
            return true;
        }
    }
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Looks in block b, which has no good commit, for a log page: one is only written below a       */
/* commit that was verified, so it tells a commit that decayed from one that a cut tore. Returns */
/* false if a port read failed, else true with *isFoundOut, and if found the log page's header.  */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFNANDFindLog(SSFNAND_t *nand, uint16_t b, bool *isFoundOut, SSFNANDHdr_t *hdrOut)
{
    uint16_t p;
    uint8_t kind;

    *isFoundOut = false;
    for (p = 1u; p < nand->geo.pagesPerBlock; p++)
    {
        if (_SSFNANDReadPage(nand, b, p, &kind, hdrOut) == false) return false;
        if (kind == SSF_NAND_PAGE_CLEAN) return true;
        if ((kind >= SSF_NAND_PAGE_HDR) && (hdrOut->kind == SSF_NAND_KIND_LOG) &&
            (hdrOut->sector < nand->sectorCount))
        {
            *isFoundOut = true;
            return true;
        }
    }
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Looks in block b, whose page 0 holds kind0 and hdr0, for the layer's data: a commit, left in  */
/* readBuf with *pageOut its page, or the log of one that decayed, with *isDecayedOut true and   */
/* *pageOut SSF_NAND_NONE. *hdrOut is the header found. Returns false if a port read failed.     */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFNANDFindData(SSFNAND_t *nand, uint16_t b, uint8_t kind0,
                             const SSFNANDHdr_t *hdr0, uint16_t *pageOut, bool *isDecayedOut,
                             SSFNANDHdr_t *hdrOut)
{
    *isDecayedOut = false;
    if (_SSFNANDFindCommit(nand, b, kind0, hdr0, pageOut, hdrOut) == false) return false;
    if (*pageOut != SSF_NAND_NONE) return true;
    return _SSFNANDFindLog(nand, b, isDecayedOut, hdrOut);
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if bad mark byte mark may be a good block's 0xFF with a few bits flipped (its    */
/* spare byte may lack ECC): a mark made on purpose clears all or most bits.                     */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFNANDIsMarkFlipped(uint8_t mark)
{
    uint8_t ones = 0;

    for (; mark != 0; mark = (uint8_t)(mark >> 1)) ones = (uint8_t)(ones + (mark & 1u));
    return ones >= 5u;
}

/* --------------------------------------------------------------------------------------------- */
/* Says in *isOursOut if block b, whose page 0 holds kind and was read with bad mark byte mark,  */
/* not 0xFF, may still be one the layer wrote, to be told by its data: page 0 has a header and   */
/* the mark looks like flipped bits; or page 0 did not correct, so that neither the mark nor the */
/* missing header is the block's for sure, and page 1 has a header (C3-21). The layer writes to  */
/* no marked block, so a header in one means the mark was not there at Format. Returns false if  */
/* a port read failed.                                                                           */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFNANDIsMarkDoubted(SSFNAND_t *nand, uint16_t b, uint8_t kind, uint8_t mark,
                                  bool *isOursOut)
{
    SSFNANDHdr_t hdr;

    *isOursOut = false;
    if (kind >= SSF_NAND_PAGE_HDR) *isOursOut = _SSFNANDIsMarkFlipped(mark);
    else if (nand->readEcc == SSF_NAND_ECC_UNCORRECTABLE)
    {
        if (_SSFNANDReadPage(nand, b, 1u, &kind, &hdr) == false) return false;
        *isOursOut = (kind >= SSF_NAND_PAGE_HDR);
    }
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Erases every block of the device except factory bad ones (ND14); nand must not be mounted     */
/* and is left unmounted. A block that does not erase is left out. Returns false if the blocks   */
/* erased do not hold every virtual sector plus SSF_NAND_SPARE_BLOCKS (ND10; checked against the */
/* good blocks before any erase too), or a port read failed.                                     */
/* --------------------------------------------------------------------------------------------- */
bool SSFNANDFormat(SSFNAND_t *nand, void *portCtx, const SSFNANDGeometry_t *geo,
                   const SSFNANDPartConfig_t *parts, uint8_t partCount)
{
    SSFNANDHdr_t hdr0;
    SSFNANDHdr_t hdr;
    uint32_t need;
    uint16_t total;
    uint16_t good = 0;
    uint16_t b;
    uint16_t cp;
    uint8_t kind;
    uint8_t mark;
    bool isDecayed;
    bool isOurs;
    bool isOK = true;

    SSF_REQUIRE(nand != NULL);
    SSF_REQUIRE(nand->magic != SSF_NAND_MAGIC);
    total = _SSFNANDCheckConfig(geo, parts, partCount);
    need = (uint32_t)total + SSF_NAND_SPARE_BLOCKS;

    memset(nand, 0, sizeof(SSFNAND_t));
    _SSFNANDSetup(nand, portCtx, geo, parts, partCount, total);

    /* Find the factory bad blocks (DR08) and check the reserve before erasing anything */
    for (b = 0; isOK && (b < geo->blockCount); b++)
    {
        isOK = _SSFNANDReadPage(nand, b, 0, &kind, &hdr0);
        mark = nand->readBuf[geo->pageSize + geo->bbmOffset];
        isOurs = isOK && (mark == 0xffu);
        if (isOK && (isOurs == false))
        { isOK = _SSFNANDIsMarkDoubted(nand, b, kind, mark, &isOurs); }
        if (isOK && isOurs && (mark != 0xffu))
        {
            /* Not marked, for all the mark byte reads, if it holds the layer's data, as Mount */
            /* sees it                                                                         */
            isOK = _SSFNANDFindData(nand, b, kind, &hdr0, &cp, &isDecayed, &hdr);
            isOurs = isOK && ((cp != SSF_NAND_NONE) || isDecayed);
        }
        if (isOurs)
        {
            nand->blockState[b] = SSF_NAND_BLOCK_FREE;
            good++;
        }
        else nand->blockState[b] = SSF_NAND_BLOCK_BAD;
    }
    if (isOK && (good >= need))
    {
        good = 0;
        for (b = 0; b < geo->blockCount; b++)
        {
            if (nand->blockState[b] == SSF_NAND_BLOCK_BAD) continue;
            if (SSF_NAND_PORT_ERASE(portCtx, b)) good++;
        }
    }
    memset(nand, 0, sizeof(SSFNAND_t));
    return isOK && (good >= need);
}

/* --------------------------------------------------------------------------------------------- */
/* Records the commit hdr of block b, at page cp and left in readBuf, or only its log if         */
/* isDecayed, in nand's sector map; ORs its grown-bad map into failed (mapSize bytes).           */
/* --------------------------------------------------------------------------------------------- */
static void _SSFNANDMountCommit(SSFNAND_t *nand, uint16_t b, const SSFNANDHdr_t *hdr,
                                uint16_t cp, bool isDecayed, uint8_t *failed, uint32_t mapSize)
{
    SSFNANDSector_t *sec;
    uint32_t floor = 0;
    uint32_t j;

    /* The commit, or the log page of one that decayed, is placed: this mount saw it (C3-03) */
    _SSFNANDPlaced(nand, hdr->sequence);

    /* A commit: its grown-bad map and session floors count (ND16, A8-12); the highest   */
    /* generation per sector is active, the rest stale (DR05), also if its commit decayed: */
    /* never an older one                                                                 */
    if (isDecayed == false)
    {
        for (j = 0; j < mapSize; j++) failed[j] |= _SSFNANDPayloadByte(nand, nand->readBuf, j);
        for (j = SSF_NAND_FLOORS; j > 0; j--)
        {
            floor = _SSFNANDPayloadU32(nand, nand->readBuf, mapSize + (8u * (j - 1u)));
            _SSFNANDFloorAdd(nand, floor, _SSFNANDPayloadU32(nand, nand->readBuf,
                                                             mapSize + (8u * (j - 1u)) + 4u));
        }
        nand->eraseCount[b] = hdr->offset;
    }
    nand->blockSector[b] = hdr->sector;
    nand->blockState[b] = SSF_NAND_BLOCK_STALE;
    sec = &nand->sector[hdr->sector];
    if (hdr->generation >= sec->nextGeneration) sec->nextGeneration = hdr->generation + 1u;
    if ((sec->block == SSF_NAND_NONE) || (hdr->generation > sec->generation))
    {
        if (sec->block != SSF_NAND_NONE)
        {
            nand->blockState[sec->block] = SSF_NAND_BLOCK_STALE;
            sec->olderBlock = sec->block;
            sec->olderGeneration = sec->generation;
        }
        nand->blockState[b] = SSF_NAND_BLOCK_ACTIVE;
        sec->block = b;
        sec->generation = hdr->generation;
        sec->floor = floor;
        sec->flags = isDecayed ? SSF_NAND_SECTOR_DECAYED : 0;
        sec->commitPage = isDecayed ? 0 : cp;
        sec->nextPage = (uint16_t)(sec->commitPage + 1u);
        memset(sec->imageBad, 0, sizeof(sec->imageBad));
        if (isDecayed) return;
        for (j = 0; j < ((cp + 7u) / 8u); j++)
        {
            sec->imageBad[j] = _SSFNANDPayloadByte(nand, nand->readBuf,
                                                   mapSize + SSF_NAND_FLOORS_SIZE + j);
        }
    }
    else if ((sec->olderBlock == SSF_NAND_NONE) || (hdr->generation > sec->olderGeneration))
    {
        sec->olderBlock = b;
        sec->olderGeneration = hdr->generation;
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Gives every good block whose erase count Mount did not read (erased ahead and not yet used,   */
/* cut before its commit, or its commit decayed) the lowest count read. It still goes first, as  */
/* a block never used should, but its count no longer starts again from 0 at each boot, which    */
/* made the same few blocks take the erases (A3-05). A committed block's count is at least 1:    */
/* it was erased first.                                                                          */
/* --------------------------------------------------------------------------------------------- */
static void _SSFNANDMountCounts(SSFNAND_t *nand)
{
    uint32_t least = 0;
    uint16_t b;

    for (b = 0; b < nand->geo.blockCount; b++)
    {
        if ((nand->eraseCount[b] != 0) && ((least == 0) || (nand->eraseCount[b] < least)))
        { least = nand->eraseCount[b]; }
    }
    for (b = 0; b < nand->geo.blockCount; b++)
    {
        if ((nand->eraseCount[b] == 0) && (nand->blockState[b] != SSF_NAND_BLOCK_BAD))
        { nand->eraseCount[b] = least; }
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Classifies block b at Mount: bad, free, garbage, or a commit, recorded by                     */
/* _SSFNANDMountCommit(). Returns false if a port read failed.                                   */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFNANDMountBlock(SSFNAND_t *nand, uint16_t b, uint8_t *failed, uint32_t mapSize)
{
    SSFNANDHdr_t hdr0;
    SSFNANDHdr_t hdr;
    uint16_t cp;
    uint8_t kind;
    uint8_t mark;
    bool isDecayed;
    bool isOurs;
    bool isOK;

    nand->blockSector[b] = SSF_NAND_NONE;
    if (_SSFNANDReadPage(nand, b, 0, &kind, &hdr0) == false) return false;

    /* A marked block is bad (DR08), unless the mark looks like flipped bits, or came with a */
    /* page 0 that did not read, and the block holds the layer's data: the layer writes to   */
    /* no bad block, and two bad reads of page 0 must not hide a sector's data (C3-21)       */
    mark = nand->readBuf[nand->geo.pageSize + nand->geo.bbmOffset];
    if (mark != 0xffu)
    {
        if (_SSFNANDIsMarkDoubted(nand, b, kind, mark, &isOurs) == false) return false;
        if (isOurs == false) { nand->blockState[b] = SSF_NAND_BLOCK_BAD; return true; }
    }
    if (kind == SSF_NAND_PAGE_CLEAN) { nand->blockState[b] = SSF_NAND_BLOCK_FREE; return true; }
    isOK = _SSFNANDFindData(nand, b, kind, &hdr0, &cp, &isDecayed, &hdr);
    if ((isOK == false) || ((cp == SSF_NAND_NONE) && (isDecayed == false)))
    {
        nand->blockState[b] = (mark != 0xffu) ? SSF_NAND_BLOCK_BAD : SSF_NAND_BLOCK_GARBAGE;
        return isOK;
    }
    _SSFNANDMountCommit(nand, b, &hdr, cp, isDecayed, failed, mapSize);
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Drops each active block whose commit no mount can have seen (C3-01): a power cut left it, it  */
/* read erased since, and writes acknowledged since count on the sector without it. The sector   */
/* goes back to the newest of its other blocks; the dropped one is erased before the first       */
/* program or erase, and the sector's new generations stay above it. Returns false if a port     */
/* read failed.                                                                                  */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFNANDMountUnseen(SSFNAND_t *nand, uint8_t *failed, uint32_t mapSize)
{
    SSFNANDSector_t *sec;
    SSFNANDHdr_t hdr;
    uint16_t b;
    uint16_t s;
    uint8_t kind;

    for (s = 0; s < nand->sectorCount; s++)
    {
        sec = &nand->sector[s];
        while ((sec->block != SSF_NAND_NONE) && ((sec->flags & SSF_NAND_SECTOR_DECAYED) == 0))
        {
            if (_SSFNANDReadPage(nand, sec->block, sec->commitPage, &kind, &hdr) == false)
            { return false; }
            if ((kind != SSF_NAND_PAGE_GOOD) ||
                (_SSFNANDIsUnseen(nand, s, hdr.sequence) == false)) break;

            /* The block keeps its sector's name: see _SSFNANDFirm() */
            nand->blockState[sec->block] = SSF_NAND_BLOCK_CUT;
            sec->block = SSF_NAND_NONE;
            sec->olderBlock = SSF_NAND_NONE;
            for (b = 0; b < nand->geo.blockCount; b++)
            {
                if ((nand->blockState[b] == SSF_NAND_BLOCK_STALE) && (nand->blockSector[b] == s) &&
                    (_SSFNANDMountBlock(nand, b, failed, mapSize) == false)) return false;
            }
        }
    }
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Marks failed every block in grown-bad map failed that is neither active nor bad.              */
/* --------------------------------------------------------------------------------------------- */
static void _SSFNANDMountFailed(SSFNAND_t *nand, const uint8_t *failed)
{
    uint16_t b;

    for (b = 0; b < nand->geo.blockCount; b++)
    {
        if (((failed[b / 8u] & (1u << (b % 8u))) != 0) &&
            (nand->blockState[b] != SSF_NAND_BLOCK_ACTIVE) &&
            (nand->blockState[b] != SSF_NAND_BLOCK_BAD))
        { nand->blockState[b] = SSF_NAND_BLOCK_FAILED; }
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Reads each active block's log and marks the sectors whose last used page a cut may have left  */
/* marginal (ND04 b, plan 10.1): the one with the newest page of all, any whose last page is a   */
/* cut program's or does not read, and all once the page sequence has run out. A last log page   */
/* that did not read, with a header older than another sector's last page, is no cut program, as */
/* a sector with one is rewritten before any other page is programmed: it decayed, and stays     */
/* indexed so that its bytes read false (A3-03). What a last page is, is decided from the one    */
/* read of the scan: a page a cut left may read differently each time, and the index and the     */
/* marks would not agree (C3-20); a page that did not read is read once more for the sequence in */
/* its header, which is the same whenever a header reads. Returns false if a port read failed.   */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFNANDMountWeak(SSFNAND_t *nand)
{
    SSFNANDSector_t *sec;
    SSFNANDSector_t *newest = NULL;
    SSFNANDHdr_t hdr;
    uint32_t sequence = 0;
    uint32_t seq;
    uint16_t s;
    uint16_t p;
    uint8_t kind;
    bool isSeqEnd;

    /* The newest of the last pages that read */
    for (s = 0; s < nand->sectorCount; s++)
    {
        sec = &nand->sector[s];
        if (sec->block == SSF_NAND_NONE) continue;
        sec->flags |= SSF_NAND_SECTOR_SUSPECT;
        if ((sec->flags & SSF_NAND_SECTOR_DECAYED) != 0) continue;
        if (_SSFNANDScanLog(nand, s, SSF_NAND_NONE, &seq) == false) return false;

        /* A last page that reads and that a mount saw is placed, and with it every last */
        /* page taken for decayed below, which is older; one left out is not (C3-03)     */
        _SSFNANDPlaced(nand, seq);

        /* Is it the page the last mount that wrote found newest, and did not rewrite? Then */
        /* its sector is rewritten as if it were the newest still (C3-09)                   */
        if ((seq != 0) && _SSFNANDIsDue(nand, seq)) sec->flags |= SSF_NAND_SECTOR_WEAK;
        if ((seq != 0) && (seq >= sequence))
        {
            sequence = seq;
            newest = sec;
        }
    }

    /* At the end of the sequence no page is newer than another: none is taken for decayed */
    isSeqEnd = (nand->sequence == SSF_NAND_SEQ_MAX);
    if (isSeqEnd)
    {
        sequence = 0;
        newest = NULL;
    }
    if (newest != NULL) newest->flags |= (SSF_NAND_SECTOR_WEAK | SSF_NAND_SECTOR_NEWEST);

    /* Each last log page that did not read: cut, or decayed? */
    for (s = 0; s < nand->sectorCount; s++)
    {
        sec = &nand->sector[s];
        if ((sec->block == SSF_NAND_NONE) || ((sec->flags & SSF_NAND_SECTOR_DECAYED) != 0))
        { continue; }
        if (isSeqEnd) sec->flags |= SSF_NAND_SECTOR_WEAK;
        if ((sec->flags & SSF_NAND_SECTOR_LASTBAD) == 0) continue;
        p = (uint16_t)(sec->nextPage - 1u);
        if (_SSFNANDReadPage(nand, sec->block, p, &kind, &hdr) == false) return false;

        /* Older than another sector's last page: it decayed, unless that page is of a mount */
        /* that found this one newest and did not get to rewrite its sector (C3-09)           */
        if (_SSFNANDIsLogHdr(nand, s, kind, &hdr) && (hdr.sequence < sequence) &&
            (_SSFNANDIsDue(nand, hdr.sequence) == false)) continue;

        /* Cut: the pages below it are indexed again, without it */
        sec->flags &= (uint8_t)((~SSF_NAND_SECTOR_LASTBAD) & 0xFFu);
        sec->flags |= SSF_NAND_SECTOR_WEAK;
        memset(nand->logLen[s], 0, sizeof(nand->logLen[s]));
        if (_SSFNANDScanLog(nand, s, p, &seq) == false) return false;
    }
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Finds the garbage blocks that hold a compaction newer than their sector's data, which a cut   */
/* stopped. Its commit may be there and read later, so new generations go above it, and the      */
/* block is landed: were its erase cut too, the commit could stay over image pages that are      */
/* gone. The sector is rewritten first, which frees the block (F2-03). So it is when the cut     */
/* came before the commit: the compaction may have been the rewrite of a sector whose last page  */
/* a cut left marginal, which read at the mount before and may read erased at this one, and the  */
/* image pages put this mount's start above that page (C3-20). So is the commit of an upper      */
/* erase, at page 0; one with no header left names no sector, and its block is erased first of   */
/* all (A3-07). Returns false if a port read failed.                                             */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFNANDMountLanded(SSFNAND_t *nand)
{
    SSFNANDSector_t *sec;
    SSFNANDHdr_t hdr;
    uint16_t b;
    uint8_t kind;

    for (b = 0; b < nand->geo.blockCount; b++)
    {
        if (nand->blockState[b] != SSF_NAND_BLOCK_GARBAGE) continue;
        if (_SSFNANDReadPage(nand, b, 0, &kind, &hdr) == false) return false;
        /* Is page 0 used with no header? It may be the commit of an upper erase that a cut left */
        /* unreadable: were it to read at a later mount, its sector would read erased after      */
        /* writes that were acknowledged. The first program or erase erases the block (A3-07)    */
        if (kind < SSF_NAND_PAGE_HDR) { nand->blockState[b] = SSF_NAND_BLOCK_CUT; continue; }
        if (((hdr.kind != SSF_NAND_KIND_IMAGE) && (hdr.kind != SSF_NAND_KIND_COMMIT)) ||
            (hdr.sector >= nand->sectorCount)) continue;
        sec = &nand->sector[hdr.sector];
        if ((sec->block != SSF_NAND_NONE) && (hdr.generation <= sec->generation)) continue;

        /* An image page, of a compaction cut before or in its commit, which may read blank; */
        /* or a commit, an upper erase's, cut, with its header whole (A3-07)                  */
        if (hdr.generation >= sec->nextGeneration) sec->nextGeneration = hdr.generation + 1u;
        nand->blockState[b] = SSF_NAND_BLOCK_LANDED;
        nand->blockSector[b] = hdr.sector;
        if ((sec->block != SSF_NAND_NONE) && ((sec->flags & SSF_NAND_SECTOR_DECAYED) == 0))
        { sec->flags |= SSF_NAND_SECTOR_WEAK; }
    }
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Mounts the layer on the device behind portCtx: reads page 0 of every block (and the commit    */
/* page of image blocks) and the log of each active block, writes nothing (DR03, plan 8.3, 9.1). */
/* Returns false if a port read failed, leaving nand unmounted.                                  */
/* --------------------------------------------------------------------------------------------- */
bool SSFNANDMount(SSFNAND_t *nand, void *portCtx, const SSFNANDGeometry_t *geo,
                  const SSFNANDPartConfig_t *parts, uint8_t partCount)
{
    uint8_t failed[SSF_NAND_MAP_SIZE];
    uint32_t mapSize;
    uint16_t total;
    uint16_t b;
    uint16_t s;
    uint8_t i;
    bool isOK = true;

    SSF_REQUIRE(nand != NULL);
    SSF_REQUIRE(nand->magic != SSF_NAND_MAGIC);
    total = _SSFNANDCheckConfig(geo, parts, partCount);

    memset(nand, 0, sizeof(SSFNAND_t));
    _SSFNANDSetup(nand, portCtx, geo, parts, partCount, total);
    for (s = 0; s < total; s++)
    {
        nand->sector[s].block = SSF_NAND_NONE;
        nand->sector[s].olderBlock = SSF_NAND_NONE;
        nand->sector[s].nextGeneration = 1u;
    }
    memset(failed, 0, sizeof(failed));
    mapSize = ((uint32_t)geo->blockCount + 7u) / 8u;

    /* Each block: bad, free, committed, or garbage */
    for (b = 0; isOK && (b < geo->blockCount); b++)
    { isOK = _SSFNANDMountBlock(nand, b, failed, mapSize); }

    /* A commit that no mount saw is not its sector's (C3-01) */
    if (isOK) isOK = _SSFNANDMountUnseen(nand, failed, mapSize);

    /* Grown bad blocks are never allocated again; an active block keeps its data */
    if (isOK) _SSFNANDMountFailed(nand, failed);
    if (isOK) _SSFNANDMountCounts(nand);

    /* Each active block's log; its last used page is suspect (ND04 b, plan 10.1) */
    if (isOK) isOK = _SSFNANDMountWeak(nand);
    if (isOK) isOK = _SSFNANDMountLanded(nand);
    if (isOK == false)
    {
        memset(nand, 0, sizeof(SSFNAND_t));
        return false;
    }

    /* This session's floor, and the highest page it placed: every page a later mount finds */
    /* above that, in a block committed before this mount, this mount did not see (A8-12,   */
    /* C3-03)                                                                               */
    _SSFNANDFloorAdd(nand, nand->sequence, nand->placed);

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
    /* that is not answering for one whose other sectors are damaged (A8-03)                  */
    if (nand->isPortDown)
    { isOK = _SSFNANDReadPage(nand, nand->readBlock, nand->readPage, &kind, &hdr); }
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
/* Port program: writes len bytes of data at partition offset offset, inside one sector, over    */
/* bytes not programmed since its last erase (U2). Returns true once on NAND and verified (U1).  */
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
    /* rewrite its index entries at any time (A3-08). Asserted after the release                */
    SSF_NAND_THREAD_SYNC_ACQUIRE(nand);
    isUnwritten = _SSFNANDIsUnwritten(nand, s, within, (uint32_t)len);
    if (isUnwritten) isOK = _SSFNANDProgramBody(nand, s, within, data, (uint32_t)len);
    SSF_NAND_THREAD_SYNC_RELEASE(nand);
    SSF_REQUIRE(isUnwritten);
    return isOK;
}

/* --------------------------------------------------------------------------------------------- */
/* Port erase start: erases the sector at partition offset offset (a sector start) by giving it  */
/* a fresh block committed empty (plan 8.5), after the image of an erased sector if it is the    */
/* first commit after a mount (C3-01); done on return. A sector with no block, or an empty block */
/* with only its commit page used, at page 0, and not suspect, costs nothing. Returns false if   */
/* no block could be committed.                                                                  */
/* --------------------------------------------------------------------------------------------- */
bool SSFNANDEraseStart(void *ctx, uint32_t offset)
{
    SSFNANDPart_t *part = _SSFNANDPartFromCtx(ctx);
    SSFNAND_t *nand = part->nand;
    SSFNANDSector_t *sec;
    uint16_t s;
    bool isMerged;
    bool isOK = true;

    SSF_REQUIRE((offset % part->sectorSize) == 0);
    SSF_REQUIRE((offset / part->sectorSize) < part->sectorCount);
    s = (uint16_t)(part->firstSector + (offset / part->sectorSize));
    sec = &nand->sector[s];

    /* Skipped only for a block with no used page after its commit, read in full this mount */
    /* (not suspect, 10.1) and not LOST. Not for the image of an erased sector (C3-01): an   */
    /* image page may not read, which the erase is to clear                                  */
    SSF_NAND_THREAD_SYNC_ACQUIRE(nand);
    if ((sec->block != SSF_NAND_NONE) &&
        ((sec->commitPage != 0) || (sec->nextPage > 1u) ||
         ((sec->flags & (SSF_NAND_SECTOR_LOST | SSF_NAND_SECTOR_REWRITE)) != 0)))
    {
        isOK = _SSFNANDCheckLast(nand, s) && _SSFNANDFirm(nand, s);

        /* The first commit after a mount follows the image of an erased sector (C3-01) */
        if (isOK && nand->isCommitted) isOK = _SSFNANDAlloc(nand, s);
        else if (isOK) isOK = _SSFNANDCompact(nand, s, 0, NULL, 0, true, &isMerged);
    }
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

/* --------------------------------------------------------------------------------------------- */
/* Reads the next used page of an active block, round robin, past the page cache (plan 10.3).    */
/* Returns true if it marked a sector for a rewrite.                                             */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFNANDPatrol(SSFNAND_t *nand)
{
    SSFNANDSector_t *sec;
    SSFNANDHdr_t hdr;
    uint16_t tries;
    uint16_t page;
    uint8_t before;
    uint8_t kind;

    for (tries = 0; tries <= nand->sectorCount; tries++)
    {
        if (nand->patrolSector >= nand->sectorCount) nand->patrolSector = 0;
        sec = &nand->sector[nand->patrolSector];
        if ((sec->block == SSF_NAND_NONE) || (nand->patrolPage >= sec->nextPage))
        {
            nand->patrolSector++;
            nand->patrolPage = 0;
            continue;
        }
        page = nand->patrolPage;
        nand->patrolPage++;

        /* The patrol is back at the sector: the task may rewrite it for a scrub again (C3-07) */
        if (page == 0) sec->flags &= (uint8_t)((~SSF_NAND_SECTOR_SCRUBBED) & 0xFFu);
        before = sec->flags;
        if (nand->readBlock == sec->block) nand->isReadValid = false;
        if (_SSFNANDReadPage(nand, sec->block, page, &kind, &hdr) == false) return false;

        /* A suspect page scrubs at any correction (ND18) */
        if (((sec->flags & SSF_NAND_SECTOR_SUSPECT) != 0) &&
            (page == (sec->nextPage - 1u)) && (nand->readEcc == SSF_NAND_ECC_CORRECTED))
        { sec->flags |= SSF_NAND_SECTOR_SCRUB; }
        return ((before & SSF_NAND_SECTOR_SCRUB) == 0) &&
               ((sec->flags & SSF_NAND_SECTOR_SCRUB) != 0);
    }
    return false;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if programs and erases fail until the volumes and nand are mounted again: a page */
/* a power cut left marginal read at Mount and no longer does (F2-11).                           */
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
/* Background step for the app to pump (ND11, plan 9.4, 10.2..10.4), one of, in order: erases    */
/* the least-worn free, stale or garbage block while fewer than SSF_NAND_PRE_ERASED are erased   */
/* ahead; compacts a sector marked for a scrub, once in each round of the patrol (C3-07); reads  */
/* one page on patrol. Returns true if it erased or programmed, or the patrol marked a sector;   */
/* false after a plain patrol read.                                                              */
/* --------------------------------------------------------------------------------------------- */
bool SSFNANDTask(SSFNAND_t *nand)
{
    uint16_t b;
    uint16_t s;
    uint16_t erased = 0;
    bool isMerged;
    bool isWork = false;

    SSF_REQUIRE(nand != NULL);
    SSF_REQUIRE(nand->magic == SSF_NAND_MAGIC);

    SSF_NAND_THREAD_SYNC_ACQUIRE(nand);
    for (b = 0; b < nand->geo.blockCount; b++)
    { if (nand->blockState[b] == SSF_NAND_BLOCK_ERASED) erased++; }
    /* Fewer than SSF_NAND_PRE_ERASED, written so that no type's range decides it at 0 (C3-18) */
    b = SSF_NAND_NONE;
    if (((uint32_t)erased + 1u) <= SSF_NAND_PRE_ERASED) b = _SSFNANDLeastWorn(nand, false, false);
    if (b != SSF_NAND_NONE)
    {
        if (_SSFNANDErase(nand, b)) nand->blockState[b] = SSF_NAND_BLOCK_ERASED;
        isWork = true;
    }
    for (s = 0; (isWork == false) && (s < nand->sectorCount); s++)
    {
        /* A sector the task rewrote waits for the patrol to come round to it: where most */
        /* reads correct bits, the pages of the rewrite are marked again at once, and the */
        /* task would wear the device with no write from above (C3-07)                    */
        if ((nand->sector[s].block == SSF_NAND_NONE) ||
            ((nand->sector[s].flags & SSF_NAND_SECTOR_SCRUB) == 0) ||
            ((nand->sector[s].flags & (SSF_NAND_SECTOR_DECAYED | SSF_NAND_SECTOR_LOST |
                                       SSF_NAND_SECTOR_SCRUBBED)) != 0))
        { continue; }
        /* On failure the mark goes: a later read or program finds the sector again */
        if ((_SSFNANDFirm(nand, s) == false) ||
            (_SSFNANDCompact(nand, s, 0, NULL, 0, false, &isMerged) == false))
        { nand->sector[s].flags &= (uint8_t)((~SSF_NAND_SECTOR_SCRUB) & 0xFFu); }
        else nand->sector[s].flags |= SSF_NAND_SECTOR_SCRUBBED;
        isWork = true;
    }
    if (isWork == false) isWork = _SSFNANDPatrol(nand);
    SSF_NAND_THREAD_SYNC_RELEASE(nand);
    return isWork;
}
