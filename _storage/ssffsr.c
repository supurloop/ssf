/* --------------------------------------------------------------------------------------------- */
/* Small System Framework                                                                        */
/*                                                                                               */
/* ssffsr.c                                                                                      */
/* Provides a power-fail-safe record log on NOR flash with persistent service tracking.          */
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
#include "ssffsr.h"
#include "ssfcrc32.h"

#if SSF_FSR_ENABLE_STORAGE_SIM == 1
#include "ssffssim.h"
#define SSF_FSR_PORT_READ(ctx, offset, buf, len) SSFFSSimRead(ctx, offset, buf, len)
#define SSF_FSR_PORT_PROGRAM(ctx, offset, data, len) SSFFSSimProgram(ctx, offset, data, len)
#define SSF_FSR_PORT_ERASE(ctx, offset) SSFFSSimErase(ctx, offset)
#endif /* SSF_FSR_ENABLE_STORAGE_SIM */
#if !defined(SSF_FSR_PORT_READ) || !defined(SSF_FSR_PORT_PROGRAM) || !defined(SSF_FSR_PORT_ERASE)
#error SSF_FSR_ENABLE_STORAGE_SIM is 0: define SSF_FSR_PORT_READ, _PROGRAM and _ERASE.
#endif

/* --------------------------------------------------------------------------------------------- */
/* Defines                                                                                       */
/* --------------------------------------------------------------------------------------------- */
#define SSF_FSR_INIT_MAGIC (0x52534653ul)    /* 'SFSR' */
#define SSF_FSR_READER_MAGIC (0x44525346ul)  /* 'FSRD' */
#define SSF_FSR_HEADER_MAGIC (0x52534653ul)  /* 'S','F','S','R' on flash */
#define SSF_FSR_SECTOR_OFFSET(i) ((uint32_t)(i) * (uint32_t)SSF_FSR_SECTOR_SIZE)

/* --------------------------------------------------------------------------------------------- */
/* Module variables                                                                              */
/* --------------------------------------------------------------------------------------------- */
static uint32_t _ssfFSRMountCount;     /* Source of mount ids that tie readers to a mount */

/* --------------------------------------------------------------------------------------------- */
/* Stores v at p as 8 little-endian bytes.                                                       */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSRPutU64(uint8_t *p, uint64_t v)
{
    SSF_PUTU32LE(&p[0], (uint32_t)v);
    SSF_PUTU32LE(&p[4], (uint32_t)(v >> 32));
}

/* --------------------------------------------------------------------------------------------- */
/* Returns the 8 little-endian bytes at p.                                                       */
/* --------------------------------------------------------------------------------------------- */
static uint64_t _SSFFSRGetU64(const uint8_t *p)
{
    return ((uint64_t)SSF_GETU32LE(&p[4]) << 32) | (uint64_t)SSF_GETU32LE(&p[0]);
}

/* --------------------------------------------------------------------------------------------- */
/* Stores v at p as 2 little-endian bytes.                                                       */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSRPutU16(uint8_t *p, uint16_t v)
{
    p[0] = (uint8_t)v;
    p[1] = (uint8_t)(v >> 8);
}

/* --------------------------------------------------------------------------------------------- */
/* Returns the 2 little-endian bytes at p.                                                       */
/* --------------------------------------------------------------------------------------------- */
static uint16_t _SSFFSRGetU16(const uint8_t *p)
{
    return (uint16_t)(p[0] | ((uint16_t)p[1] << 8));
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if every byte of buf is erased (0xff).                                           */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFFSRIsErased(const uint8_t *buf, size_t len)
{
    size_t i;

    for (i = 0; i < len; i++) { if (buf[i] != 0xffu) return false; }
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Encodes hdr into the SSF_FSR_RECORD_AREA bytes programmed for a sector header (S23); the      */
/* bytes after the CRC are zero padding.                                                         */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSRHeaderEncode(const SSFFSRHeader_t *hdr, uint8_t *buf, size_t bufSize)
{
    uint8_t c;

    SSF_REQUIRE(hdr != NULL);
    SSF_REQUIRE(buf != NULL);
    SSF_REQUIRE(bufSize >= SSF_FSR_RECORD_AREA);

    memset(buf, 0, SSF_FSR_RECORD_AREA);
    SSF_PUTU32LE(&buf[0], SSF_FSR_HEADER_MAGIC);
    buf[4] = hdr->version;
    buf[5] = hdr->flags;
    buf[6] = hdr->programUnit;
    SSF_PUTU32LE(&buf[8], hdr->sectorSize);
    _SSFFSRPutU16(&buf[12], hdr->sectorCount);
    _SSFFSRPutU16(&buf[14], hdr->sectorIndex);
    SSF_PUTU32LE(&buf[16], hdr->sequence);
    _SSFFSRPutU64(&buf[20], hdr->sectorStart);
    _SSFFSRPutU64(&buf[28], hdr->streamStart);
    for (c = 0; c < SSF_FSR_CURSOR_SLOTS; c++)
    {
        _SSFFSRPutU64(&buf[36u + (8u * c)], hdr->cursor[c]);
    }
    memcpy(&buf[68], hdr->kcv, SSF_FSR_KCV_SIZE);
    SSF_PUTU32LE(&buf[76], SSFCRC32(buf, 76u, SSF_CRC32_INITIAL));
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if buf holds a sector header (magic and CRC good), decoded into hdr; version,    */
/* flags and geometry are returned as stored for the caller to judge.                            */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFFSRHeaderDecode(const uint8_t *buf, size_t bufLen, SSFFSRHeader_t *hdr)
{
    uint8_t c;

    SSF_REQUIRE(buf != NULL);
    SSF_REQUIRE(bufLen >= SSF_FSR_HEADER_SIZE);
    SSF_REQUIRE(hdr != NULL);

    memset(hdr, 0, sizeof(SSFFSRHeader_t));
    if (SSF_GETU32LE(&buf[0]) != SSF_FSR_HEADER_MAGIC) return false;
    if (SSF_GETU32LE(&buf[76]) != SSFCRC32(buf, 76u, SSF_CRC32_INITIAL)) return false;
    hdr->version = buf[4];
    hdr->flags = buf[5];
    hdr->programUnit = buf[6];
    hdr->sectorSize = SSF_GETU32LE(&buf[8]);
    hdr->sectorCount = _SSFFSRGetU16(&buf[12]);
    hdr->sectorIndex = _SSFFSRGetU16(&buf[14]);
    hdr->sequence = SSF_GETU32LE(&buf[16]);
    hdr->sectorStart = _SSFFSRGetU64(&buf[20]);
    hdr->streamStart = _SSFFSRGetU64(&buf[28]);
    for (c = 0; c < SSF_FSR_CURSOR_SLOTS; c++)
    {
        hdr->cursor[c] = _SSFFSRGetU64(&buf[36u + (8u * c)]);
    }
    memcpy(hdr->kcv, &buf[68], SSF_FSR_KCV_SIZE);
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if rec is a record header the decoder accepts (S25).                             */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFFSRIsRecHdrValid(const SSFFSRRecHdr_t *rec)
{
    SSF_REQUIRE(rec != NULL);

    if (rec->type == SSF_FSR_REC_TYPE_DATA)
    {
        return (rec->length > 0) && (rec->length <= SSF_FSR_MAX_RECORD) && (rec->consumer == 0);
    }
    if (rec->type == SSF_FSR_REC_TYPE_SERVICE)
    {
        return (rec->length == SSF_FSR_SERVICE_LEN) && (rec->consumer < SSF_FSR_CURSOR_SLOTS);
    }
    return false;
}

/* --------------------------------------------------------------------------------------------- */
/* Encodes rec into the SSF_FSR_REC_HDR_SIZE bytes of a record header (S25).                     */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSRRecHdrEncode(const SSFFSRRecHdr_t *rec, uint8_t *buf, size_t bufSize)
{
    SSF_REQUIRE(rec != NULL);
    SSF_REQUIRE(_SSFFSRIsRecHdrValid(rec));
    SSF_REQUIRE(buf != NULL);
    SSF_REQUIRE(bufSize >= SSF_FSR_REC_HDR_SIZE);

    _SSFFSRPutU16(&buf[0], rec->length);
    buf[2] = rec->type;
    buf[3] = rec->consumer;
    SSF_PUTU32LE(&buf[4], SSFCRC32(buf, 4u, SSF_CRC32_INITIAL));
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if buf holds a valid record header (CRC, type, length, consumer), decoded into   */
/* rec.                                                                                          */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFFSRRecHdrDecode(const uint8_t *buf, size_t bufLen, SSFFSRRecHdr_t *rec)
{
    SSF_REQUIRE(buf != NULL);
    SSF_REQUIRE(bufLen >= SSF_FSR_REC_HDR_SIZE);
    SSF_REQUIRE(rec != NULL);

    memset(rec, 0, sizeof(SSFFSRRecHdr_t));
    if (SSF_GETU32LE(&buf[4]) != SSFCRC32(buf, 4u, SSF_CRC32_INITIAL)) return false;
    rec->length = _SSFFSRGetU16(&buf[0]);
    rec->type = buf[2];
    rec->consumer = buf[3];
    if (_SSFFSRIsRecHdrValid(rec)) return true;
    memset(rec, 0, sizeof(SSFFSRRecHdr_t));
    return false;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if len bytes of data were programmed at offset and read back equal.              */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFFSRProgramVerify(void *ctx, uint32_t offset, const uint8_t *data, size_t len)
{
    uint8_t work[SSF_FSR_WORK_BUF_SIZE];
    size_t done;
    size_t chunk;

    SSF_REQUIRE(data != NULL);
    SSF_REQUIRE((len > 0) && ((len % SSF_FSR_PROGRAM_UNIT) == 0));

    if (SSF_FSR_PORT_PROGRAM(ctx, offset, data, len) == false) return false;
    for (done = 0; done < len; done += chunk)
    {
        chunk = SSF_MIN(len - done, sizeof(work));
        if (SSF_FSR_PORT_READ(ctx, offset + (uint32_t)done, work, chunk) == false) return false;
        if (memcmp(work, &data[done], chunk) != 0) return false;
    }
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if sector i was erased and reads back fully erased.                              */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFFSREraseVerify(void *ctx, uint16_t i)
{
    uint8_t work[SSF_FSR_WORK_BUF_SIZE];
    uint32_t done;
    size_t chunk;

    if (SSF_FSR_PORT_ERASE(ctx, SSF_FSR_SECTOR_OFFSET(i)) == false) return false;
    for (done = 0; done < SSF_FSR_SECTOR_SIZE; done += (uint32_t)chunk)
    {
        chunk = SSF_MIN((size_t)(SSF_FSR_SECTOR_SIZE - done), sizeof(work));
        if (SSF_FSR_PORT_READ(ctx, SSF_FSR_SECTOR_OFFSET(i) + done, work, chunk) == false)
        { return false; }
        if (_SSFFSRIsErased(work, chunk) == false) return false;
    }
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if sector i's header reads and decodes into hdr (any version).                   */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFFSRReadHeader(void *ctx, uint16_t i, SSFFSRHeader_t *hdr)
{
    uint8_t buf[SSF_FSR_HEADER_SIZE];

    SSF_REQUIRE(hdr != NULL);

    if (SSF_FSR_PORT_READ(ctx, SSF_FSR_SECTOR_OFFSET(i), buf, sizeof(buf)) == false)
    {
        memset(hdr, 0, sizeof(SSFFSRHeader_t));
        return false;
    }
    return _SSFFSRHeaderDecode(buf, sizeof(buf), hdr);
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if len bytes at offset read back erased.                                         */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFFSRIsBlank(void *ctx, uint32_t offset, uint32_t len)
{
    uint8_t work[SSF_FSR_WORK_BUF_SIZE];
    uint32_t done;
    size_t chunk;

    for (done = 0; done < len; done += (uint32_t)chunk)
    {
        chunk = SSF_MIN((size_t)(len - done), sizeof(work));
        if (SSF_FSR_PORT_READ(ctx, offset + done, work, chunk) == false) return false;
        if (_SSFFSRIsErased(work, chunk) == false) return false;
    }
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns the size of the check stored after each record's payload on vol.                      */
/* --------------------------------------------------------------------------------------------- */
static uint32_t _SSFFSRCheckSize(const SSFFSRVol_t *vol)
{
    SSF_REQUIRE(vol != NULL);

    return vol->encrypted ? SSF_FSR_TAG_SIZE : SSF_FSR_REC_CRC_SIZE;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if hdr is a version-1 header of this build's geometry for sector i of n.         */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFFSRIsHeaderOurs(const SSFFSRHeader_t *hdr, uint16_t i, uint16_t n)
{
    SSF_REQUIRE(hdr != NULL);

    return (hdr->version == SSF_FSR_FORMAT_VERSION) &&
           ((hdr->flags & (uint8_t)~SSF_FSR_HEADER_FLAG_ENCRYPTED) == 0) &&
           (hdr->programUnit == SSF_FSR_PROGRAM_UNIT) &&
           (hdr->sectorSize == SSF_FSR_SECTOR_SIZE) && (hdr->sectorCount == n) &&
           (hdr->sectorIndex == i);
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if the check of the record at pos in sector i (header rec) is good.              */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFFSRIsRecordGood(const SSFFSRVol_t *vol, uint16_t i, uint32_t pos,
                                const SSFFSRRecHdr_t *rec)
{
    uint8_t work[SSF_FSR_WORK_BUF_SIZE];
    uint32_t offset = SSF_FSR_SECTOR_OFFSET(i) + pos;
    uint32_t len = SSF_FSR_REC_HDR_SIZE + rec->length;
    uint32_t done;
    uint32_t crc = SSF_CRC32_INITIAL;
    size_t chunk;

    SSF_REQUIRE(vol != NULL);
    SSF_REQUIRE(rec != NULL);
    SSF_REQUIRE(vol->encrypted == false);   /* Tags arrive with encryption (SS-M07) */

    /* CRC-32 over the record header and the payload, then compare with the stored check */
    for (done = 0; done < len; done += (uint32_t)chunk)
    {
        chunk = SSF_MIN((size_t)(len - done), sizeof(work));
        if (SSF_FSR_PORT_READ(vol->ctx, offset + done, work, chunk) == false) return false;
        crc = SSFCRC32(work, chunk, crc);
    }
    if (SSF_FSR_PORT_READ(vol->ctx, offset + len, work, SSF_FSR_REC_CRC_SIZE) == false)
    { return false; }
    return SSF_GETU32LE(work) == crc;
}

/* --------------------------------------------------------------------------------------------- */
/* Walks the head sector's records: sets headPos and isHeadClosed and raises the service         */
/* cursors from good service records. A torn tail (undecodable header, record past the sector    */
/* end, bad last check, or anything not blank after the last record) closes the head (S28, S29). */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSRScanHead(SSFFSRVol_t *vol)
{
    uint8_t buf[SSF_FSR_REC_HDR_SIZE];
    SSFFSRRecHdr_t rec;
    uint32_t base;
    uint32_t pos = SSF_FSR_RECORD_AREA;
    uint32_t lastPos = 0;
    uint32_t size;
    uint64_t through;
    bool isLast = false;
    bool isLastGood = false;
    bool isTorn = false;

    SSF_REQUIRE(vol != NULL);

    base = SSF_FSR_SECTOR_OFFSET(vol->head);
    memset(&rec, 0, sizeof(rec));
    while ((SSF_FSR_SECTOR_SIZE - pos) >= SSF_FSR_REC_HDR_SIZE)
    {
        /* Erased header: the end; anything else must be a record that fits the sector */
        if (SSF_FSR_PORT_READ(vol->ctx, base + pos, buf, sizeof(buf)) == false)
        { isTorn = true; break; }
        if (_SSFFSRIsErased(buf, sizeof(buf))) break;
        if (_SSFFSRRecHdrDecode(buf, sizeof(buf), &rec) == false) { isTorn = true; break; }
        size = SSF_FSR_RECORD_SIZE((uint32_t)rec.length, _SSFFSRCheckSize(vol));
        if (size > (SSF_FSR_SECTOR_SIZE - pos)) { isTorn = true; break; }
        isLast = true;
        lastPos = pos;
        isLastGood = false;

        /* A good service record raises its consumer's cursor (never lowers it) */
        if (rec.type == SSF_FSR_REC_TYPE_SERVICE)
        {
            isLastGood = _SSFFSRIsRecordGood(vol, vol->head, pos, &rec);
            if (isLastGood && SSF_FSR_PORT_READ(vol->ctx, base + pos + SSF_FSR_REC_HDR_SIZE, buf,
                                                SSF_FSR_SERVICE_LEN))
            {
                through = _SSFFSRGetU64(buf);
                if (through > vol->serviceCursor[rec.consumer])
                { vol->serviceCursor[rec.consumer] = through; }
            }
        }
        pos += size;
    }

    /* A cut inside the last record's program leaves its check bad: end before it (S29) */
    if ((isTorn == false) && isLast)
    {
        if (rec.type == SSF_FSR_REC_TYPE_DATA)
        { isLastGood = _SSFFSRIsRecordGood(vol, vol->head, lastPos, &rec); }
        if (isLastGood == false) { isTorn = true; pos = lastPos; }
    }

    /* A torn program can clear bits after a header that still reads erased (S06 amended) */
    if ((isTorn == false) &&
        (_SSFFSRIsBlank(vol->ctx, base + pos, SSF_FSR_SECTOR_SIZE - pos) == false))
    { isTorn = true; }
    vol->headPos = pos;
    vol->isHeadClosed = isTorn;
}

/* --------------------------------------------------------------------------------------------- */
/* Rebuilds vol's ring from flash: head, window and head sector (section 15.2). Writes nothing.  */
/* --------------------------------------------------------------------------------------------- */
static SSFFSROutcome_t _SSFFSRMountScan(SSFFSRVol_t *vol, bool isKey)
{
    SSFFSRHeader_t hdr;
    SSFFSRHeader_t h;
    uint64_t nextStart;
    uint16_t n;
    uint16_t i;
    uint16_t j;
    uint16_t k;
    bool isAny = false;

    SSF_REQUIRE(vol != NULL);

    /* The head is the newest decodable header of any version */
    n = vol->sectorCount;
    memset(&hdr, 0, sizeof(hdr));
    for (i = 0; i < n; i++)
    {
        if (_SSFFSRReadHeader(vol->ctx, i, &h) && ((isAny == false) ||
                                                   (h.sequence > hdr.sequence)))
        {
            memcpy(&hdr, &h, sizeof(hdr));
            vol->head = i;
            isAny = true;
        }
    }
    if (isAny == false) return SSF_FSR_OUTCOME_NOT_FORMATTED;
    if (_SSFFSRIsHeaderOurs(&hdr, vol->head, n) == false) return SSF_FSR_OUTCOME_MISMATCH;
    vol->encrypted = ((hdr.flags & SSF_FSR_HEADER_FLAG_ENCRYPTED) != 0);
    if (vol->encrypted != isKey) return SSF_FSR_OUTCOME_KEY;
    vol->headSequence = hdr.sequence;
    vol->headStart = hdr.sectorStart;
    vol->streamStart = hdr.streamStart;
    memcpy(vol->serviceCursor, hdr.cursor, sizeof(vol->serviceCursor));

    /* Window: back from the head while each sector continues the ring (S30: stop at a hole) */
    vol->oldest = vol->head;
    vol->windowCount = 1;
    nextStart = hdr.sectorStart;
    for (k = 1; ((k + 1u) < n) && (k < hdr.sequence); k++)
    {
        j = (uint16_t)((vol->head + n - k) % n);
        if ((_SSFFSRReadHeader(vol->ctx, j, &h) == false) ||
            (_SSFFSRIsHeaderOurs(&h, j, n) == false) || (h.flags != hdr.flags) ||
            (h.sequence != (hdr.sequence - k)) || (h.sectorStart < hdr.streamStart) ||
            (h.sectorStart >= nextStart)) break;
        vol->oldest = j;
        vol->windowCount++;
        nextStart = h.sectorStart;
    }
    vol->startOffset = nextStart;

    /* Head sector: end, torn tail, service records */
    _SSFFSRScanHead(vol);
    vol->endOffset = vol->headStart + (vol->headPos - SSF_FSR_RECORD_AREA);
    vol->isSpareBlank = false;
    return SSF_FSR_OUTCOME_OK;
}

/* --------------------------------------------------------------------------------------------- */
/* Asserts the port instance matches this build's geometry and holds sectorCount sectors.        */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSRRequirePortGeometry(void *ctxOpt, uint16_t sectorCount)
{
#if SSF_FSR_ENABLE_STORAGE_SIM == 1
    uint16_t simSectorCount;
    size_t simSectorSize;
    size_t simProgramUnit;

    SSF_REQUIRE(ctxOpt != NULL);
    SSFFSSimGetGeometry((const SSFFSSim_t *)ctxOpt, &simSectorCount, &simSectorSize,
                        &simProgramUnit);
    SSF_REQUIRE((simSectorSize == SSF_FSR_SECTOR_SIZE) &&
                (simProgramUnit == SSF_FSR_PROGRAM_UNIT));
    SSF_REQUIRE(simSectorCount >= sectorCount);
#else
    SSF_UNUSED_PTR(ctxOpt);
    SSF_UNUSED_INT(sectorCount);
#endif /* SSF_FSR_ENABLE_STORAGE_SIM */
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if sectorCount is at least the minimum and the volume fits 32-bit offsets.       */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFFSRIsSectorCountValid(uint16_t sectorCount)
{
    return (sectorCount >= SSF_FSR_MIN_SECTORS) &&
           (((uint64_t)sectorCount * (uint64_t)SSF_FSR_SECTOR_SIZE) <= 0xfffffffful);
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if the key arguments are consistent with each other and the build.               */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFFSRIsKeyValid(const uint8_t *keyOpt, size_t keyLen)
{
    /* Is a key given? */
    if (keyOpt == NULL)
    {
        /* No, length must be 0 */
        return (keyLen == 0);
    }
    else
    {
        /* Yes, encryption must be compiled in and the key must be full size */
#if SSF_FSR_ENABLE_ENCRYPTION == 1
        return (keyLen == SSF_FSR_KEY_SIZE);
#else
        return false;
#endif /* SSF_FSR_ENABLE_ENCRYPTION */
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if reader was initialized on vol during its current mount.                       */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFFSRIsReaderOf(const SSFFSRReader_t *reader, const SSFFSRVol_t *vol)
{
    return (reader != NULL) && (reader->magic == SSF_FSR_READER_MAGIC) && (reader->vol == vol) &&
           (reader->mountId == vol->mountId);
}

/* --------------------------------------------------------------------------------------------- */
/* Sets *outcomeOpt to outcome when outcomeOpt is not NULL.                                      */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSRSetOutcome(SSFFSROutcome_t *outcomeOpt, SSFFSROutcome_t outcome)
{
    SSF_REQUIRE((outcome > SSF_FSR_OUTCOME_MIN) && (outcome < SSF_FSR_OUTCOME_MAX));

    if (outcomeOpt != NULL) *outcomeOpt = outcome;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if the volume was formatted, else false with the reason in *outcomeOpt.          */
/* --------------------------------------------------------------------------------------------- */
bool SSFFSRFormat(void *ctxOpt, uint16_t sectorCount, const uint8_t *keyOpt, size_t keyLen,
                  SSFFSROutcome_t *outcomeOpt)
{
    SSFFSRHeader_t hdr;
    uint8_t buf[SSF_FSR_RECORD_AREA];
    uint32_t maxSequence = 0;
    uint64_t newStart = 0;
    uint16_t head = 0;
    uint16_t i;
    uint8_t c;
    bool isAnyValid = false;

    SSF_REQUIRE(_SSFFSRIsSectorCountValid(sectorCount));
    SSF_REQUIRE(_SSFFSRIsKeyValid(keyOpt, keyLen));
    _SSFFSRRequirePortGeometry(ctxOpt, sectorCount);

    /* Key check value derivation arrives with encryption (SS-M07) */
    if (keyOpt != NULL) SSF_ERROR();

    /* Read only: the newest sequence, where it is, and an offset beyond every old record */
    for (i = 0; i < sectorCount; i++)
    {
        if ((_SSFFSRReadHeader(ctxOpt, i, &hdr) == false) ||
            (hdr.version != SSF_FSR_FORMAT_VERSION)) continue;
        if (hdr.sectorStart > (0xffffffffffffffffull - hdr.sectorSize))
        {
            _SSFFSRSetOutcome(outcomeOpt, SSF_FSR_OUTCOME_MISMATCH);
            return false;
        }
        if ((hdr.sectorStart + hdr.sectorSize) > newStart)
        { newStart = hdr.sectorStart + hdr.sectorSize; }
        if ((isAnyValid == false) || (hdr.sequence > maxSequence))
        {
            maxSequence = hdr.sequence;
            head = i;
            isAnyValid = true;
        }
    }

    /* A sequence that cannot rise would reuse nonces: refuse with no flash activity */
    if (maxSequence == 0xfffffffful)
    {
        _SSFFSRSetOutcome(outcomeOpt, SSF_FSR_OUTCOME_MISMATCH);
        return false;
    }

    /* The new head follows the old head (the old erase-ahead spare), else sector 0 (S24) */
    if (isAnyValid) head = (uint16_t)((head + 1u) % sectorCount);
    memset(&hdr, 0, sizeof(hdr));
    hdr.version = SSF_FSR_FORMAT_VERSION;
    hdr.programUnit = SSF_FSR_PROGRAM_UNIT;
    hdr.sectorSize = SSF_FSR_SECTOR_SIZE;
    hdr.sectorCount = sectorCount;
    hdr.sectorIndex = head;
    hdr.sequence = maxSequence + 1u;
    hdr.sectorStart = newStart;
    hdr.streamStart = newStart;
    for (c = 0; c < SSF_FSR_CURSOR_SLOTS; c++) hdr.cursor[c] = newStart;
    _SSFFSRHeaderEncode(&hdr, buf, sizeof(buf));

    /* Erase and write the head, then erase the next sector as the erase-ahead spare (S07) */
    if ((_SSFFSREraseVerify(ctxOpt, head) == false) ||
        (_SSFFSRProgramVerify(ctxOpt, SSF_FSR_SECTOR_OFFSET(head), buf, sizeof(buf)) == false) ||
        (_SSFFSREraseVerify(ctxOpt, (uint16_t)((head + 1u) % sectorCount)) == false))
    {
        _SSFFSRSetOutcome(outcomeOpt, SSF_FSR_OUTCOME_DEVICE);
        return false;
    }
    _SSFFSRSetOutcome(outcomeOpt, SSF_FSR_OUTCOME_OK);
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if the volume was mounted, else false with the reason in *outcomeOpt.            */
/* --------------------------------------------------------------------------------------------- */
bool SSFFSRMount(SSFFSRVol_t *vol, void *ctxOpt, uint16_t sectorCount, const uint8_t *keyOpt,
                 size_t keyLen, SSFFSROutcome_t *outcomeOpt)
{
    SSFFSROutcome_t outcome;

    SSF_REQUIRE(vol != NULL);
    SSF_REQUIRE(vol->magic != SSF_FSR_INIT_MAGIC);
    SSF_REQUIRE(_SSFFSRIsSectorCountValid(sectorCount));
    SSF_REQUIRE(_SSFFSRIsKeyValid(keyOpt, keyLen));
    _SSFFSRRequirePortGeometry(ctxOpt, sectorCount);

    /* Key check arrives with encryption (SS-M07) */
    if (keyOpt != NULL) SSF_ERROR();

    memset(vol, 0, sizeof(SSFFSRVol_t));
    vol->ctx = ctxOpt;
    vol->sectorCount = sectorCount;
    outcome = _SSFFSRMountScan(vol, false);
    if (outcome != SSF_FSR_OUTCOME_OK)
    {
        memset(vol, 0, sizeof(SSFFSRVol_t));
        _SSFFSRSetOutcome(outcomeOpt, outcome);
        return false;
    }

    /* A new id per mount, never 0, so readers of an earlier mount are rejected */
    _ssfFSRMountCount++;
    if (_ssfFSRMountCount == 0) _ssfFSRMountCount++;
    vol->mountId = _ssfFSRMountCount;
    vol->magic = SSF_FSR_INIT_MAGIC;
    _SSFFSRSetOutcome(outcomeOpt, SSF_FSR_OUTCOME_OK);
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Unmounts the volume; it may then be mounted again. Its readers become invalid.                */
/* --------------------------------------------------------------------------------------------- */
void SSFFSRUnmount(SSFFSRVol_t *vol)
{
    SSF_REQUIRE(vol != NULL);
    SSF_REQUIRE(vol->magic == SSF_FSR_INIT_MAGIC);

    memset(vol, 0, sizeof(SSFFSRVol_t));
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if data was appended as one record, else false with the reason in *outcomeOpt.   */
/* --------------------------------------------------------------------------------------------- */
bool SSFFSRAppend(SSFFSRVol_t *vol, const uint8_t *data, size_t dataLen,
                  SSFFSROutcome_t *outcomeOpt)
{
    SSF_REQUIRE(vol != NULL);
    SSF_REQUIRE(vol->magic == SSF_FSR_INIT_MAGIC);
    SSF_REQUIRE(data != NULL);
    SSF_REQUIRE((dataLen > 0) && (dataLen <= SSF_FSR_MAX_RECORD));

    SSF_UNUSED_PTR(outcomeOpt);
    SSF_ERROR();
    return false;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if the volume was emptied, else false with the reason in *outcomeOpt.            */
/* --------------------------------------------------------------------------------------------- */
bool SSFFSRReset(SSFFSRVol_t *vol, SSFFSROutcome_t *outcomeOpt)
{
    SSF_REQUIRE(vol != NULL);
    SSF_REQUIRE(vol->magic == SSF_FSR_INIT_MAGIC);

    SSF_UNUSED_PTR(outcomeOpt);
    SSF_ERROR();
    return false;
}

/* --------------------------------------------------------------------------------------------- */
/* Fills stat with the volume's window and free space.                                           */
/* --------------------------------------------------------------------------------------------- */
void SSFFSRStat(SSFFSRVol_t *vol, SSFFSRStat_t *stat)
{
    uint64_t freeLen;

    SSF_REQUIRE(vol != NULL);
    SSF_REQUIRE(vol->magic == SSF_FSR_INIT_MAGIC);
    SSF_REQUIRE(stat != NULL);

    /* The head's room, plus whole sectors that can open before a roll-over drops data */
    freeLen = vol->isHeadClosed ? 0 : (uint64_t)(SSF_FSR_SECTOR_SIZE - vol->headPos);
    freeLen += (uint64_t)(vol->sectorCount - 1u - vol->windowCount) *
               (uint64_t)(SSF_FSR_SECTOR_SIZE - SSF_FSR_RECORD_AREA);
    memset(stat, 0, sizeof(SSFFSRStat_t));
    stat->startOffset = vol->startOffset;
    stat->endOffset = vol->endOffset;
    stat->freeLen = (freeLen > 0xfffffffful) ? 0xfffffffful : (uint32_t)freeLen;
    stat->sectorCount = vol->sectorCount;
    stat->encrypted = vol->encrypted;
}

/* --------------------------------------------------------------------------------------------- */
/* Initializes reader on vol at the oldest record, the end, or consumer's service cursor.        */
/* --------------------------------------------------------------------------------------------- */
void SSFFSRReaderInit(SSFFSRVol_t *vol, SSFFSRReader_t *reader, SSFFSRFrom_t from,
                      uint8_t consumer)
{
    SSF_REQUIRE(vol != NULL);
    SSF_REQUIRE(vol->magic == SSF_FSR_INIT_MAGIC);
    SSF_REQUIRE(reader != NULL);
    SSF_REQUIRE((from > SSF_FSR_FROM_MIN) && (from < SSF_FSR_FROM_MAX));
    SSF_REQUIRE((from != SSF_FSR_FROM_SERVICE) || (consumer < SSF_FSR_MAX_CONSUMERS));

    memset(reader, 0, sizeof(SSFFSRReader_t));
    reader->vol = vol;
    reader->mountId = vol->mountId;
    if (from == SSF_FSR_FROM_OLDEST) reader->offset = vol->startOffset;
    else if (from == SSF_FSR_FROM_END) reader->offset = vol->endOffset;
    else reader->offset = vol->serviceCursor[consumer];
    reader->magic = SSF_FSR_READER_MAGIC;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true with the next whole record in buf, else false with the reason in *outcomeOpt.    */
/* bufSize 0 (buf may then be NULL) asks the next record's length.                               */
/* --------------------------------------------------------------------------------------------- */
bool SSFFSRReadRecord(SSFFSRVol_t *vol, SSFFSRReader_t *reader, uint8_t *buf, size_t bufSize,
                      size_t *recordLen, SSFFSROutcome_t *outcomeOpt)
{
    SSF_REQUIRE(vol != NULL);
    SSF_REQUIRE(vol->magic == SSF_FSR_INIT_MAGIC);
    SSF_REQUIRE(_SSFFSRIsReaderOf(reader, vol));
    SSF_REQUIRE((buf != NULL) || (bufSize == 0));
    SSF_REQUIRE(recordLen != NULL);

    SSF_UNUSED_PTR(outcomeOpt);
    SSF_ERROR();
    return false;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns the logical offset of the reader's next record.                                       */
/* --------------------------------------------------------------------------------------------- */
uint64_t SSFFSRTell(const SSFFSRReader_t *reader)
{
    SSF_REQUIRE(reader != NULL);
    SSF_REQUIRE(reader->magic == SSF_FSR_READER_MAGIC);

    return reader->offset;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if consumer's records before throughOffset are recorded as serviced, else false  */
/* with the reason in *outcomeOpt.                                                               */
/* --------------------------------------------------------------------------------------------- */
bool SSFFSRService(SSFFSRVol_t *vol, uint8_t consumer, uint64_t throughOffset,
                   SSFFSROutcome_t *outcomeOpt)
{
    SSF_REQUIRE(vol != NULL);
    SSF_REQUIRE(vol->magic == SSF_FSR_INIT_MAGIC);
    SSF_REQUIRE(consumer < SSF_FSR_MAX_CONSUMERS);
    SSF_REQUIRE(throughOffset <= vol->endOffset);

    SSF_UNUSED_PTR(outcomeOpt);
    SSF_ERROR();
    return false;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns consumer's service cursor: the logical offset of its oldest unserviced record.        */
/* --------------------------------------------------------------------------------------------- */
uint64_t SSFFSRServiceTell(SSFFSRVol_t *vol, uint8_t consumer)
{
    SSF_REQUIRE(vol != NULL);
    SSF_REQUIRE(vol->magic == SSF_FSR_INIT_MAGIC);
    SSF_REQUIRE(consumer < SSF_FSR_MAX_CONSUMERS);

    return vol->serviceCursor[consumer];
}

#if SSF_CONFIG_FSR_UNIT_TEST == 1
/* --------------------------------------------------------------------------------------------- */
/* Unit test hooks for the on-flash encoders and decoders.                                       */
/* --------------------------------------------------------------------------------------------- */
void _SSFFSRHeaderEncodeForTest(const SSFFSRHeader_t *hdr, uint8_t *buf, size_t bufSize)
{
    _SSFFSRHeaderEncode(hdr, buf, bufSize);
}

bool _SSFFSRHeaderDecodeForTest(const uint8_t *buf, size_t bufLen, SSFFSRHeader_t *hdr)
{
    return _SSFFSRHeaderDecode(buf, bufLen, hdr);
}

void _SSFFSRRecHdrEncodeForTest(const SSFFSRRecHdr_t *rec, uint8_t *buf, size_t bufSize)
{
    _SSFFSRRecHdrEncode(rec, buf, bufSize);
}

bool _SSFFSRRecHdrDecodeForTest(const uint8_t *buf, size_t bufLen, SSFFSRRecHdr_t *rec)
{
    return _SSFFSRRecHdrDecode(buf, bufLen, rec);
}
#endif /* SSF_CONFIG_FSR_UNIT_TEST */
