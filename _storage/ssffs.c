/* --------------------------------------------------------------------------------------------- */
/* Small System Framework                                                                        */
/*                                                                                               */
/* ssffs.c                                                                                       */
/* Provides a power-fail-safe file system for configuration files on NOR flash.                  */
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
#include "ssffs.h"

/* --------------------------------------------------------------------------------------------- */
/* Defines                                                                                       */
/* --------------------------------------------------------------------------------------------- */
#define SSF_FS_INIT_MAGIC (0x53534653ul)   /* 'SSFS' */
#define SSF_FS_HEADER_MAGIC (0x53534653ul) /* Sector header magic, stored little endian */
#define SSF_FS_SLOT_MAGIC (0x5au)
#define SSF_FS_SECTOR_OFFSET(i) ((uint32_t)((uint32_t)(i) * (uint32_t)SSF_FS_SECTOR_SIZE))
#define SSF_FS_SLOT_OFFSET(i, k) \
    (SSF_FS_SECTOR_OFFSET(i) + SSF_FS_HEADER_REGION + ((uint32_t)(k) * SSF_FS_SLOT_REGION))
#define SSF_FS_NO_SECTOR (0xffffu)
#define SSF_FS_SECTOR_CAP (SSF_FS_SECTOR_SIZE - SSF_FS_HEADER_REGION)

#if SSF_FS_MAX_EXTENTS > 32u
#error SSF_FS_MAX_EXTENTS (derived from the options) must be at most 32.
#endif
#if (SSF_FS_MAX_FILE_SIZE + SSF_FS_TAG_SIZE) > 65535u
#error SSF_FS_MAX_FILE_SIZE + SSF_FS_TAG_SIZE must fit the 16-bit stored length.
#endif

/* Mount scratch for one index entry while its versions are resolved (D81) */
typedef struct
{
    uint32_t bound;                    /* Only sequences below this are candidates */
    uint32_t fileCRC;
    uint32_t mask;                     /* Extents collected */
    bool hasBound;
    bool hasCandidate;
    bool isBad;
    bool isPending;
    bool isDone;
} SSFFSMountScratch_t;

#if SSF_FS_ENABLE_STORAGE_SIM == 1
#include "ssffssim.h"
#define SSF_FS_PORT_READ(ctx, offset, buf, len) SSFFSSimRead(ctx, offset, buf, len)
#define SSF_FS_PORT_PROGRAM(ctx, offset, data, len) SSFFSSimProgram(ctx, offset, data, len)
#define SSF_FS_PORT_ERASE(ctx, offset) SSFFSSimErase(ctx, offset)
#else
#if !defined(SSF_FS_PORT_READ) || !defined(SSF_FS_PORT_PROGRAM) || !defined(SSF_FS_PORT_ERASE)
#error SSF_FS_ENABLE_STORAGE_SIM is 0: define SSF_FS_PORT_READ, _PROGRAM and _ERASE.
#endif
#endif /* SSF_FS_ENABLE_STORAGE_SIM */

/* --------------------------------------------------------------------------------------------- */
/* Returns true if nameStr is 1..SSF_FS_NAME_MAX_LEN characters from A-Z a-z 0-9 . _ -.          */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFFSIsNameValid(const char *nameStr)
{
    size_t i;
    char c;

    if (nameStr == NULL) return false;
    for (i = 0; i <= SSF_FS_NAME_MAX_LEN; i++)
    {
        c = nameStr[i];
        if (c == 0) return (i > 0);
        if (((c >= 'A') && (c <= 'Z')) || ((c >= 'a') && (c <= 'z')) ||
            ((c >= '0') && (c <= '9')) || (c == '.') || (c == '_') || (c == '-')) continue;
        return false;
    }
    return false;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if the key arguments are consistent with each other and the build.              */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFFSIsKeyValid(const uint8_t *keyOpt, size_t keyLen)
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
#if SSF_FS_ENABLE_ENCRYPTION == 1
        return (keyLen == SSF_FS_KEY_SIZE);
#else
        return false;
#endif /* SSF_FS_ENABLE_ENCRYPTION */
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Sets *outcomeOpt to outcome when outcomeOpt is not NULL.                                      */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSSetOutcome(SSFFSOutcome_t *outcomeOpt, SSFFSOutcome_t outcome)
{
    SSF_REQUIRE((outcome > SSF_FS_OUTCOME_MIN) && (outcome < SSF_FS_OUTCOME_MAX));

    if (outcomeOpt != NULL) *outcomeOpt = outcome;
}

/* --------------------------------------------------------------------------------------------- */
/* Stores v little endian at p.                                                                  */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSPutU16(uint8_t *p, uint16_t v)
{
    p[0] = (uint8_t)v;
    p[1] = (uint8_t)(v >> 8);
}

/* --------------------------------------------------------------------------------------------- */
/* Returns the little endian 16-bit value at p.                                                  */
/* --------------------------------------------------------------------------------------------- */
static uint16_t _SSFFSGetU16(const uint8_t *p)
{
    return (uint16_t)((uint16_t)p[0] | (uint16_t)((uint16_t)p[1] << 8));
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if len bytes at buf are all 0xFF.                                                */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFFSIsErased(const uint8_t *buf, size_t len)
{
    size_t i;

    for (i = 0; i < len; i++) { if (buf[i] != 0xffu) return false; }
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Encodes hdr into the SSF_FS_HEADER_PROG_SIZE bytes programmed for a sector header (D73).      */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSHeaderEncode(const SSFFSHeader_t *hdr, uint8_t *buf, size_t bufSize)
{
    SSF_REQUIRE(hdr != NULL);
    SSF_REQUIRE(buf != NULL);
    SSF_REQUIRE(bufSize >= SSF_FS_HEADER_PROG_SIZE);

    memset(buf, 0, SSF_FS_HEADER_PROG_SIZE);
    SSF_PUTU32LE(&buf[0], SSF_FS_HEADER_MAGIC);
    buf[4] = hdr->version;
    buf[5] = hdr->flags;
    buf[6] = hdr->programUnit;
    buf[7] = hdr->nameMaxLen;
    SSF_PUTU32LE(&buf[8], hdr->sectorSize);
    _SSFFSPutU16(&buf[12], hdr->sectorCount);
    _SSFFSPutU16(&buf[14], hdr->sectorIndex);
    SSF_PUTU32LE(&buf[16], hdr->generation);
    SSF_PUTU32LE(&buf[20], hdr->eraseCount);
    memcpy(&buf[24], hdr->kcv, SSF_FS_KCV_SIZE);
    SSF_PUTU32LE(&buf[32], SSFCRC32(buf, 32u, SSF_CRC32_INITIAL));
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if buf holds a header with good magic and CRC, decoded to hdr; version, flags    */
/* and geometry are returned as stored for the caller to judge.                                  */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFFSHeaderDecode(const uint8_t *buf, size_t bufLen, SSFFSHeader_t *hdr)
{
    SSF_REQUIRE(buf != NULL);
    SSF_REQUIRE(bufLen >= SSF_FS_HEADER_SIZE);
    SSF_REQUIRE(hdr != NULL);

    if (SSF_GETU32LE(&buf[0]) != SSF_FS_HEADER_MAGIC) return false;
    if (SSF_GETU32LE(&buf[32]) != SSFCRC32(buf, 32u, SSF_CRC32_INITIAL)) return false;
    memset(hdr, 0, sizeof(SSFFSHeader_t));
    hdr->version = buf[4];
    hdr->flags = buf[5];
    hdr->programUnit = buf[6];
    hdr->nameMaxLen = buf[7];
    hdr->sectorSize = SSF_GETU32LE(&buf[8]);
    hdr->sectorCount = _SSFFSGetU16(&buf[12]);
    hdr->sectorIndex = _SSFFSGetU16(&buf[14]);
    hdr->generation = SSF_GETU32LE(&buf[16]);
    hdr->eraseCount = SSF_GETU32LE(&buf[20]);
    memcpy(hdr->kcv, &buf[24], SSF_FS_KCV_SIZE);
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if the slot's fields obey D74 (name, flags, extent numbering, data placement).   */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFFSIsSlotValid(const SSFFSSlot_t *slot)
{
    SSF_REQUIRE(slot != NULL);

    if ((slot->flags & (uint8_t)~SSF_FS_SLOT_FLAG_TOMBSTONE) != 0) return false;
    if (_SSFFSIsNameValid(slot->name) == false) return false;
    if (slot->flags & SSF_FS_SLOT_FLAG_TOMBSTONE)
    {
        /* Tombstone has fixed fields */
        return (slot->extIndex == 0) && (slot->extCount == 1) && (slot->offset == 0) &&
               (slot->length == 0) && (slot->extCRC == 0) && (slot->fileCRC == 0);
    }
    if (slot->extIndex >= slot->extCount) return false;
    if ((slot->offset % SSF_FS_PROGRAM_UNIT) != 0) return false;
    if (slot->offset < SSF_FS_HEADER_REGION) return false;
    return (((uint32_t)slot->offset + slot->length) <= SSF_FS_SECTOR_SIZE);
}

/* --------------------------------------------------------------------------------------------- */
/* Encodes slot into the SSF_FS_SLOT_PROG_SIZE bytes programmed for a slot (D74).                */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSSlotEncode(const SSFFSSlot_t *slot, uint8_t *buf, size_t bufSize)
{
    size_t nameLen;

    SSF_REQUIRE(slot != NULL);
    SSF_REQUIRE(buf != NULL);
    SSF_REQUIRE(bufSize >= SSF_FS_SLOT_PROG_SIZE);
    SSF_REQUIRE(_SSFFSIsSlotValid(slot));

    memset(buf, 0, SSF_FS_SLOT_PROG_SIZE);
    buf[0] = SSF_FS_SLOT_MAGIC;
    buf[1] = slot->flags;
    buf[2] = slot->extIndex;
    buf[3] = slot->extCount;
    SSF_PUTU32LE(&buf[4], slot->sequence);
    _SSFFSPutU16(&buf[8], slot->offset);
    _SSFFSPutU16(&buf[10], slot->length);
    SSF_PUTU32LE(&buf[12], slot->extCRC);
    SSF_PUTU32LE(&buf[16], slot->fileCRC);
    nameLen = strlen(slot->name);
    memcpy(&buf[20], slot->name, nameLen);
    SSF_PUTU32LE(&buf[35], SSFCRC32(buf, 35u, SSF_CRC32_INITIAL));
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if buf holds a valid slot (magic, CRC and D74 field rules), decoded to slot.     */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFFSSlotDecode(const uint8_t *buf, size_t bufLen, SSFFSSlot_t *slot)
{
    size_t i;
    bool isEnd = false;

    SSF_REQUIRE(buf != NULL);
    SSF_REQUIRE(bufLen >= SSF_FS_SLOT_SIZE);
    SSF_REQUIRE(slot != NULL);

    if (buf[0] != SSF_FS_SLOT_MAGIC) return false;
    if (SSF_GETU32LE(&buf[35]) != SSFCRC32(buf, 35u, SSF_CRC32_INITIAL)) return false;

    /* Name: zero padding only after the first NUL */
    for (i = 0; i < SSF_FS_NAME_MAX_LEN; i++)
    {
        if (buf[20 + i] == 0) isEnd = true;
        else if (isEnd) return false;
    }

    memset(slot, 0, sizeof(SSFFSSlot_t));
    slot->flags = buf[1];
    slot->extIndex = buf[2];
    slot->extCount = buf[3];
    slot->sequence = SSF_GETU32LE(&buf[4]);
    slot->offset = _SSFFSGetU16(&buf[8]);
    slot->length = _SSFFSGetU16(&buf[10]);
    slot->extCRC = SSF_GETU32LE(&buf[12]);
    slot->fileCRC = SSF_GETU32LE(&buf[16]);
    memcpy(slot->name, &buf[20], SSF_FS_NAME_MAX_LEN);
    return _SSFFSIsSlotValid(slot);
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if len bytes of data were programmed at offset and read back equal (G07).        */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFFSProgramVerify(void *ctx, uint32_t offset, const uint8_t *data, size_t len)
{
    uint8_t work[SSF_FS_WORK_BUF_SIZE];
    size_t done;
    size_t chunk;

    SSF_REQUIRE(data != NULL);
    SSF_REQUIRE((len > 0) && ((len % SSF_FS_PROGRAM_UNIT) == 0));

    if (SSF_FS_PORT_PROGRAM(ctx, offset, data, len) == false) return false;
    for (done = 0; done < len; done += chunk)
    {
        chunk = SSF_MIN(len - done, sizeof(work));
        if (SSF_FS_PORT_READ(ctx, offset + (uint32_t)done, work, chunk) == false) return false;
        if (memcmp(work, &data[done], chunk) != 0) return false;
    }
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if sector i was erased and reads back fully erased (G07).                        */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFFSEraseVerify(void *ctx, uint16_t i)
{
    uint8_t work[SSF_FS_WORK_BUF_SIZE];
    uint32_t done;
    size_t chunk;

    if (SSF_FS_PORT_ERASE(ctx, SSF_FS_SECTOR_OFFSET(i)) == false) return false;
    for (done = 0; done < SSF_FS_SECTOR_SIZE; done += (uint32_t)chunk)
    {
        chunk = SSF_MIN((size_t)(SSF_FS_SECTOR_SIZE - done), sizeof(work));
        if (SSF_FS_PORT_READ(ctx, SSF_FS_SECTOR_OFFSET(i) + done, work, chunk) == false)
        { return false; }
        if (_SSFFSIsErased(work, chunk) == false) return false;
    }
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if sector i reads as a valid header of this format version, copied to hdr.       */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFFSReadHeader(void *ctx, uint16_t i, SSFFSHeader_t *hdr)
{
    uint8_t buf[SSF_FS_HEADER_SIZE];

    SSF_REQUIRE(hdr != NULL);

    if (SSF_FS_PORT_READ(ctx, SSF_FS_SECTOR_OFFSET(i), buf, sizeof(buf)) == false) return false;
    if (_SSFFSHeaderDecode(buf, sizeof(buf), hdr) == false) return false;
    return (hdr->version == SSF_FS_FORMAT_VERSION);
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if sector i may hold readable files of the volume whose newest generation is     */
/* oldGen: a header of oldGen with this build's geometry and a first slot that is not erased.    */
/* Unreadable or foreign-geometry sectors are treated as holding files (conservative).           */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFFSSectorHasFiles(void *ctx, uint16_t i, uint32_t oldGen)
{
    uint8_t buf[SSF_FS_HEADER_SIZE];
    uint8_t slot[SSF_FS_SLOT_REGION];
    SSFFSHeader_t hdr;

    if (SSF_FS_PORT_READ(ctx, SSF_FS_SECTOR_OFFSET(i), buf, sizeof(buf)) == false) return true;
    if (_SSFFSHeaderDecode(buf, sizeof(buf), &hdr) == false) return false;
    if (hdr.version != SSF_FS_FORMAT_VERSION) return true;
    if (hdr.generation != oldGen) return false;
    if ((hdr.programUnit != SSF_FS_PROGRAM_UNIT) || (hdr.sectorSize != SSF_FS_SECTOR_SIZE) ||
        (hdr.nameMaxLen != SSF_FS_NAME_MAX_LEN)) return true;
    if (SSF_FS_PORT_READ(ctx, SSF_FS_SECTOR_OFFSET(i) + SSF_FS_HEADER_REGION, slot,
                         sizeof(slot)) == false) return true;
    return (_SSFFSIsErased(slot, sizeof(slot)) == false);
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if sector i was erased and given a new header; else false (device failure).      */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFFSFormatSector(void *ctx, uint16_t i, uint16_t sectorCount, uint32_t generation,
                               uint32_t maxEraseCount)
{
    SSFFSHeader_t hdr;
    uint8_t buf[SSF_FS_HEADER_PROG_SIZE];
    uint32_t eraseCount = maxEraseCount;

    /* Keep this sector's own erase count when its header is valid (D37) */
    if (_SSFFSReadHeader(ctx, i, &hdr)) eraseCount = hdr.eraseCount;
    if (eraseCount < 0xfffffffful) eraseCount++;

    if (_SSFFSEraseVerify(ctx, i) == false) return false;
    memset(&hdr, 0, sizeof(hdr));
    hdr.version = SSF_FS_FORMAT_VERSION;
    hdr.programUnit = SSF_FS_PROGRAM_UNIT;
    hdr.nameMaxLen = SSF_FS_NAME_MAX_LEN;
    hdr.sectorSize = SSF_FS_SECTOR_SIZE;
    hdr.sectorCount = sectorCount;
    hdr.sectorIndex = i;
    hdr.generation = generation;
    hdr.eraseCount = eraseCount;
    _SSFFSHeaderEncode(&hdr, buf, sizeof(buf));
    return _SSFFSProgramVerify(ctx, SSF_FS_SECTOR_OFFSET(i), buf, sizeof(buf));
}

/* --------------------------------------------------------------------------------------------- */
/* Asserts the port instance matches this build's geometry and holds sectorCount sectors (D71).  */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSRequirePortGeometry(void *ctxOpt, uint16_t sectorCount)
{
#if SSF_FS_ENABLE_STORAGE_SIM == 1
    uint16_t simSectorCount;
    size_t simSectorSize;
    size_t simProgramUnit;

    SSF_REQUIRE(ctxOpt != NULL);
    SSFFSSimGetGeometry((const SSFFSSim_t *)ctxOpt, &simSectorCount, &simSectorSize,
                        &simProgramUnit);
    SSF_REQUIRE((simSectorSize == SSF_FS_SECTOR_SIZE) && (simProgramUnit == SSF_FS_PROGRAM_UNIT));
    SSF_REQUIRE(simSectorCount >= sectorCount);
#else
    SSF_UNUSED_PTR(ctxOpt);
    SSF_UNUSED_INT(sectorCount);
#endif /* SSF_FS_ENABLE_STORAGE_SIM */
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if the volume was formatted, else false with the reason in *outcomeOpt.          */
/* --------------------------------------------------------------------------------------------- */
bool SSFFSFormat(void *ctxOpt, uint16_t sectorCount, const uint8_t *keyOpt, size_t keyLen,
                 SSFFSOutcome_t *outcomeOpt)
{
    SSFFSHeader_t hdr;
    uint32_t maxGen = 0;
    uint32_t maxEraseCount = 0;
    uint32_t newGen;
    uint16_t i;
    uint8_t pass;
    bool hasFiles;

    SSF_REQUIRE((sectorCount >= SSF_FS_MIN_SECTORS) && (sectorCount <= SSF_FS_MAX_SECTORS));
    SSF_REQUIRE(_SSFFSIsKeyValid(keyOpt, keyLen));
    _SSFFSRequirePortGeometry(ctxOpt, sectorCount);
    /* Encrypted volumes need the key check value, added with encryption (FS-M08) */
    if (keyOpt != NULL) { SSF_ERROR(); }

    /* Pass 1, reads only: newest generation and highest erase count of valid headers */
    for (i = 0; i < sectorCount; i++)
    {
        if (_SSFFSReadHeader(ctxOpt, i, &hdr))
        {
            if (hdr.generation > maxGen) maxGen = hdr.generation;
            if (hdr.eraseCount > maxEraseCount) maxEraseCount = hdr.eraseCount;
        }
    }
    if (maxGen == 0xfffffffful)
    {
        _SSFFSSetOutcome(outcomeOpt, SSF_FS_OUTCOME_MISMATCH);
        return false;
    }
    newGen = maxGen + 1u;

    /* Pass 2: file-free sectors first, then the rest, so the old volume stays intact until the */
    /* first new header exists (D75); a sector already given newGen is done */
    for (pass = 0; pass < 2u; pass++)
    {
        for (i = 0; i < sectorCount; i++)
        {
            if (_SSFFSReadHeader(ctxOpt, i, &hdr) && (hdr.generation == newGen)) continue;
            hasFiles = _SSFFSSectorHasFiles(ctxOpt, i, maxGen);
            if ((pass == 0u) && hasFiles) continue;
            if (_SSFFSFormatSector(ctxOpt, i, sectorCount, newGen, maxEraseCount) == false)
            {
                _SSFFSSetOutcome(outcomeOpt, SSF_FS_OUTCOME_DEVICE);
                return false;
            }
        }
    }
    _SSFFSSetOutcome(outcomeOpt, SSF_FS_OUTCOME_OK);
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if the sector at offset reads back fully erased.                                 */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFFSIsSectorBlank(void *ctx, uint32_t offset)
{
    uint8_t work[SSF_FS_WORK_BUF_SIZE];
    uint32_t done;
    size_t chunk;

    for (done = 0; done < SSF_FS_SECTOR_SIZE; done += (uint32_t)chunk)
    {
        chunk = SSF_MIN((size_t)(SSF_FS_SECTOR_SIZE - done), sizeof(work));
        if (SSF_FS_PORT_READ(ctx, offset + done, work, chunk) == false) return false;
        if (_SSFFSIsErased(work, chunk) == false) return false;
    }
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if slot k of sector i reads as a valid slot, decoded to slot.                    */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFFSReadSlot(const SSFFSVol_t *vol, uint16_t i, uint16_t k, SSFFSSlot_t *slot)
{
    uint8_t buf[SSF_FS_SLOT_SIZE];

    SSF_REQUIRE(vol != NULL);
    SSF_REQUIRE(slot != NULL);

    if (SSF_FS_PORT_READ(vol->ctx, SSF_FS_SLOT_OFFSET(i, k), buf, sizeof(buf)) == false)
    { return false; }
    return _SSFFSSlotDecode(buf, sizeof(buf), slot);
}

/* --------------------------------------------------------------------------------------------- */
/* Returns crc continued over the length data bytes at offset in sector i, false if unreadable.  */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFFSCRCData(const SSFFSVol_t *vol, uint16_t i, uint32_t offset, uint32_t length,
                          uint32_t *crc)
{
    uint8_t work[SSF_FS_WORK_BUF_SIZE];
    uint32_t done;
    size_t chunk;

    SSF_REQUIRE(vol != NULL);
    SSF_REQUIRE(crc != NULL);

    for (done = 0; done < length; done += (uint32_t)chunk)
    {
        chunk = SSF_MIN((size_t)(length - done), sizeof(work));
        if (SSF_FS_PORT_READ(vol->ctx, SSF_FS_SECTOR_OFFSET(i) + offset + done, work,
                             chunk) == false) return false;
        *crc = SSFCRC32(work, (uint32_t)chunk, *crc);
    }
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Advances (*i, *k) to the next valid slot in a data sector; false when none remain.            */
/* Start with *i = 0, *k = 0; after a true return, (*i, *k) locate slot.                         */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFFSNextSlot(const SSFFSVol_t *vol, uint16_t *i, uint16_t *k, bool *isFirst,
                           SSFFSSlot_t *slot)
{
    SSF_REQUIRE(vol != NULL);
    SSF_REQUIRE((i != NULL) && (k != NULL) && (isFirst != NULL) && (slot != NULL));

    if (*isFirst) *isFirst = false;
    else (*k)++;
    while (*i < vol->sectorCount)
    {
        if (vol->sector[*i].state == SSF_FS_SECTOR_DATA)
        {
            while (*k < vol->sector[*i].slotCount)
            {
                if (_SSFFSReadSlot(vol, *i, *k, slot)) return true;
                (*k)++;
            }
        }
        (*i)++;
        *k = 0;
    }
    return false;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns the index of the in-use entry named nameStr, or -1.                                   */
/* --------------------------------------------------------------------------------------------- */
static int16_t _SSFFSFind(const SSFFSVol_t *vol, const char *nameStr)
{
    uint16_t e;

    SSF_REQUIRE(vol != NULL);
    SSF_REQUIRE(nameStr != NULL);

    for (e = 0; e < SSF_FS_MAX_FILES; e++)
    {
        if ((vol->entry[e].flags & SSF_FS_ENTRY_IN_USE) &&
            (strcmp(vol->entry[e].name, nameStr) == 0)) return (int16_t)e;
    }
    return -1;
}

/* --------------------------------------------------------------------------------------------- */
/* Classifies every sector (D80); returns OK or the reason the volume cannot be mounted.         */
/* --------------------------------------------------------------------------------------------- */
static SSFFSOutcome_t _SSFFSMountSectors(SSFFSVol_t *vol, const uint8_t *keyOpt)
{
    uint8_t buf[SSF_FS_HEADER_SIZE];
    uint8_t obsolete[SSF_FS_PROGRAM_UNIT];
    SSFFSHeader_t hdr;
    SSFFSSector_t *sec;
    uint32_t gen = 0;
    uint32_t maxErase = 0;
    bool isAny = false;
    bool isEncSet = false;
    uint16_t i;

    SSF_REQUIRE(vol != NULL);

    /* Newest generation and highest erase count; any foreign format version is a mismatch */
    for (i = 0; i < vol->sectorCount; i++)
    {
        if (SSF_FS_PORT_READ(vol->ctx, SSF_FS_SECTOR_OFFSET(i), buf, sizeof(buf)) == false)
        { continue; }
        if (_SSFFSHeaderDecode(buf, sizeof(buf), &hdr) == false) continue;
        if (hdr.version != SSF_FS_FORMAT_VERSION) return SSF_FS_OUTCOME_MISMATCH;
        isAny = true;
        if (hdr.generation > gen) gen = hdr.generation;
        if (hdr.eraseCount > maxErase) maxErase = hdr.eraseCount;
    }
    if (isAny == false) return SSF_FS_OUTCOME_NOT_FORMATTED;

    for (i = 0; i < vol->sectorCount; i++)
    {
        sec = &vol->sector[i];
        sec->eraseCount = maxErase;
        sec->state = SSF_FS_SECTOR_NEEDS_ERASE;
        if (SSF_FS_PORT_READ(vol->ctx, SSF_FS_SECTOR_OFFSET(i), buf, sizeof(buf)) == false)
        { continue; }
        if (_SSFFSHeaderDecode(buf, sizeof(buf), &hdr) == false)
        {
            if (_SSFFSIsSectorBlank(vol->ctx, SSF_FS_SECTOR_OFFSET(i)))
            { sec->state = SSF_FS_SECTOR_ERASED; }
            continue;
        }
        sec->eraseCount = hdr.eraseCount;
        if (hdr.generation != gen) continue;

        /* A header of the volume's generation must match this build and Mount */
        if (((hdr.flags & (uint8_t)~SSF_FS_HEADER_FLAG_ENCRYPTED) != 0) ||
            (hdr.programUnit != SSF_FS_PROGRAM_UNIT) || (hdr.sectorSize != SSF_FS_SECTOR_SIZE) ||
            (hdr.nameMaxLen != SSF_FS_NAME_MAX_LEN) || (hdr.sectorCount != vol->sectorCount) ||
            (hdr.sectorIndex != i)) return SSF_FS_OUTCOME_MISMATCH;
        if (isEncSet == false)
        {
            vol->encrypted = ((hdr.flags & SSF_FS_HEADER_FLAG_ENCRYPTED) != 0);
            isEncSet = true;
        }
        else if (vol->encrypted != ((hdr.flags & SSF_FS_HEADER_FLAG_ENCRYPTED) != 0))
        { return SSF_FS_OUTCOME_MISMATCH; }

        /* A programmed or unreadable obsolete unit retires the sector (D27, DR11) */
        if (SSF_FS_PORT_READ(vol->ctx, SSF_FS_SECTOR_OFFSET(i) + SSF_FS_HEADER_PROG_SIZE,
                             obsolete, sizeof(obsolete)) == false) continue;
        if (_SSFFSIsErased(obsolete, sizeof(obsolete)) == false) continue;
        sec->state = SSF_FS_SECTOR_DATA;
    }

    /* Key presence must match the volume (D39); key check value arrives with FS-M08 */
    if (vol->encrypted != (keyOpt != NULL)) return SSF_FS_OUTCOME_KEY;
    return SSF_FS_OUTCOME_OK;
}

/* --------------------------------------------------------------------------------------------- */
/* Finds each data sector's slot count and data bottom, the next sequence and the active sector. */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSMountLayout(SSFFSVol_t *vol)
{
    uint8_t body[SSF_FS_SLOT_PROG_SIZE];
    uint8_t status[SSF_FS_PROGRAM_UNIT];
    SSFFSSlot_t slot;
    SSFFSSector_t *sec;
    uint32_t maxSeq = 0;
    uint32_t pos;
    uint16_t i;
    uint16_t k;
    bool isBodyRead;
    bool isStatusRead;

    SSF_REQUIRE(vol != NULL);

    vol->activeSector = SSF_FS_NO_SECTOR;
    for (i = 0; i < vol->sectorCount; i++)
    {
        sec = &vol->sector[i];
        sec->dataBottom = SSF_FS_SECTOR_SIZE;
        if (sec->state != SSF_FS_SECTOR_DATA) continue;
        for (k = 0; ; k++)
        {
            pos = SSF_FS_HEADER_REGION + ((uint32_t)k * SSF_FS_SLOT_REGION);
            if ((pos + SSF_FS_SLOT_REGION) > sec->dataBottom) break;
            isBodyRead = SSF_FS_PORT_READ(vol->ctx, SSF_FS_SECTOR_OFFSET(i) + pos, body,
                                          sizeof(body));
            isStatusRead = SSF_FS_PORT_READ(vol->ctx, SSF_FS_SECTOR_OFFSET(i) + pos +
                                            SSF_FS_SLOT_PROG_SIZE, status, sizeof(status));

            /* The first fully erased slot ends the slot area */
            if (isBodyRead && isStatusRead && _SSFFSIsErased(body, sizeof(body)) &&
                _SSFFSIsErased(status, sizeof(status))) break;

            /* A torn slot is skipped; its position is never reused */
            if ((isBodyRead == false) || (_SSFFSSlotDecode(body, sizeof(body), &slot) == false))
            { continue; }
            if (((slot.flags & SSF_FS_SLOT_FLAG_TOMBSTONE) == 0) &&
                (slot.offset < sec->dataBottom)) sec->dataBottom = slot.offset;
            if (slot.sequence >= maxSeq)
            {
                maxSeq = slot.sequence;
                vol->activeSector = i;
            }
        }
        sec->slotCount = k;
    }
    vol->nextSequence = (maxSeq < 0xfffffffful) ? (maxSeq + 1u) : maxSeq;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if the candidate version is complete (D77): every extent present, whole-file     */
/* CRC good, length in range; sets ver->length.                                                  */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFFSIsVersionComplete(const SSFFSVol_t *vol, SSFFSVersion_t *ver,
                                    const SSFFSMountScratch_t *scr)
{
    SSFFSSlot_t slot;
    uint32_t crc = SSF_CRC32_INITIAL;
    uint32_t length = 0;
    uint8_t e;

    SSF_REQUIRE(vol != NULL);
    SSF_REQUIRE((ver != NULL) && (scr != NULL));

    if (scr->isBad) return false;
    if (scr->mask != (uint32_t)((1ull << ver->extCount) - 1u)) return false;
    for (e = 0; e < ver->extCount; e++)
    {
        if (_SSFFSReadSlot(vol, ver->ext[e].sector, ver->ext[e].slot, &slot) == false)
        { return false; }
        if (_SSFFSCRCData(vol, ver->ext[e].sector, slot.offset, slot.length, &crc) == false)
        { return false; }
        length += slot.length;
    }
    if (crc != scr->fileCRC) return false;
    if (length > (SSF_FS_MAX_FILE_SIZE + (vol->encrypted ? SSF_FS_TAG_SIZE : 0u))) return false;
    if (vol->encrypted && (length < SSF_FS_TAG_SIZE)) return false;
    ver->length = (uint16_t)length;
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Resolves current, previous and tombstone of every pending entry by descending passes (D81).   */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSMountResolve(SSFFSVol_t *vol, SSFFSMountScratch_t *scr)
{
    SSFFSSlot_t slot;
    SSFFSEntry_t *ent;
    SSFFSVersion_t *ver;
    SSFFSMountScratch_t *sc;
    uint32_t crc;
    uint16_t i;
    uint16_t k;
    uint16_t e;
    int16_t f;
    bool isFirst;
    bool isAllDone;

    SSF_REQUIRE(vol != NULL);
    SSF_REQUIRE(scr != NULL);

    /* Highest tombstone of each pending name */
    i = 0; k = 0; isFirst = true;
    while (_SSFFSNextSlot(vol, &i, &k, &isFirst, &slot))
    {
        if ((slot.flags & SSF_FS_SLOT_FLAG_TOMBSTONE) == 0) continue;
        f = _SSFFSFind(vol, slot.name);
        if ((f < 0) || (scr[f].isPending == false)) continue;
        ent = &vol->entry[f];
        if (((ent->flags & SSF_FS_ENTRY_HAS_TOMB) == 0) || (slot.sequence > ent->tombSequence))
        {
            ent->flags |= SSF_FS_ENTRY_HAS_TOMB;
            ent->tombSequence = slot.sequence;
            ent->tomb.sector = i;
            ent->tomb.slot = k;
        }
    }

    do
    {
        /* One pass: collect the highest candidate below each entry's bound */
        i = 0; k = 0; isFirst = true;
        while (_SSFFSNextSlot(vol, &i, &k, &isFirst, &slot))
        {
            if (slot.flags & SSF_FS_SLOT_FLAG_TOMBSTONE) continue;
            f = _SSFFSFind(vol, slot.name);
            if ((f < 0) || (scr[f].isPending == false) || scr[f].isDone) continue;
            ent = &vol->entry[f];
            sc = &scr[f];
            if ((ent->flags & SSF_FS_ENTRY_HAS_TOMB) && (slot.sequence <= ent->tombSequence))
            {
                /* Older records keep the tombstone needed (D25) */
                if (slot.sequence < ent->tombSequence) ent->flags |= SSF_FS_ENTRY_TOMB_NEEDED;
                continue;
            }
            if (sc->hasBound && (slot.sequence >= sc->bound)) continue;
            ver = (ent->flags & SSF_FS_ENTRY_HAS_CURRENT) ? &ent->previous : &ent->current;
            if ((sc->hasCandidate == false) || (slot.sequence > ver->sequence))
            {
                memset(ver, 0, sizeof(SSFFSVersion_t));
                ver->sequence = slot.sequence;
                ver->extCount = slot.extCount;
                sc->fileCRC = slot.fileCRC;
                sc->mask = 0;
                sc->isBad = (slot.extCount > SSF_FS_MAX_EXTENTS);
                sc->hasCandidate = true;
            }
            else if (slot.sequence < ver->sequence) continue;
            if ((slot.extCount != ver->extCount) || (slot.fileCRC != sc->fileCRC))
            { sc->isBad = true; }
            if (sc->isBad || (sc->mask & (1ul << slot.extIndex))) continue;

            /* Any copy whose extent CRC passes (duplicates from relocation, D27) */
            crc = SSF_CRC32_INITIAL;
            if (_SSFFSCRCData(vol, i, slot.offset, slot.length, &crc) && (crc == slot.extCRC))
            {
                ver->ext[slot.extIndex].sector = i;
                ver->ext[slot.extIndex].slot = k;
                sc->mask |= (1ul << slot.extIndex);
            }
        }

        /* End of pass: accept complete candidates, lower the bound past incomplete ones */
        isAllDone = true;
        for (e = 0; e < SSF_FS_MAX_FILES; e++)
        {
            sc = &scr[e];
            if ((sc->isPending == false) || sc->isDone) continue;
            ent = &vol->entry[e];
            if (sc->hasCandidate == false) { sc->isDone = true; continue; }
            ver = (ent->flags & SSF_FS_ENTRY_HAS_CURRENT) ? &ent->previous : &ent->current;
            sc->bound = ver->sequence;
            sc->hasBound = true;
            sc->hasCandidate = false;
            if (_SSFFSIsVersionComplete(vol, ver, sc))
            {
                if (ent->flags & SSF_FS_ENTRY_HAS_CURRENT)
                {
                    ent->flags |= SSF_FS_ENTRY_HAS_PREVIOUS;
                    sc->isDone = true;
                    continue;
                }
                ent->flags |= SSF_FS_ENTRY_HAS_CURRENT;
            }
            else
            {
                if ((ent->flags & SSF_FS_ENTRY_HAS_CURRENT) == 0)
                { ent->flags |= SSF_FS_ENTRY_OLDER_VERSION; }
                memset(ver, 0, sizeof(SSFFSVersion_t));
            }
            isAllDone = false;
        }
    } while (isAllDone == false);
}

/* --------------------------------------------------------------------------------------------- */
/* Builds the RAM index (D77..D81); returns OK or TOO_MANY_FILES.                                */
/* --------------------------------------------------------------------------------------------- */
static SSFFSOutcome_t _SSFFSMountIndex(SSFFSVol_t *vol)
{
    SSFFSMountScratch_t scr[SSF_FS_MAX_FILES];
    SSFFSSlot_t slot;
    char low[SSF_FS_NAME_MAX_LEN + 1];
    bool hasLow = false;
    bool isOverflow;
    bool isFirst;
    uint16_t i;
    uint16_t k;
    uint16_t e;
    int16_t largest;

    SSF_REQUIRE(vol != NULL);

    /* Rounds over names in sorted order, each taking the smallest names that fit */
    do
    {
        memset(scr, 0, sizeof(scr));
        isOverflow = false;
        i = 0; k = 0; isFirst = true;
        while (_SSFFSNextSlot(vol, &i, &k, &isFirst, &slot))
        {
            if (hasLow && (strcmp(slot.name, low) <= 0)) continue;
            if (_SSFFSFind(vol, slot.name) >= 0) continue;
            for (e = 0; e < SSF_FS_MAX_FILES; e++)
            { if ((vol->entry[e].flags & SSF_FS_ENTRY_IN_USE) == 0) break; }
            if (e >= SSF_FS_MAX_FILES)
            {
                /* Full: evict this round's largest pending name if the new one is smaller */
                isOverflow = true;
                largest = -1;
                for (e = 0; e < SSF_FS_MAX_FILES; e++)
                {
                    if (scr[e].isPending && ((largest < 0) ||
                        (strcmp(vol->entry[e].name, vol->entry[largest].name) > 0)))
                    { largest = (int16_t)e; }
                }
                if (largest < 0) return SSF_FS_OUTCOME_TOO_MANY_FILES;
                if (strcmp(slot.name, vol->entry[largest].name) > 0) continue;
                e = (uint16_t)largest;
            }
            memset(&vol->entry[e], 0, sizeof(SSFFSEntry_t));
            memcpy(vol->entry[e].name, slot.name, sizeof(vol->entry[e].name));
            vol->entry[e].flags = SSF_FS_ENTRY_IN_USE;
            scr[e].isPending = true;
        }

        _SSFFSMountResolve(vol, scr);

        /* Remember where this round ended, then drop entries with nothing to keep (D78, D79) */
        for (e = 0; e < SSF_FS_MAX_FILES; e++)
        {
            if (scr[e].isPending == false) continue;
            if ((hasLow == false) || (strcmp(vol->entry[e].name, low) > 0))
            {
                memcpy(low, vol->entry[e].name, sizeof(low));
                hasLow = true;
            }
        }
        for (e = 0; e < SSF_FS_MAX_FILES; e++)
        {
            if (scr[e].isPending &&
                ((vol->entry[e].flags &
                  (SSF_FS_ENTRY_HAS_CURRENT | SSF_FS_ENTRY_TOMB_NEEDED)) == 0))
            { memset(&vol->entry[e], 0, sizeof(SSFFSEntry_t)); }
        }
    } while (isOverflow);
    return SSF_FS_OUTCOME_OK;
}

/* --------------------------------------------------------------------------------------------- */
/* Adds the slots and padded data of current versions and needed tombstones to liveBytes.        */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSMountLive(SSFFSVol_t *vol)
{
    SSFFSEntry_t *ent;
    SSFFSSlot_t slot;
    uint16_t e;
    uint8_t x;

    SSF_REQUIRE(vol != NULL);

    for (e = 0; e < SSF_FS_MAX_FILES; e++)
    {
        ent = &vol->entry[e];
        if (ent->flags & SSF_FS_ENTRY_HAS_CURRENT)
        {
            for (x = 0; x < ent->current.extCount; x++)
            {
                vol->sector[ent->current.ext[x].sector].liveBytes += SSF_FS_SLOT_REGION;
                if (_SSFFSReadSlot(vol, ent->current.ext[x].sector, ent->current.ext[x].slot,
                                   &slot))
                {
                    vol->sector[ent->current.ext[x].sector].liveBytes +=
                        SSF_FS_ROUND_UP_PU((uint32_t)slot.length);
                }
            }
        }
        if (ent->flags & SSF_FS_ENTRY_TOMB_NEEDED)
        { vol->sector[ent->tomb.sector].liveBytes += SSF_FS_SLOT_REGION; }
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if sector i holds no slots and can take a full-sector extent.                    */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFFSIsSectorEmpty(const SSFFSVol_t *vol, uint16_t i)
{
    SSF_REQUIRE(vol != NULL);

    return (vol->sector[i].state == SSF_FS_SECTOR_ERASED) ||
           ((vol->sector[i].state == SSF_FS_SECTOR_DATA) && (vol->sector[i].slotCount == 0));
}

/* --------------------------------------------------------------------------------------------- */
/* Returns the stored bytes writable now without reclaim: the active sector's gap (D28 minimum   */
/* extent) plus every empty sector but the reserve, less one tombstone allowance (section 11).  */
/* --------------------------------------------------------------------------------------------- */
static uint32_t _SSFFSFreeBytes(const SSFFSVol_t *vol)
{
    const SSFFSSector_t *sec;
    uint32_t total = 0;
    uint32_t used;
    uint16_t empty = 0;
    uint16_t i;

    SSF_REQUIRE(vol != NULL);

    for (i = 0; i < vol->sectorCount; i++) { if (_SSFFSIsSectorEmpty(vol, i)) empty++; }
    if (empty > 0) total = (uint32_t)(empty - 1u) * SSF_FS_EXTENT_MAX_LEN;
    if ((vol->activeSector != SSF_FS_NO_SECTOR) &&
        (_SSFFSIsSectorEmpty(vol, vol->activeSector) == false))
    {
        sec = &vol->sector[vol->activeSector];
        used = SSF_FS_HEADER_REGION + ((uint32_t)(sec->slotCount + 1u) * SSF_FS_SLOT_REGION);
        if ((sec->dataBottom >= used) && ((sec->dataBottom - used) >= SSF_FS_MIN_EXTENT))
        { total += sec->dataBottom - used; }
    }
    return (total > SSF_FS_SLOT_REGION) ? (total - SSF_FS_SLOT_REGION) : 0;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if the volume was mounted, else false with the reason in *outcomeOpt.            */
/* --------------------------------------------------------------------------------------------- */
bool SSFFSMount(SSFFSVol_t *vol, void *ctxOpt, uint16_t sectorCount, const uint8_t *keyOpt,
                size_t keyLen, SSFFSOutcome_t *outcomeOpt)
{
    SSFFSOutcome_t outcome;

    SSF_REQUIRE(vol != NULL);
    SSF_REQUIRE(vol->magic != SSF_FS_INIT_MAGIC);
    SSF_REQUIRE((sectorCount >= SSF_FS_MIN_SECTORS) && (sectorCount <= SSF_FS_MAX_SECTORS));
    SSF_REQUIRE(_SSFFSIsKeyValid(keyOpt, keyLen));
    _SSFFSRequirePortGeometry(ctxOpt, sectorCount);
    /* Encrypted volumes need the key check value, added with encryption (FS-M08) */
    if (keyOpt != NULL) { SSF_ERROR(); }

    /* Mount reads only (D26) */
    memset(vol, 0, sizeof(SSFFSVol_t));
    vol->ctx = ctxOpt;
    vol->sectorCount = sectorCount;
    outcome = _SSFFSMountSectors(vol, keyOpt);
    if (outcome == SSF_FS_OUTCOME_OK)
    {
        _SSFFSMountLayout(vol);
        outcome = _SSFFSMountIndex(vol);
    }
    if (outcome != SSF_FS_OUTCOME_OK)
    {
        memset(vol, 0, sizeof(SSFFSVol_t));
        _SSFFSSetOutcome(outcomeOpt, outcome);
        return false;
    }
    _SSFFSMountLive(vol);
    vol->magic = SSF_FS_INIT_MAGIC;
    _SSFFSSetOutcome(outcomeOpt, SSF_FS_OUTCOME_OK);
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Unmounts the volume; it may then be mounted again.                                            */
/* --------------------------------------------------------------------------------------------- */
void SSFFSUnmount(SSFFSVol_t *vol)
{
    SSF_REQUIRE(vol != NULL);
    SSF_REQUIRE(vol->magic == SSF_FS_INIT_MAGIC);

    memset(vol, 0, sizeof(SSFFSVol_t));
}

/* --------------------------------------------------------------------------------------------- */
/* Fills stat with the volume's space, file count and wear figures.                              */
/* --------------------------------------------------------------------------------------------- */
void SSFFSStat(SSFFSVol_t *vol, SSFFSStat_t *stat)
{
    const SSFFSSector_t *sec;
    uint32_t live = 0;
    uint32_t used;
    uint32_t room;
    uint32_t spans;
    uint16_t i;
    uint16_t e;

    SSF_REQUIRE(vol != NULL);
    SSF_REQUIRE(vol->magic == SSF_FS_INIT_MAGIC);
    SSF_REQUIRE(stat != NULL);

    memset(stat, 0, sizeof(SSFFSStat_t));
    stat->minEraseCount = 0xfffffffful;
    for (i = 0; i < vol->sectorCount; i++)
    {
        sec = &vol->sector[i];
        if (sec->eraseCount < stat->minEraseCount) stat->minEraseCount = sec->eraseCount;
        if (sec->eraseCount > stat->maxEraseCount) stat->maxEraseCount = sec->eraseCount;
        live += sec->liveBytes;
        if (sec->state == SSF_FS_SECTOR_NEEDS_ERASE)
        {
            stat->needsEraseSectors++;
            stat->reclaimableBytes += SSF_FS_SECTOR_CAP;
        }
        else if (sec->state == SSF_FS_SECTOR_DATA)
        {
            used = ((uint32_t)sec->slotCount * SSF_FS_SLOT_REGION) +
                   (SSF_FS_SECTOR_SIZE - sec->dataBottom);
            if (used > sec->liveBytes) stat->reclaimableBytes += used - sec->liveBytes;
        }
    }
    for (e = 0; e < SSF_FS_MAX_FILES; e++)
    { if (vol->entry[e].flags & SSF_FS_ENTRY_HAS_CURRENT) stat->fileCount++; }
    stat->maxFiles = SSF_FS_MAX_FILES;
    stat->encrypted = vol->encrypted;
    stat->totalBytes = (size_t)(vol->sectorCount - 1u) * SSF_FS_SECTOR_CAP;
    stat->freeBytes = _SSFFSFreeBytes(vol);

    /* Largest file after full reclaim: all but the reserve sector, less live records, the */
    /* tombstone allowance and one slot per sector the file could span (FS-M05 checks it) */
    room = ((uint32_t)(vol->sectorCount - 1u) * SSF_FS_SECTOR_CAP);
    room = (room > (live + SSF_FS_SLOT_REGION)) ? (room - live - SSF_FS_SLOT_REGION) : 0;
    spans = (room / SSF_FS_SECTOR_CAP) + 2u;
    room = (room > (spans * SSF_FS_SLOT_REGION)) ? (room - (spans * SSF_FS_SLOT_REGION)) : 0;
    if (vol->encrypted) room = (room > SSF_FS_TAG_SIZE) ? (room - SSF_FS_TAG_SIZE) : 0;
    stat->maxWriteBytes = SSF_MIN(room, SSF_FS_MAX_FILE_SIZE);
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if the whole file was copied to buf, else false with the reason in *outcomeOpt.  */
/* --------------------------------------------------------------------------------------------- */
bool SSFFSReadFile(SSFFSVol_t *vol, const char *nameStr, uint8_t *buf, size_t bufSize,
                   size_t *readLen, SSFFSOutcome_t *outcomeOpt)
{
    SSF_REQUIRE(vol != NULL);
    SSF_REQUIRE(vol->magic == SSF_FS_INIT_MAGIC);
    SSF_REQUIRE(_SSFFSIsNameValid(nameStr));
    SSF_REQUIRE(buf != NULL);
    SSF_REQUIRE(readLen != NULL);

    SSF_UNUSED_INT(bufSize);
    SSF_UNUSED_PTR(outcomeOpt);
    SSF_ERROR();
    return false;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if the file now holds data, else false with the reason in *outcomeOpt.           */
/* --------------------------------------------------------------------------------------------- */
bool SSFFSWriteFile(SSFFSVol_t *vol, const char *nameStr, const uint8_t *data, size_t dataLen,
                    SSFFSOutcome_t *outcomeOpt)
{
    SSF_REQUIRE(vol != NULL);
    SSF_REQUIRE(vol->magic == SSF_FS_INIT_MAGIC);
    SSF_REQUIRE(_SSFFSIsNameValid(nameStr));
    SSF_REQUIRE(data != NULL);
    SSF_REQUIRE(dataLen <= SSF_FS_MAX_FILE_SIZE);

    SSF_UNUSED_PTR(outcomeOpt);
    SSF_ERROR();
    return false;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true with the file's length in *fileLen, else false with the reason in *outcomeOpt.   */
/* --------------------------------------------------------------------------------------------- */
bool SSFFSSize(SSFFSVol_t *vol, const char *nameStr, size_t *fileLen,
               SSFFSOutcome_t *outcomeOpt)
{
    int16_t f;

    SSF_REQUIRE(vol != NULL);
    SSF_REQUIRE(vol->magic == SSF_FS_INIT_MAGIC);
    SSF_REQUIRE(_SSFFSIsNameValid(nameStr));
    SSF_REQUIRE(fileLen != NULL);

    f = _SSFFSFind(vol, nameStr);
    if ((f < 0) || ((vol->entry[f].flags & SSF_FS_ENTRY_HAS_CURRENT) == 0))
    {
        _SSFFSSetOutcome(outcomeOpt, SSF_FS_OUTCOME_NOT_FOUND);
        return false;
    }
    *fileLen = (size_t)vol->entry[f].current.length - (vol->encrypted ? SSF_FS_TAG_SIZE : 0u);
    _SSFFSSetOutcome(outcomeOpt, (vol->entry[f].flags & SSF_FS_ENTRY_OLDER_VERSION) ?
                     SSF_FS_OUTCOME_OLDER_VERSION : SSF_FS_OUTCOME_OK);
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if the file no longer exists, else false with the reason in *outcomeOpt.         */
/* --------------------------------------------------------------------------------------------- */
bool SSFFSRemove(SSFFSVol_t *vol, const char *nameStr, SSFFSOutcome_t *outcomeOpt)
{
    SSF_REQUIRE(vol != NULL);
    SSF_REQUIRE(vol->magic == SSF_FS_INIT_MAGIC);
    SSF_REQUIRE(_SSFFSIsNameValid(nameStr));

    SSF_UNUSED_PTR(outcomeOpt);
    SSF_ERROR();
    return false;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true with the name after nameStr in sorted order, else false at the end.              */
/* --------------------------------------------------------------------------------------------- */
bool SSFFSListNext(SSFFSVol_t *vol, char *nameStr, size_t nameStrSize, size_t *fileLenOpt,
                   SSFFSOutcome_t *outcomeOpt)
{
    const SSFFSEntry_t *ent;
    int16_t next = -1;
    uint16_t e;

    SSF_REQUIRE(vol != NULL);
    SSF_REQUIRE(vol->magic == SSF_FS_INIT_MAGIC);
    SSF_REQUIRE(nameStr != NULL);
    SSF_REQUIRE(nameStrSize > SSF_FS_NAME_MAX_LEN);
    SSF_REQUIRE((nameStr[0] == 0) || _SSFFSIsNameValid(nameStr));

    /* Smallest name greater than the cursor (D43) */
    for (e = 0; e < SSF_FS_MAX_FILES; e++)
    {
        ent = &vol->entry[e];
        if ((ent->flags & SSF_FS_ENTRY_HAS_CURRENT) == 0) continue;
        if (strcmp(ent->name, nameStr) <= 0) continue;
        if ((next < 0) || (strcmp(ent->name, vol->entry[next].name) < 0)) next = (int16_t)e;
    }
    if (next < 0)
    {
        _SSFFSSetOutcome(outcomeOpt, SSF_FS_OUTCOME_NOT_FOUND);
        return false;
    }
    memcpy(nameStr, vol->entry[next].name, SSF_FS_NAME_MAX_LEN + 1u);
    if (fileLenOpt != NULL)
    {
        *fileLenOpt = (size_t)vol->entry[next].current.length -
                      (vol->encrypted ? SSF_FS_TAG_SIZE : 0u);
    }
    _SSFFSSetOutcome(outcomeOpt, SSF_FS_OUTCOME_OK);
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true after at most one unit of reclaim work, else false with the reason.              */
/* --------------------------------------------------------------------------------------------- */
bool SSFFSReclaim(SSFFSVol_t *vol, bool *moreWorkOpt, SSFFSOutcome_t *outcomeOpt)
{
    SSF_REQUIRE(vol != NULL);
    SSF_REQUIRE(vol->magic == SSF_FS_INIT_MAGIC);

    SSF_UNUSED_PTR(moreWorkOpt);
    SSF_UNUSED_PTR(outcomeOpt);
    SSF_ERROR();
    return false;
}

#if SSF_CONFIG_FS_UNIT_TEST == 1
/* --------------------------------------------------------------------------------------------- */
/* Test hooks for the on-flash record codecs.                                                    */
/* --------------------------------------------------------------------------------------------- */
void _SSFFSHeaderEncodeForTest(const SSFFSHeader_t *hdr, uint8_t *buf, size_t bufSize)
{
    _SSFFSHeaderEncode(hdr, buf, bufSize);
}

bool _SSFFSHeaderDecodeForTest(const uint8_t *buf, size_t bufLen, SSFFSHeader_t *hdr)
{
    return _SSFFSHeaderDecode(buf, bufLen, hdr);
}

void _SSFFSSlotEncodeForTest(const SSFFSSlot_t *slot, uint8_t *buf, size_t bufSize)
{
    _SSFFSSlotEncode(slot, buf, bufSize);
}

bool _SSFFSSlotDecodeForTest(const uint8_t *buf, size_t bufLen, SSFFSSlot_t *slot)
{
    return _SSFFSSlotDecode(buf, bufLen, slot);
}
#endif /* SSF_CONFIG_FS_UNIT_TEST */
