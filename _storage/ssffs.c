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
#if SSF_FS_ENABLE_STORAGE_SIM == 1
    {
        uint16_t simSectorCount;
        size_t simSectorSize;
        size_t simProgramUnit;

        /* The simulator instance must match this build's geometry (D71) */
        SSF_REQUIRE(ctxOpt != NULL);
        SSFFSSimGetGeometry((const SSFFSSim_t *)ctxOpt, &simSectorCount, &simSectorSize,
                            &simProgramUnit);
        SSF_REQUIRE((simSectorSize == SSF_FS_SECTOR_SIZE) &&
                    (simProgramUnit == SSF_FS_PROGRAM_UNIT));
        SSF_REQUIRE(simSectorCount >= sectorCount);
    }
#endif /* SSF_FS_ENABLE_STORAGE_SIM */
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
/* Returns true if the volume was mounted, else false with the reason in *outcomeOpt.            */
/* --------------------------------------------------------------------------------------------- */
bool SSFFSMount(SSFFSVol_t *vol, void *ctxOpt, uint16_t sectorCount, const uint8_t *keyOpt,
                size_t keyLen, SSFFSOutcome_t *outcomeOpt)
{
    SSF_REQUIRE(vol != NULL);
    SSF_REQUIRE(vol->magic != SSF_FS_INIT_MAGIC);
    SSF_REQUIRE((sectorCount >= SSF_FS_MIN_SECTORS) && (sectorCount <= SSF_FS_MAX_SECTORS));
    SSF_REQUIRE(_SSFFSIsKeyValid(keyOpt, keyLen));

    memset(vol, 0, sizeof(SSFFSVol_t));
    vol->ctx = ctxOpt;
    vol->sectorCount = sectorCount;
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
    SSF_REQUIRE(vol != NULL);
    SSF_REQUIRE(vol->magic == SSF_FS_INIT_MAGIC);
    SSF_REQUIRE(stat != NULL);

    SSF_ERROR();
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
    SSF_REQUIRE(vol != NULL);
    SSF_REQUIRE(vol->magic == SSF_FS_INIT_MAGIC);
    SSF_REQUIRE(_SSFFSIsNameValid(nameStr));
    SSF_REQUIRE(fileLen != NULL);

    SSF_UNUSED_PTR(outcomeOpt);
    SSF_ERROR();
    return false;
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
    SSF_REQUIRE(vol != NULL);
    SSF_REQUIRE(vol->magic == SSF_FS_INIT_MAGIC);
    SSF_REQUIRE(nameStr != NULL);
    SSF_REQUIRE(nameStrSize > SSF_FS_NAME_MAX_LEN);
    SSF_REQUIRE((nameStr[0] == 0) || _SSFFSIsNameValid(nameStr));

    SSF_UNUSED_PTR(fileLenOpt);
    SSF_UNUSED_PTR(outcomeOpt);
    SSF_ERROR();
    return false;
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
