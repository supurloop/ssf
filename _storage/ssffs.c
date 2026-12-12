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
#if SSF_FS_ENABLE_ENCRYPTION == 1
#include "ssfaessiv.h"
#include "ssfhkdf.h"
#include "ssfcrypt.h"
#endif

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
#define SSF_FS_TOMB_REGION (2u * SSF_FS_SLOT_REGION)   /* A tombstone and its copy (D97) */
#define SSF_FS_SEQ_CEILING (0xffffffffffffffffull)   /* Never written; next == it: read only */

#if SSF_FS_MAX_EXTENTS > 32u
#error SSF_FS_MAX_EXTENTS (derived from the options) must be at most 32.
#endif

#if (SSF_FS_MAX_FILE_SIZE + SSF_FS_TAG_SIZE) > SSF_FS_VER_LENGTH_MAX
#error SSF_FS_MAX_FILE_SIZE + SSF_FS_TAG_SIZE must fit the 24-bit RAM index length.
#endif

/* One planned extent of a write: sector and stored bytes */
typedef struct
{
    uint16_t sector;
    uint16_t length;
} SSFFSPiece_t;

/* Mount scratch for one index entry while its versions are resolved (D81) */
typedef struct
{
    uint64_t bound;                    /* Only sequences below this are candidates */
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
#define SSF_FS_PORT_ERASE_START(ctx, offset) SSFFSSimEraseStart(ctx, offset)
#define SSF_FS_PORT_IS_BUSY(ctx) SSFFSSimIsBusy(ctx)
#else
#if !defined(SSF_FS_PORT_READ) || !defined(SSF_FS_PORT_PROGRAM) || \
    !defined(SSF_FS_PORT_ERASE_START) || !defined(SSF_FS_PORT_IS_BUSY)
#error SSF_FS_ENABLE_STORAGE_SIM is 0: define the four SSF_FS_PORT_ macros.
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
/* Sets *outcomeOutOpt to outcome when outcomeOutOpt is not NULL.                                */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSSetOutcome(SSFFSOutcome_t *outcomeOutOpt, SSFFSOutcome_t outcome)
{
    SSF_REQUIRE((outcome > SSF_FS_OUTCOME_MIN) && (outcome < SSF_FS_OUTCOME_MAX));

    if (outcomeOutOpt != NULL) *outcomeOutOpt = outcome;
}

/* --------------------------------------------------------------------------------------------- */
/* Stores v little endian at bufOut.                                                             */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSPutU16(uint8_t *bufOut, uint16_t v)
{
    bufOut[0] = (uint8_t)v;
    bufOut[1] = (uint8_t)(v >> 8);
}

/* --------------------------------------------------------------------------------------------- */
/* Returns the little endian 16-bit value at p.                                                  */
/* --------------------------------------------------------------------------------------------- */
static uint16_t _SSFFSGetU16(const uint8_t *p)
{
    return (uint16_t)((uint16_t)p[0] | (uint16_t)((uint16_t)p[1] << 8));
}

/* --------------------------------------------------------------------------------------------- */
/* Returns the little endian 64-bit value at p.                                                  */
/* --------------------------------------------------------------------------------------------- */
static uint64_t _SSFFSGetU64(const uint8_t *p)
{
    return (uint64_t)SSF_GETU32LE(p) | ((uint64_t)SSF_GETU32LE(&p[4]) << 32);
}

/* --------------------------------------------------------------------------------------------- */
/* Sets the stored byte count of ver, keeping its extent count.                                  */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSVerSetLength(SSFFSVersion_t *ver, uint32_t length)
{
    SSF_REQUIRE(ver != NULL);
    SSF_REQUIRE(length <= SSF_FS_VER_LENGTH_MAX);

    ver->lenCount = (ver->lenCount & ~SSF_FS_VER_LENGTH_MAX) | length;
}

/* --------------------------------------------------------------------------------------------- */
/* Sets the extent count of ver, keeping its stored byte count.                                  */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSVerSetExtCount(SSFFSVersion_t *ver, uint8_t extCount)
{
    SSF_REQUIRE(ver != NULL);

    ver->lenCount = (ver->lenCount & SSF_FS_VER_LENGTH_MAX) | ((uint32_t)extCount << 24);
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
static void _SSFFSHeaderEncode(const SSFFSHeader_t *hdr, uint8_t *bufOut, size_t bufSize)
{
    SSF_REQUIRE(hdr != NULL);
    SSF_REQUIRE(bufOut != NULL);
    SSF_REQUIRE(bufSize >= SSF_FS_HEADER_PROG_SIZE);

    memset(bufOut, 0, SSF_FS_HEADER_PROG_SIZE);
    SSF_PUTU32LE(&bufOut[0], SSF_FS_HEADER_MAGIC);
    bufOut[4] = hdr->version;
    bufOut[5] = hdr->flags;
    bufOut[6] = hdr->programUnit;
    bufOut[7] = hdr->nameMaxLen;
    SSF_PUTU32LE(&bufOut[8], hdr->sectorSize);
    _SSFFSPutU16(&bufOut[12], hdr->sectorCount);
    _SSFFSPutU16(&bufOut[14], hdr->sectorIndex);
    SSF_PUTU32LE(&bufOut[16], hdr->generation);
    SSF_PUTU32LE(&bufOut[20], hdr->eraseCount);
    memcpy(&bufOut[24], hdr->kcv, SSF_FS_KCV_SIZE);
    SSF_PUTU32LE(&bufOut[32], hdr->maxFileSize);
    memcpy(&bufOut[36], hdr->salt, SSF_FS_SALT_SIZE);
    SSF_PUTU32LE(&bufOut[52], SSFCRC32(bufOut, 52u, SSF_CRC32_INITIAL));
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if buf holds a header with good magic and CRC, decoded to hdr; version, flags    */
/* and geometry are returned as stored for the caller to judge.                                  */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFFSHeaderDecode(const uint8_t *buf, size_t bufLen, SSFFSHeader_t *hdrOut)
{
    SSF_REQUIRE(buf != NULL);
    SSF_REQUIRE(bufLen >= SSF_FS_HEADER_SIZE);
    SSF_REQUIRE(hdrOut != NULL);

    if (SSF_GETU32LE(&buf[0]) != SSF_FS_HEADER_MAGIC) return false;
    if (SSF_GETU32LE(&buf[52]) != SSFCRC32(buf, 52u, SSF_CRC32_INITIAL)) return false;
    memset(hdrOut, 0, sizeof(SSFFSHeader_t));
    hdrOut->version = buf[4];
    hdrOut->flags = buf[5];
    hdrOut->programUnit = buf[6];
    hdrOut->nameMaxLen = buf[7];
    hdrOut->sectorSize = SSF_GETU32LE(&buf[8]);
    hdrOut->sectorCount = _SSFFSGetU16(&buf[12]);
    hdrOut->sectorIndex = _SSFFSGetU16(&buf[14]);
    hdrOut->generation = SSF_GETU32LE(&buf[16]);
    hdrOut->eraseCount = SSF_GETU32LE(&buf[20]);
    memcpy(hdrOut->kcv, &buf[24], SSF_FS_KCV_SIZE);
    hdrOut->maxFileSize = SSF_GETU32LE(&buf[32]);
    memcpy(hdrOut->salt, &buf[36], SSF_FS_SALT_SIZE);
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if the slot's fields obey D74 (name, flags, extent numbering, data placement).   */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFFSIsSlotValid(const SSFFSSlot_t *slot)
{
    SSF_REQUIRE(slot != NULL);

    if ((slot->flags & (uint8_t)~(SSF_FS_SLOT_FLAG_TOMBSTONE | SSF_FS_SLOT_FLAG_GEN_MASK)) != 0)
    { return false; }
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
static void _SSFFSSlotEncode(const SSFFSSlot_t *slot, uint8_t *bufOut, size_t bufSize)
{
    size_t nameLen;

    SSF_REQUIRE(slot != NULL);
    SSF_REQUIRE(bufOut != NULL);
    SSF_REQUIRE(bufSize >= SSF_FS_SLOT_PROG_SIZE);
    SSF_REQUIRE(_SSFFSIsSlotValid(slot));

    memset(bufOut, 0, SSF_FS_SLOT_PROG_SIZE);
    bufOut[0] = SSF_FS_SLOT_MAGIC;
    bufOut[1] = slot->flags;
    bufOut[2] = slot->extIndex;
    bufOut[3] = slot->extCount;
    SSF_PUTU64LE(&bufOut[4], slot->sequence);
    /* Only a zero-length file at the top of a 65536-byte sector has offset 65536: stored as 0 */
    _SSFFSPutU16(&bufOut[12], (uint16_t)slot->offset);
    _SSFFSPutU16(&bufOut[14], slot->length);
    SSF_PUTU32LE(&bufOut[16], slot->extCRC);
    SSF_PUTU32LE(&bufOut[20], slot->fileCRC);
    nameLen = strlen(slot->name);
    memcpy(&bufOut[24], slot->name, nameLen);
    SSF_PUTU32LE(&bufOut[39], SSFCRC32(bufOut, 39u, SSF_CRC32_INITIAL));
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if buf holds a valid slot (magic, CRC and D74 field rules), decoded to slot.     */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFFSSlotDecode(const uint8_t *buf, size_t bufLen, SSFFSSlot_t *slotOut)
{
    size_t i;
    bool isEnd = false;

    SSF_REQUIRE(buf != NULL);
    SSF_REQUIRE(bufLen >= SSF_FS_SLOT_SIZE);
    SSF_REQUIRE(slotOut != NULL);

    if (buf[0] != SSF_FS_SLOT_MAGIC) return false;
    if (SSF_GETU32LE(&buf[39]) != SSFCRC32(buf, 39u, SSF_CRC32_INITIAL)) return false;

    /* Name: zero padding only after the first NUL */
    for (i = 0; i < SSF_FS_NAME_MAX_LEN; i++)
    {
        if (buf[24 + i] == 0) isEnd = true;
        else if (isEnd) return false;
    }

    memset(slotOut, 0, sizeof(SSFFSSlot_t));
    slotOut->flags = buf[1];
    slotOut->extIndex = buf[2];
    slotOut->extCount = buf[3];
    slotOut->sequence = _SSFFSGetU64(&buf[4]);
    slotOut->offset = _SSFFSGetU16(&buf[12]);
    slotOut->length = _SSFFSGetU16(&buf[14]);

    /* A stored 0 with no data is offset 65536, not a tombstone; any smaller sector rejects it */
    if ((slotOut->offset == 0u) && (slotOut->length == 0u) &&
        ((slotOut->flags & SSF_FS_SLOT_FLAG_TOMBSTONE) == 0u))
    {
        slotOut->offset = 65536ul;
    }
    slotOut->extCRC = SSF_GETU32LE(&buf[16]);
    slotOut->fileCRC = SSF_GETU32LE(&buf[20]);
    memcpy(slotOut->name, &buf[24], SSF_FS_NAME_MAX_LEN);
    return _SSFFSIsSlotValid(slotOut);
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
/* Returns true if sector i was erased and reads back fully erased (G07, D116).                  */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFFSEraseVerify(void *ctx, uint16_t i)
{
    if (SSF_FS_PORT_ERASE_START(ctx, SSF_FS_SECTOR_OFFSET(i)) == false) return false;
    return _SSFFSIsSectorBlank(ctx, SSF_FS_SECTOR_OFFSET(i));
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if either header copy of sector i reads and decodes (copy 0 first, D96), copied  */
/* to hdrOut; any format version. isReadErrOutOpt is set if a copy could not be read.            */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFFSReadAnyHeader(void *ctx, uint16_t i, SSFFSHeader_t *hdrOut,
                                bool *isReadErrOutOpt)
{
    uint8_t buf[SSF_FS_HEADER_SIZE];
    uint8_t c;

    SSF_REQUIRE(hdrOut != NULL);

    if (isReadErrOutOpt != NULL) *isReadErrOutOpt = false;
    for (c = 0; c < 2u; c++)
    {
        if (SSF_FS_PORT_READ(ctx, SSF_FS_SECTOR_OFFSET(i) + SSF_FS_HEADER_COPY_OFFSET(c), buf,
                             sizeof(buf)) == false)
        {
            if (isReadErrOutOpt != NULL) *isReadErrOutOpt = true;
            continue;
        }
        if (_SSFFSHeaderDecode(buf, sizeof(buf), hdrOut)) return true;
    }
    return false;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if sector i reads as a valid header of this format version, copied to hdr.       */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFFSReadHeader(void *ctx, uint16_t i, SSFFSHeader_t *hdrOut)
{
    if (_SSFFSReadAnyHeader(ctx, i, hdrOut, NULL) == false) return false;
    return (hdrOut->version == SSF_FS_FORMAT_VERSION);
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if both obsolete units of sector i read as programmed; an unreadable unit counts */
/* as programmed (D27, D96, DR11).                                                               */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFFSIsObsolete(void *ctx, uint16_t i)
{
    uint8_t unit[SSF_FS_PROGRAM_UNIT];
    uint8_t c;

    for (c = 0; c < 2u; c++)
    {
        if (SSF_FS_PORT_READ(ctx, SSF_FS_SECTOR_OFFSET(i) + SSF_FS_OBSOLETE_OFFSET(c), unit,
                             sizeof(unit)) && _SSFFSIsErased(unit, sizeof(unit))) return false;
    }
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Encodes hdr into both header copies and programs them (D96); returns false on failure.       */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFFSProgramHeaders(void *ctx, uint16_t i, const SSFFSHeader_t *hdr)
{
    uint8_t buf[2u * SSF_FS_HEADER_PROG_SIZE];

    _SSFFSHeaderEncode(hdr, buf, SSF_FS_HEADER_PROG_SIZE);
    memcpy(&buf[SSF_FS_HEADER_PROG_SIZE], buf, SSF_FS_HEADER_PROG_SIZE);
    return _SSFFSProgramVerify(ctx, SSF_FS_SECTOR_OFFSET(i), buf, sizeof(buf));
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if sector i may hold readable files of the volume whose newest generation is     */
/* oldGen: a header of oldGen with this build's geometry and a first slot that is not erased.    */
/* Unreadable or foreign-geometry sectors are treated as holding files (conservative).           */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFFSSectorHasFiles(void *ctx, uint16_t i, uint32_t oldGen)
{
    uint8_t slot[SSF_FS_SLOT_REGION];
    SSFFSHeader_t hdr;
    bool isReadErr;

    if (_SSFFSReadAnyHeader(ctx, i, &hdr, &isReadErr) == false) return isReadErr;
    if (hdr.version != SSF_FS_FORMAT_VERSION) return true;
    if (hdr.generation != oldGen) return false;
    if ((hdr.programUnit != SSF_FS_PROGRAM_UNIT) || (hdr.sectorSize != SSF_FS_SECTOR_SIZE) ||
        (hdr.nameMaxLen != SSF_FS_NAME_MAX_LEN)) return true;
    if (SSF_FS_PORT_READ(ctx, SSF_FS_SECTOR_OFFSET(i) + SSF_FS_HEADER_REGION, slot,
                         sizeof(slot)) == false) return true;
    return (_SSFFSIsErased(slot, sizeof(slot)) == false);
}

#if SSF_FS_ENABLE_ENCRYPTION == 1
/* --------------------------------------------------------------------------------------------- */
/* Derives the AES-256-SIV key and the key check value from the volume key and the volume's     */
/* salt (D17, D91): HKDF-SHA256, distinct info labels. The salt makes them differ between        */
/* volumes under one key (crypto audit USE-08). Part of the on-flash format.                     */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSDeriveKeys(const uint8_t *key, const uint8_t *salt, uint8_t *sivKeyOutOpt,
                             uint8_t *kcvOut)
{
    static const uint8_t sivInfo[] = "ssffs v1 siv";
    static const uint8_t kcvInfo[] = "ssffs v1 kcv";

    SSF_REQUIRE((key != NULL) && (salt != NULL) && (kcvOut != NULL));

    if (sivKeyOutOpt != NULL)
    {
        SSF_ASSERT(SSFHKDF(SSF_HMAC_HASH_SHA256, salt, SSF_FS_SALT_SIZE, key, SSF_FS_KEY_SIZE,
                           sivInfo, sizeof(sivInfo) - 1u, sivKeyOutOpt, SSF_FS_SIV_KEY_SIZE));
    }
    SSF_ASSERT(SSFHKDF(SSF_HMAC_HASH_SHA256, salt, SSF_FS_SALT_SIZE, key, SSF_FS_KEY_SIZE,
                       kcvInfo, sizeof(kcvInfo) - 1u, kcvOut, SSF_FS_KCV_SIZE));
}
#endif /* SSF_FS_ENABLE_ENCRYPTION */

/* --------------------------------------------------------------------------------------------- */
/* Returns true if sector i (erased first if isErase) got a new header; false on a failure.     */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFFSFormatSector(void *ctx, uint16_t i, uint16_t sectorCount, uint32_t generation,
                               uint32_t maxEraseCount, const uint8_t *kcvOpt,
                               const uint8_t *saltOpt, bool isErase)
{
    SSFFSHeader_t hdr;
    uint32_t eraseCount = maxEraseCount;

    /* Keep this sector's own erase count when its header is valid (D37); + 1 if erased now */
    if (_SSFFSReadHeader(ctx, i, &hdr)) eraseCount = hdr.eraseCount;
    if (isErase)
    {
        if (eraseCount < 0xfffffffful) eraseCount++;
        if (_SSFFSEraseVerify(ctx, i) == false) return false;
    }
    memset(&hdr, 0, sizeof(hdr));
    hdr.version = SSF_FS_FORMAT_VERSION;
    hdr.programUnit = SSF_FS_PROGRAM_UNIT;
    hdr.nameMaxLen = SSF_FS_NAME_MAX_LEN;
    hdr.sectorSize = SSF_FS_SECTOR_SIZE;
    hdr.sectorCount = sectorCount;
    hdr.sectorIndex = i;
    hdr.generation = generation;
    hdr.eraseCount = eraseCount;
    hdr.maxFileSize = SSF_FS_MAX_FILE_SIZE;
    if (kcvOpt != NULL)
    {
        hdr.flags = SSF_FS_HEADER_FLAG_ENCRYPTED;
        memcpy(hdr.kcv, kcvOpt, SSF_FS_KCV_SIZE);
        memcpy(hdr.salt, saltOpt, SSF_FS_SALT_SIZE);
    }
    return _SSFFSProgramHeaders(ctx, i, &hdr);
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
/* Returns true if the volume was formatted, else false with the reason in *outcomeOutOpt.       */
/* --------------------------------------------------------------------------------------------- */
bool SSFFSFormat(void *ctxOpt, uint16_t sectorCount, const uint8_t *keyOpt, size_t keyLen,
                 const uint8_t *saltOpt, SSFFSOutcome_t *outcomeOutOpt)
{
    SSFFSHeader_t hdr;
    uint8_t kcv[SSF_FS_KCV_SIZE];
    const uint8_t *kcvOpt = NULL;
    uint32_t maxGen = 0;
    uint32_t maxEraseCount = 0;
    uint32_t newGen;
    uint16_t empties = 0;
    uint16_t i;
    uint8_t pass;
    bool hasFiles;
    bool isBlank[SSF_FS_MAX_SECTORS];

    SSF_REQUIRE((sectorCount >= SSF_FS_MIN_SECTORS) && (sectorCount <= SSF_FS_MAX_SECTORS));
    SSF_REQUIRE(_SSFFSIsKeyValid(keyOpt, keyLen));
    SSF_REQUIRE((keyOpt == NULL) == (saltOpt == NULL));    /* A salt with a key only (USE-08) */
    _SSFFSRequirePortGeometry(ctxOpt, sectorCount);

    /* An encrypted volume carries the salt and key check value in every header (D17, D18) */
    memset(kcv, 0, sizeof(kcv));
#if SSF_FS_ENABLE_ENCRYPTION == 1
    if (keyOpt != NULL)
    {
        _SSFFSDeriveKeys(keyOpt, saltOpt, NULL, kcv);
        kcvOpt = kcv;
    }
#endif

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
        _SSFFSSetOutcome(outcomeOutOpt, SSF_FS_OUTCOME_MISMATCH);
        return false;
    }
    newGen = maxGen + 1u;

    /* Pass 2: every blank sector gets a header, no erase (D119); the first new header ends the */
    /* old volume (D75)                                                                          */
    for (i = 0; i < sectorCount; i++)
    {
        isBlank[i] = (_SSFFSReadAnyHeader(ctxOpt, i, &hdr, NULL) == false) &&
                     _SSFFSIsSectorBlank(ctxOpt, SSF_FS_SECTOR_OFFSET(i));
        if (isBlank[i] == false) continue;
        if (_SSFFSFormatSector(ctxOpt, i, sectorCount, newGen, maxEraseCount, kcvOpt, saltOpt,
                               false) ==
            false)
        {
            _SSFFSSetOutcome(outcomeOutOpt, SSF_FS_OUTCOME_DEVICE);
            return false;
        }
        empties++;
    }

    /* Pass 3: erase until two sectors are empty, file-free ones first (D75); the rest are left */
    /* for reclaim, which Mount finds as needing erase                                          */
    for (pass = 0; (pass < 2u) && (empties < 2u); pass++)
    {
        for (i = 0; (i < sectorCount) && (empties < 2u); i++)
        {
            if (isBlank[i] || (_SSFFSReadHeader(ctxOpt, i, &hdr) && (hdr.generation == newGen)))
            { continue; }
            hasFiles = _SSFFSSectorHasFiles(ctxOpt, i, maxGen);
            if ((pass == 0u) && hasFiles) continue;
            if (_SSFFSFormatSector(ctxOpt, i, sectorCount, newGen, maxEraseCount, kcvOpt, saltOpt,
                               true) ==
                false)
            {
                _SSFFSSetOutcome(outcomeOutOpt, SSF_FS_OUTCOME_DEVICE);
                return false;
            }
            empties++;
        }
    }
    _SSFFSSetOutcome(outcomeOutOpt, SSF_FS_OUTCOME_OK);
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if the data of slot (at slot position k) lies above the slot table through k:    */
/* data is always placed below the data bottom, above every slot before it (S06). Tombstones    */
/* have no data.                                                                                 */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFFSIsDataPlaced(const SSFFSSlot_t *slot, uint16_t k)
{
    SSF_REQUIRE(slot != NULL);

    return (slot->flags & SSF_FS_SLOT_FLAG_TOMBSTONE) ||
           (slot->offset >= (SSF_FS_HEADER_REGION + (((uint32_t)k + 1u) * SSF_FS_SLOT_REGION)));
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if slot k of sector i reads as a valid slot, decoded to slot.                    */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFFSReadSlot(const SSFFSVol_t *vol, uint16_t i, uint16_t k, SSFFSSlot_t *slotOut)
{
    uint8_t buf[SSF_FS_SLOT_SIZE];

    SSF_REQUIRE(vol != NULL);
    SSF_REQUIRE(slotOut != NULL);

    if (SSF_FS_PORT_READ(vol->ctx, SSF_FS_SLOT_OFFSET(i, k), buf, sizeof(buf)) == false)
    { return false; }
    return _SSFFSSlotDecode(buf, sizeof(buf), slotOut) && _SSFFSIsDataPlaced(slotOut, k);
}

/* --------------------------------------------------------------------------------------------- */
/* Returns crc continued over the length data bytes at offset in sector i, false if unreadable.  */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFFSCRCData(const SSFFSVol_t *vol, uint16_t i, uint32_t offset, uint32_t length,
                          uint32_t *crcInOut)
{
    uint8_t work[SSF_FS_WORK_BUF_SIZE];
    uint32_t done;
    size_t chunk;

    SSF_REQUIRE(vol != NULL);
    SSF_REQUIRE(crcInOut != NULL);

    for (done = 0; done < length; done += (uint32_t)chunk)
    {
        chunk = SSF_MIN((size_t)(length - done), sizeof(work));
        if (SSF_FS_PORT_READ(vol->ctx, SSF_FS_SECTOR_OFFSET(i) + offset + done, work,
                             chunk) == false) return false;
        *crcInOut = SSFCRC32(work, (uint32_t)chunk, *crcInOut);
    }
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Advances (*iInOut, *kInOut) to the next valid slot in a data sector; false when none remain.  */
/* Start with *iInOut = 0, *kInOut = 0; after a true return, (*iInOut, *kInOut) locate slotOut.  */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFFSNextSlot(const SSFFSVol_t *vol, uint16_t *iInOut, uint16_t *kInOut,
                           bool *isFirstInOut, SSFFSSlot_t *slotOut)
{
    SSF_REQUIRE(vol != NULL);
    SSF_REQUIRE((iInOut != NULL) && (kInOut != NULL) && (isFirstInOut != NULL) &&
                (slotOut != NULL));

    if (*isFirstInOut) *isFirstInOut = false;
    else (*kInOut)++;
    while (*iInOut < vol->sectorCount)
    {
        if (vol->sector[*iInOut].state == SSF_FS_SECTOR_DATA)
        {
            while (*kInOut < vol->sector[*iInOut].slotCount)
            {
                if (_SSFFSReadSlot(vol, *iInOut, *kInOut, slotOut)) return true;
                (*kInOut)++;
            }
        }
        (*iInOut)++;
        *kInOut = 0;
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
/* Returns the program-unit aligned offset of the lowest programmed or unreadable byte in        */
/* [start, bottom) of sector i, or bottom if all of it reads erased.                             */
/* --------------------------------------------------------------------------------------------- */
static uint32_t _SSFFSGapBottom(SSFFSVol_t *vol, uint16_t i, uint32_t start, uint32_t bottom)
{
    uint8_t work[SSF_FS_WORK_BUF_SIZE];
    uint32_t pos;
    size_t chunk;
    size_t j;

    SSF_REQUIRE(vol != NULL);
    SSF_REQUIRE((start % SSF_FS_PROGRAM_UNIT) == 0);

    for (pos = start; pos < bottom; pos += (uint32_t)chunk)
    {
        chunk = SSF_MIN((size_t)(bottom - pos), sizeof(work));
        if (SSF_FS_PORT_READ(vol->ctx, SSF_FS_SECTOR_OFFSET(i) + pos, work, chunk) == false)
        {
            /* Unreadable: find the first unreadable unit of the chunk */
            for (j = 0; j < chunk; j += SSF_FS_PROGRAM_UNIT)
            {
                if (SSF_FS_PORT_READ(vol->ctx, SSF_FS_SECTOR_OFFSET(i) + pos + (uint32_t)j, work,
                                     SSF_FS_PROGRAM_UNIT) == false) return pos + (uint32_t)j;
                if (_SSFFSIsErased(work, SSF_FS_PROGRAM_UNIT) == false)
                { return pos + (uint32_t)j; }
            }
            return pos;
        }
        for (j = 0; j < chunk; j++)
        {
            if (work[j] != 0xffu)
            {
                return (pos + (uint32_t)j) - ((pos + (uint32_t)j) % SSF_FS_PROGRAM_UNIT);
            }
        }
    }
    return bottom;
}

/* --------------------------------------------------------------------------------------------- */
/* Classifies every sector (D80); returns OK or the reason the volume cannot be mounted. Never   */
/* inlined, like _SSFFSMountLayout and _SSFFSMountLive: their frames must not be live under      */
/* _SSFFSMountIndex (Mount stack).                                                               */
/* --------------------------------------------------------------------------------------------- */
static SSF_NOINLINE SSFFSOutcome_t _SSFFSMountSectors(SSFFSVol_t *vol, const uint8_t *keyOpt)
{
    SSFFSHeader_t hdr;
    SSFFSSector_t *sec;
    uint32_t gen = 0;
    uint32_t maxErase = 0;
    bool isAny = false;
    bool isEncSet = false;
    bool isMaxSet = false;
    bool isKCVBad = false;
#if SSF_FS_ENABLE_ENCRYPTION == 1
    bool isDerived = false;
#endif
    uint16_t i;

    SSF_REQUIRE(vol != NULL);

    /* Newest generation and highest erase count; any foreign format version is a mismatch */
    for (i = 0; i < vol->sectorCount; i++)
    {
        if (_SSFFSReadAnyHeader(vol->ctx, i, &hdr, NULL) == false) continue;
        if (hdr.version != SSF_FS_FORMAT_VERSION) return SSF_FS_OUTCOME_MISMATCH;
        isAny = true;
        if (hdr.generation > gen) gen = hdr.generation;
        if (hdr.eraseCount > maxErase) maxErase = hdr.eraseCount;
    }
    if (isAny == false) return SSF_FS_OUTCOME_NOT_FORMATTED;
    vol->generation = gen;

    for (i = 0; i < vol->sectorCount; i++)
    {
        sec = &vol->sector[i];
        sec->eraseCount = maxErase;
        sec->state = SSF_FS_SECTOR_NEEDS_ERASE;
        if (_SSFFSReadAnyHeader(vol->ctx, i, &hdr, NULL) == false)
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

        /* Files up to the max file size it was formatted with: no larger than this build's, */
        /* the same in every header (audit 2 S10)                                           */
        if (hdr.maxFileSize > SSF_FS_MAX_FILE_SIZE) return SSF_FS_OUTCOME_MISMATCH;
        if (isMaxSet == false)
        {
            vol->maxFileSize = hdr.maxFileSize;
            isMaxSet = true;
        }
        else if (vol->maxFileSize != hdr.maxFileSize) return SSF_FS_OUTCOME_MISMATCH;
        if (isEncSet == false)
        {
            vol->encrypted = ((hdr.flags & SSF_FS_HEADER_FLAG_ENCRYPTED) != 0);
            isEncSet = true;
        }
        else if (vol->encrypted != ((hdr.flags & SSF_FS_HEADER_FLAG_ENCRYPTED) != 0))
        { return SSF_FS_OUTCOME_MISMATCH; }
#if SSF_FS_ENABLE_ENCRYPTION == 1
        /* The first header gives the salt and keys; every header must carry both (USE-08) */
        if ((keyOpt != NULL) && vol->encrypted)
        {
            if (isDerived == false)
            {
                memcpy(vol->salt, hdr.salt, SSF_FS_SALT_SIZE);
                _SSFFSDeriveKeys(keyOpt, vol->salt, vol->sivKey, vol->kcv);
                isDerived = true;
            }
            if ((memcmp(hdr.salt, vol->salt, SSF_FS_SALT_SIZE) != 0) ||
                (SSFCryptCTMemEq(hdr.kcv, vol->kcv, SSF_FS_KCV_SIZE) == false)) isKCVBad = true;
        }
#endif

        /* Both obsolete units programmed or unreadable retire the sector (D27, D96, DR11) */
        if (_SSFFSIsObsolete(vol->ctx, i)) continue;
        sec->state = SSF_FS_SECTOR_DATA;
    }

    /* Key presence must match the volume (D39) and the key its check value (D17) */
    if ((vol->encrypted != (keyOpt != NULL)) || isKCVBad) return SSF_FS_OUTCOME_KEY;
    return SSF_FS_OUTCOME_OK;
}

/* --------------------------------------------------------------------------------------------- */
/* Finds each data sector's slot count and data bottom, the next sequence and the active sector. */
/* --------------------------------------------------------------------------------------------- */
static SSF_NOINLINE void _SSFFSMountLayout(SSFFSVol_t *vol)
{
    uint8_t body[SSF_FS_SLOT_PROG_SIZE];
    uint8_t status[SSF_FS_PROGRAM_UNIT];
    SSFFSSlot_t slot;
    SSFFSSector_t *sec;
    uint64_t maxSeq = 0;
    uint32_t pos;
    uint16_t i;
    uint16_t k;
    bool isBodyRead;
    bool isStatusRead;
    bool isLost;

    SSF_REQUIRE(vol != NULL);

    vol->activeSector = SSF_FS_NO_SECTOR;
    for (i = 0; i < vol->sectorCount; i++)
    {
        sec = &vol->sector[i];
        sec->dataBottom = SSF_FS_SECTOR_SIZE;
        if (sec->state != SSF_FS_SECTOR_DATA) continue;
        isLost = false;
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

            /* A torn or decayed slot, or one whose data lies in the slot table, is skipped; its */
            /* position is never reused                                                          */
            if ((isBodyRead == false) || (_SSFFSSlotDecode(body, sizeof(body), &slot) == false) ||
                (_SSFFSIsDataPlaced(&slot, k) == false))
            {
                isLost = true;
                continue;
            }
            if (((slot.flags & SSF_FS_SLOT_FLAG_TOMBSTONE) == 0) &&
                (slot.offset < sec->dataBottom)) sec->dataBottom = slot.offset;
            if (slot.sequence >= maxSeq)
            {
                maxSeq = slot.sequence;
                vol->activeSector = i;
            }
        }
        sec->slotCount = k;

        /* A lost slot may describe data below the data bottom (a decayed last slot): the gap's */
        /* lowest programmed or unreadable byte bounds it, so it is never programmed over (DR01) */
        if (isLost)
        {
            sec->dataBottom = _SSFFSGapBottom(vol, i, SSF_FS_HEADER_REGION +
                                                      ((uint32_t)k * SSF_FS_SLOT_REGION),
                                              sec->dataBottom);
        }
    }
    vol->nextSequence = (maxSeq < SSF_FS_SEQ_CEILING) ? (maxSeq + 1u) : SSF_FS_SEQ_CEILING;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if the candidate version is complete (D77): every extent present, whole-file     */
/* CRC good, length in range; sets its length. A one-extent version 's file CRC is its extent    */
/* CRC, already checked over the data (D111), so its data is not read again.                     */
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
    if (scr->mask != (uint32_t)((1ull << SSF_FS_VER_EXT_COUNT(ver)) - 1u)) return false;
    for (e = 0; e < SSF_FS_VER_EXT_COUNT(ver); e++)
    {
        if (_SSFFSReadSlot(vol, ver->ext[e].sector, ver->ext[e].slot, &slot) == false)
        { return false; }
        if (SSF_FS_VER_EXT_COUNT(ver) == 1u) crc = slot.extCRC;
        else if (_SSFFSCRCData(vol, ver->ext[e].sector, slot.offset, slot.length, &crc) == false)
        { return false; }
        length += slot.length;
    }
    if (crc != scr->fileCRC) return false;
    if (length > (SSF_FS_MAX_FILE_SIZE + (vol->encrypted ? SSF_FS_TAG_SIZE : 0u))) return false;
    if (vol->encrypted && (length < SSF_FS_TAG_SIZE)) return false;
    _SSFFSVerSetLength(ver, length);
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if slot is the relocation source of the copy at loc, one copy generation older   */
/* (D105): an interrupted relocation is then undone. Also true if loc cannot be read.            */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFFSIsSourceOf(const SSFFSVol_t *vol, const SSFFSSlot_t *slot, const SSFFSLoc_t *loc)
{
    SSFFSSlot_t copy;

    SSF_REQUIRE((vol != NULL) && (slot != NULL) && (loc != NULL));

    if (_SSFFSReadSlot(vol, loc->sector, loc->slot, &copy) == false) return true;
    return (((uint8_t)(copy.flags - slot->flags) & SSF_FS_SLOT_FLAG_GEN_MASK) ==
            SSF_FS_SLOT_FLAG_GEN_ONE);
}

/* --------------------------------------------------------------------------------------------- */
/* Returns the entry index whose unresolved version slot may belong to (pending, not done, newer */
/* than its tombstone, below its bound), else -1. Older records keep the tombstone needed (D25). */
/* --------------------------------------------------------------------------------------------- */
static int16_t _SSFFSResolveTarget(SSFFSVol_t *vol, const SSFFSMountScratch_t *scr,
                                   const SSFFSSlot_t *slot)
{
    SSFFSEntry_t *ent;
    int16_t f;

    SSF_REQUIRE((vol != NULL) && (scr != NULL) && (slot != NULL));

    if (slot->flags & SSF_FS_SLOT_FLAG_TOMBSTONE) return -1;
    f = _SSFFSFind(vol, slot->name);
    if ((f < 0) || (scr[f].isPending == false) || scr[f].isDone) return -1;
    ent = &vol->entry[f];
    if ((ent->flags & SSF_FS_ENTRY_HAS_TOMB) && (slot->sequence <= ent->tombSequence))
    {
        if (slot->sequence < ent->tombSequence) ent->flags |= SSF_FS_ENTRY_TOMB_NEEDED;
        return -1;
    }
    if (scr[f].hasBound && (slot->sequence >= scr[f].bound)) return -1;
    return f;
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
        if (((ent->flags & SSF_FS_ENTRY_HAS_TOMB) == 0) || (slot.sequence > ent->tombSequence) ||
            ((slot.sequence == ent->tombSequence) && _SSFFSIsSourceOf(vol, &slot, &ent->tomb)))
        {
            ent->flags |= SSF_FS_ENTRY_HAS_TOMB;
            ent->tombSequence = slot.sequence;
            ent->tomb.sector = i;
            ent->tomb.slot = k;
        }
    }

    do
    {
        /* One pass, slots only: the highest candidate below each entry's bound (D111) */
        i = 0; k = 0; isFirst = true;
        while (_SSFFSNextSlot(vol, &i, &k, &isFirst, &slot))
        {
            f = _SSFFSResolveTarget(vol, scr, &slot);
            if (f < 0) continue;
            ent = &vol->entry[f];
            sc = &scr[f];
            ver = (ent->flags & SSF_FS_ENTRY_HAS_CURRENT) ? &ent->previous : &ent->current;
            if ((sc->hasCandidate == false) || (slot.sequence > ver->sequence))
            {
                memset(ver, 0, sizeof(SSFFSVersion_t));
                ver->sequence = slot.sequence;
                _SSFFSVerSetExtCount(ver, slot.extCount);
                sc->fileCRC = slot.fileCRC;
                sc->mask = 0;
                sc->isBad = (slot.extCount > SSF_FS_MAX_EXTENTS);
                sc->hasCandidate = true;
            }
            else if (slot.sequence < ver->sequence) continue;
            if ((slot.extCount != SSF_FS_VER_EXT_COUNT(ver)) || (slot.fileCRC != sc->fileCRC))
            { sc->isBad = true; }
        }

        /* Then the extents of those candidates only, so older versions' data is never read */
        i = 0; k = 0; isFirst = true;
        while (_SSFFSNextSlot(vol, &i, &k, &isFirst, &slot))
        {
            f = _SSFFSResolveTarget(vol, scr, &slot);
            if (f < 0) continue;
            ent = &vol->entry[f];
            sc = &scr[f];
            ver = (ent->flags & SSF_FS_ENTRY_HAS_CURRENT) ? &ent->previous : &ent->current;
            if ((sc->hasCandidate == false) || sc->isBad || (slot.sequence != ver->sequence))
            { continue; }
            /* The candidate pass's rule again: a slot it could not read was never checked, and */
            /* extIndex < extCount <= SSF_FS_MAX_EXTENTS only holds for one that passes (S03)  */
            if ((slot.extCount != SSF_FS_VER_EXT_COUNT(ver)) || (slot.fileCRC != sc->fileCRC))
            { continue; }

            /* Any copy whose extent CRC passes (duplicates from relocation, D27); of two, the */
            /* relocation source (D105)                                                         */
            if ((sc->mask & (1ul << slot.extIndex)) &&
                (_SSFFSIsSourceOf(vol, &slot, &ver->ext[slot.extIndex]) == false)) continue;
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
/* Subtracts bytes from sec's liveBytes, stopping at 0.                                          */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSSubLive(SSFFSSector_t *sec, uint32_t bytes)
{
    SSF_REQUIRE(sec != NULL);

    sec->liveBytes = (sec->liveBytes > bytes) ? (sec->liveBytes - bytes) : 0;
}

/* --------------------------------------------------------------------------------------------- */
/* Adds (isAdd) or removes the slots and padded data of ver to/from its sectors' liveBytes. An   */
/* extent whose slot cannot be read counts its slot only. On remove that overstates live (the    */
/* safe side); on add it understates it, so a relocation may size its destination too small,     */
/* which _SSFFSWriteExtent's room check refuses (S04, AD05). Overstating on add would leave the  */
/* victim's live nonzero after its records move, which reclaim asserts against.                  */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSAdjustLive(SSFFSVol_t *vol, const SSFFSVersion_t *ver, bool isAdd)
{
    SSFFSSlot_t slot;
    SSFFSSector_t *sec;
    uint32_t bytes;
    uint8_t x;

    SSF_REQUIRE(vol != NULL);
    SSF_REQUIRE(ver != NULL);

    for (x = 0; x < SSF_FS_VER_EXT_COUNT(ver); x++)
    {
        sec = &vol->sector[ver->ext[x].sector];
        bytes = SSF_FS_SLOT_REGION;
        if (_SSFFSReadSlot(vol, ver->ext[x].sector, ver->ext[x].slot, &slot))
        { bytes += SSF_FS_ROUND_UP_PU((uint32_t)slot.length); }
        if (isAdd) sec->liveBytes += bytes;
        else _SSFFSSubLive(sec, bytes);
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Sets liveBytes from the index: current versions and needed tombstones.                        */
/* --------------------------------------------------------------------------------------------- */
static SSF_NOINLINE void _SSFFSMountLive(SSFFSVol_t *vol)
{
    SSFFSEntry_t *ent;
    uint16_t e;

    SSF_REQUIRE(vol != NULL);

    for (e = 0; e < SSF_FS_MAX_FILES; e++)
    {
        ent = &vol->entry[e];
        if (ent->flags & SSF_FS_ENTRY_HAS_CURRENT) _SSFFSAdjustLive(vol, &ent->current, true);
        if (ent->flags & SSF_FS_ENTRY_TOMB_NEEDED)
        { vol->sector[ent->tomb.sector].liveBytes += SSF_FS_TOMB_REGION; }
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if sec holds no slots and can take a full-sector extent.                         */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFFSIsEmpty(const SSFFSSector_t *sec)
{
    SSF_REQUIRE(sec != NULL);

    return (sec->state == SSF_FS_SECTOR_ERASED) || (sec->state == SSF_FS_SECTOR_ERASING) ||
           ((sec->state == SSF_FS_SECTOR_DATA) && (sec->slotCount == 0));
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if empty sector i is a better pick than best: not erasing first (D124), then the */
/* lowest erase count.                                                                           */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFFSIsBetterEmpty(const SSFFSSector_t *sector, uint16_t i, uint16_t best)
{
    bool isErasingI;
    bool isErasingB;

    SSF_REQUIRE(sector != NULL);

    if (best == SSF_FS_NO_SECTOR) return true;
    isErasingI = (sector[i].state == SSF_FS_SECTOR_ERASING);
    isErasingB = (sector[best].state == SSF_FS_SECTOR_ERASING);
    if (isErasingI != isErasingB) return isErasingB;
    return (sector[i].eraseCount < sector[best].eraseCount);
}

/* --------------------------------------------------------------------------------------------- */
/* Returns the room left in a data sector for records (slot regions plus padded data).           */
/* --------------------------------------------------------------------------------------------- */
static int32_t _SSFFSRoom(const SSFFSSector_t *sec)
{
    SSF_REQUIRE(sec != NULL);

    return (int32_t)sec->dataBottom -
           (int32_t)(SSF_FS_HEADER_REGION + ((uint32_t)sec->slotCount * SSF_FS_SLOT_REGION));
}

/* --------------------------------------------------------------------------------------------- */
/* Returns the room of the active sector a new write can use, or -1 if it is none or empty.      */
/* --------------------------------------------------------------------------------------------- */
static int32_t _SSFFSActiveRoom(const SSFFSSector_t *sector, uint16_t active)
{
    SSF_REQUIRE(sector != NULL);

    if ((active == SSF_FS_NO_SECTOR) || (sector[active].state != SSF_FS_SECTOR_DATA) ||
        (sector[active].slotCount == 0)) return -1;
    return _SSFFSRoom(&sector[active]);
}

/* --------------------------------------------------------------------------------------------- */
/* Returns the largest file a write can place given the empty sector count and the active room:  */
/* the active gap after one slot (D28 minimum) plus every empty sector but the reserve, less one */
/* tombstone allowance (section 11, two slots per D97).                                          */
/* --------------------------------------------------------------------------------------------- */
static uint32_t _SSFFSFreeOf(uint16_t empties, int32_t activeRoom)
{
    uint32_t total = 0;

    if (empties > 0) total = (uint32_t)(empties - 1u) * SSF_FS_EXTENT_MAX_LEN;
    if (activeRoom >= (int32_t)(SSF_FS_SLOT_REGION + SSF_FS_MIN_EXTENT))
    { total += (uint32_t)activeRoom - SSF_FS_SLOT_REGION; }
    return (total > SSF_FS_TOMB_REGION) ? (total - SSF_FS_TOMB_REGION) : 0;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns a step score key: having an empty sector (the reserve, DR08) ranks above free bytes,  */
/* and free bytes above the active room, which counts below a minimum extent too (D104): a       */
/* tombstone or a small file fits there.                                                         */
/* --------------------------------------------------------------------------------------------- */
static uint64_t _SSFFSKeyOf(uint16_t empties, int32_t activeRoom)
{
    SSF_REQUIRE(activeRoom >= -1);

    return ((uint64_t)((empties > 0) ? 1u : 0u) << 48) |
           ((uint64_t)_SSFFSFreeOf(empties, activeRoom) << 16) | (uint64_t)(activeRoom + 1);
}

/* --------------------------------------------------------------------------------------------- */
/* Returns the number of empty sectors in sector[0..count).                                      */
/* --------------------------------------------------------------------------------------------- */
static uint16_t _SSFFSEmptiesOf(const SSFFSSector_t *sector, uint16_t count)
{
    uint16_t empties = 0;
    uint16_t i;

    SSF_REQUIRE(sector != NULL);

    for (i = 0; i < count; i++) { if (_SSFFSIsEmpty(&sector[i])) empties++; }
    return empties;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns the stored bytes writable now without reclaim.                                        */
/* --------------------------------------------------------------------------------------------- */
static uint32_t _SSFFSFreeBytes(const SSFFSVol_t *vol)
{
    SSF_REQUIRE(vol != NULL);

    return _SSFFSFreeOf(_SSFFSEmptiesOf(vol->sector, vol->sectorCount),
                        _SSFFSActiveRoom(vol->sector, vol->activeSector));
}

/* --------------------------------------------------------------------------------------------- */
/* One reclaim step: victim, destination for its live records, active sector afterwards.         */
/* --------------------------------------------------------------------------------------------- */
typedef struct
{
    uint16_t victim;
    uint16_t dest;
    uint16_t active;
} SSFFSStep_t;

/* --------------------------------------------------------------------------------------------- */
/* Returns true if victim v (needs erase, or a data sector with slots) can be reclaimed (D88):   */
/* its live records go to the data sector with the smallest room that holds them all, else to   */
/* the empty sector with the lowest erase count, which becomes active if its room beats the     */
/* active one's. *keyAfterOut receives _SSFFSKeyOf after the step.                               */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFFSStepPlan(const SSFFSSector_t *sector, uint16_t count, uint16_t active,
                           uint16_t v, SSFFSStep_t *stepOut, uint64_t *keyAfterOut)
{
    uint32_t live = 0;
    int32_t room;
    int32_t best = 0;
    int32_t activeRoom;
    uint16_t empties;
    uint16_t i;
    bool isDestEmpty = false;

    SSF_REQUIRE((sector != NULL) && (stepOut != NULL) && (keyAfterOut != NULL));
    SSF_REQUIRE(v < count);

    stepOut->victim = v;
    stepOut->dest = SSF_FS_NO_SECTOR;
    stepOut->active = active;
    empties = _SSFFSEmptiesOf(sector, count);
    if (sector[v].state == SSF_FS_SECTOR_DATA)
    {
        SSF_REQUIRE(sector[v].slotCount > 0);
        live = sector[v].liveBytes;
    }
    else SSF_REQUIRE(sector[v].state == SSF_FS_SECTOR_NEEDS_ERASE);
    empties++;

    if (live > 0)
    {
        /* Room for a torn slot left by an interrupted earlier attempt (22.2) */
        if ((live + SSF_FS_SLOT_REGION) > SSF_FS_SECTOR_CAP) return false;
        for (i = 0; i < count; i++)
        {
            if ((i == v) || (sector[i].state != SSF_FS_SECTOR_DATA) ||
                (sector[i].slotCount == 0)) continue;
            room = _SSFFSRoom(&sector[i]);
            if ((room >= (int32_t)live) && ((stepOut->dest == SSF_FS_NO_SECTOR) || (room < best)))
            {
                stepOut->dest = i;
                best = room;
            }
        }
        if (stepOut->dest == SSF_FS_NO_SECTOR)
        {
            for (i = 0; i < count; i++)
            {
                if ((i == v) || (_SSFFSIsEmpty(&sector[i]) == false)) continue;
                if (_SSFFSIsBetterEmpty(sector, i, stepOut->dest)) stepOut->dest = i;
            }
            if (stepOut->dest == SSF_FS_NO_SECTOR) return false;
            isDestEmpty = true;
            best = (int32_t)SSF_FS_SECTOR_CAP;
            empties--;
        }
    }

    /* Active sector afterwards and its room */
    activeRoom = _SSFFSActiveRoom(sector, active);
    if (active == v) stepOut->active = (live > 0) ? stepOut->dest : SSF_FS_NO_SECTOR;
    else if (isDestEmpty && (((int32_t)SSF_FS_SECTOR_CAP - (int32_t)live) > activeRoom))
    { stepOut->active = stepOut->dest; }
    if (stepOut->active == SSF_FS_NO_SECTOR) activeRoom = -1;
    else if (stepOut->active == stepOut->dest) activeRoom = best - (int32_t)live;
    *keyAfterOut = _SSFFSKeyOf(empties, activeRoom);
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if a reclaim step is useful for space: a needs-erase sector (lowest erase count) */
/* or else the data sector whose step most improves the score key (D88: the reserve first, then */
/* free space), ties to lowest erase count.                                                      */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFFSChooseStep(const SSFFSSector_t *sector, uint16_t count, uint16_t active,
                             SSFFSStep_t *stepOut)
{
    SSFFSStep_t cand;
    uint64_t before;
    uint64_t after;
    uint64_t bestGain = 0;
    uint16_t best = SSF_FS_NO_SECTOR;
    uint16_t i;

    SSF_REQUIRE((sector != NULL) && (stepOut != NULL));

    for (i = 0; i < count; i++)
    {
        if (sector[i].state != SSF_FS_SECTOR_NEEDS_ERASE) continue;
        if ((best == SSF_FS_NO_SECTOR) || (sector[i].eraseCount < sector[best].eraseCount))
        { best = i; }
    }
    if (best != SSF_FS_NO_SECTOR)
    { return _SSFFSStepPlan(sector, count, active, best, stepOut, &after); }

    before = _SSFFSKeyOf(_SSFFSEmptiesOf(sector, count), _SSFFSActiveRoom(sector, active));
    for (i = 0; i < count; i++)
    {
        if ((sector[i].state != SSF_FS_SECTOR_DATA) || (sector[i].slotCount == 0)) continue;
        if (_SSFFSStepPlan(sector, count, active, i, &cand, &after) == false) continue;
        if (after <= before) continue;
        if ((best == SSF_FS_NO_SECTOR) || ((after - before) > bestGain) ||
            (((after - before) == bestGain) &&
             (sector[i].eraseCount < sector[best].eraseCount)))
        {
            best = i;
            bestGain = after - before;
            *stepOut = cand;
        }
    }
    return (best != SSF_FS_NO_SECTOR);
}

/* --------------------------------------------------------------------------------------------- */
/* Applies step to a RAM model of the sector table (Stat's maxWriteBytes, D88).                  */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSStepModel(SSFFSSector_t *sectorInOut, uint16_t *activeOut,
                            const SSFFSStep_t *step)
{
    SSFFSSector_t *vic;
    SSFFSSector_t *dst;
    uint32_t live;

    SSF_REQUIRE((sectorInOut != NULL) && (activeOut != NULL) && (step != NULL));

    vic = &sectorInOut[step->victim];
    live = (vic->state == SSF_FS_SECTOR_DATA) ? vic->liveBytes : 0;
    if (live > 0)
    {
        dst = &sectorInOut[step->dest];
        if (_SSFFSIsEmpty(dst))
        {
            dst->state = SSF_FS_SECTOR_DATA;
            dst->slotCount = 1;
            dst->dataBottom = SSF_FS_SECTOR_SIZE - (live - SSF_FS_SLOT_REGION);
        }
        else dst->dataBottom -= live;
        dst->liveBytes += live;
    }
    vic->state = SSF_FS_SECTOR_DATA;
    vic->slotCount = 0;
    vic->dataBottom = SSF_FS_SECTOR_SIZE;
    vic->liveBytes = 0;
    *activeOut = step->active;
}

/* Bound on the reclaim steps one write runs (and Stat's model runs) */
#define SSF_FS_RECLAIM_MAX_STEPS(count) ((uint32_t)(count) * 2u + 2u)

/* --------------------------------------------------------------------------------------------- */
/* Returns the best empty sector (D124) not marked in used, or SSF_FS_NO_SECTOR.                  */
/* --------------------------------------------------------------------------------------------- */
static uint16_t _SSFFSNextEmpty(const SSFFSVol_t *vol, const bool *used)
{
    uint16_t best = SSF_FS_NO_SECTOR;
    uint16_t i;

    SSF_REQUIRE(vol != NULL);
    SSF_REQUIRE(used != NULL);

    for (i = 0; i < vol->sectorCount; i++)
    {
        if (used[i] || (_SSFFSIsEmpty(&vol->sector[i]) == false)) continue;
        if (_SSFFSIsBetterEmpty(vol->sector, i, best)) best = i;
    }
    return best;
}

/* --------------------------------------------------------------------------------------------- */
/* Plans where len stored bytes go (D28, D83): the active sector first, then empty sectors by    */
/* lowest erase count, keeping keep of them (1: the reserve, DR08; 0 only for a tombstone that  */
/* no reclaim step can make room for, D106). For a file (not isTomb) the plan must also leave    */
/* room for one tombstone (two slots, D97) outside the reserve. Returns the number of pieces, 0  */
/* if it does not fit.                                                                           */
/* --------------------------------------------------------------------------------------------- */
static uint8_t _SSFFSPlan(const SSFFSVol_t *vol, uint32_t len, bool isTomb, uint16_t keep,
                          SSFFSPiece_t *piecesOut)
{
    bool used[SSF_FS_MAX_SECTORS];
    uint32_t rem = len;
    uint32_t piece;
    int32_t gap;
    uint16_t empties;
    uint16_t usedEmpties = 0;
    uint16_t i;
    uint8_t n = 0;

    SSF_REQUIRE(vol != NULL);
    SSF_REQUIRE(piecesOut != NULL);

    memset(used, 0, sizeof(used));
    empties = _SSFFSEmptiesOf(vol->sector, vol->sectorCount);

    /* Active sector: the rest of the file if it fits (D83), else a piece >= the minimum */
    i = vol->activeSector;
    if ((i != SSF_FS_NO_SECTOR) && (vol->sector[i].state == SSF_FS_SECTOR_DATA))
    {
        gap = _SSFFSRoom(&vol->sector[i]) -
              (int32_t)(isTomb ? SSF_FS_TOMB_REGION : SSF_FS_SLOT_REGION);
        if ((gap >= 0) && (SSF_FS_ROUND_UP_PU(rem) <= (uint32_t)gap))
        {
            piecesOut[n].sector = i;
            piecesOut[n].length = (uint16_t)rem;
            n++;
            rem = 0;
        }
        else if ((isTomb == false) && (gap >= (int32_t)SSF_FS_MIN_EXTENT))
        {
            piecesOut[n].sector = i;
            piecesOut[n].length = (uint16_t)gap;
            n++;
            rem -= (uint32_t)gap;
        }
        if (n > 0)
        {
            used[i] = true;
            if (_SSFFSIsEmpty(&vol->sector[i])) usedEmpties++;
        }
    }

    /* Empty sectors, keeping one in reserve */
    while ((n == 0) || (rem > 0))
    {
        if ((usedEmpties + keep) >= empties) return 0;
        if (n >= SSF_FS_MAX_EXTENTS) return 0;
        i = _SSFFSNextEmpty(vol, used);
        piece = SSF_MIN(rem, (uint32_t)SSF_FS_EXTENT_MAX_LEN);
        piecesOut[n].sector = i;
        piecesOut[n].length = (uint16_t)piece;
        n++;
        rem -= piece;
        used[i] = true;
        usedEmpties++;
    }
    if (isTomb) return n;

    /* Tombstone allowance: two slots (D97) in the last sector used, or another non-reserve */
    /* empty sector */
    i = piecesOut[n - 1u].sector;
    gap = _SSFFSIsEmpty(&vol->sector[i]) ? (int32_t)SSF_FS_SECTOR_CAP : _SSFFSRoom(&vol->sector[i]);
    gap -= (int32_t)(SSF_FS_SLOT_REGION + SSF_FS_ROUND_UP_PU((uint32_t)piecesOut[n - 1u].length));
    if (gap >= (int32_t)SSF_FS_TOMB_REGION) return n;
    if ((usedEmpties + 2u) <= empties) return n;
    return 0;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if the blank sector i got a verified header (volume generation, the RAM erase    */
/* count) and became an empty data sector; else false and it needs erase.                      */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFFSWriteHeader(SSFFSVol_t *vol, uint16_t i)
{
    SSFFSHeader_t hdr;
    SSFFSSector_t *sec;

    SSF_REQUIRE(vol != NULL);

    sec = &vol->sector[i];
    SSF_REQUIRE(sec->state == SSF_FS_SECTOR_ERASED);
    memset(&hdr, 0, sizeof(hdr));
    hdr.version = SSF_FS_FORMAT_VERSION;
    hdr.flags = vol->encrypted ? SSF_FS_HEADER_FLAG_ENCRYPTED : 0u;
    hdr.programUnit = SSF_FS_PROGRAM_UNIT;
    hdr.nameMaxLen = SSF_FS_NAME_MAX_LEN;
    hdr.sectorSize = SSF_FS_SECTOR_SIZE;
    hdr.sectorCount = vol->sectorCount;
    hdr.sectorIndex = i;
    hdr.generation = vol->generation;
    hdr.eraseCount = sec->eraseCount;
    hdr.maxFileSize = vol->maxFileSize;
#if SSF_FS_ENABLE_ENCRYPTION == 1
    if (vol->encrypted)
    {
        memcpy(hdr.kcv, vol->kcv, SSF_FS_KCV_SIZE);
        memcpy(hdr.salt, vol->salt, SSF_FS_SALT_SIZE);
    }
#endif

    /* A failed header leaves the sector for reclaim */
    sec->state = SSF_FS_SECTOR_NEEDS_ERASE;
    if (_SSFFSProgramHeaders(vol->ctx, i, &hdr) == false) return false;
    sec->state = SSF_FS_SECTOR_DATA;
    sec->slotCount = 0;
    sec->dataBottom = SSF_FS_SECTOR_SIZE;
    sec->liveBytes = 0;
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Finishes the erase of sector i (FS-M13): blank check, count + 1, header; false on failure.    */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFFSFinishErase(SSFFSVol_t *vol, uint16_t i)
{
    SSFFSSector_t *sec;

    SSF_REQUIRE(vol != NULL);

    sec = &vol->sector[i];
    SSF_REQUIRE(sec->state == SSF_FS_SECTOR_ERASING);

    /* The blank check's reads wait in the port while the erase runs (D116); a failed one */
    /* keeps slotCount: the records may still be there (audit 3 S12)                     */
    if (_SSFFSIsSectorBlank(vol->ctx, SSF_FS_SECTOR_OFFSET(i)) == false)
    {
        sec->state = SSF_FS_SECTOR_EXCLUDED;
        return false;
    }
    if (sec->eraseCount < 0xfffffffful) sec->eraseCount++;
    sec->state = SSF_FS_SECTOR_ERASED;
    sec->slotCount = 0;
    sec->dataBottom = SSF_FS_SECTOR_SIZE;
    sec->liveBytes = 0;
    return _SSFFSWriteHeader(vol, i);
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if sector i can take slots: finishes its erase or writes its header first (D21). */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFFSOpenSector(SSFFSVol_t *vol, uint16_t i)
{
    SSF_REQUIRE(vol != NULL);

    if (vol->sector[i].state == SSF_FS_SECTOR_DATA) return true;

    /* Tombstones are released by the next idle finish, not mid-write or mid-relocation */
    if (vol->sector[i].state == SSF_FS_SECTOR_ERASING) return _SSFFSFinishErase(vol, i);
    return _SSFFSWriteHeader(vol, i);
}

/* --------------------------------------------------------------------------------------------- */
/* The stored bytes of a write, produced in order: the data, or with encryption the SIV tag     */
/* followed by the AES-CTR ciphertext (D16, D19), so no ciphertext buffer is needed.             */
/* --------------------------------------------------------------------------------------------- */
typedef struct
{
    const uint8_t *data;
    uint32_t pos;
#if SSF_FS_ENABLE_ENCRYPTION == 1
    bool isEnc;
    uint8_t tag[SSF_FS_TAG_SIZE];
    SSFAESSIVCTRContext_t ctr;
#endif
} SSFFSSrc_t;

/* --------------------------------------------------------------------------------------------- */
/* Starts src over data; tagOpt (encrypted volumes) is the SIV tag of data.                      */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSSrcBegin(SSFFSSrc_t *src, const SSFFSVol_t *vol, const uint8_t *data,
                           const uint8_t *tagOpt)
{
    SSF_REQUIRE((src != NULL) && (vol != NULL) && (data != NULL));

    memset(src, 0, sizeof(SSFFSSrc_t));
    src->data = data;
#if SSF_FS_ENABLE_ENCRYPTION == 1
    if (tagOpt != NULL)
    {
        src->isEnc = true;
        memcpy(src->tag, tagOpt, SSF_FS_TAG_SIZE);
        SSFAESSIVCTRBegin(&src->ctr, vol->sivKey, SSF_FS_SIV_KEY_SIZE, tagOpt);
    }
#else
    SSF_REQUIRE(tagOpt == NULL);
#endif
}

/* --------------------------------------------------------------------------------------------- */
/* Writes the next n stored bytes to dataOut.                                                    */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSSrcRead(SSFFSSrc_t *src, uint8_t *dataOut, uint32_t n)
{
#if SSF_FS_ENABLE_ENCRYPTION == 1
    uint32_t k;
#endif

    SSF_REQUIRE((src != NULL) && (dataOut != NULL));

#if SSF_FS_ENABLE_ENCRYPTION == 1
    if (src->isEnc)
    {
        if (src->pos < SSF_FS_TAG_SIZE)
        {
            k = SSF_MIN(n, SSF_FS_TAG_SIZE - src->pos);
            memcpy(dataOut, &src->tag[src->pos], k);
            src->pos += k;
            dataOut += k;
            n -= k;
        }
        if (n > 0)
        {
            SSFAESSIVCTRCrypt(&src->ctr, &src->data[src->pos - SSF_FS_TAG_SIZE], dataOut, n);
            src->pos += n;
        }
        return;
    }
#endif
    memcpy(dataOut, &src->data[src->pos], n);
    src->pos += n;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns the next stored bytes in place when they are the caller's data unchanged (not        */
/* encrypted), else NULL: such bytes can be programmed directly (D110).                          */
/* --------------------------------------------------------------------------------------------- */
static const uint8_t *_SSFFSSrcPlain(const SSFFSSrc_t *src)
{
    SSF_REQUIRE(src != NULL);

#if SSF_FS_ENABLE_ENCRYPTION == 1
    if (src->isEnc) return NULL;
#endif
    return &src->data[src->pos];
}

/* --------------------------------------------------------------------------------------------- */
/* Ends src, wiping its keystream state.                                                         */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSSrcEnd(SSFFSSrc_t *src)
{
    SSF_REQUIRE(src != NULL);

#if SSF_FS_ENABLE_ENCRYPTION == 1
    if (src->isEnc) SSFAESSIVCTRDeInit(&src->ctr);
    SSFCryptSecureZero(src, sizeof(SSFFSSrc_t));
#else
    memset(src, 0, sizeof(SSFFSSrc_t));
#endif
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if slot k of sector i (body and status unit) reads as fully erased.              */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFFSIsSlotErased(const SSFFSVol_t *vol, uint16_t i, uint16_t k)
{
    uint8_t buf[SSF_FS_SLOT_PROG_SIZE];
    uint32_t pos;

    SSF_REQUIRE(vol != NULL);

    pos = SSF_FS_SECTOR_OFFSET(i) + SSF_FS_HEADER_REGION + ((uint32_t)k * SSF_FS_SLOT_REGION);
    if ((SSF_FS_PORT_READ(vol->ctx, pos, buf, sizeof(buf)) == false) ||
        (_SSFFSIsErased(buf, sizeof(buf)) == false)) return false;
    if ((SSF_FS_PORT_READ(vol->ctx, pos + SSF_FS_SLOT_PROG_SIZE, buf, SSF_FS_PROGRAM_UNIT) ==
         false) || (_SSFFSIsErased(buf, SSF_FS_PROGRAM_UNIT) == false)) return false;
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if the SSF_FS_SLOT_SIZE bytes of slot k of sector i read back equal to encoded:  */
/* the slot is on flash as Mount reads it, whatever its padding holds (audit 3 S11).             */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFFSIsSlotAsEncoded(const SSFFSVol_t *vol, uint16_t i, uint16_t k,
                                  const uint8_t *encoded)
{
    uint8_t buf[SSF_FS_SLOT_SIZE];

    SSF_REQUIRE((vol != NULL) && (encoded != NULL));

    if (SSF_FS_PORT_READ(vol->ctx, SSF_FS_SLOT_OFFSET(i, k), buf, sizeof(buf)) == false)
    { return false; }
    return (memcmp(buf, encoded, sizeof(buf)) == 0);
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if slot (and its len data bytes, padded with 0x00 to the program unit) are on    */
/* flash as Mount accepts them, in the open sector i (_SSFFSOpenSector, called first so this     */
/* frame is not live under a header write, D108), slot first (D23); *locOut receives its         */
/* location. A program that fails its verify still counts if the record reads back as Mount     */
/* reads it (audit 3 S11, CD01 (b)): the slot's encoded bytes equal, and the data, programmed in */
/* full anyway, matching the extent CRC; so true means the next Mount sees the record and false */
/* that it does not. *isSlotOutOpt is set if the slot is on flash, even when its data is not    */
/* (Mount then sees an incomplete version). The space is consumed in RAM before programming, so */
/* a failure never reuses it (D86), except a slot that still reads fully erased: Mount would end */
/* the slot area there, so it is given back with its (unwritten) data space. Bytes come from    */
/* srcOpt, or verbatim from flash at srcAddr; plain srcOpt bytes are programmed straight from   */
/* the caller's buffer up to the last whole unit, only the padded tail through work (D110).     */
/* False with nothing programmed if the record does not fit above the slot table (S04); false   */
/* if bytes copied from srcAddr do not match the slot's extent CRC (a bit read wrong, S05), so a */
/* bad copy never replaces its source.                                                           */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFFSWriteExtent(SSFFSVol_t *vol, uint16_t i, SSFFSSlot_t *slotInOut,
                              SSFFSSrc_t *srcOpt, uint32_t srcAddr, SSFFSLoc_t *locOut,
                              bool *isSlotOutOpt)
{
    uint8_t buf[SSF_FS_SLOT_PROG_SIZE];
    uint8_t work[SSF_FS_WORK_BUF_SIZE];
    const uint8_t *plain = NULL;
    SSFFSSector_t *sec;
    uint32_t padded;
    uint32_t done = 0;
    uint32_t chunk;
    uint32_t copy;
    uint32_t crc = SSF_CRC32_INITIAL;
    bool isVerified = true;

    SSF_REQUIRE(vol != NULL);
    SSF_REQUIRE((slotInOut != NULL) && (locOut != NULL));

    if (isSlotOutOpt != NULL) *isSlotOutOpt = false;
    sec = &vol->sector[i];
    SSF_REQUIRE(sec->state == SSF_FS_SECTOR_DATA);
    padded = SSF_FS_ROUND_UP_PU((uint32_t)slotInOut->length);

    /* Room check: planning makes room, but a relocation sized from an understated liveBytes */
    /* (an unreadable slot at Mount) may not fit; refuse it before anything is programmed (S04) */
    if (_SSFFSRoom(sec) < (int32_t)(SSF_FS_SLOT_REGION + padded)) return false;
    if ((slotInOut->flags & SSF_FS_SLOT_FLAG_TOMBSTONE) == 0)
    {
        sec->dataBottom -= padded;
        slotInOut->offset = sec->dataBottom;
    }
    locOut->sector = i;
    locOut->slot = sec->slotCount;
    sec->slotCount++;

    _SSFFSSlotEncode(slotInOut, buf, sizeof(buf));
    if ((_SSFFSProgramVerify(vol->ctx, SSF_FS_SLOT_OFFSET(i, locOut->slot), buf,
                             sizeof(buf)) == false) &&
        (_SSFFSIsSlotAsEncoded(vol, i, locOut->slot, buf) == false))
    {
        if (_SSFFSIsSlotErased(vol, i, locOut->slot))
        {
            sec->slotCount--;
            sec->dataBottom += padded;
        }
        return false;
    }
    if (isSlotOutOpt != NULL) *isSlotOutOpt = true;

    /* Data: a failed verify does not stop the rest, which may complete the extent anyway */
    if (srcOpt != NULL) plain = _SSFFSSrcPlain(srcOpt);
    if (plain != NULL)
    {
        done = (uint32_t)slotInOut->length - ((uint32_t)slotInOut->length % SSF_FS_PROGRAM_UNIT);
        if ((done > 0) &&
            (_SSFFSProgramVerify(vol->ctx, SSF_FS_SECTOR_OFFSET(i) + slotInOut->offset, plain,
                                 done) == false)) isVerified = false;
        srcOpt->pos += done;
    }
    for (; done < padded; done += chunk)
    {
        chunk = SSF_MIN(padded - done, (uint32_t)sizeof(work));
        copy = (done < slotInOut->length) ? SSF_MIN(chunk, (uint32_t)slotInOut->length - done) : 0;
        memset(work, 0, sizeof(work));
        if ((copy > 0) && (srcOpt != NULL)) _SSFFSSrcRead(srcOpt, work, copy);
        else if (copy > 0)
        {
            if (SSF_FS_PORT_READ(vol->ctx, srcAddr + done, work, copy) == false) return false;
            crc = SSFCRC32(work, copy, crc);
        }
        if (_SSFFSProgramVerify(vol->ctx, SSF_FS_SECTOR_OFFSET(i) + slotInOut->offset + done, work,
                                chunk) == false) isVerified = false;
    }
    if ((slotInOut->flags & SSF_FS_SLOT_FLAG_TOMBSTONE) != 0) return true;

    /* Not verified: the extent counts if its data reads back matching its CRC, as at Mount */
    if (isVerified == false)
    {
        crc = SSF_CRC32_INITIAL;
        return _SSFFSCRCData(vol, i, slotInOut->offset, slotInOut->length, &crc) &&
               (crc == slotInOut->extCRC);
    }

    /* A verbatim copy is checked as copied: program verify only compares with what was read */
    return (srcOpt != NULL) || (crc == slotInOut->extCRC);
}

/* --------------------------------------------------------------------------------------------- */
/* Zeroes a buffer that may have held key stream or plaintext.                                   */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSWipe(void *bufOut, size_t n)
{
#if SSF_FS_ENABLE_ENCRYPTION == 1
    SSFCryptSecureZero(bufOut, n);
#else
    memset(bufOut, 0, n);
#endif
}

#if SSF_FS_ENABLE_ENCRYPTION == 1
/* --------------------------------------------------------------------------------------------- */
/* Computes the SIV tag of data with the name as the only associated data (D92).                 */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSTagOf(const SSFFSVol_t *vol, const char *nameStr, const uint8_t *data,
                        size_t dataLen, uint8_t *tagOut)
{
    SSFAESSIVAD_t ad;

    SSF_REQUIRE((vol != NULL) && (nameStr != NULL) && (tagOut != NULL));

    ad.data = (const uint8_t *)nameStr;
    ad.dataLen = strlen(nameStr);
    SSFAESSIVTag(vol->sivKey, SSF_FS_SIV_KEY_SIZE, &ad, 1, data, dataLen, tagOut);
}
#endif /* SSF_FS_ENABLE_ENCRYPTION */

/* --------------------------------------------------------------------------------------------- */
/* Returns true if stored bytes [off, off + n) of ver were read into dataOut.                    */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFFSReadStored(const SSFFSVol_t *vol, const SSFFSVersion_t *ver, uint32_t off,
                             uint8_t *dataOut, uint32_t n)
{
    SSFFSSlot_t slot;
    uint32_t at = 0;
    uint32_t from;
    uint32_t k;
    uint8_t x;

    SSF_REQUIRE((vol != NULL) && (ver != NULL) && (dataOut != NULL));

    for (x = 0; (x < SSF_FS_VER_EXT_COUNT(ver)) && (n > 0); x++)
    {
        if (_SSFFSReadSlot(vol, ver->ext[x].sector, ver->ext[x].slot, &slot) == false)
        { return false; }
        if ((off < (at + slot.length)) && (off >= at))
        {
            from = off - at;
            k = SSF_MIN(n, (uint32_t)slot.length - from);
            if (SSF_FS_PORT_READ(vol->ctx, SSF_FS_SECTOR_OFFSET(ver->ext[x].sector) +
                                 slot.offset + from, dataOut, k) == false) return false;
            dataOut += k;
            off += k;
            n -= k;
        }
        at += slot.length;
    }
    return (n == 0);
}

/* --------------------------------------------------------------------------------------------- */
/* Reads ver's plaintext into bufOut (at least its plaintext length): every extent CRC and the   */
/* whole-file CRC over the stored bytes (D85), then on encrypted volumes the SIV tag with the    */
/* name (D20, D92), decrypting in place. Each slot must belong to ver (name, sequence, extent;  */
/* audit I05), so an index error reads CORRUPT, never another record's data. Returns OK,        */
/* CORRUPT (CRC, read or slot mismatch) or AUTH_FAIL; buf is zeroed on failure.                  */
/* --------------------------------------------------------------------------------------------- */
static SSFFSOutcome_t _SSFFSReadVersion(const SSFFSVol_t *vol, const char *nameStr,
                                        const SSFFSVersion_t *ver, uint8_t *bufOut)
{
    uint8_t tag[SSF_FS_TAG_SIZE];
    SSFFSSlot_t slot;
    uint32_t skip = 0;
    uint32_t fileCRC = SSF_CRC32_INITIAL;
    uint32_t extCRC;
    uint32_t expect = 0;
    uint32_t at = 0;
    uint32_t k;
    uint32_t addr;
    uint8_t x;
    bool isOK = true;
#if SSF_FS_ENABLE_ENCRYPTION == 1
    SSFAESSIVAD_t ad;
#endif

    SSF_REQUIRE(vol != NULL);
    SSF_REQUIRE((nameStr != NULL) && (ver != NULL) && (bufOut != NULL));

    if (vol->encrypted) skip = SSF_FS_TAG_SIZE;
    SSF_REQUIRE(SSF_FS_VER_LENGTH(ver) >= skip);
    for (x = 0; (x < SSF_FS_VER_EXT_COUNT(ver)) && isOK; x++)
    {
        if ((_SSFFSReadSlot(vol, ver->ext[x].sector, ver->ext[x].slot, &slot) == false) ||
            (slot.flags & SSF_FS_SLOT_FLAG_TOMBSTONE) || (strcmp(slot.name, nameStr) != 0) ||
            (slot.sequence != ver->sequence) || (slot.extIndex != x) ||
            (slot.extCount != SSF_FS_VER_EXT_COUNT(ver)) ||
            ((at + slot.length) > SSF_FS_VER_LENGTH(ver)))
        {
            isOK = false;
            break;
        }
        addr = SSF_FS_SECTOR_OFFSET(ver->ext[x].sector) + slot.offset;
        extCRC = SSF_CRC32_INITIAL;

        /* Tag bytes to a local, ciphertext or data to the caller's buffer */
        k = (at < skip) ? SSF_MIN((uint32_t)slot.length, skip - at) : 0;
        if (k > 0)
        {
            if (SSF_FS_PORT_READ(vol->ctx, addr, &tag[at], k) == false) { isOK = false; break; }
            extCRC = SSFCRC32(&tag[at], k, extCRC);
            fileCRC = SSFCRC32(&tag[at], k, fileCRC);
        }
        if (slot.length > k)
        {
            if (SSF_FS_PORT_READ(vol->ctx, addr + k, &bufOut[at + k - skip], slot.length - k) ==
                false) { isOK = false; break; }
            extCRC = SSFCRC32(&bufOut[at + k - skip], slot.length - k, extCRC);
            fileCRC = SSFCRC32(&bufOut[at + k - skip], slot.length - k, fileCRC);
        }
        if (extCRC != slot.extCRC) isOK = false;
        expect = slot.fileCRC;
        at += slot.length;
    }
    if ((isOK == false) || (at != SSF_FS_VER_LENGTH(ver)) || (fileCRC != expect))
    {
        _SSFFSWipe(bufOut, SSF_FS_VER_LENGTH(ver) - skip);
        return SSF_FS_OUTCOME_CORRUPT;
    }

#if SSF_FS_ENABLE_ENCRYPTION == 1
    if (vol->encrypted)
    {
        ad.data = (const uint8_t *)nameStr;
        ad.dataLen = strlen(nameStr);
        if (SSFAESSIVDecrypt(vol->sivKey, SSF_FS_SIV_KEY_SIZE, &ad, 1, bufOut,
                             SSF_FS_VER_LENGTH(ver) - skip, tag, bufOut,
                             SSF_FS_VER_LENGTH(ver) - skip) == false)
        {
            _SSFFSWipe(bufOut, SSF_FS_VER_LENGTH(ver) - skip);
            return SSF_FS_OUTCOME_AUTH_FAIL;
        }
    }
#endif
    return SSF_FS_OUTCOME_OK;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if writing data would store exactly the bytes of ent's current version (R02).    */
/* A quick reject first (encrypted: the deterministic SIV tag, D16 D92; else the file CRC), then */
/* the stored bytes compared in full, so a damaged or forged version is always rewritten.        */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFFSIsSame(const SSFFSVol_t *vol, const SSFFSEntry_t *ent, const uint8_t *data,
                         size_t dataLen, const uint8_t *tagOpt)
{
    uint8_t work[SSF_FS_WORK_BUF_SIZE];
    uint8_t want[SSF_FS_WORK_BUF_SIZE];
    uint8_t storedTag[SSF_FS_TAG_SIZE];   /* Not work: it may be smaller than a tag (S09) */
    SSFFSSrc_t src;
    SSFFSSlot_t slot;
    uint32_t storedLen = (uint32_t)dataLen;
    uint32_t done;
    uint32_t chunk;
    uint8_t x;
    bool isSame = true;

    SSF_REQUIRE(vol != NULL);
    SSF_REQUIRE((ent != NULL) && (data != NULL));

    /* Never "unchanged" for a missing file or one in fallback (4.7, D47) */
    if ((ent->flags & SSF_FS_ENTRY_HAS_CURRENT) == 0) return false;
    if (ent->flags & SSF_FS_ENTRY_OLDER_VERSION) return false;
    if (tagOpt != NULL) storedLen += SSF_FS_TAG_SIZE;
    if (SSF_FS_VER_LENGTH(&ent->current) != storedLen) return false;
    if (tagOpt != NULL)
    {
        if (_SSFFSReadStored(vol, &ent->current, 0, storedTag, SSF_FS_TAG_SIZE) == false)
        { return false; }
        if (memcmp(storedTag, tagOpt, SSF_FS_TAG_SIZE) != 0) return false;
    }
    else
    {
        if (_SSFFSReadSlot(vol, ent->current.ext[0].sector, ent->current.ext[0].slot, &slot) ==
            false) return false;
        if (slot.fileCRC != SSFCRC32(data, (uint32_t)dataLen, SSF_CRC32_INITIAL)) return false;
    }

    _SSFFSSrcBegin(&src, vol, data, tagOpt);
    for (x = 0; (x < SSF_FS_VER_EXT_COUNT(&ent->current)) && isSame; x++)
    {
        if (_SSFFSReadSlot(vol, ent->current.ext[x].sector, ent->current.ext[x].slot, &slot) ==
            false) { isSame = false; break; }
        for (done = 0; done < slot.length; done += chunk)
        {
            chunk = SSF_MIN((uint32_t)slot.length - done, (uint32_t)sizeof(work));
            if (SSF_FS_PORT_READ(vol->ctx, SSF_FS_SECTOR_OFFSET(ent->current.ext[x].sector) +
                                 slot.offset + done, work, chunk) == false)
            { isSame = false; break; }
            _SSFFSSrcRead(&src, want, chunk);
            if (memcmp(work, want, chunk) != 0) { isSame = false; break; }
        }
    }
    _SSFFSSrcEnd(&src);
    _SSFFSWipe(want, sizeof(want));
    return isSame;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns the index of a free entry, or -1.                                                     */
/* --------------------------------------------------------------------------------------------- */
static int16_t _SSFFSFreeEntry(const SSFFSVol_t *vol)
{
    uint16_t e;

    SSF_REQUIRE(vol != NULL);

    for (e = 0; e < SSF_FS_MAX_FILES; e++)
    { if ((vol->entry[e].flags & SSF_FS_ENTRY_IN_USE) == 0) return (int16_t)e; }
    return -1;
}

/* --------------------------------------------------------------------------------------------- */
/* Moves bytes of live accounting from sector from to sector to.                                 */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSMoveLive(SSFFSVol_t *vol, uint16_t from, uint16_t to, uint32_t bytes)
{
    SSFFSSector_t *sec;
    SSF_REQUIRE(vol != NULL);

    sec = &vol->sector[from];
    sec->liveBytes = (sec->liveBytes > bytes) ? (sec->liveBytes - bytes) : 0;
    vol->sector[to].liveBytes += bytes;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if sector i may still hold records a later Mount reads: a data sector, or a      */
/* needs-erase, erasing or excluded one with slots that is not obsolete (a failed obsolete       */
/* program, a reclaim that could not read a source, or an erase not yet verified blank or that  */
/* failed its blank check; audit 2 S08, I07, audit 3 S12).                                       */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFFSMayHoldRecords(const SSFFSVol_t *vol, uint16_t i)
{
    const SSFFSSector_t *sec;

    SSF_REQUIRE(vol != NULL);

    sec = &vol->sector[i];
    if (sec->slotCount == 0) return false;
    if (sec->state == SSF_FS_SECTOR_DATA) return true;
    if ((sec->state != SSF_FS_SECTOR_NEEDS_ERASE) && (sec->state != SSF_FS_SECTOR_ERASING) &&
        (sec->state != SSF_FS_SECTOR_EXCLUDED)) return false;
    return (_SSFFSIsObsolete(vol->ctx, i) == false);
}

/* --------------------------------------------------------------------------------------------- */
/* After an erase: frees tombstones whose older records are all gone (D25, D79), counting those  */
/* in any sector a later Mount reads, not only data sectors (audit 2 S08). Reads only.          */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSReleaseTombs(SSFFSVol_t *vol)
{
    bool needed[SSF_FS_MAX_FILES];
    SSFFSSlot_t slot;
    SSFFSEntry_t *ent;
    uint16_t i;
    uint16_t k;
    uint16_t e;
    int16_t f;
    bool isAny = false;

    SSF_REQUIRE(vol != NULL);

    for (e = 0; e < SSF_FS_MAX_FILES; e++)
    { if (vol->entry[e].flags & SSF_FS_ENTRY_TOMB_NEEDED) isAny = true; }
    if (isAny == false) return;

    memset(needed, 0, sizeof(needed));
    for (i = 0; i < vol->sectorCount; i++)
    {
        if (_SSFFSMayHoldRecords(vol, i) == false) continue;
        for (k = 0; k < vol->sector[i].slotCount; k++)
        {
            if ((_SSFFSReadSlot(vol, i, k, &slot) == false) ||
                (slot.flags & SSF_FS_SLOT_FLAG_TOMBSTONE)) continue;
            f = _SSFFSFind(vol, slot.name);
            if ((f >= 0) && (vol->entry[f].flags & SSF_FS_ENTRY_TOMB_NEEDED) &&
                (slot.sequence < vol->entry[f].tombSequence)) needed[f] = true;
        }
    }
    for (e = 0; e < SSF_FS_MAX_FILES; e++)
    {
        ent = &vol->entry[e];
        if (((ent->flags & SSF_FS_ENTRY_TOMB_NEEDED) == 0) || needed[e]) continue;
        _SSFFSSubLive(&vol->sector[ent->tomb.sector], SSF_FS_TOMB_REGION);
        ent->flags &= (uint8_t)~SSF_FS_ENTRY_TOMB_NEEDED;
        if ((ent->flags & SSF_FS_ENTRY_HAS_CURRENT) == 0) memset(ent, 0, sizeof(SSFFSEntry_t));
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if any sector of vol has an erase started and not finished (FS-M13).             */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFFSIsAnyErasing(const SSFFSVol_t *vol)
{
    uint16_t i;

    SSF_REQUIRE(vol != NULL);

    for (i = 0; i < vol->sectorCount; i++)
    { if (vol->sector[i].state == SSF_FS_SECTOR_ERASING) return true; }
    return false;
}

/* --------------------------------------------------------------------------------------------- */
/* Finishes every started erase if the device is idle (D117, D125): OK, or DEVICE on a failure.  */
/* --------------------------------------------------------------------------------------------- */
static SSFFSOutcome_t _SSFFSFinishIdle(SSFFSVol_t *vol)
{
    SSFFSOutcome_t result = SSF_FS_OUTCOME_OK;
    uint16_t i;

    SSF_REQUIRE(vol != NULL);

    if ((_SSFFSIsAnyErasing(vol) == false) || SSF_FS_PORT_IS_BUSY(vol->ctx))
    { return SSF_FS_OUTCOME_OK; }
    for (i = 0; i < vol->sectorCount; i++)
    {
        if (vol->sector[i].state != SSF_FS_SECTOR_ERASING) continue;
        if (_SSFFSFinishErase(vol, i) == false) result = SSF_FS_OUTCOME_DEVICE;
    }
    _SSFFSReleaseTombs(vol);
    return result;
}

/* --------------------------------------------------------------------------------------------- */
/* Starts the erase of needs-erase sector v, finished at once if idle: OK or DEVICE.             */
/* --------------------------------------------------------------------------------------------- */
static SSFFSOutcome_t _SSFFSEraseStart(SSFFSVol_t *vol, uint16_t v)
{
    SSFFSSector_t *sec;

    SSF_REQUIRE(vol != NULL);

    sec = &vol->sector[v];
    SSF_REQUIRE(sec->state == SSF_FS_SECTOR_NEEDS_ERASE);
    if (SSF_FS_PORT_ERASE_START(vol->ctx, SSF_FS_SECTOR_OFFSET(v)) == false)
    {
        sec->state = SSF_FS_SECTOR_EXCLUDED;
        return SSF_FS_OUTCOME_DEVICE;
    }
    /* slotCount stays until the blank check passes: until then the sector may still hold its */
    /* records, which keep tombstones needed (audit 3 S12)                                    */
    sec->state = SSF_FS_SECTOR_ERASING;
    sec->dataBottom = SSF_FS_SECTOR_SIZE;
    sec->liveBytes = 0;

    /* Idle (always with a blocking-erase port): finish now, as before FS-M13 */
    if (SSF_FS_PORT_IS_BUSY(vol->ctx)) return SSF_FS_OUTCOME_OK;
    if (_SSFFSFinishErase(vol, v) == false) return SSF_FS_OUTCOME_DEVICE;
    _SSFFSReleaseTombs(vol);
    return SSF_FS_OUTCOME_OK;
}

/* --------------------------------------------------------------------------------------------- */
/* Copies live record (slot k of victim v) verbatim to dest (D27, D89); *locOut gets the copy,   */
/* and is left unchanged on failure, so an index entry passed in keeps the intact source (S01). */
/* Returns OK, DEVICE (program failure), or CORRUPT if the source cannot be read.               */
/* --------------------------------------------------------------------------------------------- */
static SSFFSOutcome_t _SSFFSCopyRecord(SSFFSVol_t *vol, uint16_t v, uint16_t k, uint16_t dest,
                                       SSFFSLoc_t *locOut)
{
    SSFFSSlot_t slot;
    SSFFSLoc_t copyLoc;
    uint32_t crc = SSF_CRC32_INITIAL;

    SSF_REQUIRE((vol != NULL) && (locOut != NULL));

    /* Readable source first, so nothing is written for an unreadable one (D89) */
    if (_SSFFSReadSlot(vol, v, k, &slot) == false) return SSF_FS_OUTCOME_CORRUPT;
    if (((slot.flags & SSF_FS_SLOT_FLAG_TOMBSTONE) == 0) &&
        (_SSFFSCRCData(vol, v, slot.offset, slot.length, &crc) == false))
    { return SSF_FS_OUTCOME_CORRUPT; }
    /* The copy is one generation newer, so Mount keeps the source until v is obsolete (D105) */
    slot.flags = (uint8_t)((slot.flags & (uint8_t)~SSF_FS_SLOT_FLAG_GEN_MASK) |
                           ((slot.flags + SSF_FS_SLOT_FLAG_GEN_ONE) & SSF_FS_SLOT_FLAG_GEN_MASK));
    if ((_SSFFSOpenSector(vol, dest) == false) ||
        (_SSFFSWriteExtent(vol, dest, &slot, NULL, SSF_FS_SECTOR_OFFSET(v) + slot.offset,
                           &copyLoc, NULL) == false)) return SSF_FS_OUTCOME_DEVICE;
    *locOut = copyLoc;
    _SSFFSMoveLive(vol, v, dest, SSF_FS_SLOT_REGION +
                   (((slot.flags & SSF_FS_SLOT_FLAG_TOMBSTONE) == 0) ?
                    SSF_FS_ROUND_UP_PU((uint32_t)slot.length) : 0u));
    return SSF_FS_OUTCOME_OK;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if ent's indexed tombstone has a readable copy beside it (the slot after or     */
/* before, D97): a tombstone of the same name and sequence, slot in *kOut.                      */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFFSTombCopySlot(SSFFSVol_t *vol, const SSFFSEntry_t *ent, uint16_t *kOut)
{
    SSFFSSlot_t slot;
    uint16_t i = ent->tomb.sector;
    uint16_t k;
    uint8_t c;

    SSF_REQUIRE((vol != NULL) && (ent != NULL) && (kOut != NULL));

    for (c = 0; c < 2u; c++)
    {
        if (c == 0u) k = (uint16_t)(ent->tomb.slot + 1u);
        else if (ent->tomb.slot == 0u) break;
        else k = (uint16_t)(ent->tomb.slot - 1u);
        if (k >= vol->sector[i].slotCount) continue;
        if (_SSFFSReadSlot(vol, i, k, &slot) == false) continue;
        if (((slot.flags & SSF_FS_SLOT_FLAG_TOMBSTONE) == 0) ||
            (slot.sequence != ent->tombSequence) || (strcmp(slot.name, ent->name) != 0)) continue;
        *kOut = k;
        return true;
    }
    return false;
}

/* --------------------------------------------------------------------------------------------- */
/* Reclaims sector v (D27, D87..D89): relocate live records, drop previous versions held there,  */
/* obsolete unit, erase, verify, header with count + 1, release tombstones. Returns OK, FULL    */
/* (no destination), or DEVICE (v excluded if its erase or a source read failed).               */
/* --------------------------------------------------------------------------------------------- */
static SSFFSOutcome_t _SSFFSReclaimSector(SSFFSVol_t *vol, uint16_t v)
{
    uint8_t unit[SSF_FS_PROGRAM_UNIT];
    SSFFSStep_t step;
    SSFFSEntry_t *ent;
    SSFFSSector_t *sec;
    SSFFSOutcome_t result;
    SSFFSLoc_t tombLoc;
    SSFFSLoc_t copyLoc;
    uint64_t after;
    uint16_t e;
    uint16_t k;
    uint8_t x;
    uint8_t c;

    SSF_REQUIRE(vol != NULL);
    SSF_REQUIRE(v < vol->sectorCount);

    sec = &vol->sector[v];
    if (sec->state == SSF_FS_SECTOR_DATA)
    {
        if (_SSFFSStepPlan(vol->sector, vol->sectorCount, vol->activeSector, v, &step, &after) ==
            false) return SSF_FS_OUTCOME_FULL;

        for (e = 0; e < SSF_FS_MAX_FILES; e++)
        {
            ent = &vol->entry[e];
            if (ent->flags & SSF_FS_ENTRY_HAS_CURRENT)
            {
                for (x = 0; x < SSF_FS_VER_EXT_COUNT(&ent->current); x++)
                {
                    if (ent->current.ext[x].sector != v) continue;
                    result = _SSFFSCopyRecord(vol, v, ent->current.ext[x].slot, step.dest,
                                              &ent->current.ext[x]);
                    if (result == SSF_FS_OUTCOME_CORRUPT) sec->state = SSF_FS_SECTOR_EXCLUDED;
                    if (result != SSF_FS_OUTCOME_OK) return SSF_FS_OUTCOME_DEVICE;
                }
            }
            if ((ent->flags & SSF_FS_ENTRY_TOMB_NEEDED) && (ent->tomb.sector == v))
            {
                /* A tombstone moves as a pair (D97), restoring a decayed copy; an unreadable */
                /* indexed copy falls back to the redundant one beside it (audit 3 I09)       */
                result = _SSFFSCopyRecord(vol, v, ent->tomb.slot, step.dest, &tombLoc);
                if ((result == SSF_FS_OUTCOME_CORRUPT) && _SSFFSTombCopySlot(vol, ent, &k))
                {
                    ent->tomb.slot = k;
                    result = _SSFFSCopyRecord(vol, v, k, step.dest, &tombLoc);
                }
                if (result == SSF_FS_OUTCOME_OK)
                {
                    /* The first copy is a whole tombstone: it takes the pair's accounting even */
                    /* if its redundant copy fails, as in Remove (D97, audit S01)               */
                    copyLoc = ent->tomb;
                    ent->tomb = tombLoc;
                    result = _SSFFSCopyRecord(vol, v, copyLoc.slot, step.dest, &copyLoc);
                    if (result != SSF_FS_OUTCOME_OK)
                    { _SSFFSMoveLive(vol, v, step.dest, SSF_FS_SLOT_REGION); }
                }
                if (result == SSF_FS_OUTCOME_CORRUPT) sec->state = SSF_FS_SECTOR_EXCLUDED;
                if (result != SSF_FS_OUTCOME_OK) return SSF_FS_OUTCOME_DEVICE;
            }

            /* A previous version held here is dropped (D87) */
            if (ent->flags & SSF_FS_ENTRY_HAS_PREVIOUS)
            {
                for (x = 0; x < SSF_FS_VER_EXT_COUNT(&ent->previous); x++)
                {
                    if (ent->previous.ext[x].sector != v) continue;
                    ent->flags &= (uint8_t)~SSF_FS_ENTRY_HAS_PREVIOUS;
                    memset(&ent->previous, 0, sizeof(SSFFSVersion_t));
                    break;
                }
            }
        }
        SSF_ASSERT(sec->liveBytes == 0);
        vol->activeSector = step.active;

        /* Both obsolete units, each unless already programmed (an earlier, interrupted        */
        /* reclaim): a torn erase cannot bring this sector back (D27, D80, D96)                */
        sec->state = SSF_FS_SECTOR_NEEDS_ERASE;
        for (c = 0; c < 2u; c++)
        {
            if (SSF_FS_PORT_READ(vol->ctx, SSF_FS_SECTOR_OFFSET(v) + SSF_FS_OBSOLETE_OFFSET(c),
                                 unit, sizeof(unit)) == false) continue;
            if (_SSFFSIsErased(unit, sizeof(unit)) == false) continue;
            memset(unit, 0, sizeof(unit));
            if (_SSFFSProgramVerify(vol->ctx, SSF_FS_SECTOR_OFFSET(v) + SSF_FS_OBSOLETE_OFFSET(c),
                                    unit, sizeof(unit)) == false) return SSF_FS_OUTCOME_DEVICE;
        }
    }
    SSF_REQUIRE(sec->state == SSF_FS_SECTOR_NEEDS_ERASE);
    return _SSFFSEraseStart(vol, v);
}

/* --------------------------------------------------------------------------------------------- */
/* Reclaims victim v (_SSFFSReclaimSector): OK, UNCHANGED if no destination fits, or DEVICE.    */
/* --------------------------------------------------------------------------------------------- */
static SSFFSOutcome_t _SSFFSReclaimVictim(SSFFSVol_t *vol, uint16_t v)
{
    SSFFSOutcome_t result;

    result = _SSFFSReclaimSector(vol, v);
    return (result == SSF_FS_OUTCOME_FULL) ? SSF_FS_OUTCOME_UNCHANGED : result;
}

/* --------------------------------------------------------------------------------------------- */
/* One space step (lazy reclaim, D29): OK if done, UNCHANGED if none is useful, else DEVICE.     */
/* --------------------------------------------------------------------------------------------- */
static SSFFSOutcome_t _SSFFSSpaceStep(SSFFSVol_t *vol, bool isDo)
{
    SSFFSStep_t step;

    SSF_REQUIRE(vol != NULL);

    if (_SSFFSChooseStep(vol->sector, vol->sectorCount, vol->activeSector, &step) == false)
    { return SSF_FS_OUTCOME_UNCHANGED; }
    if (isDo == false) return SSF_FS_OUTCOME_OK;
    return _SSFFSReclaimVictim(vol, step.victim);
}

/* --------------------------------------------------------------------------------------------- */
/* Returns the tombstone release victim (D90): the feasible sector with the fewest live bytes    */
/* that holds an older record of a needed tombstone's name, or SSF_FS_NO_SECTOR. Never inlined: */
/* its scan buffers must not be live while the caller reclaims the victim (D108).                */
/* --------------------------------------------------------------------------------------------- */
static SSF_NOINLINE uint16_t _SSFFSReleaseVictim(const SSFFSVol_t *vol)
{
    bool mark[SSF_FS_MAX_SECTORS];
    SSFFSSlot_t slot;
    SSFFSStep_t step;
    uint64_t after;
    uint16_t best = SSF_FS_NO_SECTOR;
    uint16_t i = 0;
    uint16_t k = 0;
    int16_t f;
    bool isFirst = true;

    SSF_REQUIRE(vol != NULL);

    memset(mark, 0, sizeof(mark));
    while (_SSFFSNextSlot(vol, &i, &k, &isFirst, &slot))
    {
        if (slot.flags & SSF_FS_SLOT_FLAG_TOMBSTONE) continue;
        f = _SSFFSFind(vol, slot.name);
        if ((f >= 0) && (vol->entry[f].flags & SSF_FS_ENTRY_TOMB_NEEDED) &&
            (slot.sequence < vol->entry[f].tombSequence)) mark[i] = true;
    }
    for (i = 0; i < vol->sectorCount; i++)
    {
        if (mark[i] == false) continue;
        if (_SSFFSStepPlan(vol->sector, vol->sectorCount, vol->activeSector, i, &step, &after) ==
            false) continue;
        if ((best == SSF_FS_NO_SECTOR) || (vol->sector[i].liveBytes < vol->sector[best].liveBytes))
        { best = i; }
    }
    return best;
}

/* --------------------------------------------------------------------------------------------- */
/* One tombstone release step (D90): OK, UNCHANGED or DEVICE; with isDo false only reports       */
/* whether there is one.                                                                         */
/* --------------------------------------------------------------------------------------------- */
static SSFFSOutcome_t _SSFFSReleaseStep(SSFFSVol_t *vol, bool isDo)
{
    uint16_t v;

    SSF_REQUIRE(vol != NULL);

    v = _SSFFSReleaseVictim(vol);
    if (v == SSF_FS_NO_SECTOR) return SSF_FS_OUTCOME_UNCHANGED;
    if (isDo == false) return SSF_FS_OUTCOME_OK;
    return _SSFFSReclaimVictim(vol, v);
}

/* --------------------------------------------------------------------------------------------- */
/* SSFFSReclaim's unit of work (D30), in priority order; with isDo false only reports whether    */
/* there is one. OK, UNCHANGED or DEVICE.                                                        */
/* --------------------------------------------------------------------------------------------- */
static SSFFSOutcome_t _SSFFSAppStep(SSFFSVol_t *vol, bool isDo)
{
    SSFFSOutcome_t result;
    uint16_t i;

    SSF_REQUIRE(vol != NULL);

    /* 1. A needs-erase sector */
    for (i = 0; i < vol->sectorCount; i++)
    {
        if (vol->sector[i].state == SSF_FS_SECTOR_NEEDS_ERASE)
        { return _SSFFSSpaceStep(vol, isDo); }
    }

    /* 2. Tombstone release, only while no index entry is free (D90) */
    if (_SSFFSFreeEntry(vol) < 0)
    {
        result = _SSFFSReleaseStep(vol, isDo);
        if (result != SSF_FS_OUTCOME_UNCHANGED) return result;
    }

    /* 3. A victim while erased sectors are fewer than reserve + 1 */
    if (_SSFFSEmptiesOf(vol->sector, vol->sectorCount) < 2u) return _SSFFSSpaceStep(vol, isDo);
    return SSF_FS_OUTCOME_UNCHANGED;
}

/* --------------------------------------------------------------------------------------------- */
/* Plans len stored bytes (_SSFFSPlan), running lazy reclaim steps until they fit (D29); a      */
/* tombstone no step can make room for uses the reserve (D106). Returns OK with *nOut pieces,    */
/* FULL, or DEVICE.                                                                              */
/* --------------------------------------------------------------------------------------------- */
static SSFFSOutcome_t _SSFFSMakeRoom(SSFFSVol_t *vol, uint32_t len, bool isTomb,
                                     SSFFSPiece_t *piecesOut, uint8_t *nOut)
{
    SSFFSOutcome_t result;
    uint32_t steps;

    SSF_REQUIRE((vol != NULL) && (piecesOut != NULL) && (nOut != NULL));

    /* No empty sector, as after an interrupted reclaim: restore the reserve (DR08) before a  */
    /* write or tombstone uses any space (D101, D107: else a tombstone can land in a zero-live */
    /* sector and keep it from being erased); if no step is possible (an excluded sector,      */
    /* D31) go on as before                                                                     */
    for (steps = 0; (_SSFFSEmptiesOf(vol->sector, vol->sectorCount) == 0) &&
                    (steps < SSF_FS_RECLAIM_MAX_STEPS(vol->sectorCount)); steps++)
    {
        result = _SSFFSSpaceStep(vol, true);
        if (result == SSF_FS_OUTCOME_UNCHANGED) break;
        if (result != SSF_FS_OUTCOME_OK) return result;
    }

    for (steps = 0; ; steps++)
    {
        *nOut = _SSFFSPlan(vol, len, isTomb, 1u, piecesOut);
        if (*nOut > 0) return SSF_FS_OUTCOME_OK;
        if (steps >= SSF_FS_RECLAIM_MAX_STEPS(vol->sectorCount)) break;
        result = _SSFFSSpaceStep(vol, true);
        if (result == SSF_FS_OUTCOME_UNCHANGED) break;
        if (result != SSF_FS_OUTCOME_OK) return result;
    }

    /* Remove never fails FULL: its tombstone may use the reserve, which reclaim restores once */
    /* the removed file's space is dead (D106)                                                  */
    if (isTomb)
    {
        *nOut = _SSFFSPlan(vol, len, true, 0u, piecesOut);
        if (*nOut > 0) return SSF_FS_OUTCOME_OK;
    }
    return SSF_FS_OUTCOME_FULL;
}

/* --------------------------------------------------------------------------------------------- */
/* Zeroes the volume struct, key material included, in a way the compiler keeps (D17).          */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSClearVol(SSFFSVol_t *vol)
{
    SSF_REQUIRE(vol != NULL);

#if SSF_FS_ENABLE_ENCRYPTION == 1
    SSFCryptSecureZero(vol->sivKey, sizeof(vol->sivKey));
#endif
    memset(vol, 0, sizeof(SSFFSVol_t));
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if the volume was mounted, else false with the reason in *outcomeOutOpt.         */
/* --------------------------------------------------------------------------------------------- */
bool SSFFSMount(SSFFSVol_t *vol, void *ctxOpt, uint16_t sectorCount, const uint8_t *keyOpt,
                size_t keyLen, SSFFSOutcome_t *outcomeOutOpt)
{
    SSFFSOutcome_t outcome;

    SSF_REQUIRE(vol != NULL);
    SSF_REQUIRE(vol->magic != SSF_FS_INIT_MAGIC);
    SSF_REQUIRE((sectorCount >= SSF_FS_MIN_SECTORS) && (sectorCount <= SSF_FS_MAX_SECTORS));
    SSF_REQUIRE(_SSFFSIsKeyValid(keyOpt, keyLen));
    _SSFFSRequirePortGeometry(ctxOpt, sectorCount);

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
        /* No key material is left behind (D17) */
        _SSFFSClearVol(vol);
        _SSFFSSetOutcome(outcomeOutOpt, outcome);
        return false;
    }
    _SSFFSMountLive(vol);
    SSF_FS_THREAD_SYNC_INIT(vol);
    vol->magic = SSF_FS_INIT_MAGIC;
    _SSFFSSetOutcome(outcomeOutOpt, SSF_FS_OUTCOME_OK);
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Unmounts the volume; it may then be mounted again.                                            */
/* --------------------------------------------------------------------------------------------- */
void SSFFSUnmount(SSFFSVol_t *vol)
{
    SSF_REQUIRE(vol != NULL);
    SSF_REQUIRE(vol->magic == SSF_FS_INIT_MAGIC);

    /* No other call may overlap Unmount (section 13): the lock is not held here */
    SSF_FS_THREAD_SYNC_DEINIT(vol);
    _SSFFSClearVol(vol);
}

/* --------------------------------------------------------------------------------------------- */
/* Fills statOut with the volume's space, file count and wear figures.                           */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSStatBody(SSFFSVol_t *vol, SSFFSStat_t *statOut)
{
    SSFFSSector_t model[SSF_FS_MAX_SECTORS];
    const SSFFSSector_t *sec;
    SSFFSStep_t step;
    uint32_t used;
    uint32_t room;
    uint32_t steps;
    uint16_t active;
    uint16_t i;
    uint16_t e;

    memset(statOut, 0, sizeof(SSFFSStat_t));
    statOut->minEraseCount = 0xfffffffful;
    for (i = 0; i < vol->sectorCount; i++)
    {
        sec = &vol->sector[i];
        if (sec->eraseCount < statOut->minEraseCount) statOut->minEraseCount = sec->eraseCount;
        if (sec->eraseCount > statOut->maxEraseCount) statOut->maxEraseCount = sec->eraseCount;
        if (sec->state == SSF_FS_SECTOR_NEEDS_ERASE)
        {
            statOut->needsEraseSectors++;
            statOut->reclaimableBytes += SSF_FS_SECTOR_CAP;
        }
        else if (sec->state == SSF_FS_SECTOR_EXCLUDED) statOut->excludedSectors++;
        else if ((sec->state == SSF_FS_SECTOR_DATA) && (sec->slotCount > 0))
        {
            /* A closed sector's gap is only recovered by reclaim (D88) */
            used = SSF_FS_SECTOR_CAP;
            if (i == vol->activeSector) used -= (uint32_t)_SSFFSRoom(sec);
            if (used > sec->liveBytes) statOut->reclaimableBytes += used - sec->liveBytes;
        }
        model[i] = *sec;
    }
    for (e = 0; e < SSF_FS_MAX_FILES; e++)
    { if (vol->entry[e].flags & SSF_FS_ENTRY_HAS_CURRENT) statOut->fileCount++; }
    statOut->maxFiles = SSF_FS_MAX_FILES;
    statOut->encrypted = vol->encrypted;
    statOut->totalBytes = (size_t)(vol->sectorCount - 1u) * SSF_FS_SECTOR_CAP;
    statOut->freeBytes = _SSFFSFreeBytes(vol);
    if (vol->encrypted)
    {
        statOut->freeBytes = (statOut->freeBytes > SSF_FS_TAG_SIZE) ?
                          (statOut->freeBytes - SSF_FS_TAG_SIZE) : 0;
    }

    /* Largest file after the lazy reclaim a write would run: same choices on a RAM model (D88) */
    active = vol->activeSector;
    for (steps = 0; (steps < SSF_FS_RECLAIM_MAX_STEPS(vol->sectorCount)) &&
                    _SSFFSChooseStep(model, vol->sectorCount, active, &step); steps++)
    { _SSFFSStepModel(model, &active, &step); }
    room = _SSFFSFreeOf(_SSFFSEmptiesOf(model, vol->sectorCount),
                        _SSFFSActiveRoom(model, active));
    if (vol->encrypted) room = (room > SSF_FS_TAG_SIZE) ? (room - SSF_FS_TAG_SIZE) : 0;
    statOut->maxWriteBytes = SSF_MIN(room, vol->maxFileSize);
}

/* --------------------------------------------------------------------------------------------- */
/* Locked entry point for SSFFSStat (D51, D52).                                                  */
/* --------------------------------------------------------------------------------------------- */
void SSFFSStat(SSFFSVol_t *vol, SSFFSStat_t *statOut)
{
    SSF_REQUIRE(vol != NULL);
    SSF_REQUIRE(vol->magic == SSF_FS_INIT_MAGIC);
    SSF_REQUIRE(statOut != NULL);

    SSF_FS_THREAD_SYNC_ACQUIRE(vol);
    _SSFFSStatBody(vol, statOut);
    SSF_FS_THREAD_SYNC_RELEASE(vol);
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if the whole file was copied to bufOut, else false with the reason in            */
/* *outcomeOutOpt.                                                                               */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFFSReadFileBody(SSFFSVol_t *vol, const char *nameStr, uint8_t *bufOut,
                               size_t bufSize, size_t *readLenOut, SSFFSOutcome_t *outcomeOutOpt)
{
    SSFFSEntry_t *ent;
    SSFFSOutcome_t result;
    size_t skip;
    int16_t f;
    uint8_t attempt;

    f = _SSFFSFind(vol, nameStr);
    if ((f < 0) || ((vol->entry[f].flags & SSF_FS_ENTRY_HAS_CURRENT) == 0))
    {
        _SSFFSSetOutcome(outcomeOutOpt, SSF_FS_OUTCOME_NOT_FOUND);
        return false;
    }
    ent = &vol->entry[f];
    skip = vol->encrypted ? SSF_FS_TAG_SIZE : 0u;
    for (attempt = 0; ; attempt++)
    {
        if ((SSF_FS_VER_LENGTH(&ent->current) - skip) > bufSize)
        {
            /* Nothing copied; the caller can size its buffer (D46) */
            *readLenOut = SSF_FS_VER_LENGTH(&ent->current) - skip;
            _SSFFSSetOutcome(outcomeOutOpt, SSF_FS_OUTCOME_BUF_TOO_SMALL);
            return false;
        }
        result = _SSFFSReadVersion(vol, ent->name, &ent->current, bufOut);
        if (result == SSF_FS_OUTCOME_OK)
        {
            *readLenOut = SSF_FS_VER_LENGTH(&ent->current) - skip;
            _SSFFSSetOutcome(outcomeOutOpt, (ent->flags & SSF_FS_ENTRY_OLDER_VERSION) ?
                             SSF_FS_OUTCOME_OLDER_VERSION : SSF_FS_OUTCOME_OK);
            return true;
        }

        /* A forged version never reveals an older one (D20) */
        if (result == SSF_FS_OUTCOME_AUTH_FAIL) break;

        /* Current version went bad after Mount: fall back and demote in RAM (Q02, D85) */
        if ((attempt > 0u) || ((ent->flags & SSF_FS_ENTRY_HAS_PREVIOUS) == 0)) break;
        _SSFFSAdjustLive(vol, &ent->current, false);
        ent->current = ent->previous;
        memset(&ent->previous, 0, sizeof(SSFFSVersion_t));
        ent->flags &= (uint8_t)~SSF_FS_ENTRY_HAS_PREVIOUS;
        ent->flags |= SSF_FS_ENTRY_OLDER_VERSION;
        _SSFFSAdjustLive(vol, &ent->current, true);
    }
    _SSFFSSetOutcome(outcomeOutOpt, result);
    return false;
}

/* --------------------------------------------------------------------------------------------- */
/* Locked entry point for SSFFSReadFile (D51, D52).                                              */
/* --------------------------------------------------------------------------------------------- */
bool SSFFSReadFile(SSFFSVol_t *vol, const char *nameStr, uint8_t *bufOut, size_t bufSize,
                   size_t *readLenOut, SSFFSOutcome_t *outcomeOutOpt)
{
    bool result;

    SSF_REQUIRE(vol != NULL);
    SSF_REQUIRE(vol->magic == SSF_FS_INIT_MAGIC);
    SSF_REQUIRE(_SSFFSIsNameValid(nameStr));
    SSF_REQUIRE(bufOut != NULL);
    SSF_REQUIRE(readLenOut != NULL);

    SSF_FS_THREAD_SYNC_ACQUIRE(vol);
    result = _SSFFSReadFileBody(vol, nameStr, bufOut, bufSize, readLenOut, outcomeOutOpt);
    SSF_FS_THREAD_SYNC_RELEASE(vol);
    return result;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if the file now holds data, else false with the reason in *outcomeOutOpt.        */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFFSWriteFileBody(SSFFSVol_t *vol, const char *nameStr, const uint8_t *data,
                                size_t dataLen, SSFFSOutcome_t *outcomeOutOpt)
{
    SSFFSPiece_t pieces[SSF_FS_MAX_EXTENTS];
    uint32_t extCRC[SSF_FS_MAX_EXTENTS];
    uint8_t work[SSF_FS_WORK_BUF_SIZE];
    uint8_t tag[SSF_FS_TAG_SIZE];
    const uint8_t *tagOpt = NULL;
    SSFFSSrc_t src;
    SSFFSVersion_t ver;
    SSFFSSlot_t slot;
    SSFFSEntry_t *ent;
    SSFFSOutcome_t result;
    uint32_t storedLen;
    uint32_t fileCRC = SSF_CRC32_INITIAL;
    uint32_t done;
    uint32_t chunk;
    uint32_t steps;
    int16_t f;
    uint8_t n;
    uint8_t x;
    bool isNew = false;
    bool isSlot;

    /* No larger than the volume was formatted for, so its formatting build reads it (S10) */
    if (dataLen > vol->maxFileSize)
    {
        _SSFFSSetOutcome(outcomeOutOpt, SSF_FS_OUTCOME_TOO_LARGE);
        return false;
    }

    /* Stored bytes: the data, or the SIV tag and the ciphertext (D16, D19, D92) */
    storedLen = (uint32_t)dataLen;
    memset(tag, 0, sizeof(tag));
#if SSF_FS_ENABLE_ENCRYPTION == 1
    if (vol->encrypted)
    {
        _SSFFSTagOf(vol, nameStr, data, dataLen, tag);
        tagOpt = tag;
        storedLen += SSF_FS_TAG_SIZE;
    }
#endif

    /* Identical data: no flash activity (R02), checked before space (4.7) */
    f = _SSFFSFind(vol, nameStr);
    if ((f >= 0) && _SSFFSIsSame(vol, &vol->entry[f], data, dataLen, tagOpt))
    {
        _SSFFSSetOutcome(outcomeOutOpt, SSF_FS_OUTCOME_UNCHANGED);
        return true;
    }

    /* Sequence space used up (S07): nothing is written; the app reads its files and formats */
    if (vol->nextSequence == SSF_FS_SEQ_CEILING)
    {
        _SSFFSSetOutcome(outcomeOutOpt, SSF_FS_OUTCOME_DEVICE);
        return false;
    }

    /* Erases the device finished since they were started: header, count, tombstones (D125); a */
    /* failure there excludes that sector and is not this write's outcome                      */
    (void)_SSFFSFinishIdle(vol);

    /* A new name needs an entry; a tombstone-only entry of the same name is reused (D79) */
    if (f < 0)
    {
        /* Free an entry held by a tombstone if needed (D90) */
        for (steps = 0; ((f = _SSFFSFreeEntry(vol)) < 0) &&
                        (steps < SSF_FS_RECLAIM_MAX_STEPS(vol->sectorCount)); steps++)
        {
            result = _SSFFSReleaseStep(vol, true);
            if (result == SSF_FS_OUTCOME_UNCHANGED) break;
            if (result != SSF_FS_OUTCOME_OK)
            {
                _SSFFSSetOutcome(outcomeOutOpt, result);
                return false;
            }
        }
        if (f < 0)
        {
            _SSFFSSetOutcome(outcomeOutOpt, SSF_FS_OUTCOME_TOO_MANY_FILES);
            return false;
        }
        isNew = true;
    }
    ent = &vol->entry[f];

    /* Lazy reclaim until it fits (D29) */
    result = _SSFFSMakeRoom(vol, storedLen, false, pieces, &n);
    if (result != SSF_FS_OUTCOME_OK)
    {
        _SSFFSSetOutcome(outcomeOutOpt, result);
        return false;
    }

    /* CRCs over the stored bytes first: each slot precedes its data (D19, D23) */
    _SSFFSSrcBegin(&src, vol, data, tagOpt);
    for (x = 0; x < n; x++)
    {
        extCRC[x] = SSF_CRC32_INITIAL;
        for (done = 0; done < pieces[x].length; done += chunk)
        {
            chunk = SSF_MIN((uint32_t)pieces[x].length - done, (uint32_t)sizeof(work));
            _SSFFSSrcRead(&src, work, chunk);
            extCRC[x] = SSFCRC32(work, chunk, extCRC[x]);
            fileCRC = SSFCRC32(work, chunk, fileCRC);
        }
    }
    _SSFFSSrcEnd(&src);
    _SSFFSWipe(work, sizeof(work));

    /* Slot first, then data, for each extent (D23) */
    memset(&ver, 0, sizeof(ver));
    memset(&slot, 0, sizeof(slot));
    memcpy(slot.name, nameStr, strlen(nameStr));
    slot.sequence = vol->nextSequence;
    vol->nextSequence++;
    slot.extCount = n;
    slot.fileCRC = fileCRC;
    ver.sequence = slot.sequence;
    _SSFFSVerSetLength(&ver, storedLen);
    _SSFFSVerSetExtCount(&ver, n);
    _SSFFSSrcBegin(&src, vol, data, tagOpt);
    for (x = 0; x < n; x++)
    {
        slot.extIndex = x;
        slot.length = pieces[x].length;
        slot.extCRC = extCRC[x];
        vol->activeSector = pieces[x].sector;
        isSlot = false;
        if ((_SSFFSOpenSector(vol, pieces[x].sector) == false) ||
            (_SSFFSWriteExtent(vol, pieces[x].sector, &slot, &src, 0, &ver.ext[x], &isSlot) ==
             false))
        {
            /* A slot of this version on flash makes it Mount's newest, incomplete candidate:  */
            /* the file reads OLDER_VERSION, as after a remount, and is never UNCHANGED (S11)   */
            if (((x > 0u) || isSlot) && (ent->flags & SSF_FS_ENTRY_HAS_CURRENT))
            { ent->flags |= SSF_FS_ENTRY_OLDER_VERSION; }
            _SSFFSSrcEnd(&src);
            _SSFFSSetOutcome(outcomeOutOpt, SSF_FS_OUTCOME_DEVICE);
            return false;
        }
    }
    _SSFFSSrcEnd(&src);

    /* Commit in RAM: the old current becomes the fallback (Q02). A tombstone-only entry may */
    /* have been released by reclaim during this write (D79): set it up again */
    if (isNew || ((ent->flags & SSF_FS_ENTRY_IN_USE) == 0))
    {
        memset(ent, 0, sizeof(SSFFSEntry_t));
        memcpy(ent->name, nameStr, strlen(nameStr));
        ent->flags = SSF_FS_ENTRY_IN_USE;
    }
    ent->flags &= (uint8_t)~(SSF_FS_ENTRY_HAS_PREVIOUS | SSF_FS_ENTRY_OLDER_VERSION);
    memset(&ent->previous, 0, sizeof(SSFFSVersion_t));
    if (ent->flags & SSF_FS_ENTRY_HAS_CURRENT)
    {
        _SSFFSAdjustLive(vol, &ent->current, false);
        ent->previous = ent->current;
        ent->flags |= SSF_FS_ENTRY_HAS_PREVIOUS;
    }
    ent->current = ver;
    ent->flags |= SSF_FS_ENTRY_HAS_CURRENT;
    _SSFFSAdjustLive(vol, &ent->current, true);
    _SSFFSSetOutcome(outcomeOutOpt, SSF_FS_OUTCOME_OK);
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Locked entry point for SSFFSWriteFile (D51, D52).                                             */
/* --------------------------------------------------------------------------------------------- */
bool SSFFSWriteFile(SSFFSVol_t *vol, const char *nameStr, const uint8_t *data, size_t dataLen,
                    SSFFSOutcome_t *outcomeOutOpt)
{
    bool result;

    SSF_REQUIRE(vol != NULL);
    SSF_REQUIRE(vol->magic == SSF_FS_INIT_MAGIC);
    SSF_REQUIRE(_SSFFSIsNameValid(nameStr));
    SSF_REQUIRE(data != NULL);
    SSF_REQUIRE(dataLen <= SSF_FS_MAX_FILE_SIZE);

    SSF_FS_THREAD_SYNC_ACQUIRE(vol);
    result = _SSFFSWriteFileBody(vol, nameStr, data, dataLen, outcomeOutOpt);
    SSF_FS_THREAD_SYNC_RELEASE(vol);
    return result;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true with the file's length in *fileLenOut, else false with the reason in             */
/* *outcomeOutOpt.                                                                               */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFFSSizeBody(SSFFSVol_t *vol, const char *nameStr, size_t *fileLenOut,
                           SSFFSOutcome_t *outcomeOutOpt)
{
    int16_t f;

    f = _SSFFSFind(vol, nameStr);
    if ((f < 0) || ((vol->entry[f].flags & SSF_FS_ENTRY_HAS_CURRENT) == 0))
    {
        _SSFFSSetOutcome(outcomeOutOpt, SSF_FS_OUTCOME_NOT_FOUND);
        return false;
    }
    *fileLenOut = (size_t)SSF_FS_VER_LENGTH(&vol->entry[f].current) -
                  (vol->encrypted ? SSF_FS_TAG_SIZE : 0u);
    _SSFFSSetOutcome(outcomeOutOpt, (vol->entry[f].flags & SSF_FS_ENTRY_OLDER_VERSION) ?
                     SSF_FS_OUTCOME_OLDER_VERSION : SSF_FS_OUTCOME_OK);
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Locked entry point for SSFFSSize (D51, D52).                                                  */
/* --------------------------------------------------------------------------------------------- */
bool SSFFSSize(SSFFSVol_t *vol, const char *nameStr, size_t *fileLenOut,
               SSFFSOutcome_t *outcomeOutOpt)
{
    bool result;

    SSF_REQUIRE(vol != NULL);
    SSF_REQUIRE(vol->magic == SSF_FS_INIT_MAGIC);
    SSF_REQUIRE(_SSFFSIsNameValid(nameStr));
    SSF_REQUIRE(fileLenOut != NULL);

    SSF_FS_THREAD_SYNC_ACQUIRE(vol);
    result = _SSFFSSizeBody(vol, nameStr, fileLenOut, outcomeOutOpt);
    SSF_FS_THREAD_SYNC_RELEASE(vol);
    return result;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if the file no longer exists, else false with the reason in *outcomeOutOpt.      */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFFSRemoveBody(SSFFSVol_t *vol, const char *nameStr, SSFFSOutcome_t *outcomeOutOpt)
{
    SSFFSPiece_t pieces[SSF_FS_MAX_EXTENTS];
    SSFFSSlot_t slot;
    SSFFSEntry_t *ent;
    SSFFSOutcome_t result;
    SSFFSLoc_t loc;
    SSFFSLoc_t copyLoc;
    int16_t f;
    uint8_t n;

    /* Missing file: nothing to do, no flash activity (D44) */
    f = _SSFFSFind(vol, nameStr);
    if ((f < 0) || ((vol->entry[f].flags & SSF_FS_ENTRY_HAS_CURRENT) == 0))
    {
        _SSFFSSetOutcome(outcomeOutOpt, SSF_FS_OUTCOME_NOT_FOUND);
        return true;
    }
    ent = &vol->entry[f];

    /* Sequence space used up (S07): nothing is written */
    if (vol->nextSequence == SSF_FS_SEQ_CEILING)
    {
        _SSFFSSetOutcome(outcomeOutOpt, SSF_FS_OUTCOME_DEVICE);
        return false;
    }
    (void)_SSFFSFinishIdle(vol);
    result = _SSFFSMakeRoom(vol, 0, true, pieces, &n);
    if (result != SSF_FS_OUTCOME_OK)
    {
        _SSFFSSetOutcome(outcomeOutOpt, result);
        return false;
    }

    /* Tombstone (D25) */
    memset(&slot, 0, sizeof(slot));
    memcpy(slot.name, nameStr, strlen(nameStr));
    slot.flags = SSF_FS_SLOT_FLAG_TOMBSTONE;
    slot.extCount = 1;
    slot.sequence = vol->nextSequence;
    vol->nextSequence++;
    vol->activeSector = pieces[0].sector;
    if ((_SSFFSOpenSector(vol, pieces[0].sector) == false) ||
        (_SSFFSWriteExtent(vol, pieces[0].sector, &slot, NULL, 0, &loc, NULL) == false))
    {
        _SSFFSSetOutcome(outcomeOutOpt, SSF_FS_OUTCOME_DEVICE);
        return false;
    }

    /* Its copy in the next slot (D97); once the first is written the file is removed, so a */
    /* failed copy only loses the redundancy until the next reclaim of this sector          */
    (void)_SSFFSWriteExtent(vol, pieces[0].sector, &slot, NULL, 0, &copyLoc, NULL);

    /* Commit in RAM: tombstone-only entry, kept while the removed records exist (D79) */
    _SSFFSAdjustLive(vol, &ent->current, false);
    if (ent->flags & SSF_FS_ENTRY_TOMB_NEEDED)
    { _SSFFSSubLive(&vol->sector[ent->tomb.sector], SSF_FS_TOMB_REGION); }
    memset(&ent->current, 0, sizeof(SSFFSVersion_t));
    memset(&ent->previous, 0, sizeof(SSFFSVersion_t));
    ent->flags = SSF_FS_ENTRY_IN_USE | SSF_FS_ENTRY_HAS_TOMB | SSF_FS_ENTRY_TOMB_NEEDED;
    ent->tombSequence = slot.sequence;
    ent->tomb = loc;
    vol->sector[loc.sector].liveBytes += SSF_FS_TOMB_REGION;
    _SSFFSSetOutcome(outcomeOutOpt, SSF_FS_OUTCOME_OK);
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Locked entry point for SSFFSRemove (D51, D52).                                                */
/* --------------------------------------------------------------------------------------------- */
bool SSFFSRemove(SSFFSVol_t *vol, const char *nameStr, SSFFSOutcome_t *outcomeOutOpt)
{
    bool result;

    SSF_REQUIRE(vol != NULL);
    SSF_REQUIRE(vol->magic == SSF_FS_INIT_MAGIC);
    SSF_REQUIRE(_SSFFSIsNameValid(nameStr));

    SSF_FS_THREAD_SYNC_ACQUIRE(vol);
    result = _SSFFSRemoveBody(vol, nameStr, outcomeOutOpt);
    SSF_FS_THREAD_SYNC_RELEASE(vol);
    return result;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true with the name after nameStrInOut in sorted order, else false at the end.         */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFFSListNextBody(SSFFSVol_t *vol, char *nameStrInOut, size_t *fileLenOutOpt,
                               SSFFSOutcome_t *outcomeOutOpt)
{
    const SSFFSEntry_t *ent;
    int16_t next = -1;
    uint16_t e;

    /* Smallest name greater than the cursor (D43) */
    for (e = 0; e < SSF_FS_MAX_FILES; e++)
    {
        ent = &vol->entry[e];
        if ((ent->flags & SSF_FS_ENTRY_HAS_CURRENT) == 0) continue;
        if (strcmp(ent->name, nameStrInOut) <= 0) continue;
        if ((next < 0) || (strcmp(ent->name, vol->entry[next].name) < 0)) next = (int16_t)e;
    }
    if (next < 0)
    {
        _SSFFSSetOutcome(outcomeOutOpt, SSF_FS_OUTCOME_NOT_FOUND);
        return false;
    }
    memcpy(nameStrInOut, vol->entry[next].name, SSF_FS_NAME_MAX_LEN + 1u);
    if (fileLenOutOpt != NULL)
    {
        *fileLenOutOpt = (size_t)SSF_FS_VER_LENGTH(&vol->entry[next].current) -
                      (vol->encrypted ? SSF_FS_TAG_SIZE : 0u);
    }
    _SSFFSSetOutcome(outcomeOutOpt, SSF_FS_OUTCOME_OK);
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Locked entry point for SSFFSListNext (D51, D52).                                              */
/* --------------------------------------------------------------------------------------------- */
bool SSFFSListNext(SSFFSVol_t *vol, char *nameStrInOut, size_t nameStrSize, size_t *fileLenOutOpt,
                   SSFFSOutcome_t *outcomeOutOpt)
{
    bool result;

    SSF_REQUIRE(vol != NULL);
    SSF_REQUIRE(vol->magic == SSF_FS_INIT_MAGIC);
    SSF_REQUIRE(nameStrInOut != NULL);
    SSF_REQUIRE(nameStrSize > SSF_FS_NAME_MAX_LEN);
    SSF_REQUIRE((nameStrInOut[0] == 0) || _SSFFSIsNameValid(nameStrInOut));

    SSF_FS_THREAD_SYNC_ACQUIRE(vol);
    result = _SSFFSListNextBody(vol, nameStrInOut, fileLenOutOpt, outcomeOutOpt);
    SSF_FS_THREAD_SYNC_RELEASE(vol);
    return result;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true after at most one unit of reclaim work, else false with the reason.              */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFFSReclaimBody(SSFFSVol_t *vol, bool *moreWorkOutOpt, SSFFSOutcome_t *outcomeOutOpt)
{
    SSFFSOutcome_t result;
    bool isErasing;

    /* An erase still running: nothing touches the device (D117) */
    isErasing = _SSFFSIsAnyErasing(vol);
    if (isErasing && SSF_FS_PORT_IS_BUSY(vol->ctx))
    {
        if (moreWorkOutOpt != NULL) *moreWorkOutOpt = true;
        _SSFFSSetOutcome(outcomeOutOpt, SSF_FS_OUTCOME_OK);
        return true;
    }
    result = isErasing ? _SSFFSFinishIdle(vol) : SSF_FS_OUTCOME_OK;

    /* Then one unit of work, up to its erase start (D30) */
    if (result != SSF_FS_OUTCOME_DEVICE)
    {
        result = _SSFFSAppStep(vol, true);
        if (isErasing && (result == SSF_FS_OUTCOME_UNCHANGED)) result = SSF_FS_OUTCOME_OK;
    }
    if (moreWorkOutOpt != NULL)
    {
        *moreWorkOutOpt = (result != SSF_FS_OUTCOME_DEVICE) &&
                       (_SSFFSIsAnyErasing(vol) ||
                        (_SSFFSAppStep(vol, false) == SSF_FS_OUTCOME_OK));
    }
    _SSFFSSetOutcome(outcomeOutOpt, result);
    return (result != SSF_FS_OUTCOME_DEVICE);
}

/* --------------------------------------------------------------------------------------------- */
/* Locked entry point for SSFFSReclaim (D51, D52).                                               */
/* --------------------------------------------------------------------------------------------- */
bool SSFFSReclaim(SSFFSVol_t *vol, bool *moreWorkOutOpt, SSFFSOutcome_t *outcomeOutOpt)
{
    bool result;

    SSF_REQUIRE(vol != NULL);
    SSF_REQUIRE(vol->magic == SSF_FS_INIT_MAGIC);

    SSF_FS_THREAD_SYNC_ACQUIRE(vol);
    result = _SSFFSReclaimBody(vol, moreWorkOutOpt, outcomeOutOpt);
    SSF_FS_THREAD_SYNC_RELEASE(vol);
    return result;
}

#if SSF_CONFIG_FS_UNIT_TEST == 1
/* --------------------------------------------------------------------------------------------- */
/* Test hooks for the on-flash record codecs.                                                    */
/* --------------------------------------------------------------------------------------------- */
void _SSFFSHeaderEncodeForTest(const SSFFSHeader_t *hdr, uint8_t *bufOut, size_t bufSize)
{
    _SSFFSHeaderEncode(hdr, bufOut, bufSize);
}

bool _SSFFSHeaderDecodeForTest(const uint8_t *buf, size_t bufLen, SSFFSHeader_t *hdrOut)
{
    return _SSFFSHeaderDecode(buf, bufLen, hdrOut);
}

void _SSFFSSlotEncodeForTest(const SSFFSSlot_t *slot, uint8_t *bufOut, size_t bufSize)
{
    _SSFFSSlotEncode(slot, bufOut, bufSize);
}

bool _SSFFSSlotDecodeForTest(const uint8_t *buf, size_t bufLen, SSFFSSlot_t *slotOut)
{
    return _SSFFSSlotDecode(buf, bufLen, slotOut);
}

/* --------------------------------------------------------------------------------------------- */
/* Test hooks for the reclaim step planner and chooser (D88).                                    */
/* --------------------------------------------------------------------------------------------- */
bool _SSFFSStepPlanForTest(const SSFFSSector_t *sector, uint16_t count, uint16_t active,
                           uint16_t victim, uint16_t *destOut, uint16_t *newActiveOut)
{
    SSFFSStep_t step;
    uint64_t key;

    SSF_REQUIRE((destOut != NULL) && (newActiveOut != NULL));

    if (_SSFFSStepPlan(sector, count, active, victim, &step, &key) == false) return false;
    *destOut = step.dest;
    *newActiveOut = step.active;
    return true;
}

bool _SSFFSChooseStepForTest(const SSFFSSector_t *sector, uint16_t count, uint16_t active,
                             uint16_t *victimOut)
{
    SSFFSStep_t step;

    SSF_REQUIRE(victimOut != NULL);

    if (_SSFFSChooseStep(sector, count, active, &step) == false) return false;
    *victimOut = step.victim;
    return true;
}
/* --------------------------------------------------------------------------------------------- */
/* Returns true if len bytes of the volume at offset all read 0xFF.                              */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFFSCheckErased(const SSFFSVol_t *vol, uint32_t offset, uint32_t len)
{
    uint8_t work[SSF_FS_WORK_BUF_SIZE];
    uint32_t done;
    uint32_t chunk;

    for (done = 0; done < len; done += chunk)
    {
        chunk = SSF_MIN(len - done, (uint32_t)sizeof(work));
        if (SSF_FS_PORT_READ(vol->ctx, offset + done, work, chunk) == false) return false;
        if (_SSFFSIsErased(work, chunk) == false) return false;
    }
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if the two header copies of sector i read back identical.                        */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFFSCheckHeaderCopies(SSFFSVol_t *vol, uint16_t i)
{
    uint8_t a[SSF_FS_HEADER_PROG_SIZE];
    uint8_t b[SSF_FS_HEADER_PROG_SIZE];

    if ((SSF_FS_PORT_READ(vol->ctx, SSF_FS_SECTOR_OFFSET(i), a, sizeof(a)) == false) ||
        (SSF_FS_PORT_READ(vol->ctx, SSF_FS_SECTOR_OFFSET(i) + SSF_FS_HEADER_COPY_OFFSET(1), b,
                          sizeof(b)) == false)) return false;
    return (memcmp(a, b, sizeof(a)) == 0);
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if every extent of ver decodes as part of nameStr's version ver (section 26.3).  */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFFSCheckVersion(const SSFFSVol_t *vol, const char *nameStr,
                               const SSFFSVersion_t *ver)
{
    SSFFSSlot_t slot;
    uint32_t total = 0;
    uint8_t x;

    if ((SSF_FS_VER_EXT_COUNT(ver) == 0) || (SSF_FS_VER_EXT_COUNT(ver) > SSF_FS_MAX_EXTENTS))
    { return false; }
    for (x = 0; x < SSF_FS_VER_EXT_COUNT(ver); x++)
    {
        if (ver->ext[x].sector >= vol->sectorCount) return false;
        if (vol->sector[ver->ext[x].sector].state != SSF_FS_SECTOR_DATA) return false;
        if (ver->ext[x].slot >= vol->sector[ver->ext[x].sector].slotCount) return false;
        if (_SSFFSReadSlot(vol, ver->ext[x].sector, ver->ext[x].slot, &slot) == false)
        { return false; }
        if ((strcmp(slot.name, nameStr) != 0) || (slot.sequence != ver->sequence) ||
            (slot.extIndex != x) || (slot.extCount != SSF_FS_VER_EXT_COUNT(ver)) ||
            (slot.flags & SSF_FS_SLOT_FLAG_TOMBSTONE)) return false;
        total += slot.length;
    }
    return (total == SSF_FS_VER_LENGTH(ver));
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if the flash and the RAM state of a mounted volume are consistent (section 26.3):*/
/* erased sectors blank; in data sectors the header current, status and obsolete units unused,   */
/* every programmed byte described by a slot, data allocated downward; liveBytes as recomputed   */
/* from the index; every indexed version's slots present.                                        */
/* --------------------------------------------------------------------------------------------- */
bool _SSFFSCheckForTest(SSFFSVol_t *vol)
{
    SSFFSHeader_t hdr;
    SSFFSSlot_t slot;
    const SSFFSSector_t *sec;
    const SSFFSEntry_t *ent;
    uint32_t live[SSF_FS_MAX_SECTORS];
    uint32_t base;
    uint32_t top;
    uint32_t end;
    uint32_t padded;
    uint16_t i;
    uint16_t k;
    uint16_t e;
    uint8_t x;

    SSF_REQUIRE(vol != NULL);
    SSF_REQUIRE(vol->magic == SSF_FS_INIT_MAGIC);

    if ((vol->activeSector != SSF_FS_NO_SECTOR) &&
        ((vol->activeSector >= vol->sectorCount) ||
         ((vol->sector[vol->activeSector].state != SSF_FS_SECTOR_DATA) &&
          (vol->sector[vol->activeSector].state != SSF_FS_SECTOR_ERASED)))) return false;
    for (i = 0; i < vol->sectorCount; i++)
    {
        sec = &vol->sector[i];
        base = SSF_FS_SECTOR_OFFSET(i);

        /* An erase still running keeps old bytes until done (D122): RAM only; its slotCount */
        /* stays until the blank check (audit 3 S12)                                         */
        if (sec->state == SSF_FS_SECTOR_ERASING)
        {
            if (sec->liveBytes != 0) return false;
            continue;
        }
        if (sec->state == SSF_FS_SECTOR_ERASED)
        {
            if (_SSFFSCheckErased(vol, base, SSF_FS_SECTOR_SIZE) == false) return false;
            continue;
        }
        if (sec->state != SSF_FS_SECTOR_DATA) continue;

        /* Header of this volume in both copies (D96); obsolete unit 1 unused (unit 0 may be     */
        /* programmed by an interrupted reclaim)                                                */
        if ((_SSFFSReadHeader(vol->ctx, i, &hdr) == false) ||
            (hdr.generation != vol->generation) || (hdr.sectorIndex != i) ||
            (hdr.sectorCount != vol->sectorCount) || (hdr.maxFileSize != vol->maxFileSize) ||
            (((hdr.flags & SSF_FS_HEADER_FLAG_ENCRYPTED) != 0) != vol->encrypted)) return false;
        if (_SSFFSCheckHeaderCopies(vol, i) == false) return false;
        if (_SSFFSCheckErased(vol, base + SSF_FS_OBSOLETE_OFFSET(1), SSF_FS_PROGRAM_UNIT) == false)
        { return false; }

        /* Slots: status units never programmed (D84); data below the previous slot's, the gaps */
        /* between erased (D23) */
        end = SSF_FS_SLOT_OFFSET(i, sec->slotCount) - base;
        if (end > SSF_FS_SECTOR_SIZE) return false;
        top = SSF_FS_SECTOR_SIZE;
        for (k = 0; k < sec->slotCount; k++)
        {
            if (_SSFFSCheckErased(vol, SSF_FS_SLOT_OFFSET(i, k) + SSF_FS_SLOT_PROG_SIZE,
                                  SSF_FS_PROGRAM_UNIT) == false) return false;
            if (_SSFFSReadSlot(vol, i, k, &slot) == false) continue;
            if (slot.flags & SSF_FS_SLOT_FLAG_TOMBSTONE) continue;
            padded = SSF_FS_ROUND_UP_PU((uint32_t)slot.length);
            if ((slot.offset < end) || ((slot.offset + padded) > top)) return false;
            if (_SSFFSCheckErased(vol, base + slot.offset + padded,
                                  top - (slot.offset + padded)) == false) return false;
            top = slot.offset;
        }
        if (sec->dataBottom > top) return false;
        if (_SSFFSCheckErased(vol, base + end, top - end) == false) return false;
    }

    /* Index: versions present, live bytes as recomputed (D87) */
    memset(live, 0, sizeof(live));
    for (e = 0; e < SSF_FS_MAX_FILES; e++)
    {
        ent = &vol->entry[e];
        if ((ent->flags & SSF_FS_ENTRY_IN_USE) == 0) continue;
        if (ent->flags & SSF_FS_ENTRY_HAS_CURRENT)
        {
            if (_SSFFSCheckVersion(vol, ent->name, &ent->current) == false) return false;
            for (x = 0; x < SSF_FS_VER_EXT_COUNT(&ent->current); x++)
            {
                SSF_ASSERT(_SSFFSReadSlot(vol, ent->current.ext[x].sector,
                                          ent->current.ext[x].slot, &slot));
                live[ent->current.ext[x].sector] += SSF_FS_SLOT_REGION +
                                                    SSF_FS_ROUND_UP_PU((uint32_t)slot.length);
            }
        }
        if ((ent->flags & SSF_FS_ENTRY_HAS_PREVIOUS) &&
            ((_SSFFSCheckVersion(vol, ent->name, &ent->previous) == false) ||
             (ent->previous.sequence >= ent->current.sequence))) return false;
        if (ent->flags & SSF_FS_ENTRY_TOMB_NEEDED)
        {
            if (ent->tomb.sector >= vol->sectorCount) return false;
            if ((_SSFFSReadSlot(vol, ent->tomb.sector, ent->tomb.slot, &slot) == false) ||
                ((slot.flags & SSF_FS_SLOT_FLAG_TOMBSTONE) == 0) ||
                (strcmp(slot.name, ent->name) != 0)) return false;
            live[ent->tomb.sector] += SSF_FS_TOMB_REGION;
        }
    }
    for (i = 0; i < vol->sectorCount; i++)
    {
        if (vol->sector[i].state != SSF_FS_SECTOR_DATA) continue;
        if (vol->sector[i].liveBytes != live[i]) return false;
    }
    return true;
}
#endif /* SSF_CONFIG_FS_UNIT_TEST */
