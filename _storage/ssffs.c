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
#include "ssfaescmac.h"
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
#define SSF_FS_CRC32_POLY (0xedb88320ul)   /* That of SSFCRC32(), low bit first */
#define SSF_FS_SECTOR_OFFSET(i) ((uint32_t)((uint32_t)(i) * (uint32_t)SSF_FS_SECTOR_SIZE))
#define SSF_FS_SLOT_OFFSET(i, k) \
    (SSF_FS_SECTOR_OFFSET(i) + SSF_FS_HEADER_REGION + ((uint32_t)(k) * SSF_FS_SLOT_REGION))
#define SSF_FS_NO_SECTOR (0xffffu)
#define SSF_FS_STATUS_OFFSET(i, k) (SSF_FS_SLOT_OFFSET(i, k) + SSF_FS_SLOT_PROG_SIZE)
#define SSF_FS_VOID_MIN_BITS (2u)      /* Cleared status bits that void a slot: one may be decay */
/* Read guard: on in Mount and ReadFile, where flash that does not answer must not count as loss */
#define SSF_FS_GUARD_OFF (0u)
#define SSF_FS_GUARD_ON (1u)
#define SSF_FS_GUARD_SILENT (2u)       /* On, and the flash did not answer */
#define SSF_FS_SECTOR_CAP (SSF_FS_SECTOR_SIZE - SSF_FS_HEADER_REGION)
#define SSF_FS_TOMB_REGION (2u * SSF_FS_SLOT_REGION)   /* A tombstone and its copy */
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

/* Mount scratch for one index entry while its versions are resolved */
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
        /* Is this the terminating NUL? */
        if (c == 0) return (i > 0);
        /* Is c an allowed name character? */
        if (((c >= 'A') && (c <= 'Z')) || ((c >= 'a') && (c <= 'z')) ||
            ((c >= '0') && (c <= '9')) || (c == '.') || (c == '_') || (c == '-')) continue;
        return false;
    }
    return false;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if the key arguments are consistent with each other and the build.               */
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
/* Writes the CRC-32 that ends the size byte record buf, over all before it, its tag included.   */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSSetCRC(uint8_t *buf, uint32_t size)
{
    SSF_REQUIRE(buf != NULL);
    SSF_REQUIRE(size > 4u);

    SSF_PUTU32LE(&buf[size - 4u], SSFCRC32(buf, size - 4u, SSF_CRC32_INITIAL));
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if the CRC-32 that ends the size byte record buf is good.                        */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFFSIsCRCGood(const uint8_t *buf, uint32_t size)
{
    SSF_REQUIRE(buf != NULL);
    SSF_REQUIRE(size > 4u);

    return (SSF_GETU32LE(&buf[size - 4u]) == SSFCRC32(buf, size - 4u, SSF_CRC32_INITIAL));
}

/* --------------------------------------------------------------------------------------------- */
/* Corrects the encoded slot buf if exactly one of its bits is wrong, else leaves it.            */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSSlotFixBit(uint8_t *buf)
{
    /* Each single wrong bit changes the CRC-32 in a way of its own */
    uint32_t diff;
    uint32_t effect = 1u;
    uint32_t bit;

    SSF_REQUIRE(buf != NULL);

    diff = SSF_GETU32LE(&buf[SSF_FS_SLOT_SIZE - 4u]) ^
           SSFCRC32(buf, SSF_FS_SLOT_SIZE - 4u, SSF_CRC32_INITIAL);
    /* Is a single bit of the CRC itself wrong, the rest right? */
    if ((diff & (diff - 1u)) == 0u) return;
    /* From the last bit before the CRC to the first: what it does to the CRC when wrong */
    for (bit = (SSF_FS_SLOT_SIZE - 4u) * 8u; bit > 0u; bit--)
    {
        effect = (effect >> 1) ^ (((effect & 1u) != 0u) ? SSF_FS_CRC32_POLY : 0u);
        if (effect != diff) continue;
        buf[(bit - 1u) / 8u] ^= (uint8_t)(1u << ((bit - 1u) % 8u));
        return;
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Encodes hdr into the SSF_FS_HEADER_PROG_SIZE bytes programmed for a sector header.            */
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
    _SSFFSSetCRC(bufOut, SSF_FS_HEADER_SIZE);
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if buf holds a header with good magic and CRC, decoded as stored to hdrOut.      */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFFSHeaderDecode(const uint8_t *buf, size_t bufLen, SSFFSHeader_t *hdrOut)
{
    SSF_REQUIRE(buf != NULL);
    SSF_REQUIRE(bufLen >= SSF_FS_HEADER_SIZE);
    SSF_REQUIRE(hdrOut != NULL);

    if (SSF_GETU32LE(&buf[0]) != SSF_FS_HEADER_MAGIC) return false;
    if (_SSFFSIsCRCGood(buf, SSF_FS_HEADER_SIZE) == false) return false;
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
/* Returns true if the slot's name, flags, extent numbering and data placement are valid.        */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFFSIsSlotValid(const SSFFSSlot_t *slot)
{
    SSF_REQUIRE(slot != NULL);

    /* Are any unknown flag bits set? */
    if ((slot->flags &
         (uint8_t)((~(SSF_FS_SLOT_FLAG_TOMBSTONE | SSF_FS_SLOT_FLAG_GEN_MASK)) & 0xFFu)) != 0)
    { return false; }
    if (_SSFFSIsNameValid(slot->name) == false) return false;
    /* Is it a tombstone? */
    if (slot->flags & SSF_FS_SLOT_FLAG_TOMBSTONE)
    {
        /* Yes, a tombstone has fixed fields */
        return (slot->extIndex == 0) && (slot->extCount == 1) && (slot->offset == 0) &&
               (slot->length == 0) && (slot->extCRC == 0) && (slot->fileCRC == 0);
    }
    if (slot->extIndex >= slot->extCount) return false;
    if ((slot->offset % SSF_FS_PROGRAM_UNIT) != 0) return false;
    if (slot->offset < SSF_FS_HEADER_REGION) return false;
    return (((uint32_t)slot->offset + slot->length) <= SSF_FS_SECTOR_SIZE);
}

/* --------------------------------------------------------------------------------------------- */
/* Encodes slot into the SSF_FS_SLOT_PROG_SIZE bytes programmed for a slot.                      */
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
    _SSFFSSetCRC(bufOut, SSF_FS_SLOT_SIZE);
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if buf holds a valid slot (magic, CRC and field rules), decoded to slotOut.      */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFFSSlotDecode(const uint8_t *buf, size_t bufLen, SSFFSSlot_t *slotOut)
{
    size_t i;
    bool isEnd = false;

    SSF_REQUIRE(buf != NULL);
    SSF_REQUIRE(bufLen >= SSF_FS_SLOT_SIZE);
    SSF_REQUIRE(slotOut != NULL);

    if (buf[0] != SSF_FS_SLOT_MAGIC) return false;
    if (_SSFFSIsCRCGood(buf, SSF_FS_SLOT_SIZE) == false) return false;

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

    /* Is it a stored offset 0 with no data that is not a tombstone? */
    if ((slotOut->offset == 0u) && (slotOut->length == 0u) &&
        ((slotOut->flags & SSF_FS_SLOT_FLAG_TOMBSTONE) == 0u))
    {
        /* Yes, offset 65536; any smaller sector rejects it */
        slotOut->offset = 65536ul;
    }
    slotOut->extCRC = SSF_GETU32LE(&buf[16]);
    slotOut->fileCRC = SSF_GETU32LE(&buf[20]);
    memcpy(slotOut->name, &buf[24], SSF_FS_NAME_MAX_LEN);
    return _SSFFSIsSlotValid(slotOut);
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if len bytes of data were programmed at offset and read back equal.              */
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
/* Returns true if the sector at offset reads back erased, a bad chunk in two more reads.        */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFFSIsSectorBlank(void *ctx, uint32_t offset)
{
    /* So one bad read neither fails a blank sector nor passes one with a bit left at 0 */
    uint8_t work[SSF_FS_WORK_BUF_SIZE];
    uint32_t done;
    size_t chunk;
    uint8_t c;

    SSF_REQUIRE(((uint64_t)offset + SSF_FS_SECTOR_SIZE) <= 0xfffffffful);

    for (done = 0; done < SSF_FS_SECTOR_SIZE; done += (uint32_t)chunk)
    {
        chunk = SSF_MIN((size_t)(SSF_FS_SECTOR_SIZE - done), sizeof(work));
        for (c = 0; ; c++)
        {
            /* Does the chunk read erased? */
            if (SSF_FS_PORT_READ(ctx, offset + done, work, chunk) && _SSFFSIsErased(work, chunk))
            {
                /* Yes, was it the first read, or the second good one after a bad first? */
                if (c != 1u) break;
            }
            /* No, was a read of it bad before? */
            else if (c > 0u) return false;
        }
    }
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if sector i was erased and reads back fully erased.                              */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFFSEraseVerify(void *ctx, uint16_t i)
{
    SSF_REQUIRE(i < SSF_FS_MAX_SECTORS);

    if (SSF_FS_PORT_ERASE_START(ctx, SSF_FS_SECTOR_OFFSET(i)) == false) return false;
    return _SSFFSIsSectorBlank(ctx, SSF_FS_SECTOR_OFFSET(i));
}

/* --------------------------------------------------------------------------------------------- */
/* Zeroes the dead stack below the caller, where its cipher and hash calls spilled key words.    */
/* --------------------------------------------------------------------------------------------- */
#if (SSF_FS_ENABLE_ENCRYPTION == 1) && (SSF_FS_STACK_WIPE_SIZE > 0u)
static SSF_NOINLINE void _SSFFSWipeStack(void)
{
    uint8_t buf[SSF_FS_STACK_WIPE_SIZE];

    /* Not inlined, so buf takes the place of the frames of the calls the caller made */
    SSFCryptSecureZero(buf, sizeof(buf));
}
#define SSF_FS_WIPE_STACK(isKeyed) do { if (isKeyed) _SSFFSWipeStack(); } while (0)
#else
#define SSF_FS_WIPE_STACK(isKeyed)
#endif

/* --------------------------------------------------------------------------------------------- */
/* Record tags: on an encrypted volume every header and slot carries an AES-256-CMAC.             */
/* --------------------------------------------------------------------------------------------- */
#if SSF_FS_ENABLE_ENCRYPTION == 1
/* --------------------------------------------------------------------------------------------- */
/* Computes the tag of the encoded slot at buf for its place, slot k of sector i.                */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSSlotTag(const uint8_t *recKey, uint16_t i, uint16_t k, const uint8_t *buf,
                          uint8_t *tagOut)
{
    /* A header and a slot start with different bytes, so neither passes for the other */
    uint8_t msg[SSF_FS_SLOT_TAG_AT + 4u];

    SSF_REQUIRE((recKey != NULL) && (buf != NULL) && (tagOut != NULL));

    memcpy(msg, buf, SSF_FS_SLOT_TAG_AT);
    _SSFFSPutU16(&msg[SSF_FS_SLOT_TAG_AT], i);
    _SSFFSPutU16(&msg[SSF_FS_SLOT_TAG_AT + 2u], k);
    SSFAESCMAC(recKey, SSF_FS_REC_KEY_SIZE, msg, sizeof(msg), tagOut, SSF_FS_TAG_SIZE);
}

/* --------------------------------------------------------------------------------------------- */
/* Computes the tag of the encoded header at buf, whose fields name its sector and volume.       */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSHeaderTag(const uint8_t *recKey, const uint8_t *buf, uint8_t *tagOut)
{
    SSF_REQUIRE((recKey != NULL) && (buf != NULL) && (tagOut != NULL));

    SSFAESCMAC(recKey, SSF_FS_REC_KEY_SIZE, buf, SSF_FS_HEADER_TAG_AT, tagOut, SSF_FS_TAG_SIZE);
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if the stored tag equals the one computed, in constant time; wipes the latter.   */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFFSIsTagGood(uint8_t *tagInOut, const uint8_t *stored)
{
    bool isGood;

    SSF_REQUIRE((tagInOut != NULL) && (stored != NULL));

    isGood = SSFCryptCTMemEq(tagInOut, stored, SSF_FS_TAG_SIZE);
    SSFCryptSecureZero(tagInOut, SSF_FS_TAG_SIZE);
    return isGood;
}
#endif /* SSF_FS_ENABLE_ENCRYPTION */

/* --------------------------------------------------------------------------------------------- */
/* Returns true if the encoded slot at buf was written there with the key, or vol has none.      */
/* --------------------------------------------------------------------------------------------- */
static SSF_NOINLINE bool _SSFFSIsSlotAuthentic(const SSFFSVol_t *vol, uint16_t i, uint16_t k,
                                               const uint8_t *buf)
{
#if SSF_FS_ENABLE_ENCRYPTION == 1
    uint8_t tag[SSF_FS_TAG_SIZE];
#endif

    SSF_REQUIRE((vol != NULL) && (buf != NULL));

    if (vol->encrypted == false) return true;
#if SSF_FS_ENABLE_ENCRYPTION == 1
    _SSFFSSlotTag(vol->recKey, i, k, buf, tag);
    return _SSFFSIsTagGood(tag, &buf[SSF_FS_SLOT_TAG_AT]);
#else
    (void)i;
    (void)k;
    return false;
#endif
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if the encoded header at buf was written there with the key, or there is none.   */
/* --------------------------------------------------------------------------------------------- */
static SSF_NOINLINE bool _SSFFSIsHeaderAuthentic(const SSFFSVol_t *volOpt, uint16_t i,
                                                 const uint8_t *buf, const SSFFSHeader_t *hdr)
{
#if SSF_FS_ENABLE_ENCRYPTION == 1
    uint8_t tag[SSF_FS_TAG_SIZE];
#endif

    SSF_REQUIRE((buf != NULL) && (hdr != NULL));

    /* Is there no key to check a tag with? */
    if ((volOpt == NULL) || (volOpt->encrypted == false)) return true;
#if SSF_FS_ENABLE_ENCRYPTION == 1
    /* Is the header not an encrypted one, or of another sector? */
    if (((hdr->flags & SSF_FS_HEADER_FLAG_ENCRYPTED) == 0) || (hdr->sectorIndex != i))
    { return false; }
    _SSFFSHeaderTag(volOpt->recKey, buf, tag);
    return _SSFFSIsTagGood(tag, &buf[SSF_FS_HEADER_TAG_AT]);
#else
    (void)i;
    return false;
#endif
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if either header copy of sector i decodes to hdrOut and is authentic.            */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFFSReadAnyHeader(void *ctx, const SSFFSVol_t *volOpt, uint16_t i,
                                SSFFSHeader_t *hdrOut, uint8_t *readErrsOutOpt)
{
    /* Both are read once more if neither is good: a wrong bit in each must not lose the sector */
    uint8_t buf[SSF_FS_HEADER_SIZE];
    uint8_t readErrs = 0;
    uint8_t pass;
    uint8_t c;
    bool isFound = false;

    SSF_REQUIRE(hdrOut != NULL);

    for (pass = 0; (pass < 2u) && (isFound == false) && (readErrs < 2u); pass++)
    {
        readErrs = 0;
        for (c = 0; (c < 2u) && (isFound == false); c++)
        {
            /* Did this copy fail to read? */
            if (SSF_FS_PORT_READ(ctx, SSF_FS_SECTOR_OFFSET(i) + SSF_FS_HEADER_COPY_OFFSET(c), buf,
                                 sizeof(buf)) == false)
            {
                /* Yes, count the read error and try the other copy */
                readErrs++;
                continue;
            }
            isFound = _SSFFSHeaderDecode(buf, sizeof(buf), hdrOut) &&
                      _SSFFSIsHeaderAuthentic(volOpt, i, buf, hdrOut);
        }
    }
    if (readErrsOutOpt != NULL) *readErrsOutOpt = readErrs;
    return isFound;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if sector i reads as a valid header of this format version, copied to hdr.       */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFFSReadHeader(void *ctx, uint16_t i, SSFFSHeader_t *hdrOut)
{
    SSF_REQUIRE(i < SSF_FS_MAX_SECTORS);
    SSF_REQUIRE(hdrOut != NULL);

    if (_SSFFSReadAnyHeader(ctx, NULL, i, hdrOut, NULL) == false) return false;
    return (hdrOut->version == SSF_FS_FORMAT_VERSION);
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if any header copy on the volume reads, whatever it holds: the flash answers.    */
/* --------------------------------------------------------------------------------------------- */
static SSF_NOINLINE bool _SSFFSIsAnswering(const SSFFSVol_t *vol)
{
    uint8_t buf[SSF_FS_HEADER_SIZE];
    uint16_t i;
    uint8_t c;

    SSF_REQUIRE(vol != NULL);

    for (i = 0; i < vol->sectorCount; i++)
    {
        for (c = 0; c < 2u; c++)
        {
            if (SSF_FS_PORT_READ(vol->ctx, SSF_FS_SECTOR_OFFSET(i) + SSF_FS_HEADER_COPY_OFFSET(c),
                                 buf, sizeof(buf))) return true;
        }
    }
    return false;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if a failed read is worth making again: guard on, and the flash answers.         */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFFSIsReadWorthwhile(SSFFSVol_t *vol)
{
    /* If it does not answer, the guard notes it for Mount or ReadFile */
    SSF_REQUIRE(vol != NULL);

    if (vol->readGuard != SSF_FS_GUARD_ON) return false;
    if (_SSFFSIsAnswering(vol)) return true;
    vol->readGuard = SSF_FS_GUARD_SILENT;
    return false;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if len bytes of the volume at offset were read into buf.                         */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFFSRead(SSFFSVol_t *vol, uint32_t offset, uint8_t *buf, size_t len)
{
    /* With the guard on a failure is tried again if the flash answers, so it is the unit's */
    SSF_REQUIRE(vol != NULL);
    SSF_REQUIRE(buf != NULL);

    /* Was the flash seen not to answer? Nothing more is asked of it */
    if (vol->readGuard == SSF_FS_GUARD_SILENT) return false;
    return SSF_FS_PORT_READ(vol->ctx, offset, buf, len) ||
           (_SSFFSIsReadWorthwhile(vol) && SSF_FS_PORT_READ(vol->ctx, offset, buf, len));
}

/* --------------------------------------------------------------------------------------------- */
/* As _SSFFSReadAnyHeader for vol, under the read guard.                                         */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFFSMountReadHeader(SSFFSVol_t *vol, uint16_t i, SSFFSHeader_t *hdrOut)
{
    uint8_t readErrs;

    SSF_REQUIRE(vol != NULL);

    if (vol->readGuard == SSF_FS_GUARD_SILENT) return false;
    if (_SSFFSReadAnyHeader(vol->ctx, vol, i, hdrOut, &readErrs)) return true;
    return (readErrs > 0u) && _SSFFSIsReadWorthwhile(vol) &&
           _SSFFSReadAnyHeader(vol->ctx, vol, i, hdrOut, NULL);
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if both obsolete units of sector i read as programmed or are unreadable.         */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFFSIsObsolete(SSFFSVol_t *vol, uint16_t i)
{
    uint8_t unit[SSF_FS_PROGRAM_UNIT];
    uint8_t c;

    SSF_REQUIRE(i < SSF_FS_MAX_SECTORS);

    for (c = 0; c < 2u; c++)
    {
        /* Is this unit readable and still erased? */
        if (_SSFFSRead(vol, SSF_FS_SECTOR_OFFSET(i) + SSF_FS_OBSOLETE_OFFSET(c), unit,
                       sizeof(unit)) && _SSFFSIsErased(unit, sizeof(unit))) return false;
    }
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if either obsolete unit of sector i reads as programmed or cannot be read.       */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFFSIsRetiring(SSFFSVol_t *vol, uint16_t i)
{
    /* A cut can leave unit 0 weak: it may read erased now, when unit 1 is programmed */
    uint8_t unit[SSF_FS_PROGRAM_UNIT];
    uint8_t c;

    SSF_REQUIRE(i < SSF_FS_MAX_SECTORS);

    for (c = 0; c < 2u; c++)
    {
        /* Does the unit not read, or not read erased? */
        if ((_SSFFSRead(vol, SSF_FS_SECTOR_OFFSET(i) + SSF_FS_OBSOLETE_OFFSET(c), unit,
                        sizeof(unit)) == false) ||
            (_SSFFSIsErased(unit, sizeof(unit)) == false)) return true;
    }
    return false;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if hdr, with a tag if recKeyOpt is not NULL, was programmed to both copies.      */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFFSProgramHeaders(void *ctx, uint16_t i, const SSFFSHeader_t *hdr,
                                 const uint8_t *recKeyOpt)
{
    uint8_t buf[2u * SSF_FS_HEADER_PROG_SIZE];

    SSF_REQUIRE(i < SSF_FS_MAX_SECTORS);
    SSF_REQUIRE(hdr != NULL);

    _SSFFSHeaderEncode(hdr, buf, SSF_FS_HEADER_PROG_SIZE);
#if SSF_FS_ENABLE_ENCRYPTION == 1
    /* Is the volume encrypted? */
    if (recKeyOpt != NULL)
    {
        /* Yes, the header carries a tag, which the CRC covers */
        _SSFFSHeaderTag(recKeyOpt, buf, &buf[SSF_FS_HEADER_TAG_AT]);
        _SSFFSSetCRC(buf, SSF_FS_HEADER_SIZE);
    }
#else
    (void)recKeyOpt;
#endif
    memcpy(&buf[SSF_FS_HEADER_PROG_SIZE], buf, SSF_FS_HEADER_PROG_SIZE);
    return _SSFFSProgramVerify(ctx, SSF_FS_SECTOR_OFFSET(i), buf, sizeof(buf));
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if sector i may hold files of generation oldGen; when unsure, returns true.      */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFFSSectorHasFiles(void *ctx, uint16_t i, uint32_t oldGen)
{
    uint8_t slot[SSF_FS_SLOT_REGION];
    SSFFSHeader_t hdr;
    uint8_t readErrs;

    SSF_REQUIRE(i < SSF_FS_MAX_SECTORS);

    /* Does no header copy decode? */
    if (_SSFFSReadAnyHeader(ctx, NULL, i, &hdr, &readErrs) == false) return (readErrs > 0u);
    /* Is it another format version? */
    if (hdr.version != SSF_FS_FORMAT_VERSION) return true;
    /* Is it another generation? */
    if (hdr.generation != oldGen) return false;
    /* Is its geometry foreign to this build? */
    if ((hdr.programUnit != SSF_FS_PROGRAM_UNIT) || (hdr.sectorSize != SSF_FS_SECTOR_SIZE) ||
        (hdr.nameMaxLen != SSF_FS_NAME_MAX_LEN)) return true;
    if (SSF_FS_PORT_READ(ctx, SSF_FS_SECTOR_OFFSET(i) + SSF_FS_HEADER_REGION, slot,
                         sizeof(slot)) == false) return true;
    return (_SSFFSIsErased(slot, sizeof(slot)) == false);
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if a bad header copy of sector i may read good later, of minGen or newer.        */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFFSMayHeaderReturn(void *ctx, uint16_t i, uint32_t minGen, bool isUnread)
{
    /* The program of a cut one lacks only bits that read erased now */
    uint8_t buf[SSF_FS_HEADER_SIZE];
    uint8_t c;

    SSF_REQUIRE(i < SSF_FS_MAX_SECTORS);

    for (c = 0; c < 2u; c++)
    {
        /* Does the copy not read? */
        if (SSF_FS_PORT_READ(ctx, SSF_FS_SECTOR_OFFSET(i) + SSF_FS_HEADER_COPY_OFFSET(c), buf,
                             sizeof(buf)) == false)
        {
            if (isUnread) return true;
            continue;
        }
        /* Is it written, with each 1 of the magic there, and a generation not too low? */
        if ((_SSFFSIsErased(buf, sizeof(buf)) == false) &&
            ((SSF_GETU32LE(&buf[0]) & SSF_FS_HEADER_MAGIC) == SSF_FS_HEADER_MAGIC) &&
            (SSF_GETU32LE(&buf[16]) >= minGen)) return true;
    }
    return false;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if sector i, with no header, may be back later with what Mount must not miss.    */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFFSMountIsLeftover(void *ctx, uint16_t i, uint32_t gen)
{
    /* A newer header a Format was cut in, or this volume's own over records a cut erase left */
    uint8_t work[SSF_FS_WORK_BUF_SIZE];
    uint32_t done;
    size_t chunk;

    SSF_REQUIRE(i < SSF_FS_MAX_SECTORS);

    /* May a header newer than the volume's return? */
    if ((gen != 0xfffffffful) && _SSFFSMayHeaderReturn(ctx, i, gen + 1u, true)) return true;
    /* May no header of the volume return either? */
    if (_SSFFSMayHeaderReturn(ctx, i, gen, true) == false) return false;

    /* The volume's own may. Does anything after it not read erased? Its records would count */
    for (done = SSF_FS_HEADER_REGION; done < SSF_FS_SECTOR_SIZE; done += (uint32_t)chunk)
    {
        chunk = SSF_MIN((size_t)(SSF_FS_SECTOR_SIZE - done), sizeof(work));
        /* Does any part of the sector not read, or not read erased? */
        if ((SSF_FS_PORT_READ(ctx, SSF_FS_SECTOR_OFFSET(i) + done, work, chunk) == false) ||
            (_SSFFSIsErased(work, chunk) == false)) return true;
    }
    return false;
}

#if SSF_FS_ENABLE_ENCRYPTION == 1
/* --------------------------------------------------------------------------------------------- */
/* Derives the SIV key, the record tag key and the key check value by HKDF-SHA256.               */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSDeriveKeys(const uint8_t *key, const uint8_t *salt, uint8_t *sivKeyOutOpt,
                             uint8_t *recKeyOut, uint8_t *kcvOut)
{
    static const uint8_t sivInfo[] = "ssffs v1 siv";
    static const uint8_t recInfo[] = "ssffs v1 rec";
    static const uint8_t kcvInfo[] = "ssffs v1 kcv";

    SSF_REQUIRE((key != NULL) && (salt != NULL) && (recKeyOut != NULL) &&
                (kcvOut != NULL));

    if (sivKeyOutOpt != NULL)
    {
        SSF_ASSERT(SSFHKDF(SSF_HMAC_HASH_SHA256, salt, SSF_FS_SALT_SIZE, key, SSF_FS_KEY_SIZE,
                           sivInfo, sizeof(sivInfo) - 1u, sivKeyOutOpt, SSF_FS_SIV_KEY_SIZE));
    }
    SSF_ASSERT(SSFHKDF(SSF_HMAC_HASH_SHA256, salt, SSF_FS_SALT_SIZE, key, SSF_FS_KEY_SIZE,
                       recInfo, sizeof(recInfo) - 1u, recKeyOut, SSF_FS_REC_KEY_SIZE));
    SSF_ASSERT(SSFHKDF(SSF_HMAC_HASH_SHA256, salt, SSF_FS_SALT_SIZE, key, SSF_FS_KEY_SIZE,
                       kcvInfo, sizeof(kcvInfo) - 1u, kcvOut, SSF_FS_KCV_SIZE));
}
#endif /* SSF_FS_ENABLE_ENCRYPTION */

/* --------------------------------------------------------------------------------------------- */
/* Returns a sector with a header copy that the flash reads, whatever it holds, or NO_SECTOR.    */
/* --------------------------------------------------------------------------------------------- */
static uint16_t _SSFFSAnswering(void *ctxOpt, uint16_t sectorCount)
{
    SSFFSHeader_t hdr;
    uint16_t i;
    uint8_t readErrs;

    SSF_REQUIRE(sectorCount <= SSF_FS_MAX_SECTORS);

    for (i = 0; i < sectorCount; i++)
    {
        (void)_SSFFSReadAnyHeader(ctxOpt, NULL, i, &hdr, &readErrs);
        if (readErrs < 2u) return i;
    }
    return SSF_FS_NO_SECTOR;
}

/* --------------------------------------------------------------------------------------------- */
/* Programs both obsolete units of sector v; false if a program failed or the flash is silent.   */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFFSProgramObsolete(void *ctx, uint16_t sectorCount, uint16_t v)
{
    /* So a torn erase cannot bring the sector back */
    uint8_t unit[SSF_FS_PROGRAM_UNIT];
    uint32_t at;
    uint8_t c;
    uint8_t n;
    bool isOK = true;

    SSF_REQUIRE(v < SSF_FS_MAX_SECTORS);

    for (c = 0; c < 2u; c++)
    {
        at = SSF_FS_SECTOR_OFFSET(v) + SSF_FS_OBSOLETE_OFFSET(c);
        /* Does the unit read erased twice? One wrong read must not have it programmed again */
        for (n = 0; n < 2u; n++)
        {
            /* Does the unit not read? */
            if (SSF_FS_PORT_READ(ctx, at, unit, sizeof(unit)) == false)
            {
                /* Yes, unless no sector reads it is read again: only a bad unit counts as marked */
                if (_SSFFSAnswering(ctx, sectorCount) == SSF_FS_NO_SECTOR) return false;
                if (SSF_FS_PORT_READ(ctx, at, unit, sizeof(unit)) == false) break;
            }
            if (_SSFFSIsErased(unit, sizeof(unit)) == false) break;
        }
        /* No, it is unreadable, or programmed already by an interrupted reclaim */
        if (n < 2u) continue;
        memset(unit, 0, sizeof(unit));
        if (_SSFFSProgramVerify(ctx, at, unit, sizeof(unit))) continue;
        /* It failed, or its check did not read. Is the flash silent? */
        if (_SSFFSAnswering(ctx, sectorCount) == SSF_FS_NO_SECTOR) return false;
        /* Is the unit bad, and not marked after all? The other one is still programmed */
        if ((SSF_FS_PORT_READ(ctx, at, unit, sizeof(unit)) == false) ||
            _SSFFSIsErased(unit, sizeof(unit))) isOK = false;
    }
    return isOK;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if sector i (erased first if isErase) got a new header; false on a failure.      */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFFSFormatSector(void *ctx, uint16_t i, uint16_t sectorCount, uint32_t generation,
                               uint32_t maxEraseCount, const uint8_t *recKeyOpt,
                               const uint8_t *kcvOpt, const uint8_t *saltOpt, bool isErase)
{
    SSFFSHeader_t hdr;
    uint32_t eraseCount = maxEraseCount;

    SSF_REQUIRE((sectorCount >= SSF_FS_MIN_SECTORS) && (sectorCount <= SSF_FS_MAX_SECTORS));
    SSF_REQUIRE(i < sectorCount);
    SSF_REQUIRE(((kcvOpt == NULL) == (saltOpt == NULL)) &&
                ((kcvOpt == NULL) == (recKeyOpt == NULL)));

    /* Does the sector have a valid header to keep its own erase count from? */
    if (_SSFFSReadHeader(ctx, i, &hdr)) eraseCount = hdr.eraseCount;
    /* Is the sector erased first? */
    if (isErase)
    {
        /* Yes, count the erase */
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
    /* Is the volume encrypted? */
    if (kcvOpt != NULL)
    {
        /* Yes, the header carries the key check value and salt */
        hdr.flags = SSF_FS_HEADER_FLAG_ENCRYPTED;
        memcpy(hdr.kcv, kcvOpt, SSF_FS_KCV_SIZE);
        memcpy(hdr.salt, saltOpt, SSF_FS_SALT_SIZE);
    }
    return _SSFFSProgramHeaders(ctx, i, &hdr, recKeyOpt);
}

/* --------------------------------------------------------------------------------------------- */
/* Asserts the port instance matches this build's geometry and holds sectorCount sectors.        */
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
    (void)ctxOpt;
    (void)sectorCount;
#endif /* SSF_FS_ENABLE_STORAGE_SIM */
}

/* --------------------------------------------------------------------------------------------- */
/* Reads the newest generation and highest erase count; false if the flash stops answering.      */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFFSFormatScan(void *ctxOpt, uint16_t sectorCount, SSFFSHeader_t *hdr,
                             uint32_t *maxGenOut, uint32_t *maxEraseOut)
{
    /* A generation missed in a short outage would be given again: the old files would be back */
    uint8_t buf[SSF_FS_HEADER_SIZE];
    uint16_t i;
    uint8_t readErrs;
    uint8_t n;
    uint8_t c;

    SSF_REQUIRE((hdr != NULL) && (maxGenOut != NULL) && (maxEraseOut != NULL));

    *maxGenOut = 0;
    *maxEraseOut = 0;
    for (i = 0; i < sectorCount; i++)
    {
        for (n = 0; n < 2u; n++)
        {
            /* Does sector i have a valid header? */
            if (_SSFFSReadAnyHeader(ctxOpt, NULL, i, hdr, &readErrs))
            {
                /* Yes, track the newest generation and highest erase count of this version */
                if (hdr->version != SSF_FS_FORMAT_VERSION) break;
                if (hdr->generation > *maxGenOut) *maxGenOut = hdr->generation;
                if (hdr->eraseCount > *maxEraseOut) *maxEraseOut = hdr->eraseCount;
                /* Mount takes the copy that is authentic, which a forged one may hide here */
                for (c = 0; c < 2u; c++)
                {
                    /* Is this copy good, of this version, and newer? */
                    if (SSF_FS_PORT_READ(ctxOpt, SSF_FS_SECTOR_OFFSET(i) +
                                         SSF_FS_HEADER_COPY_OFFSET(c), buf, sizeof(buf)) &&
                        _SSFFSHeaderDecode(buf, sizeof(buf), hdr) &&
                        (hdr->version == SSF_FS_FORMAT_VERSION) &&
                        (hdr->generation > *maxGenOut)) *maxGenOut = hdr->generation;
                }
                break;
            }
            /* No, did both copies read? */
            if (readErrs == 0u) break;
            /* No, does any sector read now? Then this one is read again, and bad if it fails */
            if (_SSFFSAnswering(ctxOpt, sectorCount) == SSF_FS_NO_SECTOR) return false;
        }
    }
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns the pass, 0 to 4, in which Format may erase sector i.                                 */
/* --------------------------------------------------------------------------------------------- */
static uint8_t _SSFFSFormatRank(void *ctxOpt, uint16_t i, uint32_t maxGen)
{
    /* Those with a header go last: a cut must not erase the last, nor bring an old volume back */
    SSFFSHeader_t hdr;
    bool hasHeader;

    SSF_REQUIRE(i < SSF_FS_MAX_SECTORS);

    hasHeader = _SSFFSReadAnyHeader(ctxOpt, NULL, i, &hdr, NULL);
    if (_SSFFSSectorHasFiles(ctxOpt, i, maxGen)) return hasHeader ? 4u : 3u;
    if (hasHeader == false) return 0;
    return (hdr.generation == maxGen) ? 2u : 1u;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns the number of the volume's sectors that have a header (Format).                       */
/* --------------------------------------------------------------------------------------------- */
static uint16_t _SSFFSFormatHeaders(void *ctxOpt, uint16_t sectorCount)
{
    SSFFSHeader_t hdr;
    uint16_t headers = 0;
    uint16_t i;

    SSF_REQUIRE(sectorCount <= SSF_FS_MAX_SECTORS);

    for (i = 0; i < sectorCount; i++)
    { if (_SSFFSReadAnyHeader(ctxOpt, NULL, i, &hdr, NULL)) headers++; }
    return headers;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if Format may try another sector after sector i failed.                          */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFFSFormatMayGoOn(void *ctxOpt, uint16_t sectorCount, uint16_t i, uint32_t maxGen,
                                bool isHeld)
{
    /* isHeld: the old volume has not ended, and had files in sector i */
    SSF_REQUIRE(i < sectorCount);

    /* Does no header read? The flash does not answer, and more erases could empty it */
    if (_SSFFSAnswering(ctxOpt, sectorCount) == SSF_FS_NO_SECTOR) return false;
    /* No files of the old volume may go from a second sector in one call */
    return (isHeld == false) || (_SSFFSFormatRank(ctxOpt, i, maxGen) == 4u);
}

/* --------------------------------------------------------------------------------------------- */
/* Erases the sectors with a header that would tie with generation newGen, now or later.         */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSFormatLeftovers(void *ctxOpt, uint16_t sectorCount, uint32_t newGen)
{
    /* An earlier Format was cut in it. A failed erase is ignored: Format goes on past the sector */
    SSFFSHeader_t hdr;
    uint16_t i;

    SSF_REQUIRE(sectorCount <= SSF_FS_MAX_SECTORS);

    for (i = 0; i < sectorCount; i++)
    {
        /* Does the sector have a header? */
        if (_SSFFSReadAnyHeader(ctxOpt, NULL, i, &hdr, NULL))
        {
            /* Yes, is it one the scan read bad, which would tie with the new volume's? */
            if ((hdr.version != SSF_FS_FORMAT_VERSION) || (hdr.generation < newGen)) continue;
        }
        /* No, can none of an older volume come back? */
        else if (_SSFFSMayHeaderReturn(ctxOpt, i, newGen, false) == false) continue;
        (void)_SSFFSEraseVerify(ctxOpt, i);
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Writes new headers to the volume's sectors (Format); returns OK or why it stopped.            */
/* --------------------------------------------------------------------------------------------- */
static SSFFSOutcome_t _SSFFSFormatSectors(void *ctxOpt, uint16_t sectorCount,
                                          const uint8_t *recKeyOpt, const uint8_t *kcvOpt,
                                          const uint8_t *saltOpt)
{
    SSFFSHeader_t hdr;
    uint32_t maxGen;
    uint32_t maxEraseCount;
    uint32_t newGen;
    uint16_t empties = 0;
    uint16_t headers;
    uint16_t i;
    uint8_t pass;
    bool hasHeader;
    bool isDone[SSF_FS_MAX_SECTORS];

    SSF_REQUIRE((sectorCount >= SSF_FS_MIN_SECTORS) && (sectorCount <= SSF_FS_MAX_SECTORS));

    /* Pass 1, reads only. Does the flash not answer? */
    if (_SSFFSFormatScan(ctxOpt, sectorCount, &hdr, &maxGen, &maxEraseCount) == false)
    {
        /* Yes, an erase now could land on a volume */
        return SSF_FS_OUTCOME_DEVICE;
    }
    /* Are the generations exhausted? */
    if (maxGen == 0xfffffffful)
    {
        /* Yes, no newer generation can be written */
        return SSF_FS_OUTCOME_MISMATCH;
    }
    newGen = maxGen + 1u;

    _SSFFSFormatLeftovers(ctxOpt, sectorCount, newGen);

    /* Pass 2: sectors that read blank twice get a header, no erase; the first ends the old one */
    for (i = 0; i < sectorCount; i++)
    {
        isDone[i] = (_SSFFSReadAnyHeader(ctxOpt, NULL, i, &hdr, NULL) == false) &&
                    _SSFFSIsSectorBlank(ctxOpt, SSF_FS_SECTOR_OFFSET(i)) &&
                    _SSFFSIsSectorBlank(ctxOpt, SSF_FS_SECTOR_OFFSET(i));
        if (isDone[i] == false) continue;
        /* Did the sector get its header? */
        if (_SSFFSFormatSector(ctxOpt, i, sectorCount, newGen, maxEraseCount, recKeyOpt, kcvOpt,
                               saltOpt, false)) empties++;
        else
        {
            /* No, pass 3 may erase it, if the flash still answers */
            isDone[i] = false;
            if (_SSFFSFormatMayGoOn(ctxOpt, sectorCount, i, maxGen, false) == false)
            { return SSF_FS_OUTCOME_DEVICE; }
        }
    }

    /* Pass 3: erase by rank until two sectors are empty; the only header waits for another one */
    headers = _SSFFSFormatHeaders(ctxOpt, sectorCount);
    for (pass = 0; (pass < 5u) && (empties < 2u); pass++)
    {
        for (i = 0; (i < sectorCount) && (empties < 2u); i++)
        {
            /* Does the sector already have a new header, or did it fail? */
            if (isDone[i]) continue;
            hasHeader = _SSFFSReadAnyHeader(ctxOpt, NULL, i, &hdr, NULL);
            /* Is there no header because the flash does not answer? Then nothing is erased */
            if (hasHeader == false)
            {
                if (_SSFFSAnswering(ctxOpt, sectorCount) == SSF_FS_NO_SECTOR)
                { return SSF_FS_OUTCOME_DEVICE; }
                hasHeader = _SSFFSReadAnyHeader(ctxOpt, NULL, i, &hdr, NULL);
            }
            /* Are other sectors taken first? */
            if ((hasHeader && (headers == 1u)) || (_SSFFSFormatRank(ctxOpt, i, maxGen) > pass))
            { continue; }
            /* Is it the old volume's, with no file, and the old volume not ended yet? */
            if ((empties == 0u) && (pass == 2u))
            {
                /* Yes, marked obsolete first: a cut erase may leave its header reading good */
                (void)_SSFFSProgramObsolete(ctxOpt, sectorCount, i);
            }
            /* Did the sector get its header? If not, one bad sector must not end every Format */
            if (_SSFFSFormatSector(ctxOpt, i, sectorCount, newGen, maxEraseCount, recKeyOpt,
                                   kcvOpt, saltOpt, true)) empties++;
            else if (_SSFFSFormatMayGoOn(ctxOpt, sectorCount, i, maxGen,
                                         (empties == 0u) && (pass == 4u)) == false)
            { return SSF_FS_OUTCOME_DEVICE; }
            isDone[i] = true;
            headers = _SSFFSFormatHeaders(ctxOpt, sectorCount);
        }
    }
    /* Do too few sectors work? */
    if (empties < 2u) return SSF_FS_OUTCOME_DEVICE;

    /* The same for one that does not read: it may be the old volume's, so it goes last */
    for (i = 0; i < sectorCount; i++)
    {
        for (pass = 0; pass < 2u; pass++)
        {
            /* Does the sector have a header now, or can none of an older volume come back? */
            if (_SSFFSReadAnyHeader(ctxOpt, NULL, i, &hdr, NULL) ||
                (_SSFFSMayHeaderReturn(ctxOpt, i, newGen, true) == false)) break;
            /* No, does any sector read now? If not this one may have the new header */
            if (_SSFFSAnswering(ctxOpt, sectorCount) == SSF_FS_NO_SECTOR)
            { return SSF_FS_OUTCOME_DEVICE; }
        }
        /* Is it so twice, with the flash answering in between? */
        if (pass == 2u) (void)_SSFFSEraseVerify(ctxOpt, i);
    }
    return SSF_FS_OUTCOME_OK;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if the volume was formatted, else false with the reason in *outcomeOutOpt.       */
/* --------------------------------------------------------------------------------------------- */
bool SSFFSFormat(void *ctxOpt, uint16_t sectorCount, const uint8_t *keyOpt, size_t keyLen,
                 const uint8_t *saltOpt, SSFFSOutcome_t *outcomeOutOpt)
{
    SSFFSOutcome_t outcome;
#if SSF_FS_ENABLE_ENCRYPTION == 1
    uint8_t recKey[SSF_FS_REC_KEY_SIZE];
    uint8_t kcv[SSF_FS_KCV_SIZE];
#endif

    SSF_REQUIRE((sectorCount >= SSF_FS_MIN_SECTORS) && (sectorCount <= SSF_FS_MAX_SECTORS));
    SSF_REQUIRE(_SSFFSIsKeyValid(keyOpt, keyLen));
    SSF_REQUIRE((keyOpt == NULL) == (saltOpt == NULL));
    _SSFFSRequirePortGeometry(ctxOpt, sectorCount);

#if SSF_FS_ENABLE_ENCRYPTION == 1
    /* Is a key given? */
    if (keyOpt != NULL)
    {
        /* Yes, every header carries the salt, the key check value and a tag */
        _SSFFSDeriveKeys(keyOpt, saltOpt, NULL, recKey, kcv);
        outcome = _SSFFSFormatSectors(ctxOpt, sectorCount, recKey, kcv, saltOpt);
        SSFCryptSecureZero(recKey, sizeof(recKey));
        SSF_FS_WIPE_STACK(true);
    }
    else
#endif
    { outcome = _SSFFSFormatSectors(ctxOpt, sectorCount, NULL, NULL, NULL); }
    _SSFFSSetOutcome(outcomeOutOpt, outcome);
    return (outcome == SSF_FS_OUTCOME_OK);
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if the data of slot k lies above the slot table through k; tombstones have none. */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFFSIsDataPlaced(const SSFFSSlot_t *slot, uint16_t k)
{
    SSF_REQUIRE(slot != NULL);

    return (slot->flags & SSF_FS_SLOT_FLAG_TOMBSTONE) ||
           (slot->offset >= (SSF_FS_HEADER_REGION + (((uint32_t)k + 1u) * SSF_FS_SLOT_REGION)));
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if status, a slot's status unit, marks it void: it never counts again.           */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFFSIsVoid(const uint8_t *status)
{
    uint32_t cleared = 0;
    size_t j;
    uint8_t b;

    SSF_REQUIRE(status != NULL);

    for (j = 0; j < SSF_FS_PROGRAM_UNIT; j++)
    { for (b = (uint8_t)~status[j]; b != 0; b &= (uint8_t)(b - 1u)) cleared++; }
    return cleared >= SSF_FS_VOID_MIN_BITS;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if slot k of sector i is marked void.                                            */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFFSIsSlotVoid(SSFFSVol_t *vol, uint16_t i, uint16_t k)
{
    /* A status unit that does not read marks nothing: one bad unit must not cost the slot */
    uint8_t status[SSF_FS_PROGRAM_UNIT];

    SSF_REQUIRE(vol != NULL);

    return _SSFFSRead(vol, SSF_FS_STATUS_OFFSET(i, k), status, sizeof(status)) &&
           _SSFFSIsVoid(status);
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if the slot at buf, slot k of sector i, decodes to slotOut and is authentic.     */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFFSIsSlotGood(const SSFFSVol_t *vol, uint16_t i, uint16_t k, const uint8_t *buf,
                             SSFFSSlot_t *slotOut)
{
    /* The tag is checked only where Mount could not verify every slot: one may read right now */
    SSF_REQUIRE(vol != NULL);

    return _SSFFSSlotDecode(buf, SSF_FS_SLOT_SIZE, slotOut) &&
           (((vol->sector[i].marks & SSF_FS_MARK_PROVEN) != 0) ||
            _SSFFSIsSlotAuthentic(vol, i, k, buf));
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if slot k of sector i reads as a valid slot, not void, decoded to slot.          */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFFSReadSlot(SSFFSVol_t *vol, uint16_t i, uint16_t k, SSFFSSlot_t *slotOut)
{
    uint8_t buf[SSF_FS_SLOT_SIZE];

    SSF_REQUIRE(vol != NULL);
    SSF_REQUIRE(slotOut != NULL);

    /* Does the slot read good? If not it is read once more: one wrong read must not hide a file */
    if (_SSFFSRead(vol, SSF_FS_SLOT_OFFSET(i, k), buf, sizeof(buf)) &&
        _SSFFSIsSlotGood(vol, i, k, buf, slotOut))
    { return _SSFFSIsDataPlaced(slotOut, k) && (_SSFFSIsSlotVoid(vol, i, k) == false); }
    if (_SSFFSRead(vol, SSF_FS_SLOT_OFFSET(i, k), buf, sizeof(buf)) == false) return false;
    return _SSFFSIsSlotGood(vol, i, k, buf, slotOut) && _SSFFSIsDataPlaced(slotOut, k) &&
           (_SSFFSIsSlotVoid(vol, i, k) == false);
}

/* --------------------------------------------------------------------------------------------- */
/* Returns crc continued over the length data bytes at offset in sector i, false if unreadable.  */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFFSCRCData(SSFFSVol_t *vol, uint16_t i, uint32_t offset, uint32_t length,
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
        if (_SSFFSRead(vol, SSF_FS_SECTOR_OFFSET(i) + offset + done, work, chunk) == false)
        { return false; }
        *crcInOut = SSFCRC32(work, (uint32_t)chunk, *crcInOut);
    }
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if the data of slot, in sector i, matches its CRC in one of two reads.           */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFFSIsExtentGood(SSFFSVol_t *vol, uint16_t i, const SSFFSSlot_t *slot)
{
    /* One wrong read must not hide a file */
    uint32_t crc = SSF_CRC32_INITIAL;

    SSF_REQUIRE(vol != NULL);
    SSF_REQUIRE(slot != NULL);

    /* Do the bytes read, with the CRC their slot names? */
    if (_SSFFSCRCData(vol, i, slot->offset, slot->length, &crc) && (crc == slot->extCRC))
    { return true; }
    crc = SSF_CRC32_INITIAL;
    return _SSFFSCRCData(vol, i, slot->offset, slot->length, &crc) && (crc == slot->extCRC);
}

/* --------------------------------------------------------------------------------------------- */
/* Remembers slot k of sector i as lost: the next change voids it, however it reads by then.     */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSNoteLost(SSFFSVol_t *vol, uint16_t i, uint16_t k)
{
    uint8_t n;

    SSF_REQUIRE(vol != NULL);
    SSF_REQUIRE(i < vol->sectorCount);

    vol->isLostOwed = true;
    for (n = 0; n < vol->lostCount; n++)
    { if ((vol->lost[n].sector == i) && (vol->lost[n].slot == k)) return; }
    /* Is there no place? Mount keeps its first ones; a change has voided them before it goes on */
    if (n == SSF_FS_LOST_KEPT)
    {
        if (vol->magic != SSF_FS_INIT_MAGIC) return;
        n--;
    }
    else vol->lostCount++;
    vol->lost[n].sector = i;
    vol->lost[n].slot = k;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if slot k of sector i, just read bad, reads good after all in Mount.             */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFFSMountReadAgain(SSFFSVol_t *vol, uint16_t i, uint16_t k, SSFFSSlot_t *slotOut)
{
    /* The layout found it good: a weak bit that turns within Mount must not leave it unnoted */
    SSF_REQUIRE((vol != NULL) && (slotOut != NULL));

    /* Is the volume mounted, or is the slot void? */
    if ((vol->magic == SSF_FS_INIT_MAGIC) || _SSFFSIsSlotVoid(vol, i, k)) return false;
    if (_SSFFSReadSlot(vol, i, k, slotOut)) return true;
    _SSFFSNoteLost(vol, i, k);
    return false;
}

/* --------------------------------------------------------------------------------------------- */
/* Advances (*iInOut, *kInOut) to the next valid slot of a data sector; false when none remain.  */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFFSNextSlot(SSFFSVol_t *vol, uint16_t *iInOut, uint16_t *kInOut,
                           bool *isFirstInOut, SSFFSSlot_t *slotOut)
{
    SSF_REQUIRE(vol != NULL);
    SSF_REQUIRE((iInOut != NULL) && (kInOut != NULL) && (isFirstInOut != NULL) &&
                (slotOut != NULL));

    /* Is this the first call? */
    if (*isFirstInOut) *isFirstInOut = false;
    else (*kInOut)++;
    while (*iInOut < vol->sectorCount)
    {
        /* Is it a data sector? */
        if (vol->sector[*iInOut].state == SSF_FS_SECTOR_DATA)
        {
            /* Yes, try its remaining slots */
            while (*kInOut < vol->sector[*iInOut].slotCount)
            {
                if (_SSFFSReadSlot(vol, *iInOut, *kInOut, slotOut) ||
                    _SSFFSMountReadAgain(vol, *iInOut, *kInOut, slotOut))
                {
                    /* Did it read bad when Mount set the next sequence, which must be above it? */
                    if ((slotOut->sequence >= vol->nextSequence) &&
                        (slotOut->sequence < SSF_FS_SEQ_CEILING))
                    { vol->nextSequence = slotOut->sequence + 1u; }
                    return true;
                }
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
        /* Is entry e in use with this name? */
        if ((vol->entry[e].flags & SSF_FS_ENTRY_IN_USE) &&
            (strcmp(vol->entry[e].name, nameStr) == 0)) return (int16_t)e;
    }
    return -1;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns the unit-aligned offset of the lowest used or unreadable byte in [start, bottom).     */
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
        /* Is the chunk unreadable? */
        if (_SSFFSRead(vol, SSF_FS_SECTOR_OFFSET(i) + pos, work, chunk) == false)
        {
            /* Yes, find its first unreadable or programmed unit */
            for (j = 0; j < chunk; j += SSF_FS_PROGRAM_UNIT)
            {
                if (_SSFFSRead(vol, SSF_FS_SECTOR_OFFSET(i) + pos + (uint32_t)j, work,
                               SSF_FS_PROGRAM_UNIT) == false) return pos + (uint32_t)j;
                if (_SSFFSIsErased(work, SSF_FS_PROGRAM_UNIT) == false)
                { return pos + (uint32_t)j; }
            }
            return pos;
        }
        for (j = 0; j < chunk; j++)
        {
            /* Is byte j programmed? */
            if (work[j] != 0xffu)
            {
                /* Yes, return the start of its program unit */
                return (pos + (uint32_t)j) - ((pos + (uint32_t)j) % SSF_FS_PROGRAM_UNIT);
            }
        }
    }
    return bottom;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if len bytes of the volume at offset all read 0xFF.                              */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFFSCheckErased(SSFFSVol_t *vol, uint32_t offset, uint32_t len)
{
    uint8_t work[SSF_FS_WORK_BUF_SIZE];
    uint32_t done;
    uint32_t chunk;

    SSF_REQUIRE(vol != NULL);

    for (done = 0; done < len; done += chunk)
    {
        chunk = SSF_MIN(len - done, (uint32_t)sizeof(work));
        if (_SSFFSRead(vol, offset + done, work, chunk) == false) return false;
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

    SSF_REQUIRE(vol != NULL);
    SSF_REQUIRE(i < vol->sectorCount);

    /* Does either header copy not read? */
    if ((_SSFFSRead(vol, SSF_FS_SECTOR_OFFSET(i), a, sizeof(a)) == false) ||
        (_SSFFSRead(vol, SSF_FS_SECTOR_OFFSET(i) + SSF_FS_HEADER_COPY_OFFSET(1), b,
                    sizeof(b)) == false)) return false;
    return (memcmp(a, b, sizeof(a)) == 0);
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if sector i holds only two header copies that differ: a cut header program.      */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFFSIsHeaderCut(SSFFSVol_t *vol, uint16_t i)
{
    /* A file put there would hang on one copy */
    SSF_REQUIRE(vol != NULL);
    SSF_REQUIRE(i < vol->sectorCount);

    if (_SSFFSCheckHeaderCopies(vol, i)) return false;
    /* A sector that may hold a record, or does not read, is kept */
    return _SSFFSCheckErased(vol, SSF_FS_SECTOR_OFFSET(i) + SSF_FS_HEADER_REGION,
                             SSF_FS_SECTOR_SIZE - SSF_FS_HEADER_REGION);
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if hdr, read from sector i, fits this build and vol.                             */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFFSIsHeaderFit(const SSFFSVol_t *vol, uint16_t i, const SSFFSHeader_t *hdr)
{
    SSF_REQUIRE((vol != NULL) && (hdr != NULL));

    return ((hdr->flags & (uint8_t)((~SSF_FS_HEADER_FLAG_ENCRYPTED) & 0xFFu)) == 0) &&
           (hdr->programUnit == SSF_FS_PROGRAM_UNIT) && (hdr->sectorSize == SSF_FS_SECTOR_SIZE) &&
           (hdr->nameMaxLen == SSF_FS_NAME_MAX_LEN) && (hdr->sectorCount == vol->sectorCount) &&
           (hdr->sectorIndex == i) && (hdr->maxFileSize <= SSF_FS_MAX_FILE_SIZE);
}

#if SSF_FS_ENABLE_ENCRYPTION == 1
/* What a sector's header is under a key, the more telling of two copies last */
#define SSF_FS_HDR_NONE (0u)           /* No copy decodes */
#define SSF_FS_HDR_FORGED (1u)         /* This key's check value, but not its tag */
#define SSF_FS_HDR_OTHER (2u)          /* Another key's, or an unencrypted volume's */
#define SSF_FS_HDR_VERSION (3u)        /* Another format version */
#define SSF_FS_HDR_MISMATCH (4u)       /* Authentic, but for another build, count or sector */
#define SSF_FS_HDR_OURS (5u)           /* Authentic */

/* --------------------------------------------------------------------------------------------- */
/* Returns what the header at buf of sector i, decoded to hdr, is under key.                     */
/* --------------------------------------------------------------------------------------------- */
static uint8_t _SSFFSMountJudge(SSFFSVol_t *vol, const uint8_t *key, uint16_t i,
                                const uint8_t *buf, const SSFFSHeader_t *hdr,
                                bool *isDerivedInOut)
{
    uint8_t tag[SSF_FS_TAG_SIZE];

    SSF_REQUIRE((vol != NULL) && (key != NULL) && (buf != NULL) && (hdr != NULL));
    SSF_REQUIRE(isDerivedInOut != NULL);

    if (hdr->version != SSF_FS_FORMAT_VERSION) return SSF_FS_HDR_VERSION;
    if ((hdr->flags & SSF_FS_HEADER_FLAG_ENCRYPTED) == 0) return SSF_FS_HDR_OTHER;
    /* Are the keys of this header's salt not in vol? */
    if ((*isDerivedInOut == false) || (memcmp(vol->salt, hdr->salt, SSF_FS_SALT_SIZE) != 0))
    {
        /* Yes, derive them, once per run of headers with the same salt */
        memcpy(vol->salt, hdr->salt, SSF_FS_SALT_SIZE);
        _SSFFSDeriveKeys(key, vol->salt, NULL, vol->recKey, vol->kcv);
        *isDerivedInOut = true;
    }
    if (SSFCryptCTMemEq(hdr->kcv, vol->kcv, SSF_FS_KCV_SIZE) == false) return SSF_FS_HDR_OTHER;
    _SSFFSHeaderTag(vol->recKey, buf, tag);
    if (_SSFFSIsTagGood(tag, &buf[SSF_FS_HEADER_TAG_AT]) == false) return SSF_FS_HDR_FORGED;
    return _SSFFSIsHeaderFit(vol, i, hdr) ? SSF_FS_HDR_OURS : SSF_FS_HDR_MISMATCH;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns what sector i's header is under key: the copy that is ours, else the more telling.    */
/* --------------------------------------------------------------------------------------------- */
static uint8_t _SSFFSMountJudgeSector(SSFFSVol_t *vol, const uint8_t *key, uint16_t i,
                                      SSFFSHeader_t *hdrOut, bool *isDerivedInOut)
{
    uint8_t buf[SSF_FS_HEADER_SIZE];
    SSFFSHeader_t hdr;
    uint8_t best = SSF_FS_HDR_NONE;
    uint8_t is;
    uint8_t pass;
    uint8_t c;
    bool isReadErr;

    SSF_REQUIRE((vol != NULL) && (hdrOut != NULL));

    memset(hdrOut, 0, sizeof(SSFFSHeader_t));
    if (vol->readGuard == SSF_FS_GUARD_SILENT) return SSF_FS_HDR_NONE;
    for (pass = 0; pass < 2u; pass++)
    {
        isReadErr = false;
        for (c = 0; c < 2u; c++)
        {
            /* Did this copy fail to read? */
            if (SSF_FS_PORT_READ(vol->ctx, SSF_FS_SECTOR_OFFSET(i) + SSF_FS_HEADER_COPY_OFFSET(c),
                                 buf, sizeof(buf)) == false)
            {
                isReadErr = true;
                continue;
            }
            if (_SSFFSHeaderDecode(buf, sizeof(buf), &hdr) == false) continue;
            is = _SSFFSMountJudge(vol, key, i, buf, &hdr, isDerivedInOut);
            if (is <= best) continue;
            best = is;
            memcpy(hdrOut, &hdr, sizeof(hdr));
            if (best == SSF_FS_HDR_OURS) return best;
        }
        /* Is there no reason to read again, or no use? */
        if (isReadErr ? (_SSFFSIsReadWorthwhile(vol) == false) : (best != SSF_FS_HDR_NONE)) break;
    }
    return best;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns OK with the volume's newest header and keys in vol, or why it cannot mount.           */
/* --------------------------------------------------------------------------------------------- */
static SSF_NOINLINE SSFFSOutcome_t _SSFFSMountFindHead(SSFFSVol_t *vol, const uint8_t *key,
                                                       uint32_t *genOut, uint32_t *maxEraseOut)
{
    /* Not inlined, for the stack */
    SSFFSHeader_t hdr;
    uint8_t salt[SSF_FS_SALT_SIZE];
    uint32_t newest[SSF_FS_HDR_OURS + 1u];
    bool isSeen[SSF_FS_HDR_OURS + 1u];
    uint16_t i;
    uint8_t is;
    bool isDerived = false;

    SSF_REQUIRE((vol != NULL) && (key != NULL) && (genOut != NULL) && (maxEraseOut != NULL));

    memset(salt, 0, sizeof(salt));
    memset(newest, 0, sizeof(newest));
    memset(isSeen, 0, sizeof(isSeen));
    for (i = 0; i < vol->sectorCount; i++)
    {
        is = _SSFFSMountJudgeSector(vol, key, i, &hdr, &isDerived);
        if (is == SSF_FS_HDR_NONE) continue;
        /* Is it the newest of ours so far? */
        if ((is == SSF_FS_HDR_OURS) && ((isSeen[is] == false) || (hdr.generation > newest[is])))
        { memcpy(salt, hdr.salt, sizeof(salt)); }
        isSeen[is] = true;
        if (hdr.generation > newest[is]) newest[is] = hdr.generation;
        if (is != SSF_FS_HDR_OURS) continue;
        vol->sector[i].eraseCount = hdr.eraseCount;
        vol->sector[i].state = SSF_FS_SECTOR_NEEDS_ERASE;
        if (hdr.eraseCount > *maxEraseOut) *maxEraseOut = hdr.eraseCount;
    }
    if (isSeen[SSF_FS_HDR_VERSION]) return SSF_FS_OUTCOME_MISMATCH;
    /* Is another key's or an unencrypted volume newer? Mounting an older one would erase it */
    if (isSeen[SSF_FS_HDR_OTHER] &&
        ((isSeen[SSF_FS_HDR_OURS] == false) ||
         (newest[SSF_FS_HDR_OTHER] > newest[SSF_FS_HDR_OURS])) &&
        ((isSeen[SSF_FS_HDR_MISMATCH] == false) ||
         (newest[SSF_FS_HDR_OTHER] > newest[SSF_FS_HDR_MISMATCH]))) return SSF_FS_OUTCOME_KEY;
    /* Is a volume of another build newer? */
    if (isSeen[SSF_FS_HDR_MISMATCH] &&
        ((isSeen[SSF_FS_HDR_OURS] == false) ||
         (newest[SSF_FS_HDR_MISMATCH] > newest[SSF_FS_HDR_OURS]))) return SSF_FS_OUTCOME_MISMATCH;
    if (isSeen[SSF_FS_HDR_OURS] == false)
    { return isSeen[SSF_FS_HDR_FORGED] ? SSF_FS_OUTCOME_KEY : SSF_FS_OUTCOME_NOT_FORMATTED; }
    *genOut = newest[SSF_FS_HDR_OURS];
    memcpy(vol->salt, salt, SSF_FS_SALT_SIZE);
    _SSFFSDeriveKeys(key, vol->salt, vol->sivKey, vol->recKey, vol->kcv);
    return SSF_FS_OUTCOME_OK;
}
#endif /* SSF_FS_ENABLE_ENCRYPTION */

/* --------------------------------------------------------------------------------------------- */
/* Classifies every sector; returns OK or why the volume cannot mount (not inlined: stack).      */
/* --------------------------------------------------------------------------------------------- */
static SSF_NOINLINE SSFFSOutcome_t _SSFFSMountSectors(SSFFSVol_t *vol, const uint8_t *keyOpt)
{
    SSFFSHeader_t hdr;
    SSFFSSector_t *sec;
    uint32_t gen = 0;
    uint32_t maxErase = 0;
    bool isAny = false;
    bool isFirstSeen = false;
    bool isEnc = false;
#if SSF_FS_ENABLE_ENCRYPTION == 1
    SSFFSOutcome_t outcome;
#endif
    uint16_t i;

    SSF_REQUIRE(vol != NULL);

#if SSF_FS_ENABLE_ENCRYPTION == 1
    /* Is a key given? */
    if (keyOpt != NULL)
    {
        /* Yes, only authentic headers count, here and from now on */
        outcome = _SSFFSMountFindHead(vol, keyOpt, &gen, &maxErase);
        if (outcome != SSF_FS_OUTCOME_OK) return outcome;
        vol->encrypted = true;
        isAny = true;
    }
#endif
    /* Newest generation and highest erase count; any foreign format version is a mismatch */
    for (i = 0; (i < vol->sectorCount) && (vol->encrypted == false); i++)
    {
        if (_SSFFSMountReadHeader(vol, i, &hdr) == false) continue;
        /* Is it a foreign format version? */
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
        /* Is its erase count not known already? */
        if (sec->state != SSF_FS_SECTOR_NEEDS_ERASE) sec->eraseCount = maxErase;
        sec->state = SSF_FS_SECTOR_NEEDS_ERASE;
        /* Does no header copy decode? */
        if (_SSFFSMountReadHeader(vol, i, &hdr) == false)
        {
            /* Yes, a cut or decay left it: erased before use, before a change if it may return */
            sec->marks = SSF_FS_MARK_NO_HEADER;
            if (_SSFFSMountIsLeftover(vol->ctx, i, gen)) sec->marks |= SSF_FS_MARK_LEFTOVER;
            continue;
        }
        sec->eraseCount = hdr.eraseCount;
        /* Is it of another volume? */
        if (hdr.generation != gen)
        {
            /* Yes, a newer one that read bad above is a cut Format's: erased before a change */
            if (hdr.generation > gen) sec->marks = SSF_FS_MARK_NO_HEADER | SSF_FS_MARK_LEFTOVER;
            continue;
        }

        /* Does a header of the volume's generation differ from this build or Mount? */
        if (_SSFFSIsHeaderFit(vol, i, &hdr) == false) return SSF_FS_OUTCOME_MISMATCH;
        /* Is this the first header? */
        if (isFirstSeen == false)
        {
            /* Yes, it sets the max file size and whether the volume is encrypted */
            vol->maxFileSize = hdr.maxFileSize;
            isEnc = ((hdr.flags & SSF_FS_HEADER_FLAG_ENCRYPTED) != 0);
            isFirstSeen = true;
        }
        /* No, does it differ from the first header? */
        else if ((vol->maxFileSize != hdr.maxFileSize) ||
                 (isEnc != ((hdr.flags & SSF_FS_HEADER_FLAG_ENCRYPTED) != 0)))
        { return SSF_FS_OUTCOME_MISMATCH; }
        /* Is the sector retired (both obsolete units programmed or unreadable)? */
        if (_SSFFSIsObsolete(vol, i)) continue;
        /* Is it empty with a cut header? It is erased and gets both copies before it is used */
        if (_SSFFSIsHeaderCut(vol, i)) continue;
        sec->state = SSF_FS_SECTOR_DATA;
        /* Was its retirement cut? Its erased unit may read programmed at a later Mount */
        if (_SSFFSIsRetiring(vol, i)) sec->marks = SSF_FS_MARK_RETIRING;
    }

    /* Did every header of the newest generation, seen above, read badly here? Nothing is lost */
    if (isFirstSeen == false) return SSF_FS_OUTCOME_DEVICE;
    /* Does key presence differ from the volume? */
    if (isEnc != (keyOpt != NULL)) return SSF_FS_OUTCOME_KEY;
    return SSF_FS_OUTCOME_OK;
}

/* --------------------------------------------------------------------------------------------- */
/* Lowers sector i's data bottom by lost slot k; returns false if its data cannot be placed.     */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFFSPlaceLost(SSFFSVol_t *vol, uint16_t i, uint16_t k, uint8_t *body,
                            uint32_t *provenInOut)
{
    /* A single wrong bit is corrected first, or the walk could take file data for a slot */
    SSFFSSlot_t slot;

    SSF_REQUIRE((vol != NULL) && (body != NULL) && (provenInOut != NULL));

    _SSFFSSlotFixBit(body);
    slot.offset = _SSFFSGetU16(&body[12]);
    slot.length = _SSFFSGetU16(&body[14]);
    slot.extCRC = SSF_GETU32LE(&body[16]);
    /* Is it a tombstone or an empty file? */
    if ((slot.offset == 0u) && (slot.length == 0u)) return true;

    /* Does the data not end where the data before it starts, so a field is wrong or erased? */
    if (((slot.offset + SSF_FS_ROUND_UP_PU((uint32_t)slot.length)) != vol->sector[i].dataBottom) ||
        (slot.offset < (SSF_FS_HEADER_REGION + (((uint32_t)k + 1u) * SSF_FS_SLOT_REGION))))
    { return false; }
    vol->sector[i].dataBottom = slot.offset;
    /* Did ssffs write the slot, and is its data there? A forged one must not end the slot walk */
    if (_SSFFSIsSlotAuthentic(vol, i, k, body) && _SSFFSIsExtentGood(vol, i, &slot))
    { *provenInOut = slot.offset; }
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true unless the slot position at pos, all of it below dataBottom, has a written byte. */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFFSMountIsSlotAreaEnd(SSFFSVol_t *vol, uint16_t i, uint32_t pos,
                                     uint32_t dataBottom)
{
    uint8_t buf[SSF_FS_SLOT_PROG_SIZE];

    SSF_REQUIRE(vol != NULL);

    /* Would the next slot reach the data? */
    if ((pos + SSF_FS_SLOT_REGION) > dataBottom) return true;
    /* A cut slot may read erased: a slot after it, written or unreadable, continues the area */
    if (_SSFFSRead(vol, SSF_FS_SECTOR_OFFSET(i) + pos, buf, sizeof(buf)) == false) return false;
    if (_SSFFSIsErased(buf, sizeof(buf)) == false) return false;
    if (_SSFFSRead(vol, SSF_FS_SECTOR_OFFSET(i) + pos + SSF_FS_SLOT_PROG_SIZE, buf,
                   SSF_FS_PROGRAM_UNIT) == false) return false;
    return _SSFFSIsErased(buf, SSF_FS_PROGRAM_UNIT);
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if needs-erase sector i has a header of this generation: marked obsolete.        */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFFSMountIsRetired(SSFFSVol_t *vol, uint16_t i)
{
    /* If a cut left an obsolete unit that later reads erased, its records return */
    SSFFSHeader_t hdr;

    SSF_REQUIRE(vol != NULL);

    return (vol->sector[i].state == SSF_FS_SECTOR_NEEDS_ERASE) &&
           _SSFFSMountReadHeader(vol, i, &hdr) && (hdr.version == SSF_FS_FORMAT_VERSION) &&
           (hdr.generation == vol->generation);
}

/* --------------------------------------------------------------------------------------------- */
/* Sets where data sector i's free gap ends, after its k slots were read.                        */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSMountGap(SSFFSVol_t *vol, uint16_t i, uint16_t k, bool isPlaced, bool isLost)
{
    /* isPlaced: the data of every lost slot is known to lie above dataBottom */
    SSFFSSector_t *sec;
    bool isRetiring;
    bool isUsed;

    SSF_REQUIRE(vol != NULL);
    SSF_REQUIRE(i < vol->sectorCount);

    sec = &vol->sector[i];
    isRetiring = ((sec->marks & SSF_FS_MARK_RETIRING) != 0);
    /* Does it hold nothing, but two looks show bytes that a cut erase may have left? */
    isUsed = (k == 0) &&
             (_SSFFSGapBottom(vol, i, SSF_FS_HEADER_REGION, SSF_FS_SECTOR_SIZE) !=
              SSF_FS_SECTOR_SIZE) &&
             (_SSFFSGapBottom(vol, i, SSF_FS_HEADER_REGION, SSF_FS_SECTOR_SIZE) !=
              SSF_FS_SECTOR_SIZE);
    /* So, or was its retirement cut, or did a unit decay, and does it hold nothing? */
    if (isUsed || (isRetiring && (k == 0)))
    {
        /* Yes, it is erased before it is used */
        sec->marks = 0;
        sec->state = SSF_FS_SECTOR_NEEDS_ERASE;
        sec->dataBottom = SSF_FS_SECTOR_SIZE;
        return;
    }

    /* May a lost slot's data lie in the gap, or may a later Mount find the sector retired? */
    if ((isPlaced == false) || isRetiring)
    {
        /* Yes, leave no room, so nothing is programmed over it; reclaim frees the sector */
        sec->dataBottom = SSF_FS_HEADER_REGION + ((uint32_t)k * SSF_FS_SLOT_REGION);
    }
    /* No, was a slot lost? */
    else if (isLost)
    {
        /* Yes, the gap may not be clean; its lowest used byte bounds it */
        sec->dataBottom = _SSFFSGapBottom(vol, i, SSF_FS_HEADER_REGION +
                                                  ((uint32_t)k * SSF_FS_SLOT_REGION),
                                          sec->dataBottom);
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if the slot at pos in sector i reads erased twice, else gives its body.          */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFFSMountReadSlot(SSFFSVol_t *vol, uint16_t i, uint32_t pos, uint8_t *body,
                                bool *isBodyReadOut)
{
    /* One wrong read of a torn slot's last bit would have it programmed again */
    uint8_t status[SSF_FS_PROGRAM_UNIT];
    bool isStatusRead;
    uint8_t n;

    SSF_REQUIRE(vol != NULL);
    SSF_REQUIRE((body != NULL) && (isBodyReadOut != NULL));

    for (n = 0; n < 2u; n++)
    {
        *isBodyReadOut = _SSFFSRead(vol, SSF_FS_SECTOR_OFFSET(i) + pos, body,
                                    SSF_FS_SLOT_PROG_SIZE);
        isStatusRead = _SSFFSRead(vol, SSF_FS_SECTOR_OFFSET(i) + pos + SSF_FS_SLOT_PROG_SIZE,
                                  status, sizeof(status));
        /* Did a part not read, or does the slot hold anything? */
        if ((*isBodyReadOut == false) || (isStatusRead == false) ||
            (_SSFFSIsErased(body, SSF_FS_SLOT_PROG_SIZE) == false) ||
            (_SSFFSIsErased(status, sizeof(status)) == false)) return false;
    }
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if body, or a second read of it, decodes to slotOut with its data in place.      */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFFSMountDecodeSlot(SSFFSVol_t *vol, uint16_t i, uint16_t k, uint8_t *body,
                                  bool *isBodyReadInOut, SSFFSSlot_t *slotOut)
{
    /* The newest record lost to one wrong read would give later writes sequences below it */
    uint8_t n;

    SSF_REQUIRE(vol != NULL);
    SSF_REQUIRE((body != NULL) && (isBodyReadInOut != NULL) && (slotOut != NULL));

    for (n = 0; n < 2u; n++)
    {
        if (n != 0)
        {
            *isBodyReadInOut = _SSFFSRead(vol, SSF_FS_SLOT_OFFSET(i, k), body,
                                          SSF_FS_SLOT_PROG_SIZE);
        }
        /* Did the body read, and is it a good slot in its place? */
        if (*isBodyReadInOut && _SSFFSIsSlotGood(vol, i, k, body, slotOut) &&
            _SSFFSIsDataPlaced(slotOut, k)) return true;
    }
    return false;
}

/* --------------------------------------------------------------------------------------------- */
/* Finds each data sector's slot count and data bottom, the next sequence and the active sector. */
/* --------------------------------------------------------------------------------------------- */
static SSF_NOINLINE void _SSFFSMountLayout(SSFFSVol_t *vol)
{
    uint8_t body[SSF_FS_SLOT_PROG_SIZE];
    SSFFSSlot_t slot;
    SSFFSSector_t *sec;
    uint64_t maxSeq = 0;
    uint64_t topSeq = 0;
    uint32_t lostSlots = 0;
    uint32_t pos;
    uint32_t proven;
    uint16_t i;
    uint16_t k;
    uint16_t slots;
    uint16_t lostRun;
    bool isBodyRead;
    bool isLost;
    bool isPlaced;
    bool isDoubt;
    bool isData;

    SSF_REQUIRE(vol != NULL);

    vol->activeSector = SSF_FS_NO_SECTOR;
    vol->lostCount = 0;
    for (i = 0; i < vol->sectorCount; i++)
    {
        sec = &vol->sector[i];
        sec->dataBottom = SSF_FS_SECTOR_SIZE;
        isData = (sec->state == SSF_FS_SECTOR_DATA);
        /* Is it a data sector, or one marked obsolete whose sequences stay used? */
        if ((isData == false) && (_SSFFSMountIsRetired(vol, i) == false)) continue;
        proven = SSF_FS_SECTOR_SIZE;
        isLost = false;
        isPlaced = true;
        isDoubt = false;
        slots = 0;
        lostRun = 0;
        for (k = 0; ; k++)
        {
            pos = SSF_FS_HEADER_REGION + ((uint32_t)k * SSF_FS_SLOT_REGION);
            /* Would slot k reach data? What only a lost slot claims may hold slots */
            if ((pos + SSF_FS_SLOT_REGION) > proven) break;
            /* Is the slot fully erased, ending the slot area unless a written slot follows? */
            if (_SSFFSMountReadSlot(vol, i, pos, body, &isBodyRead) &&
                _SSFFSMountIsSlotAreaEnd(vol, i, pos + SSF_FS_SLOT_REGION, proven))
            { break; }

            /* Is the slot torn, decayed, forged, or is its data in the slot table? */
            if (_SSFFSMountDecodeSlot(vol, i, k, body, &isBodyRead, &slot) == false)
            {
                /* Yes, skip it; its position is never reused */
                isLost = true;
                lostSlots++;
                lostRun++;
                /* Did the body not read, or is there no place for the slot? */
                if ((isBodyRead == false) || (_SSFFSPlaceLost(vol, i, k, body, &proven) == false))
                { isPlaced = false; }
                /* May it be data of a lost slot before it, and no slot but for one wrong bit? */
                if (isDoubt &&
                    ((isBodyRead == false) || (_SSFFSIsSlotGood(vol, i, k, body, &slot) == false)))
                { continue; }
                slots = k + 1u;
                /* One already void can never count again: it takes no place */
                if (_SSFFSIsSlotVoid(vol, i, k) == false) _SSFFSNoteLost(vol, i, k);
                /* May its data start at the next slot? */
                isDoubt = (isPlaced == false) ||
                          ((pos + (2u * SSF_FS_SLOT_REGION)) > sec->dataBottom);
                continue;
            }
            lostRun = 0;
            slots = k + 1u;
            /* A good file slot lies above all data; a deletion record does not tell */
            if ((slot.flags & SSF_FS_SLOT_FLAG_TOMBSTONE) == 0) isDoubt = false;
            /* Does its data lie below all data known to be there? */
            if (((slot.flags & SSF_FS_SLOT_FLAG_TOMBSTONE) == 0) && (slot.offset < proven))
            {
                /* Yes, it bounds the gap; a lost slot that claims its space has no data */
                proven = slot.offset;
                sec->dataBottom = proven;
                isPlaced = true;
            }
            /* The newest sequence on flash, an obsolete sector's included */
            if (slot.sequence > topSeq) topSeq = slot.sequence;
            /* Is it the newest slot of a data sector so far? */
            if (isData && (slot.sequence >= maxSeq))
            {
                /* Yes, its sector is the active one */
                maxSeq = slot.sequence;
                vol->activeSector = i;
            }
        }
        /* Do slots lie in space a lost slot claims? Its data is then not where it says */
        if ((SSF_FS_HEADER_REGION + ((uint32_t)k * SSF_FS_SLOT_REGION)) > sec->dataBottom)
        { isPlaced = false; }
        /* What may be a lost slot's data is not marked void: a unit is programmed only once */
        k = slots;
        sec->slotCount = k;
        if (isLost == false) sec->marks |= SSF_FS_MARK_PROVEN;
        /* Was the sector marked obsolete? Its slots stay till its erase, for tombstones */
        if (isData == false)
        {
            sec->dataBottom = SSF_FS_SECTOR_SIZE;
            continue;
        }

        /* Mount looks one slot past an erased one: two or more lost at the end leave no room */
        _SSFFSMountGap(vol, i, k, isPlaced && (lostRun < 2u), isLost);
    }
    /* A lost slot may decode at a later Mount: each may hold a sequence above the newest */
    vol->nextSequence = (topSeq < (SSF_FS_SEQ_CEILING - 1u - (uint64_t)lostSlots)) ?
                        (topSeq + 1u + (uint64_t)lostSlots) : SSF_FS_SEQ_CEILING;
    /* It may hold one higher still if lost slots are gone since, so a change voids it */
    vol->isLostOwed = (lostSlots != 0u);
    /* A cut or decay may have left a tombstone with one copy; reclaim looks */
    vol->isTombOwed = true;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if the candidate is complete (all extents, file CRC, length); sets its length.   */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFFSIsVersionCompleteOnce(SSFFSVol_t *vol, SSFFSVersion_t *ver,
                                        const SSFFSMountScratch_t *scr)
{
    SSFFSSlot_t slot;
    uint32_t crc = SSF_CRC32_INITIAL;
    uint32_t length = 0;
    uint8_t e;

    SSF_REQUIRE(vol != NULL);
    SSF_REQUIRE((ver != NULL) && (scr != NULL));

    if (scr->isBad) return false;
    /* Is any extent missing? */
    if (scr->mask != (uint32_t)((1ull << SSF_FS_VER_EXT_COUNT(ver)) - 1u)) return false;
    for (e = 0; e < SSF_FS_VER_EXT_COUNT(ver); e++)
    {
        if ((_SSFFSReadSlot(vol, ver->ext[e].sector, ver->ext[e].slot, &slot) == false) &&
            (_SSFFSMountReadAgain(vol, ver->ext[e].sector, ver->ext[e].slot, &slot) == false))
        { return false; }
        /* Is it one extent, whose CRC, already checked over the data, is the file CRC? */
        if (SSF_FS_VER_EXT_COUNT(ver) == 1u) crc = slot.extCRC;
        else if (_SSFFSCRCData(vol, ver->ext[e].sector, slot.offset, slot.length, &crc) == false)
        { return false; }
        length += slot.length;
    }
    if (crc != scr->fileCRC) return false;
    /* Is the length out of range? */
    if (length > (SSF_FS_MAX_FILE_SIZE + (vol->encrypted ? SSF_FS_TAG_SIZE : 0u))) return false;
    /* Is an encrypted file shorter than its tag? */
    if (vol->encrypted && (length < SSF_FS_TAG_SIZE)) return false;
    _SSFFSVerSetLength(ver, length);
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if the candidate is complete in one of two checks.                               */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFFSIsVersionComplete(SSFFSVol_t *vol, SSFFSVersion_t *ver,
                                    const SSFFSMountScratch_t *scr)
{
    /* One wrong read must not hide a file */
    SSF_REQUIRE(vol != NULL);
    SSF_REQUIRE((ver != NULL) && (scr != NULL));

    return _SSFFSIsVersionCompleteOnce(vol, ver, scr) ||
           _SSFFSIsVersionCompleteOnce(vol, ver, scr);
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if slot is the relocation source of the copy at loc, or loc is unreadable.       */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFFSIsSourceOf(SSFFSVol_t *vol, const SSFFSSlot_t *slot, const SSFFSLoc_t *loc)
{
    SSFFSSlot_t copy;

    SSF_REQUIRE((vol != NULL) && (slot != NULL) && (loc != NULL));

    /* Is the copy at loc unreadable? */
    if (_SSFFSReadSlot(vol, loc->sector, loc->slot, &copy) == false) return true;
    return (((uint8_t)(copy.flags - slot->flags) & SSF_FS_SLOT_FLAG_GEN_MASK) ==
            SSF_FS_SLOT_FLAG_GEN_ONE);
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if slot, in sector i, is to be used rather than its other copy at loc.           */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFFSIsPreferred(SSFFSVol_t *vol, uint16_t i, const SSFFSSlot_t *slot,
                              const SSFFSLoc_t *loc)
{
    SSF_REQUIRE((vol != NULL) && (slot != NULL) && (loc != NULL));

    /* Is just one of them in a sector whose retirement was cut? Then the other copy is used */
    if (((vol->sector[i].marks ^ vol->sector[loc->sector].marks) & SSF_FS_MARK_RETIRING) != 0)
    { return ((vol->sector[loc->sector].marks & SSF_FS_MARK_RETIRING) != 0); }
    return _SSFFSIsSourceOf(vol, slot, loc);
}

/* --------------------------------------------------------------------------------------------- */
/* Returns the index of the unresolved entry whose version slot may belong to, else -1.          */
/* --------------------------------------------------------------------------------------------- */
static int16_t _SSFFSResolveTarget(SSFFSVol_t *vol, const SSFFSMountScratch_t *scr,
                                   const SSFFSSlot_t *slot)
{
    SSFFSEntry_t *ent;
    int16_t f;

    SSF_REQUIRE((vol != NULL) && (scr != NULL) && (slot != NULL));

    /* Is it a tombstone? */
    if (slot->flags & SSF_FS_SLOT_FLAG_TOMBSTONE) return -1;
    f = _SSFFSFind(vol, slot->name);
    /* Is the name's entry missing, not pending or already resolved? */
    if ((f < 0) || (scr[f].isPending == false) || scr[f].isDone) return -1;
    ent = &vol->entry[f];
    /* Is the slot no newer than the entry's tombstone? */
    if ((ent->flags & SSF_FS_ENTRY_HAS_TOMB) && (slot->sequence <= ent->tombSequence))
    {
        /* Yes, a record older than the tombstone keeps it needed */
        if (slot->sequence < ent->tombSequence) ent->flags |= SSF_FS_ENTRY_TOMB_NEEDED;
        return -1;
    }
    /* Is the slot at or above the entry's bound? */
    if (scr[f].hasBound && (slot->sequence >= scr[f].bound)) return -1;
    return f;
}

/* --------------------------------------------------------------------------------------------- */
/* Sets the highest tombstone of every pending entry, or the relocation source of equal ones.    */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSResolveTombs(SSFFSVol_t *vol, SSFFSMountScratch_t *scr)
{
    SSFFSSlot_t slot;
    SSFFSEntry_t *ent;
    uint16_t i;
    uint16_t k;
    int16_t f;
    bool isFirst;

    SSF_REQUIRE(vol != NULL);
    SSF_REQUIRE(scr != NULL);

    i = 0; k = 0; isFirst = true;
    while (_SSFFSNextSlot(vol, &i, &k, &isFirst, &slot))
    {
        if ((slot.flags & SSF_FS_SLOT_FLAG_TOMBSTONE) == 0) continue;
        f = _SSFFSFind(vol, slot.name);
        /* Is the file unknown, or already resolved? */
        if ((f < 0) || (scr[f].isPending == false)) continue;
        ent = &vol->entry[f];
        /* Is it the highest tombstone so far, or the relocation source of an equal one? */
        if (((ent->flags & SSF_FS_ENTRY_HAS_TOMB) == 0) || (slot.sequence > ent->tombSequence) ||
            ((slot.sequence == ent->tombSequence) && _SSFFSIsPreferred(vol, i, &slot, &ent->tomb)))
        {
            /* Yes, it is the entry's tombstone */
            ent->flags |= SSF_FS_ENTRY_HAS_TOMB;
            ent->tombSequence = slot.sequence;
            ent->tomb.sector = i;
            ent->tomb.slot = k;
        }
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Marks needed the tombstone of each pending name with an older record in an obsolete sector.   */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSResolveObsolete(SSFFSVol_t *vol, SSFFSMountScratch_t *scr)
{
    SSFFSSlot_t slot;
    SSFFSEntry_t *ent;
    uint16_t i;
    uint16_t k;
    int16_t f;

    SSF_REQUIRE(vol != NULL);
    SSF_REQUIRE(scr != NULL);

    /* A record in an obsolete sector keeps its name's newer tombstone needed until the erase */
    for (i = 0; i < vol->sectorCount; i++)
    {
        if ((vol->sector[i].state != SSF_FS_SECTOR_NEEDS_ERASE) ||
            (vol->sector[i].marks & SSF_FS_MARK_LEFTOVER)) continue;
        for (k = 0; k < vol->sector[i].slotCount; k++)
        {
            /* Is the slot unreadable or a tombstone? */
            if ((_SSFFSReadSlot(vol, i, k, &slot) == false) ||
                (slot.flags & SSF_FS_SLOT_FLAG_TOMBSTONE)) continue;
            f = _SSFFSFind(vol, slot.name);
            /* Is the file unknown, or already resolved? */
            if ((f < 0) || (scr[f].isPending == false)) continue;
            ent = &vol->entry[f];
            /* Is it a record older than the name's tombstone? */
            if ((ent->flags & SSF_FS_ENTRY_HAS_TOMB) && (slot.sequence < ent->tombSequence))
            { ent->flags |= SSF_FS_ENTRY_TOMB_NEEDED; }
        }
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Starts or checks each unresolved entry's candidate: its highest version below its bound.      */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSResolveCandidates(SSFFSVol_t *vol, SSFFSMountScratch_t *scr)
{
    SSFFSSlot_t slot;
    SSFFSEntry_t *ent;
    SSFFSVersion_t *ver;
    SSFFSMountScratch_t *sc;
    uint16_t i;
    uint16_t k;
    int16_t f;
    bool isFirst;

    SSF_REQUIRE(vol != NULL);
    SSF_REQUIRE(scr != NULL);

    /* One pass, slots only: the highest candidate below each entry's bound */
    i = 0; k = 0; isFirst = true;
    while (_SSFFSNextSlot(vol, &i, &k, &isFirst, &slot))
    {
        f = _SSFFSResolveTarget(vol, scr, &slot);
        if (f < 0) continue;
        ent = &vol->entry[f];
        sc = &scr[f];
        ver = (ent->flags & SSF_FS_ENTRY_HAS_CURRENT) ? &ent->previous : &ent->current;
        /* Is it the first candidate, or a newer one? */
        if ((sc->hasCandidate == false) || (slot.sequence > ver->sequence))
        {
            /* Yes, start a new candidate from it */
            memset(ver, 0, sizeof(SSFFSVersion_t));
            ver->sequence = slot.sequence;
            _SSFFSVerSetExtCount(ver, slot.extCount);
            sc->fileCRC = slot.fileCRC;
            sc->mask = 0;
            sc->isBad = (slot.extCount > SSF_FS_MAX_EXTENTS);
            sc->hasCandidate = true;
        }
        else if (slot.sequence < ver->sequence) continue;
        /* Does the slot disagree with its candidate? */
        if ((slot.extCount != SSF_FS_VER_EXT_COUNT(ver)) || (slot.fileCRC != sc->fileCRC))
        { sc->isBad = true; }
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Finds a good copy of each extent of every good candidate.                                     */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSResolveExtents(SSFFSVol_t *vol, SSFFSMountScratch_t *scr)
{
    SSFFSSlot_t slot;
    SSFFSEntry_t *ent;
    SSFFSVersion_t *ver;
    SSFFSMountScratch_t *sc;
    uint16_t i;
    uint16_t k;
    int16_t f;
    bool isFirst;

    SSF_REQUIRE(vol != NULL);
    SSF_REQUIRE(scr != NULL);

    /* Then the extents of those candidates only, so older versions' data is never read */
    i = 0; k = 0; isFirst = true;
    while (_SSFFSNextSlot(vol, &i, &k, &isFirst, &slot))
    {
        f = _SSFFSResolveTarget(vol, scr, &slot);
        if (f < 0) continue;
        ent = &vol->entry[f];
        sc = &scr[f];
        ver = (ent->flags & SSF_FS_ENTRY_HAS_CURRENT) ? &ent->previous : &ent->current;
        /* Is the slot not part of a good candidate? */
        if ((sc->hasCandidate == false) || sc->isBad || (slot.sequence != ver->sequence))
        { continue; }
        /* Does it disagree with the candidate (only then is extIndex in range)? */
        if ((slot.extCount != SSF_FS_VER_EXT_COUNT(ver)) || (slot.fileCRC != sc->fileCRC))
        { continue; }

        /* Is the extent found already, and this copy not its relocation source? */
        if ((sc->mask & (1ul << slot.extIndex)) &&
            (_SSFFSIsPreferred(vol, i, &slot, &ver->ext[slot.extIndex]) == false)) continue;
        /* Does the extent's data match its CRC? */
        if (_SSFFSIsExtentGood(vol, i, &slot))
        {
            /* Yes, take this copy */
            ver->ext[slot.extIndex].sector = i;
            ver->ext[slot.extIndex].slot = k;
            sc->mask |= (1ul << slot.extIndex);
        }
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Accepts complete candidates, lowers the bound past others; true if none is pending.           */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFFSResolveEndPass(SSFFSVol_t *vol, SSFFSMountScratch_t *scr)
{
    SSFFSEntry_t *ent;
    SSFFSVersion_t *ver;
    SSFFSMountScratch_t *sc;
    uint16_t e;
    bool isAllDone;

    SSF_REQUIRE(vol != NULL);
    SSF_REQUIRE(scr != NULL);

    isAllDone = true;
    for (e = 0; e < SSF_FS_MAX_FILES; e++)
    {
        sc = &scr[e];
        /* Is the entry resolved, or done in this pass? */
        if ((sc->isPending == false) || sc->isDone) continue;
        ent = &vol->entry[e];
        /* Is no candidate left? */
        if (sc->hasCandidate == false) { sc->isDone = true; continue; }
        ver = (ent->flags & SSF_FS_ENTRY_HAS_CURRENT) ? &ent->previous : &ent->current;
        sc->bound = ver->sequence;
        sc->hasBound = true;
        sc->hasCandidate = false;
        /* Is the candidate complete? */
        if (_SSFFSIsVersionComplete(vol, ver, sc))
        {
            /* Yes, is the current version found already? */
            if (ent->flags & SSF_FS_ENTRY_HAS_CURRENT)
            {
                /* Yes, this is the previous version; the entry is resolved */
                ent->flags |= SSF_FS_ENTRY_HAS_PREVIOUS;
                sc->isDone = true;
                continue;
            }
            /* No, this is the current version */
            ent->flags |= SSF_FS_ENTRY_HAS_CURRENT;
        }
        else
        {
            /* No, drop it; with no current yet, an older version will be returned */
            if ((ent->flags & SSF_FS_ENTRY_HAS_CURRENT) == 0)
            { ent->flags |= SSF_FS_ENTRY_OLDER_VERSION; }
            memset(ver, 0, sizeof(SSFFSVersion_t));
        }
        isAllDone = false;
    }
    return isAllDone;
}

/* --------------------------------------------------------------------------------------------- */
/* Resolves current, previous and tombstone of every pending entry by descending passes.         */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSMountResolve(SSFFSVol_t *vol, SSFFSMountScratch_t *scr)
{
    SSF_REQUIRE(vol != NULL);
    SSF_REQUIRE(scr != NULL);

    _SSFFSResolveTombs(vol, scr);
    _SSFFSResolveObsolete(vol, scr);
    do
    {
        _SSFFSResolveCandidates(vol, scr);
        _SSFFSResolveExtents(vol, scr);
    } while (_SSFFSResolveEndPass(vol, scr) == false);
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if nameStr, not in the full index, resolves to an entry with any flag of keep.   */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFFSMountHasKeep(SSFFSVol_t *vol, SSFFSMountScratch_t *scr, const char *nameStr,
                               uint8_t keep)
{
    SSFFSEntry_t saved;
    bool hasKeep;

    SSF_REQUIRE((vol != NULL) && (scr != NULL) && (nameStr != NULL));
    SSF_REQUIRE(strlen(nameStr) < sizeof(vol->entry[0].name));

    /* Resolve the name alone in entry 0, whose resolved contents are put back after */
    memcpy(&saved, &vol->entry[0], sizeof(saved));
    memset(&vol->entry[0], 0, sizeof(SSFFSEntry_t));
    memcpy(vol->entry[0].name, nameStr, strlen(nameStr) + 1u);
    vol->entry[0].flags = SSF_FS_ENTRY_IN_USE;
    memset(scr, 0, sizeof(SSFFSMountScratch_t) * SSF_FS_MAX_FILES);
    scr[0].isPending = true;
    _SSFFSMountResolve(vol, scr);
    hasKeep = ((vol->entry[0].flags & keep) != 0);
    memset(scr, 0, sizeof(SSFFSMountScratch_t) * SSF_FS_MAX_FILES);
    memcpy(&vol->entry[0], &saved, sizeof(saved));
    return hasKeep;
}

/* --------------------------------------------------------------------------------------------- */
/* Frees entry ent, or keeps it as a suspect if a newer record of it failed its check.           */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSFreeOrSuspect(SSFFSEntry_t *ent)
{
    /* A wrong read must not let flash hold more names than the index */
    char name[SSF_FS_NAME_MAX_LEN + 1];
    bool isSuspect;

    SSF_REQUIRE(ent != NULL);

    isSuspect = ((ent->flags & SSF_FS_ENTRY_OLDER_VERSION) != 0);
    memcpy(name, ent->name, sizeof(name));
    memset(ent, 0, sizeof(SSFFSEntry_t));
    /* Is it a suspect? Only its name is kept */
    if (isSuspect)
    {
        memcpy(ent->name, name, sizeof(ent->name));
        ent->flags = SSF_FS_ENTRY_SUSPECT;
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Returns the index of a free entry, a suspect only if no other is free, or -1.                 */
/* --------------------------------------------------------------------------------------------- */
static int16_t _SSFFSFreeEntry(const SSFFSVol_t *vol)
{
    int16_t suspect = -1;
    uint16_t e;

    SSF_REQUIRE(vol != NULL);

    for (e = 0; e < SSF_FS_MAX_FILES; e++)
    {
        if (vol->entry[e].flags & SSF_FS_ENTRY_IN_USE) continue;
        if ((vol->entry[e].flags & SSF_FS_ENTRY_SUSPECT) == 0) return (int16_t)e;
        if (suspect < 0) suspect = (int16_t)e;
    }
    return suspect;
}

/* --------------------------------------------------------------------------------------------- */
/* Builds the RAM index of the names with any entry flag of keep; returns OK or TOO_MANY_FILES.  */
/* --------------------------------------------------------------------------------------------- */
static SSFFSOutcome_t _SSFFSMountIndex(SSFFSVol_t *vol, uint8_t keep)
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
    int16_t f;

    SSF_REQUIRE(vol != NULL);

    /* Rounds over names in sorted order, each taking the smallest names that fit */
    do
    {
        memset(scr, 0, sizeof(scr));
        isOverflow = false;
        i = 0; k = 0; isFirst = true;
        while (_SSFFSNextSlot(vol, &i, &k, &isFirst, &slot))
        {
            /* Was the name taken by an earlier round? */
            if (hasLow && (strcmp(slot.name, low) <= 0)) continue;
            /* Does the name have an entry already? */
            if (_SSFFSFind(vol, slot.name) >= 0) continue;
            /* A free entry; a suspect's does not count here */
            for (e = 0; e < SSF_FS_MAX_FILES; e++)
            {
                if ((vol->entry[e].flags & (SSF_FS_ENTRY_IN_USE | SSF_FS_ENTRY_SUSPECT)) == 0)
                { break; }
            }
            /* Is the index full? */
            if (e >= SSF_FS_MAX_FILES)
            {
                /* Yes, evict this round's largest pending name if the new one is smaller */
                largest = -1;
                for (e = 0; e < SSF_FS_MAX_FILES; e++)
                {
                    /* Is it pending, and the largest name so far? */
                    if (scr[e].isPending && ((largest < 0) ||
                        (strcmp(vol->entry[e].name, vol->entry[largest].name) > 0)))
                    { largest = (int16_t)e; }
                }
                /* Is no name pending this round? */
                if (largest < 0)
                {
                    /* Yes, is there nothing to keep? If there is, it takes a suspect's entry */
                    if (_SSFFSMountHasKeep(vol, scr, slot.name, keep) == false)
                    {
                        /* Is it a file's record? It may read right later: a change voids it */
                        if ((slot.flags & SSF_FS_SLOT_FLAG_TOMBSTONE) == 0)
                        { vol->isLostOwed = true; }
                        continue;
                    }
                    f = _SSFFSFreeEntry(vol);
                    if (f < 0) return SSF_FS_OUTCOME_TOO_MANY_FILES;
                    e = (uint16_t)f;
                }
                else
                {
                    /* No, the name is left to a later round */
                    isOverflow = true;
                    /* Is the new name larger than the largest pending one? */
                    if (strcmp(slot.name, vol->entry[largest].name) > 0) continue;
                    e = (uint16_t)largest;
                }
            }
            memset(&vol->entry[e], 0, sizeof(SSFFSEntry_t));
            memcpy(vol->entry[e].name, slot.name, sizeof(vol->entry[e].name));
            vol->entry[e].flags = SSF_FS_ENTRY_IN_USE;
            scr[e].isPending = true;
        }

        _SSFFSMountResolve(vol, scr);

        /* Remember where this round ended, then drop entries with nothing to keep */
        for (e = 0; e < SSF_FS_MAX_FILES; e++)
        {
            if (scr[e].isPending == false) continue;
            /* Is it the first name of this batch, or above the lowest kept? */
            if ((hasLow == false) || (strcmp(vol->entry[e].name, low) > 0))
            {
                memcpy(low, vol->entry[e].name, sizeof(low));
                hasLow = true;
            }
        }
        for (e = 0; e < SSF_FS_MAX_FILES; e++)
        {
            /* Is the entry an earlier round's, or has it something to keep? */
            if ((scr[e].isPending == false) || (vol->entry[e].flags & keep)) continue;
            /* Is a needed tombstone let go? The first call that writes voids its records */
            if (vol->entry[e].flags & SSF_FS_ENTRY_TOMB_NEEDED)
            {
                memset(&vol->entry[e], 0, sizeof(SSFFSEntry_t));
                vol->isLostOwed = true;
            }
            else _SSFFSFreeOrSuspect(&vol->entry[e]);
        }
    } while (isOverflow);
    return SSF_FS_OUTCOME_OK;
}

/* --------------------------------------------------------------------------------------------- */
/* Builds the index; if it is too full, without the names that have only a tombstone.            */
/* --------------------------------------------------------------------------------------------- */
static SSFFSOutcome_t _SSFFSMountIndexFit(SSFFSVol_t *vol)
{
    /* A cut erase may lift the void mark of a removed file's record: that must not fail Mount */
    SSFFSOutcome_t outcome;
    uint16_t i;

    SSF_REQUIRE(vol != NULL);

    outcome = _SSFFSMountIndex(vol, SSF_FS_ENTRY_HAS_CURRENT | SSF_FS_ENTRY_TOMB_NEEDED);
    if (outcome == SSF_FS_OUTCOME_OK) return outcome;
    /* Retired sectors are erased before the first change: a mark lifted in part takes no void */
    for (i = 0; i < vol->sectorCount; i++)
    {
        if (vol->sector[i].state == SSF_FS_SECTOR_NEEDS_ERASE)
        { vol->sector[i].marks |= SSF_FS_MARK_LEFTOVER; }
    }
    memset(vol->entry, 0, sizeof(vol->entry));
    return _SSFFSMountIndex(vol, SSF_FS_ENTRY_HAS_CURRENT);
}

/* --------------------------------------------------------------------------------------------- */
/* Flags OLDER_VERSION each file with a newer record that one wrong bit made Mount lose.         */
/* --------------------------------------------------------------------------------------------- */
static SSF_NOINLINE void _SSFFSMountFlagLost(SSFFSVol_t *vol)
{
    /* The corrected slot is used only for its name and sequence; it stays lost */
    uint8_t body[SSF_FS_SLOT_PROG_SIZE];
    SSFFSSlot_t slot;
    SSFFSEntry_t *ent;
    uint32_t diff;
    uint16_t i;
    uint16_t k;
    int16_t f;

    SSF_REQUIRE(vol != NULL);

    /* Did every slot decode? */
    if (vol->isLostOwed == false) return;
    for (i = 0; i < vol->sectorCount; i++)
    {
        if (vol->sector[i].state != SSF_FS_SECTOR_DATA) continue;
        for (k = 0; k < vol->sector[i].slotCount; k++)
        {
            /* Is the slot whole or void, or unreadable? */
            if (_SSFFSReadSlot(vol, i, k, &slot) || _SSFFSIsSlotVoid(vol, i, k) ||
                (_SSFFSRead(vol, SSF_FS_SLOT_OFFSET(i, k), body, sizeof(body)) == false))
            { continue; }
            _SSFFSSlotFixBit(body);
            /* One wrong bit of the CRC itself is left by the fix: set the CRC right */
            diff = SSF_GETU32LE(&body[SSF_FS_SLOT_SIZE - 4u]) ^
                   SSFCRC32(body, SSF_FS_SLOT_SIZE - 4u, SSF_CRC32_INITIAL);
            /* Is exactly one bit of the CRC off? */
            if ((diff != 0u) && ((diff & (diff - 1u)) == 0u)) _SSFFSSetCRC(body, SSF_FS_SLOT_SIZE);
            /* A forged slot names no file */
            if ((_SSFFSSlotDecode(body, SSF_FS_SLOT_SIZE, &slot) == false) ||
                (slot.flags & SSF_FS_SLOT_FLAG_TOMBSTONE) ||
                (_SSFFSIsSlotAuthentic(vol, i, k, body) == false)) continue;
            f = _SSFFSFind(vol, slot.name);
            if (f < 0) continue;
            ent = &vol->entry[f];
            /* Is it newer than the version the index has? */
            if ((ent->flags & SSF_FS_ENTRY_HAS_CURRENT) &&
                (slot.sequence > ent->current.sequence))
            { ent->flags |= SSF_FS_ENTRY_OLDER_VERSION; }
        }
    }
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
/* Adds or removes ver in its sectors' liveBytes; returns false if a slot does not read.         */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFFSAdjustLive(SSFFSVol_t *vol, const SSFFSVersion_t *ver, bool isAdd)
{
    /* After a removal the caller then calls _SSFFSCountLive(); after an add the next call does */
    SSFFSSlot_t slot;
    SSFFSSector_t *sec;
    uint32_t bytes;
    uint8_t x;
    bool isRead = true;

    SSF_REQUIRE(vol != NULL);
    SSF_REQUIRE(ver != NULL);

    for (x = 0; x < SSF_FS_VER_EXT_COUNT(ver); x++)
    {
        sec = &vol->sector[ver->ext[x].sector];
        bytes = SSF_FS_SLOT_REGION;
        /* Is the slot readable, so its data counts too? */
        if (_SSFFSReadSlot(vol, ver->ext[x].sector, ver->ext[x].slot, &slot))
        { bytes += SSF_FS_ROUND_UP_PU((uint32_t)slot.length); }
        else
        {
            isRead = false;
            if (isAdd) vol->isLiveOwed = true;
        }
        if (isAdd) sec->liveBytes += bytes;
        else _SSFFSSubLive(sec, bytes);
    }
    return isRead;
}

/* --------------------------------------------------------------------------------------------- */
/* Sets every sector's liveBytes from the index: current versions and needed tombstones.         */
/* --------------------------------------------------------------------------------------------- */
static SSF_NOINLINE void _SSFFSCountLive(SSFFSVol_t *vol)
{
    SSFFSEntry_t *ent;
    uint16_t i;
    uint16_t e;

    SSF_REQUIRE(vol != NULL);

    vol->isLiveOwed = false;
    for (i = 0; i < vol->sectorCount; i++) vol->sector[i].liveBytes = 0;
    for (e = 0; e < SSF_FS_MAX_FILES; e++)
    {
        ent = &vol->entry[e];
        if (ent->flags & SSF_FS_ENTRY_HAS_CURRENT)
        { (void)_SSFFSAdjustLive(vol, &ent->current, true); }
        if (ent->flags & SSF_FS_ENTRY_TOMB_NEEDED)
        { vol->sector[ent->tomb.sector].liveBytes += SSF_FS_TOMB_REGION; }
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Counts live bytes again if a slot did not read when they were counted last.                   */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSCountIfOwed(SSFFSVol_t *vol)
{
    SSF_REQUIRE(vol != NULL);

    if (vol->isLiveOwed) _SSFFSCountLive(vol);
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if sec holds no slots and can take a full-sector extent.                         */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFFSIsEmpty(const SSFFSSector_t *sec)
{
    SSF_REQUIRE(sec != NULL);

    return (sec->state == SSF_FS_SECTOR_ERASING) ||
           ((sec->state == SSF_FS_SECTOR_DATA) && (sec->slotCount == 0));
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if empty sector i beats best: not erasing first, then the lowest erase count.    */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFFSIsBetterEmpty(const SSFFSSector_t *sector, uint16_t i, uint16_t best)
{
    bool isErasingI;
    bool isErasingB;

    SSF_REQUIRE(sector != NULL);

    if (best == SSF_FS_NO_SECTOR) return true;
    isErasingI = (sector[i].state == SSF_FS_SECTOR_ERASING);
    isErasingB = (sector[best].state == SSF_FS_SECTOR_ERASING);
    /* Is only one of them erasing? */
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

    /* Is there no active data sector with a slot? */
    if ((active == SSF_FS_NO_SECTOR) || (sector[active].state != SSF_FS_SECTOR_DATA) ||
        (sector[active].slotCount == 0)) return -1;
    return _SSFFSRoom(&sector[active]);
}

/* --------------------------------------------------------------------------------------------- */
/* Returns the largest file writable: active gap and empty sectors but the reserve, less a tomb. */
/* --------------------------------------------------------------------------------------------- */
static uint32_t _SSFFSFreeOf(uint16_t empties, int32_t activeRoom)
{
    uint32_t total = 0;

    SSF_REQUIRE(activeRoom >= -1);

    if (empties > 0) total = (uint32_t)(empties - 1u) * SSF_FS_EXTENT_MAX_LEN;
    /* Does the active sector have room for a slot and a minimum extent? */
    if (activeRoom >= (int32_t)(SSF_FS_SLOT_REGION + SSF_FS_MIN_EXTENT))
    { total += (uint32_t)activeRoom - SSF_FS_SLOT_REGION; }
    return (total > SSF_FS_TOMB_REGION) ? (total - SSF_FS_TOMB_REGION) : 0;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns the largest file _SSFFSPlan() places, split or whole in the active gap.               */
/* --------------------------------------------------------------------------------------------- */
static uint32_t _SSFFSMaxFileOf(uint16_t empties, int32_t activeRoom)
{
    uint32_t split;
    int32_t whole = activeRoom - (int32_t)SSF_FS_SLOT_REGION;

    SSF_REQUIRE(activeRoom >= -1);

    split = _SSFFSFreeOf(empties, activeRoom);

    if (empties < 2u) whole -= (int32_t)SSF_FS_TOMB_REGION;
    return ((whole > 0) && ((uint32_t)whole > split)) ? (uint32_t)whole : split;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns a step score key: an empty sector first, then free bytes, then the active room.       */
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

    return _SSFFSMaxFileOf(_SSFFSEmptiesOf(vol->sector, vol->sectorCount),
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
/* Returns true if victim v can be reclaimed, planning the step and the score key after it.      */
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
    /* Is the victim a data sector? */
    if (sector[v].state == SSF_FS_SECTOR_DATA)
    {
        /* Yes, its live records move */
        SSF_REQUIRE(sector[v].slotCount > 0);
        live = sector[v].liveBytes;
    }
    else SSF_REQUIRE(sector[v].state == SSF_FS_SECTOR_NEEDS_ERASE);
    empties++;

    /* Does the victim have live records to move? */
    if (live > 0)
    {
        /* Yes, would they and a torn slot from an interrupted attempt overflow a sector? */
        if ((live + SSF_FS_SLOT_REGION) > SSF_FS_SECTOR_CAP) return false;
        for (i = 0; i < count; i++)
        {
            /* Is sector i not another data sector with slots? */
            if ((i == v) || (sector[i].state != SSF_FS_SECTOR_DATA) ||
                (sector[i].slotCount == 0)) continue;
            room = _SSFFSRoom(&sector[i]);
            /* Is it the smallest room so far that holds them all? */
            if ((room >= (int32_t)live) && ((stepOut->dest == SSF_FS_NO_SECTOR) || (room < best)))
            {
                /* Yes, it is the destination so far */
                stepOut->dest = i;
                best = room;
            }
        }
        /* Does no data sector hold them all? */
        if (stepOut->dest == SSF_FS_NO_SECTOR)
        {
            /* Yes, they go to the best empty sector */
            for (i = 0; i < count; i++)
            {
                /* Is it the victim, or not empty? */
                if ((i == v) || (_SSFFSIsEmpty(&sector[i]) == false)) continue;
                if (_SSFFSIsBetterEmpty(sector, i, stepOut->dest)) stepOut->dest = i;
            }
            /* Is there no empty sector? */
            if (stepOut->dest == SSF_FS_NO_SECTOR) return false;
            isDestEmpty = true;
            best = (int32_t)SSF_FS_SECTOR_CAP;
            empties--;
        }
    }

    /* Active sector afterwards and its room */
    activeRoom = _SSFFSActiveRoom(sector, active);
    /* Is the victim the active sector? */
    if (active == v) stepOut->active = (live > 0) ? stepOut->dest : SSF_FS_NO_SECTOR;
    /* No, does an empty destination have more room than the active sector? */
    else if (isDestEmpty && (((int32_t)SSF_FS_SECTOR_CAP - (int32_t)live) > activeRoom))
    { stepOut->active = stepOut->dest; }
    /* Is there no active sector afterwards? */
    if (stepOut->active == SSF_FS_NO_SECTOR) activeRoom = -1;
    /* No, is it the destination? */
    else if (stepOut->active == stepOut->dest) activeRoom = best - (int32_t)live;
    *keyAfterOut = _SSFFSKeyOf(empties, activeRoom);
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if a reclaim step helps: a needs-erase sector first, else the best key gain.     */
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
        /* Is it the first, or the least worn so far? */
        if ((best == SSF_FS_NO_SECTOR) || (sector[i].eraseCount < sector[best].eraseCount))
        { best = i; }
    }
    /* Does a sector need an erase? */
    if (best != SSF_FS_NO_SECTOR)
    { return _SSFFSStepPlan(sector, count, active, best, stepOut, &after); }

    before = _SSFFSKeyOf(_SSFFSEmptiesOf(sector, count), _SSFFSActiveRoom(sector, active));
    for (i = 0; i < count; i++)
    {
        /* Does it hold no slot to reclaim? */
        if ((sector[i].state != SSF_FS_SECTOR_DATA) || (sector[i].slotCount == 0)) continue;
        if (_SSFFSStepPlan(sector, count, active, i, &cand, &after) == false) continue;
        /* Does the step not improve the key? */
        if (after <= before) continue;
        /* Is it the best gain so far, ties to the lowest erase count? */
        if ((best == SSF_FS_NO_SECTOR) || ((after - before) > bestGain) ||
            (((after - before) == bestGain) &&
             (sector[i].eraseCount < sector[best].eraseCount)))
        {
            /* Yes, it is the step so far */
            best = i;
            bestGain = after - before;
            *stepOut = cand;
        }
    }
    return (best != SSF_FS_NO_SECTOR);
}

/* --------------------------------------------------------------------------------------------- */
/* Applies step to a RAM model of the sector table for Stat's maxWriteBytes.                     */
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
    /* Does the victim have live records? */
    if (live > 0)
    {
        /* Yes, is their destination empty? */
        dst = &sectorInOut[step->dest];
        if (_SSFFSIsEmpty(dst))
        {
            /* Yes, it becomes a data sector holding them */
            dst->state = SSF_FS_SECTOR_DATA;
            dst->slotCount = 1;
            dst->dataBottom = SSF_FS_SECTOR_SIZE - (live - SSF_FS_SLOT_REGION);
        }
        /* No, they go below its data bottom */
        else dst->dataBottom -= live;
        dst->liveBytes += live;
    }
    vic->state = SSF_FS_SECTOR_DATA;
    vic->slotCount = 0;
    vic->dataBottom = SSF_FS_SECTOR_SIZE;
    vic->liveBytes = 0;
    *activeOut = step->active;
}

/* Tries of a change while programs fail: two at a slot, two after its erase, a header, one more */
#define SSF_FS_CHANGE_TRIES (6u)
#if SSF_CONFIG_FS_UNIT_TEST == 1
uint8_t _ssffsTriesForTest = SSF_FS_CHANGE_TRIES;   /* 1 shows what one failed try leaves */
#define SSF_FS_TRIES _ssffsTriesForTest
#else
#define SSF_FS_TRIES SSF_FS_CHANGE_TRIES
#endif /* SSF_CONFIG_FS_UNIT_TEST */

/* Bound on the reclaim steps one write runs (and Stat's model runs) */
#define SSF_FS_RECLAIM_MAX_STEPS(count) (((uint32_t)(count) * 2u) + 2u)

/* --------------------------------------------------------------------------------------------- */
/* Returns the best empty sector not marked in used, or SSF_FS_NO_SECTOR.                        */
/* --------------------------------------------------------------------------------------------- */
static uint16_t _SSFFSNextEmpty(const SSFFSVol_t *vol, const bool *used)
{
    uint16_t best = SSF_FS_NO_SECTOR;
    uint16_t i;

    SSF_REQUIRE(vol != NULL);
    SSF_REQUIRE(used != NULL);

    for (i = 0; i < vol->sectorCount; i++)
    {
        /* Is it taken already, or not empty? */
        if (used[i] || (_SSFFSIsEmpty(&vol->sector[i]) == false)) continue;
        if (_SSFFSIsBetterEmpty(vol->sector, i, best)) best = i;
    }
    return best;
}

/* --------------------------------------------------------------------------------------------- */
/* Plans where len stored bytes go, keeping keep empty sectors; returns the pieces, 0 if no fit. */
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

    /* Active sector: the rest of the file if it fits, else a piece >= the minimum */
    i = vol->activeSector;
    /* Is there an active data sector? */
    if ((i != SSF_FS_NO_SECTOR) && (vol->sector[i].state == SSF_FS_SECTOR_DATA))
    {
        /* Yes, its gap after the slot, or the tombstone and its copy */
        gap = _SSFFSRoom(&vol->sector[i]) -
              (int32_t)(isTomb ? SSF_FS_TOMB_REGION : SSF_FS_SLOT_REGION);
        /* Does the rest fit? */
        if ((gap >= 0) && (SSF_FS_ROUND_UP_PU(rem) <= (uint32_t)gap))
        {
            /* Yes, all of it goes here */
            piecesOut[n].sector = i;
            piecesOut[n].length = (uint16_t)rem;
            n++;
            rem = 0;
        }
        /* No, is it a file and the gap at least a minimum extent? */
        else if ((isTomb == false) && (gap >= (int32_t)SSF_FS_MIN_EXTENT))
        {
            /* Yes, a piece fills the gap */
            piecesOut[n].sector = i;
            piecesOut[n].length = (uint16_t)gap;
            n++;
            rem -= (uint32_t)gap;
        }
        /* Was a piece placed? */
        if (n > 0)
        {
            /* Yes, the sector is used */
            used[i] = true;
            /* Is it an empty sector? */
            if (_SSFFSIsEmpty(&vol->sector[i])) usedEmpties++;
        }
    }

    /* Empty sectors, keeping keep of them in reserve */
    while ((n == 0) || (rem > 0))
    {
        /* Would it take a reserved sector? */
        if ((usedEmpties + keep) >= empties) return 0;
        /* Are the extents used up? */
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
    /* Is it a tombstone, which needs no tombstone allowance? */
    if (isTomb) return n;

    /* Tombstone allowance: two slots in the last sector used, or a non-reserve empty sector */
    i = piecesOut[n - 1u].sector;
    gap = _SSFFSIsEmpty(&vol->sector[i]) ? (int32_t)SSF_FS_SECTOR_CAP : _SSFFSRoom(&vol->sector[i]);
    gap -= (int32_t)(SSF_FS_SLOT_REGION + SSF_FS_ROUND_UP_PU((uint32_t)piecesOut[n - 1u].length));
    /* Does the last sector used have room for the tombstone and its copy? */
    if (gap >= (int32_t)SSF_FS_TOMB_REGION) return n;
    /* Is an empty sector left besides the reserve? */
    if ((usedEmpties + 2u) <= empties) return n;
    return 0;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if sector i, just erased, got a verified header and became an empty data sector. */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFFSWriteHeader(SSFFSVol_t *vol, uint16_t i)
{
    SSFFSHeader_t hdr;
    SSFFSSector_t *sec;
    const uint8_t *recKeyOpt = NULL;
    uint16_t others = 0;
    uint16_t n;
    bool isBad;

    SSF_REQUIRE(vol != NULL);

    sec = &vol->sector[i];
    SSF_REQUIRE(sec->state == SSF_FS_SECTOR_ERASING);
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
    /* Is the volume encrypted? */
    if (vol->encrypted)
    {
        /* Yes, the header carries the key check value, salt and a tag */
        memcpy(hdr.kcv, vol->kcv, SSF_FS_KCV_SIZE);
        memcpy(hdr.salt, vol->salt, SSF_FS_SALT_SIZE);
        recKeyOpt = vol->recKey;
    }
#endif

    /* Did programs fail before and after its last erase? Not used, if two others are left */
    for (n = 0; n < vol->sectorCount; n++)
    { if ((n != i) && (vol->sector[n].state != SSF_FS_SECTOR_EXCLUDED)) others++; }
    isBad = ((sec->marks & SSF_FS_MARK_FAILED) != 0) && (others >= SSF_FS_MIN_SECTORS);
    /* A failed header leaves the sector for reclaim, the first time */
    sec->state = ((sec->marks & SSF_FS_MARK_FAILED_BEFORE) != 0) ? SSF_FS_SECTOR_EXCLUDED :
                                                                   SSF_FS_SECTOR_NEEDS_ERASE;
    sec->marks |= SSF_FS_MARK_FAILED;
    vol->refusedSector = i;
    if (_SSFFSProgramHeaders(vol->ctx, i, &hdr, recKeyOpt) == false) return false;
    if (isBad) return false;
    vol->refusedSector = SSF_FS_NO_SECTOR;
    sec->state = SSF_FS_SECTOR_DATA;
    sec->marks = SSF_FS_MARK_PROVEN | (sec->marks & SSF_FS_MARK_FAILED_BEFORE);
    sec->slotCount = 0;
    sec->dataBottom = SSF_FS_SECTOR_SIZE;
    sec->liveBytes = 0;
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Finishes the erase of sector i: blank check, count + 1, header; false on failure.             */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFFSFinishErase(SSFFSVol_t *vol, uint16_t i)
{
    SSFFSSector_t *sec;
    uint8_t n;

    SSF_REQUIRE(vol != NULL);

    sec = &vol->sector[i];
    SSF_REQUIRE(sec->state == SSF_FS_SECTOR_ERASING);

    /* Is the sector not blank (the reads wait in the port while the erase runs)? */
    if (_SSFFSIsSectorBlank(vol->ctx, SSF_FS_SECTOR_OFFSET(i)) == false)
    {
        /* Yes, exclude it, keeping slotCount: its records may still be there */
        sec->state = SSF_FS_SECTOR_EXCLUDED;
        vol->refusedSector = i;
        return false;
    }
    /* Its lost slots are gone, and their places can be used again */
    for (n = 0; n < vol->lostCount; n++)
    { if (vol->lost[n].sector == i) vol->lost[n].sector = SSF_FS_NO_SECTOR; }
    if (sec->eraseCount < 0xfffffffful) sec->eraseCount++;
    /* A failed program becomes one before this erase; after another one, both marks stay */
    if ((sec->marks & SSF_FS_MARK_FAILED) == 0) sec->marks = 0;
    else if ((sec->marks & SSF_FS_MARK_FAILED_BEFORE) == 0) sec->marks = SSF_FS_MARK_FAILED_BEFORE;
    else sec->marks = SSF_FS_MARK_FAILED | SSF_FS_MARK_FAILED_BEFORE;
    sec->slotCount = 0;
    sec->dataBottom = SSF_FS_SECTOR_SIZE;
    sec->liveBytes = 0;
    return _SSFFSWriteHeader(vol, i);
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if sector i can take slots: finishes its erase first.                            */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFFSOpenSector(SSFFSVol_t *vol, uint16_t i)
{
    SSF_REQUIRE(vol != NULL);
    SSF_REQUIRE(i < vol->sectorCount);

    /* Is it a data sector already? */
    if (vol->sector[i].state == SSF_FS_SECTOR_DATA) return true;

    /* No, it is erasing. Tombstones wait for the next call's finish, not mid-write or move */
    vol->isReleaseOwed = true;
    return _SSFFSFinishErase(vol, i);
}

/* --------------------------------------------------------------------------------------------- */
/* Stored bytes of a write in order: the data, or with encryption the SIV tag then ciphertext.   */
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
    /* Is the volume encrypted? */
    if (tagOpt != NULL)
    {
        /* Yes, the tag comes first, then the AES-CTR ciphertext */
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
    /* Is it encrypted? */
    if (src->isEnc)
    {
        /* Yes, is any of the tag left? */
        if (src->pos < SSF_FS_TAG_SIZE)
        {
            /* Yes, the tag bytes come first */
            k = SSF_MIN(n, SSF_FS_TAG_SIZE - src->pos);
            memcpy(dataOut, &src->tag[src->pos], k);
            src->pos += k;
            dataOut += k;
            n -= k;
        }
        /* Are bytes left for the ciphertext? */
        if (n > 0)
        {
            /* Yes, encrypt them from the data */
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
/* Returns the next stored bytes in place if they are the caller's data unchanged, else NULL.    */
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
    /* Does the body not read, or not read erased? */
    if ((SSF_FS_PORT_READ(vol->ctx, pos, buf, sizeof(buf)) == false) ||
        (_SSFFSIsErased(buf, sizeof(buf)) == false)) return false;
    /* Does the status unit not read, or not read erased? */
    if ((SSF_FS_PORT_READ(vol->ctx, pos + SSF_FS_SLOT_PROG_SIZE, buf, SSF_FS_PROGRAM_UNIT) ==
         false) || (_SSFFSIsErased(buf, SSF_FS_PROGRAM_UNIT) == false)) return false;
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if the SSF_FS_SLOT_SIZE bytes of slot k of sector i read back equal to encoded.  */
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
/* Writes slot, then its data, to open sector i; returns true if the next Mount sees the record. */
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

    /* Does the record not fit? A relocation sized from understated liveBytes may not fit */
    if (_SSFFSRoom(sec) < (int32_t)(SSF_FS_SLOT_REGION + padded)) return false;
    /* Is the next slot not blank, as decay or a forger may leave it past where Mount looks? */
    if ((_SSFFSIsSlotErased(vol, i, sec->slotCount) == false) &&
        (_SSFFSIsSlotErased(vol, i, sec->slotCount) == false))
    {
        /* Yes, or it does not read. Nothing goes there. Does the flash answer? */
        if (_SSFFSIsAnswering(vol))
        {
            /* Yes, a lost slot, as at Mount: no room is left, and reclaim erases the sector */
            sec->marks &= (uint8_t)((~SSF_FS_MARK_PROVEN) & 0xFFu);
            sec->slotCount++;
            sec->dataBottom = SSF_FS_HEADER_REGION +
                              ((uint32_t)sec->slotCount * SSF_FS_SLOT_REGION);
        }
        return false;
    }
    /* Is it a file extent? */
    if ((slotInOut->flags & SSF_FS_SLOT_FLAG_TOMBSTONE) == 0)
    {
        /* Yes, its data goes below the data bottom; space is taken before programming */
        sec->dataBottom -= padded;
        slotInOut->offset = sec->dataBottom;
    }
    locOut->sector = i;
    locOut->slot = sec->slotCount;
    sec->slotCount++;

    _SSFFSSlotEncode(slotInOut, buf, sizeof(buf));
#if SSF_FS_ENABLE_ENCRYPTION == 1
    /* Is the volume encrypted? */
    if (vol->encrypted)
    {
        /* Yes, the slot carries a tag, which the CRC covers */
        _SSFFSSlotTag(vol->recKey, i, locOut->slot, buf, &buf[SSF_FS_SLOT_TAG_AT]);
        _SSFFSSetCRC(buf, SSF_FS_SLOT_SIZE);
    }
#endif
    /* Did the slot fail its verify and not read back as encoded? */
    if ((_SSFFSProgramVerify(vol->ctx, SSF_FS_SLOT_OFFSET(i, locOut->slot), buf,
                             sizeof(buf)) == false) &&
        (_SSFFSIsSlotAsEncoded(vol, i, locOut->slot, buf) == false))
    {
        /* Yes, does the slot still read erased? */
        vol->refusedSector = i;
        if (_SSFFSIsSlotErased(vol, i, locOut->slot))
        {
            /* Yes, is it the first failure since the erase? */
            if ((sec->marks & SSF_FS_MARK_FAILED) == 0)
            {
                /* Yes, Mount ends the slot area there, so give back its space for a retry */
                sec->slotCount--;
                sec->dataBottom += padded;
            }
            /* No, it may refuse for good: no room is left, and reclaim erases the sector */
            else sec->dataBottom = SSF_FS_HEADER_REGION +
                                   ((uint32_t)sec->slotCount * SSF_FS_SLOT_REGION);
        }
        /* No, it may read whole later: voided before the next change is answered */
        else _SSFFSNoteLost(vol, i, locOut->slot);
        sec->marks |= SSF_FS_MARK_FAILED;
        return false;
    }
    if (isSlotOutOpt != NULL) *isSlotOutOpt = true;

    /* Data: a failed verify does not stop the rest, which may complete the extent anyway */
    if (srcOpt != NULL) plain = _SSFFSSrcPlain(srcOpt);
    /* Are the bytes the caller's plain data? */
    if (plain != NULL)
    {
        /* Yes, whole units go straight from the caller's buffer; the tail goes through work */
        done = (uint32_t)slotInOut->length - ((uint32_t)slotInOut->length % SSF_FS_PROGRAM_UNIT);
        /* Did the whole units of the data not verify? */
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
        /* Are there bytes from the source? */
        if ((copy > 0) && (srcOpt != NULL)) _SSFFSSrcRead(srcOpt, work, copy);
        /* No, are there bytes to copy verbatim from flash? */
        else if (copy > 0)
        {
            /* Yes, read them and track their CRC */
            if (SSF_FS_PORT_READ(vol->ctx, srcAddr + done, work, copy) == false) return false;
            crc = SSFCRC32(work, copy, crc);
        }
        if (_SSFFSProgramVerify(vol->ctx, SSF_FS_SECTOR_OFFSET(i) + slotInOut->offset + done, work,
                                chunk) == false) isVerified = false;
    }
    /* Is it a tombstone, which has no data? */
    if ((slotInOut->flags & SSF_FS_SLOT_FLAG_TOMBSTONE) != 0) return true;

    /* Did a data program fail its verify? */
    if (isVerified == false)
    {
        /* Yes, the extent counts if its data reads back matching its CRC, as at Mount */
        crc = SSF_CRC32_INITIAL;
        if (_SSFFSCRCData(vol, i, slotInOut->offset, slotInOut->length, &crc) &&
            (crc == slotInOut->extCRC)) return true;
        vol->refusedSector = i;
        sec->marks |= SSF_FS_MARK_FAILED;
        return false;
    }

    /* A verbatim copy is checked as copied: program verify only compares with what was read */
    return (srcOpt != NULL) || (crc == slotInOut->extCRC);
}

/* --------------------------------------------------------------------------------------------- */
/* Zeroes a buffer that may have held key stream or plaintext.                                   */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSWipe(void *bufOut, size_t n)
{
    SSF_REQUIRE((bufOut != NULL) || (n == 0));

#if SSF_FS_ENABLE_ENCRYPTION == 1
    SSFCryptSecureZero(bufOut, n);
#else
    memset(bufOut, 0, n);
#endif
}

#if SSF_FS_ENABLE_ENCRYPTION == 1
/* --------------------------------------------------------------------------------------------- */
/* Computes the SIV tag of data with the name as the only associated data.                       */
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
static bool _SSFFSReadStored(SSFFSVol_t *vol, const SSFFSVersion_t *ver, uint32_t off,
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
        /* Does the range continue in this extent? */
        if ((off < (at + slot.length)) && (off >= at))
        {
            /* Yes, read its part */
            from = off - at;
            k = SSF_MIN(n, (uint32_t)slot.length - from);
            if (_SSFFSRead(vol, SSF_FS_SECTOR_OFFSET(ver->ext[x].sector) + slot.offset + from,
                           dataOut, k) == false) return false;
            dataOut += k;
            off += k;
            n -= k;
        }
        at += slot.length;
    }
    return (n == 0);
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if extent x of version ver of nameStr reads into slotOut and fits its length.    */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFFSReadExtentSlot(SSFFSVol_t *vol, const char *nameStr, const SSFFSVersion_t *ver,
                                 uint8_t x, uint32_t at, SSFFSSlot_t *slotOut)
{
    SSF_REQUIRE((vol != NULL) && (nameStr != NULL));
    SSF_REQUIRE((ver != NULL) && (slotOut != NULL));

    return _SSFFSReadSlot(vol, ver->ext[x].sector, ver->ext[x].slot, slotOut) &&
           ((slotOut->flags & SSF_FS_SLOT_FLAG_TOMBSTONE) == 0) &&
           (strcmp(slotOut->name, nameStr) == 0) && (slotOut->sequence == ver->sequence) &&
           (slotOut->extIndex == x) && (slotOut->extCount == SSF_FS_VER_EXT_COUNT(ver)) &&
           ((at + slotOut->length) <= SSF_FS_VER_LENGTH(ver));
}

/* --------------------------------------------------------------------------------------------- */
/* Reads ver's checked plaintext into bufOut: OK, CORRUPT or AUTH_FAIL (zeroed on failure).      */
/* --------------------------------------------------------------------------------------------- */
static SSFFSOutcome_t _SSFFSReadVersionOnce(SSFFSVol_t *vol, const char *nameStr,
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

    /* Is the volume encrypted, so the stored bytes start with the tag? */
    if (vol->encrypted) skip = SSF_FS_TAG_SIZE;
    SSF_REQUIRE(SSF_FS_VER_LENGTH(ver) >= skip);
    for (x = 0; (x < SSF_FS_VER_EXT_COUNT(ver)) && isOK; x++)
    {
        /* Is the slot unreadable, not extent x of this version, or past its stored length? */
        if (_SSFFSReadExtentSlot(vol, nameStr, ver, x, at, &slot) == false)
        {
            /* Yes, an index error reads CORRUPT, never another record's data */
            isOK = false;
            break;
        }
        addr = SSF_FS_SECTOR_OFFSET(ver->ext[x].sector) + slot.offset;
        extCRC = SSF_CRC32_INITIAL;

        /* Tag bytes to a local, ciphertext or data to the caller's buffer */
        k = (at < skip) ? SSF_MIN((uint32_t)slot.length, skip - at) : 0;
        /* Are tag bytes in this extent? */
        if (k > 0)
        {
            /* Yes, read them to the local tag */
            if (_SSFFSRead(vol, addr, &tag[at], k) == false) { isOK = false; break; }
            extCRC = SSFCRC32(&tag[at], k, extCRC);
            fileCRC = SSFCRC32(&tag[at], k, fileCRC);
        }
        /* Are data bytes in this extent? */
        if (slot.length > k)
        {
            /* Yes, read them to the caller's buffer */
            if (_SSFFSRead(vol, addr + k, &bufOut[(at + k) - skip], slot.length - k) == false)
            { isOK = false; break; }
            extCRC = SSFCRC32(&bufOut[(at + k) - skip], slot.length - k, extCRC);
            fileCRC = SSFCRC32(&bufOut[(at + k) - skip], slot.length - k, fileCRC);
        }
        if (extCRC != slot.extCRC) isOK = false;
        expect = slot.fileCRC;
        at += slot.length;
    }
    /* Did a read, a slot, a length or a CRC check fail? */
    if ((isOK == false) || (at != SSF_FS_VER_LENGTH(ver)) || (fileCRC != expect))
    {
        /* Yes, wipe the output */
        _SSFFSWipe(bufOut, SSF_FS_VER_LENGTH(ver) - skip);
        return SSF_FS_OUTCOME_CORRUPT;
    }

#if SSF_FS_ENABLE_ENCRYPTION == 1
    /* Is the volume encrypted? */
    if (vol->encrypted)
    {
        /* Yes, authenticate with the name as associated data and decrypt in place */
        ad.data = (const uint8_t *)nameStr;
        ad.dataLen = strlen(nameStr);
        /* Did authentication fail? */
        if (SSFAESSIVDecrypt(vol->sivKey, SSF_FS_SIV_KEY_SIZE, &ad, 1, bufOut,
                             SSF_FS_VER_LENGTH(ver) - skip, tag, bufOut,
                             SSF_FS_VER_LENGTH(ver) - skip) == false)
        {
            /* Yes, wipe the output */
            _SSFFSWipe(bufOut, SSF_FS_VER_LENGTH(ver) - skip);
            return SSF_FS_OUTCOME_AUTH_FAIL;
        }
    }
#endif
    return SSF_FS_OUTCOME_OK;
}

/* --------------------------------------------------------------------------------------------- */
/* Reads ver as _SSFFSReadVersionOnce(), again once if CORRUPT.                                  */
/* --------------------------------------------------------------------------------------------- */
static SSFFSOutcome_t _SSFFSReadVersion(SSFFSVol_t *vol, const char *nameStr,
                                        const SSFFSVersion_t *ver, uint8_t *bufOut)
{
    /* One bad read must not demote an intact version, which reclaim would then erase */
    SSFFSOutcome_t result;

    SSF_REQUIRE(vol != NULL);
    SSF_REQUIRE((nameStr != NULL) && (ver != NULL) && (bufOut != NULL));

    result = _SSFFSReadVersionOnce(vol, nameStr, ver, bufOut);
    if (result == SSF_FS_OUTCOME_CORRUPT)
    { result = _SSFFSReadVersionOnce(vol, nameStr, ver, bufOut); }
    return result;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if the n bytes at a and b are equal.                                             */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFFSIsEqual(const uint8_t *a, const uint8_t *b, size_t n)
{
    /* With encryption the time does not show where they first differ */
    SSF_REQUIRE((a != NULL) && (b != NULL));

#if SSF_FS_ENABLE_ENCRYPTION == 1
    return SSFCryptCTMemEq(a, b, n);
#else
    return (memcmp(a, b, n) == 0);
#endif
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if writing data would store exactly the bytes of ent's current version.          */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFFSIsSame(SSFFSVol_t *vol, const SSFFSEntry_t *ent, const uint8_t *data,
                         size_t dataLen, const uint8_t *tagOpt)
{
    /* Every byte is compared, wherever the first difference is */
    uint8_t work[SSF_FS_WORK_BUF_SIZE];
    uint8_t want[SSF_FS_WORK_BUF_SIZE];
    uint8_t storedTag[SSF_FS_TAG_SIZE];   /* Not work: it may be smaller than a tag */
    SSFFSSrc_t src;
    SSFFSSlot_t slot;
    uint32_t storedLen = (uint32_t)dataLen;
    uint32_t at = 0;
    uint32_t done;
    uint32_t chunk;
    uint8_t x;
    bool isSame = true;
    bool isEqual = true;

    SSF_REQUIRE(vol != NULL);
    SSF_REQUIRE((ent != NULL) && (data != NULL));

    /* Is the file missing? */
    if ((ent->flags & SSF_FS_ENTRY_HAS_CURRENT) == 0) return false;
    /* Is a newer version incomplete, so the file must be written again? */
    if (ent->flags & SSF_FS_ENTRY_OLDER_VERSION) return false;
    if (tagOpt != NULL) storedLen += SSF_FS_TAG_SIZE;
    /* Do the stored lengths differ? */
    if (SSF_FS_VER_LENGTH(&ent->current) != storedLen) return false;
    /* Is the volume encrypted? */
    if (tagOpt != NULL)
    {
        /* Yes, a quick reject on the deterministic SIV tag */
        if (_SSFFSReadStored(vol, &ent->current, 0, storedTag, SSF_FS_TAG_SIZE) == false)
        { return false; }
        if (_SSFFSIsEqual(storedTag, tagOpt, SSF_FS_TAG_SIZE) == false) return false;
    }
    else
    {
        /* No, a quick reject on the file CRC */
        if (_SSFFSReadSlot(vol, ent->current.ext[0].sector, ent->current.ext[0].slot, &slot) ==
            false) return false;
        if (slot.fileCRC != SSFCRC32(data, (uint32_t)dataLen, SSF_CRC32_INITIAL)) return false;
    }

    /* Compare the stored bytes in full, so a damaged or forged version is always rewritten */
    _SSFFSSrcBegin(&src, vol, data, tagOpt);
    for (x = 0; (x < SSF_FS_VER_EXT_COUNT(&ent->current)) && isSame; x++)
    {
        /* Is the slot unreadable, not extent x of this version, or past its stored length? */
        if (_SSFFSReadExtentSlot(vol, ent->name, &ent->current, x, at, &slot) == false)
        {
            /* Yes, not the same: the write replaces it, and never reads past the data */
            isSame = false;
            break;
        }
        for (done = 0; done < slot.length; done += chunk)
        {
            chunk = SSF_MIN((uint32_t)slot.length - done, (uint32_t)sizeof(work));
            if (SSF_FS_PORT_READ(vol->ctx, SSF_FS_SECTOR_OFFSET(ent->current.ext[x].sector) +
                                 slot.offset + done, work, chunk) == false)
            { isSame = false; break; }
            _SSFFSSrcRead(&src, want, chunk);
            if (_SSFFSIsEqual(work, want, chunk) == false) isEqual = false;
        }
        at += slot.length;
    }
    /* Do the extents fall short of the stored length? */
    if (at != storedLen) isSame = false;
    _SSFFSSrcEnd(&src);
    _SSFFSWipe(want, sizeof(want));
    return isSame && isEqual;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns the suspect entry named nameStr, or -1.                                               */
/* --------------------------------------------------------------------------------------------- */
static int16_t _SSFFSFindSuspect(const SSFFSVol_t *vol, const char *nameStr)
{
    uint16_t e;

    SSF_REQUIRE(vol != NULL);
    SSF_REQUIRE(nameStr != NULL);

    for (e = 0; e < SSF_FS_MAX_FILES; e++)
    {
        /* Is it a suspect entry of this name? */
        if ((vol->entry[e].flags & SSF_FS_ENTRY_SUSPECT) &&
            (strcmp(vol->entry[e].name, nameStr) == 0)) return (int16_t)e;
    }
    return -1;
}

/* --------------------------------------------------------------------------------------------- */
/* Resolves suspect entry e from flash, as Mount does; true if it is in use, false if free.      */
/* --------------------------------------------------------------------------------------------- */
static SSF_NOINLINE bool _SSFFSRecheckSuspect(SSFFSVol_t *vol, uint16_t e)
{
    SSFFSMountScratch_t scr[SSF_FS_MAX_FILES];
    SSFFSEntry_t *ent;

    SSF_REQUIRE(vol != NULL);
    SSF_REQUIRE(e < SSF_FS_MAX_FILES);
    SSF_REQUIRE(vol->entry[e].flags == SSF_FS_ENTRY_SUSPECT);

    ent = &vol->entry[e];
    ent->flags = SSF_FS_ENTRY_IN_USE;
    memset(scr, 0, sizeof(scr));
    scr[e].isPending = true;
    _SSFFSMountResolve(vol, scr);
    /* Is there nothing to keep? The entry is free for good */
    if ((ent->flags & (SSF_FS_ENTRY_HAS_CURRENT | SSF_FS_ENTRY_TOMB_NEEDED)) == 0)
    {
        memset(ent, 0, sizeof(SSFFSEntry_t));
        return false;
    }
    /* The record misread at Mount is back: its bytes are live */
    _SSFFSCountLive(vol);
    return true;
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
/* Returns true if sector i may still hold records a later Mount reads.                          */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFFSMayHoldRecords(const SSFFSVol_t *vol, uint16_t i)
{
    const SSFFSSector_t *sec;

    SSF_REQUIRE(vol != NULL);

    sec = &vol->sector[i];
    if (sec->slotCount == 0) return false;
    /* Is it a data sector? */
    if (sec->state == SSF_FS_SECTOR_DATA) return true;
    /* Is it a needs-erase, erasing or excluded sector, the ones not yet blank, obsolete or not? */
    return (sec->state == SSF_FS_SECTOR_NEEDS_ERASE) || (sec->state == SSF_FS_SECTOR_ERASING) ||
           (sec->state == SSF_FS_SECTOR_EXCLUDED);
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if a sector that is not a data sector holds a record of nameStr.                 */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFFSIsNameHeld(SSFFSVol_t *vol, const char *nameStr)
{
    /* A later Mount may still read that sector and find the name again */
    SSFFSSlot_t slot;
    uint16_t i;
    uint16_t k;

    SSF_REQUIRE(vol != NULL);
    SSF_REQUIRE(nameStr != NULL);

    for (i = 0; i < vol->sectorCount; i++)
    {
        /* Is it in the index already, or can it hold no record? */
        if ((vol->sector[i].state == SSF_FS_SECTOR_DATA) ||
            (_SSFFSMayHoldRecords(vol, i) == false)) continue;
        for (k = 0; k < vol->sector[i].slotCount; k++)
        {
            /* Is it a readable file slot of this name? */
            if (_SSFFSReadSlot(vol, i, k, &slot) &&
                ((slot.flags & SSF_FS_SLOT_FLAG_TOMBSTONE) == 0) &&
                (strcmp(slot.name, nameStr) == 0)) return true;
        }
    }
    return false;
}

static SSFFSOutcome_t _SSFFSVoidName(SSFFSVol_t *vol, int16_t f);
static bool _SSFFSIsStatusErased(SSFFSVol_t *vol, uint16_t i, uint16_t k);
static void _SSFFSVoidSlot(SSFFSVol_t *vol, uint16_t i, uint16_t k);

/* --------------------------------------------------------------------------------------------- */
/* Returns a free entry for a new name, or -1; suspects are checked again and voided for one.    */
/* --------------------------------------------------------------------------------------------- */
static int16_t _SSFFSTakeEntry(SSFFSVol_t *vol)
{
    /* A weak bit may read right later: flash would hold a name too many, which fails Mount */
    char name[SSF_FS_NAME_MAX_LEN + 1];
    SSFFSEntry_t *ent;
    uint16_t e;
    int16_t f;

    SSF_REQUIRE(vol != NULL);

    f = _SSFFSFreeEntry(vol);
    /* Is there none, or one that is no suspect? */
    if ((f < 0) || ((vol->entry[f].flags & SSF_FS_ENTRY_SUSPECT) == 0)) return f;
    for (e = 0; e < SSF_FS_MAX_FILES; e++)
    {
        ent = &vol->entry[e];
        /* Is the entry not suspect, or does a record still name it? */
        if (((ent->flags & SSF_FS_ENTRY_SUSPECT) == 0) || _SSFFSIsNameHeld(vol, ent->name))
        { continue; }
        memcpy(name, ent->name, sizeof(name));
        if (_SSFFSRecheckSuspect(vol, e)) continue;
        /* Still failing: the entry keeps the name while its records are voided */
        memcpy(ent->name, name, sizeof(ent->name));
        ent->flags = SSF_FS_ENTRY_SUSPECT;
        if (_SSFFSVoidName(vol, (int16_t)e) != SSF_FS_OUTCOME_OK) continue;
        memset(ent, 0, sizeof(SSFFSEntry_t));
        return (int16_t)e;
    }
    /* No suspect could go; an erase finished on the way may have freed a deletion record's entry */
    f = _SSFFSFreeEntry(vol);
    return ((f >= 0) && ((vol->entry[f].flags & SSF_FS_ENTRY_SUSPECT) == 0)) ? f : -1;
}

/* --------------------------------------------------------------------------------------------- */
/* After an erase, frees tombstones whose older records are gone from every sector Mount reads.  */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSReleaseTombs(SSFFSVol_t *vol, bool isDo)
{
    /* With isDo false nothing is programmed: a release that needs a void first stays owed */
    bool needed[SSF_FS_MAX_FILES];
    SSFFSSlot_t slot;
    SSFFSEntry_t *ent;
    uint16_t i;
    uint16_t k;
    uint16_t e;
    int16_t f;
    bool isAny = false;
    bool isOwed = false;
    bool isAnswering;

    SSF_REQUIRE(vol != NULL);

    for (e = 0; e < SSF_FS_MAX_FILES; e++)
    { if (vol->entry[e].flags & SSF_FS_ENTRY_TOMB_NEEDED) isAny = true; }
    /* Is no tombstone needed? */
    if (isAny == false) return;

    memset(needed, 0, sizeof(needed));
    vol->readGuard = SSF_FS_GUARD_ON;
    for (i = 0; i < vol->sectorCount; i++)
    {
        if (_SSFFSMayHoldRecords(vol, i) == false) continue;
        for (k = 0; k < vol->sector[i].slotCount; k++)
        {
            if (_SSFFSReadSlot(vol, i, k, &slot) == false)
            {
                /* Any name's older record, if it reads right later: is it to be voided first? */
                if ((vol->sector[i].state == SSF_FS_SECTOR_DATA) &&
                    _SSFFSIsStatusErased(vol, i, k))
                {
                    if (isDo) _SSFFSVoidSlot(vol, i, k);
                    else isOwed = true;
                }
                continue;
            }
            if (slot.flags & SSF_FS_SLOT_FLAG_TOMBSTONE) continue;
            f = _SSFFSFind(vol, slot.name);
            /* Is it a record older than its name's needed tombstone? */
            if ((f >= 0) && (vol->entry[f].flags & SSF_FS_ENTRY_TOMB_NEEDED) &&
                (slot.sequence < vol->entry[f].tombSequence)) needed[f] = true;
        }
    }
    isAnswering = (vol->readGuard != SSF_FS_GUARD_SILENT);
    vol->readGuard = SSF_FS_GUARD_OFF;
    /* Did the flash not answer? An older record may be there unread: look again later */
    if ((isAnswering == false) || isOwed)
    {
        vol->isReleaseOwed = true;
        return;
    }
    for (e = 0; e < SSF_FS_MAX_FILES; e++)
    {
        ent = &vol->entry[e];
        /* Is there no needed tombstone, or does an older record still need it? */
        if (((ent->flags & SSF_FS_ENTRY_TOMB_NEEDED) == 0) || needed[e]) continue;
        _SSFFSSubLive(&vol->sector[ent->tomb.sector], SSF_FS_TOMB_REGION);
        ent->flags &= (uint8_t)((~SSF_FS_ENTRY_TOMB_NEEDED) & 0xFFu);
        /* Was the entry only a tombstone? */
        if ((ent->flags & SSF_FS_ENTRY_HAS_CURRENT) == 0) _SSFFSFreeOrSuspect(ent);
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if any sector of vol needs an erase.                                             */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFFSIsAnyNeedsErase(const SSFFSVol_t *vol)
{
    uint16_t i;

    SSF_REQUIRE(vol != NULL);

    for (i = 0; i < vol->sectorCount; i++)
    { if (vol->sector[i].state == SSF_FS_SECTOR_NEEDS_ERASE) return true; }
    return false;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if any sector of vol has an erase started and not finished.                      */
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
/* Releases the tombstones finished erases freed, if owed and no erase is running.               */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSReleaseIfOwed(SSFFSVol_t *vol, bool isDo)
{
    /* A read would wait for an erase, and a sector still erasing keeps its tombstones needed */
    SSF_REQUIRE(vol != NULL);

    /* Is the release owed, and no erase in flight? */
    if (vol->isReleaseOwed && (_SSFFSIsAnyErasing(vol) == false))
    {
        vol->isReleaseOwed = false;
        _SSFFSReleaseTombs(vol, isDo);
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Finishes started erases if idle or isWait, and releases tombstones: OK or DEVICE.             */
/* --------------------------------------------------------------------------------------------- */
static SSFFSOutcome_t _SSFFSFinishErases(SSFFSVol_t *vol, bool isWait)
{
    SSFFSOutcome_t result = SSF_FS_OUTCOME_OK;
    uint16_t i;

    SSF_REQUIRE(vol != NULL);

    /* Is there an erase to finish, and may it be finished now? */
    if (_SSFFSIsAnyErasing(vol) && (isWait || (SSF_FS_PORT_IS_BUSY(vol->ctx) == false)))
    {
        for (i = 0; i < vol->sectorCount; i++)
        {
            if (vol->sector[i].state != SSF_FS_SECTOR_ERASING) continue;
            if (_SSFFSFinishErase(vol, i) == false) result = SSF_FS_OUTCOME_DEVICE;
        }
        vol->isReleaseOwed = true;
    }
    _SSFFSReleaseIfOwed(vol, true);
    return result;
}

/* --------------------------------------------------------------------------------------------- */
/* Finishes every started erase if the device is idle: OK, or DEVICE on a failure.               */
/* --------------------------------------------------------------------------------------------- */
static SSFFSOutcome_t _SSFFSFinishIdle(SSFFSVol_t *vol)
{
    SSF_REQUIRE(vol != NULL);

    return _SSFFSFinishErases(vol, false);
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if the status unit of slot k of sector i reads erased twice.                     */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFFSIsStatusErased(SSFFSVol_t *vol, uint16_t i, uint16_t k)
{
    /* One wrong read must not have it programmed again */
    uint8_t status[SSF_FS_PROGRAM_UNIT];
    uint8_t n;

    SSF_REQUIRE(vol != NULL);

    for (n = 0; n < 2u; n++)
    {
        /* Does it not read, or is it marked already? */
        if ((_SSFFSRead(vol, SSF_FS_STATUS_OFFSET(i, k), status, sizeof(status)) == false) ||
            (_SSFFSIsErased(status, sizeof(status)) == false)) return false;
    }
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Voids slot k of sector i, unless its status unit is unreadable or programmed already.         */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSVoidSlot(SSFFSVol_t *vol, uint16_t i, uint16_t k)
{
    uint8_t status[SSF_FS_PROGRAM_UNIT];

    SSF_REQUIRE(vol != NULL);

    if (_SSFFSIsStatusErased(vol, i, k) == false) return;
    memset(status, 0, sizeof(status));
    (void)_SSFFSProgramVerify(vol->ctx, SSF_FS_STATUS_OFFSET(i, k), status, sizeof(status));
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if slot k of sector i, whole now, was lost at Mount and is not in the index.     */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFFSWasLost(const SSFFSVol_t *vol, uint16_t i, uint16_t k, const SSFFSSlot_t *slot)
{
    /* A weak bit changed since, so it must not count later */
    const SSFFSEntry_t *ent;
    uint8_t n;
    int16_t f;

    SSF_REQUIRE((vol != NULL) && (slot != NULL));

    for (n = 0; n < vol->lostCount; n++)
    { if ((vol->lost[n].sector == i) && (vol->lost[n].slot == k)) break; }
    if (n == vol->lostCount) return false;

    f = _SSFFSFind(vol, slot->name);
    /* Does the index not have the name? */
    if (f < 0) return true;
    ent = &vol->entry[f];
    if (slot->flags & SSF_FS_SLOT_FLAG_TOMBSTONE)
    {
        return ((ent->flags & SSF_FS_ENTRY_HAS_TOMB) == 0) ||
               (slot->sequence != ent->tombSequence);
    }
    return (((ent->flags & SSF_FS_ENTRY_HAS_CURRENT) == 0) ||
            (slot->sequence != ent->current.sequence)) &&
           (((ent->flags & SSF_FS_ENTRY_HAS_PREVIOUS) == 0) ||
            (slot->sequence != ent->previous.sequence));
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if slot k of sector i is a file's record that the index has at another place.    */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFFSIsUnusedCopy(const SSFFSVol_t *vol, uint16_t i, uint16_t k,
                               const SSFFSSlot_t *slot)
{
    /* A relocation that was cut left it; it may be weak, and tie later with a copy read back */
    const SSFFSEntry_t *ent;
    const SSFFSVersion_t *ver;
    int16_t f;

    SSF_REQUIRE((vol != NULL) && (slot != NULL));

    f = _SSFFSFind(vol, slot->name);
    /* Is it a deletion record, which has its pair, or of no file in the index? */
    if (((slot->flags & SSF_FS_SLOT_FLAG_TOMBSTONE) != 0) || (f < 0)) return false;
    ent = &vol->entry[f];
    /* Is it of the current version, of the previous one, or of neither? */
    if ((ent->flags & SSF_FS_ENTRY_HAS_CURRENT) && (slot->sequence == ent->current.sequence))
    { ver = &ent->current; }
    else if ((ent->flags & SSF_FS_ENTRY_HAS_PREVIOUS) &&
             (slot->sequence == ent->previous.sequence))
    { ver = &ent->previous; }
    else return false;
    if (slot->extIndex >= SSF_FS_VER_EXT_COUNT(ver)) return false;
    return (ver->ext[slot->extIndex].sector != i) || (ver->ext[slot->extIndex].slot != k);
}

/* --------------------------------------------------------------------------------------------- */
/* Voids every lost slot outside sector v; returns false if the flash does not answer.           */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFFSVoidLost(SSFFSVol_t *vol, uint16_t v)
{
    /* One may read whole later, and bring a removed file back once v's records stop counting */
    SSFFSSlot_t slot;
    uint16_t i;
    uint16_t k;
    uint8_t state;
    bool isAnswering;

    SSF_REQUIRE(vol != NULL);

    vol->readGuard = SSF_FS_GUARD_ON;
    for (i = 0; i < vol->sectorCount; i++)
    {
        state = vol->sector[i].state;
        /* Is it the sector being reclaimed, or one with no slots to void? */
        if ((i == v) ||
            ((state != SSF_FS_SECTOR_DATA) && (state != SSF_FS_SECTOR_NEEDS_ERASE))) continue;
        for (k = 0; k < vol->sector[i].slotCount; k++)
        {
            /* Is it valid, at Mount too, and with an entry (first change) or its only copy? */
            if (_SSFFSReadSlot(vol, i, k, &slot) &&
                (_SSFFSWasLost(vol, i, k, &slot) == false) &&
                ((v != SSF_FS_NO_SECTOR) ? (_SSFFSIsUnusedCopy(vol, i, k, &slot) == false) :
                 ((slot.flags & SSF_FS_SLOT_FLAG_TOMBSTONE) ||
                  (_SSFFSFind(vol, slot.name) >= 0) ||
                  (_SSFFSFindSuspect(vol, slot.name) >= 0)))) continue;
            /* No, void it */
            _SSFFSVoidSlot(vol, i, k);
        }
    }
    isAnswering = (vol->readGuard != SSF_FS_GUARD_SILENT);
    vol->readGuard = SSF_FS_GUARD_OFF;
    return isAnswering;
}

/* --------------------------------------------------------------------------------------------- */
/* Starts the erase of needs-erase sector v and finishes it if it can: OK or DEVICE.             */
/* --------------------------------------------------------------------------------------------- */
static SSFFSOutcome_t _SSFFSEraseStart(SSFFSVol_t *vol, uint16_t v)
{
    /* If Mount found v with no header the port waits, or short boots would erase it for ever */
    SSFFSSector_t *sec;

    SSF_REQUIRE(vol != NULL);

    sec = &vol->sector[v];
    SSF_REQUIRE(sec->state == SSF_FS_SECTOR_NEEDS_ERASE);
    /* Did the erase fail to start? */
    if (SSF_FS_PORT_ERASE_START(vol->ctx, SSF_FS_SECTOR_OFFSET(v)) == false)
    {
        /* Yes, exclude the sector until the next Mount */
        sec->state = SSF_FS_SECTOR_EXCLUDED;
        vol->refusedSector = v;
        return SSF_FS_OUTCOME_DEVICE;
    }
    /* slotCount stays until the blank check passes: its records may keep tombstones needed */
    sec->state = SSF_FS_SECTOR_ERASING;
    sec->dataBottom = SSF_FS_SECTOR_SIZE;
    sec->liveBytes = 0;

    /* Had it a header at Mount, may a change come first, and is the device busy? */
    if (((sec->marks & (SSF_FS_MARK_NO_HEADER | SSF_FS_MARK_LEFTOVER)) == 0) &&
        SSF_FS_PORT_IS_BUSY(vol->ctx))
    { return SSF_FS_OUTCOME_OK; }
    /* No, finish the erase now */
    if (_SSFFSFinishErase(vol, v) == false) return SSF_FS_OUTCOME_DEVICE;
    vol->isReleaseOwed = true;
    _SSFFSReleaseIfOwed(vol, true);
    return SSF_FS_OUTCOME_OK;
}

/* --------------------------------------------------------------------------------------------- */
/* Erases sectors that must go before a change; false on a failure, the sector excluded.         */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFFSEraseLeftovers(SSFFSVol_t *vol)
{
    /* A header that reads good later would end this volume; a record could bring a file back */
    bool isOK = true;
    uint16_t i;

    SSF_REQUIRE(vol != NULL);

    for (i = 0; i < vol->sectorCount; i++)
    {
        /* Did the erase of such a sector not start? */
        if (((vol->sector[i].marks & SSF_FS_MARK_LEFTOVER) != 0) &&
            (vol->sector[i].state == SSF_FS_SECTOR_NEEDS_ERASE) &&
            (_SSFFSEraseStart(vol, i) != SSF_FS_OUTCOME_OK)) isOK = false;
    }
    return isOK;
}

/* --------------------------------------------------------------------------------------------- */
/* Voids lost slots and erases leftovers before the first change after a Mount; false if not.    */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFFSSettleLost(SSFFSVol_t *vol)
{
    /* One that read whole later could win over the result acknowledged now */
    SSF_REQUIRE(vol != NULL);

    /* Are lost slots owed their void marks, and all marked now? */
    if (vol->isLostOwed && _SSFFSVoidLost(vol, SSF_FS_NO_SECTOR)) vol->isLostOwed = false;
    return (vol->isLostOwed == false) && _SSFFSEraseLeftovers(vol);
}

/* --------------------------------------------------------------------------------------------- */
/* Reads slot k of sector i, at most twice: OK, CORRUPT if a read fails, or OLDER_VERSION.       */
/* --------------------------------------------------------------------------------------------- */
static SSFFSOutcome_t _SSFFSReadLiveSlot(const SSFFSVol_t *vol, uint16_t i, uint16_t k,
                                         SSFFSSlot_t *slotOut)
{
    /* OLDER_VERSION: it decoded at Mount and does not on two reads, so it decayed since */
    uint8_t buf[SSF_FS_SLOT_SIZE];
    uint8_t c;
    bool isFailed = false;

    SSF_REQUIRE((vol != NULL) && (slotOut != NULL));

    /* A slot that does not read or decode is read again: one wrong read is not decay */
    for (c = 0; c < 2u; c++)
    {
        if (SSF_FS_PORT_READ(vol->ctx, SSF_FS_SLOT_OFFSET(i, k), buf, sizeof(buf)) == false)
        { isFailed = true; }
        else if (_SSFFSIsSlotGood(vol, i, k, buf, slotOut) && _SSFFSIsDataPlaced(slotOut, k))
        { return SSF_FS_OUTCOME_OK; }
    }
    /* Decay only if both reads answered: after a failed read the record is kept, not dropped */
    return isFailed ? SSF_FS_OUTCOME_CORRUPT : SSF_FS_OUTCOME_OLDER_VERSION;
}

/* --------------------------------------------------------------------------------------------- */
/* Copies slot k of victim v to dest: OK, DEVICE, CORRUPT (unread) or OLDER_VERSION (decayed).   */
/* --------------------------------------------------------------------------------------------- */
static SSFFSOutcome_t _SSFFSCopyRecord(SSFFSVol_t *vol, uint16_t v, uint16_t k, uint16_t dest,
                                       SSFFSLoc_t *locOut)
{
    /* *locOut is kept on a failure */
    SSFFSOutcome_t result;
    SSFFSSlot_t slot;
    SSFFSLoc_t copyLoc;
    uint32_t crc;
    uint8_t c;

    SSF_REQUIRE((vol != NULL) && (locOut != NULL));
    SSF_REQUIRE((v < vol->sectorCount) && (dest < vol->sectorCount));

    /* Is the source unreadable or decayed? Checked first, so nothing is written for it */
    result = _SSFFSReadLiveSlot(vol, v, k, &slot);
    if (result != SSF_FS_OUTCOME_OK) return result;
    /* Does the source's data read and pass its CRC? Read once more: one wrong read is not decay */
    result = SSF_FS_OUTCOME_OLDER_VERSION;
    for (c = 0; (slot.flags & SSF_FS_SLOT_FLAG_TOMBSTONE) == 0; c++)
    {
        crc = SSF_CRC32_INITIAL;
        if (_SSFFSCRCData(vol, v, slot.offset, slot.length, &crc) == false)
        { result = SSF_FS_OUTCOME_CORRUPT; }
        else if (crc == slot.extCRC) break;
        /* Was it the second read? Unreadable if either failed; else it decayed since Mount */
        if (c > 0u) return result;
    }
    /* The copy is one generation newer, so Mount keeps the source until v is obsolete */
    slot.flags = (uint8_t)((slot.flags & (uint8_t)((~SSF_FS_SLOT_FLAG_GEN_MASK) & 0xFFu)) |
                           ((slot.flags + SSF_FS_SLOT_FLAG_GEN_ONE) & SSF_FS_SLOT_FLAG_GEN_MASK));
    /* Did the destination not open, or the copy not land? */
    if ((_SSFFSOpenSector(vol, dest) == false) ||
        (_SSFFSWriteExtent(vol, dest, &slot, NULL, SSF_FS_SECTOR_OFFSET(v) + slot.offset,
                           &copyLoc, NULL) == false))
    { return SSF_FS_OUTCOME_DEVICE; }
    *locOut = copyLoc;
    _SSFFSMoveLive(vol, v, dest, SSF_FS_SLOT_REGION +
                   (((slot.flags & SSF_FS_SLOT_FLAG_TOMBSTONE) == 0) ?
                    SSF_FS_ROUND_UP_PU((uint32_t)slot.length) : 0u));
    return SSF_FS_OUTCOME_OK;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if ent's tombstone has a readable copy in the slot after or before, in *kOut.    */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFFSTombCopySlot(SSFFSVol_t *vol, const SSFFSEntry_t *ent, uint16_t *kOut)
{
    SSFFSSlot_t slot;
    uint16_t i;
    uint16_t k;
    uint8_t c;

    SSF_REQUIRE((vol != NULL) && (ent != NULL) && (kOut != NULL));

    i = ent->tomb.sector;
    for (c = 0; c < 2u; c++)
    {
        /* Is it the first try, the slot after? */
        if (c == 0u) k = (uint16_t)(ent->tomb.slot + 1u);
        /* No, is there no slot before? */
        else if (ent->tomb.slot == 0u) break;
        /* No, the slot before */
        else k = (uint16_t)(ent->tomb.slot - 1u);
        if (k >= vol->sector[i].slotCount) continue;
        if (_SSFFSReadSlot(vol, i, k, &slot) == false) continue;
        /* Is it not a tombstone of the same name and sequence? */
        if (((slot.flags & SSF_FS_SLOT_FLAG_TOMBSTONE) == 0) ||
            (slot.sequence != ent->tombSequence) || (strcmp(slot.name, ent->name) != 0)) continue;
        *kOut = k;
        return true;
    }
    return false;
}

/* --------------------------------------------------------------------------------------------- */
/* Writes ent's tombstone pair to dest from the index, as v has no copy that reads.              */
/* --------------------------------------------------------------------------------------------- */
static SSFFSOutcome_t _SSFFSRebuildTomb(SSFFSVol_t *vol, SSFFSEntry_t *ent, uint16_t v,
                                        uint16_t dest)
{
    SSFFSSlot_t slot;
    SSFFSLoc_t loc;
    SSFFSLoc_t copyLoc;

    SSF_REQUIRE((vol != NULL) && (ent != NULL));
    SSF_REQUIRE((v < vol->sectorCount) && (dest < vol->sectorCount));

    /* The sequence is kept: a newer one would also delete a later version of the name */
    memset(&slot, 0, sizeof(slot));
    memcpy(slot.name, ent->name, strlen(ent->name));
    slot.flags = SSF_FS_SLOT_FLAG_TOMBSTONE;
    slot.extCount = 1;
    slot.sequence = ent->tombSequence;
    /* Did the destination not open, or the record not land? */
    if ((_SSFFSOpenSector(vol, dest) == false) ||
        (_SSFFSWriteExtent(vol, dest, &slot, NULL, 0, &loc, NULL) == false))
    { return SSF_FS_OUTCOME_DEVICE; }
    /* The first copy takes the pair's accounting, as a relocated pair's does */
    ent->tomb = loc;
    _SSFFSMoveLive(vol, v, dest, SSF_FS_TOMB_REGION);
    if (_SSFFSWriteExtent(vol, dest, &slot, NULL, 0, &copyLoc, NULL) == false)
    {
        vol->isTombOwed = true;
        return SSF_FS_OUTCOME_DEVICE;
    }
    return SSF_FS_OUTCOME_OK;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if ver's extents in victim v fit dest beside the rest of v's live records.       */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFFSFitsWithRest(SSFFSVol_t *vol, const SSFFSVersion_t *ver, uint16_t v,
                               uint16_t dest)
{
    SSFFSSlot_t slot;
    uint32_t bytes;
    uint8_t x;

    SSF_REQUIRE((vol != NULL) && (ver != NULL));

    bytes = vol->sector[v].liveBytes + SSF_FS_SLOT_REGION;
    if (dest == SSF_FS_NO_SECTOR) return false;
    for (x = 0; x < SSF_FS_VER_EXT_COUNT(ver); x++)
    {
        if (ver->ext[x].sector != v) continue;
        if (_SSFFSReadSlot(vol, v, ver->ext[x].slot, &slot) == false) return false;
        bytes += SSF_FS_SLOT_REGION + SSF_FS_ROUND_UP_PU((uint32_t)slot.length);
    }
    /* A sector being erased keeps its slot count, but will be empty */
    return ((int32_t)bytes <= (_SSFFSIsEmpty(&vol->sector[dest]) ? (int32_t)SSF_FS_SECTOR_CAP :
                               _SSFFSRoom(&vol->sector[dest])));
}

/* --------------------------------------------------------------------------------------------- */
/* Points extent x of ent, decayed in victim v, at a copy in another sector; false if none.      */
/* --------------------------------------------------------------------------------------------- */
static SSF_NOINLINE bool _SSFFSUseOtherCopy(SSFFSVol_t *vol, SSFFSEntry_t *ent, uint8_t x,
                                            uint16_t v)
{
    /* A relocation that a cut left beside its source is such a copy */
    SSFFSSlot_t slot;
    uint16_t i;
    uint16_t k;

    SSF_REQUIRE((vol != NULL) && (ent != NULL));
    SSF_REQUIRE(x < SSF_FS_VER_EXT_COUNT(&ent->current));
    SSF_REQUIRE(ent->current.ext[x].sector == v);

    for (i = 0; i < vol->sectorCount; i++)
    {
        /* Is it v, or no data sector? One excluded as an unreadable source still counts */
        if ((i == v) || ((vol->sector[i].state != SSF_FS_SECTOR_DATA) &&
                         ((vol->sector[i].state != SSF_FS_SECTOR_EXCLUDED) ||
                          ((vol->sector[i].marks & SSF_FS_MARK_SOURCE) == 0)))) continue;
        for (k = 0; k < vol->sector[i].slotCount; k++)
        {
            /* Is it a copy of the same extent, by name and sequence, with its data intact? */
            if ((_SSFFSReadSlot(vol, i, k, &slot) == false) ||
                (slot.flags & SSF_FS_SLOT_FLAG_TOMBSTONE) ||
                (slot.sequence != ent->current.sequence) || (slot.extIndex != x) ||
                (slot.extCount != SSF_FS_VER_EXT_COUNT(&ent->current)) ||
                (strcmp(slot.name, ent->name) != 0) ||
                (_SSFFSIsExtentGood(vol, i, &slot) == false)) continue;
            /* Yes, the index takes it */
            ent->current.ext[x].sector = i;
            ent->current.ext[x].slot = k;
            _SSFFSMoveLive(vol, v, i,
                           SSF_FS_SLOT_REGION + SSF_FS_ROUND_UP_PU((uint32_t)slot.length));
            return true;
        }
    }
    return false;
}

/* --------------------------------------------------------------------------------------------- */
/* Drops ent's decayed current version for the previous; true if that has extents in v.          */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFFSDropDecayed(SSFFSVol_t *vol, SSFFSEntry_t *ent, uint16_t v, uint16_t dest)
{
    /* One with extents in v must fit dest beside the rest of v, else the file is gone */
    bool isPrevious;
    bool isInV = false;
    uint8_t x;

    SSF_REQUIRE((vol != NULL) && (ent != NULL));
    SSF_REQUIRE(ent->flags & SSF_FS_ENTRY_HAS_CURRENT);

    /* The current version leaves the index first, so v's live bytes are what is left to copy */
    if (_SSFFSAdjustLive(vol, &ent->current, false) == false)
    {
        ent->flags &= (uint8_t)((~SSF_FS_ENTRY_HAS_CURRENT) & 0xFFu);
        _SSFFSCountLive(vol);
    }
    memset(&ent->current, 0, sizeof(SSFFSVersion_t));
    ent->flags &= (uint8_t)((~(SSF_FS_ENTRY_HAS_CURRENT | SSF_FS_ENTRY_OLDER_VERSION)) & 0xFFu);

    isPrevious = ((ent->flags & SSF_FS_ENTRY_HAS_PREVIOUS) != 0);
    for (x = 0; isPrevious && (x < SSF_FS_VER_EXT_COUNT(&ent->previous)); x++)
    { if (ent->previous.ext[x].sector == v) isInV = true; }
    /* Does the previous version lie in v, and not fit dest beside the rest? */
    if (isInV && (_SSFFSFitsWithRest(vol, &ent->previous, v, dest) == false)) isPrevious = false;
    /* Is there a previous version to fall back to? */
    if (isPrevious)
    {
        /* Yes, it becomes current */
        ent->current = ent->previous;
        ent->flags |= (uint8_t)(SSF_FS_ENTRY_HAS_CURRENT | SSF_FS_ENTRY_OLDER_VERSION);
        if (_SSFFSAdjustLive(vol, &ent->current, true) == false) _SSFFSCountLive(vol);
    }
    else
    {
        /* No, the file is gone; the entry stays for a needed tombstone, else as a suspect */
        isInV = false;
        if ((ent->flags & SSF_FS_ENTRY_TOMB_NEEDED) == 0)
        {
            ent->flags |= SSF_FS_ENTRY_OLDER_VERSION;
            _SSFFSFreeOrSuspect(ent);
        }
    }
    memset(&ent->previous, 0, sizeof(SSFFSVersion_t));
    ent->flags &= (uint8_t)((~SSF_FS_ENTRY_HAS_PREVIOUS) & 0xFFu);
    return isInV;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if another sector than v holds a header of this volume that Mount reads.         */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFFSHasOtherHeader(const SSFFSVol_t *vol, uint16_t v)
{
    /* One of an older generation, left by Format, would bring the old volume back */
    SSFFSHeader_t hdr;
    uint16_t i;
    uint8_t state;

    SSF_REQUIRE(vol != NULL);

    for (i = 0; i < vol->sectorCount; i++)
    {
        if (i == v) continue;
        state = vol->sector[i].state;
        if (state == SSF_FS_SECTOR_DATA) return true;
        /* Does a sector set aside still read this volume's header? */
        if (((state == SSF_FS_SECTOR_NEEDS_ERASE) || (state == SSF_FS_SECTOR_EXCLUDED)) &&
            _SSFFSReadAnyHeader(vol->ctx, vol, i, &hdr, NULL) &&
            (hdr.generation == vol->generation)) return true;
    }
    return false;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true unless erasing v would leave no header and no other sector can be given one.     */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFFSKeepHeader(SSFFSVol_t *vol, uint16_t v)
{
    /* A cut in that erase would leave the volume NOT_FORMATTED */
    SSFFSHeader_t hdr;
    uint16_t i;
    uint8_t readErrs;
    uint8_t pass;
    uint8_t state;

    SSF_REQUIRE(vol != NULL);

    /* Had v no header at Mount (it is none to lose), or does another sector hold one? */
    if ((vol->sector[v].marks & SSF_FS_MARK_NO_HEADER) || _SSFFSHasOtherHeader(vol, v)) return true;
    /* No, give one: an erase in flight first, then one to erase */
    for (pass = 0; pass < 2u; pass++)
    {
        for (i = 0; i < vol->sectorCount; i++)
        {
            if (i == v) continue;
            state = vol->sector[i].state;
            /* Is it erasing? Finishing it writes its header; its tombstones wait */
            if ((pass == 0u) && (state == SSF_FS_SECTOR_ERASING))
            {
                vol->isReleaseOwed = true;
                if (_SSFFSFinishErase(vol, i)) return true;
            }
            /* Does it need an erase, with no header (a cut, or a header write failed)? */
            else if ((pass == 1u) && (state == SSF_FS_SECTOR_NEEDS_ERASE))
            {
                /* Had it one at Mount, and does that not read now? Then it may be the last one */
                if (((vol->sector[i].marks & SSF_FS_MARK_NO_HEADER) == 0) &&
                    (_SSFFSReadAnyHeader(vol->ctx, vol, i, &hdr, &readErrs) == false) &&
                    (readErrs > 0u)) continue;
                if (_SSFFSEraseStart(vol, i) != SSF_FS_OUTCOME_OK) continue;
                /* Is the erase still running? */
                if (vol->sector[i].state == SSF_FS_SECTOR_ERASING)
                {
                    vol->isReleaseOwed = true;
                    if (_SSFFSFinishErase(vol, i) == false) continue;
                }
                if (vol->sector[i].state == SSF_FS_SECTOR_DATA) return true;
            }
        }
    }
    return false;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if sector v holds a record of the index that a reclaim of it must copy.          */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFFSHasRecordsIn(const SSFFSVol_t *vol, uint16_t v)
{
    const SSFFSEntry_t *ent;
    uint16_t e;
    uint8_t x;

    SSF_REQUIRE(vol != NULL);

    for (e = 0; e < SSF_FS_MAX_FILES; e++)
    {
        ent = &vol->entry[e];
        /* Is its deletion record in the sector? */
        if ((ent->flags & SSF_FS_ENTRY_TOMB_NEEDED) && (ent->tomb.sector == v)) return true;
        if ((ent->flags & SSF_FS_ENTRY_HAS_CURRENT) == 0) continue;
        for (x = 0; x < SSF_FS_VER_EXT_COUNT(&ent->current); x++)
        { if (ent->current.ext[x].sector == v) return true; }
    }
    return false;
}

/* --------------------------------------------------------------------------------------------- */
/* Plans the step that takes data sector v's live records into stepOut; false if none can.       */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFFSReclaimPlan(SSFFSVol_t *vol, uint16_t v, SSFFSStep_t *stepOut)
{
    uint64_t after;

    SSF_REQUIRE(vol != NULL);
    SSF_REQUIRE((v < vol->sectorCount) && (stepOut != NULL));

    /* Can no step take its live records? */
    if (_SSFFSStepPlan(vol->sector, vol->sectorCount, vol->activeSector, v, stepOut, &after) ==
        false) return false;
    /* Is v planned as holding nothing live, though records are in it? Then count again */
    if ((stepOut->dest == SSF_FS_NO_SECTOR) && _SSFFSHasRecordsIn(vol, v))
    {
        _SSFFSCountLive(vol);
        if (_SSFFSStepPlan(vol->sector, vol->sectorCount, vol->activeSector, v, stepOut,
                           &after) == false) return false;
        SSF_ASSERT(stepOut->dest != SSF_FS_NO_SECTOR);
    }
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Excludes sec, a source reclaim could not read, until the next Mount.                          */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSExcludeSource(SSFFSSector_t *sec)
{
    /* It is not obsolete: its records count, now and at that Mount */
    SSF_REQUIRE(sec != NULL);

    sec->state = SSF_FS_SECTOR_EXCLUDED;
    sec->marks |= SSF_FS_MARK_SOURCE;
}

/* --------------------------------------------------------------------------------------------- */
/* Copies the extents in v of ent's current version to dest; false on a device failure.          */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFFSReclaimCurrent(SSFFSVol_t *vol, uint16_t v, SSFFSEntry_t *ent, uint16_t dest)
{
    SSFFSOutcome_t result;
    uint8_t x;
    bool isAgain;

    SSF_REQUIRE(vol != NULL);
    SSF_REQUIRE((v < vol->sectorCount) && (ent != NULL));

    /* Copy v's extents of the current version; again for a previous one that replaces a decayed */
    do
    {
        isAgain = false;
        for (x = 0; (ent->flags & SSF_FS_ENTRY_HAS_CURRENT) &&
                    (x < SSF_FS_VER_EXT_COUNT(&ent->current)); x++)
        {
            if (ent->current.ext[x].sector != v) continue;
            result = _SSFFSCopyRecord(vol, v, ent->current.ext[x].slot, dest,
                                      &ent->current.ext[x]);
            /* Has its slot or data decayed since Mount? */
            if (result == SSF_FS_OUTCOME_OLDER_VERSION)
            {
                /* Yes, is an intact copy of it in another sector? It takes its place */
                if (_SSFFSUseOtherCopy(vol, ent, x, v)) continue;
                /* No, the version is lost, as a read or a later Mount finds */
                isAgain = _SSFFSDropDecayed(vol, ent, v, dest);
                break;
            }
            /* Was the source unreadable? */
            if (result == SSF_FS_OUTCOME_CORRUPT) _SSFFSExcludeSource(&vol->sector[v]);
            if (result != SSF_FS_OUTCOME_OK) return false;
        }
    } while (isAgain);
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Moves ent's needed tombstone, if in v, to dest as a pair; false on a device failure.          */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFFSReclaimTomb(SSFFSVol_t *vol, uint16_t v, SSFFSEntry_t *ent, uint16_t dest)
{
    SSFFSOutcome_t result;
    SSFFSLoc_t tombLoc;
    SSFFSLoc_t copyLoc;
    uint16_t k;

    SSF_REQUIRE(vol != NULL);
    SSF_REQUIRE((v < vol->sectorCount) && (ent != NULL));

    /* Is the entry's needed tombstone in v? */
    if ((ent->flags & SSF_FS_ENTRY_TOMB_NEEDED) && (ent->tomb.sector == v))
    {
        /* Yes, it moves as a pair, restoring a decayed copy */
        result = _SSFFSCopyRecord(vol, v, ent->tomb.slot, dest, &tombLoc);
        /* Is the indexed copy unreadable or decayed, with a readable one beside it? */
        if (((result == SSF_FS_OUTCOME_CORRUPT) ||
             (result == SSF_FS_OUTCOME_OLDER_VERSION)) && _SSFFSTombCopySlot(vol, ent, &k))
        {
            /* Yes, copy that one instead */
            ent->tomb.slot = k;
            result = _SSFFSCopyRecord(vol, v, k, dest, &tombLoc);
        }
        /* Has every copy decayed? Rebuild the pair from the index */
        if (result == SSF_FS_OUTCOME_OLDER_VERSION)
        { result = _SSFFSRebuildTomb(vol, ent, v, dest); }
        /* Was the first copy made? */
        else if (result == SSF_FS_OUTCOME_OK)
        {
            /* Yes, it takes the pair's accounting even if the second copy fails */
            copyLoc = ent->tomb;
            ent->tomb = tombLoc;
            result = _SSFFSCopyRecord(vol, v, copyLoc.slot, dest, &copyLoc);
            /* Did the second copy fail? */
            if (result != SSF_FS_OUTCOME_OK)
            {
                _SSFFSMoveLive(vol, v, dest, SSF_FS_SLOT_REGION);
                vol->isTombOwed = true;
            }
        }
        /* Was a source unreadable? */
        if (result == SSF_FS_OUTCOME_CORRUPT) _SSFFSExcludeSource(&vol->sector[v]);
        return (result == SSF_FS_OUTCOME_OK);
    }
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Drops ent's previous version if any of its extents is in sector v.                            */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSReclaimPrevious(SSFFSEntry_t *ent, uint16_t v)
{
    uint8_t x;

    SSF_REQUIRE(ent != NULL);

    /* Does the entry have a previous version? */
    if (ent->flags & SSF_FS_ENTRY_HAS_PREVIOUS)
    {
        /* Yes, it is dropped if any of its extents is in v */
        for (x = 0; x < SSF_FS_VER_EXT_COUNT(&ent->previous); x++)
        {
            if (ent->previous.ext[x].sector != v) continue;
            ent->flags &= (uint8_t)((~SSF_FS_ENTRY_HAS_PREVIOUS) & 0xFFu);
            memset(&ent->previous, 0, sizeof(SSFFSVersion_t));
            break;
        }
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Points ent's needed tombstone, if in dest, back at its pair in v; it stays if none reads.     */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSUndoTomb(SSFFSVol_t *vol, SSFFSEntry_t *ent, uint16_t v, uint16_t dest)
{
    SSFFSSlot_t slot;
    uint16_t k;

    SSF_REQUIRE((vol != NULL) && (ent != NULL));
    SSF_REQUIRE((v < vol->sectorCount) && (dest < vol->sectorCount));

    /* Does the entry have no deletion record in the destination? */
    if (((ent->flags & SSF_FS_ENTRY_TOMB_NEEDED) == 0) || (ent->tomb.sector != dest)) return;
    for (k = 0; k < vol->sector[v].slotCount; k++)
    {
        /* Is it not the entry's deletion record? */
        if ((_SSFFSReadSlot(vol, v, k, &slot) == false) ||
            ((slot.flags & SSF_FS_SLOT_FLAG_TOMBSTONE) == 0) ||
            (slot.sequence != ent->tombSequence) || (strcmp(slot.name, ent->name) != 0)) continue;
        ent->tomb.sector = v;
        ent->tomb.slot = k;
        return;
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Points the index back at the records in v that a failed copy put in dest.                     */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSReclaimUndo(SSFFSVol_t *vol, uint16_t v, uint16_t dest)
{
    /* Live records split over both could leave no step room to go on */
    SSFFSEntry_t *ent;
    uint16_t e;
    uint8_t x;

    SSF_REQUIRE(vol != NULL);

    for (e = 0; e < SSF_FS_MAX_FILES; e++)
    {
        ent = &vol->entry[e];
        for (x = 0; (ent->flags & SSF_FS_ENTRY_HAS_CURRENT) &&
                    (x < SSF_FS_VER_EXT_COUNT(&ent->current)); x++)
        {
            /* A record that was in dest before has no other copy, and stays */
            if (ent->current.ext[x].sector == dest) (void)_SSFFSUseOtherCopy(vol, ent, x, dest);
        }
        _SSFFSUndoTomb(vol, ent, v, dest);
    }
    /* Not added up: the count may have been too low for the step to fit, and would be again */
    _SSFFSCountLive(vol);
}

/* --------------------------------------------------------------------------------------------- */
/* Points the index at each unused copy whose own record in the index no longer reads good.      */
/* --------------------------------------------------------------------------------------------- */
static SSF_NOINLINE void _SSFFSTakeCopies(SSFFSVol_t *vol)
{
    /* Reclaim erases or voids unused copies: one may be the last good one of its record */
    SSFFSSlot_t slot;
    SSFFSSlot_t used;
    SSFFSEntry_t *ent;
    SSFFSLoc_t loc;
    uint16_t i = 0;
    uint16_t k = 0;
    bool isFirst = true;

    SSF_REQUIRE(vol != NULL);

    while (_SSFFSNextSlot(vol, &i, &k, &isFirst, &slot))
    {
        if (_SSFFSIsUnusedCopy(vol, i, k, &slot) == false) continue;
        ent = &vol->entry[_SSFFSFind(vol, slot.name)];
        /* Is it of the previous version? Reclaim keeps that only where it stands */
        if (((ent->flags & SSF_FS_ENTRY_HAS_CURRENT) == 0) ||
            (slot.sequence != ent->current.sequence)) continue;
        loc = ent->current.ext[slot.extIndex];
        /* Does the record in the index read good? */
        if (_SSFFSReadSlot(vol, loc.sector, loc.slot, &used) &&
            _SSFFSIsExtentGood(vol, loc.sector, &used)) continue;
        /* No, a copy that does takes its place */
        (void)_SSFFSUseOtherCopy(vol, ent, slot.extIndex, loc.sector);
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Reclaims sector v: moves its live records, then erases it; OK, FULL or DEVICE.                */
/* --------------------------------------------------------------------------------------------- */
static SSFFSOutcome_t _SSFFSReclaimSector(SSFFSVol_t *vol, uint16_t v)
{
    SSFFSStep_t step;
    SSFFSEntry_t *ent;
    SSFFSSector_t *sec;
    uint16_t e;

    SSF_REQUIRE(vol != NULL);
    SSF_REQUIRE(v < vol->sectorCount);

    sec = &vol->sector[v];
    /* Is v a data sector? */
    if (sec->state == SSF_FS_SECTOR_DATA)
    {
        /* Yes, can no step take its live records, those of the copies it needs included? */
        _SSFFSTakeCopies(vol);
        if (_SSFFSReclaimPlan(vol, v, &step) == false) return SSF_FS_OUTCOME_FULL;
        for (e = 0; e < SSF_FS_MAX_FILES; e++)
        {
            ent = &vol->entry[e];
            /* Did a record of the entry not move? */
            if ((_SSFFSReclaimCurrent(vol, v, ent, step.dest) == false) ||
                (_SSFFSReclaimTomb(vol, v, ent, step.dest) == false))
            {
                /* A source that did not read has excluded v: what was copied stays in dest */
                if ((sec->state == SSF_FS_SECTOR_DATA) && (step.dest != SSF_FS_NO_SECTOR))
                { _SSFFSReclaimUndo(vol, v, step.dest); }
                return SSF_FS_OUTCOME_DEVICE;
            }
            _SSFFSReclaimPrevious(ent, v);
        }
        SSF_ASSERT(sec->liveBytes == 0);
        vol->activeSector = step.active;

        /* Mount ignores the deletion records in v once it is marked obsolete */
        if (_SSFFSVoidLost(vol, v) == false) return SSF_FS_OUTCOME_DEVICE;

        /* Program both obsolete units, so a torn erase cannot bring this sector back */
        sec->state = SSF_FS_SECTOR_NEEDS_ERASE;
        sec->marks |= SSF_FS_MARK_OBSOLETE_OWED;
    }
    SSF_REQUIRE(sec->state == SSF_FS_SECTOR_NEEDS_ERASE);
    /* Are its obsolete units owed? If its erase never starts, they keep its records retired */
    if ((sec->marks & SSF_FS_MARK_OBSOLETE_OWED) != 0)
    {
        if (_SSFFSProgramObsolete(vol->ctx, vol->sectorCount, v) == false)
        {
            /* Does the flash answer? Then a unit is bad, and the next try erases without it */
            if (_SSFFSAnswering(vol->ctx, vol->sectorCount) != SSF_FS_NO_SECTOR)
            {
                sec->marks &= (uint8_t)((~SSF_FS_MARK_OBSOLETE_OWED) & 0xFFu);
                vol->refusedSector = v;
            }
            return SSF_FS_OUTCOME_DEVICE;
        }
        sec->marks &= (uint8_t)((~SSF_FS_MARK_OBSOLETE_OWED) & 0xFFu);
    }
    /* Would the erase leave no header, and could no other sector be given one? */
    if (_SSFFSKeepHeader(vol, v) == false) return SSF_FS_OUTCOME_DEVICE;
    return _SSFFSEraseStart(vol, v);
}

/* --------------------------------------------------------------------------------------------- */
/* Reclaims victim v (_SSFFSReclaimSector): OK, UNCHANGED if no destination fits, or DEVICE.     */
/* --------------------------------------------------------------------------------------------- */
static SSFFSOutcome_t _SSFFSReclaimVictim(SSFFSVol_t *vol, uint16_t v)
{
    SSFFSOutcome_t result;

    SSF_REQUIRE(vol != NULL);
    SSF_REQUIRE(v < vol->sectorCount);

    result = _SSFFSReclaimSector(vol, v);
    return (result == SSF_FS_OUTCOME_FULL) ? SSF_FS_OUTCOME_UNCHANGED : result;
}

/* --------------------------------------------------------------------------------------------- */
/* One lazy reclaim space step: OK if done, UNCHANGED if none is useful, else DEVICE.            */
/* --------------------------------------------------------------------------------------------- */
static SSFFSOutcome_t _SSFFSSpaceStep(SSFFSVol_t *vol, bool isDo)
{
    SSFFSStep_t step;

    SSF_REQUIRE(vol != NULL);

    /* Is no step useful? */
    if (_SSFFSChooseStep(vol->sector, vol->sectorCount, vol->activeSector, &step) == false)
    { return SSF_FS_OUTCOME_UNCHANGED; }
    /* Is it only a check? */
    if (isDo == false) return SSF_FS_OUTCOME_OK;
    return _SSFFSReclaimVictim(vol, step.victim);
}

/* --------------------------------------------------------------------------------------------- */
/* Returns the cheapest sector holding a record older than a needed tombstone, or NO_SECTOR.     */
/* --------------------------------------------------------------------------------------------- */
static SSF_NOINLINE uint16_t _SSFFSReleaseVictim(SSFFSVol_t *vol)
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
        /* Is it a record older than its name's needed tombstone? */
        if ((f >= 0) && (vol->entry[f].flags & SSF_FS_ENTRY_TOMB_NEEDED) &&
            (slot.sequence < vol->entry[f].tombSequence)) mark[i] = true;
    }
    /* A needs-erase sector holding such a record releases it by its erase alone */
    for (i = 0; i < vol->sectorCount; i++)
    {
        if (vol->sector[i].state != SSF_FS_SECTOR_NEEDS_ERASE) continue;
        for (k = 0; k < vol->sector[i].slotCount; k++)
        {
            /* Is it not a readable file slot? */
            if ((_SSFFSReadSlot(vol, i, k, &slot) == false) ||
                (slot.flags & SSF_FS_SLOT_FLAG_TOMBSTONE)) continue;
            f = _SSFFSFind(vol, slot.name);
            /* Is it a version older than its file's deletion record? */
            if ((f >= 0) && (vol->entry[f].flags & SSF_FS_ENTRY_TOMB_NEEDED) &&
                (slot.sequence < vol->entry[f].tombSequence)) return i;
        }
    }
    for (i = 0; i < vol->sectorCount; i++)
    {
        if (mark[i] == false) continue;
        if (_SSFFSStepPlan(vol->sector, vol->sectorCount, vol->activeSector, i, &step, &after) ==
            false) continue;
        /* Is it the first, or the one with the fewest live bytes so far? */
        if ((best == SSF_FS_NO_SECTOR) || (vol->sector[i].liveBytes < vol->sector[best].liveBytes))
        { best = i; }
    }
    return best;
}

/* --------------------------------------------------------------------------------------------- */
/* One tombstone release step: OK, UNCHANGED or DEVICE; with isDo false only checks for one.     */
/* --------------------------------------------------------------------------------------------- */
static SSFFSOutcome_t _SSFFSReleaseStep(SSFFSVol_t *vol, bool isDo)
{
    uint16_t v;

    SSF_REQUIRE(vol != NULL);

    v = _SSFFSReleaseVictim(vol);
    /* Is there no victim? */
    if (v == SSF_FS_NO_SECTOR) return SSF_FS_OUTCOME_UNCHANGED;
    /* Is it only a check? */
    if (isDo == false) return SSF_FS_OUTCOME_OK;
    return _SSFFSReclaimVictim(vol, v);
}

/* --------------------------------------------------------------------------------------------- */
/* Writes again one tombstone pair with a copy missing: OK, UNCHANGED if none, or DEVICE.        */
/* --------------------------------------------------------------------------------------------- */
static SSFFSOutcome_t _SSFFSMendStep(SSFFSVol_t *vol, bool isDo)
{
    /* One more decayed bit could bring the file back. The copy left is voided last */
    SSFFSPiece_t pieces[SSF_FS_MAX_EXTENTS];
    SSFFSSlot_t slot;
    SSFFSEntry_t *ent = NULL;
    SSFFSOutcome_t result;
    SSFFSLoc_t old;
    uint16_t e;
    uint16_t k;
    bool isAnswering;
    bool isLeft;

    SSF_REQUIRE(vol != NULL);

    if (vol->isTombOwed == false) return SSF_FS_OUTCOME_UNCHANGED;
    vol->readGuard = SSF_FS_GUARD_ON;
    for (e = 0; (e < SSF_FS_MAX_FILES) && (ent == NULL); e++)
    {
        /* Does the entry have no deletion record in a data sector? */
        if (((vol->entry[e].flags & SSF_FS_ENTRY_TOMB_NEEDED) == 0) ||
            (vol->sector[vol->entry[e].tomb.sector].state != SSF_FS_SECTOR_DATA)) continue;
        /* Does one of its two copies not read? */
        if ((_SSFFSReadSlot(vol, vol->entry[e].tomb.sector, vol->entry[e].tomb.slot, &slot) ==
             false) || (_SSFFSTombCopySlot(vol, &vol->entry[e], &k) == false))
        { ent = &vol->entry[e]; }
    }
    isAnswering = (vol->readGuard != SSF_FS_GUARD_SILENT);
    vol->readGuard = SSF_FS_GUARD_OFF;
    if (isAnswering == false) return SSF_FS_OUTCOME_DEVICE;
    /* Are all pairs whole? They are not read again until the next Mount or failed copy */
    if (ent == NULL)
    {
        vol->isTombOwed = false;
        return SSF_FS_OUTCOME_UNCHANGED;
    }
    /* Is there no room for a pair, planned as a file of its size, which leaves a pair's room? */
    if (_SSFFSPlan(vol, SSF_FS_SLOT_REGION, false, 1u, pieces) != 1u)
    { return SSF_FS_OUTCOME_UNCHANGED; }
    if (isDo == false) return SSF_FS_OUTCOME_OK;
    /* Which copy is left, if any? */
    old = ent->tomb;
    isLeft = _SSFFSReadSlot(vol, old.sector, old.slot, &slot);
    if (isLeft == false) isLeft = _SSFFSTombCopySlot(vol, ent, &old.slot);
    vol->activeSector = pieces[0].sector;
    result = _SSFFSRebuildTomb(vol, ent, old.sector, pieces[0].sector);
    /* Did the rebuild land, with the old record left in place? */
    if (isLeft && (result == SSF_FS_OUTCOME_OK)) _SSFFSVoidSlot(vol, old.sector, old.slot);
    return result;
}

/* --------------------------------------------------------------------------------------------- */
/* SSFFSReclaim's unit of work in priority order: OK, UNCHANGED or DEVICE; isDo false checks.    */
/* --------------------------------------------------------------------------------------------- */
static SSFFSOutcome_t _SSFFSAppStep(SSFFSVol_t *vol, bool isDo)
{
    SSFFSOutcome_t result;
    uint16_t i;

    SSF_REQUIRE(vol != NULL);

    /* 1. A needs-erase sector */
    for (i = 0; i < vol->sectorCount; i++)
    {
        /* Does sector i need an erase? */
        if (vol->sector[i].state == SSF_FS_SECTOR_NEEDS_ERASE)
        { return _SSFFSSpaceStep(vol, isDo); }
    }

    /* 2. Tombstone release: is every index entry in use? */
    if (_SSFFSFreeEntry(vol) < 0)
    {
        /* Yes, release one if a step can */
        result = _SSFFSReleaseStep(vol, isDo);
        if (result != SSF_FS_OUTCOME_UNCHANGED) return result;
    }

    /* 3. A victim: are empty sectors fewer than the reserve + 1? */
    if (_SSFFSEmptiesOf(vol->sector, vol->sectorCount) < 2u)
    {
        result = _SSFFSSpaceStep(vol, isDo);
        if (result != SSF_FS_OUTCOME_UNCHANGED) return result;
    }

    /* 4. A tombstone with a copy missing */
    return _SSFFSMendStep(vol, isDo);
}

/* --------------------------------------------------------------------------------------------- */
/* Reclaims the data sector with the most dead bytes, for a tombstone pair to fit.               */
/* --------------------------------------------------------------------------------------------- */
static SSFFSOutcome_t _SSFFSTombRoomStep(SSFFSVol_t *vol)
{
    const SSFFSSector_t *sec;
    SSFFSStep_t step;
    uint64_t after;
    uint32_t used;
    uint32_t bestDead = 0;
    uint16_t best = SSF_FS_NO_SECTOR;
    uint16_t i;

    SSF_REQUIRE(vol != NULL);

    /* Finish erases the device completed, releasing the tombstones only they needed */
    (void)_SSFFSFinishIdle(vol);
    for (i = 0; i < vol->sectorCount; i++)
    {
        sec = &vol->sector[i];
        /* Does it hold no slot? */
        if ((sec->state != SSF_FS_SECTOR_DATA) || (sec->slotCount == 0)) continue;
        used = (uint32_t)((int32_t)SSF_FS_SECTOR_CAP - _SSFFSRoom(sec));
        /* Are its dead bytes (used, less live) no more than the best so far? */
        if ((used <= sec->liveBytes) || ((used - sec->liveBytes) <= bestDead)) continue;
        if (_SSFFSStepPlan(vol->sector, vol->sectorCount, vol->activeSector, i, &step, &after) ==
            false) continue;
        best = i;
        bestDead = used - sec->liveBytes;
    }
    /* Is there no sector to reclaim? */
    if (best == SSF_FS_NO_SECTOR) return SSF_FS_OUTCOME_UNCHANGED;
    return _SSFFSReclaimVictim(vol, best);
}

/* --------------------------------------------------------------------------------------------- */
/* Plans len stored bytes, reclaiming until they fit: OK with *nOut pieces, FULL or DEVICE.      */
/* --------------------------------------------------------------------------------------------- */
static SSFFSOutcome_t _SSFFSMakeRoom(SSFFSVol_t *vol, uint32_t len, bool isTomb,
                                     SSFFSPiece_t *piecesOut, uint8_t *nOut)
{
    SSFFSOutcome_t result;
    uint32_t steps;

    SSF_REQUIRE((vol != NULL) && (piecesOut != NULL) && (nOut != NULL));

    /* No empty sector, as after an interrupted reclaim: restore the reserve before using space */
    for (steps = 0; (_SSFFSEmptiesOf(vol->sector, vol->sectorCount) == 0) &&
                    (steps < SSF_FS_RECLAIM_MAX_STEPS(vol->sectorCount)); steps++)
    {
        result = _SSFFSSpaceStep(vol, true);
        /* Is no step possible, as with an excluded sector? Go on without the reserve */
        if (result == SSF_FS_OUTCOME_UNCHANGED) break;
        if (result != SSF_FS_OUTCOME_OK) return result;
    }

    for (steps = 0; ; steps++)
    {
        *nOut = _SSFFSPlan(vol, len, isTomb, 1u, piecesOut);
        /* Does it fit? */
        if (*nOut > 0) return SSF_FS_OUTCOME_OK;
        if (steps >= SSF_FS_RECLAIM_MAX_STEPS(vol->sectorCount)) break;
        result = _SSFFSSpaceStep(vol, true);
        /* Does no space step help a file? A release step can make needed tombstones dead */
        if ((result == SSF_FS_OUTCOME_UNCHANGED) && (isTomb == false))
        { result = _SSFFSReleaseStep(vol, true); }
        /* Is no step possible? */
        if (result == SSF_FS_OUTCOME_UNCHANGED) break;
        if (result != SSF_FS_OUTCOME_OK) return result;
    }

    /* Is it a tombstone, which may use the reserve so that Remove never fails FULL? */
    if (isTomb)
    {
        /* Yes, but first reclaim into the empty reserve until the pair fits elsewhere */
        for (steps = 0; steps < SSF_FS_RECLAIM_MAX_STEPS(vol->sectorCount); steps++)
        {
            result = _SSFFSTombRoomStep(vol);
            if (result == SSF_FS_OUTCOME_UNCHANGED) break;
            if (result != SSF_FS_OUTCOME_OK) return result;
            *nOut = _SSFFSPlan(vol, len, true, 1u, piecesOut);
            if (*nOut > 0) return SSF_FS_OUTCOME_OK;
        }
        /* None fits outside the reserve: Remove voids the records in place */
    }
    return SSF_FS_OUTCOME_FULL;
}

/* --------------------------------------------------------------------------------------------- */
/* Zeroes the volume struct, key material included, in a way the compiler keeps.                 */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSClearVol(SSFFSVol_t *vol)
{
    SSF_REQUIRE(vol != NULL);

#if SSF_FS_ENABLE_ENCRYPTION == 1
    SSFCryptSecureZero(vol->sivKey, sizeof(vol->sivKey));
    SSFCryptSecureZero(vol->recKey, sizeof(vol->recKey));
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

    /* Mount reads only */
    memset(vol, 0, sizeof(SSFFSVol_t));
    vol->ctx = ctxOpt;
    vol->sectorCount = sectorCount;
    vol->readGuard = SSF_FS_GUARD_ON;
    outcome = _SSFFSMountSectors(vol, keyOpt);
    /* Are the sectors those of this volume and key? */
    if (outcome == SSF_FS_OUTCOME_OK)
    {
        /* Yes, lay out the data sectors and build the index */
        _SSFFSMountLayout(vol);
        outcome = _SSFFSMountIndexFit(vol);
        if (outcome == SSF_FS_OUTCOME_OK)
        {
            _SSFFSMountFlagLost(vol);
            _SSFFSCountLive(vol);
        }
    }
    /* Did the flash stop answering on the way? What was not read must not count as lost */
    if (vol->readGuard == SSF_FS_GUARD_SILENT) outcome = SSF_FS_OUTCOME_DEVICE;
    vol->readGuard = SSF_FS_GUARD_OFF;
    SSF_FS_WIPE_STACK(keyOpt != NULL);
    /* Did Mount fail? */
    if (outcome != SSF_FS_OUTCOME_OK)
    {
        /* Yes, no key material is left behind */
        _SSFFSClearVol(vol);
        _SSFFSSetOutcome(outcomeOutOpt, outcome);
        return false;
    }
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

    /* No other call may overlap Unmount: the lock is not held here */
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
    uint16_t empties;
    uint16_t i;
    uint16_t e;
    bool isStep;

    SSF_REQUIRE(vol != NULL);
    SSF_REQUIRE(statOut != NULL);

    /* An owed release changes live bytes as the next call's would: Stat sees them after it */
    _SSFFSReleaseIfOwed(vol, false);
    memset(statOut, 0, sizeof(SSFFSStat_t));
    statOut->minEraseCount = 0xfffffffful;
    for (i = 0; i < vol->sectorCount; i++)
    {
        sec = &vol->sector[i];
        if (sec->eraseCount < statOut->minEraseCount) statOut->minEraseCount = sec->eraseCount;
        if (sec->eraseCount > statOut->maxEraseCount) statOut->maxEraseCount = sec->eraseCount;
        /* Does the sector need an erase? */
        if (sec->state == SSF_FS_SECTOR_NEEDS_ERASE)
        {
            /* Yes, all of it is reclaimable */
            statOut->needsEraseSectors++;
            statOut->reclaimableBytes += SSF_FS_SECTOR_CAP;
        }
        /* No, is it excluded? */
        else if (sec->state == SSF_FS_SECTOR_EXCLUDED) statOut->excludedSectors++;
        /* No, is it a data sector with slots? */
        else if ((sec->state == SSF_FS_SECTOR_DATA) && (sec->slotCount > 0))
        {
            /* Yes, a closed sector's gap is only recovered by reclaim */
            used = SSF_FS_SECTOR_CAP;
            /* Is it the active sector, whose room is still free? */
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
    /* Is the volume encrypted? */
    if (vol->encrypted)
    {
        /* Yes, a file also stores its SIV tag */
        statOut->freeBytes = (statOut->freeBytes > SSF_FS_TAG_SIZE) ?
                          (statOut->freeBytes - SSF_FS_TAG_SIZE) : 0;
    }

    /* Largest file after the lazy reclaim a write would run: the same choices on a RAM model */
    active = vol->activeSector;
    room = 0;
    for (steps = 0; ; steps++)
    {
        empties = _SSFFSEmptiesOf(model, vol->sectorCount);
        isStep = (steps < SSF_FS_RECLAIM_MAX_STEPS(vol->sectorCount)) &&
                 _SSFFSChooseStep(model, vol->sectorCount, active, &step);
        /* Is there an empty sector, or no step to make one? */
        if ((empties > 0) || (isStep == false))
        { room = SSF_MAX(room, _SSFFSMaxFileOf(empties, _SSFFSActiveRoom(model, active))); }
        if (isStep == false) break;
        _SSFFSStepModel(model, &active, &step);
    }
    /* Is the volume encrypted, so a file also stores its tag? */
    if (vol->encrypted) room = (room > SSF_FS_TAG_SIZE) ? (room - SSF_FS_TAG_SIZE) : 0;
    statOut->maxWriteBytes = SSF_MIN(room, vol->maxFileSize);
}

/* --------------------------------------------------------------------------------------------- */
/* Locked entry point for SSFFSStat.                                                             */
/* --------------------------------------------------------------------------------------------- */
void SSFFSStat(SSFFSVol_t *vol, SSFFSStat_t *statOut)
{
    SSF_REQUIRE(vol != NULL);
    SSF_REQUIRE(vol->magic == SSF_FS_INIT_MAGIC);
    SSF_REQUIRE(statOut != NULL);

    SSF_FS_THREAD_SYNC_ACQUIRE(vol);
    _SSFFSCountIfOwed(vol);
    _SSFFSStatBody(vol, statOut);
    SSF_FS_WIPE_STACK(vol->encrypted);
    SSF_FS_THREAD_SYNC_RELEASE(vol);
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if the whole file was copied to bufOut, else false with the reason.              */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFFSReadFileBody(SSFFSVol_t *vol, const char *nameStr, uint8_t *bufOut,
                               size_t bufSize, size_t *readLenOut, SSFFSOutcome_t *outcomeOutOpt)
{
    SSFFSEntry_t *ent;
    SSFFSOutcome_t result;
    size_t skip;
    int16_t f;
    uint8_t attempt;
    bool isCounted;

    SSF_REQUIRE(vol != NULL);
    SSF_REQUIRE(nameStr != NULL);
    SSF_REQUIRE(bufOut != NULL);
    SSF_REQUIRE(readLenOut != NULL);

    f = _SSFFSFind(vol, nameStr);
    /* Is the file missing? */
    if ((f < 0) || ((vol->entry[f].flags & SSF_FS_ENTRY_HAS_CURRENT) == 0))
    {
        _SSFFSSetOutcome(outcomeOutOpt, SSF_FS_OUTCOME_NOT_FOUND);
        return false;
    }
    ent = &vol->entry[f];
    skip = vol->encrypted ? SSF_FS_TAG_SIZE : 0u;
    for (attempt = 0; ; attempt++)
    {
        /* Is the buffer too small? */
        if ((SSF_FS_VER_LENGTH(&ent->current) - skip) > bufSize)
        {
            /* Yes, nothing is copied; the length lets the caller size its buffer */
            *readLenOut = SSF_FS_VER_LENGTH(&ent->current) - skip;
            _SSFFSSetOutcome(outcomeOutOpt, SSF_FS_OUTCOME_BUF_TOO_SMALL);
            return false;
        }
        result = _SSFFSReadVersion(vol, ent->name, &ent->current, bufOut);
        /* Did the flash stop answering? The index stays: the file may be whole */
        if ((result != SSF_FS_OUTCOME_OK) && (vol->readGuard == SSF_FS_GUARD_SILENT))
        {
            result = SSF_FS_OUTCOME_DEVICE;
            break;
        }
        /* Did the version read? */
        if (result == SSF_FS_OUTCOME_OK)
        {
            /* Yes, report whether it is an older version */
            *readLenOut = SSF_FS_VER_LENGTH(&ent->current) - skip;
            _SSFFSSetOutcome(outcomeOutOpt, (ent->flags & SSF_FS_ENTRY_OLDER_VERSION) ?
                             SSF_FS_OUTCOME_OLDER_VERSION : SSF_FS_OUTCOME_OK);
            return true;
        }

        /* Did authentication fail? A forged version never reveals an older one */
        if (result == SSF_FS_OUTCOME_AUTH_FAIL) break;

        /* Has it fallen back already, or is there no previous version? */
        if ((attempt > 0u) || ((ent->flags & SSF_FS_ENTRY_HAS_PREVIOUS) == 0)) break;
        /* No, the current version failed twice: fall back and demote it in RAM */
        isCounted = _SSFFSAdjustLive(vol, &ent->current, false);
        ent->current = ent->previous;
        memset(&ent->previous, 0, sizeof(SSFFSVersion_t));
        ent->flags &= (uint8_t)((~SSF_FS_ENTRY_HAS_PREVIOUS) & 0xFFu);
        ent->flags |= SSF_FS_ENTRY_OLDER_VERSION;
        (void)_SSFFSAdjustLive(vol, &ent->current, true);
        if (isCounted == false) _SSFFSCountLive(vol);
    }
    /* All of it, so that no byte can be taken for file content */
    if (bufSize > 0) memset(bufOut, 0, bufSize);
    _SSFFSSetOutcome(outcomeOutOpt, result);
    return false;
}

/* --------------------------------------------------------------------------------------------- */
/* Locked entry point for SSFFSReadFile.                                                         */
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
    vol->readGuard = SSF_FS_GUARD_ON;
    result = _SSFFSReadFileBody(vol, nameStr, bufOut, bufSize, readLenOut, outcomeOutOpt);
    vol->readGuard = SSF_FS_GUARD_OFF;
    SSF_FS_WIPE_STACK(vol->encrypted);
    SSF_FS_THREAD_SYNC_RELEASE(vol);
    return result;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if a removed file's tombstone holds an entry and no sector is empty.             */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFFSIsReleaseStuck(const SSFFSVol_t *vol)
{
    /* A cut in a reclaim leaves it so, and then no release may find a destination */
    uint16_t e;

    SSF_REQUIRE(vol != NULL);

    if (_SSFFSEmptiesOf(vol->sector, vol->sectorCount) != 0u) return false;
    for (e = 0; e < SSF_FS_MAX_FILES; e++)
    {
        if ((vol->entry[e].flags & (SSF_FS_ENTRY_TOMB_NEEDED | SSF_FS_ENTRY_HAS_CURRENT)) ==
            SSF_FS_ENTRY_TOMB_NEEDED) return true;
    }
    return false;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns an index entry for a new name, reclaiming if needed, or -1 with the reason.           */
/* --------------------------------------------------------------------------------------------- */
static int16_t _SSFFSClaimEntry(SSFFSVol_t *vol, SSFFSOutcome_t *outcomeOut)
{
    SSFFSOutcome_t result;
    uint32_t steps;
    int16_t f;

    SSF_REQUIRE((vol != NULL) && (outcomeOut != NULL));

    /* Take a free one, freeing an entry held by a tombstone if needed */
    for (steps = 0; ((f = _SSFFSTakeEntry(vol)) < 0) &&
                    (steps < SSF_FS_RECLAIM_MAX_STEPS(vol->sectorCount)); steps++)
    {
        /* Does an erase in flight hold the entry? Wait for it in the port */
        if (_SSFFSIsAnyErasing(vol))
        {
            (void)_SSFFSFinishErases(vol, true);
            continue;
        }
        result = _SSFFSReleaseStep(vol, true);
        /* Is there no release while a sector needs an erase, or for want of an empty one? */
        if ((result == SSF_FS_OUTCOME_UNCHANGED) &&
            (_SSFFSIsAnyNeedsErase(vol) || _SSFFSIsReleaseStuck(vol)))
        { result = _SSFFSSpaceStep(vol, true); }
        /* Still none? A deletion record cut to one copy may block reclaim: the pair is remade */
        if (result == SSF_FS_OUTCOME_UNCHANGED) result = _SSFFSMendStep(vol, true);
        if (result == SSF_FS_OUTCOME_UNCHANGED) break;
        if (result != SSF_FS_OUTCOME_OK)
        {
            *outcomeOut = result;
            return -1;
        }
    }
    /* Is every entry still in use? */
    if (f < 0) *outcomeOut = SSF_FS_OUTCOME_TOO_MANY_FILES;
    return f;
}

/* --------------------------------------------------------------------------------------------- */
/* Keeps nameStr, whose write failed, in its entry ent, which has no version.                    */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSKeepName(SSFFSEntry_t *ent, const char *nameStr)
{
    /* The record may be whole after wrong reads, and Mount then finds it */
    SSF_REQUIRE((ent != NULL) && (nameStr != NULL));

    /* Does the entry hold the name's tombstone? */
    if (ent->flags & SSF_FS_ENTRY_IN_USE) ent->flags |= SSF_FS_ENTRY_OLDER_VERSION;
    else
    {
        memset(ent, 0, sizeof(SSFFSEntry_t));
        memcpy(ent->name, nameStr, strlen(nameStr));
        ent->flags = SSF_FS_ENTRY_SUSPECT;
    }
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
    int16_t f;
    uint8_t n;
    uint8_t x;
    bool isNew = false;
    bool isSlot;
    bool isCounted = true;

    SSF_REQUIRE(vol != NULL);
    SSF_REQUIRE(nameStr != NULL);
    SSF_REQUIRE(data != NULL);
    SSF_REQUIRE(dataLen <= SSF_FS_MAX_FILE_SIZE);

    /* Is it larger than the volume takes, so its formatting build could not read it? */
    if (dataLen > vol->maxFileSize)
    {
        _SSFFSSetOutcome(outcomeOutOpt, SSF_FS_OUTCOME_TOO_LARGE);
        return false;
    }

    /* Stored bytes: the data, or the SIV tag and the ciphertext */
    storedLen = (uint32_t)dataLen;
    memset(tag, 0, sizeof(tag));
#if SSF_FS_ENABLE_ENCRYPTION == 1
    /* Is the volume encrypted? */
    if (vol->encrypted)
    {
        /* Yes, the tag precedes the ciphertext */
        _SSFFSTagOf(vol, nameStr, data, dataLen, tag);
        tagOpt = tag;
        storedLen += SSF_FS_TAG_SIZE;
    }
#endif

    /* Can a record cut before the last Mount not be ruled out? Nothing is acknowledged */
    if (_SSFFSSettleLost(vol) == false)
    {
        _SSFFSSetOutcome(outcomeOutOpt, SSF_FS_OUTCOME_DEVICE);
        return false;
    }

    /* Is the data identical to the stored file? Checked before space; no flash activity */
    f = _SSFFSFind(vol, nameStr);
    /* Does the file exist with these very bytes? */
    if ((f >= 0) && _SSFFSIsSame(vol, &vol->entry[f], data, dataLen, tagOpt))
    {
        _SSFFSSetOutcome(outcomeOutOpt, SSF_FS_OUTCOME_UNCHANGED);
        return true;
    }

    /* Is the sequence space used up? Nothing is written; the app reads its files and formats */
    if (vol->nextSequence == SSF_FS_SEQ_CEILING)
    {
        _SSFFSSetOutcome(outcomeOutOpt, SSF_FS_OUTCOME_DEVICE);
        return false;
    }

    /* Finish erases the device completed; a failure excludes that sector, not this write */
    (void)_SSFFSFinishIdle(vol);

    /* Is the name not in use? A suspect entry of the name is its own: the new version is newer */
    if (f < 0)
    {
        f = _SSFFSFindSuspect(vol, nameStr);
        isNew = true;
    }
    /* Does the name have no entry (a tombstone-only entry of the name is reused)? */
    if (f < 0)
    {
        /* Yes, take a free one. Is there none? */
        f = _SSFFSClaimEntry(vol, &result);
        if (f < 0)
        {
            _SSFFSSetOutcome(outcomeOutOpt, result);
            return false;
        }
        isNew = true;
    }
    ent = &vol->entry[f];

    /* Lazy reclaim until it fits */
    result = _SSFFSMakeRoom(vol, storedLen, false, pieces, &n);
    if (result != SSF_FS_OUTCOME_OK)
    {
        _SSFFSSetOutcome(outcomeOutOpt, result);
        return false;
    }

    /* CRCs over the stored bytes first: each slot precedes its data */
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

    /* Slot first, then data, for each extent */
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
        /* Did the extent fail to write? */
        if ((_SSFFSOpenSector(vol, pieces[x].sector) == false) ||
            (_SSFFSWriteExtent(vol, pieces[x].sector, &slot, &src, 0, &ver.ext[x], &isSlot) ==
             false))
        {
            if (isSlot && ((x + 1u) == n)) vol->isUnsure = true;
            /* Yes, did a slot reach flash, so the file reads OLDER_VERSION as after a remount? */
            if (((x > 0u) || isSlot) && (ent->flags & SSF_FS_ENTRY_HAS_CURRENT))
            { ent->flags |= SSF_FS_ENTRY_OLDER_VERSION; }
            /* No, has it no version? Its record may be whole on flash all the same */
            else if ((ent->flags & SSF_FS_ENTRY_HAS_CURRENT) == 0)
            { _SSFFSKeepName(ent, nameStr); }
            _SSFFSSrcEnd(&src);
            _SSFFSSetOutcome(outcomeOutOpt, SSF_FS_OUTCOME_DEVICE);
            return false;
        }
    }
    _SSFFSSrcEnd(&src);

    /* Is the entry new, or was a tombstone-only entry released by reclaim during this write? */
    if (isNew || ((ent->flags & SSF_FS_ENTRY_IN_USE) == 0))
    {
        /* Yes, set it up */
        memset(ent, 0, sizeof(SSFFSEntry_t));
        memcpy(ent->name, nameStr, strlen(nameStr));
        ent->flags = SSF_FS_ENTRY_IN_USE;
    }
    ent->flags &= (uint8_t)((~(SSF_FS_ENTRY_HAS_PREVIOUS | SSF_FS_ENTRY_OLDER_VERSION)) & 0xFFu);
    memset(&ent->previous, 0, sizeof(SSFFSVersion_t));
    /* Does the file have a current version? */
    if (ent->flags & SSF_FS_ENTRY_HAS_CURRENT)
    {
        /* Yes, it becomes the fallback */
        isCounted = _SSFFSAdjustLive(vol, &ent->current, false);
        ent->previous = ent->current;
        ent->flags |= SSF_FS_ENTRY_HAS_PREVIOUS;
    }
    ent->current = ver;
    ent->flags |= SSF_FS_ENTRY_HAS_CURRENT;
    (void)_SSFFSAdjustLive(vol, &ent->current, true);
    if (isCounted == false) _SSFFSCountLive(vol);
    _SSFFSSetOutcome(outcomeOutOpt, SSF_FS_OUTCOME_OK);
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Locked entry point for SSFFSWriteFile.                                                        */
/* --------------------------------------------------------------------------------------------- */
bool SSFFSWriteFile(SSFFSVol_t *vol, const char *nameStr, const uint8_t *data, size_t dataLen,
                    SSFFSOutcome_t *outcomeOutOpt)
{
    uint16_t bad = SSF_FS_NO_SECTOR;
    uint8_t tries = 0;
    bool result;

    SSF_REQUIRE(vol != NULL);
    SSF_REQUIRE(vol->magic == SSF_FS_INIT_MAGIC);
    SSF_REQUIRE(_SSFFSIsNameValid(nameStr));
    SSF_REQUIRE(data != NULL);
    SSF_REQUIRE(dataLen <= SSF_FS_MAX_FILE_SIZE);

    SSF_FS_THREAD_SYNC_ACQUIRE(vol);
    _SSFFSCountIfOwed(vol);
    vol->isUnsure = false;
    /* Is it refused? Tried again: what RAM learns of a bad unit, a Mount would forget */
    do
    {
        vol->refusedSector = SSF_FS_NO_SECTOR;
        result = _SSFFSWriteFileBody(vol, nameStr, data, dataLen, outcomeOutOpt);
        tries++;
        if (tries == 1u) bad = vol->refusedSector;
        /* A second sector that refuses means the flash does, which would cost every sector */
    } while ((result == false) && (bad != SSF_FS_NO_SECTOR) && (vol->refusedSector == bad) &&
             (tries < SSF_FS_TRIES));
    /* May a try have left a record that shows later, or does the flash not answer? Say DEVICE */
    if ((result == false) && (vol->isUnsure || ((tries > 1u) &&
        (_SSFFSAnswering(vol->ctx, vol->sectorCount) == SSF_FS_NO_SECTOR))))
    { _SSFFSSetOutcome(outcomeOutOpt, SSF_FS_OUTCOME_DEVICE); }
    SSF_FS_WIPE_STACK(vol->encrypted);
    SSF_FS_THREAD_SYNC_RELEASE(vol);
    return result;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true with the file's length in *fileLenOut, else false with the reason.               */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFFSSizeBody(SSFFSVol_t *vol, const char *nameStr, size_t *fileLenOut,
                           SSFFSOutcome_t *outcomeOutOpt)
{
    int16_t f;

    SSF_REQUIRE(vol != NULL);
    SSF_REQUIRE(nameStr != NULL);
    SSF_REQUIRE(fileLenOut != NULL);

    f = _SSFFSFind(vol, nameStr);
    /* Is the file missing? */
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
/* Locked entry point for SSFFSSize.                                                             */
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
/* Returns true if slot k of sector i is a record of entry f in the group that pass voids.       */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFFSIsVoidTarget(SSFFSVol_t *vol, int16_t f, uint16_t i, uint16_t k, uint8_t pass)
{
    /* Pass 1: other versions, 2: unused copies of the current one, 3: those in use, 0: any */
    const SSFFSEntry_t *ent;
    SSFFSSlot_t slot;
    uint8_t group;

    SSF_REQUIRE((vol != NULL) && (f >= 0) && (f < (int16_t)SSF_FS_MAX_FILES));
    SSF_REQUIRE((i < vol->sectorCount) && (pass <= 3u));

    ent = &vol->entry[f];

    /* Is it not a readable file slot of this name? */
    if ((_SSFFSReadSlot(vol, i, k, &slot) == false) ||
        (slot.flags & SSF_FS_SLOT_FLAG_TOMBSTONE) || (strcmp(slot.name, ent->name) != 0))
    { return false; }
    /* Does the name's deletion record cover it? That stays, and outlasts a void mark */
    if ((ent->flags & SSF_FS_ENTRY_TOMB_NEEDED) && (slot.sequence < ent->tombSequence))
    { return false; }
    /* An extent index from flash is below its slot's count, not the index's */
    if ((slot.sequence != ent->current.sequence) || (slot.extIndex >= SSF_FS_MAX_EXTENTS))
    { group = 1u; }
    else if ((ent->current.ext[slot.extIndex].sector == i) &&
             (ent->current.ext[slot.extIndex].slot == k)) group = 3u;
    else group = 2u;
    return (pass == 0u) || (pass == group);
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if an excluded sector holds a record of nameStr, or one that cannot be told.     */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFFSMayComeBack(SSFFSVol_t *vol, const char *nameStr)
{
    /* Nothing is voided in such a sector, and the next Mount reads it again */
    SSFFSSlot_t slot;
    uint16_t i;
    uint16_t k;

    SSF_REQUIRE(vol != NULL);
    SSF_REQUIRE(nameStr != NULL);

    for (i = 0; i < vol->sectorCount; i++)
    {
        if (vol->sector[i].state != SSF_FS_SECTOR_EXCLUDED) continue;
        /* May a header or record in it count later? Its slots may not have been counted */
        if (vol->sector[i].marks & SSF_FS_MARK_LEFTOVER) return true;
        /* A blank check that passed left no slots to look at */
        for (k = 0; k < vol->sector[i].slotCount; k++)
        {
            /* Does the slot read good? */
            if (_SSFFSReadSlot(vol, i, k, &slot))
            {
                /* Yes, is it a file slot of this name? */
                if (((slot.flags & SSF_FS_SLOT_FLAG_TOMBSTONE) == 0) &&
                    (strcmp(slot.name, nameStr) == 0)) return true;
            }
            /* No, is it not void either? It may be any file's */
            else if (_SSFFSIsSlotVoid(vol, i, k) == false) return true;
        }
    }
    return false;
}

/* --------------------------------------------------------------------------------------------- */
/* Removes entry f's file by voiding its records in place: OK, FULL or DEVICE.                   */
/* --------------------------------------------------------------------------------------------- */
static SSFFSOutcome_t _SSFFSVoidName(SSFFSVol_t *vol, int16_t f)
{
    /* Oldest first and those in use last: a cut leaves the file or no file, never an older one */
    uint8_t status[SSF_FS_PROGRAM_UNIT];
    SSFFSOutcome_t result = SSF_FS_OUTCOME_OK;
    uint16_t i;
    uint16_t k;
    uint8_t state;
    uint8_t pass;
    bool isGone = false;

    SSF_REQUIRE(vol != NULL);

    /* Finish erases first; may Mount bring back a record from a sector left out? Then refuse */
    if ((_SSFFSFinishErases(vol, true) != SSF_FS_OUTCOME_OK) ||
        _SSFFSMayComeBack(vol, vol->entry[f].name)) return SSF_FS_OUTCOME_DEVICE;

    /* Pass 0 checks every target, passes 1 to 3 void; a silent flash must not hide a record */
    vol->readGuard = SSF_FS_GUARD_ON;
    for (pass = 0; (pass < 4u) && (result == SSF_FS_OUTCOME_OK); pass++)
    {
        for (i = 0; (i < vol->sectorCount) && (result == SSF_FS_OUTCOME_OK); i++)
        {
            state = vol->sector[i].state;
            /* Is it a sector with no slots to void? */
            if ((state != SSF_FS_SECTOR_DATA) && (state != SSF_FS_SECTOR_NEEDS_ERASE)) continue;
            for (k = 0; (k < vol->sector[i].slotCount) && (result == SSF_FS_OUTCOME_OK); k++)
            {
                if (_SSFFSIsVoidTarget(vol, f, i, k, pass) == false) continue;
                /* Is it the check? */
                if (pass == 0u)
                {
                    /* Yes, is the status unit unreadable or not erased? Then no room */
                    if (_SSFFSIsStatusErased(vol, i, k) == false) result = SSF_FS_OUTCOME_FULL;
                    continue;
                }
                /* Is it marked, whole or in part, by an earlier void? One program only */
                if (_SSFFSIsStatusErased(vol, i, k) == false)
                {
                    /* Yes, does it not read void again, with the file still whole? */
                    if ((_SSFFSIsSlotVoid(vol, i, k) == false) && (isGone == false))
                    { result = SSF_FS_OUTCOME_DEVICE; }
                    continue;
                }
                /* An older version may lose slots from here on: it is no longer offered */
                vol->entry[f].flags &= (uint8_t)((~SSF_FS_ENTRY_HAS_PREVIOUS) & 0xFFu);
                memset(status, 0, sizeof(status));
                /* Did the program fail, the unit not reading back void? */
                if ((_SSFFSProgramVerify(vol->ctx, SSF_FS_STATUS_OFFSET(i, k), status,
                                         sizeof(status)) == false) &&
                    ((_SSFFSRead(vol, SSF_FS_STATUS_OFFSET(i, k), status, sizeof(status)) ==
                      false) || (_SSFFSIsVoid(status) == false)))
                {
                    /* Yes, is the file still whole? It stays; else go on with the rest */
                    if (isGone == false) result = SSF_FS_OUTCOME_DEVICE;
                }
                else if (pass == 3u) isGone = true;
            }
        }
        /* Did the flash stop answering, so a record may have been missed, with the file whole? */
        if ((isGone == false) && (vol->readGuard == SSF_FS_GUARD_SILENT))
        { result = SSF_FS_OUTCOME_DEVICE; }
    }
    vol->readGuard = SSF_FS_GUARD_OFF;
    return result;
}

/* --------------------------------------------------------------------------------------------- */
/* Leaves entry ent, its records voided, only its deletion record if needed, else frees it.      */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSVoidCommit(SSFFSEntry_t *ent)
{
    SSF_REQUIRE(ent != NULL);

    /* Does a deletion record still cover older records? */
    if (ent->flags & SSF_FS_ENTRY_TOMB_NEEDED)
    {
        /* Yes, it stays until they are erased */
        memset(&ent->current, 0, sizeof(ent->current));
        memset(&ent->previous, 0, sizeof(ent->previous));
        ent->flags = SSF_FS_ENTRY_IN_USE | SSF_FS_ENTRY_HAS_TOMB | SSF_FS_ENTRY_TOMB_NEEDED;
    }
    else memset(ent, 0, sizeof(SSFFSEntry_t));
}

/* --------------------------------------------------------------------------------------------- */
/* Answers a Remove of nameStr, which has no current version; f is its entry or -1.              */
/* --------------------------------------------------------------------------------------------- */
static SSFFSOutcome_t _SSFFSRemoveMissing(SSFFSVol_t *vol, const char *nameStr, int16_t f)
{
    /* A version that failed its check at Mount may read whole later: voided first */
    SSFFSEntry_t *ent;
    SSFFSOutcome_t result;

    SSF_REQUIRE(vol != NULL);
    SSF_REQUIRE(nameStr != NULL);

    if (f < 0) f = _SSFFSFindSuspect(vol, nameStr);
    if (f < 0) return SSF_FS_OUTCOME_NOT_FOUND;
    ent = &vol->entry[f];
    /* Did no version of it fail? Nothing to do, no flash activity */
    if ((ent->flags & (SSF_FS_ENTRY_SUSPECT | SSF_FS_ENTRY_OLDER_VERSION)) == 0)
    { return SSF_FS_OUTCOME_NOT_FOUND; }
    result = _SSFFSVoidName(vol, f);
    if (result != SSF_FS_OUTCOME_OK) return result;
    _SSFFSVoidCommit(ent);
    return SSF_FS_OUTCOME_NOT_FOUND;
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
    uint32_t steps;
    int16_t f;
    uint8_t n;
    bool isCounted;

    SSF_REQUIRE(vol != NULL);
    SSF_REQUIRE(nameStr != NULL);

    /* Can a record cut before the last Mount not be ruled out? Nothing is acknowledged */
    if (_SSFFSSettleLost(vol) == false)
    {
        _SSFFSSetOutcome(outcomeOutOpt, SSF_FS_OUTCOME_DEVICE);
        return false;
    }

    f = _SSFFSFind(vol, nameStr);
    /* Is the file missing? */
    if ((f < 0) || ((vol->entry[f].flags & SSF_FS_ENTRY_HAS_CURRENT) == 0))
    {
        result = _SSFFSRemoveMissing(vol, nameStr, f);
        _SSFFSSetOutcome(outcomeOutOpt, result);
        return (result == SSF_FS_OUTCOME_NOT_FOUND);
    }
    ent = &vol->entry[f];

    /* Is the sequence space used up? Nothing is written */
    if (vol->nextSequence == SSF_FS_SEQ_CEILING)
    {
        _SSFFSSetOutcome(outcomeOutOpt, SSF_FS_OUTCOME_DEVICE);
        return false;
    }
    (void)_SSFFSFinishIdle(vol);
    /* Does the pair fit nowhere while a sector erases? Wait for the erase and plan again */
    for (steps = 0; ; steps++)
    {
        result = _SSFFSMakeRoom(vol, 0, true, pieces, &n);
        /* Is there room now, no erase to wait for, or no step left? */
        if ((result != SSF_FS_OUTCOME_FULL) || (_SSFFSIsAnyErasing(vol) == false) ||
            (steps >= SSF_FS_RECLAIM_MAX_STEPS(vol->sectorCount))) break;
        result = _SSFFSFinishErases(vol, true);
        if (result != SSF_FS_OUTCOME_OK) break;
    }
    /* Did reclaim find the file's record decayed and free the entry? It is still the name's */
    if ((ent->flags & SSF_FS_ENTRY_IN_USE) == 0)
    {
        memset(ent, 0, sizeof(SSFFSEntry_t));
        memcpy(ent->name, nameStr, strlen(nameStr));
    }
    /* Does the pair fit only in the reserve? Then the records are voided in place, no tombstone */
    if (result == SSF_FS_OUTCOME_FULL)
    {
        result = _SSFFSVoidName(vol, f);
        if (result == SSF_FS_OUTCOME_OK)
        {
            /* Commit in RAM; live bytes counted again, a void slot has no length */
            _SSFFSVoidCommit(ent);
            _SSFFSCountLive(vol);
            _SSFFSSetOutcome(outcomeOutOpt, SSF_FS_OUTCOME_OK);
            return true;
        }
    }
    if (result != SSF_FS_OUTCOME_OK)
    {
        _SSFFSSetOutcome(outcomeOutOpt, result);
        return false;
    }

    /* Tombstone */
    memset(&slot, 0, sizeof(slot));
    memcpy(slot.name, nameStr, strlen(nameStr));
    slot.flags = SSF_FS_SLOT_FLAG_TOMBSTONE;
    slot.extCount = 1;
    slot.sequence = vol->nextSequence;
    vol->nextSequence++;
    vol->activeSector = pieces[0].sector;
    /* Did the destination not open, or the record not land? */
    if ((_SSFFSOpenSector(vol, pieces[0].sector) == false) ||
        (_SSFFSWriteExtent(vol, pieces[0].sector, &slot, NULL, 0, &loc, NULL) == false))
    {
        _SSFFSSetOutcome(outcomeOutOpt, SSF_FS_OUTCOME_DEVICE);
        return false;
    }

    /* Its copy in the next slot; a failed copy only loses redundancy until a reclaim call */
    if (_SSFFSWriteExtent(vol, pieces[0].sector, &slot, NULL, 0, &copyLoc, NULL) == false)
    { vol->isTombOwed = true; }

    /* Commit in RAM: tombstone-only entry, kept while the removed records exist */
    isCounted = _SSFFSAdjustLive(vol, &ent->current, false);
    /* Does an older tombstone, now replaced, count as live? */
    if (ent->flags & SSF_FS_ENTRY_TOMB_NEEDED)
    { _SSFFSSubLive(&vol->sector[ent->tomb.sector], SSF_FS_TOMB_REGION); }
    memset(&ent->current, 0, sizeof(SSFFSVersion_t));
    memset(&ent->previous, 0, sizeof(SSFFSVersion_t));
    ent->flags = SSF_FS_ENTRY_IN_USE | SSF_FS_ENTRY_HAS_TOMB | SSF_FS_ENTRY_TOMB_NEEDED;
    ent->tombSequence = slot.sequence;
    ent->tomb = loc;
    vol->sector[loc.sector].liveBytes += SSF_FS_TOMB_REGION;
    if (isCounted == false) _SSFFSCountLive(vol);
    _SSFFSSetOutcome(outcomeOutOpt, SSF_FS_OUTCOME_OK);
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Locked entry point for SSFFSRemove.                                                           */
/* --------------------------------------------------------------------------------------------- */
bool SSFFSRemove(SSFFSVol_t *vol, const char *nameStr, SSFFSOutcome_t *outcomeOutOpt)
{
    uint16_t bad = SSF_FS_NO_SECTOR;
    uint8_t tries = 0;
    bool result;

    SSF_REQUIRE(vol != NULL);
    SSF_REQUIRE(vol->magic == SSF_FS_INIT_MAGIC);
    SSF_REQUIRE(_SSFFSIsNameValid(nameStr));

    SSF_FS_THREAD_SYNC_ACQUIRE(vol);
    _SSFFSCountIfOwed(vol);
    /* Is it refused? Tried again: what RAM learns of a bad unit, a Mount would forget */
    do
    {
        vol->refusedSector = SSF_FS_NO_SECTOR;
        result = _SSFFSRemoveBody(vol, nameStr, outcomeOutOpt);
        tries++;
        if (tries == 1u) bad = vol->refusedSector;
        /* A second sector that refuses means the flash does, which would cost every sector */
    } while ((result == false) && (bad != SSF_FS_NO_SECTOR) && (vol->refusedSector == bad) &&
             (tries < SSF_FS_TRIES));
    /* Whatever the last try found, one before it may have left a deletion record */
    if ((result == false) && (tries > 1u)) _SSFFSSetOutcome(outcomeOutOpt, SSF_FS_OUTCOME_DEVICE);
    SSF_FS_WIPE_STACK(vol->encrypted);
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

    SSF_REQUIRE(vol != NULL);
    SSF_REQUIRE(nameStrInOut != NULL);

    /* Smallest name greater than the cursor */
    for (e = 0; e < SSF_FS_MAX_FILES; e++)
    {
        ent = &vol->entry[e];
        if ((ent->flags & SSF_FS_ENTRY_HAS_CURRENT) == 0) continue;
        if (strcmp(ent->name, nameStrInOut) <= 0) continue;
        /* Is it the first, or the lowest name so far? */
        if ((next < 0) || (strcmp(ent->name, vol->entry[next].name) < 0)) next = (int16_t)e;
    }
    /* Is there no next name? */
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
/* Locked entry point for SSFFSListNext.                                                         */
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
    bool isMore = false;

    SSF_REQUIRE(vol != NULL);

    isErasing = _SSFFSIsAnyErasing(vol);
    /* Is an erase still running? Nothing touches the device */
    if (isErasing && SSF_FS_PORT_IS_BUSY(vol->ctx))
    {
        if (moreWorkOutOpt != NULL) *moreWorkOutOpt = true;
        _SSFFSSetOutcome(outcomeOutOpt, SSF_FS_OUTCOME_OK);
        return true;
    }
    /* Finish the erases, and release what a mid-write finish freed */
    result = _SSFFSFinishIdle(vol);

    /* Are void marks owed? An erase may take the deletion record of a name with no entry */
    if ((result != SSF_FS_OUTCOME_DEVICE) && vol->isLostOwed)
    {
        if (_SSFFSVoidLost(vol, SSF_FS_NO_SECTOR)) vol->isLostOwed = false;
        else result = SSF_FS_OUTCOME_DEVICE;
    }
    /* Did that succeed? */
    if (result != SSF_FS_OUTCOME_DEVICE)
    {
        /* Yes, then one unit of work, up to its erase start */
        result = _SSFFSAppStep(vol, true);
        isMore = (result == SSF_FS_OUTCOME_UNCHANGED) &&
                 (_SSFFSAppStep(vol, false) == SSF_FS_OUTCOME_OK);
        /* Did it only count live bytes again, as a slot decayed, with a step to do now? */
        if (isMore) result = _SSFFSAppStep(vol, true);
        /* Were erases finished, which is work done? */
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
/* Locked entry point for SSFFSReclaim.                                                          */
/* --------------------------------------------------------------------------------------------- */
bool SSFFSReclaim(SSFFSVol_t *vol, bool *moreWorkOutOpt, SSFFSOutcome_t *outcomeOutOpt)
{
    bool result;

    SSF_REQUIRE(vol != NULL);
    SSF_REQUIRE(vol->magic == SSF_FS_INIT_MAGIC);

    SSF_FS_THREAD_SYNC_ACQUIRE(vol);
    _SSFFSCountIfOwed(vol);
    result = _SSFFSReclaimBody(vol, moreWorkOutOpt, outcomeOutOpt);
    SSF_FS_WIPE_STACK(vol->encrypted);
    SSF_FS_THREAD_SYNC_RELEASE(vol);
    return result;
}

#if SSF_CONFIG_FS_UNIT_TEST == 1
/* --------------------------------------------------------------------------------------------- */
/* Encodes a sector header as on flash; test hook.                                               */
/* --------------------------------------------------------------------------------------------- */
void _SSFFSHeaderEncodeForTest(const SSFFSHeader_t *hdr, uint8_t *bufOut, size_t bufSize)
{
    SSF_REQUIRE(hdr != NULL);
    SSF_REQUIRE(bufOut != NULL);

    _SSFFSHeaderEncode(hdr, bufOut, bufSize);
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if buf decodes as a sector header; test hook.                                    */
/* --------------------------------------------------------------------------------------------- */
bool _SSFFSHeaderDecodeForTest(const uint8_t *buf, size_t bufLen, SSFFSHeader_t *hdrOut)
{
    SSF_REQUIRE(buf != NULL);
    SSF_REQUIRE(hdrOut != NULL);

    return _SSFFSHeaderDecode(buf, bufLen, hdrOut);
}

/* --------------------------------------------------------------------------------------------- */
/* Encodes a slot as on flash; test hook.                                                        */
/* --------------------------------------------------------------------------------------------- */
void _SSFFSSlotEncodeForTest(const SSFFSSlot_t *slot, uint8_t *bufOut, size_t bufSize)
{
    SSF_REQUIRE(slot != NULL);
    SSF_REQUIRE(bufOut != NULL);

    _SSFFSSlotEncode(slot, bufOut, bufSize);
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if buf decodes as a slot; test hook.                                             */
/* --------------------------------------------------------------------------------------------- */
bool _SSFFSSlotDecodeForTest(const uint8_t *buf, size_t bufLen, SSFFSSlot_t *slotOut)
{
    SSF_REQUIRE(buf != NULL);
    SSF_REQUIRE(slotOut != NULL);

    return _SSFFSSlotDecode(buf, bufLen, slotOut);
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if a reclaim step of victim is planned, its plan in the outputs; test hook.      */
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

/* --------------------------------------------------------------------------------------------- */
/* Returns true if a reclaim step is chosen, its victim in victimOut; test hook.                 */
/* --------------------------------------------------------------------------------------------- */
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
/* Returns true if every extent of ver decodes as part of nameStr's version ver.                 */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFFSCheckVersion(SSFFSVol_t *vol, const char *nameStr,
                               const SSFFSVersion_t *ver)
{
    SSFFSSlot_t slot;
    uint32_t total = 0;
    uint8_t x;

    SSF_REQUIRE(vol != NULL);
    SSF_REQUIRE(nameStr != NULL);
    SSF_REQUIRE(ver != NULL);

    /* Is the extent count out of range? */
    if ((SSF_FS_VER_EXT_COUNT(ver) == 0) || (SSF_FS_VER_EXT_COUNT(ver) > SSF_FS_MAX_EXTENTS))
    { return false; }
    for (x = 0; x < SSF_FS_VER_EXT_COUNT(ver); x++)
    {
        if (ver->ext[x].sector >= vol->sectorCount) return false;
        if (vol->sector[ver->ext[x].sector].state != SSF_FS_SECTOR_DATA) return false;
        if (ver->ext[x].slot >= vol->sector[ver->ext[x].sector].slotCount) return false;
        if (_SSFFSReadSlot(vol, ver->ext[x].sector, ver->ext[x].slot, &slot) == false)
        { return false; }
        /* Is the slot not extent x of this version? */
        if ((strcmp(slot.name, nameStr) != 0) || (slot.sequence != ver->sequence) ||
            (slot.extIndex != x) || (slot.extCount != SSF_FS_VER_EXT_COUNT(ver)) ||
            (slot.flags & SSF_FS_SLOT_FLAG_TOMBSTONE)) return false;
        total += slot.length;
    }
    return (total == SSF_FS_VER_LENGTH(ver));
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if the flash and the RAM state of a mounted volume are consistent.               */
/* --------------------------------------------------------------------------------------------- */
bool _SSFFSCheckForTest(SSFFSVol_t *vol)
{
    SSFFSHeader_t hdr;
    SSFFSSlot_t slot;
    const SSFFSSector_t *sec;
    const SSFFSEntry_t *ent;
    uint32_t live[SSF_FS_MAX_SECTORS];
    uint8_t body[SSF_FS_SLOT_SIZE];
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

    /* Is the active sector out of range or no data sector? */
    if ((vol->activeSector != SSF_FS_NO_SECTOR) &&
        ((vol->activeSector >= vol->sectorCount) ||
         (vol->sector[vol->activeSector].state != SSF_FS_SECTOR_DATA))) return false;
    for (i = 0; i < vol->sectorCount; i++)
    {
        sec = &vol->sector[i];
        base = SSF_FS_SECTOR_OFFSET(i);

        /* Is an erase still running? */
        if (sec->state == SSF_FS_SECTOR_ERASING)
        {
            /* Yes, old bytes remain until done; slotCount stays until the blank check */
            if (sec->liveBytes != 0) return false;
            continue;
        }
        if (sec->state != SSF_FS_SECTOR_DATA) continue;

        /* This volume's header in both copies; obsolete unit 1 unused unless a retirement is cut */
        if ((_SSFFSReadAnyHeader(vol->ctx, vol, i, &hdr, NULL) == false) ||
            (hdr.version != SSF_FS_FORMAT_VERSION) ||
            (hdr.generation != vol->generation) || (hdr.sectorIndex != i) ||
            (hdr.sectorCount != vol->sectorCount) || (hdr.maxFileSize != vol->maxFileSize) ||
            (((hdr.flags & SSF_FS_HEADER_FLAG_ENCRYPTED) != 0) != vol->encrypted)) return false;
        if (_SSFFSCheckHeaderCopies(vol, i) == false) return false;
        /* Is obsolete unit 1 programmed with no retirement under way? */
        if (((sec->marks & SSF_FS_MARK_RETIRING) == 0) &&
            (_SSFFSCheckErased(vol, base + SSF_FS_OBSOLETE_OFFSET(1), SSF_FS_PROGRAM_UNIT) ==
             false)) return false;

        /* Slots: a valid one's status unit erased; data below the previous slot's, gaps erased */
        end = SSF_FS_SLOT_OFFSET(i, sec->slotCount) - base;
        if (end > SSF_FS_SECTOR_SIZE) return false;
        top = SSF_FS_SECTOR_SIZE;
        for (k = 0; k < sec->slotCount; k++)
        {
            /* Is it lost or void? A void slot that decodes still holds its data */
            if (_SSFFSReadSlot(vol, i, k, &slot) == false)
            {
                /* Is it not a good slot in its place? */
                if ((_SSFFSRead(vol, SSF_FS_SLOT_OFFSET(i, k), body, sizeof(body)) == false) ||
                    (_SSFFSIsSlotGood(vol, i, k, body, &slot) == false) ||
                    (_SSFFSIsDataPlaced(&slot, k) == false)) continue;
            }
            /* A cut can leave the void mark of a second copy with too few bits to count */
            else if ((_SSFFSCheckErased(vol, SSF_FS_STATUS_OFFSET(i, k), SSF_FS_PROGRAM_UNIT) ==
                      false) && (_SSFFSIsUnusedCopy(vol, i, k, &slot) == false)) return false;
            if (slot.flags & SSF_FS_SLOT_FLAG_TOMBSTONE) continue;
            padded = SSF_FS_ROUND_UP_PU((uint32_t)slot.length);
            /* Is the extent outside the data area? */
            if ((slot.offset < end) || ((slot.offset + padded) > top)) return false;
            if (_SSFFSCheckErased(vol, base + slot.offset + padded,
                                  top - (slot.offset + padded)) == false) return false;
            top = slot.offset;
        }
        if (sec->dataBottom > top) return false;
        if (_SSFFSCheckErased(vol, base + end, top - end) == false) return false;
    }

    /* Index: versions present, live bytes as recomputed */
    memset(live, 0, sizeof(live));
    for (e = 0; e < SSF_FS_MAX_FILES; e++)
    {
        ent = &vol->entry[e];
        if ((ent->flags & SSF_FS_ENTRY_IN_USE) == 0) continue;
        /* Does the entry have a current version? */
        if (ent->flags & SSF_FS_ENTRY_HAS_CURRENT)
        {
            /* Yes, its slots are present and count as live */
            if (_SSFFSCheckVersion(vol, ent->name, &ent->current) == false) return false;
            for (x = 0; x < SSF_FS_VER_EXT_COUNT(&ent->current); x++)
            {
                SSF_ASSERT(_SSFFSReadSlot(vol, ent->current.ext[x].sector,
                                          ent->current.ext[x].slot, &slot));
                live[ent->current.ext[x].sector] += SSF_FS_SLOT_REGION +
                                                    SSF_FS_ROUND_UP_PU((uint32_t)slot.length);
            }
        }
        /* Is a previous version incomplete or not older than the current one? */
        if ((ent->flags & SSF_FS_ENTRY_HAS_PREVIOUS) &&
            ((_SSFFSCheckVersion(vol, ent->name, &ent->previous) == false) ||
             (ent->previous.sequence >= ent->current.sequence))) return false;
        /* Is its tombstone needed? */
        if (ent->flags & SSF_FS_ENTRY_TOMB_NEEDED)
        {
            /* Yes, it is present and counts as live */
            if (ent->tomb.sector >= vol->sectorCount) return false;
            /* Is the entry's deletion record not where the index says? */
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
