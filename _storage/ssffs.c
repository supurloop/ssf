/* --------------------------------------------------------------------------------------------- */
/* Small System Framework                                                                        */
/*                                                                                               */
/* ssffs.c                                                                                       */
/* Provides a small power-fail-safe file system for configuration files on NOR flash: two halves, */
/* each with a copy of every file.                                                               */
/*                                                                                               */
/* The region is split in two. Each half is a directory, a confirm mark and the files, packed. A */
/* change writes the half not in use, marks it, then copies it over the other. Mount takes the   */
/* better half and writes nothing. The rules and their reasons: wip/ssffs_standard.txt.          */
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
#define SSF_FS_DIR_MAGIC (0x32534653ul)    /* "SFS2", stored little endian */
#define SSF_FS_FLAG_ENCRYPTED (0x01u)
#define SSF_FS_HALVES (2u)
#define SSF_FS_OTHER(h) ((uint8_t)((h) ^ 1u))
#define SSF_FS_NO_HALF (0xffu)
#define SSF_FS_MAX_REGION (0x80000000ul)   /* Flash offsets stay within 32 bits */

#if SSF_FS_ENABLE_STORAGE_SIM == 1
#include "ssffssim.h"
#define SSF_FS_PORT_READ(ctx, offset, buf, len) SSFFSSimRead(ctx, offset, buf, len)
#define SSF_FS_PORT_PROGRAM(ctx, offset, data, len) SSFFSSimProgram(ctx, offset, data, len)
#define SSF_FS_PORT_ERASE(ctx, offset) SSFFSSimEraseStart(ctx, offset)
#else
#if !defined(SSF_FS_PORT_READ) || !defined(SSF_FS_PORT_PROGRAM) || !defined(SSF_FS_PORT_ERASE)
#error SSF_FS_ENABLE_STORAGE_SIM is 0: define the three SSF_FS_PORT_ macros.
#endif
#endif /* SSF_FS_ENABLE_STORAGE_SIM */

/* Where the bytes of a piece come from */
typedef enum
{
    SSF_FS_FROM_DIR,                   /* The directory in RAM, encoded */
    SSF_FS_FROM_CALLER,                /* The caller's data, encrypted if the volume is */
    SSF_FS_FROM_FLASH                  /* A file as stored in a half */
} SSFFSFrom_t;

/* What to do with them */
typedef enum
{
    SSF_FS_OP_CRC,
    SSF_FS_OP_PROGRAM,
    SSF_FS_OP_COMPARE
} SSFFSOp_t;

/* A run of bytes, produced again from its source each time it is used */
typedef struct
{
    SSFFSFrom_t from;
    uint32_t length;
    const uint8_t *data;               /* FROM_CALLER */
    const uint8_t *tag;                /* FROM_CALLER: the SIV tag */
    uint32_t offset;                   /* FROM_FLASH */
} SSFFSPiece_t;

/* One change of the directory: entry idx goes, comes or both; neither for a repair */
typedef struct
{
    uint16_t idx;
    bool isOld;
    bool isNew;
    SSFFSEntry_t oldEntry;
    SSFFSEntry_t newEntry;
    const uint8_t *data;
} SSFFSChange_t;

/* What a check of one half against the directory in RAM found */
typedef struct
{
    bool isDir;                        /* It holds that directory */
    bool isMarked;
    bool isWhole;                      /* Every file passes its CRC */
    bool isRestWhole;                  /* The same, but for the file a change replaces */
    bool isReadable;                   /* No read of a file failed */
    uint32_t contents;                 /* CRC-32 of the CRCs its files have */
} SSFFSCheck_t;

/* --------------------------------------------------------------------------------------------- */
/* Little endian helpers.                                                                        */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSPut(uint8_t *bufOut, uint32_t value, uint8_t size)
{
    uint8_t i;

    for (i = 0; i < size; i++) bufOut[i] = (uint8_t)(value >> (8u * i));
}

static uint32_t _SSFFSGet(const uint8_t *buf, uint8_t size)
{
    uint32_t value = 0;
    uint8_t i;

    for (i = 0; i < size; i++) value |= (uint32_t)buf[i] << (8u * i);
    return value;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if the n bytes at buf all equal value.                                           */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFFSIsAll(const uint8_t *buf, size_t n, uint8_t value)
{
    size_t i;

    for (i = 0; i < n; i++)
    { if (buf[i] != value) return false; }
    return true;
}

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
    /* Is a key given? No, then its length must be 0 */
    if (keyOpt == NULL) return (keyLen == 0);
#if SSF_FS_ENABLE_ENCRYPTION == 1
    return (keyLen == SSF_FS_KEY_SIZE);
#else
    return false;
#endif /* SSF_FS_ENABLE_ENCRYPTION */
}

/* --------------------------------------------------------------------------------------------- */
/* Sets *outcomeOutOpt to outcome when outcomeOutOpt is not NULL; returns true on a success.     */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFFSResult(SSFFSOutcome_t *outcomeOutOpt, SSFFSOutcome_t outcome)
{
    SSF_REQUIRE((outcome > SSF_FS_OUTCOME_MIN) && (outcome < SSF_FS_OUTCOME_MAX));

    if (outcomeOutOpt != NULL) *outcomeOutOpt = outcome;
    return (outcome == SSF_FS_OUTCOME_OK) || (outcome == SSF_FS_OUTCOME_UNCHANGED) ||
           (outcome == SSF_FS_OUTCOME_DEGRADED);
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
/* Zeroes a buffer that may have held key stream or plaintext.                                   */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSWipe(void *bufOut, size_t n)
{
    SSF_REQUIRE(bufOut != NULL);

#if SSF_FS_ENABLE_ENCRYPTION == 1
    SSFCryptSecureZero(bufOut, n);
#else
    memset(bufOut, 0, n);
#endif
}

/* --------------------------------------------------------------------------------------------- */
/* Zeroes the volume struct, key material included, in a way the compiler keeps.                 */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSClearVol(SSFFSVol_t *vol)
{
    SSF_REQUIRE(vol != NULL);

#if SSF_FS_ENABLE_ENCRYPTION == 1
    SSFCryptSecureZero(vol->sivKey, sizeof(vol->sivKey));
    SSFCryptSecureZero(vol->dirKey, sizeof(vol->dirKey));
#endif
    memset(vol, 0, sizeof(SSFFSVol_t));
}

/* --------------------------------------------------------------------------------------------- */
/* Traps if the region does not fit the design or the simulated device.                          */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSRequireGeometry(void *ctxOpt, uint16_t sectorCount)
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
#endif
    SSF_REQUIRE((sectorCount >= SSF_FS_MIN_SECTORS) && ((sectorCount % SSF_FS_HALVES) == 0));
    SSF_REQUIRE(((uint32_t)sectorCount * SSF_FS_SECTOR_SIZE) <= SSF_FS_MAX_REGION);
}

/* --------------------------------------------------------------------------------------------- */
/* Returns the bytes of one half; the flash offset of half h is h times that.                    */
/* --------------------------------------------------------------------------------------------- */
static uint32_t _SSFFSHalfSize(const SSFFSVol_t *vol)
{
    SSF_REQUIRE(vol != NULL);

    return ((uint32_t)vol->sectorCount / SSF_FS_HALVES) * SSF_FS_SECTOR_SIZE;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns the offset in a half of file idx, or for idx == fileCount of the end of the files.    */
/* --------------------------------------------------------------------------------------------- */
static uint32_t _SSFFSFileOffset(const SSFFSVol_t *vol, uint16_t idx)
{
    uint32_t at;
    uint16_t i;

    SSF_REQUIRE(vol != NULL);
    SSF_REQUIRE(idx <= vol->fileCount);

    at = SSF_FS_FILES_OFFSET(vol->fileCount);
    for (i = 0; i < idx; i++) at += SSF_FS_ROUND_UP_PU(vol->entry[i].length);
    return at;
}

/* --------------------------------------------------------------------------------------------- */
/* Copies the n bytes at offset at of the encoded directory to bufOut.                           */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSDirBytes(const SSFFSVol_t *vol, uint32_t at, uint8_t *bufOut, uint32_t n)
{
    const SSFFSEntry_t *ent;
    uint8_t part[SSF_FS_HEADER_SIZE];  /* The largest of the three kinds of part */
    uint32_t partAt;
    uint32_t partSize;
    uint32_t k;

    SSF_REQUIRE((vol != NULL) && (bufOut != NULL));
    SSF_REQUIRE((at + n) <= SSF_FS_DIR_SIZE(vol->fileCount));

    while (n > 0)
    {
        memset(part, 0, sizeof(part));
        k = (at < SSF_FS_HEADER_SIZE) ? 0 : ((at - SSF_FS_HEADER_SIZE) / SSF_FS_ENTRY_SIZE);
        /* Which part is at in? */
        if (at < SSF_FS_HEADER_SIZE)
        {
            partAt = 0;
            partSize = SSF_FS_HEADER_SIZE;
            _SSFFSPut(&part[0], SSF_FS_DIR_MAGIC, 4);
            part[4] = SSF_FS_FORMAT_VERSION;
            part[5] = vol->encrypted ? SSF_FS_FLAG_ENCRYPTED : 0;
            part[6] = SSF_FS_PROGRAM_UNIT;
            part[7] = SSF_FS_NAME_MAX_LEN;
            _SSFFSPut(&part[8], SSF_FS_SECTOR_SIZE, 4);
            _SSFFSPut(&part[12], vol->sectorCount, 2);
            _SSFFSPut(&part[14], vol->fileCount, 2);
            _SSFFSPut(&part[16], vol->generation, 4);
            memcpy(&part[20], vol->kcv, SSF_FS_KCV_SIZE);
            memcpy(&part[28], vol->salt, SSF_FS_SALT_SIZE);
        }
        else if (k < vol->fileCount)
        {
            partAt = SSF_FS_HEADER_SIZE + (k * SSF_FS_ENTRY_SIZE);
            partSize = SSF_FS_ENTRY_SIZE;
            ent = &vol->entry[k];
            memcpy(&part[0], ent->name, sizeof(ent->name));
            _SSFFSPut(&part[16], ent->length, 4);
            _SSFFSPut(&part[20], ent->crc, 4);
            memcpy(&part[24], ent->tag, SSF_FS_TAG_SIZE);
        }
        else
        {
            partAt = SSF_FS_DIR_SIZE(vol->fileCount) - SSF_FS_TAIL_SIZE;
            partSize = SSF_FS_TAIL_SIZE;
            memcpy(&part[0], vol->dirTag, SSF_FS_TAG_SIZE);
            _SSFFSPut(&part[SSF_FS_TAG_SIZE], vol->dirCRC, 4);
        }
        k = SSF_MIN(n, (partAt + partSize) - at);
        memcpy(bufOut, &part[at - partAt], k);
        bufOut += k;
        at += k;
        n -= k;
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if the n bytes at flash offset at equal data.                                    */
/* --------------------------------------------------------------------------------------------- */
static SSF_NOINLINE bool _SSFFSIsStored(const SSFFSVol_t *vol, uint32_t at, const uint8_t *data,
                                        uint32_t n)
{
    uint8_t work[SSF_FS_WORK_BUF_SIZE];

    SSF_REQUIRE((vol != NULL) && (data != NULL) && (n <= sizeof(work)));

    return SSF_FS_PORT_READ(vol->ctx, at, work, n) && (memcmp(work, data, n) == 0);
}

/* --------------------------------------------------------------------------------------------- */
/* Runs op over the bytes of piece, at flash offset at; returns false if it failed.              */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFFSRun(const SSFFSVol_t *vol, const SSFFSPiece_t *piece, SSFFSOp_t op, uint32_t at,
                      uint32_t *crcOutOpt)
{
    uint8_t work[SSF_FS_WORK_BUF_SIZE];
#if SSF_FS_ENABLE_ENCRYPTION == 1
    SSFAESSIVCTRContext_t ctr;
    bool isKeyed;
#endif
    uint32_t crc = SSF_CRC32_INITIAL;
    uint32_t done;
    uint32_t n;
    bool isGood = true;

    SSF_REQUIRE((vol != NULL) && (piece != NULL));
    SSF_REQUIRE((crcOutOpt != NULL) || (op != SSF_FS_OP_CRC));

#if SSF_FS_ENABLE_ENCRYPTION == 1
    memset(&ctr, 0, sizeof(ctr));
    isKeyed = (piece->from == SSF_FS_FROM_CALLER) && vol->encrypted && (piece->length > 0);
    if (isKeyed) SSFAESSIVCTRBegin(&ctr, vol->sivKey, SSF_FS_SIV_KEY_SIZE, piece->tag);
#endif
    for (done = 0; (done < piece->length) && isGood; done += n)
    {
        /* A program stays in its sector, and in its flash page if the work buffer is a page long */
        n = (at + done) % SSF_FS_SECTOR_SIZE;
        n = SSF_MIN(SSF_FS_SECTOR_SIZE - n, SSF_FS_WORK_BUF_SIZE - (n % SSF_FS_WORK_BUF_SIZE));
        n = SSF_MIN(piece->length - done, n);
        /* The bytes, and zeros up to a whole program unit */
        memset(work, 0, sizeof(work));
        if (piece->from == SSF_FS_FROM_DIR) _SSFFSDirBytes(vol, done, work, n);
        else if (piece->from == SSF_FS_FROM_FLASH)
        { isGood = SSF_FS_PORT_READ(vol->ctx, piece->offset + done, work, n); }
#if SSF_FS_ENABLE_ENCRYPTION == 1
        else if (isKeyed) SSFAESSIVCTRCrypt(&ctr, &piece->data[done], work, n);
#endif
        else memcpy(work, &piece->data[done], n);
        if (isGood == false) break;

        if (op == SSF_FS_OP_CRC) crc = SSFCRC32(work, n, crc);
        else if (op == SSF_FS_OP_PROGRAM)
        { isGood = SSF_FS_PORT_PROGRAM(vol->ctx, at + done, work, SSF_FS_ROUND_UP_PU(n)); }
        else isGood = _SSFFSIsStored(vol, at + done, work, n);
    }
#if SSF_FS_ENABLE_ENCRYPTION == 1
    if (isKeyed) SSFAESSIVCTRDeInit(&ctr);
#endif
    if (crcOutOpt != NULL) *crcOutOpt = crc;
    return isGood;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns the encoded directory as a piece.                                                     */
/* --------------------------------------------------------------------------------------------- */
static SSFFSPiece_t _SSFFSDirPiece(const SSFFSVol_t *vol)
{
    SSFFSPiece_t piece;

    SSF_REQUIRE(vol != NULL);

    memset(&piece, 0, sizeof(piece));
    piece.from = SSF_FS_FROM_DIR;
    piece.length = SSF_FS_DIR_SIZE(vol->fileCount);
    return piece;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns the CRC-32 that the directory in RAM, its tag included, has on flash.                 */
/* --------------------------------------------------------------------------------------------- */
static uint32_t _SSFFSDirCRC(const SSFFSVol_t *vol)
{
    SSFFSPiece_t piece = _SSFFSDirPiece(vol);
    uint32_t crc;

    SSF_REQUIRE(vol != NULL);

    piece.length -= 4u;
    (void)_SSFFSRun(vol, &piece, SSF_FS_OP_CRC, 0, &crc);
    return crc;
}

#if SSF_FS_ENABLE_ENCRYPTION == 1
/* --------------------------------------------------------------------------------------------- */
/* Derives one key of outSize bytes by HKDF-SHA256 for the purpose infoStr names.                */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSDerive(const SSFFSVol_t *vol, const uint8_t *key, const char *infoStr,
                         uint8_t *keyOut, size_t outSize)
{
    SSF_REQUIRE((vol != NULL) && (key != NULL) && (infoStr != NULL) && (keyOut != NULL));

    SSF_ASSERT(SSFHKDF(SSF_HMAC_HASH_SHA256, vol->salt, SSF_FS_SALT_SIZE, key, SSF_FS_KEY_SIZE,
                       (const uint8_t *)infoStr, strlen(infoStr), keyOut, outSize));
}

/* --------------------------------------------------------------------------------------------- */
/* Derives the keys of a volume from its salt; the key check value goes to kcvOut.               */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSDeriveKeys(SSFFSVol_t *vol, const uint8_t *key, uint8_t *kcvOut)
{
    SSF_REQUIRE((vol != NULL) && (key != NULL) && (kcvOut != NULL));

    _SSFFSDerive(vol, key, "ssffs v2 siv", vol->sivKey, SSF_FS_SIV_KEY_SIZE);
    _SSFFSDerive(vol, key, "ssffs v2 dir", vol->dirKey, SSF_FS_DIR_KEY_SIZE);
    _SSFFSDerive(vol, key, "ssffs v2 kcv", kcvOut, SSF_FS_KCV_SIZE);
}

/* --------------------------------------------------------------------------------------------- */
/* Computes the AES-256-CMAC of the directory in RAM.                                            */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSDirTag(const SSFFSVol_t *vol, uint8_t *tagOut)
{
    SSFAESCMACContext_t cmac;
    uint8_t work[SSF_FS_HEADER_SIZE];
    uint32_t size;
    uint32_t at;
    uint32_t n;

    SSF_REQUIRE((vol != NULL) && (tagOut != NULL));

    memset(&cmac, 0, sizeof(cmac));
    size = SSF_FS_DIR_SIZE(vol->fileCount) - SSF_FS_TAIL_SIZE;
    SSFAESCMACBegin(&cmac, vol->dirKey, SSF_FS_DIR_KEY_SIZE);
    for (at = 0; at < size; at += n)
    {
        n = SSF_MIN(size - at, (uint32_t)sizeof(work));
        _SSFFSDirBytes(vol, at, work, n);
        SSFAESCMACUpdate(&cmac, work, n);
    }
    SSFAESCMACEnd(&cmac, tagOut, SSF_FS_TAG_SIZE);
}
#endif /* SSF_FS_ENABLE_ENCRYPTION */

/* --------------------------------------------------------------------------------------------- */
/* Gives the directory in RAM its tag and CRC after its fields changed.                          */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSSeal(SSFFSVol_t *vol)
{
    SSF_REQUIRE(vol != NULL);

    memset(vol->dirTag, 0, sizeof(vol->dirTag));
#if SSF_FS_ENABLE_ENCRYPTION == 1
    if (vol->encrypted) _SSFFSDirTag(vol, vol->dirTag);
#endif
    vol->dirCRC = _SSFFSDirCRC(vol);
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if half h has its confirm mark, for the directory in RAM.                        */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFFSIsMarked(const SSFFSVol_t *vol, uint8_t h)
{
    uint8_t unit[SSF_FS_PROGRAM_UNIT];

    SSF_REQUIRE((vol != NULL) && (h < SSF_FS_HALVES));

    return SSF_FS_PORT_READ(vol->ctx, (h * _SSFFSHalfSize(vol)) +
                            SSF_FS_MARK_OFFSET(vol->fileCount), unit, sizeof(unit)) &&
           _SSFFSIsAll(unit, sizeof(unit), 0);
}

/* --------------------------------------------------------------------------------------------- */
/* Checks half h against the directory in RAM. File skip, if any, may be damaged or unreadable.  */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSCheckHalf(const SSFFSVol_t *vol, uint8_t h, uint16_t skip,
                            SSFFSCheck_t *checkOut)
{
    SSFFSPiece_t piece;
    uint8_t buf[4];
    uint32_t base;
    uint32_t crc;
    uint16_t i;
    bool isRead;

    SSF_REQUIRE((vol != NULL) && (h < SSF_FS_HALVES) && (checkOut != NULL));

    memset(checkOut, 0, sizeof(SSFFSCheck_t));
    base = h * _SSFFSHalfSize(vol);
    piece = _SSFFSDirPiece(vol);
    checkOut->isDir = _SSFFSRun(vol, &piece, SSF_FS_OP_COMPARE, base, NULL);
    if (checkOut->isDir == false) return;
    checkOut->isMarked = _SSFFSIsMarked(vol, h);
    checkOut->isWhole = true;
    checkOut->isRestWhole = true;
    checkOut->isReadable = true;
    piece.from = SSF_FS_FROM_FLASH;
    piece.offset = base + SSF_FS_FILES_OFFSET(vol->fileCount);
    for (i = 0; i < vol->fileCount; i++)
    {
        piece.length = vol->entry[i].length;
        isRead = _SSFFSRun(vol, &piece, SSF_FS_OP_CRC, 0, &crc);
        /* A file that does not read never equals the other half's: each half adds its own number */
        _SSFFSPut(buf, isRead ? crc : (~vol->entry[i].crc ^ h), sizeof(buf));
        checkOut->contents = SSFCRC32(buf, sizeof(buf), checkOut->contents);
        if ((isRead == false) || (crc != vol->entry[i].crc))
        {
            checkOut->isWhole = false;
            if (i != skip) checkOut->isRestWhole = false;
        }
        if ((isRead == false) && (i != skip)) checkOut->isReadable = false;
        piece.offset += SSF_FS_ROUND_UP_PU(vol->entry[i].length);
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if two checked halves of one generation are the same good copy twice.            */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFFSIsMatching(const SSFFSCheck_t *a, const SSFFSCheck_t *b)
{
    SSF_REQUIRE((a != NULL) && (b != NULL));

    return a->isDir && b->isDir && a->isMarked && b->isMarked && (a->contents == b->contents);
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if half 1 is the better one; newer: half 1's generation less half 0's.           */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFFSIsSecondBetter(const SSFFSCheck_t *check, uint32_t newer)
{
    SSF_REQUIRE(check != NULL);

    /* HR03 of the standard: whole, then whole but for the file replaced, marked, newer, half 0 */
    if (check[0].isDir != check[1].isDir) return check[1].isDir;
    if (check[0].isWhole != check[1].isWhole) return check[1].isWhole;
    if (check[0].isRestWhole != check[1].isRestWhole) return check[1].isRestWhole;
    if (check[0].isMarked != check[1].isMarked) return check[1].isMarked;
    return (newer != 0) && (newer < 0x80000000ul);
}

/* --------------------------------------------------------------------------------------------- */
/* Checks both halves before a change of file skip and picks its source; DEVICE if there is none. */
/* --------------------------------------------------------------------------------------------- */
static SSFFSOutcome_t _SSFFSPickSource(SSFFSVol_t *vol, uint16_t skip, bool *isReadableOut)
{
    SSFFSCheck_t check[SSF_FS_HALVES];
    uint8_t h;

    SSF_REQUIRE((vol != NULL) && (isReadableOut != NULL));

    for (h = 0; h < SSF_FS_HALVES; h++) _SSFFSCheckHalf(vol, h, skip, &check[h]);
    vol->isMatching = _SSFFSIsMatching(&check[0], &check[1]);
    /* Does neither half hold the directory in RAM? Then the flash does not answer, or worse */
    if ((check[0].isDir == false) && (check[1].isDir == false)) return SSF_FS_OUTCOME_DEVICE;
    vol->half = _SSFFSIsSecondBetter(check, 0) ? 1u : 0u;
    *isReadableOut = check[vol->half].isReadable;
    return SSF_FS_OUTCOME_OK;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if the sectors under the first size bytes of half h were erased and read blank.  */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFFSErase(const SSFFSVol_t *vol, uint8_t h, uint32_t size)
{
    uint8_t work[SSF_FS_WORK_BUF_SIZE];
    uint32_t base;
    uint32_t at;
    uint32_t end;
    uint32_t n;

    SSF_REQUIRE((vol != NULL) && (h < SSF_FS_HALVES) && (size <= _SSFFSHalfSize(vol)));

    base = h * _SSFFSHalfSize(vol);
    for (at = 0; at < size; at += SSF_FS_SECTOR_SIZE)
    { if (SSF_FS_PORT_ERASE(vol->ctx, base + at) == false) return false; }
    end = at;
    for (at = 0; at < end; at += n)
    {
        n = SSF_MIN(end - at, (uint32_t)sizeof(work));
        if ((SSF_FS_PORT_READ(vol->ctx, base + at, work, n) == false) ||
            (_SSFFSIsAll(work, n, 0xffu) == false)) return false;
    }
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if piece was programmed at flash offset at and reads back as its source does.    */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFFSStore(const SSFFSVol_t *vol, const SSFFSPiece_t *piece, uint32_t at)
{
    SSF_REQUIRE((vol != NULL) && (piece != NULL));

    /* The compare produces the bytes again: one bad read of a source must not be stored */
    return _SSFFSRun(vol, piece, SSF_FS_OP_PROGRAM, at, NULL) &&
           _SSFFSRun(vol, piece, SSF_FS_OP_COMPARE, at, NULL);
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if half h now holds the directory in RAM and its files, and has its mark.        */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFFSWriteHalf(const SSFFSVol_t *vol, uint8_t h, const SSFFSChange_t *chgOpt)
{
    /* The files come from the other half, which has the directory from before chgOpt */
    SSFFSPiece_t piece;
    SSFFSPiece_t dir;
    uint8_t unit[SSF_FS_PROGRAM_UNIT];
    uint32_t base;
    uint32_t to;
    uint16_t oldCount;
    uint16_t i;

    SSF_REQUIRE((vol != NULL) && (h < SSF_FS_HALVES));

    if (_SSFFSErase(vol, h, _SSFFSFileOffset(vol, vol->fileCount)) == false) return false;
    base = h * _SSFFSHalfSize(vol);
    to = base + SSF_FS_FILES_OFFSET(vol->fileCount);
    oldCount = vol->fileCount;
    if (chgOpt != NULL)
    { oldCount = (uint16_t)((oldCount + (chgOpt->isOld ? 1u : 0u)) - (chgOpt->isNew ? 1u : 0u)); }
    memset(&piece, 0, sizeof(piece));
    piece.offset = (SSF_FS_OTHER(h) * _SSFFSHalfSize(vol)) + SSF_FS_FILES_OFFSET(oldCount);
    for (i = 0; i < vol->fileCount; i++)
    {
        /* Is this where the change was made? Then the old file there is passed over */
        if ((chgOpt != NULL) && (i == chgOpt->idx) && chgOpt->isOld)
        { piece.offset += SSF_FS_ROUND_UP_PU(chgOpt->oldEntry.length); }
        piece.length = vol->entry[i].length;
        /* Is this file the new one, or one to copy? */
        if ((chgOpt != NULL) && (i == chgOpt->idx) && chgOpt->isNew)
        {
            piece.from = SSF_FS_FROM_CALLER;
            piece.data = chgOpt->data;
            piece.tag = chgOpt->newEntry.tag;
            if (_SSFFSStore(vol, &piece, to) == false) return false;
        }
        else
        {
            piece.from = SSF_FS_FROM_FLASH;
            if (_SSFFSStore(vol, &piece, to) == false) return false;
            piece.offset += SSF_FS_ROUND_UP_PU(piece.length);
        }
        to += SSF_FS_ROUND_UP_PU(piece.length);
    }
    dir = _SSFFSDirPiece(vol);
    if (_SSFFSStore(vol, &dir, base) == false) return false;
    /* The mark makes the half count, so only how it reads says if it was made */
    memset(unit, 0, sizeof(unit));
    (void)SSF_FS_PORT_PROGRAM(vol->ctx, base + SSF_FS_MARK_OFFSET(vol->fileCount), unit,
                              sizeof(unit));
    return _SSFFSIsMarked(vol, h);
}

/* --------------------------------------------------------------------------------------------- */
/* Puts entNewOpt in the directory in RAM at idx, in place of the entry there if isOld.          */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSSwapEntry(SSFFSVol_t *vol, uint16_t idx, bool isOld,
                            const SSFFSEntry_t *entNewOpt)
{
    size_t after;

    SSF_REQUIRE(vol != NULL);
    SSF_REQUIRE((idx + (isOld ? 1u : 0u)) <= vol->fileCount);

    after = (size_t)vol->fileCount - idx;
    /* Does an entry go, or come? */
    if (isOld && (entNewOpt == NULL))
    {
        memmove(&vol->entry[idx], &vol->entry[idx + 1u], (after - 1u) * sizeof(SSFFSEntry_t));
        vol->fileCount--;
        memset(&vol->entry[vol->fileCount], 0, sizeof(SSFFSEntry_t));
    }
    else if ((isOld == false) && (entNewOpt != NULL))
    {
        SSF_REQUIRE(vol->fileCount < SSF_FS_MAX_FILES);
        memmove(&vol->entry[idx + 1u], &vol->entry[idx], after * sizeof(SSFFSEntry_t));
        vol->fileCount++;
    }
    if (entNewOpt != NULL) vol->entry[idx] = *entNewOpt;
}

/* --------------------------------------------------------------------------------------------- */
/* Makes the change on both halves, vol->half as source: OK, DEGRADED (one half) or DEVICE.      */
/* --------------------------------------------------------------------------------------------- */
static SSFFSOutcome_t _SSFFSMakeChange(SSFFSVol_t *vol, const SSFFSChange_t *chg)
{
    uint8_t from;

    SSF_REQUIRE((vol != NULL) && (chg != NULL));

    from = vol->half;
    vol->isMatching = false;
    _SSFFSSwapEntry(vol, chg->idx, chg->isOld, chg->isNew ? &chg->newEntry : NULL);
    vol->generation++;
    _SSFFSSeal(vol);
    /* Did the first half fail? Then nothing was changed, and RAM goes back */
    if (_SSFFSWriteHalf(vol, SSF_FS_OTHER(from), chg) == false)
    {
        _SSFFSSwapEntry(vol, chg->idx, chg->isNew, chg->isOld ? &chg->oldEntry : NULL);
        vol->generation--;
        _SSFFSSeal(vol);
        return SSF_FS_OUTCOME_DEVICE;
    }
    vol->half = SSF_FS_OTHER(from);
    /* The change is made; the source becomes the second copy */
    if (_SSFFSWriteHalf(vol, from, NULL) == false) return SSF_FS_OUTCOME_DEGRADED;
    vol->half = 0;
    vol->isMatching = true;
    return SSF_FS_OUTCOME_OK;
}

/* --------------------------------------------------------------------------------------------- */
/* Checks both halves and writes both again if they do not match.                                */
/* --------------------------------------------------------------------------------------------- */
static SSFFSOutcome_t _SSFFSRepairBody(SSFFSVol_t *vol)
{
    SSFFSOutcome_t outcome;
    SSFFSChange_t chg;
    bool isReadable = false;

    SSF_REQUIRE(vol != NULL);

    outcome = _SSFFSPickSource(vol, SSF_FS_MAX_FILES, &isReadable);
    if (outcome != SSF_FS_OUTCOME_OK) return outcome;
    if (vol->isMatching) return SSF_FS_OUTCOME_UNCHANGED;
    if (isReadable == false) return SSF_FS_OUTCOME_DEVICE;
    memset(&chg, 0, sizeof(chg));
    return _SSFFSMakeChange(vol, &chg);
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if the entry at *idxOut has the name, else false with the place it would take.   */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFFSFind(const SSFFSVol_t *vol, const char *nameStr, uint16_t *idxOut)
{
    uint16_t i = 0;

    SSF_REQUIRE((vol != NULL) && (nameStr != NULL) && (idxOut != NULL));

    while ((i < vol->fileCount) && (strcmp(vol->entry[i].name, nameStr) < 0)) i++;
    *idxOut = i;
    return (i < vol->fileCount) && (strcmp(vol->entry[i].name, nameStr) == 0);
}

/* --------------------------------------------------------------------------------------------- */
/* Reads the directory of half h to RAM. Returns OK, NOT_FORMATTED, MISMATCH, TOO_MANY_FILES or  */
/* DEVICE; NOT_FORMATTED too if its CRC, a name or a size is wrong.                              */
/* --------------------------------------------------------------------------------------------- */
static SSFFSOutcome_t _SSFFSReadDir(SSFFSVol_t *vol, uint8_t h)
{
    uint8_t buf[SSF_FS_HEADER_SIZE];
    uint8_t tail[4];
    SSFFSPiece_t raw;
    SSFFSEntry_t *ent;
    uint32_t at;
    uint32_t crc;
    uint32_t room;
    uint16_t count;
    uint16_t i;

    SSF_REQUIRE((vol != NULL) && (h < SSF_FS_HALVES));

    at = h * _SSFFSHalfSize(vol);
    vol->fileCount = 0;
    memset(vol->entry, 0, sizeof(vol->entry));
    if (SSF_FS_PORT_READ(vol->ctx, at, buf, SSF_FS_HEADER_SIZE) == false)
    { return SSF_FS_OUTCOME_DEVICE; }
    if (_SSFFSGet(&buf[0], 4) != SSF_FS_DIR_MAGIC) return SSF_FS_OUTCOME_NOT_FORMATTED;
    count = (uint16_t)_SSFFSGet(&buf[14], 2);
    if (SSF_FS_DIR_SIZE(count) > _SSFFSHalfSize(vol)) return SSF_FS_OUTCOME_NOT_FORMATTED;
    memset(&raw, 0, sizeof(raw));
    raw.from = SSF_FS_FROM_FLASH;
    raw.offset = at;
    raw.length = SSF_FS_DIR_SIZE(count) - 4u;
    if ((_SSFFSRun(vol, &raw, SSF_FS_OP_CRC, 0, &crc) == false) ||
        (SSF_FS_PORT_READ(vol->ctx, at + raw.length, tail, sizeof(tail)) == false))
    { return SSF_FS_OUTCOME_DEVICE; }
    /* A cut Format can leave any part of a directory: without its CRC it says nothing */
    if (crc != _SSFFSGet(tail, 4)) return SSF_FS_OUTCOME_NOT_FORMATTED;
    if ((buf[4] != SSF_FS_FORMAT_VERSION) || (buf[5] > SSF_FS_FLAG_ENCRYPTED) ||
        (buf[6] != SSF_FS_PROGRAM_UNIT) || (buf[7] != SSF_FS_NAME_MAX_LEN) ||
        (_SSFFSGet(&buf[8], 4) != SSF_FS_SECTOR_SIZE) ||
        (_SSFFSGet(&buf[12], 2) != vol->sectorCount)) return SSF_FS_OUTCOME_MISMATCH;
    if (count > SSF_FS_MAX_FILES) return SSF_FS_OUTCOME_TOO_MANY_FILES;
    if (SSF_FS_FILES_OFFSET(count) > _SSFFSHalfSize(vol)) return SSF_FS_OUTCOME_NOT_FORMATTED;
    vol->encrypted = (buf[5] == SSF_FS_FLAG_ENCRYPTED);
    vol->generation = _SSFFSGet(&buf[16], 4);
    memcpy(vol->kcv, &buf[20], SSF_FS_KCV_SIZE);
    memcpy(vol->salt, &buf[28], SSF_FS_SALT_SIZE);
    at += SSF_FS_HEADER_SIZE;
    for (i = 0; i < count; i++)
    {
        if (SSF_FS_PORT_READ(vol->ctx, at, buf, SSF_FS_ENTRY_SIZE) == false)
        { return SSF_FS_OUTCOME_DEVICE; }
        ent = &vol->entry[i];
        memcpy(ent->name, &buf[0], sizeof(ent->name));
        ent->length = _SSFFSGet(&buf[16], 4);
        ent->crc = _SSFFSGet(&buf[20], 4);
        memcpy(ent->tag, &buf[24], SSF_FS_TAG_SIZE);
        at += SSF_FS_ENTRY_SIZE;
    }
    if (SSF_FS_PORT_READ(vol->ctx, at, buf, SSF_FS_TAIL_SIZE) == false)
    { return SSF_FS_OUTCOME_DEVICE; }
    memcpy(vol->dirTag, &buf[0], SSF_FS_TAG_SIZE);
    vol->dirCRC = _SSFFSGet(&buf[SSF_FS_TAG_SIZE], 4);
    vol->fileCount = count;
    if (_SSFFSDirCRC(vol) != vol->dirCRC) return SSF_FS_OUTCOME_NOT_FORMATTED;
    /* A good CRC is no proof of good fields: names must be valid and rise, and the files fit */
    room = _SSFFSHalfSize(vol) - SSF_FS_FILES_OFFSET(count);
    for (i = 0; i < count; i++)
    {
        ent = &vol->entry[i];
        if ((_SSFFSIsNameValid(ent->name) == false) ||
            ((i > 0) && (strcmp(vol->entry[i - 1u].name, ent->name) >= 0)) ||
            (ent->length > room)) return SSF_FS_OUTCOME_NOT_FORMATTED;
        room -= SSF_FS_ROUND_UP_PU(ent->length);
    }
    return SSF_FS_OUTCOME_OK;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns OK if the directory in RAM is of this key or of none, KEY if not, AUTH_FAIL if forged. */
/* --------------------------------------------------------------------------------------------- */
static SSFFSOutcome_t _SSFFSCheckKey(SSFFSVol_t *vol, const uint8_t *keyOpt)
{
#if SSF_FS_ENABLE_ENCRYPTION == 1
    uint8_t kcv[SSF_FS_KCV_SIZE];
    uint8_t tag[SSF_FS_TAG_SIZE];
    bool isGood;
#endif

    SSF_REQUIRE(vol != NULL);

    if (vol->encrypted != (keyOpt != NULL)) return SSF_FS_OUTCOME_KEY;
#if SSF_FS_ENABLE_ENCRYPTION == 1
    if (keyOpt != NULL)
    {
        _SSFFSDeriveKeys(vol, keyOpt, kcv);
        if (SSFCryptCTMemEq(kcv, vol->kcv, sizeof(kcv)) == false) return SSF_FS_OUTCOME_KEY;
        _SSFFSDirTag(vol, tag);
        isGood = SSFCryptCTMemEq(tag, vol->dirTag, sizeof(tag));
        SSFCryptSecureZero(tag, sizeof(tag));
        if (isGood == false) return SSF_FS_OUTCOME_AUTH_FAIL;
    }
#endif
    return SSF_FS_OUTCOME_OK;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns why no volume was found, from what the two halves gave.                               */
/* --------------------------------------------------------------------------------------------- */
static SSFFSOutcome_t _SSFFSWhyNone(const SSFFSOutcome_t *result)
{
    /* NOT_FORMATTED invites a Format, so anything else that either half says comes first */
    static const SSFFSOutcome_t order[] =
    { SSF_FS_OUTCOME_AUTH_FAIL, SSF_FS_OUTCOME_MISMATCH, SSF_FS_OUTCOME_TOO_MANY_FILES };
    size_t i;

    SSF_REQUIRE(result != NULL);

    for (i = 0; i < (sizeof(order) / sizeof(order[0])); i++)
    {
        if ((result[0] == order[i]) || (result[1] == order[i]))
        { return (order[i] == SSF_FS_OUTCOME_AUTH_FAIL) ? SSF_FS_OUTCOME_KEY : order[i]; }
    }
    /* One half that does not read is what a cut can leave; both, a flash that does not answer */
    if ((result[0] == SSF_FS_OUTCOME_DEVICE) && (result[1] == SSF_FS_OUTCOME_DEVICE))
    { return SSF_FS_OUTCOME_DEVICE; }
    return SSF_FS_OUTCOME_NOT_FORMATTED;
}

/* --------------------------------------------------------------------------------------------- */
/* Takes the better half, in vol->half, with its directory in RAM. OK, KEY with the directory of */
/* another key in RAM, or why there is none.                                                     */
/* --------------------------------------------------------------------------------------------- */
static SSFFSOutcome_t _SSFFSChooseHalf(SSFFSVol_t *vol, const uint8_t *keyOpt)
{
    SSFFSCheck_t check[SSF_FS_HALVES];
    SSFFSOutcome_t result[SSF_FS_HALVES];
    SSFFSOutcome_t why;
    uint32_t generation[SSF_FS_HALVES];
    uint32_t crc[SSF_FS_HALVES];
    uint8_t h;

    SSF_REQUIRE(vol != NULL);

    memset(check, 0, sizeof(check));
    /* Half 0 last: it is the one taken as a rule, and its directory then stays in RAM */
    for (h = SSF_FS_HALVES; h-- > 0; )
    {
        result[h] = _SSFFSReadDir(vol, h);
        if (result[h] == SSF_FS_OUTCOME_OK) result[h] = _SSFFSCheckKey(vol, keyOpt);
        generation[h] = vol->generation;
        crc[h] = vol->dirCRC;
        /* A half of another key takes part: it may be the newest, and then the key is wrong */
        if ((result[h] == SSF_FS_OUTCOME_OK) || (result[h] == SSF_FS_OUTCOME_KEY))
        {
            _SSFFSCheckHalf(vol, h, SSF_FS_MAX_FILES, &check[h]);
            if (check[h].isDir == false) result[h] = SSF_FS_OUTCOME_DEVICE;
        }
    }
    if ((check[0].isDir == false) && (check[1].isDir == false))
    {
        why = _SSFFSWhyNone(result);
        /* NOT_FORMATTED costs the files if it is wrong: it takes a second look that agrees, in the */
        /* same order, so that one outage cannot hide a good half both times and spare the other    */
        for (h = SSF_FS_HALVES; (h-- > 0) && (why != SSF_FS_OUTCOME_KEY); )
        { if (_SSFFSReadDir(vol, h) != result[h]) why = SSF_FS_OUTCOME_DEVICE; }
        return why;
    }
    vol->half = _SSFFSIsSecondBetter(check, generation[1] - generation[0]) ? 1u : 0u;
    vol->isMatching = (generation[0] == generation[1]) && (crc[0] == crc[1]) &&
                      _SSFFSIsMatching(&check[0], &check[1]);
    /* Is it half 1? Then read its directory again, and it must be the one that was checked */
    if (vol->half == 1u)
    {
        if ((_SSFFSReadDir(vol, 1u) != SSF_FS_OUTCOME_OK) || (vol->dirCRC != crc[1]) ||
            (_SSFFSCheckKey(vol, keyOpt) != result[1])) return SSF_FS_OUTCOME_DEVICE;
    }
    return result[vol->half];
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if the region now holds an empty volume, else false with the reason.             */
/* --------------------------------------------------------------------------------------------- */
bool SSFFSFormat(void *ctxOpt, uint16_t sectorCount, const uint8_t *keyOpt, size_t keyLen,
                 const uint8_t *saltOpt, SSFFSOutcome_t *outcomeOutOpt)
{
    SSFFSVol_t vol;
    SSFFSOutcome_t outcome;
    uint32_t generation = 0;

    SSF_REQUIRE(_SSFFSIsKeyValid(keyOpt, keyLen));
    SSF_REQUIRE((keyOpt == NULL) == (saltOpt == NULL));
    _SSFFSRequireGeometry(ctxOpt, sectorCount);

    memset(&vol, 0, sizeof(vol));
    vol.ctx = ctxOpt;
    vol.sectorCount = sectorCount;
    outcome = _SSFFSChooseHalf(&vol, keyOpt);
    /* Is there a volume, of any key? The new one goes on from it and overwrites it last */
    if ((outcome == SSF_FS_OUTCOME_OK) || (outcome == SSF_FS_OUTCOME_KEY))
    { generation = vol.generation; }
    else vol.half = 0;
    if (outcome != SSF_FS_OUTCOME_DEVICE)
    {
        vol.generation = generation + 1u;
        vol.fileCount = 0;
        vol.encrypted = (keyOpt != NULL);
        memset(vol.entry, 0, sizeof(vol.entry));
        memset(vol.kcv, 0, sizeof(vol.kcv));
        memset(vol.salt, 0, sizeof(vol.salt));
#if SSF_FS_ENABLE_ENCRYPTION == 1
        if (keyOpt != NULL)
        {
            memcpy(vol.salt, saltOpt, sizeof(vol.salt));
            _SSFFSDeriveKeys(&vol, keyOpt, vol.kcv);
        }
#endif
        _SSFFSSeal(&vol);
        outcome = SSF_FS_OUTCOME_OK;
        if (_SSFFSWriteHalf(&vol, SSF_FS_OTHER(vol.half), NULL) == false)
        { outcome = SSF_FS_OUTCOME_DEVICE; }
        else if (_SSFFSWriteHalf(&vol, vol.half, NULL) == false)
        { outcome = SSF_FS_OUTCOME_DEGRADED; }
    }
    _SSFFSClearVol(&vol);
    SSF_FS_WIPE_STACK(keyOpt != NULL);
    return _SSFFSResult(outcomeOutOpt, outcome);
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
    SSF_REQUIRE(_SSFFSIsKeyValid(keyOpt, keyLen));
    _SSFFSRequireGeometry(ctxOpt, sectorCount);

    /* Mount reads only */
    memset(vol, 0, sizeof(SSFFSVol_t));
    vol->ctx = ctxOpt;
    vol->sectorCount = sectorCount;
    outcome = _SSFFSChooseHalf(vol, keyOpt);
    SSF_FS_WIPE_STACK(keyOpt != NULL);
    /* Did Mount fail? Then no key material is left behind */
    if (outcome != SSF_FS_OUTCOME_OK)
    {
        _SSFFSClearVol(vol);
        return _SSFFSResult(outcomeOutOpt, outcome);
    }
    SSF_FS_THREAD_SYNC_INIT(vol);
    vol->magic = SSF_FS_INIT_MAGIC;
    return _SSFFSResult(outcomeOutOpt,
                        vol->isMatching ? SSF_FS_OUTCOME_OK : SSF_FS_OUTCOME_DEGRADED);
}

/* --------------------------------------------------------------------------------------------- */
/* Unmounts the volume: zeroes its struct, keys included. Nothing is written.                    */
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
/* Returns true if file idx fits at all, new, or in place of the one there if isOld, with the    */
/* most bytes it may have in *roomOut, else false and 0.                                         */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFFSRoom(const SSFFSVol_t *vol, uint16_t idx, bool isOld, uint32_t *roomOut)
{
    uint32_t used;
    uint32_t size;

    SSF_REQUIRE((vol != NULL) && (roomOut != NULL));

    used = _SSFFSFileOffset(vol, vol->fileCount);
    if (isOld) used -= SSF_FS_ROUND_UP_PU(vol->entry[idx].length);
    else
    {
        /* A new file also makes the directory longer */
        used += SSF_FS_FILES_OFFSET(vol->fileCount + 1u) - SSF_FS_FILES_OFFSET(vol->fileCount);
    }
    size = _SSFFSHalfSize(vol);
    *roomOut = (used <= size) ? (size - used) : 0;
    return (used <= size);
}

/* --------------------------------------------------------------------------------------------- */
/* Fills statOut with the volume's space, file count and state.                                  */
/* --------------------------------------------------------------------------------------------- */
void SSFFSStat(SSFFSVol_t *vol, SSFFSStat_t *statOut)
{
    uint32_t room;

    SSF_REQUIRE(vol != NULL);
    SSF_REQUIRE(vol->magic == SSF_FS_INIT_MAGIC);
    SSF_REQUIRE(statOut != NULL);

    SSF_FS_THREAD_SYNC_ACQUIRE(vol);
    (void)_SSFFSRoom(vol, 0, false, &room);
    memset(statOut, 0, sizeof(SSFFSStat_t));
    statOut->totalBytes = _SSFFSHalfSize(vol);
    if (vol->fileCount < SSF_FS_MAX_FILES) statOut->maxWriteBytes = room;
    statOut->fileCount = vol->fileCount;
    statOut->maxFiles = SSF_FS_MAX_FILES;
    statOut->generation = vol->generation;
    statOut->encrypted = vol->encrypted;
    statOut->isMatching = vol->isMatching;
    SSF_FS_THREAD_SYNC_RELEASE(vol);
}

/* --------------------------------------------------------------------------------------------- */
/* Returns OK if file idx of half h is in bufOut, else CORRUPT, AUTH_FAIL or DEVICE, and zeros.  */
/* --------------------------------------------------------------------------------------------- */
static SSFFSOutcome_t _SSFFSReadCopy(const SSFFSVol_t *vol, uint16_t idx, uint8_t h,
                                     uint8_t *bufOut)
{
    const SSFFSEntry_t *ent;
    SSFFSOutcome_t outcome = SSF_FS_OUTCOME_OK;
#if SSF_FS_ENABLE_ENCRYPTION == 1
    SSFAESSIVAD_t ad;
#endif

    SSF_REQUIRE((vol != NULL) && (h < SSF_FS_HALVES) && (bufOut != NULL));
    SSF_REQUIRE(idx < vol->fileCount);

    ent = &vol->entry[idx];
    if ((ent->length > 0) &&
        (SSF_FS_PORT_READ(vol->ctx, (h * _SSFFSHalfSize(vol)) + _SSFFSFileOffset(vol, idx),
                          bufOut, ent->length) == false)) outcome = SSF_FS_OUTCOME_DEVICE;
    else if (SSFCRC32(bufOut, ent->length, SSF_CRC32_INITIAL) != ent->crc)
    { outcome = SSF_FS_OUTCOME_CORRUPT; }
#if SSF_FS_ENABLE_ENCRYPTION == 1
    else if (vol->encrypted)
    {
        /* Authenticate with the name as associated data and decrypt in place */
        ad.data = (const uint8_t *)ent->name;
        ad.dataLen = strlen(ent->name);
        if (SSFAESSIVDecrypt(vol->sivKey, SSF_FS_SIV_KEY_SIZE, &ad, 1, bufOut, ent->length,
                             ent->tag, bufOut, ent->length) == false)
        { outcome = SSF_FS_OUTCOME_AUTH_FAIL; }
    }
#endif
    if (outcome != SSF_FS_OUTCOME_OK) _SSFFSWipe(bufOut, ent->length);
    return outcome;
}

/* --------------------------------------------------------------------------------------------- */
/* Reads file idx from the half in use, or from the other if it fails there.                     */
/* --------------------------------------------------------------------------------------------- */
static SSFFSOutcome_t _SSFFSReadEither(SSFFSVol_t *vol, uint16_t idx, uint8_t *bufOut)
{
    SSFFSOutcome_t first;
    SSFFSOutcome_t second = SSF_FS_OUTCOME_CORRUPT;
    SSFFSPiece_t dir;
    uint8_t h;

    SSF_REQUIRE((vol != NULL) && (bufOut != NULL));

    first = _SSFFSReadCopy(vol, idx, vol->half, bufOut);
    if (first == SSF_FS_OUTCOME_OK) return first;
    vol->isMatching = false;
    h = SSF_FS_OTHER(vol->half);
    dir = _SSFFSDirPiece(vol);
    /* Does the other half have the same directory? Then the file is at the same place in it */
    if (_SSFFSRun(vol, &dir, SSF_FS_OP_COMPARE, h * _SSFFSHalfSize(vol), NULL))
    { second = _SSFFSReadCopy(vol, idx, h, bufOut); }
    if (second == SSF_FS_OUTCOME_OK) return SSF_FS_OUTCOME_DEGRADED;
    /* Two failures: a read that failed may be good later, so it is told first */
    if ((first == SSF_FS_OUTCOME_DEVICE) || (second == SSF_FS_OUTCOME_DEVICE))
    { return SSF_FS_OUTCOME_DEVICE; }
    return (second == SSF_FS_OUTCOME_AUTH_FAIL) ? second : first;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if the whole file was copied to bufOut, else false with the reason.              */
/* --------------------------------------------------------------------------------------------- */
bool SSFFSReadFile(SSFFSVol_t *vol, const char *nameStr, uint8_t *bufOut, size_t bufSize,
                   size_t *readLenOut, SSFFSOutcome_t *outcomeOutOpt)
{
    SSFFSOutcome_t outcome;
    uint16_t idx;

    SSF_REQUIRE(vol != NULL);
    SSF_REQUIRE(vol->magic == SSF_FS_INIT_MAGIC);
    SSF_REQUIRE(_SSFFSIsNameValid(nameStr));
    SSF_REQUIRE(bufOut != NULL);
    SSF_REQUIRE(readLenOut != NULL);

    SSF_FS_THREAD_SYNC_ACQUIRE(vol);
    *readLenOut = 0;
    if (_SSFFSFind(vol, nameStr, &idx) == false) outcome = SSF_FS_OUTCOME_NOT_FOUND;
    else if (vol->entry[idx].length > bufSize)
    {
        *readLenOut = vol->entry[idx].length;
        outcome = SSF_FS_OUTCOME_BUF_TOO_SMALL;
    }
    else
    {
        outcome = _SSFFSReadEither(vol, idx, bufOut);
        if ((outcome == SSF_FS_OUTCOME_OK) || (outcome == SSF_FS_OUTCOME_DEGRADED))
        { *readLenOut = vol->entry[idx].length; }
    }
    SSF_FS_WIPE_STACK(vol->encrypted);
    SSF_FS_THREAD_SYNC_RELEASE(vol);
    return _SSFFSResult(outcomeOutOpt, outcome);
}

/* --------------------------------------------------------------------------------------------- */
/* Fills chg for a write of data to the name: its place, and its entry with length, tag and CRC. */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSNewEntry(const SSFFSVol_t *vol, const char *nameStr, const uint8_t *data,
                           uint32_t dataLen, SSFFSChange_t *chg, SSFFSPiece_t *pieceOut)
{
    SSFFSEntry_t *ent;
#if SSF_FS_ENABLE_ENCRYPTION == 1
    SSFAESSIVAD_t ad;
#endif

    SSF_REQUIRE((vol != NULL) && (nameStr != NULL) && (data != NULL));
    SSF_REQUIRE((chg != NULL) && (pieceOut != NULL));

    ent = &chg->newEntry;
    memcpy(ent->name, nameStr, strlen(nameStr));
    ent->length = dataLen;
#if SSF_FS_ENABLE_ENCRYPTION == 1
    if (vol->encrypted)
    {
        ad.data = (const uint8_t *)nameStr;
        ad.dataLen = strlen(nameStr);
        SSFAESSIVTag(vol->sivKey, SSF_FS_SIV_KEY_SIZE, &ad, 1, data, dataLen, ent->tag);
    }
#endif
    chg->isNew = true;
    chg->data = data;
    memset(pieceOut, 0, sizeof(SSFFSPiece_t));
    pieceOut->from = SSF_FS_FROM_CALLER;
    pieceOut->length = dataLen;
    pieceOut->data = data;
    pieceOut->tag = ent->tag;
    (void)_SSFFSRun(vol, pieceOut, SSF_FS_OP_CRC, 0, &ent->crc);
}

/* --------------------------------------------------------------------------------------------- */
/* Writes the file: OK, UNCHANGED, DEGRADED, or why not.                                         */
/* --------------------------------------------------------------------------------------------- */
static SSFFSOutcome_t _SSFFSWriteBody(SSFFSVol_t *vol, const char *nameStr, const uint8_t *data,
                                      size_t dataLen)
{
    SSFFSOutcome_t outcome;
    SSFFSChange_t chg;
    SSFFSPiece_t piece;
    const SSFFSEntry_t *ent;
    uint32_t room;
    bool isReadable = false;

    SSF_REQUIRE((vol != NULL) && (nameStr != NULL) && (data != NULL));

    memset(&chg, 0, sizeof(chg));
    chg.isOld = _SSFFSFind(vol, nameStr, &chg.idx);
    if ((chg.isOld == false) && (vol->fileCount >= SSF_FS_MAX_FILES))
    { return SSF_FS_OUTCOME_TOO_MANY_FILES; }
    if ((_SSFFSRoom(vol, chg.idx, chg.isOld, &room) == false) || (dataLen > room))
    { return SSF_FS_OUTCOME_FULL; }
    _SSFFSNewEntry(vol, nameStr, data, (uint32_t)dataLen, &chg, &piece);
    outcome = _SSFFSPickSource(vol, chg.isOld ? chg.idx : SSF_FS_MAX_FILES, &isReadable);
    if (outcome != SSF_FS_OUTCOME_OK) return outcome;
    /* Is there a file of the name? */
    if (chg.isOld)
    {
        /* Yes, if both halves have just this content there is nothing to do */
        ent = &vol->entry[chg.idx];
        chg.oldEntry = *ent;
        if (vol->isMatching && (memcmp(ent, &chg.newEntry, sizeof(SSFFSEntry_t)) == 0) &&
            _SSFFSRun(vol, &piece, SSF_FS_OP_COMPARE, (vol->half * _SSFFSHalfSize(vol)) +
                      _SSFFSFileOffset(vol, chg.idx), NULL)) return SSF_FS_OUTCOME_UNCHANGED;
    }
    /* Does another file not read? It could not be copied */
    if (isReadable == false) return SSF_FS_OUTCOME_DEVICE;
    return _SSFFSMakeChange(vol, &chg);
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if data is now the file's content, else false with the reason.                   */
/* --------------------------------------------------------------------------------------------- */
bool SSFFSWriteFile(SSFFSVol_t *vol, const char *nameStr, const uint8_t *data, size_t dataLen,
                    SSFFSOutcome_t *outcomeOutOpt)
{
    SSFFSOutcome_t outcome;

    SSF_REQUIRE(vol != NULL);
    SSF_REQUIRE(vol->magic == SSF_FS_INIT_MAGIC);
    SSF_REQUIRE(_SSFFSIsNameValid(nameStr));
    SSF_REQUIRE(data != NULL);

    SSF_FS_THREAD_SYNC_ACQUIRE(vol);
    outcome = _SSFFSWriteBody(vol, nameStr, data, dataLen);
    SSF_FS_WIPE_STACK(vol->encrypted);
    SSF_FS_THREAD_SYNC_RELEASE(vol);
    return _SSFFSResult(outcomeOutOpt, outcome);
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true with the file's length in *fileLenOut, else false with the reason.               */
/* --------------------------------------------------------------------------------------------- */
bool SSFFSSize(SSFFSVol_t *vol, const char *nameStr, size_t *fileLenOut,
               SSFFSOutcome_t *outcomeOutOpt)
{
    uint16_t idx;
    bool isFound;

    SSF_REQUIRE(vol != NULL);
    SSF_REQUIRE(vol->magic == SSF_FS_INIT_MAGIC);
    SSF_REQUIRE(_SSFFSIsNameValid(nameStr));
    SSF_REQUIRE(fileLenOut != NULL);

    SSF_FS_THREAD_SYNC_ACQUIRE(vol);
    isFound = _SSFFSFind(vol, nameStr, &idx);
    *fileLenOut = isFound ? vol->entry[idx].length : 0;
    SSF_FS_THREAD_SYNC_RELEASE(vol);
    return _SSFFSResult(outcomeOutOpt, isFound ? SSF_FS_OUTCOME_OK : SSF_FS_OUTCOME_NOT_FOUND);
}

/* --------------------------------------------------------------------------------------------- */
/* Removes the file: OK, NOT_FOUND, DEGRADED or DEVICE.                                          */
/* --------------------------------------------------------------------------------------------- */
static SSFFSOutcome_t _SSFFSRemoveBody(SSFFSVol_t *vol, const char *nameStr)
{
    SSFFSOutcome_t outcome;
    SSFFSChange_t chg;
    bool isReadable = false;

    SSF_REQUIRE((vol != NULL) && (nameStr != NULL));

    memset(&chg, 0, sizeof(chg));
    chg.isOld = _SSFFSFind(vol, nameStr, &chg.idx);
    /* Is there no such file? Said only once both halves agree */
    if (chg.isOld == false)
    {
        outcome = _SSFFSRepairBody(vol);
        return ((outcome == SSF_FS_OUTCOME_OK) || (outcome == SSF_FS_OUTCOME_UNCHANGED)) ?
               SSF_FS_OUTCOME_NOT_FOUND : outcome;
    }
    chg.oldEntry = vol->entry[chg.idx];
    outcome = _SSFFSPickSource(vol, chg.idx, &isReadable);
    if (outcome != SSF_FS_OUTCOME_OK) return outcome;
    if (isReadable == false) return SSF_FS_OUTCOME_DEVICE;
    return _SSFFSMakeChange(vol, &chg);
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if no file has the name now, else false with the reason.                         */
/* --------------------------------------------------------------------------------------------- */
bool SSFFSRemove(SSFFSVol_t *vol, const char *nameStr, SSFFSOutcome_t *outcomeOutOpt)
{
    SSFFSOutcome_t outcome;
    bool isGone;

    SSF_REQUIRE(vol != NULL);
    SSF_REQUIRE(vol->magic == SSF_FS_INIT_MAGIC);
    SSF_REQUIRE(_SSFFSIsNameValid(nameStr));

    SSF_FS_THREAD_SYNC_ACQUIRE(vol);
    outcome = _SSFFSRemoveBody(vol, nameStr);
    SSF_FS_WIPE_STACK(vol->encrypted);
    SSF_FS_THREAD_SYNC_RELEASE(vol);
    isGone = _SSFFSResult(outcomeOutOpt, outcome);
    return isGone || (outcome == SSF_FS_OUTCOME_NOT_FOUND);
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true with the name after nameStrInOut in byte order, else false at the end.           */
/* --------------------------------------------------------------------------------------------- */
bool SSFFSListNext(SSFFSVol_t *vol, char *nameStrInOut, size_t nameStrSize, size_t *fileLenOutOpt,
                   SSFFSOutcome_t *outcomeOutOpt)
{
    uint16_t idx;
    bool isFound;

    SSF_REQUIRE(vol != NULL);
    SSF_REQUIRE(vol->magic == SSF_FS_INIT_MAGIC);
    SSF_REQUIRE(nameStrInOut != NULL);
    SSF_REQUIRE(nameStrSize > SSF_FS_NAME_MAX_LEN);
    SSF_REQUIRE((nameStrInOut[0] == 0) || _SSFFSIsNameValid(nameStrInOut));

    SSF_FS_THREAD_SYNC_ACQUIRE(vol);
    /* The entry of the name, or where it would be, and past it if it is there */
    if (_SSFFSFind(vol, nameStrInOut, &idx)) idx++;
    isFound = (idx < vol->fileCount);
    if (isFound)
    {
        memcpy(nameStrInOut, vol->entry[idx].name, SSF_FS_NAME_MAX_LEN + 1u);
        if (fileLenOutOpt != NULL) *fileLenOutOpt = vol->entry[idx].length;
    }
    SSF_FS_THREAD_SYNC_RELEASE(vol);
    return _SSFFSResult(outcomeOutOpt, isFound ? SSF_FS_OUTCOME_OK : SSF_FS_OUTCOME_NOT_FOUND);
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if both halves now hold the same good copy, or as DEGRADED one does.             */
/* --------------------------------------------------------------------------------------------- */
bool SSFFSRepair(SSFFSVol_t *vol, SSFFSOutcome_t *outcomeOutOpt)
{
    SSFFSOutcome_t outcome;

    SSF_REQUIRE(vol != NULL);
    SSF_REQUIRE(vol->magic == SSF_FS_INIT_MAGIC);

    SSF_FS_THREAD_SYNC_ACQUIRE(vol);
    outcome = _SSFFSRepairBody(vol);
    SSF_FS_WIPE_STACK(vol->encrypted);
    SSF_FS_THREAD_SYNC_RELEASE(vol);
    return _SSFFSResult(outcomeOutOpt, outcome);
}
