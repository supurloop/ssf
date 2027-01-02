/* --------------------------------------------------------------------------------------------- */
/* Small System Framework                                                                        */
/*                                                                                               */
/* ssffs.c                                                                                       */
/* Provides a small power-fail-safe file system for configuration files on NOR flash: a log of   */
/* file records in a ring of sectors.                                                            */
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
#include "ssfstr.h"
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
#define SSF_FS_SEC_MAGIC (0x33534653ul)    /* "SFS3", stored little endian */
#define SSF_FS_FLAG_ENCRYPTED (0x01u)
#define SSF_FS_FLAG_FORMATTING (0x02u)
#define SSF_FS_BUILD_SIZE (16u)            /* The header's first bytes, which a build fixes */
#define SSF_FS_SEC_TAG_AT (56u)            /* CMAC of the bytes before it and the directory */
#define SSF_FS_SEC_CRC_AT (76u)            /* CRC-32 of the bytes before it */
#define SSF_FS_REC_CRC_AT (48u)            /* CRC-32 of the bytes before it */
#define SSF_FS_AD_SIZE (21u)               /* A record's associated data: name, sequence, removal */
#define SSF_FS_INFO_MAX_SIZE (16u)         /* Of a key derivation label, with its terminator */
#define SSF_FS_NO_OFFSET (0xfffffffful)
#define SSF_FS_MAX_SEQ (0xfffffffful)
#define SSF_FS_MAX_REGION (0x80000000ul)   /* Flash offsets stay within 32 bits */
#define SSF_FS_KIND_FILE (0xf1u)           /* A change: the file's new content */
#define SSF_FS_KIND_REMOVED (0x0du)        /* A change: the file is removed */
#define SSF_FS_KIND_COPY (0xc9u)           /* A file's record again; not a change */
#define SSF_FS_COST_ONE (65536ul)          /* The cost of a record that fills a sector */
#define SSF_FS_MOUNT_TRIES (3u)            /* Of a Mount whose reads fail */
#define SSF_FS_IDLE_SECTORS (2u)           /* Not promised: the newest and the next one opened */
#define SSF_FS_S ((uint32_t)SSF_FS_SECTOR_SIZE)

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

/* What a read of a header or a record found */
typedef enum
{
    SSF_FS_IS_GOOD,
    SSF_FS_IS_ERASED,                  /* Every byte 0xFF */
    SSF_FS_IS_BAD,                     /* It does not check */
    SSF_FS_IS_OTHER,                   /* A sector header of another build */
    SSF_FS_IS_UNREAD                   /* The port's read returned false */
} SSFFSIs_t;

/* A record's header */
typedef struct
{
    char name[SSF_FS_NAME_MAX_LEN + 1];
    uint32_t seq;
    uint32_t length;
    uint32_t crc;                      /* CRC-32 of the data as stored */
    uint8_t tag[SSF_FS_TAG_SIZE];
    uint8_t kind;
} SSFFSRec_t;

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

    for (i = 0; i < size; i++) value |= ((uint32_t)buf[i]) << (8u * i);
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
/* Returns the length of str, whose terminator is within its first strSize bytes.                */
/* --------------------------------------------------------------------------------------------- */
static size_t _SSFFSStrLen(const char *str, size_t strSize)
{
    size_t len;

    SSF_REQUIRE(str != NULL);

    SSF_ASSERT(SSFStrLen(str, strSize, &len));
    return len;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if the 16 bytes at field are a valid name, zero filled after it.                 */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFFSIsNameField(const uint8_t *field)
{
    char name[SSF_FS_NAME_MAX_LEN + 1];
    size_t len;

    memcpy(name, field, sizeof(name));
    if ((name[SSF_FS_NAME_MAX_LEN] != 0) || (_SSFFSIsNameValid(name) == false)) return false;
    len = _SSFFSStrLen(name, sizeof(name));
    return _SSFFSIsAll(&field[len], sizeof(name) - len, 0);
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
    return (outcome == SSF_FS_OUTCOME_OK) || (outcome == SSF_FS_OUTCOME_UNCHANGED);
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
#define SSF_FS_WIPE_STACK(isKeyed) ((void)(isKeyed))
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
    SSF_REQUIRE(sectorCount >= SSF_FS_MIN_SECTORS);
    SSF_REQUIRE(((uint32_t)sectorCount * SSF_FS_SECTOR_SIZE) <= SSF_FS_MAX_REGION);
}

/* --------------------------------------------------------------------------------------------- */
/* Reads len bytes at offset; true if the port delivered them. No bytes are always delivered.    */
/* The volume counts the reads that failed, and sums where they were.                            */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFFSRead(SSFFSVol_t *vol, uint32_t offset, uint8_t *bufOut, size_t len)
{
    SSF_REQUIRE((vol != NULL) && (bufOut != NULL));

    if ((len == 0) || SSF_FS_PORT_READ(vol->ctx, offset, bufOut, len)) return true;
    vol->readFails++;
    vol->readFailSum = (vol->readFailSum * 31u) + offset;
    return false;
}

/* --------------------------------------------------------------------------------------------- */
/* Programs len bytes at offset, in runs of the work buffer's size at most.                      */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFFSProgram(SSFFSVol_t *vol, uint32_t offset, const uint8_t *data, uint32_t len)
{
    uint32_t done;
    uint32_t n;

    SSF_REQUIRE((vol != NULL) && (data != NULL));

    for (done = 0; done < len; done += n)
    {
        n = SSF_MIN((uint32_t)SSF_FS_WORK_BUF_SIZE, len - done);
        if (SSF_FS_PORT_PROGRAM(vol->ctx, offset + done, &data[done], n) == false) return false;
    }
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Erases sector idx; true if every byte of it then reads erased: an erase can do nothing, or a  */
/* part, and say it was done.                                                                    */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFFSErase(SSFFSVol_t *vol, uint16_t idx)
{
    uint8_t work[SSF_FS_WORK_BUF_SIZE];
    uint32_t at = (uint32_t)idx * SSF_FS_S;
    uint32_t pos;
    uint32_t n;

    SSF_REQUIRE(vol != NULL);

    if (SSF_FS_PORT_ERASE(vol->ctx, at) == false) return false;
    for (pos = 0; pos < SSF_FS_S; pos += n)
    {
        n = SSF_MIN((uint32_t)sizeof(work), SSF_FS_S - pos);
        if ((_SSFFSRead(vol, at + pos, work, n) == false) ||
            (_SSFFSIsAll(work, n, 0xffu) == false)) return false;
    }
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Takes a record's header from its bytes h, at pos of its sector: GOOD, ERASED or BAD.          */
/* --------------------------------------------------------------------------------------------- */
static SSFFSIs_t _SSFFSRecParse(const uint8_t *h, uint32_t pos, SSFFSRec_t *recOut)
{
    SSF_REQUIRE((h != NULL) && (recOut != NULL));

    if (_SSFFSIsAll(h, SSF_FS_REC_HDR_BYTES, 0xffu)) return SSF_FS_IS_ERASED;
    memcpy(recOut->name, h, sizeof(recOut->name));
    recOut->seq = _SSFFSGet(&h[16], 4);
    recOut->length = _SSFFSGet(&h[20], 4);
    recOut->crc = _SSFFSGet(&h[24], 4);
    memcpy(recOut->tag, &h[28], SSF_FS_TAG_SIZE);
    recOut->kind = h[44];
    /* Do its CRC, its name, its kind and its length all hold, and does it end in the sector? */
    if ((_SSFFSGet(&h[SSF_FS_REC_CRC_AT], 4) != SSFCRC32(h, SSF_FS_REC_CRC_AT, SSF_CRC32_INITIAL)) ||
        (_SSFFSIsNameField(h) == false) || (_SSFFSIsAll(&h[45], 3u, 0) == false) ||
        (recOut->length > SSF_FS_MAX_FILE_SIZE) ||
        ((pos + SSF_FS_REC_SIZE(recOut->length)) > SSF_FS_S)) return SSF_FS_IS_BAD;
    if ((recOut->kind == SSF_FS_KIND_FILE) || (recOut->kind == SSF_FS_KIND_COPY) ||
        ((recOut->kind == SSF_FS_KIND_REMOVED) && (recOut->length == 0))) return SSF_FS_IS_GOOD;
    return SSF_FS_IS_BAD;
}

/* --------------------------------------------------------------------------------------------- */
/* Reads the record header at offset: GOOD, ERASED, BAD or UNREAD. Read again before not GOOD.   */
/* --------------------------------------------------------------------------------------------- */
static SSFFSIs_t _SSFFSRecRead(SSFFSVol_t *vol, uint32_t offset, SSFFSRec_t *recOut)
{
    uint8_t h[SSF_FS_REC_HDR_BYTES];
    SSFFSIs_t is = SSF_FS_IS_BAD;
    uint8_t tries;

    SSF_REQUIRE((vol != NULL) && (recOut != NULL));

    if (((offset % SSF_FS_S) + SSF_FS_REC_HDR_SIZE) > SSF_FS_S) return SSF_FS_IS_BAD;
    for (tries = 0; (tries < 2u) && (is != SSF_FS_IS_GOOD); tries++)
    {
        if (_SSFFSRead(vol, offset, h, sizeof(h)) == false) is = SSF_FS_IS_UNREAD;
        else is = _SSFFSRecParse(h, offset % SSF_FS_S, recOut);
    }
    return is;
}

/* --------------------------------------------------------------------------------------------- */
/* Reads the data of the record rec at offset: GOOD if it has the header's CRC, BAD or UNREAD.   */
/* --------------------------------------------------------------------------------------------- */
static SSFFSIs_t _SSFFSDataCheck(SSFFSVol_t *vol, uint32_t offset, const SSFFSRec_t *rec)
{
    uint8_t work[SSF_FS_WORK_BUF_SIZE];
    uint32_t crc = SSF_CRC32_INITIAL;
    uint32_t done;
    uint32_t n;

    SSF_REQUIRE((vol != NULL) && (rec != NULL));

    for (done = 0; done < rec->length; done += n)
    {
        n = SSF_MIN((uint32_t)sizeof(work), rec->length - done);
        if (_SSFFSRead(vol, offset + SSF_FS_REC_HDR_SIZE + done, work, n) == false)
        { return SSF_FS_IS_UNREAD; }
        crc = SSFCRC32(work, n, crc);
    }
    return (crc == rec->crc) ? SSF_FS_IS_GOOD : SSF_FS_IS_BAD;
}

/* --------------------------------------------------------------------------------------------- */
/* Reads the record at offset, header and data: GOOD if both check, BAD or UNREAD. Read again    */
/* before not GOOD.                                                                              */
/* --------------------------------------------------------------------------------------------- */
static SSFFSIs_t _SSFFSCheck(SSFFSVol_t *vol, uint32_t offset, SSFFSRec_t *recOut)
{
    SSFFSIs_t is = SSF_FS_IS_BAD;
    uint8_t tries;

    SSF_REQUIRE((vol != NULL) && (recOut != NULL));

    for (tries = 0; (tries < 2u) && (is != SSF_FS_IS_GOOD); tries++)
    {
        is = _SSFFSRecRead(vol, offset, recOut);
        if (is == SSF_FS_IS_GOOD) is = _SSFFSDataCheck(vol, offset, recOut);
        else if (is != SSF_FS_IS_UNREAD) return SSF_FS_IS_BAD;
    }
    return is;
}

#if SSF_FS_ENABLE_ENCRYPTION == 1
/* --------------------------------------------------------------------------------------------- */
/* Derives one key of outSize bytes by HKDF-SHA256 for the purpose infoStr names.                */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSDerive(SSFFSVol_t *vol, const uint8_t *key, const char *infoStr,
                         uint8_t *derivedOut, size_t derivedSize)
{
    SSF_REQUIRE((vol != NULL) && (key != NULL) && (infoStr != NULL) && (derivedOut != NULL));

    SSF_ASSERT(SSFHKDF(SSF_HMAC_HASH_SHA256, vol->salt, SSF_FS_SALT_SIZE, key, SSF_FS_KEY_SIZE,
                       (const uint8_t *)infoStr, _SSFFSStrLen(infoStr, SSF_FS_INFO_MAX_SIZE),
                       derivedOut, derivedSize));
}

/* --------------------------------------------------------------------------------------------- */
/* Derives the keys of a volume from its salt; the key check value goes to kcvOut.               */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSDeriveKeys(SSFFSVol_t *vol, const uint8_t *key, uint8_t *kcvOut)
{
    SSF_REQUIRE((vol != NULL) && (key != NULL) && (kcvOut != NULL));

    _SSFFSDerive(vol, key, "ssffs v3 siv", vol->sivKey, SSF_FS_SIV_KEY_SIZE);
    _SSFFSDerive(vol, key, "ssffs v3 dir", vol->dirKey, SSF_FS_DIR_KEY_SIZE);
    _SSFFSDerive(vol, key, "ssffs v3 kcv", kcvOut, SSF_FS_KCV_SIZE);
}

/* --------------------------------------------------------------------------------------------- */
/* Fills a record's associated data, and the component that names it.                            */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSRecAD(const SSFFSRec_t *rec, uint8_t *adBufOut, SSFAESSIVAD_t *adOut)
{
    SSF_REQUIRE((rec != NULL) && (adBufOut != NULL) && (adOut != NULL));

    memcpy(adBufOut, rec->name, sizeof(rec->name));
    _SSFFSPut(&adBufOut[16], rec->seq, 4);
    adBufOut[20] = (rec->kind == SSF_FS_KIND_REMOVED) ? 1u : 0u;
    adOut->data = adBufOut;
    adOut->dataLen = SSF_FS_AD_SIZE;
}
#endif /* SSF_FS_ENABLE_ENCRYPTION */

/* --------------------------------------------------------------------------------------------- */
/* Computes the tag of a record with the plaintext data: AES-256-SIV; zeros without a key.       */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSRecTag(SSFFSVol_t *vol, const SSFFSRec_t *rec, const uint8_t *data,
                         uint8_t *tagOut)
{
#if SSF_FS_ENABLE_ENCRYPTION == 1
    SSFAESSIVAD_t ad;
    uint8_t adBuf[SSF_FS_AD_SIZE];
#endif

    SSF_REQUIRE((vol != NULL) && (rec != NULL) && (data != NULL) && (tagOut != NULL));

    memset(tagOut, 0, SSF_FS_TAG_SIZE);
#if SSF_FS_ENABLE_ENCRYPTION == 1
    if (vol->encrypted)
    {
        _SSFFSRecAD(rec, adBuf, &ad);
        SSFAESSIVTag(vol->sivKey, SSF_FS_SIV_KEY_SIZE, &ad, 1, data, rec->length, tagOut);
    }
#endif
}

/* --------------------------------------------------------------------------------------------- */
/* True if a value computed with a key equals one from flash: in the same time wherever they     */
/* differ, so that it does not tell a forger how much of a tag is right.                         */
/* --------------------------------------------------------------------------------------------- */
#if SSF_FS_ENABLE_ENCRYPTION == 1
#define SSF_FS_IS_SAME(a, b, n) SSFCryptCTMemEq(a, b, n)
#else
#define SSF_FS_IS_SAME(a, b, n) (memcmp(a, b, n) == 0)
#endif

/* --------------------------------------------------------------------------------------------- */
/* Gives the stored form of the n bytes at src to dstOut: ciphertext with a key, else the same.  */
/* --------------------------------------------------------------------------------------------- */
#if SSF_FS_ENABLE_ENCRYPTION == 1
#define SSF_FS_STORED(vol, ctr, src, dstOut, n) do { \
    if ((vol)->encrypted) SSFAESSIVCTRCrypt(ctr, src, dstOut, n); \
    else memcpy(dstOut, src, n); } while (0)
#else
#define SSF_FS_STORED(vol, ctr, src, dstOut, n) memcpy(dstOut, src, n)
#endif

/* --------------------------------------------------------------------------------------------- */
/* Writes the bytes of the record's header to h, zero padded to the record boundary.             */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSRecBytes(const SSFFSRec_t *rec, uint8_t *h)
{
    SSF_REQUIRE((rec != NULL) && (h != NULL));

    memset(h, 0, SSF_FS_REC_HDR_SIZE);
    memcpy(h, rec->name, sizeof(rec->name));
    _SSFFSPut(&h[16], rec->seq, 4);
    _SSFFSPut(&h[20], rec->length, 4);
    _SSFFSPut(&h[24], rec->crc, 4);
    memcpy(&h[28], rec->tag, SSF_FS_TAG_SIZE);
    h[44] = rec->kind;
    _SSFFSPut(&h[SSF_FS_REC_CRC_AT], SSFCRC32(h, SSF_FS_REC_CRC_AT, SSF_CRC32_INITIAL), 4);
}

/* --------------------------------------------------------------------------------------------- */
/* Programs a record at offset when isProgram, header and data in one run of bytes; else only    */
/* computes the CRC of its data as stored, to rec->crc. The data: dataOpt, the caller's, or that  */
/* of the record at srcOffset. False if a read or a program failed.                              */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFFSRecRun(SSFFSVol_t *vol, uint32_t offset, SSFFSRec_t *rec,
                         const uint8_t *dataOpt, uint32_t srcOffset, bool isProgram)
{
    uint8_t work[SSF_FS_WORK_BUF_SIZE];
    uint8_t h[SSF_FS_REC_HDR_SIZE];
#if SSF_FS_ENABLE_ENCRYPTION == 1
    SSFAESSIVCTRContext_t ctr;
#endif
    uint32_t size = SSF_FS_REC_SIZE(rec->length);
    uint32_t crc = SSF_CRC32_INITIAL;
    uint32_t at;                       /* Of the run, from the record's start */
    uint32_t n;                        /* Bytes of this piece */
    uint32_t i;                        /* Header bytes in it */
    uint32_t d;                        /* Data offset of the first data byte in it */
    uint32_t m;                        /* Data bytes in it */
    bool isGood = true;

    SSF_REQUIRE((vol != NULL) && (rec != NULL));

#if SSF_FS_ENABLE_ENCRYPTION == 1
    memset(&ctr, 0, sizeof(ctr));
    if (vol->encrypted && (dataOpt != NULL))
    { SSFAESSIVCTRBegin(&ctr, vol->sivKey, SSF_FS_SIV_KEY_SIZE, rec->tag); }
#endif
    _SSFFSRecBytes(rec, h);
    for (at = 0; isGood && (at < size); at += n)
    {
        n = SSF_MIN((uint32_t)sizeof(work), size - at);
        memset(work, 0, sizeof(work));
        i = (at < SSF_FS_REC_HDR_SIZE) ? SSF_MIN(n, SSF_FS_REC_HDR_SIZE - at) : 0;
        if (i > 0) memcpy(work, &h[at], i);
        d = (at + i) - SSF_FS_REC_HDR_SIZE;
        m = (d < rec->length) ? SSF_MIN(n - i, rec->length - d) : 0;
        if (m > 0)
        {
            if (dataOpt != NULL) { SSF_FS_STORED(vol, &ctr, &dataOpt[d], &work[i], m); }
            else isGood = _SSFFSRead(vol, srcOffset + SSF_FS_REC_HDR_SIZE + d, &work[i], m);
            crc = SSFCRC32(&work[i], m, crc);
        }
        if (isGood && isProgram) isGood = SSF_FS_PORT_PROGRAM(vol->ctx, offset + at, work, n);
    }
#if SSF_FS_ENABLE_ENCRYPTION == 1
    if (vol->encrypted && (dataOpt != NULL)) SSFAESSIVCTRDeInit(&ctr);
#endif
    _SSFFSWipe(work, sizeof(work));
    if (isProgram == false) rec->crc = crc;
    return isGood;
}

/* --------------------------------------------------------------------------------------------- */
/* Programs a record at offset and reads it back: true if it is there, whole (LR06).             */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFFSWrite(SSFFSVol_t *vol, uint32_t offset, SSFFSRec_t *rec,
                        const uint8_t *dataOpt, uint32_t srcOffset)
{
    SSFFSRec_t got;

    SSF_REQUIRE((vol != NULL) && (rec != NULL));

    return _SSFFSRecRun(vol, offset, rec, dataOpt, srcOffset, true) &&
           (_SSFFSCheck(vol, offset, &got) == SSF_FS_IS_GOOD) && (got.seq == rec->seq) &&
           (got.crc == rec->crc) && (got.length == rec->length) && (got.kind == rec->kind) &&
           (memcmp(got.name, rec->name, sizeof(got.name)) == 0) &&
           (memcmp(got.tag, rec->tag, sizeof(got.tag)) == 0);
}

/* --------------------------------------------------------------------------------------------- */
/* Writes to h the first bytes of a sector header, which the build and the region fix.           */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSBuildBytes(SSFFSVol_t *vol, uint8_t *h)
{
    SSF_REQUIRE((vol != NULL) && (h != NULL));

    memset(h, 0, SSF_FS_BUILD_SIZE);
    _SSFFSPut(&h[0], SSF_FS_SEC_MAGIC, 4);
    h[4] = SSF_FS_FORMAT_VERSION;
    h[5] = (uint8_t)SSF_FS_PROGRAM_UNIT;
    h[6] = SSF_FS_NAME_MAX_LEN;
    _SSFFSPut(&h[8], SSF_FS_S, 4);
    _SSFFSPut(&h[12], vol->sectorCount, 2);
    _SSFFSPut(&h[14], SSF_FS_MAX_FILES, 2);
}

/* --------------------------------------------------------------------------------------------- */
/* Writes a sector header to h: sequence secSeq, flags, and the count entries at dir.            */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSSecBytes(SSFFSVol_t *vol, uint32_t secSeq, uint8_t flags,
                           const uint8_t *dir, uint16_t count, uint8_t *h)
{
#if SSF_FS_ENABLE_ENCRYPTION == 1
    SSFAESCMACContext_t cmac;
#endif

    SSF_REQUIRE((vol != NULL) && (dir != NULL) && (h != NULL));

    memset(h, 0, SSF_FS_SEC_HDR_SIZE);
    _SSFFSBuildBytes(vol, h);
    _SSFFSPut(&h[16], secSeq, 4);
    _SSFFSPut(&h[20], vol->seq, 4);
    _SSFFSPut(&h[24], count, 2);
    h[26] = flags | (vol->encrypted ? SSF_FS_FLAG_ENCRYPTED : 0u);
    memcpy(&h[28], vol->kcv, SSF_FS_KCV_SIZE);
    memcpy(&h[36], vol->salt, SSF_FS_SALT_SIZE);
    _SSFFSPut(&h[52], SSFCRC32(dir, (size_t)count * SSF_FS_DIR_ENTRY_SIZE, SSF_CRC32_INITIAL), 4);
#if SSF_FS_ENABLE_ENCRYPTION == 1
    if (vol->encrypted)
    {
        memset(&cmac, 0, sizeof(cmac));
        SSFAESCMACBegin(&cmac, vol->dirKey, SSF_FS_DIR_KEY_SIZE);
        SSFAESCMACUpdate(&cmac, h, SSF_FS_SEC_TAG_AT);
        SSFAESCMACUpdate(&cmac, dir, (size_t)count * SSF_FS_DIR_ENTRY_SIZE);
        SSFAESCMACEnd(&cmac, &h[SSF_FS_SEC_TAG_AT], SSF_FS_TAG_SIZE);
    }
#endif
    _SSFFSPut(&h[SSF_FS_SEC_CRC_AT], SSFCRC32(h, SSF_FS_SEC_CRC_AT, SSF_CRC32_INITIAL), 4);
}

/* --------------------------------------------------------------------------------------------- */
/* Reads the header of sector idx to h, from either of its copies: GOOD if it is a sector of     */
/* this build's volumes, OTHER if of another build's, BAD or UNREAD.                             */
/* --------------------------------------------------------------------------------------------- */
static SSFFSIs_t _SSFFSSecRead(SSFFSVol_t *vol, uint16_t idx, uint8_t *h)
{
    uint8_t want[SSF_FS_BUILD_SIZE];
    SSFFSIs_t is = SSF_FS_IS_BAD;
    SSFFSIs_t one;
    uint8_t tries;

    SSF_REQUIRE((vol != NULL) && (h != NULL));

    _SSFFSBuildBytes(vol, want);
    /* Either copy will do; both are read twice before the sector counts as without a header */
    for (tries = 0; (tries < (2u * SSF_FS_SEC_HDR_COPIES)) && (is != SSF_FS_IS_GOOD); tries++)
    {
        one = SSF_FS_IS_BAD;
        if (_SSFFSRead(vol, ((uint32_t)idx * SSF_FS_S) +
                       ((tries % SSF_FS_SEC_HDR_COPIES) * SSF_FS_SEC_HDR_SIZE), h,
                       SSF_FS_SEC_HDR_SIZE) == false)
        { one = SSF_FS_IS_UNREAD; }
        else if ((_SSFFSGet(&h[0], 4) != SSF_FS_SEC_MAGIC) ||
                 (_SSFFSGet(&h[SSF_FS_SEC_CRC_AT], 4) !=
                  SSFCRC32(h, SSF_FS_SEC_CRC_AT, SSF_CRC32_INITIAL))) { }
        /* Is it of this build's format and geometry? */
        else if (memcmp(h, want, SSF_FS_BUILD_SIZE) != 0) one = SSF_FS_IS_OTHER;
        else if ((_SSFFSGet(&h[24], 2) <= SSF_FS_MAX_FILES) && (_SSFFSGet(&h[16], 4) != 0))
        { one = SSF_FS_IS_GOOD; }
        /* Of the copies the best counts: good, of another build, bad; unread only if none read */
        if ((one == SSF_FS_IS_GOOD) || (one == SSF_FS_IS_OTHER) || (tries == 0) ||
            ((one == SSF_FS_IS_BAD) && (is == SSF_FS_IS_UNREAD))) is = one;
    }
    return is;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns the entry of the name, or NULL.                                                       */
/* --------------------------------------------------------------------------------------------- */
static SSFFSEntry_t *_SSFFSFind(SSFFSVol_t *vol, const char *nameStr)
{
    uint16_t i;

    SSF_REQUIRE((vol != NULL) && (nameStr != NULL));

    for (i = 0; i < SSF_FS_MAX_FILES; i++)
    {
        if ((vol->entry[i].name[0] != 0) &&
            (strncmp(vol->entry[i].name, nameStr, sizeof(vol->entry[i].name)) == 0))
        { return &vol->entry[i]; }
    }
    return NULL;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns the entry of the name, a new one if it has none, or NULL if none is free.             */
/* --------------------------------------------------------------------------------------------- */
static SSFFSEntry_t *_SSFFSEntryFor(SSFFSVol_t *vol, const char *nameStr)
{
    SSFFSEntry_t *ent;
    uint16_t i;

    SSF_REQUIRE((vol != NULL) && (nameStr != NULL));

    ent = _SSFFSFind(vol, nameStr);
    for (i = 0; (ent == NULL) && (i < SSF_FS_MAX_FILES); i++)
    {
        if (vol->entry[i].name[0] != 0) continue;
        ent = &vol->entry[i];
        memset(ent, 0, sizeof(SSFFSEntry_t));
        memcpy(ent->name, nameStr, _SSFFSStrLen(nameStr, sizeof(ent->name)));
        ent->offset = SSF_FS_NO_OFFSET;
        vol->fileCount++;
    }
    return ent;
}

/* --------------------------------------------------------------------------------------------- */
/* Frees the entry.                                                                              */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSEntryFree(SSFFSVol_t *vol, SSFFSEntry_t *ent)
{
    SSF_REQUIRE((vol != NULL) && (ent != NULL));
    SSF_REQUIRE(vol->fileCount > 0);

    memset(ent, 0, sizeof(SSFFSEntry_t));
    vol->fileCount--;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns the cost of a file of length bytes, in SSF_FS_COST_ONE for a whole sector (LR12).     */
/* --------------------------------------------------------------------------------------------- */
static uint32_t _SSFFSCost(uint32_t length)
{
    uint64_t cost;

    cost = ((((uint64_t)SSF_FS_REC_SIZE(length)) * SSF_FS_COST_ONE) + SSF_FS_ROOM - 1u) /
           SSF_FS_ROOM;
#if SSF_FS_SECTOR_PROGRAMS != 0u
    cost = SSF_MAX(cost, ((((uint64_t)SSF_FS_REC_PROGRAMS(length)) * SSF_FS_COST_ONE) +
                          SSF_FS_ROOM_PROGRAMS - 1u) / SSF_FS_ROOM_PROGRAMS);
#endif
    return (uint32_t)cost;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns the cost that is left of the promise, without the file at skipOpt.                    */
/* --------------------------------------------------------------------------------------------- */
static uint32_t _SSFFSCostLeft(SSFFSVol_t *vol, const SSFFSEntry_t *skipOpt)
{
    uint32_t promise;
    uint32_t used = 0;
    uint16_t i;

    SSF_REQUIRE(vol != NULL);

    promise = (((uint32_t)vol->sectorCount - SSF_FS_IDLE_SECTORS) / 2u) * SSF_FS_COST_ONE;
    for (i = 0; i < SSF_FS_MAX_FILES; i++)
    {
        if ((vol->entry[i].name[0] != 0) && (&vol->entry[i] != skipOpt))
        { used += _SSFFSCost(vol->entry[i].length); }
    }
    return (used < promise) ? (promise - used) : 0;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if a record of a file of length bytes fits the newest sector now.                */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFFSFits(SSFFSVol_t *vol, uint32_t length)
{
    SSF_REQUIRE(vol != NULL);

#if SSF_FS_SECTOR_PROGRAMS != 0u
    if ((vol->programs + SSF_FS_REC_PROGRAMS(length)) > SSF_FS_SECTOR_PROGRAMS) return false;
#endif
    return (vol->pos + SSF_FS_REC_SIZE(length)) <= SSF_FS_S;
}

/* --------------------------------------------------------------------------------------------- */
/* Checks the entry's record before a copy: GOOD with its header in *recOut as a copy's, BAD and */
/* the record is lost from here on, or UNREAD when the flash does not answer.                    */
/* --------------------------------------------------------------------------------------------- */
static SSFFSIs_t _SSFFSSource(SSFFSVol_t *vol, SSFFSEntry_t *ent, SSFFSRec_t *recOut)
{
    uint8_t h[SSF_FS_SEC_HDR_SIZE];
    SSFFSIs_t is;

    SSF_REQUIRE((vol != NULL) && (ent != NULL) && (recOut != NULL));

    is = _SSFFSCheck(vol, ent->offset, recOut);
    if (is == SSF_FS_IS_UNREAD)
    {
        /* Flash that does not answer is not damaged: the record is lost only if the newest */
        /* sector's header reads and the record then still does not                          */
        if (_SSFFSSecRead(vol, vol->head, h) == SSF_FS_IS_UNREAD) return is;
        is = _SSFFSCheck(vol, ent->offset, recOut);
    }
    if ((is == SSF_FS_IS_GOOD) && (recOut->seq == ent->seq) && (recOut->length == ent->length) &&
        (recOut->kind != SSF_FS_KIND_REMOVED) &&
        (memcmp(recOut->name, ent->name, sizeof(ent->name)) == 0))
    {
        recOut->kind = SSF_FS_KIND_COPY;
        return SSF_FS_IS_GOOD;
    }
    ent->offset = SSF_FS_NO_OFFSET;
    return SSF_FS_IS_BAD;
}

/* --------------------------------------------------------------------------------------------- */
/* Writes the directory to dir, with the places in offsets; returns the number of entries.       */
/* --------------------------------------------------------------------------------------------- */
static uint16_t _SSFFSDirBytes(SSFFSVol_t *vol, const uint32_t *offsets, uint8_t *dir)
{
    uint8_t *e;
    uint16_t count = 0;
    uint16_t i;

    SSF_REQUIRE((vol != NULL) && (offsets != NULL) && (dir != NULL));

    memset(dir, 0, SSF_FS_DIR_SIZE);
    for (i = 0; i < SSF_FS_MAX_FILES; i++)
    {
        if (vol->entry[i].name[0] == 0) continue;
        e = &dir[(size_t)count * SSF_FS_DIR_ENTRY_SIZE];
        memcpy(e, vol->entry[i].name, sizeof(vol->entry[i].name));
        _SSFFSPut(&e[16], vol->entry[i].seq, 4);
        _SSFFSPut(&e[20], vol->entry[i].length, 4);
        _SSFFSPut(&e[24], offsets[i], 4);
        count++;
    }
    return count;
}

/* --------------------------------------------------------------------------------------------- */
/* Programs the directory of count entries and then the header h of sector idx, and reads both   */
/* back: true if they are there.                                                                 */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFFSCommit(SSFFSVol_t *vol, uint16_t idx, const uint8_t *h, uint8_t *dir,
                         uint16_t count)
{
    uint8_t back[SSF_FS_SEC_HDR_SIZE];
    uint32_t at = (uint32_t)idx * SSF_FS_S;
    uint32_t size = (uint32_t)count * SSF_FS_DIR_ENTRY_SIZE;
    uint32_t crc;
    uint8_t i;

    SSF_REQUIRE((vol != NULL) && (h != NULL) && (dir != NULL));

    crc = SSFCRC32(dir, size, SSF_CRC32_INITIAL);
    /* The directory: its whole room, so that a sector always takes the same programs */
    if ((_SSFFSProgram(vol, at + SSF_FS_SEC_HDRS_SIZE, dir, SSF_FS_DIR_SIZE) == false) ||
        (_SSFFSRead(vol, at + SSF_FS_SEC_HDRS_SIZE, dir, size) == false) ||
        (SSFCRC32(dir, size, SSF_CRC32_INITIAL) != crc)) return false;
    /* The header last, in its copies: with one of them the sector is the newest. Each is a    */
    /* program of its own, so that where a program is a page (NAND) no page holds both          */
    for (i = 0; i < SSF_FS_SEC_HDR_COPIES; i++)
    {
        if ((_SSFFSProgram(vol, at + (i * SSF_FS_SEC_HDR_SIZE), h, SSF_FS_SEC_HDR_SIZE) == false) ||
            (_SSFFSRead(vol, at + (i * SSF_FS_SEC_HDR_SIZE), back, sizeof(back)) == false) ||
            (memcmp(h, back, sizeof(back)) != 0)) return false;
    }
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Opens the next sector (LR07): erases it, copies to it the live records of the sector after    */
/* it, programs its directory and last its header. False, and nothing has changed but that the   */
/* newest sector is closed, if any of it failed.                                                 */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFFSOpen(SSFFSVol_t *vol)
{
    SSFFSRec_t rec;
    uint32_t offsets[SSF_FS_MAX_FILES];
    uint8_t dir[SSF_FS_DIR_SIZE];
    uint8_t h[SSF_FS_SEC_HDR_SIZE];
    SSFFSIs_t is;
    uint16_t idx;
    uint16_t victim;
    uint32_t at;
    uint32_t pos = SSF_FS_FIRST;
    uint32_t programs = SSF_FS_SEC_PROGRAMS;
    uint16_t count;
    uint16_t i;

    SSF_REQUIRE(vol != NULL);

    idx = (uint16_t)((vol->head + 1u) % vol->sectorCount);
    victim = (uint16_t)((idx + 1u) % vol->sectorCount);
    at = (uint32_t)idx * SSF_FS_S;
    vol->pos = SSF_FS_S;
    if ((vol->headSeq == SSF_FS_MAX_SEQ) || (_SSFFSErase(vol, idx) == false)) return false;
    for (i = 0; i < SSF_FS_MAX_FILES; i++)
    {
        offsets[i] = vol->entry[i].offset;
        if ((vol->entry[i].name[0] == 0) || (offsets[i] == SSF_FS_NO_OFFSET)) continue;
        /* Is its record in the sector now erased? That takes flash that was altered: it is lost */
        if ((offsets[i] / SSF_FS_S) == idx) offsets[i] = SSF_FS_NO_OFFSET;
        if ((offsets[i] / SSF_FS_S) != victim) continue;
        /* A live record of the sector opened after this one: it fits, that sector had no more */
        offsets[i] = SSF_FS_NO_OFFSET;
        is = _SSFFSSource(vol, &vol->entry[i], &rec);
        if (is == SSF_FS_IS_UNREAD) return false;
        if (is != SSF_FS_IS_GOOD) continue;
        if (_SSFFSWrite(vol, at + pos, &rec, NULL, vol->entry[i].offset) == false) return false;
        offsets[i] = at + pos;
        pos += SSF_FS_REC_SIZE(rec.length);
        programs += SSF_FS_REC_PROGRAMS(rec.length);
    }
    count = _SSFFSDirBytes(vol, offsets, dir);
    _SSFFSSecBytes(vol, vol->headSeq + 1u, 0, dir, count, h);
    if (_SSFFSCommit(vol, idx, h, dir, count) == false) return false;
    for (i = 0; i < SSF_FS_MAX_FILES; i++) vol->entry[i].offset = offsets[i];
    vol->head = idx;
    vol->headSeq++;
    vol->pos = pos;
    vol->programs = programs;
    vol->isBlankKnown = true;
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Appends a record that fits to the newest sector, its place to *offsetOut. If it did not take  */
/* the sector is closed (LR05).                                                                  */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFFSAppend(SSFFSVol_t *vol, SSFFSRec_t *rec, const uint8_t *dataOpt,
                         uint32_t srcOffset, uint32_t *offsetOut)
{
    uint32_t offset;

    SSF_REQUIRE((vol != NULL) && (rec != NULL) && (offsetOut != NULL));
    SSF_REQUIRE(_SSFFSFits(vol, rec->length));

    offset = ((uint32_t)vol->head * SSF_FS_S) + vol->pos;
    vol->pos = SSF_FS_S;
    if (_SSFFSWrite(vol, offset, rec, dataOpt, srcOffset) == false) return false;
    vol->pos = (offset % SSF_FS_S) + SSF_FS_REC_SIZE(rec->length);
    vol->programs += SSF_FS_REC_PROGRAMS(rec->length);
    *offsetOut = offset;
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Closes the newest sector unless every byte after its records reads erased.                    */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSBlankCheck(SSFFSVol_t *vol)
{
    uint8_t work[SSF_FS_WORK_BUF_SIZE];
    uint32_t at = (uint32_t)vol->head * SSF_FS_S;
    uint32_t pos;
    uint32_t n;

    SSF_REQUIRE(vol != NULL);

    for (pos = vol->pos; pos < SSF_FS_S; pos += n)
    {
        n = SSF_MIN((uint32_t)sizeof(work), SSF_FS_S - pos);
        /* What does not read is not known to be blank */
        if ((_SSFFSRead(vol, at + pos, work, n) == false) ||
            (_SSFFSIsAll(work, n, 0xffu) == false)) vol->pos = SSF_FS_S;
    }
    vol->isBlankKnown = true;
}

/* --------------------------------------------------------------------------------------------- */
/* Makes room in the newest sector for a record of a file of length bytes (LR04); false: DEVICE. */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFFSMakeRoom(SSFFSVol_t *vol, uint32_t length)
{
    SSFFSRec_t rec;
    SSFFSEntry_t *ent;
    SSFFSIs_t is;
    uint32_t tries;
    uint32_t offset;
    uint16_t victim;
    uint16_t i;

    SSF_REQUIRE(vol != NULL);

    if (vol->isBlankKnown == false) _SSFFSBlankCheck(vol);
    for (tries = 0; tries < (4u * (uint32_t)vol->sectorCount); tries++)
    {
        if (_SSFFSFits(vol, length)) return true;
        /* What is left of this sector takes the live records that fit of the sector that the */
        /* next open copies, so that the open leaves more room                                 */
        victim = (uint16_t)((vol->head + 2u) % vol->sectorCount);
        for (i = 0; i < SSF_FS_MAX_FILES; i++)
        {
            ent = &vol->entry[i];
            if ((ent->name[0] == 0) || (ent->offset == SSF_FS_NO_OFFSET) ||
                ((ent->offset / SSF_FS_S) != victim) ||
                (_SSFFSFits(vol, ent->length) == false)) continue;
            is = _SSFFSSource(vol, ent, &rec);
            if (is == SSF_FS_IS_UNREAD) return false;
            if ((is == SSF_FS_IS_GOOD) && _SSFFSAppend(vol, &rec, NULL, ent->offset, &offset))
            { ent->offset = offset; }
        }
        if (_SSFFSOpen(vol) == false) return false;
    }
    return false;
}

/* --------------------------------------------------------------------------------------------- */
/* Makes a change (LR03): appends its record, in a new sector if the first did not take.         */
/* --------------------------------------------------------------------------------------------- */
static SSFFSOutcome_t _SSFFSChange(SSFFSVol_t *vol, const char *nameStr, uint8_t kind,
                                   const uint8_t *data, uint32_t dataLen)
{
    SSFFSEntry_t *ent;
    SSFFSRec_t rec;
    uint32_t offset;
    uint8_t tries;

    SSF_REQUIRE((vol != NULL) && (nameStr != NULL) && (data != NULL));

    if (vol->seq == SSF_FS_MAX_SEQ) return SSF_FS_OUTCOME_FULL;
    memset(&rec, 0, sizeof(rec));
    memcpy(rec.name, nameStr, _SSFFSStrLen(nameStr, sizeof(rec.name)));
    rec.seq = vol->seq + 1u;
    rec.length = dataLen;
    rec.kind = kind;
    _SSFFSRecTag(vol, &rec, data, rec.tag);
    (void)_SSFFSRecRun(vol, 0, &rec, data, 0, false);
    for (tries = 0; tries < 2u; tries++)
    {
        if (_SSFFSMakeRoom(vol, dataLen) == false) break;
        if (_SSFFSAppend(vol, &rec, data, 0, &offset) == false) continue;
        /* The record is there: the change is made */
        vol->seq = rec.seq;
        ent = _SSFFSEntryFor(vol, nameStr);
        SSF_ASSERT(ent != NULL);
        if (kind == SSF_FS_KIND_REMOVED) _SSFFSEntryFree(vol, ent);
        else
        {
            ent->seq = rec.seq;
            ent->length = dataLen;
            ent->offset = offset;
        }
        return SSF_FS_OUTCOME_OK;
    }
    return SSF_FS_OUTCOME_DEVICE;
}

/* --------------------------------------------------------------------------------------------- */
/* Takes a record at offset into the directory (LR08, LR09).                                     */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSApply(SSFFSVol_t *vol, const SSFFSRec_t *rec, uint32_t offset)
{
    SSFFSEntry_t *ent;
    uint8_t tag[SSF_FS_TAG_SIZE];

    SSF_REQUIRE((vol != NULL) && (rec != NULL));

    ent = _SSFFSFind(vol, rec->name);
    if (rec->kind == SSF_FS_KIND_REMOVED)
    {
        /* A removal counts only under its tag, and only if it is later than the file */
        _SSFFSRecTag(vol, rec, (const uint8_t *)"", tag);
        if ((SSF_FS_IS_SAME(tag, rec->tag, sizeof(tag)) == false) ||
            ((ent != NULL) && (rec->seq < ent->seq))) return;
        if (ent != NULL) _SSFFSEntryFree(vol, ent);
    }
    else
    {
        if (ent == NULL) ent = _SSFFSEntryFor(vol, rec->name);
        if ((ent == NULL) || (rec->seq < ent->seq)) return;
        ent->seq = rec->seq;
        ent->length = rec->length;
        ent->offset = offset;
    }
    if (rec->seq > vol->seq) vol->seq = rec->seq;
}

/* --------------------------------------------------------------------------------------------- */
/* Looks in sector idx, from pos on, for the next record header (LR09): returns its place, or    */
/* the sector size if there is none. The sector's bytes are read once, a record boundary a time. */
/* --------------------------------------------------------------------------------------------- */
static uint32_t _SSFFSNextRecord(SSFFSVol_t *vol, uint16_t idx, uint32_t pos)
{
    SSFFSRec_t rec;
    uint8_t h[SSF_FS_REC_HDR_SIZE];
    uint32_t at = (uint32_t)idx * SSF_FS_S;
    bool isHeld = false;               /* h holds the bytes before pos + the header size */

    SSF_REQUIRE(vol != NULL);

    for (; (pos + SSF_FS_REC_HDR_SIZE) <= SSF_FS_S; pos += SSF_FS_ALIGN)
    {
        if (isHeld)
        {
            memmove(h, &h[SSF_FS_ALIGN], sizeof(h) - SSF_FS_ALIGN);
            isHeld = _SSFFSRead(vol, ((at + pos) + sizeof(h)) - SSF_FS_ALIGN,
                                &h[sizeof(h) - SSF_FS_ALIGN], SSF_FS_ALIGN);
        }
        else isHeld = _SSFFSRead(vol, at + pos, h, sizeof(h));
        if (isHeld && (_SSFFSRecParse(h, pos, &rec) == SSF_FS_IS_GOOD)) return pos;
    }
    return SSF_FS_S;
}

/* --------------------------------------------------------------------------------------------- */
/* Takes the records of sector idx into the directory, and leaves the place after them in the    */
/* volume (LR08.3). What does not read counts as what does not check.                            */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSReplay(SSFFSVol_t *vol, uint16_t idx)
{
    SSFFSRec_t rec;
    SSFFSRec_t last;
    SSFFSIs_t is;
    uint32_t at = (uint32_t)idx * SSF_FS_S;
    uint32_t pos = SSF_FS_FIRST;
    uint32_t next;
    uint32_t lastPos = 0;
    bool isClosed = false;

    SSF_REQUIRE(vol != NULL);

    vol->programs = SSF_FS_SEC_PROGRAMS;
    for (;;)
    {
        is = ((pos + SSF_FS_REC_HDR_SIZE) <= SSF_FS_S) ? _SSFFSRecRead(vol, at + pos, &rec) :
             SSF_FS_IS_ERASED;
        if (lastPos != 0)
        {
            /* A record with the next one's header after it was whole; the last is read whole, */
            /* and if it is not whole the place after it is not blank: the sector is closed     */
            if ((is == SSF_FS_IS_GOOD) || (_SSFFSCheck(vol, at + lastPos, &last) == SSF_FS_IS_GOOD))
            { _SSFFSApply(vol, &last, at + lastPos); }
            else isClosed = true;
            lastPos = 0;
        }
        if (is == SSF_FS_IS_ERASED) break;
        if (is != SSF_FS_IS_GOOD)
        {
            /* A header that does not check: the next record after it, if there is one */
            next = _SSFFSNextRecord(vol, idx, pos + SSF_FS_ALIGN);
            vol->programs += SSF_FS_PROGRAMS(next - pos);
            pos = next;
            isClosed = isClosed || (pos == SSF_FS_S);
            continue;
        }
        last = rec;
        lastPos = pos;
        pos += SSF_FS_REC_SIZE(rec.length);
        vol->programs += SSF_FS_REC_PROGRAMS(rec.length);
    }
    vol->pos = isClosed ? SSF_FS_S : pos;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if the sector header h and the count entries at dir carry the volume's tag.      */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFFSIsSecGenuine(SSFFSVol_t *vol, const uint8_t *h, const uint8_t *dir,
                               uint16_t count)
{
    uint8_t want[SSF_FS_SEC_HDR_SIZE];
    uint32_t seq = vol->seq;

    SSF_REQUIRE((vol != NULL) && (h != NULL) && (dir != NULL));

    /* The header as this volume would write it, with the change sequence that h has */
    vol->seq = _SSFFSGet(&h[20], 4);
    _SSFFSSecBytes(vol, _SSFFSGet(&h[16], 4), h[26] & SSF_FS_FLAG_FORMATTING, dir, count, want);
    vol->seq = seq;
    return SSF_FS_IS_SAME(h, want, sizeof(want));
}

/* --------------------------------------------------------------------------------------------- */
/* Reads the directory of the newest sector, whose header is h, into the volume: true if it is   */
/* there and genuine. Read again before false.                                                   */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFFSDirRead(SSFFSVol_t *vol, const uint8_t *h)
{
    uint8_t dir[SSF_FS_DIR_SIZE];
    SSFFSEntry_t *ent;
    const uint8_t *e;
    uint16_t count = (uint16_t)_SSFFSGet(&h[24], 2);
    uint16_t i;
    uint8_t tries;
    bool isGood = false;

    SSF_REQUIRE((vol != NULL) && (h != NULL));

    for (tries = 0; (tries < 2u) && (isGood == false); tries++)
    {
        isGood = _SSFFSRead(vol, ((uint32_t)vol->head * SSF_FS_S) + SSF_FS_SEC_HDRS_SIZE, dir,
                            (size_t)count * SSF_FS_DIR_ENTRY_SIZE) &&
                 _SSFFSIsSecGenuine(vol, h, dir, count);
    }
    for (i = 0; isGood && (i < count); i++)
    {
        e = &dir[(size_t)i * SSF_FS_DIR_ENTRY_SIZE];
        /* Is the entry a name, a length and a place that a record can have? */
        isGood = _SSFFSIsNameField(e) && (_SSFFSGet(&e[20], 4) <= SSF_FS_MAX_FILE_SIZE) &&
                 ((_SSFFSGet(&e[24], 4) == SSF_FS_NO_OFFSET) ||
                  (_SSFFSGet(&e[24], 4) < ((uint32_t)vol->sectorCount * SSF_FS_S)));
        ent = isGood ? _SSFFSEntryFor(vol, (const char *)e) : NULL;
        if (ent == NULL) continue;
        ent->seq = _SSFFSGet(&e[16], 4);
        ent->length = _SSFFSGet(&e[20], 4);
        ent->offset = _SSFFSGet(&e[24], 4);
    }
    return isGood;
}

/* --------------------------------------------------------------------------------------------- */
/* Finds the newest sector (LR08.1), its header to h: OK, NOT_FORMATTED, MISMATCH or DEVICE.     */
/* --------------------------------------------------------------------------------------------- */
static SSFFSOutcome_t _SSFFSFindNewest(SSFFSVol_t *vol, uint8_t *h)
{
    uint8_t one[SSF_FS_SEC_HDR_SIZE];
    SSFFSIs_t is;
    uint16_t i;
    uint16_t unread = 0;
    bool isOther = false;

    SSF_REQUIRE((vol != NULL) && (h != NULL));

    vol->headSeq = 0;
    for (i = 0; i < vol->sectorCount; i++)
    {
        is = _SSFFSSecRead(vol, i, one);
        if (is == SSF_FS_IS_UNREAD) unread++;
        if (is == SSF_FS_IS_OTHER) isOther = true;
        if ((is != SSF_FS_IS_GOOD) || (_SSFFSGet(&one[16], 4) <= vol->headSeq)) continue;
        vol->head = i;
        vol->headSeq = _SSFFSGet(&one[16], 4);
        memcpy(h, one, sizeof(one));
    }
    if (vol->headSeq != 0) return SSF_FS_OUTCOME_OK;
    /* Flash that does not answer is not blank */
    if (unread == vol->sectorCount) return SSF_FS_OUTCOME_DEVICE;
    return isOther ? SSF_FS_OUTCOME_MISMATCH : SSF_FS_OUTCOME_NOT_FORMATTED;
}

/* --------------------------------------------------------------------------------------------- */
/* Finds the newest sector for Format, which erases by it: as _SSFFSFindNewest, but if a read    */
/* failed it looks again, until two rounds in a row had the same failures and found the same.    */
/* --------------------------------------------------------------------------------------------- */
static SSFFSOutcome_t _SSFFSFindNewestSure(SSFFSVol_t *vol, uint8_t *h)
{
    SSFFSOutcome_t outcome = SSF_FS_OUTCOME_DEVICE;
    uint32_t fails = 0;
    uint32_t lastFails;
    uint32_t seq = 0;
    uint32_t lastSeq;
    uint8_t tries;

    SSF_REQUIRE((vol != NULL) && (h != NULL));

    for (tries = 0; tries < SSF_FS_MOUNT_TRIES; tries++)
    {
        lastFails = fails;
        lastSeq = seq;
        vol->readFails = 0;
        vol->readFailSum = 0;
        outcome = _SSFFSFindNewest(vol, h);
        fails = vol->readFailSum;
        seq = vol->headSeq;
        /* The same reads failed and the same was found: damage that stays, not an outage */
        if ((vol->readFails == 0) || ((tries != 0) && (fails == lastFails) && (seq == lastSeq)))
        { return outcome; }
    }
    return SSF_FS_OUTCOME_DEVICE;
}

/* --------------------------------------------------------------------------------------------- */
/* Takes the volume's key state from the newest header h and the key given: OK or KEY.           */
/* --------------------------------------------------------------------------------------------- */
static SSFFSOutcome_t _SSFFSCheckKey(SSFFSVol_t *vol, const uint8_t *h, const uint8_t *keyOpt)
{
    uint8_t kcv[SSF_FS_KCV_SIZE];

    SSF_REQUIRE((vol != NULL) && (h != NULL));

    memset(kcv, 0, sizeof(kcv));
    vol->encrypted = ((h[26] & SSF_FS_FLAG_ENCRYPTED) != 0);
    /* Is a key given for a volume without one, or none for a volume with one? */
    if (vol->encrypted != (keyOpt != NULL)) return SSF_FS_OUTCOME_KEY;
    memcpy(vol->salt, &h[36], SSF_FS_SALT_SIZE);
    memcpy(vol->kcv, &h[28], SSF_FS_KCV_SIZE);
#if SSF_FS_ENABLE_ENCRYPTION == 1
    if (vol->encrypted) _SSFFSDeriveKeys(vol, keyOpt, kcv);
#endif
    /* Is it the volume's key? Without a key both are zeros, or the volume is not one of ours */
    return SSF_FS_IS_SAME(kcv, vol->kcv, sizeof(kcv)) ? SSF_FS_OUTCOME_OK : SSF_FS_OUTCOME_KEY;
}

/* --------------------------------------------------------------------------------------------- */
/* Builds the directory in RAM from the newest sector, whose header is h (LR08, LR09).           */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSLoad(SSFFSVol_t *vol, uint8_t *h)
{
    uint16_t i;
    uint16_t idx;

    SSF_REQUIRE((vol != NULL) && (h != NULL));

    vol->seq = _SSFFSGet(&h[20], 4);
    if (_SSFFSDirRead(vol, h))
    {
        _SSFFSReplay(vol, vol->head);
        return;
    }
    /* The directory is bad: the records of every sector, from the oldest to the newest */
    memset(vol->entry, 0, sizeof(vol->entry));
    vol->fileCount = 0;
    for (i = 1u; i <= vol->sectorCount; i++)
    {
        idx = (uint16_t)((vol->head + i) % vol->sectorCount);
        if ((_SSFFSSecRead(vol, idx, h) == SSF_FS_IS_GOOD) &&
            ((h[26] & SSF_FS_FLAG_FORMATTING) == 0)) _SSFFSReplay(vol, idx);
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Erases sector idx and programs there a header with no directory: sequence secSeq, flags.      */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFFSFormatSector(SSFFSVol_t *vol, uint16_t idx, uint32_t secSeq, uint8_t flags)
{
    uint8_t dir[SSF_FS_DIR_SIZE];
    uint8_t h[SSF_FS_SEC_HDR_SIZE];

    SSF_REQUIRE(vol != NULL);

    memset(dir, 0, sizeof(dir));
    _SSFFSSecBytes(vol, secSeq, flags, dir, 0, h);
    return _SSFFSErase(vol, idx) && _SSFFSCommit(vol, idx, h, dir, 0);
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if the region now holds an empty volume, else false with the reason (LR11).      */
/* --------------------------------------------------------------------------------------------- */
bool SSFFSFormat(void *ctxOpt, uint16_t sectorCount, const uint8_t *keyOpt, size_t keyLen,
                 const uint8_t *saltOpt, SSFFSOutcome_t *outcomeOutOpt)
{
    SSFFSVol_t vol;
    SSFFSOutcome_t outcome;
    uint8_t h[SSF_FS_SEC_HDR_SIZE];
    uint16_t first;
    uint16_t i;
    bool isGood;

    _SSFFSRequireGeometry(ctxOpt, sectorCount);
    SSF_REQUIRE(_SSFFSIsKeyValid(keyOpt, keyLen));
    SSF_REQUIRE((keyOpt == NULL) == (saltOpt == NULL));

    memset(&vol, 0, sizeof(vol));
    vol.ctx = ctxOpt;
    vol.sectorCount = sectorCount;
    /* Where the old volume's ring is, if there is one of this geometry */
    outcome = _SSFFSFindNewestSure(&vol, h);
    if (vol.headSeq == 0) vol.head = (uint16_t)(sectorCount - 1u);
    if (vol.headSeq == SSF_FS_MAX_SEQ) vol.headSeq = 0;
    first = (uint16_t)((vol.head + 1u) % sectorCount);
#if SSF_FS_ENABLE_ENCRYPTION == 1
    if (keyOpt != NULL)
    {
        vol.encrypted = true;
        memcpy(vol.salt, saltOpt, SSF_FS_SALT_SIZE);
        _SSFFSDeriveKeys(&vol, keyOpt, vol.kcv);
    }
#endif
    /* The mark first: from here on the region is no volume until the last step */
    isGood = (outcome != SSF_FS_OUTCOME_DEVICE) &&
             _SSFFSFormatSector(&vol, first, vol.headSeq + 1u, SSF_FS_FLAG_FORMATTING);
    for (i = 1u; isGood && (i < sectorCount); i++)
    {
        isGood = _SSFFSErase(&vol, (uint16_t)((first + i) % sectorCount));
    }
    isGood = isGood && _SSFFSFormatSector(&vol, first, 1u, 0);
    _SSFFSClearVol(&vol);
    SSF_FS_WIPE_STACK(keyOpt != NULL);
    return _SSFFSResult(outcomeOutOpt, isGood ? SSF_FS_OUTCOME_OK : SSF_FS_OUTCOME_DEVICE);
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if both copies of sector idx's header read, and read the same (LQ20).            */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFFSIsSecWhole(SSFFSVol_t *vol, uint16_t idx)
{
    uint8_t h[SSF_FS_SEC_HDRS_SIZE];

    SSF_REQUIRE(vol != NULL);

    return _SSFFSRead(vol, (uint32_t)idx * SSF_FS_S, h, SSF_FS_SEC_HDR_SIZE) &&
           _SSFFSRead(vol, ((uint32_t)idx * SSF_FS_S) + SSF_FS_SEC_HDR_SIZE,
                      &h[SSF_FS_SEC_HDR_SIZE], SSF_FS_SEC_HDR_SIZE) &&
           (memcmp(h, &h[SSF_FS_SEC_HDR_SIZE], SSF_FS_SEC_HDR_SIZE) == 0);
}

/* --------------------------------------------------------------------------------------------- */
/* Reads the volume into *vol once (LR08): OK, or why it is none that this key mounts.           */
/* --------------------------------------------------------------------------------------------- */
static SSFFSOutcome_t _SSFFSMountOnce(SSFFSVol_t *vol, void *ctxOpt, uint16_t sectorCount,
                                      const uint8_t *keyOpt, size_t keyLen)
{
    SSFFSOutcome_t outcome;
    uint8_t h[SSF_FS_SEC_HDR_SIZE];

    SSF_REQUIRE(vol != NULL);

    _SSFFSClearVol(vol);
    vol->ctx = ctxOpt;
    vol->sectorCount = sectorCount;
    outcome = _SSFFSFindNewest(vol, h);
    /* Was a Format cut? Then there is no volume */
    if ((outcome == SSF_FS_OUTCOME_OK) && ((h[26] & SSF_FS_FLAG_FORMATTING) != 0))
    { outcome = SSF_FS_OUTCOME_NOT_FORMATTED; }
    /* A key of a length that no volume has is not the volume's key */
    if ((outcome == SSF_FS_OUTCOME_OK) && (_SSFFSIsKeyValid(keyOpt, keyLen) == false))
    { outcome = SSF_FS_OUTCOME_KEY; }
    if (outcome == SSF_FS_OUTCOME_OK) outcome = _SSFFSCheckKey(vol, h, keyOpt);
    if (outcome == SSF_FS_OUTCOME_OK)
    {
        _SSFFSLoad(vol, h);
        /* A cut can leave the newest sector with one copy of its header, and that one weak. No */
        /* change may rest on it: the sector is closed, and the next change opens a new one     */
        if (_SSFFSIsSecWhole(vol, vol->head) == false) vol->pos = SSF_FS_S;
        /* Flash that does not answer now is not damaged: nothing was seen of the volume */
        if ((vol->readFails != 0) && (_SSFFSSecRead(vol, vol->head, h) == SSF_FS_IS_UNREAD))
        { outcome = SSF_FS_OUTCOME_DEVICE; }
    }
    return outcome;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if the volume was mounted, else false with the reason in *outcomeOutOpt (LR08).  */
/* --------------------------------------------------------------------------------------------- */
bool SSFFSMount(SSFFSVol_t *vol, void *ctxOpt, uint16_t sectorCount, const uint8_t *keyOpt,
                size_t keyLen, SSFFSOutcome_t *outcomeOutOpt)
{
    SSFFSOutcome_t outcome = SSF_FS_OUTCOME_DEVICE;
    SSFFSOutcome_t lastOutcome;
    uint32_t fails = 0;
    uint32_t lastFails;
    uint32_t seq = 0;
    uint32_t lastSeq;
    uint8_t tries;

    SSF_REQUIRE(vol != NULL);
    SSF_REQUIRE(vol->magic != SSF_FS_INIT_MAGIC);
    _SSFFSRequireGeometry(ctxOpt, sectorCount);
    SSF_REQUIRE((keyOpt != NULL) || (keyLen == 0));

    /* Reads that fail may be damage, which stays, or an outage, which hides what is there. So a */
    /* Mount that had one is done again, until two in a row had the same reads fail and found    */
    /* the same                                                                                   */
    for (tries = 0; tries < SSF_FS_MOUNT_TRIES; tries++)
    {
        lastOutcome = outcome;
        lastFails = fails;
        lastSeq = seq;
        outcome = _SSFFSMountOnce(vol, ctxOpt, sectorCount, keyOpt, keyLen);
        fails = vol->readFailSum;
        seq = vol->headSeq + vol->seq;
        if ((vol->readFails == 0) || ((tries != 0) && (outcome == lastOutcome) &&
                                      (fails == lastFails) && (seq == lastSeq))) break;
    }
    if (tries == SSF_FS_MOUNT_TRIES) outcome = SSF_FS_OUTCOME_DEVICE;
    if (outcome != SSF_FS_OUTCOME_OK) _SSFFSClearVol(vol);
    else
    {
        vol->readFails = 0;
        vol->readFailSum = 0;
        SSF_FS_THREAD_SYNC_INIT(vol);
        vol->magic = SSF_FS_INIT_MAGIC;
    }
    SSF_FS_WIPE_STACK(keyOpt != NULL);
    return _SSFFSResult(outcomeOutOpt, outcome);
}

/* --------------------------------------------------------------------------------------------- */
/* Unmounts the volume: zeroes its struct, keys included. Nothing is written.                    */
/* --------------------------------------------------------------------------------------------- */
void SSFFSUnmount(SSFFSVol_t *vol)
{
    SSF_REQUIRE(vol != NULL);
    SSF_REQUIRE(vol->magic == SSF_FS_INIT_MAGIC);

    SSF_FS_THREAD_SYNC_DEINIT(vol);
    _SSFFSClearVol(vol);
}

/* --------------------------------------------------------------------------------------------- */
/* Returns the largest new file that fits a promise of which left is left.                       */
/* --------------------------------------------------------------------------------------------- */
static uint32_t _SSFFSMaxWrite(uint32_t left)
{
    uint32_t size = (uint32_t)(((uint64_t)left * SSF_FS_ROOM) / SSF_FS_COST_ONE);
    uint32_t length;

#if SSF_FS_SECTOR_PROGRAMS != 0u
    size = SSF_MIN(size, (uint32_t)(((uint64_t)left * SSF_FS_ROOM_PROGRAMS) / SSF_FS_COST_ONE) *
                         SSF_FS_WORK_BUF_SIZE);
#endif
    if (size < SSF_FS_REC_HDR_SIZE) return 0;
    length = ((size - SSF_FS_REC_HDR_SIZE) / SSF_FS_ALIGN) * SSF_FS_ALIGN;
    return SSF_MIN(length, (uint32_t)SSF_FS_MAX_FILE_SIZE);
}

/* --------------------------------------------------------------------------------------------- */
/* Fills statOut with the volume's space, file count and state.                                  */
/* --------------------------------------------------------------------------------------------- */
void SSFFSStat(SSFFSVol_t *vol, SSFFSStat_t *statOut)
{
    SSF_REQUIRE(vol != NULL);
    SSF_REQUIRE(vol->magic == SSF_FS_INIT_MAGIC);
    SSF_REQUIRE(statOut != NULL);

    SSF_FS_THREAD_SYNC_ACQUIRE(vol);
    memset(statOut, 0, sizeof(SSFFSStat_t));
    statOut->totalBytes = (((size_t)vol->sectorCount - SSF_FS_IDLE_SECTORS) / 2u) * SSF_FS_ROOM;
    if ((vol->fileCount < SSF_FS_MAX_FILES) && (vol->seq != SSF_FS_MAX_SEQ))
    { statOut->maxWriteBytes = _SSFFSMaxWrite(_SSFFSCostLeft(vol, NULL)); }
    statOut->fileCount = vol->fileCount;
    statOut->maxFiles = SSF_FS_MAX_FILES;
    statOut->generation = vol->seq;
    statOut->encrypted = vol->encrypted;
    SSF_FS_THREAD_SYNC_RELEASE(vol);
}

/* --------------------------------------------------------------------------------------------- */
/* Reads the header of the entry's record to *recOut: OK, CORRUPT or DEVICE.                     */
/* --------------------------------------------------------------------------------------------- */
static SSFFSOutcome_t _SSFFSEntryRec(SSFFSVol_t *vol, const SSFFSEntry_t *ent,
                                     SSFFSRec_t *recOut)
{
    SSFFSIs_t is;

    SSF_REQUIRE((vol != NULL) && (ent != NULL) && (recOut != NULL));

    if (ent->offset == SSF_FS_NO_OFFSET) return SSF_FS_OUTCOME_CORRUPT;
    is = _SSFFSRecRead(vol, ent->offset, recOut);
    if (is == SSF_FS_IS_UNREAD) return SSF_FS_OUTCOME_DEVICE;
    /* Is it the record the directory names? */
    if ((is != SSF_FS_IS_GOOD) || (recOut->seq != ent->seq) || (recOut->length != ent->length) ||
        (recOut->kind == SSF_FS_KIND_REMOVED) ||
        (memcmp(recOut->name, ent->name, sizeof(ent->name)) != 0)) return SSF_FS_OUTCOME_CORRUPT;
    return SSF_FS_OUTCOME_OK;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns OK if the entry's file is in bufOut, else CORRUPT, AUTH_FAIL or DEVICE, and zeros.    */
/* --------------------------------------------------------------------------------------------- */
static SSFFSOutcome_t _SSFFSReadBody(SSFFSVol_t *vol, const SSFFSEntry_t *ent,
                                     uint8_t *bufOut)
{
    SSFFSRec_t rec;
    SSFFSOutcome_t outcome = SSF_FS_OUTCOME_CORRUPT;
#if SSF_FS_ENABLE_ENCRYPTION == 1
    SSFAESSIVAD_t ad;
    uint8_t adBuf[SSF_FS_AD_SIZE];
#endif
    uint8_t tries;

    SSF_REQUIRE((vol != NULL) && (ent != NULL) && (bufOut != NULL));

    /* Read again before the file counts as lost: one bad read loses nothing */
    for (tries = 0; tries < 2u; tries++)
    {
        outcome = _SSFFSEntryRec(vol, ent, &rec);
        if (outcome != SSF_FS_OUTCOME_OK) continue;
        /* Does the data not read, or not pass its CRC? */
        if (_SSFFSRead(vol, ent->offset + SSF_FS_REC_HDR_SIZE, bufOut, ent->length) == false)
        { outcome = SSF_FS_OUTCOME_DEVICE; }
        else if (SSFCRC32(bufOut, ent->length, SSF_CRC32_INITIAL) != rec.crc)
        { outcome = SSF_FS_OUTCOME_CORRUPT; }
        else break;
    }
    if (outcome != SSF_FS_OUTCOME_OK) { }
#if SSF_FS_ENABLE_ENCRYPTION == 1
    else if (vol->encrypted)
    {
        /* Authenticate with the name and the sequence as associated data, decrypt in place */
        _SSFFSRecAD(&rec, adBuf, &ad);
        if (SSFAESSIVDecrypt(vol->sivKey, SSF_FS_SIV_KEY_SIZE, &ad, 1, bufOut, ent->length,
                             rec.tag, bufOut, ent->length) == false)
        { outcome = SSF_FS_OUTCOME_AUTH_FAIL; }
    }
#endif
    if ((outcome != SSF_FS_OUTCOME_OK) && (ent->length > 0)) _SSFFSWipe(bufOut, ent->length);
    return outcome;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if the whole file was copied to bufOut, else false with the reason.              */
/* --------------------------------------------------------------------------------------------- */
bool SSFFSReadFile(SSFFSVol_t *vol, const char *nameStr, uint8_t *bufOut, size_t bufSize,
                   size_t *readLenOut, SSFFSOutcome_t *outcomeOutOpt)
{
    SSFFSOutcome_t outcome;
    const SSFFSEntry_t *ent;
    bool isKeyed;

    SSF_REQUIRE(vol != NULL);
    SSF_REQUIRE(vol->magic == SSF_FS_INIT_MAGIC);
    SSF_REQUIRE(_SSFFSIsNameValid(nameStr));
    SSF_REQUIRE(bufOut != NULL);
    SSF_REQUIRE(readLenOut != NULL);

    SSF_FS_THREAD_SYNC_ACQUIRE(vol);
    *readLenOut = 0;
    isKeyed = vol->encrypted;
    ent = _SSFFSFind(vol, nameStr);
    if (ent == NULL) outcome = SSF_FS_OUTCOME_NOT_FOUND;
    else if (ent->length > bufSize)
    {
        *readLenOut = ent->length;
        outcome = SSF_FS_OUTCOME_BUF_TOO_SMALL;
    }
    else
    {
        outcome = _SSFFSReadBody(vol, ent, bufOut);
        if (outcome == SSF_FS_OUTCOME_OK) *readLenOut = ent->length;
    }
    SSF_FS_THREAD_SYNC_RELEASE(vol);
    SSF_FS_WIPE_STACK(isKeyed);
    return _SSFFSResult(outcomeOutOpt, outcome);
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if the entry's record holds data (LA10): the bytes on flash are those that data  */
/* is stored as. What is compared is on flash, and so is public.                                 */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFFSIsStored(SSFFSVol_t *vol, const SSFFSEntry_t *ent, const uint8_t *data,
                           uint32_t dataLen)
{
    uint8_t work[SSF_FS_WORK_BUF_SIZE];
    uint8_t stored[SSF_FS_WORK_BUF_SIZE];
#if SSF_FS_ENABLE_ENCRYPTION == 1
    SSFAESSIVCTRContext_t ctr;
#endif
    SSFFSRec_t rec;
    uint8_t tag[SSF_FS_TAG_SIZE];
    uint32_t done;
    uint32_t n;
    bool isSame;

    SSF_REQUIRE((vol != NULL) && (ent != NULL) && (data != NULL));

    if ((ent->length != dataLen) || (_SSFFSEntryRec(vol, ent, &rec) != SSF_FS_OUTCOME_OK))
    { return false; }
    /* The same data under the same name and sequence has the same tag */
    _SSFFSRecTag(vol, &rec, data, tag);
    isSame = SSF_FS_IS_SAME(tag, rec.tag, sizeof(tag));
#if SSF_FS_ENABLE_ENCRYPTION == 1
    memset(&ctr, 0, sizeof(ctr));
    if (vol->encrypted) SSFAESSIVCTRBegin(&ctr, vol->sivKey, SSF_FS_SIV_KEY_SIZE, tag);
#endif
    for (done = 0; isSame && (done < dataLen); done += n)
    {
        n = SSF_MIN((uint32_t)sizeof(work), dataLen - done);
        SSF_FS_STORED(vol, &ctr, &data[done], work, n);
        isSame = _SSFFSRead(vol, ent->offset + SSF_FS_REC_HDR_SIZE + done, stored, n) &&
                 (memcmp(work, stored, n) == 0);
    }
#if SSF_FS_ENABLE_ENCRYPTION == 1
    if (vol->encrypted) SSFAESSIVCTRDeInit(&ctr);
#endif
    _SSFFSWipe(work, sizeof(work));
    return isSame;
}

/* --------------------------------------------------------------------------------------------- */
/* Writes the file: OK, UNCHANGED, or why not.                                                   */
/* --------------------------------------------------------------------------------------------- */
static SSFFSOutcome_t _SSFFSWriteBody(SSFFSVol_t *vol, const char *nameStr, const uint8_t *data,
                                      size_t dataLen)
{
    const SSFFSEntry_t *ent;

    SSF_REQUIRE((vol != NULL) && (nameStr != NULL) && (data != NULL));

    ent = _SSFFSFind(vol, nameStr);
    if ((ent == NULL) && (vol->fileCount >= SSF_FS_MAX_FILES)) return SSF_FS_OUTCOME_TOO_MANY_FILES;
    /* Is it more than a sector holds, or would the files pass the promise? */
    if ((dataLen > SSF_FS_MAX_FILE_SIZE) ||
        (_SSFFSCost((uint32_t)dataLen) > _SSFFSCostLeft(vol, ent))) return SSF_FS_OUTCOME_FULL;
    /* Is this content stored? Then there is nothing to do */
    if ((ent != NULL) && _SSFFSIsStored(vol, ent, data, (uint32_t)dataLen))
    { return SSF_FS_OUTCOME_UNCHANGED; }
    return _SSFFSChange(vol, nameStr, SSF_FS_KIND_FILE, data, (uint32_t)dataLen);
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if data is now the file's content, else false with the reason.                   */
/* --------------------------------------------------------------------------------------------- */
bool SSFFSWriteFile(SSFFSVol_t *vol, const char *nameStr, const uint8_t *data, size_t dataLen,
                    SSFFSOutcome_t *outcomeOutOpt)
{
    SSFFSOutcome_t outcome;
    bool isKeyed;

    SSF_REQUIRE(vol != NULL);
    SSF_REQUIRE(vol->magic == SSF_FS_INIT_MAGIC);
    SSF_REQUIRE(_SSFFSIsNameValid(nameStr));
    SSF_REQUIRE(data != NULL);

    SSF_FS_THREAD_SYNC_ACQUIRE(vol);
    isKeyed = vol->encrypted;
    outcome = _SSFFSWriteBody(vol, nameStr, data, dataLen);
    SSF_FS_THREAD_SYNC_RELEASE(vol);
    SSF_FS_WIPE_STACK(isKeyed);
    return _SSFFSResult(outcomeOutOpt, outcome);
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true with the file's length in *fileLenOut, else false with the reason.               */
/* --------------------------------------------------------------------------------------------- */
bool SSFFSSize(SSFFSVol_t *vol, const char *nameStr, size_t *fileLenOut,
               SSFFSOutcome_t *outcomeOutOpt)
{
    const SSFFSEntry_t *ent;

    SSF_REQUIRE(vol != NULL);
    SSF_REQUIRE(vol->magic == SSF_FS_INIT_MAGIC);
    SSF_REQUIRE(_SSFFSIsNameValid(nameStr));
    SSF_REQUIRE(fileLenOut != NULL);

    SSF_FS_THREAD_SYNC_ACQUIRE(vol);
    ent = _SSFFSFind(vol, nameStr);
    *fileLenOut = (ent != NULL) ? ent->length : 0;
    SSF_FS_THREAD_SYNC_RELEASE(vol);
    return _SSFFSResult(outcomeOutOpt, (ent != NULL) ? SSF_FS_OUTCOME_OK :
                        SSF_FS_OUTCOME_NOT_FOUND);
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if no file has the name now, else false with the reason.                         */
/* --------------------------------------------------------------------------------------------- */
bool SSFFSRemove(SSFFSVol_t *vol, const char *nameStr, SSFFSOutcome_t *outcomeOutOpt)
{
    SSFFSOutcome_t outcome = SSF_FS_OUTCOME_NOT_FOUND;
    bool isKeyed;

    SSF_REQUIRE(vol != NULL);
    SSF_REQUIRE(vol->magic == SSF_FS_INIT_MAGIC);
    SSF_REQUIRE(_SSFFSIsNameValid(nameStr));

    SSF_FS_THREAD_SYNC_ACQUIRE(vol);
    isKeyed = vol->encrypted;
    if (_SSFFSFind(vol, nameStr) != NULL)
    { outcome = _SSFFSChange(vol, nameStr, SSF_FS_KIND_REMOVED, (const uint8_t *)"", 0); }
    SSF_FS_THREAD_SYNC_RELEASE(vol);
    SSF_FS_WIPE_STACK(isKeyed);
    return _SSFFSResult(outcomeOutOpt, outcome) || (outcome == SSF_FS_OUTCOME_NOT_FOUND);
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true with the name after nameStrInOut in byte order, else false at the end.           */
/* --------------------------------------------------------------------------------------------- */
bool SSFFSListNext(SSFFSVol_t *vol, char *nameStrInOut, size_t nameStrSize, size_t *fileLenOutOpt,
                   SSFFSOutcome_t *outcomeOutOpt)
{
    const SSFFSEntry_t *ent;
    const SSFFSEntry_t *next = NULL;
    uint16_t i;

    SSF_REQUIRE(vol != NULL);
    SSF_REQUIRE(vol->magic == SSF_FS_INIT_MAGIC);
    SSF_REQUIRE(nameStrInOut != NULL);
    SSF_REQUIRE(nameStrSize > SSF_FS_NAME_MAX_LEN);
    SSF_REQUIRE((nameStrInOut[0] == 0) || _SSFFSIsNameValid(nameStrInOut));

    SSF_FS_THREAD_SYNC_ACQUIRE(vol);
    for (i = 0; i < SSF_FS_MAX_FILES; i++)
    {
        ent = &vol->entry[i];
        /* Is it a file after the name, and before the best so far? */
        if ((ent->name[0] != 0) &&
            (strncmp(ent->name, nameStrInOut, sizeof(ent->name)) > 0) &&
            ((next == NULL) || (strncmp(ent->name, next->name, sizeof(ent->name)) < 0)))
        { next = ent; }
    }
    if (next != NULL)
    {
        memcpy(nameStrInOut, next->name, sizeof(next->name));
        if (fileLenOutOpt != NULL) *fileLenOutOpt = next->length;
    }
    SSF_FS_THREAD_SYNC_RELEASE(vol);
    return _SSFFSResult(outcomeOutOpt, (next != NULL) ? SSF_FS_OUTCOME_OK :
                        SSF_FS_OUTCOME_NOT_FOUND);
}
