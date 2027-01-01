/* --------------------------------------------------------------------------------------------- */
/* Small System Framework                                                                        */
/*                                                                                               */
/* ssffsr.c                                                                                      */
/* Provides a record log in a ring of flash sectors, with a service cursor for each client.      */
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
#include "ssffsr.h"
#if SSF_FSR_ENABLE_ENCRYPTION == 1
#include "ssfaescmac.h"
#include "ssfaessiv.h"
#include "ssfhkdf.h"
#include "ssfcrypt.h"
#endif

/* --------------------------------------------------------------------------------------------- */
/* Defines                                                                                       */
/* --------------------------------------------------------------------------------------------- */
#define SSF_FSR_INIT_MAGIC (0x52534653ul)    /* 'SFSR' */
#define SSF_FSR_READER_MAGIC (0x44525346ul)  /* 'FSRD' */
#define SSF_FSR_HEADER_MAGIC (0x32524653ul)  /* "SFR2", stored little endian */
#define SSF_FSR_FLAG_ENCRYPTED (0x01u)
#define SSF_FSR_BUILD_SIZE (16u)             /* The header's first bytes, the same in all */
#define SSF_FSR_ERASED (0xffu)
#define SSF_FSR_AD_SIZE (12u)                /* Associated data: the offset, then the header's 4 */
#define SSF_FSR_MAX_REGION (0xfffffffful)    /* Flash offsets stay within 32 bits */
/* Offset of the first record of the sector with sequence seq */
#define SSF_FSR_FIRST(seq) (((uint64_t)(seq) * SSF_FSR_SECTOR_SIZE) + SSF_FSR_HEADER_SIZE)

#if SSF_FSR_ENABLE_STORAGE_SIM == 1
#include "ssffssim.h"
#define SSF_FSR_PORT_READ(ctx, offset, buf, len) SSFFSSimRead(ctx, offset, buf, len)
#define SSF_FSR_PORT_PROGRAM(ctx, offset, data, len) SSFFSSimProgram(ctx, offset, data, len)
#define SSF_FSR_PORT_ERASE(ctx, offset) SSFFSSimEraseStart(ctx, offset)
#else
#if !defined(SSF_FSR_PORT_READ) || !defined(SSF_FSR_PORT_PROGRAM) || !defined(SSF_FSR_PORT_ERASE)
#error SSF_FSR_ENABLE_STORAGE_SIM is 0: define the three SSF_FSR_PORT_ macros.
#endif
#endif /* SSF_FSR_ENABLE_STORAGE_SIM */

/* What one step of the walk found at a place in a sector (RR04) */
typedef enum
{
    SSF_FSR_STEP_END,                  /* Erased, or no room for a header: the records end here */
    SSF_FSR_STEP_REST,                 /* Bad record header: the rest of the sector is given up */
    SSF_FSR_STEP_BAD,                  /* The record fails its CRC, or did not read */
    SSF_FSR_STEP_AUTH,                 /* The record passes its CRC and fails its tag */
    SSF_FSR_STEP_WHOLE
} SSFFSRStep_t;

/* A record header as read */
typedef struct
{
    uint8_t raw[4];                    /* Its first four bytes as stored */
    uint16_t length;
    uint8_t type;
    uint8_t client;
    uint32_t size;                     /* Bytes the record takes in its sector */
} SSFFSRRec_t;

/* Collects bytes and programs them in pieces of the work buffer */
typedef struct
{
    const SSFFSRVol_t *vol;
    uint32_t at;                       /* Flash offset of the next piece */
    uint32_t fill;
    uint32_t crc;                      /* Of the bytes put with isSummed */
    bool isGood;                       /* No program has failed */
    uint8_t work[SSF_FSR_WORK_BUF_SIZE];
} SSFFSRWriter_t;

/* --------------------------------------------------------------------------------------------- */
/* Little endian helpers.                                                                        */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSRPut(uint8_t *bufOut, uint64_t value, uint8_t size)
{
    uint8_t i;

    for (i = 0; i < size; i++) bufOut[i] = (uint8_t)(value >> (8u * i));
}

static uint64_t _SSFFSRGet(const uint8_t *buf, uint8_t size)
{
    uint64_t value = 0;
    uint8_t i;

    for (i = 0; i < size; i++) value |= (uint64_t)buf[i] << (8u * i);
    return value;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if the n bytes at buf all equal value.                                           */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFFSRIsAll(const uint8_t *buf, size_t n, uint8_t value)
{
    size_t i;

    for (i = 0; i < n; i++)
    { if (buf[i] != value) return false; }
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if the key arguments are consistent with each other and the build.               */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFFSRIsKeyValid(const uint8_t *keyOpt, size_t keyLen)
{
    /* Is a key given? No, then its length must be 0 */
    if (keyOpt == NULL) return (keyLen == 0);
#if SSF_FSR_ENABLE_ENCRYPTION == 1
    return (keyLen == SSF_FSR_KEY_SIZE);
#else
    return false;
#endif /* SSF_FSR_ENABLE_ENCRYPTION */
}

/* --------------------------------------------------------------------------------------------- */
/* Sets *outcomeOutOpt to outcome when outcomeOutOpt is not NULL; returns true on a success.     */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFFSRResult(SSFFSROutcome_t *outcomeOutOpt, SSFFSROutcome_t outcome)
{
    SSF_REQUIRE((outcome > SSF_FSR_OUTCOME_MIN) && (outcome < SSF_FSR_OUTCOME_MAX));

    if (outcomeOutOpt != NULL) *outcomeOutOpt = outcome;
    return (outcome == SSF_FSR_OUTCOME_OK) || (outcome == SSF_FSR_OUTCOME_UNCHANGED);
}

/* --------------------------------------------------------------------------------------------- */
/* Zeroes the dead stack below the caller, where its cipher and hash calls spilled key words.    */
/* --------------------------------------------------------------------------------------------- */
#if (SSF_FSR_ENABLE_ENCRYPTION == 1) && (SSF_FSR_STACK_WIPE_SIZE > 0u)
static SSF_NOINLINE void _SSFFSRWipeStack(void)
{
    uint8_t buf[SSF_FSR_STACK_WIPE_SIZE];

    /* Not inlined, so buf takes the place of the frames of the calls the caller made */
    SSFCryptSecureZero(buf, sizeof(buf));
}
#define SSF_FSR_WIPE_STACK(isKeyed) do { if (isKeyed) _SSFFSRWipeStack(); } while (0)
#else
#define SSF_FSR_WIPE_STACK(isKeyed)
#endif

/* --------------------------------------------------------------------------------------------- */
/* Zeroes a buffer that may have held key stream or plaintext.                                   */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSRWipe(void *bufOut, size_t n)
{
    SSF_REQUIRE(bufOut != NULL);

#if SSF_FSR_ENABLE_ENCRYPTION == 1
    SSFCryptSecureZero(bufOut, n);
#else
    memset(bufOut, 0, n);
#endif
}

/* --------------------------------------------------------------------------------------------- */
/* Zeroes the volume struct, key material included, in a way the compiler keeps.                 */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSRClearVol(SSFFSRVol_t *vol)
{
    SSF_REQUIRE(vol != NULL);

#if SSF_FSR_ENABLE_ENCRYPTION == 1
    SSFCryptSecureZero(vol->sivKey, sizeof(vol->sivKey));
    SSFCryptSecureZero(vol->hdrKey, sizeof(vol->hdrKey));
#endif
    memset(vol, 0, sizeof(SSFFSRVol_t));
}

/* --------------------------------------------------------------------------------------------- */
/* Traps if the region does not fit the design or the simulated device.                          */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSRRequireGeometry(void *ctxOpt, uint16_t sectorCount)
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
    (void)ctxOpt;
#endif
    SSF_REQUIRE(sectorCount >= SSF_FSR_MIN_SECTORS);
    SSF_REQUIRE(((uint64_t)sectorCount * SSF_FSR_SECTOR_SIZE) <= SSF_FSR_MAX_REGION);
}

/* --------------------------------------------------------------------------------------------- */
/* Returns the flash offset of the sector that holds sequence seq (RR01).                        */
/* --------------------------------------------------------------------------------------------- */
static uint32_t _SSFFSRSectorAt(const SSFFSRVol_t *vol, uint64_t seq)
{
    SSF_REQUIRE(vol != NULL);

    return (uint32_t)(seq % vol->sectorCount) * (uint32_t)SSF_FSR_SECTOR_SIZE;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns the offset that the next record gets.                                                 */
/* --------------------------------------------------------------------------------------------- */
static uint64_t _SSFFSREnd(const SSFFSRVol_t *vol)
{
    SSF_REQUIRE(vol != NULL);

    /* Is the newest sector closed? Then the next record is the first of the next sector */
    if (vol->isClosed) return SSF_FSR_FIRST(vol->newest + 1u);
    return (vol->newest * SSF_FSR_SECTOR_SIZE) + vol->pos;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns where a reader goes on after sector seq: the next sector, or the end if that is less. */
/* --------------------------------------------------------------------------------------------- */
static uint64_t _SSFFSRAfter(const SSFFSRVol_t *vol, uint64_t seq)
{
    uint64_t end;

    SSF_REQUIRE(vol != NULL);

    end = _SSFFSREnd(vol);
    return SSF_MIN(SSF_FSR_FIRST(seq + 1u), end);
}

#if SSF_FSR_ENABLE_ENCRYPTION == 1
/* --------------------------------------------------------------------------------------------- */
/* Derives one key of derivedSize bytes by HKDF-SHA256 for the purpose infoStr names.            */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSRDerive(const SSFFSRVol_t *vol, const uint8_t *key, const char *infoStr,
                          uint8_t *derivedOut, size_t derivedSize)
{
    SSF_REQUIRE((vol != NULL) && (key != NULL) && (infoStr != NULL) && (derivedOut != NULL));

    SSF_ASSERT(SSFHKDF(SSF_HMAC_HASH_SHA256, vol->salt, SSF_FSR_SALT_SIZE, key, SSF_FSR_KEY_SIZE,
                       (const uint8_t *)infoStr, strlen(infoStr), derivedOut, derivedSize));
}

/* --------------------------------------------------------------------------------------------- */
/* Derives the keys of a volume from its salt; the key check value goes to kcvOut.               */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSRDeriveKeys(SSFFSRVol_t *vol, const uint8_t *key, uint8_t *kcvOut)
{
    SSF_REQUIRE((vol != NULL) && (key != NULL) && (kcvOut != NULL));

    _SSFFSRDerive(vol, key, "ssffsr v2 siv", vol->sivKey, SSF_FSR_SIV_KEY_SIZE);
    _SSFFSRDerive(vol, key, "ssffsr v2 hdr", vol->hdrKey, SSF_FSR_HDR_KEY_SIZE);
    _SSFFSRDerive(vol, key, "ssffsr v2 kcv", kcvOut, SSF_FSR_KCV_SIZE);
}

/* --------------------------------------------------------------------------------------------- */
/* Fills adOut with the associated data of the record at offset whose header starts with raw.    */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSRAssociated(uint64_t offset, const uint8_t *raw, uint8_t *adOut)
{
    SSF_REQUIRE((raw != NULL) && (adOut != NULL));

    _SSFFSRPut(&adOut[0], offset, 8);
    memcpy(&adOut[8], raw, 4);
}
#endif /* SSF_FSR_ENABLE_ENCRYPTION */

/* --------------------------------------------------------------------------------------------- */
/* Writes the first bytes of a header, which say what build and kind of volume it is.            */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSRBuildEncode(const SSFFSRVol_t *vol, uint8_t *buildOut)
{
    SSF_REQUIRE((vol != NULL) && (buildOut != NULL));

    memset(buildOut, 0, SSF_FSR_BUILD_SIZE);
    _SSFFSRPut(&buildOut[0], SSF_FSR_HEADER_MAGIC, 4);
    buildOut[4] = SSF_FSR_FORMAT_VERSION;
    buildOut[5] = vol->encrypted ? SSF_FSR_FLAG_ENCRYPTED : 0;
    buildOut[6] = SSF_FSR_PROGRAM_UNIT;
    buildOut[7] = SSF_FSR_CURSOR_SLOTS;
    _SSFFSRPut(&buildOut[8], SSF_FSR_SECTOR_SIZE, 4);
    _SSFFSRPut(&buildOut[12], vol->sectorCount, 2);
}

/* --------------------------------------------------------------------------------------------- */
/* Writes the header of the sector with sequence seq, with the volume's cursors, to hdrOut.      */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSRHeaderEncode(const SSFFSRVol_t *vol, uint64_t seq, uint8_t *hdrOut)
{
    uint8_t i;

    SSF_REQUIRE((vol != NULL) && (hdrOut != NULL));

    memset(hdrOut, 0, SSF_FSR_HEADER_SIZE);
    _SSFFSRBuildEncode(vol, hdrOut);
    _SSFFSRPut(&hdrOut[16], seq, 8);
    for (i = 0; i < SSF_FSR_CURSOR_SLOTS; i++)
    { _SSFFSRPut(&hdrOut[24u + (8u * i)], vol->cursor[i], 8); }
    memcpy(&hdrOut[56], vol->kcv, SSF_FSR_KCV_SIZE);
    memcpy(&hdrOut[64], vol->salt, SSF_FSR_SALT_SIZE);
#if SSF_FSR_ENABLE_ENCRYPTION == 1
    if (vol->encrypted)
    {
        SSFAESCMAC(vol->hdrKey, SSF_FSR_HDR_KEY_SIZE, hdrOut, SSF_FSR_HEADER_TAG_AT,
                   &hdrOut[SSF_FSR_HEADER_TAG_AT], SSF_FSR_TAG_SIZE);
    }
#endif
    _SSFFSRPut(&hdrOut[SSF_FSR_HEADER_CRC_AT],
               SSFCRC32(hdrOut, SSF_FSR_HEADER_CRC_AT, SSF_CRC32_INITIAL), 4);
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if hdr has a good CRC, the magic and a sequence in range (RR03.1).               */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFFSRIsCandidate(const uint8_t *hdr)
{
    SSF_REQUIRE(hdr != NULL);

    return (_SSFFSRGet(&hdr[SSF_FSR_HEADER_CRC_AT], 4) ==
            SSFCRC32(hdr, SSF_FSR_HEADER_CRC_AT, SSF_CRC32_INITIAL)) &&
           (_SSFFSRGet(&hdr[0], 4) == SSF_FSR_HEADER_MAGIC) &&
           (_SSFFSRGet(&hdr[16], 8) <= SSF_FSR_MAX_SEQUENCE);
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if hdr, read from the sector at index, is a header of this volume (RR03.3).      */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFFSRIsOfVolume(const SSFFSRVol_t *vol, const uint8_t *hdr, uint16_t index)
{
    uint8_t mine[SSF_FSR_HEADER_SIZE];
    bool isMine;

    SSF_REQUIRE((vol != NULL) && (hdr != NULL));

    if (_SSFFSRIsCandidate(hdr) == false) return false;
    if ((_SSFFSRGet(&hdr[16], 8) % vol->sectorCount) != index) return false;
    /* The header this volume would write for that sequence and those cursors: all else is fixed */
    _SSFFSRHeaderEncode(vol, _SSFFSRGet(&hdr[16], 8), mine);
    memcpy(&mine[24], &hdr[24], 8u * SSF_FSR_CURSOR_SLOTS);
    isMine = (memcmp(mine, hdr, SSF_FSR_HEADER_TAG_AT) == 0);
#if SSF_FSR_ENABLE_ENCRYPTION == 1
    if (vol->encrypted)
    {
        SSFAESCMAC(vol->hdrKey, SSF_FSR_HDR_KEY_SIZE, mine, SSF_FSR_HEADER_TAG_AT,
                   &mine[SSF_FSR_HEADER_TAG_AT], SSF_FSR_TAG_SIZE);
    }
    /* The tag, in constant time: how far a forged one is right must not show. The right tag */
    /* of a forged header is not left on the stack                                           */
    isMine = SSFCryptCTMemEq(&mine[SSF_FSR_HEADER_TAG_AT], &hdr[SSF_FSR_HEADER_TAG_AT],
                             SSF_FSR_TAG_SIZE) && isMine;
    _SSFFSRWipe(mine, sizeof(mine));
#endif
    return isMine;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if the sector that should hold sequence seq has this volume's header for it.     */
/* --------------------------------------------------------------------------------------------- */
static SSF_NOINLINE bool _SSFFSRIsSectorGood(const SSFFSRVol_t *vol, uint64_t seq)
{
    uint8_t hdr[SSF_FSR_HEADER_SIZE];

    SSF_REQUIRE(vol != NULL);

    return SSF_FSR_PORT_READ(vol->ctx, _SSFFSRSectorAt(vol, seq), hdr, sizeof(hdr)) &&
           _SSFFSRIsOfVolume(vol, hdr, (uint16_t)(seq % vol->sectorCount)) &&
           (_SSFFSRGet(&hdr[16], 8) == seq);
}

/* --------------------------------------------------------------------------------------------- */
/* Reads the record header at pos of the sector with sequence seq: END, REST, or WHOLE (RR04).   */
/* --------------------------------------------------------------------------------------------- */
static SSFFSRStep_t _SSFFSRRecHead(const SSFFSRVol_t *vol, uint64_t seq, uint32_t pos,
                                   SSFFSRRec_t *recOut)
{
    uint8_t hdr[SSF_FSR_REC_HDR_SIZE];
    uint32_t tailSize;

    SSF_REQUIRE((vol != NULL) && (recOut != NULL));
    SSF_REQUIRE(pos <= SSF_FSR_SECTOR_SIZE);

    memset(recOut, 0, sizeof(SSFFSRRec_t));
    /* Is there no room for a header? */
    if ((SSF_FSR_SECTOR_SIZE - pos) < SSF_FSR_REC_HDR_SIZE) return SSF_FSR_STEP_END;
    /* Does the header not read? That counts as damage (RR09) */
    if (SSF_FSR_PORT_READ(vol->ctx, _SSFFSRSectorAt(vol, seq) + pos, hdr, sizeof(hdr)) == false)
    { return SSF_FSR_STEP_REST; }
    if (_SSFFSRIsAll(hdr, sizeof(hdr), SSF_FSR_ERASED)) return SSF_FSR_STEP_END;
    if (_SSFFSRGet(&hdr[4], 4) != SSFCRC32(hdr, 4, SSF_CRC32_INITIAL)) return SSF_FSR_STEP_REST;
    memcpy(recOut->raw, hdr, sizeof(recOut->raw));
    recOut->length = (uint16_t)_SSFFSRGet(&hdr[0], 2);
    recOut->type = hdr[2];
    recOut->client = hdr[3];
    /* Is it a data record of a length Append takes, or a service record of a client? */
    if (recOut->type == SSF_FSR_REC_TYPE_DATA)
    {
        if ((recOut->length < 1u) || (recOut->length > SSF_FSR_MAX_RECORD) ||
            (recOut->client != 0)) return SSF_FSR_STEP_REST;
    }
    else if ((recOut->type != SSF_FSR_REC_TYPE_SERVICE) ||
             (recOut->length != SSF_FSR_SERVICE_LEN) || (recOut->client >= SSF_FSR_CURSOR_SLOTS))
    { return SSF_FSR_STEP_REST; }
    tailSize = vol->encrypted ? SSF_FSR_ENC_TAIL_SIZE : SSF_FSR_PLAIN_TAIL_SIZE;
    recOut->size = SSF_FSR_RECORD_SIZE((uint32_t)recOut->length, tailSize);
    /* Does it end past its sector? */
    if (recOut->size > (SSF_FSR_SECTOR_SIZE - pos)) return SSF_FSR_STEP_REST;
    return SSF_FSR_STEP_WHOLE;
}

/* --------------------------------------------------------------------------------------------- */
/* Checks the record rec at pos: WHOLE, BAD or AUTH. With bufOpt its payload goes there, plain.  */
/* --------------------------------------------------------------------------------------------- */
static SSFFSRStep_t _SSFFSRRecBody(const SSFFSRVol_t *vol, uint64_t seq, uint32_t pos,
                                   const SSFFSRRec_t *rec, uint8_t *bufOpt)
{
    uint8_t work[SSF_FSR_WORK_BUF_SIZE];
    uint8_t tail[SSF_FSR_MAX_TAIL_SIZE];
#if SSF_FSR_ENABLE_ENCRYPTION == 1
    SSFAESSIVAD_t ad;
    uint8_t adBuf[SSF_FSR_AD_SIZE];
#endif
    SSFFSRStep_t step = SSF_FSR_STEP_WHOLE;
    uint32_t tailSize;
    uint32_t crc;
    uint32_t at;
    uint32_t done;
    uint32_t n;

    SSF_REQUIRE((vol != NULL) && (rec != NULL));

    at = _SSFFSRSectorAt(vol, seq) + pos + SSF_FSR_REC_HDR_SIZE;
    crc = SSFCRC32(rec->raw, sizeof(rec->raw), SSF_CRC32_INITIAL);
    /* Is the payload wanted? Then it is read in one piece, else through the work buffer */
    if (bufOpt != NULL)
    {
        if (SSF_FSR_PORT_READ(vol->ctx, at, bufOpt, rec->length) == false)
        { step = SSF_FSR_STEP_BAD; }
        crc = SSFCRC32(bufOpt, rec->length, crc);
    }
    else
    {
        for (done = 0; (done < rec->length) && (step == SSF_FSR_STEP_WHOLE); done += n)
        {
            n = SSF_MIN((uint32_t)sizeof(work), (uint32_t)rec->length - done);
            if (SSF_FSR_PORT_READ(vol->ctx, at + done, work, n) == false)
            { step = SSF_FSR_STEP_BAD; }
            crc = SSFCRC32(work, n, crc);
        }
    }
    /* The tail: the tag of an encrypted record, then the CRC of all but the header's own CRC */
    tailSize = vol->encrypted ? SSF_FSR_ENC_TAIL_SIZE : SSF_FSR_PLAIN_TAIL_SIZE;
    SSF_ASSERT(tailSize <= sizeof(tail));
    if ((step == SSF_FSR_STEP_WHOLE) &&
        (SSF_FSR_PORT_READ(vol->ctx, at + rec->length, tail, tailSize) == false))
    { step = SSF_FSR_STEP_BAD; }
    if (step == SSF_FSR_STEP_WHOLE)
    {
        crc = SSFCRC32(tail, tailSize - SSF_FSR_REC_CRC_SIZE, crc);
        if (_SSFFSRGet(&tail[tailSize - SSF_FSR_REC_CRC_SIZE], 4) != crc)
        { step = SSF_FSR_STEP_BAD; }
    }
#if SSF_FSR_ENABLE_ENCRYPTION == 1
    /* Is there ciphertext to open? Authenticated with its place and header, decrypted in place */
    if ((step == SSF_FSR_STEP_WHOLE) && (bufOpt != NULL) && vol->encrypted)
    {
        _SSFFSRAssociated((seq * SSF_FSR_SECTOR_SIZE) + pos, rec->raw, adBuf);
        ad.data = adBuf;
        ad.dataLen = sizeof(adBuf);
        if (SSFAESSIVDecrypt(vol->sivKey, SSF_FSR_SIV_KEY_SIZE, &ad, 1, bufOpt, rec->length,
                             tail, bufOpt, rec->length) == false) step = SSF_FSR_STEP_AUTH;
    }
#endif
    /* Nothing that did not pass its checks stays in the caller's buffer */
    if ((step != SSF_FSR_STEP_WHOLE) && (bufOpt != NULL)) _SSFFSRWipe(bufOpt, rec->length);
    return step;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if every byte of the sector with sequence seq from pos on reads erased.          */
/* --------------------------------------------------------------------------------------------- */
static SSF_NOINLINE bool _SSFFSRIsBlank(const SSFFSRVol_t *vol, uint64_t seq, uint32_t pos)
{
    uint8_t work[SSF_FSR_WORK_BUF_SIZE];
    uint32_t n;

    SSF_REQUIRE(vol != NULL);
    SSF_REQUIRE(pos <= SSF_FSR_SECTOR_SIZE);

    for (; pos < SSF_FSR_SECTOR_SIZE; pos += n)
    {
        n = SSF_MIN((uint32_t)sizeof(work), (uint32_t)SSF_FSR_SECTOR_SIZE - pos);
        /* Does it not read, or hold a programmed bit? */
        if ((SSF_FSR_PORT_READ(vol->ctx, _SSFFSRSectorAt(vol, seq) + pos, work, n) == false) ||
            (_SSFFSRIsAll(work, n, SSF_FSR_ERASED) == false)) return false;
    }
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Walks the newest sector: where its records end, its service records, open or closed (RR05).   */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSRWalkNewest(SSFFSRVol_t *vol)
{
    SSFFSRRec_t rec;
    SSFFSRStep_t step;
    uint8_t svc[SSF_FSR_SERVICE_LEN];
    uint64_t value;
    uint32_t pos = SSF_FSR_HEADER_SIZE;
    bool isClosed = false;

    SSF_REQUIRE(vol != NULL);

    for (;;)
    {
        step = _SSFFSRRecHead(vol, vol->newest, pos, &rec);
        if (step == SSF_FSR_STEP_END) break;
        /* Is the header bad? Then nothing after it can be found */
        if (step == SSF_FSR_STEP_REST)
        {
            isClosed = true;
            break;
        }
        /* A service record is opened as well: its cursor counts only if it is genuine */
        step = _SSFFSRRecBody(vol, vol->newest, pos, &rec,
                              (rec.type == SSF_FSR_REC_TYPE_SERVICE) ? svc : NULL);
        if (step != SSF_FSR_STEP_WHOLE) isClosed = true;
        else if (rec.type == SSF_FSR_REC_TYPE_SERVICE)
        {
            value = _SSFFSRGet(svc, sizeof(svc));
            /* Is the cursor not above its own record, and above the one known (RR08)? */
            if ((value <= ((vol->newest * SSF_FSR_SECTOR_SIZE) + pos)) &&
                (value > vol->cursor[rec.client])) vol->cursor[rec.client] = value;
        }
        pos += rec.size;
    }
    vol->pos = pos;
    vol->isClosed = isClosed || (_SSFFSRIsBlank(vol, vol->newest, pos) == false);
}

/* --------------------------------------------------------------------------------------------- */
/* Finds the log (RR03): OK with the volume filled in, or why there is none.                     */
/* --------------------------------------------------------------------------------------------- */
static SSFFSROutcome_t _SSFFSRFind(SSFFSRVol_t *vol, const uint8_t *keyOpt)
{
    uint8_t hdr[SSF_FSR_HEADER_SIZE];
    uint8_t best[SSF_FSR_HEADER_SIZE];
#if SSF_FSR_ENABLE_ENCRYPTION == 1
    uint8_t kcv[SSF_FSR_KCV_SIZE];
#endif
    uint64_t bestSeq = 0;
    uint64_t seq;
    uint64_t value;
    uint16_t i;
    uint8_t c;
    bool isBest = false;
    bool isAny = false;
    bool isRead = false;

    SSF_REQUIRE(vol != NULL);

    /* 1: the candidate with the highest sequence decides */
    for (i = 0; i < vol->sectorCount; i++)
    {
        if (SSF_FSR_PORT_READ(vol->ctx, (uint32_t)i * (uint32_t)SSF_FSR_SECTOR_SIZE, hdr,
                              sizeof(hdr)) == false) continue;
        isRead = true;
        if (_SSFFSRIsCandidate(hdr) == false) continue;
        seq = _SSFFSRGet(&hdr[16], 8);
        /* Is it the first, or newer than the best so far? */
        if ((isBest == false) || (seq > bestSeq))
        {
            memcpy(best, hdr, sizeof(best));
            bestSeq = seq;
            isBest = true;
        }
    }
    /* Flash that does not answer at all is not blank. One header that does not read is what a */
    /* cut Format can leave, and that must stay formattable                                     */
    if (isBest == false)
    { return isRead ? SSF_FSR_OUTCOME_NOT_FORMATTED : SSF_FSR_OUTCOME_DEVICE; }

    /* 2: is it of this build and this key? */
    vol->encrypted = ((best[5] & SSF_FSR_FLAG_ENCRYPTED) != 0);
    memcpy(vol->kcv, &best[56], SSF_FSR_KCV_SIZE);
    memcpy(vol->salt, &best[64], SSF_FSR_SALT_SIZE);
    _SSFFSRBuildEncode(vol, hdr);
    if (memcmp(hdr, best, SSF_FSR_BUILD_SIZE) != 0) return SSF_FSR_OUTCOME_MISMATCH;
    if (vol->encrypted != (keyOpt != NULL)) return SSF_FSR_OUTCOME_KEY;
#if SSF_FSR_ENABLE_ENCRYPTION == 1
    if (keyOpt != NULL)
    {
        _SSFFSRDeriveKeys(vol, keyOpt, kcv);
        /* The check value is no secret: it is what a header holds in the clear */
        if (SSFCryptCTMemEq(kcv, vol->kcv, sizeof(kcv)) == false) return SSF_FSR_OUTCOME_KEY;
    }
#endif

    /* 3: the sectors of the log, its newest with its cursors, and its oldest */
    isRead = false;
    for (i = 0; i < vol->sectorCount; i++)
    {
        if (SSF_FSR_PORT_READ(vol->ctx, (uint32_t)i * (uint32_t)SSF_FSR_SECTOR_SIZE, hdr,
                              sizeof(hdr)) == false) continue;
        isRead = true;
        if (_SSFFSRIsOfVolume(vol, hdr, i) == false) continue;
        seq = _SSFFSRGet(&hdr[16], 8);
        if ((isAny == false) || (seq > vol->newest))
        {
            vol->newest = seq;
            memcpy(best, hdr, sizeof(best));
        }
        if ((isAny == false) || (seq < vol->oldest)) vol->oldest = seq;
        isAny = true;
    }
    if (isAny == false)
    { return isRead ? SSF_FSR_OUTCOME_NOT_FORMATTED : SSF_FSR_OUTCOME_DEVICE; }
    /* A sector a ring or more below the newest is not of the log (RR01) */
    if ((vol->newest >= vol->sectorCount) &&
        (vol->oldest < ((vol->newest - vol->sectorCount) + 1u)))
    { vol->oldest = (vol->newest - vol->sectorCount) + 1u; }
    for (c = 0; c < SSF_FSR_CURSOR_SLOTS; c++)
    {
        value = _SSFFSRGet(&best[24u + (8u * c)], 8);
        /* A cursor above the place that holds it is not used (RR08) */
        vol->cursor[c] = (value <= SSF_FSR_FIRST(vol->newest)) ? value : 0;
    }

    /* 4: where the newest sector's records end */
    _SSFFSRWalkNewest(vol);
    return SSF_FSR_OUTCOME_OK;
}

/* --------------------------------------------------------------------------------------------- */
/* Programs what the writer holds, padded with zeros to the program unit.                        */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSRWriterFlush(SSFFSRWriter_t *w)
{
    uint32_t n;

    SSF_REQUIRE(w != NULL);

    if (w->fill == 0) return;
    n = SSF_FSR_ROUND_UP_PU(w->fill);
    SSF_ASSERT(n <= sizeof(w->work));
    memset(&w->work[w->fill], 0, n - w->fill);
    /* After a program that failed no more are made */
    if (w->isGood) w->isGood = SSF_FSR_PORT_PROGRAM(w->vol->ctx, w->at, w->work, n);
    w->at += n;
    w->fill = 0;
}

/* --------------------------------------------------------------------------------------------- */
/* Adds n bytes to the writer, encrypted if ctrOpt is given, and to its CRC if isSummed.         */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSRWriterPut(SSFFSRWriter_t *w, const uint8_t *src, uint32_t n, void *ctrOpt,
                             bool isSummed)
{
    uint32_t k;

    SSF_REQUIRE((w != NULL) && (src != NULL));

    while (n > 0)
    {
        k = SSF_MIN(n, (uint32_t)sizeof(w->work) - w->fill);
#if SSF_FSR_ENABLE_ENCRYPTION == 1
        if (ctrOpt != NULL)
        { SSFAESSIVCTRCrypt((SSFAESSIVCTRContext_t *)ctrOpt, src, &w->work[w->fill], k); }
        else
#endif
        { memcpy(&w->work[w->fill], src, k); }
        if (isSummed) w->crc = SSFCRC32(&w->work[w->fill], k, w->crc);
        w->fill += k;
        src += k;
        n -= k;
        if (w->fill == sizeof(w->work)) _SSFFSRWriterFlush(w);
    }
    (void)ctrOpt;
}

/* --------------------------------------------------------------------------------------------- */
/* Opens the next sector (RR06): true if it is now the newest, else false and the old is closed. */
/* --------------------------------------------------------------------------------------------- */
static SSF_NOINLINE bool _SSFFSROpen(SSFFSRVol_t *vol)
{
    SSFFSRWriter_t w;
    uint8_t hdr[SSF_FSR_HEADER_SIZE];
    uint64_t seq;

    SSF_REQUIRE(vol != NULL);

    /* Is the sequence used up (RR11)? */
    if (vol->newest >= SSF_FSR_MAX_SEQUENCE) return false;
    seq = vol->newest + 1u;
    /* The sector before takes no more records: a header for this one may be on flash even if */
    /* the open fails, and Mount would then not look for cursors behind it                    */
    vol->isClosed = true;
    /* The sector to erase held the sequence one ring below: the log starts after it from now */
    if ((seq >= vol->sectorCount) && (vol->oldest < ((seq - vol->sectorCount) + 1u)))
    { vol->oldest = (seq - vol->sectorCount) + 1u; }
    if (SSF_FSR_PORT_ERASE(vol->ctx, _SSFFSRSectorAt(vol, seq)) == false) return false;
    _SSFFSRHeaderEncode(vol, seq, hdr);
    memset(&w, 0, sizeof(w));
    w.vol = vol;
    w.at = _SSFFSRSectorAt(vol, seq);
    w.isGood = true;
    _SSFFSRWriterPut(&w, hdr, sizeof(hdr), NULL, false);
    _SSFFSRWriterFlush(&w);
    if (w.isGood == false) return false;
    vol->newest = seq;
    vol->pos = SSF_FSR_HEADER_SIZE;
    vol->isClosed = false;
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Programs a record at the end of the newest sector (RR07); returns false if a program failed.  */
/* --------------------------------------------------------------------------------------------- */
static SSF_NOINLINE bool _SSFFSRWriteRecord(const SSFFSRVol_t *vol, uint8_t type, uint8_t client,
                                            const uint8_t *data, uint16_t len)
{
    SSFFSRWriter_t w;
    uint8_t hdr[SSF_FSR_REC_HDR_SIZE];
    uint8_t crc[SSF_FSR_REC_CRC_SIZE];
#if SSF_FSR_ENABLE_ENCRYPTION == 1
    SSFAESSIVCTRContext_t ctr;
    SSFAESSIVAD_t ad;
    uint8_t adBuf[SSF_FSR_AD_SIZE];
    uint8_t tag[SSF_FSR_TAG_SIZE];
#endif
    void *ctrOpt = NULL;

    SSF_REQUIRE((vol != NULL) && (data != NULL));

    _SSFFSRPut(&hdr[0], len, 2);
    hdr[2] = type;
    hdr[3] = client;
    _SSFFSRPut(&hdr[4], SSFCRC32(hdr, 4, SSF_CRC32_INITIAL), 4);
    memset(&w, 0, sizeof(w));
    w.vol = vol;
    w.at = _SSFFSRSectorAt(vol, vol->newest) + vol->pos;
    w.isGood = true;
    w.crc = SSF_CRC32_INITIAL;
#if SSF_FSR_ENABLE_ENCRYPTION == 1
    memset(&ctr, 0, sizeof(ctr));
    if (vol->encrypted)
    {
        /* The tag binds the payload to this place and this header, and is the counter's start */
        _SSFFSRAssociated((vol->newest * SSF_FSR_SECTOR_SIZE) + vol->pos, hdr, adBuf);
        ad.data = adBuf;
        ad.dataLen = sizeof(adBuf);
        SSFAESSIVTag(vol->sivKey, SSF_FSR_SIV_KEY_SIZE, &ad, 1, data, len, tag);
        SSFAESSIVCTRBegin(&ctr, vol->sivKey, SSF_FSR_SIV_KEY_SIZE, tag);
        ctrOpt = &ctr;
    }
#endif
    _SSFFSRWriterPut(&w, &hdr[0], 4, NULL, true);
    _SSFFSRWriterPut(&w, &hdr[4], 4, NULL, false);
    _SSFFSRWriterPut(&w, data, len, ctrOpt, true);
#if SSF_FSR_ENABLE_ENCRYPTION == 1
    if (vol->encrypted)
    {
        _SSFFSRWriterPut(&w, tag, sizeof(tag), NULL, true);
        SSFAESSIVCTRDeInit(&ctr);
    }
#endif
    _SSFFSRPut(crc, w.crc, sizeof(crc));
    _SSFFSRWriterPut(&w, crc, sizeof(crc), NULL, false);
    _SSFFSRWriterFlush(&w);
    return w.isGood;
}

/* --------------------------------------------------------------------------------------------- */
/* Adds a record to the log, in a new sector if it must: OK or DEVICE.                           */
/* --------------------------------------------------------------------------------------------- */
static SSFFSROutcome_t _SSFFSRAdd(SSFFSRVol_t *vol, uint8_t type, uint8_t client,
                                  const uint8_t *data, uint16_t len)
{
    uint32_t size;

    SSF_REQUIRE((vol != NULL) && (data != NULL));

    size = SSF_FSR_RECORD_SIZE((uint32_t)len,
                               vol->encrypted ? SSF_FSR_ENC_TAIL_SIZE : SSF_FSR_PLAIN_TAIL_SIZE);
    /* Does the record not go into the newest sector? */
    if ((vol->isClosed || (size > (SSF_FSR_SECTOR_SIZE - vol->pos))) &&
        (_SSFFSROpen(vol) == false)) return SSF_FSR_OUTCOME_DEVICE;
    /* Did a program fail? Then the sector takes no more: what is there now is not known */
    if (_SSFFSRWriteRecord(vol, type, client, data, len) == false)
    {
        vol->isClosed = true;
        return SSF_FSR_OUTCOME_DEVICE;
    }
    vol->pos += size;
    return SSF_FSR_OUTCOME_OK;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if the region now holds an empty log, else false with the reason.                */
/* --------------------------------------------------------------------------------------------- */
bool SSFFSRFormat(void *ctxOpt, uint16_t sectorCount, const uint8_t *keyOpt, size_t keyLen,
                  const uint8_t *saltOpt, SSFFSROutcome_t *outcomeOutOpt)
{
    SSFFSRVol_t vol;
    SSFFSRWriter_t w;
    uint8_t hdr[SSF_FSR_HEADER_SIZE];
    uint16_t i;
    bool isGood = true;

    SSF_REQUIRE(_SSFFSRIsKeyValid(keyOpt, keyLen));
    SSF_REQUIRE((keyOpt == NULL) == (saltOpt == NULL));
    _SSFFSRRequireGeometry(ctxOpt, sectorCount);

    memset(&vol, 0, sizeof(vol));
    vol.ctx = ctxOpt;
    vol.sectorCount = sectorCount;
    vol.encrypted = (keyOpt != NULL);
#if SSF_FSR_ENABLE_ENCRYPTION == 1
    if (keyOpt != NULL)
    {
        memcpy(vol.salt, saltOpt, sizeof(vol.salt));
        _SSFFSRDeriveKeys(&vol, keyOpt, vol.kcv);
    }
#endif
    /* Every sector in rising order, then the one header: no new header lies next to old sectors */
    for (i = 0; (i < sectorCount) && isGood; i++)
    { isGood = SSF_FSR_PORT_ERASE(ctxOpt, (uint32_t)i * (uint32_t)SSF_FSR_SECTOR_SIZE); }
    if (isGood)
    {
        _SSFFSRHeaderEncode(&vol, 0, hdr);
        memset(&w, 0, sizeof(w));
        w.vol = &vol;
        w.isGood = true;
        _SSFFSRWriterPut(&w, hdr, sizeof(hdr), NULL, false);
        _SSFFSRWriterFlush(&w);
        isGood = w.isGood;
    }
    _SSFFSRClearVol(&vol);
    SSF_FSR_WIPE_STACK(keyOpt != NULL);
    return _SSFFSRResult(outcomeOutOpt, isGood ? SSF_FSR_OUTCOME_OK : SSF_FSR_OUTCOME_DEVICE);
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if the volume was mounted, else false with the reason in *outcomeOutOpt.         */
/* --------------------------------------------------------------------------------------------- */
bool SSFFSRMount(SSFFSRVol_t *vol, void *ctxOpt, uint16_t sectorCount, const uint8_t *keyOpt,
                 size_t keyLen, SSFFSROutcome_t *outcomeOutOpt)
{
    SSFFSROutcome_t outcome;

    SSF_REQUIRE(vol != NULL);
    SSF_REQUIRE(vol->magic != SSF_FSR_INIT_MAGIC);
    SSF_REQUIRE(_SSFFSRIsKeyValid(keyOpt, keyLen));
    _SSFFSRRequireGeometry(ctxOpt, sectorCount);

    /* Mount reads only */
    memset(vol, 0, sizeof(SSFFSRVol_t));
    vol->ctx = ctxOpt;
    vol->sectorCount = sectorCount;
    outcome = _SSFFSRFind(vol, keyOpt);
    SSF_FSR_WIPE_STACK(keyOpt != NULL);
    /* Did Mount fail? Then no key material is left behind */
    if (outcome != SSF_FSR_OUTCOME_OK)
    {
        _SSFFSRClearVol(vol);
        return _SSFFSRResult(outcomeOutOpt, outcome);
    }
    SSF_FSR_THREAD_SYNC_INIT(vol);
    vol->magic = SSF_FSR_INIT_MAGIC;
    return _SSFFSRResult(outcomeOutOpt, SSF_FSR_OUTCOME_OK);
}

/* --------------------------------------------------------------------------------------------- */
/* Unmounts the volume: zeroes its struct, keys included. Nothing is written.                    */
/* --------------------------------------------------------------------------------------------- */
void SSFFSRUnmount(SSFFSRVol_t *vol)
{
    SSF_REQUIRE(vol != NULL);
    SSF_REQUIRE(vol->magic == SSF_FSR_INIT_MAGIC);

    /* No other call may overlap Unmount: the lock is not held here */
    SSF_FSR_THREAD_SYNC_DEINIT(vol);
    _SSFFSRClearVol(vol);
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if the record is in the log, else false with DEVICE.                             */
/* --------------------------------------------------------------------------------------------- */
bool SSFFSRAppend(SSFFSRVol_t *vol, const uint8_t *data, size_t dataLen,
                  SSFFSROutcome_t *outcomeOutOpt)
{
    SSFFSROutcome_t outcome;

    SSF_REQUIRE(vol != NULL);
    SSF_REQUIRE(vol->magic == SSF_FSR_INIT_MAGIC);
    SSF_REQUIRE(data != NULL);
    SSF_REQUIRE((dataLen >= 1u) && (dataLen <= SSF_FSR_MAX_RECORD));

    SSF_FSR_THREAD_SYNC_ACQUIRE(vol);
    outcome = _SSFFSRAdd(vol, SSF_FSR_REC_TYPE_DATA, 0, data, (uint16_t)dataLen);
    SSF_FSR_WIPE_STACK(vol->encrypted);
    SSF_FSR_THREAD_SYNC_RELEASE(vol);
    return _SSFFSRResult(outcomeOutOpt, outcome);
}

/* --------------------------------------------------------------------------------------------- */
/* Reports where the log starts and ends.                                                        */
/* --------------------------------------------------------------------------------------------- */
void SSFFSRStat(SSFFSRVol_t *vol, SSFFSRStat_t *statOut)
{
    SSF_REQUIRE(vol != NULL);
    SSF_REQUIRE(vol->magic == SSF_FSR_INIT_MAGIC);
    SSF_REQUIRE(statOut != NULL);

    SSF_FSR_THREAD_SYNC_ACQUIRE(vol);
    memset(statOut, 0, sizeof(SSFFSRStat_t));
    statOut->startOffset = SSF_FSR_FIRST(vol->oldest);
    statOut->endOffset = _SSFFSREnd(vol);
    statOut->sectorCount = vol->sectorCount;
    statOut->encrypted = vol->encrypted;
    SSF_FSR_THREAD_SYNC_RELEASE(vol);
}

/* --------------------------------------------------------------------------------------------- */
/* Starts a reader at the oldest record, the end of the log or a client's cursor. No flash use.  */
/* --------------------------------------------------------------------------------------------- */
void SSFFSRReaderInit(SSFFSRVol_t *vol, SSFFSRReader_t *reader, SSFFSRFrom_t from,
                      uint8_t consumer)
{
    SSF_REQUIRE(vol != NULL);
    SSF_REQUIRE(vol->magic == SSF_FSR_INIT_MAGIC);
    SSF_REQUIRE(reader != NULL);
    SSF_REQUIRE((from > SSF_FSR_FROM_MIN) && (from < SSF_FSR_FROM_MAX));
    SSF_REQUIRE((from != SSF_FSR_FROM_SERVICE) || (consumer < SSF_FSR_MAX_CONSUMERS));

    SSF_FSR_THREAD_SYNC_ACQUIRE(vol);
    memset(reader, 0, sizeof(SSFFSRReader_t));
    reader->vol = vol;
    reader->isPlaced = (from != SSF_FSR_FROM_SERVICE);
    if (from == SSF_FSR_FROM_OLDEST) reader->offset = SSF_FSR_FIRST(vol->oldest);
    else if (from == SSF_FSR_FROM_END) reader->offset = _SSFFSREnd(vol);
    else reader->offset = vol->cursor[consumer];
    reader->magic = SSF_FSR_READER_MAGIC;
    SSF_FSR_THREAD_SYNC_RELEASE(vol);
}

/* --------------------------------------------------------------------------------------------- */
/* Moves a reader whose place in sector seq is not known to the first record at or above it.     */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSRPlace(const SSFFSRVol_t *vol, SSFFSRReader_t *reader, uint64_t seq)
{
    SSFFSRRec_t rec;
    uint32_t target;
    uint32_t pos = SSF_FSR_HEADER_SIZE;

    SSF_REQUIRE((vol != NULL) && (reader != NULL));

    target = (uint32_t)(reader->offset % SSF_FSR_SECTOR_SIZE);
    while ((pos < target) && (_SSFFSRRecHead(vol, seq, pos, &rec) == SSF_FSR_STEP_WHOLE))
    { pos += rec.size; }
    /* Do the records end below the place? Then the reader goes on after this sector */
    if (pos < target) reader->offset = _SSFFSRAfter(vol, seq);
    else reader->offset = (seq * SSF_FSR_SECTOR_SIZE) + pos;
    reader->isPlaced = true;
}

/* --------------------------------------------------------------------------------------------- */
/* Reads the reader's next data record (RR10); the outcome says what was found.                  */
/* --------------------------------------------------------------------------------------------- */
static SSFFSROutcome_t _SSFFSRRead(const SSFFSRVol_t *vol, SSFFSRReader_t *reader,
                                   uint8_t *bufOut, size_t bufSize, size_t *recordLenOut)
{
    SSFFSRRec_t rec;
    SSFFSRStep_t step;
    uint64_t seq;
    uint32_t pos;

    SSF_REQUIRE((vol != NULL) && (reader != NULL) && (bufOut != NULL) && (recordLenOut != NULL));

    for (;;)
    {
        /* Is the reader before the log? Records were dropped unless the log still starts at 0 */
        if (reader->offset < SSF_FSR_FIRST(vol->oldest))
        {
            reader->offset = SSF_FSR_FIRST(vol->oldest);
            reader->isPlaced = true;
            if (vol->oldest > 0) return SSF_FSR_OUTCOME_LOST;
        }
        if (reader->offset >= _SSFFSREnd(vol)) return SSF_FSR_OUTCOME_END;
        seq = reader->offset / SSF_FSR_SECTOR_SIZE;
        pos = (uint32_t)(reader->offset % SSF_FSR_SECTOR_SIZE);
        /* Does the reader come into this sector, or to a place not known to start a record? */
        if ((pos <= SSF_FSR_HEADER_SIZE) || (reader->isPlaced == false))
        {
            /* Is the sector not in the log? */
            if (_SSFFSRIsSectorGood(vol, seq) == false)
            {
                reader->offset = _SSFFSRAfter(vol, seq);
                reader->isPlaced = true;
                return SSF_FSR_OUTCOME_LOST;
            }
            if (pos < SSF_FSR_HEADER_SIZE) reader->offset = SSF_FSR_FIRST(seq);
            if (reader->isPlaced == false)
            {
                _SSFFSRPlace(vol, reader, seq);
                continue;
            }
            pos = SSF_FSR_HEADER_SIZE;
        }
        step = _SSFFSRRecHead(vol, seq, pos, &rec);
        /* Do the records of this sector end here? */
        if (step != SSF_FSR_STEP_WHOLE)
        {
            reader->offset = _SSFFSRAfter(vol, seq);
            if (step == SSF_FSR_STEP_REST) return SSF_FSR_OUTCOME_CORRUPT;
            continue;
        }
        /* Is it a data record too long for the caller? The reader stays */
        if ((rec.type == SSF_FSR_REC_TYPE_DATA) && (rec.length > bufSize))
        {
            *recordLenOut = rec.length;
            return SSF_FSR_OUTCOME_BUF_TOO_SMALL;
        }
        step = SSF_FSR_STEP_WHOLE;
        if (rec.type == SSF_FSR_REC_TYPE_DATA)
        { step = _SSFFSRRecBody(vol, seq, pos, &rec, bufOut); }
        /* On to the next record; one that ends its sector leads to the next sector */
        reader->offset += rec.size;
        if ((reader->offset % SSF_FSR_SECTOR_SIZE) == 0)
        { reader->offset = _SSFFSRAfter(vol, seq); }
        /* A service record is passed without a word */
        if (rec.type != SSF_FSR_REC_TYPE_DATA) continue;
        if (step == SSF_FSR_STEP_BAD) return SSF_FSR_OUTCOME_CORRUPT;
        if (step == SSF_FSR_STEP_AUTH) return SSF_FSR_OUTCOME_AUTH_FAIL;
        *recordLenOut = rec.length;
        return SSF_FSR_OUTCOME_OK;
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if the next record was copied to bufOut, else false with the reason.             */
/* --------------------------------------------------------------------------------------------- */
bool SSFFSRReadRecord(SSFFSRVol_t *vol, SSFFSRReader_t *reader, uint8_t *bufOut, size_t bufSize,
                      size_t *recordLenOut, SSFFSROutcome_t *outcomeOutOpt)
{
    SSFFSROutcome_t outcome;

    SSF_REQUIRE(vol != NULL);
    SSF_REQUIRE(vol->magic == SSF_FSR_INIT_MAGIC);
    SSF_REQUIRE(reader != NULL);
    SSF_REQUIRE(reader->magic == SSF_FSR_READER_MAGIC);
    SSF_REQUIRE(reader->vol == vol);
    SSF_REQUIRE(bufOut != NULL);
    SSF_REQUIRE(recordLenOut != NULL);

    SSF_FSR_THREAD_SYNC_ACQUIRE(vol);
    *recordLenOut = 0;
    outcome = _SSFFSRRead(vol, reader, bufOut, bufSize, recordLenOut);
    SSF_FSR_WIPE_STACK(vol->encrypted);
    SSF_FSR_THREAD_SYNC_RELEASE(vol);
    return _SSFFSRResult(outcomeOutOpt, outcome);
}

/* --------------------------------------------------------------------------------------------- */
/* Returns the offset of the reader's next record: what SSFFSRService() takes.                   */
/* --------------------------------------------------------------------------------------------- */
uint64_t SSFFSRTell(const SSFFSRReader_t *reader)
{
    SSF_REQUIRE(reader != NULL);
    SSF_REQUIRE(reader->magic == SSF_FSR_READER_MAGIC);

    return reader->offset;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if the client's cursor is throughOffset or above, else false with DEVICE.        */
/* --------------------------------------------------------------------------------------------- */
bool SSFFSRService(SSFFSRVol_t *vol, uint8_t consumer, uint64_t throughOffset,
                   SSFFSROutcome_t *outcomeOutOpt)
{
    SSFFSROutcome_t outcome = SSF_FSR_OUTCOME_UNCHANGED;
    uint8_t svc[SSF_FSR_SERVICE_LEN];
    uint64_t end;

    SSF_REQUIRE(vol != NULL);
    SSF_REQUIRE(vol->magic == SSF_FSR_INIT_MAGIC);
    SSF_REQUIRE(consumer < SSF_FSR_MAX_CONSUMERS);
    /* Only an offset that SSFFSRTell() gave on this mount: none is past the end */
    SSF_FSR_THREAD_SYNC_ACQUIRE(vol);
    end = _SSFFSREnd(vol);
    SSF_FSR_THREAD_SYNC_RELEASE(vol);
    SSF_REQUIRE(throughOffset <= end);

    SSF_FSR_THREAD_SYNC_ACQUIRE(vol);
    /* Does it raise the cursor? A cursor never moves back (RR08) */
    if (throughOffset > vol->cursor[consumer])
    {
        _SSFFSRPut(svc, throughOffset, sizeof(svc));
        outcome = _SSFFSRAdd(vol, SSF_FSR_REC_TYPE_SERVICE, consumer, svc, sizeof(svc));
        if (outcome == SSF_FSR_OUTCOME_OK) vol->cursor[consumer] = throughOffset;
        SSF_FSR_WIPE_STACK(vol->encrypted);
    }
    SSF_FSR_THREAD_SYNC_RELEASE(vol);
    return _SSFFSRResult(outcomeOutOpt, outcome);
}

/* --------------------------------------------------------------------------------------------- */
/* Returns the client's service cursor.                                                          */
/* --------------------------------------------------------------------------------------------- */
uint64_t SSFFSRServiceTell(SSFFSRVol_t *vol, uint8_t consumer)
{
    uint64_t cursor;

    SSF_REQUIRE(vol != NULL);
    SSF_REQUIRE(vol->magic == SSF_FSR_INIT_MAGIC);
    SSF_REQUIRE(consumer < SSF_FSR_MAX_CONSUMERS);

    SSF_FSR_THREAD_SYNC_ACQUIRE(vol);
    cursor = vol->cursor[consumer];
    SSF_FSR_THREAD_SYNC_RELEASE(vol);
    return cursor;
}
