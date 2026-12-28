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
#if SSF_FSR_ENABLE_ENCRYPTION == 1
#include "ssfaesctr.h"
#include "ssfaescmac.h"
#include "ssfhkdf.h"
#include "ssfcrypt.h"
#endif /* SSF_FSR_ENABLE_ENCRYPTION */

#if SSF_FSR_ENABLE_STORAGE_SIM == 1
#include "ssffssim.h"
#define SSF_FSR_PORT_READ(ctx, offset, buf, len) SSFFSSimRead(ctx, offset, buf, len)
#define SSF_FSR_PORT_PROGRAM(ctx, offset, data, len) SSFFSSimProgram(ctx, offset, data, len)
#define SSF_FSR_PORT_ERASE_START(ctx, offset) SSFFSSimEraseStart(ctx, offset)
#define SSF_FSR_PORT_IS_BUSY(ctx) SSFFSSimIsBusy(ctx)
#endif /* SSF_FSR_ENABLE_STORAGE_SIM */
#if !defined(SSF_FSR_PORT_READ) || !defined(SSF_FSR_PORT_PROGRAM) || \
    !defined(SSF_FSR_PORT_ERASE_START) || !defined(SSF_FSR_PORT_IS_BUSY)
#error SSF_FSR_ENABLE_STORAGE_SIM is 0: define the four SSF_FSR_PORT_ macros.
#endif

/* --------------------------------------------------------------------------------------------- */
/* Defines                                                                                       */
/* --------------------------------------------------------------------------------------------- */
#define SSF_FSR_INIT_MAGIC (0x52534653ul)    /* 'SFSR' */
#define SSF_FSR_READER_MAGIC (0x44525346ul)  /* 'FSRD' */
#define SSF_FSR_HEADER_MAGIC (0x52534653ul)  /* 'S','F','S','R' on flash */
#define SSF_FSR_SECTOR_OFFSET(i) ((uint32_t)(i) * (uint32_t)SSF_FSR_SECTOR_SIZE)
#define SSF_FSR_OFFSET_NONE (0xffffffffffffffffull) /* lastOffset: no data record known */

/* --------------------------------------------------------------------------------------------- */
/* Module variables                                                                              */
/* --------------------------------------------------------------------------------------------- */
#if SSF_CONFIG_FSR_UNIT_TEST == 1
void (*_ssffsrCtrTestHook)(const uint8_t *ctrBlock, uint32_t offset, uint32_t len) = NULL;
#endif /* SSF_CONFIG_FSR_UNIT_TEST */

/* --------------------------------------------------------------------------------------------- */
/* Stores v at bufOut as 8 little-endian bytes.                                                  */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSRPutU64(uint8_t *bufOut, uint64_t v)
{
    SSF_PUTU32LE(&bufOut[0], (uint32_t)v);
    SSF_PUTU32LE(&bufOut[4], (uint32_t)(v >> 32));
}

/* --------------------------------------------------------------------------------------------- */
/* Returns the 8 little-endian bytes at p.                                                       */
/* --------------------------------------------------------------------------------------------- */
static uint64_t _SSFFSRGetU64(const uint8_t *p)
{
    return ((uint64_t)SSF_GETU32LE(&p[4]) << 32) | (uint64_t)SSF_GETU32LE(&p[0]);
}

/* --------------------------------------------------------------------------------------------- */
/* Stores v at bufOut as 2 little-endian bytes.                                                  */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSRPutU16(uint8_t *bufOut, uint16_t v)
{
    bufOut[0] = (uint8_t)v;
    bufOut[1] = (uint8_t)(v >> 8);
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
/* Returns the CRC of encoded header buf: its bytes before the CRC, then its tag, so a header    */
/* cut or decayed in its tag is no header (FSR-7).                                               */
/* --------------------------------------------------------------------------------------------- */
static uint32_t _SSFFSRHeaderCRC(const uint8_t *buf)
{
    uint32_t crc;

    SSF_REQUIRE(buf != NULL);

    crc = SSFCRC32(buf, SSF_FSR_HEADER_CRC_AT, SSF_CRC32_INITIAL);
    return SSFCRC32(&buf[SSF_FSR_HEADER_TAG_AT], SSF_FSR_TAG_SIZE, crc);
}

/* --------------------------------------------------------------------------------------------- */
/* Encodes hdr into the SSF_FSR_RECORD_AREA bytes of a sector header, zero padded after the CRC. */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSRHeaderEncode(const SSFFSRHeader_t *hdr, uint8_t *bufOut, size_t bufSize)
{
    uint8_t c;

    SSF_REQUIRE(hdr != NULL);
    SSF_REQUIRE(bufOut != NULL);
    SSF_REQUIRE(bufSize >= SSF_FSR_RECORD_AREA);

    memset(bufOut, 0, SSF_FSR_RECORD_AREA);
    SSF_PUTU32LE(&bufOut[0], SSF_FSR_HEADER_MAGIC);
    bufOut[4] = hdr->version;
    bufOut[5] = hdr->flags;
    bufOut[6] = hdr->programUnit;
    bufOut[7] = hdr->passed;
    SSF_PUTU32LE(&bufOut[8], hdr->sectorSize);
    _SSFFSRPutU16(&bufOut[12], hdr->sectorCount);
    _SSFFSRPutU16(&bufOut[14], hdr->sectorIndex);
    SSF_PUTU32LE(&bufOut[16], hdr->sequence);
    _SSFFSRPutU64(&bufOut[20], hdr->sectorStart);
    _SSFFSRPutU64(&bufOut[28], hdr->streamStart);
    for (c = 0; c < SSF_FSR_CURSOR_SLOTS; c++)
    {
        _SSFFSRPutU64(&bufOut[36u + (8u * c)], hdr->cursor[c]);
    }
    memcpy(&bufOut[68], hdr->kcv, SSF_FSR_KCV_SIZE);
    memcpy(&bufOut[76], hdr->salt, SSF_FSR_SALT_SIZE);
    _SSFFSRPutU64(&bufOut[92], hdr->nonce);
    SSF_PUTU32LE(&bufOut[SSF_FSR_HEADER_CRC_AT], _SSFFSRHeaderCRC(bufOut));
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if buf holds a sector header (magic, CRC good), decoded as stored into hdrOut.   */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFFSRHeaderDecode(const uint8_t *buf, size_t bufLen, SSFFSRHeader_t *hdrOut)
{
    uint8_t c;

    SSF_REQUIRE(buf != NULL);
    SSF_REQUIRE(bufLen >= SSF_FSR_HEADER_SIZE);
    SSF_REQUIRE(hdrOut != NULL);

    memset(hdrOut, 0, sizeof(SSFFSRHeader_t));
    if (SSF_GETU32LE(&buf[0]) != SSF_FSR_HEADER_MAGIC) return false;
    if (SSF_GETU32LE(&buf[SSF_FSR_HEADER_CRC_AT]) != _SSFFSRHeaderCRC(buf)) return false;
    hdrOut->version = buf[4];
    hdrOut->flags = buf[5];
    hdrOut->programUnit = buf[6];
    hdrOut->passed = buf[7];
    hdrOut->sectorSize = SSF_GETU32LE(&buf[8]);
    hdrOut->sectorCount = _SSFFSRGetU16(&buf[12]);
    hdrOut->sectorIndex = _SSFFSRGetU16(&buf[14]);
    hdrOut->sequence = SSF_GETU32LE(&buf[16]);
    hdrOut->sectorStart = _SSFFSRGetU64(&buf[20]);
    hdrOut->streamStart = _SSFFSRGetU64(&buf[28]);
    for (c = 0; c < SSF_FSR_CURSOR_SLOTS; c++)
    {
        hdrOut->cursor[c] = _SSFFSRGetU64(&buf[36u + (8u * c)]);
    }
    memcpy(hdrOut->kcv, &buf[68], SSF_FSR_KCV_SIZE);
    memcpy(hdrOut->salt, &buf[76], SSF_FSR_SALT_SIZE);
    hdrOut->nonce = _SSFFSRGetU64(&buf[92]);
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if rec is a record header the decoder accepts.                                   */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFFSRIsRecHdrValid(const SSFFSRRecHdr_t *rec)
{
    SSF_REQUIRE(rec != NULL);

    /* Is it a data record? */
    if (rec->type == SSF_FSR_REC_TYPE_DATA)
    {
        /* Yes, no consumer and any length: a build with a larger SSF_FSR_MAX_RECORD may have */
        /* written it (F6-01). Callers check that the record fits its sector                  */
        return (rec->length > 0) && (rec->consumer == 0);
    }
    /* Is it a service record? */
    if (rec->type == SSF_FSR_REC_TYPE_SERVICE)
    {
        /* Yes, a fixed length and a consumer with a cursor slot */
        return (rec->length == SSF_FSR_SERVICE_LEN) && (rec->consumer < SSF_FSR_CURSOR_SLOTS);
    }
    return false;
}

/* --------------------------------------------------------------------------------------------- */
/* Encodes rec into the SSF_FSR_REC_HDR_SIZE bytes of a record header.                           */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSRRecHdrEncode(const SSFFSRRecHdr_t *rec, uint8_t *bufOut, size_t bufSize)
{
    SSF_REQUIRE(rec != NULL);
    SSF_REQUIRE(_SSFFSRIsRecHdrValid(rec));
    SSF_REQUIRE(bufOut != NULL);
    SSF_REQUIRE(bufSize >= SSF_FSR_REC_HDR_SIZE);

    _SSFFSRPutU16(&bufOut[0], rec->length);
    bufOut[2] = rec->type;
    bufOut[3] = rec->consumer;
    SSF_PUTU32LE(&bufOut[4], SSFCRC32(bufOut, 4u, SSF_CRC32_INITIAL));
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if buf holds a valid record header (CRC, type, length, consumer) into recOut.    */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFFSRRecHdrDecode(const uint8_t *buf, size_t bufLen, SSFFSRRecHdr_t *recOut)
{
    SSF_REQUIRE(buf != NULL);
    SSF_REQUIRE(bufLen >= SSF_FSR_REC_HDR_SIZE);
    SSF_REQUIRE(recOut != NULL);

    memset(recOut, 0, sizeof(SSFFSRRecHdr_t));
    if (SSF_GETU32LE(&buf[4]) != SSFCRC32(buf, 4u, SSF_CRC32_INITIAL)) return false;
    recOut->length = _SSFFSRGetU16(&buf[0]);
    recOut->type = buf[2];
    recOut->consumer = buf[3];
    if (_SSFFSRIsRecHdrValid(recOut)) return true;
    memset(recOut, 0, sizeof(SSFFSRRecHdr_t));
    return false;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if the len bytes at offset read back equal to data. A chunk that fails to read   */
/* or reads different is read once more: one bad read is not a bad program (LR14).               */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFFSRIsProgrammed(void *ctx, uint32_t offset, const uint8_t *data, size_t len)
{
    uint8_t work[SSF_FSR_WORK_BUF_SIZE];
    size_t done;
    size_t chunk;
    uint8_t tries;

    SSF_REQUIRE(data != NULL);
    SSF_REQUIRE(len > 0);

    for (done = 0; done < len; done += chunk)
    {
        chunk = SSF_MIN(len - done, sizeof(work));
        for (tries = 0; tries < 2u; tries++)
        {
            if (SSF_FSR_PORT_READ(ctx, offset + (uint32_t)done, work, chunk) &&
                (memcmp(work, &data[done], chunk) == 0)) break;
        }
        if (tries == 2u) return false;
    }
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if len bytes of data were programmed at offset and read back equal.              */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFFSRProgramVerify(void *ctx, uint32_t offset, const uint8_t *data, size_t len)
{
    SSF_REQUIRE(data != NULL);
    SSF_REQUIRE((len > 0) && ((len % SSF_FSR_PROGRAM_UNIT) == 0));

    return SSF_FSR_PORT_PROGRAM(ctx, offset, data, len) &&
           _SSFFSRIsProgrammed(ctx, offset, data, len);
}

/* --------------------------------------------------------------------------------------------- */
/* Zeroes the dead stack below the caller, where the cipher and hash calls it made ran: the      */
/* compiler spills key words there that no wipe in the source names (FS-38). Not inlined, so its */
/* buffer takes the place of those calls' frames.                                                */
/* --------------------------------------------------------------------------------------------- */
#if (SSF_FSR_ENABLE_ENCRYPTION == 1) && (SSF_FSR_STACK_WIPE_SIZE > 0u)
static SSF_NOINLINE void _SSFFSRWipeStack(void)
{
    uint8_t buf[SSF_FSR_STACK_WIPE_SIZE];

    SSFCryptSecureZero(buf, sizeof(buf));
}
#define SSF_FSR_WIPE_STACK(isKeyed) do { if (isKeyed) _SSFFSRWipeStack(); } while (0)
#else
#define SSF_FSR_WIPE_STACK(isKeyed)
#endif

/* --------------------------------------------------------------------------------------------- */
/* Returns true if any sector header reads, whatever it holds: the flash answers.                */
/* --------------------------------------------------------------------------------------------- */
static SSF_NOINLINE bool _SSFFSRIsAnswering(void *ctx, uint16_t n)
{
    uint8_t buf[SSF_FSR_HEADER_SIZE];
    uint16_t i;

    SSF_REQUIRE(n > 0);

    for (i = 0; i < n; i++)
    { if (SSF_FSR_PORT_READ(ctx, SSF_FSR_SECTOR_OFFSET(i), buf, sizeof(buf))) return true; }
    return false;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if the len bytes of data are on flash at offset, or if the flash does not answer, */
/* so that nothing tells. A place that does not read while the flash answers is damaged: not on  */
/* flash.                                                                                        */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFFSRMayBeProgrammed(void *ctx, uint16_t n, uint32_t offset, const uint8_t *data,
                                   size_t len)
{
    SSF_REQUIRE(data != NULL);
    SSF_REQUIRE(len > 0);

    if (_SSFFSRIsProgrammed(ctx, offset, data, len)) return true;
    /* Is the flash silent? If it answers now, it may have been so just before: look again */
    if (_SSFFSRIsAnswering(ctx, n) == false) return true;
    return _SSFFSRIsProgrammed(ctx, offset, data, len);
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if len bytes at offset were read into buf. In volOpt's Mount, a failed read is   */
/* made again once the flash is seen to answer, so a failure is the unit's; if the flash does    */
/* not answer, the guard notes it for Mount (FS-34).                                             */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFFSRRead(SSFFSRVol_t *volOpt, void *ctx, uint32_t offset, uint8_t *buf, size_t len)
{
    SSF_REQUIRE(buf != NULL);
    SSF_REQUIRE(len > 0);

    /* Was the flash seen not to answer? Nothing more is asked of it */
    if ((volOpt != NULL) && (volOpt->readGuard == SSF_FSR_GUARD_SILENT)) return false;
    if (SSF_FSR_PORT_READ(ctx, offset, buf, len)) return true;
    if ((volOpt == NULL) || (volOpt->readGuard != SSF_FSR_GUARD_ON)) return false;
    /* Does the flash answer? */
    if (_SSFFSRIsAnswering(ctx, volOpt->sectorCount))
    { return SSF_FSR_PORT_READ(ctx, offset, buf, len); }
    volOpt->readGuard = SSF_FSR_GUARD_SILENT;
    return false;
}

/* --------------------------------------------------------------------------------------------- */
/* Reads len bytes at offset into buf, retrying once; returns false only if both reads fail.     */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFFSRReadAgain(SSFFSRVol_t *volOpt, void *ctx, uint32_t offset, uint8_t *buf,
                             size_t len)
{
    SSF_REQUIRE(buf != NULL);
    SSF_REQUIRE(len > 0);

    return _SSFFSRRead(volOpt, ctx, offset, buf, len) ||
           _SSFFSRRead(volOpt, ctx, offset, buf, len);
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if len bytes at offset read back erased.                                         */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFFSRIsBlank(SSFFSRVol_t *volOpt, void *ctx, uint32_t offset, uint32_t len)
{
    uint8_t work[SSF_FSR_WORK_BUF_SIZE];
    uint32_t done;
    size_t chunk;

    SSF_REQUIRE(((uint64_t)offset + len) <= 0xfffffffful);

    for (done = 0; done < len; done += (uint32_t)chunk)
    {
        chunk = SSF_MIN((size_t)(len - done), sizeof(work));
        if (_SSFFSRReadAgain(volOpt, ctx, offset + done, work, chunk) == false) return false;
        if (_SSFFSRIsErased(work, chunk) == false) return false;
    }
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if len bytes at offset read back erased in two of up to three reads: where Mount */
/* closes the head on flash that is not blank, one wrong read must not decide either way; in a   */
/* full ring a head closed early drops the oldest sector at the next Append (A6-05).             */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFFSRIsBlankVoted(SSFFSRVol_t *vol, uint32_t offset, uint32_t len)
{
    bool isBlank;

    SSF_REQUIRE(vol != NULL);

    isBlank = _SSFFSRIsBlank(vol, vol->ctx, offset, len);
    if (_SSFFSRIsBlank(vol, vol->ctx, offset, len) != isBlank)
    { isBlank = _SSFFSRIsBlank(vol, vol->ctx, offset, len); }
    return isBlank;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if sector i was erased and reads back fully erased.                              */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFFSREraseVerify(void *ctx, uint16_t i)
{
    SSF_REQUIRE(((uint64_t)SSF_FSR_SECTOR_OFFSET(i) + SSF_FSR_SECTOR_SIZE) <= 0xfffffffful);

    if (SSF_FSR_PORT_ERASE_START(ctx, SSF_FSR_SECTOR_OFFSET(i)) == false) return false;
    return _SSFFSRIsBlank(NULL, ctx, SSF_FSR_SECTOR_OFFSET(i), SSF_FSR_SECTOR_SIZE);
}

#if SSF_FSR_ENABLE_ENCRYPTION == 1
/* --------------------------------------------------------------------------------------------- */
/* Writes to tagOut the AES-CMAC under hdrKey of the encoded header buf's bytes before the CRC.  */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSRHeaderTag(const uint8_t *hdrKey, const uint8_t *buf,
                             uint8_t tagOut[SSF_FSR_TAG_SIZE])
{
    SSFAESCMACContext_t cmac;

    SSF_REQUIRE((hdrKey != NULL) && (buf != NULL) && (tagOut != NULL));

    memset(&cmac, 0, sizeof(cmac));   /* Begin reads the magic: never an indeterminate one */
    SSFAESCMACBegin(&cmac, hdrKey, SSF_FSR_KEY_SIZE);
    SSFAESCMACUpdate(&cmac, buf, SSF_FSR_HEADER_CRC_AT);
    SSFAESCMACEnd(&cmac, tagOut, SSF_FSR_TAG_SIZE);
}

/* --------------------------------------------------------------------------------------------- */
/* Writes the tag under hdrKey into encoded header buf and redoes its CRC, which covers the tag. */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSRHeaderSetTag(const uint8_t *hdrKey, uint8_t *buf)
{
    SSF_REQUIRE((hdrKey != NULL) && (buf != NULL));

    _SSFFSRHeaderTag(hdrKey, buf, &buf[SSF_FSR_HEADER_TAG_AT]);
    SSF_PUTU32LE(&buf[SSF_FSR_HEADER_CRC_AT], _SSFFSRHeaderCRC(buf));
}
#endif /* SSF_FSR_ENABLE_ENCRYPTION */

/* --------------------------------------------------------------------------------------------- */
/* Returns true if header buf is trusted: no volume, unencrypted, or its tag verifies.           */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFFSRIsHeaderAuthentic(const SSFFSRVol_t *volOpt, const uint8_t *buf)
{
    SSF_REQUIRE(buf != NULL);

#if SSF_FSR_ENABLE_ENCRYPTION == 1
    /* Is the header on an encrypted volume? */
    if ((volOpt != NULL) && volOpt->encrypted)
    {
        /* Yes, trust it only if its tag verifies under the header key */
        uint8_t tag[SSF_FSR_TAG_SIZE];
        bool isGood;

        _SSFFSRHeaderTag(volOpt->hdrKey, buf, tag);
        isGood = SSFCryptCTMemEq(tag, &buf[SSF_FSR_HEADER_TAG_AT], SSF_FSR_TAG_SIZE);
        /* The expected tag is wiped: after a failed check it is the altered header's tag */
        SSFCryptSecureZero(tag, sizeof(tag));
        return isGood;
    }
#else
    (void)volOpt;
#endif /* SSF_FSR_ENABLE_ENCRYPTION */
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if sector i's header decodes and authenticates; *isFailOutOpt: the read failed.  */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFFSRReadHeaderOrFail(SSFFSRVol_t *volOpt, void *ctx, uint16_t i,
                                    SSFFSRHeader_t *hdrOut, uint8_t *rawOutOpt,
                                    bool *isFailOutOpt)
{
    uint8_t raw[SSF_FSR_HEADER_SIZE];
    uint8_t *buf = (rawOutOpt != NULL) ? rawOutOpt : raw;
    bool isRead;

    SSF_REQUIRE(hdrOut != NULL);

    isRead = _SSFFSRRead(volOpt, ctx, SSF_FSR_SECTOR_OFFSET(i), buf, SSF_FSR_HEADER_SIZE);
    if (isFailOutOpt != NULL) *isFailOutOpt = (isRead == false);
    if ((isRead == false) || (_SSFFSRHeaderDecode(buf, SSF_FSR_HEADER_SIZE, hdrOut) == false))
    {
        memset(hdrOut, 0, sizeof(SSFFSRHeader_t));
        return false;
    }
    if (_SSFFSRIsHeaderAuthentic(volOpt, buf) == false)
    {
        memset(hdrOut, 0, sizeof(SSFFSRHeader_t));
        return false;
    }
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* As _SSFFSRReadHeaderOrFail, but a header that fails or does not decode is read again: one bad */
/* read is not damage (FSR-9). *isFailOutOpt: both reads failed.                                 */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFFSRReadHeader(SSFFSRVol_t *volOpt, void *ctx, uint16_t i,
                              SSFFSRHeader_t *hdrOut, uint8_t *rawOutOpt, bool *isFailOutOpt)
{
    bool isFail;
    bool isFailAgain = false;
    bool isOk;

    SSF_REQUIRE(hdrOut != NULL);

    isOk = _SSFFSRReadHeaderOrFail(volOpt, ctx, i, hdrOut, rawOutOpt, &isFail);
    /* A unit that never reads back must not stop Mount */
    if (isOk == false)
    { isOk = _SSFFSRReadHeaderOrFail(volOpt, ctx, i, hdrOut, rawOutOpt, &isFailAgain); }
    if (isFailOutOpt != NULL) *isFailOutOpt = isFail && isFailAgain;
    return isOk;
}

#if SSF_FSR_ENABLE_ENCRYPTION == 1
/* --------------------------------------------------------------------------------------------- */
/* Derives the optional subkeys and the key check value from key and salt with HKDF-SHA256.      */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSRDeriveKeys(const uint8_t *key, const uint8_t *salt, uint8_t *encKeyOutOpt,
                              uint8_t *macKeyOutOpt, uint8_t *hdrKeyOutOpt, uint8_t *kcvOut)
{
    static const uint8_t encInfo[] = "ssffsr v1 enc";
    static const uint8_t macInfo[] = "ssffsr v1 mac";
    static const uint8_t hdrInfo[] = "ssffsr v1 hdr";
    static const uint8_t kcvInfo[] = "ssffsr v1 kcv";

    SSF_REQUIRE((key != NULL) && (salt != NULL) && (kcvOut != NULL));

    if (encKeyOutOpt != NULL)
    {
        SSF_ASSERT(SSFHKDF(SSF_HMAC_HASH_SHA256, salt, SSF_FSR_SALT_SIZE, key, SSF_FSR_KEY_SIZE,
                           encInfo, sizeof(encInfo) - 1u, encKeyOutOpt, SSF_FSR_KEY_SIZE));
    }
    if (macKeyOutOpt != NULL)
    {
        SSF_ASSERT(SSFHKDF(SSF_HMAC_HASH_SHA256, salt, SSF_FSR_SALT_SIZE, key, SSF_FSR_KEY_SIZE,
                           macInfo, sizeof(macInfo) - 1u, macKeyOutOpt, SSF_FSR_KEY_SIZE));
    }
    if (hdrKeyOutOpt != NULL)
    {
        SSF_ASSERT(SSFHKDF(SSF_HMAC_HASH_SHA256, salt, SSF_FSR_SALT_SIZE, key, SSF_FSR_KEY_SIZE,
                           hdrInfo, sizeof(hdrInfo) - 1u, hdrKeyOutOpt, SSF_FSR_KEY_SIZE));
    }
    SSF_ASSERT(SSFHKDF(SSF_HMAC_HASH_SHA256, salt, SSF_FSR_SALT_SIZE, key, SSF_FSR_KEY_SIZE,
                       kcvInfo, sizeof(kcvInfo) - 1u, kcvOut, SSF_FSR_KCV_SIZE));
}

/* --------------------------------------------------------------------------------------------- */
/* Fills block with a record's first counter block: sequence || position || record nonce, BE.    */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSRCtrBlock(uint32_t seq, uint64_t recNonce, uint32_t pos,
                            uint8_t block[SSF_AESCTR_BLOCK_SIZE])
{
    SSF_PUTU32BE(&block[0], seq);
    SSF_PUTU32BE(&block[4], pos);
    SSF_PUTU32BE(&block[8], (uint32_t)(recNonce >> 32));
    SSF_PUTU32BE(&block[12], (uint32_t)recNonce);
}

/* --------------------------------------------------------------------------------------------- */
/* Starts ctrOut on the record at pos of the sector with sequence seq, record nonce recNonce.    */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSRCtrBegin(const SSFFSRVol_t *vol, SSFAESCTRContext_t *ctrOut, uint32_t seq,
                            uint64_t recNonce, uint32_t pos)
{
    uint8_t block[SSF_AESCTR_BLOCK_SIZE];

    SSF_REQUIRE((vol != NULL) && (ctrOut != NULL));

    _SSFFSRCtrBlock(seq, recNonce, pos, block);
    memset(ctrOut, 0, sizeof(*ctrOut));   /* Begin reads the magic: never an indeterminate one */
    SSFAESCTRBegin(ctrOut, vol->encKey, SSF_FSR_KEY_SIZE, block);
}

/* --------------------------------------------------------------------------------------------- */
/* Starts cmacOut on a record's tag: sequence, offset, sector and record nonces, record header.  */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSRTagBegin(const SSFFSRVol_t *vol, SSFAESCMACContext_t *cmacOut, uint32_t seq,
                            uint64_t nonce, uint64_t offset, uint64_t recNonce,
                            const uint8_t *recHdr)
{
    uint8_t prefix[28];

    SSF_REQUIRE((vol != NULL) && (cmacOut != NULL) && (recHdr != NULL));

    SSF_PUTU32LE(&prefix[0], seq);
    _SSFFSRPutU64(&prefix[4], offset);
    _SSFFSRPutU64(&prefix[12], nonce);
    _SSFFSRPutU64(&prefix[20], recNonce);
    memset(cmacOut, 0, sizeof(*cmacOut));   /* Begin reads the magic: never an indeterminate one */
    SSFAESCMACBegin(cmacOut, vol->macKey, SSF_FSR_KEY_SIZE);
    SSFAESCMACUpdate(cmacOut, prefix, sizeof(prefix));
    SSFAESCMACUpdate(cmacOut, recHdr, SSF_FSR_REC_HDR_SIZE);
}

/* --------------------------------------------------------------------------------------------- */
/* Decrypts in place len bytes of the record at pos of the sector with sequence seq.             */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSRDecrypt(const SSFFSRVol_t *vol, uint32_t seq, uint64_t recNonce, uint32_t pos,
                           uint8_t *bufInOut, size_t len)
{
    SSFAESCTRContext_t ctr;

    SSF_REQUIRE(vol != NULL);
    SSF_REQUIRE((bufInOut != NULL) || (len == 0));

    _SSFFSRCtrBegin(vol, &ctr, seq, recNonce, pos);
    SSFAESCTRCrypt(&ctr, bufInOut, bufInOut, len);
    SSFAESCTRDeInit(&ctr);
}
#endif /* SSF_FSR_ENABLE_ENCRYPTION */

/* --------------------------------------------------------------------------------------------- */
/* Returns the size of the check stored after each record's payload on vol.                      */
/* --------------------------------------------------------------------------------------------- */
static uint32_t _SSFFSRCheckSize(const SSFFSRVol_t *vol)
{
    SSF_REQUIRE(vol != NULL);

    return vol->encrypted ? SSF_FSR_ENC_CHECK_SIZE : SSF_FSR_REC_CRC_SIZE;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if hdr is a version-1 header of this build's geometry for sector i of n.         */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFFSRIsHeaderOurs(const SSFFSRHeader_t *hdr, uint16_t i, uint16_t n)
{
    SSF_REQUIRE(hdr != NULL);

    return (hdr->version == SSF_FSR_FORMAT_VERSION) &&
           ((hdr->flags &
             (uint8_t)((~(SSF_FSR_HEADER_FLAG_ENCRYPTED | SSF_FSR_HEADER_FLAG_SKIP)) & 0xFFu)) ==
            0) &&
           (hdr->programUnit == SSF_FSR_PROGRAM_UNIT) &&
           (hdr->sectorSize == SSF_FSR_SECTOR_SIZE) && (hdr->sectorCount == n) &&
           (hdr->sectorIndex == i) && (hdr->passed <= (n - 2u));
}

/* --------------------------------------------------------------------------------------------- */
/* Returns the sequence of the sector before sequence seq with skip flag isSkip; 0 if none. Each */
/* sector passed over took one, so a header that landed there is older than the one after it.    */
/* --------------------------------------------------------------------------------------------- */
static uint32_t _SSFFSRPrevSequence(uint32_t seq, bool isSkip, uint8_t passed)
{
    uint32_t step = (isSkip ? 2u : 1u) + passed;

    return (seq > step) ? (seq - step) : 0;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns the sequence of the sector before the one with header hdr; 0 if none.                 */
/* --------------------------------------------------------------------------------------------- */
static uint32_t _SSFFSRPrevOf(const SSFFSRHeader_t *hdr)
{
    SSF_REQUIRE(hdr != NULL);

    return _SSFFSRPrevSequence(hdr->sequence, (hdr->flags & SSF_FSR_HEADER_FLAG_SKIP) != 0,
                               hdr->passed);
}

/* --------------------------------------------------------------------------------------------- */
/* Returns the sector before sector i of n, passed bad ones lying between.                       */
/* --------------------------------------------------------------------------------------------- */
static uint16_t _SSFFSRPrevSector(uint16_t i, uint8_t passed, uint16_t n)
{
    SSF_REQUIRE((i < n) && (passed < n));

    return (uint16_t)((((uint32_t)i + n) - 1u - passed) % n);
}

/* --------------------------------------------------------------------------------------------- */
/* Copies the payload bytes of a chunk read at record byte done into payloadOutOpt, if given.    */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSRKeepPayload(uint8_t *payloadOutOpt, uint32_t done, const uint8_t *chunkBuf,
                               size_t chunk)
{
    size_t i;

    SSF_REQUIRE(chunkBuf != NULL);

    if (payloadOutOpt == NULL) return;
    for (i = 0; i < chunk; i++)
    {
        /* Is the byte past the record header? */
        if ((done + i) >= SSF_FSR_REC_HDR_SIZE)
        { payloadOutOpt[(done + i) - SSF_FSR_REC_HDR_SIZE] = chunkBuf[i]; }
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if a record's CRC or tag, read once, is good; copies out the checked, decrypted  */
/* payload.                                                                                      */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFFSRCheckRecord(SSFFSRVol_t *vol, uint16_t i, uint32_t seq, uint64_t nonce,
                               uint64_t start, uint32_t pos, const SSFFSRRecHdr_t *rec,
                               uint8_t *payloadOutOpt)
{
    uint8_t work[SSF_FSR_WORK_BUF_SIZE];
    uint8_t stored[SSF_FSR_REC_HDR_SIZE + SSF_FSR_MAX_CHECK_SIZE];  /* Any work buffer size */
    uint32_t offset;
    uint32_t len;
    uint32_t done;
    uint32_t crc = SSF_CRC32_INITIAL;
    size_t chunk;

    SSF_REQUIRE(vol != NULL);
    SSF_REQUIRE(rec != NULL);

    offset = SSF_FSR_SECTOR_OFFSET(i) + pos;
    len = SSF_FSR_REC_HDR_SIZE + rec->length;
#if SSF_FSR_ENABLE_ENCRYPTION == 1
    /* Is the volume encrypted? */
    if (vol->encrypted)
    {
        /* Yes, the tag binds sector sequence and nonce, record offset and the record's own nonce */
        SSFAESCMACContext_t cmac;
        uint8_t tag[SSF_FSR_TAG_SIZE];
        uint64_t recNonce;
        bool isGood;

        if ((_SSFFSRReadAgain(vol, vol->ctx, offset, stored, SSF_FSR_REC_HDR_SIZE) == false) ||
            (_SSFFSRReadAgain(vol, vol->ctx, offset + len, &stored[SSF_FSR_REC_HDR_SIZE],
                              SSF_FSR_ENC_CHECK_SIZE) == false))
        { return false; }
        recNonce = _SSFFSRGetU64(&stored[SSF_FSR_REC_HDR_SIZE + SSF_FSR_TAG_SIZE]);
        _SSFFSRTagBegin(vol, &cmac, seq, nonce, start + (pos - SSF_FSR_RECORD_AREA), recNonce,
                        stored);
        for (done = SSF_FSR_REC_HDR_SIZE; done < len; done += (uint32_t)chunk)
        {
            chunk = SSF_MIN((size_t)(len - done), sizeof(work));
            if (_SSFFSRReadAgain(vol, vol->ctx, offset + done, work, chunk) == false)
            {
                SSFAESCMACDeInit(&cmac);
                return false;
            }
            SSFAESCMACUpdate(&cmac, work, chunk);
            _SSFFSRKeepPayload(payloadOutOpt, done, work, chunk);
        }
        SSFAESCMACEnd(&cmac, tag, sizeof(tag));
        isGood = SSFCryptCTMemEq(&stored[SSF_FSR_REC_HDR_SIZE], tag, SSF_FSR_TAG_SIZE);
        SSFCryptSecureZero(tag, sizeof(tag));
        /* Is the record good and its payload wanted? */
        if (isGood && (payloadOutOpt != NULL))
        { _SSFFSRDecrypt(vol, seq, recNonce, pos, payloadOutOpt, rec->length); }
        return isGood;
    }
#endif /* SSF_FSR_ENABLE_ENCRYPTION */

    /* CRC-32 over the record header and the payload, then compare with the stored check */
    for (done = 0; done < len; done += (uint32_t)chunk)
    {
        chunk = SSF_MIN((size_t)(len - done), sizeof(work));
        if (_SSFFSRReadAgain(vol, vol->ctx, offset + done, work, chunk) == false) return false;
        crc = SSFCRC32(work, (uint32_t)chunk, crc);
        _SSFFSRKeepPayload(payloadOutOpt, done, work, chunk);
    }
    if (_SSFFSRReadAgain(vol, vol->ctx, offset + len, stored, SSF_FSR_REC_CRC_SIZE) == false)
    { return false; }
    return SSF_GETU32LE(stored) == crc;
}

/* --------------------------------------------------------------------------------------------- */
/* As _SSFFSRCheckRecord, but a bad record is read again: one bad read is not damage (FSR-9).    */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFFSRIsRecordGood(SSFFSRVol_t *vol, uint16_t i, uint32_t seq, uint64_t nonce,
                                uint64_t start, uint32_t pos, const SSFFSRRecHdr_t *rec,
                                uint8_t *payloadOutOpt)
{
    SSF_REQUIRE(vol != NULL);

    return _SSFFSRCheckRecord(vol, i, seq, nonce, start, pos, rec, payloadOutOpt) ||
           _SSFFSRCheckRecord(vol, i, seq, nonce, start, pos, rec, payloadOutOpt);
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if the record header at offset decodes into recOut, read again if it does not    */
/* (FSR-9). *isErasedOutOpt: its first read gave erased flash, or its next two did (A6-05).      */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFFSRReadRecHdr(SSFFSRVol_t *vol, uint32_t offset, SSFFSRRecHdr_t *recOut,
                              bool *isErasedOutOpt)
{
    uint8_t buf[SSF_FSR_REC_HDR_SIZE];
    bool isErased;

    SSF_REQUIRE(vol != NULL);
    SSF_REQUIRE(recOut != NULL);

    if (isErasedOutOpt != NULL) *isErasedOutOpt = false;
    if (_SSFFSRReadAgain(vol, vol->ctx, offset, buf, sizeof(buf)) == false) return false;
    if (_SSFFSRRecHdrDecode(buf, sizeof(buf), recOut)) return true;
    isErased = _SSFFSRIsErased(buf, sizeof(buf));
    if (isErasedOutOpt != NULL) *isErasedOutOpt = isErased;
    if (isErased || (_SSFFSRReadAgain(vol, vol->ctx, offset, buf, sizeof(buf)) == false))
    { return false; }
    if (_SSFFSRRecHdrDecode(buf, sizeof(buf), recOut)) return true;
    /* Erased only on the second read is no end: the weak bits of a tear can read so once. On */
    /* the third too it is one: the first read was the wrong one (A6-05)                       */
    if (_SSFFSRIsErased(buf, sizeof(buf)) && (isErasedOutOpt != NULL) &&
        _SSFFSRReadAgain(vol, vol->ctx, offset, buf, sizeof(buf)))
    { *isErasedOutOpt = _SSFFSRIsErased(buf, sizeof(buf)); }
    return false;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns the size of the first program of a record with length payload bytes, or of the first  */
/* programs when the work buffer is shorter than the record header: they hold its header.        */
/* --------------------------------------------------------------------------------------------- */
static uint32_t _SSFFSRFirstProgram(const SSFFSRVol_t *vol, uint16_t length)
{
    SSF_REQUIRE(vol != NULL);

    /* Was the header programmed alone, the payload straight from the caller's buffer? */
    if ((vol->encrypted == false) && ((SSF_FSR_REC_HDR_SIZE % SSF_FSR_PROGRAM_UNIT) == 0) &&
        (length >= SSF_FSR_PROGRAM_UNIT)) return SSF_FSR_REC_HDR_SIZE;
    return ((SSF_FSR_REC_HDR_SIZE + SSF_FSR_WORK_BUF_SIZE - 1u) / SSF_FSR_WORK_BUF_SIZE) *
           SSF_FSR_WORK_BUF_SIZE;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if the head's bad last record, at pos, has bytes past its first program: each    */
/* program is verified before the next, so its header landed whole and its size can be trusted.  */
/* Else the header may have weak bits, which could hide records written after it (F9-03): one    */
/* wrong read must not keep the head open (C6-02).                                               */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFFSRIsHeaderWhole(SSFFSRVol_t *vol, uint32_t pos, const SSFFSRRecHdr_t *rec)
{
    uint32_t size;
    uint32_t first;

    SSF_REQUIRE(vol != NULL);
    SSF_REQUIRE(rec != NULL);

    size = SSF_FSR_RECORD_SIZE((uint32_t)rec->length, _SSFFSRCheckSize(vol));
    first = _SSFFSRFirstProgram(vol, rec->length);
    return (size > first) &&
           (_SSFFSRIsBlankVoted(vol, SSF_FSR_SECTOR_OFFSET(vol->head) + pos + first,
                                size - first) == false);
}

/* --------------------------------------------------------------------------------------------- */
/* Returns the position of the newest data record before the torn one at pos in sector i, 0 if   */
/* none. Bad ones right before it were torn too, by cuts of the Appends before (F9-03): passed   */
/* over. start: the sector's logical start.                                                      */
/* --------------------------------------------------------------------------------------------- */
static uint32_t _SSFFSRDataBeforeTorn(SSFFSRVol_t *vol, uint16_t i, uint32_t seq, uint64_t nonce,
                                      uint64_t start, uint32_t pos)
{
    SSFFSRRecHdr_t rec;
    SSFFSRRecHdr_t dataRec;
    uint32_t dataPos;
    uint32_t dataEnd;
    uint32_t p;

    SSF_REQUIRE(vol != NULL);
    SSF_REQUIRE((pos >= SSF_FSR_RECORD_AREA) && (pos < SSF_FSR_SECTOR_SIZE));

    for (;;)
    {
        dataPos = 0;
        dataEnd = 0;
        memset(&dataRec, 0, sizeof(dataRec));
        for (p = SSF_FSR_RECORD_AREA; p < pos;)
        {
            if (_SSFFSRReadRecHdr(vol, SSF_FSR_SECTOR_OFFSET(i) + p, &rec, NULL) == false) break;
            /* Is it a data record? */
            if (rec.type == SSF_FSR_REC_TYPE_DATA)
            {
                /* Yes, it is the newest so far */
                dataPos = p;
                memcpy(&dataRec, &rec, sizeof(dataRec));
            }
            p += SSF_FSR_RECORD_SIZE((uint32_t)rec.length, _SSFFSRCheckSize(vol));
            if (rec.type == SSF_FSR_REC_TYPE_DATA) dataEnd = p;
        }
        if ((dataPos == 0) || (dataEnd != pos) ||
            _SSFFSRIsRecordGood(vol, i, seq, nonce, start, dataPos, &dataRec, NULL))
        { return dataPos; }
        pos = dataPos;
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Walks the head's records to set headPos, isHeadClosed, lastOffset and the service cursors.    */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSRScanHead(SSFFSRVol_t *vol)
{
    uint8_t payload[SSF_FSR_SERVICE_LEN];
    SSFFSRRecHdr_t rec;
    SSFFSRRecHdr_t next;
    uint32_t base;
    uint32_t pos = SSF_FSR_RECORD_AREA;
    uint32_t lastPos = 0;
    uint32_t dataPos = 0;              /* Newest data record, 0 if none */
    uint32_t size;
    uint64_t through;
    bool isErased;
    bool isLast = false;
    bool isLastGood = false;
    bool isTorn = false;

    SSF_REQUIRE(vol != NULL);

    base = SSF_FSR_SECTOR_OFFSET(vol->head);
    memset(&rec, 0, sizeof(rec));
    vol->isLastTorn = false;
    while ((SSF_FSR_SECTOR_SIZE - pos) >= SSF_FSR_REC_HDR_SIZE)
    {
        /* Erased header: the end; anything else must be a record that fits the sector */
        if (_SSFFSRReadRecHdr(vol, base + pos, &next, &isErased) == false)
        { isTorn = (isErased == false); break; }
        /* rec stays the last record's: one that does not fit must not lend it a length (A6-03) */
        size = SSF_FSR_RECORD_SIZE((uint32_t)next.length, _SSFFSRCheckSize(vol));
        if (size > (SSF_FSR_SECTOR_SIZE - pos)) { isTorn = true; break; }
        rec = next;
        isLast = true;
        lastPos = pos;
        isLastGood = false;
        /* Is it a data record? */
        if (rec.type == SSF_FSR_REC_TYPE_DATA)
        {
            /* Yes, it is the newest so far */
            dataPos = pos;
        }

        /* Is it a service record? */
        if (rec.type == SSF_FSR_REC_TYPE_SERVICE)
        {
            /* Yes, check and decode it from one read; the header decode fixed its length */
            isLastGood = _SSFFSRIsRecordGood(vol, vol->head, vol->headSequence, vol->headNonce,
                                             vol->headStart, pos, &rec, payload);
            /* Is it good? */
            if (isLastGood)
            {
                /* Yes, it raises its consumer's cursor, never lowers it */
                through = _SSFFSRGetU64(payload);
                if (through > vol->serviceCursor[rec.consumer])
                { vol->serviceCursor[rec.consumer] = through; }
            }
        }
        pos += size;
    }

    /* Is there a last record? A cut inside its program leaves its check bad */
    if (isLast)
    {
        /* Yes, is it data? */
        if (rec.type == SSF_FSR_REC_TYPE_DATA)
        {
            /* Yes, check it; a service record was checked in the walk */
            isLastGood = _SSFFSRIsRecordGood(vol, vol->head, vol->headSequence, vol->headNonce,
                                             vol->headStart, lastPos, &rec, NULL);
        }
        /* Is it bad data: torn, or decayed? */
        vol->isLastTorn = (isLastGood == false) && (dataPos == lastPos);
        if (vol->isLastTorn)
        {
            /* Yes, it is not the newest data record */
            dataPos = _SSFFSRDataBeforeTorn(vol, vol->head, vol->headSequence, vol->headNonce,
                                            vol->headStart, lastPos);
        }
        /* Is it bad, the walk ended cleanly after it, and may its header be torn too? */
        if ((isTorn == false) && (isLastGood == false) &&
            (_SSFFSRIsHeaderWhole(vol, lastPos, &rec) == false))
        {
            /* Yes, the head ends before it; else after it, and stays open (F9-03) */
            isTorn = true;
            pos = lastPos;
        }
    }

    /* Is anything after the last record not blank? A torn program can leave its header erased. */
    /* Two of up to three reads decide: one wrong read of a tear's last bit would reopen the    */
    /* head and program its units again (FS-41), and one of a blank tail would close the head,  */
    /* which in a full ring drops the oldest sector at the next Append (A6-05)                  */
    if ((isTorn == false) &&
        (_SSFFSRIsBlankVoted(vol, base + pos, SSF_FSR_SECTOR_SIZE - pos) == false))
    { isTorn = true; }
    vol->headPos = pos;
    vol->isHeadClosed = isTorn;
    vol->isHeadTorn = isTorn;

    /* Is there no data record in the head? Then none: the end can move without one */
    if (dataPos == 0) vol->lastOffset = SSF_FSR_OFFSET_NONE;
    else vol->lastOffset = vol->headStart + (dataPos - SSF_FSR_RECORD_AREA);
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if the sector after i has no valid header but a header region not erased.        */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFFSRIsLostAfter(SSFFSRVol_t *volOpt, void *ctx, uint16_t i, uint16_t n)
{
    SSFFSRHeader_t h;
    uint16_t j;

    SSF_REQUIRE(n >= SSF_FSR_MIN_SECTORS);
    SSF_REQUIRE(i < n);

    j = (uint16_t)((i + 1u) % n);
    return (_SSFFSRReadHeader(volOpt, ctx, j, &h, NULL, NULL) == false) &&
           (_SSFFSRIsBlank(volOpt, ctx, SSF_FSR_SECTOR_OFFSET(j), SSF_FSR_HEADER_SIZE) == false);
}

/* --------------------------------------------------------------------------------------------- */
/* A window: its oldest sector, that sector's sequence, the sector count and the start offset.   */
/* --------------------------------------------------------------------------------------------- */
typedef struct
{
    uint64_t startOffset;
    uint32_t oldestSequence;
    uint16_t oldest;
    uint16_t count;
} SSFFSRWindow_t;

/* --------------------------------------------------------------------------------------------- */
/* Sets winOut to the window that ends at sector i and reaches back at most maxBack sectors, bad */
/* ones passed over included.                                                                    */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSRWalkWindow(SSFFSRVol_t *vol, uint16_t i, uint32_t seq, uint32_t expect,
                              uint8_t passed, uint64_t sectorStart, uint64_t streamStart,
                              uint16_t maxBack, SSFFSRWindow_t *winOut)
{
    SSFFSRHeader_t h;
    uint32_t back;
    uint8_t flags;
    uint16_t n;
    uint16_t j;

    SSF_REQUIRE(vol != NULL);
    SSF_REQUIRE(winOut != NULL);

    n = vol->sectorCount;
    flags = vol->encrypted ? SSF_FSR_HEADER_FLAG_ENCRYPTED : 0;
    winOut->oldest = i;
    winOut->oldestSequence = seq;
    winOut->count = 1;
    winOut->startOffset = sectorStart;
    for (back = 1u + passed; (back <= maxBack) && (expect != 0); back += 1u + h.passed)
    {
        j = _SSFFSRPrevSector(winOut->oldest, passed, n);
        /* Does sector j not continue the ring (header, sequence, start, key and salt)? */
        if ((_SSFFSRReadHeader(vol, vol->ctx, j, &h, NULL, NULL) == false) ||
            (_SSFFSRIsHeaderOurs(&h, j, n) == false) ||
            ((h.flags & SSF_FSR_HEADER_FLAG_ENCRYPTED) != flags) ||
            (h.sequence != expect) || (h.sectorStart < streamStart) ||
            (h.sectorStart > winOut->startOffset) || /* Equal: an empty, closed sector */
            ((winOut->startOffset - h.sectorStart) > (SSF_FSR_SECTOR_SIZE - SSF_FSR_RECORD_AREA)) ||
            (memcmp(h.kcv, vol->kcv, SSF_FSR_KCV_SIZE) != 0) ||
            (memcmp(h.salt, vol->salt, SSF_FSR_SALT_SIZE) != 0)) break;
        winOut->oldest = j;
        winOut->oldestSequence = h.sequence;
        winOut->count++;
        winOut->startOffset = h.sectorStart;
        expect = _SSFFSRPrevOf(&h);
        passed = h.passed;
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Sets vol's window (oldest, oldestSequence, windowCount, startOffset) from win.                */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSRSetWindow(SSFFSRVol_t *vol, const SSFFSRWindow_t *win)
{
    SSF_REQUIRE(vol != NULL);
    SSF_REQUIRE(win != NULL);

    vol->oldest = win->oldest;
    vol->oldestSequence = win->oldestSequence;
    vol->windowCount = win->count;
    vol->startOffset = win->startOffset;
}

/* --------------------------------------------------------------------------------------------- */
/* Reads window sector i's header into hdrOut; returns true if ours with sequence seq.           */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFFSRReadWindowHeader(SSFFSRVol_t *vol, uint16_t i, uint32_t seq,
                                    SSFFSRHeader_t *hdrOut)
{
    SSF_REQUIRE(vol != NULL);
    SSF_REQUIRE(hdrOut != NULL);

    return _SSFFSRReadHeader(vol, vol->ctx, i, hdrOut, NULL, NULL) &&
           _SSFFSRIsHeaderOurs(hdrOut, i, vol->sectorCount) && (hdrOut->sequence == seq);
}

/* --------------------------------------------------------------------------------------------- */
/* With no data record in the head, sets lastOffset to the newest one in older window sectors.   */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSRFindLastData(SSFFSRVol_t *vol)
{
    SSFFSRHeader_t hdr;
    SSFFSRRecHdr_t rec;
    SSFFSRRecHdr_t dataRec;
    uint64_t bound;
    uint64_t offset;
    uint32_t expect;
    uint32_t pos;
    uint32_t dataPos;
    uint32_t size;
    uint16_t k;
    uint16_t j;
    uint8_t passed;
    bool isFound = false;
    bool isLastData;

    SSF_REQUIRE(vol != NULL);

    bound = vol->headStart;
    j = vol->head;
    passed = vol->headPassed;
    expect = _SSFFSRPrevSequence(vol->headSequence, vol->isHeadSkip, passed);
    for (k = 1; (k < vol->windowCount) && (isFound == false); k++)
    {
        j = _SSFFSRPrevSector(j, passed, vol->sectorCount);
        if (_SSFFSRReadWindowHeader(vol, j, expect, &hdr) == false) return;
        offset = hdr.sectorStart;
        pos = SSF_FSR_RECORD_AREA;
        dataPos = 0;
        isLastData = false;
        memset(&dataRec, 0, sizeof(dataRec));
        while ((offset < bound) && (pos <= (SSF_FSR_SECTOR_SIZE - SSF_FSR_REC_HDR_SIZE)))
        {
            if (_SSFFSRReadRecHdr(vol, SSF_FSR_SECTOR_OFFSET(j) + pos, &rec, NULL) == false) break;
            size = SSF_FSR_RECORD_SIZE((uint32_t)rec.length, _SSFFSRCheckSize(vol));
            /* Does the record run past the bound or the sector end? */
            if ((size > (bound - offset)) || (size > (SSF_FSR_SECTOR_SIZE - pos))) break;
            isLastData = (rec.type == SSF_FSR_REC_TYPE_DATA);
            /* Is it a data record? */
            if (isLastData)
            {
                /* Yes, it is the newest so far */
                dataPos = pos;
                memcpy(&dataRec, &rec, sizeof(dataRec));
            }
            offset += size;
            pos += size;
        }

        /* Is the last record reached a data record whose check is bad (torn by a cut)? */
        if (isLastData &&
            (_SSFFSRIsRecordGood(vol, j, hdr.sequence, hdr.nonce, hdr.sectorStart, dataPos,
                                 &dataRec, NULL) == false))
        {
            /* Yes, the data record before it counts */
            dataPos = _SSFFSRDataBeforeTorn(vol, j, hdr.sequence, hdr.nonce, hdr.sectorStart,
                                            dataPos);
        }
        isFound = (dataPos != 0);
        if (isFound) vol->lastOffset = hdr.sectorStart + (dataPos - SSF_FSR_RECORD_AREA);
        bound = hdr.sectorStart;
        expect = _SSFFSRPrevOf(&hdr);
        passed = hdr.passed;
    }
}

#if SSF_FSR_ENABLE_ENCRYPTION == 1
/* --------------------------------------------------------------------------------------------- */
/* Returns true if header h (raw) can be the head under keyOpt: encrypted, its KCV and tag good. */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFFSRIsHeadCandidate(SSFFSRVol_t *vol, const uint8_t *keyOpt,
                                   const SSFFSRHeader_t *h, const uint8_t *raw,
                                   bool *isDerivedInOut)
{
    uint8_t tag[SSF_FSR_TAG_SIZE];
    bool isGood;

    SSF_REQUIRE((vol != NULL) && (h != NULL) && (raw != NULL) && (isDerivedInOut != NULL));

    /* Is there no key? */
    if (keyOpt == NULL) return true;
    /* Is the header unencrypted? */
    if ((h->flags & SSF_FSR_HEADER_FLAG_ENCRYPTED) == 0) return false;
    /* Are this header's salt's keys not derived into vol yet? */
    if ((*isDerivedInOut == false) || (memcmp(vol->salt, h->salt, SSF_FSR_SALT_SIZE) != 0))
    {
        /* Yes, derive them once per salt */
        memcpy(vol->salt, h->salt, SSF_FSR_SALT_SIZE);
        _SSFFSRDeriveKeys(keyOpt, vol->salt, NULL, NULL, vol->hdrKey, vol->kcv);
        *isDerivedInOut = true;
    }
    if (SSFCryptCTMemEq(vol->kcv, h->kcv, SSF_FSR_KCV_SIZE) == false) return false;
    _SSFFSRHeaderTag(vol->hdrKey, raw, tag);
    isGood = SSFCryptCTMemEq(tag, &raw[SSF_FSR_HEADER_TAG_AT], SSF_FSR_TAG_SIZE);
    SSFCryptSecureZero(tag, sizeof(tag));
    return isGood;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if header h is not one key formatted: unencrypted, or its KCV differs under key. */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFFSRIsOtherKey(const uint8_t *key, const SSFFSRHeader_t *h)
{
    uint8_t kcv[SSF_FSR_KCV_SIZE];

    SSF_REQUIRE((key != NULL) && (h != NULL));

    /* Is the header unencrypted? */
    if ((h->flags & SSF_FSR_HEADER_FLAG_ENCRYPTED) == 0) return true;
    _SSFFSRDeriveKeys(key, h->salt, NULL, NULL, NULL, kcv);
    return SSFCryptCTMemEq(kcv, h->kcv, SSF_FSR_KCV_SIZE) == false;
}
#endif /* SSF_FSR_ENABLE_ENCRYPTION */

static uint64_t _SSFFSRBoundaryAtOrBefore(SSFFSRVol_t *vol, uint64_t offset);

/* --------------------------------------------------------------------------------------------- */
/* Returns true if sector i, whose header does not read good, may hold one newer than the head,  */
/* cut in its program: bits not programmed read 1, so its sequence and start read no lower than  */
/* written. An older header would need decay in both.                                            */
/* --------------------------------------------------------------------------------------------- */
static SSF_NOINLINE bool _SSFFSRMayBeNewer(SSFFSRVol_t *vol, uint16_t i)
{
    uint8_t raw[SSF_FSR_HEADER_SIZE];

    SSF_REQUIRE(vol != NULL);
    SSF_REQUIRE(i < vol->sectorCount);

    return _SSFFSRReadAgain(vol, vol->ctx, SSF_FSR_SECTOR_OFFSET(i), raw, sizeof(raw)) &&
           (_SSFFSRIsErased(raw, sizeof(raw)) == false) &&
           ((SSF_GETU32LE(&raw[0]) & SSF_FSR_HEADER_MAGIC) == SSF_FSR_HEADER_MAGIC) &&
           (SSF_GETU32LE(&raw[16]) > vol->headSequence) &&
           (_SSFFSRGetU64(&raw[20]) >= vol->headStart);
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if a header after the head is newer than it, so the scan misread it. If a newer  */
/* head was cut or decayed instead, closes the head. h is work space.                            */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFFSRMountIsMisread(SSFFSRVol_t *vol, SSFFSRHeader_t *h)
{
    uint16_t j;
    uint16_t k;

    SSF_REQUIRE((vol != NULL) && (h != NULL));

    /* A header after the head that reads ours and newer than it was misread by the scan: one */
    /* silent bad read must not make the next open erase the true head (FSR-6)                */
    j = (uint16_t)((vol->head + 1u) % vol->sectorCount);
    /* Does the header after the head read good? */
    if (_SSFFSRReadHeader(vol, vol->ctx, j, h, NULL, NULL))
    {
        return _SSFFSRIsHeaderOurs(h, j, vol->sectorCount) &&
               (h->sequence > vol->headSequence);
    }
    /* No, is the header after it newer than the head, or may a cut one be there? Its open     */
    /* passed a bad sector over, which may read blank. The next open skips a sequence, so its  */
    /* header is not the older one, and comes first if the head is closed                      */
    k = (uint16_t)((j + 1u) % vol->sectorCount);
    if (_SSFFSRReadHeader(vol, vol->ctx, k, h, NULL, NULL))
    {
        /* Is it newer? If not it is the oldest one */
        if (_SSFFSRIsHeaderOurs(h, k, vol->sectorCount) && (h->sequence > vol->headSequence))
        {
            vol->isSkipNext = true;
            return true;
        }
    }
    else if (_SSFFSRMayBeNewer(vol, k))
    {
        vol->isSkipNext = true;
        vol->isHeadClosed = true;
        return false;
    }
    /* No, is sector j written with no header? Two of three reads decide (A6-05) */
    if (_SSFFSRIsBlankVoted(vol, SSF_FSR_SECTOR_OFFSET(j), SSF_FSR_HEADER_SIZE) == false)
    {
        /* Yes, a newer head decayed: the next open skips its sequence and the head is closed */
        /* so that open comes first                                                           */
        vol->isSkipNext = true;
        vol->isHeadClosed = true;
    }
    return false;
}

/* --------------------------------------------------------------------------------------------- */
/* Rebuilds vol's ring from flash: head, window and head sector. Writes nothing. *isMisreadOut:  */
/* a header after the head now reads newer than it, or the head's own no longer reads good, so   */
/* one of the scan's reads was wrong.                                                            */
/* --------------------------------------------------------------------------------------------- */
static SSFFSROutcome_t _SSFFSRMountScan(SSFFSRVol_t *vol, const uint8_t *keyOpt,
                                        bool *isMisreadOut)
{
    SSFFSRHeader_t hdr;
    SSFFSRHeader_t h;
    SSFFSRWindow_t win;
    uint8_t raw[SSF_FSR_HEADER_SIZE];
    uint16_t n;
    uint16_t i;
    bool isAny = false;
    bool isAnyDecoded = false;
#if SSF_FSR_ENABLE_ENCRYPTION == 1
    uint32_t newestSequence = 0;
    uint16_t newest = 0;
    bool isDerived = false;
#endif /* SSF_FSR_ENABLE_ENCRYPTION */

    SSF_REQUIRE(vol != NULL);
    SSF_REQUIRE(isMisreadOut != NULL);

    *isMisreadOut = false;
    /* The head is the newest decodable header; with a key, the newest that authenticates */
    n = vol->sectorCount;
    memset(&hdr, 0, sizeof(hdr));
    for (i = 0; i < n; i++)
    {
        /* Does header i decode? */
        if (_SSFFSRReadHeader(vol, vol->ctx, i, &h, raw, NULL))
        {
#if SSF_FSR_ENABLE_ENCRYPTION == 1
            /* Is it the newest decodable header so far? */
            if ((isAnyDecoded == false) || (h.sequence > newestSequence))
            {
                newestSequence = h.sequence;
                newest = i;
            }
#endif /* SSF_FSR_ENABLE_ENCRYPTION */
            /* Is it the newest so far that can be the head? */
            isAnyDecoded = true;
            if (((isAny == false) || (h.sequence > hdr.sequence))
#if SSF_FSR_ENABLE_ENCRYPTION == 1
                && _SSFFSRIsHeadCandidate(vol, keyOpt, &h, raw, &isDerived)
#endif /* SSF_FSR_ENABLE_ENCRYPTION */
               )
            {
                /* Yes, it is the head so far */
                memcpy(&hdr, &h, sizeof(hdr));
                vol->head = i;
                isAny = true;
            }
        }
    }
    if (isAnyDecoded == false) return SSF_FSR_OUTCOME_NOT_FORMATTED;
    if (isAny == false) return SSF_FSR_OUTCOME_KEY;   /* Headers, none authentic under the key */
#if SSF_FSR_ENABLE_ENCRYPTION == 1
    /* Is a header newer than the head another volume's (no key, or another)? Only a torn or */
    /* altered header of this key's volume is passed over: mounting an older one would erase */
    /* the newer volume's head at the next write                                             */
    if ((keyOpt != NULL) && (newestSequence > hdr.sequence) &&
        _SSFFSRReadHeader(vol, vol->ctx, newest, &h, NULL, NULL) &&
        _SSFFSRIsOtherKey(keyOpt, &h))
    { return SSF_FSR_OUTCOME_KEY; }
#endif /* SSF_FSR_ENABLE_ENCRYPTION */
    if (_SSFFSRIsHeaderOurs(&hdr, vol->head, n) == false) return SSF_FSR_OUTCOME_MISMATCH;

    /* Are the head's offsets ones no open writes: past the stream start, or too near 2^64? */
    if ((hdr.streamStart > hdr.sectorStart) ||
        (hdr.sectorStart > (0xffffffffffffffffull - SSF_FSR_SECTOR_SIZE)))
    { return SSF_FSR_OUTCOME_MISMATCH; }
    /* Does the head's encryption differ from whether a key was given? */
    if (((hdr.flags & SSF_FSR_HEADER_FLAG_ENCRYPTED) != 0) != (keyOpt != NULL))
    { return SSF_FSR_OUTCOME_KEY; }
#if SSF_FSR_ENABLE_ENCRYPTION == 1
    /* Was a key given? */
    if (keyOpt != NULL)
    {
        /* Yes, the head's salt gives the subkeys; every header read from here must authenticate */
        memcpy(vol->salt, hdr.salt, SSF_FSR_SALT_SIZE);
        _SSFFSRDeriveKeys(keyOpt, vol->salt, vol->encKey, vol->macKey, vol->hdrKey, vol->kcv);
        vol->encrypted = true;
    }
#endif /* SSF_FSR_ENABLE_ENCRYPTION */
    vol->headSequence = hdr.sequence;
    vol->headNonce = hdr.nonce;
    vol->isHeadSkip = ((hdr.flags & SSF_FSR_HEADER_FLAG_SKIP) != 0);
    vol->headPassed = hdr.passed;
    vol->headStart = hdr.sectorStart;
    vol->streamStart = hdr.streamStart;
    memcpy(vol->serviceCursor, hdr.cursor, sizeof(vol->serviceCursor));

    /* The window back from the head */
    _SSFFSRWalkWindow(vol, vol->head, vol->headSequence, _SSFFSRPrevOf(&hdr), vol->headPassed,
                      vol->headStart, vol->streamStart, (uint16_t)(vol->sectorCount - 2u), &win);
    _SSFFSRSetWindow(vol, &win);

    /* Head sector: end, torn tail, service records */
    _SSFFSRScanHead(vol);
    vol->endOffset = vol->headStart + (vol->headPos - SSF_FSR_RECORD_AREA);
    /* Is there no data record in the head? */
    if (vol->lastOffset == SSF_FSR_OFFSET_NONE) _SSFFSRFindLastData(vol);
    vol->spareState = SSF_FSR_SPARE_NOT_BLANK;

    /* A cursor past the end or inside a record came from bad flash: lower it to a boundary */
    for (i = 0; i < SSF_FSR_CURSOR_SLOTS; i++)
    {
        if (vol->serviceCursor[i] > vol->endOffset) vol->serviceCursor[i] = vol->endOffset;
        vol->serviceCursor[i] = _SSFFSRBoundaryAtOrBefore(vol, vol->serviceCursor[i]);
    }

    /* Or the scan's one good read of the head's header was the wrong one: a cut left it a bit */
    /* short. Records appended after it would be gone at the next Mount (C6-15)                 */
    *isMisreadOut = _SSFFSRMountIsMisread(vol, &h) ||
                    (_SSFFSRReadHeaderOrFail(vol, vol->ctx, vol->head, &h, NULL, NULL) == false);
    return SSF_FSR_OUTCOME_OK;
}

/* Assembles a record into program-unit aligned, verified programs */
typedef struct
{
    void *ctx;
    uint16_t sectorCount;
    uint32_t offset;                   /* Flash offset of the next program */
    uint32_t checkEnd;                 /* Flash offset after the record's check, before padding */
    bool isWhole;                      /* The record may read whole though a program failed */
    size_t wLen;                       /* Bytes waiting in w */
    uint8_t w[SSF_FSR_WORK_BUF_SIZE];
} SSFFSRRecWriter_t;

/* --------------------------------------------------------------------------------------------- */
/* Programs and verifies the bytes waiting in the writer; returns false on a device failure,     */
/* with isWhole set if the record may read whole all the same.                                   */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFFSRWriterFlush(SSFFSRRecWriter_t *wr)
{
    uint32_t end;

    SSF_REQUIRE(wr != NULL);
    SSF_REQUIRE((wr->wLen % SSF_FSR_PROGRAM_UNIT) == 0);

    if (wr->wLen == 0) return true;
    /* Did the program fail? */
    if (_SSFFSRProgramVerify(wr->ctx, wr->offset, wr->w, wr->wLen) == false)
    {
        /* Yes, the record may read whole all the same: if this program's bytes are on flash   */
        /* up to the end of the check (padding is not checked) and fewer bytes than a CRC-32   */
        /* are left to program after it, which may all be meant to read erased. If the flash   */
        /* does not answer it counts as whole: readers could get it once the flash answers     */
        end = wr->offset + (uint32_t)wr->wLen;
        wr->isWhole = ((end >= wr->checkEnd) ||
                       ((wr->checkEnd - end) < SSF_FSR_REC_CRC_SIZE)) &&
                      _SSFFSRMayBeProgrammed(wr->ctx, wr->sectorCount, wr->offset, wr->w,
                                              (size_t)(SSF_MIN(end, wr->checkEnd) -
                                                       wr->offset));
        return false;
    }
    wr->offset += (uint32_t)wr->wLen;
    wr->wLen = 0;
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Adds n bytes of src to the record; isDirect programs whole units straight from src.           */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFFSRWriterPut(SSFFSRRecWriter_t *wr, const uint8_t *src, size_t n, bool isDirect)
{
    size_t chunk;
    size_t partial;

    SSF_REQUIRE(wr != NULL);
    SSF_REQUIRE((src != NULL) || (n == 0));

    while (n > 0)
    {
        partial = wr->wLen % SSF_FSR_PROGRAM_UNIT;
        /* Can whole units go straight from the caller's buffer? */
        if (isDirect && (partial == 0) && (n >= SSF_FSR_PROGRAM_UNIT))
        {
            /* Yes, flush what waits, then program them */
            if (_SSFFSRWriterFlush(wr) == false) return false;
            chunk = n - (n % SSF_FSR_PROGRAM_UNIT);
            /* If it fails the record cannot read whole: its CRC-32 is still to program */
            if (_SSFFSRProgramVerify(wr->ctx, wr->offset, src, chunk) == false) return false;
            wr->offset += (uint32_t)chunk;
        }
        else
        {
            /* No, into the work buffer (a direct run resumes once it ends on a unit boundary) */
            chunk = SSF_MIN(n, sizeof(wr->w) - wr->wLen);
            memcpy(&wr->w[wr->wLen], src, chunk);
            wr->wLen += chunk;
            if ((wr->wLen == sizeof(wr->w)) && (_SSFFSRWriterFlush(wr) == false)) return false;
        }
        src += chunk;
        n -= chunk;
    }
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Adds the encrypted payload, its tag and its nonce to the record; false on a device failure.   */
/* --------------------------------------------------------------------------------------------- */
#if SSF_FSR_ENABLE_ENCRYPTION == 1
static bool _SSFFSRPutEncrypted(SSFFSRVol_t *vol, SSFFSRRecWriter_t *wr, const uint8_t *hdr,
                                const uint8_t *data, size_t len)
{
    SSFAESCTRContext_t ctr;
    SSFAESCMACContext_t cmac;
    uint8_t ct[SSF_FSR_WORK_BUF_SIZE];
    uint8_t check[SSF_FSR_ENC_CHECK_SIZE];
    uint64_t recNonce;
    size_t done;
    size_t chunk;
    bool isOK = true;

    SSF_REQUIRE(vol != NULL);
    SSF_REQUIRE(wr != NULL);
    SSF_REQUIRE(hdr != NULL);
    SSF_REQUIRE(data != NULL);
    /* A Service record's payload may be longer than the app's longest record (FS-40) */
    SSF_REQUIRE((len > 0) && ((len <= SSF_FSR_MAX_RECORD) || (len == SSF_FSR_SERVICE_LEN)));

    /* A fresh nonce per record: no rollback of the head to an older image reuses a keystream */
    SSFPRNGGetRandom(&vol->prng, &check[SSF_FSR_TAG_SIZE], SSF_FSR_REC_NONCE_SIZE);
    recNonce = _SSFFSRGetU64(&check[SSF_FSR_TAG_SIZE]);
#if SSF_CONFIG_FSR_UNIT_TEST == 1
    /* Is a test hook set? */
    if (_ssffsrCtrTestHook != NULL)
    {
        /* Yes, give it the first counter block, flash offset and programmed size */
        uint8_t block[SSF_AESCTR_BLOCK_SIZE];

        _SSFFSRCtrBlock(vol->headSequence, recNonce, vol->headPos, block);
        _ssffsrCtrTestHook(block, SSF_FSR_SECTOR_OFFSET(vol->head) + vol->headPos,
                           SSF_FSR_RECORD_SIZE((uint32_t)len, SSF_FSR_ENC_CHECK_SIZE));
    }
#endif /* SSF_CONFIG_FSR_UNIT_TEST */
    _SSFFSRCtrBegin(vol, &ctr, vol->headSequence, recNonce, vol->headPos);
    _SSFFSRTagBegin(vol, &cmac, vol->headSequence, vol->headNonce, vol->endOffset, recNonce,
                    hdr);
    for (done = 0; isOK && (done < len); done += chunk)
    {
        chunk = SSF_MIN(len - done, sizeof(ct));
        SSFAESCTRCrypt(&ctr, &data[done], ct, chunk);
        SSFAESCMACUpdate(&cmac, ct, chunk);
        isOK = _SSFFSRWriterPut(wr, ct, chunk, false);
    }
    SSFAESCMACEnd(&cmac, check, SSF_FSR_TAG_SIZE);
    if (isOK) isOK = _SSFFSRWriterPut(wr, check, sizeof(check), false);
    SSFAESCTRDeInit(&ctr);
    SSFCryptSecureZero(ct, sizeof(ct));
    return isOK;
}
#endif /* SSF_FSR_ENABLE_ENCRYPTION */

/* --------------------------------------------------------------------------------------------- */
/* Programs one record at the head's position, moving head and end. On a failure the record is   */
/* passed over as torn if its header was verified and it does not read whole, else the head is   */
/* closed.                                                                                       */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFFSRProgramRecord(SSFFSRVol_t *vol, uint8_t type, uint8_t consumer,
                                 const uint8_t *data, uint16_t len)
{
    static const uint8_t pad[SSF_FSR_PROGRAM_UNIT] = { 0 };
    SSFFSRRecWriter_t wr;
    SSFFSRRecHdr_t rec;
    uint8_t hdr[SSF_FSR_REC_HDR_SIZE];
    uint8_t check[SSF_FSR_REC_CRC_SIZE];
    uint32_t base;
    uint32_t size;
    uint32_t used;
    bool isOK;

    SSF_REQUIRE(vol != NULL);
    SSF_REQUIRE(vol->isHeadClosed == false);

    size = SSF_FSR_RECORD_SIZE((uint32_t)len, _SSFFSRCheckSize(vol));
    used = SSF_FSR_REC_HDR_SIZE + (uint32_t)len + _SSFFSRCheckSize(vol);
    SSF_REQUIRE(size <= (SSF_FSR_SECTOR_SIZE - vol->headPos));

    rec.length = len;
    rec.type = type;
    rec.consumer = consumer;
    _SSFFSRRecHdrEncode(&rec, hdr, sizeof(hdr));

    base = SSF_FSR_SECTOR_OFFSET(vol->head) + vol->headPos;
    wr.ctx = vol->ctx;
    wr.sectorCount = vol->sectorCount;
    wr.offset = base;
    wr.checkEnd = base + used;
    wr.isWhole = false;
    wr.wLen = 0;
    isOK = _SSFFSRWriterPut(&wr, hdr, sizeof(hdr), false);
#if SSF_FSR_ENABLE_ENCRYPTION == 1
    /* Is the volume encrypted? */
    if (vol->encrypted)
    {
        /* Yes, ciphertext and tag: never straight from the caller's buffer */
        if (isOK) isOK = _SSFFSRPutEncrypted(vol, &wr, hdr, data, len);
    }
    else
#endif /* SSF_FSR_ENABLE_ENCRYPTION */
    {
        /* No, payload straight from the caller's buffer where it can be, then its CRC-32 */
        SSF_PUTU32LE(check, SSFCRC32(data, len, SSFCRC32(hdr, sizeof(hdr), SSF_CRC32_INITIAL)));
        if (isOK) isOK = _SSFFSRWriterPut(&wr, data, len, true);
        if (isOK) isOK = _SSFFSRWriterPut(&wr, check, sizeof(check), false);
    }
    if (isOK) isOK = _SSFFSRWriterPut(&wr, pad, size - used, false);
    if (isOK) isOK = _SSFFSRWriterFlush(&wr);
    /* Did a program fail? */
    if (isOK == false)
    {
        /* Yes, was it in the record's first program, whose header may then have weak bits, or */
        /* does the record read whole all the same?                                            */
        if (((wr.offset - base) < _SSFFSRFirstProgram(vol, len)) || wr.isWhole)
        {
            /* Yes, the head is closed: nothing after the record could be trusted to be found, */
            /* and no reader of this mount may see a record that was answered false (LR04)     */
            vol->isHeadClosed = true;
            return false;
        }
        /* No, its header was verified: the head goes on after it, as after a Mount (C6-01) */
        vol->isLastTorn = (type == SSF_FSR_REC_TYPE_DATA);
    }
    vol->headPos += size;
    vol->endOffset += size;
    return isOK;
}

/* --------------------------------------------------------------------------------------------- */
/* Finishes the spare's erase: returns true if it reads back blank, else marks it not blank.     */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFFSRFinishErase(SSFFSRVol_t *vol)
{
    uint16_t s;

    SSF_REQUIRE(vol != NULL);
    SSF_REQUIRE(vol->spareState == SSF_FSR_SPARE_ERASING);

    s = (uint16_t)((vol->head + 1u) % vol->sectorCount);
    /* Does the spare read back blank? */
    if (_SSFFSRIsBlank(vol, vol->ctx, SSF_FSR_SECTOR_OFFSET(s), SSF_FSR_SECTOR_SIZE))
    {
        /* Yes, it is known blank */
        vol->spareState = SSF_FSR_SPARE_BLANK;
        return true;
    }
    vol->spareState = SSF_FSR_SPARE_NOT_BLANK;
    return false;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns how many sectors the window reaches back from the head, bad ones included.            */
/* --------------------------------------------------------------------------------------------- */
static uint16_t _SSFFSRWindowBack(const SSFFSRVol_t *vol)
{
    SSF_REQUIRE(vol != NULL);

    return (uint16_t)((((uint32_t)vol->head + vol->sectorCount) - vol->oldest) % vol->sectorCount);
}

/* --------------------------------------------------------------------------------------------- */
/* Returns the next sector's start offset: the end, or the head's full end after a Mount tear.   */
/* --------------------------------------------------------------------------------------------- */
static uint64_t _SSFFSRNextStart(const SSFFSRVol_t *vol)
{
    SSF_REQUIRE(vol != NULL);

    /* Did Mount find the head torn? Records lost after a decayed header then read as one CORRUPT */
    if (vol->isHeadTorn) return vol->headStart + (SSF_FSR_SECTOR_SIZE - SSF_FSR_RECORD_AREA);
    return vol->endOffset;
}

/* --------------------------------------------------------------------------------------------- */
/* Sets winOut to the window Mount will walk once sector s holds the new header, from RAM; s is  */
/* passed + 1 after the head.                                                                    */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSROpenWindow(SSFFSRVol_t *vol, uint16_t s, uint8_t passed, uint32_t seq,
                              uint64_t start, uint64_t streamStart, SSFFSRWindow_t *winOut)
{
    SSFFSRHeader_t h;
    uint32_t back;
    uint16_t n;
    uint16_t next;

    SSF_REQUIRE(vol != NULL);
    SSF_REQUIRE(winOut != NULL);

    n = vol->sectorCount;
    winOut->oldest = s;
    winOut->oldestSequence = seq;
    winOut->count = 1;
    winOut->startOffset = start;

    /* Is it a Reset past the head's start, or is the head the spare after s? Then s alone */
    back = 1u + passed;
    if ((streamStart > vol->headStart) || (back > (n - 2u))) return;

    /* Does the whole window stay? */
    if (streamStart <= vol->startOffset)
    {
        /* Yes, is there room for it to grow by s? */
        if ((back + _SSFFSRWindowBack(vol)) <= (n - 2u))
        {
            /* Yes, it grows by s */
            winOut->oldest = vol->oldest;
            winOut->oldestSequence = vol->oldestSequence;
            winOut->count = (uint16_t)(vol->windowCount + 1u);
            winOut->startOffset = vol->startOffset;
            return;
        }

        /* No, the oldest leaves; does the next-oldest's header continue the ring as the oldest? */
        /* With bad sectors passed over, only a walk from the head tells                        */
        next = (uint16_t)((vol->oldest + 1u) % n);
        if ((vol->windowCount == (n - 1u)) && (passed == 0) &&
            _SSFFSRReadHeader(vol, vol->ctx, next, &h, NULL, NULL) &&
            _SSFFSRIsHeaderOurs(&h, next, n) &&
            ((h.flags & SSF_FSR_HEADER_FLAG_ENCRYPTED) ==
             (vol->encrypted ? SSF_FSR_HEADER_FLAG_ENCRYPTED : 0)) &&
            (_SSFFSRPrevOf(&h) == vol->oldestSequence) && (h.sectorStart >= vol->startOffset) &&
            (h.sectorStart >= streamStart) &&
            (memcmp(h.kcv, vol->kcv, SSF_FSR_KCV_SIZE) == 0) &&
            (memcmp(h.salt, vol->salt, SSF_FSR_SALT_SIZE) == 0))
        {
            /* Yes, it is the new oldest */
            winOut->oldest = next;
            winOut->oldestSequence = h.sequence;
            winOut->count = (uint16_t)(n - 1u);
            winOut->startOffset = h.sectorStart;
            return;
        }
    }

    /* A header that no longer decodes, or a Reset at an empty head: walk from the head */
    _SSFFSRWalkWindow(vol, vol->head, vol->headSequence,
                      _SSFFSRPrevSequence(vol->headSequence, vol->isHeadSkip, vol->headPassed),
                      vol->headPassed, vol->headStart, streamStart, (uint16_t)(n - 2u - back),
                      winOut);
    winOut->count++;
}

/* --------------------------------------------------------------------------------------------- */
/* Opens the sector passed + 1 after the head: sets the window, erases unless blank, programs    */
/* its header. If the flash stops answering before the erase, DEVICE with readGuard SILENT.      */
/* --------------------------------------------------------------------------------------------- */
static SSFFSROutcome_t _SSFFSROpenAt(SSFFSRVol_t *vol, uint8_t passed, uint64_t streamStart,
                                     const uint64_t *cursors)
{
    SSFFSRHeader_t hdr;
    SSFFSRWindow_t win;
    uint8_t buf[SSF_FSR_RECORD_AREA];
    uint64_t start;
    uint32_t step;
    uint16_t s;

    SSF_REQUIRE(vol != NULL);
    SSF_REQUIRE(cursors != NULL);

    /* A sequence or start offset that cannot rise would reuse nonces: no flash activity */
    step = (vol->isSkipNext ? 2u : 1u) + passed;
    start = _SSFFSRNextStart(vol);
    /* Can either not rise? */
    if ((vol->headSequence > (0xfffffffful - step)) ||
        (start > (0xffffffffffffffffull - SSF_FSR_SECTOR_SIZE)))
    { return SSF_FSR_OUTCOME_MISMATCH; }

    /* The window after the open, before any flash activity */
    s = (uint16_t)(((uint32_t)vol->head + 1u + passed) % vol->sectorCount);
    vol->readGuard = SSF_FSR_GUARD_ON;
    _SSFFSROpenWindow(vol, s, passed, vol->headSequence + step, start, streamStart, &win);
    /* Did the flash stop answering? Headers that did not read would leave the window (LR14) */
    if (vol->readGuard == SSF_FSR_GUARD_SILENT) return SSF_FSR_OUTCOME_DEVICE;
    vol->readGuard = SSF_FSR_GUARD_OFF;

    /* Only the sector right after the head is erased ahead; any not blank is erased now */
    if (((passed != 0) || (vol->spareState != SSF_FSR_SPARE_BLANK)) &&
        (_SSFFSREraseVerify(vol->ctx, s) == false))
    { return SSF_FSR_OUTCOME_DEVICE; }
    vol->spareState = SSF_FSR_SPARE_NOT_BLANK;

    memset(&hdr, 0, sizeof(hdr));
    hdr.version = SSF_FSR_FORMAT_VERSION;
    hdr.flags = vol->encrypted ? SSF_FSR_HEADER_FLAG_ENCRYPTED : 0;
    if (vol->isSkipNext) hdr.flags |= SSF_FSR_HEADER_FLAG_SKIP;
    hdr.programUnit = SSF_FSR_PROGRAM_UNIT;
    hdr.passed = passed;
    hdr.sectorSize = SSF_FSR_SECTOR_SIZE;
    hdr.sectorCount = vol->sectorCount;
    hdr.sectorIndex = s;
    hdr.sequence = vol->headSequence + step;
    hdr.sectorStart = start;
    hdr.streamStart = streamStart;
    memcpy(hdr.cursor, cursors, sizeof(hdr.cursor));
    memcpy(hdr.kcv, vol->kcv, SSF_FSR_KCV_SIZE);
    memcpy(hdr.salt, vol->salt, SSF_FSR_SALT_SIZE);
#if SSF_FSR_ENABLE_ENCRYPTION == 1
    /* Is the volume encrypted? */
    if (vol->encrypted)
    {
        /* Yes, a fresh nonce: a sequence reused after a rollback repeats no counter or tag input */
        SSFPRNGGetRandom(&vol->prng, buf, SSF_FSR_NONCE_SIZE);
        hdr.nonce = _SSFFSRGetU64(buf);
    }
#endif /* SSF_FSR_ENABLE_ENCRYPTION */
    _SSFFSRHeaderEncode(&hdr, buf, sizeof(buf));
#if SSF_FSR_ENABLE_ENCRYPTION == 1
    /* Is the volume encrypted? */
    if (vol->encrypted) _SSFFSRHeaderSetTag(vol->hdrKey, buf);
#endif /* SSF_FSR_ENABLE_ENCRYPTION */
    /* Did the header program fail? */
    if (_SSFFSRProgramVerify(vol->ctx, SSF_FSR_SECTOR_OFFSET(s), buf, sizeof(buf)) == false)
    {
        /* Yes, it may have made s Mount's head: close the old head; a retry erases s first, and */
        /* never goes back to a sector before s, whose header would be the older one             */
        vol->isHeadClosed = true;
        vol->spareBase = passed;
        return SSF_FSR_OUTCOME_DEVICE;
    }

    /* From the header program on, Mount takes s as the head: RAM follows */
    vol->head = s;
    vol->headSequence = hdr.sequence;
    vol->headNonce = hdr.nonce;
    vol->isHeadSkip = vol->isSkipNext;
    vol->isSkipNext = false;
    vol->headPassed = passed;
    vol->spareFails = 0;
    vol->spareBase = 0;
    vol->headStart = hdr.sectorStart;
    vol->headPos = SSF_FSR_RECORD_AREA;
    vol->isHeadClosed = false;
    vol->isHeadTorn = false;
    vol->isLastTorn = false;
    vol->endOffset = start;
    vol->streamStart = streamStart;
    memcpy(vol->serviceCursor, cursors, sizeof(vol->serviceCursor));
    _SSFFSRSetWindow(vol, &win);
    return SSF_FSR_OUTCOME_OK;
}

/* --------------------------------------------------------------------------------------------- */
/* Opens the next sector. A first failure is tried again at once; a sector that fails again is   */
/* bad, and passed over: each call may pass one more, and starts at the first again (F7-03).     */
/* --------------------------------------------------------------------------------------------- */
static SSFFSROutcome_t _SSFFSROpenSector(SSFFSRVol_t *vol, uint64_t streamStart,
                                         const uint64_t *cursors)
{
    SSFFSROutcome_t outcome;
    SSFFSRWindow_t win;
    uint16_t max;
    uint8_t passed;
    bool isAnswering;

    SSF_REQUIRE(vol != NULL);

    /* An erase-ahead still unfinished is finished first */
    if (vol->spareState == SSF_FSR_SPARE_ERASING) (void)_SSFFSRFinishErase(vol);

    /* Never as far as the head, the only sector sure to hold the volume */
    max = SSF_MIN((uint16_t)(vol->sectorCount - 2u), (uint16_t)SSF_FSR_MAX_PASSED);
    max = SSF_MIN(max, (uint16_t)vol->spareFails);
    passed = vol->spareBase;
    for (;;)
    {
        outcome = _SSFFSROpenAt(vol, passed, streamStart, cursors);
        if (outcome != SSF_FSR_OUTCOME_DEVICE) return outcome;
        /* A flash that does not answer, or did not before the erase, says nothing about the */
        /* sector                                                                            */
        isAnswering = (vol->readGuard != SSF_FSR_GUARD_SILENT) &&
                      _SSFFSRIsAnswering(vol->ctx, vol->sectorCount);
        vol->readGuard = SSF_FSR_GUARD_OFF;
        if (isAnswering == false) break;
        /* Is it the first failure of this open? A failed erase-ahead does not count */
        if (vol->spareFails == 0)
        {
            /* Yes, try the same sector again */
            vol->spareFails = 1u;
            max = 1u;
            continue;
        }
        if (passed >= max) break;
        passed++;
    }
    if (isAnswering && (vol->spareFails < SSF_FSR_MAX_PASSED)) vol->spareFails++;

    /* Was a sector after the spare tried? It may have been erased: the window as Mount sees it */
    if (isAnswering && (passed > 0))
    {
        vol->readGuard = SSF_FSR_GUARD_ON;
        _SSFFSRWalkWindow(vol, vol->head, vol->headSequence,
                          _SSFFSRPrevSequence(vol->headSequence, vol->isHeadSkip, vol->headPassed),
                          vol->headPassed, vol->headStart, vol->streamStart,
                          (uint16_t)(vol->sectorCount - 2u), &win);
        /* If the flash stops answering the window stays: the next open sets it */
        if (vol->readGuard != SSF_FSR_GUARD_SILENT) _SSFFSRSetWindow(vol, &win);
        vol->readGuard = SSF_FSR_GUARD_OFF;
    }
    return SSF_FSR_OUTCOME_DEVICE;
}

/* --------------------------------------------------------------------------------------------- */
/* Starts the spare's erase-ahead, finished at once if idle; a failure leaves it not blank.      */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSREraseAhead(SSFFSRVol_t *vol)
{
    SSF_REQUIRE(vol != NULL);

    vol->spareState = SSF_FSR_SPARE_NOT_BLANK;
    if (SSF_FSR_PORT_ERASE_START(vol->ctx, SSF_FSR_SECTOR_OFFSET((vol->head + 1u) %
                                                                 vol->sectorCount)) == false)
    { return; }
    vol->spareState = SSF_FSR_SPARE_ERASING;
    /* Is the device already idle? */
    if (SSF_FSR_PORT_IS_BUSY(vol->ctx) == false) (void)_SSFFSRFinishErase(vol);
}

/* --------------------------------------------------------------------------------------------- */
/* Finds the window sector right after sector i (not the head) of sequence seq, bad ones passed  */
/* over: true with it in *nextOut and its header in hdrOut, only sequence, nonce and sectorStart */
/* set for the head. Else false; *isFailOut: the read of the sector next to i failed. A header   */
/* past that one is read again if it fails or does not decode: one bad read is not damage        */
/* (LR14). A sector passed over may hold a header that landed and follows i too, so unless the   */
/* only header that follows i is the next sector's, the window sector is found from the head     */
/* back, as Mount finds it. Every header is read from here, not through a helper: the header key */
/* is then used no deeper on the stack than for a log with no bad sector (LS08).                 */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFFSRFindNext(SSFFSRVol_t *vol, uint16_t i, uint32_t seq, uint16_t *nextOut,
                            SSFFSRHeader_t *hdrOut, bool *isFailOut)
{
    uint32_t expect;
    uint32_t k;
    uint16_t count = 0;
    uint16_t n;
    uint16_t j;
    uint8_t passed;
    bool isRead;
    bool isNext = false;

    SSF_REQUIRE(vol != NULL);
    SSF_REQUIRE((nextOut != NULL) && (hdrOut != NULL) && (isFailOut != NULL));
    SSF_REQUIRE(i != vol->head);

    *isFailOut = false;
    n = vol->sectorCount;
    passed = vol->headPassed;
    expect = _SSFFSRPrevSequence(vol->headSequence, vol->isHeadSkip, passed);

    /* Is the head next to i, or does it follow i past bad sectors? Its header is in RAM */
    k = (((uint32_t)vol->head + n) - i) % n;
    if ((k == 1u) || ((passed == (k - 1u)) && (expect == seq)))
    {
        memset(hdrOut, 0, sizeof(SSFFSRHeader_t));
        hdrOut->sequence = vol->headSequence;
        hdrOut->nonce = vol->headNonce;
        hdrOut->sectorStart = vol->headStart;
        *nextOut = vol->head;
        return true;
    }

    /* The next one passed over no more sectors than the window holds that are not its own. */
    /* From the farthest back to the sector next to i, whose header is then the one left    */
    k = SSF_MIN(k - 1u, ((uint32_t)_SSFFSRWindowBack(vol) + 2u) - vol->windowCount);
    for (; k > 0; k--)
    {
        j = (uint16_t)((i + k) % n);
        isRead = _SSFFSRReadHeaderOrFail(vol, vol->ctx, j, hdrOut, NULL, isFailOut);
        if ((k > 1u) && (isRead == false))
        { isRead = _SSFFSRReadHeaderOrFail(vol, vol->ctx, j, hdrOut, NULL, isFailOut); }
        /* Is it one of ours that follows i: i right before it, past the sectors between? */
        isNext = isRead && _SSFFSRIsHeaderOurs(hdrOut, j, n) && (hdrOut->passed == (k - 1u)) &&
                 (_SSFFSRPrevOf(hdrOut) == seq);
        if (isNext) count++;
    }
    *nextOut = (uint16_t)((i + 1u) % n);
    /* Does no header follow i, or only the one of the sector next to i? */
    if ((count == 0) || ((count == 1u) && isNext)) return isNext;

    /* No, one further on or several: the one the walk from the head back reaches */
    j = vol->head;
    for (k = 1; k < vol->windowCount; k++)
    {
        j = _SSFFSRPrevSector(j, passed, n);
        /* Is header j, read again if bad, not ours or out of sequence? Then none is found */
        if (((_SSFFSRReadHeaderOrFail(vol, vol->ctx, j, hdrOut, NULL, NULL) == false) &&
             (_SSFFSRReadHeaderOrFail(vol, vol->ctx, j, hdrOut, NULL, NULL) == false)) ||
            (_SSFFSRIsHeaderOurs(hdrOut, j, n) == false) || (hdrOut->sequence != expect))
        { break; }
        passed = hdrOut->passed;
        expect = _SSFFSRPrevOf(hdrOut);
        /* Is sector i the one before sector j? Then j is the next one if its header says so */
        if (_SSFFSRPrevSector(j, passed, n) == i)
        {
            *nextOut = j;
            return expect == seq;
        }
    }
    return false;
}

/* --------------------------------------------------------------------------------------------- */
/* Finds the window sector holding offset; CORRUPT or DEVICE if a header on the way is bad.      */
/* --------------------------------------------------------------------------------------------- */
static SSFFSROutcome_t _SSFFSRFindSector(SSFFSRVol_t *vol, uint64_t offset,
                                         uint16_t *sectorOut, uint32_t *seqOut, uint64_t *nonceOut,
                                         uint64_t *startOut, uint32_t *failAtOut)
{
    SSFFSRHeader_t hdr;
    uint32_t expect;
    uint16_t n;
    uint16_t k;
    uint16_t j;
    uint8_t passed;
    bool isFail;

    SSF_REQUIRE(vol != NULL);
    SSF_REQUIRE((offset >= vol->startOffset) && (offset < vol->endOffset));
    SSF_REQUIRE((sectorOut != NULL) && (seqOut != NULL) && (nonceOut != NULL) &&
                (startOut != NULL) && (failAtOut != NULL));

    n = vol->sectorCount;
    *sectorOut = vol->head;
    *seqOut = vol->headSequence;
    *nonceOut = vol->headNonce;
    *startOut = vol->headStart;
    passed = vol->headPassed;
    expect = _SSFFSRPrevSequence(vol->headSequence, vol->isHeadSkip, passed);
    for (k = 1; (k < vol->windowCount) && (*startOut > offset); k++)
    {
        j = _SSFFSRPrevSector(*sectorOut, passed, n);
        /* Is header j unreadable, not ours or out of sequence? */
        if ((_SSFFSRReadHeaderOrFail(vol, vol->ctx, j, &hdr, NULL, &isFail) == false) ||
            (_SSFFSRIsHeaderOurs(&hdr, j, n) == false) || (hdr.sequence != expect))
        {
            /* Yes, the outputs describe the sector after it */
            *failAtOut = SSF_FSR_SECTOR_OFFSET(j);
            return isFail ? SSF_FSR_OUTCOME_DEVICE : SSF_FSR_OUTCOME_CORRUPT;
        }
        *sectorOut = j;
        *seqOut = expect;
        *nonceOut = hdr.nonce;
        *startOut = hdr.sectorStart;
        expect = _SSFFSRPrevOf(&hdr);
        passed = hdr.passed;
    }
    return SSF_FSR_OUTCOME_OK;
}

/* --------------------------------------------------------------------------------------------- */
/* Points reader at the first record of window sector i (sequence seq, nonce, logical start).    */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSRReaderAt(SSFFSRReader_t *reader, uint16_t i, uint32_t seq, uint64_t nonce,
                            uint64_t start)
{
    SSF_REQUIRE(reader != NULL);

    reader->offset = start;
    reader->sector = i;
    reader->sequence = seq;
    reader->nonce = nonce;
    reader->pos = SSF_FSR_RECORD_AREA;
    reader->sectorEnd = 0;
    reader->skip = 0;
    reader->isPosValid = true;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if start, of a sector after the reader's, lies from the reader to the head's     */
/* start. One of crafted flash that does not would send the reader back to records it has read,  */
/* by LOST too, or past the end (C6-05).                                                         */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFFSRIsStartAhead(const SSFFSRVol_t *vol, const SSFFSRReader_t *reader,
                                uint64_t start)
{
    SSF_REQUIRE(vol != NULL);
    SSF_REQUIRE(reader != NULL);

    /* The reader is never past the head's start: a start before the reader wraps to more */
    return (start - reader->offset) <= (vol->headStart - reader->offset);
}

/* --------------------------------------------------------------------------------------------- */
/* Moves reader to the next readable window sector: OK if the next one, CORRUPT if any skipped.  */
/* On DEVICE reader->skip says where to go on: sectors already passed are not read again, or two */
/* bad ones would take turns to fail for ever (F7-02).                                           */
/* --------------------------------------------------------------------------------------------- */
static SSFFSROutcome_t _SSFFSRReaderSkipSector(SSFFSRVol_t *vol, SSFFSRReader_t *reader,
                                               uint32_t damageAt, uint32_t *failAtOut)
{
    SSFFSRHeader_t hdr;
    uint32_t seq = reader->sequence;
    uint16_t k = (reader->skip != 0) ? reader->skip : 1u;
    uint16_t i;
    bool isFail = false;
    bool isOurs;

    SSF_REQUIRE(vol != NULL);
    SSF_REQUIRE(reader != NULL);
    SSF_REQUIRE(reader->sector != vol->head);

    /* Is it the sector next to the reader's? */
    if (k == 1u)
    {
        /* Yes, or the one after bad ones the writer passed over: nothing is lost */
        if (_SSFFSRFindNext(vol, reader->sector, seq, &i, &hdr, &isFail) &&
            _SSFFSRIsStartAhead(vol, reader, hdr.sectorStart))
        {
            _SSFFSRReaderAt(reader, i, hdr.sequence, hdr.nonce, hdr.sectorStart);
            return SSF_FSR_OUTCOME_OK;
        }
        i = (uint16_t)((reader->sector + 1u) % vol->sectorCount);
        /* Did the read fail other than at the known damage? */
        if (isFail && (SSF_FSR_SECTOR_OFFSET(i) != damageAt))
        {
            /* Yes, DEVICE with the reader not moved */
            reader->skip = k;
            *failAtOut = SSF_FSR_SECTOR_OFFSET(i);
            return SSF_FSR_OUTCOME_DEVICE;
        }
    }

    for (;; k++)
    {
        i = (uint16_t)(((uint32_t)reader->sector + k) % vol->sectorCount);
        /* Is it the head? */
        if (i == vol->head)
        {
            /* Yes, its start is in RAM, so it always qualifies */
            _SSFFSRReaderAt(reader, i, vol->headSequence, vol->headNonce, vol->headStart);
            break;
        }

        /* Past an unreadable one, any newer of ours */
        isOurs = _SSFFSRReadHeaderOrFail(vol, vol->ctx, i, &hdr, NULL, &isFail) &&
                 _SSFFSRIsHeaderOurs(&hdr, i, vol->sectorCount) && (hdr.sequence > seq) &&
                 (hdr.sequence < vol->headSequence) &&
                 _SSFFSRIsStartAhead(vol, reader, hdr.sectorStart);
        /* Did the read fail other than at the known damage? */
        if (isFail && (SSF_FSR_SECTOR_OFFSET(i) != damageAt))
        {
            /* Yes, DEVICE with the reader not moved */
            reader->skip = k;
            *failAtOut = SSF_FSR_SECTOR_OFFSET(i);
            return SSF_FSR_OUTCOME_DEVICE;
        }
        /* Is the header ours? */
        if (isOurs)
        {
            /* Yes, the reader moves to its first record */
            _SSFFSRReaderAt(reader, i, hdr.sequence, hdr.nonce, hdr.sectorStart);
            break;
        }
    }
    return SSF_FSR_OUTCOME_CORRUPT;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns false if throughOffset is inside a record; true when it cannot be checked.            */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFFSRIsBoundary(SSFFSRVol_t *vol, uint64_t throughOffset)
{
    uint8_t buf[SSF_FSR_REC_HDR_SIZE];
    SSFFSRRecHdr_t rec;
    uint64_t start;
    uint64_t nonce;
    uint64_t cur;
    uint32_t seq;
    uint32_t pos = SSF_FSR_RECORD_AREA;
    uint32_t failAt;
    uint16_t i;

    SSF_REQUIRE(vol != NULL);

    /* Is it outside the window? */
    if ((throughOffset < vol->startOffset) || (throughOffset >= vol->endOffset)) return true;
    if (_SSFFSRFindSector(vol, throughOffset, &i, &seq, &nonce, &start, &failAt) !=
        SSF_FSR_OUTCOME_OK)
    { return true; }
    for (cur = start; cur < throughOffset;)
    {
        /* Does no header fit before the sector end? Then throughOffset is inside the end */
        if (pos > (SSF_FSR_SECTOR_SIZE - SSF_FSR_REC_HDR_SIZE)) return false;
        if ((SSF_FSR_PORT_READ(vol->ctx, SSF_FSR_SECTOR_OFFSET(i) + pos, buf, sizeof(buf)) ==
             false) || (_SSFFSRRecHdrDecode(buf, sizeof(buf), &rec) == false)) return true;
        pos += SSF_FSR_RECORD_SIZE((uint32_t)rec.length, _SSFFSRCheckSize(vol));
        cur = start + (pos - SSF_FSR_RECORD_AREA);
    }
    return cur == throughOffset;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns the record boundary at or before offset; offset unchanged when it cannot be checked.  */
/* --------------------------------------------------------------------------------------------- */
static uint64_t _SSFFSRBoundaryAtOrBefore(SSFFSRVol_t *vol, uint64_t offset)
{
    uint8_t buf[SSF_FSR_REC_HDR_SIZE];
    SSFFSRRecHdr_t rec;
    uint64_t start;
    uint64_t nonce;
    uint64_t cur;
    uint64_t next;
    uint32_t seq;
    uint32_t pos = SSF_FSR_RECORD_AREA;
    uint32_t failAt;
    uint16_t i;

    SSF_REQUIRE(vol != NULL);

    /* Is it outside the window? */
    if ((offset < vol->startOffset) || (offset >= vol->endOffset)) return offset;
    if (_SSFFSRFindSector(vol, offset, &i, &seq, &nonce, &start, &failAt) != SSF_FSR_OUTCOME_OK)
    { return offset; }
    for (cur = start; cur < offset; cur = next)
    {
        /* Does no header fit before the sector end? Then offset is in the sector's unused end */
        if (pos > (SSF_FSR_SECTOR_SIZE - SSF_FSR_REC_HDR_SIZE)) return cur;
        if ((_SSFFSRReadAgain(vol, vol->ctx, SSF_FSR_SECTOR_OFFSET(i) + pos, buf, sizeof(buf)) ==
             false) || (_SSFFSRRecHdrDecode(buf, sizeof(buf), &rec) == false)) return offset;
        pos += SSF_FSR_RECORD_SIZE((uint32_t)rec.length, _SSFFSRCheckSize(vol));
        next = start + (pos - SSF_FSR_RECORD_AREA);
        /* Is offset inside this record? */
        if (next > offset) return cur;
    }
    return cur;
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
    (void)ctxOpt;
    (void)sectorCount;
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
    /* Is the key missing? */
    if (keyOpt == NULL)
    {
        /* Yes, length must be 0 */
        return (keyLen == 0);
    }
    else
    {
        /* No, encryption must be compiled in and the key must be full size */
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
    SSF_REQUIRE(vol != NULL);

    return (reader != NULL) && (reader->magic == SSF_FSR_READER_MAGIC) && (reader->vol == vol) &&
           (reader->mountId == vol->mountId);
}

/* --------------------------------------------------------------------------------------------- */
/* Sets *outcomeOutOpt to outcome when outcomeOutOpt is not NULL.                                */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSRSetOutcome(SSFFSROutcome_t *outcomeOutOpt, SSFFSROutcome_t outcome)
{
    SSF_REQUIRE((outcome > SSF_FSR_OUTCOME_MIN) && (outcome < SSF_FSR_OUTCOME_MAX));

    if (outcomeOutOpt != NULL) *outcomeOutOpt = outcome;
}

/* --------------------------------------------------------------------------------------------- */
/* Clears vol but for its mount count; the subkeys are wiped in a way the compiler keeps.        */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSRZeroVol(SSFFSRVol_t *vol)
{
    uint32_t mountId;

    SSF_REQUIRE(vol != NULL);

    mountId = vol->mountId;
#if SSF_FSR_ENABLE_ENCRYPTION == 1
    SSFCryptSecureZero(vol->encKey, sizeof(vol->encKey));
    SSFCryptSecureZero(vol->macKey, sizeof(vol->macKey));
    SSFCryptSecureZero(vol->hdrKey, sizeof(vol->hdrKey));
    SSFCryptSecureZero(&vol->prng, sizeof(vol->prng));
#endif /* SSF_FSR_ENABLE_ENCRYPTION */
    memset(vol, 0, sizeof(SSFFSRVol_t));
    vol->mountId = mountId;
}

/* --------------------------------------------------------------------------------------------- */
/* What SSFFSRFormat() finds on flash.                                                           */
/* --------------------------------------------------------------------------------------------- */
typedef struct
{
    uint64_t newStart;       /* An offset beyond every old record */
    uint32_t maxSequence;    /* The newest sequence */
    uint16_t head;           /* The sector holding it */
    uint16_t fails;          /* Sectors whose header never reads back */
    bool isAnyValid;         /* Is there a header of this format version? */
    bool isExhausted;        /* Can the counters not rise? */
    bool isSaltUsed;         /* Is the new salt already on flash in an encrypted header? */
} SSFFSRFormatScan_t;

/* --------------------------------------------------------------------------------------------- */
/* Reads every header for SSFFSRFormat() into scanOut; hdr is work space. Read only.             */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSRFormatScan(void *ctxOpt, uint16_t sectorCount, const uint8_t *saltOpt,
                              SSFFSRHeader_t *hdr, SSFFSRFormatScan_t *scanOut)
{
    uint16_t i;
    bool isOk;
    bool isFail;

    SSF_REQUIRE((hdr != NULL) && (scanOut != NULL));

    memset(scanOut, 0, sizeof(SSFFSRFormatScan_t));
    /* Read only: the newest sequence, where it is, and an offset beyond every old record */
    for (i = 0; i < sectorCount; i++)
    {
        /* A header that never reads back hides only what Format then numbers above */
        isOk = _SSFFSRReadHeader(NULL, ctxOpt, i, hdr, NULL, &isFail);
        if (isFail) scanOut->fails++;
        if ((isOk == false) || (hdr->version != SSF_FSR_FORMAT_VERSION)) continue;
        /* Is the salt already on flash in an encrypted header? */
        if ((saltOpt != NULL) && ((hdr->flags & SSF_FSR_HEADER_FLAG_ENCRYPTED) != 0) &&
            (memcmp(hdr->salt, saltOpt, SSF_FSR_SALT_SIZE) == 0))
        { scanOut->isSaltUsed = true; }
        /* Is the sector's start too near 2^64 to go past, else is its end the newest? */
        if (hdr->sectorStart > (0xffffffffffffffffull - hdr->sectorSize))
        { scanOut->isExhausted = true; }
        else if ((hdr->sectorStart + hdr->sectorSize) > scanOut->newStart)
        { scanOut->newStart = hdr->sectorStart + hdr->sectorSize; }
        if ((scanOut->isAnyValid == false) || (hdr->sequence > scanOut->maxSequence))
        {
            scanOut->maxSequence = hdr->sequence;
            scanOut->head = i;
            scanOut->isAnyValid = true;
        }
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if the volume was formatted, else false with the reason in *outcomeOutOpt.       */
/* --------------------------------------------------------------------------------------------- */
bool SSFFSRFormat(void *ctxOpt, uint16_t sectorCount, const uint8_t *keyOpt, size_t keyLen,
                  const uint8_t *saltOpt, SSFFSROutcome_t *outcomeOutOpt)
{
    SSFFSRHeader_t hdr;
    uint8_t buf[SSF_FSR_RECORD_AREA];
#if SSF_FSR_ENABLE_ENCRYPTION == 1
    uint8_t hdrKey[SSF_FSR_KEY_SIZE];
#endif /* SSF_FSR_ENABLE_ENCRYPTION */
    SSFFSRFormatScan_t scan;
    uint32_t tries;
    uint16_t i;
    uint8_t c;
    bool isDone = false;
    bool isRetry = false;

    SSF_REQUIRE(_SSFFSRIsSectorCountValid(sectorCount));
    SSF_REQUIRE(_SSFFSRIsKeyValid(keyOpt, keyLen));
    SSF_REQUIRE((keyOpt == NULL) == (saltOpt == NULL));
    _SSFFSRRequirePortGeometry(ctxOpt, sectorCount);

    _SSFFSRFormatScan(ctxOpt, sectorCount, saltOpt, &hdr, &scan);

    /* Does no header read back? */
    if (scan.fails == sectorCount)
    {
        /* Yes, a device that does not answer: an erase now could land on a volume */
        _SSFFSRSetOutcome(outcomeOutOpt, SSF_FSR_OUTCOME_DEVICE);
        return false;
    }

    /* Would Mount refuse the new start? */
    if (scan.newStart > (0xffffffffffffffffull - SSF_FSR_SECTOR_SIZE)) scan.isExhausted = true;

    /* Can a newer head whose header decayed have used the next sequence? Then skip it */
    if (scan.isAnyValid && (scan.maxSequence < 0xfffffffful) &&
        _SSFFSRIsLostAfter(NULL, ctxOpt, scan.head, sectorCount))
    { scan.maxSequence++; }
    if (scan.maxSequence == 0xfffffffful) scan.isExhausted = true;

    /* Can the counters not rise? */
    if (scan.isExhausted)
    {
        /* Yes, restart at sequence 1, offset 0; keyed, is the salt on flash (reusing its keys)? */
        if (scan.isSaltUsed)
        {
            _SSFFSRSetOutcome(outcomeOutOpt, SSF_FSR_OUTCOME_MISMATCH);
            return false;
        }

        /* Every sector but the new head first, so no old header outlives the new one. One that */
        /* does not read back goes too: a cut restart may leave it so for good (FS-39)          */
        for (i = 1; i < sectorCount; i++)
        {
            if (_SSFFSREraseVerify(ctxOpt, i) == false)
            {
                _SSFFSRSetOutcome(outcomeOutOpt, SSF_FSR_OUTCOME_DEVICE);
                return false;
            }
        }
        scan.isAnyValid = false;
        scan.maxSequence = 0;
        scan.newStart = 0;
        scan.head = 0;
    }

    /* Is there an old head? The new head follows it (the old erase-ahead spare), else sector 0 */
    if (scan.isAnyValid) scan.head = (uint16_t)((scan.head + 1u) % sectorCount);
    memset(&hdr, 0, sizeof(hdr));
    hdr.version = SSF_FSR_FORMAT_VERSION;
    hdr.programUnit = SSF_FSR_PROGRAM_UNIT;
    hdr.sectorSize = SSF_FSR_SECTOR_SIZE;
    hdr.sectorCount = sectorCount;
    hdr.sectorStart = scan.newStart;
    hdr.streamStart = scan.newStart;
    for (c = 0; c < SSF_FSR_CURSOR_SLOTS; c++) hdr.cursor[c] = scan.newStart;
#if SSF_FSR_ENABLE_ENCRYPTION == 1
    /* Is a key given? */
    if (keyOpt != NULL)
    {
        /* Yes, encrypted: the app's salt and the key check value under key and salt */
        hdr.flags = SSF_FSR_HEADER_FLAG_ENCRYPTED;
        memcpy(hdr.salt, saltOpt, SSF_FSR_SALT_SIZE);
        _SSFFSRDeriveKeys(keyOpt, hdr.salt, NULL, NULL, hdrKey, hdr.kcv);
    }
#endif /* SSF_FSR_ENABLE_ENCRYPTION */

    /* A first failure is tried again at once; a sector that fails again is bad, and passed over */
    /* (F7-03), but never the old head: until the new header is on flash it holds the old        */
    /* volume. A restart passes none, as an old header there would be the newer one              */
    tries = scan.isExhausted ? 1u : (scan.isAnyValid ? (sectorCount - 1u) : sectorCount);
    i = 0;
    while ((i < tries) && (scan.maxSequence < 0xfffffffful))
    {
        hdr.sectorIndex = scan.head;
        hdr.sequence = scan.maxSequence + 1u;
        _SSFFSRHeaderEncode(&hdr, buf, sizeof(buf));
#if SSF_FSR_ENABLE_ENCRYPTION == 1
        /* Is a key given? Then the tag under the header key */
        if (keyOpt != NULL) _SSFFSRHeaderSetTag(hdrKey, buf);
#endif /* SSF_FSR_ENABLE_ENCRYPTION */
        isDone = _SSFFSREraseVerify(ctxOpt, scan.head) &&
                 _SSFFSRProgramVerify(ctxOpt, SSF_FSR_SECTOR_OFFSET(scan.head), buf, sizeof(buf));
        if (isDone) break;
        if (isRetry)
        {
            scan.head = (uint16_t)((scan.head + 1u) % sectorCount);
            scan.maxSequence++;
            i++;
        }
        isRetry = true;
    }
#if SSF_FSR_ENABLE_ENCRYPTION == 1
    /* Is a key given? It is not kept */
    if (keyOpt != NULL)
    {
        SSFCryptSecureZero(hdrKey, sizeof(hdrKey));
        SSF_FSR_WIPE_STACK(true);
    }
#endif /* SSF_FSR_ENABLE_ENCRYPTION */

    /* The spare is erased too (a restart did). Did it fail? Then it is left to the first open, */
    /* unless the flash does not answer at all                                                  */
    if (isDone && (scan.isExhausted == false) &&
        (_SSFFSREraseVerify(ctxOpt, (uint16_t)((scan.head + 1u) % sectorCount)) == false))
    { isDone = _SSFFSRIsAnswering(ctxOpt, sectorCount); }
    _SSFFSRSetOutcome(outcomeOutOpt, isDone ? SSF_FSR_OUTCOME_OK : SSF_FSR_OUTCOME_DEVICE);
    return isDone;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if the volume was mounted, else false with the reason in *outcomeOutOpt.         */
/* --------------------------------------------------------------------------------------------- */
bool SSFFSRMount(SSFFSRVol_t *vol, void *ctxOpt, uint16_t sectorCount, const uint8_t *keyOpt,
                 size_t keyLen, const uint8_t *seedOpt, SSFFSROutcome_t *outcomeOutOpt)
{
    SSFFSROutcome_t outcome = SSF_FSR_OUTCOME_OK;
    uint8_t pass;
    bool isMisread = false;

    SSF_REQUIRE(vol != NULL);
    SSF_REQUIRE(vol->magic != SSF_FSR_INIT_MAGIC);
    SSF_REQUIRE(_SSFFSRIsSectorCountValid(sectorCount));
    SSF_REQUIRE(_SSFFSRIsKeyValid(keyOpt, keyLen));
    SSF_REQUIRE((keyOpt == NULL) == (seedOpt == NULL));
    _SSFFSRRequirePortGeometry(ctxOpt, sectorCount);

    /* Was a header misread? Scan once more; a second misread mounts as found (FSR-6), closed */
    for (pass = 0; (pass == 0) || ((pass == 1u) && (outcome == SSF_FSR_OUTCOME_OK) && isMisread);
         pass++)
    {
        _SSFFSRZeroVol(vol);
        vol->ctx = ctxOpt;
        vol->sectorCount = sectorCount;
        vol->readGuard = SSF_FSR_GUARD_ON;
        outcome = _SSFFSRMountScan(vol, keyOpt, &isMisread);
        /* Did the flash stop answering on the way? What was not read would count as lost, and */
        /* a later open would erase it (FS-34)                                                 */
        if (vol->readGuard == SSF_FSR_GUARD_SILENT) outcome = SSF_FSR_OUTCOME_DEVICE;
        vol->readGuard = SSF_FSR_GUARD_OFF;
    }
    /* Misread twice: a cut left a bit of that header weak. If it reads good later it ends the */
    /* head found here, or the head's own no longer counts: nothing more is appended there     */
    if (isMisread) vol->isHeadClosed = true;
    if (outcome != SSF_FSR_OUTCOME_OK)
    {
        _SSFFSRZeroVol(vol);
        SSF_FSR_WIPE_STACK(keyOpt != NULL);
        _SSFFSRSetOutcome(outcomeOutOpt, outcome);
        return false;
    }

#if SSF_FSR_ENABLE_ENCRYPTION == 1
    /* Is it encrypted? Sector nonces come from the app's fresh seed, never reused across boots */
    if (vol->encrypted) SSFPRNGInitContext(&vol->prng, seedOpt, SSF_FSR_SEED_SIZE);
#endif /* SSF_FSR_ENABLE_ENCRYPTION */
    SSF_FSR_WIPE_STACK(vol->encrypted);

    /* A new id per mount, never 0, so readers of an earlier mount are rejected. It is counted in */
    /* the volume: Mounts of different volumes may overlap (FSR-8)                                */
    vol->mountId++;
    if (vol->mountId == 0) vol->mountId++;
    SSF_FSR_THREAD_SYNC_INIT(vol);
    vol->magic = SSF_FSR_INIT_MAGIC;
    _SSFFSRSetOutcome(outcomeOutOpt, SSF_FSR_OUTCOME_OK);
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Unmounts the volume; it may then be mounted again. Its readers become invalid.                */
/* --------------------------------------------------------------------------------------------- */
void SSFFSRUnmount(SSFFSRVol_t *vol)
{
    SSF_REQUIRE(vol != NULL);
    SSF_REQUIRE(vol->magic == SSF_FSR_INIT_MAGIC);

    SSF_FSR_THREAD_SYNC_DEINIT(vol);
    _SSFFSRZeroVol(vol);
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if data was appended as a record, else false with the reason in *outcomeOutOpt.  */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFFSRAppendBody(SSFFSRVol_t *vol, const uint8_t *data, size_t dataLen,
                              SSFFSROutcome_t *outcomeOutOpt)
{
    SSFFSROutcome_t outcome;
    uint64_t start;
    uint32_t size;
    bool isOpened = false;
    bool isOK;

    SSF_REQUIRE(vol != NULL);
    SSF_REQUIRE(data != NULL);
    SSF_REQUIRE((dataLen > 0) && (dataLen <= SSF_FSR_MAX_RECORD));

    size = SSF_FSR_RECORD_SIZE((uint32_t)dataLen, _SSFFSRCheckSize(vol));
    /* Is the head closed or without room for the record? */
    if (vol->isHeadClosed || (size > (SSF_FSR_SECTOR_SIZE - vol->headPos)))
    {
        /* Yes, open the next sector first */
        outcome = _SSFFSROpenSector(vol, vol->streamStart, vol->serviceCursor);
        if (outcome != SSF_FSR_OUTCOME_OK)
        {
            _SSFFSRSetOutcome(outcomeOutOpt, outcome);
            return false;
        }
        isOpened = true;
    }

    start = vol->endOffset;
    isOK = _SSFFSRProgramRecord(vol, SSF_FSR_REC_TYPE_DATA, 0, data, (uint16_t)dataLen);
    if (isOK)
    {
        vol->lastOffset = start;
        vol->isLastTorn = false;
    }

    /* Was a sector opened? Erase ahead after the record, so the record is durable first; also if */
    /* it failed, or a later open would wait for the erase (LR18)                                 */
    if (isOpened) _SSFFSREraseAhead(vol);
    _SSFFSRSetOutcome(outcomeOutOpt, isOK ? SSF_FSR_OUTCOME_OK : SSF_FSR_OUTCOME_DEVICE);
    return isOK;
}

/* --------------------------------------------------------------------------------------------- */
/* Locked entry point: argument checks, then the body under the volume lock.                     */
/* --------------------------------------------------------------------------------------------- */
bool SSFFSRAppend(SSFFSRVol_t *vol, const uint8_t *data, size_t dataLen,
                  SSFFSROutcome_t *outcomeOutOpt)
{
    bool result;

    SSF_REQUIRE(vol != NULL);
    SSF_REQUIRE(vol->magic == SSF_FSR_INIT_MAGIC);
    SSF_REQUIRE(data != NULL);
    SSF_REQUIRE((dataLen > 0) && (dataLen <= SSF_FSR_MAX_RECORD));

    SSF_FSR_THREAD_SYNC_ACQUIRE(vol);
    result = _SSFFSRAppendBody(vol, data, dataLen, outcomeOutOpt);
    SSF_FSR_WIPE_STACK(vol->encrypted);
    SSF_FSR_THREAD_SYNC_RELEASE(vol);
    return result;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if the volume was emptied, else false with the reason in *outcomeOutOpt.         */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFFSRResetBody(SSFFSRVol_t *vol, SSFFSROutcome_t *outcomeOutOpt)
{
    SSFFSROutcome_t outcome;
    uint64_t cursors[SSF_FSR_CURSOR_SLOTS];
    uint8_t c;
    bool isEmpty;

    SSF_REQUIRE(vol != NULL);

    /* Empty: nothing to drop, every cursor already at the end, and no failed Append or tear in */
    /* the head: its record may have landed, whole or in part, and be read later (F7-01)        */
    isEmpty = (vol->startOffset == vol->endOffset) && (vol->isHeadClosed == false);
    for (c = 0; c < SSF_FSR_CURSOR_SLOTS; c++)
    {
        cursors[c] = _SSFFSRNextStart(vol);
        if (vol->serviceCursor[c] != vol->endOffset) isEmpty = false;
    }
    /* Is the volume already empty? */
    if (isEmpty)
    {
        /* Yes, nothing written */
        _SSFFSRSetOutcome(outcomeOutOpt, SSF_FSR_OUTCOME_UNCHANGED);
        return true;
    }

    /* A sector whose stream starts at its own start: every older sector leaves the window */
    outcome = _SSFFSROpenSector(vol, _SSFFSRNextStart(vol), cursors);
    if (outcome != SSF_FSR_OUTCOME_OK)
    {
        _SSFFSRSetOutcome(outcomeOutOpt, outcome);
        return false;
    }
    _SSFFSREraseAhead(vol);
    _SSFFSRSetOutcome(outcomeOutOpt, SSF_FSR_OUTCOME_OK);
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Locked entry point: argument checks, then the body under the volume lock.                     */
/* --------------------------------------------------------------------------------------------- */
bool SSFFSRReset(SSFFSRVol_t *vol, SSFFSROutcome_t *outcomeOutOpt)
{
    bool result;

    SSF_REQUIRE(vol != NULL);
    SSF_REQUIRE(vol->magic == SSF_FSR_INIT_MAGIC);

    SSF_FSR_THREAD_SYNC_ACQUIRE(vol);
    result = _SSFFSRResetBody(vol, outcomeOutOpt);
    SSF_FSR_WIPE_STACK(vol->encrypted);
    SSF_FSR_THREAD_SYNC_RELEASE(vol);
    return result;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true unless finishing the spare's erase found it not blank (DEVICE); starts none.     */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFFSRTaskBody(SSFFSRVol_t *vol, bool *moreWorkOutOpt, SSFFSROutcome_t *outcomeOutOpt)
{
    SSFFSROutcome_t outcome = SSF_FSR_OUTCOME_UNCHANGED;
    bool isMore = false;

    SSF_REQUIRE(vol != NULL);

    /* Is an erase-ahead running? */
    if (vol->spareState == SSF_FSR_SPARE_ERASING)
    {
        /* Yes, is the device still busy? Then no other device access */
        if (SSF_FSR_PORT_IS_BUSY(vol->ctx)) { isMore = true; outcome = SSF_FSR_OUTCOME_OK; }
        else if (_SSFFSRFinishErase(vol)) outcome = SSF_FSR_OUTCOME_OK;
        else outcome = SSF_FSR_OUTCOME_DEVICE;
    }
    if (moreWorkOutOpt != NULL) *moreWorkOutOpt = isMore;
    _SSFFSRSetOutcome(outcomeOutOpt, outcome);
    return outcome != SSF_FSR_OUTCOME_DEVICE;
}

/* --------------------------------------------------------------------------------------------- */
/* Locked entry point: argument checks, then the body under the volume lock.                     */
/* --------------------------------------------------------------------------------------------- */
bool SSFFSRTask(SSFFSRVol_t *vol, bool *moreWorkOutOpt, SSFFSROutcome_t *outcomeOutOpt)
{
    bool result;

    SSF_REQUIRE(vol != NULL);
    SSF_REQUIRE(vol->magic == SSF_FSR_INIT_MAGIC);

    SSF_FSR_THREAD_SYNC_ACQUIRE(vol);
    result = _SSFFSRTaskBody(vol, moreWorkOutOpt, outcomeOutOpt);
    SSF_FSR_THREAD_SYNC_RELEASE(vol);
    return result;
}

/* --------------------------------------------------------------------------------------------- */
/* Fills statOut with the volume's window and free space.                                        */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSRStatBody(SSFFSRVol_t *vol, SSFFSRStat_t *statOut)
{
    uint64_t freeLen;

    SSF_REQUIRE(vol != NULL);
    SSF_REQUIRE(statOut != NULL);

    /* The head's room, plus whole sectors that can open before a roll-over drops data */
    freeLen = vol->isHeadClosed ? 0 : (uint64_t)(SSF_FSR_SECTOR_SIZE - vol->headPos);
    freeLen += (uint64_t)((vol->sectorCount - 2u) - _SSFFSRWindowBack(vol)) *
               (uint64_t)(SSF_FSR_SECTOR_SIZE - SSF_FSR_RECORD_AREA);
    memset(statOut, 0, sizeof(SSFFSRStat_t));
    statOut->startOffset = vol->startOffset;
    statOut->endOffset = vol->endOffset;
    statOut->freeLen = (freeLen > 0xfffffffful) ? 0xfffffffful : (uint32_t)freeLen;
    statOut->sectorCount = vol->sectorCount;
    statOut->encrypted = vol->encrypted;
}

/* --------------------------------------------------------------------------------------------- */
/* Locked entry point: argument checks, then the body under the volume lock.                     */
/* --------------------------------------------------------------------------------------------- */
void SSFFSRStat(SSFFSRVol_t *vol, SSFFSRStat_t *statOut)
{
    SSF_REQUIRE(vol != NULL);
    SSF_REQUIRE(vol->magic == SSF_FSR_INIT_MAGIC);
    SSF_REQUIRE(statOut != NULL);

    SSF_FSR_THREAD_SYNC_ACQUIRE(vol);
    _SSFFSRStatBody(vol, statOut);
    SSF_FSR_THREAD_SYNC_RELEASE(vol);
}

/* --------------------------------------------------------------------------------------------- */
/* Initializes reader on vol at the oldest record, the end, a service cursor or the newest data. */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSRReaderInitBody(SSFFSRVol_t *vol, SSFFSRReader_t *reader, SSFFSRFrom_t from,
                                  uint8_t consumer)
{
    SSF_REQUIRE(vol != NULL);
    SSF_REQUIRE(reader != NULL);
    SSF_REQUIRE((from > SSF_FSR_FROM_MIN) && (from < SSF_FSR_FROM_MAX));
    SSF_REQUIRE((from != SSF_FSR_FROM_SERVICE) || (consumer < SSF_FSR_MAX_CONSUMERS));

    memset(reader, 0, sizeof(SSFFSRReader_t));
    reader->vol = vol;
    reader->mountId = vol->mountId;
    if (from == SSF_FSR_FROM_OLDEST) reader->offset = vol->startOffset;
    else if (from == SSF_FSR_FROM_END) reader->offset = vol->endOffset;
    else if (from == SSF_FSR_FROM_LAST)
    {
        /* Is no data record known, or was it dropped by the ring or a Reset? Then the end */
        reader->offset = ((vol->lastOffset == SSF_FSR_OFFSET_NONE) ||
                          (vol->lastOffset < vol->startOffset)) ? vol->endOffset :
                         vol->lastOffset;
    }
    else reader->offset = vol->serviceCursor[consumer];
    reader->magic = SSF_FSR_READER_MAGIC;
}

/* --------------------------------------------------------------------------------------------- */
/* Locked entry point: argument checks, then the body under the volume lock.                     */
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
    _SSFFSRReaderInitBody(vol, reader, from, consumer);
    SSF_FSR_THREAD_SYNC_RELEASE(vol);
}

/* --------------------------------------------------------------------------------------------- */
/* Marks a failed port read at flash offset at, reader not moved; DEVICE, returns false.         */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFFSRReadFailed(SSFFSRReader_t *reader, uint32_t at, SSFFSROutcome_t *outcomeOutOpt)
{
    SSF_REQUIRE(reader != NULL);

    reader->isReadFailed = true;
    reader->readFailAt = at;
    _SSFFSRSetOutcome(outcomeOutOpt, SSF_FSR_OUTCOME_DEVICE);
    return false;
}

/* What a reader does next: read the record at its position, look again, or stop */
typedef enum
{
    SSF_FSR_STEP_READ,
    SSF_FSR_STEP_AGAIN,
    SSF_FSR_STEP_STOP
} SSFFSRStep_t;

/* --------------------------------------------------------------------------------------------- */
/* Moves the reader to the next sector: true if it got there with nothing skipped and isClean;   */
/* else false with the outcome set: DEVICE for a read failing not at damageAt, else CORRUPT      */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFFSRReaderNext(SSFFSRVol_t *vol, SSFFSRReader_t *reader, uint32_t damageAt,
                              bool isClean, SSFFSROutcome_t *outcomeOutOpt)
{
    SSFFSROutcome_t outcome;
    uint32_t failAt;

    SSF_REQUIRE(vol != NULL);
    SSF_REQUIRE(reader != NULL);

    /* OK, CORRUPT if a sector was skipped, or DEVICE */
    outcome = _SSFFSRReaderSkipSector(vol, reader, damageAt, &failAt);
    if ((outcome == SSF_FSR_OUTCOME_OK) && isClean) return true;
    if (outcome == SSF_FSR_OUTCOME_DEVICE)
    {
        /* Nothing lost so far? Then the retry looks at the reader's place again */
        if (isClean && (reader->skip == 1u)) reader->skip = 0;
        return _SSFFSRReadFailed(reader, failAt, outcomeOutOpt);
    }
    _SSFFSRSetOutcome(outcomeOutOpt, SSF_FSR_OUTCOME_CORRUPT);
    return false;
}

/* --------------------------------------------------------------------------------------------- */
/* Checks the reader is in the window and before the end, and finds its sector if unknown; true  */
/* if the reader has a valid position, else false with the outcome set.                          */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFFSRReaderLocate(SSFFSRVol_t *vol, SSFFSRReader_t *reader, bool isRetry,
                                uint32_t damageAt, SSFFSROutcome_t *outcomeOutOpt)
{
    SSFFSROutcome_t outcome;
    uint64_t offset;
    uint64_t start;
    uint64_t nonce;
    uint32_t seq;
    uint32_t failAt;
    uint16_t i;

    SSF_REQUIRE(vol != NULL);
    SSF_REQUIRE(reader != NULL);

    /* Was the reader's record dropped by the ring or a Reset? */
    if (reader->offset < vol->startOffset)
    {
        /* Yes, LOST, moved to the oldest record */
        reader->offset = vol->startOffset;
        reader->isPosValid = false;
        _SSFFSRSetOutcome(outcomeOutOpt, SSF_FSR_OUTCOME_LOST);
        return false;
    }
    /* Is the reader at the end? */
    if (reader->offset >= vol->endOffset)
    {
        /* Yes, END; a pending retry is kept */
        reader->isReadFailed = isRetry;
        _SSFFSRSetOutcome(outcomeOutOpt, SSF_FSR_OUTCOME_END);
        return false;
    }

    /* Is the cached position unknown, or its sector out of the window? */
    if ((reader->isPosValid == false) ||
        (reader->sequence < vol->oldestSequence))
    {
        /* Yes, find the sector; did a header read fail other than at the known damage? */
        outcome = _SSFFSRFindSector(vol, reader->offset, &i, &seq, &nonce, &start, &failAt);
        if ((outcome == SSF_FSR_OUTCOME_DEVICE) && (failAt != damageAt))
        { return _SSFFSRReadFailed(reader, failAt, outcomeOutOpt); }
        /* Was a header on the way bad? */
        if (outcome != SSF_FSR_OUTCOME_OK)
        {
            /* Yes, CORRUPT, moved to the sector after it */
            _SSFFSRReaderAt(reader, i, seq, nonce, start);
            _SSFFSRSetOutcome(outcomeOutOpt, SSF_FSR_OUTCOME_CORRUPT);
            return false;
        }
        offset = reader->offset;
        _SSFFSRReaderAt(reader, i, seq, nonce, start);
        reader->offset = offset;
        reader->pos = ((offset - start) > (SSF_FSR_SECTOR_SIZE - SSF_FSR_RECORD_AREA)) ?
                      SSF_FSR_SECTOR_SIZE : (SSF_FSR_RECORD_AREA + (uint32_t)(offset - start));
    }
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Sets *boundOut to the logical end of the reader's sector; READ if the reader is before it,    */
/* AGAIN if the reader moved on to the next sector, else STOP with the outcome set.              */
/* --------------------------------------------------------------------------------------------- */
static SSFFSRStep_t _SSFFSRReaderBound(SSFFSRVol_t *vol, SSFFSRReader_t *reader,
                                       uint32_t damageAt, uint64_t *boundOut,
                                       SSFFSROutcome_t *outcomeOutOpt)
{
    SSFFSRHeader_t hdr;
    uint32_t failAt;
    uint16_t next;
    bool isFail;

    SSF_REQUIRE(vol != NULL);
    SSF_REQUIRE(reader != NULL);
    SSF_REQUIRE(boundOut != NULL);

    /* Was the rest of the reader's sector given up by a call that then gave DEVICE? */
    if (reader->skip != 0)
    {
        /* Yes, go on from there: CORRUPT, or DEVICE at a further sector */
        (void)_SSFFSRReaderNext(vol, reader, damageAt, false, outcomeOutOpt);
        return SSF_FSR_STEP_STOP;
    }

    /* Is the reader in the head? Then the sector's logical end is the stream end */
    if (reader->sector == vol->head) *boundOut = vol->endOffset;
    else
    {
        /* No, the next sector's start; is it not known yet? */
        if (reader->sectorEnd == 0)
        {
            /* Yes, is there a next sector whose header follows this one? */
            if (_SSFFSRFindNext(vol, reader->sector, reader->sequence, &next, &hdr, &isFail))
            { reader->sectorEnd = hdr.sectorStart; }
            else
            {
                /* No, did the read fail other than at the known damage? Else skip: CORRUPT */
                failAt = SSF_FSR_SECTOR_OFFSET((reader->sector + 1u) % vol->sectorCount);
                if (isFail && (failAt != damageAt))
                {
                    (void)_SSFFSRReadFailed(reader, failAt, outcomeOutOpt);
                    return SSF_FSR_STEP_STOP;
                }
                (void)_SSFFSRReaderNext(vol, reader, damageAt, false, outcomeOutOpt);
                return SSF_FSR_STEP_STOP;
            }
        }
        *boundOut = reader->sectorEnd;
    }
    /* Is the reader past the sector's end? */
    if (reader->offset >= *boundOut)
    {
        /* Yes, the next sector; a sector skipped because its header is not ours: CORRUPT */
        return _SSFFSRReaderNext(vol, reader, damageAt, true, outcomeOutOpt) ?
               SSF_FSR_STEP_AGAIN : SSF_FSR_STEP_STOP;
    }
    return SSF_FSR_STEP_READ;
}

/* --------------------------------------------------------------------------------------------- */
/* Reads the record header at the reader into work and recOut, and the record's size; READ if    */
/* the record fits before bound and in the sector, AGAIN if a skip lost nothing, else STOP.      */
/* --------------------------------------------------------------------------------------------- */
static SSFFSRStep_t _SSFFSRReaderRecHdr(SSFFSRVol_t *vol, SSFFSRReader_t *reader,
                                        uint32_t damageAt, uint64_t bound, uint8_t *work,
                                        SSFFSRRecHdr_t *recOut, uint32_t *sizeOut,
                                        SSFFSROutcome_t *outcomeOutOpt)
{
    uint32_t base;
    bool isGood;

    SSF_REQUIRE(vol != NULL);
    SSF_REQUIRE(reader != NULL);
    SSF_REQUIRE(work != NULL);
    SSF_REQUIRE(recOut != NULL);
    SSF_REQUIRE(sizeOut != NULL);

    /* A position past the sector (a header changed since Mount) is never read */
    base = SSF_FSR_SECTOR_OFFSET(reader->sector) + reader->pos;
    isGood = (reader->pos <= (SSF_FSR_SECTOR_SIZE - SSF_FSR_REC_HDR_SIZE)) &&
             SSF_FSR_PORT_READ(vol->ctx, base, work, SSF_FSR_REC_HDR_SIZE);
    /* Did the header read fail other than at the known damage? */
    if ((isGood == false) && (reader->pos <= (SSF_FSR_SECTOR_SIZE - SSF_FSR_REC_HDR_SIZE)) &&
        (base != damageAt))
    {
        (void)_SSFFSRReadFailed(reader, base, outcomeOutOpt);
        return SSF_FSR_STEP_STOP;
    }
    /* Can the record header not be read or decoded, or does the record not fit? */
    if ((isGood == false) ||
        (_SSFFSRRecHdrDecode(work, SSF_FSR_REC_HDR_SIZE, recOut) == false) ||
        ((*sizeOut = SSF_FSR_RECORD_SIZE((uint32_t)recOut->length, _SSFFSRCheckSize(vol))) >
         (bound - reader->offset)) ||
        (*sizeOut > (SSF_FSR_SECTOR_SIZE - reader->pos)))
    {
        /* Yes, is the reader in the head? */
        if (reader->sector == vol->head)
        {
            /* Yes, the stream ends here */
            reader->offset = vol->endOffset;
            reader->isPosValid = false;
            _SSFFSRSetOutcome(outcomeOutOpt, SSF_FSR_OUTCOME_CORRUPT);
            return SSF_FSR_STEP_STOP;
        }
        /* No, skip the sector; an erased header is the unwritten rest of a torn sector, */
        /* and a rest too short for a header never held a record (FSR-10)                */
        isGood = (isGood && _SSFFSRIsErased(work, SSF_FSR_REC_HDR_SIZE)) ||
                 ((reader->pos > (SSF_FSR_SECTOR_SIZE - SSF_FSR_REC_HDR_SIZE)) &&
                  (reader->pos < SSF_FSR_SECTOR_SIZE));
        /* Was nothing lost: the next sector reached past such a rest? */
        return _SSFFSRReaderNext(vol, reader, damageAt, isGood, outcomeOutOpt) ?
               SSF_FSR_STEP_AGAIN : SSF_FSR_STEP_STOP;
    }
    return SSF_FSR_STEP_READ;
}

/* --------------------------------------------------------------------------------------------- */
/* Reads the next whole record into bufOut, else false with the reason in *outcomeOutOpt.        */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFFSRReadRecordBody(SSFFSRVol_t *vol, SSFFSRReader_t *reader, uint8_t *bufOut,
                                  size_t bufSize, size_t *recordLenOut,
                                  SSFFSROutcome_t *outcomeOutOpt)
{
    uint8_t work[SSF_FSR_REC_HDR_SIZE + SSF_FSR_MAX_CHECK_SIZE];
    uint8_t svc[SSF_FSR_SERVICE_LEN];
    SSFFSRRecHdr_t rec;
    SSFFSRStep_t step;
    uint8_t *dst;
    bool isService;
    uint64_t bound;
    uint32_t base;
    uint32_t size;
    SSFFSROutcome_t outcome;
    uint32_t failAt;
    uint32_t damageAt;
    bool isGood;
    bool isRetry;
#if SSF_FSR_ENABLE_ENCRYPTION == 1
    uint64_t recNonce = 0;
#endif /* SSF_FSR_ENABLE_ENCRYPTION */

    SSF_REQUIRE(vol != NULL);
    SSF_REQUIRE(reader != NULL);
    SSF_REQUIRE((bufOut != NULL) || (bufSize == 0));
    SSF_REQUIRE(recordLenOut != NULL);

    /* Only last call's failed read is damage if it fails again; END and BUF_TOO_SMALL keep it */
    isRetry = reader->isReadFailed;
    damageAt = isRetry ? reader->readFailAt : 0xfffffffful;
    reader->isReadFailed = false;
    *recordLenOut = 0;

    /* Is a failed read made again while the flash does not answer? */
    if (isRetry && (reader->offset >= vol->startOffset) && (reader->offset < vol->endOffset) &&
        (_SSFFSRIsAnswering(vol->ctx, vol->sectorCount) == false))
    {
        /* Yes, an outage is not damage: DEVICE, and nothing is passed (F7-02) */
        return _SSFFSRReadFailed(reader, damageAt, outcomeOutOpt);
    }
    for (;;)
    {
        /* Find the record header at the reader, past dropped records and sector ends */
        if (_SSFFSRReaderLocate(vol, reader, isRetry, damageAt, outcomeOutOpt) == false)
        { return false; }
        step = _SSFFSRReaderBound(vol, reader, damageAt, &bound, outcomeOutOpt);
        if (step == SSF_FSR_STEP_READ)
        {
            step = _SSFFSRReaderRecHdr(vol, reader, damageAt, bound, work, &rec, &size,
                                       outcomeOutOpt);
        }
        if (step == SSF_FSR_STEP_AGAIN) continue;
        if (step == SSF_FSR_STEP_STOP) return false;
        base = SSF_FSR_SECTOR_OFFSET(reader->sector) + reader->pos;

        /* Service records are checked like data records, into svc, but are never returned */
        isService = (rec.type == SSF_FSR_REC_TYPE_SERVICE);
        dst = isService ? svc : bufOut;

        /* Is it a data record too big for bufOut? */
        if ((isService == false) && (bufSize < rec.length))
        {
#if SSF_FSR_MAX_RECORD < 65535ul   /* Else no record is longer */
            /* Is it longer than this build's maximum, which bufOut could hold? */
            if ((rec.length > SSF_FSR_MAX_RECORD) && (bufSize >= SSF_FSR_MAX_RECORD))
            {
                /* Yes, pass it, or a reader with a buffer for any record would be stuck (F6-01) */
                reader->offset += size;
                reader->pos += size;
                memset(bufOut, 0, bufSize);
                _SSFFSRSetOutcome(outcomeOutOpt, SSF_FSR_OUTCOME_CORRUPT);
                return false;
            }
#endif
            /* No, report its length; a pending retry is kept */
            reader->isReadFailed = isRetry;
            *recordLenOut = rec.length;
            _SSFFSRSetOutcome(outcomeOutOpt, SSF_FSR_OUTCOME_BUF_TOO_SMALL);
            return false;
        }
        failAt = base + SSF_FSR_REC_HDR_SIZE;
        isGood = SSF_FSR_PORT_READ(vol->ctx, failAt, dst, rec.length);
        /* Was the payload read? */
        if (isGood)
        {
            /* Yes, read the check after it */
            failAt += rec.length;
            isGood = SSF_FSR_PORT_READ(vol->ctx, failAt, &work[SSF_FSR_REC_HDR_SIZE],
                                       _SSFFSRCheckSize(vol));
        }
        /* Did a read fail other than at the known damage? */
        if ((isGood == false) && (failAt != damageAt))
        {
            /* Yes, nothing partly read is left in dst */
            if (rec.length > 0) memset(dst, 0, rec.length);
            return _SSFFSRReadFailed(reader, failAt, outcomeOutOpt);
        }
        outcome = SSF_FSR_OUTCOME_CORRUPT;
#if SSF_FSR_ENABLE_ENCRYPTION == 1
        /* Is the volume encrypted? */
        if (vol->encrypted)
        {
            /* Yes, a record that cannot be read is CORRUPT; one failing its tag is AUTH_FAIL */
            if (isGood) outcome = SSF_FSR_OUTCOME_AUTH_FAIL;

            /* Was it read? */
            if (isGood)
            {
                /* Yes, the tag over the ciphertext in dst */
                SSFAESCMACContext_t cmac;
                uint8_t tag[SSF_FSR_TAG_SIZE];

                recNonce = _SSFFSRGetU64(&work[SSF_FSR_REC_HDR_SIZE + SSF_FSR_TAG_SIZE]);
                _SSFFSRTagBegin(vol, &cmac, reader->sequence, reader->nonce, reader->offset,
                                recNonce, work);
                SSFAESCMACUpdate(&cmac, dst, rec.length);
                SSFAESCMACEnd(&cmac, tag, sizeof(tag));
                isGood = SSFCryptCTMemEq(tag, &work[SSF_FSR_REC_HDR_SIZE], SSF_FSR_TAG_SIZE);
                SSFCryptSecureZero(tag, sizeof(tag));
            }
            /* Is the tag good? Decrypt in place; a bad one wipes dst */
            if (isGood)
            {
                _SSFFSRDecrypt(vol, reader->sequence, recNonce, reader->pos, dst,
                               rec.length);
            }
            else SSFCryptSecureZero(dst, rec.length);
        }
        else
#endif /* SSF_FSR_ENABLE_ENCRYPTION */
        {
            /* No, check the CRC-32 */
            isGood = isGood && (SSF_GETU32LE(&work[SSF_FSR_REC_HDR_SIZE]) ==
                                SSFCRC32(dst, rec.length, SSFCRC32(work, SSF_FSR_REC_HDR_SIZE,
                                                                SSF_CRC32_INITIAL)));
        }
        reader->offset += size;
        reader->pos += size;
        /* Did the record fail its check? */
        if (isGood == false)
        {
            /* Yes, nothing that failed its check is left in dst */
            memset(dst, 0, rec.length);
            _SSFFSRSetOutcome(outcomeOutOpt, outcome);
            return false;
        }
        /* Is it a service record? */
        if (isService) continue;
        *recordLenOut = rec.length;
        _SSFFSRSetOutcome(outcomeOutOpt, SSF_FSR_OUTCOME_OK);
        return true;
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Locked entry point: argument checks, then the body under the volume lock.                     */
/* --------------------------------------------------------------------------------------------- */
bool SSFFSRReadRecord(SSFFSRVol_t *vol, SSFFSRReader_t *reader, uint8_t *bufOut, size_t bufSize,
                      size_t *recordLenOut, SSFFSROutcome_t *outcomeOutOpt)
{
    bool result;

    SSF_REQUIRE(vol != NULL);
    SSF_REQUIRE(vol->magic == SSF_FSR_INIT_MAGIC);
    SSF_REQUIRE(_SSFFSRIsReaderOf(reader, vol));
    SSF_REQUIRE((bufOut != NULL) || (bufSize == 0));
    SSF_REQUIRE(recordLenOut != NULL);

    SSF_FSR_THREAD_SYNC_ACQUIRE(vol);
    result = _SSFFSRReadRecordBody(vol, reader, bufOut, bufSize, recordLenOut, outcomeOutOpt);
    SSF_FSR_WIPE_STACK(vol->encrypted);
    SSF_FSR_THREAD_SYNC_RELEASE(vol);
    return result;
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
/* Returns true if consumer's records before throughOffset are recorded as serviced.             */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFFSRServiceBody(SSFFSRVol_t *vol, uint8_t consumer, uint64_t throughOffset,
                               SSFFSROutcome_t *outcomeOutOpt)
{
    SSFFSROutcome_t outcome;
    uint64_t cursors[SSF_FSR_CURSOR_SLOTS];
    uint8_t payload[SSF_FSR_SERVICE_LEN];
    uint32_t size;

    SSF_REQUIRE(vol != NULL);
    SSF_REQUIRE(consumer < SSF_FSR_MAX_CONSUMERS);

    /* Is there nothing new? */
    if (throughOffset <= vol->serviceCursor[consumer])
    {
        /* Yes, nothing written */
        _SSFFSRSetOutcome(outcomeOutOpt, SSF_FSR_OUTCOME_UNCHANGED);
        return true;
    }

    size = SSF_FSR_RECORD_SIZE(SSF_FSR_SERVICE_LEN, _SSFFSRCheckSize(vol));
    /* Is the head closed or without room, or its last record torn data? A record after that    */
    /* would make it read as damaged, not passed over by FROM_LAST, from the next Mount on       */
    if (vol->isHeadClosed || vol->isLastTorn || (size > (SSF_FSR_SECTOR_SIZE - vol->headPos)))
    {
        /* Yes, the new sector's header carries the new cursor, no record */
        memcpy(cursors, vol->serviceCursor, sizeof(cursors));
        cursors[consumer] = throughOffset;
        outcome = _SSFFSROpenSector(vol, vol->streamStart, cursors);
        if (outcome != SSF_FSR_OUTCOME_OK)
        {
            _SSFFSRSetOutcome(outcomeOutOpt, outcome);
            return false;
        }
        _SSFFSREraseAhead(vol);
    }
    else
    {
        /* No, a service record; the cursor moves only once it is on flash */
        _SSFFSRPutU64(payload, throughOffset);
        if (_SSFFSRProgramRecord(vol, SSF_FSR_REC_TYPE_SERVICE, consumer, payload,
                                 SSF_FSR_SERVICE_LEN) == false)
        {
            _SSFFSRSetOutcome(outcomeOutOpt, SSF_FSR_OUTCOME_DEVICE);
            return false;
        }
        vol->serviceCursor[consumer] = throughOffset;
    }
    _SSFFSRSetOutcome(outcomeOutOpt, SSF_FSR_OUTCOME_OK);
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Locked entry point: argument checks, then the body under the volume lock.                     */
/* --------------------------------------------------------------------------------------------- */
bool SSFFSRService(SSFFSRVol_t *vol, uint8_t consumer, uint64_t throughOffset,
                   SSFFSROutcome_t *outcomeOutOpt)
{
    bool result = false;
    bool isValid;

    SSF_REQUIRE(vol != NULL);
    SSF_REQUIRE(vol->magic == SSF_FSR_INIT_MAGIC);
    SSF_REQUIRE(consumer < SSF_FSR_MAX_CONSUMERS);

    /* The offset checks read state Append changes: under the lock, released before asserting */
    SSF_FSR_THREAD_SYNC_ACQUIRE(vol);
    isValid = (throughOffset <= vol->serviceCursor[consumer]) ||
              ((throughOffset <= vol->endOffset) && _SSFFSRIsBoundary(vol, throughOffset));
    if (isValid) result = _SSFFSRServiceBody(vol, consumer, throughOffset, outcomeOutOpt);
    SSF_FSR_WIPE_STACK(vol->encrypted);
    SSF_FSR_THREAD_SYNC_RELEASE(vol);
    SSF_REQUIRE(isValid);
    return result;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns consumer's service cursor: the logical offset of its oldest unserviced record.        */
/* --------------------------------------------------------------------------------------------- */
static uint64_t _SSFFSRServiceTellBody(SSFFSRVol_t *vol, uint8_t consumer)
{
    SSF_REQUIRE(vol != NULL);
    SSF_REQUIRE(consumer < SSF_FSR_MAX_CONSUMERS);

    return vol->serviceCursor[consumer];
}

/* --------------------------------------------------------------------------------------------- */
/* Locked entry point: argument checks, then the body under the volume lock.                     */
/* --------------------------------------------------------------------------------------------- */
uint64_t SSFFSRServiceTell(SSFFSRVol_t *vol, uint8_t consumer)
{
    uint64_t result;

    SSF_REQUIRE(vol != NULL);
    SSF_REQUIRE(vol->magic == SSF_FSR_INIT_MAGIC);
    SSF_REQUIRE(consumer < SSF_FSR_MAX_CONSUMERS);

    SSF_FSR_THREAD_SYNC_ACQUIRE(vol);
    result = _SSFFSRServiceTellBody(vol, consumer);
    SSF_FSR_THREAD_SYNC_RELEASE(vol);
    return result;
}

#if SSF_CONFIG_FSR_UNIT_TEST == 1
/* --------------------------------------------------------------------------------------------- */
/* Unit test hooks for the on-flash encoders and decoders.                                       */
/* --------------------------------------------------------------------------------------------- */
void _SSFFSRHeaderEncodeForTest(const SSFFSRHeader_t *hdr, uint8_t *bufOut, size_t bufSize)
{
    SSF_REQUIRE(hdr != NULL);
    SSF_REQUIRE(bufOut != NULL);

    _SSFFSRHeaderEncode(hdr, bufOut, bufSize);
}

bool _SSFFSRHeaderDecodeForTest(const uint8_t *buf, size_t bufLen, SSFFSRHeader_t *hdrOut)
{
    SSF_REQUIRE(buf != NULL);
    SSF_REQUIRE(hdrOut != NULL);

    return _SSFFSRHeaderDecode(buf, bufLen, hdrOut);
}

void _SSFFSRRecHdrEncodeForTest(const SSFFSRRecHdr_t *rec, uint8_t *bufOut, size_t bufSize)
{
    SSF_REQUIRE(rec != NULL);
    SSF_REQUIRE(bufOut != NULL);

    _SSFFSRRecHdrEncode(rec, bufOut, bufSize);
}

bool _SSFFSRRecHdrDecodeForTest(const uint8_t *buf, size_t bufLen, SSFFSRRecHdr_t *recOut)
{
    SSF_REQUIRE(buf != NULL);
    SSF_REQUIRE(recOut != NULL);

    return _SSFFSRRecHdrDecode(buf, bufLen, recOut);
}
#endif /* SSF_CONFIG_FSR_UNIT_TEST */
