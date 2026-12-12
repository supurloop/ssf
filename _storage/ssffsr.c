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

/* --------------------------------------------------------------------------------------------- */
/* Module variables                                                                              */
/* --------------------------------------------------------------------------------------------- */
static uint32_t _ssffsrMountCount;     /* Source of mount ids that tie readers to a mount */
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
/* Encodes hdr into the SSF_FSR_RECORD_AREA bytes programmed for a sector header (S23); the      */
/* bytes after the CRC are zero padding.                                                         */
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
    SSF_PUTU32LE(&bufOut[100], SSFCRC32(bufOut, 100u, SSF_CRC32_INITIAL));
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if buf holds a sector header (magic and CRC good), decoded into hdrOut; version, */
/* flags and geometry are returned as stored for the caller to judge.                            */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFFSRHeaderDecode(const uint8_t *buf, size_t bufLen, SSFFSRHeader_t *hdrOut)
{
    uint8_t c;

    SSF_REQUIRE(buf != NULL);
    SSF_REQUIRE(bufLen >= SSF_FSR_HEADER_SIZE);
    SSF_REQUIRE(hdrOut != NULL);

    memset(hdrOut, 0, sizeof(SSFFSRHeader_t));
    if (SSF_GETU32LE(&buf[0]) != SSF_FSR_HEADER_MAGIC) return false;
    if (SSF_GETU32LE(&buf[100]) != SSFCRC32(buf, 100u, SSF_CRC32_INITIAL)) return false;
    hdrOut->version = buf[4];
    hdrOut->flags = buf[5];
    hdrOut->programUnit = buf[6];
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
/* Returns true if rec is a record header the decoder accepts (S25).                             */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFFSRIsRecHdrValid(const SSFFSRRecHdr_t *rec)
{
    SSF_REQUIRE(rec != NULL);

    if (rec->type == SSF_FSR_REC_TYPE_DATA)
    {
#if SSF_FSR_MAX_RECORD < 65535ul
        if (rec->length > SSF_FSR_MAX_RECORD) return false;
#endif /* At 65535 every u16 length fits (and the test would warn as always false) */
        return (rec->length > 0) && (rec->consumer == 0);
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
/* Returns true if buf holds a valid record header (CRC, type, length, consumer), decoded into   */
/* recOut.                                                                                       */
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
/* Reads len bytes at offset into buf, once more if the read fails: only the same read failing   */
/* twice in a row is taken as damage, as for readers (audit 3 R01, HD01 a). Returns false then.  */
/* For reads where false means a tear or damage, not DEVICE (Mount's record scan, blank checks). */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFFSRReadAgain(void *ctx, uint32_t offset, uint8_t *buf, size_t len)
{
    return SSF_FSR_PORT_READ(ctx, offset, buf, len) || SSF_FSR_PORT_READ(ctx, offset, buf, len);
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
        if (_SSFFSRReadAgain(ctx, offset + done, work, chunk) == false) return false;
        if (_SSFFSRIsErased(work, chunk) == false) return false;
    }
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if sector i was erased and reads back fully erased (D116).                       */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFFSREraseVerify(void *ctx, uint16_t i)
{
    if (SSF_FSR_PORT_ERASE_START(ctx, SSF_FSR_SECTOR_OFFSET(i)) == false) return false;
    return _SSFFSRIsBlank(ctx, SSF_FSR_SECTOR_OFFSET(i), SSF_FSR_SECTOR_SIZE);
}

#if SSF_FSR_ENABLE_ENCRYPTION == 1
/* --------------------------------------------------------------------------------------------- */
/* Writes the tag of the encoded header buf, AES-CMAC under hdrKey over the bytes before the     */
/* tag (CRC included), into tagOut (crypto audit USE-03, USE-06).                                */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSRHeaderTag(const uint8_t *hdrKey, const uint8_t *buf,
                             uint8_t tagOut[SSF_FSR_TAG_SIZE])
{
    SSFAESCMACContext_t cmac;

    SSF_REQUIRE((hdrKey != NULL) && (buf != NULL) && (tagOut != NULL));

    memset(&cmac, 0, sizeof(cmac));   /* Begin reads the magic: never an indeterminate one */
    SSFAESCMACBegin(&cmac, hdrKey, SSF_FSR_KEY_SIZE);
    SSFAESCMACUpdate(&cmac, buf, SSF_FSR_HEADER_TAG_AT);
    SSFAESCMACEnd(&cmac, tagOut, SSF_FSR_TAG_SIZE);
}
#endif /* SSF_FSR_ENABLE_ENCRYPTION */

/* --------------------------------------------------------------------------------------------- */
/* Returns true if the encoded header buf may be trusted on volOpt: always without a volume or   */
/* on an unencrypted one, else only if its tag verifies under the volume's header key.           */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFFSRIsHeaderAuthentic(const SSFFSRVol_t *volOpt, const uint8_t *buf)
{
    SSF_REQUIRE(buf != NULL);

#if SSF_FSR_ENABLE_ENCRYPTION == 1
    if ((volOpt != NULL) && volOpt->encrypted)
    {
        uint8_t tag[SSF_FSR_TAG_SIZE];

        _SSFFSRHeaderTag(volOpt->hdrKey, buf, tag);
        return SSFCryptCTMemEq(tag, &buf[SSF_FSR_HEADER_TAG_AT], SSF_FSR_TAG_SIZE);
    }
#else
    SSF_UNUSED_PTR(volOpt);
#endif /* SSF_FSR_ENABLE_ENCRYPTION */
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Reads the header of sector i into hdrOut (its bytes into rawOutOpt, SSF_FSR_HEADER_SIZE);     */
/* returns true if it decodes and, on an encrypted volOpt, authenticates (one that does not      */
/* counts as one that does not decode). *isFailOutOpt is true when the read itself failed, as    */
/* opposed to a header that is blank or does not decode.                                         */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFFSRReadHeaderOrFail(const SSFFSRVol_t *volOpt, void *ctx, uint16_t i,
                                    SSFFSRHeader_t *hdrOut, uint8_t *rawOutOpt,
                                    bool *isFailOutOpt)
{
    uint8_t raw[SSF_FSR_HEADER_SIZE];
    uint8_t *buf = (rawOutOpt != NULL) ? rawOutOpt : raw;
    bool isRead;

    SSF_REQUIRE(hdrOut != NULL);

    isRead = SSF_FSR_PORT_READ(ctx, SSF_FSR_SECTOR_OFFSET(i), buf, SSF_FSR_HEADER_SIZE);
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
/* Reads the header of sector i into hdrOut; returns true if it decodes. A read that fails is    */
/* tried once more; failing twice it counts as a header that does not decode: a unit that never  */
/* reads back (ECC after a cut) must not stop Mount or a sector open (audit 3 R03, HD02).        */
/* *isFailOutOpt is true if both reads failed: every header so is a device that does not answer  */
/* (audit 5 R01).                                                                                */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFFSRReadHeader(const SSFFSRVol_t *volOpt, void *ctx, uint16_t i,
                              SSFFSRHeader_t *hdrOut, uint8_t *rawOutOpt, bool *isFailOutOpt)
{
    bool isFail;
    bool isOk;

    isOk = _SSFFSRReadHeaderOrFail(volOpt, ctx, i, hdrOut, rawOutOpt, &isFail);
    if (isFail) isOk = _SSFFSRReadHeaderOrFail(volOpt, ctx, i, hdrOut, rawOutOpt, &isFail);
    if (isFailOutOpt != NULL) *isFailOutOpt = isFail;
    return isOk;
}

#if SSF_FSR_ENABLE_ENCRYPTION == 1
/* --------------------------------------------------------------------------------------------- */
/* Derives the subkeys (optional) and key check value from key and salt (section 19.2, S36):     */
/* HKDF-SHA256 with the salt, distinct info labels. Part of the on-flash format.                 */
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
/* Fills block with the first counter block of the record at pos of the sector with sequence     */
/* seq, whose own random nonce is recNonce: sequence || position || record nonce, big endian;    */
/* the 128-bit counter then counts up from it (section 19.2). A record written at a position     */
/* that a rollback emptied draws a new nonce, so no keystream repeats (audit 6 R01).             */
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
/* Starts cmacOut on a record's tag: sequence (4) || logical offset (8) || sector nonce (8) ||   */
/* record nonce (8) || record header (8), then the caller adds the ciphertext (section 19.2).    */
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
/* Decrypts len bytes of bufInOut in place: the record at pos of the sector with sequence seq    */
/* and record nonce recNonce.                                                                    */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSRDecrypt(const SSFFSRVol_t *vol, uint32_t seq, uint64_t recNonce, uint32_t pos,
                           uint8_t *bufInOut, size_t len)
{
    SSFAESCTRContext_t ctr;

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
           ((hdr->flags & (uint8_t)~(SSF_FSR_HEADER_FLAG_ENCRYPTED | SSF_FSR_HEADER_FLAG_SKIP)) ==
            0) &&
           (hdr->programUnit == SSF_FSR_PROGRAM_UNIT) &&
           (hdr->sectorSize == SSF_FSR_SECTOR_SIZE) && (hdr->sectorCount == n) &&
           (hdr->sectorIndex == i);
}

/* --------------------------------------------------------------------------------------------- */
/* Returns the sequence of the window sector before one with sequence seq whose header has       */
/* SSF_FSR_HEADER_FLAG_SKIP set or not (S37); 0 when there can be none.                          */
/* --------------------------------------------------------------------------------------------- */
static uint32_t _SSFFSRPrevSequence(uint32_t seq, bool isSkip)
{
    uint32_t step = isSkip ? 2u : 1u;

    return (seq > step) ? (seq - step) : 0;
}

/* --------------------------------------------------------------------------------------------- */
/* Copies the payload bytes of a chunk read at record byte done into payloadOutOpt, if given.    */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSRKeepPayload(uint8_t *payloadOutOpt, uint32_t done, const uint8_t *chunkBuf,
                               size_t chunk)
{
    size_t i;

    if (payloadOutOpt == NULL) return;
    for (i = 0; i < chunk; i++)
    {
        if ((done + i) >= SSF_FSR_REC_HDR_SIZE)
        { payloadOutOpt[done + i - SSF_FSR_REC_HDR_SIZE] = chunkBuf[i]; }
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if the check of the record at pos in sector i (sequence seq, nonce, logical      */
/* start; header rec) is good: its CRC-32, or its tag on an encrypted volume (streamed over the  */
/* ciphertext on flash). With payloadOutOpt (rec->length bytes), the payload as checked is       */
/* copied out, decrypted if the check is good: one read, so a read that differs later cannot     */
/* change it (audit R03).                                                                        */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFFSRIsRecordGood(const SSFFSRVol_t *vol, uint16_t i, uint32_t seq, uint64_t nonce,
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
    if (vol->encrypted)
    {
        SSFAESCMACContext_t cmac;
        uint8_t tag[SSF_FSR_TAG_SIZE];
        uint64_t recNonce;
        bool isGood;

        /* The tag binds the sector's sequence and nonce, the record's logical offset and its */
        /* own nonce, stored after the tag (audit 6 R01)                                      */
        if ((_SSFFSRReadAgain(vol->ctx, offset, stored, SSF_FSR_REC_HDR_SIZE) == false) ||
            (_SSFFSRReadAgain(vol->ctx, offset + len, &stored[SSF_FSR_REC_HDR_SIZE],
                              SSF_FSR_ENC_CHECK_SIZE) == false))
        { return false; }
        recNonce = _SSFFSRGetU64(&stored[SSF_FSR_REC_HDR_SIZE + SSF_FSR_TAG_SIZE]);
        _SSFFSRTagBegin(vol, &cmac, seq, nonce, start + (pos - SSF_FSR_RECORD_AREA), recNonce,
                        stored);
        for (done = SSF_FSR_REC_HDR_SIZE; done < len; done += (uint32_t)chunk)
        {
            chunk = SSF_MIN((size_t)(len - done), sizeof(work));
            if (_SSFFSRReadAgain(vol->ctx, offset + done, work, chunk) == false)
            {
                SSFAESCMACDeInit(&cmac);
                return false;
            }
            SSFAESCMACUpdate(&cmac, work, chunk);
            _SSFFSRKeepPayload(payloadOutOpt, done, work, chunk);
        }
        SSFAESCMACEnd(&cmac, tag, sizeof(tag));
        isGood = SSFCryptCTMemEq(&stored[SSF_FSR_REC_HDR_SIZE], tag, SSF_FSR_TAG_SIZE);
        if (isGood && (payloadOutOpt != NULL))
        { _SSFFSRDecrypt(vol, seq, recNonce, pos, payloadOutOpt, rec->length); }
        return isGood;
    }
#endif /* SSF_FSR_ENABLE_ENCRYPTION */

    /* CRC-32 over the record header and the payload, then compare with the stored check */
    for (done = 0; done < len; done += (uint32_t)chunk)
    {
        chunk = SSF_MIN((size_t)(len - done), sizeof(work));
        if (_SSFFSRReadAgain(vol->ctx, offset + done, work, chunk) == false) return false;
        crc = SSFCRC32(work, chunk, crc);
        _SSFFSRKeepPayload(payloadOutOpt, done, work, chunk);
    }
    if (_SSFFSRReadAgain(vol->ctx, offset + len, stored, SSF_FSR_REC_CRC_SIZE) == false)
    { return false; }
    return SSF_GETU32LE(stored) == crc;
}

/* --------------------------------------------------------------------------------------------- */
/* Walks the head sector's records: sets headPos, isHeadClosed and lastOffset and raises the     */
/* service cursors from good service records. A torn tail (undecodable header, record past the   */
/* sector end, bad last check, or anything not blank after the last record) closes the head      */
/* (S28, S29).                                                                                   */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSRScanHead(SSFFSRVol_t *vol)
{
    uint8_t buf[SSF_FSR_REC_HDR_SIZE];
    uint8_t payload[SSF_FSR_SERVICE_LEN];
    SSFFSRRecHdr_t rec;
    uint32_t base;
    uint32_t pos = SSF_FSR_RECORD_AREA;
    uint32_t lastPos = 0;
    uint32_t dataPos = 0;              /* Newest data record, 0 if none */
    uint32_t prevDataPos = 0;          /* The data record before it, 0 if none */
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
        if (_SSFFSRReadAgain(vol->ctx, base + pos, buf, sizeof(buf)) == false)
        { isTorn = true; break; }
        if (_SSFFSRIsErased(buf, sizeof(buf))) break;
        if (_SSFFSRRecHdrDecode(buf, sizeof(buf), &rec) == false) { isTorn = true; break; }
        size = SSF_FSR_RECORD_SIZE((uint32_t)rec.length, _SSFFSRCheckSize(vol));
        if (size > (SSF_FSR_SECTOR_SIZE - pos)) { isTorn = true; break; }
        isLast = true;
        lastPos = pos;
        isLastGood = false;
        if (rec.type == SSF_FSR_REC_TYPE_DATA)
        {
            prevDataPos = dataPos;
            dataPos = pos;
        }

        /* A good service record raises its consumer's cursor (never lowers it) */
        if (rec.type == SSF_FSR_REC_TYPE_SERVICE)
        {
            /* Checked, decrypted and decoded from one read (audit R03); decode fixed its length */
            isLastGood = _SSFFSRIsRecordGood(vol, vol->head, vol->headSequence, vol->headNonce,
                                             vol->headStart, pos, &rec, payload);
            if (isLastGood)
            {
                through = _SSFFSRGetU64(payload);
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
        {
            isLastGood = _SSFFSRIsRecordGood(vol, vol->head, vol->headSequence, vol->headNonce,
                                             vol->headStart, lastPos, &rec, NULL);
        }
        if (isLastGood == false)
        {
            isTorn = true;
            pos = lastPos;
            if (dataPos == lastPos) dataPos = prevDataPos;
        }
    }

    /* A torn program can clear bits after a header that still reads erased (S06 amended) */
    if ((isTorn == false) &&
        (_SSFFSRIsBlank(vol->ctx, base + pos, SSF_FSR_SECTOR_SIZE - pos) == false))
    { isTorn = true; }
    vol->headPos = pos;
    vol->isHeadClosed = isTorn;
    vol->isHeadTorn = isTorn;

    /* No data record in the head: the end (Mount then looks in older sectors) */
    if (dataPos == 0) dataPos = pos;
    vol->lastOffset = vol->headStart + (dataPos - SSF_FSR_RECORD_AREA);
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if the sector after sector i of n has no valid header but a header region that   */
/* is not erased (or cannot be read): a head whose header decayed may have used the sequence     */
/* after i's (S37). A torn header program or erase there also counts (the skip is harmless).     */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFFSRIsLostAfter(const SSFFSRVol_t *volOpt, void *ctx, uint16_t i, uint16_t n)
{
    SSFFSRHeader_t h;
    uint16_t j = (uint16_t)((i + 1u) % n);

    return (_SSFFSRReadHeader(volOpt, ctx, j, &h, NULL, NULL) == false) &&
           (_SSFFSRIsBlank(ctx, SSF_FSR_SECTOR_OFFSET(j), SSF_FSR_HEADER_SIZE) == false);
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
/* Sets winOut to the window of at most maxCount sectors that ends at sector i (sequence seq,    */
/* skip flag isSkip, start sectorStart): walking back while each sector continues the ring       */
/* under the same key and salt and starts at or after streamStart (S30 b: stop at a sector with  */
/* no header; one that never reads back counts as none, HD02).                                   */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSRWalkWindow(const SSFFSRVol_t *vol, uint16_t i, uint32_t seq, bool isSkip,
                              uint64_t sectorStart, uint64_t streamStart, uint16_t maxCount,
                              SSFFSRWindow_t *winOut)
{
    SSFFSRHeader_t h;
    uint32_t expect;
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
    expect = _SSFFSRPrevSequence(seq, isSkip);
    while ((winOut->count < maxCount) && (expect != 0))
    {
        j = (uint16_t)((winOut->oldest + n - 1u) % n);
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
        expect = _SSFFSRPrevSequence(h.sequence, (h.flags & SSF_FSR_HEADER_FLAG_SKIP) != 0);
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
/* Reads the header of window sector i into hdrOut and returns true if it is ours with sequence  */
/* seq.                                                                                          */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFFSRReadWindowHeader(const SSFFSRVol_t *vol, uint16_t i, uint32_t seq,
                                    SSFFSRHeader_t *hdrOut)
{
    SSF_REQUIRE(vol != NULL);
    SSF_REQUIRE(hdrOut != NULL);

    return _SSFFSRReadHeader(vol, vol->ctx, i, hdrOut, NULL, NULL) &&
           _SSFFSRIsHeaderOurs(hdrOut, i, vol->sectorCount) && (hdrOut->sequence == seq);
}

/* --------------------------------------------------------------------------------------------- */
/* With no data record in the head, sets lastOffset to the newest data record of the window      */
/* sectors before it (fsr_from_last LD01 a). In each sector the walk stops at a record header    */
/* that cannot be read or does not fit, as readers do: the newest data record before it counts   */
/* (LD02 a). When that record is the last one reached, its check is tested as the head scan      */
/* does (S29): a cut may have torn it, so the data record before it counts (audit 2 R03). A      */
/* sector header that cannot be read ends the walk: readers cannot find offsets older than it.   */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSRFindLastData(SSFFSRVol_t *vol)
{
    uint8_t buf[SSF_FSR_REC_HDR_SIZE];
    SSFFSRHeader_t hdr;
    SSFFSRRecHdr_t rec;
    SSFFSRRecHdr_t dataRec;
    uint64_t bound;
    uint64_t offset;
    uint64_t dataOffset;
    uint64_t prevOffset;
    uint32_t expect;
    uint32_t pos;
    uint32_t dataPos;
    uint32_t size;
    uint16_t k;
    uint16_t j;
    bool isFound = false;
    bool isPrev;
    bool isLastData;

    SSF_REQUIRE(vol != NULL);

    bound = vol->headStart;
    expect = _SSFFSRPrevSequence(vol->headSequence, vol->isHeadSkip);
    for (k = 1; (k < vol->windowCount) && (isFound == false); k++)
    {
        j = (uint16_t)((vol->head + vol->sectorCount - k) % vol->sectorCount);
        if (_SSFFSRReadWindowHeader(vol, j, expect, &hdr) == false) return;
        offset = hdr.sectorStart;
        pos = SSF_FSR_RECORD_AREA;
        dataOffset = 0;
        prevOffset = 0;
        dataPos = 0;
        isPrev = false;
        isLastData = false;
        memset(&dataRec, 0, sizeof(dataRec));
        while ((offset < bound) && (pos <= (SSF_FSR_SECTOR_SIZE - SSF_FSR_REC_HDR_SIZE)))
        {
            if ((_SSFFSRReadAgain(vol->ctx, SSF_FSR_SECTOR_OFFSET(j) + pos, buf,
                                  sizeof(buf)) == false) ||
                (_SSFFSRRecHdrDecode(buf, sizeof(buf), &rec) == false)) break;
            size = SSF_FSR_RECORD_SIZE((uint32_t)rec.length, _SSFFSRCheckSize(vol));
            if ((size > (bound - offset)) || (size > (SSF_FSR_SECTOR_SIZE - pos))) break;
            isLastData = (rec.type == SSF_FSR_REC_TYPE_DATA);
            if (isLastData)
            {
                isPrev = isFound;
                prevOffset = dataOffset;
                dataOffset = offset;
                dataPos = pos;
                memcpy(&dataRec, &rec, sizeof(dataRec));
                isFound = true;
            }
            offset += size;
            pos += size;
        }

        /* The last record reached, if it is the newest data record, may be torn */
        if (isLastData &&
            (_SSFFSRIsRecordGood(vol, j, hdr.sequence, hdr.nonce, hdr.sectorStart, dataPos,
                                 &dataRec, NULL) == false))
        {
            isFound = isPrev;
            dataOffset = prevOffset;
        }
        if (isFound) vol->lastOffset = dataOffset;
        bound = hdr.sectorStart;
        expect = _SSFFSRPrevSequence(hdr.sequence, (hdr.flags & SSF_FSR_HEADER_FLAG_SKIP) != 0);
    }
}

#if SSF_FSR_ENABLE_ENCRYPTION == 1
/* --------------------------------------------------------------------------------------------- */
/* Returns true if header h (encoded as raw) can be the head of a volume mounted with keyOpt     */
/* (always without a key): encrypted, its key check value right under its own salt, and its tag  */
/* good under the header key of that salt (crypto audit USE-06). The salt's keys are derived     */
/* into vol once per salt (*isDerivedInOut).                                                     */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFFSRIsHeadCandidate(SSFFSRVol_t *vol, const uint8_t *keyOpt,
                                   const SSFFSRHeader_t *h, const uint8_t *raw,
                                   bool *isDerivedInOut)
{
    uint8_t tag[SSF_FSR_TAG_SIZE];

    SSF_REQUIRE((vol != NULL) && (h != NULL) && (raw != NULL) && (isDerivedInOut != NULL));

    if (keyOpt == NULL) return true;
    if ((h->flags & SSF_FSR_HEADER_FLAG_ENCRYPTED) == 0) return false;
    if ((*isDerivedInOut == false) || (memcmp(vol->salt, h->salt, SSF_FSR_SALT_SIZE) != 0))
    {
        memcpy(vol->salt, h->salt, SSF_FSR_SALT_SIZE);
        _SSFFSRDeriveKeys(keyOpt, vol->salt, NULL, NULL, vol->hdrKey, vol->kcv);
        *isDerivedInOut = true;
    }
    if (SSFCryptCTMemEq(vol->kcv, h->kcv, SSF_FSR_KCV_SIZE) == false) return false;
    _SSFFSRHeaderTag(vol->hdrKey, raw, tag);
    return SSFCryptCTMemEq(tag, &raw[SSF_FSR_HEADER_TAG_AT], SSF_FSR_TAG_SIZE);
}
#endif /* SSF_FSR_ENABLE_ENCRYPTION */

static uint64_t _SSFFSRBoundaryAtOrBefore(const SSFFSRVol_t *vol, uint64_t offset);

/* --------------------------------------------------------------------------------------------- */
/* Rebuilds vol's ring from flash: head, window and head sector (section 15.2). Writes nothing.  */
/* --------------------------------------------------------------------------------------------- */
static SSFFSROutcome_t _SSFFSRMountScan(SSFFSRVol_t *vol, const uint8_t *keyOpt)
{
    SSFFSRHeader_t hdr;
    SSFFSRHeader_t h;
    SSFFSRWindow_t win;
    uint8_t raw[SSF_FSR_HEADER_SIZE];
    uint16_t n;
    uint16_t i;
    uint16_t fails = 0;
    bool isAny = false;
    bool isAnyDecoded = false;
    bool isFail;
#if SSF_FSR_ENABLE_ENCRYPTION == 1
    bool isDerived = false;
#endif /* SSF_FSR_ENABLE_ENCRYPTION */

    SSF_REQUIRE(vol != NULL);

    /* The head is the newest decodable header of any version; with a key, the newest one that */
    /* authenticates under it (USE-06). A read that fails once is read again (R01); one that   */
    /* never reads back counts as no header, as decay (audit 3 HD02); none that reads back is  */
    /* a device that does not answer, not a blank one (audit 5 R01)                            */
    n = vol->sectorCount;
    memset(&hdr, 0, sizeof(hdr));
    for (i = 0; i < n; i++)
    {
        if (_SSFFSRReadHeader(NULL, vol->ctx, i, &h, raw, &isFail))
        {
            isAnyDecoded = true;
            if (((isAny == false) || (h.sequence > hdr.sequence))
#if SSF_FSR_ENABLE_ENCRYPTION == 1
                && _SSFFSRIsHeadCandidate(vol, keyOpt, &h, raw, &isDerived)
#endif /* SSF_FSR_ENABLE_ENCRYPTION */
               )
            {
                memcpy(&hdr, &h, sizeof(hdr));
                vol->head = i;
                isAny = true;
            }
        }
        if (isFail) fails++;
    }
    if (isAnyDecoded == false)
    { return (fails == n) ? SSF_FSR_OUTCOME_DEVICE : SSF_FSR_OUTCOME_NOT_FORMATTED; }
    if (isAny == false) return SSF_FSR_OUTCOME_KEY;   /* Headers, none authentic under the key */
    if (_SSFFSRIsHeaderOurs(&hdr, vol->head, n) == false) return SSF_FSR_OUTCOME_MISMATCH;

    /* Offsets no open writes: past the stream start, or too near 2^64 to fill (R05, R06) */
    if ((hdr.streamStart > hdr.sectorStart) ||
        (hdr.sectorStart > (0xffffffffffffffffull - SSF_FSR_SECTOR_SIZE)))
    { return SSF_FSR_OUTCOME_MISMATCH; }
    if (((hdr.flags & SSF_FSR_HEADER_FLAG_ENCRYPTED) != 0) != (keyOpt != NULL))
    { return SSF_FSR_OUTCOME_KEY; }
#if SSF_FSR_ENABLE_ENCRYPTION == 1
    if (keyOpt != NULL)
    {
        /* The head's salt gives the subkeys (its key check value and tag already matched); */
        /* every header read from here on must authenticate                                 */
        memcpy(vol->salt, hdr.salt, SSF_FSR_SALT_SIZE);
        _SSFFSRDeriveKeys(keyOpt, vol->salt, vol->encKey, vol->macKey, vol->hdrKey, vol->kcv);
        vol->encrypted = true;
    }
#endif /* SSF_FSR_ENABLE_ENCRYPTION */
    vol->headSequence = hdr.sequence;
    vol->headNonce = hdr.nonce;
    vol->isHeadSkip = ((hdr.flags & SSF_FSR_HEADER_FLAG_SKIP) != 0);
    vol->headStart = hdr.sectorStart;
    vol->streamStart = hdr.streamStart;
    memcpy(vol->serviceCursor, hdr.cursor, sizeof(vol->serviceCursor));

    /* The window back from the head */
    _SSFFSRWalkWindow(vol, vol->head, vol->headSequence, vol->isHeadSkip, vol->headStart,
                      vol->streamStart, (uint16_t)(vol->sectorCount - 1u), &win);
    _SSFFSRSetWindow(vol, &win);

    /* Head sector: end, torn tail, service records */
    _SSFFSRScanHead(vol);
    vol->endOffset = vol->headStart + (vol->headPos - SSF_FSR_RECORD_AREA);
    if (vol->lastOffset == vol->endOffset) _SSFFSRFindLastData(vol);
    vol->spareState = SSF_FSR_SPARE_NOT_BLANK;

    /* No consumer has serviced past the end; a cursor beyond it came from bad flash (R03). */
    /* One inside a record did too (crafted, or CRC-only bytes): down to a boundary (USE-02) */
    for (i = 0; i < SSF_FSR_CURSOR_SLOTS; i++)
    {
        if (vol->serviceCursor[i] > vol->endOffset) vol->serviceCursor[i] = vol->endOffset;
        vol->serviceCursor[i] = _SSFFSRBoundaryAtOrBefore(vol, vol->serviceCursor[i]);
    }

    /* A written sector after the head with no header may be a newer head that decayed: the */
    /* next open skips its sequence (S37) and the head is closed so that open comes first    */
    if (_SSFFSRIsLostAfter(vol, vol->ctx, vol->head, n))
    {
        vol->isSkipNext = true;
        vol->isHeadClosed = true;
    }
    return SSF_FSR_OUTCOME_OK;
}

/* Assembles a record into program-unit aligned, verified programs (section 16.2)                */
typedef struct
{
    void *ctx;
    uint32_t offset;                   /* Flash offset of the next program */
    size_t wLen;                       /* Bytes waiting in w */
    uint8_t w[SSF_FSR_WORK_BUF_SIZE];
} SSFFSRRecWriter_t;

/* --------------------------------------------------------------------------------------------- */
/* Programs and verifies the bytes waiting in the writer; returns false on a device failure.     */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFFSRWriterFlush(SSFFSRRecWriter_t *wr)
{
    SSF_REQUIRE(wr != NULL);
    SSF_REQUIRE((wr->wLen % SSF_FSR_PROGRAM_UNIT) == 0);

    if (wr->wLen == 0) return true;
    if (_SSFFSRProgramVerify(wr->ctx, wr->offset, wr->w, wr->wLen) == false) return false;
    wr->offset += (uint32_t)wr->wLen;
    wr->wLen = 0;
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Adds n bytes of src to the record; with isDirect, whole program units are programmed straight */
/* from src (as ssffs D110) once the bytes before them are flushed. False on a device failure.   */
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
        if (isDirect && (partial == 0) && (n >= SSF_FSR_PROGRAM_UNIT))
        {
            /* Whole units straight from the caller's buffer */
            if (_SSFFSRWriterFlush(wr) == false) return false;
            chunk = n - (n % SSF_FSR_PROGRAM_UNIT);
            if (_SSFFSRProgramVerify(wr->ctx, wr->offset, src, chunk) == false) return false;
            wr->offset += (uint32_t)chunk;
        }
        else
        {
            /* Into the work buffer (a direct run resumes once it ends on a unit boundary) */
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
/* Adds the encrypted payload, its tag and its nonce to the record (section 19.2): chunks of     */
/* data are encrypted into a work buffer, added to the tag and programmed. False on a device     */
/* failure.                                                                                      */
/* --------------------------------------------------------------------------------------------- */
#if SSF_FSR_ENABLE_ENCRYPTION == 1
static bool _SSFFSRPutEncrypted(SSFFSRVol_t *vol, SSFFSRRecWriter_t *wr, const uint8_t *hdr,
                                const uint8_t *data, uint16_t len)
{
    SSFAESCTRContext_t ctr;
    SSFAESCMACContext_t cmac;
    uint8_t ct[SSF_FSR_WORK_BUF_SIZE];
    uint8_t check[SSF_FSR_ENC_CHECK_SIZE];
    uint64_t recNonce;
    size_t done;
    size_t chunk;
    bool isOK = true;

    /* A fresh nonce per record: no flash state brought back (a rollback of the head to an */
    /* older image) can make a record reuse a keystream (audit 6 R01, LD01 a)               */
    SSFPRNGGetRandom(&vol->prng, &check[SSF_FSR_TAG_SIZE], SSF_FSR_REC_NONCE_SIZE);
    recNonce = _SSFFSRGetU64(&check[SSF_FSR_TAG_SIZE]);
#if SSF_CONFIG_FSR_UNIT_TEST == 1
    if (_ssffsrCtrTestHook != NULL)
    {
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
        chunk = SSF_MIN((size_t)len - done, sizeof(ct));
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
/* Programs one record (header, payload, check, zero padding) at the head's position and moves   */
/* the head and end past it. On a device failure the head is closed (S29) and false returned.    */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFFSRProgramRecord(SSFFSRVol_t *vol, uint8_t type, uint8_t consumer,
                                 const uint8_t *data, uint16_t len)
{
    static const uint8_t pad[SSF_FSR_PROGRAM_UNIT] = { 0 };
    SSFFSRRecWriter_t wr;
    SSFFSRRecHdr_t rec;
    uint8_t hdr[SSF_FSR_REC_HDR_SIZE];
    uint8_t check[SSF_FSR_REC_CRC_SIZE];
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

    wr.ctx = vol->ctx;
    wr.offset = SSF_FSR_SECTOR_OFFSET(vol->head) + vol->headPos;
    wr.wLen = 0;
    isOK = _SSFFSRWriterPut(&wr, hdr, sizeof(hdr), false);
#if SSF_FSR_ENABLE_ENCRYPTION == 1
    if (vol->encrypted)
    {
        /* Ciphertext and tag: never straight from the caller's buffer */
        if (isOK) isOK = _SSFFSRPutEncrypted(vol, &wr, hdr, data, len);
    }
    else
#endif /* SSF_FSR_ENABLE_ENCRYPTION */
    {
        /* Payload straight from the caller's buffer where it can be (as ssffs D110), CRC-32 */
        SSF_PUTU32LE(check, SSFCRC32(data, len, SSFCRC32(hdr, sizeof(hdr), SSF_CRC32_INITIAL)));
        if (isOK) isOK = _SSFFSRWriterPut(&wr, data, len, true);
        if (isOK) isOK = _SSFFSRWriterPut(&wr, check, sizeof(check), false);
    }
    if (isOK) isOK = _SSFFSRWriterPut(&wr, pad, size - used, false);
    if (isOK) isOK = _SSFFSRWriterFlush(&wr);
    if (isOK == false)
    {
        /* The rest of the head cannot be programmed again before an erase */
        vol->isHeadClosed = true;
        return false;
    }
    vol->headPos += size;
    vol->endOffset += size;
    return true;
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
    if (_SSFFSRIsBlank(vol->ctx, SSF_FSR_SECTOR_OFFSET(s), SSF_FSR_SECTOR_SIZE))
    {
        vol->spareState = SSF_FSR_SPARE_BLANK;
        return true;
    }
    vol->spareState = SSF_FSR_SPARE_NOT_BLANK;
    return false;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns the start offset of the next sector to open: the end, or after a tear found at Mount  */
/* the head's full end, so records lost after a decayed header read as one CORRUPT (R04).        */
/* --------------------------------------------------------------------------------------------- */
static uint64_t _SSFFSRNextStart(const SSFFSRVol_t *vol)
{
    SSF_REQUIRE(vol != NULL);

    if (vol->isHeadTorn) return vol->headStart + (SSF_FSR_SECTOR_SIZE - SSF_FSR_RECORD_AREA);
    return vol->endOffset;
}

/* --------------------------------------------------------------------------------------------- */
/* Sets winOut to the window of the sector s opened after the head with sequence seq, skip flag  */
/* isSkip, start offset start and stream start streamStart, as Mount will walk it once s holds   */
/* that header: s and the part of the window at or after streamStart, at most sectorCount - 1.   */
/* Worked out from RAM where it can be (audit 2 R01): one header read when the oldest leaves,    */
/* a walk from the head only for a header that no longer decodes (or never reads back) or a      */
/* Reset at an empty head. Called before s is programmed.                                        */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSROpenWindow(const SSFFSRVol_t *vol, uint16_t s, uint32_t seq, bool isSkip,
                              uint64_t start, uint64_t streamStart, SSFFSRWindow_t *winOut)
{
    SSFFSRHeader_t h;
    uint16_t n;
    uint16_t next;

    SSF_REQUIRE(vol != NULL);
    SSF_REQUIRE(winOut != NULL);

    n = vol->sectorCount;
    winOut->oldest = s;
    winOut->oldestSequence = seq;
    winOut->count = 1;
    winOut->startOffset = start;

    /* A Reset past the head's start: s alone */
    if (streamStart > vol->headStart) return;

    if (streamStart <= vol->startOffset)
    {
        /* The whole window stays: it grows by s while there is room */
        if (vol->windowCount < (n - 1u))
        {
            winOut->oldest = vol->oldest;
            winOut->oldestSequence = vol->oldestSequence;
            winOut->count = (uint16_t)(vol->windowCount + 1u);
            winOut->startOffset = vol->startOffset;
            return;
        }

        /* Else the oldest leaves (s takes its place in the ring count): the next-oldest's */
        /* header gives the new oldest                                                     */
        next = (uint16_t)((vol->oldest + 1u) % n);
        if (_SSFFSRReadHeader(vol, vol->ctx, next, &h, NULL, NULL) &&
            _SSFFSRIsHeaderOurs(&h, next, n) &&
            ((h.flags & SSF_FSR_HEADER_FLAG_ENCRYPTED) ==
             (vol->encrypted ? SSF_FSR_HEADER_FLAG_ENCRYPTED : 0)) &&
            (_SSFFSRPrevSequence(h.sequence, (h.flags & SSF_FSR_HEADER_FLAG_SKIP) != 0) ==
             vol->oldestSequence) && (h.sectorStart >= vol->startOffset) &&
            (h.sectorStart >= streamStart) &&
            (memcmp(h.kcv, vol->kcv, SSF_FSR_KCV_SIZE) == 0) &&
            (memcmp(h.salt, vol->salt, SSF_FSR_SALT_SIZE) == 0))
        {
            winOut->oldest = next;
            winOut->oldestSequence = h.sequence;
            winOut->count = (uint16_t)(n - 1u);
            winOut->startOffset = h.sectorStart;
            return;
        }
    }

    /* A header that no longer decodes, or a Reset at an empty head: walk from the head */
    _SSFFSRWalkWindow(vol, vol->head, vol->headSequence, vol->isHeadSkip, vol->headStart,
                      streamStart, (uint16_t)(n - 2u), winOut);
    winOut->count++;
}

/* --------------------------------------------------------------------------------------------- */
/* Opens the sector after the head with the given stream start and cursors (section 16.2): work  */
/* out the new window, erase the sector unless known blank, program its header. The new spare is */
/* not erased.                                                                                   */
/* --------------------------------------------------------------------------------------------- */
static SSFFSROutcome_t _SSFFSROpenSector(SSFFSRVol_t *vol, uint64_t streamStart,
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
    step = vol->isSkipNext ? 2u : 1u;
    start = _SSFFSRNextStart(vol);
    if ((vol->headSequence > (0xfffffffful - step)) ||
        (start > (0xffffffffffffffffull - SSF_FSR_SECTOR_SIZE)))
    { return SSF_FSR_OUTCOME_MISMATCH; }

    /* The window after the open, before any flash activity */
    s = (uint16_t)((vol->head + 1u) % vol->sectorCount);
    _SSFFSROpenWindow(vol, s, vol->headSequence + step, vol->isSkipNext, start, streamStart, &win);

    /* An erase-ahead still unfinished is finished first; a spare not blank is erased now */
    if (vol->spareState == SSF_FSR_SPARE_ERASING) (void)_SSFFSRFinishErase(vol);
    if ((vol->spareState != SSF_FSR_SPARE_BLANK) && (_SSFFSREraseVerify(vol->ctx, s) == false))
    { return SSF_FSR_OUTCOME_DEVICE; }
    vol->spareState = SSF_FSR_SPARE_NOT_BLANK;

    memset(&hdr, 0, sizeof(hdr));
    hdr.version = SSF_FSR_FORMAT_VERSION;
    hdr.flags = vol->encrypted ? SSF_FSR_HEADER_FLAG_ENCRYPTED : 0;
    if (vol->isSkipNext) hdr.flags |= SSF_FSR_HEADER_FLAG_SKIP;
    hdr.programUnit = SSF_FSR_PROGRAM_UNIT;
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
    if (vol->encrypted)
    {
        /* A fresh nonce: a sequence that comes back after a rollback never repeats a counter */
        /* block or a tag input (R01)                                                         */
        SSFPRNGGetRandom(&vol->prng, buf, SSF_FSR_NONCE_SIZE);
        hdr.nonce = _SSFFSRGetU64(buf);
    }
#endif /* SSF_FSR_ENABLE_ENCRYPTION */
    _SSFFSRHeaderEncode(&hdr, buf, sizeof(buf));
#if SSF_FSR_ENABLE_ENCRYPTION == 1
    if (vol->encrypted) _SSFFSRHeaderTag(vol->hdrKey, buf, &buf[SSF_FSR_HEADER_TAG_AT]);
#endif /* SSF_FSR_ENABLE_ENCRYPTION */
    if (_SSFFSRProgramVerify(vol->ctx, SSF_FSR_SECTOR_OFFSET(s), buf, sizeof(buf)) == false)
    {
        /* The header may have landed, making s the head for Mount: nothing more goes into */
        /* the old head. The retry erases s first, so its sequence was never used (R02)     */
        vol->isHeadClosed = true;
        return SSF_FSR_OUTCOME_DEVICE;
    }

    /* From the header program on, Mount takes s as the head: RAM follows */
    vol->head = s;
    vol->headSequence = hdr.sequence;
    vol->headNonce = hdr.nonce;
    vol->isHeadSkip = vol->isSkipNext;
    vol->isSkipNext = false;
    vol->headStart = hdr.sectorStart;
    vol->headPos = SSF_FSR_RECORD_AREA;
    vol->isHeadClosed = false;
    vol->isHeadTorn = false;
    vol->endOffset = start;
    vol->streamStart = streamStart;
    memcpy(vol->serviceCursor, cursors, sizeof(vol->serviceCursor));
    _SSFFSRSetWindow(vol, &win);
    return SSF_FSR_OUTCOME_OK;
}

/* --------------------------------------------------------------------------------------------- */
/* Starts the erase-ahead of the spare (S07, D121); finished at once if the device is idle. A    */
/* failure leaves it marked not blank, so the next open erases it.                               */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSREraseAhead(SSFFSRVol_t *vol)
{
    SSF_REQUIRE(vol != NULL);

    vol->spareState = SSF_FSR_SPARE_NOT_BLANK;
    if (SSF_FSR_PORT_ERASE_START(vol->ctx, SSF_FSR_SECTOR_OFFSET((vol->head + 1u) %
                                                                 vol->sectorCount)) == false)
    { return; }
    vol->spareState = SSF_FSR_SPARE_ERASING;
    if (SSF_FSR_PORT_IS_BUSY(vol->ctx) == false) (void)_SSFFSRFinishErase(vol);
}

/* --------------------------------------------------------------------------------------------- */
/* Reads the header of sector i into hdrOut and returns true if it is ours and follows a sector  */
/* with sequence prev: prev + 1, or prev + 2 with SSF_FSR_HEADER_FLAG_SKIP (S37). *isFailOut is  */
/* true if the port read failed.                                                                 */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFFSRReadNextHeader(const SSFFSRVol_t *vol, uint16_t i, uint32_t prev,
                                  SSFFSRHeader_t *hdrOut, bool *isFailOut)
{
    SSF_REQUIRE(vol != NULL);
    SSF_REQUIRE(hdrOut != NULL);
    SSF_REQUIRE(isFailOut != NULL);

    return _SSFFSRReadHeaderOrFail(vol, vol->ctx, i, hdrOut, NULL, isFailOut) &&
           _SSFFSRIsHeaderOurs(hdrOut, i, vol->sectorCount) &&
           (_SSFFSRPrevSequence(hdrOut->sequence,
                                (hdrOut->flags & SSF_FSR_HEADER_FLAG_SKIP) != 0) == prev);
}

/* --------------------------------------------------------------------------------------------- */
/* Finds the window sector holding offset (start <= offset < end): the newest sector starting at */
/* or before it, searched back from the head. Returns OK with its index, sequence, nonce and     */
/* start; CORRUPT if a header on the way is not ours, DEVICE if its read failed (at *failAtOut): */
/* the outputs then describe the sector after it.                                                */
/* --------------------------------------------------------------------------------------------- */
static SSFFSROutcome_t _SSFFSRFindSector(const SSFFSRVol_t *vol, uint64_t offset,
                                         uint16_t *sectorOut, uint32_t *seqOut, uint64_t *nonceOut,
                                         uint64_t *startOut, uint32_t *failAtOut)
{
    SSFFSRHeader_t hdr;
    uint32_t expect;
    uint16_t n;
    uint16_t k;
    uint16_t j;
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
    expect = _SSFFSRPrevSequence(vol->headSequence, vol->isHeadSkip);
    for (k = 1; (k < vol->windowCount) && (*startOut > offset); k++)
    {
        j = (uint16_t)((vol->head + n - k) % n);
        if ((_SSFFSRReadHeaderOrFail(vol, vol->ctx, j, &hdr, NULL, &isFail) == false) ||
            (_SSFFSRIsHeaderOurs(&hdr, j, n) == false) || (hdr.sequence != expect))
        {
            *failAtOut = SSF_FSR_SECTOR_OFFSET(j);
            return isFail ? SSF_FSR_OUTCOME_DEVICE : SSF_FSR_OUTCOME_CORRUPT;
        }
        *sectorOut = j;
        *seqOut = expect;
        *nonceOut = hdr.nonce;
        *startOut = hdr.sectorStart;
        expect = _SSFFSRPrevSequence(hdr.sequence, (hdr.flags & SSF_FSR_HEADER_FLAG_SKIP) != 0);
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
    reader->isPosValid = true;
}

/* --------------------------------------------------------------------------------------------- */
/* Moves reader to the start of the first readable window sector after its own (the head's start */
/* is in RAM, so the head always qualifies). Returns OK if it is the next sector, CORRUPT if a   */
/* sector was skipped on the way. A header read that fails is DEVICE with the reader not moved   */
/* and its flash offset in *failAtOut, unless it is damageAt: then a sector not ours (audit 2    */
/* R02, GD04; audit 3 R02).                                                                      */
/* --------------------------------------------------------------------------------------------- */
static SSFFSROutcome_t _SSFFSRReaderSkipSector(const SSFFSRVol_t *vol, SSFFSRReader_t *reader,
                                               uint32_t damageAt, uint32_t *failAtOut)
{
    SSFFSRHeader_t hdr;
    uint16_t i = reader->sector;
    uint32_t seq = reader->sequence;
    bool isNext = true;
    bool isFail = false;
    bool isOurs;

    SSF_REQUIRE(vol != NULL);
    SSF_REQUIRE(reader != NULL);
    SSF_REQUIRE(reader->sector != vol->head);

    for (;;)
    {
        i = (uint16_t)((i + 1u) % vol->sectorCount);
        if (i == vol->head)
        {
            _SSFFSRReaderAt(reader, i, vol->headSequence, vol->headNonce, vol->headStart);
            break;
        }

        /* Right after the reader's sector its successor exactly; after an unreadable sector */
        /* (decay after Mount) any newer header of ours: sectors between are all in the window */
        isOurs = isNext ? _SSFFSRReadNextHeader(vol, i, seq, &hdr, &isFail) :
                 (_SSFFSRReadHeaderOrFail(vol, vol->ctx, i, &hdr, NULL, &isFail) &&
                  _SSFFSRIsHeaderOurs(&hdr, i, vol->sectorCount) && (hdr.sequence > seq) &&
                  (hdr.sequence < vol->headSequence));
        if (isFail && (SSF_FSR_SECTOR_OFFSET(i) != damageAt))
        {
            *failAtOut = SSF_FSR_SECTOR_OFFSET(i);
            return SSF_FSR_OUTCOME_DEVICE;
        }
        if (isOurs)
        {
            _SSFFSRReaderAt(reader, i, hdr.sequence, hdr.nonce, hdr.sectorStart);
            break;
        }
        isNext = false;
    }
    return isNext ? SSF_FSR_OUTCOME_OK : SSF_FSR_OUTCOME_CORRUPT;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns false if throughOffset is found inside a record (S34); true when it cannot be checked */
/* (below the window, or a header on the way unreadable: decay must not turn a good call into an */
/* assert).                                                                                      */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFFSRIsBoundary(const SSFFSRVol_t *vol, uint64_t throughOffset)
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

    if ((throughOffset < vol->startOffset) || (throughOffset >= vol->endOffset)) return true;
    if (_SSFFSRFindSector(vol, throughOffset, &i, &seq, &nonce, &start, &failAt) !=
        SSF_FSR_OUTCOME_OK)
    { return true; }
    for (cur = start; cur < throughOffset;)
    {
        /* No header fits before the sector end: throughOffset is inside the end (audit 2 I04) */
        if (pos > (SSF_FSR_SECTOR_SIZE - SSF_FSR_REC_HDR_SIZE)) return false;
        if ((SSF_FSR_PORT_READ(vol->ctx, SSF_FSR_SECTOR_OFFSET(i) + pos, buf, sizeof(buf)) ==
             false) || (_SSFFSRRecHdrDecode(buf, sizeof(buf), &rec) == false)) return true;
        pos += SSF_FSR_RECORD_SIZE((uint32_t)rec.length, _SSFFSRCheckSize(vol));
        cur = start + (pos - SSF_FSR_RECORD_AREA);
    }
    return cur == throughOffset;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns the record boundary at or before offset, found by walking its sector's records; the   */
/* offset unchanged when it cannot be checked (as _SSFFSRIsBoundary). A cursor from flash inside */
/* a record would give readers Tell() values that Service rejects (crypto audit USE-02).         */
/* --------------------------------------------------------------------------------------------- */
static uint64_t _SSFFSRBoundaryAtOrBefore(const SSFFSRVol_t *vol, uint64_t offset)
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

    if ((offset < vol->startOffset) || (offset >= vol->endOffset)) return offset;
    if (_SSFFSRFindSector(vol, offset, &i, &seq, &nonce, &start, &failAt) != SSF_FSR_OUTCOME_OK)
    { return offset; }
    for (cur = start; cur < offset; cur = next)
    {
        /* No header fits before the sector end: offset is in the sector's unused end */
        if (pos > (SSF_FSR_SECTOR_SIZE - SSF_FSR_REC_HDR_SIZE)) return cur;
        if ((_SSFFSRReadAgain(vol->ctx, SSF_FSR_SECTOR_OFFSET(i) + pos, buf, sizeof(buf)) ==
             false) || (_SSFFSRRecHdrDecode(buf, sizeof(buf), &rec) == false)) return offset;
        pos += SSF_FSR_RECORD_SIZE((uint32_t)rec.length, _SSFFSRCheckSize(vol));
        next = start + (pos - SSF_FSR_RECORD_AREA);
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
/* Sets *outcomeOutOpt to outcome when outcomeOutOpt is not NULL.                                */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSRSetOutcome(SSFFSROutcome_t *outcomeOutOpt, SSFFSROutcome_t outcome)
{
    SSF_REQUIRE((outcome > SSF_FSR_OUTCOME_MIN) && (outcome < SSF_FSR_OUTCOME_MAX));

    if (outcomeOutOpt != NULL) *outcomeOutOpt = outcome;
}

/* --------------------------------------------------------------------------------------------- */
/* Clears vol; the subkeys are wiped in a way the compiler keeps.                                */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSRZeroVol(SSFFSRVol_t *vol)
{
    SSF_REQUIRE(vol != NULL);

#if SSF_FSR_ENABLE_ENCRYPTION == 1
    SSFCryptSecureZero(vol->encKey, sizeof(vol->encKey));
    SSFCryptSecureZero(vol->macKey, sizeof(vol->macKey));
    SSFCryptSecureZero(vol->hdrKey, sizeof(vol->hdrKey));
    SSFCryptSecureZero(&vol->prng, sizeof(vol->prng));
#endif /* SSF_FSR_ENABLE_ENCRYPTION */
    memset(vol, 0, sizeof(SSFFSRVol_t));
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
    uint32_t maxSequence = 0;
    uint64_t newStart = 0;
    uint16_t head = 0;
    uint16_t fails = 0;
    uint16_t i;
    uint8_t c;
    bool isAnyValid = false;
    bool isExhausted = false;
    bool isSaltUsed = false;
    bool isOk;
    bool isFail;

    SSF_REQUIRE(_SSFFSRIsSectorCountValid(sectorCount));
    SSF_REQUIRE(_SSFFSRIsKeyValid(keyOpt, keyLen));
    SSF_REQUIRE((keyOpt == NULL) == (saltOpt == NULL));   /* A salt with a key only (S36) */
    _SSFFSRRequirePortGeometry(ctxOpt, sectorCount);

    /* Read only: the newest sequence, where it is, and an offset beyond every old record */
    for (i = 0; i < sectorCount; i++)
    {
        /* A read that fails once is read again (R01); one that never reads back (ECC after a */
        /* cut) hides only what Format then numbers above (audit 3 HD02)                      */
        isOk = _SSFFSRReadHeader(NULL, ctxOpt, i, &hdr, NULL, &isFail);
        if (isFail) fails++;
        if ((isOk == false) || (hdr.version != SSF_FSR_FORMAT_VERSION)) continue;
        if ((saltOpt != NULL) && ((hdr.flags & SSF_FSR_HEADER_FLAG_ENCRYPTED) != 0) &&
            (memcmp(hdr.salt, saltOpt, SSF_FSR_SALT_SIZE) == 0))
        { isSaltUsed = true; }
        if (hdr.sectorStart > (0xffffffffffffffffull - hdr.sectorSize)) isExhausted = true;
        else if ((hdr.sectorStart + hdr.sectorSize) > newStart)
        { newStart = hdr.sectorStart + hdr.sectorSize; }
        if ((isAnyValid == false) || (hdr.sequence > maxSequence))
        {
            maxSequence = hdr.sequence;
            head = i;
            isAnyValid = true;
        }
    }

    /* No header reads back: a device that does not answer; nothing to number above, and an  */
    /* erase now could land on a volume (audit 5 R01)                                         */
    if (fails == sectorCount)
    {
        _SSFFSRSetOutcome(outcomeOutOpt, SSF_FSR_OUTCOME_DEVICE);
        return false;
    }

    /* A start Mount would refuse (R06) */
    if (newStart > (0xffffffffffffffffull - SSF_FSR_SECTOR_SIZE)) isExhausted = true;

    /* A newer head whose header decayed may have used the next sequence: skip it (S37) */
    if (isAnyValid && (maxSequence < 0xfffffffful) &&
        _SSFFSRIsLostAfter(NULL, ctxOpt, head, sectorCount))
    { maxSequence++; }
    if (maxSequence == 0xfffffffful) isExhausted = true;

    if (isExhausted)
    {
        /* Counters that cannot rise (R07): restart the volume at sequence 1, offset 0. Keyed,  */
        /* only with a salt not on flash, as the same keys would reuse counter blocks and tag   */
        /* inputs; else refuse with no flash activity. A header that never reads back may hold */
        /* the salt: DEVICE                                                                    */
        if (isSaltUsed)
        {
            _SSFFSRSetOutcome(outcomeOutOpt, SSF_FSR_OUTCOME_MISMATCH);
            return false;
        }
        if (fails > 0)
        {
            _SSFFSRSetOutcome(outcomeOutOpt, SSF_FSR_OUTCOME_DEVICE);
            return false;
        }

        /* Every sector but the new head first, so no old header outlives the new one */
        for (i = 1; i < sectorCount; i++)
        {
            if (_SSFFSREraseVerify(ctxOpt, i) == false)
            {
                _SSFFSRSetOutcome(outcomeOutOpt, SSF_FSR_OUTCOME_DEVICE);
                return false;
            }
        }
        isAnyValid = false;
        maxSequence = 0;
        newStart = 0;
        head = 0;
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
#if SSF_FSR_ENABLE_ENCRYPTION == 1
    if (keyOpt != NULL)
    {
        /* Encrypted: the app's salt and the key check value under key and salt (S36) */
        hdr.flags = SSF_FSR_HEADER_FLAG_ENCRYPTED;
        memcpy(hdr.salt, saltOpt, SSF_FSR_SALT_SIZE);
        _SSFFSRDeriveKeys(keyOpt, hdr.salt, NULL, NULL, hdrKey, hdr.kcv);
    }
#endif /* SSF_FSR_ENABLE_ENCRYPTION */
    _SSFFSRHeaderEncode(&hdr, buf, sizeof(buf));
#if SSF_FSR_ENABLE_ENCRYPTION == 1
    /* The tag under the header key (USE-06); the key is not kept */
    if (keyOpt != NULL)
    {
        _SSFFSRHeaderTag(hdrKey, buf, &buf[SSF_FSR_HEADER_TAG_AT]);
        SSFCryptSecureZero(hdrKey, sizeof(hdrKey));
    }
#endif /* SSF_FSR_ENABLE_ENCRYPTION */

    /* Erase and write the head, then erase the next sector as the erase-ahead spare (S07); a  */
    /* restart erased the spare already                                                        */
    if ((_SSFFSREraseVerify(ctxOpt, head) == false) ||
        (_SSFFSRProgramVerify(ctxOpt, SSF_FSR_SECTOR_OFFSET(head), buf, sizeof(buf)) == false) ||
        ((isExhausted == false) &&
         (_SSFFSREraseVerify(ctxOpt, (uint16_t)((head + 1u) % sectorCount)) == false)))
    {
        _SSFFSRSetOutcome(outcomeOutOpt, SSF_FSR_OUTCOME_DEVICE);
        return false;
    }
    _SSFFSRSetOutcome(outcomeOutOpt, SSF_FSR_OUTCOME_OK);
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if the volume was mounted, else false with the reason in *outcomeOutOpt.         */
/* --------------------------------------------------------------------------------------------- */
bool SSFFSRMount(SSFFSRVol_t *vol, void *ctxOpt, uint16_t sectorCount, const uint8_t *keyOpt,
                 size_t keyLen, const uint8_t *seedOpt, SSFFSROutcome_t *outcomeOutOpt)
{
    SSFFSROutcome_t outcome;

    SSF_REQUIRE(vol != NULL);
    SSF_REQUIRE(vol->magic != SSF_FSR_INIT_MAGIC);
    SSF_REQUIRE(_SSFFSRIsSectorCountValid(sectorCount));
    SSF_REQUIRE(_SSFFSRIsKeyValid(keyOpt, keyLen));
    SSF_REQUIRE((keyOpt == NULL) == (seedOpt == NULL));   /* A seed with a key only (R01) */
    _SSFFSRRequirePortGeometry(ctxOpt, sectorCount);

    memset(vol, 0, sizeof(SSFFSRVol_t));
    vol->ctx = ctxOpt;
    vol->sectorCount = sectorCount;
    outcome = _SSFFSRMountScan(vol, keyOpt);
    if (outcome != SSF_FSR_OUTCOME_OK)
    {
        _SSFFSRZeroVol(vol);
        _SSFFSRSetOutcome(outcomeOutOpt, outcome);
        return false;
    }

#if SSF_FSR_ENABLE_ENCRYPTION == 1
    /* Sector nonces come from the app's fresh seed: a seed reused across boots could repeat */
    /* them after a rollback                                                               */
    if (vol->encrypted) SSFPRNGInitContext(&vol->prng, seedOpt, SSF_FSR_SEED_SIZE);
#endif /* SSF_FSR_ENABLE_ENCRYPTION */

    /* A new id per mount, never 0, so readers of an earlier mount are rejected */
    _ssffsrMountCount++;
    if (_ssffsrMountCount == 0) _ssffsrMountCount++;
    vol->mountId = _ssffsrMountCount;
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
/* Returns true if data was appended as one record, else false with the reason in                */
/* *outcomeOutOpt.                                                                               */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFFSRAppendBody(SSFFSRVol_t *vol, const uint8_t *data, size_t dataLen,
                              SSFFSROutcome_t *outcomeOutOpt)
{
    SSFFSROutcome_t outcome;
    uint64_t start;
    uint32_t size;
    bool isOpened = false;

    /* A closed head, or one without room for the record: open the next sector first */
    size = SSF_FSR_RECORD_SIZE((uint32_t)dataLen, _SSFFSRCheckSize(vol));
    if (vol->isHeadClosed || (size > (SSF_FSR_SECTOR_SIZE - vol->headPos)))
    {
        outcome = _SSFFSROpenSector(vol, vol->streamStart, vol->serviceCursor);
        if (outcome != SSF_FSR_OUTCOME_OK)
        {
            _SSFFSRSetOutcome(outcomeOutOpt, outcome);
            return false;
        }
        isOpened = true;
    }

    start = vol->endOffset;
    if (_SSFFSRProgramRecord(vol, SSF_FSR_REC_TYPE_DATA, 0, data, (uint16_t)dataLen) == false)
    {
        _SSFFSRSetOutcome(outcomeOutOpt, SSF_FSR_OUTCOME_DEVICE);
        return false;
    }
    vol->lastOffset = start;

    /* Erase-ahead after the record, so the record is durable first (S31) */
    if (isOpened) _SSFFSREraseAhead(vol);
    _SSFFSRSetOutcome(outcomeOutOpt, SSF_FSR_OUTCOME_OK);
    return true;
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

    /* Nothing to drop and every cursor already at the end: nothing written (S32) */
    isEmpty = (vol->startOffset == vol->endOffset);
    for (c = 0; c < SSF_FSR_CURSOR_SLOTS; c++)
    {
        cursors[c] = _SSFFSRNextStart(vol);
        if (vol->serviceCursor[c] != vol->endOffset) isEmpty = false;
    }
    if (isEmpty)
    {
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
    SSF_FSR_THREAD_SYNC_RELEASE(vol);
    return result;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true unless finishing the spare's erase found it not blank (DEVICE); never starts one. */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFFSRTaskBody(SSFFSRVol_t *vol, bool *moreWorkOutOpt, SSFFSROutcome_t *outcomeOutOpt)
{
    SSFFSROutcome_t outcome = SSF_FSR_OUTCOME_UNCHANGED;
    bool isMore = false;

    if (vol->spareState == SSF_FSR_SPARE_ERASING)
    {
        /* Still erasing: no other device access (D117) */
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

    /* The head's room, plus whole sectors that can open before a roll-over drops data */
    freeLen = vol->isHeadClosed ? 0 : (uint64_t)(SSF_FSR_SECTOR_SIZE - vol->headPos);
    freeLen += (uint64_t)(vol->sectorCount - 1u - vol->windowCount) *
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
/* Initializes reader on vol at the oldest record, the end, consumer's service cursor, or the    */
/* newest data record.                                                                           */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSRReaderInitBody(SSFFSRVol_t *vol, SSFFSRReader_t *reader, SSFFSRFrom_t from,
                                  uint8_t consumer)
{
    memset(reader, 0, sizeof(SSFFSRReader_t));
    reader->vol = vol;
    reader->mountId = vol->mountId;
    if (from == SSF_FSR_FROM_OLDEST) reader->offset = vol->startOffset;
    else if (from == SSF_FSR_FROM_END) reader->offset = vol->endOffset;
    else if (from == SSF_FSR_FROM_LAST)
    {
        /* Dropped by the ring or a Reset: no data is left, so the end, as Mount finds it */
        reader->offset = (vol->lastOffset < vol->startOffset) ? vol->endOffset :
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
/* Marks a port read at flash offset at that failed, reader not moved (audit 2 R02): DEVICE.     */
/* Returns false.                                                                                */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFFSRReadFailed(SSFFSRReader_t *reader, uint32_t at, SSFFSROutcome_t *outcomeOutOpt)
{
    SSF_REQUIRE(reader != NULL);

    reader->isReadFailed = true;
    reader->readFailAt = at;
    _SSFFSRSetOutcome(outcomeOutOpt, SSF_FSR_OUTCOME_DEVICE);
    return false;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true with the next whole record in bufOut, else false with the reason in              */
/* *outcomeOutOpt. bufSize 0 (bufOut may then be NULL) asks the next record's length. A port     */
/* read that fails gives DEVICE with the reader not moved, so a retry reads the same record      */
/* (audit 2 R02); the same read failing again on the next call is damage: CORRUPT and moved on   */
/* (GD04; any other read that fails is DEVICE again, audit 3 R02).                               */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFFSRReadRecordBody(SSFFSRVol_t *vol, SSFFSRReader_t *reader, uint8_t *bufOut,
                                  size_t bufSize, size_t *recordLenOut,
                                  SSFFSROutcome_t *outcomeOutOpt)
{
    uint8_t work[SSF_FSR_REC_HDR_SIZE + SSF_FSR_MAX_CHECK_SIZE];
    uint8_t svc[SSF_FSR_SERVICE_LEN];
    SSFFSRHeader_t hdr;
    SSFFSRRecHdr_t rec;
    uint8_t *dst;
    bool isService;
    uint64_t offset;
    uint64_t start;
    uint64_t nonce;
    uint64_t bound;
    uint32_t base;
    uint32_t size;
    uint32_t seq;
    uint16_t i;
    uint16_t next;
    SSFFSROutcome_t outcome;
    uint32_t failAt;
    uint32_t damageAt;
    bool isGood;
    bool isFail;
    bool isRetry;
#if SSF_FSR_ENABLE_ENCRYPTION == 1
    uint64_t recNonce = 0;
#endif /* SSF_FSR_ENABLE_ENCRYPTION */

    /* Only the read that failed in the last call is damage if it fails again (no read starts */
    /* at 0xffffffff); a read that fails sets the flag again, a move clears it, END and       */
    /* BUF_TOO_SMALL keep it (a length query must not start the retry over, audit 4 R01)      */
    isRetry = reader->isReadFailed;
    damageAt = isRetry ? reader->readFailAt : 0xfffffffful;
    reader->isReadFailed = false;
    *recordLenOut = 0;
    for (;;)
    {
        /* Dropped by the ring or a Reset: LOST, moved to the oldest record (S15R) */
        if (reader->offset < vol->startOffset)
        {
            reader->offset = vol->startOffset;
            reader->isPosValid = false;
            _SSFFSRSetOutcome(outcomeOutOpt, SSF_FSR_OUTCOME_LOST);
            return false;
        }
        if (reader->offset >= vol->endOffset)
        {
            reader->isReadFailed = isRetry;
            _SSFFSRSetOutcome(outcomeOutOpt, SSF_FSR_OUTCOME_END);
            return false;
        }

        /* The cached position holds while its sector is in the window; else find the sector */
        if ((reader->isPosValid == false) ||
            (reader->sequence < vol->oldestSequence))
        {
            outcome = _SSFFSRFindSector(vol, reader->offset, &i, &seq, &nonce, &start, &failAt);
            if ((outcome == SSF_FSR_OUTCOME_DEVICE) && (failAt != damageAt))
            { return _SSFFSRReadFailed(reader, failAt, outcomeOutOpt); }
            if (outcome != SSF_FSR_OUTCOME_OK)
            {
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

        /* The sector's logical end: the stream end for the head, else the next sector's start */
        if (reader->sector == vol->head) bound = vol->endOffset;
        else
        {
            if (reader->sectorEnd == 0)
            {
                next = (uint16_t)((reader->sector + 1u) % vol->sectorCount);
                if (next == vol->head) reader->sectorEnd = vol->headStart;
                else if (_SSFFSRReadNextHeader(vol, next, reader->sequence, &hdr, &isFail))
                { reader->sectorEnd = hdr.sectorStart; }
                else
                {
                    failAt = SSF_FSR_SECTOR_OFFSET(next);
                    if (isFail && (failAt != damageAt))
                    { return _SSFFSRReadFailed(reader, failAt, outcomeOutOpt); }
                    if (_SSFFSRReaderSkipSector(vol, reader, damageAt, &failAt) ==
                        SSF_FSR_OUTCOME_DEVICE)
                    { return _SSFFSRReadFailed(reader, failAt, outcomeOutOpt); }
                    _SSFFSRSetOutcome(outcomeOutOpt, SSF_FSR_OUTCOME_CORRUPT);
                    return false;
                }
            }
            bound = reader->sectorEnd;
        }
        if (reader->offset >= bound)
        {
            /* The next sector; a sector skipped because its header is not ours: CORRUPT */
            outcome = _SSFFSRReaderSkipSector(vol, reader, damageAt, &failAt);
            if (outcome == SSF_FSR_OUTCOME_OK) continue;
            if (outcome == SSF_FSR_OUTCOME_DEVICE)
            { return _SSFFSRReadFailed(reader, failAt, outcomeOutOpt); }
            _SSFFSRSetOutcome(outcomeOutOpt, outcome);
            return false;
        }

        /* A record header that cannot be read or does not fit: skip the sector (S26 b) */
        /* A position past the sector (a header changed since Mount) is never read (R05) */
        base = SSF_FSR_SECTOR_OFFSET(reader->sector) + reader->pos;
        isGood = (reader->pos <= (SSF_FSR_SECTOR_SIZE - SSF_FSR_REC_HDR_SIZE)) &&
                 SSF_FSR_PORT_READ(vol->ctx, base, work, SSF_FSR_REC_HDR_SIZE);
        if ((isGood == false) && (reader->pos <= (SSF_FSR_SECTOR_SIZE - SSF_FSR_REC_HDR_SIZE)) &&
            (base != damageAt)) return _SSFFSRReadFailed(reader, base, outcomeOutOpt);
        if ((isGood == false) ||
            (_SSFFSRRecHdrDecode(work, SSF_FSR_REC_HDR_SIZE, &rec) == false) ||
            ((size = SSF_FSR_RECORD_SIZE((uint32_t)rec.length, _SSFFSRCheckSize(vol))) >
             (bound - reader->offset)) ||
            (size > (SSF_FSR_SECTOR_SIZE - reader->pos)))
        {
            if (reader->sector == vol->head)
            {
                reader->offset = vol->endOffset;
                reader->isPosValid = false;
            }
            else
            {
                /* Erased: the rest of a sector torn at Mount was never written (R04) */
                isGood = isGood && _SSFFSRIsErased(work, SSF_FSR_REC_HDR_SIZE);
                outcome = _SSFFSRReaderSkipSector(vol, reader, damageAt, &failAt);
                if ((outcome == SSF_FSR_OUTCOME_OK) && isGood) continue;
                if (outcome == SSF_FSR_OUTCOME_DEVICE)
                { return _SSFFSRReadFailed(reader, failAt, outcomeOutOpt); }
            }
            _SSFFSRSetOutcome(outcomeOutOpt, SSF_FSR_OUTCOME_CORRUPT);
            return false;
        }

        /* Service records are never returned (S14R) but are checked as data records are, into */
        /* svc: forged ones must not hide the records they cover (crypto audit USE-04)        */
        isService = (rec.type == SSF_FSR_REC_TYPE_SERVICE);
        dst = isService ? svc : bufOut;

        /* Data record: report its length if bufOut is too small, else read and check it */
        if ((isService == false) && (bufSize < rec.length))
        {
            reader->isReadFailed = isRetry;
            *recordLenOut = rec.length;
            _SSFFSRSetOutcome(outcomeOutOpt, SSF_FSR_OUTCOME_BUF_TOO_SMALL);
            return false;
        }
        failAt = base + SSF_FSR_REC_HDR_SIZE;
        isGood = SSF_FSR_PORT_READ(vol->ctx, failAt, dst, rec.length);
        if (isGood)
        {
            failAt += rec.length;
            isGood = SSF_FSR_PORT_READ(vol->ctx, failAt, &work[SSF_FSR_REC_HDR_SIZE],
                                       _SSFFSRCheckSize(vol));
        }
        if ((isGood == false) && (failAt != damageAt))
        {
            /* Nothing partly read is left in dst */
            if (rec.length > 0) memset(dst, 0, rec.length);
            return _SSFFSRReadFailed(reader, failAt, outcomeOutOpt);
        }
        outcome = SSF_FSR_OUTCOME_CORRUPT;
#if SSF_FSR_ENABLE_ENCRYPTION == 1
        if (vol->encrypted)
        {
            /* A record that cannot be read stays CORRUPT; one that reads but fails its tag */
            /* is AUTH_FAIL                                                                  */
            if (isGood) outcome = SSF_FSR_OUTCOME_AUTH_FAIL;

            /* Tag over the ciphertext in dst, then decrypt in place; a bad tag wipes dst */
            if (isGood)
            {
                SSFAESCMACContext_t cmac;
                uint8_t tag[SSF_FSR_TAG_SIZE];

                recNonce = _SSFFSRGetU64(&work[SSF_FSR_REC_HDR_SIZE + SSF_FSR_TAG_SIZE]);
                _SSFFSRTagBegin(vol, &cmac, reader->sequence, reader->nonce, reader->offset,
                                recNonce, work);
                SSFAESCMACUpdate(&cmac, dst, rec.length);
                SSFAESCMACEnd(&cmac, tag, sizeof(tag));
                isGood = SSFCryptCTMemEq(tag, &work[SSF_FSR_REC_HDR_SIZE], SSF_FSR_TAG_SIZE);
            }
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
            isGood = isGood && (SSF_GETU32LE(&work[SSF_FSR_REC_HDR_SIZE]) ==
                                SSFCRC32(dst, rec.length, SSFCRC32(work, SSF_FSR_REC_HDR_SIZE,
                                                                SSF_CRC32_INITIAL)));
        }
        reader->offset += size;
        reader->pos += size;
        if (isGood == false)
        {
            /* Nothing that failed its check is left in dst (audit 5 R02) */
            memset(dst, 0, rec.length);
            _SSFFSRSetOutcome(outcomeOutOpt, outcome);
            return false;
        }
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
/* Returns true if consumer's records before throughOffset are recorded as serviced, else false  */
/* with the reason in *outcomeOutOpt.                                                            */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFFSRServiceBody(SSFFSRVol_t *vol, uint8_t consumer, uint64_t throughOffset,
                               SSFFSROutcome_t *outcomeOutOpt)
{
    SSFFSROutcome_t outcome;
    uint64_t cursors[SSF_FSR_CURSOR_SLOTS];
    uint8_t payload[SSF_FSR_SERVICE_LEN];
    uint32_t size;

    /* Nothing new: nothing written */
    if (throughOffset <= vol->serviceCursor[consumer])
    {
        _SSFFSRSetOutcome(outcomeOutOpt, SSF_FSR_OUTCOME_UNCHANGED);
        return true;
    }

    size = SSF_FSR_RECORD_SIZE(SSF_FSR_SERVICE_LEN, _SSFFSRCheckSize(vol));
    if (vol->isHeadClosed || (size > (SSF_FSR_SECTOR_SIZE - vol->headPos)))
    {
        /* No room: the new sector's header carries the new cursor, no record (S33) */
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
        /* A service record; the cursor moves only once it is on flash (S19) */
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

    /* The offset checks read state Append changes: under the lock, released before asserting. */
    /* An offset at or below the cursor writes nothing and is not checked: a cursor from flash  */
    /* may be off a boundary (crafted, audit 2 R04)                                             */
    SSF_FSR_THREAD_SYNC_ACQUIRE(vol);
    isValid = (throughOffset <= vol->serviceCursor[consumer]) ||
              ((throughOffset <= vol->endOffset) && _SSFFSRIsBoundary(vol, throughOffset));
    if (isValid) result = _SSFFSRServiceBody(vol, consumer, throughOffset, outcomeOutOpt);
    SSF_FSR_THREAD_SYNC_RELEASE(vol);
    SSF_REQUIRE(isValid);
    return result;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns consumer's service cursor: the logical offset of its oldest unserviced record.        */
/* --------------------------------------------------------------------------------------------- */
static uint64_t _SSFFSRServiceTellBody(SSFFSRVol_t *vol, uint8_t consumer)
{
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
    _SSFFSRHeaderEncode(hdr, bufOut, bufSize);
}

bool _SSFFSRHeaderDecodeForTest(const uint8_t *buf, size_t bufLen, SSFFSRHeader_t *hdrOut)
{
    return _SSFFSRHeaderDecode(buf, bufLen, hdrOut);
}

void _SSFFSRRecHdrEncodeForTest(const SSFFSRRecHdr_t *rec, uint8_t *bufOut, size_t bufSize)
{
    _SSFFSRRecHdrEncode(rec, bufOut, bufSize);
}

bool _SSFFSRRecHdrDecodeForTest(const uint8_t *buf, size_t bufLen, SSFFSRRecHdr_t *recOut)
{
    return _SSFFSRRecHdrDecode(buf, bufLen, recOut);
}
#endif /* SSF_CONFIG_FSR_UNIT_TEST */
