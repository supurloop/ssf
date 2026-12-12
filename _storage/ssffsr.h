/* --------------------------------------------------------------------------------------------- */
/* Small System Framework                                                                        */
/*                                                                                               */
/* ssffsr.h                                                                                      */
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
#ifndef SSFFSR_H_INCLUDE
#define SSFFSR_H_INCLUDE

#ifdef __cplusplus
extern "C" {
#endif

#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>
#include "ssfport.h"
#include "ssffsr_opt.h"
#include "ssfprng.h"

/* --------------------------------------------------------------------------------------------- */
/* Defines                                                                                       */
/* --------------------------------------------------------------------------------------------- */
#define SSF_FSR_KEY_SIZE    (32u)      /* AES-256 volume key */
#define SSF_FSR_TAG_SIZE    (16u)      /* AES-CMAC tag stored with each encrypted record (S08) */
#define SSF_FSR_SALT_SIZE   (16u)      /* Random bytes a keyed Format takes from the app (S36) */
#define SSF_FSR_SEED_SIZE   SSF_PRNG_ENTROPY_SIZE  /* Fresh random bytes a keyed Mount takes */
#define SSF_FSR_MIN_SECTORS (3u)       /* Erase-ahead spare, head, and one sector of history */

/* On-flash format (S23, S25): little endian, records padded to SSF_FSR_PROGRAM_UNIT */
#define SSF_FSR_FORMAT_VERSION (1u)
#define SSF_FSR_KCV_SIZE (8u)                   /* Key check value in each sector header */
#define SSF_FSR_CURSOR_SLOTS (4u)               /* Service cursors in each header (S18 maximum) */
#define SSF_FSR_ROUND_UP_PU(n) \
    ((((n) + SSF_FSR_PROGRAM_UNIT - 1u) / SSF_FSR_PROGRAM_UNIT) * SSF_FSR_PROGRAM_UNIT)
#define SSF_FSR_HEADER_TAG_AT (104u)            /* Header tag offset, after the CRC */
#define SSF_FSR_HEADER_SIZE (SSF_FSR_HEADER_TAG_AT + SSF_FSR_TAG_SIZE)  /* CRC and tag included */
#define SSF_FSR_NONCE_SIZE (8u)                 /* Random per sector open (encrypted, R01) */
#define SSF_FSR_REC_NONCE_SIZE (8u)             /* Random per encrypted record (audit 6 R01) */
#define SSF_FSR_ENC_CHECK_SIZE (SSF_FSR_TAG_SIZE + SSF_FSR_REC_NONCE_SIZE)  /* Tag, record nonce */
#define SSF_FSR_RECORD_AREA SSF_FSR_ROUND_UP_PU(SSF_FSR_HEADER_SIZE)  /* First record byte */
#define SSF_FSR_HEADER_FLAG_ENCRYPTED (0x01u)
#define SSF_FSR_HEADER_FLAG_SKIP (0x02u)        /* Sequence - 2 before this sector (S37) */
#define SSF_FSR_REC_HDR_SIZE (8u)               /* Encoded record header, CRC included */
#define SSF_FSR_REC_CRC_SIZE (4u)               /* Record check on unencrypted volumes */
#define SSF_FSR_REC_TYPE_DATA (0xa5u)
#define SSF_FSR_REC_TYPE_SERVICE (0x5cu)
#define SSF_FSR_SERVICE_LEN (8u)                /* Service record payload: throughOffset */
#define SSF_FSR_SPARE_NOT_BLANK (0u)            /* Spare (sector after the head) not known erased */
#define SSF_FSR_SPARE_ERASING (1u)              /* Spare erase started, not yet checked (SS-M09) */
#define SSF_FSR_SPARE_BLANK (2u)                /* Spare known erased */
/* Programmed size of a record of len payload bytes, check of checkSize bytes */
#define SSF_FSR_RECORD_SIZE(len, checkSize) \
    SSF_FSR_ROUND_UP_PU(SSF_FSR_REC_HDR_SIZE + (len) + (checkSize))
#if SSF_FSR_ENABLE_ENCRYPTION == 1
#define SSF_FSR_MAX_CHECK_SIZE SSF_FSR_ENC_CHECK_SIZE
#else
#define SSF_FSR_MAX_CHECK_SIZE SSF_FSR_REC_CRC_SIZE
#endif
#if SSF_FSR_RECORD_SIZE(SSF_FSR_MAX_RECORD, SSF_FSR_MAX_CHECK_SIZE) > \
    (SSF_FSR_SECTOR_SIZE - SSF_FSR_RECORD_AREA)
#error SSF_FSR_MAX_RECORD plus record overhead must fit the record area of a sector.
#endif

/* --------------------------------------------------------------------------------------------- */
/* Typedefs                                                                                      */
/* --------------------------------------------------------------------------------------------- */
typedef enum
{
    SSF_FSR_OUTCOME_MIN = -1,
    SSF_FSR_OUTCOME_OK,
    SSF_FSR_OUTCOME_UNCHANGED,         /* Service: nothing new to record; no flash activity */
    SSF_FSR_OUTCOME_END,               /* ReadRecord: no record yet; reader not moved */
    SSF_FSR_OUTCOME_BUF_TOO_SMALL,     /* ReadRecord: length reported; nothing copied or moved */
    SSF_FSR_OUTCOME_LOST,              /* Reader's record was dropped; reader moved to oldest */
    SSF_FSR_OUTCOME_CORRUPT,           /* Record failed its check; skipped */
    SSF_FSR_OUTCOME_AUTH_FAIL,         /* Encrypted record failed authentication; skipped */
    SSF_FSR_OUTCOME_DEVICE,            /* Flash program or erase failed */
    SSF_FSR_OUTCOME_NOT_FORMATTED,
    SSF_FSR_OUTCOME_MISMATCH,          /* Volume geometry or format version differs from build */
    SSF_FSR_OUTCOME_KEY,               /* Key missing, wrong, or given for an unencrypted volume */
    SSF_FSR_OUTCOME_MAX
} SSFFSROutcome_t;

/* Where SSFFSRReaderInit() starts a reader */
typedef enum
{
    SSF_FSR_FROM_MIN = -1,
    SSF_FSR_FROM_OLDEST,               /* The oldest record on the volume */
    SSF_FSR_FROM_END,                  /* After the newest record: only records appended later */
    SSF_FSR_FROM_SERVICE,              /* A consumer's service cursor: its oldest unserviced */
    SSF_FSR_FROM_LAST,                 /* The newest data record; as FROM_END if there is none */
    SSF_FSR_FROM_MAX
} SSFFSRFrom_t;

typedef struct
{
    uint64_t startOffset;              /* Logical offset of the oldest record */
    uint64_t endOffset;                /* Logical offset after the newest record */
    uint32_t freeLen;                  /* Record bytes that fit before the oldest are dropped */
    uint16_t sectorCount;
    bool encrypted;
} SSFFSRStat_t;

/* RAM form of a sector header (S23); the decoder returns version and geometry as stored         */
typedef struct
{
    uint8_t version;
    uint8_t flags;
    uint8_t programUnit;
    uint32_t sectorSize;
    uint16_t sectorCount;
    uint16_t sectorIndex;
    uint32_t sequence;
    uint64_t sectorStart;
    uint64_t streamStart;
    uint64_t cursor[SSF_FSR_CURSOR_SLOTS];
    uint8_t kcv[SSF_FSR_KCV_SIZE];
    uint8_t salt[SSF_FSR_SALT_SIZE];
    uint64_t nonce;                    /* Random at each open of an encrypted volume, else 0 */
} SSFFSRHeader_t;

/* RAM form of a record header (S25) */
typedef struct
{
    uint16_t length;
    uint8_t type;
    uint8_t consumer;
} SSFFSRRecHdr_t;

/* Caller allocated; fields are private to ssffsr */
typedef struct
{
    void *ctx;
    uint64_t startOffset;              /* Logical offset of the oldest record */
    uint64_t endOffset;                /* Logical offset after the newest record */
    uint64_t lastOffset;               /* Newest data record (FROM_LAST); none if < startOffset */
    uint64_t streamStart;              /* Head header's stream start (carried to new sectors) */
    uint64_t headStart;                /* Head sector's start offset */
    uint64_t serviceCursor[SSF_FSR_CURSOR_SLOTS];  /* Every slot, carried to new sectors */
    uint64_t headNonce;                /* Head header's nonce (counter blocks, tags) */
    uint32_t headSequence;
    uint32_t oldestSequence;           /* Sequence of the oldest window sector */
    uint32_t headPos;                  /* Byte in the head sector where the next record goes */
    uint32_t mountId;                  /* Ties readers to this mount */
    uint16_t sectorCount;
    uint16_t head;                     /* Sector being written */
    uint16_t oldest;                   /* Oldest sector in the window */
    uint16_t windowCount;              /* Sectors in the window, head included */
    bool encrypted;
    bool isHeadClosed;                 /* Torn tail found: the next Append opens a new sector */
    bool isHeadTorn;                   /* Mount found the tear: the next sector starts at the */
                                       /* head's full end, so no offset is used twice (R04)   */
    bool isHeadSkip;                   /* The head's header has SSF_FSR_HEADER_FLAG_SKIP */
    bool isSkipNext;                   /* The next open skips a sequence (S37) */
    uint8_t spareState;                /* SSF_FSR_SPARE_*, of the sector after the head */
    uint8_t kcv[SSF_FSR_KCV_SIZE];     /* Written to new headers; 0 when unencrypted */
    uint8_t salt[SSF_FSR_SALT_SIZE];   /* Written to new headers; 0 when unencrypted (S36) */
#if SSF_FSR_ENABLE_ENCRYPTION == 1
    uint8_t encKey[SSF_FSR_KEY_SIZE];  /* AES-256 CTR subkey; zeroized at Unmount */
    uint8_t macKey[SSF_FSR_KEY_SIZE];  /* AES-256 CMAC subkey; zeroized at Unmount */
    uint8_t hdrKey[SSF_FSR_KEY_SIZE];  /* AES-256 CMAC subkey for sector headers; zeroized */
    SSFPRNGContext_t prng;             /* Sector nonces, seeded at Mount; zeroized at Unmount */
#endif
#if SSF_CONFIG_ENABLE_THREAD_SUPPORT == 1
    SSF_FSR_THREAD_SYNC_DECLARATION;   /* Volume lock (stream_plan 18) */
#endif
    uint32_t magic;
} SSFFSRVol_t;

/* Caller allocated; fields are private to ssffsr. A reader needs no deinit. */
typedef struct
{
    const SSFFSRVol_t *vol;
    uint64_t offset;                   /* Logical offset of the next record */
    uint64_t sectorEnd;                /* Cached sector's logical end, 0 if not known yet */
    uint64_t nonce;                    /* Cached sector's nonce */
    uint32_t pos;                      /* Byte in the cached sector at offset */
    uint32_t sequence;                 /* Cached sector's sequence */
    uint32_t mountId;
    uint16_t sector;                   /* Cached sector index */
    bool isPosValid;                   /* sector, pos and sequence describe offset */
    bool isReadFailed;                 /* The last read gave DEVICE (audit 2 GD04) */
    uint32_t readFailAt;               /* With isReadFailed: the flash offset that failed */
    uint32_t magic;
} SSFFSRReader_t;

/* --------------------------------------------------------------------------------------------- */
/* External interface                                                                            */
/*                                                                                               */
/* Threads (SSF_CONFIG_ENABLE_THREAD_SUPPORT == 1): every call on a mounted volume holds that    */
/* volume's lock for the whole call, so calls from several threads are safe. No call on a        */
/* volume may overlap its Mount or Unmount. A reader is used by one thread at a time; it may be  */
/* handed to another thread between calls. Format takes no lock: never Format a device range     */
/* while a volume is mounted on it. Two volumes on one device need the port to lock the bus.     */
/* No call may be made from an interrupt handler (calls wait on flash programs).                 */
/* --------------------------------------------------------------------------------------------- */
bool SSFFSRFormat(void *ctxOpt, uint16_t sectorCount, const uint8_t *keyOpt, size_t keyLen,
                  const uint8_t *saltOpt, SSFFSROutcome_t *outcomeOutOpt);
bool SSFFSRMount(SSFFSRVol_t *vol, void *ctxOpt, uint16_t sectorCount, const uint8_t *keyOpt,
                 size_t keyLen, const uint8_t *seedOpt, SSFFSROutcome_t *outcomeOutOpt);
void SSFFSRUnmount(SSFFSRVol_t *vol);
bool SSFFSRAppend(SSFFSRVol_t *vol, const uint8_t *data, size_t dataLen,
                  SSFFSROutcome_t *outcomeOutOpt);
bool SSFFSRReset(SSFFSRVol_t *vol, SSFFSROutcome_t *outcomeOutOpt);
bool SSFFSRTask(SSFFSRVol_t *vol, bool *moreWorkOutOpt, SSFFSROutcome_t *outcomeOutOpt);
void SSFFSRStat(SSFFSRVol_t *vol, SSFFSRStat_t *statOut);
void SSFFSRReaderInit(SSFFSRVol_t *vol, SSFFSRReader_t *reader, SSFFSRFrom_t from,
                      uint8_t consumer);
bool SSFFSRReadRecord(SSFFSRVol_t *vol, SSFFSRReader_t *reader, uint8_t *bufOut, size_t bufSize,
                      size_t *recordLenOut, SSFFSROutcome_t *outcomeOutOpt);
uint64_t SSFFSRTell(const SSFFSRReader_t *reader);
bool SSFFSRService(SSFFSRVol_t *vol, uint8_t consumer, uint64_t throughOffset,
                   SSFFSROutcome_t *outcomeOutOpt);
uint64_t SSFFSRServiceTell(SSFFSRVol_t *vol, uint8_t consumer);

/* --------------------------------------------------------------------------------------------- */
/* Unit test                                                                                     */
/* --------------------------------------------------------------------------------------------- */
#if SSF_CONFIG_FSR_UNIT_TEST == 1
void SSFFSRUnitTest(void);
void _SSFFSRHeaderEncodeForTest(const SSFFSRHeader_t *hdr, uint8_t *bufOut, size_t bufSize);
bool _SSFFSRHeaderDecodeForTest(const uint8_t *buf, size_t bufLen, SSFFSRHeader_t *hdrOut);
void _SSFFSRRecHdrEncodeForTest(const SSFFSRRecHdr_t *rec, uint8_t *bufOut, size_t bufSize);
bool _SSFFSRRecHdrDecodeForTest(const uint8_t *buf, size_t bufLen, SSFFSRRecHdr_t *recOut);
/* Test-only hook fired before a record is encrypted: its first counter block, flash offset and  */
/* programmed size; NULL in production                                                           */
extern void (*_ssffsrCtrTestHook)(const uint8_t *ctrBlock, uint32_t offset, uint32_t len);
#endif /* SSF_CONFIG_FSR_UNIT_TEST */

#ifdef __cplusplus
}
#endif

#endif /* SSFFSR_H_INCLUDE */
