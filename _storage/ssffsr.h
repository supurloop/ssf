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
#define SSF_FSR_TAG_SIZE    (16u)      /* AES-CMAC tag stored with each encrypted record */
#define SSF_FSR_SALT_SIZE   (16u)      /* Random bytes a keyed Format takes from the app */
#define SSF_FSR_SEED_SIZE   SSF_PRNG_ENTROPY_SIZE  /* Fresh random bytes a keyed Mount takes */
#define SSF_FSR_MIN_SECTORS (3u)       /* Erase-ahead spare, head, and one sector of history */

/* On-flash format: little endian, records padded to SSF_FSR_PROGRAM_UNIT */
#define SSF_FSR_FORMAT_VERSION (1u)
#define SSF_FSR_KCV_SIZE (8u)                   /* Key check value in each sector header */
#define SSF_FSR_CURSOR_SLOTS (4u)               /* Service cursors in each header (max consumers) */
#define SSF_FSR_ROUND_UP_PU(n) \
    (((((n) + SSF_FSR_PROGRAM_UNIT) - 1u) / SSF_FSR_PROGRAM_UNIT) * SSF_FSR_PROGRAM_UNIT)
#define SSF_FSR_HEADER_CRC_AT (100u)            /* Header CRC offset: over all but itself */
#define SSF_FSR_HEADER_TAG_AT (104u)            /* Header tag offset: over all before the CRC */
#define SSF_FSR_HEADER_SIZE (SSF_FSR_HEADER_TAG_AT + SSF_FSR_TAG_SIZE)  /* CRC and tag included */
#define SSF_FSR_NONCE_SIZE (8u)                 /* Random per sector open of an encrypted volume */
#define SSF_FSR_REC_NONCE_SIZE (8u)             /* Random per encrypted record */
#define SSF_FSR_ENC_CHECK_SIZE (SSF_FSR_TAG_SIZE + SSF_FSR_REC_NONCE_SIZE)  /* Tag, record nonce */
#define SSF_FSR_RECORD_AREA SSF_FSR_ROUND_UP_PU(SSF_FSR_HEADER_SIZE)  /* First record byte */
#define SSF_FSR_HEADER_FLAG_ENCRYPTED (0x01u)
#define SSF_FSR_HEADER_FLAG_SKIP (0x02u)        /* One more sequence skipped before this sector */
#define SSF_FSR_MAX_PASSED (255u)               /* Bad sectors in a row an open passes over */
#define SSF_FSR_REC_HDR_SIZE (8u)               /* Encoded record header, CRC included */
#define SSF_FSR_REC_CRC_SIZE (4u)               /* Record check on unencrypted volumes */
#define SSF_FSR_REC_TYPE_DATA (0xa5u)
#define SSF_FSR_REC_TYPE_SERVICE (0x5cu)
#define SSF_FSR_SERVICE_LEN (8u)                /* Service record payload: throughOffset */
#define SSF_FSR_SPARE_NOT_BLANK (0u)            /* Spare (sector after the head) not known erased */
#define SSF_FSR_SPARE_ERASING (1u)              /* Spare erase started, not yet checked */
#define SSF_FSR_SPARE_BLANK (2u)                /* Spare known erased */
#define SSF_FSR_GUARD_OFF (0u)
#define SSF_FSR_GUARD_ON (1u)                   /* Mount: a failed read asks if the flash answers */
#define SSF_FSR_GUARD_SILENT (2u)               /* On, and the flash did not answer */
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
    SSF_FSR_OUTCOME_DEVICE,            /* Program, erase or read failed, or no answer */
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

/* RAM form of a sector header; the decoder returns version and geometry as stored */
typedef struct
{
    uint8_t version;
    uint8_t flags;
    uint8_t programUnit;
    uint8_t passed;                    /* Bad sectors passed over right before this one */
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

/* RAM form of a record header */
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
    uint64_t lastOffset;               /* Newest data record (FROM_LAST); none: ~0, < startOffset */
    uint64_t streamStart;              /* Head header's stream start (carried to new sectors) */
    uint64_t headStart;                /* Head sector's start offset */
    uint64_t serviceCursor[SSF_FSR_CURSOR_SLOTS];  /* Every slot, carried to new sectors */
    uint64_t headNonce;                /* Head header's nonce (counter blocks, tags) */
    uint32_t headSequence;
    uint32_t oldestSequence;           /* Sequence of the oldest window sector */
    uint32_t headPos;                  /* Byte in the head sector where the next record goes */
    uint32_t mountId;                  /* Mounts so far; ties readers to this one */
    uint16_t sectorCount;
    uint16_t head;                     /* Sector being written */
    uint16_t oldest;                   /* Oldest sector in the window */
    uint16_t windowCount;              /* Sectors in the window, head included */
    bool encrypted;
    bool isHeadClosed;                 /* No more records here: the next Append opens a sector */
    bool isHeadTorn;                   /* Torn tail: next sector starts at head's full end */
    bool isLastTorn;                   /* Head's last record is torn data; it stays open */
    bool isHeadSkip;                   /* The head's header has SSF_FSR_HEADER_FLAG_SKIP */
    bool isSkipNext;                   /* The next open skips a sequence */
    bool isNewerAfter;                 /* A header past the spare may be newer: erased first */
    uint8_t headPassed;                /* The head's header's passed */
    uint8_t spareFails;                /* Failed tries to open: how many sectors one may pass */
    uint8_t spareBase;                 /* Sectors passed for good: a header program after failed */
    uint8_t spareState;                /* SSF_FSR_SPARE_*, of the sector after the head */
    uint8_t readGuard;                 /* SSF_FSR_GUARD_*: is a failed read the flash or a unit? */
    uint8_t kcv[SSF_FSR_KCV_SIZE];     /* Written to new headers; 0 when unencrypted */
    uint8_t salt[SSF_FSR_SALT_SIZE];   /* Written to new headers; 0 when unencrypted */
#if SSF_FSR_ENABLE_ENCRYPTION == 1
    uint8_t encKey[SSF_FSR_KEY_SIZE];  /* AES-256 CTR subkey; zeroized at Unmount */
    uint8_t macKey[SSF_FSR_KEY_SIZE];  /* AES-256 CMAC subkey; zeroized at Unmount */
    uint8_t hdrKey[SSF_FSR_KEY_SIZE];  /* AES-256 CMAC subkey for sector headers; zeroized */
    SSFPRNGContext_t prng;             /* Sector nonces, seeded at Mount; zeroized at Unmount */
#endif
#if SSF_CONFIG_ENABLE_THREAD_SUPPORT == 1
    SSF_FSR_THREAD_SYNC_DECLARATION;   /* Volume lock */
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
    uint16_t skip;                     /* Rest of sector given up: sectors on to try, else 0 */
    bool isPosValid;                   /* sector, pos and sequence describe offset */
    bool isReadFailed;                 /* The last read gave DEVICE */
    uint32_t readFailAt;               /* With isReadFailed: the flash offset that failed */
    uint32_t magic;
} SSFFSRReader_t;

/* --------------------------------------------------------------------------------------------- */
/* External interface                                                                            */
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
/* Test-only hook before a record is encrypted: first counter block, offset, size; else NULL */
extern void (*_ssffsrCtrTestHook)(const uint8_t *ctrBlock, uint32_t offset, uint32_t len);
#endif /* SSF_CONFIG_FSR_UNIT_TEST */

#ifdef __cplusplus
}
#endif

#endif /* SSFFSR_H_INCLUDE */
