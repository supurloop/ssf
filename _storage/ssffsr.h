/* --------------------------------------------------------------------------------------------- */
/* Small System Framework                                                                        */
/*                                                                                               */
/* ssffsr.h                                                                                      */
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

/* --------------------------------------------------------------------------------------------- */
/* Defines                                                                                       */
/* --------------------------------------------------------------------------------------------- */
#define SSF_FSR_KEY_SIZE    (32u)      /* AES-256 volume key */
#define SSF_FSR_TAG_SIZE    (16u)      /* AES-SIV tag of an encrypted record, CMAC of a header */
#define SSF_FSR_SALT_SIZE   (16u)      /* Random salt given to Format with a key */
#define SSF_FSR_MIN_SECTORS (2u)       /* The sector being written and one of history */

/* On-flash format (wip/ssffsr_standard.txt): little endian, records padded to the program unit */
#define SSF_FSR_FORMAT_VERSION (1u)
#define SSF_FSR_KCV_SIZE (8u)          /* Key check value in each sector header */
#define SSF_FSR_SIV_KEY_SIZE (64u)     /* AES-256-SIV key derived from the key */
#define SSF_FSR_HDR_KEY_SIZE (32u)     /* AES-256-CMAC key derived from the key */
#define SSF_FSR_CURSOR_SLOTS (4u)      /* Service cursors in each header: the most clients */
#define SSF_FSR_ROUND_UP_PU(n) \
    (((((n) + SSF_FSR_PROGRAM_UNIT) - 1u) / SSF_FSR_PROGRAM_UNIT) * SSF_FSR_PROGRAM_UNIT)
#define SSF_FSR_HEADER_SIZE (112u)     /* Sector header; the first record follows it */
#define SSF_FSR_HEADER_TAG_AT (92u)    /* CMAC of the bytes before it */
#define SSF_FSR_HEADER_CRC_AT (108u)   /* CRC-32 of the bytes before it */
#define SSF_FSR_MAX_SEQUENCE (0xfffffffffeull) /* 2^40 - 2: every offset fits 64 bits */
#define SSF_FSR_REC_HDR_SIZE (8u)      /* Record header: length, type, client, CRC-32 of those */
#define SSF_FSR_REC_CRC_SIZE (4u)      /* CRC-32 that ends every record */
#define SSF_FSR_REC_TYPE_DATA (0xa5u)
#define SSF_FSR_REC_TYPE_SERVICE (0x5cu)
#define SSF_FSR_SERVICE_LEN (8u)       /* Service record payload: the cursor */
/* Bytes after the payload: the tag on an encrypted volume, then the CRC */
#define SSF_FSR_PLAIN_TAIL_SIZE SSF_FSR_REC_CRC_SIZE
#define SSF_FSR_ENC_TAIL_SIZE (SSF_FSR_TAG_SIZE + SSF_FSR_REC_CRC_SIZE)
/* Programmed size of a record of len payload bytes with a tail of tailSize bytes */
#define SSF_FSR_RECORD_SIZE(len, tailSize) \
    SSF_FSR_ROUND_UP_PU(SSF_FSR_REC_HDR_SIZE + (len) + (tailSize))
#if SSF_FSR_ENABLE_ENCRYPTION == 1
#define SSF_FSR_MAX_TAIL_SIZE SSF_FSR_ENC_TAIL_SIZE
#else
#define SSF_FSR_MAX_TAIL_SIZE SSF_FSR_PLAIN_TAIL_SIZE
#endif
#if SSF_FSR_RECORD_SIZE(SSF_FSR_MAX_RECORD, SSF_FSR_MAX_TAIL_SIZE) > \
    (SSF_FSR_SECTOR_SIZE - SSF_FSR_HEADER_SIZE)
#error SSF_FSR_MAX_RECORD plus record overhead must fit a sector after its header.
#endif

/* --------------------------------------------------------------------------------------------- */
/* Typedefs                                                                                      */
/* --------------------------------------------------------------------------------------------- */
typedef enum
{
    SSF_FSR_OUTCOME_MIN = -1,
    SSF_FSR_OUTCOME_OK,
    SSF_FSR_OUTCOME_UNCHANGED,         /* Service: the cursor is not below; no flash activity */
    SSF_FSR_OUTCOME_END,               /* ReadRecord: no record yet; reader at the end */
    SSF_FSR_OUTCOME_BUF_TOO_SMALL,     /* ReadRecord: length reported; nothing copied or moved */
    SSF_FSR_OUTCOME_LOST,              /* Records dropped or a sector unusable; reader moved on */
    SSF_FSR_OUTCOME_CORRUPT,           /* Record failed its CRC or did not read; passed */
    SSF_FSR_OUTCOME_AUTH_FAIL,         /* Encrypted record failed authentication; passed */
    SSF_FSR_OUTCOME_DEVICE,            /* Program or erase failed, or no header could be read */
    SSF_FSR_OUTCOME_NOT_FORMATTED,
    SSF_FSR_OUTCOME_MISMATCH,          /* Volume geometry or format version differs from build */
    SSF_FSR_OUTCOME_KEY,               /* Key missing, wrong, or given for an unencrypted volume */
    SSF_FSR_OUTCOME_MAX
} SSFFSROutcome_t;

/* Where SSFFSRReaderInit() starts a reader. 3 is kept for a start at the newest record. */
typedef enum
{
    SSF_FSR_FROM_MIN = -1,
    SSF_FSR_FROM_OLDEST,               /* The oldest record on the volume */
    SSF_FSR_FROM_END,                  /* After the newest record: only records appended later */
    SSF_FSR_FROM_SERVICE,              /* A client's service cursor: its oldest unserviced */
    SSF_FSR_FROM_MAX
} SSFFSRFrom_t;

typedef struct
{
    uint64_t startOffset;              /* Offset of the first record of the oldest sector */
    uint64_t endOffset;                /* Offset the next record gets */
    uint16_t sectorCount;
    bool encrypted;
} SSFFSRStat_t;

/* Caller allocated; fields are private to ssffsr */
typedef struct
{
    void *ctx;
    uint64_t newest;                   /* Sequence of the sector being written */
    uint64_t oldest;                   /* Lowest sequence that may still be in the log */
    uint64_t cursor[SSF_FSR_CURSOR_SLOTS];  /* Service cursors; copied to each new header */
    uint32_t pos;                      /* Byte in the newest sector where its records end */
    uint16_t sectorCount;
    bool encrypted;
    bool isClosed;                     /* The newest sector takes no more records */
    uint8_t kcv[SSF_FSR_KCV_SIZE];     /* Written to new headers; 0 when unencrypted */
    uint8_t salt[SSF_FSR_SALT_SIZE];   /* Written to new headers; 0 when unencrypted */
#if SSF_FSR_ENABLE_ENCRYPTION == 1
    uint8_t sivKey[SSF_FSR_SIV_KEY_SIZE];  /* Derived keys; zeroized at Unmount */
    uint8_t hdrKey[SSF_FSR_HDR_KEY_SIZE];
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
    uint64_t offset;                   /* Offset of the next record */
    bool isPlaced;                     /* offset is known to be the start of a record */
    uint32_t magic;
} SSFFSRReader_t;

/* --------------------------------------------------------------------------------------------- */
/* External interface                                                                            */
/* --------------------------------------------------------------------------------------------- */
bool SSFFSRFormat(void *ctxOpt, uint16_t sectorCount, const uint8_t *keyOpt, size_t keyLen,
                  const uint8_t *saltOpt, SSFFSROutcome_t *outcomeOutOpt);
bool SSFFSRMount(SSFFSRVol_t *vol, void *ctxOpt, uint16_t sectorCount, const uint8_t *keyOpt,
                 size_t keyLen, SSFFSROutcome_t *outcomeOutOpt);
void SSFFSRUnmount(SSFFSRVol_t *vol);
bool SSFFSRAppend(SSFFSRVol_t *vol, const uint8_t *data, size_t dataLen,
                  SSFFSROutcome_t *outcomeOutOpt);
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
#endif /* SSF_CONFIG_FSR_UNIT_TEST */

#ifdef __cplusplus
}
#endif

#endif /* SSFFSR_H_INCLUDE */
