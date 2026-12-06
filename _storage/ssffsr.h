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

/* --------------------------------------------------------------------------------------------- */
/* Defines                                                                                       */
/* --------------------------------------------------------------------------------------------- */
#define SSF_FSR_KEY_SIZE    (32u)      /* AES-256 volume key */
#define SSF_FSR_TAG_SIZE    (16u)      /* AES-CMAC tag stored with each encrypted record (S08) */
#define SSF_FSR_MIN_SECTORS (3u)       /* Erase-ahead spare, head, and one sector of history */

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

/* Caller allocated; fields are private to ssffsr */
typedef struct
{
    void *ctx;
    uint64_t startOffset;              /* Logical offset of the oldest record */
    uint64_t endOffset;                /* Logical offset after the newest record */
    uint64_t serviceCursor[SSF_FSR_MAX_CONSUMERS];
    uint32_t mountId;                  /* Ties readers to this mount */
    uint16_t sectorCount;
    uint32_t magic;
} SSFFSRVol_t;

/* Caller allocated; fields are private to ssffsr. A reader needs no deinit. */
typedef struct
{
    const SSFFSRVol_t *vol;
    uint64_t offset;                   /* Logical offset of the next record */
    uint32_t mountId;
    uint32_t magic;
} SSFFSRReader_t;

/* --------------------------------------------------------------------------------------------- */
/* External interface                                                                            */
/* --------------------------------------------------------------------------------------------- */
bool SSFFSRFormat(void *ctxOpt, uint16_t sectorCount, const uint8_t *keyOpt, size_t keyLen,
                  SSFFSROutcome_t *outcomeOpt);
bool SSFFSRMount(SSFFSRVol_t *vol, void *ctxOpt, uint16_t sectorCount, const uint8_t *keyOpt,
                 size_t keyLen, SSFFSROutcome_t *outcomeOpt);
void SSFFSRUnmount(SSFFSRVol_t *vol);
bool SSFFSRAppend(SSFFSRVol_t *vol, const uint8_t *data, size_t dataLen,
                  SSFFSROutcome_t *outcomeOpt);
bool SSFFSRReset(SSFFSRVol_t *vol, SSFFSROutcome_t *outcomeOpt);
void SSFFSRStat(SSFFSRVol_t *vol, SSFFSRStat_t *stat);
void SSFFSRReaderInit(SSFFSRVol_t *vol, SSFFSRReader_t *reader, SSFFSRFrom_t from,
                      uint8_t consumer);
bool SSFFSRReadRecord(SSFFSRVol_t *vol, SSFFSRReader_t *reader, uint8_t *buf, size_t bufSize,
                      size_t *recordLen, SSFFSROutcome_t *outcomeOpt);
uint64_t SSFFSRTell(const SSFFSRReader_t *reader);
bool SSFFSRService(SSFFSRVol_t *vol, uint8_t consumer, uint64_t throughOffset,
                   SSFFSROutcome_t *outcomeOpt);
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
