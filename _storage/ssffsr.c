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

/* --------------------------------------------------------------------------------------------- */
/* Defines                                                                                       */
/* --------------------------------------------------------------------------------------------- */
#define SSF_FSR_INIT_MAGIC (0x52534653ul)    /* 'SFSR' */
#define SSF_FSR_READER_MAGIC (0x44525346ul)  /* 'FSRD' */

/* --------------------------------------------------------------------------------------------- */
/* Module variables                                                                              */
/* --------------------------------------------------------------------------------------------- */
static uint32_t _ssfFSRMountCount;     /* Source of mount ids that tie readers to a mount */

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
/* Sets *outcomeOpt to outcome when outcomeOpt is not NULL.                                      */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSRSetOutcome(SSFFSROutcome_t *outcomeOpt, SSFFSROutcome_t outcome)
{
    SSF_REQUIRE((outcome > SSF_FSR_OUTCOME_MIN) && (outcome < SSF_FSR_OUTCOME_MAX));

    if (outcomeOpt != NULL) *outcomeOpt = outcome;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if the volume was formatted, else false with the reason in *outcomeOpt.          */
/* --------------------------------------------------------------------------------------------- */
bool SSFFSRFormat(void *ctxOpt, uint16_t sectorCount, const uint8_t *keyOpt, size_t keyLen,
                  SSFFSROutcome_t *outcomeOpt)
{
    SSF_REQUIRE(_SSFFSRIsSectorCountValid(sectorCount));
    SSF_REQUIRE(_SSFFSRIsKeyValid(keyOpt, keyLen));

    SSF_UNUSED_PTR(ctxOpt);
    SSF_UNUSED_PTR(outcomeOpt);
    SSF_ERROR();
    return false;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if the volume was mounted, else false with the reason in *outcomeOpt.            */
/* --------------------------------------------------------------------------------------------- */
bool SSFFSRMount(SSFFSRVol_t *vol, void *ctxOpt, uint16_t sectorCount, const uint8_t *keyOpt,
                 size_t keyLen, SSFFSROutcome_t *outcomeOpt)
{
    SSF_REQUIRE(vol != NULL);
    SSF_REQUIRE(vol->magic != SSF_FSR_INIT_MAGIC);
    SSF_REQUIRE(_SSFFSRIsSectorCountValid(sectorCount));
    SSF_REQUIRE(_SSFFSRIsKeyValid(keyOpt, keyLen));

    memset(vol, 0, sizeof(SSFFSRVol_t));
    vol->ctx = ctxOpt;
    vol->sectorCount = sectorCount;

    /* A new id per mount, never 0, so readers of an earlier mount are rejected */
    _ssfFSRMountCount++;
    if (_ssfFSRMountCount == 0) _ssfFSRMountCount++;
    vol->mountId = _ssfFSRMountCount;
    vol->magic = SSF_FSR_INIT_MAGIC;
    _SSFFSRSetOutcome(outcomeOpt, SSF_FSR_OUTCOME_OK);
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Unmounts the volume; it may then be mounted again. Its readers become invalid.                */
/* --------------------------------------------------------------------------------------------- */
void SSFFSRUnmount(SSFFSRVol_t *vol)
{
    SSF_REQUIRE(vol != NULL);
    SSF_REQUIRE(vol->magic == SSF_FSR_INIT_MAGIC);

    memset(vol, 0, sizeof(SSFFSRVol_t));
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if data was appended as one record, else false with the reason in *outcomeOpt.   */
/* --------------------------------------------------------------------------------------------- */
bool SSFFSRAppend(SSFFSRVol_t *vol, const uint8_t *data, size_t dataLen,
                  SSFFSROutcome_t *outcomeOpt)
{
    SSF_REQUIRE(vol != NULL);
    SSF_REQUIRE(vol->magic == SSF_FSR_INIT_MAGIC);
    SSF_REQUIRE(data != NULL);
    SSF_REQUIRE((dataLen > 0) && (dataLen <= SSF_FSR_MAX_RECORD));

    SSF_UNUSED_PTR(outcomeOpt);
    SSF_ERROR();
    return false;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if the volume was emptied, else false with the reason in *outcomeOpt.            */
/* --------------------------------------------------------------------------------------------- */
bool SSFFSRReset(SSFFSRVol_t *vol, SSFFSROutcome_t *outcomeOpt)
{
    SSF_REQUIRE(vol != NULL);
    SSF_REQUIRE(vol->magic == SSF_FSR_INIT_MAGIC);

    SSF_UNUSED_PTR(outcomeOpt);
    SSF_ERROR();
    return false;
}

/* --------------------------------------------------------------------------------------------- */
/* Fills stat with the volume's window and free space.                                           */
/* --------------------------------------------------------------------------------------------- */
void SSFFSRStat(SSFFSRVol_t *vol, SSFFSRStat_t *stat)
{
    SSF_REQUIRE(vol != NULL);
    SSF_REQUIRE(vol->magic == SSF_FSR_INIT_MAGIC);
    SSF_REQUIRE(stat != NULL);

    SSF_ERROR();
}

/* --------------------------------------------------------------------------------------------- */
/* Initializes reader on vol at the oldest record, the end, or consumer's service cursor.        */
/* --------------------------------------------------------------------------------------------- */
void SSFFSRReaderInit(SSFFSRVol_t *vol, SSFFSRReader_t *reader, SSFFSRFrom_t from,
                      uint8_t consumer)
{
    SSF_REQUIRE(vol != NULL);
    SSF_REQUIRE(vol->magic == SSF_FSR_INIT_MAGIC);
    SSF_REQUIRE(reader != NULL);
    SSF_REQUIRE((from > SSF_FSR_FROM_MIN) && (from < SSF_FSR_FROM_MAX));
    SSF_REQUIRE((from != SSF_FSR_FROM_SERVICE) || (consumer < SSF_FSR_MAX_CONSUMERS));

    memset(reader, 0, sizeof(SSFFSRReader_t));
    reader->vol = vol;
    reader->mountId = vol->mountId;
    if (from == SSF_FSR_FROM_OLDEST) reader->offset = vol->startOffset;
    else if (from == SSF_FSR_FROM_END) reader->offset = vol->endOffset;
    else reader->offset = vol->serviceCursor[consumer];
    reader->magic = SSF_FSR_READER_MAGIC;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true with the next whole record in buf, else false with the reason in *outcomeOpt.    */
/* bufSize 0 (buf may then be NULL) asks the next record's length.                               */
/* --------------------------------------------------------------------------------------------- */
bool SSFFSRReadRecord(SSFFSRVol_t *vol, SSFFSRReader_t *reader, uint8_t *buf, size_t bufSize,
                      size_t *recordLen, SSFFSROutcome_t *outcomeOpt)
{
    SSF_REQUIRE(vol != NULL);
    SSF_REQUIRE(vol->magic == SSF_FSR_INIT_MAGIC);
    SSF_REQUIRE(_SSFFSRIsReaderOf(reader, vol));
    SSF_REQUIRE((buf != NULL) || (bufSize == 0));
    SSF_REQUIRE(recordLen != NULL);

    SSF_UNUSED_PTR(outcomeOpt);
    SSF_ERROR();
    return false;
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
/* with the reason in *outcomeOpt.                                                               */
/* --------------------------------------------------------------------------------------------- */
bool SSFFSRService(SSFFSRVol_t *vol, uint8_t consumer, uint64_t throughOffset,
                   SSFFSROutcome_t *outcomeOpt)
{
    SSF_REQUIRE(vol != NULL);
    SSF_REQUIRE(vol->magic == SSF_FSR_INIT_MAGIC);
    SSF_REQUIRE(consumer < SSF_FSR_MAX_CONSUMERS);
    SSF_REQUIRE(throughOffset <= vol->endOffset);

    SSF_UNUSED_PTR(outcomeOpt);
    SSF_ERROR();
    return false;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns consumer's service cursor: the logical offset of its oldest unserviced record.        */
/* --------------------------------------------------------------------------------------------- */
uint64_t SSFFSRServiceTell(SSFFSRVol_t *vol, uint8_t consumer)
{
    SSF_REQUIRE(vol != NULL);
    SSF_REQUIRE(vol->magic == SSF_FSR_INIT_MAGIC);
    SSF_REQUIRE(consumer < SSF_FSR_MAX_CONSUMERS);

    return vol->serviceCursor[consumer];
}
