/* --------------------------------------------------------------------------------------------- */
/* Small System Framework                                                                        */
/*                                                                                               */
/* ssffsr_ut.c                                                                                   */
/* Provides unit tests for the ssffsr record log.                                                */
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
#include <stdio.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "ssfport.h"
#include "ssf.h"
#include "ssfassert.h"
#include "ssfcrc32.h"
#include "ssffsr.h"
#if SSF_FSR_ENABLE_STORAGE_SIM == 1
#include "ssffssim.h"
#endif

#if SSF_CONFIG_FSR_UNIT_TEST == 1

#if SSF_FSR_ENABLE_STORAGE_SIM == 1

/* --------------------------------------------------------------------------------------------- */
/* Outcome contract (RA17): every call with an outcome is checked against its row of the table   */
/* --------------------------------------------------------------------------------------------- */
#define FSC_WRAP_FSR
#include "fsr_oracle.h"
#include "fs_contract.h"

static void FSContractFail(const char *call, bool result, int outcome)
{
    printf("%s returned %s with outcome %d, not in its doc row\n", call,
           result ? "true" : "false", outcome);
    SSF_ASSERT(false);
}

/* --------------------------------------------------------------------------------------------- */
/* Defines                                                                                       */
/* --------------------------------------------------------------------------------------------- */
#define UT_SECTORS (4u)                /* The most a test device has */
#define UT_RING (3u)                   /* Sectors of the volumes the sweeps use */
#define UT_MEM_SIZE (UT_SECTORS * SSF_FSR_SECTOR_SIZE)
#define UT_MAX_RECS (4096u)
#define UT_CLIENTS SSF_FSR_MAX_CONSUMERS
#define UT_NONE (0xffffffffffffffffull)
#define UT_BIG (SSF_FSR_SECTOR_SIZE > 8192u)
#define UT_MIN_RECORD (24u)            /* The model's cases need SSF_FSR_MAX_RECORD this long */
/* Runs of a sweep, about: each replays a history and reads the whole log several times */
#define UT_RUNS (UT_BIG ? 40u : 300u)
#define UT_FIRST(seq) (((seq) * SSF_FSR_SECTOR_SIZE) + SSF_FSR_HEADER_SIZE)
#define UT_TAIL(isKeyed) ((isKeyed) ? SSF_FSR_ENC_TAIL_SIZE : SSF_FSR_PLAIN_TAIL_SIZE)

#define UT_CHECK(x) do { if (!(x)) _UTFail(#x, __LINE__); } while (0)

/* What the model knows of a record */
typedef enum
{
    UT_REC_ACKED,                      /* Append returned true */
    UT_REC_MAYBE                       /* Append failed or was cut, or its sector may be lost */
} UTRecState_t;

typedef struct
{
    uint64_t offset;                   /* Of an acknowledged record */
    uint8_t state;
} UTRec_t;

/* How strict a check of the log is */
typedef enum
{
    UT_STRICT,                         /* Every acknowledged record, exact cursors */
    UT_DAMAGED,                        /* The excused sector may be lost, cursors may be lower */
    UT_FLAKY                           /* As damaged, and two reads of the log may differ */
} UTLevel_t;

/* --------------------------------------------------------------------------------------------- */
/* Test data                                                                                     */
/* --------------------------------------------------------------------------------------------- */
static const uint8_t _utKey[SSF_FSR_KEY_SIZE] = { 0x01u };
static const uint8_t _utKey2[SSF_FSR_KEY_SIZE] = { 0x02u };
static const uint8_t _utSalt[SSF_FSR_SALT_SIZE] = { 0x51u, 0x52u, 0x53u };
static uint8_t _utMem[UT_MEM_SIZE];
static uint8_t _utImage[UT_MEM_SIZE];
static uint8_t _utUnits[((UT_MEM_SIZE / SSF_FSR_PROGRAM_UNIT) + 7u) / 8u];
static uint32_t _utErases[UT_SECTORS];
static uint8_t _utBuf[SSF_FSR_MAX_RECORD];
static uint8_t _utData[SSF_FSR_MAX_RECORD];
static SSFFSSim_t _utSim;
static SSFFSRVol_t _utVol;
static bool _utIsKeyed;
static uint16_t _utSectors;            /* Of the volume under test */
static uint32_t _utRandom;
static char _utWhere[160];             /* Names the case a failed check belongs to */

/* The model */
static UTRec_t _utRec[UT_MAX_RECS];    /* By id, which is the order of the Appends */
static uint32_t _utRecCount;
static uint64_t _utCur[SSF_FSR_CURSOR_SLOTS];       /* Cursor that Service acknowledged */
static uint64_t _utCurMaybe[SSF_FSR_CURSOR_SLOTS];  /* One that failed or was cut, or UT_NONE */
static uint32_t _utEvents;             /* Calls that failed or were cut: each may leave one bad */
static uint64_t _utExcused;            /* Sequence of a sector that may be damaged, or UT_NONE */
static uint32_t _utSpan;               /* Longest record of the history, less 4 */
/* What the last check read */
static uint32_t _utSeenId[UT_MAX_RECS];
static uint64_t _utSeenAfter[UT_MAX_RECS];
static uint64_t _utSeenSeq[UT_MAX_RECS];
static uint32_t _utSeenCount;
static UTRec_t _utImageRec[UT_MAX_RECS];
static uint32_t _utImageRecCount;
static uint64_t _utImageCur[SSF_FSR_CURSOR_SLOTS];

static void _UTFail(const char *what, int line)
{
    printf("ssffsr_ut.c:%d: %s\n  case: %s, keyed %d\n", line, what, _utWhere, (int)_utIsKeyed);
    SSF_ASSERT(false);
}

static uint32_t _UTRand(uint32_t n)
{
    _utRandom = (_utRandom * 1664525u) + 1013904223u;
    return (_utRandom >> 8) % n;
}

/* --------------------------------------------------------------------------------------------- */
/* The content of record id: it starts with the id; its length is returned, 4 or more.           */
/* --------------------------------------------------------------------------------------------- */
static size_t _UTContent(uint32_t id, uint8_t *dataOut)
{
    size_t len = 4u + (((id * 2654435761u) >> 12) % (_utSpan + 1u));
    size_t i;

    if ((id % 7u) == 3u) len = 4u + (id % 17u);
    if (len > SSF_FSR_MAX_RECORD) len = SSF_FSR_MAX_RECORD;
    for (i = 0; i < len; i++) dataOut[i] = (uint8_t)((i * 7u) + (id * 31u) + (id >> 8));
    dataOut[0] = (uint8_t)id;
    dataOut[1] = (uint8_t)(id >> 8);
    dataOut[2] = (uint8_t)(id >> 16);
    dataOut[3] = (uint8_t)(id >> 24);
    return len;
}

static void _UTModelReset(void)
{
    uint8_t c;

    _utRecCount = 0;
    _utEvents = 0;
    _utExcused = UT_NONE;
    for (c = 0; c < SSF_FSR_CURSOR_SLOTS; c++)
    {
        _utCur[c] = 0;
        _utCurMaybe[c] = UT_NONE;
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Marks every unit of the device that holds a programmed bit: a program of one traps (RA12).    */
/* --------------------------------------------------------------------------------------------- */
static void _UTUnitsFromMem(void)
{
    uint32_t unit;
    uint32_t i;

    memset(_utUnits, 0, sizeof(_utUnits));
    for (unit = 0; unit < (UT_MEM_SIZE / SSF_FSR_PROGRAM_UNIT); unit++)
    {
        for (i = 0; i < SSF_FSR_PROGRAM_UNIT; i++)
        {
            if (_utMem[(unit * SSF_FSR_PROGRAM_UNIT) + i] == 0xffu) continue;
            _utUnits[unit / 8u] |= (uint8_t)(1u << (unit % 8u));
            break;
        }
    }
}

/* --------------------------------------------------------------------------------------------- */
/* A fresh device of count sectors, blank or with imageOpt on it, that traps broken flash rules. */
/* --------------------------------------------------------------------------------------------- */
static void _UTDevice(uint16_t count, const uint8_t *imageOpt, uint32_t seed)
{
    uint8_t entropy[SSF_PRNG_ENTROPY_SIZE];

    memset(&_utSim, 0, sizeof(_utSim));
    memset(&_utVol, 0, sizeof(_utVol));
    memset(_utErases, 0, sizeof(_utErases));
    _utSectors = count;
    SSFFSSimInit(&_utSim, _utMem, sizeof(_utMem), count, SSF_FSR_SECTOR_SIZE,
                 SSF_FSR_PROGRAM_UNIT, _utErases);
    memset(entropy, 0, sizeof(entropy));
    memcpy(entropy, &seed, sizeof(seed));
    SSFFSSimSetSeed(&_utSim, entropy, sizeof(entropy));
    memset(_utUnits, 0, sizeof(_utUnits));
    SSFFSSimTrackUnits(&_utSim, _utUnits, sizeof(_utUnits));
    if (imageOpt != NULL)
    {
        memcpy(_utMem, imageOpt, (size_t)count * SSF_FSR_SECTOR_SIZE);
        _UTUnitsFromMem();
    }
}

static bool _UTFormat(SSFFSROutcome_t *outcomeOut)
{
    return SSFFSRFormat(&_utSim, _utSectors, _utIsKeyed ? _utKey : NULL,
                        _utIsKeyed ? sizeof(_utKey) : 0, _utIsKeyed ? _utSalt : NULL,
                        outcomeOut);
}

static bool _UTMount(SSFFSROutcome_t *outcomeOut)
{
    SSFFSSimCounters_t before;
    SSFFSSimCounters_t after;
    bool isMounted;

    SSFFSSimGetCounters(&_utSim, &before);
    isMounted = SSFFSRMount(&_utVol, &_utSim, _utSectors, _utIsKeyed ? _utKey : NULL,
                            _utIsKeyed ? sizeof(_utKey) : 0, outcomeOut);
    SSFFSSimGetCounters(&_utSim, &after);
    /* RA04: Mount writes nothing, and leaves a volume it did not mount all zero */
    UT_CHECK((before.programs == after.programs) && (before.erases == after.erases));
    if (isMounted == false)
    {
        static const SSFFSRVol_t zero;

        UT_CHECK(memcmp(&_utVol, &zero, sizeof(zero)) == 0);
    }
    return isMounted;
}

/* --------------------------------------------------------------------------------------------- */
/* Appends the next record of the model; a failed one may still be there later (RN05).           */
/* --------------------------------------------------------------------------------------------- */
static bool _UTAppend(void)
{
    SSFFSROutcome_t outcome;
    SSFFSRStat_t stat;
    uint64_t newest = _utVol.newest;
    size_t len;
    uint32_t id = _utRecCount;

    UT_CHECK(id < UT_MAX_RECS);
    len = _UTContent(id, _utData);
    _utRecCount++;
    if (SSFFSRAppend(&_utVol, _utData, len, &outcome))
    {
        SSFFSRStat(&_utVol, &stat);
        _utRec[id].state = UT_REC_ACKED;
        /* It ends where the next one starts: none is open at a sector's very end but this one */
        _utRec[id].offset = (_utVol.newest * SSF_FSR_SECTOR_SIZE) + _utVol.pos -
                            SSF_FSR_RECORD_SIZE(len, UT_TAIL(_utIsKeyed));
        UT_CHECK(stat.endOffset > _utRec[id].offset);
        return true;
    }
    UT_CHECK(outcome == SSF_FSR_OUTCOME_DEVICE);
    _utRec[id].state = UT_REC_MAYBE;
    _utEvents++;
    /* The open it may have begun erases the sector one ring below (RA02) */
    if ((newest + 1u) >= _utSectors) _utExcused = (newest + 1u) - _utSectors;
    return false;
}

/* --------------------------------------------------------------------------------------------- */
/* Reads up to count records as client c from its cursor, then services what it read.            */
/* --------------------------------------------------------------------------------------------- */
static bool _UTServe(uint8_t c, uint32_t count)
{
    SSFFSRReader_t reader;
    SSFFSROutcome_t outcome;
    uint64_t newest = _utVol.newest;
    uint64_t before = SSFFSRServiceTell(&_utVol, c);
    uint64_t through;
    size_t len;

    SSFFSRReaderInit(&_utVol, &reader, SSF_FSR_FROM_SERVICE, c);
    while (count > 0)
    {
        if (SSFFSRReadRecord(&_utVol, &reader, _utBuf, sizeof(_utBuf), &len, &outcome)) count--;
        else if (outcome == SSF_FSR_OUTCOME_END) break;
    }
    through = SSFFSRTell(&reader);
    if (SSFFSRService(&_utVol, c, through, &outcome))
    {
        /* The cursor may be one of a Service that failed and yet landed (RN05) */
        UT_CHECK((outcome == SSF_FSR_OUTCOME_OK) == (through > before));
        _utCur[c] = SSF_MAX(through, before);
        _utCurMaybe[c] = UT_NONE;
        UT_CHECK(SSFFSRServiceTell(&_utVol, c) == _utCur[c]);
        return true;
    }
    UT_CHECK(outcome == SSF_FSR_OUTCOME_DEVICE);
    _utCurMaybe[c] = through;
    _utEvents++;
    if ((newest + 1u) >= _utSectors) _utExcused = (newest + 1u) - _utSectors;
    return false;
}

/* --------------------------------------------------------------------------------------------- */
/* Reads the whole log and compares it with the model: records (RA01, RA05, RA06), then the      */
/* cursors and what a reader from each gets (RA07, RR10).                                        */
/* --------------------------------------------------------------------------------------------- */
static void _UTCheckLog(UTLevel_t level)
{
    SSFFSRReader_t reader;
    SSFFSROutcome_t outcome;
    SSFFSRStat_t stat;
    uint64_t cursor;
    uint64_t oldest;
    size_t len;
    size_t want;
    uint32_t bad = 0;
    uint32_t lost = 0;
    uint32_t id;
    uint32_t last = 0;
    uint32_t i;
    uint32_t k;
    uint8_t c;
    bool isFirst = true;

    SSFFSRStat(&_utVol, &stat);
    UT_CHECK((stat.sectorCount == _utSectors) && (stat.encrypted == _utIsKeyed));
    UT_CHECK((stat.startOffset % SSF_FSR_SECTOR_SIZE) == SSF_FSR_HEADER_SIZE);
    UT_CHECK(stat.endOffset >= stat.startOffset);
    oldest = stat.startOffset / SSF_FSR_SECTOR_SIZE;
    /* RA11: at least sectorCount - 1 sectors before the newest stay, unless one was damaged */
    /* One less after an open that failed: its erase may have been done */
    if (level == UT_STRICT)
    { UT_CHECK((oldest == 0) || ((oldest + _utSectors) <= (_utVol.newest + 2u))); }
    /* Has the excused sector been opened again since? Then it is whole */
    if ((_utExcused != UT_NONE) && (_utVol.newest >= (_utExcused + _utSectors)))
    { _utExcused = UT_NONE; }

    _utSeenCount = 0;
    SSFFSRReaderInit(&_utVol, &reader, SSF_FSR_FROM_OLDEST, 0);
    UT_CHECK(SSFFSRTell(&reader) == stat.startOffset);
    for (;;)
    {
        memset(_utBuf, 0xa5u, sizeof(_utBuf));
        if (SSFFSRReadRecord(&_utVol, &reader, _utBuf, sizeof(_utBuf), &len, &outcome))
        {
            /* RA06: what is returned was appended, whole; RA05: in order, once */
            UT_CHECK(len >= 4u);
            id = (uint32_t)_utBuf[0] | ((uint32_t)_utBuf[1] << 8) | ((uint32_t)_utBuf[2] << 16) |
                 ((uint32_t)_utBuf[3] << 24);
            UT_CHECK(id < _utRecCount);
            want = _UTContent(id, _utData);
            UT_CHECK((len == want) && (memcmp(_utBuf, _utData, len) == 0));
            UT_CHECK(isFirst || (id > last));
            isFirst = false;
            last = id;
            _utSeenId[_utSeenCount] = id;
            _utSeenAfter[_utSeenCount] = SSFFSRTell(&reader);
            /* A reader that is at a sector's first record has read the last of the one before */
            cursor = SSFFSRTell(&reader);
            _utSeenSeq[_utSeenCount] = (cursor / SSF_FSR_SECTOR_SIZE) -
                ((cursor % SSF_FSR_SECTOR_SIZE) <= SSF_FSR_HEADER_SIZE ? 1u : 0u);
            _utSeenCount++;
            UT_CHECK(SSFFSRTell(&reader) <= stat.endOffset);
            continue;
        }
        UT_CHECK(len == 0);
        if (outcome == SSF_FSR_OUTCOME_END) break;
        /* RA22: nothing that failed a check stays in the buffer */
        UT_CHECK((_utBuf[0] == 0xa5u) || (_utBuf[0] == 0));
        if (outcome == SSF_FSR_OUTCOME_LOST) lost++;
        else
        {
            UT_CHECK((outcome == SSF_FSR_OUTCOME_CORRUPT) ||
                     ((outcome == SSF_FSR_OUTCOME_AUTH_FAIL) && _utIsKeyed));
            bad++;
        }
        UT_CHECK((bad + lost) <= (UT_MAX_RECS + (uint32_t)_utSectors));
    }
    UT_CHECK(SSFFSRTell(&reader) == stat.endOffset);

    /* RA01: every acknowledged record whose sector is in the log was read */
    k = 0;
    for (i = 0; i < _utRecCount; i++)
    {
        if ((k < _utSeenCount) && (_utSeenId[k] == i))
        {
            k++;
            continue;
        }
        if (_utRec[i].state != UT_REC_ACKED) continue;
        if ((_utRec[i].offset / SSF_FSR_SECTOR_SIZE) < oldest) continue;
        if ((_utRec[i].offset / SSF_FSR_SECTOR_SIZE) == _utExcused) continue;
        /* RA03: lost outside the sector that was hit? Only if any sector may be */
        UT_CHECK((level != UT_STRICT) && (_utExcused == UT_NONE));
    }
    UT_CHECK(k == _utSeenCount);
    if (level == UT_STRICT)
    {
        /* RA02, RN02: one bad record for each call that failed or was cut, and no more */
        UT_CHECK((lost == 0) || (_utExcused != UT_NONE));
        UT_CHECK((bad <= _utEvents) || (_utExcused != UT_NONE));
    }

    for (c = 0; c < UT_CLIENTS; c++)
    {
        /* RA07: the acknowledged cursor, or one of a call that failed; never above either */
        cursor = SSFFSRServiceTell(&_utVol, c);
        if (level == UT_STRICT)
        { UT_CHECK((cursor == _utCur[c]) || (cursor == _utCurMaybe[c])); }
        else UT_CHECK((cursor <= _utCur[c]) || (cursor == _utCurMaybe[c]));
        UT_CHECK(cursor <= stat.endOffset);
        /* RR10: a reader from the cursor gets just the records after it */
        SSFFSRReaderInit(&_utVol, &reader, SSF_FSR_FROM_SERVICE, c);
        for (k = 0; (k < _utSeenCount) && (_utSeenAfter[k] <= cursor); k++) {}
        for (;;)
        {
            if (SSFFSRReadRecord(&_utVol, &reader, _utBuf, sizeof(_utBuf), &len, &outcome))
            {
                id = (uint32_t)_utBuf[0] | ((uint32_t)_utBuf[1] << 8) |
                     ((uint32_t)_utBuf[2] << 16) | ((uint32_t)_utBuf[3] << 24);
                if (level == UT_FLAKY) continue;
                UT_CHECK((k < _utSeenCount) && (id == _utSeenId[k]));
                k++;
            }
            else if (outcome == SSF_FSR_OUTCOME_END) break;
        }
        UT_CHECK((k == _utSeenCount) || (level == UT_FLAKY));
    }
}

/* --------------------------------------------------------------------------------------------- */
/* After a fault the model takes the volume as it is: what its cursors are, and that the         */
/* records of a sector which may be lost may be missing for good.                                */
/* --------------------------------------------------------------------------------------------- */
static void _UTAccept(void)
{
    uint32_t i;
    uint8_t c;

    for (i = 0; i < _utRecCount; i++) _utRec[i].state = UT_REC_MAYBE;
    for (i = 0; i < _utSeenCount; i++)
    {
        _utRec[_utSeenId[i]].state = UT_REC_ACKED;
        _utRec[_utSeenId[i]].offset = UT_FIRST(_utSeenSeq[i]);
    }
    for (c = 0; c < UT_CLIENTS; c++)
    {
        _utCur[c] = SSFFSRServiceTell(&_utVol, c);
        _utCurMaybe[c] = UT_NONE;
    }
    _utEvents += UT_MAX_RECS;
    _utExcused = UT_NONE;
}

static void _UTRemount(UTLevel_t level)
{
    SSFFSROutcome_t outcome;

    SSFFSRUnmount(&_utVol);
    UT_CHECK(_UTMount(&outcome) && (outcome == SSF_FSR_OUTCOME_OK));
    _UTCheckLog(level);
}

/* --------------------------------------------------------------------------------------------- */
/* One step of a history: an Append, a service or a Mount. Returns false if a call failed.       */
/* --------------------------------------------------------------------------------------------- */
static bool _UTStep(void)
{
    SSFFSROutcome_t outcome;
    uint32_t what = _UTRand(20u);

    if (what < 15u) return _UTAppend();
    if (what < 19u) return _UTServe((uint8_t)_UTRand(UT_CLIENTS), _UTRand(6u));
    SSFFSRUnmount(&_utVol);
    return _UTMount(&outcome);
}

/* --------------------------------------------------------------------------------------------- */
/* Formats and mounts a fresh device and runs steps of the history of seed. Returns false where  */
/* a call failed; *isFormattedOut then says if Format had returned true.                         */
/* --------------------------------------------------------------------------------------------- */
static bool _UTHistoryRun(uint32_t seed, uint32_t steps, bool *isFormattedOut)
{
    SSFFSROutcome_t outcome;
    uint32_t i;

    _utRandom = seed;
    *isFormattedOut = _UTFormat(&outcome);
    if (*isFormattedOut == false) return false;
    if (_UTMount(&outcome) == false) return false;
    for (i = 0; i < steps; i++)
    { if (_UTStep() == false) return false; }
    return true;
}

/* Steps that turn a ring of UT_RING sectors more than once with records of _utSpan */
static uint32_t _UTTurnSteps(void)
{
    return (uint32_t)((7u * SSF_FSR_SECTOR_SIZE) / ((_utSpan / 2u) + 40u));
}

/* --------------------------------------------------------------------------------------------- */
/* Goes on after a fault: the volume still takes records and services, and keeps them.           */
/* --------------------------------------------------------------------------------------------- */
static void _UTGoOn(UTLevel_t level)
{
    uint64_t excused = _utExcused;
    uint32_t i;

    _UTCheckLog(level);
    if (level != UT_STRICT)
    {
        /* The damage is still there: what goes to that sector may be lost as well */
        _UTAccept();
        _utExcused = excused;
    }
    for (i = 0; i < 12u; i++) UT_CHECK(_UTStep());
    _UTCheckLog(level);
    _UTRemount(level);
    SSFFSRUnmount(&_utVol);
}

/* --------------------------------------------------------------------------------------------- */
/* RT01: each program and erase of a history cut in each shape; then Mount, check, go on.        */
/* --------------------------------------------------------------------------------------------- */
static void _UTCuts(void)
{
    SSFFSSimCounters_t counters;
    SSFFSROutcome_t outcome;
    uint32_t steps = _UTTurnSteps();
    uint32_t ops;
    uint32_t stride;
    uint32_t cut;
    int kind;
    bool isFormatted;

    snprintf(_utWhere, sizeof(_utWhere), "cuts: the count of ops");
    _UTDevice(UT_RING, NULL, 0);
    _UTModelReset();
    UT_CHECK(_UTHistoryRun(7u, steps, &isFormatted));
    _UTCheckLog(UT_STRICT);
    UT_CHECK(_utVol.newest >= UT_RING);          /* The ring turned */
    SSFFSRUnmount(&_utVol);
    SSFFSSimGetCounters(&_utSim, &counters);
    ops = (uint32_t)(counters.programs + counters.erases);
    stride = 1u + (ops / UT_RUNS);
    for (cut = 0; cut < ops; cut += stride)
    {
        /* Every kind at the first ops, which hold the Format; then one kind for each op */
        for (kind = SSF_FS_SIM_CUT_MIN + 1; kind < SSF_FS_SIM_CUT_MAX; kind++)
        {
            if ((cut > 8u) && (stride > 1u) &&
                (kind != (int)(cut % (uint32_t)SSF_FS_SIM_CUT_MAX))) continue;
            snprintf(_utWhere, sizeof(_utWhere), "cut at %u of %u kind %d", (unsigned int)cut,
                     (unsigned int)ops, kind);
            _UTDevice(UT_RING, NULL, cut);
            _UTModelReset();
            SSFFSSimCutAt(&_utSim, cut, (SSFFSSimCut_t)kind);
            UT_CHECK(_UTHistoryRun(7u, steps, &isFormatted) == false);
            SSFFSSimPowerOn(&_utSim);
            SSFFSSimDisarm(&_utSim);
            if (_utVol.sectorCount != 0) SSFFSRUnmount(&_utVol);
            /* Was it Format that was cut? Then there is the empty volume, or none */
            if (isFormatted == false)
            {
                if (_UTMount(&outcome) == false)
                {
                    UT_CHECK(outcome == SSF_FSR_OUTCOME_NOT_FORMATTED);
                    UT_CHECK(_UTFormat(&outcome));
                    UT_CHECK(_UTMount(&outcome));
                }
            }
            else UT_CHECK(_UTMount(&outcome) && (outcome == SSF_FSR_OUTCOME_OK));
            _UTGoOn(UT_STRICT);
        }
    }
}

/* --------------------------------------------------------------------------------------------- */
/* RT02: each program and erase of a history fails in each way. One that says so costs its call  */
/* only; one that does not (RN16) may cost its sector, and nothing bad is returned as good.      */
/* --------------------------------------------------------------------------------------------- */
static void _UTFails(void)
{
    SSFFSSimCounters_t counters;
    SSFFSROutcome_t outcome;
    uint32_t eraseAt[64];
    uint64_t erases;
    uint32_t eraseCount = 0;
    uint32_t steps = _UTTurnSteps();
    uint32_t ops;
    uint32_t stride;
    uint32_t at;
    uint32_t i;
    int kind;
    bool isFormatted;
    bool isSilent;

    /* A good run first: how many ops, and which of them are erases. An open's erase is the */
    /* first op of its step, and Format's are the first ops of all                           */
    snprintf(_utWhere, sizeof(_utWhere), "fails: the count of ops");
    _UTDevice(UT_RING, NULL, 0);
    _UTModelReset();
    UT_CHECK(_UTHistoryRun(11u, 0, &isFormatted));
    for (i = 0; i < steps; i++)
    {
        SSFFSSimGetCounters(&_utSim, &counters);
        ops = (uint32_t)(counters.programs + counters.erases);
        erases = counters.erases;
        UT_CHECK(_UTStep());
        SSFFSSimGetCounters(&_utSim, &counters);
        if (counters.erases == erases) continue;
        UT_CHECK((counters.erases == (erases + 1u)) && (eraseCount < 64u));
        eraseAt[eraseCount] = ops;
        eraseCount++;
    }
    SSFFSRUnmount(&_utVol);
    SSFFSSimGetCounters(&_utSim, &counters);
    ops = (uint32_t)(counters.programs + counters.erases);
    stride = 1u + (ops / UT_RUNS);
    for (at = 0; at < ops; at += stride)
    {
        for (kind = SSF_FS_SIM_FAIL_MIN + 1; kind < SSF_FS_SIM_FAIL_MAX; kind++)
        {
            if ((at > 8u) && (stride > 1u) &&
                (kind != (int)(at % (uint32_t)SSF_FS_SIM_FAIL_MAX))) continue;
            snprintf(_utWhere, sizeof(_utWhere), "fail at %u of %u kind %d", (unsigned int)at,
                     (unsigned int)ops, kind);
            isSilent = (kind == (int)SSF_FS_SIM_FAIL_SILENT);
            /* An erase that did nothing, with old records left, is not run: the device traps */
            /* the program over them. RN16 declares what it costs                             */
            for (i = 0; isSilent && (i < eraseCount) && (eraseAt[i] != at); i++) {}
            if (isSilent && ((at < UT_RING) || (i < eraseCount))) continue;
            _UTDevice(UT_RING, NULL, at);
            _UTModelReset();
            SSFFSSimFailKindAt(&_utSim, at, (SSFFSSimFail_t)kind);
            _utRandom = 11u;
            /* A Format that fails is made again; a silent one leaves what Mount may refuse */
            if (_UTFormat(&outcome) == false)
            {
                UT_CHECK((outcome == SSF_FSR_OUTCOME_DEVICE) && (isSilent == false));
                UT_CHECK(_UTFormat(&outcome));
            }
            if (_UTMount(&outcome) == false)
            {
                UT_CHECK(isSilent && (outcome == SSF_FSR_OUTCOME_NOT_FORMATTED));
                continue;
            }
            /* The history goes on after a call that failed: the device is still there */
            for (i = 0; i < steps; i++)
            {
                if (_UTStep()) continue;
                UT_CHECK(_utVol.sectorCount != 0);
            }
            SSFFSSimDisarm(&_utSim);
            /* RA13 is withdrawn: after a silent failure records may be gone (RN16) */
            _utExcused = isSilent ? UT_NONE : _utExcused;
            _UTCheckLog(isSilent ? UT_DAMAGED : UT_STRICT);
            if (isSilent) _UTAccept();
            _UTRemount(isSilent ? UT_DAMAGED : UT_STRICT);
            _UTGoOn(isSilent ? UT_DAMAGED : UT_STRICT);
        }
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Builds the image the damage tests start from: a ring that turned, with services.              */
/* --------------------------------------------------------------------------------------------- */
static void _UTMakeImage(void)
{
    bool isFormatted;

    snprintf(_utWhere, sizeof(_utWhere), "image");
    _UTDevice(UT_RING, NULL, 0);
    _UTModelReset();
    UT_CHECK(_UTHistoryRun(5u, _UTTurnSteps(), &isFormatted));
    _UTCheckLog(UT_STRICT);
    UT_CHECK(_utVol.newest >= UT_RING);
    SSFFSRUnmount(&_utVol);
    memcpy(_utImage, _utMem, (size_t)UT_RING * SSF_FSR_SECTOR_SIZE);
    memcpy(_utImageRec, _utRec, sizeof(_utRec));
    _utImageRecCount = _utRecCount;
    memcpy(_utImageCur, _utCur, sizeof(_utCur));
}

static void _UTImageDevice(uint32_t seed)
{
    uint8_t c;

    _UTDevice(UT_RING, _utImage, seed);
    _UTModelReset();
    memcpy(_utRec, _utImageRec, sizeof(_utRec));
    _utRecCount = _utImageRecCount;
    memcpy(_utCur, _utImageCur, sizeof(_utCur));
    for (c = 0; c < SSF_FSR_CURSOR_SLOTS; c++) _utCurMaybe[c] = UT_NONE;
    _utRandom = seed + 99u;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns the sequence that the sector at flash offset at of the image holds.                   */
/* --------------------------------------------------------------------------------------------- */
static uint64_t _UTImageSeq(uint32_t at)
{
    const uint8_t *hdr = &_utImage[(at / SSF_FSR_SECTOR_SIZE) * SSF_FSR_SECTOR_SIZE];
    uint64_t seq = 0;
    uint8_t i;

    for (i = 0; i < 8u; i++) seq |= (uint64_t)hdr[16u + i] << (8u * i);
    return seq;
}

/* --------------------------------------------------------------------------------------------- */
/* RT03: a bit of the image flipped, or a unit unreadable, before or after Mount: Mount          */
/* succeeds (RA04), and only records of that sector are lost (RA03).                             */
/* --------------------------------------------------------------------------------------------- */
static void _UTDecay(void)
{
    SSFFSROutcome_t outcome;
    uint32_t size = UT_RING * SSF_FSR_SECTOR_SIZE;
    uint32_t stride = (SSF_FSR_EXHAUSTIVE_UNIT_TEST == 1u) ? 1u : (1u + (size / UT_RUNS));
    uint32_t at;
    uint32_t in;
    uint8_t bit;                       /* 8: the whole unit does not read */
    uint8_t late;

    for (at = 0; at < size; at++)
    {
        in = at % SSF_FSR_SECTOR_SIZE;
        /* Every byte of each sector header and of what follows it, then one in stride; with */
        /* large sectors one in seven of those too: the small ones have them all             */
        if ((in >= (SSF_FSR_HEADER_SIZE + 64u)) && ((at % stride) != 0)) continue;
        if ((in < (SSF_FSR_HEADER_SIZE + 64u)) && UT_BIG && (stride > 1u) && ((at % 7u) != 0))
        { continue; }
        for (bit = 0; bit < 9u; bit++)
        {
            if ((stride > 1u) && (in >= 24u) && (bit != 8u) && (bit != (at % 8u))) continue;
            late = (uint8_t)((at + bit) % 2u);
            snprintf(_utWhere, sizeof(_utWhere), "decay at %u bit %u late %u", (unsigned int)at,
                     (unsigned int)bit, (unsigned int)late);
            _UTImageDevice(at);
            if (late != 0) UT_CHECK(_UTMount(&outcome));
            if (bit < 8u) SSFFSSimFlipBit(&_utSim, at, bit);
            else UT_CHECK(SSFFSSimSetUnreadable(&_utSim, at - (at % SSF_FSR_PROGRAM_UNIT)));
            if (late == 0) UT_CHECK(_UTMount(&outcome) && (outcome == SSF_FSR_OUTCOME_OK));
            _utExcused = _UTImageSeq(at);
            _UTGoOn(UT_DAMAGED);
        }
    }
}

/* --------------------------------------------------------------------------------------------- */
/* RT04: each read of a Mount and a full read fails once, or every read for a time: Mount        */
/* succeeds and nothing bad is returned; with no write since, nothing is lost afterwards.        */
/* --------------------------------------------------------------------------------------------- */
static void _UTBadReads(void)
{
    SSFFSSimCounters_t counters;
    SSFFSROutcome_t outcome;
    uint32_t reads;
    uint32_t stride;
    uint32_t at;
    uint32_t span;

    snprintf(_utWhere, sizeof(_utWhere), "reads: the count");
    _UTImageDevice(0);
    UT_CHECK(_UTMount(&outcome));
    _UTCheckLog(UT_STRICT);
    SSFFSSimGetCounters(&_utSim, &counters);
    reads = (uint32_t)counters.reads;
    stride = 1u + (reads / UT_RUNS);
    for (at = 0; at < reads; at += ((at < (4u * UT_RING)) ? 1u : stride))
    {
        for (span = 1u; span <= 3u; span += 2u)
        {
            snprintf(_utWhere, sizeof(_utWhere), "read %u of %u fails, %u in a row",
                     (unsigned int)at, (unsigned int)reads, (unsigned int)span);
            _UTImageDevice(at);
            SSFFSSimReadOutageAt(&_utSim, at, span);
            /* Does no header read? That takes every read of one of Mount's two rounds */
            if (_UTMount(&outcome) == false)
            {
                UT_CHECK((outcome == SSF_FSR_OUTCOME_DEVICE) && (span >= UT_RING));
                SSFFSSimDisarm(&_utSim);
                UT_CHECK(_UTMount(&outcome));
            }
            _utExcused = UT_NONE;
            _UTCheckLog(UT_FLAKY);
            SSFFSSimDisarm(&_utSim);
            /* Nothing was written, so it is all still there (RN10, RN11, RN15) */
            _UTRemount(UT_STRICT);
            SSFFSRUnmount(&_utVol);
        }
    }
    /* RA08: flash that does not answer is not blank */
    snprintf(_utWhere, sizeof(_utWhere), "reads: an outage over Mount");
    _UTImageDevice(0);
    SSFFSSimReadOutageAt(&_utSim, 0, 1000000u);
    UT_CHECK((_UTMount(&outcome) == false) && (outcome == SSF_FSR_OUTCOME_DEVICE));
    SSFFSSimDisarm(&_utSim);
    UT_CHECK(_UTMount(&outcome));
    _UTCheckLog(UT_STRICT);
    SSFFSRUnmount(&_utVol);
}

/* --------------------------------------------------------------------------------------------- */
/* RT01: a Format over an old volume cut at each op (RN07): a part of the old log, or none.      */
/* --------------------------------------------------------------------------------------------- */
static void _UTFormatOverOld(void)
{
    SSFFSROutcome_t outcome;
    uint32_t cut;
    int kind;
    bool isDone = false;

    for (cut = 0; isDone == false; cut++)
    {
        for (kind = SSF_FS_SIM_CUT_MIN + 1; kind < SSF_FS_SIM_CUT_MAX; kind++)
        {
            snprintf(_utWhere, sizeof(_utWhere), "format over old, cut at %u kind %d",
                     (unsigned int)cut, kind);
            _UTImageDevice(cut);
            SSFFSSimCutAt(&_utSim, cut, (SSFFSSimCut_t)kind);
            isDone = _UTFormat(&outcome);
            SSFFSSimPowerOn(&_utSim);
            SSFFSSimDisarm(&_utSim);
            if (isDone)
            {
                /* RA09: nothing of the old volume is found again */
                UT_CHECK(_UTMount(&outcome));
                _UTModelReset();
                _UTGoOn(UT_STRICT);
                break;
            }
            if (_UTMount(&outcome) == false)
            {
                UT_CHECK(outcome == SSF_FSR_OUTCOME_NOT_FORMATTED);
                continue;
            }
            /* A part of the old log: only old records, in order, and no cursor above its own */
            _utExcused = UT_NONE;
            _UTCheckLog(UT_DAMAGED);
            SSFFSRUnmount(&_utVol);
        }
    }
    UT_CHECK(cut > UT_RING);           /* An erase of each sector, then the header */
}

/* --------------------------------------------------------------------------------------------- */
/* RT05: the calls on a small volume: sizes at the limits, readers, cursors, the ring.           */
/* --------------------------------------------------------------------------------------------- */
static void _UTCalls(void)
{
    SSFFSSimCounters_t before;
    SSFFSSimCounters_t after;
    SSFFSRReader_t reader;
    SSFFSRReader_t late;
    SSFFSROutcome_t outcome;
    SSFFSRStat_t stat;
    uint64_t first;
    uint64_t end;
    size_t len;
    size_t big = SSF_FSR_MAX_RECORD;
    uint32_t i;
    uint32_t n;

    snprintf(_utWhere, sizeof(_utWhere), "calls");
    _UTDevice(2u, NULL, 0);
    _UTModelReset();
    /* Blank flash is not formatted */
    UT_CHECK((_UTMount(&outcome) == false) && (outcome == SSF_FSR_OUTCOME_NOT_FORMATTED));
    UT_CHECK(_UTFormat(&outcome) && (outcome == SSF_FSR_OUTCOME_OK));
    UT_CHECK(_UTMount(&outcome) && (outcome == SSF_FSR_OUTCOME_OK));
    SSFFSRStat(&_utVol, &stat);
    UT_CHECK((stat.startOffset == SSF_FSR_HEADER_SIZE) && (stat.endOffset == stat.startOffset));
    UT_CHECK(SSFFSRServiceTell(&_utVol, 0) == 0);
    /* An empty log: END from every start, and no LOST for a cursor that was never set */
    for (i = 0; i < (uint32_t)SSF_FSR_FROM_MAX; i++)
    {
        SSFFSRReaderInit(&_utVol, &reader, (SSFFSRFrom_t)i, 0);
        UT_CHECK((SSFFSRReadRecord(&_utVol, &reader, _utBuf, sizeof(_utBuf), &len, &outcome) ==
                  false) && (outcome == SSF_FSR_OUTCOME_END) && (len == 0));
        UT_CHECK(SSFFSRTell(&reader) == SSF_FSR_HEADER_SIZE);
    }
    SSFFSRReaderInit(&_utVol, &late, SSF_FSR_FROM_END, 0);

    /* The shortest and the longest record: the longest that leaves the sector room for the */
    /* shortest and two service records, so that the cases below stay in one sector          */
    n = (uint32_t)SSF_FSR_SECTOR_SIZE - SSF_FSR_HEADER_SIZE -
        SSF_FSR_RECORD_SIZE(1u, UT_TAIL(_utIsKeyed)) -
        (2u * SSF_FSR_RECORD_SIZE(SSF_FSR_SERVICE_LEN, UT_TAIL(_utIsKeyed)));
    if (SSF_FSR_RECORD_SIZE(big, UT_TAIL(_utIsKeyed)) > n)
    { big = n - SSF_FSR_REC_HDR_SIZE - UT_TAIL(_utIsKeyed); }
    _utData[0] = 0x5au;
    UT_CHECK(SSFFSRAppend(&_utVol, _utData, 1u, &outcome) && (outcome == SSF_FSR_OUTCOME_OK));
    for (i = 0; i < SSF_FSR_MAX_RECORD; i++) _utData[i] = (uint8_t)(i * 3u);
    UT_CHECK(SSFFSRAppend(&_utVol, _utData, big, &outcome));
    SSFFSRStat(&_utVol, &stat);
    UT_CHECK(stat.endOffset == (SSF_FSR_HEADER_SIZE +
                                SSF_FSR_RECORD_SIZE(1u, UT_TAIL(_utIsKeyed)) +
                                SSF_FSR_RECORD_SIZE(big, UT_TAIL(_utIsKeyed))));
    SSFFSRReaderInit(&_utVol, &reader, SSF_FSR_FROM_OLDEST, 0);
    /* A buffer too small: the length is told, nothing is copied, the reader stays */
    _utBuf[0] = 0x77u;
    UT_CHECK((SSFFSRReadRecord(&_utVol, &reader, _utBuf, 0, &len, &outcome) == false) &&
             (outcome == SSF_FSR_OUTCOME_BUF_TOO_SMALL) && (len == 1u) && (_utBuf[0] == 0x77u));
    UT_CHECK(SSFFSRTell(&reader) == SSF_FSR_HEADER_SIZE);
    UT_CHECK(SSFFSRReadRecord(&_utVol, &reader, _utBuf, 1u, &len, &outcome) && (len == 1u) &&
             (_utBuf[0] == 0x5au));
    first = SSFFSRTell(&reader);
    UT_CHECK((SSFFSRReadRecord(&_utVol, &reader, _utBuf, big - 1u, &len, &outcome) == false) &&
             (outcome == SSF_FSR_OUTCOME_BUF_TOO_SMALL) && (len == big));
    UT_CHECK(SSFFSRReadRecord(&_utVol, &reader, _utBuf, sizeof(_utBuf), &len, &outcome) &&
             (len == big) && (memcmp(_utBuf, _utData, len) == 0));
    UT_CHECK((SSFFSRReadRecord(&_utVol, &reader, _utBuf, sizeof(_utBuf), &len, &outcome) ==
              false) && (outcome == SSF_FSR_OUTCOME_END));
    end = SSFFSRTell(&reader);
    UT_CHECK(end == stat.endOffset);
    /* A reader from the end made before the Appends gets them; readers are independent */
    UT_CHECK(SSFFSRReadRecord(&_utVol, &late, _utBuf, sizeof(_utBuf), &len, &outcome) &&
             (len == 1u));
    UT_CHECK(SSFFSRTell(&reader) == end);

    /* RA10: a Service that does not raise the cursor uses no flash */
    UT_CHECK(SSFFSRService(&_utVol, 0, first, &outcome) && (outcome == SSF_FSR_OUTCOME_OK));
    SSFFSSimGetCounters(&_utSim, &before);
    UT_CHECK(SSFFSRService(&_utVol, 0, first, &outcome) &&
             (outcome == SSF_FSR_OUTCOME_UNCHANGED));
    UT_CHECK(SSFFSRService(&_utVol, 0, 0, &outcome) && (outcome == SSF_FSR_OUTCOME_UNCHANGED));
    SSFFSSimGetCounters(&_utSim, &after);
    UT_CHECK((before.programs == after.programs) && (before.erases == after.erases) &&
             (before.reads == after.reads));
    UT_CHECK(SSFFSRServiceTell(&_utVol, 0) == first);
    /* The cursor is there after a Mount, and a reader from it gets the second record */
    SSFFSRUnmount(&_utVol);
    UT_CHECK(_UTMount(&outcome));
    UT_CHECK(SSFFSRServiceTell(&_utVol, 0) == first);
    SSFFSRReaderInit(&_utVol, &reader, SSF_FSR_FROM_SERVICE, 0);
    UT_CHECK(SSFFSRReadRecord(&_utVol, &reader, _utBuf, sizeof(_utBuf), &len, &outcome) &&
             (len == big));
    /* A cursor at the end */
    UT_CHECK(SSFFSRService(&_utVol, 0, SSFFSRTell(&reader), &outcome));
    SSFFSRReaderInit(&_utVol, &reader, SSF_FSR_FROM_SERVICE, 0);
    UT_CHECK((SSFFSRReadRecord(&_utVol, &reader, _utBuf, sizeof(_utBuf), &len, &outcome) ==
              false) && (outcome == SSF_FSR_OUTCOME_END));

    /* The ring: two sectors keep at least one of records (RA11); what is dropped reads LOST */
    SSFFSRReaderInit(&_utVol, &late, SSF_FSR_FROM_OLDEST, 0);
    n = (uint32_t)((3u * SSF_FSR_SECTOR_SIZE) / SSF_FSR_MAX_RECORD);
    for (i = 0; i < n; i++) UT_CHECK(SSFFSRAppend(&_utVol, _utData, SSF_FSR_MAX_RECORD, NULL));
    SSFFSRStat(&_utVol, &stat);
    UT_CHECK(stat.startOffset > SSF_FSR_SECTOR_SIZE);
    UT_CHECK((stat.endOffset - stat.startOffset) >= (SSF_FSR_SECTOR_SIZE - SSF_FSR_HEADER_SIZE -
                                                     SSF_FSR_RECORD_SIZE(SSF_FSR_MAX_RECORD,
                                                     UT_TAIL(_utIsKeyed))));
    UT_CHECK((SSFFSRReadRecord(&_utVol, &late, _utBuf, sizeof(_utBuf), &len, &outcome) ==
              false) && (outcome == SSF_FSR_OUTCOME_LOST));
    UT_CHECK(SSFFSRTell(&late) == stat.startOffset);
    UT_CHECK(SSFFSRReadRecord(&_utVol, &late, _utBuf, sizeof(_utBuf), &len, &outcome));
    /* The cursor was dropped too: LOST once, then the oldest record */
    UT_CHECK(SSFFSRServiceTell(&_utVol, 0) < stat.startOffset);
    SSFFSRReaderInit(&_utVol, &reader, SSF_FSR_FROM_SERVICE, 0);
    UT_CHECK((SSFFSRReadRecord(&_utVol, &reader, _utBuf, sizeof(_utBuf), &len, &outcome) ==
              false) && (outcome == SSF_FSR_OUTCOME_LOST));
    UT_CHECK(SSFFSRReadRecord(&_utVol, &reader, _utBuf, sizeof(_utBuf), &len, &outcome));
    /* RA14: each sector erased once for each turn, and once by Format */
    UT_CHECK((_utErases[0] >= 2u) && (_utErases[0] <= (_utErases[1] + 1u)) &&
             (_utErases[1] <= (_utErases[0] + 1u)));
    SSFFSRUnmount(&_utVol);

    /* RA09: a Format leaves nothing of it */
    UT_CHECK(_UTFormat(&outcome));
    UT_CHECK(_UTMount(&outcome));
    SSFFSRStat(&_utVol, &stat);
    UT_CHECK((stat.startOffset == SSF_FSR_HEADER_SIZE) && (stat.endOffset == stat.startOffset));
    UT_CHECK(SSFFSRServiceTell(&_utVol, 0) == 0);
    SSFFSRUnmount(&_utVol);
}

/* --------------------------------------------------------------------------------------------- */
/* Gives the sector header at flash offset at a CRC that fits its bytes.                         */
/* --------------------------------------------------------------------------------------------- */
static void _UTFixHeader(uint32_t at)
{
    uint32_t crc = SSFCRC32(&_utMem[at], SSF_FSR_HEADER_CRC_AT, SSF_CRC32_INITIAL);
    uint8_t i;

    for (i = 0; i < 4u; i++) _utMem[at + SSF_FSR_HEADER_CRC_AT + i] = (uint8_t)(crc >> (8u * i));
}

/* --------------------------------------------------------------------------------------------- */
/* RT05: other builds and keys (RA16, RA23), the last sequence (RR11), a bad sector (RN08).      */
/* --------------------------------------------------------------------------------------------- */
static void _UTOthers(void)
{
    static const uint8_t field[] = { 4u, 6u, 7u, 8u, 12u };
    SSFFSROutcome_t outcome;
    uint64_t seq;
    uint32_t i;

    /* Another format version, program unit, slot count, sector size or sector count */
    for (i = 0; i < sizeof(field); i++)
    {
        snprintf(_utWhere, sizeof(_utWhere), "another build, field %u", (unsigned int)field[i]);
        _UTImageDevice(0);
        seq = _UTImageSeq(0);
        /* In the header with the highest sequence, which decides */
        if (_UTImageSeq(SSF_FSR_SECTOR_SIZE) > seq) seq = _UTImageSeq(SSF_FSR_SECTOR_SIZE);
        if (_UTImageSeq(2u * SSF_FSR_SECTOR_SIZE) > seq)
        { seq = _UTImageSeq(2u * SSF_FSR_SECTOR_SIZE); }
        _utMem[((uint32_t)(seq % UT_RING) * SSF_FSR_SECTOR_SIZE) + field[i]] ^= 0x01u;
        _UTFixHeader((uint32_t)(seq % UT_RING) * SSF_FSR_SECTOR_SIZE);
        UT_CHECK((_UTMount(&outcome) == false) && (outcome == SSF_FSR_OUTCOME_MISMATCH));
    }
    snprintf(_utWhere, sizeof(_utWhere), "another sector count");
    _UTImageDevice(0);
    _utSectors = UT_RING - 1u;
    UT_CHECK((_UTMount(&outcome) == false) && (outcome == SSF_FSR_OUTCOME_MISMATCH));

    /* Keys */
    snprintf(_utWhere, sizeof(_utWhere), "keys");
    _UTImageDevice(0);
#if SSF_FSR_ENABLE_ENCRYPTION == 1
    if (_utIsKeyed)
    {
        UT_CHECK((SSFFSRMount(&_utVol, &_utSim, UT_RING, NULL, 0, &outcome) == false) &&
                 (outcome == SSF_FSR_OUTCOME_KEY));
        UT_CHECK((SSFFSRMount(&_utVol, &_utSim, UT_RING, _utKey2, sizeof(_utKey2), &outcome) ==
                  false) && (outcome == SSF_FSR_OUTCOME_KEY));
    }
    else
    {
        UT_CHECK((SSFFSRMount(&_utVol, &_utSim, UT_RING, _utKey, sizeof(_utKey), &outcome) ==
                  false) && (outcome == SSF_FSR_OUTCOME_KEY));
    }
#endif
    UT_CHECK(_UTMount(&outcome));
    _UTCheckLog(UT_STRICT);
    SSFFSRUnmount(&_utVol);

    /* RR11: at the last sequence the next open fails, and the records stay readable */
    if (_utIsKeyed == false)
    {
        snprintf(_utWhere, sizeof(_utWhere), "the last sequence");
        _UTDevice(2u, NULL, 0);
        _UTModelReset();
        UT_CHECK(_UTFormat(&outcome));
        /* Sector 0 gets the last sequence, which is even, and no room */
        UT_CHECK((SSF_FSR_MAX_SEQUENCE % 2u) == 0);
        for (i = 0; i < 8u; i++)
        { _utMem[16u + i] = (uint8_t)((uint64_t)SSF_FSR_MAX_SEQUENCE >> (8u * i)); }
        _UTFixHeader(0);
        _utMem[SSF_FSR_HEADER_SIZE] = 0;
        memset(_utUnits, 0xffu, sizeof(_utUnits));
        UT_CHECK(_UTMount(&outcome));
        UT_CHECK((SSFFSRAppend(&_utVol, _utData, 4u, &outcome) == false) &&
                 (outcome == SSF_FSR_OUTCOME_DEVICE));
        /* One above it is no header at all */
        SSFFSRUnmount(&_utVol);
        _utMem[16] |= 0x01u;
        _UTFixHeader(0);
        UT_CHECK((_UTMount(&outcome) == false) && (outcome == SSF_FSR_OUTCOME_NOT_FORMATTED));
    }

    /* RN08: a sector that no longer erases stops the log where the ring comes to it */
    snprintf(_utWhere, sizeof(_utWhere), "a sector bad for good");
    _UTDevice(2u, NULL, 0);
    _UTModelReset();
    _utRandom = 3u;
    UT_CHECK(_UTFormat(&outcome) && _UTMount(&outcome));
    UT_CHECK(SSFFSSimSetBadErase(&_utSim, SSF_FSR_SECTOR_SIZE));
    while (_UTAppend()) {}
    UT_CHECK(_utVol.newest == 0);
    UT_CHECK(_UTAppend() == false);
    _UTCheckLog(UT_STRICT);
    /* After a Mount what still fits the sector goes in; then the same again */
    _UTRemount(UT_STRICT);
    while (_UTAppend()) {}
    UT_CHECK(_utVol.newest == 0);
    _UTCheckLog(UT_STRICT);
    SSFFSRUnmount(&_utVol);
}

/* --------------------------------------------------------------------------------------------- */
/* RT05: misuse traps before anything is done (RA17).                                            */
/* --------------------------------------------------------------------------------------------- */
static void _UTMisuse(void)
{
    static SSFFSRVol_t other;
    SSFFSRReader_t reader;
    SSFFSRReader_t blank;
    SSFFSROutcome_t outcome;
    SSFFSRStat_t stat;
    uint8_t b = 0;
    size_t len;

    snprintf(_utWhere, sizeof(_utWhere), "misuse");
    _utIsKeyed = false;
    _UTDevice(4u, NULL, 0);
    memset(&blank, 0, sizeof(blank));
    SSF_ASSERT_TEST(SSFFSRFormat(NULL, 2u, NULL, 0, NULL, &outcome));
    SSF_ASSERT_TEST(SSFFSRFormat(&_utSim, 0, NULL, 0, NULL, &outcome));
    SSF_ASSERT_TEST(SSFFSRFormat(&_utSim, 1u, NULL, 0, NULL, &outcome));
    SSF_ASSERT_TEST(SSFFSRFormat(&_utSim, 5u, NULL, 0, NULL, &outcome));
    SSF_ASSERT_TEST(SSFFSRFormat(&_utSim, 2u, NULL, 1u, NULL, &outcome));
    SSF_ASSERT_TEST(SSFFSRFormat(&_utSim, 2u, NULL, 0, _utSalt, &outcome));
#if SSF_FSR_ENABLE_ENCRYPTION == 1
    SSF_ASSERT_TEST(SSFFSRFormat(&_utSim, 2u, _utKey, 31u, _utSalt, &outcome));
    SSF_ASSERT_TEST(SSFFSRFormat(&_utSim, 2u, _utKey, sizeof(_utKey), NULL, &outcome));
    SSF_ASSERT_TEST(SSFFSRMount(&_utVol, &_utSim, 2u, _utKey, 31u, &outcome));
#else
    SSF_ASSERT_TEST(SSFFSRFormat(&_utSim, 2u, _utKey, sizeof(_utKey), _utSalt, &outcome));
#endif
    SSF_ASSERT_TEST(SSFFSRMount(NULL, &_utSim, 2u, NULL, 0, &outcome));
    SSF_ASSERT_TEST(SSFFSRMount(&_utVol, NULL, 2u, NULL, 0, &outcome));
    SSF_ASSERT_TEST(SSFFSRMount(&_utVol, &_utSim, 1u, NULL, 0, &outcome));
    SSF_ASSERT_TEST(SSFFSRMount(&_utVol, &_utSim, 5u, NULL, 0, &outcome));
    SSF_ASSERT_TEST(SSFFSRMount(&_utVol, &_utSim, 2u, NULL, 1u, &outcome));
    /* Not mounted */
    SSF_ASSERT_TEST(SSFFSRUnmount(&_utVol));
    SSF_ASSERT_TEST(SSFFSRAppend(&_utVol, &b, 1u, &outcome));
    SSF_ASSERT_TEST(SSFFSRStat(&_utVol, &stat));
    SSF_ASSERT_TEST(SSFFSRReaderInit(&_utVol, &reader, SSF_FSR_FROM_OLDEST, 0));
    SSF_ASSERT_TEST(SSFFSRService(&_utVol, 0, 0, &outcome));
    SSF_ASSERT_TEST(SSFFSRServiceTell(&_utVol, 0));

    UT_CHECK(_UTFormat(&outcome) && _UTMount(&outcome));
    SSF_ASSERT_TEST(SSFFSRMount(&_utVol, &_utSim, 2u, NULL, 0, &outcome));
    SSF_ASSERT_TEST(SSFFSRUnmount(NULL));
    SSF_ASSERT_TEST(SSFFSRAppend(NULL, &b, 1u, &outcome));
    SSF_ASSERT_TEST(SSFFSRAppend(&_utVol, NULL, 1u, &outcome));
    SSF_ASSERT_TEST(SSFFSRAppend(&_utVol, &b, 0, &outcome));
    SSF_ASSERT_TEST(SSFFSRAppend(&_utVol, _utData, SSF_FSR_MAX_RECORD + 1u, &outcome));
    SSF_ASSERT_TEST(SSFFSRStat(NULL, &stat));
    SSF_ASSERT_TEST(SSFFSRStat(&_utVol, NULL));
    SSF_ASSERT_TEST(SSFFSRReaderInit(NULL, &reader, SSF_FSR_FROM_OLDEST, 0));
    SSF_ASSERT_TEST(SSFFSRReaderInit(&_utVol, NULL, SSF_FSR_FROM_OLDEST, 0));
    SSF_ASSERT_TEST(SSFFSRReaderInit(&_utVol, &reader, SSF_FSR_FROM_MIN, 0));
    SSF_ASSERT_TEST(SSFFSRReaderInit(&_utVol, &reader, SSF_FSR_FROM_MAX, 0));
    SSF_ASSERT_TEST(SSFFSRReaderInit(&_utVol, &reader, SSF_FSR_FROM_SERVICE,
                                     SSF_FSR_MAX_CONSUMERS));
    SSFFSRReaderInit(&_utVol, &reader, SSF_FSR_FROM_OLDEST, SSF_FSR_MAX_CONSUMERS);
    SSF_ASSERT_TEST(SSFFSRReadRecord(NULL, &reader, &b, 1u, &len, &outcome));
    SSF_ASSERT_TEST(SSFFSRReadRecord(&_utVol, NULL, &b, 1u, &len, &outcome));
    SSF_ASSERT_TEST(SSFFSRReadRecord(&_utVol, &blank, &b, 1u, &len, &outcome));
    SSF_ASSERT_TEST(SSFFSRReadRecord(&_utVol, &reader, NULL, 1u, &len, &outcome));
    SSF_ASSERT_TEST(SSFFSRReadRecord(&_utVol, &reader, &b, 1u, NULL, &outcome));
    /* A reader of another volume */
    memset(&other, 0, sizeof(other));
    other.magic = _utVol.magic;
    SSF_ASSERT_TEST(SSFFSRReadRecord(&other, &reader, &b, 1u, &len, &outcome));
    SSF_ASSERT_TEST(SSFFSRTell(NULL));
    SSF_ASSERT_TEST(SSFFSRTell(&blank));
    SSF_ASSERT_TEST(SSFFSRService(NULL, 0, 0, &outcome));
    SSF_ASSERT_TEST(SSFFSRService(&_utVol, SSF_FSR_MAX_CONSUMERS, 0, &outcome));
    /* An offset past the end is none that SSFFSRTell() gave */
    SSF_ASSERT_TEST(SSFFSRService(&_utVol, 0, SSF_FSR_HEADER_SIZE + 1u, &outcome));
    SSF_ASSERT_TEST(SSFFSRServiceTell(NULL, 0));
    SSF_ASSERT_TEST(SSFFSRServiceTell(&_utVol, SSF_FSR_MAX_CONSUMERS));
    /* The calls take no outcome as well */
    UT_CHECK(SSFFSRAppend(&_utVol, &b, 1u, NULL));
    UT_CHECK(SSFFSRReadRecord(&_utVol, &reader, &b, 1u, &len, NULL) && (len == 1u));
    UT_CHECK(SSFFSRReadRecord(&_utVol, &reader, &b, 1u, &len, NULL) == false);
    UT_CHECK(SSFFSRService(&_utVol, 0, SSFFSRTell(&reader), NULL));
    SSFFSRUnmount(&_utVol);
    UT_CHECK(SSFFSRFormat(&_utSim, 2u, NULL, 0, NULL, NULL));
    UT_CHECK(SSFFSRMount(&_utVol, &_utSim, 2u, NULL, 0, NULL));
    SSFFSRUnmount(&_utVol);
}

/* --------------------------------------------------------------------------------------------- */
/* RT06: images with random damage, and with record headers and CRCs made valid: no trap, Mount  */
/* never fails for what records hold, and with a key nothing that was not appended is returned.  */
/* --------------------------------------------------------------------------------------------- */
static void _UTCrafted(uint32_t rounds)
{
    SSFFSRReader_t reader;
    SSFFSROutcome_t outcome;
    size_t len;
    size_t want;
    uint32_t size = UT_RING * SSF_FSR_SECTOR_SIZE;
    uint32_t round;
    uint32_t at;
    uint32_t crc;
    uint32_t id;
    uint32_t i;
    uint32_t n;
    uint32_t guard;

    for (round = 0; round < rounds; round++)
    {
        snprintf(_utWhere, sizeof(_utWhere), "crafted round %u", (unsigned int)round);
        _UTImageDevice(round);
        n = 1u + _UTRand(6u);
        for (i = 0; i < n; i++)
        {
            at = _UTRand(size - 64u);
            /* Never the sector headers: without one that is good there is no volume (RA04) */
            if ((at % SSF_FSR_SECTOR_SIZE) < SSF_FSR_HEADER_SIZE) at += SSF_FSR_HEADER_SIZE;
            if ((at % SSF_FSR_SECTOR_SIZE) > (SSF_FSR_SECTOR_SIZE - 64u)) at -= 64u;
            switch (_UTRand(4u))
            {
            case 0:
                _utMem[at] ^= (uint8_t)(1u << _UTRand(8u));
                break;
            case 1:
                for (id = 0; id < 24u; id++) _utMem[at + id] = (uint8_t)_UTRand(256u);
                break;
            case 2:
                /* A record header of any length, type and client, with a CRC that fits */
                at -= at % SSF_FSR_PROGRAM_UNIT;
                _utMem[at] = (uint8_t)_UTRand(256u);
                _utMem[at + 1u] = (uint8_t)_UTRand((SSF_FSR_MAX_RECORD >> 8) + 2u);
                _utMem[at + 2u] = (_UTRand(2u) == 0) ? SSF_FSR_REC_TYPE_DATA :
                                  SSF_FSR_REC_TYPE_SERVICE;
                _utMem[at + 3u] = (uint8_t)_UTRand(5u);
                if ((_utMem[at + 2u] == SSF_FSR_REC_TYPE_SERVICE) && (_UTRand(2u) == 0))
                {
                    _utMem[at] = SSF_FSR_SERVICE_LEN;
                    _utMem[at + 1u] = 0;
                }
                crc = SSFCRC32(&_utMem[at], 4u, SSF_CRC32_INITIAL);
                for (id = 0; id < 4u; id++) _utMem[at + 4u + id] = (uint8_t)(crc >> (8u * id));
                break;
            default:
                memset(&_utMem[at], 0xffu, 40u);
                break;
            }
        }
        _UTUnitsFromMem();
        UT_CHECK(_UTMount(&outcome) && (outcome == SSF_FSR_OUTCOME_OK));
        SSFFSRReaderInit(&_utVol, &reader, SSF_FSR_FROM_OLDEST, 0);
        for (guard = 0; guard < (UT_MAX_RECS * 4u); guard++)
        {
            if (SSFFSRReadRecord(&_utVol, &reader, _utBuf, sizeof(_utBuf), &len, &outcome))
            {
                /* RA21: with a key only what was appended, at its own place, is returned */
                if (_utIsKeyed == false) continue;
                id = (uint32_t)_utBuf[0] | ((uint32_t)_utBuf[1] << 8) |
                     ((uint32_t)_utBuf[2] << 16) | ((uint32_t)_utBuf[3] << 24);
                UT_CHECK((len >= 4u) && (id < _utRecCount));
                want = _UTContent(id, _utData);
                UT_CHECK((len == want) && (memcmp(_utBuf, _utData, len) == 0));
            }
            else if (outcome == SSF_FSR_OUTCOME_END) break;
        }
        UT_CHECK(guard < (UT_MAX_RECS * 4u));
        /* RA07: without the key no cursor is moved up */
        if (_utIsKeyed)
        {
            for (i = 0; i < UT_CLIENTS; i++)
            { UT_CHECK(SSFFSRServiceTell(&_utVol, (uint8_t)i) <= _utCur[i]); }
        }
        /* It still takes records, whatever the damage left free (RA12 holds: the device traps) */
        for (i = 0; i < 3u; i++)
        {
            len = _UTContent(_utRecCount + i, _utData);
            UT_CHECK(SSFFSRAppend(&_utVol, _utData, len, &outcome));
        }
        SSFFSRUnmount(&_utVol);
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Returns the flash offset of the record with the offset given, on a volume of UT_RING sectors. */
/* --------------------------------------------------------------------------------------------- */
static uint32_t _UTFlashAt(uint64_t offset)
{
    return ((uint32_t)((offset / SSF_FSR_SECTOR_SIZE) % UT_RING) * SSF_FSR_SECTOR_SIZE) +
           (uint32_t)(offset % SSF_FSR_SECTOR_SIZE);
}

/* --------------------------------------------------------------------------------------------- */
/* Writes a service record of an unencrypted volume to erased flash at at; returns its size.     */
/* --------------------------------------------------------------------------------------------- */
static uint32_t _UTForgeService(uint32_t at, uint8_t client, uint64_t value)
{
    uint32_t size = SSF_FSR_RECORD_SIZE(SSF_FSR_SERVICE_LEN, SSF_FSR_PLAIN_TAIL_SIZE);
    uint32_t crc;
    uint8_t i;

    memset(&_utMem[at], 0, size);
    _utMem[at] = SSF_FSR_SERVICE_LEN;
    _utMem[at + 2u] = SSF_FSR_REC_TYPE_SERVICE;
    _utMem[at + 3u] = client;
    crc = SSFCRC32(&_utMem[at], 4u, SSF_CRC32_INITIAL);
    for (i = 0; i < 4u; i++) _utMem[at + 4u + i] = (uint8_t)(crc >> (8u * i));
    for (i = 0; i < 8u; i++) _utMem[at + 8u + i] = (uint8_t)(value >> (8u * i));
    crc = SSFCRC32(&_utMem[at + 8u], 8u, SSFCRC32(&_utMem[at], 4u, SSF_CRC32_INITIAL));
    for (i = 0; i < 4u; i++) _utMem[at + 16u + i] = (uint8_t)(crc >> (8u * i));
    return size;
}

/* --------------------------------------------------------------------------------------------- */
/* Reads the log from its oldest record: counts what was not read, and checks that no record of  */
/* the sector with sequence none is returned. Returns the records read.                          */
/* --------------------------------------------------------------------------------------------- */
static uint32_t _UTReadAll(uint64_t none, uint32_t *lostOut, uint32_t *badOut)
{
    SSFFSRReader_t reader;
    SSFFSROutcome_t outcome;
    size_t len;
    uint32_t count = 0;
    uint32_t id;

    *lostOut = 0;
    *badOut = 0;
    SSFFSRReaderInit(&_utVol, &reader, SSF_FSR_FROM_OLDEST, 0);
    for (;;)
    {
        if (SSFFSRReadRecord(&_utVol, &reader, _utBuf, sizeof(_utBuf), &len, &outcome))
        {
            id = (uint32_t)_utBuf[0] | ((uint32_t)_utBuf[1] << 8) | ((uint32_t)_utBuf[2] << 16) |
                 ((uint32_t)_utBuf[3] << 24);
            UT_CHECK((id < _utRecCount) && (_utRec[id].state == UT_REC_ACKED));
            UT_CHECK((_utRec[id].offset / SSF_FSR_SECTOR_SIZE) != none);
            count++;
        }
        else if (outcome == SSF_FSR_OUTCOME_END) break;
        else if (outcome == SSF_FSR_OUTCOME_LOST) (*lostOut)++;
        else (*badOut)++;
    }
    return count;
}

/* --------------------------------------------------------------------------------------------- */
/* Single rules, each with the one observation that breaks it.                                   */
/* --------------------------------------------------------------------------------------------- */
static void _UTRules(void)
{
    SSFFSRReader_t reader;
    SSFFSROutcome_t outcome;
    SSFFSRStat_t stat;
    uint64_t newest;
    uint64_t oldest;
    uint64_t cursor;
    uint64_t end;
    uint64_t target;
    size_t len;
    uint32_t lost;
    uint32_t bad;
    uint32_t at;
    uint32_t id;
    uint32_t i;

    /* RD1: a record whose header landed and whose rest did not closes the sector */
    if (SSF_FSR_RECORD_SIZE(SSF_FSR_MAX_RECORD, UT_TAIL(_utIsKeyed)) > SSF_FSR_WORK_BUF_SIZE)
    {
        snprintf(_utWhere, sizeof(_utWhere), "rules: a torn record closes its sector");
        _UTDevice(2u, NULL, 0);
        _UTModelReset();
        UT_CHECK(_UTFormat(&outcome) && _UTMount(&outcome));
        for (i = 0; i < 3u; i++) UT_CHECK(_UTAppend());
        memset(_utData, 0x3cu, sizeof(_utData));
        /* The longest record that still goes into this sector */
        len = SSF_FSR_MAX_RECORD;
        i = (uint32_t)SSF_FSR_SECTOR_SIZE - _utVol.pos;
        if (SSF_FSR_RECORD_SIZE(len, UT_TAIL(_utIsKeyed)) > i)
        { len = i - SSF_FSR_REC_HDR_SIZE - UT_TAIL(_utIsKeyed); }
        UT_CHECK(SSF_FSR_RECORD_SIZE(len, UT_TAIL(_utIsKeyed)) > SSF_FSR_WORK_BUF_SIZE);
        /* The second program of the record has no effect: its header is whole, its end blank */
        SSFFSSimCutAt(&_utSim, 1u, SSF_FS_SIM_CUT_CLEAN);
        UT_CHECK(SSFFSRAppend(&_utVol, _utData, len, &outcome) == false);
        SSFFSSimPowerOn(&_utSim);
        SSFFSSimDisarm(&_utSim);
        SSFFSRUnmount(&_utVol);
        UT_CHECK(_UTMount(&outcome));
        SSFFSRStat(&_utVol, &stat);
        UT_CHECK(stat.endOffset == UT_FIRST(1u));
        UT_CHECK((_UTReadAll(UT_NONE, &lost, &bad) == 3u) && (lost == 0) && (bad == 1u));
        UT_CHECK(_UTAppend() && (_utVol.newest == 1u));
        UT_CHECK((_UTReadAll(UT_NONE, &lost, &bad) == 4u) && (lost == 0) && (bad == 1u));
        SSFFSRUnmount(&_utVol);
    }

    /* The sequences of the image: its ring is full */
    _UTImageDevice(0);
    UT_CHECK(_UTMount(&outcome));
    newest = _utVol.newest;
    oldest = _utVol.oldest;
    UT_CHECK((newest - oldest) == (UT_RING - 1u));
    SSFFSRUnmount(&_utVol);

    /* RD6: a sector whose header is bad is left out: LOST once, none of its records */
    snprintf(_utWhere, sizeof(_utWhere), "rules: a bad sector header");
    _UTImageDevice(0);
    SSFFSSimFlipBit(&_utSim, _UTFlashAt((oldest + 1u) * SSF_FSR_SECTOR_SIZE) + 30u, 2u);
    UT_CHECK(_UTMount(&outcome));
    (void)_UTReadAll(oldest + 1u, &lost, &bad);
    UT_CHECK((lost == 1u) && (bad == 0));
    _utExcused = oldest + 1u;
    _UTCheckLog(UT_DAMAGED);
    SSFFSRUnmount(&_utVol);

    /* RR04: a record header that is bad costs the rest of its sector, as one CORRUPT */
    snprintf(_utWhere, sizeof(_utWhere), "rules: a bad record header");
    for (id = 0; id < _utRecCount; id++)
    {
        if ((_utRec[id].state == UT_REC_ACKED) &&
            ((_utRec[id].offset / SSF_FSR_SECTOR_SIZE) == oldest)) break;
    }
    UT_CHECK(id < _utRecCount);
    _UTImageDevice(0);
    SSFFSSimFlipBit(&_utSim, _UTFlashAt(_utRec[id].offset), 0);
    UT_CHECK(_UTMount(&outcome));
    SSFFSRReaderInit(&_utVol, &reader, SSF_FSR_FROM_OLDEST, 0);
    UT_CHECK((SSFFSRReadRecord(&_utVol, &reader, _utBuf, sizeof(_utBuf), &len, &outcome) ==
              false) && (outcome == SSF_FSR_OUTCOME_CORRUPT));
    UT_CHECK(SSFFSRTell(&reader) == UT_FIRST(oldest + 1u));
    (void)_UTReadAll(oldest, &lost, &bad);
    UT_CHECK((lost == 0) && (bad == 1u));
    SSFFSRUnmount(&_utVol);

    /* RR01, RR03: the newest sector's bytes in another sector's place are no sector of the log */
    snprintf(_utWhere, sizeof(_utWhere), "rules: the newest sector moved");
    _UTImageDevice(0);
    memcpy(&_utMem[_UTFlashAt(oldest * SSF_FSR_SECTOR_SIZE)],
           &_utImage[_UTFlashAt(newest * SSF_FSR_SECTOR_SIZE)], SSF_FSR_SECTOR_SIZE);
    memset(&_utMem[_UTFlashAt(newest * SSF_FSR_SECTOR_SIZE)], 0xffu, SSF_FSR_SECTOR_SIZE);
    _UTUnitsFromMem();
    UT_CHECK(_UTMount(&outcome));
    UT_CHECK((_utVol.newest == (newest - 1u)) && (_utVol.oldest == (newest - 1u)));
    _utExcused = UT_NONE;
    _UTGoOn(UT_DAMAGED);

#if SSF_FSR_ENABLE_ENCRYPTION == 1
    /* RA21, RA07: a header changed without the key is no header: its cursor does not count */
    if (_utIsKeyed)
    {
        snprintf(_utWhere, sizeof(_utWhere), "rules: a forged header");
        _UTImageDevice(0);
        at = _UTFlashAt(newest * SSF_FSR_SECTOR_SIZE);
        UT_CHECK(_utCur[0] < UT_FIRST(newest));
        for (i = 0; i < 8u; i++) _utMem[at + 24u + i] = (uint8_t)(UT_FIRST(newest) >> (8u * i));
        _UTFixHeader(at);
        UT_CHECK(_UTMount(&outcome));
        UT_CHECK(_utVol.newest == (newest - 1u));
        UT_CHECK(SSFFSRServiceTell(&_utVol, 0) <= _utCur[0]);
        SSFFSRUnmount(&_utVol);
    }
#endif

    /* RR08, RR10: service records that flash alone gives (no key): one above its own place is */
    /* not used, one below the cursor does not lower it, one inside a record harms nothing     */
    if (_utIsKeyed == false)
    {
        snprintf(_utWhere, sizeof(_utWhere), "rules: forged service records");
        /* A small volume of its own: five short records in one sector, a cursor after one */
        i = _utSpan;
        _utSpan = 8u;
        _UTDevice(2u, NULL, 0);
        _UTModelReset();
        UT_CHECK(_UTFormat(&outcome) && _UTMount(&outcome));
        for (id = 0; id < 3u; id++) UT_CHECK(_UTAppend());
        UT_CHECK(_UTServe(0, 1u));
        for (id = 0; id < 2u; id++) UT_CHECK(_UTAppend());
        _utSpan = i;
        cursor = SSFFSRServiceTell(&_utVol, 0);
        end = _utVol.pos;
        UT_CHECK((_utVol.newest == 0) && (_utVol.isClosed == false) && (cursor > 0));
        /* Inside the record before the last: a reader from there gets the last */
        target = _utRec[3].offset + 3u;
        UT_CHECK(target > cursor);
        SSFFSRUnmount(&_utVol);
        at = (uint32_t)end;
        at += _UTForgeService(at, 0, end + 100000u);
        at += _UTForgeService(at, 0, cursor - 1u);
        _UTUnitsFromMem();
        UT_CHECK(_UTMount(&outcome));
        UT_CHECK(SSFFSRServiceTell(&_utVol, 0) == cursor);
        SSFFSRUnmount(&_utVol);
        (void)_UTForgeService(at, 0, target);
        _UTUnitsFromMem();
        UT_CHECK(_UTMount(&outcome));
        UT_CHECK(SSFFSRServiceTell(&_utVol, 0) == target);
        SSFFSRReaderInit(&_utVol, &reader, SSF_FSR_FROM_SERVICE, 0);
        UT_CHECK(SSFFSRReadRecord(&_utVol, &reader, _utBuf, sizeof(_utBuf), &len, &outcome) &&
                 (_utBuf[0] == 4u));
        UT_CHECK((SSFFSRReadRecord(&_utVol, &reader, _utBuf, sizeof(_utBuf), &len, &outcome) ==
                  false) && (outcome == SSF_FSR_OUTCOME_END));
        SSFFSRUnmount(&_utVol);
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Reads the log from its oldest record: returns the records read, *badOut those reported bad.   */
/* --------------------------------------------------------------------------------------------- */
static uint32_t _UTCount(uint32_t *badOut)
{
    SSFFSRReader_t reader;
    SSFFSROutcome_t outcome;
    size_t len;
    uint32_t count = 0;

    *badOut = 0;
    SSFFSRReaderInit(&_utVol, &reader, SSF_FSR_FROM_OLDEST, 0);
    for (;;)
    {
        if (SSFFSRReadRecord(&_utVol, &reader, _utBuf, sizeof(_utBuf), &len, &outcome)) count++;
        else if (outcome == SSF_FSR_OUTCOME_END) break;
        else (*badOut)++;
    }
    return count;
}

/* --------------------------------------------------------------------------------------------- */
/* More rules, each one that a mutant of unittest/tools/mutants showed no other case to check.   */
/* --------------------------------------------------------------------------------------------- */
#define UT_SIZE(len) SSF_FSR_RECORD_SIZE((uint32_t)(len), UT_TAIL(_utIsKeyed))
static void _UTMore(void)
{
    SSFFSRReader_t reader;
    SSFFSROutcome_t outcome;
    SSFFSRStat_t stat;
    uint64_t newest;
    uint64_t forged;
    uint64_t cursor;
    size_t len;
    uint32_t tail = UT_TAIL(_utIsKeyed);
    uint32_t at;
    uint32_t rem;
    uint32_t id;
    uint32_t i;
    uint32_t count;
    uint32_t bad;
    bool isLast;

    /* RA06, RR09: a payload whose read fails is CORRUPT */
    snprintf(_utWhere, sizeof(_utWhere), "more: a payload that does not read");
    _UTImageDevice(0);
    UT_CHECK(_UTMount(&outcome));
    newest = _utVol.newest;
    for (id = 0; id < _utRecCount; id++)
    {
        if ((_utRec[id].state == UT_REC_ACKED) &&
            ((_utRec[id].offset / SSF_FSR_SECTOR_SIZE) == _utVol.oldest)) break;
    }
    UT_CHECK(id < _utRecCount);
    at = _UTFlashAt(_utRec[id].offset) + SSF_FSR_REC_HDR_SIZE;
    UT_CHECK(SSFFSSimReadFaultAdd(&_utSim, at, 0, SSF_FS_SIM_READ_FAULT_FAIL, 0));
    SSFFSRReaderInit(&_utVol, &reader, SSF_FSR_FROM_OLDEST, 0);
    UT_CHECK((SSFFSRReadRecord(&_utVol, &reader, _utBuf, sizeof(_utBuf), &len, &outcome) ==
              false) && (outcome == SSF_FSR_OUTCOME_CORRUPT));
    SSFFSSimDisarm(&_utSim);

    /* RA07: a Service that failed leaves the cursor where it was */
    snprintf(_utWhere, sizeof(_utWhere), "more: a failed Service");
    cursor = SSFFSRServiceTell(&_utVol, 0);
    UT_CHECK(SSFFSRAppend(&_utVol, _utData, 4u, NULL));
    SSFFSRStat(&_utVol, &stat);
    UT_CHECK(stat.endOffset > cursor);
    SSFFSSimFailKindAt(&_utSim, 0, SSF_FS_SIM_FAIL_CLEAN);
    UT_CHECK((SSFFSRService(&_utVol, 0, stat.endOffset, &outcome) == false) &&
             (outcome == SSF_FSR_OUTCOME_DEVICE));
    SSFFSSimDisarm(&_utSim);
    UT_CHECK(SSFFSRServiceTell(&_utVol, 0) == cursor);
    SSFFSRUnmount(&_utVol);

    /* Headers that flash alone gives (no key), with their CRC right */
    if (_utIsKeyed == false)
    {
        at = _UTFlashAt(newest * SSF_FSR_SECTOR_SIZE);

        /* RA07, RR08: a cursor above the sector that holds it is not used */
        snprintf(_utWhere, sizeof(_utWhere), "more: a header's cursor above its sector");
        _UTImageDevice(0);
        forged = UT_FIRST(newest) + (10u * (uint64_t)SSF_FSR_SECTOR_SIZE);
        for (i = 0; i < 8u; i++) _utMem[at + 24u + i] = (uint8_t)(forged >> (8u * i));
        _UTFixHeader(at);
        UT_CHECK(_UTMount(&outcome));
        SSFFSRStat(&_utVol, &stat);
        UT_CHECK(SSFFSRServiceTell(&_utVol, 0) <= stat.endOffset);
        SSFFSRUnmount(&_utVol);

        /* RR11: a sequence past the last one makes no sector of the log */
        snprintf(_utWhere, sizeof(_utWhere), "more: a sequence out of range");
        _UTImageDevice(0);
        forged = SSF_FSR_MAX_SEQUENCE + 1u;
        while ((forged % UT_RING) != (newest % UT_RING)) forged++;
        for (i = 0; i < 8u; i++) _utMem[at + 16u + i] = (uint8_t)(forged >> (8u * i));
        _UTFixHeader(at);
        UT_CHECK(_UTMount(&outcome));
        UT_CHECK(_utVol.newest == (newest - 1u));
        SSFFSRUnmount(&_utVol);

        /* RR01: the sectors a ring or more below the newest are not of the log */
        snprintf(_utWhere, sizeof(_utWhere), "more: a sequence rings ahead");
        _UTImageDevice(0);
        forged = newest + (4u * UT_RING);
        for (i = 0; i < 8u; i++) _utMem[at + 16u + i] = (uint8_t)(forged >> (8u * i));
        _UTFixHeader(at);
        UT_CHECK(_UTMount(&outcome));
        SSFFSRStat(&_utVol, &stat);
        UT_CHECK((_utVol.newest == forged) && (stat.startOffset == UT_FIRST(forged - 2u)));
        SSFFSRUnmount(&_utVol);

        /* RA15, RR04: a service record of a client that has no cursor slot is a bad record */
        snprintf(_utWhere, sizeof(_utWhere), "more: a service record of no client");
        _UTDevice(2u, NULL, 0);
        UT_CHECK(_UTFormat(&outcome) && _UTMount(&outcome));
        memset(_utData, 0x5au, sizeof(_utData));
        for (i = 0; i < 2u; i++) UT_CHECK(SSFFSRAppend(&_utVol, _utData, 4u, NULL));
        at = _utVol.pos;
        SSFFSRUnmount(&_utVol);
        (void)_UTForgeService(at, SSF_FSR_CURSOR_SLOTS, 0);
        _UTUnitsFromMem();
        UT_CHECK(_UTMount(&outcome) && _utVol.isClosed);
        UT_CHECK((_UTCount(&bad) == 2u) && (bad == 1u));
        SSFFSRUnmount(&_utVol);

        /* RA15, RR04: a record one byte longer than the build takes, whole and with good CRCs */
        if ((SSF_FSR_MAX_RECORD + 64u) < (SSF_FSR_SECTOR_SIZE - SSF_FSR_HEADER_SIZE))
        {
            snprintf(_utWhere, sizeof(_utWhere), "more: a record too long for the build");
            _UTDevice(2u, NULL, 0);
            UT_CHECK(_UTFormat(&outcome));
            at = SSF_FSR_HEADER_SIZE;
            len = SSF_FSR_MAX_RECORD + 1u;
            _utMem[at] = (uint8_t)len;
            _utMem[at + 1u] = (uint8_t)(len >> 8);
            _utMem[at + 2u] = SSF_FSR_REC_TYPE_DATA;
            _utMem[at + 3u] = 0;
            i = SSFCRC32(&_utMem[at], 4u, SSF_CRC32_INITIAL);
            for (id = 0; id < 4u; id++) _utMem[at + 4u + id] = (uint8_t)(i >> (8u * id));
            memset(&_utMem[at + SSF_FSR_REC_HDR_SIZE], 0x11u, len);
            i = SSFCRC32(&_utMem[at + SSF_FSR_REC_HDR_SIZE], len,
                         SSFCRC32(&_utMem[at], 4u, SSF_CRC32_INITIAL));
            for (id = 0; id < 4u; id++)
            { _utMem[at + SSF_FSR_REC_HDR_SIZE + len + id] = (uint8_t)(i >> (8u * id)); }
            _UTUnitsFromMem();
            UT_CHECK(_UTMount(&outcome) && _utVol.isClosed);
            UT_CHECK((_UTCount(&bad) == 0) && (bad == 1u));
            SSFFSRUnmount(&_utVol);
        }
    }

    /* RA11: a record that ends where its sector ends goes into that sector */
    if (SSF_FSR_MAX_RECORD >= 64u)
    {
        snprintf(_utWhere, sizeof(_utWhere), "more: a record that fills its sector");
        _UTDevice(2u, NULL, 0);
        UT_CHECK(_UTFormat(&outcome) && _UTMount(&outcome));
        memset(_utData, 0x5au, sizeof(_utData));
        count = 0;
        do
        {
            rem = (uint32_t)SSF_FSR_SECTOR_SIZE - _utVol.pos;
            isLast = ((rem - SSF_FSR_REC_HDR_SIZE - tail) <= SSF_FSR_MAX_RECORD);
            /* The rest of the sector, the longest that leaves room, or what leaves a short one */
            if (isLast) len = rem - SSF_FSR_REC_HDR_SIZE - tail;
            else if ((rem - UT_SIZE(SSF_FSR_MAX_RECORD)) >= UT_SIZE(1u)) len = SSF_FSR_MAX_RECORD;
            else len = rem - UT_SIZE(1u) - SSF_FSR_REC_HDR_SIZE - tail;
            UT_CHECK(SSFFSRAppend(&_utVol, _utData, len, &outcome));
            count++;
        } while (isLast == false);
        UT_CHECK((_utVol.newest == 0) && (_utVol.pos == SSF_FSR_SECTOR_SIZE));
        UT_CHECK(SSFFSRAppend(&_utVol, _utData, 4u, &outcome) && (_utVol.newest == 1u));
        UT_CHECK((_UTCount(&bad) == (count + 1u)) && (bad == 0));
        SSFFSRUnmount(&_utVol);
        UT_CHECK(_UTMount(&outcome) && (_UTCount(&bad) == (count + 1u)) && (bad == 0));
        SSFFSRUnmount(&_utVol);
    }

    /* RA15, RR04: a record header that says the record ends past its sector, in the last sector */
    /* of the device: nothing is read past it, and the sector is closed                          */
    snprintf(_utWhere, sizeof(_utWhere), "more: a record past its sector");
    _UTDevice(UT_RING, NULL, 0);
    UT_CHECK(_UTFormat(&outcome) && _UTMount(&outcome));
    memset(_utData, 0x5au, sizeof(_utData));
    count = 0;
    while ((_utVol.newest < (UT_RING - 1u)) ||
           (((uint32_t)SSF_FSR_SECTOR_SIZE - _utVol.pos) >= UT_SIZE(SSF_FSR_MAX_RECORD)))
    {
        UT_CHECK(SSFFSRAppend(&_utVol, _utData, SSF_FSR_MAX_RECORD, &outcome));
        count++;
    }
    rem = (uint32_t)SSF_FSR_SECTOR_SIZE - _utVol.pos;
    at = ((UT_RING - 1u) * (uint32_t)SSF_FSR_SECTOR_SIZE) + _utVol.pos;
    SSFFSRUnmount(&_utVol);
    /* Is there room for a header? */
    if (rem >= SSF_FSR_REC_HDR_SIZE)
    {
        _utMem[at] = (uint8_t)SSF_FSR_MAX_RECORD;
        _utMem[at + 1u] = (uint8_t)((uint32_t)SSF_FSR_MAX_RECORD >> 8);
        _utMem[at + 2u] = SSF_FSR_REC_TYPE_DATA;
        _utMem[at + 3u] = 0;
        i = SSFCRC32(&_utMem[at], 4u, SSF_CRC32_INITIAL);
        for (id = 0; id < 4u; id++) _utMem[at + 4u + id] = (uint8_t)(i >> (8u * id));
        _UTUnitsFromMem();
        UT_CHECK(_UTMount(&outcome) && _utVol.isClosed);
        UT_CHECK((_UTCount(&bad) == count) && (bad == 1u));
        SSFFSRUnmount(&_utVol);
    }
}

/* --------------------------------------------------------------------------------------------- */
/* RT07: the bytes of a volume are those an independent implementation gives (fsr_oracle.h).     */
/* --------------------------------------------------------------------------------------------- */
static void _UTOracle(void)
{
#if (FSR_ORACLE_HAS == 1u) && (SSF_FSR_MAX_RECORD >= 17u)
    SSFFSRReader_t reader;
    SSFFSROutcome_t outcome;
    const uint8_t *hdr0 = _fsrOraclePlainHdr0;
    const uint8_t *hdr1 = _fsrOraclePlainHdr1;
    const uint8_t *rec[3] = { _fsrOraclePlainRec0, _fsrOraclePlainRec1, _fsrOraclePlainRec2 };
    size_t recSize[3] = { sizeof(_fsrOraclePlainRec0), sizeof(_fsrOraclePlainRec1),
                          sizeof(_fsrOraclePlainRec2) };
    size_t len;
    uint64_t cursor = FSR_ORACLE_PLAIN_CURSOR;
    uint32_t at = SSF_FSR_HEADER_SIZE;
    uint32_t i;
    uint32_t n;

#if SSF_FSR_ENABLE_ENCRYPTION == 1
    if (_utIsKeyed)
    {
        cursor = FSR_ORACLE_KEYED_CURSOR;
        hdr0 = _fsrOracleKeyedHdr0;
        hdr1 = _fsrOracleKeyedHdr1;
        rec[0] = _fsrOracleKeyedRec0;
        rec[1] = _fsrOracleKeyedRec1;
        rec[2] = _fsrOracleKeyedRec2;
        recSize[0] = sizeof(_fsrOracleKeyedRec0);
        recSize[1] = sizeof(_fsrOracleKeyedRec1);
        recSize[2] = sizeof(_fsrOracleKeyedRec2);
    }
#endif
    snprintf(_utWhere, sizeof(_utWhere), "oracle");
    _UTDevice(2u, NULL, 0);
    UT_CHECK(_UTFormat(&outcome) && _UTMount(&outcome));
    for (i = 0; i < 17u; i++) _utData[i] = (uint8_t)i;
    UT_CHECK(SSFFSRAppend(&_utVol, (const uint8_t *)"hello", 5u, NULL));
    SSFFSRReaderInit(&_utVol, &reader, SSF_FSR_FROM_OLDEST, 0);
    UT_CHECK(SSFFSRReadRecord(&_utVol, &reader, _utBuf, sizeof(_utBuf), &len, NULL));
    UT_CHECK(SSFFSRTell(&reader) == cursor);
    UT_CHECK(SSFFSRService(&_utVol, 0, SSFFSRTell(&reader), NULL));
    UT_CHECK(SSFFSRAppend(&_utVol, _utData, 17u, NULL));
    /* The header, then each record, and zeros up to the program unit after each */
    UT_CHECK(memcmp(_utMem, hdr0, SSF_FSR_HEADER_SIZE) == 0);
    for (i = 0; i < 3u; i++)
    {
        UT_CHECK(memcmp(&_utMem[at], rec[i], recSize[i]) == 0);
        for (n = (uint32_t)recSize[i]; n < SSF_FSR_ROUND_UP_PU((uint32_t)recSize[i]); n++)
        { UT_CHECK(_utMem[at + n] == 0); }
        at += n;
    }
    UT_CHECK(_utMem[at] == 0xffu);
    /* The header of the next sector carries the cursor */
    memset(_utData, 0x33, sizeof(_utData));
    while (_utVol.newest == 0)
    { UT_CHECK(SSFFSRAppend(&_utVol, _utData, SSF_FSR_MAX_RECORD, NULL)); }
    UT_CHECK(memcmp(&_utMem[SSF_FSR_SECTOR_SIZE], hdr1, SSF_FSR_HEADER_SIZE) == 0);
    SSFFSRUnmount(&_utVol);
#endif
}

#if SSF_FSR_ENABLE_ENCRYPTION == 1
/* --------------------------------------------------------------------------------------------- */
/* RT06, RT07: an encrypted volume: no plaintext on flash (RA20), sectors and records moved or   */
/* changed are refused (RA21), and nothing unauthenticated reaches the caller (RA22).            */
/* --------------------------------------------------------------------------------------------- */
static void _UTKeyed(void)
{
    SSFFSRReader_t reader;
    SSFFSROutcome_t outcome;
    size_t len;
    uint32_t size = UT_RING * SSF_FSR_SECTOR_SIZE;
    uint32_t at;
    uint32_t crc;
    uint32_t i;
    uint32_t id;
    uint32_t auth = 0;
    uint32_t lost = 0;

    /* RA20: no run of a record's plaintext is on flash */
    snprintf(_utWhere, sizeof(_utWhere), "keyed: plaintext");
    for (id = 0; id < _utImageRecCount; id++)
    {
        len = _UTContent(id, _utData);
        if (len < 16u) continue;
        for (at = 0; (at + 12u) <= size; at++)
        { UT_CHECK(memcmp(&_utImage[at], &_utData[4], 12u) != 0); }
    }
    for (at = 0; (at + SSF_FSR_KEY_SIZE) <= size; at++)
    { UT_CHECK(memcmp(&_utImage[at], _utKey, sizeof(_utKey)) != 0); }

    /* RA21: one sector's bytes in another sector's place are not of the log */
    snprintf(_utWhere, sizeof(_utWhere), "keyed: a sector moved");
    _UTImageDevice(0);
    memcpy(&_utMem[0], &_utImage[SSF_FSR_SECTOR_SIZE], SSF_FSR_SECTOR_SIZE);
    UT_CHECK(_UTMount(&outcome));
    _utExcused = _UTImageSeq(0);
    _UTCheckLog(UT_DAMAGED);
    SSFFSRUnmount(&_utVol);

    /* RA21, RA22: a ciphertext bit changed and the CRC made to fit: AUTH_FAIL, buffer zero */
    snprintf(_utWhere, sizeof(_utWhere), "keyed: ciphertext changed");
    _UTImageDevice(0);
    UT_CHECK(_UTMount(&outcome));
    lost = (uint32_t)_utVol.oldest;
    SSFFSRUnmount(&_utVol);
    for (id = 0; id < _utRecCount; id++)
    {
        len = _UTContent(id, _utData);
        /* Is it still on flash? The ring may have dropped it */
        if ((_utRec[id].state != UT_REC_ACKED) ||
            ((_utRec[id].offset / SSF_FSR_SECTOR_SIZE) < lost)) continue;
        at = (uint32_t)(((_utRec[id].offset / SSF_FSR_SECTOR_SIZE) % UT_RING) *
                        SSF_FSR_SECTOR_SIZE) + (uint32_t)(_utRec[id].offset % SSF_FSR_SECTOR_SIZE);
        UT_CHECK((_utMem[at] == (uint8_t)len) && (_utMem[at + 2u] == SSF_FSR_REC_TYPE_DATA));
        _utMem[at + SSF_FSR_REC_HDR_SIZE + (id % (uint32_t)len)] ^= 0x10u;
        crc = SSFCRC32(&_utMem[at], 4u, SSF_CRC32_INITIAL);
        crc = SSFCRC32(&_utMem[at + SSF_FSR_REC_HDR_SIZE], len + SSF_FSR_TAG_SIZE, crc);
        for (i = 0; i < 4u; i++)
        {
            _utMem[at + SSF_FSR_REC_HDR_SIZE + (uint32_t)len + SSF_FSR_TAG_SIZE + i] =
                (uint8_t)(crc >> (8u * i));
        }
    }
    UT_CHECK(_UTMount(&outcome));
    SSFFSRReaderInit(&_utVol, &reader, SSF_FSR_FROM_OLDEST, 0);
    for (;;)
    {
        memset(_utBuf, 0xa5u, sizeof(_utBuf));
        UT_CHECK(SSFFSRReadRecord(&_utVol, &reader, _utBuf, sizeof(_utBuf), &len, &outcome) ==
                 false);
        if (outcome == SSF_FSR_OUTCOME_END) break;
        UT_CHECK(outcome == SSF_FSR_OUTCOME_AUTH_FAIL);
        /* Zero where the record was read to, untouched after it */
        UT_CHECK((_utBuf[0] == 0) && (_utBuf[3] == 0));
        for (i = 0; i < sizeof(_utBuf); i++) UT_CHECK((_utBuf[i] == 0) || (_utBuf[i] == 0xa5u));
        auth++;
    }
    UT_CHECK(auth > 4u);
    SSFFSRUnmount(&_utVol);

    /* A record's bytes at another record's place: its tag does not fit there */
    snprintf(_utWhere, sizeof(_utWhere), "keyed: a record moved");
    _UTImageDevice(0);
    UT_CHECK(_UTMount(&outcome));
    at = ((uint32_t)(_utVol.oldest % UT_RING) * SSF_FSR_SECTOR_SIZE) + SSF_FSR_HEADER_SIZE;
    SSFFSRUnmount(&_utVol);
    /* The second sector's first records over the oldest sector's */
    memcpy(&_utMem[at], &_utImage[((at / SSF_FSR_SECTOR_SIZE + 1u) % UT_RING) *
                                  SSF_FSR_SECTOR_SIZE + SSF_FSR_HEADER_SIZE],
           SSF_FSR_SECTOR_SIZE / 2u);
    UT_CHECK(_UTMount(&outcome));
    SSFFSRReaderInit(&_utVol, &reader, SSF_FSR_FROM_OLDEST, 0);
    auth = 0;
    crc = 0;
    i = 0;
    for (;;)
    {
        if (SSFFSRReadRecord(&_utVol, &reader, _utBuf, sizeof(_utBuf), &len, &outcome))
        {
            id = (uint32_t)_utBuf[0] | ((uint32_t)_utBuf[1] << 8) | ((uint32_t)_utBuf[2] << 16) |
                 ((uint32_t)_utBuf[3] << 24);
            /* None of the moved ones: each is read once, where it was appended */
            UT_CHECK((id < _utRecCount) && ((i == 0) || (id > crc)));
            crc = id;
            i++;
            continue;
        }
        if (outcome == SSF_FSR_OUTCOME_END) break;
        if (outcome == SSF_FSR_OUTCOME_AUTH_FAIL) auth++;
        else lost++;
    }
    UT_CHECK(auth > 0);
    SSFFSRUnmount(&_utVol);

    /* A Format with another key over it: the old key no longer mounts */
    snprintf(_utWhere, sizeof(_utWhere), "keyed: another key");
    _UTImageDevice(0);
    UT_CHECK(SSFFSRFormat(&_utSim, UT_RING, _utKey2, sizeof(_utKey2), _utSalt, &outcome));
    UT_CHECK((_UTMount(&outcome) == false) && (outcome == SSF_FSR_OUTCOME_KEY));
    UT_CHECK(SSFFSRMount(&_utVol, &_utSim, UT_RING, _utKey2, sizeof(_utKey2), &outcome));
    SSFFSRUnmount(&_utVol);
}
#endif /* SSF_FSR_ENABLE_ENCRYPTION */

/* --------------------------------------------------------------------------------------------- */
/* RT10: a long history with cuts, failures and Mounts at random, checked all along.             */
/* --------------------------------------------------------------------------------------------- */
static void _UTHistory(uint32_t seed, uint32_t steps)
{
    SSFFSROutcome_t outcome;
    uint32_t i;
    uint32_t what;
    bool isFormatted;

    snprintf(_utWhere, sizeof(_utWhere), "history %u", (unsigned int)seed);
    _UTDevice((uint16_t)(2u + (seed % 3u)), NULL, seed);
    _UTModelReset();
    UT_CHECK(_UTHistoryRun(seed, 0, &isFormatted));
    for (i = 0; i < steps; i++)
    {
        if (_utRecCount > (UT_MAX_RECS - 64u)) break;
        what = _UTRand(40u);
        if (what == 0) SSFFSSimCutAt(&_utSim, _UTRand(6u), (SSFFSSimCut_t)_UTRand(7u));
        else if (what == 1u)
        {
            /* A failure that is reported: the others are RN16 */
            what = _UTRand(3u);
            SSFFSSimFailKindAt(&_utSim, _UTRand(6u), (what == 0) ? SSF_FS_SIM_FAIL_CLEAN :
                               ((what == 1u) ? SSF_FS_SIM_FAIL_LATE : SSF_FS_SIM_FAIL_TORN));
        }
        if (_UTStep() == false)
        {
            /* Was it a cut? Then the power comes back and the volume is mounted again */
            SSFFSSimPowerOn(&_utSim);
            SSFFSSimDisarm(&_utSim);
            if (_utVol.sectorCount != 0) SSFFSRUnmount(&_utVol);
            UT_CHECK(_UTMount(&outcome) && (outcome == SSF_FSR_OUTCOME_OK));
        }
        if ((i % 16u) == 0)
        {
            SSFFSSimDisarm(&_utSim);
            _UTCheckLog(UT_STRICT);
        }
    }
    SSFFSSimDisarm(&_utSim);
    _UTCheckLog(UT_STRICT);
    _UTRemount(UT_STRICT);
    SSFFSRUnmount(&_utVol);
}

/* --------------------------------------------------------------------------------------------- */
/* RA18: two volumes on two devices are independent.                                             */
/* --------------------------------------------------------------------------------------------- */
static void _UTTwoVolumes(void)
{
    static uint8_t mem[2u * SSF_FSR_SECTOR_SIZE];
    static SSFFSSim_t sim;
    static SSFFSRVol_t vol;
    SSFFSRReader_t reader;
    SSFFSROutcome_t outcome;
    size_t len;

    snprintf(_utWhere, sizeof(_utWhere), "two volumes");
    memset(&sim, 0, sizeof(sim));
    memset(&vol, 0, sizeof(vol));
    _UTImageDevice(0);
    UT_CHECK(_UTMount(&outcome));
    SSFFSSimInit(&sim, mem, sizeof(mem), 2u, SSF_FSR_SECTOR_SIZE, SSF_FSR_PROGRAM_UNIT, NULL);
    UT_CHECK(SSFFSRFormat(&sim, 2u, NULL, 0, NULL, &outcome));
    UT_CHECK(SSFFSRMount(&vol, &sim, 2u, NULL, 0, &outcome));
    UT_CHECK(SSFFSRAppend(&vol, (const uint8_t *)"other", 5u, &outcome));
    _UTCheckLog(UT_STRICT);
    SSFFSRReaderInit(&vol, &reader, SSF_FSR_FROM_OLDEST, 0);
    UT_CHECK(SSFFSRReadRecord(&vol, &reader, _utBuf, sizeof(_utBuf), &len, &outcome) &&
             (len == 5u) && (memcmp(_utBuf, "other", 5u) == 0));
    SSFFSRUnmount(&vol);
    SSFFSRUnmount(&_utVol);
    SSFFSSimDeInit(&sim);
}

/* --------------------------------------------------------------------------------------------- */
/* The shortest records the build takes, over a turn of the ring: every one that is still there  */
/* reads back in order after a Mount, with the cursor. Runs whatever SSF_FSR_MAX_RECORD is.      */
/* --------------------------------------------------------------------------------------------- */
#define UT_TINY(n) ((uint8_t)(((n) * 7u) + 3u))
static void _UTTiny(void)
{
    SSFFSRReader_t reader;
    SSFFSROutcome_t outcome;
    uint64_t told;
    size_t len;
    uint32_t count = 0;
    uint32_t seen = 0;
    uint8_t last = 0;
    uint8_t one;

    snprintf(_utWhere, sizeof(_utWhere), "shortest records");
    _UTDevice(UT_RING, NULL, 0);
    UT_CHECK(_UTFormat(&outcome) && _UTMount(&outcome));
    while (_utVol.newest <= UT_RING)
    {
        one = UT_TINY(count);
        UT_CHECK(SSFFSRAppend(&_utVol, &one, 1u, &outcome));
        count++;
    }
    SSFFSRReaderInit(&_utVol, &reader, SSF_FSR_FROM_OLDEST, 0);
    UT_CHECK(SSFFSRReadRecord(&_utVol, &reader, _utBuf, sizeof(_utBuf), &len, &outcome));
    told = SSFFSRTell(&reader);
    UT_CHECK(SSFFSRService(&_utVol, 0, told, &outcome) && (outcome == SSF_FSR_OUTCOME_OK));
    SSFFSRUnmount(&_utVol);
    UT_CHECK(_UTMount(&outcome) && (outcome == SSF_FSR_OUTCOME_OK));
    UT_CHECK(SSFFSRServiceTell(&_utVol, 0) == told);
    SSFFSRReaderInit(&_utVol, &reader, SSF_FSR_FROM_OLDEST, 0);
    while (SSFFSRReadRecord(&_utVol, &reader, _utBuf, sizeof(_utBuf), &len, &outcome))
    {
        UT_CHECK(len == 1u);
        /* Each is the one appended after the one before */
        if (seen > 0) UT_CHECK(_utBuf[0] == (uint8_t)(last + 7u));
        last = _utBuf[0];
        seen++;
    }
    UT_CHECK(outcome == SSF_FSR_OUTCOME_END);
    /* The newest record is the last, and no more than the oldest sector's were dropped */
    UT_CHECK((seen > 0) && (last == UT_TINY(count - 1u)));
    UT_CHECK((seen <= count) && ((count - seen) <= (count / 2u)));
    SSFFSRUnmount(&_utVol);
    /* RA24: Unmount leaves nothing in the volume object */
    {
        static const SSFFSRVol_t zero;

        UT_CHECK(memcmp(&_utVol, &zero, sizeof(zero)) == 0);
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Performs the ssffsr unit test.                                                                */
/* --------------------------------------------------------------------------------------------- */
void SSFFSRUnitTest(void)
{
    uint32_t i;
    uint8_t k;

    /* Records up to a sixth of a sector: a history turns the ring in a few dozen Appends */
    _utSpan = (SSF_FSR_MAX_RECORD < UT_MIN_RECORD) ? 0 :
              (uint32_t)SSF_MIN((SSF_FSR_SECTOR_SIZE / 6u), (SSF_FSR_MAX_RECORD - 4u));
    _UTMisuse();
    for (k = 0; k <= SSF_FSR_ENABLE_ENCRYPTION; k++)
    {
        _utIsKeyed = (k != 0);
        _UTTiny();
        /* The rest tells its records apart by what they hold, and needs room for that */
        if (SSF_FSR_MAX_RECORD < UT_MIN_RECORD) continue;
        _UTCalls();
        _UTMakeImage();
        _UTOthers();
        _UTRules();
        _UTMore();
        _UTOracle();
        _UTTwoVolumes();
        _UTFormatOverOld();
        _UTCrafted(UT_BIG ? 60u : 600u);
#if SSF_FSR_ENABLE_ENCRYPTION == 1
        if (_utIsKeyed) _UTKeyed();
#endif
        _UTCuts();
        _UTFails();
        _UTBadReads();
        _UTDecay();
        for (i = 0; i < (UT_BIG ? 3u : 9u); i++) _UTHistory(i + 1u, UT_BIG ? 200u : 600u);
    }
}

#else /* SSF_FSR_ENABLE_STORAGE_SIM */
void SSFFSRUnitTest(void)
{
    /* The test needs the simulator */
}
#endif /* SSF_FSR_ENABLE_STORAGE_SIM */
#endif /* SSF_CONFIG_FSR_UNIT_TEST */
