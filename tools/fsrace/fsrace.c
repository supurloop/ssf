/* --------------------------------------------------------------------------------------------- */
/* Small System Framework                                                                        */
/*                                                                                               */
/* fsrace.c                                                                                      */
/* Race check of ssffs and ssffsr (spec C12, C15), built with ThreadSanitizer by run.sh: threads */
/* calling every public call on one volume of each module, then threads each formatting,         */
/* mounting and using a volume of its own, ssffs and ssffsr, keyed and not, at once. A race is a */
/* TSan report; any wrong outcome asserts.                                                       */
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
/* COPYRIGHT HOLDER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL,     */
/* EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE */
/* GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED    */
/* AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING     */
/* NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED  */
/* OF THE POSSIBILITY OF SUCH DAMAGE.                                                            */
/* --------------------------------------------------------------------------------------------- */
#include <pthread.h>
#include <stdio.h>
#include <string.h>
#include "ssfport.h"
#include "ssffs.h"
#include "ssffsr.h"
#include "ssffssim.h"

#if SSF_CONFIG_ENABLE_THREAD_SUPPORT != 1
#error fsrace needs SSF_CONFIG_ENABLE_THREAD_SUPPORT 1.
#endif

#define RACE_THREADS (4u)              /* Threads on one shared volume */
#define RACE_OWN (4u)                  /* Volumes of their own: ssffs and ssffsr, keyed and not */
#define RACE_ROUNDS (60u)              /* Rounds of each thread's loop */
#define RACE_FS_SECTORS (6u)
#define RACE_FSR_SECTORS (4u)
#define RACE_FILE (300u)
#define RACE_RECORD (200u)

static const uint8_t _raceKey[32] = { 0x52u, 0x41u, 0x43u, 0x45u };

/* --------------------------------------------------------------------------------------------- */
/* One volume of each module and its simulator; shared by the threads of a phase, or one owner.  */
/* --------------------------------------------------------------------------------------------- */
typedef struct
{
    SSFFSSim_t sim;
    uint8_t mem[RACE_FS_SECTORS * SSF_FS_SECTOR_SIZE];
    SSFFSVol_t vol;
} RaceFS_t;

typedef struct
{
    SSFFSSim_t sim;
    uint8_t mem[RACE_FSR_SECTORS * SSF_FSR_SECTOR_SIZE];
    SSFFSRVol_t vol;
} RaceFSR_t;

typedef struct
{
    uint8_t id;
    bool isKeyed;
    RaceFS_t *fs;
    RaceFSR_t *fsr;
} RaceArg_t;

static RaceFS_t _raceFS[1u + (RACE_OWN / 2u)];
static RaceFSR_t _raceFSR[1u + (RACE_OWN / 2u)];
static int _raceWorking;              /* Phase 1 workers still running; atomic access */

/* --------------------------------------------------------------------------------------------- */
/* Fills buf with len bytes of the pattern of tag.                                               */
/* --------------------------------------------------------------------------------------------- */
static void _RaceFill(uint8_t *buf, size_t len, uint32_t tag)
{
    size_t j;

    for (j = 0; j < len; j++) buf[j] = (uint8_t)((tag * 31u) + (j * 7u));
}

/* --------------------------------------------------------------------------------------------- */
/* Formats and mounts an ssffs volume over a fresh simulator.                                    */
/* --------------------------------------------------------------------------------------------- */
static void _RaceFSOpen(RaceFS_t *fs, bool isKeyed)
{
    static const uint8_t salt[SSF_FS_SALT_SIZE] = { 0x5au };
    const uint8_t *key = isKeyed ? _raceKey : NULL;
    size_t keyLen = isKeyed ? sizeof(_raceKey) : 0;

    SSFFSSimInit(&fs->sim, fs->mem, sizeof(fs->mem), RACE_FS_SECTORS, SSF_FS_SECTOR_SIZE,
                 SSF_FS_PROGRAM_UNIT, NULL);
    SSF_ASSERT(SSFFSFormat(&fs->sim, RACE_FS_SECTORS, key, keyLen, isKeyed ? salt : NULL, NULL));
    SSF_ASSERT(SSFFSMount(&fs->vol, &fs->sim, RACE_FS_SECTORS, key, keyLen, NULL));
}

/* --------------------------------------------------------------------------------------------- */
/* Formats and mounts an ssffsr volume over a fresh simulator.                                   */
/* --------------------------------------------------------------------------------------------- */
static void _RaceFSROpen(RaceFSR_t *fsr, bool isKeyed, uint8_t id)
{
    static const uint8_t salt[SSF_FSR_SALT_SIZE] = { 0xa5u };
    uint8_t seed[SSF_FSR_SEED_SIZE];
    const uint8_t *key = isKeyed ? _raceKey : NULL;
    size_t keyLen = isKeyed ? sizeof(_raceKey) : 0;

    memset(seed, id + 1, sizeof(seed));
    SSFFSSimInit(&fsr->sim, fsr->mem, sizeof(fsr->mem), RACE_FSR_SECTORS, SSF_FSR_SECTOR_SIZE,
                 SSF_FSR_PROGRAM_UNIT, NULL);
    SSF_ASSERT(SSFFSRFormat(&fsr->sim, RACE_FSR_SECTORS, key, keyLen, isKeyed ? salt : NULL, NULL));
    SSF_ASSERT(SSFFSRMount(&fsr->vol, &fsr->sim, RACE_FSR_SECTORS, key, keyLen,
                           isKeyed ? seed : NULL, NULL));
}

/* --------------------------------------------------------------------------------------------- */
/* Unmounts both volumes and frees their simulators.                                             */
/* --------------------------------------------------------------------------------------------- */
static void _RaceClose(RaceFS_t *fs, RaceFSR_t *fsr)
{
    if (fs != NULL)
    {
        SSFFSUnmount(&fs->vol);
        SSFFSSimDeInit(&fs->sim);
    }
    if (fsr != NULL)
    {
        SSFFSRUnmount(&fsr->vol);
        SSFFSSimDeInit(&fsr->sim);
    }
}

/* --------------------------------------------------------------------------------------------- */
/* ssffs: every public call on vol. Thread id owns its two names; the others' it only reads.     */
/* --------------------------------------------------------------------------------------------- */
static void _RaceFSWork(SSFFSVol_t *vol, uint8_t id)
{
    static uint8_t bufs[RACE_THREADS + RACE_OWN][RACE_FILE];
    uint8_t data[RACE_FILE];
    uint8_t *buf = bufs[id];
    char name[SSF_FS_NAME_MAX_LEN + 1];
    char list[SSF_FS_NAME_MAX_LEN + 1];
    SSFFSStat_t stat;
    SSFFSOutcome_t outcome;
    size_t len;
    bool isMore;
    uint32_t r;

    for (r = 0; r < RACE_ROUNDS; r++)
    {
        snprintf(name, sizeof(name), "t%u.%u", (unsigned)id, (unsigned)(r & 1u));
        len = 1u + ((r * 37u) % RACE_FILE);
        _RaceFill(data, len, r);
        SSF_ASSERT(SSFFSWriteFile(vol, name, data, len, &outcome) ||
                   (outcome == SSF_FS_OUTCOME_FULL));
        if (outcome == SSF_FS_OUTCOME_OK)
        {
            SSF_ASSERT(SSFFSReadFile(vol, name, buf, RACE_FILE, &len, NULL));
            SSF_ASSERT(memcmp(buf, data, len) == 0);
            SSF_ASSERT(SSFFSSize(vol, name, &len, NULL));
        }
        snprintf(name, sizeof(name), "t%u.0", (unsigned)((id + 1u) % RACE_THREADS));
        (void)SSFFSSize(vol, name, &len, NULL);
        (void)SSFFSReadFile(vol, name, buf, RACE_FILE, &len, NULL);
        SSFFSStat(vol, &stat);
        list[0] = 0;
        while (SSFFSListNext(vol, list, sizeof(list), &len, NULL)) {}
        if ((r % 5u) == 4u)
        {
            snprintf(name, sizeof(name), "t%u.1", (unsigned)id);
            (void)SSFFSRemove(vol, name, NULL);
        }
        (void)SSFFSReclaim(vol, &isMore, NULL);
    }
}

/* --------------------------------------------------------------------------------------------- */
/* ssffsr: every public call on vol. Only thread 0 resets, and only once.                        */
/* --------------------------------------------------------------------------------------------- */
static void _RaceFSRWork(SSFFSRVol_t *vol, uint8_t id)
{
    static uint8_t bufs[RACE_THREADS + RACE_OWN][SSF_FSR_MAX_RECORD];
    uint8_t data[RACE_RECORD];
    uint8_t *buf = bufs[id];
    SSFFSRReader_t reader;
    SSFFSRStat_t stat;
    SSFFSROutcome_t outcome;
    size_t len;
    bool isMore;
    uint32_t r;
    uint32_t k;

    SSFFSRReaderInit(vol, &reader, SSF_FSR_FROM_OLDEST, 0);
    for (r = 0; r < RACE_ROUNDS; r++)
    {
        len = 1u + ((r * 53u) % SSF_MIN((size_t)RACE_RECORD, (size_t)SSF_FSR_MAX_RECORD));
        _RaceFill(data, len, r + ((uint32_t)id << 8));
        SSF_ASSERT(SSFFSRAppend(vol, data, len, &outcome));
        for (k = 0; k < 3u; k++)
        {
            if (SSFFSRReadRecord(vol, &reader, buf, SSF_FSR_MAX_RECORD, &len, &outcome) == false)
            {
                SSF_ASSERT((outcome == SSF_FSR_OUTCOME_END) || (outcome == SSF_FSR_OUTCOME_LOST));
                break;
            }
        }
        SSFFSRStat(vol, &stat);
        (void)SSFFSRServiceTell(vol, 0);
        if ((r % 7u) == 6u) (void)SSFFSRService(vol, 0, SSFFSRTell(&reader), NULL);
        if ((id == 0) && (r == (RACE_ROUNDS / 2u))) SSF_ASSERT(SSFFSRReset(vol, NULL));
        (void)SSFFSRTask(vol, &isMore, NULL);
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Thread entry points: shared volumes (phase 1), then volumes of their own (phase 2).           */
/* --------------------------------------------------------------------------------------------- */
static void *_RaceShared(void *arg)
{
    RaceArg_t *a = (RaceArg_t *)arg;

    _RaceFSWork(&a->fs->vol, a->id);
    _RaceFSRWork(&a->fsr->vol, a->id);
    (void)__atomic_sub_fetch(&_raceWorking, 1, __ATOMIC_RELEASE);
    return NULL;
}

/* Watcher: only the read-only calls, never another lock in between, while the workers run; an */
/* unlocked one then has no order with their writes, so TSan sees it (C12)                       */
static void *_RaceWatch(void *arg)
{
    RaceArg_t *a = (RaceArg_t *)arg;
    char name[SSF_FS_NAME_MAX_LEN + 1];
    SSFFSStat_t fsStat;
    SSFFSRStat_t fsrStat;
    size_t len;
    uint8_t t;

    while (__atomic_load_n(&_raceWorking, __ATOMIC_ACQUIRE) > 0)
    {
        for (t = 0; t < RACE_THREADS; t++)
        {
            snprintf(name, sizeof(name), "t%u.%u", (unsigned)t, (unsigned)(t & 1u));
            (void)SSFFSSize(&a->fs->vol, name, &len, NULL);
        }
        SSFFSStat(&a->fs->vol, &fsStat);
        SSFFSRStat(&a->fsr->vol, &fsrStat);
        (void)SSFFSRServiceTell(&a->fsr->vol, 0);
    }
    return NULL;
}

static void *_RaceOwn(void *arg)
{
    RaceArg_t *a = (RaceArg_t *)arg;

    if (a->fs != NULL)
    {
        _RaceFSOpen(a->fs, a->isKeyed);
        _RaceFSWork(&a->fs->vol, a->id);
        _RaceClose(a->fs, NULL);
    }
    else
    {
        _RaceFSROpen(a->fsr, a->isKeyed, a->id);
        _RaceFSRWork(&a->fsr->vol, a->id);
        _RaceClose(NULL, a->fsr);
    }
    return NULL;
}

int main(void)
{
    pthread_t handle[RACE_THREADS + 1u];
    RaceArg_t args[RACE_THREADS + 1u];
    uint8_t i;

    /* Phase 1 (C12): workers and a watcher share one volume of each module */
    _RaceFSOpen(&_raceFS[0], true);
    _RaceFSROpen(&_raceFSR[0], true, 0);
    _raceWorking = RACE_THREADS;
    for (i = 0; i <= RACE_THREADS; i++)
    {
        args[i].id = i;
        args[i].isKeyed = true;
        args[i].fs = &_raceFS[0];
        args[i].fsr = &_raceFSR[0];
        SSF_ASSERT(pthread_create(&handle[i], NULL, (i < RACE_THREADS) ? _RaceShared : _RaceWatch,
                                  &args[i]) == 0);
    }
    for (i = 0; i <= RACE_THREADS; i++) SSF_ASSERT(pthread_join(handle[i], NULL) == 0);
    _RaceClose(&_raceFS[0], &_raceFSR[0]);

    /* Phase 2 (C15): each thread formats, mounts and uses a volume of its own */
    for (i = 0; i < RACE_OWN; i++)
    {
        args[i].id = (uint8_t)(RACE_THREADS + i);
        args[i].isKeyed = (i & 1u) != 0;
        args[i].fs = (i < 2u) ? &_raceFS[1u + i] : NULL;
        args[i].fsr = (i < 2u) ? NULL : &_raceFSR[i - 1u];
        SSF_ASSERT(pthread_create(&handle[i], NULL, _RaceOwn, &args[i]) == 0);
    }
    for (i = 0; i < RACE_OWN; i++) SSF_ASSERT(pthread_join(handle[i], NULL) == 0);
    printf("fsrace: PU %u/%u, %u threads and a watcher on shared volumes, %u on their own: done\n",
           (unsigned)SSF_FS_PROGRAM_UNIT, (unsigned)SSF_FSR_PROGRAM_UNIT, (unsigned)RACE_THREADS,
           (unsigned)RACE_OWN);
    return 0;
}
