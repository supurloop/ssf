/* --------------------------------------------------------------------------------------------- */
/* Small System Framework                                                                        */
/*                                                                                               */
/* ssffs_ut.c                                                                                    */
/* Unit test of ssffs; HAnn, HRnn, HNnn and HTnn are entries of wip/ssffs_standard.txt.          */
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
#include <stdlib.h>
#include <string.h>
#include "ssfport.h"
#include "ssf.h"
#include "ssfassert.h"
#include "ssfcrc32.h"
#include "ssffs.h"
#if SSF_FS_ENABLE_STORAGE_SIM == 1
#include "ssffssim.h"
#endif

#if SSF_CONFIG_FS_UNIT_TEST == 1

#if SSF_FS_ENABLE_STORAGE_SIM == 1

/* --------------------------------------------------------------------------------------------- */
/* Outcome contract (HA16): every call with an outcome is checked against its doc Returns row    */
/* --------------------------------------------------------------------------------------------- */
#define FSC_WRAP_FS
#include "fs_contract.h"
#include "fs_oracle.h"

static void FSContractFail(const char *call, bool result, int outcome)
{
    printf("%s returned %s with outcome %d, not in its doc row\n", call,
           result ? "true" : "false", outcome);
    SSF_ASSERT(false);
}

/* --------------------------------------------------------------------------------------------- */
/* Defines                                                                                       */
/* --------------------------------------------------------------------------------------------- */
#define UT_SECTORS (4u)
#define UT_MEM_SIZE (UT_SECTORS * SSF_FS_SECTOR_SIZE)
#define UT_FILES (4u)
#define UT_NEVER (0xfffffffful)        /* An op or read index nothing reaches */
#define UT_HALF(count) (((uint32_t)(count) / 2u) * SSF_FS_SECTOR_SIZE)
/* Most files of the model at once; two at a time are all an index of one file cannot hold */
#define UT_ROOMY (SSF_FS_MAX_FILES >= UT_FILES)
/* Ops or reads from one fault to the next: a tiny work buffer takes one for every few bytes */
#define UT_STEP ((SSF_FS_WORK_BUF_SIZE < 8u) ? 13u : 1u)

#define UT_CHECK(x) do { if (!(x)) _UTFail(#x, __LINE__); } while (0)

/* The files of a volume: the version of each, 0 if it is absent */
typedef struct
{
    uint8_t ver[UT_FILES];
} UTState_t;

typedef enum
{
    UT_OP_REPLACE,
    UT_OP_NEW,
    UT_OP_REMOVE,
    UT_OP_FORMAT,
    UT_OP_REPAIR,                      /* After damage of one half, which the sweep does first */
    UT_OP_MAX
} UTOp_t;

/* --------------------------------------------------------------------------------------------- */
/* Test data                                                                                     */
/* --------------------------------------------------------------------------------------------- */
static const char *const _utName[UT_FILES] = { "a.cfg", "b", "net.cfg", "z_last-15.chars" };
static const uint8_t _utKey[SSF_FS_KEY_SIZE] = { 0x01u };
static const uint8_t _utKey2[SSF_FS_KEY_SIZE] = { 0x02u };
static const uint8_t _utSalt[SSF_FS_SALT_SIZE] = { 0x51u, 0x52u, 0x53u };
static const UTState_t _utOld = { { 1u, 2u, 0, 1u } };
static uint8_t _utMem[UT_MEM_SIZE];
static uint8_t _utImage[UT_MEM_SIZE];
static uint8_t _utBefore[UT_MEM_SIZE];
static uint8_t _utUnits[((UT_MEM_SIZE / SSF_FS_PROGRAM_UNIT) + 7u) / 8u];
static uint8_t _utBuf[UT_MEM_SIZE];
static SSFFSSim_t _utSim;
static SSFFSVol_t _utVol;
static bool _utIsKeyed;
static uint16_t _utSectors;            /* Of the volume under test */
static uint32_t _utRandom;
static char _utWhere[160];             /* Names the case a failed check belongs to */

static void _UTFail(const char *what, int line)
{
    printf("ssffs_ut.c:%d: %s\n  case: %s, keyed %d\n", line, what, _utWhere, (int)_utIsKeyed);
    SSF_ASSERT(false);
}

static uint32_t _UTRand(uint32_t n)
{
    _utRandom = (_utRandom * 1664525u) + 1013904223u;
    return (_utRandom >> 8) % n;
}

/* --------------------------------------------------------------------------------------------- */
/* The content of version ver of file f: its length is returned, 0 for some.                     */
/* --------------------------------------------------------------------------------------------- */
static size_t _UTData(uint32_t f, uint32_t ver, uint8_t *dataOut)
{
    size_t len = ((f * 131u) + (ver * 97u)) % 331u;
    size_t i;

    if (((f + ver) % 5u) == 0) len = 0;
    for (i = 0; i < len; i++) dataOut[i] = (uint8_t)((i * 7u) + (ver * 31u) + (f * 101u));
    return len;
}

/* --------------------------------------------------------------------------------------------- */
/* A fresh device of count sectors, blank or with imageOpt on it, that traps broken flash rules.  */
/* --------------------------------------------------------------------------------------------- */
static void _UTDevice(uint16_t count, const uint8_t *imageOpt, uint32_t seed)
{
    uint8_t entropy[SSF_PRNG_ENTROPY_SIZE];

    memset(&_utSim, 0, sizeof(_utSim));
    memset(&_utVol, 0, sizeof(_utVol));
    _utSectors = count;
    SSFFSSimInit(&_utSim, _utMem, sizeof(_utMem), count, SSF_FS_SECTOR_SIZE, SSF_FS_PROGRAM_UNIT,
                 NULL);
    memset(entropy, 0, sizeof(entropy));
    memcpy(entropy, &seed, sizeof(seed));
    SSFFSSimSetSeed(&_utSim, entropy, sizeof(entropy));
    memset(_utUnits, 0, sizeof(_utUnits));
    SSFFSSimTrackUnits(&_utSim, _utUnits, sizeof(_utUnits));
    if (imageOpt != NULL) memcpy(_utMem, imageOpt, (size_t)count * SSF_FS_SECTOR_SIZE);
}

static bool _UTFormat(SSFFSOutcome_t *outcomeOut)
{
    return SSFFSFormat(&_utSim, _utSectors, _utIsKeyed ? _utKey : NULL,
                       _utIsKeyed ? sizeof(_utKey) : 0, _utIsKeyed ? _utSalt : NULL, outcomeOut);
}

static bool _UTMount(SSFFSOutcome_t *outcomeOut)
{
    SSFFSSimCounters_t before;
    SSFFSSimCounters_t after;
    bool isMounted;

    SSFFSSimGetCounters(&_utSim, &before);
    isMounted = SSFFSMount(&_utVol, &_utSim, _utSectors, _utIsKeyed ? _utKey : NULL,
                           _utIsKeyed ? sizeof(_utKey) : 0, outcomeOut);
    SSFFSSimGetCounters(&_utSim, &after);
    /* HA07: Mount writes nothing, and leaves a volume it did not mount all zero */
    UT_CHECK((before.programs == after.programs) && (before.erases == after.erases));
    if (isMounted == false)
    {
        static const SSFFSVol_t zero;

        UT_CHECK(memcmp(&_utVol, &zero, sizeof(zero)) == 0);
    }
    return isMounted;
}

static void _UTRemount(SSFFSOutcome_t expected)
{
    SSFFSOutcome_t outcome;

    SSFFSUnmount(&_utVol);
    UT_CHECK(_UTMount(&outcome) && (outcome == expected));
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if the mounted volume holds just the files of st: names, sizes and content.      */
/* --------------------------------------------------------------------------------------------- */
static bool _UTHas(const UTState_t *st)
{
    static uint8_t want[512];
    char name[SSF_FS_NAME_MAX_LEN + 1u];
    SSFFSOutcome_t outcome;
    size_t len;
    size_t got;
    uint32_t f;

    name[0] = 0;
    for (f = 0; f < UT_FILES; f++)
    {
        /* Is the file to be absent? */
        if (st->ver[f] == 0)
        {
            if (SSFFSSize(&_utVol, _utName[f], &got, &outcome)) return false;
            if (SSFFSReadFile(&_utVol, _utName[f], _utBuf, sizeof(_utBuf), &got, &outcome) ||
                (outcome != SSF_FS_OUTCOME_NOT_FOUND)) return false;
            continue;
        }
        /* _utName is in byte order, and so is the list */
        if (SSFFSListNext(&_utVol, name, sizeof(name), &got, &outcome) == false) return false;
        len = _UTData(f, st->ver[f], want);
        if ((strcmp(name, _utName[f]) != 0) || (got != len)) return false;
        if ((SSFFSSize(&_utVol, _utName[f], &got, NULL) == false) || (got != len)) return false;
        if (SSFFSReadFile(&_utVol, _utName[f], _utBuf, sizeof(_utBuf), &got, &outcome) == false)
        { return false; }
        if ((got != len) || (memcmp(_utBuf, want, len) != 0)) return false;
    }
    return (SSFFSListNext(&_utVol, name, sizeof(name), NULL, &outcome) == false);
}

static bool _UTWrite(uint32_t f, uint32_t ver, SSFFSOutcome_t *outcomeOut)
{
    static uint8_t data[512];
    size_t len = _UTData(f, ver, data);

    return SSFFSWriteFile(&_utVol, _utName[f], data, len, outcomeOut);
}

/* --------------------------------------------------------------------------------------------- */
/* Makes a volume with the files of st, mounted.                                                 */
/* --------------------------------------------------------------------------------------------- */
static void _UTBuild(uint16_t count, const UTState_t *st)
{
    SSFFSOutcome_t outcome;
    uint32_t f;

    _UTDevice(count, NULL, 0);
    UT_CHECK(_UTFormat(&outcome) && (outcome == SSF_FS_OUTCOME_OK));
    UT_CHECK(_UTMount(&outcome) && (outcome == SSF_FS_OUTCOME_OK));
    for (f = 0; f < UT_FILES; f++)
    {
        if (st->ver[f] != 0)
        { UT_CHECK(_UTWrite(f, st->ver[f], &outcome) && (outcome == SSF_FS_OUTCOME_OK)); }
    }
    UT_CHECK(_UTHas(st));
}

/* --------------------------------------------------------------------------------------------- */
/* Runs op on the mounted volume; *st becomes the files it then holds if it returned true.       */
/* --------------------------------------------------------------------------------------------- */
static bool _UTRun(UTOp_t op, UTState_t *st, SSFFSOutcome_t *outcomeOut)
{
    UTState_t after = *st;
    bool isDone = false;

    switch (op)
    {
    case UT_OP_REPLACE:
        after.ver[1] = 7u;
        isDone = _UTWrite(1u, after.ver[1], outcomeOut);
        break;
    case UT_OP_NEW:
        after.ver[2] = 5u;
        isDone = _UTWrite(2u, after.ver[2], outcomeOut);
        break;
    case UT_OP_REMOVE:
        after.ver[0] = 0;
        isDone = SSFFSRemove(&_utVol, _utName[0], outcomeOut);
        break;
    case UT_OP_FORMAT:
        memset(&after, 0, sizeof(after));
        SSFFSUnmount(&_utVol);
        isDone = _UTFormat(outcomeOut);
        break;
    case UT_OP_REPAIR:
        isDone = SSFFSRepair(&_utVol, outcomeOut);
        break;
    default:
        SSF_ERROR();
    }
    if (isDone) *st = after;
    return isDone;
}

/* The files op would leave, without running it */
static UTState_t _UTAfter(UTOp_t op, UTState_t st)
{
    if (op == UT_OP_REPLACE) st.ver[1] = 7u;
    if (op == UT_OP_NEW) st.ver[2] = 5u;
    if (op == UT_OP_REMOVE) st.ver[0] = 0;
    if (op == UT_OP_FORMAT) memset(&st, 0, sizeof(st));
    return st;
}

/* --------------------------------------------------------------------------------------------- */
/* One more change, which must succeed in full, then Mounts that must all give its result.       */
/* --------------------------------------------------------------------------------------------- */
static void _UTGoOn(UTState_t st)
{
    SSFFSOutcome_t outcome;
    uint8_t i;

    st.ver[3] = 9u;
    UT_CHECK(_UTWrite(3u, st.ver[3], &outcome) && (outcome == SSF_FS_OUTCOME_OK));
    for (i = 0; i < 2u; i++)
    {
        UT_CHECK(_UTHas(&st));
        _UTRemount(SSF_FS_OUTCOME_OK);
    }
    UT_CHECK(_UTHas(&st));
    SSFFSUnmount(&_utVol);
}

/* --------------------------------------------------------------------------------------------- */
/* A device with the image in _utImage, mounted, and for a repair with one half damaged.         */
/* --------------------------------------------------------------------------------------------- */
static void _UTStart(UTOp_t op, uint32_t seed)
{
    SSFFSOutcome_t outcome;

    _UTDevice(2u, _utImage, seed);
    if (op == UT_OP_REPAIR)
    { SSFFSSimFlipBit(&_utSim, ((seed & 1u) * UT_HALF(2u)) + 50u, 3u); }
    UT_CHECK(_UTMount(&outcome));
}

/* --------------------------------------------------------------------------------------------- */
/* After a cut: every Mount gives the old files or the new, and a change then settles it.        */
/* --------------------------------------------------------------------------------------------- */
static void _UTAfterCut(UTOp_t op, bool isWeak, bool isMade)
{
    UTState_t old = _utOld;
    UTState_t new = _UTAfter(op, _utOld);
    SSFFSOutcome_t outcome;
    uint8_t i;
    bool isOld = false;
    bool isNew = false;

    for (i = 0; i < 4u; i++)
    {
        /* Weak bits may read either way at each Mount, and the other way after it */
        if (isWeak) (void)SSFFSSimSetWeakErased(&_utSim, (_UTRand(2u) == 0));
        UT_CHECK(_UTMount(&outcome));
        if (isWeak) (void)SSFFSSimSetWeakErased(&_utSim, (_UTRand(2u) == 0));
        isOld = _UTHas(&old);
        isNew = _UTHas(&new);
        /* HA01: made once the first half has its mark, which the call would have reported */
        UT_CHECK(isNew || (isOld && (isMade == false)));
        if (i < 3u) SSFFSUnmount(&_utVol);
    }
    _UTGoOn(isNew ? new : old);
}

/* --------------------------------------------------------------------------------------------- */
/* HT01: each op of each change cut in each shape, with marginal bits where the op was at work.  */
/* --------------------------------------------------------------------------------------------- */
static void _UTCuts(UTOp_t op)
{
    UTState_t st;
    SSFFSOutcome_t outcome;
    uint32_t cut;
    uint32_t seed;
    uint32_t at;
    uint32_t i;
    uint32_t second;
    int kind;
    bool isDone = false;
    bool isMade;

    for (cut = 0; isDone == false; cut += UT_STEP)
    {
        for (kind = SSF_FS_SIM_CUT_MIN + 1; (kind < SSF_FS_SIM_CUT_MAX) && (isDone == false); kind++)
        {
            for (seed = 0; (seed < 4u) && (isDone == false); seed++)
            {
                snprintf(_utWhere, sizeof(_utWhere), "cut op %d at %u kind %d seed %u", (int)op,
                         (unsigned int)cut, kind, (unsigned int)seed);
                _utRandom = (cut * 977u) + (seed * 31u) + (uint32_t)kind;
                _UTStart(op, seed);
                memcpy(_utBefore, _utMem, UT_MEM_SIZE / 2u);
                st = _utOld;
                SSFFSSimCutAt(&_utSim, cut, (SSFFSSimCut_t)kind);
                /* Half 0 is written second, or for a repair the one that was not damaged */
                second = (op == UT_OP_REPAIR) ? (1u - (seed & 1u)) : 0;
                isMade = _UTRun(op, &st, &outcome);
                isDone = isMade && (outcome == SSF_FS_OUTCOME_OK);
                SSFFSSimPowerOn(&_utSim);
                SSFFSSimDisarm(&_utSim);
                if (_utVol.sectorCount != 0) SSFFSUnmount(&_utVol);
                if (isDone) continue;
                /* Bits near what the call changed last read either way from now on */
                for (i = 0; (seed != 0) && (i < 4000u); i++)
                {
                    at = _UTRand(UT_HALF(2u) * 2u);
                    if ((i & 1u) != 0) at = ((at / UT_HALF(2u)) * UT_HALF(2u)) + (at % 700u);
                    /* A half that was finished is good: then only the other was at work */
                    if (isMade && ((at / UT_HALF(2u)) != second)) continue;
                    if (_utBefore[at] != _utMem[at])
                    { if (SSFFSSimSetMarginal(&_utSim, at, (uint8_t)_UTRand(8u)) == false) break; }
                }
                _UTAfterCut(op, false, isMade);
            }
        }
    }
    UT_CHECK(cut > 6u);               /* An erase, a directory and a mark in each half */
}

/* --------------------------------------------------------------------------------------------- */
/* HT01: a cut at the very end of a program, or the very start of an erase: up to 64 bytes of it  */
/* read erased at one time and programmed at another, all together.                              */
/* --------------------------------------------------------------------------------------------- */
static void _UTWeakCuts(UTOp_t op)
{
    UTState_t st;
    SSFFSOutcome_t outcome;
    uint32_t cut;
    uint32_t seed;
    uint32_t at;
    uint32_t n;
    bool isDone = false;
    bool isErase;

    for (cut = 0; isDone == false; cut += UT_STEP)
    {
        for (seed = 0; (seed < 16u) && (isDone == false); seed++)
        {
            snprintf(_utWhere, sizeof(_utWhere), "weak cut op %d at %u seed %u", (int)op,
                     (unsigned int)cut, (unsigned int)seed);
            _utRandom = (cut * 977u) + seed;
            /* The flash before op number cut, then after it */
            _UTStart(op, seed);
            st = _utOld;
            SSFFSSimCutAt(&_utSim, cut, SSF_FS_SIM_CUT_CLEAN);
            isDone = _UTRun(op, &st, &outcome) && (outcome == SSF_FS_OUTCOME_OK);
            if (_utVol.sectorCount != 0) SSFFSUnmount(&_utVol);
            if (isDone) break;
            memcpy(_utBefore, _utMem, UT_MEM_SIZE / 2u);
            _UTStart(op, seed);
            st = _utOld;
            SSFFSSimCutAt(&_utSim, cut + 1u, SSF_FS_SIM_CUT_CLEAN);
            (void)_UTRun(op, &st, &outcome);
            if (_utVol.sectorCount != 0) SSFFSUnmount(&_utVol);
            SSFFSSimPowerOn(&_utSim);
            SSFFSSimDisarm(&_utSim);
            for (at = 0; (at < (UT_HALF(2u) * 2u)) && (_utBefore[at] == _utMem[at]); at++) {}
            if (at == (UT_HALF(2u) * 2u)) continue;
            isErase = ((_utMem[at] & ~_utBefore[at]) != 0);
            if (isErase)
            {
                memcpy(_utMem, _utBefore, UT_MEM_SIZE / 2u);
                at = (at / UT_HALF(2u)) * UT_HALF(2u);
            }
            /* Of a program, only what it wrote; of an erase, the start of the directory */
            n = SSF_MIN(64u, SSF_FS_SECTOR_SIZE - (at % SSF_FS_SECTOR_SIZE));
            while ((isErase == false) && (n > 1u) &&
                   (_utBefore[at + (n - 1u)] == _utMem[at + (n - 1u)])) n--;
            /* Or one bit of the directory reads anew each time: HR04, half 1 goes first */
            if (isErase && (seed >= 4u))
            {
                at += _UTRand(SSF_FS_DIR_SIZE(3u));
                while (_utMem[at] == 0xffu) at++;
                for (n = 0; (_utMem[at] & (1u << n)) != 0; n++) {}
                UT_CHECK(SSFFSSimSetMarginal(&_utSim, at, (uint8_t)n));
                _UTAfterCut(op, false, false);
                continue;
            }
            SSFFSSimSetWeak(&_utSim, at, n);
            _UTAfterCut(op, true, false);
        }
    }
}

/* --------------------------------------------------------------------------------------------- */
/* HT02: each op of each change fails in each way. False leaves the old files, true the new.     */
/* --------------------------------------------------------------------------------------------- */
static void _UTFails(UTOp_t op)
{
    UTState_t st;
    SSFFSOutcome_t outcome;
    SSFFSOutcome_t mounted;
    SSFFSStat_t stat;
    size_t len;
    uint32_t at;
    uint32_t seed;
    uint32_t ops = 0;
    uint32_t f;
    int kind;
    bool isDone;

    for (at = 0; (at == 0) || (at < ops); at += UT_STEP)
    {
        for (kind = SSF_FS_SIM_FAIL_MIN + 1; kind < SSF_FS_SIM_FAIL_MAX; kind++)
        {
            for (seed = 0; seed < 2u; seed++)
            {
                snprintf(_utWhere, sizeof(_utWhere), "fail op %d at %u kind %d", (int)op,
                         (unsigned int)at, kind);
                _UTStart(op, seed);
                st = _utOld;
                /* Count the ops of a good run first */
                if (ops == 0)
                {
                    SSFFSSimCounters_t c;

                    SSFFSSimResetCounters(&_utSim);
                    UT_CHECK(_UTRun(op, &st, &outcome) && (outcome == SSF_FS_OUTCOME_OK));
                    SSFFSSimGetCounters(&_utSim, &c);
                    ops = (uint32_t)(c.programs + c.erases);
                    continue;
                }
                SSFFSSimFailKindAt(&_utSim, at, (SSFFSSimFail_t)kind);
                isDone = _UTRun(op, &st, &outcome);
                SSFFSSimDisarm(&_utSim);
                UT_CHECK(isDone || (outcome == SSF_FS_OUTCOME_DEVICE));
                if (op != UT_OP_FORMAT)
                {
                    /* Stat tells a change made in one half only, and reads use that half */
                    SSFFSStat(&_utVol, &stat);
                    if (isDone) UT_CHECK(stat.isMatching == (outcome != SSF_FS_OUTCOME_DEGRADED));
                    for (f = 0; (f < UT_FILES) && (outcome == SSF_FS_OUTCOME_DEGRADED); f++)
                    {
                        if (st.ver[f] == 0) continue;
                        UT_CHECK(SSFFSReadFile(&_utVol, _utName[f], _utBuf, sizeof(_utBuf), &len,
                                               &mounted) && (mounted == SSF_FS_OUTCOME_OK));
                    }
                    UT_CHECK(_UTHas(&st));
                    SSFFSUnmount(&_utVol);
                }
                UT_CHECK(_UTMount(&mounted) && _UTHas(&st));
                UT_CHECK((outcome != SSF_FS_OUTCOME_OK) || (mounted == SSF_FS_OUTCOME_OK));
                _UTGoOn(st);
            }
        }
    }
}

/* --------------------------------------------------------------------------------------------- */
/* HT04: reads that fail, once, for a while or for good, from each read on. Nothing is lost.     */
/* --------------------------------------------------------------------------------------------- */
static void _UTOutages(UTOp_t op)
{
    static const uint32_t counts[] = { 1u, 2u, 5u, 40u, UT_NEVER };
    UTState_t st;
    SSFFSOutcome_t outcome;
    SSFFSSimCounters_t c;
    uint32_t reads = 0;
    uint32_t at;
    uint32_t n;
    bool isDone;

    _UTStart(op, 0);
    SSFFSSimResetCounters(&_utSim);
    st = _utOld;
    UT_CHECK(_UTRun(op, &st, &outcome));
    SSFFSSimGetCounters(&_utSim, &c);
    reads = (uint32_t)c.reads;
    for (at = 0; at < reads; at += UT_STEP * (((at > 60u) && (at < (reads - 60u))) ? 7u : 1u))
    {
        for (n = 0; n < (sizeof(counts) / sizeof(counts[0])); n++)
        {
            snprintf(_utWhere, sizeof(_utWhere), "outage op %d at read %u for %u", (int)op,
                     (unsigned int)at, (unsigned int)counts[n]);
            _UTStart(op, 0);
            st = _utOld;
            SSFFSSimReadOutageAt(&_utSim, at, counts[n]);
            isDone = _UTRun(op, &st, &outcome);
            SSFFSSimDisarm(&_utSim);
            UT_CHECK(isDone || (outcome == SSF_FS_OUTCOME_DEVICE));
            if (op != UT_OP_FORMAT)
            {
                UT_CHECK(_UTHas(&st));
                SSFFSUnmount(&_utVol);
            }
            UT_CHECK(_UTMount(&outcome));
            /* HA03: the mark may have landed though its check did not read */
            if ((isDone == false) && _UTHas(&st) == false) st = _UTAfter(op, _utOld);
            UT_CHECK(_UTHas(&st));
            _UTGoOn(st);
        }
    }
}

static void _UTMountOutages(void)
{
    static const uint32_t counts[] = { 1u, 3u, 20u, UT_NEVER };
    SSFFSOutcome_t outcome;
    SSFFSSimCounters_t c;
    uint32_t reads;
    uint32_t at;
    uint32_t n;

    _UTStart(UT_OP_NEW, 0);
    SSFFSUnmount(&_utVol);
    SSFFSSimResetCounters(&_utSim);
    UT_CHECK(_UTMount(&outcome));
    SSFFSSimGetCounters(&_utSim, &c);
    reads = (uint32_t)c.reads;
    for (at = 0; at < reads; at += UT_STEP)
    {
        for (n = 0; n < (sizeof(counts) / sizeof(counts[0])); n++)
        {
            snprintf(_utWhere, sizeof(_utWhere), "Mount outage at read %u for %u",
                     (unsigned int)at, (unsigned int)counts[n]);
            SSFFSUnmount(&_utVol);
            SSFFSSimReadOutageAt(&_utSim, at, counts[n]);
            /* HA08: never NOT_FORMATTED, after which an application formats */
            if (_UTMount(&outcome) == false)
            {
                UT_CHECK(outcome == SSF_FS_OUTCOME_DEVICE);
                SSFFSSimDisarm(&_utSim);
                UT_CHECK(_UTMount(&outcome));
            }
            SSFFSSimDisarm(&_utSim);
            UT_CHECK(_UTHas(&_utOld));
        }
    }
    SSFFSUnmount(&_utVol);
    /* A flash that answers nothing is not formatted either */
    SSFFSSimReadOutageAt(&_utSim, 0, UT_NEVER);
    SSFFSSimResetCounters(&_utSim);
    UT_CHECK((_UTFormat(&outcome) == false) && (outcome == SSF_FS_OUTCOME_DEVICE));
    SSFFSSimGetCounters(&_utSim, &c);
    UT_CHECK((c.programs == 0) && (c.erases == 0));
}

/* --------------------------------------------------------------------------------------------- */
/* HA08: with one half left, a read that fails or is wrong never makes Mount say NOT_FORMATTED.  */
/* --------------------------------------------------------------------------------------------- */
static void _UTOneHalfMounts(void)
{
    SSFFSOutcome_t outcome;
    uint32_t left;
    uint32_t at;
    uint32_t n;

    for (left = 0; left < 2u; left++)
    {
        _UTDevice(2u, _utImage, 0);
        memset(&_utMem[(1u - left) * UT_HALF(2u)], 0xff, UT_HALF(2u));
        for (at = 0; at < 900u; at++)
        {
            for (n = 1u; n < 5u; n++)
            {
                snprintf(_utWhere, sizeof(_utWhere), "half %u left, fault at %u, %u",
                         (unsigned int)left, (unsigned int)at, (unsigned int)n);
                if (at < 300u) SSFFSSimReadOutageAt(&_utSim, at, n);
                else SSFFSSimReadFaultAt(&_utSim, (left * UT_HALF(2u)) + (at - 300u), n - 1u,
                                         SSF_FS_SIM_READ_FAULT_FLIP);
                if (_UTMount(&outcome)) UT_CHECK(outcome == SSF_FS_OUTCOME_DEGRADED);
                else
                {
                    /* HN06: any reason is possible, NOT_FORMATTED too; the next Mount is good */
                    SSFFSSimDisarm(&_utSim);
                    UT_CHECK(_UTMount(&outcome));
                }
                SSFFSSimDisarm(&_utSim);
                UT_CHECK(_UTHas(&_utOld));
                SSFFSUnmount(&_utVol);
            }
        }
    }
}

/* --------------------------------------------------------------------------------------------- */
/* HT04: one wrong bit in one read of a file, in either half, is never stored.                   */
/* --------------------------------------------------------------------------------------------- */
static void _UTWrongReads(UTOp_t op)
{
    UTState_t st;
    SSFFSOutcome_t outcome;
    uint32_t used = SSF_FS_FILES_OFFSET(4u) + 700u;
    uint32_t at;
    uint32_t nth;
    bool isDone;

    for (at = 0; at < used; at += 5u)
    {
        for (nth = 0; nth < 7u; nth++)
        {
            snprintf(_utWhere, sizeof(_utWhere), "wrong read op %d at %u nth %u", (int)op,
                     (unsigned int)at, (unsigned int)nth);
            _UTStart(op, 1u);
            st = _utOld;
            SSFFSSimReadFaultAt(&_utSim, at + (((at / 5u) & 1u) * UT_HALF(2u)), nth,
                                SSF_FS_SIM_READ_FAULT_FLIP);
            isDone = _UTRun(op, &st, &outcome);
            SSFFSSimDisarm(&_utSim);
            UT_CHECK(isDone || (outcome == SSF_FS_OUTCOME_DEVICE));
            if (op != UT_OP_FORMAT)
            {
                UT_CHECK(_UTHas(&st));
                SSFFSUnmount(&_utVol);
            }
            UT_CHECK(_UTMount(&outcome));
            if ((isDone == false) && _UTHas(&st) == false) st = _UTAfter(op, _utOld);
            _UTGoOn(st);
        }
    }
}

/* --------------------------------------------------------------------------------------------- */
/* HT03: one decayed bit or one unreadable unit anywhere loses nothing, found at Mount or later. */
/* --------------------------------------------------------------------------------------------- */
static void _UTDecay(void)
{
    SSFFSOutcome_t outcome;
    UTState_t st = _utOld;
    uint32_t used;
    uint32_t h;
    uint32_t at;
    uint8_t bit;                       /* 8: the whole unit does not read */
    uint8_t late;

    /* Past the end too: free space may decay as well */
    for (used = UT_HALF(2u); (used > 0) && (_utImage[used - 1u] == 0xffu); used--) {}
    used = SSF_MIN(used + 20u, UT_HALF(2u));
    for (h = 0; h < 2u; h++)
    {
        for (at = 0; at < used; at++)
        {
            for (bit = 0; bit < 9u; bit++)
            {
                late = (uint8_t)((at + bit) % 3u);
                snprintf(_utWhere, sizeof(_utWhere), "decay half %u at %u bit %u late %u",
                         (unsigned int)h, (unsigned int)at, (unsigned int)bit, (unsigned int)late);
                _UTDevice(2u, _utImage, 0);
                if (late != 0) UT_CHECK(_UTMount(&outcome));
                if (bit < 8u) SSFFSSimFlipBit(&_utSim, (h * UT_HALF(2u)) + at, bit);
                else UT_CHECK(SSFFSSimSetUnreadable(&_utSim, ((h * UT_HALF(2u)) + at) -
                                                    (at % SSF_FS_PROGRAM_UNIT)));
                if (late == 0) UT_CHECK(_UTMount(&outcome));
                if (late != 2u) UT_CHECK(_UTHas(&st));
                _UTGoOn(st);
            }
        }
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Returns the flash offset of file f of st in half h.                                           */
/* --------------------------------------------------------------------------------------------- */
static uint32_t _UTFileAt(const UTState_t *st, uint32_t f, uint32_t h)
{
    static uint8_t data[512];
    uint32_t count = 0;
    uint32_t at = 0;
    uint32_t i;

    for (i = 0; i < UT_FILES; i++)
    {
        if (st->ver[i] == 0) continue;
        count++;
        if (i < f) at += SSF_FS_ROUND_UP_PU((uint32_t)_UTData(i, st->ver[i], data));
    }
    return (h * UT_HALF(_utSectors)) + SSF_FS_FILES_OFFSET(count) + at;
}

/* --------------------------------------------------------------------------------------------- */
/* HR06, HN06, HN07: files damaged in both halves.                                               */
/* --------------------------------------------------------------------------------------------- */
static void _UTDamaged(void)
{
    UTState_t st = _utOld;
    SSFFSOutcome_t outcome;
    SSFFSSimCounters_t c;
    size_t len;
    uint32_t n;
    bool isFirst;
    bool isSecond;

    /* The same file in both: it reads CORRUPT, and nothing else is held up */
    snprintf(_utWhere, sizeof(_utWhere), "damaged");
    _UTDevice(2u, _utImage, 0);
    UT_CHECK(_UTMount(&outcome));
    SSFFSSimFlipBit(&_utSim, _UTFileAt(&st, 0, 0) + 3u, 1u);
    SSFFSSimFlipBit(&_utSim, _UTFileAt(&st, 0, 1u) + 9u, 2u);
    for (n = 0; n < 2u; n++)
    {
        memset(_utBuf, 0x55, 600u);
        UT_CHECK((SSFFSReadFile(&_utVol, _utName[0], _utBuf, 600u, &len, &outcome) == false) &&
                 (outcome == SSF_FS_OUTCOME_CORRUPT) && (len == 0) && (_utBuf[0] == 0));
        st.ver[2] = (uint8_t)(3u + n);
        UT_CHECK(_UTWrite(2u, st.ver[2], &outcome) && (outcome == SSF_FS_OUTCOME_OK));
        UT_CHECK(SSFFSReadFile(&_utVol, _utName[1], _utBuf, 600u, &len, &outcome));
        _UTRemount(SSF_FS_OUTCOME_OK);
        /* Both halves have the same damage now: an unchanged write must cost nothing */
        SSFFSSimResetCounters(&_utSim);
        UT_CHECK(_UTWrite(2u, st.ver[2], &outcome) && (outcome == SSF_FS_OUTCOME_UNCHANGED));
        UT_CHECK(SSFFSRepair(&_utVol, &outcome) && (outcome == SSF_FS_OUTCOME_UNCHANGED));
        SSFFSSimGetCounters(&_utSim, &c);
        UT_CHECK((c.programs == 0) && (c.erases == 0));
    }
    /* Writing it again heals it, even with the content its entry still names */
    UT_CHECK(_UTWrite(0, st.ver[0], &outcome) && (outcome == SSF_FS_OUTCOME_OK) && _UTHas(&st));
    SSFFSUnmount(&_utVol);

    /* A different file in each half: both read, and a change loses one at most */
    st = _utOld;
    _UTDevice(2u, _utImage, 0);
    SSFFSSimFlipBit(&_utSim, _UTFileAt(&st, 0, 0) + 3u, 1u);
    SSFFSSimFlipBit(&_utSim, _UTFileAt(&st, 1u, 1u) + 9u, 2u);
    UT_CHECK(_UTMount(&outcome) && (outcome == SSF_FS_OUTCOME_DEGRADED) && _UTHas(&st));
    UT_CHECK(_UTWrite(3u, 4u, &outcome) && (outcome == SSF_FS_OUTCOME_OK));
    isFirst = SSFFSReadFile(&_utVol, _utName[0], _utBuf, 600u, &len, &outcome);
    isSecond = SSFFSReadFile(&_utVol, _utName[1], _utBuf, 600u, &len, &outcome);
    UT_CHECK(isFirst != isSecond);
    SSFFSUnmount(&_utVol);

    /* A write of either of the two stores it, and loses the other one at most */
    for (n = 0; n < 2u; n++)
    {
        st = _utOld;
        _UTDevice(2u, _utImage, 0);
        SSFFSSimFlipBit(&_utSim, _UTFileAt(&st, 0, 0) + 3u, 1u);
        SSFFSSimFlipBit(&_utSim, _UTFileAt(&st, 1u, 1u) + 9u, 2u);
        UT_CHECK(_UTMount(&outcome));
        st.ver[n] = 6u;
        UT_CHECK(_UTWrite(n, 6u, &outcome) && (outcome == SSF_FS_OUTCOME_OK));
        UT_CHECK(SSFFSReadFile(&_utVol, _utName[n], _utBuf, 600u, &len, &outcome));
        if (SSFFSReadFile(&_utVol, _utName[1u - n], _utBuf, 600u, &len, &outcome) == false)
        {
            UT_CHECK(outcome == SSF_FS_OUTCOME_CORRUPT);
            /* Written again, it is good */
            UT_CHECK(_UTWrite(1u - n, st.ver[1u - n], &outcome) &&
                     (outcome == SSF_FS_OUTCOME_OK));
        }
        UT_CHECK(_UTHas(&st));
        _UTGoOn(st);
    }

    /* The same file unreadable in both: others are not changed until it is written or removed */
    for (n = 0; n < 2u; n++)
    {
        st = _utOld;
        _UTDevice(2u, _utImage, 0);
        for (len = 0; len < 2u; len++)
        {
            UT_CHECK(SSFFSSimSetUnreadable(&_utSim, _UTFileAt(&st, 0, (uint32_t)len) -
                                           (_UTFileAt(&st, 0, (uint32_t)len) % SSF_FS_PROGRAM_UNIT)));
        }
        UT_CHECK(_UTMount(&outcome) && (outcome == SSF_FS_OUTCOME_DEGRADED));
        SSFFSSimResetCounters(&_utSim);
        UT_CHECK((_UTWrite(3u, 4u, &outcome) == false) && (outcome == SSF_FS_OUTCOME_DEVICE));
        UT_CHECK((SSFFSRemove(&_utVol, _utName[1], &outcome) == false) &&
                 (outcome == SSF_FS_OUTCOME_DEVICE));
        UT_CHECK((SSFFSRepair(&_utVol, &outcome) == false) && (outcome == SSF_FS_OUTCOME_DEVICE));
        SSFFSSimGetCounters(&_utSim, &c);
        UT_CHECK((c.programs == 0) && (c.erases == 0));
        if (n == 0) UT_CHECK(_UTWrite(0, st.ver[0], &outcome));
        else
        {
            UT_CHECK(SSFFSRemove(&_utVol, _utName[0], &outcome));
            st.ver[0] = 0;
        }
        UT_CHECK((outcome == SSF_FS_OUTCOME_OK) && _UTHas(&st));
        _UTGoOn(st);
    }
}

/* --------------------------------------------------------------------------------------------- */
/* HR03: a half with a damaged file is never the source if the other is good, also when that     */
/* file is the one written or removed: a cut then still leaves the old file or the new.          */
/* --------------------------------------------------------------------------------------------- */
static void _UTDamagedThenCut(UTOp_t op)
{
    UTState_t st;
    UTState_t after;
    SSFFSOutcome_t outcome;
    uint32_t f = (op == UT_OP_REPLACE) ? 1u : 0;
    uint32_t h;
    uint32_t cut;
    bool isDone;

    for (h = 0; h < 2u; h++)
    {
        for (cut = 0, isDone = false; isDone == false; cut += UT_STEP)
        {
            snprintf(_utWhere, sizeof(_utWhere), "damaged half %u, op %d cut at %u",
                     (unsigned int)h, (int)op, (unsigned int)cut);
            _UTDevice(2u, _utImage, cut);
            SSFFSSimFlipBit(&_utSim, _UTFileAt(&_utOld, f, h) + 5u, 4u);
            UT_CHECK(_UTMount(&outcome) && (outcome == SSF_FS_OUTCOME_DEGRADED));
            st = _utOld;
            after = _UTAfter(op, st);
            SSFFSSimCutAt(&_utSim, cut, SSF_FS_SIM_CUT_CLEAN);
            isDone = _UTRun(op, &st, &outcome) && (outcome == SSF_FS_OUTCOME_OK);
            SSFFSSimPowerOn(&_utSim);
            SSFFSSimDisarm(&_utSim);
            SSFFSUnmount(&_utVol);
            UT_CHECK(_UTMount(&outcome));
            if (_UTHas(&st) == false) st = after;
            _UTGoOn(st);
        }
    }
}

/* --------------------------------------------------------------------------------------------- */
/* HR05, HT03: damage to either half of a mounted volume is found and mended by the next call.   */
/* --------------------------------------------------------------------------------------------- */
static void _UTLateDamage(void)
{
    SSFFSOutcome_t outcome;
    SSFFSStat_t stat;
    SSFFSSimCounters_t c;
    size_t len;
    uint32_t at;
    uint32_t h;
    uint32_t place;
    uint32_t op;
    bool isInUse;

    for (h = 0; h < 2u; h++)
    {
        for (place = 0; place < 3u; place++)
        {
            for (op = 0; op < 4u; op++)
            {
                snprintf(_utWhere, sizeof(_utWhere), "late damage half %u place %u op %u",
                         (unsigned int)h, (unsigned int)place, (unsigned int)op);
                _UTDevice(2u, _utImage, 0);
                UT_CHECK(_UTMount(&outcome) && (outcome == SSF_FS_OUTCOME_OK));
                /* The directory, the mark or a file */
                at = (place == 0) ? 50u : SSF_FS_MARK_OFFSET(3u);
                if (place == 2u) at = _UTFileAt(&_utOld, 1u, 0) + 9u;
                SSFFSSimFlipBit(&_utSim, (h * UT_HALF(2u)) + at, 2u);
                isInUse = (h == 0) && (place == 2u);
                if (op == 1u) UT_CHECK(_UTWrite(0, _utOld.ver[0], &outcome));
                else if (op == 2u)
                {
                    UT_CHECK(SSFFSRemove(&_utVol, "none", &outcome) &&
                             (outcome == SSF_FS_OUTCOME_NOT_FOUND));
                    outcome = SSF_FS_OUTCOME_OK;
                }
                else if (op == 3u)
                {
                    /* A read tells it only if it met the damage, and Stat then does too */
                    UT_CHECK(SSFFSReadFile(&_utVol, _utName[1], _utBuf, sizeof(_utBuf), &len,
                                           &outcome));
                    UT_CHECK(outcome == (isInUse ? SSF_FS_OUTCOME_DEGRADED : SSF_FS_OUTCOME_OK));
                    SSFFSStat(&_utVol, &stat);
                    UT_CHECK(stat.isMatching != isInUse);
                }
                if ((op == 0) || (op == 3u)) UT_CHECK(SSFFSRepair(&_utVol, &outcome));
                UT_CHECK(outcome == SSF_FS_OUTCOME_OK);
                SSFFSStat(&_utVol, &stat);
                UT_CHECK(stat.isMatching);
                UT_CHECK(memcmp(_utMem, &_utMem[UT_HALF(2u)], UT_HALF(2u)) == 0);
                UT_CHECK(SSFFSRepair(&_utVol, &outcome) && (outcome == SSF_FS_OUTCOME_UNCHANGED));
                UT_CHECK(_UTHas(&_utOld));
                SSFFSUnmount(&_utVol);
            }
        }
    }
    /* A copy that is damaged and one that does not read now: DEVICE, which may pass */
    snprintf(_utWhere, sizeof(_utWhere), "late damage, then a failed read");
    _UTDevice(2u, _utImage, 0);
    UT_CHECK(_UTMount(&outcome));
    at = _UTFileAt(&_utOld, 1u, 0) + 9u;
    SSFFSSimFlipBit(&_utSim, at, 2u);
    SSFFSSimReadFaultAt(&_utSim, UT_HALF(2u) + at, 0, SSF_FS_SIM_READ_FAULT_FAIL);
    UT_CHECK((SSFFSReadFile(&_utVol, _utName[1], _utBuf, sizeof(_utBuf), &len, &outcome) ==
              false) && (outcome == SSF_FS_OUTCOME_DEVICE) && (len == 0));
    SSFFSSimDisarm(&_utSim);
    UT_CHECK(SSFFSReadFile(&_utVol, _utName[1], _utBuf, sizeof(_utBuf), &len, &outcome) &&
             (outcome == SSF_FS_OUTCOME_DEGRADED));
    SSFFSUnmount(&_utVol);
    /* A Repair cut after its first half: the same files under two directories do not match */
    snprintf(_utWhere, sizeof(_utWhere), "Repair, first half only");
    for (op = 0; op < 2u; op++)
    {
        _UTDevice(2u, _utImage, 0);
        SSFFSSimFlipBit(&_utSim, UT_HALF(2u) + at, 2u);
        UT_CHECK(_UTMount(&outcome) && (outcome == SSF_FS_OUTCOME_DEGRADED));
        /* Both halves take the same ops: the cut is at the first op of the second */
        if (op != 0) SSFFSSimCutAt(&_utSim, (uint32_t)(c.programs + c.erases) / 2u,
                                   SSF_FS_SIM_CUT_CLEAN);
        SSFFSSimResetCounters(&_utSim);
        (void)SSFFSRepair(&_utVol, &outcome);
        SSFFSSimGetCounters(&_utSim, &c);
        SSFFSSimPowerOn(&_utSim);
        SSFFSSimDisarm(&_utSim);
        _UTRemount((op == 0) ? SSF_FS_OUTCOME_OK : SSF_FS_OUTCOME_DEGRADED);
        UT_CHECK(_UTHas(&_utOld));
        UT_CHECK(SSFFSRepair(&_utVol, &outcome) &&
                 (outcome == ((op == 0) ? SSF_FS_OUTCOME_UNCHANGED : SSF_FS_OUTCOME_OK)));
        SSFFSUnmount(&_utVol);
    }
}

/* --------------------------------------------------------------------------------------------- */
/* HT04: Mount takes half 1 and reads its directory twice; one bad read is never believed.      */
/* --------------------------------------------------------------------------------------------- */
static void _UTSecondHalfMounts(void)
{
    SSFFSOutcome_t outcome;
    uint32_t used;
    uint32_t at;
    uint32_t nth;

    for (used = UT_HALF(2u); (used > 0) && (_utImage[used - 1u] == 0xffu); used--) {}
    for (at = 0; at < used; at += 3u * UT_STEP)
    {
        for (nth = 0; nth < 8u; nth++)
        {
            snprintf(_utWhere, sizeof(_utWhere), "half 1 Mount, bad read at %u nth %u",
                     (unsigned int)at, (unsigned int)nth);
            _UTDevice(2u, _utImage, 0);
            /* A damaged file makes half 0 the worse one */
            _utMem[_UTFileAt(&_utOld, 0, 0) + 7u] ^= 0x10u;
            SSFFSSimReadFaultAt(&_utSim, UT_HALF(2u) + at, nth, (((at + nth) & 1u) != 0) ?
                                SSF_FS_SIM_READ_FAULT_FLIP : SSF_FS_SIM_READ_FAULT_FAIL);
            if (_UTMount(&outcome) == false)
            {
                UT_CHECK(outcome == SSF_FS_OUTCOME_DEVICE);
                SSFFSSimDisarm(&_utSim);
                UT_CHECK(_UTMount(&outcome));
            }
            SSFFSSimDisarm(&_utSim);
            UT_CHECK(_UTHas(&_utOld));
            _UTGoOn(_utOld);
        }
    }
}

/* --------------------------------------------------------------------------------------------- */
/* HR03: the one half with a directory is taken, without its mark and with a damaged file.       */
/* --------------------------------------------------------------------------------------------- */
static void _UTLoneHalf(void)
{
    SSFFSOutcome_t outcome;
    size_t len;

    snprintf(_utWhere, sizeof(_utWhere), "lone half");
    _UTDevice(2u, _utImage, 0);
    _utMem[20] ^= 1u;
    memset(&_utMem[UT_HALF(2u) + SSF_FS_MARK_OFFSET(3u)], 0xff, SSF_FS_PROGRAM_UNIT);
    _utMem[_UTFileAt(&_utOld, 0, 1u) + 3u] ^= 4u;
    UT_CHECK(_UTMount(&outcome) && (outcome == SSF_FS_OUTCOME_DEGRADED));
    UT_CHECK((SSFFSReadFile(&_utVol, _utName[0], _utBuf, sizeof(_utBuf), &len, &outcome) ==
              false) && (outcome == SSF_FS_OUTCOME_CORRUPT));
    UT_CHECK(SSFFSReadFile(&_utVol, _utName[1], _utBuf, sizeof(_utBuf), &len, &outcome));
    UT_CHECK(_UTWrite(0, _utOld.ver[0], &outcome) && (outcome == SSF_FS_OUTCOME_OK));
    _UTRemount(SSF_FS_OUTCOME_OK);
    UT_CHECK(_UTHas(&_utOld));
    SSFFSUnmount(&_utVol);
}

/* --------------------------------------------------------------------------------------------- */
/* HR05: with halves that do not match, a call with nothing to do repairs first, or says DEVICE. */
/* --------------------------------------------------------------------------------------------- */
static void _UTUnmatched(void)
{
    SSFFSOutcome_t outcome;
    uint32_t h;
    uint32_t op;
    uint32_t isFail;
    bool r;

    for (h = 0; h < 2u; h++)
    {
        for (op = 0; op < 3u; op++)
        {
            for (isFail = 0; isFail < 2u; isFail++)
            {
                snprintf(_utWhere, sizeof(_utWhere), "unmatched half %u op %u fail %u",
                         (unsigned int)h, (unsigned int)op, (unsigned int)isFail);
                _UTDevice(2u, _utImage, 0);
                SSFFSSimFlipBit(&_utSim, (h * UT_HALF(2u)) + 50u, 1u);
                UT_CHECK(_UTMount(&outcome) && (outcome == SSF_FS_OUTCOME_DEGRADED));
                if (isFail != 0) SSFFSSimFailKindAt(&_utSim, 0, SSF_FS_SIM_FAIL_CLEAN);
                if (op == 0) r = _UTWrite(0, _utOld.ver[0], &outcome);
                else if (op == 1u) r = SSFFSRemove(&_utVol, "none", &outcome);
                else r = SSFFSRepair(&_utVol, &outcome);
                SSFFSSimDisarm(&_utSim);
                UT_CHECK(r == (isFail == 0));
                if (isFail != 0) UT_CHECK(outcome == SSF_FS_OUTCOME_DEVICE);
                else UT_CHECK(outcome == ((op == 1u) ? SSF_FS_OUTCOME_NOT_FOUND :
                                                       SSF_FS_OUTCOME_OK));
                UT_CHECK(_UTHas(&_utOld));
                _UTRemount((isFail == 0) ? SSF_FS_OUTCOME_OK : SSF_FS_OUTCOME_DEGRADED);
                _UTGoOn(_utOld);
            }
        }
    }
}

/* --------------------------------------------------------------------------------------------- */
/* HN04: a sector that never erases, or a unit that never programs, leaves every file readable.  */
/* --------------------------------------------------------------------------------------------- */
static void _UTBadForGood(void)
{
    UTState_t st;
    SSFFSOutcome_t outcome;
    uint32_t h;
    uint32_t n;
    uint32_t isUnit;

    for (h = 0; h < 2u; h++)
    {
        for (isUnit = 0; isUnit < 2u; isUnit++)
        {
            snprintf(_utWhere, sizeof(_utWhere), "bad for good half %u unit %u", (unsigned int)h,
                     (unsigned int)isUnit);
            _UTDevice(2u, _utImage, 0);
            st = _utOld;
            if (isUnit != 0) UT_CHECK(SSFFSSimSetBadProgram(&_utSim, h * UT_HALF(2u)));
            else UT_CHECK(SSFFSSimSetBadErase(&_utSim, h * UT_HALF(2u)));
            UT_CHECK(_UTMount(&outcome) && (outcome == SSF_FS_OUTCOME_OK));
            for (n = 0; n < 3u; n++)
            {
                /* Half 1 is written first, so only a fault in half 0 lets one change through */
                if (_UTWrite(1u, 4u + n, &outcome))
                {
                    UT_CHECK((h == 0) && (n == 0) && (outcome == SSF_FS_OUTCOME_DEGRADED));
                    st.ver[1] = (uint8_t)(4u + n);
                }
                else UT_CHECK(((h == 1u) || (n > 0)) && (outcome == SSF_FS_OUTCOME_DEVICE));
                UT_CHECK(_UTHas(&st));
                SSFFSUnmount(&_utVol);
                UT_CHECK(_UTMount(&outcome) && _UTHas(&st));
            }
            SSFFSUnmount(&_utVol);
        }
    }
}

/* --------------------------------------------------------------------------------------------- */
/* The first Format of a blank device cut anywhere: Mount says so or gives it, and never more.   */
/* --------------------------------------------------------------------------------------------- */
static void _UTFirstFormat(void)
{
    UTState_t none;
    SSFFSOutcome_t outcome;
    uint32_t cut;
    int kind;
    bool isDone = false;

    memset(&none, 0, sizeof(none));
    for (cut = 0; isDone == false; cut += UT_STEP)
    {
        for (kind = SSF_FS_SIM_CUT_MIN + 1; kind < SSF_FS_SIM_CUT_MAX; kind++)
        {
            snprintf(_utWhere, sizeof(_utWhere), "first Format cut at %u kind %d",
                     (unsigned int)cut, kind);
            _UTDevice(2u, NULL, cut);
            SSFFSSimCutAt(&_utSim, cut, (SSFFSSimCut_t)kind);
            isDone = _UTFormat(&outcome) && (outcome == SSF_FS_OUTCOME_OK);
            SSFFSSimPowerOn(&_utSim);
            SSFFSSimDisarm(&_utSim);
            if (_UTMount(&outcome) == false)
            {
                UT_CHECK((isDone == false) && (outcome == SSF_FS_OUTCOME_NOT_FORMATTED));
                UT_CHECK(_UTFormat(&outcome) && (outcome == SSF_FS_OUTCOME_OK));
                UT_CHECK(_UTMount(&outcome) && (outcome == SSF_FS_OUTCOME_OK));
            }
            UT_CHECK(_UTHas(&none));
            if (UT_ROOMY) _UTGoOn(none);
            else SSFFSUnmount(&_utVol);
        }
    }
}

/* --------------------------------------------------------------------------------------------- */
/* HA10, HA11, HA15, HA16, HA22: outcomes, space to the byte, misuse, other builds, keys.        */
/* --------------------------------------------------------------------------------------------- */
static void _UTSpace(void)
{
    SSFFSOutcome_t outcome;
    SSFFSStat_t stat;
    SSFFSSimCounters_t c;
    char name[SSF_FS_NAME_MAX_LEN + 1u];
    size_t len;
    size_t most;
    uint32_t i;
    uint32_t j;
    uint32_t differ;
    uint16_t count;
    uint8_t b;

    for (count = 2u; count <= UT_SECTORS; count += 2u)
    {
        snprintf(_utWhere, sizeof(_utWhere), "space, %u sectors", (unsigned int)count);
        _UTDevice(count, NULL, 0);
        UT_CHECK(_UTFormat(&outcome) && _UTMount(&outcome));
        SSFFSStat(&_utVol, &stat);
        UT_CHECK((stat.totalBytes == UT_HALF(count)) && (stat.fileCount == 0) &&
                 (stat.maxFiles == SSF_FS_MAX_FILES) && (stat.encrypted == _utIsKeyed) &&
                 stat.isMatching && (stat.generation == 1u));
        most = stat.maxWriteBytes;
        UT_CHECK(most == (UT_HALF(count) - SSF_FS_FILES_OFFSET(1u)));
        for (i = 0; i < UT_MEM_SIZE; i++) _utImage[i] = (uint8_t)((i * 13u) ^ (i >> 8));
        SSFFSSimResetCounters(&_utSim);
        UT_CHECK((SSFFSWriteFile(&_utVol, "big", _utImage, most + 1u, &outcome) == false) &&
                 (outcome == SSF_FS_OUTCOME_FULL));
        UT_CHECK((SSFFSWriteFile(&_utVol, "big", _utImage, SIZE_MAX, &outcome) == false) &&
                 (outcome == SSF_FS_OUTCOME_FULL));
        SSFFSSimGetCounters(&_utSim, &c);
        UT_CHECK((c.programs == 0) && (c.erases == 0));
        /* A file over several sectors, and a replace of it with no room to spare */
        UT_CHECK(SSFFSWriteFile(&_utVol, "big", _utImage, most, &outcome));
        /* Filled to its last byte it mounts */
        _UTRemount(SSF_FS_OUTCOME_OK);
        UT_CHECK(SSFFSReadFile(&_utVol, "big", _utBuf, sizeof(_utBuf), &len, &outcome) &&
                 (len == most) && (memcmp(_utBuf, _utImage, len) == 0));
        UT_CHECK(SSFFSWriteFile(&_utVol, "big", &_utImage[1], most - 1u, &outcome) &&
                 (outcome == SSF_FS_OUTCOME_OK));
        _UTRemount(SSF_FS_OUTCOME_OK);
        UT_CHECK(SSFFSReadFile(&_utVol, "big", _utBuf, sizeof(_utBuf), &len, &outcome) &&
                 (len == (most - 1u)) && (memcmp(_utBuf, &_utImage[1], len) == 0));
        SSFFSStat(&_utVol, &stat);
        UT_CHECK(stat.maxWriteBytes == 0);
#if SSF_FS_MAX_FILES > 1u
        UT_CHECK((SSFFSWriteFile(&_utVol, "x", _utImage, 0, &outcome) == false) &&
                 (outcome == SSF_FS_OUTCOME_FULL));
#endif
        /* Remove works on a full volume */
        UT_CHECK(SSFFSRemove(&_utVol, "big", &outcome) && (outcome == SSF_FS_OUTCOME_OK));
        UT_CHECK(SSFFSRemove(&_utVol, "big", &outcome) && (outcome == SSF_FS_OUTCOME_NOT_FOUND));
        /* A file of one byte: zeros up to the program unit, and with a key not stored as it is */
        differ = 0;
        for (i = 0; i < 4u; i++)
        {
            b = (uint8_t)(0x30u + i);
            UT_CHECK(SSFFSWriteFile(&_utVol, "o", &b, 1u, &outcome) &&
                     (outcome == SSF_FS_OUTCOME_OK));
            if (_utMem[SSF_FS_FILES_OFFSET(1u)] != b) differ++;
            for (j = 1u; j < SSF_FS_PROGRAM_UNIT; j++)
            { UT_CHECK(_utMem[SSF_FS_FILES_OFFSET(1u) + j] == 0); }
            _UTRemount(SSF_FS_OUTCOME_OK);
            _utBuf[0] = 0;
            UT_CHECK(SSFFSReadFile(&_utVol, "o", _utBuf, 1u, &len, &outcome) && (len == 1u) &&
                     (_utBuf[0] == b));
        }
        UT_CHECK((differ != 0) == _utIsKeyed);
        UT_CHECK(SSFFSRemove(&_utVol, "o", &outcome) && (outcome == SSF_FS_OUTCOME_OK));
        /* A second file of just what Stat says */
#if SSF_FS_MAX_FILES > 1u
        UT_CHECK(SSFFSWriteFile(&_utVol, "one", _utImage, 101u, &outcome));
        SSFFSStat(&_utVol, &stat);
        most = stat.maxWriteBytes;
        UT_CHECK((SSFFSWriteFile(&_utVol, "two", _utImage, most + 1u, &outcome) == false) &&
                 (outcome == SSF_FS_OUTCOME_FULL));
        UT_CHECK(SSFFSWriteFile(&_utVol, "two", _utImage, most, &outcome));
        UT_CHECK(SSFFSRemove(&_utVol, "two", NULL) && SSFFSRemove(&_utVol, "one", NULL));
        /* Full to the byte beside a file of no bytes, which has room to be written again */
        UT_CHECK(SSFFSWriteFile(&_utVol, "one", _utImage, 0, &outcome));
        SSFFSStat(&_utVol, &stat);
        UT_CHECK(SSFFSWriteFile(&_utVol, "two", _utImage, stat.maxWriteBytes, &outcome));
        UT_CHECK(SSFFSWriteFile(&_utVol, "one", _utImage, 0, &outcome) &&
                 (outcome == SSF_FS_OUTCOME_UNCHANGED));
        _UTRemount(SSF_FS_OUTCOME_OK);
        UT_CHECK(SSFFSRemove(&_utVol, "two", NULL) && SSFFSRemove(&_utVol, "one", NULL));
#endif
        /* As many files as the index holds */
        for (i = 0; i < SSF_FS_MAX_FILES; i++)
        {
            if (((i + 1u) * 64u) > (UT_HALF(count) / 2u)) break;
            snprintf(name, sizeof(name), "f%u", (unsigned int)i);
            UT_CHECK(SSFFSWriteFile(&_utVol, name, _utImage, i % 9u, &outcome));
        }
        if (i == SSF_FS_MAX_FILES)
        {
            UT_CHECK((SSFFSWriteFile(&_utVol, "more", _utImage, 1u, &outcome) == false) &&
                     (outcome == SSF_FS_OUTCOME_TOO_MANY_FILES));
            SSFFSStat(&_utVol, &stat);
            UT_CHECK((stat.maxWriteBytes == 0) && (stat.fileCount == SSF_FS_MAX_FILES));
            UT_CHECK(SSFFSWriteFile(&_utVol, "f0", _utImage, 20u, &outcome));
            /* HA14: a full directory mounts, and gives up its first entry */
            _UTRemount(SSF_FS_OUTCOME_OK);
            UT_CHECK(SSFFSRemove(&_utVol, "f0", &outcome) && (outcome == SSF_FS_OUTCOME_OK));
            if (SSF_FS_MAX_FILES > 1u)
            {
                UT_CHECK(SSFFSReadFile(&_utVol, "f1", _utBuf, 1u, &len, &outcome) && (len == 1u) &&
                         (_utBuf[0] == _utImage[0]));
            }
            _UTRemount(SSF_FS_OUTCOME_OK);
            SSFFSStat(&_utVol, &stat);
            UT_CHECK(stat.fileCount == (SSF_FS_MAX_FILES - 1u));
            for (i = 1u; i < SSF_FS_MAX_FILES; i++)
            {
                snprintf(name, sizeof(name), "f%u", (unsigned int)i);
                UT_CHECK(SSFFSSize(&_utVol, name, &len, NULL) && (len == (i % 9u)));
            }
        }
        SSFFSUnmount(&_utVol);
    }
}

static void _UTCalls(void)
{
    UTState_t st = _utOld;
    SSFFSOutcome_t outcome;
    SSFFSSimCounters_t c;
    char name[SSF_FS_NAME_MAX_LEN + 1u];
    size_t len;
    uint32_t i;

    snprintf(_utWhere, sizeof(_utWhere), "calls");
    _UTDevice(2u, _utImage, 0);
    UT_CHECK(_UTMount(&outcome) && (outcome == SSF_FS_OUTCOME_OK) && _UTHas(&st));
    /* HA10: no flash activity without a change, and none in Unmount */
    SSFFSSimResetCounters(&_utSim);
    for (i = 0; i < UT_FILES; i++)
    {
        if (st.ver[i] != 0)
        { UT_CHECK(_UTWrite(i, st.ver[i], &outcome) && (outcome == SSF_FS_OUTCOME_UNCHANGED)); }
    }
    UT_CHECK(SSFFSRemove(&_utVol, "none", &outcome) && (outcome == SSF_FS_OUTCOME_NOT_FOUND));
    UT_CHECK(SSFFSRepair(&_utVol, &outcome) && (outcome == SSF_FS_OUTCOME_UNCHANGED));
    UT_CHECK(SSFFSRepair(&_utVol, NULL));
    SSFFSSimGetCounters(&_utSim, &c);
    UT_CHECK((c.programs == 0) && (c.erases == 0));
    /* Same length, one bit changed: not unchanged */
    len = _UTData(0, 1u, _utBuf);
    _utBuf[len - 1u] ^= 1u;
    UT_CHECK(SSFFSWriteFile(&_utVol, _utName[0], _utBuf, len, &outcome) &&
             (outcome == SSF_FS_OUTCOME_OK));
    UT_CHECK(_UTWrite(0, 1u, &outcome) && _UTHas(&st));
    /* Buffer too small, by one and by all, and just right */
    memset(_utBuf, 0x55, 600u);
    UT_CHECK((SSFFSReadFile(&_utVol, _utName[0], _utBuf, 96u, &len, &outcome) == false) &&
             (outcome == SSF_FS_OUTCOME_BUF_TOO_SMALL) && (len == 97u) && (_utBuf[0] == 0x55u));
    UT_CHECK(SSFFSReadFile(&_utVol, _utName[0], _utBuf, 97u, &len, &outcome) && (len == 97u) &&
             (_utBuf[97] == 0x55u));
    /* ListNext from a name that is not there */
    strcpy(name, "a.zzz");
    UT_CHECK(SSFFSListNext(&_utVol, name, sizeof(name), NULL, NULL) &&
             (strcmp(name, _utName[1]) == 0));
    SSFFSUnmount(&_utVol);
    for (i = 0; i < sizeof(_utVol); i++) UT_CHECK(((const uint8_t *)&_utVol)[i] == 0);
}

static void _UTMisuse(void)
{
    SSFFSOutcome_t outcome;
    SSFFSStat_t stat;
    char name[SSF_FS_NAME_MAX_LEN + 1u] = "a";
    uint8_t b = 0;
    size_t len;

    snprintf(_utWhere, sizeof(_utWhere), "misuse");
    _UTDevice(4u, NULL, 0);
    SSF_ASSERT_TEST(SSFFSFormat(NULL, 2u, NULL, 0, NULL, &outcome));
    SSF_ASSERT_TEST(SSFFSFormat(&_utSim, 0, NULL, 0, NULL, &outcome));
    SSF_ASSERT_TEST(SSFFSFormat(&_utSim, 1u, NULL, 0, NULL, &outcome));
    SSF_ASSERT_TEST(SSFFSFormat(&_utSim, 3u, NULL, 0, NULL, &outcome));
    SSF_ASSERT_TEST(SSFFSFormat(&_utSim, 6u, NULL, 0, NULL, &outcome));
    SSF_ASSERT_TEST(SSFFSFormat(&_utSim, 2u, NULL, 1u, NULL, &outcome));
    SSF_ASSERT_TEST(SSFFSFormat(&_utSim, 2u, _utKey, 31u, _utSalt, &outcome));
    SSF_ASSERT_TEST(SSFFSFormat(&_utSim, 2u, _utKey, sizeof(_utKey), NULL, &outcome));
    SSF_ASSERT_TEST(SSFFSFormat(&_utSim, 2u, NULL, 0, _utSalt, &outcome));
    SSF_ASSERT_TEST(SSFFSMount(NULL, &_utSim, 2u, NULL, 0, &outcome));
    SSF_ASSERT_TEST(SSFFSMount(&_utVol, NULL, 2u, NULL, 0, &outcome));
    SSF_ASSERT_TEST(SSFFSMount(&_utVol, &_utSim, 3u, NULL, 0, &outcome));
    SSF_ASSERT_TEST(SSFFSMount(&_utVol, &_utSim, 2u, _utKey, 16u, &outcome));
    /* Not mounted */
    SSF_ASSERT_TEST(SSFFSUnmount(&_utVol));
    SSF_ASSERT_TEST(SSFFSStat(&_utVol, &stat));
    SSF_ASSERT_TEST(SSFFSReadFile(&_utVol, "a", &b, 1u, &len, &outcome));
    SSF_ASSERT_TEST(SSFFSWriteFile(&_utVol, "a", &b, 1u, &outcome));
    SSF_ASSERT_TEST(SSFFSSize(&_utVol, "a", &len, &outcome));
    SSF_ASSERT_TEST(SSFFSRemove(&_utVol, "a", &outcome));
    SSF_ASSERT_TEST(SSFFSListNext(&_utVol, name, sizeof(name), &len, &outcome));
    SSF_ASSERT_TEST(SSFFSRepair(&_utVol, &outcome));
    _utSectors = 2u;
    UT_CHECK(_UTFormat(&outcome) && _UTMount(&outcome));
    SSF_ASSERT_TEST(SSFFSMount(&_utVol, &_utSim, 2u, NULL, 0, &outcome));
    SSF_ASSERT_TEST(SSFFSUnmount(NULL));
    SSF_ASSERT_TEST(SSFFSStat(NULL, &stat));
    SSF_ASSERT_TEST(SSFFSStat(&_utVol, NULL));
    SSF_ASSERT_TEST(SSFFSReadFile(NULL, "a", &b, 1u, &len, &outcome));
    SSF_ASSERT_TEST(SSFFSReadFile(&_utVol, NULL, &b, 1u, &len, &outcome));
    SSF_ASSERT_TEST(SSFFSReadFile(&_utVol, "", &b, 1u, &len, &outcome));
    SSF_ASSERT_TEST(SSFFSReadFile(&_utVol, "a", NULL, 1u, &len, &outcome));
    SSF_ASSERT_TEST(SSFFSReadFile(&_utVol, "a", &b, 1u, NULL, &outcome));
    SSF_ASSERT_TEST(SSFFSWriteFile(NULL, "a", &b, 1u, &outcome));
    SSF_ASSERT_TEST(SSFFSWriteFile(&_utVol, "0123456789abcdef", &b, 1u, &outcome));
    SSF_ASSERT_TEST(SSFFSWriteFile(&_utVol, "a/b", &b, 1u, &outcome));
    SSF_ASSERT_TEST(SSFFSWriteFile(&_utVol, "a", NULL, 1u, &outcome));
    SSF_ASSERT_TEST(SSFFSSize(NULL, "a", &len, &outcome));
    SSF_ASSERT_TEST(SSFFSSize(&_utVol, "a b", &len, &outcome));
    /* HA16: the characters beside each range of a name's are not in it, and its ends are */
    SSF_ASSERT_TEST(SSFFSSize(&_utVol, "@", &len, &outcome));
    SSF_ASSERT_TEST(SSFFSSize(&_utVol, "[", &len, &outcome));
    SSF_ASSERT_TEST(SSFFSSize(&_utVol, "`", &len, &outcome));
    SSF_ASSERT_TEST(SSFFSSize(&_utVol, "{", &len, &outcome));
    SSF_ASSERT_TEST(SSFFSSize(&_utVol, "/", &len, &outcome));
    SSF_ASSERT_TEST(SSFFSSize(&_utVol, ":", &len, &outcome));
    UT_CHECK((SSFFSSize(&_utVol, "AZaz09._-", &len, &outcome) == false) &&
             (outcome == SSF_FS_OUTCOME_NOT_FOUND));
    SSF_ASSERT_TEST(SSFFSSize(&_utVol, "a", NULL, &outcome));
    SSF_ASSERT_TEST(SSFFSRemove(NULL, "a", &outcome));
    SSF_ASSERT_TEST(SSFFSRemove(&_utVol, "", &outcome));
    SSF_ASSERT_TEST(SSFFSListNext(NULL, name, sizeof(name), &len, &outcome));
    SSF_ASSERT_TEST(SSFFSListNext(&_utVol, NULL, sizeof(name), &len, &outcome));
    SSF_ASSERT_TEST(SSFFSListNext(&_utVol, name, sizeof(name) - 1u, &len, &outcome));
    SSF_ASSERT_TEST(SSFFSRepair(NULL, &outcome));
    SSFFSUnmount(&_utVol);
}

/* --------------------------------------------------------------------------------------------- */
/* Gives the directory at offset at of _utMem the CRC its bytes have now.                        */
/* --------------------------------------------------------------------------------------------- */
static void _UTFixCRC(uint32_t at)
{
    uint32_t size = SSF_FS_DIR_SIZE((uint32_t)_utMem[at + 14u] + ((uint32_t)_utMem[at + 15u] << 8));
    uint32_t crc;
    uint8_t i;

    if (size > SSF_FS_SECTOR_SIZE) return;
    crc = SSFCRC32(&_utMem[at], size - 4u, SSF_CRC32_INITIAL);
    for (i = 0; i < 4u; i++) _utMem[at + (size - 4u) + i] = (uint8_t)(crc >> (8u * i));
}

static void _UTOtherBuilds(void)
{
    /* Header byte, bit, and what Mount says when both halves have it changed */
    static const struct { uint8_t at; uint8_t bit; SSFFSOutcome_t outcome; } row[] =
    {
        { 0, 0x01u, SSF_FS_OUTCOME_NOT_FORMATTED }, { 4u, 0x02u, SSF_FS_OUTCOME_MISMATCH },
        { 5u, 0x02u, SSF_FS_OUTCOME_MISMATCH },        /* A flag this version does not know */
        { 6u, 0x40u, SSF_FS_OUTCOME_MISMATCH }, { 7u, 0x10u, SSF_FS_OUTCOME_MISMATCH },
        { 10u, 0x04u, SSF_FS_OUTCOME_MISMATCH }, { 12u, 0x04u, SSF_FS_OUTCOME_MISMATCH },
#if (SSF_FS_MAX_FILES < 64u) && (SSF_FS_SECTOR_SIZE >= 4096u)
        { 14u, 0x40u, SSF_FS_OUTCOME_TOO_MANY_FILES },
#endif
        { 15u, 0x80u, SSF_FS_OUTCOME_NOT_FORMATTED }   /* More than fit a half: no directory */
    };
    SSFFSOutcome_t outcome;
    uint32_t i;
    uint32_t h;

    for (i = 0; i < (sizeof(row) / sizeof(row[0])); i++)
    {
        snprintf(_utWhere, sizeof(_utWhere), "other build, row %u", (unsigned int)i);
        for (h = 0; h < 3u; h++)
        {
            _UTDevice(2u, _utImage, 0);
            if (h != 1u) { _utMem[row[i].at] ^= row[i].bit; _UTFixCRC(0); }
            if (h != 0)
            {
                _utMem[UT_HALF(2u) + row[i].at] ^= row[i].bit;
                _UTFixCRC(UT_HALF(2u));
            }
            /* In one half only it is damage, and the other serves */
            if (h != 2u)
            {
                UT_CHECK(_UTMount(&outcome) && (outcome == SSF_FS_OUTCOME_DEGRADED) &&
                         _UTHas(&_utOld));
                SSFFSUnmount(&_utVol);
            }
            else UT_CHECK((_UTMount(&outcome) == false) && (outcome == row[i].outcome));
        }
    }
    _UTDevice(2u, NULL, 0);
    UT_CHECK((_UTMount(&outcome) == false) && (outcome == SSF_FS_OUTCOME_NOT_FORMATTED));
    /* Without its CRC a directory says nothing of the build: a cut first Format leaves that */
    _UTDevice(2u, _utImage, 0);
    _utMem[4] ^= 0x02u;
    _utMem[UT_HALF(2u) + 4u] ^= 0x02u;
    UT_CHECK((_UTMount(&outcome) == false) && (outcome == SSF_FS_OUTCOME_NOT_FORMATTED));
    /* A Mount of fewer sectors than Format had */
    _UTDevice(4u, NULL, 0);
    UT_CHECK(_UTFormat(&outcome));
    _utSectors = 2u;
    UT_CHECK((_UTMount(&outcome) == false) && (outcome == SSF_FS_OUTCOME_MISMATCH));
}

/* --------------------------------------------------------------------------------------------- */
/* HA14, HA15: directories no Format or change makes, with good CRCs; what one half says.       */
/* --------------------------------------------------------------------------------------------- */
static void _UTForged(void)
{
    SSFFSOutcome_t outcome;
    SSFFSStat_t stat;
    char name[SSF_FS_NAME_MAX_LEN + 1u];
    uint32_t count;
    uint32_t h;
    uint32_t i;
    uint32_t at;

    snprintf(_utWhere, sizeof(_utWhere), "forged");
    /* The most entries whose directory fits a half, when the files would start past its end */
    for (count = 0; SSF_FS_DIR_SIZE(count + 1u) <= UT_HALF(2u); count++) {}
    if ((count <= SSF_FS_MAX_FILES) && (SSF_FS_FILES_OFFSET(count) > UT_HALF(2u)))
    {
        _UTDevice(2u, NULL, 0);
        UT_CHECK(_UTFormat(&outcome));
        for (h = 0; h < 2u; h++)
        {
            at = h * UT_HALF(2u);
            _utMem[at + 14u] = (uint8_t)count;
            _utMem[at + 15u] = (uint8_t)(count >> 8);
            memset(&_utMem[at + SSF_FS_HEADER_SIZE], 0,
                   SSF_FS_DIR_SIZE(count) - SSF_FS_HEADER_SIZE);
            for (i = 0; i < count; i++)
            {
                snprintf((char *)&_utMem[at + SSF_FS_HEADER_SIZE + (i * SSF_FS_ENTRY_SIZE)],
                         SSF_FS_NAME_MAX_LEN, "n%05u", (unsigned int)i);
            }
            _UTFixCRC(at);
        }
        UT_CHECK((_UTMount(&outcome) == false) && (outcome == SSF_FS_OUTCOME_NOT_FORMATTED));
    }
#if SSF_FS_MAX_FILES > 1u
    /* The same name twice */
    _UTDevice(2u, NULL, 0);
    UT_CHECK(_UTFormat(&outcome) && _UTMount(&outcome));
    UT_CHECK(SSFFSWriteFile(&_utVol, "a", _utBuf, 0, &outcome));
    UT_CHECK(SSFFSWriteFile(&_utVol, "b", _utBuf, 0, &outcome));
    SSFFSUnmount(&_utVol);
    for (h = 0; h < 2u; h++)
    {
        at = h * UT_HALF(2u);
        UT_CHECK(_utMem[at + SSF_FS_HEADER_SIZE + SSF_FS_ENTRY_SIZE] == (uint8_t)'b');
        _utMem[at + SSF_FS_HEADER_SIZE + SSF_FS_ENTRY_SIZE] = (uint8_t)'a';
        _UTFixCRC(at);
    }
    UT_CHECK((_UTMount(&outcome) == false) && (outcome == SSF_FS_OUTCOME_NOT_FORMATTED));
#endif
    /* Half 1 alone has a reason that is not NOT_FORMATTED: it is the one told */
    _UTDevice(2u, NULL, 0);
    UT_CHECK(_UTFormat(&outcome));
    memset(_utMem, 0xff, UT_HALF(2u));
    _utMem[UT_HALF(2u) + 4u] ^= 0x02u;
    _UTFixCRC(UT_HALF(2u));
    UT_CHECK((_UTMount(&outcome) == false) && (outcome == SSF_FS_OUTCOME_MISMATCH));
    /* One half that does not read beside a blank one: a cut first Format leaves that */
    _UTDevice(2u, NULL, 0);
    SSFFSSimReadFaultAt(&_utSim, 0, 0, SSF_FS_SIM_READ_FAULT_FAIL);
    UT_CHECK((_UTMount(&outcome) == false) && (outcome == SSF_FS_OUTCOME_NOT_FORMATTED));
    SSFFSSimDisarm(&_utSim);
    /* Files of no bytes until no more fit: where that fills the half to the byte, it mounts */
    if (SSF_FS_SECTOR_SIZE <= 4096u)
    {
        _UTDevice(2u, NULL, 0);
        UT_CHECK(_UTFormat(&outcome) && _UTMount(&outcome));
        for (i = 0; i <= SSF_FS_MAX_FILES; i++)
        {
            snprintf(name, sizeof(name), "n%05u", (unsigned int)i);
            if (SSFFSWriteFile(&_utVol, name, _utBuf, 0, &outcome) == false) break;
        }
        UT_CHECK((outcome == SSF_FS_OUTCOME_FULL) || (outcome == SSF_FS_OUTCOME_TOO_MANY_FILES));
        _UTRemount(SSF_FS_OUTCOME_OK);
        SSFFSStat(&_utVol, &stat);
        UT_CHECK(stat.fileCount == i);
        SSFFSUnmount(&_utVol);
    }
}

#if SSF_FS_ENABLE_ENCRYPTION == 1
static bool _UTMountKey(const uint8_t *keyOpt, SSFFSOutcome_t *outcomeOut)
{
    return SSFFSMount(&_utVol, &_utSim, _utSectors, keyOpt, (keyOpt != NULL) ? 32u : 0,
                      outcomeOut);
}

static void _UTKeys(void)
{
    /* _utImage is a keyed volume */
    static uint8_t plain[512];
    SSFFSOutcome_t outcome;
    uint32_t cut;
    uint32_t at;
    size_t len;
    bool isDone = false;

    snprintf(_utWhere, sizeof(_utWhere), "keys");
    _UTDevice(2u, _utImage, 0);
    UT_CHECK((_UTMountKey(NULL, &outcome) == false) && (outcome == SSF_FS_OUTCOME_KEY));
    UT_CHECK((_UTMountKey(_utKey2, &outcome) == false) && (outcome == SSF_FS_OUTCOME_KEY));
    /* HA19: no run of a file's plain bytes is on flash */
    len = _UTData(0, 1u, plain);
    for (at = 0; (at + 16u) < (UT_HALF(2u) * 2u); at++)
    { UT_CHECK(memcmp(&_utMem[at], plain, 16u) != 0); }

    /* HA20: a directory changed by someone without the key, in one half and in both */
    _utMem[44u + 16u] ^= 1u;
    _UTFixCRC(0);
    UT_CHECK(_UTMountKey(_utKey, &outcome) && (outcome == SSF_FS_OUTCOME_DEGRADED) &&
             _UTHas(&_utOld));
    SSFFSUnmount(&_utVol);
    _utMem[UT_HALF(2u) + 44u + 16u] ^= 1u;
    _UTFixCRC(UT_HALF(2u));
    UT_CHECK((_UTMountKey(_utKey, &outcome) == false) && (outcome == SSF_FS_OUTCOME_KEY));

    /* HA21: content changed so that its CRC still holds: bits spread as the CRC's polynomial */
    _UTDevice(2u, _utImage, 0);
    for (at = 0; at < 2u; at++)
    {
        uint32_t i;
        uint32_t to = _UTFileAt(&_utOld, 0, at) + 8u;
        uint64_t v = ((uint64_t)0xedb88320ull << 1) | 1u;

        for (i = 0; i < 5u; i++) _utMem[to + i] ^= (uint8_t)(v >> (8u * i));
    }
    UT_CHECK(_UTMountKey(_utKey, &outcome) && (outcome == SSF_FS_OUTCOME_OK));
    memset(_utBuf, 0x55, 600u);
    UT_CHECK((SSFFSReadFile(&_utVol, _utName[0], _utBuf, 600u, &len, &outcome) == false) &&
             (outcome == SSF_FS_OUTCOME_AUTH_FAIL) && (len == 0));
    for (at = 0; at < 97u; at++) UT_CHECK(_utBuf[at] == 0);
    SSFFSUnmount(&_utVol);
    /* One copy forged that way and the other damaged: the forgery is what is told */
    _UTDevice(2u, _utImage, 0);
    _utMem[_UTFileAt(&_utOld, 0, 0) + 8u] ^= 1u;
    for (at = 0; at < 5u; at++)
    {
        _utMem[_UTFileAt(&_utOld, 0, 1u) + 8u + at] ^=
            (uint8_t)((((uint64_t)0xedb88320ull << 1) | 1u) >> (8u * at));
    }
    UT_CHECK(_UTMountKey(_utKey, &outcome) && (outcome == SSF_FS_OUTCOME_DEGRADED));
    UT_CHECK((SSFFSReadFile(&_utVol, _utName[0], _utBuf, 600u, &len, &outcome) == false) &&
             (outcome == SSF_FS_OUTCOME_AUTH_FAIL));
    SSFFSUnmount(&_utVol);

    /* HA09, HA22: Format to another key, or to none, cut at every op: one volume or the other, */
    /* each with its own key, and the old key says KEY once the new one is made                 */
    for (at = 0; at < 2u; at++)
    {
        isDone = false;
        for (cut = 0; isDone == false; cut += UT_STEP)
        {
            const uint8_t *key = (at == 0) ? _utKey2 : NULL;
            bool isOld;
            bool isNew;

            snprintf(_utWhere, sizeof(_utWhere), "Format to key %u cut at %u", (unsigned int)at,
                     (unsigned int)cut);
            _UTDevice(2u, _utImage, cut);
            SSFFSSimCutAt(&_utSim, cut, SSF_FS_SIM_CUT_TORN);
            isDone = SSFFSFormat(&_utSim, 2u, key, (key != NULL) ? 32u : 0,
                                 (key != NULL) ? _utSalt : NULL, &outcome) &&
                     (outcome == SSF_FS_OUTCOME_OK);
            SSFFSSimPowerOn(&_utSim);
            SSFFSSimDisarm(&_utSim);
            isOld = _UTMountKey(_utKey, &outcome);
            if (isOld) { UT_CHECK(_UTHas(&_utOld)); SSFFSUnmount(&_utVol); }
            else UT_CHECK(outcome == SSF_FS_OUTCOME_KEY);
            isNew = _UTMountKey(key, &outcome);
            if (isNew) SSFFSUnmount(&_utVol);
            else UT_CHECK(outcome == SSF_FS_OUTCOME_KEY);
            UT_CHECK((isOld != isNew) && ((isDone == false) || isNew));
        }
    }
    /* HR09: the new volume is the one from its first half on, whatever key the old one has */
    for (at = 0; at < 2u; at++)
    {
        const uint8_t *key = (at == 0) ? _utKey2 : NULL;
        SSFFSSimCounters_t c;
        SSFFSStat_t stat;

        snprintf(_utWhere, sizeof(_utWhere), "Format to key %u, first half only",
                 (unsigned int)at);
        _UTDevice(2u, _utImage, 0);
        UT_CHECK(SSFFSFormat(&_utSim, 2u, key, (key != NULL) ? 32u : 0,
                             (key != NULL) ? _utSalt : NULL, &outcome));
        SSFFSSimGetCounters(&_utSim, &c);
        _UTDevice(2u, _utImage, 0);
        /* Both halves take the same ops: the cut is at the first op of the second */
        SSFFSSimCutAt(&_utSim, (uint32_t)(c.programs + c.erases) / 2u, SSF_FS_SIM_CUT_CLEAN);
        (void)SSFFSFormat(&_utSim, 2u, key, (key != NULL) ? 32u : 0,
                          (key != NULL) ? _utSalt : NULL, &outcome);
        SSFFSSimPowerOn(&_utSim);
        SSFFSSimDisarm(&_utSim);
        UT_CHECK((_UTMountKey(_utKey, &outcome) == false) && (outcome == SSF_FS_OUTCOME_KEY));
        UT_CHECK(_UTMountKey(key, &outcome) && (outcome == SSF_FS_OUTCOME_DEGRADED));
        SSFFSStat(&_utVol, &stat);
        UT_CHECK(stat.fileCount == 0);
        SSFFSUnmount(&_utVol);
    }
}

/* --------------------------------------------------------------------------------------------- */
/* HT07: the bytes of an encrypted volume are those an independent implementation gives.          */
/* --------------------------------------------------------------------------------------------- */
static void _UTOracle(void)
{
#if (FS_ORACLE_HAS == 1u) && (SSF_FS_MAX_FILES >= 2u)
    SSFFSOutcome_t outcome;
    uint32_t h;

    snprintf(_utWhere, sizeof(_utWhere), "oracle");
    _UTDevice(2u, NULL, 0);
    UT_CHECK(_UTFormat(&outcome) && _UTMount(&outcome));
    UT_CHECK(SSFFSWriteFile(&_utVol, "b", _utBuf, 0, NULL));
    UT_CHECK(SSFFSWriteFile(&_utVol, "a.cfg", (const uint8_t *)"hello", 5u, NULL));
    SSFFSUnmount(&_utVol);
    for (h = 0; h < 2u; h++)
    {
        const uint8_t *half = &_utMem[h * UT_HALF(2u)];

        UT_CHECK(memcmp(half, _fsOracleDir, sizeof(_fsOracleDir)) == 0);
        UT_CHECK(half[SSF_FS_MARK_OFFSET(2u)] == 0);
        UT_CHECK(memcmp(&half[SSF_FS_FILES_OFFSET(2u)], _fsOracleFile,
                        sizeof(_fsOracleFile)) == 0);
    }
#endif
}
#endif /* SSF_FS_ENABLE_ENCRYPTION */

/* --------------------------------------------------------------------------------------------- */
/* HR08: the generation wraps, and a cut change over the wrap still gives the newer half.        */
/* --------------------------------------------------------------------------------------------- */
static void _UTWrap(void)
{
    /* _utImage is an unencrypted volume */
    UTState_t st;
    SSFFSOutcome_t outcome;
    uint32_t cut;
    uint32_t h;
    bool isDone = false;

    for (cut = 0; isDone == false; cut += UT_STEP)
    {
        snprintf(_utWhere, sizeof(_utWhere), "wrap, cut at %u", (unsigned int)cut);
        _UTDevice(2u, _utImage, cut);
        for (h = 0; h < 2u; h++)
        {
            memset(&_utMem[(h * UT_HALF(2u)) + 16u], 0xff, 4u);
            _UTFixCRC(h * UT_HALF(2u));
        }
        UT_CHECK(_UTMount(&outcome) && (outcome == SSF_FS_OUTCOME_OK));
        st = _utOld;
        SSFFSSimCutAt(&_utSim, cut, SSF_FS_SIM_CUT_CLEAN);
        isDone = _UTRun(UT_OP_REPLACE, &st, &outcome) && (outcome == SSF_FS_OUTCOME_OK);
        if (isDone) UT_CHECK(_utVol.generation == 0);
        SSFFSSimPowerOn(&_utSim);
        SSFFSSimDisarm(&_utSim);
        SSFFSUnmount(&_utVol);
        UT_CHECK(_UTMount(&outcome) && _UTHas(&st));
        _UTGoOn(st);
    }
}

/* --------------------------------------------------------------------------------------------- */
/* HT06: crafted and random images. Any outcome will do; what is read must fit the volume.       */
/* --------------------------------------------------------------------------------------------- */
static void _UTCrafted(uint32_t rounds)
{
    static const uint8_t odd[] = { 0, 1u, 0x7fu, 0x80u, 0xffu, 0x40u };
    SSFFSOutcome_t outcome;
    SSFFSStat_t stat;
    char name[SSF_FS_NAME_MAX_LEN + 1u];
    size_t len;
    uint32_t r;
    uint32_t i;
    uint32_t n;
    uint32_t at;
    uint32_t mounted = 0;

    for (r = 0; r < rounds; r++)
    {
        snprintf(_utWhere, sizeof(_utWhere), "crafted round %u", (unsigned int)r);
        _utRandom = r;
        _UTDevice(2u, _utImage, r);
        n = 1u + _UTRand(4u);
        for (i = 0; i < n; i++)
        {
            at = _UTRand(SSF_FS_DIR_SIZE(4u) + 8u);
            _utMem[at] = (_UTRand(2u) == 0) ? odd[_UTRand(sizeof(odd))] : (uint8_t)_UTRand(256u);
        }
        if (_UTRand(8u) != 0) _UTFixCRC(0);
        /* The same in both halves, or the crafted one alone */
        if (_UTRand(4u) != 0) memcpy(&_utMem[UT_HALF(2u)], _utMem, UT_HALF(2u));
        else memset(&_utMem[UT_HALF(2u)], 0xff, UT_HALF(2u));
        if (_UTMount(&outcome) == false) continue;
        mounted++;
        SSFFSStat(&_utVol, &stat);
        name[0] = 0;
        for (i = 0; SSFFSListNext(&_utVol, name, sizeof(name), &len, NULL); i++)
        {
            UT_CHECK(len < stat.totalBytes);
            (void)SSFFSReadFile(&_utVol, name, _utBuf, sizeof(_utBuf), &len, &outcome);
        }
        UT_CHECK(i == stat.fileCount);
        (void)_UTWrite(0, 3u, &outcome);
        (void)SSFFSRemove(&_utVol, _utName[1], &outcome);
        SSFFSUnmount(&_utVol);
        UT_CHECK(_UTMount(&outcome));
        SSFFSUnmount(&_utVol);
    }
    UT_CHECK(_utIsKeyed || (mounted > (rounds / 20u)));
}

/* --------------------------------------------------------------------------------------------- */
/* HT11: random histories against the model, one fault at most between two complete changes.      */
/* --------------------------------------------------------------------------------------------- */
static void _UTHistory(uint32_t seed, uint32_t steps)
{
    UTState_t st;
    UTState_t next;
    SSFFSOutcome_t outcome;
    uint32_t i;
    uint32_t f;
    uint32_t fault;
    bool isDone;

    memset(&st, 0, sizeof(st));
    _UTBuild(4u, &st);
    _utRandom = seed;
    for (i = 0; i < steps; i++)
    {
        snprintf(_utWhere, sizeof(_utWhere), "history %u step %u", (unsigned int)seed,
                 (unsigned int)i);
        f = _UTRand(UT_FILES);
        fault = _UTRand(6u);
        if (fault == 1u) SSFFSSimCutAt(&_utSim, _UTRand(24u), (SSFFSSimCut_t)_UTRand(SSF_FS_SIM_CUT_MAX));
        if (fault == 2u)
        { SSFFSSimFailKindAt(&_utSim, _UTRand(24u), (SSFFSSimFail_t)_UTRand(SSF_FS_SIM_FAIL_MAX)); }
        if (fault == 3u)
        {
            SSFFSSimFlipBit(&_utSim, (_UTRand(2u) * UT_HALF(4u)) + _UTRand(900u),
                            (uint8_t)_UTRand(8u));
        }
        next = st;
        if (_UTRand(3u) == 0)
        {
            next.ver[f] = 0;
            isDone = SSFFSRemove(&_utVol, _utName[f], &outcome);
        }
        else
        {
            next.ver[f] = (uint8_t)(1u + _UTRand(200u));
            isDone = _UTWrite(f, next.ver[f], &outcome);
        }
        SSFFSSimPowerOn(&_utSim);
        SSFFSSimDisarm(&_utSim);
        if (isDone) st = next;
        else UT_CHECK((fault == 1u) || (fault == 2u));
        /* After a cut, and now and then, Mount; the cut change may have been made */
        if ((fault == 1u) || (_UTRand(3u) == 0))
        {
            SSFFSUnmount(&_utVol);
            UT_CHECK(_UTMount(&outcome));
            if ((fault == 1u) && (_UTHas(&st) == false)) st = next;
        }
        UT_CHECK(_UTHas(&st));
        /* One fault is claimed for, so the next comes only once both halves are good again */
        UT_CHECK(SSFFSRepair(&_utVol, &outcome) && (outcome != SSF_FS_OUTCOME_DEGRADED));
        UT_CHECK(_UTHas(&st));
    }
    SSFFSUnmount(&_utVol);
}

/* --------------------------------------------------------------------------------------------- */
/* Two volumes mounted at once on two devices do not touch each other.                           */
/* --------------------------------------------------------------------------------------------- */
static void _UTTwoVolumes(void)
{
    static uint8_t mem[2u * SSF_FS_SECTOR_SIZE];
    static SSFFSSim_t sim;
    static SSFFSVol_t vol;
    SSFFSOutcome_t outcome;
    size_t len;

    snprintf(_utWhere, sizeof(_utWhere), "two volumes");
    memset(&sim, 0, sizeof(sim));
    memset(&vol, 0, sizeof(vol));
    _UTDevice(2u, _utImage, 0);
    UT_CHECK(_UTMount(&outcome));
    SSFFSSimInit(&sim, mem, sizeof(mem), 2u, SSF_FS_SECTOR_SIZE, SSF_FS_PROGRAM_UNIT, NULL);
    UT_CHECK(SSFFSFormat(&sim, 2u, NULL, 0, NULL, &outcome));
    UT_CHECK(SSFFSMount(&vol, &sim, 2u, NULL, 0, &outcome));
    UT_CHECK(SSFFSWriteFile(&vol, "a.cfg", (const uint8_t *)"other", 5u, &outcome));
    UT_CHECK(_UTHas(&_utOld));
    UT_CHECK(SSFFSReadFile(&vol, "a.cfg", _utBuf, 5u, &len, &outcome) &&
             (memcmp(_utBuf, "other", 5u) == 0));
    SSFFSUnmount(&vol);
    SSFFSUnmount(&_utVol);
}

static void _UTMakeImage(void)
{
    _UTBuild(2u, &_utOld);
    SSFFSUnmount(&_utVol);
    memcpy(_utImage, _utMem, UT_MEM_SIZE / 2u);
}

/* --------------------------------------------------------------------------------------------- */
/* Performs the ssffs unit test.                                                                 */
/* --------------------------------------------------------------------------------------------- */
void SSFFSUnitTest(void)
{
    uint32_t i;
    uint8_t k;
    int op;

    _UTMisuse();
    for (k = 0; k <= SSF_FS_ENABLE_ENCRYPTION; k++)
    {
        _utIsKeyed = (k != 0);
        _UTSpace();
        _UTFirstFormat();
        if (_utIsKeyed == false) _UTForged();
#if SSF_FS_ENABLE_ENCRYPTION == 1
        if (_utIsKeyed) _UTOracle();
#endif
        /* The rest needs room for the model's files */
        if (UT_ROOMY == false) continue;
        if (SSF_FS_SECTOR_SIZE < 1536u) continue;
        _UTMakeImage();
        _UTCalls();
        _UTOtherBuilds();
        _UTTwoVolumes();
        _UTDamaged();
        _UTDamagedThenCut(UT_OP_REPLACE);
        _UTDamagedThenCut(UT_OP_REMOVE);
        _UTUnmatched();
        _UTLateDamage();
        _UTLoneHalf();
        _UTBadForGood();
        _UTCrafted(_utIsKeyed ? 500u : 5000u);
#if SSF_FS_ENABLE_ENCRYPTION == 1
        if (_utIsKeyed) _UTKeys();
#endif
        if (_utIsKeyed == false) _UTWrap();
        for (op = 0; op < (int)UT_OP_MAX; op++)
        {
            _UTCuts((UTOp_t)op);
            _UTWeakCuts((UTOp_t)op);
            _UTFails((UTOp_t)op);
            _UTOutages((UTOp_t)op);
            _UTWrongReads((UTOp_t)op);
        }
        _UTMountOutages();
        _UTOneHalfMounts();
        _UTSecondHalfMounts();
        _UTDecay();
        for (i = 0; i < 6u; i++) _UTHistory(i + 1u, 150u);
    }
}

#else /* SSF_FS_ENABLE_STORAGE_SIM */
void SSFFSUnitTest(void)
{
    /* The test needs the simulator */
}
#endif /* SSF_FS_ENABLE_STORAGE_SIM */
#endif /* SSF_CONFIG_FS_UNIT_TEST */
