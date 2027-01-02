/* --------------------------------------------------------------------------------------------- */
/* Small System Framework                                                                        */
/*                                                                                               */
/* ssffs_ut.c                                                                                    */
/* Unit test of ssffs; LAnn, LRnn, LNnn and LTnn are entries of wip/ssffs_standard.txt.          */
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
/* Outcome contract (LA16): every call with an outcome is checked against its doc Returns row    */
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
#define UT_SECTORS (6u)
#define UT_MEM_SIZE (UT_SECTORS * SSF_FS_SECTOR_SIZE)
#define UT_FILES (5u)
#define UT_PAD (3u)                    /* The model's large file: changes of it turn the ring */
#define UT_SHAPES (2u)                 /* Images: a new volume, and one whose ring has turned */
#define UT_VERSIONS (10u)              /* Versions of a file are below this */
#define UT_NEVER (0xfffffffful)        /* An op or read index nothing reaches */
#define UT_S ((uint32_t)SSF_FS_SECTOR_SIZE)
#define UT_DATA_SIZE (SSF_FS_MAX_FILE_SIZE + 64u)
/* The rest of the tests need room for the model's files */
#define UT_ROOMY ((SSF_FS_MAX_FILES >= UT_FILES) && (SSF_FS_MAX_FILE_SIZE >= 1024u))
/* Ops or reads from one fault to the next: a tiny work buffer takes one for every few bytes */
#define UT_STEP ((SSF_FS_WORK_BUF_SIZE < 16u) ? 13u : 1u)
/* Bytes from one sampled place to the next, where every place is too many: more in large sectors */
#define UT_SPARSE(n) ((uint32_t)(n) * (1u + (UT_S / 8192u)))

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
    UT_OP_BIG,                         /* Replaces the large file: opens a sector in image 1 */
    UT_OP_FORMAT,
    UT_OP_MAX
} UTOp_t;

/* What a Mount found */
typedef enum
{
    UT_IS_OLD,
    UT_IS_NEW,
    UT_IS_NONE                         /* NOT_FORMATTED */
} UTIs_t;

/* --------------------------------------------------------------------------------------------- */
/* Test data                                                                                     */
/* --------------------------------------------------------------------------------------------- */
static const char *const _utName[UT_FILES] =
{ "a.cfg", "b", "net.cfg", "pad", "z_last-15.chars" };
static const uint8_t _utKey[SSF_FS_KEY_SIZE] = { 0x01u };
#if SSF_FS_ENABLE_ENCRYPTION == 1
static const uint8_t _utKey2[SSF_FS_KEY_SIZE] = { 0x02u };
#endif
static const uint8_t _utSalt[SSF_FS_SALT_SIZE] = { 0x51u, 0x52u, 0x53u };
static const UTState_t _utBase = { { 1u, 2u, 0, 1u, 1u } };
static UTState_t _utOld[UT_SHAPES];    /* The files of each image */
static uint16_t _utHead[UT_SHAPES];    /* The newest sector of each image */
static uint32_t _utPos[UT_SHAPES];     /* Where its records end */
static uint8_t _utMem[UT_MEM_SIZE];
static uint8_t _utImage[UT_SHAPES][UT_MEM_SIZE];
static uint8_t _utBefore[UT_MEM_SIZE];
static uint8_t _utUnits[((UT_MEM_SIZE / SSF_FS_PROGRAM_UNIT) + 7u) / 8u];
static uint8_t _utBuf[UT_DATA_SIZE];
static uint8_t _utWant[UT_DATA_SIZE];
static uint8_t _utData[UT_DATA_SIZE];
static SSFFSSim_t _utSim;
static SSFFSVol_t _utVol;
static bool _utIsKeyed;
static uint16_t _utSectors;            /* Of the volume under test */
static uint8_t _utShape;               /* The image under test */
static uint32_t _utRandom;
static char _utWhere[160];             /* Names the case a failed check belongs to */

static void _UTFail(const char *what, int line)
{
    printf("ssffs_ut.c:%d: %s\n  case: %s, image %u, keyed %d\n", line, what, _utWhere,
           (unsigned int)_utShape, (int)_utIsKeyed);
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
    if (f == UT_PAD) len = (SSF_FS_MAX_FILE_SIZE / 3u) - (ver % 7u);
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

static bool _UTMountKey(const uint8_t *keyOpt, SSFFSOutcome_t *outcomeOut)
{
    SSFFSSimCounters_t before;
    SSFFSSimCounters_t after;
    bool isMounted;

    SSFFSSimGetCounters(&_utSim, &before);
    isMounted = SSFFSMount(&_utVol, &_utSim, _utSectors, keyOpt,
                           (keyOpt != NULL) ? SSF_FS_KEY_SIZE : 0, outcomeOut);
    SSFFSSimGetCounters(&_utSim, &after);
    /* LA06: Mount writes nothing, and leaves a volume it did not mount all zero */
    UT_CHECK((before.programs == after.programs) && (before.erases == after.erases));
    if (isMounted == false)
    {
        static const SSFFSVol_t zero;

        UT_CHECK(memcmp(&_utVol, &zero, sizeof(zero)) == 0);
    }
    return isMounted;
}

static bool _UTMount(SSFFSOutcome_t *outcomeOut)
{
    return _UTMountKey(_utIsKeyed ? _utKey : NULL, outcomeOut);
}

static void _UTRemount(void)
{
    SSFFSOutcome_t outcome;

    SSFFSUnmount(&_utVol);
    UT_CHECK(_UTMount(&outcome) && (outcome == SSF_FS_OUTCOME_OK));
}

static void _UTUnmount(void)
{
    if (_utVol.magic != 0) SSFFSUnmount(&_utVol);
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if the mounted volume holds just the files of st: names, sizes and content.      */
/* --------------------------------------------------------------------------------------------- */
static bool _UTHas(const UTState_t *st)
{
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
        len = _UTData(f, st->ver[f], _utWant);
        if ((strcmp(name, _utName[f]) != 0) || (got != len)) return false;
        if ((SSFFSSize(&_utVol, _utName[f], &got, NULL) == false) || (got != len)) return false;
        if (SSFFSReadFile(&_utVol, _utName[f], _utBuf, sizeof(_utBuf), &got, &outcome) == false)
        { return false; }
        if ((got != len) || (memcmp(_utBuf, _utWant, len) != 0)) return false;
    }
    return (SSFFSListNext(&_utVol, name, sizeof(name), NULL, &outcome) == false);
}

static bool _UTWrite(uint32_t f, uint32_t ver, SSFFSOutcome_t *outcomeOut)
{
    size_t len = _UTData(f, ver, _utData);

    return SSFFSWriteFile(&_utVol, _utName[f], _utData, len, outcomeOut);
}

/* Returns true if a record of a file of len bytes fits the newest sector of the mounted volume */
static bool _UTFits(size_t len)
{
#if SSF_FS_SECTOR_PROGRAMS != 0u
    if ((_utVol.programs + SSF_FS_REC_PROGRAMS(len)) > SSF_FS_SECTOR_PROGRAMS) return false;
#endif
    return (_utVol.pos + SSF_FS_REC_SIZE(len)) <= UT_S;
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
/* The images: 0 a new volume with the base files; 1 the same after the ring has turned, with a  */
/* newest sector that the large file no longer fits.                                             */
/* --------------------------------------------------------------------------------------------- */
static void _UTMakeImages(void)
{
    UTState_t st = _utBase;
    SSFFSOutcome_t outcome;
    uint32_t i;
    uint8_t shape;

    snprintf(_utWhere, sizeof(_utWhere), "images");
    _UTBuild(UT_SECTORS, &st);
    for (shape = 0; shape < UT_SHAPES; shape++)
    {
        for (i = 0; (shape != 0) && (i < 400u); i++)
        {
            st.ver[UT_PAD] = (uint8_t)(2u + (i % 3u));
            UT_CHECK(_UTWrite(UT_PAD, st.ver[UT_PAD], &outcome) &&
                     (outcome == SSF_FS_OUTCOME_OK));
            if ((_utVol.headSeq >= (UT_SECTORS + 2u)) &&
                (_UTFits(_UTData(UT_PAD, 6u, _utData)) == false)) break;
        }
        UT_CHECK(i < 400u);
        UT_CHECK(_UTHas(&st));
        _utOld[shape] = st;
        _utHead[shape] = _utVol.head;
        _utPos[shape] = _utVol.pos;
        memcpy(_utImage[shape], _utMem, UT_MEM_SIZE);
    }
    SSFFSUnmount(&_utVol);
}

/* --------------------------------------------------------------------------------------------- */
/* Runs op on the mounted volume; *st becomes the files it then holds if it returned true.       */
/* --------------------------------------------------------------------------------------------- */
static UTState_t _UTAfter(UTOp_t op, UTState_t st)
{
    if (op == UT_OP_REPLACE) st.ver[1] = 7u;
    if (op == UT_OP_NEW) st.ver[2] = 5u;
    if (op == UT_OP_REMOVE) st.ver[0] = 0;
    if (op == UT_OP_BIG) st.ver[UT_PAD] = 6u;
    if (op == UT_OP_FORMAT) memset(&st, 0, sizeof(st));
    return st;
}

static bool _UTRun(UTOp_t op, UTState_t *st, SSFFSOutcome_t *outcomeOut)
{
    UTState_t after = _UTAfter(op, *st);
    bool isDone = false;

    switch (op)
    {
    case UT_OP_REPLACE:
        isDone = _UTWrite(1u, after.ver[1], outcomeOut);
        break;
    case UT_OP_NEW:
        isDone = _UTWrite(2u, after.ver[2], outcomeOut);
        break;
    case UT_OP_REMOVE:
        isDone = SSFFSRemove(&_utVol, _utName[0], outcomeOut);
        break;
    case UT_OP_BIG:
        isDone = _UTWrite(UT_PAD, after.ver[UT_PAD], outcomeOut);
        break;
    case UT_OP_FORMAT:
        SSFFSUnmount(&_utVol);
        isDone = _UTFormat(outcomeOut);
        break;
    default:
        SSF_ERROR();
    }
    if (isDone) *st = after;
    return isDone;
}

/* --------------------------------------------------------------------------------------------- */
/* More changes, which must succeed in full, then Mounts that must all give their result.        */
/* --------------------------------------------------------------------------------------------- */
static void _UTGoOn(UTState_t st)
{
    SSFFSOutcome_t outcome;
    uint8_t i;

    st.ver[4] = 9u;
    UT_CHECK(_UTWrite(4u, st.ver[4], &outcome) && (outcome == SSF_FS_OUTCOME_OK));
    /* And one that needs a sector of its own before long */
    st.ver[UT_PAD] = 8u;
    UT_CHECK(_UTWrite(UT_PAD, st.ver[UT_PAD], &outcome) && (outcome == SSF_FS_OUTCOME_OK));
    for (i = 0; i < 2u; i++)
    {
        UT_CHECK(_UTHas(&st));
        _UTRemount();
    }
    UT_CHECK(_UTHas(&st));
    SSFFSUnmount(&_utVol);
}

/* A device with the image under test, mounted */
static void _UTStart(uint32_t seed)
{
    SSFFSOutcome_t outcome;

    _UTDevice(UT_SECTORS, _utImage[_utShape], seed);
    UT_CHECK(_UTMount(&outcome) && (outcome == SSF_FS_OUTCOME_OK));
}

/* Returns the flash offset of the record of the file of the mounted volume */
static uint32_t _UTRecordOf(const char *nameStr)
{
    uint32_t i;

    for (i = 0; i < SSF_FS_MAX_FILES; i++)
    {
        if (strcmp(_utVol.entry[i].name, nameStr) == 0) return _utVol.entry[i].offset;
    }
    UT_CHECK(false);
    return 0;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns the number of sectors of the device that do not read all erased.                      */
/* --------------------------------------------------------------------------------------------- */
static uint32_t _UTUsedSectors(void)
{
    uint32_t used = 0;
    uint32_t s;
    uint32_t i;

    for (s = 0; s < _utSectors; s++)
    {
        for (i = 0; (i < UT_S) && (_utMem[(s * UT_S) + i] == 0xffu); i++) { }
        if (i < UT_S) used++;
    }
    return used;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if both copies of the newest sector's header are the same (LA13).                */
/* --------------------------------------------------------------------------------------------- */
static bool _UTIsHeadWhole(void)
{
    const uint8_t *h = &_utMem[(uint32_t)_utVol.head * UT_S];

    return memcmp(h, &h[SSF_FS_SEC_HDR_SIZE], SSF_FS_SEC_HDR_SIZE) == 0;
}

/* --------------------------------------------------------------------------------------------- */
/* Mounts: the files before op, those after it, or for a Format no volume. Ends mounted, or with */
/* no volume.                                                                                    */
/* --------------------------------------------------------------------------------------------- */
static UTIs_t _UTMountIs(UTOp_t op)
{
    UTState_t old = _utOld[_utShape];
    UTState_t new = _UTAfter(op, old);
    SSFFSOutcome_t outcome;

    if (_UTMount(&outcome) == false)
    {
        /* LA09: a Format that did not end may leave no volume, and nothing else does */
        UT_CHECK((op == UT_OP_FORMAT) && (outcome == SSF_FS_OUTCOME_NOT_FORMATTED));
        return UT_IS_NONE;
    }
    UT_CHECK(outcome == SSF_FS_OUTCOME_OK);
    if (_UTHas(&new))
    {
        /* LA09: the new volume counts only when nothing of the old one is left beside it */
        UT_CHECK((op != UT_OP_FORMAT) || (_UTUsedSectors() == 1u));
        return UT_IS_NEW;
    }
    UT_CHECK(_UTHas(&old));
    return UT_IS_OLD;
}

/* --------------------------------------------------------------------------------------------- */
/* After a cut or a failure: every Mount gives the same, and changes then go on from it.         */
/* --------------------------------------------------------------------------------------------- */
static void _UTSettle(UTOp_t op, bool isMade)
{
    UTState_t st = _utOld[_utShape];
    SSFFSOutcome_t outcome;
    UTIs_t is = UT_IS_NONE;
    UTIs_t was;
    uint8_t i;

    for (i = 0; i < 3u; i++)
    {
        was = is;
        is = _UTMountIs(op);
        /* LA01, LA02: the same at every Mount, and the new one if the call said so */
        UT_CHECK((i == 0) || (is == was));
        UT_CHECK((isMade == false) || (is == UT_IS_NEW));
        if (i < 2u) _UTUnmount();
    }
    if (is == UT_IS_NONE)
    {
        UT_CHECK(_UTFormat(&outcome) && (outcome == SSF_FS_OUTCOME_OK));
        UT_CHECK(_UTMount(&outcome) && (outcome == SSF_FS_OUTCOME_OK));
    }
    if (is != UT_IS_OLD) st = _UTAfter(op, st);
    _UTGoOn(st);
}

/* --------------------------------------------------------------------------------------------- */
/* LT01: each op of each change cut in each shape.                                               */
/* --------------------------------------------------------------------------------------------- */
static void _UTCuts(UTOp_t op)
{
    UTState_t st;
    SSFFSOutcome_t outcome;
    uint32_t cut;
    uint32_t seed;
    int kind;
    bool isDone = false;

    for (cut = 0; isDone == false; cut += UT_STEP)
    {
        for (kind = SSF_FS_SIM_CUT_MIN + 1; (kind < SSF_FS_SIM_CUT_MAX) && (isDone == false); kind++)
        {
            for (seed = 0; (seed < 2u) && (isDone == false); seed++)
            {
                snprintf(_utWhere, sizeof(_utWhere), "cut op %d at %u kind %d seed %u", (int)op,
                         (unsigned int)cut, kind, (unsigned int)seed);
                _UTStart((cut * 16u) + seed);
                st = _utOld[_utShape];
                SSFFSSimCutAt(&_utSim, cut, (SSFFSSimCut_t)kind);
                isDone = _UTRun(op, &st, &outcome) && (outcome == SSF_FS_OUTCOME_OK);
                SSFFSSimPowerOn(&_utSim);
                SSFFSSimDisarm(&_utSim);
                _UTUnmount();
                if (isDone == false) _UTSettle(op, false);
            }
        }
    }
    UT_CHECK(cut > 0);
}

/* --------------------------------------------------------------------------------------------- */
/* LT02: each op of each change fails in each way. True is the new files, for good; false loses  */
/* nothing, and the same call then succeeds.                                                     */
/* --------------------------------------------------------------------------------------------- */
static void _UTFails(UTOp_t op)
{
    UTState_t st;
    SSFFSOutcome_t outcome;
    SSFFSSimCounters_t c;
    uint32_t at;
    uint32_t ops;
    int kind;
    bool isDone;

    /* Count the ops of a good run first */
    _UTStart(0);
    st = _utOld[_utShape];
    SSFFSSimResetCounters(&_utSim);
    UT_CHECK(_UTRun(op, &st, &outcome) && (outcome == SSF_FS_OUTCOME_OK));
    SSFFSSimGetCounters(&_utSim, &c);
    ops = (uint32_t)(c.programs + c.erases);
    _UTUnmount();
    for (at = 0; at < ops; at += UT_STEP)
    {
        for (kind = SSF_FS_SIM_FAIL_MIN + 1; kind < SSF_FS_SIM_FAIL_MAX; kind++)
        {
            snprintf(_utWhere, sizeof(_utWhere), "fail op %d at %u kind %d", (int)op,
                     (unsigned int)at, kind);
            _UTStart(at);
            st = _utOld[_utShape];
            SSFFSSimFailKindAt(&_utSim, at, (SSFFSSimFail_t)kind);
            isDone = _UTRun(op, &st, &outcome);
            SSFFSSimDisarm(&_utSim);
            UT_CHECK(isDone ? (outcome == SSF_FS_OUTCOME_OK) : (outcome == SSF_FS_OUTCOME_DEVICE));
            if (op != UT_OP_FORMAT)
            {
                /* LA03: what the volume says now is what the call said */
                UT_CHECK(_UTHas(&st));
                /* One failure is no reason to fail twice */
                if (isDone == false)
                { isDone = _UTRun(op, &st, &outcome) && (outcome == SSF_FS_OUTCOME_OK); }
                UT_CHECK(isDone && _UTHas(&st));
                /* LA13: the newest sector's header was read back, each copy */
                UT_CHECK(_UTIsHeadWhole());
                SSFFSUnmount(&_utVol);
            }
            _UTSettle(op, isDone);
        }
    }
}

/* --------------------------------------------------------------------------------------------- */
/* LT04: reads that fail, once, for a while or for good, from each read on. Nothing is lost.     */
/* --------------------------------------------------------------------------------------------- */
static void _UTOutages(UTOp_t op)
{
    static const uint32_t counts[] = { 1u, 2u, 3u, 5u, 40u, UT_NEVER };
    UTState_t st;
    SSFFSOutcome_t outcome;
    SSFFSSimCounters_t c;
    uint32_t reads;
    uint32_t at;
    uint32_t n;
    bool isDone;

    _UTStart(0);
    SSFFSSimResetCounters(&_utSim);
    st = _utOld[_utShape];
    UT_CHECK(_UTRun(op, &st, &outcome));
    SSFFSSimGetCounters(&_utSim, &c);
    reads = (uint32_t)c.reads;
    _UTUnmount();
    for (at = 0; at < reads; at += UT_STEP * (((at > 60u) && ((at + 60u) < reads)) ? 7u : 1u))
    {
        for (n = 0; n < (sizeof(counts) / sizeof(counts[0])); n++)
        {
            snprintf(_utWhere, sizeof(_utWhere), "outage op %d at read %u for %u", (int)op,
                     (unsigned int)at, (unsigned int)counts[n]);
            _UTStart(at);
            st = _utOld[_utShape];
            SSFFSSimReadOutageAt(&_utSim, at, counts[n]);
            isDone = _UTRun(op, &st, &outcome);
            SSFFSSimDisarm(&_utSim);
            UT_CHECK(isDone || (outcome == SSF_FS_OUTCOME_DEVICE));
            if (op != UT_OP_FORMAT)
            {
                UT_CHECK(_UTHas(&st));
                SSFFSUnmount(&_utVol);
            }
            /* LN06: a record may have landed though its check did not read */
            _UTSettle(op, isDone);
        }
    }
}

/* --------------------------------------------------------------------------------------------- */
/* LT04, LA07: Mount with reads that fail. One bad read changes nothing; flash that does not     */
/* answer at the end of Mount is DEVICE, never NOT_FORMATTED; the next Mount has it all.         */
/* --------------------------------------------------------------------------------------------- */
static void _UTMountOutages(void)
{
    static const uint32_t counts[] = { 1u, 2u, 3u, 20u, UT_NEVER };
    SSFFSOutcome_t outcome;
    SSFFSSimCounters_t c;
    uint32_t reads;
    uint32_t at;
    uint32_t n;

    _UTStart(0);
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
            if (_UTMount(&outcome) == false)
            {
                UT_CHECK((outcome == SSF_FS_OUTCOME_DEVICE) && (counts[n] > 1u));
                SSFFSSimDisarm(&_utSim);
                UT_CHECK(_UTMount(&outcome));
            }
            else
            {
                UT_CHECK(counts[n] != UT_NEVER);
                /* LN14: an outage that began and ended inside Mount may have hidden changes */
                if (counts[n] > 1u)
                {
                    SSFFSSimDisarm(&_utSim);
                    _UTRemount();
                }
            }
            SSFFSSimDisarm(&_utSim);
            UT_CHECK(_UTHas(&_utOld[_utShape]));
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
/* LT04, LA08: one wrong bit in one read of Mount, anywhere in what the newest sector holds,     */
/* changes nothing of what Mount finds.                                                          */
/* --------------------------------------------------------------------------------------------- */
static void _UTMountWrongReads(void)
{
    SSFFSOutcome_t outcome;
    uint32_t newest = (uint32_t)_utHead[_utShape] * UT_S;
    uint32_t at;
    uint32_t nth;

    _UTDevice(UT_SECTORS, _utImage[_utShape], 0);
    for (at = 0; at < _utPos[_utShape]; at += UT_STEP * ((at < (SSF_FS_FIRST + 256u)) ? 1u :
                                                         UT_SPARSE(7u)))
    {
        for (nth = 0; nth < 2u; nth++)
        {
            snprintf(_utWhere, sizeof(_utWhere), "Mount wrong read at %u nth %u",
                     (unsigned int)at, (unsigned int)nth);
            SSFFSSimReadFaultAt(&_utSim, newest + at, nth, SSF_FS_SIM_READ_FAULT_FLIP);
            UT_CHECK(_UTMount(&outcome) && (outcome == SSF_FS_OUTCOME_OK));
            SSFFSSimDisarm(&_utSim);
            UT_CHECK(_UTHas(&_utOld[_utShape]));
            SSFFSUnmount(&_utVol);
        }
    }
}

/* --------------------------------------------------------------------------------------------- */
/* LA08, LQ12: reads that fail of a record that is copied when its sector is given up do not     */
/* lose the file while the newest sector's header still reads.                                   */
/* --------------------------------------------------------------------------------------------- */
static void _UTCopyReads(void)
{
    UTState_t st;
    UTState_t had;
    SSFFSOutcome_t outcome;
    SSFFSSimCounters_t c;
    uint32_t record;
    uint32_t at;
    uint32_t i;
    uint32_t n;
    uint32_t part;
    uint32_t reads = 0;
    bool isDone;

    memset(&st, 0, sizeof(st));
    st.ver[0] = 1u;
    st.ver[4] = 1u;
    snprintf(_utWhere, sizeof(_utWhere), "copy with failed reads");
    _UTBuild(UT_SECTORS, &st);
    /* The large file, until the sector with file 0 is the next one given up and the newest has */
    /* no room for the large file                                                                */
    for (i = 0; i < 400u; i++)
    {
        record = _UTRecordOf(_utName[0]);
        if (((record / UT_S) == (((uint32_t)_utVol.head + 2u) % UT_SECTORS)) &&
            (_UTFits(_UTData(UT_PAD, 6u, _utData)) == false)) break;
        st.ver[UT_PAD] = (uint8_t)(2u + (i % 3u));
        UT_CHECK(_UTWrite(UT_PAD, st.ver[UT_PAD], &outcome) && (outcome == SSF_FS_OUTCOME_OK));
    }
    UT_CHECK(i < 400u);
    SSFFSUnmount(&_utVol);
    memcpy(_utBefore, _utMem, UT_MEM_SIZE);
    had = st;
    n = (uint32_t)_UTData(0, 1u, _utData);
    UT_CHECK(n > 8u);
    /* Parts 0 to 3: the record's header once, then its header, the start and the end of its    */
    /* data twice in a row (a record is read again before it counts as not read). Then every    */
    /* read of the change, from which on the flash does not answer                               */
    for (part = 0; part < (4u + reads); part += (part < 4u) ? 1u : UT_STEP)
    {
        snprintf(_utWhere, sizeof(_utWhere), "copy with failed reads, part %u", (unsigned int)part);
        st = had;
        _UTDevice(UT_SECTORS, _utBefore, part);
        UT_CHECK(_UTMount(&outcome) && (outcome == SSF_FS_OUTCOME_OK));
        at = record + ((part < 2u) ? 0 : (SSF_FS_REC_HDR_SIZE + ((part == 2u) ? 0 : (n - 1u))));
        if (part < 4u)
        {
            UT_CHECK(SSFFSSimReadFaultAdd(&_utSim, at, 0, SSF_FS_SIM_READ_FAULT_FAIL, 0));
            if (part != 0)
            { UT_CHECK(SSFFSSimReadFaultAdd(&_utSim, at, 1u, SSF_FS_SIM_READ_FAULT_FAIL, 0)); }
        }
        else SSFFSSimReadOutageAt(&_utSim, part - 4u, UT_NEVER);
        SSFFSSimResetCounters(&_utSim);
        isDone = _UTWrite(UT_PAD, 6u, &outcome);
        SSFFSSimGetCounters(&_utSim, &c);
        SSFFSSimDisarm(&_utSim);
        UT_CHECK(isDone ? (outcome == SSF_FS_OUTCOME_OK) : (outcome == SSF_FS_OUTCOME_DEVICE));
        if (part == 0) reads = (uint32_t)c.reads;
        /* Nothing is lost, in RAM or on flash, and the change is then made */
        if (isDone) st.ver[UT_PAD] = 6u;
        UT_CHECK(_UTHas(&st));
        UT_CHECK(_UTWrite(UT_PAD, 6u, &outcome));
        st.ver[UT_PAD] = 6u;
        UT_CHECK(_UTHas(&st));
        _UTRemount();
        UT_CHECK(_UTHas(&st));
        SSFFSUnmount(&_utVol);
    }
    UT_CHECK(reads > 4u);
}

/* --------------------------------------------------------------------------------------------- */
/* LA22: a ReadFile that fails leaves none of the file in the caller's buffer.                   */
/* --------------------------------------------------------------------------------------------- */
static void _UTReadWipe(void)
{
    SSFFSOutcome_t outcome;
    size_t len;
    size_t got;
    size_t i;

    snprintf(_utWhere, sizeof(_utWhere), "failed read wipes");
    _utShape = 0;
    _UTStart(0);
    len = _UTData(1u, _utOld[0].ver[1], _utWant);
    UT_CHECK(len > 16u);
    SSFFSSimFlipBit(&_utSim, _UTRecordOf(_utName[1]) + SSF_FS_REC_HDR_SIZE + (uint32_t)len - 1u, 3u);
    memset(_utBuf, 0xa5, sizeof(_utBuf));
    UT_CHECK(SSFFSReadFile(&_utVol, _utName[1], _utBuf, sizeof(_utBuf), &got, &outcome) == false);
    UT_CHECK((outcome == SSF_FS_OUTCOME_CORRUPT) || (outcome == SSF_FS_OUTCOME_AUTH_FAIL));
    for (i = 0; i < len; i++) UT_CHECK(_utBuf[i] == 0);
    UT_CHECK(_utBuf[len] == 0xa5u);
    SSFFSUnmount(&_utVol);
}

/* The content of version ver of the space test's file i, of len bytes */
static void _UTFill(uint32_t i, uint32_t ver, uint8_t *dataOut, size_t len)
{
    size_t j;

    for (j = 0; j < len; j++) dataOut[j] = (uint8_t)((j * 13u) ^ (j >> 8) ^ (i * 59u) ^ (ver * 7u));
}

/* --------------------------------------------------------------------------------------------- */
/* LA11, LR04: a large file and four small ones, each small one alone in its sector. The large   */
/* one then fits no sector that is opened, unless what is left of the newest sector first takes  */
/* the small file of the sector that is given up next.                                           */
/* --------------------------------------------------------------------------------------------- */
static void _UTPack(void)
{
#if SSF_FS_SECTOR_PROGRAMS == 0u
    static const uint8_t order[] = { 4u, 0, 1u, 2u, 3u, 3u, 1u, 3u, 4u, 0, 4u };
    SSFFSOutcome_t outcome;
    size_t len;
    size_t got;
    uint32_t ver[UT_FILES];
    uint32_t i;
    uint32_t f;

    snprintf(_utWhere, sizeof(_utWhere), "pack");
    _UTDevice(6u, NULL, 0);
    UT_CHECK(_UTFormat(&outcome) && _UTMount(&outcome));
    memset(ver, 0, sizeof(ver));
    for (i = 0; i < sizeof(order); i++)
    {
        f = order[i];
        /* File 4 is 80 % of what a sector holds, the others 29 %: 196 % in all, 200 % promised */
        len = ((((size_t)SSF_FS_ROOM * ((f == 4u) ? 80u : 29u)) / 100u) / SSF_FS_ALIGN) *
              SSF_FS_ALIGN;
        len -= SSF_FS_REC_HDR_SIZE;
        ver[f]++;
        _UTFill(f, ver[f], _utData, len);
        UT_CHECK(SSFFSWriteFile(&_utVol, _utName[f], _utData, len, &outcome) &&
                 (outcome == SSF_FS_OUTCOME_OK));
    }
    for (f = 0; f < 5u; f++)
    {
        len = ((((size_t)SSF_FS_ROOM * ((f == 4u) ? 80u : 29u)) / 100u) / SSF_FS_ALIGN) *
              SSF_FS_ALIGN;
        len -= SSF_FS_REC_HDR_SIZE;
        _UTFill(f, ver[f], _utWant, len);
        UT_CHECK(SSFFSReadFile(&_utVol, _utName[f], _utBuf, sizeof(_utBuf), &got, &outcome) &&
                 (got == len) && (memcmp(_utBuf, _utWant, len) == 0));
    }
    SSFFSUnmount(&_utVol);
#endif
}

/* --------------------------------------------------------------------------------------------- */
/* LA05, LQ20: a cut in the first copy of a new sector's header can leave that copy whole and    */
/* the second one blank. Changes made after the next Mount must not rest on that one copy: they  */
/* are there when it no longer reads.                                                            */
/* --------------------------------------------------------------------------------------------- */
static void _UTOneHeader(void)
{
    UTState_t st = _utOld[1];
    SSFFSOutcome_t outcome;
    uint32_t sector;
    uint8_t part;

    for (part = 0; part < 2u; part++)
    {
        snprintf(_utWhere, sizeof(_utWhere), "one header copy, part %u", (unsigned int)part);
        _utShape = 1u;
        st = _utOld[1];
        _UTStart(0);
        /* The large file opens a sector */
        UT_CHECK(_UTRun(UT_OP_BIG, &st, &outcome) && (outcome == SSF_FS_OUTCOME_OK));
        UT_CHECK(_utVol.head != _utHead[1]);
        sector = (uint32_t)_utVol.head * UT_S;
        SSFFSUnmount(&_utVol);
        /* As the cut leaves it: no second copy */
        memset(&_utMem[sector + SSF_FS_SEC_HDR_SIZE], 0xff, SSF_FS_SEC_HDR_SIZE);
        UT_CHECK(_UTMount(&outcome) && (outcome == SSF_FS_OUTCOME_OK) && _UTHas(&st));
        st.ver[0] = 3u;
        UT_CHECK(_UTWrite(0, 3u, &outcome) && (outcome == SSF_FS_OUTCOME_OK));
        st.ver[1] = 0;
        UT_CHECK(SSFFSRemove(&_utVol, _utName[1], &outcome) && (outcome == SSF_FS_OUTCOME_OK));
        UT_CHECK(_UTHas(&st));
        SSFFSUnmount(&_utVol);
        /* The first copy decays: a bit, or a unit that no longer reads */
        if (part == 0) SSFFSSimFlipBit(&_utSim, sector + 17u, 2u);
        else UT_CHECK(SSFFSSimSetUnreadable(&_utSim, sector));
        UT_CHECK(_UTMount(&outcome) && (outcome == SSF_FS_OUTCOME_OK) && _UTHas(&st));
        _UTGoOn(st);
    }
}

/* --------------------------------------------------------------------------------------------- */
/* LR09: of two records of a file the one with the higher sequence counts, wherever it is.       */
/* --------------------------------------------------------------------------------------------- */
static void _UTOutOfOrder(void)
{
    UTState_t st = _utOld[0];
    SSFFSOutcome_t outcome;
    uint32_t at;
    uint32_t first;
    uint32_t second;

    snprintf(_utWhere, sizeof(_utWhere), "records out of order");
    _utShape = 0;
    _UTStart(0);
    at = ((uint32_t)_utVol.head * UT_S) + _utVol.pos;
    first = SSF_FS_REC_SIZE((uint32_t)_UTData(0, 2u, _utData));
    second = SSF_FS_REC_SIZE((uint32_t)_UTData(0, 3u, _utData));
    UT_CHECK(_UTWrite(0, 2u, &outcome) && _UTWrite(0, 3u, &outcome));
    UT_CHECK(_UTRecordOf(_utName[0]) == (at + first));
    SSFFSUnmount(&_utVol);
    /* The later record first, the earlier one after it */
    memcpy(_utBuf, &_utMem[at], first);
    memmove(&_utMem[at], &_utMem[at + first], second);
    memcpy(&_utMem[at + second], _utBuf, first);
    st.ver[0] = 3u;
    UT_CHECK(_UTMount(&outcome) && (outcome == SSF_FS_OUTCOME_OK) && _UTHas(&st));
    SSFFSUnmount(&_utVol);
}

/* --------------------------------------------------------------------------------------------- */
/* LT04: one wrong bit in one read, anywhere, is never stored and loses nothing.                 */
/* --------------------------------------------------------------------------------------------- */
static void _UTWrongReads(UTOp_t op)
{
    UTState_t st;
    SSFFSOutcome_t outcome;
    uint32_t newest = (uint32_t)_utHead[_utShape] * UT_S;
    uint32_t at;
    uint32_t nth;
    bool isDone;

    for (at = 0; at < UT_MEM_SIZE; at += UT_STEP * (((at >= newest) && (at < (newest + UT_S))) ?
                                                    UT_SPARSE(11u) : UT_SPARSE(97u)))
    {
        /* Past the end of what a sector holds nothing is read twice */
        if (((at % UT_S) > 64u) && (_utImage[_utShape][at] == 0xffu) &&
            (_utImage[_utShape][at - 1u] == 0xffu) && (_utImage[_utShape][at - 64u] == 0xffu))
        { continue; }
        for (nth = 0; nth < ((op == UT_OP_FORMAT) ? 1u : 3u); nth++)
        {
            snprintf(_utWhere, sizeof(_utWhere), "wrong read op %d at %u nth %u", (int)op,
                     (unsigned int)at, (unsigned int)nth);
            _UTStart(at);
            st = _utOld[_utShape];
            SSFFSSimReadFaultAt(&_utSim, at, nth, SSF_FS_SIM_READ_FAULT_FLIP);
            isDone = _UTRun(op, &st, &outcome);
            SSFFSSimDisarm(&_utSim);
            UT_CHECK(isDone || (outcome == SSF_FS_OUTCOME_DEVICE));
            if (op != UT_OP_FORMAT)
            {
                UT_CHECK(_UTHas(&st));
                SSFFSUnmount(&_utVol);
            }
            _UTSettle(op, isDone);
        }
    }
}

/* --------------------------------------------------------------------------------------------- */
/* LA08: one read of a file that fails or is wrong does not lose it: ReadFile gives the file.    */
/* --------------------------------------------------------------------------------------------- */
static void _UTReads(void)
{
    SSFFSOutcome_t outcome;
    size_t len;
    size_t got;
    uint32_t f;
    uint32_t at;
    uint32_t i;

    _UTStart(0);
    for (f = 0; f < UT_FILES; f++)
    {
        if (_utOld[_utShape].ver[f] == 0) continue;
        len = _UTData(f, _utOld[_utShape].ver[f], _utWant);
        at = _utVol.entry[0].offset;
        for (i = 0; i < SSF_FS_MAX_FILES; i++)
        { if (strcmp(_utVol.entry[i].name, _utName[f]) == 0) at = _utVol.entry[i].offset; }
        for (i = 0; i < SSF_FS_REC_SIZE(len); i += (i < 80u) ? 1u : UT_SPARSE(5u))
        {
            snprintf(_utWhere, sizeof(_utWhere), "bad read of file %u at %u", (unsigned int)f,
                     (unsigned int)i);
            SSFFSSimReadFaultAt(&_utSim, at + i, 0,
                                ((i & 1u) == 0) ? SSF_FS_SIM_READ_FAULT_FLIP :
                                SSF_FS_SIM_READ_FAULT_FAIL);
            UT_CHECK(SSFFSReadFile(&_utVol, _utName[f], _utBuf, sizeof(_utBuf), &got, &outcome) &&
                     (outcome == SSF_FS_OUTCOME_OK) && (got == len) &&
                     (memcmp(_utBuf, _utWant, len) == 0));
            SSFFSSimDisarm(&_utSim);
        }
    }
    SSFFSUnmount(&_utVol);
}

/* --------------------------------------------------------------------------------------------- */
/* Returns the number of files of the mounted volume that are not as in st, the last of them in  */
/* *lostOut. Each is lost as LA05 allows: gone, not readable, or an earlier version.             */
/* --------------------------------------------------------------------------------------------- */
static uint32_t _UTCountLost(const UTState_t *st, uint32_t *lostOut)
{
    SSFFSOutcome_t outcome;
    size_t len;
    size_t got;
    uint32_t lost = 0;
    uint32_t f;
    uint32_t v;
    bool isFound;

    for (f = 0; f < UT_FILES; f++)
    {
        isFound = SSFFSSize(&_utVol, _utName[f], &got, &outcome);
        if ((st->ver[f] == 0) && (isFound == false)) continue;
        if (isFound && (st->ver[f] != 0))
        {
            len = _UTData(f, st->ver[f], _utWant);
            if ((got == len) &&
                SSFFSReadFile(&_utVol, _utName[f], _utBuf, sizeof(_utBuf), &got, &outcome) &&
                (got == len) && (memcmp(_utBuf, _utWant, len) == 0)) continue;
        }
        lost++;
        *lostOut = f;
        if (isFound == false) continue;
        if (SSFFSReadFile(&_utVol, _utName[f], _utBuf, sizeof(_utBuf), &got, &outcome) == false)
        {
            UT_CHECK((outcome == SSF_FS_OUTCOME_CORRUPT) || (outcome == SSF_FS_OUTCOME_DEVICE));
            continue;
        }
        /* LA04: what is returned as good was written once */
        for (v = 1u; v < UT_VERSIONS; v++)
        {
            if ((got == _UTData(f, v, _utWant)) && (memcmp(_utBuf, _utWant, got) == 0)) break;
        }
        UT_CHECK(v < UT_VERSIONS);
    }
    return lost;
}

/* --------------------------------------------------------------------------------------------- */
/* LT03: one decayed bit or one unreadable unit anywhere costs one file at most, found at Mount  */
/* or later, and never stops Mount or a change.                                                  */
/* --------------------------------------------------------------------------------------------- */
static void _UTDecay(void)
{
    SSFFSOutcome_t outcome;
    UTState_t st;
    uint32_t used;
    uint32_t s;
    uint32_t at;
    uint32_t lost;
    uint32_t f = 0;
    uint32_t cases = 0;
    uint32_t hurt = 0;
    uint8_t bit;                       /* 8: the whole unit does not read */
    bool isLate;
    bool isDense;

    for (s = 0; s < UT_SECTORS; s++)
    {
        /* Past the end too: free space may decay as well */
        for (used = UT_S; (used > 0) && (_utImage[_utShape][(s * UT_S) + (used - 1u)] == 0xffu);
             used--) {}
        used = SSF_MIN(used + 20u, UT_S);
        for (at = 0; at < used; at++)
        {
            /* Every bit of the newest sector's headers and of what is near them; the rest thinner */
            isDense = (s == _utHead[_utShape]) && ((at < (SSF_FS_SEC_HDRS_SIZE + 64u)) ||
                      ((at >= SSF_FS_FIRST) && (at < (SSF_FS_FIRST + 160u))));
            if ((isDense == false) && ((at % UT_SPARSE(3u)) != 0)) continue;
            for (bit = 0; bit < 9u; bit++)
            {
                if ((isDense == false) && (bit != (uint8_t)((at / UT_SPARSE(3u)) % 9u))) continue;
                isLate = (((at + bit) % 3u) == 0);
                snprintf(_utWhere, sizeof(_utWhere), "decay sector %u at %u bit %u late %d",
                         (unsigned int)s, (unsigned int)at, (unsigned int)bit, (int)isLate);
                _UTDevice(UT_SECTORS, _utImage[_utShape], at);
                if (isLate) UT_CHECK(_UTMount(&outcome));
                if (bit < 8u) SSFFSSimFlipBit(&_utSim, (s * UT_S) + at, bit);
                else UT_CHECK(SSFFSSimSetUnreadable(&_utSim, ((s * UT_S) + at) -
                                                    (at % SSF_FS_PROGRAM_UNIT)));
                if (isLate == false)
                { UT_CHECK(_UTMount(&outcome) && (outcome == SSF_FS_OUTCOME_OK)); }
                st = _utOld[_utShape];
                lost = _UTCountLost(&st, &f);
                UT_CHECK(lost <= 1u);
                cases++;
                hurt += lost;
                /* The lost file is written again, or removed again: then all is as it was */
                if (lost != 0)
                {
                    if (st.ver[f] == 0) UT_CHECK(SSFFSRemove(&_utVol, _utName[f], &outcome));
                    else UT_CHECK(_UTWrite(f, st.ver[f], &outcome));
                    UT_CHECK(outcome == SSF_FS_OUTCOME_OK);
                }
                UT_CHECK(_UTHas(&st));
                _UTGoOn(st);
            }
        }
    }
    /* Most of a volume is not a live record's data or header */
    UT_CHECK((hurt != 0) && (hurt < cases));
}

/* --------------------------------------------------------------------------------------------- */
/* LA09: the first Format of a blank region, cut at each op: no volume, or the empty one.        */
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
            _UTDevice(SSF_FS_MIN_SECTORS, NULL, cut);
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
/* LA11: the promise at its limits. A volume filled to what Stat says, with files of a sector    */
/* and with files of every size, takes every change that does not grow it, and never FULL.       */
/* --------------------------------------------------------------------------------------------- */
#define UT_SPACE_FILES (SSF_MIN((uint32_t)SSF_FS_MAX_FILES, 12u))
static void _UTPromise(uint16_t count, bool isMixed)
{
    static size_t lens[12];
    static uint32_t vers[12];
    char name[SSF_FS_NAME_MAX_LEN + 1u];
    SSFFSOutcome_t outcome;
    SSFFSStat_t stat;
    size_t len;
    uint32_t files;
    uint32_t i;
    uint32_t r;

    snprintf(_utWhere, sizeof(_utWhere), "promise, %u sectors, mixed %d", (unsigned int)count,
             (int)isMixed);
    _utRandom = count + (uint32_t)isMixed;
    _UTDevice(count, NULL, 0);
    UT_CHECK(_UTFormat(&outcome) && _UTMount(&outcome));
    /* New files of what Stat says fits, until nothing does */
    for (files = 0; files < UT_SPACE_FILES; files++)
    {
        SSFFSStat(&_utVol, &stat);
        if (stat.maxWriteBytes == 0) break;
        lens[files] = stat.maxWriteBytes;
        if (isMixed && ((files + 1u) < UT_SPACE_FILES))
        { lens[files] = _UTRand((uint32_t)stat.maxWriteBytes + 1u) >> _UTRand(4u); }
        vers[files] = 1u;
        snprintf(name, sizeof(name), "f%u", (unsigned int)files);
        _UTFill(files, 1u, _utData, lens[files]);
        UT_CHECK(SSFFSWriteFile(&_utVol, name, _utData, lens[files], &outcome) &&
                 (outcome == SSF_FS_OUTCOME_OK));
    }
    SSFFSStat(&_utVol, &stat);
    UT_CHECK(stat.fileCount == files);
    if (stat.maxWriteBytes == 0)
    {
        /* No room for a record header more is no room for that much more of a file; with a    */
        /* limit of programs, for a program's share of a sector more                            */
        len = lens[0] + SSF_FS_REC_HDR_SIZE + SSF_FS_ALIGN;
#if SSF_FS_SECTOR_PROGRAMS != 0u
        len += (SSF_FS_ROOM / SSF_FS_ROOM_PROGRAMS) + SSF_FS_WORK_BUF_SIZE;
#endif
        len = SSF_MIN(len, (size_t)UT_DATA_SIZE);
        UT_CHECK((SSFFSWriteFile(&_utVol, "f0", _utData, len, &outcome) == false) &&
                 (outcome == SSF_FS_OUTCOME_FULL));
    }
    /* Changes that do not grow a file: every one is made, whatever the order */
    for (r = 0; r < (40u * (uint32_t)count); r++)
    {
        i = _UTRand(files);
        snprintf(name, sizeof(name), "f%u", (unsigned int)i);
        if (isMixed && (_UTRand(4u) == 0)) lens[i] -= _UTRand((uint32_t)lens[i] + 1u) / 4u;
        vers[i]++;
        _UTFill(i, vers[i], _utData, lens[i]);
        /* A file of no bytes is what it was */
        UT_CHECK(SSFFSWriteFile(&_utVol, name, _utData, lens[i], &outcome) &&
                 (outcome == ((lens[i] == 0) ? SSF_FS_OUTCOME_UNCHANGED : SSF_FS_OUTCOME_OK)));
        if ((r % 16u) == 0) _UTRemount();
        /* And a new file of just what Stat says then fits, and goes again */
        SSFFSStat(&_utVol, &stat);
        if ((stat.maxWriteBytes != 0) && ((r % 8u) == 0))
        {
            _UTFill(99u, r, _utData, stat.maxWriteBytes);
            UT_CHECK(SSFFSWriteFile(&_utVol, "new", _utData, stat.maxWriteBytes, &outcome) &&
                     (outcome == SSF_FS_OUTCOME_OK));
            UT_CHECK(SSFFSRemove(&_utVol, "new", &outcome) && (outcome == SSF_FS_OUTCOME_OK));
        }
    }
    _UTRemount();
    for (i = 0; i < files; i++)
    {
        snprintf(name, sizeof(name), "f%u", (unsigned int)i);
        _UTFill(i, vers[i], _utData, lens[i]);
        UT_CHECK(SSFFSReadFile(&_utVol, name, _utBuf, sizeof(_utBuf), &len, &outcome) &&
                 (len == lens[i]) && (memcmp(_utBuf, _utData, len) == 0));
        /* Remove works on a full volume */
        UT_CHECK(SSFFSRemove(&_utVol, name, &outcome) && (outcome == SSF_FS_OUTCOME_OK));
    }
    SSFFSStat(&_utVol, &stat);
    UT_CHECK((stat.fileCount == 0) && (stat.maxWriteBytes == SSF_FS_MAX_FILE_SIZE));
    SSFFSUnmount(&_utVol);
}

/* --------------------------------------------------------------------------------------------- */
/* LT05: space to the byte, what FULL and TOO_MANY_FILES write, a file of one byte.              */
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
    uint32_t at;
    uint32_t differ;
    uint16_t count;
    uint8_t b;

    for (count = SSF_FS_MIN_SECTORS; count <= UT_SECTORS; count++)
    {
        snprintf(_utWhere, sizeof(_utWhere), "space, %u sectors", (unsigned int)count);
        _UTDevice(count, NULL, 0);
        UT_CHECK(_UTFormat(&outcome) && _UTMount(&outcome));
        SSFFSStat(&_utVol, &stat);
        UT_CHECK((stat.totalBytes == ((((size_t)count - 2u) / 2u) * SSF_FS_ROOM)) &&
                 (stat.fileCount == 0) && (stat.maxFiles == SSF_FS_MAX_FILES) &&
                 (stat.encrypted == _utIsKeyed) && (stat.generation == 0));
        most = stat.maxWriteBytes;
        UT_CHECK(most == SSF_FS_MAX_FILE_SIZE);
        _UTFill(0, 0, _utData, sizeof(_utData));
        SSFFSSimResetCounters(&_utSim);
        UT_CHECK((SSFFSWriteFile(&_utVol, "big", _utData, most + 1u, &outcome) == false) &&
                 (outcome == SSF_FS_OUTCOME_FULL));
        UT_CHECK((SSFFSWriteFile(&_utVol, "big", _utData, SIZE_MAX, &outcome) == false) &&
                 (outcome == SSF_FS_OUTCOME_FULL));
        SSFFSSimGetCounters(&_utSim, &c);
        UT_CHECK((c.programs == 0) && (c.erases == 0));
        /* A file of a whole sector, and a replace of it */
        UT_CHECK(SSFFSWriteFile(&_utVol, "big", _utData, most, &outcome));
        SSFFSStat(&_utVol, &stat);
        UT_CHECK((stat.generation == 1u) && (stat.fileCount == 1u));
        _UTRemount();
        UT_CHECK(SSFFSReadFile(&_utVol, "big", _utBuf, sizeof(_utBuf), &len, &outcome) &&
                 (len == most) && (memcmp(_utBuf, _utData, len) == 0));
        UT_CHECK(SSFFSWriteFile(&_utVol, "big", &_utData[1], most - 1u, &outcome) &&
                 (outcome == SSF_FS_OUTCOME_OK));
        _UTRemount();
        UT_CHECK(SSFFSReadFile(&_utVol, "big", _utBuf, sizeof(_utBuf), &len, &outcome) &&
                 (len == (most - 1u)) && (memcmp(_utBuf, &_utData[1], len) == 0));
        UT_CHECK(SSFFSRemove(&_utVol, "big", &outcome) && (outcome == SSF_FS_OUTCOME_OK));
        UT_CHECK(SSFFSRemove(&_utVol, "big", &outcome) && (outcome == SSF_FS_OUTCOME_NOT_FOUND));
        /* A file of one byte: zeros up to the record boundary, and with a key not stored as is */
        differ = 0;
        for (i = 0; i < 4u; i++)
        {
            b = (uint8_t)(0x30u + i);
            UT_CHECK(SSFFSWriteFile(&_utVol, "o", &b, 1u, &outcome) &&
                     (outcome == SSF_FS_OUTCOME_OK));
            at = _UTRecordOf("o") + SSF_FS_REC_HDR_SIZE;
            if (_utMem[at] != b) differ++;
            for (j = 1u; j < SSF_FS_ALIGN; j++) UT_CHECK(_utMem[at + j] == 0);
            _UTRemount();
            _utBuf[0] = 0;
            UT_CHECK(SSFFSReadFile(&_utVol, "o", _utBuf, 1u, &len, &outcome) && (len == 1u) &&
                     (_utBuf[0] == b));
        }
        UT_CHECK((differ != 0) == _utIsKeyed);
        UT_CHECK(SSFFSRemove(&_utVol, "o", &outcome) && (outcome == SSF_FS_OUTCOME_OK));
        /* As many files as the directory holds */
        for (i = 0; i < SSF_FS_MAX_FILES; i++)
        {
            snprintf(name, sizeof(name), "f%u", (unsigned int)i);
            if (SSFFSWriteFile(&_utVol, name, _utData, i % 9u, &outcome) == false) break;
        }
        if (i == SSF_FS_MAX_FILES)
        {
            SSFFSSimResetCounters(&_utSim);
            UT_CHECK((SSFFSWriteFile(&_utVol, "more", _utData, 1u, &outcome) == false) &&
                     (outcome == SSF_FS_OUTCOME_TOO_MANY_FILES));
            SSFFSSimGetCounters(&_utSim, &c);
            UT_CHECK((c.programs == 0) && (c.erases == 0));
            SSFFSStat(&_utVol, &stat);
            UT_CHECK((stat.maxWriteBytes == 0) && (stat.fileCount == SSF_FS_MAX_FILES));
            UT_CHECK(SSFFSWriteFile(&_utVol, "f0", _utData, 20u, &outcome));
            /* A full directory mounts, and gives up an entry */
            _UTRemount();
            UT_CHECK(SSFFSRemove(&_utVol, "f0", &outcome) && (outcome == SSF_FS_OUTCOME_OK));
            if (SSF_FS_MAX_FILES > 1u)
            {
                UT_CHECK(SSFFSReadFile(&_utVol, "f1", _utBuf, 1u, &len, &outcome) && (len == 1u) &&
                         (_utBuf[0] == _utData[0]));
            }
            _UTRemount();
            SSFFSStat(&_utVol, &stat);
            UT_CHECK(stat.fileCount == (SSF_FS_MAX_FILES - 1u));
            for (i = 1u; i < SSF_FS_MAX_FILES; i++)
            {
                snprintf(name, sizeof(name), "f%u", (unsigned int)i);
                UT_CHECK(SSFFSSize(&_utVol, name, &len, NULL) && (len == (i % 9u)));
            }
        }
        else UT_CHECK(outcome == SSF_FS_OUTCOME_FULL);
        SSFFSUnmount(&_utVol);
        _UTPromise(count, false);
        _UTPromise(count, true);
    }
}

/* --------------------------------------------------------------------------------------------- */
/* LA10, LA19: what costs nothing, what a change costs, and the smaller outcomes.                */
/* --------------------------------------------------------------------------------------------- */
static void _UTCalls(void)
{
    UTState_t st = _utOld[0];
    SSFFSOutcome_t outcome;
    SSFFSSimCounters_t c;
    char name[SSF_FS_NAME_MAX_LEN + 1u];
    size_t len;
    uint32_t i;

    snprintf(_utWhere, sizeof(_utWhere), "calls");
    _utShape = 0;
    _UTStart(0);
    UT_CHECK(_UTHas(&st));
    /* LA10: no flash activity without a change, and none in Unmount */
    SSFFSSimResetCounters(&_utSim);
    for (i = 0; i < UT_FILES; i++)
    {
        if (st.ver[i] != 0)
        { UT_CHECK(_UTWrite(i, st.ver[i], &outcome) && (outcome == SSF_FS_OUTCOME_UNCHANGED)); }
    }
    UT_CHECK(SSFFSRemove(&_utVol, "none", &outcome) && (outcome == SSF_FS_OUTCOME_NOT_FOUND));
    UT_CHECK(SSFFSRemove(&_utVol, "none", NULL));
    SSFFSSimGetCounters(&_utSim, &c);
    UT_CHECK((c.programs == 0) && (c.erases == 0));
    /* Same length, one bit changed: not unchanged. LA19: it costs its record */
    len = _UTData(0, 1u, _utBuf);
    _utBuf[len - 1u] ^= 1u;
    UT_CHECK(SSFFSWriteFile(&_utVol, _utName[0], _utBuf, len, &outcome) &&
             (outcome == SSF_FS_OUTCOME_OK));
    SSFFSSimGetCounters(&_utSim, &c);
    UT_CHECK((c.programs == SSF_FS_REC_PROGRAMS(len)) && (c.erases == 0) &&
             (c.bytesProgrammed == SSF_FS_REC_SIZE(len)));
    UT_CHECK(_UTWrite(0, 1u, &outcome) && (outcome == SSF_FS_OUTCOME_OK) && _UTHas(&st));
    UT_CHECK(SSFFSRemove(&_utVol, _utName[0], &outcome) && (outcome == SSF_FS_OUTCOME_OK));
    UT_CHECK(_UTWrite(0, 1u, &outcome) && (outcome == SSF_FS_OUTCOME_OK) && _UTHas(&st));
    /* LA19: Mount reads the data of the last record only: a read of the large file's data, */
    /* which is not the last, would fail here, and none does                                  */
    i = _UTRecordOf(_utName[UT_PAD]) + SSF_FS_REC_HDR_SIZE +
        ((uint32_t)_UTData(UT_PAD, st.ver[UT_PAD], _utBuf) / 2u);
    SSFFSUnmount(&_utVol);
    SSFFSSimResetCounters(&_utSim);
    SSFFSSimReadFaultAt(&_utSim, i, 0, SSF_FS_SIM_READ_FAULT_FAIL);
    UT_CHECK(_UTMount(&outcome) && (outcome == SSF_FS_OUTCOME_OK));
    SSFFSSimGetCounters(&_utSim, &c);
    SSFFSSimDisarm(&_utSim);
    UT_CHECK((c.readFaults == 0) && (c.bytesRead < UT_S));
    UT_CHECK(_UTHas(&st));
    /* Buffer too small, by one and by all, and just right */
    memset(_utBuf, 0x55, 600u);
    UT_CHECK((SSFFSReadFile(&_utVol, _utName[0], _utBuf, 96u, &len, &outcome) == false) &&
             (outcome == SSF_FS_OUTCOME_BUF_TOO_SMALL) && (len == 97u) && (_utBuf[0] == 0x55u));
    UT_CHECK((SSFFSReadFile(&_utVol, _utName[0], _utBuf, 0, &len, &outcome) == false) &&
             (outcome == SSF_FS_OUTCOME_BUF_TOO_SMALL) && (len == 97u) && (_utBuf[0] == 0x55u));
    UT_CHECK(SSFFSReadFile(&_utVol, _utName[0], _utBuf, 97u, &len, &outcome) && (len == 97u) &&
             (_utBuf[97] == 0x55u));
    /* ListNext from a name that is not there, and past the last */
    strcpy(name, "a.zzz");
    UT_CHECK(SSFFSListNext(&_utVol, name, sizeof(name), NULL, NULL) &&
             (strcmp(name, _utName[1]) == 0));
    strcpy(name, "zzz");
    UT_CHECK((SSFFSListNext(&_utVol, name, sizeof(name), &len, &outcome) == false) &&
             (outcome == SSF_FS_OUTCOME_NOT_FOUND) && (strcmp(name, "zzz") == 0));
    UT_CHECK((SSFFSSize(&_utVol, "zzz", &len, &outcome) == false) && (len == 0) &&
             (outcome == SSF_FS_OUTCOME_NOT_FOUND));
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
    _UTDevice(UT_SECTORS, NULL, 0);
    SSF_ASSERT_TEST(SSFFSFormat(NULL, 4u, NULL, 0, NULL, &outcome));
    SSF_ASSERT_TEST(SSFFSFormat(&_utSim, 0, NULL, 0, NULL, &outcome));
    SSF_ASSERT_TEST(SSFFSFormat(&_utSim, 3u, NULL, 0, NULL, &outcome));
    SSF_ASSERT_TEST(SSFFSFormat(&_utSim, UT_SECTORS + 1u, NULL, 0, NULL, &outcome));
    SSF_ASSERT_TEST(SSFFSFormat(&_utSim, 4u, NULL, 1u, NULL, &outcome));
    SSF_ASSERT_TEST(SSFFSFormat(&_utSim, 4u, _utKey, 31u, _utSalt, &outcome));
    SSF_ASSERT_TEST(SSFFSFormat(&_utSim, 4u, _utKey, sizeof(_utKey), NULL, &outcome));
    SSF_ASSERT_TEST(SSFFSFormat(&_utSim, 4u, NULL, 0, _utSalt, &outcome));
    SSF_ASSERT_TEST(SSFFSMount(NULL, &_utSim, 4u, NULL, 0, &outcome));
    SSF_ASSERT_TEST(SSFFSMount(&_utVol, NULL, 4u, NULL, 0, &outcome));
    SSF_ASSERT_TEST(SSFFSMount(&_utVol, &_utSim, 3u, NULL, 0, &outcome));
    SSF_ASSERT_TEST(SSFFSMount(&_utVol, &_utSim, UT_SECTORS + 1u, NULL, 0, &outcome));
    SSF_ASSERT_TEST(SSFFSMount(&_utVol, &_utSim, 4u, NULL, 32u, &outcome));
    /* Not mounted */
    SSF_ASSERT_TEST(SSFFSUnmount(&_utVol));
    SSF_ASSERT_TEST(SSFFSStat(&_utVol, &stat));
    SSF_ASSERT_TEST(SSFFSReadFile(&_utVol, "a", &b, 1u, &len, &outcome));
    SSF_ASSERT_TEST(SSFFSWriteFile(&_utVol, "a", &b, 1u, &outcome));
    SSF_ASSERT_TEST(SSFFSSize(&_utVol, "a", &len, &outcome));
    SSF_ASSERT_TEST(SSFFSRemove(&_utVol, "a", &outcome));
    SSF_ASSERT_TEST(SSFFSListNext(&_utVol, name, sizeof(name), &len, &outcome));
    /* A region of an odd number of sectors is one as well */
    _utSectors = 5u;
    _utIsKeyed = false;
    UT_CHECK(_UTFormat(&outcome) && _UTMount(&outcome));
    SSF_ASSERT_TEST(SSFFSMount(&_utVol, &_utSim, 5u, NULL, 0, &outcome));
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
    /* LA16: the characters beside each range of a name's are not in it, and its ends are */
    SSF_ASSERT_TEST(SSFFSSize(&_utVol, "@", &len, &outcome));
    SSF_ASSERT_TEST(SSFFSSize(&_utVol, "[", &len, &outcome));
    SSF_ASSERT_TEST(SSFFSSize(&_utVol, "`", &len, &outcome));
    SSF_ASSERT_TEST(SSFFSSize(&_utVol, "{", &len, &outcome));
    SSF_ASSERT_TEST(SSFFSSize(&_utVol, "/", &len, &outcome));
    SSF_ASSERT_TEST(SSFFSSize(&_utVol, ":", &len, &outcome));
    UT_CHECK((SSFFSSize(&_utVol, "AZaz09._-", &len, &outcome) == false) &&
             (outcome == SSF_FS_OUTCOME_NOT_FOUND));
    UT_CHECK((SSFFSSize(&_utVol, "0123456789abcde", &len, &outcome) == false) &&
             (outcome == SSF_FS_OUTCOME_NOT_FOUND));
    SSF_ASSERT_TEST(SSFFSSize(&_utVol, "a", NULL, &outcome));
    SSF_ASSERT_TEST(SSFFSRemove(NULL, "a", &outcome));
    SSF_ASSERT_TEST(SSFFSRemove(&_utVol, "", &outcome));
    SSF_ASSERT_TEST(SSFFSListNext(NULL, name, sizeof(name), &len, &outcome));
    SSF_ASSERT_TEST(SSFFSListNext(&_utVol, NULL, sizeof(name), &len, &outcome));
    SSF_ASSERT_TEST(SSFFSListNext(&_utVol, name, sizeof(name) - 1u, &len, &outcome));
    strcpy(name, "a b");
    SSF_ASSERT_TEST(SSFFSListNext(&_utVol, name, sizeof(name), &len, &outcome));
    SSFFSUnmount(&_utVol);
}

static void _UTPut32(uint8_t *bufOut, uint32_t value)
{
    uint8_t i;

    for (i = 0; i < 4u; i++) bufOut[i] = (uint8_t)(value >> (8u * i));
}

static uint32_t _UTGet32(const uint8_t *buf)
{
    return (uint32_t)buf[0] | ((uint32_t)buf[1] << 8) | ((uint32_t)buf[2] << 16) |
           ((uint32_t)buf[3] << 24);
}

/* --------------------------------------------------------------------------------------------- */
/* Gives the header of sector s of _utMem the CRCs that it and its directory have now, in both   */
/* copies. Not its CMAC: that takes the key.                                                     */
/* --------------------------------------------------------------------------------------------- */
static void _UTFixSec(uint32_t s)
{
    uint8_t *h = &_utMem[s * UT_S];
    uint32_t count = (uint32_t)h[24] | ((uint32_t)h[25] << 8);

    if (count <= SSF_FS_MAX_FILES)
    {
        _UTPut32(&h[52], SSFCRC32(&h[SSF_FS_SEC_HDRS_SIZE], count * SSF_FS_DIR_ENTRY_SIZE,
                                  SSF_CRC32_INITIAL));
    }
    _UTPut32(&h[76], SSFCRC32(h, 76u, SSF_CRC32_INITIAL));
    memcpy(&h[SSF_FS_SEC_HDR_SIZE], h, SSF_FS_SEC_HDR_SIZE);
}

/* Gives the record header at at of _utMem the CRC its bytes have now */
static void _UTFixRec(uint32_t at)
{
    _UTPut32(&_utMem[at + 48u], SSFCRC32(&_utMem[at], 48u, SSF_CRC32_INITIAL));
}

/* --------------------------------------------------------------------------------------------- */
/* LA15: a volume of another build is MISMATCH, and nothing is written.                          */
/* --------------------------------------------------------------------------------------------- */
static void _UTOtherBuilds(void)
{
    /* Header byte, bit, and what Mount says when both copies have it changed */
    static const struct { uint8_t at; uint8_t bit; SSFFSOutcome_t outcome; } row[] =
    {
        { 0, 0x01u, SSF_FS_OUTCOME_NOT_FORMATTED }, { 4u, 0x02u, SSF_FS_OUTCOME_MISMATCH },
        { 5u, 0x20u, SSF_FS_OUTCOME_MISMATCH }, { 6u, 0x10u, SSF_FS_OUTCOME_MISMATCH },
        { 7u, 0x01u, SSF_FS_OUTCOME_MISMATCH }, { 9u, 0x04u, SSF_FS_OUTCOME_MISMATCH },
        { 12u, 0x01u, SSF_FS_OUTCOME_MISMATCH }, { 14u, 0x40u, SSF_FS_OUTCOME_MISMATCH }
    };
    SSFFSOutcome_t outcome;
    uint32_t i;
    uint32_t both;

    _utShape = 0;
    UT_CHECK(_utHead[0] == 0);
    for (i = 0; i < (sizeof(row) / sizeof(row[0])); i++)
    {
        snprintf(_utWhere, sizeof(_utWhere), "other build, row %u", (unsigned int)i);
        for (both = 0; both < 2u; both++)
        {
            _UTDevice(UT_SECTORS, _utImage[0], 0);
            memcpy(_utBefore, _utMem, SSF_FS_SEC_HDRS_SIZE);
            _utMem[row[i].at] ^= row[i].bit;
            _UTFixSec(0);
            /* In one copy only it is damage, and the other serves */
            if (both == 0)
            {
                memcpy(&_utMem[SSF_FS_SEC_HDR_SIZE], _utBefore, SSF_FS_SEC_HDR_SIZE);
                UT_CHECK(_UTMount(&outcome) && (outcome == SSF_FS_OUTCOME_OK) &&
                         _UTHas(&_utOld[0]));
                SSFFSUnmount(&_utVol);
            }
            else UT_CHECK((_UTMount(&outcome) == false) && (outcome == row[i].outcome));
        }
    }
    _UTDevice(UT_SECTORS, NULL, 0);
    UT_CHECK((_UTMount(&outcome) == false) && (outcome == SSF_FS_OUTCOME_NOT_FORMATTED));
    /* Without its CRC a header says nothing of the build */
    _UTDevice(UT_SECTORS, _utImage[0], 0);
    _utMem[4] ^= 0x02u;
    _utMem[SSF_FS_SEC_HDR_SIZE + 4u] ^= 0x02u;
    UT_CHECK((_UTMount(&outcome) == false) && (outcome == SSF_FS_OUTCOME_NOT_FORMATTED));
    /* A Mount of fewer sectors than Format had */
    _UTDevice(UT_SECTORS, _utImage[0], 0);
    _utSectors = UT_SECTORS - 1u;
    UT_CHECK((_UTMount(&outcome) == false) && (outcome == SSF_FS_OUTCOME_MISMATCH));
    /* A key for a volume that has none, and none for one that has */
    _UTDevice(UT_SECTORS, _utImage[0], 0);
    UT_CHECK((_UTMountKey(_utIsKeyed ? NULL : _utKey, &outcome) == false) &&
             (outcome == (SSF_FS_ENABLE_ENCRYPTION ? SSF_FS_OUTCOME_KEY : SSF_FS_OUTCOME_KEY)));
}

/* --------------------------------------------------------------------------------------------- */
/* LR10, LN09: the sequence ends. The last changes are made, then FULL; what is there stays.      */
/* --------------------------------------------------------------------------------------------- */
static void _UTSequenceEnd(void)
{
    /* Image 0 is an unencrypted volume */
    UTState_t st = _utOld[0];
    SSFFSOutcome_t outcome;
    SSFFSStat_t stat;

    snprintf(_utWhere, sizeof(_utWhere), "sequence end");
    _UTDevice(UT_SECTORS, _utImage[0], 0);
    _UTPut32(&_utMem[20], 0xfffffffdul);
    _UTFixSec(0);
    UT_CHECK(_UTMount(&outcome) && _UTHas(&st));
    st.ver[1] = 7u;
    UT_CHECK(_UTWrite(1u, 7u, &outcome) && (outcome == SSF_FS_OUTCOME_OK));
    st.ver[0] = 0;
    UT_CHECK(SSFFSRemove(&_utVol, _utName[0], &outcome) && (outcome == SSF_FS_OUTCOME_OK));
    SSFFSStat(&_utVol, &stat);
    UT_CHECK((stat.generation == 0xfffffffful) && (stat.maxWriteBytes == 0));
    UT_CHECK((_UTWrite(1u, 8u, &outcome) == false) && (outcome == SSF_FS_OUTCOME_FULL));
    UT_CHECK((SSFFSRemove(&_utVol, _utName[1], &outcome) == false) &&
             (outcome == SSF_FS_OUTCOME_FULL));
    UT_CHECK(_UTWrite(1u, 7u, &outcome) && (outcome == SSF_FS_OUTCOME_UNCHANGED));
    UT_CHECK(_UTHas(&st));
    _UTRemount();
    UT_CHECK(_UTHas(&st));
    SSFFSUnmount(&_utVol);
}

/* --------------------------------------------------------------------------------------------- */
/* LT06: crafted and random images. Any outcome will do; what is read must fit the volume.       */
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
    uint32_t s;
    uint32_t sector;
    uint32_t mounted = 0;

    for (r = 0; r < rounds; r++)
    {
        snprintf(_utWhere, sizeof(_utWhere), "crafted round %u", (unsigned int)r);
        _utRandom = r;
        _utShape = (uint8_t)(r % UT_SHAPES);
        _UTDevice(UT_SECTORS, _utImage[_utShape], r);
        s = _utHead[_utShape];
        sector = s * UT_S;
        n = 1u + _UTRand(4u);
        for (i = 0; i < n; i++)
        {
            switch (_UTRand(5u))
            {
            case 0:
                /* The sector's header, past what names the build */
                at = sector + 16u + _UTRand(60u);
                break;
            case 1:
                /* Its directory */
                at = sector + SSF_FS_SEC_HDRS_SIZE + _UTRand((UT_FILES + 1u) * SSF_FS_DIR_ENTRY_SIZE);
                break;
            case 2:
                /* A record header: the first, or one found from the lengths before it */
                at = sector + SSF_FS_FIRST;
                while ((_UTRand(3u) != 0) &&
                       ((at + SSF_FS_REC_SIZE(_UTGet32(&_utMem[at + 20u]) % UT_S)) <
                        (sector + _utPos[_utShape])))
                { at += SSF_FS_REC_SIZE(_UTGet32(&_utMem[at + 20u]) % UT_S); }
                _utMem[at + _UTRand(48u)] = (_UTRand(2u) == 0) ? odd[_UTRand(sizeof(odd))] :
                                            (uint8_t)_UTRand(256u);
                if (_UTRand(8u) != 0) _UTFixRec(at);
                continue;
            case 3:
                /* Anything of the newest sector */
                at = sector + _UTRand(UT_S);
                break;
            default:
                /* Another sector's header */
                at = (_UTRand(UT_SECTORS) * UT_S) + 16u + _UTRand(60u);
                if (_UTRand(8u) != 0)
                {
                    _utMem[at] = (uint8_t)_UTRand(256u);
                    _UTFixSec(at / UT_S);
                    continue;
                }
                break;
            }
            _utMem[at] = (_UTRand(2u) == 0) ? odd[_UTRand(sizeof(odd))] : (uint8_t)_UTRand(256u);
        }
        if (_UTRand(8u) != 0) _UTFixSec(s);
        if (_UTMount(&outcome) == false) continue;
        mounted++;
        SSFFSStat(&_utVol, &stat);
        name[0] = 0;
        for (i = 0; SSFFSListNext(&_utVol, name, sizeof(name), &len, NULL); i++)
        {
            UT_CHECK(len <= SSF_FS_MAX_FILE_SIZE);
            (void)SSFFSReadFile(&_utVol, name, _utBuf, sizeof(_utBuf), &len, &outcome);
        }
        UT_CHECK((i == stat.fileCount) && (i <= SSF_FS_MAX_FILES));
        (void)_UTWrite(0, 3u, &outcome);
        (void)_UTWrite(UT_PAD, 5u, &outcome);
        (void)SSFFSRemove(&_utVol, _utName[1], &outcome);
        SSFFSUnmount(&_utVol);
        UT_CHECK(_UTMount(&outcome));
        SSFFSUnmount(&_utVol);
    }
    UT_CHECK(mounted > (rounds / 2u));
}

/* --------------------------------------------------------------------------------------------- */
/* LA14, LA21: directories and records that no change makes, with good CRCs.                     */
/* --------------------------------------------------------------------------------------------- */
static void _UTForged(void)
{
    UTState_t st = _utOld[1];
    SSFFSOutcome_t outcome;
    uint32_t sector = (uint32_t)_utHead[1] * UT_S;
    uint32_t at;
    uint32_t i;

    _utShape = 1u;
    /* A directory whose entry has a place outside the region, a length no file has, or a name  */
    /* that is none: it does not count, and the records do (LR09)                               */
    for (i = 0; i < 3u; i++)
    {
        snprintf(_utWhere, sizeof(_utWhere), "forged directory %u", (unsigned int)i);
        _UTDevice(UT_SECTORS, _utImage[1], 0);
        at = sector + SSF_FS_SEC_HDRS_SIZE;
        if (i == 0) _UTPut32(&_utMem[at + 24u], UT_MEM_SIZE);
        if (i == 1u) _UTPut32(&_utMem[at + 20u], SSF_FS_MAX_FILE_SIZE + 1u);
        if (i == 2u) _utMem[at + 1u] = (uint8_t)'/';
        _UTFixSec(_utHead[1]);
        UT_CHECK(_UTMount(&outcome) && (outcome == SSF_FS_OUTCOME_OK) && _UTHas(&st));
        _UTGoOn(st);
    }
    /* More entries than a directory has room for: no header */
    snprintf(_utWhere, sizeof(_utWhere), "forged count");
    _UTDevice(UT_SECTORS, _utImage[0], 0);
    _utMem[24] = (uint8_t)(SSF_FS_MAX_FILES + 1u);
    _utMem[25] = (uint8_t)((SSF_FS_MAX_FILES + 1u) >> 8);
    _UTFixSec(0);
    UT_CHECK((_UTMount(&outcome) == false) && (outcome == SSF_FS_OUTCOME_NOT_FORMATTED));
    /* A record whose length runs past its sector: not a record */
    snprintf(_utWhere, sizeof(_utWhere), "forged length");
    _UTDevice(UT_SECTORS, _utImage[0], 0);
    _UTPut32(&_utMem[SSF_FS_FIRST + 20u], SSF_FS_MAX_FILE_SIZE + SSF_FS_ALIGN);
    _UTFixRec(SSF_FS_FIRST);
    UT_CHECK(_UTMount(&outcome) && (outcome == SSF_FS_OUTCOME_OK));
    UT_CHECK(_UTCountLost(&_utOld[0], &i) == 1u);
    SSFFSUnmount(&_utVol);
    /* A note that a file is removed, made without the key: it counts only without a key */
    snprintf(_utWhere, sizeof(_utWhere), "forged removal");
    _utShape = 0;
    _UTDevice(UT_SECTORS, _utImage[0], 0);
    at = _utPos[0];
    memset(&_utMem[at], 0, SSF_FS_REC_HDR_SIZE);
    memcpy(&_utMem[at], _utName[1], strlen(_utName[1]));
    _UTPut32(&_utMem[at + 16u], 1000u);
    _UTPut32(&_utMem[at + 24u], SSF_CRC32_INITIAL);
    _utMem[at + 44u] = 0x0du;
    _UTFixRec(at);
    st = _utOld[0];
    if (_utIsKeyed == false) st.ver[1] = 0;
    UT_CHECK(_UTMount(&outcome) && (outcome == SSF_FS_OUTCOME_OK) && _UTHas(&st));
    SSFFSUnmount(&_utVol);
}

#if SSF_FS_ENABLE_ENCRYPTION == 1
/* --------------------------------------------------------------------------------------------- */
/* LA20, LA21, LA09: what a key keeps off the flash, what counts without it, a change of key.    */
/* --------------------------------------------------------------------------------------------- */
static void _UTKeys(void)
{
    /* The images are keyed volumes */
    UTState_t st = _utOld[0];
    SSFFSOutcome_t outcome;
    uint32_t cut;
    uint32_t at;
    uint32_t i;
    uint32_t f;
    size_t len;
    bool isDone = false;

    snprintf(_utWhere, sizeof(_utWhere), "keys");
    _utShape = 0;
    _UTDevice(UT_SECTORS, _utImage[0], 0);
    UT_CHECK((_UTMountKey(NULL, &outcome) == false) && (outcome == SSF_FS_OUTCOME_KEY));
    UT_CHECK((_UTMountKey(_utKey2, &outcome) == false) && (outcome == SSF_FS_OUTCOME_KEY));
    UT_CHECK((SSFFSMount(&_utVol, &_utSim, UT_SECTORS, _utKey, 16u, &outcome) == false) &&
             (outcome == SSF_FS_OUTCOME_KEY));
    /* LA20: no run of a file's plain bytes is on flash, and none of a derived key */
    UT_CHECK(_UTMount(&outcome));
    for (f = 0; f < UT_FILES; f++)
    {
        len = _UTData(f, st.ver[f], _utWant);
        if ((st.ver[f] == 0) || (len < 16u)) continue;
        for (at = 0; (at + 16u) < UT_MEM_SIZE; at++)
        {
            UT_CHECK((_utMem[at] != _utWant[0]) || (memcmp(&_utMem[at], _utWant, 16u) != 0));
            UT_CHECK(memcmp(&_utMem[at], _utVol.sivKey, 8u) != 0);
            UT_CHECK(memcmp(&_utMem[at], &_utVol.sivKey[32], 8u) != 0);
            UT_CHECK(memcmp(&_utMem[at], _utVol.dirKey, 8u) != 0);
        }
    }
    SSFFSUnmount(&_utVol);
    /* LA21: a directory changed by someone without the key does not count; the records do */
    _utMem[SSF_FS_SEC_HDRS_SIZE + 20u] ^= 1u;
    _utMem[24] = 1u;
    _UTFixSec(0);
    UT_CHECK(_UTMount(&outcome) && (outcome == SSF_FS_OUTCOME_OK) && _UTHas(&st));
    /* Content changed so that its CRC still holds: bits spread as the CRC's polynomial */
    at = _UTRecordOf(_utName[0]) + SSF_FS_REC_HDR_SIZE + 8u;
    SSFFSUnmount(&_utVol);
    for (i = 0; i < 5u; i++)
    { _utMem[at + i] ^= (uint8_t)((((uint64_t)0xedb88320ull << 1) | 1u) >> (8u * i)); }
    UT_CHECK(_UTMount(&outcome) && (outcome == SSF_FS_OUTCOME_OK));
    memset(_utBuf, 0x55, 600u);
    UT_CHECK((SSFFSReadFile(&_utVol, _utName[0], _utBuf, 600u, &len, &outcome) == false) &&
             (outcome == SSF_FS_OUTCOME_AUTH_FAIL) && (len == 0));
    for (i = 0; i < 97u; i++) UT_CHECK(_utBuf[i] == 0);
    /* The other files are as they were, and this one can be written again */
    UT_CHECK(_UTWrite(0, st.ver[0], &outcome) && (outcome == SSF_FS_OUTCOME_OK) && _UTHas(&st));
    SSFFSUnmount(&_utVol);
    /* A record given another file's name, or another change's number: not that file's content */
    for (i = 0; i < 2u; i++)
    {
        _UTDevice(UT_SECTORS, _utImage[0], 0);
        UT_CHECK(_UTMount(&outcome));
        at = _UTRecordOf(_utName[1]);
        SSFFSUnmount(&_utVol);
        if (i == 0) _utMem[at] = (uint8_t)'c';
        else _utMem[at + 16u] ^= 0x40u;
        _UTFixRec(at);
        UT_CHECK(_UTMount(&outcome) && (outcome == SSF_FS_OUTCOME_OK));
        UT_CHECK((SSFFSReadFile(&_utVol, (i == 0) ? "c" : _utName[1], _utBuf, sizeof(_utBuf), &len,
                                &outcome) == false) && (outcome == SSF_FS_OUTCOME_AUTH_FAIL));
        SSFFSUnmount(&_utVol);
    }

    /* LA09: Format to another key, or to none, cut at every op: the old volume with the old    */
    /* key, no volume, or the new one with the new key                                          */
    for (i = 0; i < 2u; i++)
    {
        isDone = false;
        for (cut = 0; isDone == false; cut += UT_STEP)
        {
            const uint8_t *key = (i == 0) ? _utKey2 : NULL;
            SSFFSOutcome_t oldOutcome;
            bool isOld;
            bool isNew;

            snprintf(_utWhere, sizeof(_utWhere), "Format to key %u cut at %u", (unsigned int)i,
                     (unsigned int)cut);
            _utShape = (uint8_t)(cut % UT_SHAPES);
            _UTDevice(UT_SECTORS, _utImage[_utShape], cut);
            SSFFSSimCutAt(&_utSim, cut, SSF_FS_SIM_CUT_TORN);
            isDone = SSFFSFormat(&_utSim, UT_SECTORS, key, (key != NULL) ? 32u : 0,
                                 (key != NULL) ? _utSalt : NULL, &outcome) &&
                     (outcome == SSF_FS_OUTCOME_OK);
            SSFFSSimPowerOn(&_utSim);
            SSFFSSimDisarm(&_utSim);
            isOld = _UTMountKey(_utKey, &oldOutcome);
            if (isOld) { UT_CHECK(_UTHas(&_utOld[_utShape])); SSFFSUnmount(&_utVol); }
            isNew = _UTMountKey(key, &outcome);
            if (isNew) { UT_CHECK(_utVol.fileCount == 0); SSFFSUnmount(&_utVol); }
            UT_CHECK((isOld && isNew) == false);
            UT_CHECK((isDone == false) || isNew);
            /* Neither: both keys are told the same, that there is no volume */
            if ((isOld == false) && (isNew == false))
            {
                UT_CHECK((oldOutcome == SSF_FS_OUTCOME_NOT_FORMATTED) &&
                         (outcome == SSF_FS_OUTCOME_NOT_FORMATTED));
            }
            else UT_CHECK((isOld ? outcome : oldOutcome) == SSF_FS_OUTCOME_KEY);
        }
    }
}

/* --------------------------------------------------------------------------------------------- */
/* LT07: the bytes of an encrypted volume are those an independent implementation gives.          */
/* --------------------------------------------------------------------------------------------- */
static void _UTOracle(void)
{
#if (FS_ORACLE_HAS == 1u) && (SSF_FS_MAX_FILES >= 2u)
    SSFFSOutcome_t outcome;
    uint32_t at = SSF_FS_FIRST;

    snprintf(_utWhere, sizeof(_utWhere), "oracle");
    _UTDevice(SSF_FS_MIN_SECTORS, NULL, 0);
    UT_CHECK(_UTFormat(&outcome) && _UTMount(&outcome));
    UT_CHECK(SSFFSWriteFile(&_utVol, "b", _utBuf, 0, NULL));
    UT_CHECK(SSFFSWriteFile(&_utVol, "a.cfg", (const uint8_t *)"hello", 5u, NULL));
    UT_CHECK(SSFFSRemove(&_utVol, "b", NULL));
    SSFFSUnmount(&_utVol);
    UT_CHECK(memcmp(_utMem, _fsOracleHeader, sizeof(_fsOracleHeader)) == 0);
    UT_CHECK(memcmp(&_utMem[SSF_FS_SEC_HDR_SIZE], _fsOracleHeader, sizeof(_fsOracleHeader)) == 0);
    UT_CHECK(memcmp(&_utMem[at], _fsOracleFileB, sizeof(_fsOracleFileB)) == 0);
    at += SSF_FS_REC_SIZE(0);
    /* The header, and after its padding the data */
    UT_CHECK(memcmp(&_utMem[at], _fsOracleFileA, SSF_FS_REC_HDR_BYTES) == 0);
    UT_CHECK(memcmp(&_utMem[at + SSF_FS_REC_HDR_SIZE], &_fsOracleFileA[SSF_FS_REC_HDR_BYTES],
                    sizeof(_fsOracleFileA) - SSF_FS_REC_HDR_BYTES) == 0);
    at += SSF_FS_REC_SIZE(5u);
    UT_CHECK(memcmp(&_utMem[at], _fsOracleRemoveB, sizeof(_fsOracleRemoveB)) == 0);
#endif
}
#endif /* SSF_FS_ENABLE_ENCRYPTION */

/* --------------------------------------------------------------------------------------------- */
/* LT11: random histories against the model, with a cut or a failed op now and then.             */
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
    _UTBuild((uint16_t)(SSF_FS_MIN_SECTORS + (seed % 3u)), &st);
    _utRandom = seed;
    for (i = 0; i < steps; i++)
    {
        snprintf(_utWhere, sizeof(_utWhere), "history %u step %u", (unsigned int)seed,
                 (unsigned int)i);
        f = _UTRand(UT_FILES + 2u);
        if (f >= UT_FILES) f = UT_PAD;
        fault = _UTRand(6u);
        if (fault == 1u)
        { SSFFSSimCutAt(&_utSim, _UTRand(40u), (SSFFSSimCut_t)_UTRand(SSF_FS_SIM_CUT_MAX)); }
        if (fault == 2u)
        { SSFFSSimFailKindAt(&_utSim, _UTRand(40u), (SSFFSSimFail_t)_UTRand(SSF_FS_SIM_FAIL_MAX)); }
        next = st;
        if (_UTRand(4u) == 0)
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
        else UT_CHECK(((fault == 1u) || (fault == 2u)) && (outcome == SSF_FS_OUTCOME_DEVICE));
        /* After a cut, and now and then, Mount; a change that was not told may have been made */
        if ((fault == 1u) || (_UTRand(3u) == 0))
        {
            SSFFSUnmount(&_utVol);
            UT_CHECK(_UTMount(&outcome) && (outcome == SSF_FS_OUTCOME_OK));
            if ((isDone == false) && (_UTHas(&st) == false)) st = next;
        }
        UT_CHECK(_UTHas(&st));
    }
    SSFFSUnmount(&_utVol);
}

/* --------------------------------------------------------------------------------------------- */
/* Two volumes mounted at once on two devices do not touch each other.                           */
/* --------------------------------------------------------------------------------------------- */
static void _UTTwoVolumes(void)
{
    static uint8_t mem[SSF_FS_MIN_SECTORS * SSF_FS_SECTOR_SIZE];
    static SSFFSSim_t sim;
    static SSFFSVol_t vol;
    SSFFSOutcome_t outcome;
    size_t len;

    snprintf(_utWhere, sizeof(_utWhere), "two volumes");
    memset(&sim, 0, sizeof(sim));
    memset(&vol, 0, sizeof(vol));
    _utShape = 0;
    _UTStart(0);
    SSFFSSimInit(&sim, mem, sizeof(mem), SSF_FS_MIN_SECTORS, SSF_FS_SECTOR_SIZE,
                 SSF_FS_PROGRAM_UNIT, NULL);
    UT_CHECK(SSFFSFormat(&sim, SSF_FS_MIN_SECTORS, NULL, 0, NULL, &outcome));
    UT_CHECK(SSFFSMount(&vol, &sim, SSF_FS_MIN_SECTORS, NULL, 0, &outcome));
    UT_CHECK(SSFFSWriteFile(&vol, "a.cfg", (const uint8_t *)"other", 5u, &outcome));
    UT_CHECK(_UTHas(&_utOld[0]));
    UT_CHECK(SSFFSReadFile(&vol, "a.cfg", _utBuf, 5u, &len, &outcome) &&
             (memcmp(_utBuf, "other", 5u) == 0));
    SSFFSUnmount(&vol);
    SSFFSUnmount(&_utVol);
    SSFFSSimDeInit(&sim);
}

/* --------------------------------------------------------------------------------------------- */
/* Performs the ssffs unit test.                                                                 */
/* --------------------------------------------------------------------------------------------- */
void SSFFSUnitTest(void)
{
    uint32_t i;
    uint8_t k;
    uint8_t shape;
    int op;

    _UTMisuse();
    for (k = 0; k <= SSF_FS_ENABLE_ENCRYPTION; k++)
    {
        _utIsKeyed = (k != 0);
        _utShape = 0;
        _UTSpace();
        _UTFirstFormat();
#if SSF_FS_ENABLE_ENCRYPTION == 1
        if (_utIsKeyed) _UTOracle();
#endif
        /* The rest needs room for the model's files */
        if (UT_ROOMY == false) continue;
        _UTMakeImages();
        _UTCalls();
        _UTOtherBuilds();
        _UTTwoVolumes();
        _UTForged();
        _UTPack();
        _UTOutOfOrder();
        _UTOneHeader();
        _UTReadWipe();
        _UTCopyReads();
        _UTCrafted(_utIsKeyed ? 1000u : 6000u);
        if (_utIsKeyed == false) _UTSequenceEnd();
#if SSF_FS_ENABLE_ENCRYPTION == 1
        if (_utIsKeyed) _UTKeys();
#endif
        for (shape = 0; shape < UT_SHAPES; shape++)
        {
            _utShape = shape;
            for (op = 0; op < (int)UT_OP_MAX; op++)
            {
                _UTCuts((UTOp_t)op);
                _UTFails((UTOp_t)op);
                _UTOutages((UTOp_t)op);
                _UTWrongReads((UTOp_t)op);
            }
            _UTMountOutages();
            _UTMountWrongReads();
            _UTReads();
            _UTDecay();
        }
        for (i = 0; i < 12u; i++) _UTHistory(i + 1u, 300u);
    }
}

#else /* SSF_FS_ENABLE_STORAGE_SIM */
void SSFFSUnitTest(void)
{
    /* The test needs the simulator */
}
#endif /* SSF_FS_ENABLE_STORAGE_SIM */
#endif /* SSF_CONFIG_FS_UNIT_TEST */
