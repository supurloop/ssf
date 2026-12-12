/* --------------------------------------------------------------------------------------------- */
/* Small System Framework                                                                        */
/*                                                                                               */
/* ssfnand_upper_main.c                                                                          */
/* Runs ssffs and ssffsr over the NAND layer with a cut or failure at every NAND op (NAND plan   */
/* N06): built at the program units of ssffs-p1/ssffsr-p1 and of the main unit test binary.      */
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

#include <stdio.h>
#include <string.h>
#include "ssfport.h"
#include "ssfnand.h"
#include "ssfnandsim.h"
#include "ssffs.h"
#include "ssffsr.h"

/* --------------------------------------------------------------------------------------------- */
/* Geometry: 4 KB virtual sectors at program unit 16 fit small-page SLC (512 B x 16); the 64 KB  */
/* ssffsr sectors of the program unit 1 build need large pages (2 KB x 64).                      */
/* --------------------------------------------------------------------------------------------- */
#if SSF_FSR_SECTOR_SIZE <= 4096u
#define NUP_PAGE (512u)
#define NUP_SPARE (16u)
#define NUP_PPB (16u)
#define NUP_CODEWORDS (1u)
#define NUP_STRIDE_DEFAULT (13u)
#else
#define NUP_PAGE (2048u)
#define NUP_SPARE (64u)
#define NUP_PPB (64u)
#define NUP_CODEWORDS (4u)
#define NUP_STRIDE_DEFAULT (61u)
#endif

/* Faults go at every NUP_STRIDE-th NAND op; build with -DNUP_STRIDE=1 for every op (passed      */
/* 2026-12-12: 1294 + 3770 points at program unit 16, 827 + 3826 at 1; 22 s and 101 s at -O3).   */
#ifndef NUP_STRIDE
#define NUP_STRIDE NUP_STRIDE_DEFAULT
#endif
#define NUP_BLOCKS (16u)
#define NUP_FS_SECTORS (5u)
#define NUP_FSR_SECTORS (3u)
#define NUP_FILES (5u)
#define NUP_FILE_MAX (SSF_MIN(2900u, SSF_FS_MAX_FILE_SIZE))
#define NUP_OPS (120u)                 /* Stream length */
#define NUP_EVERY (12u)                /* Stream ops from one remount to the next */
#define NUP_TAIL (6u)                  /* Stream ops run after a fault before the last check */
#define NUP_CUT (0)
#define NUP_FAIL (1)

/* Stream op kinds */
#define NUP_WRITE (0u)
#define NUP_REMOVE (1u)
#define NUP_RECLAIM (2u)
#define NUP_APPEND (3u)
#define NUP_FSR_TASK (4u)
#define NUP_NAND_TASK (5u)
#define NUP_REMOUNT (6u)

typedef struct
{
    uint8_t kind;
    uint8_t file;
    uint16_t len;
} NUPOp_t;

#define NUP_MEM ((NUP_BLOCKS * NUP_PPB * (NUP_PAGE + NUP_SPARE + 1u)) + (NUP_BLOCKS * 3u))

/* The state at the start of a remount op: flash and the app model. A remount builds the RAM     */
/* state from flash alone, so a run restored here goes on exactly as the run that saved it.      */
typedef struct
{
    SSFNANDSim_t sim;
    bool present[NUP_FILES];
    uint16_t fileLen[NUP_FILES];
    uint16_t fileTag[NUP_FILES];
    bool isOlderOK[NUP_FILES];
    uint16_t recLen[NUP_OPS + NUP_TAIL];
    uint32_t recCount;
    uint32_t recOldest;
    uint32_t rng;
    uint8_t seed[SSF_FSR_SEED_SIZE];
    uint32_t i;                        /* Stream op, a remount */
    uint32_t ops;                      /* NAND program/erase ops before it; UINT32_MAX: none */
} NUPSnap_t;

static uint8_t _nupSimMem[NUP_MEM];
static uint8_t _nupMemA[NUP_MEM];
static uint8_t _nupMemB[NUP_MEM];
static NUPSnap_t _nupSnapA;
static NUPSnap_t _nupSnapB;
static SSFNANDSim_t _nupSim;
static SSFNAND_t _nupNand;
static SSFFSVol_t _nupFS;
static SSFFSRVol_t _nupFSR;
static const SSFNANDPartConfig_t _nupParts[2] =
{
    { NUP_FS_SECTORS, SSF_FS_SECTOR_SIZE },
    { NUP_FSR_SECTORS, SSF_FSR_SECTOR_SIZE }
};
static const uint8_t _nupKey[SSF_FS_KEY_SIZE] = { 0x4e, 0x41, 0x4e, 0x44, 1, 2, 3, 4, 5, 6 };
static const uint8_t _nupSalt[SSF_FS_SALT_SIZE] = { 0x5a, 0x17 };
static uint8_t _nupSeed[SSF_FSR_SEED_SIZE];
static bool _nupIsKeyed;
static uint32_t _nupRng;

/* App model: file presence, length and content tag; ssffsr record count and oldest seen */
static bool _nupPresent[NUP_FILES];
static uint16_t _nupFileLen[NUP_FILES];
static uint16_t _nupFileTag[NUP_FILES];
static bool _nupIsOlderOK[NUP_FILES];  /* A cut write may leave OLDER_VERSION (ssffs.md DEVICE) */
static uint16_t _nupRecLen[NUP_OPS + NUP_TAIL];
static uint32_t _nupRecCount;
static uint32_t _nupRecOldest;
static uint8_t _nupData[SSF_MAX(SSF_FS_MAX_FILE_SIZE, SSF_FSR_MAX_RECORD)];
static uint8_t _nupBuf[SSF_MAX(SSF_FS_MAX_FILE_SIZE, SSF_FSR_MAX_RECORD)];
static bool _nupIsCut;                 /* A cut happened in this run: one torn record may remain */

/* --------------------------------------------------------------------------------------------- */
/* Returns the next pseudo-random number of the stream.                                          */
/* --------------------------------------------------------------------------------------------- */
static uint32_t _NUPRand(void)
{
    _nupRng = (_nupRng * 1103515245u) + 12345u;
    return _nupRng >> 8;
}

/* --------------------------------------------------------------------------------------------- */
/* Fills _nupData[0..len) with the content of version tag (records: seq tag in the first bytes). */
/* --------------------------------------------------------------------------------------------- */
static void _NUPFill(uint32_t tag, size_t len)
{
    size_t i;

    for (i = 0; i < len; i++) _nupData[i] = (uint8_t)((tag * 131u) + (i * 7u) + (i >> 8));
    for (i = 0; (i < 4u) && (i < len); i++) _nupData[i] = (uint8_t)(tag >> (i * 8u));
}

/* --------------------------------------------------------------------------------------------- */
/* Returns the name of file f.                                                                   */
/* --------------------------------------------------------------------------------------------- */
static const char *_NUPName(uint8_t f)
{
    static const char *names[NUP_FILES] = { "a", "bb", "cfg", "log.1", "z" };

    return names[f];
}

/* --------------------------------------------------------------------------------------------- */
/* Mounts the layer, then both volumes, on the device as it is.                                  */
/* --------------------------------------------------------------------------------------------- */
static void _NUPMount(void)
{
    SSFNANDGeometry_t geo;
    SSFFSOutcome_t fo;
    SSFFSROutcome_t ro;
    const uint8_t *key = _nupIsKeyed ? _nupKey : NULL;
    size_t keyLen = _nupIsKeyed ? sizeof(_nupKey) : 0;

    if (_nupFS.magic != 0) SSFFSUnmount(&_nupFS);
    if (_nupFSR.magic != 0) SSFFSRUnmount(&_nupFSR);
    if (_nupNand.magic != 0) SSFNANDUnmount(&_nupNand);
    memset(&geo, 0, sizeof(geo));
    geo.blockCount = NUP_BLOCKS;
    geo.pagesPerBlock = NUP_PPB;
    geo.pageSize = NUP_PAGE;
    geo.spareSize = NUP_SPARE;
    geo.codewords = NUP_CODEWORDS;
    geo.scrubBits = 2;
    SSF_ASSERT(SSFNANDMount(&_nupNand, &_nupSim, &geo, _nupParts, 2));
    SSF_ASSERT(SSFFSMount(&_nupFS, SSFNANDGetPart(&_nupNand, 0), NUP_FS_SECTORS, key, keyLen,
                          &fo));
    _nupSeed[0]++;
    SSF_ASSERT(SSFFSRMount(&_nupFSR, SSFNANDGetPart(&_nupNand, 1), NUP_FSR_SECTORS, key, keyLen,
                           _nupIsKeyed ? _nupSeed : NULL, &ro));
}

/* --------------------------------------------------------------------------------------------- */
/* Fresh device (one factory bad, one worn block), the layer and both volumes formatted, mounted.*/
/* --------------------------------------------------------------------------------------------- */
static void _NUPFresh(bool isKeyed)
{
    SSFNANDSimGeometry_t simGeo;
    SSFNANDGeometry_t geo;
    const uint8_t *key = isKeyed ? _nupKey : NULL;
    size_t keyLen = isKeyed ? sizeof(_nupKey) : 0;

    if (_nupFS.magic != 0) SSFFSUnmount(&_nupFS);
    if (_nupFSR.magic != 0) SSFFSRUnmount(&_nupFSR);
    if (_nupNand.magic != 0) SSFNANDUnmount(&_nupNand);
    if (_nupSim.magic != 0) SSFNANDSimDeInit(&_nupSim);
    memset(&simGeo, 0, sizeof(simGeo));
    simGeo.blockCount = NUP_BLOCKS;
    simGeo.pagesPerBlock = NUP_PPB;
    simGeo.pageSize = NUP_PAGE;
    simGeo.spareSize = NUP_SPARE;
    simGeo.codewords = NUP_CODEWORDS;
    simGeo.eccBits = 4;
    simGeo.isBitCountReported = true;
    SSF_ASSERT(SSFNANDSimMemSize(&simGeo) == sizeof(_nupSimMem));
    SSFNANDSimInit(&_nupSim, _nupSimMem, sizeof(_nupSimMem), &simGeo, NULL);
    SSFNANDSimSetFactoryBad(&_nupSim, 5);
    SSFNANDSimSetWorn(&_nupSim, 9);
    memset(&geo, 0, sizeof(geo));
    geo.blockCount = NUP_BLOCKS;
    geo.pagesPerBlock = NUP_PPB;
    geo.pageSize = NUP_PAGE;
    geo.spareSize = NUP_SPARE;
    geo.codewords = NUP_CODEWORDS;
    geo.scrubBits = 2;
    SSF_ASSERT(SSFNANDFormat(&_nupNand, &_nupSim, &geo, _nupParts, 2));
    SSF_ASSERT(SSFNANDMount(&_nupNand, &_nupSim, &geo, _nupParts, 2));
    SSF_ASSERT(SSFFSFormat(SSFNANDGetPart(&_nupNand, 0), NUP_FS_SECTORS, key, keyLen,
                           isKeyed ? _nupSalt : NULL, NULL));
    SSF_ASSERT(SSFFSRFormat(SSFNANDGetPart(&_nupNand, 1), NUP_FSR_SECTORS, key, keyLen,
                            isKeyed ? _nupSalt : NULL, NULL));
    _nupIsKeyed = isKeyed;
    _NUPMount();
    memset(_nupPresent, 0, sizeof(_nupPresent));
    memset(_nupIsOlderOK, 0, sizeof(_nupIsOlderOK));
    _nupRecCount = 0;
    _nupRecOldest = 0;
}

/* --------------------------------------------------------------------------------------------- */
/* Checks file f against the model, or (isAlt) against the model or presence/len/tag; adopts the */
/* one seen into the model.                                                                      */
/* --------------------------------------------------------------------------------------------- */
static void _NUPCheckFile(uint8_t f, bool isAlt, bool present, uint16_t len, uint16_t tag)
{
    SSFFSOutcome_t outcome;
    size_t readLen = 0;
    bool isRead;
    bool isModel;
    bool isOther = false;

    isRead = SSFFSReadFile(&_nupFS, _NUPName(f), _nupBuf, sizeof(_nupBuf), &readLen, &outcome);
    SSF_ASSERT(isRead ? ((outcome == SSF_FS_OUTCOME_OK) ||
                         (_nupIsOlderOK[f] && (outcome == SSF_FS_OUTCOME_OLDER_VERSION))) :
                        (outcome == SSF_FS_OUTCOME_NOT_FOUND));
    _NUPFill(_nupFileTag[f], _nupFileLen[f]);
    isModel = (isRead == _nupPresent[f]) &&
              ((isRead == false) ||
               ((readLen == _nupFileLen[f]) && (memcmp(_nupBuf, _nupData, readLen) == 0)));
    if (isAlt && (isModel == false))
    {
        _NUPFill(tag, len);
        isOther = (isRead == present) &&
                  ((isRead == false) ||
                   ((readLen == len) && (memcmp(_nupBuf, _nupData, readLen) == 0)));
        _nupPresent[f] = present;
        _nupFileLen[f] = len;
        _nupFileTag[f] = tag;
    }
    SSF_ASSERT(isModel || isOther);
}

/* --------------------------------------------------------------------------------------------- */
/* Checks the ssffsr records against the model: consecutive from the oldest kept to the newest,  */
/* or (isAlt) one more; adopts the one seen. After a cut one torn record may read CORRUPT        */
/* (AUTH_FAIL keyed) once (ssffsr.md).                                                           */
/* --------------------------------------------------------------------------------------------- */
static void _NUPCheckRecords(bool isAlt)
{
    SSFFSRReader_t reader;
    SSFFSROutcome_t outcome;
    size_t recLen;
    uint32_t seq;
    uint32_t next = UINT32_MAX;
    bool isTornOK = _nupIsCut;

    SSFFSRReaderInit(&_nupFSR, &reader, SSF_FSR_FROM_OLDEST, 0);
    for (;;)
    {
        if (SSFFSRReadRecord(&_nupFSR, &reader, _nupBuf, sizeof(_nupBuf), &recLen, &outcome) ==
            false)
        {
            if ((isTornOK == false) || ((outcome != SSF_FSR_OUTCOME_CORRUPT) &&
                                        (outcome != SSF_FSR_OUTCOME_AUTH_FAIL))) break;
            isTornOK = false;
            continue;
        }
        SSF_ASSERT((outcome == SSF_FSR_OUTCOME_OK) && (recLen >= 4u));
        seq = (uint32_t)_nupBuf[0] | ((uint32_t)_nupBuf[1] << 8) | ((uint32_t)_nupBuf[2] << 16) |
              ((uint32_t)_nupBuf[3] << 24);
        if (next == UINT32_MAX) { SSF_ASSERT(seq >= _nupRecOldest); _nupRecOldest = seq; }
        else SSF_ASSERT(seq == next);
        SSF_ASSERT((seq < _nupRecCount) || (isAlt && (seq == _nupRecCount)));
        SSF_ASSERT(recLen == _nupRecLen[seq]);
        _NUPFill(seq, recLen);
        SSF_ASSERT(memcmp(_nupBuf, _nupData, recLen) == 0);
        next = seq + 1u;
    }
    SSF_ASSERT(outcome == SSF_FSR_OUTCOME_END);
    if (next == UINT32_MAX) next = 0;
    SSF_ASSERT((next == _nupRecCount) || (isAlt && (next == (_nupRecCount + 1u))));
    _nupRecCount = next;
}

/* --------------------------------------------------------------------------------------------- */
/* Checks every file and record, in RAM and then after a remount of everything.                  */
/* --------------------------------------------------------------------------------------------- */
static void _NUPCheck(void)
{
    uint8_t f;
    uint8_t pass;

    for (pass = 0; pass < 2u; pass++)
    {
        if (pass == 1u) _NUPMount();
        for (f = 0; f < NUP_FILES; f++) _NUPCheckFile(f, false, false, 0, 0);
        _NUPCheckRecords(false);
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Sets *opOut to stream op i.                                                                   */
/* --------------------------------------------------------------------------------------------- */
static void _NUPNextOp(uint32_t i, NUPOp_t *opOut)
{
    uint32_t r = _NUPRand();
    uint32_t k = r % 20u;

    memset(opOut, 0, sizeof(NUPOp_t));
    opOut->file = (uint8_t)((r >> 5) % NUP_FILES);
    if ((i % NUP_EVERY) == 0) opOut->kind = NUP_REMOUNT;
    else if (k < 7u)
    {
        opOut->kind = NUP_WRITE;
        opOut->len = (uint16_t)(1u + (_NUPRand() % NUP_FILE_MAX));
    }
    else if (k < 9u) opOut->kind = NUP_REMOVE;
    else if (k < 10u) opOut->kind = NUP_RECLAIM;
    else if (k < 17u)
    {
        opOut->kind = NUP_APPEND;
        opOut->len = (uint16_t)(4u + (_NUPRand() % (SSF_FSR_MAX_RECORD - 3u)));
    }
    else if (k < 18u) opOut->kind = NUP_FSR_TASK;
    else opOut->kind = NUP_NAND_TASK;
}

/* --------------------------------------------------------------------------------------------- */
/* Runs stream op i; returns false if it failed with DEVICE. Successes update the model.         */
/* --------------------------------------------------------------------------------------------- */
static bool _NUPRunOp(uint32_t i, const NUPOp_t *op)
{
    SSFFSOutcome_t fo;
    SSFFSROutcome_t ro;
    bool isOK;

    switch (op->kind)
    {
    case NUP_WRITE:
        _NUPFill(i, op->len);
        isOK = SSFFSWriteFile(&_nupFS, _NUPName(op->file), _nupData, op->len, &fo);
        if (isOK)
        {
            _nupIsOlderOK[op->file] = false;
            _nupPresent[op->file] = true;
            _nupFileLen[op->file] = op->len;
            _nupFileTag[op->file] = (uint16_t)i;
        }
        else SSF_ASSERT((fo == SSF_FS_OUTCOME_FULL) || (fo == SSF_FS_OUTCOME_DEVICE));
        return fo != SSF_FS_OUTCOME_DEVICE;
    case NUP_REMOVE:
        isOK = SSFFSRemove(&_nupFS, _NUPName(op->file), &fo);
        if (isOK) { _nupPresent[op->file] = false; _nupIsOlderOK[op->file] = false; }
        else SSF_ASSERT((fo == SSF_FS_OUTCOME_FULL) || (fo == SSF_FS_OUTCOME_DEVICE));
        return fo != SSF_FS_OUTCOME_DEVICE;
    case NUP_RECLAIM: return SSFFSReclaim(&_nupFS, NULL, NULL);
    case NUP_APPEND:
        _NUPFill(_nupRecCount, op->len);
        _nupRecLen[_nupRecCount] = op->len;
        isOK = SSFFSRAppend(&_nupFSR, _nupData, op->len, &ro);
        if (isOK) _nupRecCount++;
        return isOK;
    case NUP_FSR_TASK: return SSFFSRTask(&_nupFSR, NULL, NULL);
    case NUP_NAND_TASK: (void)SSFNANDTask(&_nupNand); return true;
    default: _NUPMount(); return true;
    }
}

/* --------------------------------------------------------------------------------------------- */
/* After a cut during stream op i: power on, remount everything; every file and record reads as  */
/* the model, except that op's file or record may read as before or after it.                    */
/* --------------------------------------------------------------------------------------------- */
static void _NUPRecover(uint32_t i, const NUPOp_t *op)
{
    uint8_t f;

    SSFNANDSimPowerOn(&_nupSim);
    _NUPMount();
    for (f = 0; f < NUP_FILES; f++)
    {
        if ((f == op->file) && (op->kind == NUP_WRITE))
        {
            _nupIsOlderOK[f] = true;
            _NUPCheckFile(f, true, true, op->len, (uint16_t)i);
        }
        else if ((f == op->file) && (op->kind == NUP_REMOVE))
        { _NUPCheckFile(f, true, false, 0, 0); }
        else _NUPCheckFile(f, false, false, 0, 0);
    }
    _NUPCheckRecords(op->kind == NUP_APPEND);
}

/* --------------------------------------------------------------------------------------------- */
/* Saves the device and the model into snap, mem before stream op i (a remount), after ops.      */
/* --------------------------------------------------------------------------------------------- */
static void _NUPSave(NUPSnap_t *snap, uint8_t *mem, uint32_t i, uint32_t ops)
{
    snap->sim = _nupSim;
    memcpy(mem, _nupSimMem, NUP_MEM);
    memcpy(snap->present, _nupPresent, sizeof(_nupPresent));
    memcpy(snap->fileLen, _nupFileLen, sizeof(_nupFileLen));
    memcpy(snap->fileTag, _nupFileTag, sizeof(_nupFileTag));
    memcpy(snap->isOlderOK, _nupIsOlderOK, sizeof(_nupIsOlderOK));
    memcpy(snap->recLen, _nupRecLen, sizeof(_nupRecLen));
    snap->recCount = _nupRecCount;
    snap->recOldest = _nupRecOldest;
    snap->rng = _nupRng;
    memcpy(snap->seed, _nupSeed, sizeof(_nupSeed));
    snap->i = i;
    snap->ops = ops;
}

/* --------------------------------------------------------------------------------------------- */
/* Restores the device and the model from snap, mem, with no fault armed.                        */
/* --------------------------------------------------------------------------------------------- */
static void _NUPRestore(const NUPSnap_t *snap, const uint8_t *mem)
{
    _nupSim = snap->sim;
    _nupSim.isCutArmed = false;
    _nupSim.isFailArmed = false;
    memcpy(_nupSimMem, mem, NUP_MEM);
    memcpy(_nupPresent, snap->present, sizeof(_nupPresent));
    memcpy(_nupFileLen, snap->fileLen, sizeof(_nupFileLen));
    memcpy(_nupFileTag, snap->fileTag, sizeof(_nupFileTag));
    memcpy(_nupIsOlderOK, snap->isOlderOK, sizeof(_nupIsOlderOK));
    memcpy(_nupRecLen, snap->recLen, sizeof(_nupRecLen));
    _nupRecCount = snap->recCount;
    _nupRecOldest = snap->recOldest;
    _nupRng = snap->rng;
    memcpy(_nupSeed, snap->seed, sizeof(_nupSeed));
    _nupIsCut = false;
}

/* --------------------------------------------------------------------------------------------- */
/* Runs the stream without faults from snapshot A to the next remount and saves it as B (ops     */
/* UINT32_MAX at the end of the stream). NAND ops are counted by a cut armed never to fire.      */
/* --------------------------------------------------------------------------------------------- */
static void _NUPAdvance(void)
{
    NUPOp_t op;
    uint32_t i = _nupSnapA.i;

    _NUPRestore(&_nupSnapA, _nupMemA);
    SSFNANDSimCutAt(&_nupSim, UINT32_MAX, SSF_NAND_SIM_CUT_CLEAN);
    do
    {
        _NUPNextOp(i, &op);
        SSF_ASSERT(_NUPRunOp(i, &op));
        i++;
    } while ((i < NUP_OPS) && ((i % NUP_EVERY) != 0));
    _NUPSave(&_nupSnapB, _nupMemB, i,
             (i < NUP_OPS) ? (_nupSnapA.ops + (UINT32_MAX - _nupSim.cutRemaining)) : UINT32_MAX);
}

/* --------------------------------------------------------------------------------------------- */
/* Runs the stream from snapshot A with a fault of mode and kind at NAND program/erase op at     */
/* (counted from the stream's start); after it, NUP_TAIL more ops and a full check. Returns true */
/* if the fault fired.                                                                           */
/* --------------------------------------------------------------------------------------------- */
static bool _NUPRun(uint8_t mode, uint32_t at, uint8_t kind)
{
    NUPOp_t op;
    uint32_t i;
    uint32_t end = NUP_OPS;
    bool isOK;
    bool isFired = false;

    _NUPRestore(&_nupSnapA, _nupMemA);
    if (mode == NUP_CUT) SSFNANDSimCutAt(&_nupSim, at - _nupSnapA.ops, (SSFNANDSimCut_t)kind);
    else SSFNANDSimFailAt(&_nupSim, at - _nupSnapA.ops, (SSFNANDSimFail_t)kind);
    for (i = _nupSnapA.i; i < end; i++)
    {
        _NUPNextOp(i, &op);
        isOK = _NUPRunOp(i, &op);
        if ((isFired == false) && (mode == NUP_CUT) && _nupSim.isPoweredOff)
        {
            _nupIsCut = true;
            _NUPRecover(i, &op);
            isFired = true;
            end = SSF_MIN(NUP_OPS, i + 1u + NUP_TAIL);
            continue;
        }
        SSF_ASSERT(isOK);
        if ((isFired == false) && (mode == NUP_FAIL) && (_nupSim.isFailArmed == false))
        {
            isFired = true;
            end = SSF_MIN(NUP_OPS, i + 1u + NUP_TAIL);
        }
    }
    _nupSim.isCutArmed = false;
    _nupSim.isFailArmed = false;
    _NUPCheck();
    return isFired;
}

/* --------------------------------------------------------------------------------------------- */
/* Runs the stream on a fresh device with a fault of mode at every NUP_STRIDE-th NAND program or */
/* erase, kinds taken in turn; returns the number of faults.                                     */
/* --------------------------------------------------------------------------------------------- */
static uint32_t _NUPRunAll(bool isKeyed, uint8_t mode)
{
    uint32_t at;
    uint32_t n;
    uint32_t kinds = (mode == NUP_CUT) ? (uint32_t)SSF_NAND_SIM_CUT_MAX :
                                         (uint32_t)SSF_NAND_SIM_FAIL_MAX;

    _NUPFresh(isKeyed);
    _nupRng = 2026u;
    _NUPSave(&_nupSnapA, _nupMemA, 0, 0);
    _NUPAdvance();
    for (at = 0, n = 0; ; at += NUP_STRIDE, n++)
    {
        while (at >= _nupSnapB.ops)
        {
            _nupSnapA = _nupSnapB;
            memcpy(_nupMemA, _nupMemB, NUP_MEM);
            _NUPAdvance();
        }
        if (_NUPRun(mode, at, (uint8_t)(n % kinds)) == false) break;
    }
    return n;
}

/* --------------------------------------------------------------------------------------------- */
/* Runs the stream with cuts and failures of every kind at every NUP_STRIDE-th NAND program or   */
/* erase, unkeyed and keyed.                                                                     */
/* --------------------------------------------------------------------------------------------- */
int main(void)
{
    uint32_t cuts;
    uint32_t fails;
    uint8_t keyed;

    for (keyed = 0; keyed < 2u; keyed++)
    {
        cuts = _NUPRunAll(keyed == 1u, NUP_CUT);
        fails = _NUPRunAll(keyed == 1u, NUP_FAIL);
        SSF_ASSERT((cuts > (500u / NUP_STRIDE)) && (cuts == fails));
    }
    printf("ssfnand-upper, SSF_FS_PROGRAM_UNIT %u, SSF_FSR_PROGRAM_UNIT %u: PASS\n",
           (unsigned int)SSF_FS_PROGRAM_UNIT, (unsigned int)SSF_FSR_PROGRAM_UNIT);
    return 0;
}
