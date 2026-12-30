/* --------------------------------------------------------------------------------------------- */
/* Small System Framework                                                                        */
/*                                                                                               */
/* ssfnand_upper_main.c                                                                          */
/* Runs ssffs and ssffsr over the NAND layer with a cut or failure at every NAND op (NAND plan   */
/* N06) and with read faults (A8-07): bit errors within and past the ECC, read outages, reads    */
/* that do not correct, and a cut page that is marginal or comes and goes. Built at the program  */
/* units of ssffs-p1/ssffsr-p1 and of the main unit test binary.                                 */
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
#define NUP_FAULT_STRIDE_DEFAULT (31u)
#define NUP_FAULT_FIRST_DEFAULT (29u)
#define NUP_OUTAGE_STRIDE_DEFAULT (211u)
#define NUP_PAGE_STRIDE_DEFAULT (13u)
#else
#define NUP_PAGE (2048u)
#define NUP_SPARE (64u)
#define NUP_PPB (64u)
#define NUP_CODEWORDS (4u)
#define NUP_STRIDE_DEFAULT (61u)
#define NUP_FAULT_STRIDE_DEFAULT (166u)
#define NUP_FAULT_FIRST_DEFAULT (65u)
#define NUP_OUTAGE_STRIDE_DEFAULT (2003u)
#define NUP_PAGE_STRIDE_DEFAULT (37u)
#endif

/* Faults go at every NUP_STRIDE-th NAND op; build with -DNUP_STRIDE=1 for every op (the row     */
/* nandupperall of config-matrix/features.sh; last run in unittest/tools/slow_runs.txt).         */
#ifndef NUP_STRIDE
#define NUP_STRIDE NUP_STRIDE_DEFAULT
#endif

/* The cut page histories go at every NUP_FAULT_STRIDE-th NAND op of each stream segment, from   */
/* op NUP_FAULT_FIRST; read outages at every NUP_OUTAGE_STRIDE-th page read of the segment; the  */
/* page histories at every NUP_PAGE_STRIDE-th page of the device. Build with -DNUP_FAULT_FIRST=0 */
/* and the three strides at 1 for every point. The defaults keep the run short: the rules of the */
/* layer itself are for its unit test and tools/fsnandcheck.                                     */
#ifndef NUP_FAULT_STRIDE
#define NUP_FAULT_STRIDE NUP_FAULT_STRIDE_DEFAULT
#endif
#ifndef NUP_FAULT_FIRST
#define NUP_FAULT_FIRST NUP_FAULT_FIRST_DEFAULT
#endif
#ifndef NUP_OUTAGE_STRIDE
#define NUP_OUTAGE_STRIDE NUP_OUTAGE_STRIDE_DEFAULT
#endif
#ifndef NUP_PAGE_STRIDE
#define NUP_PAGE_STRIDE NUP_PAGE_STRIDE_DEFAULT
#endif
#define NUP_FS_SECTORS (5u)
#define NUP_FSR_SECTORS (3u)
/* The fewest blocks for the sectors and the reserve, and 4 more; a larger reserve only builds */
#define NUP_BLOCKS (NUP_FS_SECTORS + NUP_FSR_SECTORS + SSF_MIN(SSF_NAND_SPARE_BLOCKS, 64u) + 4u)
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
static bool _nupIsAcked;               /* The last stream op's call into its module returned true */
static uint32_t _nupSegOps;            /* NAND programs and erases from snapshot A to B */
static uint32_t _nupSegReads;          /* NAND page reads from snapshot A to B */
static uint8_t _nupDump[NUP_BLOCKS * NUP_PPB * (NUP_PAGE + NUP_SPARE)];
static uint8_t _nupPage[NUP_PAGE + NUP_SPARE];
static uint32_t _nupErases[NUP_BLOCKS]; /* Erases of each block, counted by the simulator */
static bool _nupIsFlipped[NUP_BLOCKS * NUP_PPB]; /* Flips history: the page took its bits */
static uint8_t _nupVerFile[NUP_OPS + NUP_TAIL]; /* File and length of the write of stream op i: */
static uint16_t _nupVerLen[NUP_OPS + NUP_TAIL]; /* a version the file may ever read as          */
static uint8_t _nupShadow[(NUP_FS_SECTORS * SSF_FS_SECTOR_SIZE) +
                          (NUP_FSR_SECTORS * SSF_FSR_SECTOR_SIZE)]; /* Both partitions' bytes */
static bool _nupIsSure[NUP_FILES];     /* Lost page history: written or removed since the loss */
static bool _nupIsFailed[NUP_FILES];   /* And a later write or remove of it failed */

/* The stream op a fault struck, with its file and the record count as the model had them */
typedef struct
{
    NUPOp_t op;
    uint32_t i;
    bool present;
    uint16_t len;
    uint16_t tag;
    uint32_t recCount;
    uint32_t recOldest;
} NUPStruck_t;
static NUPStruck_t _nupStruck;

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
/* After those one in three is all 0xFF: its units look blank to the layers above, not to NAND.  */
/* --------------------------------------------------------------------------------------------- */
static void _NUPFill(uint32_t tag, size_t len)
{
    size_t i;

    for (i = 0; i < len; i++) _nupData[i] = (uint8_t)((tag * 131u) + (i * 7u) + (i >> 8));
    if ((tag % 3u) == 1u) memset(_nupData, 0xff, len);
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
/* Sets *geo to the device's geometry as the layer takes it.                                     */
/* --------------------------------------------------------------------------------------------- */
static void _NUPGeometry(SSFNANDGeometry_t *geo)
{
    memset(geo, 0, sizeof(SSFNANDGeometry_t));
    geo->blockCount = NUP_BLOCKS;
    geo->pagesPerBlock = NUP_PPB;
    geo->pageSize = NUP_PAGE;
    geo->spareSize = NUP_SPARE;
    geo->codewords = NUP_CODEWORDS;
    geo->scrubBits = 2;
}

/* --------------------------------------------------------------------------------------------- */
/* Unmounts all, then mounts the layer and both volumes on the device as it is, or none. Returns */
/* false with the outcomes if a mount failed; a volume not reached reports DEVICE.               */
/* --------------------------------------------------------------------------------------------- */
static bool _NUPTryMount(SSFFSOutcome_t *fo, SSFFSROutcome_t *ro)
{
    SSFNANDGeometry_t geo;
    const uint8_t *key = _nupIsKeyed ? _nupKey : NULL;
    size_t keyLen = _nupIsKeyed ? sizeof(_nupKey) : 0;

    if (_nupFS.magic != 0) SSFFSUnmount(&_nupFS);
    if (_nupFSR.magic != 0) SSFFSRUnmount(&_nupFSR);
    if (_nupNand.magic != 0) SSFNANDUnmount(&_nupNand);
    *fo = SSF_FS_OUTCOME_DEVICE;
    *ro = SSF_FSR_OUTCOME_DEVICE;
    _NUPGeometry(&geo);
    if (SSFNANDMount(&_nupNand, &_nupSim, &geo, _nupParts, 2) == false) return false;
    if (SSFFSMount(&_nupFS, SSFNANDGetPart(&_nupNand, 0), NUP_FS_SECTORS, key, keyLen, fo))
    {
        _nupSeed[0]++;
        if (SSFFSRMount(&_nupFSR, SSFNANDGetPart(&_nupNand, 1), NUP_FSR_SECTORS, key, keyLen,
                        _nupIsKeyed ? _nupSeed : NULL, ro)) return true;
        SSFFSUnmount(&_nupFS);
    }
    SSFNANDUnmount(&_nupNand);
    return false;
}

/* --------------------------------------------------------------------------------------------- */
/* Mounts the layer, then both volumes, on the device as it is.                                  */
/* --------------------------------------------------------------------------------------------- */
static void _NUPMount(void)
{
    SSFFSOutcome_t fo;
    SSFFSROutcome_t ro;

    SSF_ASSERT(_NUPTryMount(&fo, &ro));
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
    SSFNANDSimInit(&_nupSim, _nupSimMem, sizeof(_nupSimMem), &simGeo, _nupErases);
    SSFNANDSimSetFactoryBad(&_nupSim, 5);
    SSFNANDSimSetWorn(&_nupSim, 9);
    _NUPGeometry(&geo);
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
/* Checks every file and record, in RAM and then after a remount of everything, and that no     */
/* program gave spare bytes.                                                                     */
/* --------------------------------------------------------------------------------------------- */
static void _NUPCheck(void)
{
    uint8_t f;
    uint8_t pass;

    SSF_ASSERT(_nupSim.counters.sparePrograms == 0);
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
/* Runs stream op i; returns false if it failed with DEVICE. Successes update the model, and     */
/* _nupIsAcked tells whether the op's module call returned true.                                 */
/* --------------------------------------------------------------------------------------------- */
static bool _NUPRunOp(uint32_t i, const NUPOp_t *op)
{
    SSFFSOutcome_t fo;
    SSFFSROutcome_t ro;
    bool isOK = true;

    _nupIsAcked = false;
    switch (op->kind)
    {
    case NUP_WRITE:
        _nupVerFile[i] = op->file;
        _nupVerLen[i] = op->len;
        _NUPFill(i, op->len);
        isOK = SSFFSWriteFile(&_nupFS, _NUPName(op->file), _nupData, op->len, &fo);
        _nupIsAcked = isOK;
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
        _nupIsAcked = isOK;
        if (isOK) { _nupPresent[op->file] = false; _nupIsOlderOK[op->file] = false; }
        else SSF_ASSERT((fo == SSF_FS_OUTCOME_FULL) || (fo == SSF_FS_OUTCOME_DEVICE));
        return fo != SSF_FS_OUTCOME_DEVICE;
    case NUP_RECLAIM:
        _nupIsAcked = SSFFSReclaim(&_nupFS, NULL, NULL);
        return _nupIsAcked;
    case NUP_APPEND:
        _NUPFill(_nupRecCount, op->len);
        _nupRecLen[_nupRecCount] = op->len;
        isOK = SSFFSRAppend(&_nupFSR, _nupData, op->len, &ro);
        if (isOK) _nupRecCount++;
        else SSF_ASSERT(ro == SSF_FSR_OUTCOME_DEVICE);
        _nupIsAcked = isOK;
        return isOK;
    case NUP_FSR_TASK:
        _nupIsAcked = SSFFSRTask(&_nupFSR, NULL, NULL);
        return _nupIsAcked;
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
    _nupSegOps = UINT32_MAX - _nupSim.cutRemaining;
    _nupSegReads = (uint32_t)(_nupSim.counters.reads - _nupSnapA.sim.counters.reads);
    _NUPSave(&_nupSnapB, _nupMemB, i, (i < NUP_OPS) ? (_nupSnapA.ops + _nupSegOps) : UINT32_MAX);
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
/* Notes stream op i as the one a fault may strike, with the model of its file and records.      */
/* --------------------------------------------------------------------------------------------- */
static void _NUPStruckSave(uint32_t i, const NUPOp_t *op)
{
    _nupStruck.op = *op;
    _nupStruck.i = i;
    _nupStruck.present = _nupPresent[op->file];
    _nupStruck.len = _nupFileLen[op->file];
    _nupStruck.tag = _nupFileTag[op->file];
    _nupStruck.recCount = _nupRecCount;
    _nupStruck.recOldest = _nupRecOldest;
}

/* --------------------------------------------------------------------------------------------- */
/* Checks every file and record against the model as mounted, except that the struck op's file   */
/* or record may read as before or after that op; adopts the one seen.                           */
/* --------------------------------------------------------------------------------------------- */
static void _NUPStruckCheck(void)
{
    const NUPOp_t *op = &_nupStruck.op;
    uint8_t f;

    if ((op->kind == NUP_WRITE) || (op->kind == NUP_REMOVE))
    {
        _nupPresent[op->file] = _nupStruck.present;
        _nupFileLen[op->file] = _nupStruck.len;
        _nupFileTag[op->file] = _nupStruck.tag;
    }
    if (op->kind == NUP_APPEND)
    {
        /* An append may open a sector: its oldest records are gone after it, not before */
        _nupRecCount = _nupStruck.recCount;
        _nupRecOldest = _nupStruck.recOldest;
    }
    for (f = 0; f < NUP_FILES; f++)
    {
        if ((f == op->file) && (op->kind == NUP_WRITE))
        {
            _nupIsOlderOK[f] = true;
            _NUPCheckFile(f, true, true, op->len, (uint16_t)_nupStruck.i);
        }
        else if ((f == op->file) && (op->kind == NUP_REMOVE))
        { _NUPCheckFile(f, true, false, 0, 0); }
        else _NUPCheckFile(f, false, false, 0, 0);
    }
    _NUPCheckRecords(op->kind == NUP_APPEND);
}

/* --------------------------------------------------------------------------------------------- */
/* Runs the stream from snapshot A into a cut of kind at NAND program/erase op rel of the        */
/* segment; the op cut is noted as struck and *iOut is its index. The device is left off.        */
/* --------------------------------------------------------------------------------------------- */
static void _NUPRunToCut(uint32_t rel, SSFNANDSimCut_t kind, uint32_t *iOut)
{
    NUPOp_t op;
    uint32_t i;
    bool isOK;

    _NUPRestore(&_nupSnapA, _nupMemA);
    SSFNANDSimCutAt(&_nupSim, rel, kind);
    for (i = _nupSnapA.i; ; i++)
    {
        SSF_ASSERT(i < NUP_OPS);
        _NUPNextOp(i, &op);
        _NUPStruckSave(i, &op);
        isOK = _NUPRunOp(i, &op);
        if (_nupSim.isPoweredOff) break;
        SSF_ASSERT(isOK);
    }
    _nupIsCut = true;
    *iOut = i;
}

/* --------------------------------------------------------------------------------------------- */
/* Runs stream op i; sets *isFirmOut if its module call returned true and programmed or erased   */
/* NAND: the layer has then rewritten what a cut left (ssfnand.md, the last page before a cut).  */
/* Returns as _NUPRunOp.                                                                         */
/* --------------------------------------------------------------------------------------------- */
static bool _NUPRunOpFirm(uint32_t i, const NUPOp_t *op, bool *isFirmOut)
{
    uint64_t before = _nupSim.counters.programs + _nupSim.counters.erases;
    bool isOK = _NUPRunOp(i, op);

    if (_nupIsAcked && ((_nupSim.counters.programs + _nupSim.counters.erases) != before))
    { *isFirmOut = true; }
    return isOK;
}

/* --------------------------------------------------------------------------------------------- */
/* Copies every page of the device into _nupDump (isFind false), or returns the index of the     */
/* one page that differs from the copy, UINT32_MAX if none or several do.                        */
/* --------------------------------------------------------------------------------------------- */
static uint32_t _NUPDump(bool isFind)
{
    SSFNANDEcc_t ecc;
    uint32_t x;
    uint32_t found = UINT32_MAX;
    uint32_t count = 0;
    uint8_t *page;

    for (x = 0; x < (NUP_BLOCKS * NUP_PPB); x++)
    {
        page = isFind ? _nupPage : &_nupDump[x * (NUP_PAGE + NUP_SPARE)];
        SSF_ASSERT(SSFNANDSimPageRead(&_nupSim, (uint16_t)(x / NUP_PPB), (uint16_t)(x % NUP_PPB),
                                      page, &page[NUP_PAGE], &ecc, NULL));
        if (isFind && (memcmp(page, &_nupDump[x * (NUP_PAGE + NUP_SPARE)], sizeof(_nupPage)) != 0))
        {
            found = x;
            count++;
        }
    }
    return (count == 1u) ? found : UINT32_MAX;
}

/* --------------------------------------------------------------------------------------------- */
/* Runs stream op i where a page the mount counted on may be torn (isAged). A write that returns */
/* DEVICE must come with a remount asked for (ssffs.md, ssffsr.md: every write fails until then), */
/* fail again when tried again and work after the remount, with the struck op as before or after  */
/* it; and never once an acknowledged op has written NAND (*isFirm).                              */
/* --------------------------------------------------------------------------------------------- */
static void _NUPRunOpAged(uint32_t i, const NUPOp_t *op, bool isAged, bool *isFirm)
{
    if (_NUPRunOpFirm(i, op, isFirm) == false)
    {
        SSF_ASSERT(isAged && (*isFirm == false) && SSFNANDIsRemountNeeded(&_nupNand));
        /* DEVICE again, or FULL once the sector it failed in is left out */
        (void)_NUPRunOp(i, op);
        SSF_ASSERT((_nupIsAcked == false) && SSFNANDIsRemountNeeded(&_nupNand));
        _NUPMount();
        _NUPStruckCheck();
        SSF_ASSERT(_NUPRunOpFirm(i, op, isFirm));
    }
    if ((op->kind == NUP_REMOUNT) && (*isFirm == false)) _NUPStruckCheck();
}

/* --------------------------------------------------------------------------------------------- */
/* A marginal last page (ssfnand.md, the last page before a cut): a cut at NAND op rel of the    */
/* segment lands its page, the page reads at the mount and is torn after lag more stream ops     */
/* (SSFNANDSimAge). Then a remount (how 1), or a reclaim and an ssffsr task, which may erase     */
/* what the cut op replaced (how 2), then the stream goes on. Until an op has written NAND the   */
/* cut op may read as before or after it; from then on nothing acknowledged may change.          */
/* --------------------------------------------------------------------------------------------- */
static void _NUPRunMarginal(uint32_t rel, uint32_t lag, uint8_t how)
{
    NUPOp_t op;
    uint32_t i;
    uint32_t n;
    uint32_t end;
    bool isFirm = false;
    bool isAged = false;

    _NUPRunToCut(rel, SSF_NAND_SIM_CUT_MARGINAL, &i);
    SSFNANDSimPowerOn(&_nupSim);
    _NUPMount();
    _NUPStruckCheck();
    end = SSF_MIN(NUP_OPS, i + 1u + NUP_TAIL);
    for (n = 0, i++; ; n++, i++)
    {
        if ((isAged == false) && ((n == lag) || (i >= end)))
        {
            SSFNANDSimAge(&_nupSim);
            isAged = true;
            memset(&op, 0, sizeof(op));
            op.kind = (how == 1u) ? NUP_REMOUNT : NUP_RECLAIM;
            if (how != 0) _NUPRunOpAged(i, &op, isAged, &isFirm);
            op.kind = NUP_FSR_TASK;
            if (how == 2u) _NUPRunOpAged(i, &op, isAged, &isFirm);
        }
        if (i >= end) break;
        _NUPNextOp(i, &op);
        _NUPRunOpAged(i, &op, isAged, &isFirm);
    }
    _NUPMount();
    if (isFirm == false) _NUPStruckCheck();
    _NUPCheck();
}

/* --------------------------------------------------------------------------------------------- */
/* A cut page that comes and goes (SSFNANDSimReadFaultAt): a cut at NAND op rel of the segment   */
/* lands its page. Mode 0, 1: the page reads uncorrectable, erased at the mount and good after   */
/* lag more stream ops; once an op has written NAND the cut op stays as that mount showed it     */
/* (A8-12). Mode 2: it reads at the mount, uncorrectable after lag ops and good again once a     */
/* write has failed on it; that write must ask for a remount and fail again when tried again,    */
/* and the remount must give all the mount before gave. Until an op has written NAND the cut op  */
/* may read as before or after it; from then on nothing acknowledged may change.                 */
/* The fault ends when the page's block is erased: the page is then another one. Returns false   */
/* if the cut op was not the program of one page.                                                */
/* --------------------------------------------------------------------------------------------- */
static bool _NUPRunComeAndGo(uint32_t rel, uint32_t lag, uint8_t mode)
{
    NUPOp_t op;
    SSFNANDSimReadFault_t kind = (mode == 1u) ? SSF_NAND_SIM_READ_FAULT_ERASED :
                                                SSF_NAND_SIM_READ_FAULT_ECC;
    uint32_t i;
    uint32_t n;
    uint32_t x;
    uint32_t end;
    uint32_t erases;
    uint16_t xb;
    uint16_t xp;
    bool isFirm = false;
    bool isBad = false;

    /* The page is the one a cut with no effect leaves erased */
    _NUPRunToCut(rel, SSF_NAND_SIM_CUT_CLEAN, &i);
    SSFNANDSimPowerOn(&_nupSim);
    (void)_NUPDump(false);
    _NUPRunToCut(rel, SSF_NAND_SIM_CUT_MARGINAL, &i);
    SSFNANDSimPowerOn(&_nupSim);
    x = _NUPDump(true);
    if (x == UINT32_MAX) return false;
    xb = (uint16_t)(x / NUP_PPB);
    xp = (uint16_t)(x % NUP_PPB);
    erases = _nupErases[xb];

    if (mode != 2u)
    {
        SSFNANDSimReadFaultAt(&_nupSim, xb, xp, kind, UINT32_MAX);
        isBad = true;
    }
    _NUPMount();
    _NUPStruckCheck();
    end = SSF_MIN(NUP_OPS, i + 1u + NUP_TAIL);
    for (n = 0, i++; i < end; n++, i++)
    {
        if (n == lag) isBad = (mode == 2u) && (_nupErases[xb] == erases);
        SSFNANDSimReadFaultAt(&_nupSim, xb, xp, kind, isBad ? UINT32_MAX : 0);
        _NUPNextOp(i, &op);
        if (_NUPRunOpFirm(i, &op, &isFirm) == false)
        {
            SSF_ASSERT((mode == 2u) && isBad && (isFirm == false) &&
                       SSFNANDIsRemountNeeded(&_nupNand));
            SSFNANDSimReadFaultAt(&_nupSim, xb, xp, kind, 0);
            isBad = false;
            /* DEVICE again, or FULL once the sector it failed in is left out */
            (void)_NUPRunOp(i, &op);
            SSF_ASSERT((_nupIsAcked == false) && SSFNANDIsRemountNeeded(&_nupNand));
            _NUPCheck();
            SSF_ASSERT(_NUPRunOpFirm(i, &op, &isFirm));
        }
        if ((op.kind == NUP_REMOUNT) && (isFirm == false)) _NUPStruckCheck();
        if (_nupErases[xb] != erases) isBad = false;
    }
    SSFNANDSimReadFaultAt(&_nupSim, xb, xp, kind, 0);
    _NUPMount();
    if (isFirm == false) _NUPStruckCheck();
    _NUPCheck();
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* A read outage (SSFNANDSimReadFailAt): count page reads fail from read rel of the segment. The */
/* op it strikes returns true or DEVICE, a mount true or DEVICE, never a damaged volume          */
/* (ssffs.md and ssffsr.md, flash that stops answering). When reads answer again nothing is      */
/* lost: all reads as the model, at once and after a remount, a failed op as before or after it  */
/* (ssffs.md and ssffsr.md, DEVICE). Returns false if the outage did not begin.                  */
/* --------------------------------------------------------------------------------------------- */
static bool _NUPRunOutage(uint32_t rel, uint32_t count)
{
    NUPOp_t op;
    SSFFSOutcome_t fo;
    SSFFSROutcome_t ro;
    uint32_t i;
    uint32_t end = NUP_OPS;
    bool isOK;
    bool isFired = false;

    _NUPRestore(&_nupSnapA, _nupMemA);
    SSFNANDSimReadFailAt(&_nupSim, rel, count);
    for (i = _nupSnapA.i; i < end; i++)
    {
        _NUPNextOp(i, &op);
        _NUPStruckSave(i, &op);
        if (op.kind == NUP_REMOUNT)
        {
            isOK = _NUPTryMount(&fo, &ro);
            SSF_ASSERT(isOK || ((ro == SSF_FSR_OUTCOME_DEVICE) &&
                                ((fo == SSF_FS_OUTCOME_DEVICE) || (fo == SSF_FS_OUTCOME_OK))));
        }
        else isOK = _NUPRunOp(i, &op);

        /* Has the outage begun? Then it ends here, with the op that met it */
        if ((isFired == false) && (_nupSim.readFailCount < count))
        {
            isFired = true;
            SSFNANDSimReadFailAt(&_nupSim, 0, 0);
            end = SSF_MIN(NUP_OPS, i + 1u + NUP_TAIL);
            if (isOK) { _NUPCheck(); continue; }

            /* A failed append may have left part of its record */
            _nupIsCut = true;
            if (_nupNand.magic != 0) _NUPStruckCheck();
            _NUPMount();
            _NUPStruckCheck();
            continue;
        }
        SSF_ASSERT(isOK);
    }
    SSFNANDSimReadFailAt(&_nupSim, 0, 0);
    _NUPCheck();
    return isFired;
}

/* --------------------------------------------------------------------------------------------- */
/* Runs the stream ops of the segment on the device as it is, with one read that does not        */
/* correct in each, of another page each time.                                                   */
/* --------------------------------------------------------------------------------------------- */
static void _NUPRunBadReadOps(void)
{
    NUPOp_t op;
    uint32_t i = _nupSnapA.i;
    uint32_t x;

    do
    {
        _NUPNextOp(i, &op);
        x = (i * 37u) % (NUP_BLOCKS * NUP_PPB);
        SSFNANDSimReadFaultAt(&_nupSim, (uint16_t)(x / NUP_PPB), (uint16_t)(x % NUP_PPB),
                              SSF_NAND_SIM_READ_FAULT_ECC, 1);
        SSF_ASSERT(_NUPRunOp(i, &op));
        i++;
    } while ((i < NUP_OPS) && ((i % NUP_EVERY) != 0));
}

/* --------------------------------------------------------------------------------------------- */
/* One read that does not correct loses nothing (ssfnand.md, unreadable data): at snapshot A,    */
/* for every NUP_PAGE_STRIDE-th page from first, one such read of it (SSFNANDSimReadFaultAt),    */
/* in a call or in the remount after it, and all reads as the model; then the segment's ops with */
/* one such read in each. Returns the number of pages.                                           */
/* --------------------------------------------------------------------------------------------- */
static uint32_t _NUPRunOneBadRead(uint32_t first)
{
    uint64_t before;
    uint32_t x;
    uint32_t n = 0;

    _NUPRestore(&_nupSnapA, _nupMemA);
    _NUPMount();
    before = _nupSim.counters.uncorrectable;
    for (x = first; x < (NUP_BLOCKS * NUP_PPB); x += NUP_PAGE_STRIDE, n++)
    {
        SSFNANDSimReadFaultAt(&_nupSim, (uint16_t)(x / NUP_PPB), (uint16_t)(x % NUP_PPB),
                              SSF_NAND_SIM_READ_FAULT_ECC, 1);
        _NUPCheck();
    }
    _NUPRunBadReadOps();
    SSFNANDSimReadFaultAt(&_nupSim, 0, 0, SSF_NAND_SIM_READ_FAULT_ECC, 0);
    _NUPCheck();

    /* Some of the reads were made */
    SSF_ASSERT(_nupSim.counters.uncorrectable > before);
    return n;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if page x of the device holds only 0xFF.                                         */
/* --------------------------------------------------------------------------------------------- */
static bool _NUPIsErased(uint32_t x)
{
    SSFNANDEcc_t ecc;
    uint32_t j;

    SSF_ASSERT(SSFNANDSimPageRead(&_nupSim, (uint16_t)(x / NUP_PPB), (uint16_t)(x % NUP_PPB),
                                  _nupPage, &_nupPage[NUP_PAGE], &ecc, NULL));
    for (j = 0; (j < sizeof(_nupPage)) && (_nupPage[j] == 0xffu); j++) { }
    return j == sizeof(_nupPage);
}

/* --------------------------------------------------------------------------------------------- */
/* Bit errors the ECC corrects lose nothing (ssfnand.md, ECC and scrubbing): from snapshot A,    */
/* after each op of the segment 4 pages chosen by seed, used ones where the block has any, take  */
/* as many flipped bits in a codeword as the ECC corrects (SSFNANDSimFlipBit), data and spare;   */
/* every op works, the task scrubs, and all reads as the model. Returns the number of reads that */
/* corrected bits.                                                                               */
/* --------------------------------------------------------------------------------------------- */
static uint32_t _NUPRunFlips(uint32_t seed)
{
    NUPOp_t op;
    SSFNANDSimGeometry_t geo;
    uint64_t before;
    uint32_t i = _nupSnapA.i;
    uint32_t x;
    uint32_t chunk;
    uint32_t off;
    uint32_t n = 0;
    uint8_t k;
    uint8_t j;
    uint8_t cw;

    _NUPRestore(&_nupSnapA, _nupMemA);
    SSFNANDSimGetGeometry(&_nupSim, &geo);
    chunk = (uint32_t)NUP_PAGE / NUP_CODEWORDS;
    before = _nupSim.counters.corrected;
    memset(_nupIsFlipped, 0, sizeof(_nupIsFlipped));
    do
    {
        _NUPNextOp(i, &op);
        SSF_ASSERT(_NUPRunOp(i, &op));
        for (k = 0; k < 4u; k++)
        {
            seed = (seed * 1103515245u) + 12345u;
            x = (seed >> 8) % (NUP_BLOCKS * NUP_PPB);
            while (((x % NUP_PPB) != 0) && _NUPIsErased(x)) x--;

            /* Once for a page: a second codeword's worth could come to the same codeword */
            if (_nupIsFlipped[x]) continue;
            _nupIsFlipped[x] = true;
            cw = (uint8_t)((seed >> 4) % NUP_CODEWORDS);
            for (j = 0; j < geo.eccBits; j++)
            {
                /* The last bit goes to the spare bytes of the codeword */
                off = (cw * chunk) + (((seed >> 12) + (j * 41u)) % chunk);
                if ((j + 1u) == geo.eccBits)
                { off = NUP_PAGE + (cw * ((uint32_t)NUP_SPARE / NUP_CODEWORDS)) + (k % 2u); }
                if (SSFNANDSimFlipBit(&_nupSim, (uint16_t)(x / NUP_PPB), (uint16_t)(x % NUP_PPB),
                                      (uint16_t)off, (uint8_t)((seed >> 16) % 8u))) n++;
            }
        }
        if ((i % 4u) == 0) _NUPCheck();
        (void)SSFNANDTask(&_nupNand);
        (void)SSFNANDTask(&_nupNand);
        i++;
    } while ((i < NUP_OPS) && ((i % NUP_EVERY) != 0));
    _NUPCheck();
    SSF_ASSERT(n > 0);
    return (uint32_t)(_nupSim.counters.corrected - before);
}

/* --------------------------------------------------------------------------------------------- */
/* Lost page history: checks every file as mounted. A file may be gone, unreadable, older or     */
/* back, but what it reads is a version once written to it, whole (ssffs.md, on SLC NAND: decay  */
/* reaches further; ssfnand.md: a read never returns wrong data). One written or removed since   */
/* the loss is as that call left it (ssfnand.md, unreadable data: no program is taken there).    */
/* --------------------------------------------------------------------------------------------- */
static void _NUPLooseFiles(void)
{
    SSFFSOutcome_t outcome;
    size_t readLen;
    uint8_t f;
    uint8_t tag;

    for (f = 0; f < NUP_FILES; f++)
    {
        readLen = 0;
        if (SSFFSReadFile(&_nupFS, _NUPName(f), _nupBuf, sizeof(_nupBuf), &readLen, &outcome))
        {
            SSF_ASSERT((outcome == SSF_FS_OUTCOME_OK) ||
                       (outcome == SSF_FS_OUTCOME_OLDER_VERSION));
            SSF_ASSERT(readLen >= 1u);
            tag = _nupBuf[0];
            SSF_ASSERT((tag < (NUP_OPS + NUP_TAIL)) && (_nupVerFile[tag] == f) &&
                       (_nupVerLen[tag] == readLen));
            _NUPFill(tag, readLen);
            SSF_ASSERT(memcmp(_nupBuf, _nupData, readLen) == 0);

            /* A write acknowledged after the loss reads as written, OK: the layer takes no */
            /* program where the lost page was. OLDER_VERSION only after a later one failed */
            /* (AR03 of the upper spec)                                                     */
            SSF_ASSERT((_nupIsSure[f] == false) ||
                       (_nupPresent[f] && (tag == _nupFileTag[f]) &&
                        ((outcome == SSF_FS_OUTCOME_OK) || _nupIsFailed[f])));
        }
        else
        {
            SSF_ASSERT((outcome == SSF_FS_OUTCOME_NOT_FOUND) ||
                       (outcome == SSF_FS_OUTCOME_CORRUPT) ||
                       (outcome == SSF_FS_OUTCOME_DEVICE) ||
                       (_nupIsKeyed && (outcome == SSF_FS_OUTCOME_AUTH_FAIL)));
            SSF_ASSERT((_nupIsSure[f] == false) ||
                       ((outcome == SSF_FS_OUTCOME_NOT_FOUND) && (_nupPresent[f] == false)));
        }
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Lost page history: checks the records as mounted. Each one read is one appended, whole, in    */
/* ascending order; others may be missing, with or without a CORRUPT (ssffsr.md, on SLC NAND),   */
/* later appends to the sector too (ssffsr.md, bit decay: the rest of that sector).              */
/* --------------------------------------------------------------------------------------------- */
static void _NUPLooseRecords(void)
{
    SSFFSRReader_t reader;
    SSFFSROutcome_t outcome;
    size_t recLen;
    uint32_t seq;
    uint32_t last = UINT32_MAX;
    uint32_t guard;
    uint32_t devices = 0;

    SSFFSRReaderInit(&_nupFSR, &reader, SSF_FSR_FROM_OLDEST, 0);
    for (guard = 0; guard < 4096u; guard++)
    {
        if (SSFFSRReadRecord(&_nupFSR, &reader, _nupBuf, sizeof(_nupBuf), &recLen, &outcome) ==
            false)
        {
            if (outcome == SSF_FSR_OUTCOME_END) break;

            /* DEVICE at most once for each failing place (ssffsr.md, errors) */
            devices = (outcome == SSF_FSR_OUTCOME_DEVICE) ? (devices + 1u) : 0;
            SSF_ASSERT(devices <= (NUP_FSR_SECTORS + 1u));
            SSF_ASSERT((outcome == SSF_FSR_OUTCOME_DEVICE) ||
                       (outcome == SSF_FSR_OUTCOME_CORRUPT) ||
                       (outcome == SSF_FSR_OUTCOME_LOST) ||
                       (_nupIsKeyed && (outcome == SSF_FSR_OUTCOME_AUTH_FAIL)));
            continue;
        }
        devices = 0;
        SSF_ASSERT((outcome == SSF_FSR_OUTCOME_OK) && (recLen >= 4u));
        seq = (uint32_t)_nupBuf[0] | ((uint32_t)_nupBuf[1] << 8) | ((uint32_t)_nupBuf[2] << 16) |
              ((uint32_t)_nupBuf[3] << 24);
        SSF_ASSERT((seq < _nupRecCount) && ((last == UINT32_MAX) || (seq > last)));
        SSF_ASSERT(recLen == _nupRecLen[seq]);
        _NUPFill(seq, recLen);
        SSF_ASSERT(memcmp(_nupBuf, _nupData, recLen) == 0);
        last = seq;
    }
    SSF_ASSERT(guard < 4096u);
}

static uint32_t _nupReformats;   /* Times _NUPLooseMount() formatted ssffsr again */

/* --------------------------------------------------------------------------------------------- */
/* Lost page history: mounts all again. The layer and ssffs mount; ssffsr may report             */
/* NOT_FORMATTED where the page held its only header (ssffsr.md, on SLC NAND) and is then        */
/* formatted, with no record left.                                                               */
/* --------------------------------------------------------------------------------------------- */
static void _NUPLooseMount(void)
{
    SSFNANDGeometry_t geo;
    SSFFSOutcome_t fo;
    SSFFSROutcome_t ro;
    const uint8_t *key = _nupIsKeyed ? _nupKey : NULL;
    size_t keyLen = _nupIsKeyed ? sizeof(_nupKey) : 0;

    if (_NUPTryMount(&fo, &ro)) return;
    SSF_ASSERT((fo == SSF_FS_OUTCOME_OK) && (ro == SSF_FSR_OUTCOME_NOT_FORMATTED));
    _nupReformats++;
    _NUPGeometry(&geo);
    SSF_ASSERT(SSFNANDMount(&_nupNand, &_nupSim, &geo, _nupParts, 2));
    SSF_ASSERT(SSFFSRFormat(SSFNANDGetPart(&_nupNand, 1), NUP_FSR_SECTORS, key, keyLen,
                            _nupIsKeyed ? _nupSalt : NULL, NULL));
    _NUPMount();
}

/* --------------------------------------------------------------------------------------------- */
/* Lost page history: copies every byte of both partitions, as the layer reads them, into        */
/* _nupShadow (isCheck false); or reads them again in runs of 256 bytes, each of which fails or  */
/* gives the bytes of the copy (ssfnand.md: a read never returns wrong data). Returns the number */
/* of runs that failed.                                                                          */
/* --------------------------------------------------------------------------------------------- */
static uint32_t _NUPShadow(bool isCheck)
{
    SSFNANDPart_t *part;
    uint32_t size;
    uint32_t off;
    uint32_t at = 0;
    uint32_t failed = 0;
    uint8_t i;

    for (i = 0; i < 2u; i++)
    {
        part = SSFNANDGetPart(&_nupNand, i);
        size = _nupParts[i].sectorCount * _nupParts[i].sectorSize;
        for (off = 0; off < size; off += 256u, at += 256u)
        {
            if (isCheck == false) SSF_ASSERT(SSFNANDRead(part, off, &_nupShadow[at], 256u));
            else if (SSFNANDRead(part, off, _nupBuf, 256u) == false) failed++;
            else SSF_ASSERT(memcmp(_nupBuf, &_nupShadow[at], 256u) == 0);
        }
    }
    return failed;
}

/* --------------------------------------------------------------------------------------------- */
/* A page past the ECC (SSFNANDSimFlipBit): at snapshot A page x takes one flipped bit more in   */
/* codeword cw than the ECC corrects. The page is lost whole and may take files and records with */
/* it, but no byte of a partition and no file or record reads wrong, at once or after a remount; */
/* then the segment's ops run, each returns true or an outcome, and the same holds after each    */
/* and after a last remount. Returns the number of ops acknowledged, UINT32_MAX if the page is   */
/* erased.                                                                                       */
/* --------------------------------------------------------------------------------------------- */
static uint32_t _NUPRunLostPage(uint32_t x, uint8_t cw)
{
    NUPOp_t op;
    SSFNANDSimGeometry_t geo;
    uint32_t i = _nupSnapA.i;
    uint32_t j;
    uint32_t acked = 0;

    _NUPRestore(&_nupSnapA, _nupMemA);
    _NUPMount();
    SSFNANDSimGetGeometry(&_nupSim, &geo);
    if (_NUPIsErased(x)) return UINT32_MAX;
    (void)_NUPShadow(false);
    for (j = 0; j <= geo.eccBits; j++)
    {
        SSF_ASSERT(SSFNANDSimFlipBit(&_nupSim, (uint16_t)(x / NUP_PPB), (uint16_t)(x % NUP_PPB),
                                     (uint16_t)((cw * ((uint32_t)NUP_PAGE / NUP_CODEWORDS)) +
                                                (j * 29u) + (x % 23u)), (uint8_t)(j % 8u)));
    }
    (void)_NUPShadow(true);
    memset(_nupIsSure, 0, sizeof(_nupIsSure));
    memset(_nupIsFailed, 0, sizeof(_nupIsFailed));
    _nupIsCut = true;
    _NUPLooseFiles();
    _NUPLooseRecords();
    do
    {
        _NUPNextOp(i, &op);
        if (op.kind == NUP_REMOUNT) _NUPLooseMount();
        else (void)_NUPRunOp(i, &op);
        if (_nupIsAcked) acked++;
        if ((op.kind == NUP_WRITE) || (op.kind == NUP_REMOVE))
        {
            _nupIsFailed[op.file] = (_nupIsAcked == false);
            if (_nupIsAcked) _nupIsSure[op.file] = true;
        }
        _nupIsAcked = false;
        _NUPLooseFiles();
        _NUPLooseRecords();
        i++;
    } while ((i < NUP_OPS) && ((i % NUP_EVERY) != 0));
    _NUPLooseMount();
    _NUPLooseFiles();
    _NUPLooseRecords();
    return acked;
}

/* --------------------------------------------------------------------------------------------- */
/* Loses each page of a fresh device in turn. One holds the only header of ssffsr: the log is    */
/* NOT_FORMATTED then, Format makes it again, and all runs on (C9-16).                           */
/* --------------------------------------------------------------------------------------------- */
static void _NUPRunLostHeader(void)
{
    uint32_t reformats = _nupReformats;
    uint32_t x;

    for (x = 0; x < (NUP_BLOCKS * NUP_PPB); x++) (void)_NUPRunLostPage(x, 0);
    SSF_ASSERT(_nupReformats > reformats);
}

/* --------------------------------------------------------------------------------------------- */
/* Loses each page of a device, both copies of its page header too, with a file of 0xFF the last */
/* one of its sector. With the file's slot lost the free space reads false, so Mount walks into  */
/* the file's data; to void a slot there would program NAND again. The volume mounts and a write  */
/* lands.                                                                                        */
/* --------------------------------------------------------------------------------------------- */
static void _NUPRunLostFill(void)
{
#if SSF_FS_MAX_FILE_SIZE >= 2000u
    const size_t fill = 2000u;
    /* The second copy of the page header: at the last codeword, or the page's last 30 bytes */
    const uint32_t copyB = (NUP_CODEWORDS > 1u) ?
                           ((NUP_CODEWORDS - 1u) * ((uint32_t)NUP_PAGE / NUP_CODEWORDS)) :
                           ((uint32_t)NUP_PAGE - 30u);
    SSFFSOutcome_t outcome;
    uint32_t gone = 0;
    uint32_t x;
    uint32_t j;
    size_t len;

    _NUPFresh(false);
    for (x = 0; x < 3u; x++)
    {
        _NUPFill(x + 2u, 5u);
        SSF_ASSERT(SSFFSWriteFile(&_nupFS, _NUPName((uint8_t)(x + 1u)), _nupData, 5u, NULL));
    }
    memset(_nupData, 0xff, fill);
    SSF_ASSERT(SSFFSWriteFile(&_nupFS, "fill", _nupData, fill, NULL));
    /* A record after it: the loss of the device's newest page is another case */
    SSF_ASSERT(SSFFSRAppend(&_nupFSR, _nupData, 1u, NULL));
    _NUPSave(&_nupSnapA, _nupMemA, 0, 0);
    for (x = 0; x < (NUP_BLOCKS * NUP_PPB); x++)
    {
        _NUPRestore(&_nupSnapA, _nupMemA);
        if (_NUPIsErased(x)) continue;
        for (j = 0; j < 10u; j++)      /* 5 in each copy of the header; the ECC corrects 4 */
        {
            SSF_ASSERT(SSFNANDSimFlipBit(&_nupSim, (uint16_t)(x / NUP_PPB),
                                         (uint16_t)(x % NUP_PPB),
                                         (uint16_t)(((j < 5u) ? 0u : copyB) + (j % 5u)), 0));
        }
        _NUPLooseMount();
        if (SSFFSSize(&_nupFS, "fill", &len, NULL) == false) gone++;
        _NUPFill(x + 2u, 40u);
        /* As an application does: after DEVICE, mount again if the layer asks for it. Each try  */
        /* that fails passes one more place the lost page left unreadable                       */
        for (j = 0; SSFFSWriteFile(&_nupFS, "a", _nupData, 40u, &outcome) == false; j++)
        {
            SSF_ASSERT((outcome == SSF_FS_OUTCOME_DEVICE) && (j < 40u));
            if (SSFNANDIsRemountNeeded(&_nupNand)) _NUPLooseMount();
        }
        _NUPLooseMount();
        SSF_ASSERT(SSFFSReadFile(&_nupFS, "a", _nupBuf, sizeof(_nupBuf), &len, NULL));
        SSF_ASSERT((len == 40u) && (memcmp(_nupBuf, _nupData, len) == 0));
    }
    SSF_ASSERT(gone > 0);
#endif
}

/* --------------------------------------------------------------------------------------------- */
/* Runs the read fault histories over the stream on a fresh device; returns their number.        */
/* --------------------------------------------------------------------------------------------- */
static uint32_t _NUPRunFaults(bool isKeyed)
{
    uint32_t rel;
    uint32_t seg;
    uint32_t r;
    uint32_t n = 0;
    uint32_t pages = 0;
    uint32_t outages = 0;
    uint32_t lost = 0;
    uint32_t acked = 0;
    uint32_t flips = 0;

    _NUPFresh(isKeyed);
    _nupRng = 2026u;
    _NUPSave(&_nupSnapA, _nupMemA, 0, 0);
    _NUPRunLostHeader();
    for (seg = 0; ; seg++)
    {
        _NUPAdvance();
        for (rel = NUP_FAULT_FIRST; rel < _nupSegOps; rel += NUP_FAULT_STRIDE, n++)
        {
            _NUPRunMarginal(rel, rel % 3u, (uint8_t)((rel / 3u) % 3u));
            if (_NUPRunComeAndGo(rel, (rel / 3u) % 3u, (uint8_t)(rel % 3u))) pages++;
        }
        for (rel = (seg * 37u) % NUP_OUTAGE_STRIDE; rel < _nupSegReads; rel += NUP_OUTAGE_STRIDE)
        { if (_NUPRunOutage(rel, 1u + (2u * (rel % 2u)))) outages++; }
        if ((seg % 2u) == 0) (void)_NUPRunOneBadRead(seg % NUP_PAGE_STRIDE);
        if ((seg % 2u) == 1u) flips += _NUPRunFlips(seg);
        for (rel = seg; rel < (NUP_BLOCKS * NUP_PPB); rel += NUP_PAGE_STRIDE * 7u)
        {
            r = _NUPRunLostPage(rel, (uint8_t)(rel % NUP_CODEWORDS));
            if (r == UINT32_MAX) continue;
            lost++;
            acked += r;
        }
        if (_nupSnapB.ops == UINT32_MAX) break;
        _nupSnapA = _nupSnapB;
        memcpy(_nupMemA, _nupMemB, NUP_MEM);
    }
    SSF_ASSERT((pages > (n / 4u)) && (outages > 0) && (lost > 0) && (acked > lost) &&
               (flips > 0));
    return n;
}

/* --------------------------------------------------------------------------------------------- */
/* Runs the stream with a cut, then with a failure, at every NUP_STRIDE-th NAND program or erase, */
/* the kinds in turn, then with the read fault histories, unkeyed and keyed.                     */
/* --------------------------------------------------------------------------------------------- */
int main(void)
{
    uint32_t cuts;
    uint32_t fails;
    uint8_t keyed;

    _NUPRunLostFill();
    for (keyed = 0; keyed < 2u; keyed++)
    {
#if (SSF_FS_ENABLE_ENCRYPTION == 0) || (SSF_FSR_ENABLE_ENCRYPTION == 0)
        if (keyed > 0) break;
#endif
        cuts = _NUPRunAll(keyed == 1u, NUP_CUT);
        fails = _NUPRunAll(keyed == 1u, NUP_FAIL);
        SSF_ASSERT((cuts > (500u / NUP_STRIDE)) && (cuts == fails));
        SSF_ASSERT(_NUPRunFaults(keyed == 1u) > 0);
    }
    printf("ssfnand-upper, SSF_FS_PROGRAM_UNIT %u, SSF_FSR_PROGRAM_UNIT %u: PASS\n",
           (unsigned int)SSF_FS_PROGRAM_UNIT, (unsigned int)SSF_FSR_PROGRAM_UNIT);
    return 0;
}
