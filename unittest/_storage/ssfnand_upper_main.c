/* --------------------------------------------------------------------------------------------- */
/* Small System Framework                                                                        */
/*                                                                                               */
/* ssfnand_upper_main.c                                                                          */
/* Runs ssffs and ssffsr over the NAND layer with a cut or failure at every NAND op (NAND plan   */
/* N06) and with read faults (A8-07): bit errors within and past the ECC, read outages, reads    */
/* that do not correct, a cut page that is marginal or comes and goes, and lost blocks. Built at */
/* the program units of ssffs-p1/ssffsr-p1 and of the main unit test binary.                     */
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

#include "ssfnand_upper.h"
#include <stdio.h>
#include <string.h>
#include "ssfport.h"
#include "ssfnand.h"
#include "ssfnandsim.h"
#include "ssffs.h"
#include "ssffsr.h"

/* --------------------------------------------------------------------------------------------- */
/* Geometry: 4 KB virtual sectors at program unit 16 on small-page SLC (512 B x 32), the 64 KB   */
/* sectors of the program unit 1 build on large pages (2 KB x 64). A sector takes one page for   */
/* each program of up to a page's payload (ssfnand.md, the page budget), so the volumes are      */
/* built to fit (ssfnand_upper.h): SSF_FS_WORK_BUF_SIZE is the payload, SSF_FS_SECTOR_PROGRAMS   */
/* the pages a block has for its sector, SSF_FSR_WORK_BUF_SIZE holds a whole record, and the     */
/* records of this stream are long enough for a sector's pages to hold them.                     */
/* --------------------------------------------------------------------------------------------- */
#if SSF_FSR_SECTOR_SIZE <= 4096u
#define NUP_PAGE SSF_NAND_UPPER_PAGE
#define NUP_SPARE (16u)
#define NUP_PPB SSF_NAND_UPPER_PAGES
#define NUP_CODEWORDS (1u)
#define NUP_REC_MIN (200u)
#define NUP_REC_MAX SSF_NAND_UPPER_RECORD
#define NUP_STRIDE_DEFAULT (3u)
#define NUP_FAULT_STRIDE_DEFAULT (7u)
#define NUP_FAULT_FIRST_DEFAULT (5u)
#define NUP_OUTAGE_STRIDE_DEFAULT (53u)
#define NUP_PAGE_STRIDE_DEFAULT (5u)
#define NUP_NAND_OPS_MIN (400u)        /* NAND programs and erases of the stream, at least */
#else
#define NUP_PAGE SSF_NAND_UPPER_PAGE
#define NUP_SPARE (64u)
#define NUP_PPB SSF_NAND_UPPER_PAGES
#define NUP_CODEWORDS (4u)
#define NUP_REC_MIN (1100u)
#define NUP_REC_MAX (SSF_NAND_UPPER_RECORD - 4u)
#define NUP_STRIDE_DEFAULT (1u)
#define NUP_FAULT_STRIDE_DEFAULT (3u)
#define NUP_FAULT_FIRST_DEFAULT (0u)
#define NUP_OUTAGE_STRIDE_DEFAULT (101u)
#define NUP_PAGE_STRIDE_DEFAULT (19u)
#define NUP_NAND_OPS_MIN (100u)
#endif
#define NUP_PAYLOAD (NUP_PAGE - SSF_NAND_HEADER_SIZE)
#if (SSF_FS_WORK_BUF_SIZE != NUP_PAYLOAD) || (SSF_FS_SECTOR_PROGRAMS != (NUP_PPB - 2u))
#error Build ssffs on ssfnand with SSF_FS_WORK_BUF_SIZE at the payload of a page and
#error SSF_FS_SECTOR_PROGRAMS at the pages of a block but two.
#endif
#if (SSF_FSR_WORK_BUF_SIZE < (NUP_REC_MAX + 64u)) || (NUP_REC_MAX > SSF_FSR_MAX_RECORD)
#error Build ssffsr on ssfnand with SSF_FSR_WORK_BUF_SIZE at a whole record or more.
#endif

/* Faults go at every NUP_STRIDE-th NAND op; build with -DNUP_STRIDE=1 for every op (the row     */
/* nandupperall of config-matrix/features.sh; last run in unittest/tools/slow_runs.txt).         */
#ifndef NUP_STRIDE
#define NUP_STRIDE NUP_STRIDE_DEFAULT
#endif

/* The cuts whose page is lost later go at every NUP_FAULT_STRIDE-th NAND op of each stream      */
/* segment, from op NUP_FAULT_FIRST; read outages at every NUP_OUTAGE_STRIDE-th page read of the */
/* segment; the page histories at every NUP_PAGE_STRIDE-th page of the device. Build with        */
/* -DNUP_FAULT_FIRST=0 and the three strides at 1 for every point. The defaults keep the run     */
/* short: the rules of the layer itself are for its unit test and tools/fsnandcheck.             */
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
#define NUP_FS_SECTORS (8u)
#define NUP_FSR_SECTORS (3u)
/* A block for each sector, the 2 the layer needs more, and 4: one is marked bad, one is worn */
#define NUP_BLOCKS (NUP_FS_SECTORS + NUP_FSR_SECTORS + 2u + 4u)
#define NUP_FILES (5u)
#define NUP_FILE_MAX (2900u)
#define NUP_OPS (120u)                 /* Stream length */
#define NUP_EVERY (12u)                /* Stream ops from one remount to the next */
#define NUP_TAIL (6u)                  /* Stream ops run after a fault before the last check */
#define NUP_CUT (0)
#define NUP_FAIL (1)

/* Stream op kinds */
#define NUP_WRITE (0u)
#define NUP_REMOVE (1u)
#define NUP_FS_TASK (2u)
#define NUP_APPEND (3u)
#define NUP_FSR_TASK (4u)
#define NUP_NAND_TASK (5u)
#define NUP_REMOUNT (6u)

#define NUP_SIM_PAGE_TORN (0x02u)      /* SSF_NAND_SIM_PAGE_TORN of ssfnandsim.c */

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
    uint16_t recLen[NUP_OPS + NUP_TAIL];
    uint32_t recCount;
    uint32_t recOldest;
    uint32_t rng;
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
static bool _nupIsKeyed;
static uint32_t _nupRng;

/* App model: file presence, length and content tag; ssffsr record count and oldest seen */
static bool _nupPresent[NUP_FILES];
static uint16_t _nupFileLen[NUP_FILES];
static uint16_t _nupFileTag[NUP_FILES];
static uint16_t _nupOpLen[NUP_OPS];    /* What write op i wrote, 0 if none: its length, its file */
static uint8_t _nupOpFile[NUP_OPS];
static uint16_t _nupRecLen[NUP_OPS + NUP_TAIL];
static uint32_t _nupRecCount;
static uint32_t _nupRecOldest;
static uint8_t _nupData[SSF_MAX(NUP_FILE_MAX, SSF_FSR_MAX_RECORD)];
static uint8_t _nupBuf[SSF_MAX(NUP_FILE_MAX, SSF_FSR_MAX_RECORD)];
static bool _nupIsCut;                 /* A cut happened in this run: one torn record may remain */
static bool _nupIsBack;                /* An append failed in this run: old records may be back */
static bool _nupIsAcked;               /* The last stream op's call into its module returned true */
static uint32_t _nupSegOps;            /* NAND programs and erases from snapshot A to B */
static uint32_t _nupSegReads;          /* NAND page reads from snapshot A to B */
static uint8_t _nupPage[NUP_PAGE + NUP_SPARE];
static uint32_t _nupErases[NUP_BLOCKS]; /* Erases of each block, counted by the simulator */
static uint8_t _nupShadow[(NUP_FS_SECTORS * SSF_FS_SECTOR_SIZE) +
                          (NUP_FSR_SECTORS * SSF_FSR_SECTOR_SIZE)]; /* Both partitions' bytes */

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
        if (SSFFSRMount(&_nupFSR, SSFNANDGetPart(&_nupNand, 1), NUP_FSR_SECTORS, key, keyLen,
                        ro)) return true;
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
    SSF_ASSERT(isRead ? (outcome == SSF_FS_OUTCOME_OK) : (outcome == SSF_FS_OUTCOME_NOT_FOUND));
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
/* (AUTH_FAIL keyed) once (ssffsr.md), and once more the rest of its sector: with a page that    */
/* does not read, the bytes never programmed of its sector do not read either (ssfnand.md).      */
/* --------------------------------------------------------------------------------------------- */
static void _NUPCheckRecords(bool isAlt)
{
    SSFFSRReader_t reader;
    SSFFSROutcome_t outcome;
    size_t recLen;
    uint32_t seq;
    uint32_t next = UINT32_MAX;
    uint8_t tornLeft = _nupIsCut ? 2u : 0;

    SSFFSRReaderInit(&_nupFSR, &reader, SSF_FSR_FROM_OLDEST, 0);
    for (;;)
    {
        if (SSFFSRReadRecord(&_nupFSR, &reader, _nupBuf, sizeof(_nupBuf), &recLen, &outcome) ==
            false)
        {
            if ((tornLeft == 0) || ((outcome != SSF_FSR_OUTCOME_CORRUPT) &&
                                    (outcome != SSF_FSR_OUTCOME_AUTH_FAIL))) break;
            tornLeft--;
            continue;
        }
        SSF_ASSERT((outcome == SSF_FSR_OUTCOME_OK) && (recLen >= 4u));
        seq = (uint32_t)_nupBuf[0] | ((uint32_t)_nupBuf[1] << 8) | ((uint32_t)_nupBuf[2] << 16) |
              ((uint32_t)_nupBuf[3] << 24);
        if (next == UINT32_MAX)
        {
            SSF_ASSERT(_nupIsBack || (seq >= _nupRecOldest));
            _nupRecOldest = seq;
        }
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
    else if (k < 10u) opOut->kind = NUP_FS_TASK;
    else if (k < 17u)
    {
        opOut->kind = NUP_APPEND;
        opOut->len = (uint16_t)(NUP_REC_MIN + (_NUPRand() % ((NUP_REC_MAX - NUP_REC_MIN) + 1u)));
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
        _NUPFill(i, op->len);
        _nupOpLen[i] = op->len;
        _nupOpFile[i] = op->file;
        isOK = SSFFSWriteFile(&_nupFS, _NUPName(op->file), _nupData, op->len, &fo);
        _nupIsAcked = isOK;
        if (isOK)
        {
            _nupPresent[op->file] = true;
            _nupFileLen[op->file] = op->len;
            _nupFileTag[op->file] = (uint16_t)i;
        }
        else SSF_ASSERT((fo == SSF_FS_OUTCOME_FULL) || (fo == SSF_FS_OUTCOME_DEVICE));
        return fo != SSF_FS_OUTCOME_DEVICE;
    case NUP_REMOVE:
        isOK = SSFFSRemove(&_nupFS, _NUPName(op->file), &fo);
        _nupIsAcked = isOK;
        if (isOK) _nupPresent[op->file] = false;
        else SSF_ASSERT(fo == SSF_FS_OUTCOME_DEVICE);
        SSF_ASSERT((isOK == false) || (fo == SSF_FS_OUTCOME_OK) ||
                   (fo == SSF_FS_OUTCOME_NOT_FOUND));
        return isOK;
    case NUP_FS_TASK:
        /* ssffs has no task: the op stays in the stream, which keeps its other ops as they were */
        _nupIsAcked = true;
        return true;
    case NUP_APPEND:
        _NUPFill(_nupRecCount, op->len);
        _nupRecLen[_nupRecCount] = op->len;
        isOK = SSFFSRAppend(&_nupFSR, _nupData, op->len, &ro);
        if (isOK) _nupRecCount++;
        else
        {
            SSF_ASSERT(ro == SSF_FSR_OUTCOME_DEVICE);
            /* A failed open has given up the oldest sector in RAM; if its erase did nothing */
            /* the next Mount finds the sector's records again                               */
            _nupIsBack = true;
        }
        _nupIsAcked = isOK;
        return isOK;
    case NUP_FSR_TASK:
        /* ssffsr has no task: the op stays in the stream, which keeps its other ops as they were */
        _nupIsAcked = true;
        return true;
    case NUP_NAND_TASK:
        /* ssfnand has no task either */
        _nupIsAcked = true;
        return true;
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
        { _NUPCheckFile(f, true, true, op->len, (uint16_t)i); }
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
    memcpy(snap->recLen, _nupRecLen, sizeof(_nupRecLen));
    snap->recCount = _nupRecCount;
    snap->recOldest = _nupRecOldest;
    snap->rng = _nupRng;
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
    memcpy(_nupRecLen, snap->recLen, sizeof(_nupRecLen));
    _nupRecCount = snap->recCount;
    _nupRecOldest = snap->recOldest;
    _nupRng = snap->rng;
    _nupIsCut = false;
    _nupIsBack = false;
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
/* Checks every file against the model as mounted, except that the struck op's file may read as  */
/* before or after that op; adopts the one seen.                                                 */
/* --------------------------------------------------------------------------------------------- */
static void _NUPStruckFiles(void)
{
    const NUPOp_t *op = &_nupStruck.op;
    uint8_t f;

    if ((op->kind == NUP_WRITE) || (op->kind == NUP_REMOVE))
    {
        _nupPresent[op->file] = _nupStruck.present;
        _nupFileLen[op->file] = _nupStruck.len;
        _nupFileTag[op->file] = _nupStruck.tag;
    }
    for (f = 0; f < NUP_FILES; f++)
    {
        if ((f == op->file) && (op->kind == NUP_WRITE))
        { _NUPCheckFile(f, true, true, op->len, (uint16_t)_nupStruck.i); }
        else if ((f == op->file) && (op->kind == NUP_REMOVE))
        { _NUPCheckFile(f, true, false, 0, 0); }
        else _NUPCheckFile(f, false, false, 0, 0);
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Checks every file and record against the model as mounted, except that the struck op's file   */
/* or record may read as before or after that op; adopts the one seen.                           */
/* --------------------------------------------------------------------------------------------- */
static void _NUPStruckCheck(void)
{
    _NUPStruckFiles();
    if (_nupStruck.op.kind == NUP_APPEND)
    {
        /* An append may open a sector: its oldest records are gone after it, not before */
        _nupRecCount = _nupStruck.recCount;
        _nupRecOldest = _nupStruck.recOldest;
    }
    _NUPCheckRecords(_nupStruck.op.kind == NUP_APPEND);
}

/* --------------------------------------------------------------------------------------------- */
/* Runs the stream from snapshot A with a fault of mode and kind at NAND program/erase op at     */
/* (counted from the stream's start); after it, NUP_TAIL more ops and a full check. A program    */
/* that fails reaches the volume (ssfnand.md, a program that fails): its op returns DEVICE and   */
/* reads as before or after it, at once and after a remount. Returns true if the fault fired.    */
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
        _NUPStruckSave(i, &op);
        isOK = _NUPRunOp(i, &op);
        if ((isFired == false) && (mode == NUP_CUT) && _nupSim.isPoweredOff)
        {
            _nupIsCut = true;
            _NUPRecover(i, &op);
            isFired = true;
            end = SSF_MIN(NUP_OPS, i + 1u + NUP_TAIL);
            continue;
        }
        if ((isFired == false) && (mode == NUP_FAIL) && (_nupSim.isFailArmed == false))
        {
            isFired = true;
            end = SSF_MIN(NUP_OPS, i + 1u + NUP_TAIL);
            if (isOK == false)
            {
                /* A failed append may have left part of its record */
                _nupIsCut = true;
                _NUPStruckCheck();
                _NUPMount();
                _NUPStruckCheck();
                continue;
            }
        }
        SSF_ASSERT(isOK);
    }
    _nupSim.isCutArmed = false;
    _nupSim.isFailArmed = false;
    _NUPCheck();
    return isFired;
}

/* --------------------------------------------------------------------------------------------- */
/* Runs the stream on a fresh device with a fault of mode at every NUP_STRIDE-th NAND program or */
/* erase, kinds taken in turn (failures: those the part reports); returns the number of faults.  */
/* --------------------------------------------------------------------------------------------- */
static uint32_t _NUPRunAll(bool isKeyed, uint8_t mode)
{
    uint32_t at;
    uint32_t n;
    uint32_t kinds = (mode == NUP_CUT) ? (uint32_t)SSF_NAND_SIM_CUT_MAX :
                                         ((uint32_t)SSF_NAND_SIM_FAIL_LATE + 1u);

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
/* A read outage (SSFNANDSimReadFailAt): count page reads fail from read rel of the segment. The */
/* op it strikes returns true or DEVICE, a mount true or DEVICE, never a damaged volume          */
/* (ssffs.md, flash that stops answering). To ssffsr a sector whose header does not read is a    */
/* lost one (wip/ssffsr_standard.txt RD6, RN): its Mount may return true with an older end, or   */
/* NOT_FORMATTED, and the volume is mounted again before anything is written. When reads answer  */
/* again nothing is lost: all reads as the model, at once and after a remount, a failed op as    */
/* before or after it. Returns false if the outage did not begin.                                */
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
            SSF_ASSERT(isOK || (((ro == SSF_FSR_OUTCOME_DEVICE) ||
                                 (ro == SSF_FSR_OUTCOME_NOT_FORMATTED)) &&
                                ((fo == SSF_FS_OUTCOME_DEVICE) || (fo == SSF_FS_OUTCOME_OK))));
        }
        else isOK = _NUPRunOp(i, &op);

        /* Has the outage begun? Then it ends here, with the op that met it */
        if ((isFired == false) && (_nupSim.readFailCount < count))
        {
            isFired = true;
            SSFNANDSimReadFailAt(&_nupSim, 0, 0);
            end = SSF_MIN(NUP_OPS, i + 1u + NUP_TAIL);
            if (isOK && (op.kind == NUP_REMOUNT)) _NUPMount();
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
/* Checks every file against the model.                                                          */
/* --------------------------------------------------------------------------------------------- */
static void _NUPModelFiles(void)
{
    uint8_t f;

    for (f = 0; f < NUP_FILES; f++) _NUPCheckFile(f, false, false, 0, 0);
}

/* --------------------------------------------------------------------------------------------- */
/* Lost page history: checks the files as mounted; returns how many are not as the model. A file */
/* whose record a lost page held does not read (CORRUPT, DEVICE, AUTH_FAIL keyed), is gone, or   */
/* reads as an earlier write of it had it; one that was removed may be back so. None reads what  */
/* was never written to it (ssffs.md, bit decay; wip/ssffs_standard.txt LN01, LN02).             */
/* --------------------------------------------------------------------------------------------- */
static uint32_t _NUPLooseFiles(void)
{
    SSFFSOutcome_t outcome;
    size_t readLen;
    uint32_t hurt = 0;
    uint32_t i;
    uint8_t f;

    for (f = 0; f < NUP_FILES; f++)
    {
        readLen = 0;
        if (SSFFSReadFile(&_nupFS, _NUPName(f), _nupBuf, sizeof(_nupBuf), &readLen, &outcome) ==
            false)
        {
            SSF_ASSERT((outcome == SSF_FS_OUTCOME_NOT_FOUND) ||
                       (outcome == SSF_FS_OUTCOME_CORRUPT) ||
                       (outcome == SSF_FS_OUTCOME_DEVICE) ||
                       (_nupIsKeyed && (outcome == SSF_FS_OUTCOME_AUTH_FAIL)));
            if ((outcome != SSF_FS_OUTCOME_NOT_FOUND) || _nupPresent[f]) hurt++;
            continue;
        }
        SSF_ASSERT(outcome == SSF_FS_OUTCOME_OK);
        _NUPFill(_nupFileTag[f], _nupFileLen[f]);
        if (_nupPresent[f] && (readLen == _nupFileLen[f]) &&
            (memcmp(_nupBuf, _nupData, readLen) == 0)) continue;
        /* Not the model's: then what an earlier write of this file wrote */
        hurt++;
        for (i = 0; i < NUP_OPS; i++)
        {
            if ((_nupOpLen[i] != readLen) || (_nupOpFile[i] != f)) continue;
            _NUPFill(i, readLen);
            if (memcmp(_nupBuf, _nupData, readLen) == 0) break;
        }
        SSF_ASSERT(i < NUP_OPS);
    }
    return hurt;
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
static uint32_t _nupFormats;     /* Times a lost block left ssffs with no header */

/* --------------------------------------------------------------------------------------------- */
/* Lost page history: mounts all again. The layer and ssffs mount, as a sector of ssffs has its  */
/* header in two pages; ssffsr may report NOT_FORMATTED where the page held its only header      */
/* (ssffsr.md, on SLC NAND) and is then formatted, with no record left.                          */
/* --------------------------------------------------------------------------------------------- */
static void _NUPLooseMount(void)
{
    SSFNANDGeometry_t geo;
    SSFFSOutcome_t fo;
    SSFFSROutcome_t ro;
    const uint8_t *key = _nupIsKeyed ? _nupKey : NULL;
    size_t keyLen = _nupIsKeyed ? sizeof(_nupKey) : 0;

    if (_NUPTryMount(&fo, &ro)) return;
    SSF_ASSERT(fo == SSF_FS_OUTCOME_OK);
    SSF_ASSERT(ro == SSF_FSR_OUTCOME_NOT_FORMATTED);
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
/* A cut page that is lost later (SSF_NAND_SIM_CUT_MARGINAL, then SSFNANDSimAge): a cut at NAND   */
/* program/erase op rel of the segment leaves a page that reads good at the next mount, and bad  */
/* from lag ops after it. Until then the cut op's file reads as before or after it and every     */
/* other file as the model. From then on one file, and records, may be lost with the page        */
/* (ssffs.md and ssffsr.md, on SLC NAND); none reads wrong. Returns false if the segment has no  */
/* such op.                                                                                      */
/* --------------------------------------------------------------------------------------------- */
static bool _NUPRunAged(uint32_t rel, uint32_t lag)
{
    NUPOp_t op;
    uint32_t i;
    uint32_t n;
    uint8_t file;
    bool isWritten = false;

    if (rel >= _nupSegOps) return false;
    _NUPRunToCut(rel, SSF_NAND_SIM_CUT_MARGINAL, &i);
    SSFNANDSimPowerOn(&_nupSim);
    _NUPMount();
    _NUPStruckCheck();
    file = _nupStruck.op.file;
    for (n = 0, i++; (n < (lag + NUP_TAIL)) && (i < NUP_OPS); n++, i++)
    {
        if (n == lag) SSFNANDSimAge(&_nupSim);
        _NUPNextOp(i, &op);
        if (op.kind == NUP_REMOUNT) _NUPLooseMount();
        else if (n < lag)
        {
            SSF_ASSERT(_NUPRunOp(i, &op));
            if (((op.kind == NUP_WRITE) || (op.kind == NUP_REMOVE)) && (op.file == file))
            { isWritten = true; }
        }
        else (void)_NUPRunOp(i, &op);
        if (n >= lag) SSF_ASSERT(_NUPLooseFiles() <= 1u);
        else if (isWritten) _NUPModelFiles();
        else _NUPStruckFiles();
        _NUPLooseRecords();
    }
    _NUPLooseMount();
    if (n > lag) SSF_ASSERT(_NUPLooseFiles() <= 1u);
    else if (isWritten) _NUPModelFiles();
    else _NUPStruckFiles();
    _NUPLooseRecords();
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* One read that does not correct (SSFNANDSimReadFaultAt): at snapshot A, for every              */
/* NUP_PAGE_STRIDE-th page from first, one such read of it, in a call or in the mount after it.  */
/* The layer gives no byte of that page for the rest of the session (ssfnand.md, unreadable      */
/* data): one file at most does not read as the model, no record reads wrong, and after the next */
/* mount of all nothing is lost. Returns the number of such reads made.                          */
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
        SSF_ASSERT(_NUPLooseFiles() <= 1u);
        _NUPLooseRecords();
        _NUPLooseMount();
        SSF_ASSERT(_NUPLooseFiles() <= 1u);
        _NUPLooseRecords();
        SSFNANDSimReadFaultAt(&_nupSim, 0, 0, SSF_NAND_SIM_READ_FAULT_ECC, 0);
        _NUPMount();
        _NUPCheck();
    }
    return (uint32_t)(_nupSim.counters.uncorrectable - before);
}

/* --------------------------------------------------------------------------------------------- */
/* A page past the ECC (SSFNANDSimFlipBit): at snapshot A page x takes one flipped bit more in   */
/* codeword cw than the ECC corrects. The page is lost whole and may take one file, and records, */
/* with it, but no byte of a partition and no file or record reads wrong, at once or after a     */
/* remount;                                                                                       */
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
    _nupIsCut = true;
    SSF_ASSERT(_NUPLooseFiles() <= 1u);
    _NUPLooseRecords();
    do
    {
        _NUPNextOp(i, &op);
        if (op.kind == NUP_REMOUNT) _NUPLooseMount();
        else (void)_NUPRunOp(i, &op);
        if (_nupIsAcked) acked++;
        _nupIsAcked = false;
        SSF_ASSERT(_NUPLooseFiles() <= 1u);
        _NUPLooseRecords();
        i++;
    } while ((i < NUP_OPS) && ((i % NUP_EVERY) != 0));
    _NUPLooseMount();
    SSF_ASSERT(_NUPLooseFiles() <= 1u);
    _NUPLooseRecords();
    return acked;
}

/* --------------------------------------------------------------------------------------------- */
/* A block past the ECC: at snapshot A every used page of block b turns unreadable. To ssffs it  */
/* is one sector: the files with a record there are lost or read as they were before, and if it  */
/* held the only header the volume is NOT_FORMATTED and is formatted again. No file reads wrong, */
/* and once each is written or removed again all read as the model (ssffs.md, on SLC NAND).      */
/* Returns false, with nothing checked, for a block with no data.                                */
/* --------------------------------------------------------------------------------------------- */
static bool _NUPRunLostBlock(uint32_t b)
{
    SSFNANDGeometry_t geo;
    SSFFSOutcome_t outcome;
    const uint8_t *key = _nupIsKeyed ? _nupKey : NULL;
    size_t keyLen = _nupIsKeyed ? sizeof(_nupKey) : 0;
    uint32_t x;
    uint32_t n = 0;
    uint8_t f;

    _NUPRestore(&_nupSnapA, _nupMemA);
    _NUPMount();
    for (x = b * NUP_PPB; x < ((b + 1u) * NUP_PPB); x++)
    {
        if (_NUPIsErased(x)) continue;
        _nupSim.pageState[x] |= NUP_SIM_PAGE_TORN;
        n++;
    }
    if (n == 0) return false;
    (void)_NUPLooseFiles();
    SSFFSUnmount(&_nupFS);
    SSFFSRUnmount(&_nupFSR);
    SSFNANDUnmount(&_nupNand);
    _NUPGeometry(&geo);
    SSF_ASSERT(SSFNANDMount(&_nupNand, &_nupSim, &geo, _nupParts, 2));
    if (SSFFSMount(&_nupFS, SSFNANDGetPart(&_nupNand, 0), NUP_FS_SECTORS, key, keyLen,
                   &outcome) == false)
    {
        SSF_ASSERT(outcome == SSF_FS_OUTCOME_NOT_FORMATTED);
        SSF_ASSERT(SSFFSFormat(SSFNANDGetPart(&_nupNand, 0), NUP_FS_SECTORS, key, keyLen,
                               _nupIsKeyed ? _nupSalt : NULL, NULL));
        SSF_ASSERT(SSFFSMount(&_nupFS, SSFNANDGetPart(&_nupNand, 0), NUP_FS_SECTORS, key, keyLen,
                              &outcome));
        _nupFormats++;
    }
    (void)_NUPLooseFiles();
    /* The next write fixes: what is not in the model goes first, so that the rest has room */
    for (f = 0; f < NUP_FILES; f++)
    { if (_nupPresent[f] == false) SSF_ASSERT(SSFFSRemove(&_nupFS, _NUPName(f), NULL)); }
    for (f = 0; f < NUP_FILES; f++)
    {
        if (_nupPresent[f] == false) continue;
        _NUPFill(_nupFileTag[f], _nupFileLen[f]);
        SSF_ASSERT(SSFFSWriteFile(&_nupFS, _NUPName(f), _nupData, _nupFileLen[f], NULL));
    }
    _NUPModelFiles();
    return true;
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
    uint32_t blocks = 0;

    _NUPFresh(isKeyed);
    _nupRng = 2026u;
    _NUPSave(&_nupSnapA, _nupMemA, 0, 0);
    _NUPRunLostHeader();
    for (seg = 0; ; seg++)
    {
        _NUPAdvance();
        for (rel = NUP_FAULT_FIRST; rel < _nupSegOps; rel += NUP_FAULT_STRIDE, n++)
        { if (_NUPRunAged(rel, rel % 3u)) pages++; }
        for (rel = (seg * 37u) % NUP_OUTAGE_STRIDE; rel < _nupSegReads; rel += NUP_OUTAGE_STRIDE)
        { if (_NUPRunOutage(rel, 1u + (2u * (rel % 2u)))) outages++; }
        if ((seg % 2u) == 0) flips += _NUPRunOneBadRead(seg % NUP_PAGE_STRIDE);
        for (rel = seg; rel < (NUP_BLOCKS * NUP_PPB); rel += NUP_PAGE_STRIDE * 7u)
        {
            r = _NUPRunLostPage(rel, (uint8_t)(rel % NUP_CODEWORDS));
            if (r == UINT32_MAX) continue;
            lost++;
            acked += r;
        }
        for (r = 0; r < NUP_BLOCKS; r++) { if (_NUPRunLostBlock(r)) blocks++; }
        if (_nupSnapB.ops == UINT32_MAX) break;
        _nupSnapA = _nupSnapB;
        memcpy(_nupMemA, _nupMemB, NUP_MEM);
    }
    SSF_ASSERT((pages > (n / 4u)) && (outages > 0) && (lost > 0) && (acked > lost) &&
               (flips > 0) && (blocks > seg));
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

    for (keyed = 0; keyed < 2u; keyed++)
    {
#if (SSF_FS_ENABLE_ENCRYPTION == 0) || (SSF_FSR_ENABLE_ENCRYPTION == 0)
        if (keyed > 0) break;
#endif
        cuts = _NUPRunAll(keyed == 1u, NUP_CUT);
        fails = _NUPRunAll(keyed == 1u, NUP_FAIL);
        SSF_ASSERT((cuts > (NUP_NAND_OPS_MIN / NUP_STRIDE)) && (cuts == fails));
        SSF_ASSERT(_NUPRunFaults(keyed == 1u) > 0);
    }
    printf("ssfnand-upper, SSF_FS_PROGRAM_UNIT %u, SSF_FSR_PROGRAM_UNIT %u: PASS\n",
           (unsigned int)SSF_FS_PROGRAM_UNIT, (unsigned int)SSF_FSR_PROGRAM_UNIT);
    return 0;
}
