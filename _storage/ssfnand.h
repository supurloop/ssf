/* --------------------------------------------------------------------------------------------- */
/* Small System Framework                                                                        */
/*                                                                                               */
/* ssfnand.h                                                                                     */
/* Provides a NAND-to-NOR layer: ssffs and ssffsr run on SLC NAND through it, unchanged.         */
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
#ifndef SSFNAND_H_INCLUDE
#define SSFNAND_H_INCLUDE

#ifdef __cplusplus
extern "C" {
#endif

#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>
#include "ssfport.h"
#include "ssfnand_opt.h"

/* --------------------------------------------------------------------------------------------- */
/* Defines                                                                                       */
/* --------------------------------------------------------------------------------------------- */
#define SSF_NAND_ECC_BITS_UNKNOWN (0xffu)  /* A page read that cannot report its corrected bits */

/* --------------------------------------------------------------------------------------------- */
/* Typedefs                                                                                      */
/* --------------------------------------------------------------------------------------------- */

/* The ECC result of a page read, as the port reports it (plan ND03): each port maps its device  */
/* or controller status onto these                                                               */
typedef enum
{
    SSF_NAND_ECC_MIN = -1,
    SSF_NAND_ECC_OK,                   /* No bit errors */
    SSF_NAND_ECC_CORRECTED,            /* Bit errors, all corrected: the data is good */
    SSF_NAND_ECC_UNCORRECTABLE,        /* Some codeword could not be corrected: the data is not */
    SSF_NAND_ECC_MAX
} SSFNANDEcc_t;

/* NAND device geometry, as the port states it */
typedef struct
{
    uint16_t blockCount;               /* Blocks the layer owns, 2..SSF_NAND_MAX_BLOCKS */
    uint16_t pagesPerBlock;            /* 3..SSF_NAND_MAX_PAGES_PER_BLOCK */
    uint16_t pageSize;                 /* Data bytes, 512..SSF_NAND_MAX_PAGE_SIZE */
    uint16_t spareSize;                /* Spare bytes, 1..SSF_NAND_MAX_SPARE_SIZE */
    uint8_t codewords;                 /* ECC codewords per page; pageSize is a multiple */
    uint8_t bbmOffset;                 /* Spare byte of page 0 holding the factory bad mark, */
                                       /* < spareSize, so one of the first 256 (C3-16)       */
    uint8_t scrubBits;                 /* Corrected bits that get a page's sector rewritten */
                                       /* (any count if the port reports none); 0: never  */
} SSFNANDGeometry_t;

/* One partition: an upper volume's virtual sectors */
typedef struct
{
    uint16_t sectorCount;              /* >= 1 */
    uint32_t sectorSize;               /* The upper volume's sector size, >= 1 */
} SSFNANDPartConfig_t;

struct SSFNAND;

/* A partition handle: the ctx an upper volume's port passes to the layer; fields private        */
typedef struct
{
    struct SSFNAND *nand;
    uint32_t sectorSize;
    uint16_t firstSector;              /* Device-wide index of its first virtual sector */
    uint16_t sectorCount;
    uint16_t imagePages;               /* Pages of a compacted image of one sector */
    uint32_t magic;
} SSFNANDPart_t;

/* Session floors a commit page carries, one for each of the last mounts that wrote: the page */
/* sequence the mount began from, and the highest it took for the device's data (A8-12, C3-03) */
#define SSF_NAND_FLOORS (4u)

/* Per virtual sector state; fields private */
typedef struct
{
    uint32_t generation;               /* Of the active block */
    uint32_t nextGeneration;           /* Above every generation seen for the sector */
    uint32_t olderGeneration;          /* Of olderBlock */
    uint16_t block;                    /* Active block, SSF_NAND_NONE if unmapped */
    uint16_t olderBlock;               /* Mount's second newest, SSF_NAND_NONE if none */
    uint16_t commitPage;               /* Page of the active block's commit */
    uint16_t nextPage;                 /* Next free page of the active block */
    uint32_t floor;                    /* Session floor of the active block's commit (A8-12) */
    uint8_t flags;
    uint8_t imageBad[(SSF_NAND_MAX_PAGES_PER_BLOCK + 7u) / 8u]; /* Marked image pages (ND17) */
} SSFNANDSector_t;

/* Caller allocated; fields are private to ssfnand */
typedef struct SSFNAND
{
    void *portCtx;
    SSFNANDGeometry_t geo;
    uint16_t payloadSize;              /* Payload bytes per page */
    uint16_t sectorCount;              /* Over all partitions */
    uint8_t partCount;
    SSFNANDPart_t part[SSF_NAND_MAX_PARTS];
    SSFNANDSector_t sector[SSF_NAND_MAX_SECTORS];
    uint32_t eraseCount[SSF_NAND_MAX_BLOCKS];
    uint16_t blockSector[SSF_NAND_MAX_BLOCKS];
    uint8_t blockState[SSF_NAND_MAX_BLOCKS];
    uint32_t logOffset[SSF_NAND_MAX_SECTORS][SSF_NAND_MAX_PAGES_PER_BLOCK];
    uint16_t logLen[SSF_NAND_MAX_SECTORS][SSF_NAND_MAX_PAGES_PER_BLOCK];
    uint8_t writeBuf[SSF_NAND_MAX_PAGE_SIZE + SSF_NAND_MAX_SPARE_SIZE];
    uint8_t readBuf[SSF_NAND_MAX_PAGE_SIZE + SSF_NAND_MAX_SPARE_SIZE];
    uint16_t readBlock;                /* Page in readBuf, if isReadValid */
    uint16_t readPage;
    uint8_t readKind;                  /* What readBuf holds, SSF_NAND_PAGE_ */
    bool isReadValid;
    bool isPortFailed;                 /* A port read failed since last cleared */
    bool isRemountNeeded;              /* No writes until a new mount (F2-11) */
    bool isPortDown;                   /* The last port read failed, of readBlock/readPage */
    bool isCommitted;                  /* A commit was verified since the mount (C3-01) */
    bool isLastFailed;                 /* A sector read failed at a weak last log page (C3-04) */
    uint32_t sequence;                 /* Highest page sequence written or read */
    uint32_t floors[SSF_NAND_FLOORS];  /* Newest session floors, this mount's first (A8-12) */
    uint32_t seen[SSF_NAND_FLOORS];    /* Highest page sequence each of them placed (C3-03) */
    uint32_t placed;                   /* Highest page sequence Mount has placed so far */
    SSFNANDEcc_t readEcc;              /* ECC result of the last port read */
    uint16_t patrolSector;             /* Next page the task's patrol reads (plan 10.3) */
    uint16_t patrolPage;
#if SSF_CONFIG_ENABLE_THREAD_SUPPORT == 1
    SSF_NAND_THREAD_SYNC_DECLARATION;  /* Instance lock (plan ND13) */
#endif
    uint32_t magic;
} SSFNAND_t;

/* --------------------------------------------------------------------------------------------- */
/* External interface                                                                            */
/* --------------------------------------------------------------------------------------------- */
bool SSFNANDFormat(SSFNAND_t *nand, void *portCtx, const SSFNANDGeometry_t *geo,
                   const SSFNANDPartConfig_t *parts, uint8_t partCount);
bool SSFNANDMount(SSFNAND_t *nand, void *portCtx, const SSFNANDGeometry_t *geo,
                  const SSFNANDPartConfig_t *parts, uint8_t partCount);
void SSFNANDUnmount(SSFNAND_t *nand);
SSFNANDPart_t *SSFNANDGetPart(SSFNAND_t *nand, uint8_t index);
bool SSFNANDRead(void *ctx, uint32_t offset, uint8_t *dataOut, size_t len);
bool SSFNANDProgram(void *ctx, uint32_t offset, const uint8_t *data, size_t len);
bool SSFNANDEraseStart(void *ctx, uint32_t offset);
bool SSFNANDIsBusy(void *ctx);
bool SSFNANDIsRemountNeeded(SSFNAND_t *nand);
bool SSFNANDTask(SSFNAND_t *nand);

/* --------------------------------------------------------------------------------------------- */
/* Unit test                                                                                     */
/* --------------------------------------------------------------------------------------------- */
#if SSF_CONFIG_NAND_UNIT_TEST == 1
void SSFNANDUnitTest(void);
#endif /* SSF_CONFIG_NAND_UNIT_TEST */

#ifdef __cplusplus
}
#endif

#endif /* SSFNAND_H_INCLUDE */
