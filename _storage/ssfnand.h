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
#define SSF_NAND_HEADER_SIZE      (32u)    /* Bytes of a page the layer uses before the sector's */
#define SSF_NAND_START_PAGES      (2u)     /* Pages of a block that hold no sector bytes */

/* --------------------------------------------------------------------------------------------- */
/* Typedefs                                                                                      */
/* --------------------------------------------------------------------------------------------- */

/* The ECC result of a page read: each port maps its device or controller status onto these */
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
    uint16_t blockCount;               /* Blocks the layer owns, 3..SSF_NAND_MAX_BLOCKS */
    uint16_t pagesPerBlock;            /* 3..SSF_NAND_MAX_PAGES_PER_BLOCK */
    uint16_t pageSize;                 /* Data bytes, 33..SSF_NAND_MAX_PAGE_SIZE */
    uint16_t spareSize;                /* Spare bytes, 1..SSF_NAND_MAX_SPARE_SIZE */
    uint8_t bbmOffset;                 /* Spare byte of page 0 with the bad mark, < spareSize */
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
    uint32_t magic;
} SSFNANDPart_t;

/* Where the runs of one sector lie in its block; fields private */
typedef struct
{
    uint16_t sector;                   /* SSF_NAND_MAX_SECTORS and above: unused */
    uint16_t age;                      /* Higher: used later */
    bool hasBad;                       /* A page past the start pages is neither good nor blank */
    uint32_t offset[SSF_NAND_MAX_PAGES_PER_BLOCK];
    uint16_t len[SSF_NAND_MAX_PAGES_PER_BLOCK]; /* 0: the page holds no run that counts */
} SSFNANDLoaded_t;

/* Caller allocated; fields are private to ssfnand */
typedef struct SSFNAND
{
    void *portCtx;
    SSFNANDGeometry_t geo;
    uint16_t payloadSize;              /* Sector bytes per page */
    uint16_t sectorCount;              /* Over all partitions */
    uint8_t partCount;
    SSFNANDPart_t part[SSF_NAND_MAX_PARTS];
    uint16_t block[SSF_NAND_MAX_SECTORS];  /* The sector's block; none: it reads erased */
    uint16_t next[SSF_NAND_MAX_SECTORS];   /* Its next page to program; 0: not looked at yet */
    uint8_t blockState[SSF_NAND_MAX_BLOCKS];
    uint16_t lastBlock;                /* The block taken or passed over last */
    uint64_t sequence;                 /* Of the last take */
    SSFNANDLoaded_t loaded[SSF_NAND_LOADED_SECTORS];
    uint16_t age;
    uint8_t buf[SSF_NAND_MAX_PAGE_SIZE + SSF_NAND_MAX_SPARE_SIZE];
#if SSF_CONFIG_ENABLE_THREAD_SUPPORT == 1
    SSF_NAND_THREAD_SYNC_DECLARATION;  /* Instance lock */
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
bool SSFNANDErase(void *ctx, uint32_t offset);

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
