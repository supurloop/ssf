/* --------------------------------------------------------------------------------------------- */
/* Small System Framework                                                                        */
/*                                                                                               */
/* ssfnandsim.h                                                                                  */
/* Provides a strict SLC NAND flash simulator with ECC and fault injection for ssfnand.          */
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
#ifndef SSFNANDSIM_H_INCLUDE
#define SSFNANDSIM_H_INCLUDE

#ifdef __cplusplus
extern "C" {
#endif

#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>
#include "ssfport.h"
#include "ssfprng.h"
#include "ssfnand_opt.h"
#include "ssfnand.h"

/* --------------------------------------------------------------------------------------------- */
/* Typedefs                                                                                      */
/* --------------------------------------------------------------------------------------------- */

/* Device geometry and ECC model. Codeword i covers data chunk i and spare chunk i: the data and */
/* the spare area are each split into codewords equal chunks.                                    */
typedef struct
{
    uint16_t blockCount;               /* Erase blocks, >= 1 */
    uint16_t pagesPerBlock;            /* >= 1 */
    uint16_t pageSize;                 /* Data bytes: 512..16384, a multiple of codewords */
    uint16_t spareSize;                /* Spare bytes: a multiple of codewords, >= codewords */
    uint8_t codewords;                 /* 1..SSF_NAND_SIM_MAX_CODEWORDS */
    uint8_t eccBits;                   /* Bit errors corrected per codeword, >= 1 */
    uint8_t bbmOffset;                 /* Spare byte holding the bad-block mark, < spareSize */
    bool isBitCountReported;           /* false: reads report SSF_NAND_ECC_BITS_UNKNOWN */
} SSFNANDSimGeometry_t;

/* What a power cut does to the program or erase it interrupts */
typedef enum
{
    SSF_NAND_SIM_CUT_MIN = -1,
    SSF_NAND_SIM_CUT_CLEAN,            /* No effect */
    SSF_NAND_SIM_CUT_TORN,             /* Program: part lands, the page reads uncorrectable.      */
                                       /* Erase: each page seeded kept, erased or torn.          */
    SSF_NAND_SIM_CUT_NEARLY_ERASED,    /* Program: the page reads erased, with 1 corrected bit.   */
                                       /* Erase: every page reads so.                            */
    SSF_NAND_SIM_CUT_MARGINAL,         /* Program: lands, reads good until SSFNANDSimAge().       */
                                       /* Erase: as NEARLY_ERASED.                               */
    SSF_NAND_SIM_CUT_MAX
} SSFNANDSimCut_t;

/* How an armed device failure behaves */
typedef enum
{
    SSF_NAND_SIM_FAIL_MIN = -1,
    SSF_NAND_SIM_FAIL_STATUS,          /* Returns false; as a TORN cut of the op                  */
    SSF_NAND_SIM_FAIL_LATE,            /* The op completes, then returns false; no program into a */
                                       /* block erased so until it is erased again                */
    SSF_NAND_SIM_FAIL_SILENT,          /* Returns true. Program: as a TORN cut. Erase: completes, */
                                       /* but programs into the block land torn until re-erased. */
    SSF_NAND_SIM_FAIL_PART,            /* Returns true. Program: no effect, but the page is used. */
                                       /* Erase: page 0 only; the others keep what they hold.    */
    SSF_NAND_SIM_FAIL_MAX
} SSFNANDSimFail_t;

/* What a read of the page with a read fault armed returns */
typedef enum
{
    SSF_NAND_SIM_READ_FAULT_MIN = -1,
    SSF_NAND_SIM_READ_FAULT_ECC,       /* UNCORRECTABLE, the data with the page's bit errors      */
    SSF_NAND_SIM_READ_FAULT_ERASED,    /* All 0xFF with SSF_NAND_ECC_OK, as a clean erased page   */
    SSF_NAND_SIM_READ_FAULT_MAX
} SSFNANDSimReadFault_t;

typedef struct
{
    uint64_t reads;
    uint64_t programs;
    uint64_t erases;
    uint64_t corrected;                /* Reads that reported SSF_NAND_ECC_CORRECTED */
    uint64_t uncorrectable;            /* Reads that reported SSF_NAND_ECC_UNCORRECTABLE */
    uint64_t sparePrograms;            /* Programs given spare bytes: ssfnand gives none */
} SSFNANDSimCounters_t;

/* One injected bit error */
typedef struct
{
    uint32_t page;                     /* block x pagesPerBlock + page */
    uint16_t offset;                   /* Byte in data (0..pageSize-1), then spare */
    uint8_t bit;
} SSFNANDSimError_t;

/* Caller allocated; fields are private to ssfnandsim                  */
/* Zero it before its first Init, which reads it to trap a second Init */
typedef struct
{
    SSFNANDSimGeometry_t geo;
    uint8_t *pages;                    /* Per page: data then spare */
    uint8_t *pageState;                /* Per page: state flags */
    uint8_t *nextPage;                 /* Per block: lowest programmable page, 2 bytes LE */
    uint8_t *blockState;               /* Per block: state flags */
    uint32_t *eraseCounts;
    SSFNANDSimCounters_t counters;
    SSFPRNGContext_t prng;
    SSFNANDSimError_t errors[SSF_NAND_SIM_MAX_ERRORS];
    uint16_t errorCount;
    uint32_t cutRemaining;
    SSFNANDSimCut_t cutKind;
    bool isCutArmed;
    uint32_t failRemaining;
    SSFNANDSimFail_t failKind;
    bool isFailArmed;
    uint32_t readFailStart;            /* Reads until readFailCount of them fail */
    uint32_t readFailCount;
    uint32_t readEccStart;             /* Reads until readEccCount of them do not correct */
    uint32_t readEccCount;
    uint32_t readFaultPage;            /* Page whose next readFaultCount reads are faulted */
    uint32_t readFaultCount;
    SSFNANDSimReadFault_t readFaultKind;
    bool isPoweredOff;
    uint8_t badReadFill;               /* What the next failed read leaves in its buffers */
    uint32_t magic;
} SSFNANDSim_t;

/* --------------------------------------------------------------------------------------------- */
/* External interface                                                                            */
/* --------------------------------------------------------------------------------------------- */
size_t SSFNANDSimMemSize(const SSFNANDSimGeometry_t *geo);
void SSFNANDSimInit(SSFNANDSim_t *sim, uint8_t *mem, size_t memSize,
                    const SSFNANDSimGeometry_t *geo, uint32_t *eraseCountsOpt);
void SSFNANDSimDeInit(SSFNANDSim_t *sim);
bool SSFNANDSimPageRead(void *ctx, uint16_t block, uint16_t page, uint8_t *dataOut,
                        uint8_t *spareOut, SSFNANDEcc_t *eccOut, uint8_t *bitsOut);
bool SSFNANDSimPageProgram(void *ctx, uint16_t block, uint16_t page, const uint8_t *data,
                           const uint8_t *spare);
bool SSFNANDSimBlockErase(void *ctx, uint16_t block);
void SSFNANDSimSetSeed(SSFNANDSim_t *sim, const uint8_t *seed, size_t seedLen);
void SSFNANDSimCutAt(SSFNANDSim_t *sim, uint32_t opIndex, SSFNANDSimCut_t kind);
void SSFNANDSimFailAt(SSFNANDSim_t *sim, uint32_t opIndex, SSFNANDSimFail_t kind);
void SSFNANDSimReadFailAt(SSFNANDSim_t *sim, uint32_t readIndex, uint32_t count);
void SSFNANDSimReadEccFailAt(SSFNANDSim_t *sim, uint32_t readIndex, uint32_t count);
void SSFNANDSimReadFaultAt(SSFNANDSim_t *sim, uint16_t block, uint16_t page,
                           SSFNANDSimReadFault_t kind, uint32_t count);
void SSFNANDSimDisarm(SSFNANDSim_t *sim);
void SSFNANDSimPowerOn(SSFNANDSim_t *sim);
bool SSFNANDSimFlipBit(SSFNANDSim_t *sim, uint16_t block, uint16_t page, uint16_t offset,
                       uint8_t bit);
void SSFNANDSimAge(SSFNANDSim_t *sim);
void SSFNANDSimSetFactoryBad(SSFNANDSim_t *sim, uint16_t block);
void SSFNANDSimSetWorn(SSFNANDSim_t *sim, uint16_t block);
void SSFNANDSimGetGeometry(const SSFNANDSim_t *sim, SSFNANDSimGeometry_t *geoOut);
void SSFNANDSimGetCounters(const SSFNANDSim_t *sim, SSFNANDSimCounters_t *countersOut);

/* --------------------------------------------------------------------------------------------- */
/* Unit test                                                                                     */
/* --------------------------------------------------------------------------------------------- */
#if SSF_CONFIG_NANDSIM_UNIT_TEST == 1
void SSFNANDSimUnitTest(void);
#endif /* SSF_CONFIG_NANDSIM_UNIT_TEST */

#ifdef __cplusplus
}
#endif

#endif /* SSFNANDSIM_H_INCLUDE */
