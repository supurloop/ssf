/* --------------------------------------------------------------------------------------------- */
/* Small System Framework                                                                        */
/*                                                                                               */
/* ssffssim.h                                                                                    */
/* Provides a strict NOR flash simulator with fault injection for ssffs.                         */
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
#ifndef SSFFSSIM_H_INCLUDE
#define SSFFSSIM_H_INCLUDE

#ifdef __cplusplus
extern "C" {
#endif

#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>
#include "ssfport.h"
#include "ssfprng.h"
#include "ssffs_opt.h"

/* --------------------------------------------------------------------------------------------- */
/* Typedefs                                                                                      */
/* --------------------------------------------------------------------------------------------- */
typedef enum
{
    SSF_FS_SIM_CUT_MIN = -1,
    SSF_FS_SIM_CUT_CLEAN,              /* The cut op has no effect */
    SSF_FS_SIM_CUT_TORN,               /* The cut op takes partial, seeded effect */
    SSF_FS_SIM_CUT_SPARSE,             /* The cut op changes one seeded bit per 64 bytes (D95) */
    SSF_FS_SIM_CUT_PREFIX,             /* The cut op lands up to a seeded place, then nothing */
    SSF_FS_SIM_CUT_NEARLY_DONE,        /* The cut op lands except for 1 to 3 seeded bits */
    SSF_FS_SIM_CUT_UNREADABLE,         /* As TORN, and 1 to 3 seeded units of the op fail reads */
    SSF_FS_SIM_CUT_CLEARS,             /* An erase cut clears seeded bits of the old content, as */
                                       /* on a part that programs a sector before it erases it; */
                                       /* a program cut is as TORN                               */
    SSF_FS_SIM_CUT_MAX
} SSFFSSimCut_t;

typedef enum
{
    SSF_FS_SIM_READ_FAULT_MIN = -1,
    SSF_FS_SIM_READ_FAULT_FAIL,        /* The read returns false */
    SSF_FS_SIM_READ_FAULT_FLIP,        /* The read returns the byte with one bit inverted */
    SSF_FS_SIM_READ_FAULT_MAX
} SSFFSSimReadFault_t;

typedef enum
{
    SSF_FS_SIM_FAIL_MIN = -1,
    SSF_FS_SIM_FAIL_CLEAN,             /* The op returns false with no effect */
    SSF_FS_SIM_FAIL_LATE,              /* The op takes effect, then returns false */
    SSF_FS_SIM_FAIL_SILENT,            /* The op returns true with no effect */
    SSF_FS_SIM_FAIL_TORN,              /* The op takes partial, seeded effect, then returns false */
    SSF_FS_SIM_FAIL_MAX
} SSFFSSimFail_t;

/* Most bytes with a decayed erased bit (1 -> 0) one instance tracks between erases */
#define SSF_FS_SIM_MAX_DECAYED (8u)

/* Most marginal bits (each read returns a seeded random value) one instance tracks at once */
#define SSF_FS_SIM_MAX_MARGINAL (8u)

/* Most bytes whose programmed bits SSFFSSimSetWeak() makes weak together */
#define SSF_FS_SIM_MAX_WEAK (64u)

/* Most read faults one instance arms at once */
#define SSF_FS_SIM_MAX_READ_FAULTS (8u)

/* Most units SSFFSSimSetBadProgram() marks at once */
#define SSF_FS_SIM_MAX_BAD_PROGRAM (8u)

/* Sectors SSFFSSimSetBadErase() can mark: those below this */
#define SSF_FS_SIM_MAX_BAD_ERASE (64u)

typedef struct
{
    uint32_t offset;
    uint32_t remaining;                /* Reads covering offset before the one that faults */
    SSFFSSimReadFault_t kind;
    uint8_t bit;                       /* FLIP: the bit inverted */
} SSFFSSimReadFaultArm_t;

typedef struct
{
    uint64_t reads;
    uint64_t bytesRead;
    uint64_t programs;
    uint64_t bytesProgrammed;
    uint64_t erases;
    uint64_t busyPolls;                /* SSFFSSimIsBusy() calls that returned true */
    uint64_t busyWaits;                /* Accesses that first finished an erase in flight */
    uint64_t readFaults;               /* Read faults that fired */
    uint64_t unreadableDropped;        /* Units an UNREADABLE cut drew and could not mark: the */
                                       /* table held SSF_FS_SIM_MAX_UNREADABLE (C1-02)         */
} SSFFSSimCounters_t;

/* Caller allocated; fields are private to ssffssim */
/* Zero it before its first Init, which reads it to trap a second Init (A1-09) */
typedef struct
{
    uint8_t *mem;
    size_t memSize;
    size_t sectorSize;
    size_t programUnit;
    uint32_t *eraseCounts;
    uint16_t sectorCount;
    SSFFSSimCounters_t counters;
    SSFPRNGContext_t prng;
    uint32_t cutRemaining;
    SSFFSSimCut_t cutKind;
    bool isCutArmed;
    uint32_t failRemaining;
    SSFFSSimFail_t failKind;
    bool isFailArmed;
    bool isPoweredOff;
    SSFFSSimReadFaultArm_t readFault[SSF_FS_SIM_MAX_READ_FAULTS];
    uint8_t readFaultCount;
    bool isReadFaultArmed;             /* False with none armed; clearing it disarms them all */
    uint32_t readOutageStart;          /* Reads left before the outage */
    uint32_t readOutageCount;          /* Reads the outage still fails, 0 if none */
    uint32_t unreadable[SSF_FS_SIM_MAX_UNREADABLE];
    uint16_t unreadableCount;
    uint32_t decayed[SSF_FS_SIM_MAX_DECAYED];
    uint16_t decayedCount;
    uint32_t marginal[SSF_FS_SIM_MAX_MARGINAL];   /* Byte offset x 8 + bit */
    uint16_t marginalCount;
    uint8_t marginalHeld;              /* Bit i: the value marginal[i] reads while held */
    bool isMarginalHeld;               /* Marginal bits keep one value until the next power on */
    uint32_t weakOffset;               /* First byte of the weak range */
    uint32_t weakLen;                  /* 0 if none */
    uint8_t weak[SSF_FS_SIM_MAX_WEAK]; /* A set bit: that bit of the range is weak */
    uint32_t badProgram[SSF_FS_SIM_MAX_BAD_PROGRAM];   /* Units whose every program fails */
    uint8_t badProgramCount;
    uint8_t badReadFill;               /* What the next failed read leaves in dataOut (T03) */
    uint8_t *unitMap;                  /* A set bit: that unit was programmed since its erase */
    uint8_t badErase[SSF_FS_SIM_MAX_BAD_ERASE / 8u];   /* A set bit: that sector never erases */
    uint32_t eraseBusy;                /* Busy polls each erase start leaves in flight */
    uint32_t busyRemaining;
    uint32_t busyOffset;               /* Sector offset of the erase in flight */
    bool isErasing;
    bool isEraseSilent;                /* The erase in flight completes with no effect */
    uint32_t magic;
} SSFFSSim_t;

/* --------------------------------------------------------------------------------------------- */
/* External interface                                                                            */
/* --------------------------------------------------------------------------------------------- */
void SSFFSSimInit(SSFFSSim_t *sim, uint8_t *mem, size_t memSize, uint16_t sectorCount,
                  size_t sectorSize, size_t programUnit, uint32_t *eraseCountsOpt);
void SSFFSSimDeInit(SSFFSSim_t *sim);
bool SSFFSSimRead(void *ctx, uint32_t offset, uint8_t *dataOut, size_t len);
bool SSFFSSimProgram(void *ctx, uint32_t offset, const uint8_t *data, size_t len);
bool SSFFSSimEraseStart(void *ctx, uint32_t offset);
bool SSFFSSimIsBusy(void *ctx);
void SSFFSSimSetEraseBusy(SSFFSSim_t *sim, uint32_t polls);
void SSFFSSimSetSeed(SSFFSSim_t *sim, const uint8_t *seed, size_t seedLen);
void SSFFSSimCutAt(SSFFSSim_t *sim, uint32_t opIndex, SSFFSSimCut_t kind);
void SSFFSSimCutNow(SSFFSSim_t *sim, SSFFSSimCut_t kind);
void SSFFSSimFailAt(SSFFSSim_t *sim, uint32_t opIndex);
void SSFFSSimFailKindAt(SSFFSSim_t *sim, uint32_t opIndex, SSFFSSimFail_t kind);
void SSFFSSimReadFaultAt(SSFFSSim_t *sim, uint32_t offset, uint32_t readIndex,
                         SSFFSSimReadFault_t kind);
bool SSFFSSimReadFaultAdd(SSFFSSim_t *sim, uint32_t offset, uint32_t readIndex,
                          SSFFSSimReadFault_t kind, uint8_t bit);
void SSFFSSimReadOutageAt(SSFFSSim_t *sim, uint32_t readIndex, uint32_t count);
void SSFFSSimDisarm(SSFFSSim_t *sim);
void SSFFSSimPowerOn(SSFFSSim_t *sim);
void SSFFSSimFlipBit(SSFFSSim_t *sim, uint32_t offset, uint8_t bit);
bool SSFFSSimSetUnreadable(SSFFSSim_t *sim, uint32_t offset);
bool SSFFSSimSetBadErase(SSFFSSim_t *sim, uint32_t offset);
bool SSFFSSimSetBadProgram(SSFFSSim_t *sim, uint32_t offset);
bool SSFFSSimSetMarginal(SSFFSSim_t *sim, uint32_t offset, uint8_t bit);
void SSFFSSimSetMarginalHold(SSFFSSim_t *sim, bool isHeld);
void SSFFSSimSetWeak(SSFFSSim_t *sim, uint32_t offset, size_t len);
bool SSFFSSimSetWeakErased(SSFFSSim_t *sim, bool isErased);
void SSFFSSimTrackUnits(SSFFSSim_t *sim, uint8_t *mapOpt, size_t mapSize);
void SSFFSSimGetGeometry(const SSFFSSim_t *sim, uint16_t *sectorCountOut, size_t *sectorSizeOut,
                         size_t *programUnitOut);
void SSFFSSimGetCounters(const SSFFSSim_t *sim, SSFFSSimCounters_t *countersOut);
void SSFFSSimResetCounters(SSFFSSim_t *sim);

/* --------------------------------------------------------------------------------------------- */
/* Unit test                                                                                     */
/* --------------------------------------------------------------------------------------------- */
#if SSF_CONFIG_FSSIM_UNIT_TEST == 1
void SSFFSSimUnitTest(void);
#endif /* SSF_CONFIG_FSSIM_UNIT_TEST */

#ifdef __cplusplus
}
#endif

#endif /* SSFFSSIM_H_INCLUDE */
