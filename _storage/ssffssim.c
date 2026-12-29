/* --------------------------------------------------------------------------------------------- */
/* Small System Framework                                                                        */
/*                                                                                               */
/* ssffssim.c                                                                                    */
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
#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>
#include <string.h>
#include "ssfport.h"
#include "ssf.h"
#include "ssfassert.h"
#include "ssfprng.h"
#include "ssffssim.h"

/* --------------------------------------------------------------------------------------------- */
/* Defines                                                                                       */
/* --------------------------------------------------------------------------------------------- */
#define SSF_FS_SIM_MAGIC (0x4e4f5253ul)    /* 'NORS' */
#define SSF_FS_SIM_SPARSE_SPAN (64u)        /* A sparse cut changes one bit per this many bytes */
#define SSF_FS_SIM_NEARLY_BITS (3u)         /* Most bits a nearly done cut leaves out */
#define SSF_FS_SIM_CUT_UNITS (3u)           /* Most units an unreadable cut marks */

#if SSF_FS_SIM_MAX_MARGINAL > 8
#error SSFFSSim_t marginalHeld holds one bit per marginal bit: at most 8.
#endif

typedef enum
{
    SSF_FS_SIM_OP_NORMAL,
    SSF_FS_SIM_OP_CUT,
    SSF_FS_SIM_OP_FAIL,
    SSF_FS_SIM_OP_FAIL_LATE,
    SSF_FS_SIM_OP_FAIL_SILENT,
    SSF_FS_SIM_OP_FAIL_TORN,
    SSF_FS_SIM_OP_OFF
} SSFFSSimOp_t;

/* --------------------------------------------------------------------------------------------- */
/* Returns the validated simulator behind a port context.                                        */
/* --------------------------------------------------------------------------------------------- */
static SSFFSSim_t *_SSFFSSimFromCtx(void *ctx)
{
    SSFFSSim_t *sim = (SSFFSSim_t *)ctx;

    SSF_REQUIRE(sim != NULL);
    SSF_REQUIRE(sim->magic == SSF_FS_SIM_MAGIC);
    return sim;
}

/* --------------------------------------------------------------------------------------------- */
/* Advances the fault countdowns for one program/erase op and returns how the op behaves.        */
/* --------------------------------------------------------------------------------------------- */
static SSFFSSimOp_t _SSFFSSimNextOp(SSFFSSim_t *sim)
{
    SSFFSSimOp_t op = SSF_FS_SIM_OP_NORMAL;

    SSF_REQUIRE(sim != NULL);

    /* Ops while powered off have no effect and do not advance the countdowns */
    if (sim->isPoweredOff) return SSF_FS_SIM_OP_OFF;

    /* Is a device failure armed? */
    if (sim->isFailArmed)
    {
        /* Yes, does it fire on this op? */
        if (sim->failRemaining == 0)
        {
            sim->isFailArmed = false;
            if (sim->failKind == SSF_FS_SIM_FAIL_LATE) op = SSF_FS_SIM_OP_FAIL_LATE;
            else if (sim->failKind == SSF_FS_SIM_FAIL_SILENT) op = SSF_FS_SIM_OP_FAIL_SILENT;
            else if (sim->failKind == SSF_FS_SIM_FAIL_TORN) op = SSF_FS_SIM_OP_FAIL_TORN;
            else op = SSF_FS_SIM_OP_FAIL;
        }
        else sim->failRemaining--;
    }

    /* Is a power cut armed? */
    if (sim->isCutArmed)
    {
        /* Yes, does it fire on this op? A cut overrides a failure on the same op */
        if (sim->cutRemaining == 0) { sim->isCutArmed = false; op = SSF_FS_SIM_OP_CUT; }
        else sim->cutRemaining--;
    }
    return op;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if a bit of the byte at offset decayed 1 -> 0 since its sector was last erased.  */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFFSSimIsDecayed(const SSFFSSim_t *sim, uint32_t offset)
{
    uint16_t i;

    SSF_REQUIRE((sim != NULL) && (offset < sim->memSize));

    for (i = 0; i < sim->decayedCount; i++) { if (sim->decayed[i] == offset) return true; }
    return false;
}

/* --------------------------------------------------------------------------------------------- */
/* Forgets decayed bytes in len bytes at offset (programmed or erased).                          */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSSimForgetDecayed(SSFFSSim_t *sim, uint32_t offset, size_t len)
{
    uint16_t i;
    uint16_t j;

    SSF_REQUIRE(sim != NULL);
    SSF_REQUIRE(((uint64_t)offset + len) <= sim->memSize);

    for (i = 0, j = 0; i < sim->decayedCount; i++)
    {
        if ((sim->decayed[i] < offset) || ((sim->decayed[i] - offset) >= len))
        { sim->decayed[j] = sim->decayed[i]; j++; }
    }
    sim->decayedCount = j;
}

/* --------------------------------------------------------------------------------------------- */
/* Fills maskOut with len seeded random bytes.                                                   */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSSimRandom(SSFFSSim_t *sim, uint8_t *maskOut, size_t len)
{
    size_t chunk;

    SSF_REQUIRE(sim != NULL);
    SSF_REQUIRE(maskOut != NULL);

    while (len > 0)
    {
        chunk = (len < SSF_PRNG_RANDOM_MAX_SIZE) ? len : SSF_PRNG_RANDOM_MAX_SIZE;
        SSFPRNGGetRandom(&sim->prng, maskOut, chunk);
        maskOut += chunk;
        len -= chunk;
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Returns a seeded random value below limit.                                                    */
/* --------------------------------------------------------------------------------------------- */
static size_t _SSFFSSimRandomBelow(SSFFSSim_t *sim, size_t limit)
{
    uint8_t rnd[4];

    SSF_REQUIRE(sim != NULL);
    SSF_REQUIRE(limit > 0);

    _SSFFSSimRandom(sim, rnd, sizeof(rnd));
    return (size_t)SSF_GETU32LE(rnd) % limit;
}

/* --------------------------------------------------------------------------------------------- */
/* Applies a PREFIX or NEARLY_DONE cut to len bytes at offset: a program of dataOpt, or an erase */
/* if NULL (SIM-1).                                                                              */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSSimCutOrdered(SSFFSSim_t *sim, uint32_t offset, const uint8_t *dataOpt,
                                size_t len, SSFFSSimCut_t kind)
{
    size_t missAt[SSF_FS_SIM_NEARLY_BITS];
    uint8_t missMask[SSF_FS_SIM_NEARLY_BITS];
    uint8_t mask = 0;
    uint8_t change;
    uint8_t *mem;
    size_t landed = len;
    size_t misses = 0;
    size_t at;
    size_t i;
    size_t k;

    SSF_REQUIRE(sim != NULL);
    SSF_REQUIRE(len > 0);
    SSF_REQUIRE((kind == SSF_FS_SIM_CUT_PREFIX) || (kind == SSF_FS_SIM_CUT_NEARLY_DONE));

    mem = &sim->mem[offset];
    if (kind == SSF_FS_SIM_CUT_PREFIX)
    {
        /* The byte at the cut lands in part */
        landed = _SSFFSSimRandomBelow(sim, len);
        _SSFFSSimRandom(sim, &mask, 1);
    }
    else
    {
        /* Pick the bits that do not land: each the next one the op changes, from a seeded place */
        misses = 1u + _SSFFSSimRandomBelow(sim, SSF_FS_SIM_NEARLY_BITS);
        for (i = 0; i < misses; i++)
        {
            missAt[i] = _SSFFSSimRandomBelow(sim, len);
            missMask[i] = (uint8_t)(1u << _SSFFSSimRandomBelow(sim, 8u));
            for (k = 0, change = 0; k < len; k++)
            {
                at = missAt[i];
                change = (dataOpt != NULL) ? (uint8_t)(mem[at] & (uint8_t)~dataOpt[at]) :
                                             (uint8_t)~mem[at];
                if (change != 0) break;
                missAt[i] = (at + 1u) % len;
            }
            /* Does the op change nothing? */
            if (change == 0) return;
            while ((change & missMask[i]) == 0)
            { missMask[i] = (uint8_t)((missMask[i] << 1) | (missMask[i] >> 7)); }
        }
    }
    for (i = 0; i < len; i++)
    {
        /* Is this byte past the cut? */
        if (i > landed) break;
        change = (dataOpt != NULL) ? (uint8_t)(mem[i] & (uint8_t)~dataOpt[i]) : (uint8_t)~mem[i];
        if (i == landed) change &= mask;
        mem[i] ^= change;
    }
    for (i = 0; i < misses; i++)
    {
        /* Back to the old value: 1 before a program, 0 before an erase */
        if (dataOpt != NULL) mem[missAt[i]] |= missMask[i];
        else mem[missAt[i]] &= (uint8_t)~missMask[i];
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if any unit marked unreadable lies in [offset, offset + len).                    */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFFSSimIsUnreadable(const SSFFSSim_t *sim, uint32_t offset, size_t len)
{
    uint16_t i;
    uint32_t start;
    uint32_t end;

    SSF_REQUIRE(sim != NULL);

    /* Widen the range to whole units */
    start = offset - (offset % (uint32_t)sim->programUnit);
    end = (uint32_t)(offset + len);
    for (i = 0; i < sim->unreadableCount; i++)
    {
        if ((sim->unreadable[i] >= start) && (sim->unreadable[i] < end)) return true;
    }
    return false;
}

/* --------------------------------------------------------------------------------------------- */
/* Marks 1 to SSF_FS_SIM_CUT_UNITS seeded units in len bytes at offset unreadable, as a cut on a */
/* part with ECC leaves them. Once SSF_FS_SIM_MAX_UNREADABLE are marked it marks fewer, or none, */
/* and counts each mark it dropped.                                                              */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSSimCutUnits(SSFFSSim_t *sim, uint32_t offset, size_t len)
{
    size_t n;

    SSF_REQUIRE(sim != NULL);
    SSF_REQUIRE(len > 0);

    for (n = 1u + _SSFFSSimRandomBelow(sim, SSF_FS_SIM_CUT_UNITS); n > 0; n--)
    {
        if (SSFFSSimSetUnreadable(sim, offset + (uint32_t)_SSFFSSimRandomBelow(sim, len)) == false)
        { sim->counters.unreadableDropped++; }
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Forgets marginal bits in len bytes at offset, which read stably again: all if erased (dataOpt */
/* NULL), else those dataOpt programs to 0. Programming a 1 does not touch the cell.             */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSSimForgetMarginal(SSFFSSim_t *sim, uint32_t offset, const uint8_t *dataOpt,
                                    size_t len)
{
    uint16_t i;
    uint16_t j;
    uint32_t at;
    uint8_t held = 0;

    SSF_REQUIRE(sim != NULL);

    for (i = 0, j = 0; i < sim->marginalCount; i++)
    {
        at = sim->marginal[i] >> 3;
        /* Is the bit in the range, and erased or programmed to 0? */
        if ((at >= offset) && ((at - offset) < len) &&
            ((dataOpt == NULL) ||
             ((dataOpt[at - offset] & (1u << (sim->marginal[i] & 7u))) == 0))) continue;
        /* No, keep it and its held value */
        sim->marginal[j] = sim->marginal[i];
        held |= (uint8_t)(((sim->marginalHeld >> i) & 1u) << j);
        j++;
    }
    sim->marginalCount = j;
    sim->marginalHeld = held;
}

/* --------------------------------------------------------------------------------------------- */
/* Forgets the weak bits that len bytes of data programmed to 0 at offset, which now read 0.     */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSSimSettleWeak(SSFFSSim_t *sim, uint32_t offset, const uint8_t *data, size_t len)
{
    uint32_t i;
    uint32_t at;

    SSF_REQUIRE((sim != NULL) && (data != NULL));

    for (i = 0; i < sim->weakLen; i++)
    {
        at = sim->weakOffset + i;
        if ((at >= offset) && ((at - offset) < len)) sim->weak[i] &= data[at - offset];
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Returns the marginal bits of the byte at offset as a mask, 0 if none.                         */
/* --------------------------------------------------------------------------------------------- */
static uint8_t _SSFFSSimMarginalMask(const SSFFSSim_t *sim, uint32_t offset)
{
    uint8_t mask = 0;
    uint16_t i;

    SSF_REQUIRE(sim != NULL);

    for (i = 0; i < sim->marginalCount; i++)
    {
        if ((sim->marginal[i] >> 3) == offset) mask |= (uint8_t)(1u << (sim->marginal[i] & 7u));
    }
    return mask;
}

/* --------------------------------------------------------------------------------------------- */
/* Gives each marginal bit in the len bytes read at offset into dataOut a seeded random value,   */
/* or while they are held the value drawn at the last power on.                                  */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSSimReadMarginal(SSFFSSim_t *sim, uint32_t offset, uint8_t *dataOut, size_t len)
{
    uint8_t r;
    uint16_t i;
    uint32_t at;
    uint8_t bit;

    SSF_REQUIRE((sim != NULL) && (dataOut != NULL));

    for (i = 0; i < sim->marginalCount; i++)
    {
        at = sim->marginal[i] >> 3;
        if ((at < offset) || ((at - offset) >= len)) continue;
        bit = (uint8_t)(1u << (sim->marginal[i] & 7u));
        if (sim->isMarginalHeld) r = (uint8_t)(sim->marginalHeld >> i);
        else _SSFFSSimRandom(sim, &r, 1);
        if ((r & 1u) != 0) dataOut[at - offset] |= bit;
        else dataOut[at - offset] &= (uint8_t)~bit;
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if any unit marked for failing programs lies in [offset, offset + len).          */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFFSSimIsBadProgram(const SSFFSSim_t *sim, uint32_t offset, size_t len)
{
    uint8_t i;

    SSF_REQUIRE(sim != NULL);

    for (i = 0; i < sim->badProgramCount; i++)
    {
        if ((sim->badProgram[i] >= offset) && ((sim->badProgram[i] - offset) < len)) return true;
    }
    return false;
}

/* --------------------------------------------------------------------------------------------- */
/* A fault was simulated: forgets the programmed units that read erased. What was programmed     */
/* there was 0xFF, and a module that saw an op or a read fail, or mounts again, may take the     */
/* unit for an erased one and program it. So the record traps a second program of a unit that    */
/* reads erased only in a stretch with no fault.                                                 */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSSimUnitsFault(SSFFSSim_t *sim)
{
    size_t unit;
    size_t k;

    SSF_REQUIRE(sim != NULL);

    for (unit = 0; (sim->unitMap != NULL) && (unit < (sim->memSize / sim->programUnit)); unit++)
    {
        if ((sim->unitMap[unit / 8u] & (1u << (unit % 8u))) == 0) continue;
        for (k = 0; k < sim->programUnit; k++)
        { if (sim->mem[(unit * sim->programUnit) + k] != 0xffu) break; }
        if (k == sim->programUnit) sim->unitMap[unit / 8u] &= (uint8_t)~(1u << (unit % 8u));
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Forgets that the units of the sector at offset were programmed, after an erase, whole         */
/* or cut: a unit a cut erase leaves not reading erased is trapped by its bytes.                 */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSSimUnitsErased(SSFFSSim_t *sim, uint32_t offset)
{
    size_t unit;

    SSF_REQUIRE(sim != NULL);

    if (sim->unitMap == NULL) return;
    for (unit = offset / sim->programUnit;
         unit < ((offset + sim->sectorSize) / sim->programUnit); unit++)
    { sim->unitMap[unit / 8u] &= (uint8_t)~(1u << (unit % 8u)); }
}

/* --------------------------------------------------------------------------------------------- */
/* Sets the sector at offset to 0xFF and clears its unreadable marks and decayed bytes.          */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSSimEraseApply(SSFFSSim_t *sim, uint32_t offset)
{
    uint32_t sector;
    uint16_t i;
    uint16_t j;

    SSF_REQUIRE(sim != NULL);

    sector = (uint32_t)(offset / sim->sectorSize);
    memset(&sim->mem[offset], 0xff, sim->sectorSize);
    for (i = 0, j = 0; i < sim->unreadableCount; i++)
    {
        if ((sim->unreadable[i] / sim->sectorSize) != sector)
        { sim->unreadable[j] = sim->unreadable[i]; j++; }
    }
    sim->unreadableCount = j;
    _SSFFSSimForgetDecayed(sim, offset, sim->sectorSize);
    _SSFFSSimForgetMarginal(sim, offset, NULL, sim->sectorSize);
    if ((sim->weakOffset / sim->sectorSize) == sector) sim->weakLen = 0;
    _SSFFSSimUnitsErased(sim, offset);
}

/* --------------------------------------------------------------------------------------------- */
/* Completes the erase in flight: erases its sector unless it was armed silent.                  */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSSimEraseComplete(SSFFSSim_t *sim)
{
    SSF_REQUIRE(sim != NULL);
    SSF_REQUIRE(sim->isErasing);

    if (sim->isEraseSilent == false) _SSFFSSimEraseApply(sim, sim->busyOffset);
    sim->isErasing = false;
    sim->isEraseSilent = false;
}

/* --------------------------------------------------------------------------------------------- */
/* Applies a cut of kind to an erase of the sector at offset; CLEAN has no effect.               */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSSimEraseTear(SSFFSSim_t *sim, uint32_t offset, SSFFSSimCut_t kind)
{
    uint8_t mask[SSF_PRNG_RANDOM_MAX_SIZE];
    size_t k;

    SSF_REQUIRE(sim != NULL);

    if (kind == SSF_FS_SIM_CUT_CLEAN) return;
    if ((kind == SSF_FS_SIM_CUT_PREFIX) || (kind == SSF_FS_SIM_CUT_NEARLY_DONE))
    { _SSFFSSimCutOrdered(sim, offset, NULL, sim->sectorSize, kind); }
    else if (kind == SSF_FS_SIM_CUT_SPARSE)
    {
        /* Sparse: one bit set to 1 per span, an erase cut early */
        for (k = 0; k < sim->sectorSize; k += SSF_FS_SIM_SPARSE_SPAN)
        {
            _SSFFSSimRandom(sim, mask, 2);
            sim->mem[offset + k + (mask[0] % SSF_MIN((size_t)SSF_FS_SIM_SPARSE_SPAN,
                                                     sim->sectorSize - k))] |=
                (uint8_t)(1u << (mask[1] & 7u));
        }
    }
    else if (kind == SSF_FS_SIM_CUT_CLEARS)
    {
        /* Cut while the part programs the sector before erasing it: seeded 1 bits go to 0. */
        /* A decayed byte it changes holds 0 bits decay did not make: no longer exempt       */
        for (k = 0; k < sim->sectorSize; k++)
        {
            if ((k % sizeof(mask)) == 0) _SSFFSSimRandom(sim, mask, sizeof(mask));
            if ((sim->mem[offset + k] & mask[k % sizeof(mask)]) != sim->mem[offset + k])
            { _SSFFSSimForgetDecayed(sim, (uint32_t)(offset + k), 1); }
            sim->mem[offset + k] &= mask[k % sizeof(mask)];
        }
    }
    else
    {
        /* Torn: set a seeded subset of the sector's 0 bits to 1 */
        for (k = 0; k < sim->sectorSize; k++)
        {
            if ((k % sizeof(mask)) == 0) _SSFFSSimRandom(sim, mask, sizeof(mask));
            sim->mem[offset + k] |= mask[k % sizeof(mask)];
        }
        if (kind == SSF_FS_SIM_CUT_UNREADABLE) _SSFFSSimCutUnits(sim, offset, sim->sectorSize);
    }
    _SSFFSSimUnitsErased(sim, offset);
}

/* --------------------------------------------------------------------------------------------- */
/* The port's wait: finishes an erase in flight before an access, counting the wait.             */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSSimWait(SSFFSSim_t *sim)
{
    SSF_REQUIRE(sim != NULL);

    if (sim->isErasing == false) return;
    _SSFFSSimEraseComplete(sim);
    sim->counters.busyWaits++;
}

/* --------------------------------------------------------------------------------------------- */
/* Initializes a simulated NOR device over mem and erases it to 0xFF.                            */
/* --------------------------------------------------------------------------------------------- */
void SSFFSSimInit(SSFFSSim_t *sim, uint8_t *mem, size_t memSize, uint16_t sectorCount,
                  size_t sectorSize, size_t programUnit, uint32_t *eraseCountsOpt)
{
    uint8_t seed[SSF_PRNG_ENTROPY_SIZE];

    SSF_REQUIRE(sim != NULL);
    SSF_REQUIRE(sim->magic != SSF_FS_SIM_MAGIC);
    SSF_REQUIRE(mem != NULL);
    SSF_REQUIRE(sectorCount > 0);
    SSF_REQUIRE((programUnit == 1u) || (programUnit == 2u) || (programUnit == 4u) ||
                (programUnit == 8u) || (programUnit == 16u));
    SSF_REQUIRE((sectorSize >= programUnit) && ((sectorSize % programUnit) == 0));
    SSF_REQUIRE(sectorSize <= (0xffffffffull / sectorCount));
    SSF_REQUIRE(memSize >= ((size_t)sectorCount * sectorSize));

    memset(sim, 0, sizeof(SSFFSSim_t));
    sim->mem = mem;
    sim->memSize = (size_t)sectorCount * sectorSize;
    sim->sectorCount = sectorCount;
    sim->sectorSize = sectorSize;
    sim->programUnit = programUnit;
    sim->eraseCounts = eraseCountsOpt;
    memset(seed, 0, sizeof(seed));
    SSFPRNGInitContext(&sim->prng, seed, sizeof(seed));
    memset(mem, 0xff, sim->memSize);
    sim->magic = SSF_FS_SIM_MAGIC;
}

/* --------------------------------------------------------------------------------------------- */
/* Deinitializes the simulator; the memory is left as is.                                        */
/* --------------------------------------------------------------------------------------------- */
void SSFFSSimDeInit(SSFFSSim_t *sim)
{
    SSF_REQUIRE(sim != NULL);
    SSF_REQUIRE(sim->magic == SSF_FS_SIM_MAGIC);
    SSF_REQUIRE(sim->isErasing == false);

    SSFPRNGDeInitContext(&sim->prng);
    memset(sim, 0, sizeof(SSFFSSim_t));
}

/* --------------------------------------------------------------------------------------------- */
/* Counts a read of len bytes at offset against every armed read fault it covers. Returns false  */
/* if one of kind FAIL fires; else flipsOut gets the *countOut flips that do. Fired ones are     */
/* disarmed.                                                                                     */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFFSSimReadFaults(SSFFSSim_t *sim, uint32_t offset, size_t len,
                                SSFFSSimReadFaultArm_t *flipsOut, uint8_t *countOut)
{
    SSFFSSimReadFaultArm_t *arm;
    uint8_t i;
    uint8_t j;
    bool isFail = false;

    SSF_REQUIRE((sim != NULL) && (flipsOut != NULL) && (countOut != NULL));

    *countOut = 0;
    if (sim->isReadFaultArmed == false) return true;
    for (i = 0, j = 0; i < sim->readFaultCount; i++)
    {
        arm = &sim->readFault[i];
        /* Does the read cover it, and is this the read that faults? */
        if ((arm->offset >= offset) && ((arm->offset - offset) < len))
        {
            if (arm->remaining == 0)
            {
                /* Yes, it fires and is gone */
                sim->counters.readFaults++;
                if (arm->kind == SSF_FS_SIM_READ_FAULT_FAIL) isFail = true;
                else { flipsOut[*countOut] = *arm; (*countOut)++; }
                continue;
            }
            arm->remaining--;
        }
        sim->readFault[j] = *arm;
        j++;
    }
    sim->readFaultCount = j;
    sim->isReadFaultArmed = (j > 0);
    return (isFail == false);
}

/* --------------------------------------------------------------------------------------------- */
/* Fills the len bytes at dataOut for a read that fails, as a real port may leave other bytes    */
/* there: in turn a pattern, erased bytes and zeros. Returns false, the read's result.           */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFFSSimBadRead(SSFFSSim_t *sim, uint32_t offset, uint8_t *dataOut, size_t len)
{
    size_t i;

    SSF_REQUIRE((sim != NULL) && (dataOut != NULL));

    if (sim->badReadFill == 0)
    { for (i = 0; i < len; i++) dataOut[i] = (uint8_t)(0x5au ^ (uint8_t)(offset + i)); }
    else memset(dataOut, (sim->badReadFill == 1u) ? 0xff : 0x00, len);
    sim->badReadFill = (uint8_t)((sim->badReadFill + 1u) % 3u);
    return false;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if len bytes at offset were copied to dataOut, false if powered off, unreadable, */
/* in a read outage, or an armed read fault of kind FAIL fired.                                  */
/* --------------------------------------------------------------------------------------------- */
bool SSFFSSimRead(void *ctx, uint32_t offset, uint8_t *dataOut, size_t len)
{
    SSFFSSim_t *sim = _SSFFSSimFromCtx(ctx);
    SSFFSSimReadFaultArm_t flips[SSF_FS_SIM_MAX_READ_FAULTS];
    uint8_t flipCount = 0;
    uint8_t i;

    SSF_REQUIRE(dataOut != NULL);
    SSF_REQUIRE(len > 0);
    SSF_REQUIRE((offset < sim->memSize) && (len <= (sim->memSize - offset)));

    if (sim->isPoweredOff) return _SSFFSSimBadRead(sim, offset, dataOut, len);
    _SSFFSSimWait(sim);
    /* Is an outage armed? */
    if (sim->readOutageCount > 0)
    {
        /* Yes, has it begun? */
        if (sim->readOutageStart == 0)
        {
            /* Yes, this read fails */
            sim->readOutageCount--;
            sim->counters.readFaults++;
            _SSFFSSimUnitsFault(sim);
            return _SSFFSSimBadRead(sim, offset, dataOut, len);
        }
        sim->readOutageStart--;
    }
    if (_SSFFSSimIsUnreadable(sim, offset, len) ||
        (_SSFFSSimReadFaults(sim, offset, len, flips, &flipCount) == false))
    {
        _SSFFSSimUnitsFault(sim);
        return _SSFFSSimBadRead(sim, offset, dataOut, len);
    }
    memcpy(dataOut, &sim->mem[offset], len);
    _SSFFSSimReadMarginal(sim, offset, dataOut, len);
    /* A read that may not match the memory is a fault to the unit record */
    if ((flipCount > 0) || (memcmp(dataOut, &sim->mem[offset], len) != 0))
    { _SSFFSSimUnitsFault(sim); }
    for (i = 0; i < flipCount; i++)
    { dataOut[flips[i].offset - offset] ^= (uint8_t)(1u << flips[i].bit); }
    sim->counters.reads++;
    sim->counters.bytesRead += len;
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if data was programmed at offset, false on a simulated cut, failure or power-off.*/
/* Asserts if the range is misaligned, out of range or holds a unit that is not fully erased.    */
/* --------------------------------------------------------------------------------------------- */
bool SSFFSSimProgram(void *ctx, uint32_t offset, const uint8_t *data, size_t len)
{
    SSFFSSim_t *sim = _SSFFSSimFromCtx(ctx);
    uint8_t mask[SSF_PRNG_RANDOM_MAX_SIZE];
    SSFFSSimOp_t op;
    size_t i;
    size_t k;
    bool isFault = false;

    SSF_REQUIRE(data != NULL);
    SSF_REQUIRE(len > 0);
    SSF_REQUIRE(((offset % sim->programUnit) == 0) && ((len % sim->programUnit) == 0));
    SSF_REQUIRE((offset < sim->memSize) && (len <= (sim->memSize - offset)));
    _SSFFSSimWait(sim);
    /* Erased, decayed, or 0 only in marginal bits */
    for (i = 0; i < len; i++)
    {
        SSF_REQUIRE((sim->mem[offset + i] == 0xffu) ||
                    _SSFFSSimIsDecayed(sim, (uint32_t)(offset + i)) ||
                    ((sim->mem[offset + i] | _SSFFSSimMarginalMask(sim, offset + (uint32_t)i)) ==
                     0xffu));
    }

    /* No unit a program has landed in since its erase, whatever the data was */
    for (i = offset / sim->programUnit; (sim->unitMap != NULL) &&
         (i < ((offset + len) / sim->programUnit)); i++)
    { SSF_REQUIRE((sim->unitMap[i / 8u] & (1u << (i % 8u))) == 0); }

    op = _SSFFSSimNextOp(sim);
    /* A unit that fails every program tears this one; a cut, a failure armed for this op, */
    /* or power off wins                                                                   */
    if ((op == SSF_FS_SIM_OP_NORMAL) && _SSFFSSimIsBadProgram(sim, offset, len))
    { op = SSF_FS_SIM_OP_FAIL_TORN; }
    if (op != SSF_FS_SIM_OP_NORMAL) _SSFFSSimUnitsFault(sim);
    switch (op)
    {
    case SSF_FS_SIM_OP_NORMAL:
    case SSF_FS_SIM_OP_FAIL_LATE:
        /* A program only clears bits: a decayed 0 stays 0 */
        for (i = 0; i < len; i++) sim->mem[offset + i] &= data[i];
        _SSFFSSimForgetDecayed(sim, offset, len);
        _SSFFSSimForgetMarginal(sim, offset, data, len);
        _SSFFSSimSettleWeak(sim, offset, data, len);
        break;
    case SSF_FS_SIM_OP_FAIL_TORN:
        /* A seeded subset of the bits the op would clear lands; power stays on */
        for (i = 0; i < len; i++)
        {
            if ((i % sizeof(mask)) == 0) _SSFFSSimRandom(sim, mask, sizeof(mask));
            sim->mem[offset + i] &= (uint8_t)(data[i] | (uint8_t)~mask[i % sizeof(mask)]);
        }
        _SSFFSSimForgetDecayed(sim, offset, len);
        sim->counters.programs++;
        sim->counters.bytesProgrammed += len;
        return false;
    case SSF_FS_SIM_OP_FAIL_SILENT:
        /* Reported programmed, nothing changes */
        break;
    case SSF_FS_SIM_OP_CUT:
        sim->isPoweredOff = true;
        if (sim->cutKind == SSF_FS_SIM_CUT_CLEAN) return false;
        _SSFFSSimForgetDecayed(sim, offset, len);
        if ((sim->cutKind == SSF_FS_SIM_CUT_PREFIX) ||
            (sim->cutKind == SSF_FS_SIM_CUT_NEARLY_DONE))
        { _SSFFSSimCutOrdered(sim, offset, data, len, sim->cutKind); }
        else if (sim->cutKind == SSF_FS_SIM_CUT_SPARSE)
        {
            /* Sparse: at most one bit the op would clear per span, an op cut early */
            for (i = 0; i < len; i += SSF_FS_SIM_SPARSE_SPAN)
            {
                _SSFFSSimRandom(sim, mask, 2);
                k = i + (mask[0] % SSF_MIN((size_t)SSF_FS_SIM_SPARSE_SPAN, len - i));
                sim->mem[offset + k] &= (uint8_t)(data[k] | (uint8_t)~(1u << (mask[1] & 7u)));
            }
        }
        else
        {
            /* Torn: clear a seeded subset of the bits the op would clear */
            for (i = 0; i < len; i++)
            {
                if ((i % sizeof(mask)) == 0) _SSFFSSimRandom(sim, mask, sizeof(mask));
                sim->mem[offset + i] &= (uint8_t)(data[i] | (uint8_t)~mask[i % sizeof(mask)]);
            }
            if (sim->cutKind == SSF_FS_SIM_CUT_UNREADABLE) _SSFFSSimCutUnits(sim, offset, len);
        }
        sim->counters.programs++;
        sim->counters.bytesProgrammed += len;
        return false;
    default:
        return false;
    }
    /* Reported programmed and reading as written: its units take no other program before an */
    /* erase. One reported failed, or that a read-back shows did not land, may be programmed */
    /* again where it reads erased                                                           */
    for (i = offset / sim->programUnit; (sim->unitMap != NULL) &&
         (op != SSF_FS_SIM_OP_FAIL_LATE) && (i < ((offset + len) / sim->programUnit)); i++)
    {
        if (memcmp(&sim->mem[i * sim->programUnit], &data[(i * sim->programUnit) - offset],
                   sim->programUnit) == 0)
        { sim->unitMap[i / 8u] |= (uint8_t)(1u << (i % 8u)); }
        else isFault = true;
    }
    if (isFault) _SSFFSSimUnitsFault(sim);
    sim->counters.programs++;
    sim->counters.bytesProgrammed += len;
    return (op != SSF_FS_SIM_OP_FAIL_LATE);
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if the erase of the sector at offset started; false on a cut, failure or off.    */
/* --------------------------------------------------------------------------------------------- */
bool SSFFSSimEraseStart(void *ctx, uint32_t offset)
{
    SSFFSSim_t *sim = _SSFFSSimFromCtx(ctx);
    SSFFSSimOp_t op;
    uint32_t sector;

    SSF_REQUIRE(offset < sim->memSize);
    SSF_REQUIRE((offset % sim->sectorSize) == 0);
    sector = (uint32_t)(offset / sim->sectorSize);

    _SSFFSSimWait(sim);
    op = _SSFFSSimNextOp(sim);
    /* A sector that never erases fails with no effect; a cut, a failure armed for this op, */
    /* or power off wins                                                                    */
    if ((sector < SSF_FS_SIM_MAX_BAD_ERASE) &&
        ((sim->badErase[sector / 8u] & (1u << (sector % 8u))) != 0) &&
        (op == SSF_FS_SIM_OP_NORMAL))
    { op = SSF_FS_SIM_OP_FAIL; }
    if (op != SSF_FS_SIM_OP_NORMAL) _SSFFSSimUnitsFault(sim);
    switch (op)
    {
    case SSF_FS_SIM_OP_NORMAL:
    case SSF_FS_SIM_OP_FAIL_SILENT:
        /* Busy polls left: the erase stays in flight and memory changes at completion; */
        /* a silent erase changes nothing, at once or at completion                     */
        if (sim->eraseBusy == 0)
        { if (op == SSF_FS_SIM_OP_NORMAL) _SSFFSSimEraseApply(sim, offset); }
        else
        {
            sim->isErasing = true;
            sim->isEraseSilent = (op == SSF_FS_SIM_OP_FAIL_SILENT);
            sim->busyOffset = offset;
            sim->busyRemaining = sim->eraseBusy;
        }
        break;
    case SSF_FS_SIM_OP_FAIL_LATE:
        /* Erased at once, then reported failed */
        _SSFFSSimEraseApply(sim, offset);
        break;
    case SSF_FS_SIM_OP_FAIL_TORN:
        /* Erased in part, then reported failed; power stays on */
        _SSFFSSimEraseTear(sim, offset, SSF_FS_SIM_CUT_TORN);
        sim->counters.erases++;
        if (sim->eraseCounts != NULL) sim->eraseCounts[sector]++;
        return false;
    case SSF_FS_SIM_OP_CUT:
        sim->isPoweredOff = true;
        if (sim->cutKind == SSF_FS_SIM_CUT_CLEAN) return false;
        _SSFFSSimEraseTear(sim, offset, sim->cutKind);
        sim->counters.erases++;
        if (sim->eraseCounts != NULL) sim->eraseCounts[sector]++;
        return false;
    default:
        return false;
    }
    sim->counters.erases++;
    if (sim->eraseCounts != NULL) sim->eraseCounts[sector]++;
    return (op != SSF_FS_SIM_OP_FAIL_LATE);
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true while an erase is in flight; the poll after the last busy one finishes it.       */
/* --------------------------------------------------------------------------------------------- */
bool SSFFSSimIsBusy(void *ctx)
{
    SSFFSSim_t *sim = _SSFFSSimFromCtx(ctx);

    if (sim->isErasing == false) return false;
    if (sim->busyRemaining > 0)
    {
        sim->busyRemaining--;
        sim->counters.busyPolls++;
        return true;
    }
    _SSFFSSimEraseComplete(sim);
    return false;
}

/* --------------------------------------------------------------------------------------------- */
/* Sets the busy polls each later erase start leaves in flight; 0 erases at once (the default).  */
/* --------------------------------------------------------------------------------------------- */
void SSFFSSimSetEraseBusy(SSFFSSim_t *sim, uint32_t polls)
{
    SSF_REQUIRE(sim != NULL);
    SSF_REQUIRE(sim->magic == SSF_FS_SIM_MAGIC);

    sim->eraseBusy = polls;
}

/* --------------------------------------------------------------------------------------------- */
/* Reseeds the generator of torn-op bit patterns.                                                */
/* --------------------------------------------------------------------------------------------- */
void SSFFSSimSetSeed(SSFFSSim_t *sim, const uint8_t *seed, size_t seedLen)
{
    SSF_REQUIRE(sim != NULL);
    SSF_REQUIRE(sim->magic == SSF_FS_SIM_MAGIC);
    SSF_REQUIRE(seed != NULL);
    SSF_REQUIRE(seedLen == SSF_PRNG_ENTROPY_SIZE);

    SSFPRNGDeInitContext(&sim->prng);
    SSFPRNGInitContext(&sim->prng, seed, seedLen);
}

/* --------------------------------------------------------------------------------------------- */
/* Arms a power cut at the opIndex-th program/erase op from now (0 = next op).                   */
/* --------------------------------------------------------------------------------------------- */
void SSFFSSimCutAt(SSFFSSim_t *sim, uint32_t opIndex, SSFFSSimCut_t kind)
{
    SSF_REQUIRE(sim != NULL);
    SSF_REQUIRE(sim->magic == SSF_FS_SIM_MAGIC);
    SSF_REQUIRE((kind > SSF_FS_SIM_CUT_MIN) && (kind < SSF_FS_SIM_CUT_MAX));

    sim->cutRemaining = opIndex;
    sim->cutKind = kind;
    sim->isCutArmed = true;
}

/* --------------------------------------------------------------------------------------------- */
/* Cuts power now, between ops; an erase in flight is cut as kind.                               */
/* --------------------------------------------------------------------------------------------- */
void SSFFSSimCutNow(SSFFSSim_t *sim, SSFFSSimCut_t kind)
{
    SSF_REQUIRE(sim != NULL);
    SSF_REQUIRE(sim->magic == SSF_FS_SIM_MAGIC);
    SSF_REQUIRE((kind > SSF_FS_SIM_CUT_MIN) && (kind < SSF_FS_SIM_CUT_MAX));

    if (sim->isErasing)
    {
        /* A silent erase never erased: the cut leaves its sector as it was */
        if (sim->isEraseSilent == false) _SSFFSSimEraseTear(sim, sim->busyOffset, kind);
        sim->isErasing = false;
        sim->isEraseSilent = false;
    }
    sim->isPoweredOff = true;
}

/* --------------------------------------------------------------------------------------------- */
/* Arms a device failure at the opIndex-th program/erase op from now (0 = next op).              */
/* --------------------------------------------------------------------------------------------- */
void SSFFSSimFailAt(SSFFSSim_t *sim, uint32_t opIndex)
{
    SSF_REQUIRE(sim != NULL);

    SSFFSSimFailKindAt(sim, opIndex, SSF_FS_SIM_FAIL_CLEAN);
}

/* --------------------------------------------------------------------------------------------- */
/* Arms a device failure of kind at the opIndex-th program/erase op from now (0 = next op);      */
/* replaces any armed failure.                                                                   */
/* --------------------------------------------------------------------------------------------- */
void SSFFSSimFailKindAt(SSFFSSim_t *sim, uint32_t opIndex, SSFFSSimFail_t kind)
{
    SSF_REQUIRE(sim != NULL);
    SSF_REQUIRE(sim->magic == SSF_FS_SIM_MAGIC);
    SSF_REQUIRE((kind > SSF_FS_SIM_FAIL_MIN) && (kind < SSF_FS_SIM_FAIL_MAX));

    sim->failRemaining = opIndex;
    sim->failKind = kind;
    sim->isFailArmed = true;
}

/* --------------------------------------------------------------------------------------------- */
/* Arms a read fault of kind at the readIndex-th read from now that covers offset (0 = next);    */
/* replaces all armed ones; a FLIP inverts bit 0. Reads that fail anyway do not count.           */
/* --------------------------------------------------------------------------------------------- */
void SSFFSSimReadFaultAt(SSFFSSim_t *sim, uint32_t offset, uint32_t readIndex,
                         SSFFSSimReadFault_t kind)
{
    SSF_REQUIRE(sim != NULL);
    SSF_REQUIRE(sim->magic == SSF_FS_SIM_MAGIC);
    SSF_REQUIRE(offset < sim->memSize);
    SSF_REQUIRE((kind > SSF_FS_SIM_READ_FAULT_MIN) && (kind < SSF_FS_SIM_READ_FAULT_MAX));

    sim->isReadFaultArmed = false;
    (void)SSFFSSimReadFaultAdd(sim, offset, readIndex, kind, 0);
}

/* --------------------------------------------------------------------------------------------- */
/* Arms one more read fault, as SSFFSSimReadFaultAt() does but beside those armed; a FLIP        */
/* inverts bit. Returns false if SSF_FS_SIM_MAX_READ_FAULTS are already armed.                   */
/* --------------------------------------------------------------------------------------------- */
bool SSFFSSimReadFaultAdd(SSFFSSim_t *sim, uint32_t offset, uint32_t readIndex,
                          SSFFSSimReadFault_t kind, uint8_t bit)
{
    SSFFSSimReadFaultArm_t *arm;

    SSF_REQUIRE(sim != NULL);
    SSF_REQUIRE(sim->magic == SSF_FS_SIM_MAGIC);
    SSF_REQUIRE(offset < sim->memSize);
    SSF_REQUIRE((kind > SSF_FS_SIM_READ_FAULT_MIN) && (kind < SSF_FS_SIM_READ_FAULT_MAX));
    SSF_REQUIRE(bit < 8u);

    if (sim->isReadFaultArmed == false) sim->readFaultCount = 0;
    if (sim->readFaultCount >= SSF_FS_SIM_MAX_READ_FAULTS) return false;
    arm = &sim->readFault[sim->readFaultCount];
    arm->offset = offset;
    arm->remaining = readIndex;
    arm->kind = kind;
    arm->bit = bit;
    sim->readFaultCount++;
    sim->isReadFaultArmed = true;
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Makes count reads fail, wherever they read, after readIndex more: a flash that stops          */
/* answering for a while. A count of 0 ends an outage; any replaces the one armed.               */
/* --------------------------------------------------------------------------------------------- */
void SSFFSSimReadOutageAt(SSFFSSim_t *sim, uint32_t readIndex, uint32_t count)
{
    SSF_REQUIRE(sim != NULL);
    SSF_REQUIRE(sim->magic == SSF_FS_SIM_MAGIC);

    sim->readOutageStart = readIndex;
    sim->readOutageCount = count;
}

/* --------------------------------------------------------------------------------------------- */
/* Ends every armed cut, failure, read fault and read outage: none of them fires. The device's   */
/* contents, power state, erase in flight, bad sectors and units, and unreadable, decayed and    */
/* marginal marks stay.                                                                          */
/* --------------------------------------------------------------------------------------------- */
void SSFFSSimDisarm(SSFFSSim_t *sim)
{
    SSF_REQUIRE(sim != NULL);
    SSF_REQUIRE(sim->magic == SSF_FS_SIM_MAGIC);

    sim->isCutArmed = false;
    sim->isFailArmed = false;
    sim->isReadFaultArmed = false;
    sim->readOutageCount = 0;
}

/* --------------------------------------------------------------------------------------------- */
/* Restores power after a cut; device contents are kept.                                         */
/* --------------------------------------------------------------------------------------------- */
void SSFFSSimPowerOn(SSFFSSim_t *sim)
{
    SSF_REQUIRE(sim != NULL);
    SSF_REQUIRE(sim->magic == SSF_FS_SIM_MAGIC);

    sim->isPoweredOff = false;
    _SSFFSSimUnitsFault(sim);
    /* Held marginal bits take new values for this power cycle */
    if (sim->isMarginalHeld) _SSFFSSimRandom(sim, &sim->marginalHeld, 1);
}

/* --------------------------------------------------------------------------------------------- */
/* Inverts one bit of the device, simulating decay.                                              */
/* --------------------------------------------------------------------------------------------- */
void SSFFSSimFlipBit(SSFFSSim_t *sim, uint32_t offset, uint8_t bit)
{
    SSF_REQUIRE(sim != NULL);
    SSF_REQUIRE(sim->magic == SSF_FS_SIM_MAGIC);
    SSF_REQUIRE(offset < sim->memSize);
    SSF_REQUIRE(bit < 8u);

    /* A 1 -> 0 flip of a byte that holds 0xFF is remembered so a later program may land on  */
    /* it; one of a byte that holds anything else is not, and exempts nothing. A byte that   */
    /* holds 0xFF because 0xFF was programmed is exempt too: only the unit map tells it from */
    /* an erased one                                                                         */
    if ((sim->mem[offset] == 0xffu) && (_SSFFSSimIsDecayed(sim, offset) == false))
    {
        SSF_REQUIRE(sim->decayedCount < SSF_FS_SIM_MAX_DECAYED);
        sim->decayed[sim->decayedCount] = offset;
        sim->decayedCount++;
    }
    sim->mem[offset] ^= (uint8_t)(1u << bit);
    _SSFFSSimUnitsFault(sim);
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if the unit holding offset now fails reads until its sector is erased, false if  */
/* SSF_FS_SIM_MAX_UNREADABLE units are already marked.                                           */
/* --------------------------------------------------------------------------------------------- */
bool SSFFSSimSetUnreadable(SSFFSSim_t *sim, uint32_t offset)
{
    uint32_t unit;

    SSF_REQUIRE(sim != NULL);
    SSF_REQUIRE(sim->magic == SSF_FS_SIM_MAGIC);
    SSF_REQUIRE(offset < sim->memSize);

    unit = offset - (offset % (uint32_t)sim->programUnit);
    if (_SSFFSSimIsUnreadable(sim, unit, sim->programUnit)) return true;
    if (sim->unreadableCount >= SSF_FS_SIM_MAX_UNREADABLE) return false;
    sim->unreadable[sim->unreadableCount] = unit;
    sim->unreadableCount++;
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Makes every erase of the sector that holds offset fail for good with no effect, as in a worn  */
/* out sector; false if the sector is not one of the first SSF_FS_SIM_MAX_BAD_ERASE.             */
/* --------------------------------------------------------------------------------------------- */
bool SSFFSSimSetBadErase(SSFFSSim_t *sim, uint32_t offset)
{
    uint32_t sector;

    SSF_REQUIRE(sim != NULL);
    SSF_REQUIRE(sim->magic == SSF_FS_SIM_MAGIC);
    SSF_REQUIRE(offset < sim->memSize);

    sector = (uint32_t)(offset / sim->sectorSize);
    if (sector >= SSF_FS_SIM_MAX_BAD_ERASE) return false;
    sim->badErase[sector / 8u] |= (uint8_t)(1u << (sector % 8u));
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if the bit now reads a seeded random value on every read until a program of a 0  */
/* there or an erase of its sector, false if SSF_FS_SIM_MAX_MARGINAL bits are already marked.    */
/* --------------------------------------------------------------------------------------------- */
bool SSFFSSimSetMarginal(SSFFSSim_t *sim, uint32_t offset, uint8_t bit)
{
    uint32_t key;
    uint16_t i;
    uint8_t r;

    SSF_REQUIRE(sim != NULL);
    SSF_REQUIRE(sim->magic == SSF_FS_SIM_MAGIC);
    SSF_REQUIRE(offset < sim->memSize);
    SSF_REQUIRE(offset < (UINT32_MAX >> 3));
    SSF_REQUIRE(bit < 8u);

    key = (offset << 3) | bit;
    for (i = 0; i < sim->marginalCount; i++) { if (sim->marginal[i] == key) return true; }
    if (sim->marginalCount >= SSF_FS_SIM_MAX_MARGINAL) return false;
    sim->marginal[sim->marginalCount] = key;
    /* While held it takes a seeded value of its own */
    _SSFFSSimRandom(sim, &r, 1);
    sim->marginalHeld = (uint8_t)((sim->marginalHeld & ~(1u << sim->marginalCount)) |
                                  ((r & 1u) << sim->marginalCount));
    sim->marginalCount++;
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Makes every programmed bit of the len bytes at offset, all in one sector, weak as one group,  */
/* and read erased: a cut can leave the end of a program so. Replaces the group before, whose    */
/* bits stay as they read.                                                                       */
/* --------------------------------------------------------------------------------------------- */
void SSFFSSimSetWeak(SSFFSSim_t *sim, uint32_t offset, size_t len)
{
    size_t i;

    SSF_REQUIRE(sim != NULL);
    SSF_REQUIRE(sim->magic == SSF_FS_SIM_MAGIC);
    SSF_REQUIRE((len > 0) && (len <= SSF_FS_SIM_MAX_WEAK));
    SSF_REQUIRE((offset < sim->memSize) && (len <= (sim->memSize - offset)));
    SSF_REQUIRE((offset / sim->sectorSize) == ((offset + len - 1u) / sim->sectorSize));

    sim->weakOffset = offset;
    sim->weakLen = (uint32_t)len;
    for (i = 0; i < len; i++) sim->weak[i] = (uint8_t)~sim->mem[offset + i];
    (void)SSFFSSimSetWeakErased(sim, true);
}

/* --------------------------------------------------------------------------------------------- */
/* Makes the weak group read erased or programmed from now on. Returns false if none is left: its */
/* sector was erased, or programs settled each bit.                                              */
/* --------------------------------------------------------------------------------------------- */
bool SSFFSSimSetWeakErased(SSFFSSim_t *sim, bool isErased)
{
    uint32_t i;
    uint8_t left = 0;

    SSF_REQUIRE(sim != NULL);
    SSF_REQUIRE(sim->magic == SSF_FS_SIM_MAGIC);

    for (i = 0; i < sim->weakLen; i++)
    {
        left |= sim->weak[i];
        if (isErased) sim->mem[sim->weakOffset + i] |= sim->weak[i];
        else sim->mem[sim->weakOffset + i] &= (uint8_t)~sim->weak[i];
    }
    /* A unit that now reads erased may be taken for an erased one */
    _SSFFSSimUnitsFault(sim);
    return (left != 0);
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if every program that touches the unit holding offset now fails for good with    */
/* part of its bits landed, as on a worn or stuck cell (erases do not mend it); false if         */
/* SSF_FS_SIM_MAX_BAD_PROGRAM units are already marked.                                          */
/* --------------------------------------------------------------------------------------------- */
bool SSFFSSimSetBadProgram(SSFFSSim_t *sim, uint32_t offset)
{
    uint32_t unit;

    SSF_REQUIRE(sim != NULL);
    SSF_REQUIRE(sim->magic == SSF_FS_SIM_MAGIC);
    SSF_REQUIRE(offset < sim->memSize);

    unit = offset - (offset % (uint32_t)sim->programUnit);
    if (_SSFFSSimIsBadProgram(sim, unit, sim->programUnit)) return true;
    if (sim->badProgramCount >= SSF_FS_SIM_MAX_BAD_PROGRAM) return false;
    sim->badProgram[sim->badProgramCount] = unit;
    sim->badProgramCount++;
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* With isHeld each marginal bit reads one seeded value, drawn now and again at every            */
/* SSFFSSimPowerOn(), as a weak cell that reads one way for a whole power cycle; without (the    */
/* default) every read draws again.                                                              */
/* --------------------------------------------------------------------------------------------- */
void SSFFSSimSetMarginalHold(SSFFSSim_t *sim, bool isHeld)
{
    SSF_REQUIRE(sim != NULL);
    SSF_REQUIRE(sim->magic == SSF_FS_SIM_MAGIC);

    sim->isMarginalHeld = isHeld;
    if (isHeld) _SSFFSSimRandom(sim, &sim->marginalHeld, 1);
}

/* --------------------------------------------------------------------------------------------- */
/* Traps, from now on, a program of a unit that a program has landed in since its sector's       */
/* erase: mapOpt, of mapSize bytes, holds one bit per unit and is zeroed. NULL stops it. A       */
/* unit whose program left it reading erased counts too, until the next simulated fault of any   */
/* kind or power-on: after one a module may take such a unit for an erased one. Not for a test   */
/* that writes the device memory itself: the map does not see that.                              */
/* --------------------------------------------------------------------------------------------- */
void SSFFSSimTrackUnits(SSFFSSim_t *sim, uint8_t *mapOpt, size_t mapSize)
{
    SSF_REQUIRE(sim != NULL);
    SSF_REQUIRE(sim->magic == SSF_FS_SIM_MAGIC);
    SSF_REQUIRE((mapOpt == NULL) ||
                (mapSize >= (((sim->memSize / sim->programUnit) + 7u) / 8u)));

    if (mapOpt != NULL) memset(mapOpt, 0, mapSize);
    sim->unitMap = mapOpt;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns the instance's geometry, so a port user can check it matches its build.               */
/* --------------------------------------------------------------------------------------------- */
void SSFFSSimGetGeometry(const SSFFSSim_t *sim, uint16_t *sectorCountOut, size_t *sectorSizeOut,
                         size_t *programUnitOut)
{
    SSF_REQUIRE(sim != NULL);
    SSF_REQUIRE(sim->magic == SSF_FS_SIM_MAGIC);
    SSF_REQUIRE(sectorCountOut != NULL);
    SSF_REQUIRE(sectorSizeOut != NULL);
    SSF_REQUIRE(programUnitOut != NULL);

    *sectorCountOut = sim->sectorCount;
    *sectorSizeOut = sim->sectorSize;
    *programUnitOut = sim->programUnit;
}

/* --------------------------------------------------------------------------------------------- */
/* Copies the op counters to countersOut.                                                        */
/* --------------------------------------------------------------------------------------------- */
void SSFFSSimGetCounters(const SSFFSSim_t *sim, SSFFSSimCounters_t *countersOut)
{
    SSF_REQUIRE(sim != NULL);
    SSF_REQUIRE(sim->magic == SSF_FS_SIM_MAGIC);
    SSF_REQUIRE(countersOut != NULL);

    memcpy(countersOut, &sim->counters, sizeof(SSFFSSimCounters_t));
}

/* --------------------------------------------------------------------------------------------- */
/* Zeroes the op counters; per-sector erase counts are kept.                                     */
/* --------------------------------------------------------------------------------------------- */
void SSFFSSimResetCounters(SSFFSSim_t *sim)
{
    SSF_REQUIRE(sim != NULL);
    SSF_REQUIRE(sim->magic == SSF_FS_SIM_MAGIC);

    memset(&sim->counters, 0, sizeof(SSFFSSimCounters_t));
}
