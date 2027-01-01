/* --------------------------------------------------------------------------------------------- */
/* Small System Framework                                                                        */
/*                                                                                               */
/* ssffssim_ut.c                                                                                 */
/* Provides unit test for the strict NOR flash simulator.                                        */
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
#include <string.h>
#include "ssfport.h"
#include "ssf.h"
#include "ssfassert.h"
#include "ssfprng.h"
#include "ssffssim.h"

#if SSF_CONFIG_FSSIM_UNIT_TEST == 1

/* --------------------------------------------------------------------------------------------- */
/* Defines                                                                                       */
/* --------------------------------------------------------------------------------------------- */
#define SSF_FS_SIM_UT_SECTORS     (4u)
#define SSF_FS_SIM_UT_SECTOR_SIZE (512u)
#define SSF_FS_SIM_UT_MEM_SIZE    (SSF_FS_SIM_UT_SECTORS * SSF_FS_SIM_UT_SECTOR_SIZE)

/* A device whose first sector holds SSF_FS_SIM_MAX_UNREADABLE units, at most 255 of 16 bytes */
#define SSF_FS_SIM_UT_BIG_SECTORS (3u)
#define SSF_FS_SIM_UT_BIG_SECTOR  (4096u)

/* Small sectors that no span of a sparse cut, nor the pattern of a torn one, fits a whole */
/* number of times                                                                         */
#define SSF_FS_SIM_UT_ODD_SECTORS (3u)
#define SSF_FS_SIM_UT_ODD_SECTOR  (112u)
#define SSF_FS_SIM_UT_ODD_SEEDS   (32u)

/* The hash of what the cuts and torn failures of _SSFFSSimUTSeeded() leave: every host gives it */
#define SSF_FS_SIM_UT_SEEDED_HASH (0x85a9f3c5ul)

/* --------------------------------------------------------------------------------------------- */
/* Unit test data                                                                                */
/* --------------------------------------------------------------------------------------------- */
static uint8_t _ssfFSSimUTMem[SSF_FS_SIM_UT_MEM_SIZE];
static uint32_t _ssfFSSimUTEraseCounts[SSF_FS_SIM_UT_SECTORS];
static uint8_t _ssfFSSimUTBigMem[SSF_FS_SIM_UT_BIG_SECTORS * SSF_FS_SIM_UT_BIG_SECTOR];

/* --------------------------------------------------------------------------------------------- */
/* Returns the number of 1 bits in len bytes at buf.                                             */
/* --------------------------------------------------------------------------------------------- */
static uint32_t _SSFFSSimUTBits(const uint8_t *buf, size_t len)
{
    uint32_t count = 0;
    size_t i;
    uint8_t b;

    for (i = 0; i < len; i++)
    {
        for (b = buf[i]; b != 0; b &= (uint8_t)(b - 1u)) count++;
    }
    return count;
}

/* --------------------------------------------------------------------------------------------- */
/* Returns true if len bytes at buf all equal val.                                               */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFFSSimUTAllEqual(const uint8_t *buf, size_t len, uint8_t val)
{
    size_t i;

    for (i = 0; i < len; i++) { if (buf[i] != val) return false; }
    return true;
}

/* --------------------------------------------------------------------------------------------- */
/* Initializes sim over the unit test memory with the given program unit.                        */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSSimUTInit(SSFFSSim_t *sim, size_t programUnit)
{
    memset(sim, 0, sizeof(SSFFSSim_t));
    memset(_ssfFSSimUTMem, 0x5a, sizeof(_ssfFSSimUTMem));
    memset(_ssfFSSimUTEraseCounts, 0, sizeof(_ssfFSSimUTEraseCounts));
    SSFFSSimInit(sim, _ssfFSSimUTMem, sizeof(_ssfFSSimUTMem), SSF_FS_SIM_UT_SECTORS,
                 SSF_FS_SIM_UT_SECTOR_SIZE, programUnit, _ssfFSSimUTEraseCounts);
}

/* --------------------------------------------------------------------------------------------- */
/* Initializes sim over the device of large sectors.                                             */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSSimUTInitBig(SSFFSSim_t *sim, size_t programUnit)
{
    memset(sim, 0, sizeof(SSFFSSim_t));
    SSFFSSimInit(sim, _ssfFSSimUTBigMem, sizeof(_ssfFSSimUTBigMem), SSF_FS_SIM_UT_BIG_SECTORS,
                 SSF_FS_SIM_UT_BIG_SECTOR, programUnit, NULL);
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests the argument contracts of SSFFSSimInit() and SSFFSSimDeInit().                     */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSSimUTInitDBC(void)
{
    SSFFSSim_t sim;
    SSFFSSimCounters_t counters;

    memset(&sim, 0, sizeof(sim));
    SSF_ASSERT_TEST(SSFFSSimInit(NULL, _ssfFSSimUTMem, SSF_FS_SIM_UT_MEM_SIZE,
                                 SSF_FS_SIM_UT_SECTORS, SSF_FS_SIM_UT_SECTOR_SIZE, 1, NULL));
    SSF_ASSERT_TEST(SSFFSSimInit(&sim, NULL, SSF_FS_SIM_UT_MEM_SIZE,
                                 SSF_FS_SIM_UT_SECTORS, SSF_FS_SIM_UT_SECTOR_SIZE, 1, NULL));
    SSF_ASSERT_TEST(SSFFSSimInit(&sim, _ssfFSSimUTMem, SSF_FS_SIM_UT_MEM_SIZE - 1u,
                                 SSF_FS_SIM_UT_SECTORS, SSF_FS_SIM_UT_SECTOR_SIZE, 1, NULL));
    SSF_ASSERT_TEST(SSFFSSimInit(&sim, _ssfFSSimUTMem, 0, 0, SSF_FS_SIM_UT_SECTOR_SIZE, 1,
                                 NULL));
    SSF_ASSERT_TEST(SSFFSSimInit(&sim, _ssfFSSimUTMem, SSF_FS_SIM_UT_MEM_SIZE,
                                 SSF_FS_SIM_UT_SECTORS, SSF_FS_SIM_UT_SECTOR_SIZE, 0, NULL));
    SSF_ASSERT_TEST(SSFFSSimInit(&sim, _ssfFSSimUTMem, SSF_FS_SIM_UT_MEM_SIZE,
                                 SSF_FS_SIM_UT_SECTORS, SSF_FS_SIM_UT_SECTOR_SIZE, 3, NULL));
    SSF_ASSERT_TEST(SSFFSSimInit(&sim, _ssfFSSimUTMem, SSF_FS_SIM_UT_MEM_SIZE,
                                 SSF_FS_SIM_UT_SECTORS, SSF_FS_SIM_UT_SECTOR_SIZE, 32, NULL));
    SSF_ASSERT_TEST(SSFFSSimInit(&sim, _ssfFSSimUTMem, SSF_FS_SIM_UT_SECTORS * 24u,
                                 SSF_FS_SIM_UT_SECTORS, 24u, 16, NULL));

    /* Init erases memory and clears counters; double init asserts; DeInit allows reinit */
    _SSFFSSimUTInit(&sim, 1);
    {
        uint16_t sc;
        size_t ss;
        size_t pu;

        SSFFSSimGetGeometry(&sim, &sc, &ss, &pu);
        SSF_ASSERT((sc == SSF_FS_SIM_UT_SECTORS) && (ss == SSF_FS_SIM_UT_SECTOR_SIZE));
        SSF_ASSERT(pu == 1);
        SSF_ASSERT_TEST(SSFFSSimGetGeometry(&sim, NULL, &ss, &pu));
        SSF_ASSERT_TEST(SSFFSSimGetGeometry(&sim, &sc, NULL, &pu));
        SSF_ASSERT_TEST(SSFFSSimGetGeometry(&sim, &sc, &ss, NULL));
        SSF_ASSERT_TEST(SSFFSSimGetGeometry(NULL, &sc, &ss, &pu));
    }
    SSF_ASSERT(_SSFFSSimUTAllEqual(_ssfFSSimUTMem, sizeof(_ssfFSSimUTMem), 0xffu));
    SSFFSSimGetCounters(&sim, &counters);
    SSF_ASSERT((counters.reads == 0) && (counters.programs == 0) && (counters.erases == 0));
    SSF_ASSERT((counters.bytesRead == 0) && (counters.bytesProgrammed == 0));
    SSF_ASSERT_TEST(SSFFSSimInit(&sim, _ssfFSSimUTMem, SSF_FS_SIM_UT_MEM_SIZE,
                                 SSF_FS_SIM_UT_SECTORS, SSF_FS_SIM_UT_SECTOR_SIZE, 1, NULL));
    SSFFSSimDeInit(&sim);
    SSF_ASSERT_TEST(SSFFSSimDeInit(&sim));
    SSF_ASSERT_TEST(SSFFSSimDeInit(NULL));
    SSF_ASSERT_TEST(SSFFSSimGetCounters(&sim, &counters));
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests NOR semantics and rule enforcement for one program unit size.                      */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSSimUTRules(size_t pu)
{
    SSFFSSim_t sim;
    SSFFSSimCounters_t counters;
    uint8_t data[64];
    uint8_t buf[64];
    size_t i;

    _SSFFSSimUTInit(&sim, pu);
    for (i = 0; i < sizeof(data); i++) data[i] = (uint8_t)(i * 37u);

    /* Program then read back, read is not alignment restricted */
    SSF_ASSERT(SSFFSSimProgram(&sim, (uint32_t)pu, data, 32));
    SSF_ASSERT(SSFFSSimRead(&sim, (uint32_t)pu, buf, 32));
    SSF_ASSERT(memcmp(buf, data, 32) == 0);
    SSF_ASSERT(SSFFSSimRead(&sim, (uint32_t)pu + 1u, buf, 3));
    SSF_ASSERT(memcmp(buf, &data[1], 3) == 0);
    SSF_ASSERT(_SSFFSSimUTAllEqual(_ssfFSSimUTMem, pu, 0xffu));

    /* A unit may be programmed only when fully erased */
    SSF_ASSERT_TEST(SSFFSSimProgram(&sim, (uint32_t)pu, data, pu));
    SSF_ASSERT_TEST(SSFFSSimProgram(&sim, 0, data, 2u * pu));

    /* Alignment, length and range */
    if (pu > 1u)
    {
        SSF_ASSERT_TEST(SSFFSSimProgram(&sim, 1024u + 1u, data, pu));
        SSF_ASSERT_TEST(SSFFSSimProgram(&sim, 1024u, data, pu + 1u));
    }
    SSF_ASSERT_TEST(SSFFSSimProgram(&sim, 1024u, data, 0));
    SSF_ASSERT_TEST(SSFFSSimProgram(&sim, 1024u, NULL, pu));
    SSF_ASSERT_TEST(SSFFSSimProgram(NULL, 1024u, data, pu));
    SSF_ASSERT_TEST(SSFFSSimProgram(&sim, (uint32_t)(SSF_FS_SIM_UT_MEM_SIZE - pu), data,
                                    2u * pu));
    SSF_ASSERT_TEST(SSFFSSimRead(&sim, SSF_FS_SIM_UT_MEM_SIZE - 1u, buf, 2));
    SSF_ASSERT_TEST(SSFFSSimRead(&sim, 0, NULL, 2));
    SSF_ASSERT_TEST(SSFFSSimRead(&sim, 0, buf, 0));
    SSF_ASSERT_TEST(SSFFSSimEraseStart(&sim, 1));
    SSF_ASSERT_TEST(SSFFSSimEraseStart(&sim, SSF_FS_SIM_UT_MEM_SIZE));

    /* Erase restores 0xFF to one sector only and counts per sector */
    SSF_ASSERT(SSFFSSimProgram(&sim, SSF_FS_SIM_UT_SECTOR_SIZE, data, 32));
    SSF_ASSERT(SSFFSSimEraseStart(&sim, 0));
    SSF_ASSERT(_SSFFSSimUTAllEqual(_ssfFSSimUTMem, SSF_FS_SIM_UT_SECTOR_SIZE, 0xffu));
    SSF_ASSERT(memcmp(&_ssfFSSimUTMem[SSF_FS_SIM_UT_SECTOR_SIZE], data, 32) == 0);
    SSF_ASSERT(SSFFSSimEraseStart(&sim, SSF_FS_SIM_UT_SECTOR_SIZE));
    SSF_ASSERT(SSFFSSimEraseStart(&sim, SSF_FS_SIM_UT_SECTOR_SIZE));
    SSF_ASSERT((_ssfFSSimUTEraseCounts[0] == 1) && (_ssfFSSimUTEraseCounts[1] == 2));
    SSF_ASSERT((_ssfFSSimUTEraseCounts[2] == 0) && (_ssfFSSimUTEraseCounts[3] == 0));

    /* Counters */
    SSFFSSimGetCounters(&sim, &counters);
    SSF_ASSERT((counters.programs == 2) && (counters.bytesProgrammed == 64));
    SSF_ASSERT((counters.reads == 2) && (counters.bytesRead == 35));
    SSF_ASSERT(counters.erases == 3);
    SSFFSSimResetCounters(&sim);
    SSFFSSimGetCounters(&sim, &counters);
    SSF_ASSERT((counters.reads == 0) && (counters.programs == 0) && (counters.erases == 0));
    SSF_ASSERT(_ssfFSSimUTEraseCounts[1] == 2);

    /* A program across two sectors lands in both, and each is erased alone */
    i = (3u * SSF_FS_SIM_UT_SECTOR_SIZE) - pu;
    SSF_ASSERT(SSFFSSimProgram(&sim, (uint32_t)i, data, 2u * pu));
    SSF_ASSERT(memcmp(&_ssfFSSimUTMem[i], data, 2u * pu) == 0);
    SSF_ASSERT_TEST(SSFFSSimProgram(&sim, (uint32_t)(i + pu), data, pu));
    SSF_ASSERT(SSFFSSimEraseStart(&sim, 2u * SSF_FS_SIM_UT_SECTOR_SIZE));
    SSF_ASSERT(_SSFFSSimUTAllEqual(&_ssfFSSimUTMem[i], pu, 0xffu));
    SSF_ASSERT(memcmp(&_ssfFSSimUTMem[i + pu], &data[pu], pu) == 0);
    SSFFSSimDeInit(&sim);
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests PREFIX cuts (bytes that landed, one in part, then none) and NEARLY_DONE cuts (1 to */
/* 3 bits short) of a program of zeros over 0xFF and of an erase of zeros (SIM-1).               */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSSimUTCutOrdered(size_t pu)
{
    SSFFSSim_t sim;
    uint8_t zeros[64];
    uint8_t seed[SSF_PRNG_ENTROPY_SIZE];
    uint32_t counts[4] = { 0, 0, 0, 0 };
    uint32_t len;
    uint32_t minAt;
    uint32_t maxAt;
    uint32_t bits;
    uint32_t s;
    uint32_t i;
    uint8_t landed;
    uint8_t isErase;

    memset(zeros, 0, sizeof(zeros));
    memset(seed, 0, sizeof(seed));
    _SSFFSSimUTInit(&sim, pu);
    for (isErase = 0; isErase < 2u; isErase++)
    {
        len = isErase ? SSF_FS_SIM_UT_SECTOR_SIZE : (uint32_t)sizeof(zeros);
        landed = isErase ? 0xffu : 0x00u;
        minAt = len;
        maxAt = 0;
        for (s = 0; s < 400u; s++)
        {
            SSF_ASSERT(SSFFSSimEraseStart(&sim, 0));
            for (i = 0; isErase && (i < len); i += (uint32_t)sizeof(zeros))
            { SSF_ASSERT(SSFFSSimProgram(&sim, i, zeros, sizeof(zeros))); }
            SSF_PUTU32LE(seed, s);
            SSFFSSimSetSeed(&sim, seed, sizeof(seed));
            SSFFSSimCutAt(&sim, 0, (s & 1u) ? SSF_FS_SIM_CUT_PREFIX : SSF_FS_SIM_CUT_NEARLY_DONE);
            if (isErase) SSF_ASSERT(SSFFSSimEraseStart(&sim, 0) == false);
            else SSF_ASSERT(SSFFSSimProgram(&sim, 0, zeros, sizeof(zeros)) == false);
            SSFFSSimPowerOn(&sim);
            if (s & 1u)
            {
                /* Prefix: past the byte at the cut nothing changed */
                for (i = 0; (i < len) && (_ssfFSSimUTMem[i] == landed); i++) { }
                SSF_ASSERT((i >= (len - 1u)) ||
                           _SSFFSSimUTAllEqual(&_ssfFSSimUTMem[i + 1u], len - (i + 1u),
                                               (uint8_t)~landed));
                minAt = SSF_MIN(minAt, i);
                maxAt = SSF_MAX(maxAt, i);
            }
            else
            {
                /* Nearly done: 1 to 3 bits short */
                bits = _SSFFSSimUTBits(_ssfFSSimUTMem, len);
                if (isErase) bits = (8u * len) - bits;
                SSF_ASSERT((bits >= 1u) && (bits <= 3u));
                counts[bits]++;
            }
            /* Nothing outside the op */
            SSF_ASSERT(_SSFFSSimUTAllEqual(&_ssfFSSimUTMem[len], SSF_FS_SIM_UT_MEM_SIZE - len,
                                           0xffu));
        }
        /* The cut place spans the op */
        SSF_ASSERT((minAt < (len / 8u)) && (maxAt > (len - (len / 8u))));
    }
    SSF_ASSERT((counts[1] > 0) && (counts[2] > 0) && (counts[3] > 0));

    /* A nearly done cut of an op that changes nothing changes nothing */
    SSF_ASSERT(SSFFSSimEraseStart(&sim, 0));
    SSFFSSimCutAt(&sim, 0, SSF_FS_SIM_CUT_NEARLY_DONE);
    SSF_ASSERT(SSFFSSimEraseStart(&sim, 0) == false);
    SSF_ASSERT(_SSFFSSimUTAllEqual(_ssfFSSimUTMem, SSF_FS_SIM_UT_MEM_SIZE, 0xffu));
    SSFFSSimPowerOn(&sim);
    SSFFSSimDeInit(&sim);
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests the unreadable cut: 1 to 3 units of the program or erase cut fail reads until an   */
/* erase, units outside it read, and a full table of marks takes no more. A table that holds     */
/* fewer than 3 takes those it can and counts the rest.                                          */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSSimUTCutUnreadable(size_t pu)
{
    SSFFSSim_t sim;
    SSFFSSimCounters_t counters;
    uint8_t zeros[64];
    uint8_t buf[16];
    uint32_t counts[4] = { 0, 0, 0, 0 };
    const uint32_t most = SSF_MIN(SSF_FS_SIM_MAX_UNREADABLE, 3u);
    uint32_t len;
    uint32_t bad;
    uint32_t s;
    uint32_t i;
    uint8_t isErase;

    memset(zeros, 0, sizeof(zeros));
    _SSFFSSimUTInit(&sim, pu);
    for (isErase = 0; isErase < 2u; isErase++)
    {
        len = isErase ? SSF_FS_SIM_UT_SECTOR_SIZE : (uint32_t)sizeof(zeros);
        for (s = 0; s < 100u; s++)
        {
            SSF_ASSERT(SSFFSSimEraseStart(&sim, 0));
            if (isErase) SSF_ASSERT(SSFFSSimProgram(&sim, 0, zeros, sizeof(zeros)));
            SSFFSSimCutAt(&sim, 0, SSF_FS_SIM_CUT_UNREADABLE);
            if (isErase) SSF_ASSERT(SSFFSSimEraseStart(&sim, 0) == false);
            else SSF_ASSERT(SSFFSSimProgram(&sim, 0, zeros, sizeof(zeros)) == false);
            SSFFSSimPowerOn(&sim);
            for (i = 0, bad = 0; i < SSF_FS_SIM_UT_MEM_SIZE; i += (uint32_t)pu)
            {
                if (SSFFSSimRead(&sim, i, buf, pu)) continue;
                SSF_ASSERT(i < len);
                bad++;
            }
            SSF_ASSERT((bad >= 1u) && (bad <= most));
            counts[bad]++;
        }
    }
    for (i = 1; i <= most; i++) SSF_ASSERT(counts[i] > 0);

    /* Every cut marked all the units it drew, if the table holds them: none was dropped (C1-02) */
    SSFFSSimGetCounters(&sim, &counters);
    SSF_ASSERT((counters.unreadableDropped == 0) == (SSF_FS_SIM_MAX_UNREADABLE >= 3u));

    /* An erase makes the units read again */
    SSF_ASSERT(SSFFSSimEraseStart(&sim, 0));
    SSF_ASSERT(sim.unreadableCount == 0);
    SSFFSSimDeInit(&sim);

    /* With every mark in use the cut tears and marks no more: each of the 1 to 3 marks it */
    /* drew is dropped and counted, by a program cut and by an erase cut                    */
    _SSFFSSimUTInitBig(&sim, pu);
    for (i = 0; i < SSF_FS_SIM_MAX_UNREADABLE; i++)
    { SSF_ASSERT(SSFFSSimSetUnreadable(&sim, i * (uint32_t)pu)); }
    SSFFSSimCutAt(&sim, 0, SSF_FS_SIM_CUT_UNREADABLE);
    SSF_ASSERT(SSFFSSimProgram(&sim, SSF_FS_SIM_UT_BIG_SECTOR, zeros, sizeof(zeros)) == false);
    SSF_ASSERT(sim.unreadableCount == SSF_FS_SIM_MAX_UNREADABLE);
    SSFFSSimPowerOn(&sim);
    SSFFSSimGetCounters(&sim, &counters);
    SSF_ASSERT((counters.unreadableDropped >= 1u) && (counters.unreadableDropped <= 3u));
    bad = (uint32_t)counters.unreadableDropped;
    SSFFSSimCutAt(&sim, 0, SSF_FS_SIM_CUT_UNREADABLE);
    SSF_ASSERT(SSFFSSimEraseStart(&sim, 2u * SSF_FS_SIM_UT_BIG_SECTOR) == false);
    SSF_ASSERT(sim.unreadableCount == SSF_FS_SIM_MAX_UNREADABLE);
    SSFFSSimPowerOn(&sim);
    SSFFSSimGetCounters(&sim, &counters);
    SSF_ASSERT((counters.unreadableDropped > bad) && (counters.unreadableDropped <= (bad + 3u)));
    for (i = 2u * SSF_FS_SIM_UT_BIG_SECTOR; i < (3u * SSF_FS_SIM_UT_BIG_SECTOR);
         i += (uint32_t)pu) { SSF_ASSERT(SSFFSSimRead(&sim, i, buf, pu)); }

    /* A unit drawn that is already marked is not a dropped mark; the counter is zeroed with */
    /* the others                                                                            */
    SSFFSSimResetCounters(&sim);
    SSFFSSimCutAt(&sim, 0, SSF_FS_SIM_CUT_UNREADABLE);
    SSF_ASSERT(SSFFSSimProgram(&sim, 0, zeros, pu) == false);
    SSFFSSimPowerOn(&sim);
    SSFFSSimGetCounters(&sim, &counters);
    SSF_ASSERT(counters.unreadableDropped == 0);

    /* A full table takes no other unit, but one it holds is unreadable; an erase of the units' */
    /* sector makes room                                                                         */
    SSF_ASSERT(SSFFSSimSetUnreadable(&sim, SSF_FS_SIM_UT_BIG_SECTOR) == false);
    SSF_ASSERT(SSFFSSimSetUnreadable(&sim, 0));
    SSF_ASSERT(SSFFSSimEraseStart(&sim, 0));
    SSF_ASSERT(sim.unreadableCount == 0);
    SSF_ASSERT(SSFFSSimSetUnreadable(&sim, SSF_FS_SIM_UT_BIG_SECTOR));
    SSFFSSimDeInit(&sim);
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests power cuts, device failures, bit flips and unreadable units.                       */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSSimUTFaults(size_t pu)
{
    SSFFSSim_t sim;
    uint8_t zeros[64];
    uint8_t buf[128];
    uint8_t first[64];
    uint8_t seed[SSF_PRNG_ENTROPY_SIZE];
    uint32_t i;

    memset(zeros, 0, sizeof(zeros));
    memset(seed, 0, sizeof(seed));

    /* Clean cut at the second program/erase op; reads are not counted */
    _SSFFSSimUTInit(&sim, pu);
    SSFFSSimCutAt(&sim, 1, SSF_FS_SIM_CUT_CLEAN);
    SSF_ASSERT(SSFFSSimRead(&sim, 0, buf, 8));
    SSF_ASSERT(SSFFSSimProgram(&sim, 0, zeros, 16));
    SSF_ASSERT(SSFFSSimProgram(&sim, 64, zeros, 16) == false);
    SSF_ASSERT(_SSFFSSimUTAllEqual(&_ssfFSSimUTMem[64], 16, 0xffu));
    SSF_ASSERT(SSFFSSimRead(&sim, 0, buf, 8) == false);
    SSF_ASSERT(SSFFSSimProgram(&sim, 128, zeros, 16) == false);
    SSF_ASSERT(SSFFSSimEraseStart(&sim, 0) == false);
    SSF_ASSERT(_SSFFSSimUTAllEqual(_ssfFSSimUTMem, 16, 0x00u));
    SSFFSSimPowerOn(&sim);
    SSF_ASSERT(SSFFSSimProgram(&sim, 64, zeros, 16));
    SSF_ASSERT(SSFFSSimEraseStart(&sim, 0));
    SSFFSSimDeInit(&sim);

    /* Torn program clears a seeded subset of the bits the op would clear */
    _SSFFSSimUTInit(&sim, pu);
    SSFFSSimCutAt(&sim, 0, SSF_FS_SIM_CUT_TORN);
    SSF_ASSERT(SSFFSSimProgram(&sim, 0, zeros, sizeof(zeros)) == false);
    SSF_ASSERT(_SSFFSSimUTAllEqual(_ssfFSSimUTMem, sizeof(zeros), 0xffu) == false);
    SSF_ASSERT(_SSFFSSimUTAllEqual(_ssfFSSimUTMem, sizeof(zeros), 0x00u) == false);
    memcpy(first, _ssfFSSimUTMem, sizeof(first));
    SSFFSSimDeInit(&sim);
    _SSFFSSimUTInit(&sim, pu);
    SSFFSSimCutAt(&sim, 0, SSF_FS_SIM_CUT_TORN);
    SSF_ASSERT(SSFFSSimProgram(&sim, 0, zeros, sizeof(zeros)) == false);
    SSF_ASSERT(memcmp(first, _ssfFSSimUTMem, sizeof(first)) == 0);
    SSFFSSimDeInit(&sim);
    _SSFFSSimUTInit(&sim, pu);
    seed[0] = 1;
    SSFFSSimSetSeed(&sim, seed, sizeof(seed));
    SSFFSSimCutAt(&sim, 0, SSF_FS_SIM_CUT_TORN);
    SSF_ASSERT(SSFFSSimProgram(&sim, 0, zeros, sizeof(zeros)) == false);
    SSF_ASSERT(memcmp(first, _ssfFSSimUTMem, sizeof(first)) != 0);
    SSFFSSimDeInit(&sim);

    /* Torn erase sets a seeded subset of the sector's 0 bits to 1 */
    _SSFFSSimUTInit(&sim, pu);
    for (i = 0; i < SSF_FS_SIM_UT_SECTOR_SIZE; i += (uint32_t)sizeof(zeros))
    { SSF_ASSERT(SSFFSSimProgram(&sim, i, zeros, sizeof(zeros))); }
    SSFFSSimCutAt(&sim, 0, SSF_FS_SIM_CUT_TORN);
    SSF_ASSERT(SSFFSSimEraseStart(&sim, 0) == false);
    SSF_ASSERT(_SSFFSSimUTAllEqual(_ssfFSSimUTMem, SSF_FS_SIM_UT_SECTOR_SIZE, 0xffu) == false);
    SSF_ASSERT(_SSFFSSimUTAllEqual(_ssfFSSimUTMem, SSF_FS_SIM_UT_SECTOR_SIZE, 0x00u) == false);
    SSF_ASSERT(_ssfFSSimUTEraseCounts[0] == 1);
    SSFFSSimPowerOn(&sim);
    SSF_ASSERT(SSFFSSimEraseStart(&sim, 0));
    SSF_ASSERT(_SSFFSSimUTAllEqual(_ssfFSSimUTMem, SSF_FS_SIM_UT_SECTOR_SIZE, 0xffu));
    SSFFSSimDeInit(&sim);

    /* Sparse program clears one bit per 64 bytes, at a seeded place (D95) */
    _SSFFSSimUTInit(&sim, pu);
    SSFFSSimCutAt(&sim, 0, SSF_FS_SIM_CUT_SPARSE);
    SSF_ASSERT(SSFFSSimProgram(&sim, 0, zeros, sizeof(zeros)) == false);
    SSF_ASSERT(_SSFFSSimUTBits(_ssfFSSimUTMem, sizeof(zeros)) == ((sizeof(zeros) * 8u) - 1u));
    SSF_ASSERT(_SSFFSSimUTAllEqual(&_ssfFSSimUTMem[sizeof(zeros)],
                                   SSF_FS_SIM_UT_SECTOR_SIZE - sizeof(zeros), 0xffu));
    SSF_ASSERT(SSFFSSimProgram(&sim, 64, zeros, 16) == false);
    SSFFSSimPowerOn(&sim);
    SSFFSSimDeInit(&sim);

    /* Sparse erase sets one 0 bit to 1 per 64 bytes of the sector */
    _SSFFSSimUTInit(&sim, pu);
    for (i = 0; i < SSF_FS_SIM_UT_SECTOR_SIZE; i += (uint32_t)sizeof(zeros))
    { SSF_ASSERT(SSFFSSimProgram(&sim, i, zeros, sizeof(zeros))); }
    SSFFSSimCutAt(&sim, 0, SSF_FS_SIM_CUT_SPARSE);
    SSF_ASSERT(SSFFSSimEraseStart(&sim, 0) == false);
    SSF_ASSERT(_SSFFSSimUTBits(_ssfFSSimUTMem, SSF_FS_SIM_UT_SECTOR_SIZE) ==
               (SSF_FS_SIM_UT_SECTOR_SIZE / 64u));
    for (i = 0; i < SSF_FS_SIM_UT_SECTOR_SIZE; i += 64u)
    { SSF_ASSERT(_SSFFSSimUTBits(&_ssfFSSimUTMem[i], 64u) == 1u); }
    SSF_ASSERT(_ssfFSSimUTEraseCounts[0] == 1);
    SSFFSSimDeInit(&sim);

    /* Prefix and nearly done cuts of programs and erases, over many seeds (SIM-1) */
    _SSFFSSimUTCutOrdered(pu);

    /* Device failure: the op fails with no change, power stays on */
    _SSFFSSimUTInit(&sim, pu);
    SSFFSSimFailAt(&sim, 1);
    SSF_ASSERT(SSFFSSimProgram(&sim, 0, zeros, 16));
    SSF_ASSERT(SSFFSSimEraseStart(&sim, SSF_FS_SIM_UT_SECTOR_SIZE) == false);
    SSF_ASSERT(_ssfFSSimUTEraseCounts[1] == 0);
    SSF_ASSERT(SSFFSSimProgram(&sim, 64, zeros, 16));
    SSF_ASSERT(SSFFSSimRead(&sim, 0, buf, 8));
    SSFFSSimDeInit(&sim);

    /* Bit flips */
    _SSFFSSimUTInit(&sim, pu);
    SSFFSSimFlipBit(&sim, 5, 3);
    SSF_ASSERT(_ssfFSSimUTMem[5] == 0xf7u);
    SSFFSSimFlipBit(&sim, 5, 3);
    SSF_ASSERT(_ssfFSSimUTMem[5] == 0xffu);
    SSF_ASSERT_TEST(SSFFSSimFlipBit(&sim, 5, 8));
    SSF_ASSERT_TEST(SSFFSSimFlipBit(&sim, SSF_FS_SIM_UT_MEM_SIZE, 0));

    /* A program may land on erased cells that decayed to 0 and ANDs into them (D96 plan 27.2); */
    /* a program over any other non-erased cell still asserts; an erase forgets decayed cells   */
    memset(zeros, 0x0f, sizeof(zeros));
    SSFFSSimFlipBit(&sim, 64, 3);
    SSF_ASSERT(SSFFSSimProgram(&sim, 64, zeros, pu));
    SSF_ASSERT((_ssfFSSimUTMem[64] == 0x07u) && _SSFFSSimUTAllEqual(&_ssfFSSimUTMem[65], pu - 1u,
                                                                     0x0fu));
    SSF_ASSERT_TEST(SSFFSSimProgram(&sim, 64, zeros, pu));
    SSF_ASSERT(SSFFSSimEraseStart(&sim, 0));
    _ssfFSSimUTMem[64] = 0xf7u;
    SSF_ASSERT_TEST(SSFFSSimProgram(&sim, 64, zeros, pu));
    SSF_ASSERT(SSFFSSimEraseStart(&sim, 0));
    SSFFSSimFlipBit(&sim, 64, 3);
    SSFFSSimFailAt(&sim, 0);
    SSF_ASSERT(SSFFSSimProgram(&sim, 64, zeros, pu) == false);
    SSFFSSimCutAt(&sim, 0, SSF_FS_SIM_CUT_CLEAN);
    SSF_ASSERT(SSFFSSimProgram(&sim, 64, zeros, pu) == false);
    SSFFSSimPowerOn(&sim);
    SSF_ASSERT(SSFFSSimProgram(&sim, 64, zeros, pu));
    SSF_ASSERT(SSFFSSimEraseStart(&sim, 0));
    SSFFSSimFlipBit(&sim, 1, 0);
    SSFFSSimFlipBit(&sim, 1, 1);
    SSFFSSimFlipBit(&sim, 1, 1);
    for (i = 1; i < SSF_FS_SIM_MAX_DECAYED; i++) SSFFSSimFlipBit(&sim, i * 16u, 0);
    SSFFSSimFlipBit(&sim, 16, 0);
    SSF_ASSERT_TEST(SSFFSSimFlipBit(&sim, 2, 0));
    SSFFSSimDeInit(&sim);
    memset(zeros, 0, sizeof(zeros));
    _SSFFSSimUTInit(&sim, pu);

    /* Unreadable units fail reads that cover them until their sector is erased */
    SSF_ASSERT(SSFFSSimSetUnreadable(&sim, (uint32_t)(4u * pu) + (uint32_t)(pu - 1u)));
    SSF_ASSERT(SSFFSSimRead(&sim, 0, buf, 4u * pu));
    SSF_ASSERT(SSFFSSimRead(&sim, (uint32_t)(5u * pu), buf, pu));
    SSF_ASSERT(SSFFSSimRead(&sim, (uint32_t)(4u * pu), buf, 1) == false);
    SSF_ASSERT(SSFFSSimRead(&sim, 0, buf, (4u * pu) + 1u) == false);
    SSF_ASSERT(SSFFSSimEraseStart(&sim, 0));
    SSF_ASSERT(SSFFSSimRead(&sim, 0, buf, (4u * pu) + 1u));
    SSF_ASSERT(SSFFSSimSetUnreadable(&sim, 2u * SSF_FS_SIM_UT_SECTOR_SIZE));
    SSF_ASSERT_TEST(SSFFSSimSetUnreadable(&sim, SSF_FS_SIM_UT_MEM_SIZE));

    /* Argument contracts of the fault hooks */
    SSF_ASSERT_TEST(SSFFSSimCutAt(&sim, 0, SSF_FS_SIM_CUT_MIN));
    SSF_ASSERT_TEST(SSFFSSimCutAt(&sim, 0, SSF_FS_SIM_CUT_MAX));
    SSF_ASSERT_TEST(SSFFSSimCutAt(NULL, 0, SSF_FS_SIM_CUT_CLEAN));
    SSF_ASSERT_TEST(SSFFSSimFailAt(NULL, 0));
    SSF_ASSERT_TEST(SSFFSSimSetSeed(&sim, seed, sizeof(seed) - 1u));
    SSF_ASSERT_TEST(SSFFSSimSetSeed(&sim, NULL, sizeof(seed)));
    SSF_ASSERT_TEST(SSFFSSimPowerOn(NULL));
    SSFFSSimDeInit(&sim);
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests SSFFSSimReadFaultAdd(): faults armed together count and fire on their own, a FLIP  */
/* inverts its bit, two may fire in one read, and a full table takes no more.                    */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSSimUTReadFaultAdd(size_t pu)
{
    SSFFSSim_t sim;
    uint8_t buf[16];
    uint8_t i;

    _SSFFSSimUTInit(&sim, pu);
    SSF_ASSERT(SSFFSSimReadFaultAdd(&sim, 3, 0, SSF_FS_SIM_READ_FAULT_FLIP, 7));
    SSF_ASSERT(SSFFSSimReadFaultAdd(&sim, 3, 0, SSF_FS_SIM_READ_FAULT_FLIP, 2));
    SSF_ASSERT(SSFFSSimReadFaultAdd(&sim, 5, 1, SSF_FS_SIM_READ_FAULT_FLIP, 4));
    SSF_ASSERT(SSFFSSimReadFaultAdd(&sim, 20, 0, SSF_FS_SIM_READ_FAULT_FAIL, 0));

    /* First read: both at 3; second: the one at 5; the FAIL waits for a read of its own byte */
    SSF_ASSERT(SSFFSSimRead(&sim, 0, buf, sizeof(buf)));
    SSF_ASSERT((buf[3] == 0x7bu) && (buf[5] == 0xffu));
    SSF_ASSERT(SSFFSSimRead(&sim, 0, buf, sizeof(buf)));
    SSF_ASSERT((buf[3] == 0xffu) && (buf[5] == 0xefu));
    SSF_ASSERT(SSFFSSimRead(&sim, 0, buf, sizeof(buf)) && (buf[5] == 0xffu));
    SSF_ASSERT(sim.isReadFaultArmed);
    SSF_ASSERT(SSFFSSimRead(&sim, 16, buf, sizeof(buf)) == false);
    SSF_ASSERT((sim.isReadFaultArmed == false) && (sim.counters.readFaults == 4u));
    SSF_ASSERT(SSFFSSimRead(&sim, 16, buf, sizeof(buf)));

    /* Full; then SSFFSSimReadFaultAt() replaces them all */
    for (i = 0; i < SSF_FS_SIM_MAX_READ_FAULTS; i++)
    { SSF_ASSERT(SSFFSSimReadFaultAdd(&sim, i, 0, SSF_FS_SIM_READ_FAULT_FAIL, 0)); }
    SSF_ASSERT(SSFFSSimReadFaultAdd(&sim, 0, 0, SSF_FS_SIM_READ_FAULT_FAIL, 0) == false);
    SSFFSSimReadFaultAt(&sim, 40, 0, SSF_FS_SIM_READ_FAULT_FLIP);
    SSF_ASSERT(SSFFSSimRead(&sim, 0, buf, sizeof(buf)));
    SSF_ASSERT(SSFFSSimRead(&sim, 32, buf, sizeof(buf)) && (buf[8] == 0xfeu));

    SSF_ASSERT_TEST(SSFFSSimReadFaultAdd(NULL, 0, 0, SSF_FS_SIM_READ_FAULT_FAIL, 0));
    SSF_ASSERT_TEST(SSFFSSimReadFaultAdd(&sim, SSF_FS_SIM_UT_MEM_SIZE, 0,
                                         SSF_FS_SIM_READ_FAULT_FAIL, 0));
    SSF_ASSERT_TEST(SSFFSSimReadFaultAdd(&sim, 0, 0, SSF_FS_SIM_READ_FAULT_MIN, 0));
    SSF_ASSERT_TEST(SSFFSSimReadFaultAdd(&sim, 0, 0, SSF_FS_SIM_READ_FAULT_MAX, 0));
    SSF_ASSERT_TEST(SSFFSSimReadFaultAdd(&sim, 0, 0, SSF_FS_SIM_READ_FAULT_FLIP, 8));
    SSFFSSimDeInit(&sim);
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests SSFFSSimReadOutageAt(): count reads fail after readIndex good ones, anywhere.      */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSSimUTReadOutage(size_t pu)
{
    SSFFSSim_t sim;
    SSFFSSimCounters_t counters;
    uint8_t buf[4];
    uint8_t i;

    _SSFFSSimUTInit(&sim, pu);
    SSFFSSimReadOutageAt(&sim, 2, 3);
    for (i = 0; i < 8u; i++)
    { SSF_ASSERT(SSFFSSimRead(&sim, i * 16u, buf, sizeof(buf)) == ((i < 2u) || (i > 4u))); }
    SSFFSSimGetCounters(&sim, &counters);
    SSF_ASSERT((counters.readFaults == 3u) && (counters.reads == 5u));

    /* 0 ends one */
    SSFFSSimReadOutageAt(&sim, 0, 0xfffffffful);
    SSF_ASSERT(SSFFSSimRead(&sim, 0, buf, sizeof(buf)) == false);
    SSFFSSimReadOutageAt(&sim, 0, 0);
    SSF_ASSERT(SSFFSSimRead(&sim, 0, buf, sizeof(buf)));

    SSF_ASSERT_TEST(SSFFSSimReadOutageAt(NULL, 0, 0));
    SSFFSSimDeInit(&sim);
    SSF_ASSERT_TEST(SSFFSSimReadOutageAt(&sim, 0, 0));
}

/* --------------------------------------------------------------------------------------------- */
/* Checks that a failed read of len bytes at offset fills buf, len + 2 bytes, as the step-th one */
/* since Init, and writes nothing on either side.                                                */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSSimUTBadRead(SSFFSSim_t *sim, uint32_t offset, size_t len, uint32_t step)
{
    uint8_t buf[34];
    uint8_t want;
    size_t i;

    SSF_ASSERT((len + 2u) <= sizeof(buf));
    memset(buf, 0xc3, sizeof(buf));
    SSF_ASSERT(SSFFSSimRead(sim, offset, &buf[1], len) == false);
    SSF_ASSERT((buf[0] == 0xc3u) && (buf[len + 1u] == 0xc3u));
    for (i = 0; i < len; i++)
    {
        if ((step % 3u) == 0) want = (uint8_t)(0x5au ^ (uint8_t)(offset + i));
        else want = ((step % 3u) == 1u) ? 0xffu : 0x00u;
        SSF_ASSERT(buf[i + 1u] == want);
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests that a read that fails, for each reason, leaves bytes in dataOut that are not the  */
/* device's: in turn a pattern, erased bytes and zeros (spec T03).                               */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSSimUTBadReads(size_t pu)
{
    SSFFSSim_t sim;
    uint8_t buf[16];
    uint32_t step;

    _SSFFSSimUTInit(&sim, pu);
    SSF_ASSERT(SSFFSSimSetUnreadable(&sim, 32));
    for (step = 0; step < 4u; step++) _SSFFSSimUTBadRead(&sim, 32, 1, step);
    SSFFSSimReadOutageAt(&sim, 0, 2);
    _SSFFSSimUTBadRead(&sim, 3, 32, 4);
    _SSFFSSimUTBadRead(&sim, 3, 32, 5);
    SSFFSSimReadFaultAt(&sim, 64, 0, SSF_FS_SIM_READ_FAULT_FAIL);
    _SSFFSSimUTBadRead(&sim, 60, 9, 6);
    SSFFSSimCutNow(&sim, SSF_FS_SIM_CUT_CLEAN);
    _SSFFSSimUTBadRead(&sim, 0, 16, 7);

    /* The device holds what it held, and only failed reads take a step */
    SSFFSSimPowerOn(&sim);
    SSF_ASSERT(SSFFSSimRead(&sim, 0, buf, sizeof(buf)));
    SSF_ASSERT(_SSFFSSimUTAllEqual(buf, sizeof(buf), 0xffu));
    _SSFFSSimUTBadRead(&sim, 32, 1, 8);
    SSFFSSimDeInit(&sim);
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests SSFFSSimSetBadErase(): erases of that sector fail with no effect, others work, a   */
/* cut still fires on it.                                                                        */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSSimUTBadErase(size_t pu)
{
    SSFFSSim_t sim;
    uint8_t data[16];
    uint8_t b;
    uint32_t i;

    _SSFFSSimUTInit(&sim, pu);
    memset(data, 0xa5, sizeof(data));
    for (i = 0; i < 2u; i++)
    { SSF_ASSERT(SSFFSSimProgram(&sim, i * SSF_FS_SIM_UT_SECTOR_SIZE, data, sizeof(data))); }
    SSF_ASSERT(SSFFSSimSetBadErase(&sim, SSF_FS_SIM_UT_SECTOR_SIZE + 5u));
    for (i = 0; i < 3u; i++)
    {
        SSF_ASSERT(SSFFSSimEraseStart(&sim, SSF_FS_SIM_UT_SECTOR_SIZE) == false);
        SSF_ASSERT(SSFFSSimIsBusy(&sim) == false);
        SSF_ASSERT(SSFFSSimRead(&sim, SSF_FS_SIM_UT_SECTOR_SIZE, &b, 1) && (b == 0xa5u));
    }
    SSF_ASSERT(SSFFSSimProgram(&sim, SSF_FS_SIM_UT_SECTOR_SIZE + 32u, data, sizeof(data)));
    SSF_ASSERT(SSFFSSimEraseStart(&sim, 0));
    while (SSFFSSimIsBusy(&sim)) { }
    SSF_ASSERT(SSFFSSimRead(&sim, 0, &b, 1) && (b == 0xffu));

    /* A cut on it takes the power, as on any op */
    SSFFSSimCutAt(&sim, 0, SSF_FS_SIM_CUT_CLEAN);
    SSF_ASSERT(SSFFSSimEraseStart(&sim, SSF_FS_SIM_UT_SECTOR_SIZE) == false);
    SSF_ASSERT(SSFFSSimRead(&sim, 0, &b, 1) == false);
    SSFFSSimPowerOn(&sim);
    SSF_ASSERT(SSFFSSimEraseStart(&sim, SSF_FS_SIM_UT_SECTOR_SIZE) == false);

    SSF_ASSERT_TEST(SSFFSSimSetBadErase(NULL, 0));
    SSF_ASSERT_TEST(SSFFSSimSetBadErase(&sim, (uint32_t)sim.memSize));
    SSFFSSimDeInit(&sim);
    SSF_ASSERT_TEST(SSFFSSimSetBadErase(&sim, 0));
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests SSFFSSimSetMarginal(): the bit reads either way at random on each read, the stored */
/* byte and other bits unchanged, until a program of a 0 there or an erase of its sector.        */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSSimUTMarginal(size_t pu)
{
    SSFFSSim_t sim;
    uint8_t data[16];
    uint8_t b;
    uint32_t ones = 0;
    uint32_t i;

    _SSFFSSimUTInit(&sim, pu);
    /* Bit 2 of byte 3 (erased): only that bit varies, both ways, from read to read */
    SSF_ASSERT(SSFFSSimSetMarginal(&sim, 3, 2));
    for (i = 0; i < 64u; i++)
    {
        SSF_ASSERT(SSFFSSimRead(&sim, 0, data, sizeof(data)));
        SSF_ASSERT((data[3] | 0x04u) == 0xffu);
        data[3] = 0xffu;
        SSF_ASSERT(_SSFFSSimUTAllEqual(data, sizeof(data), 0xffu));
        SSF_ASSERT(SSFFSSimRead(&sim, 3, &b, 1));
        if ((b & 0x04u) != 0) ones++;
    }
    SSF_ASSERT((ones > 8u) && (ones < 56u));
    SSF_ASSERT(_ssfFSSimUTMem[3] == 0xffu);
    /* A read not covering it is untouched; the same bit again is no new mark */
    SSF_ASSERT(SSFFSSimRead(&sim, 4, data, 4));
    SSF_ASSERT(_SSFFSSimUTAllEqual(data, 4, 0xffu));
    SSF_ASSERT(SSFFSSimSetMarginal(&sim, 3, 2));
    SSF_ASSERT(sim.marginalCount == 1u);

    /* A program of a 0 there makes it stable */
    memset(data, 0xa1, sizeof(data));
    SSF_ASSERT(SSFFSSimProgram(&sim, 0, data, sizeof(data)));
    for (i = 0; i < 16u; i++) { SSF_ASSERT(SSFFSSimRead(&sim, 3, &b, 1) && (b == 0xa1u)); }

    /* A marked programmed 0 reads either way too; an erase of its sector makes it stable */
    SSF_ASSERT(SSFFSSimSetMarginal(&sim, 0, 1));
    for (i = 0, ones = 0; i < 64u; i++)
    { SSF_ASSERT(SSFFSSimRead(&sim, 0, &b, 1)); if ((b & 0x02u) != 0) ones++; }
    SSF_ASSERT((ones > 8u) && (ones < 56u));
    SSF_ASSERT(SSFFSSimEraseStart(&sim, 0));
    while (SSFFSSimIsBusy(&sim)) { }
    for (i = 0; i < 16u; i++) { SSF_ASSERT(SSFFSSimRead(&sim, 0, &b, 1) && (b == 0xffu)); }
    SSF_ASSERT(sim.marginalCount == 0u);

    /* A byte 0 only in a marginal bit may be programmed again; a 0 settles it */
    memset(data, 0xff, sizeof(data));
    data[0] = 0xfbu;
    SSF_ASSERT(SSFFSSimProgram(&sim, 32, data, sizeof(data)));
    SSF_ASSERT_TEST(SSFFSSimProgram(&sim, 32, data, sizeof(data)));
    SSF_ASSERT(SSFFSSimSetMarginal(&sim, 32, 2));
    data[0] = 0x0bu;
    SSF_ASSERT(SSFFSSimProgram(&sim, 32, data, sizeof(data)));
    SSF_ASSERT(sim.marginalCount == 0u);
    for (i = 0; i < 16u; i++) { SSF_ASSERT(SSFFSSimRead(&sim, 32, &b, 1) && (b == 0x0bu)); }

    /* A program of a 1 does not touch the cell: the bit stays marginal (F1-03), also if the  */
    /* program fails late. A 0 in another bit of the byte settles only that one               */
    memset(data, 0xff, sizeof(data));
    data[0] = 0xf5u;
    SSF_ASSERT(SSFFSSimSetMarginal(&sim, 48, 1));
    SSF_ASSERT(SSFFSSimSetMarginal(&sim, 48, 2));
    SSF_ASSERT(SSFFSSimProgram(&sim, 48, data, sizeof(data)));
    SSF_ASSERT(sim.marginalCount == 1u);
    for (i = 0, ones = 0; i < 64u; i++)
    {
        SSF_ASSERT(SSFFSSimRead(&sim, 48, &b, 1) && ((b | 0x04u) == 0xf5u));
        if ((b & 0x04u) != 0) ones++;
    }
    SSF_ASSERT((ones > 8u) && (ones < 56u));
    SSF_ASSERT(SSFFSSimSetMarginal(&sim, 64, 2));
    SSFFSSimFailKindAt(&sim, 0, SSF_FS_SIM_FAIL_LATE);
    SSF_ASSERT(SSFFSSimProgram(&sim, 64, data, sizeof(data)) == false);
    SSF_ASSERT(sim.marginalCount == 2u);
    SSF_ASSERT(SSFFSSimEraseStart(&sim, 0));
    while (SSFFSSimIsBusy(&sim)) { }
    SSF_ASSERT(sim.marginalCount == 0u);

    /* An erase of another sector keeps it; the table is full at SSF_FS_SIM_MAX_MARGINAL */
    for (i = 0; i < SSF_FS_SIM_MAX_MARGINAL; i++)
    { SSF_ASSERT(SSFFSSimSetMarginal(&sim, SSF_FS_SIM_UT_SECTOR_SIZE + i, 0)); }
    SSF_ASSERT(SSFFSSimSetMarginal(&sim, SSF_FS_SIM_UT_SECTOR_SIZE + i, 0) == false);
    SSF_ASSERT(SSFFSSimEraseStart(&sim, 0));
    while (SSFFSSimIsBusy(&sim)) { }
    SSF_ASSERT(sim.marginalCount == SSF_FS_SIM_MAX_MARGINAL);

    /* While off, reads fail as for any byte */
    SSFFSSimCutNow(&sim, SSF_FS_SIM_CUT_CLEAN);
    SSF_ASSERT(SSFFSSimRead(&sim, SSF_FS_SIM_UT_SECTOR_SIZE, &b, 1) == false);
    SSFFSSimPowerOn(&sim);

    SSF_ASSERT_TEST(SSFFSSimSetMarginal(NULL, 0, 0));
    SSF_ASSERT_TEST(SSFFSSimSetMarginal(&sim, 0, 8));
    SSF_ASSERT_TEST(SSFFSSimSetMarginal(&sim, (uint32_t)sim.memSize, 0));
    SSFFSSimDeInit(&sim);
    SSF_ASSERT_TEST(SSFFSSimSetMarginal(&sim, 0, 0));
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests SSFFSSimSetWeak() and SSFFSSimSetWeakErased(): the programmed bits of a range read */
/* erased or programmed together, as told, until a program of a 0 or an erase settles them.      */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSSimUTWeak(size_t pu)
{
    SSFFSSim_t sim;
    uint8_t map[SSF_FS_SIM_UT_MEM_SIZE / 8u];
    uint8_t data[64];
    uint8_t buf[64];
    uint32_t i;

    _SSFFSSimUTInit(&sim, pu);
    SSFFSSimTrackUnits(&sim, map, sizeof(map));
    SSF_ASSERT(SSFFSSimSetWeakErased(&sim, true) == false);
    for (i = 0; i < sizeof(data); i++) data[i] = (uint8_t)(i * 3u);
    SSF_ASSERT(SSFFSSimProgram(&sim, 64, data, sizeof(data)));

    /* The last 16 bytes, more bits than can be marginal, read erased at once, the rest as before */
    SSFFSSimSetWeak(&sim, 112, 16);
    SSF_ASSERT(SSFFSSimRead(&sim, 64, buf, sizeof(buf)));
    SSF_ASSERT(memcmp(buf, data, 48) == 0);
    SSF_ASSERT(_SSFFSSimUTAllEqual(&buf[48], 16, 0xffu));
    /* Over power cycles they read as told, any number of times */
    for (i = 0; i < 4u; i++)
    {
        SSFFSSimCutNow(&sim, SSF_FS_SIM_CUT_CLEAN);
        SSFFSSimPowerOn(&sim);
        SSF_ASSERT(SSFFSSimSetWeakErased(&sim, ((i & 1u) != 0)));
        SSF_ASSERT(SSFFSSimRead(&sim, 64, buf, sizeof(buf)));
        SSF_ASSERT(memcmp(buf, data, 48) == 0);
        if ((i & 1u) != 0) SSF_ASSERT(_SSFFSSimUTAllEqual(&buf[48], 16, 0xffu));
        else SSF_ASSERT(memcmp(buf, data, sizeof(data)) == 0);
    }

    /* Reading erased, the units take a program: its 0 bits settle, a weak bit under a 1 stays */
    memset(buf, 0xf0, sizeof(buf));
    SSF_ASSERT(SSFFSSimProgram(&sim, 112, buf, 16));
    SSF_ASSERT(SSFFSSimRead(&sim, 112, buf, 16) && _SSFFSSimUTAllEqual(buf, 16, 0xf0u));
    SSF_ASSERT(SSFFSSimSetWeakErased(&sim, false));
    SSF_ASSERT(SSFFSSimRead(&sim, 112, buf, 16));
    for (i = 0; i < 16u; i++) SSF_ASSERT(buf[i] == (uint8_t)(data[48u + i] & 0xf0u));
    SSF_ASSERT(SSFFSSimSetWeakErased(&sim, true));
    SSF_ASSERT(SSFFSSimRead(&sim, 112, buf, 16) && _SSFFSSimUTAllEqual(buf, 16, 0xf0u));

    /* Reading programmed, they still take a program: the module may have read them erased   */
    /* before (C08's limit; G4-02 of wip/fs_audit_6.txt). Bytes with other 0 bits take none */
    SSFFSSimSetWeak(&sim, 64, 16);
    SSF_ASSERT(SSFFSSimSetWeakErased(&sim, false));
    memset(buf, 0xff, sizeof(buf));
    SSF_ASSERT(SSFFSSimProgram(&sim, 64, buf, 16));
    SSF_ASSERT(SSFFSSimRead(&sim, 64, buf, 16) && (memcmp(buf, data, 16) == 0));
    SSF_ASSERT_TEST(SSFFSSimProgram(&sim, 80, data, 16));

    /* An erase of another sector keeps them, one of theirs settles them */
    SSF_ASSERT(SSFFSSimEraseStart(&sim, SSF_FS_SIM_UT_SECTOR_SIZE));
    SSF_ASSERT(SSFFSSimSetWeakErased(&sim, false));
    SSF_ASSERT(SSFFSSimEraseStart(&sim, 0));
    SSF_ASSERT(SSFFSSimSetWeakErased(&sim, false) == false);
    SSF_ASSERT(SSFFSSimRead(&sim, 64, buf, sizeof(buf)));
    SSF_ASSERT(_SSFFSSimUTAllEqual(buf, sizeof(buf), 0xffu));

    /* None is left once a program settled each */
    memset(buf, 0x00, sizeof(buf));
    SSF_ASSERT(SSFFSSimProgram(&sim, 0, buf, 16));
    SSFFSSimSetWeak(&sim, 0, 16);
    SSF_ASSERT(SSFFSSimProgram(&sim, 0, buf, 16));
    SSF_ASSERT(SSFFSSimSetWeakErased(&sim, true) == false);
    SSF_ASSERT(SSFFSSimRead(&sim, 0, buf, 16) && _SSFFSSimUTAllEqual(buf, 16, 0x00));

    SSF_ASSERT_TEST(SSFFSSimSetWeak(NULL, 0, 1));
    SSF_ASSERT_TEST(SSFFSSimSetWeak(&sim, 0, 0));
    SSF_ASSERT_TEST(SSFFSSimSetWeak(&sim, 0, SSF_FS_SIM_MAX_WEAK + 1u));
    SSF_ASSERT_TEST(SSFFSSimSetWeak(&sim, (uint32_t)sim.memSize, 1));
    SSF_ASSERT_TEST(SSFFSSimSetWeak(&sim, (uint32_t)sim.memSize - 1u, 2));
    SSF_ASSERT_TEST(SSFFSSimSetWeak(&sim, SSF_FS_SIM_UT_SECTOR_SIZE - 1u, 2));
    SSF_ASSERT_TEST(SSFFSSimSetWeakErased(NULL, true));
    SSFFSSimDeInit(&sim);
    SSF_ASSERT_TEST(SSFFSSimSetWeak(&sim, 0, 1));
    SSF_ASSERT_TEST(SSFFSSimSetWeakErased(&sim, true));
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests SSFFSSimReadFaultAt(): the readIndex-th read covering offset fails, or returns its  */
/* byte with bit 0 inverted; once; other reads, the device and ops are unaffected.               */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSSimUTReadFaults(size_t pu)
{
    SSFFSSim_t sim;
    SSFFSSimCounters_t counters;
    uint8_t buf[64];
    uint8_t zeros[16];
    uint32_t i;

    memset(zeros, 0, sizeof(zeros));
    _SSFFSSimUTInit(&sim, pu);
    SSF_ASSERT(SSFFSSimProgram(&sim, 0, zeros, 16));

    /* FAIL at the third read covering byte 5; reads elsewhere do not count */
    SSFFSSimReadFaultAt(&sim, 5, 2, SSF_FS_SIM_READ_FAULT_FAIL);
    SSF_ASSERT(SSFFSSimRead(&sim, 0, buf, 5));
    SSF_ASSERT(SSFFSSimRead(&sim, 6, buf, 10));
    SSF_ASSERT(SSFFSSimRead(&sim, 5, buf, 1));
    SSF_ASSERT(SSFFSSimRead(&sim, 0, buf, 16));
    SSF_ASSERT(SSFFSSimProgram(&sim, 16, zeros, 16));
    SSF_ASSERT(SSFFSSimRead(&sim, 4, buf, 2) == false);
    SSFFSSimGetCounters(&sim, &counters);
    SSF_ASSERT((counters.reads == 4u) && (counters.readFaults == 1u));
    SSF_ASSERT(SSFFSSimRead(&sim, 4, buf, 2));
    SSF_ASSERT(_SSFFSSimUTAllEqual(buf, 2, 0x00u));

    /* FLIP at the next read: bit 0 of that byte only, in the copy, not the device */
    SSFFSSimReadFaultAt(&sim, 20, 0, SSF_FS_SIM_READ_FAULT_FLIP);
    SSF_ASSERT(SSFFSSimRead(&sim, 16, buf, 8));
    SSF_ASSERT(buf[4] == 0x01u);
    SSF_ASSERT(_SSFFSSimUTAllEqual(buf, 4, 0x00u) && _SSFFSSimUTAllEqual(&buf[5], 3, 0x00u));
    SSF_ASSERT(_ssfFSSimUTMem[20] == 0x00u);
    SSF_ASSERT(SSFFSSimRead(&sim, 16, buf, 8));
    SSF_ASSERT(_SSFFSSimUTAllEqual(buf, 8, 0x00u));
    SSFFSSimGetCounters(&sim, &counters);
    SSF_ASSERT(counters.readFaults == 2u);

    /* Reads that fail anyway (off, unreadable) do not count toward readIndex */
    SSFFSSimReadFaultAt(&sim, 40, 0, SSF_FS_SIM_READ_FAULT_FLIP);
    SSFFSSimCutNow(&sim, SSF_FS_SIM_CUT_CLEAN);
    SSF_ASSERT(SSFFSSimRead(&sim, 40, buf, 1) == false);
    SSFFSSimPowerOn(&sim);
    SSF_ASSERT(SSFFSSimSetUnreadable(&sim, 96));
    SSF_ASSERT(SSFFSSimRead(&sim, 40, buf, 64) == false);
    SSF_ASSERT(SSFFSSimRead(&sim, 40, buf, 1));
    SSF_ASSERT(buf[0] == 0xfeu);

    /* Rearming replaces; a fault no read reaches stays armed */
    SSFFSSimReadFaultAt(&sim, 64, 0, SSF_FS_SIM_READ_FAULT_FAIL);
    SSFFSSimReadFaultAt(&sim, 65, 1, SSF_FS_SIM_READ_FAULT_FAIL);
    SSF_ASSERT(SSFFSSimRead(&sim, 64, buf, 1));
    for (i = 0; i < 3u; i++) SSF_ASSERT(SSFFSSimRead(&sim, 80, buf, 1));
    SSF_ASSERT(SSFFSSimRead(&sim, 64, buf, 2));
    SSF_ASSERT(SSFFSSimRead(&sim, 64, buf, 2) == false);
    SSFFSSimReadFaultAt(&sim, 0, 0xfffffffful, SSF_FS_SIM_READ_FAULT_FAIL);
    SSF_ASSERT(SSFFSSimRead(&sim, 0, buf, 16));

    /* Argument contracts; a call that traps leaves the fault armed as it was */
    SSFFSSimReadFaultAt(&sim, 0, 0, SSF_FS_SIM_READ_FAULT_FAIL);
    SSF_ASSERT_TEST(SSFFSSimReadFaultAt(NULL, 0, 0, SSF_FS_SIM_READ_FAULT_FAIL));
    SSF_ASSERT_TEST(SSFFSSimReadFaultAt(&sim, SSF_FS_SIM_UT_MEM_SIZE, 0,
                                        SSF_FS_SIM_READ_FAULT_FAIL));
    SSF_ASSERT_TEST(SSFFSSimReadFaultAt(&sim, 0, 0, SSF_FS_SIM_READ_FAULT_MIN));
    SSF_ASSERT_TEST(SSFFSSimReadFaultAt(&sim, 0, 0, SSF_FS_SIM_READ_FAULT_MAX));
    SSF_ASSERT(SSFFSSimRead(&sim, 0, buf, 16) == false);
    SSFFSSimDeInit(&sim);
}

/* --------------------------------------------------------------------------------------------- */
/* Programs zeros over sector i of the unit test memory.                                         */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSSimUTZeroSector(SSFFSSim_t *sim, uint32_t i)
{
    uint8_t zeros[64];
    uint32_t k;

    memset(zeros, 0, sizeof(zeros));
    for (k = 0; k < SSF_FS_SIM_UT_SECTOR_SIZE; k += (uint32_t)sizeof(zeros))
    {
        SSF_ASSERT(SSFFSSimProgram(sim, (i * SSF_FS_SIM_UT_SECTOR_SIZE) + k, zeros,
                                   sizeof(zeros)));
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests an erase in flight (D122, D123): busy polls, the port's wait and cuts.            */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSSimUTBusy(size_t pu)
{
    SSFFSSim_t sim;
    SSFFSSimCounters_t counters;
    uint8_t zeros[64];
    uint8_t buf[16];
    uint8_t first[SSF_FS_SIM_UT_SECTOR_SIZE];
    uint32_t i;

    memset(zeros, 0, sizeof(zeros));

    /* Busy 0 (the default): the erase takes effect at the start, nothing is in flight */
    _SSFFSSimUTInit(&sim, pu);
    _SSFFSSimUTZeroSector(&sim, 0);
    SSF_ASSERT(SSFFSSimEraseStart(&sim, 0));
    SSF_ASSERT(_SSFFSSimUTAllEqual(_ssfFSSimUTMem, SSF_FS_SIM_UT_SECTOR_SIZE, 0xffu));
    SSF_ASSERT(SSFFSSimIsBusy(&sim) == false);
    SSFFSSimGetCounters(&sim, &counters);
    SSF_ASSERT((counters.erases == 1) && (counters.busyPolls == 0) && (counters.busyWaits == 0));
    SSFFSSimDeInit(&sim);

    /* Busy 3: memory keeps its contents until the last busy poll completes the erase (D122) */
    _SSFFSSimUTInit(&sim, pu);
    _SSFFSSimUTZeroSector(&sim, 1);
    SSFFSSimSetEraseBusy(&sim, 3);
    SSF_ASSERT(SSFFSSimEraseStart(&sim, SSF_FS_SIM_UT_SECTOR_SIZE));
    SSF_ASSERT(_ssfFSSimUTEraseCounts[1] == 1);
    for (i = 0; i < 3u; i++)
    {
        SSF_ASSERT(SSFFSSimIsBusy(&sim));
        SSF_ASSERT(_SSFFSSimUTAllEqual(&_ssfFSSimUTMem[SSF_FS_SIM_UT_SECTOR_SIZE],
                                       SSF_FS_SIM_UT_SECTOR_SIZE, 0x00u));
    }
    SSF_ASSERT(SSFFSSimIsBusy(&sim) == false);
    SSF_ASSERT(_SSFFSSimUTAllEqual(&_ssfFSSimUTMem[SSF_FS_SIM_UT_SECTOR_SIZE],
                                   SSF_FS_SIM_UT_SECTOR_SIZE, 0xffu));
    SSF_ASSERT(SSFFSSimIsBusy(&sim) == false);
    SSFFSSimGetCounters(&sim, &counters);
    SSF_ASSERT((counters.erases == 1) && (counters.busyPolls == 3) && (counters.busyWaits == 0));
    SSF_ASSERT(_ssfFSSimUTEraseCounts[1] == 1);
    SSFFSSimResetCounters(&sim);
    SSFFSSimGetCounters(&sim, &counters);
    SSF_ASSERT((counters.busyPolls == 0) && (counters.busyWaits == 0));
    SSFFSSimDeInit(&sim);

    /* The port's wait: a read, a program and an erase start each finish an erase in flight */
    _SSFFSSimUTInit(&sim, pu);
    _SSFFSSimUTZeroSector(&sim, 0);
    SSFFSSimSetEraseBusy(&sim, 5);
    SSF_ASSERT(SSFFSSimEraseStart(&sim, 0));
    SSF_ASSERT(SSFFSSimRead(&sim, 0, buf, sizeof(buf)));
    SSF_ASSERT(_SSFFSSimUTAllEqual(buf, sizeof(buf), 0xffu));
    SSF_ASSERT(SSFFSSimIsBusy(&sim) == false);
    SSF_ASSERT(SSFFSSimEraseStart(&sim, 0));
    SSF_ASSERT(SSFFSSimProgram(&sim, 0, zeros, 16));
    SSF_ASSERT(_SSFFSSimUTAllEqual(_ssfFSSimUTMem, 16, 0x00u));
    SSF_ASSERT(_SSFFSSimUTAllEqual(&_ssfFSSimUTMem[16], SSF_FS_SIM_UT_SECTOR_SIZE - 16u, 0xffu));
    _SSFFSSimUTZeroSector(&sim, 2);
    SSF_ASSERT(SSFFSSimEraseStart(&sim, 2u * SSF_FS_SIM_UT_SECTOR_SIZE));
    SSF_ASSERT(SSFFSSimEraseStart(&sim, 0));
    SSF_ASSERT(_SSFFSSimUTAllEqual(&_ssfFSSimUTMem[2u * SSF_FS_SIM_UT_SECTOR_SIZE],
                                   SSF_FS_SIM_UT_SECTOR_SIZE, 0xffu));
    SSF_ASSERT(_SSFFSSimUTAllEqual(_ssfFSSimUTMem, 16, 0x00u));
    SSF_ASSERT(SSFFSSimIsBusy(&sim));
    SSFFSSimGetCounters(&sim, &counters);
    SSF_ASSERT((counters.erases == 4) && (counters.busyWaits == 3) && (counters.busyPolls == 1));
    SSF_ASSERT(SSFFSSimRead(&sim, 0, buf, sizeof(buf)));
    SSF_ASSERT(_SSFFSSimUTAllEqual(_ssfFSSimUTMem, SSF_FS_SIM_UT_SECTOR_SIZE, 0xffu));
    SSFFSSimDeInit(&sim);

    /* Polls do not advance the cut or fail countdowns */
    _SSFFSSimUTInit(&sim, pu);
    SSFFSSimSetEraseBusy(&sim, 2);
    SSFFSSimCutAt(&sim, 1, SSF_FS_SIM_CUT_CLEAN);
    SSF_ASSERT(SSFFSSimEraseStart(&sim, 0));
    SSF_ASSERT(SSFFSSimIsBusy(&sim));
    SSF_ASSERT(SSFFSSimIsBusy(&sim));
    SSF_ASSERT(SSFFSSimIsBusy(&sim) == false);
    SSF_ASSERT(SSFFSSimProgram(&sim, 0, zeros, 16) == false);
    SSFFSSimPowerOn(&sim);
    SSFFSSimFailAt(&sim, 1);
    SSF_ASSERT(SSFFSSimEraseStart(&sim, 0));
    SSF_ASSERT(SSFFSSimIsBusy(&sim));
    SSF_ASSERT(SSFFSSimProgram(&sim, 0, zeros, 16) == false);
    SSF_ASSERT(SSFFSSimIsBusy(&sim) == false);
    SSFFSSimDeInit(&sim);

    /* An op-index cut or failure on the start acts at once, as with busy 0: nothing in flight */
    _SSFFSSimUTInit(&sim, pu);
    _SSFFSSimUTZeroSector(&sim, 0);
    SSFFSSimSetEraseBusy(&sim, 4);
    SSFFSSimCutAt(&sim, 0, SSF_FS_SIM_CUT_TORN);
    SSF_ASSERT(SSFFSSimEraseStart(&sim, 0) == false);
    SSF_ASSERT(SSFFSSimIsBusy(&sim) == false);
    SSF_ASSERT(_SSFFSSimUTAllEqual(_ssfFSSimUTMem, SSF_FS_SIM_UT_SECTOR_SIZE, 0xffu) == false);
    SSF_ASSERT(_SSFFSSimUTAllEqual(_ssfFSSimUTMem, SSF_FS_SIM_UT_SECTOR_SIZE, 0x00u) == false);
    memcpy(first, _ssfFSSimUTMem, sizeof(first));
    SSFFSSimPowerOn(&sim);
    SSF_ASSERT(SSFFSSimIsBusy(&sim) == false);
    SSFFSSimFailAt(&sim, 0);
    SSF_ASSERT(SSFFSSimEraseStart(&sim, 0) == false);
    SSF_ASSERT(SSFFSSimIsBusy(&sim) == false);
    SSF_ASSERT(memcmp(first, _ssfFSSimUTMem, sizeof(first)) == 0);
    SSFFSSimDeInit(&sim);

    /* CutNow tears an erase in flight as an op-index erase cut of the same kind (D123) */
    _SSFFSSimUTInit(&sim, pu);
    _SSFFSSimUTZeroSector(&sim, 0);
    SSFFSSimCutAt(&sim, 0, SSF_FS_SIM_CUT_TORN);
    SSF_ASSERT(SSFFSSimEraseStart(&sim, 0) == false);
    memcpy(first, _ssfFSSimUTMem, sizeof(first));
    SSFFSSimDeInit(&sim);
    _SSFFSSimUTInit(&sim, pu);
    _SSFFSSimUTZeroSector(&sim, 0);
    SSFFSSimSetEraseBusy(&sim, 4);
    SSF_ASSERT(SSFFSSimEraseStart(&sim, 0));
    SSF_ASSERT(SSFFSSimIsBusy(&sim));
    SSFFSSimCutNow(&sim, SSF_FS_SIM_CUT_TORN);
    SSF_ASSERT(memcmp(first, _ssfFSSimUTMem, sizeof(first)) == 0);
    SSF_ASSERT(SSFFSSimIsBusy(&sim) == false);
    SSF_ASSERT(SSFFSSimRead(&sim, 0, buf, sizeof(buf)) == false);
    SSF_ASSERT(_ssfFSSimUTEraseCounts[0] == 1);
    SSFFSSimGetCounters(&sim, &counters);
    SSF_ASSERT((counters.erases == 1) && (counters.busyWaits == 0));
    SSFFSSimPowerOn(&sim);
    SSF_ASSERT(SSFFSSimIsBusy(&sim) == false);
    SSF_ASSERT(SSFFSSimRead(&sim, 0, buf, sizeof(buf)));
    SSFFSSimDeInit(&sim);

    /* CutNow SPARSE: one bit per 64 bytes set to 1; CLEAN: the sector is unchanged */
    _SSFFSSimUTInit(&sim, pu);
    _SSFFSSimUTZeroSector(&sim, 0);
    SSFFSSimSetEraseBusy(&sim, 1);
    SSF_ASSERT(SSFFSSimEraseStart(&sim, 0));
    SSFFSSimCutNow(&sim, SSF_FS_SIM_CUT_SPARSE);
    SSF_ASSERT(_SSFFSSimUTBits(_ssfFSSimUTMem, SSF_FS_SIM_UT_SECTOR_SIZE) ==
               (SSF_FS_SIM_UT_SECTOR_SIZE / 64u));
    SSFFSSimPowerOn(&sim);
    SSF_ASSERT(SSFFSSimEraseStart(&sim, 0));
    SSF_ASSERT(SSFFSSimIsBusy(&sim));
    SSF_ASSERT(SSFFSSimIsBusy(&sim) == false);
    _SSFFSSimUTZeroSector(&sim, 0);
    SSF_ASSERT(SSFFSSimEraseStart(&sim, 0));
    SSFFSSimCutNow(&sim, SSF_FS_SIM_CUT_CLEAN);
    SSF_ASSERT(_SSFFSSimUTAllEqual(_ssfFSSimUTMem, SSF_FS_SIM_UT_SECTOR_SIZE, 0x00u));
    SSF_ASSERT(SSFFSSimEraseStart(&sim, 0) == false);
    SSFFSSimPowerOn(&sim);
    SSFFSSimDeInit(&sim);

    /* CutNow with nothing in flight only powers off */
    _SSFFSSimUTInit(&sim, pu);
    SSFFSSimCutNow(&sim, SSF_FS_SIM_CUT_TORN);
    SSF_ASSERT(_SSFFSSimUTAllEqual(_ssfFSSimUTMem, SSF_FS_SIM_UT_MEM_SIZE, 0xffu));
    SSF_ASSERT(SSFFSSimProgram(&sim, 0, zeros, 16) == false);
    SSFFSSimPowerOn(&sim);
    SSF_ASSERT(SSFFSSimProgram(&sim, 0, zeros, 16));

    /* Argument contracts; DeInit with an erase in flight */
    SSF_ASSERT_TEST(SSFFSSimSetEraseBusy(NULL, 1));
    SSF_ASSERT_TEST(SSFFSSimIsBusy(NULL));
    SSF_ASSERT_TEST(SSFFSSimCutNow(NULL, SSF_FS_SIM_CUT_CLEAN));
    SSF_ASSERT_TEST(SSFFSSimCutNow(&sim, SSF_FS_SIM_CUT_MAX));
    SSF_ASSERT_TEST(SSFFSSimCutNow(&sim, SSF_FS_SIM_CUT_MIN));
    SSFFSSimSetEraseBusy(&sim, 1);
    SSF_ASSERT(SSFFSSimEraseStart(&sim, SSF_FS_SIM_UT_SECTOR_SIZE));
    SSF_ASSERT_TEST(SSFFSSimDeInit(&sim));
    SSF_ASSERT(SSFFSSimIsBusy(&sim));
    SSF_ASSERT(SSFFSSimIsBusy(&sim) == false);
    SSFFSSimDeInit(&sim);
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests SSFFSSimFailKindAt() (audit 3 C00): LATE takes the op's effect and returns false;  */
/* SILENT returns true with no effect, also for an erase left in flight; CLEAN is FailAt.        */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSSimUTFailKinds(size_t pu)
{
    SSFFSSim_t sim;
    SSFFSSimCounters_t counters;
    uint8_t zeros[64];
    uint8_t buf[64];

    memset(zeros, 0, sizeof(zeros));

    /* LATE program: the bytes land, the op returns false and counts; the next op is normal */
    _SSFFSSimUTInit(&sim, pu);
    SSFFSSimFailKindAt(&sim, 1, SSF_FS_SIM_FAIL_LATE);
    SSF_ASSERT(SSFFSSimProgram(&sim, 0, zeros, 16));
    SSF_ASSERT(SSFFSSimProgram(&sim, 64, zeros, 16) == false);
    SSF_ASSERT(_SSFFSSimUTAllEqual(&_ssfFSSimUTMem[64], 16, 0x00u));
    SSF_ASSERT(SSFFSSimRead(&sim, 64, buf, 16) && _SSFFSSimUTAllEqual(buf, 16, 0x00u));
    SSFFSSimGetCounters(&sim, &counters);
    SSF_ASSERT((counters.programs == 2u) && (counters.bytesProgrammed == 32u));
    SSF_ASSERT(SSFFSSimProgram(&sim, 128, zeros, 16));
    SSFFSSimDeInit(&sim);

    /* SILENT program: true, nothing changes; the next op is normal */
    _SSFFSSimUTInit(&sim, pu);
    SSFFSSimFailKindAt(&sim, 0, SSF_FS_SIM_FAIL_SILENT);
    SSF_ASSERT(SSFFSSimProgram(&sim, 0, zeros, 16));
    SSF_ASSERT(_SSFFSSimUTAllEqual(_ssfFSSimUTMem, 16, 0xffu));
    SSF_ASSERT(SSFFSSimProgram(&sim, 0, zeros, 16));
    SSF_ASSERT(_SSFFSSimUTAllEqual(_ssfFSSimUTMem, 16, 0x00u));
    SSFFSSimDeInit(&sim);

    /* CLEAN through FailKindAt: false, no change, as SSFFSSimFailAt */
    _SSFFSSimUTInit(&sim, pu);
    SSFFSSimFailKindAt(&sim, 0, SSF_FS_SIM_FAIL_CLEAN);
    SSF_ASSERT(SSFFSSimProgram(&sim, 0, zeros, 16) == false);
    SSF_ASSERT(_SSFFSSimUTAllEqual(_ssfFSSimUTMem, 16, 0xffu));
    SSFFSSimDeInit(&sim);

    /* LATE erase: the sector is erased at once (even with busy polls set), false, counted */
    _SSFFSSimUTInit(&sim, pu);
    _SSFFSSimUTZeroSector(&sim, 1);
    SSFFSSimSetEraseBusy(&sim, 3);
    SSFFSSimFailKindAt(&sim, 0, SSF_FS_SIM_FAIL_LATE);
    SSF_ASSERT(SSFFSSimEraseStart(&sim, SSF_FS_SIM_UT_SECTOR_SIZE) == false);
    SSF_ASSERT(SSFFSSimIsBusy(&sim) == false);
    SSF_ASSERT(_SSFFSSimUTAllEqual(&_ssfFSSimUTMem[SSF_FS_SIM_UT_SECTOR_SIZE],
                                   SSF_FS_SIM_UT_SECTOR_SIZE, 0xffu));
    SSF_ASSERT(_ssfFSSimUTEraseCounts[1] == 1u);
    SSFFSSimDeInit(&sim);

    /* SILENT erase: true, the sector keeps its contents and unreadable marks, counted */
    _SSFFSSimUTInit(&sim, pu);
    _SSFFSSimUTZeroSector(&sim, 1);
    SSF_ASSERT(SSFFSSimSetUnreadable(&sim, SSF_FS_SIM_UT_SECTOR_SIZE));
    SSFFSSimFailKindAt(&sim, 0, SSF_FS_SIM_FAIL_SILENT);
    SSF_ASSERT(SSFFSSimEraseStart(&sim, SSF_FS_SIM_UT_SECTOR_SIZE));
    SSF_ASSERT(_SSFFSSimUTAllEqual(&_ssfFSSimUTMem[SSF_FS_SIM_UT_SECTOR_SIZE],
                                   SSF_FS_SIM_UT_SECTOR_SIZE, 0x00u));
    SSF_ASSERT(SSFFSSimRead(&sim, SSF_FS_SIM_UT_SECTOR_SIZE, buf, 1) == false);
    SSF_ASSERT(_ssfFSSimUTEraseCounts[1] == 1u);
    SSF_ASSERT(SSFFSSimEraseStart(&sim, SSF_FS_SIM_UT_SECTOR_SIZE));
    SSF_ASSERT(_SSFFSSimUTAllEqual(&_ssfFSSimUTMem[SSF_FS_SIM_UT_SECTOR_SIZE],
                                   SSF_FS_SIM_UT_SECTOR_SIZE, 0xffu));
    SSFFSSimDeInit(&sim);

    /* SILENT erase in flight: busy as usual, completes with no effect by poll or by wait */
    _SSFFSSimUTInit(&sim, pu);
    _SSFFSSimUTZeroSector(&sim, 1);
    _SSFFSSimUTZeroSector(&sim, 2);
    SSFFSSimSetEraseBusy(&sim, 2);
    SSFFSSimFailKindAt(&sim, 0, SSF_FS_SIM_FAIL_SILENT);
    SSF_ASSERT(SSFFSSimEraseStart(&sim, SSF_FS_SIM_UT_SECTOR_SIZE));
    SSF_ASSERT(SSFFSSimIsBusy(&sim));
    SSF_ASSERT(SSFFSSimIsBusy(&sim));
    SSF_ASSERT(SSFFSSimIsBusy(&sim) == false);
    SSF_ASSERT(_SSFFSSimUTAllEqual(&_ssfFSSimUTMem[SSF_FS_SIM_UT_SECTOR_SIZE],
                                   SSF_FS_SIM_UT_SECTOR_SIZE, 0x00u));
    SSFFSSimFailKindAt(&sim, 0, SSF_FS_SIM_FAIL_SILENT);
    SSF_ASSERT(SSFFSSimEraseStart(&sim, 2u * SSF_FS_SIM_UT_SECTOR_SIZE));
    SSF_ASSERT(SSFFSSimRead(&sim, 2u * SSF_FS_SIM_UT_SECTOR_SIZE, buf, 16));
    SSF_ASSERT(_SSFFSSimUTAllEqual(buf, 16, 0x00u));
    SSF_ASSERT(SSFFSSimIsBusy(&sim) == false);

    /* The next erase in flight is a real one again */
    SSF_ASSERT(SSFFSSimEraseStart(&sim, SSF_FS_SIM_UT_SECTOR_SIZE));
    SSF_ASSERT(SSFFSSimRead(&sim, SSF_FS_SIM_UT_SECTOR_SIZE, buf, 16));
    SSF_ASSERT(_SSFFSSimUTAllEqual(buf, 16, 0xffu));

    /* A cut of a silent erase in flight has no effect: it was never erasing */
    _SSFFSSimUTZeroSector(&sim, 3);
    SSFFSSimFailKindAt(&sim, 0, SSF_FS_SIM_FAIL_SILENT);
    SSF_ASSERT(SSFFSSimEraseStart(&sim, 3u * SSF_FS_SIM_UT_SECTOR_SIZE));
    SSFFSSimCutNow(&sim, SSF_FS_SIM_CUT_TORN);
    SSF_ASSERT(_SSFFSSimUTAllEqual(&_ssfFSSimUTMem[3u * SSF_FS_SIM_UT_SECTOR_SIZE],
                                   SSF_FS_SIM_UT_SECTOR_SIZE, 0x00u));
    SSFFSSimPowerOn(&sim);
    SSFFSSimDeInit(&sim);

    /* A cut on the same op overrides the failure, as with SSFFSSimFailAt */
    _SSFFSSimUTInit(&sim, pu);
    SSFFSSimFailKindAt(&sim, 0, SSF_FS_SIM_FAIL_SILENT);
    SSFFSSimCutAt(&sim, 0, SSF_FS_SIM_CUT_CLEAN);
    SSF_ASSERT(SSFFSSimProgram(&sim, 0, zeros, 16) == false);
    SSF_ASSERT(_SSFFSSimUTAllEqual(_ssfFSSimUTMem, 16, 0xffu));
    SSFFSSimPowerOn(&sim);

    /* Argument contracts */
    SSF_ASSERT_TEST(SSFFSSimFailKindAt(NULL, 0, SSF_FS_SIM_FAIL_LATE));
    SSF_ASSERT_TEST(SSFFSSimFailKindAt(&sim, 0, SSF_FS_SIM_FAIL_MIN));
    SSF_ASSERT_TEST(SSFFSSimFailKindAt(&sim, 0, SSF_FS_SIM_FAIL_MAX));
    SSFFSSimDeInit(&sim);
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests the per-unit program record (C08): a unit takes one reported program between       */
/* erases whatever its data, and a flip in a programmed byte exempts nothing (A1-01).            */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSSimUTTrackUnits(size_t pu)
{
    static uint8_t map[((SSF_FS_SIM_UT_MEM_SIZE / 1u) + 7u) / 8u];
    SSFFSSim_t sim;
    uint8_t ones[32];
    uint8_t data[32];
    size_t need = ((SSF_FS_SIM_UT_MEM_SIZE / pu) + 7u) / 8u;

    memset(ones, 0xff, sizeof(ones));
    _SSFFSSimUTInit(&sim, pu);
    SSF_ASSERT_TEST(SSFFSSimTrackUnits(NULL, map, need));
    SSF_ASSERT_TEST(SSFFSSimTrackUnits(&sim, map, need - 1u));

    /* Untracked, a program of all 0xFF leaves no trace */
    SSF_ASSERT(SSFFSSimProgram(&sim, 0, ones, 16));
    SSF_ASSERT(SSFFSSimProgram(&sim, 0, ones, 16));

    /* Tracked, the second program of a unit traps; its neighbours and an erase do not */
    memset(map, 0xff, sizeof(map));
    SSFFSSimTrackUnits(&sim, map, need);
    SSF_ASSERT(SSFFSSimProgram(&sim, 0, ones, 16));
    SSF_ASSERT_TEST(SSFFSSimProgram(&sim, 0, ones, 16));
    SSF_ASSERT_TEST(SSFFSSimProgram(&sim, (uint32_t)(16u - pu), ones, pu));
    SSF_ASSERT(SSFFSSimProgram(&sim, 16, ones, 16));
    SSF_ASSERT(SSFFSSimProgram(&sim, SSF_FS_SIM_UT_SECTOR_SIZE, ones, 16));
    SSF_ASSERT(SSFFSSimEraseStart(&sim, 0));
    SSF_ASSERT(SSFFSSimProgram(&sim, 0, ones, 32));
    SSF_ASSERT_TEST(SSFFSSimProgram(&sim, SSF_FS_SIM_UT_SECTOR_SIZE, ones, 16));

    /* Reported programmed with no effect counts; reported failed, or cut, does not */
    SSFFSSimFailKindAt(&sim, 0, SSF_FS_SIM_FAIL_SILENT);
    SSF_ASSERT(SSFFSSimProgram(&sim, 64, ones, 16));
    SSF_ASSERT_TEST(SSFFSSimProgram(&sim, 64, ones, 16));
    SSFFSSimFailKindAt(&sim, 0, SSF_FS_SIM_FAIL_LATE);
    SSF_ASSERT(SSFFSSimProgram(&sim, 96, ones, 16) == false);
    SSFFSSimFailKindAt(&sim, 0, SSF_FS_SIM_FAIL_CLEAN);
    SSF_ASSERT(SSFFSSimProgram(&sim, 96, ones, 16) == false);
    SSFFSSimCutAt(&sim, 0, SSF_FS_SIM_CUT_TORN);
    SSF_ASSERT(SSFFSSimProgram(&sim, 96, ones, 16) == false);
    SSFFSSimPowerOn(&sim);
    SSF_ASSERT(SSFFSSimProgram(&sim, 96, ones, 16));
    SSF_ASSERT_TEST(SSFFSSimProgram(&sim, 96, ones, 16));

    /* An erase cut part way forgets its sector's units too */
    SSFFSSimCutAt(&sim, 0, SSF_FS_SIM_CUT_SPARSE);
    SSF_ASSERT(SSFFSSimEraseStart(&sim, 0) == false);
    SSFFSSimPowerOn(&sim);
    SSF_ASSERT(_SSFFSSimUTAllEqual(_ssfFSSimUTMem, 128, 0xffu));
    SSF_ASSERT(SSFFSSimProgram(&sim, 0, ones, 16));

    /* Stopped, nothing is trapped */
    SSFFSSimTrackUnits(&sim, NULL, 0);
    SSF_ASSERT(SSFFSSimProgram(&sim, 0, ones, 16));
    SSFFSSimDeInit(&sim);

    /* A 1 -> 0 flip in a byte that was programmed does not let its unit be programmed again; */
    /* nor does a 0 -> 1 flip. One in an erased byte does                                    */
    _SSFFSSimUTInit(&sim, pu);
    memset(data, 0xff, sizeof(data));
    data[0] = 0x7fu;
    SSF_ASSERT(SSFFSSimProgram(&sim, 0, data, 16));
    SSFFSSimFlipBit(&sim, 0, 0);
    SSF_ASSERT_TEST(SSFFSSimProgram(&sim, 0, ones, 16));
    SSFFSSimFlipBit(&sim, 0, 7);
    SSF_ASSERT_TEST(SSFFSSimProgram(&sim, 0, ones, 16));
    SSFFSSimFlipBit(&sim, 64, 3);
    SSF_ASSERT(SSFFSSimProgram(&sim, 64, ones, 16));

    /* A cut program forgets the decay under it: the byte is then one a program touched */
    SSFFSSimFlipBit(&sim, 128, 3);
    SSFFSSimCutAt(&sim, 0, SSF_FS_SIM_CUT_TORN);
    SSF_ASSERT(SSFFSSimProgram(&sim, 128, ones, 16) == false);
    SSFFSSimPowerOn(&sim);
    SSF_ASSERT_TEST(SSFFSSimProgram(&sim, 128, ones, 16));
    SSFFSSimDeInit(&sim);
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests that the per-unit program record forgets a unit that reads erased at every kind of */
/* simulated fault and at power-on, and at nothing else: after a fault a module may take such a  */
/* unit for an erased one and program it (C08's limit).                                          */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSSimUTTrackFaults(size_t pu)
{
    static uint8_t map[((SSF_FS_SIM_UT_MEM_SIZE / 1u) + 7u) / 8u];
    SSFFSSim_t sim;
    uint8_t ones[16];
    uint8_t buf[16];
    uint8_t how;
    uint8_t n;
    const uint32_t farAddr = 2u * SSF_FS_SIM_UT_SECTOR_SIZE;

    memset(ones, 0xff, sizeof(ones));
    _SSFFSSimUTInit(&sim, pu);
    SSFFSSimTrackUnits(&sim, map, sizeof(map));
    SSF_ASSERT(SSFFSSimProgram(&sim, 0, ones, 16));
    for (how = 0; how < 9u; how++)
    {
        /* Reads, programs and erases that go well forget nothing */
        SSF_ASSERT(SSFFSSimRead(&sim, 0, buf, 16));
        SSF_ASSERT(SSFFSSimProgram(&sim, 64u + (16u * how), ones, 16));
        SSF_ASSERT(SSFFSSimEraseStart(&sim, SSF_FS_SIM_UT_SECTOR_SIZE));
        SSF_ASSERT_TEST(SSFFSSimProgram(&sim, 0, ones, 16));
        switch (how)
        {
        case 0:
            /* A read in an outage */
            SSFFSSimReadOutageAt(&sim, 0, 1);
            SSF_ASSERT(SSFFSSimRead(&sim, farAddr, buf, 16) == false);
            break;
        case 1:
            /* A read that fails */
            SSFFSSimReadFaultAt(&sim, farAddr, 0, SSF_FS_SIM_READ_FAULT_FAIL);
            SSF_ASSERT(SSFFSSimRead(&sim, farAddr, buf, 16) == false);
            break;
        case 2:
            /* A read with a wrong bit */
            SSF_ASSERT(SSFFSSimReadFaultAdd(&sim, farAddr, 0, SSF_FS_SIM_READ_FAULT_FLIP, 2));
            SSF_ASSERT(SSFFSSimRead(&sim, farAddr, buf, 16));
            SSF_ASSERT(buf[0] == 0xfbu);
            break;
        case 3:
            /* A program that fails with no effect */
            SSFFSSimFailKindAt(&sim, 0, SSF_FS_SIM_FAIL_CLEAN);
            SSF_ASSERT(SSFFSSimProgram(&sim, farAddr, ones, 16) == false);
            break;
        case 4:
            /* An erase that fails */
            SSFFSSimFailKindAt(&sim, 0, SSF_FS_SIM_FAIL_CLEAN);
            SSF_ASSERT(SSFFSSimEraseStart(&sim, farAddr) == false);
            break;
        case 5:
            /* A flipped bit; the program over it does not read back as written, a fault too */
            SSFFSSimFlipBit(&sim, farAddr + 32u, 1);
            SSF_ASSERT(SSFFSSimProgram(&sim, 0, ones, 16));
            SSF_ASSERT_TEST(SSFFSSimProgram(&sim, 0, ones, 16));
            SSF_ASSERT(SSFFSSimProgram(&sim, farAddr + 32u, ones, 16));
            break;
        case 6:
            /* Power off between ops, and on again */
            SSFFSSimCutNow(&sim, SSF_FS_SIM_CUT_CLEAN);
            SSFFSSimPowerOn(&sim);
            break;
        case 7:
            /* A read of a marginal bit that came back wrong */
            SSF_ASSERT(SSFFSSimSetMarginal(&sim, farAddr + 64u, 0));
            SSF_ASSERT_TEST(SSFFSSimProgram(&sim, 0, ones, 16));
            do { SSF_ASSERT(SSFFSSimRead(&sim, farAddr + 64u, buf, 1)); } while (buf[0] == 0xffu);
            break;
        default:
            /* A read of an unreadable unit */
            SSF_ASSERT(SSFFSSimSetUnreadable(&sim, farAddr + 128u));
            SSF_ASSERT_TEST(SSFFSSimProgram(&sim, 0, ones, 16));
            SSF_ASSERT(SSFFSSimRead(&sim, farAddr + 128u, buf, 16) == false);
            break;
        }
        /* Forgotten: the unit takes a program again, once */
        SSF_ASSERT(SSFFSSimProgram(&sim, 0, ones, 16));
        SSF_ASSERT_TEST(SSFFSSimProgram(&sim, 0, ones, 16));
    }

    /* An erase that fails part way with power on: a unit it left reading erased is one again */
    memset(buf, 0xff, sizeof(buf));
    buf[0] = 0xfeu;
    for (how = 0; how < 16u; how++)
    { SSF_ASSERT(SSFFSSimProgram(&sim, farAddr + 256u + (16u * how), buf, 16)); }
    SSFFSSimFailKindAt(&sim, 0, SSF_FS_SIM_FAIL_TORN);
    SSF_ASSERT(SSFFSSimEraseStart(&sim, farAddr) == false);
    n = 0;
    for (how = 0; how < 16u; how++)
    {
        if (_ssfFSSimUTMem[farAddr + 256u + (16u * how)] != 0xffu) continue;
        SSF_ASSERT(SSFFSSimProgram(&sim, farAddr + 256u + (16u * how), ones, 16));
        n++;
    }
    SSF_ASSERT((n > 0u) && (n < 16u));
    SSFFSSimDeInit(&sim);
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests the faults added for A1-02, A1-03 and A1-06: a unit that fails every program, a    */
/* failure with part of its bits landed and power on, an erase cut that clears bits, and         */
/* marginal bits that hold one value for a power cycle.                                          */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSSimUTMoreFaults(size_t pu)
{
    SSFFSSim_t sim;
    SSFFSSimCounters_t counters;
    uint8_t data[128];
    uint8_t old[SSF_FS_SIM_UT_SECTOR_SIZE];
    uint8_t buf[4];
    uint32_t i;
    uint32_t cleared;
    uint32_t set;
    uint32_t highs;
    uint8_t v;
    bool isSame;

    memset(data, 0xa5, sizeof(data));
    SSF_ASSERT_TEST(SSFFSSimSetBadProgram(NULL, 0));
    _SSFFSSimUTInit(&sim, pu);
    SSF_ASSERT_TEST(SSFFSSimSetBadProgram(&sim, SSF_FS_SIM_UT_MEM_SIZE));
    SSF_ASSERT_TEST(SSFFSSimSetBadProgramKind(NULL, 0, SSF_FS_SIM_FAIL_CLEAN));
    SSF_ASSERT_TEST(SSFFSSimSetBadProgramKind(&sim, SSF_FS_SIM_UT_MEM_SIZE,
                                              SSF_FS_SIM_FAIL_CLEAN));
    SSF_ASSERT_TEST(SSFFSSimSetBadProgramKind(&sim, 0, SSF_FS_SIM_FAIL_LATE));
    SSF_ASSERT_TEST(SSFFSSimSetBadProgramKind(&sim, 0, SSF_FS_SIM_FAIL_SILENT));

    /* A torn failure lands part of the bits the op would clear and no other; power stays on */
    SSFFSSimFailKindAt(&sim, 0, SSF_FS_SIM_FAIL_TORN);
    SSF_ASSERT(SSFFSSimProgram(&sim, 0, data, sizeof(data)) == false);
    for (i = 0, cleared = 0; i < sizeof(data); i++)
    {
        SSF_ASSERT((_ssfFSSimUTMem[i] & data[i]) == data[i]);
        cleared += 8u - _SSFFSSimUTBits(&_ssfFSSimUTMem[i], 1);
    }
    SSF_ASSERT((cleared > 0) && (cleared < (4u * sizeof(data))));
    SSFFSSimGetCounters(&sim, &counters);
    SSF_ASSERT((counters.programs == 1u) && (counters.bytesProgrammed == sizeof(data)));
    SSF_ASSERT(SSFFSSimProgram(&sim, 256, data, 16));
    SSF_ASSERT(SSFFSSimRead(&sim, 256, buf, 4) && (buf[0] == 0xa5u));

    /* So does a torn failure of an erase: some of the sector's 0 bits are set */
    SSF_ASSERT(SSFFSSimEraseStart(&sim, 0));
    memset(old, 0, sizeof(old));
    for (i = 0; i < sizeof(old); i += 64u) SSF_ASSERT(SSFFSSimProgram(&sim, i, old, 64));
    SSFFSSimFailKindAt(&sim, 0, SSF_FS_SIM_FAIL_TORN);
    SSF_ASSERT(SSFFSSimEraseStart(&sim, 0) == false);
    set = _SSFFSSimUTBits(_ssfFSSimUTMem, SSF_FS_SIM_UT_SECTOR_SIZE);
    SSF_ASSERT((set > 0) && (set < (8u * SSF_FS_SIM_UT_SECTOR_SIZE)));
    SSF_ASSERT(_ssfFSSimUTEraseCounts[0] == 2u);
    SSF_ASSERT(SSFFSSimEraseStart(&sim, 0));
    SSF_ASSERT(_SSFFSSimUTAllEqual(_ssfFSSimUTMem, SSF_FS_SIM_UT_SECTOR_SIZE, 0xffu));

    /* A unit that fails every program: any program that touches it, also after an erase; */
    /* its neighbours program                                                               */
    SSF_ASSERT(SSFFSSimSetBadProgram(&sim, (uint32_t)(64u + (pu - 1u))));
    SSF_ASSERT(SSFFSSimSetBadProgram(&sim, 64u));
    for (i = 0; i < 3u; i++)
    {
        SSF_ASSERT(SSFFSSimProgram(&sim, 64, data, 16) == false);
        SSF_ASSERT(SSFFSSimRead(&sim, 64, buf, 4));
        SSF_ASSERT(SSFFSSimProgram(&sim, 80, data, 16));
        SSF_ASSERT(SSFFSSimProgram(&sim, 48, data, 16));
        SSF_ASSERT(SSFFSSimEraseStart(&sim, 0));
    }
    for (i = 1; i < SSF_FS_SIM_MAX_BAD_PROGRAM; i++)
    { SSF_ASSERT(SSFFSSimSetBadProgram(&sim, 256u + (i * 16u))); }
    SSF_ASSERT(SSFFSSimSetBadProgram(&sim, 400) == false);
    SSF_ASSERT(SSFFSSimSetBadProgram(&sim, 64));
    /* A cut on such a unit is still a cut */
    SSFFSSimCutAt(&sim, 0, SSF_FS_SIM_CUT_CLEAN);
    SSF_ASSERT(SSFFSSimProgram(&sim, 64, data, 16) == false);
    SSF_ASSERT(SSFFSSimRead(&sim, 0, buf, 4) == false);
    SSFFSSimPowerOn(&sim);
    SSF_ASSERT(_SSFFSSimUTAllEqual(&_ssfFSSimUTMem[64], 16, 0xffu));

    /* The same unit made to fail with nothing landed, though the table is full; also after an */
    /* erase, where it is one of many units, and with a torn one in the same program           */
    SSF_ASSERT(SSFFSSimSetBadProgramKind(&sim, 64, SSF_FS_SIM_FAIL_CLEAN));
    SSF_ASSERT(SSFFSSimSetBadProgramKind(&sim, 400, SSF_FS_SIM_FAIL_CLEAN) == false);
    memset(old, 0, sizeof(old));
    for (i = 0; i < 3u; i++)
    {
        SSF_ASSERT(SSFFSSimEraseStart(&sim, 0));
        SSF_ASSERT(SSFFSSimProgram(&sim, 64, data, 16) == false);
        SSF_ASSERT(SSFFSSimProgram(&sim, 0, old, 288) == false);
        SSF_ASSERT(_SSFFSSimUTAllEqual(_ssfFSSimUTMem, SSF_FS_SIM_UT_SECTOR_SIZE, 0xffu));
        SSF_ASSERT(SSFFSSimProgram(&sim, 80, data, 16));
    }
    /* An armed failure wins for one op; then torn again */
    SSF_ASSERT(SSFFSSimEraseStart(&sim, 0));
    SSFFSSimFailKindAt(&sim, 0, SSF_FS_SIM_FAIL_LATE);
    SSF_ASSERT(SSFFSSimProgram(&sim, 64, old, 16) == false);
    SSF_ASSERT(_SSFFSSimUTAllEqual(&_ssfFSSimUTMem[64], 16, 0));
    SSF_ASSERT(SSFFSSimEraseStart(&sim, 0));
    SSF_ASSERT(SSFFSSimSetBadProgramKind(&sim, 64, SSF_FS_SIM_FAIL_TORN));
    SSF_ASSERT(SSFFSSimProgram(&sim, 64, old, 16) == false);
    SSF_ASSERT(_SSFFSSimUTAllEqual(&_ssfFSSimUTMem[64], 16, 0xffu) == false);
    SSFFSSimDeInit(&sim);

    /* An erase cut that clears bits sets none; a program cut of that kind is torn */
    _SSFFSSimUTInit(&sim, pu);
    for (i = 0; i < SSF_FS_SIM_UT_SECTOR_SIZE; i += sizeof(data))
    { SSF_ASSERT(SSFFSSimProgram(&sim, i, data, sizeof(data))); }
    SSFFSSimCutAt(&sim, 0, SSF_FS_SIM_CUT_CLEARS);
    SSF_ASSERT(SSFFSSimEraseStart(&sim, 0) == false);
    for (i = 0, cleared = 0; i < SSF_FS_SIM_UT_SECTOR_SIZE; i++)
    {
        SSF_ASSERT((_ssfFSSimUTMem[i] & 0x5au) == 0);
        if (_ssfFSSimUTMem[i] != 0xa5u) cleared++;
    }
    SSF_ASSERT(cleared > (SSF_FS_SIM_UT_SECTOR_SIZE / 2u));
    SSF_ASSERT(SSFFSSimRead(&sim, 0, buf, 4) == false);
    SSFFSSimPowerOn(&sim);
    SSFFSSimCutAt(&sim, 0, SSF_FS_SIM_CUT_CLEARS);
    SSF_ASSERT(SSFFSSimProgram(&sim, SSF_FS_SIM_UT_SECTOR_SIZE, data, sizeof(data)) == false);
    for (i = 0, cleared = 0; i < sizeof(data); i++)
    {
        v = _ssfFSSimUTMem[SSF_FS_SIM_UT_SECTOR_SIZE + i];
        SSF_ASSERT((v & data[i]) == data[i]);
        if (v != 0xffu) cleared++;
    }
    SSF_ASSERT((cleared > 0) && (cleared < sizeof(data)));
    SSFFSSimPowerOn(&sim);
    SSFFSSimDeInit(&sim);

    /* A held marginal bit reads one value for a power cycle, and both over many; not held, */
    /* reads differ within one                                                              */
    _SSFFSSimUTInit(&sim, pu);
    SSF_ASSERT_TEST(SSFFSSimSetMarginalHold(NULL, true));
    SSFFSSimSetMarginalHold(&sim, true);
    SSF_ASSERT(SSFFSSimSetMarginal(&sim, 5, 2));
    SSF_ASSERT(SSFFSSimSetMarginal(&sim, 9, 0));
    for (i = 0, highs = 0; i < 64u; i++)
    {
        SSF_ASSERT(SSFFSSimRead(&sim, 5, &v, 1));
        for (set = 0; set < 20u; set++)
        { SSF_ASSERT(SSFFSSimRead(&sim, 5, buf, 1) && (buf[0] == v)); }
        if ((v & 0x04u) != 0) highs++;
        SSF_ASSERT((v | 0x04u) == 0xffu);
        SSFFSSimCutNow(&sim, SSF_FS_SIM_CUT_CLEAN);
        SSFFSSimPowerOn(&sim);
    }
    SSF_ASSERT((highs > 8u) && (highs < 56u));
    /* The bit a program of 0 settles is gone; the other keeps its own value */
    memset(data, 0xff, sizeof(data));
    data[5] = 0xfbu;
    for (i = 0, v = 0; (i < 64u) && (v != 0xffu); i++)
    {
        SSFFSSimCutNow(&sim, SSF_FS_SIM_CUT_CLEAN);
        SSFFSSimPowerOn(&sim);
        SSF_ASSERT(SSFFSSimRead(&sim, 9, &v, 1));
    }
    SSF_ASSERT(v == 0xffu);
    SSF_ASSERT(SSFFSSimProgram(&sim, 0, data, 16));
    for (i = 0; i < 20u; i++)
    {
        SSF_ASSERT(SSFFSSimRead(&sim, 5, buf, 1) && (buf[0] == 0xfbu));
        SSF_ASSERT(SSFFSSimRead(&sim, 9, buf, 1) && (buf[0] == v));
    }
    SSFFSSimSetMarginalHold(&sim, false);
    SSF_ASSERT(SSFFSSimRead(&sim, 9, &v, 1));
    for (i = 0, isSame = true; i < 64u; i++)
    { SSF_ASSERT(SSFFSSimRead(&sim, 9, buf, 1)); if (buf[0] != v) isSame = false; }
    SSF_ASSERT(isSame == false);
    SSFFSSimDeInit(&sim);
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests documented behaviours that no other case pinned (A1-07).                           */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSSimUTPinned(size_t pu)
{
    static uint8_t mem[65u * 16u];
    SSFFSSim_t sim;
    SSFFSSimCounters_t counters;
    uint8_t seed[SSF_PRNG_ENTROPY_SIZE];
    uint8_t data[128];
    uint8_t buf[32];
    uint32_t i;
    uint32_t n;
    uint32_t partial = 0;
    uint8_t kind;
    bool isTwo;

    memset(seed, 0, sizeof(seed));
    memset(data, 0xa5, sizeof(data));

    /* A torn or sparse program cut clears no bit the program would leave set; a torn erase */
    /* cut clears none at all                                                              */
    for (kind = 0; kind < 2u; kind++)
    {
        for (n = 0; n < 8u; n++)
        {
            _SSFFSSimUTInit(&sim, pu);
            seed[0] = (uint8_t)n;
            SSFFSSimSetSeed(&sim, seed, sizeof(seed));
            SSFFSSimCutAt(&sim, 0, (kind == 0) ? SSF_FS_SIM_CUT_TORN : SSF_FS_SIM_CUT_SPARSE);
            SSF_ASSERT(SSFFSSimProgram(&sim, 0, data, sizeof(data)) == false);
            for (i = 0; i < sizeof(data); i++)
            { SSF_ASSERT((_ssfFSSimUTMem[i] & data[i]) == data[i]); }
            /* A cut that takes effect counts as a program */
            SSFFSSimGetCounters(&sim, &counters);
            SSF_ASSERT((counters.programs == 1u) && (counters.bytesProgrammed == sizeof(data)));
            SSFFSSimPowerOn(&sim);
            SSF_ASSERT(SSFFSSimEraseStart(&sim, 0));
            for (i = 0; i < 512u; i += sizeof(data))
            { SSF_ASSERT(SSFFSSimProgram(&sim, i, data, sizeof(data))); }
            SSFFSSimCutAt(&sim, 0, SSF_FS_SIM_CUT_TORN);
            SSF_ASSERT(SSFFSSimEraseStart(&sim, 0) == false);
            for (i = 0; i < 512u; i++) SSF_ASSERT((_ssfFSSimUTMem[i] & 0xa5u) == 0xa5u);
            SSFFSSimPowerOn(&sim);
            SSFFSSimDeInit(&sim);
        }
    }

    /* A clean cut and a clean failure of a program count nothing */
    _SSFFSSimUTInit(&sim, pu);
    SSFFSSimCutAt(&sim, 0, SSF_FS_SIM_CUT_CLEAN);
    SSF_ASSERT(SSFFSSimProgram(&sim, 0, data, 16) == false);
    SSFFSSimPowerOn(&sim);
    SSFFSSimFailAt(&sim, 0);
    SSF_ASSERT(SSFFSSimProgram(&sim, 0, data, 16) == false);
    SSFFSSimGetCounters(&sim, &counters);
    SSF_ASSERT((counters.programs == 0) && (counters.bytesProgrammed == 0));
    SSFFSSimDeInit(&sim);

    /* A prefix cut lands the byte at the cut in part: in some seed it is neither old nor new */
    memset(data, 0, sizeof(data));
    for (n = 0; n < 32u; n++)
    {
        _SSFFSSimUTInit(&sim, pu);
        seed[0] = (uint8_t)n;
        SSFFSSimSetSeed(&sim, seed, sizeof(seed));
        SSFFSSimCutAt(&sim, 0, SSF_FS_SIM_CUT_PREFIX);
        SSF_ASSERT(SSFFSSimProgram(&sim, 0, data, sizeof(data)) == false);
        for (i = 0; (i < sizeof(data)) && (_ssfFSSimUTMem[i] == 0); i++) { }
        if ((i < sizeof(data)) && (_ssfFSSimUTMem[i] != 0xffu)) partial++;
        for (i++; i < sizeof(data); i++) SSF_ASSERT(_ssfFSSimUTMem[i] == 0xffu);
        SSFFSSimPowerOn(&sim);
        SSFFSSimDeInit(&sim);
    }
    SSF_ASSERT(partial > 8u);

    /* A read that starts inside an unreadable unit fails; an erase clears its own sector's */
    /* marks only; a failed read writes no more than its length                             */
    _SSFFSSimUTInit(&sim, pu);
    SSF_ASSERT(SSFFSSimSetUnreadable(&sim, 32));
    isTwo = SSFFSSimSetUnreadable(&sim, SSF_FS_SIM_UT_SECTOR_SIZE + 32u);
    SSF_ASSERT(isTwo == (SSF_FS_SIM_MAX_UNREADABLE > 1u));
    memset(buf, 0x33, sizeof(buf));
    SSF_ASSERT(SSFFSSimRead(&sim, (uint32_t)(32u + (pu - 1u)), buf, 1) == false);
    SSF_ASSERT(SSFFSSimRead(&sim, (uint32_t)(32u + pu), buf, 1));
    SSF_ASSERT(SSFFSSimEraseStart(&sim, 0));
    SSF_ASSERT(SSFFSSimRead(&sim, 32, buf, 16));
    SSF_ASSERT(SSFFSSimRead(&sim, SSF_FS_SIM_UT_SECTOR_SIZE + 32u, buf, 1) == (isTwo == false));
    SSF_ASSERT(SSFFSSimSetUnreadable(&sim, SSF_FS_SIM_UT_SECTOR_SIZE + 32u));
    SSF_ASSERT(SSFFSSimEraseStart(&sim, 0));
    SSF_ASSERT(SSFFSSimRead(&sim, SSF_FS_SIM_UT_SECTOR_SIZE + 32u, buf, 1) == false);
    memset(buf, 0x33, sizeof(buf));
    SSFFSSimReadFaultAt(&sim, 4, 0, SSF_FS_SIM_READ_FAULT_FAIL);
    SSF_ASSERT(SSFFSSimRead(&sim, 0, buf, 16) == false);
    SSF_ASSERT(_SSFFSSimUTAllEqual(&buf[16], sizeof(buf) - 16u, 0x33u));
    SSFFSSimDeInit(&sim);

    /* A program past the device traps on its range, with erased memory beyond it too */
    memset(&sim, 0, sizeof(sim));
    memset(_ssfFSSimUTMem, 0xff, sizeof(_ssfFSSimUTMem));
    SSFFSSimInit(&sim, _ssfFSSimUTMem, sizeof(_ssfFSSimUTMem), SSF_FS_SIM_UT_SECTORS - 1u,
                 SSF_FS_SIM_UT_SECTOR_SIZE, pu, NULL);
    memset(data, 0xa5, sizeof(data));
    i = (SSF_FS_SIM_UT_SECTORS - 1u) * SSF_FS_SIM_UT_SECTOR_SIZE;
    SSF_ASSERT_TEST(SSFFSSimProgram(&sim, i - 16u, data, 32));
    SSF_ASSERT_TEST(SSFFSSimProgram(&sim, i, data, 16));
    SSF_ASSERT(SSFFSSimProgram(&sim, i - 16u, data, 16));
    SSF_ASSERT(_ssfFSSimUTMem[i] == 0xffu);
    SSFFSSimDeInit(&sim);

    /* A device over 4 GB is refused before its memory is touched */
    memset(&sim, 0, sizeof(sim));
    SSF_ASSERT_TEST(SSFFSSimInit(&sim, mem, SIZE_MAX, 65535u, 65536u + 16u, 16, NULL));

    /* Only the first SSF_FS_SIM_MAX_BAD_ERASE sectors take a bad erase mark */
    SSFFSSimInit(&sim, mem, sizeof(mem), 65u, 16u, pu, NULL);
    SSF_ASSERT(SSFFSSimSetBadErase(&sim, (SSF_FS_SIM_MAX_BAD_ERASE - 1u) * 16u));
    SSF_ASSERT(SSFFSSimSetBadErase(&sim, SSF_FS_SIM_MAX_BAD_ERASE * 16u) == false);
    SSF_ASSERT(SSFFSSimEraseStart(&sim, (SSF_FS_SIM_MAX_BAD_ERASE - 1u) * 16u) == false);
    SSF_ASSERT(SSFFSSimEraseStart(&sim, SSF_FS_SIM_MAX_BAD_ERASE * 16u));
    SSFFSSimDeInit(&sim);
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests SSFFSSimDisarm(): an armed cut, failure, read fault and read outage never fire;    */
/* the device's own condition (an unreadable unit, a bad sector) and its contents stay; a fault  */
/* armed afterwards fires.                                                                       */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSSimUTDisarm(size_t pu)
{
    SSFFSSim_t sim;
    SSFFSSimCounters_t counters;
    uint8_t data[16];
    uint8_t buf[16];
    uint32_t i;

    memset(data, 0xa5, sizeof(data));
    _SSFFSSimUTInit(&sim, pu);
    SSF_ASSERT_TEST(SSFFSSimDisarm(NULL));
    SSFFSSimDisarm(&sim);                                   /* Nothing armed: no effect */
    SSF_ASSERT(SSFFSSimProgram(&sim, 0, data, sizeof(data)));
    SSF_ASSERT(SSFFSSimSetUnreadable(&sim, SSF_FS_SIM_UT_SECTOR_SIZE));
    SSF_ASSERT(SSFFSSimSetBadErase(&sim, 2u * SSF_FS_SIM_UT_SECTOR_SIZE));

    SSFFSSimCutAt(&sim, 1, SSF_FS_SIM_CUT_TORN);
    SSFFSSimFailKindAt(&sim, 2, SSF_FS_SIM_FAIL_LATE);
    SSFFSSimReadFaultAt(&sim, 0, 0, SSF_FS_SIM_READ_FAULT_FAIL);
    SSF_ASSERT(SSFFSSimReadFaultAdd(&sim, 1, 1, SSF_FS_SIM_READ_FAULT_FLIP, 3));
    SSFFSSimReadOutageAt(&sim, 3, 5);
    SSFFSSimDisarm(&sim);
    for (i = 0; i < 12u; i++)
    {
        SSF_ASSERT(SSFFSSimRead(&sim, 0, buf, sizeof(buf)));
        SSF_ASSERT(memcmp(buf, data, sizeof(buf)) == 0);
        SSF_ASSERT(SSFFSSimProgram(&sim, 16u * (i + 1u), data, sizeof(data)));
        SSF_ASSERT(SSFFSSimEraseStart(&sim, 3u * SSF_FS_SIM_UT_SECTOR_SIZE));
        while (SSFFSSimIsBusy(&sim)) { }
    }
    SSFFSSimGetCounters(&sim, &counters);
    SSF_ASSERT(counters.readFaults == 0);

    /* The device is as it was */
    SSF_ASSERT(SSFFSSimRead(&sim, SSF_FS_SIM_UT_SECTOR_SIZE, buf, sizeof(buf)) == false);
    SSF_ASSERT(SSFFSSimEraseStart(&sim, 2u * SSF_FS_SIM_UT_SECTOR_SIZE) == false);

    /* Each kind armed again fires */
    SSFFSSimReadFaultAt(&sim, 0, 0, SSF_FS_SIM_READ_FAULT_FAIL);
    SSF_ASSERT(SSFFSSimRead(&sim, 0, buf, sizeof(buf)) == false);
    SSFFSSimReadOutageAt(&sim, 0, 1);
    SSF_ASSERT(SSFFSSimRead(&sim, 0, buf, sizeof(buf)) == false);
    SSF_ASSERT(SSFFSSimRead(&sim, 0, buf, sizeof(buf)));
    SSFFSSimFailAt(&sim, 0);
    SSF_ASSERT(SSFFSSimProgram(&sim, 256, data, sizeof(data)) == false);
    SSFFSSimCutAt(&sim, 0, SSF_FS_SIM_CUT_CLEAN);
    SSF_ASSERT(SSFFSSimProgram(&sim, 256, data, sizeof(data)) == false);

    /* It does not power the device on */
    SSFFSSimDisarm(&sim);
    SSF_ASSERT(SSFFSSimRead(&sim, 0, buf, sizeof(buf)) == false);
    SSFFSSimPowerOn(&sim);
    SSF_ASSERT(SSFFSSimRead(&sim, 0, buf, sizeof(buf)));
    SSFFSSimDeInit(&sim);
    SSF_ASSERT_TEST(SSFFSSimDisarm(&sim));
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests that an armed failure wins over a bad unit and over a bad sector, each kind with   */
/* its own effect, and that the mark still holds on the next op (C1-01).                         */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSSimUTArmedWins(size_t pu)
{
    SSFFSSim_t sim;
    SSFFSSimCounters_t counters;
    uint8_t zeros[16];
    uint32_t sector = SSF_FS_SIM_UT_SECTOR_SIZE;
    uint32_t bits;
    uint32_t i;

    memset(zeros, 0, sizeof(zeros));
    _SSFFSSimUTInit(&sim, pu);
    SSF_ASSERT(SSFFSSimSetBadProgram(&sim, 64));

    /* CLEAN: false, nothing lands, not counted */
    SSFFSSimFailKindAt(&sim, 0, SSF_FS_SIM_FAIL_CLEAN);
    SSF_ASSERT(SSFFSSimProgram(&sim, 64, zeros, sizeof(zeros)) == false);
    SSF_ASSERT(_SSFFSSimUTAllEqual(&_ssfFSSimUTMem[64], sizeof(zeros), 0xffu));
    SSFFSSimGetCounters(&sim, &counters);
    SSF_ASSERT(counters.programs == 0);

    /* SILENT: true, nothing lands */
    SSFFSSimFailKindAt(&sim, 0, SSF_FS_SIM_FAIL_SILENT);
    SSF_ASSERT(SSFFSSimProgram(&sim, 64, zeros, sizeof(zeros)));
    SSF_ASSERT(_SSFFSSimUTAllEqual(&_ssfFSSimUTMem[64], sizeof(zeros), 0xffu));

    /* The failure was spent on its own op: the unit fails the next program torn, as marked */
    SSF_ASSERT(SSFFSSimProgram(&sim, 64, zeros, sizeof(zeros)) == false);
    bits = _SSFFSSimUTBits(&_ssfFSSimUTMem[64], sizeof(zeros));
    SSF_ASSERT((bits > 0) && (bits < (8u * sizeof(zeros))));
    SSF_ASSERT(SSFFSSimEraseStart(&sim, 0));

    /* LATE: false, all of it lands */
    SSFFSSimFailKindAt(&sim, 0, SSF_FS_SIM_FAIL_LATE);
    SSF_ASSERT(SSFFSSimProgram(&sim, 64, zeros, sizeof(zeros)) == false);
    SSF_ASSERT(_SSFFSSimUTAllEqual(&_ssfFSSimUTMem[64], sizeof(zeros), 0));
    SSF_ASSERT(SSFFSSimEraseStart(&sim, 0));

    /* TORN: as the mark; a failure armed for a later op waits for it */
    SSFFSSimFailKindAt(&sim, 0, SSF_FS_SIM_FAIL_TORN);
    SSF_ASSERT(SSFFSSimProgram(&sim, 64, zeros, sizeof(zeros)) == false);
    bits = _SSFFSSimUTBits(&_ssfFSSimUTMem[64], sizeof(zeros));
    SSF_ASSERT((bits > 0) && (bits < (8u * sizeof(zeros))));
    SSF_ASSERT(SSFFSSimEraseStart(&sim, 0));
    SSFFSSimFailKindAt(&sim, 1, SSF_FS_SIM_FAIL_SILENT);
    SSF_ASSERT(SSFFSSimProgram(&sim, 64, zeros, sizeof(zeros)) == false);
    SSF_ASSERT(SSFFSSimProgram(&sim, 128, zeros, sizeof(zeros)));
    SSF_ASSERT(_SSFFSSimUTAllEqual(&_ssfFSSimUTMem[128], sizeof(zeros), 0xffu));

    /* A bad sector: an erase with nothing armed fails with no effect */
    for (i = 0; i < 2u; i++) SSF_ASSERT(SSFFSSimProgram(&sim, sector + (i * 16u), zeros, 16));
    SSF_ASSERT(SSFFSSimSetBadErase(&sim, sector));
    SSFFSSimResetCounters(&sim);
    SSF_ASSERT(SSFFSSimEraseStart(&sim, sector) == false);
    SSF_ASSERT(_SSFFSSimUTAllEqual(&_ssfFSSimUTMem[sector], 32, 0));

    /* SILENT: true, no effect */
    SSFFSSimFailKindAt(&sim, 0, SSF_FS_SIM_FAIL_SILENT);
    SSF_ASSERT(SSFFSSimEraseStart(&sim, sector));
    SSF_ASSERT(_SSFFSSimUTAllEqual(&_ssfFSSimUTMem[sector], 32, 0));
    SSFFSSimGetCounters(&sim, &counters);
    SSF_ASSERT(counters.erases == 1u);

    /* TORN: false, part of the 0 bits set */
    SSFFSSimFailKindAt(&sim, 0, SSF_FS_SIM_FAIL_TORN);
    SSF_ASSERT(SSFFSSimEraseStart(&sim, sector) == false);
    bits = _SSFFSSimUTBits(&_ssfFSSimUTMem[sector], 32);
    SSF_ASSERT((bits > 0) && (bits < (8u * 32u)));

    /* CLEAN: false, no effect, not counted; then the mark again, the same */
    SSFFSSimFailKindAt(&sim, 0, SSF_FS_SIM_FAIL_CLEAN);
    SSF_ASSERT(SSFFSSimEraseStart(&sim, sector) == false);
    SSF_ASSERT(SSFFSSimEraseStart(&sim, sector) == false);
    SSF_ASSERT(_SSFFSSimUTBits(&_ssfFSSimUTMem[sector], 32) == bits);
    SSFFSSimGetCounters(&sim, &counters);
    SSF_ASSERT(counters.erases == 2u);

    /* LATE: false, the sector is erased */
    SSFFSSimFailKindAt(&sim, 0, SSF_FS_SIM_FAIL_LATE);
    SSF_ASSERT(SSFFSSimEraseStart(&sim, sector) == false);
    SSF_ASSERT(_SSFFSSimUTAllEqual(&_ssfFSSimUTMem[sector], SSF_FS_SIM_UT_SECTOR_SIZE, 0xffu));
    SSFFSSimDeInit(&sim);
}

/* --------------------------------------------------------------------------------------------- */
/* Cuts an erase, with the pattern of seed s, as a part that clears bits first, over a sector    */
/* whose last unit decayed. Returns true if the cut left that unit as decay did, and then a      */
/* program of it lands; false if the cut cleared bits of it, and then a program of it traps.     */
/* --------------------------------------------------------------------------------------------- */
static bool _SSFFSSimUTDecayClearsOne(size_t pu, uint32_t s)
{
    SSFFSSim_t sim;
    uint8_t seed[SSF_PRNG_ENTROPY_SIZE];
    uint8_t zeros[16];
    uint32_t at = SSF_FS_SIM_UT_SECTOR_SIZE - (uint32_t)pu;
    uint32_t k;
    bool isKept;

    memset(zeros, 0, sizeof(zeros));
    _SSFFSSimUTInit(&sim, pu);
    memset(seed, 0, sizeof(seed));
    seed[0] = (uint8_t)s;
    seed[1] = (uint8_t)(s >> 8);
    SSFFSSimSetSeed(&sim, seed, sizeof(seed));

    /* The last unit of sector 0 decays: one bit of each of its bytes, of 8 at most */
    for (k = 0; (k < pu) && (k < SSF_FS_SIM_MAX_DECAYED); k++) SSFFSSimFlipBit(&sim, at + k, 0);
    SSFFSSimCutAt(&sim, 0, SSF_FS_SIM_CUT_CLEARS);
    SSF_ASSERT(SSFFSSimEraseStart(&sim, 0) == false);
    SSFFSSimPowerOn(&sim);
    for (k = 0; k < pu; k++)
    { if (_ssfFSSimUTMem[at + k] != ((k < SSF_FS_SIM_MAX_DECAYED) ? 0xfeu : 0xffu)) break; }
    isKept = (k == pu);
    if (isKept) { SSF_ASSERT(SSFFSSimProgram(&sim, at, zeros, pu)); }
    else { SSF_ASSERT_TEST(SSFFSSimProgram(&sim, at, zeros, pu)); }
    SSFFSSimDeInit(&sim);
    return isKept;
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests a decayed erased byte under an erase cut that clears bits: where the cut changes   */
/* the byte a program of it traps, as of its neighbours; where it does not, a program still      */
/* lands (C1-05).                                                                                */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSSimUTDecayClears(size_t pu)
{
    uint32_t changed = 0;
    uint32_t kept = 0;
    uint32_t s;

    /* Program unit 1 reaches both; a unit of 16 bytes that the cut leaves alone is too rare */
    for (s = 0; (s < 4096u) && ((changed == 0) || ((kept == 0) && (pu == 1u))); s++)
    {
        if (_SSFFSSimUTDecayClearsOne(pu, s)) kept++;
        else changed++;
    }
    SSF_ASSERT((changed > 0) && ((kept > 0) || (pu > 1u)));
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests that every function traps an instance that is not initialized, with all else the   */
/* call takes as it should be, and that Init and DeInit leave nothing of what was there.         */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSSimUTInstance(void)
{
    static uint8_t map[SSF_FS_SIM_UT_MEM_SIZE / 8u];
    SSFFSSim_t sim;
    SSFFSSimCounters_t counters;
    uint8_t seed[SSF_PRNG_ENTROPY_SIZE];
    uint8_t buf[4];
    uint32_t magic;
    uint16_t count;
    size_t size;
    size_t pu;

    memset(seed, 0, sizeof(seed));
    memset(buf, 0, sizeof(buf));
    _SSFFSSimUTInit(&sim, 1);
    magic = sim.magic;
    sim.magic = magic ^ 1u;
    SSF_ASSERT_TEST(SSFFSSimDeInit(&sim));
    SSF_ASSERT_TEST(SSFFSSimRead(&sim, 0, buf, 1));
    SSF_ASSERT_TEST(SSFFSSimProgram(&sim, 0, buf, 1));
    SSF_ASSERT_TEST(SSFFSSimEraseStart(&sim, 0));
    SSF_ASSERT_TEST(SSFFSSimIsBusy(&sim));
    SSF_ASSERT_TEST(SSFFSSimSetEraseBusy(&sim, 0));
    SSF_ASSERT_TEST(SSFFSSimSetSeed(&sim, seed, sizeof(seed)));
    SSF_ASSERT_TEST(SSFFSSimCutAt(&sim, 0, SSF_FS_SIM_CUT_CLEAN));
    SSF_ASSERT_TEST(SSFFSSimCutNow(&sim, SSF_FS_SIM_CUT_CLEAN));
    SSF_ASSERT_TEST(SSFFSSimFailAt(&sim, 0));
    SSF_ASSERT_TEST(SSFFSSimFailKindAt(&sim, 0, SSF_FS_SIM_FAIL_CLEAN));
    sim.isReadFaultArmed = true;
    SSF_ASSERT_TEST(SSFFSSimReadFaultAt(&sim, 0, 0, SSF_FS_SIM_READ_FAULT_FAIL));
    SSF_ASSERT(sim.isReadFaultArmed);
    SSF_ASSERT_TEST(SSFFSSimReadFaultAdd(&sim, 0, 0, SSF_FS_SIM_READ_FAULT_FAIL, 0));
    SSF_ASSERT_TEST(SSFFSSimReadOutageAt(&sim, 0, 0));
    SSF_ASSERT_TEST(SSFFSSimDisarm(&sim));
    SSF_ASSERT_TEST(SSFFSSimPowerOn(&sim));
    SSF_ASSERT_TEST(SSFFSSimFlipBit(&sim, 0, 0));
    SSF_ASSERT_TEST(SSFFSSimSetUnreadable(&sim, 0));
    SSF_ASSERT_TEST(SSFFSSimSetBadErase(&sim, 0));
    SSF_ASSERT_TEST(SSFFSSimSetMarginal(&sim, 0, 0));
    SSF_ASSERT_TEST(SSFFSSimSetBadProgram(&sim, 0));
    SSF_ASSERT_TEST(SSFFSSimSetMarginalHold(&sim, true));
    SSF_ASSERT_TEST(SSFFSSimTrackUnits(&sim, map, sizeof(map)));
    SSF_ASSERT_TEST(SSFFSSimGetGeometry(&sim, &count, &size, &pu));
    SSF_ASSERT_TEST(SSFFSSimGetCounters(&sim, &counters));
    SSF_ASSERT_TEST(SSFFSSimResetCounters(&sim));
    sim.magic = magic;
    SSF_ASSERT_TEST(SSFFSSimGetCounters(NULL, &counters));
    SSF_ASSERT_TEST(SSFFSSimGetCounters(&sim, NULL));
    SSF_ASSERT_TEST(SSFFSSimResetCounters(NULL));
    SSF_ASSERT_TEST(SSFFSSimSetSeed(NULL, seed, sizeof(seed)));
    SSF_ASSERT_TEST(SSFFSSimFlipBit(NULL, 0, 0));
    SSF_ASSERT_TEST(SSFFSSimSetUnreadable(NULL, 0));

    /* DeInit zeroes the instance; Init, over anything but an instance in use, starts afresh. One */
    /* sector is a device                                                                         */
    SSFFSSimDeInit(&sim);
    SSF_ASSERT(_SSFFSSimUTAllEqual((const uint8_t *)&sim, sizeof(sim), 0));
    memset(&sim, 0x5a, sizeof(sim));
    SSFFSSimInit(&sim, _ssfFSSimUTMem, SSF_FS_SIM_UT_SECTOR_SIZE, 1, SSF_FS_SIM_UT_SECTOR_SIZE, 1,
                 NULL);
    SSF_ASSERT(SSFFSSimProgram(&sim, 0, buf, 1) && SSFFSSimRead(&sim, 0, buf, 1));
    SSFFSSimGetCounters(&sim, &counters);
    SSF_ASSERT((counters.reads == 1u) && (counters.programs == 1u) && (counters.erases == 0));
    SSF_ASSERT((sim.unreadableCount == 0) && (sim.decayedCount == 0) && (sim.marginalCount == 0) &&
               (sim.badProgramCount == 0) && (sim.unitMap == NULL) && (sim.eraseBusy == 0));
    SSFFSSimDeInit(&sim);
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests the per-unit program record where each sector is one unit, 16 to a byte pair of    */
/* the map: an erase forgets the unit of its own sector only.                                    */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSSimUTOneUnitSectors(void)
{
    SSFFSSim_t sim;
    uint8_t map[2];
    uint8_t ones[16];
    uint32_t i;

    memset(ones, 0xff, sizeof(ones));
    memset(&sim, 0, sizeof(sim));
    SSFFSSimInit(&sim, _ssfFSSimUTMem, 16u * 16u, 16u, 16u, 16u, NULL);
    SSFFSSimTrackUnits(&sim, map, sizeof(map));

    /* In descending order: a program looks at its own units, not at one after them */
    for (i = 16u; i > 0; i--) SSF_ASSERT(SSFFSSimProgram(&sim, (i - 1u) * 16u, ones, 16));
    SSF_ASSERT(SSFFSSimEraseStart(&sim, 5u * 16u));
    for (i = 0; i < 16u; i++)
    {
        if (i == 5u) SSF_ASSERT(SSFFSSimProgram(&sim, i * 16u, ones, 16));
        else SSF_ASSERT_TEST(SSFFSSimProgram(&sim, i * 16u, ones, 16));
    }
    SSFFSSimDeInit(&sim);
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests each cut kind and a torn failure, of a program and of an erase, over a device of   */
/* small sectors and over many seeds: a program clears no bit its data leaves 1 and an erase     */
/* clears none (but CLEARS, which sets none), the sectors beside it keep theirs, and the op      */
/* counts. The bits a seed picks are fixed, so that a seed a fuzzer reports gives the same run   */
/* on every host and in every later version: a hash of what is left pins them. The generator     */
/* starts as with a seed of zeros.                                                               */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSSimUTSeeded(size_t pu)
{
    SSFFSSim_t sim;
    SSFFSSimCounters_t counters;
    SSFFSSimCut_t kind;
    uint8_t seed[SSF_PRNG_ENTROPY_SIZE];
    uint8_t data[SSF_FS_SIM_UT_ODD_SECTOR];
    uint8_t zeros[SSF_FS_SIM_UT_ODD_SECTOR];
    uint8_t old[SSF_FS_SIM_UT_ODD_SECTORS * SSF_FS_SIM_UT_ODD_SECTOR];
    uint32_t counts[SSF_FS_SIM_UT_ODD_SECTORS];
    uint32_t hash = 0x811c9dc5ul;
    uint32_t s;
    uint32_t i;
    uint8_t isErase;
    bool isFail;

    memset(seed, 0, sizeof(seed));
    memset(zeros, 0, sizeof(zeros));
    /* Half of the bytes hold no bit to change: NEARLY_DONE looks for the next that does */
    for (i = 0; i < sizeof(data); i++)
    { data[i] = ((i & 4u) != 0) ? 0xffu : (uint8_t)((i * 37u) + 0x5au); }
    for (s = 0; s < SSF_FS_SIM_UT_ODD_SEEDS; s++)
    {
        for (kind = SSF_FS_SIM_CUT_CLEAN; kind <= SSF_FS_SIM_CUT_MAX;
             kind = (SSFFSSimCut_t)(kind + 1))
        {
            for (isErase = 0; isErase < 2u; isErase++)
            {
                memset(&sim, 0, sizeof(sim));
                memset(counts, 0, sizeof(counts));
                SSFFSSimInit(&sim, _ssfFSSimUTMem, sizeof(old), SSF_FS_SIM_UT_ODD_SECTORS,
                             SSF_FS_SIM_UT_ODD_SECTOR, pu, counts);

                /* The sectors beside an erase hold zeros, those beside a program are erased */
                if (isErase)
                {
                    SSF_ASSERT(SSFFSSimProgram(&sim, 0, zeros, sizeof(zeros)));
                    SSF_ASSERT(SSFFSSimProgram(&sim, SSF_FS_SIM_UT_ODD_SECTOR, data,
                                               sizeof(data)));
                    SSF_ASSERT(SSFFSSimProgram(&sim, 2u * SSF_FS_SIM_UT_ODD_SECTOR, zeros,
                                               sizeof(zeros)));
                }
                memcpy(old, _ssfFSSimUTMem, sizeof(old));
                SSFFSSimResetCounters(&sim);
                seed[0] = (uint8_t)s;
                if (s != 0) SSFFSSimSetSeed(&sim, seed, sizeof(seed));

                /* After the kinds of cut, a torn failure */
                isFail = (kind == SSF_FS_SIM_CUT_MAX);
                if (isFail) SSFFSSimFailKindAt(&sim, 0, SSF_FS_SIM_FAIL_TORN);
                else SSFFSSimCutAt(&sim, 0, kind);
                if (isErase)
                { SSF_ASSERT(SSFFSSimEraseStart(&sim, SSF_FS_SIM_UT_ODD_SECTOR) == false); }
                else
                {
                    SSF_ASSERT(SSFFSSimProgram(&sim, SSF_FS_SIM_UT_ODD_SECTOR, data,
                                               sizeof(data)) == false);
                }
                SSF_ASSERT(sim.isPoweredOff == (isFail == false));

                for (i = 0; i < sizeof(old); i++)
                {
                    if ((i / SSF_FS_SIM_UT_ODD_SECTOR) != 1u)
                    {
                        SSF_ASSERT(_ssfFSSimUTMem[i] == old[i]);
                        continue;
                    }
                    if (isErase == 0)
                    {
                        SSF_ASSERT((_ssfFSSimUTMem[i] & data[i % SSF_FS_SIM_UT_ODD_SECTOR]) ==
                                   data[i % SSF_FS_SIM_UT_ODD_SECTOR]);
                    }
                    else if (kind == SSF_FS_SIM_CUT_CLEARS)
                    { SSF_ASSERT((_ssfFSSimUTMem[i] | old[i]) == old[i]); }
                    else SSF_ASSERT((_ssfFSSimUTMem[i] & old[i]) == old[i]);
                    hash = (hash ^ _ssfFSSimUTMem[i]) * 0x01000193ul;
                }

                /* A unit the cut left unreadable lies in the op */
                SSF_ASSERT((sim.unreadableCount > 0) == (kind == SSF_FS_SIM_CUT_UNREADABLE));
                for (i = 0; i < sim.unreadableCount; i++)
                { SSF_ASSERT((sim.unreadable[i] / SSF_FS_SIM_UT_ODD_SECTOR) == 1u); }

                /* Any but a clean cut counts */
                SSFFSSimGetCounters(&sim, &counters);
                SSF_ASSERT((counters.programs + counters.erases) ==
                           ((kind == SSF_FS_SIM_CUT_CLEAN) ? 0u : 1u));
                SSF_ASSERT((counters.erases == counts[1]) && (counts[0] == 0) && (counts[2] == 0));
                SSF_ASSERT((counters.erases == 0) ||
                           (isErase && (counters.bytesProgrammed == 0)));
                SSFFSSimDeInit(&sim);
            }
        }
    }
    SSF_ASSERT((hash & 0xfffffffful) == SSF_FS_SIM_UT_SEEDED_HASH);
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests a NEARLY_DONE cut of an op that changes bits of one byte only: 1 to 3 of them are  */
/* missing wherever the search for one starts, and a cut PREFIX of it leaves them all or lands   */
/* part of them or all.                                                                          */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSSimUTFewBits(size_t pu)
{
    SSFFSSim_t sim;
    uint8_t seed[SSF_PRNG_ENTROPY_SIZE];
    uint8_t data[16];
    uint32_t bits;
    uint32_t landed = 0;
    uint32_t left = 0;
    uint32_t s;
    uint8_t isErase;

    memset(seed, 0, sizeof(seed));
    memset(data, 0xff, sizeof(data));
    data[9] = 0x81u;
    for (s = 0; s < 256u; s++)
    {
        for (isErase = 0; isErase < 2u; isErase++)
        {
            memset(&sim, 0, sizeof(sim));
            SSFFSSimInit(&sim, _ssfFSSimUTMem, 32u, 2u, 16u, pu, NULL);
            if (isErase) SSF_ASSERT(SSFFSSimProgram(&sim, 0, data, sizeof(data)));
            seed[0] = (uint8_t)s;
            SSFFSSimSetSeed(&sim, seed, sizeof(seed));
            SSFFSSimCutAt(&sim, 0, (s & 1u) ? SSF_FS_SIM_CUT_PREFIX : SSF_FS_SIM_CUT_NEARLY_DONE);
            if (isErase) SSF_ASSERT(SSFFSSimEraseStart(&sim, 0) == false);
            else SSF_ASSERT(SSFFSSimProgram(&sim, 0, data, sizeof(data)) == false);
            SSF_ASSERT(_SSFFSSimUTAllEqual(_ssfFSSimUTMem, 9u, 0xffu));
            SSF_ASSERT(_SSFFSSimUTAllEqual(&_ssfFSSimUTMem[10], 22u, 0xffu));
            SSF_ASSERT((_ssfFSSimUTMem[9] & 0x81u) == 0x81u);

            /* Bits of the 6 the op did not change */
            bits = _SSFFSSimUTBits(&_ssfFSSimUTMem[9], 1) - 2u;
            if (isErase) bits = 6u - bits;
            if ((s & 1u) == 0) SSF_ASSERT((bits >= 1u) && (bits <= 3u));
            else if (bits == 0) landed++;
            else if (bits == 6u) left++;
            SSFFSSimDeInit(&sim);
        }
    }
    SSF_ASSERT((landed > 16u) && (left > 16u));

    /* An op of one byte may be cut so too */
    if (pu > 1u) return;
    data[0] = 0;
    for (s = 0; s < 2u; s++)
    {
        _SSFFSSimUTInit(&sim, pu);
        SSFFSSimCutAt(&sim, 0, (s == 0) ? SSF_FS_SIM_CUT_PREFIX : SSF_FS_SIM_CUT_NEARLY_DONE);
        SSF_ASSERT(SSFFSSimProgram(&sim, 5, data, 1) == false);
        SSF_ASSERT((_ssfFSSimUTMem[5] != 0) && (_ssfFSSimUTMem[4] == 0xffu) &&
                   (_ssfFSSimUTMem[6] == 0xffu));
        SSFFSSimDeInit(&sim);
    }
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests the tables of decayed bytes, marginal bits and bad units with more than one entry, */
/* and at bytes past the first of an op.                                                         */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSSimUTMarks(size_t pu)
{
    static uint8_t map[SSF_FS_SIM_UT_MEM_SIZE / 8u];
    SSFFSSim_t sim;
    uint8_t ones[16];
    uint8_t data[16];
    uint32_t sector = SSF_FS_SIM_UT_SECTOR_SIZE;
    uint32_t i;

    /* Bytes that decayed past the first of a program take it; an erase of one sector forgets */
    /* those of its own only                                                                   */
    memset(ones, 0xff, sizeof(ones));
    _SSFFSSimUTInit(&sim, pu);
    for (i = 0; i < 4u; i++) SSFFSSimFlipBit(&sim, ((i & 1u) * sector) + (i * 16u) + 3u, 5);
    SSF_ASSERT(SSFFSSimEraseStart(&sim, 0));
    SSF_ASSERT(sim.decayedCount == 2u);
    SSF_ASSERT(SSFFSSimProgram(&sim, sector + 16u, ones, 16));
    SSF_ASSERT(SSFFSSimProgram(&sim, sector + 48u, ones, 16));
    SSF_ASSERT((sim.decayedCount == 0) && (_ssfFSSimUTMem[sector + 51u] == 0xdfu));

    /* A program that fails torn forgets the decay under it, as one that lands does */
    SSFFSSimFlipBit(&sim, 3, 5);
    SSFFSSimFailKindAt(&sim, 0, SSF_FS_SIM_FAIL_TORN);
    SSF_ASSERT(SSFFSSimProgram(&sim, 0, ones, 16) == false);
    SSF_ASSERT_TEST(SSFFSSimProgram(&sim, 0, ones, 16));

    /* The second marginal bit counts as the first does: marked once, its byte takes a program */
    memset(data, 0xff, sizeof(data));
    data[3] = 0xfeu;
    SSF_ASSERT(SSFFSSimProgram(&sim, 64, data, 16));
    SSF_ASSERT(SSFFSSimSetMarginal(&sim, 80, 0));
    SSF_ASSERT(SSFFSSimSetMarginal(&sim, 67, 0));
    SSF_ASSERT(SSFFSSimSetMarginal(&sim, 67, 0));
    SSF_ASSERT(sim.marginalCount == 2u);
    SSF_ASSERT(SSFFSSimProgram(&sim, 64, ones, 16));

    /* A marginal bit of the byte after a read does not reach the buffer */
    data[3] = 0x5au;
    for (i = 0; i < 32u; i++)
    { SSF_ASSERT(SSFFSSimRead(&sim, 64, data, 3) && (data[3] == 0x5au)); }

    /* So does the second bad unit */
    SSF_ASSERT(SSFFSSimSetBadProgram(&sim, 128));
    SSF_ASSERT(SSFFSSimSetBadProgram(&sim, 160));
    SSF_ASSERT(SSFFSSimSetBadProgram(&sim, 160));
    SSF_ASSERT(sim.badProgramCount == 2u);
    SSF_ASSERT(SSFFSSimProgram(&sim, 160, ones, 16) == false);
    SSFFSSimDeInit(&sim);

    /* A fault forgets a unit that reads erased (C08), not one with a 0 in its first byte only, */
    /* though that bit has become marginal and its bytes would take a program                    */
    _SSFFSSimUTInit(&sim, pu);
    SSFFSSimTrackUnits(&sim, map, sizeof(map));
    memset(data, 0xff, sizeof(data));
    data[0] = 0xfeu;
    SSF_ASSERT(SSFFSSimProgram(&sim, 0, data, pu));
    SSF_ASSERT(SSFFSSimSetMarginal(&sim, 0, 0));
    SSFFSSimCutNow(&sim, SSF_FS_SIM_CUT_CLEAN);
    SSFFSSimPowerOn(&sim);
    SSF_ASSERT_TEST(SSFFSSimProgram(&sim, 0, ones, pu));
    SSFFSSimDeInit(&sim);
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests the values marginal bits hold: each bit reads its own, one forgotten or marked     */
/* leaves those of the others, and a bit marked while they are held takes either value.          */
/* --------------------------------------------------------------------------------------------- */
static void _SSFFSSimUTHeld(size_t pu)
{
    SSFFSSim_t sim;
    uint8_t seed[SSF_PRNG_ENTROPY_SIZE];
    uint8_t data[16];
    uint8_t buf[16];
    uint8_t held;
    uint32_t ones = 0;
    uint32_t s;
    uint32_t i;

    memset(seed, 0, sizeof(seed));
    memset(data, 0xff, sizeof(data));
    data[1] = 0xfeu;
    for (s = 0; s < 64u; s++)
    {
        _SSFFSSimUTInit(&sim, pu);
        seed[0] = (uint8_t)s;
        SSFFSSimSetSeed(&sim, seed, sizeof(seed));
        SSFFSSimSetMarginalHold(&sim, true);
        for (i = 0; i < 7u; i++) SSF_ASSERT(SSFFSSimSetMarginal(&sim, i, 0));

        /* Bit i of marginalHeld is what the i-th marked bit reads */
        held = sim.marginalHeld;
        SSF_ASSERT(SSFFSSimRead(&sim, 0, buf, sizeof(buf)));
        for (i = 0; i < 7u; i++)
        { SSF_ASSERT(buf[i] == (uint8_t)(0xfeu | ((held >> i) & 1u))); }

        /* A program of a 0 settles the second; one more is marked */
        SSF_ASSERT(SSFFSSimProgram(&sim, 0, data, sizeof(data)));
        SSF_ASSERT(sim.marginalCount == 6u);
        sim.marginalHeld |= 0xc0u;
        SSF_ASSERT(SSFFSSimSetMarginal(&sim, 7, 0));
        SSF_ASSERT((sim.marginalHeld & 0x80u) != 0);
        SSF_ASSERT(SSFFSSimRead(&sim, 0, buf, sizeof(buf)));
        for (i = 0; i < 7u; i++)
        { SSF_ASSERT(buf[i] == ((i == 1u) ? 0xfeu : (uint8_t)(0xfeu | ((held >> i) & 1u)))); }
        ones += buf[7] & 1u;
        SSFFSSimDeInit(&sim);
    }
    SSF_ASSERT((ones > 16u) && (ones < 48u));
}

/* --------------------------------------------------------------------------------------------- */
/* Unit tests the strict NOR flash simulator.                                                    */
/* --------------------------------------------------------------------------------------------- */
void SSFFSSimUnitTest(void)
{
    static const uint8_t units[] = { 1u, 2u, 4u, 8u, 16u };
    size_t pu;
    size_t i;

    _SSFFSSimUTInitDBC();
    _SSFFSSimUTInstance();
    _SSFFSSimUTOneUnitSectors();
    for (i = 0; i < sizeof(units); i++)
    {
        pu = units[i];
        _SSFFSSimUTRules(pu);
        _SSFFSSimUTFaults(pu);
        _SSFFSSimUTCutUnreadable(pu);
        _SSFFSSimUTReadFaults(pu);
        _SSFFSSimUTReadFaultAdd(pu);
        _SSFFSSimUTReadOutage(pu);
        _SSFFSSimUTBadReads(pu);
        _SSFFSSimUTMarginal(pu);
        _SSFFSSimUTWeak(pu);
        _SSFFSSimUTBadErase(pu);
        _SSFFSSimUTBusy(pu);
        _SSFFSSimUTFailKinds(pu);
        _SSFFSSimUTTrackUnits(pu);
        _SSFFSSimUTTrackFaults(pu);
        _SSFFSSimUTMoreFaults(pu);
        _SSFFSSimUTPinned(pu);
        _SSFFSSimUTDisarm(pu);
        _SSFFSSimUTArmedWins(pu);
        _SSFFSSimUTDecayClears(pu);
        _SSFFSSimUTSeeded(pu);
        _SSFFSSimUTFewBits(pu);
        _SSFFSSimUTMarks(pu);
        _SSFFSSimUTHeld(pu);
    }
}
#endif /* SSF_CONFIG_FSSIM_UNIT_TEST */
