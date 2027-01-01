/* --------------------------------------------------------------------------------------------- */
/* Small System Framework                                                                        */
/*                                                                                               */
/* nandrace.c                                                                                    */
/* Race check of ssfnand, built with ThreadSanitizer by run.sh: the upper volumes of one device  */
/* may run on different threads. Two threads each erase, program and read a partition of their   */
/* own, which share the instance's tables and page buffer. A race is a TSan report; a wrong      */
/* outcome asserts.                                                                              */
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
/* COPYRIGHT HOLDER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL,     */
/* EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE */
/* GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED    */
/* AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING     */
/* NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED  */
/* OF THE POSSIBILITY OF SUCH DAMAGE.                                                            */
/* --------------------------------------------------------------------------------------------- */
#include <pthread.h>
#include <stdio.h>
#include <string.h>
#include "ssfport.h"
#include "ssfnand.h"
#include "ssfnandsim.h"

#if SSF_CONFIG_ENABLE_THREAD_SUPPORT != 1
#error nandrace needs SSF_CONFIG_ENABLE_THREAD_SUPPORT 1.
#endif

#define RACE_PARTS (2u)                /* Partitions, each with a thread of its own */
#define RACE_ROUNDS (100u)             /* Rounds of each of those threads */
#define RACE_SECTORS (3u)              /* Of one partition */
#define RACE_BLOCKS ((RACE_PARTS * RACE_SECTORS) + 6u)
#define RACE_PPB (16u)
#define RACE_PAGE (512u)
#define RACE_SPARE (16u)
#define RACE_SECTOR_SIZE (1024u)
#define RACE_LEN (64u)                 /* Bytes of one program */

static const SSFNANDPartConfig_t _raceParts[RACE_PARTS] =
{ { RACE_SECTORS, RACE_SECTOR_SIZE }, { RACE_SECTORS, RACE_SECTOR_SIZE } };
static uint8_t _raceMem[(RACE_BLOCKS * RACE_PPB * (RACE_PAGE + RACE_SPARE + 1u)) +
                        (RACE_BLOCKS * 3u)];
static SSFNANDSim_t _raceSim;
static SSFNAND_t _raceNand;

/* --------------------------------------------------------------------------------------------- */
/* Uses the partition at arg: each round erases, programs and reads back every sector of it.     */
/* --------------------------------------------------------------------------------------------- */
static void *_RacePart(void *arg)
{
    SSFNANDPart_t *part = (SSFNANDPart_t *)arg;
    uint8_t in[RACE_LEN];
    uint8_t out[RACE_LEN];
    uint32_t round;
    uint32_t s;
    uint32_t off;
    uint32_t salt = (part == SSFNANDGetPart(&_raceNand, 0)) ? 0u : 7u;

    for (round = 0; round < RACE_ROUNDS; round++)
    {
        for (s = 0; s < RACE_SECTORS; s++)
        {
            SSF_ASSERT(SSFNANDErase(part, s * RACE_SECTOR_SIZE));
            for (off = s * RACE_SECTOR_SIZE; off < ((s + 1u) * RACE_SECTOR_SIZE); off += 256u)
            {
                memset(in, (int)((round + off + salt) % 251u), sizeof(in));
                SSF_ASSERT(SSFNANDProgram(part, off, in, sizeof(in)));
                SSF_ASSERT(SSFNANDRead(part, off, out, sizeof(out)));
                SSF_ASSERT(memcmp(in, out, sizeof(in)) == 0);
            }
        }
        /* The sector before this round's last one still reads */
        SSF_ASSERT(SSFNANDRead(part, 0, out, sizeof(out)));
        memset(in, (int)((round + salt) % 251u), sizeof(in));
        SSF_ASSERT(memcmp(in, out, sizeof(in)) == 0);
    }
    return NULL;
}

/* --------------------------------------------------------------------------------------------- */
/* Runs the check; a failure asserts or is reported by ThreadSanitizer.                          */
/* --------------------------------------------------------------------------------------------- */
int main(void)
{
    SSFNANDSimGeometry_t simGeo;
    SSFNANDGeometry_t geo;
    pthread_t handle[RACE_PARTS];
    uint8_t i;

    memset(&simGeo, 0, sizeof(simGeo));
    simGeo.blockCount = RACE_BLOCKS;
    simGeo.pagesPerBlock = RACE_PPB;
    simGeo.pageSize = RACE_PAGE;
    simGeo.spareSize = RACE_SPARE;
    simGeo.codewords = 1u;
    simGeo.eccBits = 4u;
    simGeo.isBitCountReported = true;
    geo.blockCount = RACE_BLOCKS;
    geo.pagesPerBlock = RACE_PPB;
    geo.pageSize = RACE_PAGE;
    geo.spareSize = RACE_SPARE;
    geo.bbmOffset = 0;
    SSF_ASSERT(SSFNANDSimMemSize(&simGeo) <= sizeof(_raceMem));
    SSFNANDSimInit(&_raceSim, _raceMem, sizeof(_raceMem), &simGeo, NULL);
    SSF_ASSERT(SSFNANDFormat(&_raceNand, &_raceSim, &geo, _raceParts, RACE_PARTS));
    SSF_ASSERT(SSFNANDMount(&_raceNand, &_raceSim, &geo, _raceParts, RACE_PARTS));
    for (i = 0; i < RACE_PARTS; i++)
    {
        SSF_ASSERT(pthread_create(&handle[i], NULL, _RacePart,
                                  SSFNANDGetPart(&_raceNand, i)) == 0);
    }
    for (i = 0; i < RACE_PARTS; i++) SSF_ASSERT(pthread_join(handle[i], NULL) == 0);
    SSFNANDUnmount(&_raceNand);
    SSFNANDSimDeInit(&_raceSim);
    printf("nandrace: clean\n");
    return 0;
}
