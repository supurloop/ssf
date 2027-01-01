/* --------------------------------------------------------------------------------------------- */
/* Small System Framework                                                                        */
/*                                                                                               */
/* fsportcheck.h                                                                                 */
/* Checks an ssffs or ssffsr port on real flash (spec T14): erase, program, read and busy        */
/* behaviour of the port macros (ssffsr's four, ssffs's three) on a scratch range of three       */
/* sectors. Destructive.                                                                         */
/*                                                                                               */
/* Use: compile fsportcheck.c into the target build where the port macros and options are seen,  */
/* as ssffs.c (or, with SSF_FSPC_FOR_FSR 1, ssffsr.c) sees them, and call SSFFSPortCheck() with  */
/* the port's ctx and three sectors no volume uses. It erases and programs them, leaves them     */
/* erased and returns true, or returns false with the first failure and its offset.              */
/*                                                                                               */
/* Checks: erases read blank, whole and in odd pieces; programs of one unit at each sector edge  */
/* and runs across each page boundary read back; bytes outside a program or erase, and the       */
/* neighbour sectors, stay as they were; a READ and a PROGRAM at once after a non-blocking       */
/* ERASE_START wait for the erase; IS_BUSY is false with no erase and clears within pollMax. An  */
/* ssffs ERASE returns when done; one that returns before fails the same read and program.       */
/* Cannot check: stale or partial data returned as success, retries of transient errors, ECC     */
/* errors returning false, or bus locking; these need fault injection on the part or review.     */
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
#ifndef SSF_FS_PORT_CHECK_H_INCLUDE
#define SSF_FS_PORT_CHECK_H_INCLUDE

#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>

/* --------------------------------------------------------------------------------------------- */
/* Defines                                                                                       */
/* --------------------------------------------------------------------------------------------- */
typedef enum
{
    SSF_FSPC_OK = 0,
    SSF_FSPC_IDLE_BUSY,                /* IS_BUSY true with no erase started */
    SSF_FSPC_ERASE_START,              /* ERASE_START or ERASE returned false */
    SSF_FSPC_ERASE_TIMEOUT,            /* IS_BUSY still true after pollMax polls */
    SSF_FSPC_READ,                     /* READ returned false */
    SSF_FSPC_PROGRAM,                  /* PROGRAM returned false */
    SSF_FSPC_NOT_BLANK,                /* A byte not 0xFF after an erase */
    SSF_FSPC_MISMATCH,                 /* Programmed bytes read back different */
    SSF_FSPC_DISTURBED,                /* A byte outside a program or erase changed */
    SSF_FSPC_READ_NO_WAIT,             /* A read during an erase returned wrong bytes */
    SSF_FSPC_PROGRAM_NO_WAIT,          /* A program during an erase did not survive it */
    SSF_FSPC_READ_OVERRUN,             /* READ wrote outside its buffer */
    SSF_FSPC_MAX
} SSFFSPortCheckFail_t;

typedef struct
{
    SSFFSPortCheckFail_t fail;         /* First failure, or SSF_FSPC_OK */
    uint32_t offset;                   /* Port offset of the failure: the byte, or the sector */
} SSFFSPortCheckResult_t;

/* --------------------------------------------------------------------------------------------- */
/* External interface                                                                            */
/* --------------------------------------------------------------------------------------------- */
bool SSFFSPortCheck(void *ctx, uint16_t firstSector, uint32_t pageSize, uint32_t pollMax,
                    SSFFSPortCheckResult_t *resultOut);

#endif /* SSF_FS_PORT_CHECK_H_INCLUDE */
