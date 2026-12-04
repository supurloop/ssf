/* --------------------------------------------------------------------------------------------- */
/* Small System Framework                                                                        */
/*                                                                                               */
/* ssfsha3.h                                                                                     */
/* Provides SHA-3 interface: Keccak-f[1600] permutation (FIPS 202)                               */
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
#ifndef SSF_SHA3_H_INCLUDE
#define SSF_SHA3_H_INCLUDE

#ifdef __cplusplus
extern "C" {
#endif

#include <stdint.h>
#include <stddef.h>
#include "ssfport.h"

/* --------------------------------------------------------------------------------------------- */
/* Defines                                                                                       */
/* --------------------------------------------------------------------------------------------- */
#define SSF_SHA3_STATE_LANES (25u)
#define SSF_SHA3_STATE_BYTE_SIZE (200u)

#define SSF_SHA3_224_BYTE_SIZE (28u)
#define SSF_SHA3_256_BYTE_SIZE (32u)
#define SSF_SHA3_384_BYTE_SIZE (48u)
#define SSF_SHA3_512_BYTE_SIZE (64u)

#define SSF_SHA3_224_RATE_BYTE_SIZE (144u)
#define SSF_SHA3_256_RATE_BYTE_SIZE (136u)
#define SSF_SHA3_384_RATE_BYTE_SIZE (104u)
#define SSF_SHA3_512_RATE_BYTE_SIZE (72u)
#define SSF_SHAKE128_RATE_BYTE_SIZE (168u)
#define SSF_SHAKE256_RATE_BYTE_SIZE (136u)

/* --------------------------------------------------------------------------------------------- */
/* External interface                                                                            */
/* --------------------------------------------------------------------------------------------- */
#if SSF_SHA3_CONFIG_ENABLE == 1
void SSFSHA3KeccakF1600(uint64_t state[SSF_SHA3_STATE_LANES]);
#endif /* SSF_SHA3_CONFIG_ENABLE */

/* --------------------------------------------------------------------------------------------- */
/* Unit test                                                                                     */
/* --------------------------------------------------------------------------------------------- */
#if SSF_CONFIG_SHA3_UNIT_TEST == 1
void SSFSHA3UnitTest(void);

#if SSF_SHA3_CONFIG_ENABLE == 1
/* Test-only hook fired after each secret local is wiped. */
extern void (*_SSFSHA3ScrubTestHook)(const void *buf, size_t len);

void _SSFSHA3UTRound(uint64_t state[SSF_SHA3_STATE_LANES], uint8_t ir);
void _SSFSHA3UTGetTables(const uint64_t **rcOut, const uint8_t **rhoOut, const uint8_t **piOut);
#endif /* SSF_SHA3_CONFIG_ENABLE */
#endif /* SSF_CONFIG_SHA3_UNIT_TEST */

#ifdef __cplusplus
}
#endif

#endif /* SSF_SHA3_H_INCLUDE */
