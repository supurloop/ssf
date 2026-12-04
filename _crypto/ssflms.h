/* --------------------------------------------------------------------------------------------- */
/* Small System Framework                                                                        */
/*                                                                                               */
/* ssflms.h                                                                                      */
/* Provides LMS / HSS hash-based signature verification interface (RFC 8554)                     */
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
#ifndef SSF_LMS_H_INCLUDE
#define SSF_LMS_H_INCLUDE

#ifdef __cplusplus
extern "C" {
#endif

#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>
#include "ssfport.h"

/* --------------------------------------------------------------------------------------------- */
/* Defines                                                                                       */
/* --------------------------------------------------------------------------------------------- */
#define SSF_LMS_ENABLE (SSF_LMS_CONFIG_ENABLE_SHA256_M32 == 1)

/* LMS and LM-OTS typecodes (RFC 8554 section 8, Tables 4 and 5) */
#define SSF_LMS_SHA256_M32_H5 (0x00000005ul)
#define SSF_LMS_SHA256_M32_H10 (0x00000006ul)
#define SSF_LMS_SHA256_M32_H15 (0x00000007ul)
#define SSF_LMS_SHA256_M32_H20 (0x00000008ul)
#define SSF_LMS_SHA256_M32_H25 (0x00000009ul)
#define SSF_LMOTS_SHA256_N32_W1 (0x00000001ul)
#define SSF_LMOTS_SHA256_N32_W2 (0x00000002ul)
#define SSF_LMOTS_SHA256_N32_W4 (0x00000003ul)
#define SSF_LMOTS_SHA256_N32_W8 (0x00000004ul)

/* Public key sizes in bytes: LMS u32 type || u32 otstype || I (16) || T[1] (m); HSS adds u32 L */
#define SSF_LMS_M32_PUB_SIZE (24u + 32u)
#define SSF_LMS_HSS_M32_PUB_SIZE (4u + SSF_LMS_M32_PUB_SIZE)

/* --------------------------------------------------------------------------------------------- */
/* External interface                                                                            */
/* --------------------------------------------------------------------------------------------- */
#if SSF_LMS_ENABLE
bool SSFLMSVerify(const uint8_t *pub, size_t pubLen, const uint8_t *sig, size_t sigLen,
                  const uint8_t *msgOpt, size_t msgLen);
bool SSFLMSVerifyTree(const uint8_t *pub, size_t pubLen, const uint8_t *sig, size_t sigLen,
                      const uint8_t *msgOpt, size_t msgLen);
#endif /* SSF_LMS_ENABLE */

/* --------------------------------------------------------------------------------------------- */
/* Unit test                                                                                     */
/* --------------------------------------------------------------------------------------------- */
#if SSF_CONFIG_LMS_UNIT_TEST == 1
void SSFLMSUnitTest(void);
#endif /* SSF_CONFIG_LMS_UNIT_TEST */

#ifdef __cplusplus
}
#endif

#endif /* SSF_LMS_H_INCLUDE */
