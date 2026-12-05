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
#include "ssfsha2.h"
#include "ssfsha3.h"

/* --------------------------------------------------------------------------------------------- */
/* Defines                                                                                       */
/* --------------------------------------------------------------------------------------------- */
#define SSF_LMS_ENABLE ((SSF_LMS_CONFIG_ENABLE_SHA256_M32 == 1) || \
                        (SSF_LMS_CONFIG_ENABLE_SHA256_M24 == 1) || \
                        (SSF_LMS_CONFIG_ENABLE_SHAKE_M32 == 1) || \
                        (SSF_LMS_CONFIG_ENABLE_SHAKE_M24 == 1))
#define SSF_LMS_ENABLE_SHA256 ((SSF_LMS_CONFIG_ENABLE_SHA256_M32 == 1) || \
                               (SSF_LMS_CONFIG_ENABLE_SHA256_M24 == 1))
#define SSF_LMS_ENABLE_SHAKE ((SSF_LMS_CONFIG_ENABLE_SHAKE_M32 == 1) || \
                              (SSF_LMS_CONFIG_ENABLE_SHAKE_M24 == 1))

/* LMS typecodes (RFC 8554 Table 2, RFC 9858 Table 2) */
#define SSF_LMS_SHA256_M32_H5 (0x00000005ul)
#define SSF_LMS_SHA256_M32_H10 (0x00000006ul)
#define SSF_LMS_SHA256_M32_H15 (0x00000007ul)
#define SSF_LMS_SHA256_M32_H20 (0x00000008ul)
#define SSF_LMS_SHA256_M32_H25 (0x00000009ul)
#define SSF_LMS_SHA256_M24_H5 (0x0000000Aul)
#define SSF_LMS_SHA256_M24_H10 (0x0000000Bul)
#define SSF_LMS_SHA256_M24_H15 (0x0000000Cul)
#define SSF_LMS_SHA256_M24_H20 (0x0000000Dul)
#define SSF_LMS_SHA256_M24_H25 (0x0000000Eul)
#define SSF_LMS_SHAKE_M32_H5 (0x0000000Ful)
#define SSF_LMS_SHAKE_M32_H10 (0x00000010ul)
#define SSF_LMS_SHAKE_M32_H15 (0x00000011ul)
#define SSF_LMS_SHAKE_M32_H20 (0x00000012ul)
#define SSF_LMS_SHAKE_M32_H25 (0x00000013ul)
#define SSF_LMS_SHAKE_M24_H5 (0x00000014ul)
#define SSF_LMS_SHAKE_M24_H10 (0x00000015ul)
#define SSF_LMS_SHAKE_M24_H15 (0x00000016ul)
#define SSF_LMS_SHAKE_M24_H20 (0x00000017ul)
#define SSF_LMS_SHAKE_M24_H25 (0x00000018ul)

/* LM-OTS typecodes (RFC 8554 Table 1, RFC 9858 Table 1) */
#define SSF_LMOTS_SHA256_N32_W1 (0x00000001ul)
#define SSF_LMOTS_SHA256_N32_W2 (0x00000002ul)
#define SSF_LMOTS_SHA256_N32_W4 (0x00000003ul)
#define SSF_LMOTS_SHA256_N32_W8 (0x00000004ul)
#define SSF_LMOTS_SHA256_N24_W1 (0x00000005ul)
#define SSF_LMOTS_SHA256_N24_W2 (0x00000006ul)
#define SSF_LMOTS_SHA256_N24_W4 (0x00000007ul)
#define SSF_LMOTS_SHA256_N24_W8 (0x00000008ul)
#define SSF_LMOTS_SHAKE_N32_W1 (0x00000009ul)
#define SSF_LMOTS_SHAKE_N32_W2 (0x0000000Aul)
#define SSF_LMOTS_SHAKE_N32_W4 (0x0000000Bul)
#define SSF_LMOTS_SHAKE_N32_W8 (0x0000000Cul)
#define SSF_LMOTS_SHAKE_N24_W1 (0x0000000Dul)
#define SSF_LMOTS_SHAKE_N24_W2 (0x0000000Eul)
#define SSF_LMOTS_SHAKE_N24_W4 (0x0000000Ful)
#define SSF_LMOTS_SHAKE_N24_W8 (0x00000010ul)

/* Public key sizes in bytes: LMS u32 type || u32 otstype || I (16) || T[1] (m); HSS adds u32 L */
#define SSF_LMS_M32_PUB_SIZE (24u + 32u)
#define SSF_LMS_HSS_M32_PUB_SIZE (4u + SSF_LMS_M32_PUB_SIZE)

/* Sizes of one parameter set: an LMS signature and an LMS public key (RFC 8554 5.4, 5.3) */
#define SSF_LMS_TREE_SIG_SIZE(n, p, m, h) (12u + ((n) * ((p) + 1u)) + ((m) * (h)))
#define SSF_LMS_TREE_PUB_SIZE(m) (24u + (m))

/* Largest sizes over the enabled families (W1, H25) and SSF_LMS_CONFIG_MAX_LEVELS */
#if (SSF_LMS_CONFIG_ENABLE_SHA256_M32 == 1) || (SSF_LMS_CONFIG_ENABLE_SHAKE_M32 == 1)
#define SSF_LMS_TREE_SIG_SIZE_MAX SSF_LMS_TREE_SIG_SIZE(32u, 265u, 32u, 25u)
#define SSF_LMS_TREE_PUB_SIZE_MAX SSF_LMS_TREE_PUB_SIZE(32u)
#else
#define SSF_LMS_TREE_SIG_SIZE_MAX SSF_LMS_TREE_SIG_SIZE(24u, 200u, 24u, 25u)
#define SSF_LMS_TREE_PUB_SIZE_MAX SSF_LMS_TREE_PUB_SIZE(24u)
#endif
#define SSF_LMS_HSS_PUB_SIZE_MAX (4u + SSF_LMS_TREE_PUB_SIZE_MAX)
#define SSF_LMS_HSS_SIG_SIZE_MAX (4u + ((SSF_LMS_CONFIG_MAX_LEVELS - 1u) * \
                                  (SSF_LMS_TREE_SIG_SIZE_MAX + SSF_LMS_TREE_PUB_SIZE_MAX)) + \
                                  SSF_LMS_TREE_SIG_SIZE_MAX)

#if SSF_LMS_ENABLE
/* --------------------------------------------------------------------------------------------- */
/* Streaming verification context; caller owned, zero it before the first Begin                  */
/* --------------------------------------------------------------------------------------------- */
typedef struct
{
    union
    {
#if SSF_LMS_ENABLE_SHA256
        SSFSHA2_32Context_t sha2;
#endif
#if SSF_LMS_ENABLE_SHAKE
        SSFSHA3Context_t sha3;
#endif
    } hash;                                     /* Q of the last level, then scratch */
    const uint8_t *sig;                         /* Last level's LMS signature, in sig */
    uint8_t key[SSF_LMS_TREE_PUB_SIZE_MAX];     /* Last level's LMS public key, copied by Begin */
    uint8_t family;                             /* Hash family of every level */
    bool failed;                                /* Begin returned false; End will too */
    uint32_t magic;                             /* Context validity marker */
} SSFLMSContext_t;

/* --------------------------------------------------------------------------------------------- */
/* External interface                                                                            */
/* --------------------------------------------------------------------------------------------- */
bool SSFLMSVerify(const uint8_t *pub, size_t pubLen, const uint8_t *sig, size_t sigLen,
                  const uint8_t *msgOpt, size_t msgLen);
bool SSFLMSVerifyTree(const uint8_t *pub, size_t pubLen, const uint8_t *sig, size_t sigLen,
                      const uint8_t *msgOpt, size_t msgLen);
bool SSFLMSVerifyBegin(SSFLMSContext_t *ctx, const uint8_t *pub, size_t pubLen,
                       const uint8_t *sig, size_t sigLen);
bool SSFLMSVerifyTreeBegin(SSFLMSContext_t *ctx, const uint8_t *pub, size_t pubLen,
                           const uint8_t *sig, size_t sigLen);
void SSFLMSVerifyUpdate(SSFLMSContext_t *ctx, const uint8_t *msgOpt, size_t msgLen);
bool SSFLMSVerifyEnd(SSFLMSContext_t *ctx);
void SSFLMSVerifyDeInit(SSFLMSContext_t *ctx);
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
