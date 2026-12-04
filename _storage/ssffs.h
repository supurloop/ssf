/* --------------------------------------------------------------------------------------------- */
/* Small System Framework                                                                        */
/*                                                                                               */
/* ssffs.h                                                                                       */
/* Provides a power-fail-safe file system for configuration files on NOR flash.                  */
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
#ifndef SSFFS_H_INCLUDE
#define SSFFS_H_INCLUDE

#ifdef __cplusplus
extern "C" {
#endif

#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>
#include "ssfport.h"
#include "ssffs_opt.h"

/* --------------------------------------------------------------------------------------------- */
/* Defines                                                                                       */
/* --------------------------------------------------------------------------------------------- */
#define SSF_FS_NAME_MAX_LEN (15u)      /* File name characters, excluding the NUL terminator */
#define SSF_FS_KEY_SIZE     (32u)      /* AES-256 volume key */
#define SSF_FS_TAG_SIZE     (16u)      /* AES-SIV tag stored with each encrypted file */
#define SSF_FS_MIN_SECTORS  (2u)       /* One reserve sector plus at least one data sector */

/* --------------------------------------------------------------------------------------------- */
/* Typedefs                                                                                      */
/* --------------------------------------------------------------------------------------------- */
typedef enum
{
    SSF_FS_OUTCOME_MIN = -1,
    SSF_FS_OUTCOME_OK,
    SSF_FS_OUTCOME_UNCHANGED,          /* WriteFile data equals stored file; no flash activity */
    SSF_FS_OUTCOME_OLDER_VERSION,      /* Newest version unreadable; previous version returned */
    SSF_FS_OUTCOME_NOT_FOUND,
    SSF_FS_OUTCOME_FULL,
    SSF_FS_OUTCOME_TOO_MANY_FILES,
    SSF_FS_OUTCOME_BUF_TOO_SMALL,
    SSF_FS_OUTCOME_CORRUPT,            /* File content lost; other files are unaffected */
    SSF_FS_OUTCOME_AUTH_FAIL,          /* Encrypted file failed authentication */
    SSF_FS_OUTCOME_DEVICE,             /* Flash program or erase failed */
    SSF_FS_OUTCOME_NOT_FORMATTED,
    SSF_FS_OUTCOME_MISMATCH,           /* Volume geometry or format version differs from build */
    SSF_FS_OUTCOME_KEY,                /* Key missing, wrong, or given for an unencrypted volume */
    SSF_FS_OUTCOME_MAX
} SSFFSOutcome_t;

typedef struct
{
    size_t totalBytes;
    size_t freeBytes;
    size_t reclaimableBytes;
    size_t maxWriteBytes;
    uint16_t fileCount;
    uint16_t maxFiles;
    uint32_t minEraseCount;
    uint32_t maxEraseCount;
    uint16_t needsEraseSectors;
    uint16_t excludedSectors;
    bool encrypted;
} SSFFSStat_t;

/* Caller allocated; fields are private to ssffs */
typedef struct
{
    void *ctx;
    uint16_t sectorCount;
    uint32_t magic;
} SSFFSVol_t;

/* --------------------------------------------------------------------------------------------- */
/* External interface                                                                            */
/* --------------------------------------------------------------------------------------------- */
bool SSFFSFormat(void *ctxOpt, uint16_t sectorCount, const uint8_t *keyOpt, size_t keyLen,
                 SSFFSOutcome_t *outcomeOpt);
bool SSFFSMount(SSFFSVol_t *vol, void *ctxOpt, uint16_t sectorCount, const uint8_t *keyOpt,
                size_t keyLen, SSFFSOutcome_t *outcomeOpt);
void SSFFSUnmount(SSFFSVol_t *vol);
void SSFFSStat(SSFFSVol_t *vol, SSFFSStat_t *stat);
bool SSFFSReadFile(SSFFSVol_t *vol, const char *nameStr, uint8_t *buf, size_t bufSize,
                   size_t *readLen, SSFFSOutcome_t *outcomeOpt);
bool SSFFSWriteFile(SSFFSVol_t *vol, const char *nameStr, const uint8_t *data, size_t dataLen,
                    SSFFSOutcome_t *outcomeOpt);
bool SSFFSSize(SSFFSVol_t *vol, const char *nameStr, size_t *fileLen,
               SSFFSOutcome_t *outcomeOpt);
bool SSFFSRemove(SSFFSVol_t *vol, const char *nameStr, SSFFSOutcome_t *outcomeOpt);
bool SSFFSListNext(SSFFSVol_t *vol, char *nameStr, size_t nameStrSize, size_t *fileLenOpt,
                   SSFFSOutcome_t *outcomeOpt);
bool SSFFSReclaim(SSFFSVol_t *vol, bool *moreWorkOpt, SSFFSOutcome_t *outcomeOpt);

/* --------------------------------------------------------------------------------------------- */
/* Unit test                                                                                     */
/* --------------------------------------------------------------------------------------------- */
#if SSF_CONFIG_FS_UNIT_TEST == 1
void SSFFSUnitTest(void);
#endif /* SSF_CONFIG_FS_UNIT_TEST */

#ifdef __cplusplus
}
#endif

#endif /* SSFFS_H_INCLUDE */
