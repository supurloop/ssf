/* --------------------------------------------------------------------------------------------- */
/* Small System Framework                                                                        */
/*                                                                                               */
/* ssffs.h                                                                                       */
/* Provides a small power-fail-safe file system for configuration files on NOR flash: two halves, */
/* each with a copy of every file.                                                               */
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
#define SSF_FS_TAG_SIZE     (16u)      /* AES-SIV tag of an encrypted file, CMAC of a directory */
#define SSF_FS_SALT_SIZE    (16u)      /* Random salt given to Format with a key */
#define SSF_FS_MIN_SECTORS  (2u)       /* One sector for each half */

#define SSF_FS_FORMAT_VERSION (1u)
#define SSF_FS_KCV_SIZE (8u)           /* Key check value in the directory */
#define SSF_FS_SIV_KEY_SIZE (64u)      /* AES-256-SIV key derived from the key */
#define SSF_FS_DIR_KEY_SIZE (32u)      /* AES-256-CMAC key derived from the key */

/* Each half holds its directory, its confirm mark and its files, each padded to the program unit */
#define SSF_FS_ROUND_UP_PU(n) \
    (((((n) + SSF_FS_PROGRAM_UNIT) - 1u) / SSF_FS_PROGRAM_UNIT) * SSF_FS_PROGRAM_UNIT)
#define SSF_FS_HEADER_SIZE (44u)
#define SSF_FS_ENTRY_SIZE (40u)
#define SSF_FS_TAIL_SIZE (SSF_FS_TAG_SIZE + 4u)
#define SSF_FS_DIR_SIZE(files) \
    (SSF_FS_HEADER_SIZE + ((uint32_t)(files) * SSF_FS_ENTRY_SIZE) + SSF_FS_TAIL_SIZE)
#define SSF_FS_MARK_OFFSET(files) SSF_FS_ROUND_UP_PU(SSF_FS_DIR_SIZE(files))
#define SSF_FS_FILES_OFFSET(files) (SSF_FS_MARK_OFFSET(files) + SSF_FS_PROGRAM_UNIT)

/* --------------------------------------------------------------------------------------------- */
/* Typedefs                                                                                      */
/* --------------------------------------------------------------------------------------------- */
typedef enum
{
    SSF_FS_OUTCOME_MIN = -1,
    SSF_FS_OUTCOME_OK,
    SSF_FS_OUTCOME_UNCHANGED,          /* Data already stored; no flash activity */
    SSF_FS_OUTCOME_DEGRADED,           /* Done, but only one good copy is left: Repair */
    SSF_FS_OUTCOME_NOT_FOUND,
    SSF_FS_OUTCOME_FULL,
    SSF_FS_OUTCOME_TOO_MANY_FILES,
    SSF_FS_OUTCOME_BUF_TOO_SMALL,
    SSF_FS_OUTCOME_CORRUPT,            /* File content lost; other files are unaffected */
    SSF_FS_OUTCOME_AUTH_FAIL,          /* Encrypted file failed authentication */
    SSF_FS_OUTCOME_DEVICE,             /* Read, program or erase failed */
    SSF_FS_OUTCOME_NOT_FORMATTED,
    SSF_FS_OUTCOME_MISMATCH,           /* Volume geometry or format version differs from build */
    SSF_FS_OUTCOME_KEY,                /* Key missing, wrong, or given for an unencrypted volume */
    SSF_FS_OUTCOME_MAX
} SSFFSOutcome_t;

typedef struct
{
    size_t totalBytes;                 /* Of one half */
    size_t maxWriteBytes;              /* Largest new file that fits now */
    uint16_t fileCount;
    uint16_t maxFiles;
    uint32_t generation;               /* One more for each change */
    bool encrypted;
    bool isMatching;                   /* Both halves held the same good copy when last checked */
} SSFFSStat_t;

/* RAM form of a directory entry */
typedef struct
{
    char name[SSF_FS_NAME_MAX_LEN + 1];   /* Zero filled */
    uint32_t length;
    uint32_t crc;                      /* CRC-32 of the file as stored */
    uint8_t tag[SSF_FS_TAG_SIZE];      /* 0 on an unencrypted volume */
} SSFFSEntry_t;

/* Caller allocated; fields are private to ssffs */
typedef struct
{
    void *ctx;
    uint16_t sectorCount;
    uint8_t half;                      /* The half that reads use */
    bool isMatching;
    bool encrypted;
    uint16_t fileCount;
    uint32_t generation;
    uint8_t kcv[SSF_FS_KCV_SIZE];
    uint8_t salt[SSF_FS_SALT_SIZE];
    uint8_t dirTag[SSF_FS_TAG_SIZE];
    uint32_t dirCRC;
    SSFFSEntry_t entry[SSF_FS_MAX_FILES];   /* In byte order of the names, and on flash */
#if SSF_FS_ENABLE_ENCRYPTION == 1
    uint8_t sivKey[SSF_FS_SIV_KEY_SIZE];   /* Derived keys; zeroized at Unmount */
    uint8_t dirKey[SSF_FS_DIR_KEY_SIZE];
#endif
#if SSF_CONFIG_ENABLE_THREAD_SUPPORT == 1
    SSF_FS_THREAD_SYNC_DECLARATION;    /* Volume lock */
#endif
    uint32_t magic;
} SSFFSVol_t;

/* --------------------------------------------------------------------------------------------- */
/* External interface                                                                            */
/* --------------------------------------------------------------------------------------------- */
bool SSFFSFormat(void *ctxOpt, uint16_t sectorCount, const uint8_t *keyOpt, size_t keyLen,
                 const uint8_t *saltOpt, SSFFSOutcome_t *outcomeOutOpt);
bool SSFFSMount(SSFFSVol_t *vol, void *ctxOpt, uint16_t sectorCount, const uint8_t *keyOpt,
                size_t keyLen, SSFFSOutcome_t *outcomeOutOpt);
void SSFFSUnmount(SSFFSVol_t *vol);
void SSFFSStat(SSFFSVol_t *vol, SSFFSStat_t *statOut);
bool SSFFSReadFile(SSFFSVol_t *vol, const char *nameStr, uint8_t *bufOut, size_t bufSize,
                   size_t *readLenOut, SSFFSOutcome_t *outcomeOutOpt);
bool SSFFSWriteFile(SSFFSVol_t *vol, const char *nameStr, const uint8_t *data, size_t dataLen,
                    SSFFSOutcome_t *outcomeOutOpt);
bool SSFFSSize(SSFFSVol_t *vol, const char *nameStr, size_t *fileLenOut,
               SSFFSOutcome_t *outcomeOutOpt);
bool SSFFSRemove(SSFFSVol_t *vol, const char *nameStr, SSFFSOutcome_t *outcomeOutOpt);
bool SSFFSListNext(SSFFSVol_t *vol, char *nameStrInOut, size_t nameStrSize, size_t *fileLenOutOpt,
                   SSFFSOutcome_t *outcomeOutOpt);
bool SSFFSRepair(SSFFSVol_t *vol, SSFFSOutcome_t *outcomeOutOpt);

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
