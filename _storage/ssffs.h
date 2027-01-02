/* --------------------------------------------------------------------------------------------- */
/* Small System Framework                                                                        */
/*                                                                                               */
/* ssffs.h                                                                                       */
/* Provides a small power-fail-safe file system for configuration files on NOR flash: a log of   */
/* file records in a ring of sectors.                                                            */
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
#define SSF_FS_TAG_SIZE     (16u)      /* AES-SIV tag of a record, CMAC of a sector header */
#define SSF_FS_SALT_SIZE    (16u)      /* Random salt given to Format with a key */
#define SSF_FS_MIN_SECTORS  (4u)       /* The newest, the next one opened, and two of files */

#define SSF_FS_FORMAT_VERSION (1u)
#define SSF_FS_KCV_SIZE (8u)           /* Key check value in each sector header */
#define SSF_FS_SIV_KEY_SIZE (64u)      /* AES-256-SIV key derived from the key */
#define SSF_FS_DIR_KEY_SIZE (32u)      /* AES-256-CMAC key derived from the key */

/* A sector: header, directory, records. Records start at multiples of SSF_FS_ALIGN */
#define SSF_FS_ALIGN ((SSF_FS_PROGRAM_UNIT > 4u) ? SSF_FS_PROGRAM_UNIT : 4u)
#define SSF_FS_ROUND_UP(n) (((((n) + SSF_FS_ALIGN) - 1u) / SSF_FS_ALIGN) * SSF_FS_ALIGN)
#define SSF_FS_SEC_HDR_SIZE (80u)           /* One copy of a sector's header */
#define SSF_FS_SEC_HDR_COPIES (2u)
#define SSF_FS_SEC_HDRS_SIZE (SSF_FS_SEC_HDR_COPIES * SSF_FS_SEC_HDR_SIZE)
#define SSF_FS_DIR_ENTRY_SIZE (28u)
#define SSF_FS_DIR_SIZE SSF_FS_ROUND_UP(SSF_FS_MAX_FILES * SSF_FS_DIR_ENTRY_SIZE)
#define SSF_FS_FIRST (SSF_FS_SEC_HDRS_SIZE + SSF_FS_DIR_SIZE)
#define SSF_FS_REC_HDR_BYTES (52u)
#define SSF_FS_REC_HDR_SIZE SSF_FS_ROUND_UP(SSF_FS_REC_HDR_BYTES)
#define SSF_FS_REC_SIZE(len) (SSF_FS_REC_HDR_SIZE + SSF_FS_ROUND_UP((uint32_t)(len)))
#define SSF_FS_ROOM (SSF_FS_SECTOR_SIZE - SSF_FS_FIRST)    /* Record bytes of a sector */
/* Programs: none is longer than the work buffer */
#define SSF_FS_PROGRAMS(n) ((((n) + SSF_FS_WORK_BUF_SIZE) - 1u) / SSF_FS_WORK_BUF_SIZE)
#define SSF_FS_SEC_PROGRAMS \
    ((SSF_FS_SEC_HDR_COPIES * SSF_FS_PROGRAMS(SSF_FS_SEC_HDR_SIZE)) + \
     SSF_FS_PROGRAMS(SSF_FS_DIR_SIZE))
#define SSF_FS_REC_PROGRAMS(len) SSF_FS_PROGRAMS(SSF_FS_REC_SIZE(len))
/* The largest file: one sector's record bytes and, with a limit, its record programs */
#if SSF_FS_SECTOR_PROGRAMS == 0u
#define SSF_FS_MAX_FILE_SIZE (SSF_FS_ROOM - SSF_FS_REC_HDR_SIZE)
#else
#define SSF_FS_ROOM_PROGRAMS (SSF_FS_SECTOR_PROGRAMS - SSF_FS_SEC_PROGRAMS)
#define SSF_FS_MAX_FILE_SIZE \
    ((((SSF_FS_ROOM_PROGRAMS * SSF_FS_WORK_BUF_SIZE) < SSF_FS_ROOM) ? \
      (((SSF_FS_ROOM_PROGRAMS * SSF_FS_WORK_BUF_SIZE) / SSF_FS_ALIGN) * SSF_FS_ALIGN) : \
      SSF_FS_ROOM) - SSF_FS_REC_HDR_SIZE)
#endif

#if SSF_FS_SECTOR_SIZE < (SSF_FS_FIRST + (2u * SSF_FS_REC_HDR_SIZE))
#error SSF_FS_SECTOR_SIZE is too small for the directory of SSF_FS_MAX_FILES files.
#endif
#if (SSF_FS_SECTOR_PROGRAMS != 0u) && (SSF_FS_SECTOR_PROGRAMS < (SSF_FS_SEC_PROGRAMS + 2u))
#error SSF_FS_SECTOR_PROGRAMS is too small for a sector header, its directory and two records.
#endif

/* --------------------------------------------------------------------------------------------- */
/* Typedefs                                                                                      */
/* --------------------------------------------------------------------------------------------- */
typedef enum
{
    SSF_FS_OUTCOME_MIN = -1,
    SSF_FS_OUTCOME_OK,
    SSF_FS_OUTCOME_UNCHANGED,          /* Data already stored; no flash activity */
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
    size_t totalBytes;                 /* Record bytes of files the volume always holds */
    size_t maxWriteBytes;              /* Largest new file that fits now */
    uint16_t fileCount;
    uint16_t maxFiles;
    uint32_t generation;               /* One more for each change */
    bool encrypted;
} SSFFSStat_t;

/* A file: its last change and the place of that record */
typedef struct
{
    char name[SSF_FS_NAME_MAX_LEN + 1];   /* Zero filled; name[0] == 0: entry not in use */
    uint32_t seq;
    uint32_t length;
    uint32_t offset;                   /* From the start of the region; all ones: record lost */
} SSFFSEntry_t;

/* Caller allocated; fields are private to ssffs */
typedef struct
{
    void *ctx;
    uint16_t sectorCount;
    uint16_t fileCount;
    uint16_t head;                     /* The newest sector */
    bool encrypted;
    bool isBlankKnown;                 /* The bytes after the newest sector's records are erased */
    uint32_t headSeq;                  /* Sector sequence of the newest sector */
    uint32_t pos;                      /* Where its next record goes; the sector size: closed */
    uint32_t programs;                 /* Programs it has had since its erase */
    uint32_t seq;                      /* Of the last change */
    uint32_t readFails;                /* Reads that failed: how many, and a sum of where */
    uint32_t readFailSum;
    uint8_t kcv[SSF_FS_KCV_SIZE];
    uint8_t salt[SSF_FS_SALT_SIZE];
    SSFFSEntry_t entry[SSF_FS_MAX_FILES];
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
