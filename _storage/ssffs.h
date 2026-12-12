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
#define SSF_FS_SALT_SIZE    (16u)      /* Random salt given to Format with a key (USE-08) */
#define SSF_FS_MIN_SECTORS  (2u)       /* One reserve sector plus at least one data sector */

/* On-flash format (D72..D74): little endian, records padded to SSF_FS_PROGRAM_UNIT */
#define SSF_FS_FORMAT_VERSION (1u)
#define SSF_FS_KCV_SIZE (8u)                    /* Key check value in each sector header */
#define SSF_FS_SIV_KEY_SIZE (64u)               /* AES-256-SIV key derived from the key (D91) */
#define SSF_FS_ROUND_UP_PU(n) \
    ((((n) + SSF_FS_PROGRAM_UNIT - 1u) / SSF_FS_PROGRAM_UNIT) * SSF_FS_PROGRAM_UNIT)
#define SSF_FS_HEADER_SIZE (56u)                /* Encoded header, CRC included */
#define SSF_FS_HEADER_PROG_SIZE SSF_FS_ROUND_UP_PU(SSF_FS_HEADER_SIZE)
/* Header region (D96): two header copies, then two obsolete units */
#define SSF_FS_HEADER_COPY_OFFSET(c) ((uint32_t)(c) * SSF_FS_HEADER_PROG_SIZE)
#define SSF_FS_OBSOLETE_OFFSET(c) \
    ((2u * SSF_FS_HEADER_PROG_SIZE) + ((uint32_t)(c) * SSF_FS_PROGRAM_UNIT))
#define SSF_FS_HEADER_REGION (2u * (SSF_FS_HEADER_PROG_SIZE + SSF_FS_PROGRAM_UNIT))
#define SSF_FS_SLOT_SIZE (43u)                  /* Encoded slot, CRC included */
#define SSF_FS_SLOT_PROG_SIZE SSF_FS_ROUND_UP_PU(SSF_FS_SLOT_SIZE)
#define SSF_FS_SLOT_REGION (SSF_FS_SLOT_PROG_SIZE + SSF_FS_PROGRAM_UNIT)  /* + status unit */
#define SSF_FS_HEADER_FLAG_ENCRYPTED (0x01u)
#define SSF_FS_SLOT_FLAG_TOMBSTONE (0x01u)
#define SSF_FS_SLOT_FLAG_GEN_MASK (0x06u)   /* Copy generation, + 1 mod 4 per relocation (D105) */
#define SSF_FS_SLOT_FLAG_GEN_ONE (0x02u)

/* Most extents in one file version (section 20.2): relocation never splits an extent */
#define SSF_FS_EXTENT_MAX_LEN (SSF_FS_SECTOR_SIZE - SSF_FS_HEADER_REGION - SSF_FS_SLOT_REGION)
#define SSF_FS_MAX_EXTENTS \
    (((SSF_FS_MAX_FILE_SIZE + SSF_FS_TAG_SIZE) / SSF_FS_EXTENT_MAX_LEN) + 2u)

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
    SSF_FS_OUTCOME_TOO_LARGE,          /* File larger than the volume was formatted for */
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

/* RAM form of a sector header (D73); the decoder returns version and geometry as stored */
typedef struct
{
    uint8_t version;
    uint8_t flags;
    uint8_t programUnit;
    uint8_t nameMaxLen;
    uint32_t sectorSize;
    uint16_t sectorCount;
    uint16_t sectorIndex;
    uint32_t generation;
    uint32_t eraseCount;
    uint8_t kcv[SSF_FS_KCV_SIZE];
    uint32_t maxFileSize;              /* SSF_FS_MAX_FILE_SIZE of the build that formatted it */
    uint8_t salt[SSF_FS_SALT_SIZE];    /* HKDF salt of an encrypted volume, else zero */
} SSFFSHeader_t;

/* RAM form of a slot (D74) */
typedef struct
{
    uint8_t flags;
    uint8_t extIndex;
    uint8_t extCount;
    uint64_t sequence;                 /* Never 2^64 - 1 when written (S07) */
    uint32_t offset;                   /* Up to SSF_FS_SECTOR_SIZE; 16 bits on flash */
    uint16_t length;
    uint32_t extCRC;
    uint32_t fileCRC;
    char name[SSF_FS_NAME_MAX_LEN + 1];
} SSFFSSlot_t;

/* SSFFSEntry_t flags */
#define SSF_FS_ENTRY_IN_USE (0x01u)
#define SSF_FS_ENTRY_HAS_CURRENT (0x02u)
#define SSF_FS_ENTRY_HAS_PREVIOUS (0x04u)
#define SSF_FS_ENTRY_OLDER_VERSION (0x08u)  /* A newer version than current is incomplete */
#define SSF_FS_ENTRY_HAS_TOMB (0x10u)
#define SSF_FS_ENTRY_TOMB_NEEDED (0x20u)    /* Older records of the name exist (D25, D79) */

/* SSFFSSector_t states */
#define SSF_FS_SECTOR_DATA (1u)              /* Valid header of the volume's generation */
#define SSF_FS_SECTOR_ERASED (2u)            /* Blank, header not yet written */
#define SSF_FS_SECTOR_NEEDS_ERASE (3u)
#define SSF_FS_SECTOR_EXCLUDED (4u)         /* Erase failed; unused until the next Mount (D31) */
#define SSF_FS_SECTOR_ERASING (5u)          /* Erase started, not yet checked (FS-M13); RAM only */

/* Location of one extent: sector index and slot index within it */
typedef struct
{
    uint16_t sector;
    uint16_t slot;
} SSFFSLoc_t;

/* One complete file version in the RAM index (D48); lenCount packs the stored bytes (SIV tag */
/* included when encrypted, bits 0..23) and the extent count (bits 24..31), so a version is no  */
/* larger than with a 16-bit length; read them with SSF_FS_VER_LENGTH and SSF_FS_VER_EXT_COUNT */
typedef struct
{
    uint64_t sequence;
    uint32_t lenCount;
    SSFFSLoc_t ext[SSF_FS_MAX_EXTENTS];
} SSFFSVersion_t;

#define SSF_FS_VER_LENGTH_MAX (0x00ffffffu)
#define SSF_FS_VER_LENGTH(ver) ((uint32_t)((ver)->lenCount & SSF_FS_VER_LENGTH_MAX))
#define SSF_FS_VER_EXT_COUNT(ver) ((uint8_t)((ver)->lenCount >> 24))

/* RAM index entry: a live file and/or a tombstone still needed (D79); 64-bit fields first so */
/* alignment adds no padding                                                                  */
typedef struct
{
    SSFFSVersion_t current;
    SSFFSVersion_t previous;
    uint64_t tombSequence;
    char name[SSF_FS_NAME_MAX_LEN + 1];
    SSFFSLoc_t tomb;
    uint8_t flags;
} SSFFSEntry_t;

/* Per-sector state */
typedef struct
{
    uint32_t eraseCount;
    uint32_t dataBottom;               /* Lowest data offset described by a valid slot */
    uint32_t liveBytes;                /* Slots and padded data of current versions and */
                                       /* needed tombstones */
    uint16_t slotCount;                /* Slots in use, torn ones included */
    uint8_t state;
} SSFFSSector_t;

/* Caller allocated; fields are private to ssffs */
typedef struct
{
    void *ctx;
    uint64_t nextSequence;             /* 2^64 - 1: no write or remove possible (S07) */
    uint32_t generation;
    uint32_t maxFileSize;              /* Largest file the volume takes, from its headers */
    uint16_t sectorCount;
    uint16_t activeSector;
    bool encrypted;
    SSFFSEntry_t entry[SSF_FS_MAX_FILES];
    SSFFSSector_t sector[SSF_FS_MAX_SECTORS];
#if SSF_FS_ENABLE_ENCRYPTION == 1
    uint8_t sivKey[SSF_FS_SIV_KEY_SIZE];  /* Derived AES-256-SIV key (D91); zeroized at Unmount */
    uint8_t kcv[SSF_FS_KCV_SIZE];         /* Key check value written to new headers (D17) */
    uint8_t salt[SSF_FS_SALT_SIZE];       /* The volume's salt, written to new headers */
#endif
#if SSF_CONFIG_ENABLE_THREAD_SUPPORT == 1
    SSF_FS_THREAD_SYNC_DECLARATION;    /* Volume lock (D51) */
#endif
    uint32_t magic;
} SSFFSVol_t;

/* --------------------------------------------------------------------------------------------- */
/* External interface                                                                            */
/*                                                                                               */
/* Threads (SSF_CONFIG_ENABLE_THREAD_SUPPORT == 1): every call on a mounted volume holds that    */
/* volume's lock for the whole call, so calls from several threads are safe. No call on a       */
/* volume may overlap its Mount or Unmount. Format takes no lock: never Format a device range    */
/* while a volume is mounted on it. Two volumes on one device need the port to lock the bus.     */
/* No call may be made from an interrupt handler (calls wait on flash programs).                 */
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
bool SSFFSReclaim(SSFFSVol_t *vol, bool *moreWorkOutOpt, SSFFSOutcome_t *outcomeOutOpt);

/* --------------------------------------------------------------------------------------------- */
/* Unit test                                                                                     */
/* --------------------------------------------------------------------------------------------- */
#if SSF_CONFIG_FS_UNIT_TEST == 1
void SSFFSUnitTest(void);
void _SSFFSHeaderEncodeForTest(const SSFFSHeader_t *hdr, uint8_t *bufOut, size_t bufSize);
bool _SSFFSHeaderDecodeForTest(const uint8_t *buf, size_t bufLen, SSFFSHeader_t *hdrOut);
void _SSFFSSlotEncodeForTest(const SSFFSSlot_t *slot, uint8_t *bufOut, size_t bufSize);
bool _SSFFSSlotDecodeForTest(const uint8_t *buf, size_t bufLen, SSFFSSlot_t *slotOut);
bool _SSFFSStepPlanForTest(const SSFFSSector_t *sector, uint16_t count, uint16_t active,
                           uint16_t victim, uint16_t *destOut, uint16_t *newActiveOut);
bool _SSFFSChooseStepForTest(const SSFFSSector_t *sector, uint16_t count, uint16_t active,
                             uint16_t *victimOut);
bool _SSFFSCheckForTest(SSFFSVol_t *vol);
#endif /* SSF_CONFIG_FS_UNIT_TEST */

#ifdef __cplusplus
}
#endif

#endif /* SSFFS_H_INCLUDE */
